//! A differential test of the shared modules of the PowerShell passes (`deobfuscation::{helpers,
//! removal, substitution}`) against the reference (`conformance/core/scripts_ps1_deobcore_helpers.jsonl`,
//! written by `conformance/tools/scripts_ps1_deobcore_helpers_vectors.py`). A node is named by its
//! index in `walk_in_order` of the parsed root.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::analysis::blocks::Shadowed;
use rustfinery::scripts::ps1::analysis::cache::new_cache;
use rustfinery::scripts::ps1::deobfuscation::helpers as H;
use rustfinery::scripts::ps1::deobfuscation::removal::{RemovalPlan, RemovalPlans};
use rustfinery::scripts::ps1::deobfuscation::substitution as S;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::options::DeobfuscationOptions;
use rustfinery::scripts::ps1::parser::Parser;
use rustfinery::scripts::ps1::synth::Synthesizer;
use serde_json::{json, Value as Json};

fn parse(tree: &mut Ps1Tree, src: &str) -> NodeId {
    let root = Parser::new(src, tree).parse().expect("the snippet parses");
    assert!(tree.take_failure().is_none());
    root
}

fn synth(tree: &mut Ps1Tree, root: NodeId) -> String {
    Synthesizer::new().convert(tree, root)
}

fn index(tree: &Ps1Tree, root: NodeId) -> HashMap<NodeId, usize> {
    tree.walk_in_order(root).into_iter().enumerate().map(|(k, n)| (n, k)).collect()
}

fn body(tree: &Ps1Tree, root: NodeId) -> Vec<NodeId> {
    tree.kind(root).body_list().map(<[NodeId]>::to_vec).unwrap_or_default()
}

fn compute(src: &str, want: &Json) -> Json {
    let options = DeobfuscationOptions::default().shared();
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(1 << 24, 0);
    let root = parse(&mut tree, src);
    let nodes = tree.walk_in_order(root);
    let ix = index(&tree, root);
    let cache = new_cache(&tree, root, Some(options.clone()));
    let mut row = serde_json::Map::new();
    row.insert("src".into(), json!(src));
    // The names and texts are taken from the recorded row, which lists them in the order the
    // reference built them.
    let names: Vec<Json> = want["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| {
            let name = pair[0].as_str().unwrap();
            json!([name, H::is_bare_command_name(&mut tree, name)])
        })
        .collect();
    row.insert("names".into(), json!(names));
    let texts: Vec<Json> = want["texts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let text = entry[0].as_str().unwrap();
            let read = H::read_code(&mut tree, text);
            let nothing = H::runs_as_nothing(&mut tree, text);
            json!([
                text,
                read.map(|r| r.parses),
                nothing,
                read.map(|r| H::holds_no_statement(&tree, r.script)),
            ])
        })
        .collect();
    row.insert("texts".into(), json!(texts));
    let empty = Shadowed::new();
    let mut facts = Vec::new();
    for &node in &nodes {
        let mut fact = vec![
            json!(H::is_pipeline_item(&tree, Some(node))),
            json!(H::inside_value_producing_context(&tree, node)),
            json!(S::carried_redirections(&tree, &[node]).len()),
            json!(S::carried_binding_failures(&tree, &[node]).len()),
            json!(S::may_substitute(&tree, &[node], &[], &[])),
        ];
        if matches!(tree.kind(node), Ps1::InvokeMember { .. }) {
            fact.push(json!(H::detect_encoding_chain(&tree, node)));
            fact.push(json!(H::is_static_type_call(&tree, node, "System.Convert")));
        } else {
            fact.push(Json::Null);
            fact.push(Json::Null);
        }
        fact.push(match H::extract_foreach_scriptblock(&tree, node, &empty) {
            None => Json::Null,
            Some(block) => json!(ix[&block]),
        });
        fact.push(json!(H::unwrap_single_paren(&tree, node) != node));
        facts.push(Json::Array(fact));
    }
    row.insert("nodes".into(), Json::Array(facts));
    let (dispatch, calls, world) = cache.with(|c| (c.dispatch(&mut tree), c.call_graph(&mut tree), c.closed_world(&mut tree)));
    let shadowed: Shadowed = world.shadowed_names().clone();
    let mut switch = Vec::new();
    for &node in &nodes {
        if let Ps1::SwitchStatement { clauses, .. } = tree.kind(node) {
            for clause in clauses.clone() {
                let statements = body(&tree, clause.body.unwrap());
                let result = H::switch_clause_body(&tree, &statements, &dispatch, &calls, &shadowed);
                switch.push(match result {
                    None => Json::Null,
                    Some((stmts, stop)) => json!([stmts.iter().map(|s| ix[s]).collect::<Vec<_>>(), stop]),
                });
            }
        }
    }
    row.insert("switch".into(), json!(switch));
    let mut rename = Vec::new();
    for name in ["Write-Host", "a b", "x y z", "it's", "Get-Date"] {
        let mut tree = Ps1Tree::new();
        tree.set_frame_limit(1 << 24, 0);
        let r = parse(&mut tree, src);
        let commands: Vec<NodeId> =
            tree.walk_in_order(r).into_iter().filter(|&n| matches!(tree.kind(n), Ps1::CommandInvocation { .. })).collect();
        if commands.is_empty() {
            break;
        }
        let done = H::set_command_name(&mut tree, commands[0], name);
        rename.push(json!([done, synth(&mut tree, r)]));
    }
    row.insert("rename".into(), json!(rename));
    {
        let mut tree = Ps1Tree::new();
        tree.set_frame_limit(1 << 24, 0);
        let r = parse(&mut tree, src);
        let c = new_cache(&tree, r, Some(options.clone()));
        let ix = index(&tree, r);
        let (handlers, error_state) = c.with(|c| (c.handlers(&mut tree), c.error_state(&mut tree)));
        let mut plan: RemovalPlan = RemovalPlan::new(r, "body", true, handlers, false, error_state);
        for stmt in body(&tree, r) {
            plan.propose(stmt, Vec::new(), false);
        }
        let survivors: Vec<usize> = plan.survivors(&tree).iter().map(|s| ix[s]).collect();
        let allowed: Vec<usize> = plan.allowed_statements(&mut tree).iter().map(|s| ix[s]).collect();
        let moved = plan.commit(&mut tree);
        let out = synth(&mut tree, r);
        row.insert("plan".into(), json!({"survivors": survivors, "allowed": allowed, "moved": moved, "out": out}));
    }
    {
        let mut tree = Ps1Tree::new();
        tree.set_frame_limit(1 << 24, 0);
        let r = parse(&mut tree, src);
        let c = new_cache(&tree, r, Some(options.clone()));
        let ix = index(&tree, r);
        let (handlers, error_state) = c.with(|c| (c.handlers(&mut tree), c.error_state(&mut tree)));
        let mut plans: RemovalPlans = RemovalPlans::new(handlers, true, error_state, true);
        let mut proposed = Vec::new();
        for n in tree.walk_in_order(r) {
            if matches!(tree.kind(n), Ps1::ExpressionStatement { .. }) {
                proposed.push(json!([ix[&n], plans.propose(&tree, n, Vec::new(), false)]));
            }
        }
        let mut accepted: Vec<usize> = plans.accepted(&mut tree).iter().map(|s| ix[s]).collect();
        accepted.sort();
        let moved = plans.commit(&mut tree);
        let out = synth(&mut tree, r);
        row.insert("plans".into(), json!({"proposed": proposed, "accepted": accepted, "moved": moved, "out": out}));
    }
    {
        let mut tree = Ps1Tree::new();
        tree.set_frame_limit(1 << 24, 0);
        let r = parse(&mut tree, src);
        let mut subst = Vec::new();
        for stmt in body(&tree, r) {
            let copy = tree.clone_node(stmt);
            subst.push(json!(S::substitute_statement(&mut tree, r, stmt, &[copy, stmt], &[])));
        }
        let out = synth(&mut tree, r);
        row.insert("subst".into(), json!([subst, out]));
    }
    Json::Object(row)
}

#[test]
fn deobcore_helpers() {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let (total, failures) = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/scripts_ps1_deobcore_helpers.jsonl");
            let text = fs::read_to_string(&path).expect("the vectors exist");
            let mut total = 0;
            let mut failures = 0;
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let want: Json = serde_json::from_str(line).unwrap();
                if want.get("exc").is_some() {
                    continue;
                }
                total += 1;
                let src = want["src"].as_str().unwrap();
                let got = compute(src, &want);
                let mut first = None;
                for key in ["names", "texts", "nodes", "switch", "rename", "plan", "plans", "subst"] {
                    if got[key] != want[key] {
                        first = Some(key);
                        break;
                    }
                }
                if let Some(key) = first {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!("--- {src:?}: {key}\n    want {}\n    got  {}", want[key], got[key]);
                    }
                }
            }
            (total, failures)
        })
        .unwrap()
        .join()
        .unwrap();
    eprintln!("deobcore helpers: {} of {total} rows agree", total - failures);
    assert_eq!(failures, 0, "{failures} of {total} rows differ");
}
