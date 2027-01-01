//! A differential test of the PowerShell semantic model and the analyses beside it
//! (`src/scripts/ps1/analysis/{model,identity,arguments,handlers}.rs`) against what the Python
//! reference computes (`conformance/core/scripts_ps1_model*.jsonl`, written by
//! `conformance/tools/scripts_ps1_model_vectors.py`). Nodes are named by their index in
//! `walk_in_order` of the parsed script.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::analysis::{arguments, handlers, identity, model};
use rustfinery::scripts::ps1::data;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::parser::Parser;
use serde_json::{json, Map, Value as Json};

fn parse(source: &str) -> Option<(Ps1Tree, NodeId)> {
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(1 << 20, 0);
    let script = Parser::new(source, &mut tree).parse();
    if tree.take_failure().is_some() {
        return None;
    }
    script.map(|script| (tree, script))
}

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).expect("the vectors exist");
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

struct Index {
    of: HashMap<NodeId, usize>,
}

impl Index {
    fn new(tree: &Ps1Tree, root: NodeId) -> (Index, Vec<NodeId>) {
        let nodes = tree.walk_in_order(root);
        let of = nodes.iter().enumerate().map(|(k, &n)| (n, k)).collect();
        (Index { of }, nodes)
    }

    fn at(&self, node: NodeId) -> Json {
        match self.of.get(&node) {
            Some(&k) => json!(k),
            None => Json::Null,
        }
    }

    fn opt(&self, node: Option<NodeId>) -> Json {
        node.map_or(Json::Null, |n| self.at(n))
    }
}

fn sorted<I: IntoIterator<Item = String>>(names: I) -> Json {
    let mut names: Vec<String> = names.into_iter().collect();
    names.sort();
    json!(names)
}

fn model_row(source: &str, unordered: bool) -> Option<Map<String, Json>> {
    let (mut tree, root) = parse(source)?;
    let sm = model::build_semantic_model(&mut tree, root);
    if tree.take_failure().is_some() {
        return None;
    }
    let tree = &tree;
    let (index, nodes) = Index::new(tree, root);
    let scopes = sm.scopes();
    let scope_index: HashMap<model::ScopeId, usize> = scopes.iter().enumerate().map(|(k, &s)| (s, k)).collect();
    let binding_id = |b: Option<model::BindingId>| -> Json {
        match b {
            None => Json::Null,
            Some(b) => {
                let binding = sm.binding(b);
                json!([scope_index.get(&binding.scope), binding.name])
            }
        }
    };
    let occ = |o: &model::Occurrence| -> Json {
        json!([
            index.at(o.node),
            o.role.name(),
            o.key,
            o.shared_through
                .iter()
                .map(|l| json!([index.at(l.definition), binding_id(Some(l.first)), binding_id(Some(l.second)), l.certain]))
                .collect::<Vec<_>>()
        ])
    };
    let mut row = Map::new();
    row.insert("src".into(), json!(source));
    let mut scope_rows = Vec::new();
    for &scope in &scopes {
        let s = sm.scope(scope);
        let mut bindings = Vec::new();
        for (key, &b) in &s.bindings {
            let binding = sm.binding(b);
            let mut constraints: Vec<String> =
                binding.constraints.iter().map(|c| c.as_ref().map_or("<none>".to_string(), |t| t.to_string())).collect();
            constraints.sort();
            bindings.push(json!({
                "key": key,
                "name": binding.name,
                "reads": binding.reads.iter().map(occ).collect::<Vec<_>>(),
                "writes": binding.writes.iter().map(occ).collect::<Vec<_>>(),
                "rtu": binding.read_through_using,
                "constraints": constraints,
                "is_read": binding.is_read(),
                "is_dead": binding.is_dead(),
                "uses": binding.uses().iter().map(|o| index.at(o.node)).collect::<Vec<_>>(),
                "one_object": sm.names_for_one_object(b).into_iter().map(|b| binding_id(Some(b))).collect::<Vec<_>>(),
            }));
        }
        if unordered {
            bindings.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
        }
        scope_rows.push(json!({
            "kind": s.kind.value(),
            "node": index.at(s.node),
            "parent": s.parent.map_or(Json::Null, |p| json!(scope_index[&p])),
            "children": s.children.iter().map(|c| json!(scope_index[c])).collect::<Vec<_>>(),
            "wun": s.writes_unreadable_names,
            "bindings": bindings,
        }));
    }
    if unordered {
        row.insert("unordered".into(), json!(true));
    }
    row.insert("scopes".into(), json!(scope_rows));
    let mut variables = Map::new();
    for (k, &node) in nodes.iter().enumerate() {
        if !matches!(tree.kind(node), Ps1::Variable { .. }) {
            continue;
        }
        let scope = sm.scope_of(node);
        let slot = model::written_call_slot(tree, node);
        variables.insert(
            k.to_string(),
            json!([
                model::occurrence_role(tree, node).name(),
                model::is_substitutable_position(tree, node),
                model::declares_binding(tree, node),
                model::is_assignment_write_target(tree, node),
                model::replaces_value(tree, node),
                model::observes_previous_value(tree, node),
                model::is_mutated_in_place(tree, node),
                model::changes_the_object_it_names(tree, node),
                model::is_write_occurrence(tree, node),
                slot.map_or(Json::Null, |s| json!([
                    index.at(s.call),
                    s.slot,
                    s.written.slots.iter().collect::<Vec<_>>(),
                    s.written.settled,
                    s.through_a_part,
                    s.may_be_a_copy
                ])),
                scope.map_or(Json::Null, |s| json!(model::stands_in_a_trap_body(tree, node, sm.scope(s)))),
                binding_id(sm.binding_of(node)),
            ]),
        );
    }
    row.insert("vars".into(), Json::Object(variables));
    row.insert(
        "scope_of".into(),
        json!(nodes.iter().map(|&n| sm.scope_of(n).map_or(Json::Null, |s| json!(scope_index[&s]))).collect::<Vec<_>>()),
    );
    let mut observed = Map::new();
    for (k, &node) in nodes.iter().enumerate() {
        let names = model::observed_names(tree, node);
        if !names.is_empty() {
            observed.insert(k.to_string(), json!(names));
        }
    }
    row.insert("observed".into(), Json::Object(observed));
    let mut calls = Map::new();
    for (k, &node) in nodes.iter().enumerate() {
        if let Ps1::InvokeMember { member: None, member_name, .. } = tree.kind(node) {
            let written = model::written_slots_of(tree, node, member_name);
            calls.insert(k.to_string(), json!([written.slots.iter().collect::<Vec<_>>(), written.settled]));
        }
    }
    row.insert("calls".into(), Json::Object(calls));
    let mut in_scope = Map::new();
    let root_scope = sm.script_scope();
    for (k, &node) in nodes.iter().enumerate() {
        let name = tree.kind(node).class_name();
        if !(name.ends_with("Statement") || name.ends_with("Loop") || name.ends_with("Pipeline") || k == 0) {
            continue;
        }
        let entry: Vec<Json> = [sm.scope_of(node), Some(root_scope)]
            .into_iter()
            .map(|scope| match scope {
                None => Json::Null,
                Some(scope) => json!([sorted(sm.reads_in_scope(tree, node, scope)), sorted(sm.variables_in_scope(tree, node, scope))]),
            })
            .collect();
        in_scope.insert(k.to_string(), json!(entry));
    }
    row.insert("in_scope".into(), Json::Object(in_scope));
    row.insert("change_sites".into(), json!(sm.object_change_sites(tree).iter().map(|&n| index.at(n)).collect::<Vec<_>>()));
    let mut write_sites: Vec<Json> = sm
        .write_sites()
        .into_iter()
        .map(|(key, sites)| json!([key, sites.into_iter().map(|n| index.at(n)).collect::<Vec<_>>()]))
        .collect();
    if unordered {
        write_sites.sort_by(|a, b| a[0].as_str().cmp(&b[0].as_str()));
    }
    row.insert("write_sites".into(), json!(write_sites));
    row.insert("ssw".into(), sorted(sm.script_scope_write_names()));
    row.insert("run".into(), json!(sm.reads_unreadable_names()));
    let rib = sm.read_in_bodies();
    row.insert("rib".into(), json!([rib.every_name, sorted(rib.names)]));
    row.insert("handed".into(), sorted(sm.variables_handed_out().iter().cloned()));
    let removed = sm.variables_removed();
    row.insert("removed".into(), json!([removed.every_name, sorted(removed.names)]));
    let constrained = sm.variables_constrained();
    row.insert("constrained".into(), json!([constrained.every_name, sorted(constrained.names)]));
    row.insert("options".into(), sorted(sm.variables_given_options().iter().cloned()));
    row.insert("wun".into(), json!(sm.writes_unreadable_names()));
    row.insert("doubt".into(), json!(sm.doubt_sources().iter().map(|&n| index.at(n)).collect::<Vec<_>>()));
    let mut keys: Vec<String> = sm.scope(root_scope).bindings.keys().cloned().collect();
    for extra in ["env:path", "env:zz", "env:a", "x"] {
        keys.push(extra.to_string());
    }
    keys.sort();
    keys.dedup();
    row.insert("sweeps".into(), json!(keys.into_iter().filter(|k| sm.sweeps_over(k)).collect::<Vec<_>>()));
    Some(row)
}

fn sources_json(index: &Index, s: identity::ObjectSources) -> Json {
    json!([index.opt(s.operand), s.made_here, s.unknown])
}

fn identity_row(source: &str) -> Option<Map<String, Json>> {
    let (tree, root) = parse(source)?;
    let tree = &tree;
    let (index, nodes) = Index::new(tree, root);
    let mut row = Map::new();
    row.insert("src".into(), json!(source));
    let mut sources = Map::new();
    let mut passages = Map::new();
    let mut trusted = Map::new();
    for (k, &node) in nodes.iter().enumerate() {
        let s = identity::object_sources(tree, node);
        if s != identity::UNKNOWN {
            sources.insert(k.to_string(), sources_json(&index, s));
        }
        if let Some(p) = identity::passage_out_of(tree, node) {
            passages.insert(k.to_string(), json!([index.at(p.expression), p.certain, p.whole]));
        }
        if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
            let t = identity::object_sources_trusting(tree, node, &|_| true);
            trusted.insert(k.to_string(), sources_json(&index, t));
        }
    }
    row.insert("sources".into(), Json::Object(sources));
    row.insert("passages".into(), Json::Object(passages));
    row.insert("trusted".into(), Json::Object(trusted));
    let mut handler_rows = Map::new();
    for (k, &node) in nodes.iter().enumerate() {
        let mut entry: Vec<Json> = Vec::new();
        match tree.kind(node) {
            Ps1::CatchClause { .. } => {
                entry = vec![json!("catch"), json!(handlers::catch_takes_every_error(tree, node)), json!(handlers::handler_acts(tree, node))]
            }
            Ps1::TrapStatement { .. } => entry = vec![json!("trap"), json!(handlers::handler_acts(tree, node))],
            Ps1::TryCatchFinally { .. } => entry = vec![json!("try"), json!(handlers::swallows_every_error(tree, node))],
            _ => {}
        }
        if let Some(body) = tree.kind(node).body_list() {
            let traps = handlers::declared_traps(tree, body);
            if !traps.is_empty() {
                let selection = handlers::TrapSelection::new(tree, &traps);
                let catching = selection.catching(&Default::default());
                let removed = catching.iter().take(1).copied().collect();
                let list = |v: &[NodeId]| v.iter().map(|&t| index.at(t)).collect::<Vec<_>>();
                entry.push(json!("traps"));
                entry.push(json!({
                    "declared": list(&traps),
                    "selectable": list(&selection.selectable),
                    "never": list(&selection.never_selected),
                    "catching": list(&catching),
                    "catching_removed": list(&selection.catching(&removed)),
                    "every": selection.takes_every_error(),
                    "is_selectable": traps.iter().map(|&t| selection.is_selectable(t)).collect::<Vec<_>>(),
                }));
            }
        }
        if !entry.is_empty() {
            handler_rows.insert(k.to_string(), json!(entry));
        }
    }
    row.insert("handlers".into(), Json::Object(handler_rows));
    Some(row)
}

/// Compares `got` with the reference row field by field and returns the names of the fields
/// that differ.
fn differences(expected: &Json, got: &Map<String, Json>) -> Vec<String> {
    let expected = expected.as_object().unwrap();
    let mut out = Vec::new();
    for (key, value) in expected {
        if got.get(key) != Some(value) {
            out.push(key.clone());
        }
    }
    for key in got.keys() {
        if !expected.contains_key(key) {
            out.push(key.clone());
        }
    }
    out
}

fn run_rows(name: &str, compute: fn(&str, &Json) -> Option<Map<String, Json>>) -> usize {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let rows = rows(name);
    let name = name.to_string();
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let mut failures = 0;
            for row in &rows {
                let source = row["src"].as_str().unwrap();
                if row.get("err").is_some() {
                    failures += 1;
                    eprintln!("--- the reference raised on {:?}: {:?}", source, row["err"]);
                    continue;
                }
                let got = match compute(source, row) {
                    Some(got) => got,
                    None => {
                        failures += 1;
                        if verbose || failures <= 5 {
                            eprintln!("--- {}: no result for {:?}", name, source);
                        }
                        continue;
                    }
                };
                let fields = differences(row, &got);
                if !fields.is_empty() {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!("--- {} source:\n{}", name, source);
                        for field in &fields {
                            eprintln!("  {}: expected {}\n  {}:      got {}", field, row.get(field).unwrap_or(&Json::Null), field, got.get(field).unwrap_or(&Json::Null));
                        }
                    }
                }
            }
            eprintln!("{}: {} of {} rows fail", name, failures, rows.len());
            failures
        })
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn semantic_model() {
    let failures = run_rows("scripts_ps1_model.jsonl", |source, row| model_row(source, row.get("unordered").is_some()));
    assert_eq!(failures, 0);
}

#[test]
fn identity_and_handlers() {
    let failures = run_rows("scripts_ps1_model_identity.jsonl", |source, _| identity_row(source));
    assert_eq!(failures, 0);
}

#[test]
fn static_tables() {
    let mut failures = 0;
    let rows = rows("scripts_ps1_model_static.jsonl");
    for row in &rows {
        let kind = row["kind"].as_str().unwrap();
        let got = match kind {
            "written_slots" | "keeps_nothing" => {
                let spelled = row["type"].as_str();
                let type_name = spelled.map(|s| data::resolve_type(s).expect("the type resolves"));
                let member = row["member"].as_str().unwrap();
                let is_static = row["static"].as_bool().unwrap();
                if kind == "keeps_nothing" {
                    json!({"value": arguments::keeps_nothing(type_name.as_ref().unwrap(), member, is_static)})
                } else {
                    let arity = row["arity"].as_u64().unwrap() as usize;
                    let written = arguments::written_slots(type_name.as_ref(), member, arity, is_static);
                    json!({
                        "slots": written.slots.iter().collect::<Vec<_>>(),
                        "settled": written.settled,
                        "describes": arguments::describes(type_name.as_ref(), member, arity, is_static),
                    })
                }
            }
            "names_every_error" => json!({"value": handlers::names_every_error(row["name"].as_str().unwrap())}),
            "settled" => {
                let bits = row["bits"].as_u64().unwrap() as u8;
                let stops = row["stops"].as_bool().unwrap();
                json!({"value": handlers::settled(handlers::TrapDisposition(bits), stops).0})
            }
            "carries_on" => {
                let bits = row["bits"].as_u64().unwrap() as u8;
                json!({"value": handlers::carries_on(handlers::TrapDisposition(bits))})
            }
            _ => panic!("unknown row kind {}", kind),
        };
        let ok = got.as_object().unwrap().iter().all(|(key, value)| row.get(key) == Some(value));
        if !ok {
            failures += 1;
            if failures <= 10 {
                eprintln!("--- {}\n  got {}", row, got);
            }
        }
    }
    eprintln!("static: {} of {} rows fail", failures, rows.len());
    assert_eq!(failures, 0);
}

/// A large body with the shapes that consult the constraints of a body (`@($x)`, an assignment
/// used as a value) and long alias chains: the build must stay roughly linear.
#[test]
fn large_script_builds() {
    let mut lines = Vec::new();
    for k in 0..8000 {
        lines.push(format!("$v{} = @($v{}); $w{} = $u{} = $v{}; [Array]::Reverse($w{})", k + 1, k, k, k, k, k));
    }
    let source = lines.join("\n");
    let start = std::time::Instant::now();
    let (mut tree, root) = parse(&source).expect("parses");
    let parsed = start.elapsed();
    let sm = model::build_semantic_model(&mut tree, root);
    let built = start.elapsed() - parsed;
    let sites = sm.object_change_sites(&tree).len();
    eprintln!("parse {:?}, build {:?}, {} change sites, {} scopes", parsed, built, sites, sm.scopes().len());
    assert!(sites >= 4000);
}

/// The import-time floors of the reference's tables (`_floored`, `_floored_keepers`) hold for the
/// shipped metadata.
#[test]
fn tables_are_floored() {
    assert_eq!(arguments::check_tables(), Ok(()));
}

/// `completes` of the flow vectors (`_completes` in the generator): a store whose value runs a
/// command may fail, any other completes where every read in its value was certainly stored.
fn flow_completes(tree: &Ps1Tree, made: NodeId, stored: &dyn Fn(&Ps1Tree, NodeId) -> bool) -> bool {
    let value = match tree.kind(made) {
        Ps1::AssignmentExpression { value, .. } => *value,
        _ => None,
    };
    let value = match value {
        Some(value) => value,
        None => return true,
    };
    for node in tree.walk(value) {
        match tree.kind(node) {
            Ps1::CommandInvocation { .. } => return false,
            Ps1::Variable { .. } if !stored(tree, node) => return false,
            _ => {}
        }
    }
    true
}

fn flow_row(source: &str) -> Option<Map<String, Json>> {
    use rustfinery::scripts::ps1::analysis::{assignment, cfg, dominance};
    use std::rc::Rc;
    let (mut tree, root) = parse(source)?;
    let control_flow = Rc::new(cfg::build_control_flow_model(&mut tree, root));
    if tree.take_failure().is_some() {
        return None;
    }
    let tree = &tree;
    let (index, nodes) = Index::new(tree, root);
    let definite = assignment::DefiniteAssignment::new(
        control_flow.clone(),
        Box::new(|name: &str| name == "removed"),
        Box::new(flow_completes),
    );
    let mut row = Map::new();
    row.insert("src".into(), json!(source));
    let assigned: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter(|(_, &n)| matches!(tree.kind(n), Ps1::Variable { .. }) && definite.assigned_before(tree, n))
        .map(|(k, _)| k)
        .collect();
    row.insert("assigned".into(), json!(assigned));
    let statements: Vec<NodeId> = nodes.iter().copied().filter(|&n| n != root && tree.kind(n).is_statement()).collect();
    if statements.len() <= 24 {
        let relations = dominance::build_dominance(control_flow.clone());
        let mut dominates = Vec::new();
        let mut strictly = Vec::new();
        for &a in &statements {
            for &b in &statements {
                if a != b && relations.dominates(tree, a, b) {
                    dominates.push(json!([index.at(a), index.at(b)]));
                }
                if relations.strictly_dominates(tree, a, b) {
                    strictly.push(json!([index.at(a), index.at(b)]));
                }
            }
        }
        row.insert("dominates".into(), json!(dominates));
        row.insert("strictly".into(), json!(strictly));
    }
    Some(row)
}

#[test]
fn definite_assignment_and_dominance() {
    let failures = run_rows("scripts_ps1_model_flow.jsonl", |source, _| flow_row(source));
    assert_eq!(failures, 0);
}
