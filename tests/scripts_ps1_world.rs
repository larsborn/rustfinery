//! A differential test of the PowerShell analyses `naming`, `opaque`, `aliasdef`, `world` and
//! `worldflow` (`src/scripts/ps1/analysis/`) against the reference, recorded by
//! `conformance/tools/scripts_ps1_world_vectors.py` into `conformance/core/scripts_ps1_world_*.jsonl`.
//! Every row is rebuilt from the Rust port in the shape the generator writes and compared whole.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::fs;
use std::path::Path;
use std::rc::Rc;

use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::analysis::aliasdef::{extract_alias_definition, names_the_scope_it_binds_in};
use rustfinery::scripts::ps1::analysis::cfg::build_control_flow_model;
use rustfinery::scripts::ps1::analysis::naming as n;
use rustfinery::scripts::ps1::analysis::opaque::{runs_unreadable_code, writes_nobody_can_attribute};
use rustfinery::scripts::ps1::analysis::world as w;
use rustfinery::scripts::ps1::analysis::worldflow::build_world_reach;
use rustfinery::scripts::ps1::ast::{get_command_name, resolve_command_name};
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::options::DeobfuscationOptions;
use rustfinery::scripts::ps1::parser::Parser;
use serde_json::{json, Value as Json};

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} exists", name));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

struct Report {
    failures: usize,
    total: usize,
    verbose: bool,
}

impl Report {
    fn new() -> Report {
        Report { failures: 0, total: 0, verbose: std::env::var("RF_VERBOSE").is_ok() }
    }

    fn compare(&mut self, src: &str, expected: &Json, got: &Json) {
        self.total += 1;
        if expected != got {
            self.failures += 1;
            if self.verbose || self.failures <= 5 {
                eprintln!("MISMATCH for {:?}", src);
                if let (Some(e), Some(g)) = (expected.as_object(), got.as_object()) {
                    for (key, value) in e {
                        if g.get(key) != Some(value) {
                            eprintln!("  {}: expected {}", key, value);
                            eprintln!("  {}:      got {}", key, g.get(key).unwrap_or(&Json::Null));
                        }
                    }
                } else {
                    eprintln!("  expected {}\n  got      {}", expected, got);
                }
            }
        }
    }

    fn finish(self, name: &str) {
        eprintln!("{}: {} of {} rows fail", name, self.failures, self.total);
        assert_eq!(self.failures, 0);
    }
}

fn parse(text: &str) -> (Ps1Tree, NodeId) {
    let mut tree = Ps1Tree::new();
    let root = Parser::new(text, &mut tree).parse().expect("the snippet parses");
    (tree, root)
}

struct Index {
    nodes: Vec<NodeId>,
}

impl Index {
    fn new(tree: &Ps1Tree, root: NodeId) -> Index {
        Index { nodes: tree.walk_in_order(root) }
    }

    fn of(&self, node: NodeId) -> i64 {
        self.nodes.iter().position(|&n| n == node).map_or(-1, |k| k as i64)
    }
}

fn is_command(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(tree.kind(node), Ps1::CommandInvocation { .. })
}

const SWEEP_KEYS: [&str; 5] = ["env:path", "env:pathext", "env:x", "env:psmodulepath", "env:p"];

fn dump_naming(src: &str, tree: &Ps1Tree, root: NodeId) -> Json {
    let ix = Index::new(tree, root);
    let mut nodes = Vec::new();
    for (k, &node) in ix.nodes.iter().enumerate() {
        let mut facts = serde_json::Map::new();
        let mut refs: Vec<(String, String, String, i64, bool, bool)> = n::named_references(tree, node)
            .into_iter()
            .map(|r| (r.key, r.role.name().to_string(), r.target.name().to_string(), ix.of(r.node), r.hands_out, r.constrains))
            .collect();
        refs.sort();
        if !refs.is_empty() {
            facts.insert("refs".into(), json!(refs.iter().map(|r| json!([r.0, r.1, r.2, r.3, r.4, r.5])).collect::<Vec<_>>()));
        }
        let sweeps: Vec<Json> = n::environment_sweeps(tree, node)
            .into_iter()
            .map(|s| {
                let matches: Vec<bool> = SWEEP_KEYS.iter().map(|key| s.matches(key)).collect();
                json!([s.pattern, s.role.name(), s.key(), s.writes(), ix.of(s.node), matches])
            })
            .collect();
        if !sweeps.is_empty() {
            facts.insert("sweeps".into(), json!(sweeps));
        }
        if let Some(target) = n::unreadable_name_target(tree, node) {
            facts.insert("target".into(), json!(target.name()));
        }
        if n::reads_unreadable_name(tree, node) {
            facts.insert("reads".into(), json!(true));
        }
        if n::looks_up_unreadable_name(tree, node) {
            facts.insert("looks".into(), json!(true));
        }
        if matches!(tree.kind(node), Ps1::InvokeMember { .. }) {
            if let Some(method) = n::environment_method(tree, node) {
                facts.insert("envm".into(), json!(method));
            }
        }
        if writes_nobody_can_attribute(tree, node) {
            facts.insert("nobody".into(), json!(true));
        }
        if runs_unreadable_code(tree, node) {
            facts.insert("unreadable".into(), json!(true));
        }
        if is_command(tree, node) {
            if let Some(alias) = extract_alias_definition(tree, node) {
                facts.insert(
                    "alias".into(),
                    json!([
                        alias.name,
                        alias.target,
                        ix.of(alias.node),
                        alias.refuse,
                        alias.wildcard,
                        alias.throws_if_bound,
                        names_the_scope_it_binds_in(tree, &alias)
                    ]),
                );
            }
        }
        if !facts.is_empty() {
            nodes.push(json!([k, facts]));
        }
    }
    json!({"src": src, "nodes": nodes})
}

fn sorted(set: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = set.into_iter().collect();
    v.sort();
    v
}

fn options(trust: bool) -> Option<Rc<dyn std::any::Any>> {
    if trust {
        Some(DeobfuscationOptions { trust_eval: true, ..DeobfuscationOptions::default() }.shared())
    } else {
        None
    }
}

fn measurement_row(tree: &Ps1Tree, ix: &Index, m: &w::WorldMeasurement, trust: bool) -> Json {
    let world = &m.world;
    let indices = |nodes: &[NodeId]| nodes.iter().map(|&n| ix.of(n)).collect::<Vec<_>>();
    json!({
        "trust": trust,
        "ts": world.type_system_closed(),
        "ct": world.command_table_closed(),
        "cba": world.closed_but_for_alias_bindings(),
        "whole": world.closed_for_the_whole_run(),
        "shadowed": sorted(world.shadowed_names().iter().cloned()),
        "openers": indices(&m.openers),
        "type_openers": indices(&m.type_openers),
        "command_openers": indices(&m.command_openers),
        "table_writers": indices(&m.table_writers),
        "sites": m.shadow_sites.iter().map(|s| json!([s.name, ix.of(s.site)])).collect::<Vec<_>>(),
        "invoked": sorted(m.invoked_command_names.iter().cloned()),
        "data": w::runs_code_supplied_as_data(tree, m),
    })
}

fn dump_world(src: &str, tree: &Ps1Tree, root: NodeId) -> Json {
    let ix = Index::new(tree, root);
    let measure: Vec<Json> = [false, true]
        .into_iter()
        .map(|trust| {
            let opts = options(trust);
            measurement_row(tree, &ix, &w::measure_world(tree, root, opts.as_deref()), trust)
        })
        .collect();
    let mut nodes = Vec::new();
    for (k, &node) in ix.nodes.iter().enumerate() {
        let mut facts = serde_json::Map::new();
        let own = w::testing::node_facts(tree, node);
        if let Some((role, ns, ts, ru)) = own.role {
            facts.insert("role".into(), json!(role));
            facts.insert("ns".into(), json!(ns));
            facts.insert("ts".into(), json!(ts));
            facts.insert("ru".into(), json!(ru));
        }
        if !own.redefined.is_empty() {
            facts.insert("redef".into(), json!(own.redefined.iter().map(|(n, b)| json!([n, b])).collect::<Vec<_>>()));
        }
        if w::runs_code_it_cannot_read(tree, node) {
            facts.insert("cannot".into(), json!(true));
        }
        if w::assigns_an_alias_name(tree, node) {
            facts.insert("assigns".into(), json!(true));
        }
        if is_command(tree, node) {
            if let Some(name) = get_command_name(tree, node) {
                facts.insert("crole".into(), json!(w::command_role(&name).name()));
            }
            if let Some(bound) = w::opens_command_table_only_by_binding(tree, node) {
                facts.insert("bound".into(), json!(bound));
            }
            let resolved = resolve_command_name(tree, node);
            facts.insert(
                "touch".into(),
                json!([
                    w::touches_identity_provider(tree, node),
                    w::may_touch_identity_provider(tree, node),
                    w::runs_another_script_file(tree, node),
                    w::runs_code_in_the_calling_scope(tree, node, resolved.as_deref()),
                    w::runs_code_in_the_calling_scope(tree, node, None),
                ]),
            );
            if let Some((name, body)) = w::command_definition_keyword_binding(tree, node) {
                facts.insert("keyword".into(), json!([name, ix.of(body)]));
            }
        }
        if let Some(listing) = w::testing::listing(tree, node) {
            facts.insert("listing".into(), json!(listing));
        }
        if !facts.is_empty() {
            nodes.push(json!([k, facts]));
        }
    }
    json!({
        "src": src,
        "measure": measure,
        "taken": sorted(w::names_taken_over(tree, root)),
        "nodes": nodes,
    })
}

const NAMES_FIXED: [&str; 5] = ["write-host", "get-random", "get-date", "foreach-object", "zzq"];

fn pattern_sets() -> Vec<Vec<&'static str>> {
    vec![vec!["*"], vec!["get-*"], vec!["wr?te*", "zz*"], vec!["["]]
}

fn dump_flow(src: &str, trust: bool) -> Json {
    let (tree, root) = parse(src);
    let ix = Index::new(&tree, root);
    let mut names: Vec<String> = NAMES_FIXED.iter().map(|s| s.to_string()).collect();
    for &node in &ix.nodes {
        if is_command(&tree, node) {
            for name in [get_command_name(&tree, node), resolve_command_name(&tree, node)].into_iter().flatten() {
                if !names.contains(&name) && names.len() < 10 {
                    names.push(name);
                }
            }
        }
    }
    let opts = options(trust);
    let mut tree = tree;
    let measurement = w::measure_world(&tree, root, opts.as_deref());
    let built = std::cell::Cell::new(false);
    let mut control_flow = |tree: &mut Ps1Tree| {
        built.set(true);
        Rc::new(build_control_flow_model(tree, root))
    };
    let reach = build_world_reach(&mut tree, &measurement, &mut control_flow, None);
    let bit = |b: bool| if b { '1' } else { '0' };
    let mut nodes = Vec::new();
    for &node in &ix.nodes {
        let mut facts = vec![
            json!(reach.closed_at(&tree, node) as i64),
            json!(names.iter().map(|name| bit(reach.may_trust_command_name_at(&tree, name, node))).collect::<String>()),
            json!(pattern_sets().iter().map(|ps| bit(reach.may_read_the_command_table_at(&tree, node, ps))).collect::<String>()),
        ];
        if is_command(&tree, node) {
            facts.push(json!(reach.may_trust_invocation(&tree, node) as i64));
        }
        nodes.push(json!(facts));
    }
    json!({
        "src": src,
        "trust": trust,
        "whole": reach.closed_for_the_whole_run(&tree),
        "shadowed": sorted(reach.shadowed_names().iter().cloned()),
        "built": built.get(),
        "names": names,
        "nodes": nodes,
    })
}

#[test]
fn naming_matches_the_reference() {
    let mut report = Report::new();
    for row in rows("scripts_ps1_world_naming.jsonl") {
        let src = row["src"].as_str().unwrap();
        let (tree, root) = parse(src);
        report.compare(src, &row, &dump_naming(src, &tree, root));
    }
    report.finish("naming");
}

#[test]
fn world_matches_the_reference() {
    let mut report = Report::new();
    for row in rows("scripts_ps1_world_world.jsonl") {
        let src = row["src"].as_str().unwrap();
        let (tree, root) = parse(src);
        report.compare(src, &row, &dump_world(src, &tree, root));
    }
    report.finish("world");
}


#[test]
fn worldflow_matches_the_reference() {
    let mut report = Report::new();
    for row in rows("scripts_ps1_world_flow.jsonl") {
        let src = row["src"].as_str().unwrap();
        let trust = row["trust"].as_bool().unwrap();
        report.compare(src, &row, &dump_flow(src, trust));
    }
    report.finish("worldflow");
}

#[test]
fn a_positional_grant_is_withdrawn_once_the_tree_changes() {
    let (mut tree, root) = parse("$Null = [Math]::Sqrt(144)\nInvoke-Expression $c");
    let measurement = w::measure_world(&tree, root, None);
    let reach = build_world_reach(&mut tree, &measurement, &mut |tree| Rc::new(build_control_flow_model(tree, root)), None);
    let read = match tree.kind(root) {
        Ps1::Script { body, .. } => body[0],
        _ => unreachable!(),
    };
    assert!(!reach.closed_for_the_whole_run(&tree));
    assert!(reach.closed_at(&tree, read));
    let (extra_tree, extra_root) = parse("Write-Host done");
    drop((extra_tree, extra_root));
    let added = tree.add(Ps1::script_block(Vec::new()));
    let added = tree.add(Ps1::ExpressionStatement { expression: Some(added) });
    let mut body = match tree.kind(root) {
        Ps1::Script { body, .. } => body.clone(),
        _ => unreachable!(),
    };
    body.push(added);
    tree.set_body(root, body);
    assert!(!reach.closed_at(&tree, read));
}
