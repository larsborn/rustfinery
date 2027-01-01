//! A differential test of the PowerShell analyses `listing`, `callgraph` and `commands` against
//! the Python reference (`conformance/core/scripts_ps1_commands_*.jsonl`, written by
//! `conformance/tools/scripts_ps1_commands_vectors.py`). A node is named by its index in
//! `walk_in_order` of the parsed root; each row is recomputed and compared as JSON. The models
//! are assembled the way `Ps1ModelCache` assembles them.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::rc::Rc;

use rustfinery::scripts::base::analysis::dominance::DominatorModel;
use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::analysis::aliasdef::AliasDefinition;
use rustfinery::scripts::ps1::analysis::blocks::build_block_model;
use rustfinery::scripts::ps1::analysis::callgraph::{self as C, BodyCallers, CallGraph};
use rustfinery::scripts::ps1::analysis::cfg::{build_control_flow_model_with, dispatch_for, ControlFlowModel};
use rustfinery::scripts::ps1::analysis::commands::{build_command_model, CommandModel};
use rustfinery::scripts::ps1::analysis::dispatch::CallSites;
use rustfinery::scripts::ps1::analysis::dominance::build_dominance;
use rustfinery::scripts::ps1::analysis::listing::{self as L, CommandSelection, Listed, NameNarrowing};
use rustfinery::scripts::ps1::analysis::world::{measure_world, TypeWorld};
use rustfinery::scripts::ps1::analysis::worldflow::{build_world_reach, WorldReach};
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::options::DeobfuscationOptions;
use rustfinery::scripts::ps1::parser::Parser;
use serde_json::{json, Value as Json};

fn parse(source: &str) -> Option<(Ps1Tree, NodeId)> {
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(1 << 20, 0);
    let root = Parser::new(source, &mut tree).parse();
    if tree.take_failure().is_some() {
        return None;
    }
    Some((tree, root?))
}

struct Index {
    nodes: Vec<NodeId>,
    ids: HashMap<NodeId, usize>,
}

impl Index {
    fn new(tree: &Ps1Tree, root: NodeId) -> Index {
        let nodes = tree.walk_in_order(root);
        let ids = nodes.iter().enumerate().map(|(k, &n)| (n, k)).collect();
        Index { nodes, ids }
    }

    fn id(&self, node: NodeId) -> i64 {
        self.ids.get(&node).map(|&k| k as i64).unwrap_or(-1)
    }

    fn list(&self, nodes: impl IntoIterator<Item = NodeId>) -> Json {
        json!(nodes.into_iter().map(|n| self.id(n)).collect::<Vec<_>>())
    }

    fn many(&self, nodes: impl IntoIterator<Item = NodeId>) -> Json {
        let mut found: Vec<i64> = nodes.into_iter().map(|n| self.id(n)).collect();
        found.sort();
        json!(found)
    }
}

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).expect("the vectors exist");
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Compares every row of `file` with what `compute` makes of it, on a thread with a large stack.
fn compare(file: &'static str, compute: fn(&Json) -> Option<Json>) {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let failures = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let rows = rows(file);
            let mut failures = 0;
            let mut skipped = 0;
            for row in &rows {
                if row.get("err").is_some() {
                    skipped += 1;
                    continue;
                }
                let Some(got) = compute(row) else {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!("--- {}: does not parse: {:?}", file, row["src"]);
                    }
                    continue;
                };
                if &got != row {
                    failures += 1;
                    if verbose || failures <= 5 {
                        let object = row.as_object().unwrap();
                        for (key, expected) in object {
                            if got.get(key) != Some(expected) {
                                eprintln!(
                                    "--- {} {:?} [{}]\n    expected {}\n    got      {}",
                                    file,
                                    row["src"],
                                    key,
                                    expected,
                                    got.get(key).unwrap_or(&Json::Null)
                                );
                            }
                        }
                    }
                }
            }
            eprintln!("{}: {} of {} rows fail ({} reference errors skipped)", file, failures, rows.len(), skipped);
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(failures, 0);
}

// ------------------------------------------------------------------------------------- the cache

/// The models of `Ps1ModelCache` these analyses read, built the way it builds them.
struct Models {
    graph: Rc<CallGraph>,
    reach: WorldReach,
    flow: Rc<ControlFlowModel>,
    dominance: Rc<DominatorModel<Ps1, ControlFlowModel>>,
    world: TypeWorld,
}

fn models(tree: &mut Ps1Tree, root: NodeId) -> Models {
    let measurement = measure_world(tree, root, None);
    let world = measurement.world.clone();
    let graph = Rc::new(C::build_call_graph(tree, root, &world, None));
    let cell: RefCell<Option<Rc<ControlFlowModel>>> = RefCell::new(None);
    let mut control_flow = |tree: &mut Ps1Tree| -> Rc<ControlFlowModel> {
        if let Some(found) = cell.borrow().as_ref() {
            return found.clone();
        }
        let held = graph.clone();
        let callers: Rc<dyn CallSites> = Rc::new(BodyCallers::new(root, Rc::new(move || held.clone())));
        let dispatch = Rc::new(dispatch_for(tree, root, Some(callers)));
        let flow = Rc::new(build_control_flow_model_with(tree, root, false, Some(dispatch)));
        *cell.borrow_mut() = Some(flow.clone());
        flow
    };
    let reach = build_world_reach(tree, &measurement, &mut control_flow, None);
    let flow = control_flow(tree);
    let dominance = Rc::new(build_dominance(flow.clone()));
    Models { graph, reach, flow, dominance, world }
}

fn command_model(tree: &mut Ps1Tree, root: NodeId) -> CommandModel<ControlFlowModel> {
    let m = models(tree, root);
    let shadowed = m.world.shadowed_names().clone();
    let blocks = Rc::new(build_block_model(root, shadowed.clone()));
    let functions: HashSet<String> = m.graph.defined_names().into_iter().collect();
    build_command_model(tree, root, m.flow.clone(), m.dominance.clone(), blocks, functions, shadowed)
}

// --------------------------------------------------------------------------------------- listing

const PATTERN_SETS: [&[&str]; 4] = [&["*"], &["get-*"], &["wr?te*", "zz*"], &["["]];

fn selection_row(s: Option<&CommandSelection>) -> Json {
    match s {
        None => Json::Null,
        Some(s) => json!([s.name, s.pattern, s.shaped, s.cmdlets_only]),
    }
}

fn narrowing_row(n: Option<&NameNarrowing>) -> Json {
    match n {
        None => Json::Null,
        Some(n) => json!([n.pattern, n.case_sensitive]),
    }
}

fn listed_row(listed: &Listed) -> Json {
    let mut names: Vec<&String> = listed.names.iter().collect();
    names.sort();
    json!([names, listed.patterns, listed.every])
}

/// `callgraph._narrowing_after`.
fn narrowing_after(tree: &Ps1Tree, command: NodeId) -> Option<NameNarrowing> {
    let element = tree.parent(command)?;
    if !matches!(tree.kind(element), Ps1::PipelineElement { .. }) {
        return None;
    }
    let Ps1::Pipeline { elements } = tree.kind(tree.parent(element)?) else {
        return None;
    };
    let position = elements.iter().position(|&e| e == element)?;
    if position + 1 >= elements.len() {
        return None;
    }
    L::name_narrowing(tree, elements[position + 1])
}

fn listing_row(row: &Json) -> Option<Json> {
    let Some(src) = row["src"].as_str() else {
        return Some(listing_pure_row(row));
    };
    let (mut tree, root) = parse(src)?;
    let m = models(&mut tree, root);
    let tree = &tree;
    let ix = Index::new(tree, root);
    let bits = |b: bool| if b { '1' } else { '0' };
    let mut nodes = Vec::new();
    for (k, &node) in ix.nodes.iter().enumerate() {
        let mut facts = serde_json::Map::new();
        if let Some(narrowing) = L::name_narrowing(tree, node) {
            facts.insert("narrow".into(), narrowing_row(Some(&narrowing)));
        }
        match tree.kind(node) {
            Ps1::CommandInvocation { .. } => {
                let selection = L::get_command_selection(tree, node);
                facts.insert("sel".into(), selection_row(selection.as_ref()));
                let after = narrowing_after(tree, node);
                if after.is_some() {
                    facts.insert("after".into(), narrowing_row(after.as_ref()));
                }
                facts.insert("fl".into(), listed_row(&L::functions_listed(selection.as_ref(), after.as_ref())));
                if let Some(selection) = &selection {
                    facts.insert(
                        "lc".into(),
                        json!([L::listed_command(selection, None), L::listed_command(selection, after.as_ref())]),
                    );
                    facts.insert("raise".into(), json!(L::lookup_may_raise(selection)));
                }
                let hold: String = PATTERN_SETS.iter().map(|ps| bits(L::command_listing_holds_at(tree, node, ps, &m.reach))).collect();
                facts.insert("hold".into(), json!(hold));
            }
            Ps1::InvokeMember { .. } => {
                if let Some(selection) = L::lookup_selection(tree, node) {
                    facts.insert("lookup".into(), selection_row(Some(&selection)));
                    facts.insert("lc".into(), json!(L::listed_command(&selection, None)));
                    facts.insert("fl".into(), listed_row(&L::functions_listed(Some(&selection), None)));
                }
            }
            Ps1::Pipeline { elements } => {
                let stages = &elements[..elements.len().saturating_sub(1)];
                if let Some(member) = L::member_selection(tree, stages, None) {
                    facts.insert("member".into(), json!([member.type_name, member.view.value()]));
                    if let Some(last) = elements.last().and_then(|&e| L::name_narrowing(tree, e)) {
                        facts.insert("lm".into(), json!(L::listed_member(&member, &last)));
                    }
                }
                facts.insert("mhold".into(), json!(L::member_listing_holds_at(tree, node, &m.reach)));
            }
            _ => {}
        }
        if !facts.is_empty() {
            nodes.push(json!([k, facts]));
        }
    }
    Some(json!({"src": src, "nodes": nodes}))
}

const NARROWINGS: [Option<(&str, bool)>; 7] =
    [None, Some(("Wr*", false)), Some(("W*", true)), Some(("*-Item", false)), Some(("get-*", true)), Some(("[", false)), Some(("*Host", false))];

fn narrowing_of(n: Option<(&str, bool)>) -> Option<NameNarrowing> {
    n.map(|(pattern, case_sensitive)| NameNarrowing { pattern: pattern.into(), case_sensitive })
}

fn listing_pure_row(row: &Json) -> Json {
    if let Some(sel) = row.get("sel") {
        let selection = CommandSelection {
            name: sel[0].as_str().map(str::to_string),
            pattern: sel[1].as_bool().unwrap(),
            shaped: sel[2].as_bool().unwrap(),
            cmdlets_only: sel[3].as_bool().unwrap(),
        };
        let results: Vec<Json> = NARROWINGS
            .iter()
            .map(|&n| {
                let narrowing = narrowing_of(n);
                json!([
                    L::listed_command(&selection, narrowing.as_ref()),
                    listed_row(&L::functions_listed(Some(&selection), narrowing.as_ref()))
                ])
            })
            .collect();
        return json!({"src": null, "sel": sel, "raise": L::lookup_may_raise(&selection), "results": results});
    }
    if row.get("fl_none").is_some() {
        let found: Vec<Json> = NARROWINGS.iter().map(|&n| listed_row(&L::functions_listed(None, narrowing_of(n).as_ref()))).collect();
        return json!({"src": null, "fl_none": found});
    }
    if let Some(variables) = row.get("variables") {
        let found: Vec<Json> = variables
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let pattern = entry[0].as_str().unwrap();
                json!([pattern, L::listed_variable(pattern)])
            })
            .collect();
        return json!({"src": null, "variables": found});
    }
    if row.get("holds").is_some() {
        let listed = Listed { names: ["f".to_string(), "get-x".to_string()].into_iter().collect(), patterns: vec!["g*".into(), "[".into()], every: false };
        let other = Listed::of_patterns(vec!["g*".into()]);
        let found: Vec<Json> = ["f", "g", "gx", "h", "get-x", ""].iter().map(|&key| json!([key, listed.holds(key), other.holds(key)])).collect();
        return json!({"src": null, "holds": found});
    }
    json!({"src": null, "unknown": true})
}

// ------------------------------------------------------------------------------------- callgraph

const FUNCTION_NAMES: [&str; 11] = ["f", "g", "h", "qzmr", "k", "item", "zzqfoo1", "Outer", "Inner", "top", "w"];

fn sorted_strings<I: IntoIterator<Item = S>, S: Into<String>>(items: I) -> Vec<String> {
    let mut found: Vec<String> = items.into_iter().map(Into::into).collect();
    found.sort();
    found
}

fn callgraph_row(row: &Json) -> Option<Json> {
    let src = row["src"].as_str()?;
    let world_name = row["world"].as_str().unwrap();
    let (mut tree, root) = parse(src)?;
    let trusted = DeobfuscationOptions { trust_eval: true, ..DeobfuscationOptions::default() };
    let (graph, dominance) = match world_name {
        "closed" => (C::build_call_graph(&tree, root, &TypeWorld::new(true, HashSet::new(), None, None), None), None),
        "measured" => {
            let world = measure_world(&tree, root, None).world;
            let graph = C::build_call_graph(&tree, root, &world, None);
            let m = models(&mut tree, root);
            (graph, Some(m.dominance))
        }
        _ => {
            let world = measure_world(&tree, root, Some(&trusted)).world;
            (C::build_call_graph(&tree, root, &world, Some(&trusted)), None)
        }
    };
    let tree = &tree;
    let ix = Index::new(tree, root);
    let mut names: Vec<String> = FUNCTION_NAMES.iter().map(|s| s.to_string()).collect();
    names.extend(graph.defined_names());
    names.extend(graph.called_names());
    let names: Vec<String> = sorted_strings(names.into_iter().collect::<HashSet<String>>());
    let blocks: Vec<Json> = ix
        .nodes
        .iter()
        .filter(|&&n| matches!(tree.kind(n), Ps1::ScriptBlock { .. }))
        .map(|&b| {
            let opt = |r: Option<Vec<NodeId>>| r.map(|r| ix.list(r)).unwrap_or(Json::Null);
            json!([ix.id(b), opt(graph.named_callers(tree, b)), opt(graph.sites_running(tree, b, false)), opt(graph.sites_running(tree, b, true))])
        })
        .collect();
    let (before, after) = match &dominance {
        Some(d) => {
            let after = C::calls_after_a_definition(tree, &graph, d);
            (json!(sorted_strings(C::names_used_before_defined(tree, &graph, d))), ix.many(after))
        }
        None => (Json::Null, Json::Null),
    };
    let bound: Vec<Json> = ix
        .nodes
        .iter()
        .enumerate()
        .filter_map(|(k, &n)| {
            let b = C::command_names_bound(tree, n);
            if b.is_empty() {
                None
            } else {
                Some(json!([k, b]))
            }
        })
        .collect();
    Some(json!({
        "src": src,
        "world": world_name,
        "defs": graph.defined_names().iter().map(|key| json!([key, ix.list(graph.definitions(key).iter().copied())])).collect::<Vec<_>>(),
        "kw": graph.keyword_definition_map().iter().map(|(key, v)| json!([key, ix.list(v.iter().copied())])).collect::<Vec<_>>(),
        "calls": graph.called_names().iter().map(|key| json!([key, graph.call_sites(key).iter().map(|s| json!([ix.id(s.invocation), s.caller])).collect::<Vec<_>>()])).collect::<Vec<_>>(),
        "unattributed": ix.list(graph.unattributed_sites().iter().copied()),
        "readable": graph.is_readable(),
        "exports": graph.exports_a_name(),
        "handed": listed_row(graph.handed_out()),
        "rebound": sorted_strings(graph.rebound().iter().cloned()),
        "names": names.iter().map(|n| json!([n, graph.hands_out(n), graph.rebinds(n)])).collect::<Vec<_>>(),
        "reachable": sorted_strings(graph.reachable_names()),
        "blocks": blocks,
        "run": ix.nodes.iter().enumerate().filter(|(_, &n)| graph.may_run_a_body(tree, n)).map(|(k, _)| k).collect::<Vec<_>>(),
        "before": before,
        "after": after,
        "bound": bound,
    }))
}

// ----------------------------------------------------------------------------------------- model

const NAMES: [&str; 8] = ["zzq", "zzw", "ls", "gci", "f", "Set-Alias", "GLOBAL:zzq", "a"];

fn definition_row(ix: &Index, d: &AliasDefinition) -> Json {
    json!([d.name, d.target, ix.id(d.node), d.refuse, d.wildcard, d.throws_if_bound])
}

fn model_row(row: &Json) -> Option<Json> {
    let src = row["src"].as_str()?;
    let (mut tree, root) = parse(src)?;
    let model = command_model(&mut tree, root);
    let tree = &tree;
    let ix = Index::new(tree, root);
    let mut nodes = Vec::new();
    for (k, &node) in ix.nodes.iter().enumerate() {
        if !matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
            continue;
        }
        let d = model.denotation(tree, node);
        let mut implicated: Vec<&AliasDefinition> = Vec::new();
        let held = model.implicated_definitions(tree, node);
        implicated.extend(held.iter());
        implicated.sort_by(|a, b| {
            (&a.name, &a.target, ix.id(a.node), a.refuse, a.wildcard, a.throws_if_bound).cmp(&(
                &b.name,
                &b.target,
                ix.id(b.node),
                b.refuse,
                b.wildcard,
                b.throws_if_bound,
            ))
        });
        nodes.push(json!([
            k,
            d.kind.name(),
            d.target,
            model.world_role(tree, node).name(),
            implicated.iter().map(|x| definition_row(&ix, x)).collect::<Vec<_>>(),
            ix.list(model.unread_alias_bindings_reaching(tree, node)),
        ]));
    }
    let every = model.every_alias_definition();
    let targets = model.alias_targets();
    let mut target_rows: Vec<(&String, &Option<String>)> = targets.iter().collect();
    target_rows.sort();
    let sites = model.error_state_read_sites(tree);
    Some(json!({
        "src": src,
        "nodes": nodes,
        "every": every.iter().map(|d| definition_row(&ix, d)).collect::<Vec<_>>(),
        "only": every.iter().map(|d| model.binding_only_definition(tree, d)).collect::<Vec<_>>(),
        "named": NAMES.iter().map(|n| json!([n, model.alias_definitions(n).iter().map(|d| definition_row(&ix, d)).collect::<Vec<_>>()])).collect::<Vec<_>>(),
        "targets": target_rows.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        "introspected": model.introspected_names(tree).map(|names| json!(sorted_strings(names.iter().cloned()))).unwrap_or(Json::Null),
        "success": model.reads_command_success(tree),
        "fdrive": sorted_strings(model.function_drive_reads(tree).iter().cloned()),
        "record": model.reads_the_error_record(tree),
        "sites": [ix.many(sites.persistent.iter().copied()), ix.many(sites.success.iter().copied())],
        "unread": ix.list(model.unread_alias_bindings().iter().copied()),
    }))
}

#[test]
fn listing() {
    compare("scripts_ps1_commands_listing.jsonl", listing_row);
}

#[test]
fn callgraph() {
    compare("scripts_ps1_commands_callgraph.jsonl", callgraph_row);
}

#[test]
fn model() {
    compare("scripts_ps1_commands_model.jsonl", model_row);
}
