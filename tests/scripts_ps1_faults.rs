//! A differential test of the PowerShell analyses `errorstate`, `faults` and `raising` against
//! the Python reference (`conformance/core/scripts_ps1_faults_*.jsonl`, written by
//! `conformance/tools/scripts_ps1_faults_vectors.py`). A node is named by its index in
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

use rustfinery::scripts::base::analysis::cfg::{CfgNode, ControlFlowGraph};
use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::analysis::blocks::build_block_model;
use rustfinery::scripts::ps1::analysis::callgraph::{self as C, BodyCallers, CallGraph};
use rustfinery::scripts::ps1::analysis::cfg::{build_control_flow_model_with, dispatch_for, ControlFlowModel};
use rustfinery::scripts::ps1::analysis::commands::build_command_model;
use rustfinery::scripts::ps1::analysis::dispatch::{member_of, CallSites, ErrorKind};
use rustfinery::scripts::ps1::analysis::dominance::build_dominance;
use rustfinery::scripts::ps1::analysis::errorstate::{build_error_state_reach, ErrorStateReach};
use rustfinery::scripts::ps1::analysis::faults::{build_fault_reach, FaultReach, Observer, RaiseVerdicts, SkipVerdicts, StepOverRegion};
use rustfinery::scripts::ps1::analysis::model::{build_semantic_model, NameSet};
use rustfinery::scripts::ps1::analysis::raising::{bound_default_may_throw, may_raise_where_spliced, statement_raise_kinds, RaiseModel};
use rustfinery::scripts::ps1::analysis::session::session_of;
use rustfinery::scripts::ps1::analysis::world::measure_world;
use rustfinery::scripts::ps1::analysis::worldflow::build_world_reach;
use rustfinery::scripts::ps1::ast::point_operands;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::parser::Parser;
use serde_json::{json, Map, Value as Json};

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
                        report(file, row, &got);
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

fn report(file: &str, row: &Json, got: &Json) {
    eprintln!("--- {} {:?}", file, row["src"]);
    let (Some(expected), Some(got)) = (row.as_object(), got.as_object()) else { return };
    for (key, value) in expected {
        let mine = got.get(key).unwrap_or(&Json::Null);
        if mine == value {
            continue;
        }
        match (value.as_array(), mine.as_array()) {
            (Some(a), Some(b)) if key == "nodes" || key == "sets" => {
                for k in 0..a.len().max(b.len()) {
                    let (x, y) = (a.get(k).unwrap_or(&Json::Null), b.get(k).unwrap_or(&Json::Null));
                    if x != y {
                        eprintln!("    [{}][{}]\n      expected {}\n      got      {}", key, k, x, y);
                    }
                }
            }
            _ => eprintln!("    [{}]\n      expected {}\n      got      {}", key, value, mine),
        }
    }
}

// ------------------------------------------------------------------------------------- the cache

/// The models of `Ps1ModelCache` these analyses read, built the way it builds them.
struct Models {
    faults: Rc<FaultReach>,
    alone: Rc<RaiseModel>,
    world: Rc<RaiseModel>,
    state: ErrorStateReach<ControlFlowModel>,
}

fn models(tree: &mut Ps1Tree, root: NodeId) -> Models {
    let measurement = measure_world(tree, root, None);
    let type_world = measurement.world.clone();
    let graph: Rc<CallGraph> = Rc::new(C::build_call_graph(tree, root, &type_world, None));
    let held = graph.clone();
    let calls: Rc<dyn Fn() -> Rc<CallGraph>> = Rc::new(move || held.clone());
    let callers: Rc<dyn CallSites> = Rc::new(BodyCallers::new(root, calls.clone()));
    let dispatch = Rc::new(dispatch_for(tree, root, Some(callers)));
    let cell: RefCell<Option<Rc<ControlFlowModel>>> = RefCell::new(None);
    let mut control_flow = |tree: &mut Ps1Tree| -> Rc<ControlFlowModel> {
        if let Some(found) = cell.borrow().as_ref() {
            return found.clone();
        }
        let flow = Rc::new(build_control_flow_model_with(tree, root, false, Some(dispatch.clone())));
        *cell.borrow_mut() = Some(flow.clone());
        flow
    };
    let reach = Rc::new(build_world_reach(tree, &measurement, &mut control_flow, None));
    let flow = control_flow(tree);
    let dominance = Rc::new(build_dominance(flow.clone()));
    let shadowed = type_world.shadowed_names().clone();
    let blocks = Rc::new(build_block_model(root, shadowed.clone()));
    let functions: HashSet<String> = graph.defined_names().into_iter().collect();
    let commands = Rc::new(build_command_model(tree, root, flow.clone(), dominance.clone(), blocks, functions, shadowed));
    let faults = Rc::new(build_fault_reach(tree, flow.clone(), calls.clone(), Some(dispatch.clone())));
    let defined = Rc::new(C::calls_after_a_definition(tree, &graph, &dominance));
    let semantic = build_semantic_model(tree, root);
    let defaults = session_of(tree, root).defaults;
    let doubted = |names: NameSet| if defaults { NameSet { every_name: true, names: names.names } } else { names };
    let removed = Rc::new(doubted(semantic.variables_removed()));
    let constrained = Rc::new(doubted(semantic.variables_constrained()));
    let raise_model = |tree: &Ps1Tree, world| {
        let commands = commands.clone();
        let defined = defined.clone();
        let removed = removed.clone();
        let constrained = constrained.clone();
        RaiseModel::new(
            tree,
            faults.clone(),
            world,
            calls.clone(),
            Rc::new(move || commands.clone()),
            Rc::new(move || defined.clone()),
            Rc::new(move || removed.clone()),
            Rc::new(move || constrained.clone()),
            flow.clone(),
            root,
        )
    };
    let alone = raise_model(tree, None);
    let world = raise_model(tree, Some(reach.clone()));
    let sites = commands.error_state_read_sites(tree);
    let state = build_error_state_reach(tree, &sites, flow.clone(), dominance.clone());
    Models { faults, alone, world, state }
}

const KINDS: [u8; 5] = [1, 2, 4, 8, 15];

fn bits(values: impl IntoIterator<Item = bool>) -> String {
    values.into_iter().map(|v| if v { '1' } else { '0' }).collect()
}

// ----------------------------------------------------------------------------------------- nodes

fn nodes_row(row: &Json) -> Option<Json> {
    let src = row["src"].as_str()?;
    let (mut tree, root) = parse(src)?;
    let m = models(&mut tree, root);
    let tree = &tree;
    let ix = Index::new(tree, root);
    let faults = &m.faults;
    let flow = faults.control_flow().clone();
    let world: Rc<dyn RaiseVerdicts> = m.world.clone();
    let mut past_memo: HashMap<NodeId, f64> = HashMap::new();
    let mut out_memo: HashMap<NodeId, bool> = HashMap::new();
    let raises = |tree: &Ps1Tree, node: NodeId| m.world.kinds(tree, node);
    let mut nodes = Vec::new();
    for (k, &node) in ix.nodes.iter().enumerate() {
        let mut facts = Map::new();
        let placed = flow.node_of(node).is_some();
        let member = member_of(tree, node) == Some(node);
        let kind = tree.kind(node);
        if placed {
            facts.insert("p".into(), json!(1));
            facts.insert("obs".into(), json!(bits(KINDS.iter().map(|&x| faults.observed_at(tree, node, ErrorKind(x))))));
            facts.insert("esc".into(), json!(bits(KINDS.iter().map(|&x| faults.escapes_the_body(tree, node, ErrorKind(x))))));
            facts.insert("land".into(), json!(bits(KINDS.iter().map(|&x| faults.lands_past_a_live_tail(tree, node, ErrorKind(x))))));
            facts.insert("trap".into(), json!(bits(KINDS.iter().map(|&x| faults.escapes_a_trap_body(tree, node, ErrorKind(x))))));
            facts.insert("ka".into(), json!(m.alone.kinds(tree, node).value()));
            facts.insert("kw".into(), json!(m.world.kinds(tree, node).value()));
            facts.insert("pr".into(), json!(m.state.persistent_read_observed_after(tree, node)));
            let skipped = matches!(kind, Ps1::CatchClause { .. } | Ps1::TrapStatement { .. } | Ps1::Block { .. });
            if let Some(operands) = point_operands(tree, node).filter(|_| !skipped) {
                let mut ops = Vec::new();
                for operand in operands {
                    let (bodies, unknown) = m.world.bodies_consulted(tree, operand);
                    ops.push(json!([
                        ix.id(operand),
                        m.alone.cannot_fault(tree, operand, node),
                        m.world.cannot_fault(tree, operand, node),
                        m.world.handed_back(tree, operand).value(),
                        m.world.raises_only_what_its_bodies_hand_back(tree, operand),
                        ix.many(bodies.iter().copied()),
                        unknown,
                        faults.error_is_terminating(tree, operand),
                    ]));
                }
                facts.insert("ops".into(), json!(ops));
            }
        }
        if member {
            facts.insert("m".into(), json!(1));
            facts.insert("sa".into(), json!(statement_raise_kinds(tree, node, node, &m.alone).value()));
            facts.insert("sw".into(), json!(statement_raise_kinds(tree, node, node, &m.world).value()));
            facts.insert("spl".into(), json!(may_raise_where_spliced(tree, node)));
            facts.insert("nr".into(), json!(faults.never_runs(tree, node, &world)));
            facts.insert("rp".into(), json!(faults.raises_past(tree, node, &raises, &mut past_memo)));
            facts.insert("ro".into(), json!(faults.raises_out_of_the_body(tree, node, &raises, &mut out_memo)));
            facts.insert("swo".into(), json!(m.state.success_flag_write_observed(tree, node)));
            facts.insert("term".into(), json!(faults.error_is_terminating(tree, node)));
        }
        if placed || member || matches!(kind, Ps1::Variable { .. }) {
            if let Some(flag) = m.state.success_flag_at(tree, node) {
                facts.insert("sf".into(), json!(flag));
            }
        }
        if matches!(kind, Ps1::ScriptBlock { .. }) {
            facts.insert("rec".into(), json!(m.world.is_recursive(tree, node)));
            facts.insert("bwf".into(), json!(m.world.binds_without_fault(tree, node)));
        }
        if matches!(kind, Ps1::ParameterDeclaration { .. }) {
            facts.insert("bdt".into(), json!(bound_default_may_throw(tree, node)));
        }
        if !facts.is_empty() {
            facts.insert("k".into(), json!(k));
            nodes.push(Json::Object(facts));
        }
    }
    Some(json!({
        "src": src,
        "strict": faults.strict_mode_may_be_in_force(tree),
        "strict2": faults.strict_mode_v2_may_be_in_force(tree),
        "nodes": nodes,
    }))
}

#[test]
fn faults_nodes() {
    compare("scripts_ps1_faults_nodes.jsonl", nodes_row);
}

// ----------------------------------------------------------------------------------------- traps

/// The three fixed readers that stand in for the effect layer's `SkipVerdicts`.
struct Skips(u8);

impl SkipVerdicts for Skips {
    fn observers(&self, _tree: &Ps1Tree, graph: &Rc<ControlFlowGraph>, regions: &[Rc<StepOverRegion>]) -> Vec<Observer> {
        let mode = self.0;
        regions
            .iter()
            .map(|_| -> Observer {
                let graph = graph.clone();
                match mode {
                    0 => Rc::new(|_: &Ps1Tree, _: CfgNode| false),
                    1 => Rc::new(|_: &Ps1Tree, _: CfgNode| true),
                    _ => Rc::new(move |tree: &Ps1Tree, node: CfgNode| {
                        graph.element(node).is_some_and(|e| !matches!(tree.kind(e), Ps1::TrapStatement { .. }))
                    }),
                }
            })
            .collect()
    }
}

fn guarded(result: Result<bool, &'static str>) -> Json {
    match result {
        Ok(value) => json!(value),
        Err(_) => json!("ValueError"),
    }
}

fn traps_row(row: &Json) -> Option<Json> {
    let src = row["src"].as_str()?;
    let (mut tree, root) = parse(src)?;
    let order = tree.walk_in_order(root);
    let traps: Vec<NodeId> = order.iter().copied().filter(|&n| matches!(tree.kind(n), Ps1::TrapStatement { .. })).collect();
    if traps.is_empty() {
        return Some(Json::Null);
    }
    let m = models(&mut tree, root);
    let tree = &tree;
    let ix = Index::new(tree, root);
    let faults = &m.faults;
    let world: Rc<dyn RaiseVerdicts> = m.world.clone();
    let alone: Rc<dyn RaiseVerdicts> = m.alone.clone();
    let mut groups: indexmap::IndexMap<Option<NodeId>, Vec<NodeId>> = indexmap::IndexMap::new();
    for &trap in &traps {
        groups.entry(tree.parent(trap)).or_default().push(trap);
    }
    let body_of = |owner: Option<NodeId>| -> Vec<NodeId> {
        owner.and_then(|o| tree.kind(o).body_list().map(|b| b.to_vec())).unwrap_or_default()
    };
    let readers: Vec<Rc<dyn SkipVerdicts>> = (0..3u8).map(|mode| Rc::new(Skips(mode)) as Rc<dyn SkipVerdicts>).collect();
    let mut sets = Vec::new();
    for group in groups.values() {
        let mut row = Map::new();
        row.insert("traps".into(), json!(group.iter().map(|&t| ix.id(t)).collect::<Vec<_>>()));
        for (name, raises) in [("w", &world), ("a", &alone)] {
            for mode in 0..3u8 {
                let skips = readers[mode as usize].clone();
                let removable = faults.removable_traps(tree, group, raises, &skips);
                row.insert(format!("rm{}{}", name, mode), json!(removable.iter().map(|&t| ix.id(t)).collect::<Vec<_>>()));
                row.insert(format!("ob{}{}", name, mode), guarded(faults.removing_traps_is_observed(tree, group, raises, &skips)));
                let ones: Vec<Json> = group.iter().map(|&t| guarded(faults.removing_traps_is_observed(tree, &[t], raises, &skips))).collect();
                row.insert(format!("one{}{}", name, mode), json!(ones));
            }
        }
        let statements = body_of(tree.parent(group[0]));
        let (waiting, withheld) = faults.edits_that_wait(tree, &[group.clone()], &[statements.clone()], &world);
        let mut waiting: Vec<usize> = waiting.into_iter().collect();
        waiting.sort();
        row.insert("wait".into(), json!(waiting));
        row.insert("held".into(), ix.many(statements.iter().copied().filter(|s| withheld.contains(s))));
        sets.push(Json::Object(row));
    }
    let deleted: Vec<Vec<NodeId>> = groups.values().cloned().collect();
    let touched: Vec<Vec<NodeId>> = deleted.iter().map(|g| body_of(tree.parent(g[0]))).collect();
    let (waiting, withheld) = faults.edits_that_wait(tree, &deleted, &touched, &world);
    let mut waiting: Vec<usize> = waiting.into_iter().collect();
    waiting.sort();
    let mut held: Vec<i64> = touched.iter().flatten().copied().filter(|s| withheld.contains(s)).map(|s| ix.id(s)).collect();
    held.sort();
    held.dedup();
    Some(json!({"src": src, "sets": sets, "wait": waiting, "held": held}))
}

#[test]
fn faults_traps() {
    compare("scripts_ps1_faults_traps.jsonl", traps_row);
}
