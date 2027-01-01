//! Differential tests of `src/scripts/base` against the Python reference, replaying what
//! `conformance/tools/scripts_base_vectors.py` recorded:
//!
//! - `conformance/core/scripts_base_cfgtoy.jsonl` (second section of the generator): the analysis
//!   package `base::analysis` (cfg, components, cycles, dominance, liveness, reaching) over the
//!   programs of a toy language and over plain digraphs;
//! - `conformance/core/scripts_base.jsonl` (first section): `base::modelcache` and
//!   `base::unitpass`, driven through toy caches and toy unit passes.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(any(
    feature = "scripting-vba",
    feature = "scripting-php",
    feature = "scripting-au3",
    feature = "scripting-ps1",
    feature = "scripting-js",
    feature = "formats-office"
))]

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use indexmap::IndexSet;
use rustfinery::scripts::base::analysis::cfg as acfg;
use rustfinery::scripts::base::analysis::{
    immediate_dominators, nodes_on_a_cycle, solve_liveness, strongly_connected_components, ArmFlow, BuilderState, CfgBuilder, CfgNode, Condensation,
    ControlFlowGraph, ControlFlowModel, CycleModel, DominatorModel, Flow, Graphs, Projection, ReachabilityQuery,
};
use rustfinery::scripts::base::{NodeId, Tree};
use serde_json::{json, Value as Json};

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|_| panic!("the vectors {} exist", path.display()));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn verbose() -> bool {
    std::env::var("RF_VERBOSE").is_ok()
}

// ==============================================================================================
// The analysis package
// ==============================================================================================

rustfinery::script_nodes! {
    pub enum GK {
        G = "G" {
            op: String,
            name: String,
            #[child] a: Option<NodeId>,
            #[child] b: Option<NodeId>,
            #[child] c: Option<NodeId>,
            #[child] d: Option<NodeId>,
            #[child] body: Vec<NodeId>,
            #[child] more: Vec<NodeId>,
        },
    }
}

#[derive(Clone)]
struct GView {
    op: String,
    name: String,
    a: Option<NodeId>,
    b: Option<NodeId>,
    c: Option<NodeId>,
    d: Option<NodeId>,
    body: Vec<NodeId>,
    more: Vec<NodeId>,
}

fn view(tree: &Tree<GK>, node: NodeId) -> GView {
    let GK::G { op, name, a, b, c, d, body, more } = tree.kind(node);
    GView { op: op.clone(), name: name.clone(), a: *a, b: *b, c: *c, d: *d, body: body.clone(), more: more.clone() }
}

struct GToy {
    tree: Tree<GK>,
    nodes: Vec<NodeId>,
    labels: HashMap<NodeId, usize>,
    root: NodeId,
}

fn make_g(tree: &mut Tree<GK>, spec: &Json, slots: &mut Vec<Option<NodeId>>) -> NodeId {
    let label = slots.len();
    slots.push(None);
    let spec = spec.as_array().unwrap();
    let mut parts = Vec::new();
    for part in &spec[2..6] {
        parts.push(if part.is_null() { None } else { Some(make_g(tree, part, slots)) });
    }
    let body: Vec<NodeId> = spec[6].as_array().unwrap().iter().map(|p| make_g(tree, p, slots)).collect();
    let more: Vec<NodeId> = spec[7].as_array().unwrap().iter().map(|p| make_g(tree, p, slots)).collect();
    let node = tree.add(GK::G {
        op: spec[0].as_str().unwrap().into(),
        name: spec[1].as_str().unwrap().into(),
        a: parts[0],
        b: parts[1],
        c: parts[2],
        d: parts[3],
        body,
        more,
    });
    slots[label] = Some(node);
    node
}

impl GToy {
    fn new(spec: &Json) -> GToy {
        let mut tree = Tree::new();
        let mut slots: Vec<Option<NodeId>> = Vec::new();
        let root = make_g(&mut tree, spec, &mut slots);
        let nodes: Vec<NodeId> = slots.into_iter().map(|n| n.unwrap()).collect();
        let labels = nodes.iter().enumerate().map(|(k, n)| (*n, k)).collect();
        GToy { tree, nodes, labels, root }
    }

    fn label(&self, node: Option<NodeId>) -> Json {
        match node {
            Some(node) => json!(self.labels[&node]),
            None => Json::Null,
        }
    }
}

struct ToyBuilder {
    st: BuilderState,
}

impl ToyBuilder {
    fn trap(&mut self, tree: &mut Tree<GK>, s: NodeId, v: &GView, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let exits = self.trap_inner(tree, s, v, frontier);
        tree.leave(1);
        exits
    }

    fn trap_inner(&mut self, tree: &mut Tree<GK>, s: NodeId, v: &GView, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        let entry = self.detached_node(tree, s);
        let start = self.st.cfg.nodes().len();
        let handler_exits = self.sequence(tree, &v.more, vec![entry]);
        let mut handling = vec![entry];
        handling.extend_from_slice(&self.st.cfg.nodes()[start..]);
        self.st.handlers.push(entry);
        let exits = if v.name.contains('r') {
            self.mark_hub_bound(tree, &handling);
            self.with_resumption(tree, &handler_exits, |this, tree| {
                let mut frontier = frontier;
                for &statement in &v.body {
                    let built = this.member(tree, statement, frontier);
                    frontier = this.resume_past(tree, built);
                }
                frontier
            })
        } else {
            let mut exits = self.sequence(tree, &v.body, frontier);
            exits.extend(handler_exits);
            exits
        };
        self.st.handlers.pop();
        exits
    }
}

impl CfgBuilder<GK> for ToyBuilder {
    fn state(&mut self) -> &mut BuilderState {
        &mut self.st
    }

    fn state_ref(&self) -> &BuilderState {
        &self.st
    }

    fn body_blocks(&mut self, tree: &mut Tree<GK>, owner: NodeId) -> Vec<Vec<NodeId>> {
        let _ = tree.probe(1);
        vec![view(tree, owner).body]
    }

    fn offers(&mut self, tree: &mut Tree<GK>, element: NodeId, _target: CfgNode) -> bool {
        let _ = tree.probe(1);
        !view(tree, element).name.starts_with('q')
    }

    fn statement(&mut self, tree: &mut Tree<GK>, s: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let v = view(tree, s);
        let op = v.op.as_str();
        if matches!(op, "while" | "do" | "for" | "forin") && !v.name.is_empty() {
            let labels: Vec<Option<&str>> = v.name.split(',').map(Some).collect();
            self.park_label(tree, &labels);
        }
        let exits = match op {
            "block" => self.sequence(tree, &v.body, frontier),
            "if" => {
                let arms: Vec<Option<NodeId>> = if v.c.is_none() { vec![v.b] } else { vec![v.b, v.c] };
                self.branch_on(tree, s, &arms, frontier, v.c.is_some())
            }
            "while" => self.loop_head_tested(tree, s, v.b, frontier),
            "do" => self.loop_tail_tested(tree, s, v.b, frontier),
            "for" => self.loop_counted(tree, v.a, v.b, v.c, v.d, frontier),
            "forin" => self.loop_over(tree, s, v.a, v.b, v.c, frontier),
            "chain" => {
                let clauses: Vec<(NodeId, Option<NodeId>)> = v
                    .body
                    .iter()
                    .map(|&clause| {
                        let c = view(tree, clause);
                        (c.a.unwrap(), c.b)
                    })
                    .collect();
                self.branch_chain(tree, &clauses, v.c, frontier)
            }
            "switch" => {
                let arms: Vec<Vec<NodeId>> = v.body.iter().map(|&arm| view(tree, arm).body).collect();
                let flow = match &v.name[..1] {
                    "E" => ArmFlow::Exclusive,
                    "S" => ArmFlow::Sequential,
                    _ => ArmFlow::Cumulative,
                };
                self.dispatch(tree, s, &arms, frontier, flow, v.name.contains('x'), v.name.contains('i'))
            }
            "try" => {
                let handlers: Vec<(NodeId, Option<NodeId>)> = v.body.iter().map(|&h| (h, view(tree, h).a)).collect();
                let final_body = v.b.map(|f| view(tree, f).body).unwrap_or_default();
                self.guarded(tree, v.a, &handlers, v.b, &final_body, frontier, v.name.contains('e'))
            }
            "label" | "labelb" => {
                let labels: Vec<&str> = v.name.split(',').collect();
                self.labelled(tree, &labels, v.a, frontier, op == "labelb")
            }
            "break" => self.jump_out(tree, s, if v.name.is_empty() { None } else { Some(&v.name) }, frontier),
            "continue" => self.jump_back(tree, s, if v.name.is_empty() { None } else { Some(&v.name) }, frontier),
            "return" => self.terminate(tree, s, frontier, false),
            "throw" => self.terminate(tree, s, frontier, true),
            "trap" => self.trap(tree, s, &v, frontier),
            _ => self.opaque(tree, s, frontier),
        };
        tree.leave(1);
        exits
    }
}

fn build_one(tree: &mut Tree<GK>, owner: NodeId) -> ControlFlowGraph {
    let mut builder = ToyBuilder { st: BuilderState::new(owner) };
    builder.build(tree)
}

fn toy_graphs(toy: &mut GToy) -> Graphs {
    let root = toy.root;
    acfg::build_control_flow(&mut toy.tree, root, build_one, |tree, node| view(tree, node).op == "func")
}

fn toy_apart() -> acfg::Apart<GK> {
    Rc::new(|tree: &Tree<GK>, holder: NodeId, part: NodeId| {
        let h = view(tree, holder);
        h.op == "func" && Some(part) != h.a
    })
}

fn proj(name: &Json) -> Projection {
    match name.as_str().unwrap() {
        "may" => Projection::May,
        _ => Projection::Forward,
    }
}

fn proj_name(p: Projection) -> &'static str {
    match p {
        Projection::May => "may",
        Projection::Forward => "forward",
    }
}

struct Positions {
    of: HashMap<CfgNode, usize>,
    nodes: Vec<CfgNode>,
}

impl Positions {
    fn new(graph: &ControlFlowGraph) -> Positions {
        Positions { of: graph.nodes().iter().enumerate().map(|(k, n)| (*n, k)).collect(), nodes: graph.nodes().to_vec() }
    }

    fn sorted<'a>(&self, set: impl IntoIterator<Item = &'a CfgNode>) -> Json {
        let mut list: Vec<usize> = set.into_iter().map(|n| self.of[n]).collect();
        list.sort();
        json!(list)
    }

    fn list(&self, nodes: &[CfgNode]) -> Json {
        json!(nodes.iter().map(|n| self.of[n]).collect::<Vec<_>>())
    }

    fn pick(&self, positions: &Json) -> Vec<CfgNode> {
        positions.as_array().unwrap().iter().map(|k| self.nodes[k.as_u64().unwrap() as usize]).collect()
    }

    fn at(&self, k: &Json) -> CfgNode {
        self.nodes[k.as_u64().unwrap() as usize]
    }
}

fn dump_graph(toy: &GToy, graph: &ControlFlowGraph) -> Json {
    let p = Positions::new(graph);
    let nodes: Vec<Json> =
        graph.nodes().iter().map(|&n| json!([toy.label(graph.element(n)), graph.is_resumption_hub(n) as u8, graph.is_hub_bound(n) as u8])).collect();
    let succ: Vec<Json> = graph.nodes().iter().map(|&n| p.list(graph.successors(n))).collect();
    let pred: Vec<Json> = graph.nodes().iter().map(|&n| p.list(graph.predecessors(n))).collect();
    let mut kinds: Vec<(usize, usize, u8)> = Vec::new();
    for &s in graph.nodes() {
        for &t in graph.successors(s) {
            let kind = graph.edge_kind(s, t);
            if kind != acfg::CfgEdge::NORMAL {
                kinds.push((p.of[&s], p.of[&t], kind.bits()));
            }
        }
    }
    kinds.sort();
    kinds.dedup();
    let mut completions = Vec::new();
    let mut spans = Vec::new();
    let mut node_of = Vec::new();
    for (k, &element) in toy.nodes.iter().enumerate() {
        if let Some(node) = graph.node_of(element) {
            node_of.push((k, p.of[&node]));
        }
    }
    node_of.sort();
    // The order of completions and spans is the order of the statements' insertion, which the
    // graph keeps; recover it from the labels the reference listed is not possible, so walk all
    // statements and sort by the reference order below.
    for (k, &element) in toy.nodes.iter().enumerate() {
        if let Some(ends) = graph.completion_of(element) {
            completions.push((k, json!([k, p.list(ends)])));
        }
        if let Some(span) = graph.span_of(element) {
            spans.push((k, json!([k, span.start, span.end])));
        }
    }
    let hub_bound: Vec<usize> = {
        let mut list: Vec<usize> = graph.hub_bound().iter().map(|n| p.of[n]).collect();
        list.sort();
        list
    };
    json!({
        "nodes": nodes, "succ": succ, "pred": pred,
        "kinds": kinds.iter().map(|(s, t, k)| json!([s, t, k])).collect::<Vec<_>>(),
        "completions": completions.into_iter().map(|x| x.1).collect::<Vec<_>>(),
        "spans": spans.into_iter().map(|x| x.1).collect::<Vec<_>>(),
        "node_of": node_of.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
        "resuming": graph.carries_resumption(),
        "hub_bound": hub_bound,
    })
}

/// Sorts the `completions` and `spans` lists of a dumped graph by the order the reference lists
/// them in (the insertion order of statements), taken from the expected record.
fn align_order(expected: &Json, got: &mut Json) {
    for key in ["completions", "spans"] {
        let order: Vec<u64> = expected[key].as_array().unwrap().iter().map(|e| e[0].as_u64().unwrap()).collect();
        let mut items = got[key].as_array().unwrap().clone();
        items.sort_by_key(|e| order.iter().position(|&k| k == e[0].as_u64().unwrap()).unwrap_or(usize::MAX));
        got[key] = Json::Array(items);
    }
}

fn compare(name: &str, what: &str, expected: &Json, got: &Json, failures: &mut usize) {
    if expected != got {
        *failures += 1;
        if verbose() || *failures <= 8 {
            eprintln!("--- {}: {}\n    expected {}\n    got      {}", name, what, expected, got);
        }
    }
}

fn replay_analysis(row: &Json, failures: &mut usize, checked: &mut usize) {
    let name = row["name"].as_str().unwrap();
    let mut toy = GToy::new(&row["tree"]);
    let graphs = toy_graphs(&mut toy);
    assert!(!toy.tree.failed());
    let model = Rc::new(ControlFlowModel::new(graphs.clone(), toy_apart(), None));
    let dominators = Rc::new(DominatorModel::new(model.clone()));
    let by_owner: HashMap<u64, Rc<ControlFlowGraph>> = graphs.iter().map(|(owner, g)| (toy.labels[owner] as u64, g.clone())).collect();
    let graph_of = |q: &Json| by_owner[&q.as_u64().unwrap()].clone();
    for entry in row["q"].as_array().unwrap() {
        let e = entry.as_array().unwrap();
        let what = e[0].as_str().unwrap();
        *checked += 1;
        let got: Json = match what {
            "owners" => json!(["owners", graphs.keys().map(|o| toy.labels[o]).collect::<Vec<_>>()]),
            "graph" => {
                let graph = graph_of(&e[1]);
                let mut dumped = dump_graph(&toy, &graph);
                align_order(&e[2], &mut dumped);
                json!(["graph", e[1], dumped])
            }
            "reached" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                json!(["reached", e[1], e[2], p.sorted(dominators.reached_from_entry(&graph, proj(&e[2])).iter())])
            }
            "cond" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let c = graph.condensation(proj(&e[2]));
                let n = c.components.len();
                json!(["cond", e[1], e[2], {
                    "components": c.components.iter().map(|comp| p.list(comp)).collect::<Vec<_>>(),
                    "down": (0..n).map(|k| c.downstream(k).to_vec()).collect::<Vec<_>>(),
                    "up": (0..n).map(|k| c.upstream(k).to_vec()).collect::<Vec<_>>(),
                    "looped": (0..n).map(|k| c.looped(k)).collect::<Vec<_>>(),
                    "sizes": (0..n).map(|k| c.size_up_to(k)).collect::<Vec<_>>(),
                }])
            }
            "flood" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let result = acfg::flood(&graph, p.pick(&e[2]), e[3].as_bool().unwrap(), proj(&e[4]));
                json!(["flood", e[1], e[2], e[3], e[4], p.sorted(result.iter())])
            }
            "readings" => {
                let graph = graph_of(&e[1]);
                let all: Vec<Json> = graph
                    .nodes()
                    .iter()
                    .map(|&n| {
                        let mut row = Vec::new();
                        for f in [true, false] {
                            for pr in [Projection::May, Projection::Forward] {
                                row.push(json!(proj_name(acfg::walk_reading(&graph, n, f, pr))));
                            }
                        }
                        json!(row)
                    })
                    .collect();
                json!(["readings", e[1], all])
            }
            "normal_reach" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let result = acfg::normal_reach(&graph, p.pick(&e[2]), p.pick(&e[3]));
                json!(["normal_reach", e[1], e[2], e[3], p.sorted(result.iter())])
            }
            "plain" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let all: Vec<Json> = graph
                    .nodes()
                    .iter()
                    .map(|&n| json!([p.list(&acfg::plain_successors(&graph, n)), p.list(&acfg::plain_predecessors(&graph, n))]))
                    .collect();
                json!(["plain", e[1], all])
            }
            "exit_reach" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let all: Vec<Json> = graph
                    .nodes()
                    .iter()
                    .map(|&n| {
                        let (a, b) = graph.exit_reach(n);
                        json!([p.sorted(a.iter()), p.sorted(b.iter())])
                    })
                    .collect();
                json!(["exit_reach", e[1], all])
            }
            "edges" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let all: Vec<Json> = e[2]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|pair| {
                        let (s, t) = (p.at(&pair[0]), p.at(&pair[1]));
                        json!([
                            pair[0],
                            pair[1],
                            graph.completes_into(s, t),
                            graph.is_exceptional(s, t),
                            graph.raise_taken(s, t),
                            graph.edge_kind(s, t).bits()
                        ])
                    })
                    .collect();
                json!(["edges", e[1], all])
            }
            "labels" | "forward_labels" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let labelled: Vec<(String, Vec<CfgNode>)> =
                    e[2].as_array().unwrap().iter().map(|pair| (pair[0].as_str().unwrap().to_string(), p.pick(&pair[1]))).collect();
                let (reach, names): (_, &[&str]) = if what == "labels" {
                    (acfg::flood_labels(&graph, &labelled, e[3].as_bool().unwrap(), proj(&e[4])), &["A", "B", "C", "D", "Z"])
                } else {
                    (acfg::reachable_forward_labels(&graph, &labelled).unwrap(), &["A", "B", "C", "D"])
                };
                let result: Vec<Vec<usize>> =
                    names.iter().map(|label| (0..p.nodes.len()).filter(|&k| reach.reaches(&label.to_string(), p.nodes[k])).collect()).collect();
                if what == "labels" {
                    json!(["labels", e[1], e[2], e[3], e[4], result])
                } else {
                    json!(["forward_labels", e[1], e[2], result])
                }
            }
            "forward_from_any" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let result = acfg::reachable_forward_from_any(&graph, p.pick(&e[2])).unwrap();
                json!(["forward_from_any", e[1], e[2], p.sorted(result.iter())])
            }
            "dom" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let tree = dominators.tree_of(&graph, proj(&e[2]));
                let idom: Vec<Json> = tree.idom.iter().map(|(n, d)| json!([p.of[n], p.of[d]])).collect();
                let intervals: Vec<Json> =
                    graph.nodes().iter().map(|&n| tree.interval(n).map(|(a, b)| json!([a, b])).unwrap_or(Json::Null)).collect();
                json!(["dom", e[1], e[2], idom, intervals])
            }
            "dominates_node" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let all: Vec<Json> = e[3]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|pair| json!([pair[0], pair[1], dominators.dominates_node(&graph, p.at(&pair[0]), p.at(&pair[1]), proj(&e[2]))]))
                    .collect();
                json!(["dominates_node", e[1], e[2], all])
            }
            "postdom" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let (idom, order) = immediate_dominators(graph.exit, |&v| graph.predecessors(v).to_vec(), |&v| graph.successors(v).to_vec());
                json!(["postdom", e[1], idom.iter().map(|(v, d)| json!([p.of[v], p.of[d]])).collect::<Vec<_>>(), p.list(&order)])
            }
            "cycle" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                json!(["cycle", e[1], p.sorted(nodes_on_a_cycle(&graph).iter())])
            }
            "liveness" => {
                let graph = graph_of(&e[1]);
                let tree = &toy.tree;
                let (live_in, live_out) = solve_liveness(&graph, |g, node| {
                    let mut uses = IndexSet::new();
                    let mut defs = IndexSet::new();
                    if let Some(element) = g.element(node) {
                        let name = view(tree, element).name;
                        if let Some((u, d)) = name.trim_start_matches('q').split_once('/') {
                            uses.extend(u.chars());
                            defs.extend(d.chars());
                        }
                    }
                    (uses, defs)
                });
                let sorted = |set: &IndexSet<char>| {
                    let mut list: Vec<String> = set.iter().map(|c| c.to_string()).collect();
                    list.sort();
                    json!(list)
                };
                json!([
                    "liveness",
                    e[1],
                    graph.nodes().iter().map(|n| sorted(&live_in[n])).collect::<Vec<_>>(),
                    graph.nodes().iter().map(|n| sorted(&live_out[n])).collect::<Vec<_>>()
                ])
            }
            "builder_of" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let chosen: Vec<NodeId> = e[2].as_array().unwrap().iter().map(|k| toy.nodes[k.as_u64().unwrap() as usize]).collect();
                let result = match graph.builder_of(chosen) {
                    None => Json::Null,
                    Some(test) => json!((0..p.nodes.len()).filter(|&k| test.holds(p.nodes[k])).collect::<Vec<_>>()),
                };
                json!(["builder_of", e[1], e[2], result])
            }
            "completion" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let s = toy.nodes[e[2].as_u64().unwrap() as usize];
                json!([
                    "completion",
                    e[1],
                    e[2],
                    graph.completion_of(s).map(|x| p.list(x)).unwrap_or(Json::Null),
                    graph.built_for(s).map(|x| p.list(x)).unwrap_or(Json::Null)
                ])
            }
            "reaching" => {
                let graph = graph_of(&e[1]);
                let p = Positions::new(&graph);
                let mut query = ReachabilityQuery::new(dominators.clone(), proj(&e[2]));
                let mut ops = Vec::new();
                for op in e[3].as_array().unwrap() {
                    let kind = op[0].as_str().unwrap();
                    if kind == "between" {
                        let excl = if op[4].is_null() { None } else { Some(p.at(&op[4])) };
                        let r = query.any_between(&graph, p.at(&op[1]), p.at(&op[2]), p.pick(&op[3]), excl);
                        ops.push(json!(["between", op[1], op[2], op[3], op[4], r]));
                        continue;
                    }
                    let use_ = p.at(&op[1]);
                    let defs: Vec<(String, CfgNode)> =
                        op[2].as_array().unwrap().iter().map(|d| (d[0].as_str().unwrap().to_string(), p.at(&d[1]))).collect();
                    let kills = p.pick(&op[3]);
                    let r = match kind {
                        "def" => json!(query.reaching_definition(&graph, use_, &defs, kills)),
                        "defs" => json!(query.reaching_definitions(&graph, use_, &defs, kills)),
                        _ => {
                            let order = query.order(&graph, &defs);
                            let mut order = order.borrow_mut();
                            json!(order.reaching(&mut query, &graph, use_, kills, true))
                        }
                    };
                    ops.push(json!([kind, op[1], op[2], op[3], r]));
                }
                json!(["reaching", e[1], e[2], ops])
            }
            "locate" => {
                let element = toy.nodes[e[1].as_u64().unwrap() as usize];
                let located =
                    model.locate(&toy.tree, element).map(|(g, n)| json!([toy.labels[&g.owner], Positions::new(&g).of[&n]])).unwrap_or(Json::Null);
                let node_of = model
                    .node_of(element)
                    .map(|n| {
                        let g = model.graph_of_node(n).unwrap();
                        json!(Positions::new(&g).of[&n])
                    })
                    .unwrap_or(Json::Null);
                let around = model.graph_around(&toy.tree, element).map(|g| json!(toy.labels[&g.owner])).unwrap_or(Json::Null);
                json!(["locate", e[1], located, node_of, around, model.built_from(element)])
            }
            "dominates" => {
                let (a, b) = (toy.nodes[e[1].as_u64().unwrap() as usize], toy.nodes[e[2].as_u64().unwrap() as usize]);
                json!(["dominates", e[1], e[2], dominators.dominates(&toy.tree, a, b), dominators.strictly_dominates(&toy.tree, a, b)])
            }
            "never_running" => {
                let statements: Vec<NodeId> = e[1].as_array().unwrap().iter().map(|k| toy.nodes[k.as_u64().unwrap() as usize]).collect();
                let found: Vec<Json> = dominators.never_running(&toy.tree, &statements).into_iter().map(|s| json!(toy.labels[&s])).collect();
                json!(["never_running", e[1], found])
            }
            "completes" => {
                let s = toy.nodes[e[1].as_u64().unwrap() as usize];
                json!(["completes", e[1], dominators.completes(&toy.tree, s), dominators.never_runs(&toy.tree, s)])
            }
            "repeats" => {
                let site: Option<rustfinery::scripts::base::analysis::BodySite<GK>> = if e[1] == "none" {
                    None
                } else {
                    Some(Rc::new(|tree: &Tree<GK>, owner: NodeId| match view(tree, owner).name.as_str() {
                        "rep" => Some((owner, true)),
                        "once" => Some((owner, false)),
                        _ => None,
                    }))
                };
                let cycles = CycleModel::new(model.clone(), site);
                json!(["repeats", e[1], toy.nodes.iter().map(|&n| cycles.repeats(&toy.tree, n)).collect::<Vec<_>>()])
            }
            "same_as" => {
                let rebuilt = toy_graphs(&mut toy);
                let keys: Vec<NodeId> = graphs.keys().copied().collect();
                let index = keys.iter().position(|k| toy.labels[k] as u64 == e[1].as_u64().unwrap()).unwrap();
                let key = keys[index];
                let other = keys[(index + 1) % keys.len()];
                json!(["same_as", e[1], graphs[&key].same_as(&rebuilt[&key]), graphs[&key].same_as(&rebuilt[&other])])
            }
            "foreign" => {
                let (first, second) = (graph_of(&e[1]), graph_of(&e[2]));
                let error = match acfg::reachable_forward_from_any(&first, [second.entry]) {
                    Ok(_) => Json::Null,
                    Err(rustfinery::error::Error::Value(message)) => json!(["ValueError", message]),
                    Err(other) => json!(["?", format!("{:?}", other)]),
                };
                json!(["foreign", e[1], e[2], error])
            }
            other => panic!("unknown query {}", other),
        };
        compare(name, what, entry, &got, failures);
    }
}

fn replay_digraph(row: &Json, failures: &mut usize, checked: &mut usize) {
    let name = row["name"].as_str().unwrap();
    let n = row["n"].as_u64().unwrap() as usize;
    let adj: Vec<Vec<usize>> =
        row["adj"].as_array().unwrap().iter().map(|a| a.as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as usize).collect()).collect();
    let succ = |v: &usize| adj[*v].clone();
    let pred = |v: &usize| -> Vec<usize> {
        let mut out = Vec::new();
        for u in 0..n {
            for &w in &adj[u] {
                if w == *v {
                    out.push(u);
                }
            }
        }
        out
    };
    let ints = |j: &Json| -> Vec<usize> { j.as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as usize).collect() };
    for entry in row["q"].as_array().unwrap() {
        let e = entry.as_array().unwrap();
        let what = e[0].as_str().unwrap();
        *checked += 1;
        let got = match what {
            "scc" => json!(["scc", e[1], strongly_connected_components(ints(&e[1]), succ)]),
            "condensation" | "holds" | "found_within" => {
                let c = Condensation::new(ints(&e[1]), succ);
                let count = c.components.len();
                match what {
                    "condensation" => {
                        let acc = |down: bool| -> Vec<Vec<usize>> {
                            c.accumulate(
                                |k| {
                                    let mut s = std::collections::BTreeSet::new();
                                    s.insert(k);
                                    s
                                },
                                |mut a, b| {
                                    a.extend(b.iter().copied());
                                    a
                                },
                                down,
                            )
                            .into_iter()
                            .map(|s| s.into_iter().collect())
                            .collect()
                        };
                        let sums = |down: bool| c.accumulate(|k| c.components[k].len(), |a, b| a + *b, down);
                        json!(["condensation", e[1], {
                            "components": c.components.clone(),
                            "down": (0..count).map(|k| c.downstream(k).to_vec()).collect::<Vec<_>>(),
                            "up": (0..count).map(|k| c.upstream(k).to_vec()).collect::<Vec<_>>(),
                            "looped": (0..count).map(|k| c.looped(k)).collect::<Vec<_>>(),
                            "sizes": (0..count).map(|k| c.size_up_to(k)).collect::<Vec<_>>(),
                            "number_of": (0..n).map(|v| c.number_of(&v)).collect::<Vec<_>>(),
                            "acc_down": acc(true), "acc_up": acc(false),
                            "sum_down": sums(true), "sum_up": sums(false),
                        }])
                    }
                    "holds" => {
                        let down = e[2].as_bool().unwrap();
                        let modulus = e[3].as_u64().unwrap() as usize;
                        let mut memo = HashMap::new();
                        let mut answers = Vec::new();
                        for a in e[4].as_array().unwrap() {
                            let k = a[0].as_u64().unwrap() as usize;
                            let tested = RefCell::new(Vec::new());
                            let r = c.holds(
                                k,
                                |x| {
                                    tested.borrow_mut().push(x);
                                    x % modulus == 0
                                },
                                &mut memo,
                                down,
                            );
                            answers.push(json!([k, r, tested.into_inner()]));
                        }
                        let mut memo: Vec<(usize, bool)> = memo.into_iter().collect();
                        memo.sort();
                        json!(["holds", e[1], e[2], e[3], answers, memo.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>()])
                    }
                    _ => {
                        let down = e[2].as_bool().unwrap();
                        let modulus = e[3].as_u64().unwrap() as usize;
                        let limit = e[4].as_u64().unwrap() as usize;
                        let mut memo = HashMap::new();
                        let mut answers = Vec::new();
                        for a in e[5].as_array().unwrap() {
                            let k = a[0].as_u64().unwrap() as usize;
                            let tested = RefCell::new(Vec::new());
                            let r = c.found_within(
                                k,
                                |x| {
                                    tested.borrow_mut().push(x);
                                    x % modulus == 0
                                },
                                &mut memo,
                                down,
                                limit,
                            );
                            answers.push(json!([k, r, tested.into_inner()]));
                        }
                        let mut memo: Vec<(usize, bool)> = memo.into_iter().collect();
                        memo.sort();
                        json!(["found_within", e[1], e[2], e[3], e[4], answers, memo.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>()])
                    }
                }
            }
            "idom" | "ipdom" => {
                let entry_v = e[1].as_u64().unwrap() as usize;
                let (idom, order) =
                    if what == "idom" { immediate_dominators(entry_v, succ, pred) } else { immediate_dominators(entry_v, pred, succ) };
                json!([what, e[1], idom.iter().map(|(v, d)| json!([v, d])).collect::<Vec<_>>(), order])
            }
            other => panic!("unknown query {}", other),
        };
        compare(name, what, entry, &got, failures);
    }
}

/// The lowest frame budget, counted from the frame of `toy_graphs`, under which the build passes.
fn frames_needed(spec: &Json) -> usize {
    let passes = |limit: usize| {
        let mut toy = GToy::new(spec);
        toy.tree.set_frame_limit(limit, 1);
        toy_graphs(&mut toy);
        !toy.tree.failed()
    };
    let (mut low, mut high) = (1, 6000);
    assert!(passes(high));
    while low < high {
        let middle = (low + high) / 2;
        if passes(middle) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low
}

fn replay_frames(row: &Json, failures: &mut usize, checked: &mut usize) {
    *checked += 1;
    let got = json!(frames_needed(&row["tree"]));
    compare(row["name"].as_str().unwrap(), "frames", &row["need"], &got, failures);
}

#[test]
fn analysis_against_the_reference() {
    let rows = rows("scripts_base_cfgtoy.jsonl");
    let (failures, checked, count) = std::thread::Builder::new()
        .stack_size(1 << 28)
        .spawn(move || {
            let mut failures = 0;
            let mut checked = 0;
            for row in &rows {
                match row["kind"].as_str().unwrap() {
                    "analysis" => replay_analysis(row, &mut failures, &mut checked),
                    "digraph" => replay_digraph(row, &mut failures, &mut checked),
                    "cfgframes" => replay_frames(row, &mut failures, &mut checked),
                    other => panic!("unknown record {}", other),
                }
            }
            (failures, checked, rows.len())
        })
        .unwrap()
        .join()
        .unwrap();
    eprintln!("analysis: {} of {} queries in {} records fail", failures, checked, count);
    assert_eq!(failures, 0);
}

// ==============================================================================================
// Model caches and unit passes
// ==============================================================================================

mod passes {
    include!("scripts_base/passes.rs");
}
