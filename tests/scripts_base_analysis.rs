//! `crate::scripts::base::analysis` (the language-independent analyses `cfg`, `components`,
//! `cycles`, `dominance`, `liveness`, `reaching`) against `refinery.lib.scripts.analysis`.
//!
//! The vectors are written by `conformance/tools/scripts_base_analysis_vectors.py` into
//! `conformance/core/scripts_base_analysis_*.jsonl`: plain graphs (components, generic dominators),
//! synthetic control-flow graphs drawn edge by edge through the builder, programs of a toy
//! language built by a `CfgBuilder` that drives every shape and hook, and the smallest frame
//! budget under which deep toy programs build. Every input is rebuilt here from the row.
#![cfg(any(
    feature = "scripting-vba",
    feature = "scripting-php",
    feature = "scripting-au3",
    feature = "scripting-ps1",
    feature = "scripting-js",
    feature = "formats-office"
))]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexSet;
use serde_json::Value;

use rustfinery::scripts::base::analysis::{
    build_control_flow, flood, flood_labels, immediate_dominators, nodes_on_a_cycle, normal_reach, plain_predecessors, plain_successors,
    reachable_forward_from_any, reachable_forward_labels, reachable_from_any, solve_liveness, walk_reading, ArmFlow, BuilderState, CfgBuilder,
    CfgEdge, CfgNode, Condensation, ControlFlowGraph, ControlFlowModel, CycleModel, DominanceTree, DominatorModel, ElementLocator, Flow, Graphs,
    Projection, ReachabilityQuery,
};
use rustfinery::scripts::base::{Failure, NodeId, Tree};

rustfinery::script_nodes! {
    pub enum T {
        Script = "Script" (program) { #[child] body: Vec<NodeId> },
        Block = "Block" { #[child] body: Vec<NodeId> },
        Toy = "Toy" {
            kind: String,
            label: String,
            #[child] parts: Vec<Option<NodeId>>,
            #[child] body: Vec<NodeId>,
        },
    }
}

type Model = ControlFlowModel<T>;

// ------------------------------------------------------------------------------------------------
// Reading the vectors
// ------------------------------------------------------------------------------------------------

fn rows(name: &str) -> Vec<Value> {
    let path = format!("{}/conformance/core/{}", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn us(v: &Value) -> usize {
    v.as_u64().unwrap_or_else(|| panic!("not an index: {v}")) as usize
}

fn usv(v: &Value) -> Vec<usize> {
    v.as_array().unwrap().iter().map(us).collect()
}

fn opt_us(v: &Value) -> Option<usize> {
    if v.is_null() {
        None
    } else {
        Some(us(v))
    }
}

/// Collects mismatches of one row; the row is reported by its section and number.
struct Check {
    errors: Vec<String>,
    context: String,
}

impl Check {
    fn new() -> Check {
        Check { errors: Vec::new(), context: String::new() }
    }

    fn eq<A: PartialEq + std::fmt::Debug>(&mut self, what: &str, got: A, want: A) {
        if got != want && self.errors.len() < 400 {
            self.errors.push(format!("{} {}: got {:?}, want {:?}", self.context, what, got, want));
        }
    }

    fn finish(self, section: &str, total: usize) {
        for error in self.errors.iter().take(40) {
            println!("{error}");
        }
        assert!(self.errors.is_empty(), "{section}: {} mismatches over {total} rows", self.errors.len());
        println!("{section}: {total} rows agree");
    }
}

// ------------------------------------------------------------------------------------------------
// The toy language
// ------------------------------------------------------------------------------------------------

fn build_toy(tree: &mut Tree<T>, spec: &Value) -> (NodeId, Vec<NodeId>) {
    fn make(tree: &mut Tree<T>, item: &Value, order: &mut Vec<Option<NodeId>>) -> Option<NodeId> {
        if item.is_null() {
            return None;
        }
        let slot = order.len();
        order.push(None);
        let empty = Vec::new();
        let parts: Vec<Option<NodeId>> =
            item.get("p").and_then(|p| p.as_array()).unwrap_or(&empty).iter().map(|part| make(tree, part, order)).collect();
        let body: Vec<NodeId> =
            item.get("b").and_then(|b| b.as_array()).unwrap_or(&empty).iter().map(|child| make(tree, child, order).unwrap()).collect();
        let kind = match item["t"].as_str().unwrap() {
            "S" => T::Script { body },
            "B" => T::Block { body },
            _ => T::Toy {
                kind: item["k"].as_str().unwrap().to_string(),
                label: item.get("l").and_then(|l| l.as_str()).unwrap_or("").to_string(),
                parts,
                body,
            },
        };
        let node = tree.add(kind);
        order[slot] = Some(node);
        Some(node)
    }
    let mut order = Vec::new();
    let root = make(tree, spec, &mut order).unwrap();
    (root, order.into_iter().map(|node| node.unwrap()).collect())
}

/// The tree of a spec written flat (`flatten` of the generator): a node is `[t, k, l, parts,
/// body]` followed by its parts (`["N"]` for an absent one) and its body, in preorder.
fn build_flat(tree: &mut Tree<T>, flat: &Value) -> NodeId {
    fn make(tree: &mut Tree<T>, items: &[Value], at: &mut usize) -> Option<NodeId> {
        let item = items[*at].as_array().unwrap();
        *at += 1;
        let t = item[0].as_str().unwrap();
        if t == "N" {
            return None;
        }
        let parts: Vec<Option<NodeId>> = (0..us(&item[3])).map(|_| make(tree, items, at)).collect();
        let body: Vec<NodeId> = (0..us(&item[4])).map(|_| make(tree, items, at).unwrap()).collect();
        let kind = match t {
            "S" => T::Script { body },
            "B" => T::Block { body },
            _ => T::Toy { kind: item[1].as_str().unwrap().to_string(), label: item[2].as_str().unwrap().to_string(), parts, body },
        };
        Some(tree.add(kind))
    }
    let mut at = 0;
    make(tree, flat.as_array().unwrap(), &mut at).unwrap()
}

fn toy_kind(tree: &Tree<T>, node: NodeId) -> Option<(&str, &str)> {
    match tree.kind(node) {
        T::Toy { kind, label, .. } => Some((kind.as_str(), label.as_str())),
        _ => None,
    }
}

fn toy_parts(tree: &Tree<T>, node: NodeId) -> Vec<Option<NodeId>> {
    match tree.kind(node) {
        T::Toy { parts, .. } => parts.clone(),
        _ => Vec::new(),
    }
}

fn toy_body(tree: &Tree<T>, node: NodeId) -> Vec<NodeId> {
    match tree.kind(node) {
        T::Toy { body, .. } | T::Block { body } | T::Script { body } => body.clone(),
    }
}

fn toy_apart(tree: &Tree<T>, holder: NodeId, _part: NodeId) -> bool {
    matches!(toy_kind(tree, holder), Some(("fn", _)))
}

fn toy_owns_a_graph(tree: &Tree<T>, node: NodeId) -> bool {
    matches!(toy_kind(tree, node), Some(("fn", _)))
}

fn toy_body_site(tree: &Tree<T>, owner: NodeId) -> Option<(NodeId, bool)> {
    let holder = tree.parent(owner)?;
    match toy_kind(tree, holder) {
        Some(("func", "many")) => Some((holder, true)),
        Some(("func", "once")) => Some((holder, false)),
        _ => None,
    }
}

/// The `ToyBuilder` of the generator, method by method, each counting its one frame.
struct ToyBuilder {
    state: BuilderState,
    reporting: bool,
    frames: Vec<Option<CfgNode>>,
    reports: HashSet<CfgNode>,
}

impl ToyBuilder {
    fn new(owner: NodeId, reporting: bool) -> ToyBuilder {
        ToyBuilder { state: BuilderState::new(owner), reporting, frames: Vec::new(), reports: HashSet::new() }
    }
}

impl CfgBuilder<T> for ToyBuilder {
    fn state(&mut self) -> &mut BuilderState {
        &mut self.state
    }

    fn state_ref(&self) -> &BuilderState {
        &self.state
    }

    fn body_blocks(&mut self, tree: &mut Tree<T>, owner: NodeId) -> Vec<Vec<NodeId>> {
        let _ = tree.probe(1);
        if let Some((_, "multi")) = toy_kind(tree, owner) {
            let mut blocks: Vec<Vec<NodeId>> = toy_parts(tree, owner).into_iter().flatten().map(|part| toy_body(tree, part)).collect();
            blocks.push(toy_body(tree, owner));
            return blocks;
        }
        vec![toy_body(tree, owner)]
    }

    fn draw(&mut self, tree: &mut Tree<T>) {
        if !tree.enter(1) {
            return;
        }
        let owner = self.state.cfg.owner;
        let repeat = matches!(toy_kind(tree, owner), Some((_, "multi")));
        let mut frontier = vec![self.state.cfg.entry];
        for (index, statements) in self.body_blocks(tree, owner).into_iter().enumerate() {
            if repeat && index == 0 {
                let head = self.synthetic_node(tree);
                self.link(tree, &frontier, head);
                let exits = self.block(tree, &statements, vec![head]);
                self.link(tree, &exits, head);
                frontier = vec![head];
            } else {
                frontier = self.block(tree, &statements, frontier);
            }
        }
        let exit = self.state.cfg.exit;
        self.link(tree, &frontier, exit);
        tree.leave(1);
    }

    fn escape(&mut self, tree: &mut Tree<T>) -> CfgNode {
        let entered = tree.enter(1);
        let result = if !self.reporting || !self.state.handlers.is_empty() || self.frames.is_empty() {
            self.unwinding(tree)
        } else {
            match *self.frames.last().unwrap() {
                Some(node) => node,
                None => {
                    let _ = tree.probe(1); // `CfgNode.__init__`
                    let node = self.state.cfg.create_node(None);
                    *self.frames.last_mut().unwrap() = Some(node);
                    self.reports.insert(node);
                    node
                }
            }
        };
        if entered {
            tree.leave(1);
        }
        result
    }

    fn handler_body_guard(&mut self, tree: &mut Tree<T>) -> Option<CfgNode> {
        let entered = tree.enter(1);
        let result = if self.reporting { Some(self.escape(tree)) } else { None };
        if entered {
            tree.leave(1);
        }
        result
    }

    fn member(&mut self, tree: &mut Tree<T>, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let result = if !self.reporting || !self.state.handlers.is_empty() {
            self.base_member(tree, statement, frontier)
        } else {
            self.frames.push(None);
            let mut exits = self.base_member(tree, statement, frontier);
            let report = self.frames.pop().unwrap();
            if let Some(report) = report {
                if !self.state.cfg.predecessors(report).is_empty() {
                    self.state.cfg.append_node(report);
                    let exit = self.state.cfg.exit;
                    self.exceptional_edge(tree, report, exit);
                    exits.push(report);
                }
            }
            exits
        };
        tree.leave(1);
        result
    }

    fn offers(&mut self, tree: &mut Tree<T>, element: NodeId, target: CfgNode) -> bool {
        let _ = tree.probe(1);
        !self.reports.contains(&target) || toy_kind(tree, element).map(|(kind, _)| kind) != Some("safe")
    }

    fn statement(&mut self, tree: &mut Tree<T>, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let result = self.dispatch_statement(tree, statement, frontier);
        tree.leave(1);
        result
    }
}

impl ToyBuilder {
    /// The body of `statement` (counted by the caller as the one frame of the method).
    fn dispatch_statement(&mut self, tree: &mut Tree<T>, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        let (kind, label) = match tree.kind(statement) {
            T::Block { body } => {
                let body = body.clone();
                return self.block(tree, &body, frontier);
            }
            T::Script { .. } => panic!("a script is not a statement"),
            T::Toy { kind, label, .. } => (kind.clone(), label.clone()),
        };
        let parts = toy_parts(tree, statement);
        if !label.is_empty() && (["while", "over", "do", "for"].contains(&kind.as_str()) || kind.starts_with("switch")) {
            self.park_label(tree, &[Some(label.as_str())]);
        }
        let label_or_none = if label.is_empty() { None } else { Some(label.as_str()) };
        match kind.as_str() {
            "if" => {
                let exhaustive = parts[2].is_some();
                self.branch_on(tree, statement, &[parts[1], parts[2]], frontier, exhaustive)
            }
            "chain" => {
                let count = parts.len() / 2;
                let clauses: Vec<(NodeId, Option<NodeId>)> =
                    (0..count).map(|index| (if index == 0 { statement } else { parts[2 * index].unwrap() }, parts[2 * index + 1])).collect();
                let otherwise = if parts.len() % 2 == 1 { parts[2 * count] } else { None };
                self.branch_chain(tree, &clauses, otherwise, frontier)
            }
            "while" => self.loop_head_tested(tree, statement, parts[0], frontier),
            "over" => self.loop_over(tree, statement, parts[0], parts[1], parts[2], frontier),
            "do" => self.loop_tail_tested(tree, statement, parts[0], frontier),
            "for" => self.loop_counted(tree, parts[0], parts[1], parts[2], parts[3], frontier),
            "break" => self.jump_out(tree, statement, label_or_none, frontier),
            "continue" => self.jump_back(tree, statement, label_or_none, frontier),
            "return" => self.terminate(tree, statement, frontier, false),
            "throw" => self.terminate(tree, statement, frontier, true),
            k if k.starts_with("switch") => {
                let flags: Vec<&str> = k.split('-').collect();
                let flow = match flags[1] {
                    "e" => ArmFlow::Exclusive,
                    "s" => ArmFlow::Sequential,
                    _ => ArmFlow::Cumulative,
                };
                let arms: Vec<Vec<NodeId>> = parts.iter().map(|arm| arm.iter().copied().collect()).collect();
                self.dispatch(tree, statement, &arms, frontier, flow, flags[2] == "1", flags[3] == "1")
            }
            k if k.starts_with("try") => {
                let handlers: Vec<(NodeId, Option<NodeId>)> =
                    toy_body(tree, statement).into_iter().map(|clause| (clause, toy_parts(tree, clause)[0])).collect();
                let finalizer = parts[1];
                let finalizer_body: Vec<NodeId> = finalizer.into_iter().collect();
                self.guarded(tree, parts[0], &handlers, finalizer, &finalizer_body, frontier, k.ends_with('1'))
            }
            k if k.starts_with("label") => self.labelled(tree, &[label.as_str()], parts[0], frontier, k.ends_with('1')),
            k if k.starts_with("trap") => {
                let entry = self.detached_node(tree, statement);
                let start = self.state.cfg.nodes().len();
                let escape = self.escape(tree);
                self.state.handlers.push(escape);
                let exits = self.body(tree, parts[0], vec![entry]);
                self.state.handlers.pop();
                let mut marked = vec![entry];
                marked.extend_from_slice(&self.state.cfg.nodes()[start..]);
                self.close_handler_set(tree, &[entry], k.ends_with('1'), None);
                self.mark_hub_bound(tree, &marked);
                self.state.handlers.push(entry);
                let members = toy_body(tree, statement);
                let mut frontier = frontier;
                self.with_resumption(tree, &exits, |builder, tree| {
                    for member in members {
                        let built = builder.member(tree, member, frontier.clone());
                        frontier = builder.resume_past(tree, built);
                    }
                });
                self.state.handlers.pop();
                frontier
            }
            _ => self.opaque(tree, statement, frontier),
        }
    }
}

/// `SynthBuilder`: a graph drawn edge by edge.
struct SynthBuilder {
    state: BuilderState,
}

impl CfgBuilder<T> for SynthBuilder {
    fn state(&mut self) -> &mut BuilderState {
        &mut self.state
    }

    fn state_ref(&self) -> &BuilderState {
        &self.state
    }

    fn body_blocks(&mut self, _tree: &mut Tree<T>, _owner: NodeId) -> Vec<Vec<NodeId>> {
        Vec::new()
    }

    fn statement(&mut self, _tree: &mut Tree<T>, _statement: NodeId, _frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        unreachable!()
    }
}

fn synth_graph(tree: &mut Tree<T>, ops: &Value) -> ControlFlowGraph {
    let owner = tree.add(T::Script { body: Vec::new() });
    let mut builder = SynthBuilder { state: BuilderState::new(owner) };
    let mut nodes = vec![builder.state.cfg.entry, builder.state.cfg.exit];
    for op in ops.as_array().unwrap() {
        let op = op.as_array().unwrap();
        match op[0].as_str().unwrap() {
            "node" => nodes.push(builder.synthetic_node(tree)),
            "hub" => nodes.push(builder.resumption_hub(tree)),
            "edge" => {
                let (s, t) = (nodes[us(&op[1])], nodes[us(&op[2])]);
                match op[3].as_str().unwrap() {
                    "normal" => builder.add_edge(tree, s, t),
                    "error" => builder.exceptional_edge(tree, s, t),
                    "hub" => builder.resumption_hub_edge(tree, s, t),
                    "forward" => builder.resumption_forward_edge(tree, s, t),
                    "kind3" => builder.kind_edge(tree, s, t, CfgEdge::NORMAL | CfgEdge::ERROR_CARRYING),
                    "kind9" => builder.kind_edge(tree, s, t, CfgEdge::NORMAL | CfgEdge::RESUMPTION_FORWARD),
                    "kind6" => builder.kind_edge(tree, s, t, CfgEdge::ERROR_CARRYING | CfgEdge::RESUMPTION_HUB),
                    other => panic!("edge kind {other}"),
                }
            }
            "mark" => {
                let marked: Vec<CfgNode> = usv(&op[1]).into_iter().map(|i| nodes[i]).collect();
                builder.mark_hub_bound(tree, &marked);
            }
            other => panic!("op {other}"),
        }
    }
    builder.build(tree)
}

fn toy_graphs(tree: &mut Tree<T>, root: NodeId, reporting: bool) -> Graphs {
    build_control_flow(
        tree,
        root,
        |tree, owner| {
            // `ToyBuilder.__init__`, `CfgBuilder.__init__`, `ControlFlowGraph.__init__`,
            // `CfgNode.__init__`
            let _ = tree.probe(4);
            ToyBuilder::new(owner, reporting).build(tree)
        },
        toy_owns_a_graph,
    )
}

// ------------------------------------------------------------------------------------------------
// What is asked of one graph
// ------------------------------------------------------------------------------------------------

struct Positions {
    nodes: Vec<CfgNode>,
    of: HashMap<CfgNode, usize>,
}

impl Positions {
    fn new(graph: &ControlFlowGraph) -> Positions {
        let nodes = graph.nodes().to_vec();
        let of = nodes.iter().enumerate().map(|(i, &n)| (n, i)).collect();
        Positions { nodes, of }
    }

    fn p(&self, node: CfgNode) -> i64 {
        self.of.get(&node).map(|&i| i as i64).unwrap_or(-1)
    }

    fn list(&self, nodes: impl IntoIterator<Item = CfgNode>) -> Vec<i64> {
        nodes.into_iter().map(|n| self.p(n)).collect()
    }

    fn sorted<'a>(&self, nodes: impl IntoIterator<Item = &'a CfgNode>) -> Vec<i64> {
        let mut found: Vec<i64> = nodes.into_iter().filter_map(|n| self.of.get(n).map(|&i| i as i64)).collect();
        found.sort();
        found
    }

    fn at(&self, v: &Value) -> CfgNode {
        self.nodes[us(v)]
    }

    fn many(&self, v: &Value) -> Vec<CfgNode> {
        v.as_array().unwrap().iter().map(|i| self.at(i)).collect()
    }
}

fn i64v(v: &Value) -> Vec<i64> {
    v.as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect()
}

fn projection_name(p: Projection) -> &'static str {
    match p {
        Projection::May => "MAY",
        Projection::Forward => "FORWARD",
    }
}

fn single_model(graph: &Rc<ControlFlowGraph>) -> Rc<Model> {
    let mut graphs = Graphs::new();
    graphs.insert(graph.owner, graph.clone());
    Rc::new(ControlFlowModel::new(graphs, Rc::new(|_: &Tree<T>, _: NodeId, _: NodeId| false), None))
}

fn analyze(check: &mut Check, graph: &Rc<ControlFlowGraph>, want: &Value) {
    let ps = Positions::new(graph);
    let n = ps.nodes.len();
    check.eq("carries", graph.carries_resumption(), want["carries"].as_bool().unwrap());
    check.eq("hub_bound", ps.sorted(graph.hub_bound().iter()), i64v(&want["hub_bound"]));
    check.eq("node count", n, want["structure"].as_array().unwrap().len());
    if n != want["structure"].as_array().unwrap().len() {
        return;
    }
    for (i, row) in want["structure"].as_array().unwrap().iter().enumerate() {
        let node = ps.nodes[i];
        check.eq(&format!("node {i} hub"), graph.is_resumption_hub(node), row[0].as_bool().unwrap());
        check.eq(&format!("node {i} hub-bound"), graph.is_hub_bound(node), row[1].as_bool().unwrap());
        check.eq(&format!("node {i} successors"), ps.list(graph.successors(node).iter().copied()), i64v(&row[2]));
        check.eq(&format!("node {i} predecessors"), ps.list(graph.predecessors(node).iter().copied()), i64v(&row[3]));
    }
    let mut kinds = Vec::new();
    for &node in &ps.nodes {
        let mut seen = HashSet::new();
        for &target in graph.successors(node) {
            if !seen.insert(target) {
                continue;
            }
            kinds.push(serde_json::json!([
                ps.p(node),
                ps.p(target),
                graph.edge_kind(node, target).bits(),
                graph.completes_into(node, target),
                graph.is_exceptional(node, target),
                graph.raise_taken(node, target)
            ]));
        }
    }
    check.eq("kinds", Value::Array(kinds), want["kinds"].clone());
    for row in want["pair_kinds"].as_array().unwrap() {
        let (a, b) = (ps.at(&row[0]), ps.at(&row[1]));
        check.eq(
            &format!("pair kind {} {}", row[0], row[1]),
            (graph.edge_kind(a, b).bits() as u64, graph.completes_into(a, b), graph.raise_taken(a, b)),
            (row[2].as_u64().unwrap(), row[3].as_bool().unwrap(), row[4].as_bool().unwrap()),
        );
    }
    for (i, row) in want["per_node"].as_array().unwrap().iter().enumerate() {
        let node = ps.nodes[i];
        let (normal, raising) = graph.exit_reach(node);
        check.eq(&format!("node {i} exit_reach normal"), ps.sorted(normal.iter()), i64v(&row[0]));
        check.eq(&format!("node {i} exit_reach raising"), ps.sorted(raising.iter()), i64v(&row[1]));
        check.eq(&format!("node {i} plain_successors"), ps.list(plain_successors(graph, node)), i64v(&row[2]));
        check.eq(&format!("node {i} plain_predecessors"), ps.list(plain_predecessors(graph, node)), i64v(&row[3]));
        check.eq(&format!("node {i} forward successors"), ps.list(Projection::Forward.successors(graph, node)), i64v(&row[4]));
        check.eq(&format!("node {i} forward predecessors"), ps.list(Projection::Forward.predecessors(graph, node)), i64v(&row[5]));
        let mut readings = Vec::new();
        for forward in [true, false] {
            for projection in [Projection::May, Projection::Forward] {
                readings.push(projection_name(walk_reading(graph, node, forward, projection)).to_string());
            }
        }
        let want_readings: Vec<String> = row[6].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
        check.eq(&format!("node {i} walk_reading"), readings, want_readings);
    }
    for (name, projection) in [("may", Projection::May), ("forward", Projection::Forward)] {
        let c = graph.condensation(projection);
        let w = &want[format!("condensation_{name}")];
        let components: Vec<Vec<i64>> = c.components.iter().map(|component| ps.list(component.iter().copied())).collect();
        let want_components: Vec<Vec<i64>> = w["components"].as_array().unwrap().iter().map(i64v).collect();
        check.eq(&format!("condensation {name} components"), components, want_components);
        let count = c.components.len();
        check.eq(&format!("condensation {name} looped"), (0..count).map(|i| c.looped(i)).collect::<Vec<_>>(), {
            w["looped"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect::<Vec<_>>()
        });
        check.eq(
            &format!("condensation {name} down"),
            (0..count).map(|i| c.downstream(i).to_vec()).collect::<Vec<_>>(),
            w["down"].as_array().unwrap().iter().map(usv).collect::<Vec<_>>(),
        );
        check.eq(
            &format!("condensation {name} up"),
            (0..count).map(|i| c.upstream(i).to_vec()).collect::<Vec<_>>(),
            w["up"].as_array().unwrap().iter().map(usv).collect::<Vec<_>>(),
        );
        check.eq(
            &format!("condensation {name} number"),
            ps.nodes.iter().map(|node| c.number_of(node)).collect::<Vec<_>>(),
            w["number"].as_array().unwrap().iter().map(opt_us).collect::<Vec<_>>(),
        );
        check.eq(&format!("condensation {name} size"), (0..count).map(|i| c.size_up_to(i)).collect::<Vec<_>>(), usv(&w["size"]));
    }
    check.eq("on_cycle", ps.sorted(nodes_on_a_cycle(graph).iter()), i64v(&want["on_cycle"]));
    for row in want["floods"].as_array().unwrap() {
        let sources = ps.many(&row[0]);
        let mut column = 1;
        for forward in [true, false] {
            for projection in [Projection::May, Projection::Forward] {
                let found = flood(graph, sources.iter().copied(), forward, projection);
                check.eq(&format!("flood {:?} {forward} {projection:?}", row[0]), ps.sorted(found.iter()), i64v(&row[column]));
                column += 1;
            }
        }
        check.eq(&format!("reachable_from_any {:?}", row[0]), ps.sorted(reachable_from_any(graph, sources.iter().copied()).iter()), i64v(&row[5]));
        let forward = reachable_forward_from_any(graph, sources.iter().copied()).expect("sources of the graph");
        check.eq(&format!("reachable_forward_from_any {:?}", row[0]), ps.sorted(forward.iter()), i64v(&row[6]));
        let barrier = ps.many(&row[7]);
        let reach = normal_reach(graph, sources.iter().copied(), barrier);
        check.eq(&format!("normal_reach {:?} {:?}", row[0], row[7]), ps.sorted(reach.iter()), i64v(&row[8]));
    }
    for row in want["labels"].as_array().unwrap() {
        let sources: Vec<(String, Vec<CfgNode>)> =
            row["sources"].as_object().unwrap().iter().map(|(label, found)| (label.clone(), ps.many(found))).collect();
        let answers = row["answers"].as_array().unwrap();
        let mut column = 0;
        let bits = |reach: &dyn Fn(&String, CfgNode) -> bool, label: &str| -> String {
            ps.nodes.iter().map(|&node| if reach(&label.to_string(), node) { '1' } else { '0' }).collect()
        };
        for forward in [true, false] {
            for projection in [Projection::May, Projection::Forward] {
                let reach = flood_labels(graph, &sources, forward, projection);
                for label in ["x", "y", "z", "w"] {
                    check.eq(
                        &format!("flood_labels {forward} {projection:?} {label} {}", row["sources"]),
                        bits(&|l, n| reach.reaches(l, n), label),
                        answers[column][label].as_str().unwrap().to_string(),
                    );
                }
                column += 1;
            }
        }
        let reach = reachable_forward_labels(graph, &sources).expect("sources of the graph");
        for label in ["x", "y", "z", "w"] {
            check.eq(
                &format!("reachable_forward_labels {label}"),
                bits(&|l, n| reach.reaches(l, n), label),
                answers[column][label].as_str().unwrap().to_string(),
            );
        }
    }
    let model = single_model(graph);
    let dominators = Rc::new(DominatorModel::new(model));
    for (name, projection) in [("may", Projection::May), ("forward", Projection::Forward)] {
        let w = &want[format!("dom_{name}")];
        let tree = DominanceTree::new(graph, projection);
        let idom: Vec<Vec<i64>> = tree.idom.iter().map(|(&k, &v)| vec![ps.p(k), ps.p(v)]).collect();
        check.eq(&format!("dom {name} idom"), idom, w["idom"].as_array().unwrap().iter().map(i64v).collect::<Vec<_>>());
        let intervals: Vec<Option<(usize, usize)>> = ps.nodes.iter().map(|&node| tree.interval(node)).collect();
        let want_intervals: Vec<Option<(usize, usize)>> =
            w["interval"].as_array().unwrap().iter().map(|v| if v.is_null() { None } else { Some((us(&v[0]), us(&v[1]))) }).collect();
        check.eq(&format!("dom {name} interval"), intervals, want_intervals);
        let matrix: Vec<String> =
            ps.nodes.iter().map(|&a| ps.nodes.iter().map(|&b| if tree.dominates(a, b) { '1' } else { '0' }).collect()).collect();
        check.eq(&format!("dom {name} dominates"), matrix, w["dominates"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect());
        check.eq(&format!("dom {name} reached"), ps.sorted(tree.reached().iter()), i64v(&w["reached"]));
        let matrix: Vec<String> = ps
            .nodes
            .iter()
            .map(|&a| ps.nodes.iter().map(|&b| if dominators.dominates_node(graph, a, b, projection) { '1' } else { '0' }).collect())
            .collect();
        check.eq(&format!("dom {name} model"), matrix, w["model"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect());
        check.eq(&format!("dom {name} from_entry"), ps.sorted(dominators.reached_from_entry(graph, projection).iter()), i64v(&w["from_entry"]));
    }
    let (post, order) = immediate_dominators(graph.exit, |&node| Projection::May.predecessors(graph, node), |&node| Projection::May.successors(graph, node));
    let post: Vec<Vec<i64>> = post.iter().map(|(&k, &v)| vec![ps.p(k), ps.p(v)]).collect();
    check.eq("postdom idom", post, want["postdom"]["idom"].as_array().unwrap().iter().map(i64v).collect::<Vec<_>>());
    check.eq("postdom order", ps.list(order), i64v(&want["postdom"]["order"]));
    // liveness
    let sets: Vec<(Vec<i64>, Vec<i64>)> = want["liveness"]["sets"].as_array().unwrap().iter().map(|s| (i64v(&s[0]), i64v(&s[1]))).collect();
    let (live_in, live_out) = solve_liveness(graph, |_, node| {
        let (use_, kill) = &sets[ps.of[&node]];
        (use_.iter().copied().collect::<IndexSet<i64>>(), kill.iter().copied().collect::<IndexSet<i64>>())
    });
    let sorted = |set: &IndexSet<i64>| -> Vec<i64> {
        let mut v: Vec<i64> = set.iter().copied().collect();
        v.sort();
        v
    };
    check.eq(
        "live_in",
        ps.nodes.iter().map(|n| sorted(&live_in[n])).collect::<Vec<_>>(),
        want["liveness"]["in"].as_array().unwrap().iter().map(i64v).collect::<Vec<_>>(),
    );
    check.eq(
        "live_out",
        ps.nodes.iter().map(|n| sorted(&live_out[n])).collect::<Vec<_>>(),
        want["liveness"]["out"].as_array().unwrap().iter().map(i64v).collect::<Vec<_>>(),
    );
    // reaching
    for (name, projection) in [("may", Projection::May), ("forward", Projection::Forward)] {
        let mut query = ReachabilityQuery::new(dominators.clone(), projection);
        for (step, op) in want["reaching"][name].as_array().unwrap().iter().enumerate() {
            let what = op[0].as_str().unwrap();
            let label = format!("reaching {name} step {step} {op}");
            match what {
                "between" => {
                    let excluding = if op[4].is_null() { None } else { Some(ps.at(&op[4])) };
                    let got = query.any_between(graph, ps.at(&op[1]), ps.at(&op[2]), ps.many(&op[3]), excluding);
                    check.eq(&label, got, op[5].as_bool().unwrap());
                }
                "reach" => {
                    let got = query.reachable(graph, ps.at(&op[1]), op[2].as_bool().unwrap());
                    check.eq(&label, ps.sorted(got.iter()), i64v(&op[3]));
                }
                _ => {
                    let use_ = ps.at(&op[1]);
                    let defs: Vec<(i64, CfgNode)> = op[2].as_array().unwrap().iter().map(|d| (d[0].as_i64().unwrap(), ps.at(&d[1]))).collect();
                    let kills = ps.many(&op[3]);
                    match what {
                        "def" => {
                            let got = query.reaching_definition(graph, use_, &defs, kills);
                            check.eq(&label, got, op[4].as_i64());
                        }
                        "defs" => {
                            let got = query.reaching_definitions(graph, use_, &defs, kills);
                            let want = if op[4].is_null() { None } else { Some(i64v(&op[4])) };
                            check.eq(&label, got, want);
                        }
                        "order" => {
                            let order = query.order(graph, &defs);
                            let got = order.borrow_mut().reaching(&mut query, graph, use_, kills, op[4].as_bool().unwrap());
                            check.eq(&label, got, op[5].as_i64());
                        }
                        other => panic!("reaching op {other}"),
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------
// The sections
// ------------------------------------------------------------------------------------------------

#[test]
fn components_match_reference() {
    let all = rows("scripts_base_analysis_components.jsonl");
    let mut check = Check::new();
    for (number, row) in all.iter().enumerate() {
        check.context = format!("components row {number}");
        let edges: Vec<Vec<usize>> = row["edges"].as_array().unwrap().iter().map(usv).collect();
        let starts = usv(&row["starts"]);
        let successors = |v: &usize| edges[*v].clone();
        let scc = rustfinery::scripts::base::analysis::strongly_connected_components(starts.clone(), successors);
        check.eq("scc", scc, row["scc"].as_array().unwrap().iter().map(usv).collect::<Vec<_>>());
        let c = Condensation::new(starts.clone(), |v: &usize| edges[*v].clone());
        let count = c.components.len();
        check.eq("components", c.components.clone(), row["components"].as_array().unwrap().iter().map(usv).collect::<Vec<_>>());
        let n = us(&row["n"]);
        check.eq("number", (0..n).map(|v| c.number_of(&v)).collect::<Vec<_>>(), row["number"].as_array().unwrap().iter().map(opt_us).collect());
        check.eq("looped", (0..count).map(|i| c.looped(i)).collect::<Vec<_>>(), row["looped"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect());
        check.eq("down", (0..count).map(|i| c.downstream(i).to_vec()).collect::<Vec<_>>(), row["down"].as_array().unwrap().iter().map(usv).collect());
        check.eq("up", (0..count).map(|i| c.upstream(i).to_vec()).collect::<Vec<_>>(), row["up"].as_array().unwrap().iter().map(usv).collect());
        check.eq("size", (0..count).map(|i| c.size_up_to(i)).collect::<Vec<_>>(), usv(&row["size"]));
        for downstream in [true, false] {
            let union = c.accumulate(
                |number| c.components[number].iter().copied().collect::<BTreeSet<usize>>(),
                |value, other| value.union(other).copied().collect(),
                downstream,
            );
            check.eq(
                &format!("accumulate union {downstream}"),
                union.into_iter().map(|s| s.into_iter().collect::<Vec<_>>()).collect::<Vec<_>>(),
                row[format!("acc_{}", if downstream { "True" } else { "False" })].as_array().unwrap().iter().map(usv).collect(),
            );
            let total = c.accumulate(|number| (number + 1) as u64, |value, other| value + other, downstream);
            check.eq(
                &format!("accumulate sum {downstream}"),
                total,
                row[format!("sum_{}", if downstream { "True" } else { "False" })].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect(),
            );
        }
        if count == 0 {
            continue;
        }
        let passing: HashSet<usize> = usv(&row["passing"]).into_iter().collect();
        for downstream in [true, false] {
            let side = if downstream { "True" } else { "False" };
            let mut memo = HashMap::new();
            for ask in row[format!("holds_{side}")].as_array().unwrap() {
                let mut calls = Vec::new();
                let got = c.holds(
                    us(&ask[0]),
                    |number| {
                        calls.push(number);
                        passing.contains(&number)
                    },
                    &mut memo,
                    downstream,
                );
                check.eq(&format!("holds {downstream} {}", ask[0]), (got, calls), (ask[1].as_bool().unwrap(), usv(&ask[2])));
            }
            let within = &row[format!("within_{side}")];
            let limit = us(&within["limit"]);
            let mut memo = HashMap::new();
            for ask in within["asks"].as_array().unwrap() {
                let mut calls = Vec::new();
                let got = c.found_within(
                    us(&ask[0]),
                    |number| {
                        calls.push(number);
                        passing.contains(&number)
                    },
                    &mut memo,
                    downstream,
                    limit,
                );
                check.eq(&format!("found_within {downstream} {} limit {limit}", ask[0]), (got, calls), (ask[1].as_bool().unwrap(), usv(&ask[2])));
            }
            let mut kept: Vec<(usize, bool)> = memo.into_iter().collect();
            kept.sort();
            let want: Vec<(usize, bool)> = within["memo"].as_array().unwrap().iter().map(|e| (us(&e[0]), e[1].as_bool().unwrap())).collect();
            check.eq(&format!("found_within memo {downstream}"), kept, want);
        }
    }
    check.finish("components", all.len());
}

#[test]
fn dominators_match_reference() {
    let all = rows("scripts_base_analysis_dominators.jsonl");
    let mut check = Check::new();
    for (number, row) in all.iter().enumerate() {
        check.context = format!("dominators row {number}");
        let edges: Vec<Vec<usize>> = row["edges"].as_array().unwrap().iter().map(usv).collect();
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); edges.len()];
        for (a, targets) in edges.iter().enumerate() {
            for &b in targets {
                preds[b].push(a);
            }
        }
        let pairs = |map: indexmap::IndexMap<usize, usize>| -> Vec<Vec<usize>> { map.into_iter().map(|(k, v)| vec![k, v]).collect() };
        let (idom, order) = immediate_dominators(us(&row["entry"]), |v: &usize| edges[*v].clone(), |v: &usize| preds[*v].clone());
        check.eq("idom", pairs(idom), row["idom"].as_array().unwrap().iter().map(usv).collect::<Vec<_>>());
        check.eq("order", order, usv(&row["order"]));
        let (post, order) = immediate_dominators(us(&row["exit"]), |v: &usize| preds[*v].clone(), |v: &usize| edges[*v].clone());
        check.eq("post", pairs(post), row["post"].as_array().unwrap().iter().map(usv).collect::<Vec<_>>());
        check.eq("post order", order, usv(&row["post_order"]));
    }
    check.finish("dominators", all.len());
}

#[test]
fn synthetic_graphs_match_reference() {
    let all = rows("scripts_base_analysis_synth.jsonl");
    let mut check = Check::new();
    for (number, row) in all.iter().enumerate() {
        check.context = format!("synth row {number}");
        let mut tree: Tree<T> = Tree::new();
        if let Some(refused) = row.get("refused") {
            let a = synth_graph(&mut tree, &serde_json::json!([["node"]]));
            let b = synth_graph(&mut tree, &serde_json::json!([["node"]]));
            let error = match refused.as_str().unwrap() {
                "reachable_forward_from_any" => reachable_forward_from_any(&a, [b.entry]).err(),
                _ => reachable_forward_labels(&a, &[("x".to_string(), vec![b.entry])]).err(),
            };
            let message = error.map(|e| match e {
                rustfinery::error::Error::Value(message) => message,
                other => format!("{other:?}"),
            });
            check.eq("refusal", message, Some(row["error"].as_str().unwrap().to_string()));
            continue;
        }
        let graph = Rc::new(synth_graph(&mut tree, &row["ops"]));
        analyze(&mut check, &graph, &row["analysis"]);
    }
    check.finish("synthetic graphs", all.len());
}

fn located_owner(index: &HashMap<NodeId, usize>, graph: &ControlFlowGraph) -> usize {
    index[&graph.owner]
}

#[test]
fn toy_programs_match_reference() {
    let all = rows("scripts_base_analysis_toy.jsonl");
    let mut check = Check::new();
    for (number, row) in all.iter().enumerate() {
        check.context = format!("toy row {number}");
        let mut tree: Tree<T> = Tree::new();
        let (root, order) = build_toy(&mut tree, &row["spec"]);
        let index: HashMap<NodeId, usize> = order.iter().enumerate().map(|(i, &n)| (n, i)).collect();
        let reporting = row["reporting"].as_bool().unwrap();
        let graphs = toy_graphs(&mut tree, root, reporting);
        let again = toy_graphs(&mut tree, root, reporting);
        assert!(tree.take_failure().is_none());
        let want_graphs = row["graphs"].as_array().unwrap();
        check.eq("graph count", graphs.len(), want_graphs.len());
        for (graph, want) in graphs.values().zip(want_graphs) {
            let ps = Positions::new(graph);
            check.eq("owner", located_owner(&index, graph), us(&want["owner"]));
            check.eq(
                "elements",
                ps.nodes.iter().map(|&n| graph.element(n).map(|e| index[&e])).collect::<Vec<_>>(),
                want["elements"].as_array().unwrap().iter().map(opt_us).collect::<Vec<_>>(),
            );
            let statements: Vec<NodeId> =
                order.iter().copied().filter(|&s| graph.built_for(s).is_some() || graph.completion_of(s).is_some()).collect();
            let completions: Vec<(usize, Option<Vec<i64>>)> =
                statements.iter().map(|&s| (index[&s], graph.completion_of(s).map(|ends| ps.list(ends.iter().copied())))).collect();
            let want_completions: Vec<(usize, Option<Vec<i64>>)> = want["completions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| (us(&e[0]), if e[1].is_null() { None } else { Some(i64v(&e[1])) }))
                .collect();
            check.eq("completions", completions, want_completions);
            let spans: Vec<(usize, Option<Vec<i64>>)> =
                statements.iter().map(|&s| (index[&s], graph.built_for(s).map(|built| ps.list(built.iter().copied())))).collect();
            let want_spans: Vec<(usize, Option<Vec<i64>>)> =
                want["spans"].as_array().unwrap().iter().map(|e| (us(&e[0]), if e[1].is_null() { None } else { Some(i64v(&e[1])) })).collect();
            check.eq("spans", spans, want_spans);
            let node_of: Vec<Option<i64>> = order.iter().map(|&e| graph.node_of(e).map(|n| ps.p(n))).collect();
            let want_node_of: Vec<Option<i64>> = want["node_of"].as_array().unwrap().iter().map(|e| e[1].as_i64()).collect();
            check.eq("node_of", node_of, want_node_of);
        }
        let same: Vec<bool> = graphs.values().zip(again.values()).map(|(g, h)| g.same_as(h)).collect();
        check.eq("same_as", same, row["same"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect::<Vec<_>>());
        let cross: Vec<bool> = graphs.values().zip(again.values().skip(1)).map(|(g, h)| g.same_as(h)).collect();
        check.eq("same_as cross", cross, row["same_cross"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect::<Vec<_>>());
        let model = Rc::new(ControlFlowModel::new(graphs.clone(), Rc::new(toy_apart), None));
        let dominators = DominatorModel::new(model.clone());
        let cycles = CycleModel::new(model.clone(), Some(Rc::new(toy_body_site)));
        let lexical = CycleModel::new(model.clone(), None);
        for (i, want) in row["located"].as_array().unwrap().iter().enumerate() {
            let node = order[i];
            let found = model.locate(&tree, node).map(|(graph, cfg)| {
                let ps = Positions::new(&graph);
                vec![index[&graph.owner] as i64, ps.p(cfg)]
            });
            let want_found = if want[0].is_null() { None } else { Some(i64v(&want[0])) };
            check.eq(&format!("locate {i}"), found, want_found);
            check.eq(&format!("graph_around {i}"), model.graph_around(&tree, node).map(|g| index[&g.owner]), opt_us(&want[1]));
            check.eq(&format!("repeats {i}"), cycles.repeats(&tree, node), want[2].as_bool().unwrap());
            check.eq(&format!("repeats lexically {i}"), lexical.repeats(&tree, node), want[3].as_bool().unwrap());
            check.eq(&format!("built_from {i}"), model.built_from(node), want[4].as_bool().unwrap());
        }
        let lists: Vec<Vec<NodeId>> = order
            .iter()
            .filter(|&&node| match tree.kind(node) {
                T::Script { .. } | T::Block { .. } => true,
                T::Toy { body, .. } => !body.is_empty(),
            })
            .map(|&node| toy_body(&tree, node))
            .collect();
        let statements: Vec<NodeId> = lists.iter().flatten().copied().collect();
        check.eq(
            "never_runs",
            statements.iter().map(|&s| dominators.never_runs(&tree, s)).collect::<Vec<_>>(),
            row["never_runs"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect::<Vec<_>>(),
        );
        check.eq(
            "completes",
            statements.iter().map(|&s| dominators.completes(&tree, s)).collect::<Vec<_>>(),
            row["completes"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect::<Vec<_>>(),
        );
        check.eq(
            "never_running",
            lists.iter().map(|body| dominators.never_running(&tree, body).into_iter().map(|s| index[&s]).collect::<Vec<_>>()).collect::<Vec<_>>(),
            row["never_running"].as_array().unwrap().iter().map(usv).collect::<Vec<_>>(),
        );
        for pair in row["pairs"].as_array().unwrap() {
            let (a, b) = (order[us(&pair[0])], order[us(&pair[1])]);
            check.eq(
                &format!("dominates {} {}", pair[0], pair[1]),
                (dominators.dominates(&tree, a, b), dominators.strictly_dominates(&tree, a, b)),
                (pair[2].as_bool().unwrap(), pair[3].as_bool().unwrap()),
            );
        }
        for entry in row["builder_of"].as_array().unwrap() {
            let graph = &graphs[&order[us(&entry[0])]];
            let chosen: Vec<NodeId> = usv(&entry[1]).into_iter().map(|i| order[i]).collect();
            let got = graph.builder_of(chosen).map(|holds| graph.nodes().iter().map(|&n| if holds.holds(n) { '1' } else { '0' }).collect::<String>());
            check.eq(&format!("builder_of {}", entry[1]), got, entry[2].as_str().map(|s| s.to_string()));
        }
        let mut locator = ElementLocator::new(&graphs);
        let other = ElementLocator::new(&again);
        check.eq("locator same_as", locator.same_as(&other), row["locator_same"].as_bool().unwrap());
        let first = graphs.values().next().unwrap().clone();
        locator.update([&first], []);
        check.eq(
            "locator after drop",
            order.iter().map(|&n| locator.node_of(n).is_some()).collect::<Vec<_>>(),
            row["after_drop"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect::<Vec<_>>(),
        );
        let second = again.values().next().unwrap().clone();
        locator.update([], [&second]);
        let placed = Positions::new(&second);
        check.eq(
            "locator after add",
            order.iter().map(|&n| locator.node_of(n).map(|found| placed.p(found))).collect::<Vec<_>>(),
            row["after_add"].as_array().unwrap().iter().map(|v| v.as_i64()).collect::<Vec<_>>(),
        );
        for (g, (graph, want)) in graphs.values().zip(row["analysis"].as_array().unwrap()).enumerate() {
            let context = std::mem::take(&mut check.context);
            check.context = format!("{context} graph {g}");
            analyze(&mut check, graph, want);
            check.context = context;
        }
    }
    check.finish("toy programs", all.len());
}

#[test]
fn frame_budgets_match_reference() {
    let all = rows("scripts_base_analysis_frames.jsonl");
    let mut check = Check::new();
    let run = |spec: &Value, reporting: bool, budget: usize| -> bool {
        let mut tree: Tree<T> = Tree::new();
        let root = build_flat(&mut tree, spec);
        tree.set_frame_limit(budget, 0);
        let _ = toy_graphs(&mut tree, root, reporting);
        match tree.take_failure() {
            None => true,
            Some(Failure::Recursion) => false,
            Some(other) => panic!("unexpected failure {other:?}"),
        }
    };
    for (number, row) in all.iter().enumerate() {
        check.context = format!("frames row {number} {} depth {} reporting {}", row["shape"], row["depth"], row["reporting"]);
        let budget = us(&row["budget"]);
        let reporting = row["reporting"].as_bool().unwrap();
        // the smallest budget the build passes under
        let mut low = 1;
        let mut high = budget * 4 + 64;
        if !run(&row["flat"], reporting, high) {
            check.eq("passes at all", false, true);
            continue;
        }
        while low < high {
            let middle = (low + high) / 2;
            if run(&row["flat"], reporting, middle) {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        check.eq("smallest budget", low, budget);
    }
    check.finish("frame budgets", all.len());
}

#[test]
fn long_question_sequences_match_reference() {
    let all = rows("scripts_base_analysis_reach.jsonl");
    let mut check = Check::new();
    for (number, row) in all.iter().enumerate() {
        check.context = format!("reach row {number}");
        let mut tree: Tree<T> = Tree::new();
        let graph = Rc::new(synth_graph(&mut tree, &row["ops"]));
        let ps = Positions::new(&graph);
        let dominators = Rc::new(DominatorModel::new(single_model(&graph)));
        for (name, projection) in [("may", Projection::May), ("forward", Projection::Forward)] {
            let mut query = ReachabilityQuery::new(dominators.clone(), projection);
            for (step, op) in row["reaching"][name].as_array().unwrap().iter().enumerate() {
                let label = format!("{name} step {step} {op}");
                if op[0] == "between" {
                    let excluding = if op[4].is_null() { None } else { Some(ps.at(&op[4])) };
                    let got = query.any_between(&graph, ps.at(&op[1]), ps.at(&op[2]), ps.many(&op[3]), excluding);
                    check.eq(&label, got, op[5].as_bool().unwrap());
                } else {
                    let defs: Vec<(i64, CfgNode)> = op[2].as_array().unwrap().iter().map(|d| (d[0].as_i64().unwrap(), ps.at(&d[1]))).collect();
                    let order = query.order(&graph, &defs);
                    let got = order.borrow_mut().reaching(&mut query, &graph, ps.at(&op[1]), ps.many(&op[3]), op[4].as_bool().unwrap());
                    check.eq(&label, got, op[5].as_i64());
                }
            }
        }
    }
    check.finish("long question sequences", all.len());
}

#[allow(dead_code)]
fn _uses(model: &Model) -> bool {
    model.graph_of(model.graphs.keys().next().copied().unwrap()).is_some()
}
