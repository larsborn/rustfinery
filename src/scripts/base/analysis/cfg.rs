//! Per-body control-flow graphs, independent of the language they come from: a port of
//! `refinery.lib.scripts.analysis.cfg`.
//!
//! # How the reference maps onto this
//!
//! - A `CfgNode` object is a [`CfgNode`] handle (`Copy`): the serial number of its graph and its
//!   index in the arena of that graph. Handle equality is `is`, and the maps of the reference
//!   keyed by `id(node)` are keyed by the handle. The fields of the object (`element`,
//!   `successors`, `predecessors`, `is_resumption_hub`, `is_hub_bound`, `graph`) are read through
//!   the graph: [`ControlFlowGraph::element`], [`ControlFlowGraph::successors`], ... A handle
//!   whose serial is not that of the graph belongs to another body (`node.graph is not graph`).
//! - A node is created in the arena and *appended* to [`ControlFlowGraph::nodes`] apart, because
//!   the reference does the same for one node class (PowerShell's report node joins `nodes` only
//!   once something reaches it); the builder methods do both, as the reference does.
//! - The sets of node ids the reference returns (`frozenset[int]`) are [`CfgSet`]s. A Python set
//!   of `id()` values iterates in an order that depends on memory addresses; every caller only
//!   tests membership or size, and the order here is insertion order.
//! - `CfgBuilder` is the trait [`CfgBuilder`]: a language implements `state`, `body_blocks` and
//!   `statement`, and overrides what the subclasses of the reference override (`block`,
//!   `member`, `offers`, `escape`, `handler_body_guard`, `evaluated`, `draw`). Where an override
//!   calls `super()`, it calls the `base_*` method of the same name. Every field the reference
//!   keeps on the builder (`cfg`, `_handlers`, `_targets`, `_finalizers`, `_resumptions`,
//!   `_pending_labels`) is a public field of [`BuilderState`], since the PowerShell builder
//!   reads and swaps them.
//! - Every builder method takes the [`Tree`] and counts the interpreter frames of the method it
//!   mirrors (see the README of `base`): a method on the recursion path (`statement` and the
//!   shapes) gives up and returns at once where the reference raises `RecursionError`; a leaf
//!   method (edges, nodes) still does its work and only notes the failure, so the state of the
//!   builder stays consistent until the caller reads `tree.failed()` and discards the graph.

use std::any::Any;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use indexmap::{IndexMap, IndexSet};

use super::components::Condensation;
use crate::error::Error;
use crate::scripts::base::tree::{Kind, NodeId, Tree};

// ----------------------------------------------------------------------------------------------
// Nodes, edges, projections
// ----------------------------------------------------------------------------------------------

/// One vertex of a control-flow graph (`CfgNode`), named by its graph and its index there.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CfgNode {
    graph: u32,
    index: u32,
}

impl CfgNode {
    /// The index of the node in the arena of its graph, which is the order of creation.
    pub fn index(self) -> usize {
        self.index as usize
    }

    /// The serial number of the graph the node belongs to ([`ControlFlowGraph::serial`]).
    pub fn graph_serial(self) -> u32 {
        self.graph
    }
}

impl std::fmt::Debug for CfgNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "g{}:{}", self.graph, self.index)
    }
}

/// A set of graph nodes: what the reference returns as a `frozenset` of node ids.
pub type CfgSet = IndexSet<CfgNode>;

/// `CfgEdge`: what an edge says about the run that takes it (an `enum.Flag`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CfgEdge(u8);

impl CfgEdge {
    pub const NORMAL: CfgEdge = CfgEdge(1);
    pub const ERROR_CARRYING: CfgEdge = CfgEdge(2);
    pub const RESUMPTION_HUB: CfgEdge = CfgEdge(4);
    pub const RESUMPTION_FORWARD: CfgEdge = CfgEdge(8);

    /// The flag value of the reference (`.value`).
    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn from_bits(bits: u8) -> CfgEdge {
        CfgEdge(bits & 15)
    }

    /// `bool(self & other)`.
    pub fn intersects(self, other: CfgEdge) -> bool {
        self.0 & other.0 != 0
    }

    /// `self & other == other`.
    pub fn contains(self, other: CfgEdge) -> bool {
        self.0 & other.0 == other.0
    }
}

impl std::ops::BitOr for CfgEdge {
    type Output = CfgEdge;
    fn bitor(self, other: CfgEdge) -> CfgEdge {
        CfgEdge(self.0 | other.0)
    }
}

/// `RAISE_TAKEN`: the kinds an edge is taken along only on runs where its source threw.
pub const RAISE_TAKEN: CfgEdge = CfgEdge(2 | 4 | 8);

/// `Projection`: which reading of a resuming handler a walk is asked for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Projection {
    May,
    Forward,
}

impl Projection {
    /// `Projection.successors`.
    pub fn successors(self, graph: &ControlFlowGraph, node: CfgNode) -> Vec<CfgNode> {
        if self == Projection::May {
            return graph.successors(node).to_vec();
        }
        if graph.is_resumption_hub(node) {
            return Vec::new();
        }
        graph.successors(node).iter().copied().filter(|&target| !graph.is_resumption_hub(target)).collect()
    }

    /// `Projection.predecessors`.
    pub fn predecessors(self, graph: &ControlFlowGraph, node: CfgNode) -> Vec<CfgNode> {
        if self == Projection::May {
            return graph.predecessors(node).to_vec();
        }
        if graph.is_resumption_hub(node) {
            return Vec::new();
        }
        graph.predecessors(node).iter().copied().filter(|&source| !graph.is_resumption_hub(source)).collect()
    }

    /// `Projection.successors` or `Projection.predecessors`.
    pub fn adjacent(self, graph: &ControlFlowGraph, node: CfgNode, forward: bool) -> Vec<CfgNode> {
        if forward {
            self.successors(graph, node)
        } else {
            self.predecessors(graph, node)
        }
    }

    /// `Projection.declines_the_hub`.
    pub fn declines_the_hub(self) -> bool {
        self == Projection::Forward
    }
}

/// `ArmFlow`: what an arm of a multi-way branch may reach when control runs off its end.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ArmFlow {
    Exclusive,
    Sequential,
    Cumulative,
}

/// The fields of a `CfgNode` object.
#[derive(Clone, Debug)]
pub struct NodeData {
    pub element: Option<NodeId>,
    successors: Vec<CfgNode>,
    predecessors: Vec<CfgNode>,
    is_resumption_hub: bool,
    is_hub_bound: bool,
}

// ----------------------------------------------------------------------------------------------
// The graph
// ----------------------------------------------------------------------------------------------

static SERIAL: AtomicU32 = AtomicU32::new(1);

/// `ControlFlowGraph`: the control-flow graph of one function or script body.
pub struct ControlFlowGraph {
    serial: u32,
    /// The node that owns the body.
    pub owner: NodeId,
    pub entry: CfgNode,
    pub exit: CfgNode,
    data: Vec<NodeData>,
    nodes: Vec<CfgNode>,
    node_of: HashMap<NodeId, CfgNode>,
    edge_kinds: HashMap<(u32, u32), CfgEdge>,
    hub_bound: CfgSet,
    resuming: bool,
    completions: IndexMap<NodeId, Vec<CfgNode>>,
    spans: IndexMap<NodeId, Range<usize>>,
    frozen: bool,
    reached_after: RefCell<HashMap<(CfgNode, bool), Rc<CfgSet>>>,
    positions: OnceCell<HashMap<CfgNode, usize>>,
    condensations: RefCell<HashMap<Projection, Rc<Condensation<CfgNode>>>>,
    derived: RefCell<HashMap<&'static str, Rc<dyn Any>>>,
}

impl std::fmt::Debug for ControlFlowGraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ControlFlowGraph(g{}, owner {:?}, {} nodes)", self.serial, self.owner, self.nodes.len())
    }
}

impl ControlFlowGraph {
    pub fn new(owner: NodeId) -> ControlFlowGraph {
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let mut graph = ControlFlowGraph {
            serial,
            owner,
            entry: CfgNode { graph: serial, index: 0 },
            exit: CfgNode { graph: serial, index: 1 },
            data: Vec::new(),
            nodes: Vec::new(),
            node_of: HashMap::new(),
            edge_kinds: HashMap::new(),
            hub_bound: CfgSet::new(),
            resuming: false,
            completions: IndexMap::new(),
            spans: IndexMap::new(),
            frozen: false,
            reached_after: RefCell::new(HashMap::new()),
            positions: OnceCell::new(),
            condensations: RefCell::new(HashMap::new()),
            derived: RefCell::new(HashMap::new()),
        };
        let entry = graph.create_node(None);
        let exit = graph.create_node(None);
        graph.append_node(entry);
        graph.append_node(exit);
        graph
    }

    /// The serial number that tells the graphs of one process apart; the handles of its nodes
    /// carry it.
    pub fn serial(&self) -> u32 {
        self.serial
    }

    /// Whether `node` is a node of this graph (`node.graph is self`).
    pub fn holds(&self, node: CfgNode) -> bool {
        node.graph == self.serial
    }

    /// `nodes`: the nodes of the graph in the order they were appended.
    pub fn nodes(&self) -> &[CfgNode] {
        &self.nodes
    }

    fn data(&self, node: CfgNode) -> &NodeData {
        debug_assert!(self.holds(node), "{:?} is not a node of {:?}", node, self);
        &self.data[node.index as usize]
    }

    fn data_mut(&mut self, node: CfgNode) -> &mut NodeData {
        debug_assert!(self.holds(node), "{:?} is not a node of {:?}", node, self);
        &mut self.data[node.index as usize]
    }

    /// `node.element`.
    pub fn element(&self, node: CfgNode) -> Option<NodeId> {
        self.data(node).element
    }

    /// `node.successors`.
    pub fn successors(&self, node: CfgNode) -> &[CfgNode] {
        &self.data(node).successors
    }

    /// `node.predecessors`.
    pub fn predecessors(&self, node: CfgNode) -> &[CfgNode] {
        &self.data(node).predecessors
    }

    /// `node.is_resumption_hub`.
    pub fn is_resumption_hub(&self, node: CfgNode) -> bool {
        self.data(node).is_resumption_hub
    }

    /// `node.is_hub_bound`.
    pub fn is_hub_bound(&self, node: CfgNode) -> bool {
        self.data(node).is_hub_bound
    }

    /// `CfgNode(graph, element)`: a node of this graph that is not yet in [`nodes`](Self::nodes).
    /// The builder methods append what they create; this is for a language whose node joins
    /// the list later (`Ps1ReportNode`).
    pub fn create_node(&mut self, element: Option<NodeId>) -> CfgNode {
        let node = CfgNode { graph: self.serial, index: self.data.len() as u32 };
        self.data.push(NodeData { element, successors: Vec::new(), predecessors: Vec::new(), is_resumption_hub: false, is_hub_bound: false });
        node
    }

    /// `graph.nodes.append(node)`.
    pub fn append_node(&mut self, node: CfgNode) {
        debug_assert!(self.holds(node));
        self.nodes.push(node);
    }

    /// `_node_of[id(element)] = node`.
    pub fn set_node_of(&mut self, element: NodeId, node: CfgNode) {
        self.node_of.insert(element, node);
    }

    /// `freeze`: the graph accepts no edge after this.
    pub fn freeze(&mut self) {
        self.frozen = true;
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    fn position(&self, node: CfgNode) -> Option<usize> {
        if !self.holds(node) {
            return None;
        }
        self.positions.get_or_init(|| self.nodes.iter().enumerate().map(|(position, &node)| (node, position)).collect()).get(&node).copied()
    }

    /// `same_as`: whether `other` is this graph built again.
    pub fn same_as(&self, other: &ControlFlowGraph) -> bool {
        if other.owner != self.owner || other.nodes.len() != self.nodes.len() || other.resuming != self.resuming {
            return false;
        }
        let mine: HashMap<CfgNode, usize> = self.nodes.iter().enumerate().map(|(p, &n)| (n, p)).collect();
        let theirs: HashMap<CfgNode, usize> = other.nodes.iter().enumerate().map(|(p, &n)| (n, p)).collect();
        // The reference raises `KeyError` where an edge leads to a node that is not in `nodes`;
        // such a graph is never the same as another here.
        let place = |map: &HashMap<CfgNode, usize>, list: &[CfgNode]| -> Option<Vec<usize>> { list.iter().map(|n| map.get(n).copied()).collect() };
        for (&a, &b) in self.nodes.iter().zip(other.nodes.iter()) {
            let (da, db) = (self.data(a), other.data(b));
            if da.element != db.element || da.is_resumption_hub != db.is_resumption_hub || da.is_hub_bound != db.is_hub_bound {
                return false;
            }
            let (sa, sb) = (place(&mine, &da.successors), place(&theirs, &db.successors));
            let (pa, pb) = (place(&mine, &da.predecessors), place(&theirs, &db.predecessors));
            if sa.is_none() || sa != sb || pa.is_none() || pa != pb {
                return false;
            }
        }
        let kinds = |graph: &ControlFlowGraph, map: &HashMap<CfgNode, usize>| -> Option<HashMap<(usize, usize), CfgEdge>> {
            graph
                .edge_kinds
                .iter()
                .map(|(&(s, t), &kind)| {
                    let s = map.get(&CfgNode { graph: graph.serial, index: s })?;
                    let t = map.get(&CfgNode { graph: graph.serial, index: t })?;
                    Some(((*s, *t), kind))
                })
                .collect()
        };
        let hubs = |graph: &ControlFlowGraph, map: &HashMap<CfgNode, usize>| -> Option<HashSet<usize>> {
            graph.hub_bound.iter().map(|n| map.get(n).copied()).collect()
        };
        let placed = |graph: &ControlFlowGraph, map: &HashMap<CfgNode, usize>| -> Option<HashMap<NodeId, usize>> {
            graph.node_of.iter().map(|(&key, n)| map.get(n).map(|&p| (key, p))).collect()
        };
        let (ka, kb) = (kinds(self, &mine), kinds(other, &theirs));
        let (ha, hb) = (hubs(self, &mine), hubs(other, &theirs));
        let (na, nb) = (placed(self, &mine), placed(other, &theirs));
        if ka.is_none() || ka != kb || ha.is_none() || ha != hb || na.is_none() || na != nb {
            return false;
        }
        if self.spans.len() != other.spans.len() || self.spans.keys().any(|key| !other.spans.contains_key(key)) {
            return false;
        }
        if self.completions.len() != other.completions.len() || self.completions.keys().any(|key| !other.completions.contains_key(key)) {
            return false;
        }
        for (key, span) in &self.spans {
            if other.spans[key] != *span {
                return false;
            }
        }
        for (key, ends) in &self.completions {
            let a = place(&mine, ends);
            if a.is_none() || a != place(&theirs, &other.completions[key]) {
                return false;
            }
        }
        true
    }

    /// `node_of`: the graph node standing for `element`.
    pub fn node_of(&self, element: NodeId) -> Option<CfgNode> {
        self.node_of.get(&element).copied()
    }

    /// `completion_of`: the nodes from which normal control falls through past `statement`, a
    /// member of a statement sequence this graph was built from.
    pub fn completion_of(&self, statement: NodeId) -> Option<&[CfgNode]> {
        self.completions.get(&statement).map(|ends| ends.as_slice())
    }

    /// `built_for`: the nodes built for `statement`, a member of a statement sequence.
    pub fn built_for(&self, statement: NodeId) -> Option<&[CfgNode]> {
        let span = self.spans.get(&statement)?;
        let stop = span.end.min(self.nodes.len());
        Some(&self.nodes[span.start.min(stop)..stop])
    }

    /// `builder_of`: a test for whether a node was built for one of `statements`.
    pub fn builder_of(&self, statements: impl IntoIterator<Item = NodeId>) -> Option<BuiltFor<'_>> {
        let mut spans: Vec<Range<usize>> = Vec::new();
        for statement in statements {
            spans.push(self.spans.get(&statement)?.clone());
        }
        spans.sort_by_key(|span| (span.start, std::cmp::Reverse(span.end)));
        let mut starts: Vec<usize> = Vec::new();
        let mut stops: Vec<usize> = Vec::new();
        for span in spans {
            if let Some(&last) = stops.last() {
                if span.start < last {
                    continue;
                }
            }
            starts.push(span.start);
            stops.push(span.end);
        }
        Some(BuiltFor { graph: self, starts, stops })
    }

    /// The span `member` recorded for `statement`, as positions in [`nodes`](Self::nodes).
    pub fn span_of(&self, statement: NodeId) -> Option<Range<usize>> {
        self.spans.get(&statement).cloned()
    }

    /// `edge_kind`: what the edges from `source` to `target` say.
    pub fn edge_kind(&self, source: CfgNode, target: CfgNode) -> CfgEdge {
        self.edge_kinds.get(&(source.index, target.index)).copied().unwrap_or(CfgEdge::NORMAL)
    }

    fn stored_kind(&self, source: CfgNode, target: CfgNode) -> Option<CfgEdge> {
        if !self.holds(source) || !self.holds(target) {
            return None;
        }
        self.edge_kinds.get(&(source.index, target.index)).copied()
    }

    /// `completes_into`: whether a plain edge joins the two.
    pub fn completes_into(&self, source: CfgNode, target: CfgNode) -> bool {
        match self.stored_kind(source, target) {
            None => true,
            Some(kind) => kind.intersects(CfgEdge::NORMAL),
        }
    }

    /// `is_exceptional`: whether the error travels along the edge.
    pub fn is_exceptional(&self, source: CfgNode, target: CfgNode) -> bool {
        self.stored_kind(source, target).unwrap_or(CfgEdge::NORMAL).intersects(CfgEdge::ERROR_CARRYING)
    }

    /// `raise_taken`: whether the edge is taken only when `source` throws.
    pub fn raise_taken(&self, source: CfgNode, target: CfgNode) -> bool {
        self.stored_kind(source, target).unwrap_or(CfgEdge::NORMAL).intersects(RAISE_TAKEN)
    }

    /// `exit_reach`: the nodes reached from `source` by first leaving it normally, and those
    /// reached by first leaving it along a raise-taken edge.
    pub fn exit_reach(&self, source: CfgNode) -> (Rc<CfgSet>, Rc<CfgSet>) {
        (self.reached_after_cached(source, false), self.reached_after_a_throw(source))
    }

    /// `reached_after_a_throw`.
    pub fn reached_after_a_throw(&self, source: CfgNode) -> Rc<CfgSet> {
        self.reached_after_cached(source, true)
    }

    fn reached_after_cached(&self, source: CfgNode, raising: bool) -> Rc<CfgSet> {
        if let Some(found) = self.reached_after.borrow().get(&(source, raising)) {
            return found.clone();
        }
        let found = Rc::new(self.reached_after_uncached(source, raising));
        self.reached_after.borrow_mut().insert((source, raising), found.clone());
        found
    }

    fn reached_after_uncached(&self, source: CfgNode, raising: bool) -> CfgSet {
        let mut seen = CfgSet::new();
        let mut stack = Vec::new();
        for &successor in self.successors(source) {
            let leaves = if raising { self.raise_taken(source, successor) } else { self.completes_into(source, successor) };
            if !leaves {
                continue;
            }
            if seen.insert(successor) {
                stack.push(successor);
            }
        }
        while let Some(node) = stack.pop() {
            for &successor in self.successors(node) {
                if seen.insert(successor) {
                    stack.push(successor);
                }
            }
        }
        seen
    }

    /// `hub_bound`: the nodes `is_hub_bound` is set on.
    pub fn hub_bound(&self) -> &CfgSet {
        &self.hub_bound
    }

    /// `carries_resumption`.
    pub fn carries_resumption(&self) -> bool {
        self.resuming
    }

    /// `reading`: `projection` where the graph carries resumption, `Projection::May` otherwise.
    pub fn reading(&self, projection: Projection) -> Projection {
        if self.resuming {
            projection
        } else {
            Projection::May
        }
    }

    /// `condensation`: the graph condensed under `projection`, kept per reading. The walk starts
    /// at the entry.
    pub fn condensation(&self, projection: Projection) -> Rc<Condensation<CfgNode>> {
        let reading = self.reading(projection);
        if let Some(found) = self.condensations.borrow().get(&reading) {
            return found.clone();
        }
        let mut start = vec![self.entry];
        start.extend_from_slice(&self.nodes);
        let found = Rc::new(Condensation::new(start, |&node| reading.successors(self, node)));
        self.condensations.borrow_mut().insert(reading, found.clone());
        found
    }

    /// `derived`: what `derive` computes from this graph alone, kept under `key`. The value of
    /// one key always has one type; asking with another panics.
    pub fn derived<T: Any>(&self, key: &'static str, derive: impl FnOnce() -> T) -> Rc<T> {
        let kept = self.derived.borrow().get(key).cloned();
        if let Some(value) = kept {
            return value.downcast::<T>().expect("one type per derived key");
        }
        let value = Rc::new(derive());
        self.derived.borrow_mut().insert(key, value.clone());
        value
    }

    // ---- writes the builder makes -------------------------------------------------------------

    /// `_draw`: an edge carrying `kind`. Returns the number of interpreter frames the flag
    /// arithmetic of the reference takes below `_draw` (for the frame count of the builder).
    fn draw(&mut self, source: CfgNode, target: CfgNode, kind: CfgEdge) -> usize {
        // `RuntimeError('an edge was drawn into a graph after its build')` in the reference; the
        // builder hands its graph out only once it is done, so this cannot be reached through it.
        assert!(!self.frozen, "an edge was drawn into a graph after its build");
        let mut depth = 0;
        if !self.edge_kinds.is_empty() || kind != CfgEdge::NORMAL {
            let key = (source.index, target.index);
            match self.edge_kinds.get(&key).copied() {
                None => {
                    if kind != CfgEdge::NORMAL {
                        // `_joined` and its generator, then `Flag.__or__` and the class call.
                        depth = 2;
                        let joined = self.joined(source, target);
                        if joined {
                            depth = 3;
                            self.edge_kinds.insert(key, CfgEdge::NORMAL | kind);
                        } else {
                            self.edge_kinds.insert(key, kind);
                        }
                    }
                }
                Some(carried) => {
                    depth = 1;
                    if !carried.contains(kind) {
                        depth = 3;
                        self.edge_kinds.insert(key, carried | kind);
                    }
                }
            }
        }
        self.data_mut(source).successors.push(target);
        self.data_mut(target).predecessors.push(source);
        depth
    }

    fn joined(&self, source: CfgNode, target: CfgNode) -> bool {
        let successors = self.successors(source);
        let predecessors = self.predecessors(target);
        if successors.len() <= predecessors.len() {
            successors.contains(&target)
        } else {
            predecessors.contains(&source)
        }
    }
}

/// What [`ControlFlowGraph::builder_of`] returns: `holds(node)`.
pub struct BuiltFor<'a> {
    graph: &'a ControlFlowGraph,
    starts: Vec<usize>,
    stops: Vec<usize>,
}

impl BuiltFor<'_> {
    pub fn holds(&self, node: CfgNode) -> bool {
        let position = match self.graph.position(node) {
            Some(position) => position as isize,
            None => -1,
        };
        // `bisect_right(starts, position) - 1`
        let index = self.starts.partition_point(|&start| (start as isize) <= position) as isize - 1;
        index >= 0 && position < self.stops[index as usize] as isize
    }
}

// ----------------------------------------------------------------------------------------------
// Walks
// ----------------------------------------------------------------------------------------------

/// `distinct`: `nodes` with every repetition dropped, in first-seen order.
pub fn distinct(nodes: impl IntoIterator<Item = CfgNode>) -> Vec<CfgNode> {
    let mut seen = HashSet::new();
    nodes.into_iter().filter(|node| seen.insert(*node)).collect()
}

fn split_sources(graph: &ControlFlowGraph, sources: Vec<CfgNode>, forward: bool, projection: Projection) -> (Vec<CfgNode>, Vec<CfgNode>, bool) {
    // `any(node.graph.carries_resumption for node in sources)`: every source is a node of `graph`.
    let declines = projection.declines_the_hub() && !sources.is_empty() && graph.carries_resumption();
    if declines && forward {
        let coarse: Vec<CfgNode> = sources.iter().copied().filter(|&node| graph.is_hub_bound(node)).collect();
        if !coarse.is_empty() {
            let precise = sources.into_iter().filter(|&node| !graph.is_hub_bound(node)).collect();
            return (coarse, precise, true);
        }
    }
    (Vec::new(), sources, declines)
}

fn sweep(graph: &ControlFlowGraph, mut stack: Vec<CfgNode>, seen: &mut CfgSet, forward: bool, declines: bool) {
    while let Some(node) = stack.pop() {
        if declines && graph.is_resumption_hub(node) {
            continue;
        }
        let neighbours = if forward { graph.successors(node) } else { graph.predecessors(node) };
        for &neighbour in neighbours {
            if seen.contains(&neighbour) {
                continue;
            }
            if declines && graph.is_resumption_hub(neighbour) {
                continue;
            }
            seen.insert(neighbour);
            stack.push(neighbour);
        }
    }
}

/// `flood`: the nodes reachable from any of `sources`, each included, over successors when
/// `forward` and predecessors otherwise, under `projection`. Every source must be a node of
/// `graph` (the reference reads each source's own graph; the callers of the reference only ever
/// flood within one graph).
pub fn flood(graph: &ControlFlowGraph, sources: impl IntoIterator<Item = CfgNode>, forward: bool, projection: Projection) -> CfgSet {
    let (coarse, precise, declines) = split_sources(graph, distinct(sources), forward, projection);
    let mut seen: CfgSet = coarse.iter().copied().collect();
    if !coarse.is_empty() {
        sweep(graph, coarse, &mut seen, true, false);
    }
    let pending: Vec<CfgNode> = precise.into_iter().filter(|node| !seen.contains(node)).collect();
    seen.extend(pending.iter().copied());
    sweep(graph, pending, &mut seen, forward, declines);
    seen
}

/// `walk_reading`: the reading `flood` walks `source` alone under.
pub fn walk_reading(graph: &ControlFlowGraph, source: CfgNode, forward: bool, projection: Projection) -> Projection {
    let (coarse, _, _) = split_sources(graph, vec![source], forward, projection);
    if !coarse.is_empty() {
        Projection::May
    } else {
        graph.reading(projection)
    }
}

/// `reachable_from_any`: forward over every path the graph draws.
pub fn reachable_from_any(graph: &ControlFlowGraph, sources: impl IntoIterator<Item = CfgNode>) -> CfgSet {
    flood(graph, sources, true, Projection::May)
}

/// `normal_reach`: forward over plain edges only, never expanding through a node of `barrier`.
pub fn normal_reach(graph: &ControlFlowGraph, sources: impl IntoIterator<Item = CfgNode>, barrier: impl IntoIterator<Item = CfgNode>) -> CfgSet {
    let barrier: HashSet<CfgNode> = barrier.into_iter().collect();
    let mut seen: HashSet<CfgNode> = barrier.clone();
    let mut order = CfgSet::new();
    let mut stack = Vec::new();
    for source in sources {
        if seen.insert(source) {
            order.insert(source);
            stack.push(source);
        }
    }
    while let Some(node) = stack.pop() {
        for target in plain_successors(graph, node) {
            if seen.insert(target) {
                order.insert(target);
                stack.push(target);
            }
        }
    }
    order
}

/// `plain_successors`: the successors reached over a `NORMAL` edge.
pub fn plain_successors(graph: &ControlFlowGraph, node: CfgNode) -> Vec<CfgNode> {
    distinct(graph.successors(node).iter().copied().filter(|&target| graph.completes_into(node, target)))
}

/// `plain_predecessors`: the reverse of [`plain_successors`].
pub fn plain_predecessors(graph: &ControlFlowGraph, node: CfgNode) -> Vec<CfgNode> {
    distinct(graph.predecessors(node).iter().copied().filter(|&source| graph.completes_into(source, node)))
}

/// A set of label bits: the Python `int` the reference ORs label bits into.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct LabelBits(Vec<u64>);

impl LabelBits {
    pub fn bit(index: usize) -> LabelBits {
        let mut words = vec![0; index / 64 + 1];
        words[index / 64] = 1 << (index % 64);
        LabelBits(words)
    }

    pub fn or(mut self, other: &LabelBits) -> LabelBits {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        for (word, &more) in self.0.iter_mut().zip(other.0.iter()) {
            *word |= more;
        }
        self
    }

    pub fn has(&self, index: usize) -> bool {
        self.0.get(index / 64).is_some_and(|word| word & (1 << (index % 64)) != 0)
    }
}

/// `LabelledReach`: which of several labelled sets of sources reach each node.
pub struct LabelledReach<L> {
    bits: IndexMap<L, usize>,
    walks: Vec<(Rc<Condensation<CfgNode>>, Vec<LabelBits>)>,
}

impl<L: std::hash::Hash + Eq> LabelledReach<L> {
    /// `reaches`: whether `label` reaches `node`.
    pub fn reaches(&self, label: &L, node: CfgNode) -> bool {
        let Some(&bit) = self.bits.get(label) else {
            return false;
        };
        for (condensation, masks) in &self.walks {
            if let Some(number) = condensation.number_of(&node) {
                if masks[number].has(bit) {
                    return true;
                }
            }
        }
        false
    }
}

fn label_walk(
    graph: &ControlFlowGraph,
    seeds: &IndexMap<CfgNode, LabelBits>,
    reading: Projection,
    forward: bool,
) -> (Rc<Condensation<CfgNode>>, Vec<LabelBits>) {
    let condensation = Condensation::new(seeds.keys().copied().collect::<Vec<_>>(), |&node| reading.adjacent(graph, node, forward));
    let masks = condensation.accumulate(
        |number| {
            let mut mask = LabelBits::default();
            for member in &condensation.components[number] {
                if let Some(seeded) = seeds.get(member) {
                    mask = mask.or(seeded);
                }
            }
            mask
        },
        |value, other| value.or(other),
        false,
    );
    (Rc::new(condensation), masks)
}

/// `flood_labels`: `flood` for every label of `sources` in one walk. The labels are taken in
/// the order given; a label named twice keeps its first bit and gains the nodes of both.
pub fn flood_labels<L: std::hash::Hash + Eq + Clone>(
    graph: &ControlFlowGraph,
    sources: &[(L, Vec<CfgNode>)],
    forward: bool,
    projection: Projection,
) -> LabelledReach<L> {
    let mut bits: IndexMap<L, usize> = IndexMap::new();
    let mut seeds: IndexMap<CfgNode, LabelBits> = IndexMap::new();
    for (label, nodes) in sources {
        let count = bits.len();
        let bit = *bits.entry(label.clone()).or_insert(count);
        let mask = LabelBits::bit(bit);
        for &node in nodes {
            let entry = seeds.entry(node).or_default();
            *entry = std::mem::take(entry).or(&mask);
        }
    }
    let (coarse, precise, declines) = split_sources(graph, seeds.keys().copied().collect(), forward, projection);
    let mut walks = Vec::new();
    for (nodes, reading) in [(coarse, Projection::May), (precise, if declines { projection } else { Projection::May })] {
        if !nodes.is_empty() {
            let part: IndexMap<CfgNode, LabelBits> = nodes.iter().map(|node| (*node, seeds[node].clone())).collect();
            walks.push(label_walk(graph, &part, reading, forward));
        }
    }
    LabelledReach { bits, walks }
}

/// `require_sources_in`: refuse a source that is a node of another body (`ValueError`).
pub fn require_sources_in(graph: &ControlFlowGraph, sources: &[CfgNode]) -> Result<(), Error> {
    for source in sources {
        if !graph.holds(*source) {
            return Err(Error::Value(
                "a source of a forward flood belongs to another body: the two facts this walk \
                 reads are recorded per graph, so such a source reads as neither a hub nor \
                 hub-bound and takes the precise walk over what this graph calls plain flow"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// `reachable_forward_from_any`: forward, declining the resumption hub.
pub fn reachable_forward_from_any(graph: &ControlFlowGraph, sources: impl IntoIterator<Item = CfgNode>) -> Result<CfgSet, Error> {
    let sources: Vec<CfgNode> = sources.into_iter().collect();
    require_sources_in(graph, &sources)?;
    Ok(flood(graph, sources, true, Projection::Forward))
}

/// `reachable_forward_labels`: [`reachable_forward_from_any`] for every label at once.
pub fn reachable_forward_labels<L: std::hash::Hash + Eq + Clone>(
    graph: &ControlFlowGraph,
    sources: &[(L, Vec<CfgNode>)],
) -> Result<LabelledReach<L>, Error> {
    for (_, nodes) in sources {
        require_sources_in(graph, nodes)?;
    }
    Ok(flood_labels(graph, sources, true, Projection::Forward))
}

// ----------------------------------------------------------------------------------------------
// Locating elements
// ----------------------------------------------------------------------------------------------

/// The graphs of one script by owner, in the order they were built (`dict[int, ControlFlowGraph]`).
pub type Graphs = IndexMap<NodeId, Rc<ControlFlowGraph>>;

/// `ElementLocator`: maps an element to the graph whose node evaluates it. The language's
/// `apart` answer is passed to [`locate`](Self::locate) rather than kept, so the locator itself
/// does not depend on the node type.
#[derive(Default)]
pub struct ElementLocator {
    element_graph: HashMap<NodeId, Rc<ControlFlowGraph>>,
}

impl ElementLocator {
    pub fn new(graphs: &Graphs) -> ElementLocator {
        let mut element_graph = HashMap::new();
        for graph in graphs.values() {
            for &node in graph.nodes() {
                if let Some(element) = graph.element(node) {
                    element_graph.insert(element, graph.clone());
                }
            }
        }
        ElementLocator { element_graph }
    }

    /// `update`: the locator of a graph set that differs by `dropped` and `added`.
    pub fn update<'a>(
        &mut self,
        dropped: impl IntoIterator<Item = &'a Rc<ControlFlowGraph>>,
        added: impl IntoIterator<Item = &'a Rc<ControlFlowGraph>>,
    ) {
        for graph in dropped {
            for &node in graph.nodes() {
                if let Some(element) = graph.element(node) {
                    if self.element_graph.get(&element).is_some_and(|found| Rc::ptr_eq(found, graph)) {
                        self.element_graph.remove(&element);
                    }
                }
            }
        }
        for graph in added {
            for &node in graph.nodes() {
                if let Some(element) = graph.element(node) {
                    self.element_graph.insert(element, graph.clone());
                }
            }
        }
    }

    /// `same_as`: whether `other` places every element in a graph of the same owner.
    pub fn same_as(&self, other: &ElementLocator) -> bool {
        self.element_graph.len() == other.element_graph.len()
            && self.element_graph.iter().all(|(key, graph)| other.element_graph.get(key).is_some_and(|theirs| theirs.owner == graph.owner))
    }

    /// The graph `element` is placed in, if any.
    pub fn graph_of_element(&self, element: NodeId) -> Option<&Rc<ControlFlowGraph>> {
        self.element_graph.get(&element)
    }

    /// `node_of`: the node standing for `element` in whichever graph owns it.
    pub fn node_of(&self, element: NodeId) -> Option<CfgNode> {
        self.element_graph.get(&element).and_then(|graph| graph.node_of(element))
    }

    /// `locate`: the graph and node evaluating `element`, climbing out of expressions, never
    /// across a step `apart(holder, part)` accepts.
    pub fn locate<K: Kind>(
        &self,
        tree: &Tree<K>,
        element: NodeId,
        apart: &dyn Fn(&Tree<K>, NodeId, NodeId) -> bool,
    ) -> Option<(Rc<ControlFlowGraph>, CfgNode)> {
        let mut cursor = element;
        loop {
            if let Some(graph) = self.element_graph.get(&cursor) {
                if let Some(node) = graph.node_of(cursor) {
                    return Some((graph.clone(), node));
                }
            }
            let holder = tree.parent(cursor)?;
            if apart(tree, holder, cursor) {
                return None;
            }
            cursor = holder;
        }
    }
}

/// What a flow model answers to the solvers above it: the methods of `ControlFlowModel` that
/// `DominatorModel` and `CycleModel` call, so that a language model that overrides them
/// (`JsControlFlowModel`) can stand in.
pub trait Flow<K: Kind> {
    fn graph_of(&self, owner: NodeId) -> Option<Rc<ControlFlowGraph>>;
    fn graph_around(&self, tree: &Tree<K>, statement: NodeId) -> Option<Rc<ControlFlowGraph>>;
    fn locate(&self, tree: &Tree<K>, element: NodeId) -> Option<(Rc<ControlFlowGraph>, CfgNode)>;
}

/// `apart(holder, part)` of a language.
pub type Apart<K> = Rc<dyn Fn(&Tree<K>, NodeId, NodeId) -> bool>;

/// `draws(holder)` of a language whose graphs leave some code out.
pub type Draws<K> = Rc<dyn Fn(&Tree<K>, NodeId) -> bool>;

/// `ControlFlowModel`: the per-body graphs of one script with the shared locator.
pub struct ControlFlowModel<K: Kind> {
    pub graphs: Graphs,
    apart: Apart<K>,
    draws: Option<Draws<K>>,
    locator: Rc<RefCell<ElementLocator>>,
}

impl<K: Kind> ControlFlowModel<K> {
    /// `ControlFlowModel(graphs, apart, locator)`.
    pub fn new(graphs: Graphs, apart: Apart<K>, locator: Option<Rc<RefCell<ElementLocator>>>) -> ControlFlowModel<K> {
        let locator = locator.unwrap_or_else(|| Rc::new(RefCell::new(ElementLocator::new(&graphs))));
        ControlFlowModel { graphs, apart, draws: None, locator }
    }

    /// The override of `draws` of a language whose graphs leave some code out.
    pub fn with_draws(mut self, draws: Draws<K>) -> ControlFlowModel<K> {
        self.draws = Some(draws);
        self
    }

    /// `locator`: shared with a model made from this one by an update.
    pub fn locator(&self) -> &Rc<RefCell<ElementLocator>> {
        &self.locator
    }

    pub fn apart(&self) -> &Apart<K> {
        &self.apart
    }

    /// `draws`: whether the graphs draw the code `holder` holds.
    pub fn draws(&self, tree: &Tree<K>, holder: NodeId) -> bool {
        match &self.draws {
            Some(draws) => draws(tree, holder),
            None => true,
        }
    }

    /// `built_from`: whether `statement` is a member of a sequence a graph was built from.
    pub fn built_from(&self, statement: NodeId) -> bool {
        self.graphs.values().any(|graph| graph.built_for(statement).is_some())
    }

    /// `node_of`.
    pub fn node_of(&self, element: NodeId) -> Option<CfgNode> {
        self.locator.borrow().node_of(element)
    }

    /// The graph of this model a node belongs to (`node.graph`).
    pub fn graph_of_node(&self, node: CfgNode) -> Option<Rc<ControlFlowGraph>> {
        self.graphs.values().find(|graph| graph.holds(node)).cloned()
    }
}

impl<K: Kind> Flow<K> for ControlFlowModel<K> {
    fn graph_of(&self, owner: NodeId) -> Option<Rc<ControlFlowGraph>> {
        self.graphs.get(&owner).cloned()
    }

    fn graph_around(&self, tree: &Tree<K>, statement: NodeId) -> Option<Rc<ControlFlowGraph>> {
        let mut cursor = statement;
        while let Some(holder) = tree.parent(cursor) {
            if !self.draws(tree, holder) {
                return None;
            }
            if (self.apart)(tree, holder, cursor) {
                return self.graph_of(holder);
            }
            cursor = holder;
        }
        self.graph_of(cursor)
    }

    fn locate(&self, tree: &Tree<K>, element: NodeId) -> Option<(Rc<ControlFlowGraph>, CfgNode)> {
        self.locator.borrow().locate(tree, element, &*self.apart)
    }
}

/// `build_control_flow`: one graph for `root` and one for every node `owns_a_graph` accepts,
/// in the order of `root.walk()`. `builder` builds the graph of one owner (`builder(owner).build()`).
pub fn build_control_flow<K: Kind>(
    tree: &mut Tree<K>,
    root: NodeId,
    mut builder: impl FnMut(&mut Tree<K>, NodeId) -> ControlFlowGraph,
    mut owns_a_graph: impl FnMut(&Tree<K>, NodeId) -> bool,
) -> Graphs {
    let mut graphs = Graphs::new();
    if !tree.enter(1) {
        return graphs;
    }
    let graph = builder(tree, root);
    graphs.insert(root, Rc::new(graph));
    for node in tree.walk(root) {
        if tree.failed() {
            break;
        }
        if owns_a_graph(tree, node) {
            let graph = builder(tree, node);
            graphs.insert(node, Rc::new(graph));
        }
    }
    tree.leave(1);
    graphs
}

// ----------------------------------------------------------------------------------------------
// The builder
// ----------------------------------------------------------------------------------------------

/// The index of a [`Target`] in [`BuilderState::target_arena`]: the identity of a `_Target`.
pub type TargetId = usize;

/// `_Target`: a jump destination active while a breakable or continuable construct is built.
#[derive(Clone, Debug)]
pub struct Target {
    pub labels: Vec<String>,
    pub breaks: Vec<CfgNode>,
    pub continue_to: Option<CfgNode>,
    pub is_continuable: bool,
    pub is_breakable: bool,
    pub continues: Vec<CfgNode>,
    pub finalizers: usize,
}

impl Target {
    pub fn new(labels: Vec<String>, continue_to: Option<CfgNode>, is_continuable: bool, is_breakable: bool) -> Target {
        Target { labels, breaks: Vec::new(), continue_to, is_continuable, is_breakable, continues: Vec::new(), finalizers: 0 }
    }
}

/// `_Jump`: how a jump arrives at the construct it names.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Jump {
    Out,
    Back,
}

/// `_Finalizer`: a finalizer open while its guarded block is built.
#[derive(Clone, Debug)]
pub struct Finalizer {
    pub entry: CfgNode,
    pub passes_outward: bool,
    pub landings: IndexMap<(Jump, Option<TargetId>), Option<TargetId>>,
}

/// `Resumption`: one statement block whose handler set resumes it.
#[derive(Clone, Debug)]
pub struct Resumption {
    pub hub: CfgNode,
    pub slot: Option<CfgNode>,
}

/// The fields of `CfgBuilder`.
pub struct BuilderState {
    pub cfg: ControlFlowGraph,
    pub handlers: Vec<CfgNode>,
    /// `_targets`: the open targets, innermost last, as ids into `target_arena`.
    pub targets: Vec<TargetId>,
    /// Every target ever opened; a target outlives its place on the stack, as the object does.
    pub target_arena: Vec<Target>,
    pub finalizers: Vec<Finalizer>,
    pub resumptions: Vec<Resumption>,
    pub pending_labels: Vec<String>,
}

impl BuilderState {
    /// `CfgBuilder.__init__(owner)`.
    pub fn new(owner: NodeId) -> BuilderState {
        BuilderState {
            cfg: ControlFlowGraph::new(owner),
            handlers: Vec::new(),
            targets: Vec::new(),
            target_arena: Vec::new(),
            finalizers: Vec::new(),
            resumptions: Vec::new(),
            pending_labels: Vec::new(),
        }
    }

    pub fn target(&self, id: TargetId) -> &Target {
        &self.target_arena[id]
    }

    pub fn target_mut(&mut self, id: TargetId) -> &mut Target {
        &mut self.target_arena[id]
    }
}

/// Counts one frame of a leaf method: the work is done whatever the answer, and a `true` is
/// answered by [`leave`].
fn enter<K: Kind>(tree: &mut Tree<K>) -> bool {
    tree.enter(1)
}

fn leave<K: Kind>(tree: &mut Tree<K>, entered: bool) {
    if entered {
        tree.leave(1);
    }
}

/// `CfgBuilder`: single-pass construction of one graph by structural recursion over a body.
///
/// A language implements [`state`](Self::state), [`state_ref`](Self::state_ref),
/// [`body_blocks`](Self::body_blocks) and [`statement`](Self::statement), and overrides the
/// hooks the reference lets a subclass override. Each of its own methods counts its frames.
pub trait CfgBuilder<K: Kind> {
    fn state(&mut self) -> &mut BuilderState;
    fn state_ref(&self) -> &BuilderState;

    /// `body_blocks`: the statement blocks `owner` runs, in the order it runs them.
    fn body_blocks(&mut self, tree: &mut Tree<K>, owner: NodeId) -> Vec<Vec<NodeId>>;

    /// `statement`: add `statement` to the graph and report the frontier that follows it.
    fn statement(&mut self, tree: &mut Tree<K>, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode>;

    /// `block`: one statement block.
    fn block(&mut self, tree: &mut Tree<K>, statements: &[NodeId], frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        self.base_block(tree, statements, frontier)
    }

    /// `CfgBuilder.block`.
    fn base_block(&mut self, tree: &mut Tree<K>, statements: &[NodeId], frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let exits = self.sequence(tree, statements, frontier);
        tree.leave(1);
        exits
    }

    /// `member`: build `statement` as a member of a statement sequence.
    fn member(&mut self, tree: &mut Tree<K>, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        self.base_member(tree, statement, frontier)
    }

    /// `CfgBuilder.member`.
    fn base_member(&mut self, tree: &mut Tree<K>, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let _ = tree.probe(1); // `self.cfg.node_of`
        let exits = if self.state_ref().cfg.node_of(statement).is_some() {
            self.statement(tree, statement, frontier)
        } else {
            let start = self.state_ref().cfg.nodes.len();
            let exits = self.statement(tree, statement, frontier);
            let stop = self.state_ref().cfg.nodes.len();
            self.state().cfg.spans.insert(statement, start..stop);
            exits
        };
        tree.leave(1);
        exits
    }

    /// `offers`: whether the node for `element` gets an error edge to `target`.
    fn offers(&mut self, tree: &mut Tree<K>, _element: NodeId, _target: CfgNode) -> bool {
        let _ = tree.probe(1);
        true
    }

    /// `escape`: where an error goes once it gets past every handler of the construct closed.
    fn escape(&mut self, tree: &mut Tree<K>) -> CfgNode {
        self.base_escape(tree)
    }

    /// `CfgBuilder.escape`.
    fn base_escape(&mut self, tree: &mut Tree<K>) -> CfgNode {
        let entered = enter(tree);
        let target = self.unwinding(tree);
        leave(tree, entered);
        target
    }

    /// `handler_body_guard`: what guards the handler bodies of a guarded block without finalizer.
    fn handler_body_guard(&mut self, tree: &mut Tree<K>) -> Option<CfgNode> {
        let _ = tree.probe(1);
        None
    }

    /// `evaluated`: the nodes evaluating a part of a construct evaluated at a point of its own.
    fn evaluated(&mut self, tree: &mut Tree<K>, element: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        self.base_evaluated(tree, element, frontier)
    }

    /// `CfgBuilder.evaluated`.
    fn base_evaluated(&mut self, tree: &mut Tree<K>, element: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let exits = self.opaque(tree, element, frontier);
        tree.leave(1);
        exits
    }

    /// `draw`: the body of the owner, block by block.
    fn draw(&mut self, tree: &mut Tree<K>) {
        self.base_draw(tree)
    }

    /// `CfgBuilder.draw`.
    fn base_draw(&mut self, tree: &mut Tree<K>) {
        if !tree.enter(1) {
            return;
        }
        let owner = self.state_ref().cfg.owner;
        let mut frontier = vec![self.state_ref().cfg.entry];
        for statements in self.body_blocks(tree, owner) {
            frontier = self.block(tree, &statements, frontier);
        }
        let exit = self.state_ref().cfg.exit;
        self.link(tree, &frontier, exit);
        tree.leave(1);
    }

    /// `build`: the graph of the owner, drawn and frozen. The builder keeps an empty graph; a
    /// caller reads `tree.failed()` before it uses what this returns.
    fn build(&mut self, tree: &mut Tree<K>) -> ControlFlowGraph {
        if tree.enter(1) {
            self.draw(tree);
            self.state().cfg.freeze();
            tree.leave(1);
        }
        let owner = self.state_ref().cfg.owner;
        let mut graph = std::mem::replace(&mut self.state().cfg, ControlFlowGraph::new(owner));
        graph.freeze();
        graph
    }

    // ---- targets, finalizers ------------------------------------------------------------------

    /// `_open_target`: make `target` the innermost jump destination.
    fn open_target(&mut self, tree: &mut Tree<K>, mut target: Target) -> TargetId {
        let entered = enter(tree);
        let state = self.state();
        target.finalizers = state.finalizers.len();
        let id = state.target_arena.len();
        state.target_arena.push(target);
        state.targets.push(id);
        leave(tree, entered);
        id
    }

    /// `_leave`: send the jump `node` to `target` (the body exit where `None`) through every
    /// finalizer it leaves.
    fn leave_to(&mut self, tree: &mut Tree<K>, node: CfgNode, jump: Jump, target: Option<TargetId>) {
        let entered = enter(tree);
        let state = self.state_ref();
        let from = match target {
            None => 0,
            Some(id) => state.target(id).finalizers.min(state.finalizers.len()),
        };
        let crossed = state.finalizers.len() - from;
        if crossed == 0 {
            self.arrive(tree, node, jump, target);
        } else {
            let innermost = state.finalizers.last().expect("crossed").entry;
            self.add_edge(tree, node, innermost);
            let state = self.state();
            for finalizer in &mut state.finalizers[from + 1..] {
                finalizer.passes_outward = true;
            }
            state.finalizers[from].landings.insert((jump, target), target);
        }
        leave(tree, entered);
    }

    /// `_arrive`: join `node` to where a jump arrives at `target`.
    fn arrive(&mut self, tree: &mut Tree<K>, node: CfgNode, jump: Jump, target: Option<TargetId>) {
        let entered = enter(tree);
        match target {
            None => {
                let exit = self.state_ref().cfg.exit;
                self.add_edge(tree, node, exit);
            }
            Some(id) => {
                if jump == Jump::Out {
                    self.state().target_mut(id).breaks.push(node);
                } else if let Some(to) = self.state_ref().target(id).continue_to {
                    self.add_edge(tree, node, to);
                } else {
                    self.state().target_mut(id).continues.push(node);
                }
            }
        }
        leave(tree, entered);
    }

    /// `_leave_finalizer`: join `ends`, where the body of `finalizer` runs off its end, to where
    /// the runs that entered it go on.
    fn leave_finalizer(&mut self, tree: &mut Tree<K>, finalizer: Finalizer, ends: &[CfgNode]) {
        let entered = enter(tree);
        let entry = finalizer.entry;
        let _ = tree.probe(3); // the generator, `is_exceptional`, `edge_kind`
        let cfg = &self.state_ref().cfg;
        if cfg.predecessors(entry).iter().any(|&source| cfg.is_exceptional(source, entry)) {
            let point = self.point_after(tree, ends);
            let escape = self.escape(tree);
            self.exceptional_edge(tree, point, escape);
        }
        if finalizer.passes_outward {
            let point = self.point_after(tree, ends);
            // `self._finalizers[-1]`: a finalizer that passes outward has one open around it.
            if let Some(outer) = self.state_ref().finalizers.last().map(|f| f.entry) {
                self.add_edge(tree, point, outer);
            }
        }
        for (&(jump, _), &target) in &finalizer.landings {
            let point = self.point_after(tree, ends);
            self.arrive(tree, point, jump, target);
        }
        leave(tree, entered);
    }

    /// `_point_after`: a synthetic node all of `ends` lead to.
    fn point_after(&mut self, tree: &mut Tree<K>, ends: &[CfgNode]) -> CfgNode {
        let entered = enter(tree);
        let node = self.synthetic_node(tree);
        self.link(tree, ends, node);
        leave(tree, entered);
        node
    }

    // ---- nodes and edges ----------------------------------------------------------------------

    /// `node`: a graph node for `element`, joined to the innermost active handler.
    fn node(&mut self, tree: &mut Tree<K>, element: NodeId) -> CfgNode {
        let entered = enter(tree);
        let node = self.detached_node(tree, element);
        if let Some(&target) = self.state_ref().handlers.last() {
            if self.offers(tree, element, target) {
                self.exceptional_edge(tree, node, target);
            }
        }
        leave(tree, entered);
        node
    }

    /// `synthetic_node`: a node standing for no element.
    fn synthetic_node(&mut self, tree: &mut Tree<K>) -> CfgNode {
        let entered = enter(tree);
        let _ = tree.probe(1); // `CfgNode.__init__`
        let cfg = &mut self.state().cfg;
        let node = cfg.create_node(None);
        cfg.append_node(node);
        leave(tree, entered);
        node
    }

    /// `detached_node`: a node for `element` that the enclosing handler does not guard.
    fn detached_node(&mut self, tree: &mut Tree<K>, element: NodeId) -> CfgNode {
        let entered = enter(tree);
        let _ = tree.probe(1); // `CfgNode.__init__`
        let cfg = &mut self.state().cfg;
        let node = cfg.create_node(Some(element));
        cfg.append_node(node);
        cfg.set_node_of(element, node);
        if !self.state_ref().resumptions.is_empty() {
            self.join_resumption(tree, node);
        }
        leave(tree, entered);
        node
    }

    /// `add_edge`: a plain edge.
    fn add_edge(&mut self, tree: &mut Tree<K>, source: CfgNode, target: CfgNode) {
        let entered = enter(tree);
        self.draw_edge(tree, source, target, CfgEdge::NORMAL);
        leave(tree, entered);
    }

    /// `kind_edge`: an edge carrying `kind`.
    fn kind_edge(&mut self, tree: &mut Tree<K>, source: CfgNode, target: CfgNode, kind: CfgEdge) {
        let entered = enter(tree);
        self.draw_edge(tree, source, target, kind);
        leave(tree, entered);
    }

    /// `_draw`, with its frames.
    fn draw_edge(&mut self, tree: &mut Tree<K>, source: CfgNode, target: CfgNode, kind: CfgEdge) {
        let entered = enter(tree);
        let depth = self.state().cfg.draw(source, target, kind);
        if depth > 0 {
            let _ = tree.probe(depth);
        }
        leave(tree, entered);
    }

    fn exceptional_edge(&mut self, tree: &mut Tree<K>, source: CfgNode, target: CfgNode) {
        let entered = enter(tree);
        self.kind_edge(tree, source, target, CfgEdge::ERROR_CARRYING);
        leave(tree, entered);
    }

    /// `resumption_hub`: a fresh hub node.
    fn resumption_hub(&mut self, tree: &mut Tree<K>) -> CfgNode {
        let entered = enter(tree);
        let node = self.synthetic_node(tree);
        let cfg = &mut self.state().cfg;
        cfg.data_mut(node).is_resumption_hub = true;
        cfg.resuming = true;
        leave(tree, entered);
        node
    }

    /// `resumption_hub_edge`: an edge out of a hub.
    fn resumption_hub_edge(&mut self, tree: &mut Tree<K>, source: CfgNode, target: CfgNode) {
        let entered = enter(tree);
        self.state().cfg.resuming = true;
        self.kind_edge(tree, source, target, CfgEdge::RESUMPTION_HUB);
        leave(tree, entered);
    }

    /// `resumption_forward_edge`.
    fn resumption_forward_edge(&mut self, tree: &mut Tree<K>, source: CfgNode, target: CfgNode) {
        let entered = enter(tree);
        self.state().cfg.resuming = true;
        self.kind_edge(tree, source, target, CfgEdge::RESUMPTION_FORWARD);
        leave(tree, entered);
    }

    /// `mark_hub_bound`: the forward projection does not reach `nodes`; hubs are passed over.
    fn mark_hub_bound(&mut self, tree: &mut Tree<K>, nodes: &[CfgNode]) {
        let entered = enter(tree);
        let cfg = &mut self.state().cfg;
        cfg.resuming = true;
        for &node in nodes {
            if cfg.is_resumption_hub(node) {
                continue;
            }
            cfg.data_mut(node).is_hub_bound = true;
            cfg.hub_bound.insert(node);
        }
        leave(tree, entered);
    }

    /// The entry half of the context manager `resumption(resumes)`: wires the hub and opens the
    /// frame. Every call is answered by [`close_resumption`](Self::close_resumption) on every way
    /// out, as the `finally` of the reference does; [`with_resumption`](Self::with_resumption)
    /// does both.
    fn open_resumption(&mut self, tree: &mut Tree<K>, resumes: &[CfgNode]) {
        // `__enter__` and the generator frame.
        let entered = tree.enter(2);
        let hub = self.resumption_hub(tree);
        let exit = self.state_ref().cfg.exit;
        self.resumption_hub_edge(tree, hub, exit);
        if let Some(outer) = self.state_ref().resumptions.last().map(|frame| frame.hub) {
            self.resumption_hub_edge(tree, outer, hub);
        }
        for &resume in resumes {
            self.add_edge(tree, resume, hub);
        }
        self.state().resumptions.push(Resumption { hub, slot: None });
        if entered {
            tree.leave(2);
        }
    }

    /// The exit half of `resumption`.
    fn close_resumption(&mut self, tree: &mut Tree<K>) {
        let _ = tree.probe(2);
        self.state().resumptions.pop();
    }

    /// `with self.resumption(resumes): body`.
    fn with_resumption<R>(&mut self, tree: &mut Tree<K>, resumes: &[CfgNode], body: impl FnOnce(&mut Self, &mut Tree<K>) -> R) -> R
    where
        Self: Sized,
    {
        self.open_resumption(tree, resumes);
        let result = body(self, tree);
        self.close_resumption(tree);
        result
    }

    /// `resume_past`: `frontier` extended by the slot of the statement just built.
    fn resume_past(&mut self, tree: &mut Tree<K>, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        let entered = enter(tree);
        let frame = self.state().resumptions.last_mut().expect("an open resumption");
        let slot = frame.slot.take();
        let result = match slot {
            None => frontier,
            Some(slot) => {
                let _ = tree.probe(1); // `distinct`
                let mut all = frontier;
                all.push(slot);
                distinct(all)
            }
        };
        leave(tree, entered);
        result
    }

    /// `join_resumption`: both projections of resumption for `node`.
    fn join_resumption(&mut self, tree: &mut Tree<K>, node: CfgNode) {
        let entered = enter(tree);
        if self.state_ref().resumptions.last().expect("an open resumption").slot.is_none() {
            let slot = self.synthetic_node(tree);
            self.state().resumptions.last_mut().expect("an open resumption").slot = Some(slot);
        }
        let frame = self.state_ref().resumptions.last().expect("an open resumption");
        let (slot, hub) = (frame.slot.expect("a slot"), frame.hub);
        self.resumption_forward_edge(tree, node, slot);
        self.resumption_hub_edge(tree, hub, node);
        leave(tree, entered);
    }

    /// `close_handler_set`: the edge from the last entry to what guards the construct.
    fn close_handler_set(&mut self, tree: &mut Tree<K>, entries: &[CfgNode], escapes: bool, outward: Option<CfgNode>) {
        let entered = enter(tree);
        if escapes {
            if let Some(&last) = entries.last() {
                let target = match outward {
                    Some(outward) => outward,
                    None => self.unwinding(tree),
                };
                self.exceptional_edge(tree, last, target);
            }
        }
        leave(tree, entered);
    }

    /// `unwinding`: the innermost active handler, or the body's exit.
    fn unwinding(&mut self, tree: &mut Tree<K>) -> CfgNode {
        let _ = tree.probe(1);
        let state = self.state_ref();
        state.handlers.last().copied().unwrap_or(state.cfg.exit)
    }

    /// `link`: a plain edge from every node of `frontier` to `target`.
    fn link(&mut self, tree: &mut Tree<K>, frontier: &[CfgNode], target: CfgNode) {
        let entered = enter(tree);
        for &node in frontier {
            self.add_edge(tree, node, target);
        }
        leave(tree, entered);
    }

    // ---- sequences and plain shapes -----------------------------------------------------------

    /// `sequence`: the statements in order, each recorded with its completion.
    fn sequence(&mut self, tree: &mut Tree<K>, statements: &[NodeId], frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let mut frontier = frontier;
        for &statement in statements {
            frontier = self.member(tree, statement, frontier);
            self.state().cfg.completions.insert(statement, frontier.clone());
        }
        tree.leave(1);
        frontier
    }

    /// `opaque`: one node, entered from the frontier and falling through.
    fn opaque(&mut self, tree: &mut Tree<K>, element: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        let entered = enter(tree);
        let node = self.node(tree, element);
        self.link(tree, &frontier, node);
        leave(tree, entered);
        vec![node]
    }

    /// `_body`.
    fn body(&mut self, tree: &mut Tree<K>, body: Option<NodeId>, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let exits = match body {
            Some(body) => self.statement(tree, body, frontier),
            None => frontier,
        };
        tree.leave(1);
        exits
    }

    /// `_branch`.
    fn branch(&mut self, tree: &mut Tree<K>, body: Option<NodeId>, head: CfgNode) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let exits = self.body(tree, body, vec![head]);
        tree.leave(1);
        exits
    }

    /// `_capture_body`: build `body`, and report the node control enters first.
    fn capture_body(&mut self, tree: &mut Tree<K>, body: Option<NodeId>, frontier: Vec<CfgNode>) -> (Option<CfgNode>, Vec<CfgNode>) {
        if !tree.enter(1) {
            return (None, Vec::new());
        }
        let before: Vec<(CfgNode, usize)> = frontier.iter().map(|&node| (node, self.state_ref().cfg.successors(node).len())).collect();
        let exits = self.body(tree, body, frontier);
        let mut entry = None;
        for (node, count) in before {
            let successors = self.state_ref().cfg.successors(node);
            if successors.len() > count {
                entry = Some(successors[count]);
                break;
            }
        }
        tree.leave(1);
        (entry, exits)
    }

    /// `park_label`: park `labels` for the construct about to be built.
    fn park_label(&mut self, tree: &mut Tree<K>, labels: &[Option<&str>]) {
        let _ = tree.probe(1);
        let mut parked: Vec<String> = Vec::new();
        for label in labels.iter().flatten() {
            if !parked.iter().any(|known| known == label) {
                parked.push(label.to_string());
            }
        }
        self.state().pending_labels = parked;
    }

    /// `take_labels`: the parked labels, consumed once.
    fn take_labels(&mut self, tree: &mut Tree<K>) -> Vec<String> {
        let _ = tree.probe(1);
        std::mem::take(&mut self.state().pending_labels)
    }

    /// `branch_on`: a conditional with one head and one arm per branch.
    fn branch_on(&mut self, tree: &mut Tree<K>, element: NodeId, arms: &[Option<NodeId>], frontier: Vec<CfgNode>, exhaustive: bool) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let head = self.node(tree, element);
        self.link(tree, &frontier, head);
        let mut exits = Vec::new();
        for &arm in arms {
            exits.extend(self.branch(tree, arm, head));
        }
        if !exhaustive {
            exits.push(head);
        }
        tree.leave(1);
        exits
    }

    /// `loop_head_tested`: `while`, and a `foreach` that may run zero times.
    fn loop_head_tested(&mut self, tree: &mut Tree<K>, element: NodeId, body: Option<NodeId>, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let head = self.node(tree, element);
        self.link(tree, &frontier, head);
        let labels = self.take_labels(tree);
        let _ = tree.probe(1); // `_Target.__init__`
        let target = self.open_target(tree, Target::new(labels, Some(head), true, true));
        let body_exits = self.branch(tree, body, head);
        self.state().targets.pop();
        self.link(tree, &body_exits, head);
        let mut exits = vec![head];
        exits.extend(self.state_ref().target(target).breaks.iter().copied());
        tree.leave(1);
        exits
    }

    /// `loop_over`: a loop over the values a subject yields.
    fn loop_over(
        &mut self,
        tree: &mut Tree<K>,
        element: NodeId,
        subject: Option<NodeId>,
        target: Option<NodeId>,
        body: Option<NodeId>,
        frontier: Vec<CfgNode>,
    ) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let mut frontier = frontier;
        if let Some(subject) = subject {
            let start = self.node(tree, subject);
            self.link(tree, &frontier, start);
            frontier = vec![start];
        }
        let head = self.node(tree, element);
        self.link(tree, &frontier, head);
        let labels = self.take_labels(tree);
        let _ = tree.probe(1);
        let looped = self.open_target(tree, Target::new(labels, Some(head), true, true));
        let mut entry = head;
        if let Some(target) = target {
            entry = self.node(tree, target);
            self.link(tree, &[head], entry);
        }
        let body_exits = self.branch(tree, body, entry);
        self.state().targets.pop();
        self.link(tree, &body_exits, head);
        let mut exits = vec![head];
        exits.extend(self.state_ref().target(looped).breaks.iter().copied());
        tree.leave(1);
        exits
    }

    /// `loop_tail_tested`: the body runs once before the test.
    fn loop_tail_tested(&mut self, tree: &mut Tree<K>, element: NodeId, body: Option<NodeId>, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let test = self.node(tree, element);
        let labels = self.take_labels(tree);
        let _ = tree.probe(1);
        let target = self.open_target(tree, Target::new(labels, Some(test), true, true));
        let (entry, body_exits) = self.capture_body(tree, body, frontier);
        self.state().targets.pop();
        self.link(tree, &body_exits, test);
        self.add_edge(tree, test, entry.unwrap_or(test));
        let mut exits = vec![test];
        exits.extend(self.state_ref().target(target).breaks.iter().copied());
        tree.leave(1);
        exits
    }

    /// `loop_counted`: separate initializer, test and update, any of them absent.
    fn loop_counted(
        &mut self,
        tree: &mut Tree<K>,
        initializer: Option<NodeId>,
        test: Option<NodeId>,
        update: Option<NodeId>,
        body: Option<NodeId>,
        frontier: Vec<CfgNode>,
    ) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let labels = self.take_labels(tree);
        let mut frontier = frontier;
        if let Some(initializer) = initializer {
            frontier = self.evaluated(tree, initializer, frontier);
        }
        let head = test.map(|test| self.node(tree, test));
        let body_frontier = match head {
            Some(head) => {
                self.link(tree, &frontier, head);
                vec![head]
            }
            None => frontier,
        };
        let step = update.map(|update| self.node(tree, update));
        let _ = tree.probe(1);
        let target = self.open_target(tree, Target::new(labels, step.or(head), true, true));
        let (entry, body_exits) = self.capture_body(tree, body, body_frontier);
        self.state().targets.pop();
        let mut latch = body_exits;
        if let Some(step) = step {
            self.link(tree, &latch, step);
            latch = vec![step];
        }
        let back_to = head.or(entry);
        if let Some(back_to) = back_to {
            self.link(tree, &latch, back_to);
        }
        let continues = self.state_ref().target(target).continues.clone();
        let to = back_to.unwrap_or(self.state_ref().cfg.exit);
        self.link(tree, &continues, to);
        let mut exits = self.state_ref().target(target).breaks.clone();
        if let Some(head) = head {
            exits.push(head);
        }
        tree.leave(1);
        exits
    }

    /// `branch_chain`: `if`/`elseif`/`else` with one node per test.
    fn branch_chain(
        &mut self,
        tree: &mut Tree<K>,
        clauses: &[(NodeId, Option<NodeId>)],
        otherwise: Option<NodeId>,
        frontier: Vec<CfgNode>,
    ) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let mut exits = Vec::new();
        let mut current = frontier;
        for &(test, body) in clauses {
            let head = self.node(tree, test);
            self.link(tree, &current, head);
            exits.extend(self.branch(tree, body, head));
            current = vec![head];
        }
        let _ = tree.probe(1); // `distinct`
        let result = match otherwise {
            Some(_) => {
                let rest = self.body(tree, otherwise, current);
                exits.extend(rest);
                distinct(exits)
            }
            None => {
                exits.extend(current);
                distinct(exits)
            }
        };
        tree.leave(1);
        result
    }

    /// `dispatch`: a multi-way branch, one arm per clause.
    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &mut self,
        tree: &mut Tree<K>,
        element: NodeId,
        arms: &[Vec<NodeId>],
        frontier: Vec<CfgNode>,
        arm_flow: ArmFlow,
        exhaustive: bool,
        iterated: bool,
    ) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let head = self.node(tree, element);
        self.link(tree, &frontier, head);
        let labels = self.take_labels(tree);
        let _ = tree.probe(1);
        let target = self.open_target(tree, Target::new(labels, if iterated { Some(head) } else { None }, iterated, true));
        let mut carried: Vec<CfgNode> = Vec::new();
        let mut completed: Vec<CfgNode> = Vec::new();
        for arm in arms {
            let _ = tree.probe(1);
            let mut start = vec![head];
            start.extend(carried.iter().copied());
            let reached = self.sequence(tree, arm, distinct(start));
            match arm_flow {
                ArmFlow::Sequential => carried = reached,
                ArmFlow::Cumulative => {
                    let _ = tree.probe(1);
                    carried.extend(reached);
                    carried = distinct(carried);
                }
                ArmFlow::Exclusive => completed.extend(reached),
            }
        }
        self.state().targets.pop();
        let _ = tree.probe(1);
        completed.extend(carried);
        let completed = distinct(completed);
        if iterated {
            self.link(tree, &completed, head);
        }
        let mut exits = completed;
        exits.extend(self.state_ref().target(target).breaks.iter().copied());
        if !exhaustive {
            exits.push(head);
        }
        let _ = tree.probe(1);
        let exits = distinct(exits);
        tree.leave(1);
        exits
    }

    /// `guarded`: a guarded block with handlers and an optional finalizer.
    #[allow(clippy::too_many_arguments)]
    fn guarded(
        &mut self,
        tree: &mut Tree<K>,
        block: Option<NodeId>,
        handlers: &[(NodeId, Option<NodeId>)],
        finalizer: Option<NodeId>,
        finalizer_body: &[NodeId],
        frontier: Vec<CfgNode>,
        escapes: bool,
    ) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let entries: Vec<CfgNode> = handlers.iter().map(|&(handler, _)| self.detached_node(tree, handler)).collect();
        let finalizer_entry = finalizer.map(|finalizer| self.detached_node(tree, finalizer));
        let has_record = finalizer_entry.is_some();
        let guard = entries.first().copied().or(finalizer_entry);
        if let Some(entry) = finalizer_entry {
            let _ = tree.probe(1); // `_Finalizer.__init__`
            self.state().finalizers.push(Finalizer { entry, passes_outward: false, landings: IndexMap::new() });
        }
        if let Some(guard) = guard {
            self.state().handlers.push(guard);
        }
        let block_exits = match block {
            Some(block) => self.statement(tree, block, frontier),
            None => frontier,
        };
        if guard.is_some() {
            self.state().handlers.pop();
        }
        let mut normal_exits = block_exits;
        let mut clause_guard = finalizer_entry;
        if clause_guard.is_none() && !entries.is_empty() {
            clause_guard = self.handler_body_guard(tree);
        }
        if let Some(clause_guard) = clause_guard {
            self.state().handlers.push(clause_guard);
        }
        for (index, (&(_, body), &entry)) in handlers.iter().zip(entries.iter()).enumerate() {
            if index > 0 {
                self.exceptional_edge(tree, entries[index - 1], entry);
            }
            match body {
                Some(body) => normal_exits.extend(self.statement(tree, body, vec![entry])),
                None => normal_exits.push(entry),
            }
        }
        if clause_guard.is_some() {
            self.state().handlers.pop();
        }
        let record = if has_record { self.state().finalizers.pop() } else { None };
        let outward = match finalizer_entry {
            None => self.escape(tree),
            Some(entry) => entry,
        };
        self.close_handler_set(tree, &entries, escapes, Some(outward));
        let result = match (record, finalizer_entry) {
            (Some(record), Some(entry)) => {
                self.link(tree, &normal_exits, entry);
                let final_exits = self.sequence(tree, finalizer_body, vec![entry]);
                self.leave_finalizer(tree, record, &final_exits);
                final_exits
            }
            _ => normal_exits,
        };
        tree.leave(1);
        result
    }

    /// `labelled`: a statement with the labels written in front of it.
    fn labelled(&mut self, tree: &mut Tree<K>, labels: &[&str], body: Option<NodeId>, frontier: Vec<CfgNode>, binds_to_body: bool) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let result = if binds_to_body {
            let parked: Vec<Option<&str>> = labels.iter().map(|label| Some(*label)).collect();
            self.park_label(tree, &parked);
            match body {
                Some(body) => self.statement(tree, body, frontier),
                None => frontier,
            }
        } else {
            let _ = tree.probe(1);
            let mut names: Vec<String> = Vec::new();
            for label in labels {
                if !names.iter().any(|known| known == label) {
                    names.push(label.to_string());
                }
            }
            let target = self.open_target(tree, Target::new(names, None, false, false));
            let mut exits = match body {
                Some(body) => self.statement(tree, body, frontier),
                None => frontier,
            };
            self.state().targets.pop();
            exits.extend(self.state_ref().target(target).breaks.iter().copied());
            exits
        };
        tree.leave(1);
        result
    }

    /// `jump_out`: leave the construct named, or the innermost breakable one.
    fn jump_out(&mut self, tree: &mut Tree<K>, element: NodeId, label: Option<&str>, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        let entered = enter(tree);
        let node = self.node(tree, element);
        self.link(tree, &frontier, node);
        let target = self.break_target(tree, label);
        self.leave_to(tree, node, Jump::Out, target);
        leave(tree, entered);
        Vec::new()
    }

    /// `jump_back`: to the next iteration of the loop named, or of the innermost one.
    fn jump_back(&mut self, tree: &mut Tree<K>, element: NodeId, label: Option<&str>, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        let entered = enter(tree);
        let node = self.node(tree, element);
        self.link(tree, &frontier, node);
        let target = self.continue_target(tree, label);
        self.leave_to(tree, node, Jump::Back, target);
        leave(tree, entered);
        Vec::new()
    }

    /// `terminate`: a return, or a throw when `exceptional`.
    fn terminate(&mut self, tree: &mut Tree<K>, element: NodeId, frontier: Vec<CfgNode>, exceptional: bool) -> Vec<CfgNode> {
        let entered = enter(tree);
        let node = self.node(tree, element);
        self.link(tree, &frontier, node);
        if exceptional {
            let target = self.unwinding(tree);
            self.exceptional_edge(tree, node, target);
        } else {
            self.leave_to(tree, node, Jump::Out, None);
        }
        leave(tree, entered);
        Vec::new()
    }

    /// `has_continue_target`.
    fn has_continue_target(&mut self, tree: &mut Tree<K>, label: Option<&str>) -> bool {
        let entered = enter(tree);
        let found = self.continue_target(tree, label).is_some();
        leave(tree, entered);
        found
    }

    /// `has_break_target`.
    fn has_break_target(&mut self, tree: &mut Tree<K>, label: Option<&str>) -> bool {
        let entered = enter(tree);
        let found = self.break_target(tree, label).is_some();
        leave(tree, entered);
        found
    }

    /// `_break_target`.
    fn break_target(&mut self, tree: &mut Tree<K>, label: Option<&str>) -> Option<TargetId> {
        let _ = tree.probe(1);
        let state = self.state_ref();
        for &id in state.targets.iter().rev() {
            let target = state.target(id);
            match label {
                None => {
                    if target.is_breakable {
                        return Some(id);
                    }
                }
                Some(label) => {
                    if target.labels.iter().any(|known| known == label) {
                        return Some(id);
                    }
                }
            }
        }
        None
    }

    /// `_continue_target`.
    fn continue_target(&mut self, tree: &mut Tree<K>, label: Option<&str>) -> Option<TargetId> {
        let _ = tree.probe(1);
        let state = self.state_ref();
        for &id in state.targets.iter().rev() {
            let target = state.target(id);
            if !target.is_continuable {
                continue;
            }
            match label {
                None => return Some(id),
                Some(label) => {
                    if target.labels.iter().any(|known| known == label) {
                        return Some(id);
                    }
                }
            }
        }
        None
    }
}
