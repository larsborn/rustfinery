//! Dominance over the per-body control-flow graphs of one script: a port of
//! `refinery.lib.scripts.analysis.dominance`.
//!
//! A node no path from the entry reaches is dominated by nothing and dominates nothing, itself
//! included. Nothing here recurses.

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash;
use std::marker::PhantomData;
use std::rc::Rc;

use indexmap::IndexMap;

use super::cfg::{flood, CfgNode, CfgSet, ControlFlowGraph, Flow, Projection};
use crate::scripts::base::tree::{Kind, NodeId, Tree};

/// `immediate_dominators`: the immediate dominator of every vertex `entry` reaches, keyed by the
/// vertex in depth-first preorder, with `entry` its own; and the reached vertices in that order.
/// Lengauer and Tarjan with path compression, iterative.
pub fn immediate_dominators<V, I, J>(entry: V, mut successors: impl FnMut(&V) -> I, mut predecessors: impl FnMut(&V) -> J) -> (IndexMap<V, V>, Vec<V>)
where
    V: Clone + Hash + Eq,
    I: IntoIterator<Item = V>,
    J: IntoIterator<Item = V>,
{
    let mut number: HashMap<V, usize> = HashMap::new();
    number.insert(entry.clone(), 0);
    let mut vertex: Vec<V> = vec![entry.clone()];
    let mut parent: Vec<usize> = vec![0];
    let first: Vec<V> = successors(&entry).into_iter().collect();
    let mut stack: Vec<(V, std::vec::IntoIter<V>)> = vec![(entry, first.into_iter())];
    while let Some(top) = stack.len().checked_sub(1) {
        let mut descended = None;
        while let Some(successor) = stack[top].1.next() {
            if number.contains_key(&successor) {
                continue;
            }
            number.insert(successor.clone(), vertex.len());
            parent.push(number[&stack[top].0]);
            vertex.push(successor.clone());
            descended = Some(successor);
            break;
        }
        match descended {
            Some(successor) => {
                let next: Vec<V> = successors(&successor).into_iter().collect();
                stack.push((successor, next.into_iter()));
            }
            None => {
                stack.pop();
            }
        }
    }
    let count = vertex.len();
    let mut semi: Vec<usize> = (0..count).collect();
    let mut label: Vec<usize> = (0..count).collect();
    let mut ancestor: Vec<isize> = vec![-1; count];
    let mut idom: Vec<usize> = vec![0; count];
    let mut bucket: Vec<Vec<usize>> = vec![Vec::new(); count];

    fn evaluate(v: usize, ancestor: &mut [isize], label: &mut [usize], semi: &[usize]) -> usize {
        if ancestor[v] < 0 {
            return v;
        }
        let mut chain = Vec::new();
        let mut x = v;
        while ancestor[ancestor[x] as usize] >= 0 {
            chain.push(x);
            x = ancestor[x] as usize;
        }
        for &x in chain.iter().rev() {
            let above = ancestor[x] as usize;
            if semi[label[above]] < semi[label[x]] {
                label[x] = label[above];
            }
            ancestor[x] = ancestor[above];
        }
        label[v]
    }

    for w in (1..count).rev() {
        for predecessor in predecessors(&vertex[w]) {
            let Some(&v) = number.get(&predecessor) else {
                continue;
            };
            let u = evaluate(v, &mut ancestor, &mut label, &semi);
            if semi[u] < semi[w] {
                semi[w] = semi[u];
            }
        }
        bucket[semi[w]].push(w);
        let p = parent[w];
        ancestor[w] = p as isize;
        let waiting = std::mem::take(&mut bucket[p]);
        for v in waiting {
            let u = evaluate(v, &mut ancestor, &mut label, &semi);
            idom[v] = if semi[u] < semi[v] { u } else { p };
        }
    }
    for w in 1..count {
        if idom[w] != semi[w] {
            idom[w] = idom[idom[w]];
        }
    }
    let map = (0..count).map(|w| (vertex[w].clone(), vertex[idom[w]].clone())).collect();
    (map, vertex)
}

/// `DominanceTree`: the dominator relation of one graph as the immediate-dominator tree with a
/// depth-first numbering over it.
pub struct DominanceTree {
    /// `idom`: the immediate dominator of every reached node, in preorder; the entry is its own.
    pub idom: IndexMap<CfgNode, CfgNode>,
    entered: IndexMap<CfgNode, usize>,
    left: HashMap<CfgNode, usize>,
    reached: Rc<CfgSet>,
}

impl DominanceTree {
    pub fn new(graph: &ControlFlowGraph, projection: Projection) -> DominanceTree {
        let (idom, order) =
            immediate_dominators(graph.entry, |&node| projection.successors(graph, node), |&node| projection.predecessors(graph, node));
        // `_dominance_intervals`
        let root = graph.entry;
        let mut children: HashMap<CfgNode, Vec<CfgNode>> = order.iter().map(|&node| (node, Vec::new())).collect();
        for &node in &order {
            if node != root {
                children.get_mut(&idom[&node]).expect("a reached dominator").push(node);
            }
        }
        let mut entered: IndexMap<CfgNode, usize> = IndexMap::new();
        entered.insert(root, 0);
        let mut left: HashMap<CfgNode, usize> = HashMap::new();
        let mut clock = 1;
        let mut stack: Vec<(CfgNode, usize)> = vec![(root, 0)];
        while let Some(top) = stack.len().checked_sub(1) {
            let (key, at) = stack[top];
            let kids = &children[&key];
            if at < kids.len() {
                stack[top].1 += 1;
                let child = kids[at];
                entered.insert(child, clock);
                clock += 1;
                stack.push((child, 0));
            } else {
                left.insert(key, clock);
                stack.pop();
            }
        }
        let reached = Rc::new(entered.keys().copied().collect());
        DominanceTree { idom, entered, left, reached }
    }

    /// `reached`: the nodes the entry reaches under the projection of the tree.
    pub fn reached(&self) -> &Rc<CfgSet> {
        &self.reached
    }

    /// `dominates`: reflexive for a reachable node, `false` where either is unreachable.
    pub fn dominates(&self, a: CfgNode, b: CfgNode) -> bool {
        let Some(&opened) = self.entered.get(&a) else {
            return false;
        };
        match self.entered.get(&b) {
            Some(&reached) => opened <= reached && reached < self.left[&a],
            None => false,
        }
    }

    /// `interval`: the stamps of `node` on entry and on leaving, `None` where unreachable.
    pub fn interval(&self, node: CfgNode) -> Option<(usize, usize)> {
        let &opened = self.entered.get(&node)?;
        Some((opened, self.left[&node]))
    }
}

/// `_GraphDominance`: what the dominance of one graph is made of, per reading.
#[derive(Default)]
struct GraphDominance {
    trees: RefCell<HashMap<Projection, Rc<DominanceTree>>>,
    reached: RefCell<HashMap<Projection, Rc<CfgSet>>>,
}

fn dominance_of(graph: &ControlFlowGraph) -> Rc<GraphDominance> {
    graph.derived("_GraphDominance", GraphDominance::default)
}

/// `DominatorModel`: dominator relations for the graphs of one script, computed per graph on
/// first use and kept with the graph.
pub struct DominatorModel<K: Kind, F: Flow<K>> {
    flow: Rc<F>,
    kind: PhantomData<K>,
}

impl<K: Kind, F: Flow<K>> DominatorModel<K, F> {
    pub fn new(flow: Rc<F>) -> DominatorModel<K, F> {
        DominatorModel { flow, kind: PhantomData }
    }

    pub fn flow(&self) -> &Rc<F> {
        &self.flow
    }

    /// `locate`.
    pub fn locate(&self, tree: &Tree<K>, element: NodeId) -> Option<(Rc<ControlFlowGraph>, CfgNode)> {
        self.flow.locate(tree, element)
    }

    /// `graph_of`.
    pub fn graph_of(&self, owner: NodeId) -> Option<Rc<ControlFlowGraph>> {
        self.flow.graph_of(owner)
    }

    /// `cfg_node_of`.
    pub fn cfg_node_of(&self, tree: &Tree<K>, element: NodeId) -> Option<CfgNode> {
        self.flow.locate(tree, element).map(|(_, node)| node)
    }

    /// `locate_pair`: the graph and the two nodes, where both lie in one graph.
    pub fn locate_pair(&self, tree: &Tree<K>, a: NodeId, b: NodeId) -> Option<(Rc<ControlFlowGraph>, CfgNode, CfgNode)> {
        let (graph_a, node_a) = self.flow.locate(tree, a)?;
        let (graph_b, node_b) = self.flow.locate(tree, b)?;
        if !Rc::ptr_eq(&graph_a, &graph_b) {
            return None;
        }
        Some((graph_a, node_a, node_b))
    }

    /// `dominates`, under `Projection::May`.
    pub fn dominates(&self, tree: &Tree<K>, a: NodeId, b: NodeId) -> bool {
        match self.locate_pair(tree, a, b) {
            Some((graph, a, b)) => self.dominates_node(&graph, a, b, Projection::May),
            None => false,
        }
    }

    /// `strictly_dominates`.
    pub fn strictly_dominates(&self, tree: &Tree<K>, a: NodeId, b: NodeId) -> bool {
        match self.locate_pair(tree, a, b) {
            Some((graph, a, b)) if a != b => self.dominates_node(&graph, a, b, Projection::May),
            _ => false,
        }
    }

    /// `dominates_node`: whether `a` dominates `b` within `graph` under `projection`.
    pub fn dominates_node(&self, graph: &ControlFlowGraph, a: CfgNode, b: CfgNode, projection: Projection) -> bool {
        if a == graph.entry {
            return self.reached_from_entry(graph, projection).contains(&b);
        }
        self.tree_of(graph, projection).dominates(a, b)
    }

    /// `tree_of`: the dominance tree of `graph` under `projection`, kept per reading.
    pub fn tree_of(&self, graph: &ControlFlowGraph, projection: Projection) -> Rc<DominanceTree> {
        let reading = graph.reading(projection);
        let kept = dominance_of(graph);
        if let Some(found) = kept.trees.borrow().get(&reading) {
            return found.clone();
        }
        let found = Rc::new(DominanceTree::new(graph, reading));
        kept.trees.borrow_mut().insert(reading, found.clone());
        kept.reached.borrow_mut().remove(&reading);
        found
    }

    /// `reached_from_entry`: the nodes the entry reaches under `projection`, kept per graph.
    pub fn reached_from_entry(&self, graph: &ControlFlowGraph, projection: Projection) -> Rc<CfgSet> {
        let reading = graph.reading(projection);
        let kept = dominance_of(graph);
        if let Some(tree) = kept.trees.borrow().get(&reading) {
            return tree.reached().clone();
        }
        if let Some(reached) = kept.reached.borrow().get(&reading) {
            return reached.clone();
        }
        let reached = Rc::new(flood(graph, [graph.entry], true, reading));
        kept.reached.borrow_mut().insert(reading, reached.clone());
        reached
    }

    /// `never_runs`.
    pub fn never_runs(&self, tree: &Tree<K>, statement: NodeId) -> bool {
        !self.never_running(tree, &[statement]).is_empty()
    }

    /// `never_running`: the statements of one statement list that never run, in their order.
    pub fn never_running(&self, tree: &Tree<K>, statements: &[NodeId]) -> Vec<NodeId> {
        let Some(&first) = statements.first() else {
            return Vec::new();
        };
        let Some(graph) = self.flow.graph_around(tree, first) else {
            return Vec::new();
        };
        let reachable = self.reached_from_entry(&graph, Projection::May);
        if reachable.len() == graph.nodes().len() {
            return Vec::new();
        }
        let mut found = Vec::new();
        for &statement in statements {
            let Some(built) = graph.built_for(statement) else {
                continue;
            };
            let drawn: Vec<CfgNode> = built.iter().copied().filter(|&node| graph.element(node).is_some()).collect();
            if !drawn.is_empty() && !drawn.iter().any(|node| reachable.contains(node)) {
                found.push(statement);
            }
        }
        found
    }

    /// `completes`: whether control may run off the end of `statement`.
    pub fn completes(&self, tree: &Tree<K>, statement: NodeId) -> bool {
        let Some(graph) = self.flow.graph_around(tree, statement) else {
            return true;
        };
        let Some(completion) = graph.completion_of(statement) else {
            return true;
        };
        let reachable = self.reached_from_entry(&graph, Projection::May);
        completion.iter().any(|node| reachable.contains(node))
    }

    /// `reachable`: the nodes reachable from `start` under `projection`, `start` included.
    pub fn reachable(&self, graph: &ControlFlowGraph, start: CfgNode, forward: bool, projection: Projection) -> CfgSet {
        flood(graph, [start], forward, projection)
    }
}
