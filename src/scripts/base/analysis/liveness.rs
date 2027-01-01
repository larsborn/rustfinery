//! The backward live-variable worklist over one control-flow graph and a caller's gen/kill
//! oracle: a port of `refinery.lib.scripts.analysis.liveness`.
//!
//! The transfer function is `use ∪ (normal_out − kill) ∪ exceptional_out`, as in the reference.
//! The reference returns `frozenset`s; for a domain that is not made of integers their iteration
//! order depends on hashing, so a caller compares them as sets. Here every set iterates in an
//! order fixed by the oracle's answers and the graph.

use std::hash::Hash;

use indexmap::{IndexMap, IndexSet};

use super::cfg::{distinct, CfgNode, ControlFlowGraph};

/// The live-in and the live-out set of every node, keyed by node in the order of `graph.nodes`.
pub type Liveness<T> = (IndexMap<CfgNode, IndexSet<T>>, IndexMap<CfgNode, IndexSet<T>>);

/// `solve_liveness`: `node_sets(graph, node)` answers what a node reads and what it definitely
/// overwrites; the result is the live-in and live-out set of every node.
pub fn solve_liveness<T: Clone + Hash + Eq>(
    graph: &ControlFlowGraph,
    mut node_sets: impl FnMut(&ControlFlowGraph, CfgNode) -> (IndexSet<T>, IndexSet<T>),
) -> Liveness<T> {
    let mut uses: IndexMap<CfgNode, IndexSet<T>> = IndexMap::new();
    let mut kills: IndexMap<CfgNode, IndexSet<T>> = IndexMap::new();
    let mut normal_successors: IndexMap<CfgNode, Vec<CfgNode>> = IndexMap::new();
    let mut exceptional_successors: IndexMap<CfgNode, Vec<CfgNode>> = IndexMap::new();
    for &node in graph.nodes() {
        let (used, killed) = node_sets(graph, node);
        uses.insert(node, used);
        kills.insert(node, killed);
        let mut completed = Vec::new();
        let mut raising = Vec::new();
        for successor in distinct(graph.successors(node).iter().copied()) {
            if graph.completes_into(node, successor) {
                completed.push(successor);
            }
            if graph.raise_taken(node, successor) {
                raising.push(successor);
            }
        }
        normal_successors.insert(node, completed);
        exceptional_successors.insert(node, raising);
    }
    let mut live_in: IndexMap<CfgNode, IndexSet<T>> = graph.nodes().iter().map(|&node| (node, IndexSet::new())).collect();
    let mut live_out: IndexMap<CfgNode, IndexSet<T>> = graph.nodes().iter().map(|&node| (node, IndexSet::new())).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for &node in graph.nodes().iter().rev() {
            let mut normal: IndexSet<T> = IndexSet::new();
            let mut exceptional: IndexSet<T> = IndexSet::new();
            for successor in &normal_successors[&node] {
                // A successor that is not in `graph.nodes` raises `KeyError` in the reference;
                // the builder never draws an edge to such a node.
                normal.extend(live_in[successor].iter().cloned());
            }
            for successor in &exceptional_successors[&node] {
                exceptional.extend(live_in[successor].iter().cloned());
            }
            let mut out = normal.clone();
            out.extend(exceptional.iter().cloned());
            let mut inn = uses[&node].clone();
            let killed = &kills[&node];
            inn.extend(normal.iter().filter(|item| !killed.contains(*item)).cloned());
            inn.extend(exceptional.iter().cloned());
            if out != live_out[&node] || inn != live_in[&node] {
                live_out.insert(node, out);
                live_in.insert(node, inn);
                changed = true;
            }
        }
    }
    (live_in, live_out)
}
