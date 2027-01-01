//! The path-between query and the definition selection built on it: a port of
//! `refinery.lib.scripts.analysis.reaching`.
//!
//! The memos of the reference are keyed by `frozenset`s of node ids; here a candidate set is
//! keyed by its sorted members, which is set equality. The order cache of
//! `ReachabilityQuery.order` is keyed by the identity of the caller's definition objects in the
//! reference; here by their equality, so a definition type compares by identity (an id).

use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

use super::cfg::{walk_reading, CfgNode, CfgSet, ControlFlowGraph, Flow, Projection};
use super::dominance::{DominanceTree, DominatorModel};
use crate::scripts::base::tree::Kind;

fn key_of(candidates: &HashSet<CfgNode>) -> Vec<CfgNode> {
    let mut key: Vec<CfgNode> = candidates.iter().copied().collect();
    key.sort();
    key
}

/// `_meets`: whether `reached` holds a node of `candidates` other than `left_out`.
fn meets(candidates: &HashSet<CfgNode>, reached: &CfgSet, left_out: Option<CfgNode>) -> bool {
    match left_out {
        Some(left) if reached.contains(&left) => {
            if candidates.len() <= reached.len() {
                candidates.iter().any(|key| *key != left && reached.contains(key))
            } else {
                reached.iter().any(|key| *key != left && candidates.contains(key))
            }
        }
        _ => candidates.iter().any(|key| reached.contains(key)),
    }
}

type UpstreamMemo = HashMap<(u32, usize, Option<CfgNode>), HashMap<usize, bool>>;

/// `ReachabilityQuery`: memoized reachability over one [`DominatorModel`] under one projection.
pub struct ReachabilityQuery<K: Kind, F: Flow<K>> {
    dominators: Rc<DominatorModel<K, F>>,
    projection: Projection,
    reach: HashMap<(CfgNode, bool), Rc<CfgSet>>,
    upstream: HashMap<Vec<CfgNode>, UpstreamMemo>,
    asked: HashSet<(CfgNode, bool)>,
    spent: HashMap<CfgNode, usize>,
    orders: HashMap<(u32, TypeId, u64), Vec<Rc<dyn Any>>>,
}

impl<K: Kind, F: Flow<K>> ReachabilityQuery<K, F> {
    pub fn new(dominators: Rc<DominatorModel<K, F>>, projection: Projection) -> ReachabilityQuery<K, F> {
        ReachabilityQuery {
            dominators,
            projection,
            reach: HashMap::new(),
            upstream: HashMap::new(),
            asked: HashSet::new(),
            spent: HashMap::new(),
            orders: HashMap::new(),
        }
    }

    pub fn projection(&self) -> Projection {
        self.projection
    }

    pub fn dominators(&self) -> &Rc<DominatorModel<K, F>> {
        &self.dominators
    }

    /// `reachable`: the nodes reachable from `node` in one direction, `node` included; kept.
    pub fn reachable(&mut self, graph: &ControlFlowGraph, node: CfgNode, forward: bool) -> Rc<CfgSet> {
        if let Some(cached) = self.reach.get(&(node, forward)) {
            return cached.clone();
        }
        let cached = Rc::new(self.dominators.reachable(graph, node, forward, self.projection));
        self.reach.insert((node, forward), cached.clone());
        cached
    }

    /// `any_between`: whether a node of `candidates` other than `excluding` lies on some path
    /// from `source` to `target`.
    pub fn any_between(
        &mut self,
        graph: &ControlFlowGraph,
        source: CfgNode,
        target: CfgNode,
        candidates: impl IntoIterator<Item = CfgNode>,
        excluding: Option<CfgNode>,
    ) -> bool {
        let candidates: HashSet<CfgNode> = candidates.into_iter().collect();
        let left_out = excluding.filter(|node| candidates.contains(node));
        if candidates.is_empty() || (left_out.is_some() && candidates.len() == 1) {
            return false;
        }
        let source_end = (source, true);
        let target_end = (target, false);
        let walk = !self.asked.contains(&source_end) || !self.asked.contains(&target_end);
        self.asked.insert(source_end);
        self.asked.insert(target_end);
        let projection = self.projection;
        if projection.declines_the_hub() {
            let unplaced: HashSet<CfgNode> = candidates.iter().copied().filter(|node| graph.hub_bound().contains(node)).collect();
            if !unplaced.is_empty() {
                let forward = self.reachable(graph, source, true);
                if meets(&unplaced, &forward, left_out) {
                    return true;
                }
            }
        }
        let reached = self.reach.get(&source_end).cloned();
        if let Some(reached) = &reached {
            if !meets(&candidates, reached, left_out) {
                return false;
            }
        }
        if reached.is_none() || !self.reach.contains_key(&target_end) {
            let reading = walk_reading(graph, target, false, projection);
            if walk_reading(graph, source, true, projection) == reading && self.dominators.dominates_node(graph, source, target, projection) {
                if let Some(held) = self.held_upstream(graph, source, target, &candidates, reading, walk, left_out) {
                    return held;
                }
            }
        }
        let forward = self.reachable(graph, source, true);
        let downstream: HashSet<CfgNode> = forward.iter().copied().filter(|node| candidates.contains(node) && Some(*node) != left_out).collect();
        if downstream.is_empty() {
            return false;
        }
        let backward = self.reachable(graph, target, false);
        downstream.iter().any(|node| backward.contains(node))
    }

    #[allow(clippy::too_many_arguments)]
    fn held_upstream(
        &mut self,
        graph: &ControlFlowGraph,
        source: CfgNode,
        target: CfgNode,
        candidates: &HashSet<CfgNode>,
        reading: Projection,
        walk: bool,
        left_out: Option<CfgNode>,
    ) -> Option<bool> {
        let condensation = graph.condensation(reading);
        let start = condensation.number_of(&target).expect("a reached target");
        let bound = condensation.number_of(&source).expect("a reached source");
        let set_key = key_of(candidates);
        let key = (graph.serial(), bound, left_out);
        let known = self.upstream.get(&set_key).and_then(|memos| memos.get(&key)).and_then(|memo| memo.get(&start)).copied();
        if known.is_some() || !walk {
            return known;
        }
        let mut memo = self.upstream.entry(set_key.clone()).or_default().remove(&key).unwrap_or_default();
        let components = &condensation.components;
        let mut spent = self.spent.get(&source).copied().unwrap_or(0);
        let held = condensation.found_within(
            start,
            |number| {
                let members = &components[number];
                for node in members {
                    if candidates.contains(node) && Some(*node) != left_out {
                        spent += 1;
                        return true;
                    }
                }
                spent += members.len();
                false
            },
            &mut memo,
            false,
            bound,
        );
        self.upstream.entry(set_key).or_default().insert(key, memo);
        self.spent.insert(source, spent);
        if spent > condensation.size_up_to(bound) {
            self.reachable(graph, source, true);
        }
        Some(held)
    }

    /// `reaching_definition`: the one definition among `definitions` whose value is observed at
    /// `use_`, or `None`.
    pub fn reaching_definition<D: Clone + Hash + Eq + 'static>(
        &mut self,
        graph: &ControlFlowGraph,
        use_: CfgNode,
        definitions: &[(D, CfgNode)],
        kills: impl IntoIterator<Item = CfgNode>,
    ) -> Option<D> {
        let order = self.order(graph, definitions);
        let mut order = order.borrow_mut();
        order.reaching(self, graph, use_, kills, false)
    }

    /// `order`: the definitions of `graph` ordered for many uses, kept per graph and list.
    pub fn order<D: Clone + Hash + Eq + 'static>(
        &mut self,
        graph: &ControlFlowGraph,
        definitions: &[(D, CfgNode)],
    ) -> Rc<RefCell<DefinitionOrder<D>>> {
        let mut hasher = DefaultHasher::new();
        definitions.hash(&mut hasher);
        let key = (graph.serial(), TypeId::of::<D>(), hasher.finish());
        if let Some(kept) = self.orders.get(&key) {
            for order in kept {
                if let Ok(order) = order.clone().downcast::<RefCell<DefinitionOrder<D>>>() {
                    if order.borrow().definitions == definitions {
                        return order;
                    }
                }
            }
        }
        let tree = self.dominators.tree_of(graph, self.projection);
        let order = Rc::new(RefCell::new(DefinitionOrder::new(tree, definitions)));
        self.orders.entry(key).or_default().push(order.clone());
        order
    }

    /// `reaching_definitions`: every definition whose value may be observed at `use_`, or
    /// `None` where a value none of them established may be.
    pub fn reaching_definitions<D: Clone>(
        &self,
        graph: &ControlFlowGraph,
        use_: CfgNode,
        definitions: &[(D, CfgNode)],
        kills: impl IntoIterator<Item = CfgNode>,
    ) -> Option<Vec<D>> {
        let mut at: HashMap<CfgNode, Vec<D>> = HashMap::new();
        for (value, node) in definitions {
            at.entry(*node).or_default().push(value.clone());
        }
        let blocking: HashSet<CfgNode> = kills.into_iter().collect();
        if at.contains_key(&use_) || blocking.contains(&use_) || use_ == graph.entry {
            return None;
        }
        let mut found = Vec::new();
        let mut seen: HashSet<CfgNode> = HashSet::new();
        seen.insert(use_);
        let mut stack = self.projection.predecessors(graph, use_);
        while let Some(node) = stack.pop() {
            if !seen.insert(node) {
                continue;
            }
            if blocking.contains(&node) {
                return None;
            }
            if let Some(reached) = at.get(&node) {
                found.extend(reached.iter().cloned());
                continue;
            }
            if node == graph.entry {
                return None;
            }
            stack.extend(self.projection.predecessors(graph, node));
        }
        Some(found)
    }
}

/// `DefinitionOrder`: one set of definitions of one graph, ordered for the selection asked at
/// each of many uses.
pub struct DefinitionOrder<D> {
    definitions: Vec<(D, CfgNode)>,
    tree: Rc<DominanceTree>,
    held: HashMap<CfgNode, Vec<D>>,
    placed: Vec<(usize, usize, CfgNode)>,
    starts: Vec<usize>,
    nodes: HashSet<CfgNode>,
    blocking: HashMap<Vec<CfgNode>, HashSet<CfgNode>>,
    parent: Vec<isize>,
    doubled: Vec<bool>,
}

impl<D: Clone> DefinitionOrder<D> {
    fn new(tree: Rc<DominanceTree>, definitions: &[(D, CfgNode)]) -> DefinitionOrder<D> {
        let mut held: HashMap<CfgNode, Vec<D>> = HashMap::new();
        let mut placed: Vec<(usize, usize, CfgNode)> = Vec::new();
        for (value, node) in definitions {
            let values = held.entry(*node).or_insert_with(|| {
                if let Some((start, stop)) = tree.interval(*node) {
                    placed.push((start, stop, *node));
                }
                Vec::new()
            });
            values.push(value.clone());
        }
        // `list.sort` is stable, as `sort_by_key` is; entry stamps are distinct anyway.
        placed.sort_by_key(|entry| entry.0);
        let starts = placed.iter().map(|entry| entry.0).collect();
        let nodes: HashSet<CfgNode> = held.keys().copied().collect();
        let mut blocking = HashMap::new();
        blocking.insert(Vec::new(), nodes.clone());
        let mut parent = vec![-1isize; placed.len()];
        let mut doubled = vec![false; placed.len()];
        let mut open: Vec<usize> = Vec::new();
        for (index, &(start, _, node)) in placed.iter().enumerate() {
            while let Some(&last) = open.last() {
                if start < placed[last].1 {
                    break;
                }
                open.pop();
            }
            let above = open.last().map(|&last| last as isize).unwrap_or(-1);
            parent[index] = above;
            doubled[index] = held[&node].len() > 1 || (above >= 0 && doubled[above as usize]);
            open.push(index);
        }
        DefinitionOrder { definitions: definitions.to_vec(), tree, held, placed, starts, nodes, blocking, parent, doubled }
    }

    /// `reaching`: the definition whose value is observed at `use_`, or `None`. With `on_entry`,
    /// the value standing as `use_` is entered, before what `use_` defines itself has run.
    pub fn reaching<K: Kind, F: Flow<K>>(
        &mut self,
        query: &mut ReachabilityQuery<K, F>,
        graph: &ControlFlowGraph,
        use_: CfgNode,
        kills: impl IntoIterator<Item = CfgNode>,
        on_entry: bool,
    ) -> Option<D> {
        let (stamp, _) = self.tree.interval(use_)?;
        let mut index = self.starts.partition_point(|&start| start <= stamp) as isize - 1;
        while index >= 0 && stamp >= self.placed[index as usize].1 {
            index = self.parent[index as usize];
        }
        if index >= 0 && self.placed[index as usize].2 == use_ {
            index = self.parent[index as usize];
        }
        if index < 0 || self.doubled[index as usize] {
            return None;
        }
        let nearest_node = self.placed[index as usize].2;
        let nearest = self.held[&nearest_node][0].clone();
        let kills: HashSet<CfgNode> = kills.into_iter().collect();
        let kill_key = key_of(&kills);
        let blocking = match self.blocking.get(&kill_key) {
            Some(found) => found.clone(),
            None => {
                let mut all = self.nodes.clone();
                all.extend(kills.iter().copied());
                self.blocking.insert(kill_key, all.clone());
                all
            }
        };
        let left_out = if kills.contains(&nearest_node) { None } else { Some(nearest_node) };
        let targets: Vec<CfgNode> = if on_entry && self.held.contains_key(&use_) && !kills.contains(&use_) {
            query.projection().predecessors(graph, use_)
        } else {
            vec![use_]
        };
        for target in targets {
            if query.any_between(graph, nearest_node, target, blocking.iter().copied(), left_out) {
                return None;
            }
        }
        Some(nearest)
    }
}
