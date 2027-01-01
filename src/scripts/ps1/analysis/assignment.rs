//! Definite assignment for PowerShell locals: a port of
//! `refinery.lib.scripts.ps1.analysis.assignment`. A forward must-analysis over the per-body
//! control-flow graphs answering whether a store to a name has certainly completed before a read
//! of it runs.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::scripts::base::analysis::cfg::{CfgNode, ControlFlowGraph, Flow};
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::model::{Ps1, Ps1Tree, ScopeModifier};

/// `_plain_local`.
pub fn plain_local(tree: &Ps1Tree, variable: Option<NodeId>) -> Option<String> {
    match tree.kind(variable?) {
        Ps1::Variable { name, scope, splatted, drive, .. } => {
            if *splatted || !drive.is_empty() {
                return None;
            }
            if !matches!(scope, ScopeModifier::None | ScopeModifier::Local) {
                return None;
            }
            Some(pystr::lower(name))
        }
        _ => None,
    }
}

/// `_store_of`.
pub fn store_of(tree: &Ps1Tree, element: Option<NodeId>) -> Option<(String, NodeId)> {
    let mut element = element?;
    if let Ps1::ExpressionStatement { expression } = tree.kind(element) {
        element = (*expression)?;
    }
    let name = match tree.kind(element) {
        Ps1::AssignmentExpression { target, .. } => {
            let mut target = *target;
            while let Some(Ps1::CastExpression { operand, .. }) = target.map(|t| tree.kind(t)) {
                target = *operand;
            }
            plain_local(tree, target)
        }
        Ps1::UnaryExpression { operator, operand, .. } if operator == "++" || operator == "--" => plain_local(tree, *operand),
        _ => return None,
    };
    name.map(|name| (name, element))
}

/// A bit set of unbounded width standing in for a Python `int` used as one.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
struct Bits(Vec<u64>);

impl Bits {
    fn zero(words: usize) -> Bits {
        Bits(vec![0; words])
    }

    fn ones(count: usize, words: usize) -> Bits {
        let mut bits = Bits::zero(words);
        for k in 0..count {
            bits.0[k / 64] |= 1 << (k % 64);
        }
        bits
    }

    fn bit(index: usize, words: usize) -> Bits {
        let mut bits = Bits::zero(words);
        bits.0[index / 64] |= 1 << (index % 64);
        bits
    }

    fn intersects(&self, other: &Bits) -> bool {
        self.0.iter().zip(&other.0).any(|(a, b)| a & b != 0)
    }

    fn or_assign(&mut self, other: &Bits) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a |= b;
        }
    }

    fn and_assign(&mut self, other: &Bits) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a &= b;
        }
    }
}

/// `_Facts`.
struct Facts {
    bits: HashMap<String, Bits>,
    state: HashMap<CfgNode, Bits>,
}

/// The callback `may_be_removed(name)`.
pub type MayBeRemoved = Box<dyn Fn(&str) -> bool>;

/// The callback `completes(made, assigned)`: whether the expression `made` making a store
/// certainly completes, given a test that answers for a read whether a store to its name
/// certainly completed before the store.
pub type Completes = Box<dyn Fn(&Ps1Tree, NodeId, &dyn Fn(&Ps1Tree, NodeId) -> bool) -> bool>;

/// `Ps1DefiniteAssignment`.
pub struct DefiniteAssignment<F: Flow<Ps1>> {
    flow: Rc<F>,
    may_be_removed: MayBeRemoved,
    completes: Completes,
    facts: RefCell<HashMap<u32, Rc<Facts>>>,
}

impl<F: Flow<Ps1>> DefiniteAssignment<F> {
    pub fn new(control_flow: Rc<F>, may_be_removed: MayBeRemoved, completes: Completes) -> DefiniteAssignment<F> {
        DefiniteAssignment { flow: control_flow, may_be_removed, completes, facts: RefCell::new(HashMap::new()) }
    }

    /// `assigned_before`.
    pub fn assigned_before(&self, tree: &Ps1Tree, read: NodeId) -> bool {
        let name = match plain_local(tree, Some(read)) {
            Some(name) => name,
            None => return false,
        };
        if (self.may_be_removed)(&name) {
            return false;
        }
        let (graph, node) = match self.flow.locate(tree, read) {
            Some(located) => located,
            None => return false,
        };
        let known = self.facts.borrow().get(&graph.serial()).cloned();
        let facts = match known {
            Some(facts) => facts,
            None => {
                let facts = Rc::new(self.solve(tree, &graph));
                self.facts.borrow_mut().insert(graph.serial(), facts.clone());
                facts
            }
        };
        match facts.bits.get(&name) {
            Some(bit) => facts.state.get(&node).is_some_and(|state| state.intersects(bit)),
            None => false,
        }
    }

    fn solve(&self, tree: &Ps1Tree, graph: &ControlFlowGraph) -> Facts {
        let mut stored: Vec<(CfgNode, String, NodeId)> = Vec::new();
        for &node in graph.nodes() {
            if let Some((name, made)) = store_of(tree, graph.element(node)) {
                stored.push((node, name, made));
            }
        }
        let mut read: HashSet<String> = HashSet::new();
        for inner in tree.walk(graph.owner) {
            if matches!(tree.kind(inner), Ps1::Variable { .. }) {
                if let Some(local) = plain_local(tree, Some(inner)) {
                    read.insert(local);
                }
            }
        }
        let mut order: Vec<String> = Vec::new();
        for (_, name, _) in &stored {
            if read.contains(name) && !order.contains(name) {
                order.push(name.clone());
            }
        }
        let words = order.len().div_ceil(64).max(1);
        let bits: HashMap<String, Bits> =
            order.iter().enumerate().map(|(k, name)| (name.clone(), Bits::bit(k, words))).collect();
        let stores: HashMap<CfgNode, (Bits, NodeId)> = stored
            .into_iter()
            .filter_map(|(node, name, made)| bits.get(&name).map(|bit| (node, (bit.clone(), made))))
            .collect();
        if stores.is_empty() {
            return Facts { bits: HashMap::new(), state: HashMap::new() };
        }
        let may_be_removed = &self.may_be_removed;
        let completes = &self.completes;
        let mut decided: HashMap<(CfgNode, Bits), Bits> = HashMap::new();
        let mut gen = |node: CfgNode, before: &Bits| -> Bits {
            let (bit, made) = match stores.get(&node) {
                Some(store) => store,
                None => return Bits::zero(words),
            };
            let key = (node, before.clone());
            if let Some(found) = decided.get(&key) {
                return found.clone();
            }
            let assigned = |tree: &Ps1Tree, read: NodeId| -> bool {
                match plain_local(tree, Some(read)) {
                    Some(name) => !may_be_removed(&name) && bits.get(&name).is_some_and(|b| before.intersects(b)),
                    None => false,
                }
            };
            let found = if completes(tree, *made, &assigned) { bit.clone() } else { Bits::zero(words) };
            decided.insert(key, found.clone());
            found
        };
        let top = Bits::ones(order.len(), words);
        let mut state: HashMap<CfgNode, Bits> = graph.nodes().iter().map(|&node| (node, top.clone())).collect();
        state.insert(graph.entry, Bits::zero(words));
        let mut reachable: HashSet<CfgNode> = HashSet::new();
        let mut frontier = vec![graph.entry];
        while let Some(node) = frontier.pop() {
            if !reachable.insert(node) {
                continue;
            }
            frontier.extend(graph.successors(node).iter().copied());
        }
        let mut changed = true;
        while changed {
            changed = false;
            for &node in graph.nodes() {
                if node == graph.entry {
                    continue;
                }
                let mut met: Option<Bits> = None;
                for &pred in graph.predecessors(node) {
                    let mut out = state.get(&pred).cloned().unwrap_or_else(|| top.clone());
                    if stores.contains_key(&pred) && graph.completes_into(pred, node) {
                        let generated = gen(pred, &out);
                        out.or_assign(&generated);
                    }
                    match &mut met {
                        None => met = Some(out),
                        Some(met) => met.and_assign(&out),
                    }
                }
                let met = met.unwrap_or_else(|| Bits::zero(words));
                if state.get(&node) != Some(&met) {
                    state.insert(node, met);
                    changed = true;
                }
            }
        }
        state.retain(|node, _| reachable.contains(node));
        Facts { bits, state }
    }
}
