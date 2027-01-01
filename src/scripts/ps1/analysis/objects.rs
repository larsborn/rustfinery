//! Which object a PowerShell name holds, who else keeps it, and what may change it: a port of
//! `refinery.lib.scripts.ps1.analysis.objects`.
//!
//! `Ps1ObjectFlow` is [`ObjectFlow`], generic over the control-flow model of the
//! [`VariableFlow`] it reads (in the cache, the script's `Ps1ControlFlowModel`). The memo maps the
//! reference keys by `id(...)` are `RefCell` maps keyed by [`NodeId`], [`BindingId`] and the serial
//! of a graph; a graph is compared by its serial where the reference compares with `is`. The sets
//! of allocations (`frozenset[Node]`) are only asked for membership and are `HashSet`s; the
//! iteration over the changes that may reach an object is order-insensitive (every early answer is
//! the same answer), so it reads them in index order.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::scripts::base::analysis::cfg::{CfgNode, ControlFlowGraph, Flow, Projection};
use crate::scripts::base::analysis::reaching::ReachabilityQuery;
use crate::scripts::base::NodeId;
use crate::scripts::ps1::ast;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::arguments::RECEIVER;
use super::blocks::BlockIteration;
use super::dataflow::{FlowGraphs, VariableFlow};
use super::effects::may_write_what_it_is_handed;
use super::handoff::{assignment_handoff, object_handoff, CallTrust, Handoff};
use super::identity::object_sources_trusting;
use super::model::{changes_the_object_it_names, written_call_slot, written_slots_of, BindingId, Occurrence, SemanticModel};
use super::opaque::runs_unreadable_code;
use super::values::{elements_of, read, type_of, unwrap_to_array_literal};
use super::world::runs_code_it_cannot_read;

/// The allocations behind an object: `None` where they cannot be said.
pub type Allocations = Option<Rc<HashSet<NodeId>>>;

/// `may_be_changed_in_place`: whether a store can reach the object *value* names, so that a copy
/// of it and a second name for it are two different things.
pub fn may_be_changed_in_place(tree: &Ps1Tree, value: NodeId) -> bool {
    let unwrapped = ast::unwrap_parens(tree, value);
    if matches!(tree.kind(unwrapped), Ps1::TypeExpression { .. }) || ast::encoding_property(tree, Some(unwrapped)).is_some() {
        return false;
    }
    match type_of(&read(tree, Some(value))) {
        None => true,
        Some(named) => !named.ranks.is_empty(),
    }
}

/// `may_change_at`: whether a store can change what a hand-off keeps of *value*.
pub fn may_change_at(tree: &Ps1Tree, value: NodeId, handoff: Handoff) -> bool {
    if handoff != Handoff::Parts {
        return may_be_changed_in_place(tree, value);
    }
    if let Some(array) = unwrap_to_array_literal(tree, value) {
        let elements = match tree.kind(array) {
            Ps1::ArrayLiteral { elements } => elements.clone(),
            _ => Vec::new(),
        };
        return elements.into_iter().any(|element| may_be_changed_in_place(tree, element));
    }
    match elements_of(&read(tree, Some(value))) {
        None => may_be_changed_in_place(tree, value),
        Some(elements) => elements.iter().any(|element| match type_of(element) {
            None => true,
            Some(named) => !named.ranks.is_empty(),
        }),
    }
}

/// `_runs_code_it_cannot_read`.
fn runs_code_it_cannot_read_here(tree: &Ps1Tree, node: NodeId) -> bool {
    if matches!(tree.kind(node), Ps1::InvokeMember { .. }) {
        return may_write_what_it_is_handed(tree, node);
    }
    runs_unreadable_code(tree, node) || runs_code_it_cannot_read(tree, node)
}

/// `_call_written_through`.
fn call_written_through(tree: &Ps1Tree, write: NodeId) -> Option<NodeId> {
    if !matches!(tree.kind(write), Ps1::Variable { .. }) {
        return None;
    }
    written_call_slot(tree, write).map(|found| found.call)
}

/// `Ps1ObjectFlow`: which object each name of one script holds, who else keeps it, and what may
/// change it, over that script's [`VariableFlow`]. Build it through [`build_object_flow`].
pub struct ObjectFlow<F: Flow<Ps1> + FlowGraphs> {
    pub variables: Rc<VariableFlow<F>>,
    pub semantic: Rc<SemanticModel>,
    trust: CallTrust,
    between: RefCell<ReachabilityQuery<Ps1, F>>,
    handoffs: RefCell<HashMap<NodeId, Handoff>>,
    exposures: RefCell<HashMap<BindingId, Rc<Vec<(NodeId, Handoff)>>>>,
    placements: RefCell<HashMap<u32, Rc<Vec<Option<CfgNode>>>>>,
    allocations: RefCell<HashMap<NodeId, Allocations>>,
    changed: RefCell<HashMap<NodeId, Allocations>>,
    unreadable: OnceCell<Rc<Vec<NodeId>>>,
    every: OnceCell<Rc<Vec<NodeId>>>,
    filed: OnceCell<Rc<(Vec<usize>, HashMap<NodeId, Vec<usize>>)>>,
}

impl<F: Flow<Ps1> + FlowGraphs> ObjectFlow<F> {
    pub fn new(variables: Rc<VariableFlow<F>>, trust: CallTrust) -> ObjectFlow<F> {
        let between = RefCell::new(ReachabilityQuery::new(variables.dominators.clone(), Projection::May));
        ObjectFlow {
            semantic: variables.semantic.clone(),
            variables,
            trust,
            between,
            handoffs: RefCell::new(HashMap::new()),
            exposures: RefCell::new(HashMap::new()),
            placements: RefCell::new(HashMap::new()),
            allocations: RefCell::new(HashMap::new()),
            changed: RefCell::new(HashMap::new()),
            unreadable: OnceCell::new(),
            every: OnceCell::new(),
            filed: OnceCell::new(),
        }
    }

    /// `a_copy_may_stand_for`: whether a copy of *value* may be installed where *read* stands.
    pub fn a_copy_may_stand_for(&self, tree: &Ps1Tree, read: NodeId, value: NodeId) -> bool {
        if !may_be_changed_in_place(tree, value) {
            return true;
        }
        let handoff = self.handoff(tree, read);
        if handoff == Handoff::Nowhere || !may_change_at(tree, value, handoff) {
            return true;
        }
        !self.change_may_follow(tree, read)
    }

    /// `still_holds`: whether *value*, which *write* stored, is still what *read* observes.
    pub fn still_holds(&self, tree: &Ps1Tree, write: NodeId, read: NodeId, value: NodeId) -> bool {
        if !may_be_changed_in_place(tree, value) {
            return true;
        }
        let changed = self.unseen_change(tree, write, read);
        changed == Handoff::Nowhere || !may_change_at(tree, value, changed)
    }

    /// `handoff`: what keeps the object the read *var* produces.
    pub fn handoff(&self, tree: &Ps1Tree, var: NodeId) -> Handoff {
        if let Some(&found) = self.handoffs.borrow().get(&var) {
            return found;
        }
        let found = object_handoff(tree, var, &self.trust);
        self.handoffs.borrow_mut().insert(var, found);
        found
    }

    /// `unseen_change`: how much of the object the binding of *read* holds may be changed, between
    /// *write* and *read*, through a place no occurrence of that binding spells.
    pub fn unseen_change(&self, tree: &Ps1Tree, write: NodeId, read: NodeId) -> Handoff {
        let Some(binding) = self.semantic.binding_of(read) else { return Handoff::Object };
        let variables = &self.variables;
        let placed = variables.flow.locate(tree, write);
        let target = placed.as_ref().and_then(|(graph, _)| variables.position_of(tree, read, graph));
        let (Some((graph, source)), Some(target)) = (placed, target) else {
            return self.widest_exposure(tree, binding);
        };
        let exposure = self.exposure_before(tree, binding, read, &graph, target);
        if exposure == Handoff::Nowhere {
            return exposure;
        }
        let written_through = call_written_through(tree, write);
        let every = self.every_change(tree);
        let placements = self.placements_in(tree, &graph);
        let mut kills: HashSet<CfgNode> = HashSet::new();
        for index in self.changes_reaching(tree, &self.allocations_at(tree, read)) {
            let change = every[index];
            if change == write || Some(change) == written_through {
                continue;
            }
            let Some(here) = placements[index] else { return exposure };
            if here == target && variables.runs_after(tree, &graph, target, read, change) {
                continue;
            }
            kills.insert(here);
        }
        if self.between.borrow_mut().any_between(&graph, source, target, kills, None) {
            return exposure;
        }
        Handoff::Nowhere
    }

    /// `change_may_follow`: whether a change in place that may reach the object *read* holds may
    /// run once *read* has been evaluated.
    pub fn change_may_follow(&self, tree: &Ps1Tree, read: NodeId) -> bool {
        let positions = self.variables.positions_on_the_way_out(tree, read);
        if positions.is_empty() {
            return true;
        }
        let changes = self.changes_reaching(tree, &self.allocations_at(tree, read));
        if changes.is_empty() {
            return false;
        }
        let levels: Vec<(Rc<ControlFlowGraph>, CfgNode, Rc<Vec<Option<CfgNode>>>, bool)> = positions
            .into_iter()
            .map(|(graph, here)| {
                let placements = self.placements_in(tree, &graph);
                let again = self.may_run_again(tree, &graph);
                (graph, here, placements, again)
            })
            .collect();
        'changes: for index in changes {
            for (graph, here, placements, again) in &levels {
                let Some(placed) = placements[index] else { continue };
                if *again || self.reached_from(graph, *here, placed) {
                    return true;
                }
                continue 'changes;
            }
            return true;
        }
        false
    }

    /// `_reached_from`.
    fn reached_from(&self, graph: &ControlFlowGraph, here: CfgNode, placed: CfgNode) -> bool {
        let condensation = graph.condensation(Projection::May);
        let source = condensation.number_of(&here);
        let target = condensation.number_of(&placed);
        if let (Some(source), Some(target)) = (source, target) {
            if target > source {
                return false;
            }
            if target == source {
                return true;
            }
        }
        self.between.borrow_mut().reachable(graph, here, true).contains(&placed)
    }

    /// `_may_run_again`.
    fn may_run_again(&self, tree: &Ps1Tree, graph: &ControlFlowGraph) -> bool {
        let owner = graph.owner;
        if !matches!(tree.kind(owner), Ps1::ScriptBlock { .. }) {
            return false;
        }
        let facts = self.variables.blocks.facts(tree, owner);
        match facts.site {
            Some(site) if facts.iteration == BlockIteration::Once => self.variables.cycles.repeats(tree, site),
            _ => true,
        }
    }

    /// `allocations_at`: the expressions whose evaluation may have made the object *read* holds,
    /// or `None` where that cannot be said.
    pub fn allocations_at(&self, tree: &Ps1Tree, read: NodeId) -> Allocations {
        if let Some(found) = self.allocations.borrow().get(&read) {
            return found.clone();
        }
        let found = self.allocations_behind(tree, vec![read], Vec::new());
        self.allocations.borrow_mut().insert(read, found.clone());
        found
    }

    /// `changes_of`: the expressions whose evaluation may have made an object the change in
    /// place at *site* may change, or `None` where that cannot be said.
    pub fn changes_of(&self, tree: &Ps1Tree, site: NodeId) -> Allocations {
        if let Some(found) = self.changed.borrow().get(&site) {
            return found.clone();
        }
        let found = self.find_changes_of(tree, site);
        self.changed.borrow_mut().insert(site, found.clone());
        found
    }

    /// `unreadable_code`: every node of the script that runs code this analysis cannot read.
    pub fn unreadable_code(&self, tree: &Ps1Tree) -> Rc<Vec<NodeId>> {
        self.unreadable
            .get_or_init(|| Rc::new(tree.walk(self.semantic.root).into_iter().filter(|&node| runs_code_it_cannot_read_here(tree, node)).collect()))
            .clone()
    }

    /// `_find_changes_of`.
    fn find_changes_of(&self, tree: &Ps1Tree, site: NodeId) -> Allocations {
        if runs_code_it_cannot_read_here(tree, site) {
            return None;
        }
        match tree.kind(site) {
            Ps1::Variable { .. } => {
                if !changes_the_object_it_names(tree, site) {
                    return None;
                }
                self.allocations_at(tree, site)
            }
            Ps1::InvokeMember { object, member: None, member_name, arguments, .. } => {
                let mut filled: Vec<NodeId> = Vec::new();
                for slot in written_slots_of(tree, site, member_name).slots {
                    let written = if slot == RECEIVER {
                        *object
                    } else if 0 <= slot && (slot as usize) < arguments.len() {
                        Some(arguments[slot as usize])
                    } else {
                        return None;
                    };
                    filled.push(written?);
                }
                self.allocations_behind(tree, Vec::new(), filled)
            }
            _ => None,
        }
    }

    /// `_changes_reaching`.
    fn changes_reaching(&self, tree: &Ps1Tree, held: &Allocations) -> Vec<usize> {
        let Some(held) = held else { return (0..self.every_change(tree).len()).collect() };
        let filed = self.filed_changes(tree);
        let (anything, by_allocation) = &*filed;
        let mut found: HashSet<usize> = anything.iter().copied().collect();
        for allocation in held.iter() {
            if let Some(indices) = by_allocation.get(allocation) {
                found.extend(indices.iter().copied());
            }
        }
        let mut found: Vec<usize> = found.into_iter().collect();
        found.sort_unstable();
        found
    }

    /// `_filed_changes`.
    fn filed_changes(&self, tree: &Ps1Tree) -> Rc<(Vec<usize>, HashMap<NodeId, Vec<usize>>)> {
        if let Some(filed) = self.filed.get() {
            return filed.clone();
        }
        let mut anything: Vec<usize> = Vec::new();
        let mut by_allocation: HashMap<NodeId, Vec<usize>> = HashMap::new();
        let every = self.every_change(tree);
        for (index, &change) in every.iter().enumerate() {
            match self.changes_of(tree, change) {
                None => anything.push(index),
                Some(changed) => {
                    for &allocation in changed.iter() {
                        by_allocation.entry(allocation).or_default().push(index);
                    }
                }
            }
        }
        self.filed.get_or_init(|| Rc::new((anything, by_allocation))).clone()
    }

    /// `_allocations_behind`.
    fn allocations_behind(&self, tree: &Ps1Tree, reads: Vec<NodeId>, values: Vec<NodeId>) -> Allocations {
        let mut found: HashSet<NodeId> = HashSet::new();
        let mut followed: HashSet<NodeId> = HashSet::new();
        let mut pending_reads = reads;
        let mut pending_values = values;
        let trusts = |name: &str| (self.trust.trusts)(name);
        while !pending_reads.is_empty() || !pending_values.is_empty() {
            while let Some(value) = pending_values.pop() {
                let mut cursor = Some(value);
                while let Some(c) = cursor {
                    if matches!(tree.kind(c), Ps1::Variable { .. }) {
                        if !ast::is_builtin_variable(tree, Some(c)) {
                            pending_reads.push(c);
                        }
                        break;
                    }
                    let sources = object_sources_trusting(tree, c, &trusts);
                    if sources.unknown {
                        return None;
                    }
                    if sources.made_here {
                        found.insert(c);
                    }
                    cursor = sources.operand;
                }
            }
            let Some(read) = pending_reads.pop() else { break };
            if !followed.insert(read) {
                continue;
            }
            let writes = self.variables.writes_reaching(tree, read)?;
            for write in writes {
                if !matches!(tree.kind(write), Ps1::Variable { .. }) {
                    return None;
                }
                let stored = ast::stored_value(tree, write)?;
                let value = stored.value?;
                if stored.constraint.is_some() {
                    found.insert(write);
                }
                pending_values.push(value);
            }
        }
        Some(Rc::new(found))
    }

    /// `_widest_exposure`.
    fn widest_exposure(&self, tree: &Ps1Tree, binding: BindingId) -> Handoff {
        self.hand_offs_of(tree, binding).iter().fold(Handoff::Nowhere, |found: Handoff, &(_, handoff): &(NodeId, Handoff)| found.widest(handoff))
    }

    /// `_hand_offs_of`.
    fn hand_offs_of(&self, tree: &Ps1Tree, binding: BindingId) -> Rc<Vec<(NodeId, Handoff)>> {
        if let Some(found) = self.exposures.borrow().get(&binding) {
            return found.clone();
        }
        let mut hand_offs: Vec<(NodeId, Handoff)> = Vec::new();
        let members = self.semantic.names_for_one_object(binding);
        for &member in &members {
            let member = self.semantic.binding(member);
            for occurrence in &member.reads {
                let handoff = self.read_exposure(tree, occurrence.node);
                if handoff != Handoff::Nowhere {
                    hand_offs.push((occurrence.node, handoff));
                }
            }
            for write in &member.writes {
                let handoff = self.write_exposure(tree, write);
                if handoff != Handoff::Nowhere {
                    hand_offs.push((write.node, handoff));
                }
            }
        }
        let found = Rc::new(hand_offs);
        let mut exposures = self.exposures.borrow_mut();
        for member in members {
            exposures.insert(member, found.clone());
        }
        found
    }

    /// `_read_exposure`.
    fn read_exposure(&self, tree: &Ps1Tree, node: NodeId) -> Handoff {
        if !matches!(tree.kind(node), Ps1::Variable { .. }) {
            return Handoff::Object;
        }
        self.handoff(tree, node)
    }

    /// `_write_exposure`.
    fn write_exposure(&self, tree: &Ps1Tree, write: &Occurrence) -> Handoff {
        if write.may_define() {
            return Handoff::Nowhere;
        }
        let node = write.node;
        if ast::is_reference_cast(tree, tree.parent(node)) {
            return Handoff::Object;
        }
        if !matches!(tree.kind(node), Ps1::Variable { .. }) || write.role.through() {
            return Handoff::Nowhere;
        }
        match ast::assignment_of(tree, node) {
            None => Handoff::Nowhere,
            Some(assignment) => assignment_handoff(tree, assignment, &self.trust),
        }
    }

    /// `_exposure_before`.
    fn exposure_before(&self, tree: &Ps1Tree, binding: BindingId, read: NodeId, graph: &Rc<ControlFlowGraph>, target: CfgNode) -> Handoff {
        let mut earlier: Option<Rc<crate::scripts::base::analysis::cfg::CfgSet>> = None;
        let mut found = Handoff::Nowhere;
        for &(node, handoff) in self.hand_offs_of(tree, binding).iter() {
            if node == read && self.evaluated_once_at(tree, graph, target, read) {
                continue;
            }
            if let Some(here) = self.variables.position_of(tree, node, graph) {
                if earlier.is_none() {
                    earlier = Some(self.between.borrow_mut().reachable(graph, target, false));
                }
                if !earlier.as_ref().unwrap().contains(&here) {
                    continue;
                }
            }
            found = found.widest(handoff);
        }
        found
    }

    /// `_evaluated_once_at`.
    fn evaluated_once_at(&self, tree: &Ps1Tree, graph: &Rc<ControlFlowGraph>, use_: CfgNode, read: NodeId) -> bool {
        match graph.element(use_) {
            None => return false,
            Some(element) => {
                if self.variables.cycles.repeats(tree, element) {
                    return false;
                }
            }
        }
        match self.variables.flow.locate(tree, read) {
            Some((placed, node)) => placed.serial() == graph.serial() && node == use_,
            None => false,
        }
    }

    /// `_every_change`.
    fn every_change(&self, tree: &Ps1Tree) -> Rc<Vec<NodeId>> {
        if let Some(every) = self.every.get() {
            return every.clone();
        }
        let mut every: Vec<NodeId> = self.semantic.object_change_sites(tree).to_vec();
        every.extend(self.unreadable_code(tree).iter().copied());
        self.every.get_or_init(|| Rc::new(every)).clone()
    }

    /// `_placements_in`.
    fn placements_in(&self, tree: &Ps1Tree, graph: &ControlFlowGraph) -> Rc<Vec<Option<CfgNode>>> {
        if let Some(found) = self.placements.borrow().get(&graph.serial()) {
            return found.clone();
        }
        let found: Rc<Vec<Option<CfgNode>>> =
            Rc::new(self.every_change(tree).iter().map(|&change| self.variables.position_of(tree, change, graph)).collect());
        self.placements.borrow_mut().insert(graph.serial(), found.clone());
        found
    }
}

/// `build_object_flow`: the [`ObjectFlow`] of one script over its [`VariableFlow`]. *trust* says
/// what a command or a call handed an object may be believed to keep.
pub fn build_object_flow<F: Flow<Ps1> + FlowGraphs>(variables: Rc<VariableFlow<F>>, trust: CallTrust) -> ObjectFlow<F> {
    ObjectFlow::new(variables, trust)
}
