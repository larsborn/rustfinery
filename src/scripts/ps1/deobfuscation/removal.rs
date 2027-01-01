//! The single route by which a PowerShell cleanup pass removes or rewrites statements in a body:
//! a port of `refinery.lib.scripts.ps1.deobfuscation.removal`.
//!
//! Every edit of a statement list lands through [`land`] / [`land_together`]; every removal is
//! judged by a [`RemovalPlan`] (`Ps1RemovalPlan`) or, for a pass that walks the whole tree, by
//! [`RemovalPlans`] (`Ps1RemovalPlans`). Proposals are keyed by the statement's `NodeId`, which
//! stands for `id(statement)`; field names are `&'static str`.
//!
//! Model-free helpers: [`rescopes_a_handler`], [`raisers_a_splice_moves`].

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::scripts::base::analysis::cfg::Flow;
use crate::scripts::base::{BodyEdit, ListIndex, NodeId};
use crate::scripts::ps1::analysis::cfg::{list_may_carry_on, ControlFlowModel};
use crate::scripts::ps1::analysis::effects::{deletion_is_observable, emptying_unhooks_a_handler, HandlerVerdicts};
use crate::scripts::ps1::analysis::errorstate::ErrorStateReach;
use crate::scripts::ps1::analysis::faults::{FaultReach, RaiseVerdicts};
use crate::scripts::ps1::analysis::raising::{may_raise_where_spliced, statement_raise_kinds, RaiseModel};
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

/// `_Proposal`: one intended edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proposal {
    pub statement: NodeId,
    pub replacement: Vec<NodeId>,
    pub cannot_fault: bool,
}

/// `_removes_a_handler`.
fn removes_a_handler(tree: &Ps1Tree, statement: NodeId) -> bool {
    matches!(tree.kind(statement), Ps1::TrapStatement { .. })
}

/// `rescopes_a_handler`: whether installing *replacement* would move a `trap` into another block.
pub fn rescopes_a_handler(tree: &Ps1Tree, replacement: &[NodeId]) -> bool {
    replacement.iter().any(|&s| matches!(tree.kind(s), Ps1::TrapStatement { .. }))
}

/// `raisers_a_splice_moves`: the lines of *replacement* other than the last that may raise where
/// they are spliced into *statements*, where that list's `trap` set may carry the run on; none
/// where it does not.
pub fn raisers_a_splice_moves(tree: &mut Ps1Tree, statements: &[NodeId], replacement: &[NodeId]) -> Vec<NodeId> {
    let head = &replacement[..replacement.len().saturating_sub(1)];
    let raisers: Vec<NodeId> = head.iter().copied().filter(|&line| may_raise_where_spliced(tree, line)).collect();
    if !raisers.is_empty() && list_may_carry_on(tree, statements) {
        return raisers;
    }
    Vec::new()
}

/// `_install`: applies *edits* to the list `parent.<attr>` as one edit.
fn install(tree: &mut Ps1Tree, parent: NodeId, attr: &'static str, edits: &[Proposal]) -> bool {
    if edits.is_empty() {
        return false;
    }
    let mut edit = BodyEdit::new(parent, attr);
    for proposal in edits {
        edit.splice(proposal.statement, proposal.replacement.clone());
    }
    edit.apply(tree)
}

/// `land`: puts *replacement* where *statement* stands in `parent.<attr>`, or removes it where
/// *replacement* is empty; reports whether the list moved.
pub fn land(tree: &mut Ps1Tree, parent: NodeId, attr: &'static str, statement: NodeId, replacement: &[NodeId]) -> bool {
    install(tree, parent, attr, &[Proposal { statement, replacement: replacement.to_vec(), cannot_fault: false }])
}

/// `land_together`: [`land`] for several statements of one list, as one edit.
pub fn land_together(tree: &mut Ps1Tree, parent: NodeId, attr: &'static str, substitutions: &[(NodeId, Vec<NodeId>)]) -> bool {
    let edits: Vec<Proposal> = substitutions
        .iter()
        .map(|(statement, replacement)| Proposal { statement: *statement, replacement: replacement.clone(), cannot_fault: false })
        .collect();
    install(tree, parent, attr, &edits)
}

/// `_fits_a_field`: the single node a direct field can take from `proposal`.
fn fits_a_field(tree: &Ps1Tree, proposal: &Proposal) -> Option<NodeId> {
    if proposal.replacement.len() != 1 {
        return None;
    }
    let replacement = proposal.replacement[0];
    if !tree.kind(proposal.statement).is_expression() {
        return Some(replacement);
    }
    if tree.kind(replacement).is_expression() {
        return Some(replacement);
    }
    if let Ps1::ExpressionStatement { expression } = tree.kind(replacement) {
        return *expression;
    }
    None
}


/// `_Nearest`: the nearest of the marked nodes at or above a node, climbing parent pointers, with
/// every node it climbs through keeping its answer.
struct Nearest {
    marked: HashMap<NodeId, NodeId>,
    known: HashMap<NodeId, Option<NodeId>>,
}

impl Nearest {
    fn new(marked: HashMap<NodeId, NodeId>) -> Nearest {
        Nearest { marked, known: HashMap::new() }
    }

    fn call(&mut self, tree: &Ps1Tree, mut node: Option<NodeId>) -> Option<NodeId> {
        let mut climbed = Vec::new();
        let mut found = None;
        while let Some(n) = node {
            if let Some(&known) = self.known.get(&n) {
                found = known;
                break;
            }
            climbed.push(n);
            if let Some(&marked) = self.marked.get(&n) {
                found = Some(marked);
                break;
            }
            node = tree.parent(n);
        }
        for key in climbed {
            self.known.insert(key, found);
        }
        found
    }
}

/// `_Edit`: one edit a batch would land.
struct Edit {
    holder: NodeId,
    replacement: Vec<NodeId>,
    free: bool,
}

/// `_Composition`: which edits of one batch land in a tree that still holds the list or field
/// they edit.
struct Composition {
    edits: HashMap<NodeId, Edit>,
    enclosing: Nearest,
    lands: HashMap<NodeId, bool>,
    frontiers: HashMap<NodeId, HashSet<NodeId>>,
}

impl Composition {
    fn new(edits: Vec<(NodeId, Edit)>) -> Composition {
        let mut map = HashMap::new();
        for (statement, edit) in edits {
            map.insert(statement, edit);
        }
        let marked = map.keys().map(|&k| (k, k)).collect();
        Composition { edits: map, enclosing: Nearest::new(marked), lands: HashMap::new(), frontiers: HashMap::new() }
    }

    fn lands(&mut self, tree: &Ps1Tree, statement: NodeId) -> bool {
        if let Some(&known) = self.lands.get(&statement) {
            return known;
        }
        let (free, holder) = {
            let edit = &self.edits[&statement];
            (edit.free, edit.holder)
        };
        let known = free && self.stands(tree, holder);
        self.lands.insert(statement, known);
        known
    }

    fn stands(&mut self, tree: &Ps1Tree, mut node: NodeId) -> bool {
        let mut outer = self.enclosing.call(tree, Some(node));
        while let Some(o) = outer {
            if self.lands(tree, o) {
                break;
            }
            node = o;
            outer = self.enclosing.call(tree, tree.parent(o));
        }
        match outer {
            None => true,
            Some(o) => self.carries(tree, o, node),
        }
    }

    fn carries(&mut self, tree: &Ps1Tree, outer: NodeId, holder: NodeId) -> bool {
        self.frontier(tree, outer);
        let frontier = &self.frontiers[&outer];
        let mut node = Some(holder);
        while let Some(n) = node {
            if n == outer {
                break;
            }
            if frontier.contains(&n) {
                return true;
            }
            node = tree.parent(n);
        }
        false
    }

    fn frontier(&mut self, tree: &Ps1Tree, outer: NodeId) {
        if self.frontiers.contains_key(&outer) {
            return;
        }
        let mut frontier = HashSet::new();
        let mut pending = self.edits[&outer].replacement.clone();
        while let Some(node) = pending.pop() {
            if tree.is_descendant_of(node, outer) {
                frontier.insert(node);
            } else {
                pending.extend(tree.children(node));
            }
        }
        self.frontiers.insert(outer, frontier);
    }
}

/// `Ps1RemovalPlan`: a batch of proposed edits to one statement list, committed as a single
/// mutation. See the reference for the polarity of the set-level guards:
/// [`RemovalPlan::survivors`] is the pre-veto set, [`RemovalPlans::accepted`] the post-veto one.
pub struct RemovalPlan<F: Flow<Ps1> = ControlFlowModel> {
    pub parent: NodeId,
    pub attr: &'static str,
    pub removals_may_fault: bool,
    pub handlers: Rc<HandlerVerdicts>,
    pub faults: Rc<FaultReach>,
    pub raises: Rc<RaiseModel>,
    pub error_state: Rc<ErrorStateReach<F>>,
    proposals: IndexMap<NodeId, Proposal>,
    groups: Vec<Vec<NodeId>>,
    vetoes: HashMap<NodeId, (Proposal, bool)>,
    vetoes_read_at: Option<u64>,
    verdict: Option<(u64, Vec<Proposal>)>,
}

impl<F: Flow<Ps1>> RemovalPlan<F> {
    /// `Ps1RemovalPlan(parent, attr, removals_may_fault, handlers=, under_the_world=, error_state=)`.
    pub fn new(
        parent: NodeId,
        attr: &'static str,
        removals_may_fault: bool,
        handlers: Rc<HandlerVerdicts>,
        under_the_world: bool,
        error_state: Rc<ErrorStateReach<F>>,
    ) -> RemovalPlan<F> {
        let faults = handlers.faults.clone();
        let raises = handlers.raises(under_the_world);
        RemovalPlan {
            parent,
            attr,
            removals_may_fault,
            handlers,
            faults,
            raises,
            error_state,
            proposals: IndexMap::new(),
            groups: Vec::new(),
            vetoes: HashMap::new(),
            vetoes_read_at: None,
            verdict: None,
        }
    }

    /// `propose`: registers that `statement` is to be replaced by `replacement`, or removed where
    /// that is empty.
    pub fn propose(&mut self, statement: NodeId, replacement: Vec<NodeId>, cannot_fault: bool) {
        self.proposals.insert(statement, Proposal { statement, replacement, cannot_fault });
        self.verdict = None;
    }

    /// `propose_together`: registers *edits* as one group that stands or falls together.
    pub fn propose_together(&mut self, edits: Vec<(NodeId, Vec<NodeId>)>) -> bool {
        if edits.iter().any(|(statement, _)| self.proposals.contains_key(statement)) {
            return false;
        }
        let members = edits.iter().map(|(statement, _)| *statement).collect();
        for (statement, replacement) in edits {
            self.propose(statement, replacement, false);
        }
        self.groups.push(members);
        true
    }

    /// `withdraw`.
    pub fn withdraw(&mut self, statement: NodeId) {
        self.proposals.shift_remove(&statement);
        self.verdict = None;
    }

    /// `abandon`.
    pub fn abandon(&mut self) {
        self.proposals.clear();
        self.groups.clear();
        self.verdict = None;
    }

    /// Whether the plan holds a proposal for `statement`.
    pub fn proposes(&self, statement: NodeId) -> bool {
        self.proposals.contains_key(&statement)
    }

    /// `survivors`: the list as it would stand if every proposal were applied, the veto ignored.
    pub fn survivors(&self, tree: &Ps1Tree) -> Vec<NodeId> {
        self.edit(self.proposals.values()).result(tree).into_iter().flatten().collect()
    }

    fn edit<'a>(&self, proposals: impl IntoIterator<Item = &'a Proposal>) -> BodyEdit {
        let mut edit = BodyEdit::new(self.parent, self.attr);
        for proposal in proposals {
            edit.splice(proposal.statement, proposal.replacement.clone());
        }
        edit
    }

    /// `_vetoed`.
    fn vetoed(&self, tree: &mut Ps1Tree, proposal: &Proposal) -> bool {
        if !proposal.replacement.is_empty() {
            if rescopes_a_handler(tree, &proposal.replacement) {
                return true;
            }
            let statements: Vec<NodeId> = tree.list(self.parent, self.attr).unwrap_or_default().into_iter().flatten().collect();
            let raisers = raisers_a_splice_moves(tree, &statements, &proposal.replacement);
            return raisers.iter().any(|&raiser| statement_raise_kinds(tree, raiser, proposal.statement, &self.raises).0 != 0);
        }
        if self.error_state.success_flag_write_observed(tree, proposal.statement) {
            return true;
        }
        if !self.removals_may_fault || proposal.cannot_fault {
            return false;
        }
        deletion_is_observable(tree, proposal.statement, &self.raises, &self.error_state)
    }

    /// `_vetoed_at`.
    fn vetoed_at(&mut self, tree: &mut Ps1Tree, epoch: u64, proposal: &Proposal) -> bool {
        if self.vetoes_read_at != Some(epoch) {
            self.vetoes.clear();
            self.vetoes_read_at = Some(epoch);
        }
        if let Some((known, verdict)) = self.vetoes.get(&proposal.statement) {
            if known == proposal {
                return *verdict;
            }
        }
        let verdict = self.vetoed(tree, proposal);
        self.vetoes.insert(proposal.statement, (proposal.clone(), verdict));
        verdict
    }

    /// `_allowed`: the proposals that survive the veto and every set-level refusal.
    pub(crate) fn allowed(&mut self, tree: &mut Ps1Tree) -> Vec<Proposal> {
        let epoch = tree.mutation_epoch();
        if let Some((at, allowed)) = &self.verdict {
            if *at == epoch {
                return allowed.clone();
            }
        }
        let proposals: Vec<Proposal> = self.proposals.values().cloned().collect();
        let traps: Vec<Proposal> =
            proposals.iter().filter(|p| p.replacement.is_empty() && removes_a_handler(tree, p.statement)).cloned().collect();
        let weighed: HashSet<NodeId> = traps.iter().map(|p| p.statement).collect();
        let granted: HashSet<NodeId> = self.trap_removals_allowed(tree, &traps).into_iter().map(|p| p.statement).collect();
        let mut allowed = Vec::new();
        for p in proposals {
            if granted.contains(&p.statement) || (!weighed.contains(&p.statement) && !self.vetoed_at(tree, epoch, &p)) {
                allowed.push(p);
            }
        }
        if !self.groups.is_empty() {
            let kept: HashSet<NodeId> = allowed.iter().map(|p| p.statement).collect();
            let mut broken: HashSet<NodeId> = HashSet::new();
            for group in &self.groups {
                if !group.iter().all(|member| kept.contains(member)) {
                    broken.extend(group.iter().copied());
                }
            }
            allowed.retain(|p| !broken.contains(&p.statement));
        }
        if self.empties_a_protected_body(tree, &allowed) {
            allowed.clear();
        }
        self.verdict = Some((epoch, allowed.clone()));
        allowed
    }

    /// The statements whose proposals the plan lets through (`[p.statement for p in _allowed()]`).
    pub fn allowed_statements(&mut self, tree: &mut Ps1Tree) -> Vec<NodeId> {
        self.allowed(tree).into_iter().map(|p| p.statement).collect()
    }

    /// `_trap_removals_allowed`.
    fn trap_removals_allowed(&self, tree: &Ps1Tree, traps: &[Proposal]) -> Vec<Proposal> {
        let candidates: Vec<&Proposal> =
            traps.iter().filter(|p| !self.error_state.success_flag_write_observed(tree, p.statement)).collect();
        let statements: Vec<NodeId> = candidates
            .iter()
            .filter(|p| matches!(tree.kind(p.statement), Ps1::TrapStatement { .. }))
            .map(|p| p.statement)
            .collect();
        let raises: Rc<dyn RaiseVerdicts> = self.raises.clone();
        let skips = self.handlers.skip_verdicts();
        let granted: HashSet<NodeId> = self.faults.removable_traps(tree, &statements, &raises, &skips).into_iter().collect();
        candidates.into_iter().filter(|p| granted.contains(&p.statement)).cloned().collect()
    }

    /// `commit`: applies every proposal no veto blocks, as one edit.
    pub fn commit(&mut self, tree: &mut Ps1Tree) -> bool {
        let allowed = self.allowed(tree);
        self.apply(tree, &allowed)
    }

    /// `_apply`.
    fn apply(&self, tree: &mut Ps1Tree, allowed: &[Proposal]) -> bool {
        install(tree, self.parent, self.attr, allowed)
    }

    /// `_empties_a_protected_body`.
    fn empties_a_protected_body(&self, tree: &Ps1Tree, allowed: &[Proposal]) -> bool {
        if allowed.is_empty() || !emptying_unhooks_a_handler(tree, self.parent) {
            return false;
        }
        self.edit(allowed.iter()).result(tree).is_empty()
    }
}

/// `_Decision`: the plans (by index) whose edits land beside the proposals each allows, and the
/// field rewrites that land.
struct Decision {
    landing: Vec<(usize, Vec<Proposal>)>,
    rewrites: Vec<(Proposal, NodeId)>,
}

/// `Ps1RemovalPlans`: one [`RemovalPlan`] per statement list, for a pass that finds its removals
/// by walking the whole tree. Statements that sit in a direct field are carried as rewrites.
pub struct RemovalPlans<F: Flow<Ps1> = ControlFlowModel> {
    pub handlers: Rc<HandlerVerdicts>,
    pub under_the_world: bool,
    pub faults: Rc<FaultReach>,
    pub raises: Rc<RaiseModel>,
    pub error_state: Rc<ErrorStateReach<F>>,
    pub removals_may_fault: bool,
    plans: IndexMap<(NodeId, &'static str), RemovalPlan<F>>,
    rewrites: IndexMap<NodeId, Proposal>,
    filed: HashMap<NodeId, (NodeId, &'static str)>,
    lists: ListIndex,
}

impl<F: Flow<Ps1>> RemovalPlans<F> {
    /// `Ps1RemovalPlans(handlers=, under_the_world=, error_state=, removals_may_fault=)`.
    pub fn new(
        handlers: Rc<HandlerVerdicts>,
        under_the_world: bool,
        error_state: Rc<ErrorStateReach<F>>,
        removals_may_fault: bool,
    ) -> RemovalPlans<F> {
        let faults = handlers.faults.clone();
        let raises = handlers.raises(under_the_world);
        RemovalPlans {
            handlers,
            under_the_world,
            faults,
            raises,
            error_state,
            removals_may_fault,
            plans: IndexMap::new(),
            rewrites: IndexMap::new(),
            filed: HashMap::new(),
            lists: ListIndex::new(),
        }
    }

    /// `propose_in`: registers an edit against the list `parent.<attr>`, which the caller states
    /// holds `statement`.
    pub fn propose_in(
        &mut self,
        parent: NodeId,
        statement: NodeId,
        replacement: Vec<NodeId>,
        attr: &'static str,
        cannot_fault: bool,
    ) {
        let key = (parent, attr);
        self.plan_for(parent, attr);
        if let Some(&filed) = self.filed.get(&statement) {
            if filed != key {
                if let Some(plan) = self.plans.get_mut(&filed) {
                    plan.withdraw(statement);
                }
            }
        }
        self.plans.get_mut(&key).unwrap().propose(statement, replacement, cannot_fault);
        self.filed.insert(statement, key);
    }

    fn plan_for(&mut self, parent: NodeId, attr: &'static str) {
        let key = (parent, attr);
        if !self.plans.contains_key(&key) {
            let plan = RemovalPlan::new(
                parent,
                attr,
                self.removals_may_fault,
                self.handlers.clone(),
                self.under_the_world,
                self.error_state.clone(),
            );
            self.plans.insert(key, plan);
        }
    }

    /// `propose`: registers an edit with the plan for the list holding `statement`, or as a
    /// direct-field rewrite; reports whether the statement can be edited at all.
    pub fn propose(&mut self, tree: &Ps1Tree, statement: NodeId, replacement: Vec<NodeId>, cannot_fault: bool) -> bool {
        match self.lists.owning_list(tree, statement) {
            None => {
                if tree.owning_field(statement).is_none() {
                    return false;
                }
                self.rewrites.insert(statement, Proposal { statement, replacement, cannot_fault });
                true
            }
            Some((parent, attr)) => {
                self.propose_in(parent, statement, replacement, attr, cannot_fault);
                true
            }
        }
    }

    /// `withdraw`: drops a registered proposal wherever it landed.
    pub fn withdraw(&mut self, statement: NodeId) {
        if self.rewrites.shift_remove(&statement).is_some() {
            return;
        }
        if let Some(key) = self.filed.remove(&statement) {
            if let Some(plan) = self.plans.get_mut(&key) {
                plan.withdraw(statement);
            }
        }
    }

    /// `abandon`.
    pub fn abandon(&mut self) {
        for plan in self.plans.values_mut() {
            plan.abandon();
        }
        self.rewrites.clear();
        self.filed.clear();
    }

    /// `allowed_in`: the statements of `parent.<attr>` whose proposals its own plan lets through.
    pub fn allowed_in(&mut self, tree: &mut Ps1Tree, parent: NodeId, attr: &'static str) -> Vec<NodeId> {
        match self.plans.get_mut(&(parent, attr)) {
            None => Vec::new(),
            Some(plan) => plan.allowed_statements(tree),
        }
    }

    /// `accepted`: the statements `commit` would edit, plus the field rewrites it would install.
    pub fn accepted(&mut self, tree: &mut Ps1Tree) -> Vec<NodeId> {
        let decision = self.decide(tree);
        let mut accepted: Vec<NodeId> =
            decision.landing.iter().flat_map(|(_, allowed)| allowed.iter().map(|p| p.statement)).collect();
        accepted.extend(decision.rewrites.iter().map(|(p, _)| p.statement));
        accepted
    }

    /// `_decide`.
    fn decide(&mut self, tree: &mut Ps1Tree) -> Decision {
        let mut verdicts: Vec<(usize, Vec<Proposal>)> = Vec::new();
        for index in 0..self.plans.len() {
            let allowed = self.plans.get_index_mut(index).unwrap().1.allowed(tree);
            if !allowed.is_empty() {
                verdicts.push((index, allowed));
            }
        }
        let mut rewrites = self.installable(tree);
        let (waiting, waiting_rewrites, withheld) = self.waiting_for_handler_removals(tree, &verdicts, &rewrites);
        if !withheld.is_empty() {
            verdicts = verdicts
                .into_iter()
                .filter_map(|(plan, allowed)| {
                    let kept: Vec<Proposal> = allowed.into_iter().filter(|p| !withheld.contains(&p.statement)).collect();
                    (!kept.is_empty()).then_some((plan, kept))
                })
                .collect();
            rewrites.retain(|(p, _)| !withheld.contains(&p.statement));
        }
        if verdicts.len() + rewrites.len() <= 1 {
            return Decision { landing: verdicts, rewrites };
        }
        let mut edits: Vec<(NodeId, Edit)> = Vec::new();
        for (plan, allowed) in &verdicts {
            let free = !waiting.contains(plan);
            let parent = self.plans.get_index(*plan).unwrap().1.parent;
            for p in allowed {
                edits.push((p.statement, Edit { holder: parent, replacement: p.replacement.clone(), free }));
            }
        }
        for (p, replacement) in &rewrites {
            let holder = tree.parent(p.statement).expect("a rewritten statement sits in a field");
            let free = !waiting_rewrites.contains(&p.statement);
            edits.push((p.statement, Edit { holder, replacement: vec![*replacement], free }));
        }
        let mut composition = Composition::new(edits);
        let mut landing = Vec::new();
        for (plan, allowed) in verdicts {
            if composition.lands(tree, allowed[0].statement) {
                landing.push((plan, allowed));
            }
        }
        let rewrites = rewrites.into_iter().filter(|(p, _)| composition.lands(tree, p.statement)).collect();
        Decision { landing, rewrites }
    }

    /// `_waiting_for_handler_removals`: the plans (by index) and the rewritten statements whose
    /// edits wait for a `trap` deletion another plan makes, and the statements withheld alone.
    fn waiting_for_handler_removals(
        &self,
        tree: &Ps1Tree,
        verdicts: &[(usize, Vec<Proposal>)],
        rewrites: &[(Proposal, NodeId)],
    ) -> (HashSet<usize>, HashSet<NodeId>, HashSet<NodeId>) {
        let mut deleted: Vec<Vec<NodeId>> = Vec::new();
        let mut touched: Vec<Vec<NodeId>> = Vec::new();
        for (_, allowed) in verdicts {
            deleted.push(
                allowed
                    .iter()
                    .filter(|p| removes_a_handler(tree, p.statement) && p.replacement.is_empty())
                    .map(|p| p.statement)
                    .collect(),
            );
            touched.push(allowed.iter().map(|p| p.statement).collect());
        }
        for (p, _) in rewrites {
            deleted.push(Vec::new());
            touched.push(vec![p.statement]);
        }
        if deleted.iter().all(Vec::is_empty) {
            return (HashSet::new(), HashSet::new(), HashSet::new());
        }
        let raises: Rc<dyn RaiseVerdicts> = self.raises.clone();
        let (waiting, withheld) = self.faults.edits_that_wait(tree, &deleted, &touched, &raises);
        let count = verdicts.len();
        let plans = waiting.iter().filter(|&&index| index < count).map(|&index| verdicts[index].0).collect();
        let rewritten =
            waiting.iter().filter(|&&index| index >= count).map(|&index| rewrites[index - count].0.statement).collect();
        (plans, rewritten, withheld)
    }

    /// `_installable`.
    fn installable(&self, tree: &Ps1Tree) -> Vec<(Proposal, NodeId)> {
        let mut installable = Vec::new();
        for proposal in self.rewrites.values() {
            if let Some(replacement) = fits_a_field(tree, proposal) {
                installable.push((proposal.clone(), replacement));
            }
        }
        installable
    }

    /// `commit`: commits every plan and reports whether any of them moved the tree.
    pub fn commit(&mut self, tree: &mut Ps1Tree) -> bool {
        let decision = self.decide(tree);
        let mut moved = false;
        for (plan, allowed) in decision.landing {
            let plan = self.plans.get_index(plan).unwrap().1;
            moved = plan.apply(tree, &allowed) || moved;
        }
        for (proposal, replacement) in decision.rewrites {
            if tree.replace_in_parent(proposal.statement, replacement) {
                moved = true;
            }
        }
        moved
    }
}
