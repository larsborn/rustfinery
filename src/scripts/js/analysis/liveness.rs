//! A port of `refinery.lib.scripts.js.analysis.liveness`: flow-sensitive live-variable analysis
//! over the per-function control-flow graphs, and the dead-store query derived from it.
//!
//! Port notes:
//! - `LivenessState` is shared as `Rc<RefCell<LivenessState>>` (the cache keeps it across edits);
//!   its solves are a `reach::KeptAnswers<Rc<Solve>>` over the state's `NoteIndex`. The weak
//!   reference to the cache that built the state (`cache`) is the models the cache served then
//!   ([`Served`]), which is what the reuse check reads of it.
//! - `frozenset[Binding]` is an `IndexSet<BindingId>` (compared as a set).
//! - A `RuntimeError` / `LookupError` of the reference is noted on the tree (`fail_with`), and
//!   the query answers the empty set.
//! - `liveness_states_agree` needs the tree to solve the graphs again; the variant the cache calls
//!   without one ([`liveness_states_agree`]) checks everything but the solves, and
//!   [`liveness_states_agree_in`] is the whole check.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexSet;

use crate::error::{Error, Result};
use crate::scripts::base::analysis::cfg::{CfgNode, ControlFlowGraph};
use crate::scripts::base::analysis::liveness::solve_liveness;
use crate::scripts::base::modelcache::{ChangeSet, ModelCache as _};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::cache::{ModelCache, SharedModel};
use crate::scripts::js::analysis::cfg::{report_of, JsControlFlowModel};
use crate::scripts::js::analysis::changes::{AnyReport, FlowChange, ReportKind, Standing};
use crate::scripts::js::analysis::evaluation::{evaluated_later, evaluated_whenever_completed, owns_a_run};
use crate::scripts::js::analysis::model::{
    governing_target, is_use_position, noted, noted_node, reference_role, BindingId, BindingKind, JsModel, Role, ScopeId, ScopeKind,
    SemanticModel,
};
use crate::scripts::js::analysis::reach::{reached, Holder, KeptAnswers, NoteIndex};
use crate::scripts::js::analysis::reads::{computing, KindSet, Notes, ReadKind};
use crate::scripts::js::analysis::records::BindingRecords;
use crate::scripts::js::model::{Js, JsTree};

/// The bindings live at a point.
pub type Live = IndexSet<BindingId>;

/// `_READS`: the states whose reports a liveness kept across edits reads.
const READS: &[ReportKind] = &[ReportKind::ModelChange, ReportKind::RecordChange, ReportKind::FlowChange];

/// `tracks_bindings`: whether the graph of `owner` can track a binding, which only the graph of
/// a function can.
pub fn tracks_bindings(tree: &JsTree, owner: NodeId) -> bool {
    tree.kind(owner).is_function()
}

/// `Solve`: the solve of the graph of one function.
#[derive(Debug)]
pub struct Solve {
    pub graph: Rc<ControlFlowGraph>,
    pub live_in: indexmap::IndexMap<CfgNode, Live>,
    pub live_out: indexmap::IndexMap<CfgNode, Live>,
}

/// The models the cache served when it built or last updated a state (the weak `cache` of the
/// reference, read by the reuse check).
#[derive(Clone)]
pub struct Served {
    pub model: SharedModel,
    pub flow: Rc<JsControlFlowModel>,
    pub records: Rc<BindingRecords>,
    pub described: u64,
}

/// `LivenessState`: what liveness keeps across edits.
pub struct LivenessState {
    pub due: IndexSet<NodeId>,
    pub standing: Option<Standing<JsModel>>,
    pub served: Option<Served>,
    pub index: Rc<RefCell<NoteIndex>>,
    pub solved: KeptAnswers<Rc<Solve>>,
}

impl LivenessState {
    /// `LivenessState(due, standing, cache)`.
    pub fn new(due: IndexSet<NodeId>, standing: Option<Standing<JsModel>>, served: Option<Served>) -> LivenessState {
        let index = Rc::new(RefCell::new(NoteIndex::new()));
        let solved = KeptAnswers::new(index.clone(), Holder::Part);
        LivenessState { due, standing, served, index, solved }
    }

    /// `forget`: forget the solve of the graph of `owner`, so that the graph is due again.
    pub fn forget(&mut self, owner: NodeId) {
        if self.solved.forget(owner).is_some() {
            self.due.insert(owner);
        }
    }
}

/// `_Found`: what solving one graph found of each binding it met.
#[derive(Default)]
struct Found {
    local: HashMap<BindingId, bool>,
    tracked: HashMap<BindingId, bool>,
}

/// `LivenessModel`.
pub struct LivenessModel {
    pub model: SharedModel,
    flow: Rc<JsControlFlowModel>,
    records: Rc<BindingRecords>,
    version: u64,
    state: Rc<RefCell<LivenessState>>,
}

impl LivenessModel {
    /// `LivenessModel(model, control_flow, records, version, state)`.
    pub fn new(
        model: SharedModel,
        control_flow: Rc<JsControlFlowModel>,
        records: Rc<BindingRecords>,
        version: u64,
        state: Rc<RefCell<LivenessState>>,
    ) -> LivenessModel {
        LivenessModel { model, flow: control_flow, records, version, state }
    }

    /// `LivenessModel(model, control_flow, records)` with a state of its own and the version
    /// the tree stands at.
    pub fn fresh(tree: &JsTree, model: SharedModel, control_flow: Rc<JsControlFlowModel>, records: Rc<BindingRecords>) -> LivenessModel {
        let root = model.borrow().root;
        let version = tree.tree_version(root);
        let state = LivenessState::new(functions(tree, &control_flow), None, None);
        LivenessModel::new(model, control_flow, records, version, Rc::new(RefCell::new(state)))
    }

    /// The state the model keeps its solves in.
    pub fn state(&self) -> &Rc<RefCell<LivenessState>> {
        &self.state
    }

    /// `solve_every_graph`.
    pub fn solve_every_graph(&self, tree: &mut JsTree) {
        let due: Vec<NodeId> = self.state.borrow().due.iter().copied().collect();
        for owner in due {
            if tree.failed() {
                return;
            }
            self.solving(tree, owner);
        }
    }

    /// `live_in`: the bindings live on entry to `node`.
    pub fn live_in(&self, tree: &mut JsTree, node: CfgNode) -> Live {
        match self.solve_of_node(tree, node) {
            Some(solve) => solve.live_in.get(&node).cloned().unwrap_or_default(),
            None => Live::new(),
        }
    }

    /// `live_out`: the bindings live on exit from `node`.
    pub fn live_out(&self, tree: &mut JsTree, node: CfgNode) -> Live {
        match self.solve_of_node(tree, node) {
            Some(solve) => solve.live_out.get(&node).cloned().unwrap_or_default(),
            None => Live::new(),
        }
    }

    fn solve_of_node(&self, tree: &mut JsTree, node: CfgNode) -> Option<Rc<Solve>> {
        match self.flow.graph_of_node(node) {
            Some(graph) => self.solve_of(tree, &graph),
            None => {
                tree.fail_with(Error::Value("RuntimeError: liveness kept the solve of another graph of the same function".into()));
                None
            }
        }
    }

    /// `_solve_of`.
    fn solve_of(&self, tree: &mut JsTree, graph: &Rc<ControlFlowGraph>) -> Option<Rc<Solve>> {
        let owner = graph.owner;
        if !tracks_bindings(tree, owner) {
            return None;
        }
        let solve = self.solving(tree, owner)?;
        if !Rc::ptr_eq(&solve.graph, graph) {
            tree.fail_with(Error::Value("RuntimeError: liveness kept the solve of another graph of the same function".into()));
            return None;
        }
        Some(solve)
    }

    /// `_solving`: the solve of the graph of `owner`, made at the first question about it; the
    /// notes of a new solve are settled and indexed, and its graph is no longer due. The state is
    /// borrowed shared across the computation, which asks no other solve.
    fn solving(&self, tree: &mut JsTree, owner: NodeId) -> Option<Rc<Solve>> {
        let model = self.model.clone();
        let unit_of = |tree: &JsTree, node: NodeId| model.borrow().unit_of(tree, node);
        let new = !self.state.borrow().solved.contains(owner);
        let answer = {
            let state = self.state.borrow();
            let mut compute = |tree: &mut JsTree, notes: &Notes<JsModel>| match self.computed(tree, owner, notes) {
                Some(solve) => solve,
                None => Rc::new(Solve { graph: Rc::new(ControlFlowGraph::new(owner)), live_in: Default::default(), live_out: Default::default() }),
            };
            state.solved.answer(tree, owner, &mut compute, &unit_of, None)
        };
        if new && self.state.borrow().solved.contains(owner) {
            self.state.borrow_mut().due.shift_remove(&owner);
        }
        if tree.failed() {
            return None;
        }
        Some(answer)
    }

    /// `_computed`: solve the graph of `owner` as the result of its unit.
    fn computed(&self, tree: &mut JsTree, owner: NodeId, notes: &Notes<JsModel>) -> Option<Rc<Solve>> {
        let root = self.model.borrow().root;
        if tree.tree_version(root) != self.version {
            tree.fail_with(Error::Value(
                "RuntimeError: liveness is asked to solve a graph after the tree moved past the version its models describe".into(),
            ));
            return None;
        }
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        let _frame = computing(model as &dyn std::any::Any, Some(owner), notes, KindSet::EMPTY);
        for unit in self.units_run_with(tree, model, owner) {
            notes.borrow_mut().looked_at(unit);
        }
        self.solve(tree, model, owner)
    }

    /// `_units_run_with`.
    fn units_run_with(&self, tree: &JsTree, model: &SemanticModel, owner: NodeId) -> Vec<NodeId> {
        let units = model.units();
        let mut found = vec![owner];
        let mut pending = vec![owner];
        while let Some(unit) = pending.pop() {
            for &nested in units.nested_in(unit) {
                if !owns_a_run(tree, Some(nested)) {
                    found.push(nested);
                    pending.push(nested);
                }
            }
        }
        found
    }

    /// `_solve` (read path `GRAPH`, subject `owner`).
    fn solve(&self, tree: &mut JsTree, model: &SemanticModel, owner: NodeId) -> Option<Rc<Solve>> {
        noted_node(ReadKind::Graph, owner);
        let Some(graph) = self.flow.graph_of(owner) else {
            tree.fail_with(Error::Key("LookupError: liveness is asked to solve the graph of a node that owns none".into()));
            return None;
        };
        let t: &JsTree = tree;
        let owner_scope = model.function_scope(t, owner);
        let mut found = Found::default();
        let (live_in, live_out) = solve_liveness(&graph, |graph, node| self.node_sets(t, model, graph, node, owner_scope, &mut found));
        Some(Rc::new(Solve { graph, live_in, live_out }))
    }

    /// `live_around`: the bindings live on entry to or exit from the node evaluating `element`.
    pub fn live_around(&self, tree: &mut JsTree, element: NodeId) -> Option<Live> {
        let (_, node) = self.flow.locate(tree, element)?;
        let mut live = self.live_in(tree, node);
        live.extend(self.live_out(tree, node));
        Some(live)
    }

    /// `node_of`.
    pub fn node_of(&self, tree: &JsTree, element: NodeId) -> Option<CfgNode> {
        self.flow.node_of(tree, element)
    }

    /// `is_dead_store`: whether the value written at `write` is never read.
    pub fn is_dead_store(&self, tree: &mut JsTree, write: NodeId) -> bool {
        let Some((graph, node)) = self.flow.locate(tree, write) else { return false };
        let (binding, construct) = {
            let guard = self.model.borrow();
            let model: &SemanticModel = &guard;
            let t: &JsTree = tree;
            let owner_scope = model.function_scope(t, graph.owner);
            let (binding, construct) = self.store_target(t, model, write);
            let (Some(binding), Some(construct)) = (binding, construct) else { return false };
            if !self.trackable(model, binding, owner_scope) {
                return false;
            }
            if model.reflection_can_reach(t, binding) {
                return false;
            }
            (binding, construct)
        };
        if self.live_out(tree, node).contains(&binding) {
            return false;
        }
        let guard = self.model.borrow();
        self.unobserved_within(tree, &guard, &graph, node, write, binding, construct)
    }

    /// `dead_stores`: every write identifier whose stored value is dead, in source order.
    pub fn dead_stores(&self, tree: &mut JsTree) -> Vec<NodeId> {
        let root = self.model.borrow().root;
        let mut result = Vec::new();
        for node in tree.walk_in_order(root) {
            if !matches!(tree.kind(node), Js::Identifier { .. }) {
                continue;
            }
            let candidate = {
                let guard = self.model.borrow();
                self.is_candidate_write(tree, &guard, node)
            };
            if candidate && self.is_dead_store(tree, node) {
                result.push(node);
            }
        }
        result
    }

    /// `is_dead_on_entry`.
    pub fn is_dead_on_entry(&self, tree: &mut JsTree, binding: BindingId, function: NodeId) -> bool {
        let Some(graph) = self.flow.graph_of(function) else { return false };
        let analysable = {
            let guard = self.model.borrow();
            let model: &SemanticModel = &guard;
            let owner_scope = model.function_scope(tree, graph.owner);
            self.analysable(tree, model, &graph, binding, owner_scope)
        };
        if !analysable {
            return false;
        }
        !self.live_in(tree, graph.entry).contains(&binding)
    }

    /// `pseudo_local_owner`.
    pub fn pseudo_local_owner(&self, tree: &JsTree, binding: BindingId) -> Option<NodeId> {
        let guard = self.model.borrow();
        self.pseudo_local_owner_in(tree, &guard, binding)
    }

    fn pseudo_local_owner_in(&self, tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<NodeId> {
        if !self.is_pseudo_local(model, binding) {
            return None;
        }
        self.records.one_function_holding(tree, model, binding)
    }

    /// `_is_pseudo_local` (read path `RESOLUTION`, subject `binding`).
    fn is_pseudo_local(&self, model: &SemanticModel, binding: BindingId) -> bool {
        noted(ReadKind::Resolution, binding);
        let record = &model.arena[binding];
        record.scope == model.root_scope && matches!(record.kind, BindingKind::Var | BindingKind::ImplicitGlobal)
    }

    /// `_node_sets`.
    fn node_sets(
        &self,
        tree: &JsTree,
        model: &SemanticModel,
        graph: &ControlFlowGraph,
        node: CfgNode,
        owner_scope: Option<ScopeId>,
        found: &mut Found,
    ) -> (Live, Live) {
        let mut uses = Live::new();
        let mut kills = Live::new();
        let Some(element) = graph.element(node) else { return (uses, kills) };
        for ident in shallow_idents(tree, graph, element) {
            if model.binding_of(tree, ident).is_some() {
                if let Some(target) = model.declarator_store_binding(tree, ident) {
                    if self.local_found(model, target, owner_scope, found) && declarator_has_init(tree, ident) {
                        kills.insert(target);
                    }
                }
                continue;
            }
            if !is_use_position(tree, ident) {
                continue;
            }
            let Some(binding) = model.resolve(tree, ident) else { continue };
            if !self.tracked_found(tree, model, graph, binding, owner_scope, found) {
                continue;
            }
            if reference_role(tree, ident) != Role::Write {
                uses.insert(binding);
            } else if is_assignment_kill(tree, ident, element) {
                kills.insert(binding);
            }
        }
        (uses, kills)
    }

    /// `_local_found`.
    fn local_found(&self, model: &SemanticModel, binding: BindingId, owner_scope: Option<ScopeId>, found: &mut Found) -> bool {
        if let Some(&local) = found.local.get(&binding) {
            return local;
        }
        let local = self.trackable(model, binding, owner_scope);
        found.local.insert(binding, local);
        local
    }

    /// `_tracked_found`.
    fn tracked_found(
        &self,
        tree: &JsTree,
        model: &SemanticModel,
        graph: &ControlFlowGraph,
        binding: BindingId,
        owner_scope: Option<ScopeId>,
        found: &mut Found,
    ) -> bool {
        if let Some(&tracked) = found.tracked.get(&binding) {
            return tracked;
        }
        let tracked = self.analysable(tree, model, graph, binding, owner_scope);
        found.tracked.insert(binding, tracked);
        tracked
    }

    /// `_unobserved_within`.
    #[allow(clippy::too_many_arguments)]
    fn unobserved_within(
        &self,
        tree: &JsTree,
        model: &SemanticModel,
        graph: &ControlFlowGraph,
        node: CfgNode,
        write: NodeId,
        binding: BindingId,
        construct: NodeId,
    ) -> bool {
        let element = graph.element(node).expect("a node standing for an element");
        for ident in shallow_idents(tree, graph, element) {
            if ident == write {
                continue;
            }
            if self.reference_binding(tree, model, ident) != Some(binding) {
                continue;
            }
            if self.is_read(tree, model, ident) && tree.is_descendant_of(ident, construct) {
                continue;
            }
            return false;
        }
        true
    }

    /// `_store_target`.
    fn store_target(&self, tree: &JsTree, model: &SemanticModel, write: NodeId) -> (Option<BindingId>, Option<NodeId>) {
        if model.binding_of(tree, write).is_some() {
            if !declarator_has_init(tree, write) {
                return (None, None);
            }
            return (model.declarator_store_binding(tree, write), enclosing_declarator(tree, write));
        }
        if !is_use_position(tree, write) {
            return (None, None);
        }
        let binding = model.resolve(tree, write);
        if binding.is_none() || reference_role(tree, write) != Role::Write {
            return (None, None);
        }
        let governor = governing_target(tree, write).0;
        match governor.map(|g| (g, tree.kind(g))) {
            Some((governor, Js::AssignmentExpression { operator, .. })) if operator == "=" => (binding, Some(governor)),
            _ => (None, None),
        }
    }

    /// `_is_candidate_write`.
    fn is_candidate_write(&self, tree: &JsTree, model: &SemanticModel, ident: NodeId) -> bool {
        if model.binding_of(tree, ident).is_some() {
            return declarator_has_init(tree, ident);
        }
        if !is_use_position(tree, ident) {
            return false;
        }
        reference_role(tree, ident) == Role::Write
    }

    /// `_is_read`.
    fn is_read(&self, tree: &JsTree, model: &SemanticModel, ident: NodeId) -> bool {
        model.is_reference(tree, ident) && reference_role(tree, ident) != Role::Write
    }

    /// `_reference_binding`.
    fn reference_binding(&self, tree: &JsTree, model: &SemanticModel, ident: NodeId) -> Option<BindingId> {
        if model.binding_of(tree, ident).is_some() {
            return model.declarator_store_binding(tree, ident);
        }
        if !is_use_position(tree, ident) {
            return None;
        }
        model.resolve(tree, ident)
    }

    /// `_trackable` (read path `RESOLUTION`, subject `binding`).
    fn trackable(&self, model: &SemanticModel, binding: BindingId, owner_scope: Option<ScopeId>) -> bool {
        noted(ReadKind::Resolution, binding);
        let record = &model.arena[binding];
        matches!(record.kind, BindingKind::Var | BindingKind::Let)
            && !record.captured
            && owner_scope.is_some_and(|scope| model.arena[scope].kind == ScopeKind::Function && model.arena.closure_home(record.scope) == Some(scope))
    }

    /// `_analysable`.
    fn analysable(&self, tree: &JsTree, model: &SemanticModel, graph: &ControlFlowGraph, binding: BindingId, owner_scope: Option<ScopeId>) -> bool {
        if self.trackable(model, binding, owner_scope) {
            return true;
        }
        self.pseudo_local_owner_in(tree, model, binding) == Some(graph.owner)
    }
}

/// `_shallow_idents`: the identifiers belonging to `element`'s own control-flow node.
fn shallow_idents(tree: &JsTree, graph: &ControlFlowGraph, element: NodeId) -> Vec<NodeId> {
    let mut found = Vec::new();
    let mut stack = vec![element];
    while let Some(current) = stack.pop() {
        if current != element && graph.node_of(current).is_some() {
            continue;
        }
        if matches!(tree.kind(current), Js::Identifier { .. }) {
            found.push(current);
        }
        stack.extend(tree.children(current).into_iter().filter(|&child| !evaluated_later(tree, current, child)));
    }
    found
}

/// `_is_assignment_kill`.
fn is_assignment_kill(tree: &JsTree, ident: NodeId, element: NodeId) -> bool {
    match governing_target(tree, ident).0.map(|g| tree.kind(g)) {
        Some(Js::AssignmentExpression { operator, .. }) if operator == "=" => evaluated_whenever_completed(tree, ident, element),
        _ => false,
    }
}

/// `_declarator_has_init`.
fn declarator_has_init(tree: &JsTree, ident: NodeId) -> bool {
    matches!(enclosing_declarator(tree, ident).map(|d| tree.kind(d)), Some(Js::VariableDeclarator { init: Some(_), .. }))
}

/// `_enclosing_declarator`.
fn enclosing_declarator(tree: &JsTree, ident: NodeId) -> Option<NodeId> {
    let (governor, target) = governing_target(tree, ident);
    let governor = governor?;
    match tree.kind(governor) {
        Js::VariableDeclarator { id, .. } if *id == Some(target) => Some(governor),
        _ => None,
    }
}

/// `build_liveness`.
pub fn build_liveness(
    tree: &JsTree,
    model: SharedModel,
    control_flow: Rc<JsControlFlowModel>,
    records: Rc<BindingRecords>,
    version: Option<u64>,
) -> LivenessModel {
    let root = model.borrow().root;
    let version = version.unwrap_or_else(|| tree.tree_version(root));
    let state = LivenessState::new(functions(tree, &control_flow), None, None);
    LivenessModel::new(model, control_flow, records, version, Rc::new(RefCell::new(state)))
}

/// `_functions`: the owners of the graphs of `flow` that track a binding.
fn functions(tree: &JsTree, flow: &JsControlFlowModel) -> IndexSet<NodeId> {
    flow.owners().into_iter().filter(|&owner| tracks_bindings(tree, owner)).collect()
}

/// `_standing`.
fn standing(tree: &mut JsTree, models: &mut ModelCache) -> Result<(Standing<JsModel>, Served)> {
    let model = models.model_without_the_scan(tree)?;
    let records = models.binding_records(tree)?;
    let flow = models.control_flow(tree)?;
    let change = model.borrow().change.clone();
    let now = Standing::at(READS, [AnyReport::Model(change), AnyReport::Record(records.change()), AnyReport::Flow(report_of(&flow))])?;
    let described = models.described();
    Ok((now, Served { model, flow, records, described }))
}

/// `build_liveness_state`: the liveness of the program of the cache, with no graph solved yet.
pub fn build_liveness_state(tree: &mut JsTree, models: &mut ModelCache) -> Result<LivenessState> {
    let (now, served) = standing(tree, models)?;
    let due = functions(tree, &served.flow);
    Ok(LivenessState::new(due, Some(now), Some(served)))
}

/// `update_liveness`: make `state` the liveness of its program as it now stands.
pub fn update_liveness(tree: &mut JsTree, state: Rc<RefCell<LivenessState>>, changes: ChangeSet<'_, ModelCache>) -> Result<Rc<RefCell<LivenessState>>> {
    let models = changes.models;
    let (now, served) = standing(tree, models)?;
    let changed = match &state.borrow().standing {
        None => None,
        Some(standing) => Some(standing.until(&now)?),
    };
    let changed = match changed {
        Some(changed) if changed.knows(READS)? => changed,
        _ => return Ok(Rc::new(RefCell::new(build_liveness_state(tree, models)?))),
    };
    let owners = {
        let guard = served.model.borrow();
        let index = state.borrow().index.clone();
        let index = index.borrow();
        reached(&index, tree, &guard, &changed, KindSet::EMPTY)?
    };
    {
        let mut kept = state.borrow_mut();
        for (_, owner) in owners {
            kept.forget(owner);
        }
    }
    let graphs: Vec<NodeId> = changed.known::<FlowChange>()?.graphs.iter().copied().collect();
    {
        let mut kept = state.borrow_mut();
        for owner in graphs {
            if tracks_bindings(tree, owner) && served.flow.graph_of(owner).is_some() {
                kept.due.insert(owner);
            } else {
                kept.due.shift_remove(&owner);
            }
        }
        kept.standing = Some(now);
        kept.served = Some(served);
    }
    Ok(state)
}

/// The structural half of `liveness_states_agree`: the graphs due, the solves held and the index
/// of `kept` against `fresh`.
fn states_agree_in_structure(kept: &LivenessState, fresh: &LivenessState) -> bool {
    let functions: HashSet<NodeId> = fresh.due.iter().copied().collect();
    let solved: HashSet<NodeId> = kept.solved.nodes().into_iter().collect();
    let due: HashSet<NodeId> = kept.due.iter().copied().collect();
    let expected: HashSet<NodeId> = functions.difference(&solved).copied().collect();
    if due != expected || !solved.is_subset(&functions) {
        return false;
    }
    let mut rebuilt = NoteIndex::new();
    kept.solved.index_into(&mut rebuilt);
    let index = kept.index.borrow();
    if index.holdings() != rebuilt.holdings() {
        return false;
    }
    let mine: HashSet<&usize> = index.taken.keys().collect();
    let theirs: HashSet<&usize> = rebuilt.taken.keys().collect();
    mine == theirs
}

/// `liveness_states_agree` without the tree: everything but solving the graphs again (see the
/// module notes).
pub fn liveness_states_agree(kept: &LivenessState, fresh: &LivenessState) -> bool {
    states_agree_in_structure(kept, fresh) && fresh.served.is_some()
}

/// `liveness_states_agree`: whether every solve `kept` holds is what `fresh` solves over the
/// models of the cache that built it.
pub fn liveness_states_agree_in(tree: &mut JsTree, kept: &LivenessState, fresh: Rc<RefCell<LivenessState>>) -> bool {
    if !states_agree_in_structure(kept, &fresh.borrow()) {
        return false;
    }
    let Some(served) = fresh.borrow().served.clone() else { return false };
    let checking = LivenessModel::new(served.model.clone(), served.flow.clone(), served.records.clone(), served.described, fresh.clone());
    let scope_node = |binding: &BindingId| {
        let model = served.model.borrow();
        model.arena[model.arena[*binding].scope].node
    };
    for owner in kept.solved.nodes() {
        let mine = kept.solved.kept(owner);
        let theirs = checking.solving(tree, owner);
        let notes = fresh.borrow().solved.kept(owner);
        let (Some(mine), Some(theirs), Some(notes)) = (mine, theirs, notes) else { return false };
        if !Rc::ptr_eq(&mine.0.graph, &theirs.graph) || mine.0.live_in != theirs.live_in || mine.0.live_out != theirs.live_out {
            return false;
        }
        let a = Rc::new(RefCell::new(crate::scripts::js::analysis::reads::uncovered(tree, &mine.1, &scope_node)));
        let b = Rc::new(RefCell::new(crate::scripts::js::analysis::reads::uncovered(tree, &notes.1, &scope_node)));
        if !crate::scripts::js::analysis::reads::notes_equal(&a, &b) {
            return false;
        }
    }
    true
}
