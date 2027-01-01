//! The transformer bases of `helpers.py`: the batched regime (`BatchedTransformer`, `PlanBatch`,
//! `ScopePlanBatch`), the pinned regime (`PinnedTransformer`), and their unit-pass forms
//! (`ScopeUnitTransformer`, `BatchedUnitTransformer`, `ReplacingUnitTransformer`,
//! `BatchedScopeUnitTransformer`, `PinnedUnitTransformer`).
//!
//! The reference composes these by inheritance. Here a pass owns the state structs
//! ([`PinnedState`], [`PlanState`], [`ScopeEmissions`]) and implements the traits; where a base
//! overrides a method of the unit pass (`look`, `look_at_each`, `looking`, `run`,
//! `renewal_pending`), the pass writes that method of [`UnitTransformer`] as a call of the free
//! function of the same role ([`scope_unit_look`], [`batched_look_at_each`], [`batched_looking`],
//! [`pinned_unit_run`], [`pinned_renewal_pending`]). The `TypeError` of
//! `BatchedUnitTransformer.__init_subclass__` (a batched pass that walks) is
//! [`check_batched_declaration`].

use std::collections::{HashMap, HashSet};

use super::syntax::scope_decided_at;
use crate::error::{Error, Result};
use crate::scripts::base::modelcache::{ModelCache as ModelCacheTrait, Shared};
use crate::scripts::base::unitpass::{Due, Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::model::{Js, JsTree};

/// `BatchedTransformer`: a pass that takes every decision of one invocation against the models
/// of the tree the invocation entered on, and makes the edits afterwards. `batching` is off in
/// the `--no-batch` differential of the reference's tests.
pub trait BatchedTransformer {
    fn batching(&self) -> bool {
        true
    }
}

// ------------------------------------------------------------------------------------------------
// Pins
// ------------------------------------------------------------------------------------------------

/// The state `PinnedTransformer.__init__` adds.
#[derive(Default)]
pub struct PinnedState {
    pub held_cache: Option<Shared<ModelCache>>,
    pub models_built: bool,
}

/// `PinnedTransformer`: a pass that holds the models of the tree an invocation entered on across
/// its own edits, and renews them in place.
pub trait PinnedTransformer: Transformer<Js> + Sized {
    fn pinned_state(&self) -> &PinnedState;

    fn pinned_state_mut(&mut self) -> &mut PinnedState;

    /// `reads`: the slots of the models the pass reads; empty for the warm set of the cache.
    fn reads(&self) -> &'static [&'static str] {
        &[]
    }

    /// `holding_models`: hold the models of `root` for the block. `None` where the pin raised
    /// (noted on the tree).
    fn holding_models<R>(&mut self, tree: &mut JsTree, root: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> Option<R> {
        let models = model_cache(self.state_mut(), tree, root);
        let held = models.clone();
        let result = models.pinned(tree, |tree| {
            let state = self.pinned_state_mut();
            state.held_cache = Some(held);
            state.models_built = false;
            let result = block(self, tree);
            self.pinned_state_mut().held_cache = None;
            Ok(result)
        });
        match result {
            Ok(result) => Some(result),
            Err(error) => {
                tree.fail_with(error);
                None
            }
        }
    }

    /// `held_models`: the models the invocation holds; the first call builds the models in
    /// `reads` over the tree as it stands (`renew_models`).
    fn held_models(&mut self, tree: &mut JsTree) -> Option<Shared<ModelCache>> {
        if !self.pinned_state().models_built {
            self.renew_models(tree);
        }
        let models = self.pinned_state().held_cache.clone();
        if models.is_none() {
            tree.fail_with(Error::Value("models are held only inside holding_models".to_string()));
        }
        models
    }

    /// `renew_models`: hold the models in `reads` of the current tree, and forget the edits
    /// recorded since the last renewal.
    fn renew_models(&mut self, tree: &mut JsTree) {
        let Some(models) = self.pinned_state().held_cache.clone() else {
            tree.fail_with(Error::Value("models are held only inside holding_models".to_string()));
            return;
        };
        let reads = self.reads();
        if let Err(error) = models.with(|c| c.renew(tree, reads)) {
            tree.fail_with(error);
            return;
        }
        self.pinned_state_mut().models_built = true;
        self.forget_edits();
    }

    /// `_forget_edits`: forget what the pass recorded of its edits since the last renewal.
    fn forget_edits(&mut self) {}
}

// ------------------------------------------------------------------------------------------------
// Batches
// ------------------------------------------------------------------------------------------------

/// The state `PlanBatch.__init__` adds: the plans of the batch, in the order decided.
pub struct PlanState<P> {
    pub plans: Vec<P>,
}

impl<P> Default for PlanState<P> {
    fn default() -> Self {
        PlanState { plans: Vec::new() }
    }
}

/// `PlanBatch`: the batch of a batched pass whose decisions are plans.
pub trait PlanBatch<P>: BatchedTransformer {
    fn plan_state(&mut self) -> &mut PlanState<P>;

    /// `_open_batch`: start a batch that holds no plan. A scope batch also clears its
    /// [`ScopeEmissions`].
    fn open_batch(&mut self) {
        self.plan_state().plans.clear();
    }

    /// `_submit`.
    fn submit(&mut self, plan: P);

    /// `_apply_plans`: apply the plans the batch holds, in the order they were decided, and hold
    /// none.
    fn apply_plans(&mut self, tree: &mut JsTree) {
        let plans = std::mem::take(&mut self.plan_state().plans);
        for plan in plans {
            self.apply_plan(tree, plan);
        }
    }

    /// `_apply_plan`.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: P);
}

/// The state `ScopePlanBatch.__init__` adds: the names the batch binds, by scope node.
#[derive(Default)]
pub struct ScopeEmissions {
    emitted: HashMap<NodeId, HashSet<String>>,
}

impl ScopeEmissions {
    /// `emits`.
    pub fn emits(&mut self, scope: NodeId, name: &str) {
        self.emitted.entry(scope).or_default().insert(name.to_string());
    }

    /// `name_emitted_in`.
    pub fn name_emitted_in(&self, scope: NodeId, name: &str) -> bool {
        self.emitted.get(&scope).is_some_and(|names| names.contains(name))
    }

    /// What `ScopePlanBatch._open_batch` clears.
    pub fn clear(&mut self) {
        self.emitted.clear();
    }
}

// ------------------------------------------------------------------------------------------------
// Unit passes
// ------------------------------------------------------------------------------------------------

/// `ScopeUnitTransformer.reach`.
pub const SCOPE_REACH: Reach = Reach::NESTED;

/// `ScopeUnitTransformer.nested_stops`: `FUNCTION_NODES`.
pub fn scope_nested_stops(kind: &Js) -> bool {
    kind.is_function()
}

/// `ScopeUnitTransformer.look`: decide for the scope `scope_decided_at` names at the root of the
/// unit, through `process_scope(pass, tree, unit, scope)`.
pub fn scope_unit_look<T>(pass: &mut T, tree: &mut JsTree, unit: NodeId, process_scope: impl FnOnce(&mut T, &mut JsTree, NodeId, NodeId)) {
    if !tree.enter(1) {
        return;
    }
    if let Some(scope) = scope_decided_at(tree, unit) {
        process_scope(pass, tree, unit, scope);
    }
    tree.leave(1);
}

/// `BatchedUnitTransformer`: a batched pass that looks at one unit at a time.
pub trait BatchedUnitTransformer<P>: PlanBatch<P> + UnitTransformer<Js> {}

/// `BatchedUnitTransformer.__init_subclass__`.
pub fn check_batched_declaration<T: UnitTransformer<Js>>(pass: &T) -> Result<()> {
    pass.check_declaration()?;
    if pass.walks() {
        return Err(Error::Type(format!("{} is a batched pass that walks", pass.pass_name())));
    }
    Ok(())
}

/// `BatchedUnitTransformer._submit`.
pub fn batched_submit<P, T: BatchedUnitTransformer<P>>(pass: &mut T, plan: P) {
    pass.plan_state().plans.push(plan);
}

/// `BatchedUnitTransformer.look_at_each`: open the batch, look at the units of the sweep, and
/// apply the plans. The look of the base for a pass that does not walk, which a batched pass
/// never does; each look is made in the block of the pass ([`batched_looking`]).
pub fn batched_look_at_each<P, T: BatchedUnitTransformer<P>>(pass: &mut T, tree: &mut JsTree, program: NodeId, due: &Due) {
    if !tree.enter(1) {
        return;
    }
    pass.open_batch();
    // `super().look_at_each`, of a pass that does not walk.
    if tree.enter(1) {
        let epoch = tree.tree_version(program);
        let looks_at = pass.looks_at();
        for &unit in &due.order {
            if tree.failed() {
                break;
            }
            if let Some(looks_at) = looks_at {
                if !looks_at(tree.kind(unit)) {
                    continue;
                }
            }
            if tree.tree_version(program) != epoch && !tree.attached_since(unit, epoch, None) {
                continue;
            }
            if pass.still_due(tree, unit) {
                pass.looking(tree, unit, |pass, tree| pass.look(tree, program, unit));
            }
        }
        tree.leave(1);
    }
    pass.apply_plans(tree);
    tree.leave(1);
}

/// The base's own `looking` for a pass that writes its own: a view of the pass that writes no
/// method of the unit pass but the required ones.
struct BaseLooking<'a, T>(&'a mut T);

impl<T: Transformer<Js>> Transformer<Js> for BaseLooking<'_, T> {
    fn state(&self) -> &TransformerState {
        self.0.state()
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        self.0.state_mut()
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.0.visit(tree, node)
    }
}

impl<T: UnitTransformer<Js>> UnitTransformer<Js> for BaseLooking<'_, T> {
    fn unit_state(&self) -> &UnitState<Js> {
        self.0.unit_state()
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        self.0.unit_state_mut()
    }

    fn units(&self) -> UnitRule<Js> {
        self.0.units()
    }
}

/// `BatchedUnitTransformer.looking`: the block of the base, after which a pass not batching
/// applies the plans of the look.
pub fn batched_looking<P, T: BatchedUnitTransformer<P>, R>(
    pass: &mut T,
    tree: &mut JsTree,
    unit: NodeId,
    block: impl FnOnce(&mut T, &mut JsTree) -> R,
) -> R {
    let result = BaseLooking(&mut *pass).looking(tree, unit, |base, tree| block(&mut *base.0, tree));
    if !pass.batching() {
        pass.apply_plans(tree);
    }
    result
}

/// `Replacement`: a node a look decided to replace, and the node that takes its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replacement {
    pub node: NodeId,
    pub replacement: NodeId,
}

/// `ReplacingUnitTransformer._apply_plan`: made where the tree still holds the node.
pub fn apply_replacement<T: Transformer<Js>>(pass: &mut T, tree: &mut JsTree, plan: Replacement) {
    if tree.is_attached(plan.node) && tree.replace_in_parent(plan.node, plan.replacement) {
        pass.mark_changed(tree);
    }
}

/// `PinnedUnitTransformer`: a pinned pass that looks at one unit at a time, and walks.
pub trait PinnedUnitTransformer: PinnedTransformer + UnitTransformer<Js> {
    /// `renews_after_edits`.
    fn renews_after_edits(&self) -> bool {
        true
    }
}

/// `PinnedUnitTransformer.run`: ask which units are due, then look at them with the models
/// held.
pub fn pinned_unit_run<T: PinnedUnitTransformer>(pass: &mut T, tree: &mut JsTree, program: NodeId) {
    if !tree.enter(1) {
        return;
    }
    if !matches!(tree.kind(program), Js::Script { .. }) {
        tree.fail_with(Error::Value("AssertionError".to_string()));
        tree.leave(1);
        return;
    }
    let due = pass.due(tree, program);
    if !tree.failed() {
        pass.holding_models(tree, program, |pass, tree| pass.look_at_each(tree, program, &due));
    }
    tree.leave(1);
}

/// `PinnedUnitTransformer.renewal_pending`.
pub fn pinned_renewal_pending<T: PinnedUnitTransformer>(pass: &mut T, tree: &mut JsTree) -> bool {
    let Some(models) = pass.pinned_state().held_cache.clone() else { return false };
    let (described, root) = models.with(|c| (c.described(), c.root()));
    if described == tree.tree_version(root) {
        return false;
    }
    !pass.pinned_state().models_built || pass.renews_after_edits()
}
