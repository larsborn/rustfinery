//! A port of `refinery.lib.scripts.js.analysis.localization`: whether a script-scope `var`, or a
//! name no declaration binds, behaves as a local of one function, so that its declaration can
//! move into that function.

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::liveness::LivenessModel;
use crate::scripts::js::analysis::model::{is_delete_operand, BindingId, BindingKind, SemanticModel};
use crate::scripts::js::analysis::reaching::ReachingModel;
use crate::scripts::js::model::{Js, JsTree};

/// `localization_target`: the function into which `binding` can be soundly relocated, or `None`.
pub fn localization_target(tree: &mut JsTree, liveness: &LivenessModel, reaching: &ReachingModel, binding: BindingId) -> Option<NodeId> {
    {
        let guard = liveness.model.borrow();
        let model: &SemanticModel = &guard;
        let t: &JsTree = tree;
        if model.has_reflection_surface(t) || model.has_opaque_global_write(t) {
            return None;
        }
        let record = &model.arena[binding];
        if record.exported || record.seen_without_a_spelling() {
            return None;
        }
        if model.reached_from_outside(t, binding) {
            return None;
        }
        if !model.references(t, binding, None).iter().all(|&reference| matches!(t.kind(reference), Js::Identifier { .. })) {
            return None;
        }
    }
    let function = liveness.pseudo_local_owner(tree, binding)?;
    if !liveness.is_dead_on_entry(tree, binding, function) {
        return None;
    }
    if !dead_where_another_run_may_write(tree, liveness, reaching, binding, function) {
        return None;
    }
    let effects = &reaching.effects;
    let (implicit, found) = {
        let guard = liveness.model.borrow();
        let model: &SemanticModel = &guard;
        (model.arena[binding].kind == BindingKind::ImplicitGlobal, model.global_code_finds(tree, binding))
    };
    if implicit {
        let guard = liveness.model.borrow();
        if !a_store_creates_a_property(tree, &guard, effects, binding) {
            return None;
        }
    }
    if found && effects.may_run_code_it_does_not_hold(tree) {
        return None;
    }
    Some(function)
}

/// `_dead_where_another_run_may_write`.
fn dead_where_another_run_may_write(tree: &mut JsTree, liveness: &LivenessModel, reaching: &ReachingModel, binding: BindingId, function: NodeId) -> bool {
    let Some(sites) = reaching.foreign_kills(tree, binding, function) else { return false };
    for site in sites {
        match liveness.live_around(tree, site) {
            Some(live) if !live.contains(&binding) => {}
            _ => return false,
        }
    }
    true
}

/// `_a_store_creates_a_property`.
fn a_store_creates_a_property(tree: &JsTree, model: &SemanticModel, effects: &EffectModel, binding: BindingId) -> bool {
    if model.references(tree, binding, None).iter().any(|&reference| model.may_run_as_strict(tree, reference) || is_delete_operand(tree, reference)) {
        return false;
    }
    let name = model.arena[binding].name.clone();
    !effects.installed_under(&name)
}
