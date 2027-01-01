//! A port of `refinery.lib.scripts.js.analysis.units`: the two ways a JavaScript program is cut
//! into units ([`crate::scripts::base::units`]).
//!
//! [`RUN_UNITS`] are the runs the control-flow graphs are drawn for; [`MODEL_UNITS`] are the parts
//! the semantic model is built from.

use super::super::model::{Js, JsTree};
use super::evaluation::{evaluated_later, is_run_holder, owns_a_run};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{Kind, NodeId};

/// `_CLOSURE_HOMES`.
pub fn is_closure_home(kind: &Js) -> bool {
    matches!(
        kind,
        Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } | Js::StaticBlock { .. }
    )
}

/// `stands_at_the_top`.
pub fn stands_at_the_top(tree: &JsTree, node: NodeId) -> bool {
    tree.parent(node).is_some_and(|p| tree.kind(p).is_program())
}

/// `_is_model_unit`.
pub fn is_model_unit(tree: &JsTree, node: NodeId) -> bool {
    let kind = tree.kind(node);
    if is_closure_home(kind) {
        return true;
    }
    if let Js::PropertyDefinition { .. } = kind {
        return owns_a_run(tree, Some(node));
    }
    stands_at_the_top(tree, node)
}

/// `_covers_in_the_model`.
pub fn covers_in_the_model(tree: &JsTree, holder: NodeId, part: NodeId) -> bool {
    if stands_at_the_top(tree, holder) {
        return true;
    }
    let kind = tree.kind(holder);
    if let Js::FunctionDeclaration { id, .. } = kind {
        return *id != Some(part);
    }
    if is_closure_home(kind) {
        return true;
    }
    matches!(kind, Js::PropertyDefinition { .. }) && evaluated_later(tree, holder, part)
}

fn owns_a_run_rule(tree: &JsTree, node: NodeId) -> bool {
    owns_a_run(tree, Some(node))
}

fn model_unit_kind(kind: &Js) -> bool {
    is_closure_home(kind) || matches!(kind, Js::PropertyDefinition { .. })
}

/// `RUN_UNITS`: the runs of the control-flow graphs.
pub const RUN_UNITS: UnitRule<Js> = UnitRule { is_unit: owns_a_run_rule, covers: evaluated_later, nested_kind: is_run_holder };

/// `MODEL_UNITS`: the units of the semantic model.
pub const MODEL_UNITS: UnitRule<Js> = UnitRule { is_unit: is_model_unit, covers: covers_in_the_model, nested_kind: model_unit_kind };
