//! Port of `handlers/__init__.py`: the handler tables.

use crate::scripts::base::NodeId;

use super::engine::XlmEngine;
use super::pyops::{Raise, R};
use super::references::XlmCursor;
use super::values::{XlmData, XlmOutcome, XlmValue};

pub mod control;
pub mod functions;
pub mod lookups;
pub mod mutate;
pub mod strings;
pub mod system;

/// A handler: `handler(engine, call, cursor)`.
pub type Handler = fn(&mut XlmEngine<'_>, NodeId, &XlmCursor) -> R<XlmOutcome>;

/// `HANDLERS`.
pub fn handler(name: &str) -> Option<Handler> {
    control::handler(name)
        .or_else(|| functions::handler(name))
        .or_else(|| strings::handler(name))
        .or_else(|| lookups::handler(name))
        .or_else(|| mutate::handler(name))
        .or_else(|| system::handler(name))
}

/// `EXPRESSION_HANDLERS`.
pub fn expression_handler(name: &str) -> Option<Handler> {
    match name {
        "IF" => Some(control::if_value as Handler),
        _ => None,
    }
}

/// `call.arguments[index]`, raising the `IndexError` of the reference.
pub(crate) fn arg(engine: &XlmEngine<'_>, call: NodeId, index: usize) -> R<NodeId> {
    engine.args(call).get(index).copied().ok_or_else(Raise::index)
}

/// `evaluate_expression(engine, call.arguments[index], cursor)`.
pub(crate) fn eval_arg(engine: &mut XlmEngine<'_>, call: NodeId, index: usize, cursor: &XlmCursor) -> R<XlmValue> {
    let node = arg(engine, call, index)?;
    engine.evaluate(node, cursor)
}

/// `_partial(spelled)`.
pub(crate) fn partial(spelled: String) -> XlmOutcome {
    XlmOutcome::of(XlmValue::partial_of(XlmData::Str(spelled)))
}


pub(crate) fn is_missing(engine: &XlmEngine<'_>, node: NodeId) -> bool {
    matches!(engine.view.tree.kind(node), crate::excel::formula::Xl::MissingArgument {})
}
