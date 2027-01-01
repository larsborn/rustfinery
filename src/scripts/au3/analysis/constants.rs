//! The one constant evaluator: a port of `refinery.lib.scripts.au3.analysis.constants`. The
//! value an expression provably holds, over the operator tables of `values` and the builtin
//! table of `builtins`, under a bound the caller chooses.
//!
//! The reference hands the evaluator a `Policy` object with optional hooks. Here a caller
//! implements [`Policy`]; the hooks it does not have keep their defaults.

use std::rc::Rc;

use super::builtins::{evaluate_builtin, is_emulated};
use super::values::*;
use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::base::NodeId;

/// `Policy`: the question one caller asks.
pub trait Policy {
    /// The functions the script declares; a script function shadows the builtin of its name.
    fn functions(&self) -> Rc<Functions>;

    /// The payload bound.
    fn limit(&self) -> Option<usize> {
        None
    }

    /// The memo of literal attempts, alive exactly as long as the tree it is computed over
    /// stands.
    fn literals(&mut self) -> &mut Literals;

    fn has_lookup(&self) -> bool {
        false
    }

    /// The value a variable read holds where it stands.
    fn lookup(&mut self, _tree: &mut Au3Tree, _name: &str) -> Option<Au3Value> {
        None
    }

    fn has_call(&self) -> bool {
        false
    }

    /// The value of a call the builtin table does not own, over evaluated arguments.
    fn call(&mut self, _tree: &mut Au3Tree, _name: &str, _arguments: &[Au3Value]) -> Option<Au3Value> {
        None
    }

    fn has_fallback(&self) -> bool {
        false
    }

    /// The value of a subexpression the evaluator owns no rule for.
    fn fallback(&mut self, _tree: &mut Au3Tree, _node: NodeId) -> Option<Au3Value> {
        None
    }
}

/// The policy of a caller that asks unbounded and has no hooks.
pub struct PlainPolicy {
    pub functions: Rc<Functions>,
    pub literals: Literals,
}

impl PlainPolicy {
    pub fn new(functions: Rc<Functions>) -> PlainPolicy {
        PlainPolicy { functions, literals: Literals::new() }
    }
}

impl Policy for PlainPolicy {
    fn functions(&self) -> Rc<Functions> {
        self.functions.clone()
    }

    fn literals(&mut self) -> &mut Literals {
        &mut self.literals
    }
}

/// `constant_value`: the value the expression provably holds under the policy, or `None`.
pub fn constant_value(tree: &mut Au3Tree, expression: Option<NodeId>, policy: &mut dyn Policy) -> Option<Au3Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = constant_value_inner(tree, expression, policy);
    tree.leave(1);
    result
}

fn constant_value_inner(tree: &mut Au3Tree, expression: Option<NodeId>, policy: &mut dyn Policy) -> Option<Au3Value> {
    let functions = policy.functions();
    let value = literal_value(tree, expression, &functions, Some(policy.literals()));
    if value.is_some() {
        return value;
    }
    let node = ast::unwrap_parens(tree, expression)?;
    match tree.kind(node) {
        Au3::Variable { name, .. } => {
            if !policy.has_lookup() {
                return None;
            }
            let name = name.clone();
            // The lookup of the reference is a function of its own.
            if !tree.probe(1) {
                return None;
            }
            let value = policy.lookup(tree, &name)?;
            if !within_limit_in(tree, &value, policy.limit()) {
                return None;
            }
            Some(value)
        }
        Au3::UnaryExpression { operator, operand } => {
            let (operator, operand) = (*operator, *operand);
            let operand = constant_value(tree, operand, policy)?;
            apply_unary(operator, &operand)
        }
        Au3::BinaryExpression { .. } => binary_value(tree, node, policy),
        Au3::Ternary { .. } => ternary_value(tree, node, policy),
        Au3::Call { .. } => call_value(tree, node, policy),
        kind => {
            if !kind.is_expression() || !policy.has_fallback() {
                return None;
            }
            policy.fallback(tree, node)
        }
    }
}

fn payload_size(value: &Au3Value) -> usize {
    match value {
        Au3Value::Str(text) => text.len(),
        Au3Value::Binary(data) => data.len(),
        Au3Value::Array(elements) => elements.iter().map(payload_size).sum(),
        _ => 0,
    }
}

/// `within_limit`: whether the value stays within the limit; `None` is no limit.
pub fn within_limit(value: &Au3Value, limit: Option<usize>) -> bool {
    let Some(limit) = limit else { return true };
    match value {
        Au3Value::Str(text) => text.len() <= limit,
        Au3Value::Binary(data) => data.len() <= limit,
        Au3Value::Array(elements) => elements.len() <= limit && elements.iter().map(payload_size).sum::<usize>() <= limit,
        _ => true,
    }
}

/// The frames `within_limit` of the reference needs for the value: itself, and for an array the
/// generator over its elements and `_payload_size` with its own generator per nesting level.
pub fn limit_frames(value: &Au3Value, limit: Option<usize>) -> usize {
    fn payload_frames(value: &Au3Value) -> usize {
        match value {
            Au3Value::Array(elements) => 2 + elements.iter().map(payload_frames).max().unwrap_or(0),
            _ => 1,
        }
    }
    let Some(limit) = limit else { return 1 };
    match value {
        Au3Value::Array(elements) if elements.len() <= limit => 2 + elements.iter().map(payload_frames).max().unwrap_or(0),
        _ => 1,
    }
}

/// [`within_limit`] with the frames of the reference counted on the tree; `false` after a
/// `RecursionError`, which the tree then holds.
pub fn within_limit_in(tree: &mut Au3Tree, value: &Au3Value, limit: Option<usize>) -> bool {
    if !tree.probe(limit_frames(value, limit)) {
        return false;
    }
    within_limit(value, limit)
}

/// [`combine`] with the frames of the reference counted on the tree.
pub fn combine_in(tree: &mut Au3Tree, operator: &str, left: &Au3Value, right: &Au3Value, limit: Option<usize>) -> Option<Au3Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = (|| {
        if !within_limit_in(tree, left, limit) || !within_limit_in(tree, right, limit) {
            return None;
        }
        let result = apply_binary(operator, left, right)?;
        if !within_limit_in(tree, &result, limit) {
            return None;
        }
        Some(result)
    })();
    tree.leave(1);
    result
}

/// `combine`: the result of one binary operator over two known values, or `None` where the
/// operator is refused or an operand or the result leaves the limit.
pub fn combine(operator: &str, left: &Au3Value, right: &Au3Value, limit: Option<usize>) -> Option<Au3Value> {
    if !within_limit(left, limit) || !within_limit(right, limit) {
        return None;
    }
    let result = apply_binary(operator, left, right)?;
    if !within_limit(&result, limit) {
        return None;
    }
    Some(result)
}

fn is_comparison(operator: &str) -> bool {
    matches!(operator, "=" | "==" | "<>" | "<" | ">" | "<=" | ">=")
}

fn binary_value(tree: &mut Au3Tree, node: NodeId, policy: &mut dyn Policy) -> Option<Au3Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = (|| {
        let Au3::BinaryExpression { operator, left, right } = tree.kind(node) else { return None };
        let (operator, left, right) = (*operator, *left, *right);
        if left.is_none() || right.is_none() {
            return None;
        }
        if operator == "and" || operator == "or" {
            let left = constant_value(tree, left, policy)?;
            let verdict = truthy(&left)?;
            if operator == "and" && !verdict {
                return Some(of_bool(false));
            }
            if operator == "or" && verdict {
                return Some(of_bool(true));
            }
            let right = constant_value(tree, right, policy)?;
            return apply_binary(operator, &left, &right);
        }
        let left = constant_value(tree, left, policy);
        let right = constant_value(tree, right, policy);
        let (left, right) = (left?, right?);
        if is_comparison(operator) {
            return compare(operator, &left, &right);
        }
        let result = apply_binary(operator, &left, &right)?;
        if !within_limit_in(tree, &result, policy.limit()) {
            return None;
        }
        Some(result)
    })();
    tree.leave(1);
    result
}

fn ternary_value(tree: &mut Au3Tree, node: NodeId, policy: &mut dyn Policy) -> Option<Au3Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = (|| {
        let Au3::Ternary { condition, consequent, alternate } = tree.kind(node) else { return None };
        let (condition, consequent, alternate) = (*condition, *consequent, *alternate);
        let condition = constant_value(tree, condition, policy)?;
        let verdict = truthy(&condition)?;
        constant_value(tree, if verdict { consequent } else { alternate }, policy)
    })();
    tree.leave(1);
    result
}

fn call_value(tree: &mut Au3Tree, node: NodeId, policy: &mut dyn Policy) -> Option<Au3Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = (|| {
        let callee = ast::direct_callee_name(tree, node)?.to_string();
        if !policy.has_call() && (policy.functions().contains(&callee) || !is_emulated(&callee)) {
            return None;
        }
        let mut arguments = Vec::new();
        for argument in tree.arguments(node).to_vec() {
            arguments.push(constant_value(tree, Some(argument), policy)?);
        }
        let result = if policy.has_call() {
            // The hook of the reference is a function of its own.
            if !tree.probe(1) {
                return None;
            }
            policy.call(tree, &callee, &arguments)
        } else {
            evaluate_builtin(&callee, &arguments)
        }?;
        if !within_limit_in(tree, &result, policy.limit()) {
            return None;
        }
        Some(result)
    })();
    tree.leave(1);
    result
}
