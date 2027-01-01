//! The composition over a whole expression (`values.py`, `evaluate`, `_evaluated*`, `_operand`,
//! `certainly_throws`, `statement_certainly_throws`, `is_truthy`, `is_fault_free` and its
//! helpers, `point_is_fault_free`, `folded_binary`, `folded_increment`).

use indexmap::IndexSet;
use num_bigint::BigInt;
use num_traits::Signed;

use super::apply::*;
use super::convert::*;
use super::fact::*;
use super::kernel::*;
use super::read::*;
use super::render::render;
use super::types::resolve_expression_type;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{integer_value, Ps1, Ps1Tree};

/// `Ps1VariableTyping`: what a caller knows about the type of a variable occurrence.
pub type VariableTyping<'a> = &'a dyn Fn(&Ps1Tree, NodeId) -> Option<TypeName>;

/// `Ps1Calls`: what a call answers where a measured fact covers it.
pub trait Calls {
    /// `outcome(call)`. `None` stands for the module constant `NOTHING` itself, which `evaluate`
    /// tests by identity: return `None` exactly where the reference returns `NOTHING`, and
    /// `Some(Outcome)` where it builds an outcome (even one equal to `NOTHING`, such as
    /// `Ps1Outcome(MAYBE, UNKNOWN)` out of `Ps1CallReader.recorded`), which suppresses the
    /// fallback to the static type.
    fn outcome(&self, tree: &Ps1Tree, call: NodeId) -> Option<Outcome>;
    /// `vouch(call, receiver)`.
    fn vouch(&self, tree: &Ps1Tree, call: NodeId, receiver: &TypeName) -> Option<TypeName>;
}

/// `evaluate(node)`: what this expression produces.
pub fn evaluate(tree: &Ps1Tree, node: Option<NodeId>) -> Outcome {
    evaluate_with(tree, node, None, None)
}

/// `evaluate(node, type_of_variable, calls)`.
///
/// The reference remembers what it answered for a node until any tree is mutated; that table is
/// a cache that never changes an answer, and is not kept here.
pub fn evaluate_with(tree: &Ps1Tree, node: Option<NodeId>, type_of_variable: Option<VariableTyping>, calls: Option<&dyn Calls>) -> Outcome {
    match node {
        None => NOTHING(),
        Some(node) => evaluated(tree, node, type_of_variable, calls),
    }
}

/// `_evaluated(node, type_of_variable, calls)`.
fn evaluated(tree: &Ps1Tree, node: NodeId, tov: Option<VariableTyping>, calls: Option<&dyn Calls>) -> Outcome {
    let literal = read(tree, Some(node));
    if !literal.is_unknown() {
        return Outcome::never(literal);
    }
    let kind = tree.kind(node);
    match kind {
        Ps1::ParenExpression { expression } => return evaluate_with(tree, *expression, tov, calls),
        Ps1::ArrayLiteral { .. } | Ps1::ArrayExpression { .. } => {
            return array(tree, node, &mut |t, e| evaluate_with(t, Some(e), tov, calls));
        }
        Ps1::SubExpression { .. } => {
            return subexpression(tree, node, &mut |t, e| evaluate_with(t, Some(e), tov, calls));
        }
        Ps1::CastExpression { type_name, operand } => return evaluated_cast(tree, type_name, *operand, tov, calls),
        Ps1::BinaryExpression { left, operator, right } => return evaluated_binary(tree, *left, operator, *right, tov, calls),
        Ps1::UnaryExpression { operator, operand, .. } => return evaluated_unary(tree, operator, *operand, tov, calls),
        Ps1::Pipeline { elements } if calls.is_some() => return evaluated_pipeline(tree, elements, tov, calls.unwrap()),
        _ => {}
    }
    if matches!(kind, Ps1::TypeExpression { .. }) || !kind.is_expression() {
        return NOTHING();
    }
    if let Some(calls) = calls {
        if matches!(kind, Ps1::InvokeMember { .. } | Ps1::CommandInvocation { .. }) {
            if let Some(called) = calls.outcome(tree, node) {
                return called;
            }
        }
    }
    match resolve_expression_type(tree, node, tov) {
        None => NOTHING(),
        Some(named) => Outcome::new(MAYBE, Fact::Typed(named)),
    }
}

/// `_evaluated_pipeline(node, type_of_variable, calls)`.
fn evaluated_pipeline(tree: &Ps1Tree, elements: &[NodeId], tov: Option<VariableTyping>, calls: &dyn Calls) -> Outcome {
    if elements.is_empty() {
        return NOTHING();
    }
    let mut throws = NEVER;
    let mut value = Fact::Unknown;
    for (index, &element) in elements.iter().enumerate() {
        let Ps1::PipelineElement { expression, redirections } = tree.kind(element) else {
            return NOTHING();
        };
        let Some(expression) = *expression else {
            return NOTHING();
        };
        if !redirections.is_empty() {
            return NOTHING();
        }
        if index > 0 && !matches!(tree.kind(expression), Ps1::CommandInvocation { .. }) {
            return NOTHING();
        }
        let outcome = evaluate_with(tree, Some(expression), tov, Some(calls));
        throws = throw_join(&[throws, outcome.throws]);
        value = outcome.value;
    }
    Outcome::new(throws, value)
}

/// `_evaluated_cast(node, type_of_variable, calls)`.
fn evaluated_cast(tree: &Ps1Tree, type_name: &str, operand: Option<NodeId>, tov: Option<VariableTyping>, calls: Option<&dyn Calls>) -> Outcome {
    let Some(target) = data::resolve_type(type_name) else {
        return NOTHING();
    };
    let operand = evaluate_with(tree, operand, tov, calls);
    if !operand.value.is_unknown() {
        let converted = convert(&operand.value, &target);
        return Outcome::new(throw_join(&[operand.throws, converted.throws]), converted.value);
    }
    match cast_names(&target) {
        None => NOTHING(),
        Some(named) => Outcome::new(throw_join(&[operand.throws, MAYBE]), named),
    }
}

/// `_evaluated_unary(node, type_of_variable, calls)`.
fn evaluated_unary(tree: &Ps1Tree, operator: &str, operand: Option<NodeId>, tov: Option<VariableTyping>, calls: Option<&dyn Calls>) -> Outcome {
    let operand = evaluated_operand(tree, operand, tov, calls);
    let applied = apply_unary(operator, &operand.value);
    Outcome::new(throw_join(&[operand.throws, applied.throws]), applied.value)
}

/// `_evaluated_binary(node, type_of_variable, calls)`.
fn evaluated_binary(
    tree: &Ps1Tree,
    left: Option<NodeId>,
    operator: &str,
    right: Option<NodeId>,
    tov: Option<VariableTyping>,
    calls: Option<&dyn Calls>,
) -> Outcome {
    let left = evaluated_operand(tree, left, tov, calls);
    let right = evaluated_operand(tree, right, tov, calls);
    let applied = apply(operator, &left.value, &right.value);
    let mut right_throws = right.throws;
    if ast::SHORT_CIRCUIT_OPERATORS.contains(&pystr::lower(operator).as_str()) {
        right_throws = demoted_throw(right_throws);
    }
    Outcome::new(throw_join(&[left.throws, right_throws, applied.throws]), applied.value)
}

/// `_operand(node, type_of_variable, calls)`.
fn evaluated_operand(tree: &Ps1Tree, node: Option<NodeId>, tov: Option<VariableTyping>, calls: Option<&dyn Calls>) -> Outcome {
    if let Some(numeral) = folded_numeral(tree, node) {
        return Outcome::never(numeral);
    }
    evaluate_with(tree, node, tov, calls)
}

/// `is_truthy(node)`: whether an expression counts as true to PowerShell, or `None`.
pub fn is_truthy(tree: &Ps1Tree, node: Option<NodeId>) -> Option<bool> {
    node?;
    let outcome = evaluate(tree, node);
    if outcome.may_throw() || outcome.value.is_unknown() {
        return None;
    }
    let converted = convert(&outcome.value, &BOOLEAN);
    if converted.may_throw() {
        return None;
    }
    match converted.value.as_constant() {
        Some(Constant { payload: Payload::Bool(b), .. }) => Some(*b),
        _ => None,
    }
}

/// `certainly_throws(node)`.
pub fn certainly_throws(tree: &Ps1Tree, node: NodeId) -> bool {
    if matches!(tree.kind(node), Ps1::ThrowStatement { .. }) {
        return true;
    }
    evaluate(tree, Some(node)).certainly_throws()
}

/// `statement_certainly_throws(stmt)`.
pub fn statement_certainly_throws(tree: &Ps1Tree, stmt: NodeId) -> bool {
    if certainly_throws(tree, stmt) {
        return true;
    }
    match ast::fault_operand(tree, stmt) {
        Some(operand) => certainly_throws(tree, operand),
        None => false,
    }
}

/// `_MAX_FAULT_FREE_RANGE`.
const MAX_FAULT_FREE_RANGE: i64 = 0x10000;

/// `_is_numeric_constant(node)`.
fn is_numeric_constant(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    let Some(n) = node else {
        return false;
    };
    match tree.kind(n) {
        Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. } => true,
        Ps1::Variable { .. } if ast::is_builtin_variable(tree, node) => true,
        Ps1::ParenExpression { expression } => is_numeric_constant(tree, *expression),
        Ps1::UnaryExpression { operator, operand, .. } if operator == "+" || operator == "-" => is_numeric_constant(tree, *operand),
        _ => false,
    }
}

/// `_signed_integer_value(node)`.
fn signed_integer_value(tree: &Ps1Tree, node: Option<NodeId>) -> Option<BigInt> {
    if let Some(n) = node {
        if let Ps1::UnaryExpression { operator, operand, .. } = tree.kind(n) {
            if operator == "+" || operator == "-" {
                let value = signed_integer_value(tree, *operand)?;
                return Some(if operator == "-" { -value } else { value });
            }
        }
    }
    integer_of(&read(tree, node))
}

/// `_range_is_fault_free(node)`.
fn range_is_fault_free(tree: &Ps1Tree, start: Option<NodeId>, end: Option<NodeId>) -> bool {
    let (Some(start), Some(end)) = (signed_integer_value(tree, start), signed_integer_value(tree, end)) else {
        return false;
    };
    let bounds = (-0x8000_0000, 0x7FFF_FFFF);
    if !within(&start, bounds) || !within(&end, bounds) {
        return false;
    }
    (end - start).abs() < BigInt::from(MAX_FAULT_FREE_RANGE)
}

/// `is_fault_free(node)`: whether evaluating an expression provably cannot raise.
pub fn is_fault_free(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    if !evaluate(tree, node).may_throw() {
        return true;
    }
    let Some(n) = node else {
        return false;
    };
    match tree.kind(n) {
        Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. } | Ps1::StringLiteral { .. } => true,
        Ps1::Variable { .. } if ast::is_builtin_variable(tree, node) => true,
        Ps1::ParenExpression { expression } => is_fault_free(tree, *expression),
        Ps1::UnaryExpression { operator, operand, .. } if operator == "+" || operator == "-" => is_numeric_constant(tree, *operand),
        Ps1::ArrayLiteral { elements } => elements.iter().all(|&e| is_fault_free(tree, Some(e))),
        Ps1::RangeExpression { start, end } => range_is_fault_free(tree, *start, *end),
        Ps1::HashLiteral { pairs } => hash_literal_is_fault_free(tree, pairs),
        Ps1::ArrayExpression { body } => {
            if body.len() == 1 {
                match tree.kind(body[0]) {
                    Ps1::ExpressionStatement { expression } => is_fault_free(tree, *expression),
                    _ => false,
                }
            } else {
                body.is_empty()
            }
        }
        _ => false,
    }
}

/// `_hash_literal_is_fault_free(node)`.
fn hash_literal_is_fault_free(tree: &Ps1Tree, pairs: &[crate::scripts::ps1::model::Pair]) -> bool {
    let mut keys: IndexSet<String> = IndexSet::new();
    for pair in pairs {
        let Some(key) = pair.key else {
            return false;
        };
        let written = match tree.kind(key) {
            Ps1::IntegerLiteral { raw, .. } => integer_value(raw).to_string(),
            Ps1::StringLiteral { value, .. } => value.clone(),
            _ => return false,
        };
        if !is_fault_free(tree, pair.value) {
            return false;
        }
        let written = pystr::lower(&written);
        if !keys.insert(written) {
            return false;
        }
    }
    true
}

/// `point_is_fault_free(point)`.
pub fn point_is_fault_free(tree: &Ps1Tree, point: NodeId) -> bool {
    if matches!(tree.kind(point), Ps1::FunctionDefinition { .. } | Ps1::Block { .. }) {
        return true;
    }
    match ast::point_operands(tree, point) {
        Some(operands) => operands.iter().all(|&o| is_fault_free(tree, Some(o))),
        None => false,
    }
}

/// `folded_binary(left, operator, right)`: the expression `left operator right` folds to.
pub fn folded_binary(tree: &mut Ps1Tree, left: NodeId, operator: &str, right: NodeId) -> Option<NodeId> {
    let left = tree.clone_node(left);
    let right = tree.clone_node(right);
    let combined = tree.add(Ps1::BinaryExpression { left: Some(left), operator: operator.to_string(), right: Some(right) });
    let outcome = evaluate(tree, Some(combined));
    if outcome.may_throw() {
        return None;
    }
    render(tree, &outcome.value)
}

/// `folded_increment(previous, delta)`: the value `$x++` / `$x--` leaves in `$x`.
pub fn folded_increment(tree: &mut Ps1Tree, previous: NodeId, delta: i64) -> Option<NodeId> {
    let fact = read(tree, Some(previous));
    let numeric = is_domain_integer(&fact) || matches!(&fact, Fact::Constant(c) if c.ty == *DECIMAL || c.ty == *DOUBLE);
    if !numeric {
        return None;
    }
    let one = tree.add(Ps1::integer("1"));
    folded_binary(tree, previous, if delta > 0 { "+" } else { "-" }, one)
}
