//! AutoIt3 operator precedence and parenthesization rules: a port of
//! `refinery.lib.scripts.au3.precedence`.

use super::model::*;
use crate::scripts::base::NodeId;

fn binary_precedence(operator: &str) -> i32 {
    match operator {
        "or" | "and" => 2,
        "?" => 4,
        "=" | "==" | "<>" | "<" | ">" | "<=" | ">=" => 6,
        "&" => 8,
        "+" | "-" => 10,
        "*" | "/" => 12,
        "^" => 14,
        _ => 0,
    }
}

const TERNARY_PRECEDENCE: i32 = 4;
const ASSIGN_PRECEDENCE: i32 = 1;
const UNARY_PRECEDENCE: i32 = 16;
const PRIMARY_PRECEDENCE: i32 = 100;

fn expression_precedence(tree: &Au3Tree, node: NodeId) -> i32 {
    match tree.kind(node) {
        Au3::BinaryExpression { operator, .. } => binary_precedence(operator),
        Au3::UnaryExpression { .. } => UNARY_PRECEDENCE,
        Au3::Ternary { .. } => TERNARY_PRECEDENCE,
        Au3::Assignment { .. } => ASSIGN_PRECEDENCE,
        _ => PRIMARY_PRECEDENCE,
    }
}

fn is_primary_receiver(tree: &Au3Tree, node: NodeId) -> bool {
    expression_precedence(tree, node) >= PRIMARY_PRECEDENCE
}

/// `parens_required`.
pub fn parens_required(tree: &Au3Tree, inner: NodeId, parent: Option<NodeId>, paren_node: NodeId) -> bool {
    let Some(parent) = parent else { return false };
    let inner_p = expression_precedence(tree, inner);
    match tree.kind(parent) {
        Au3::BinaryExpression { operator, right, .. } => {
            let outer_p = binary_precedence(operator);
            if inner_p > outer_p {
                return false;
            }
            if inner_p < outer_p {
                return true;
            }
            *right == Some(paren_node)
        }
        Au3::UnaryExpression { .. } => inner_p < UNARY_PRECEDENCE,
        Au3::Ternary { .. } => inner_p <= TERNARY_PRECEDENCE,
        Au3::Assignment { target, .. } => {
            if *target == Some(paren_node) {
                return false;
            }
            inner_p < ASSIGN_PRECEDENCE
        }
        Au3::MemberAccess { object, .. } => *object == Some(paren_node) && !is_primary_receiver(tree, inner),
        Au3::ArrayAccess { array, .. } => *array == Some(paren_node) && !is_primary_receiver(tree, inner),
        Au3::Call { callee, .. } => *callee == Some(paren_node) && !is_primary_receiver(tree, inner),
        _ => false,
    }
}

/// `needs_parens`: whether the child, which occupies a slot in the parent, must be wrapped in
/// parentheses to preserve precedence.
pub fn needs_parens(tree: &Au3Tree, child: NodeId, parent: Option<NodeId>) -> bool {
    if matches!(tree.kind(child), Au3::ParenExpression { .. }) {
        return false;
    }
    parens_required(tree, child, parent, child)
}

fn is_assignment_target(tree: &Au3Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Au3::Variable { .. } | Au3::WithMember { .. } => true,
        Au3::ArrayAccess { array, .. } => array.is_some_and(|a| is_assignment_target(tree, a)),
        Au3::MemberAccess { object, .. } => object.is_some_and(|o| is_assignment_target(tree, o)),
        _ => false,
    }
}

/// `statement_needs_parens`: whether an expression statement consisting of the expression must
/// be parenthesized to keep its meaning.
pub fn statement_needs_parens(tree: &Au3Tree, expr: NodeId) -> bool {
    let mut cursor = expr;
    loop {
        match tree.kind(cursor) {
            Au3::BinaryExpression { operator, left, .. } => {
                if *operator == "=" && left.is_some_and(|l| is_assignment_target(tree, l)) {
                    return true;
                }
                match left {
                    Some(left) if expression_precedence(tree, *left) >= binary_precedence(operator) => cursor = *left,
                    _ => return false,
                }
            }
            Au3::Ternary { condition, .. } => match condition {
                Some(condition) if expression_precedence(tree, *condition) > TERNARY_PRECEDENCE => cursor = *condition,
                _ => return false,
            },
            _ => return false,
        }
    }
}
