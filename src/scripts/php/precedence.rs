//! PHP operator precedence and parenthesization rules: a port of
//! `refinery.lib.scripts.php.precedence`.
//!
//! Every function enters the interpreter frame of its counterpart in the reference, because
//! the synthesizer calls them at the deepest point of a nested expression. A function that
//! finds the frames used up answers anything; the tree has noted the failure by then.

use super::model::{Php, PhpTree};
use crate::scripts::base::NodeId;

fn binary_precedence(operator: &str) -> Option<i32> {
    Some(match operator {
        "or" => 3,
        "xor" => 4,
        "and" => 5,
        "??" => 11,
        "||" => 12,
        "&&" => 13,
        "|" => 14,
        "^" => 15,
        "&" => 16,
        "==" | "!=" | "<>" | "===" | "!==" | "<=>" => 17,
        "<" | "<=" | ">" | ">=" => 18,
        "|>" => 19,
        "." => 20,
        "<<" | ">>" => 21,
        "+" | "-" => 22,
        "*" | "/" | "%" => 23,
        "**" => 27,
        _ => return None,
    })
}

fn right_associative(operator: &str) -> bool {
    matches!(operator, "??" | "**")
}

const THROW_PRECEDENCE: i32 = 1;
const ARROW_FUNCTION_PRECEDENCE: i32 = 1;
const INCLUDE_PRECEDENCE: i32 = 2;
const PRINT_PRECEDENCE: i32 = 6;
const YIELD_PRECEDENCE: i32 = 7;
const ASSIGN_PRECEDENCE: i32 = 9;
const TERNARY_PRECEDENCE: i32 = 10;
const LOGICAL_NOT_PRECEDENCE: i32 = 24;
const INSTANCEOF_PRECEDENCE: i32 = 25;
const UNARY_PRECEDENCE: i32 = 26;
const CLONE_PRECEDENCE: i32 = 28;
const PRIMARY_PRECEDENCE: i32 = 100;

/// `_expression_precedence`.
fn expression_precedence(tree: &mut PhpTree, node: NodeId) -> i32 {
    if !tree.probe(1) {
        return PRIMARY_PRECEDENCE;
    }
    match tree.kind(node) {
        Php::BinaryExpression { operator, .. } => binary_precedence(operator).unwrap_or(0),
        Php::Instanceof { .. } => INSTANCEOF_PRECEDENCE,
        Php::UnaryExpression { operator, .. } => {
            if operator == "!" {
                LOGICAL_NOT_PRECEDENCE
            } else {
                UNARY_PRECEDENCE
            }
        }
        Php::CastExpression { .. } | Php::ErrorSuppress { .. } => UNARY_PRECEDENCE,
        Php::CloneExpr { .. } => CLONE_PRECEDENCE,
        Php::Assignment { .. } => ASSIGN_PRECEDENCE,
        Php::Ternary { .. } => TERNARY_PRECEDENCE,
        Php::ThrowExpression { .. } => THROW_PRECEDENCE,
        Php::ArrowFunction { .. } => ARROW_FUNCTION_PRECEDENCE,
        Php::Yield { .. } | Php::YieldFrom { .. } => YIELD_PRECEDENCE,
        Php::Print { .. } => PRINT_PRECEDENCE,
        Php::Include { .. } => INCLUDE_PRECEDENCE,
        _ => PRIMARY_PRECEDENCE,
    }
}

/// `_leading_sign`: `+` or `-` if the node is synthesized starting with that sign character.
fn leading_sign(tree: &mut PhpTree, node: NodeId) -> Option<char> {
    if !tree.probe(1) {
        return None;
    }
    match tree.kind(node) {
        Php::UnaryExpression { operator, .. } if operator == "+" || operator == "-" => operator.chars().next(),
        Php::UpdateExpression { operator, prefix: true, .. } if operator == "++" || operator == "--" => operator.chars().next(),
        _ => None,
    }
}

/// `_is_primary_receiver`.
fn is_primary_receiver(tree: &mut PhpTree, node: NodeId) -> bool {
    if !tree.enter(1) {
        return true;
    }
    let result = expression_precedence(tree, node) >= PRIMARY_PRECEDENCE;
    tree.leave(1);
    result
}

/// `parens_required`: whether `paren_node`, positioned within `parent` and wrapping `inner`,
/// must be parenthesized to preserve the meaning of the program.
pub fn parens_required(tree: &mut PhpTree, inner: NodeId, parent: Option<NodeId>, paren_node: NodeId) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = parens_required_inner(tree, inner, parent, paren_node);
    tree.leave(1);
    result
}

fn parens_required_inner(tree: &mut PhpTree, inner: NodeId, parent: Option<NodeId>, paren_node: NodeId) -> bool {
    let Some(parent) = parent else {
        return false;
    };
    let inner_p = expression_precedence(tree, inner);
    let is = |slot: &Option<NodeId>| *slot == Some(paren_node);
    enum Rule {
        Decided(bool),
        Sign(char, i32),
        Receiver(bool),
    }
    let rule = match tree.kind(parent) {
        Php::BinaryExpression { operator, left, right } => {
            let outer_p = binary_precedence(operator).unwrap_or(0);
            Rule::Decided(if inner_p > outer_p {
                false
            } else if inner_p < outer_p {
                true
            } else if right_associative(operator) {
                is(left)
            } else {
                is(right)
            })
        }
        Php::Instanceof { operand, .. } => Rule::Decided(is(operand) && inner_p < INSTANCEOF_PRECEDENCE),
        Php::UnaryExpression { operator, .. } => {
            let outer_p = if operator == "!" { LOGICAL_NOT_PRECEDENCE } else { UNARY_PRECEDENCE };
            match operator.as_str() {
                "+" => Rule::Sign('+', outer_p),
                "-" => Rule::Sign('-', outer_p),
                _ => Rule::Decided(inner_p < outer_p),
            }
        }
        Php::CastExpression { .. } | Php::ErrorSuppress { .. } => Rule::Decided(inner_p < UNARY_PRECEDENCE),
        Php::CloneExpr { .. } => Rule::Decided(inner_p < CLONE_PRECEDENCE),
        Php::Ternary { .. } => Rule::Decided(inner_p <= TERNARY_PRECEDENCE),
        Php::Assignment { target, .. } => Rule::Decided(!is(target) && inner_p < ASSIGN_PRECEDENCE),
        Php::PropertyFetch { receiver, .. } | Php::MethodCall { receiver, .. } | Php::ArrayDimFetch { receiver, .. } => Rule::Receiver(is(receiver)),
        Php::FunctionCall { callee, .. } => Rule::Receiver(is(callee)),
        Php::StaticCall { class_name, .. }
        | Php::StaticPropertyFetch { class_name, .. }
        | Php::ClassConstFetch { class_name, .. }
        | Php::New { class_name, .. } => Rule::Receiver(is(class_name)),
        Php::NewAnonymous { .. } => Rule::Receiver(true),
        _ => Rule::Decided(false),
    };
    match rule {
        Rule::Decided(answer) => answer,
        Rule::Sign(sign, outer_p) => leading_sign(tree, inner) == Some(sign) || inner_p < outer_p,
        Rule::Receiver(true) => !is_primary_receiver(tree, inner),
        Rule::Receiver(false) => false,
    }
}

/// `needs_parens`: whether `child`, which occupies a slot in `parent`, must be wrapped in
/// parentheses to preserve precedence.
pub fn needs_parens(tree: &mut PhpTree, child: NodeId, parent: Option<NodeId>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = if matches!(tree.kind(child), Php::ParenExpression { .. }) { false } else { parens_required(tree, child, parent, child) };
    tree.leave(1);
    result
}

/// `statement_needs_parens`: PHP has no leading-token hazard at the start of an expression
/// statement, so the answer is always no.
pub fn statement_needs_parens(_tree: &PhpTree, _expr: NodeId) -> bool {
    false
}
