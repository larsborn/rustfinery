//! A port of `refinery.lib.scripts.ps1.precedence`: how tightly each PowerShell construct binds,
//! as one scale read by both the parser and the synthesizer.
//!
//! `register_comparisons` is folded into [`binary`]: the comparison operators are the dash
//! operators of the lexer but the ones `parser._NON_COMPARISON_DASH_OPS` names, which is what the
//! parser registers when its module is imported.

use super::lexer::DASH_OPERATORS;
use super::model::{Ps1, Ps1Tree};
use crate::scripts::base::{pystr, NodeId};

pub const ATOM: i32 = 100;
pub const UNARY: i32 = 90;
pub const COMMA: i32 = 80;
pub const RANGE: i32 = 70;
pub const FORMAT: i32 = 60;
pub const MULTIPLICATIVE: i32 = 50;
pub const ADDITIVE: i32 = 40;
pub const COMPARISON: i32 = 30;
pub const BITWISE: i32 = 20;
pub const LOGICAL: i32 = 10;
pub const ASSIGNMENT: i32 = 5;
pub const COMMAND: i32 = 0;

/// `parser._NON_COMPARISON_DASH_OPS`.
pub const NON_COMPARISON_DASH_OPS: [&str; 9] = ["-and", "-band", "-bnot", "-bor", "-bxor", "-f", "-not", "-or", "-xor"];

/// `parser._COMPARISON_OPERATORS`: whether `operator` is one of them.
pub fn is_comparison_operator(operator: &str) -> bool {
    match operator.strip_prefix('-') {
        Some(name) => DASH_OPERATORS.contains(&name) && !NON_COMPARISON_DASH_OPS.contains(&operator),
        None => false,
    }
}

/// `BINARY.get(operator)`, after the parser registered the comparisons.
pub fn binary(operator: &str) -> Option<i32> {
    Some(match operator {
        ".." => RANGE,
        "-f" => FORMAT,
        "*" | "/" | "%" => MULTIPLICATIVE,
        "+" | "-" => ADDITIVE,
        "-and" | "-or" | "-xor" => LOGICAL,
        "-band" | "-bor" | "-bxor" => BITWISE,
        _ if is_comparison_operator(operator) => COMPARISON,
        _ => return None,
    })
}

/// `of_operator`: how tightly `operator` binds; an unknown operator is the loosest binary tier.
pub fn of_operator(operator: &str) -> i32 {
    binary(&pystr::lower(operator)).unwrap_or(LOGICAL)
}

/// `of`: how tightly the spelling of `node` binds.
pub fn of(tree: &Ps1Tree, node: NodeId) -> i32 {
    of_kind(tree.kind(node))
}

/// [`of`] for a node kind.
pub fn of_kind(kind: &Ps1) -> i32 {
    match kind {
        Ps1::BinaryExpression { operator, .. } => of_operator(operator),
        Ps1::RangeExpression { .. } => RANGE,
        Ps1::ArrayLiteral { .. } => COMMA,
        Ps1::UnaryExpression { .. } | Ps1::CastExpression { .. } => UNARY,
        Ps1::AssignmentExpression { .. } => ASSIGNMENT,
        Ps1::CommandInvocation { .. } | Ps1::Pipeline { .. } => COMMAND,
        _ => ATOM,
    }
}

/// `needs_brackets`.
pub fn needs_brackets(tree: &Ps1Tree, node: NodeId, minimum: i32) -> bool {
    of(tree, node) < minimum
}

/// `needs_brackets_between_delimiters`.
pub fn needs_brackets_between_delimiters(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(tree.kind(node), Ps1::ArrayLiteral { .. }) || of(tree, node) <= COMMAND
}
