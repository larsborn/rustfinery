//! JavaScript operator precedence and parenthesization rules: a port of
//! `refinery.lib.scripts.js.precedence`.
//!
//! The one recursive function, [`reads_an_in_operator`], counts the frames of the reference on
//! the tree (`Tree::enter`), so that the synthesizer raises where the reference does; on a tree
//! without a frame limit that costs nothing.

use super::model::{is_anonymous_definition, Js, JsTree};
use crate::scripts::base::NodeId;

fn binary_precedence(op: &str) -> i32 {
    match op {
        "||" | "??" => 3,
        "&&" => 4,
        "|" => 5,
        "^" => 6,
        "&" => 7,
        "==" | "!=" | "===" | "!==" => 8,
        "<" | ">" | "<=" | ">=" | "in" | "instanceof" => 9,
        "<<" | ">>" | ">>>" => 10,
        "+" | "-" => 11,
        "*" | "/" | "%" => 12,
        "**" => 13,
        _ => 0,
    }
}

const SEQUENCE_PRECEDENCE: i32 = 1;
const ASSIGN_PRECEDENCE: i32 = 2;
const CONDITIONAL_PRECEDENCE: i32 = 2;
const UNARY_PRECEDENCE: i32 = 14;
const PRIMARY_PRECEDENCE: i32 = 100;

/// `_expression_precedence`.
pub fn expression_precedence(tree: &JsTree, node: NodeId) -> i32 {
    match tree.kind(node) {
        Js::BinaryExpression { operator, .. } | Js::LogicalExpression { operator, .. } => binary_precedence(operator),
        Js::SequenceExpression { .. } => SEQUENCE_PRECEDENCE,
        Js::AssignmentExpression { .. } | Js::ArrowFunctionExpression { .. } | Js::YieldExpression { .. } => ASSIGN_PRECEDENCE,
        Js::ConditionalExpression { .. } => CONDITIONAL_PRECEDENCE,
        Js::UnaryExpression { .. } | Js::AwaitExpression { .. } | Js::UpdateExpression { .. } => UNARY_PRECEDENCE,
        _ if is_negated_literal(tree, node) => UNARY_PRECEDENCE,
        _ => PRIMARY_PRECEDENCE,
    }
}

/// `_is_negated_literal`.
pub fn is_negated_literal(tree: &JsTree, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::NumericLiteral { raw, .. } if raw.starts_with('-'))
}

fn leading_sign(tree: &JsTree, node: NodeId) -> Option<char> {
    match tree.kind(node) {
        Js::UnaryExpression { operator, .. } if operator == "+" || operator == "-" => operator.chars().next(),
        Js::UpdateExpression { operator, prefix: true, .. } if operator == "++" || operator == "--" => operator.chars().next(),
        _ if is_negated_literal(tree, node) => Some('-'),
        _ => None,
    }
}

fn has_optional_in_spine(tree: &JsTree, node: NodeId) -> bool {
    let mut node = node;
    loop {
        match tree.kind(node) {
            Js::MemberExpression { optional, object, .. } => {
                if *optional {
                    return true;
                }
                match object {
                    Some(o) => node = *o,
                    None => return false,
                }
            }
            Js::CallExpression { optional, callee, .. } => {
                if *optional {
                    return true;
                }
                match callee {
                    Some(c) => node = *c,
                    None => return false,
                }
            }
            Js::TaggedTemplateExpression { tag, .. } => match tag {
                Some(t) => node = *t,
                None => return false,
            },
            _ => return false,
        }
    }
}

fn safe_new_callee(tree: &JsTree, node: NodeId) -> bool {
    let mut node = node;
    while let Js::MemberExpression { optional, object, .. } = tree.kind(node) {
        match object {
            Some(o) if !optional => node = *o,
            _ => return false,
        }
    }
    matches!(tree.kind(node), Js::Identifier { .. } | Js::ThisExpression { .. })
}

fn nullish_logical_conflict(tree: &JsTree, outer_op: &str, inner: NodeId) -> bool {
    let inner_op = match tree.kind(inner) {
        Js::BinaryExpression { operator, .. } | Js::LogicalExpression { operator, .. } => operator.as_str(),
        _ => return false,
    };
    let has = |op: &str| outer_op == op || inner_op == op;
    has("??") && (has("||") || has("&&"))
}

fn is_naming_operator(op: &str) -> bool {
    matches!(op, "=" | "&&=" | "||=" | "??=")
}

fn names_what_it_stores(tree: &JsTree, target: NodeId, value: Option<NodeId>) -> bool {
    matches!(tree.kind(target), Js::Identifier { .. }) && is_anonymous_definition(tree, value)
}

/// `parens_required`: whether `paren_node`, positioned within `parent` and wrapping `inner`, must
/// be parenthesized.
pub fn parens_required(tree: &JsTree, inner: NodeId, parent: Option<NodeId>, paren_node: NodeId) -> bool {
    let Some(parent) = parent else { return false };
    let inner_p = expression_precedence(tree, inner);
    let inner_kind = tree.kind(inner);
    match tree.kind(parent) {
        Js::BinaryExpression { left, operator, right } | Js::LogicalExpression { left, operator, right } => {
            let outer_p = binary_precedence(operator);
            if operator == "**"
                && *left == Some(paren_node)
                && (matches!(inner_kind, Js::UnaryExpression { .. } | Js::AwaitExpression { .. })
                    || matches!(inner_kind, Js::UpdateExpression { prefix: true, .. })
                    || is_negated_literal(tree, inner))
            {
                return true;
            }
            if nullish_logical_conflict(tree, operator, inner) {
                return true;
            }
            if inner_p > outer_p {
                return false;
            }
            if inner_p < outer_p {
                return true;
            }
            if operator == "**" {
                return *left == Some(paren_node);
            }
            *right == Some(paren_node)
        }
        Js::UnaryExpression { operator, .. } => {
            if (operator == "+" || operator == "-") && leading_sign(tree, inner) == operator.chars().next() {
                return true;
            }
            inner_p < UNARY_PRECEDENCE
        }
        Js::AwaitExpression { .. } => inner_p < UNARY_PRECEDENCE,
        Js::ConditionalExpression { test, .. } => {
            if *test == Some(paren_node) {
                return inner_p <= CONDITIONAL_PRECEDENCE;
            }
            inner_p < ASSIGN_PRECEDENCE
        }
        Js::AssignmentExpression { left, operator, right } => {
            if *left == Some(paren_node) {
                return paren_node != inner && is_naming_operator(operator) && names_what_it_stores(tree, inner, *right);
            }
            inner_p < ASSIGN_PRECEDENCE
        }
        Js::AssignmentPattern { left, right } if *left == Some(paren_node) => {
            paren_node != inner && names_what_it_stores(tree, inner, *right)
        }
        Js::MemberExpression { object, computed, .. } => {
            if *object == Some(paren_node) {
                if paren_node != inner && has_optional_in_spine(tree, inner) {
                    return true;
                }
                if let Js::NumericLiteral { .. } = inner_kind {
                    return is_negated_literal(tree, inner) || !computed;
                }
                if !matches!(
                    inner_kind,
                    Js::Identifier { .. } | Js::MemberExpression { .. } | Js::CallExpression { .. } | Js::ArrayExpression { .. }
                ) {
                    return inner_p < PRIMARY_PRECEDENCE;
                }
            }
            false
        }
        Js::CallExpression { callee: slot, .. } | Js::TaggedTemplateExpression { tag: slot, .. } => {
            if *slot == Some(paren_node) {
                if paren_node != inner && has_optional_in_spine(tree, inner) {
                    return true;
                }
                return inner_p < PRIMARY_PRECEDENCE;
            }
            false
        }
        Js::NewExpression { callee, .. } => {
            if *callee == Some(paren_node) {
                return !safe_new_callee(tree, inner);
            }
            false
        }
        Js::ClassExpression { super_class, .. } | Js::ClassDeclaration { super_class, .. } => {
            if *super_class == Some(paren_node) {
                return inner_p < PRIMARY_PRECEDENCE;
            }
            false
        }
        _ => false,
    }
}

/// `needs_parens`: whether `child`, in a slot of `parent`, must be wrapped in parentheses.
pub fn needs_parens(tree: &JsTree, child: NodeId, parent: Option<NodeId>) -> bool {
    if let Js::ParenthesizedExpression { .. } = tree.kind(child) {
        return false;
    }
    parens_required(tree, child, parent, child)
}

/// `left_spine`: the nodes whose first token is also the first token of `expr`, outermost first.
pub fn left_spine(tree: &JsTree, expr: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut node = Some(expr);
    while let Some(n) = node {
        out.push(n);
        node = match tree.kind(n) {
            Js::MemberExpression { object, .. } => *object,
            Js::CallExpression { callee, .. } => *callee,
            Js::TaggedTemplateExpression { tag, .. } => *tag,
            Js::BinaryExpression { left, .. } | Js::LogicalExpression { left, .. } | Js::AssignmentExpression { left, .. } => *left,
            Js::ConditionalExpression { test, .. } => *test,
            Js::SequenceExpression { expressions } => expressions.first().copied(),
            Js::UpdateExpression { argument, prefix: false, .. } => *argument,
            _ => None,
        };
    }
    out
}

fn opens_a_let_declaration_here(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::MemberExpression { computed: true, object: Some(object), .. } => {
            matches!(tree.kind(*object), Js::Identifier { name, .. } if name == "let")
        }
        _ => false,
    }
}

/// `opens_a_let_declaration`: whether `expr` begins with the two tokens `let [`.
pub fn opens_a_let_declaration(tree: &JsTree, expr: NodeId) -> bool {
    left_spine(tree, expr).into_iter().any(|n| opens_a_let_declaration_here(tree, n))
}

/// `opens_with_let`.
pub fn opens_with_let(tree: &JsTree, expr: NodeId) -> bool {
    left_spine(tree, expr).into_iter().any(|n| matches!(tree.kind(n), Js::Identifier { name, .. } if name == "let"))
}

/// `is_the_name_async`.
pub fn is_the_name_async(tree: &JsTree, expr: NodeId) -> bool {
    matches!(tree.kind(expr), Js::Identifier { name, .. } if name == "async")
}

/// `reads_an_in_operator`: whether `expr` holds an `in` that the head of a `for` would read as
/// its own. One frame of the reference per level; answers `false` once the tree has failed.
pub fn reads_an_in_operator(tree: &mut JsTree, expr: Option<NodeId>) -> bool {
    let Some(expr) = expr else {
        tree.probe(1);
        return false;
    };
    if !tree.enter(1) {
        return false;
    }
    let result = reads_in(tree, expr);
    tree.leave(1);
    result
}

fn reads_in(tree: &mut JsTree, expr: NodeId) -> bool {
    let children: Vec<Option<NodeId>> = match tree.kind(expr) {
        Js::BinaryExpression { operator, .. } if operator == "in" => return true,
        Js::AssignmentExpression { left, right, .. } | Js::BinaryExpression { left, right, .. } | Js::LogicalExpression { left, right, .. } => {
            vec![*left, *right]
        }
        Js::ConditionalExpression { test, consequent, alternate } => vec![*test, *consequent, *alternate],
        Js::SequenceExpression { expressions } => expressions.iter().map(|e| Some(*e)).collect(),
        Js::AwaitExpression { argument } | Js::UpdateExpression { argument, .. } | Js::YieldExpression { argument, .. } => vec![*argument],
        Js::UnaryExpression { operand, .. } => vec![*operand],
        Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => vec![*callee],
        Js::TaggedTemplateExpression { tag, .. } => vec![*tag],
        Js::MemberExpression { object, .. } => vec![*object],
        Js::ArrowFunctionExpression { body, .. } => vec![*body],
        _ => return false,
    };
    for child in children {
        if reads_an_in_operator(tree, child) {
            return true;
        }
        if tree.failed() {
            return false;
        }
    }
    false
}

/// `statement_needs_parens`: whether an expression statement made of `expr` has to be bracketed.
pub fn statement_needs_parens(tree: &JsTree, expr: NodeId) -> bool {
    left_spine(tree, expr).into_iter().any(|n| {
        matches!(
            tree.kind(n),
            Js::ObjectExpression { .. } | Js::FunctionExpression { .. } | Js::ClassExpression { .. } | Js::ObjectPattern { .. }
        ) || opens_a_let_declaration_here(tree, n)
    })
}

/// `for_initializer_needs_parens`.
pub fn for_initializer_needs_parens(tree: &mut JsTree, expr: NodeId) -> bool {
    opens_a_let_declaration(tree, expr) || reads_an_in_operator(tree, Some(expr))
}

/// `for_in_target_needs_parens`.
pub fn for_in_target_needs_parens(tree: &JsTree, expr: NodeId) -> bool {
    opens_a_let_declaration(tree, expr)
}

/// `for_of_target_needs_parens`.
pub fn for_of_target_needs_parens(tree: &JsTree, expr: NodeId) -> bool {
    opens_with_let(tree, expr) || is_the_name_async(tree, expr)
}
