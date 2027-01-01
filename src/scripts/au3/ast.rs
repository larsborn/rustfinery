//! Accessors over the AutoIt3 node model: a port of `refinery.lib.scripts.au3.ast`. Small, total
//! functions that read a shape out of a node without interpreting it.

use super::model::*;
use crate::scripts::base::NodeId;

/// `enclosing_function`: the function whose body holds the node, or `None` at script level.
pub fn enclosing_function(tree: &Au3Tree, node: NodeId) -> Option<NodeId> {
    let mut cursor = tree.parent(node);
    while let Some(current) = cursor {
        if tree.is_function(current) {
            return Some(current);
        }
        cursor = tree.parent(current);
    }
    None
}

/// `unwrap_parens`: unwraps nested parentheses, stopping at an empty one.
pub fn unwrap_parens(tree: &Au3Tree, node: Option<NodeId>) -> Option<NodeId> {
    let mut node = node;
    while let Some(current) = node {
        match tree.kind(current) {
            Au3::ParenExpression { expression: Some(inner) } => node = Some(*inner),
            _ => break,
        }
    }
    node
}

/// `scope_bodies`: the script paired with `None`, then every function declaration in walk
/// order. The body of a scope is `tree.body(owner)`, where the owner is the script or the
/// function.
pub fn scope_bodies(tree: &Au3Tree, root: NodeId) -> Vec<(Option<NodeId>, NodeId)> {
    let mut scopes = vec![(None, root)];
    for node in tree.walk(root) {
        if tree.is_function(node) {
            scopes.push((Some(node), node));
        }
    }
    scopes
}

/// `scope_nodes`: every node of the subtrees of one statement list in source order, without
/// the nodes below a nested function declaration.
pub fn scope_nodes(tree: &Au3Tree, body: &[NodeId]) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack: Vec<NodeId> = body.iter().rev().copied().collect();
    let mut children = Vec::new();
    while let Some(node) = stack.pop() {
        out.push(node);
        if tree.is_function(node) {
            continue;
        }
        children.clear();
        tree.children_into(node, &mut children);
        stack.extend(children.iter().rev());
    }
    out
}

/// `statement_lists`: every nested statement list a statement holds, as the node owning the
/// list and the field naming it. The lists of a function declaration are absent.
pub fn statement_lists(tree: &Au3Tree, statement: NodeId) -> Vec<(NodeId, &'static str)> {
    let mut out = Vec::new();
    match tree.kind(statement) {
        Au3::IfStatement { elseifs, has_else, .. } => {
            out.push((statement, "body"));
            for elseif in elseifs {
                out.push((*elseif, "body"));
            }
            if *has_else {
                out.push((statement, "else_body"));
            }
        }
        Au3::WhileStatement { .. }
        | Au3::DoUntilStatement { .. }
        | Au3::ForStatement { .. }
        | Au3::ForInStatement { .. }
        | Au3::WithStatement { .. } => out.push((statement, "body")),
        Au3::SelectStatement { cases } | Au3::SwitchStatement { cases, .. } => {
            for case in cases {
                out.push((*case, "body"));
            }
        }
        _ => {}
    }
    out
}

/// The statements of the list a pair of `statement_lists` names.
pub fn statement_list(tree: &Au3Tree, owner: NodeId, field: &str) -> Vec<NodeId> {
    tree.list(owner, field).unwrap_or_default().into_iter().flatten().collect()
}

/// `owning_statement`: the innermost statement that holds the node.
pub fn owning_statement(tree: &Au3Tree, node: NodeId) -> Option<NodeId> {
    let mut cursor = tree.parent(node);
    while let Some(current) = cursor {
        if tree.kind(current).is_statement() {
            return Some(current);
        }
        cursor = tree.parent(current);
    }
    None
}

/// `is_write_occurrence`: whether this occurrence of a variable is one a store writes.
pub fn is_write_occurrence(tree: &Au3Tree, node: NodeId) -> bool {
    let Some(parent) = tree.parent(node) else { return false };
    match tree.kind(parent) {
        Au3::VariableDeclarator { variable, .. }
        | Au3::EnumDeclarator { variable, .. }
        | Au3::Parameter { variable, .. }
        | Au3::ReDimTarget { variable, .. }
        | Au3::ForStatement { variable, .. }
        | Au3::ForInStatement { variable, .. } => *variable == Some(node),
        Au3::Assignment { target, .. } => store_target_variable(tree, *target) == Some(node),
        _ => false,
    }
}

/// `reads_what_it_writes`: whether this write occurrence also reads the name it writes.
pub fn reads_what_it_writes(tree: &Au3Tree, node: NodeId) -> bool {
    let Some(parent) = tree.parent(node) else { return false };
    match tree.kind(parent) {
        Au3::Assignment { target, operator, .. } => *operator != "=" && store_target_variable(tree, *target) == Some(node),
        Au3::ReDimTarget { variable, .. } => *variable == Some(node),
        Au3::ForStatement { variable, .. } => *variable == Some(node),
        _ => false,
    }
}

/// `store_target_variable`: the variable a store writes through.
pub fn store_target_variable(tree: &Au3Tree, target: Option<NodeId>) -> Option<NodeId> {
    let mut cursor = unwrap_parens(tree, target);
    loop {
        let current = cursor?;
        match tree.kind(current) {
            Au3::Variable { .. } => return Some(current),
            Au3::ArrayAccess { array, .. } => cursor = unwrap_parens(tree, *array),
            Au3::MemberAccess { object, .. } => cursor = unwrap_parens(tree, *object),
            _ => return None,
        }
    }
}

/// `direct_callee`: the identifier a call names directly.
pub fn direct_callee(tree: &Au3Tree, call: NodeId) -> Option<NodeId> {
    let Au3::Call { callee, .. } = tree.kind(call) else { return None };
    let callee = unwrap_parens(tree, Some((*callee)?))?;
    match tree.kind(callee) {
        Au3::Identifier { .. } => Some(callee),
        _ => None,
    }
}

/// The lowercase name of the identifier a call names directly.
pub fn direct_callee_name(tree: &Au3Tree, call: NodeId) -> Option<&str> {
    match tree.kind(direct_callee(tree, call)?) {
        Au3::Identifier { name, .. } => Some(name),
        _ => None,
    }
}

/// `in_callee_position`: whether the node is the callee of a call, through any number of
/// parentheses.
pub fn in_callee_position(tree: &Au3Tree, node: NodeId) -> bool {
    let mut cursor = node;
    let mut parent = tree.parent(cursor);
    while let Some(current) = parent {
        if !matches!(tree.kind(current), Au3::ParenExpression { .. }) {
            break;
        }
        cursor = current;
        parent = tree.parent(cursor);
    }
    match parent.map(|p| tree.kind(p)) {
        Some(Au3::Call { callee, .. }) => *callee == Some(cursor),
        _ => false,
    }
}

/// `in_declaration_initializer`: whether the node sits where a declarator initializes, inside
/// its initializer through array literals alone.
pub fn in_declaration_initializer(tree: &Au3Tree, node: NodeId) -> bool {
    let mut cursor = node;
    let mut parent = tree.parent(cursor);
    while let Some(current) = parent {
        if !matches!(tree.kind(current), Au3::ArrayLiteral { .. }) {
            break;
        }
        cursor = current;
        parent = tree.parent(cursor);
    }
    match parent.map(|p| tree.kind(p)) {
        Some(Au3::VariableDeclarator { initializer, .. }) => *initializer == Some(cursor),
        _ => false,
    }
}

/// `contains_a_call`.
pub fn contains_a_call(tree: &Au3Tree, node: NodeId) -> bool {
    tree.walk(node).into_iter().any(|item| tree.is_call(item))
}

/// `contains_an_array_literal`.
pub fn contains_an_array_literal(tree: &Au3Tree, node: NodeId) -> bool {
    tree.walk(node).into_iter().any(|item| matches!(tree.kind(item), Au3::ArrayLiteral { .. }))
}

/// `byref_arguments`: the variables the arguments hand into the `ByRef` parameters of the
/// function, position by position, through any number of parentheses.
pub fn byref_arguments(tree: &Au3Tree, function: NodeId, arguments: &[NodeId]) -> Vec<NodeId> {
    let mut out = Vec::new();
    for (parameter, argument) in tree.params(function).iter().zip(arguments) {
        if !matches!(tree.kind(*parameter), Au3::Parameter { by_ref: true, .. }) {
            continue;
        }
        if let Some(node) = unwrap_parens(tree, Some(*argument)) {
            if tree.is_variable(node) {
                out.push(node);
            }
        }
    }
    out
}
