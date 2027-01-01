//! Shared statement-list rebuilding: a port of
//! `refinery.lib.scripts.au3.deobfuscation.helpers`.

use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::base::NodeId;

/// `Replacement`: the statements that take the place of a statement, or `None` to keep it.
pub trait Replace {
    fn replace(&mut self, tree: &mut Au3Tree, statement: NodeId, scope: Option<NodeId>) -> Option<Vec<NodeId>>;
}

/// `rebuild_statements`: rebuilds the statement list `attr` of `parent`, replacing statements
/// and descending into the nested lists of those it keeps. Whether anything changed.
pub fn rebuild_statements<R: Replace + ?Sized>(tree: &mut Au3Tree, parent: NodeId, attr: &str, scope: Option<NodeId>, replace: &mut R) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let mut surviving = Vec::new();
    let mut changed = false;
    for statement in ast::statement_list(tree, parent, attr) {
        if tree.failed() {
            break;
        }
        if let Some(replacement) = replace.replace(tree, statement, scope) {
            surviving.extend(replacement);
            changed = true;
            continue;
        }
        surviving.push(statement);
        if rebuild_nested(tree, statement, scope, replace) {
            changed = true;
        }
    }
    if changed && !tree.failed() {
        tree.set_child_list(parent, attr, surviving);
    }
    tree.leave(1);
    changed
}

/// `rebuild_nested`: rebuilds every statement list nested in the statement, and the body of a
/// function declaration in the scope of that function.
pub fn rebuild_nested<R: Replace + ?Sized>(tree: &mut Au3Tree, statement: NodeId, scope: Option<NodeId>, replace: &mut R) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let mut changed = false;
    for (owner, nested) in ast::statement_lists(tree, statement) {
        if rebuild_statements(tree, owner, nested, scope, replace) {
            changed = true;
        }
    }
    if tree.is_function(statement) && rebuild_statements(tree, statement, "body", Some(statement), replace) {
        changed = true;
    }
    tree.leave(1);
    changed
}
