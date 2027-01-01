//! `semantics/check_ast.py`: the checker of parse trees for misplaced `break`/`continue` and
//! improper augmented assignments.
//!
//! Python appends the text of the offending subtree to the errors; `code_deparse` writes the
//! errors to its output and then raises `SourceWalkerError`, so the texts are never seen and
//! only their presence is recorded here.

use crate::error::Result;

use super::super::super::tree::Node;
use super::helper::NodeExt;

/// `checker(ast, in_loop, errors)`
pub fn checker(ast: &Node, in_loop: bool, errors: &mut Vec<String>) -> Result<()> {
    let kind = ast.k();
    let in_loop = in_loop || kind.starts_with("while") || kind.starts_with("async_for") || kind.starts_with("for");
    if (kind == "aug_assign1" || kind == "aug_assign2") && ast.at(0)?.at(0)?.is("and") {
        errors.push("improper augmented assignment".into());
    }
    for node in ast.children() {
        if !in_loop && node.is_in(&["continue", "break"]) {
            errors.push("not in loop".into());
        }
        if node.is_tree() {
            checker(&node, in_loop, errors)?;
        }
    }
    Ok(())
}
