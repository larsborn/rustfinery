//! The writes no reading of one script attributes to a name: a port of
//! `refinery.lib.scripts.ps1.analysis.opaque`.

use crate::scripts::base::NodeId;
use crate::scripts::ps1::ast;
use crate::scripts::ps1::model::*;

use super::naming::{unreadable_name_target, NameTarget};

/// `_UNREADABLE_CODE_COMMANDS`.
const UNREADABLE_CODE_COMMANDS: [&str; 1] = ["invoke-expression"];

/// `_NO_NEW_SCOPE_COMMANDS`.
const NO_NEW_SCOPE_COMMANDS: [&str; 1] = ["invoke-command"];

/// `writes_nobody_can_attribute`.
pub fn writes_nobody_can_attribute(tree: &Ps1Tree, node: NodeId) -> bool {
    if unreadable_name_target(tree, node) == Some(NameTarget::Local) {
        return true;
    }
    runs_unreadable_code(tree, node)
}

/// `runs_unreadable_code`.
pub fn runs_unreadable_code(tree: &Ps1Tree, node: NodeId) -> bool {
    let Ps1::CommandInvocation { name, invocation_operator, .. } = tree.kind(node) else { return false };
    let command = ast::resolve_command_name(tree, node);
    if let Some(command) = command.as_deref() {
        if UNREADABLE_CODE_COMMANDS.contains(&command) {
            return true;
        }
        if NO_NEW_SCOPE_COMMANDS.contains(&command) && ast::switch_setting(tree, node, "nonewscope") != Some(false) {
            return true;
        }
    }
    invocation_operator == "." && name.is_some_and(|n| !matches!(tree.kind(n), Ps1::ScriptBlock { .. }))
}
