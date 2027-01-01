//! The single route by which a PowerShell cleanup pass puts one part of the tree in another's
//! place: a port of `refinery.lib.scripts.ps1.deobfuscation.substitution`.
//!
//! A `Part` of the reference (a node, nothing, or a list of either) is a slice of node ids here:
//! `None` is the empty slice, a list is flattened by the caller.
//!
//! Public API: [`carried_redirections`], [`carried_binding_failures`], [`may_substitute`],
//! [`substituted`] (the verdict for a `visit_X` that returns a replacement), [`substitute`]
//! (`_replace_in_parent` behind the rule), [`substitute_field`], [`substitute_list`],
//! [`substitute_statement`], [`substitute_statements`], [`may_substitute_statement`].
//! Field names are `&'static str` (the field of a `BodyEdit`). `may_substitute_statement` with an
//! empty replacement raises `ValueError` in the reference: here the failure is noted on the tree
//! and the answer is `false`.

use std::any::Any;
use std::collections::HashSet;

use crate::error::Error;
use crate::scripts::base::analysis::cfg::Flow;
use crate::scripts::base::NodeId;
use crate::scripts::ps1::analysis::dataflow::{FlowGraphs, VariableFlow};
use crate::scripts::ps1::analysis::environment::takes_a_read_the_environment_owns;
use crate::scripts::ps1::ast::binding_fails;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::removal::{land, land_together, raisers_a_splice_moves, rescopes_a_handler};

/// `carried_redirections`: every redirection written anywhere in the subtrees at `parts`.
pub fn carried_redirections(tree: &Ps1Tree, parts: &[NodeId]) -> Vec<NodeId> {
    let mut found = Vec::new();
    for &part in parts {
        for descendant in tree.walk(part) {
            match tree.kind(descendant) {
                Ps1::CommandInvocation { redirections, .. } | Ps1::PipelineElement { redirections, .. } => {
                    found.extend(redirections.iter().copied())
                }
                _ => {}
            }
        }
    }
    found
}

/// `carried_binding_failures`: every invocation in the subtrees at `parts` the binder rejects.
pub fn carried_binding_failures(tree: &Ps1Tree, parts: &[NodeId]) -> Vec<NodeId> {
    let mut found = Vec::new();
    for &part in parts {
        for descendant in tree.walk(part) {
            if matches!(tree.kind(descendant), Ps1::CommandInvocation { .. }) && binding_fails(tree, descendant) {
                found.push(descendant);
            }
        }
    }
    found
}

/// `may_substitute`: whether `installed` may take the place of `removed` without losing what the
/// original wrote; `moved` names nodes lifted out of `removed` and installed elsewhere.
pub fn may_substitute(tree: &Ps1Tree, removed: &[NodeId], installed: &[NodeId], moved: &[NodeId]) -> bool {
    let mut lost = carried_redirections(tree, removed);
    lost.extend(carried_binding_failures(tree, removed));
    if lost.is_empty() {
        return true;
    }
    let mut kept: HashSet<NodeId> = HashSet::new();
    kept.extend(carried_redirections(tree, installed));
    kept.extend(carried_redirections(tree, moved));
    kept.extend(carried_binding_failures(tree, installed));
    kept.extend(carried_binding_failures(tree, moved));
    lost.iter().all(|node| kept.contains(node))
}

/// `substituted`: the replacement a `visit_X` method may return for `old`, or `None`.
pub fn substituted<F: Flow<Ps1> + FlowGraphs>(
    tree: &Ps1Tree,
    old: NodeId,
    new: Option<NodeId>,
    moved: &[NodeId],
    flow: Option<&VariableFlow<F>>,
    options: Option<&dyn Any>,
) -> Option<NodeId> {
    let new = new?;
    if !may_substitute(tree, &[old], &[new], moved) || takes_a_read_the_environment_owns(tree, old, flow, options) {
        return None;
    }
    Some(new)
}

/// `substitute`: puts `new` where `old` stands, reporting whether it landed.
pub fn substitute(tree: &mut Ps1Tree, old: NodeId, new: NodeId, moved: &[NodeId]) -> bool {
    may_substitute(tree, &[old], &[new], moved) && tree.replace_in_parent(old, new)
}

/// `substitute_field`: puts `new` in the single-node field `parent.<attr>`; `None` clears it.
pub fn substitute_field(tree: &mut Ps1Tree, parent: NodeId, attr: &str, new: Option<NodeId>) -> bool {
    let old = tree.child(parent, attr);
    let removed: Vec<NodeId> = old.into_iter().collect();
    let installed: Vec<NodeId> = new.into_iter().collect();
    if !may_substitute(tree, &removed, &installed, &[]) {
        return false;
    }
    tree.set_child(parent, attr, new);
    true
}

/// `substitute_list`: replaces the contents of the child list `parent.<attr>` with `items`.
pub fn substitute_list(tree: &mut Ps1Tree, parent: NodeId, attr: &str, items: Vec<NodeId>) -> bool {
    let old: Vec<NodeId> = tree.list(parent, attr).unwrap_or_default().into_iter().flatten().collect();
    if !may_substitute(tree, &old, &items, &[]) {
        return false;
    }
    tree.set_child_list(parent, attr, items);
    true
}

/// `substitute_statement`: puts `replacement` where `statement` stands in `container.body`.
pub fn substitute_statement(
    tree: &mut Ps1Tree,
    container: NodeId,
    statement: NodeId,
    replacement: &[NodeId],
    moved: &[NodeId],
) -> bool {
    if !may_substitute_statement(tree, container, statement, replacement, moved) {
        return false;
    }
    land(tree, container, "body", statement, replacement)
}

/// `substitute_statements`: [`substitute_statement`] for several statements of `container.body`
/// at once, returning the ones that landed.
pub fn substitute_statements(
    tree: &mut Ps1Tree,
    container: NodeId,
    substitutions: Vec<(NodeId, Vec<NodeId>)>,
) -> Vec<(NodeId, Vec<NodeId>)> {
    let mut granted = Vec::new();
    for (statement, replacement) in substitutions {
        if may_substitute_statement(tree, container, statement, &replacement, &[]) {
            granted.push((statement, replacement));
        }
    }
    if granted.is_empty() || !land_together(tree, container, "body", &granted) {
        return Vec::new();
    }
    granted
}

/// `may_substitute_statement`: whether [`substitute_statement`] would land, asked without editing.
pub fn may_substitute_statement(
    tree: &mut Ps1Tree,
    container: NodeId,
    statement: NodeId,
    replacement: &[NodeId],
    moved: &[NodeId],
) -> bool {
    if replacement.is_empty() {
        tree.fail_with(Error::Value("an empty replacement is a removal; open a Ps1RemovalPlan for it".into()));
        return false;
    }
    if !may_substitute(tree, &[statement], replacement, moved) {
        return false;
    }
    if rescopes_a_handler(tree, replacement) {
        return false;
    }
    let body: Vec<NodeId> = tree.kind(container).body_list().map(<[NodeId]>::to_vec).unwrap_or_default();
    raisers_a_splice_moves(tree, &body, replacement).is_empty()
}
