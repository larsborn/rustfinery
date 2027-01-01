//! Runtime strict-vs-sloppy divergence detection for reflection inlining: a port of
//! `refinery.lib.scripts.js.deobfuscation.strict_divergence`.
//!
//! The reflection transform inlines payloads from always-sloppy surfaces into their call site.
//! When that site runs in strict mode, splicing sloppy-only code there can change behavior, so the
//! inlining must be declined. [`diverges_under_strict`] composes the strict parse errors with the
//! runtime divergence rules R0 to R7 of the reference.

use std::collections::HashSet;

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::judgments::container_literal_access_is_plain;
use crate::scripts::js::analysis::model::{has_mapped_arguments, is_direct_eval_call, is_member_write_target, reference_role, BindingKind, Role, SemanticModel};
use crate::scripts::js::model::{strip_parens, Js, JsTree, SCRIPT_CONTEXT};
use crate::scripts::js::strict::collect_strict_violations;

/// `_POISON_PILL_PROPERTIES`.
const POISON_PILL_PROPERTIES: [&str; 3] = ["caller", "callee", "arguments"];

/// `diverges_under_strict`: whether the reflected body `parsed`, global sloppy code, would behave
/// differently if it ran in strict mode. `model` is a semantic model built over `parsed`;
/// `site_resolved` names the identifiers a pack substitution resolved to a binding defined at the
/// call site.
pub fn diverges_under_strict(tree: &JsTree, parsed: NodeId, model: &SemanticModel, site_resolved: &HashSet<String>) -> bool {
    !collect_strict_violations(tree, parsed, true, false, SCRIPT_CONTEXT).is_empty()
        || has_direct_eval(tree, parsed)
        || references_this(tree, parsed)
        || writes_free_name(tree, parsed, model, site_resolved)
        || writes_unsafe_member(tree, parsed)
        || has_block_function(tree, parsed)
        || has_mapped_arguments_anywhere(tree, parsed)
        || reads_poison_pill(tree, parsed)
}

/// `_has_direct_eval` (R0).
pub fn has_direct_eval(tree: &JsTree, parsed: NodeId) -> bool {
    tree.walk(parsed).into_iter().any(|node| is_direct_eval_call(tree, node))
}

/// `_references_this` (R2).
pub fn references_this(tree: &JsTree, parsed: NodeId) -> bool {
    tree.walk(parsed).into_iter().any(|node| matches!(tree.kind(node), Js::ThisExpression {}))
}

/// `_writes_free_name` (R3).
pub fn writes_free_name(tree: &JsTree, parsed: NodeId, model: &SemanticModel, site_resolved: &HashSet<String>) -> bool {
    for node in tree.walk(parsed) {
        let Js::Identifier { name, .. } = tree.kind(node) else { continue };
        if !model.is_reference(tree, node) {
            continue;
        }
        if reference_role(tree, node) == Role::Read {
            continue;
        }
        if site_resolved.contains(name) {
            continue;
        }
        match model.resolve(tree, node) {
            None => return true,
            Some(binding) if model.arena[binding].kind == BindingKind::ImplicitGlobal => return true,
            Some(_) => {}
        }
    }
    false
}

/// `_writes_unsafe_member` (R4).
pub fn writes_unsafe_member(tree: &JsTree, parsed: NodeId) -> bool {
    for node in tree.walk(parsed) {
        if let Js::MemberExpression { object, .. } = tree.kind(node) {
            if is_member_write_target(tree, node) && !fresh_writable_base(tree, *object) {
                return true;
            }
        }
    }
    false
}

/// `_fresh_writable_base`.
fn fresh_writable_base(tree: &JsTree, base: Option<NodeId>) -> bool {
    let inner = strip_parens(tree, base);
    if inner.is_some_and(|n| matches!(tree.kind(n), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. })) {
        return false;
    }
    container_literal_access_is_plain(tree, inner)
}

/// `_has_block_function` (R5).
pub fn has_block_function(tree: &JsTree, parsed: NodeId) -> bool {
    for node in tree.walk(parsed) {
        if !matches!(tree.kind(node), Js::FunctionDeclaration { .. }) {
            continue;
        }
        let Some(parent) = tree.parent(node) else { continue };
        match tree.kind(parent) {
            Js::SwitchCase { .. } => return true,
            Js::BlockStatement { .. } => {
                let around = tree.parent(parent);
                if !around.is_some_and(|a| tree.kind(a).is_function()) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// `_has_mapped_arguments` (R6).
pub fn has_mapped_arguments_anywhere(tree: &JsTree, parsed: NodeId) -> bool {
    tree.walk(parsed).into_iter().any(|node| has_mapped_arguments(tree, node, false))
}

/// `_reads_poison_pill` (R7).
pub fn reads_poison_pill(tree: &JsTree, parsed: NodeId) -> bool {
    tree.walk(parsed).into_iter().any(|node| member_name(tree, node).is_some_and(|name| POISON_PILL_PROPERTIES.contains(&name.as_str())))
}

/// `_member_name`: the statically known property name a member designates.
fn member_name(tree: &JsTree, member: NodeId) -> Option<String> {
    let Js::MemberExpression { property, computed, .. } = tree.kind(member) else { return None };
    let property = (*property)?;
    match (computed, tree.kind(property)) {
        (true, Js::StringLiteral { value, .. }) => value.clone(),
        (false, Js::Identifier { name, .. }) => Some(name.clone()),
        _ => None,
    }
}
