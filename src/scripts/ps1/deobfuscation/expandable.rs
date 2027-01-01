//! Hoist void subexpressions out of expandable strings: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.expandable` (`Ps1ExpandableStringHoist`).
//!
//! The string becomes the literal of its text parts and the statements its subexpressions hold
//! move before the statement, where only constants are evaluated ahead of the string and the
//! statement evaluates it exactly once. The body of a container is read anew at every step, since
//! the reference iterates the list object that every edit splices in place.

use std::collections::HashSet;

use crate::scripts::base::{NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::values::{evaluate, make_string_literal};
use crate::scripts::ps1::ast::{get_body, in_evaluation_order, may_be_skipped_by_a_short_circuit, writes_nothing_as_a_statement};
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::substitution::{may_substitute, may_substitute_statement, substitute, substitute_statement};

/// The class `Ps1ExpandableStringHoist`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1ExpandableStringHoist", || Box::new(ExpandableStringHoist::new()))
}

/// `_STATEMENTS_EVALUATED_ONCE`.
fn evaluated_once(kind: &Ps1) -> bool {
    matches!(kind, Ps1::ExpressionStatement { .. } | Ps1::Pipeline { .. })
}

/// `_is_constant`.
fn is_constant(tree: &Ps1Tree, node: NodeId) -> bool {
    let outcome = evaluate(tree, Some(node));
    !outcome.may_throw() && !outcome.value.is_unknown()
}

/// `_runs_once_with`.
fn runs_once_with(tree: &Ps1Tree, node: NodeId, stmt: NodeId) -> bool {
    if !evaluated_once(tree.kind(stmt)) {
        return false;
    }
    let mut cursor = tree.parent(node);
    while cursor != Some(stmt) {
        let Some(c) = cursor else { return false };
        let kind = tree.kind(c);
        if kind.is_code() || matches!(kind, Ps1::Block { .. }) {
            return false;
        }
        if kind.is_statement() && !evaluated_once(kind) {
            return false;
        }
        cursor = tree.parent(c);
    }
    !may_be_skipped_by_a_short_circuit(tree, node)
}

/// `_ancestors_up_to`.
fn ancestors_up_to(tree: &Ps1Tree, node: NodeId, stmt: NodeId) -> Vec<NodeId> {
    let mut found = Vec::new();
    let mut cursor = tree.parent(node);
    while let Some(c) = cursor {
        if c == stmt {
            break;
        }
        found.push(c);
        cursor = tree.parent(c);
    }
    found
}

/// `_Rewrite`.
struct Rewrite {
    string: NodeId,
    literal: NodeId,
    moved: Vec<NodeId>,
}

/// `Ps1ExpandableStringHoist`.
#[derive(Default)]
pub struct ExpandableStringHoist {
    state: TransformerState,
}

impl ExpandableStringHoist {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_is_void_statement`.
    fn is_void_statement(tree: &Ps1Tree, stmt: NodeId) -> bool {
        match tree.kind(stmt) {
            Ps1::ExpressionStatement { expression } => writes_nothing_as_a_statement(tree, *expression),
            _ => false,
        }
    }

    /// `_runs_first`.
    fn runs_first(tree: &Ps1Tree, node: NodeId, stmt: NodeId, rewritten: &HashSet<NodeId>) -> bool {
        let mut holding: HashSet<NodeId> = HashSet::new();
        let mut cursor = tree.parent(node);
        while let Some(c) = cursor {
            holding.insert(c);
            if c == stmt {
                break;
            }
            cursor = tree.parent(c);
        }
        for evaluated in in_evaluation_order(tree, stmt) {
            if evaluated == node {
                return true;
            }
            let parent = tree.parent(evaluated);
            if holding.contains(&evaluated) {
                continue;
            }
            match parent {
                Some(p) if holding.contains(&p) => {}
                _ => continue,
            }
            if matches!(tree.kind(evaluated), Ps1::CommandArgument { .. }) {
                holding.insert(evaluated);
                continue;
            }
            if !rewritten.contains(&evaluated) && !is_constant(tree, evaluated) {
                return false;
            }
        }
        true
    }

    /// `_planned_rewrites`.
    fn planned_rewrites(tree: &mut Ps1Tree, stmt: NodeId) -> Vec<Rewrite> {
        let mut rewrites = Vec::new();
        let mut rewritten: HashSet<NodeId> = HashSet::new();
        for node in tree.walk_in_order(stmt) {
            let Ps1::ExpandableString { parts, .. } = tree.kind(node) else { continue };
            let parts = parts.clone();
            if ancestors_up_to(tree, node, stmt).iter().any(|a| rewritten.contains(a)) {
                continue;
            }
            if !parts.iter().all(|&p| matches!(tree.kind(p), Ps1::StringLiteral { .. } | Ps1::SubExpression { .. })) {
                continue;
            }
            let subs: Vec<NodeId> = parts.iter().copied().filter(|&p| matches!(tree.kind(p), Ps1::SubExpression { .. })).collect();
            if subs.is_empty() {
                continue;
            }
            let bodies: Vec<Vec<NodeId>> =
                subs.iter().map(|&s| tree.kind(s).body_list().map(<[NodeId]>::to_vec).unwrap_or_default()).collect();
            if !bodies.iter().all(|body| body.iter().all(|&s| Self::is_void_statement(tree, s))) {
                continue;
            }
            let text: String = parts.iter().filter_map(|&p| match tree.kind(p) {
                Ps1::StringLiteral { value, .. } => Some(value.as_str()),
                _ => None,
            }).collect();
            let literal = make_string_literal(tree, &text);
            let moved: Vec<NodeId> = bodies.into_iter().flatten().collect();
            if !moved.is_empty() && !(runs_once_with(tree, node, stmt) && Self::runs_first(tree, node, stmt, &rewritten)) {
                continue;
            }
            if !may_substitute(tree, &[node], &[literal], &moved) {
                continue;
            }
            rewrites.push(Rewrite { string: node, literal, moved });
            rewritten.insert(node);
        }
        rewrites
    }
}

impl Transformer<Ps1> for ExpandableStringHoist {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let epoch = tree.tree_version(node);
        for container in tree.walk(node) {
            if get_body(tree, container).is_none() {
                continue;
            }
            if tree.tree_version(node) != epoch && !tree.attached_since(container, epoch, None) {
                continue;
            }
            let mut i = 0;
            loop {
                let Some(body) = get_body(tree, container) else { break };
                if i >= body.len() {
                    break;
                }
                let statement = body[i];
                let mut rewrites = Self::planned_rewrites(tree, statement);
                let mut hoisted: Vec<NodeId> = rewrites.iter().flat_map(|r| r.moved.iter().copied()).collect();
                if !hoisted.is_empty() {
                    let mut replacement = hoisted.clone();
                    replacement.push(statement);
                    if !may_substitute_statement(tree, container, statement, &replacement, &[]) {
                        rewrites.retain(|r| r.moved.is_empty());
                    }
                }
                if tree.failed() {
                    break;
                }
                let mut landed = Vec::new();
                for rewrite in rewrites {
                    if substitute(tree, rewrite.string, rewrite.literal, &rewrite.moved) {
                        landed.push(rewrite);
                    }
                }
                hoisted = landed.iter().flat_map(|r| r.moved.iter().copied()).collect();
                if !hoisted.is_empty() {
                    let count = hoisted.len();
                    let mut replacement = hoisted;
                    replacement.push(statement);
                    if substitute_statement(tree, container, statement, &replacement, &[]) {
                        i += count;
                    }
                }
                if !landed.is_empty() {
                    self.mark_changed(tree);
                }
                i += 1;
            }
            if tree.failed() {
                break;
            }
        }
        tree.leave(1);
        None
    }
}
