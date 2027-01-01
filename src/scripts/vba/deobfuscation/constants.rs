//! VBA constant inlining: a port of `refinery.lib.scripts.vba.deobfuscation.constants`.
//! Substitutes single-assignment constant variables with their literal values.

use std::collections::HashSet;

use indexmap::IndexMap;

use super::helpers::*;
use crate::error::Error;
use crate::scripts::base::{pystr, NodeId, Transformer, TransformerState};
use crate::scripts::vba::model::*;

/// `InlineCandidate`.
#[derive(Clone, Copy)]
struct InlineCandidate {
    value: NodeId,
    body: Body,
    position: usize,
}

/// `VbaConstantInlining`.
#[derive(Default)]
pub struct VbaConstantInlining {
    state: TransformerState,
}

impl VbaConstantInlining {
    pub fn new() -> VbaConstantInlining {
        VbaConstantInlining::default()
    }

    fn inline_constants(tree: &mut VbaTree, module: NodeId) -> Result<bool, Error> {
        let candidates = Self::collect_inline_candidates(tree, module);
        if candidates.is_empty() {
            return Ok(false);
        }
        let reads = Self::find_constant_reads(tree, module, &candidates);
        Self::apply_constant_replacements(tree, reads, &candidates)
    }

    fn collect_inline_candidates(tree: &mut VbaTree, module: NodeId) -> IndexMap<String, InlineCandidate> {
        let mut candidates: IndexMap<String, Vec<InlineCandidate>> = IndexMap::new();
        let mut assignment_counts: IndexMap<String, usize> = IndexMap::new();
        for body in BodyLists::collect(tree, module) {
            for (position, statement) in body_items(tree, body).into_iter().enumerate() {
                let Some(statement) = statement else { continue };
                match tree.kind(statement).clone() {
                    Vba::ConstDeclaration { declarators, .. } => {
                        for d in declarators {
                            let Vba::ConstDeclarator { name, value: Some(value), .. } = tree.kind(d).clone() else { continue };
                            if is_constant_expr(tree, value) {
                                let key = pystr::lower(&name);
                                candidates.entry(key.clone()).or_default().push(InlineCandidate { value, body, position });
                                *assignment_counts.entry(key).or_default() += 1;
                            }
                        }
                    }
                    Vba::LetStatement { target, value: Some(value), .. } => {
                        let Some(name) = target.and_then(|t| tree.kind(t).identifier()) else { continue };
                        let key = pystr::lower(name);
                        *assignment_counts.entry(key.clone()).or_default() += 1;
                        if is_constant_expr(tree, value) {
                            candidates.entry(key).or_default().push(InlineCandidate { value, body, position });
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut loop_variables: HashSet<String> = HashSet::new();
        for node in tree.walk(module) {
            if let Vba::ForStatement { variable, .. } | Vba::ForEachStatement { variable, .. } = tree.kind(node) {
                if let Some(name) = variable.and_then(|v| tree.kind(v).identifier()) {
                    loop_variables.insert(pystr::lower(name));
                }
            }
        }
        candidates
            .into_iter()
            .filter(|(key, entries)| {
                entries.len() == 1 && !loop_variables.contains(key) && assignment_counts.get(key).copied().unwrap_or(0) == 1
            })
            .map(|(key, entries)| (key, entries[0]))
            .collect()
    }

    fn enclosing_proc(tree: &VbaTree, node: NodeId) -> Option<NodeId> {
        let mut parent = tree.parent(node);
        while let Some(current) = parent {
            if tree.kind(current).is_procedure() {
                return Some(current);
            }
            parent = tree.parent(current);
        }
        None
    }

    fn find_constant_reads(tree: &VbaTree, module: NodeId, candidates: &IndexMap<String, InlineCandidate>) -> IndexMap<String, Vec<NodeId>> {
        let scopes: IndexMap<&String, Option<NodeId>> =
            candidates.iter().map(|(key, entry)| (key, Self::enclosing_proc(tree, entry.value))).collect();
        let mut reads: IndexMap<String, Vec<NodeId>> = IndexMap::new();
        for node in tree.walk(module) {
            let Some(name) = tree.kind(node).identifier() else { continue };
            if !is_identifier_read(tree, node) {
                continue;
            }
            let key = pystr::lower(name);
            let Some(scope) = scopes.get(&key) else { continue };
            if scope.is_some() && Self::enclosing_proc(tree, node) != *scope {
                continue;
            }
            reads.entry(key).or_default().push(node);
        }
        reads
    }

    fn apply_constant_replacements(
        tree: &mut VbaTree,
        reads: IndexMap<String, Vec<NodeId>>,
        candidates: &IndexMap<String, InlineCandidate>,
    ) -> Result<bool, Error> {
        let mut removals = Vec::new();
        for (key, references) in reads {
            let candidate = candidates[&key];
            for reference in references {
                let replacement = tree.clone_node(candidate.value);
                tree.replace_in_parent(reference, replacement);
            }
            removals.push((candidate.position, candidate.body));
        }
        // A declaration `Const a = 1, b = 2` is listed here once per inlined name, and the
        // second removal at its position takes whatever statement stands there by then. See
        // temp/bugs/scripting-vba.md.
        apply_removals(tree, removals)
    }
}

impl Transformer<Vba> for VbaConstantInlining {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        if matches!(tree.kind(node), Vba::Module { .. }) {
            match Self::inline_constants(tree, node) {
                Ok(true) => self.mark_changed(tree),
                Ok(false) => {}
                Err(error) => tree.fail_with(error),
            }
        }
        None
    }
}
