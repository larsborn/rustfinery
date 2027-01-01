//! VBA dead code removal: a port of `refinery.lib.scripts.vba.deobfuscation.deadcode`.
//! Removes assignments to unread variables and empty uncalled procedures.

use std::collections::HashSet;

use indexmap::IndexMap;

use super::helpers::*;
use super::names::{is_single_arg_builtin, is_string_builtin};
use crate::error::Error;
use crate::scripts::base::{pystr, NodeId, Transformer, TransformerState};
use crate::scripts::vba::model::*;

const PURE_BUT_UNEVALUABLE: &[&str] =
    &["atn", "ccur", "cdate", "cdec", "clnglng", "clngptr", "cos", "csng", "cvar", "exp", "log", "sin", "sqr", "str", "str$", "tan", "val"];

fn is_pure_builtin(name: &str) -> bool {
    is_single_arg_builtin(name) || is_string_builtin(name) || PURE_BUT_UNEVALUABLE.contains(&name)
}

/// `_has_side_effects`: whether an expression tree might have side effects. Calls to known
/// pure VBA builtins are treated as free of them.
fn has_side_effects(tree: &VbaTree, node: NodeId) -> bool {
    for child in tree.walk(node) {
        let Vba::CallExpression { callee, .. } = tree.kind(child) else { continue };
        match callee.and_then(|c| tree.kind(c).identifier()) {
            None => return true,
            Some(name) if !is_pure_builtin(&pystr::lower(name)) => return true,
            Some(_) => {}
        }
    }
    false
}

/// `_enclosing_return_name`: the lowercased name of the Function or Property that the node
/// returns into, when its innermost enclosing procedure is one.
fn enclosing_return_name(tree: &VbaTree, node: NodeId) -> Option<String> {
    let mut parent = tree.parent(node);
    while let Some(current) = parent {
        match tree.kind(current) {
            Vba::FunctionDeclaration { name, .. } | Vba::PropertyDeclaration { name, .. } => {
                return if name.is_empty() { None } else { Some(pystr::lower(name)) };
            }
            Vba::SubDeclaration { .. } => return None,
            _ => {}
        }
        parent = tree.parent(current);
    }
    None
}

/// `VbaDeadVariableRemoval`.
#[derive(Default)]
pub struct VbaDeadVariableRemoval {
    state: TransformerState,
}

impl VbaDeadVariableRemoval {
    pub fn new() -> VbaDeadVariableRemoval {
        VbaDeadVariableRemoval::default()
    }

    fn remove_dead_variables(tree: &mut VbaTree, module: NodeId) -> Result<bool, Error> {
        let mut assignments: IndexMap<String, Vec<(Body, usize)>> = IndexMap::new();
        for body in BodyLists::collect(tree, module) {
            if body == (module, "body") {
                continue;
            }
            for (index, statement) in body_items(tree, body).into_iter().enumerate() {
                let Some(statement) = statement else { continue };
                let Vba::LetStatement { target, value: Some(value), .. } = tree.kind(statement) else { continue };
                let Some(name) = target.and_then(|t| tree.kind(t).identifier()) else { continue };
                if !has_side_effects(tree, *value) {
                    let key = pystr::lower(name);
                    if Some(&key) == enclosing_return_name(tree, statement).as_ref() {
                        continue;
                    }
                    assignments.entry(key).or_default().push((body, index));
                }
            }
        }
        let mut read_names: HashSet<String> = HashSet::new();
        for node in tree.walk(module) {
            let Some(name) = tree.kind(node).identifier() else { continue };
            if let Some(parent) = tree.parent(node) {
                if let Vba::LetStatement { target, .. } = tree.kind(parent) {
                    if *target == Some(node) {
                        continue;
                    }
                }
            }
            read_names.insert(pystr::lower(name));
        }
        let mut removals = Vec::new();
        for (key, entries) in assignments {
            if !read_names.contains(&key) {
                for (body, index) in entries {
                    removals.push((index, body));
                }
            }
        }
        apply_removals(tree, removals)
    }
}

impl Transformer<Vba> for VbaDeadVariableRemoval {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        if matches!(tree.kind(node), Vba::Module { .. }) {
            match Self::remove_dead_variables(tree, node) {
                Ok(true) => self.mark_changed(tree),
                Ok(false) => {}
                Err(error) => tree.fail_with(error),
            }
        }
        None
    }
}

/// `VbaEmptyProcedureRemoval`.
#[derive(Default)]
pub struct VbaEmptyProcedureRemoval {
    state: TransformerState,
}

impl VbaEmptyProcedureRemoval {
    pub fn new() -> VbaEmptyProcedureRemoval {
        VbaEmptyProcedureRemoval::default()
    }

    fn remove_empty_procedures(tree: &mut VbaTree, module: NodeId) -> Result<bool, Error> {
        let Vba::Module { body } = tree.kind(module) else { return Ok(false) };
        let mut empty: IndexMap<String, Vec<usize>> = IndexMap::new();
        for (index, statement) in body.iter().enumerate() {
            let kind = tree.kind(*statement);
            if kind.is_procedure() && kind.procedure_body().is_some_and(|b| b.is_empty()) {
                empty.entry(pystr::lower(kind.procedure_name().unwrap_or(""))).or_default().push(index);
            }
        }
        if empty.is_empty() {
            return Ok(false);
        }
        let mut referenced: HashSet<String> = HashSet::new();
        for node in tree.walk(module) {
            if let Some(name) = tree.kind(node).identifier() {
                let key = pystr::lower(name);
                if empty.contains_key(&key) {
                    referenced.insert(key);
                }
            }
        }
        let mut removals = Vec::new();
        for (key, positions) in empty {
            if !referenced.contains(&key) {
                for index in positions {
                    removals.push((index, (module, "body")));
                }
            }
        }
        apply_removals(tree, removals)
    }
}

impl Transformer<Vba> for VbaEmptyProcedureRemoval {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        if matches!(tree.kind(node), Vba::Module { .. }) {
            match Self::remove_empty_procedures(tree, node) {
                Ok(true) => self.mark_changed(tree),
                Ok(false) => {}
                Err(error) => tree.fail_with(error),
            }
        }
        None
    }
}
