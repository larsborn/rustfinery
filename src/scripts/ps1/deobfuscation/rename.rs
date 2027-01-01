//! Rename obfuscated variable names to short sequential identifiers: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.rename` (`Ps1VariableRenaming`).
//!
//! The pass activates only when every user variable of the script has a name longer than 80
//! characters. Name sets of the reference (`set[str]`) are only asked for membership or sorted, so
//! they are `HashSet`s; `sorted` compares as Python compares `str` ([`pystr::compare`]).

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::scripts::base::{pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Ps1ModelCache};
use crate::scripts::base::modelcache::Shared;
use crate::scripts::ps1::ast::{assignment_target_variables, get_command_name, resolve_command_name};
use crate::scripts::ps1::data::KNOWN_CMDLETS;
use crate::scripts::ps1::model::{ArgumentKind, Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::token::parameter_name;

use super::constants::is_ps1_skip_variable;

/// The class `Ps1VariableRenaming`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1VariableRenaming", || Box::new(VariableRenaming::new()))
}

/// `_VARIABLE_QUALIFIERS`.
fn is_variable_qualifier(scope: ScopeModifier) -> bool {
    matches!(
        scope,
        ScopeModifier::None
            | ScopeModifier::Global
            | ScopeModifier::Local
            | ScopeModifier::Private
            | ScopeModifier::Script
            | ScopeModifier::Using
            | ScopeModifier::Variable
    )
}

/// `_is_obfuscated_name`.
fn is_obfuscated_name(name: &str) -> bool {
    name.chars().count() > 80
}

/// `_is_user_variable`.
fn is_user_variable(tree: &Ps1Tree, var: NodeId) -> bool {
    let Ps1::Variable { name, scope, .. } = tree.kind(var) else { return false };
    if !is_variable_qualifier(*scope) {
        return false;
    }
    !is_ps1_skip_variable(&pystr::lower(name))
}

fn variable_name(tree: &Ps1Tree, var: NodeId) -> &str {
    match tree.kind(var) {
        Ps1::Variable { name, .. } => name,
        _ => "",
    }
}

/// `Ps1VariableRenaming`.
#[derive(Default)]
pub struct VariableRenaming {
    state: TransformerState,
}

impl VariableRenaming {
    pub fn new() -> Self {
        Self::default()
    }

    fn run(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let references: Vec<NodeId> = tree
            .walk(node)
            .into_iter()
            .filter(|&n| matches!(tree.kind(n), Ps1::Variable { .. }) && is_user_variable(tree, n))
            .collect();
        let names: HashSet<String> = references.iter().map(|&v| pystr::lower(variable_name(tree, v))).collect();
        if names.is_empty() || !names.iter().all(|name| is_obfuscated_name(name)) {
            return;
        }
        let models = model_cache(&mut self.state, tree, node);
        let unseen = models.with(|cache| cache.names_may_be_read_unseen(tree));
        if tree.failed() || unseen.every_name {
            return;
        }
        let mut kept = names_spelled_as_text(tree, node, &names);
        kept.extend(unseen.names.intersection(&names).cloned());
        for &var in &references {
            let name = variable_name(tree, var);
            let in_property = tree.parent(var).is_some_and(|p| matches!(tree.kind(p), Ps1::PropertyMember { .. }));
            if name.contains(':') || in_property {
                kept.insert(pystr::lower(name));
            }
        }
        let (arguments, refused) = parameter_arguments(tree, node, &references, &models);
        if tree.failed() {
            return;
        }
        kept.extend(refused);
        let remaining: HashSet<String> = names.difference(&kept).cloned().collect();
        let mapping = numbered(tree, node, &remaining);
        if mapping.is_empty() {
            return;
        }
        for &var in &references {
            let key = pystr::lower(variable_name(tree, var));
            if let Some(new) = mapping.get(&key) {
                let new = new.clone();
                tree.edit(var, |kind| {
                    if let Ps1::Variable { name, .. } = kind {
                        *name = new;
                    }
                });
                tree.edit(var, |kind| {
                    if let Ps1::Variable { braced, .. } = kind {
                        *braced = false;
                    }
                });
            }
        }
        for (argument, key) in arguments {
            if let Some(new) = mapping.get(&key) {
                let new = format!("-{new}");
                tree.edit(argument, |kind| {
                    if let Ps1::CommandArgument { name, .. } = kind {
                        *name = new;
                    }
                });
            }
        }
        self.mark_changed(tree);
    }
}

/// `_numbered`: the new name of each of *names*, in the order the script first stores them, then
/// the names it only reads, sorted.
fn numbered(tree: &Ps1Tree, root: NodeId, names: &HashSet<String>) -> IndexMap<String, String> {
    let mut mapping: IndexMap<String, String> = IndexMap::new();
    for n in tree.walk_in_order(root) {
        let stored: Vec<NodeId> = match tree.kind(n) {
            Ps1::AssignmentExpression { target, .. } => assignment_target_variables(tree, *target),
            Ps1::ForEachLoop { variable, .. } | Ps1::ParameterDeclaration { variable, .. } => match variable {
                Some(v) if matches!(tree.kind(*v), Ps1::Variable { .. }) => vec![*v],
                _ => Vec::new(),
            },
            _ => continue,
        };
        for var in stored {
            let key = pystr::lower(variable_name(tree, var));
            if names.contains(&key) && !mapping.contains_key(&key) && is_user_variable(tree, var) {
                let new = format!("var{}", mapping.len() + 1);
                mapping.insert(key, new);
            }
        }
    }
    let mut sorted: Vec<&String> = names.iter().collect();
    sorted.sort_by(|a, b| pystr::compare(a, b));
    for key in sorted {
        if !mapping.contains_key(key) {
            let new = format!("var{}", mapping.len() + 1);
            mapping.insert(key.clone(), new);
        }
    }
    mapping
}

/// `_names_spelled_as_text`.
fn names_spelled_as_text(tree: &Ps1Tree, root: NodeId, names: &HashSet<String>) -> HashSet<String> {
    let mut found = HashSet::new();
    for n in tree.walk(root) {
        let text = match tree.kind(n) {
            Ps1::StringLiteral { value, .. } | Ps1::HereString { value, .. } => value.clone(),
            Ps1::MemberAccess { member: None, member_name, .. } | Ps1::InvokeMember { member: None, member_name, .. } => {
                member_name.clone()
            }
            _ => continue,
        };
        if text.is_empty() {
            continue;
        }
        let lowered = pystr::lower(&text);
        for name in names {
            if lowered.contains(name.as_str()) {
                found.insert(name.clone());
            }
        }
    }
    found
}

/// `_parameter_arguments`.
fn parameter_arguments(
    tree: &mut Ps1Tree,
    root: NodeId,
    references: &[NodeId],
    models: &Shared<Ps1ModelCache>,
) -> (Vec<(NodeId, String)>, HashSet<String>) {
    let parameters: HashSet<String> = references
        .iter()
        .filter(|&&v| tree.parent(v).is_some_and(|p| matches!(tree.kind(p), Ps1::ParameterDeclaration { .. })))
        .map(|&v| pystr::lower(variable_name(tree, v)))
        .collect();
    let mut named = Vec::new();
    let mut refused = HashSet::new();
    if parameters.is_empty() {
        return (named, refused);
    }
    let commands: Vec<NodeId> =
        tree.walk(root).into_iter().filter(|&n| matches!(tree.kind(n), Ps1::CommandInvocation { .. })).collect();
    for cmd in commands {
        let arguments = match tree.kind(cmd) {
            Ps1::CommandInvocation { arguments, .. } => arguments.clone(),
            _ => continue,
        };
        let mut declared: Option<Option<HashSet<String>>> = None;
        for argument in arguments {
            let Ps1::CommandArgument { kind, name, .. } = tree.kind(argument) else { continue };
            if *kind == ArgumentKind::Positional {
                continue;
            }
            let written = parameter_name(name);
            let mut bound: HashSet<String> =
                parameters.iter().filter(|key| !written.is_empty() && key.starts_with(written.as_str())).cloned().collect();
            if bound.is_empty() {
                continue;
            }
            if declared.is_none() {
                declared = Some(parameters_of_target(tree, cmd, models));
            }
            let Some(Some(declared)) = &declared else {
                refused.extend(bound);
                continue;
            };
            bound.retain(|key| declared.contains(key));
            if bound.is_empty() {
                continue;
            }
            if bound.contains(&written) {
                named.push((argument, written));
            } else {
                refused.extend(bound);
            }
        }
    }
    (named, refused)
}

/// `_parameters_of_target`.
fn parameters_of_target(tree: &mut Ps1Tree, cmd: NodeId, models: &Shared<Ps1ModelCache>) -> Option<HashSet<String>> {
    let name = get_command_name(tree, cmd)?;
    let calls = models.with(|cache| cache.call_graph(tree));
    let definitions = calls.definitions(&name);
    if !definitions.is_empty() {
        let mut declared = HashSet::new();
        for &definition in definitions {
            let Ps1::FunctionDefinition { body: Some(body), .. } = tree.kind(definition) else { continue };
            let Some(code) = tree.kind(*body).code() else { continue };
            let Some(block) = code.param_block else { continue };
            let Ps1::ParamBlock { parameters, .. } = tree.kind(block) else { continue };
            for &parameter in parameters {
                if let Ps1::ParameterDeclaration { variable: Some(v), .. } = tree.kind(parameter) {
                    if let Ps1::Variable { name, .. } = tree.kind(*v) {
                        declared.insert(pystr::lower(name));
                    }
                }
            }
        }
        return Some(declared);
    }
    let world = models.with(|cache| cache.world_reach(tree));
    if !world.may_trust_invocation(tree, cmd) {
        return None;
    }
    let resolved = resolve_command_name(tree, cmd)?;
    if KNOWN_CMDLETS.contains_key(&resolved) {
        return Some(HashSet::new());
    }
    None
}

impl Transformer<Ps1> for VariableRenaming {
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
        self.run(tree, node);
        tree.leave(1);
        None
    }
}
