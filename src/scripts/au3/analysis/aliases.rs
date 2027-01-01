//! The per-scope map of variables that provably name one function: a port of
//! `refinery.lib.scripts.au3.analysis.aliases`.

use std::collections::{HashMap, HashSet};

use super::builtins::call_is_bounded;
use super::existence::{assign_kills, execute_kills};
use super::interpreter::Summaries;
use super::scopes::{Au3ScopeModel, Binding};
use super::values::Functions;
use crate::scripts::au3::ast;
use crate::scripts::au3::functions::is_autoit_function;
use crate::scripts::au3::model::*;
use crate::scripts::base::{pystr, NodeId};

/// `Au3Alias`: the lowercase name of the function and its spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Au3Alias {
    pub name: String,
    pub raw: String,
}

/// `Au3AliasModel`.
#[derive(Default, Debug)]
pub struct Au3AliasModel {
    pub scopes: HashMap<Option<NodeId>, HashMap<String, Au3Alias>>,
}

impl Au3AliasModel {
    pub fn alias(&self, scope: Option<NodeId>, name: &str) -> Option<&Au3Alias> {
        self.scopes.get(&scope).and_then(|aliases| aliases.get(name))
    }
}

/// `_VariableUses`.
struct VariableUses {
    writes: usize,
    initializer: Option<NodeId>,
    every_read_is_a_call: bool,
    binding: Binding,
}

impl Default for VariableUses {
    fn default() -> Self {
        VariableUses { writes: 0, initializer: None, every_read_is_a_call: true, binding: Binding::None }
    }
}

/// `_RebindThreats`.
#[derive(Default)]
struct RebindThreats {
    names: HashSet<String>,
    global_names: HashSet<String>,
    no_global_aliases: bool,
    forfeited_scopes: HashSet<Option<NodeId>>,
}

/// `_written_initializer`.
fn written_initializer(tree: &Au3Tree, node: NodeId) -> Option<NodeId> {
    match tree.parent(node).map(|p| tree.kind(p)) {
        Some(Au3::VariableDeclarator { initializer, .. }) => *initializer,
        Some(Au3::Assignment { value, .. }) => *value,
        _ => None,
    }
}

/// `_aliased_function`.
fn aliased_function(tree: &Au3Tree, initializer: Option<NodeId>, functions: &Functions) -> Option<Au3Alias> {
    let expression = ast::unwrap_parens(tree, initializer)?;
    match tree.kind(expression) {
        Au3::Identifier { name, raw } => {
            if name == "execute" {
                return Some(Au3Alias { name: "execute".into(), raw: raw.clone() });
            }
            None
        }
        Au3::Call { arguments, .. } => {
            if ast::direct_callee_name(tree, expression) != Some("execute") || arguments.len() != 1 {
                return None;
            }
            let argument = ast::unwrap_parens(tree, Some(arguments[0]))?;
            let value = tree.string_value(argument)?;
            let name = pystr::lower(value);
            if !functions.contains(&name) && !is_autoit_function(&name) {
                return None;
            }
            Some(Au3Alias { name, raw: value.to_string() })
        }
        _ => None,
    }
}

/// `_pinned_execute`.
fn pinned_execute(tree: &Au3Tree, call: NodeId) -> bool {
    let arguments = tree.arguments(call);
    if arguments.len() != 1 {
        return false;
    }
    ast::unwrap_parens(tree, Some(arguments[0])).is_some_and(|a| tree.string_value(a).is_some())
}

/// `_scan_rebinds`.
fn scan_rebinds(tree: &mut Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, summaries: &Summaries) -> RebindThreats {
    let mut threats = RebindThreats::default();
    for (scope, owner) in ast::scope_bodies(tree, root) {
        let body = tree.body(owner).to_vec();
        for node in ast::scope_nodes(tree, &body) {
            if !tree.is_call(node) {
                continue;
            }
            let Some(callee) = ast::direct_callee_name(tree, node).map(str::to_string) else { continue };
            if scope_model.functions.contains_key(&callee) {
                match summaries.get(&callee).cloned().flatten() {
                    None => threats.no_global_aliases = true,
                    Some(summary) => threats.global_names.extend(summary.iter().cloned()),
                }
                continue;
            }
            if callee == "execute" {
                if pinned_execute(tree, node) && execute_kills(tree, node).is_none() {
                    threats.no_global_aliases = true;
                    threats.forfeited_scopes.insert(scope);
                }
                continue;
            }
            if callee == "assign" {
                match assign_kills(tree, node) {
                    None => {
                        threats.no_global_aliases = true;
                        threats.forfeited_scopes.insert(scope);
                    }
                    Some(names) => threats.names.extend(names),
                }
                continue;
            }
            if !call_is_bounded(&callee) {
                threats.no_global_aliases = true;
            }
        }
    }
    threats
}

/// `_threatened`.
fn threatened(threats: &RebindThreats, scope: Option<NodeId>, name: &str, binding: Binding) -> bool {
    if threats.names.contains(name) || threats.forfeited_scopes.contains(&scope) {
        return true;
    }
    if binding == Binding::Local {
        return false;
    }
    threats.no_global_aliases || threats.global_names.contains(name)
}

/// `_record_use`.
fn record_use(tree: &Au3Tree, node: NodeId, scope: Option<NodeId>, scope_model: &Au3ScopeModel, uses: &mut HashMap<Option<NodeId>, HashMap<String, VariableUses>>) {
    let name = tree.variable_name(node).unwrap_or("").to_string();
    let use_ = uses.entry(scope).or_default().entry(name.clone()).or_default();
    if ast::is_write_occurrence(tree, node) {
        use_.writes += 1;
        use_.initializer = written_initializer(tree, node);
        if let Some(statement) = ast::owning_statement(tree, node) {
            use_.binding = scope_model.binding(tree, scope, statement, &name);
        }
    } else if !ast::in_callee_position(tree, node) {
        use_.every_read_is_a_call = false;
    }
}

/// `build_alias_model`.
pub fn build_alias_model(tree: &mut Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, summaries: &Summaries) -> Au3AliasModel {
    if scope_model.functions.contains_key("execute") || scope_model.holds_an_include || scope_model.holds_a_parse_error() {
        return Au3AliasModel::default();
    }
    let threats = scan_rebinds(tree, root, scope_model, summaries);
    let mut uses: HashMap<Option<NodeId>, HashMap<String, VariableUses>> = HashMap::new();
    for (scope, owner) in ast::scope_bodies(tree, root) {
        if let Some(function) = scope {
            for parameter in tree.params(function).to_vec() {
                if let Some(variable) = tree.declared_variable(parameter) {
                    record_use(tree, variable, scope, scope_model, &mut uses);
                }
            }
        }
        let body = tree.body(owner).to_vec();
        for node in ast::scope_nodes(tree, &body) {
            if tree.is_variable(node) {
                record_use(tree, node, scope, scope_model, &mut uses);
            }
        }
    }
    let functions = scope_model.function_names();
    let mut scopes = HashMap::new();
    for (scope, variables) in uses {
        let mut aliases = HashMap::new();
        for (name, use_) in variables {
            if use_.writes != 1 || !use_.every_read_is_a_call {
                continue;
            }
            if threatened(&threats, scope, &name, use_.binding) {
                continue;
            }
            if let Some(aliased) = aliased_function(tree, use_.initializer, &functions) {
                aliases.insert(name, aliased);
            }
        }
        if !aliases.is_empty() {
            scopes.insert(scope, aliases);
        }
    }
    Au3AliasModel { scopes }
}
