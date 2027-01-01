//! What the script does with its names: a port of `refinery.lib.scripts.au3.analysis.usage`.
//! The call counts, purity, channels, spellings and storage bindings the dead-code
//! elimination asks.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use super::builtins::{name_parameters, NAME_PARAMETERS};
use super::existence::{call_target, execute_kills, parse_payload};
use super::interpreter::Summaries;
use super::scopes::{include_spelling, Au3ScopeModel, Binding};
use super::unparsed::{read_unparsed, Au3UnparsedText};
use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::base::{pystr, NodeId};

/// `ERROR_MACROS`.
pub const ERROR_MACROS: &[&str] = &["error", "extended"];

/// `_EFFECT_FREE_READS`.
fn is_effect_free_read(kind: &Au3) -> bool {
    matches!(
        kind,
        Au3::BooleanLiteral { .. }
            | Au3::DefaultLiteral {}
            | Au3::FloatLiteral { .. }
            | Au3::Identifier { .. }
            | Au3::IntLiteral { .. }
            | Au3::Macro { .. }
            | Au3::NullLiteral {}
            | Au3::StringLiteral { .. }
            | Au3::Variable { .. }
    )
}

/// `Au3UsageModel`.
#[derive(Default)]
pub struct Au3UsageModel {
    pub functions: HashMap<String, NodeId>,
    pub call_counts: HashMap<String, usize>,
    pub local_read_counts: HashMap<NodeId, HashMap<String, usize>>,
    pub global_read_counts: HashMap<Option<NodeId>, HashMap<String, usize>>,
    pub pure_functions: HashSet<String>,
    pub channels: HashSet<NodeId>,
    pub reading_channels: HashSet<NodeId>,
    pub spellings: String,
    pub local_bindings: HashMap<NodeId, HashSet<String>>,
    pub global_bindings: HashMap<String, HashSet<Option<NodeId>>>,
    pub unparsed: IndexMap<NodeId, Au3UnparsedText>,
    pub unparsed_variables: HashSet<String>,
}

impl Au3UsageModel {
    /// `spells`: whether some string or directive of the script spells the name.
    pub fn spells(&self, name: &str) -> bool {
        self.spellings.contains(name.trim_start_matches('$'))
    }

    /// `holds_block_keyword_text`.
    pub fn holds_block_keyword_text(&self, tree: &Au3Tree, root: NodeId) -> bool {
        tree.walk(root).into_iter().any(|node| matches!(tree.kind(node), Au3::ErrorNode { .. }) && self.unparsed.get(&node).is_some_and(|f| f.block_keyword))
    }

    /// `holds_unread_include`.
    pub fn holds_unread_include(&self) -> bool {
        self.unparsed.values().any(|facts| facts.directives.iter().any(|d| include_spelling(d)))
    }

    /// `effect_free`.
    pub fn effect_free(&self, tree: &mut Au3Tree, expression: Option<NodeId>) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let result = effect_free(tree, expression, &self.functions, &self.pure_functions);
        tree.leave(1);
        result
    }
}

/// `Au3CalleeCensus`.
#[derive(Default, Debug)]
pub struct Au3CalleeCensus {
    pub callees: HashSet<String>,
    pub computed_callee: bool,
    pub reads_error_macros: bool,
}

impl Au3CalleeCensus {
    pub fn observes_error_state(&self) -> bool {
        self.reads_error_macros || self.computed_callee || self.callees.contains("execute")
    }
}

/// `callee_census`.
pub fn callee_census<'u>(
    tree: &mut Au3Tree,
    root: NodeId,
    functions: &HashMap<String, NodeId>,
    unparsed: impl Iterator<Item = &'u Au3UnparsedText>,
) -> Au3CalleeCensus {
    let mut census = Au3CalleeCensus::default();
    let function_names: HashSet<String> = functions.keys().cloned().collect();
    for node in tree.walk(root) {
        match tree.kind(node) {
            Au3::Macro { name, .. } => {
                census.reads_error_macros = census.reads_error_macros || ERROR_MACROS.contains(&name.as_str());
            }
            Au3::Call { callee: callee_node, arguments } => {
                let callee_node = *callee_node;
                let arguments = arguments.clone();
                if let Some(callee) = ast::direct_callee_name(tree, node).map(str::to_string) {
                    census.callees.insert(callee.clone());
                    if callee == "call" && !functions.contains_key(&callee) {
                        let literal = arguments.first().and_then(|a| ast::unwrap_parens(tree, Some(*a)));
                        let target = match literal.and_then(|l| tree.string_value(l)).map(str::to_string) {
                            Some(value) => call_target(tree, &value, &arguments[1..], &function_names),
                            None => None,
                        };
                        match target {
                            None => census.computed_callee = true,
                            Some(target) => {
                                census.callees.insert(target);
                            }
                        }
                    }
                } else if !ast::unwrap_parens(tree, callee_node).is_some_and(|c| matches!(tree.kind(c), Au3::MemberAccess { .. })) {
                    census.computed_callee = true;
                }
            }
            _ => {}
        }
    }
    for facts in unparsed {
        census.computed_callee = census.computed_callee || facts.computed_callee || facts.identifiers.contains("call");
        census.reads_error_macros = census.reads_error_macros || ERROR_MACROS.iter().any(|m| facts.macros.contains(*m));
        if facts.identifiers.contains("execute") {
            census.callees.insert("execute".into());
        }
    }
    census
}

/// `_effect_free`.
fn effect_free(tree: &mut Au3Tree, expression: Option<NodeId>, functions: &HashMap<String, NodeId>, pure: &HashSet<String>) -> bool {
    let Some(node) = ast::unwrap_parens(tree, expression) else { return true };
    if is_effect_free_read(tree.kind(node)) {
        return true;
    }
    if !tree.enter(1) {
        return false;
    }
    let result = match tree.kind(node).clone() {
        Au3::BinaryExpression { operator, left, right } => {
            if operator == "/" || operator == "^" {
                false
            } else {
                effect_free(tree, left, functions, pure) && effect_free(tree, right, functions, pure)
            }
        }
        Au3::UnaryExpression { operand, .. } => effect_free(tree, operand, functions, pure),
        Au3::Ternary { condition, consequent, alternate } => {
            effect_free(tree, condition, functions, pure) && effect_free(tree, consequent, functions, pure) && effect_free(tree, alternate, functions, pure)
        }
        Au3::ArrayLiteral { elements } => elements.iter().all(|e| effect_free(tree, Some(*e), functions, pure)),
        Au3::Call { .. } => call_is_effect_free(tree, node, functions, pure),
        _ => false,
    };
    tree.leave(1);
    result
}

/// `_call_is_effect_free`.
fn call_is_effect_free(tree: &mut Au3Tree, call: NodeId, functions: &HashMap<String, NodeId>, pure: &HashSet<String>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        let Some(callee) = ast::direct_callee_name(tree, call).map(str::to_string) else { return false };
        let Some(function) = functions.get(&callee) else {
            if callee == "execute" {
                return execute_is_effect_free(tree, call, functions, pure);
            }
            return false;
        };
        if !pure.contains(&callee) {
            return false;
        }
        let arguments = tree.arguments(call).to_vec();
        let params = tree.params(*function).to_vec();
        if arguments.len() != params.len() {
            return false;
        }
        if params.iter().any(|p| matches!(tree.kind(*p), Au3::Parameter { by_ref: true, .. })) {
            return false;
        }
        arguments.iter().all(|a| effect_free(tree, Some(*a), functions, pure))
    })();
    tree.leave(1);
    result
}

/// `_execute_is_effect_free`.
fn execute_is_effect_free(tree: &mut Au3Tree, call: NodeId, functions: &HashMap<String, NodeId>, pure: &HashSet<String>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        if execute_kills(tree, call).is_none() {
            return false;
        }
        let argument = tree.arguments(call)[0];
        let Some(literal) = ast::unwrap_parens(tree, Some(argument)) else { return false };
        let Some(value) = tree.string_value(literal).map(str::to_string) else { return false };
        let Some(expression) = parse_payload(tree, call, &value) else { return false };
        effect_free(tree, Some(expression), functions, pure)
    })();
    tree.leave(1);
    result
}

fn holds_exit(tree: &Au3Tree, function: NodeId) -> bool {
    ast::scope_nodes(tree, tree.body(function)).into_iter().any(|n| matches!(tree.kind(n), Au3::ExitStatement { .. }))
}

fn holds_static(tree: &Au3Tree, function: NodeId) -> bool {
    ast::scope_nodes(tree, tree.body(function)).into_iter().any(|n| matches!(tree.kind(n), Au3::VariableDeclaration { is_static: true, .. }))
}

/// `_called_names`.
fn called_names(tree: &Au3Tree, function: NodeId) -> HashSet<String> {
    let mut names = HashSet::new();
    for node in ast::scope_nodes(tree, tree.body(function)) {
        if tree.is_call(node) {
            if let Some(callee) = ast::direct_callee_name(tree, node) {
                names.insert(callee.to_string());
            }
        }
    }
    names
}

/// `_cyclic_within`.
fn cyclic_within(tree: &Au3Tree, pure: &HashSet<String>, functions: &HashMap<String, NodeId>) -> HashSet<String> {
    let graph: HashMap<&String, HashSet<String>> =
        pure.iter().map(|name| (name, called_names(tree, functions[name]).into_iter().filter(|c| pure.contains(c)).collect())).collect();
    let mut cyclic = HashSet::new();
    for name in pure {
        let mut reachable: HashSet<&String> = HashSet::new();
        let mut pending: Vec<&String> = graph[name].iter().collect();
        while let Some(current) = pending.pop() {
            if !reachable.insert(current) {
                continue;
            }
            pending.extend(graph[current].iter());
        }
        if reachable.contains(name) {
            cyclic.insert(name.clone());
        }
    }
    cyclic
}

/// `_holds_only_effect_free_expressions`.
fn holds_only_effect_free_expressions(tree: &mut Au3Tree, function: NodeId, functions: &HashMap<String, NodeId>, pure: &HashSet<String>) -> bool {
    let body = tree.body(function).to_vec();
    for node in ast::scope_nodes(tree, &body) {
        if tree.kind(node).is_expression() && !tree.parent(node).is_some_and(|p| tree.kind(p).is_expression()) {
            if !tree.enter(1) {
                return false;
            }
            let free = effect_free(tree, Some(node), functions, pure);
            tree.leave(1);
            if !free {
                return false;
            }
        }
    }
    true
}

/// `_build_purity`.
fn build_purity(tree: &mut Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, summaries: &Summaries, unparsed: &IndexMap<NodeId, Au3UnparsedText>) -> HashSet<String> {
    if callee_census(tree, root, &scope_model.functions, unparsed.values()).observes_error_state() {
        return HashSet::new();
    }
    let functions = &scope_model.functions;
    let mut pure: HashSet<String> = functions
        .iter()
        .filter(|(name, function)| {
            matches!(summaries.get(*name), Some(Some(summary)) if summary.is_empty()) && !holds_exit(tree, **function) && !holds_static(tree, **function)
        })
        .map(|(name, _)| name.clone())
        .collect();
    loop {
        let cyclic = cyclic_within(tree, &pure, functions);
        let mut survivors = HashSet::new();
        for name in &pure {
            if holds_only_effect_free_expressions(tree, functions[name], functions, &pure) && !cyclic.contains(name) {
                survivors.insert(name.clone());
            }
        }
        if survivors == pure {
            return pure;
        }
        pure = survivors;
    }
}

/// `Au3StorageCensus`.
struct StorageCensus {
    local_bindings: HashMap<NodeId, HashSet<String>>,
    global_bindings: HashMap<String, HashSet<Option<NodeId>>>,
    local_read_counts: HashMap<NodeId, HashMap<String, usize>>,
    global_read_counts: HashMap<Option<NodeId>, HashMap<String, usize>>,
}

/// `_collect_bindings`.
fn collect_bindings(tree: &Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, unparsed: &IndexMap<NodeId, Au3UnparsedText>) -> StorageCensus {
    let mut local: HashMap<NodeId, HashSet<String>> = HashMap::new();
    let mut global_names: HashMap<String, HashSet<Option<NodeId>>> = HashMap::new();
    let mut local_reads: HashMap<NodeId, HashMap<String, usize>> = HashMap::new();
    let mut global_reads: HashMap<Option<NodeId>, HashMap<String, usize>> = HashMap::new();
    for (scope, owner) in ast::scope_bodies(tree, root) {
        let mut occurrences = ast::scope_nodes(tree, tree.body(owner));
        if let Some(function) = scope {
            for parameter in tree.params(function) {
                if let Au3::Parameter { default: Some(default), .. } = tree.kind(*parameter) {
                    occurrences.extend(tree.walk(*default));
                }
            }
        }
        for node in occurrences {
            let Some(name) = tree.variable_name(node).map(str::to_string) else { continue };
            if let Some(parent) = tree.parent(node) {
                if let Au3::VariableDeclarator { variable, .. } | Au3::EnumDeclarator { variable, .. } = tree.kind(parent) {
                    if *variable == Some(node) {
                        continue;
                    }
                }
            }
            let Some(statement) = ast::owning_statement(tree, node) else { continue };
            let write = ast::is_write_occurrence(tree, node);
            if !write || ast::reads_what_it_writes(tree, node) {
                let storages = scope_model.read_storages(tree, scope, node, &name);
                // The frozenset of the reference holds at most the two storages; the order of
                // the counts does not matter.
                if storages.global {
                    *global_reads.entry(scope).or_default().entry(name.clone()).or_default() += 1;
                }
                if storages.local {
                    let scope = scope.expect("a local read has a function");
                    *local_reads.entry(scope).or_default().entry(name.clone()).or_default() += 1;
                }
            }
            let binding = if write { scope_model.binding(tree, scope, statement, &name) } else { scope_model.read_binding(tree, scope, node, &name) };
            if binding == Binding::Global {
                global_names.entry(name.clone()).or_default().insert(scope);
            }
            if binding == Binding::Local || scope_model.may_bind_local(tree, scope, node, &name) {
                let scope = scope.expect("a local binding has a function");
                local.entry(scope).or_default().insert(name);
            }
        }
    }
    for (node, facts) in unparsed {
        let scope = ast::enclosing_function(tree, *node);
        for name in &facts.variables {
            *global_reads.entry(scope).or_default().entry(name.clone()).or_default() += 1;
            if let Some(function) = scope {
                *local_reads.entry(function).or_default().entry(name.clone()).or_default() += 1;
                local.entry(function).or_default().insert(name.clone());
            }
            global_names.entry(name.clone()).or_default().insert(scope);
        }
    }
    StorageCensus { local_bindings: local, global_bindings: global_names, local_read_counts: local_reads, global_read_counts: global_reads }
}

const PAYLOAD_READ_DEPTH: i64 = 8;

/// `_name_parameter_is_computed`.
fn name_parameter_is_computed(tree: &Au3Tree, name: &str, arguments: &[NodeId]) -> bool {
    let Some(positions) = name_parameters(name) else { return false };
    for index in positions {
        if *index >= arguments.len() {
            continue;
        }
        if !ast::unwrap_parens(tree, Some(arguments[*index])).is_some_and(|a| tree.string_value(a).is_some()) {
            return true;
        }
    }
    false
}

fn is_member_callee(tree: &Au3Tree, call: NodeId) -> bool {
    let Au3::Call { callee, .. } = tree.kind(call) else { return false };
    ast::unwrap_parens(tree, *callee).is_some_and(|c| matches!(tree.kind(c), Au3::MemberAccess { .. }))
}

/// `_collect_channels`.
fn collect_channels(tree: &mut Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, unparsed: &IndexMap<NodeId, Au3UnparsedText>) -> (HashSet<NodeId>, HashSet<NodeId>) {
    let mut channels = HashSet::new();
    let mut reading = HashSet::new();
    for node in tree.walk(root) {
        if !tree.is_call(node) {
            continue;
        }
        let Some(callee) = ast::direct_callee_name(tree, node).map(str::to_string) else {
            if !is_member_callee(tree, node) {
                channels.insert(node);
                reading.insert(node);
            }
            continue;
        };
        if scope_model.functions.contains_key(&callee) {
            continue;
        }
        let arguments = tree.arguments(node).to_vec();
        if named_callee_reads(tree, &callee, &arguments, scope_model, PAYLOAD_READ_DEPTH) {
            reading.insert(node);
        }
        if callee == "execute" {
            if execute_kills(tree, node).is_none() {
                channels.insert(node);
            }
            continue;
        }
        if name_parameter_is_computed(tree, &callee, &arguments) {
            channels.insert(node);
        }
    }
    for (node, facts) in unparsed {
        if facts.computed_callee || facts.identifiers.contains("execute") || NAME_PARAMETERS.iter().any(|(name, _)| facts.identifiers.contains(*name)) {
            channels.insert(*node);
            reading.insert(*node);
        }
    }
    (channels, reading)
}

/// `_named_callee_reads`.
fn named_callee_reads(tree: &mut Au3Tree, name: &str, arguments: &[NodeId], scope_model: &Au3ScopeModel, depth: i64) -> bool {
    if scope_model.functions.contains_key(name) {
        return false;
    }
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        if name == "execute" {
            return execute_reads(tree, arguments, scope_model, depth);
        }
        if name == "call" {
            let literal = arguments.first().and_then(|a| ast::unwrap_parens(tree, Some(*a)));
            let Some(value) = literal.and_then(|l| tree.string_value(l)).map(str::to_string) else { return true };
            let names = scope_model.function_names();
            return match call_target(tree, &value, &arguments[1..], &names) {
                None => true,
                Some(target) => named_callee_reads(tree, &target, &arguments[1..], scope_model, depth),
            };
        }
        name_parameter_is_computed(tree, name, arguments)
    })();
    tree.leave(1);
    result
}

/// `_execute_reads`.
fn execute_reads(tree: &mut Au3Tree, arguments: &[NodeId], scope_model: &Au3ScopeModel, depth: i64) -> bool {
    if depth <= 0 || arguments.len() != 1 {
        return true;
    }
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        let Some(literal) = ast::unwrap_parens(tree, Some(arguments[0])) else { return true };
        let Some(value) = tree.string_value(literal).map(str::to_string) else { return true };
        if pystr::strip(&value).is_empty() {
            return false;
        }
        let Some(expression) = parse_payload(tree, arguments[0], &value) else { return true };
        for node in tree.walk(expression) {
            if !tree.is_call(node) {
                continue;
            }
            match ast::direct_callee_name(tree, node).map(str::to_string) {
                None => {
                    if !is_member_callee(tree, node) {
                        return true;
                    }
                }
                Some(callee) => {
                    let arguments = tree.arguments(node).to_vec();
                    if named_callee_reads(tree, &callee, &arguments, scope_model, depth - 1) {
                        return true;
                    }
                }
            }
        }
        false
    })();
    tree.leave(1);
    result
}

/// `_collect_call_counts`.
fn collect_call_counts(tree: &Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, unparsed: &IndexMap<NodeId, Au3UnparsedText>) -> HashMap<String, usize> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for node in tree.walk(root) {
        if !tree.is_call(node) {
            continue;
        }
        if let Some(callee) = ast::direct_callee_name(tree, node) {
            if scope_model.functions.contains_key(callee) {
                *counts.entry(callee.to_string()).or_default() += 1;
            }
        }
    }
    for facts in unparsed.values() {
        for identifier in &facts.identifiers {
            if scope_model.functions.contains_key(identifier) {
                *counts.entry(identifier.clone()).or_default() += 1;
            }
        }
    }
    counts
}

/// `_collect_spellings`.
fn collect_spellings(tree: &Au3Tree, root: NodeId, unparsed: &IndexMap<NodeId, Au3UnparsedText>) -> String {
    let mut pieces: Vec<&str> = Vec::new();
    let walk = tree.walk(root);
    for node in &walk {
        match tree.kind(*node) {
            Au3::StringLiteral { value, .. } => pieces.push(value),
            Au3::Directive { text } => pieces.push(text),
            _ => {}
        }
    }
    for facts in unparsed.values() {
        pieces.extend(facts.strings.iter().map(String::as_str));
        pieces.extend(facts.directives.iter().map(String::as_str));
    }
    pystr::lower(&pieces.join("\n"))
}

/// `_collect_unparsed`.
pub fn collect_unparsed(tree: &Au3Tree, scope_model: &Au3ScopeModel) -> IndexMap<NodeId, Au3UnparsedText> {
    let mut unparsed = IndexMap::new();
    for node in &scope_model.error_nodes {
        if let Au3::ErrorNode { text, .. } = tree.kind(*node) {
            let facts = read_unparsed(text);
            unparsed.insert(*node, facts);
        }
    }
    unparsed
}

/// `build_usage_model`.
pub fn build_usage_model(tree: &mut Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, summaries: &Summaries) -> Au3UsageModel {
    if !tree.enter(1) {
        return Au3UsageModel::default();
    }
    let unparsed = collect_unparsed(tree, scope_model);
    let unparsed_variables = unparsed.values().flat_map(|f| f.variables.iter().cloned()).collect();
    let census = collect_bindings(tree, root, scope_model, &unparsed);
    let (channels, reading_channels) = collect_channels(tree, root, scope_model, &unparsed);
    let call_counts = collect_call_counts(tree, root, scope_model, &unparsed);
    let pure_functions = build_purity(tree, root, scope_model, summaries, &unparsed);
    let spellings = collect_spellings(tree, root, &unparsed);
    tree.leave(1);
    Au3UsageModel {
        functions: scope_model.functions.clone(),
        call_counts,
        local_read_counts: census.local_read_counts,
        global_read_counts: census.global_read_counts,
        pure_functions,
        channels,
        reading_channels,
        spellings,
        local_bindings: census.local_bindings,
        global_bindings: census.global_bindings,
        unparsed,
        unparsed_variables,
    }
}
