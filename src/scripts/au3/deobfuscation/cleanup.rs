//! The groups `emulate`, `cleanup` and `canonicalize`: ports of
//! `refinery.lib.scripts.au3.deobfuscation.evaluate`, `eliminate`, `unused` and `casing`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use super::helpers::{rebuild_statements, Replace};
use crate::error::Error;
use crate::scripts::au3::analysis::cache::model_cache;
use crate::scripts::au3::analysis::existence::Au3ExistenceModel;
use crate::scripts::au3::analysis::interpreter::Au3Interpreter;
use crate::scripts::au3::analysis::scopes::{Au3ScopeModel, Binding};
use crate::scripts::au3::analysis::usage::Au3UsageModel;
use crate::scripts::au3::analysis::values::*;
use crate::scripts::au3::ast;
use crate::scripts::au3::functions::official_spelling as official_table;
use crate::scripts::au3::lexer::{ascii_lower, encode_au3_string};
use crate::scripts::au3::model::*;
use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerState};

/// Whether the call is the whole expression of its expression statement.
fn is_sole_expression(tree: &Au3Tree, call: NodeId) -> bool {
    let Some(statement) = ast::owning_statement(tree, call) else { return false };
    match tree.kind(statement) {
        Au3::ExpressionStatement { expression } => ast::unwrap_parens(tree, *expression) == Some(call),
        _ => false,
    }
}

/// `Au3FunctionEvaluation`: a call of a script function over literal arguments becomes the
/// literal of what the interpreter computes for it.
#[derive(Default)]
pub struct Au3FunctionEvaluation {
    state: TransformerState,
    models: Option<(Rc<Au3ScopeModel>, Rc<crate::scripts::au3::analysis::propagation::Au3PropagationModel>)>,
}

impl Au3FunctionEvaluation {
    pub fn new() -> Self {
        Self::default()
    }

    fn evaluate(&self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        let (scopes, propagation) = self.models.as_ref()?;
        if is_sole_expression(tree, node) {
            return None;
        }
        let callee = ast::direct_callee_name(tree, node)?;
        let function = *scopes.functions.get(callee)?;
        let functions = scopes.function_names();
        let mut arguments = Vec::new();
        for argument in tree.arguments(node).to_vec() {
            arguments.push(literal_value(tree, Some(argument), &functions, None)?);
        }
        let interpreter = Au3Interpreter::new(scopes, &propagation.summaries);
        let globals = propagation.entry_globals(node);
        let result = interpreter.call(tree, function, &arguments, &globals)?;
        if tree.failed() {
            return None;
        }
        render_at(tree, node, &result, &functions)
    }
}

impl Transformer<Au3> for Au3FunctionEvaluation {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, node);
            self.models = Some(cache.with(|c| (c.scopes(tree), c.propagation(tree))));
        }
        if !tree.failed() {
            generic_visit(self, tree, node);
        }
        let mut result = None;
        if !tree.failed() && tree.is_call(node) {
            result = self.evaluate(tree, node);
        }
        tree.leave(1);
        if tree.failed() {
            return None;
        }
        result
    }
}

/// The name of a function declaration.
fn declared_function_name(tree: &Au3Tree, function: NodeId) -> Option<String> {
    tree.function_name(function).map(str::to_string)
}

/// `Au3DeadCodeElimination`: a function no call names, a declarator no occurrence binds and an
/// effect-free statement are removed.
#[derive(Default)]
pub struct Au3DeadCodeElimination {
    state: TransformerState,
    scopes: Rc<Au3ScopeModel>,
    usage: Rc<Au3UsageModel>,
    removable: HashSet<String>,
    globals_may_leave: bool,
    channel_scopes: HashSet<NodeId>,
}

impl Au3DeadCodeElimination {
    pub fn new() -> Self {
        Self::default()
    }

    fn sweep(&mut self, tree: &mut Au3Tree, script: NodeId) {
        let cache = model_cache(&mut self.state, tree, script);
        let (scopes, usage, entry_open) = cache.with(|c| (c.scopes(tree), c.usage(tree), c.entry_is_open(tree)));
        if tree.failed() {
            return;
        }
        self.channel_scopes = usage.channels.iter().filter_map(|c| ast::enclosing_function(tree, *c)).collect();
        self.scopes = scopes;
        self.usage = usage.clone();
        let mut removable: HashSet<String> = if entry_open {
            usage.functions.keys().filter(|name| usage.call_counts.get(*name).copied().unwrap_or(0) == 0 && !usage.spells(name)).cloned().collect()
        } else {
            HashSet::new()
        };
        // `_without_block_keyword_text`.
        let mut blocked_names = HashSet::new();
        for (node, facts) in &usage.unparsed {
            if !facts.block_keyword {
                continue;
            }
            if let Some(name) = ast::enclosing_function(tree, *node).and_then(|s| declared_function_name(tree, s)) {
                blocked_names.insert(name);
            }
        }
        removable.retain(|name| !blocked_names.contains(name));
        // `_without_nested_survivors`.
        loop {
            let survivors: HashSet<String> = removable
                .iter()
                .filter(|name| {
                    tree.walk(usage.functions[*name]).into_iter().filter(|n| tree.is_function(*n)).all(|nested| match tree.function_name(nested) {
                        None => !matches!(tree.kind(nested), Au3::FunctionDeclaration { name: Some(_), .. }),
                        Some(n) => removable.contains(n),
                    })
                })
                .cloned()
                .collect();
            if survivors == removable {
                break;
            }
            removable = survivors;
        }
        // `_channels_block`.
        let blocked = usage.channels.iter().any(|channel| match ast::enclosing_function(tree, *channel).and_then(|s| declared_function_name(tree, s)) {
            None => true,
            Some(name) => !removable.contains(&name),
        });
        if blocked {
            removable.clear();
        }
        self.removable = removable;
        self.globals_may_leave = entry_open && !blocked;
        if rebuild_statements(tree, script, "body", None, self) && !tree.failed() {
            self.mark_changed(tree);
        }
    }

    /// `_statement_is_dead`.
    fn statement_is_dead(&mut self, tree: &mut Au3Tree, statement: NodeId, scope: Option<NodeId>) -> bool {
        match tree.kind(statement).clone() {
            Au3::FunctionDeclaration { .. } => declared_function_name(tree, statement).is_some_and(|n| self.removable.contains(&n)),
            Au3::EnumDeclaration { declarations, .. } => {
                !declarations.is_empty() && declarations.iter().all(|d| self.declarator_is_dead(tree, statement, *d, scope))
            }
            Au3::ExpressionStatement { expression } => {
                let usage = self.usage.clone();
                usage.effect_free(tree, expression)
            }
            _ => false,
        }
    }

    /// `_declarator_is_dead`.
    fn declarator_is_dead(&mut self, tree: &mut Au3Tree, statement: NodeId, declarator: NodeId, scope: Option<NodeId>) -> bool {
        let Some(name) = tree.declared_name(declarator).map(str::to_string) else { return false };
        let binding = self.scopes.binding(tree, scope, statement, &name);
        match binding {
            Binding::Local => {
                let scope = scope.expect("a local binding has a function");
                if self.channel_scopes.contains(&scope) {
                    return false;
                }
                if self.usage.local_bindings.get(&scope).is_some_and(|names| names.contains(&name)) {
                    return false;
                }
            }
            Binding::Global => {
                if !self.globals_may_leave {
                    return false;
                }
                if let Some(readers) = self.usage.global_bindings.get(&name) {
                    for reader in readers {
                        match reader.and_then(|r| declared_function_name(tree, r)) {
                            Some(reader) if self.removable.contains(&reader) => {}
                            _ => return false,
                        }
                    }
                }
            }
            Binding::None => return false,
        }
        if self.usage.spells(&name) {
            return false;
        }
        let usage = self.usage.clone();
        let (initializer, dimensions) = match tree.kind(declarator) {
            Au3::VariableDeclarator { initializer, dimensions, .. } => (*initializer, dimensions.clone()),
            Au3::EnumDeclarator { initializer, .. } => (*initializer, Vec::new()),
            _ => (None, Vec::new()),
        };
        if !usage.effect_free(tree, initializer) {
            return false;
        }
        dimensions.iter().all(|d| usage.effect_free(tree, *d))
    }
}

impl Replace for Au3DeadCodeElimination {
    /// `_replacement`.
    fn replace(&mut self, tree: &mut Au3Tree, statement: NodeId, scope: Option<NodeId>) -> Option<Vec<NodeId>> {
        if !tree.enter(1) {
            return None;
        }
        let result = (|| {
            if self.statement_is_dead(tree, statement, scope) {
                return Some(Vec::new());
            }
            if let Au3::VariableDeclaration { declarations, .. } = tree.kind(statement).clone() {
                let mut alive = Vec::new();
                for declarator in &declarations {
                    if !self.declarator_is_dead(tree, statement, *declarator, scope) {
                        alive.push(*declarator);
                    }
                }
                if alive.len() != declarations.len() {
                    if alive.is_empty() {
                        return Some(Vec::new());
                    }
                    tree.set_child_list(statement, "declarations", alive);
                    return Some(vec![statement]);
                }
            }
            None
        })();
        tree.leave(1);
        result
    }
}

impl Transformer<Au3> for Au3DeadCodeElimination {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            // `_sweep` is a frame of its own.
            if tree.enter(1) {
                self.sweep(tree, node);
                tree.leave(1);
            }
        }
        tree.leave(1);
        None
    }
}

/// `_Store`.
type Store = (NodeId, NodeId, Option<NodeId>);

/// `_ReadCensus`.
#[derive(Default)]
struct ReadCensus {
    local_reads: HashMap<(NodeId, String), i64>,
    global_reads: HashMap<(Option<NodeId>, String), i64>,
    global_totals: HashMap<String, i64>,
}

/// `Au3UnusedVariableRemoval`: a plain assignment whose target nothing reads is removed, or
/// reduced to its value where the value has an effect.
#[derive(Default)]
pub struct Au3UnusedVariableRemoval {
    state: TransformerState,
    scopes: Rc<Au3ScopeModel>,
    usage: Rc<Au3UsageModel>,
    existence: Option<Rc<Au3ExistenceModel>>,
    entry_open: bool,
    reading_scopes: HashSet<NodeId>,
    dropped: HashSet<NodeId>,
    spliced: HashMap<NodeId, NodeId>,
}

impl Au3UnusedVariableRemoval {
    pub fn new() -> Self {
        Self::default()
    }

    fn existence(&self) -> &Au3ExistenceModel {
        self.existence.as_ref().expect("the sweep reads the existence model first")
    }

    fn sweep(&mut self, tree: &mut Au3Tree, script: NodeId) {
        let cache = model_cache(&mut self.state, tree, script);
        let (scopes, usage, existence, entry_open) = cache.with(|c| (c.scopes(tree), c.usage(tree), c.existence(tree), c.entry_is_open(tree)));
        if tree.failed() {
            return;
        }
        self.scopes = scopes;
        self.usage = usage.clone();
        self.existence = Some(existence);
        self.entry_open = entry_open;
        self.reading_scopes = usage.reading_channels.iter().filter_map(|c| ast::enclosing_function(tree, *c)).collect();
        let stores = self.collect(tree, script);
        let mut census = ReadCensus::default();
        for (scope, counts) in &usage.local_read_counts {
            for (name, count) in counts {
                census.local_reads.insert((*scope, name.clone()), *count as i64);
            }
        }
        for (scope, counts) in &usage.global_read_counts {
            for (name, count) in counts {
                census.global_reads.insert((*scope, name.clone()), *count as i64);
                *census.global_totals.entry(name.clone()).or_default() += *count as i64;
            }
        }
        let mut dropped: HashSet<NodeId> = HashSet::new();
        let mut spliced: HashMap<NodeId, NodeId> = HashMap::new();
        let mut worklist: Vec<String> = stores.keys().cloned().collect();
        while let Some(name) = worklist.pop() {
            if tree.failed() {
                return;
            }
            let mut editable = Vec::new();
            for (statement, assignment, scope) in &stores[&name] {
                if dropped.contains(statement) || spliced.contains_key(statement) {
                    continue;
                }
                if self.store_is_unread(tree, *statement, *scope, &name, &census) && self.store_is_removable(tree, *statement, *scope, &name) {
                    editable.push((*statement, *assignment, *scope));
                }
            }
            if editable.is_empty() {
                continue;
            }
            if self.scopes.constant_names.contains(&name) || self.existence().write_is_fatal(&name) || self.usage.spells(&name) {
                continue;
            }
            for (statement, assignment, scope) in editable {
                let Au3::Assignment { value: Some(value), .. } = tree.kind(assignment).clone() else { continue };
                if usage.effect_free(tree, Some(value)) {
                    dropped.insert(statement);
                    if !self.release_reads(tree, scope, value, &mut census, &stores, &mut worklist) {
                        return;
                    }
                } else if !ast::contains_an_array_literal(tree, value) {
                    spliced.insert(statement, assignment);
                }
            }
        }
        if dropped.is_empty() && spliced.is_empty() {
            return;
        }
        self.dropped = dropped;
        self.spliced = spliced;
        if rebuild_statements(tree, script, "body", None, self) && !tree.failed() {
            self.mark_changed(tree);
        }
    }

    /// `_collect`.
    fn collect(&self, tree: &Au3Tree, script: NodeId) -> IndexMap<String, Vec<Store>> {
        let mut stores: IndexMap<String, Vec<Store>> = IndexMap::new();
        for (scope, owner) in ast::scope_bodies(tree, script) {
            for statement in ast::scope_nodes(tree, tree.body(owner)) {
                let Au3::ExpressionStatement { expression } = tree.kind(statement) else { continue };
                let Some(assignment) = ast::unwrap_parens(tree, *expression) else { continue };
                let Au3::Assignment { target, operator: "=", value: Some(_) } = tree.kind(assignment) else { continue };
                if let Some(name) = ast::unwrap_parens(tree, *target).and_then(|t| tree.variable_name(t)) {
                    stores.entry(name.to_string()).or_default().push((statement, assignment, scope));
                }
            }
        }
        stores
    }

    /// `_store_is_unread`.
    fn store_is_unread(&self, tree: &Au3Tree, statement: NodeId, scope: Option<NodeId>, name: &str, census: &ReadCensus) -> bool {
        let binding = self.scopes.binding(tree, scope, statement, name);
        let global_total = census.global_totals.get(name).copied().unwrap_or(0);
        if binding == Binding::Global {
            return global_total == 0;
        }
        let scope = scope.expect("a function scope");
        let local = census.local_reads.get(&(scope, name.to_string())).copied().unwrap_or(0);
        if binding == Binding::Local {
            return local == 0;
        }
        if self.existence().write_may_target_global(binding, name, true) {
            return global_total == 0 && local == 0;
        }
        local == 0 && census.global_reads.get(&(Some(scope), name.to_string())).copied().unwrap_or(0) == 0
    }

    /// `_store_is_removable`.
    fn store_is_removable(&self, tree: &Au3Tree, statement: NodeId, scope: Option<NodeId>, name: &str) -> bool {
        if self.scopes.writes_caller_storage(scope, name) {
            return false;
        }
        let binding = self.scopes.binding(tree, scope, statement, name);
        let in_reading_scope = scope.is_some_and(|s| self.reading_scopes.contains(&s));
        if binding == Binding::Local {
            return !in_reading_scope;
        }
        if !self.entry_open || self.existence().implicit_writes_are_fatal {
            return false;
        }
        if self.existence().write_may_target_global(binding, name, true) {
            return self.usage.reading_channels.is_empty();
        }
        !in_reading_scope
    }

    /// `_release_reads`. Answers `false` where the reference raises a `KeyError`.
    fn release_reads(
        &self,
        tree: &mut Au3Tree,
        scope: Option<NodeId>,
        value: NodeId,
        census: &mut ReadCensus,
        stores: &IndexMap<String, Vec<Store>>,
        worklist: &mut Vec<String>,
    ) -> bool {
        for node in tree.walk(value) {
            let Some(name) = tree.variable_name(node).map(str::to_string) else { continue };
            let storages = self.scopes.read_storages(tree, scope, node, &name);
            for global in [true, false] {
                if (global && !storages.global) || (!global && !storages.local) {
                    continue;
                }
                let empty = if global {
                    let Some(count) = census.global_reads.get_mut(&(scope, name.clone())) else {
                        tree.fail_with(Error::Key(format!("({}, '{}')", scope_repr(scope), name)));
                        return false;
                    };
                    *count -= 1;
                    let empty = *count == 0;
                    *census.global_totals.entry(name.clone()).or_default() -= 1;
                    empty
                } else {
                    let function = scope.expect("a local read has a function");
                    let Some(count) = census.local_reads.get_mut(&(function, name.clone())) else {
                        tree.fail_with(Error::Key(format!("({}, '{}')", scope_repr(scope), name)));
                        return false;
                    };
                    *count -= 1;
                    *count == 0
                };
                if empty && stores.contains_key(&name) {
                    worklist.push(name.clone());
                }
            }
        }
        true
    }
}

/// What the key of a scope prints as; only a failure of the reference shows it.
fn scope_repr(scope: Option<NodeId>) -> String {
    match scope {
        None => "None".into(),
        Some(_) => "<Au3FunctionDeclaration>".into(),
    }
}

impl Replace for Au3UnusedVariableRemoval {
    /// `_replacement`.
    fn replace(&mut self, tree: &mut Au3Tree, statement: NodeId, _scope: Option<NodeId>) -> Option<Vec<NodeId>> {
        if !tree.probe(1) {
            return None;
        }
        if self.dropped.contains(&statement) {
            return Some(Vec::new());
        }
        let assignment = *self.spliced.get(&statement)?;
        let Au3::Assignment { value, .. } = tree.kind(assignment).clone() else { return None };
        tree.set_child(statement, "expression", value);
        Some(vec![statement])
    }
}

impl Transformer<Au3> for Au3UnusedVariableRemoval {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            // `_sweep` is a frame of its own.
            if tree.enter(1) {
                self.sweep(tree, node);
                tree.leave(1);
            }
        }
        tree.leave(1);
        None
    }
}

/// `_official_spelling`.
fn official_spelling(spelling: &str) -> Option<&'static str> {
    let official = official_table(&ascii_lower(spelling))?;
    if official == spelling {
        return None;
    }
    Some(official)
}

/// `Au3BuiltinCaseNormalization`: a call of a builtin takes the official spelling of its name.
#[derive(Default)]
pub struct Au3BuiltinCaseNormalization {
    state: TransformerState,
    scopes: Rc<Au3ScopeModel>,
}

impl Au3BuiltinCaseNormalization {
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize_call_name(&mut self, tree: &mut Au3Tree, call: NodeId) {
        if self.scopes.holds_an_include || self.scopes.holds_a_parse_error() {
            return;
        }
        let Some(first) = tree.arguments(call).first().copied() else { return };
        let Some(literal) = ast::unwrap_parens(tree, Some(first)) else { return };
        let Some(value) = tree.string_value(literal).map(str::to_string) else { return };
        if self.scopes.functions.contains_key(&pystr::lower(&value)) {
            return;
        }
        let Some(official) = official_spelling(&value) else { return };
        let raw = encode_au3_string(official);
        tree.edit(literal, |kind| {
            if let Au3::StringLiteral { value, .. } = kind {
                *value = official.to_string();
            }
        });
        tree.edit(literal, |kind| {
            if let Au3::StringLiteral { raw: r, .. } = kind {
                *r = raw;
            }
        });
        self.mark_changed(tree);
    }
}

impl Transformer<Au3> for Au3BuiltinCaseNormalization {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, node);
            self.scopes = cache.with(|c| c.scopes(tree));
        }
        if !tree.failed() {
            generic_visit(self, tree, node);
        }
        if !tree.failed() && tree.is_call(node) {
            if let Some(callee) = ast::direct_callee(tree, node) {
                if let Au3::Identifier { name, raw } = tree.kind(callee).clone() {
                    if !self.scopes.functions.contains_key(&name) {
                        if let Some(official) = official_spelling(&raw) {
                            tree.edit(callee, |kind| {
                                if let Au3::Identifier { raw, .. } = kind {
                                    *raw = official.to_string();
                                }
                            });
                            self.mark_changed(tree);
                        }
                        if name == "call" {
                            self.normalize_call_name(tree, node);
                        }
                    }
                }
            }
        }
        tree.leave(1);
        None
    }
}
