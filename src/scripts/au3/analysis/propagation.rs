//! The constant-binding walk and the may-write summaries it rests on: a port of
//! `refinery.lib.scripts.au3.analysis.propagation`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::builtins::call_is_bounded;
use super::constants::{combine_in, constant_value, within_limit_in, Policy};
use super::existence::{assign_kills, execute_kills, Au3ExistenceModel};
use super::interpreter::Summaries;
use super::scopes::{Au3ScopeModel, Binding};
use super::values::*;
use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::base::NodeId;

const MAX_PROPAGATED_PAYLOAD: usize = 4096;

/// `_Lineage`: `None`, a variable read, or a pair of lineages.
pub type Lineage = Option<Rc<LineageItem>>;

pub enum LineageItem {
    Read(NodeId),
    Pair(Lineage, Lineage),
}

fn pair(one: Lineage, two: Lineage) -> Lineage {
    Some(Rc::new(LineageItem::Pair(one, two)))
}

/// `_lineage_reads`.
fn lineage_reads(lineage: &Lineage) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack: Vec<Rc<LineageItem>> = lineage.iter().cloned().collect();
    let mut seen: HashSet<*const LineageItem> = HashSet::new();
    while let Some(item) = stack.pop() {
        if !seen.insert(Rc::as_ptr(&item)) {
            continue;
        }
        match item.as_ref() {
            LineageItem::Read(node) => out.push(*node),
            LineageItem::Pair(one, two) => {
                stack.extend(one.iter().cloned());
                stack.extend(two.iter().cloned());
            }
        }
    }
    out
}

/// `Au3PropagationModel`.
#[derive(Default)]
pub struct Au3PropagationModel {
    pub values: HashMap<NodeId, Au3Value>,
    pub summaries: Rc<Summaries>,
    pub entries: HashMap<NodeId, Rc<HashMap<String, Au3Value>>>,
}

impl Au3PropagationModel {
    pub fn value_at(&self, node: NodeId) -> Option<&Au3Value> {
        self.values.get(&node)
    }

    pub fn may_write(&self, function: &str) -> Option<Rc<HashSet<String>>> {
        self.summaries.get(function).cloned().flatten()
    }

    pub fn entry_globals(&self, call: NodeId) -> Rc<HashMap<String, Au3Value>> {
        self.entries.get(&call).cloned().unwrap_or_default()
    }
}

/// `_State`.
#[derive(Clone, Default)]
struct State {
    constants: HashMap<String, Au3Value>,
    variables: HashMap<String, (Binding, Au3Value)>,
    lineage: HashMap<String, Lineage>,
    version: u64,
    /// The identity of the state object of the reference, for the snapshot memo.
    identity: u64,
}

impl State {
    fn lookup(&self, name: &str) -> Option<Au3Value> {
        if let Some(value) = self.constants.get(name) {
            return Some(value.clone());
        }
        self.variables.get(name).map(|(_, value)| value.clone())
    }

    fn bind(&mut self, name: &str, binding: Binding, value: Option<Au3Value>, lineage: Lineage) {
        let mut changed = self.constants.remove(name).is_some();
        match value {
            None => {
                changed = self.variables.remove(name).is_some() || changed;
                changed = self.lineage.remove(name).is_some() || changed;
            }
            Some(value) => {
                if !changed && self.variables.get(name) != Some(&(binding, value.clone())) {
                    changed = true;
                }
                self.variables.insert(name.to_string(), (binding, value));
                self.lineage.insert(name.to_string(), lineage);
            }
        }
        if changed {
            self.version += 1;
        }
    }

    fn bind_constant(&mut self, name: &str, value: Au3Value, lineage: Lineage) {
        if self.constants.get(name) != Some(&value) {
            self.version += 1;
        }
        self.constants.insert(name.to_string(), value);
        self.lineage.insert(name.to_string(), lineage);
    }

    fn kill(&mut self, name: &str) {
        if self.constants.remove(name).is_some() || self.variables.remove(name).is_some() || self.lineage.remove(name).is_some() {
            self.version += 1;
        }
    }

    fn kill_all(&mut self) {
        if !self.variables.is_empty() {
            self.version += 1;
            for name in self.variables.keys() {
                self.lineage.remove(name);
            }
            self.variables.clear();
        }
    }

    fn replace_with(&mut self, other: State) {
        if self.constants != other.constants || self.variables != other.variables {
            self.version += 1;
        }
        self.constants = other.constants;
        self.variables = other.variables;
        self.lineage = other.lineage;
    }
}

/// `_join_states`.
fn join_states(one: &State, two: &State) -> State {
    let constants: HashMap<String, Au3Value> =
        one.constants.iter().filter(|(name, value)| two.constants.get(*name) == Some(value)).map(|(n, v)| (n.clone(), v.clone())).collect();
    let variables: HashMap<String, (Binding, Au3Value)> =
        one.variables.iter().filter(|(name, entry)| two.variables.get(*name) == Some(entry)).map(|(n, v)| (n.clone(), v.clone())).collect();
    let mut lineage = HashMap::new();
    for name in constants.keys().chain(variables.keys()) {
        let a = one.lineage.get(name).cloned().flatten();
        let b = two.lineage.get(name).cloned().flatten();
        lineage.insert(name.clone(), pair(a, b));
    }
    State { constants, variables, lineage, version: 0, identity: 0 }
}

/// `_argument_variables`.
fn argument_variables(tree: &Au3Tree, call: NodeId) -> HashSet<String> {
    let mut names = HashSet::new();
    for argument in tree.arguments(call) {
        if let Some(node) = ast::unwrap_parens(tree, Some(*argument)) {
            if let Some(name) = tree.variable_name(node) {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// `_builtin_kills`.
pub fn builtin_kills(tree: &mut Au3Tree, call: NodeId) -> (Option<HashSet<String>>, HashSet<String>) {
    let Some(callee) = ast::direct_callee_name(tree, call).map(str::to_string) else {
        return (None, argument_variables(tree, call));
    };
    if callee == "execute" {
        return (execute_kills(tree, call), HashSet::new());
    }
    if callee == "assign" {
        return (assign_kills(tree, call), HashSet::new());
    }
    if call_is_bounded(&callee) {
        return (Some(HashSet::new()), HashSet::new());
    }
    (None, argument_variables(tree, call))
}

/// `_call_kills`.
pub fn call_kills(tree: &mut Au3Tree, call: NodeId, scope_model: &Au3ScopeModel, summaries: &Summaries) -> (Option<HashSet<String>>, HashSet<String>) {
    if let Some(callee) = ast::direct_callee_name(tree, call) {
        if let Some(function) = scope_model.functions.get(callee) {
            let summary = summaries.get(callee).cloned().flatten();
            let arguments = tree.arguments(call).to_vec();
            let byref: HashSet<String> =
                ast::byref_arguments(tree, *function, &arguments).into_iter().map(|v| tree.variable_name(v).unwrap_or("").to_string()).collect();
            return match summary {
                None => (None, byref),
                Some(summary) => (Some(summary.as_ref().clone()), byref),
            };
        }
    }
    builtin_kills(tree, call)
}

/// `_written_names`.
pub fn written_names(tree: &mut Au3Tree, body: &[NodeId], scope_model: &Au3ScopeModel, summaries: &Summaries) -> Option<HashSet<String>> {
    let mut names = HashSet::new();
    for node in ast::scope_nodes(tree, body) {
        if tree.is_variable(node) {
            if ast::is_write_occurrence(tree, node) {
                names.insert(tree.variable_name(node).unwrap_or("").to_string());
            }
            continue;
        }
        if !tree.is_call(node) {
            continue;
        }
        let (kills, byref) = call_kills(tree, node, scope_model, summaries);
        names.extend(kills?);
        names.extend(byref);
    }
    Some(names)
}

/// `_function_scan`.
fn function_scan(tree: &mut Au3Tree, function: NodeId, scope_model: &Au3ScopeModel, existence: &Au3ExistenceModel) -> (HashSet<String>, bool, HashSet<String>) {
    let mut names = HashSet::new();
    let mut everything = false;
    let mut callees = HashSet::new();
    let body = tree.body(function).to_vec();
    for node in ast::scope_nodes(tree, &body) {
        if tree.is_variable(node) {
            if !ast::is_write_occurrence(tree, node) {
                continue;
            }
            let Some(statement) = ast::owning_statement(tree, node) else { continue };
            let name = tree.variable_name(node).unwrap_or("").to_string();
            let binding = scope_model.binding(tree, Some(function), statement, &name);
            let creates_storage = !matches!(tree.kind(statement), Au3::ReDimStatement { .. });
            if existence.write_may_target_global(binding, &name, creates_storage) {
                names.insert(name);
            }
            continue;
        }
        if !tree.is_call(node) {
            continue;
        }
        if let Some(callee) = ast::direct_callee_name(tree, node).map(str::to_string) {
            if let Some(target) = scope_model.functions.get(&callee) {
                callees.insert(callee);
                let arguments = tree.arguments(node).to_vec();
                for variable in ast::byref_arguments(tree, *target, &arguments) {
                    let name = tree.variable_name(variable).unwrap_or("").to_string();
                    let binding = scope_model.binding(tree, Some(function), node, &name);
                    if existence.write_may_target_global(binding, &name, true) {
                        names.insert(name);
                    }
                }
                continue;
            }
        }
        match builtin_kills(tree, node).0 {
            None => everything = true,
            Some(kills) => names.extend(kills),
        }
    }
    (names, everything, callees)
}

/// `_build_summaries`.
fn build_summaries(tree: &mut Au3Tree, scope_model: &Au3ScopeModel, existence: &Au3ExistenceModel) -> Summaries {
    let mut scanned = Vec::new();
    for (name, function) in &scope_model.functions {
        scanned.push((name.clone(), function_scan(tree, *function, scope_model, existence)));
    }
    let mut summaries: Summaries = HashMap::new();
    for (name, (names, everything, _)) in &scanned {
        summaries.insert(name.clone(), if *everything { None } else { Some(Rc::new(names.clone())) });
    }
    let mut changed = true;
    while changed {
        changed = false;
        for (name, (names, everything, callees)) in &scanned {
            if *everything {
                continue;
            }
            let mut merged = Some(names.clone());
            for callee in callees {
                match summaries.get(callee).cloned().flatten() {
                    None => {
                        merged = None;
                        break;
                    }
                    Some(summary) => merged.as_mut().unwrap().extend(summary.iter().cloned()),
                }
            }
            let current = summaries.get(name).cloned().flatten();
            let differs = match (&merged, &current) {
                (None, None) => false,
                (Some(a), Some(b)) => a != b.as_ref(),
                _ => true,
            };
            if differs {
                summaries.insert(name.clone(), merged.map(Rc::new));
                changed = true;
            }
        }
    }
    summaries
}

/// The policy of `_proven` / `_unproven`.
struct StatePolicy<'a> {
    functions: Rc<Functions>,
    state: &'a State,
    limit: Option<usize>,
    literals: &'a mut Literals,
}

impl Policy for StatePolicy<'_> {
    fn functions(&self) -> Rc<Functions> {
        self.functions.clone()
    }

    fn limit(&self) -> Option<usize> {
        self.limit
    }

    fn literals(&mut self) -> &mut Literals {
        self.literals
    }

    fn has_lookup(&self) -> bool {
        true
    }

    fn lookup(&mut self, _tree: &mut Au3Tree, name: &str) -> Option<Au3Value> {
        self.state.lookup(name)
    }
}

/// `_Walker`.
struct Walker<'m> {
    scope_model: &'m Au3ScopeModel,
    summaries: &'m Summaries,
    functions: Rc<Functions>,
    values: HashMap<NodeId, Au3Value>,
    entries: HashMap<NodeId, Rc<HashMap<String, Au3Value>>>,
    literals: Literals,
    reads: Vec<Lineage>,
    snapshot_state: u64,
    snapshot_version: u64,
    snapshot: Rc<HashMap<String, Au3Value>>,
    identities: u64,
}

impl<'m> Walker<'m> {
    fn copy(&mut self, state: &State) -> State {
        self.identities += 1;
        let mut copy = state.clone();
        copy.identity = self.identities;
        copy
    }

    fn fresh(&mut self) -> State {
        self.identities += 1;
        State { identity: self.identities, ..State::default() }
    }

    fn proven(&mut self, tree: &mut Au3Tree, expression: Option<NodeId>, state: &State, limit: Option<usize>) -> Option<Au3Value> {
        if !tree.enter(1) {
            return None;
        }
        let mut policy = StatePolicy { functions: self.functions.clone(), state, limit, literals: &mut self.literals };
        let result = constant_value(tree, expression, &mut policy);
        tree.leave(1);
        result
    }

    /// `_reads_of`.
    fn reads_of(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, expression: Option<NodeId>, state: &mut State) -> Lineage {
        if !tree.enter(1) {
            return None;
        }
        self.reads.push(None);
        self.visit_expression(tree, scope, expression, state);
        tree.leave(1);
        self.reads.pop().flatten()
    }

    /// `_bind_proven`.
    fn bind_proven(&mut self, tree: &mut Au3Tree, expression: Option<NodeId>, state: &State, lineage: &Lineage) -> Option<Au3Value> {
        if !tree.enter(1) {
            return None;
        }
        let mut value = self.proven(tree, expression, state, Some(MAX_PROPAGATED_PAYLOAD));
        if value.is_none() && lineage.is_some() {
            value = self.proven(tree, expression, state, None);
            if let Some(v) = &value {
                if !within_limit_in(tree, v, Some(MAX_PROPAGATED_PAYLOAD)) {
                    self.retract(lineage);
                    value = None;
                }
            }
        }
        tree.leave(1);
        value
    }

    /// `_bind_combined`.
    fn bind_combined(&mut self, tree: &mut Au3Tree, operator: &str, current: &Au3Value, operand: &Au3Value, lineage: &Lineage) -> Option<Au3Value> {
        if !tree.enter(1) {
            return None;
        }
        let mut value = combine_in(tree, operator, current, operand, Some(MAX_PROPAGATED_PAYLOAD));
        if value.is_none() && lineage.is_some() {
            value = combine_in(tree, operator, current, operand, None);
            if let Some(v) = &value {
                if !within_limit_in(tree, v, Some(MAX_PROPAGATED_PAYLOAD)) {
                    self.retract(lineage);
                    value = None;
                }
            }
        }
        tree.leave(1);
        value
    }

    fn retract(&mut self, lineage: &Lineage) {
        for node in lineage_reads(lineage) {
            self.values.remove(&node);
        }
    }

    fn walk_scope(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, body: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        let mut state = self.fresh();
        for statement in body {
            self.visit_statement(tree, scope, *statement, &mut state);
        }
        tree.leave(1);
    }

    fn visit_statement(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, statement: NodeId, state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        match tree.kind(statement).clone() {
            Au3::FunctionDeclaration { .. } => {}
            Au3::VariableDeclaration { .. } => self.visit_declaration(tree, scope, statement, state),
            Au3::EnumDeclaration { .. } => self.visit_enum(tree, scope, statement, state),
            Au3::ReDimStatement { targets } => {
                if tree.enter(1) {
                    for target in targets {
                        let Au3::ReDimTarget { variable, dimensions } = tree.kind(target).clone() else { continue };
                        for dimension in dimensions {
                            self.visit_expression(tree, scope, Some(dimension), state);
                        }
                        if let Some(name) = variable.and_then(|v| tree.variable_name(v)).map(str::to_string) {
                            state.kill(&name);
                        }
                    }
                    tree.leave(1);
                }
            }
            Au3::IfStatement { .. } => self.visit_if(tree, scope, statement, state),
            Au3::WhileStatement { test, body } | Au3::DoUntilStatement { test, body, .. } => self.visit_loop(tree, scope, test, &body, state),
            Au3::ForStatement { variable, start, limit, step, body } => {
                if tree.enter(1) {
                    self.visit_expression(tree, scope, start, state);
                    self.visit_expression(tree, scope, limit, state);
                    self.visit_expression(tree, scope, step, state);
                    if let Some(name) = variable.and_then(|v| tree.variable_name(v)).map(str::to_string) {
                        state.kill(&name);
                    }
                    self.visit_loop(tree, scope, None, &body, state);
                    tree.leave(1);
                }
            }
            Au3::ForInStatement { variable, iterable, body } => {
                if tree.enter(1) {
                    self.visit_expression(tree, scope, iterable, state);
                    if let Some(name) = variable.and_then(|v| tree.variable_name(v)).map(str::to_string) {
                        state.kill(&name);
                    }
                    self.visit_loop(tree, scope, None, &body, state);
                    tree.leave(1);
                }
            }
            Au3::SwitchStatement { discriminant, cases } => {
                if tree.enter(1) {
                    self.visit_expression(tree, scope, discriminant, state);
                    let mut outcomes = Vec::new();
                    let mut has_else = false;
                    for case in cases {
                        let Au3::SwitchCase { values, has_values, body } = tree.kind(case).clone() else { continue };
                        if !has_values {
                            has_else = true;
                        } else {
                            for value in values {
                                self.visit_case_value(tree, scope, value, state);
                            }
                        }
                        outcomes.push(self.visit_branch(tree, scope, &body, state));
                    }
                    if !has_else {
                        outcomes.push(self.copy(state));
                    }
                    self.join_into(state, outcomes);
                    tree.leave(1);
                }
            }
            Au3::SelectStatement { cases } => {
                if tree.enter(1) {
                    let mut outcomes = Vec::new();
                    let mut has_else = false;
                    for case in cases {
                        let Au3::SelectCase { test, body } = tree.kind(case).clone() else { continue };
                        if test.is_none() {
                            has_else = true;
                        } else {
                            self.visit_expression(tree, scope, test, state);
                        }
                        outcomes.push(self.visit_branch(tree, scope, &body, state));
                    }
                    if !has_else {
                        outcomes.push(self.copy(state));
                    }
                    self.join_into(state, outcomes);
                    tree.leave(1);
                }
            }
            Au3::WithStatement { object, body } => {
                self.visit_expression(tree, scope, object, state);
                for inner in body {
                    self.visit_statement(tree, scope, inner, state);
                }
            }
            _ => {
                for child in tree.children(statement) {
                    if tree.kind(child).is_expression() {
                        self.visit_expression(tree, scope, Some(child), state);
                    }
                }
            }
        }
        tree.leave(1);
    }

    fn visit_declaration(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, statement: NodeId, state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        let Au3::VariableDeclaration { declarations, is_const, is_static, .. } = tree.kind(statement).clone() else {
            tree.leave(1);
            return;
        };
        for declarator in declarations {
            let Au3::VariableDeclarator { variable, dimensions, initializer } = tree.kind(declarator).clone() else { continue };
            for dimension in dimensions {
                self.visit_expression(tree, scope, dimension, state);
            }
            let lineage = self.reads_of(tree, scope, initializer, state);
            let Some(name) = variable.and_then(|v| tree.variable_name(v)).map(str::to_string) else { continue };
            if is_const {
                match self.bind_proven(tree, initializer, state, &lineage) {
                    None => state.kill(&name),
                    Some(value) => state.bind_constant(&name, value, lineage),
                }
                continue;
            }
            if is_static {
                state.kill(&name);
                continue;
            }
            let binding = self.scope_model.binding(tree, scope, statement, &name);
            let value = self.bind_proven(tree, initializer, state, &lineage);
            state.bind(&name, binding, value, lineage);
        }
        tree.leave(1);
    }

    fn visit_enum(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, statement: NodeId, state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        let Au3::EnumDeclaration { declarations, step_operator, step_value, .. } = tree.kind(statement).clone() else {
            tree.leave(1);
            return;
        };
        use num_traits::ToPrimitive;
        let mut counter = Some(of_int(0));
        let mut counter_lineage: Lineage = None;
        // A step outside the int64 range is no value of the domain; every counter it would
        // step is unknown.
        let step = step_value.to_i64().map(of_int);
        for declarator in declarations {
            let Au3::EnumDeclarator { variable, initializer } = tree.kind(declarator).clone() else { continue };
            let name = variable.and_then(|v| tree.variable_name(v)).map(str::to_string);
            if initializer.is_some() {
                let lineage = self.reads_of(tree, scope, initializer, state);
                let value = self.bind_proven(tree, initializer, state, &lineage);
                match (value, &name) {
                    (Some(value), Some(name)) => {
                        state.bind_constant(name, value.clone(), lineage.clone());
                        counter = step.as_ref().and_then(|step| apply_binary(step_operator, &value, step));
                        counter_lineage = lineage;
                    }
                    _ => {
                        counter = None;
                        counter_lineage = None;
                        if let Some(name) = &name {
                            state.kill(name);
                        }
                    }
                }
                continue;
            }
            let Some(name) = name else { continue };
            let Some(current) = counter.clone() else {
                state.kill(&name);
                continue;
            };
            state.bind_constant(&name, current.clone(), counter_lineage.clone());
            counter = step.as_ref().and_then(|step| apply_binary(step_operator, &current, step));
        }
        tree.leave(1);
    }

    fn visit_assignment(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, assignment: NodeId, state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        self.visit_assignment_inner(tree, scope, assignment, state);
        tree.leave(1);
    }

    fn visit_assignment_inner(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, assignment: NodeId, state: &mut State) {
        let Au3::Assignment { target, operator, value } = tree.kind(assignment).clone() else { return };
        let lineage = self.reads_of(tree, scope, value, state);
        self.visit_target(tree, scope, target, state);
        let Some(variable) = ast::store_target_variable(tree, target) else { return };
        let name = tree.variable_name(variable).unwrap_or("").to_string();
        if !ast::unwrap_parens(tree, target).is_some_and(|t| tree.is_variable(t)) {
            state.kill(&name);
            return;
        }
        let Some(statement) = ast::owning_statement(tree, assignment) else { return };
        let binding = self.scope_model.binding(tree, scope, statement, &name);
        if binding == Binding::None {
            state.kill(&name);
            return;
        }
        if operator == "=" {
            let value = self.bind_proven(tree, value, state, &lineage);
            state.bind(&name, binding, value, lineage);
            return;
        }
        let current = state.lookup(&name);
        let mut operand = self.proven(tree, value, state, Some(MAX_PROPAGATED_PAYLOAD));
        if operand.is_none() && lineage.is_some() {
            operand = self.proven(tree, value, state, None);
        }
        let combined = pair(state.lineage.get(&name).cloned().flatten(), lineage);
        let (Some(current), Some(operand)) = (current, operand) else {
            state.bind(&name, binding, None, None);
            return;
        };
        let operator = operator.trim_end_matches('=');
        let value = self.bind_combined(tree, operator, &current, &operand, &combined);
        state.bind(&name, binding, value, combined);
    }

    fn visit_target(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, target: Option<NodeId>, state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        let node = ast::unwrap_parens(tree, target);
        match node.map(|n| tree.kind(n).clone()) {
            Some(Au3::ArrayAccess { array, index }) => {
                self.visit_expression(tree, scope, index, state);
                self.visit_target(tree, scope, array, state);
            }
            Some(Au3::MemberAccess { object, .. }) => self.visit_target(tree, scope, object, state),
            _ => {}
        }
        tree.leave(1);
    }

    fn visit_expression(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, node: Option<NodeId>, state: &mut State) {
        let Some(node) = node else { return };
        if !tree.enter(1) {
            return;
        }
        match tree.kind(node).clone() {
            Au3::Variable { name, .. } => {
                let name = &name;
                if let Some(value) = state.lookup(name) {
                    if within_limit_in(tree, &value, Some(MAX_PROPAGATED_PAYLOAD)) {
                        let lineage = state.lineage.get(name).cloned().flatten();
                        self.values.insert(node, value);
                        if let Some(last) = self.reads.last_mut() {
                            let read = pair(Some(Rc::new(LineageItem::Read(node))), lineage);
                            *last = pair(read, last.take());
                        }
                    }
                }
            }
            Au3::Assignment { .. } => self.visit_assignment(tree, scope, node, state),
            Au3::Call { .. } => self.visit_call(tree, scope, node, state),
            _ => {
                for child in tree.children(node) {
                    if tree.kind(child).is_expression() {
                        self.visit_expression(tree, scope, Some(child), state);
                    }
                }
            }
        }
        tree.leave(1);
    }

    fn visit_call(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, call: NodeId, state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        let (kills, byref) = call_kills(tree, call, self.scope_model, self.summaries);
        let Au3::Call { callee: callee_node, arguments } = tree.kind(call).clone() else {
            tree.leave(1);
            return;
        };
        if !ast::unwrap_parens(tree, callee_node).is_some_and(|c| tree.is_variable(c)) {
            self.visit_expression(tree, scope, callee_node, state);
        }
        let callee = ast::direct_callee_name(tree, call).map(str::to_string);
        let function = callee.as_ref().and_then(|c| self.scope_model.functions.get(c).copied());
        for (index, argument) in arguments.iter().enumerate() {
            let node = ast::unwrap_parens(tree, Some(*argument));
            if let Some(name) = node.and_then(|n| tree.variable_name(n)) {
                if let Some(function) = function {
                    let params = tree.params(function);
                    if index < params.len() && matches!(tree.kind(params[index]), Au3::Parameter { by_ref: true, .. }) {
                        continue;
                    }
                } else if byref.contains(name) {
                    continue;
                }
            }
            self.visit_expression(tree, scope, Some(*argument), state);
        }
        if scope.is_none() && function.is_some() {
            if let Some(callee) = &callee {
                if matches!(self.summaries.get(callee), Some(Some(summary)) if summary.is_empty()) {
                    let snapshot = self.entry_snapshot(state);
                    self.entries.insert(call, snapshot);
                }
            }
        }
        for name in &byref {
            state.kill(name);
        }
        match kills {
            None => state.kill_all(),
            Some(kills) => {
                for name in &kills {
                    state.kill(name);
                }
            }
        }
        tree.leave(1);
    }

    /// `_entry_snapshot`.
    fn entry_snapshot(&mut self, state: &State) -> Rc<HashMap<String, Au3Value>> {
        if self.snapshot_state != state.identity || self.snapshot_version != state.version {
            let mut snapshot = state.constants.clone();
            for (name, (_, value)) in &state.variables {
                snapshot.insert(name.clone(), value.clone());
            }
            self.snapshot = Rc::new(snapshot);
            self.snapshot_state = state.identity;
            self.snapshot_version = state.version;
        }
        self.snapshot.clone()
    }

    fn visit_if(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, statement: NodeId, state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        let Au3::IfStatement { test, body, elseifs, else_body, has_else } = tree.kind(statement).clone() else {
            tree.leave(1);
            return;
        };
        self.visit_expression(tree, scope, test, state);
        let mut outcomes = vec![self.visit_branch(tree, scope, &body, state)];
        for elseif in elseifs {
            let Au3::ElseIf { test, body } = tree.kind(elseif).clone() else { continue };
            self.visit_expression(tree, scope, test, state);
            outcomes.push(self.visit_branch(tree, scope, &body, state));
        }
        if !has_else {
            outcomes.push(self.copy(state));
        } else {
            outcomes.push(self.visit_branch(tree, scope, &else_body, state));
        }
        self.join_into(state, outcomes);
        tree.leave(1);
    }

    fn visit_case_value(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, value: NodeId, state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        match tree.kind(value).clone() {
            Au3::CaseRange { start, end } => {
                self.visit_expression(tree, scope, start, state);
                self.visit_expression(tree, scope, end, state);
            }
            kind if kind.is_expression() => self.visit_expression(tree, scope, Some(value), state),
            _ => {}
        }
        tree.leave(1);
    }

    fn visit_branch(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, body: &[NodeId], state: &State) -> State {
        let mut branch = self.copy(state);
        if !tree.enter(1) {
            return branch;
        }
        for statement in body {
            self.visit_statement(tree, scope, *statement, &mut branch);
        }
        tree.leave(1);
        branch
    }

    fn visit_loop(&mut self, tree: &mut Au3Tree, scope: Option<NodeId>, test: Option<NodeId>, body: &[NodeId], state: &mut State) {
        if !tree.enter(1) {
            return;
        }
        match written_names(tree, body, self.scope_model, self.summaries) {
            None => state.kill_all(),
            Some(written) => {
                for name in &written {
                    state.kill(name);
                }
            }
        }
        self.visit_expression(tree, scope, test, state);
        let mut branch = self.copy(state);
        for statement in body {
            self.visit_statement(tree, scope, *statement, &mut branch);
        }
        tree.leave(1);
    }

    fn join_into(&mut self, state: &mut State, outcomes: Vec<State>) {
        let mut outcomes = outcomes.into_iter();
        let mut result = outcomes.next().expect("a join has outcomes");
        for outcome in outcomes {
            result = join_states(&result, &outcome);
        }
        state.replace_with(result);
    }
}

/// `build_propagation_model`.
pub fn build_propagation_model(tree: &mut Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, existence: &Au3ExistenceModel) -> Au3PropagationModel {
    if !tree.enter(1) {
        return Au3PropagationModel::default();
    }
    let summaries = build_summaries(tree, scope_model, existence);
    let mut walker = Walker {
        scope_model,
        summaries: &summaries,
        functions: scope_model.function_names(),
        values: HashMap::new(),
        entries: HashMap::new(),
        literals: Literals::new(),
        reads: Vec::new(),
        snapshot_state: u64::MAX,
        snapshot_version: 0,
        snapshot: Rc::new(HashMap::new()),
        identities: 0,
    };
    for (scope, owner) in ast::scope_bodies(tree, root) {
        let body = tree.body(owner).to_vec();
        walker.walk_scope(tree, scope, &body);
    }
    let (values, entries) = (std::mem::take(&mut walker.values), std::mem::take(&mut walker.entries));
    drop(walker);
    tree.leave(1);
    Au3PropagationModel { values, summaries: Rc::new(summaries), entries }
}
