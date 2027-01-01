//! Recover original control flow from control-flow-flattened PowerShell scripts: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.unflatten`.
//!
//! Public API: [`ControlFlowDeflattening`] (`Ps1ControlFlowDeflattening`) and [`spec`].
//!
//! A state (`_StateKey`, a `Ps1Constant`) is a [`Fact`]; the state machine is an `IndexMap`
//! (dict order). The sets of states the reference builds are only ever tested for membership or
//! reduced order-independently, so their order is not observable. `is_exit` answers are
//! memoized per machine: the emulator is pure for a fixed condition.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};

use indexmap::IndexMap;

use crate::scripts::base::{pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::blocks::Shadowed;
use crate::scripts::ps1::analysis::cache::model_cache;
use crate::scripts::ps1::analysis::callgraph::CallGraph;
use crate::scripts::ps1::analysis::dispatch::Dispatch;
use crate::scripts::ps1::analysis::model::NameSet;
use crate::scripts::ps1::analysis::naming::{named_references, reads_unreadable_name, NameRole};
use crate::scripts::ps1::analysis::opaque::{runs_unreadable_code, writes_nobody_can_attribute};
use crate::scripts::ps1::analysis::values::{elements_of, evaluate, switch_matches, text_of, Fact};
use crate::scripts::ps1::ast::{binding_key, get_body, unwrap_parens, variable_key};
use crate::scripts::ps1::model::{Clause, Ps1, Ps1Tree, ScopeModifier};

use super::emulator::evaluate_truthy;
use super::helpers::{inside_value_producing_context, reads_what_the_switch_binds, switch_clause_body};
use super::removal::RemovalPlan;

const MAX_STATES: usize = 500;
const MAX_UNROLL_ITERATIONS: usize = 500;

type StateKey = Fact;
type VarKey = (String, ScopeModifier);
type Env = HashMap<VarKey, StateKey>;
type States = IndexMap<StateKey, StateBlock>;

/// `_unwrap_constant`.
fn unwrap_constant(tree: &Ps1Tree, node: NodeId) -> Option<StateKey> {
    let outcome = evaluate(tree, Some(node));
    let value = outcome.value.clone();
    if outcome.may_throw() || !matches!(value, Fact::Constant(_)) || elements_of(&value).is_some() {
        return None;
    }
    Some(value)
}

/// `_dispatches_by_equality`.
fn dispatches_by_equality<'a>(states: impl IntoIterator<Item = &'a StateKey>, case_sensitive: bool) -> bool {
    let mut distinct: Vec<&StateKey> = Vec::new();
    let mut seen: HashSet<&StateKey> = HashSet::new();
    for state in states {
        if seen.insert(state) {
            distinct.push(state);
        }
    }
    for (index, value) in distinct.iter().enumerate() {
        for other in &distinct[index + 1..] {
            if switch_matches(value, other, case_sensitive) != Some(false) {
                return false;
            }
        }
    }
    true
}

#[derive(Clone, Debug)]
enum Transition {
    Linear(StateKey),
    Conditional {
        condition: NodeId,
        true_target: StateKey,
        false_target: StateKey,
        true_prefix: Vec<NodeId>,
        false_prefix: Vec<NodeId>,
    },
    Exit,
}

impl Transition {
    fn successors(&self) -> Vec<StateKey> {
        match self {
            Transition::Linear(target) => vec![target.clone()],
            Transition::Conditional { true_target, false_target, .. } => vec![true_target.clone(), false_target.clone()],
            Transition::Exit => Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct StateBlock {
    statements: Vec<NodeId>,
    transition: Transition,
}

struct DispatcherMatch {
    state_var_name: String,
    state_var_scope: ScopeModifier,
    condition: NodeId,
    switch: NodeId,
}

/// `_var_key`.
fn var_key(tree: &Ps1Tree, node: NodeId) -> VarKey {
    match tree.kind(node) {
        Ps1::Variable { name, scope, .. } => {
            let scope = if *scope == ScopeModifier::Local { ScopeModifier::None } else { *scope };
            (pystr::lower(name), scope)
        }
        _ => unreachable!("_var_key of a non-variable"),
    }
}

/// `_collect_variables`.
fn collect_variables(tree: &Ps1Tree, node: NodeId) -> HashSet<VarKey> {
    let mut result = HashSet::new();
    for child in tree.walk(node) {
        if let Ps1::Variable { name, scope, .. } = tree.kind(child) {
            let lower = pystr::lower(name);
            if *scope == ScopeModifier::None && matches!(lower.as_str(), "true" | "false" | "null") {
                continue;
            }
            result.insert(var_key(tree, child));
        }
    }
    result
}

/// The predicate `_make_exit_check` returns, memoized.
struct ExitCheck {
    condition: NodeId,
    var_name: String,
    memo: RefCell<HashMap<StateKey, Option<bool>>>,
}

impl ExitCheck {
    fn new(condition: NodeId, var_name: &str) -> ExitCheck {
        ExitCheck { condition, var_name: var_name.to_string(), memo: RefCell::new(HashMap::new()) }
    }

    /// `evaluate_truthy(condition, {var_name: value})`.
    fn truth(&self, tree: &mut Ps1Tree, value: &StateKey) -> Option<bool> {
        if let Some(found) = self.memo.borrow().get(value) {
            return *found;
        }
        let mut bindings: IndexMap<String, Fact> = IndexMap::new();
        bindings.insert(self.var_name.clone(), value.clone());
        let result = evaluate_truthy(tree, self.condition, &bindings);
        self.memo.borrow_mut().insert(value.clone(), result);
        result
    }

    /// `is_exit(state_value)`.
    fn is_exit(&self, tree: &mut Ps1Tree, value: &StateKey) -> bool {
        match self.truth(tree, value) {
            None => false,
            Some(result) => !result,
        }
    }
}

/// `_exit_condition_is_total`.
fn exit_condition_is_total(tree: &mut Ps1Tree, check: &ExitCheck, states: &States) -> bool {
    let mut values: Vec<StateKey> = states.keys().cloned().collect();
    for block in states.values() {
        values.extend(block.transition.successors());
    }
    let mut seen = HashSet::new();
    values.into_iter().filter(|v| seen.insert(v.clone())).all(|value| check.truth(tree, &value).is_some())
}

/// `_is_state_assignment`.
fn is_state_assignment(tree: &Ps1Tree, stmt: NodeId, var_name: &str, var_scope: ScopeModifier) -> Option<StateKey> {
    let (key, value) = get_simple_assignment(tree, stmt)?;
    if key.0 != var_name || key.1 != var_scope {
        return None;
    }
    unwrap_constant(tree, value)
}

/// `_get_simple_assignment`.
fn get_simple_assignment(tree: &Ps1Tree, stmt: NodeId) -> Option<(VarKey, NodeId)> {
    let Ps1::ExpressionStatement { expression: Some(expr) } = tree.kind(stmt) else {
        return None;
    };
    let Ps1::AssignmentExpression { target, operator, value } = tree.kind(*expr) else {
        return None;
    };
    if operator != "=" {
        return None;
    }
    let target = (*target)?;
    if !matches!(tree.kind(target), Ps1::Variable { .. }) {
        return None;
    }
    let value = (*value)?;
    Some((var_key(tree, target), value))
}

/// `_resolve_bool`.
fn resolve_bool(tree: &mut Ps1Tree, node: NodeId, env: &Env) -> Option<bool> {
    if !tree.kind(node).is_expression() {
        return None;
    }
    if collect_variables(tree, node).iter().any(|key| !env.contains_key(key)) {
        return None;
    }
    let mut bindings: IndexMap<String, Fact> = IndexMap::new();
    for ((name, scope), value) in env {
        if *scope == ScopeModifier::None {
            bindings.insert(name.clone(), value.clone());
        }
    }
    evaluate_truthy(tree, node, &bindings)
}

/// `_match_dispatcher`.
fn match_dispatcher(tree: &Ps1Tree, loop_: NodeId) -> Option<DispatcherMatch> {
    let Ps1::WhileLoop { condition, body, .. } = tree.kind(loop_) else {
        return None;
    };
    let cond = (*condition)?;
    let body = (*body)?;
    let Ps1::Block { body: statements } = tree.kind(body) else {
        return None;
    };
    if statements.len() != 1 {
        return None;
    }
    let switch = statements[0];
    let Ps1::SwitchStatement { value, file, .. } = tree.kind(switch) else {
        return None;
    };
    if *file {
        return None;
    }
    let switch_val = (*value)?;
    if !matches!(tree.kind(switch_val), Ps1::Variable { .. }) {
        return None;
    }
    let state_key = var_key(tree, switch_val);
    let cond_vars = collect_variables(tree, cond);
    if cond_vars.is_empty() || !cond_vars.contains(&state_key) || cond_vars.len() > 1 {
        return None;
    }
    Some(DispatcherMatch { state_var_name: state_key.0, state_var_scope: state_key.1, condition: cond, switch })
}

/// `_find_state_init`.
fn find_state_init(
    tree: &Ps1Tree,
    body: &[NodeId],
    loop_index: usize,
    var_name: &str,
    var_scope: ScopeModifier,
    calls: &CallGraph,
) -> Option<(usize, StateKey)> {
    for i in (0..loop_index).rev() {
        if let Some(value) = is_state_assignment(tree, body[i], var_name, var_scope) {
            return Some((i, value));
        }
        if may_write_the_state(tree, body[i], var_name, calls) {
            return None;
        }
    }
    None
}

/// `_may_write_the_state`.
fn may_write_the_state(tree: &Ps1Tree, statement: NodeId, var_name: &str, calls: &CallGraph) -> bool {
    let key = variable_key(var_name);
    for node in tree.walk(statement) {
        if matches!(tree.kind(node), Ps1::Variable { .. }) && binding_key(tree, node) == key {
            return true;
        }
        if writes_nobody_can_attribute(tree, node) || calls.may_run_a_body(tree, node) {
            return true;
        }
        if named_references(tree, node).iter().any(|r| r.key == key && r.role != NameRole::Reads) {
            return true;
        }
    }
    false
}

/// `_StateReads`.
struct StateReads {
    bodies: NameSet,
    first: HashMap<String, usize>,
    last: HashMap<String, usize>,
    every: Vec<usize>,
    running: Vec<usize>,
}

impl StateReads {
    fn new(tree: &Ps1Tree, body: &[NodeId], calls: &CallGraph, bodies: NameSet) -> StateReads {
        let mut reads = StateReads { bodies, first: HashMap::new(), last: HashMap::new(), every: Vec::new(), running: Vec::new() };
        for (index, &statement) in body.iter().enumerate() {
            let mut every = false;
            let mut running = false;
            for node in tree.walk(statement) {
                if matches!(tree.kind(node), Ps1::Variable { .. }) {
                    reads.mark(binding_key(tree, node), index);
                }
                for reference in named_references(tree, node) {
                    reads.mark(reference.key, index);
                }
                if reads_unreadable_name(tree, node) || runs_unreadable_code(tree, node) {
                    every = true;
                } else if calls.may_run_a_body(tree, node) {
                    running = true;
                }
            }
            if every || (running && reads.bodies.every_name) {
                reads.every.push(index);
            } else if running {
                reads.running.push(index);
            }
        }
        reads
    }

    fn mark(&mut self, name: String, index: usize) {
        self.first.entry(name.clone()).or_insert(index);
        self.last.insert(name, index);
    }

    fn runs_a_reader(&self, key: &str) -> &[usize] {
        if self.bodies.names.contains(key) {
            &self.running
        } else {
            &[]
        }
    }

    /// `after`.
    fn after(&self, index: usize, var_name: &str) -> bool {
        let key = variable_key(var_name);
        let mut later: i64 = self.last.get(&key).map_or(-1, |&v| v as i64);
        if let Some(&e) = self.every.last() {
            later = later.max(e as i64);
        }
        if let Some(&r) = self.runs_a_reader(&key).last() {
            later = later.max(r as i64);
        }
        later > index as i64
    }

    /// `first`.
    fn first(&self, var_name: &str) -> Option<usize> {
        let key = variable_key(var_name);
        let mut found: Vec<usize> = Vec::new();
        found.extend(self.every.first());
        found.extend(self.runs_a_reader(&key).first());
        if let Some(&mentioned) = self.first.get(&key) {
            found.push(mentioned);
        }
        found.into_iter().min()
    }
}

/// `_may_read`.
fn may_read(tree: &Ps1Tree, statements: &[NodeId], names: &HashSet<String>, calls: &CallGraph, bodies: &NameSet) -> bool {
    let keys: HashSet<String> = names.iter().map(|name| variable_key(name)).collect();
    for &statement in statements {
        for node in tree.walk(statement) {
            if matches!(tree.kind(node), Ps1::Variable { .. }) && keys.contains(&binding_key(tree, node)) {
                return true;
            }
            if named_references(tree, node).iter().any(|r| keys.contains(&r.key)) {
                return true;
            }
            if calls.may_run_a_body(tree, node) && (bodies.every_name || !keys.is_disjoint(&bodies.names)) {
                return true;
            }
        }
    }
    false
}

/// `_strip_trailing_break`.
fn strip_trailing_break(tree: &Ps1Tree, stmts: Vec<NodeId>) -> Vec<NodeId> {
    if let Some(&last) = stmts.last() {
        if matches!(tree.kind(last), Ps1::BreakStatement { label: None }) {
            return stmts[..stmts.len() - 1].to_vec();
        }
    }
    stmts
}

/// `_ClauseGuard`.
struct ClauseGuard<'a> {
    dispatch: &'a Dispatch,
    calls: &'a CallGraph,
    shadowed: &'a Shadowed,
}

impl ClauseGuard<'_> {
    fn admits(&self, tree: &Ps1Tree, stmts: &[NodeId]) -> bool {
        switch_clause_body(tree, stmts, self.dispatch, self.calls, self.shadowed).is_some()
    }

    fn admits_condition(&self, tree: &Ps1Tree, condition: NodeId) -> bool {
        !reads_what_the_switch_binds(tree, &[condition], self.calls, self.shadowed)
    }
}

fn block_body(tree: &Ps1Tree, block: Option<NodeId>) -> Vec<NodeId> {
    block.and_then(|b| tree.kind(b).body_list().map(<[NodeId]>::to_vec)).unwrap_or_default()
}

/// `_extract_transition`.
fn extract_transition(
    tree: &mut Ps1Tree,
    stmts: &[NodeId],
    var_name: &str,
    var_scope: ScopeModifier,
    check: &ExitCheck,
) -> Option<(Vec<NodeId>, Transition)> {
    let &last = stmts.last()?;
    if let Some(state_val) = is_state_assignment(tree, last, var_name, var_scope) {
        let side_effects = stmts[..stmts.len() - 1].to_vec();
        if check.is_exit(tree, &state_val) {
            return Some((side_effects, Transition::Exit));
        }
        return Some((side_effects, Transition::Linear(state_val)));
    }
    if let Ps1::IfStatement { clauses, else_block: Some(else_block) } = tree.kind(last) {
        if clauses.len() == 1 {
            let Clause { condition, body } = clauses[0];
            let true_body = strip_trailing_break(tree, block_body(tree, body));
            let false_body = strip_trailing_break(tree, block_body(tree, Some(*else_block)));
            if true_body.is_empty() || false_body.is_empty() {
                return None;
            }
            let true_state = is_state_assignment(tree, *true_body.last().unwrap(), var_name, var_scope)?;
            let false_state = is_state_assignment(tree, *false_body.last().unwrap(), var_name, var_scope)?;
            let condition = condition?;
            let side_effects = stmts[..stmts.len() - 1].to_vec();
            return Some((
                side_effects,
                Transition::Conditional {
                    condition,
                    true_target: true_state,
                    false_target: false_state,
                    true_prefix: true_body[..true_body.len() - 1].to_vec(),
                    false_prefix: false_body[..false_body.len() - 1].to_vec(),
                },
            ));
        }
    }
    None
}

/// `_extract_state_machine`.
fn extract_state_machine(tree: &mut Ps1Tree, m: &DispatcherMatch, check: &ExitCheck, guard: &ClauseGuard) -> Option<States> {
    let mut states: States = IndexMap::new();
    let Ps1::SwitchStatement { clauses, regex, wildcard, case_sensitive, .. } = tree.kind(m.switch).clone() else {
        return None;
    };
    for Clause { condition, body } in clauses {
        let Some(condition) = condition else {
            continue;
        };
        let state_id = unwrap_constant(tree, condition)?;
        if states.contains_key(&state_id) {
            return None;
        }
        let body = strip_trailing_break(tree, block_body(tree, body));
        let (side_effects, transition) = extract_transition(tree, &body, &m.state_var_name, m.state_var_scope, check)?;
        if !guard.admits(tree, &side_effects) {
            return None;
        }
        if let Transition::Conditional { condition, true_prefix, false_prefix, .. } = &transition {
            if !(guard.admits(tree, true_prefix) && guard.admits(tree, false_prefix) && guard.admits_condition(tree, *condition)) {
                return None;
            }
        }
        states.insert(state_id, StateBlock { statements: side_effects, transition });
    }
    if states.len() > MAX_STATES {
        return None;
    }
    let mut reached: Vec<StateKey> = states.keys().cloned().collect();
    for block in states.values() {
        reached.extend(block.transition.successors());
    }
    if !dispatches_by_equality(reached.iter(), case_sensitive) {
        return None;
    }
    if (regex || wildcard) && !patterns_match_by_value(tree, regex, case_sensitive, &states, check) {
        return None;
    }
    Some(states)
}

/// `_REGEX_SYNTAX`.
const REGEX_SYNTAX: &str = "\\^$.|?*+()[]{}";
/// `_WILDCARD_SYNTAX`.
const WILDCARD_SYNTAX: &str = "*?[]`";

/// `_patterns_match_by_value`.
fn patterns_match_by_value(tree: &mut Ps1Tree, regex: bool, case_sensitive: bool, states: &States, check: &ExitCheck) -> bool {
    let syntax = if regex { REGEX_SYNTAX } else { WILDCARD_SYNTAX };
    let mut labels: Vec<String> = Vec::new();
    for state in states.keys() {
        let Some(label) = text_of(state) else {
            return false;
        };
        if !label.is_ascii() || label.chars().any(|c| syntax.contains(c)) {
            return false;
        }
        labels.push(label);
    }
    let folded = |text: &str| -> String {
        if case_sensitive {
            text.to_string()
        } else {
            pystr::lower(text)
        }
    };
    let mut dispatched: Vec<StateKey> = states.keys().cloned().collect();
    for block in states.values() {
        for target in block.transition.successors() {
            if !check.is_exit(tree, &target) {
                dispatched.push(target);
            }
        }
    }
    for state in &dispatched {
        let Some(value) = text_of(state) else {
            return false;
        };
        let fv = folded(&value);
        let matched: Vec<&String> = if regex {
            labels.iter().filter(|label| fv.contains(folded(label).as_str())).collect()
        } else {
            labels.iter().filter(|label| folded(label) == fv).collect()
        };
        if matched.len() != 1 || *matched[0] != value {
            return false;
        }
    }
    true
}

/// `_negate_condition`.
fn negate_condition(tree: &mut Ps1Tree, cond: NodeId) -> NodeId {
    let unwrapped = unwrap_parens(tree, cond);
    if !tree.kind(unwrapped).is_expression() {
        return tree.add(Ps1::UnaryExpression { operator: "-Not".into(), operand: Some(cond), prefix: true });
    }
    let cond = unwrapped;
    if let Ps1::BinaryExpression { left, operator, right } = tree.kind(cond).clone() {
        let flipped = match pystr::lower(&operator).as_str() {
            "-eq" => Some("-NE"),
            "-ne" => Some("-EQ"),
            "-lt" => Some("-GE"),
            "-ge" => Some("-LT"),
            "-gt" => Some("-LE"),
            "-le" => Some("-GT"),
            _ => None,
        };
        if let Some(flipped) = flipped {
            return tree.add(Ps1::BinaryExpression { left, operator: flipped.into(), right });
        }
    }
    if let Ps1::UnaryExpression { operator, operand: Some(operand), .. } = tree.kind(cond) {
        let op = pystr::lower(operator);
        if op == "-not" || op == "!" {
            return *operand;
        }
    }
    let paren = tree.add(Ps1::ParenExpression { expression: Some(cond) });
    tree.add(Ps1::UnaryExpression { operator: "-Not".into(), operand: Some(paren), prefix: true })
}

/// `_build_if`.
fn build_if(tree: &mut Ps1Tree, condition: NodeId, true_body: Vec<NodeId>, false_body: Vec<NodeId>) -> NodeId {
    if true_body.is_empty() && false_body.is_empty() {
        let block = tree.add(Ps1::Block { body: Vec::new() });
        return tree.add(Ps1::IfStatement { clauses: vec![Clause { condition: Some(condition), body: Some(block) }], else_block: None });
    }
    if true_body.is_empty() {
        let negated = negate_condition(tree, condition);
        let block = tree.add(Ps1::Block { body: false_body });
        return tree.add(Ps1::IfStatement { clauses: vec![Clause { condition: Some(negated), body: Some(block) }], else_block: None });
    }
    if false_body.is_empty() {
        let block = tree.add(Ps1::Block { body: true_body });
        return tree.add(Ps1::IfStatement { clauses: vec![Clause { condition: Some(condition), body: Some(block) }], else_block: None });
    }
    let block = tree.add(Ps1::Block { body: true_body });
    let else_block = tree.add(Ps1::Block { body: false_body });
    tree.add(Ps1::IfStatement { clauses: vec![Clause { condition: Some(condition), body: Some(block) }], else_block: Some(else_block) })
}

/// `_find_back_edges`.
fn find_back_edges(tree: &mut Ps1Tree, states: &States, entry: &StateKey, check: &ExitCheck) -> IndexMap<StateKey, StateKey> {
    struct Walk<'a> {
        states: &'a States,
        check: &'a ExitCheck,
        back_edges: IndexMap<StateKey, StateKey>,
        visiting: HashSet<StateKey>,
        visited: HashSet<StateKey>,
    }
    fn dfs(tree: &mut Ps1Tree, w: &mut Walk, state: &StateKey) {
        if !tree.enter(1) {
            return;
        }
        dfs_inner(tree, w, state);
        tree.leave(1);
    }
    fn dfs_inner(tree: &mut Ps1Tree, w: &mut Walk, state: &StateKey) {
        if w.check.is_exit(tree, state) || !w.states.contains_key(state) {
            return;
        }
        if w.visited.contains(state) {
            return;
        }
        w.visiting.insert(state.clone());
        let successors = w.states[state].transition.successors();
        for target in successors {
            if w.check.is_exit(tree, &target) || !w.states.contains_key(&target) {
                continue;
            }
            if w.visiting.contains(&target) {
                w.back_edges.insert(state.clone(), target);
            } else if !w.visited.contains(&target) {
                dfs(tree, w, &target);
            }
        }
        w.visiting.remove(state);
        w.visited.insert(state.clone());
    }
    let mut w = Walk { states, check, back_edges: IndexMap::new(), visiting: HashSet::new(), visited: HashSet::new() };
    dfs(tree, &mut w, entry);
    w.back_edges
}

/// `_find_join_point`.
fn find_join_point(
    tree: &mut Ps1Tree,
    states: &States,
    true_start: &StateKey,
    false_start: &StateKey,
    check: &ExitCheck,
    back_edge_targets: &HashSet<StateKey>,
) -> Option<StateKey> {
    let expand = |tree: &mut Ps1Tree, start: &StateKey| -> Vec<StateKey> {
        let mut reach = Vec::new();
        let mut queue: VecDeque<StateKey> = VecDeque::from([start.clone()]);
        let mut seen: HashSet<StateKey> = HashSet::new();
        while let Some(s) = queue.pop_front() {
            if check.is_exit(tree, &s) || !states.contains_key(&s) {
                continue;
            }
            if seen.contains(&s) {
                continue;
            }
            if back_edge_targets.contains(&s) {
                reach.push(s);
                continue;
            }
            seen.insert(s.clone());
            reach.push(s.clone());
            queue.extend(states[&s].transition.successors());
        }
        reach
    };
    let true_reach = expand(tree, true_start);
    let false_reach = expand(tree, false_start);
    let true_set: HashSet<&StateKey> = true_reach.iter().collect();
    false_reach.into_iter().find(|s| true_set.contains(s))
}

/// `_collect_loop_states`.
fn collect_loop_states(
    tree: &mut Ps1Tree,
    states: &States,
    header: &StateKey,
    check: &ExitCheck,
    latches: &HashSet<StateKey>,
) -> HashSet<StateKey> {
    let mut forward: HashSet<StateKey> = HashSet::new();
    let mut forward_order: Vec<StateKey> = Vec::new();
    let mut queue: VecDeque<StateKey> = VecDeque::from([header.clone()]);
    while let Some(s) = queue.pop_front() {
        if check.is_exit(tree, &s) || !states.contains_key(&s) || forward.contains(&s) {
            continue;
        }
        forward.insert(s.clone());
        forward_order.push(s.clone());
        if latches.contains(&s) && s != *header {
            continue;
        }
        queue.extend(states[&s].transition.successors());
    }
    let mut predecessors: HashMap<StateKey, Vec<StateKey>> = HashMap::new();
    for sid in &forward_order {
        for target in states[sid].transition.successors() {
            predecessors.entry(target).or_default().push(sid.clone());
        }
    }
    let mut loop_states: HashSet<StateKey> = HashSet::from([header.clone()]);
    let mut pending: Vec<StateKey> = latches.iter().filter(|latch| forward.contains(*latch)).cloned().collect();
    while let Some(s) = pending.pop() {
        if loop_states.contains(&s) {
            continue;
        }
        loop_states.insert(s.clone());
        if let Some(found) = predecessors.get(&s) {
            pending.extend(found.iter().cloned());
        }
    }
    loop_states
}

/// `_all_statement_lists`.
fn all_statement_lists(block: &StateBlock) -> Vec<&Vec<NodeId>> {
    let mut lists = vec![&block.statements];
    if let Transition::Conditional { true_prefix, false_prefix, .. } = &block.transition {
        lists.push(true_prefix);
        lists.push(false_prefix);
    }
    lists
}

/// `_collect_internal_vars`.
fn collect_internal_vars(
    tree: &Ps1Tree,
    states: &States,
    loop_states: &HashSet<StateKey>,
    state_var_key: &VarKey,
) -> HashSet<VarKey> {
    let mut candidates: HashSet<VarKey> = HashSet::from([state_var_key.clone()]);
    // Iterated in the order of the machine: the fixed point does not depend on it.
    let members: Vec<&StateKey> = states.keys().filter(|k| loop_states.contains(*k)).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for sid in &members {
            let block = &states[*sid];
            for stmts in all_statement_lists(block) {
                for &stmt in stmts {
                    let Some((key, value)) = get_simple_assignment(tree, stmt) else {
                        continue;
                    };
                    if candidates.contains(&key) {
                        continue;
                    }
                    let value = if tree.kind(value).is_expression() { unwrap_parens(tree, value) } else { value };
                    if unwrap_constant(tree, value).is_some() {
                        candidates.insert(key);
                        changed = true;
                    } else if matches!(tree.kind(value), Ps1::Variable { .. }) && candidates.contains(&var_key(tree, value)) {
                        candidates.insert(key);
                        changed = true;
                    }
                }
            }
        }
    }
    let mut used_by_emitted: HashSet<VarKey> = HashSet::new();
    for sid in &members {
        let block = &states[*sid];
        for stmts in all_statement_lists(block) {
            for &stmt in stmts {
                if let Some((key, _)) = get_simple_assignment(tree, stmt) {
                    if candidates.contains(&key) {
                        continue;
                    }
                }
                for node in tree.walk(stmt) {
                    if matches!(tree.kind(node), Ps1::Variable { .. }) {
                        used_by_emitted.insert(var_key(tree, node));
                    }
                }
            }
        }
    }
    candidates.retain(|k| !used_by_emitted.contains(k));
    candidates.insert(state_var_key.clone());
    candidates
}

/// `_update_env`.
fn update_env(tree: &Ps1Tree, env: &mut Env, key: VarKey, value: NodeId) {
    let value = if tree.kind(value).is_expression() { unwrap_parens(tree, value) } else { value };
    if let Some(const_val) = unwrap_constant(tree, value) {
        env.insert(key, const_val);
        return;
    }
    if matches!(tree.kind(value), Ps1::Variable { .. }) {
        let src_key = var_key(tree, value);
        if let Some(found) = env.get(&src_key).cloned() {
            env.insert(key, found);
            return;
        }
    }
    env.remove(&key);
}

/// `_simulate_statements`.
fn simulate_statements(tree: &mut Ps1Tree, stmts: &[NodeId], env: &mut Env, internal_vars: &HashSet<VarKey>, output: &mut Vec<NodeId>) {
    for &stmt in stmts {
        if let Some((key, value)) = get_simple_assignment(tree, stmt) {
            if internal_vars.contains(&key) {
                update_env(tree, env, key, value);
                continue;
            }
        }
        let copy = tree.clone_node(stmt);
        output.push(copy);
    }
}

/// `_simulate_arm`.
#[allow(clippy::too_many_arguments)]
fn simulate_arm(
    tree: &mut Ps1Tree,
    states: &States,
    start: &StateKey,
    header: &StateKey,
    check: &ExitCheck,
    latches: &HashSet<StateKey>,
    env: &mut Env,
    internal_vars: &HashSet<VarKey>,
    mut output: Vec<NodeId>,
) -> Option<(Vec<NodeId>, Option<StateKey>)> {
    let mut current: StateKey = start.clone();
    let mut step_count = 0;
    while step_count < MAX_STATES * 2 {
        step_count += 1;
        if check.is_exit(tree, &current) {
            return Some((output, None));
        }
        if !states.contains_key(&current) {
            return None;
        }
        if current == *header {
            return Some((output, Some(header.clone())));
        }
        let cur_block = &states[&current];
        if latches.contains(&current) {
            simulate_statements(tree, &cur_block.statements, env, internal_vars, &mut output);
            if let Transition::Linear(target) = &cur_block.transition {
                if target == header {
                    return Some((output, Some(header.clone())));
                }
            }
            return None;
        }
        simulate_statements(tree, &cur_block.statements, env, internal_vars, &mut output);
        match &cur_block.transition {
            Transition::Exit => return Some((output, None)),
            Transition::Linear(target) => {
                current = target.clone();
                continue;
            }
            Transition::Conditional { condition, true_target, false_target, true_prefix, false_prefix } => {
                match resolve_bool(tree, *condition, env) {
                    Some(true) => {
                        simulate_statements(tree, true_prefix, env, internal_vars, &mut output);
                        current = true_target.clone();
                    }
                    Some(false) => {
                        simulate_statements(tree, false_prefix, env, internal_vars, &mut output);
                        current = false_target.clone();
                    }
                    None => return None,
                }
                continue;
            }
        }
    }
    None
}

/// `_seed_env_from_preamble`.
fn seed_env_from_preamble(
    tree: &mut Ps1Tree,
    states: &States,
    entry: &StateKey,
    header: &StateKey,
    check: &ExitCheck,
    internal_vars: &HashSet<VarKey>,
) -> Option<Env> {
    let mut env: Env = HashMap::new();
    let mut discard: Vec<NodeId> = Vec::new();
    let mut current = entry.clone();
    let mut visited: HashSet<StateKey> = HashSet::new();
    while current != *header {
        if check.is_exit(tree, &current) || !states.contains_key(&current) || visited.contains(&current) {
            return None;
        }
        visited.insert(current.clone());
        let block = &states[&current];
        simulate_statements(tree, &block.statements, &mut env, internal_vars, &mut discard);
        match &block.transition {
            Transition::Linear(target) => current = target.clone(),
            _ => return None,
        }
    }
    Some(env)
}

/// `_LoopDirection`.
struct LoopDirection {
    body_entry: StateKey,
    exit_target: Option<StateKey>,
    prefix: Vec<NodeId>,
    negated: bool,
}

/// `_determine_loop_direction`.
fn determine_loop_direction(
    tree: &mut Ps1Tree,
    states: &States,
    transition: &Transition,
    header: &StateKey,
    check: &ExitCheck,
    loop_headers: &HashSet<StateKey>,
) -> Option<LoopDirection> {
    let Transition::Conditional { true_target, false_target, true_prefix, false_prefix, .. } = transition else {
        return None;
    };
    let true_is_exit = check.is_exit(tree, true_target) || !states.contains_key(true_target);
    let false_is_exit = check.is_exit(tree, false_target) || !states.contains_key(false_target);
    let mut barriers = loop_headers.clone();
    barriers.remove(header);
    let true_reaches = state_reaches(tree, states, true_target, header, check, &barriers);
    let false_reaches = state_reaches(tree, states, false_target, header, check, &barriers);
    let forward = || LoopDirection {
        body_entry: true_target.clone(),
        exit_target: Some(false_target.clone()),
        prefix: true_prefix.clone(),
        negated: false,
    };
    let backward = || LoopDirection {
        body_entry: false_target.clone(),
        exit_target: Some(true_target.clone()),
        prefix: false_prefix.clone(),
        negated: true,
    };
    if true_reaches && (!false_reaches || false_is_exit) {
        return Some(forward());
    }
    if false_reaches && (!true_reaches || true_is_exit) {
        return Some(backward());
    }
    if false_is_exit {
        return Some(forward());
    }
    if true_is_exit {
        return Some(backward());
    }
    None
}

/// `_state_reaches`.
fn state_reaches(
    tree: &mut Ps1Tree,
    states: &States,
    start: &StateKey,
    target: &StateKey,
    check: &ExitCheck,
    barriers: &HashSet<StateKey>,
) -> bool {
    let mut visited: HashSet<StateKey> = HashSet::new();
    let mut queue: VecDeque<StateKey> = VecDeque::from([start.clone()]);
    while let Some(s) = queue.pop_front() {
        if s == *target {
            return true;
        }
        if check.is_exit(tree, &s) || !states.contains_key(&s) || visited.contains(&s) || barriers.contains(&s) {
            continue;
        }
        visited.insert(s.clone());
        queue.extend(states[&s].transition.successors());
    }
    false
}

type Unrolled = (Vec<NodeId>, HashSet<VarKey>, Option<StateKey>);

/// `_try_unroll_loop`.
fn try_unroll_loop(
    tree: &mut Ps1Tree,
    states: &States,
    entry: &StateKey,
    header: &StateKey,
    check: &ExitCheck,
    back_edges: &IndexMap<StateKey, StateKey>,
    loop_headers: &HashSet<StateKey>,
) -> Option<Unrolled> {
    let block = &states[header];
    let Transition::Conditional { condition: cond, true_prefix, false_prefix, .. } = &block.transition else {
        return None;
    };
    let cond = *cond;
    let latches: HashSet<StateKey> =
        back_edges.iter().filter(|(_, target)| *target == header).map(|(latch, _)| latch.clone()).collect();
    let loop_states = collect_loop_states(tree, states, header, check, &latches);

    let mut loop_var_key: Option<VarKey> = None;
    let cond_unwrapped = unwrap_parens(tree, cond);
    if let Ps1::BinaryExpression { left, right, .. } = tree.kind(cond_unwrapped) {
        let left = left.map(|l| unwrap_parens(tree, l));
        let right = right.map(|r| unwrap_parens(tree, r));
        if let Some(l) = left.filter(|&l| matches!(tree.kind(l), Ps1::Variable { .. })) {
            loop_var_key = Some(var_key(tree, l));
        } else if let Some(r) = right.filter(|&r| matches!(tree.kind(r), Ps1::Variable { .. })) {
            loop_var_key = Some(var_key(tree, r));
        }
    }
    let loop_var_key = loop_var_key?;
    let internal_vars = collect_internal_vars(tree, states, &loop_states, &loop_var_key);

    let direction = determine_loop_direction(tree, states, &block.transition, header, check, loop_headers)?;
    let body_entry = direction.body_entry.clone();
    let body_prefix_stmts = direction.prefix.clone();
    let exit_prefix_stmts = if direction.negated { true_prefix.clone() } else { false_prefix.clone() };
    let after_the_loop = match &direction.exit_target {
        None => None,
        Some(target) if check.is_exit(tree, target) => None,
        Some(target) => Some(target.clone()),
    };

    let seed = seed_env_from_preamble(tree, states, entry, header, check, &internal_vars);
    let mut env: Env = seed.unwrap_or_default();
    let mut result: Vec<NodeId> = Vec::new();

    for _ in 0..MAX_UNROLL_ITERATIONS {
        let mut iteration_stmts: Vec<NodeId> = Vec::new();
        simulate_statements(tree, &block.statements, &mut env, &internal_vars, &mut iteration_stmts);
        let cond_result = resolve_bool(tree, cond, &env)?;
        if cond_result == direction.negated {
            simulate_statements(tree, &exit_prefix_stmts, &mut env, &internal_vars, &mut iteration_stmts);
            result.extend(iteration_stmts);
            return Some((result, internal_vars, after_the_loop));
        }
        simulate_statements(tree, &body_prefix_stmts, &mut env, &internal_vars, &mut iteration_stmts);

        let mut current: StateKey = body_entry.clone();
        let mut step_count = 0;
        while step_count < MAX_STATES * 2 {
            step_count += 1;
            if check.is_exit(tree, &current) {
                result.extend(iteration_stmts);
                return Some((result, internal_vars, None));
            }
            if !states.contains_key(&current) {
                return None;
            }
            if current == *header {
                break;
            }
            let cur_block = &states[&current];
            if latches.contains(&current) {
                simulate_statements(tree, &cur_block.statements, &mut env, &internal_vars, &mut iteration_stmts);
                if let Transition::Linear(target) = &cur_block.transition {
                    if target == header {
                        break;
                    }
                }
                return None;
            }
            simulate_statements(tree, &cur_block.statements, &mut env, &internal_vars, &mut iteration_stmts);
            match &cur_block.transition {
                Transition::Exit => {
                    result.extend(iteration_stmts);
                    return Some((result, internal_vars, None));
                }
                Transition::Linear(target) => {
                    current = target.clone();
                    continue;
                }
                Transition::Conditional { condition, true_target, false_target, true_prefix, false_prefix } => {
                    let branch = resolve_bool(tree, *condition, &env);
                    if branch == Some(true) {
                        simulate_statements(tree, true_prefix, &mut env, &internal_vars, &mut iteration_stmts);
                        current = true_target.clone();
                        continue;
                    }
                    if branch == Some(false) {
                        simulate_statements(tree, false_prefix, &mut env, &internal_vars, &mut iteration_stmts);
                        current = false_target.clone();
                        continue;
                    }
                    let mut true_stmts: Vec<NodeId> = Vec::new();
                    let mut false_stmts: Vec<NodeId> = Vec::new();
                    let mut true_env = env.clone();
                    let mut false_env = env.clone();
                    simulate_statements(tree, true_prefix, &mut true_env, &internal_vars, &mut true_stmts);
                    simulate_statements(tree, false_prefix, &mut false_env, &internal_vars, &mut false_stmts);
                    let true_arm =
                        simulate_arm(tree, states, true_target, header, check, &latches, &mut true_env, &internal_vars, true_stmts);
                    let false_arm = simulate_arm(
                        tree,
                        states,
                        false_target,
                        header,
                        check,
                        &latches,
                        &mut false_env,
                        &internal_vars,
                        false_stmts,
                    );
                    let (true_arm_body, true_next) = true_arm?;
                    let (false_arm_body, false_next) = false_arm?;
                    if true_next != false_next {
                        return None;
                    }
                    let condition = *condition;
                    let built = build_if(tree, condition, true_arm_body, false_arm_body);
                    iteration_stmts.push(built);
                    let Some(true_next) = true_next else {
                        result.extend(iteration_stmts);
                        return Some((result, internal_vars, None));
                    };
                    let mut keys: HashSet<VarKey> = env.keys().cloned().collect();
                    keys.extend(true_env.keys().cloned());
                    keys.extend(false_env.keys().cloned());
                    for key in keys {
                        let tv = true_env.get(&key);
                        let fv = false_env.get(&key);
                        match (tv, fv) {
                            (Some(t), Some(f)) if t == f => {
                                let t = t.clone();
                                env.insert(key, t);
                            }
                            _ => {
                                env.remove(&key);
                            }
                        }
                    }
                    current = true_next;
                    continue;
                }
            }
        }
        result.extend(iteration_stmts);
    }
    None
}

/// The closures of `_recover_structure`.
struct Recovery<'a> {
    states: &'a States,
    entry: StateKey,
    check: &'a ExitCheck,
    back_edges: IndexMap<StateKey, StateKey>,
    loop_headers: HashSet<StateKey>,
    hidden: HashSet<VarKey>,
}

type Emitted = (Vec<NodeId>, Option<StateKey>);

impl Recovery<'_> {
    /// `_emit_arm`.
    fn emit_arm(
        &mut self,
        tree: &mut Ps1Tree,
        start: &StateKey,
        stop: Option<&StateKey>,
        claimed: &mut HashSet<StateKey>,
    ) -> Option<Emitted> {
        if !tree.enter(1) {
            return None;
        }
        let result = self.emit_arm_inner(tree, start, stop, claimed);
        tree.leave(1);
        result
    }

    fn emit_arm_inner(
        &mut self,
        tree: &mut Ps1Tree,
        start: &StateKey,
        stop: Option<&StateKey>,
        claimed: &mut HashSet<StateKey>,
    ) -> Option<Emitted> {
        let mut result: Vec<NodeId> = Vec::new();
        let mut current: Option<StateKey> = Some(start.clone());
        while let Some(cur) = current.clone() {
            if tree.failed() {
                return None;
            }
            if self.check.is_exit(tree, &cur) {
                return Some((result, None));
            }
            if !self.states.contains_key(&cur) {
                return None;
            }
            if stop == Some(&cur) {
                return Some((result, Some(cur)));
            }
            if claimed.contains(&cur) {
                return Some((result, Some(cur)));
            }
            if self.loop_headers.contains(&cur) {
                let (loop_stmts, loop_next, loop_internals) = self.emit_loop(tree, &cur, claimed)?;
                if let Some(internals) = loop_internals {
                    result.retain(|&s| match get_simple_assignment(tree, s) {
                        None => true,
                        Some((key, _)) => !internals.contains(&key),
                    });
                }
                result.extend(loop_stmts);
                current = loop_next;
                continue;
            }
            claimed.insert(cur.clone());
            let block = &self.states[&cur];
            result.extend(block.statements.iter().copied());
            match block.transition.clone() {
                Transition::Exit => return Some((result, None)),
                Transition::Linear(target) => {
                    current = Some(target);
                    continue;
                }
                Transition::Conditional { condition, true_target, false_target, true_prefix, false_prefix } => {
                    let join = find_join_point(tree, self.states, &true_target, &false_target, self.check, &self.loop_headers);
                    let effective_stop: Option<StateKey> = join.or_else(|| stop.cloned());
                    let true_result = self.emit_arm(tree, &true_target, effective_stop.as_ref(), claimed);
                    let false_result = self.emit_arm(tree, &false_target, effective_stop.as_ref(), claimed);
                    let (true_stmts, true_next) = true_result?;
                    let (false_stmts, false_next) = false_result?;
                    if true_next != false_next {
                        return None;
                    }
                    let mut t = true_prefix.clone();
                    t.extend(true_stmts);
                    let mut f = false_prefix.clone();
                    f.extend(false_stmts);
                    let built = build_if(tree, condition, t, f);
                    result.push(built);
                    current = true_next;
                    continue;
                }
            }
        }
        Some((result, None))
    }

    /// `_emit_loop`.
    fn emit_loop(
        &mut self,
        tree: &mut Ps1Tree,
        header: &StateKey,
        outer_claimed: &mut HashSet<StateKey>,
    ) -> Option<(Vec<NodeId>, Option<StateKey>, Option<HashSet<VarKey>>)> {
        if !tree.enter(1) {
            return None;
        }
        let result = self.emit_loop_inner(tree, header, outer_claimed);
        tree.leave(1);
        result
    }

    fn emit_loop_inner(
        &mut self,
        tree: &mut Ps1Tree,
        header: &StateKey,
        outer_claimed: &mut HashSet<StateKey>,
    ) -> Option<(Vec<NodeId>, Option<StateKey>, Option<HashSet<VarKey>>)> {
        let states = self.states;
        let check = self.check;
        let unrolled = try_unroll_loop(tree, states, &self.entry, header, check, &self.back_edges, &self.loop_headers);
        if let Some((unrolled_stmts, unrolled_internals, after_the_loop)) = unrolled {
            let latches: HashSet<StateKey> =
                self.back_edges.iter().filter(|(_, target)| *target == header).map(|(latch, _)| latch.clone()).collect();
            for sid in collect_loop_states(tree, states, header, check, &latches) {
                outer_claimed.insert(sid);
            }
            self.hidden.extend(unrolled_internals.iter().cloned());
            return Some((unrolled_stmts, after_the_loop, Some(unrolled_internals)));
        }

        let block = &states[header];
        let loop_cond: NodeId;
        let body_start_stmts: Vec<NodeId>;
        let body_start: StateKey;
        let mut exit_target: Option<StateKey> = None;

        match &block.transition {
            Transition::Conditional { condition, true_target, false_target, true_prefix, false_prefix } => {
                let direction = determine_loop_direction(tree, states, &block.transition, header, check, &self.loop_headers);
                if let Some(direction) = direction {
                    loop_cond = if direction.negated { negate_condition(tree, *condition) } else { *condition };
                    let mut stmts = block.statements.clone();
                    stmts.extend(direction.prefix.iter().copied());
                    body_start_stmts = stmts;
                    body_start = direction.body_entry.clone();
                    exit_target = direction.exit_target.clone();
                } else {
                    loop_cond = tree.add(Ps1::variable("True"));
                    let mut body_stmts = block.statements.clone();
                    outer_claimed.insert(header.clone());
                    let mut inner_claimed: HashSet<StateKey> = HashSet::from([header.clone()]);
                    let (if_true, _) = self.emit_arm(tree, true_target, Some(header), &mut inner_claimed)?;
                    let (if_false, _) = self.emit_arm(tree, false_target, Some(header), &mut inner_claimed)?;
                    let mut true_body = true_prefix.clone();
                    true_body.extend(if_true);
                    let mut false_body = false_prefix.clone();
                    false_body.extend(if_false);
                    let built = build_if(tree, *condition, true_body, false_body);
                    body_stmts.push(built);
                    let body = tree.add(Ps1::Block { body: body_stmts });
                    let while_stmt =
                        tree.add(Ps1::WhileLoop { label: None, condition: Some(loop_cond), body: Some(body) });
                    outer_claimed.extend(inner_claimed);
                    return Some((vec![while_stmt], exit_target, None));
                }
            }
            Transition::Linear(target) => {
                loop_cond = tree.add(Ps1::variable("True"));
                body_start_stmts = block.statements.clone();
                body_start = target.clone();
                exit_target = None;
            }
            Transition::Exit => return None,
        }

        outer_claimed.insert(header.clone());
        let mut inner_claimed: HashSet<StateKey> = HashSet::from([header.clone()]);
        let (body_stmts, _) = self.emit_arm(tree, &body_start, Some(header), &mut inner_claimed)?;
        let mut all_body = body_start_stmts;
        all_body.extend(body_stmts);
        let body = tree.add(Ps1::Block { body: all_body });
        let while_stmt = tree.add(Ps1::WhileLoop { label: None, condition: Some(loop_cond), body: Some(body) });
        outer_claimed.extend(inner_claimed);
        let next_state = match exit_target {
            Some(target) if !check.is_exit(tree, &target) => Some(target),
            _ => None,
        };
        Some((vec![while_stmt], next_state, None))
    }
}

/// `_recover_structure`.
fn recover_structure(
    tree: &mut Ps1Tree,
    states: &States,
    entry: &StateKey,
    check: &ExitCheck,
) -> Option<(Vec<NodeId>, HashSet<VarKey>)> {
    let back_edges = find_back_edges(tree, states, entry, check);
    let loop_headers: HashSet<StateKey> = back_edges.values().cloned().collect();
    let mut recovery = Recovery { states, entry: entry.clone(), check, back_edges, loop_headers, hidden: HashSet::new() };
    let mut claimed: HashSet<StateKey> = HashSet::new();
    let (stmts, _) = recovery.emit_arm(tree, entry, None, &mut claimed)?;
    Some((stmts, recovery.hidden))
}

/// `Ps1ControlFlowDeflattening`.
#[derive(Default)]
pub struct ControlFlowDeflattening {
    state: TransformerState,
}

/// The transformer class `Ps1ControlFlowDeflattening`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1ControlFlowDeflattening", || Box::new(ControlFlowDeflattening::default()))
}

impl Transformer<Ps1> for ControlFlowDeflattening {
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
        for parent in tree.walk(node) {
            if tree.failed() {
                break;
            }
            if inside_value_producing_context(tree, parent) {
                continue;
            }
            let Some(body) = get_body(tree, parent).map(<[NodeId]>::to_vec) else {
                continue;
            };
            if !tree.is_attached(parent) {
                continue;
            }
            self.try_deflatten_body(tree, &body, parent);
        }
        tree.leave(1);
        None
    }
}

impl ControlFlowDeflattening {
    /// `_read_outside_the_machine`.
    #[allow(clippy::too_many_arguments)]
    fn read_outside_the_machine(
        tree: &Ps1Tree,
        reads: &StateReads,
        loop_index: usize,
        init_index: usize,
        var_name: &str,
        scope: ScopeModifier,
        body: &[NodeId],
        parent: NodeId,
    ) -> bool {
        if reads.after(loop_index, var_name) {
            return true;
        }
        let first = reads.first(var_name);
        !matches!(tree.kind(parent), Ps1::Script { .. })
            && first.is_some_and(|first| first < init_index && is_state_assignment(tree, body[first], var_name, scope).is_none())
    }

    /// `_try_deflatten_body`.
    fn try_deflatten_body(&mut self, tree: &mut Ps1Tree, body: &[NodeId], parent: NodeId) {
        let mut models: Option<Models> = None;
        let mut plan: Option<RemovalPlan> = None;
        let mut reads: Option<StateReads> = None;
        let mut i = 0;
        while i < body.len() {
            if tree.failed() {
                return;
            }
            let stmt = body[i];
            if !matches!(tree.kind(stmt), Ps1::WhileLoop { .. }) {
                i += 1;
                continue;
            }
            let Some(m) = match_dispatcher(tree, stmt) else {
                i += 1;
                continue;
            };
            if models.is_none() {
                let cache = model_cache(&mut self.state, tree, parent);
                let built = cache.with(|c| Models {
                    calls: c.call_graph(tree),
                    read_in_bodies: c.model(tree).read_in_bodies(),
                    dispatch: c.dispatch(tree),
                    shadowed: c.closed_world(tree).shadowed_names().clone(),
                    handlers: c.handlers(tree),
                    error_state: c.error_state(tree),
                });
                if tree.failed() {
                    return;
                }
                models = Some(built);
            }
            let ms = models.as_ref().unwrap();
            let name = m.state_var_name.clone();
            let scope = m.state_var_scope;
            let Some((init_index, entry_state)) = find_state_init(tree, body, i, &name, scope, &ms.calls) else {
                i += 1;
                continue;
            };
            if reads.is_none() {
                reads = Some(StateReads::new(tree, body, &ms.calls, ms.read_in_bodies.clone()));
            }
            let rd = reads.as_ref().unwrap();
            if Self::read_outside_the_machine(tree, rd, i, init_index, &name, scope, body, parent) {
                i += 1;
                continue;
            }
            let check = ExitCheck::new(m.condition, &name);
            let guard = ClauseGuard { dispatch: &ms.dispatch, calls: &ms.calls, shadowed: &ms.shadowed };
            let Some(machine) = extract_state_machine(tree, &m, &check, &guard) else {
                i += 1;
                continue;
            };
            if !machine.contains_key(&entry_state) {
                i += 1;
                continue;
            }
            if !exit_condition_is_total(tree, &check, &machine) {
                i += 1;
                continue;
            }
            let Some((recovered, hidden)) = recover_structure(tree, &machine, &entry_state, &check) else {
                i += 1;
                continue;
            };
            let recovered: Vec<NodeId> =
                recovered.into_iter().filter(|&s| is_state_assignment(tree, s, &name, scope).is_none()).collect();
            let mut simulated: HashSet<String> = hidden.into_iter().map(|(var_name, _)| var_name).collect();
            simulated.remove(&name);
            let outside = simulated
                .iter()
                .any(|var_name| Self::read_outside_the_machine(tree, rd, i, init_index, var_name, ScopeModifier::None, body, parent));
            let mut read_names = simulated.clone();
            read_names.insert(name.clone());
            if outside || may_read(tree, &recovered, &read_names, &ms.calls, &rd.bodies) {
                i += 1;
                continue;
            }
            if plan.is_none() {
                plan = Some(RemovalPlan::new(parent, "body", true, ms.handlers.clone(), false, ms.error_state.clone()));
            }
            if let Some(plan) = plan.as_mut() {
                plan.propose_together(vec![(body[init_index], Vec::new()), (stmt, recovered)]);
            }
            i += 1;
        }
        if let Some(mut plan) = plan {
            if plan.commit(tree) {
                self.mark_changed(tree);
            }
        }
    }
}

/// The models one body reads, read once (`cache.call_graph`, `cache.model.read_in_bodies`, ...).
struct Models {
    calls: std::rc::Rc<CallGraph>,
    read_in_bodies: NameSet,
    dispatch: std::rc::Rc<Dispatch>,
    shadowed: Shadowed,
    handlers: std::rc::Rc<crate::scripts::ps1::analysis::effects::HandlerVerdicts>,
    error_state: std::rc::Rc<crate::scripts::ps1::analysis::cache::ErrorState>,
}
