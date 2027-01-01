//! Eliminate dead code from PowerShell scripts after constant folding: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.deadcode` (`Ps1DeadCodeElimination` is
//! [`DeadCodeElimination`]).
//!
//! Private helpers keep their Python names without the underscore. Nothing here recurses; the
//! walks of the reference are iterative.

use std::collections::HashSet;

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::scripts::base::{NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Ps1ModelCache};
use crate::scripts::ps1::analysis::callgraph::CallGraph;
use crate::scripts::ps1::analysis::dispatch::Dispatch;
use crate::scripts::ps1::analysis::effects::{is_side_effect_free, output_sink, OutputSink};
use crate::scripts::ps1::analysis::handlers::swallows_every_error;
use crate::scripts::ps1::analysis::values::{
    apply, elements_of, fact_of, integer_of, is_comparison_operator, is_fault_free, is_truthy, read,
    statement_certainly_throws, switch_matches, Fact, Payload, PyValue,
};
use crate::scripts::ps1::ast::{get_body, get_command_name, unwrap_parens};
use crate::scripts::ps1::data::KNOWN_CMDLETS;
use crate::scripts::ps1::deobfuscation::helpers::{is_pipeline_item, store_dropped_to_value, switch_clause_body};
use crate::scripts::ps1::deobfuscation::removal::RemovalPlans;
use crate::scripts::ps1::model::{Clause, Ps1, Ps1Tree, ScopeModifier};

use crate::scripts::base::modelcache::Shared;

type Dominance = crate::scripts::ps1::analysis::cache::Dominance;

/// `_PATH_EXTENSIONS`.
const PATH_EXTENSIONS: [&str; 7] = [".exe", ".ps1", ".cmd", ".bat", ".com", ".vbs", ".msi"];

/// `pystr.lower` of a name.
fn lower(text: &str) -> String {
    crate::scripts::base::pystr::lower(text)
}

/// `arg.value if isinstance(arg, Ps1CommandArgument) else arg`.
fn argument_value(tree: &Ps1Tree, argument: NodeId) -> Option<NodeId> {
    match tree.kind(argument) {
        Ps1::CommandArgument { value, .. } => *value,
        _ => Some(argument),
    }
}

/// `_carries_assignment_marker`.
fn carries_assignment_marker(tree: &Ps1Tree, cmd: NodeId, name: &str) -> bool {
    if name.contains('=') {
        return true;
    }
    let Ps1::CommandInvocation { arguments, invocation_operator, .. } = tree.kind(cmd) else {
        return false;
    };
    if !invocation_operator.is_empty() || arguments.len() != 1 {
        return false;
    }
    let Some(value) = argument_value(tree, arguments[0]) else {
        return false;
    };
    match tree.kind(value) {
        Ps1::StringLiteral { value, raw } => raw.as_deref() == Some(value.as_str()) && value.starts_with('='),
        _ => false,
    }
}

/// `_is_injected_noise_bareword`.
fn is_injected_noise_bareword(tree: &mut Ps1Tree, expr: NodeId, cache: &Shared<Ps1ModelCache>) -> bool {
    if !matches!(tree.kind(expr), Ps1::CommandInvocation { .. }) {
        return false;
    }
    let Some(name) = get_command_name(tree, expr) else {
        return false;
    };
    let name_lower = lower(&name);
    if !carries_assignment_marker(tree, expr, &name) {
        return false;
    }
    if KNOWN_CMDLETS.contains_key(name_lower.as_str()) {
        return false;
    }
    if name.contains('\\') || name.contains('/') || name.contains(':') {
        return false;
    }
    if PATH_EXTENSIONS.iter().any(|ext| name_lower.ends_with(ext)) {
        return false;
    }
    if name.starts_with('.') || name.starts_with('~') {
        return false;
    }
    let commands = cache.with(|c| c.commands(tree));
    if tree.failed() || commands.reads_the_error_record(tree) {
        return false;
    }
    let world = cache.with(|c| c.world_reach(tree));
    if tree.failed() || !world.may_trust_command_name_at(tree, &name_lower, expr) {
        return false;
    }
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(expr).clone() else {
        return false;
    };
    for arg in arguments {
        if let Some(value) = argument_value(tree, arg) {
            if !is_side_effect_free(tree, value, &world) {
                return false;
            }
        }
    }
    true
}

/// `_hoisted_initializer`.
fn hoisted_initializer(tree: &mut Ps1Tree, expr: NodeId) -> NodeId {
    if matches!(tree.kind(expr), Ps1::AssignmentExpression { .. }) {
        return tree.add(Ps1::ExpressionStatement { expression: Some(expr) });
    }
    store_dropped_to_value(tree, expr)
}

/// The statements of a block (`block.body`), empty for no block.
fn block_body(tree: &Ps1Tree, block: Option<NodeId>) -> Vec<NodeId> {
    match block.map(|b| tree.kind(b)) {
        Some(Ps1::Block { body }) => body.clone(),
        _ => Vec::new(),
    }
}

/// `_try_body_survivors`.
fn try_body_survivors(tree: &mut Ps1Tree, node: NodeId, cache: &Shared<Ps1ModelCache>) -> Option<Vec<NodeId>> {
    let Ps1::TryCatchFinally { try_block, .. } = tree.kind(node) else {
        return None;
    };
    let body = block_body(tree, *try_block);
    let confined = swallows_every_error(tree, node);
    let mut survivors = Vec::new();
    let mut dropped = false;
    for stmt in body {
        let Ps1::ExpressionStatement { expression } = tree.kind(stmt) else {
            return None;
        };
        let Some(expression) = *expression else {
            continue;
        };
        if is_fault_free(tree, Some(expression)) {
            if dropped {
                return None;
            }
            survivors.push(stmt);
            continue;
        }
        if confined && is_injected_noise_bareword(tree, expression, cache) {
            dropped = true;
            continue;
        }
        return None;
    }
    Some(survivors)
}

/// `isinstance(node, Ps1Variable) and node.name.lower() == var_name and node.scope == var_scope`
/// after unwrapping parentheses: `_is_counter_variable`.
fn is_counter_variable(tree: &Ps1Tree, node: Option<NodeId>, var_name: &str, var_scope: ScopeModifier) -> bool {
    let Some(node) = node else {
        return false;
    };
    let node = if tree.kind(node).is_expression() { unwrap_parens(tree, node) } else { node };
    match tree.kind(node) {
        Ps1::Variable { name, scope, .. } => lower(name) == var_name && *scope == var_scope,
        _ => false,
    }
}

/// `_evaluate_for_condition`.
fn evaluate_for_condition(tree: &Ps1Tree, node: NodeId) -> Option<bool> {
    let Ps1::ForLoop { initializer, condition, .. } = tree.kind(node) else {
        return None;
    };
    let (target, value) = match initializer.map(|i| tree.kind(i)) {
        Some(Ps1::AssignmentExpression { target, operator, value }) if operator == "=" => (*target, *value),
        _ => return None,
    };
    let target = target?;
    let Ps1::Variable { name, scope, .. } = tree.kind(target) else {
        return None;
    };
    let init_val = integer_of(&read(tree, value))?;
    let cond = (*condition)?;
    let Ps1::BinaryExpression { left, operator, right } = tree.kind(cond) else {
        return None;
    };
    if !is_comparison_operator(&lower(operator)) {
        return None;
    }
    let var_name = lower(name);
    let var_scope = *scope;
    let left_val = resolve_side(tree, *left, &var_name, var_scope, &init_val)?;
    let right_val = resolve_side(tree, *right, &var_name, var_scope, &init_val)?;
    compared(operator, &left_val, &right_val)
}

/// `_compared`.
fn compared(operator: &str, left: &BigInt, right: &BigInt) -> Option<bool> {
    let outcome = apply(operator, &fact_of(&PyValue::Int(left.clone())), &fact_of(&PyValue::Int(right.clone())));
    if outcome.may_throw() {
        return None;
    }
    match outcome.value.as_constant().map(|c| &c.payload) {
        Some(Payload::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// `_resolve_side`.
fn resolve_side(tree: &Ps1Tree, node: Option<NodeId>, var_name: &str, var_scope: ScopeModifier, init_val: &BigInt) -> Option<BigInt> {
    if is_counter_variable(tree, node, var_name, var_scope) {
        return Some(init_val.clone());
    }
    let node = node.map(|n| if tree.kind(n).is_expression() { unwrap_parens(tree, n) } else { n });
    integer_of(&read(tree, node))
}

/// `_counter_delta`.
fn counter_delta(tree: &Ps1Tree, iterator: Option<NodeId>, var_name: &str, var_scope: ScopeModifier) -> Option<BigInt> {
    let iterator = iterator?;
    match tree.kind(iterator) {
        Ps1::UnaryExpression { operator, operand, .. } if operator == "++" || operator == "--" => {
            if is_counter_variable(tree, *operand, var_name, var_scope) {
                Some(BigInt::from(if operator == "++" { 1 } else { -1 }))
            } else {
                None
            }
        }
        Ps1::AssignmentExpression { target, operator, value } if operator == "+=" || operator == "-=" => {
            if !is_counter_variable(tree, *target, var_name, var_scope) {
                return None;
            }
            let step = integer_of(&read(tree, *value))?;
            let delta = if operator == "+=" { step } else { -step };
            if delta.is_zero() {
                None
            } else {
                Some(delta)
            }
        }
        _ => None,
    }
}

/// `_counter_condition`: the comparison, whether the counter stands on the left, and the bound.
fn counter_condition(tree: &Ps1Tree, cond: Option<NodeId>, var_name: &str, var_scope: ScopeModifier) -> Option<(String, bool, BigInt)> {
    let cond = cond?;
    let Ps1::BinaryExpression { left, operator, right } = tree.kind(cond) else {
        return None;
    };
    let operator = lower(operator);
    if !is_comparison_operator(&operator) {
        return None;
    }
    let left_int = integer_of(&read(tree, *left));
    let right_int = integer_of(&read(tree, *right));
    if is_counter_variable(tree, *left, var_name, var_scope) {
        if let Some(bound) = right_int {
            return Some((operator, true, bound));
        }
    }
    if is_counter_variable(tree, *right, var_name, var_scope) {
        if let Some(bound) = left_int {
            return Some((operator, false, bound));
        }
    }
    None
}

/// `_simulate_empty_for_terminal`: the counter variable and the value it holds once the loop exits.
fn simulate_empty_for_terminal(tree: &Ps1Tree, node: NodeId) -> Option<(NodeId, BigInt)> {
    let Ps1::ForLoop { initializer, condition, iterator, .. } = tree.kind(node) else {
        return None;
    };
    let (target, value) = match initializer.map(|i| tree.kind(i)) {
        Some(Ps1::AssignmentExpression { target, operator, value }) if operator == "=" => (*target, *value),
        _ => return None,
    };
    let variable = target?;
    let Ps1::Variable { name, scope, .. } = tree.kind(variable) else {
        return None;
    };
    let init_int = integer_of(&read(tree, value))?;
    let var_name = lower(name);
    let var_scope = *scope;
    let delta = counter_delta(tree, *iterator, &var_name, var_scope)?;
    let (operator, counter_left, bound) = counter_condition(tree, *condition, &var_name, var_scope)?;
    let predicate = |value: &BigInt| {
        if counter_left {
            compared(&operator, value, &bound)
        } else {
            compared(&operator, &bound, value)
        }
    };
    let distance: BigInt = (&bound - &init_int).abs() / delta.abs() + 2;
    let cap = distance.min(BigInt::from(100_000)).to_i64().unwrap_or(100_000);
    let mut value = init_int;
    let mut iterations: i64 = 0;
    loop {
        match predicate(&value) {
            Some(false) => break,
            None => return None,
            Some(true) => {}
        }
        value += &delta;
        iterations += 1;
        if iterations > cap {
            return None;
        }
    }
    Some((variable, value))
}

/// `_body_running_once`.
fn body_running_once(tree: &Ps1Tree, body: &[NodeId], dominance: &Dominance, dispatch: &Dispatch) -> Option<Vec<NodeId>> {
    let (&last, rest) = body.split_last()?;
    let once: &[NodeId] = match tree.kind(last) {
        Ps1::BreakStatement { label: None } => rest,
        _ if !dominance.completes(tree, last) => body,
        _ => return None,
    };
    if once.iter().any(|&stmt| dispatch.lets_out_a_loop_jump(tree, stmt)) {
        return None;
    }
    Some(once.to_vec())
}

/// `_switch_literal`.
fn switch_literal(tree: &Ps1Tree, node: Option<NodeId>) -> Option<Fact> {
    let fact = read(tree, node);
    if fact.as_constant().is_none() || elements_of(&fact).is_some() {
        return None;
    }
    Some(fact)
}

/// `_type_definition_ids`.
fn type_definition_ids(tree: &Ps1Tree, node: NodeId) -> HashSet<NodeId> {
    tree.walk(node)
        .into_iter()
        .filter(|&d| matches!(tree.kind(d), Ps1::ClassDefinition { .. } | Ps1::EnumDefinition { .. }))
        .collect()
}

/// `_drops_a_type_definition`.
fn drops_a_type_definition(tree: &Ps1Tree, stmt: NodeId, replacement: &[NodeId]) -> bool {
    let mut dropped = type_definition_ids(tree, stmt);
    if dropped.is_empty() {
        return false;
    }
    for &kept in replacement {
        for id in type_definition_ids(tree, kept) {
            dropped.remove(&id);
        }
    }
    !dropped.is_empty()
}

/// `Ps1IfStatement(clauses=[(condition, Block(body=body))])`.
fn guarded_by(tree: &mut Ps1Tree, condition: Option<NodeId>, body: Vec<NodeId>) -> NodeId {
    let block = tree.add(Ps1::block(body));
    tree.add(Ps1::IfStatement { clauses: vec![Clause { condition, body: Some(block) }], else_block: None })
}

/// `Ps1DeadCodeElimination`: remove unreachable code guarded by constant boolean conditions and
/// resolve switch statements on constant values.
#[derive(Default)]
pub struct DeadCodeElimination {
    state: TransformerState,
}

impl DeadCodeElimination {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_prune`: one frame.
    fn prune(&mut self, tree: &mut Ps1Tree, node: NodeId) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let pruned = self.prune_framed(tree, node);
        tree.leave(1);
        pruned
    }

    fn prune_framed(&mut self, tree: &mut Ps1Tree, node: NodeId) -> bool {
        let cache = model_cache(&mut self.state, tree, node);
        let (handlers, error_state) = cache.with(|c| (c.handlers(tree), c.error_state(tree)));
        if tree.failed() {
            return false;
        }
        let mut plans = RemovalPlans::new(handlers, false, error_state, false);
        let mut pending = vec![node];
        while let Some(parent) = pending.pop() {
            if tree.failed() {
                return false;
            }
            let sink = output_sink(tree, parent);
            if sink.is_none() || sink == Some(OutputSink::Captured) {
                pending.extend(tree.children(parent));
                continue;
            }
            self.prune_body(tree, parent, &cache, &mut plans);
            let settled: HashSet<NodeId> = plans.allowed_in(tree, parent, "body").into_iter().collect();
            pending.extend(tree.children(parent).into_iter().filter(|c| !settled.contains(c)));
        }
        if tree.failed() {
            return false;
        }
        plans.commit(tree)
    }

    /// `_prune_body`.
    fn prune_body(&mut self, tree: &mut Ps1Tree, parent: NodeId, cache: &Shared<Ps1ModelCache>, plans: &mut RemovalPlans) {
        let dominance = cache.with(|c| c.dominance(tree));
        if tree.failed() {
            return;
        }
        let deletes_unreachable = !Self::within_handler_body(tree, parent);
        let Some(body) = get_body(tree, parent).map(|b| b.to_vec()) else {
            return;
        };
        for (index, &stmt) in body.iter().enumerate() {
            if tree.failed() {
                return;
            }
            let replacement = if deletes_unreachable
                && !matches!(tree.kind(stmt), Ps1::TrapStatement { .. })
                && Self::never_runs(tree, stmt, if index > 0 { Some(body[index - 1]) } else { None }, &dominance)
            {
                Vec::new()
            } else {
                match self.try_prune(tree, stmt, cache) {
                    Some(pruned) => pruned,
                    None => continue,
                }
            };
            if drops_a_type_definition(tree, stmt, &replacement) {
                continue;
            }
            plans.propose_in(parent, stmt, replacement, "body", false);
        }
    }

    /// `_within_handler_body`.
    fn within_handler_body(tree: &Ps1Tree, node: NodeId) -> bool {
        let mut current = Some(node);
        while let Some(c) = current {
            if matches!(tree.kind(c), Ps1::ScriptBlock { .. }) {
                break;
            }
            let parent = tree.parent(c);
            if let Some(p) = parent {
                match tree.kind(p) {
                    Ps1::TrapStatement { .. } | Ps1::CatchClause { .. } => return true,
                    Ps1::TryCatchFinally { finally_block, .. } if *finally_block == Some(c) => return true,
                    _ => {}
                }
            }
            current = parent;
        }
        false
    }

    /// `_never_runs`.
    fn never_runs(tree: &Ps1Tree, stmt: NodeId, previous: Option<NodeId>, dominance: &Dominance) -> bool {
        if !dominance.never_runs(tree, stmt) {
            return false;
        }
        if let Some((graph, cfg_node)) = dominance.locate(tree, stmt) {
            if graph.element(cfg_node) == Some(stmt) {
                return true;
            }
        }
        match previous {
            Some(previous) => !dominance.completes(tree, previous),
            None => false,
        }
    }

    /// `_try_prune`.
    fn try_prune(&mut self, tree: &mut Ps1Tree, stmt: NodeId, cache: &Shared<Ps1ModelCache>) -> Option<Vec<NodeId>> {
        match tree.kind(stmt) {
            Ps1::WhileLoop { .. } | Ps1::DoLoop { .. } | Ps1::ForLoop { .. } => {
                let (dominance, dispatch) = cache.with(|c| (c.dominance(tree), c.dispatch(tree)));
                if tree.failed() {
                    return None;
                }
                match tree.kind(stmt) {
                    Ps1::WhileLoop { .. } => Self::prune_while(tree, stmt, &dominance, &dispatch),
                    Ps1::DoLoop { .. } => Self::prune_do_loop(tree, stmt, &dominance, &dispatch),
                    _ => Self::prune_for(tree, stmt, &dominance, &dispatch),
                }
            }
            Ps1::IfStatement { .. } => Self::prune_if(tree, stmt),
            Ps1::SwitchStatement { .. } => {
                let (dispatch, calls, closed) = cache.with(|c| (c.dispatch(tree), c.call_graph(tree), c.closed_world(tree)));
                if tree.failed() {
                    return None;
                }
                Self::prune_switch(tree, stmt, &dispatch, &calls, closed.shadowed_names())
            }
            Ps1::TryCatchFinally { .. } => self.prune_try(tree, stmt, cache),
            Ps1::TrapStatement { .. } => Self::prune_trap(tree, stmt, cache),
            _ => None,
        }
    }

    /// `_prune_while`.
    fn prune_while(tree: &mut Ps1Tree, node: NodeId, dominance: &Dominance, dispatch: &Dispatch) -> Option<Vec<NodeId>> {
        let Ps1::WhileLoop { condition, body, .. } = tree.kind(node).clone() else {
            return None;
        };
        let truth = is_truthy(tree, condition);
        if truth == Some(false) {
            return Some(Vec::new());
        }
        let body = body?;
        let once = body_running_once(tree, &block_body(tree, Some(body)), dominance, dispatch)?;
        if truth == Some(true) || condition.is_none() {
            return Some(once);
        }
        Some(vec![guarded_by(tree, condition, once)])
    }

    /// `_prune_do_loop`.
    fn prune_do_loop(tree: &mut Ps1Tree, node: NodeId, dominance: &Dominance, dispatch: &Dispatch) -> Option<Vec<NodeId>> {
        let Ps1::DoLoop { body, condition, is_until, .. } = tree.kind(node).clone() else {
            return None;
        };
        let body = body?;
        let body = block_body(tree, Some(body));
        if let Some(once) = body_running_once(tree, &body, dominance, dispatch) {
            return Some(once);
        }
        let trivially_exits =
            if is_until { is_truthy(tree, condition) == Some(true) } else { is_truthy(tree, condition) == Some(false) };
        if trivially_exits {
            if body.iter().any(|&stmt| dispatch.lets_out_a_loop_jump(tree, stmt)) {
                return None;
            }
            return Some(body);
        }
        None
    }

    /// `_prune_for`.
    fn prune_for(tree: &mut Ps1Tree, node: NodeId, dominance: &Dominance, dispatch: &Dispatch) -> Option<Vec<NodeId>> {
        let Ps1::ForLoop { initializer, condition, body, .. } = tree.kind(node).clone() else {
            return None;
        };
        let truth = match evaluate_for_condition(tree, node) {
            Some(t) => Some(t),
            None => is_truthy(tree, condition),
        };
        if truth == Some(false) {
            let mut result = Vec::new();
            if let Some(init) = initializer {
                result.push(hoisted_initializer(tree, init));
            }
            return Some(result);
        }
        let once = match body {
            None => None,
            Some(b) => body_running_once(tree, &block_body(tree, Some(b)), dominance, dispatch),
        };
        if let Some(once) = once {
            let mut result = Vec::new();
            if let Some(init) = initializer {
                result.push(hoisted_initializer(tree, init));
            }
            if truth == Some(true) || condition.is_none() {
                result.extend(once);
            } else {
                result.push(guarded_by(tree, condition, once));
            }
            return Some(result);
        }
        if body.is_none() || block_body(tree, body).is_empty() {
            if let Some((variable, value)) = simulate_empty_for_terminal(tree, node) {
                let Ps1::Variable { name, scope, .. } = tree.kind(variable).clone() else {
                    return None;
                };
                let target = tree.add(Ps1::Variable { name, scope, braced: false, splatted: false, drive: String::new() });
                let literal = tree.add(Ps1::integer(value.to_string()));
                let assignment = tree.add(Ps1::AssignmentExpression { target: Some(target), operator: "=".into(), value: Some(literal) });
                return Some(vec![tree.add(Ps1::ExpressionStatement { expression: Some(assignment) })]);
            }
        }
        None
    }

    /// `_prune_if`.
    fn prune_if(tree: &mut Ps1Tree, node: NodeId) -> Option<Vec<NodeId>> {
        let Ps1::IfStatement { clauses, else_block } = tree.kind(node).clone() else {
            return None;
        };
        let mut kept: Vec<Clause> = Vec::new();
        let mut broke = false;
        for (index, clause) in clauses.iter().enumerate() {
            let truth = is_truthy(tree, clause.condition);
            if truth == Some(true) {
                return Some(block_body(tree, clause.body));
            }
            if truth == Some(false) {
                continue;
            }
            kept.push(*clause);
            kept.extend(clauses[index + 1..].iter().copied());
            broke = true;
            break;
        }
        if !broke {
            if else_block.is_some() {
                return Some(block_body(tree, else_block));
            }
            return Some(Vec::new());
        }
        if kept.len() == clauses.len() {
            return None;
        }
        Some(vec![tree.add(Ps1::IfStatement { clauses: kept, else_block })])
    }

    /// `_prune_switch`.
    fn prune_switch(
        tree: &mut Ps1Tree,
        node: NodeId,
        dispatch: &Dispatch,
        calls: &CallGraph,
        shadowed: &HashSet<String>,
    ) -> Option<Vec<NodeId>> {
        let Ps1::SwitchStatement { value, clauses, regex, wildcard, file, case_sensitive, .. } = tree.kind(node).clone() else {
            return None;
        };
        if regex || wildcard || file {
            return None;
        }
        let value = switch_literal(tree, value)?;
        let mut default_body: Option<Vec<NodeId>> = None;
        let mut result = Vec::new();
        let mut matched = false;
        for clause in &clauses {
            let Some(condition) = clause.condition else {
                default_body = Some(block_body(tree, clause.body));
                continue;
            };
            let cond_val = switch_literal(tree, Some(condition))?;
            let matches = switch_matches(&value, &cond_val, case_sensitive)?;
            if matches {
                let (stmts, stop) = switch_clause_body(tree, &block_body(tree, clause.body), dispatch, calls, shadowed)?;
                result.extend(stmts);
                matched = true;
                if stop {
                    return Some(result);
                }
            }
        }
        if matched {
            return Some(result);
        }
        if let Some(default_body) = default_body {
            let (stmts, _) = switch_clause_body(tree, &default_body, dispatch, calls, shadowed)?;
            return Some(stmts);
        }
        Some(Vec::new())
    }

    /// `_prune_try`.
    fn prune_try(&mut self, tree: &mut Ps1Tree, node: NodeId, cache: &Shared<Ps1ModelCache>) -> Option<Vec<NodeId>> {
        if let Some(folded) = self.collapse_through_certain_throw(tree, node, cache) {
            return Some(folded);
        }
        let Ps1::TryCatchFinally { catch_clauses, finally_block, .. } = tree.kind(node).clone() else {
            return None;
        };
        for clause in catch_clauses {
            if let Ps1::CatchClause { body: Some(body), .. } = tree.kind(clause) {
                if !block_body(tree, Some(*body)).is_empty() {
                    return None;
                }
            }
        }
        let mut survivors = try_body_survivors(tree, node, cache)?;
        survivors.extend(block_body(tree, finally_block));
        Some(survivors)
    }

    /// `_collapse_through_certain_throw`.
    fn collapse_through_certain_throw(&mut self, tree: &mut Ps1Tree, node: NodeId, cache: &Shared<Ps1ModelCache>) -> Option<Vec<NodeId>> {
        let Ps1::TryCatchFinally { try_block, finally_block, .. } = tree.kind(node).clone() else {
            return None;
        };
        let body = block_body(tree, try_block);
        let mut prefix = Vec::new();
        let mut raiser = None;
        for stmt in body {
            if statement_certainly_throws(tree, stmt) {
                raiser = Some(stmt);
                break;
            }
            let Ps1::ExpressionStatement { expression } = tree.kind(stmt) else {
                return None;
            };
            if expression.is_some() && !is_fault_free(tree, *expression) {
                return None;
            }
            prefix.push(stmt);
        }
        let raiser = raiser?;
        if let Ps1::ThrowStatement { pipeline: Some(pipeline) } = tree.kind(raiser) {
            let pipeline = *pipeline;
            let world = cache.with(|c| c.world_reach(tree));
            if tree.failed() || !is_side_effect_free(tree, pipeline, &world) {
                return None;
            }
        }
        let handlers = cache.with(|c| c.handlers(tree));
        if tree.failed() {
            return None;
        }
        let handler = handlers.certain_handler(tree, raiser)?;
        if tree.parent(handler) != Some(node) {
            return None;
        }
        let commands = cache.with(|c| c.commands(tree));
        if tree.failed() || commands.reads_the_error_record(tree) {
            return None;
        }
        let handler_block = match tree.kind(handler) {
            Ps1::CatchClause { body, .. } => *body,
            _ => None,
        };
        let handler_body = block_body(tree, handler_block);
        if handler_body.iter().any(|&stmt| tree.walk(stmt).into_iter().any(|e| is_pipeline_item(tree, Some(e)))) {
            return None;
        }
        let finally_body = block_body(tree, finally_block);
        if !handler_body.is_empty() && !finally_body.is_empty() {
            return None;
        }
        if !handlers.lifts_unchanged(tree, handler) {
            return None;
        }
        prefix.extend(handler_body);
        prefix.extend(finally_body);
        Some(prefix)
    }

    /// `_prune_trap`.
    fn prune_trap(tree: &mut Ps1Tree, node: NodeId, cache: &Shared<Ps1ModelCache>) -> Option<Vec<NodeId>> {
        let Ps1::TrapStatement { body, .. } = tree.kind(node) else {
            return None;
        };
        let body = block_body(tree, *body);
        let mut world = None;
        for stmt in body {
            match tree.kind(stmt) {
                Ps1::BreakStatement { label } | Ps1::ContinueStatement { label } => {
                    if label.is_some() {
                        return None;
                    }
                    continue;
                }
                Ps1::ExpressionStatement { expression } => {
                    let Some(expression) = *expression else {
                        continue;
                    };
                    if world.is_none() {
                        world = Some(cache.with(|c| c.world_reach(tree)));
                        if tree.failed() {
                            return None;
                        }
                    }
                    if is_side_effect_free(tree, expression, world.as_ref().unwrap()) {
                        continue;
                    }
                }
                _ => {}
            }
            return None;
        }
        Some(Vec::new())
    }
}

impl Transformer<Ps1> for DeadCodeElimination {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // `Ps1DeadCodeElimination.visit` is one frame.
        if !tree.enter(1) {
            return None;
        }
        while self.prune(tree, node) {
            self.mark_changed(tree);
            if tree.failed() {
                break;
            }
        }
        tree.leave(1);
        None
    }
}

/// The transformer class `Ps1DeadCodeElimination`.
pub fn spec() -> TransformerSpec<Ps1> {
    let mut spec = TransformerSpec::new("Ps1DeadCodeElimination", || Box::new(DeadCodeElimination::new()));
    spec.self_converging = true;
    spec
}

