//! Remove unused variable assignments and junk expression statements: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.unused` (`Ps1UnusedVariableRemoval` is
//! [`UnusedVariableRemoval`], `Ps1JunkStatementRemoval` is [`JunkStatementRemoval`],
//! `Ps1DeadStoreElimination` is [`DeadStoreElimination`]).
//!
//! Maps the reference keys by `id(...)` are keyed by [`NodeId`]; a `Binding` key is a
//! [`BindingId`]. Dicts whose order is observable are `IndexMap`s (a key popped and set again
//! moves to the end, as in a Python dict). Nothing here recurses.

use std::collections::{HashMap, HashSet};

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::{NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Ps1ModelCache};
use crate::scripts::ps1::analysis::callgraph::CallGraph;
use crate::scripts::ps1::analysis::effects::{
    body_is_inert, is_a_library, is_side_effect_free, opens_a_redirection_target, output_path, statement_effect,
    unconsumed_statement, HandlerVerdicts, OutputSink, StatementEffect,
};
use crate::scripts::ps1::analysis::model::{BindingId, NameSet, ScopeId, SemanticModel};
use crate::scripts::ps1::analysis::worldflow::WorldReach;
use crate::scripts::ps1::ast::{
    assignment_of, assignment_target_is_all_variables, assignment_target_variables, get_body, get_statement_owners,
    normalize_command_name,
};
use crate::scripts::ps1::deobfuscation::constants::{find_removable_statement, is_ps1_skip_variable};
use crate::scripts::ps1::deobfuscation::helpers::store_dropped_to_value;
use crate::scripts::ps1::deobfuscation::removal::RemovalPlans;
use crate::scripts::ps1::model::{Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::options::{bare_output_is_preserved, environment_is_preserved};

/// `_MutationEdit`: the statement to be removed, and the right-hand side that has to be kept as a
/// discard, or `None`.
#[derive(Clone, Copy, Debug)]
struct MutationEdit {
    statement: NodeId,
    keep_value: Option<NodeId>,
}

/// `_value_is_movable`: whether a dead store's right-hand side can be kept as a statement of its own.
fn value_is_movable(tree: &Ps1Tree, rhs: NodeId) -> bool {
    tree.kind(rhs).is_expression()
}

/// `Ps1UnusedVariableRemoval`.
#[derive(Default)]
pub struct UnusedVariableRemoval {
    state: TransformerState,
}

impl UnusedVariableRemoval {
    pub fn new() -> Self {
        Self::default()
    }

    fn run(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let cache = model_cache(&mut self.state, tree, node);
        let unseen = cache.with(|c| c.names_may_be_read_unseen(tree));
        if tree.failed() || unseen.every_name {
            return;
        }
        let (model, world) = cache.with(|c| (c.model(tree), c.world_reach(tree)));
        if tree.failed() {
            return;
        }
        let mut candidates: IndexMap<BindingId, Vec<NodeId>> = IndexMap::new();
        let script_scope = model.script_scope();
        for &binding_id in model.scope(script_scope).bindings.values() {
            let binding = model.binding(binding_id);
            if binding.read_through_using || is_ps1_skip_variable(&binding.name) {
                continue;
            }
            if unseen.contains(&binding.name) {
                continue;
            }
            let mutations = self.removable_mutations(tree, &model, binding_id);
            if !mutations.is_empty() {
                candidates.insert(binding_id, mutations);
            }
        }
        if candidates.is_empty() {
            return;
        }
        if matches!(tree.kind(node), Ps1::Script { .. }) && is_a_library(tree, node, &world) {
            return;
        }
        let (handlers, error_state) = cache.with(|c| (c.handlers(tree), c.error_state(tree)));
        if tree.failed() {
            return;
        }
        let mut plans = RemovalPlans::new(handlers, true, error_state, true);
        let mut planned: IndexMap<NodeId, MutationEdit> = IndexMap::new();
        let mut claimed: HashSet<NodeId> = HashSet::new();
        for mutations in candidates.values() {
            for &mutation in mutations {
                if planned.contains_key(&mutation) {
                    continue;
                }
                let Some(edit) = Self::plan_mutation(tree, mutation, &world) else {
                    continue;
                };
                if claimed.contains(&edit.statement) {
                    continue;
                }
                let replacement = edit.keep_value.map(|value| vec![store_dropped_to_value(tree, value)]);
                if plans.propose(tree, edit.statement, replacement.unwrap_or_default(), false) {
                    claimed.insert(edit.statement);
                    planned.insert(mutation, edit);
                }
            }
        }
        if tree.failed() {
            return;
        }
        let accepted: HashSet<NodeId> = plans.accepted(tree).into_iter().collect();
        let dissolving: HashSet<NodeId> = planned
            .iter()
            .filter(|(_, edit)| edit.keep_value.is_none() && accepted.contains(&edit.statement))
            .map(|(key, _)| *key)
            .collect();
        let dead = Self::dead_bindings(tree, &model, &candidates, &dissolving);
        let removable = if dead.is_empty() { Vec::new() } else { Self::removable_statements(tree, &candidates, &dead, &model) };
        let keep: HashSet<NodeId> = removable.iter().copied().collect();
        for (key, edit) in &planned {
            if !keep.contains(key) {
                plans.withdraw(edit.statement);
            }
        }
        let landing: HashSet<NodeId> = plans.accepted(tree).into_iter().collect();
        for &binding_id in candidates.keys() {
            let binding = model.binding(binding_id);
            let mut going: HashSet<NodeId> = HashSet::new();
            let mut stays = false;
            for write in &binding.writes {
                let mutation =
                    if matches!(tree.kind(write.node), Ps1::Variable { .. }) { Self::mutation_of(tree, write.node) } else { None };
                let edit = mutation.and_then(|m| planned.get(&m));
                match (mutation, edit) {
                    (Some(m), Some(edit)) if keep.contains(&m) && landing.contains(&edit.statement) => {
                        going.insert(m);
                    }
                    _ => stays = true,
                }
            }
            if !stays {
                continue;
            }
            for write in &binding.writes {
                let mutation =
                    if matches!(tree.kind(write.node), Ps1::Variable { .. }) { Self::mutation_of(tree, write.node) } else { None };
                let Some(mutation) = mutation else { continue };
                if !going.contains(&mutation) {
                    continue;
                }
                if let Ps1::AssignmentExpression { target, .. } = tree.kind(mutation) {
                    if !matches!(target.map(|t| tree.kind(t)), Some(Ps1::Variable { .. })) {
                        let statement = planned[&mutation].statement;
                        plans.withdraw(statement);
                    }
                }
            }
        }
        if removable.is_empty() {
            plans.abandon();
            return;
        }
        if plans.commit(tree) {
            self.mark_changed(tree);
        }
    }

    /// `_removable_mutations`.
    fn removable_mutations(&self, tree: &Ps1Tree, model: &SemanticModel, binding: BindingId) -> Vec<NodeId> {
        let keep_env = environment_is_preserved(self.state.options.as_deref());
        let mut mutations = Vec::new();
        let mut seen = HashSet::new();
        for write in &model.binding(binding).writes {
            let var = write.node;
            let Ps1::Variable { scope, .. } = tree.kind(var) else {
                continue;
            };
            if *scope == ScopeModifier::Env {
                if keep_env {
                    continue;
                }
            } else if *scope != ScopeModifier::None {
                continue;
            }
            if let Some(mutation) = Self::mutation_of(tree, var) {
                if seen.insert(mutation) {
                    mutations.push(mutation);
                }
            }
        }
        mutations
    }

    /// `_mutation_of`.
    fn mutation_of(tree: &Ps1Tree, var: NodeId) -> Option<NodeId> {
        if let Some(assignment) = assignment_of(tree, var) {
            return Some(assignment);
        }
        let parent = tree.parent(var)?;
        if let Ps1::UnaryExpression { operator, operand, .. } = tree.kind(parent) {
            if (operator == "++" || operator == "--") && *operand == Some(var) {
                return Some(parent);
            }
        }
        None
    }

    /// `_dead_bindings`.
    fn dead_bindings(
        tree: &Ps1Tree,
        model: &SemanticModel,
        candidates: &IndexMap<BindingId, Vec<NodeId>>,
        dissolving: &HashSet<NodeId>,
    ) -> Vec<BindingId> {
        let bindings: Vec<BindingId> = candidates.keys().copied().collect();
        let mut rhs_owner: HashMap<NodeId, BindingId> = HashMap::new();
        for (&binding, mutations) in candidates {
            for &mutation in mutations {
                if !dissolving.contains(&mutation) {
                    continue;
                }
                let Ps1::AssignmentExpression { target, value: Some(value), .. } = tree.kind(mutation) else {
                    continue;
                };
                if !assignment_target_is_all_variables(tree, *target) {
                    continue;
                }
                if assignment_target_variables(tree, *target).len() == 1 {
                    rhs_owner.insert(*value, binding);
                }
            }
        }
        let mut readers: HashMap<BindingId, HashSet<BindingId>> = bindings.iter().map(|b| (*b, HashSet::new())).collect();
        let mut live: HashSet<BindingId> = HashSet::new();
        for &binding in &bindings {
            for use_ in model.binding(binding).uses() {
                if let Some(mutation) = Self::mutation_of(tree, use_.node) {
                    if dissolving.contains(&mutation) {
                        continue;
                    }
                }
                match Self::covering_owner(tree, use_.node, &rhs_owner) {
                    Some(owner) if owner != binding => {
                        readers.get_mut(&binding).unwrap().insert(owner);
                    }
                    _ => {
                        live.insert(binding);
                    }
                }
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for &binding in &bindings {
                if !live.contains(&binding) && readers[&binding].iter().any(|r| live.contains(r)) {
                    live.insert(binding);
                    changed = true;
                }
            }
        }
        bindings.into_iter().filter(|b| !live.contains(b)).collect()
    }

    /// `_covering_owner`.
    fn covering_owner(tree: &Ps1Tree, node: NodeId, rhs_owner: &HashMap<NodeId, BindingId>) -> Option<BindingId> {
        let mut owner = None;
        let mut cursor = Some(node);
        while let Some(c) = cursor {
            if let Some(found) = rhs_owner.get(&c) {
                owner = Some(*found);
            }
            cursor = tree.parent(c);
        }
        owner
    }

    /// `_removable_statements`.
    fn removable_statements(
        tree: &Ps1Tree,
        candidates: &IndexMap<BindingId, Vec<NodeId>>,
        dead: &[BindingId],
        model: &SemanticModel,
    ) -> Vec<NodeId> {
        let dead_set: HashSet<BindingId> = dead.iter().copied().collect();
        let mut removable = Vec::new();
        let mut seen = HashSet::new();
        for binding in dead {
            for &mutation in &candidates[binding] {
                if seen.contains(&mutation) {
                    continue;
                }
                if matches!(tree.kind(mutation), Ps1::AssignmentExpression { .. })
                    && !Self::all_targets_dead(tree, mutation, model, &dead_set)
                {
                    continue;
                }
                seen.insert(mutation);
                removable.push(mutation);
            }
        }
        removable
    }

    /// `_all_targets_dead`.
    fn all_targets_dead(tree: &Ps1Tree, assign: NodeId, model: &SemanticModel, dead: &HashSet<BindingId>) -> bool {
        let Ps1::AssignmentExpression { target, .. } = tree.kind(assign) else {
            return false;
        };
        if !assignment_target_is_all_variables(tree, *target) {
            return false;
        }
        let variables = assignment_target_variables(tree, *target);
        if variables.is_empty() {
            return false;
        }
        variables.into_iter().all(|var| model.binding_of(var).is_some_and(|b| dead.contains(&b)))
    }

    /// `_plan_mutation`.
    fn plan_mutation(tree: &Ps1Tree, mutation: NodeId, world: &WorldReach) -> Option<MutationEdit> {
        let mut keep_value = None;
        match tree.kind(mutation) {
            Ps1::AssignmentExpression { value, .. } => {
                if let Some(rhs) = *value {
                    if !is_side_effect_free(tree, rhs, world) {
                        if !value_is_movable(tree, rhs) {
                            return None;
                        }
                        keep_value = Some(rhs);
                    }
                }
            }
            Ps1::UnaryExpression { .. } => {}
            _ => return None,
        }
        let statement = find_removable_statement(tree, mutation)?;
        Some(MutationEdit { statement, keep_value })
    }
}

impl Transformer<Ps1> for UnusedVariableRemoval {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        self.run(tree, node);
        None
    }
}

/// `_top_level_owners`.
fn top_level_owners(tree: &Ps1Tree, node: NodeId) -> HashSet<NodeId> {
    if !matches!(tree.kind(node), Ps1::Script { .. }) {
        return HashSet::new();
    }
    get_statement_owners(tree, node).into_iter().collect()
}

/// `Ps1JunkStatementRemoval`.
#[derive(Default)]
pub struct JunkStatementRemoval {
    state: TransformerState,
}

impl JunkStatementRemoval {
    pub fn new() -> Self {
        Self::default()
    }

    fn run(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let cache = model_cache(&mut self.state, tree, node);
        let (flow, world) = cache.with(|c| (c.output_flow(tree), c.world_reach(tree)));
        if tree.failed() {
            return;
        }
        let library = matches!(tree.kind(node), Ps1::Script { .. }) && is_a_library(tree, node, &world);
        let top = top_level_owners(tree, node);
        let mut called: Option<HashSet<String>> = None;
        if world.closed_for_the_whole_run(tree) && !library {
            let graph = cache.with(|c| c.call_graph(tree));
            if tree.failed() {
                return;
            }
            called = Some(graph.reachable_names());
        }
        let unreached = cache.with(|c| c.used_before_defined(tree));
        let (handlers, error_state) = cache.with(|c| (c.handlers(tree), c.error_state(tree)));
        if tree.failed() {
            return;
        }
        let mut plans = RemovalPlans::new(handlers, true, error_state, true);
        for parent in tree.walk(node) {
            let Some(body) = get_body(tree, parent).map(|b| b.to_vec()) else {
                continue;
            };
            if Self::within_unreached_function(tree, parent, &unreached) {
                continue;
            }
            let path = output_path(tree, parent);
            if path.sink == OutputSink::Captured {
                continue;
            }
            let sink = flow.resolved(&path);
            let removable = self.removable_in_body(
                tree,
                parent,
                sink,
                path.guarded,
                if top.contains(&parent) { called.as_ref() } else { None },
                &world,
            );
            for statement in body {
                if removable.contains(&statement) {
                    plans.propose_in(parent, statement, Vec::new(), "body", false);
                }
            }
        }
        if tree.failed() {
            return;
        }
        if plans.commit(tree) {
            self.mark_changed(tree);
        }
        let (graph, world) = cache.with(|c| (c.call_graph(tree), c.world_reach(tree)));
        if tree.failed() {
            return;
        }
        self.remove_inert_functions(tree, node, &graph, &world, &unreached, library);
    }

    /// `_within_unreached_function`.
    fn within_unreached_function(tree: &Ps1Tree, node: NodeId, unreached: &HashSet<String>) -> bool {
        let mut cursor = Some(node);
        while let Some(c) = cursor {
            if let Ps1::FunctionDefinition { name, .. } = tree.kind(c) {
                if unreached.contains(&normalize_command_name(name)) {
                    return true;
                }
            }
            cursor = tree.parent(c);
        }
        false
    }

    /// `_remove_inert_functions`.
    fn remove_inert_functions(
        &mut self,
        tree: &mut Ps1Tree,
        node: NodeId,
        graph: &CallGraph,
        world: &WorldReach,
        unreached: &HashSet<String>,
        library: bool,
    ) {
        if !graph.is_readable() {
            return;
        }
        let cache = model_cache(&mut self.state, tree, node);
        let commands = cache.with(|c| c.commands(tree));
        if tree.failed() {
            return;
        }
        let reads_success = commands.reads_command_success(tree);
        let function_reads = commands.function_drive_reads(tree);
        let mut groups: IndexMap<String, Vec<NodeId>> = IndexMap::new();
        let top = top_level_owners(tree, node);
        for key in graph.defined_names() {
            if unreached.contains(&key) {
                continue;
            }
            if function_reads.contains(&key) || graph.hands_out(&key) {
                continue;
            }
            let definitions = graph.definitions(&key).to_vec();
            if !definitions.iter().all(|&d| {
                let body = match tree.kind(d) {
                    Ps1::FunctionDefinition { body, .. } => *body,
                    _ => None,
                };
                body_is_inert(tree, body, world)
            }) {
                continue;
            }
            if !graph.keyword_definitions(&key).iter().all(|&body| body_is_inert(tree, Some(body), world)) {
                continue;
            }
            let removable_here: Vec<NodeId> =
                definitions.iter().copied().filter(|&d| tree.parent(d).is_some_and(|p| top.contains(&p))).collect();
            if removable_here.is_empty() {
                continue;
            }
            let Some(call_statements) = Self::inert_call_statements(tree, graph, &key) else {
                continue;
            };
            if !call_statements.is_empty() && reads_success {
                continue;
            }
            if call_statements.is_empty() && library {
                continue;
            }
            let mut group = call_statements;
            group.extend(removable_here);
            groups.insert(key, group);
        }
        if groups.is_empty() {
            return;
        }
        let (handlers, error_state) = cache.with(|c| (c.handlers(tree), c.error_state(tree)));
        if tree.failed() {
            return;
        }
        let mut plans = RemovalPlans::new(handlers, true, error_state, true);
        for group in groups.values() {
            for &statement in group {
                plans.propose(tree, statement, Vec::new(), false);
            }
        }
        loop {
            if tree.failed() {
                return;
            }
            let accepted: HashSet<NodeId> = plans.accepted(tree).into_iter().collect();
            let broken: Vec<String> = groups
                .iter()
                .filter(|(_, group)| group.iter().any(|s| !accepted.contains(s)))
                .map(|(key, _)| key.clone())
                .collect();
            if broken.is_empty() {
                break;
            }
            for key in broken {
                if let Some(group) = groups.shift_remove(&key) {
                    for statement in group {
                        plans.withdraw(statement);
                    }
                }
            }
        }
        if plans.commit(tree) {
            self.mark_changed(tree);
        }
    }

    /// `_inert_call_statements`.
    fn inert_call_statements(tree: &Ps1Tree, graph: &CallGraph, key: &str) -> Option<Vec<NodeId>> {
        let mut statements = Vec::new();
        for site in graph.call_sites(key) {
            let statement = unconsumed_statement(tree, site.invocation);
            let has_arguments = matches!(tree.kind(site.invocation), Ps1::CommandInvocation { arguments, .. } if !arguments.is_empty());
            let statement = match statement {
                Some(s) if !has_arguments => s,
                _ => return None,
            };
            let mut cursor = Some(site.invocation);
            while let Some(c) = cursor {
                if c == statement {
                    break;
                }
                if opens_a_redirection_target(tree, c) {
                    return None;
                }
                cursor = tree.parent(c);
            }
            statements.push(statement);
        }
        Some(statements)
    }

    /// `_removable_in_body`.
    fn removable_in_body(
        &self,
        tree: &Ps1Tree,
        parent: NodeId,
        sink: OutputSink,
        guarded: bool,
        called: Option<&HashSet<String>>,
        world: &WorldReach,
    ) -> HashSet<NodeId> {
        let body = get_body(tree, parent).map(|b| b.to_vec()).unwrap_or_default();
        let mut removable = HashSet::new();
        let strip_bare_output =
            sink == OutputSink::Host && !guarded && !bare_output_is_preserved(self.state.options.as_deref());
        for stmt in body {
            if let Ps1::FunctionDefinition { name, .. } = tree.kind(stmt) {
                if let Some(called) = called {
                    if !called.contains(&normalize_command_name(name)) {
                        removable.insert(stmt);
                    }
                }
                continue;
            }
            let effect = statement_effect(tree, stmt, world);
            if effect == StatementEffect::Discard || (effect == StatementEffect::Output && strip_bare_output) {
                removable.insert(stmt);
            }
        }
        removable
    }
}

impl Transformer<Ps1> for JunkStatementRemoval {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        self.run(tree, node);
        None
    }
}

/// `Ps1DeadStoreElimination`.
#[derive(Default)]
pub struct DeadStoreElimination {
    state: TransformerState,
}

/// What `Ps1DeadStoreElimination.visit` keeps on the object for `_propose_dead_stores`.
struct DeadStoreContext {
    body_names: HashSet<String>,
    calls: std::rc::Rc<CallGraph>,
    error_dispatch: std::rc::Rc<crate::scripts::ps1::analysis::dispatch::Dispatch>,
    script_end_is_read: bool,
}

impl DeadStoreElimination {
    pub fn new() -> Self {
        Self::default()
    }

    fn run(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let cache = model_cache(&mut self.state, tree, node);
        let unseen = cache.with(|c| c.names_may_be_read_unseen(tree));
        if tree.failed() || unseen.every_name {
            return;
        }
        let (model, world, handlers, error_state) =
            cache.with(|c| (c.model(tree), c.world_reach(tree), c.handlers(tree), c.error_state(tree)));
        if tree.failed() {
            return;
        }
        let mut plans = RemovalPlans::new(handlers.clone(), true, error_state, true);
        let (calls, faults, script_end_is_read) =
            cache.with(|c| (c.call_graph(tree), c.faults(tree), c.caller_reads_the_script_scope(tree)));
        if tree.failed() {
            return;
        }
        let context = DeadStoreContext {
            body_names: model.read_in_bodies().names,
            calls,
            error_dispatch: faults.dispatch().clone(),
            script_end_is_read,
        };
        for owner in tree.walk(node) {
            if tree.failed() {
                return;
            }
            Self::propose_dead_stores(tree, &context, owner, &model, &world, &unseen, &mut plans, &handlers, &cache);
        }
        if tree.failed() {
            return;
        }
        if plans.commit(tree) {
            self.mark_changed(tree);
        }
    }

    /// `_runs_a_body`.
    fn runs_a_body(tree: &Ps1Tree, context: &DeadStoreContext, stmt: NodeId) -> bool {
        tree.walk(stmt).into_iter().any(|node| {
            matches!(tree.kind(node), Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. })
                && context.calls.may_run_a_body(tree, node)
        })
    }

    /// `_propose_dead_stores`.
    #[allow(clippy::too_many_arguments)]
    fn propose_dead_stores(
        tree: &mut Ps1Tree,
        context: &DeadStoreContext,
        node: NodeId,
        model: &SemanticModel,
        world: &WorldReach,
        unseen: &NameSet,
        plans: &mut RemovalPlans,
        handlers: &HandlerVerdicts,
        _cache: &Shared<Ps1ModelCache>,
    ) {
        let Some(body) = get_body(tree, node).map(|b| b.to_vec()) else {
            return;
        };
        let Some(scope) = model.scope_of(node) else {
            return;
        };
        let mut pending: IndexMap<String, Vec<NodeId>> = IndexMap::new();
        let mut dead: Vec<NodeId> = Vec::new();
        let mut has_read: HashSet<String> = HashSet::new();
        let leaving_ends_the_run = matches!(tree.kind(node), Ps1::Script { .. }) && !context.script_end_is_read;
        for stmt in body {
            if !pending.is_empty()
                && (handlers.raises_past(tree, stmt)
                    || !leaving_ends_the_run && context.error_dispatch.may_jump_out_of(tree, stmt)
                    || !leaving_ends_the_run && handlers.raises_out_of_the_body(tree, stmt))
            {
                pending.clear();
            }
            let (mut reads, kills, writes) = Self::classify_statement(tree, stmt, scope, model);
            if !pending.is_empty() && Self::runs_a_body(tree, context, stmt) {
                for name in pending.keys() {
                    if context.body_names.contains(name) {
                        reads.insert(name.clone());
                    }
                }
            }
            for (var, point) in kills {
                if pending.contains_key(&var) && !handlers.fails_and_carries_on(tree, point) {
                    dead.extend(pending.shift_remove(&var).unwrap());
                }
                has_read.insert(var);
            }
            for var in reads {
                pending.shift_remove(&var);
                has_read.insert(var);
            }
            for (var, store) in writes {
                if unseen.contains(&var) {
                    continue;
                }
                if pending.contains_key(&var) && handlers.fails_and_carries_on(tree, store) {
                    pending.get_mut(&var).unwrap().push(store);
                    continue;
                }
                if let Some(previous) = pending.get(&var) {
                    dead.extend(previous.iter().copied());
                }
                pending.insert(var, vec![store]);
            }
        }
        if leaving_ends_the_run {
            for (var, stores) in &pending {
                if has_read.contains(var) {
                    dead.extend(stores.iter().copied());
                }
            }
        }
        for stmt in dead {
            let Ps1::ExpressionStatement { expression } = tree.kind(stmt) else {
                continue;
            };
            let mut rhs = *expression;
            if let Some(Ps1::AssignmentExpression { value, .. }) = rhs.map(|r| tree.kind(r)) {
                rhs = *value;
            }
            match rhs {
                None => plans.propose_in(node, stmt, Vec::new(), "body", false),
                Some(r) if is_side_effect_free(tree, r, world) => plans.propose_in(node, stmt, Vec::new(), "body", false),
                Some(r) if value_is_movable(tree, r) => {
                    let replacement = store_dropped_to_value(tree, r);
                    plans.propose_in(node, stmt, vec![replacement], "body", false)
                }
                _ => {}
            }
        }
    }

    /// `_classify_statement`: `(reads, kills, writes)`.
    fn classify_statement(
        tree: &Ps1Tree,
        stmt: NodeId,
        scope: ScopeId,
        model: &SemanticModel,
    ) -> (IndexSet<String>, IndexMap<String, NodeId>, Vec<(String, NodeId)>) {
        let mut reads: IndexSet<String> = IndexSet::new();
        let mut kills: IndexMap<String, NodeId> = IndexMap::new();
        let mut writes: Vec<(String, NodeId)> = Vec::new();
        if let Ps1::ExpressionStatement { expression: Some(assign) } = tree.kind(stmt) {
            if let Ps1::AssignmentExpression { target: Some(target), operator, value } = tree.kind(*assign) {
                if let Ps1::Variable { name, scope: ScopeModifier::None, .. } = tree.kind(*target) {
                    if operator == "=" {
                        let key = crate::scripts::base::pystr::lower(name);
                        if !is_ps1_skip_variable(&key) {
                            if let Some(value) = value {
                                reads.extend(model.reads_in_scope(tree, *value, scope));
                            }
                            writes.push((key, stmt));
                            return (reads, kills, writes);
                        }
                    }
                }
            }
        }
        if let Ps1::ForLoop { initializer: Some(initializer), .. } = tree.kind(stmt) {
            if let Ps1::AssignmentExpression { target: Some(target), operator, value } = tree.kind(*initializer) {
                if let Ps1::Variable { name, scope: ScopeModifier::None, .. } = tree.kind(*target) {
                    if operator == "=" {
                        let key = crate::scripts::base::pystr::lower(name);
                        if !is_ps1_skip_variable(&key) {
                            let init_rhs_reads = match value {
                                Some(v) => model.reads_in_scope(tree, *v, scope),
                                None => HashSet::new(),
                            };
                            if init_rhs_reads.contains(&key) {
                                reads.extend(init_rhs_reads);
                            } else {
                                kills.insert(key, *initializer);
                            }
                        }
                    }
                }
            }
        }
        reads.extend(model.variables_in_scope(tree, stmt, scope));
        (reads, kills, writes)
    }
}

impl Transformer<Ps1> for DeadStoreElimination {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        self.run(tree, node);
        None
    }
}

/// The transformer class `Ps1UnusedVariableRemoval`.
pub fn spec_unused_variable_removal() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1UnusedVariableRemoval", || Box::new(UnusedVariableRemoval::new()))
}

/// The transformer class `Ps1JunkStatementRemoval`.
pub fn spec_junk_statement_removal() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1JunkStatementRemoval", || Box::new(JunkStatementRemoval::new()))
}

/// The transformer class `Ps1DeadStoreElimination`.
pub fn spec_dead_store_elimination() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1DeadStoreElimination", || Box::new(DeadStoreElimination::new()))
}
