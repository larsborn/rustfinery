//! A port of `refinery.lib.scripts.js.deobfuscation.deadcode`: eliminate dead code branches
//! guarded by constant conditions, and statements that never run.
//!
//! The pass prunes unreachable branches from `if`/`else` statements when the test is a literal
//! whose truthiness can be determined statically. When the discarded test is not provably free of
//! side effects, it is kept as a leading expression statement so that pruning never changes
//! observable behavior. It also removes the statements control never reaches, such as code behind
//! a `return`.

use std::collections::{HashMap, HashSet};

use crate::scripts::base::unitpass::{unit_visit, Due, Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::completion::reaches_script_completion;
use crate::scripts::js::analysis::model::{is_unread_source, pattern_identifiers, walk_skipping_functions, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::argwrap::options_of;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, cached, is_truthy, var_declaration, BatchedTransformer, BatchedUnitTransformer,
    PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{Js, JsTree, VarKind};
use crate::scripts::js::options::preserves_script_return;
use crate::scripts::js::strict::keeping_directives;
use crate::scripts::base::Shared;

/// `_is_scoped_to_the_block_holding_it`: whether `stmt`, standing directly in a block, binds a
/// name that block is the scope of, read through the labels a declaration may be written under.
pub fn is_scoped_to_the_block_holding_it(tree: &JsTree, stmt: Option<NodeId>) -> bool {
    let mut stmt = stmt;
    while let Some(node) = stmt {
        let Js::LabeledStatement { body, .. } = tree.kind(node) else { break };
        stmt = *body;
    }
    let Some(stmt) = stmt else { return false };
    match tree.kind(stmt) {
        Js::VariableDeclaration { kind, .. } => matches!(kind, VarKind::Let | VarKind::Const),
        Js::ClassDeclaration { .. } | Js::FunctionDeclaration { .. } => true,
        _ => false,
    }
}

/// `_the_names_a_dropped_branch_still_declares`: every name `branch` binds outside itself, which
/// a `var` left in its place declares, or `None` where the branch cannot go.
pub fn the_names_a_dropped_branch_still_declares(tree: &JsTree, branch: Option<NodeId>, model: &SemanticModel) -> Option<Vec<String>> {
    let Some(branch) = branch else { return Some(Vec::new()) };
    let mut names: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for node in walk_skipping_functions(tree, &[branch]) {
        if is_unread_source(tree, node) {
            return None;
        }
        let found: Vec<String> = match tree.kind(node) {
            Js::VariableDeclaration { kind: VarKind::Var, declarations } => {
                let mut found = Vec::new();
                for &declarator in declarations {
                    if let Js::VariableDeclarator { id, .. } = tree.kind(declarator) {
                        for ident in pattern_identifiers(tree, *id) {
                            if let Js::Identifier { name, .. } = tree.kind(ident) {
                                found.push(name.clone());
                            }
                        }
                    }
                }
                found
            }
            Js::FunctionDeclaration { id: Some(id), .. } => {
                if model.annex_b_var_home_of(tree, node).is_none() {
                    continue;
                }
                if model.file_kind().may_be_an_es_module() {
                    if model.annex_b_copy_observed(tree, node) {
                        return None;
                    }
                    continue;
                }
                match tree.kind(*id) {
                    Js::Identifier { name, .. } => vec![name.clone()],
                    _ => continue,
                }
            }
            _ => continue,
        };
        for name in found {
            if seen.insert(name.clone()) {
                names.push(name);
            }
        }
    }
    Some(names)
}

/// `_STATEMENT_LISTS`.
fn is_statement_list(kind: &Js) -> bool {
    matches!(kind, Js::Script { .. } | Js::BlockStatement { .. } | Js::SwitchCase { .. })
}

/// `_MODULE_DECLARATIONS`.
fn is_module_declaration(kind: &Js) -> bool {
    matches!(
        kind,
        Js::ImportDeclaration { .. } | Js::ExportNamedDeclaration { .. } | Js::ExportDefaultDeclaration { .. } | Js::ExportAllDeclaration { .. }
    )
}

/// `_stays_where_it_never_runs`.
fn stays_where_it_never_runs(tree: &JsTree, stmt: NodeId) -> bool {
    if is_scoped_to_the_block_holding_it(tree, Some(stmt)) || is_module_declaration(tree.kind(stmt)) {
        return true;
    }
    match tree.kind(stmt) {
        Js::VariableDeclaration { kind: VarKind::Var, declarations } => {
            declarations.iter().all(|&d| matches!(tree.kind(d), Js::VariableDeclarator { init: None, .. }))
        }
        _ => false,
    }
}

/// `_Removal`: the statements of one list that never run and go, and the names a `var` written
/// where the first of them stood declares.
#[derive(Clone, Debug)]
pub struct Removal {
    pub gone: HashSet<NodeId>,
    pub still_declared: Vec<String>,
}

/// The statements of a list the reference reads off `holder.body`.
fn statements_of(tree: &JsTree, holder: NodeId) -> Vec<NodeId> {
    match tree.kind(holder) {
        Js::Script { body, .. } | Js::BlockStatement { body, .. } | Js::SwitchCase { body, .. } => body.clone(),
        _ => Vec::new(),
    }
}

/// `_statements_that_never_run`.
fn statements_that_never_run(tree: &mut JsTree, body: &[NodeId], cache: &Shared<ModelCache>) -> Option<Removal> {
    if !tree.enter(1) {
        return None;
    }
    let result = (|| {
        let candidates: Vec<NodeId> = body.iter().copied().filter(|&s| !stays_where_it_never_runs(tree, s)).collect();
        let dominance = cached(tree, cache, |c, tree| c.dominance(tree))?;
        let never = dominance.never_running(tree, &candidates);
        let shared = cached(tree, cache, |c, tree| c.model(tree))?;
        let model = shared.borrow();
        let mut gone: HashSet<NodeId> = HashSet::new();
        let mut names: Vec<String> = Vec::new();
        for stmt in never {
            let Some(declared) = the_names_a_dropped_branch_still_declares(tree, Some(stmt), &model) else { continue };
            gone.insert(stmt);
            for name in declared {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        if gone.is_empty() {
            return None;
        }
        Some(Removal { gone, still_declared: names })
    })();
    tree.leave(1);
    result
}

/// `_Decision`.
#[derive(Clone, Debug)]
pub struct Decision {
    pub test_is_truthy: bool,
    pub test_may_go: bool,
    pub still_declared: Vec<String>,
}

/// `_ListPlan`.
#[derive(Clone, Debug)]
pub struct ListPlan {
    pub holder: NodeId,
    pub version: u64,
    pub removal: Option<Removal>,
    pub decisions: HashMap<NodeId, Decision>,
}

/// `JsDeadCodeElimination`: remove unreachable code guarded by constant conditions, and
/// statements that never run.
#[derive(Default)]
pub struct JsDeadCodeElimination {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<ListPlan>,
}

impl JsDeadCodeElimination {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_pruned`.
    fn pruned(tree: &mut JsTree, stmt: NodeId, decision: Option<&Decision>) -> Option<Vec<NodeId>> {
        let decision = decision?;
        let Js::IfStatement { test, consequent, alternate } = tree.kind(stmt).clone() else { return None };
        let taken = if decision.test_is_truthy { consequent } else { alternate };
        let mut result = Self::unwrap_branch(tree, taken);
        if !decision.still_declared.is_empty() {
            let declaration = var_declaration(tree, &decision.still_declared);
            result.insert(0, declaration);
        }
        if !decision.test_may_go {
            let statement = tree.add(Js::ExpressionStatement { expression: test, directive: false });
            result.insert(0, statement);
        }
        Some(result)
    }

    /// `_decide`.
    fn decide(tree: &mut JsTree, stmt: NodeId, cache: &Shared<ModelCache>) -> Option<Decision> {
        if !tree.enter(1) {
            return None;
        }
        let result = (|| {
            let Js::IfStatement { test, consequent, alternate } = tree.kind(stmt).clone() else { return None };
            let test = test?;
            let truthy = is_truthy(tree, test, cache)?;
            if tree.failed() {
                return None;
            }
            let dropped = if truthy { alternate } else { consequent };
            let declared = {
                let shared = cached(tree, cache, |c, tree| c.model(tree))?;
                let model = shared.borrow();
                the_names_a_dropped_branch_still_declares(tree, dropped, &model)?
            };
            let may_go = Self::test_is_side_effect_free(tree, test, cache);
            Some(Decision { test_is_truthy: truthy, test_may_go: may_go, still_declared: declared })
        })();
        tree.leave(1);
        result
    }

    /// `_test_is_side_effect_free`.
    fn test_is_side_effect_free(tree: &mut JsTree, test: NodeId, cache: &Shared<ModelCache>) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let answer = match cached(tree, cache, |c, tree| c.effects(tree)) {
            Some(effects) => {
                let mut established = |tree: &mut JsTree, node: NodeId| read_established(tree, cache, node);
                effects.is_side_effect_free(tree, test, None, None, None, false, true, Some(&mut established), false)
            }
            None => false,
        };
        tree.leave(1);
        answer
    }

    /// `_unwrap_branch`.
    fn unwrap_branch(tree: &mut JsTree, branch: Option<NodeId>) -> Vec<NodeId> {
        let Some(branch) = branch else { return Vec::new() };
        if let Js::BlockStatement { body, .. } = tree.kind(branch) {
            if body.iter().any(|&s| is_scoped_to_the_block_holding_it(tree, Some(s))) {
                return vec![branch];
            }
            return body.clone();
        }
        if is_scoped_to_the_block_holding_it(tree, Some(branch)) {
            return vec![tree.add(Js::BlockStatement { body: vec![branch], terminated: true })];
        }
        vec![branch]
    }
}

/// `cache.read_established` as the callback the effect model asks; an error of the cache is
/// noted on the tree, where the reference raises it.
pub(crate) fn read_established(tree: &mut JsTree, cache: &Shared<ModelCache>, node: NodeId) -> bool {
    match cache.with(|c| c.read_established(tree, node)) {
        Ok(answer) => answer,
        Err(error) => {
            tree.fail_with(error);
            false
        }
    }
}

/// `cache.call_established` as the callback the effect model asks.
pub(crate) fn call_established(tree: &mut JsTree, cache: &Shared<ModelCache>, call: NodeId) -> bool {
    match cache.with(|c| c.call_established(tree, call)) {
        Ok(answer) => answer,
        Err(error) => {
            tree.fail_with(error);
            false
        }
    }
}

impl Transformer<Js> for JsDeadCodeElimination {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl BatchedTransformer for JsDeadCodeElimination {}

impl PlanBatch<ListPlan> for JsDeadCodeElimination {
    fn plan_state(&mut self) -> &mut PlanState<ListPlan> {
        &mut self.plans
    }

    fn submit(&mut self, plan: ListPlan) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`: make the edits of `plan` where the tree still holds its list.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: ListPlan) {
        let holder = plan.holder;
        if !tree.attached_since(holder, plan.version, None) {
            return;
        }
        let mut result: Vec<NodeId> = Vec::new();
        let mut changed = false;
        let mut declared = false;
        for stmt in statements_of(tree, holder) {
            if let Some(removal) = &plan.removal {
                if removal.gone.contains(&stmt) {
                    if !declared && !removal.still_declared.is_empty() {
                        declared = true;
                        result.push(var_declaration(tree, &removal.still_declared));
                    }
                    changed = true;
                    continue;
                }
            }
            match Self::pruned(tree, stmt, plan.decisions.get(&stmt)) {
                Some(replacement) => {
                    result.extend(replacement);
                    changed = true;
                }
                None => result.push(stmt),
            }
        }
        if changed {
            let body = keeping_directives(tree, holder, result);
            tree.set_body(holder, body);
            self.mark_changed(tree);
        }
    }
}

/// `nested_stops`: `(*FUNCTION_NODES, JsStaticBlock)`.
fn function_or_static_block(kind: &Js) -> bool {
    kind.is_function() || matches!(kind, Js::StaticBlock { .. })
}

impl UnitTransformer<Js> for JsDeadCodeElimination {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn reach(&self) -> Reach {
        Reach::NESTED
    }

    fn nested_stops(&self) -> Option<fn(&Js) -> bool> {
        Some(function_or_static_block)
    }

    fn pass_name(&self) -> &'static str {
        "JsDeadCodeElimination"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        batched_look_at_each(self, tree, program, due);
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    /// `look`: decide about the program's list of top-level statements where `unit` is the
    /// program, and about every block and `switch` case of the code of `unit` otherwise, the
    /// lists inside another first.
    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if matches!(tree.kind(program), Js::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, program);
            let version = tree.tree_version(program);
            let spares_the_completion = unit == program && preserves_script_return(options_of(&self.state));
            let holders: Vec<NodeId> = self.code_of(tree, unit).into_iter().filter(|&n| is_statement_list(tree.kind(n))).collect();
            for &holder in holders.iter().rev() {
                if tree.failed() {
                    break;
                }
                let body = statements_of(tree, holder);
                let removal = statements_that_never_run(tree, &body, &cache);
                let mut decisions: HashMap<NodeId, Decision> = HashMap::new();
                for &stmt in &body {
                    if !matches!(tree.kind(stmt), Js::IfStatement { .. }) {
                        continue;
                    }
                    if spares_the_completion && reaches_script_completion(tree, stmt, program) {
                        continue;
                    }
                    if let Some(decision) = Self::decide(tree, stmt, &cache) {
                        decisions.insert(stmt, decision);
                    }
                }
                if tree.failed() {
                    break;
                }
                if removal.is_some() || !decisions.is_empty() {
                    self.submit(ListPlan { holder, version, removal, decisions });
                }
            }
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<ListPlan> for JsDeadCodeElimination {}

impl JsUnitTransformer for JsDeadCodeElimination {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn deadcode_vectors() {
        crate::scripts::js::deobfuscation::unused::tests::replay("deadcode");
    }
}
