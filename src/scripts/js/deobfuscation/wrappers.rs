//! A port of `refinery.lib.scripts.js.deobfuscation.wrappers`.
//!
//! Inline trivial function call wrappers. A call wrapper is a small function whose only purpose is
//! to forward a call to another function after rearranging or arithmetically transforming its
//! arguments. The transformer detects these wrappers and substitutes each call site with the
//! inlined return expression.

use std::collections::{HashMap, HashSet};

use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::base::modelcache::Shared;
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::model::{is_direct_eval_call, is_use_position};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    apply_replacement, arguments_substitutable, batched_look_at_each, batched_looking, batched_submit, cached,
    expression_a_call_answers, is_closed_expression, is_literal, is_simple_expression, names_used_under_a_nested_scope,
    spelled_for_the_position, substitute_params, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState,
    Replacement,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{Js, JsTree};

/// `_WrapperInfo`: a detected call wrapper function. `multi_use` holds the parameters read more
/// than once by the return expression, `deferred` those read inside a function nested in it, and
/// `unused` those it never reads.
#[derive(Clone, Debug)]
pub struct WrapperInfo {
    pub node: NodeId,
    pub name: String,
    pub param_names: Vec<String>,
    pub return_expression: NodeId,
    pub multi_use: HashSet<String>,
    pub deferred: HashSet<String>,
    pub unused: HashSet<String>,
}

fn identifier_name(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    node.and_then(|n| tree.kind(n).identifier_name().map(str::to_string))
}

/// `_detect_wrapper`: whether the function declaration `node` is a trivial wrapper, a call
/// wrapper (parameters, a single return of a call closed over them) or a constant function (no
/// parameters, a single return of a closed expression).
pub fn detect_wrapper(tree: &mut JsTree, node: NodeId) -> Option<WrapperInfo> {
    let Js::FunctionDeclaration { id, .. } = tree.kind(node) else { return None };
    let name = identifier_name(tree, *id)?;
    let answered = expression_a_call_answers(tree, node)?;
    let expr = answered.sole_expression()?;
    let param_names = answered.param_names;
    if is_direct_eval_call(tree, expr) {
        return None;
    }
    if !param_names.is_empty() {
        let Js::CallExpression { callee, arguments, .. } = tree.kind(expr) else { return None };
        let callee_name = identifier_name(tree, *callee)?;
        if !matches!(callee.map(|c| tree.kind(c)), Some(Js::Identifier { .. })) {
            return None;
        }
        let arguments = arguments.clone();
        let mut allowed: HashSet<String> = param_names.iter().cloned().collect();
        allowed.insert(callee_name);
        for argument in arguments {
            if !is_closed_expression(tree, argument, &allowed) {
                return None;
            }
        }
    } else if !is_closed_expression(tree, expr, &HashSet::new()) {
        return None;
    }
    let mut uses: HashMap<String, usize> = HashMap::new();
    for n in tree.walk(expr) {
        if let Js::Identifier { name, .. } = tree.kind(n) {
            if is_use_position(tree, n) {
                *uses.entry(name.clone()).or_default() += 1;
            }
        }
    }
    let count = |name: &String| uses.get(name).copied().unwrap_or(0);
    let multi_use = param_names.iter().filter(|n| count(n) > 1).cloned().collect();
    let nested = names_used_under_a_nested_scope(tree, expr);
    let deferred = param_names.iter().filter(|n| nested.contains(*n)).cloned().collect();
    let unused = param_names.iter().filter(|n| count(n) == 0).cloned().collect();
    Some(WrapperInfo { node, name, param_names, return_expression: expr, multi_use, deferred, unused })
}

/// `JsCallWrapperInliner`: detect trivial call wrapper functions and inline them at every call site
/// the wrapper's value has reached.
#[derive(Default)]
pub struct JsCallWrapperInliner {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Replacement>,
}

impl JsCallWrapperInliner {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_inlined`: the expression `call` is replaced by, or `None` where the call is left.
    fn inlined(&mut self, tree: &mut JsTree, call: NodeId, cache: &Shared<ModelCache>, shared: &SharedModel, judged: &mut Judged) -> Option<NodeId> {
        let Js::CallExpression { callee: Some(callee), arguments, .. } = tree.kind(call) else { return None };
        let callee = *callee;
        let arguments = arguments.clone();
        if !matches!(tree.kind(callee), Js::Identifier { .. }) {
            return None;
        }
        let (binding, target) = {
            let model = shared.borrow();
            let binding = model.resolve(tree, callee)?;
            let target = model.singular_value(tree, Some(binding))?;
            (binding, target)
        };
        if !matches!(tree.kind(target), Js::FunctionDeclaration { .. }) {
            return None;
        }
        let info = judged.wrapper(tree, target, shared)?;
        if judged.forwards_to_itself(tree, &info, cache, shared) {
            return None;
        }
        let replaceable = shared.borrow().replaceable_by_an_opaque_global_write(tree, binding);
        if replaceable && !cached(tree, cache, |c, tree| c.builtins_intact_at(tree, callee))? {
            return None;
        }
        let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
        let dominance = cached(tree, cache, |c, tree| c.dominance(tree))?;
        if !dominance.callee_established_before(tree, call) {
            return None;
        }
        if !arguments_substitutable(tree, &arguments, &info.param_names) {
            return None;
        }
        for &a in &arguments {
            if !effects.is_side_effect_free(tree, a, None, None, None, false, false, None, false) {
                return None;
            }
            if tree.failed() {
                return None;
            }
        }
        for (name, &argument) in info.param_names.iter().zip(arguments.iter()) {
            if !info.unused.contains(name) {
                continue;
            }
            let mut established = |tree: &mut JsTree, node: NodeId| {
                cache.with(|c| c.read_established(tree, node)).unwrap_or_else(|error| {
                    tree.fail_with(error);
                    false
                })
            };
            if !effects.is_side_effect_free(tree, argument, None, None, None, false, true, Some(&mut established), false) {
                return None;
            }
        }
        if tree.failed() {
            return None;
        }
        for (name, &argument) in info.param_names.iter().zip(arguments.iter()) {
            if info.multi_use.contains(name) && !is_simple_expression(tree, argument) {
                return None;
            }
        }
        for (name, &argument) in info.param_names.iter().zip(arguments.iter()) {
            if info.deferred.contains(name) && !is_literal(tree, argument) {
                return None;
            }
        }
        let reaches = {
            let model = shared.borrow();
            model.reading_the_code_below(tree, target, || Self::forwarded_callee_reaches(tree, &model, &info, call))
        };
        if !reaches {
            return None;
        }
        shared.borrow().noting_the_code_below(tree, target);
        Some(self.copy_forwarded_by(tree, &info, call, &arguments, cache, shared))
    }

    /// `_copy_forwarded_by`: a copy of the expression the wrapper returns, with the arguments of
    /// `call` in place of its parameters, as it is written where `call` stands.
    fn copy_forwarded_by(&mut self, tree: &mut JsTree, info: &WrapperInfo, call: NodeId, arguments: &[NodeId], cache: &Shared<ModelCache>, shared: &SharedModel) -> NodeId {
        let params: Vec<NodeId> = tree.kind(info.node).function_params().unwrap_or(&[]).to_vec();
        let model = shared.clone();
        let mut in_a_with_body = |tree: &JsTree, node: NodeId| model.borrow().stands_in_a_with_body(tree, node);
        let copy = substitute_params(tree, info.return_expression, &params, arguments, &mut self.state, Some(cache), &mut in_a_with_body);
        spelled_for_the_position(tree, call, copy, &mut in_a_with_body)
    }

    /// `_forwarded_callee_reaches`: whether the free name the wrapper's return expression calls
    /// resolves, from `call`'s scope, to the same binding it reads at the wrapper.
    fn forwarded_callee_reaches(tree: &JsTree, model: &crate::scripts::js::analysis::model::SemanticModel, info: &WrapperInfo, call: NodeId) -> bool {
        let Js::CallExpression { callee, .. } = tree.kind(info.return_expression) else { return true };
        let Some(callee) = *callee else { return true };
        let Js::Identifier { name, .. } = tree.kind(callee) else { return true };
        if info.param_names.iter().any(|p| p == name) {
            return true;
        }
        model.looked_up_from(tree, name, model.scope_of(call)) == model.resolve(tree, callee)
    }
}

/// `_Judged`: the functions one look judged by their code: which are wrappers, and which of those
/// forward to themselves through a chain of wrappers.
#[derive(Default)]
pub struct Judged {
    wrappers: HashMap<NodeId, Option<WrapperInfo>>,
    cycles: HashMap<NodeId, bool>,
}

impl Judged {
    /// `wrapper`: the wrapper `function` is, read off its code.
    pub fn wrapper(&mut self, tree: &mut JsTree, function: NodeId, shared: &SharedModel) -> Option<WrapperInfo> {
        if let Some(known) = self.wrappers.get(&function) {
            return known.clone();
        }
        shared.borrow().noting_the_code_below(tree, function);
        let info = detect_wrapper(tree, function);
        self.wrappers.insert(function, info.clone());
        info
    }

    /// `forwards_to_itself`: whether the wrapper `info` describes lies on a cycle of
    /// wrapper-to-wrapper forwarding.
    pub fn forwards_to_itself(&mut self, tree: &mut JsTree, info: &WrapperInfo, cache: &Shared<ModelCache>, shared: &SharedModel) -> bool {
        let start = info.node;
        if let Some(&known) = self.cycles.get(&start) {
            return known;
        }
        let mut seen: HashSet<NodeId> = HashSet::new();
        let mut cursor: Option<WrapperInfo> = Some(info.clone());
        let mut cycle = false;
        while let Some(current) = cursor {
            let expr = current.return_expression;
            if !matches!(tree.kind(expr), Js::CallExpression { .. }) {
                break;
            }
            // `cache.effects` is read before the code is noted, as the partial is built first.
            let Some(effects) = cached(tree, cache, |c, tree| c.effects(tree)) else { break };
            shared.borrow().noting_the_code_below(tree, current.node);
            let target = effects.static_callee(tree, expr);
            if target == Some(start) {
                cycle = true;
                break;
            }
            let Some(target) = target else { break };
            if !matches!(tree.kind(target), Js::FunctionDeclaration { .. }) || seen.contains(&target) {
                break;
            }
            seen.insert(target);
            cursor = self.wrapper(tree, target, shared);
        }
        self.cycles.insert(start, cycle);
        cycle
    }
}

impl Transformer<Js> for JsCallWrapperInliner {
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

impl BatchedTransformer for JsCallWrapperInliner {}

impl PlanBatch<Replacement> for JsCallWrapperInliner {
    fn plan_state(&mut self) -> &mut PlanState<Replacement> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Replacement) {
        batched_submit(self, plan);
    }

    fn apply_plan(&mut self, tree: &mut JsTree, plan: Replacement) {
        apply_replacement(self, tree, plan);
    }
}

impl UnitTransformer<Js> for JsCallWrapperInliner {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn pass_name(&self) -> &'static str {
        "JsCallWrapperInliner"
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

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        if !tree.enter(1) {
            return;
        }
        let cache = model_cache(&mut self.state, tree, program);
        let mut judged = Judged::default();
        for node in self.code_of(tree, unit) {
            if tree.failed() {
                break;
            }
            if !matches!(tree.kind(node), Js::CallExpression { .. }) {
                continue;
            }
            let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { break };
            if let Some(replacement) = self.inlined(tree, node, &cache, &shared, &mut judged) {
                shared.borrow().noting_the_code_below(tree, unit);
                self.submit(Replacement { node, replacement });
            }
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Replacement> for JsCallWrapperInliner {}

impl JsUnitTransformer for JsCallWrapperInliner {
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
    fn wrappers_vectors() {
        crate::scripts::js::deobfuscation::objectfold::tests::replay_pass("JsCallWrapperInliner");
    }
}
