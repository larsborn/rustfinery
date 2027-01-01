//! A port of `refinery.lib.scripts.js.deobfuscation.unshuffle`: resolve statically-evaluable
//! array rotation calls `fn([...elements...], shift)`, where `fn` rotates the array left by
//! `shift` positions with `arr.push(arr.shift())`, by the unrotated array literal.

use num_bigint::BigInt;

use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::flatfunctions::Models;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, fail_on, is_literal, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{wraps_return, Js, JsTree};
use crate::scripts::js::numbers::exact_integer;

/// `_is_push_shift_rotation`.
fn is_push_shift_rotation(tree: &JsTree, func: NodeId) -> bool {
    if wraps_return(tree, func) {
        return false;
    }
    let params = tree.kind(func).function_params().unwrap_or(&[]);
    if params.len() != 2 {
        return false;
    }
    let (Js::Identifier { name: arr_param, .. }, Js::Identifier { name: shift_param, .. }) = (tree.kind(params[0]), tree.kind(params[1])) else {
        return false;
    };
    let Some(body) = tree.kind(func).function_body() else { return false };
    let Js::BlockStatement { body: statements, .. } = tree.kind(body) else { return false };
    let mut has_for_loop = false;
    let mut has_return = false;
    for &stmt in statements {
        if matches!(tree.kind(stmt), Js::ForStatement { .. }) && is_rotation_loop(tree, stmt, arr_param, shift_param) {
            has_for_loop = true;
        }
        if let Js::ReturnStatement { argument: Some(argument) } = tree.kind(stmt) {
            if matches!(tree.kind(*argument), Js::Identifier { name, .. } if name == arr_param) {
                has_return = true;
            }
        }
    }
    has_for_loop && has_return
}

/// `_is_rotation_loop`.
fn is_rotation_loop(tree: &JsTree, node: NodeId, arr_param: &str, shift_param: &str) -> bool {
    let Js::ForStatement { init: Some(init), test: Some(test), update: Some(update), body: Some(body) } = *tree.kind(node) else { return false };
    let Some(loop_var) = extract_loop_init_var(tree, init) else { return false };
    is_loop_test(tree, test, &loop_var, shift_param) && is_increment(tree, update, &loop_var) && body_is_push_shift(tree, body, arr_param)
}

fn is_zero(tree: &JsTree, node: Option<NodeId>) -> bool {
    matches!(node.map(|n| tree.kind(n)), Some(Js::NumericLiteral { value, .. }) if *value == 0.0)
}

/// `_extract_loop_init_var`.
fn extract_loop_init_var(tree: &JsTree, init: NodeId) -> Option<String> {
    match tree.kind(init) {
        Js::VariableDeclaration { declarations, .. } => {
            if declarations.len() != 1 {
                return None;
            }
            let Js::VariableDeclarator { id: Some(id), init } = *tree.kind(declarations[0]) else { return None };
            let name = tree.kind(id).identifier_name()?;
            is_zero(tree, init).then(|| name.to_string())
        }
        Js::AssignmentExpression { left: Some(left), operator, right } => {
            let name = tree.kind(*left).identifier_name()?;
            (operator == "=" && is_zero(tree, *right)).then(|| name.to_string())
        }
        _ => None,
    }
}

/// `_is_loop_test`.
fn is_loop_test(tree: &JsTree, test: NodeId, loop_var: &str, shift_param: &str) -> bool {
    let Js::BinaryExpression { left, operator, right } = tree.kind(test) else { return false };
    operator == "<"
        && matches!(left.map(|n| tree.kind(n)), Some(Js::Identifier { name, .. }) if name == loop_var)
        && matches!(right.map(|n| tree.kind(n)), Some(Js::Identifier { name, .. }) if name == shift_param)
}

/// `_is_increment`.
fn is_increment(tree: &JsTree, update: NodeId, loop_var: &str) -> bool {
    matches!(tree.kind(update), Js::UpdateExpression { operator, argument: Some(argument), .. }
        if operator == "++" && matches!(tree.kind(*argument), Js::Identifier { name, .. } if name == loop_var))
}

/// `_body_is_push_shift`.
fn body_is_push_shift(tree: &JsTree, body: NodeId, arr_param: &str) -> bool {
    let stmts = match tree.kind(body) {
        Js::BlockStatement { body, .. } => body.clone(),
        _ => vec![body],
    };
    for stmt in stmts {
        let target = match tree.kind(stmt) {
            Js::ExpressionStatement { expression, .. } => *expression,
            _ => Some(stmt),
        };
        if calls_method_of(tree, target, arr_param, "push") {
            if let Some(Js::CallExpression { arguments, .. }) = target.map(|t| tree.kind(t)) {
                if arguments.len() == 1 && calls_method_of(tree, Some(arguments[0]), arr_param, "shift") {
                    return true;
                }
            }
        }
    }
    false
}

/// `_calls_method_of`.
fn calls_method_of(tree: &JsTree, node: Option<NodeId>, name: &str, method: &str) -> bool {
    let Some(Js::CallExpression { callee: Some(callee), .. }) = node.map(|n| tree.kind(n)) else { return false };
    let Js::MemberExpression { object: Some(object), property: Some(property), computed: false, .. } = *tree.kind(*callee) else { return false };
    matches!(tree.kind(property), Js::Identifier { name: p, .. } if p == method) && matches!(tree.kind(object), Js::Identifier { name: o, .. } if o == name)
}

/// `_is_all_literal_array`.
fn is_all_literal_array(tree: &JsTree, elements: &[Option<NodeId>]) -> bool {
    elements.len() >= 10 && elements.iter().all(|e| matches!(e, Some(e) if is_literal(tree, *e)))
}

/// `_rotated_array`: the array literal `call` hands a rotation and the positions it rotates it by.
fn rotated_array(tree: &JsTree, call: NodeId) -> Option<(NodeId, usize)> {
    let Js::CallExpression { arguments, .. } = tree.kind(call) else { return None };
    if arguments.len() != 2 {
        return None;
    }
    let (array, shift_arg) = (arguments[0], arguments[1]);
    let Js::ArrayExpression { elements, .. } = tree.kind(array) else { return None };
    let Js::NumericLiteral { value, .. } = *tree.kind(shift_arg) else { return None };
    let shift = exact_integer(value)?;
    if shift <= BigInt::from(0) || shift >= BigInt::from(elements.len()) {
        return None;
    }
    if !is_all_literal_array(tree, elements) {
        return None;
    }
    Some((array, shift.try_into().ok()?))
}

/// `_Unrotation`.
#[derive(Clone, Debug)]
pub struct Unrotation {
    pub call: NodeId,
    pub array: NodeId,
    pub shift: usize,
}

/// `_rotates_when_called`.
fn rotates_when_called(tree: &mut JsTree, models: &Models, call: NodeId) -> bool {
    let effects = models.cache.with(|c| c.effects(tree));
    let Some(effects) = fail_on(tree, effects) else { return false };
    let Some(dominance) = models.dominance(tree) else { return false };
    dominance.callee_established_before(tree, call) && !["push", "shift"].iter().any(|key| effects.global_key_written("Array", key))
}

/// `JsArrayUnshuffle`.
#[derive(Default)]
pub struct JsArrayUnshuffle {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Unrotation>,
}

impl Transformer<Js> for JsArrayUnshuffle {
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

impl BatchedTransformer for JsArrayUnshuffle {}

impl PlanBatch<Unrotation> for JsArrayUnshuffle {
    fn plan_state(&mut self) -> &mut PlanState<Unrotation> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Unrotation) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`: replace the call by the array it hands the rotation, unrotated.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: Unrotation) {
        let elements = match tree.kind(plan.array) {
            Js::ArrayExpression { elements, .. } => elements.clone(),
            _ => return,
        };
        let shift = plan.shift.min(elements.len());
        let mut unrotated = elements[shift..].to_vec();
        unrotated.extend_from_slice(&elements[..shift]);
        let replacement = tree.add(Js::ArrayExpression { elements: unrotated, terminated: true });
        if tree.replace_in_parent(plan.call, replacement) {
            self.mark_changed(tree);
        }
    }
}

impl UnitTransformer<Js> for JsArrayUnshuffle {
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
        "JsArrayUnshuffle"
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
        if !tree.enter(1) {
            return;
        }
        if matches!(tree.kind(program), Js::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, program);
            if let Some(models) = Models::new(tree, cache) {
                for call in self.code_of(tree, unit) {
                    if tree.failed() {
                        break;
                    }
                    let Js::CallExpression { callee: Some(callee), .. } = *tree.kind(call) else { continue };
                    if !matches!(tree.kind(callee), Js::Identifier { .. }) {
                        continue;
                    }
                    let Some((array, shift)) = rotated_array(tree, call) else { continue };
                    let effects = models.cache.with(|c| c.effects(tree));
                    let Some(effects) = fail_on(tree, effects) else { break };
                    let target = {
                        let model = models.model.borrow();
                        let resolved = model.resolve(tree, callee);
                        drop(model);
                        effects.function_of(tree, resolved)
                    };
                    let Some(target) = target.filter(|&t| matches!(tree.kind(t), Js::FunctionDeclaration { .. })) else { continue };
                    let rotation = {
                        let model = models.model.borrow();
                        let t: &JsTree = tree;
                        model.reading_the_code_below(t, target, || is_push_shift_rotation(t, target))
                    };
                    if !rotation {
                        continue;
                    }
                    models.model.borrow().noting_the_whole_program();
                    if rotates_when_called(tree, &models, call) {
                        self.submit(Unrotation { call, array, shift });
                    }
                }
            }
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Unrotation> for JsArrayUnshuffle {}

impl JsUnitTransformer for JsArrayUnshuffle {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}
