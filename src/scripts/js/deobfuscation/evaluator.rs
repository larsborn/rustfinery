//! A port of `refinery.lib.scripts.js.deobfuscation.evaluator`: evaluate pure JavaScript functions
//! called with constant arguments and replace call sites with computed results.

use std::collections::HashSet;
use std::rc::Rc;

use indexmap::IndexSet;

use crate::error::Error;
use crate::scripts::base::tree::Kind;
use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::model::{pattern_identifiers, BindingId, JsModel, SemanticModel};
use crate::scripts::js::analysis::reads::{apart, KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::admission::{is_evaluable, CallAdmission};
use crate::scripts::js::deobfuscation::helpers::{
    binding_has_references, extract_literal_value, fail_on, folded_literal, pinned_renewal_pending, remove_declarator, substitute_params,
    value_to_node, PinnedState, PinnedTransformer, PinnedUnitTransformer,
};
use crate::scripts::js::deobfuscation::interpreter::{JsInterpreter, Stop};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{stands_in_a_with_body, strip_parens, Js, JsTree};
use crate::scripts::js::values::Value;

/// `JsFunctionEvaluator`: evaluate pure JavaScript functions called with constant arguments,
/// replacing call sites with computed results. Handles named function calls and IIFEs.
#[derive(Default)]
pub struct JsFunctionEvaluator {
    state: TransformerState,
    units: UnitState<Js>,
    pinned: PinnedState,
    admission: Option<Rc<CallAdmission>>,
    called: IndexSet<NodeId>,
}

/// An exception of the interpreter the reference lets propagate out of the pass.
fn propagate(tree: &mut JsTree, stop: Stop) {
    match stop {
        Stop::Failed => {}
        Stop::Interpreter => tree.fail_with(Error::Value("InterpreterError".to_string())),
        Stop::Irreducible(_) => tree.fail_with(Error::Value("IrreducibleExpression".to_string())),
        Stop::Throw(_) => tree.fail_with(Error::Value("_ThrowSignal".to_string())),
    }
}

impl JsFunctionEvaluator {
    /// `_walk_of`: the nodes of the code of `unit` in the order of the source, each before the
    /// nodes below it, and the root of each unit nested in it where the walk reaches it, but no
    /// node below such a root.
    fn walk_of(&self, tree: &JsTree, unit: NodeId) -> Vec<NodeId> {
        if tree.kind(unit).is_program() {
            return self.code_of(tree, unit);
        }
        let rule = self.units();
        tree.walk_in_order_up_to(unit, &mut |tree, node| (rule.nested_kind)(tree.kind(node)) && (rule.is_unit)(tree, node))
    }

    /// `_count_the_calls_in`.
    fn count_the_calls_in(&mut self, tree: &mut JsTree, node: NodeId, admission: &CallAdmission) {
        for callee in admitted_in(tree, node, admission) {
            self.called.insert(callee);
        }
    }

    /// `_try_method_chain`.
    fn try_method_chain(&mut self, tree: &mut JsTree, node: NodeId, admission: &CallAdmission) -> Option<NodeId> {
        let (known, result) = admission.method_chain_value(tree, node);
        if known {
            folded_literal(tree, &result)
        } else {
            None
        }
    }

    /// `_try_named_call`.
    fn try_named_call(&mut self, tree: &mut JsTree, node: NodeId, admission: &CallAdmission) -> Option<NodeId> {
        let func = admission.callee(tree, node)?;
        self.called.insert(func);
        let arguments = call_arguments(tree, node);
        admission
            .with_interpreter_at(tree, node, |tree, interpreter| {
                let args = extract_constant_args(tree, &arguments, interpreter)?;
                self.evaluated(tree, node, func, &args, interpreter, &admission.effects, true)
            })
            .flatten()
    }

    /// `_try_iife`.
    fn try_iife(&mut self, tree: &mut JsTree, node: NodeId, func: NodeId, admission: &CallAdmission) -> Option<NodeId> {
        let effects = &admission.effects;
        if !effects.summary_of(func).is_literal_replaceable() {
            return None;
        }
        let evaluable = {
            let model = effects.model();
            model.noting_the_code_below(tree, func);
            let known = admission.known_names(tree, model.scope_of(node), func);
            is_evaluable(tree, func, &known, &model)
        };
        if !evaluable {
            return None;
        }
        let arguments = call_arguments(tree, node);
        admission
            .with_interpreter_at(tree, node, |tree, interpreter| {
                let args = extract_constant_args(tree, &arguments, interpreter)?;
                self.evaluated(tree, node, func, &args, interpreter, &admission.effects, false)
            })
            .flatten()
    }

    /// `_evaluated`: run the interpreter on `func` with `args`, and give what replaces `node`.
    #[allow(clippy::too_many_arguments)]
    fn evaluated(
        &mut self,
        tree: &mut JsTree,
        node: NodeId,
        func: NodeId,
        args: &[Value],
        interpreter: &mut JsInterpreter<'_>,
        effects: &EffectModel,
        gate_unresolved: bool,
    ) -> Option<NodeId> {
        match interpreter.execute(tree, func, args) {
            Ok(result) => folded_literal(tree, &result),
            Err(Stop::Irreducible(irreducible)) => {
                effects.model().noting_the_code_below(tree, func);
                self.spliced(tree, irreducible, node, func, args, effects, gate_unresolved)
            }
            Err(Stop::Interpreter) => None,
            Err(stop) => {
                propagate(tree, stop);
                None
            }
        }
    }

    /// `_spliced`.
    #[allow(clippy::too_many_arguments)]
    fn spliced(
        &mut self,
        tree: &mut JsTree,
        irreducible: NodeId,
        node: NodeId,
        func: NodeId,
        args: &[Value],
        effects: &EffectModel,
        gate_unresolved: bool,
    ) -> Option<NodeId> {
        if gate_unresolved && is_unresolved_call(tree, irreducible) {
            return None;
        }
        if !effects.summary_of(func).is_expression_replaceable() {
            return None;
        }
        if self.substitution_would_break(tree, irreducible, func, node) {
            return None;
        }
        substitute_params_in_clone(tree, irreducible, func, args, &mut self.state)
    }

    /// `_substitution_would_break`.
    fn substitution_would_break(&mut self, tree: &mut JsTree, node: NodeId, func: NodeId, call_site: NodeId) -> bool {
        let Some(held) = self.held_models(tree) else { return true };
        let model = held.with(|c| c.model(tree));
        let Some(model) = fail_on(tree, model) else { return true };
        let model = model.borrow();
        let tree: &JsTree = tree;
        let Some(call_scope) = model.scope_of(call_site) else { return true };
        let mut param_bindings: HashSet<BindingId> = HashSet::new();
        for &param in tree.kind(func).function_params().unwrap_or(&[]) {
            for ident in pattern_identifiers(tree, Some(param)) {
                if let Some(binding) = model.binding_of(tree, ident) {
                    param_bindings.insert(binding);
                }
            }
        }
        for child in tree.walk(node) {
            let Js::Identifier { name, .. } = tree.kind(child) else { continue };
            if !model.is_reference(tree, child) {
                continue;
            }
            let Some(binding) = model.resolve(tree, child) else {
                if model.read_has_dynamic_effect(tree, child) {
                    return true;
                }
                if model.looked_up_from(tree, name, Some(call_scope)).is_some() {
                    return true;
                }
                continue;
            };
            if !model.arena.introduced_within(model.arena[binding].scope, func) {
                if model.looked_up_from(tree, name, Some(call_scope)) != Some(binding) {
                    return true;
                }
                continue;
            }
            if param_bindings.contains(&binding) {
                if !model.binding_never_reassigned(tree, binding) {
                    return true;
                }
                continue;
            }
            if model.arena[binding].declared_within(tree, &model.arena, node) {
                continue;
            }
            return true;
        }
        false
    }

    /// `_remove_resolved_definitions`: remove, round by round, the functions a call of this run
    /// was admitted for that nothing names any longer.
    fn remove_resolved_definitions(&mut self, tree: &mut JsTree, script: NodeId) {
        let mut removed: HashSet<NodeId> = HashSet::new();
        loop {
            let cache = model_cache(&mut self.state, tree, script);
            let model = cache.with(|c| c.model(tree));
            let Some(model) = fail_on(tree, model) else { return };
            let mut doomed = Vec::new();
            {
                let model = model.borrow();
                let called: Vec<NodeId> = self.called.iter().copied().collect();
                for func in called {
                    if removed.contains(&func) {
                        continue;
                    }
                    if function_name(tree, func).is_none() {
                        continue;
                    }
                    if function_is_removable(tree, &model, func) {
                        doomed.push(func);
                        removed.insert(func);
                    }
                }
            }
            if doomed.is_empty() {
                break;
            }
            let admission = CallAdmission::new(tree, cache, script);
            let Some(admission) = fail_on(tree, admission) else { return };
            for &func in &doomed {
                for callee in admitted_in(tree, func, &admission) {
                    self.called.insert(callee);
                }
            }
            drop(admission);
            for func in doomed {
                remove_function(tree, func);
                self.mark_changed(tree);
            }
            if tree.failed() {
                return;
            }
        }
    }
}

/// The arguments of a call.
fn call_arguments(tree: &JsTree, call: NodeId) -> Vec<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    }
}

/// `_extract_constant_args`: the values of a call's arguments, or `None` when one of them is not
/// known.
fn extract_constant_args(tree: &mut JsTree, arguments: &[NodeId], interpreter: &mut JsInterpreter<'_>) -> Option<Vec<Value>> {
    let mut args = Vec::new();
    for &arg in arguments {
        let mut value = extract_literal_value(tree, arg);
        if value.is_none() && matches!(tree.kind(arg), Js::Identifier { .. }) {
            match interpreter.constant_of(tree, arg) {
                Ok((true, v)) => value = Some(v),
                Ok((false, _)) => {}
                Err(stop) => {
                    propagate(tree, stop);
                    return None;
                }
            }
        }
        args.push(value?);
    }
    Some(args)
}

/// `_is_unresolved_call`.
fn is_unresolved_call(tree: &JsTree, node: NodeId) -> bool {
    tree.walk(node).into_iter().any(|child| matches!(tree.kind(child), Js::CallExpression { .. }))
}

/// `_function_is_removable`.
fn function_is_removable(tree: &JsTree, model: &SemanticModel, func: NodeId) -> bool {
    let Some(names) = model.function_names(tree, func) else { return false };
    let exclude = function_exclude_node(tree, func);
    for binding in names.bindings(&model.arena) {
        if reached_from_outside(tree, model, func, binding) {
            return false;
        }
        if binding_has_references(tree, model, Some(binding), Some(exclude), None) {
            return false;
        }
        if model.seen_without_its_name(tree, binding) {
            return false;
        }
    }
    true
}

/// `_reached_from_outside`.
fn reached_from_outside(tree: &JsTree, model: &SemanticModel, func: NodeId, binding: BindingId) -> bool {
    if matches!(tree.kind(func), Js::FunctionDeclaration { .. }) {
        return model.called_from_outside(tree, binding);
    }
    model.reached_from_outside(tree, binding)
}

/// `_admitted_in`: the functions the calls by name standing in `code` are admitted for.
fn admitted_in(tree: &mut JsTree, code: NodeId, admission: &CallAdmission) -> Vec<NodeId> {
    let mut out = Vec::new();
    for node in tree.walk(code) {
        let Js::CallExpression { callee: Some(callee), .. } = *tree.kind(node) else { continue };
        if !matches!(strip_parens(tree, Some(callee)).map(|c| tree.kind(c)), Some(Js::Identifier { .. })) {
            continue;
        }
        if let Some(function) = admission.callee(tree, node) {
            out.push(function);
        }
    }
    out
}

/// `_function_name`.
fn function_name(tree: &JsTree, func: NodeId) -> Option<String> {
    if let Js::FunctionDeclaration { id, .. } = tree.kind(func) {
        return id.and_then(|id| tree.kind(id).identifier_name().map(str::to_string));
    }
    let declarator = tree.parent(func)?;
    match tree.kind(declarator) {
        Js::VariableDeclarator { id: Some(id), .. } => tree.kind(*id).identifier_name().map(str::to_string),
        _ => None,
    }
}

/// `_function_exclude_node`.
fn function_exclude_node(tree: &JsTree, func: NodeId) -> NodeId {
    if matches!(tree.kind(func), Js::FunctionDeclaration { .. }) {
        return func;
    }
    match tree.parent(func) {
        Some(declarator) if matches!(tree.kind(declarator), Js::VariableDeclarator { .. }) => declarator,
        _ => func,
    }
}

/// `_remove_function`.
fn remove_function(tree: &mut JsTree, func: NodeId) {
    if matches!(tree.kind(func), Js::FunctionDeclaration { .. }) {
        tree.remove_from_parent(func);
        return;
    }
    match tree.parent(func) {
        Some(declarator) if matches!(tree.kind(declarator), Js::VariableDeclarator { .. }) => remove_declarator(tree, declarator),
        _ => {
            tree.remove_from_parent(func);
        }
    }
}

/// `_substitute_params_in_clone`: a clone of `node` with every parameter of `func` replaced by
/// the argument the call handed it, or `None` where a parameter `node` reads has nothing to be
/// replaced by.
fn substitute_params_in_clone(tree: &mut JsTree, node: NodeId, func: NodeId, args: &[Value], state: &mut TransformerState) -> Option<NodeId> {
    let mut params = Vec::new();
    let mut arguments = Vec::new();
    let mut standing: HashSet<String> = HashSet::new();
    let func_params: Vec<NodeId> = tree.kind(func).function_params().unwrap_or(&[]).to_vec();
    for (index, param) in func_params.into_iter().enumerate() {
        let mut argument = None;
        if matches!(tree.kind(param), Js::Identifier { .. }) {
            let value = args.get(index).cloned().unwrap_or(Value::Undefined);
            argument = value_to_node(tree, &value);
        }
        let Some(argument) = argument else {
            for ident in pattern_identifiers(tree, Some(param)) {
                if let Some(name) = tree.kind(ident).identifier_name() {
                    standing.insert(name.to_string());
                }
            }
            continue;
        };
        params.push(param);
        arguments.push(argument);
    }
    for child in tree.walk(node) {
        if matches!(tree.kind(child), Js::Identifier { name, .. } if standing.contains(name)) {
            return None;
        }
    }
    let mut in_a_with_body = |tree: &JsTree, node: NodeId| stands_in_a_with_body(tree, node);
    Some(substitute_params(tree, node, &params, &arguments, state, None, &mut in_a_with_body))
}

impl Transformer<Js> for JsFunctionEvaluator {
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

impl PinnedTransformer for JsFunctionEvaluator {
    fn pinned_state(&self) -> &PinnedState {
        &self.pinned
    }

    fn pinned_state_mut(&mut self) -> &mut PinnedState {
        &mut self.pinned
    }

    fn reads(&self) -> &'static [&'static str] {
        &["model", "binding_records", "intrinsic_writes", "control_flow", "effects", "assignment", "tampering"]
    }
}

impl PinnedUnitTransformer for JsFunctionEvaluator {
    fn renews_after_edits(&self) -> bool {
        false
    }
}

impl UnitTransformer<Js> for JsFunctionEvaluator {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn walks(&self) -> bool {
        true
    }

    fn pass_name(&self) -> &'static str {
        "JsFunctionEvaluator"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn renewal_pending(&mut self, tree: &mut JsTree) -> bool {
        pinned_renewal_pending(self, tree)
    }

    /// `run`: decide every fold of one invocation against the model snapshot it opened with,
    /// holding the cache pinned; then remove the resolved definitions apart from the run.
    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if !matches!(tree.kind(program), Js::Script { .. }) {
            tree.fail_with(Error::Value("AssertionError".to_string()));
            tree.leave(1);
            return;
        }
        let saved_admission = self.admission.take();
        let saved_called = std::mem::take(&mut self.called);
        let due = self.due(tree, program);
        if !tree.failed() {
            self.holding_models(tree, program, |pass, tree| {
                let Some(held) = pass.held_models(tree) else { return };
                let admission = CallAdmission::new(tree, held, program);
                let Some(admission) = fail_on(tree, admission) else { return };
                pass.admission = Some(Rc::new(admission));
                pass.look_at_each(tree, program, &due);
            });
            self.admission = None;
            if !tree.failed() {
                let _apart = apart::<JsModel>();
                self.remove_resolved_definitions(tree, program);
            }
        }
        self.admission = saved_admission;
        self.called = saved_called;
        tree.leave(1);
    }

    /// `look`: try every call of the code of `unit` the folds before it left in the tree, in the
    /// order of the source, and put what a call folds into in its place.
    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        let Some(admission) = self.admission.clone() else {
            tree.fail_with(Error::Value("AssertionError".to_string()));
            tree.leave(1);
            return;
        };
        let epoch = tree.tree_version(program);
        let nested_kind = self.units().nested_kind;
        for node in self.walk_of(tree, unit) {
            if tree.failed() {
                break;
            }
            let callee = match tree.kind(node) {
                Js::CallExpression { callee: Some(callee), .. } => *callee,
                kind => {
                    if nested_kind(kind) && node != unit {
                        self.walk_reaches(tree, program, node, epoch);
                    }
                    continue;
                }
            };
            if tree.tree_version(program) != epoch && !tree.attached_since(node, epoch, None) {
                continue;
            }
            let callee = strip_parens(tree, Some(callee));
            let replacement = match callee.map(|c| (c, tree.kind(c))) {
                Some((_, Js::Identifier { .. })) => self.try_named_call(tree, node, &admission),
                Some((c, Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. })) => self.try_iife(tree, node, c, &admission),
                Some((_, Js::MemberExpression { .. })) => self.try_method_chain(tree, node, &admission),
                _ => None,
            };
            let Some(replacement) = replacement else { continue };
            if tree.failed() {
                break;
            }
            {
                let _apart = apart::<JsModel>();
                self.count_the_calls_in(tree, node, &admission);
            }
            if tree.replace_in_parent(node, replacement) {
                self.mark_changed(tree);
            }
        }
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsFunctionEvaluator {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}
