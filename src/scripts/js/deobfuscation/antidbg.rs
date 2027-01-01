//! A port of `refinery.lib.scripts.js.deobfuscation.antidbg`: remove the self-defending
//! anti-tamper pattern a common JavaScript obfuscator emits.
//!
//! The obfuscator emits a run-once wrapper factory and one or more guard sites; each guard hands
//! the global object and a payload function to the factory and invokes the result. The pattern is
//! detected by the ReDoS signature string `(((.+)+)+)+$` carried by the payload, and structurally,
//! by the run-once `apply`-payload factory template together with a positive anti-analysis marker
//! in the guard's payload. Both detectors feed the same removal. An obfuscator chose the names of
//! the guards and of the factory, so only code that says one of them uses it
//! ([`chosennames`](crate::scripts::js::deobfuscation::chosennames)).
//!
//! Port note: the model is borrowed only between the asks of the cache (which may bring it up to
//! date); `reading_the_whole_program(block)` is its note followed by the block.

use std::collections::HashSet;

use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Shared, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::environment::SAME_REALM_GLOBAL_OBJECT_ALIASES;
use crate::scripts::js::analysis::model::{call_of, enclosing_function, enclosing_operator, function_given_by, BindingId, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::chosennames::{is_written_only_by_itself, spelled_outside, used_where_no_node_shows};
use crate::scripts::js::deobfuscation::helpers::{cached, remove_declarator, remove_statement};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{strip_parens, value_is_discarded, Js, JsTree};

/// `_REDOS_SIGNATURE`.
pub const REDOS_SIGNATURE: &str = "(((.+)+)+)+$";

/// `_SOURCE_SHAPES`: what the regular expressions a payload tests the source text of a function
/// with hold.
pub const SOURCE_SHAPES: [&str; 4] = [REDOS_SIGNATURE, "function *\\(", "\\w+ *\\(\\) *{\\w+ *", "^([^ ]+( +[^ ]+)+)+[^ ]}"];

/// `_is_global_receiver`.
fn is_global_receiver(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(node) = strip_parens(tree, node) else { return false };
    match tree.kind(node) {
        Js::ThisExpression { .. } => true,
        Js::Identifier { name, .. } => SAME_REALM_GLOBAL_OBJECT_ALIASES.contains(name.as_str()),
        _ => false,
    }
}

/// `_is_empty_function`.
fn is_empty_function(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(node) = strip_parens(tree, node) else { return false };
    match tree.kind(node) {
        Js::FunctionExpression { body: Some(body), .. } => matches!(tree.kind(*body), Js::BlockStatement { body, .. } if body.is_empty()),
        _ => false,
    }
}

/// `getattr(prop, 'name', None) or getattr(prop, 'value', None)`, of the strings it can be.
fn property_name(tree: &JsTree, prop: Option<NodeId>) -> Option<String> {
    let prop = prop?;
    match tree.kind(prop) {
        Js::Identifier { name, .. } | Js::PrivateIdentifier { name, .. } if !name.is_empty() => Some(name.clone()),
        Js::StringLiteral { value, .. } => value.clone(),
        Js::TemplateElement { value, .. } => value.clone(),
        _ => None,
    }
}

/// `_holds_apply_and_nulling`.
fn holds_apply_and_nulling(tree: &JsTree, model: &SemanticModel, function: NodeId, recv_b: BindingId, payload_b: BindingId) -> bool {
    let mut apply_shape = false;
    let mut payload_nulled = false;
    for n in tree.walk(function) {
        match tree.kind(n) {
            Js::CallExpression { callee, arguments, .. } => {
                let Some(callee) = strip_parens(tree, *callee) else { continue };
                if let Js::MemberExpression { object, property, .. } = tree.kind(callee) {
                    let prop_name = property_name(tree, *property);
                    let base = strip_parens(tree, *object);
                    let arg0 = arguments.first().and_then(|&a| strip_parens(tree, Some(a)));
                    if matches!(prop_name.as_deref(), Some("apply" | "call"))
                        && base.is_some_and(|b| matches!(tree.kind(b), Js::Identifier { .. }) && model.resolve(tree, b) == Some(payload_b))
                        && arg0.is_some_and(|a| matches!(tree.kind(a), Js::Identifier { .. }) && model.resolve(tree, a) == Some(recv_b))
                    {
                        apply_shape = true;
                    }
                }
            }
            Js::AssignmentExpression { left, operator, right } if operator == "=" => {
                let lhs = strip_parens(tree, *left);
                let rhs = strip_parens(tree, *right);
                if lhs.is_some_and(|l| matches!(tree.kind(l), Js::Identifier { .. }) && model.resolve(tree, l) == Some(payload_b))
                    && rhs.is_some_and(|r| matches!(tree.kind(r), Js::NullLiteral { .. }))
                {
                    payload_nulled = true;
                }
            }
            _ => {}
        }
    }
    apply_shape && payload_nulled
}

/// `_matches_self_defending_factory`.
fn matches_self_defending_factory(tree: &JsTree, model: &SemanticModel, function: NodeId) -> bool {
    if !tree.kind(function).is_function() {
        return false;
    }
    let params = tree.kind(function).function_params().map(|p| p.to_vec()).unwrap_or_default();
    if params.len() != 2 || !params.iter().all(|&p| matches!(tree.kind(p), Js::Identifier { .. })) {
        return false;
    }
    let (Some(recv_b), Some(payload_b)) = (model.binding_of(tree, params[0]), model.binding_of(tree, params[1])) else { return false };
    for n in tree.walk(function) {
        let Js::ConditionalExpression { test, consequent, alternate } = tree.kind(n) else { continue };
        if !is_empty_function(tree, *alternate) {
            continue;
        }
        let Some(consequent) = strip_parens(tree, *consequent) else { continue };
        if !tree.kind(consequent).is_function() {
            continue;
        }
        if !holds_apply_and_nulling(tree, model, consequent, recv_b, payload_b) {
            continue;
        }
        let Some(test) = strip_parens(tree, *test) else { continue };
        if !matches!(tree.kind(test), Js::Identifier { .. }) {
            continue;
        }
        let Some(flag) = model.resolve(tree, test) else { continue };
        if flag == recv_b || flag == payload_b {
            continue;
        }
        let f = &model.arena[flag];
        if f.declarations.iter().any(|&d| tree.is_descendant_of(d, function)) {
            continue;
        }
        if !f.writes.iter().any(|&w| tree.is_descendant_of(w, function)) {
            continue;
        }
        return true;
    }
    false
}

/// `_payload_carries_anti_analysis_marker`.
fn payload_carries_anti_analysis_marker(tree: &JsTree, payload: Option<NodeId>) -> bool {
    let Some(payload) = strip_parens(tree, payload) else { return false };
    for n in tree.walk(payload) {
        match tree.kind(n) {
            Js::StringLiteral { value: Some(value), .. } => {
                if SOURCE_SHAPES.iter().any(|shape| value.contains(shape)) {
                    return true;
                }
            }
            Js::AssignmentExpression { left, .. } => {
                let Some(target) = strip_parens(tree, *left) else { continue };
                let Js::MemberExpression { object, property, .. } = tree.kind(target) else { continue };
                let prop_name = property_name(tree, *property);
                let base = strip_parens(tree, *object);
                if prop_name.as_deref() == Some("console")
                    || base.is_some_and(|b| matches!(tree.kind(b), Js::Identifier { name, .. } if name == "console"))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// `_removal_unit`: the IIFE call that wraps `call` where `call` is the sole statement of its
/// body and the IIFE does nothing else, otherwise `call` itself.
fn removal_unit(tree: &JsTree, call: NodeId) -> NodeId {
    let Some(es) = tree.parent(call) else { return call };
    if !matches!(tree.kind(es), Js::ExpressionStatement { .. }) {
        return call;
    }
    let Some(block) = tree.parent(es) else { return call };
    match tree.kind(block) {
        Js::BlockStatement { body, .. } if body.len() == 1 => {}
        _ => return call,
    }
    let Some(function) = tree.parent(block) else { return call };
    if !tree.kind(function).is_function() {
        return call;
    }
    if let Some(outer) = enclosing_operator(tree, function) {
        if let Js::CallExpression { callee, arguments, .. } = tree.kind(outer) {
            if strip_parens(tree, *callee) == Some(function) && arguments.is_empty() && value_is_discarded(tree, outer) {
                return outer;
            }
        }
    }
    call
}

/// `_remove_expr`: remove `node` as an expression.
fn remove_expr(tree: &mut JsTree, node: NodeId) {
    let mut cur = node;
    let mut p = tree.parent(cur);
    while let Some(parent) = p {
        if !matches!(tree.kind(parent), Js::ParenthesizedExpression { .. }) {
            break;
        }
        cur = parent;
        p = tree.parent(parent);
    }
    match p.map(|p| tree.kind(p)) {
        Some(Js::SequenceExpression { .. }) => {
            tree.remove_from_parent(cur);
        }
        Some(Js::ExpressionStatement { .. }) => remove_statement(tree, p.unwrap()),
        _ => {
            tree.remove_from_parent(cur);
        }
    }
}

/// `_passes_no_effect`.
fn passes_no_effect(tree: &mut JsTree, models: &Shared<ModelCache>, call: Option<NodeId>) -> bool {
    let Some(call) = call else { return true };
    let Js::CallExpression { arguments, .. } = tree.kind(call) else { return true };
    for argument in arguments.clone() {
        if is_global_receiver(tree, Some(argument)) {
            continue;
        }
        let Some(effects) = cached(tree, models, |c, tree| c.effects(tree)) else { return false };
        if !effects.is_side_effect_free(tree, argument, None, None, None, false, false, None, false) {
            return false;
        }
    }
    true
}

/// `_guard_invocations_to_excise`.
fn guard_invocations_to_excise(tree: &mut JsTree, models: &Shared<ModelCache>, binding: Option<BindingId>, declarator: NodeId) -> Option<Vec<NodeId>> {
    let binding = binding?;
    let shared = cached(tree, models, |c, tree| c.model(tree))?;
    {
        let model = shared.borrow();
        if !model.arena[binding].dynamic_refs.is_empty() || used_where_no_node_shows(tree, &model, binding, true) {
            return None;
        }
    }
    let writes = cached(tree, models, |c, tree| c.intrinsic_writes(tree))?;
    if !is_written_only_by_itself(tree, &shared.borrow(), &writes, binding, declarator, true) {
        return None;
    }
    let init = match tree.kind(declarator) {
        Js::VariableDeclarator { init, .. } => *init,
        _ => None,
    };
    if !passes_no_effect(tree, models, strip_parens(tree, init)) {
        return None;
    }
    let uses = spelled_outside(tree, &shared.borrow(), binding, &HashSet::new());
    let mut calls: Vec<NodeId> = Vec::new();
    for use_ in uses {
        if tree.is_descendant_of(use_, declarator) {
            continue;
        }
        if !matches!(tree.kind(use_), Js::Identifier { .. }) {
            return None;
        }
        let call = call_of(tree, use_);
        let Some(call) = call.filter(|&c| matches!(tree.kind(c), Js::CallExpression { .. })) else { return None };
        if !value_is_discarded(tree, call) || !passes_no_effect(tree, models, Some(call)) {
            return None;
        }
        calls.push(call);
    }
    if calls.is_empty() {
        None
    } else {
        Some(calls)
    }
}

/// `_factory_declarator`: the one declarator that gives `name` its value, where that is a
/// function or what a function written in place answers with, or `None`.
fn factory_declarator(tree: &JsTree, model: &SemanticModel, name: Option<NodeId>) -> Option<NodeId> {
    let name = strip_parens(tree, name)?;
    if !matches!(tree.kind(name), Js::Identifier { .. }) {
        return None;
    }
    let binding = model.resolve(tree, name)?;
    function_given_by(tree, model.declared_value(tree, Some(binding)))?;
    let declarator = tree.parent(*model.arena[binding].declarations.first()?)?;
    matches!(tree.kind(declarator), Js::VariableDeclarator { .. }).then_some(declarator)
}

/// `_factory_called`: the function `call` runs, where its callee is a function, or a name that
/// holds one and that nothing but its declaration stores into, or `None`.
fn factory_called(tree: &mut JsTree, models: &Shared<ModelCache>, call: NodeId) -> Option<NodeId> {
    let shared = cached(tree, models, |c, tree| c.model(tree))?;
    let (declarator, id) = {
        let model = shared.borrow();
        if let Some(function) = model.target_function_of_call(tree, call) {
            return Some(function);
        }
        let callee = match tree.kind(call) {
            Js::CallExpression { callee, .. } => *callee,
            _ => None,
        };
        let declarator = factory_declarator(tree, &model, callee)?;
        let Js::VariableDeclarator { id: Some(id), .. } = tree.kind(declarator) else { return None };
        if !matches!(tree.kind(*id), Js::Identifier { .. }) {
            return None;
        }
        (declarator, *id)
    };
    let binding = shared.borrow().binding_of(tree, id)?;
    let writes = cached(tree, models, |c, tree| c.intrinsic_writes(tree))?;
    if !is_written_only_by_itself(tree, &shared.borrow(), &writes, binding, declarator, true) {
        return None;
    }
    let init = match tree.kind(declarator) {
        Js::VariableDeclarator { init, .. } => *init,
        _ => None,
    };
    function_given_by(tree, init)
}

/// `_hands_over`: whether `call` is passed `marker`, or the function whose own code spells it.
fn hands_over(tree: &JsTree, call: NodeId, marker: NodeId) -> bool {
    let payload = enclosing_function(tree, marker);
    let Js::CallExpression { arguments, .. } = tree.kind(call) else { return false };
    arguments.iter().any(|&argument| {
        let handed = strip_parens(tree, Some(argument));
        handed == Some(marker) || handed == payload
    })
}

/// `_hands_over_a_payload`: whether `call` hands a global receiver and a payload function to the
/// function it calls, the shape of a guard, read off the call alone.
fn hands_over_a_payload(tree: &JsTree, call: NodeId) -> bool {
    let Js::CallExpression { arguments, .. } = tree.kind(call) else { return false };
    arguments.len() >= 2
        && is_global_receiver(tree, Some(arguments[0]))
        && strip_parens(tree, Some(arguments[1])).is_some_and(|p| tree.kind(p).is_function())
}

/// `_the_payload_carries_a_marker`.
fn the_payload_carries_a_marker(tree: &JsTree, model: &SemanticModel, call: NodeId) -> bool {
    let Js::CallExpression { arguments, .. } = tree.kind(call) else { return false };
    let Some(payload) = strip_parens(tree, arguments.get(1).copied()) else { return false };
    if !tree.kind(payload).is_function() {
        return false;
    }
    model.reading_the_code_below(tree, payload, || payload_carries_anti_analysis_marker(tree, Some(payload)))
}

/// `JsRemoveSelfDefending`: detect and remove the self-defending factory+guard pattern, keyed
/// both by the ReDoS signature string and by the structural run-once `apply`-payload template.
#[derive(Default)]
pub struct JsRemoveSelfDefending {
    state: TransformerState,
    units: UnitState<Js>,
}

impl JsRemoveSelfDefending {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_remove_unused_factories`: remove each of `factories` nothing uses any longer.
    fn remove_unused_factories(&mut self, tree: &mut JsTree, factories: &[NodeId], root: NodeId) {
        if !tree.enter(1) {
            return;
        }
        for &factory in factories {
            if tree.failed() {
                break;
            }
            if !tree.is_attached(factory) {
                continue;
            }
            let Js::VariableDeclarator { id: Some(id), .. } = tree.kind(factory) else { continue };
            let id = *id;
            if !matches!(tree.kind(id), Js::Identifier { .. }) {
                continue;
            }
            let cache = model_cache(&mut self.state, tree, root);
            let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { break };
            let goes = {
                let model = shared.borrow();
                match model.declarator_store_binding(tree, id) {
                    None => false,
                    Some(binding) => {
                        !used_where_no_node_shows(tree, &model, binding, true)
                            && spelled_outside(tree, &model, binding, &HashSet::new()).iter().all(|&u| tree.is_descendant_of(u, factory))
                    }
                }
            };
            if goes {
                remove_declarator(tree, factory);
            }
        }
        tree.leave(1);
    }

    /// `_remove_redos`: remove the guard whose payload spells `redos_literal`, with its
    /// invocations, and the factory where nothing references it any longer.
    fn remove_redos(&mut self, tree: &mut JsTree, redos_literal: NodeId, root: NodeId) {
        let mut guard_decl = tree.parent(redos_literal);
        while let Some(node) = guard_decl {
            if matches!(tree.kind(node), Js::VariableDeclarator { .. }) {
                break;
            }
            guard_decl = tree.parent(node);
        }
        let Some(guard_decl) = guard_decl else { return };
        let Js::VariableDeclarator { id: Some(id), init } = tree.kind(guard_decl).clone() else { return };
        if !matches!(tree.kind(id), Js::Identifier { .. }) {
            return;
        }
        let Some(init) = init.filter(|&i| matches!(tree.kind(i), Js::CallExpression { .. })) else { return };
        if !hands_over(tree, init, redos_literal) {
            return;
        }
        let Js::CallExpression { callee, arguments, .. } = tree.kind(init).clone() else { return };
        let named: Vec<NodeId> = match callee.map(|c| tree.kind(c)) {
            Some(Js::Identifier { .. }) => vec![callee.unwrap()],
            Some(Js::FunctionExpression { .. }) => arguments,
            _ => return,
        };
        let models = model_cache(&mut self.state, tree, root);
        let Some(shared) = cached(tree, &models, |c, tree| c.model(tree)) else { return };
        let binding = shared.borrow().declarator_store_binding(tree, id);
        let Some(calls) = guard_invocations_to_excise(tree, &models, binding, guard_decl) else { return };
        let factories: Vec<NodeId> = {
            let model = shared.borrow();
            named.iter().filter_map(|&name| factory_declarator(tree, &model, Some(name))).collect()
        };
        for call in calls {
            remove_expr(tree, call);
        }
        remove_declarator(tree, guard_decl);
        self.remove_unused_factories(tree, &factories, root);
        self.mark_changed(tree);
    }

    /// `_remove_structural`: remove the guard `node` is, with its invocations, and the factory
    /// where nothing references it any longer.
    fn remove_structural(&mut self, tree: &mut JsTree, node: NodeId, root: NodeId) {
        let models = model_cache(&mut self.state, tree, root);
        let Some(shared) = cached(tree, &models, |c, tree| c.model(tree)) else { return };
        let Some(function) = factory_called(tree, &models, node) else { return };
        let callee = match tree.kind(node) {
            Js::CallExpression { callee, .. } => *callee,
            _ => None,
        };
        let factory = {
            let model = shared.borrow();
            if !matches_self_defending_factory(tree, &model, function) {
                return;
            }
            factory_declarator(tree, &model, callee)
        };
        let parent = enclosing_operator(tree, node);
        match parent.map(|p| tree.kind(p).clone()) {
            Some(Js::CallExpression { callee: outer_callee, .. }) if strip_parens(tree, outer_callee) == Some(node) => {
                let parent = parent.unwrap();
                let unit = removal_unit(tree, parent);
                if !value_is_discarded(tree, unit) {
                    return;
                }
                if !passes_no_effect(tree, &models, Some(node)) || !passes_no_effect(tree, &models, Some(parent)) {
                    return;
                }
                remove_expr(tree, unit);
            }
            Some(Js::VariableDeclarator { id: Some(id), .. }) if matches!(tree.kind(id), Js::Identifier { .. }) => {
                let parent = parent.unwrap();
                let binding = shared.borrow().declarator_store_binding(tree, id);
                let Some(calls) = guard_invocations_to_excise(tree, &models, binding, parent) else { return };
                for call in calls {
                    remove_expr(tree, call);
                }
                remove_declarator(tree, parent);
            }
            _ => return,
        }
        if let Some(factory) = factory {
            self.remove_unused_factories(tree, &[factory], root);
        }
        self.mark_changed(tree);
    }

    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        let candidates: Vec<NodeId> = self
            .code_of(tree, unit)
            .into_iter()
            .filter(|&node| match tree.kind(node) {
                Js::StringLiteral { value: Some(value), .. } => value.contains(REDOS_SIGNATURE),
                Js::CallExpression { .. } => hands_over_a_payload(tree, node),
                _ => false,
            })
            .collect();
        for node in candidates {
            if tree.failed() {
                break;
            }
            if !tree.is_attached(node) {
                continue;
            }
            let cache = model_cache(&mut self.state, tree, program);
            let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { break };
            if matches!(tree.kind(node), Js::StringLiteral { .. }) {
                shared.borrow().noting_the_whole_program();
                self.remove_redos(tree, node, program);
            } else if matches!(tree.kind(node), Js::CallExpression { .. }) {
                let marked = the_payload_carries_a_marker(tree, &shared.borrow(), node);
                if marked {
                    shared.borrow().noting_the_whole_program();
                    self.remove_structural(tree, node, program);
                }
            }
        }
    }
}

impl Transformer<Js> for JsRemoveSelfDefending {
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

impl UnitTransformer<Js> for JsRemoveSelfDefending {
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
        "JsRemoveSelfDefending"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.look_inner(tree, program, unit);
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsRemoveSelfDefending {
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
    fn antidbg_vectors() {
        crate::scripts::js::deobfuscation::unused::tests::replay("antidbg");
    }
}
