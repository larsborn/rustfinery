//! A port of `refinery.lib.scripts.js.deobfuscation.simplify`: JavaScript syntax normalization
//! transforms (`JsSimplifications`).
//!
//! The pass folds what an expression denotes where the program decides it, with the models held
//! for the length of the pass ([`PinnedUnitTransformer`]) and renewed only where a fold shows them
//! a fact: a string written where an answer assumed a key it could not read, or one spelling a
//! name whose readers look at every string (`visit`), and the name of a constructor written where
//! the scan then records a write or a hand-off through it (`written_constructor`). The reference
//! documents why holding them is sound.
//!
//! Port notes: a model is fetched from the held cache by every decision that reads it (the
//! accessors below go through `_facts`, which renews first where a renewal is due); no borrow of
//! the semantic model is held across such an access, since a renewal may update it in place.

use std::collections::HashSet;
use std::rc::Rc;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{generic_visit, NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::assignment::DefiniteAssignmentModel;
use crate::scripts::js::analysis::cache::{ModelCache, SharedModel};
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::environment::{GUARANTEED_GLOBALS, SAME_REALM_GLOBAL_OBJECT_ALIASES};
use crate::scripts::js::analysis::intrinsics::ESCAPE_WATCHED_ROOTS;
use crate::scripts::js::analysis::model::{
    arguments_callee_is_its_function, container_reference_role, enclosing_member_access, enclosing_operator, is_constructed_or_invoked,
    is_invocation_target, is_member_write_target, receiver_owner, reference_role, BindingId, ContainerRole, Role, SemanticModel,
};
use crate::scripts::js::analysis::reaching::ReachingModel;
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::builtins::OBJECT_PROTOTYPE_MEMBERS;
use crate::scripts::js::deobfuscation::argwrap::options_of;
use crate::scripts::js::deobfuscation::helpers::{
    access_key, allocated_object_type, coerces_uninterceptably, converted_operand, denoted_value, fail_on, folded_literal, is_literal,
    is_nullish, is_simple_expression, is_truthy, is_valid_property_key, make_string_literal, noting_the_code_of_the_functions_in, numeric_value,
    pinned_renewal_pending, pinned_unit_run, returns_an_expression, spelled_for_the_position, string_value, try_inline_trivial_function,
    value_to_node, value_type_name, PinnedState, PinnedTransformer, PinnedUnitTransformer, FUNCTION_MEMBERS, MAX_RESULT_ARRAY_LEN,
};
use crate::scripts::js::deobfuscation::interpreter::{registered_builtin, Owner, RegisteredBuiltin, STATIC_OBJECTS};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::keys::{expression_key, key_text, names, Names};
use crate::scripts::js::frames;
use crate::scripts::js::model::{
    callee_form_sensitive, is_logical_assignment_operator, object_member_access_runs_accessor, static_property_key, static_string,
    strip_parens, Js, JsTree,
};
use crate::scripts::js::numbers::{canonical_array_index, exact_integer};
use crate::scripts::js::options::clock_window;
use crate::scripts::js::precedence::parens_required;
use crate::scripts::js::strict::spelling_states;
use crate::scripts::js::synth::{escape_js_string, JsSynthesizer, SynthOptions};
use crate::scripts::js::utf16::to_code_units;
use crate::scripts::js::values::{binary_op, converts_uninterceptably, joined_text, recorded_function_name, to_string, Value, ValueError};

use num_bigint::BigInt;

/// The members a value whose property set is bounded by its type answers for before a program
/// writes any (`_bounded_members`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Members {
    /// `_MEMBERS_OF_A_FUNCTION_WITHOUT_A_PROTOTYPE`: `FUNCTION_MEMBERS - {'prototype'}`.
    FunctionWithoutAPrototype,
    /// `FUNCTION_MEMBERS`.
    Function,
    /// `OBJECT_PROTOTYPE_MEMBERS`.
    Object,
}

impl Members {
    fn contains(self, key: &str) -> bool {
        match self {
            Members::FunctionWithoutAPrototype => key != "prototype" && FUNCTION_MEMBERS.contains(key),
            Members::Function => FUNCTION_MEMBERS.contains(key),
            Members::Object => OBJECT_PROTOTYPE_MEMBERS.contains(key),
        }
    }
}

/// `_MIRRORED_COMPARISONS`.
fn mirrored_comparison(operator: &str) -> &str {
    match operator {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        ">=" => "<=",
        other => other,
    }
}

/// `_respells`: whether writing `literal` in place of `node` would write the same node again.
fn respells(tree: &mut JsTree, literal: NodeId, node: NodeId) -> bool {
    if tree.name(literal) != tree.name(node) {
        return false;
    }
    let mut synthesizer = JsSynthesizer::new(SynthOptions::default());
    let a = synthesizer.convert(tree, literal);
    let mut synthesizer = JsSynthesizer::new(SynthOptions::default());
    let b = synthesizer.convert(tree, node);
    a == b
}

/// `_declares_nothing`: whether the class `value` has no heritage and no member.
fn declares_nothing(tree: &JsTree, value: NodeId) -> bool {
    match tree.kind(value) {
        Js::ClassDeclaration { super_class, body, .. } | Js::ClassExpression { super_class, body, .. } => {
            super_class.is_none()
                && match body {
                    None => true,
                    Some(body) => matches!(tree.kind(*body), Js::ClassBody { body, .. } if body.is_empty()),
                }
        }
        _ => false,
    }
}

fn identifier_name(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::Identifier { name, .. }) => Some(name.clone()),
        _ => None,
    }
}

fn boolean(tree: &mut JsTree, value: bool) -> NodeId {
    tree.add(Js::BooleanLiteral { value })
}

/// What a decision of the pass reads of the held cache, apart from the pass: the questions asked
/// through callbacks (`_uninterceptable`, `_read_established`) go to the cache the decision
/// started with, which no renewal replaces while a decision runs.
fn uninterceptable_of(cache: &Shared<ModelCache>) -> impl FnMut(&mut JsTree, &Value) -> bool + '_ {
    move |tree: &mut JsTree, value: &Value| {
        let effects = cache.with(|c| c.effects(tree));
        let effects = fail_on(tree, effects);
        coerces_uninterceptably(tree, effects.as_deref(), value)
    }
}

fn read_established_of(cache: &Shared<ModelCache>) -> impl FnMut(&mut JsTree, NodeId) -> bool + '_ {
    move |tree: &mut JsTree, node: NodeId| {
        let answer = cache.with(|c| c.read_established(tree, node));
        fail_on(tree, answer).unwrap_or(false)
    }
}

/// `JsSimplifications`: folds what an expression denotes where the program decides it.
#[derive(Default)]
pub struct JsSimplifications {
    state: TransformerState,
    units: UnitState<Js>,
    pinned: PinnedState,
    renewal_due: bool,
    undecided: HashSet<NodeId>,
}

impl JsSimplifications {
    pub fn new() -> Self {
        Self::default()
    }

    // --------------------------------------------------------------------------------------------
    // The models
    // --------------------------------------------------------------------------------------------

    /// `_facts` (the property `cache`): the held models, renewed first where a fold since the
    /// last renewal wrote what shows them a fact the held ones lack.
    fn facts(&mut self, tree: &mut JsTree) -> Option<Shared<ModelCache>> {
        if self.renewal_due {
            self.renew_models(tree);
        }
        self.held_models(tree)
    }

    fn model(&mut self, tree: &mut JsTree) -> Option<SharedModel> {
        let cache = self.facts(tree)?;
        let answer = cache.with(|c| c.model(tree));
        fail_on(tree, answer)
    }

    fn effects(&mut self, tree: &mut JsTree) -> Option<Rc<EffectModel>> {
        let cache = self.facts(tree)?;
        let answer = cache.with(|c| c.effects(tree));
        fail_on(tree, answer)
    }

    fn dominance(&mut self, tree: &mut JsTree) -> Option<Rc<DominanceModel>> {
        let cache = self.facts(tree)?;
        let answer = cache.with(|c| c.dominance(tree));
        fail_on(tree, answer)
    }

    fn assignment(&mut self, tree: &mut JsTree) -> Option<Rc<DefiniteAssignmentModel>> {
        let cache = self.facts(tree)?;
        let answer = cache.with(|c| c.assignment(tree));
        fail_on(tree, answer)
    }

    fn reaching(&mut self, tree: &mut JsTree) -> Option<Rc<ReachingModel>> {
        let cache = self.facts(tree)?;
        let answer = cache.with(|c| c.reaching(tree));
        fail_on(tree, answer)
    }

    /// The handler frame of the reference around `body`.
    fn framed<R>(&mut self, tree: &mut JsTree, body: impl FnOnce(&mut Self, &mut JsTree) -> Option<R>) -> Option<R> {
        if !tree.enter(1) {
            return None;
        }
        let result = body(self, tree);
        frames::settle(tree);
        tree.leave(1);
        result
    }

    // --------------------------------------------------------------------------------------------
    // Global aliases
    // --------------------------------------------------------------------------------------------

    /// `_global_object_alias_base`: whether `member`'s base is a name holding the global object
    /// where `member` reads it.
    fn global_object_alias_base(&mut self, tree: &mut JsTree, member: NodeId) -> bool {
        let Js::MemberExpression { object, .. } = tree.kind(member) else { return false };
        let Some(base) = object.filter(|b| matches!(tree.kind(*b), Js::Identifier { .. })) else { return false };
        if self.names_a_global(tree, member).is_some() {
            return false;
        }
        let Some(model) = self.model(tree) else { return false };
        let binding = model.borrow().resolve(tree, base);
        let Some(binding) = binding else { return false };
        let Some(reaching) = self.reaching(tree) else { return false };
        reaching.holds_the_global_object_at(tree, binding, base)
    }

    /// `_resolves_to_local`: whether `name`, written as a bare identifier where `member` sits,
    /// would bind to a local declaration rather than the global.
    fn resolves_to_local(&mut self, tree: &mut JsTree, member: NodeId, name: &str) -> bool {
        let Some(model) = self.model(tree) else { return true };
        let model = model.borrow();
        let Some(scope) = model.scope_of(member) else { return true };
        match model.lookup(tree, name, Some(scope), false, &[]) {
            Some(binding) => !model.arena[binding].is_implicit_global(),
            None => false,
        }
    }

    /// `_alias_collapse_is_sound`: whether collapsing `<global-alias>.name` to the bare `name`
    /// preserves both throws the access can raise.
    fn alias_collapse_is_sound(&mut self, tree: &mut JsTree, member: NodeId, base: NodeId, name: &str) -> bool {
        let Some(model) = self.model(tree) else { return false };
        let binding = {
            let model = model.borrow();
            let scope = model.scope_of(member);
            model.lookup(tree, name, scope, false, &[])
        };
        let Some(binding) = binding else {
            if !GUARANTEED_GLOBALS.contains(name) {
                return false;
            }
            return !model.borrow().read_may_throw(tree, base);
        };
        let Some(assignment) = self.assignment(tree) else { return false };
        if !assignment.definitely_assigned_at(tree, Some(binding), member) {
            return false;
        }
        self.collapse_base_resolves(tree, binding, base)
    }

    /// `_collapse_base_resolves`.
    fn collapse_base_resolves(&mut self, tree: &mut JsTree, binding: BindingId, base: NodeId) -> bool {
        let Some(model) = self.model(tree) else { return false };
        let model = model.borrow();
        if !model.read_may_throw(tree, base) {
            return true;
        }
        let name = identifier_name(tree, Some(base)).unwrap_or_default();
        let tree_ref: &JsTree = tree;
        model.reading_the_values_of(tree_ref, binding, || written_only_through(tree_ref, &model, binding, &name))
    }

    /// `_names_a_global`: the global `member` names, only where the base names this realm's
    /// global object.
    fn names_a_global(&mut self, tree: &mut JsTree, member: NodeId) -> Option<String> {
        let Js::MemberExpression { object, .. } = tree.kind(member) else { return None };
        let base = strip_parens(tree, *object);
        if let Some(name) = identifier_name(tree, base) {
            if !SAME_REALM_GLOBAL_OBJECT_ALIASES.contains(name.as_str()) {
                return None;
            }
        }
        let model = self.model(tree)?;
        let answer = model.borrow().global_alias_member_name(tree, member);
        answer
    }

    // --------------------------------------------------------------------------------------------
    // `in`
    // --------------------------------------------------------------------------------------------

    /// `_resolve_in`: statically resolve `key in name` by asking the model what value `name`
    /// holds.
    fn resolve_in(&mut self, tree: &mut JsTree, node: NodeId, key: &str) -> Option<bool> {
        let Js::BinaryExpression { right, .. } = tree.kind(node) else { return None };
        let right = right.filter(|r| matches!(tree.kind(*r), Js::Identifier { .. }))?;
        let model = self.model(tree)?;
        let binding = model.borrow().resolve(tree, right)?;
        if model.borrow().reachable_by_opaque_reflection(tree, binding) {
            let cache = self.facts(tree)?;
            let intact = cache.with(|c| c.builtins_intact_at(tree, node));
            if !fail_on(tree, intact)? {
                return None;
            }
        }
        let bounded = {
            let model = self.model(tree)?;
            let model = model.borrow();
            let tree_ref: &JsTree = tree;
            model.reading_the_values_of(tree_ref, binding, || bounded_members(tree_ref, &model, binding))
        };
        let (receiver_type, members) = bounded?;
        let dominance = self.dominance(tree)?;
        if !dominance.binding_established_before(tree, Some(binding), right) {
            return None;
        }
        let (present, any_store) = self.own_property_stores(tree, binding, right)?;
        if members.contains(key) {
            let effects = self.effects(tree)?;
            return if effects.read_chain_intact(tree, receiver_type, None) { Some(true) } else { None };
        }
        if present.contains(key) {
            return Some(true);
        }
        if any_store {
            return None;
        }
        let effects = self.effects(tree)?;
        if !effects.read_chain_intact(tree, receiver_type, None) {
            return None;
        }
        Some(false)
    }

    /// `_own_property_stores`: the own-property state of `binding`'s value at `read`.
    fn own_property_stores(&mut self, tree: &mut JsTree, binding: BindingId, read: NodeId) -> Option<(HashSet<String>, bool)> {
        let state = {
            let model = self.model(tree)?;
            let model = model.borrow();
            let tree_ref: &JsTree = tree;
            model.reading_the_references_of(tree_ref, binding, || own_property_state(tree_ref, &model, binding))
        };
        let (stores, any_store) = state?;
        let mut present = HashSet::new();
        for (name, value) in stores {
            let dominance = self.dominance(tree)?;
            if dominance.runs_before(tree, value, read) {
                present.insert(name);
            }
        }
        Some((present, any_store))
    }

    // --------------------------------------------------------------------------------------------
    // Binary operators
    // --------------------------------------------------------------------------------------------

    /// `visit_JsBinaryExpression`.
    fn visit_binary_expression(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let Js::BinaryExpression { left, operator, right } = tree.kind(node).clone() else { return None };
            let (Some(left), Some(_)) = (left, right) else { return None };
            if let Some(folded) = this.fold_known_operands(tree, node) {
                return Some(folded);
            }
            if frames::failed(tree) {
                return None;
            }
            if operator == "+" {
                if let Some(merged) = this.merge_concat_tail(tree, node) {
                    return Some(merged);
                }
            }
            if let Some(decided) = this.clock_comparison(tree, node) {
                return Some(boolean(tree, decided));
            }
            if operator == "in" {
                if let Js::StringLiteral { value: Some(key), .. } = tree.kind(left).clone() {
                    if let Some(result) = this.resolve_in(tree, node, &key) {
                        return Some(boolean(tree, result));
                    }
                }
            }
            None
        })
    }

    /// `_fold_known_operands`: the literal for what `node` computes where both operands are
    /// decided.
    fn fold_known_operands(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            let Js::BinaryExpression { operator, .. } = tree.kind(node) else { return None };
            binary_op(operator)?;
            let value = this.denoted(tree, Some(node))?;
            this.written(tree, node, &value)
        })
    }

    /// `_denoted`: the value `node` denotes with the facts of this pass's effect model,
    /// remembering what nothing decided in `_undecided`.
    fn denoted(&mut self, tree: &mut JsTree, node: Option<NodeId>) -> Option<Value> {
        self.framed(tree, |this, tree| {
            let model = this.model(tree)?;
            let cache = this.facts(tree)?;
            let effects = this.effects(tree)?;
            let model = model.borrow();
            let mut uninterceptable = uninterceptable_of(&cache);
            let mut effect_model = |_: &mut JsTree| effects.clone();
            denoted_value(tree, node, &model, &mut uninterceptable, Some(&mut effect_model), Some(&mut this.undecided))
        })
    }

    /// `_written`: the literal a fold writes in place of `node` for the `value` it computed, or
    /// `None` where it may write none.
    fn written(&mut self, tree: &mut JsTree, node: NodeId, value: &Value) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            if let Value::Builtin(function) = value {
                return this.written_constructor(tree, node, function.name.as_str(), function.is_constructor);
            }
            let literal = folded_literal(tree, value)?;
            if respells(tree, literal, node) {
                return None;
            }
            Some(literal)
        })
    }

    /// `_written_constructor`: the global name of the constructor `function` where that name
    /// still denotes it at `node`, or `None`.
    fn written_constructor(&mut self, tree: &mut JsTree, node: NodeId, name: &str, is_constructor: bool) -> Option<NodeId> {
        if !is_constructor || name == "Function" {
            return None;
        }
        if let Some(holder) = enclosing_member_access(tree, node) {
            if static_property_key(tree, holder).as_deref() == Some("constructor") {
                return None;
            }
        }
        let effects = self.effects(tree)?;
        if !effects.trusted_intrinsic_name(tree, name) {
            return None;
        }
        let model = self.model(tree)?;
        if !model.borrow().bare_name_reaches_the_host(tree, name, node) {
            return None;
        }
        let identifier = tree.add(Js::identifier(name));
        if respells(tree, identifier, node) {
            return None;
        }
        if ESCAPE_WATCHED_ROOTS.contains(name) {
            let watched: Names = names(&[name]);
            let held = self.held_models(tree)?;
            let writes = held.with(|c| c.intrinsic_writes(tree));
            let writes = fail_on(tree, writes)?;
            let model = held.with(|c| c.model(tree));
            let model = fail_on(tree, model)?;
            let records = writes.records_a_read(tree, &model.borrow(), node, &watched);
            if records {
                self.renewal_due = true;
            }
        }
        Some(identifier)
    }

    /// `_denoted_primitive`: the value `node` denotes where it is a primitive.
    fn denoted_primitive(&mut self, tree: &mut JsTree, node: Option<NodeId>) -> Option<Value> {
        let model = self.model(tree)?;
        let cache = self.facts(tree)?;
        let model = model.borrow();
        let mut uninterceptable = uninterceptable_of(&cache);
        let value = denoted_value(tree, node, &model, &mut uninterceptable, None, None)?;
        if !converts_uninterceptably(&value) {
            return None;
        }
        Some(value)
    }

    /// `_clock_comparison`: what `node` yields where it compares a read of the host's clock with
    /// a number outside the window of times the run assumes.
    fn clock_comparison(&mut self, tree: &mut JsTree, node: NodeId) -> Option<bool> {
        let Js::BinaryExpression { left, operator, right } = tree.kind(node).clone() else { return None };
        let (left, right) = (left?, right?);
        let mut operator = operator.as_str();
        let (time, clock) = if let Some(time) = numeric_value(tree, right) {
            (time, left)
        } else if let Some(time) = numeric_value(tree, left) {
            operator = mirrored_comparison(operator);
            (time, right)
        } else {
            return None;
        };
        let window = clock_window(options_of(&self.state))?;
        let decided = window.comparison(operator, time)?;
        let cache = self.facts(tree)?;
        let trust = cache.with(|c| c.trust_at(tree, node));
        let trust = fail_on(tree, trust)?;
        if !trust.reads_the_clock(tree, Some(clock)) {
            return None;
        }
        Some(decided)
    }

    /// `_merge_concat_tail`: reassociate `(x + 'a') + 'b'` into `x + 'ab'`.
    fn merge_concat_tail(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let Js::BinaryExpression { left: Some(inner), right, .. } = tree.kind(node).clone() else { return None };
        let Js::BinaryExpression { left: inner_left, operator, right: inner_right } = tree.kind(inner).clone() else { return None };
        if operator != "+" {
            return None;
        }
        let inner_left = inner_left?;
        let head = string_value(tree, inner_right)?;
        let tail = self.denoted_primitive(tree, right)?;
        let tail = match to_string(tree, &tail) {
            Ok(text) => text,
            Err(_) => return None,
        };
        let merged = match joined_text(tree, [head, tail], "") {
            Ok(text) => text,
            Err(_) => return None,
        };
        let literal = make_string_literal(tree, &merged);
        Some(tree.add(Js::BinaryExpression { left: Some(inner_left), operator: "+".to_string(), right: Some(literal) }))
    }

    // --------------------------------------------------------------------------------------------
    // Calls
    // --------------------------------------------------------------------------------------------

    /// `visit_JsCallExpression`.
    fn visit_call_expression(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let Js::CallExpression { callee, arguments, .. } = tree.kind(node).clone() else { return None };
            let function = strip_parens(tree, callee);
            if let Some(function) = function.filter(|f| matches!(tree.kind(*f), Js::FunctionExpression { .. })) {
                let model = this.model(tree)?;
                {
                    let model = model.borrow();
                    let tree_ref: &JsTree = tree;
                    if !model.reading_the_code_of(tree_ref, function, || returns_an_expression(tree_ref, function)) {
                        return None;
                    }
                }
                let held = this.facts(tree)?;
                let replacement = {
                    let model_ref = model.borrow();
                    let mut in_a_with_body = |tree: &JsTree, n: NodeId| model_ref.stands_in_a_with_body(tree, n);
                    model_ref.noting_the_code_below(tree, function);
                    try_inline_trivial_function(tree, function, node, &mut this.state, Some(&held), &mut in_a_with_body)
                };
                let replacement = replacement?;
                let model_ref = model.borrow();
                noting_the_code_of_the_functions_in(tree, &model_ref, &arguments);
                let mut in_a_with_body = |tree: &JsTree, n: NodeId| model_ref.stands_in_a_with_body(tree, n);
                return Some(spelled_for_the_position(tree, node, replacement, &mut in_a_with_body));
            }
            if let Some(folded) = this.try_fold_static_method(tree, node) {
                return Some(folded);
            }
            if let Some(folded) = this.try_fold_free_function(tree, node) {
                return Some(folded);
            }
            if let Some(folded) = this.try_fold_instance_method(tree, node) {
                return Some(folded);
            }
            if let Some(folded) = this.try_fold_split(tree, node) {
                return Some(folded);
            }
            this.try_fold_join(tree, node)
        })
    }

    /// `_try_fold_static_method`.
    fn try_fold_static_method(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let Js::CallExpression { callee: Some(callee), .. } = tree.kind(node) else { return None };
        let callee = *callee;
        let Js::MemberExpression { object, .. } = tree.kind(callee) else { return None };
        let static_name = identifier_name(tree, *object)?;
        let static_name = *STATIC_OBJECTS.iter().find(|s| **s == static_name)?;
        let method_name = access_key(tree, callee)?;
        let model = self.model(tree)?;
        let environment = *model.borrow().environment();
        let builtin = registered_builtin(Owner::Static(static_name), &method_name, environment)?;
        let effects = self.effects(tree)?;
        if !effects.call_is_foldable(tree, node, None, None) {
            return None;
        }
        self.fold_builtin_call(tree, node, builtin, None)
    }

    /// `_try_fold_free_function`.
    fn try_fold_free_function(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let Js::CallExpression { callee, .. } = tree.kind(node) else { return None };
        let name = identifier_name(tree, *callee)?;
        let model = self.model(tree)?;
        let environment = *model.borrow().environment();
        let builtin = registered_builtin(Owner::Global, &name, environment)?;
        let effects = self.effects(tree)?;
        if !effects.call_is_foldable(tree, node, None, None) {
            return None;
        }
        self.fold_builtin_call(tree, node, builtin, None)
    }

    /// `_try_fold_instance_method`.
    fn try_fold_instance_method(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let Js::CallExpression { callee: Some(callee), .. } = tree.kind(node) else { return None };
        let callee = *callee;
        let Js::MemberExpression { object, .. } = tree.kind(callee) else { return None };
        let object = *object;
        let method_name = access_key(tree, callee)?;
        if method_name == "split" || method_name == "join" {
            return None;
        }
        let object = object?;
        let model = self.model(tree)?;
        let cache = self.facts(tree)?;
        let receiver = {
            let model = model.borrow();
            let mut uninterceptable = uninterceptable_of(&cache);
            denoted_value(tree, Some(object), &model, &mut uninterceptable, None, None)?
        };
        let owner = match &receiver {
            Value::Str(_) => "str",
            Value::Array(_) | Value::Buffer(_) => "list",
            _ => return None,
        };
        let environment = *model.borrow().environment();
        let builtin = registered_builtin(Owner::Type(owner), &method_name, environment)?;
        let effects = self.effects(tree)?;
        let receiver_type = value_type_name(tree, &receiver);
        if !effects.call_is_foldable(tree, node, Some(receiver_type), None) {
            return None;
        }
        self.fold_builtin_call(tree, node, builtin, Some(&receiver))
    }

    /// `_fold_builtin_call`: the literal the call `node` of `builtin` answers, on the `receiver`
    /// where it has one, or `None` where an argument denotes nothing or the built-in refuses.
    fn fold_builtin_call(&mut self, tree: &mut JsTree, node: NodeId, builtin: &'static RegisteredBuiltin, receiver: Option<&Value>) -> Option<NodeId> {
        let args = self.builtin_arguments(tree, node, builtin)?;
        let result = match builtin.call(tree, receiver, &args) {
            Ok(result) => result,
            Err(_) => return None,
        };
        folded_literal(tree, &result)
    }

    /// `_try_fold_split`.
    fn try_fold_split(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let Js::CallExpression { callee: Some(callee), arguments, .. } = tree.kind(node).clone() else { return None };
        if arguments.len() != 1 {
            return None;
        }
        let Js::MemberExpression { object, .. } = tree.kind(callee) else { return None };
        let text = string_value(tree, *object)?;
        if access_key(tree, callee).as_deref() != Some("split") {
            return None;
        }
        let separator = string_value(tree, Some(arguments[0]))?;
        let effects = self.effects(tree)?;
        if !effects.call_is_foldable(tree, node, Some("str"), None) {
            return None;
        }
        let parts: Vec<String> = if separator.is_empty() {
            to_code_units(&text).chars().map(String::from).collect()
        } else {
            text.split(separator.as_str()).map(String::from).collect()
        };
        if parts.len() > MAX_RESULT_ARRAY_LEN {
            return None;
        }
        let elements: Vec<Option<NodeId>> = parts.iter().map(|p| Some(make_string_literal(tree, p))).collect();
        Some(tree.add(Js::ArrayExpression { elements, terminated: true }))
    }

    /// `_try_fold_join`.
    fn try_fold_join(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let Js::CallExpression { callee: Some(callee), arguments, .. } = tree.kind(node).clone() else { return None };
        if arguments.len() > 1 {
            return None;
        }
        let Js::MemberExpression { object, .. } = tree.kind(callee) else { return None };
        let object = *object;
        if access_key(tree, callee).as_deref() != Some("join") {
            return None;
        }
        let Some(Js::ArrayExpression { elements, .. }) = object.map(|o| tree.kind(o)) else { return None };
        let mut parts: Vec<String> = Vec::new();
        for element in elements {
            match element.map(|e| tree.kind(e)) {
                Some(Js::StringLiteral { value: Some(value), .. }) => parts.push(value.clone()),
                _ => return None,
            }
        }
        let separator = if let Some(&argument) = arguments.first() { string_value(tree, Some(argument))? } else { ",".to_string() };
        let effects = self.effects(tree)?;
        if !effects.call_is_foldable(tree, node, Some("list"), None) {
            return None;
        }
        match joined_text(tree, parts, &separator) {
            Ok(text) => Some(make_string_literal(tree, &text)),
            Err(ValueError::TextTooLong) => None,
            Err(_) => None,
        }
    }

    /// `_discarding`: `kept` in place of `node`, preceded by `test` where dropping the latter
    /// would change what the program does.
    fn discarding(&mut self, tree: &mut JsTree, node: NodeId, test: NodeId, kept: Option<NodeId>) -> Option<NodeId> {
        let kept = kept?;
        let receiver_sensitive = if is_invocation_target(tree, node) {
            let model = self.model(tree)?;
            let model = model.borrow();
            let mut in_a_with_body = |tree: &JsTree, n: NodeId| model.stands_in_a_with_body(tree, n);
            callee_form_sensitive(tree, Some(kept), node, &mut in_a_with_body)
        } else {
            false
        };
        if !receiver_sensitive {
            let effects = self.effects(tree)?;
            let cache = self.facts(tree)?;
            let mut read_established = read_established_of(&cache);
            if effects.is_side_effect_free(tree, test, None, None, None, true, true, Some(&mut read_established), false) {
                return Some(kept);
            }
        }
        Some(tree.add(Js::SequenceExpression { expressions: vec![test, kept] }))
    }

    /// `visit_JsConditionalExpression`.
    fn visit_conditional_expression(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let Js::ConditionalExpression { test, consequent, alternate } = tree.kind(node).clone() else { return None };
            let test = test?;
            let cache = this.facts(tree)?;
            let truthy = is_truthy(tree, test, &cache)?;
            this.discarding(tree, node, test, if truthy { consequent } else { alternate })
        })
    }

    /// `visit_JsSequenceExpression`.
    fn visit_sequence_expression(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let Js::SequenceExpression { expressions } = tree.kind(node).clone() else { return None };
            if expressions.is_empty() {
                return None;
            }
            let last = expressions.len() - 1;
            let mut filtered = Vec::new();
            for (index, &expression) in expressions.iter().enumerate() {
                let keep = index == last || !is_simple_expression(tree, expression) || {
                    let effects = this.effects(tree)?;
                    let cache = this.facts(tree)?;
                    let mut read_established = read_established_of(&cache);
                    effects.read_throws(tree, expression, &mut read_established)
                };
                if keep {
                    filtered.push(expression);
                }
            }
            if filtered.len() == expressions.len() {
                return None;
            }
            if filtered.len() == 1 {
                if is_invocation_target(tree, node) {
                    let model = this.model(tree)?;
                    let model = model.borrow();
                    let mut in_a_with_body = |tree: &JsTree, n: NodeId| model.stands_in_a_with_body(tree, n);
                    if callee_form_sensitive(tree, Some(filtered[0]), node, &mut in_a_with_body) {
                        return None;
                    }
                }
                return Some(filtered[0]);
            }
            tree.set_child_list(node, "expressions", filtered);
            this.mark_changed(tree);
            None
        })
    }

    /// `visit_JsParenthesizedExpression`.
    fn visit_parenthesized_expression(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let Js::ParenthesizedExpression { expression, .. } = tree.kind(node) else { return None };
            let inner = (*expression)?;
            if matches!(
                tree.kind(inner),
                Js::SequenceExpression { .. }
                    | Js::FunctionExpression { .. }
                    | Js::ArrowFunctionExpression { .. }
                    | Js::ObjectExpression { .. }
                    | Js::ClassExpression { .. }
            ) {
                return None;
            }
            if parens_required(tree, inner, tree.parent(node), node) {
                return None;
            }
            Some(inner)
        })
    }

    // --------------------------------------------------------------------------------------------
    // Member reads
    // --------------------------------------------------------------------------------------------

    /// `visit_JsMemberExpression`: replace an access by what it reads, where that is decided and
    /// standing in its place means the same thing.
    fn visit_member_expression(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let in_read_position = !is_member_write_target(tree, node);
            let reads_a_value = in_read_position && !is_constructed_or_invoked(tree, node);
            let Js::MemberExpression { object, property, computed, .. } = tree.kind(node).clone() else { return None };
            if !computed {
                if let (Some(base), Some(name)) = (object.filter(|o| matches!(tree.kind(*o), Js::Identifier { .. })), identifier_name(tree, property)) {
                    let names_a_global = this.names_a_global(tree, node).is_some() || this.global_object_alias_base(tree, node);
                    if names_a_global && !this.resolves_to_local(tree, node, &name) && this.alias_collapse_is_sound(tree, node, base, &name) {
                        if in_read_position && !is_invocation_target(tree, node) {
                            return property;
                        }
                        return None;
                    }
                    if frames::failed(tree) {
                        return None;
                    }
                }
            }
            if in_read_position && is_constructed_or_invoked(tree, node) {
                if let Some(constructor) = this.invoked_constructor(tree, node) {
                    return Some(constructor);
                }
            }
            if reads_a_value {
                if let Some(folded) = this.folded_array_length(tree, node) {
                    return Some(folded);
                }
                if let Some(element) = this.literal_array_element(tree, node) {
                    return Some(element);
                }
                if let Some(folded) = this.folded_member(tree, node) {
                    return Some(folded);
                }
                if let Some(character) = this.folded_date_character(tree, node) {
                    return Some(character);
                }
                if let Some(name) = this.folded_own_name(tree, node) {
                    return Some(name);
                }
            }
            if frames::failed(tree) {
                return None;
            }
            if computed && object.is_some() {
                if let Some(property) = property {
                    if let Some(text) = string_value(tree, Some(property)) {
                        if is_valid_property_key(&text) {
                            tree.edit(node, |kind| {
                                if let Js::MemberExpression { computed, .. } = kind {
                                    *computed = false;
                                }
                            });
                            let identifier = tree.add(Js::identifier(text));
                            tree.set_child(node, "property", Some(identifier));
                            this.mark_changed(tree);
                            return None;
                        }
                    }
                }
            }
            None
        })
    }

    /// `_folded_own_name`: the name a function was recorded with where `node` reads it as
    /// `arguments.callee.name` in its own code.
    fn folded_own_name(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        if access_key(tree, node).as_deref() != Some("name") {
            return None;
        }
        let Js::MemberExpression { object, .. } = tree.kind(node) else { return None };
        let callee = strip_parens(tree, *object)?;
        let Js::MemberExpression { object: callee_object, .. } = tree.kind(callee) else { return None };
        let callee_object = *callee_object;
        if access_key(tree, callee).as_deref() != Some("callee") {
            return None;
        }
        let read = strip_parens(tree, callee_object)?;
        if identifier_name(tree, Some(read)).as_deref() != Some("arguments") {
            return None;
        }
        let function = receiver_owner(tree, callee)?;
        if !matches!(tree.kind(function), Js::FunctionExpression { .. } | Js::FunctionDeclaration { .. }) {
            return None;
        }
        let name = recorded_function_name(tree, function)?;
        let model = self.model(tree)?;
        {
            let model = model.borrow();
            let tree_ref: &JsTree = tree;
            if !model.reading_the_code_below(tree_ref, function, || arguments_callee_is_its_function(tree_ref, &model, function, read)) {
                return None;
            }
        }
        let effects = self.effects(tree)?;
        if !effects.function_keeps_its_name(tree, function) {
            return None;
        }
        folded_literal(tree, &Value::Str(name))
    }

    /// `visit_JsProperty`.
    fn visit_property(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let Js::Property { key, computed, method, .. } = tree.kind(node).clone() else { return None };
            if computed {
                if let Some(key) = key {
                    if let Some(text) = string_value(tree, Some(key)) {
                        if is_valid_property_key(&text) && (method || text != "__proto__") {
                            tree.edit(node, |kind| {
                                if let Js::Property { computed, .. } = kind {
                                    *computed = false;
                                }
                            });
                            let identifier = tree.add(Js::identifier(text));
                            tree.set_child(node, "key", Some(identifier));
                            this.mark_changed(tree);
                        }
                    }
                }
            }
            None
        })
    }

    /// `_fresh_object_type`: the `typeof` of the object `operand` allocates, when creating it
    /// has no other effect.
    fn fresh_object_type(&mut self, tree: &mut JsTree, operand: Option<NodeId>) -> Option<&'static str> {
        let kind = allocated_object_type(tree, operand)?;
        let node = strip_parens(tree, operand)?;
        let effects = self.effects(tree)?;
        let cache = self.facts(tree)?;
        let mut read_established = read_established_of(&cache);
        let free = effects.is_side_effect_free(tree, node, None, None, None, true, true, Some(&mut read_established), false);
        free.then_some(kind)
    }

    /// `_member_key`: the property name the access at `node` reads, or `None` when nothing
    /// decides it.
    fn member_key(&mut self, tree: &mut JsTree, node: NodeId) -> Option<String> {
        let Js::MemberExpression { property, computed, .. } = tree.kind(node).clone() else { return None };
        if !computed {
            return identifier_name(tree, property);
        }
        let key = self.denoted(tree, property)?;
        let cache = self.facts(tree)?;
        let effects = self.effects(tree)?;
        let key = {
            let mut uninterceptable = uninterceptable_of(&cache);
            let mut effect_model = |_: &mut JsTree| effects.clone();
            converted_operand(tree, &key, &mut uninterceptable, Some(&mut effect_model), true)?
        };
        to_string(tree, &key).ok()
    }

    /// `_invoked_constructor`: the global name of the constructor the read `node` reaches where
    /// it is called or constructed with.
    fn invoked_constructor(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let value = self.denoted(tree, Some(node))?;
        let Value::Builtin(function) = value else { return None };
        self.written_constructor(tree, node, function.name.as_str(), function.is_constructor)
    }

    /// `_literal_array_element`: the element an array literal of literals holds at the index a
    /// numeric literal names, handed back as the node the file spelled it with.
    fn literal_array_element(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let Js::MemberExpression { object, property, computed, .. } = tree.kind(node) else { return None };
        if !computed {
            return None;
        }
        let Some(Js::ArrayExpression { elements, .. }) = object.map(|o| tree.kind(o)) else { return None };
        let Some(Js::NumericLiteral { value, .. }) = property.map(|p| tree.kind(p)) else { return None };
        let index = exact_integer(*value)?;
        if index < BigInt::from(0) || index >= BigInt::from(elements.len()) {
            return None;
        }
        if !elements.iter().all(|e| e.is_some_and(|e| is_literal(tree, e))) {
            return None;
        }
        let index: usize = index.try_into().ok()?;
        elements[index]
    }

    /// `_folded_member`: the value a property read off a decided value denotes, as a node.
    fn folded_member(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            let value = this.denoted(tree, Some(node))?;
            if matches!(value, Value::Str(_)) && this.stands_in_a_directive_prologue(tree, node) {
                return None;
            }
            this.written(tree, node, &value)
        })
    }

    /// `_folded_date_character`: the character a read at a decided index off `p + Date()` holds
    /// whatever the time.
    fn folded_date_character(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let Js::MemberExpression { object, property, computed, .. } = tree.kind(node).clone() else { return None };
        if !computed {
            return None;
        }
        let concatenation = strip_parens(tree, object)?;
        let Js::BinaryExpression { left, operator, right } = tree.kind(concatenation).clone() else { return None };
        if operator != "+" {
            return None;
        }
        let call = strip_parens(tree, right)?;
        let Js::CallExpression { callee, arguments, optional, .. } = tree.kind(call).clone() else { return None };
        if optional || !arguments.is_empty() {
            return None;
        }
        let model = self.model(tree)?;
        let engine = model.borrow().environment().engine();
        let engine = engine?;
        clock_window(options_of(&self.state))?;
        let effects = self.effects(tree)?;
        if effects.trusted_intrinsic(tree, callee).as_deref() != Some("Date") {
            return None;
        }
        let prefix = self.denoted(tree, left)?;
        if !converts_uninterceptably(&prefix) {
            return None;
        }
        let key = self.denoted(tree, property)?;
        if !converts_uninterceptably(&key) {
            return None;
        }
        let key = to_string(tree, &key).ok()?;
        let index = canonical_array_index(&key)?;
        let text: Vec<char> = to_string(tree, &prefix).ok()?.chars().collect();
        let character = if (index as u128) < text.len() as u128 {
            Some(text[index as usize])
        } else {
            engine.date_character((index - text.len() as u64) as i64)
        };
        let character = character?;
        if self.stands_in_a_directive_prologue(tree, node) {
            return None;
        }
        Some(make_string_literal(tree, &character.to_string()))
    }

    /// `_stands_in_a_directive_prologue`: whether `node` is the whole of a statement that a
    /// Directive Prologue would take in were it spelled as a string literal.
    fn stands_in_a_directive_prologue(&mut self, tree: &mut JsTree, node: NodeId) -> bool {
        let Some(statement) = enclosing_operator(tree, node) else { return false };
        let Js::ExpressionStatement { expression, .. } = tree.kind(statement) else { return false };
        if strip_parens(tree, *expression) != Some(node) {
            return false;
        }
        let Some(model) = self.model(tree) else { return false };
        let answer = model.borrow().joins_the_directive_prologue(tree, statement);
        answer
    }

    /// `_folded_array_length`: the `length` of an array literal, as a node, or `None` when the
    /// literal does not decide it.
    fn folded_array_length(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        if self.member_key(tree, node).as_deref() != Some("length") {
            return None;
        }
        let Js::MemberExpression { object, .. } = tree.kind(node) else { return None };
        let array = strip_parens(tree, *object)?;
        let Js::ArrayExpression { elements, .. } = tree.kind(array) else { return None };
        if elements.iter().flatten().any(|&e| matches!(tree.kind(e), Js::SpreadElement { .. })) {
            return None;
        }
        if !elements.iter().all(|e| e.is_none_or(|e| is_literal(tree, e))) {
            return None;
        }
        let count = elements.len();
        value_to_node(tree, &Value::Number(count as f64))
    }

    /// `_builtin_arguments`: the values of the arguments of `node` for a call of `builtin`, or
    /// `None` where one of them denotes nothing or may convert through a method the program
    /// replaced.
    fn builtin_arguments(&mut self, tree: &mut JsTree, node: NodeId, builtin: &RegisteredBuiltin) -> Option<Vec<Value>> {
        let Js::CallExpression { arguments, .. } = tree.kind(node).clone() else { return None };
        let mut args = Vec::new();
        for argument in arguments {
            let value = if builtin.reads_strings {
                let value = self.denoted(tree, Some(argument))?;
                let cache = self.facts(tree)?;
                let effects = self.effects(tree)?;
                let mut uninterceptable = uninterceptable_of(&cache);
                let mut effect_model = |_: &mut JsTree| effects.clone();
                converted_operand(tree, &value, &mut uninterceptable, Some(&mut effect_model), true)?
            } else {
                let model = self.model(tree)?;
                let cache = self.facts(tree)?;
                let model = model.borrow();
                let mut uninterceptable = uninterceptable_of(&cache);
                let value = denoted_value(tree, Some(argument), &model, &mut uninterceptable, None, None)?;
                if !uninterceptable(tree, &value) {
                    return None;
                }
                value
            };
            args.push(value);
        }
        Some(args)
    }

    // --------------------------------------------------------------------------------------------
    // Unary operators
    // --------------------------------------------------------------------------------------------

    /// `_deletion_answer`: the value the `delete` at `node` gives where it changes nothing
    /// anything reads, or `None` where the `delete` stays.
    fn deletion_answer(&mut self, tree: &mut JsTree, node: NodeId) -> Option<bool> {
        let Js::UnaryExpression { operand, .. } = tree.kind(node) else { return None };
        let member = strip_parens(tree, *operand)?;
        let Js::MemberExpression { object, .. } = tree.kind(member) else { return None };
        let base = *object;
        let key = key_text(tree, member)?;
        let base = base.filter(|b| matches!(tree.kind(*b), Js::Identifier { .. }))?;
        let model = self.model(tree)?;
        let binding = model.borrow().resolve(tree, base)?;
        let kind = {
            let model = model.borrow();
            let tree_ref: &JsTree = tree;
            model.reading_the_values_of(tree_ref, binding, || fresh_container(tree_ref, &model, binding))
        };
        let kind = kind?;
        let effects = self.effects(tree)?;
        if !effects.binding_is_immutable_container(tree, binding, None, Some(base), false) {
            return None;
        }
        let model = self.model(tree)?;
        let model = model.borrow();
        let tree_ref: &JsTree = tree;
        if !model.reading_the_references_of(tree_ref, binding, || only_other_keys_read(tree_ref, &model, binding, base, &key)) {
            return None;
        }
        if kind == "JsArrayExpression" && key == "length" {
            return if model.may_run_as_strict(tree, node) { None } else { Some(false) };
        }
        Some(true)
    }

    /// `_typeof_of_global_read`: the string `typeof <operand>` yields when `operand` is a bare
    /// read of a global name the run's host settles.
    fn typeof_of_global_read(&mut self, tree: &mut JsTree, operand: Option<NodeId>) -> Option<&'static str> {
        let node = strip_parens(tree, operand)?;
        let name = identifier_name(tree, Some(node))?;
        let cache = self.facts(tree)?;
        let trust = cache.with(|c| c.trust_at(tree, node));
        let trust = fail_on(tree, trust)?;
        trust.global_typeof(tree, &name)
    }

    /// `visit_JsUnaryExpression`: fold a unary operator against its operand.
    fn visit_unary_expression(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let Js::UnaryExpression { operator, operand, .. } = tree.kind(node).clone() else { return None };
            operand?;
            if operator == "delete" {
                let answer = this.deletion_answer(tree, node)?;
                return Some(boolean(tree, answer));
            }
            if let Some(kind) = this.fresh_object_type(tree, operand) {
                if operator == "typeof" {
                    return Some(make_string_literal(tree, kind));
                }
                if operator == "!" {
                    return Some(boolean(tree, false));
                }
            }
            if operator == "typeof" {
                if let Some(typed) = this.typeof_of_global_read(tree, operand) {
                    return Some(make_string_literal(tree, typed));
                }
            }
            if frames::failed(tree) {
                return None;
            }
            let value = this.denoted(tree, Some(node))?;
            this.written(tree, node, &value)
        })
    }

    /// `visit_JsStringLiteral`: spell a literal the shortest way that denotes the same text,
    /// where the spelling it was given states nothing of its own.
    fn visit_string_literal(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            let Js::StringLiteral { value: Some(value), raw, terminated: true } = tree.kind(node).clone() else { return None };
            let quote = raw.chars().next().unwrap_or('\'');
            let rebuilt = format!("{quote}{}{quote}", escape_js_string(&value, quote));
            if rebuilt == raw {
                return None;
            }
            let chars: Vec<char> = rebuilt.chars().collect();
            let inner: String = if chars.len() >= 2 { chars[1..chars.len() - 1].iter().collect() } else { String::new() };
            let body = tree.kind(node).string_body().unwrap_or_default();
            if spelling_states(&inner) != spelling_states(&body) {
                return None;
            }
            tree.edit(node, |kind| {
                if let Js::StringLiteral { raw, .. } = kind {
                    *raw = rebuilt;
                }
            });
            this.mark_changed(tree);
            None
        })
    }

    /// `visit_JsLogicalExpression`.
    fn visit_logical_expression(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        self.framed(tree, |this, tree| {
            generic_visit(this, tree, node);
            if frames::failed(tree) {
                return None;
            }
            let Js::LogicalExpression { left, operator, right } = tree.kind(node).clone() else { return None };
            let (Some(left), Some(right)) = (left, right) else { return None };
            if operator == "||" {
                let effects = this.effects(tree)?;
                if effects.intrinsic_of(tree, Some(left)).is_some() {
                    return Some(left);
                }
                if frames::failed(tree) {
                    return None;
                }
            }
            if operator == "??" {
                let model = this.model(tree)?;
                let cache = this.facts(tree)?;
                let nullish = {
                    let model = model.borrow();
                    let mut uninterceptable = uninterceptable_of(&cache);
                    is_nullish(tree, left, &model, &mut uninterceptable)?
                };
                return if nullish { this.discarding(tree, node, left, Some(right)) } else { Some(left) };
            }
            let cache = this.facts(tree)?;
            let truthy = is_truthy(tree, left, &cache)?;
            match operator.as_str() {
                "&&" => {
                    if truthy {
                        this.discarding(tree, node, left, Some(right))
                    } else {
                        Some(left)
                    }
                }
                "||" => {
                    if truthy {
                        Some(left)
                    } else {
                        this.discarding(tree, node, left, Some(right))
                    }
                }
                _ => None,
            }
        })
    }
}

/// `_written_only_through`: whether `binding` is written, and every write of it is a member
/// access off the bare name `base`.
fn written_only_through(tree: &JsTree, model: &SemanticModel, binding: BindingId, base: &str) -> bool {
    let record = &model.arena[binding];
    let writes: Vec<NodeId> = record.writes.iter().chain(record.indefinite_writes.iter()).copied().collect();
    for &write in &writes {
        if matches!(tree.kind(write), Js::MemberExpression { .. }) {
            model.read_around(tree, write);
        }
    }
    !writes.is_empty()
        && writes.iter().all(|&write| match tree.kind(write) {
            Js::MemberExpression { object, .. } => identifier_name(tree, strip_parens(tree, *object)).as_deref() == Some(base),
            _ => false,
        })
}

/// `_bounded_members`: where the one value of `binding` has a property set bounded by its type,
/// that type and the members it answers for before a program writes any.
fn bounded_members(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<(&'static str, Members)> {
    let value = model.singular_value(tree, Some(binding))?;
    match tree.kind(value) {
        Js::ArrowFunctionExpression { .. } => Some(("JsFunctionExpression", Members::FunctionWithoutAPrototype)),
        Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. } => {
            let kind = tree.kind(value);
            if model.reading_the_code_of(tree, value, || kind.function_is_async() && !kind.function_is_generator()) {
                Some(("JsFunctionExpression", Members::FunctionWithoutAPrototype))
            } else {
                Some(("JsFunctionExpression", Members::Function))
            }
        }
        Js::ClassDeclaration { .. } | Js::ClassExpression { .. } => {
            if !model.reading_the_code_of(tree, value, || declares_nothing(tree, value)) {
                return None;
            }
            Some(("JsFunctionExpression", Members::Function))
        }
        Js::ObjectExpression { properties, .. } if properties.is_empty() => Some(("dict", Members::Object)),
        _ => None,
    }
}

/// `_own_property_state`: the own-property stores on the value of `binding` that no `delete` can
/// undo, each as the key it installs and the value it stores, and whether the value receives any
/// own-property store at all.
fn own_property_state(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<(Vec<(String, NodeId)>, bool)> {
    let mut stores: Vec<(String, NodeId)> = Vec::new();
    let mut deleted: HashSet<String> = HashSet::new();
    let mut unbounded_delete = false;
    let mut any_store = false;
    for reference in model.references(tree, binding, None) {
        let member = tree.parent(reference);
        let is_object = matches!(member.map(|m| tree.kind(m)), Some(Js::MemberExpression { object: Some(o), .. }) if *o == reference);
        if !is_object {
            if matches!(tree.kind(reference), Js::Identifier { .. }) && reference_role(tree, reference) == Role::Write {
                continue;
            }
            if let Some(holder) = enclosing_operator(tree, reference) {
                if let Js::BinaryExpression { operator, right, .. } = tree.kind(holder) {
                    if operator == "in" && strip_parens(tree, *right) == Some(reference) {
                        continue;
                    }
                }
            }
            return None;
        }
        let member = member.unwrap();
        let name = key_text(tree, member);
        if name.as_deref() == Some("__proto__") {
            return None;
        }
        let parent = tree.parent(member);
        let parent_kind = parent.map(|p| tree.kind(p));
        match parent_kind {
            Some(Js::AssignmentExpression { left, operator, right }) if strip_parens(tree, *left) == Some(member) => {
                let name = name?;
                any_store = true;
                if matches!(tree.kind(reference), Js::Identifier { .. }) && !is_logical_assignment_operator(operator) {
                    if let Some(right) = right {
                        stores.push((name, *right));
                    }
                }
            }
            Some(Js::UnaryExpression { operator, operand, .. }) if operator == "delete" && strip_parens(tree, *operand) == Some(member) => match name {
                None => unbounded_delete = true,
                Some(name) => {
                    deleted.insert(name);
                }
            },
            _ => {
                if is_member_write_target(tree, member) || is_invocation_target(tree, member) || name.is_none() {
                    return None;
                }
            }
        }
    }
    if unbounded_delete {
        return Some((Vec::new(), any_store));
    }
    Some((stores.into_iter().filter(|(name, _)| !deleted.contains(name)).collect(), any_store))
}

/// `_fresh_container`: where `binding` is declared once and never written, and its one value is
/// a fresh array or object literal none of whose members runs an accessor, the type of that
/// literal.
fn fresh_container(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<&'static str> {
    let record = &model.arena[binding];
    if !record.writes.is_empty() || record.declarations.len() != 1 {
        return None;
    }
    let value = model.singular_value(tree, Some(binding))?;
    match tree.kind(value) {
        Js::ObjectExpression { .. } => {
            if object_member_access_runs_accessor(tree, value) {
                None
            } else {
                Some("JsObjectExpression")
            }
        }
        Js::ArrayExpression { .. } => Some("JsArrayExpression"),
        _ => None,
    }
}

/// `_only_other_keys_read`: whether every reference of `binding` other than `base` reads,
/// plainly, a key other than `key` the key reader of the pass reads.
fn only_other_keys_read(tree: &JsTree, model: &SemanticModel, binding: BindingId, base: NodeId, key: &str) -> bool {
    for reference in model.references(tree, binding, None) {
        if reference == base {
            continue;
        }
        let Some(access) = tree.parent(reference) else { return false };
        if !matches!(tree.kind(access), Js::MemberExpression { object: Some(o), .. } if *o == reference) {
            return false;
        }
        match key_text(tree, access) {
            None => return false,
            Some(text) if text == key => return false,
            _ => {}
        }
        if container_reference_role(tree, reference) != ContainerRole::MemberRead {
            return false;
        }
    }
    true
}

impl Transformer<Js> for JsSimplifications {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    /// `visit`: visit `node`, and make a renewal due where the replacement a fold returns for it
    /// reads as a key `node` did not read as, and that key shows the held models a fact. A
    /// replacement returned while a renewal is due is written in its place at once, unless it is
    /// the root of the unit looked at.
    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        let replacement = unit_visit(self, tree, node)?;
        if frames::failed(tree) {
            return Some(replacement);
        }
        if !self.renewal_due {
            if let Some(value) = expression_key(tree, Some(replacement)) {
                if expression_key(tree, Some(node)).as_deref() != Some(value.as_str()) {
                    let string = static_string(tree, Some(replacement)).is_some();
                    if let Some(held) = self.held_models(tree) {
                        let model = held.with(|c| c.model(tree));
                        if let Some(model) = fail_on(tree, model) {
                            let shows = model.borrow().literal_shows_a_name(tree, node, &value, string);
                            self.renewal_due = shows;
                        }
                    }
                }
            }
        }
        if self.renewal_due && Some(node) != self.units.visited_unit() {
            tree.replace_in_parent(node, replacement);
        }
        Some(replacement)
    }
}

impl PinnedTransformer for JsSimplifications {
    fn pinned_state(&self) -> &PinnedState {
        &self.pinned
    }

    fn pinned_state_mut(&mut self) -> &mut PinnedState {
        &mut self.pinned
    }

    fn reads(&self) -> &'static [&'static str] {
        &["model", "intrinsic_writes", "effects", "dominance", "assignment", "tampering"]
    }

    fn forget_edits(&mut self) {
        self.renewal_due = false;
        self.undecided = HashSet::new();
    }
}

impl PinnedUnitTransformer for JsSimplifications {
    fn renews_after_edits(&self) -> bool {
        self.renewal_due
    }
}

impl UnitTransformer<Js> for JsSimplifications {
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
        "JsSimplifications"
    }

    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        pinned_unit_run(self, tree, program);
    }

    fn renewal_pending(&mut self, tree: &mut JsTree) -> bool {
        pinned_renewal_pending(self, tree)
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        match tree.kind(node) {
            Js::Script { .. } => visit_script(self, tree, node),
            Js::BinaryExpression { .. } => self.visit_binary_expression(tree, node),
            Js::CallExpression { .. } => self.visit_call_expression(tree, node),
            Js::ConditionalExpression { .. } => self.visit_conditional_expression(tree, node),
            Js::SequenceExpression { .. } => self.visit_sequence_expression(tree, node),
            Js::ParenthesizedExpression { .. } => self.visit_parenthesized_expression(tree, node),
            Js::MemberExpression { .. } => self.visit_member_expression(tree, node),
            Js::Property { .. } => self.visit_property(tree, node),
            Js::UnaryExpression { .. } => self.visit_unary_expression(tree, node),
            Js::StringLiteral { .. } => self.visit_string_literal(tree, node),
            Js::LogicalExpression { .. } => self.visit_logical_expression(tree, node),
            _ => generic_visit(self, tree, node),
        }
    }
}

impl JsUnitTransformer for JsSimplifications {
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
    fn replays_the_reference() {
        crate::scripts::js::deobfuscation::sequences::replay::replay("simplify");
    }
}
