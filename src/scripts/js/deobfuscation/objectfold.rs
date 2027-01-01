//! A port of `refinery.lib.scripts.js.deobfuscation.objectfold`: inline properties of
//! locally-defined constant object literals.
//!
//! When the obfuscator lifts string literals and operator wrappers into a local object, this
//! transformer detects the pattern and replaces all member-access reads with the inlined property
//! values. Function-valued properties that are trivial wrappers are inlined at the call site.
//!
//! Port notes: the read paths of the semantic model whose block edits the tree or builds models
//! are written as the note followed by the block, which is what a read path does. The held models
//! are a `Shared<ModelCache>`; a model borrow is never held across a renewal.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{ModelCache, SharedModel};
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::{
    is_direct_eval_call, is_invocation_target, is_use_position, reference_role, strict_at, timer_callee_name,
    walk_receiver_scope, BindingId, Role, ScopeId, SemanticModel,
};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    access_key, cached, expression_a_call_answers, get_body, is_literal, make_undefined_expression,
    noting_the_code_of_the_functions_in, pinned_renewal_pending, pinned_unit_run, property_key, property_provably_absent,
    references_receiver_this, remove_declarator, scope_nested_stops, scope_unit_look, spelled_for_the_position,
    try_inline_trivial_function, value_landing, Landing, PinnedState, PinnedTransformer, PinnedUnitTransformer, SCOPE_REACH,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::keys::{concatenation_spells, expression_key, unheld_knowing, Names};
use crate::scripts::js::model::{object_sets_prototype, static_string, strip_parens, Js, JsTree, PropertyKind};

/// A map from key to value node, in the order of the literal (`dict[str, Node]`).
pub type PropertyMap = IndexMap<String, NodeId>;

/// `_names_in`: every name the code `node` spells.
fn names_in(tree: &JsTree, node: NodeId) -> Vec<NodeId> {
    tree.walk(node).into_iter().filter(|&inner| matches!(tree.kind(inner), Js::Identifier { .. })).collect()
}

/// `_build_property_map`: a map from string key to value node for every property of the object
/// literal, each value stripped of its parentheses; `None` where a property cannot be keyed.
pub fn build_property_map(tree: &JsTree, obj: NodeId) -> Option<PropertyMap> {
    let Js::ObjectExpression { properties, .. } = tree.kind(obj) else { return None };
    let mut result = PropertyMap::new();
    for &prop in properties {
        let Js::Property { kind, value, .. } = tree.kind(prop) else { return None };
        if *kind != PropertyKind::Init {
            return None;
        }
        let key = property_key(tree, prop);
        let value = strip_parens(tree, *value);
        let (Some(key), Some(value)) = (key, value) else { return None };
        result.insert(key, value);
    }
    Some(result)
}

/// `_code_it_cannot_read_may_name`.
fn code_it_cannot_read_may_name(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> bool {
    !model.reflection_surface_sites(tree, binding).into_iter().all(|site| model.runs_code_naming_nothing_of_the_file(tree, site))
}

/// `_object_binds_this`.
fn object_binds_this(tree: &JsTree, prop_map: &PropertyMap) -> bool {
    prop_map.values().any(|&value| references_receiver_this(tree, value))
}

/// `_a_method_call_may_hand_on_its_receiver`.
fn a_method_call_may_hand_on_its_receiver(tree: &JsTree, model: &SemanticModel, binding: BindingId, prop_map: &PropertyMap) -> bool {
    let mut answers: HashMap<String, bool> = HashMap::new();
    for read in model.reads_of(binding) {
        let Some(member) = tree.parent(read) else { continue };
        let Js::MemberExpression { object, .. } = tree.kind(member) else { continue };
        if *object != Some(read) || !is_invocation_target(tree, member) {
            continue;
        }
        let called_keys: Vec<String> = match access_key(tree, member) {
            None => prop_map.keys().cloned().collect(),
            Some(key) if prop_map.contains_key(&key) => vec![key],
            Some(_) => Vec::new(),
        };
        for called in called_keys {
            let answer = match answers.get(&called) {
                Some(&known) => known,
                None => {
                    let answer = may_read_its_receiver(tree, model, prop_map[&called]);
                    answers.insert(called.clone(), answer);
                    answer
                }
            };
            if answer {
                return true;
            }
        }
    }
    false
}

/// `_may_read_its_receiver`.
fn may_read_its_receiver(tree: &JsTree, model: &SemanticModel, value: NodeId) -> bool {
    if tree.kind(value).is_function() {
        return model.reading_the_code_below(tree, value, || model.function_reads_its_receiver(tree, value));
    }
    if !matches!(tree.kind(value), Js::Identifier { .. }) {
        return true;
    }
    let Some(holder) = model.resolve(tree, value) else { return true };
    model.reading_the_values_of(tree, holder, || {
        let (values, complete) = model.binding_values(tree, Some(holder), false);
        if !complete || values.is_empty() {
            return true;
        }
        values.into_iter().any(|stored| match strip_parens(tree, Some(stored)) {
            Some(function) if tree.kind(function).is_function() => {
                model.reading_the_code_below(tree, function, || model.function_reads_its_receiver(tree, function))
            }
            _ => true,
        })
    })
}

/// `_function_observes_its_identity`.
fn function_observes_its_identity(tree: &JsTree, func: NodeId) -> bool {
    let own = match tree.kind(func) {
        Js::FunctionExpression { id, .. } => *id,
        _ => None,
    };
    if let Some(own) = own {
        if let Some(name) = tree.kind(own).identifier_name() {
            let found = tree.walk(func).into_iter().any(|node| {
                matches!(tree.kind(node), Js::Identifier { name: n, .. } if n == name) && node != own && is_use_position(tree, node)
            });
            if found {
                return true;
            }
        }
    }
    for node in walk_receiver_scope(tree, func) {
        let Js::MemberExpression { object: Some(object), .. } = tree.kind(node) else { continue };
        let base = strip_parens(tree, Some(*object));
        if base.and_then(|b| tree.kind(b).identifier_name()) != Some("arguments")
            || !matches!(base.map(|b| tree.kind(b)), Some(Js::Identifier { .. }))
        {
            continue;
        }
        match access_key(tree, node) {
            None => return true,
            Some(key) if key == "callee" => return true,
            _ => {}
        }
    }
    false
}

/// `_free_external_bindings`: each free identifier of `value` in a use position with the binding
/// it resolves to, but the ones bound inside the value. `nodes` are the nodes looked at, every
/// node of the value where not given.
fn free_external_bindings(tree: &JsTree, model: &SemanticModel, value: NodeId, nodes: Option<Vec<NodeId>>) -> Vec<(NodeId, Option<BindingId>)> {
    let nodes = nodes.unwrap_or_else(|| tree.walk(value));
    let inside: HashSet<NodeId> = nodes.iter().copied().collect();
    let mut free = Vec::new();
    for node in nodes {
        if !matches!(tree.kind(node), Js::Identifier { .. }) || !model.is_reference(tree, node) {
            continue;
        }
        let binding = model.resolve(tree, node);
        if let Some(b) = binding {
            if model.arena[b].declared_among(&model.arena, &inside) {
                continue;
            }
        }
        free.push((node, binding));
    }
    free
}

/// `_resolves_consistently`.
fn resolves_consistently(tree: &JsTree, model: &SemanticModel, dest: Option<ScopeId>, free: &[(NodeId, Option<BindingId>)]) -> bool {
    free.iter().all(|&(node, binding)| {
        let name = tree.kind(node).identifier_name().unwrap_or("");
        binding == model.looked_up_from(tree, name, dest)
    })
}

/// `_statement_holding`: the innermost statement `node` stands in, or the unit root above it
/// where that comes first.
fn statement_holding(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        let kind = tree.kind(c);
        if kind.is_statement() || (MODEL_UNITS.nested_kind)(kind) {
            break;
        }
        cursor = tree.parent(c);
    }
    cursor
}

/// `_copy_is_inert`.
fn copy_is_inert(tree: &mut JsTree, held: &Shared<ModelCache>, value: NodeId, landing: Option<Landing>, handed: bool) -> Option<bool> {
    let landing = match landing {
        None | Some(Landing::Elsewhere) => return Some(true),
        Some(landing) => landing,
    };
    if landing == Landing::Callee {
        let model = cached(tree, held, |c, tree| c.model(tree))?;
        let known = model.borrow().assumed_keys.known.clone();
        let assumptions = unheld_knowing(&known);
        return Some(timer_callee_name(tree, Some(value), &assumptions, None).is_none());
    }
    if landing == Landing::Key {
        return Some(false);
    }
    if landing == Landing::Argument && handed {
        return Some(true);
    }
    if is_literal(tree, value) {
        return Some(true);
    }
    if landing == Landing::Binding || landing == Landing::Argument {
        let writes = cached(tree, held, |c, tree| c.intrinsic_writes(tree))?;
        let model = cached(tree, held, |c, tree| c.model(tree))?;
        let follows = writes.follows_only_through_bindings(tree, &model.borrow(), value);
        return Some(!follows);
    }
    Some(false)
}

/// `_an_inlined_call_is_inert`.
fn an_inlined_call_is_inert(tree: &mut JsTree, held: &Shared<ModelCache>, func: NodeId, call: NodeId) -> Option<bool> {
    let answered = expression_a_call_answers(tree, func).expect("a call is inlined only where it answers an expression");
    let arguments: Vec<NodeId> = match tree.kind(call) {
        Js::CallExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    };
    let passed: HashMap<String, NodeId> = answered.param_names.iter().cloned().zip(arguments).collect();
    let where_the_call_lands = value_landing(tree, call, None);
    let answer = *answered.parts.last().unwrap();
    for &part in &answered.parts {
        for node in tree.walk(part) {
            let mut landing = value_landing(tree, node, Some(part));
            if landing.is_none() && part != answer {
                landing = Some(Landing::Elsewhere);
            } else if landing.is_none() {
                landing = where_the_call_lands;
                if landing == Some(Landing::Key) && static_string(tree, Some(node)).is_some() {
                    return Some(false);
                }
            }
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !is_use_position(tree, node) {
                continue;
            }
            let inert = match passed.get(name) {
                None => copy_is_inert(tree, held, node, landing, false)?,
                Some(&argument) => copy_is_inert(tree, held, argument, landing, true)?,
            };
            if !inert {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// `_spells_a_string_read_anywhere`.
fn spells_a_string_read_anywhere(tree: &JsTree, node: NodeId, unseen: &HashSet<String>) -> bool {
    if unseen.is_empty() {
        return false;
    }
    let concatenations: Vec<NodeId> = tree
        .walk(node)
        .into_iter()
        .filter(|&joined| matches!(tree.kind(joined), Js::BinaryExpression { operator, .. } if operator == "+"))
        .collect();
    unseen.iter().any(|name| concatenation_spells(tree, &concatenations, name))
}

/// `_plain_call_of`: the call `member` is the callee of, if any.
fn plain_call_of(tree: &JsTree, member: NodeId) -> Option<NodeId> {
    let parent = tree.parent(member)?;
    match tree.kind(parent) {
        Js::CallExpression { callee, .. } if *callee == Some(member) => Some(parent),
        _ => None,
    }
}

/// `_runs_code_in_its_scope`.
fn runs_code_in_its_scope(tree: &JsTree, model: &SemanticModel, value: NodeId) -> bool {
    !model.trust_eval() && tree.walk(value).into_iter().any(|node| is_direct_eval_call(tree, node))
}

/// `_Folded`.
#[derive(Clone, Debug)]
pub struct Folded {
    pub changed: bool,
    pub can_remove: bool,
    pub removed: Vec<NodeId>,
}

/// What `_decide` answers: a fold, `_Renewal.DUE`, or `None`.
enum Decision {
    Folded(Folded),
    RenewalDue,
}

/// `_Answers`: whether a value's names resolve at a destination as at the literal, as one
/// semantic model answers it, remembered per value and destination.
pub struct Answers {
    pub model: SharedModel,
    free: RefCell<HashMap<NodeId, Rc<Vec<(NodeId, Option<BindingId>)>>>>,
    consistent: RefCell<HashMap<(NodeId, Option<ScopeId>), bool>>,
}

impl Answers {
    pub fn new(model: SharedModel) -> Answers {
        Answers { model, free: RefCell::new(HashMap::new()), consistent: RefCell::new(HashMap::new()) }
    }

    /// `resolve_consistently`.
    pub fn resolve_consistently(&self, tree: &JsTree, value: NodeId, dest: Option<ScopeId>) -> bool {
        let key = (value, dest);
        if let Some(&known) = self.consistent.borrow().get(&key) {
            return known;
        }
        let model = self.model.borrow();
        let known = self.free.borrow().get(&value).cloned();
        let free = match known {
            Some(free) => free,
            None => {
                let free = Rc::new(free_external_bindings(tree, &model, value, None));
                self.free.borrow_mut().insert(value, free.clone());
                free
            }
        };
        let consistent = resolves_consistently(tree, &model, dest, &free);
        self.consistent.borrow_mut().insert(key, consistent);
        consistent
    }
}

/// `JsObjectFold`: inline properties of locally-defined constant objects.
#[derive(Default)]
pub struct JsObjectFold {
    state: TransformerState,
    units: UnitState<Js>,
    pinned: PinnedState,
    inserted_bindings: HashSet<BindingId>,
    inserted_names: HashSet<String>,
    edited_statements: HashSet<NodeId>,
    detached: HashSet<NodeId>,
    outdated: bool,
}

impl JsObjectFold {
    pub fn new() -> Self {
        Self::default()
    }

    fn model_of(tree: &mut JsTree, held: &Shared<ModelCache>) -> Option<SharedModel> {
        cached(tree, held, |c, tree| c.model(tree))
    }

    /// `_facts`: the held models, renewed first where an edit since the last renewal outdated
    /// them.
    fn facts(&mut self, tree: &mut JsTree) -> Option<Shared<ModelCache>> {
        if self.outdated {
            self.renew_models(tree);
        }
        self.held_models(tree)
    }

    /// `_answers`: the scope answers of the held semantic model, kept beside it.
    fn answers(&mut self, tree: &mut JsTree) -> Option<Rc<Answers>> {
        let models = self.held_models(tree)?;
        let model = Self::model_of(tree, &models)?;
        Some(models.with(|c| c.beside(tree, "model", "_Answers", move |_, _| Answers::new(model))))
    }

    /// `_replace`: replace `old` with `new`, recording the statement `old` stood in, the names it
    /// spelled, and what each name `new` spells reaches there.
    fn replace(&mut self, tree: &mut JsTree, model: &SharedModel, old: NodeId, new: NodeId) {
        let statement = statement_holding(tree, old);
        let reached: HashMap<String, Option<BindingId>> = {
            let model = model.borrow();
            let scope = model.scope_of(old);
            let mut reached = HashMap::new();
            for node in tree.walk(new) {
                if let Js::Identifier { name, .. } = tree.kind(node) {
                    reached.insert(name.clone(), model.lookup(tree, name, scope, false, &[]));
                }
            }
            noting_the_code_of_the_functions_in(tree, &model, &[old]);
            reached
        };
        let removed = names_in(tree, old);
        if !tree.replace_in_parent(old, new) {
            return;
        }
        if let Some(statement) = statement {
            self.edited_statements.insert(statement);
        }
        self.detached.extend(removed);
        for node in tree.walk(new) {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !is_use_position(tree, node) {
                continue;
            }
            match reached.get(name).copied().flatten() {
                None => {
                    if reference_role(tree, node) != Role::Read {
                        self.inserted_names.insert(name.clone());
                    }
                }
                Some(binding) => {
                    self.inserted_bindings.insert(binding);
                }
            }
        }
    }

    /// `_names`.
    fn names(&self, tree: &JsTree, binding: Option<BindingId>, name: NodeId) -> bool {
        binding.is_some_and(|b| self.inserted_bindings.contains(&b))
            || tree.kind(name).identifier_name().is_some_and(|n| self.inserted_names.contains(n))
    }

    /// `_edited_around`.
    fn edited_around(&self, tree: &JsTree, model: &SemanticModel, binding: BindingId, name: NodeId, init: NodeId, prop_map: &PropertyMap) -> bool {
        if self.edited_statements.is_empty() && self.detached.is_empty() {
            return false;
        }
        if self.names(tree, Some(binding), name) {
            return true;
        }
        if !tree.walk(init).into_iter().all(|node| model.knows(node)) {
            return true;
        }
        for &value in prop_map.values() {
            for (identifier, read) in free_external_bindings(tree, model, value, None) {
                if self.names(tree, read, identifier) {
                    return true;
                }
            }
        }
        model.references(tree, binding, None).into_iter().any(|reference| {
            self.detached.contains(&reference) || statement_holding(tree, reference).is_some_and(|s| self.edited_statements.contains(&s))
        })
    }

    /// `_process_scope`.
    fn process_scope(&mut self, tree: &mut JsTree, _unit: NodeId, scope: NodeId) {
        let Some(body) = get_body(tree, scope) else { return };
        for declarator in Self::find_candidates(tree, &body) {
            if tree.failed() {
                return;
            }
            let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { continue };
            let (Some(name), Some(init)) = (*id, *init) else { continue };
            if !matches!(tree.kind(name), Js::Identifier { .. }) || !matches!(tree.kind(init), Js::ObjectExpression { .. }) {
                continue;
            }
            let Some(prop_map) = build_property_map(tree, init) else { continue };
            if object_sets_prototype(tree, init) || Self::has_freshly_allocating_value(tree, &prop_map) {
                continue;
            }
            let mut folded = self.decide(tree, name, init, &prop_map, declarator, false);
            if matches!(folded, Some(Decision::RenewalDue)) {
                self.renew_models(tree);
                folded = self.decide(tree, name, init, &prop_map, declarator, true);
            }
            let Some(Decision::Folded(folded)) = folded else { continue };
            if !folded.changed {
                continue;
            }
            if folded.can_remove {
                self.detached.extend(folded.removed);
                remove_declarator(tree, declarator);
            }
            self.mark_changed(tree);
        }
    }

    /// `_decide`: decide about the object `name` declares with `init`, and fold it where it may
    /// be folded, as one question of the held model about the object.
    fn decide(&mut self, tree: &mut JsTree, name: NodeId, init: NodeId, prop_map: &PropertyMap, declarator: NodeId, renewed: bool) -> Option<Decision> {
        let cache = self.facts(tree)?;
        let shared = Self::model_of(tree, &cache)?;
        let binding = shared.borrow().binding_of(tree, name)?;
        // `_reading_the_object`.
        {
            let model = shared.borrow();
            model.reading_the_references_of(tree, binding, || ());
            model.reading_the_values_of(tree, binding, || ());
            let values: Vec<NodeId> = prop_map.values().copied().collect();
            noting_the_code_of_the_functions_in(tree, &model, &values);
        }
        self.deciding(tree, &cache, &shared, binding, name, init, prop_map, declarator, renewed)
    }

    /// `_deciding`.
    #[allow(clippy::too_many_arguments)]
    fn deciding(
        &mut self,
        tree: &mut JsTree,
        cache: &Shared<ModelCache>,
        shared: &SharedModel,
        binding: BindingId,
        name: NodeId,
        init: NodeId,
        prop_map: &PropertyMap,
        declarator: NodeId,
        renewed: bool,
    ) -> Option<Decision> {
        {
            let model = shared.borrow();
            if !renewed {
                if object_binds_this(tree, prop_map) {
                    return None;
                }
                if self.edited_around(tree, &model, binding, name, init, prop_map) {
                    return Some(Decision::RenewalDue);
                }
            }
            if a_method_call_may_hand_on_its_receiver(tree, &model, binding, prop_map) {
                return None;
            }
            if !model.writes_of(binding).is_empty() || model.singular_value(tree, Some(binding)) != Some(init) {
                return None;
            }
            if model.reached_from_outside(tree, binding) {
                return None;
            }
        }
        let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
        let defunct: HashSet<String> = tree.kind(name).identifier_name().map(str::to_string).into_iter().collect();
        if !effects.is_side_effect_free(tree, init, Some(&defunct), None, None, false, false, None, false) {
            return None;
        }
        let inert_methods: Names = prop_map.keys().cloned().collect();
        if !effects.binding_is_immutable_container(tree, binding, Some(&inert_methods), None, false) {
            return None;
        }
        if tree.failed() {
            return None;
        }
        if Self::self_referential(tree, &shared.borrow(), binding, init) || self.unstable(tree, cache, shared, prop_map)? {
            return None;
        }
        if code_it_cannot_read_may_name(tree, &shared.borrow(), binding) {
            return None;
        }
        self.inline_references(tree, binding, prop_map, declarator).map(Decision::Folded)
    }

    /// `_unstable`.
    fn unstable(&mut self, tree: &mut JsTree, cache: &Shared<ModelCache>, shared: &SharedModel, prop_map: &PropertyMap) -> Option<bool> {
        let values: Vec<NodeId> = prop_map.values().copied().collect();
        if values.iter().any(|&value| !Self::value_is_stable(tree, &shared.borrow(), value)) {
            return Some(true);
        }
        for &value in &values {
            let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
            if Self::eagerly_reads_mutable_container(tree, shared, &effects, value) {
                return Some(true);
            }
        }
        for &value in &values {
            let dominance = cached(tree, cache, |c, tree| c.dominance(tree))?;
            if Self::reads_lexical_in_dead_zone(tree, &shared.borrow(), &dominance, value) {
                return Some(true);
            }
        }
        Some(false)
    }

    /// `_find_candidates`: each declarator of `body` that initializes a variable to an object
    /// literal.
    fn find_candidates(tree: &JsTree, body: &[NodeId]) -> Vec<NodeId> {
        let mut found = Vec::new();
        for &statement in body {
            let Js::VariableDeclaration { declarations, .. } = tree.kind(statement) else { continue };
            for &declarator in declarations {
                if let Js::VariableDeclarator { init: Some(init), .. } = tree.kind(declarator) {
                    if matches!(tree.kind(*init), Js::ObjectExpression { .. }) {
                        found.push(declarator);
                    }
                }
            }
        }
        found
    }

    /// `_value_is_stable`.
    fn value_is_stable(tree: &JsTree, model: &SemanticModel, value: NodeId) -> bool {
        free_external_bindings(tree, model, value, None)
            .into_iter()
            .all(|(_, binding)| binding.is_none_or(|b| model.binding_never_reassigned(tree, b)))
    }

    /// `_eagerly_reads_mutable_container`.
    fn eagerly_reads_mutable_container(tree: &mut JsTree, shared: &SharedModel, effects: &crate::scripts::js::analysis::effects::EffectModel, value: NodeId) -> bool {
        if matches!(tree.kind(value), Js::Identifier { .. }) {
            return false;
        }
        let free = {
            let model = shared.borrow();
            let scope = walk_scope(tree, value, false);
            free_external_bindings(tree, &model, value, Some(scope))
        };
        for (_, binding) in free {
            if let Some(binding) = binding {
                if !effects.binding_is_immutable_container(tree, binding, None, Some(value), false) {
                    return true;
                }
            }
        }
        false
    }

    /// `_reads_lexical_in_dead_zone`.
    fn reads_lexical_in_dead_zone(tree: &JsTree, model: &SemanticModel, dominance: &crate::scripts::js::analysis::dominance::DominanceModel, value: NodeId) -> bool {
        let scope = walk_scope(tree, value, false);
        free_external_bindings(tree, model, value, Some(scope)).into_iter().any(|(node, binding)| {
            binding.is_some_and(|b| model.arena[b].is_lexical() && !dominance.binding_established_before(tree, Some(b), node))
        })
    }

    /// `_has_freshly_allocating_value`.
    fn has_freshly_allocating_value(tree: &JsTree, prop_map: &PropertyMap) -> bool {
        prop_map.values().any(|&value| Self::value_allocates(tree, value))
    }

    /// `_value_allocates`.
    fn value_allocates(tree: &JsTree, value: NodeId) -> bool {
        if matches!(tree.kind(value), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
            return false;
        }
        walk_scope(tree, value, false).into_iter().any(|node| {
            matches!(
                tree.kind(node),
                Js::ArrayExpression { .. }
                    | Js::ObjectExpression { .. }
                    | Js::CallExpression { .. }
                    | Js::ClassExpression { .. }
                    | Js::NewExpression { .. }
                    | Js::RegExpLiteral { .. }
                    | Js::TaggedTemplateExpression { .. }
            )
        })
    }

    /// `_self_referential`.
    fn self_referential(tree: &JsTree, model: &SemanticModel, binding: BindingId, init: NodeId) -> bool {
        let inside: HashSet<NodeId> = tree.walk(init).into_iter().collect();
        model.references(tree, binding, None).into_iter().any(|r| inside.contains(&r))
    }

    /// `_inline_references`: replace each access through `binding` with the property value, and
    /// inline the calls of function-valued properties.
    fn inline_references(&mut self, tree: &mut JsTree, binding: BindingId, prop_map: &PropertyMap, declarator: NodeId) -> Option<Folded> {
        let held = self.held_models(tree)?;
        let shared = Self::model_of(tree, &held)?;
        let mut changed = false;
        let mut accessed_keys: HashSet<String> = HashSet::new();
        let mut copies: Vec<(NodeId, NodeId)> = Vec::new();
        let mut calls: Vec<(NodeId, NodeId, String, NodeId)> = Vec::new();
        let mut inherited: Vec<(NodeId, NodeId, String)> = Vec::new();
        let mut can_remove;
        {
            let model = shared.borrow();
            can_remove = model.dynamic_references(tree, binding, None).is_empty();
            for reference in model.references(tree, binding, None) {
                if self.detached.contains(&reference) || !model.knows(reference) {
                    continue;
                }
                if !matches!(tree.kind(reference), Js::Identifier { .. }) {
                    can_remove = false;
                    continue;
                }
                let member = tree.parent(reference);
                let member = match member {
                    Some(m) if matches!(tree.kind(m), Js::MemberExpression { object, .. } if *object == Some(reference)) => m,
                    _ => {
                        can_remove = false;
                        continue;
                    }
                };
                let Some(key) = access_key(tree, member) else {
                    can_remove = false;
                    continue;
                };
                match prop_map.get(&key) {
                    None => inherited.push((reference, member, key)),
                    Some(&value) if matches!(tree.kind(value), Js::FunctionExpression { .. }) && plain_call_of(tree, member).is_some() => {
                        calls.push((reference, member, key, value));
                    }
                    Some(&value) => {
                        accessed_keys.insert(key);
                        copies.push((member, value));
                    }
                }
            }
        }
        for (member, value) in copies {
            let answers = self.answers(tree)?;
            match self.copy(tree, &answers, member, value) {
                None => {
                    if tree.failed() {
                        return None;
                    }
                    can_remove = false;
                    continue;
                }
                Some(inert) => {
                    changed = true;
                    if !inert {
                        self.outdated = true;
                    }
                }
            }
        }
        if !calls.is_empty() {
            self.facts(tree)?;
        }
        for (reference, member, key, value) in calls {
            let held = self.held_models(tree)?;
            let knows = Self::model_of(tree, &held)?.borrow().knows(reference);
            if self.detached.contains(&reference) || !knows {
                can_remove = false;
                continue;
            }
            accessed_keys.insert(key);
            let answers = self.answers(tree)?;
            let looked_at = self.in_the_code_looked_at(tree, &answers.model.borrow(), reference);
            if !looked_at {
                answers.model.borrow().noting_the_whole_program();
            }
            match self.inline_call(tree, &answers, member, value) {
                None => {
                    if tree.failed() {
                        return None;
                    }
                    can_remove = false;
                    continue;
                }
                Some(inert) => {
                    changed = true;
                    if !inert {
                        self.outdated = true;
                    }
                }
            }
        }
        for (reference, member, key) in inherited {
            let held = self.held_models(tree)?;
            let knows = Self::model_of(tree, &held)?.borrow().knows(reference);
            if self.detached.contains(&reference) || !knows {
                can_remove = false;
                continue;
            }
            let facts = self.facts(tree)?;
            let effects = cached(tree, &facts, |c, tree| c.effects(tree))?;
            if !property_provably_absent(tree, Some(&effects), "dict", &key) {
                can_remove = false;
                continue;
            }
            let model = Self::model_of(tree, &facts)?;
            let undefined = make_undefined_expression(tree);
            self.replace(tree, &model, member, undefined);
            changed = true;
        }
        let dropped: Vec<NodeId> = prop_map.iter().filter(|(k, _)| !accessed_keys.contains(*k)).map(|(_, &v)| v).collect();
        if can_remove && !dropped.is_empty() {
            let facts = self.facts(tree)?;
            let effects = cached(tree, &facts, |c, tree| c.effects(tree))?;
            for value in dropped {
                let mut established = |tree: &mut JsTree, node: NodeId| {
                    facts.with(|c| c.read_established(tree, node)).unwrap_or_else(|error| {
                        tree.fail_with(error);
                        false
                    })
                };
                if !effects.is_side_effect_free(tree, value, None, None, None, false, true, Some(&mut established), true) {
                    can_remove = false;
                    break;
                }
            }
            if tree.failed() {
                return None;
            }
        }
        let removed = if can_remove { names_in(tree, declarator) } else { Vec::new() };
        Some(Folded { changed, can_remove, removed })
    }

    /// `_in_the_code_looked_at`.
    fn in_the_code_looked_at(&self, tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
        let looked = self.looking_at();
        let units = model.units();
        let mut unit = model.unit_of(tree, node);
        while let Some(u) = unit {
            if Some(u) == looked {
                break;
            }
            if tree.kind(u).is_function() {
                return false;
            }
            unit = units.holding(u);
        }
        unit.is_some()
    }

    /// `_inline_call`.
    fn inline_call(&mut self, tree: &mut JsTree, answers: &Answers, member: NodeId, value: NodeId) -> Option<bool> {
        let call = plain_call_of(tree, member).expect("AssertionError: the member is the callee of a call");
        let model = answers.model.clone();
        let with_model = model.clone();
        let mut in_a_with_body = move |tree: &JsTree, node: NodeId| with_model.borrow().stands_in_a_with_body(tree, node);
        let replacement = try_inline_trivial_function(tree, value, call, &mut self.state, None, &mut in_a_with_body);
        if tree.failed() {
            return None;
        }
        if let Some(replacement) = replacement {
            let held = self.held_models(tree)?;
            let mut inert = an_inlined_call_is_inert(tree, &held, value, call)?;
            let replacement = spelled_for_the_position(tree, call, replacement, &mut in_a_with_body);
            if inert {
                if let Some(text) = expression_key(tree, Some(replacement)) {
                    let string = static_string(tree, Some(replacement)).is_some();
                    inert = !model.borrow().literal_shows_a_name(tree, call, &text, string);
                }
            }
            if inert {
                let unseen = model.borrow().strings_still_unseen(tree);
                inert = !spells_a_string_read_anywhere(tree, replacement, &unseen);
            }
            self.replace(tree, &model, call, replacement);
            return Some(inert);
        }
        if function_observes_its_identity(tree, value) {
            return None;
        }
        self.copy(tree, answers, member, value)
    }

    /// `_copy`: copy `value` where `member` reads it, and tell whether the copy leaves the held
    /// models as true as they were; `None` where the reference has to stay.
    fn copy(&mut self, tree: &mut JsTree, answers: &Answers, member: NodeId, value: NodeId) -> Option<bool> {
        let is_function = matches!(tree.kind(value), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. });
        if is_function && plain_call_of(tree, member).is_none() {
            return None;
        }
        if strict_at(tree, value) != strict_at(tree, member) && tree.walk(value).into_iter().any(|node| tree.kind(node).is_function()) {
            return None;
        }
        let model = answers.model.clone();
        let (landing, inert) = {
            let m = model.borrow();
            if runs_code_in_its_scope(tree, &m, value) {
                return None;
            }
            if !answers.resolve_consistently(tree, value, m.scope_of(member)) {
                return None;
            }
            let landing = value_landing(tree, member, None);
            let text = expression_key(tree, Some(value));
            match text {
                Some(text) if landing != Some(Landing::Callee) => {
                    let string = static_string(tree, Some(value)).is_some();
                    (landing, Some(!m.literal_shows_a_name(tree, member, &text, string)))
                }
                _ => (landing, None),
            }
        };
        let inert = match inert {
            Some(inert) => inert,
            None => {
                let held = self.held_models(tree)?;
                copy_is_inert(tree, &held, value, landing, false)?
            }
        };
        let clone = tree.clone_node(value);
        let with_model = model.clone();
        let mut in_a_with_body = move |tree: &JsTree, node: NodeId| with_model.borrow().stands_in_a_with_body(tree, node);
        let copy = spelled_for_the_position(tree, member, clone, &mut in_a_with_body);
        self.replace(tree, &model, member, copy);
        Some(inert)
    }
}

impl Transformer<Js> for JsObjectFold {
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

impl UnitTransformer<Js> for JsObjectFold {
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
        SCOPE_REACH
    }

    fn nested_stops(&self) -> Option<fn(&Js) -> bool> {
        Some(scope_nested_stops)
    }

    /// `walks = False`.
    fn walks(&self) -> bool {
        false
    }

    fn pass_name(&self) -> &'static str {
        "JsObjectFold"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        pinned_unit_run(self, tree, program);
    }

    fn renewal_pending(&mut self, tree: &mut JsTree) -> bool {
        pinned_renewal_pending(self, tree)
    }

    fn look(&mut self, tree: &mut JsTree, _program: NodeId, unit: NodeId) {
        scope_unit_look(self, tree, unit, |pass, tree, unit, scope| pass.process_scope(tree, unit, scope));
    }
}

impl PinnedTransformer for JsObjectFold {
    fn pinned_state(&self) -> &PinnedState {
        &self.pinned
    }

    fn pinned_state_mut(&mut self) -> &mut PinnedState {
        &mut self.pinned
    }

    /// `_forget_edits`.
    fn forget_edits(&mut self) {
        self.inserted_bindings.clear();
        self.inserted_names.clear();
        self.edited_statements.clear();
        self.detached.clear();
        self.outdated = false;
    }
}

impl PinnedUnitTransformer for JsObjectFold {}

impl JsUnitTransformer for JsObjectFold {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! The replay of `conformance/core/scripts_djs_objectfold.jsonl`
    //! (`temp/djs/gen/objectfold_vectors.py`): each transformer of the group run alone on a parsed
    //! snippet, as the reference runs it alone (a fresh instance, `visit` on the script), its
    //! output printed by the synthesizer.

    use crate::scripts::base::{NodeId, Transformer};
    use crate::scripts::js::model::{Js, JsTree};

    fn make(name: &str) -> Box<dyn Transformer<Js>> {
        use crate::scripts::js::deobfuscation::*;
        match name {
            "JsObjectFold" => Box::new(objectfold::JsObjectFold::default()),
            "JsNamespaceFlattening" => Box::new(namespaces::JsNamespaceFlattening::default()),
            "JsCallWrapperInliner" => Box::new(wrappers::JsCallWrapperInliner::default()),
            "JsDispatcherUnwrapper" => Box::new(dispatcher::JsDispatcherUnwrapper::default()),
            "JsModuleMapUnwrapper" => Box::new(modulemap::JsModuleMapUnwrapper::default()),
            _ => panic!("unknown pass {}", name),
        }
    }

    fn run(source: &str, pass: &str) -> (String, bool, Option<String>) {
        let (mut tree, root): (JsTree, NodeId) = match crate::scripts::js::parser::parse(source) {
            Ok(parsed) => parsed,
            Err(_) => return (String::new(), false, Some("parse".into())),
        };
        tree.set_frame_limit(10000, 40);
        let mut transformer = make(pass);
        transformer.visit(&mut tree, root);
        if let Some(failure) = tree.take_failure() {
            return (String::new(), false, Some(format!("{:?}", failure)));
        }
        let mut synth = crate::scripts::js::synth::JsSynthesizer::new(Default::default());
        let text = synth.convert(&mut tree, root);
        (text, transformer.changed(), None)
    }

    /// Replays the rows of `pass`.
    pub(crate) fn replay_pass(pass: &str) {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core/scripts_djs_objectfold.jsonl");
        let text = std::fs::read_to_string(path).expect("the vectors of the group");
        let (mut passed, mut failed) = (0usize, 0usize);
        for line in text.lines() {
            let row: serde_json::Value = serde_json::from_str(line).expect("a JSON row");
            if row["pass"].as_str() != Some(pass) {
                continue;
            }
            let source = row["source"].as_str().unwrap();
            let (output, changed, error) = run(source, pass);
            let expected_error = row["error"].as_str();
            let ok = match expected_error {
                Some(_) => error.is_some(),
                None => error.is_none() && row["output"].as_str() == Some(output.as_str()) && row["changed"].as_bool() == Some(changed),
            };
            if ok {
                passed += 1;
            } else {
                failed += 1;
                if failed <= 10 {
                    eprintln!("{} differs on {:?}: expected {:?} (changed {:?}), got {:?} (changed {}, error {:?})",
                        pass, source, row["output"], row["changed"], output, changed, error);
                }
            }
        }
        eprintln!("{}: {} passed, {} failed", pass, passed, failed);
        assert_eq!(failed, 0);
        assert!(passed > 0);
    }

    #[test]
    fn objectfold_vectors() {
        replay_pass("JsObjectFold");
    }
}
