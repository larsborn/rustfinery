//! A port of `refinery.lib.scripts.js.deobfuscation.constants`: inline constant variable
//! references in JavaScript (`JsConstantInlining`).
//!
//! Variables that are assigned once and never mutated are inlined: literal-valued variables at
//! all use sites, single-use variables with side-effect-free initializers where no intervening
//! mutation could alter what they read, and all-literal arrays declared with `const` element by
//! element where accessed with numeric literal indices. The pass is a batched scope pass that
//! looks at one unit at a time; one invocation decides in sweeps until a sweep lands no edit. The
//! reference documents the non-interference of the facts its decisions read.

use std::collections::{HashMap, HashSet};

use indexmap::{IndexMap, IndexSet};
use num_bigint::BigInt;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, Due, Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::evaluation::{evaluated_whenever_completed, walk_scope};
use crate::scripts::js::analysis::model::{
    enclosing_operator, is_plain_store_target, pattern_identifiers, reference_role, statement_list_of, stored_value, BindingId, BindingKind,
    Role, SemanticModel,
};
use crate::scripts::js::analysis::reaching::ReachingModel;
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, collect_identifier_names, fail_on, is_literal, names_global_value, remove_declarator,
    scope_nested_stops, scope_unit_look, substitute_use_position, value_to_node, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState,
    ScopeEmissions,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::frames;
use crate::scripts::js::model::{stands_in_a_with_body, strip_parens, Js, JsTree, VarKind};
use crate::scripts::js::numbers::exact_integer;
use crate::scripts::js::values::global_value_name;

/// `_identifiers_in`: every identifier of a destructuring pattern or a loop head outside the
/// functions it holds.
fn identifiers_in(tree: &JsTree, pattern: NodeId) -> Vec<NodeId> {
    walk_scope(tree, pattern, false).into_iter().filter(|&n| matches!(tree.kind(n), Js::Identifier { .. })).collect()
}

/// `_CandidateEntry`.
#[derive(Clone, Copy, Debug)]
pub struct CandidateEntry {
    pub declarator: NodeId,
    pub value: NodeId,
}

/// `_Substitution`: one read or index access (`target`) to replace with `value`, the value of
/// `binding`; for a read of a binding stored again, the declarator of that binding.
#[derive(Clone, Copy, Debug)]
pub struct Substitution {
    pub target: NodeId,
    pub value: NodeId,
    pub binding: BindingId,
    pub stored_again: Option<NodeId>,
}

/// `_CrossingRead`.
#[derive(Clone, Copy, Debug)]
struct CrossingRead {
    node: NodeId,
    member: Option<NodeId>,
    element: Option<NodeId>,
    run: NodeId,
}

/// `_DeclaratorRemoval`.
#[derive(Clone, Debug)]
pub struct DeclaratorRemoval {
    pub declarator: NodeId,
    pub name: String,
}

/// `_ScopePlan`: the edits one scope decided in a round, in the look at `unit`.
#[derive(Clone, Debug)]
pub struct ScopePlan {
    pub unit: NodeId,
    pub scope: NodeId,
    pub substitutions: Vec<Substitution>,
    pub declarator_removals: Vec<DeclaratorRemoval>,
    pub decl_ids: HashSet<NodeId>,
    pub reached: HashMap<NodeId, Option<usize>>,
}

type Candidates = IndexMap<BindingId, CandidateEntry>;

/// `_candidate_decl_ids`.
fn candidate_decl_ids(tree: &JsTree, candidates: &Candidates) -> HashSet<NodeId> {
    candidates
        .values()
        .filter_map(|entry| match tree.kind(entry.declarator) {
            Js::VariableDeclarator { id, .. } => *id,
            _ => None,
        })
        .collect()
}

fn declarator_parts(tree: &JsTree, declarator: NodeId) -> (Option<NodeId>, Option<NodeId>) {
    match tree.kind(declarator) {
        Js::VariableDeclarator { id, init } => (*id, *init),
        _ => (None, None),
    }
}

fn identifier_name(tree: &JsTree, node: NodeId) -> Option<&str> {
    match tree.kind(node) {
        Js::Identifier { name, .. } => Some(name.as_str()),
        _ => None,
    }
}

/// Whether `node` is the computed member access `parent` has `node` as its object.
fn computed_object_of(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let parent = tree.parent(node)?;
    match tree.kind(parent) {
        Js::MemberExpression { object: Some(object), computed: true, .. } if *object == node => Some(parent),
        _ => None,
    }
}

/// `_is_primitive_and_pure`.
fn is_primitive_and_pure(tree: &JsTree, node: NodeId) -> bool {
    for n in tree.walk(node) {
        match tree.kind(n) {
            Js::CallExpression { .. }
            | Js::NewExpression { .. }
            | Js::AssignmentExpression { .. }
            | Js::UpdateExpression { .. }
            | Js::YieldExpression { .. }
            | Js::AwaitExpression { .. }
            | Js::TaggedTemplateExpression { .. }
            | Js::MemberExpression { .. }
            | Js::ObjectExpression { .. }
            | Js::ArrayExpression { .. }
            | Js::FunctionExpression { .. }
            | Js::ArrowFunctionExpression { .. }
            | Js::ClassExpression { .. } => return false,
            Js::UnaryExpression { operator, .. } if operator == "delete" => return false,
            Js::BinaryExpression { operator, .. } if operator == "in" || operator == "instanceof" => return false,
            _ => {}
        }
    }
    true
}

/// `_binding_reached`: the binding the reference `ident` reads or writes.
fn binding_reached(tree: &JsTree, model: &SemanticModel, ident: NodeId) -> Option<BindingId> {
    if !model.is_reference(tree, ident) {
        return None;
    }
    if let Some(binding) = model.resolve(tree, ident) {
        return Some(binding);
    }
    let name = identifier_name(tree, ident)?;
    model.lookup(tree, name, model.scope_of(ident), true, &[])
}

/// `_every_write_is_located`.
fn every_write_is_located(tree: &JsTree, binding: BindingId, model: &SemanticModel, effects: &EffectModel) -> bool {
    !model.written_through_the_global_object(tree, binding, None)
        && model.binding_dynamic_rebind_sites(tree, binding).is_some()
        && !model.reached_from_outside(tree, binding)
        && !effects.mutators_escape(tree, binding)
}

/// `_counts_as_a_reference`.
fn counts_as_a_reference(tree: &JsTree, node: NodeId) -> bool {
    if is_plain_store_target(tree, node) {
        return false;
    }
    if let Some(parent) = tree.parent(node) {
        if let Js::MemberExpression { property: Some(property), computed: false, .. } = tree.kind(parent) {
            if *property == node {
                return false;
            }
        }
    }
    true
}

/// `_reached_by_standing_identifiers`.
fn reached_by_standing_identifiers(
    tree: &JsTree,
    scope: NodeId,
    removals: &[DeclaratorRemoval],
    bindings: &[BindingId],
    decl_ids: &HashSet<NodeId>,
    model: &SemanticModel,
) -> HashMap<NodeId, Option<usize>> {
    let names: HashSet<&str> = removals.iter().map(|r| r.name.as_str()).collect();
    let index: HashMap<BindingId, usize> = bindings.iter().enumerate().map(|(position, &binding)| (binding, position)).collect();
    let mut reached = HashMap::new();
    for node in tree.walk(scope) {
        let Some(name) = identifier_name(tree, node) else { continue };
        if decl_ids.contains(&node) || !names.contains(name) {
            continue;
        }
        let binding = binding_reached(tree, model, node);
        reached.insert(node, binding.and_then(|b| index.get(&b).copied()));
    }
    reached
}

/// `_still_referenced`.
fn still_referenced(tree: &JsTree, plan: &ScopePlan) -> HashSet<usize> {
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (position, removal) in plan.declarator_removals.iter().enumerate() {
        by_name.entry(removal.name.as_str()).or_default().push(position);
    }
    let mut referenced = HashSet::new();
    for node in tree.walk(plan.scope) {
        let Some(name) = identifier_name(tree, node) else { continue };
        if plan.decl_ids.contains(&node) {
            continue;
        }
        let Some(named) = by_name.get(name) else { continue };
        if !counts_as_a_reference(tree, node) {
            continue;
        }
        match plan.reached.get(&node) {
            None => referenced.extend(named.iter().copied()),
            Some(Some(position)) => {
                referenced.insert(*position);
            }
            Some(None) => {}
        }
    }
    referenced
}

/// `_references_in_scope`.
fn references_in_scope(tree: &JsTree, scope: NodeId, candidates: &Candidates, decl_ids: &HashSet<NodeId>, model: &SemanticModel) -> HashMap<BindingId, usize> {
    let mut counts = HashMap::new();
    let names: HashSet<&str> = candidates.keys().map(|&b| model.arena[b].name.as_str()).collect();
    for node in walk_scope(tree, scope, true) {
        let Some(name) = identifier_name(tree, node) else { continue };
        if decl_ids.contains(&node) {
            continue;
        }
        if !names.contains(name) || !counts_as_a_reference(tree, node) {
            continue;
        }
        if let Some(binding) = binding_reached(tree, model, node) {
            if candidates.contains_key(&binding) {
                *counts.entry(binding).or_insert(0) += 1;
            }
        }
    }
    counts
}

/// `_constant_node`: the node a read of a constant holding `node` is replaced with, or `None`
/// where `node` is no constant.
fn constant_node(tree: &mut JsTree, node: Option<NodeId>, model: &SemanticModel) -> Option<NodeId> {
    let node = node?;
    if is_literal(tree, node) {
        return Some(node);
    }
    if names_global_value(tree, node, model) {
        let value = global_value_name(identifier_name(tree, node)?)?;
        return value_to_node(tree, &value);
    }
    None
}

/// Whether `_constant_node` answers a node, without building the node it would write.
fn is_constant_node(tree: &JsTree, node: Option<NodeId>, model: &SemanticModel) -> bool {
    match node {
        None => false,
        Some(node) => is_literal(tree, node) || names_global_value(tree, node, model),
    }
}

/// `_is_constant_array`.
fn is_constant_array(tree: &JsTree, node: NodeId, model: &SemanticModel) -> bool {
    match tree.kind(node) {
        Js::ArrayExpression { elements, .. } => elements.iter().all(|&e| is_constant_node(tree, e, model)),
        _ => false,
    }
}

/// `_is_constant_value`.
fn is_constant_value(tree: &JsTree, node: NodeId, model: &SemanticModel) -> bool {
    is_constant_node(tree, Some(node), model) || is_constant_array(tree, node, model)
}

/// `_is_intrinsic_alias_value`.
fn is_intrinsic_alias_value(tree: &mut JsTree, effects: &EffectModel, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::Identifier { .. }) && effects.intrinsic_of(tree, Some(node)).is_some()
}

/// `_is_const_qualified`.
fn is_const_qualified(tree: &JsTree, declarator: NodeId) -> bool {
    matches!(tree.parent(declarator).map(|p| tree.kind(p)), Some(Js::VariableDeclaration { kind: VarKind::Const, .. }))
}

/// `_calls_a_function_of_this_file_by_an_unstated_name`.
fn calls_a_function_of_this_file_by_an_unstated_name(tree: &JsTree, scope: NodeId, effects: &EffectModel) -> bool {
    walk_scope(tree, scope, true)
        .into_iter()
        .any(|node| matches!(tree.kind(node), Js::CallExpression { .. }) && effects.a_name_this_file_binds_holds_the_callee(tree, node))
}

/// `_collect_called_functions`.
fn collect_called_functions(tree: &JsTree, scope: NodeId, effects: &EffectModel) -> Vec<NodeId> {
    let mut called = Vec::new();
    let mut seen = HashSet::new();
    for node in walk_scope(tree, scope, true) {
        if matches!(tree.kind(node), Js::CallExpression { .. }) {
            if let Some(target) = effects.static_callee(tree, node) {
                if seen.insert(target) {
                    called.push(target);
                }
            }
        }
    }
    called
}

/// `_declarator_may_go`.
fn declarator_may_go(tree: &JsTree, binding: BindingId, entry: &CandidateEntry, model: &SemanticModel) -> bool {
    declarator_parts(tree, entry.declarator).1.is_some()
        && !model.arena[binding].seen_without_a_spelling()
        && !model.reachable_by_opaque_reflection(tree, binding)
        && model.dynamic_references(tree, binding, None).is_empty()
}

/// `_hides_a_throw_under_typeof`.
fn hides_a_throw_under_typeof(tree: &JsTree, read: NodeId, value: NodeId, model: &SemanticModel) -> bool {
    read_by_typeof(tree, read) && a_name_whose_read_may_throw(tree, value, model)
}

/// `_read_by_typeof`.
fn read_by_typeof(tree: &JsTree, read: NodeId) -> bool {
    matches!(enclosing_operator(tree, read).map(|o| tree.kind(o)), Some(Js::UnaryExpression { operator, .. }) if operator == "typeof")
}

/// `_a_name_whose_read_may_throw`.
fn a_name_whose_read_may_throw(tree: &JsTree, value: NodeId, model: &SemanticModel) -> bool {
    match strip_parens(tree, Some(value)) {
        Some(name) if matches!(tree.kind(name), Js::Identifier { .. }) => model.read_may_throw(tree, name),
        _ => false,
    }
}

/// `_read_runs_once_with`.
fn read_runs_once_with(tree: &JsTree, declarator: NodeId, read: NodeId) -> bool {
    let Some(declaration) = tree.parent(declarator) else { return false };
    let Some(holder) = tree.parent(declaration) else { return false };
    let Some(statements) = statement_list_of(tree, holder) else { return false };
    if !statements.contains(&declaration) {
        return false;
    }
    let mut statement = read;
    while tree.parent(statement) != Some(holder) {
        match tree.parent(statement) {
            None => return false,
            Some(parent) => statement = parent,
        }
    }
    let Some(position) = statements.iter().position(|&s| s == statement) else { return false };
    let declared = statements.iter().position(|&s| s == declaration).unwrap();
    position >= declared && evaluated_whenever_completed(tree, declarator, declaration) && evaluated_whenever_completed(tree, read, statement)
}

/// `_moving_each_conversion_once`.
fn moving_each_conversion_once(tree: &mut JsTree, substitutions: Vec<Substitution>, candidates: &Candidates, effects: &EffectModel) -> Vec<Substitution> {
    let model = effects.model();
    let copied: HashSet<NodeId> = substitutions.iter().flat_map(|s| tree.walk(s.value)).collect();
    let mut kept = Vec::new();
    for substitution in substitutions {
        let entry = &candidates[&substitution.binding];
        let keep = effects.converts_no_object(tree, substitution.value)
            || (!copied.contains(&substitution.target)
                && model.reads_of(substitution.binding).len() == 1
                && read_runs_once_with(tree, entry.declarator, substitution.target)
                && declarator_may_go(tree, substitution.binding, entry, &model));
        if keep {
            kept.push(substitution);
        }
    }
    kept
}

/// `_reader_qualifies`.
fn reader_qualifies(tree: &JsTree, value: NodeId, reader: NodeId, binding: BindingId, effects: &EffectModel, dominance: &DominanceModel) -> bool {
    if effects.function_can_mutate(reader, binding) {
        return false;
    }
    dominance.runs_before_every_invocation(tree, value, reader)
}

/// `JsConstantInlining`: inline variables that are assigned once and never mutated.
pub struct JsConstantInlining {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<ScopePlan>,
    emissions: ScopeEmissions,
    pub max_inline_length: usize,
    root: Option<NodeId>,
    edits_applied: usize,
    left_dead: IndexMap<NodeId, IndexSet<NodeId>>,
}

impl Default for JsConstantInlining {
    fn default() -> Self {
        JsConstantInlining::new(64)
    }
}

impl JsConstantInlining {
    pub fn new(max_inline_length: usize) -> Self {
        JsConstantInlining {
            state: TransformerState::default(),
            units: UnitState::default(),
            plans: PlanState::default(),
            emissions: ScopeEmissions::default(),
            max_inline_length,
            root: None,
            edits_applied: 0,
            left_dead: IndexMap::new(),
        }
    }

    fn cache(&mut self, tree: &JsTree) -> Shared<ModelCache> {
        let root = self.root.expect("the run sets the root");
        model_cache(&mut self.state, tree, root)
    }

    /// `_clear_dead_values`: clear the value of each declarator of a binding stored again whose
    /// reads a fold of the sweep before replaced, where no read observes it any more.
    fn clear_dead_values(&mut self, tree: &mut JsTree, root: NodeId) {
        let left_dead = std::mem::take(&mut self.left_dead);
        if left_dead.is_empty() {
            return;
        }
        let cache = model_cache(&mut self.state, tree, root);
        let mut cleared: Vec<NodeId> = Vec::new();
        for (unit, declarators) in left_dead {
            let held: Vec<NodeId> = declarators.into_iter().filter(|&d| tree.is_attached(d)).collect();
            if held.is_empty() {
                continue;
            }
            self.looking(tree, unit, |_, tree| {
                let model = cache.with(|c| c.model(tree));
                let Some(model) = fail_on(tree, model) else { return };
                let liveness = cache.with(|c| c.liveness(tree));
                let Some(liveness) = fail_on(tree, liveness) else { return };
                for declarator in held {
                    let (id, init) = declarator_parts(tree, declarator);
                    let (Some(id), Some(init)) = (id, init) else { continue };
                    if !matches!(tree.kind(id), Js::Identifier { .. }) {
                        continue;
                    }
                    {
                        let model = model.borrow();
                        if !model.knows(id) || !is_literal(tree, init) {
                            continue;
                        }
                        match model.binding_of(tree, id) {
                            Some(binding) if model.arena[binding].is_read() => {}
                            _ => continue,
                        }
                    }
                    if !liveness.is_dead_store(tree, id) {
                        continue;
                    }
                    cleared.push(declarator);
                }
            });
            if frames::failed(tree) {
                return;
            }
        }
        for declarator in cleared {
            tree.set_child(declarator, "init", None);
            self.mark_changed(tree);
            self.edits_applied += 1;
        }
    }

    /// `_process_scope`.
    fn process_scope(&mut self, tree: &mut JsTree, unit: NodeId, scope: NodeId) {
        let cache = self.cache(tree);
        let effects = cache.with(|c| c.effects(tree));
        let Some(effects) = fail_on(tree, effects) else { return };
        let (candidates, mutated, stored_again) = self.collect_candidates(tree, scope, &effects);
        if frames::failed(tree) || (candidates.is_empty() && stored_again.is_empty()) {
            return;
        }
        let decl_ids = candidate_decl_ids(tree, &candidates);
        let mut substitutions = if candidates.is_empty() { Vec::new() } else { self.decide_constants(tree, scope, &candidates, &decl_ids, &cache) };
        if frames::failed(tree) {
            return;
        }
        substitutions.extend(self.decide_stored_again(tree, scope, &stored_again, &cache));
        if frames::failed(tree) {
            return;
        }
        if substitutions.is_empty() && !candidates.is_empty() {
            substitutions = self.decide_expressions(tree, scope, &candidates, &mutated, &decl_ids, &cache);
        }
        if frames::failed(tree) || substitutions.is_empty() {
            return;
        }
        let (removals, bindings) = self.decide_dead_declarators(tree, &candidates, &substitutions, &cache);
        let mut reached = HashMap::new();
        if !removals.is_empty() {
            let model = cache.with(|c| c.model(tree));
            let Some(model) = fail_on(tree, model) else { return };
            let model = model.borrow();
            let tree_ref: &JsTree = tree;
            model.reading_the_code_below(tree_ref, unit, || {
                reached.extend(reached_by_standing_identifiers(tree_ref, scope, &removals, &bindings, &decl_ids, &model));
            });
        }
        let substitutions: Vec<Substitution> =
            substitutions.into_iter().map(|s| Substitution { value: tree.clone_node(s.value), ..s }).collect();
        self.submit(ScopePlan { unit, scope, substitutions, declarator_removals: removals, decl_ids, reached });
    }

    /// `_collect_candidates`: the candidate bindings of `scope`, each with the one declarator and
    /// the one value that define it, the mutated names, and the bindings stored again.
    fn collect_candidates(&mut self, tree: &mut JsTree, scope: NodeId, effects: &EffectModel) -> (Candidates, HashSet<String>, IndexMap<BindingId, NodeId>) {
        let model = effects.model();
        let mut candidates: Candidates = IndexMap::new();
        let mut rejected: HashSet<BindingId> = HashSet::new();
        let mut uninitialized: IndexMap<BindingId, NodeId> = IndexMap::new();
        let mut declared: IndexMap<BindingId, NodeId> = IndexMap::new();
        let mut unfit: HashSet<BindingId> = HashSet::new();
        let mut mutated: HashSet<String> = HashSet::new();

        let reject = |tree: &JsTree,
                          target: NodeId,
                          destructured: bool,
                          candidates: &mut Candidates,
                          uninitialized: &mut IndexMap<BindingId, NodeId>,
                          rejected: &mut HashSet<BindingId>,
                          unfit: &mut HashSet<BindingId>,
                          mutated: &mut HashSet<String>| {
            if let Some(name) = identifier_name(tree, target) {
                mutated.insert(name.to_string());
            }
            let binding = model.binding_of(tree, target).or_else(|| binding_reached(tree, &model, target));
            let Some(binding) = binding else { return };
            if destructured {
                unfit.insert(binding);
            }
            rejected.insert(binding);
            candidates.shift_remove(&binding);
            uninitialized.shift_remove(&binding);
        };

        macro_rules! reject {
            ($target:expr, $destructured:expr) => {
                reject(tree, $target, $destructured, &mut candidates, &mut uninitialized, &mut rejected, &mut unfit, &mut mutated)
            };
        }

        for node in walk_scope(tree, scope, true) {
            if let Js::VariableDeclaration { declarations, .. } = tree.kind(node) {
                for &decl in declarations {
                    let Js::VariableDeclarator { id, init } = tree.kind(decl) else { continue };
                    let (id, init) = (*id, *init);
                    let Some(id) = id.filter(|i| matches!(tree.kind(*i), Js::Identifier { .. })) else {
                        for ident in pattern_identifiers(tree, id) {
                            reject!(ident, true);
                        }
                        continue;
                    };
                    let Some(binding) = model.binding_of(tree, id) else { continue };
                    if model.stores_elsewhere(tree, id) {
                        continue;
                    }
                    if declared.contains_key(&binding) {
                        unfit.insert(binding);
                    }
                    declared.entry(binding).or_insert(decl);
                    if rejected.contains(&binding) {
                        continue;
                    }
                    let Some(init) = init else {
                        if !candidates.contains_key(&binding) {
                            uninitialized.insert(binding, decl);
                        }
                        continue;
                    };
                    if candidates.contains_key(&binding) {
                        reject!(id, false);
                        continue;
                    }
                    candidates.insert(binding, CandidateEntry { declarator: decl, value: init });
                    uninitialized.shift_remove(&binding);
                }
            }

            if let Js::AssignmentExpression { left, operator, right } = tree.kind(node) {
                let (operator, right) = (operator.clone(), *right);
                let left = strip_parens(tree, *left);
                if let Some(left) = left {
                    match tree.kind(left) {
                        Js::Identifier { .. } => {
                            let binding = binding_reached(tree, &model, left);
                            let admitted = operator == "="
                                && binding.is_some_and(|b| uninitialized.contains_key(&b) && !candidates.contains_key(&b) && !rejected.contains(&b));
                            if admitted {
                                let binding = binding.unwrap();
                                let decl = uninitialized.shift_remove(&binding).unwrap();
                                match right {
                                    None => reject!(left, false),
                                    Some(right) => {
                                        candidates.insert(binding, CandidateEntry { declarator: decl, value: right });
                                    }
                                }
                            } else {
                                reject!(left, false);
                            }
                        }
                        Js::ArrayPattern { .. } | Js::ObjectPattern { .. } => {
                            for ident in identifiers_in(tree, left) {
                                reject!(ident, true);
                            }
                        }
                        _ => {}
                    }
                }
            }

            if let Js::UpdateExpression { argument, .. } = tree.kind(node) {
                if let Some(target) = strip_parens(tree, *argument) {
                    if matches!(tree.kind(target), Js::Identifier { .. }) {
                        reject!(target, false);
                    }
                }
            }

            if let Js::ForInStatement { left, .. } | Js::ForOfStatement { left, .. } = tree.kind(node) {
                if let Some(left) = strip_parens(tree, *left) {
                    match tree.kind(left) {
                        Js::VariableDeclaration { declarations, .. } => {
                            for &decl in declarations.clone().iter() {
                                if let Js::VariableDeclarator { id: Some(id), .. } = tree.kind(decl) {
                                    for ident in identifiers_in(tree, *id) {
                                        reject!(ident, false);
                                    }
                                }
                            }
                        }
                        Js::Identifier { .. } | Js::ArrayExpression { .. } | Js::ObjectExpression { .. } | Js::ArrayPattern { .. } | Js::ObjectPattern { .. } => {
                            let destructured = !matches!(tree.kind(left), Js::Identifier { .. });
                            for ident in identifiers_in(tree, left) {
                                reject!(ident, destructured);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        let bindings: Vec<BindingId> = candidates.keys().copied().collect();
        for binding in bindings {
            if !every_write_is_located(tree, binding, &model, effects) {
                candidates.shift_remove(&binding);
                mutated.insert(model.arena[binding].name.clone());
            }
        }

        let mut stored_again = IndexMap::new();
        for (&binding, &decl) in &declared {
            if matches!(model.arena[binding].declared_kind(), BindingKind::Var | BindingKind::Let)
                && rejected.contains(&binding)
                && !unfit.contains(&binding)
                && every_write_is_located(tree, binding, &model, effects)
            {
                stored_again.insert(binding, decl);
            }
        }
        (candidates, mutated, stored_again)
    }

    /// `_decide_constants`: the constant (literal and literal-array) inlines of one round.
    fn decide_constants(&mut self, tree: &mut JsTree, scope: NodeId, candidates: &Candidates, decl_ids: &HashSet<NodeId>, cache: &Shared<ModelCache>) -> Vec<Substitution> {
        let effects = cache.with(|c| c.effects(tree));
        let Some(effects) = fail_on(tree, effects) else { return Vec::new() };
        let reaching = cache.with(|c| c.reaching(tree));
        let Some(reaching) = fail_on(tree, reaching) else { return Vec::new() };
        let model = effects.model();

        let bloat_blocked: HashSet<BindingId> =
            candidates.iter().filter(|(&binding, entry)| self.too_long_to_repeat(tree, binding, entry.value, &model)).map(|(&b, _)| b).collect();

        let mut constants: Candidates = IndexMap::new();
        for (&binding, entry) in candidates {
            if bloat_blocked.contains(&binding) {
                continue;
            }
            if is_constant_value(tree, entry.value, &model) || is_intrinsic_alias_value(tree, &effects, entry.value) {
                constants.insert(binding, *entry);
            }
        }
        if constants.is_empty() {
            return Vec::new();
        }
        let names: HashSet<String> = constants.keys().map(|&b| model.arena[b].name.clone()).collect();

        let mut substitutions = Vec::new();
        for node in walk_scope(tree, scope, true) {
            if let Js::MemberExpression { object, computed: true, .. } = tree.kind(node) {
                let object = *object;
                if let Some(obj) = object.filter(|o| identifier_name(tree, *o).is_some_and(|n| names.contains(n)) && !decl_ids.contains(o)) {
                    if let Some(binding) = model.resolve(tree, obj) {
                        if let Some(entry) = constants.get(&binding) {
                            if index_array_immutable(tree, obj, &effects) && reaching.value_preserved(tree, binding, entry.value, node) {
                                if let Some(element) = index_access_element(tree, node, entry, &model) {
                                    substitutions.push(Substitution { target: node, value: element, binding, stored_again: None });
                                }
                            }
                        }
                    }
                }
                continue;
            }
            let Some(name) = identifier_name(tree, node) else { continue };
            if !names.contains(name) || decl_ids.contains(&node) {
                continue;
            }
            if reference_role(tree, node) != Role::Read {
                continue;
            }
            if computed_object_of(tree, node).is_some() {
                continue;
            }
            let Some(binding) = model.resolve(tree, node) else { continue };
            let Some(entry) = constants.get(&binding).copied() else { continue };
            let Some(value) = constant_node(tree, Some(entry.value), &model) else { continue };
            if !reaching.value_preserved(tree, binding, entry.value, node) {
                continue;
            }
            if hides_a_throw_under_typeof(tree, node, entry.value, &model) {
                continue;
            }
            substitutions.push(Substitution { target: node, value, binding, stored_again: None });
        }
        drop(model);
        substitutions.extend(self.decide_const_across_functions(tree, scope, &constants, decl_ids, cache));
        substitutions
    }

    /// `_decide_stored_again`: the inlines of one round into the reads of bindings stored again.
    fn decide_stored_again(&mut self, tree: &mut JsTree, scope: NodeId, stored_again: &IndexMap<BindingId, NodeId>, cache: &Shared<ModelCache>) -> Vec<Substitution> {
        if stored_again.is_empty() {
            return Vec::new();
        }
        let reaching = cache.with(|c| c.reaching(tree));
        let Some(reaching) = fail_on(tree, reaching) else { return Vec::new() };
        let model = cache.with(|c| c.model(tree));
        let Some(model) = fail_on(tree, model) else { return Vec::new() };
        let model = model.borrow();
        let names: HashSet<String> = stored_again.keys().map(|&b| model.arena[b].name.clone()).collect();
        let mut substitutions = Vec::new();
        for node in walk_scope(tree, scope, true) {
            let Some(name) = identifier_name(tree, node) else { continue };
            if !names.contains(name) {
                continue;
            }
            if !model.is_reference(tree, node) || reference_role(tree, node) != Role::Read {
                continue;
            }
            if computed_object_of(tree, node).is_some() {
                continue;
            }
            let Some(binding) = model.resolve(tree, node) else { continue };
            let Some(&declarator) = stored_again.get(&binding) else { continue };
            let Some(site) = reaching.reaching_store(tree, binding, node) else { continue };
            let Some(stored) = stored_value(tree, site) else { continue };
            let Some(value) = constant_node(tree, Some(stored), &model) else { continue };
            if self.too_long_to_repeat(tree, binding, stored, &model) {
                continue;
            }
            if !reaching.value_preserved(tree, binding, stored, node) {
                continue;
            }
            if hides_a_throw_under_typeof(tree, node, stored, &model) {
                continue;
            }
            substitutions.push(Substitution { target: node, value, binding, stored_again: Some(declarator) });
        }
        substitutions
    }

    /// `_too_long_to_repeat`.
    fn too_long_to_repeat(&self, tree: &JsTree, binding: BindingId, value: NodeId, model: &SemanticModel) -> bool {
        match tree.kind(value) {
            Js::StringLiteral { value: Some(text), .. } => {
                crate::scripts::base::pystr::len(text) > self.max_inline_length
                    && model.reads_of(binding).len() + model.dynamic_references(tree, binding, None).len() > 1
            }
            _ => false,
        }
    }

    /// `_decide_const_across_functions`: the constant-valued inlines of one round that cross into
    /// nested function bodies.
    fn decide_const_across_functions(&mut self, tree: &mut JsTree, scope: NodeId, constants: &Candidates, decl_ids: &HashSet<NodeId>, cache: &Shared<ModelCache>) -> Vec<Substitution> {
        let effects = cache.with(|c| c.effects(tree));
        let Some(effects) = fail_on(tree, effects) else { return Vec::new() };
        let dominance = cache.with(|c| c.dominance(tree));
        let Some(dominance) = fail_on(tree, dominance) else { return Vec::new() };
        let runs = cache.with(|c| c.control_flow(tree));
        let Some(runs) = fail_on(tree, runs) else { return Vec::new() };
        let model = effects.model();

        let called_funcs = collect_called_functions(tree, scope, &effects);
        let a_callee_is_unstated = calls_a_function_of_this_file_by_an_unstated_name(tree, scope, &effects);

        let mut crossing: Candidates = IndexMap::new();
        for (&binding, entry) in constants {
            let refused = model.binding_maybe_reassigned_dynamically(tree, binding)
                || model.receives_a_copy(binding)
                || (a_callee_is_unstated && effects.some_function_can_mutate(binding))
                || called_funcs.iter().any(|&func| effects.function_can_mutate(func, binding));
            if !refused {
                crossing.insert(binding, *entry);
            }
        }
        if crossing.is_empty() {
            return Vec::new();
        }
        let mut const_like: HashSet<BindingId> = HashSet::new();
        for (&binding, entry) in &crossing {
            if is_const_qualified(tree, entry.declarator)
                || declarator_parts(tree, entry.declarator).1.is_none()
                || is_intrinsic_alias_value(tree, &effects, entry.value)
            {
                const_like.insert(binding);
            }
        }

        let Some(outer) = model.scope_of(scope) else {
            tree.fail_with(crate::error::Error::Value("AssertionError".to_string()));
            return Vec::new();
        };
        let owner = runs.run_of(tree, scope);

        let run_admitted = |tree: &JsTree, run: NodeId, binding: BindingId, entry: &CandidateEntry| -> bool {
            if const_like.contains(&binding) {
                dominance.runs_before_function(tree, entry.value, run)
            } else {
                reader_qualifies(tree, entry.value, run, binding, &effects, &dominance)
            }
        };

        let mut written: HashMap<BindingId, (bool, Option<NodeId>)> = HashMap::new();
        let mut value_written = |tree: &mut JsTree, binding: BindingId, entry: &CandidateEntry| -> (bool, Option<NodeId>) {
            if let Some(known) = written.get(&binding) {
                return *known;
            }
            let alias = is_intrinsic_alias_value(tree, &effects, entry.value);
            let known = (alias, if alias { Some(entry.value) } else { constant_node(tree, Some(entry.value), &model) });
            written.insert(binding, known);
            known
        };

        let mut substitutions = Vec::new();
        for (&binding, entry) in &crossing {
            // The reads are listed under the read path of the model, and each is decided in the
            // order the reference's callback meets it.
            let mut listed: Vec<NodeId> = Vec::new();
            model.reading_around_the_reads_of(tree, binding, &mut |node| listed.push(node));
            let mut reads: Vec<CrossingRead> = Vec::new();
            for node in listed {
                let Some(name) = identifier_name(tree, node).map(str::to_string) else { continue };
                if decl_ids.contains(&node) {
                    continue;
                }
                let (member, element) = if let Some(parent) = computed_object_of(tree, node) {
                    match index_access_element(tree, parent, entry, &model) {
                        None => continue,
                        Some(element) => (Some(parent), Some(element)),
                    }
                } else if reference_role(tree, node) == Role::Read && value_written(tree, binding, entry).1.is_some() {
                    (None, None)
                } else {
                    continue;
                };
                let run = runs.run_of(tree, node);
                if run == owner || model.is_shadowed(tree, &name, node, outer) {
                    continue;
                }
                reads.push(CrossingRead { node, member, element, run });
            }
            if reads.is_empty() {
                continue;
            }
            let (intrinsic_alias, value) = value_written(tree, binding, entry);
            let rewritable = model.rewritable_by_code_it_cannot_read(tree, binding);
            for read in reads {
                if model.resolve(tree, read.node) != Some(binding) {
                    continue;
                }
                if rewritable {
                    let intact = cache.with(|c| c.builtins_intact_at(tree, read.node));
                    match fail_on(tree, intact) {
                        Some(true) => {}
                        Some(false) => continue,
                        None => return Vec::new(),
                    }
                }
                if let Some(member) = read.member {
                    if let Some(element) = read.element {
                        if effects.binding_is_immutable_container(tree, binding, None, None, false) && run_admitted(tree, read.run, binding, entry) {
                            substitutions.push(Substitution { target: member, value: element, binding, stored_again: None });
                        }
                    }
                    continue;
                }
                let Some(value) = value else { continue };
                if !run_admitted(tree, read.run, binding, entry) {
                    continue;
                }
                if intrinsic_alias {
                    if let Some(alias) = identifier_name(tree, entry.value) {
                        let alias = alias.to_string();
                        if model.lookup(tree, &alias, model.scope_of(read.node), false, &[]).is_some() {
                            continue;
                        }
                    }
                }
                substitutions.push(Substitution { target: read.node, value, binding, stored_again: None });
            }
        }
        substitutions
    }

    /// `_decide_expressions`: the single-use, side-effect-free, non-literal expression inlines of
    /// one round.
    fn decide_expressions(
        &mut self,
        tree: &mut JsTree,
        scope: NodeId,
        candidates: &Candidates,
        mutated: &HashSet<String>,
        decl_ids: &HashSet<NodeId>,
        cache: &Shared<ModelCache>,
    ) -> Vec<Substitution> {
        let effects = cache.with(|c| c.effects(tree));
        let Some(effects) = fail_on(tree, effects) else { return Vec::new() };
        let to_inline = {
            let model = effects.model();
            let ref_counts = references_in_scope(tree, scope, candidates, decl_ids, &model);
            let mut to_inline: Candidates = IndexMap::new();
            for (&binding, entry) in candidates {
                let init = entry.value;
                if is_constant_value(tree, init, &model) || ref_counts.get(&binding).copied().unwrap_or(0) != 1 {
                    continue;
                }
                if !is_primitive_and_pure(tree, init) {
                    continue;
                }
                if collect_identifier_names(tree, init).iter().any(|name| mutated.contains(name)) {
                    continue;
                }
                to_inline.insert(binding, *entry);
            }
            to_inline
        };
        if to_inline.is_empty() {
            return Vec::new();
        }
        let reaching = cache.with(|c| c.reaching(tree));
        let Some(reaching) = fail_on(tree, reaching) else { return Vec::new() };
        let substitutions = {
            let model = effects.model();
            let names: HashSet<String> = to_inline.keys().map(|&b| model.arena[b].name.clone()).collect();
            let mut substitutions = Vec::new();
            for node in walk_scope(tree, scope, true) {
                let Some(name) = identifier_name(tree, node) else { continue };
                if !names.contains(name) || decl_ids.contains(&node) {
                    continue;
                }
                if reference_role(tree, node) != Role::Read {
                    continue;
                }
                let Some(binding) = model.resolve(tree, node) else { continue };
                let Some(entry) = to_inline.get(&binding) else { continue };
                if !reaching.value_preserved(tree, binding, entry.value, node) {
                    continue;
                }
                if !free_variables_preserved(tree, entry.value, node, &model, &reaching) {
                    continue;
                }
                if hides_a_throw_under_typeof(tree, node, entry.value, &model) {
                    continue;
                }
                substitutions.push(Substitution { target: node, value: entry.value, binding, stored_again: None });
            }
            substitutions
        };
        moving_each_conversion_once(tree, substitutions, &to_inline, &effects)
    }

    /// `_decide_dead_declarators`: which declarators of the round-inlined bindings are up for
    /// removal.
    fn decide_dead_declarators(
        &mut self,
        tree: &mut JsTree,
        candidates: &Candidates,
        substitutions: &[Substitution],
        cache: &Shared<ModelCache>,
    ) -> (Vec<DeclaratorRemoval>, Vec<BindingId>) {
        let model = cache.with(|c| c.model(tree));
        let Some(model) = fail_on(tree, model) else { return (Vec::new(), Vec::new()) };
        let model = model.borrow();
        let mut removals = Vec::new();
        let mut bindings = Vec::new();
        let order: IndexSet<BindingId> = substitutions.iter().map(|s| s.binding).collect();
        for binding in order {
            let Some(entry) = candidates.get(&binding) else { continue };
            if !declarator_may_go(tree, binding, entry, &model) {
                continue;
            }
            removals.push(DeclaratorRemoval { declarator: entry.declarator, name: model.arena[binding].name.clone() });
            bindings.push(binding);
        }
        (removals, bindings)
    }
}

/// `_index_array_immutable`.
fn index_array_immutable(tree: &mut JsTree, obj: NodeId, effects: &EffectModel) -> bool {
    let binding = effects.model().resolve(tree, obj);
    let Some(binding) = binding else { return false };
    effects.binding_is_immutable_container(tree, binding, None, None, true)
}

/// `_index_access_element`: the node an index access into a candidate's array of constants is
/// replaced with, or `None` when the access names no in-bounds constant element.
fn index_access_element(tree: &mut JsTree, member: NodeId, entry: &CandidateEntry, model: &SemanticModel) -> Option<NodeId> {
    let Js::MemberExpression { property, .. } = tree.kind(member) else { return None };
    let Some(Js::NumericLiteral { value, .. }) = property.map(|p| tree.kind(p)) else { return None };
    let index = exact_integer(*value)?;
    let Js::ArrayExpression { elements, .. } = tree.kind(entry.value) else { return None };
    if index < BigInt::from(0) || index >= BigInt::from(elements.len()) {
        return None;
    }
    let index: usize = index.try_into().ok()?;
    let element = elements[index];
    constant_node(tree, element, model)
}

/// `_free_variables_preserved`: whether re-evaluating `value` at `use_` yields the same result
/// it had where `value` was defined.
fn free_variables_preserved(tree: &JsTree, value: NodeId, use_: NodeId, model: &SemanticModel, reaching: &ReachingModel) -> bool {
    let use_scope = model.scope_of(use_);
    for ident in tree.walk(value) {
        let Some(name) = identifier_name(tree, ident) else { continue };
        if !model.is_reference(tree, ident) {
            continue;
        }
        let binding = model.resolve(tree, ident);
        if model.lookup(tree, name, use_scope, false, &[]) != binding {
            return false;
        }
        if binding.is_none() && model.names_a_dynamic_scope_may_create(tree).contains(name) {
            return false;
        }
        if let Some(binding) = binding {
            if !reaching.value_preserved(tree, binding, value, use_) {
                return false;
            }
        }
    }
    true
}

impl Transformer<Js> for JsConstantInlining {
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

impl BatchedTransformer for JsConstantInlining {}

impl PlanBatch<ScopePlan> for JsConstantInlining {
    fn plan_state(&mut self) -> &mut PlanState<ScopePlan> {
        &mut self.plans
    }

    fn open_batch(&mut self) {
        self.plans.plans.clear();
        self.emissions.clear();
    }

    fn submit(&mut self, plan: ScopePlan) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: ScopePlan) {
        for sub in &plan.substitutions {
            if !tree.is_attached(sub.target) {
                continue;
            }
            let substituted = if matches!(tree.kind(sub.target), Js::Identifier { .. }) {
                let mut in_a_with_body = |tree: &JsTree, node: NodeId| stands_in_a_with_body(tree, node);
                substitute_use_position(tree, sub.target, sub.value, &mut in_a_with_body, false)
            } else {
                tree.replace_in_parent(sub.target, sub.value)
            };
            if !substituted {
                continue;
            }
            self.mark_changed(tree);
            self.edits_applied += 1;
            if let Some(declarator) = sub.stored_again {
                self.left_dead.entry(plan.unit).or_default().insert(declarator);
            }
        }
        if !plan.declarator_removals.is_empty() {
            let referenced = still_referenced(tree, &plan);
            for (position, removal) in plan.declarator_removals.iter().enumerate() {
                if referenced.contains(&position) {
                    continue;
                }
                if !tree.is_attached(removal.declarator) {
                    continue;
                }
                remove_declarator(tree, removal.declarator);
                self.mark_changed(tree);
                self.edits_applied += 1;
            }
        }
    }
}

impl UnitTransformer<Js> for JsConstantInlining {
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
        Some(scope_nested_stops)
    }

    fn pass_name(&self) -> &'static str {
        "JsConstantInlining"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    /// `run`: sweep until a sweep lands no edit.
    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if matches!(tree.kind(program), Js::Script { .. }) {
            self.root = Some(program);
            self.left_dead = IndexMap::new();
            loop {
                self.edits_applied = 0;
                self.sweep(tree, program);
                if frames::failed(tree) || self.edits_applied == 0 {
                    break;
                }
            }
        }
        tree.leave(1);
    }

    /// `sweep`: ask which units are due, clear the values the folds of the sweep before left
    /// dead, and look at the units due.
    fn sweep(&mut self, tree: &mut JsTree, program: NodeId) {
        if !tree.enter(1) {
            return;
        }
        let due = self.due(tree, program);
        if !frames::failed(tree) {
            self.clear_dead_values(tree, program);
        }
        if !frames::failed(tree) {
            self.look_at_each(tree, program, &due);
        }
        tree.leave(1);
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        batched_look_at_each(self, tree, program, due);
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    fn look(&mut self, tree: &mut JsTree, _program: NodeId, unit: NodeId) {
        scope_unit_look(self, tree, unit, |pass, tree, unit, scope| pass.process_scope(tree, unit, scope));
        frames::settle(tree);
    }
}

impl BatchedUnitTransformer<ScopePlan> for JsConstantInlining {}

impl JsUnitTransformer for JsConstantInlining {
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
        crate::scripts::js::deobfuscation::sequences::replay::replay("constants");
    }
}
