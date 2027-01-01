//! The .NET type a variable carries where it is read, and the non-null origin of the value it
//! holds: a port of `refinery.lib.scripts.ps1.analysis.variable_types`.
//!
//! [`type_at`], [`non_null_type_at`], [`constraint_converts`] and
//! [`value_under_declared_constraint`] keep the names of the reference. The `chased` sets of
//! the reference (`frozenset[id(node)]`) are sets of [`NodeId`]. Where the reference judges the
//! literal a constrained store converts to (`_judged(value_under_declared_constraint(...))`),
//! the literal is rendered into a scratch tree, so that a question about the type never edits
//! the tree it is asked of.

use std::collections::HashSet;

use crate::scripts::base::analysis::cfg::Flow;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast::{assignment_of, stored_value, target_constraints, StoredValue};
use crate::scripts::ps1::data::{is_assignable_to, resolve_type, type_is_sealed, VARIABLE_TYPES};
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{Ps1, Ps1Tree, ScopeModifier};

use super::dataflow::{FlowGraphs, FlowUnknown, VariableFlow};
use super::environment::{env_drive_text, ENV_DRIVE_TYPE};
use super::model::{is_mutated_in_place, Binding, BindingId};
use super::values::{convert, non_null_type, read, render, resolve_expression_type, Calls, Fact};

/// `_INSTALLS_ANY_TYPE`.
fn installs_any_type() -> FlowUnknown {
    FlowUnknown(
        FlowUnknown::READ_THROUGH_USING.0
            | FlowUnknown::SHADOWS_A_WIDER_SCOPE.0
            | FlowUnknown::HIDDEN_FROM_A_READER.0
            | FlowUnknown::WRITTEN_BY_DEFERRED_BODY.0
            | FlowUnknown::WRITTEN_BY_UNREADABLE_NAME.0
            | FlowUnknown::WRITTEN_THROUGH_ITS_VARIABLE.0,
    )
}

type Chased = HashSet<NodeId>;

fn binding_ref<'a, F: Flow<Ps1> + FlowGraphs>(flow: &'a VariableFlow<F>, id: Option<BindingId>) -> Option<&'a Binding> {
    id.map(|id| flow.semantic.binding(id))
}

/// `type_at`: the type of the value *var* reads where it stands, or `None` where no single type is.
pub fn type_at<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, var: NodeId, flow: &VariableFlow<F>) -> Option<TypeName> {
    type_at_chased(tree, var, flow, &Chased::new())
}

/// `_observed_write`: the binding a read belongs to and the one write it observes.
fn observed_write<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, var: NodeId, flow: &VariableFlow<F>) -> Option<(BindingId, Option<NodeId>)> {
    let binding = flow.semantic.binding_of(var)?;
    if flow.semantic.binding(binding).writes.is_empty() {
        return None;
    }
    if flow.unknowns(tree, binding).intersects(installs_any_type()) {
        return None;
    }
    Some((binding, flow.reaching_definition(tree, var)))
}

/// The one member of a set of answers, `None` for none or several (`named.pop() if len(named) == 1`).
fn single(answers: Vec<Option<TypeName>>) -> Option<TypeName> {
    let mut distinct: Vec<Option<TypeName>> = Vec::new();
    for answer in answers {
        if !distinct.contains(&answer) {
            distinct.push(answer);
        }
    }
    if distinct.len() == 1 {
        distinct.pop().unwrap()
    } else {
        None
    }
}

/// `_type_at`.
fn type_at_chased<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, var: NodeId, flow: &VariableFlow<F>, chased: &Chased) -> Option<TypeName> {
    let binding = flow.semantic.binding_of(var);
    if binding.is_none_or(|b| flow.semantic.binding(b).writes.is_empty()) {
        return pristine_type(tree, var);
    }
    let (binding, write) = observed_write(tree, var, flow)?;
    if let Some(write) = write {
        return installed_by(tree, write, flow, chased);
    }
    let givers = flow.writes_reaching(tree, var).unwrap_or_default();
    if !givers.is_empty() {
        let given: Vec<Option<TypeName>> = givers.iter().map(|&giver| established_by(tree, giver, flow)).collect();
        let mut distinct: Vec<Option<TypeName>> = Vec::new();
        for g in given {
            if !distinct.contains(&g) {
                distinct.push(g);
            }
        }
        if distinct.len() == 1 {
            return distinct.pop().unwrap();
        }
    }
    if flow.unknowns(tree, binding).intersects(FlowUnknown::WRITES_IN_SEVERAL_BODIES) {
        return None;
    }
    if flow.foreign_write_before(tree, var) || !flow.written_before(tree, var) {
        return None;
    }
    let writes: Vec<NodeId> = flow.semantic.binding(binding).writes.iter().map(|w| w.node).collect();
    let named: Vec<Option<TypeName>> =
        writes.into_iter().filter(|&w| !stores_through(tree, w)).map(|w| installed_by(tree, w, flow, chased)).collect();
    single(named)
}

/// `_pristine_type`: the type an automatic or preference variable holds in a fresh session.
fn pristine_type(tree: &Ps1Tree, var: NodeId) -> Option<TypeName> {
    let Ps1::Variable { name, scope, .. } = tree.kind(var) else {
        return None;
    };
    if *scope != ScopeModifier::None {
        return None;
    }
    let declared = VARIABLE_TYPES.get(&pystr::lower(name))?;
    resolve_type(declared.as_str())
}

/// `non_null_type_at`: the non-null type the value *var* reads carries where it stands.
pub fn non_null_type_at<F: Flow<Ps1> + FlowGraphs>(
    tree: &Ps1Tree,
    var: NodeId,
    flow: &VariableFlow<F>,
    calls: Option<&dyn Calls>,
) -> Option<TypeName> {
    non_null_type_at_chased(tree, var, flow, &Chased::new(), calls)
}

/// `_non_null_type_at`.
fn non_null_type_at_chased<F: Flow<Ps1> + FlowGraphs>(
    tree: &Ps1Tree,
    var: NodeId,
    flow: &VariableFlow<F>,
    chased: &Chased,
    calls: Option<&dyn Calls>,
) -> Option<TypeName> {
    let (_, write) = observed_write(tree, var, flow)?;
    origin_installed_by(tree, write?, flow, chased, calls)
}

/// `_origin_installed_by`.
fn origin_installed_by<F: Flow<Ps1> + FlowGraphs>(
    tree: &Ps1Tree,
    write: NodeId,
    flow: &VariableFlow<F>,
    chased: &Chased,
    calls: Option<&dyn Calls>,
) -> Option<TypeName> {
    if chased.contains(&write) {
        return None;
    }
    let mut chased = chased.clone();
    chased.insert(write);
    if !stores_through(tree, write) {
        return origin_established_by(tree, write, flow, &chased, calls);
    }
    non_null_type_at_chased(tree, write, flow, &chased, calls)
}

fn is_expression(tree: &Ps1Tree, node: Option<NodeId>) -> Option<NodeId> {
    node.filter(|&n| tree.kind(n).is_expression())
}

/// `_origin_established_by`.
fn origin_established_by<F: Flow<Ps1> + FlowGraphs>(
    tree: &Ps1Tree,
    write: NodeId,
    flow: &VariableFlow<F>,
    chased: &Chased,
    calls: Option<&dyn Calls>,
) -> Option<TypeName> {
    let Ps1::Variable { scope, .. } = tree.kind(write) else {
        return None;
    };
    let stored = stored_value(tree, write)?;
    let value = is_expression(tree, stored.value)?;
    if *scope == ScopeModifier::Env {
        return env_store_type(tree, write, &stored);
    }
    if stored.constraint.is_some() {
        let converted = declared_constraint_fact(tree, write, value)?;
        // `_judged(render(fact))`, with the literal rendered apart from the tree.
        let mut scratch = Ps1Tree::new();
        let literal = render(&mut scratch, &converted)?;
        return non_null_type(&scratch, literal, None, None, calls);
    }
    if constraint_converts(tree, binding_ref(flow, flow.semantic.binding_of(write)), value) {
        return None;
    }
    judged(tree, value, flow, chased, calls)
}

/// `_env_store_type`.
fn env_store_type(tree: &Ps1Tree, write: NodeId, stored: &StoredValue) -> Option<TypeName> {
    let value = is_expression(tree, stored.value)?;
    let held = if stored.constraint.is_some() {
        let converted = declared_constraint_fact(tree, write, value)?;
        let mut scratch = Ps1Tree::new();
        let literal = render(&mut scratch, &converted)?;
        if !scratch.kind(literal).is_expression() {
            return None;
        }
        env_drive_text(&scratch, literal)
    } else {
        env_drive_text(tree, value)
    };
    held.map(|_| ENV_DRIVE_TYPE.clone())
}

/// `_judged`.
fn judged<F: Flow<Ps1> + FlowGraphs>(
    tree: &Ps1Tree,
    value: NodeId,
    flow: &VariableFlow<F>,
    chased: &Chased,
    calls: Option<&dyn Calls>,
) -> Option<TypeName> {
    let typing = |_: &Ps1Tree, var: NodeId| type_at(tree, var, flow);
    let join = |_: &Ps1Tree, var: NodeId| non_null_type_at_chased(tree, var, flow, chased, calls);
    non_null_type(tree, value, Some(&typing), Some(&join), calls)
}

/// `_stores_through`.
fn stores_through(tree: &Ps1Tree, write: NodeId) -> bool {
    matches!(tree.kind(write), Ps1::Variable { .. }) && is_mutated_in_place(tree, write)
}

/// `_installed_by`.
fn installed_by<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, write: NodeId, flow: &VariableFlow<F>, chased: &Chased) -> Option<TypeName> {
    if !stores_through(tree, write) {
        return established_by(tree, write, flow);
    }
    if chased.contains(&write) {
        return None;
    }
    let mut chased = chased.clone();
    chased.insert(write);
    type_at_chased(tree, write, flow, &chased)
}

/// `_established_by`.
fn established_by<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, write: NodeId, flow: &VariableFlow<F>) -> Option<TypeName> {
    if matches!(tree.kind(write), Ps1::Variable { .. }) && assignment_of(tree, write).is_some() {
        return assigned_type(tree, write, flow);
    }
    let parent = tree.parent(write)?;
    if let Ps1::ForEachLoop { variable, iterable, .. } = tree.kind(parent) {
        if *variable == Some(write) {
            if let Ps1::Variable { scope: ScopeModifier::Env, .. } = tree.kind(write) {
                let elements = spelled_elements(tree, *iterable)?;
                let settled = elements.iter().all(|&element| env_drive_text(tree, element).is_some());
                return if settled { Some(ENV_DRIVE_TYPE.clone()) } else { None };
            }
            return element_type(tree, *iterable);
        }
    }
    None
}

/// `_assigned_type`.
fn assigned_type<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, write: NodeId, flow: &VariableFlow<F>) -> Option<TypeName> {
    let stored = stored_value(tree, write)?;
    if let Ps1::Variable { scope: ScopeModifier::Env, .. } = tree.kind(write) {
        return env_store_type(tree, write, &stored);
    }
    if let Some(constraint) = &stored.constraint {
        let constrained = resolve_type(constraint.as_str());
        let Some(constrained) = constrained else {
            return None;
        };
        if type_is_sealed(&constrained) {
            return Some(constrained);
        }
        let held = is_expression(tree, stored.value).and_then(|v| resolve_expression_type(tree, v, None))?;
        if is_assignable_to(&held, &constrained) != Some(true) {
            return None;
        }
        return Some(held);
    }
    let value = is_expression(tree, stored.value)?;
    stored_type(tree, value, binding_ref(flow, flow.semantic.binding_of(write)))
}

/// `_stored_type`.
fn stored_type(tree: &Ps1Tree, value: NodeId, binding: Option<&Binding>) -> Option<TypeName> {
    let named = resolve_expression_type(tree, value, None);
    if constraint_converts(tree, binding, value) {
        None
    } else {
        named
    }
}

/// `constraint_converts`: whether the binding's type constraint changes *value* before it is stored.
pub fn constraint_converts(tree: &Ps1Tree, binding: Option<&Binding>, value: NodeId) -> bool {
    let Some(binding) = binding else {
        return false;
    };
    if binding.constraints.is_empty() {
        return false;
    }
    if binding.constraints.len() > 1 {
        return true;
    }
    match &binding.constraints[0] {
        None => true,
        Some(constrained) => resolve_expression_type(tree, value, None).as_ref() != Some(constrained),
    }
}

/// `_declared_constraint_type`.
fn declared_constraint_type(tree: &Ps1Tree, write: NodeId) -> Option<TypeName> {
    if !matches!(tree.kind(write), Ps1::Variable { .. }) {
        return None;
    }
    let stored = stored_value(tree, write)?;
    let constraint = stored.constraint?;
    if target_constraints(tree, write).len() > 1 {
        return None;
    }
    resolve_type(constraint.as_str())
}

/// The fact `value_under_declared_constraint` renders, or `None`.
fn declared_constraint_fact(tree: &Ps1Tree, write: NodeId, value: NodeId) -> Option<Fact> {
    let constrained = declared_constraint_type(tree, write)?;
    let outcome = convert(&read(tree, Some(value)), &constrained);
    if outcome.may_throw() {
        None
    } else {
        Some(outcome.value)
    }
}

/// `value_under_declared_constraint`: the literal a constrained assignment stores, when *write* is
/// the target that declares the constraint (a fresh node in *tree*), or `None`.
pub fn value_under_declared_constraint(tree: &mut Ps1Tree, write: NodeId, value: NodeId) -> Option<NodeId> {
    let fact = declared_constraint_fact(tree, write, value)?;
    render(tree, &fact)
}

/// `_spelled_elements`.
fn spelled_elements(tree: &Ps1Tree, iterable: Option<NodeId>) -> Option<Vec<NodeId>> {
    let iterable = iterable?;
    match tree.kind(iterable) {
        Ps1::StringLiteral { .. } | Ps1::HereString { .. } => Some(vec![iterable]),
        Ps1::ArrayLiteral { elements } if !elements.is_empty() => {
            if elements.iter().any(|&e| !tree.kind(e).is_expression()) {
                return None;
            }
            Some(elements.clone())
        }
        _ => None,
    }
}

/// `_element_type`.
fn element_type(tree: &Ps1Tree, iterable: Option<NodeId>) -> Option<TypeName> {
    let elements = spelled_elements(tree, iterable)?;
    let mut named: Vec<TypeName> = Vec::new();
    for element in elements {
        let one = resolve_expression_type(tree, element, None)?;
        if !named.contains(&one) {
            named.push(one);
        }
    }
    if named.len() == 1 {
        named.pop()
    } else {
        None
    }
}
