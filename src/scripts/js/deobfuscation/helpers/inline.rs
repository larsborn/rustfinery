//! Inlining and renaming of `helpers.py`: what a call to a trivial function answers, whether its
//! arguments may be substituted into it, the substitution itself, and the renames and new names
//! of bindings a splice moves.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use super::cached;
use super::syntax::{collect_identifier_names, extract_identifier_params, is_closed_expression, is_code_holder, is_literal, is_simple_expression};
use super::values::PROTO_KEY;
use crate::error::Error;
use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::{NodeId, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::effects::{side_effect_free, SideEffectScan};
use crate::scripts::js::analysis::evaluation::{optional_link_below, walk_scope};
use crate::scripts::js::analysis::model::{
    is_invocation_target, is_use_position, reference_role, strict_at, tolerates_unresolvable, Arena, BindingId, BindingKind, Role, ScopeId, SemanticModel,
};
use crate::scripts::js::keys::unheld;
use crate::scripts::js::model::{callee_form_sensitive, is_logical_assignment_operator, stands_in_a_with_body, strip_parens, wraps_return, Js, JsTree, PropertyKind};

/// The callback `in_a_with_body`: whether a node stands in the body of a `with` statement.
pub type InAWithBody<'a> = &'a mut dyn FnMut(&JsTree, NodeId) -> bool;

/// One of the oracles of `is_safe_iife_inline`.
pub type Oracle<'a> = Option<&'a mut dyn FnMut(&mut JsTree, NodeId) -> bool>;

/// `_InlineOracles`: the oracles `is_safe_iife_inline` sharpens its side-effect reading with.
#[derive(Default)]
pub struct InlineOracles<'a> {
    pub call_pure: Oracle<'a>,
    pub read_effect: Oracle<'a>,
    pub call_established: Oracle<'a>,
    pub arg_may_throw: Oracle<'a>,
    pub arg_is_stable: Oracle<'a>,
}

// ------------------------------------------------------------------------------------------------
// The order of evaluation
// ------------------------------------------------------------------------------------------------

/// `_parts_evaluated_in_order`: `None` (Python) is a marker of an operation that may run code.
fn parts_evaluated_in_order(tree: &JsTree, node: NodeId) -> Option<Vec<Option<NodeId>>> {
    let mut parts: Vec<Option<NodeId>> = Vec::new();
    match tree.kind(node) {
        Js::CallExpression { callee, arguments, .. } | Js::NewExpression { callee, arguments, .. } => {
            let optional = matches!(tree.kind(node), Js::CallExpression { optional: true, .. });
            let callee = (*callee)?;
            if optional || optional_link_below(tree, callee) {
                return None;
            }
            parts.push(Some(callee));
            for &argument in arguments {
                if let Js::SpreadElement { argument: inner } = tree.kind(argument) {
                    parts.push(*inner);
                    parts.push(None);
                } else {
                    parts.push(Some(argument));
                }
            }
            parts.push(None);
            Some(parts)
        }
        Js::ArrayExpression { elements, .. } => {
            for element in elements.iter().flatten() {
                if let Js::SpreadElement { argument } = tree.kind(*element) {
                    parts.push(*argument);
                    parts.push(None);
                } else {
                    parts.push(Some(*element));
                }
            }
            Some(parts)
        }
        Js::ObjectExpression { properties, .. } => {
            for &prop in properties {
                match tree.kind(prop) {
                    Js::SpreadElement { argument } => {
                        parts.push(*argument);
                        parts.push(None);
                    }
                    Js::Property { key, value, computed, method, kind, .. } => {
                        if *computed {
                            parts.push(*key);
                            parts.push(None);
                        }
                        if *kind == PropertyKind::Init && !method {
                            parts.push(*value);
                        }
                    }
                    _ => return None,
                }
            }
            Some(parts)
        }
        Js::TemplateLiteral { expressions, .. } => {
            for &expression in expressions {
                parts.push(Some(expression));
                parts.push(None);
            }
            Some(parts)
        }
        Js::ParenthesizedExpression { expression, .. } => Some(vec![*expression]),
        _ => None,
    }
}

/// `_collect_unconditional_evaluation`: the names met in evaluation order, `None` for every
/// operation that may run code.
pub fn collect_unconditional_evaluation(tree: &JsTree, expr: NodeId) -> Vec<Option<String>> {
    let mut events: Vec<Option<String>> = Vec::new();
    let mut stack: Vec<Option<NodeId>> = vec![Some(expr)];
    while let Some(node) = stack.pop() {
        let Some(node) = node else {
            events.push(None);
            continue;
        };
        if let Js::Identifier { name, .. } = tree.kind(node) {
            events.push(Some(name.clone()));
            continue;
        }
        if let Some(parts) = parts_evaluated_in_order(tree, node) {
            stack.extend(parts.into_iter().rev());
            continue;
        }
        let children: Vec<Option<NodeId>> = match tree.kind(node) {
            Js::CallExpression { .. } | Js::NewExpression { .. } | Js::TaggedTemplateExpression { .. } => {
                events.push(None);
                continue;
            }
            Js::AssignmentExpression { left, operator, right } => {
                let mut children: Vec<Option<NodeId>> = [*left, *right].into_iter().flatten().map(Some).collect();
                if is_logical_assignment_operator(operator) {
                    children.truncate(1);
                }
                children.push(None);
                children
            }
            Js::BinaryExpression { left, right, .. } => {
                let mut children: Vec<Option<NodeId>> = [*left, *right].into_iter().flatten().map(Some).collect();
                children.push(None);
                children
            }
            Js::UnaryExpression { operand, .. } => {
                let mut children: Vec<Option<NodeId>> = operand.iter().copied().map(Some).collect();
                children.push(None);
                children
            }
            Js::UpdateExpression { argument, .. } => {
                let mut children: Vec<Option<NodeId>> = argument.iter().copied().map(Some).collect();
                children.push(None);
                children
            }
            Js::LogicalExpression { left, right, .. } => {
                let mut children: Vec<Option<NodeId>> = left.iter().copied().map(Some).collect();
                if may_run_code(tree, &[*right]) {
                    children.push(None);
                }
                children
            }
            Js::ConditionalExpression { test, consequent, alternate } => {
                let mut children: Vec<Option<NodeId>> = test.iter().copied().map(Some).collect();
                if may_run_code(tree, &[*consequent, *alternate]) {
                    children.push(None);
                }
                children
            }
            Js::SequenceExpression { expressions } => expressions.iter().copied().map(Some).collect(),
            Js::MemberExpression { object, property, computed, optional } => {
                let mut children: Vec<Option<NodeId>> = object.iter().copied().map(Some).collect();
                if *computed && property.is_some() && !optional && !object.is_some_and(|o| optional_link_below(tree, o)) {
                    children.push(*property);
                }
                children.push(None);
                children
            }
            _ => continue,
        };
        stack.extend(children.into_iter().rev());
    }
    events
}

/// `_OPERATIONS`.
fn is_operation(kind: &Js) -> bool {
    matches!(
        kind,
        Js::AssignmentExpression { .. }
            | Js::BinaryExpression { .. }
            | Js::CallExpression { .. }
            | Js::ClassExpression { .. }
            | Js::MemberExpression { .. }
            | Js::NewExpression { .. }
            | Js::SpreadElement { .. }
            | Js::TaggedTemplateExpression { .. }
            | Js::TemplateLiteral { .. }
            | Js::UnaryExpression { .. }
            | Js::UpdateExpression { .. }
    )
}

/// `_may_run_code`.
pub(crate) fn may_run_code(tree: &JsTree, parts: &[Option<NodeId>]) -> bool {
    parts.iter().flatten().any(|part| walk_scope(tree, *part, false).into_iter().any(|n| is_operation(tree.kind(n)) && !is_literal(tree, n)))
}

/// `_param_written`.
fn param_written(tree: &JsTree, expr: NodeId, param_names: &HashSet<&str>) -> bool {
    tree.walk(expr).into_iter().any(|n| match tree.kind(n) {
        Js::Identifier { name, .. } => param_names.contains(name.as_str()) && reference_role(tree, n) != Role::Read,
        _ => false,
    })
}

/// `ReturnedExpression`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReturnedExpression {
    pub parts: Vec<NodeId>,
    pub param_names: Vec<String>,
}

impl ReturnedExpression {
    /// `sole_expression`.
    pub fn sole_expression(&self) -> Option<NodeId> {
        if self.parts.len() == 1 {
            Some(self.parts[0])
        } else {
            None
        }
    }
}

/// `arguments_substitutable`.
pub fn arguments_substitutable(tree: &JsTree, arguments: &[NodeId], param_names: &[String]) -> bool {
    if arguments.len() != param_names.len() {
        return false;
    }
    let distinct: HashSet<&String> = param_names.iter().collect();
    if distinct.len() != param_names.len() {
        return false;
    }
    !arguments.iter().any(|a| matches!(tree.kind(*a), Js::SpreadElement { .. }))
}

/// `expression_a_call_answers`.
pub fn expression_a_call_answers(tree: &JsTree, func: NodeId) -> Option<ReturnedExpression> {
    let answered = returned_by_its_shape(tree, func)?;
    let names: HashSet<&str> = answered.param_names.iter().map(String::as_str).collect();
    if answered.parts.iter().any(|part| param_written(tree, *part, &names)) {
        return None;
    }
    Some(answered)
}

/// `returns_an_expression`.
pub fn returns_an_expression(tree: &JsTree, func: NodeId) -> bool {
    returned_by_its_shape(tree, func).is_some()
}

/// `_returned_by_its_shape`.
fn returned_by_its_shape(tree: &JsTree, func: NodeId) -> Option<ReturnedExpression> {
    if wraps_return(tree, func) {
        return None;
    }
    let body = tree.kind(func).function_body()?;
    let Js::BlockStatement { body: statements, .. } = tree.kind(body) else { return None };
    let (&last, ahead) = statements.split_last()?;
    let Js::ReturnStatement { argument: Some(argument) } = tree.kind(last) else { return None };
    let mut parts = Vec::with_capacity(statements.len());
    for &statement in ahead {
        let Js::ExpressionStatement { expression: Some(expression), .. } = tree.kind(statement) else { return None };
        parts.push(*expression);
    }
    parts.push(*argument);
    let param_names = extract_identifier_params(tree, tree.kind(func).function_params().unwrap_or(&[]))?;
    Some(ReturnedExpression { parts, param_names })
}

/// `names_used_under_a_nested_scope`.
pub fn names_used_under_a_nested_scope(tree: &JsTree, expr: NodeId) -> HashSet<String> {
    let mut names = HashSet::new();
    for node in tree.walk(expr) {
        if is_code_holder(tree.kind(node)) {
            for n in tree.walk(node) {
                if let Js::Identifier { name, .. } = tree.kind(n) {
                    if is_use_position(tree, n) {
                        names.insert(name.clone());
                    }
                }
            }
        }
    }
    names
}

/// `_param_read_tolerates_unresolvable`.
fn param_read_tolerates_unresolvable(tree: &JsTree, expr: NodeId, name: &str) -> bool {
    tree.walk(expr).into_iter().any(|n| match tree.kind(n) {
        Js::Identifier { name: spelled, .. } => spelled == name && is_use_position(tree, n) && tolerates_unresolvable(tree, n),
        _ => false,
    })
}

fn use_counts(tree: &JsTree, parts: &[NodeId]) -> HashMap<String, usize> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for &part in parts {
        for n in tree.walk(part) {
            if let Js::Identifier { name, .. } = tree.kind(n) {
                if is_use_position(tree, n) {
                    *counts.entry(name.clone()).or_default() += 1;
                }
            }
        }
    }
    counts
}

/// `is_safe_iife_inline`.
pub fn is_safe_iife_inline(tree: &mut JsTree, parts: &[NodeId], param_names: &[String], call_args: &[NodeId], oracles: InlineOracles) -> bool {
    let InlineOracles { mut call_pure, mut read_effect, mut call_established, mut arg_may_throw, mut arg_is_stable } = oracles;
    let names: HashSet<&str> = param_names.iter().map(String::as_str).collect();
    if parts.iter().any(|part| param_written(tree, *part, &names)) {
        return false;
    }
    let counts = use_counts(tree, parts);
    let count = |name: &str| counts.get(name).copied().unwrap_or(0);
    for (i, &arg) in call_args.iter().enumerate() {
        if count(&param_names[i]) > 1 && !is_simple_expression(tree, arg) {
            return false;
        }
    }
    let deferred: HashSet<String> = parts.iter().flat_map(|part| names_used_under_a_nested_scope(tree, *part)).collect();
    for (i, &arg) in call_args.iter().enumerate() {
        if deferred.contains(&param_names[i]) && !is_literal(tree, arg) {
            return false;
        }
    }
    if let Some(arg_may_throw) = arg_may_throw.as_deref_mut() {
        for (i, &arg) in call_args.iter().enumerate() {
            if count(&param_names[i]) == 0 && arg_may_throw(tree, arg) {
                return false;
            }
            let stripped = strip_parens(tree, Some(arg));
            if let Some(stripped) = stripped.filter(|s| matches!(tree.kind(*s), Js::Identifier { .. })) {
                if arg_may_throw(tree, stripped) && parts.iter().any(|part| param_read_tolerates_unresolvable(tree, *part, &param_names[i])) {
                    return false;
                }
            }
        }
    }
    let assumptions = unheld();
    let mut effectful: HashSet<usize> = HashSet::new();
    for (i, &arg) in call_args.iter().enumerate() {
        let mut scan = SideEffectScan::new(&assumptions);
        scan.call_pure = call_pure.as_deref_mut().map(|f| f as &mut dyn FnMut(&mut JsTree, NodeId) -> bool);
        scan.read_effect = read_effect.as_deref_mut().map(|f| f as &mut dyn FnMut(&mut JsTree, NodeId) -> bool);
        scan.call_established = call_established.as_deref_mut().map(|f| f as &mut dyn FnMut(&mut JsTree, NodeId) -> bool);
        if !side_effect_free(tree, arg, &mut scan, false) {
            effectful.insert(i);
        }
    }
    for &i in &effectful {
        if count(&param_names[i]) != 1 {
            return false;
        }
    }
    let watched: HashSet<String> = call_args
        .iter()
        .enumerate()
        .filter(|(i, arg)| !effectful.contains(i) && !reads_nothing_code_may_change(tree, **arg))
        .map(|(i, _)| param_names[i].clone())
        .collect();
    let read_late = read_after_the_body_runs_code(tree, parts, &watched, &counts);
    for (i, &arg) in call_args.iter().enumerate() {
        if read_late.contains(&param_names[i]) {
            let stable = match arg_is_stable.as_deref_mut() {
                Some(arg_is_stable) => arg_is_stable(tree, arg),
                None => false,
            };
            if !stable {
                return false;
            }
        }
    }
    if effectful.is_empty() {
        return true;
    }
    let events: Vec<Option<String>> = parts.iter().flat_map(|part| collect_unconditional_evaluation(tree, *part)).collect();
    let mut param_order: HashMap<&str, usize> = HashMap::new();
    for (i, name) in param_names.iter().enumerate() {
        param_order.insert(name.as_str(), i);
    }
    let exposed: HashSet<usize> = call_args.iter().enumerate().filter(|(_, arg)| !is_literal(tree, **arg)).map(|(i, _)| i).collect();
    let mut order: Vec<usize> = Vec::new();
    let mut first_operation: Option<usize> = None;
    for event in &events {
        match event {
            None => {
                if first_operation.is_none() {
                    first_operation = Some(order.len());
                }
            }
            Some(name) => {
                if let Some(&index) = param_order.get(name.as_str()) {
                    if exposed.contains(&index) {
                        order.push(index);
                    }
                }
            }
        }
    }
    for &i in &exposed {
        let expected = if effectful.contains(&i) { 1 } else { count(&param_names[i]) };
        if order.iter().filter(|k| **k == i).count() != expected {
            return false;
        }
    }
    for (p, &i) in order.iter().enumerate() {
        if effectful.contains(&i) && first_operation.is_some_and(|f| p >= f) {
            return false;
        }
        for (q, &j) in order.iter().enumerate() {
            if effectful.contains(&j) && i != j && (i < j) != (p < q) {
                return false;
            }
        }
    }
    true
}

/// `_reads_nothing_code_may_change`.
pub(crate) fn reads_nothing_code_may_change(tree: &JsTree, argument: NodeId) -> bool {
    !walk_scope(tree, argument, false).into_iter().any(|n| match tree.kind(n) {
        Js::Identifier { .. } => is_use_position(tree, n),
        Js::MemberExpression { .. }
        | Js::CallExpression { .. }
        | Js::NewExpression { .. }
        | Js::TaggedTemplateExpression { .. }
        | Js::AssignmentExpression { .. }
        | Js::UpdateExpression { .. }
        | Js::AwaitExpression { .. }
        | Js::YieldExpression { .. } => true,
        _ => false,
    })
}

/// `_read_after_the_body_runs_code`.
fn read_after_the_body_runs_code(tree: &JsTree, parts: &[NodeId], names: &HashSet<String>, use_counts: &HashMap<String, usize>) -> HashSet<String> {
    let mut late: HashSet<String> = HashSet::new();
    if names.is_empty() {
        return late;
    }
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut ran = false;
    for &part in parts {
        for event in collect_unconditional_evaluation(tree, part) {
            match event {
                None => ran = true,
                Some(name) if names.contains(&name) => {
                    *seen.entry(name.clone()).or_default() += 1;
                    if ran {
                        late.insert(name);
                    }
                }
                Some(_) => {}
            }
        }
    }
    for name in names {
        if seen.get(name).copied().unwrap_or(0) != use_counts.get(name).copied().unwrap_or(0) {
            late.insert(name.clone());
        }
    }
    late
}

// ------------------------------------------------------------------------------------------------
// Substitution
// ------------------------------------------------------------------------------------------------

/// `substitute_params`.
pub fn substitute_params(
    tree: &mut JsTree,
    expression: NodeId,
    params: &[NodeId],
    arguments: &[NodeId],
    state: &mut TransformerState,
    held: Option<&Shared<ModelCache>>,
    in_a_with_body: InAWithBody,
) -> NodeId {
    let cloned = tree.clone_node(expression);
    let mut mapping: HashMap<String, NodeId> = HashMap::new();
    for (param, argument) in params.iter().zip(arguments.iter()) {
        if let Js::Identifier { name, .. } = tree.kind(*param) {
            mapping.insert(name.clone(), *argument);
        }
    }
    if let Js::Identifier { name, .. } = tree.kind(expression) {
        if let Some(&argument) = mapping.get(name) {
            if is_use_position(tree, expression) {
                return tree.clone_node(argument);
            }
        }
        return cloned;
    }
    if !introduces_nested_scope(tree, expression) {
        for node in tree.walk(cloned) {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            let Some(&argument) = mapping.get(name) else { continue };
            if is_use_position(tree, node) {
                let replacement = tree.clone_node(argument);
                substitute_use_position(tree, node, replacement, &mut *in_a_with_body, false);
            }
        }
        return cloned;
    }
    let held = match held {
        Some(held) => held.clone(),
        None => {
            let root = tree.tree_root(expression);
            if !matches!(tree.kind(root), Js::Script { .. }) {
                tree.fail_with(Error::Value("AssertionError".to_string()));
                return cloned;
            }
            model_cache(state, tree, root)
        }
    };
    let Some(shared) = cached(tree, &held, |c, tree| c.model(tree)) else { return cloned };
    let model = shared.borrow();
    let mut bindings: HashMap<String, Option<BindingId>> = HashMap::new();
    for &param in params {
        if let Js::Identifier { name, .. } = tree.kind(param) {
            bindings.insert(name.clone(), model.binding_of(tree, param));
        }
    }
    let originals = tree.walk(expression);
    let clones = tree.walk(cloned);
    for (original, clone) in originals.into_iter().zip(clones) {
        let Js::Identifier { name, .. } = tree.kind(original) else { continue };
        let name = name.clone();
        let Some(&argument) = mapping.get(&name) else { continue };
        let Some(Some(binding)) = bindings.get(&name).copied() else { continue };
        if model.resolve(tree, original) != Some(binding) {
            continue;
        }
        if tree.kind(clone).identifier_name() == Some(name.as_str()) {
            let replacement = tree.clone_node(argument);
            substitute_use_position(tree, clone, replacement, &mut *in_a_with_body, false);
        }
    }
    cloned
}

/// `_introduces_nested_scope`.
pub(crate) fn introduces_nested_scope(tree: &JsTree, node: NodeId) -> bool {
    tree.walk(node).into_iter().any(|n| is_code_holder(tree.kind(n)))
}

/// `_begins_a_chain`.
fn begins_a_chain(tree: &JsTree, node: NodeId) -> bool {
    match tree.parent(node).map(|p| tree.kind(p)) {
        Some(Js::MemberExpression { object, .. }) => *object == Some(node),
        Some(Js::CallExpression { callee, .. }) => *callee == Some(node),
        Some(Js::TaggedTemplateExpression { tag, .. }) => *tag == Some(node),
        _ => false,
    }
}

/// `spelled_for_the_position`.
pub fn spelled_for_the_position(tree: &mut JsTree, position: NodeId, replacement: NodeId, in_a_with_body: InAWithBody) -> NodeId {
    if is_invocation_target(tree, position) && callee_form_sensitive(tree, Some(replacement), position, in_a_with_body) {
        let zero = tree.add(Js::NumericLiteral { value: 0.0, raw: "0".to_string() });
        return tree.add(Js::SequenceExpression { expressions: vec![zero, replacement] });
    }
    if begins_a_chain(tree, position) && optional_link_below(tree, replacement) {
        return tree.add(Js::ParenthesizedExpression { expression: Some(replacement), terminated: true });
    }
    replacement
}

/// `substitute_use_position`.
pub fn substitute_use_position(tree: &mut JsTree, node: NodeId, replacement: NodeId, in_a_with_body: InAWithBody, as_spelled: bool) -> bool {
    let parent = tree.parent(node);
    if !is_use_position(tree, node) {
        return false;
    }
    if let Some(parent) = parent {
        match tree.kind(parent) {
            Js::ExportSpecifier { .. } => return false,
            Js::Property { key, shorthand: true, .. } => {
                if !shorthand_can_be_written_out(tree, node) {
                    return false;
                }
                if *key == Some(node) {
                    let key = tree.clone_node(node);
                    tree.set_child(parent, "key", Some(key));
                }
                tree.set_child(parent, "value", Some(replacement));
                tree.edit(parent, |kind| {
                    if let Js::Property { shorthand, .. } = kind {
                        *shorthand = false;
                    }
                });
                return true;
            }
            _ => {}
        }
    }
    let replacement = if as_spelled { replacement } else { spelled_for_the_position(tree, node, replacement, in_a_with_body) };
    tree.replace_in_parent(node, replacement)
}

/// `shorthand_can_be_written_out`.
pub fn shorthand_can_be_written_out(tree: &JsTree, node: NodeId) -> bool {
    let Some(holder) = tree.parent(node) else { return false };
    let Js::Property { key, value, computed, shorthand, .. } = tree.kind(holder) else { return false };
    if !shorthand {
        return false;
    }
    if *computed || *value != Some(node) {
        return false;
    }
    match key.map(|k| tree.kind(k)) {
        Some(Js::Identifier { name, .. }) => name != PROTO_KEY,
        _ => true,
    }
}

/// `spelled_by_a_shorthand`.
pub fn spelled_by_a_shorthand(tree: &JsTree, name: NodeId) -> bool {
    let mut holder = tree.parent(name);
    if let Some(h) = holder {
        if let Js::AssignmentPattern { left, .. } = tree.kind(h) {
            if *left == Some(name) {
                holder = tree.parent(h);
            }
        }
    }
    matches!(holder.map(|h| tree.kind(h)), Some(Js::Property { shorthand: true, .. }))
}

// ------------------------------------------------------------------------------------------------
// Renames
// ------------------------------------------------------------------------------------------------

/// `binding_renamable`.
pub fn binding_renamable(tree: &JsTree, binding: BindingId, model: &SemanticModel) -> bool {
    let b = &model.arena[binding];
    if !b.copies_made.is_empty() || !b.copies_received.is_empty() || b.reachable_through_a_handed_object || model.reflection_can_reach_from_its_scope(tree, binding) {
        return false;
    }
    for &declaration in &b.declarations {
        if spelled_by_a_shorthand(tree, declaration) {
            return false;
        }
        if model.lookup(tree, &b.name, model.scope_of(declaration), false, &[]) != Some(binding) {
            return false;
        }
    }
    for &reference in b.reads.iter().chain(b.writes.iter()).chain(b.indefinite_writes.iter()) {
        let Js::Identifier { name, .. } = tree.kind(reference) else { return false };
        if *name != b.name || !is_use_position(tree, reference) || tree.parent(reference).is_some_and(|p| matches!(tree.kind(p), Js::ExportSpecifier { .. })) {
            return false;
        }
        if spelled_by_a_shorthand(tree, reference) && !shorthand_can_be_written_out(tree, reference) {
            return false;
        }
    }
    let scope_node = model.arena[b.scope].node;
    !walk_scope(tree, scope_node, true).into_iter().any(|node| match tree.kind(node) {
        Js::FunctionDeclaration { id: Some(id), .. } => tree.kind(*id).identifier_name() == Some(b.name.as_str()) && !b.declarations.contains(id),
        _ => false,
    })
}

/// `rename_bindings`.
pub fn rename_bindings(tree: &mut JsTree, model: &SemanticModel, renamed: &IndexMap<BindingId, String>) {
    let spellings: Vec<(String, Vec<NodeId>, Vec<NodeId>)> = renamed
        .iter()
        .map(|(binding, name)| {
            let b = &model.arena[*binding];
            let references = b.reads.iter().chain(b.writes.iter()).chain(b.indefinite_writes.iter()).copied().collect();
            (name.clone(), b.declarations.clone(), references)
        })
        .collect();
    for (name, declarations, references) in spellings {
        respell(tree, &declarations, &references, &name);
    }
}

fn set_name(tree: &mut JsTree, node: NodeId, name: &str) {
    tree.edit(node, |kind| {
        if let Js::Identifier { name: spelled, .. } = kind {
            *spelled = name.to_string();
        }
    });
}

/// `_respell`.
fn respell(tree: &mut JsTree, declarations: &[NodeId], references: &[NodeId], name: &str) {
    for &declaration in declarations {
        set_name(tree, declaration, name);
    }
    let mut respelled: HashSet<NodeId> = HashSet::new();
    for &reference in references {
        if !respelled.insert(reference) {
            continue;
        }
        let shorthand = tree.parent(reference).is_some_and(|p| matches!(tree.kind(p), Js::Property { shorthand: true, .. }));
        if shorthand {
            let offset = tree.offset(reference);
            let spelled = tree.add_at(Js::identifier(name), offset);
            let written_out = substitute_use_position(tree, reference, spelled, &mut |t, n| stands_in_a_with_body(t, n), false);
            if !written_out {
                tree.fail_with(Error::Value("AssertionError".to_string()));
                return;
            }
        } else {
            set_name(tree, reference, name);
        }
    }
}

/// `_lands_where_it_is_watched`.
fn lands_where_it_is_watched(tree: &JsTree, model: &SemanticModel, name: &str, scope: ScopeId) -> bool {
    model.lands_on_the_host(tree, name, scope) || model.lands_where_the_program_reads(tree, name, scope)
}

/// `name_off_the_host`.
pub fn name_off_the_host(tree: &JsTree, base: &str, scope: ScopeId, model: &SemanticModel, taken: &mut dyn FnMut(&str) -> bool) -> Option<String> {
    if !taken(base) && !lands_where_it_is_watched(tree, model, base, scope) {
        return Some(base.to_string());
    }
    let name = super::syntax::fresh_name(base, &mut |candidate| candidate == base || taken(candidate));
    if lands_where_it_is_watched(tree, model, &name, scope) {
        return None;
    }
    Some(name)
}

/// `host_landing_names`.
pub fn host_landing_names(
    tree: &mut JsTree,
    bindings: &[BindingId],
    landing: &mut dyn FnMut(BindingId) -> Option<ScopeId>,
    model: &SemanticModel,
    text: &[NodeId],
    declared_by: &SemanticModel,
) -> Option<IndexMap<BindingId, String>> {
    let mut chosen: IndexMap<BindingId, String> = IndexMap::new();
    let mut spelled: Option<HashSet<String>> = None;
    for &binding in bindings {
        let Some(scope) = landing(binding) else { continue };
        let name = declared_by.arena[binding].name.clone();
        if !lands_where_it_is_watched(tree, model, &name, scope) {
            continue;
        }
        if !binding_renamable(tree, binding, declared_by) {
            return None;
        }
        if spelled.is_none() {
            let mut names = HashSet::new();
            for &t in text {
                names.extend(collect_identifier_names(tree, t).iter().cloned());
            }
            spelled = Some(names);
        }
        let taken = spelled.as_mut().expect("collected");
        let new = name_off_the_host(tree, &name, scope, model, &mut |candidate| taken.contains(candidate))?;
        taken.insert(new.clone());
        chosen.insert(binding, new);
    }
    Some(chosen)
}

/// `hoist_path_is_clear`.
pub fn hoist_path_is_clear(arena: &Arena, names: &HashSet<String>, site_scope: ScopeId, var_scope: ScopeId, exclude: &[BindingId]) -> bool {
    let mut scope = Some(site_scope);
    while let Some(s) = scope {
        if s == var_scope {
            break;
        }
        let bindings = &arena[s].bindings;
        if names.iter().any(|name| bindings.get(name).is_some_and(|b| !exclude.contains(b))) {
            return false;
        }
        scope = arena[s].parent;
    }
    true
}

/// `inlined_declarations_safe`: `declared_scope` is a scope of `declared_by`, whose bindings
/// the reference reads off the scope object; `site_scope` a scope of `root_model`.
pub fn inlined_declarations_safe(
    tree: &JsTree,
    declared_by: &SemanticModel,
    declared_scope: ScopeId,
    root_model: &SemanticModel,
    site_scope: ScopeId,
    exclude: &[BindingId],
    renamed: &IndexMap<BindingId, String>,
) -> bool {
    let bindings = &declared_by.arena[declared_scope].bindings;
    let spelled = |name: &String, binding: &BindingId| renamed.get(binding).cloned().unwrap_or_else(|| name.clone());
    let hoisted: HashSet<String> =
        bindings.iter().filter(|(_, b)| declared_by.arena[**b].is_hoisted()).map(|(name, b)| spelled(name, b)).collect();
    let lexical: HashSet<String> =
        bindings.iter().filter(|(_, b)| declared_by.arena[**b].is_lexical()).map(|(name, b)| spelled(name, b)).collect();
    if !hoisted.is_empty() {
        let Some(var_scope) = root_model.arena.var_scope(site_scope) else { return false };
        if !root_model.declaration_may_land(tree, &hoisted, var_scope, exclude) {
            return false;
        }
        if !hoist_path_is_clear(&root_model.arena, &hoisted, site_scope, var_scope, exclude) {
            return false;
        }
    }
    lexical.is_empty() || root_model.declaration_may_land(tree, &lexical, site_scope, exclude)
}

// ------------------------------------------------------------------------------------------------
// References
// ------------------------------------------------------------------------------------------------

/// `binding_has_references`.
pub fn binding_has_references(
    tree: &JsTree,
    model: &SemanticModel,
    binding: Option<BindingId>,
    exclude: Option<NodeId>,
    exclude_ids: Option<&HashSet<NodeId>>,
) -> bool {
    let Some(binding) = binding else { return true };
    let excluded = |r: &NodeId| exclude_ids.is_some_and(|ids| !ids.is_empty() && ids.contains(r));
    if model.references(tree, binding, exclude).iter().any(|r| !excluded(r)) {
        return true;
    }
    for copy in model.annex_b_copies_of(binding) {
        let var = model.arena[copy].var;
        if !model.dynamic_references(tree, var, None).is_empty() || model.reached_without_a_reference(tree, var) {
            return true;
        }
        if model.references(tree, var, exclude).iter().any(|r| !excluded(r)) {
            return true;
        }
    }
    false
}

/// `nothing_still_names`.
pub fn nothing_still_names(tree: &JsTree, model: &SemanticModel, removed: &[NodeId]) -> bool {
    let inside: HashSet<NodeId> = removed.iter().flat_map(|root| tree.walk(*root)).collect();
    let mut asked: HashSet<BindingId> = HashSet::new();
    for &root in removed {
        for node in tree.walk(root) {
            if !matches!(tree.kind(node), Js::Identifier { .. }) {
                continue;
            }
            let Some(binding) = model.binding_of(tree, node) else { continue };
            if !asked.insert(binding) {
                continue;
            }
            let b = &model.arena[binding];
            if b.declarations.iter().any(|site| !inside.contains(site)) {
                continue;
            }
            if b.exported || binding_has_references(tree, model, Some(binding), None, Some(&inside)) {
                return false;
            }
            if model.dynamic_references(tree, binding, None).iter().any(|r| !inside.contains(r)) {
                return false;
            }
        }
    }
    true
}

/// `_functions_in`.
fn functions_in(tree: &JsTree, node: NodeId) -> Vec<NodeId> {
    let mut found = Vec::new();
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if tree.kind(current).is_function() {
            found.push(current);
        } else {
            pending.extend(tree.children(current));
        }
    }
    found
}

/// `noting_the_code_of_the_functions_in`.
pub fn noting_the_code_of_the_functions_in(tree: &JsTree, model: &SemanticModel, nodes: &[NodeId]) {
    for &node in nodes {
        for function in functions_in(tree, node) {
            model.noting_the_code_below(tree, function);
        }
    }
}

// ------------------------------------------------------------------------------------------------
// The trivial-function inliner
// ------------------------------------------------------------------------------------------------

/// `arg_may_throw` of `_effect_oracles`.
fn arg_may_throw(tree: &mut JsTree, models: &Shared<ModelCache>, node: NodeId) -> bool {
    let Some(effects) = cached(tree, &models, |c, tree| c.effects(tree)) else { return true };
    let mut read_established = |tree: &mut JsTree, n: NodeId| cached(tree, &models, |c, tree| c.read_established(tree, n)).unwrap_or(false);
    !effects.is_side_effect_free(tree, node, None, None, None, false, true, Some(&mut read_established), false)
}

/// `arg_is_stable` of `_effect_oracles`.
fn arg_is_stable(tree: &mut JsTree, models: &Shared<ModelCache>, node: NodeId) -> bool {
    let Some(name) = strip_parens(tree, Some(node)).filter(|n| matches!(tree.kind(*n), Js::Identifier { .. })) else { return false };
    let Some(shared) = cached(tree, &models, |c, tree| c.model(tree)) else { return false };
    let binding = shared.borrow().resolve(tree, name);
    let Some(binding) = binding else { return false };
    if shared.borrow().arena[binding].kind == BindingKind::Import {
        return false;
    }
    if arg_may_throw(tree, models, name) {
        return false;
    }
    let Some(effects) = cached(tree, &models, |c, tree| c.effects(tree)) else { return false };
    if effects.some_function_can_mutate(binding) || effects.mutators_escape(tree, binding) {
        return false;
    }
    let model = shared.borrow();
    !model.written_through_the_global_object(tree, binding, None)
        && !model.binding_maybe_reassigned_dynamically(tree, binding)
        && !model.reached_from_outside(tree, binding)
        && !model.reflection_can_reach(tree, binding)
}

/// `_effect_oracles`, as a block that receives them: the models of `held`, or of the shared
/// cache of the transformer over the script holding `node`; none where `node` stands in no
/// script.
fn with_effect_oracles<R>(
    tree: &mut JsTree,
    state: &mut TransformerState,
    node: NodeId,
    held: Option<&Shared<ModelCache>>,
    body: impl FnOnce(&mut JsTree, InlineOracles) -> R,
) -> R {
    let models = match held {
        Some(held) => held.clone(),
        None => {
            let root = tree.tree_root(node);
            if !matches!(tree.kind(root), Js::Script { .. }) {
                return body(tree, InlineOracles::default());
            }
            model_cache(state, tree, root)
        }
    };
    let mut call_pure = |tree: &mut JsTree, call: NodeId| match cached(tree, &models, |c, tree| c.effects(tree)) {
        Some(effects) => effects.is_pure_call(tree, call),
        None => false,
    };
    let mut read_effect = |tree: &mut JsTree, read: NodeId| match cached(tree, &models, |c, tree| c.model(tree)) {
        Some(model) => model.borrow().read_has_dynamic_effect(tree, read),
        None => true,
    };
    let mut call_established = |tree: &mut JsTree, call: NodeId| cached(tree, &models, |c, tree| c.call_established(tree, call)).unwrap_or(false);
    let mut may_throw = |tree: &mut JsTree, n: NodeId| arg_may_throw(tree, &models, n);
    let mut stable = |tree: &mut JsTree, n: NodeId| arg_is_stable(tree, &models, n);
    body(
        tree,
        InlineOracles {
            call_pure: Some(&mut call_pure),
            read_effect: Some(&mut read_effect),
            call_established: Some(&mut call_established),
            arg_may_throw: Some(&mut may_throw),
            arg_is_stable: Some(&mut stable),
        },
    )
}

/// `try_inline_trivial_function`.
pub fn try_inline_trivial_function(
    tree: &mut JsTree,
    func: NodeId,
    call: NodeId,
    state: &mut TransformerState,
    held: Option<&Shared<ModelCache>>,
    in_a_with_body: InAWithBody,
) -> Option<NodeId> {
    let answered = expression_a_call_answers(tree, func)?;
    if strict_at(tree, func) != strict_at(tree, call) {
        return None;
    }
    let Js::CallExpression { arguments: call_args, .. } = tree.kind(call) else { return None };
    let call_args = call_args.clone();
    let ReturnedExpression { parts, param_names } = answered;
    if !arguments_substitutable(tree, &call_args, &param_names) {
        return None;
    }
    let allowed: HashSet<String> = param_names.iter().cloned().collect();
    for &part in &parts {
        if !is_closed_expression(tree, part, &allowed) {
            return None;
        }
    }
    let safe = with_effect_oracles(tree, state, func, held, |tree, oracles| is_safe_iife_inline(tree, &parts, &param_names, &call_args, oracles));
    if !safe {
        return None;
    }
    let params: Vec<NodeId> = tree.kind(func).function_params().unwrap_or(&[]).to_vec();
    let mut inlined = Vec::with_capacity(parts.len());
    for &part in &parts {
        let mut at_the_call = |tree: &JsTree, _: NodeId| in_a_with_body(tree, call);
        let substituted = substitute_params(tree, part, &params, &call_args, state, held, &mut at_the_call);
        if !tree.kind(substituted).is_expression() {
            return None;
        }
        inlined.push(substituted);
    }
    if inlined.len() == 1 {
        Some(inlined[0])
    } else {
        Some(tree.add(Js::SequenceExpression { expressions: inlined }))
    }
}
