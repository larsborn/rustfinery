//! The free functions of `refinery.lib.scripts.js.analysis.model`, lines 3546-5232: shown calls,
//! `arguments` objects, the values a node may evaluate to, timers, the sites running code from
//! texts, and the small helpers of the model.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use super::binding::{Binding, BindingId, BindingKind, JsModel};
use super::free::{
    call_of, enclosing_member_access, enclosing_operator, is_invocation_target, is_member_write_target, is_simple_assignment_target,
    is_the_this_of_a_script, is_unary_operand, prototype_surface_escapes, receiver_owner, references_own_arguments, strict_at, strips_to,
    walk_receiver_scope, APPLY, BIND, CALL, CALLEE_OR_LENGTH, CALL_OR_APPLY, CONSTRUCTOR, IDENTITY_OPERATORS, LENGTH, PROTOTYPE_YIELDING_KEYS,
    REFLECTIVE_INTRINSICS,
};
use super::semantic::SemanticModel;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment, GLOBAL_OBJECT_ALIASES, STRING_EVAL_NAMES};
use crate::scripts::js::analysis::reads;
use crate::scripts::js::analysis::texts::{built_function_source, read_code, CodeReading, HeldBySource};
use crate::scripts::js::keys::{
    call_code_texts, code_key, evaluates_to_a_primitive, key_is, key_may_be, key_text, no_is_stricter, unheld, ArgumentTexts, CalleeNames,
    KeyAssumptions, Names, TextMatters,
};
use crate::scripts::js::model::{is_logical_assignment_operator, strip_parens, Js, JsTree, MethodKind, VarKind};
use crate::scripts::js::numbers::canonical_array_index;
use crate::scripts::js::strict::has_simple_parameters;

/// `ShownCall`: a call of a function the text shows, with the arguments it receives there,
/// `None` where the text does not write them out.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ShownCall {
    pub node: NodeId,
    pub arguments: Option<Vec<NodeId>>,
}

fn call_arguments(tree: &JsTree, call: NodeId) -> Vec<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    }
}

fn callee_of(tree: &JsTree, call: NodeId) -> Option<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => *callee,
        _ => None,
    }
}

/// `_invocation`.
pub fn invocation(tree: &JsTree, read: NodeId) -> Option<(ShownCall, bool)> {
    if let Some(direct) = call_of(tree, read) {
        return Some((ShownCall { node: direct, arguments: Some(call_arguments(tree, direct)) }, false));
    }
    let method = enclosing_member_access(tree, read)?;
    let call = call_of(tree, method)?;
    if !matches!(tree.kind(call), Js::CallExpression { .. }) || !key_is(tree, method, CALL_OR_APPLY, &no_is_stricter()) {
        return None;
    }
    let arguments = call_arguments(tree, call);
    if let Some(first) = arguments.first() {
        if matches!(strip_parens(tree, Some(*first)).map(|f| tree.kind(f)), Some(Js::SpreadElement { .. })) {
            return Some((ShownCall { node: call, arguments: None }, true));
        }
    }
    if key_is(tree, method, CALL, &no_is_stricter()) {
        let rest = arguments.iter().skip(1).copied().collect();
        return Some((ShownCall { node: call, arguments: Some(rest) }, true));
    }
    if arguments.len() < 2 {
        return Some((ShownCall { node: call, arguments: Some(Vec::new()) }, true));
    }
    let listed = strip_parens(tree, Some(arguments[1]));
    let Some(Js::ArrayExpression { elements, .. }) = listed.map(|l| tree.kind(l)) else {
        return Some((ShownCall { node: call, arguments: None }, true));
    };
    let present: Vec<NodeId> = elements.iter().flatten().copied().collect();
    if present.len() < elements.len() {
        return Some((ShownCall { node: call, arguments: None }, true));
    }
    Some((ShownCall { node: call, arguments: Some(present) }, true))
}

/// `_extended_by`.
pub fn extended_by(tree: &JsTree, read: NodeId) -> Option<NodeId> {
    let cls = enclosing_operator(tree, read)?;
    match tree.kind(cls) {
        Js::ClassDeclaration { super_class, .. } | Js::ClassExpression { super_class, .. } if strips_to(tree, *super_class, read) => Some(cls),
        _ => None,
    }
}

fn class_members(tree: &JsTree, cls: NodeId) -> Vec<NodeId> {
    match tree.kind(cls) {
        Js::ClassDeclaration { body: Some(b), .. } | Js::ClassExpression { body: Some(b), .. } => match tree.kind(*b) {
            Js::ClassBody { body, .. } => body.clone(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// `_super_calls`.
pub fn super_calls(tree: &JsTree, cls: NodeId) -> Option<Vec<NodeId>> {
    for member in class_members(tree, cls) {
        let Js::MethodDefinition { value: Some(value), kind, .. } = tree.kind(member) else { continue };
        if *kind != MethodKind::Constructor {
            continue;
        }
        let mut calls = Vec::new();
        for node in walk_receiver_scope(tree, *value) {
            if let Js::CallExpression { callee, .. } = tree.kind(node) {
                if let Some(c) = strip_parens(tree, *callee) {
                    if matches!(tree.kind(c), Js::Identifier { name, .. } if name == "super") {
                        calls.push(node);
                    }
                }
            }
        }
        return Some(calls);
    }
    None
}

/// `_constructed_without_its_name`.
pub fn constructed_without_its_name(tree: &JsTree, cls: NodeId) -> bool {
    match tree.kind(cls) {
        Js::ClassDeclaration { decorators, .. } | Js::ClassExpression { decorators, .. } if !decorators.is_empty() => return true,
        _ => {}
    }
    for member in class_members(tree, cls) {
        let receiver = match tree.kind(member) {
            Js::MethodDefinition { decorators, .. } | Js::PropertyDefinition { decorators, .. } if !decorators.is_empty() => return true,
            Js::StaticBlock { .. } => Some(member),
            Js::MethodDefinition { is_static: true, value, .. } => *value,
            Js::PropertyDefinition { is_static: true, .. } => Some(member),
            _ => continue,
        };
        let Some(receiver) = receiver else { continue };
        for node in tree.walk(receiver) {
            if matches!(tree.kind(node), Js::ThisExpression {}) && receiver_owner(tree, node) == Some(receiver) {
                return true;
            }
        }
    }
    false
}

/// `_Way`: a name `SemanticModel._calls_shown` follows to a function or class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Way {
    pub binding: BindingId,
    pub nodes: Vec<NodeId>,
    pub alone: Option<NodeId>,
    pub unkeyed: HashSet<NodeId>,
}

/// `_passed_at`.
pub fn passed_at(tree: &JsTree, call: &ShownCall, position: usize) -> (Option<NodeId>, bool) {
    let Some(arguments) = &call.arguments else { return (None, true) };
    let spread = arguments
        .iter()
        .take(position + 1)
        .any(|a| matches!(strip_parens(tree, Some(*a)).map(|s| tree.kind(s)), Some(Js::SpreadElement { .. })));
    if spread {
        return (None, true);
    }
    if position < arguments.len() {
        return (strip_parens(tree, Some(arguments[position])), false);
    }
    (None, false)
}

fn is_regular_function(tree: &JsTree, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::FunctionExpression { .. } | Js::FunctionDeclaration { .. })
}

fn params_of(tree: &JsTree, function: NodeId) -> Vec<Option<NodeId>> {
    tree.kind(function).function_params().map(|p| p.iter().map(|n| Some(*n)).collect()).unwrap_or_default()
}

/// `has_mapped_arguments`.
pub fn has_mapped_arguments(tree: &JsTree, function: NodeId, strict: bool) -> bool {
    if !is_regular_function(tree, function) {
        return false;
    }
    aliases_arguments(tree, &params_of(tree, function), strict) && references_own_arguments(tree, function)
}

/// `aliases_arguments`.
pub fn aliases_arguments(tree: &JsTree, params: &[Option<NodeId>], strict: bool) -> bool {
    !strict && !params.is_empty() && params.iter().all(|p| matches!(p.map(|n| tree.kind(n)), Some(Js::Identifier { .. })))
}

/// `observes_arguments_aliasing`.
pub fn observes_arguments_aliasing(tree: &JsTree, function: NodeId) -> bool {
    if references_own_arguments(tree, function) {
        return true;
    }
    walk_receiver_scope(tree, function).into_iter().any(|n| is_direct_eval_call(tree, n))
}

/// `arguments_aliasing_changes`.
pub fn arguments_aliasing_changes(tree: &JsTree, function: NodeId, before: &[Option<NodeId>], after: &[Option<NodeId>], strict: bool) -> bool {
    if aliases_arguments(tree, before, strict) == aliases_arguments(tree, after, strict) {
        return false;
    }
    observes_arguments_aliasing(tree, function)
}

/// `is_global_object_base`.
pub fn is_global_object_base(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(base) = strip_parens(tree, node) else { return false };
    match tree.kind(base) {
        Js::ThisExpression {} => is_the_this_of_a_script(tree, base),
        Js::Identifier { name, .. } => GLOBAL_OBJECT_ALIASES.contains(name.as_str()),
        _ => false,
    }
}

/// `may_be_global_object_base`.
pub fn may_be_global_object_base(tree: &JsTree, node: Option<NodeId>) -> bool {
    let base = strip_parens(tree, node);
    if let Some(b) = base {
        if matches!(tree.kind(b), Js::ThisExpression {}) {
            return true;
        }
    }
    is_global_object_base(tree, base)
}

/// `_PatternExposure`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PatternExposure {
    pub named: Vec<String>,
    pub dynamic_key: bool,
    pub rest: bool,
}

/// `_pattern_reflective_exposure`.
pub fn pattern_reflective_exposure(tree: &JsTree, pattern: NodeId) -> PatternExposure {
    let mut exposure = PatternExposure { named: Vec::new(), dynamic_key: false, rest: false };
    let Js::ObjectPattern { properties, .. } = tree.kind(pattern) else { return exposure };
    for &prop in properties {
        match tree.kind(prop) {
            Js::RestElement { .. } => exposure.rest = true,
            Js::Property { .. } => match key_text(tree, prop) {
                None => exposure.dynamic_key = true,
                Some(name) => {
                    if key_may_be(tree, prop, REFLECTIVE_INTRINSICS) {
                        exposure.named.push(name);
                    }
                }
            },
            _ => {}
        }
    }
    exposure
}

/// `_last_positions`.
pub fn last_positions(params: &[Option<BindingId>]) -> Vec<Option<BindingId>> {
    let mut result = params.to_vec();
    let mut seen = HashSet::new();
    for index in (0..result.len()).rev() {
        let Some(binding) = result[index] else { continue };
        if seen.contains(&binding) {
            result[index] = None;
        }
        seen.insert(binding);
    }
    result
}

/// `_DELETE_OPERATOR`.
pub const DELETE_OPERATOR: &[&str] = &["delete"];

/// `_BINDINGS_A_STORE_CANNOT_REFUSE`.
pub fn a_store_cannot_refuse(kind: BindingKind) -> bool {
    matches!(kind, BindingKind::Var | BindingKind::Function | BindingKind::Param | BindingKind::Catch)
}

/// `is_delete_operand`.
pub fn is_delete_operand(tree: &JsTree, node: NodeId) -> bool {
    is_unary_operand(tree, enclosing_operator(tree, node), node, DELETE_OPERATOR)
}

/// `_displaces_arguments`.
pub fn displaces_arguments(tree: &JsTree, binding: &Binding, function: NodeId) -> bool {
    if binding.writes.iter().any(|w| !is_delete_operand(tree, *w)) {
        return true;
    }
    let own_id = match tree.kind(function) {
        Js::Script { .. } => None,
        Js::FunctionDeclaration { id, .. } | Js::FunctionExpression { id, .. } => *id,
        _ => None,
    };
    for &site in &binding.declarations {
        if own_id.is_some() && Some(site) == own_id {
            continue;
        }
        let Some(declarator) = tree.parent(site) else { return true };
        let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return true };
        if *id != Some(site) || init.is_some() {
            return true;
        }
        let Some(declaration) = tree.parent(declarator) else { return true };
        let Js::VariableDeclaration { kind, .. } = tree.kind(declaration) else { return true };
        if *kind != VarKind::Var {
            return true;
        }
        if matches!(tree.parent(declaration).map(|p| tree.kind(p)), Some(Js::ForInStatement { .. } | Js::ForOfStatement { .. })) {
            return true;
        }
    }
    false
}

/// `own_arguments_binding`.
pub fn own_arguments_binding(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<BindingId> {
    if !is_regular_function(tree, function) {
        return None;
    }
    let scope = model.function_scope(tree, function)?;
    let own = model.lookup(tree, "arguments", Some(scope), false, &[])?;
    let binding = &model.arena[own];
    if !matches!(binding.kind, BindingKind::Arguments | BindingKind::FuncName) {
        return None;
    }
    if displaces_arguments(tree, binding, function) {
        return None;
    }
    Some(own)
}

fn every_reference(binding: &Binding) -> impl Iterator<Item = NodeId> + '_ {
    binding.reads.iter().chain(&binding.writes).chain(&binding.dynamic_refs).chain(&binding.indefinite_writes).copied()
}

/// `arguments_reads_only_elements`.
pub fn arguments_reads_only_elements(tree: &JsTree, binding: &Binding) -> bool {
    for reference in every_reference(binding) {
        let Some(member) = enclosing_member_access(tree, reference) else { return false };
        if is_member_write_target(tree, member) {
            return false;
        }
        let computed = matches!(tree.kind(member), Js::MemberExpression { computed: true, .. });
        if !computed && !key_may_be(tree, member, LENGTH) {
            return false;
        }
    }
    true
}

/// `arguments_callee_is_its_function`.
pub fn arguments_callee_is_its_function(tree: &JsTree, model: &SemanticModel, function: NodeId, read: NodeId) -> bool {
    if !is_regular_function(tree, function) {
        return false;
    }
    let Some(own) = own_arguments_binding(tree, model, function) else { return false };
    if model.resolve(tree, read) != Some(own) {
        return false;
    }
    if model.may_run_as_strict(tree, function) || !has_simple_parameters(tree, function) {
        return false;
    }
    for reference in every_reference(&model.arena[own]) {
        let Some(member) = enclosing_member_access(tree, reference) else { return false };
        if is_member_write_target(tree, member) || is_invocation_target(tree, member) {
            return false;
        }
        let Some(key) = key_text(tree, member) else { return false };
        if !key_is(tree, member, CALLEE_OR_LENGTH, &model.assumed_keys) && canonical_array_index(&key).is_none() {
            return false;
        }
    }
    for node in walk_receiver_scope(tree, function) {
        if is_direct_eval_call(tree, node) {
            return false;
        }
        if matches!(tree.kind(node), Js::Identifier { name, .. } if name == "arguments") && !model.is_reference(tree, node) {
            return false;
        }
    }
    true
}

/// `call_supplies_an_arguments_object`.
pub fn call_supplies_an_arguments_object(tree: &JsTree, model: &SemanticModel, function: NodeId) -> bool {
    if !tree.kind(function).is_function() {
        return false;
    }
    let Some(own) = own_arguments_binding(tree, model, function) else { return false };
    if !arguments_reads_only_elements(tree, &model.arena[own]) {
        return false;
    }
    if strict_at(tree, function) || !has_simple_parameters(tree, function) {
        return true;
    }
    for param in tree.kind(function).function_params().unwrap_or(&[]).to_vec() {
        let binding = if matches!(tree.kind(param), Js::Identifier { .. }) { model.binding_of(tree, param) } else { None };
        match binding {
            None => return false,
            Some(b) => {
                let b = &model.arena[b];
                if !b.writes.is_empty() || !b.indefinite_writes.is_empty() {
                    return false;
                }
            }
        }
    }
    true
}

/// `forwarded_operands`.
pub fn forwarded_operands(tree: &JsTree, node: NodeId) -> Option<Vec<Option<NodeId>>> {
    match tree.kind(node) {
        Js::ParenthesizedExpression { expression, .. } => Some(vec![*expression]),
        Js::LogicalExpression { left, right, .. } => Some(vec![*left, *right]),
        Js::ConditionalExpression { consequent, alternate, .. } => Some(vec![*consequent, *alternate]),
        Js::SequenceExpression { expressions } => Some(expressions.last().map(|e| vec![Some(*e)]).unwrap_or_default()),
        Js::AssignmentExpression { right, .. } => Some(vec![*right]),
        _ => None,
    }
}

enum Pending {
    Node(Option<NodeId>),
    /// `_Below`.
    Below(NodeId, usize),
}

/// `object_leaves`: every node that may give `node` its value, in source order. Where `known` is
/// given, the leaves of every assignment the walk passes are kept in it and taken from it.
pub fn object_leaves(tree: &JsTree, node: Option<NodeId>, mut known: Option<&mut HashMap<NodeId, Vec<NodeId>>>) -> Vec<NodeId> {
    let mut leaves = Vec::new();
    let mut pending = vec![Pending::Node(node)];
    while let Some(cursor) = pending.pop() {
        let cursor = match cursor {
            Pending::Below(assignment, start) => {
                if let Some(known) = known.as_deref_mut() {
                    known.insert(assignment, leaves[start..].to_vec());
                }
                continue;
            }
            Pending::Node(None) => continue,
            Pending::Node(Some(c)) => c,
        };
        if let Some(known) = known.as_deref_mut() {
            if matches!(tree.kind(cursor), Js::AssignmentExpression { .. }) {
                if let Some(found) = known.get(&cursor) {
                    leaves.extend(found.iter().copied());
                    continue;
                }
                pending.push(Pending::Below(cursor, leaves.len()));
            }
        }
        let Some(mut operands) = forwarded_operands(tree, cursor) else {
            leaves.push(cursor);
            continue;
        };
        if matches!(tree.kind(cursor), Js::LogicalExpression { operator, .. } if operator == "&&") {
            operands.remove(0);
        }
        pending.extend(operands.into_iter().rev().map(Pending::Node));
    }
    leaves
}

/// `LeafKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum LeafKind {
    Name,
    This,
    ReadOff,
    Call,
}

impl LeafKind {
    pub fn value(self) -> &'static str {
        match self {
            LeafKind::Name => "name",
            LeafKind::This => "this",
            LeafKind::ReadOff => "read_off",
            LeafKind::Call => "call",
        }
    }
}

/// `object_leaf_kind`: one frame per level and one for the generator `any` reads.
pub fn object_leaf_kind(tree: &JsTree, leaf: NodeId) -> Option<LeafKind> {
    use crate::scripts::js::frames;
    if !frames::enter(tree, 1) {
        return None;
    }
    let kind = object_leaf_kind_level(tree, leaf);
    frames::leave(1);
    kind
}

fn object_leaf_kind_level(tree: &JsTree, leaf: NodeId) -> Option<LeafKind> {
    use crate::scripts::js::frames;
    match tree.kind(leaf) {
        Js::Identifier { .. } => Some(LeafKind::Name),
        Js::ThisExpression {} => Some(LeafKind::This),
        Js::MemberExpression { object, .. } => {
            if key_may_be(tree, leaf, &GLOBAL_OBJECT_ALIASES) {
                let leaves = object_leaves(tree, *object, None);
                if !frames::enter(tree, 1) {
                    return None;
                }
                let any = leaves.into_iter().any(|inner| object_leaf_kind(tree, inner).is_some());
                frames::leave(1);
                if any {
                    return Some(LeafKind::ReadOff);
                }
            }
            None
        }
        Js::CallExpression { .. } if function_a_call_runs(tree, leaf).is_some() => Some(LeafKind::Call),
        _ => None,
    }
}

fn is_name_or_written_function(tree: &JsTree, node: Option<NodeId>) -> Option<NodeId> {
    let n = node?;
    match tree.kind(n) {
        Js::Identifier { .. } | Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => Some(n),
        _ => None,
    }
}

/// `function_a_call_runs`.
pub fn function_a_call_runs(tree: &JsTree, call: NodeId) -> Option<NodeId> {
    let mut callee = strip_parens(tree, callee_of(tree, call));
    if reads_reflect_apply(tree, callee) {
        callee = call_arguments(tree, call).first().and_then(|a| strip_parens(tree, Some(*a)));
    } else if let Some(bound) = function_bound_by(tree, callee) {
        callee = Some(bound);
    } else if let Some(c) = callee {
        match tree.kind(c) {
            Js::MemberExpression { object, .. } if key_is(tree, c, CALL_OR_APPLY, &no_is_stricter()) => callee = strip_parens(tree, *object),
            Js::SequenceExpression { expressions } if !expressions.is_empty() => {
                callee = strip_parens(tree, expressions.last().copied());
            }
            _ => {}
        }
    }
    is_name_or_written_function(tree, callee)
}

/// `function_bound_by`.
pub fn function_bound_by(tree: &JsTree, value: Option<NodeId>) -> Option<NodeId> {
    let value = value?;
    let Js::CallExpression { callee, .. } = tree.kind(value) else { return None };
    let callee = strip_parens(tree, *callee)?;
    let Js::MemberExpression { object, .. } = tree.kind(callee) else { return None };
    if !key_is(tree, callee, BIND, &no_is_stricter()) {
        return None;
    }
    is_name_or_written_function(tree, strip_parens(tree, *object))
}

/// `_reads_reflect_apply`.
pub fn reads_reflect_apply(tree: &JsTree, callee: Option<NodeId>) -> bool {
    let Some(c) = callee else { return false };
    let Js::MemberExpression { object, .. } = tree.kind(c) else { return false };
    matches!(strip_parens(tree, *object).map(|b| tree.kind(b)), Some(Js::Identifier { name, .. }) if name == "Reflect")
        && key_is(tree, c, APPLY, &no_is_stricter())
}

/// `may_be_spelled_as_the_global_object`.
pub fn may_be_spelled_as_the_global_object(tree: &JsTree, node: Option<NodeId>) -> bool {
    object_leaves(tree, node, None).into_iter().any(|leaf| is_global_object_base(tree, Some(leaf)))
}

/// `_enclosing_call`.
pub fn enclosing_call(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let governor = enclosing_operator(tree, node)?;
    match tree.kind(governor) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => {
            if arguments.iter().any(|a| strip_parens(tree, Some(*a)) == Some(node)) {
                Some(governor)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// `call_whose_argument_may_be`.
pub fn call_whose_argument_may_be(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let mut cursor = node;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        match tree.kind(p) {
            Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => {
                return if arguments.contains(&cursor) { Some(p) } else { None };
            }
            _ => {}
        }
        let operands = forwarded_operands(tree, p)?;
        if !operands.iter().any(|o| *o == Some(cursor)) {
            return None;
        }
        cursor = p;
        parent = tree.parent(p);
    }
    None
}

/// `_PRESENCE_TESTS`.
pub const PRESENCE_TESTS: &[&str] = &["hasOwnProperty", "propertyIsEnumerable"];

/// `presence_test`: the object and the key `node` asks about. A `Region` is no node and asks
/// nothing; callers holding one do not call this.
pub fn presence_test(tree: &JsTree, node: NodeId) -> Option<(NodeId, NodeId)> {
    match tree.kind(node) {
        Js::BinaryExpression { left, operator, right } => {
            if operator != "in" {
                return None;
            }
            Some(((*right)?, (*left)?))
        }
        Js::CallExpression { callee, arguments, .. } => {
            let first = *arguments.first()?;
            let callee = strip_parens(tree, *callee)?;
            let Js::MemberExpression { object: Some(object), .. } = tree.kind(callee) else { return None };
            if !key_may_be(tree, callee, PRESENCE_TESTS) {
                return None;
            }
            Some((*object, first))
        }
        _ => None,
    }
}

/// `_names_an_object_may_be`.
pub fn names_an_object_may_be(tree: &JsTree, node: Option<NodeId>) -> Vec<NodeId> {
    use crate::scripts::js::analysis::intrinsics::denoting_leaves;
    let whole = strip_parens(tree, node);
    let mut out = Vec::new();
    for leaf in denoting_leaves(tree, node, None) {
        if !matches!(tree.kind(leaf), Js::Identifier { .. } | Js::ThisExpression {}) {
            continue;
        }
        if Some(leaf) == whole || enclosing_member_access(tree, leaf).is_none() {
            out.push(leaf);
        }
    }
    out
}

/// `_KEY_LISTINGS`.
pub const KEY_LISTINGS: &[&str] = &["getOwnPropertyNames", "getOwnPropertySymbols", "keys"];
/// `_STRING_KEY_LISTINGS`.
pub const STRING_KEY_LISTINGS: &[&str] = &["getOwnPropertyNames", "keys"];

/// `_sole_returned_function`.
pub fn sole_returned_function(tree: &JsTree, function: NodeId) -> Option<NodeId> {
    let mut returned = Vec::new();
    for node in walk_receiver_scope(tree, function) {
        let Js::ReturnStatement { argument: Some(argument) } = tree.kind(node) else { continue };
        if let Some(value) = strip_parens(tree, Some(*argument)) {
            if tree.kind(value).is_function() {
                returned.push(value);
            }
        }
    }
    if returned.len() == 1 {
        Some(returned[0])
    } else {
        None
    }
}

/// `function_given_by`.
pub fn function_given_by(tree: &JsTree, value: Option<NodeId>) -> Option<NodeId> {
    let value = strip_parens(tree, value)?;
    let kind = tree.kind(value);
    if kind.is_function() {
        return Some(value);
    }
    if let Js::CallExpression { callee, arguments, .. } = kind {
        if arguments.is_empty() {
            if let Some(inner) = strip_parens(tree, *callee) {
                if tree.kind(inner).is_function() {
                    return sole_returned_function(tree, inner);
                }
            }
        }
    }
    None
}

/// `_HANDED_OBJECT_OBSERVATION_DEPTH`.
pub const HANDED_OBJECT_OBSERVATION_DEPTH: usize = 4;

/// `_observes_identity_alone`.
pub fn observes_identity_alone(tree: &JsTree, governor: Option<NodeId>, operand: NodeId) -> bool {
    let Some(g) = governor else { return false };
    let kind = tree.kind(g);
    match kind {
        Js::UnaryExpression { .. } => is_unary_operand(tree, governor, operand, IDENTITY_OPERATORS),
        Js::ForInStatement { right, .. } => strips_to(tree, *right, operand),
        Js::ExpressionStatement { expression, .. } => strips_to(tree, *expression, operand),
        _ => match super::free::tested_form_test(kind) {
            Some(test) => strips_to(tree, test, operand),
            None => false,
        },
    }
}

/// `_reads_every_element_alone`.
pub fn reads_every_element_alone(tree: &JsTree, governor: Option<NodeId>, operand: NodeId) -> bool {
    match governor.map(|g| tree.kind(g)) {
        Some(Js::SpreadElement { argument }) => strips_to(tree, *argument, operand),
        Some(Js::ForOfStatement { right, is_await: false, .. }) => strips_to(tree, *right, operand),
        _ => false,
    }
}

/// `_is_a_named_global_object_base`.
pub fn is_a_named_global_object_base(tree: &JsTree, node: Option<NodeId>) -> bool {
    let base = strip_parens(tree, node);
    if let Some(b) = base {
        if matches!(tree.kind(b), Js::ThisExpression {}) {
            return false;
        }
    }
    is_global_object_base(tree, base)
}

/// `_constructor_builds_no_code`.
pub fn constructor_builds_no_code(tree: &JsTree, node: Option<NodeId>) -> bool {
    if evaluates_to_a_primitive(tree, node) {
        return true;
    }
    let Some(node) = strip_parens(tree, node) else { return false };
    match tree.kind(node) {
        Js::ArrayExpression { .. } | Js::RegExpLiteral { .. } => true,
        Js::ObjectExpression { properties, .. } => properties
            .iter()
            .all(|m| matches!(tree.kind(*m), Js::Property { .. }) && !key_may_be(tree, *m, PROTOTYPE_YIELDING_KEYS)),
        _ => false,
    }
}

/// `METHODS_RUNNING_A_FUNCTION`.
pub const METHODS_RUNNING_A_FUNCTION: &[&str] = &["apply", "bind", "call"];

/// `_builds_code_on_the_spot`.
pub fn builds_code_on_the_spot(tree: &JsTree, member: NodeId) -> bool {
    let object = match tree.kind(member) {
        Js::MemberExpression { object, .. } => *object,
        _ => None,
    };
    if constructor_builds_no_code(tree, object) {
        return false;
    }
    if let Some(operator) = enclosing_operator(tree, member) {
        if let Js::TaggedTemplateExpression { tag, .. } = tree.kind(operator) {
            if strips_to(tree, *tag, member) {
                return true;
            }
        }
    }
    if let Some((invoked, _)) = invocation(tree, member) {
        return match invoked.arguments {
            None => true,
            Some(handed) => !handed.is_empty(),
        };
    }
    match enclosing_member_access(tree, member) {
        Some(method) => key_may_be(tree, method, METHODS_RUNNING_A_FUNCTION),
        None => false,
    }
}

/// `_is_reflective_member`.
pub fn is_reflective_member(tree: &JsTree, member: NodeId, assumptions: &KeyAssumptions, trusted: &[&str]) -> bool {
    let (object, computed) = match tree.kind(member) {
        Js::MemberExpression { object, computed, .. } => (*object, *computed),
        _ => (None, false),
    };
    if key_text(tree, member).is_none()
        && computed
        && may_be_spelled_as_the_global_object(tree, object)
        && !is_simple_assignment_target(tree, member)
    {
        return true;
    }
    let untrusted: Vec<&str> = REFLECTIVE_INTRINSICS.iter().copied().filter(|n| !trusted.contains(n)).collect();
    if code_key(tree, member, untrusted.as_slice(), assumptions, None).is_some() {
        return true;
    }
    !trusted.contains(&"constructor")
        && key_may_be(tree, member, CONSTRUCTOR)
        && (prototype_surface_escapes(tree, member) || builds_code_on_the_spot(tree, member))
        && code_key(tree, member, CONSTRUCTOR, assumptions, None).is_some()
}

/// `is_direct_eval_call`.
pub fn is_direct_eval_call(tree: &JsTree, node: NodeId) -> bool {
    let Js::CallExpression { callee, .. } = tree.kind(node) else { return false };
    matches!(strip_parens(tree, *callee).map(|c| tree.kind(c)), Some(Js::Identifier { name, .. }) if name == "eval")
}

/// `timer_callee_name`: one frame per level (each operand it hands on).
pub fn timer_callee_name(tree: &JsTree, callee: Option<NodeId>, assumptions: &KeyAssumptions, handed_text: Option<NodeId>) -> Option<String> {
    use crate::scripts::js::frames;
    if !frames::enter(tree, 1) {
        return None;
    }
    let name = timer_callee_name_level(tree, callee, assumptions, handed_text);
    frames::leave(1);
    name
}

fn timer_callee_name_level(tree: &JsTree, callee: Option<NodeId>, assumptions: &KeyAssumptions, handed_text: Option<NodeId>) -> Option<String> {
    let callee = strip_parens(tree, callee)?;
    let operands = match tree.kind(callee) {
        Js::MemberExpression { object, .. } => {
            if is_a_named_global_object_base(tree, *object) {
                return code_key(tree, callee, &STRING_EVAL_NAMES, assumptions, handed_text);
            }
            return None;
        }
        Js::Identifier { name, .. } if STRING_EVAL_NAMES.contains(name.as_str()) => return Some(name.clone()),
        Js::AssignmentExpression { .. } => Some(stored_values(tree, callee)),
        _ => forwarded_operands(tree, callee),
    };
    match operands {
        Some(operands) => {
            for operand in operands {
                if let Some(name) = timer_callee_name(tree, operand, assumptions, handed_text) {
                    return Some(name);
                }
            }
        }
        None => {
            if !matches!(tree.kind(callee), Js::Identifier { .. }) {
                return None;
            }
        }
    }
    let known = assumptions.known.names_at(tree, callee);
    if let Some(name) = known.iter().filter(|n| STRING_EVAL_NAMES.contains(n.as_str())).min() {
        return Some(name.clone());
    }
    if let Some(call) = call_of(tree, callee) {
        let spelled: CalleeNames = Rc::new(timers_spelled);
        let names: Names = STRING_EVAL_NAMES.iter().cloned().collect();
        assumptions.check_callee(callee, call, &names, spelled, handed_text.is_some());
    }
    None
}

/// `_timers_spelled`.
pub fn timers_spelled(tree: &JsTree, callee: NodeId) -> Names {
    timer_callee_name(tree, Some(callee), &unheld(), None).into_iter().collect()
}

/// `_is_string_timer`.
pub fn is_string_timer(tree: &JsTree, call: NodeId, assumptions: &KeyAssumptions, only_with_text: bool) -> bool {
    let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return false };
    let Some(first) = arguments.first() else { return false };
    if matches!(tree.kind(*first), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
        return false;
    }
    timer_callee_name(tree, *callee, assumptions, if only_with_text { Some(call) } else { None }).is_some()
}

/// `TextSite`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TextSite {
    pub node: NodeId,
    pub runs_here: bool,
    pub direct: Option<NodeId>,
}

/// `TextSites`: for each name the texts spell, the sites spelling it, and the sites with a text
/// the parser does not read whole.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextSites {
    pub named: IndexMap<String, Vec<TextSite>>,
    pub unread: Vec<TextSite>,
}

impl TextSites {
    /// `TextSites.of`. The names of one site are taken in the order given (Python iterates a
    /// `frozenset` there; the lists per name do not depend on it).
    pub fn of(sites: impl IntoIterator<Item = (TextSite, Option<Vec<String>>)>) -> TextSites {
        let mut out = TextSites::default();
        for (site, names) in sites {
            match names {
                None => out.unread.push(site),
                Some(names) => {
                    for name in names {
                        out.named.entry(name).or_default().push(site);
                    }
                }
            }
        }
        out
    }
}

/// `_MOST_BUILT_FUNCTIONS`.
pub const MOST_BUILT_FUNCTIONS: u64 = 16;
/// `_MOST_CHOICES_OF_ONE_TEXT`.
pub const MOST_CHOICES_OF_ONE_TEXT: usize = 1 << 10;

/// `_never`.
pub fn never(_tree: &JsTree, _index: usize, _texts: &ArgumentTexts) -> Names {
    Names::new()
}

/// `_STORING_WHOLE`.
pub fn stores_whole(operator: &str) -> bool {
    operator == "=" || is_logical_assignment_operator(operator)
}

/// `_stored_values`.
pub fn stored_values(tree: &JsTree, assignment: NodeId) -> Vec<Option<NodeId>> {
    let Js::AssignmentExpression { left, operator, right } = tree.kind(assignment) else { return Vec::new() };
    if operator == "=" {
        return vec![*right];
    }
    if is_logical_assignment_operator(operator) {
        return vec![*left, *right];
    }
    Vec::new()
}

/// `GivenTexts`: the texts given for the argument at an index.
pub type GivenTexts = (usize, Vec<String>);

/// `_texts_read_differently`.
pub fn texts_read_differently(
    assumptions: &KeyAssumptions,
    declared_now: &mut dyn FnMut() -> Names,
    read_again: &mut dyn FnMut(&GivenTexts) -> Option<CodeReading>,
    index: usize,
    texts: &ArgumentTexts,
) -> Names {
    let held: Vec<String> = texts.held.iter().filter(|t| read_again(&(index, vec![(*t).clone()])).is_some()).cloned().collect();
    let chosen: Vec<String> = texts.spelled.iter().cloned().chain(held).collect();
    if chosen.is_empty() {
        return Names::new();
    }
    let reading = read_again(&(index, chosen.clone()));
    let differs = match &reading {
        None => true,
        Some(r) => {
            r.escapes || {
                let declared = assumptions.declared();
                let declared = declared.borrow();
                r.names.iter().any(|n| declared.contains(n))
            } || {
                let now = declared_now();
                r.names.iter().any(|n| now.contains(n))
            }
        }
    };
    if differs {
        chosen.into_iter().collect()
    } else {
        Names::new()
    }
}

/// `call_through_a_comma`.
pub fn call_through_a_comma(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    if let Some(call) = call_of(tree, node) {
        return Some(call);
    }
    let sequence = tree.parent(node)?;
    let Js::SequenceExpression { expressions } = tree.kind(sequence) else { return None };
    if expressions.last() != Some(&node) {
        return None;
    }
    let all_literals = expressions[..expressions.len() - 1]
        .iter()
        .all(|e| matches!(tree.kind(*e), Js::NumericLiteral { .. } | Js::StringLiteral { .. }));
    if !all_literals {
        return None;
    }
    call_of(tree, sequence)
}

/// `_joined`.
pub fn joined(readings: impl IntoIterator<Item = CodeReading>) -> CodeReading {
    let mut names = BTreeSet::new();
    let mut leaves_code = false;
    let mut escapes = false;
    for reading in readings {
        names.extend(reading.names);
        leaves_code = leaves_code || reading.leaves_code;
        escapes = escapes || reading.escapes;
    }
    CodeReading { names, leaves_code, escapes }
}

thread_local! {
    /// `_held_reaches`.
    static HELD_REACHES: RefCell<HeldBySource<(bool, HostEnvironment), bool>> = RefCell::new(HeldBySource::new());
    /// `_held_suspected_reaches`.
    static HELD_SUSPECTED_REACHES: RefCell<HeldBySource<(bool, HostEnvironment), bool>> = RefCell::new(HeldBySource::new());
}

/// `_reaches_beyond_its_names`. Parses `source` (in code units) into a tree of its own and builds
/// a trusting model over it apart from every computation in progress.
pub fn reaches_beyond_its_names(source: &str, function: bool, environment: HostEnvironment) -> bool {
    let decided = (function, environment);
    if let Some(found) = HELD_REACHES.with(|h| h.borrow_mut().get(source, &decided)) {
        return found;
    }
    use crate::scripts::js::analysis::assembly::build_semantic_model;
    use crate::scripts::js::analysis::intrinsics::build_intrinsic_writes;
    use crate::scripts::js::analysis::summaries::{global_installs, intrinsics_pristine};
    let found = {
        let _apart = reads::apart::<JsModel>();
        let text = crate::scripts::js::utf16::from_code_units(source);
        // The reference raises where its parser does; a source the parser refuses reaches
        // anything as far as this answer goes.
        match crate::scripts::js::parser::parse(&text) {
            Err(_) => true,
            Ok((mut tree, root)) => {
                let mut model = build_semantic_model(&mut tree, root, environment, true, FileKind::Script, true, &[]);
                let writes = build_intrinsic_writes(&mut tree, &model, None);
                !intrinsics_pristine(&tree, &model)
                    || !global_installs(&tree, &mut model).pristine
                    || model.arena[model.root_scope].bindings.keys().any(|name| environment.has_a_global(name))
                    // An unbounded write (`None`) counts for nothing, as in the reference (temp/bugs/scripting-djs.md, 3).
                    || writes.keys.values().any(|keys| keys.as_ref().is_some_and(|k| !k.is_empty()))
                    || !writes.ownerless.is_empty()
            }
        }
    };
    HELD_REACHES.with(|h| h.borrow_mut().put(source, &decided, found));
    found
}

/// `_read_source`.
pub fn read_source(source: &str, function: bool, environment: HostEnvironment) -> Option<CodeReading> {
    let mut reading = (*read_code(source, function, false)?).clone();
    if !reading.escapes && reaches_beyond_its_names(source, function, environment) {
        reading.escapes = true;
    }
    Some(reading)
}

/// `_PAST_A_LOOKUP`.
pub const PAST_A_LOOKUP: &[&str] = &["arguments", "caller", "super"];

/// `_RUNNERS_HANDED_ON`: `STRING_EVAL_NAMES` and `require`.
pub fn is_runner_handed_on(name: &str) -> bool {
    name == "require" || STRING_EVAL_NAMES.contains(name)
}

/// `suspected_code_reaches_past_its_names`.
pub fn suspected_code_reaches_past_its_names(source: &str, function: bool, environment: HostEnvironment) -> bool {
    let decided = (function, environment);
    if let Some(found) = HELD_SUSPECTED_REACHES.with(|h| h.borrow_mut().get(source, &decided)) {
        return found;
    }
    let mut found = true;
    if let Some(reading) = read_code(source, function, true) {
        if !reading.escapes {
            let text = crate::scripts::js::utf16::from_code_units(source);
            if let Ok((mut tree, root)) = crate::scripts::js::parser::parse(&text) {
                let spells_past = reading.names.iter().any(|n| PAST_A_LOOKUP.contains(&n.as_str()) || is_runner_handed_on(n));
                let receiver = tree.walk(root).into_iter().any(|n| matches!(tree.kind(n), Js::ThisExpression {} | Js::MetaProperty { .. }));
                if !spells_past && !receiver {
                    use crate::scripts::js::analysis::assembly::build_semantic_model;
                    let _apart = reads::apart::<JsModel>();
                    let model = build_semantic_model(&mut tree, root, environment, false, FileKind::Script, true, &[]);
                    found = model.has_reflection_surface(&tree) || model.spells_caller(&tree);
                }
            }
        }
    }
    HELD_SUSPECTED_REACHES.with(|h| h.borrow_mut().put(source, &decided, found));
    found
}

/// `itertools.product` over the choices, in its order (the last varies fastest).
fn product(choices: &[Vec<String>]) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = vec![Vec::new()];
    for choice in choices {
        let mut next = Vec::with_capacity(out.len() * choice.len());
        for prefix in &out {
            for item in choice {
                let mut combined = prefix.clone();
                combined.push(item.clone());
                next.push(combined);
            }
        }
        out = next;
    }
    out
}

/// `_read_built_function`.
pub fn read_built_function(
    tree: &JsTree,
    call: NodeId,
    kinds: &[&str],
    assumptions: &KeyAssumptions,
    environment: HostEnvironment,
    matters: &TextMatters,
    given: Option<&GivenTexts>,
) -> Option<CodeReading> {
    let count = call_arguments(tree, call).len();
    let choices: Vec<Vec<String>> = (0..count)
        .map(|index| {
            let texts = texts_at(tree, call, index, assumptions, matters, given);
            if texts.is_empty() {
                vec![String::new()]
            } else {
                texts
            }
        })
        .collect();
    let varying: Vec<usize> = choices.iter().map(Vec::len).filter(|n| *n > 1).collect();
    if varying.len() > 1 && varying.iter().fold(1u64, |a, n| a.saturating_mul(*n as u64)) > MOST_BUILT_FUNCTIONS {
        return None;
    }
    if varying.iter().any(|n| *n > MOST_CHOICES_OF_ONE_TEXT) {
        return None;
    }
    let mut readings = Vec::new();
    for combination in product(&choices) {
        let (body, parameters) = combination.split_last().expect("a call that builds a function has an argument");
        let mut found = None;
        for kind in kinds {
            let source = built_function_source(parameters, body, kind);
            if let Some(reading) = read_code(&source, true, false) {
                found = Some(((*reading).clone(), source));
                break;
            }
        }
        let (mut reading, source) = found?;
        if !reading.escapes && reaches_beyond_its_names(&source, true, environment.clone()) {
            reading.escapes = true;
        }
        readings.push(reading);
    }
    Some(joined(readings))
}

/// `_texts_at`.
pub fn texts_at(tree: &JsTree, call: NodeId, index: usize, assumptions: &KeyAssumptions, matters: &TextMatters, given: Option<&GivenTexts>) -> Vec<String> {
    if let Some((at, texts)) = given {
        if *at == index {
            return texts.clone();
        }
    }
    call_code_texts(tree, call, index, assumptions, matters.clone())
}

/// `_read_program`.
pub fn read_program(
    tree: &JsTree,
    call: NodeId,
    assumptions: &KeyAssumptions,
    environment: HostEnvironment,
    matters: &TextMatters,
    given: Option<&GivenTexts>,
) -> Option<CodeReading> {
    let mut readings = Vec::new();
    for text in texts_at(tree, call, 0, assumptions, matters, given) {
        readings.push(read_source(&text, false, environment.clone())?);
    }
    Some(joined(readings))
}

/// `_filed`.
pub fn filed(sites: &IndexMap<NodeId, Vec<NodeId>>) -> IndexMap<NodeId, Vec<NodeId>> {
    sites.clone()
}

/// `_filed_sites`.
pub fn filed_sites(
    tree: &JsTree,
    filed: &IndexMap<NodeId, Vec<NodeId>>,
    stored: &mut HashMap<NodeId, Vec<NodeId>>,
    function: NodeId,
    matches: &mut dyn FnMut(&JsTree, NodeId) -> bool,
) -> Vec<NodeId> {
    if let Some(sites) = filed.get(&function) {
        return sites.clone();
    }
    if let Some(found) = stored.get(&function) {
        return found.clone();
    }
    let found: Vec<NodeId> = tree.walk(function).into_iter().filter(|n| matches(tree, *n)).collect();
    stored.insert(function, found.clone());
    found
}

/// `names_an_entrypoint`: whether `name` matches one of the wildcard patterns (`fnmatchcase`).
pub fn names_an_entrypoint(entrypoints: &[String], name: &str) -> bool {
    entrypoints.iter().any(|pattern| fnmatchcase(name, pattern))
}

/// `fnmatch.fnmatchcase`: the translated pattern must match the whole name.
pub fn fnmatchcase(name: &str, pattern: &str) -> bool {
    let translated = crate::extract::fnmatch::translate(pattern);
    match crate::pyre::Regex::new(translated.as_bytes(), crate::pyre::Flags::default()) {
        Ok(regex) => regex.fullmatch(name.as_bytes(), 0, usize::MAX).is_some(),
        Err(_) => false,
    }
}
