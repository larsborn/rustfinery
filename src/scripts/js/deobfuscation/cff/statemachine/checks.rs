//! The checks that the scaffolding of a machine is private, that the recovered code declares only
//! its own names, and what a recovery shows the held models (Python lines 5208-5600).

use std::collections::HashSet;

use indexmap::IndexMap;

use super::*;
use crate::scripts::js::analysis::intrinsics::{denoting_leaves, IntrinsicWrites};
use crate::scripts::js::analysis::model::{is_use_position, pattern_identifiers, BindingId, ScopeId, SemanticModel};
use crate::scripts::js::analysis::reads::read_the_name;
use crate::scripts::js::deobfuscation::helpers::{access_key, declares_a_watched_name, denoted_value, is_reference};
use crate::scripts::js::deobfuscation::namespaces::namespace_accesses;
use crate::scripts::js::model::strip_parens;
use crate::scripts::js::values::converts_uninterceptably;

/// `binding_of(node) or resolve(node)`.
fn binding_or_resolved(tree: &JsTree, model: &SemanticModel, node: NodeId) -> Option<BindingId> {
    model.binding_of(tree, node).or_else(|| model.resolve(tree, node))
}

/// `_scaffolding_is_private`: whether nothing but the scaffolding the recovery removes can reach
/// a binding it removes.
pub(crate) fn scaffolding_is_private(tree: &mut JsTree, model: &SemanticModel, body: &[NodeId], matched: &MachineMatch, absent: Absent) -> bool {
    let params = match tree.kind(matched.machine) {
        Js::FunctionDeclaration { params, .. } | Js::FunctionExpression { params, .. } => params.clone(),
        _ => Vec::new(),
    };
    for param in params {
        for name in pattern_identifiers(tree, Some(param)) {
            match model.binding_of(tree, name) {
                None => return false,
                Some(binding) => {
                    if !model.reflection_surface_sites(tree, binding).is_empty() {
                        return false;
                    }
                }
            }
        }
    }
    let removed = matched.removed(body);
    let inside: HashSet<NodeId> = removed.iter().flat_map(|&statement| tree.walk(statement)).collect();
    let home = model.scope_of(body[matched.scaffolding_end]);
    let holder = held_generator(tree, removed[0]);
    let (Some((_, holder_name)), Some(home)) = (holder, home) else { return false };
    let mut names: HashSet<Option<String>> = HashSet::from([matched.result_var.clone()]);
    if let Some(Flag::Variable(name)) = &matched.flag {
        names.insert(Some(name.clone()));
    }
    let mut anchors_nodes = vec![holder_name];
    for &statement in &removed[1..] {
        for node in tree.walk(statement) {
            if let Js::Identifier { name, .. } = tree.kind(node) {
                if names.contains(&Some(name.clone())) {
                    anchors_nodes.push(node);
                }
            }
        }
    }
    let mut anchors: IndexMap<String, BindingId> = IndexMap::new();
    for anchor in anchors_nodes {
        let Some(binding) = binding_or_resolved(tree, model, anchor) else { return false };
        let name = identifier_text(tree, anchor).unwrap_or_default();
        anchors.entry(name).or_insert(binding);
    }
    for binding in anchors.values() {
        read_the_name::<JsModel>(binding);
    }
    anchors_are_private(tree, model, body, matched, home, &inside, absent, &anchors)
}

/// `_anchors_are_private`.
#[allow(clippy::too_many_arguments)]
fn anchors_are_private(
    tree: &mut JsTree,
    model: &SemanticModel,
    body: &[NodeId],
    matched: &MachineMatch,
    home: ScopeId,
    inside: &HashSet<NodeId>,
    absent: Absent,
    anchors: &IndexMap<String, BindingId>,
) -> bool {
    let arena = &model.arena;
    if anchors.values().any(|&binding| arena[binding].is_lexical()) {
        return false;
    }
    match &matched.flag {
        Some(Flag::Variable(name)) => {
            let Some(&binding) = anchors.get(name) else { return false };
            if !arena.introduced_within(arena[binding].scope, arena[home].node) {
                return false;
            }
            if !matched.reset {
                let owner = tree.parent(body[matched.call_start()]);
                let private = owner.is_some_and(|owner| {
                    matches!(tree.kind(owner), Js::BlockStatement { .. })
                        && is_a_function_body(tree, owner)
                        && Some(arena[arena[binding].scope].node) == tree.parent(owner)
                });
                if !private {
                    return false;
                }
            }
        }
        Some(flag @ Flag::Property { .. }) => {
            if !property_flag_is_private(tree, model, body, matched, flag, home, inside, absent) {
                return false;
            }
        }
        None => {}
    }
    if !anchors.values().all(|&binding| reached_only_from(tree, model, binding, inside)) {
        return false;
    }
    let mut uninterceptable = |_: &mut JsTree, value: &Value| converts_uninterceptably(value);
    matched
        .undefined_reads
        .iter()
        .all(|&read| matches!(denoted_value(tree, Some(read), model, &mut uninterceptable, None, None), Some(Value::Undefined)))
}

/// `_property_flag_is_private`.
#[allow(clippy::too_many_arguments)]
fn property_flag_is_private(
    tree: &mut JsTree,
    model: &SemanticModel,
    body: &[NodeId],
    matched: &MachineMatch,
    flag: &Flag,
    home: ScopeId,
    inside: &HashSet<NodeId>,
    absent: Absent,
) -> bool {
    let Flag::Property { holder, key } = flag else { return false };
    let removed = matched.removed(body);
    let anchor = removed[1..]
        .iter()
        .flat_map(|&statement| tree.walk(statement))
        .find(|&node| matches!(tree.kind(node), Js::Identifier { name, .. } if name == holder) && is_reference(tree, node));
    let Some(anchor) = anchor else { return false };
    let Some(binding) = binding_or_resolved(tree, model, anchor) else { return false };
    let arena = &model.arena;
    if arena[binding].scope != home || arena[binding].is_lexical() {
        return false;
    }
    let declarations = arena[binding].declarations.clone();
    if declarations.len() != 1 || model.stores_elsewhere(tree, declarations[0]) {
        return false;
    }
    let Some(declarator) = tree.parent(declarations[0]) else { return false };
    let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return false };
    if *id != Some(declarations[0]) {
        return false;
    }
    match init.map(|i| tree.kind(i)) {
        Some(Js::ObjectExpression { properties, .. }) if properties.is_empty() => {}
        _ => return false,
    }
    let declaration_statement = tree.parent(declarator);
    let call_start = matched.call_start().min(body.len());
    let machine = body[matched.machine_index];
    if !body[..call_start].iter().any(|&statement| statement != machine && declaration_statement == Some(statement)) {
        return false;
    }
    let mut references = model.references(tree, binding, None);
    references.extend(arena[binding].dynamic_refs.iter().copied());
    let Some(accesses) = namespace_accesses(tree, &references, model) else { return false };
    for access_key in accesses.keys() {
        if !absent(tree, access_key) {
            return false;
        }
    }
    if !accesses.get(key).is_none_or(|found| found.iter().all(|access| inside.contains(access))) {
        return false;
    }
    model.reflection_surface_sites(tree, binding).iter().all(|node| inside.contains(node))
}

/// `_reached_only_from`.
fn reached_only_from(tree: &JsTree, model: &SemanticModel, binding: BindingId, inside: &HashSet<NodeId>) -> bool {
    let arena = &model.arena;
    model.references(tree, binding, None).iter().all(|node| inside.contains(node))
        && arena[binding].dynamic_refs.iter().all(|node| inside.contains(node))
        && model.reflection_surface_sites(tree, binding).iter().all(|node| inside.contains(node))
        && arena[binding].declarations.iter().all(|&node| inside.contains(&node) || !declaration_stores(tree, node))
}

/// `_declaration_stores`.
fn declaration_stores(tree: &JsTree, identifier: NodeId) -> bool {
    match tree.parent(identifier).map(|p| tree.kind(p)) {
        Some(Js::VariableDeclarator { id, init }) => !(*id == Some(identifier) && init.is_none()),
        _ => true,
    }
}

/// `_declares_only_its_own_names`.
pub(crate) fn declares_only_its_own_names(tree: &JsTree, model: &SemanticModel, body: &[NodeId], matched: &MachineMatch, recovered: &[NodeId]) -> bool {
    let names = declared_names_in_stmts(tree, recovered);
    if names.is_empty() {
        return true;
    }
    let removed = matched.removed(body);
    let inside: HashSet<NodeId> = removed.iter().flat_map(|&statement| tree.walk(statement)).collect();
    let Some(home) = model.scope_of(body[matched.scaffolding_end]) else { return false };
    let arena = &model.arena;
    for name in &names {
        if let Some(binding) = model.lookup(tree, name, Some(home), false, &[]) {
            if arena[binding].scope == home && arena[binding].is_lexical() {
                return false;
            }
        }
    }
    let owner = arena[home].node;
    let mut roots: Vec<NodeId> = body.to_vec();
    if tree.kind(owner).is_function() {
        match tree.kind(owner) {
            Js::FunctionDeclaration { params, .. } | Js::FunctionExpression { params, .. } | Js::ArrowFunctionExpression { params, .. } => {
                roots.extend(params.iter().copied())
            }
            _ => {}
        }
    }
    for root in roots {
        for node in tree.walk(root) {
            if inside.contains(&node) {
                continue;
            }
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !names.contains(name) || !is_use_position(tree, node) {
                continue;
            }
            let Some(binding) = binding_or_resolved(tree, model, node) else { return false };
            if !arena.contains(home, arena[binding].scope, true) {
                return false;
            }
            if arena[binding].copies_made.iter().any(|&copy| !arena.contains(home, arena[arena[copy].var].scope, true)) {
                return false;
            }
        }
    }
    true
}

/// `_leaves_the_generator`: whether `recovered` still refers to a binding the recovery removes.
pub(crate) fn leaves_the_generator(tree: &JsTree, recovered: &[NodeId], matched: &MachineMatch) -> bool {
    let mut names = Names::new();
    for name in [&matched.scope_param_name, &matched.arg_var_name, &matched.result_var, &matched.runtime_name].into_iter().flatten() {
        names.insert(name.clone());
    }
    names.extend(matched.state_var_names.iter().cloned());
    names.extend(matched.machine_names.iter().cloned());
    if let Some(Flag::Variable(name)) = &matched.flag {
        names.insert(name.clone());
    }
    if !references_to(tree, recovered, &names).is_empty() {
        return true;
    }
    let Some(Flag::Property { holder, key }) = &matched.flag else { return false };
    references_to(tree, recovered, &Names::from([holder.clone()])).into_iter().any(|node| {
        let Some(access) = tree.parent(node) else { return false };
        matches!(tree.kind(access), Js::MemberExpression { object: Some(object), .. } if *object == node)
            && access_key(tree, access).as_deref() == Some(key.as_str())
    })
}

/// `_is_a_function_body`.
pub(crate) fn is_a_function_body(tree: &JsTree, node: NodeId) -> bool {
    if matches!(tree.kind(node), Js::Script { .. }) {
        return true;
    }
    if !matches!(tree.kind(node), Js::BlockStatement { .. }) {
        return false;
    }
    let Some(function) = tree.parent(node) else { return false };
    match tree.kind(function) {
        Js::FunctionDeclaration { body, .. } | Js::FunctionExpression { body, .. } | Js::ArrowFunctionExpression { body, .. } => *body == Some(node),
        _ => false,
    }
}

/// `_values_the_recovery_binds`, lazily as the reference's generator: `found` is handed each
/// value in turn and answers whether to stop, and the answer is whether one stopped.
fn values_the_recovery_binds(tree: &JsTree, model: &SemanticModel, roots: &[NodeId], matched: &MachineMatch, found: &mut dyn FnMut(NodeId) -> bool) -> bool {
    for &root in roots {
        for node in tree.walk(root) {
            match tree.kind(node) {
                Js::AssignmentPattern { left, right } => {
                    if matches!(left.map(|l| tree.kind(l)), Some(Js::Identifier { name, .. }) if Some(name) == matched.scope_param_name.as_ref())
                        && literal_values(tree, *right).into_iter().any(&mut *found)
                    {
                        return true;
                    }
                }
                Js::CallExpression { callee, arguments, .. } => {
                    let calls_the_machine = denoting_leaves(tree, *callee, None)
                        .into_iter()
                        .any(|leaf| matches!(tree.kind(leaf), Js::Identifier { name, .. } if matched.names_machine(name)));
                    if calls_the_machine && arguments.iter().any(|&argument| literal_values(tree, Some(argument)).into_iter().any(&mut *found)) {
                        return true;
                    }
                }
                Js::AssignmentExpression { left, right: Some(right), .. } => {
                    let right = *right;
                    let target = strip_parens(tree, *left);
                    if matches!(target.map(|t| tree.kind(t)), Some(Js::Identifier { .. } | Js::MemberExpression { .. })) {
                        if stores_into_the_scope(tree, model, target.expect("a target"), matched) && found(right) {
                            return true;
                        }
                    } else if stores_into_the_scope_through(tree, model, target, matched)
                        && tree
                            .walk(right)
                            .into_iter()
                            .filter(|&value| matches!(tree.kind(value), Js::Identifier { .. } | Js::ThisExpression {} | Js::MemberExpression { .. }))
                            .any(&mut *found)
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// `_literal_values`.
fn literal_values(tree: &JsTree, node: Option<NodeId>) -> Vec<NodeId> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::ObjectExpression { properties, .. }) => properties
            .iter()
            .filter_map(|&prop| match tree.kind(prop) {
                Js::Property { value: Some(value), .. } => Some(*value),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `_stores_into_the_scope`.
fn stores_into_the_scope(tree: &JsTree, model: &SemanticModel, target: NodeId, matched: &MachineMatch) -> bool {
    match tree.kind(target) {
        Js::MemberExpression { object, .. } => {
            let holder = strip_parens(tree, *object);
            matches!(holder.map(|h| tree.kind(h)), Some(Js::Identifier { name, .. }) if Some(name) == matched.scope_param_name.as_ref())
        }
        Js::Identifier { .. } => model.knows(target) && model.resolve(tree, target).is_none() && model.read_has_dynamic_effect(tree, target),
        _ => false,
    }
}

/// `_stores_into_the_scope_through`.
fn stores_into_the_scope_through(tree: &JsTree, model: &SemanticModel, pattern: Option<NodeId>, matched: &MachineMatch) -> bool {
    let Some(pattern) = pattern else { return false };
    tree.walk(pattern).into_iter().any(|position| stores_into_the_scope(tree, model, position, matched))
}

/// `_bindings_past_the_with`, lazily: `found` answers whether to stop.
fn bindings_past_the_with(tree: &JsTree, model: &SemanticModel, roots: &[NodeId], found: &mut dyn FnMut(BindingId) -> bool) -> bool {
    for &root in roots {
        for node in tree.walk(root) {
            if let Js::Identifier { name, .. } = tree.kind(node) {
                if model.read_has_dynamic_effect(tree, node) {
                    if let Some(binding) = model.lookup(tree, name, model.scope_of(node), true, &[]) {
                        if found(binding) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// `_recovery_reveals`: whether replacing the scaffolding with the recovered code shows the
/// models a write the held ones do not record.
pub(crate) fn recovery_reveals(tree: &JsTree, model: &SemanticModel, scan: &IntrinsicWrites, removed: &[NodeId], recovered: &[NodeId], matched: &MachineMatch) -> bool {
    values_the_recovery_binds(tree, model, removed, matched, &mut |value| scan.follows_only_through_bindings(tree, model, value))
        || bindings_past_the_with(tree, model, removed, &mut |binding| scan.denotes_a_watched_root(binding))
        || declares_a_watched_name(tree, recovered)
}
