//! Evaluation, the matchers of the two designs, call sites and wrappers (Python lines 484-1745).

use indexmap::{IndexMap, IndexSet};

use super::*;
use crate::scripts::js::analysis::environment::FileKind;
use crate::scripts::js::analysis::model::{is_use_position, strict_at, walk_receiver_scope, SemanticModel};
use crate::scripts::js::deobfuscation::helpers::{access_key, is_literal, is_reference, property_key};
use crate::scripts::js::model::{object_member_access_runs_accessor, sole_statement, static_string, strip_parens, PropertyKind};
use crate::scripts::js::values::unary_op;

/// `_eval_expr`: evaluate an expression of numbers, state variables and routing slots the way
/// JavaScript does, or give `None` where it reads anything else.
pub(crate) fn eval_expr(tree: &mut JsTree, node: Option<NodeId>, env: &Env) -> Option<SmValue> {
    if !tree.enter(1) {
        return None;
    }
    let result = eval_expr_framed(tree, node, env);
    tree.leave(1);
    result
}

fn eval_expr_framed(tree: &mut JsTree, node: Option<NodeId>, env: &Env) -> Option<SmValue> {
    if !tree.probe(1) {
        return None;
    }
    let node = strip_parens(tree, node)?;
    match tree.kind(node).clone() {
        Js::NumericLiteral { value, .. } => Some(SmValue::Number(value)),
        Js::Identifier { name, .. } => env.states.get(&name).cloned(),
        Js::MemberExpression { object, property, computed, .. } => {
            if let Some(holder) = object {
                if let Js::Identifier { name, .. } = tree.kind(holder) {
                    if let Some(SmValue::Array(array)) = env.states.get(name) {
                        let array = array.clone();
                        let (true, Some(property)) = (computed, property) else { return None };
                        let key = eval_expr(tree, Some(property), env);
                        return element(&array, key.as_ref());
                    }
                }
            }
            let path = slot_path(tree, node)?;
            env.slots.get(&path).cloned()
        }
        Js::ArrayExpression { elements, .. } => {
            let mut items: Vec<f64> = Vec::new();
            for element in elements {
                let element = element?;
                if let Js::SpreadElement { argument } = tree.kind(element) {
                    let argument = *argument;
                    let (Some(argument), Some(calls)) = (argument, env.calls.clone()) else { return None };
                    let spread = eval_expr(tree, Some(argument), env);
                    let Some(SmValue::Array(spread)) = spread else { return None };
                    if !calls.borrow_mut().iterates_arrays(tree, element) {
                        return None;
                    }
                    items.extend(spread.iter().copied());
                } else {
                    let value = eval_expr(tree, Some(element), env);
                    items.push(finite_number(value.as_ref())?);
                }
            }
            Some(SmValue::Array(Rc::new(items)))
        }
        Js::CallExpression { arguments, .. } if env.calls.is_some() && {
            let mut reads = false;
            for &argument in &arguments {
                if reads_the_state_framed(tree, argument, env) {
                    reads = true;
                    break;
                }
            }
            reads
        } =>
        {
            let mut values = Vec::new();
            for &argument in &arguments {
                if matches!(tree.kind(argument), Js::SpreadElement { .. }) {
                    return None;
                }
                values.push(eval_expr(tree, Some(argument), env)?);
            }
            let calls = env.calls.clone()?;
            let result = calls.borrow_mut().call(tree, node, &values);
            result
        }
        Js::UnaryExpression { operator, operand: Some(operand), prefix: true } if matches!(operator.as_str(), "-" | "+" | "!") => {
            let operand = eval_expr(tree, Some(operand), env)?;
            if operator == "!" {
                return Some(SmValue::Bool(!is_truthy(&operand)));
            }
            if operand.is_array() {
                return None;
            }
            let apply = unary_op(&operator)?;
            match apply(tree, &as_value(&operand)) {
                Ok(Value::Number(n)) => Some(SmValue::Number(n)),
                _ => None,
            }
        }
        Js::LogicalExpression { left: Some(left), operator, right: Some(right) } if operator == "&&" || operator == "||" => {
            let lhs = eval_expr(tree, Some(left), env)?;
            if is_truthy(&lhs) == (operator == "||") {
                return Some(lhs);
            }
            eval_expr(tree, Some(right), env)
        }
        Js::BinaryExpression { left: Some(left), operator, right: Some(right) } => {
            let lhs = eval_expr(tree, Some(left), env);
            let rhs = eval_expr(tree, Some(right), env);
            let (Some(lhs), Some(rhs)) = (lhs, rhs) else { return None };
            operated(tree, &operator, &lhs, &rhs)
        }
        _ => None,
    }
}

/// The generator expression `any(_reads_the_state(child, env) for ...)` and the function: two
/// frames per level.
fn reads_the_state_framed(tree: &mut JsTree, node: NodeId, env: &Env) -> bool {
    if !tree.enter(2) {
        return false;
    }
    let result = reads_the_state(tree, node, env);
    tree.leave(2);
    result
}

/// `_reads_the_state`: whether `node` reads a state variable of `env` outside a nested function.
pub(crate) fn reads_the_state(tree: &mut JsTree, node: NodeId, env: &Env) -> bool {
    let kind = tree.kind(node);
    if kind.is_function() {
        return false;
    }
    if let Js::Identifier { name, .. } = kind {
        return env.states.contains_key(name) && is_reference(tree, node);
    }
    for child in tree.children(node) {
        if tree.failed() {
            return false;
        }
        if reads_the_state_framed(tree, child, env) {
            return true;
        }
    }
    false
}

/// `_eval_number`: the finite number `node` spells without reading anything.
pub(crate) fn eval_number(tree: &mut JsTree, node: Option<NodeId>) -> Option<f64> {
    finite_number(eval_expr(tree, node, &Env::empty()).as_ref())
}

/// `_slot_path`: the names along a chain of property accesses under static keys, starting with
/// the variable it starts from.
pub(crate) fn slot_path(tree: &JsTree, node: NodeId) -> Option<SlotPath> {
    let mut parts = Vec::new();
    let mut cursor = Some(node);
    while let Some(current) = cursor {
        let Js::MemberExpression { object, .. } = tree.kind(current) else { break };
        parts.push(access_key(tree, current)?);
        cursor = *object;
    }
    let cursor = cursor?;
    let Js::Identifier { name, .. } = tree.kind(cursor) else { return None };
    if parts.is_empty() {
        return None;
    }
    parts.push(name.clone());
    parts.reverse();
    Some(parts)
}

/// `_is_discriminant_sum`.
pub(crate) fn is_discriminant_sum(tree: &JsTree, node: NodeId, var_names: &[String]) -> bool {
    let mut collected = Vec::new();
    if !collect_sum_idents(tree, node, &mut collected) {
        return false;
    }
    let mut expected = var_names.to_vec();
    collected.sort();
    expected.sort();
    collected == expected
}

fn collect_sum_idents(tree: &JsTree, node: NodeId, out: &mut Vec<String>) -> bool {
    match tree.kind(node) {
        Js::Identifier { name, .. } => {
            out.push(name.clone());
            true
        }
        Js::BinaryExpression { left: Some(left), operator, right: Some(right) } if operator == "+" => {
            collect_sum_idents(tree, *left, out) && collect_sum_idents(tree, *right, out)
        }
        _ => false,
    }
}

/// `_extract_with_redirect_var`: the redirect property name `W` of `with(scope.W || scope)`.
pub(crate) fn extract_with_redirect_var(tree: &JsTree, with_obj: Option<NodeId>, scope_param_name: Option<&str>) -> Option<String> {
    let (scope_param_name, with_obj) = (scope_param_name?, with_obj?);
    let Js::LogicalExpression { left, operator, right } = tree.kind(with_obj) else { return None };
    if operator != "||" {
        return None;
    }
    match right.map(|r| tree.kind(r)) {
        Some(Js::Identifier { name, .. }) if name == scope_param_name => {}
        _ => return None,
    }
    let lhs = (*left)?;
    let Js::MemberExpression { object, property, computed, .. } = tree.kind(lhs) else { return None };
    match object.map(|o| tree.kind(o)) {
        Some(Js::Identifier { name, .. }) if name == scope_param_name => {}
        _ => return None,
    }
    match property.map(|p| tree.kind(p)) {
        Some(Js::StringLiteral { value, .. }) if *computed => value.clone(),
        Some(Js::Identifier { name, .. }) if !*computed => Some(name.clone()),
        _ => None,
    }
}

/// `_scope_object_properties`: the properties a scope object literal creates, by key.
pub(crate) fn scope_object_properties(tree: &JsTree, scope: NodeId) -> Option<IndexMap<String, NodeId>> {
    let Js::ObjectExpression { properties: props, .. } = tree.kind(scope) else { return None };
    let mut properties = IndexMap::new();
    for &prop in props {
        let Js::Property { key, value, computed, shorthand, method, kind } = tree.kind(prop) else { return None };
        if *method || *kind != PropertyKind::Init {
            return None;
        }
        let key = if *computed {
            static_string(tree, *key)
        } else {
            let key = property_key(tree, prop);
            if key.as_deref() == Some("__proto__") && !*shorthand {
                return None;
            }
            key
        };
        let (Some(key), Some(value)) = (key, *value) else { return None };
        if properties.contains_key(&key) {
            return None;
        }
        properties.insert(key, value);
    }
    Some(properties)
}

/// `_is_inert`: evaluating `node` does nothing but make its value, which holds nothing but data.
pub(crate) fn is_inert(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(node) = node else { return false };
    match tree.kind(node) {
        Js::ObjectExpression { properties, .. } => {
            !object_member_access_runs_accessor(tree, node)
                && properties.iter().all(|&prop| match tree.kind(prop) {
                    Js::Property { computed: false, value, .. } => is_inert(tree, *value),
                    _ => false,
                })
        }
        Js::ArrayExpression { elements, .. } => elements.iter().all(|element| element.is_none() || is_inert(tree, *element)),
        kind => kind.is_function() || is_literal(tree, node),
    }
}

/// `_ScopeDefaults`.
pub(crate) type ScopeDefaults = (Vec<String>, IndexMap<String, NodeId>);

/// `_extract_scope_default_props`.
pub(crate) fn extract_scope_default_props(tree: &JsTree, params: &[NodeId], scope_param_name: Option<&str>) -> Option<ScopeDefaults> {
    let Some(scope_param_name) = scope_param_name else { return Some((Vec::new(), IndexMap::new())) };
    for &p in params {
        let Js::AssignmentPattern { left, right } = tree.kind(p) else { continue };
        match left.map(|l| tree.kind(l)) {
            Some(Js::Identifier { name, .. }) if name == scope_param_name => {}
            _ => continue,
        }
        let right = (*right)?;
        if !matches!(tree.kind(right), Js::ObjectExpression { .. }) {
            return None;
        }
        let properties = scope_object_properties(tree, right)?;
        if !properties.values().all(|value| is_inert(tree, Some(*value))) {
            return None;
        }
        return Some((properties.keys().cloned().collect(), properties));
    }
    Some((Vec::new(), IndexMap::new()))
}

/// `_namespace_member_home`.
fn namespace_member_home(tree: &JsTree, node: Option<NodeId>, scope_param_name: Option<&str>, ns_names: &IndexSet<String>) -> Option<(String, String)> {
    let node = node?;
    let Js::MemberExpression { object, .. } = tree.kind(node) else { return None };
    let obj = (*object)?;
    match tree.kind(obj) {
        Js::Identifier { name, .. } => {
            if ns_names.contains(name) {
                if let Some(member) = access_key(tree, node) {
                    return Some((member, name.clone()));
                }
            }
            None
        }
        Js::MemberExpression { object: Some(inner), .. } => {
            let scope_param_name = scope_param_name?;
            match tree.kind(*inner) {
                Js::Identifier { name, .. } if name == scope_param_name => {}
                _ => return None,
            }
            let home = access_key(tree, obj)?;
            if !ns_names.contains(&home) {
                return None;
            }
            let member = access_key(tree, node)?;
            Some((member, home))
        }
        _ => None,
    }
}

/// `_collect_assignment_targets`.
fn collect_assignment_targets(
    tree: &JsTree,
    target: Option<NodeId>,
    scope_param_name: Option<&str>,
    ns_names: &IndexSet<String>,
    out: &mut IndexMap<String, IndexSet<String>>,
) {
    if let Some((member, namespace)) = namespace_member_home(tree, target, scope_param_name, ns_names) {
        out.entry(member).or_default().insert(namespace);
        return;
    }
    let Some(target) = target else { return };
    match tree.kind(target) {
        Js::ArrayPattern { elements, .. } | Js::ArrayExpression { elements, .. } => {
            for elem in elements.clone().into_iter().flatten() {
                collect_assignment_targets(tree, Some(elem), scope_param_name, ns_names, out);
            }
        }
        Js::ObjectPattern { properties, .. } | Js::ObjectExpression { properties, .. } => {
            for prop in properties.clone() {
                match tree.kind(prop) {
                    Js::Property { value, .. } => collect_assignment_targets(tree, *value, scope_param_name, ns_names, out),
                    Js::RestElement { argument } | Js::SpreadElement { argument } => {
                        collect_assignment_targets(tree, *argument, scope_param_name, ns_names, out)
                    }
                    _ => {}
                }
            }
        }
        Js::AssignmentPattern { left, .. } => collect_assignment_targets(tree, *left, scope_param_name, ns_names, out),
        Js::RestElement { argument } | Js::SpreadElement { argument } => collect_assignment_targets(tree, *argument, scope_param_name, ns_names, out),
        _ => {}
    }
}

/// `_redirect_assignment_target`.
fn redirect_assignment_target(tree: &JsTree, expr: NodeId, scope_param_name: &str, redirect_var: &str) -> Option<String> {
    let Js::AssignmentExpression { left, operator, right } = tree.kind(expr) else { return None };
    if operator != "=" {
        return None;
    }
    let is_scope = |node: Option<NodeId>| matches!(node.map(|n| tree.kind(n)), Some(Js::Identifier { name, .. }) if name == scope_param_name);
    let lhs = (*left)?;
    let Js::MemberExpression { object, .. } = tree.kind(lhs) else { return None };
    if !is_scope(*object) {
        return None;
    }
    if access_key(tree, lhs).as_deref() != Some(redirect_var) {
        return None;
    }
    let rhs = (*right)?;
    let Js::MemberExpression { object, .. } = tree.kind(rhs) else { return None };
    if !is_scope(*object) {
        return None;
    }
    access_key(tree, rhs)
}

/// `_scope_arg_object`.
fn scope_arg_object(tree: &JsTree, node: NodeId, machine_names: &[String], num_state_vars: usize) -> Option<NodeId> {
    let Js::CallExpression { callee, arguments, .. } = tree.kind(node) else { return None };
    match callee.map(|c| tree.kind(c)) {
        Some(Js::Identifier { name, .. }) if machine_names.contains(name) => {}
        _ => return None,
    }
    if arguments.len() <= num_state_vars {
        return None;
    }
    let candidate = arguments[num_state_vars];
    matches!(tree.kind(candidate), Js::ObjectExpression { .. }).then_some(candidate)
}

/// `_collect_namespaces`.
fn collect_namespaces(
    tree: &JsTree,
    switch_stmt: NodeId,
    scope_param_name: Option<&str>,
    scope_default_props: &[String],
    redirect_var: Option<&str>,
    machine_names: &[String],
    num_state_vars: usize,
) -> Option<IndexSet<String>> {
    let mut namespaces: IndexSet<String> = scope_default_props.iter().cloned().collect();
    for node in tree.walk(switch_stmt) {
        if let (Some(scope), Some(redirect)) = (scope_param_name, redirect_var) {
            if matches!(tree.kind(node), Js::AssignmentExpression { .. }) {
                if let Some(target) = redirect_assignment_target(tree, node, scope, redirect) {
                    namespaces.insert(target);
                }
            }
        }
        let Some(scope_arg) = scope_arg_object(tree, node, machine_names, num_state_vars) else { continue };
        let properties = scope_object_properties(tree, scope_arg)?;
        namespaces.extend(properties.into_keys());
    }
    Some(namespaces)
}

/// `_collect_namespace_homes`.
fn collect_namespace_homes(tree: &JsTree, switch_stmt: NodeId, scope_param_name: Option<&str>, ns_names: &IndexSet<String>) -> Option<IndexMap<String, Vec<String>>> {
    let mut accumulated: IndexMap<String, IndexSet<String>> = IndexMap::new();
    for node in tree.walk(switch_stmt) {
        match tree.kind(node) {
            Js::AssignmentExpression { left, .. } => collect_assignment_targets(tree, *left, scope_param_name, ns_names, &mut accumulated),
            Js::UpdateExpression { argument, .. } => collect_assignment_targets(tree, *argument, scope_param_name, ns_names, &mut accumulated),
            _ => {}
        }
    }
    let mut homes = IndexMap::new();
    for (member, home_set) in accumulated {
        if home_set.len() >= 2 {
            return None;
        }
        homes.insert(member, vec![home_set.into_iter().next().expect("a member has a home")]);
    }
    Some(homes)
}

fn identifier_name(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::Identifier { name, .. }) => Some(name.clone()),
        _ => None,
    }
}

fn function_parts(tree: &JsTree, function: NodeId) -> Option<(Vec<NodeId>, Option<NodeId>, bool, bool)> {
    match tree.kind(function) {
        Js::FunctionDeclaration { params, body, generator, is_async, .. } | Js::FunctionExpression { params, body, generator, is_async, .. } => {
            Some((params.clone(), *body, *generator, *is_async))
        }
        _ => None,
    }
}

fn block_body(tree: &JsTree, node: Option<NodeId>) -> Option<Vec<NodeId>> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::BlockStatement { body, .. }) => Some(body.clone()),
        _ => None,
    }
}

/// `inner` of a block of one statement is that statement.
fn unwrap_single(tree: &JsTree, inner: Option<NodeId>) -> Option<NodeId> {
    match inner.map(|n| tree.kind(n)) {
        Some(Js::BlockStatement { body, .. }) if body.len() == 1 => Some(body[0]),
        _ => inner,
    }
}

/// `_match_generator_cff`: the generator machine declared at `idx` of `body`, with its call site.
pub(crate) fn match_generator_cff(tree: &mut JsTree, body: &[NodeId], idx: usize, design: Design) -> Option<MachineMatch> {
    let (stmt, holder) = held_generator(tree, body[idx])?;
    let (params, gen_body, generator, is_async) = function_parts(tree, stmt)?;
    if !generator || is_async {
        return None;
    }
    let gen_name = identifier_name(tree, Some(holder))?;
    let mut gen_names = vec![gen_name.clone()];
    for name in own_name(tree, stmt) {
        if !gen_names.contains(&name) {
            gen_names.push(name);
        }
    }
    let gen_body = gen_body?;
    if params.len() < 3 {
        return None;
    }
    if reads_its_own_invocation(tree, stmt) {
        return None;
    }
    if strict_at(tree, stmt) && holds_a_block_function(tree, gen_body) {
        return None;
    }
    let mut scope_param_name: Option<String> = None;
    let mut arg_var_name: Option<String> = None;
    let mut state_var_names: Vec<String> = Vec::new();
    for &p in &params {
        match tree.kind(p) {
            Js::Identifier { name, .. } => {
                if scope_param_name.is_none() {
                    state_var_names.push(name.clone());
                } else if arg_var_name.is_none() {
                    arg_var_name = Some(name.clone());
                } else {
                    return None;
                }
            }
            Js::AssignmentPattern { left, .. } if scope_param_name.is_none() => {
                scope_param_name = Some(identifier_name(tree, *left)?);
            }
            _ => return None,
        }
    }
    if state_var_names.is_empty() {
        return None;
    }
    let code = block_body(tree, Some(gen_body))?;
    if code.len() != 1 {
        return None;
    }
    let while_stmt = code[0];
    let Js::WhileStatement { test: Some(test), body: Some(while_body) } = tree.kind(while_stmt) else { return None };
    let (test, while_body) = (*test, *while_body);
    let Js::BinaryExpression { left, operator, right } = tree.kind(test) else { return None };
    if operator != "!==" {
        return None;
    }
    let (Some(lhs), Some(rhs)) = (*left, *right) else { return None };
    let mut end_state = None;
    let mut loop_sum = lhs;
    if is_discriminant_sum(tree, lhs, &state_var_names) {
        end_state = eval_number(tree, Some(rhs));
    } else if is_discriminant_sum(tree, rhs, &state_var_names) {
        end_state = eval_number(tree, Some(lhs));
        loop_sum = rhs;
    }
    let end_state = end_state?;
    let mut inner = unwrap_single(tree, Some(while_body));
    let (scope_default_props, scope_default_inits) = extract_scope_default_props(tree, &params, scope_param_name.as_deref())?;
    let mut with_redirect_var = None;
    let routed = matches!(inner.map(|n| tree.kind(n)), Some(Js::WithStatement { .. }));
    if let Some(Js::WithStatement { object, body }) = inner.map(|n| tree.kind(n)) {
        let (object, body) = (*object, *body);
        with_redirect_var = extract_with_redirect_var(tree, object, scope_param_name.as_deref());
        inner = body;
    }
    inner = unwrap_single(tree, inner);
    let mut switch_label = None;
    if let Some(Js::LabeledStatement { label, body }) = inner.map(|n| tree.kind(n)) {
        let (label, body) = (*label, *body);
        if label.is_some() {
            switch_label = identifier_name(tree, label);
        }
        inner = body;
    }
    let switch_stmt = inner?;
    let Js::SwitchStatement { discriminant, .. } = tree.kind(switch_stmt) else { return None };
    let discriminant = (*discriminant)?;
    if !is_discriminant_sum(tree, discriminant, &state_var_names) {
        return None;
    }
    let call_info = find_generator_call_site(tree, body, idx, &gen_name, false, None)?;
    if call_info.initial_state.len() != state_var_names.len() {
        return None;
    }
    let flag = call_info.flag.clone();
    if !routed || flag.is_some() {
        let slots = scope_slots(tree, switch_stmt, scope_param_name.as_deref(), &scope_default_props);
        if !routed && spells_a_slot_bare(tree, switch_stmt, &slots) {
            return None;
        }
        if let Some(flag) = &flag {
            if slots.contains(flag.base()) {
                return None;
            }
        }
    }
    let mut namespaces = IndexSet::new();
    let mut namespace_homes = IndexMap::new();
    if with_redirect_var.is_some() && scope_default_props.len() == 1 {
        namespaces = collect_namespaces(
            tree,
            switch_stmt,
            scope_param_name.as_deref(),
            &scope_default_props,
            with_redirect_var.as_deref(),
            &gen_names,
            state_var_names.len(),
        )?;
        namespace_homes = collect_namespace_homes(tree, switch_stmt, scope_param_name.as_deref(), &namespaces)?;
    }
    if let Some(flag) = &flag {
        if namespaces.contains(flag.base()) || namespace_homes.contains_key(flag.base()) {
            return None;
        }
    }
    let mut matched = MachineMatch::new(
        stmt,
        gen_names,
        design,
        state_var_names,
        call_info.initial_state,
        end_state,
        loop_sum,
        switch_stmt,
        switch_label,
        scope_param_name,
        arg_var_name,
        call_info.flag,
        call_info.result_var,
        idx,
        call_info.scaffolding_end,
    );
    matched.undefined_reads = call_info.undefined_reads;
    matched.with_redirect_var = with_redirect_var;
    matched.routed = routed;
    matched.returns_value = call_info.returns_value;
    matched.guarded = call_info.guarded;
    matched.scope_default_props = scope_default_props;
    matched.scope_default_inits = scope_default_inits;
    matched.namespaces = namespaces;
    matched.namespace_homes = namespace_homes;
    matched.reset = call_info.reset;
    Some(matched)
}

/// `_state_sum_call`: the call `f(states)` with the state array as its one argument.
fn state_sum_call(tree: &JsTree, node: Option<NodeId>, states: &str) -> Option<NodeId> {
    let node = node?;
    let Js::CallExpression { callee, arguments, .. } = tree.kind(node) else { return None };
    if !matches!(callee.map(|c| tree.kind(c)), Some(Js::Identifier { .. })) || arguments.len() != 1 {
        return None;
    }
    match tree.kind(arguments[0]) {
        Js::Identifier { name, .. } if name == states => Some(node),
        _ => None,
    }
}

fn callee_name(tree: &JsTree, call: NodeId) -> Option<String> {
    match tree.kind(call) {
        Js::CallExpression { callee, .. } => identifier_name(tree, *callee),
        _ => None,
    }
}

/// `_match_array_machine`: the machine of the design whose state is one array of numbers.
pub(crate) fn match_array_machine(tree: &mut JsTree, body: &[NodeId], idx: usize, design: Design) -> Option<MachineMatch> {
    let (stmt, holder) = held_generator(tree, body[idx])?;
    let (params, fn_body, generator, is_async) = function_parts(tree, stmt)?;
    if generator || is_async {
        return None;
    }
    let fn_body = fn_body?;
    let name = identifier_name(tree, Some(holder))?;
    let mut names = vec![name.clone()];
    for own in own_name(tree, stmt) {
        if !names.contains(&own) {
            names.push(own);
        }
    }
    if !(3..=4).contains(&params.len()) {
        return None;
    }
    let (states, scope, runtime) = (params[0], params[1], params[2]);
    let states = identifier_name(tree, Some(states))?;
    let runtime = identifier_name(tree, Some(runtime))?;
    let Js::AssignmentPattern { left: scope_left, .. } = tree.kind(scope) else { return None };
    let scope_param_name = identifier_name(tree, *scope_left)?;
    let mut arg_var_name = None;
    if params.len() == 4 {
        arg_var_name = Some(identifier_name(tree, Some(params[3]))?);
    }
    let mut code = block_body(tree, Some(fn_body))?;
    let mut implicit_reads = Vec::new();
    if code.len() == 2 {
        if let Some(implicit) = is_implicit_return(tree, Some(code[1])) {
            implicit_reads = implicit;
            code.truncate(1);
        }
    }
    if code.len() != 1 {
        return None;
    }
    let while_stmt = code[0];
    let Js::WhileStatement { test, body: while_body } = tree.kind(while_stmt) else { return None };
    let (test, while_body) = (*test, *while_body);
    let Some(Js::BinaryExpression { left, operator, right }) = test.map(|t| tree.kind(t)) else { return None };
    if operator != "!==" {
        return None;
    }
    let (left, right) = (*left, *right);
    let loop_sum = state_sum_call(tree, left, &states)?;
    let end_state = eval_number(tree, Some(right?))?;
    let mut inner = unwrap_single(tree, while_body);
    let mut switch_label = None;
    if let Some(Js::LabeledStatement { label, body }) = inner.map(|n| tree.kind(n)) {
        let (label, body) = (*label, *body);
        if label.is_some() {
            switch_label = identifier_name(tree, label);
        }
        inner = body;
    }
    let inner = inner?;
    let Js::SwitchStatement { discriminant, .. } = tree.kind(inner) else { return None };
    let discriminant = state_sum_call(tree, *discriminant, &states)?;
    let discriminant_callee = callee_name(tree, discriminant)?;
    if Some(discriminant_callee) != callee_name(tree, loop_sum) {
        return None;
    }
    let (scope_default_props, scope_default_inits) = extract_scope_default_props(tree, &params, Some(&scope_param_name))?;
    if reads_its_own_invocation(tree, stmt) {
        return None;
    }
    if strict_at(tree, stmt) && holds_a_block_function(tree, fn_body) {
        return None;
    }
    let mut call_info = find_generator_call_site(tree, body, idx, &name, true, None);
    if call_info.is_none() && matches!(tree.kind(stmt), Js::FunctionDeclaration { .. }) {
        for start in idx + 2..body.len() {
            call_info = find_generator_call_site(tree, body, idx, &name, true, Some(start));
            if call_info.is_some() {
                break;
            }
        }
    }
    let call_info = call_info?;
    if call_info.initial_args.len() != 1 {
        return None;
    }
    let slots = scope_slots(tree, inner, Some(&scope_param_name), &scope_default_props);
    if spells_a_slot_bare(tree, inner, &slots) {
        return None;
    }
    let flag = call_info.flag.clone();
    if let Some(flag) = &flag {
        if slots.contains(flag.base()) {
            return None;
        }
    }
    let mut matched = MachineMatch::new(
        stmt,
        names,
        design,
        vec![states],
        Vec::new(),
        end_state,
        loop_sum,
        inner,
        switch_label,
        Some(scope_param_name),
        arg_var_name,
        flag,
        call_info.result_var,
        idx,
        call_info.scaffolding_end,
    );
    let mut undefined_reads = call_info.undefined_reads;
    undefined_reads.extend(implicit_reads);
    matched.undefined_reads = undefined_reads;
    matched.returns_value = call_info.returns_value;
    matched.guarded = call_info.guarded;
    matched.scope_default_props = scope_default_props;
    matched.scope_default_inits = scope_default_inits;
    matched.runtime_name = Some(runtime);
    matched.initial_args = call_info.initial_args;
    matched.call_index = Some(call_info.call_index);
    matched.reset = call_info.reset;
    Some(matched)
}

/// `_held_generator`: the function `stmt` binds to a name, with that name.
pub(crate) fn held_generator(tree: &JsTree, stmt: NodeId) -> Option<(NodeId, NodeId)> {
    match tree.kind(stmt) {
        Js::FunctionDeclaration { id, .. } => id.map(|id| (stmt, id)),
        Js::ExpressionStatement { expression: Some(store), .. } => match tree.kind(*store) {
            Js::AssignmentExpression { left: Some(left), operator, right: Some(right) }
                if operator == "="
                    && matches!(tree.kind(*left), Js::Identifier { .. })
                    && matches!(tree.kind(*right), Js::FunctionExpression { .. }) =>
            {
                Some((*right, *left))
            }
            _ => None,
        },
        _ => None,
    }
}

/// `_own_name`.
pub(crate) fn own_name(tree: &JsTree, generator: NodeId) -> Vec<String> {
    match tree.kind(generator) {
        Js::FunctionExpression { id: Some(id), .. } => identifier_name(tree, Some(*id)).into_iter().collect(),
        _ => Vec::new(),
    }
}

/// `_reads_its_own_invocation`.
pub(crate) fn reads_its_own_invocation(tree: &JsTree, generator: NodeId) -> bool {
    for node in walk_receiver_scope(tree, generator) {
        match tree.kind(node) {
            Js::ThisExpression {} | Js::YieldExpression { .. } | Js::MetaProperty { .. } => return true,
            Js::Identifier { name, .. } if matches!(name.as_str(), "arguments" | "super" | "new") && is_use_position(tree, node) => return true,
            _ => {}
        }
    }
    false
}

/// `_scope_slots`.
pub(crate) fn scope_slots(tree: &JsTree, switch_stmt: NodeId, scope_param_name: Option<&str>, defaults: &[String]) -> IndexSet<String> {
    let mut slots: IndexSet<String> = defaults.iter().cloned().collect();
    if let Some(scope) = scope_param_name {
        slots.extend(scope_members(tree, switch_stmt, scope).into_iter().map(|(_, name)| name));
    }
    slots
}

/// `_spells_a_slot_bare`.
pub(crate) fn spells_a_slot_bare(tree: &JsTree, switch_stmt: NodeId, slots: &IndexSet<String>) -> bool {
    tree.walk(switch_stmt)
        .into_iter()
        .any(|node| matches!(tree.kind(node), Js::Identifier { name, .. } if slots.contains(name)) && is_use_position(tree, node))
}

/// `_spells_an_inherited_name_bare`.
pub(crate) fn spells_an_inherited_name_bare(tree: &mut JsTree, switch_stmt: NodeId, absent: Absent) -> bool {
    let mut names: IndexSet<String> = IndexSet::new();
    for node in tree.walk(switch_stmt) {
        if let Js::Identifier { name, .. } = tree.kind(node) {
            if is_use_position(tree, node) {
                names.insert(name.clone());
            }
        }
    }
    let mut inherited = Names::new();
    for name in names {
        if !absent(tree, &name) {
            inherited.insert(name);
        }
    }
    if inherited.is_empty() {
        return false;
    }
    let inherited = Rc::new(inherited);
    walk_scoped(tree, switch_stmt, &inherited, None).into_iter().any(|(node, shadowed)| {
        matches!(tree.kind(node), Js::Identifier { name, .. } if inherited.contains(name) && !shadowed.contains(name)) && is_use_position(tree, node)
    })
}

/// `_slots_may_become_variables`.
pub(crate) fn slots_may_become_variables(tree: &mut JsTree, matched: &MachineMatch, activations: &Activations, wrappers: &[ActId], absent: Absent) -> bool {
    let mut names: IndexSet<String> = matched.scope_prop_names.clone();
    for &activation in wrappers {
        names.extend(activations[activation].props.iter().cloned());
    }
    for name in &names {
        if !absent(tree, name) {
            return false;
        }
    }
    matched.routed || !spells_a_slot_bare(tree, matched.switch_stmt, &names)
}

/// `_block_functions`.
pub(crate) fn block_functions(tree: &JsTree, root: NodeId) -> Vec<NodeId> {
    let mut found = Vec::new();
    for node in tree.walk(root) {
        if !matches!(tree.kind(node), Js::FunctionDeclaration { .. }) {
            continue;
        }
        let holder = tree.parent(node);
        if let Some(holder) = holder {
            if matches!(tree.kind(holder), Js::Script { .. }) {
                continue;
            }
            if matches!(tree.kind(holder), Js::BlockStatement { .. }) && tree.parent(holder).is_some_and(|p| tree.kind(p).is_function()) {
                continue;
            }
        }
        found.push(node);
    }
    found
}

/// `_holds_a_block_function`.
pub(crate) fn holds_a_block_function(tree: &JsTree, root: NodeId) -> bool {
    !block_functions(tree, root).is_empty()
}

/// `_an_observed_copy_may_not_be_made`.
pub(crate) fn an_observed_copy_may_not_be_made(tree: &JsTree, model: &SemanticModel, generator: NodeId) -> bool {
    if !model.may_run_as_strict(tree, generator) {
        return false;
    }
    if model.file_kind() == FileKind::EsModule {
        return holds_a_block_function(tree, generator);
    }
    block_functions(tree, generator).into_iter().any(|function| model.annex_b_copy_observed(tree, function))
}

/// `_flag_spelled`.
pub(crate) fn flag_spelled(tree: &JsTree, node: Option<NodeId>) -> Option<Flag> {
    let node = node?;
    if let Js::Identifier { name, .. } = tree.kind(node) {
        return Some(Flag::Variable(name.clone()));
    }
    let path = slot_path(tree, node)?;
    if path.len() == 2 {
        return Some(Flag::Property { holder: path[0].clone(), key: path[1].clone() });
    }
    None
}

/// `_spells_undefined`.
pub(crate) fn spells_undefined(tree: &JsTree, node: Option<NodeId>) -> Option<Vec<NodeId>> {
    let node = node?;
    match tree.kind(node) {
        Js::UnaryExpression { operator, operand: Some(operand), .. } if operator == "void" && matches!(tree.kind(*operand), Js::NumericLiteral { .. }) => Some(Vec::new()),
        Js::Identifier { name, .. } if name == "undefined" => Some(vec![node]),
        _ => None,
    }
}

/// `_did_return_reset`.
fn did_return_reset(tree: &JsTree, stmt: NodeId) -> Option<(Flag, Vec<NodeId>, bool)> {
    match tree.kind(stmt) {
        Js::VariableDeclaration { declarations, .. } if declarations.len() == 1 => {
            if let Js::VariableDeclarator { id, init: None } = tree.kind(declarations[0]) {
                if let Some(name) = identifier_name(tree, *id) {
                    return Some((Flag::Variable(name), Vec::new(), false));
                }
            }
            None
        }
        Js::ExpressionStatement { expression: Some(expr), .. } => {
            let Js::AssignmentExpression { left, operator, right } = tree.kind(*expr) else { return None };
            if operator != "=" {
                return None;
            }
            let flag = flag_spelled(tree, *left)?;
            let reads = spells_undefined(tree, *right)?;
            Some((flag, reads, true))
        }
        _ => None,
    }
}

/// `_is_result_guard`.
fn is_result_guard(tree: &JsTree, stmt: NodeId, flag: &Flag, result_var: &str, ends: bool) -> Option<Vec<NodeId>> {
    let Js::IfStatement { test, consequent, alternate } = tree.kind(stmt) else { return None };
    if !flag.spelled_by(tree, *test) {
        return None;
    }
    let mut reads = Vec::new();
    if let Some(otherwise) = *alternate {
        if !ends {
            return None;
        }
        reads = is_implicit_return(tree, sole_statement(tree, Some(otherwise)))?;
    }
    let consequent = sole_statement(tree, *consequent)?;
    match tree.kind(consequent) {
        Js::ReturnStatement { argument } if identifier_name(tree, *argument).as_deref() == Some(result_var) => Some(reads),
        _ => None,
    }
}

/// `_is_implicit_return`.
pub(crate) fn is_implicit_return(tree: &JsTree, stmt: Option<NodeId>) -> Option<Vec<NodeId>> {
    let Js::ReturnStatement { argument } = tree.kind(stmt?) else { return None };
    match argument {
        None => Some(Vec::new()),
        Some(argument) => spells_undefined(tree, Some(*argument)),
    }
}

/// `_find_generator_call_site`.
pub(crate) fn find_generator_call_site(
    tree: &mut JsTree,
    body: &[NodeId],
    gen_idx: usize,
    gen_name: &str,
    plain: bool,
    start: Option<usize>,
) -> Option<CallSiteInfo> {
    let mut pos = start.unwrap_or(gen_idx + 1);
    let call_index = pos;
    let mut undefined_reads = Vec::new();
    let mut flag = None;
    let mut reset = false;
    if pos < body.len() {
        if let Some((found, reads, resets)) = did_return_reset(tree, body[pos]) {
            flag = Some(found);
            undefined_reads = reads;
            reset = resets;
            pos += 1;
        }
    }
    if pos >= body.len() {
        return None;
    }
    let (call_node, result_var) = extract_generator_call(tree, body[pos], gen_name, plain)?;
    let arguments = match tree.kind(call_node) {
        Js::CallExpression { arguments, .. } => arguments.clone(),
        _ => return None,
    };
    let mut initial_state = Vec::new();
    if !plain {
        for &arg in &arguments {
            initial_state.push(SmValue::Number(eval_number(tree, Some(arg))?));
        }
    }
    let mut scaffolding_end = pos;
    let ends_a_function = tree.parent(body[gen_idx]).is_some_and(|owner| is_a_function_body(tree, owner));
    let mut guard_reads = None;
    if let Some(result_var) = &result_var {
        if scaffolding_end + 1 < body.len() {
            let guard = body[scaffolding_end + 1];
            let mut named = flag.clone();
            if named.is_none() {
                if let Js::IfStatement { test, .. } = tree.kind(guard) {
                    if let Some(spelled @ Flag::Variable(_)) = flag_spelled(tree, *test) {
                        named = Some(spelled);
                    }
                }
            }
            if let Some(named) = named {
                guard_reads = is_result_guard(tree, guard, &named, result_var, ends_a_function && scaffolding_end + 2 == body.len());
                if guard_reads.is_some() {
                    flag = Some(named);
                }
            }
        }
    }
    let guarded = guard_reads.is_some();
    if let Some(reads) = guard_reads {
        undefined_reads.extend(reads);
        scaffolding_end += 1;
        if ends_a_function && scaffolding_end + 2 == body.len() {
            if let Some(implicit) = is_implicit_return(tree, body.last().copied()) {
                undefined_reads.extend(implicit);
                scaffolding_end += 1;
            }
        }
    }
    Some(CallSiteInfo {
        initial_state,
        flag,
        result_var,
        scaffolding_end,
        returns_value: matches!(tree.kind(body[pos]), Js::ReturnStatement { .. }),
        guarded,
        undefined_reads,
        initial_args: arguments,
        call_index,
        reset,
    })
}

/// `_extract_generator_call`: the inner call of the generator and the result variable.
fn extract_generator_call(tree: &JsTree, stmt: NodeId, gen_name: &str, plain: bool) -> Option<(NodeId, Option<String>)> {
    let mut result_name = None;
    let expr = match tree.kind(stmt) {
        Js::VariableDeclaration { declarations, .. } => {
            if declarations.len() != 1 {
                return None;
            }
            let Js::VariableDeclarator { id, init } = tree.kind(declarations[0]) else { return None };
            result_name = Some(identifier_name(tree, *id)?);
            *init
        }
        Js::ExpressionStatement { expression, .. } => {
            let mut expr = *expression;
            if let Some(Js::AssignmentExpression { left, operator, right }) = expr.map(|e| tree.kind(e)) {
                if operator != "=" {
                    return None;
                }
                result_name = Some(identifier_name(tree, *left)?);
                expr = *right;
            }
            expr
        }
        Js::ReturnStatement { argument } => *argument,
        _ => return None,
    };
    let expr = expr?;
    let gen_call = if plain {
        matches!(tree.kind(expr), Js::CallExpression { .. }).then_some(expr)?
    } else {
        unwrap_next_value(tree, expr)?
    };
    if callee_name(tree, gen_call).as_deref() != Some(gen_name) {
        return None;
    }
    Some((gen_call, result_name))
}

/// `_unwrap_next_value`: the `gen(...)` call of `gen(...).next().value`.
pub(crate) fn unwrap_next_value(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let Js::MemberExpression { object, .. } = tree.kind(node) else { return None };
    if access_key(tree, node).as_deref() != Some("value") {
        return None;
    }
    let next_call = (*object)?;
    let Js::CallExpression { callee, arguments, .. } = tree.kind(next_call) else { return None };
    if !arguments.is_empty() {
        return None;
    }
    let next_access = (*callee)?;
    let Js::MemberExpression { object, .. } = tree.kind(next_access) else { return None };
    if access_key(tree, next_access).as_deref() != Some("next") {
        return None;
    }
    let gen_call = (*object)?;
    matches!(tree.kind(gen_call), Js::CallExpression { .. }).then_some(gen_call)
}

/// `_detect_wrapper_function`.
pub(crate) fn detect_wrapper_function(tree: &mut JsTree, node: NodeId, gen_names: &[String], num_state_vars: usize) -> Option<WrapperFunctionInfo> {
    let Js::FunctionExpression { params, body, .. } = tree.kind(node) else { return None };
    let params = params.clone();
    let code = block_body(tree, *body)?;
    if code.len() != 1 {
        return None;
    }
    let Js::ReturnStatement { argument: Some(argument) } = tree.kind(code[0]) else { return None };
    let gen_call = unwrap_next_value(tree, *argument)?;
    let Js::CallExpression { callee, arguments: args, .. } = tree.kind(gen_call) else { return None };
    let (callee, args) = ((*callee)?, args.clone());
    match tree.kind(callee) {
        Js::Identifier { name, .. } if gen_names.contains(name) => {}
        _ => return None,
    }
    if args.len() < num_state_vars + 1 {
        return None;
    }
    let mut initial_state = Vec::new();
    for &arg in &args[..num_state_vars] {
        initial_state.push(SmValue::Number(eval_number(tree, Some(arg))?));
    }
    let mut rest_param_name = None;
    if let Some(&last_param) = params.last() {
        match tree.kind(last_param) {
            Js::RestElement { argument } if matches!(argument.map(|a| tree.kind(a)), Some(Js::Identifier { .. })) => {
                rest_param_name = identifier_name(tree, *argument);
            }
            Js::Identifier { name, .. } => rest_param_name = Some(name.clone()),
            _ => {}
        }
    }
    if args.len() != num_state_vars + 2 {
        return None;
    }
    let handed = identifier_name(tree, args.last().copied())?;
    if Some(&handed) != rest_param_name.as_ref() {
        return None;
    }
    Some(WrapperFunctionInfo { initial_state, rest_param_name, scope_arg: args[num_state_vars], machine_reads: vec![callee] })
}

/// `_plain_wrapper_call`.
pub(crate) fn plain_wrapper_call(tree: &JsTree, node: NodeId, matched: &MachineMatch) -> Option<NodeId> {
    let Js::FunctionExpression { body, .. } = tree.kind(node) else { return None };
    let code = block_body(tree, *body)?;
    if code.len() != 1 {
        return None;
    }
    let Js::ReturnStatement { argument } = tree.kind(code[0]) else { return None };
    let call = (*argument)?;
    let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return None };
    match callee.map(|c| tree.kind(c)) {
        Some(Js::Identifier { name, .. }) if matched.names_machine(name) => {}
        _ => return None,
    }
    if arguments.len() != 4 {
        return None;
    }
    let runtime = identifier_name(tree, Some(arguments[2]))?;
    if Some(&runtime) != matched.runtime_name.as_ref() {
        return None;
    }
    Some(call)
}

/// `_detect_plain_wrapper`.
pub(crate) fn detect_plain_wrapper(tree: &mut JsTree, node: NodeId, matched: &MachineMatch) -> Option<WrapperFunctionInfo> {
    if !matches!(tree.kind(node), Js::FunctionExpression { .. }) {
        return None;
    }
    let call = plain_wrapper_call(tree, node, matched)?;
    let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return None };
    let (callee, arguments) = ((*callee)?, arguments.clone());
    let (states, scope_arg, runtime, handed) = (arguments[0], arguments[1], arguments[2], arguments[3]);
    let Some(SmValue::Array(entry)) = eval_expr(tree, Some(states), &Env::empty()) else { return None };
    let Js::FunctionExpression { params, .. } = tree.kind(node) else { return None };
    if params.len() != 1 {
        return None;
    }
    let Js::RestElement { argument } = tree.kind(params[0]) else { return None };
    let rest = identifier_name(tree, *argument)?;
    if identifier_name(tree, Some(handed)).as_deref() != Some(rest.as_str()) {
        return None;
    }
    Some(WrapperFunctionInfo { initial_state: vec![SmValue::Array(entry)], rest_param_name: Some(rest), scope_arg, machine_reads: vec![callee, runtime] })
}
