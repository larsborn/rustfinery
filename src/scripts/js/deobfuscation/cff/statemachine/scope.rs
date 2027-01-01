//! Scope keys a run decodes, the names constructs bind (`_scoped_children`, `_walk_scoped`), the
//! substitution of the state, the strip of the scope prefix, home-driven qualification, and the
//! returns of a run (Python lines 3271-4046).

use std::collections::{HashMap, HashSet, VecDeque};

use super::*;
use crate::scripts::js::analysis::evaluation::evaluated_later;
use crate::scripts::js::analysis::model::{annex_b_function_home, is_member_write_target, lexically_declared_names, pattern_identifiers};
use crate::scripts::js::deobfuscation::helpers::{is_reference, is_valid_identifier, make_numeric_literal, make_string_literal, substitute_use_position};
use crate::scripts::js::model::{stands_in_a_with_body, VarKind};

/// A set of names (`set[str]` / `frozenset[str]`).
pub(crate) type Names = HashSet<String>;

/// `_fold_scope_keys`: put what the run computes from `state` into `clones`, the copies of
/// `originals`: the string each computed key of an access to the scope object evaluates to, and
/// the array a wrapper's call starts the machine in as an array literal.
pub(crate) fn fold_scope_keys(tree: &mut JsTree, originals: &[NodeId], clones: &[NodeId], state: &StateEnv, matched: &MachineMatch) -> bool {
    let (Some(calls), Some(scope)) = (matched.calls.clone(), matched.scope_param_name.clone()) else { return true };
    let mut watched: Names = state.keys().cloned().collect();
    watched.insert(scope.clone());
    let mut keys: HashMap<NodeId, String> = HashMap::new();
    for (&original, &clone) in originals.iter().zip(clones.iter()) {
        keys.clear();
        let mut decoder = Decoder { scope: &scope, watched: &watched, state, calls: &calls, keys: &mut keys };
        if !decoder.decode(tree, original, &Rc::new(Names::new())) {
            return false;
        }
        let mut starts: HashMap<NodeId, NodeId> = HashMap::new();
        for node in tree.walk(original) {
            if !matches!(tree.kind(node), Js::FunctionExpression { .. }) {
                continue;
            }
            let Some(call) = plain_wrapper_call(tree, node, matched) else { continue };
            let Js::CallExpression { arguments, .. } = tree.kind(call) else { continue };
            let first = arguments[0];
            let env = Env { states: StateEnv::new(), slots: Slots::new(), calls: Some(calls.clone()) };
            let Some(SmValue::Array(entry)) = eval_expr(tree, Some(first), &env) else { continue };
            if let Some(literal) = array_literal(tree, &entry) {
                starts.insert(first, literal);
            }
        }
        let pairs: Vec<(NodeId, NodeId)> = tree.walk(original).into_iter().zip(tree.walk(clone)).collect();
        for (node, copy) in pairs {
            if let Some(value) = keys.get(&node) {
                let Js::MemberExpression { property: Some(property), .. } = tree.kind(copy) else { continue };
                let property = *property;
                let literal = make_string_literal(tree, value);
                tree.replace_in_parent(property, literal);
            } else if let Some(&literal) = starts.get(&node) {
                tree.replace_in_parent(copy, literal);
            }
        }
    }
    true
}

struct Decoder<'a> {
    scope: &'a str,
    watched: &'a Names,
    state: &'a StateEnv,
    calls: &'a Rc<RefCell<Calls>>,
    keys: &'a mut HashMap<NodeId, String>,
}

impl Decoder<'_> {
    /// `decode` of `_fold_scope_keys`.
    fn decode(&mut self, tree: &mut JsTree, node: NodeId, hidden: &Rc<Names>) -> bool {
        if tree.kind(node).is_function() {
            return true;
        }
        if !tree.enter(1) {
            return false;
        }
        let result = self.decode_framed(tree, node, hidden);
        tree.leave(1);
        result
    }

    fn decode_framed(&mut self, tree: &mut JsTree, node: NodeId, hidden: &Rc<Names>) -> bool {
        if let Js::MemberExpression { property: Some(key), computed: true, .. } = tree.kind(node) {
            let key = *key;
            if !matches!(tree.kind(key), Js::StringLiteral { .. })
                && scope_holder(tree, node).is_some_and(|holder| matches!(tree.kind(holder), Js::Identifier { name, .. } if name == self.scope))
                && !hidden.contains(self.scope)
            {
                let visible: StateEnv = self.state.iter().filter(|(name, _)| !hidden.contains(*name)).map(|(k, v)| (k.clone(), v.clone())).collect();
                let env = Env { states: visible, slots: Slots::new(), calls: Some(self.calls.clone()) };
                let Some(SmValue::Str(value)) = eval_expr(tree, Some(key), &env) else { return false };
                self.keys.insert(node, value);
            }
        }
        for (child, bound) in scoped_children(tree, node) {
            if evaluated_later(tree, node, child) {
                continue;
            }
            let inner = if bound.is_empty() { hidden.clone() } else { extend_hidden(hidden, self.watched, &bound) };
            if !self.decode(tree, child, &inner) {
                return false;
            }
        }
        true
    }
}

/// `hidden | (watched & bound)`.
fn extend_hidden(hidden: &Rc<Names>, watched: &Names, bound: &Names) -> Rc<Names> {
    let mut extended = (**hidden).clone();
    extended.extend(watched.intersection(bound).cloned());
    Rc::new(extended)
}

/// `_array_literal`.
pub(crate) fn array_literal(tree: &mut JsTree, values: &[f64]) -> Option<NodeId> {
    let mut elements = Vec::new();
    for &value in values {
        elements.push(Some(make_numeric_literal(tree, value)?));
    }
    Some(tree.add(Js::ArrayExpression { elements, terminated: true }))
}

/// `_scope_holder`.
fn scope_holder(tree: &JsTree, member: NodeId) -> Option<NodeId> {
    let Js::MemberExpression { object, .. } = tree.kind(member) else { return None };
    let holder = (*object)?;
    match tree.kind(holder) {
        Js::MemberExpression { object, .. } => *object,
        _ => Some(holder),
    }
}

fn function_fields(tree: &JsTree, func: NodeId) -> (Option<NodeId>, Vec<NodeId>, Option<NodeId>) {
    match tree.kind(func) {
        Js::FunctionExpression { id, params, body, .. } => (*id, params.clone(), *body),
        Js::FunctionDeclaration { params, body, .. } => (None, params.clone(), *body),
        Js::ArrowFunctionExpression { params, body, .. } => (None, params.clone(), *body),
        _ => (None, Vec::new(), None),
    }
}

/// `_parameter_names`.
pub(crate) fn parameter_names(tree: &JsTree, func: NodeId) -> Names {
    let mut names = Names::new();
    let (id, params, _) = function_fields(tree, func);
    if let Some(name) = id.and_then(|id| identifier_text(tree, id)) {
        names.insert(name);
    }
    for param in params {
        names.extend(pattern_identifiers(tree, Some(param)).into_iter().filter_map(|n| identifier_text(tree, n)));
    }
    names
}

/// `_hoisted_names`.
pub(crate) fn hoisted_names(tree: &JsTree, statements: &[NodeId], home: Option<NodeId>) -> Names {
    let mut names = Names::new();
    let mut queue: VecDeque<NodeId> = statements.iter().copied().collect();
    while let Some(node) = queue.pop_front() {
        let kind = tree.kind(node);
        if let Js::FunctionDeclaration { id, generator, is_async, .. } = kind {
            if let (Some(home), Some(id)) = (home, *id) {
                if !*generator && !*is_async && annex_b_function_home(tree, node, None) == Some(home) {
                    if let Some(name) = identifier_text(tree, id) {
                        names.insert(name);
                    }
                }
            }
            continue;
        }
        if kind.is_function() || matches!(kind, Js::ClassDeclaration { .. } | Js::ClassExpression { .. }) {
            continue;
        }
        if let Js::VariableDeclaration { declarations, kind: VarKind::Var } = kind {
            for &declarator in declarations {
                if let Js::VariableDeclarator { id, .. } = tree.kind(declarator) {
                    names.extend(pattern_identifiers(tree, *id).into_iter().filter_map(|n| identifier_text(tree, n)));
                }
            }
        }
        queue.extend(tree.children(node));
    }
    names
}

/// `_function_bound_names`.
pub(crate) fn function_bound_names(tree: &JsTree, func: NodeId) -> Names {
    let mut names = parameter_names(tree, func);
    let (_, _, body) = function_fields(tree, func);
    let Some(body) = body else { return names };
    let Js::BlockStatement { body: statements, .. } = tree.kind(body) else { return names };
    let statements = statements.clone();
    names.extend(block_bound_names(tree, &statements));
    names.extend(hoisted_names(tree, &statements, Some(func)));
    names
}

/// `_block_bound_names`.
pub(crate) fn block_bound_names(tree: &JsTree, statements: &[NodeId]) -> Names {
    let mut names: Names = lexically_declared_names(tree, statements).into_iter().collect();
    for &statement in statements {
        let mut statement = Some(statement);
        while let Some(Js::LabeledStatement { body, .. }) = statement.map(|s| tree.kind(s)) {
            statement = *body;
        }
        if let Some(Js::FunctionDeclaration { id: Some(id), .. }) = statement.map(|s| tree.kind(s)) {
            if let Some(name) = identifier_text(tree, *id) {
                names.insert(name);
            }
        }
    }
    names
}

/// `_names_bound_by`.
fn names_bound_by(tree: &JsTree, node: NodeId) -> Names {
    let mut names = Names::new();
    match tree.kind(node) {
        Js::CatchClause { param, .. } => names.extend(pattern_identifiers(tree, *param).into_iter().filter_map(|n| identifier_text(tree, n))),
        Js::BlockStatement { body, .. } => names = block_bound_names(tree, body),
        Js::ForStatement { init: head, .. } | Js::ForInStatement { left: head, .. } | Js::ForOfStatement { left: head, .. } => {
            if let Some(Js::VariableDeclaration { declarations, kind }) = head.map(|h| tree.kind(h)) {
                if *kind != VarKind::Var {
                    for &declarator in declarations {
                        if let Js::VariableDeclarator { id, .. } = tree.kind(declarator) {
                            names.extend(pattern_identifiers(tree, *id).into_iter().filter_map(|n| identifier_text(tree, n)));
                        }
                    }
                }
            }
        }
        Js::ClassDeclaration { id: Some(id), .. } | Js::ClassExpression { id: Some(id), .. } => {
            if let Some(name) = identifier_text(tree, *id) {
                names.insert(name);
            }
        }
        _ => {}
    }
    names
}

/// `_scoped_children`: each child of `node` with the names `node` binds for that child.
pub(crate) fn scoped_children(tree: &JsTree, node: NodeId) -> Vec<(NodeId, Rc<Names>)> {
    let kind = tree.kind(node);
    if kind.is_function() {
        let head = Rc::new(parameter_names(tree, node));
        let whole = Rc::new(function_bound_names(tree, node));
        let (_, _, body) = function_fields(tree, node);
        return tree.children(node).into_iter().map(|child| (child, if Some(child) == body { whole.clone() } else { head.clone() })).collect();
    }
    if let Js::SwitchStatement { cases, .. } = kind {
        let statements: Vec<NodeId> = cases
            .iter()
            .filter_map(|&case| match tree.kind(case) {
                Js::SwitchCase { body, .. } => Some(body.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        let names = Rc::new(block_bound_names(tree, &statements));
        let empty = Rc::new(Names::new());
        return tree
            .children(node)
            .into_iter()
            .map(|child| (child, if matches!(tree.kind(child), Js::SwitchCase { .. }) { names.clone() } else { empty.clone() }))
            .collect();
    }
    let names = Rc::new(names_bound_by(tree, node));
    tree.children(node).into_iter().map(|child| (child, names.clone())).collect()
}

/// `_walk_scoped`: every node under `node`, `node` included, in source order, with the names of
/// `watched` that something between `node` and it binds anew.
pub(crate) fn walk_scoped(tree: &JsTree, node: NodeId, watched: &Rc<Names>, shadowed: Option<Rc<Names>>) -> Vec<(NodeId, Rc<Names>)> {
    let mut out = Vec::new();
    let mut stack = vec![(node, shadowed.unwrap_or_default())];
    while let Some((current, hidden)) = stack.pop() {
        out.push((current, hidden.clone()));
        let children = scoped_children(tree, current);
        for (child, bound) in children.into_iter().rev() {
            let inner = if bound.is_empty() { hidden.clone() } else { extend_hidden(&hidden, watched, &bound) };
            stack.push((child, inner));
        }
    }
    out
}

/// `_references_to`: every identifier in `stmts` that reads or writes one of `names` as the body
/// `stmts` becomes binds it.
pub(crate) fn references_to(tree: &JsTree, stmts: &[NodeId], names: &Names) -> Vec<NodeId> {
    let declared = declared_names_in_stmts(tree, stmts);
    let own: Rc<Names> = Rc::new(names.intersection(&declared).cloned().collect());
    let watched = Rc::new(names.clone());
    let mut found = Vec::new();
    for &stmt in stmts {
        for (node, shadowed) in walk_scoped(tree, stmt, &watched, Some(own.clone())) {
            if let Js::Identifier { name, .. } = tree.kind(node) {
                if names.contains(name) && !shadowed.contains(name) && is_reference(tree, node) {
                    found.push(node);
                }
            }
        }
    }
    found
}

/// `_substitute_in_scope`: replace state variable identifiers with numeric literals.
pub(crate) fn substitute_in_scope(tree: &mut JsTree, node: NodeId, env: &StateEnv) {
    if tree.kind(node).is_function() {
        return;
    }
    if !tree.enter(1) {
        return;
    }
    for (child, bound) in scoped_children(tree, node) {
        if tree.failed() {
            break;
        }
        if tree.kind(child).is_function() || evaluated_later(tree, node, child) {
            continue;
        }
        if let Js::MemberExpression { object: Some(holder), .. } = tree.kind(child) {
            if let Js::Identifier { name, .. } = tree.kind(*holder) {
                let name = name.clone();
                if matches!(env.get(&name), Some(SmValue::Array(_))) && !bound.contains(&name) && !is_member_write_target(tree, child) {
                    let value = finite_number(eval_expr(tree, Some(child), &Env::of_states(env.clone())).as_ref());
                    if let Some(value) = value {
                        if let Some(literal) = make_numeric_literal(tree, value) {
                            tree.replace_in_parent(child, literal);
                            continue;
                        }
                    }
                }
            }
        }
        let held = match tree.kind(child) {
            Js::Identifier { name, .. } if !bound.contains(name) => match env.get(name) {
                Some(SmValue::Array(_)) | None => None,
                Some(value) => Some(value.clone()),
            },
            _ => None,
        };
        if let Some(held) = held {
            let SmValue::Number(number) = held else { continue };
            if let Some(literal) = make_numeric_literal(tree, number) {
                substitute_use_position(tree, child, literal, &mut |t: &JsTree, n| stands_in_a_with_body(t, n), false);
            }
        } else if bound.iter().all(|name| !env.contains_key(name)) {
            substitute_in_scope(tree, child, env);
        } else {
            let narrowed: StateEnv = env.iter().filter(|(k, _)| !bound.contains(*k)).map(|(k, v)| (k.clone(), v.clone())).collect();
            substitute_in_scope(tree, child, &narrowed);
        }
    }
    tree.leave(1);
}

/// `_strip_scope_param_prefix`: rewrite every `scope.X` member access to the bare identifier `X`.
pub(crate) fn strip_scope_param_prefix(tree: &mut JsTree, stmts: Vec<NodeId>, scope_param_name: Option<&str>) -> Vec<NodeId> {
    let Some(scope) = scope_param_name else { return stmts };
    for &stmt in &stmts {
        strip_scope_prefix_walk(tree, stmt, scope);
    }
    stmts
}

/// `_scope_members`.
pub(crate) fn scope_members(tree: &JsTree, node: NodeId, scope_param_name: &str) -> Vec<(NodeId, String)> {
    let watched = Rc::new(Names::from([scope_param_name.to_string()]));
    walk_scoped(tree, node, &watched, None)
        .into_iter()
        .filter(|(member, shadowed)| shadowed.is_empty() && is_direct_scope_member(tree, *member, scope_param_name))
        .filter_map(|(member, _)| deepest_property_name(tree, member).filter(|name| is_valid_identifier(name)).map(|name| (member, name)))
        .collect()
}

/// `_strip_scope_prefix_walk`.
pub(crate) fn strip_scope_prefix_walk(tree: &mut JsTree, node: NodeId, scope_param_name: &str) {
    for (member, name) in scope_members(tree, node, scope_param_name) {
        let identifier = tree.add(Js::identifier(name));
        tree.replace_in_parent(member, identifier);
    }
}

/// `_qualify_exempt`.
fn qualify_exempt(matched: &MachineMatch) -> Names {
    let mut exempt: Names = matched.state_var_names.iter().cloned().collect();
    exempt.extend(JS_BUILTIN_GLOBALS.iter().map(|s| s.to_string()));
    exempt.extend(matched.namespaces.iter().cloned());
    exempt.extend(matched.machine_names.iter().cloned());
    for name in [&matched.scope_param_name, &matched.arg_var_name, &matched.with_redirect_var].into_iter().flatten() {
        exempt.insert(name.clone());
    }
    if let Some(Flag::Variable(name)) = &matched.flag {
        exempt.insert(name.clone());
    }
    exempt
}

/// `_qualify_condition`: clone, substitute, strip and qualify a transition condition.
pub(crate) fn qualify_condition(tree: &mut JsTree, condition: NodeId, state: &StateEnv, matched: &mut MachineMatch) -> NodeId {
    let clone = tree.clone_node(condition);
    let wrapper = tree.add(Js::ExpressionStatement { expression: Some(clone), directive: false });
    fold_scope_keys(tree, &[condition], &[clone], state, matched);
    substitute_in_scope(tree, wrapper, state);
    if let Some(scope) = matched.scope_param_name.clone().filter(|s| !s.is_empty()) {
        collect_scope_props(tree, &[wrapper], matched);
        strip_scope_prefix_walk(tree, wrapper, &scope);
    }
    if matched.qualifies_namespaces() {
        let mut exempt = qualify_exempt(matched);
        qualify_bare_walk(tree, wrapper, &matched.namespace_homes, &mut exempt, &Rc::new(Names::new()));
    }
    match tree.kind(wrapper) {
        Js::ExpressionStatement { expression: Some(expression), .. } => *expression,
        _ => clone,
    }
}

/// `_JS_BUILTIN_GLOBALS`.
pub(crate) const JS_BUILTIN_GLOBALS: &[&str] = &[
    "globalThis", "global", "self", "window", "undefined", "NaN", "Infinity", "eval", "isNaN", "isFinite", "parseInt", "parseFloat", "decodeURI",
    "decodeURIComponent", "encodeURI", "encodeURIComponent", "Object", "Function", "Boolean", "Symbol", "Number", "BigInt", "Math", "Date", "String",
    "RegExp", "Array", "Map", "Set", "WeakMap", "WeakSet", "ArrayBuffer", "SharedArrayBuffer", "DataView", "JSON", "Promise", "Reflect", "Proxy",
    "Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "URIError", "EvalError", "console", "setTimeout", "setInterval",
    "clearTimeout", "clearInterval", "require", "module", "exports", "process", "Buffer", "URL", "URLSearchParams", "Intl", "Atomics", "WebAssembly",
];

/// `_qualify_with_identifiers`: qualify each bare identifier that names a proven namespace-local.
pub(crate) fn qualify_with_identifiers(tree: &mut JsTree, mut stmts: Vec<NodeId>, matched: &MachineMatch) -> Vec<NodeId> {
    if !matched.qualifies_namespaces() {
        return stmts;
    }
    let mut exempt = qualify_exempt(matched);
    let mut converting = exempt.clone();
    converting.extend(hoisted_names(tree, &stmts, None));
    convert_function_declarations(tree, &mut stmts, &matched.namespace_homes, &converting, None);
    for &stmt in &stmts {
        qualify_bare_walk(tree, stmt, &matched.namespace_homes, &mut exempt, &Rc::new(Names::new()));
    }
    stmts
}

/// `_convert_function_declarations`: a function declaration whose name is a proven
/// namespace-local becomes a namespace property assignment. The reference assigns into the list
/// of a block directly, without marking an edit; so does this, through the raw writes.
fn convert_function_declarations(tree: &mut JsTree, stmts: &mut [NodeId], homes: &IndexMap<String, Vec<String>>, exempt: &Names, owner: Option<NodeId>) {
    if !tree.enter(1) {
        return;
    }
    for i in 0..stmts.len() {
        let stmt = stmts[i];
        if let Js::FunctionDeclaration { id, params, body, generator, is_async, .. } = tree.kind(stmt).clone() {
            let Some(name) = id.and_then(|id| identifier_text(tree, id)) else { continue };
            if !homes.contains_key(&name) || exempt.contains(&name) {
                continue;
            }
            let func_expr =
                tree.add(Js::FunctionExpression { id: None, params, body, generator, is_async, source_text: None, source_name: None });
            let mut path = homes[&name].clone();
            path.push(name);
            let target = make_namespace_node(tree, &path);
            let assignment = tree.add(Js::AssignmentExpression { left: Some(target), operator: "=".to_string(), right: Some(func_expr) });
            let statement = tree.add(Js::ExpressionStatement { expression: Some(assignment), directive: false });
            stmts[i] = statement;
            if let Some(owner) = owner {
                if let Js::BlockStatement { body, .. } = tree.kind_mut(owner) {
                    body[i] = statement;
                }
                tree.node_mut(statement).parent = Some(owner);
            }
            continue;
        }
        if matches!(tree.kind(stmt), Js::FunctionExpression { .. } | Js::BlockStatement { .. }) {
            continue;
        }
        for child in tree.children(stmt) {
            if let Js::BlockStatement { body, .. } = tree.kind(child) {
                let mut body = body.clone();
                convert_function_declarations(tree, &mut body, homes, exempt, Some(child));
            }
        }
    }
    tree.leave(1);
}

/// `_make_namespace_node`.
pub(crate) fn make_namespace_node(tree: &mut JsTree, ns_path: &[String]) -> NodeId {
    let mut node = tree.add(Js::identifier(ns_path[0].clone()));
    for segment in &ns_path[1..] {
        let property = tree.add(Js::identifier(segment.clone()));
        node = tree.add(Js::MemberExpression { object: Some(node), property: Some(property), computed: false, optional: false });
    }
    node
}

/// `_qualify_bare_walk`.
fn qualify_bare_walk(tree: &mut JsTree, node: NodeId, homes: &IndexMap<String, Vec<String>>, exempt: &mut Names, shadowed: &Rc<Names>) {
    if !tree.enter(1) {
        return;
    }
    for (child, bound) in scoped_children(tree, node) {
        if tree.failed() {
            break;
        }
        let hidden = if bound.is_empty() {
            shadowed.clone()
        } else {
            let mut joined = (**shadowed).clone();
            joined.extend(bound.iter().cloned());
            Rc::new(joined)
        };
        if let Js::Identifier { name, .. } = tree.kind(child) {
            let name = name.clone();
            if homes.contains_key(&name) && !exempt.contains(&name) && !hidden.contains(&name) {
                let parent = tree.parent(child);
                let parent_kind = parent.map(|p| tree.kind(p).clone());
                match &parent_kind {
                    Some(Js::VariableDeclarator { .. }) | Some(Js::RestElement { .. }) => {
                        exempt.insert(name);
                        continue;
                    }
                    Some(Js::FunctionDeclaration { id, .. }) | Some(Js::ClassDeclaration { id, .. }) if *id == Some(child) => continue,
                    Some(Js::LabeledStatement { label, .. }) | Some(Js::ContinueStatement { label }) | Some(Js::BreakStatement { label })
                        if *label == Some(child) =>
                    {
                        continue
                    }
                    _ => {}
                }
                let mut path = homes[&name].clone();
                path.push(name);
                let replacement = make_namespace_node(tree, &path);
                substitute_use_position(tree, child, replacement, &mut |t: &JsTree, n| stands_in_a_with_body(t, n), true);
                continue;
            }
        }
        qualify_bare_walk(tree, child, homes, exempt, &hidden);
    }
    tree.leave(1);
}

/// `_RunReturns`: whether a return of a run does not raise the flag (`plain`), and whether one
/// that raises it stands in a `try` statement (`intercepted`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RunReturns {
    pub plain: bool,
    pub intercepted: bool,
}

/// `_raises_the_flag`.
fn raises_the_flag(tree: &JsTree, expr: Option<NodeId>, flag: Option<&Flag>) -> bool {
    let (Some(flag), Some(expr)) = (flag, expr) else { return false };
    match tree.kind(expr) {
        Js::AssignmentExpression { left, operator, right: Some(right) } => {
            operator == "=" && flag.spelled_by(tree, *left) && matches!(tree.kind(*right), Js::BooleanLiteral { value: true })
        }
        _ => false,
    }
}

/// `_own_returns`.
fn own_returns(tree: &JsTree, stmt: NodeId, name: &str, hidden: bool) -> Vec<(NodeId, bool, bool)> {
    let mut found = Vec::new();
    let mut stack = vec![(stmt, hidden, false)];
    while let Some((node, hidden, guarded)) = stack.pop() {
        let kind = tree.kind(node);
        if matches!(kind, Js::ReturnStatement { .. }) {
            found.push((node, hidden, guarded));
        }
        if kind.is_function() {
            continue;
        }
        let guarded = guarded || matches!(kind, Js::TryStatement { .. });
        let scoped = match kind {
            Js::WithStatement { body, .. } => *body,
            _ => None,
        };
        for (child, bound) in scoped_children(tree, node).into_iter().rev() {
            stack.push((child, hidden || bound.contains(name) || Some(child) == scoped, guarded));
        }
    }
    found
}

/// `_recover_returns`: remove the store that raises the flag ahead of each return of the code of
/// a run that raises it.
pub(crate) fn recover_returns(tree: &mut JsTree, stmts: &mut Vec<NodeId>, matched: &MachineMatch) -> RunReturns {
    let flag = matched.flag.as_ref();
    let name = flag.map(|f| f.base().to_string()).unwrap_or_default();
    let hidden = flag.is_some() && names_bound_for_the_switch(tree, matched).contains(&name);
    let mut returns = RunReturns::default();
    let mut raised = Vec::new();
    for &stmt in stmts.iter() {
        for (node, hidden_here, guarded) in own_returns(tree, stmt, &name, hidden) {
            let mut store = None;
            if !hidden_here {
                if let Some(siblings) = statements_around(tree, node, stmts) {
                    store = flag_store_ahead(tree, node, &siblings, flag);
                }
            }
            let Some(store) = store else {
                returns.plain = true;
                continue;
            };
            returns.intercepted = returns.intercepted || guarded;
            raised.push(store);
        }
    }
    for &store in &raised {
        tree.remove_from_parent(store);
    }
    stmts.retain(|statement| !raised.contains(statement));
    returns
}

/// `_statements_around`.
fn statements_around(tree: &JsTree, node: NodeId, stmts: &[NodeId]) -> Option<Vec<NodeId>> {
    if stmts.contains(&node) {
        return Some(stmts.to_vec());
    }
    match tree.parent(node).map(|p| tree.kind(p)) {
        Some(Js::BlockStatement { body, .. }) | Some(Js::SwitchCase { body, .. }) => Some(body.clone()),
        _ => None,
    }
}

/// `_flag_store_ahead`.
fn flag_store_ahead(tree: &JsTree, node: NodeId, siblings: &[NodeId], flag: Option<&Flag>) -> Option<NodeId> {
    let index = siblings.iter().position(|s| *s == node)?;
    for &statement in siblings[..index].iter().rev() {
        let Js::ExpressionStatement { expression, .. } = tree.kind(statement) else { return None };
        if raises_the_flag(tree, *expression, flag) {
            return Some(statement);
        }
    }
    None
}

/// `_names_bound_for_the_switch`.
fn names_bound_for_the_switch(tree: &JsTree, matched: &MachineMatch) -> Names {
    let statements: Vec<NodeId> = match tree.kind(matched.switch_stmt) {
        Js::SwitchStatement { cases, .. } => cases
            .iter()
            .filter_map(|&case| match tree.kind(case) {
                Js::SwitchCase { body, .. } => Some(body.clone()),
                _ => None,
            })
            .flatten()
            .collect(),
        _ => Vec::new(),
    };
    let mut names = function_bound_names(tree, matched.machine);
    names.extend(block_bound_names(tree, &statements));
    names
}

/// `_is_direct_scope_member`.
fn is_direct_scope_member(tree: &JsTree, node: NodeId, scope_param_name: &str) -> bool {
    let Js::MemberExpression { object, property, computed, .. } = tree.kind(node) else { return false };
    match object.map(|o| tree.kind(o)) {
        Some(Js::Identifier { name, .. }) if name == scope_param_name => {}
        _ => return false,
    }
    if *computed {
        return matches!(property.map(|p| tree.kind(p)), Some(Js::StringLiteral { .. }));
    }
    true
}

/// `_deepest_property_name`.
pub(crate) fn deepest_property_name(tree: &JsTree, node: NodeId) -> Option<String> {
    match tree.kind(node) {
        Js::Identifier { name, .. } => Some(name.clone()),
        Js::MemberExpression { property: Some(property), .. } => match tree.kind(*property) {
            Js::Identifier { name, .. } => Some(name.clone()),
            Js::StringLiteral { value, .. } => value.clone(),
            _ => None,
        },
        _ => None,
    }
}

/// `_is_bare_redirect_assignment`.
fn is_bare_redirect_assignment(tree: &JsTree, expr: NodeId, redirect_var: &str) -> bool {
    match tree.kind(expr) {
        Js::AssignmentExpression { left: Some(left), operator, right: Some(right) } => {
            operator == "="
                && matches!(tree.kind(*left), Js::Identifier { name, .. } if name == redirect_var)
                && matches!(tree.kind(*right), Js::Identifier { .. })
        }
        _ => false,
    }
}

/// `_filter_redirect_var_assignments`.
pub(crate) fn filter_redirect_var_assignments(tree: &mut JsTree, stmts: Vec<NodeId>, matched: &MachineMatch) -> Vec<NodeId> {
    if !matched.qualifies_namespaces() {
        return stmts;
    }
    let redirect_var = matched.with_redirect_var.clone().expect("a qualifying match has a redirect variable");
    rewrite_comma_parts(tree, stmts, &mut |tree, part| if is_bare_redirect_assignment(tree, part, &redirect_var) { None } else { Some(part) })
}

/// `_rewrite_comma_parts`.
pub(crate) fn rewrite_comma_parts(tree: &mut JsTree, stmts: Vec<NodeId>, rewrite: &mut dyn FnMut(&mut JsTree, NodeId) -> Option<NodeId>) -> Vec<NodeId> {
    let mut result = Vec::new();
    for stmt in stmts {
        let Js::ExpressionStatement { expression: Some(expr), .. } = tree.kind(stmt) else {
            result.push(stmt);
            continue;
        };
        let expr = *expr;
        let parts = match tree.kind(expr) {
            Js::SequenceExpression { expressions } => expressions.clone(),
            _ => vec![expr],
        };
        let mut remaining = Vec::new();
        for &part in &parts {
            if let Some(kept) = rewrite(tree, part) {
                remaining.push(kept);
            }
        }
        if remaining == parts {
            result.push(stmt);
        } else if remaining.len() == 1 {
            result.push(tree.add(Js::ExpressionStatement { expression: Some(remaining[0]), directive: false }));
        } else if !remaining.is_empty() {
            let sequence = tree.add(Js::SequenceExpression { expressions: remaining });
            result.push(tree.add(Js::ExpressionStatement { expression: Some(sequence), directive: false }));
        }
    }
    result
}

/// `_collect_scope_props`.
pub(crate) fn collect_scope_props(tree: &JsTree, stmts: &[NodeId], matched: &mut MachineMatch) {
    let Some(scope) = matched.scope_param_name.clone() else { return };
    for &stmt in stmts {
        for (_, name) in scope_members(tree, stmt, &scope) {
            matched.scope_prop_names.insert(name);
        }
    }
}

/// `_declared_names_in_stmts`.
pub(crate) fn declared_names_in_stmts(tree: &JsTree, stmts: &[NodeId]) -> Names {
    let mut names = block_bound_names(tree, stmts);
    names.extend(hoisted_names(tree, stmts, None));
    names
}
