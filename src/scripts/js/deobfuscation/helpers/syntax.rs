//! The questions `helpers.py` answers from the tree alone, and its edits of statement lists:
//! literal shapes, names, statement bodies, the landing of a value, receiver-bound `this`, the
//! shape of a self-disabling wrapper.

use std::collections::HashSet;
use std::rc::Rc;

use super::framed;
use super::values::{denotes_nan, make_undefined_expression};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::completion::definitely_answers_the_completion;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::intrinsics::ESCAPE_WATCHED_ROOTS;
use crate::scripts::js::analysis::model::{
    declares_without_storing, enclosing_operator, is_binding_site, is_use_position, pattern_identifiers, reference_role, walk_receiver_scope,
    BindingId, Role, SemanticModel,
};
use crate::scripts::js::keys::{installers_read, key_text};
use crate::scripts::js::lexer::is_identifier_name;
use crate::scripts::js::model::{strip_parens, wraps_return, Js, JsTree, VarKind, ACCESSOR_INSTALL_METHODS};
use crate::scripts::js::strict::{directive_prologue, is_prologue_host, statement_list};
use crate::scripts::js::token::{is_keyword_word, FUTURE_RESERVED};

/// `JS_RESERVED`: the keywords, the future reserved words and `undefined`.
pub fn is_js_reserved(name: &str) -> bool {
    is_keyword_word(name) || FUTURE_RESERVED.contains(&name) || name == "undefined"
}

/// `UNDECLARABLE_NAMES`.
pub const UNDECLARABLE_NAMES: &[&str] = &["arguments", "eval", "NaN", "Infinity"];

/// `is_undeclarable`: one of `UNDECLARABLE_NAMES`.
pub fn is_undeclarable(name: &str) -> bool {
    UNDECLARABLE_NAMES.contains(&name)
}

/// `_CODE_HOLDERS`: the functions and the classes.
pub fn is_code_holder(kind: &Js) -> bool {
    kind.is_function() || kind.is_class()
}

/// `is_literal`.
pub fn is_literal(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::StringLiteral { terminated, .. } => return *terminated,
        Js::NumericLiteral { .. } | Js::BooleanLiteral { .. } | Js::NullLiteral {} => return true,
        Js::UnaryExpression { operator, operand, .. } => {
            let operand = operand.map(|o| tree.kind(o));
            if operator == "void"
                && operand.is_some_and(|k| matches!(k, Js::NumericLiteral { .. } | Js::StringLiteral { .. } | Js::BooleanLiteral { .. } | Js::NullLiteral {}))
            {
                return true;
            }
            if operator == "-" && matches!(operand, Some(Js::NumericLiteral { .. })) {
                return true;
            }
        }
        _ => {}
    }
    denotes_nan(tree, node)
}

/// `is_while_true`.
pub fn is_while_true(tree: &JsTree, node: NodeId) -> bool {
    let Js::WhileStatement { test, .. } = tree.kind(node) else { return false };
    let Some(test) = *test else { return false };
    match tree.kind(test) {
        Js::BooleanLiteral { value: true } => true,
        Js::UnaryExpression { operator, operand, .. } if operator == "!" => match operand.map(|o| tree.kind(o)) {
            Some(Js::NumericLiteral { value, .. }) => *value == 0.0,
            Some(Js::UnaryExpression { operator, .. }) => operator == "!",
            _ => false,
        },
        _ => false,
    }
}

/// `is_valid_identifier`.
pub fn is_valid_identifier(name: &str) -> bool {
    is_identifier_name(name) && !is_js_reserved(name) && !is_undeclarable(name)
}

/// `fresh_name`.
pub fn fresh_name(base: &str, taken: &mut dyn FnMut(&str) -> bool) -> String {
    let mut candidate = base.to_string();
    let mut suffix = 0;
    while taken(&candidate) {
        suffix += 1;
        candidate = format!("{}_{}", base, suffix);
    }
    candidate
}

/// `is_valid_property_key`: `SIMPLE_IDENTIFIER.match`, whose `$` also matches before a newline
/// that ends the text.
pub fn is_valid_property_key(name: &str) -> bool {
    let name = name.strip_suffix('\n').unwrap_or(name);
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$'),
        _ => false,
    }
}

/// `is_simple_expression`.
pub fn is_simple_expression(tree: &JsTree, node: NodeId) -> bool {
    if is_literal(tree, node) || matches!(tree.kind(node), Js::Identifier { .. }) {
        return true;
    }
    if let Js::UnaryExpression { operand: Some(operand), .. } = tree.kind(node) {
        return is_literal(tree, *operand);
    }
    false
}

/// `is_reference`.
pub fn is_reference(tree: &JsTree, node: NodeId) -> bool {
    !is_binding_site(tree, node) && is_use_position(tree, node)
}

// ------------------------------------------------------------------------------------------------
// Statement bodies
// ------------------------------------------------------------------------------------------------

/// `body_completes_empty`.
pub fn body_completes_empty(tree: &JsTree, statements: &[NodeId]) -> bool {
    !statements.iter().any(|s| definitely_answers_the_completion(tree, *s))
}

/// `body_returns_undefined`.
pub fn body_returns_undefined(tree: &JsTree, statements: &[NodeId]) -> bool {
    !matches!(statements.last().map(|s| tree.kind(*s)), Some(Js::ReturnStatement { argument: Some(_) }))
}

fn undefined_statement(tree: &mut JsTree) -> NodeId {
    let expression = make_undefined_expression(tree);
    tree.add(Js::ExpressionStatement { expression: Some(expression), directive: false })
}

/// `preserve_script_end_value`.
pub fn preserve_script_end_value(tree: &mut JsTree, statements: Vec<NodeId>, returns_undefined: bool, reaches_completion: bool) -> Vec<NodeId> {
    if !(reaches_completion && returns_undefined) {
        return statements;
    }
    let mut statements = statements;
    statements.push(undefined_statement(tree));
    statements
}

/// `seed_script_end_value`.
pub fn seed_script_end_value(tree: &mut JsTree, statements: Vec<NodeId>, reaches_completion: bool) -> Vec<NodeId> {
    if !(reaches_completion && body_completes_empty(tree, &statements)) {
        return statements;
    }
    let mut out = vec![undefined_statement(tree)];
    out.extend(statements);
    out
}

/// `var_declaration`.
pub fn var_declaration(tree: &mut JsTree, names: &[String]) -> NodeId {
    let declarations = names
        .iter()
        .map(|name| {
            let id = tree.add(Js::identifier(name.clone()));
            tree.add(Js::VariableDeclarator { id: Some(id), init: None })
        })
        .collect();
    tree.add(Js::VariableDeclaration { declarations, kind: VarKind::Var })
}

/// `insert_after_prologue`.
pub fn insert_after_prologue(tree: &mut JsTree, host: NodeId, statements: Vec<NodeId>) {
    let Some(body) = statement_list(tree, Some(host)) else { return };
    let index = if is_prologue_host(tree, Some(host)) { directive_prologue(tree, Some(host)).len() } else { 0 };
    let mut new_body = body[..index].to_vec();
    new_body.extend(statements);
    new_body.extend_from_slice(&body[index..]);
    tree.set_body(host, new_body);
}

/// `get_body`.
pub fn get_body(tree: &JsTree, node: NodeId) -> Option<Vec<NodeId>> {
    match tree.kind(node) {
        Js::Script { body, .. } | Js::BlockStatement { body, .. } => Some(body.clone()),
        _ => None,
    }
}

/// `remove_statement`.
pub fn remove_statement(tree: &mut JsTree, statement: NodeId) {
    if !tree.remove_from_parent(statement) {
        let empty = tree.add(Js::EmptyStatement {});
        tree.replace_in_parent(statement, empty);
    }
}

/// `remove_declarator`.
pub fn remove_declarator(tree: &mut JsTree, declarator: NodeId) {
    let var_decl = tree.parent(declarator);
    if let Some(var_decl) = var_decl {
        if let Js::VariableDeclaration { declarations, .. } = tree.kind(var_decl) {
            if declarations.len() == 1
                && tree.parent(var_decl).is_some_and(|p| matches!(tree.kind(p), Js::ForInStatement { .. } | Js::ForOfStatement { .. }))
            {
                return;
            }
        }
    }
    tree.remove_from_parent(declarator);
    let Some(var_decl) = var_decl else { return };
    match tree.kind(var_decl) {
        Js::VariableDeclaration { declarations, .. } if declarations.is_empty() => {}
        _ => return,
    }
    let holder = tree.parent(var_decl);
    if let Some(holder) = holder {
        if let Js::ForStatement { init, .. } = tree.kind(holder) {
            if *init == Some(var_decl) {
                tree.set_child(holder, "init", None);
                return;
            }
        }
    }
    remove_statement(tree, var_decl);
}

/// `sanitize_inlined_body`.
pub fn sanitize_inlined_body(tree: &mut JsTree, stmts: Vec<NodeId>) -> Option<Vec<NodeId>> {
    let Some(&last) = stmts.last() else { return Some(stmts) };
    let trailing = matches!(tree.kind(last), Js::ReturnStatement { .. }).then_some(last);
    let checked = if trailing.is_some() { &stmts[..stmts.len() - 1] } else { &stmts[..] };
    for stmt in checked {
        if walk_scope(tree, *stmt, false).into_iter().any(|n| matches!(tree.kind(n), Js::ReturnStatement { .. })) {
            return None;
        }
    }
    let Some(trailing) = trailing else { return Some(stmts) };
    let mut out = stmts[..stmts.len() - 1].to_vec();
    if let Js::ReturnStatement { argument: Some(argument) } = tree.kind(trailing) {
        let argument = *argument;
        out.push(tree.add(Js::ExpressionStatement { expression: Some(argument), directive: false }));
    }
    Some(out)
}

/// `extract_identifier_params`.
pub fn extract_identifier_params(tree: &JsTree, params: &[NodeId]) -> Option<Vec<String>> {
    params
        .iter()
        .map(|p| match tree.kind(*p) {
            Js::Identifier { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect()
}

// ------------------------------------------------------------------------------------------------
// Receivers and names
// ------------------------------------------------------------------------------------------------

/// `_NAMES_SPELLED`.
const NAMES_SPELLED: &str = "_names_spelled";

/// `collect_identifier_names`: kept on the node with the version of the code below it.
pub fn collect_identifier_names(tree: &mut JsTree, node: NodeId) -> Rc<HashSet<String>> {
    let version = tree.tree_version(node);
    if let Some(kept) = tree.stash(node, NAMES_SPELLED) {
        if let Some((at, names)) = kept.downcast_ref::<(u64, Rc<HashSet<String>>)>() {
            if *at == version {
                return names.clone();
            }
        }
    }
    let names: Rc<HashSet<String>> = Rc::new(
        tree.walk(node)
            .into_iter()
            .filter_map(|n| tree.kind(n).identifier_name().map(str::to_string))
            .collect(),
    );
    tree.set_stash(node, NAMES_SPELLED, Rc::new((version, names.clone())));
    names
}

/// `references_receiver_this`.
pub fn references_receiver_this(tree: &JsTree, root: NodeId) -> bool {
    walk_receiver_scope(tree, root).into_iter().any(|n| match tree.kind(n) {
        Js::ThisExpression {} => true,
        Js::Identifier { name, .. } => name == "super" && is_use_position(tree, n),
        _ => false,
    })
}

/// `receiver_this_expressions`.
pub fn receiver_this_expressions(tree: &JsTree, root: NodeId) -> Vec<NodeId> {
    walk_receiver_scope(tree, root).into_iter().filter(|n| matches!(tree.kind(*n), Js::ThisExpression {})).collect()
}

/// `rewrite_receiver_this_to_global`.
pub fn rewrite_receiver_this_to_global(tree: &mut JsTree, root: NodeId) -> Vec<NodeId> {
    let mut synthesized = Vec::new();
    for node in receiver_this_expressions(tree, root) {
        let replacement = tree.add(Js::identifier("globalThis"));
        tree.replace_in_parent(node, replacement);
        synthesized.push(replacement);
    }
    synthesized
}

// ------------------------------------------------------------------------------------------------
// Self-disabling wrappers
// ------------------------------------------------------------------------------------------------

/// `_is_expression_wrapper`.
fn is_expression_wrapper(tree: &JsTree, node: NodeId) -> bool {
    let Js::FunctionDeclaration { id: Some(id), params, body: Some(body), .. } = tree.kind(node) else { return false };
    if !params.is_empty() {
        return false;
    }
    let Js::BlockStatement { body: statements, .. } = tree.kind(*body) else { return false };
    if statements.len() != 1 {
        return false;
    }
    let Js::ExpressionStatement { expression: Some(expr), .. } = tree.kind(statements[0]) else { return false };
    let Js::AssignmentExpression { left, operator, right } = tree.kind(*expr) else { return false };
    if operator != "=" {
        return false;
    }
    let (Some(Js::Identifier { name: left_name, .. }), Some(Js::Identifier { name: own, .. })) = (left.map(|l| tree.kind(l)), Some(tree.kind(*id)))
    else {
        return false;
    };
    if left_name != own {
        return false;
    }
    let Some(rhs) = *right else { return false };
    let Js::FunctionExpression { params, body, .. } = tree.kind(rhs) else { return false };
    if wraps_return(tree, rhs) {
        return false;
    }
    if !params.is_empty() {
        return false;
    }
    if let Some(Js::BlockStatement { body, .. }) = body.map(|b| tree.kind(b)) {
        if !body.is_empty() {
            return false;
        }
    }
    true
}

/// `_stands_as_a_statement_of_a_function_or_the_script`.
fn stands_as_a_statement_of_a_function_or_the_script(tree: &JsTree, node: NodeId) -> bool {
    let parent = tree.parent(node);
    is_prologue_host(tree, parent) && !parent.is_some_and(|p| matches!(tree.kind(p), Js::StaticBlock { .. }))
}

/// `_the_calls_that_reach`.
fn the_calls_that_reach(tree: &JsTree, model: &SemanticModel, binding: BindingId, declaration: NodeId) -> Option<Vec<NodeId>> {
    let b = &model.arena[binding];
    let own_id = match tree.kind(declaration) {
        Js::FunctionDeclaration { id, .. } => *id,
        _ => None,
    };
    for &name in &b.declarations {
        if Some(name) != own_id && !declares_without_storing(tree, name) {
            return None;
        }
    }
    for &write in b.writes.iter().chain(b.indefinite_writes.iter()) {
        if !matches!(tree.kind(write), Js::Identifier { .. }) || !tree.is_descendant_of(write, declaration) {
            return None;
        }
    }
    if b.dynamic_refs.iter().any(|r| model.resolve(tree, *r).is_some()) {
        return None;
    }
    let mut calls = Vec::new();
    for &reference in b.reads.iter().chain(b.dynamic_refs.iter()) {
        if !matches!(tree.kind(reference), Js::Identifier { .. }) {
            return None;
        }
        let call = enclosing_operator(tree, reference)?;
        let Js::CallExpression { callee, .. } = tree.kind(call) else { return None };
        if strip_parens(tree, *callee) != Some(reference) {
            return None;
        }
        calls.push(call);
    }
    Some(calls)
}

/// `declares_a_self_disabling_wrapper`.
pub fn declares_a_self_disabling_wrapper(tree: &JsTree, node: NodeId) -> bool {
    stands_as_a_statement_of_a_function_or_the_script(tree, node) && has_the_code_of_a_self_disabling_wrapper(tree, node)
}

/// `has_the_code_of_a_self_disabling_wrapper`.
pub fn has_the_code_of_a_self_disabling_wrapper(tree: &JsTree, node: NodeId) -> bool {
    !wraps_return(tree, node) && is_expression_wrapper(tree, node)
}

/// `self_disabling_wrapper_calls`.
pub fn self_disabling_wrapper_calls(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<Vec<NodeId>> {
    if model.reached_from_outside(tree, binding) {
        return None;
    }
    for &declared in &model.arena[binding].declarations {
        let Some(declaration) = tree.parent(declared) else { continue };
        if let Js::FunctionDeclaration { id, .. } = tree.kind(declaration) {
            if *id == Some(declared) && declares_a_self_disabling_wrapper(tree, declaration) {
                // `... or None`: an empty list is no answer.
                return the_calls_that_reach(tree, model, binding, declaration).filter(|calls| !calls.is_empty());
            }
        }
    }
    None
}

// ------------------------------------------------------------------------------------------------
// Where a value lands
// ------------------------------------------------------------------------------------------------

/// `Landing`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Landing {
    Binding,
    Property,
    Member,
    Key,
    Install,
    Argument,
    Callee,
    Elsewhere,
}

impl Landing {
    pub fn name(self) -> &'static str {
        match self {
            Landing::Binding => "BINDING",
            Landing::Property => "PROPERTY",
            Landing::Member => "MEMBER",
            Landing::Key => "KEY",
            Landing::Install => "INSTALL",
            Landing::Argument => "ARGUMENT",
            Landing::Callee => "CALLEE",
            Landing::Elsewhere => "ELSEWHERE",
        }
    }
}

/// `value_landing`.
pub fn value_landing(tree: &JsTree, node: NodeId, root: Option<NodeId>) -> Option<Landing> {
    let mut cursor = node;
    while Some(cursor) != root {
        let Some(parent) = tree.parent(cursor) else { break };
        match tree.kind(parent) {
            Js::MemberExpression { object, computed, .. } => {
                if *object == Some(cursor) {
                    return Some(Landing::Member);
                }
                return Some(if *computed { Landing::Key } else { Landing::Elsewhere });
            }
            Js::CallExpression { .. } | Js::NewExpression { .. } => return Some(call_landing(tree, parent, cursor)),
            Js::BinaryExpression { operator, right, .. } if operator == "in" => {
                return Some(if *right == Some(cursor) { Landing::Argument } else { Landing::Elsewhere });
            }
            Js::ForInStatement { right, .. } => {
                return Some(if *right == Some(cursor) { Landing::Argument } else { Landing::Elsewhere });
            }
            Js::SpreadElement { .. } if tree.parent(parent).is_some_and(|g| matches!(tree.kind(g), Js::ObjectExpression { .. })) => {
                return Some(Landing::Argument);
            }
            Js::VariableDeclarator { init, .. } => {
                return Some(if *init == Some(cursor) { Landing::Binding } else { Landing::Elsewhere });
            }
            Js::AssignmentExpression { left, right, .. } => {
                if *right != Some(cursor) {
                    return Some(Landing::Elsewhere);
                }
                if matches!(strip_parens(tree, *left).map(|l| tree.kind(l)), Some(Js::MemberExpression { .. })) {
                    return Some(Landing::Property);
                }
                return Some(Landing::Binding);
            }
            Js::ConditionalExpression { test, .. } => {
                if *test == Some(cursor) {
                    return Some(Landing::Elsewhere);
                }
            }
            Js::SequenceExpression { expressions } => {
                if expressions.last() != Some(&cursor) {
                    return Some(Landing::Elsewhere);
                }
            }
            Js::ParenthesizedExpression { .. } | Js::LogicalExpression { .. } | Js::SpreadElement { .. } => {}
            _ => return Some(Landing::Elsewhere),
        }
        cursor = parent;
    }
    if Some(cursor) == root {
        None
    } else {
        Some(Landing::Elsewhere)
    }
}

/// `_call_landing`.
fn call_landing(tree: &JsTree, call: NodeId, part: NodeId) -> Landing {
    let (arguments, is_call) = match tree.kind(call) {
        Js::CallExpression { arguments, .. } => (arguments.clone(), true),
        Js::NewExpression { arguments, .. } => (arguments.clone(), false),
        _ => return Landing::Elsewhere,
    };
    if arguments.iter().all(|a| *a != part) {
        return Landing::Callee;
    }
    if !is_call {
        return Landing::Argument;
    }
    let landings: Vec<Landing> =
        installers_read(tree, call).into_iter().map(|(callee, receiver)| installer_landing(tree, callee, receiver, &arguments, part)).collect();
    for landing in [Landing::Install, Landing::Key] {
        if landings.contains(&landing) {
            return landing;
        }
    }
    Landing::Argument
}

/// `_installer_landing`.
fn installer_landing(tree: &JsTree, callee: NodeId, receiver: bool, arguments: &[NodeId], part: NodeId) -> Landing {
    let method = key_text(tree, callee);
    let Some(method) = method.filter(|m| ACCESSOR_INSTALL_METHODS.contains(&m.as_str())) else { return Landing::Argument };
    if method.starts_with("__define") {
        return if arguments[0] == part && receiver { Landing::Key } else { Landing::Argument };
    }
    if arguments[0] == part {
        return Landing::Install;
    }
    if method == "defineProperty" && arguments.len() > 1 && arguments[1] == part {
        return Landing::Key;
    }
    Landing::Argument
}

/// `declares_a_watched_name`.
pub fn declares_a_watched_name(tree: &JsTree, roots: &[NodeId]) -> bool {
    for &root in roots {
        for node in tree.walk(root) {
            if let Js::Identifier { name, .. } = tree.kind(node) {
                if ESCAPE_WATCHED_ROOTS.contains(name.as_str()) && is_use_position(tree, node) && reference_role(tree, node) != Role::Read {
                    return true;
                }
            } else if declared_identifiers(tree, node)
                .into_iter()
                .any(|n| tree.kind(n).identifier_name().is_some_and(|name| ESCAPE_WATCHED_ROOTS.contains(name)))
            {
                return true;
            }
        }
    }
    false
}

/// `_declared_identifiers`.
fn declared_identifiers(tree: &JsTree, node: NodeId) -> Vec<NodeId> {
    match tree.kind(node) {
        Js::VariableDeclarator { id, .. } => pattern_identifiers(tree, *id),
        kind if kind.is_function() => {
            let mut out = Vec::new();
            match kind {
                Js::FunctionDeclaration { id: Some(id), .. } | Js::FunctionExpression { id: Some(id), .. } => out.push(*id),
                _ => {}
            }
            for param in kind.function_params().unwrap_or(&[]).to_vec() {
                out.extend(pattern_identifiers(tree, Some(param)));
            }
            out
        }
        Js::ClassDeclaration { id, .. } | Js::ClassExpression { id, .. } => id.iter().copied().collect(),
        Js::CatchClause { param, .. } => pattern_identifiers(tree, *param),
        _ => Vec::new(),
    }
}

/// `outermost_first`: a stable sort by depth.
pub fn outermost_first(tree: &JsTree, nodes: Vec<NodeId>) -> Vec<NodeId> {
    let depth = |node: NodeId| {
        let mut count = 0;
        let mut cursor = tree.parent(node);
        while let Some(c) = cursor {
            count += 1;
            cursor = tree.parent(c);
        }
        count
    };
    let mut keyed: Vec<(usize, NodeId)> = nodes.into_iter().map(|n| (depth(n), n)).collect();
    keyed.sort_by_key(|(d, _)| *d);
    keyed.into_iter().map(|(_, n)| n).collect()
}

/// `scope_decided_at`.
pub fn scope_decided_at(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let kind = tree.kind(node);
    if matches!(kind, Js::Script { .. }) {
        return Some(node);
    }
    if kind.is_function() {
        let body = kind.function_body()?;
        if matches!(tree.kind(body), Js::BlockStatement { .. }) {
            return Some(body);
        }
    }
    None
}

/// `is_closed_expression`.
pub fn is_closed_expression(tree: &mut JsTree, node: NodeId, allowed_names: &HashSet<String>) -> bool {
    framed(tree, 1, false, |tree| closed(tree, node, allowed_names))
}

fn closed(tree: &mut JsTree, node: NodeId, allowed_names: &HashSet<String>) -> bool {
    let children = tree.children(node);
    if children.is_empty() {
        if let Js::Identifier { name, .. } = tree.kind(node) {
            return allowed_names.contains(name);
        }
        return is_simple_expression(tree, node);
    }
    for child in children {
        // `all(...)`: the generator and the nested call are two frames.
        if !framed(tree, 2, false, |tree| closed(tree, child, allowed_names)) {
            return false;
        }
    }
    true
}
