//! Where strict mode comes from, and what it forbids: a port of
//! `refinery.lib.scripts.js.strict`.
//!
//! The Directive Prologue vocabulary (`is_prologue_host`, `directive_prologue`,
//! `declares_use_strict`, `strict_mode_at`, ...) and the early errors
//! ([`collect_strict_violations`]).

use std::collections::HashSet;

use super::lexer::has_legacy_numeric_escape;
use super::model::{
    code_context_within, file_ended_inside, names_a_property, strip_parens, string_body, AwaitReading, CodeContext, Js, JsTree, MethodKind,
    PropertyKind, VarKind, SCRIPT_CONTEXT,
};
use crate::scripts::base::NodeId;

/// `StrictViolation`: one early error.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StrictViolation {
    pub offset: i64,
    pub rule: &'static str,
    pub name: String,
}

impl StrictViolation {
    fn new(offset: i64, rule: &'static str) -> StrictViolation {
        StrictViolation { offset, rule, name: String::new() }
    }

    fn named(offset: i64, rule: &'static str, name: &str) -> StrictViolation {
        StrictViolation { offset, rule, name: name.to_string() }
    }
}

/// `is_use_strict`: whether a string literal spells the Use Strict Directive.
pub fn is_use_strict(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::StringLiteral { raw, terminated, .. } => *terminated && string_body(raw, true) == "use strict",
        _ => false,
    }
}

/// `spelling_states`: whether a literal body is the Use Strict Directive, and whether it carries
/// an escape strict code rejects.
pub fn spelling_states(body: &str) -> (bool, bool) {
    (body == "use strict", has_legacy_numeric_escape(body))
}

/// `statement_list`.
pub fn statement_list(tree: &JsTree, node: Option<NodeId>) -> Option<Vec<NodeId>> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::Script { body, .. }) | Some(Js::BlockStatement { body, .. }) | Some(Js::StaticBlock { body, .. }) => Some(body.clone()),
        _ => None,
    }
}

/// `is_prologue_host`.
pub fn is_prologue_host(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(node) = node else { return false };
    match tree.kind(node) {
        Js::Script { .. } | Js::StaticBlock { .. } => true,
        Js::BlockStatement { .. } => match tree.parent(node) {
            Some(owner) => tree.kind(owner).is_function() && tree.kind(owner).function_body() == Some(node),
            None => false,
        },
        _ => false,
    }
}

/// `directive_prologue`.
pub fn directive_prologue(tree: &JsTree, host: Option<NodeId>) -> Vec<NodeId> {
    leading_string_statements(tree, &statement_list(tree, host).unwrap_or_default())
}

/// `is_bare_string_statement`.
pub fn is_bare_string_statement(tree: &JsTree, statement: NodeId) -> bool {
    match tree.kind(statement) {
        Js::ExpressionStatement { expression: Some(e), .. } => matches!(tree.kind(*e), Js::StringLiteral { .. }),
        _ => false,
    }
}

/// `leading_string_statements`.
pub fn leading_string_statements(tree: &JsTree, statements: &[NodeId]) -> Vec<NodeId> {
    statements.iter().copied().take_while(|s| is_bare_string_statement(tree, *s)).collect()
}

/// `declares_use_strict`.
pub fn declares_use_strict(tree: &JsTree, host: Option<NodeId>) -> bool {
    directive_prologue(tree, host).into_iter().any(|s| is_use_strict_directive(tree, s))
}

/// `mark_directives`: marks every statement of every Directive Prologue in `body` as written
/// where a directive stands. A raw write, as the parser makes it.
pub fn mark_directives(tree: &mut JsTree, body: &[NodeId]) {
    let mut marked = leading_string_statements(tree, body);
    for statement in body {
        for node in tree.walk(*statement) {
            if is_prologue_host(tree, Some(node)) {
                marked.extend(directive_prologue(tree, Some(node)));
            }
        }
    }
    for statement in marked {
        if let Js::ExpressionStatement { directive, .. } = tree.kind_mut(statement) {
            *directive = true;
        }
    }
}

/// `names_module_syntax`.
pub fn names_module_syntax(tree: &JsTree, root: NodeId) -> bool {
    tree.walk(root).into_iter().any(|node| match tree.kind(node) {
        Js::ImportDeclaration { .. } | Js::ExportAllDeclaration { .. } | Js::ExportDefaultDeclaration { .. } | Js::ExportNamedDeclaration { .. } => true,
        Js::MetaProperty { meta, property } => meta == "import" && property == "meta",
        _ => false,
    })
}

/// `is_use_strict_directive`.
pub fn is_use_strict_directive(tree: &JsTree, statement: NodeId) -> bool {
    let Js::ExpressionStatement { expression, directive } = tree.kind(statement) else { return false };
    if !directive {
        return false;
    }
    match expression {
        Some(e) if is_use_strict(tree, *e) => {}
        _ => return false,
    }
    let host = tree.parent(statement);
    if !is_prologue_host(tree, host) {
        return false;
    }
    directive_prologue(tree, host).contains(&statement)
}

/// `keeping_directives`.
pub fn keeping_directives(tree: &JsTree, host: NodeId, replacement: Vec<NodeId>) -> Vec<NodeId> {
    if !is_prologue_host(tree, Some(host)) || opens_with_use_strict(tree, &replacement) {
        return replacement;
    }
    let carried = directive_prologue(tree, Some(host)).into_iter().find(|s| is_use_strict_directive(tree, *s));
    let Some(carried) = carried else { return replacement };
    let mut out = vec![carried];
    out.extend(replacement.into_iter().filter(|kept| *kept != carried));
    out
}

fn opens_with_use_strict(tree: &JsTree, statements: &[NodeId]) -> bool {
    leading_string_statements(tree, statements).into_iter().any(|s| match tree.kind(s) {
        Js::ExpressionStatement { expression: Some(e), directive: true } => is_use_strict(tree, *e),
        _ => false,
    })
}

/// `promoted_use_strict`.
pub fn promoted_use_strict(tree: &JsTree, statements: &[NodeId]) -> Vec<NodeId> {
    let mut promoted = Vec::new();
    for statement in leading_string_statements(tree, statements) {
        let Js::ExpressionStatement { expression, directive } = tree.kind(statement) else { continue };
        match expression {
            Some(e) if is_use_strict(tree, *e) => {}
            _ => continue,
        }
        if *directive {
            return Vec::new();
        }
        promoted.push(statement);
    }
    promoted
}

/// `prologue_end`.
pub fn prologue_end(tree: &JsTree, host: NodeId) -> Option<NodeId> {
    let body = statement_list(tree, Some(host)).unwrap_or_default();
    let index = directive_prologue(tree, Some(host)).len();
    body.get(index).copied()
}

/// `joins_directive_prologue`.
pub fn joins_directive_prologue(tree: &JsTree, statement: NodeId) -> bool {
    let host = tree.parent(statement);
    let Some(body) = statement_list(tree, host) else { return false };
    if !is_prologue_host(tree, host) {
        return false;
    }
    let index = directive_prologue(tree, host).len();
    index < body.len() && body[index] == statement
}

/// `strict_mode_at`.
pub fn strict_mode_at(tree: &JsTree, node: NodeId) -> bool {
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        let kind = tree.kind(c);
        if let Js::Script { module: true, .. } = kind {
            return true;
        }
        if kind.is_class() {
            return true;
        }
        if is_prologue_host(tree, Some(c)) && declares_use_strict(tree, Some(c)) {
            return true;
        }
        if kind.is_function() && declares_use_strict(tree, kind.function_body()) {
            return true;
        }
        cursor = tree.parent(c);
    }
    false
}

/// `has_simple_parameters`.
pub fn has_simple_parameters(tree: &JsTree, func: NodeId) -> bool {
    tree.kind(func).function_params().unwrap_or(&[]).iter().all(|p| matches!(tree.kind(*p), Js::Identifier { .. }))
}

/// `has_parameter_expressions`.
pub fn has_parameter_expressions(tree: &JsTree, func: NodeId) -> bool {
    tree.kind(func).function_params().unwrap_or(&[]).iter().any(|p| contains_expression(tree, Some(*p)))
}

fn contains_expression(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(node) = node else { return false };
    match tree.kind(node) {
        Js::Identifier { .. } => false,
        Js::AssignmentPattern { .. } => true,
        Js::RestElement { argument } => contains_expression(tree, *argument),
        Js::ArrayPattern { elements, .. } => elements.iter().any(|e| contains_expression(tree, *e)),
        Js::ObjectPattern { properties, .. } => properties.iter().any(|p| match tree.kind(*p) {
            Js::RestElement { argument } => contains_expression(tree, *argument),
            Js::Property { computed, value, .. } => *computed || contains_expression(tree, *value),
            _ => false,
        }),
        _ => true,
    }
}

/// `ParameterGrammar`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParameterGrammar {
    Formal,
    Unique,
    Getter,
    Setter,
}

/// `parameter_grammar`.
pub fn parameter_grammar(tree: &JsTree, func: NodeId) -> ParameterGrammar {
    if let Js::ArrowFunctionExpression { .. } = tree.kind(func) {
        return ParameterGrammar::Unique;
    }
    match tree.parent(func).map(|p| tree.kind(p)) {
        Some(Js::Property { value, method: true, kind, .. }) if *value == Some(func) => match kind {
            PropertyKind::Get => ParameterGrammar::Getter,
            PropertyKind::Set => ParameterGrammar::Setter,
            PropertyKind::Init => ParameterGrammar::Unique,
        },
        Some(Js::MethodDefinition { value, kind, .. }) if *value == Some(func) => match kind {
            MethodKind::Get => ParameterGrammar::Getter,
            MethodKind::Set => ParameterGrammar::Setter,
            _ => ParameterGrammar::Unique,
        },
        _ => ParameterGrammar::Formal,
    }
}

const STRICT_RESERVED: &[&str] = &["implements", "interface", "let", "package", "private", "protected", "public", "static", "yield"];

fn is_eval_or_arguments(name: &str) -> bool {
    name == "eval" || name == "arguments"
}

fn child_strictness(tree: &JsTree, node: NodeId, strict: bool) -> bool {
    let kind = tree.kind(node);
    if let Js::Script { module, .. } = kind {
        return strict || *module || declares_use_strict(tree, Some(node));
    }
    if kind.is_class() {
        return true;
    }
    if !kind.is_function() {
        return strict;
    }
    match kind.function_body() {
        Some(body) if matches!(tree.kind(body), Js::BlockStatement { .. }) => strict || declares_use_strict(tree, Some(body)),
        _ => strict,
    }
}

fn check_kind_reserved(tree: &JsTree, node: NodeId, context: CodeContext, out: &mut Vec<StrictViolation>) {
    let Js::Identifier { name, .. } = tree.kind(node) else { return };
    let reserved = match name.as_str() {
        "await" => context.await_reading != AwaitReading::Name,
        "yield" => context.yield_is_operator,
        _ => return,
    };
    if reserved && !names_a_property(tree, node) {
        out.push(StrictViolation::named(tree.offset(node), "reserved-by-function-kind", name));
    }
}

fn record_nested_function(tree: &JsTree, stmt: Option<NodeId>, out: &mut Vec<StrictViolation>) {
    if let Some(stmt) = stmt {
        if let Js::FunctionDeclaration { .. } = tree.kind(stmt) {
            out.push(StrictViolation::new(tree.offset(stmt), "function-in-statement"));
        }
    }
}

fn check_node(tree: &JsTree, node: NodeId, strict: bool, out: &mut Vec<StrictViolation>) {
    if !strict {
        return;
    }
    let offset = tree.offset(node);
    match tree.kind(node) {
        Js::NumericLiteral { raw, .. } => {
            let b: Vec<char> = raw.chars().take(2).collect();
            if b.len() >= 2 && b[0] == '0' && b[1].is_ascii_digit() {
                out.push(StrictViolation::new(offset, "octal-literal"));
            }
        }
        Js::StringLiteral { raw, terminated, .. } => {
            if has_legacy_numeric_escape(&string_body(raw, *terminated)) {
                out.push(StrictViolation::new(offset, "octal-escape"));
            }
        }
        Js::WithStatement { .. } => out.push(StrictViolation::new(offset, "with-statement")),
        Js::UnaryExpression { operator, operand, .. } => {
            if operator == "delete" {
                if let Some(target) = strip_parens(tree, *operand) {
                    if let Js::Identifier { name, .. } = tree.kind(target) {
                        if name != "super" {
                            out.push(StrictViolation::new(offset, "delete-of-reference"));
                        }
                    }
                }
            }
        }
        Js::IfStatement { consequent, alternate, .. } => {
            record_nested_function(tree, *consequent, out);
            record_nested_function(tree, *alternate, out);
        }
        Js::LabeledStatement { body, .. } => record_nested_function(tree, *body, out),
        Js::ForInStatement { left: Some(left), .. } => {
            if let Js::VariableDeclaration { declarations, kind: VarKind::Var } = tree.kind(*left) {
                if declarations.len() == 1 {
                    if let Js::VariableDeclarator { init: Some(_), .. } = tree.kind(declarations[0]) {
                        out.push(StrictViolation::new(tree.offset(*left), "for-in-var-init"));
                    }
                }
            }
        }
        _ => {}
    }
}

/// `_target_identifiers`: every identifier bound by a binding or assignment target.
pub fn target_identifiers(tree: &JsTree, target: Option<NodeId>) -> Vec<NodeId> {
    let mut result = Vec::new();
    let mut stack = vec![target];
    while let Some(node) = stack.pop() {
        let Some(node) = node else { continue };
        match tree.kind(node) {
            Js::Identifier { .. } => result.push(node),
            Js::ArrayPattern { elements, .. } => stack.extend(elements.iter().copied()),
            Js::ObjectPattern { properties, .. } => {
                for prop in properties {
                    match tree.kind(*prop) {
                        Js::Property { value, .. } => stack.push(*value),
                        Js::RestElement { argument } => stack.push(*argument),
                        _ => {}
                    }
                }
            }
            Js::AssignmentPattern { left, .. } => stack.push(*left),
            Js::RestElement { argument } => stack.push(*argument),
            _ => {}
        }
    }
    result
}

fn flag_name(tree: &JsTree, ident: NodeId, strict: bool, module: bool, out: &mut Vec<StrictViolation>) {
    let name = tree.kind(ident).identifier_name().unwrap_or("");
    let offset = tree.offset(ident);
    if strict && is_eval_or_arguments(name) {
        out.push(StrictViolation::named(offset, "eval-arguments-target", name));
    } else if strict && STRICT_RESERVED.contains(&name) {
        out.push(StrictViolation::named(offset, "reserved-word", name));
    } else if module && name == "await" {
        out.push(StrictViolation::named(offset, "await-in-module", name));
    }
}

fn flag_bound(tree: &JsTree, target: Option<NodeId>, strict: bool, module: bool, out: &mut Vec<StrictViolation>, handled: &mut HashSet<NodeId>) {
    for ident in target_identifiers(tree, target) {
        handled.insert(ident);
        flag_name(tree, ident, strict, module, out);
    }
}

fn suspend_operator_in_parameters(tree: &JsTree, func: NodeId) -> Option<NodeId> {
    let mut stack: Vec<NodeId> = tree.kind(func).function_params().unwrap_or(&[]).iter().rev().copied().collect();
    while let Some(node) = stack.pop() {
        let kind = tree.kind(node);
        if matches!(kind, Js::YieldExpression { .. } | Js::AwaitExpression { .. }) {
            return Some(node);
        }
        if kind.is_function() {
            continue;
        }
        let mut children = tree.children(node);
        children.reverse();
        stack.extend(children);
    }
    None
}

fn check_function(tree: &JsTree, func: NodeId, strict: bool, module: bool, out: &mut Vec<StrictViolation>, handled: &mut HashSet<NodeId>) {
    let grammar = parameter_grammar(tree, func);
    let simple = has_simple_parameters(tree, func);
    if let Some(suspend) = suspend_operator_in_parameters(tree, func) {
        out.push(StrictViolation::new(tree.offset(suspend), "suspend-in-parameters"));
    }
    let offset = tree.offset(func);
    if !simple && declares_use_strict(tree, tree.kind(func).function_body()) {
        out.push(StrictViolation::new(offset, "use-strict-with-non-simple-parameters"));
    }
    let params: Vec<NodeId> = tree.kind(func).function_params().unwrap_or(&[]).to_vec();
    if grammar == ParameterGrammar::Getter && !params.is_empty() {
        out.push(StrictViolation::new(offset, "accessor-arity"));
    }
    if grammar == ParameterGrammar::Setter && (params.len() != 1 || matches!(tree.kind(params[0]), Js::RestElement { .. })) {
        out.push(StrictViolation::new(offset, "accessor-arity"));
    }
    let repeats_are_errors = strict || !simple || grammar != ParameterGrammar::Formal;
    let mut seen: HashSet<String> = HashSet::new();
    for param in params {
        for ident in target_identifiers(tree, Some(param)) {
            handled.insert(ident);
            flag_name(tree, ident, strict, module, out);
            let name = tree.kind(ident).identifier_name().unwrap_or("").to_string();
            if !seen.contains(&name) {
                seen.insert(name);
            } else if repeats_are_errors {
                out.push(StrictViolation::named(tree.offset(ident), "duplicate-parameter", &name));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_names(
    tree: &JsTree,
    node: NodeId,
    cur_strict: bool,
    child_strict: bool,
    module: bool,
    context: CodeContext,
    out: &mut Vec<StrictViolation>,
    handled: &mut HashSet<NodeId>,
) {
    match tree.kind(node) {
        Js::FunctionDeclaration { id, .. } | Js::FunctionExpression { id, .. } => {
            let id = *id;
            check_function(tree, node, child_strict, module, out, handled);
            flag_bound(tree, id, child_strict, module, out, handled);
        }
        Js::ArrowFunctionExpression { .. } => check_function(tree, node, child_strict, module, out, handled),
        Js::ClassDeclaration { id, .. } | Js::ClassExpression { id, .. } => flag_bound(tree, *id, child_strict, module, out, handled),
        Js::VariableDeclarator { id, .. } => flag_bound(tree, *id, cur_strict, module, out, handled),
        Js::CatchClause { param, .. } => flag_bound(tree, *param, cur_strict, module, out, handled),
        Js::ImportSpecifier { local, .. } | Js::ImportDefaultSpecifier { local } | Js::ImportNamespaceSpecifier { local } => {
            flag_bound(tree, *local, cur_strict, module, out, handled)
        }
        Js::AssignmentExpression { left, .. } => flag_bound(tree, *left, cur_strict, module, out, handled),
        Js::UpdateExpression { argument, .. } => flag_bound(tree, *argument, cur_strict, module, out, handled),
        Js::ForInStatement { left, .. } | Js::ForOfStatement { left, .. } => {
            let is_declaration = left.is_some_and(|l| matches!(tree.kind(l), Js::VariableDeclaration { .. }));
            if !is_declaration {
                flag_bound(tree, *left, cur_strict, module, out, handled);
            }
        }
        Js::Identifier { name, .. } => {
            if handled.contains(&node) || names_a_property(tree, node) {
                return;
            }
            let offset = tree.offset(node);
            if cur_strict && STRICT_RESERVED.contains(&name.as_str()) {
                out.push(StrictViolation::named(offset, "reserved-word", name));
            } else if module && name == "await" {
                out.push(StrictViolation::named(offset, "await-in-module", name));
            } else if name == "arguments" && context.arguments_reserved {
                out.push(StrictViolation::named(offset, "arguments-in-class-initializer", name));
            }
        }
        _ => {}
    }
}

/// `collect_strict_violations`: every early error in the tree rooted at `node`, in source order.
pub fn collect_strict_violations(tree: &JsTree, node: NodeId, strict: bool, module: bool, context: CodeContext) -> Vec<StrictViolation> {
    let mut out = Vec::new();
    let mut handled = HashSet::new();
    let mut visited = HashSet::new();
    let mut stack = vec![(node, strict, context)];
    while let Some((current, current_strict, current_context)) = stack.pop() {
        if !visited.insert(current) {
            continue;
        }
        let child_strict = child_strictness(tree, current, current_strict);
        check_node(tree, current, current_strict, &mut out);
        if file_ended_inside(tree, current) {
            out.push(StrictViolation::new(tree.offset(current), "unterminated"));
        }
        check_kind_reserved(tree, current, current_context, &mut out);
        if module {
            if let Js::Script { html_comment: Some(offset), .. } = tree.kind(current) {
                out.push(StrictViolation::new(*offset, "html-comment"));
            }
        }
        check_names(tree, current, current_strict, child_strict, module, current_context, &mut out, &mut handled);
        for child in tree.children(current) {
            let context = code_context_within(tree, current, child, current_context);
            stack.push((child, child_strict, context));
        }
    }
    out.sort_by_key(|v| v.offset);
    out
}

/// `JsScript.early_errors`.
pub fn early_errors(tree: &JsTree, script: NodeId) -> Vec<StrictViolation> {
    let module = matches!(tree.kind(script), Js::Script { module: true, .. });
    collect_strict_violations(tree, script, false, module, SCRIPT_CONTEXT)
}
