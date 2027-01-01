//! Shared utilities for the PowerShell deobfuscation transforms: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.helpers`.
//!
//! Public API (Python names kept):
//!
//! - [`MAX_WRITTEN_ELEMENTS`], [`too_large_to_write`]`(fact)`;
//! - [`store_dropped_to_value`]`(tree, rhs)`: builds `$Null = rhs` as an expression statement;
//! - [`unwrap_single_paren`], [`inside_value_producing_context`], [`is_static_type_call`],
//!   [`detect_encoding_chain`], [`extract_foreach_scriptblock`]`(tree, expr, shadowed)`,
//!   [`is_pipeline_item`];
//! - [`switch_clause_body`]`(tree, body, dispatch, calls, shadowed)`,
//!   [`reads_what_the_switch_binds`];
//! - [`Code`] (`Ps1Code`, the named tuple `script, parses`), [`read_code`]`(tree, code)`,
//!   [`parsed_code`], [`holds_no_statement`], [`runs_as_nothing`]: the text is parsed into the
//!   *same* tree, so a pass may graft the statements; a `RecursionError` of the parser (which
//!   `except Exception` catches in the reference) is taken off the tree and reads as `None`;
//! - [`is_bare_command_name`]`(tree, name)` (the `lru_cache` is not ported: it is pure but for
//!   a `RecursionError` near the limit, which this answers anew each time);
//! - [`set_command_name`]`(tree, node, name)`.
//!
//! `shadowed: frozenset[str]` is [`Shadowed`] of the block model.

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::analysis::blocks::{binds_the_pipeline_variable, reads_one_of, Shadowed};
use crate::scripts::ps1::analysis::callgraph::CallGraph;
use crate::scripts::ps1::analysis::dispatch::Dispatch;
use crate::scripts::ps1::analysis::values::{elements_of, make_string_literal, Fact};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::{is_type, FOREACH_ALIASES};
use crate::scripts::ps1::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::parser::Parser;

use super::substitution::substitute_field;

/// `MAX_WRITTEN_ELEMENTS`: the most elements a collection a pass writes into the script may hold.
pub const MAX_WRITTEN_ELEMENTS: usize = 0x1000;

/// `too_large_to_write`.
pub fn too_large_to_write(fact: &Fact) -> bool {
    matches!(elements_of(fact), Some(elements) if elements.len() > MAX_WRITTEN_ELEMENTS)
}

/// `store_dropped_to_value`: the statement `$Null = rhs`.
pub fn store_dropped_to_value(tree: &mut Ps1Tree, rhs: NodeId) -> NodeId {
    let target = tree.add(Ps1::variable("Null"));
    let discard = tree.add(Ps1::AssignmentExpression { target: Some(target), operator: "=".into(), value: Some(rhs) });
    tree.add(Ps1::ExpressionStatement { expression: Some(discard) })
}

/// `unwrap_single_paren`.
pub fn unwrap_single_paren(tree: &Ps1Tree, node: NodeId) -> NodeId {
    match tree.kind(node) {
        Ps1::ParenExpression { expression: Some(inner) } => *inner,
        _ => node,
    }
}

/// `inside_value_producing_context`.
pub fn inside_value_producing_context(tree: &Ps1Tree, node: NodeId) -> bool {
    let mut cursor = Some(node);
    let mut prev: Option<NodeId> = None;
    while let Some(c) = cursor {
        match tree.kind(c) {
            Ps1::SubExpression { .. } | Ps1::ScriptBlock { .. } | Ps1::ArrayExpression { .. } => return true,
            Ps1::AssignmentExpression { value, .. } if *value == prev => return true,
            _ => {}
        }
        prev = Some(c);
        cursor = tree.parent(c);
    }
    false
}

/// `is_static_type_call`.
pub fn is_static_type_call(tree: &Ps1Tree, node: NodeId, canonical: &str) -> bool {
    let Ps1::InvokeMember { object, access, .. } = tree.kind(node) else {
        return false;
    };
    if *access != AccessKind::Static {
        return false;
    }
    match object.map(|o| tree.kind(o)) {
        Some(Ps1::TypeExpression { name }) => is_type(name.as_str(), canonical),
        _ => false,
    }
}

/// `detect_encoding_chain`: the encoding of `[Text.Encoding]::X.GetString(args)`.
pub fn detect_encoding_chain(tree: &Ps1Tree, node: NodeId) -> Option<String> {
    let member = ast::get_member_name(tree, node)?;
    if pystr::lower(&member) != "getstring" {
        return None;
    }
    let Ps1::InvokeMember { object, .. } = tree.kind(node) else {
        return None;
    };
    ast::encoding_property(tree, *object)
}

/// `extract_foreach_scriptblock`.
pub fn extract_foreach_scriptblock(tree: &Ps1Tree, expr: NodeId, shadowed: &Shadowed) -> Option<NodeId> {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(expr) else {
        return None;
    };
    let name = ast::get_command_name(tree, expr)?;
    if !FOREACH_ALIASES.contains(&pystr::lower(&name).as_str()) {
        return None;
    }
    if let Some(resolved) = ast::resolve_command_name(tree, expr) {
        if shadowed.contains(&resolved) {
            return None;
        }
    }
    if arguments.len() != 1 {
        return None;
    }
    let mut arg = Some(arguments[0]);
    if let Ps1::CommandArgument { kind, value, .. } = tree.kind(arguments[0]) {
        if *kind != ArgumentKind::Positional {
            return None;
        }
        arg = *value;
    }
    let arg = arg?;
    matches!(tree.kind(arg), Ps1::ScriptBlock { .. }).then_some(arg)
}

/// `is_pipeline_item`: `$_` or `$PSItem`.
pub fn is_pipeline_item(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    match node.map(|n| tree.kind(n)) {
        Some(Ps1::Variable { name, scope: ScopeModifier::None, .. }) => {
            let lowered = pystr::lower(name);
            lowered == "_" || lowered == "psitem"
        }
        _ => false,
    }
}

/// `switch_clause_body`: the statements of a matched switch clause and whether it ends the
/// switch, or `None` where inlining it would move a jump or a read.
pub fn switch_clause_body(
    tree: &Ps1Tree,
    body: &[NodeId],
    dispatch: &Dispatch,
    calls: &CallGraph,
    shadowed: &Shadowed,
) -> Option<(Vec<NodeId>, bool)> {
    let mut stmts = body.to_vec();
    let mut stop = false;
    if let Some(&last) = stmts.last() {
        if matches!(tree.kind(last), Ps1::BreakStatement { label: None }) {
            stmts.pop();
            stop = true;
        }
    }
    if stmts.iter().any(|&stmt| dispatch.lets_out_a_loop_jump(tree, stmt)) {
        return None;
    }
    if reads_what_the_switch_binds(tree, &stmts, calls, shadowed) {
        return None;
    }
    Some((stmts, stop))
}

/// `_BOUND_BY_A_SWITCH`.
const BOUND_BY_A_SWITCH: &[&str] = &["_", "psitem", "switch"];

/// `_BOUND_BY_A_SWITCH - _BOUND_BY_A_PIPELINE`.
const BOUND_BY_A_SWITCH_ONLY: &[&str] = &["switch"];

/// `reads_what_the_switch_binds`.
pub fn reads_what_the_switch_binds(tree: &Ps1Tree, nodes: &[NodeId], calls: &CallGraph, shadowed: &Shadowed) -> bool {
    let mut pending: Vec<(NodeId, bool)> = nodes.iter().map(|&n| (n, false)).collect();
    let mut reached: std::collections::HashSet<(NodeId, bool)> = std::collections::HashSet::new();
    while let Some((node, mut rebound)) = pending.pop() {
        if matches!(tree.kind(node), Ps1::ScriptBlock { .. }) {
            rebound = rebound || binds_the_pipeline_variable(tree, node, shadowed).is_some();
        }
        let bound = if rebound { BOUND_BY_A_SWITCH_ONLY } else { BOUND_BY_A_SWITCH };
        if reads_one_of(tree, node, bound) {
            return true;
        }
        pending.extend(tree.children(node).into_iter().map(|child| (child, rebound)));
        if !matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
            continue;
        }
        let Some(name) = ast::get_command_name(tree, node) else { continue };
        for &definition in calls.definitions(&name) {
            let body = match tree.kind(definition) {
                Ps1::FunctionDefinition { body, .. } => *body,
                _ => None,
            };
            if let Some(body) = body {
                if reached.insert((definition, rebound)) {
                    pending.push((body, rebound));
                }
            }
        }
    }
    false
}

/// `Ps1Code`: what text run as code reads as, and whether 5.1 parses it at all.
#[derive(Clone, Copy, Debug)]
pub struct Code {
    pub script: NodeId,
    pub parses: bool,
}

/// `read_code`: what *code* reads as when it is run as code, or `None` where the parser gives
/// up on it. The script is parsed into *tree*.
pub fn read_code(tree: &mut Ps1Tree, code: &str) -> Option<Code> {
    if !tree.enter(1) {
        return None;
    }
    let (script, incomplete) = {
        let mut parser = Parser::new(code, tree);
        let script = parser.parse();
        (script, parser.incomplete())
    };
    tree.leave(1);
    let Some(script) = script else {
        // `except Exception`: a `RecursionError` of the parser is caught.
        if tree.failed() {
            tree.take_failure();
        }
        return None;
    };
    let unreadable = tree.walk(script).into_iter().any(|n| matches!(tree.kind(n), Ps1::ErrorNode { .. }));
    Some(Code { script, parses: !incomplete && !unreadable })
}

/// `parsed_code`.
pub fn parsed_code(tree: &mut Ps1Tree, code: &str) -> Option<NodeId> {
    if !tree.enter(1) {
        return None;
    }
    let read = read_code(tree, code);
    tree.leave(1);
    match read {
        Some(Code { script, parses: true }) => Some(script),
        _ => None,
    }
}

/// `holds_no_statement`.
pub fn holds_no_statement(tree: &Ps1Tree, script: NodeId) -> bool {
    let Some(code) = tree.kind(script).code() else {
        return false;
    };
    code.body.is_empty() && ast::get_named_blocks(tree, script).is_empty() && code.param_block.is_none()
}

/// `runs_as_nothing`.
pub fn runs_as_nothing(tree: &mut Ps1Tree, code: &str) -> bool {
    let text = pystr::lstrip(code);
    if code.is_empty() || (!text.is_empty() && !(text.starts_with('#') || text.starts_with("<#"))) {
        return false;
    }
    if !tree.enter(1) {
        return false;
    }
    let script = parsed_code(tree, code);
    tree.leave(1);
    match script {
        Some(script) => holds_no_statement(tree, script),
        None => false,
    }
}

/// `is_bare_command_name`: whether `name` can be written as a command name without quotes.
pub fn is_bare_command_name(tree: &mut Ps1Tree, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if !tree.enter(1) {
        return false;
    }
    let script = Parser::new(name, tree).parse();
    tree.leave(1);
    let Some(script) = script else {
        // `except RecursionError: return False`.
        if tree.failed() {
            tree.take_failure();
        }
        return false;
    };
    let walked = tree.walk(script);
    let commands: Vec<NodeId> =
        walked.iter().copied().filter(|&n| matches!(tree.kind(n), Ps1::CommandInvocation { .. })).collect();
    let body_len = tree.kind(script).body_list().map_or(0, |b| b.len());
    if body_len != 1 || commands.len() != 1 {
        return false;
    }
    let Ps1::CommandInvocation { name: literal, arguments, invocation_operator, redirections } = tree.kind(commands[0]) else {
        return false;
    };
    let Some(literal) = *literal else { return false };
    let lit = tree.kind(literal);
    matches!(lit, Ps1::StringLiteral { .. })
        && lit.is_bare_word()
        && lit.string_value() == Some(name)
        && arguments.is_empty()
        && invocation_operator.is_empty()
        && redirections.is_empty()
        && !walked.iter().any(|&n| matches!(tree.kind(n), Ps1::ErrorNode { .. }))
}

/// `set_command_name`: replaces the command name of `node` with a literal for `name`, quoting
/// it (and adding `&`) where it is not a bare command token. Returns whether the name changed.
pub fn set_command_name(tree: &mut Ps1Tree, node: NodeId, name: &str) -> bool {
    let old = match tree.kind(node) {
        Ps1::CommandInvocation { name, .. } => *name,
        _ => return false,
    };
    if old.is_some() && ast::string_value(tree, old).as_deref() == Some(name) {
        return false;
    }
    let offset = old.map_or(-1, |o| tree.offset(o));
    let bare = is_bare_command_name(tree, name);
    let literal = if bare {
        tree.add_at(Ps1::StringLiteral { value: name.to_string(), raw: Some(name.to_string()) }, offset)
    } else {
        let literal = make_string_literal(tree, name);
        tree.node_mut(literal).offset = offset;
        literal
    };
    if !substitute_field(tree, node, "name", Some(literal)) {
        return false;
    }
    let has_operator = matches!(tree.kind(node), Ps1::CommandInvocation { invocation_operator, .. } if !invocation_operator.is_empty());
    if !bare && !has_operator {
        tree.edit(node, |kind| {
            if let Ps1::CommandInvocation { invocation_operator, .. } = kind {
                *invocation_operator = "&".to_string();
            }
        });
    }
    true
}
