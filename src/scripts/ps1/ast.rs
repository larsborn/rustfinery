//! Accessors over the PowerShell node model: a port of `refinery.lib.scripts.ps1.ast`.
//!
//! Every function takes the tree and node ids; a Python `node: Node | None` is
//! `Option<NodeId>`. Names follow the reference. Deviations forced by the arena:
//!
//! - `get_member_name(member)` reads `member: str | Expression`, which the model splits into the
//!   child `member` and the string `member_name`: here [`get_member_name`] takes the node that
//!   *holds* the member (a `Ps1MemberAccess` or `Ps1InvokeMember`), and
//!   [`get_member_name_expr`] reads a member expression; [`member_may_be`] likewise takes the
//!   holder.
//! - Name sets (`names: frozenset[str]`) are `&[&str]`; [`is_builtin_variable`] uses the default
//!   `BUILTIN_VARIABLES`, [`is_builtin_variable_in`] takes the set.
//! - The recursive helpers count the frames of the reference (README, "Failures and the frame
//!   budget") and therefore take `&mut Ps1Tree`: [`string_value`], [`argument_text`],
//!   [`extract_first_positional_string`], [`declared_command_aliases`],
//!   [`is_soft_error_source`], [`raises_a_caught_terminating_error`]. Each has a `_ref` twin over
//!   `&Ps1Tree` that does not count (the recursion of `string_value` is one frame per nested
//!   single-statement `$( )`, which the parser bounds well below the limit).
//! - `in_evaluation_order` is an explicit stack in the reference, not a recursion:
//!   [`in_evaluation_order`] returns the whole order, [`EvaluationOrder`] is the lazy generator
//!   (children are read when it is resumed, as in Python).
//! - `STATEMENT_LIST_EXPRESSIONS` is [`is_statement_list_expression`].
//!
//! Functions: `standalone_command_statement`, `get_body`, `get_named_blocks`, `get_param_block`,
//! `declared_command_aliases`, `get_statement_owners`, `command_name_literal`,
//! `get_command_name`, `is_using_statement`, `has_wildcard`, `normalize_command_name`,
//! `resolve_command_spelling`, `resolve_command_name`, `implicit_get_retry`,
//! `resolved_command_names`, `extract_new_object`, `string_value`, `argument_text`,
//! `unwrap_parens`, `get_member_name`, `encoding_property`, `extract_positional_values`,
//! `extract_first_positional_string`, `normalize_type_expression`, `normalize_dotnet_type_name`,
//! `is_opaque_dispatch`, `member_may_be`, `is_scriptblock_create`, `may_create_a_scriptblock`,
//! `is_scriptblock_invoke`, `is_execution_context_invoke`, `is_builtin_variable`, `binding_key`,
//! `variable_key`, `variable_table_name`, `binds_parameter`, `switch_setting`,
//! `bound_argument_value`, `bound_parameter_value`, `is_piped_into`, `stands_in_a_stream`,
//! `consumes_a_value`, `binding_fails`, `free_positional_values`, `is_reference_cast`,
//! `may_be_skipped_by_a_short_circuit`, `is_soft_error_source`,
//! `raises_a_caught_terminating_error`, `is_void_cast`, `is_null_discard`,
//! `writes_nothing_as_a_statement`, `fault_operand`, `point_operands`,
//! `unwrap_assignment_target`, `assignment_target_variables`,
//! `assignment_target_is_all_variables`, `in_evaluation_order`, `assignment_of`, `stored_value`
//! ([`StoredValue`] = `Ps1StoredValue`), `target_constraint`, `target_constraints`. Constants:
//! `COMMAND_ALIAS_ATTRIBUTES`, `CODE_RUNNING_INTRINSICS`, `COMMAND_LOOKUP_METHODS`,
//! `SHORT_CIRCUIT_OPERATORS`, `MATCH_OPERATORS`.

use indexmap::IndexSet;

use crate::scripts::base::{pystr, NodeId};

use super::data::{
    abbreviated_parameter, binds_strictly, dotnet_encoding, is_type, parameter_set_layouts, value_parameters,
    BUILTIN_VARIABLES, KNOWN_ALIAS, KNOWN_CMDLETS, PROGRAM_NAMES,
};
use super::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree, ScopeModifier};
use super::token::parameter_name;

fn lower(text: &str) -> String {
    pystr::lower(text)
}

fn kind(tree: &Ps1Tree, node: NodeId) -> &Ps1 {
    tree.kind(node)
}

/// `standalone_command_statement`: the statement that is nothing but `cmd`, or `None`.
pub fn standalone_command_statement(tree: &Ps1Tree, cmd: NodeId) -> Option<NodeId> {
    let mut node = cmd;
    if let Some(element) = tree.parent(node) {
        if let Ps1::PipelineElement { expression, redirections } = kind(tree, element) {
            if !redirections.is_empty() || *expression != Some(node) {
                return None;
            }
            let pipeline = tree.parent(element)?;
            match kind(tree, pipeline) {
                Ps1::Pipeline { elements } if elements.len() == 1 => {}
                _ => return None,
            }
            node = pipeline;
        }
    }
    if let Some(statement) = tree.parent(node) {
        if let Ps1::ExpressionStatement { expression } = kind(tree, statement) {
            if *expression == Some(node) {
                node = statement;
            }
        }
    }
    if !kind(tree, node).is_statement() || tree.owning_field(node).is_some() {
        return None;
    }
    Some(node)
}

/// `get_body`: the statement list `node` owns (a script, a script block, a block, `$( )`), not
/// that of `@( )`.
pub fn get_body(tree: &Ps1Tree, node: NodeId) -> Option<&[NodeId]> {
    match kind(tree, node) {
        Ps1::Block { body } | Ps1::SubExpression { body } | Ps1::ScriptBlock { body, .. } | Ps1::Script { body, .. } => {
            Some(body)
        }
        _ => None,
    }
}

/// `get_named_blocks`: the `begin`, `process`, `end` and `dynamicparam` blocks of a code node.
pub fn get_named_blocks(tree: &Ps1Tree, node: NodeId) -> Vec<NodeId> {
    match kind(tree, node).code() {
        Some(code) => [code.begin_block, code.process_block, code.end_block, code.dynamicparam_block]
            .into_iter()
            .flatten()
            .collect(),
        None => Vec::new(),
    }
}

/// `get_param_block`.
pub fn get_param_block(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    kind(tree, node).code().and_then(|code| code.param_block)
}

/// `COMMAND_ALIAS_ATTRIBUTES`.
pub static COMMAND_ALIAS_ATTRIBUTES: &[&str] = &["alias", "aliasattribute"];

fn declared_command_aliases_with(
    tree: &mut Ps1Tree,
    definition: NodeId,
    text: &mut dyn FnMut(&mut Ps1Tree, Option<NodeId>) -> Option<String>,
) -> Vec<String> {
    let body = match kind(tree, definition) {
        Ps1::FunctionDefinition { body, .. } => *body,
        _ => None,
    };
    let Some(block) = body.and_then(|b| get_param_block(tree, b)) else {
        return Vec::new();
    };
    let attributes = match kind(tree, block) {
        Ps1::ParamBlock { attributes, .. } => attributes.clone(),
        _ => Vec::new(),
    };
    let mut names = Vec::new();
    for attribute in attributes {
        let (name, positional) = match kind(tree, attribute) {
            Ps1::Attribute { name, positional_args, .. } => (name.clone(), positional_args.clone()),
            _ => continue,
        };
        let last = name.rsplit('.').next().unwrap_or("");
        if !COMMAND_ALIAS_ATTRIBUTES.contains(&lower(last).as_str()) {
            continue;
        }
        let mut pending: std::collections::VecDeque<NodeId> = positional.into_iter().collect();
        while let Some(next) = pending.pop_front() {
            let argument = unwrap_parens(tree, next);
            if let Ps1::ArrayLiteral { elements } = kind(tree, argument) {
                for &element in elements.iter().rev() {
                    pending.push_front(element);
                }
                continue;
            }
            if let Some(written) = text(tree, Some(argument)) {
                names.push(written);
            }
        }
    }
    names
}

/// `declared_command_aliases`: the command names a function-level `[Alias(...)]` binds.
pub fn declared_command_aliases(tree: &mut Ps1Tree, definition: NodeId) -> Vec<String> {
    declared_command_aliases_with(tree, definition, &mut |tree, node| argument_text(tree, node))
}

/// [`declared_command_aliases`] without frame accounting.
pub fn declared_command_aliases_ref(tree: &Ps1Tree, definition: NodeId) -> Vec<String> {
    // The walk itself only reads; the uncounted text reader needs no `&mut`.
    let body = match kind(tree, definition) {
        Ps1::FunctionDefinition { body, .. } => *body,
        _ => None,
    };
    let Some(block) = body.and_then(|b| get_param_block(tree, b)) else {
        return Vec::new();
    };
    let Ps1::ParamBlock { attributes, .. } = kind(tree, block) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for &attribute in attributes {
        let Ps1::Attribute { name, positional_args, .. } = kind(tree, attribute) else {
            continue;
        };
        let last = name.rsplit('.').next().unwrap_or("");
        if !COMMAND_ALIAS_ATTRIBUTES.contains(&lower(last).as_str()) {
            continue;
        }
        let mut pending: std::collections::VecDeque<NodeId> = positional_args.iter().copied().collect();
        while let Some(next) = pending.pop_front() {
            let argument = unwrap_parens(tree, next);
            if let Ps1::ArrayLiteral { elements } = kind(tree, argument) {
                for &element in elements.iter().rev() {
                    pending.push_front(element);
                }
                continue;
            }
            if let Some(written) = argument_text_ref(tree, Some(argument)) {
                names.push(written);
            }
        }
    }
    names
}

/// `get_statement_owners`: `node` and each of its named blocks.
pub fn get_statement_owners(tree: &Ps1Tree, node: NodeId) -> Vec<NodeId> {
    let mut owners = vec![node];
    owners.extend(get_named_blocks(tree, node));
    owners
}

fn command_name_node(tree: &Ps1Tree, cmd: NodeId) -> Option<NodeId> {
    match kind(tree, cmd) {
        Ps1::CommandInvocation { name, .. } => *name,
        _ => None,
    }
}

fn command_arguments(tree: &Ps1Tree, cmd: NodeId) -> Vec<NodeId> {
    match kind(tree, cmd) {
        Ps1::CommandInvocation { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    }
}

/// `command_name_literal`: the string literal a command is invoked under, through parentheses
/// and a one-statement subexpression.
pub fn command_name_literal(tree: &Ps1Tree, cmd: NodeId) -> Option<NodeId> {
    let name = unwrap_parens(tree, command_name_node(tree, cmd)?);
    matches!(kind(tree, name), Ps1::StringLiteral { .. }).then_some(name)
}

/// `get_command_name`: the value of [`command_name_literal`].
pub fn get_command_name(tree: &Ps1Tree, cmd: NodeId) -> Option<String> {
    let literal = command_name_literal(tree, cmd)?;
    kind(tree, literal).string_value().map(str::to_string)
}

/// `is_using_statement`.
pub fn is_using_statement(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    let Some(node) = node else {
        return false;
    };
    if !matches!(kind(tree, node), Ps1::CommandInvocation { .. }) {
        return false;
    }
    get_command_name(tree, node).is_some_and(|name| lower(&name) == "using")
}

/// `has_wildcard`.
pub fn has_wildcard(name: &str) -> bool {
    name.chars().any(|c| matches!(c, '*' | '?' | '['))
}

/// `_COMMAND_SCOPES`.
const COMMAND_SCOPES: &[&str] = &["global", "local", "private", "script"];

/// `normalize_command_name`: lowercased, every leading scope qualifier stripped.
pub fn normalize_command_name(name: &str) -> String {
    let mut name = lower(name);
    loop {
        match name.split_once(':') {
            Some((scope, rest)) if COMMAND_SCOPES.contains(&scope) => name = rest.to_string(),
            _ => return name,
        }
    }
}

/// `resolve_command_spelling`: module and scope qualifiers dropped, one level of alias followed.
pub fn resolve_command_spelling(name: &str) -> String {
    let bare = name.rsplit('\\').next().unwrap_or(name);
    let name = normalize_command_name(bare);
    match KNOWN_ALIAS.get(&name) {
        Some(target) => lower(target),
        None => lower(&name),
    }
}

/// `resolve_command_name`.
pub fn resolve_command_name(tree: &Ps1Tree, cmd: NodeId) -> Option<String> {
    get_command_name(tree, cmd).map(|name| resolve_command_spelling(&name))
}

/// `implicit_get_retry`: the name 5.1 tries next when nothing claims `name`.
pub fn implicit_get_retry(name: &str) -> Option<String> {
    let name = normalize_command_name(name);
    if name.is_empty() || name.contains('-') {
        return None;
    }
    if KNOWN_ALIAS.contains_key(&name) || KNOWN_CMDLETS.contains_key(&name) || PROGRAM_NAMES.contains(&name.as_str()) {
        return None;
    }
    Some(format!("get-{}", name))
}

/// `resolved_command_names`.
pub fn resolved_command_names(tree: &Ps1Tree, cmd: NodeId) -> Vec<String> {
    let Some(resolved) = resolve_command_name(tree, cmd) else {
        return Vec::new();
    };
    match implicit_get_retry(&resolved) {
        Some(retry) => vec![resolved, retry],
        None => vec![resolved],
    }
}

/// `extract_new_object`: the type name and constructor arguments of a `New-Object` call.
pub fn extract_new_object(tree: &Ps1Tree, cmd: NodeId) -> Option<(String, Vec<NodeId>)> {
    let name = get_command_name(tree, cmd)?;
    if lower(&name) != "new-object" {
        return None;
    }
    let mut positional = Vec::new();
    for arg in command_arguments(tree, cmd) {
        match kind(tree, arg) {
            Ps1::CommandArgument { kind: argument_kind, value, .. } => {
                if *argument_kind != ArgumentKind::Positional {
                    return None;
                }
                positional.push((*value)?);
            }
            other if other.is_expression() => positional.push(arg),
            _ => return None,
        }
    }
    if positional.is_empty() || positional.len() > 2 {
        return None;
    }
    let type_name = match kind(tree, positional[0]) {
        Ps1::StringLiteral { value, .. } => value.clone(),
        _ => return None,
    };
    let mut ctor_args = Vec::new();
    if positional.len() == 2 {
        let second = positional[1];
        match kind(tree, second) {
            Ps1::ParenExpression { expression: Some(inner) } => match kind(tree, *inner) {
                Ps1::ArrayLiteral { elements } => ctor_args = elements.clone(),
                _ => ctor_args = vec![*inner],
            },
            _ => ctor_args = vec![second],
        }
    }
    Some((type_name, ctor_args))
}

/// One step of `string_value`; `Err(inner)` where it recurses into `inner`.
fn string_value_step(tree: &Ps1Tree, node: Option<NodeId>) -> Result<Option<String>, NodeId> {
    let Some(node) = node else {
        return Ok(None);
    };
    match kind(tree, node) {
        Ps1::StringLiteral { value, .. } | Ps1::HereString { value, .. } => return Ok(Some(value.clone())),
        Ps1::ExpandableString { parts, .. } => {
            let mut out = String::new();
            let mut complete = true;
            for &part in parts {
                match kind(tree, part) {
                    Ps1::StringLiteral { value, .. } => out.push_str(value),
                    _ => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                return Ok(Some(out));
            }
        }
        Ps1::SubExpression { body } if body.len() == 1 => {
            if let Ps1::ExpressionStatement { expression: Some(expression) } = kind(tree, body[0]) {
                return Err(*expression);
            }
        }
        _ => {}
    }
    Ok(None)
}

/// `string_value`: the text a string node spells, through one-statement subexpressions. Counts one
/// frame per level, as the reference recurses.
pub fn string_value(tree: &mut Ps1Tree, node: Option<NodeId>) -> Option<String> {
    let mut levels = 0;
    let mut current = node;
    let result = loop {
        if !tree.enter(1) {
            break None;
        }
        levels += 1;
        match string_value_step(tree, current) {
            Ok(result) => break result,
            Err(inner) => current = Some(inner),
        }
    };
    tree.leave(levels);
    result
}

/// [`string_value`] without frame accounting.
pub fn string_value_ref(tree: &Ps1Tree, node: Option<NodeId>) -> Option<String> {
    let mut current = node;
    loop {
        match string_value_step(tree, current) {
            Ok(result) => return result,
            Err(inner) => current = Some(inner),
        }
    }
}

/// `argument_text`: the text a command argument is read as; a numeral is its spelling.
pub fn argument_text(tree: &mut Ps1Tree, node: Option<NodeId>) -> Option<String> {
    if !tree.enter(1) {
        return None;
    }
    if let Some(n) = node {
        if let Some(raw) = kind(tree, n).numeral_raw().map(str::to_string) {
            tree.leave(1);
            return Some(raw);
        }
    }
    let result = string_value(tree, node);
    tree.leave(1);
    result
}

/// [`argument_text`] without frame accounting.
pub fn argument_text_ref(tree: &Ps1Tree, node: Option<NodeId>) -> Option<String> {
    if let Some(n) = node {
        if let Some(raw) = kind(tree, n).numeral_raw() {
            return Some(raw.to_string());
        }
    }
    string_value_ref(tree, node)
}

/// `unwrap_parens`: through parentheses and one-statement subexpressions.
pub fn unwrap_parens(tree: &Ps1Tree, node: NodeId) -> NodeId {
    let mut node = node;
    loop {
        match kind(tree, node) {
            Ps1::ParenExpression { expression: Some(inner) } => {
                node = *inner;
                continue;
            }
            Ps1::SubExpression { body } if body.len() == 1 => {
                if let Ps1::ExpressionStatement { expression: Some(inner) } = kind(tree, body[0]) {
                    node = *inner;
                    continue;
                }
            }
            _ => {}
        }
        return node;
    }
}

/// `get_member_name(expr)` for a member written as an expression: the value of a string
/// literal, else `None`.
pub fn get_member_name_expr(tree: &Ps1Tree, member: NodeId) -> Option<String> {
    match kind(tree, member) {
        Ps1::StringLiteral { value, .. } => Some(value.clone()),
        _ => None,
    }
}

/// `get_member_name(holder.member)`: the member a `Ps1MemberAccess` or `Ps1InvokeMember` names,
/// or `None` for a computed member name (and for any other node).
pub fn get_member_name(tree: &Ps1Tree, holder: NodeId) -> Option<String> {
    match kind(tree, holder) {
        Ps1::MemberAccess { member, member_name, .. } | Ps1::InvokeMember { member, member_name, .. } => match member {
            None => Some(member_name.clone()),
            Some(expression) => get_member_name_expr(tree, *expression),
        },
        _ => None,
    }
}

fn member_holder(tree: &Ps1Tree, node: Option<NodeId>) -> Option<(Option<NodeId>, AccessKind, bool)> {
    match kind(tree, node?) {
        Ps1::MemberAccess { object, access, .. } => Some((*object, *access, false)),
        Ps1::InvokeMember { object, access, .. } => Some((*object, *access, true)),
        _ => None,
    }
}

fn type_expression_name(tree: &Ps1Tree, node: Option<NodeId>) -> Option<&str> {
    match kind(tree, node?) {
        Ps1::TypeExpression { name } => Some(name),
        _ => None,
    }
}

/// `encoding_property`: the lowercase name of the encoding `[Text.Encoding]::X` reads.
pub fn encoding_property(tree: &Ps1Tree, node: Option<NodeId>) -> Option<String> {
    let node = node?;
    let Ps1::MemberAccess { object, access, .. } = kind(tree, node) else {
        return None;
    };
    if *access != AccessKind::Static {
        return None;
    }
    let type_name = type_expression_name(tree, *object)?;
    if !is_type(type_name, "System.Text.Encoding") {
        return None;
    }
    let name = lower(&get_member_name(tree, node)?);
    dotnet_encoding(&name)?;
    Some(name)
}

/// `extract_positional_values`.
pub fn extract_positional_values(tree: &Ps1Tree, cmd: NodeId) -> Vec<NodeId> {
    let mut result = Vec::new();
    for arg in command_arguments(tree, cmd) {
        match kind(tree, arg) {
            Ps1::CommandArgument { kind: ArgumentKind::Positional, value: Some(value), .. } => result.push(*value),
            Ps1::CommandArgument { .. } => {}
            other if other.is_expression() => result.push(arg),
            _ => {}
        }
    }
    result
}

/// `extract_first_positional_string`.
pub fn extract_first_positional_string(tree: &mut Ps1Tree, cmd: NodeId) -> Option<String> {
    let first = *extract_positional_values(tree, cmd).first()?;
    if !tree.enter(1) {
        return None;
    }
    let result = string_value(tree, Some(first));
    tree.leave(1);
    result
}

/// [`extract_first_positional_string`] without frame accounting.
pub fn extract_first_positional_string_ref(tree: &Ps1Tree, cmd: NodeId) -> Option<String> {
    let first = *extract_positional_values(tree, cmd).first()?;
    string_value_ref(tree, Some(first))
}

/// `normalize_type_expression`: lowercased, spaces removed.
pub fn normalize_type_expression(name: &str) -> String {
    lower(name).replace(' ', "")
}

/// `normalize_dotnet_type_name`: [`normalize_type_expression`] without a leading `system.`.
pub fn normalize_dotnet_type_name(name: &str) -> String {
    let result = normalize_type_expression(name);
    match result.strip_prefix("system.") {
        Some(rest) => rest.to_string(),
        None => result,
    }
}

/// `is_opaque_dispatch`.
pub fn is_opaque_dispatch(tree: &Ps1Tree, cmd: NodeId) -> bool {
    command_name_literal(tree, cmd).is_none()
        && !command_name_node(tree, cmd).is_some_and(|n| matches!(kind(tree, n), Ps1::ScriptBlock { .. }))
}

/// `member_may_be(holder.member, names)`: the member reads as one of the lowercased *names*, or
/// cannot be read at all.
pub fn member_may_be(tree: &Ps1Tree, holder: NodeId, names: &[&str]) -> bool {
    match get_member_name(tree, holder) {
        None => true,
        Some(name) => names.contains(&lower(&name).as_str()),
    }
}

/// `_is_scriptblock_type_call`.
fn is_scriptblock_type_call(tree: &Ps1Tree, expr: NodeId) -> bool {
    match kind(tree, expr) {
        Ps1::InvokeMember { access: AccessKind::Static, object, .. } => type_expression_name(tree, *object)
            .is_some_and(|name| is_type(name, "System.Management.Automation.ScriptBlock")),
        _ => false,
    }
}

const SCRIPTBLOCK_CREATE: &[&str] = &["create"];

/// `is_scriptblock_create`.
pub fn is_scriptblock_create(tree: &Ps1Tree, expr: NodeId) -> bool {
    if !is_scriptblock_type_call(tree, expr) {
        return false;
    }
    get_member_name(tree, expr).is_some_and(|name| SCRIPTBLOCK_CREATE.contains(&lower(&name).as_str()))
}

/// `may_create_a_scriptblock`.
pub fn may_create_a_scriptblock(tree: &Ps1Tree, expr: NodeId) -> bool {
    if is_scriptblock_type_call(tree, expr) && member_may_be(tree, expr, SCRIPTBLOCK_CREATE) {
        return true;
    }
    if !matches!(kind(tree, expr), Ps1::InvokeMember { access: AccessKind::Instance, .. }) {
        return false;
    }
    get_member_name(tree, expr).is_some_and(|m| lower(&m) == "getscriptblock")
}

const SCRIPTBLOCK_INVOKE_METHODS: &[&str] = &["invoke", "invokereturnasis", "invokewithcontext", "foreach", "where"];

/// `is_scriptblock_invoke`.
pub fn is_scriptblock_invoke(tree: &Ps1Tree, expr: NodeId) -> bool {
    matches!(kind(tree, expr), Ps1::InvokeMember { access: AccessKind::Instance, .. })
        && member_may_be(tree, expr, SCRIPTBLOCK_INVOKE_METHODS)
        && !invokes_a_command_lookup(tree, expr)
}

fn object_of(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    member_holder(tree, Some(node)).and_then(|(object, _, _)| object)
}

fn is_member_access(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| matches!(kind(tree, n), Ps1::MemberAccess { .. }))
}

fn variable_name(tree: &Ps1Tree, node: Option<NodeId>) -> Option<&str> {
    match kind(tree, node?) {
        Ps1::Variable { name, .. } => Some(name),
        _ => None,
    }
}

/// `_invokes_a_command_lookup`.
fn invokes_a_command_lookup(tree: &Ps1Tree, call: NodeId) -> bool {
    let method = get_member_name(tree, call);
    let receiver = object_of(tree, call);
    if !method.is_some_and(|m| lower(&m) == "invoke") || !is_member_access(tree, receiver) {
        return false;
    }
    let receiver = receiver.unwrap();
    let lookup = get_member_name(tree, receiver);
    if !lookup.is_some_and(|l| COMMAND_LOOKUP_METHODS.contains(&lower(&l).as_str())) {
        return false;
    }
    let intrinsics = object_of(tree, receiver);
    if !is_member_access(tree, intrinsics) {
        return false;
    }
    let intrinsics = intrinsics.unwrap();
    if !get_member_name(tree, intrinsics).is_some_and(|h| lower(&h) == "invokecommand") {
        return false;
    }
    let mut root = object_of(tree, intrinsics);
    while is_member_access(tree, root) {
        root = object_of(tree, root.unwrap());
    }
    variable_name(tree, root).is_some_and(|name| lower(name) == "executioncontext")
}

/// `_INTRINSICS_HOLDERS`.
const INTRINSICS_HOLDERS: &[&str] = &["executioncontext", "pscmdlet"];

/// `CODE_RUNNING_INTRINSICS`.
pub static CODE_RUNNING_INTRINSICS: &[&str] = &["expandstring", "invokescript", "newscriptblock"];

/// `COMMAND_LOOKUP_METHODS`.
pub static COMMAND_LOOKUP_METHODS: &[&str] =
    &["getcmdlet", "getcmdletbytypename", "getcmdlets", "getcommand", "getcommandname", "getcommands"];

/// `is_execution_context_invoke`.
pub fn is_execution_context_invoke(tree: &Ps1Tree, expr: NodeId) -> bool {
    if !matches!(kind(tree, expr), Ps1::InvokeMember { access: AccessKind::Instance, .. }) {
        return false;
    }
    if let Some(method) = get_member_name(tree, expr) {
        let method = lower(&method);
        if COMMAND_LOOKUP_METHODS.contains(&method.as_str()) {
            return false;
        }
        if CODE_RUNNING_INTRINSICS.contains(&method.as_str()) {
            return true;
        }
    }
    let middle = object_of(tree, expr);
    if !is_member_access(tree, middle) {
        return false;
    }
    let middle = middle.unwrap();
    if !member_may_be(tree, middle, &["invokecommand"]) {
        return false;
    }
    let mut receiver = object_of(tree, middle);
    while is_member_access(tree, receiver) {
        receiver = object_of(tree, receiver.unwrap());
    }
    variable_name(tree, receiver).is_some_and(|name| INTRINSICS_HOLDERS.contains(&lower(name).as_str()))
}

/// `is_builtin_variable(node)`: an unscoped variable named `$Null`, `$True` or `$False`.
pub fn is_builtin_variable(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    is_builtin_variable_in(tree, node, BUILTIN_VARIABLES)
}

/// `is_builtin_variable(node, names)`.
pub fn is_builtin_variable_in(tree: &Ps1Tree, node: Option<NodeId>, names: &[&str]) -> bool {
    match node.map(|n| kind(tree, n)) {
        Some(Ps1::Variable { name, scope: ScopeModifier::None, .. }) => names.contains(&lower(name).as_str()),
        _ => false,
    }
}

/// `_ENVIRONMENT_KEY`.
const ENVIRONMENT_KEY: &str = "env:";
/// `_COLON_NAME_KEY`.
const COLON_NAME_KEY: &str = "variable:";

/// `binding_key`: the key a variable binds under.
pub fn binding_key(tree: &Ps1Tree, var: NodeId) -> String {
    match kind(tree, var) {
        Ps1::Variable { name, scope: ScopeModifier::Env, .. } => format!("{}{}", ENVIRONMENT_KEY, lower(name)),
        Ps1::Variable { name, .. } => variable_key(name),
        _ => String::new(),
    }
}

/// `variable_key`.
pub fn variable_key(name: &str) -> String {
    let lowered = lower(name);
    if lowered.contains(':') {
        format!("{}{}", COLON_NAME_KEY, lowered)
    } else {
        lowered
    }
}

/// `variable_table_name`.
pub fn variable_table_name(key: &str) -> Option<String> {
    if key.starts_with(ENVIRONMENT_KEY) {
        return None;
    }
    Some(key.strip_prefix(COLON_NAME_KEY).unwrap_or(key).to_string())
}

/// `binds_parameter`: whether the written parameter name may bind *parameter* (full,
/// lowercased, no dash).
pub fn binds_parameter(written: &str, parameter: &str) -> bool {
    let written = parameter_name(written);
    !written.is_empty() && parameter.starts_with(written.as_str())
}

struct Argument {
    kind: ArgumentKind,
    name: String,
    value: Option<NodeId>,
}

/// The `Ps1CommandArgument` items among the arguments of a command, `None` for anything else.
fn arguments_of(tree: &Ps1Tree, cmd: NodeId) -> Vec<Option<Argument>> {
    command_arguments(tree, cmd)
        .into_iter()
        .map(|arg| match kind(tree, arg) {
            Ps1::CommandArgument { kind, name, value } => Some(Argument { kind: *kind, name: name.clone(), value: *value }),
            _ => None,
        })
        .collect()
}

/// `switch_setting`: `Some(true)` for a switch turned on, `Some(false)` for one not written or
/// turned off, `None` for one bound to a value this does not read.
pub fn switch_setting(tree: &Ps1Tree, cmd: NodeId, parameter: &str) -> Option<bool> {
    let mut setting = Some(false);
    for argument in arguments_of(tree, cmd).into_iter().flatten() {
        if argument.kind == ArgumentKind::Positional {
            continue;
        }
        if !binds_parameter(&argument.name, parameter) {
            continue;
        }
        let value = argument.value;
        if argument.kind == ArgumentKind::Switch || value.is_none() {
            setting = Some(true);
        } else if is_builtin_variable_in(tree, value, &["true"]) {
            setting = Some(true);
        } else if is_builtin_variable_in(tree, value, &["false"]) {
            setting = Some(false);
        } else {
            setting = None;
        }
    }
    setting
}

fn bound_value(arguments: &[Argument], binds: &mut dyn FnMut(&Argument) -> bool) -> Option<NodeId> {
    for (index, argument) in arguments.iter().enumerate() {
        if !binds(argument) {
            continue;
        }
        if argument.kind == ArgumentKind::Named && argument.value.is_some() {
            return argument.value;
        }
        if argument.kind == ArgumentKind::Switch {
            if let Some(following) = arguments.get(index + 1) {
                if following.kind == ArgumentKind::Positional {
                    return following.value;
                }
            }
        }
    }
    None
}

/// `bound_argument_value`: the value bound to *parameter*, `-P:value` or `-P value`.
pub fn bound_argument_value(tree: &Ps1Tree, cmd: NodeId, parameter: &str) -> Option<NodeId> {
    let arguments: Vec<Argument> = arguments_of(tree, cmd).into_iter().flatten().collect();
    bound_value(&arguments, &mut |argument| binds_parameter(&argument.name, parameter))
}

/// `bound_parameter_value`: the value *cmd* binds to the parameter of *command* named
/// *parameter*, under any spelling the collected surface binds it by.
pub fn bound_parameter_value(tree: &Ps1Tree, cmd: NodeId, command: &str, parameter: &str) -> Option<NodeId> {
    let arguments: Vec<Argument> = arguments_of(tree, cmd).into_iter().flatten().collect();
    bound_value(&arguments, &mut |argument| {
        argument.kind != ArgumentKind::Positional
            && abbreviated_parameter(command, &argument.name).is_some_and(|found| lower(&found) == parameter)
    })
}

/// `is_piped_into`: whether *node* fills an element of a pipeline behind its first one.
pub fn is_piped_into(tree: &Ps1Tree, node: NodeId) -> bool {
    let Some(element) = tree.parent(node) else {
        return false;
    };
    if !matches!(kind(tree, element), Ps1::PipelineElement { .. }) {
        return false;
    }
    let Some(pipeline) = tree.parent(element) else {
        return false;
    };
    match kind(tree, pipeline) {
        Ps1::Pipeline { elements } => !elements.is_empty() && elements[0] != element,
        _ => false,
    }
}

/// `stands_in_a_stream`.
pub fn stands_in_a_stream(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.parent(node).map(|p| kind(tree, p)) {
        Some(Ps1::PipelineElement { .. }) => true,
        Some(Ps1::ExpressionStatement { expression }) => *expression == Some(node),
        _ => false,
    }
}

/// `consumes_a_value`: whether the parameter *written* in a call to *command* takes the word
/// that follows it.
pub fn consumes_a_value(command: &str, written: &str) -> bool {
    let taking = value_parameters(command);
    match abbreviated_parameter(command, written) {
        Some(bound) => taking.contains(&lower(&bound)),
        None => taking.iter().any(|parameter| binds_parameter(written, parameter)),
    }
}

/// `binding_fails`: whether the binder rejects *cmd* before the command runs.
pub fn binding_fails(tree: &Ps1Tree, cmd: NodeId) -> bool {
    let Some(command) = resolve_command_name(tree, cmd) else {
        return false;
    };
    if !binds_strictly(&command) {
        return false;
    }
    let mut bound: IndexSet<String> = IndexSet::new();
    let mut free = 0usize;
    let mut expecting = false;
    for argument in arguments_of(tree, cmd) {
        let Some(argument) = argument else {
            return true;
        };
        if let Some(Ps1::Variable { splatted: true, .. }) = argument.value.map(|v| kind(tree, v)) {
            return true;
        }
        if argument.kind == ArgumentKind::Positional {
            if expecting {
                expecting = false;
            } else {
                free += 1;
            }
            continue;
        }
        if expecting {
            return true;
        }
        let Some(parameter) = abbreviated_parameter(&command, &argument.name) else {
            return true;
        };
        expecting =
            argument.kind == ArgumentKind::Switch && value_parameters(&command).contains(&lower(&parameter));
        bound.insert(parameter);
    }
    if expecting {
        return true;
    }
    let piped = is_piped_into(tree, cmd);
    for layout in parameter_set_layouts(&command) {
        if !bound.iter().all(|p| layout.parameters.contains(p)) {
            continue;
        }
        let open_positions: Vec<&String> = layout.positions.iter().filter(|p| !bound.contains(*p)).collect();
        let mut filled: IndexSet<String> = bound.clone();
        filled.extend(open_positions.iter().take(free).map(|p| (*p).clone()));
        if free > open_positions.len() {
            let remaining: Vec<&String> = layout.remaining.iter().filter(|p| !bound.contains(*p)).collect();
            if remaining.is_empty() {
                continue;
            }
            filled.extend(remaining.into_iter().cloned());
        }
        let missing = layout
            .mandatory
            .iter()
            .filter(|p| !filled.contains(*p))
            .filter(|p| !(piped && layout.piped.contains(*p)))
            .count();
        if missing == 0 {
            return false;
        }
    }
    true
}

/// `free_positional_values`: the positional values no named parameter consumed.
pub fn free_positional_values(tree: &Ps1Tree, cmd: NodeId, command: &str) -> Vec<NodeId> {
    let mut result = Vec::new();
    let mut consumed = false;
    for argument in arguments_of(tree, cmd).into_iter().flatten() {
        match argument.kind {
            ArgumentKind::Switch => {
                consumed = consumes_a_value(command, &argument.name);
                continue;
            }
            ArgumentKind::Named => {
                consumed = false;
                continue;
            }
            ArgumentKind::Positional => {}
        }
        if consumed {
            consumed = false;
            continue;
        }
        if let Some(value) = argument.value {
            result.push(value);
        }
    }
    result
}

/// `is_reference_cast`: a `[ref]` cast.
pub fn is_reference_cast(tree: &Ps1Tree, expr: Option<NodeId>) -> bool {
    match expr.map(|e| kind(tree, e)) {
        Some(Ps1::CastExpression { type_name, .. }) => is_type(type_name, "System.Management.Automation.PSReference"),
        _ => false,
    }
}

/// `isinstance(node, STATEMENT_LIST_EXPRESSIONS)`: `$( )` and `@( )`.
pub fn is_statement_list_expression(kind: &Ps1) -> bool {
    matches!(kind, Ps1::SubExpression { .. } | Ps1::ArrayExpression { .. })
}

/// `SHORT_CIRCUIT_OPERATORS`.
pub static SHORT_CIRCUIT_OPERATORS: &[&str] = &["-and", "-or"];

/// `may_be_skipped_by_a_short_circuit`.
pub fn may_be_skipped_by_a_short_circuit(tree: &Ps1Tree, node: NodeId) -> bool {
    let mut child = node;
    let mut parent = tree.parent(node);
    while let Some(p) = parent {
        let k = kind(tree, p);
        if k.is_code() {
            break;
        }
        if let Ps1::BinaryExpression { right, operator, .. } = k {
            if *right == Some(child) && SHORT_CIRCUIT_OPERATORS.contains(&lower(operator).as_str()) {
                return true;
            }
        }
        child = p;
        parent = tree.parent(p);
    }
    false
}

/// `MATCH_OPERATORS`.
pub static MATCH_OPERATORS: &[&str] = &["-cmatch", "-cnotmatch", "-imatch", "-inotmatch", "-match", "-notmatch"];

const FALLIBLE_BINARY_OPERATORS: &[&str] = &["/", "%", "*", "+", "-", "-band", "-bor", "-bxor", "-shl", "-shr"];
const FALLIBLE_UNARY_OPERATORS: &[&str] = &["-bnot"];

/// `leaf` of `_reaches_a_raising_leaf`.
fn raising_leaf(tree: &Ps1Tree, element: NodeId, commands: bool) -> bool {
    match kind(tree, element) {
        Ps1::CastExpression { .. } | Ps1::InvokeMember { .. } => true,
        Ps1::CommandInvocation { .. } => commands,
        Ps1::BinaryExpression { operator, .. } => FALLIBLE_BINARY_OPERATORS.contains(&lower(operator).as_str()),
        Ps1::UnaryExpression { operator, .. } => FALLIBLE_UNARY_OPERATORS.contains(&lower(operator).as_str()),
        _ => false,
    }
}

/// A judgment of values a caller hands to [`is_soft_error_source`]: whether a leaf cannot raise.
pub type Cleared<'a> = Option<&'a mut dyn FnMut(&Ps1Tree, NodeId) -> bool>;

/// `raises` of `_reaches_a_raising_leaf`. One frame per level, the call of `leaf` and of
/// `children` one deeper.
fn raises(tree: &mut Ps1Tree, element: NodeId, commands: bool, cleared: &mut Cleared) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = 'done: {
        if !tree.probe(1) {
            break 'done false;
        }
        if raising_leaf(tree, element, commands) {
            break 'done match cleared {
                Some(f) => !f(tree, element),
                None => true,
            };
        }
        if !tree.probe(1) {
            break 'done false;
        }
        for child in tree.children(element) {
            let k = kind(tree, child);
            if matches!(k, Ps1::ScriptBlock { .. }) || is_statement_list_expression(k) {
                continue;
            }
            if raises(tree, child, commands, cleared) {
                break 'done true;
            }
        }
        false
    };
    tree.leave(1);
    result
}

fn raises_ref(tree: &Ps1Tree, element: NodeId, commands: bool, cleared: &mut Cleared) -> bool {
    if raising_leaf(tree, element, commands) {
        return match cleared {
            Some(f) => !f(tree, element),
            None => true,
        };
    }
    for child in tree.children(element) {
        let k = kind(tree, child);
        if matches!(k, Ps1::ScriptBlock { .. }) || is_statement_list_expression(k) {
            continue;
        }
        if raises_ref(tree, child, commands, cleared) {
            return true;
        }
    }
    false
}

/// `_reaches_a_raising_leaf`, entered from one of the two public predicates (two frames: the
/// predicate and this function).
fn reaches_a_raising_leaf(tree: &mut Ps1Tree, node: NodeId, commands: bool, mut cleared: Cleared) -> bool {
    if !tree.enter(2) {
        return false;
    }
    let result = raises(tree, node, commands, &mut cleared);
    tree.leave(2);
    result
}

/// `is_soft_error_source`: whether evaluating `node` can raise a statement-terminating error.
pub fn is_soft_error_source(tree: &mut Ps1Tree, node: NodeId, cleared: Cleared) -> bool {
    reaches_a_raising_leaf(tree, node, true, cleared)
}

/// `raises_a_caught_terminating_error`: [`is_soft_error_source`] minus the command invocation.
pub fn raises_a_caught_terminating_error(tree: &mut Ps1Tree, node: NodeId, cleared: Cleared) -> bool {
    reaches_a_raising_leaf(tree, node, false, cleared)
}

/// [`is_soft_error_source`] without frame accounting.
pub fn is_soft_error_source_ref(tree: &Ps1Tree, node: NodeId, mut cleared: Cleared) -> bool {
    raises_ref(tree, node, true, &mut cleared)
}

/// [`raises_a_caught_terminating_error`] without frame accounting.
pub fn raises_a_caught_terminating_error_ref(tree: &Ps1Tree, node: NodeId, mut cleared: Cleared) -> bool {
    raises_ref(tree, node, false, &mut cleared)
}

/// `is_void_cast`: a cast to `[Void]`.
pub fn is_void_cast(tree: &Ps1Tree, node: NodeId) -> bool {
    match kind(tree, node) {
        Ps1::CastExpression { type_name, .. } => is_type(type_name, "System.Void"),
        _ => false,
    }
}

/// `is_null_discard`: `$Null = ...`.
pub fn is_null_discard(tree: &Ps1Tree, node: NodeId) -> bool {
    match kind(tree, node) {
        Ps1::AssignmentExpression { operator, target, .. } => {
            operator == "=" && is_builtin_variable_in(tree, *target, &["null"])
        }
        _ => false,
    }
}

/// `writes_nothing_as_a_statement`.
pub fn writes_nothing_as_a_statement(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    match node.map(|n| kind(tree, n)) {
        Some(Ps1::AssignmentExpression { .. }) => true,
        Some(Ps1::UnaryExpression { operator, .. }) => operator == "++" || operator == "--",
        _ => false,
    }
}

/// `fault_operand`: the expression whose fault is `stmt`'s fault.
pub fn fault_operand(tree: &Ps1Tree, stmt: NodeId) -> Option<NodeId> {
    let Ps1::ExpressionStatement { expression } = kind(tree, stmt) else {
        return None;
    };
    let expression = (*expression)?;
    if is_void_cast(tree, expression) {
        if let Ps1::CastExpression { operand, .. } = kind(tree, expression) {
            return *operand;
        }
    }
    if is_null_discard(tree, expression) {
        if let Ps1::AssignmentExpression { value, .. } = kind(tree, expression) {
            return *value;
        }
    }
    Some(expression)
}

/// `point_operands`: the expressions evaluated where the control-flow graphs place *point*, or
/// `None` where this cannot say.
pub fn point_operands(tree: &Ps1Tree, point: NodeId) -> Option<Vec<NodeId>> {
    let k = kind(tree, point);
    if let Ps1::ExpressionStatement { .. } = k {
        return fault_operand(tree, point).map(|operand| vec![operand]);
    }
    if let Some(pipeline) = k.exit_pipeline() {
        return Some(pipeline.into_iter().collect());
    }
    if let Some(label) = k.jump_label() {
        return Some(label.into_iter().collect());
    }
    match k {
        Ps1::CatchClause { .. } | Ps1::TrapStatement { .. } => Some(Vec::new()),
        Ps1::IfStatement { clauses, .. } => clauses.first().map(|clause| clause.condition.into_iter().collect()),
        Ps1::WhileLoop { condition, .. } | Ps1::DoLoop { condition, .. } => Some(condition.iter().copied().collect()),
        Ps1::ForEachLoop { iterable, .. } => iterable.map(|i| vec![i]),
        Ps1::SwitchStatement { value, clauses, regex, wildcard, file, .. } => {
            if *file || value.is_none() {
                return None;
            }
            let conditions: Vec<NodeId> = clauses.iter().filter_map(|c| c.condition).collect();
            if !conditions.is_empty() && (*regex || *wildcard) {
                return None;
            }
            if conditions.iter().any(|&c| matches!(kind(tree, c), Ps1::ScriptBlock { .. })) {
                return None;
            }
            let mut operands = vec![value.unwrap()];
            operands.extend(conditions);
            Some(operands)
        }
        other if other.is_expression() => Some(vec![point]),
        _ => None,
    }
}

/// `unwrap_assignment_target`: through type-constraint casts and parentheses.
pub fn unwrap_assignment_target(tree: &Ps1Tree, target: Option<NodeId>) -> Option<NodeId> {
    let mut target = target;
    while let Some(t) = target {
        match kind(tree, t) {
            Ps1::ParenExpression { expression } => target = *expression,
            Ps1::CastExpression { operand, .. } => target = *operand,
            _ => break,
        }
    }
    target
}

fn is_variable(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| matches!(kind(tree, n), Ps1::Variable { .. }))
}

/// `assignment_target_variables`: the variables an assignment target writes.
pub fn assignment_target_variables(tree: &Ps1Tree, target: Option<NodeId>) -> Vec<NodeId> {
    let Some(target) = unwrap_assignment_target(tree, target) else {
        return Vec::new();
    };
    match kind(tree, target) {
        Ps1::Variable { .. } => vec![target],
        Ps1::ArrayLiteral { elements } => elements
            .iter()
            .filter_map(|&e| unwrap_assignment_target(tree, Some(e)))
            .filter(|&u| is_variable(tree, Some(u)))
            .collect(),
        _ => Vec::new(),
    }
}

/// `assignment_target_is_all_variables`.
pub fn assignment_target_is_all_variables(tree: &Ps1Tree, target: Option<NodeId>) -> bool {
    let Some(target) = unwrap_assignment_target(tree, target) else {
        return false;
    };
    match kind(tree, target) {
        Ps1::Variable { .. } => true,
        Ps1::ArrayLiteral { elements } => {
            elements.iter().all(|&e| is_variable(tree, unwrap_assignment_target(tree, Some(e))))
        }
        _ => false,
    }
}

/// `_evaluation_children`.
fn evaluation_children(tree: &Ps1Tree, node: NodeId) -> Vec<NodeId> {
    match kind(tree, node) {
        Ps1::AssignmentExpression { value: Some(value), .. } => {
            let value = *value;
            let mut out = vec![value];
            out.extend(tree.children(node).into_iter().filter(|&c| c != value));
            out
        }
        Ps1::CommandInvocation { .. } => {
            let mut out = Vec::new();
            let mut blocks = Vec::new();
            for child in tree.children(node) {
                let value = match kind(tree, child) {
                    Ps1::CommandArgument { value, .. } => *value,
                    _ => Some(child),
                };
                if value.is_some_and(|v| matches!(kind(tree, v), Ps1::ScriptBlock { .. })) {
                    blocks.push(child);
                } else {
                    out.push(child);
                }
            }
            out.extend(blocks);
            out
        }
        _ => tree.children(node),
    }
}

/// The generator `in_evaluation_order`: the children of a node are read when the generator is
/// resumed after it, as in the reference.
pub struct EvaluationOrder {
    stack: Vec<NodeId>,
    pending: Option<NodeId>,
}

impl EvaluationOrder {
    pub fn new(node: NodeId) -> EvaluationOrder {
        EvaluationOrder { stack: vec![node], pending: None }
    }

    pub fn next(&mut self, tree: &Ps1Tree) -> Option<NodeId> {
        if let Some(previous) = self.pending.take() {
            self.stack.extend(evaluation_children(tree, previous).into_iter().rev());
        }
        let current = self.stack.pop()?;
        self.pending = Some(current);
        Some(current)
    }
}

/// `in_evaluation_order`: the subtree of `node` in the order PowerShell evaluates it.
pub fn in_evaluation_order(tree: &Ps1Tree, node: NodeId) -> Vec<NodeId> {
    let mut order = EvaluationOrder::new(node);
    let mut out = Vec::new();
    while let Some(n) = order.next(tree) {
        out.push(n);
    }
    out
}

/// `assignment_of`: the assignment whose target *node* occupies.
pub fn assignment_of(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    let mut cursor = node;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        if !matches!(kind(tree, p), Ps1::CastExpression { .. } | Ps1::ParenExpression { .. } | Ps1::ArrayLiteral { .. }) {
            break;
        }
        cursor = p;
        parent = tree.parent(cursor);
    }
    let p = parent?;
    match kind(tree, p) {
        Ps1::AssignmentExpression { target, .. } if *target == Some(cursor) => Some(p),
        _ => None,
    }
}

/// `Ps1StoredValue`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredValue {
    pub value: Option<NodeId>,
    pub constraint: Option<String>,
}

/// `stored_value`: what the plain assignment *var* is a target of stores into it.
pub fn stored_value(tree: &Ps1Tree, var: NodeId) -> Option<StoredValue> {
    let assignment = assignment_of(tree, var)?;
    let (operator, target, value) = match kind(tree, assignment) {
        Ps1::AssignmentExpression { operator, target, value } => (operator.clone(), *target, *value),
        _ => return None,
    };
    if operator != "=" {
        return None;
    }
    let value = value?;
    let constraint = target_constraint(tree, var);
    let mut cursor = var;
    let mut slot: Option<usize> = None;
    while let Some(parent) = tree.parent(cursor) {
        if parent == assignment {
            break;
        }
        if let Ps1::ArrayLiteral { elements } = kind(tree, parent) {
            if slot.is_some() {
                return Some(StoredValue { value: None, constraint });
            }
            slot = elements.iter().position(|&e| e == cursor);
        }
        cursor = parent;
    }
    let Some(slot) = slot else {
        return Some(StoredValue { value: Some(value), constraint });
    };
    let written = unwrap_parens(tree, value);
    let targets = target.map(|t| unwrap_parens(tree, t));
    match (kind(tree, written), targets.map(|t| kind(tree, t))) {
        (Ps1::ArrayLiteral { elements: written }, Some(Ps1::ArrayLiteral { elements: targets }))
            if written.len() == targets.len() =>
        {
            Some(StoredValue { value: Some(written[slot]), constraint })
        }
        _ => Some(StoredValue { value: None, constraint }),
    }
}

/// `target_constraint`: the type a constrained assignment target names for *var*.
pub fn target_constraint(tree: &Ps1Tree, var: NodeId) -> Option<String> {
    target_constraints(tree, var).into_iter().next()
}

/// `target_constraints`: every type or attribute a constrained target names, innermost first.
pub fn target_constraints(tree: &Ps1Tree, var: NodeId) -> Vec<String> {
    let Some(assignment) = assignment_of(tree, var) else {
        return Vec::new();
    };
    let mut named = Vec::new();
    let mut parent = tree.parent(var);
    while let Some(p) = parent {
        if p == assignment {
            break;
        }
        if let Ps1::CastExpression { type_name, .. } = kind(tree, p) {
            named.push(type_name.clone());
        }
        parent = tree.parent(p);
    }
    named
}
