//! Inline constant IEX (`Invoke-Expression`) and `[scriptblock]::Create()` calls by parsing the
//! string argument: a port of `refinery.lib.scripts.ps1.deobfuscation.iexinline`.
//!
//! Public API: [`IexInlining`] (`Ps1IexInlining`) and [`spec`].
//!
//! The decoder chain `_try_evaluate` emulates `DeflateStream` and `GZipStream` with Python's
//! `zlib.decompress(data, -15)` and `gzip.decompress`; only success or failure is observable (the
//! reference catches every exception). The raw inflater is a minimal copy of the one in
//! `src/units/compression/zl.rs` (which is not compiled under `scripting-ps1`): the module
//! [`inflate`] below, with the zlib and gzip wrappers taken out; `gzip.decompress` of CPython 3.13
//! is written out on top of it in [`gzip_decompress`].

use indexmap::IndexMap;
use num_traits::Zero;

use crate::scripts::base::{pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::aliasdef::extract_alias_definition;
use crate::scripts::ps1::analysis::blocks::{
    block_invoke_command_runs, reads_one_of, runs_alike_in_the_scope_around_it, Shadowed, CALL_BOUND_VARIABLES,
    PROVENANCE_VARIABLES,
};
use crate::scripts::ps1::analysis::cache::model_cache;
use crate::scripts::ps1::analysis::textops::{dotnet_from_base64, stream_reader_text};
use crate::scripts::ps1::analysis::values::{collect_byte_array, integer_of, is_fault_free, read};
use crate::scripts::ps1::analysis::world::names_taken_over;
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::is_type;
use crate::scripts::ps1::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree};
use crate::scripts::ps1::token::parameter_name;

use super::helpers::{extract_foreach_scriptblock, parsed_code, runs_as_nothing};
use super::removal::RemovalPlans;
use super::substitution::{carried_redirections, substitute, substitute_field, substitute_statements};

/// `_IEX_NAMES`.
const IEX_NAMES: [&str; 2] = ["iex", "invoke-expression"];

/// `_INVOKE_METHODS`.
const INVOKE_METHODS: [&str; 2] = ["invoke", "invokereturnasis"];

type Aliases = IndexMap<String, Option<String>>;

fn is_iex_name(name: &str) -> bool {
    IEX_NAMES.contains(&pystr::lower(name).as_str())
}

/// `_runs_the_command_it_names`.
fn runs_the_command_it_names(tree: &Ps1Tree, cmd: NodeId, shadowed: &Shadowed) -> bool {
    match ast::resolve_command_name(tree, cmd) {
        Some(name) => !shadowed.contains(&name),
        None => true,
    }
}

fn script_body(tree: &Ps1Tree, script: NodeId) -> Vec<NodeId> {
    tree.kind(script).body_list().map(<[NodeId]>::to_vec).unwrap_or_default()
}

/// `_holds_a_using_statement`.
fn holds_a_using_statement(tree: &Ps1Tree, script: NodeId) -> bool {
    script_body(tree, script).into_iter().any(|statement| match tree.kind(statement) {
        Ps1::ExpressionStatement { expression } => ast::is_using_statement(tree, *expression),
        _ => false,
    })
}

/// `_returns_from_the_code`.
fn returns_from_the_code(tree: &Ps1Tree, script: NodeId) -> bool {
    for node in tree.walk(script) {
        if !matches!(tree.kind(node), Ps1::ReturnStatement { .. }) {
            continue;
        }
        let mut cursor = tree.parent(node);
        while let Some(c) = cursor {
            if tree.kind(c).is_code() {
                break;
            }
            cursor = tree.parent(c);
        }
        if cursor == Some(script) {
            return true;
        }
    }
    false
}

/// `_try_extract_invoke_command_body`.
fn try_extract_invoke_command_body(
    tree: &mut Ps1Tree,
    cmd: NodeId,
    shadowed: &Shadowed,
    aliases: &Aliases,
) -> Option<Vec<NodeId>> {
    let Ps1::CommandInvocation { redirections, .. } = tree.kind(cmd) else {
        return None;
    };
    if !redirections.is_empty() {
        return None;
    }
    let mut names = shadowed.clone();
    names.extend(aliases.keys().cloned());
    let (scriptblock, own_scope) = block_invoke_command_runs(tree, cmd, &names)?;
    let body = script_body(tree, scriptblock);
    if body.is_empty() {
        return None;
    }
    if !runs_alike_in_the_scope_around_it(tree, scriptblock, aliases, own_scope) {
        return None;
    }
    Some(body)
}

fn member_string(tree: &Ps1Tree, node: NodeId) -> Option<String> {
    match tree.kind(node) {
        Ps1::MemberAccess { member: None, member_name, .. } | Ps1::InvokeMember { member: None, member_name, .. } => {
            Some(member_name.clone())
        }
        _ => None,
    }
}

/// `_is_execution_context_invoke_script`.
fn is_execution_context_invoke_script(tree: &Ps1Tree, expr: NodeId) -> bool {
    let Ps1::InvokeMember { object, access, arguments, .. } = tree.kind(expr) else {
        return false;
    };
    if *access != AccessKind::Instance {
        return false;
    }
    if !member_string(tree, expr).is_some_and(|m| pystr::lower(&m) == "invokescript") || arguments.len() != 1 {
        return false;
    }
    let Some(mid) = *object else {
        return false;
    };
    let Ps1::MemberAccess { object: root, access: mid_access, .. } = tree.kind(mid) else {
        return false;
    };
    if *mid_access != AccessKind::Instance || !member_string(tree, mid).is_some_and(|m| pystr::lower(&m) == "invokecommand") {
        return false;
    }
    let Some(root) = *root else {
        return false;
    };
    matches!(tree.kind(root), Ps1::Variable { name, .. } if pystr::lower(name) == "executioncontext")
}

/// `_is_command_switch`.
fn is_command_switch(tree: &Ps1Tree, arg: NodeId) -> bool {
    matches!(tree.kind(arg), Ps1::CommandArgument { kind: ArgumentKind::Switch, name, .. } if parameter_name(name).starts_with('c'))
}

/// `_extract_iex_value`: `None` for a call of another shape; `Some(None)` where the argument
/// holds no value.
fn extract_iex_value(tree: &Ps1Tree, cmd: NodeId) -> Option<Option<NodeId>> {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(cmd) else {
        return None;
    };
    let arg = if arguments.len() == 1 {
        arguments[0]
    } else if arguments.len() == 2 && is_command_switch(tree, arguments[0]) {
        arguments[1]
    } else {
        return None;
    };
    if let Ps1::CommandArgument { kind, value, .. } = tree.kind(arg) {
        if *kind != ArgumentKind::Positional {
            return None;
        }
        return Some(*value);
    }
    Some(Some(arg))
}

/// `_is_the_code_of_a_call_running_code`.
fn is_the_code_of_a_call_running_code(tree: &Ps1Tree, node: NodeId, shadowed: &Shadowed) -> bool {
    let Some(paren) = tree.parent(node) else {
        return false;
    };
    if !matches!(tree.kind(paren), Ps1::ParenExpression { .. }) {
        return false;
    }
    let mut holder = tree.parent(paren);
    if let Some(h) = holder {
        if matches!(tree.kind(h), Ps1::CommandArgument { .. }) {
            holder = tree.parent(h);
        }
    }
    let Some(holder) = holder else {
        return false;
    };
    if !matches!(tree.kind(holder), Ps1::CommandInvocation { .. }) {
        return false;
    }
    match ast::get_command_name(tree, holder) {
        Some(name) => {
            is_iex_name(&name)
                && runs_the_command_it_names(tree, holder, shadowed)
                && extract_iex_value(tree, holder) == Some(Some(paren))
        }
        None => false,
    }
}

/// `_try_extract_scriptblock_create_arg`.
fn try_extract_scriptblock_create_arg(tree: &Ps1Tree, expr: NodeId) -> Option<NodeId> {
    if !ast::is_scriptblock_create(tree, expr) {
        return None;
    }
    match tree.kind(expr) {
        Ps1::InvokeMember { arguments, .. } if arguments.len() == 1 => Some(arguments[0]),
        _ => None,
    }
}

/// `_opens_to_decompress`.
fn opens_to_decompress(tree: &mut Ps1Tree, mode: NodeId) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = opens_to_decompress_inner(tree, mode);
    tree.leave(1);
    result
}

fn opens_to_decompress_inner(tree: &mut Ps1Tree, mode: NodeId) -> bool {
    if let Ps1::ParenExpression { expression: Some(inner) } = tree.kind(mode) {
        let inner = *inner;
        return opens_to_decompress(tree, inner);
    }
    if let Ps1::MemberAccess { object: Some(object), access: AccessKind::Static, .. } = tree.kind(mode) {
        if let Ps1::TypeExpression { name } = tree.kind(*object) {
            if is_type(name.as_str(), "System.IO.Compression.CompressionMode") {
                return ast::get_member_name(tree, mode).is_some_and(|name| pystr::lower(&name) == "decompress");
            }
        }
    }
    if let Some(text) = ast::string_value(tree, Some(mode)) {
        return pystr::lower(pystr::strip(&text)) == "decompress";
    }
    integer_of(&read(tree, Some(mode))).is_some_and(|v| v.is_zero())
}

/// A value of the decoder chain: `str | bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Str(String),
    Bytes(Vec<u8>),
}

type Bindings = IndexMap<String, Value>;

/// `_try_evaluate`.
fn try_evaluate(tree: &mut Ps1Tree, expr: NodeId, bindings: Option<&Bindings>, shadowed: &Shadowed) -> Option<Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = try_evaluate_inner(tree, expr, bindings, shadowed);
    tree.leave(1);
    result
}

fn try_evaluate_inner(tree: &mut Ps1Tree, expr: NodeId, bindings: Option<&Bindings>, shadowed: &Shadowed) -> Option<Value> {
    match tree.kind(expr).clone() {
        Ps1::StringLiteral { value, .. } => return Some(Value::Str(value)),
        Ps1::ParenExpression { expression: Some(inner) } => return try_evaluate(tree, inner, bindings, shadowed),
        Ps1::SubExpression { body } => {
            if body.len() == 1 {
                if let Ps1::ExpressionStatement { expression: Some(inner) } = tree.kind(body[0]) {
                    let inner = *inner;
                    return try_evaluate(tree, inner, bindings, shadowed);
                }
            }
            return None;
        }
        Ps1::Variable { name, .. } => {
            if let Some(bindings) = bindings {
                if let Some(value) = bindings.get(&pystr::lower(&name)) {
                    return Some(value.clone());
                }
            }
            return None;
        }
        Ps1::ArrayLiteral { .. } | Ps1::ArrayExpression { .. } => {
            return collect_byte_array(tree, Some(expr)).map(Value::Bytes);
        }
        Ps1::BinaryExpression { left: Some(left), operator, right: Some(right) } if operator == "+" => {
            let left = try_evaluate(tree, left, bindings, shadowed);
            let right = try_evaluate(tree, right, bindings, shadowed);
            if let (Some(Value::Str(l)), Some(Value::Str(r))) = (left, right) {
                return Some(Value::Str(l + &r));
            }
            return None;
        }
        Ps1::InvokeMember { object, member: None, member_name, arguments, access } => {
            let member = pystr::lower(&member_name);
            if access == AccessKind::Static && member == "frombase64string" && arguments.len() == 1 {
                let is_convert = object
                    .is_some_and(|o| matches!(tree.kind(o), Ps1::TypeExpression { name } if is_type(name.as_str(), "System.Convert")));
                if is_convert {
                    if let Some(sv) = ast::string_value(tree, Some(arguments[0])) {
                        return dotnet_from_base64(&sv).map(Value::Bytes);
                    }
                }
            }
            if access == AccessKind::Instance && member == "readtoend" && arguments.is_empty() {
                if let Some(object) = object {
                    return try_evaluate(tree, object, bindings, shadowed);
                }
            }
            return None;
        }
        Ps1::CastExpression { type_name, operand: Some(operand) } => {
            let tn = ast::normalize_dotnet_type_name(&type_name);
            if tn == "io.memorystream" {
                return try_evaluate(tree, operand, bindings, shadowed);
            }
            if tn == "byte[]" {
                return collect_byte_array(tree, Some(expr)).map(Value::Bytes);
            }
            return None;
        }
        Ps1::CommandInvocation { .. } => {
            let (type_name, ctor_args) = ast::extract_new_object(tree, expr)?;
            let tn = ast::normalize_dotnet_type_name(&type_name);
            if tn == "io.memorystream" && !ctor_args.is_empty() {
                return try_evaluate(tree, ctor_args[0], bindings, shadowed);
            }
            if tn == "io.compression.deflatestream" || tn == "io.compression.gzipstream" {
                if !(ctor_args.len() == 2 || ctor_args.len() == 3) || !opens_to_decompress(tree, ctor_args[1]) {
                    return None;
                }
                let data = try_evaluate(tree, ctor_args[0], bindings, shadowed);
                if let Some(Value::Bytes(data)) = data {
                    let decoded =
                        if tn == "io.compression.gzipstream" { gzip_decompress(&data) } else { zlib_decompress_raw(&data) };
                    return decoded.map(Value::Bytes);
                }
                // The reference falls through to the checks below, none of which matches.
                return None;
            }
            if tn == "io.streamreader" && (ctor_args.len() == 1 || ctor_args.len() == 2) {
                let Some(Value::Bytes(data)) = try_evaluate(tree, ctor_args[0], bindings, shadowed) else {
                    return None;
                };
                if ctor_args.len() == 1 {
                    return stream_reader_text(&data, "utf8").map(Value::Str);
                }
                let unwrapped = ast::unwrap_parens(tree, ctor_args[1]);
                let encoding = ast::encoding_property(tree, Some(unwrapped))?;
                return stream_reader_text(&data, &encoding).map(Value::Str);
            }
            return None;
        }
        Ps1::Pipeline { .. } => return try_evaluate_pipeline(tree, expr, bindings, shadowed),
        _ => {}
    }
    None
}

/// `_try_evaluate_pipeline`.
fn try_evaluate_pipeline(tree: &mut Ps1Tree, node: NodeId, bindings: Option<&Bindings>, shadowed: &Shadowed) -> Option<Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = try_evaluate_pipeline_inner(tree, node, bindings, shadowed);
    tree.leave(1);
    result
}

fn try_evaluate_pipeline_inner(
    tree: &mut Ps1Tree,
    node: NodeId,
    bindings: Option<&Bindings>,
    shadowed: &Shadowed,
) -> Option<Value> {
    let Ps1::Pipeline { elements } = tree.kind(node).clone() else {
        return None;
    };
    let (&first, rest) = elements.split_first()?;
    let Ps1::PipelineElement { expression: Some(first_expr), .. } = tree.kind(first) else {
        return None;
    };
    let first_expr = *first_expr;
    let mut value = try_evaluate(tree, first_expr, bindings, shadowed)?;
    for &elem in rest {
        let Ps1::PipelineElement { expression, .. } = tree.kind(elem) else {
            return None;
        };
        let expression = (*expression)?;
        let script_block = extract_foreach_scriptblock(tree, expression, shadowed)?;
        let body = script_body(tree, script_block);
        if body.len() != 1 {
            return None;
        }
        let stmt = body[0];
        let inner_expr = match tree.kind(stmt) {
            Ps1::ExpressionStatement { expression } => *expression,
            kind if kind.is_expression() => Some(stmt),
            _ => return None,
        };
        let inner_expr = inner_expr?;
        let mut stage: Bindings = bindings.cloned().unwrap_or_default();
        stage.insert("_".to_string(), value);
        value = try_evaluate(tree, inner_expr, Some(&stage), shadowed)?;
    }
    Some(value)
}

/// `_resolve_to_string`.
fn resolve_to_string(tree: &mut Ps1Tree, expr: Option<NodeId>, shadowed: &Shadowed) -> Option<String> {
    if let Some(s) = ast::string_value(tree, expr) {
        return Some(s);
    }
    match try_evaluate(tree, expr?, None, shadowed) {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

/// `_try_extract_scriptblock_create_from_statement`.
fn try_extract_scriptblock_create_from_statement(tree: &Ps1Tree, expr: NodeId) -> Option<NodeId> {
    match tree.kind(expr) {
        Ps1::CommandInvocation { name, arguments, invocation_operator, redirections } if invocation_operator == "&" => {
            if !arguments.is_empty() || !redirections.is_empty() {
                return None;
            }
            let mut name = *name;
            if let Some(n) = name {
                if let Ps1::ParenExpression { expression } = tree.kind(n) {
                    name = *expression;
                }
            }
            try_extract_scriptblock_create_arg(tree, name?)
        }
        Ps1::InvokeMember { object, arguments, access, .. } => {
            if *access == AccessKind::Instance
                && member_string(tree, expr).is_some_and(|m| INVOKE_METHODS.contains(&pystr::lower(&m).as_str()))
                && object.is_some()
                && arguments.is_empty()
            {
                return try_extract_scriptblock_create_arg(tree, object.unwrap());
            }
            if is_execution_context_invoke_script(tree, expr) {
                if let Ps1::InvokeMember { arguments, .. } = tree.kind(expr) {
                    return Some(arguments[0]);
                }
            }
            None
        }
        _ => None,
    }
}

fn expression_of(tree: &Ps1Tree, stmt: NodeId) -> Option<NodeId> {
    match tree.kind(stmt) {
        Ps1::ExpressionStatement { expression } => *expression,
        _ => None,
    }
}

/// `Ps1IexInlining`.
#[derive(Default)]
pub struct IexInlining {
    state: TransformerState,
    shadowed: Shadowed,
    aliases: Aliases,
}

/// The transformer class `Ps1IexInlining`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1IexInlining", || Box::new(IexInlining::default()))
}

impl Transformer<Ps1> for IexInlining {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let cache = model_cache(&mut self.state, tree, node);
        let shadowed = cache.with(|c| c.closed_world(tree).shadowed_names().clone());
        let aliases = cache.with(|c| (*c.commands(tree).alias_targets()).clone());
        if tree.failed() {
            tree.leave(1);
            return None;
        }
        self.shadowed = shadowed;
        self.aliases = aliases;
        self.inline_statements(tree, node);
        if !tree.failed() {
            self.inline_expressions(tree, node);
        }
        if !tree.failed() {
            self.delete_code_that_runs_as_nothing(tree, node);
        }
        tree.leave(1);
        None
    }
}

impl IexInlining {
    /// `_took_in`.
    fn took_in(&mut self, tree: &Ps1Tree, code: &[NodeId]) {
        for &part in code {
            let mut taken: Vec<String> = names_taken_over(tree, part).into_iter().collect();
            // A Python set of strings: its order is not observable here, sorted for determinism.
            taken.sort();
            for name in taken {
                self.shadowed.insert(name.clone());
                self.aliases.insert(name, None);
            }
            for node in tree.walk(part) {
                if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
                    if let Some(alias) = extract_alias_definition(tree, node) {
                        self.aliases.insert(alias.name, None);
                    }
                }
            }
        }
    }

    /// `_delete_code_that_runs_as_nothing`.
    fn delete_code_that_runs_as_nothing(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let mut plans: Option<RemovalPlans> = None;
        for container in tree.walk(node) {
            let Some(body) = ast::get_body(tree, container).map(<[NodeId]>::to_vec) else {
                continue;
            };
            for statement in body {
                let Ps1::ExpressionStatement { expression } = tree.kind(statement) else {
                    continue;
                };
                if expression.is_some_and(|e| matches!(tree.kind(e), Ps1::AssignmentExpression { .. })) {
                    continue;
                }
                if !carried_redirections(tree, &[statement]).is_empty() {
                    continue;
                }
                let shadowed = self.shadowed.clone();
                let mut code = Self::try_extract_iex_string(tree, statement, &shadowed);
                if code.is_none() {
                    code = Self::try_extract_piped_iex_string(tree, statement, &shadowed);
                }
                let Some(code) = code else {
                    continue;
                };
                if !runs_as_nothing(tree, &code) {
                    continue;
                }
                if plans.is_none() {
                    let cache = model_cache(&mut self.state, tree, node);
                    let (handlers, error_state) = cache.with(|c| (c.handlers(tree), c.error_state(tree)));
                    plans = Some(RemovalPlans::new(handlers, false, error_state, true));
                }
                if let Some(plans) = plans.as_mut() {
                    plans.propose(tree, statement, Vec::new(), true);
                }
            }
        }
        if let Some(mut plans) = plans {
            if plans.commit(tree) {
                self.mark_changed(tree);
            }
        }
    }

    /// `_inline_statements`.
    fn inline_statements(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        for container in tree.walk(node) {
            if tree.failed() {
                return;
            }
            let Some(body) = ast::get_body(tree, container).map(<[NodeId]>::to_vec) else {
                continue;
            };
            let mut spliced: Vec<(NodeId, Vec<NodeId>)> = Vec::new();
            for statement in body {
                let Some(parsed) = self.try_resolve_inline(tree, statement) else {
                    continue;
                };
                match Self::assignment_of(tree, statement) {
                    None => {
                        self.took_in(tree, &parsed);
                        spliced.push((statement, parsed));
                    }
                    Some(assignment) => {
                        if Self::bind(tree, assignment, &parsed) {
                            self.took_in(tree, &parsed);
                            self.mark_changed(tree);
                        }
                    }
                }
            }
            if !spliced.is_empty() && !substitute_statements(tree, container, spliced).is_empty() {
                self.mark_changed(tree);
            }
        }
    }

    /// `_assignment_of`.
    fn assignment_of(tree: &Ps1Tree, statement: NodeId) -> Option<NodeId> {
        let expression = expression_of(tree, statement)?;
        matches!(tree.kind(expression), Ps1::AssignmentExpression { .. }).then_some(expression)
    }

    /// `_bind`.
    fn bind(tree: &mut Ps1Tree, assignment: NodeId, parsed: &[NodeId]) -> bool {
        if parsed.len() != 1 {
            return false;
        }
        let Some(expression) = expression_of(tree, parsed[0]) else {
            return false;
        };
        substitute_field(tree, assignment, "value", Some(expression))
    }

    /// `_try_resolve_inline`.
    fn try_resolve_inline(&mut self, tree: &mut Ps1Tree, stmt: NodeId) -> Option<Vec<NodeId>> {
        let shadowed = self.shadowed.clone();
        let mut code = Self::try_extract_iex_string(tree, stmt, &shadowed);
        if code.is_none() {
            code = Self::try_extract_piped_iex_string(tree, stmt, &shadowed);
        }
        if let Some(code) = code {
            return Self::try_parse(tree, &code);
        }
        if let Some(code) = Self::try_extract_scriptblock_create_string(tree, stmt, &shadowed) {
            let called = expression_of(tree, stmt).is_some_and(|e| matches!(tree.kind(e), Ps1::CommandInvocation { .. }));
            return self.splice_or_call(tree, &code, called);
        }
        self.try_extract_invoke_command(tree, stmt)
    }

    /// `_inline_expressions`.
    fn inline_expressions(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        for expr in tree.walk(node) {
            if tree.failed() {
                return;
            }
            let parent_is_statement =
                tree.parent(expr).is_some_and(|p| matches!(tree.kind(p), Ps1::ExpressionStatement { .. }));
            let replacement = match tree.kind(expr) {
                Ps1::CommandInvocation { .. } => {
                    if parent_is_statement {
                        continue;
                    }
                    self.try_inline_expression(tree, expr)
                }
                Ps1::InvokeMember { .. } => {
                    if parent_is_statement {
                        continue;
                    }
                    self.try_inline_scriptblock_create_expression(tree, expr)
                }
                _ => continue,
            };
            let Some(replacement) = replacement else {
                continue;
            };
            if !substitute(tree, expr, replacement, &[]) {
                continue;
            }
            self.took_in(tree, &[replacement]);
            self.mark_changed(tree);
        }
    }

    /// `_try_inline_expression`.
    fn try_inline_expression(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let shadowed = self.shadowed.clone();
        let parsed = if let Some(sb_arg) = try_extract_scriptblock_create_from_statement(tree, node) {
            let code = resolve_to_string(tree, Some(sb_arg), &shadowed);
            match code {
                None => None,
                Some(code) => self.try_parse_in_a_scope_of_its_own(tree, &code),
            }
        } else {
            let name = ast::get_command_name(tree, node)?;
            if !is_iex_name(&name) {
                return None;
            }
            if !runs_the_command_it_names(tree, node, &shadowed) {
                return None;
            }
            let val = extract_iex_value(tree, node)?;
            let code = resolve_to_string(tree, val, &shadowed);
            match code {
                None => None,
                Some(code) => Self::try_parse(tree, &code),
            }
        };
        let parsed = parsed?;
        if parsed.len() != 1 {
            return None;
        }
        let stmt = parsed[0];
        if let Some(expression) = expression_of(tree, stmt) {
            if is_fault_free(tree, Some(expression)) || is_the_code_of_a_call_running_code(tree, node, &shadowed) {
                return Some(expression);
            }
        }
        Some(tree.add(Ps1::SubExpression { body: vec![stmt] }))
    }

    /// `_try_inline_scriptblock_create_expression`.
    fn try_inline_scriptblock_create_expression(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let sb_arg = if is_execution_context_invoke_script(tree, node) {
            match tree.kind(node) {
                Ps1::InvokeMember { arguments, .. } => Some(arguments[0]),
                _ => None,
            }
        } else {
            let Ps1::InvokeMember { object, arguments, access, .. } = tree.kind(node) else {
                return None;
            };
            if *access == AccessKind::Instance
                && member_string(tree, node).is_some_and(|m| INVOKE_METHODS.contains(&pystr::lower(&m).as_str()))
                && object.is_some()
                && arguments.is_empty()
            {
                try_extract_scriptblock_create_arg(tree, object.unwrap())
            } else {
                return None;
            }
        };
        let sb_arg = sb_arg?;
        let shadowed = self.shadowed.clone();
        let code = resolve_to_string(tree, Some(sb_arg), &shadowed)?;
        let parsed = self.try_parse_in_a_scope_of_its_own(tree, &code)?;
        if parsed.len() != 1 {
            return None;
        }
        expression_of(tree, parsed[0])
    }

    /// `_is_bare_iex`.
    fn is_bare_iex(tree: &Ps1Tree, cmd: Option<NodeId>, shadowed: &Shadowed) -> bool {
        let Some(cmd) = cmd else {
            return false;
        };
        let Ps1::CommandInvocation { arguments, .. } = tree.kind(cmd) else {
            return false;
        };
        let Some(name) = ast::get_command_name(tree, cmd) else {
            return false;
        };
        if !is_iex_name(&name) || !runs_the_command_it_names(tree, cmd, shadowed) {
            return false;
        }
        arguments.is_empty() || (arguments.len() == 1 && is_command_switch(tree, arguments[0]))
    }

    /// `_try_extract_iex_string`.
    fn try_extract_iex_string(tree: &mut Ps1Tree, stmt: NodeId, shadowed: &Shadowed) -> Option<String> {
        let cmd = expression_of(tree, stmt)?;
        if !matches!(tree.kind(cmd), Ps1::CommandInvocation { .. }) {
            return None;
        }
        let name = ast::get_command_name(tree, cmd)?;
        if !is_iex_name(&name) || !runs_the_command_it_names(tree, cmd, shadowed) {
            return None;
        }
        let val = extract_iex_value(tree, cmd)?;
        resolve_to_string(tree, val, shadowed)
    }

    /// `_try_extract_piped_iex_string`.
    fn try_extract_piped_iex_string(tree: &mut Ps1Tree, stmt: NodeId, shadowed: &Shadowed) -> Option<String> {
        let Ps1::ExpressionStatement { expression } = tree.kind(stmt) else {
            return None;
        };
        let mut pipeline = (*expression)?;
        if let Ps1::AssignmentExpression { value, .. } = tree.kind(pipeline) {
            pipeline = (*value)?;
        }
        let Ps1::Pipeline { elements } = tree.kind(pipeline) else {
            return None;
        };
        if elements.len() < 2 {
            return None;
        }
        let last = *elements.last().unwrap();
        let last_expression = match tree.kind(last) {
            Ps1::PipelineElement { expression, .. } => *expression,
            _ => None,
        };
        if !Self::is_bare_iex(tree, last_expression, shadowed) {
            return None;
        }
        if elements.len() != 2 {
            return None;
        }
        let source = match tree.kind(elements[0]) {
            Ps1::PipelineElement { expression, .. } => (*expression)?,
            _ => return None,
        };
        resolve_to_string(tree, Some(source), shadowed)
    }

    /// `_try_extract_scriptblock_create_string`.
    fn try_extract_scriptblock_create_string(tree: &mut Ps1Tree, stmt: NodeId, shadowed: &Shadowed) -> Option<String> {
        let expr = expression_of(tree, stmt)?;
        let sb_arg = try_extract_scriptblock_create_from_statement(tree, expr)?;
        resolve_to_string(tree, Some(sb_arg), shadowed)
    }

    /// `_try_extract_invoke_command`.
    fn try_extract_invoke_command(&mut self, tree: &mut Ps1Tree, stmt: NodeId) -> Option<Vec<NodeId>> {
        let cmd = expression_of(tree, stmt)?;
        if !matches!(tree.kind(cmd), Ps1::CommandInvocation { .. }) {
            return None;
        }
        let shadowed = self.shadowed.clone();
        try_extract_invoke_command_body(tree, cmd, &shadowed, &self.aliases)
    }

    /// `_try_parse`.
    fn try_parse(tree: &mut Ps1Tree, code: &str) -> Option<Vec<NodeId>> {
        let parsed = parsed_code(tree, code)?;
        let body = script_body(tree, parsed);
        if body.is_empty() || ast::get_param_block(tree, parsed).is_some() {
            return None;
        }
        if holds_a_using_statement(tree, parsed) || returns_from_the_code(tree, parsed) {
            return None;
        }
        Some(body)
    }

    /// `_try_parse_in_a_scope_of_its_own`.
    fn try_parse_in_a_scope_of_its_own(&mut self, tree: &mut Ps1Tree, code: &str) -> Option<Vec<NodeId>> {
        let parsed = parsed_code(tree, code)?;
        let body = script_body(tree, parsed);
        if body.is_empty() || holds_a_using_statement(tree, parsed) {
            return None;
        }
        if !runs_alike_in_the_scope_around_it(tree, parsed, &self.aliases, true) {
            return None;
        }
        Some(body)
    }

    /// `_runs_alike_as_a_block`.
    fn runs_alike_as_a_block(tree: &Ps1Tree, parsed: NodeId, called: bool) -> bool {
        let mut names: Vec<&str> = PROVENANCE_VARIABLES.to_vec();
        if !called {
            if ast::get_param_block(tree, parsed).is_some() || !ast::get_named_blocks(tree, parsed).is_empty() {
                return false;
            }
            names.extend(CALL_BOUND_VARIABLES);
        }
        !tree.walk(parsed).into_iter().any(|node| reads_one_of(tree, node, &names))
    }

    /// `_splice_or_call`.
    fn splice_or_call(&mut self, tree: &mut Ps1Tree, code: &str, called: bool) -> Option<Vec<NodeId>> {
        let parsed = parsed_code(tree, code)?;
        let body = script_body(tree, parsed);
        if body.is_empty() && ast::get_named_blocks(tree, parsed).is_empty() {
            return None;
        }
        if holds_a_using_statement(tree, parsed) {
            return None;
        }
        if !body.is_empty() && runs_alike_in_the_scope_around_it(tree, parsed, &self.aliases, true) {
            return Some(body);
        }
        if !Self::runs_alike_as_a_block(tree, parsed, called) {
            return None;
        }
        let code = tree.kind(parsed).code()?;
        let block = Ps1::ScriptBlock {
            param_block: code.param_block,
            begin_block: code.begin_block,
            process_block: code.process_block,
            end_block: code.end_block,
            dynamicparam_block: code.dynamicparam_block,
            body,
        };
        let block = tree.add(block);
        let call = tree.add(Ps1::CommandInvocation {
            name: Some(block),
            arguments: Vec::new(),
            invocation_operator: "&".to_string(),
            redirections: Vec::new(),
        });
        let statement = tree.add(Ps1::ExpressionStatement { expression: Some(call) });
        Some(vec![statement])
    }
}

/// `zlib.decompress(data, -15)`: `None` where it raises.
pub fn zlib_decompress_raw(data: &[u8]) -> Option<Vec<u8>> {
    let mut inflater = inflate::Inflater::new(data, inflate::ONE_SHOT_BLOCK);
    match inflater.feed(data.len()) {
        Ok(inflate::Outcome::Eof) => Some(inflater.out),
        // Z_BUF_ERROR: "incomplete or truncated stream".
        Ok(inflate::Outcome::More) => None,
        Err(_) => None,
    }
}

/// `gzip.decompress(data)` of CPython 3.13: `None` where it raises.
pub fn gzip_decompress(data: &[u8]) -> Option<Vec<u8>> {
    let mut members: Vec<u8> = Vec::new();
    let mut data: &[u8] = data;
    loop {
        // `_read_gzip_header`
        if data.is_empty() {
            return Some(members);
        }
        if data.len() < 2 || data[0] != 0x1F || data[1] != 0x8B {
            return None;
        }
        if data.len() < 10 {
            return None;
        }
        let method = data[2];
        let flag = data[3];
        if method != 8 {
            return None;
        }
        let mut pos = 10usize;
        if flag & 4 != 0 {
            if data.len() - pos < 2 {
                return None;
            }
            let extra = data[pos] as usize | (data[pos + 1] as usize) << 8;
            pos += 2;
            if data.len() - pos < extra {
                return None;
            }
            pos += extra;
        }
        for bit in [8u8, 16] {
            if flag & bit != 0 {
                while pos < data.len() {
                    let byte = data[pos];
                    pos += 1;
                    if byte == 0 {
                        break;
                    }
                }
            }
        }
        if flag & 2 != 0 {
            if data.len() - pos < 2 {
                return None;
            }
            pos += 2;
        }
        // `zlib.decompressobj(wbits=-15).decompress(data[pos:])`
        let rest = &data[pos..];
        let mut inflater = inflate::Inflater::new(rest, inflate::OBJECT_BLOCK);
        match inflater.feed(rest.len()) {
            Err(_) => return None,
            Ok(inflate::Outcome::More) => return None,
            Ok(inflate::Outcome::Eof) => {}
        }
        let unused = &rest[inflater.end..];
        if unused.len() < 8 {
            return None;
        }
        let crc = u32::from_le_bytes([unused[0], unused[1], unused[2], unused[3]]);
        let length = u32::from_le_bytes([unused[4], unused[5], unused[6], unused[7]]);
        if crc != crate::digest::crc32(&inflater.out) {
            return None;
        }
        if length != (inflater.out.len() as u64 & 0xFFFF_FFFF) as u32 {
            return None;
        }
        members.extend_from_slice(&inflater.out);
        let tail = &unused[8..];
        let skip = tail.iter().take_while(|&&b| b == 0).count();
        data = &tail[skip..];
    }
}

/// A raw (`wbits=-15`) inflater that behaves like zlib: copied from `src/units/compression/zl.rs`
/// (`Inflater`), reduced to raw streams.
mod inflate {
    const LENGTH_BASE: [u16; 29] =
        [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    const CODE_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    /// The sizes of the blocks in which CPython collects the output (`BUFFER_BLOCK_SIZE`); the
    /// first block of a one-shot `zlib.decompress` is its `bufsize` (16 KiB) instead.
    const OUTPUT_BLOCKS: [usize; 17] = [
        32 << 10,
        64 << 10,
        256 << 10,
        1 << 20,
        4 << 20,
        8 << 20,
        16 << 20,
        16 << 20,
        32 << 20,
        32 << 20,
        32 << 20,
        32 << 20,
        64 << 20,
        64 << 20,
        128 << 20,
        128 << 20,
        256 << 20,
    ];

    /// The first output block of `zlib.decompress`.
    pub const ONE_SHOT_BLOCK: usize = 16 << 10;
    /// The first output block of `decompressobj().decompress`.
    pub const OBJECT_BLOCK: usize = 32 << 10;

    const WBITS: u32 = 15;

    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Codes,
        Lens,
        Dists,
    }

    #[derive(Default, Clone)]
    struct Huffman {
        count: [u16; 16],
        symbol: Vec<u16>,
        incomplete: bool,
    }

    impl Huffman {
        fn new(lens: &[u8], kind: Kind) -> Option<Huffman> {
            let mut h = Huffman::default();
            for l in lens {
                h.count[*l as usize] += 1;
            }
            h.count[0] = 0;
            let max = (1..16).rev().find(|l| h.count[*l] != 0).unwrap_or(0);
            if max == 0 {
                h.incomplete = true;
                return Some(h);
            }
            let mut left: i32 = 1;
            for len in 1..16 {
                left <<= 1;
                left -= h.count[len] as i32;
                if left < 0 {
                    return None;
                }
            }
            if left > 0 {
                if kind == Kind::Codes || max != 1 {
                    return None;
                }
                h.incomplete = true;
            }
            let mut offs = [0u16; 16];
            for len in 1..15 {
                offs[len + 1] = offs[len] + h.count[len];
            }
            h.symbol = vec![0; lens.len()];
            for (sym, l) in lens.iter().enumerate() {
                if *l != 0 {
                    h.symbol[offs[*l as usize] as usize] = sym as u16;
                    offs[*l as usize] += 1;
                }
            }
            Some(h)
        }
    }

    enum Decoded {
        Symbol(u16),
        Invalid,
        Need,
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Mode {
        Type,
        StoredLen,
        Stored,
        Codes,
        Match,
        Done,
    }

    enum Step {
        Go,
        Need,
        Fail(&'static str),
    }

    pub enum Outcome {
        Eof,
        More,
    }

    pub struct Inflater<'a> {
        data: &'a [u8],
        limit: usize,
        pos: usize,
        mode: Mode,
        last: bool,
        pub out: Vec<u8>,
        base: usize,
        block_end: usize,
        block_index: usize,
        first_block: usize,
        whave: usize,
        stored_left: usize,
        match_left: usize,
        match_dist: usize,
        lencode: Huffman,
        distcode: Huffman,
        pub end: usize,
    }

    impl<'a> Inflater<'a> {
        pub fn new(data: &'a [u8], first_block: usize) -> Inflater<'a> {
            Inflater {
                data,
                limit: 0,
                pos: 0,
                mode: Mode::Type,
                last: false,
                out: Vec::new(),
                base: 0,
                block_end: 0,
                block_index: 0,
                first_block,
                whave: 0,
                stored_left: 0,
                match_left: 0,
                match_dist: 0,
                lencode: Huffman::default(),
                distcode: Huffman::default(),
                end: 0,
            }
        }

        fn have(&self, cursor: usize, bits: usize) -> bool {
            cursor + bits <= self.limit * 8
        }

        fn peek(&self, cursor: usize, bits: usize) -> u32 {
            let mut value = 0u32;
            for k in 0..bits {
                let at = cursor + k;
                value |= (((self.data[at >> 3] >> (at & 7)) & 1) as u32) << k;
            }
            value
        }

        fn decode(&self, code: &Huffman, cursor: &mut usize) -> Decoded {
            let mut value: i32 = 0;
            let mut first: i32 = 0;
            let mut index: i32 = 0;
            for len in 1..16 {
                if !self.have(*cursor, 1) {
                    return Decoded::Need;
                }
                value |= self.peek(*cursor, 1) as i32;
                *cursor += 1;
                let count = code.count[len] as i32;
                if value - count < first {
                    return Decoded::Symbol(code.symbol[(index + (value - first)) as usize]);
                }
                if code.incomplete {
                    return Decoded::Invalid;
                }
                index += count;
                first += count;
                first <<= 1;
                value <<= 1;
            }
            Decoded::Invalid
        }

        fn invocation(&mut self) {
            let wsize = 1usize << WBITS;
            self.whave = (self.whave + (self.out.len() - self.base)).min(wsize);
            self.base = self.out.len();
        }

        pub fn feed(&mut self, limit: usize) -> std::result::Result<Outcome, &'static str> {
            self.limit = limit;
            let start = self.out.len();
            self.invocation();
            self.block_index = 0;
            self.block_end = start + self.first_block;
            loop {
                if self.out.len() >= self.block_end && self.mode != Mode::Done {
                    self.block_index += 1;
                    let size = OUTPUT_BLOCKS[self.block_index.min(OUTPUT_BLOCKS.len() - 1)];
                    self.block_end = self.out.len() + size;
                    self.invocation();
                }
                match self.step() {
                    Step::Go => {
                        if self.mode == Mode::Done {
                            return Ok(Outcome::Eof);
                        }
                    }
                    Step::Need => return Ok(Outcome::More),
                    Step::Fail(message) => {
                        self.out.truncate(start);
                        return Err(message);
                    }
                }
            }
        }

        fn step(&mut self) -> Step {
            match self.mode {
                Mode::Type => self.block_type(),
                Mode::StoredLen => {
                    if !self.have(self.pos, 32) {
                        return Step::Need;
                    }
                    let len = self.peek(self.pos, 16);
                    let inv = self.peek(self.pos + 16, 16);
                    if len != (inv ^ 0xFFFF) {
                        return Step::Fail("invalid stored block lengths");
                    }
                    self.pos += 32;
                    self.stored_left = len as usize;
                    self.mode = Mode::Stored;
                    Step::Go
                }
                Mode::Stored => {
                    if self.stored_left == 0 {
                        self.mode = Mode::Type;
                        return Step::Go;
                    }
                    let at = self.pos / 8;
                    let copy = self.stored_left.min(self.limit - at).min(self.block_end - self.out.len());
                    if copy == 0 {
                        return Step::Need;
                    }
                    self.out.extend_from_slice(&self.data[at..at + copy]);
                    self.pos += copy * 8;
                    self.stored_left -= copy;
                    Step::Go
                }
                Mode::Codes => self.symbol(),
                Mode::Match => {
                    if self.match_dist > self.out.len() - self.base
                        && self.match_dist - (self.out.len() - self.base) > self.whave
                    {
                        return Step::Fail("invalid distance too far back");
                    }
                    self.copy_match();
                    Step::Go
                }
                Mode::Done => Step::Go,
            }
        }

        fn block_type(&mut self) -> Step {
            if self.last {
                self.pos = (self.pos + 7) & !7;
                self.mode = Mode::Done;
                self.end = self.pos / 8;
                return Step::Go;
            }
            if !self.have(self.pos, 3) {
                return Step::Need;
            }
            let last = self.peek(self.pos, 1) != 0;
            match self.peek(self.pos + 1, 2) {
                0 => {
                    self.last = last;
                    self.pos = (self.pos + 3 + 7) & !7;
                    self.mode = Mode::StoredLen;
                    Step::Go
                }
                1 => {
                    let mut lens = [8u8; 288];
                    lens[144..256].fill(9);
                    lens[256..280].fill(7);
                    self.lencode = Huffman::new(&lens, Kind::Lens).unwrap();
                    self.distcode = Huffman::new(&[5u8; 32], Kind::Dists).unwrap();
                    self.last = last;
                    self.pos += 3;
                    self.mode = Mode::Codes;
                    Step::Go
                }
                2 => self.table(last),
                _ => Step::Fail("invalid block type"),
            }
        }

        fn table(&mut self, last: bool) -> Step {
            let mut c = self.pos + 3;
            if !self.have(c, 14) {
                return Step::Need;
            }
            let nlen = self.peek(c, 5) as usize + 257;
            let ndist = self.peek(c + 5, 5) as usize + 1;
            let ncode = self.peek(c + 10, 4) as usize + 4;
            c += 14;
            if nlen > 286 || ndist > 30 {
                return Step::Fail("too many length or distance symbols");
            }
            let mut lens = [0u8; 19];
            for k in 0..ncode {
                if !self.have(c, 3) {
                    return Step::Need;
                }
                lens[CODE_ORDER[k]] = self.peek(c, 3) as u8;
                c += 3;
            }
            let Some(codes) = Huffman::new(&lens, Kind::Codes) else {
                return Step::Fail("invalid code lengths set");
            };
            let mut lens = [0u8; 320];
            let mut have = 0usize;
            while have < nlen + ndist {
                let before = c;
                let symbol = match self.decode(&codes, &mut c) {
                    Decoded::Need => return Step::Need,
                    Decoded::Symbol(s) => s as usize,
                    Decoded::Invalid => {
                        c = before + 1;
                        0
                    }
                };
                if symbol < 16 {
                    lens[have] = symbol as u8;
                    have += 1;
                    continue;
                }
                let (bits, base) = match symbol {
                    16 => (2, 3),
                    17 => (3, 3),
                    _ => (7, 11),
                };
                if !self.have(c, bits) {
                    return Step::Need;
                }
                let mut len = 0u8;
                if symbol == 16 {
                    if have == 0 {
                        return Step::Fail("invalid bit length repeat");
                    }
                    len = lens[have - 1];
                }
                let copy = base + self.peek(c, bits) as usize;
                c += bits;
                if have + copy > nlen + ndist {
                    return Step::Fail("invalid bit length repeat");
                }
                for _ in 0..copy {
                    lens[have] = len;
                    have += 1;
                }
            }
            if lens[256] == 0 {
                return Step::Fail("invalid code -- missing end-of-block");
            }
            let Some(lencode) = Huffman::new(&lens[..nlen], Kind::Lens) else {
                return Step::Fail("invalid literal/lengths set");
            };
            let Some(distcode) = Huffman::new(&lens[nlen..nlen + ndist], Kind::Dists) else {
                return Step::Fail("invalid distances set");
            };
            self.lencode = lencode;
            self.distcode = distcode;
            self.last = last;
            self.pos = c;
            self.mode = Mode::Codes;
            Step::Go
        }

        fn symbol(&mut self) -> Step {
            let mut c = self.pos;
            let symbol = match self.decode(&self.lencode, &mut c) {
                Decoded::Need => return Step::Need,
                Decoded::Invalid => return Step::Fail("invalid literal/length code"),
                Decoded::Symbol(s) => s as usize,
            };
            if symbol < 256 {
                self.out.push(symbol as u8);
                self.pos = c;
                return Step::Go;
            }
            if symbol == 256 {
                self.pos = c;
                self.mode = Mode::Type;
                return Step::Go;
            }
            if symbol > 285 {
                return Step::Fail("invalid literal/length code");
            }
            let extra = LENGTH_EXTRA[symbol - 257] as usize;
            if !self.have(c, extra) {
                return Step::Need;
            }
            let length = LENGTH_BASE[symbol - 257] as usize + self.peek(c, extra) as usize;
            c += extra;
            let symbol = match self.decode(&self.distcode, &mut c) {
                Decoded::Need => return Step::Need,
                Decoded::Invalid => return Step::Fail("invalid distance code"),
                Decoded::Symbol(s) => s as usize,
            };
            if symbol > 29 {
                return Step::Fail("invalid distance code");
            }
            let extra = DIST_EXTRA[symbol] as usize;
            if !self.have(c, extra) {
                return Step::Need;
            }
            let dist = DIST_BASE[symbol] as usize + self.peek(c, extra) as usize;
            c += extra;
            let written = self.out.len() - self.base;
            if dist > written && dist - written > self.whave {
                return Step::Fail("invalid distance too far back");
            }
            self.pos = c;
            self.match_left = length;
            self.match_dist = dist;
            self.copy_match();
            Step::Go
        }

        fn copy_match(&mut self) {
            let copy = self.match_left.min(self.block_end - self.out.len());
            let from = self.out.len() - self.match_dist;
            for k in 0..copy {
                let b = self.out[from + k];
                self.out.push(b);
            }
            self.match_left -= copy;
            self.mode = if self.match_left > 0 { Mode::Match } else { Mode::Codes };
        }
    }
}
