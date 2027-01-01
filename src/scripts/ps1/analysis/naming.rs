//! The names a script addresses as *strings* rather than as variables: a port of
//! `refinery.lib.scripts.ps1.analysis.naming`.
//!
//! `Set-Variable X 'v'` writes `$X`, `Get-Variable X` reads it, `Remove-Variable X` unbinds it and
//! `Get-Process -OutVariable p` fills `$p`. This module recognises those commands (and the session
//! state's `PSVariable`, `[Environment]` and `[ref]`) and reports what each does to which name.

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::model::*;
use crate::scripts::ps1::patterns;

/// `Ps1NameRole`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum NameRole {
    Reads,
    Writes,
    Appends,
    Unbinds,
}

impl NameRole {
    pub fn name(self) -> &'static str {
        match self {
            NameRole::Reads => "READS",
            NameRole::Writes => "WRITES",
            NameRole::Appends => "APPENDS",
            NameRole::Unbinds => "UNBINDS",
        }
    }
}

/// `Ps1NameTarget`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum NameTarget {
    Local,
    Script,
    Unreadable,
}

impl NameTarget {
    pub fn name(self) -> &'static str {
        match self {
            NameTarget::Local => "LOCAL",
            NameTarget::Script => "SCRIPT",
            NameTarget::Unreadable => "UNREADABLE",
        }
    }
}

/// `Ps1NamedReference`: one command's reference to one name.
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub struct NamedReference {
    pub key: String,
    pub role: NameRole,
    pub target: NameTarget,
    pub node: NodeId,
    pub hands_out: bool,
    pub constrains: bool,
}

impl NamedReference {
    fn new(key: String, role: NameRole, target: NameTarget, node: NodeId, hands_out: bool) -> NamedReference {
        NamedReference { key, role, target, node, hands_out, constrains: false }
    }
}

/// `Ps1EnvironmentSweep`: a reference to every environment variable whose name `pattern` matches.
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub struct EnvironmentSweep {
    pub pattern: String,
    pub role: NameRole,
    pub node: NodeId,
}

impl EnvironmentSweep {
    /// `Ps1EnvironmentSweep.writes`.
    pub fn writes(&self) -> bool {
        self.role != NameRole::Reads
    }

    /// `Ps1EnvironmentSweep.key`.
    pub fn key(&self) -> Option<String> {
        let name = patterns::literal_name(&self.pattern)?;
        Some(format!("{}{}", ENVIRONMENT_PREFIX, pystr::lower(&name)))
    }

    /// `Ps1EnvironmentSweep.matches`.
    pub fn matches(&self, key: &str) -> bool {
        match patterns::wildcard_regex(&self.pattern, false) {
            None => true,
            Some(regex) => regex.is_match(key.strip_prefix(ENVIRONMENT_PREFIX).unwrap_or(key)),
        }
    }
}

/// `_VARIABLE_COMMANDS`.
fn variable_command_role(command: &str) -> Option<NameRole> {
    Some(match command {
        "clear-variable" => NameRole::Writes,
        "get-variable" => NameRole::Reads,
        "new-variable" => NameRole::Writes,
        "remove-variable" => NameRole::Unbinds,
        "set-variable" => NameRole::Writes,
        _ => return None,
    })
}

/// `_ITEM_COMMANDS`.
fn item_command_role(command: &str) -> Option<NameRole> {
    Some(match command {
        "clear-item" => NameRole::Writes,
        "copy-item" => NameRole::Reads,
        "move-item" => NameRole::Unbinds,
        "new-item" => NameRole::Writes,
        "remove-item" => NameRole::Unbinds,
        "rename-item" => NameRole::Unbinds,
        "set-item" => NameRole::Writes,
        _ => return None,
    })
}

/// `_CONTENT_COMMANDS`.
fn content_command_role(command: &str) -> Option<NameRole> {
    Some(match command {
        "add-content" => NameRole::Writes,
        "set-content" => NameRole::Writes,
        _ => return None,
    })
}

/// `ITEM_CHANGING_COMMANDS`.
pub const ITEM_CHANGING_COMMANDS: [&str; 7] =
    ["clear-item", "copy-item", "move-item", "new-item", "remove-item", "rename-item", "set-item"];

/// `CONTENT_CHANGING_COMMANDS`.
pub const CONTENT_CHANGING_COMMANDS: [&str; 2] = ["add-content", "set-content"];

/// `command in ITEM_CHANGING_COMMANDS`.
pub fn is_item_changing_command(command: &str) -> bool {
    item_command_role(command).is_some()
}

/// `command in CONTENT_CHANGING_COMMANDS`.
pub fn is_content_changing_command(command: &str) -> bool {
    content_command_role(command).is_some()
}

/// `_ITEM_LISTING_COMMANDS`.
const ITEM_LISTING_COMMANDS: [&str; 3] = ["get-childitem", "get-item", "resolve-path"];

/// `SECOND_ITEM_PARAMETERS`.
pub fn second_item_parameter(command: &str) -> Option<&'static str> {
    Some(match command {
        "copy-item" => "destination",
        "move-item" => "destination",
        "rename-item" => "newname",
        _ => return None,
    })
}

/// `_HANDING_OUT_COMMANDS`.
const HANDING_OUT_COMMANDS: [&str; 7] =
    ["convert-path", "get-childitem", "get-item", "get-variable", "new-item", "resolve-path", "split-path"];

/// `_HANDING_OUT_WITH_PASSTHRU`.
const HANDING_OUT_WITH_PASSTHRU: [&str; 4] = ["clear-variable", "new-variable", "set-item", "set-variable"];

/// `_SESSION_STATE_HOLDERS`.
const SESSION_STATE_HOLDERS: [&str; 2] = ["executioncontext", "pscmdlet"];

/// `_HOLDER_MEMBERS_WITH_VARIABLES`.
const HOLDER_MEMBERS_WITH_VARIABLES: [&str; 2] = ["invokeprovider", "sessionstate"];

/// `_SESSION_STATE_MEMBERS_WITHOUT_VARIABLES`.
const SESSION_STATE_MEMBERS_WITHOUT_VARIABLES: [&str; 8] = [
    "applications",
    "drive",
    "invokecommand",
    "languagemode",
    "path",
    "provider",
    "scripts",
    "usefulllanguagemodeindebugger",
];

/// `_HOLDER_QUALIFIERS`.
fn is_holder_qualifier(scope: ScopeModifier) -> bool {
    matches!(
        scope,
        ScopeModifier::None
            | ScopeModifier::Global
            | ScopeModifier::Local
            | ScopeModifier::Private
            | ScopeModifier::Script
            | ScopeModifier::Using
            | ScopeModifier::Variable
    )
}

/// `_OUTPUT_KEEPING_PARAMETERS`: `outvariable` and `pipelinevariable` with their aliases.
fn output_keeping_parameters() -> Vec<String> {
    let mut out = Vec::new();
    for parameter in ["outvariable", "pipelinevariable"] {
        out.push(parameter.to_string());
        for alias in data::COMMON_PARAMETERS.get(parameter).into_iter().flatten() {
            out.push(alias.clone());
        }
    }
    out
}

/// `_VARIABLE_INTRINSIC_METHODS`.
fn variable_intrinsic_role(method: &str) -> Option<NameRole> {
    Some(match method {
        "get" => NameRole::Reads,
        "getvalue" => NameRole::Reads,
        "remove" => NameRole::Unbinds,
        "set" => NameRole::Writes,
        _ => return None,
    })
}

/// `_NAME_DRIVES`.
fn name_drive_prefix(drive: &str) -> Option<&'static str> {
    Some(match drive {
        "env" => "env:",
        "environment" => "env:",
        "variable" => "",
        _ => return None,
    })
}

/// `_ENVIRONMENT_PREFIX`.
const ENVIRONMENT_PREFIX: &str = "env:";

/// `_ENVIRONMENT_METHODS`.
fn environment_method_role(method: &str) -> Option<NameRole> {
    Some(match method {
        "expandenvironmentvariables" => NameRole::Reads,
        "getenvironmentvariable" => NameRole::Reads,
        "getenvironmentvariables" => NameRole::Reads,
        "setenvironmentvariable" => NameRole::Writes,
        _ => return None,
    })
}

/// `_ONE_NAME_ENVIRONMENT_METHODS`.
const ONE_NAME_ENVIRONMENT_METHODS: [&str; 2] = ["getenvironmentvariable", "setenvironmentvariable"];

/// `_UNCERTAIN_CHARACTERS`.
const UNCERTAIN_CHARACTERS: [char; 7] = ['*', '?', '[', ']', '`', '{', '}'];

/// `_REGISTRY_TARGETS`.
const REGISTRY_TARGETS: [&str; 2] = ["machine", "user"];

/// `_SCOPE_TARGETS`.
fn scope_target(scope: &str) -> Option<NameTarget> {
    Some(match scope {
        "global" => NameTarget::Script,
        "local" => NameTarget::Local,
        "private" => NameTarget::Local,
        "script" => NameTarget::Script,
        _ => return None,
    })
}

/// `_QUALIFIER_TARGETS`.
fn qualifier_target(qualifier: &str) -> Option<NameTarget> {
    scope_target(qualifier)
}

/// `str.partition(sep)`.
pub(crate) fn partition<'a>(text: &'a str, sep: &str) -> (&'a str, bool, &'a str) {
    match text.find(sep) {
        Some(at) => (&text[..at], true, &text[at + sep.len()..]),
        None => (text, false, ""),
    }
}

/// `str.rpartition(sep)`.
pub(crate) fn rpartition<'a>(text: &'a str, sep: &str) -> (&'a str, bool, &'a str) {
    match text.rfind(sep) {
        Some(at) => (&text[..at], true, &text[at + sep.len()..]),
        None => ("", false, text),
    }
}

/// `str.lstrip(chars)`.
pub(crate) fn lstrip_chars<'a>(text: &'a str, chars: &[char]) -> &'a str {
    text.trim_start_matches(|c: char| chars.contains(&c))
}

/// `get_member_name(node.member)` for a member access or a member call.
pub(crate) fn member_name(tree: &Ps1Tree, access: NodeId) -> Option<String> {
    let (member, member_name) = match tree.kind(access) {
        Ps1::MemberAccess { member, member_name, .. } | Ps1::InvokeMember { member, member_name, .. } => {
            (*member, member_name)
        }
        _ => return None,
    };
    match member {
        None => Some(member_name.clone()),
        Some(m) => match tree.kind(m) {
            Ps1::StringLiteral { value, .. } => Some(value.clone()),
            _ => None,
        },
    }
}

/// The `object` and `access` of a member access or member call.
pub(crate) fn access_parts(tree: &Ps1Tree, access: NodeId) -> Option<(Option<NodeId>, AccessKind)> {
    match tree.kind(access) {
        Ps1::MemberAccess { object, access, .. } | Ps1::InvokeMember { object, access, .. } => Some((*object, *access)),
        _ => None,
    }
}

fn arguments_of(tree: &Ps1Tree, node: NodeId) -> &[NodeId] {
    match tree.kind(node) {
        Ps1::CommandInvocation { arguments, .. } | Ps1::InvokeMember { arguments, .. } => arguments,
        _ => &[],
    }
}

/// `_item_role`.
fn item_role(command: &str) -> Option<NameRole> {
    let role = item_command_role(command).or_else(|| content_command_role(command));
    if role.is_none() && data::takes_an_item_path(command) {
        return Some(NameRole::Reads);
    }
    role
}

/// `named_references`.
pub fn named_references(tree: &Ps1Tree, node: NodeId) -> Vec<NamedReference> {
    match tree.kind(node) {
        Ps1::Variable { .. } => return reference_references(tree, node),
        Ps1::InvokeMember { .. } => {
            let mut out = intrinsic_references(tree, node);
            out.extend(environment_references(tree, node));
            return out;
        }
        Ps1::CommandInvocation { .. } => {}
        _ => return Vec::new(),
    }
    let mut found = Vec::new();
    for command in ast::resolved_command_names(tree, node) {
        found.extend(subject_references(tree, node, &command));
        found.extend(second_item_references(tree, node, &command));
    }
    found.extend(out_variable_references(tree, node));
    if ast::bound_argument_value(tree, node, "option").is_some() {
        for reference in found.iter_mut() {
            if reference.role == NameRole::Writes {
                reference.constrains = true;
            }
        }
    }
    found
}

/// `environment_sweeps`.
pub fn environment_sweeps(tree: &Ps1Tree, node: NodeId) -> Vec<EnvironmentSweep> {
    match tree.kind(node) {
        Ps1::InvokeMember { .. } => return environment_call_sweeps(tree, node),
        Ps1::CommandInvocation { .. } => {}
        _ => return Vec::new(),
    }
    let mut found = Vec::new();
    for command in ast::resolved_command_names(tree, node) {
        let Some(role) = item_role(&command) else { continue };
        for pattern in swept_environment_items(tree, node, &command) {
            found.push(EnvironmentSweep { pattern, role, node });
        }
        if let Some(pattern) = swept_second_item(tree, node, &command) {
            found.push(EnvironmentSweep { pattern, role: NameRole::Writes, node });
        }
    }
    found
}

/// `unreadable_name_target`.
pub fn unreadable_name_target(tree: &Ps1Tree, node: NodeId) -> Option<NameTarget> {
    match tree.kind(node) {
        Ps1::Variable { .. } => {
            return if leaks_the_variable_table(tree, node) { Some(NameTarget::Unreadable) } else { None };
        }
        Ps1::InvokeMember { .. } => return intrinsic_unreadable_target(tree, node),
        Ps1::CommandInvocation { .. } => {}
        _ => return None,
    }
    let command = ast::resolve_command_name(tree, node)?;
    let role = match variable_command_role(&command) {
        Some(role) => {
            if subject_name(tree, node, &command, "name").is_some() && !is_a_pattern(tree, node, &command) {
                return None;
            }
            role
        }
        None => {
            let role = item_role(&command)?;
            if !addresses_unreadable_variables(tree, node, &command) {
                return None;
            }
            role
        }
    };
    if role != NameRole::Reads {
        return Some(declared_target(tree, node));
    }
    if hands_out(tree, node, &command) {
        return Some(NameTarget::Unreadable);
    }
    None
}

/// `reads_unreadable_name`.
pub fn reads_unreadable_name(tree: &Ps1Tree, node: NodeId) -> bool {
    looks_up_unreadable_name_impl(tree, node, true)
}

/// `looks_up_unreadable_name`.
pub fn looks_up_unreadable_name(tree: &Ps1Tree, node: NodeId) -> bool {
    looks_up_unreadable_name_impl(tree, node, false)
}

/// `_looks_up_unreadable_name`.
fn looks_up_unreadable_name_impl(tree: &Ps1Tree, node: NodeId, for_values: bool) -> bool {
    match tree.kind(node) {
        Ps1::Variable { .. } => return leaks_the_variable_table(tree, node),
        Ps1::InvokeMember { .. } => {
            let Some(method) = intrinsic_method(tree, node) else { return false };
            let Some(role) = variable_intrinsic_role(&method) else { return true };
            if role != NameRole::Reads || intrinsic_name(tree, node).is_some() {
                return false;
            }
            return !for_values || method != "get" || left_by(tree, node) != Left::Names;
        }
        Ps1::CommandInvocation { .. } => {}
        _ => return false,
    }
    for command in ast::resolved_command_names(tree, node) {
        if variable_command_role(&command) == Some(NameRole::Reads) {
            if subject_name(tree, node, &command, "name").is_some() && !is_a_pattern(tree, node, &command) {
                continue;
            }
        } else if item_role(&command) != Some(NameRole::Reads) {
            continue;
        } else if !addresses_unreadable_variables(tree, node, &command) {
            continue;
        }
        if !for_values || reads_values(tree, node, &command) {
            return true;
        }
    }
    false
}

/// `addresses_unreadable_name`.
pub fn addresses_unreadable_name(tree: &Ps1Tree, cmd: NodeId) -> bool {
    unreadable_name_target(tree, cmd).is_some()
}

/// `_subject_references`.
fn subject_references(tree: &Ps1Tree, cmd: NodeId, command: &str) -> Vec<NamedReference> {
    if let Some(role) = variable_command_role(command) {
        if let Some(written) = subject_name(tree, cmd, command, "name") {
            if !ast::has_wildcard(&written) {
                return vec![variable_reference(
                    cmd,
                    &written,
                    role,
                    declared_target(tree, cmd),
                    hands_out(tree, cmd, command),
                )];
            }
        }
        return Vec::new();
    }
    let Some(role) = item_role(command) else { return Vec::new() };
    let Some(written) = subject_name(tree, cmd, command, "path") else { return Vec::new() };
    let (drive, rest) = drive_path(&written);
    let Some(prefix) = name_drive_prefix(&drive) else { return Vec::new() };
    if rest.is_empty() || ast::has_wildcard(&rest) {
        return Vec::new();
    }
    vec![drive_reference(cmd, prefix, &rest, role, declared_target(tree, cmd), hands_out(tree, cmd, command))]
}

/// `_second_item_references`.
fn second_item_references(tree: &Ps1Tree, cmd: NodeId, command: &str) -> Vec<NamedReference> {
    let mut out = Vec::new();
    let Some(parameter) = second_item_parameter(command) else { return out };
    if item_role(command) == Some(NameRole::Unbinds) {
        for mut reference in subject_references(tree, cmd, command) {
            reference.role = NameRole::Reads;
            reference.hands_out = false;
            out.push(reference);
        }
    }
    let Some(written) = ast::argument_text_ref(tree, second_item_value(tree, cmd, command, parameter)) else {
        return out;
    };
    let (drive, rest) = if parameter == "newname" {
        let Some(source) = subject_name(tree, cmd, command, "path") else { return out };
        (drive_path(&source).0, written)
    } else {
        drive_path(&written)
    };
    let Some(prefix) = name_drive_prefix(&drive) else { return out };
    if rest.is_empty() || ast::has_wildcard(&rest) {
        return out;
    }
    out.push(drive_reference(cmd, prefix, &rest, NameRole::Writes, declared_target(tree, cmd), false));
    out
}

/// `_second_item_value`.
fn second_item_value(tree: &Ps1Tree, cmd: NodeId, command: &str, parameter: &str) -> Option<NodeId> {
    if let Some(value) = ast::bound_argument_value(tree, cmd, parameter) {
        return Some(value);
    }
    let positional = ast::free_positional_values(tree, cmd, command);
    let mut index = if ast::bound_argument_value(tree, cmd, "path").is_some() { 0 } else { 1 };
    if ast::bound_argument_value(tree, cmd, "literalpath").is_some() {
        index = 0;
    }
    positional.get(index).copied()
}

/// `_out_variable_references`.
fn out_variable_references(tree: &Ps1Tree, cmd: NodeId) -> Vec<NamedReference> {
    let mut out = Vec::new();
    // The reference iterates the frozenset `OUT_VARIABLE_PARAMETERS`, whose order depends on the
    // hash seed (bugs/scripting-ps1.md); this follows the order of `data::OUT_VARIABLE_PARAMETERS`.
    for parameter in data::OUT_VARIABLE_PARAMETERS.iter() {
        let Some(value) = ast::bound_argument_value(tree, cmd, parameter) else { continue };
        let Some(mut written) = ast::string_value_ref(tree, Some(value)) else { continue };
        let mut role = NameRole::Writes;
        if let Some(rest) = written.strip_prefix('+') {
            role = NameRole::Appends;
            written = rest.to_string();
        }
        if !written.is_empty() {
            out.extend(resolve(cmd, &written, role, NameTarget::Local, false));
        }
    }
    out
}

/// `_subject_value`.
fn subject_value(tree: &Ps1Tree, cmd: NodeId, command: &str, parameter: &str) -> Option<NodeId> {
    let mut explicit = ast::bound_argument_value(tree, cmd, parameter);
    if explicit.is_none() && parameter == "path" {
        explicit = ast::bound_argument_value(tree, cmd, "literalpath");
    }
    if explicit.is_some() {
        return explicit;
    }
    if parameter == "path" && !data::takes_a_path_first(command) {
        return None;
    }
    if let Some(&value) = ast::free_positional_values(tree, cmd, command).first() {
        return Some(value);
    }
    if parameter == "path" {
        return piped_path(tree, cmd);
    }
    None
}

/// `_piped_path`.
fn piped_path(tree: &Ps1Tree, cmd: NodeId) -> Option<NodeId> {
    let element = tree.parent(cmd)?;
    if !matches!(tree.kind(element), Ps1::PipelineElement { .. }) {
        return None;
    }
    let pipeline = tree.parent(element)?;
    let Ps1::Pipeline { elements } = tree.kind(pipeline) else { return None };
    let index = elements.iter().position(|&e| e == element).unwrap_or(0);
    if index == 0 {
        return None;
    }
    let Ps1::PipelineElement { expression, .. } = tree.kind(elements[index - 1]) else { return None };
    let source = (*expression)?;
    if matches!(tree.kind(source), Ps1::CommandInvocation { .. }) {
        return None;
    }
    Some(source)
}

/// `_subject_name`.
fn subject_name(tree: &Ps1Tree, cmd: NodeId, command: &str, parameter: &str) -> Option<String> {
    ast::argument_text_ref(tree, subject_value(tree, cmd, command, parameter))
}

/// `_declared_target`.
fn declared_target(tree: &Ps1Tree, cmd: NodeId) -> NameTarget {
    let Some(declared) = ast::bound_argument_value(tree, cmd, "scope") else { return NameTarget::Local };
    let Some(written) = ast::string_value_ref(tree, Some(declared)) else { return NameTarget::Unreadable };
    scope_target(&pystr::lower(&written)).unwrap_or(NameTarget::Unreadable)
}

/// `_resolve`.
fn resolve(node: NodeId, written: &str, role: NameRole, target: NameTarget, hands_out: bool) -> Option<NamedReference> {
    let (qualifier, _, rest) = partition(written, ":");
    if !rest.is_empty() {
        let lowered = pystr::lower(qualifier);
        if let Some(prefix) = name_drive_prefix(&lowered) {
            return Some(drive_reference(node, prefix, rest, role, target, hands_out));
        }
        let placed = qualifier_target(&lowered)?;
        return Some(NamedReference::new(ast::variable_key(rest), role, placed, node, hands_out));
    }
    Some(NamedReference::new(ast::variable_key(written), role, target, node, hands_out))
}

/// `_drive_reference`.
fn drive_reference(
    node: NodeId,
    prefix: &str,
    rest: &str,
    role: NameRole,
    target: NameTarget,
    hands_out: bool,
) -> NamedReference {
    if !prefix.is_empty() {
        return NamedReference::new(format!("{}{}", prefix, pystr::lower(rest)), role, NameTarget::Script, node, false);
    }
    variable_reference(node, rest, role, target, hands_out)
}

/// `_variable_reference`.
fn variable_reference(node: NodeId, written: &str, role: NameRole, target: NameTarget, hands_out: bool) -> NamedReference {
    let (qualifier, separator, rest) = partition(written, ":");
    let placed = if separator && !rest.is_empty() { qualifier_target(&pystr::lower(qualifier)) } else { None };
    if let Some(placed) = placed {
        return NamedReference::new(ast::variable_key(rest), role, placed, node, hands_out);
    }
    NamedReference::new(ast::variable_key(written), role, target, node, hands_out)
}

/// `_is_a_pattern`.
fn is_a_pattern(tree: &Ps1Tree, cmd: NodeId, command: &str) -> bool {
    subject_name(tree, cmd, command, "name").is_some_and(|written| ast::has_wildcard(&written))
}

/// `_addresses_unreadable_variables`.
fn addresses_unreadable_variables(tree: &Ps1Tree, cmd: NodeId, command: &str) -> bool {
    let Some(value) = subject_value(tree, cmd, command, "path") else { return false };
    if let Some(listed) = listed_paths(tree, value) {
        return listed.iter().any(|&path| drive_of(tree, path).as_deref() == Some("variable"));
    }
    let Some(written) = ast::argument_text_ref(tree, Some(value)) else {
        return spelled_drive(tree, value).as_deref() == Some("variable");
    };
    let (drive, rest) = drive_path(&written);
    if drive != "variable" {
        return false;
    }
    rest.is_empty() || ast::has_wildcard(&rest)
}

/// `_swept_environment_items`.
fn swept_environment_items(tree: &Ps1Tree, cmd: NodeId, command: &str) -> Vec<String> {
    let Some(value) = subject_value(tree, cmd, command, "path") else {
        return piped_environment_items(tree, cmd);
    };
    let listed = listed_paths(tree, value);
    let is_list = listed.is_some();
    let mut out = Vec::new();
    for path in listed.unwrap_or_else(|| vec![value]) {
        let Some(item) = environment_item(tree, path) else { continue };
        if item.is_empty() {
            out.push("*".to_string());
        } else if is_list || ast::has_wildcard(&item) {
            out.push(item);
        }
    }
    out
}

/// `_piped_environment_items`.
fn piped_environment_items(tree: &Ps1Tree, cmd: NodeId) -> Vec<String> {
    let mut out = Vec::new();
    let Some(element) = tree.parent(cmd) else { return out };
    if !matches!(tree.kind(element), Ps1::PipelineElement { .. }) {
        return out;
    }
    let Some(pipeline) = tree.parent(element) else { return out };
    let Ps1::Pipeline { elements } = tree.kind(pipeline) else { return out };
    // `element.parent.elements[0]`: the pipeline holds the element, so it is not empty.
    let Some(&first) = elements.first() else { return out };
    let Ps1::PipelineElement { expression, .. } = tree.kind(first) else { return out };
    let Some(source) = *expression else { return out };
    if source == cmd || !matches!(tree.kind(source), Ps1::CommandInvocation { .. }) {
        return out;
    }
    for command in ast::resolved_command_names(tree, source) {
        if !ITEM_LISTING_COMMANDS.contains(&command.as_str()) {
            continue;
        }
        let Some(value) = subject_value(tree, source, &command, "path") else { continue };
        let listed = listed_paths(tree, value);
        for path in listed.unwrap_or_else(|| vec![value]) {
            if let Some(item) = environment_item(tree, path) {
                out.push(if item.is_empty() { "*".to_string() } else { item });
            }
        }
    }
    out
}

/// `_swept_second_item`.
fn swept_second_item(tree: &Ps1Tree, cmd: NodeId, command: &str) -> Option<String> {
    let parameter = second_item_parameter(command)?;
    let value = second_item_value(tree, cmd, command, parameter)?;
    let item = if parameter != "newname" {
        environment_item(tree, value)
    } else {
        let source = subject_value(tree, cmd, command, "path")?;
        environment_item(tree, source)?;
        Some(ast::argument_text_ref(tree, Some(value)).unwrap_or_default())
    };
    let item = item?;
    if item.is_empty() {
        return Some("*".to_string());
    }
    if ast::has_wildcard(&item) {
        Some(item)
    } else {
        None
    }
}

/// `_environment_item`.
fn environment_item(tree: &Ps1Tree, path: NodeId) -> Option<String> {
    let drive = drive_of(tree, path).unwrap_or_default();
    if name_drive_prefix(&drive) != Some(ENVIRONMENT_PREFIX) {
        return None;
    }
    match ast::argument_text_ref(tree, Some(path)) {
        None => Some(names_beginning_with(&drive_path(&spelled_head(tree, path)).1)),
        Some(written) => Some(drive_path(&written).1),
    }
}

/// `_names_beginning_with`.
fn names_beginning_with(head: &str) -> String {
    let mut out: String = head.chars().take_while(|c| !UNCERTAIN_CHARACTERS.contains(c)).collect();
    out.push('*');
    out
}

/// `_listed_paths`.
fn listed_paths(tree: &Ps1Tree, value: NodeId) -> Option<Vec<NodeId>> {
    let head = ast::unwrap_parens(tree, value);
    let items: Vec<NodeId> = match tree.kind(head) {
        Ps1::ArrayLiteral { elements } => elements.clone(),
        Ps1::ArrayExpression { body } => body
            .iter()
            .map(|&statement| match tree.kind(statement) {
                Ps1::ExpressionStatement { expression: Some(expression) } => *expression,
                _ => statement,
            })
            .collect(),
        _ => return None,
    };
    let mut paths = Vec::new();
    for item in items {
        match listed_paths(tree, item) {
            None => paths.push(item),
            Some(nested) => paths.extend(nested),
        }
    }
    Some(paths)
}

/// `_drive_of`.
fn drive_of(tree: &Ps1Tree, path: NodeId) -> Option<String> {
    match ast::argument_text_ref(tree, Some(path)) {
        None => {
            if tree.kind(path).is_expression() {
                spelled_drive(tree, path)
            } else {
                None
            }
        }
        Some(written) => {
            if written.contains(':') {
                Some(drive_path(&written).0)
            } else {
                None
            }
        }
    }
}

/// `_spelled_drive`.
fn spelled_drive(tree: &Ps1Tree, value: NodeId) -> Option<String> {
    let text = spelled_head(tree, value);
    if text.contains(':') {
        Some(drive_path(&text).0)
    } else {
        None
    }
}

/// `_spelled_head`.
pub(crate) fn spelled_head(tree: &Ps1Tree, value: NodeId) -> String {
    let mut head = ast::unwrap_parens(tree, value);
    while let Ps1::BinaryExpression { left: Some(left), operator, .. } = tree.kind(head) {
        if operator != "+" {
            break;
        }
        head = ast::unwrap_parens(tree, *left);
    }
    let text = match tree.kind(head) {
        Ps1::BinaryExpression { left: Some(left), operator, .. } if operator == "-f" => {
            ast::string_value_ref(tree, Some(ast::unwrap_parens(tree, *left))).map(|pattern| partition(&pattern, "{").0.to_string())
        }
        Ps1::ExpandableString { parts, .. } if !parts.is_empty() => ast::string_value_ref(tree, Some(parts[0])),
        _ => ast::string_value_ref(tree, Some(head)),
    };
    text.unwrap_or_default()
}

/// `_drive_path`.
pub(crate) fn drive_path(written: &str) -> (String, String) {
    let (provider, qualified, item) = partition(written, "::");
    if qualified {
        return (pystr::lower(rpartition(provider, "\\").2), lstrip_chars(item, &['\\', '/']).to_string());
    }
    let (drive, _, rest) = partition(written, ":");
    (pystr::lower(drive), lstrip_chars(rest, &['\\', '/', ':']).to_string())
}

/// `_Left`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Left {
    Names,
    Values,
    Variables,
}

/// `_left_by`.
fn left_by(tree: &Ps1Tree, node: NodeId) -> Left {
    let mut cursor = node;
    let mut parent = tree.parent(cursor);
    if let Some(element) = parent {
        if let Ps1::PipelineElement { redirections, .. } = tree.kind(element) {
            let pipeline = tree.parent(element);
            let Some(pipeline) = pipeline else { return Left::Variables };
            let Ps1::Pipeline { elements } = tree.kind(pipeline) else { return Left::Variables };
            if !redirections.is_empty() {
                return Left::Variables;
            }
            if elements.len() != 1 {
                return Left::Variables;
            }
            cursor = pipeline;
            parent = tree.parent(pipeline);
        }
    }
    if let Some(statement) = parent {
        if matches!(tree.kind(statement), Ps1::ExpressionStatement { .. }) {
            let holder = tree.parent(statement);
            let Some(holder) = holder else { return Left::Variables };
            let Ps1::SubExpression { body } = tree.kind(holder) else { return Left::Variables };
            if body.len() != 1 {
                return Left::Variables;
            }
            cursor = holder;
            parent = tree.parent(holder);
        }
    }
    while let Some(p) = parent {
        if !matches!(tree.kind(p), Ps1::ParenExpression { .. }) {
            break;
        }
        cursor = p;
        parent = tree.parent(p);
    }
    let Some(parent) = parent else { return Left::Variables };
    let Ps1::MemberAccess { object, access, .. } = tree.kind(parent) else { return Left::Variables };
    if *object != Some(cursor) {
        return Left::Variables;
    }
    if *access != AccessKind::Instance || is_stored_into(tree, parent) {
        return Left::Variables;
    }
    let Some(name) = member_name(tree, parent) else { return Left::Variables };
    match pystr::lower(&name).as_str() {
        "name" => Left::Names,
        "value" => Left::Values,
        _ => Left::Variables,
    }
}

/// `_writes_out_variables`.
fn writes_out_variables(tree: &Ps1Tree, cmd: NodeId, command: &str) -> bool {
    if HANDING_OUT_COMMANDS.contains(&command) {
        return command != "get-variable" || ast::switch_setting(tree, cmd, "valueonly") != Some(true);
    }
    HANDING_OUT_WITH_PASSTHRU.contains(&command) && ast::switch_setting(tree, cmd, "passthru") != Some(false)
}

/// `_hands_out`.
fn hands_out(tree: &Ps1Tree, cmd: NodeId, command: &str) -> bool {
    if !writes_out_variables(tree, cmd, command) {
        return false;
    }
    if left_by(tree, cmd) == Left::Variables {
        return true;
    }
    let kept = output_keeping_parameters();
    arguments_of(tree, cmd).iter().any(|&argument| match tree.kind(argument) {
        Ps1::CommandArgument { kind, name, .. } => {
            *kind != ArgumentKind::Positional && kept.iter().any(|parameter| ast::binds_parameter(name, parameter))
        }
        _ => false,
    })
}

/// `_reads_values`.
fn reads_values(tree: &Ps1Tree, cmd: NodeId, command: &str) -> bool {
    !writes_out_variables(tree, cmd, command) || left_by(tree, cmd) != Left::Names
}

/// `_is_stored_into`.
fn is_stored_into(tree: &Ps1Tree, node: NodeId) -> bool {
    if ast::assignment_of(tree, node).is_some() {
        return true;
    }
    let mut cursor = node;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        if !matches!(tree.kind(p), Ps1::ParenExpression { .. }) {
            break;
        }
        cursor = p;
        parent = tree.parent(p);
    }
    match parent.map(|p| tree.kind(p)) {
        Some(Ps1::UnaryExpression { operator, operand, .. }) => {
            (operator == "++" || operator == "--") && *operand == Some(cursor)
        }
        _ => false,
    }
}

/// `_is_a_session_state_holder`.
fn is_a_session_state_holder(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    let Some(node) = node else { return false };
    match tree.kind(node) {
        Ps1::Variable { name, scope, .. } => {
            is_holder_qualifier(*scope) && SESSION_STATE_HOLDERS.contains(&pystr::lower(name).as_str())
        }
        _ => false,
    }
}

/// `_member_of`.
fn member_of(tree: &Ps1Tree, node: Option<NodeId>, name: &str) -> Option<NodeId> {
    let node = ast::unwrap_parens(tree, node?);
    let Ps1::MemberAccess { object, access, .. } = tree.kind(node) else { return None };
    if *access != AccessKind::Instance {
        return None;
    }
    let spelled = member_name(tree, node)?;
    if pystr::lower(&spelled) != name {
        return None;
    }
    Some(ast::unwrap_parens(tree, (*object)?))
}

/// `_intrinsic_method`.
fn intrinsic_method(tree: &Ps1Tree, call: NodeId) -> Option<String> {
    let Ps1::InvokeMember { object, access, .. } = tree.kind(call) else { return None };
    if *access != AccessKind::Instance {
        return None;
    }
    let name = member_name(tree, call);
    let table = member_of(tree, member_of(tree, *object, "psvariable"), "sessionstate");
    if is_a_session_state_holder(tree, table) {
        return Some(name.map(|n| pystr::lower(&n)).unwrap_or_default());
    }
    let holder = object.map(|o| ast::unwrap_parens(tree, o));
    if let Some(name) = name {
        if pystr::lower(&name) == "getvariablevalue" && is_a_session_state_holder(tree, holder) {
            if let Ps1::Variable { name, .. } = tree.kind(holder.unwrap()) {
                if pystr::lower(name) == "pscmdlet" {
                    return Some("getvalue".to_string());
                }
            }
        }
    }
    None
}

/// `_intrinsic_name`.
fn intrinsic_name(tree: &Ps1Tree, call: NodeId) -> Option<String> {
    let first = *arguments_of(tree, call).first()?;
    ast::string_value_ref(tree, Some(first))
}

/// `_intrinsic_references`.
fn intrinsic_references(tree: &Ps1Tree, call: NodeId) -> Vec<NamedReference> {
    let Some(method) = intrinsic_method(tree, call) else { return Vec::new() };
    if method.is_empty() {
        return Vec::new();
    }
    let role = variable_intrinsic_role(&method);
    let written = intrinsic_name(tree, call);
    let (Some(role), Some(written)) = (role, written) else { return Vec::new() };
    if ast::has_wildcard(&written) {
        return Vec::new();
    }
    let hands_out = method == "get" && left_by(tree, call) == Left::Variables;
    resolve(call, &written, role, NameTarget::Local, hands_out).into_iter().collect()
}

/// `environment_method`.
pub fn environment_method(tree: &Ps1Tree, call: NodeId) -> Option<String> {
    let Ps1::InvokeMember { object, access, .. } = tree.kind(call) else { return None };
    if *access != AccessKind::Static {
        return None;
    }
    let method = member_name(tree, call).map(|n| pystr::lower(&n)).unwrap_or_default();
    let type_name = match object.map(|o| tree.kind(o)) {
        Some(Ps1::TypeExpression { name }) => name,
        _ => return if environment_method_role(&method).is_some() { Some(method) } else { None },
    };
    if ast::normalize_dotnet_type_name(type_name) != "environment" {
        return None;
    }
    Some(method)
}

/// `_environment_role`.
fn environment_role(tree: &Ps1Tree, call: NodeId) -> Option<NameRole> {
    let method = environment_method(tree, call)?;
    if method.is_empty() {
        return Some(NameRole::Appends);
    }
    let role = environment_method_role(&method);
    let arguments = arguments_of(tree, call);
    if role != Some(NameRole::Writes) || arguments.len() < 3 {
        return role;
    }
    match environment_target(tree, arguments[2]) {
        None => Some(NameRole::Appends),
        Some(target) => {
            if REGISTRY_TARGETS.contains(&target.as_str()) {
                None
            } else {
                role
            }
        }
    }
}

/// `_environment_target`.
fn environment_target(tree: &Ps1Tree, argument: NodeId) -> Option<String> {
    let argument = ast::unwrap_parens(tree, argument);
    let spelled = match tree.kind(argument) {
        Ps1::MemberAccess { object, access, .. } => {
            let typed = match object.map(|o| tree.kind(o)) {
                Some(Ps1::TypeExpression { name }) => {
                    ast::normalize_dotnet_type_name(name) == "environmentvariabletarget"
                }
                _ => false,
            };
            if *access == AccessKind::Static && typed {
                member_name(tree, argument)
            } else {
                None
            }
        }
        _ => ast::string_value_ref(tree, Some(argument)),
    };
    spelled.map(|s| pystr::lower(&s))
}

/// `_environment_names`.
fn environment_names(tree: &Ps1Tree, call: NodeId) -> Option<Vec<String>> {
    let method = environment_method(tree, call)?;
    let arguments = arguments_of(tree, call);
    if method.is_empty() || arguments.is_empty() {
        return None;
    }
    let written = ast::string_value_ref(tree, Some(ast::unwrap_parens(tree, arguments[0])))?;
    if method == "expandenvironmentvariables" {
        let pieces: Vec<&str> = written.split('%').collect();
        let n = pieces.len();
        if n < 2 {
            return Some(Vec::new());
        }
        return Some(pieces[1..n - 1].iter().map(|s| s.to_string()).collect());
    }
    if method == "getenvironmentvariables" {
        return None;
    }
    Some(vec![written])
}

/// `_environment_references`.
fn environment_references(tree: &Ps1Tree, call: NodeId) -> Vec<NamedReference> {
    let Some(role) = environment_role(tree, call) else { return Vec::new() };
    environment_names(tree, call)
        .unwrap_or_default()
        .iter()
        .map(|name| drive_reference(call, ENVIRONMENT_PREFIX, name, role, NameTarget::Script, false))
        .collect()
}

/// `_environment_call_sweeps`.
fn environment_call_sweeps(tree: &Ps1Tree, call: NodeId) -> Vec<EnvironmentSweep> {
    let Some(role) = environment_role(tree, call) else { return Vec::new() };
    if environment_names(tree, call).is_some() {
        return Vec::new();
    }
    let mut pattern = "*".to_string();
    let arguments = arguments_of(tree, call);
    if !arguments.is_empty() {
        if let Some(method) = environment_method(tree, call) {
            if ONE_NAME_ENVIRONMENT_METHODS.contains(&method.as_str()) {
                pattern = names_beginning_with(&spelled_head(tree, arguments[0]));
            }
        }
    }
    vec![EnvironmentSweep { pattern, role, node: call }]
}

/// `_reference_references`.
fn reference_references(tree: &Ps1Tree, var: NodeId) -> Vec<NamedReference> {
    let Some(cast) = tree.parent(var) else { return Vec::new() };
    if !ast::is_reference_cast(tree, Some(cast)) {
        return Vec::new();
    }
    let mut cursor = cast;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        if !matches!(tree.kind(p), Ps1::ParenExpression { .. }) {
            break;
        }
        cursor = p;
        parent = tree.parent(p);
    }
    if let Some(p) = parent {
        if let Ps1::InvokeMember { arguments, .. } = tree.kind(p) {
            if arguments.contains(&cursor) {
                return Vec::new();
            }
        }
    }
    vec![NamedReference::new(ast::binding_key(tree, var), NameRole::Reads, NameTarget::Local, var, true)]
}

/// `_intrinsic_unreadable_target`.
fn intrinsic_unreadable_target(tree: &Ps1Tree, call: NodeId) -> Option<NameTarget> {
    let method = intrinsic_method(tree, call)?;
    let Some(role) = variable_intrinsic_role(&method) else { return Some(NameTarget::Unreadable) };
    if let Some(written) = intrinsic_name(tree, call) {
        if !ast::has_wildcard(&written) {
            return None;
        }
    }
    if role != NameRole::Reads {
        return Some(NameTarget::Local);
    }
    if method == "get" && left_by(tree, call) == Left::Variables {
        return Some(NameTarget::Unreadable);
    }
    None
}

/// `_leaks_the_variable_table`.
fn leaks_the_variable_table(tree: &Ps1Tree, var: NodeId) -> bool {
    if !is_a_session_state_holder(tree, Some(var)) {
        return false;
    }
    let Some((access, name)) = next_member(tree, var) else { return true };
    let Some(name) = name else { return true };
    let is_call = matches!(tree.kind(access), Ps1::InvokeMember { .. });
    if is_call || !HOLDER_MEMBERS_WITH_VARIABLES.contains(&name.as_str()) {
        return false;
    }
    if name == "invokeprovider" {
        return true;
    }
    let Some((access, name)) = next_member(tree, access) else { return true };
    let Some(name) = name else { return true };
    let is_call = matches!(tree.kind(access), Ps1::InvokeMember { .. });
    if SESSION_STATE_MEMBERS_WITHOUT_VARIABLES.contains(&name.as_str()) {
        return is_call;
    }
    if name != "psvariable" || is_call {
        return true;
    }
    match tree.parent(access) {
        Some(call) => match tree.kind(call) {
            Ps1::InvokeMember { object, .. } => *object != Some(access),
            _ => true,
        },
        None => true,
    }
}

/// `_next_member`.
fn next_member(tree: &Ps1Tree, node: NodeId) -> Option<(NodeId, Option<String>)> {
    let mut cursor = node;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        if !matches!(tree.kind(p), Ps1::ParenExpression { .. }) {
            break;
        }
        cursor = p;
        parent = tree.parent(p);
    }
    let parent = parent?;
    let (object, access) = access_parts(tree, parent)?;
    if object != Some(cursor) {
        return None;
    }
    if access != AccessKind::Instance {
        return None;
    }
    let name = member_name(tree, parent);
    Some((parent, name.map(|n| pystr::lower(&n))))
}
