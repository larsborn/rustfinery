//! The closed-world model of the PowerShell analysis substrate: a port of
//! `refinery.lib.scripts.ps1.analysis.world`.
//!
//! Whether the script leaves the .NET type system and the command table intact, so that a
//! present-member purity grant can be trusted. `measure_world` produces the whole-run verdict and
//! the opener positions the flow gate (`worldflow`) floods from in one walk.

use std::any::Any;
use std::collections::HashSet;

use indexmap::IndexSet;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::model::*;
use crate::scripts::ps1::options;
use crate::scripts::ps1::patterns;

use super::aliasdef::extract_alias_definition;
use super::naming::{
    access_parts, environment_method, is_content_changing_command, is_item_changing_command, member_name, partition,
    rpartition, lstrip_chars, second_item_parameter,
};

/// `WorldRole`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum WorldRole {
    Leak,
    Mutation,
    Identity,
    None,
    Unknown,
}

impl WorldRole {
    pub fn name(self) -> &'static str {
        match self {
            WorldRole::Leak => "LEAK",
            WorldRole::Mutation => "MUTATION",
            WorldRole::Identity => "IDENTITY",
            WorldRole::None => "NONE",
            WorldRole::Unknown => "UNKNOWN",
        }
    }
}

/// `_LEAK_CMDLETS`.
const LEAK_CMDLETS: [&str; 9] = [
    "invoke-command",
    "invoke-expression",
    "invoke-history",
    "register-cimindicationevent",
    "register-engineevent",
    "register-objectevent",
    "register-wmievent",
    "start-job",
    "start-threadjob",
];

/// `_CALLER_SCOPE_LEAKS`.
const CALLER_SCOPE_LEAKS: [&str; 1] = ["invoke-expression"];

/// `_MODULE_LOADER_CMDLETS`.
const MODULE_LOADER_CMDLETS: [&str; 4] = ["add-pssnapin", "import-module", "import-pssession", "new-module"];

/// `_PURE_TYPE_MUTATION_CMDLETS`.
const PURE_TYPE_MUTATION_CMDLETS: [&str; 3] = ["add-member", "add-type", "update-typedata"];

/// `_ALIAS_CMDLETS`.
const ALIAS_CMDLETS: [&str; 4] = ["import-alias", "new-alias", "remove-alias", "set-alias"];

/// `_ALIAS_BINDING_COMMANDS`.
const ALIAS_BINDING_COMMANDS: [&str; 1] = ["set-alias"];

/// `_SCRIPT_FILE_SUFFIX`.
const SCRIPT_FILE_SUFFIX: &str = ".ps1";

/// `_IDENTITY_PROVIDERS`.
const IDENTITY_PROVIDERS: [&str; 2] = ["alias", "function"];

/// `_PATH_PARAMETERS`, `_DESTINATION_PARAMETERS`.
const PATH_PARAMETERS: [&str; 2] = ["path", "literalpath"];
const DESTINATION_PARAMETERS: [&str; 2] = ["destination", "newname"];

/// `_LOCATION_COMMANDS`.
const LOCATION_COMMANDS: [&str; 2] = ["push-location", "set-location"];

/// `_NEW_DRIVE`.
const NEW_DRIVE: &str = "new-psdrive";

/// `_ENVIRONMENT_PROVIDERS`.
const ENVIRONMENT_PROVIDERS: [&str; 2] = ["env", "environment"];

/// `_SESSION_HOLDERS`.
const SESSION_HOLDERS: [&str; 2] = ["executioncontext", "pscmdlet"];

/// `_SESSION_INTRINSICS`.
const SESSION_INTRINSICS: [&str; 8] =
    ["drive", "invokecommand", "invokeprovider", "module", "path", "provider", "psvariable", "sessionstate"];

/// `_TABLE_WRITING_INTRINSICS`.
const TABLE_WRITING_INTRINSICS: [&str; 3] = ["drive", "invokeprovider", "module"];

/// `_COMMAND_DEFINITION_KEYWORDS`.
const COMMAND_DEFINITION_KEYWORDS: [&str; 2] = ["workflow", "configuration"];

/// `_COMMAND_LOOKUP_HOOKS`.
const COMMAND_LOOKUP_HOOKS: [&str; 3] = ["commandnotfoundaction", "postcommandlookupaction", "precommandlookupaction"];

/// `_MEMBER_MUTATORS`.
const MEMBER_MUTATORS: [&str; 2] = ["add", "remove"];

/// `_ASSEMBLY_LOADERS`.
const ASSEMBLY_LOADERS: [&str; 5] = ["load", "loadfile", "loadfrom", "loadwithpartialname", "unsafeloadfrom"];

fn is_mutation_cmdlet(key: &str) -> bool {
    MODULE_LOADER_CMDLETS.contains(&key) || PURE_TYPE_MUTATION_CMDLETS.contains(&key)
}

/// `_NAME_BINDING_COMMANDS`: the aliasing cmdlets but `Import-Alias`, and the item changers.
fn is_name_binding_command(command: &str) -> bool {
    (ALIAS_CMDLETS.contains(&command) && command != "import-alias") || is_item_changing_command(command)
}

/// `member_may_be(node.member, names)` for a member access or call.
fn member_may_be(tree: &Ps1Tree, access: NodeId, names: &[&str]) -> bool {
    match member_name(tree, access) {
        None => true,
        Some(name) => names.contains(&pystr::lower(&name).as_str()),
    }
}

fn command_arguments(tree: &Ps1Tree, cmd: NodeId) -> &[NodeId] {
    match tree.kind(cmd) {
        Ps1::CommandInvocation { arguments, .. } | Ps1::InvokeMember { arguments, .. } => arguments,
        _ => &[],
    }
}

/// `arg.value if isinstance(arg, Ps1CommandArgument) else arg`.
fn argument_value(tree: &Ps1Tree, argument: NodeId) -> Option<NodeId> {
    match tree.kind(argument) {
        Ps1::CommandArgument { value, .. } => *value,
        _ => Some(argument),
    }
}

/// `command_role`.
pub fn command_role(name: &str) -> WorldRole {
    let key = ast::resolve_command_spelling(name);
    if LEAK_CMDLETS.contains(&key.as_str()) {
        return WorldRole::Leak;
    }
    if is_mutation_cmdlet(&key) {
        return WorldRole::Mutation;
    }
    if ALIAS_CMDLETS.contains(&key.as_str()) {
        return WorldRole::Identity;
    }
    WorldRole::None
}

/// `_opens_type_system`.
pub fn opens_type_system(role: WorldRole) -> bool {
    matches!(role, WorldRole::Leak | WorldRole::Mutation | WorldRole::Unknown)
}

/// `_opens_command_namespace`.
pub fn opens_command_namespace(tree: &Ps1Tree, node: NodeId, role: WorldRole) -> bool {
    if matches!(role, WorldRole::Leak | WorldRole::Identity | WorldRole::Unknown) {
        return true;
    }
    if role == WorldRole::Mutation && matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
        if loaded_by_using(tree, node).as_deref() == Some("module") {
            return true;
        }
        let name = ast::resolve_command_name(tree, node).unwrap_or_default();
        return MODULE_LOADER_CMDLETS.contains(&name.as_str());
    }
    false
}

/// `_loaded_by_using`.
fn loaded_by_using(tree: &Ps1Tree, cmd: NodeId) -> Option<String> {
    if !ast::is_using_statement(tree, Some(cmd)) {
        return None;
    }
    let first = *command_arguments(tree, cmd).first()?;
    let Ps1::CommandArgument { kind, value, .. } = tree.kind(first) else { return None };
    if *kind != ArgumentKind::Positional {
        return None;
    }
    let kind = pystr::lower(&ast::string_value_ref(tree, *value).unwrap_or_default());
    if kind == "module" || kind == "assembly" {
        Some(kind)
    } else {
        None
    }
}

/// `Ps1ShadowSite`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowSite {
    pub name: String,
    pub site: NodeId,
}

/// `Ps1WorldMeasurement`.
#[derive(Clone, Debug)]
pub struct WorldMeasurement {
    pub world: TypeWorld,
    pub openers: Vec<NodeId>,
    pub type_openers: Vec<NodeId>,
    pub command_openers: Vec<NodeId>,
    pub table_writers: Vec<NodeId>,
    pub shadow_sites: Vec<ShadowSite>,
    pub invoked_command_names: HashSet<String>,
    pub root: NodeId,
    pub build_version: u64,
}

/// `_carries_the_binding`.
fn carries_the_binding(written: &str) -> bool {
    ast::binds_parameter(written, "name") || ast::binds_parameter(written, "value")
}

/// `_runs_unreadable_code`.
fn runs_unreadable_code(tree: &Ps1Tree, node: NodeId, role: WorldRole) -> bool {
    if role == WorldRole::Mutation || role == WorldRole::None {
        return false;
    }
    if installs_a_command_lookup_hook(tree, node) {
        return false;
    }
    if role != WorldRole::Identity {
        return true;
    }
    match tree.kind(node) {
        Ps1::InvokeMember { .. } => return !writes_identity_through_the_session(tree, node),
        Ps1::CommandInvocation { .. } => {}
        _ => return true,
    }
    let command = ast::normalize_command_name(&ast::resolve_command_name(tree, node).unwrap_or_default());
    if LOCATION_COMMANDS.contains(&command.as_str()) {
        return false;
    }
    if command == NEW_DRIVE {
        return drive_provider(tree, node) != DriveProvider::Identity;
    }
    if !is_name_binding_command(&command) {
        return true;
    }
    binds_what_the_walk_cannot_read(tree, node)
}

/// `_binds_what_the_walk_cannot_read`.
fn binds_what_the_walk_cannot_read(tree: &Ps1Tree, cmd: NodeId) -> bool {
    let mut pending: Option<&str> = None;
    for &argument in command_arguments(tree, cmd) {
        let Ps1::CommandArgument { kind, name, value } = tree.kind(argument) else {
            if !is_written_out(tree, Some(argument)) {
                return true;
            }
            continue;
        };
        let carries = match kind {
            ArgumentKind::Switch => {
                pending = Some(name);
                continue;
            }
            ArgumentKind::Named => carries_the_binding(name),
            ArgumentKind::Positional => pending.map_or(true, carries_the_binding),
        };
        pending = None;
        if carries && !is_written_out(tree, *value) {
            return true;
        }
    }
    false
}

/// `_is_written_out`.
fn is_written_out(tree: &Ps1Tree, value: Option<NodeId>) -> bool {
    let Some(value) = value else { return true };
    let value = ast::unwrap_parens(tree, value);
    match tree.kind(value) {
        Ps1::ScriptBlock { .. } => true,
        Ps1::ArrayLiteral { elements } => elements.iter().all(|&e| is_written_out(tree, Some(e))),
        _ => ast::string_value_ref(tree, Some(value)).is_some(),
    }
}

/// `measure_world`.
pub fn measure_world(tree: &Ps1Tree, root: NodeId, options: Option<&dyn Any>) -> WorldMeasurement {
    let trusting = options::eval_is_trusted(options);
    let mut type_system_closed = true;
    let mut command_table_closed = true;
    let mut closed_but_for_alias_bindings = true;
    let mut shadowed: IndexSet<String> = IndexSet::new();
    let mut openers = Vec::new();
    let mut type_openers = Vec::new();
    let mut command_openers = Vec::new();
    let mut table_writers = Vec::new();
    let mut shadow_sites = Vec::new();
    let mut invoked: HashSet<String> = HashSet::new();
    for node in tree.walk(root) {
        let mut resolved: Option<String> = None;
        if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
            let names = ast::resolved_command_names(tree, node);
            resolved = names.first().cloned();
            invoked.extend(names);
        }
        if is_listing_writer_node(tree, node) {
            let written = writes_the_listing(tree, node, resolved.as_deref());
            if written == ListingWrite::PlainSight || (written == ListingWrite::Unreadable && !trusting) {
                table_writers.push(node);
            }
        }
        let redefined = identity_redefinitions(tree, node);
        for record in &redefined {
            shadowed.insert(record.name.clone());
            shadow_sites.push(ShadowSite { name: record.name.clone(), site: node });
        }
        let role = opens_world(tree, node, &redefined);
        if role == WorldRole::None || (trusting && runs_unreadable_code(tree, node, role)) {
            continue;
        }
        openers.push(node);
        if opens_type_system(role) {
            type_system_closed = false;
            type_openers.push(node);
        }
        if opens_command_namespace(tree, node, role) {
            command_table_closed = false;
            command_openers.push(node);
        }
        if !opens_world_only_by_binding_an_alias(tree, node) {
            closed_but_for_alias_bindings = false;
        }
    }
    let world = TypeWorld::new(
        type_system_closed,
        shadowed.into_iter().collect(),
        Some(closed_but_for_alias_bindings),
        Some(command_table_closed),
    );
    WorldMeasurement {
        world,
        openers,
        type_openers,
        command_openers,
        table_writers,
        shadow_sites,
        invoked_command_names: invoked,
        root,
        build_version: tree.tree_version(root),
    }
}

/// `names_taken_over`.
pub fn names_taken_over(tree: &Ps1Tree, root: NodeId) -> HashSet<String> {
    tree.walk(root).into_iter().flat_map(|node| identity_redefinitions(tree, node)).map(|record| record.name).collect()
}

/// `Ps1TypeWorld`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeWorld {
    type_system_closed: bool,
    command_table_closed: bool,
    closed_but_for_alias_bindings: bool,
    shadowed: HashSet<String>,
}

impl TypeWorld {
    /// `Ps1TypeWorld(type_system_closed, shadowed, closed_but_for_alias_bindings, command_table_closed)`.
    pub fn new(
        type_system_closed: bool,
        shadowed: HashSet<String>,
        closed_but_for_alias_bindings: Option<bool>,
        command_table_closed: Option<bool>,
    ) -> TypeWorld {
        let command_table_closed = command_table_closed.unwrap_or(type_system_closed);
        let closed_but_for_alias_bindings =
            closed_but_for_alias_bindings.unwrap_or(type_system_closed && command_table_closed);
        TypeWorld { type_system_closed, command_table_closed, closed_but_for_alias_bindings, shadowed }
    }

    /// `Ps1TypeWorld(False, frozenset())`: a world nothing was measured over.
    pub fn unmeasured() -> TypeWorld {
        TypeWorld::new(false, HashSet::new(), None, None)
    }

    pub fn closed_but_for_alias_bindings(&self) -> bool {
        self.closed_but_for_alias_bindings
    }

    pub fn type_system_closed(&self) -> bool {
        self.type_system_closed
    }

    pub fn closed_for_the_whole_run(&self) -> bool {
        self.type_system_closed && self.command_table_closed
    }

    pub fn command_table_closed(&self) -> bool {
        self.command_table_closed
    }

    pub fn command_shadowed(&self, name: &str) -> bool {
        self.shadowed.contains(&ast::normalize_command_name(name))
    }

    pub fn may_trust_command_name(&self, name: &str) -> bool {
        self.closed_for_the_whole_run() && !self.command_shadowed(name)
    }

    pub fn runs_the_command_it_names(&self, name: &str) -> bool {
        self.command_table_closed && !self.command_shadowed(name)
    }

    pub fn shadowed_names(&self) -> &HashSet<String> {
        &self.shadowed
    }
}

/// `build_closed_world`.
pub fn build_closed_world(tree: &Ps1Tree, root: NodeId) -> TypeWorld {
    measure_world(tree, root, None).world
}

/// `runs_code_supplied_as_data`.
pub fn runs_code_supplied_as_data(tree: &Ps1Tree, measurement: &WorldMeasurement) -> bool {
    measurement.openers.iter().any(|&node| runs_code_it_cannot_read(tree, node))
}

/// `runs_code_it_cannot_read`.
pub fn runs_code_it_cannot_read(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(opens_world(tree, node, &identity_redefinitions(tree, node)), WorldRole::Leak | WorldRole::Unknown)
}

/// `_opens_world_only_by_binding_an_alias`.
fn opens_world_only_by_binding_an_alias(tree: &Ps1Tree, node: NodeId) -> bool {
    if !matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
        return false;
    }
    if ast::is_opaque_dispatch(tree, node) || runs_another_script_file(tree, node) {
        return false;
    }
    if touches_identity_provider(tree, node) {
        return false;
    }
    ast::resolve_command_name(tree, node).is_some_and(|name| ALIAS_BINDING_COMMANDS.contains(&name.as_str()))
}

/// `opens_command_table_only_by_binding`.
pub fn opens_command_table_only_by_binding(tree: &Ps1Tree, node: NodeId) -> Option<String> {
    if !matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
        return None;
    }
    let alias = extract_alias_definition(tree, node)?;
    if alias.refuse {
        return None;
    }
    Some(ast::resolve_command_spelling(&alias.name))
}

/// `_IdentityBody`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum IdentityBody {
    VisibleBlock,
    OpaqueValue,
    ExternalCommand,
}

/// `_IdentityRedefinition`.
#[derive(Clone, Debug)]
struct IdentityRedefinition {
    name: String,
    body: IdentityBody,
}

/// `_identity_redefinitions`.
fn identity_redefinitions(tree: &Ps1Tree, node: NodeId) -> Vec<IdentityRedefinition> {
    match tree.kind(node) {
        Ps1::FunctionDefinition { name, .. } => {
            let mut names = vec![name.clone()];
            names.extend(ast::declared_command_aliases_ref(tree, node));
            names
                .iter()
                .map(|name| IdentityRedefinition { name: ast::normalize_command_name(name), body: IdentityBody::VisibleBlock })
                .collect()
        }
        Ps1::CommandInvocation { .. } => match command_definition_keyword_redefinition(tree, node) {
            Some(keyword) => vec![keyword],
            None => provider_path_redefinitions(tree, node),
        },
        Ps1::AssignmentExpression { target, .. } => {
            let targets = ast::assignment_target_variables(tree, *target);
            let single = targets.len() == 1
                && !ast::unwrap_assignment_target(tree, *target)
                    .is_some_and(|t| matches!(tree.kind(t), Ps1::ArrayLiteral { .. }));
            targets
                .into_iter()
                .filter_map(|variable| match tree.kind(variable) {
                    Ps1::Variable { name, scope, .. } if matches!(scope, ScopeModifier::Alias | ScopeModifier::Function) => {
                        Some(IdentityRedefinition {
                            name: ast::normalize_command_name(name),
                            body: assigned_identity_body(tree, node, *scope, single),
                        })
                    }
                    _ => None,
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// `_assigned_identity_body`.
fn assigned_identity_body(tree: &Ps1Tree, node: NodeId, scope: ScopeModifier, single: bool) -> IdentityBody {
    if scope == ScopeModifier::Alias {
        return IdentityBody::ExternalCommand;
    }
    let Ps1::AssignmentExpression { operator, value, .. } = tree.kind(node) else { return IdentityBody::OpaqueValue };
    let Some(value) = *value else { return IdentityBody::OpaqueValue };
    if !single || operator != "=" {
        return IdentityBody::OpaqueValue;
    }
    if matches!(tree.kind(ast::unwrap_parens(tree, value)), Ps1::ScriptBlock { .. }) {
        return IdentityBody::VisibleBlock;
    }
    IdentityBody::OpaqueValue
}

/// `_provider_path_redefinitions`.
fn provider_path_redefinitions(tree: &Ps1Tree, cmd: NodeId) -> Vec<IdentityRedefinition> {
    let command = ast::normalize_command_name(&ast::resolve_command_name(tree, cmd).unwrap_or_default());
    if !is_item_changing_command(&command) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for &argument in command_arguments(tree, cmd) {
        let Some(text) = ast::string_value_ref(tree, argument_value(tree, argument)) else { continue };
        if let Some(item) = identity_provider_item_name(&text) {
            out.push(IdentityRedefinition { name: ast::normalize_command_name(item), body: IdentityBody::OpaqueValue });
        }
    }
    out
}

/// `_identity_provider_item_name`.
fn identity_provider_item_name(path: &str) -> Option<&str> {
    for spelling in [path, rpartition(path, "\\").2] {
        let (drive, separator, item) = partition(spelling, ":");
        if separator && IDENTITY_PROVIDERS.contains(&pystr::lower(drive).as_str()) {
            let item = lstrip_chars(item, &['\\', ':']);
            if !item.is_empty() {
                return Some(item);
            }
        }
    }
    None
}

/// `command_definition_keyword_binding`: the defined name and the script block body.
pub fn command_definition_keyword_binding(tree: &Ps1Tree, cmd: NodeId) -> Option<(String, NodeId)> {
    let resolved = ast::resolve_command_name(tree, cmd)?;
    if !COMMAND_DEFINITION_KEYWORDS.contains(&resolved.as_str()) {
        return None;
    }
    let positionals: Vec<Option<NodeId>> = command_arguments(tree, cmd)
        .iter()
        .filter_map(|&argument| match tree.kind(argument) {
            Ps1::CommandArgument { kind: ArgumentKind::Positional, value, .. } => Some(*value),
            _ => None,
        })
        .collect();
    let body = positionals.iter().flatten().copied().find(|&v| matches!(tree.kind(v), Ps1::ScriptBlock { .. }))?;
    let name = ast::string_value_ref(tree, *positionals.first()?)?;
    Some((ast::normalize_command_name(&name), body))
}

/// `_command_definition_keyword_redefinition`.
fn command_definition_keyword_redefinition(tree: &Ps1Tree, cmd: NodeId) -> Option<IdentityRedefinition> {
    let (name, _) = command_definition_keyword_binding(tree, cmd)?;
    Some(IdentityRedefinition { name, body: IdentityBody::VisibleBlock })
}

/// `_opens_world`.
fn opens_world(tree: &Ps1Tree, node: NodeId, redefined: &[IdentityRedefinition]) -> WorldRole {
    match tree.kind(node) {
        Ps1::ClassDefinition { .. } | Ps1::EnumDefinition { .. } => WorldRole::Mutation,
        Ps1::CommandInvocation { .. } => command_opens_world(tree, node),
        Ps1::InvokeMember { .. } => {
            if is_type_accelerator_mutation(tree, node)
                || is_psobject_member_mutation(tree, node)
                || loads_an_assembly(tree, node)
            {
                return WorldRole::Mutation;
            }
            if ast::may_create_a_scriptblock(tree, node)
                || ast::is_scriptblock_invoke(tree, node)
                || ast::is_execution_context_invoke(tree, node)
            {
                return WorldRole::Leak;
            }
            if installs_a_command_lookup_hook(tree, node) {
                return WorldRole::Identity;
            }
            if writes_identity_through_the_session(tree, node) {
                return WorldRole::Identity;
            }
            WorldRole::None
        }
        Ps1::AssignmentExpression { .. } => {
            if installs_a_command_lookup_hook(tree, node) {
                return WorldRole::Identity;
            }
            if redefined.iter().any(|record| record.body != IdentityBody::VisibleBlock) {
                return WorldRole::Identity;
            }
            WorldRole::None
        }
        _ => WorldRole::None,
    }
}

/// `_installs_a_command_lookup_hook`.
fn installs_a_command_lookup_hook(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Ps1::AssignmentExpression { target, .. } => {
            let Some(target) = *target else { return false };
            if !matches!(tree.kind(target), Ps1::MemberAccess { .. }) {
                return false;
            }
            match member_name(tree, target) {
                None => may_reach_a_hook(tree, target),
                Some(member) => COMMAND_LOOKUP_HOOKS.contains(&pystr::lower(&member).as_str()),
            }
        }
        Ps1::InvokeMember { arguments, .. } => match member_name(tree, node) {
            None => arguments.len() == 1 && may_reach_a_hook(tree, node),
            Some(member) => {
                let member = pystr::lower(&member);
                match member.strip_prefix("set_") {
                    Some(rest) => COMMAND_LOOKUP_HOOKS.contains(&rest),
                    None => false,
                }
            }
        },
        _ => false,
    }
}

/// `_may_reach_a_hook`.
fn may_reach_a_hook(tree: &Ps1Tree, node: NodeId) -> bool {
    let Some((receiver, access)) = access_parts(tree, node) else { return true };
    let type_name = match receiver.map(|r| tree.kind(r)) {
        Some(Ps1::TypeExpression { name }) if access == AccessKind::Static => name,
        _ => return true,
    };
    let Some(members) = data::type_members(type_name) else { return true };
    members.iter().any(|(name, record)| {
        COMMAND_LOOKUP_HOOKS.contains(&pystr::lower(name).as_str())
            && record.get("static").is_some_and(|v| v.truthy())
            && record.get("writable").is_some_and(|v| v.truthy())
    })
}

/// `_command_opens_world`.
fn command_opens_world(tree: &Ps1Tree, cmd: NodeId) -> WorldRole {
    if ast::is_opaque_dispatch(tree, cmd) {
        return WorldRole::Unknown;
    }
    if loaded_by_using(tree, cmd).is_some() {
        return WorldRole::Mutation;
    }
    let name = ast::resolve_command_name(tree, cmd);
    if let Some(name) = name.as_deref() {
        let role = command_role(name);
        if role != WorldRole::None {
            return role;
        }
    }
    if runs_another_script_file(tree, cmd) {
        return WorldRole::Leak;
    }
    let Some(name) = name else { return WorldRole::None };
    if touches_identity_provider(tree, cmd) {
        return WorldRole::Identity;
    }
    if ast::normalize_command_name(&name) == NEW_DRIVE && drive_provider(tree, cmd) != DriveProvider::Other {
        return WorldRole::Identity;
    }
    WorldRole::None
}

/// `runs_another_script_file`.
pub fn runs_another_script_file(tree: &Ps1Tree, cmd: NodeId) -> bool {
    let Some(literal) = ast::command_name_literal(tree, cmd) else { return false };
    let Ps1::CommandInvocation { invocation_operator, .. } = tree.kind(cmd) else { return false };
    let value = tree.kind(literal).string_value().unwrap_or_default();
    invocation_operator == "." || pystr::lower(value).ends_with(SCRIPT_FILE_SUFFIX)
}

/// `touches_identity_provider`.
pub fn touches_identity_provider(tree: &Ps1Tree, cmd: NodeId) -> bool {
    command_arguments(tree, cmd).iter().any(|&argument| {
        ast::string_value_ref(tree, argument_value(tree, argument)).is_some_and(|text| names_an_identity_path(&text))
    })
}

/// `runs_code_in_the_calling_scope`.
pub fn runs_code_in_the_calling_scope(tree: &Ps1Tree, cmd: NodeId, resolved: Option<&str>) -> bool {
    if let Ps1::CommandInvocation { invocation_operator, .. } = tree.kind(cmd) {
        if ast::command_name_literal(tree, cmd).is_some() && invocation_operator == "." {
            return true;
        }
    }
    let Some(resolved) = resolved else { return false };
    let name = ast::normalize_command_name(rpartition(resolved, "\\").2);
    if CALLER_SCOPE_LEAKS.contains(&name.as_str()) {
        return true;
    }
    name == "invoke-command" && ast::switch_setting(tree, cmd, "nonewscope") != Some(false)
}

/// `may_touch_identity_provider`.
pub fn may_touch_identity_provider(tree: &Ps1Tree, cmd: NodeId) -> bool {
    if touches_identity_provider(tree, cmd) {
        return true;
    }
    let command = ast::normalize_command_name(&ast::resolve_command_name(tree, cmd).unwrap_or_default());
    if !is_item_changing_command(&command) {
        return false;
    }
    command_arguments(tree, cmd).iter().any(|&argument| ast::string_value_ref(tree, argument_value(tree, argument)).is_none())
}

/// `_names_an_identity_path`.
fn names_an_identity_path(text: &str) -> bool {
    for spelling in [text, rpartition(text, "\\").2] {
        let (drive, separator, _) = partition(spelling, ":");
        if separator && IDENTITY_PROVIDERS.contains(&pystr::lower(drive).as_str()) {
            return true;
        }
    }
    false
}

/// `_environment_item`.
fn environment_item(text: &str) -> Option<&str> {
    for spelling in [text, rpartition(text, "\\").2] {
        let (drive, separator, item) = partition(spelling, ":");
        if separator && ENVIRONMENT_PROVIDERS.contains(&pystr::lower(drive).as_str()) {
            return Some(lstrip_chars(item, &['\\', '/', ':']));
        }
    }
    None
}

/// `_stores_a_listing_environment_name`.
fn stores_a_listing_environment_name(text: &str) -> bool {
    let Some(item) = environment_item(text) else { return false };
    if item.is_empty() {
        return true;
    }
    match patterns::wildcard_regex(item, false) {
        None => true,
        Some(regex) => data::LISTING_ENVIRONMENT_NAMES.iter().any(|name| regex.is_match(name)),
    }
}

/// `_DriveProvider`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DriveProvider {
    Identity,
    Environment,
    Other,
    Unreadable,
}

fn is_splatted_argument(tree: &Ps1Tree, value: Option<NodeId>) -> bool {
    matches!(value.map(|v| tree.kind(v)), Some(Ps1::Variable { splatted: true, .. }))
}

/// `_drive_provider`.
fn drive_provider(tree: &Ps1Tree, cmd: NodeId) -> DriveProvider {
    for &argument in command_arguments(tree, cmd) {
        let Ps1::CommandArgument { value, .. } = tree.kind(argument) else { return DriveProvider::Unreadable };
        if is_splatted_argument(tree, *value) {
            return DriveProvider::Unreadable;
        }
    }
    let mut provider = ast::bound_argument_value(tree, cmd, "psprovider");
    if provider.is_none() {
        let positionals = ast::free_positional_values(tree, cmd, NEW_DRIVE);
        let index = if ast::bound_argument_value(tree, cmd, "name").is_some() { 0 } else { 1 };
        provider = positionals.get(index).copied();
    }
    let Some(provider) = provider else { return DriveProvider::Other };
    let Some(text) = ast::string_value_ref(tree, Some(provider)) else { return DriveProvider::Unreadable };
    let name = pystr::lower(rpartition(&text, "\\").2);
    if IDENTITY_PROVIDERS.contains(&name.as_str()) {
        return DriveProvider::Identity;
    }
    if ENVIRONMENT_PROVIDERS.contains(&name.as_str()) {
        return DriveProvider::Environment;
    }
    DriveProvider::Other
}

/// `_session_holder_root`.
fn session_holder_root(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        match access_parts(tree, c) {
            Some((object, _)) => cursor = object,
            None => break,
        }
    }
    if is_a_session_holder(tree, cursor) {
        cursor
    } else {
        None
    }
}

/// `_is_a_session_holder`.
fn is_a_session_holder(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    let Some(node) = node else { return false };
    match tree.kind(node) {
        Ps1::Variable { name, scope, .. } => {
            is_variable_scope(*scope) && SESSION_HOLDERS.contains(&pystr::lower(name).as_str())
        }
        _ => false,
    }
}

/// `_VARIABLE_SCOPES`.
fn is_variable_scope(scope: ScopeModifier) -> bool {
    matches!(
        scope,
        ScopeModifier::Global
            | ScopeModifier::Local
            | ScopeModifier::None
            | ScopeModifier::Private
            | ScopeModifier::Script
            | ScopeModifier::Variable
    )
}

/// `_writes_identity_through_the_session`.
fn writes_identity_through_the_session(tree: &Ps1Tree, call: NodeId) -> bool {
    let Some(root) = session_holder_root(tree, call) else { return false };
    if let Some(first) = tree.parent(root) {
        if let Some((object, _)) = access_parts(tree, first) {
            if object == Some(root) {
                if let Some(member) = member_name(tree, first) {
                    if pystr::lower(&member) == "invokecommand" {
                        return false;
                    }
                }
            }
        }
    }
    command_arguments(tree, call)
        .iter()
        .any(|&argument| ast::string_value_ref(tree, Some(argument)).is_some_and(|text| names_an_identity_path(&text)))
}

/// `_ListingWrite`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ListingWrite {
    None,
    PlainSight,
    Unreadable,
}

/// `isinstance(node, _LISTING_WRITER_NODES)`.
fn is_listing_writer_node(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(
        tree.kind(node),
        Ps1::AssignmentExpression { .. } | Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. } | Ps1::Variable { .. }
    )
}

/// `_writes_the_listing`.
fn writes_the_listing(tree: &Ps1Tree, node: NodeId, resolved: Option<&str>) -> ListingWrite {
    match tree.kind(node) {
        Ps1::CommandInvocation { .. } => command_writes_the_listing(tree, node, resolved),
        Ps1::Variable { .. } => session_holder_writes_the_listing(tree, node),
        Ps1::AssignmentExpression { target, .. } => {
            let hit = ast::assignment_target_variables(tree, *target).into_iter().any(|variable| {
                matches!(tree.kind(variable), Ps1::Variable { name, scope: ScopeModifier::Env, .. }
                    if data::LISTING_ENVIRONMENT_NAMES.contains(&pystr::lower(name).as_str()))
            });
            if hit {
                ListingWrite::PlainSight
            } else {
                ListingWrite::None
            }
        }
        Ps1::InvokeMember { .. } => environment_call_writes_the_listing(tree, node),
        _ => ListingWrite::None,
    }
}

/// `_path_arguments`.
fn path_arguments(tree: &Ps1Tree, cmd: NodeId, command: &str) -> Option<Vec<String>> {
    for &argument in command_arguments(tree, cmd) {
        let Ps1::CommandArgument { value, .. } = tree.kind(argument) else { return None };
        if is_splatted_argument(tree, *value) {
            return None;
        }
    }
    let mut groups: Vec<&[&str]> = vec![&PATH_PARAMETERS];
    if second_item_parameter(command).is_some() {
        groups.push(&DESTINATION_PARAMETERS);
    }
    let mut texts = Vec::new();
    let mut slots = groups.len() as isize;
    for group in groups {
        for parameter in group {
            let Some(value) = ast::bound_parameter_value(tree, cmd, command, parameter) else { continue };
            let text = ast::string_value_ref(tree, Some(value))?;
            texts.push(text);
            slots -= 1;
            break;
        }
    }
    let free = ast::free_positional_values(tree, cmd, command);
    for &value in free.iter().take(slots.max(0) as usize) {
        let text = ast::string_value_ref(tree, Some(value))?;
        texts.push(text);
    }
    Some(texts)
}

/// `_command_writes_the_listing`.
fn command_writes_the_listing(tree: &Ps1Tree, cmd: NodeId, resolved: Option<&str>) -> ListingWrite {
    let command = ast::normalize_command_name(resolved.unwrap_or(""));
    if is_item_changing_command(&command) || is_content_changing_command(&command) {
        let Some(paths) = path_arguments(tree, cmd, &command) else { return ListingWrite::Unreadable };
        if paths.iter().any(|text| stores_a_listing_environment_name(text)) {
            return ListingWrite::PlainSight;
        }
        if ast::is_piped_into(tree, cmd) {
            return ListingWrite::Unreadable;
        }
        return ListingWrite::None;
    }
    if LOCATION_COMMANDS.contains(&command.as_str()) {
        let Some(paths) = path_arguments(tree, cmd, &command) else { return ListingWrite::Unreadable };
        if paths.iter().any(|text| environment_item(text).is_some()) {
            return ListingWrite::PlainSight;
        }
        return ListingWrite::None;
    }
    if command == NEW_DRIVE && drive_provider(tree, cmd) == DriveProvider::Environment {
        return ListingWrite::PlainSight;
    }
    ListingWrite::None
}

/// `_session_holder_writes_the_listing`.
fn session_holder_writes_the_listing(tree: &Ps1Tree, holder: NodeId) -> ListingWrite {
    if !is_a_session_holder(tree, Some(holder)) {
        return ListingWrite::None;
    }
    let mut members: Vec<String> = Vec::new();
    let mut node = holder;
    let mut call: Option<NodeId> = None;
    loop {
        let Some(parent) = tree.parent(node) else { break };
        let Some((object, _)) = access_parts(tree, parent) else { break };
        if object != Some(node) {
            break;
        }
        let Some(member) = member_name(tree, parent) else { return ListingWrite::Unreadable };
        members.push(pystr::lower(&member));
        node = parent;
        if matches!(tree.kind(parent), Ps1::InvokeMember { .. }) {
            call = Some(parent);
            break;
        }
    }
    if members.is_empty() {
        return ListingWrite::Unreadable;
    }
    if members.iter().any(|member| TABLE_WRITING_INTRINSICS.contains(&member.as_str())) {
        return ListingWrite::Unreadable;
    }
    let Some(call) = call else {
        let last = members.last().unwrap();
        return if SESSION_INTRINSICS.contains(&last.as_str()) { ListingWrite::Unreadable } else { ListingWrite::None };
    };
    let method = members[members.len() - 1].as_str();
    let owner = if members.len() > 1 { Some(members[members.len() - 2].as_str()) } else { None };
    let known = matches!(
        (owner, method),
        (Some("psvariable"), "set") | (Some("psvariable"), "remove") | (Some("path"), "setlocation") | (Some("path"), "pushcurrentlocation")
    );
    if !known {
        return ListingWrite::None;
    }
    let text = command_arguments(tree, call).first().and_then(|&first| ast::string_value_ref(tree, Some(first)));
    let Some(text) = text else { return ListingWrite::Unreadable };
    if environment_item(&text).is_some() {
        return ListingWrite::PlainSight;
    }
    ListingWrite::None
}

/// `_environment_call_writes_the_listing`.
fn environment_call_writes_the_listing(tree: &Ps1Tree, call: NodeId) -> ListingWrite {
    let method = environment_method(tree, call);
    match method.as_deref() {
        Some("") => return ListingWrite::Unreadable,
        Some("setenvironmentvariable") => {}
        _ => return ListingWrite::None,
    }
    let name = command_arguments(tree, call).first().and_then(|&first| ast::string_value_ref(tree, Some(first)));
    let Some(name) = name else { return ListingWrite::Unreadable };
    if data::LISTING_ENVIRONMENT_NAMES.contains(&pystr::lower(&name).as_str()) {
        return ListingWrite::PlainSight;
    }
    ListingWrite::None
}

/// `assigns_an_alias_name`.
pub fn assigns_an_alias_name(tree: &Ps1Tree, node: NodeId) -> bool {
    let Ps1::AssignmentExpression { target, .. } = tree.kind(node) else { return false };
    ast::assignment_target_variables(tree, *target)
        .into_iter()
        .any(|variable| matches!(tree.kind(variable), Ps1::Variable { scope: ScopeModifier::Alias, .. }))
}

fn type_expression_name(tree: &Ps1Tree, node: Option<NodeId>) -> Option<&str> {
    match node.map(|n| tree.kind(n)) {
        Some(Ps1::TypeExpression { name }) => Some(name),
        _ => None,
    }
}

/// `_is_type_accelerator_mutation`.
fn is_type_accelerator_mutation(tree: &Ps1Tree, node: NodeId) -> bool {
    let Some((object, access)) = access_parts(tree, node) else { return false };
    access == AccessKind::Static
        && type_expression_name(tree, object).is_some_and(|name| ast::normalize_dotnet_type_name(name).contains("typeaccelerators"))
        && member_may_be(tree, node, &MEMBER_MUTATORS)
}

/// `_loads_an_assembly`.
fn loads_an_assembly(tree: &Ps1Tree, node: NodeId) -> bool {
    let Some((object, access)) = access_parts(tree, node) else { return false };
    if access == AccessKind::Static {
        return type_expression_name(tree, object).is_some_and(|name| ast::normalize_dotnet_type_name(name) == "reflection.assembly")
            && member_may_be(tree, node, &ASSEMBLY_LOADERS);
    }
    if !member_may_be(tree, node, &["load"]) {
        return false;
    }
    let Some(object) = object else { return false };
    let Ps1::MemberAccess { object: inner, access: inner_access, .. } = tree.kind(object) else { return false };
    *inner_access == AccessKind::Static
        && type_expression_name(tree, *inner).is_some_and(|name| ast::normalize_dotnet_type_name(name) == "appdomain")
        && member_may_be(tree, object, &["currentdomain"])
}

/// `_is_psobject_member_mutation`.
fn is_psobject_member_mutation(tree: &Ps1Tree, node: NodeId) -> bool {
    let Some((members, access)) = access_parts(tree, node) else { return false };
    if access != AccessKind::Instance {
        return false;
    }
    if !member_may_be(tree, node, &MEMBER_MUTATORS) {
        return false;
    }
    let Some(members) = members else { return false };
    let Ps1::MemberAccess { object: psobject, .. } = tree.kind(members) else { return false };
    if !member_may_be(tree, members, &["members"]) {
        return false;
    }
    let Some(psobject) = *psobject else { return false };
    if !matches!(tree.kind(psobject), Ps1::MemberAccess { .. }) {
        return false;
    }
    member_may_be(tree, psobject, &["psobject"])
}

/// The private predicates of this module, exposed for the differential test
/// (`tests/scripts_ps1_world.rs`).
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// What `_opens_world` and `_identity_redefinitions` report of one node.
    pub struct NodeFacts {
        /// The role, `_opens_command_namespace`, `_opens_type_system` and `_runs_unreadable_code`
        /// where the role is not `NONE`.
        pub role: Option<(&'static str, bool, bool, bool)>,
        /// The name and the body of each redefinition.
        pub redefined: Vec<(String, &'static str)>,
    }

    pub fn node_facts(tree: &Ps1Tree, node: NodeId) -> NodeFacts {
        let redefined = identity_redefinitions(tree, node);
        let role = opens_world(tree, node, &redefined);
        let role = (role != WorldRole::None).then(|| {
            (role.name(), opens_command_namespace(tree, node, role), opens_type_system(role), runs_unreadable_code(tree, node, role))
        });
        let body = |b: IdentityBody| match b {
            IdentityBody::VisibleBlock => "VISIBLE_BLOCK",
            IdentityBody::OpaqueValue => "OPAQUE_VALUE",
            IdentityBody::ExternalCommand => "EXTERNAL_COMMAND",
        };
        NodeFacts { role, redefined: redefined.into_iter().map(|r| (r.name, body(r.body))).collect() }
    }

    /// `_writes_the_listing` as the generator writes it: always for an invocation, otherwise only
    /// where it is not `NONE`.
    pub fn listing(tree: &Ps1Tree, node: NodeId) -> Option<&'static str> {
        let name = |l: ListingWrite| match l {
            ListingWrite::None => "NONE",
            ListingWrite::PlainSight => "PLAIN_SIGHT",
            ListingWrite::Unreadable => "UNREADABLE",
        };
        if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
            let resolved = ast::resolve_command_name(tree, node);
            return Some(name(writes_the_listing(tree, node, resolved.as_deref())));
        }
        if !is_listing_writer_node(tree, node) {
            return None;
        }
        let written = writes_the_listing(tree, node, None);
        if written == ListingWrite::None {
            None
        } else {
            Some(name(written))
        }
    }
}
