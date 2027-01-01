//! What a PowerShell script may set in its session that changes what an error or a command does: a
//! port of `refinery.lib.scripts.ps1.analysis.session`.
//!
//! The reference remembers the [`Session`] of a script in a `WeakKeyDictionary` keyed by the root
//! and checked against its `tree_version`. Here that memo is a stash on the root
//! ([`Tree::set_stash`](crate::scripts::base::Tree::set_stash)): [`session_of`] reads it where it is
//! current and computes the answer otherwise, and [`session_of_mut`] also keeps what it computed.
//! Neither changes an answer.

use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::IndexSet;
use num_bigint::BigInt;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::analysis::model::{occurrence_role, OccurrenceRole};
use crate::scripts::ps1::analysis::naming::{named_references, unreadable_name_target, NameRole, NamedReference};
use crate::scripts::ps1::analysis::values::{ordinal_of, read};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::COMMON_PARAMETERS;
use crate::scripts::ps1::model::{integer_value, real_value, ArgumentKind, Ps1, Ps1Tree};

/// `_ERROR_ACTION_NAME`.
const ERROR_ACTION_NAME: &str = "erroraction";
/// `_INFORMATION_ACTION_NAME`.
const INFORMATION_ACTION_NAME: &str = "informationaction";

fn surfaces_of(parameter: &str) -> IndexSet<String> {
    let mut surfaces = IndexSet::new();
    surfaces.insert(parameter.to_string());
    // Subscripted in the reference: a surface without the parameter fails the load.
    let aliases = COMMON_PARAMETERS.get(parameter).unwrap_or_else(|| panic!("no common parameter {}", parameter));
    surfaces.extend(aliases.iter().cloned());
    surfaces
}

/// `_ERROR_ACTION`: the names `-ErrorAction` answers to.
pub static ERROR_ACTION: LazyLock<IndexSet<String>> = LazyLock::new(|| surfaces_of(ERROR_ACTION_NAME));
/// `_INFORMATION_ACTION`: the names `-InformationAction` answers to.
pub static INFORMATION_ACTION: LazyLock<IndexSet<String>> = LazyLock::new(|| surfaces_of(INFORMATION_ACTION_NAME));
/// `_COMMON_SURFACES`: every name a common parameter answers to.
static COMMON_SURFACES: LazyLock<IndexSet<String>> = LazyLock::new(|| {
    let mut surfaces = IndexSet::new();
    for (parameter, aliases) in COMMON_PARAMETERS.iter() {
        surfaces.insert(parameter.clone());
        surfaces.extend(aliases.iter().cloned());
    }
    surfaces
});

/// `_STOP`, `_STOP_ORDINAL`.
const STOP: &str = "stop";
const STOP_ORDINAL: i64 = 1;
/// `_ERROR_ACTION_PREFERENCE`.
pub const ERROR_ACTION_PREFERENCE: &str = "erroractionpreference";
/// `_DEFAULT_PARAMETER_VALUES`.
pub const DEFAULT_PARAMETER_VALUES: &str = "psdefaultparametervalues";
/// `_HASHTABLE_MUTATORS`.
const HASHTABLE_MUTATORS: [&str; 2] = ["add", "set_item"];
/// `_SET_SEED`.
const SET_SEED: &str = "setseed";
/// `_STOP_BEARING_NAMES`.
const STOP_BEARING_NAMES: [&str; 2] = [ERROR_ACTION_PREFERENCE, DEFAULT_PARAMETER_VALUES];

/// `_binds_only`: whether the parameter name `written` binds the common parameter whose names are
/// `surfaces` and nothing else.
fn binds_only(written: &str, surfaces: &IndexSet<String>) -> bool {
    let mut reached = false;
    for surface in COMMON_SURFACES.iter() {
        if ast::binds_parameter(written, surface) {
            if !surfaces.contains(surface) {
                return false;
            }
            reached = true;
        }
    }
    reached
}

/// `_ActionMembers`: members of `ActionPreference` by ordinal and name.
struct ActionMembers {
    ordinals: &'static [i64],
    names: &'static [&'static str],
}

/// `_STOP_MEMBER`.
const STOP_MEMBER: ActionMembers = ActionMembers { ordinals: &[STOP_ORDINAL], names: &[STOP] };
/// `_SILENT_MEMBERS`.
const SILENT_MEMBERS: ActionMembers = ActionMembers { ordinals: &[0, 4], names: &["silentlycontinue", "ignore"] };

/// `selects_stop`: whether `value` selects `Stop`; a value this cannot read selects it.
pub fn selects_stop(tree: &Ps1Tree, value: Option<NodeId>) -> bool {
    selects_a_member(tree, value, &STOP_MEMBER)
}

/// `selects_silence`: whether `value` selects `SilentlyContinue` or `Ignore`.
pub fn selects_silence(tree: &Ps1Tree, value: Option<NodeId>) -> bool {
    selects_a_member(tree, value, &SILENT_MEMBERS)
}

/// `_selects_a_member`.
fn selects_a_member(tree: &Ps1Tree, value: Option<NodeId>, members: &ActionMembers) -> bool {
    if let Some(node) = value {
        match tree.kind(node) {
            Ps1::IntegerLiteral { raw, .. } => {
                let number = integer_value(raw);
                return members.ordinals.iter().any(|&o| number == BigInt::from(o));
            }
            Ps1::RealLiteral { raw, .. } => {
                let number = real_value(raw);
                return members.ordinals.iter().any(|&o| number == o as f64);
            }
            _ => {}
        }
    }
    if let Some(ordinal) = ordinal_of(&read(tree, value)) {
        return members.ordinals.iter().any(|&o| ordinal == BigInt::from(o));
    }
    let Some(text) = ast::argument_text_ref(tree, value) else {
        return true;
    };
    let text = pystr::lower(pystr::strip(&text));
    !text.is_empty()
        && (members.ordinals.iter().any(|o| o.to_string() == text) || members.names.iter().any(|name| name.starts_with(text.as_str())))
}

/// The `Ps1CommandArgument` items of a command, as `(kind, name, value)`.
fn command_arguments(tree: &Ps1Tree, command: NodeId) -> Vec<(ArgumentKind, String, Option<NodeId>)> {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(command) else {
        return Vec::new();
    };
    arguments
        .iter()
        .filter_map(|&argument| match tree.kind(argument) {
            Ps1::CommandArgument { kind, name, value } => Some((*kind, name.clone(), *value)),
            _ => None,
        })
        .collect()
}

fn is_splat(tree: &Ps1Tree, value: Option<NodeId>) -> bool {
    matches!(value.map(|v| tree.kind(v)), Some(Ps1::Variable { splatted: true, .. }))
}

/// `_binds_an_action`: whether `command` binds the action parameter whose names are `surfaces` to
/// a value `selects` answers for, or carries a splat.
fn binds_an_action(tree: &Ps1Tree, command: NodeId, selects: fn(&Ps1Tree, Option<NodeId>) -> bool, surfaces: &IndexSet<String>) -> bool {
    let arguments = command_arguments(tree, command);
    for (index, (kind, name, value)) in arguments.iter().enumerate() {
        let mut value = *value;
        if is_splat(tree, value) {
            return true;
        }
        if !binds_only(name, surfaces) {
            continue;
        }
        if *kind != ArgumentKind::Named {
            value = None;
            if let Some((following_kind, _, following_value)) = arguments.get(index + 1) {
                if *following_kind == ArgumentKind::Positional {
                    value = *following_value;
                }
            }
        }
        if selects(tree, value) {
            return true;
        }
    }
    false
}

/// `_resolved_as_a_reference`.
fn resolved_as_a_reference(tree: &Ps1Tree, node: NodeId, key: &str) -> bool {
    let mut cursor = tree.parent(node);
    while let Some(current) = cursor {
        if matches!(tree.kind(current), Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. }) {
            break;
        }
        cursor = tree.parent(current);
    }
    match cursor {
        None => false,
        Some(holder) => named_references(tree, holder).iter().any(|reference| reference.key == key),
    }
}

/// `_value_written_by`.
fn value_written_by(tree: &Ps1Tree, reference_node: NodeId) -> Option<NodeId> {
    match tree.kind(reference_node) {
        Ps1::CommandInvocation { .. } => written_variable_value(tree, reference_node),
        Ps1::InvokeMember { arguments, .. } if arguments.len() >= 2 => Some(arguments[1]),
        _ => None,
    }
}

/// `_Names`: what one node does to names addressed other than as a variable.
struct Names {
    references: Vec<NamedReference>,
    unreadable: bool,
}

/// `_names_of`.
fn names_of(tree: &Ps1Tree, node: NodeId) -> Names {
    Names { references: named_references(tree, node), unreadable: unreadable_name_target(tree, node).is_some() }
}

fn contains_lowered(tree: &Ps1Tree, node: NodeId, key: &str) -> Option<bool> {
    ast::string_value_ref(tree, Some(node)).map(|written| pystr::lower(&written).contains(key))
}

/// `_may_write`.
fn may_write(tree: &Ps1Tree, node: NodeId, names: &Names, key: &str, harmless: fn(&Ps1Tree, NodeId) -> bool) -> bool {
    if matches!(tree.kind(node), Ps1::Variable { .. }) && ast::binding_key(tree, node) == key {
        let role = occurrence_role(tree, node);
        if !role.stores() {
            return false;
        }
        let harmless_store = role == OccurrenceRole::WriteReplacing
            && ast::assignment_of(tree, node).is_some_and(|assignment| match tree.kind(assignment) {
                Ps1::AssignmentExpression { operator, value: Some(value), .. } => operator == "=" && harmless(tree, *value),
                _ => false,
            });
        return !harmless_store;
    }
    if names.unreadable {
        return true;
    }
    for reference in &names.references {
        if reference.key != key {
            continue;
        }
        if reference.hands_out {
            return true;
        }
        if reference.role == NameRole::Reads {
            continue;
        }
        match value_written_by(tree, reference.node) {
            Some(value) if harmless(tree, value) => {}
            _ => return true,
        }
    }
    contains_lowered(tree, node, key) == Some(true) && !resolved_as_a_reference(tree, node, key)
}

/// `_mentions`.
fn mentions(tree: &Ps1Tree, node: NodeId, names: &Names, key: &str) -> bool {
    if matches!(tree.kind(node), Ps1::Variable { .. }) {
        return ast::binding_key(tree, node) == key;
    }
    if names.unreadable {
        return true;
    }
    if names.references.iter().any(|reference| reference.key == key) {
        return true;
    }
    contains_lowered(tree, node, key) == Some(true)
}

/// `_may_seed`.
fn may_seed(tree: &Ps1Tree, node: NodeId) -> bool {
    if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
        for (_, name, value) in command_arguments(tree, node) {
            if is_splat(tree, value) {
                return true;
            }
            if !name.is_empty() && ast::binds_parameter(&name, SET_SEED) {
                return true;
            }
        }
        return false;
    }
    contains_lowered(tree, node, SET_SEED) == Some(true)
}

/// `stops_on_error`: whether `command` carries `-ErrorAction Stop`.
pub fn stops_on_error(tree: &Ps1Tree, command: NodeId) -> bool {
    binds_an_action(tree, command, selects_stop, &ERROR_ACTION)
}

/// `writes_stop_to_the_preference`: whether `node` writes `$ErrorActionPreference` a value that
/// may be `Stop`.
pub fn writes_stop_to_the_preference(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Ps1::AssignmentExpression { target, value, .. } => {
            ast::assignment_target_variables(tree, *target).iter().any(|&variable| ast::binding_key(tree, variable) == ERROR_ACTION_PREFERENCE)
                && selects_stop(tree, *value)
        }
        Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. } => names_write_stop_to_the_preference(tree, node),
        _ => false,
    }
}

/// `_names_write_stop_to_the_preference`.
fn names_write_stop_to_the_preference(tree: &Ps1Tree, cmd: NodeId) -> bool {
    if !named_references(tree, cmd)
        .iter()
        .any(|reference| reference.role == NameRole::Writes && reference.key == ERROR_ACTION_PREFERENCE)
    {
        return false;
    }
    match written_variable_value(tree, cmd) {
        Some(value) => selects_stop(tree, Some(value)),
        None => false,
    }
}

/// `_written_variable_value`: the value a variable- or item-writing command stores.
fn written_variable_value(tree: &Ps1Tree, cmd: NodeId) -> Option<NodeId> {
    if let Ps1::InvokeMember { arguments, .. } = tree.kind(cmd) {
        return arguments.get(1).copied();
    }
    if let Some(value) = ast::bound_argument_value(tree, cmd, "value") {
        return Some(value);
    }
    let command = ast::resolve_command_name(tree, cmd)?;
    let subject_is_positional =
        ["name", "path", "literalpath"].iter().all(|parameter| ast::bound_argument_value(tree, cmd, parameter).is_none());
    let index = if subject_is_positional { 1 } else { 0 };
    ast::free_positional_values(tree, cmd, &command).get(index).copied()
}

/// `_names_the_default_table`.
fn names_the_default_table(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    match node {
        Some(node) => matches!(tree.kind(node), Ps1::Variable { .. }) && ast::binding_key(tree, node) == DEFAULT_PARAMETER_VALUES,
        None => false,
    }
}

/// `_names_the_error_action`: whether a `$PSDefaultParameterValues` key binds `-ErrorAction`.
fn names_the_error_action(key: Option<String>) -> bool {
    let Some(key) = key else {
        return true;
    };
    let key = pystr::lower(pystr::strip(&key));
    match key.rfind(':') {
        None => false,
        Some(at) => ERROR_ACTION.contains(&key[at + 1..]),
    }
}

/// `_holds_a_stop_action`.
fn holds_a_stop_action(tree: &Ps1Tree, table: Option<NodeId>) -> bool {
    let Some(table) = table else {
        return false;
    };
    let table = ast::unwrap_parens(tree, table);
    let Ps1::HashLiteral { pairs } = tree.kind(table) else {
        return true;
    };
    for pair in pairs {
        let mut value = pair.value;
        if let Some(Ps1::ExpressionStatement { expression }) = value.map(|v| tree.kind(v)) {
            value = *expression;
        }
        if names_the_error_action(ast::argument_text_ref(tree, pair.key)) && selects_stop(tree, value) {
            return true;
        }
    }
    false
}

/// `writes_stop_to_the_default_table`: whether `node` writes `Stop` under an `-ErrorAction` key of
/// `$PSDefaultParameterValues`.
pub fn writes_stop_to_the_default_table(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Ps1::AssignmentExpression { target, value, .. } => {
            if names_the_default_table(tree, *target) {
                return holds_a_stop_action(tree, *value);
            }
            match target.map(|t| tree.kind(t)) {
                Some(Ps1::IndexExpression { object, index }) => {
                    names_the_default_table(tree, *object)
                        && names_the_error_action(ast::argument_text_ref(tree, *index))
                        && selects_stop(tree, *value)
                }
                Some(Ps1::MemberAccess { object, .. }) => {
                    names_the_default_table(tree, *object)
                        && names_the_error_action(ast::get_member_name(tree, target.unwrap()))
                        && selects_stop(tree, *value)
                }
                _ => false,
            }
        }
        Ps1::InvokeMember { object, member, member_name, arguments, .. } => {
            let name = if member.is_none() { pystr::lower(member_name) } else { String::new() };
            names_the_default_table(tree, *object)
                && HASHTABLE_MUTATORS.contains(&name.as_str())
                && arguments.len() >= 2
                && names_the_error_action(ast::argument_text_ref(tree, Some(arguments[0])))
                && selects_stop(tree, Some(arguments[1]))
        }
        _ => false,
    }
}

/// `a_stop_may_be_in_force`: whether anything in `root` touches the error preference or the
/// default parameter table at all.
pub fn a_stop_may_be_in_force(tree: &Ps1Tree, root: NodeId) -> bool {
    for node in tree.walk(root) {
        if matches!(tree.kind(node), Ps1::Variable { .. }) && STOP_BEARING_NAMES.contains(&ast::binding_key(tree, node).as_str()) {
            return true;
        }
        if let Some(written) = ast::string_value_ref(tree, Some(node)) {
            let lowered = pystr::lower(&written);
            if STOP_BEARING_NAMES.iter().any(|name| lowered.contains(name)) {
                return true;
            }
        }
    }
    false
}

/// `Ps1Session`: what one script may set in its session.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
pub struct Session {
    pub silenced: bool,
    pub silenced_by_a_call: bool,
    pub defaults: bool,
    pub seeded: bool,
    pub informs: bool,
    pub stops: bool,
}

/// `_keeps_reporting`.
fn keeps_reporting(tree: &Ps1Tree, value: NodeId) -> bool {
    !selects_silence(tree, Some(value))
}

/// `_session`.
fn session(tree: &Ps1Tree, root: NodeId) -> Session {
    let (mut silenced, mut silenced_by_a_call, mut defaults, mut seeded, mut informs, mut stops) = (false, false, false, false, false, false);
    for node in tree.walk(root) {
        if !(silenced && defaults && informs) {
            let names = names_of(tree, node);
            if !silenced {
                silenced = may_write(tree, node, &names, ERROR_ACTION_PREFERENCE, keeps_reporting);
            }
            if !defaults {
                defaults = mentions(tree, node, &names, DEFAULT_PARAMETER_VALUES);
            }
            if !informs {
                informs = mentions(tree, node, &names, "informationpreference");
            }
        }
        let is_command = matches!(tree.kind(node), Ps1::CommandInvocation { .. });
        if !silenced_by_a_call && is_command {
            silenced_by_a_call = binds_an_action(tree, node, selects_silence, &ERROR_ACTION);
        }
        if !informs && is_command {
            informs = binds_an_action(tree, node, selects_stop, &INFORMATION_ACTION);
        }
        if !seeded {
            seeded = may_seed(tree, node);
        }
        if !stops {
            stops = writes_stop_to_the_preference(tree, node);
        }
    }
    Session {
        silenced,
        silenced_by_a_call: silenced_by_a_call || defaults,
        defaults,
        seeded: seeded || defaults,
        informs: informs || defaults,
        stops,
    }
}

const STASH: &str = "ps1.analysis.session";

/// `session_of`: the [`Session`] of the script holding `node`, read from the memo where it is
/// current for the version the root stands at, and computed otherwise.
pub fn session_of(tree: &Ps1Tree, node: NodeId) -> Session {
    let root = tree.tree_root(node);
    let version = tree.tree_version(root);
    if let Some(kept) = tree.stash(root, STASH) {
        if let Ok(kept) = kept.downcast::<(u64, Session)>() {
            if kept.0 == version {
                return kept.1;
            }
        }
    }
    session(tree, root)
}

/// [`session_of`], keeping what it computed for the next reader.
pub fn session_of_mut(tree: &mut Ps1Tree, node: NodeId) -> Session {
    let root = tree.tree_root(node);
    let version = tree.tree_version(root);
    if let Some(kept) = tree.stash(root, STASH) {
        if let Ok(kept) = kept.downcast::<(u64, Session)>() {
            if kept.0 == version {
                return kept.1;
            }
        }
    }
    let found = session(tree, root);
    tree.set_stash(root, STASH, Rc::new((version, found)));
    found
}
