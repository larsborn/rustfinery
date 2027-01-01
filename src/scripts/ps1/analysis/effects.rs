//! The effect layer of the PowerShell analysis substrate: a port of
//! `refinery.lib.scripts.ps1.analysis.effects`.
//!
//! Whether evaluating a node produces an observable side effect ([`is_side_effect_free`]), what a
//! standalone statement contributes to the body it sits in ([`statement_effect`],
//! [`body_is_inert`], [`contribution`], [`runs_something`], [`is_a_library`]), where the value a
//! body writes to the output stream is read ([`output_path`], [`output_sink`], [`OutputFlow`]),
//! and the removal veto ([`fault_is_observed`], [`deletion_is_observable`]) with the semantic half
//! of where an error goes ([`HandlerVerdicts`]).
//!
//! Every function takes the tree it reads and node ids; a Python `node` that may be `None` is
//! `impl Into<Option<NodeId>>` where the reference accepts `None`. The world of the reference
//! (`Ps1WorldReach`) is [`WorldReach`]. The hand-kept tables are resolved against the collected
//! metadata on first use and panic where the reference refuses to import (`_canonical_*`).
//!
//! The recursion of `is_side_effect_free` / `statement_effect` descends one expression level per
//! step; a pass reaches these from a visitor that spends at least three frames per level on the
//! same descent, so they count no frames of their own.
//!
//! `Ps1OutputPath` is [`OutputPath`], `Ps1OutputFlow` is [`OutputFlow`], `Ps1HandlerVerdicts` is
//! [`HandlerVerdicts`].

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::analysis::cfg::{flood_labels, CfgNode, ControlFlowGraph, Flow, LabelledReach, Projection};
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast::{self, MATCH_OPERATORS};
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::*;
use crate::scripts::ps1::token::parameter_name;

use super::arguments::{describes, keeps_nothing, written_slots, WrittenSlots};
use super::blocks::classify_block;
use super::callgraph::CallGraph;
use super::dispatch::ErrorKind;
use super::errorstate::ErrorStateReach;
use super::faults::{FaultReach, Observer, RaiseVerdicts, SkipVerdicts, StepOverRegion};
use super::handlers::handler_acts;
use super::identity::object_sources;
use super::model::{observed_names, scope_local_nodes, NameSet};
use super::naming::looks_up_unreadable_name;
use super::raising::{bound_default_may_throw, lies_in_a_block_within, RaiseModel, TreeStamp};
use super::session::session_of;
use super::values::{candidate_types, is_fault_free, resolve_expression_type};
use super::worldflow::WorldReach;

fn lower(text: &str) -> String {
    pystr::lower(text)
}

fn kind(tree: &Ps1Tree, node: NodeId) -> &Ps1 {
    tree.kind(node)
}

// ------------------------------------------------------------------------------------------------
// The tables
// ------------------------------------------------------------------------------------------------

/// `_canonical_read_set`.
fn canonical_read_set(entries: &[(&str, &str)]) -> IndexSet<(TypeName, String)> {
    let mut result = IndexSet::new();
    for &(type_name, member) in entries {
        let type_key = data::required_type_key(type_name);
        let gated = match data::member_record(&type_key, member) {
            Ok(record) => {
                let text = |key: &str| record.get(key).and_then(|v| v.as_str());
                text("source") == Some("reflection")
                    && (text("kind") == Some("property")
                        || (text("kind") == Some("field") && matches!(record.get("static"), Some(crate::json::Json::Bool(true)))))
            }
            Err(_) => false,
        };
        if !gated {
            panic!(
                "the PowerShell pure-read allow-list names {}.{}, which the collected metadata does not carry as a reflection \
                 property or static field; an instance field is pure without listing, so the data and allow-list are out of step.",
                type_name, member
            );
        }
        result.insert((type_key, lower(member)));
    }
    result
}

/// `_canonical_command_set`.
fn canonical_command_set(names: &[&str]) -> HashSet<String> {
    let mut result = HashSet::new();
    for &name in names {
        if data::command(name).is_none() {
            panic!(
                "the PowerShell command table names {:?}, which the collected metadata does not carry as a command; the data and \
                 the table are out of step.",
                name
            );
        }
        result.insert(lower(name));
    }
    result
}

/// `_canonical_sealed_value_type_set`.
fn canonical_sealed_value_type_set(names: &[&str]) -> IndexSet<TypeName> {
    let keys = data::required_type_keys(names);
    for key in &keys {
        if !data::type_is_sealed(key) {
            panic!(
                "the PowerShell pure-read allow-list names {:?}, which the collected metadata does not mark sealed; a subtype could \
                 carry a member the whole-surface grant does not see, so the data and the allow-list are out of step.",
                key.name
            );
        }
    }
    keys
}

/// `_PURE_STATIC_METHOD_TYPES`.
static PURE_STATIC_METHOD_TYPES: LazyLock<IndexSet<TypeName>> = LazyLock::new(|| {
    data::required_type_keys(&[
        "bitconverter",
        "char",
        "collections.arraylist",
        "collections.generic.dictionary`2",
        "collections.generic.hashset`1",
        "collections.generic.list`1",
        "convert",
        "datetime",
        "decimal",
        "double",
        "guid",
        "hashtable",
        "int",
        "int64",
        "io.path",
        "ipaddress",
        "math",
        "object",
        "securestring",
        "string",
        "text.stringbuilder",
        "timespan",
        "version",
    ])
});

/// `_PURE_STATIC_METHODS`.
static PURE_STATIC_METHODS: LazyLock<IndexSet<(TypeName, String)>> = LazyLock::new(|| {
    data::required_member_keys(&[
        ("diagnostics.process", "getcurrentprocess"),
        ("threading.tasks.task", "delay"),
        ("array", "asreadonly"),
        ("array", "binarysearch"),
        ("array", "createinstance"),
        ("array", "empty"),
        ("array", "indexof"),
        ("array", "lastindexof"),
        ("environment", "expandenvironmentvariables"),
        ("environment", "getcommandlineargs"),
        ("environment", "getenvironmentvariable"),
        ("environment", "getenvironmentvariables"),
        ("environment", "getfolderpath"),
        ("environment", "getlogicaldrives"),
    ])
});

/// `_IMPURE_STATIC_METHODS`.
static IMPURE_STATIC_METHODS: LazyLock<IndexSet<(TypeName, String)>> =
    LazyLock::new(|| data::required_member_keys(&[("io.path", "gettempfilename")]));

/// `_PURE_READ_TYPES`.
static PURE_READ_TYPES: LazyLock<IndexSet<TypeName>> = LazyLock::new(|| {
    canonical_sealed_value_type_set(&[
        "byte", "datetime", "decimal", "double", "guid", "int", "int16", "int64", "sbyte", "single", "string", "timespan", "uint16",
        "uint32", "uint64", "version",
    ])
});

/// `_PURE_READS`.
static PURE_READS: LazyLock<IndexSet<(TypeName, String)>> = LazyLock::new(|| {
    canonical_read_set(&[
        ("diagnostics.process", "processname"),
        ("environment", "machinename"),
        ("environment", "systemdirectory"),
        ("environment", "username"),
        ("math", "e"),
        ("math", "pi"),
        ("microsoft.powershell.commands.genericmeasureinfo", "count"),
        ("microsoft.powershell.commands.genericobjectmeasureinfo", "count"),
        ("text.encoding", "utf8"),
        ("threading.tasks.task", "status"),
        ("threading.thread", "currentthread"),
        ("threading.thread", "managedthreadid"),
    ])
});

/// `reflection_read_cannot_throw`: whether the curated cannot-throw table (`_PURE_READS`) vouches
/// for reading `member` off the type `type_key`.
pub fn reflection_read_cannot_throw(type_key: &TypeName, member: &str) -> bool {
    PURE_READS.contains(&(type_key.generic_definition(), lower(member)))
}

/// `_WRITING_PARAMETERS`: `OUT_VARIABLE_PARAMETERS` and `setseed`.
static WRITING_PARAMETERS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut names: Vec<String> = data::OUT_VARIABLE_PARAMETERS.iter().cloned().collect();
    if !names.iter().any(|n| n == "setseed") {
        names.push("setseed".to_string());
    }
    names
});

/// `_LITERAL_EXPRESSIONS`.
fn is_literal_expression(kind: &Ps1) -> bool {
    matches!(kind, Ps1::HereString { .. } | Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. } | Ps1::StringLiteral { .. })
}

/// `_NON_BLOCK_EXPRESSIONS`.
fn is_non_block_expression(kind: &Ps1) -> bool {
    matches!(kind, Ps1::HereString { .. } | Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. } | Ps1::StringLiteral { .. })
}

/// `_NON_MEMBER_EXPRESSIONS`.
fn is_non_member_expression(kind: &Ps1) -> bool {
    matches!(kind, Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. })
}

/// `_is_writing_parameter`.
fn is_writing_parameter(name: &str) -> bool {
    let name = parameter_name(name);
    !name.is_empty() && WRITING_PARAMETERS.iter().any(|parameter| parameter.starts_with(name.as_str()))
}

/// `_denotes_shared_storage`.
fn denotes_shared_storage(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    let mut node = node;
    while let Some(n) = node {
        if matches!(kind(tree, n), Ps1::Variable { .. } | Ps1::MemberAccess { .. } | Ps1::IndexExpression { .. }) {
            return true;
        }
        node = object_sources(tree, n).operand;
    }
    false
}

/// `_writes_shared_storage`.
fn writes_shared_storage(tree: &Ps1Tree, written: &WrittenSlots, arguments: &[NodeId]) -> bool {
    written
        .slots
        .iter()
        .any(|&slot| slot < 0 || slot as usize >= arguments.len() || denotes_shared_storage(tree, Some(arguments[slot as usize])))
}

/// `_is_writable_reference`.
fn is_writable_reference(tree: &Ps1Tree, node: NodeId) -> bool {
    let mut node = Some(node);
    while let Some(Ps1::ParenExpression { expression }) = node.map(|n| kind(tree, n)) {
        node = *expression;
    }
    if !ast::is_reference_cast(tree, node) {
        return false;
    }
    let operand = match node.map(|n| kind(tree, n)) {
        Some(Ps1::CastExpression { operand, .. }) => *operand,
        _ => None,
    };
    denotes_shared_storage(tree, operand)
}

/// `_CALLED_BACK_PARAMETER_TYPES`.
const CALLED_BACK_PARAMETER_TYPES: [&str; 10] = [
    "action",
    "comparison",
    "converter",
    "delegate",
    "func",
    "icomparer",
    "iequalitycomparer",
    "ihashcodeprovider",
    "multicastdelegate",
    "predicate",
];

fn overload_parameters(overload: &crate::json::Json) -> &[crate::json::Json] {
    match overload.get("parameters") {
        Some(parameters) if parameters.truthy() => parameters.as_array().unwrap_or(&[]),
        _ => &[],
    }
}

/// `_hands_over_code`.
fn hands_over_code(tree: &Ps1Tree, resolved: &TypeName, member: &str, arguments: &[NodeId]) -> bool {
    for overload in data::static_overloads(resolved, member) {
        let parameters = overload_parameters(overload);
        if parameters.len() != arguments.len() {
            continue;
        }
        for (parameter, &argument) in parameters.iter().zip(arguments) {
            let spelled = match parameter.get("type") {
                Some(value) if value.truthy() => value.py_str(),
                _ => String::new(),
            };
            let head = spelled.split('[').next().unwrap_or("");
            let head = head.split('`').next().unwrap_or("");
            let base = lower(head.rsplit('.').next().unwrap_or(""));
            if CALLED_BACK_PARAMETER_TYPES.contains(&base.as_str()) && !ast::is_builtin_variable_in(tree, Some(argument), &["null"]) {
                return true;
            }
        }
    }
    false
}

/// `_writes_through_out_parameter`.
fn writes_through_out_parameter(tree: &Ps1Tree, type_name: &str, member: &str, arguments: &[NodeId]) -> bool {
    for overload in data::static_overloads(type_name, member) {
        let parameters = overload_parameters(overload);
        if parameters.len() != arguments.len() {
            continue;
        }
        if parameters
            .iter()
            .zip(arguments)
            .any(|(parameter, &argument)| parameter.get("byref").is_some_and(|b| b.truthy()) && denotes_shared_storage(tree, Some(argument)))
        {
            return true;
        }
    }
    false
}

/// `_PURE_INSTANCE_METHODS`.
const PURE_INSTANCE_METHODS: [&str; 29] = [
    "adddays",
    "addhours",
    "addminutes",
    "addmonths",
    "addseconds",
    "addyears",
    "compareto",
    "contains",
    "endswith",
    "equals",
    "gethashcode",
    "gettype",
    "indexof",
    "lastindexof",
    "length",
    "padleft",
    "padright",
    "split",
    "startswith",
    "substring",
    "tochar",
    "tochararray",
    "tolower",
    "tostring",
    "touniversaltime",
    "toupper",
    "trim",
    "trimend",
    "trimstart",
];

fn is_pure_instance_method(member: &str) -> bool {
    PURE_INSTANCE_METHODS.contains(&lower(member).as_str())
}

/// The bare string member of a `Ps1InvokeMember` (`isinstance(call.member, str)`), or `None`
/// where the member is written as an expression.
fn string_member(tree: &Ps1Tree, call: NodeId) -> Option<&str> {
    match kind(tree, call) {
        Ps1::InvokeMember { member: None, member_name, .. } | Ps1::MemberAccess { member: None, member_name, .. } => Some(member_name),
        _ => None,
    }
}

/// `may_write_what_it_is_handed`: whether a .NET *call* is code this analysis has not read that
/// may store through an object it can reach.
pub fn may_write_what_it_is_handed(tree: &Ps1Tree, call: NodeId) -> bool {
    let Ps1::InvokeMember { object, arguments, access, .. } = kind(tree, call) else { return false };
    let Some(member) = string_member(tree, call) else { return false };
    let arity = arguments.len();
    if *access == AccessKind::Static {
        let Some(Ps1::TypeExpression { name }) = object.map(|o| kind(tree, o)) else { return true };
        let Some(resolved) = data::resolve_type(name.as_str()) else { return true };
        if describes(Some(&resolved), member, arity, true) {
            return false;
        }
        let definition = resolved.generic_definition();
        if PURE_STATIC_METHOD_TYPES.contains(&definition) {
            return false;
        }
        if PURE_STATIC_METHODS.contains(&(definition, lower(member))) {
            return false;
        }
        return !keeps_nothing(&resolved, member, true);
    }
    let named = object.and_then(|o| resolve_expression_type(tree, o, None));
    if describes(named.as_ref(), member, arity, false) {
        return false;
    }
    if is_pure_instance_method(member) {
        return false;
    }
    match named {
        None => true,
        Some(named) => !keeps_nothing(&named, member, false),
    }
}

/// `_PURE_CMDLETS`.
static PURE_CMDLETS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    canonical_command_set(&[
        "get-childitem",
        "get-command",
        "get-content",
        "get-date",
        "get-item",
        "get-location",
        "get-process",
        "get-random",
        "get-variable",
        "measure-object",
        "out-null",
        "out-string",
        "select-object",
        "sort-object",
        "where-object",
    ])
});

/// `_SEEDABLE_CMDLET`.
const SEEDABLE_CMDLET: &str = "get-random";

/// `_PURE_PIPELINE_CMDLETS`.
static PURE_PIPELINE_CMDLETS: LazyLock<HashSet<String>> =
    LazyLock::new(|| canonical_command_set(&["foreach-object", "select-object", "sort-object", "where-object"]));

fn command_parts(tree: &Ps1Tree, cmd: NodeId) -> (Option<NodeId>, &[NodeId], &[NodeId]) {
    match kind(tree, cmd) {
        Ps1::CommandInvocation { name, arguments, redirections, .. } => (*name, arguments, redirections),
        _ => (None, &[], &[]),
    }
}

/// `_argument_values`.
fn argument_values(tree: &Ps1Tree, cmd: NodeId) -> Vec<Option<NodeId>> {
    command_parts(tree, cmd)
        .1
        .iter()
        .map(|&arg| match kind(tree, arg) {
            Ps1::CommandArgument { value, .. } => *value,
            _ => Some(arg),
        })
        .collect()
}

fn is_script_block(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| matches!(kind(tree, n), Ps1::ScriptBlock { .. }))
}

/// `_scriptblock_arguments`.
fn scriptblock_arguments(tree: &Ps1Tree, cmd: NodeId) -> Vec<NodeId> {
    argument_values(tree, cmd).into_iter().flatten().filter(|&v| is_script_block(tree, Some(v))).collect()
}

/// `_arguments_are_pure`.
fn arguments_are_pure(tree: &Ps1Tree, arguments: &[NodeId], world: &WorldReach) -> bool {
    arguments.iter().all(|&a| !is_writable_reference(tree, a) && pure(tree, Some(a), world))
}

/// `_command_arguments_are_pure`.
fn command_arguments_are_pure(tree: &Ps1Tree, cmd: NodeId, world: &WorldReach) -> bool {
    for &arg in command_parts(tree, cmd).1 {
        let value = match kind(tree, arg) {
            Ps1::CommandArgument { name, value, .. } => {
                if is_writing_parameter(name) {
                    return false;
                }
                *value
            }
            _ => Some(arg),
        };
        let Some(value) = value else { continue };
        match kind(tree, value) {
            Ps1::ScriptBlock { .. } => continue,
            Ps1::Variable { splatted: true, .. } => return false,
            _ => {}
        }
        if is_writable_reference(tree, value) || !pure(tree, Some(value), world) {
            return false;
        }
    }
    true
}

/// `_cannot_be_a_scriptblock`.
fn cannot_be_a_scriptblock(tree: &Ps1Tree, value: Option<NodeId>) -> bool {
    value.is_some_and(|v| is_non_block_expression(kind(tree, v)))
}

/// `_may_name_a_member`.
fn may_name_a_member(tree: &Ps1Tree, value: Option<NodeId>) -> bool {
    match value {
        None => false,
        Some(v) if is_script_block(tree, Some(v)) => false,
        Some(v) => !is_non_member_expression(kind(tree, v)),
    }
}

/// `_block_runs_only_its_body`.
fn block_runs_only_its_body(tree: &Ps1Tree, block: NodeId) -> bool {
    ast::get_named_blocks(tree, block).is_empty() && ast::get_param_block(tree, block).is_none()
}

/// `_invokes_a_member`.
fn invokes_a_member(tree: &Ps1Tree, cmd: NodeId) -> bool {
    match ast::get_command_name(tree, cmd) {
        Some(name) if lower(&name) == "foreach-object" => {}
        _ => return false,
    }
    let values = argument_values(tree, cmd);
    if !values.iter().any(|&v| is_script_block(tree, v)) {
        return true;
    }
    values.iter().any(|&v| may_name_a_member(tree, v))
}

/// `_runs_only_visible_blocks`.
fn runs_only_visible_blocks(tree: &Ps1Tree, cmd: NodeId) -> bool {
    if invokes_a_member(tree, cmd) {
        return false;
    }
    argument_values(tree, cmd).into_iter().all(|value| match value {
        None => true,
        Some(v) => cannot_be_a_scriptblock(tree, Some(v)) || (is_script_block(tree, Some(v)) && block_runs_only_its_body(tree, v)),
    })
}

fn statement_list(tree: &Ps1Tree, owner: Option<NodeId>) -> &[NodeId] {
    owner.and_then(|o| kind(tree, o).body_list()).unwrap_or(&[])
}

/// `_command_body_is_pure`.
fn command_body_is_pure(tree: &Ps1Tree, cmd: NodeId, world: &WorldReach) -> bool {
    if !runs_only_visible_blocks(tree, cmd) {
        return false;
    }
    !scriptblock_arguments(tree, cmd)
        .into_iter()
        .any(|block| statement_list(tree, Some(block)).iter().any(|&stmt| statement_effect(tree, stmt, world) == StatementEffect::Effect))
}

/// `_reflection_read_is_pure`: whether reading `member` off a value of the single .NET type
/// `type_key` runs no code and cannot throw.
pub fn reflection_read_is_pure(type_key: &TypeName, member: &str) -> bool {
    let surface = type_key.generic_definition();
    let record = match data::member_record(type_key, member) {
        Err(data::MemberLookup::Uncollected) => return false,
        Err(data::MemberLookup::Absent) => return PURE_READ_TYPES.contains(&surface),
        Ok(record) => record,
    };
    let text = |key: &str| record.get(key).and_then(|v| v.as_str());
    let source = text("source");
    if source == Some("engine") {
        return PURE_READ_TYPES.contains(&surface) || data::type_is_sealed(type_key);
    }
    if matches!(source, Some("ets") | Some("wmi")) {
        return false;
    }
    let field_kind = text("kind");
    if field_kind == Some("field") && matches!(record.get("static"), Some(crate::json::Json::Bool(false))) {
        return true;
    }
    if matches!(field_kind, Some("field") | Some("property")) {
        return PURE_READ_TYPES.contains(&surface) || PURE_READS.contains(&(surface, lower(member)));
    }
    false
}

/// `_member_read_is_pure`.
fn member_read_is_pure(tree: &Ps1Tree, obj: Option<NodeId>, member: &str, world: &WorldReach) -> bool {
    let Some(obj) = obj else { return false };
    let candidates = candidate_types(tree, obj, world, None);
    !candidates.is_empty() && candidates.iter().all(|candidate| reflection_read_is_pure(candidate, member))
}

/// `_grant`.
fn grant(tree: &Ps1Tree, verdict: bool, node: NodeId, world: &WorldReach) -> bool {
    verdict && world.closed_at(tree, node)
}

/// `_ENUMERATOR_VARIABLE`.
const ENUMERATOR_VARIABLE: &str = "input";

/// `_reads_the_pipeline_enumerator`.
fn reads_the_pipeline_enumerator(tree: &Ps1Tree, node: NodeId) -> bool {
    match kind(tree, node) {
        Ps1::Variable { name, scope: ScopeModifier::None, .. } => lower(name) == ENUMERATOR_VARIABLE,
        _ => false,
    }
}

/// `is_side_effect_free`: whether evaluating `node` is guaranteed to produce no observable side
/// effects beyond yielding a value, with every present-member grant read under `world` at the
/// position of the node it is asked about. `None` is not.
pub fn is_side_effect_free(tree: &Ps1Tree, node: impl Into<Option<NodeId>>, world: &WorldReach) -> bool {
    pure(tree, node.into(), world)
}

fn pure(tree: &Ps1Tree, node: Option<NodeId>, world: &WorldReach) -> bool {
    let Some(node) = node else { return false };
    let k = kind(tree, node);
    if is_literal_expression(k) {
        return true;
    }
    match k {
        Ps1::TypeExpression { .. } => true,
        Ps1::Variable { .. } => !reads_the_pipeline_enumerator(tree, node),
        Ps1::ParenExpression { expression } => expression.is_none() || pure(tree, *expression, world),
        Ps1::CastExpression { type_name, operand } => {
            if !world.closed_at(tree, node) {
                return false;
            }
            if data::resolve_type(type_name.as_str()).is_none() {
                return false;
            }
            pure(tree, *operand, world)
        }
        Ps1::UnaryExpression { operator, operand, .. } => {
            if operator == "++" || operator == "--" {
                return false;
            }
            pure(tree, *operand, world)
        }
        Ps1::BinaryExpression { left, operator, right } => {
            if MATCH_OPERATORS.contains(&lower(operator).as_str()) {
                return false;
            }
            pure(tree, *left, world) && pure(tree, *right, world)
        }
        Ps1::RangeExpression { start, end } => pure(tree, *start, world) && pure(tree, *end, world),
        Ps1::ArrayLiteral { elements } => elements.iter().all(|&e| pure(tree, Some(e), world)),
        Ps1::HashLiteral { pairs } => pairs.iter().all(|pair| pure(tree, pair.key, world) && pure(tree, pair.value, world)),
        Ps1::ArrayExpression { body } => {
            if body.len() == 1 {
                if let Ps1::ExpressionStatement { expression: Some(expression) } = kind(tree, body[0]) {
                    return pure(tree, Some(*expression), world);
                }
            }
            body.is_empty()
        }
        Ps1::IndexExpression { object, index } => {
            let verdict = pure(tree, *object, world) && pure(tree, *index, world);
            grant(tree, verdict, node, world)
        }
        Ps1::MemberAccess { object, .. } => {
            if !pure(tree, *object, world) {
                return false;
            }
            let Some(member) = ast::get_member_name(tree, node) else { return false };
            grant(tree, member_read_is_pure(tree, *object, &member, world), node, world)
        }
        Ps1::InvokeMember { object, arguments, access, .. } => {
            if !arguments_are_pure(tree, arguments, world) {
                return false;
            }
            if *access == AccessKind::Static {
                let member = string_member(tree, node);
                if let (Some(Ps1::TypeExpression { name }), Some(member)) = (object.map(|o| kind(tree, o)), member) {
                    if let Some(resolved) = data::resolve_type(name.as_str()) {
                        let type_key = resolved.generic_definition();
                        let key = (type_key.clone(), lower(member));
                        if IMPURE_STATIC_METHODS.contains(&key) {
                            return false;
                        }
                        let written = written_slots(Some(&resolved), member, arguments.len(), true);
                        if !written.slots.is_empty() {
                            return grant(tree, !writes_shared_storage(tree, &written, arguments), node, world);
                        }
                        if !written.settled {
                            return false;
                        }
                        if writes_through_out_parameter(tree, name, member, arguments) {
                            return false;
                        }
                        if hands_over_code(tree, &resolved, member, arguments) {
                            return false;
                        }
                        if PURE_STATIC_METHOD_TYPES.contains(&type_key) {
                            return grant(tree, true, node, world);
                        }
                        if PURE_STATIC_METHODS.contains(&key) {
                            return grant(tree, true, node, world);
                        }
                    }
                }
            } else if pure(tree, *object, world) {
                if let Some(member) = string_member(tree, node) {
                    if is_pure_instance_method(member) {
                        return grant(tree, true, node, world);
                    }
                }
            }
            false
        }
        Ps1::CommandInvocation { redirections, .. } => {
            if !redirections.is_empty() {
                return false;
            }
            if let Some((type_name, ctor_args)) = ast::extract_new_object(tree, node) {
                if !world.may_trust_command_name_at(tree, "new-object", node) {
                    return false;
                }
                let resolved = data::resolve_type(type_name.as_str());
                if resolved.is_some_and(|r| PURE_STATIC_METHOD_TYPES.contains(&r.generic_definition())) {
                    return grant(tree, arguments_are_pure(tree, &ctor_args, world), node, world);
                }
                return false;
            }
            let Some(name) = ast::get_command_name(tree, node) else { return false };
            let name = lower(&name);
            if !world.may_trust_command_name_at(tree, &name, node) {
                return false;
            }
            if !PURE_CMDLETS.contains(&name) && !PURE_PIPELINE_CMDLETS.contains(&name) {
                return false;
            }
            if name == SEEDABLE_CMDLET && session_of(tree, node).seeded {
                return false;
            }
            if !command_arguments_are_pure(tree, node, world) {
                return false;
            }
            if PURE_PIPELINE_CMDLETS.contains(&name) || !scriptblock_arguments(tree, node).is_empty() {
                return grant(tree, command_body_is_pure(tree, node, world), node, world);
            }
            grant(tree, true, node, world)
        }
        Ps1::Pipeline { elements } => elements.iter().all(|&el| match kind(tree, el) {
            Ps1::PipelineElement { expression, redirections } => redirections.is_empty() && pure(tree, *expression, world),
            _ => false,
        }),
        Ps1::ExpandableString { parts, .. } => parts.iter().all(|&p| pure(tree, Some(p), world)),
        _ => false,
    }
}

/// `may_be_dropped`: whether an expression the script evaluates may be deleted without changing
/// what the script does: it is side-effect free and cannot fault.
pub fn may_be_dropped(tree: &Ps1Tree, node: NodeId, world: &WorldReach) -> bool {
    pure(tree, Some(node), world) && is_fault_free(tree, Some(node))
}

// ------------------------------------------------------------------------------------------------
// Statements
// ------------------------------------------------------------------------------------------------

/// `StatementEffect`: the observable effect of evaluating a standalone statement.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum StatementEffect {
    Effect,
    Output,
    Discard,
}

impl StatementEffect {
    /// The value of the enumeration member in the reference.
    pub fn value(self) -> &'static str {
        match self {
            StatementEffect::Effect => "effect",
            StatementEffect::Output => "output",
            StatementEffect::Discard => "discard",
        }
    }

    /// The name of the enumeration member in the reference.
    pub fn name(self) -> &'static str {
        match self {
            StatementEffect::Effect => "EFFECT",
            StatementEffect::Output => "OUTPUT",
            StatementEffect::Discard => "DISCARD",
        }
    }
}

/// `_emits_nothing`.
fn emits_nothing(tree: &Ps1Tree, expr: NodeId, world: &WorldReach) -> bool {
    if !matches!(kind(tree, expr), Ps1::InvokeMember { access: AccessKind::Static, .. }) {
        return false;
    }
    let names: HashSet<String> = candidate_types(tree, expr, world, None).into_iter().map(|name| name.name).collect();
    names.len() == 1 && names.contains("System.Void")
}

/// `statement_effect`: classify the observable effect of a standalone statement.
pub fn statement_effect(tree: &Ps1Tree, stmt: NodeId, world: &WorldReach) -> StatementEffect {
    let Ps1::ExpressionStatement { expression } = kind(tree, stmt) else { return StatementEffect::Effect };
    let Some(expr) = *expression else { return StatementEffect::Discard };
    if ast::is_void_cast(tree, expr) {
        let operand = match kind(tree, expr) {
            Ps1::CastExpression { operand, .. } => *operand,
            _ => None,
        };
        return if pure(tree, operand, world) { StatementEffect::Discard } else { StatementEffect::Effect };
    }
    if matches!(kind(tree, expr), Ps1::Pipeline { .. }) {
        let prefix_is_pure = pipeline_prefix_is_pure(tree, expr, world);
        if prefix_is_pure && (pipeline_ends_with_out_null(tree, expr, world) || pipeline_ends_with_void_foreach(tree, expr, world)) {
            return StatementEffect::Discard;
        }
        if pipeline_ends_with_cmdlet(tree, expr, &PURE_PIPELINE_CMDLETS) {
            return StatementEffect::Effect;
        }
        if prefix_is_pure && pipeline_final_is_pure(tree, expr, world) {
            return StatementEffect::Output;
        }
        return StatementEffect::Effect;
    }
    if ast::is_null_discard(tree, expr) {
        let value = match kind(tree, expr) {
            Ps1::AssignmentExpression { value, .. } => *value,
            _ => None,
        };
        return if value.is_some() && pure(tree, value, world) { StatementEffect::Discard } else { StatementEffect::Effect };
    }
    if pure(tree, Some(expr), world) {
        if emits_nothing(tree, expr, world) {
            return StatementEffect::Discard;
        }
        return StatementEffect::Output;
    }
    StatementEffect::Effect
}

fn pipeline_elements(tree: &Ps1Tree, pipeline: NodeId) -> &[NodeId] {
    match kind(tree, pipeline) {
        Ps1::Pipeline { elements } => elements,
        _ => &[],
    }
}

/// `_terminal_invocation`.
fn terminal_invocation(tree: &Ps1Tree, pipeline: NodeId) -> Option<NodeId> {
    let elements = pipeline_elements(tree, pipeline);
    if elements.len() < 2 {
        return None;
    }
    let last = *elements.last()?;
    let Ps1::PipelineElement { expression, redirections } = kind(tree, last) else { return None };
    if !redirections.is_empty() {
        return None;
    }
    let expr = (*expression)?;
    match kind(tree, expr) {
        Ps1::CommandInvocation { redirections, .. } if redirections.is_empty() => Some(expr),
        _ => None,
    }
}

/// `_terminal_command`.
fn terminal_command(tree: &Ps1Tree, pipeline: NodeId, name: &str) -> Option<NodeId> {
    let expr = terminal_invocation(tree, pipeline)?;
    let command = ast::get_command_name(tree, expr)?;
    if lower(&command) != name {
        return None;
    }
    Some(expr)
}

/// `_pipeline_ends_with_out_null`.
fn pipeline_ends_with_out_null(tree: &Ps1Tree, pipeline: NodeId, world: &WorldReach) -> bool {
    let Some(out_null) = terminal_command(tree, pipeline, "out-null") else { return false };
    if !world.may_trust_command_name_at(tree, "out-null", out_null) {
        return false;
    }
    command_arguments_are_pure(tree, out_null, world)
}

/// `_pipeline_prefix_is_pure`.
fn pipeline_prefix_is_pure(tree: &Ps1Tree, pipeline: NodeId, world: &WorldReach) -> bool {
    let elements = pipeline_elements(tree, pipeline);
    let n = elements.len().saturating_sub(1);
    for &el in &elements[..n] {
        let Ps1::PipelineElement { expression, redirections } = kind(tree, el) else { return false };
        if !redirections.is_empty() {
            return false;
        }
        if !pure(tree, *expression, world) {
            return false;
        }
    }
    true
}

/// `_pipeline_final_is_pure`.
fn pipeline_final_is_pure(tree: &Ps1Tree, pipeline: NodeId, world: &WorldReach) -> bool {
    let Some(&last) = pipeline_elements(tree, pipeline).last() else { return true };
    match kind(tree, last) {
        Ps1::PipelineElement { expression, redirections } => redirections.is_empty() && pure(tree, *expression, world),
        _ => false,
    }
}

/// `_pipeline_ends_with_void_foreach`.
fn pipeline_ends_with_void_foreach(tree: &Ps1Tree, pipeline: NodeId, world: &WorldReach) -> bool {
    let Some(foreach) = terminal_command(tree, pipeline, "foreach-object") else { return false };
    if !world.may_trust_command_name_at(tree, "foreach-object", foreach) {
        return false;
    }
    if !command_arguments_are_pure(tree, foreach, world) {
        return false;
    }
    if !runs_only_visible_blocks(tree, foreach) {
        return false;
    }
    let blocks = scriptblock_arguments(tree, foreach);
    !blocks.is_empty()
        && blocks.into_iter().all(|block| {
            statement_list(tree, Some(block)).iter().all(|&stmt| statement_effect(tree, stmt, world) == StatementEffect::Discard)
        })
}

/// `_pipeline_ends_with_cmdlet`.
fn pipeline_ends_with_cmdlet(tree: &Ps1Tree, pipeline: NodeId, names: &HashSet<String>) -> bool {
    let Some(expr) = terminal_invocation(tree, pipeline) else { return false };
    ast::get_command_name(tree, expr).is_some_and(|name| names.contains(&lower(&name)))
}

// ------------------------------------------------------------------------------------------------
// Output
// ------------------------------------------------------------------------------------------------

/// `OutputSink`: who reads what a statement body writes to the output stream.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum OutputSink {
    Host,
    Caller,
    Captured,
}

impl OutputSink {
    /// The value of the enumeration member in the reference.
    pub fn value(self) -> &'static str {
        match self {
            OutputSink::Host => "host",
            OutputSink::Caller => "caller",
            OutputSink::Captured => "captured",
        }
    }

    /// The name of the enumeration member in the reference.
    pub fn name(self) -> &'static str {
        match self {
            OutputSink::Host => "HOST",
            OutputSink::Caller => "CALLER",
            OutputSink::Captured => "CAPTURED",
        }
    }
}

/// `_redirection_takes_output_away`.
fn redirection_takes_output_away(tree: &Ps1Tree, redirection: NodeId) -> bool {
    match kind(tree, redirection) {
        Ps1::FileRedirection { stream, .. } => matches!(stream, RedirectionStream::Output | RedirectionStream::All),
        Ps1::MergingRedirection { from_stream, to_stream } => {
            matches!(from_stream, RedirectionStream::Output | RedirectionStream::All) && *to_stream != RedirectionStream::Output
        }
        // An input redirection: the reference raises `AttributeError` here (temp/bugs/scripting-ps1.md, effects-1).
        _ => false,
    }
}

/// The `redirections` list of a node (`getattr(node, 'redirections', ())`).
fn redirections_of(tree: &Ps1Tree, node: NodeId) -> &[NodeId] {
    match kind(tree, node) {
        Ps1::CommandInvocation { redirections, .. } | Ps1::PipelineElement { redirections, .. } => redirections,
        _ => &[],
    }
}

/// `takes_output_away`: whether any redirection written on `node` moves its output somewhere the
/// enclosing body cannot see it.
pub fn takes_output_away(tree: &Ps1Tree, node: NodeId) -> bool {
    redirections_of(tree, node).iter().any(|&r| redirection_takes_output_away(tree, r))
}

/// `_redirection_opens_a_file`.
fn redirection_opens_a_file(tree: &Ps1Tree, redirection: NodeId) -> bool {
    let Ps1::FileRedirection { target, .. } = kind(tree, redirection) else { return false };
    let target = target.map(|t| ast::unwrap_parens(tree, t));
    !ast::is_builtin_variable_in(tree, target, &["null"])
}

/// `opens_a_redirection_target`: whether any redirection written on `node` opens a file.
pub fn opens_a_redirection_target(tree: &Ps1Tree, node: NodeId) -> bool {
    redirections_of(tree, node).iter().any(|&r| redirection_opens_a_file(tree, r))
}

/// `unconsumed_statement`: the statement whose output is exactly what `expr` yields, or `None`
/// when the value is consumed on the way out.
pub fn unconsumed_statement(tree: &Ps1Tree, expr: NodeId) -> Option<NodeId> {
    if takes_output_away(tree, expr) {
        return None;
    }
    let parent = tree.parent(expr)?;
    match kind(tree, parent) {
        Ps1::ExpressionStatement { .. } => Some(parent),
        Ps1::PipelineElement { .. } => {
            if takes_output_away(tree, parent) {
                return None;
            }
            let pipeline = tree.parent(parent)?;
            if let Ps1::Pipeline { elements } = kind(tree, pipeline) {
                if elements.len() == 1 {
                    let statement = tree.parent(pipeline)?;
                    if matches!(kind(tree, statement), Ps1::ExpressionStatement { .. }) {
                        return Some(statement);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// `_scriptblock_is_captured`.
fn scriptblock_is_captured(tree: &Ps1Tree, block: NodeId) -> bool {
    let Some(parent) = tree.parent(block) else { return true };
    match kind(tree, parent) {
        Ps1::FunctionDefinition { .. } => false,
        Ps1::CommandInvocation { name, .. } if *name == Some(block) => unconsumed_statement(tree, parent).is_none(),
        _ => true,
    }
}

/// `_feeds_downstream`.
fn feeds_downstream(tree: &Ps1Tree, element: NodeId) -> bool {
    let Some(pipeline) = tree.parent(element) else { return true };
    match kind(tree, pipeline) {
        Ps1::Pipeline { elements } if !elements.is_empty() => *elements.last().unwrap() != element,
        _ => true,
    }
}

/// `Ps1OutputPath`: where the value written at some point in the tree is read, as far as
/// position alone can say.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct OutputPath {
    pub sink: OutputSink,
    pub function: Option<NodeId>,
    pub guarded: bool,
}

/// `_output_writes_through`.
fn output_writes_through(tree: &Ps1Tree, cursor: NodeId, prev: NodeId) -> bool {
    if matches!(kind(tree, prev), Ps1::Block { .. } | Ps1::CatchClause { .. }) {
        return true;
    }
    match kind(tree, cursor) {
        Ps1::ExpressionStatement { expression } | Ps1::ParenExpression { expression } => *expression == Some(prev),
        Ps1::ReturnStatement { pipeline } => *pipeline == Some(prev),
        Ps1::CommandInvocation { name, .. } => is_script_block(tree, Some(prev)) && *name == Some(prev),
        Ps1::Pipeline { .. } => matches!(kind(tree, prev), Ps1::PipelineElement { .. }) && !feeds_downstream(tree, prev),
        Ps1::PipelineElement { expression, .. } => *expression == Some(prev) && !feeds_downstream(tree, cursor),
        _ => ast::get_body(tree, cursor).is_some_and(|body| body.contains(&prev)),
    }
}

/// `output_path`: walk outward from `node` until something reads the value written there.
pub fn output_path(tree: &Ps1Tree, node: NodeId) -> OutputPath {
    let mut cursor = node;
    let mut guarded = false;
    let captured = |guarded| OutputPath { sink: OutputSink::Captured, function: None, guarded };
    loop {
        if takes_output_away(tree, cursor) {
            return captured(guarded);
        }
        match kind(tree, cursor) {
            Ps1::SubExpression { .. } | Ps1::ArrayExpression { .. } | Ps1::DataSection { .. } => return captured(guarded),
            Ps1::ScriptBlock { .. } => {
                if let Some(holder) = tree.parent(cursor) {
                    if let Ps1::FunctionDefinition { body, .. } = kind(tree, holder) {
                        if *body == Some(cursor) {
                            return OutputPath { sink: OutputSink::Caller, function: Some(holder), guarded };
                        }
                    }
                }
                if scriptblock_is_captured(tree, cursor) {
                    return captured(guarded);
                }
            }
            Ps1::Script { .. } => return OutputPath { sink: OutputSink::Host, function: None, guarded },
            _ => {}
        }
        let Some(parent) = tree.parent(cursor) else { return captured(guarded) };
        if !output_writes_through(tree, parent, cursor) {
            return captured(guarded);
        }
        if matches!(kind(tree, parent), Ps1::TrapStatement { .. } | Ps1::CatchClause { .. }) {
            guarded = true;
        }
        cursor = parent;
    }
}

/// `output_sink`: who reads the output of the statement body that `node` owns as far as
/// position can say, or `None` when `node` owns no prunable body.
pub fn output_sink(tree: &Ps1Tree, node: NodeId) -> Option<OutputSink> {
    ast::get_body(tree, node)?;
    Some(output_path(tree, node).sink)
}

/// `Ps1OutputFlow`: where each function body's output ends up, resolved across the call graph.
/// Built by [`build_output_flow`] and held in the cache slot `output_flow`.
#[derive(Clone, Debug, Default)]
pub struct OutputFlow {
    reaching_host: HashSet<NodeId>,
}

impl OutputFlow {
    /// `resolved`: the destination a positional [`OutputPath`] really names, never
    /// [`OutputSink::Caller`].
    pub fn resolved(&self, path: &OutputPath) -> OutputSink {
        if path.sink != OutputSink::Caller {
            return path.sink;
        }
        if path.function.is_some_and(|function| self.reaching_host.contains(&function)) {
            return OutputSink::Host;
        }
        OutputSink::Captured
    }
}

/// `build_output_flow`: resolve every function in `graph` to the destination its output reaches,
/// by joining the readers of its call sites (two fixpoints, *grounded* and *captured*).
pub fn build_output_flow(tree: &Ps1Tree, graph: &CallGraph) -> OutputFlow {
    if !graph.is_readable() {
        return OutputFlow::default();
    }
    let names = graph.defined_names();
    let mut key_of: HashMap<NodeId, String> = HashMap::new();
    let mut definitions: Vec<NodeId> = Vec::new();
    for name in &names {
        for &definition in graph.definitions(name) {
            if key_of.insert(definition, name.clone()).is_none() {
                definitions.push(definition);
            }
        }
    }
    let readers: Vec<(String, Vec<OutputPath>)> = names
        .iter()
        .map(|name| (name.clone(), graph.call_sites(name).iter().map(|site| output_path(tree, site.invocation)).collect()))
        .collect();
    let reaches_host = |path: &OutputPath, grounded: &HashSet<String>| -> bool {
        match path.sink {
            OutputSink::Host => true,
            OutputSink::Caller => path.function.and_then(|f| key_of.get(&f)).is_some_and(|key| grounded.contains(key)),
            OutputSink::Captured => false,
        }
    };
    let is_captured = |path: &OutputPath, captured: &HashSet<String>| -> bool {
        match path.sink {
            OutputSink::Captured => true,
            OutputSink::Host => false,
            OutputSink::Caller => match path.function.and_then(|f| key_of.get(&f)) {
                None => true,
                Some(key) => captured.contains(key),
            },
        }
    };
    let mut grounded: HashSet<String> = HashSet::new();
    let mut captured: HashSet<String> = HashSet::new();
    for (target, test) in [
        (&mut grounded, &reaches_host as &dyn Fn(&OutputPath, &HashSet<String>) -> bool),
        (&mut captured, &is_captured as &dyn Fn(&OutputPath, &HashSet<String>) -> bool),
    ] {
        let mut growing = true;
        while growing {
            growing = false;
            for (name, paths) in &readers {
                if target.contains(name) {
                    continue;
                }
                if paths.iter().any(|path| test(path, target)) {
                    target.insert(name.clone());
                    growing = true;
                }
            }
        }
    }
    OutputFlow {
        reaching_host: definitions
            .into_iter()
            .filter(|definition| {
                let name = &key_of[definition];
                grounded.contains(name) && !captured.contains(name)
            })
            .collect(),
    }
}

// ------------------------------------------------------------------------------------------------
// Handlers and bodies
// ------------------------------------------------------------------------------------------------

/// `emptying_unhooks_a_handler`: whether clearing *block* would leave a `catch` clause that acts
/// with nothing left to trigger it.
pub fn emptying_unhooks_a_handler(tree: &Ps1Tree, block: NodeId) -> bool {
    let Some(guard) = tree.parent(block) else { return false };
    let Ps1::TryCatchFinally { try_block, catch_clauses, .. } = kind(tree, guard) else { return false };
    if *try_block != Some(block) {
        return false;
    }
    catch_clauses.iter().any(|&clause| match kind(tree, clause) {
        Ps1::CatchClause { body: Some(body), .. } => !statement_list(tree, Some(*body)).is_empty(),
        _ => false,
    })
}

// ------------------------------------------------------------------------------------------------
// Contributions
// ------------------------------------------------------------------------------------------------

/// `Contribution` (an `enum.Flag`): what a statement at the top of a script adds to a run on its
/// normal path.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub struct Contribution(pub u8);

impl Contribution {
    pub const NOTHING: Contribution = Contribution(0);
    pub const ACTS: Contribution = Contribution(1);
    pub const STORES_A_RUN: Contribution = Contribution(2);
    pub const PRINTS: Contribution = Contribution(4);
    pub const ENDS: Contribution = Contribution(8);
    pub const RUNS: Contribution = Contribution(1 | 2);
    pub const BEYOND_A_LIBRARY: Contribution = Contribution(1 | 4 | 8);

    /// `bool(self & other)`.
    pub fn intersects(self, other: Contribution) -> bool {
        self.0 & other.0 != 0
    }

    /// The value of the flag.
    pub fn value(self) -> u8 {
        self.0
    }
}

impl std::ops::BitOr for Contribution {
    type Output = Contribution;
    fn bitor(self, other: Contribution) -> Contribution {
        Contribution(self.0 | other.0)
    }
}

impl std::ops::BitOrAssign for Contribution {
    fn bitor_assign(&mut self, other: Contribution) {
        self.0 |= other.0;
    }
}

impl std::ops::BitAnd for Contribution {
    type Output = Contribution;
    fn bitand(self, other: Contribution) -> Contribution {
        Contribution(self.0 & other.0)
    }
}

/// `_NormalPath`.
struct NormalPath {
    evaluated: Vec<Option<NodeId>>,
    owners: Vec<Option<NodeId>>,
    runs_a_block: bool,
}

/// `contribution`: what `statement` adds to a run on its normal path.
pub fn contribution(tree: &Ps1Tree, statement: NodeId, world: &WorldReach) -> Contribution {
    let mut total = Contribution::NOTHING;
    let mut pending: Vec<(NodeId, bool)> = vec![(statement, false)];
    while let Some((node, in_a_block)) = pending.pop() {
        let Some(parts) = normal_path_parts(tree, node) else {
            total |= own_contribution(tree, node, world, in_a_block);
            continue;
        };
        if parts.evaluated.iter().any(|&expression| expression_acts(tree, expression, world)) {
            total |= Contribution::ACTS;
        }
        let in_a_block = in_a_block || parts.runs_a_block;
        for owner in parts.owners.into_iter().flatten() {
            if let Some(body) = ast::get_body(tree, owner) {
                pending.extend(body.iter().map(|&inner| (inner, in_a_block)));
            }
        }
    }
    total
}

/// `script_contribution`: what `script` adds to a run.
pub fn script_contribution(tree: &Ps1Tree, script: NodeId, world: &WorldReach) -> Contribution {
    let parts = code_parts(tree, script);
    let mut total = Contribution::NOTHING;
    if parts.evaluated.iter().any(|&expression| expression_acts(tree, expression, world)) {
        total |= Contribution::ACTS;
    }
    for owner in parts.owners.into_iter().flatten() {
        let body: Vec<NodeId> = ast::get_body(tree, owner).map(<[NodeId]>::to_vec).unwrap_or_default();
        for statement in body {
            total |= contribution(tree, statement, world);
        }
    }
    total
}

/// `runs_something`: whether something in `script` runs, by [`script_contribution`].
pub fn runs_something(tree: &Ps1Tree, script: NodeId, world: &WorldReach) -> bool {
    script_contribution(tree, script, world).intersects(Contribution::RUNS)
}

/// `is_a_library`: whether `script` only defines, stores and discards, by
/// [`script_contribution`].
pub fn is_a_library(tree: &Ps1Tree, script: NodeId, world: &WorldReach) -> bool {
    !script_contribution(tree, script, world).intersects(Contribution::BEYOND_A_LIBRARY)
}

/// `_code_parts`.
fn code_parts(tree: &Ps1Tree, code: NodeId) -> NormalPath {
    let mut defaults = Vec::new();
    if let Some(block) = ast::get_param_block(tree, code) {
        if let Ps1::ParamBlock { parameters, .. } = kind(tree, block) {
            for &parameter in parameters {
                if let Ps1::ParameterDeclaration { default_value, .. } = kind(tree, parameter) {
                    defaults.push(*default_value);
                }
            }
        }
    }
    NormalPath {
        evaluated: defaults,
        owners: ast::get_statement_owners(tree, code).into_iter().map(Some).collect(),
        runs_a_block: matches!(kind(tree, code), Ps1::ScriptBlock { .. }),
    }
}

/// `_normal_path_parts`.
fn normal_path_parts(tree: &Ps1Tree, statement: NodeId) -> Option<NormalPath> {
    if let Some(block) = block_run_in_place(tree, statement) {
        return Some(code_parts(tree, block));
    }
    let plain = |evaluated: Vec<Option<NodeId>>, owners: Vec<Option<NodeId>>| Some(NormalPath { evaluated, owners, runs_a_block: false });
    match kind(tree, statement) {
        Ps1::IfStatement { clauses, else_block } => {
            let mut owners: Vec<Option<NodeId>> = clauses.iter().map(|c| c.body).collect();
            owners.push(*else_block);
            plain(clauses.iter().map(|c| c.condition).collect(), owners)
        }
        Ps1::WhileLoop { condition, body, .. } | Ps1::DoLoop { condition, body, .. } => plain(vec![*condition], vec![*body]),
        Ps1::ForLoop { initializer, condition, iterator, body, .. } => plain(vec![*initializer, *condition, *iterator], vec![*body]),
        Ps1::ForEachLoop { iterable, body, .. } => plain(vec![*iterable], vec![*body]),
        Ps1::SwitchStatement { value, clauses, file: false, .. } => {
            let mut evaluated = vec![*value];
            evaluated.extend(clauses.iter().map(|c| c.condition));
            plain(evaluated, clauses.iter().map(|c| c.body).collect())
        }
        Ps1::TryCatchFinally { try_block, finally_block, .. } => plain(Vec::new(), vec![*try_block, *finally_block]),
        _ => None,
    }
}

/// `_block_run_in_place`.
fn block_run_in_place(tree: &Ps1Tree, statement: NodeId) -> Option<NodeId> {
    let Ps1::ExpressionStatement { expression: Some(command) } = kind(tree, statement) else { return None };
    let Ps1::CommandInvocation { name, arguments, redirections, .. } = kind(tree, *command) else { return None };
    if !arguments.is_empty() || !redirections.is_empty() {
        return None;
    }
    let block = (*name)?;
    if !matches!(kind(tree, block), Ps1::ScriptBlock { .. }) || classify_block(tree, block).site != Some(*command) {
        return None;
    }
    Some(block)
}

/// `_own_contribution`.
fn own_contribution(tree: &Ps1Tree, statement: NodeId, world: &WorldReach, in_a_block: bool) -> Contribution {
    let k = kind(tree, statement);
    if matches!(
        k,
        Ps1::ClassDefinition { .. }
            | Ps1::DataSection { .. }
            | Ps1::EnumDefinition { .. }
            | Ps1::FunctionDefinition { .. }
            | Ps1::BreakStatement { .. }
            | Ps1::ContinueStatement { .. }
            | Ps1::TrapStatement { .. }
    ) {
        return Contribution::NOTHING;
    }
    if matches!(k, Ps1::ThrowStatement { .. }) {
        return Contribution::ACTS;
    }
    if let Some(pipeline) = k.exit_pipeline() {
        let returns = matches!(k, Ps1::ReturnStatement { .. });
        let mut total = if returns && in_a_block { Contribution::NOTHING } else { Contribution::ENDS };
        if expression_acts(tree, pipeline, world) {
            total |= Contribution::ACTS;
        }
        if returns && pipeline.is_some() {
            total |= Contribution::PRINTS;
        }
        return total;
    }
    let Ps1::ExpressionStatement { expression } = k else { return Contribution::ACTS };
    let Some(expression) = *expression else { return Contribution::NOTHING };
    if ast::is_using_statement(tree, Some(expression)) {
        return Contribution::NOTHING;
    }
    if is_store(tree, expression) {
        return if expression_acts(tree, Some(expression), world) { Contribution::STORES_A_RUN } else { Contribution::NOTHING };
    }
    if stores_through_a_variable(tree, expression) {
        return Contribution::STORES_A_RUN;
    }
    let discarded = if ast::is_null_discard(tree, expression) {
        match kind(tree, expression) {
            Ps1::AssignmentExpression { value, .. } => *value,
            _ => None,
        }
    } else if ast::is_void_cast(tree, expression) {
        match kind(tree, expression) {
            Ps1::CastExpression { operand, .. } => *operand,
            _ => None,
        }
    } else {
        return match statement_effect(tree, statement, world) {
            StatementEffect::Effect => Contribution::ACTS,
            StatementEffect::Output => Contribution::PRINTS,
            StatementEffect::Discard => Contribution::NOTHING,
        };
    };
    if expression_acts(tree, discarded, world) {
        Contribution::ACTS
    } else {
        Contribution::NOTHING
    }
}

/// `_expression_acts`.
fn expression_acts(tree: &Ps1Tree, expression: Option<NodeId>, world: &WorldReach) -> bool {
    let mut expression = expression;
    while let Some(e) = expression {
        match kind(tree, e) {
            Ps1::AssignmentExpression { value, .. } if is_store(tree, e) => expression = *value,
            _ => break,
        }
    }
    let Some(expression) = expression else { return false };
    if is_store(tree, expression) {
        return false;
    }
    if matches!(kind(tree, ast::unwrap_parens(tree, expression)), Ps1::ScriptBlock { .. }) {
        return false;
    }
    !pure(tree, Some(expression), world)
}

/// `_is_store`.
fn is_store(tree: &Ps1Tree, expression: NodeId) -> bool {
    match kind(tree, expression) {
        Ps1::AssignmentExpression { target, .. } => {
            !ast::is_null_discard(tree, expression) && ast::assignment_target_is_all_variables(tree, *target)
        }
        Ps1::UnaryExpression { operator, operand: Some(operand), .. } => {
            (operator == "++" || operator == "--") && matches!(kind(tree, ast::unwrap_parens(tree, *operand)), Ps1::Variable { .. })
        }
        _ => false,
    }
}

/// `_stores_through_a_variable`.
fn stores_through_a_variable(tree: &Ps1Tree, expression: NodeId) -> bool {
    let slots: Vec<Option<NodeId>> = match kind(tree, expression) {
        Ps1::UnaryExpression { operator, operand, .. } if operator == "++" || operator == "--" => vec![*operand],
        Ps1::AssignmentExpression { target, .. } if !ast::is_null_discard(tree, expression) => {
            let target = ast::unwrap_assignment_target(tree, *target);
            match target.map(|t| kind(tree, t)) {
                Some(Ps1::ArrayLiteral { elements }) => elements.iter().map(|&e| Some(e)).collect(),
                _ => vec![target],
            }
        }
        _ => return false,
    };
    for slot in slots {
        let mut slot = ast::unwrap_assignment_target(tree, slot);
        while let Some(s) = slot {
            match kind(tree, s) {
                Ps1::MemberAccess { object: Some(object), .. } | Ps1::IndexExpression { object: Some(object), .. } => {
                    slot = Some(ast::unwrap_parens(tree, *object));
                }
                _ => break,
            }
        }
        if !slot.is_some_and(|s| matches!(kind(tree, s), Ps1::Variable { .. })) {
            return false;
        }
    }
    true
}

// ------------------------------------------------------------------------------------------------
// Inert bodies
// ------------------------------------------------------------------------------------------------

/// `_parameter_is_inert`.
fn parameter_is_inert(tree: &Ps1Tree, parameter: NodeId, world: &WorldReach) -> bool {
    let Ps1::ParameterDeclaration { attributes, default_value, .. } = kind(tree, parameter) else { return false };
    if attributes.iter().any(|&a| matches!(kind(tree, a), Ps1::Attribute { .. })) {
        return false;
    }
    let Some(default_value) = *default_value else { return true };
    pure(tree, Some(default_value), world) && !bound_default_may_throw(tree, parameter)
}

/// `_param_block_is_inert`.
fn param_block_is_inert(tree: &Ps1Tree, block: Option<NodeId>, world: &WorldReach) -> bool {
    let Some(block) = block else { return true };
    let Ps1::ParamBlock { attributes, parameters } = kind(tree, block) else { return true };
    if !attributes.is_empty() {
        return false;
    }
    parameters.iter().all(|&parameter| parameter_is_inert(tree, parameter, world))
}

/// `body_is_inert`: whether the body that `node` owns neither emits a value nor performs a side
/// effect; `None` is.
pub fn body_is_inert(tree: &Ps1Tree, node: impl Into<Option<NodeId>>, world: &WorldReach) -> bool {
    let Some(node) = node.into() else { return true };
    let Some(body) = ast::get_body(tree, node) else { return false };
    if !ast::get_named_blocks(tree, node).is_empty() {
        return false;
    }
    if !param_block_is_inert(tree, ast::get_param_block(tree, node), world) {
        return false;
    }
    body.iter().all(|&stmt| statement_effect(tree, stmt, world) == StatementEffect::Discard)
}

// ------------------------------------------------------------------------------------------------
// The removal veto
// ------------------------------------------------------------------------------------------------

fn as_verdicts(raises: &Rc<RaiseModel>) -> Rc<dyn RaiseVerdicts> {
    raises.clone()
}

/// `_leaves_a_block_of`.
fn leaves_a_block_of(tree: &Ps1Tree, site: NodeId, stmt: NodeId, faults: &FaultReach, kinds: ErrorKind) -> bool {
    site != stmt && lies_in_a_block_within(tree, site, stmt) && faults.escapes_the_body(tree, site, kinds)
}

/// `fault_is_observed`: whether deleting *stmt* may change which handler runs.
pub fn fault_is_observed(tree: &Ps1Tree, stmt: NodeId, raises: &Rc<RaiseModel>) -> bool {
    let faults = raises.faults.clone();
    let verdicts = as_verdicts(raises);
    let mut judged = false;
    for site in faults.points_in(tree, stmt) {
        judged = true;
        if faults.never_runs(tree, site, &verdicts) {
            continue;
        }
        let kinds = raises.kinds(tree, site);
        if !kinds.any() {
            continue;
        }
        if leaves_a_block_of(tree, site, stmt, &faults, kinds) {
            continue;
        }
        if faults.observed_at(tree, site, kinds) {
            return true;
        }
    }
    !judged
}

/// `deletion_is_observable`: whether deleting *stmt* may change what the script does, the removal
/// veto.
pub fn deletion_is_observable<F: Flow<Ps1>>(tree: &Ps1Tree, stmt: NodeId, raises: &Rc<RaiseModel>, error_state: &ErrorStateReach<F>) -> bool {
    let faults = raises.faults.clone();
    let verdicts = as_verdicts(raises);
    for point in faults.points_in(tree, stmt) {
        if matches!(kind(tree, point), Ps1::ThrowStatement { .. })
            || lies_in_a_block_within(tree, point, stmt)
            || faults.never_runs(tree, point, &verdicts)
        {
            continue;
        }
        let kinds = raises.kinds(tree, point);
        if kinds.any() && faults.deleting_the_raise_resurrects_a_continuation(tree, point, kinds) {
            return true;
        }
    }
    if may_leave_a_record(tree, stmt, raises) && error_state.persistent_read_observed_after(tree, stmt) {
        return true;
    }
    fault_is_observed(tree, stmt, raises)
}

/// `_may_leave_a_record`.
fn may_leave_a_record(tree: &Ps1Tree, stmt: NodeId, raises: &RaiseModel) -> bool {
    let mut judged = false;
    for point in raises.faults.points_in(tree, stmt) {
        judged = true;
        if !lies_in_a_block_within(tree, point, stmt) && raises.kinds(tree, point).any() {
            return true;
        }
    }
    !judged
}

// ------------------------------------------------------------------------------------------------
// Skipped statements
// ------------------------------------------------------------------------------------------------

/// `_ContinuationReads`: where the names a resuming trap's step-over reader may ask about are
/// read across one graph.
pub struct ContinuationReads {
    pub by_name: HashMap<String, HashSet<CfgNode>>,
    pub dynamic_readers: HashSet<CfgNode>,
    bodies: Rc<NameSet>,
    asked: HashSet<String>,
    reach: LabelledReach<Option<String>>,
}

impl ContinuationReads {
    /// `_ContinuationReads(graph, bodies, asked)`.
    pub fn new(tree: &Ps1Tree, graph: &ControlFlowGraph, bodies: Rc<NameSet>, asked: HashSet<String>) -> ContinuationReads {
        let mut by_name: IndexMap<String, IndexSet<CfgNode>> = IndexMap::new();
        let mut dynamic_readers: IndexSet<CfgNode> = IndexSet::new();
        if !matches!(kind(tree, graph.owner), Ps1::ScriptBlock { .. }) {
            for node in scope_local_nodes(tree, graph.owner) {
                if !matches!(kind(tree, node), Ps1::Variable { .. } | Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. }) {
                    continue;
                }
                let any_name = looks_up_unreadable_name(tree, node);
                let names = observed_names(tree, node);
                if !any_name && names.is_empty() {
                    continue;
                }
                let Some(placed) = placed_statement(tree, node, graph) else { continue };
                if any_name {
                    dynamic_readers.insert(placed);
                }
                for name in names {
                    by_name.entry(name).or_default().insert(placed);
                }
            }
        }
        let mut sources: Vec<(Option<String>, Vec<CfgNode>)> = by_name
            .iter()
            .filter(|(name, _)| asked.contains(*name))
            .map(|(name, sites)| (Some(name.clone()), sites.iter().copied().collect()))
            .collect();
        sources.push((None, dynamic_readers.iter().copied().collect()));
        let reach = flood_labels(graph, &sources, false, Projection::Forward);
        ContinuationReads {
            by_name: by_name.into_iter().map(|(k, v)| (k, v.into_iter().collect())).collect(),
            dynamic_readers: dynamic_readers.into_iter().collect(),
            bodies,
            asked,
            reach,
        }
    }

    /// `read_on`: whether *name* may be read on the continuation that starts at *resumed*. A
    /// name outside the asked set is refused in the reference (`LookupError`); every name a
    /// judgment asks is in it, and the port answers such a name as read.
    pub fn read_on(&self, name: &str, resumed: &HashSet<CfgNode>) -> bool {
        if self.bodies.contains(name) {
            return true;
        }
        if !self.asked.contains(name) {
            return true;
        }
        let label = Some(name.to_string());
        resumed.iter().any(|&node| self.reach.reaches(&None, node) || self.reach.reaches(&label, node))
    }
}

/// `_Writes`: what a skipped statement writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Writes {
    pub escapes: bool,
    pub names: Vec<String>,
}

fn is_plain_local(tree: &Ps1Tree, variable: NodeId) -> bool {
    match kind(tree, variable) {
        Ps1::Variable { scope, drive, .. } => matches!(scope, ScopeModifier::None | ScopeModifier::Local) && drive.is_empty(),
        _ => false,
    }
}

/// `_writes_at`.
fn writes_at(tree: &Ps1Tree, node: NodeId) -> Writes {
    let escaping = Writes { escapes: true, names: Vec::new() };
    match kind(tree, node) {
        Ps1::ForEachLoop { variable, .. } => match variable {
            Some(v) if is_plain_local(tree, *v) => Writes { escapes: false, names: vec![ast::binding_key(tree, *v)] },
            _ => escaping,
        },
        Ps1::FunctionDefinition { .. } => escaping,
        Ps1::AssignmentExpression { target, .. } => {
            if !ast::assignment_target_is_all_variables(tree, *target) {
                return escaping;
            }
            let mut names = Vec::new();
            let mut escapes = false;
            for target in ast::assignment_target_variables(tree, *target) {
                if is_plain_local(tree, target) {
                    names.push(ast::binding_key(tree, target));
                } else {
                    escapes = true;
                }
            }
            Writes { escapes, names }
        }
        Ps1::UnaryExpression { operator, operand, .. } if operator == "++" || operator == "--" => match operand {
            Some(o) if is_plain_local(tree, *o) => Writes { escapes: false, names: vec![ast::binding_key(tree, *o)] },
            _ => escaping,
        },
        Ps1::BinaryExpression { operator, .. } if MATCH_OPERATORS.contains(&lower(operator).as_str()) => escaping,
        _ => Writes::default(),
    }
}

/// `_skipped_writes`.
fn skipped_writes(tree: &Ps1Tree, element: NodeId) -> Writes {
    let mut escapes = false;
    let mut names = Vec::new();
    for node in tree.walk(element) {
        let writes = writes_at(tree, node);
        escapes = escapes || writes.escapes;
        names.extend(writes.names);
    }
    Writes { escapes, names }
}

/// `_names_written_under`.
fn names_written_under(tree: &Ps1Tree, owner: NodeId, skipped: &HashSet<NodeId>) -> HashSet<String> {
    let mut names = HashSet::new();
    let mut stack: Vec<(NodeId, bool)> = vec![(owner, false)];
    while let Some((node, inside)) = stack.pop() {
        let inside = inside || skipped.contains(&node);
        if inside {
            names.extend(writes_at(tree, node).names);
            stack.extend(tree.children(node).into_iter().map(|child| (child, true)));
        } else {
            stack.extend(tree.children(node).into_iter().filter(|&c| !matches!(kind(tree, c), Ps1::ScriptBlock { .. })).map(|c| (c, false)));
        }
    }
    names
}

/// `_placed_statement`.
fn placed_statement(tree: &Ps1Tree, node: NodeId, graph: &ControlFlowGraph) -> Option<CfgNode> {
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        if let Some(placed) = graph.node_of(c) {
            return Some(placed);
        }
        cursor = tree.parent(c);
    }
    None
}

/// `_skipped_statement_is_observable`.
fn skipped_statement_is_observable(
    tree: &Ps1Tree,
    element: NodeId,
    resumed: &HashSet<CfgNode>,
    world: &WorldReach,
    reads: &ContinuationReads,
    writes: &Writes,
) -> bool {
    if matches!(kind(tree, element), Ps1::ExpressionStatement { .. }) {
        match statement_effect(tree, element, world) {
            StatementEffect::Output => return true,
            StatementEffect::Discard => return false,
            StatementEffect::Effect => {}
        }
    }
    for node in tree.walk(element) {
        match kind(tree, node) {
            Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. } => return true,
            Ps1::MemberAccess { .. } => match ast::get_member_name(tree, node) {
                Some(member) if data::SHAPE_MEMBERS.contains(&lower(&member).as_str()) => {}
                _ => return true,
            },
            _ => {}
        }
    }
    if writes.escapes {
        return true;
    }
    writes.names.iter().any(|name| reads.read_on(name, resumed))
}

/// `_SkipVerdicts`: whether a statement one run executes and another skips does something a run
/// can see, read under one world.
pub struct SkipVerdictsOf {
    world: Rc<dyn Fn() -> Rc<WorldReach>>,
    bodies: Rc<dyn Fn() -> Rc<NameSet>>,
    stamp: TreeStamp,
    writes: Rc<RefCell<HashMap<NodeId, Rc<Writes>>>>,
    reads: RefCell<HashMap<u32, Rc<ContinuationReads>>>,
}

impl SkipVerdictsOf {
    pub fn new(world: Rc<dyn Fn() -> Rc<WorldReach>>, bodies: Rc<dyn Fn() -> Rc<NameSet>>, stamp: TreeStamp) -> SkipVerdictsOf {
        SkipVerdictsOf { world, bodies, stamp, writes: Rc::new(RefCell::new(HashMap::new())), reads: RefCell::new(HashMap::new()) }
    }
}

fn written(tree: &Ps1Tree, memo: &RefCell<HashMap<NodeId, Rc<Writes>>>, element: NodeId) -> Rc<Writes> {
    if let Some(found) = memo.borrow().get(&element) {
        return found.clone();
    }
    let found = Rc::new(skipped_writes(tree, element));
    memo.borrow_mut().insert(element, found.clone());
    found
}

impl SkipVerdicts for SkipVerdictsOf {
    fn observers(&self, tree: &Ps1Tree, graph: &Rc<ControlFlowGraph>, regions: &[Rc<StepOverRegion>]) -> Vec<Observer> {
        if self.stamp.moved(tree) {
            return regions.iter().map(|_| Rc::new(|_: &Ps1Tree, _: CfgNode| true) as Observer).collect();
        }
        let known = self.reads.borrow().get(&graph.serial()).cloned();
        let reads = match known {
            Some(reads) => reads,
            None => {
                let mut skipped = HashSet::new();
                skipped.insert(graph.owner);
                let asked = names_written_under(tree, graph.owner, &skipped);
                let reads = Rc::new(ContinuationReads::new(tree, graph, (self.bodies)(), asked));
                self.reads.borrow_mut().insert(graph.serial(), reads.clone());
                reads
            }
        };
        let world = (self.world)();
        regions
            .iter()
            .map(|region| {
                let resumed = region.resumed.clone();
                let world = world.clone();
                let reads = reads.clone();
                let graph = graph.clone();
                let memo = self.writes.clone();
                Rc::new(move |tree: &Ps1Tree, member: CfgNode| {
                    let Some(element) = graph.element(member) else { return false };
                    if matches!(tree.kind(element), Ps1::TrapStatement { .. }) {
                        return handler_acts(tree, element);
                    }
                    let writes = written(tree, &memo, element);
                    skipped_statement_is_observable(tree, element, &resumed, &world, &reads, &writes)
                }) as Observer
            })
            .collect()
    }
}

// ------------------------------------------------------------------------------------------------
// Handler verdicts
// ------------------------------------------------------------------------------------------------

/// `_PastVerdicts`.
struct PastVerdicts {
    faults: Rc<FaultReach>,
    model: Rc<dyn Fn() -> Rc<RaiseModel>>,
    stamp: TreeStamp,
    memo: RefCell<HashMap<NodeId, f64>>,
    leaving: RefCell<HashMap<NodeId, bool>>,
    within: RefCell<HashMap<NodeId, ErrorKind>>,
}

impl PastVerdicts {
    fn raises(&self, tree: &Ps1Tree, point: NodeId) -> ErrorKind {
        (self.model)().kinds(tree, point)
    }

    fn raises_past(&self, tree: &Ps1Tree, statement: NodeId) -> bool {
        if self.stamp.moved(tree) {
            return true;
        }
        let model = (self.model)();
        let raises = |tree: &Ps1Tree, point: NodeId| model.kinds(tree, point);
        let mut memo = std::mem::take(&mut *self.memo.borrow_mut());
        let result = self.faults.raises_past(tree, statement, &raises, &mut memo);
        *self.memo.borrow_mut() = memo;
        result
    }

    fn raises_out_of_the_body(&self, tree: &Ps1Tree, statement: NodeId) -> bool {
        if self.stamp.moved(tree) {
            return true;
        }
        let model = (self.model)();
        let raises = |tree: &Ps1Tree, point: NodeId| model.kinds(tree, point);
        let mut memo = std::mem::take(&mut *self.leaving.borrow_mut());
        let result = self.faults.raises_out_of_the_body(tree, statement, &raises, &mut memo);
        *self.leaving.borrow_mut() = memo;
        result
    }

    fn certain_handler(&self, tree: &Ps1Tree, raiser: NodeId) -> Option<NodeId> {
        if self.stamp.moved(tree) {
            return None;
        }
        let kinds = self.raises(tree, raiser);
        if !kinds.any() {
            return None;
        }
        let fate = self.faults.dispatch().fate(tree, raiser, kinds)?;
        if fate.caught.len() != 1 {
            return None;
        }
        if !fate.trapped.is_empty() || fate.offered_to_traps || !fate.carried.is_empty() || fate.leaves() || !fate.replaces.is_empty() {
            return None;
        }
        fate.caught.iter().next().copied()
    }

    fn lifts_unchanged(&self, tree: &Ps1Tree, clause: NodeId) -> bool {
        if self.stamp.moved(tree) {
            return false;
        }
        let Ps1::CatchClause { body, .. } = kind(tree, clause) else { return true };
        let Some(body) = *body else { return true };
        let faults = &self.faults;
        let Some(lift) = faults.dispatch().lifted(tree, clause) else { return statement_list(tree, Some(body)).is_empty() };
        for &member in statement_list(tree, Some(body)) {
            if lift.keeps_the_flag {
                let kinds = self.raised_within(tree, member);
                if kinds.any() && !lift.member_alike(tree, member, kinds | ErrorKind::MARKED).unwrap_or(false) {
                    return false;
                }
            } else {
                for point in faults.points_in(tree, member) {
                    let kinds = self.raises(tree, point);
                    if kinds.any() && !lift.point_alike(tree, point, kinds) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn fails_and_carries_on(&self, tree: &Ps1Tree, store: NodeId) -> bool {
        if self.stamp.moved(tree) {
            return true;
        }
        let kinds = self.raises(tree, store);
        if !kinds.any() {
            return false;
        }
        let Some(fate) = self.faults.dispatch().fate(tree, store, kinds) else { return true };
        let goes_on =
            !fate.carried.is_empty() || !fate.caught.is_empty() || !fate.swallowed.is_empty() || !fate.trapped.is_empty() || fate.to_caller.any();
        goes_on || !fate.ends_run
    }

    /// `_raised_within`.
    fn raised_within(&self, tree: &Ps1Tree, node: NodeId) -> ErrorKind {
        let mut stack: Vec<(NodeId, bool)> = vec![(node, false)];
        while let Some((current, expanded)) = stack.pop() {
            if self.within.borrow().contains_key(&current) {
                continue;
            }
            let children: Vec<NodeId> =
                tree.children(current).into_iter().filter(|&c| !matches!(kind(tree, c), Ps1::ScriptBlock { .. })).collect();
            if !expanded {
                stack.push((current, true));
                let within = self.within.borrow();
                stack.extend(children.iter().filter(|c| !within.contains_key(c)).map(|&c| (c, false)));
                continue;
            }
            let mut kinds = if self.faults.places(current) { self.raises(tree, current) } else { ErrorKind::NONE };
            {
                let within = self.within.borrow();
                for child in &children {
                    kinds = kinds | within[child];
                }
            }
            self.within.borrow_mut().insert(current, kinds);
        }
        self.within.borrow()[&node]
    }
}

/// The raise model of each reading of the world (`Callable[[bool], Ps1RaiseModel]`).
pub type RaisesFn = Rc<dyn Fn(bool) -> Rc<RaiseModel>>;

/// `Ps1HandlerVerdicts`: the semantic half of where an error goes, for one version of one tree.
/// Held in the cache slot `handlers`.
pub struct HandlerVerdicts {
    pub faults: Rc<FaultReach>,
    raises_of: RaisesFn,
    raises: RefCell<HashMap<bool, Rc<RaiseModel>>>,
    pub skips: Rc<SkipVerdictsOf>,
    past: PastVerdicts,
}

impl HandlerVerdicts {
    /// `Ps1HandlerVerdicts(faults, raises, root, bodies)`.
    pub fn new(tree: &Ps1Tree, faults: Rc<FaultReach>, raises: RaisesFn, root: NodeId, bodies: Rc<dyn Fn() -> Rc<NameSet>>) -> Rc<HandlerVerdicts> {
        let root = tree.tree_root(root);
        let stamp = TreeStamp::new(tree, root);
        Rc::new_cyclic(|me: &std::rc::Weak<HandlerVerdicts>| {
            let world_of = me.clone();
            let world: Rc<dyn Fn() -> Rc<WorldReach>> =
                Rc::new(move || world_of.upgrade().expect("the verdicts outlive their skips").world());
            let model_of = me.clone();
            let model: Rc<dyn Fn() -> Rc<RaiseModel>> =
                Rc::new(move || model_of.upgrade().expect("the verdicts outlive their past").raises(true));
            HandlerVerdicts {
                past: PastVerdicts {
                    faults: faults.clone(),
                    model,
                    stamp,
                    memo: RefCell::new(HashMap::new()),
                    leaving: RefCell::new(HashMap::new()),
                    within: RefCell::new(HashMap::new()),
                },
                skips: Rc::new(SkipVerdictsOf::new(world, bodies, stamp)),
                faults,
                raises_of: raises,
                raises: RefCell::new(HashMap::new()),
            }
        })
    }

    /// `world`: the world the verdicts read (that of the raise model of the world reading).
    pub fn world(&self) -> Rc<WorldReach> {
        self.raises(true).world.clone().expect("the raise model of the world reading holds no world")
    }

    /// `raises`: the raise model read under [`HandlerVerdicts::world`] when *under_the_world*, and
    /// without one otherwise.
    pub fn raises(&self, under_the_world: bool) -> Rc<RaiseModel> {
        if let Some(found) = self.raises.borrow().get(&under_the_world) {
            return found.clone();
        }
        let found = (self.raises_of)(under_the_world);
        self.raises.borrow_mut().insert(under_the_world, found.clone());
        found
    }

    /// The skip verdicts as the fault model takes them.
    pub fn skip_verdicts(&self) -> Rc<dyn SkipVerdicts> {
        self.skips.clone()
    }

    /// `raises_past`: whether an error raised inside *statement* may be taken past it.
    pub fn raises_past(&self, tree: &Ps1Tree, statement: NodeId) -> bool {
        self.past.raises_past(tree, statement)
    }

    /// `raises_out_of_the_body`: whether an error raised inside *statement* may leave the body it
    /// stands in for whatever called it.
    pub fn raises_out_of_the_body(&self, tree: &Ps1Tree, statement: NodeId) -> bool {
        self.past.raises_out_of_the_body(tree, statement)
    }

    /// `certain_handler`: the `catch` clause every error *raiser* may raise lands in with nothing
    /// else on the way.
    pub fn certain_handler(&self, tree: &Ps1Tree, raiser: NodeId) -> Option<NodeId> {
        self.past.certain_handler(tree, raiser)
    }

    /// `lifts_unchanged`: whether the body of *clause* may stand in place of its `try` with every
    /// error a point of it may raise ending up where it does now.
    pub fn lifts_unchanged(&self, tree: &Ps1Tree, clause: NodeId) -> bool {
        self.past.lifts_unchanged(tree, clause)
    }

    /// `fails_and_carries_on`: whether the point *store* writes a variable at may raise instead
    /// with the run going on.
    pub fn fails_and_carries_on(&self, tree: &Ps1Tree, store: NodeId) -> bool {
        self.past.fails_and_carries_on(tree, store)
    }
}
