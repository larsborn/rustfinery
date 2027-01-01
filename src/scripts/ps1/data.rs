//! The .NET type and PowerShell command database: a port of `refinery.lib.scripts.ps1.data`.
//!
//! The six captured tables (`data/pwsh-*.json.xz`, copied from `refinery/data`) are embedded,
//! decompressed and parsed once per process on first use (`db()`), and every derived table is
//! built exactly as the reference builds it at import, in dict insertion order.
//!
//! Conventions:
//!
//! - A record (a type, a member, an overload, a command) is the parsed JSON, a
//!   `&'static crate::json::Json`; read it with `Json::get` as the reference reads the dict.
//! - A parameter `name: str | Ps1TypeName` is any [`TypeArg`]: `&str`, `&String`, `&TypeName`.
//! - A Python `frozenset[str]` is an `IndexSet<String>` (insertion order; the reference's order
//!   is hash order and is only ever used for membership), a `dict` an `IndexMap`.
//! - Tables derived from the data are `LazyLock` statics that dereference to the table
//!   (`KNOWN_ALIAS.get("gci")`); hand-written constant sets are `&[&str]`.
//! - Where the reference raises at import (a floor that fails), this panics on first use.
//!
//! Tables: `SCHEMA_VERSION`, `OPERATOR_SCHEMA_VERSION`, `PROGRAM_NAMES`, `SHAPE_MEMBERS`,
//! `VARIABLE_TYPES`, `ALL_SCOPE_VARIABLES`, `TYPE_ACCELERATORS`, `CANONICAL_TYPE_NAMES`,
//! `WMI_CLASS_NAMES`, `KNOWN_ALIAS`, `KNOWN_PS_OPERATORS`, `KNOWN_PS_SWITCHES`, `KNOWN_CMDLETS`,
//! `KNOWN_COMMAND_NAMES`, `KNOWN_CMDLET_NAMES`, `MODULELESS_ALIASES`, `ENGINE_MODULES`,
//! `ENGINE_COMMAND_NAMES`, `PROGRAM_EXTENSIONS`, `LISTING_ENVIRONMENT_NAMES`,
//! `CMDLET_PARAMETERS`, `ALL_PARAMETER_NAMES`, `COMMON_PARAMETERS`,
//! `REQUIRED_OUT_VARIABLE_PARAMETERS`, `OUT_VARIABLE_PARAMETERS`, `EVERY_PARAMETER_SET`,
//! `SIMPLE_IDENTIFIER` (+ [`is_simple_identifier`]), `OBJ_COMMANDS`, `WMI_COMMANDS`,
//! `TYPE_ARG_COMMANDS`, `GET_MEMBER_ALIASES`, `GET_COMMAND_ALIASES`, `FOREACH_ALIASES`,
//! `DOTNET_ENCODINGS` (+ [`dotnet_encoding`]), `BUILTIN_VARIABLES`, `PS1_AUTOMATIC_VARIABLES`,
//! `SESSION_VARIABLES`, `EVENT_ACTION_VARIABLES`, `RUNTIME_VARIABLES`, `PS1_KNOWN_VARIABLES`,
//! `FORMAT_PATTERN` (a `pyre` bytes regex: offsets are UTF-8 byte offsets),
//! `CONCRETE_GENERIC_METHODS`, `CALL_FACTS`.
//!
//! Queries (the reference's names): [`is_type`], [`resolve_type`], [`canonical_type`],
//! [`named_type`], [`required_type_key`], [`required_type_keys`], [`required_member_keys`],
//! [`type_members`], [`collected_type_names`], [`member_order`], [`type_is_sealed`],
//! [`type_is_value_type`], [`is_enumerable`], [`engine_member`], [`type_names`],
//! [`is_assignable_to`], [`member_record`] (`Err(MemberLookup)` for the two sentinels),
//! [`view_members`], [`member_names`], [`member_listing`] ([`MemberView`] = `Ps1MemberView`),
//! [`is_enum`], [`enum_ordinal`], [`enum_name`], [`enum_storage`] (ordinals are `i128`),
//! [`canonical_member`], [`resolve_member_type`], [`static_overloads`], [`instance_overloads`],
//! [`operand_witnesses`], [`binary_operators`], [`binary_outcome`], [`unary_outcome`],
//! [`type_test_outcome`], [`conversion_outcome`] ([`OperatorOutcome`]), [`command`],
//! [`module_qualified_command`], [`command_output_types`], [`value_parameters`],
//! [`takes_an_item_path`], [`abbreviated_parameter`], [`scriptblock_parameters`],
//! [`parameter_sets`], [`positional_scriptblock_sets`], [`binds_strictly`],
//! [`parameter_set_layouts`] ([`ParameterSetLayout`]), [`takes_a_path_first`], [`call_facts`]
//! ([`CallKind`], [`CallFact`], [`CallArgument`]).

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::sync::{LazyLock, Mutex, OnceLock};

use indexmap::{IndexMap, IndexSet};

use crate::json::Json;
use crate::pyre;
use crate::scripts::base::pystr;

use super::dotnet::{parse_type_name, TypeName};
use super::token::parameter_name;

pub const SCHEMA_VERSION: i64 = 1;
pub const OPERATOR_SCHEMA_VERSION: i64 = 2;

static META_XZ: &[u8] = include_bytes!("data/pwsh-meta.json.xz");
static TYPES_XZ: &[u8] = include_bytes!("data/pwsh-types.json.xz");
static COMMANDS_XZ: &[u8] = include_bytes!("data/pwsh-commands.json.xz");
static VARIABLES_XZ: &[u8] = include_bytes!("data/pwsh-variables.json.xz");
static WMI_XZ: &[u8] = include_bytes!("data/pwsh-wmi.json.xz");
static OPERATORS_XZ: &[u8] = include_bytes!("data/pwsh-operators.json.xz");

/// `_load`: one captured table, LZMA over compact JSON.
fn load(data: &[u8]) -> Json {
    let mut out = Vec::new();
    lzma_rust2::XzReader::new(std::io::Cursor::new(data), false)
        .read_to_end(&mut out)
        .expect("an embedded pwsh table does not decompress");
    crate::json::loads(&out).expect("an embedded pwsh table is not JSON")
}

// ------------------------------------------------------------------------------------------------
// JSON helpers
// ------------------------------------------------------------------------------------------------

fn into_object(value: Json) -> Vec<(String, Json)> {
    match value {
        Json::Object(items) => items,
        _ => Vec::new(),
    }
}

fn take(object: &mut Vec<(String, Json)>, key: &str) -> Json {
    match object.iter().position(|(k, _)| k == key) {
        Some(index) => object.remove(index).1,
        None => Json::Null,
    }
}

fn items(value: Option<&Json>) -> &[(String, Json)] {
    value.and_then(Json::as_object).unwrap_or(&[])
}

fn array(value: Option<&Json>) -> &[Json] {
    value.and_then(Json::as_array).unwrap_or(&[])
}

fn string(value: Option<&Json>) -> Option<&str> {
    value.and_then(Json::as_str)
}

fn truthy(value: Option<&Json>) -> bool {
    value.is_some_and(Json::truthy)
}

fn int(value: Option<&Json>) -> Option<i128> {
    match value {
        Some(Json::Int(i)) => num_traits::ToPrimitive::to_i128(i),
        _ => None,
    }
}

fn lower(text: &str) -> String {
    pystr::lower(text)
}

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// `str(member)` keys of a dict, or the items of a list, as the strings a `for` over it yields.
fn keys_or_items(value: Option<&Json>) -> Vec<&str> {
    match value {
        Some(Json::Object(items)) => items.iter().map(|(k, _)| k.as_str()).collect(),
        Some(Json::Array(items)) => items.iter().filter_map(Json::as_str).collect(),
        _ => Vec::new(),
    }
}

// ------------------------------------------------------------------------------------------------
// Hand-written constants
// ------------------------------------------------------------------------------------------------

/// `_PARSER_TYPE_KEYWORDS`.
const PARSER_TYPE_KEYWORDS: &[(&str, &str)] = &[("ordered", "System.Collections.Specialized.OrderedDictionary")];

/// `_ENGINE_ENUMS`.
const ENGINE_ENUMS: &[(&str, &[(&str, i64)])] = &[(
    "System.Management.Automation.ActionPreference",
    &[("SilentlyContinue", 0), ("Stop", 1), ("Continue", 2), ("Inquire", 3), ("Ignore", 4), ("Suspend", 5)],
)];

/// `_MISCOLLECTED_COMMANDS`.
const MISCOLLECTED_COMMANDS: &[&str] = &["format-hex"];

/// `PROGRAM_NAMES`.
pub static PROGRAM_NAMES: &[&str] = &["tpm"];

/// `_VIEW_MEMBER_KINDS`.
const VIEW_MEMBER_KINDS: &[&str] = &["method", "property"];

/// `SHAPE_MEMBERS`.
pub static SHAPE_MEMBERS: &[&str] = &["length", "count", "rank"];

/// `_CIM_CMDLET_ALIASES`.
const CIM_CMDLET_ALIASES: &[(&str, &str)] = &[
    ("gcai", "Get-CimAssociatedInstance"),
    ("gcim", "Get-CimInstance"),
    ("gcls", "Get-CimClass"),
    ("gcms", "Get-CimSession"),
    ("icim", "Invoke-CimMethod"),
    ("ncim", "New-CimInstance"),
    ("ncms", "New-CimSession"),
    ("ncso", "New-CimSessionOption"),
    ("rcie", "Register-CimIndicationEvent"),
    ("rcim", "Remove-CimInstance"),
    ("rcms", "Remove-CimSession"),
    ("scim", "Set-CimInstance"),
];

const KNOWN_PS_OPERATOR_NAMES: &[&str] = &[
    "-As", "-BAnd", "-BNot", "-BOr", "-BXor", "-Contains", "-CReplace", "-Eq", "-GE", "-GT", "-In", "-IReplace",
    "-Is", "-IsNot", "-Join", "-LE", "-Like", "-LT", "-Match", "-NE", "-Not", "-NotContains", "-NotIn",
    "-NotLike", "-NotMatch", "-Replace", "-Shl", "-Shr", "-Split", "-XOr",
];

const KNOWN_PS_SWITCH_NAMES: &[&str] = &[
    "-Command", "-EncodedCommand", "-Exec Bypass", "-ExecutionPolicy", "-File", "-InputFormat", "-NoExit",
    "-NoLogo", "-NoProfile", "-NonInter", "-OutputFormat", "-Sta", "-Version", "-Windows Hidden",
    "-WindowStyle",
];

fn lower_keyed(names: &[&str]) -> IndexMap<String, String> {
    names.iter().map(|name| (lower(name), name.to_string())).collect()
}

/// `KNOWN_PS_OPERATORS`.
pub static KNOWN_PS_OPERATORS: LazyLock<IndexMap<String, String>> = LazyLock::new(|| lower_keyed(KNOWN_PS_OPERATOR_NAMES));

/// `KNOWN_PS_SWITCHES`.
pub static KNOWN_PS_SWITCHES: LazyLock<IndexMap<String, String>> = LazyLock::new(|| lower_keyed(KNOWN_PS_SWITCH_NAMES));

/// `_MODULELESS_ALIASES_UNTIL_REGENERATED`.
const MODULELESS_ALIASES_UNTIL_REGENERATED: &[&str] = &[
    "%", "?", "ac", "asnp", "cat", "cd", "chdir", "clc", "clear", "clhy", "cli", "clp", "cls", "clv", "cnsn",
    "compare", "copy", "cp", "cpi", "cpp", "curl", "cvpa", "dbp", "del", "diff", "dir", "dnsn", "ebp", "echo",
    "epal", "epcsv", "epsn", "erase", "etsn", "exsn", "fc", "fl", "foreach", "ft", "fw", "gal", "gbp", "gc",
    "gci", "gcm", "gcs", "gdr", "ghy", "gi", "gjb", "gl", "gm", "gmo", "gp", "gps", "gpv", "group", "gsn",
    "gsnp", "gsv", "gu", "gv", "gwmi", "h", "history", "icm", "iex", "ihy", "ii", "ipal", "ipcsv", "ipmo",
    "ipsn", "irm", "ise", "iwmi", "iwr", "kill", "lp", "ls", "man", "md", "measure", "mi", "mount", "move",
    "mp", "mv", "nal", "ndr", "ni", "nmo", "npssc", "nsn", "nv", "ogv", "oh", "popd", "ps", "pushd", "pwd",
    "r", "rbp", "rcjb", "rcsn", "rd", "rdr", "ren", "ri", "rjb", "rm", "rmdir", "rmo", "rni", "rnp", "rp",
    "rsn", "rsnp", "rujb", "rv", "rvpa", "rwmi", "sajb", "sal", "saps", "sasv", "sbp", "sc", "select", "set",
    "shcm", "si", "sl", "sleep", "sls", "sort", "sp", "spjb", "spps", "spsv", "start", "sujb", "sv", "swmi",
    "tee", "trcm", "type", "wget", "where", "wjb", "write",
];

/// `ENGINE_MODULES`.
pub static ENGINE_MODULES: &[&str] = &[
    "",
    "Microsoft.PowerShell.Core",
    "Microsoft.PowerShell.Diagnostics",
    "Microsoft.PowerShell.Host",
    "Microsoft.PowerShell.Management",
    "Microsoft.PowerShell.Security",
    "Microsoft.PowerShell.Utility",
];

/// `PROGRAM_EXTENSIONS`.
pub static PROGRAM_EXTENSIONS: &[&str] = &[
    ".bat", ".cmd", ".com", ".cpl", ".exe", ".js", ".jse", ".msc", ".ps1", ".py", ".pyw", ".vbe", ".vbs", ".wsf",
    ".wsh",
];

/// `LISTING_ENVIRONMENT_NAMES`.
pub static LISTING_ENVIRONMENT_NAMES: &[&str] = &["pathext", "psmodulepath"];

/// `REQUIRED_OUT_VARIABLE_PARAMETERS`.
pub static REQUIRED_OUT_VARIABLE_PARAMETERS: &[&str] =
    &["errorvariable", "informationvariable", "outvariable", "pipelinevariable", "warningvariable"];

/// `EVERY_PARAMETER_SET`.
pub const EVERY_PARAMETER_SET: &str = "__AllParameterSets";

/// `SIMPLE_IDENTIFIER`: `[a-zA-Z0-9_][a-zA-Z0-9_?]*\Z`, ASCII only, so the bytes engine reads it
/// as the reference does; see [`is_simple_identifier`].
pub static SIMPLE_IDENTIFIER: LazyLock<pyre::Regex> =
    LazyLock::new(|| pyre::Regex::new(br"[a-zA-Z0-9_][a-zA-Z0-9_?]*\Z", pyre::Flags::NONE).unwrap());

/// `SIMPLE_IDENTIFIER.match(name) is not None`.
pub fn is_simple_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    match chars.next() {
        Some(c) if word(c) => chars.all(|c| word(c) || c == '?'),
        _ => false,
    }
}

/// `OBJ_COMMANDS`.
pub static OBJ_COMMANDS: &[&str] = &["new-object"];
/// `WMI_COMMANDS`.
pub static WMI_COMMANDS: &[&str] = &["get-ciminstance", "get-wmiobject"];
/// `TYPE_ARG_COMMANDS`.
pub static TYPE_ARG_COMMANDS: &[&str] = &["new-object", "get-ciminstance", "get-wmiobject"];
/// `GET_MEMBER_ALIASES`.
pub static GET_MEMBER_ALIASES: &[&str] = &["get-member", "gm"];
/// `GET_COMMAND_ALIASES`.
pub static GET_COMMAND_ALIASES: &[&str] = &["get-command", "gcm"];
/// `FOREACH_ALIASES`.
pub static FOREACH_ALIASES: &[&str] = &["%", "foreach", "foreach-object"];

/// `DOTNET_ENCODINGS`, in the order of the reference dict.
pub static DOTNET_ENCODINGS: &[(&str, &str)] = &[
    ("ascii", "ascii"),
    ("bigendianunicode", "utf-16-be"),
    ("default", "ascii"),
    ("unicode", "utf-16-le"),
    ("utf7", "utf-7"),
    ("utf8", "utf-8"),
    ("utf32", "utf-32-le"),
];

/// `DOTNET_ENCODINGS.get(name)`.
pub fn dotnet_encoding(name: &str) -> Option<&'static str> {
    DOTNET_ENCODINGS.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

/// `BUILTIN_VARIABLES`.
pub static BUILTIN_VARIABLES: &[&str] = &["null", "true", "false"];

/// `PS1_AUTOMATIC_VARIABLES`.
pub static PS1_AUTOMATIC_VARIABLES: &[&str] = &[
    "?", "_", "args", "error", "event", "eventargs", "eventsubscriber", "executioncontext", "false", "foreach",
    "home", "host", "input", "lastexitcode", "matches", "myinvocation", "nestedpromptlevel", "null", "ofs",
    "pid", "profile", "psboundparameters", "pscmdlet", "pscommandpath", "psitem", "psscriptroot",
    "psversiontable", "pwd", "sender", "sourceargs", "sourceeventargs", "stacktrace", "switch", "this", "true",
];

/// `EVENT_ACTION_VARIABLES`.
pub static EVENT_ACTION_VARIABLES: &[&str] =
    &["event", "eventargs", "eventsubscriber", "sender", "sourceargs", "sourceeventargs"];

const PS1_KNOWN_VARIABLE_NAMES: &[&str] = &[
    "ConfirmPreference", "ConsoleFileName", "DebugPreference", "Error", "ErrorActionPreference",
    "ExecutionContext", "False", "ForEach", "FormatEnumerationLimit", "HOME", "Host", "InformationPreference",
    "Input", "Matches", "MaximumAliasCount", "MaximumDriveCount", "MaximumErrorCount", "MaximumFunctionCount",
    "MaximumHistoryCount", "MaximumVariableCount", "MyInvocation", "NestedPromptLevel", "Null",
    "OutputEncoding", "PID", "PROFILE", "ProgressPreference", "PSCommandPath", "PSCulture",
    "PSDefaultParameterValues", "PSEdition", "PSEmailServer", "PSHome", "PSScriptRoot",
    "PSSessionApplicationName", "PSSessionConfigurationName", "PSSessionOption", "PSUICulture",
    "PSVersionTable", "PWD", "ShellID", "StackTrace", "This", "True", "VerbosePreference", "WarningPreference",
    "WhatIfPreference",
];

/// `PS1_KNOWN_VARIABLES`.
pub static PS1_KNOWN_VARIABLES: LazyLock<IndexMap<String, String>> =
    LazyLock::new(|| lower_keyed(PS1_KNOWN_VARIABLE_NAMES));

/// `FORMAT_PATTERN`: a format item of .NET composite formatting, or a doubled brace. A bytes
/// pattern over the UTF-8 text: the spans are byte offsets.
pub static FORMAT_PATTERN: LazyLock<pyre::Regex> = LazyLock::new(|| {
    pyre::Regex::new(br"\{\{|\}\}|\{([0-9]+)(?:,(-?[0-9]+))?(?::([^}]+))?\}", pyre::Flags::NONE).unwrap()
});

// ------------------------------------------------------------------------------------------------
// The database
// ------------------------------------------------------------------------------------------------

/// `_EnumTable`.
#[derive(Clone, Debug)]
pub struct EnumTable {
    pub ordinals: IndexMap<String, i128>,
    pub names: IndexMap<i128, String>,
    pub storage: Option<String>,
}

/// Everything the module builds at import from the captured tables.
pub struct Db {
    accelerators: IndexMap<String, String>,
    type_table: IndexMap<String, Json>,
    wmi_types: IndexMap<String, Json>,
    enum_tables: IndexMap<String, EnumTable>,
    command_table: IndexMap<String, Json>,
    /// `_COMMAND_RECORDS` / `_COMMAND_LOOKUP`: lowercased name -> index into `command_table`.
    command_lookup: HashMap<String, usize>,
    type_lookup: HashMap<String, Vec<String>>,
    variable_types: IndexMap<String, String>,
    all_scope_variables: IndexSet<String>,
    type_accelerators: IndexSet<String>,
    canonical_type_names: IndexMap<String, String>,
    wmi_class_names: IndexMap<String, String>,
    known_alias: IndexMap<String, String>,
    known_cmdlets: IndexMap<String, String>,
    known_command_names: IndexSet<String>,
    known_cmdlet_names: IndexSet<String>,
    moduleless_aliases: IndexSet<String>,
    engine_command_names: IndexSet<String>,
    cmdlet_parameters: IndexMap<String, Vec<String>>,
    all_parameter_names: IndexMap<String, String>,
    common_parameters: IndexMap<String, Vec<String>>,
    out_variable_parameters: IndexSet<String>,
    session_variables: IndexSet<String>,
    runtime_variables: IndexSet<String>,
    operators: Json,
}

/// The database, loaded on first use.
pub fn db() -> &'static Db {
    static DB: OnceLock<Db> = OnceLock::new();
    DB.get_or_init(build)
}

fn schema_version(table: &Json) -> Option<i128> {
    int(table.get("schema").and_then(|s| s.get("version")))
}

/// `_engine_enum`.
fn engine_enum(system_enum: &Json, name: &str, members: &[(&str, i64)]) -> Json {
    let mut record_members: Vec<(String, Json)> = Vec::new();
    for (member, record) in items(system_enum.get("members")) {
        if string(record.get("kind")) != Some("method") {
            continue;
        }
        if array(record.get("overloads")).iter().any(|o| truthy(o.get("static"))) {
            continue;
        }
        crate::json::dict_set(&mut record_members, member.clone(), record.clone());
    }
    for (member, _) in members {
        let field = obj(vec![
            ("kind", Json::str("field")),
            ("source", Json::str("reflection")),
            ("type", Json::str(name)),
            ("static", Json::Bool(true)),
            ("readable", Json::Bool(true)),
            ("writable", Json::Bool(false)),
        ]);
        crate::json::dict_set(&mut record_members, member.to_string(), field);
    }
    let ordinal = obj(vec![
        ("kind", Json::str("field")),
        ("source", Json::str("reflection")),
        ("type", Json::str("System.Int32")),
        ("static", Json::Bool(false)),
        ("readable", Json::Bool(true)),
        ("writable", Json::Bool(true)),
    ]);
    crate::json::dict_set(&mut record_members, "value__".to_string(), ordinal);
    obj(vec![
        ("kind", Json::str("enum")),
        ("base", Json::str("System.Enum")),
        ("sealed", Json::Bool(true)),
        ("abstract", Json::Bool(false)),
        (
            "interfaces",
            Json::Array(vec![
                Json::str("System.IComparable"),
                Json::str("System.IConvertible"),
                Json::str("System.IFormattable"),
            ]),
        ),
        (
            "enum_values",
            Json::Object(members.iter().map(|(m, v)| (m.to_string(), Json::str(v.to_string()))).collect()),
        ),
        ("seeded", Json::Bool(false)),
        ("member_order", Json::Null),
        ("constructors", Json::Array(Vec::new())),
        ("members", Json::Object(record_members)),
    ])
}

/// `_require_spelled_parameter_types`.
fn require_spelled_parameter_types(table: &IndexMap<String, Json>) {
    for (name, record) in table {
        for (member, entry) in items(record.get("members")) {
            if string(entry.get("kind")) != Some("method") {
                continue;
            }
            for overload in array(entry.get("overloads")) {
                for parameter in array(overload.get("parameters")) {
                    match string(parameter.get("type")) {
                        Some(s) if !s.is_empty() => {}
                        _ => panic!(
                            "the collected method {}.{} has a parameter whose type is not spelled; the reader and \
                             the collected data are out of step.",
                            name, member
                        ),
                    }
                }
            }
        }
    }
}

/// `_enum_table`.
fn enum_table(record: &Json) -> EnumTable {
    let mut ordinals = IndexMap::new();
    let mut holders: IndexMap<i128, Vec<String>> = IndexMap::new();
    for (member, ordinal) in items(record.get("enum_values")) {
        let text = ordinal.as_str().map(str::to_string).unwrap_or_else(|| ordinal.py_str());
        let value: i128 = pystr::int(&text)
            .ok()
            .and_then(|v| num_traits::ToPrimitive::to_i128(&v))
            .expect("an enum ordinal of the capture is not an integer");
        ordinals.entry(lower(member)).or_insert(value);
        holders.entry(value).or_default().push(member.clone());
    }
    let names = holders
        .into_iter()
        .filter(|(_, members)| members.len() == 1)
        .map(|(ordinal, mut members)| (ordinal, members.remove(0)))
        .collect();
    let storage = record
        .get("members")
        .and_then(|m| m.get("value__"))
        .and_then(|field| string(field.get("type")))
        .map(str::to_string);
    EnumTable { ordinals, names, storage }
}

fn build() -> Db {
    let meta = load(META_XZ);
    let schema = schema_version(&meta);
    if schema != Some(SCHEMA_VERSION as i128) {
        panic!(
            "pwsh metadata schema version {:?} is not the expected {}; the reader and the collected data are out of step.",
            schema, SCHEMA_VERSION
        );
    }
    let mut types = into_object(load(TYPES_XZ));
    let mut commands = into_object(load(COMMANDS_XZ));
    let variables = load(VARIABLES_XZ);
    let wmi = load(WMI_XZ);

    // _ACCELERATORS
    let mut accelerators: IndexMap<String, String> =
        PARSER_TYPE_KEYWORDS.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    for (alias, full) in items(types.iter().find(|(k, _)| k == "accelerators").map(|(_, v)| v)) {
        accelerators.insert(lower(alias), full.as_str().unwrap_or_default().to_string());
    }

    // _TYPE_TABLE = {**_TYPES['types'], **_ENGINE_TYPES}
    let mut type_table: IndexMap<String, Json> = into_object(take(&mut types, "types")).into_iter().collect();
    let engine_types: Vec<(String, Json)> = {
        let system_enum = type_table.get("System.Enum").expect("the capture holds no System.Enum");
        ENGINE_ENUMS.iter().map(|(name, members)| (name.to_string(), engine_enum(system_enum, name, members))).collect()
    };
    for (name, record) in engine_types {
        type_table.insert(name, record);
    }
    require_spelled_parameter_types(&type_table);

    // _ENUM_TABLES
    let enum_tables: IndexMap<String, EnumTable> = type_table
        .iter()
        .filter(|(_, record)| string(record.get("kind")) == Some("enum"))
        .map(|(key, record)| (key.clone(), enum_table(record)))
        .collect();

    // _COMMAND_TABLE
    let raw_commands = into_object(take(&mut commands, "commands"));
    let command_table: IndexMap<String, Json> = raw_commands
        .into_iter()
        .filter(|(name, _)| !MISCOLLECTED_COMMANDS.contains(&lower(name).as_str()))
        .collect();
    let aliases: Vec<(String, Json)> = into_object(take(&mut commands, "aliases"));
    let alias_modules = take(&mut commands, "alias_modules");

    // VARIABLE_TYPES
    let variable_table = items(variables.get("variables"));
    let mut variable_types: IndexMap<String, String> = IndexMap::new();
    for (name, info) in variable_table {
        if let Some(t) = string(info.get("type")) {
            variable_types.insert(lower(name), lower(t));
        }
    }
    variable_types.entry("pscmdlet".to_string()).or_insert("system.management.automation.psscriptcmdlet".to_string());

    // ALL_SCOPE_VARIABLES
    let all_scope_variables: IndexSet<String> = variable_table
        .iter()
        .filter(|(_, info)| string(info.get("options")).unwrap_or("").split(", ").any(|o| o == "AllScope"))
        .map(|(name, _)| lower(name))
        .collect();

    // TYPE_ACCELERATORS
    let type_accelerators: IndexSet<String> = accelerators.keys().map(|a| lower(a)).collect();

    // CANONICAL_TYPE_NAMES
    let mut canonical_type_names: IndexMap<String, String> = IndexMap::new();
    for (alias, full) in &accelerators {
        let display = full.strip_prefix("System.").unwrap_or(full).to_string();
        canonical_type_names.insert(lower(alias), display.clone());
        canonical_type_names.insert(lower(full), display);
    }
    for full in type_table.keys() {
        let display = full.strip_prefix("System.").unwrap_or(full).to_string();
        let full_lower = lower(full);
        canonical_type_names.entry(full_lower.clone()).or_insert(display.clone());
        let bare = full_lower.strip_prefix("system.").unwrap_or(&full_lower).to_string();
        canonical_type_names.entry(bare).or_insert(display);
    }

    // WMI_CLASS_NAMES, and _WMI_TYPES below
    let namespaces = items(wmi.get("namespaces"));
    let mut wmi_class_names: IndexMap<String, String> = IndexMap::new();
    for (_, classes) in namespaces {
        for (cls, _) in items(Some(classes)) {
            wmi_class_names.entry(lower(cls)).or_insert(cls.clone());
            canonical_type_names.entry(lower(cls)).or_insert(cls.clone());
        }
    }
    canonical_type_names
        .entry("management.automation.sessionstateinternal".to_string())
        .or_insert("Management.Automation.SessionStateInternal".to_string());

    // KNOWN_ALIAS
    let mut known_alias: IndexMap<String, String> = IndexMap::new();
    for (name, definition) in &aliases {
        known_alias.insert(lower(name), definition.as_str().unwrap_or_default().to_string());
    }
    for (alias, cmd) in CIM_CMDLET_ALIASES {
        known_alias.entry(alias.to_string()).or_insert(cmd.to_string());
    }

    // KNOWN_CMDLETS
    let mut known_cmdlets: IndexMap<String, String> = IndexMap::new();
    for name in command_table.keys() {
        known_cmdlets.insert(lower(name), name.clone());
    }
    known_cmdlets.entry("convertfrom-base64".into()).or_insert("ConvertFrom-Base64".into());
    known_cmdlets.entry("powershell".into()).or_insert("PowerShell".into());
    for n in known_alias.values() {
        known_cmdlets.entry(lower(n)).or_insert(n.clone());
    }

    let drive_functions: Vec<String> = ('A'..='Z').map(|c| format!("{}:", c)).collect();

    // KNOWN_COMMAND_NAMES
    let mut known_command_names: IndexSet<String> = command_table.keys().cloned().collect();
    known_command_names.extend(CIM_CMDLET_ALIASES.iter().map(|(a, _)| a.to_string()));
    known_command_names.extend(drive_functions.iter().cloned());
    for (name, target) in &aliases {
        if !MISCOLLECTED_COMMANDS.contains(&lower(target.as_str().unwrap_or_default()).as_str()) {
            known_command_names.insert(name.clone());
        }
    }

    // KNOWN_CMDLET_NAMES
    let known_cmdlet_names: IndexSet<String> = command_table
        .iter()
        .filter(|(_, record)| string(record.get("kind")) == Some("Cmdlet"))
        .map(|(name, _)| name.clone())
        .collect();

    // MODULELESS_ALIASES
    let moduleless_aliases: IndexSet<String> = match &alias_modules {
        Json::Object(modules) => modules
            .iter()
            .filter(|(_, module)| !module.truthy())
            .map(|(name, _)| name.clone())
            .collect(),
        _ => MODULELESS_ALIASES_UNTIL_REGENERATED.iter().map(|s| s.to_string()).collect(),
    };

    // ENGINE_COMMAND_NAMES
    let mut engine_command_names: IndexSet<String> = command_table
        .iter()
        .filter(|(_, record)| string(record.get("module")).is_some_and(|m| ENGINE_MODULES.contains(&m)))
        .map(|(name, _)| name.clone())
        .collect();
    engine_command_names.extend(moduleless_aliases.iter().cloned());
    engine_command_names.extend(drive_functions.iter().cloned());

    // CMDLET_PARAMETERS, ALL_PARAMETER_NAMES, COMMON_PARAMETERS
    let mut cmdlet_parameters: IndexMap<String, Vec<String>> = IndexMap::new();
    for (name, record) in &command_table {
        let own = items(record.get("parameters"))
            .iter()
            .filter(|(_, info)| !truthy(info.get("common")))
            .map(|(p, _)| p.clone())
            .collect();
        cmdlet_parameters.insert(lower(name), own);
    }
    let mut all_parameter_names: IndexMap<String, String> = IndexMap::new();
    for params in cmdlet_parameters.values() {
        for p in params {
            all_parameter_names.entry(lower(p)).or_insert(p.clone());
        }
    }
    let mut common_parameters: IndexMap<String, Vec<String>> = IndexMap::new();
    for record in command_table.values() {
        for (param, info) in items(record.get("parameters")) {
            if truthy(info.get("common")) {
                common_parameters
                    .entry(lower(param))
                    .or_insert_with(|| array(info.get("aliases")).iter().filter_map(Json::as_str).map(lower).collect());
            }
        }
    }
    let out_variable_parameters = derive_out_variable_parameters(&common_parameters);

    // _COMMAND_RECORDS
    let mut command_lookup: HashMap<String, usize> = HashMap::new();
    for (index, name) in command_table.keys().enumerate() {
        command_lookup.insert(lower(name), index);
    }

    // SESSION_VARIABLES, RUNTIME_VARIABLES
    let session_variables: IndexSet<String> = variable_table.iter().map(|(name, _)| name.clone()).collect();
    let session_lower: IndexSet<String> = session_variables.iter().map(|n| lower(n)).collect();
    let runtime_variables: IndexSet<String> = PS1_AUTOMATIC_VARIABLES
        .iter()
        .filter(|n| !session_lower.contains(**n) && !EVENT_ACTION_VARIABLES.contains(n))
        .map(|n| n.to_string())
        .collect();

    // _TYPE_LOOKUP
    let mut type_lookup: HashMap<String, Vec<String>> = HashMap::new();
    for full in type_table.keys() {
        let full_lower = lower(full);
        type_lookup.entry(full_lower.clone()).or_default().push(full.clone());
        let bare = lower(full.strip_prefix("System.").unwrap_or(full));
        if bare != full_lower {
            type_lookup.entry(bare).or_default().push(full.clone());
        }
    }

    // _WMI_TYPES
    let mut wmi_types: IndexMap<String, Json> = IndexMap::new();
    for (_, classes) in namespaces {
        for (cls, info) in items(Some(classes)) {
            if wmi_types.contains_key(cls) {
                continue;
            }
            let members: Vec<(String, Json)> = keys_or_items(info.get("properties"))
                .into_iter()
                .map(|p| {
                    (
                        p.to_string(),
                        obj(vec![("kind", Json::str("property")), ("source", Json::str("wmi")), ("type", Json::Null)]),
                    )
                })
                .collect();
            let mut deduplicated: Vec<(String, Json)> = Vec::new();
            for (k, v) in members {
                crate::json::dict_set(&mut deduplicated, k, v);
            }
            wmi_types.insert(
                cls.clone(),
                obj(vec![
                    ("kind", Json::str("wmi")),
                    ("sealed", Json::Bool(false)),
                    ("members", Json::Object(deduplicated)),
                ]),
            );
        }
    }
    for cls in wmi_types.keys() {
        type_lookup.entry(lower(cls)).or_default().push(cls.clone());
    }

    // _OPERATORS
    let operators = load(OPERATORS_XZ);
    let operator_schema = schema_version(&operators);
    if operator_schema != Some(OPERATOR_SCHEMA_VERSION as i128) {
        panic!(
            "pwsh operator grid schema version {:?} is not the expected {}; the reader and the collected data are out of step.",
            operator_schema, OPERATOR_SCHEMA_VERSION
        );
    }

    Db {
        accelerators,
        type_table,
        wmi_types,
        enum_tables,
        command_table,
        command_lookup,
        type_lookup,
        variable_types,
        all_scope_variables,
        type_accelerators,
        canonical_type_names,
        wmi_class_names,
        known_alias,
        known_cmdlets,
        known_command_names,
        known_cmdlet_names,
        moduleless_aliases,
        engine_command_names,
        cmdlet_parameters,
        all_parameter_names,
        common_parameters,
        out_variable_parameters,
        session_variables,
        runtime_variables,
        operators,
    }
}

/// `_derive_out_variable_parameters`.
fn derive_out_variable_parameters(common: &IndexMap<String, Vec<String>>) -> IndexSet<String> {
    let mut names: IndexSet<String> = IndexSet::new();
    for (parameter, aliases) in common {
        if parameter.ends_with("variable") {
            names.insert(parameter.clone());
            names.extend(aliases.iter().cloned());
        }
    }
    let mut missing: Vec<&str> =
        REQUIRED_OUT_VARIABLE_PARAMETERS.iter().copied().filter(|n| !names.contains(*n)).collect();
    if !missing.is_empty() {
        missing.sort();
        panic!(
            "the collected common parameters no longer surface the out-variable parameters {:?}; every view built on \
             them would silently stop treating those parameters as naming a variable, so the data and this module \
             are out of step.",
            missing
        );
    }
    names
}

macro_rules! db_table {
    ($(#[$doc:meta])* $name:ident: $ty:ty = $field:ident) => {
        $(#[$doc])*
        pub static $name: LazyLock<&'static $ty> = LazyLock::new(|| &db().$field);
    };
}

db_table!(
    /// `VARIABLE_TYPES`: lowercased variable name -> lowercased type name.
    VARIABLE_TYPES: IndexMap<String, String> = variable_types
);
db_table!(
    /// `ALL_SCOPE_VARIABLES`.
    ALL_SCOPE_VARIABLES: IndexSet<String> = all_scope_variables
);
db_table!(
    /// `TYPE_ACCELERATORS`.
    TYPE_ACCELERATORS: IndexSet<String> = type_accelerators
);
db_table!(
    /// `CANONICAL_TYPE_NAMES`.
    CANONICAL_TYPE_NAMES: IndexMap<String, String> = canonical_type_names
);
db_table!(
    /// `WMI_CLASS_NAMES`.
    WMI_CLASS_NAMES: IndexMap<String, String> = wmi_class_names
);
db_table!(
    /// `KNOWN_ALIAS`: lowercased alias -> definition.
    KNOWN_ALIAS: IndexMap<String, String> = known_alias
);
db_table!(
    /// `KNOWN_CMDLETS`: lowercased name -> name.
    KNOWN_CMDLETS: IndexMap<String, String> = known_cmdlets
);
db_table!(
    /// `KNOWN_COMMAND_NAMES`.
    KNOWN_COMMAND_NAMES: IndexSet<String> = known_command_names
);
db_table!(
    /// `KNOWN_CMDLET_NAMES`.
    KNOWN_CMDLET_NAMES: IndexSet<String> = known_cmdlet_names
);
db_table!(
    /// `MODULELESS_ALIASES`.
    MODULELESS_ALIASES: IndexSet<String> = moduleless_aliases
);
db_table!(
    /// `ENGINE_COMMAND_NAMES`.
    ENGINE_COMMAND_NAMES: IndexSet<String> = engine_command_names
);
db_table!(
    /// `CMDLET_PARAMETERS`: lowercased command -> its parameters that are not common.
    CMDLET_PARAMETERS: IndexMap<String, Vec<String>> = cmdlet_parameters
);
db_table!(
    /// `ALL_PARAMETER_NAMES`.
    ALL_PARAMETER_NAMES: IndexMap<String, String> = all_parameter_names
);
db_table!(
    /// `COMMON_PARAMETERS`: lowercased name -> lowercased aliases.
    COMMON_PARAMETERS: IndexMap<String, Vec<String>> = common_parameters
);
db_table!(
    /// `OUT_VARIABLE_PARAMETERS`.
    OUT_VARIABLE_PARAMETERS: IndexSet<String> = out_variable_parameters
);
db_table!(
    /// `SESSION_VARIABLES`, as the collected table spells them.
    SESSION_VARIABLES: IndexSet<String> = session_variables
);
db_table!(
    /// `RUNTIME_VARIABLES`.
    RUNTIME_VARIABLES: IndexSet<String> = runtime_variables
);

impl Db {
    fn command_record(&self, command: &str) -> Option<&Json> {
        self.command_lookup.get(&lower(command)).and_then(|&i| self.command_table.get_index(i)).map(|(_, r)| r)
    }

    /// `_type_record`.
    fn type_record(&self, key: &str) -> Option<&Json> {
        self.type_table.get(key).or_else(|| self.wmi_types.get(key))
    }
}

// ------------------------------------------------------------------------------------------------
// Commands
// ------------------------------------------------------------------------------------------------

/// A memo of per-command answers. Only commands the surface carries are remembered (each at most
/// once, so the leak is bounded); an unknown command answers the empty value.
struct Memo<T: 'static> {
    map: Mutex<Option<HashMap<String, &'static T>>>,
}

impl<T: 'static + Send + Sync> Memo<T> {
    const fn new() -> Memo<T> {
        Memo { map: Mutex::new(None) }
    }

    fn get(&'static self, key: &str, build: impl FnOnce() -> T) -> &'static T {
        if let Some(found) = self.map.lock().unwrap().as_ref().and_then(|m| m.get(key)) {
            return found;
        }
        let value = build();
        let mut guard = self.map.lock().unwrap();
        guard.get_or_insert_with(HashMap::new).entry(key.to_string()).or_insert_with(|| Box::leak(Box::new(value)))
    }
}

fn empty_set() -> &'static IndexSet<String> {
    static EMPTY: LazyLock<IndexSet<String>> = LazyLock::new(IndexSet::new);
    &EMPTY
}

fn parameters_of(command: &str) -> Option<&'static [(String, Json)]> {
    db().command_record(command).map(|record| items(record.get("parameters")))
}

/// `value_parameters`: the lowercased parameter names and aliases of *command* that take a value.
pub fn value_parameters(command: &str) -> &'static IndexSet<String> {
    static MEMO: Memo<IndexSet<String>> = Memo::new();
    let command = lower(command);
    let Some(parameters) = parameters_of(&command) else {
        return empty_set();
    };
    MEMO.get(&command, || {
        let mut names = IndexSet::new();
        for (parameter, info) in parameters {
            if truthy(info.get("switch")) {
                continue;
            }
            names.insert(lower(parameter));
            names.extend(array(info.get("aliases")).iter().filter_map(Json::as_str).map(lower));
        }
        names
    })
}

/// `takes_an_item_path`.
pub fn takes_an_item_path(command: &str) -> bool {
    db().command_record(command).is_some_and(|record| record.get("parameters").and_then(|p| p.get("LiteralPath")).is_some())
}

type Pools = (Vec<(String, String)>, Vec<(String, String)>);

/// `_abbreviation_pools`.
fn abbreviation_pools(command: &str) -> Option<&'static Pools> {
    static MEMO: Memo<Pools> = Memo::new();
    let command = lower(command);
    let parameters = parameters_of(&command)?;
    Some(MEMO.get(&command, || {
        let mut own = Vec::new();
        let mut common = Vec::new();
        for (parameter, info) in parameters {
            let pool: &mut Vec<(String, String)> = if truthy(info.get("common")) { &mut common } else { &mut own };
            pool.push((lower(parameter), parameter.clone()));
            for alias in array(info.get("aliases")).iter().filter_map(Json::as_str) {
                pool.push((lower(alias), parameter.clone()));
            }
        }
        (own, common)
    }))
}

/// `abbreviated_parameter`: the full parameter name *written* binds on *command*.
pub fn abbreviated_parameter(command: &str, written: &str) -> Option<String> {
    let (own, common) = abbreviation_pools(command)?;
    let written = parameter_name(written);
    if written.is_empty() {
        return None;
    }
    for pool in [own, common] {
        for (spelling, parameter) in pool {
            if *spelling == written {
                return Some(parameter.clone());
            }
        }
    }
    let prefixed = |pool: &Vec<(String, String)>| -> IndexSet<String> {
        pool.iter().filter(|(s, _)| s.starts_with(written.as_str())).map(|(_, p)| p.clone()).collect()
    };
    let own_prefixed = prefixed(own);
    if own_prefixed.len() == 1 {
        return own_prefixed.into_iter().next();
    }
    if !own_prefixed.is_empty() {
        return None;
    }
    let common_prefixed = prefixed(common);
    if common_prefixed.len() == 1 {
        return common_prefixed.into_iter().next();
    }
    None
}

fn is_scriptblock_parameter(info: &Json) -> bool {
    string(info.get("type")).unwrap_or("").trim_end_matches(['[', ']']) == "System.Management.Automation.ScriptBlock"
}

/// `scriptblock_parameters`.
pub fn scriptblock_parameters(command: &str) -> &'static IndexSet<String> {
    static MEMO: Memo<IndexSet<String>> = Memo::new();
    let command = lower(command);
    let Some(parameters) = parameters_of(&command) else {
        return empty_set();
    };
    MEMO.get(&command, || {
        let mut names = IndexSet::new();
        for (parameter, info) in parameters {
            if !is_scriptblock_parameter(info) {
                continue;
            }
            names.insert(lower(parameter));
            names.extend(array(info.get("aliases")).iter().filter_map(Json::as_str).map(lower));
        }
        names
    })
}

/// `parameter_sets`: lowercased parameter name or alias -> the sets it belongs to.
pub fn parameter_sets(command: &str) -> &'static IndexMap<String, IndexSet<String>> {
    static MEMO: Memo<IndexMap<String, IndexSet<String>>> = Memo::new();
    static EMPTY: LazyLock<IndexMap<String, IndexSet<String>>> = LazyLock::new(IndexMap::new);
    let command = lower(command);
    let Some(parameters) = parameters_of(&command) else {
        return &EMPTY;
    };
    MEMO.get(&command, || {
        let mut table = IndexMap::new();
        for (parameter, info) in parameters {
            let names: IndexSet<String> =
                array(info.get("sets")).iter().filter_map(|s| string(s.get("set"))).map(str::to_string).collect();
            table.insert(lower(parameter), names.clone());
            for alias in array(info.get("aliases")).iter().filter_map(Json::as_str) {
                table.insert(lower(alias), names.clone());
            }
        }
        table
    })
}

/// `positional_scriptblock_sets`.
pub fn positional_scriptblock_sets(command: &str) -> &'static IndexSet<String> {
    static MEMO: Memo<IndexSet<String>> = Memo::new();
    let command = lower(command);
    let Some(parameters) = parameters_of(&command) else {
        return empty_set();
    };
    MEMO.get(&command, || {
        let mut names = IndexSet::new();
        for (_, info) in parameters {
            if !is_scriptblock_parameter(info) {
                continue;
            }
            for set in array(info.get("sets")) {
                if int(set.get("position")) == Some(0) {
                    if let Some(name) = string(set.get("set")) {
                        names.insert(name.to_string());
                    }
                }
            }
        }
        names
    })
}

/// `binds_strictly`.
pub fn binds_strictly(command: &str) -> bool {
    let Some(record) = db().command_record(command) else {
        return false;
    };
    if string(record.get("kind")) == Some("Cmdlet") {
        return true;
    }
    items(record.get("parameters")).iter().any(|(_, info)| truthy(info.get("common")))
}

/// `Ps1ParameterSetLayout`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterSetLayout {
    pub parameters: IndexSet<String>,
    pub positions: Vec<String>,
    pub remaining: IndexSet<String>,
    pub mandatory: IndexSet<String>,
    pub piped: IndexSet<String>,
}

/// `parameter_set_layouts`.
pub fn parameter_set_layouts(command: &str) -> &'static [ParameterSetLayout] {
    static MEMO: Memo<Vec<ParameterSetLayout>> = Memo::new();
    let command = lower(command);
    let Some(parameters) = parameters_of(&command) else {
        return &[];
    };
    MEMO.get(&command, || {
        if parameters.is_empty() {
            return Vec::new();
        }
        let mut names: Vec<String> = parameters
            .iter()
            .flat_map(|(_, info)| array(info.get("sets")).iter().filter_map(|s| string(s.get("set"))))
            .filter(|s| *s != EVERY_PARAMETER_SET)
            .map(str::to_string)
            .collect::<IndexSet<String>>()
            .into_iter()
            .collect();
        names.sort_by(|a, b| pystr::compare(a, b));
        if names.is_empty() {
            names.push(EVERY_PARAMETER_SET.to_string());
        }
        let mut layouts = Vec::new();
        for name in &names {
            let mut members = IndexSet::new();
            let mut positions: Vec<(i128, String)> = Vec::new();
            let mut remaining = IndexSet::new();
            let mut mandatory = IndexSet::new();
            let mut piped = IndexSet::new();
            for (parameter, info) in parameters {
                for set in array(info.get("sets")) {
                    let set_name = string(set.get("set")).unwrap_or("");
                    if set_name != name && set_name != EVERY_PARAMETER_SET {
                        continue;
                    }
                    members.insert(parameter.clone());
                    let position = int(set.get("position")).unwrap_or(-1);
                    if position >= 0 {
                        positions.push((position, parameter.clone()));
                    }
                    if truthy(set.get("remaining")) {
                        remaining.insert(parameter.clone());
                    }
                    if truthy(set.get("mandatory")) {
                        mandatory.insert(parameter.clone());
                    }
                    if truthy(set.get("pipeline")) || truthy(set.get("pipeline_by_name")) {
                        piped.insert(parameter.clone());
                    }
                }
            }
            positions.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| pystr::compare(&a.1, &b.1)));
            layouts.push(ParameterSetLayout {
                parameters: members,
                positions: positions.into_iter().map(|(_, p)| p).collect(),
                remaining,
                mandatory,
                piped,
            });
        }
        layouts
    })
}

/// `takes_a_path_first`.
pub fn takes_a_path_first(command: &str) -> bool {
    parameter_set_layouts(command).iter().any(|layout| layout.positions.first().map(String::as_str) == Some("Path"))
}

/// `command`: the collected record for a command, matched case-insensitively.
pub fn command(name: &str) -> Option<&'static Json> {
    db().command_record(name)
}

/// `module_qualified_command`.
pub fn module_qualified_command(name: &str) -> Option<String> {
    let (module, bare) = name.rsplit_once('\\')?;
    if module.is_empty() {
        return None;
    }
    let record = db().command_record(bare)?;
    let recorded = string(record.get("module")).unwrap_or("");
    if recorded.is_empty() || lower(recorded) != lower(module) {
        return None;
    }
    Some(bare.to_string())
}

/// `command_output_types`.
pub fn command_output_types(name: &str) -> Option<IndexSet<String>> {
    let record = db().command_record(name)?;
    if !truthy(record.get("output_type_declared")) {
        return None;
    }
    Some(array(record.get("output_types")).iter().filter_map(Json::as_str).map(lower).collect())
}

// ------------------------------------------------------------------------------------------------
// Types
// ------------------------------------------------------------------------------------------------

/// What a query about a type accepts: `str | Ps1TypeName`.
pub trait TypeArg {
    /// `resolve_type(self)`.
    fn resolve(&self) -> Option<TypeName>;
}

impl TypeArg for str {
    fn resolve(&self) -> Option<TypeName> {
        resolve_spelling(self)
    }
}

impl TypeArg for String {
    fn resolve(&self) -> Option<TypeName> {
        resolve_spelling(self)
    }
}

impl TypeArg for TypeName {
    fn resolve(&self) -> Option<TypeName> {
        canonical_type_name(self)
    }
}

impl<T: TypeArg + ?Sized> TypeArg for &T {
    fn resolve(&self) -> Option<TypeName> {
        (**self).resolve()
    }
}

/// `_REMEMBERED_SPELLING_LENGTH`.
const REMEMBERED_SPELLING_LENGTH: usize = 0x400;

fn resolve_spelling(name: &str) -> Option<TypeName> {
    thread_local! {
        static MEMO: RefCell<HashMap<String, Option<TypeName>>> = RefCell::new(HashMap::new());
    }
    let compute = || parse_type_name(name).and_then(|parsed| canonical_type_name(&parsed));
    if pystr::len(name) > REMEMBERED_SPELLING_LENGTH {
        return compute();
    }
    if let Some(found) = MEMO.with(|m| m.borrow().get(name).cloned()) {
        return found;
    }
    let result = compute();
    MEMO.with(|m| {
        let mut m = m.borrow_mut();
        if m.len() >= 0x1000 {
            m.clear();
        }
        m.insert(name.to_string(), result.clone());
    });
    result
}

/// `resolve_type`: the one canonical [`TypeName`] a spelling or a parsed name denotes, or `None`.
pub fn resolve_type<T: TypeArg + ?Sized>(name: &T) -> Option<TypeName> {
    name.resolve()
}

/// `canonical_type`: an alias for [`resolve_type`].
pub fn canonical_type<T: TypeArg + ?Sized>(name: &T) -> Option<TypeName> {
    name.resolve()
}

/// `is_type`: whether two spellings name one type.
pub fn is_type<A: TypeArg + ?Sized, B: TypeArg + ?Sized>(name: &A, target: &B) -> bool {
    match name.resolve() {
        Some(resolved) => Some(resolved) == target.resolve(),
        None => false,
    }
}

/// `named_type`: [`resolve_type`] of a name a module writes; panics where the reference raises.
pub fn named_type(name: &str) -> TypeName {
    resolve_type(name).unwrap_or_else(|| panic!("the collected type table does not resolve {}", name))
}

/// `_canonical_type_name`.
fn canonical_type_name(parsed: &TypeName) -> Option<TypeName> {
    let db = db();
    let definition = lower(&parsed.definition());
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(accel) = db.accelerators.get(&definition) {
        candidates.push(accel);
    }
    if let Some(keys) = db.type_lookup.get(&definition) {
        candidates.extend(keys.iter().map(String::as_str));
    }
    for candidate in candidates {
        if !db.type_table.contains_key(candidate) && !db.wmi_types.contains_key(candidate) {
            continue;
        }
        let mut arguments = Vec::new();
        for argument in &parsed.arguments {
            arguments.push(canonical_type_name(argument)?);
        }
        let (mut base, mut arity) = match candidate.split_once('`') {
            Some((b, a)) => (b, a),
            None => (candidate, ""),
        };
        if arity.is_empty() || !arity.chars().all(|c| pystr::is_digit(c)) {
            base = candidate;
            arity = "";
        }
        return Some(TypeName {
            name: base.to_string(),
            arity: if arity.is_empty() { 0 } else { arity.parse().ok()? },
            arguments,
            ranks: parsed.ranks.clone(),
            pointers: parsed.pointers,
            byref: parsed.byref,
            assembly: None,
        });
    }
    None
}

/// `required_type_key`: the generic definition of a hand-kept table's type; panics where the
/// reference raises.
pub fn required_type_key(name: &str) -> TypeName {
    match resolve_type(name) {
        Some(resolved) => resolved.generic_definition(),
        None => panic!(
            "a PowerShell analysis table names {:?}, which the collected metadata does not resolve to a type; the \
             data and the table are out of step.",
            name
        ),
    }
}

/// `required_type_keys`.
pub fn required_type_keys(names: &[&str]) -> IndexSet<TypeName> {
    names.iter().map(|name| required_type_key(name)).collect()
}

/// `required_member_keys`.
pub fn required_member_keys(entries: &[(&str, &str)]) -> IndexSet<(TypeName, String)> {
    entries.iter().map(|(type_name, member)| (required_type_key(type_name), lower(member))).collect()
}

/// `_ARRAY_SURFACE`.
const ARRAY_SURFACE: &str = "System.Array";

/// `_member_surface`.
fn member_surface<T: TypeArg + ?Sized>(name: &T) -> Option<String> {
    let resolved = name.resolve()?;
    if !resolved.ranks.is_empty() {
        return Some(ARRAY_SURFACE.to_string());
    }
    Some(resolved.definition())
}

fn surface_record<T: TypeArg + ?Sized>(name: &T) -> Option<&'static Json> {
    let key = member_surface(name)?;
    db().type_record(&key)
}

/// `type_members`: the full member table of a type, or `None` when it is not collected.
pub fn type_members<T: TypeArg + ?Sized>(name: &T) -> Option<&'static [(String, Json)]> {
    surface_record(name).map(|record| items(record.get("members")))
}

/// `collected_type_names`: the .NET type capture's names, sorted.
pub fn collected_type_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = db().type_table.keys().map(String::as_str).collect();
    names.sort_by(|a, b| pystr::compare(a, b));
    names
}

/// `member_order`.
pub fn member_order<T: TypeArg + ?Sized>(name: &T) -> Option<Vec<&'static str>> {
    let record = surface_record(name)?;
    match record.get("member_order") {
        Some(Json::Array(order)) => Some(order.iter().filter_map(Json::as_str).collect()),
        _ => None,
    }
}

/// `type_is_sealed`.
pub fn type_is_sealed<T: TypeArg + ?Sized>(name: &T) -> bool {
    let Some(resolved) = name.resolve() else {
        return false;
    };
    if !resolved.ranks.is_empty() {
        return true;
    }
    db().type_record(&resolved.definition()).is_some_and(|record| truthy(record.get("sealed")))
}

/// `type_is_value_type`.
pub fn type_is_value_type<T: TypeArg + ?Sized>(name: &T) -> bool {
    let Some(resolved) = name.resolve() else {
        return false;
    };
    if !resolved.ranks.is_empty() {
        return false;
    }
    db().type_record(&resolved.definition())
        .is_some_and(|record| matches!(string(record.get("kind")), Some("struct" | "enum")))
}

/// `is_enumerable`.
pub fn is_enumerable<T: TypeArg + ?Sized>(name: &T) -> Option<bool> {
    let resolved = name.resolve()?;
    if !resolved.ranks.is_empty() {
        return Some(true);
    }
    let definition = resolved.definition();
    if definition == "System.String" {
        return Some(false);
    }
    let record = db().type_record(&definition)?;
    Some(array(record.get("interfaces")).iter().any(|i| i.as_str() == Some("System.Collections.IEnumerable")))
}

/// `MemberLookup`: the two outcomes of [`member_record`] that are no record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemberLookup {
    Uncollected,
    Absent,
}

impl MemberLookup {
    pub fn value(self) -> &'static str {
        match self {
            MemberLookup::Uncollected => "uncollected",
            MemberLookup::Absent => "absent",
        }
    }
}

/// `_ENGINE_MEMBERS`.
static ENGINE_MEMBERS: LazyLock<Vec<(String, Json)>> = LazyLock::new(|| {
    let record = |t: &str| obj(vec![("kind", Json::str("property")), ("source", Json::str("engine")), ("type", Json::str(t))]);
    vec![
        ("count".to_string(), record("System.Int32")),
        ("pstypenames".to_string(), record("System.String[]")),
        ("psobject".to_string(), record("System.Management.Automation.PSObject")),
    ]
});

/// `engine_member`.
pub fn engine_member(member: &str) -> Option<&'static Json> {
    let key = lower(member);
    ENGINE_MEMBERS.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

/// `type_names`: the `PSTypeNames` chain of a type, or `None`.
pub fn type_names<T: TypeArg + ?Sized>(name: &T) -> Option<Vec<String>> {
    let resolved = name.resolve()?;
    if resolved.is_array() {
        return None;
    }
    let db = db();
    let mut names = Vec::new();
    let mut current = Some(resolved.definition());
    while let Some(key) = current {
        let record = db.type_record(&key)?;
        names.push(key);
        current = string(record.get("base")).map(str::to_string);
    }
    Some(names)
}

/// `_unmodelled_for_type_test`.
fn unmodelled_for_type_test(kind: &TypeName) -> bool {
    kind.arity != 0 || !kind.arguments.is_empty() || kind.pointers != 0 || kind.byref
}

/// `_array_is_assignable_to`.
fn array_is_assignable_to(target: &TypeName) -> Option<bool> {
    if target.is_array() {
        return None;
    }
    let definition = target.definition();
    if definition == "System.Array" || definition == "System.Object" {
        return Some(true);
    }
    let db = db();
    let record = db.type_record(&definition)?;
    if string(record.get("kind")) == Some("interface") {
        let array_interfaces =
            db.type_record("System.Array").map(|r| array(r.get("interfaces"))).unwrap_or(&[]);
        return if array_interfaces.iter().any(|i| i.as_str() == Some(definition.as_str())) { Some(true) } else { None };
    }
    Some(false)
}

/// `is_assignable_to`: `value_type -is target_type`, `None` where the model does not settle it.
pub fn is_assignable_to<A: TypeArg + ?Sized, B: TypeArg + ?Sized>(value_type: &A, target_type: &B) -> Option<bool> {
    let value = value_type.resolve()?;
    let target = target_type.resolve()?;
    if unmodelled_for_type_test(&value) || unmodelled_for_type_test(&target) {
        return None;
    }
    if value.is_array() {
        return if value == target { Some(true) } else { array_is_assignable_to(&target) };
    }
    if target.is_array() {
        return Some(false);
    }
    let chain = type_names(&value)?;
    let definition = target.definition();
    if chain.contains(&definition) {
        return Some(true);
    }
    let record = db().type_record(&value.definition())?;
    Some(array(record.get("interfaces")).iter().any(|i| i.as_str() == Some(definition.as_str())))
}

/// `member_record`: the record of one member, matched case-insensitively, the adapter's own
/// members after the collected ones.
pub fn member_record<T: TypeArg + ?Sized>(name: &T, member: &str) -> Result<&'static Json, MemberLookup> {
    let members = type_members(name).ok_or(MemberLookup::Uncollected)?;
    let key = lower(member);
    for (stored, record) in members {
        if lower(stored) == key {
            return Ok(record);
        }
    }
    engine_member(member).ok_or(MemberLookup::Absent)
}

static ENUM_VIEW_RECORD: LazyLock<Json> =
    LazyLock::new(|| obj(vec![("kind", Json::str("property")), ("source", Json::str("enum"))]));

/// `view_members`: what `Get-Member` reports without `-Force`, as (name, record) pairs.
pub fn view_members<T: TypeArg + ?Sized>(name: &T) -> Option<Vec<(&'static str, &'static Json)>> {
    let record = surface_record(name)?;
    if string(record.get("kind")) == Some("enum") {
        let record_ref: &'static Json = &ENUM_VIEW_RECORD;
        return Some(items(record.get("enum_values")).iter().map(|(value, _)| (value.as_str(), record_ref)).collect());
    }
    Some(
        items(record.get("members"))
            .iter()
            .filter(|(_, member)| {
                matches!(string(member.get("source")), Some("reflection" | "wmi"))
                    && string(member.get("kind")).is_some_and(|k| VIEW_MEMBER_KINDS.contains(&k))
            })
            .map(|(name, member)| (name.as_str(), member))
            .collect(),
    )
}

/// `member_names`: the names [`view_members`] reports, sorted.
pub fn member_names<T: TypeArg + ?Sized>(name: &T) -> Option<Vec<&'static str>> {
    let mut names: Vec<&'static str> = view_members(name)?.into_iter().map(|(n, _)| n).collect();
    names.sort_by(|a, b| pystr::compare(a, b));
    Some(names)
}

/// `Ps1MemberView`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemberView {
    Instance,
    Static,
    Methods,
    Properties,
    Method,
    Property,
}

impl MemberView {
    pub fn value(self) -> &'static str {
        match self {
            MemberView::Instance => "instance",
            MemberView::Static => "static",
            MemberView::Methods => "methods",
            MemberView::Properties => "properties",
            MemberView::Method => "method",
            MemberView::Property => "property",
        }
    }
}

/// `_member_is_static`: whether the member has an instance form and whether it has a static one.
fn member_is_static(member: &Json) -> (bool, bool) {
    if string(member.get("kind")) == Some("method") {
        let flags: Vec<bool> = array(member.get("overloads")).iter().map(|o| truthy(o.get("static"))).collect();
        return (flags.contains(&false), flags.contains(&true));
    }
    let static_ = truthy(member.get("static"));
    (!static_, static_)
}

/// `member_listing`: the member names 5.1 lists for a value of the type in *view*.
pub fn member_listing<T: TypeArg + ?Sized>(name: &T, view: MemberView) -> Option<IndexSet<String>> {
    use MemberView::*;
    let key = member_surface(name)?;
    let db = db();
    if db.wmi_types.contains_key(&key) {
        return None;
    }
    let record = db.type_record(&key)?;
    if string(record.get("kind")) == Some("enum") {
        return None;
    }
    let mut names = IndexSet::new();
    if view == Static {
        if truthy(record.get("constructors")) {
            names.insert("new".to_string());
        }
        let mut cursor = Some(record);
        while let Some(current) = cursor {
            for (member_name, member) in items(current.get("members")) {
                if string(member.get("source")) == Some("reflection") && member_is_static(member).1 {
                    names.insert(member_name.clone());
                }
            }
            cursor = match string(current.get("base")) {
                Some(base) if !base.is_empty() => member_surface(base).and_then(|s| db.type_record(&s)),
                _ => None,
            };
        }
        return Some(names);
    }
    for (member_name, member) in items(record.get("members")) {
        let kind = string(member.get("kind")).unwrap_or("");
        let source = string(member.get("source")).unwrap_or("");
        if source == "ets" {
            let views: &[MemberView] = if kind.ends_with("method") { &[Instance, Methods] } else { &[Instance, Properties] };
            if views.contains(&view) {
                names.insert(member_name.clone());
            }
            continue;
        }
        if source != "reflection" || !VIEW_MEMBER_KINDS.contains(&kind) {
            continue;
        }
        if !member_is_static(member).0 {
            continue;
        }
        let method = kind == "method";
        let views: &[MemberView] = if method { &[Instance, Methods, Method] } else { &[Instance, Properties, Property] };
        if views.contains(&view) {
            names.insert(member_name.clone());
        }
        if view == Methods && !method {
            if truthy(member.get("readable")) {
                names.insert(format!("get_{}", member_name));
            }
            if truthy(member.get("writable")) {
                names.insert(format!("set_{}", member_name));
            }
        }
    }
    Some(names)
}

/// `_enum_of`.
fn enum_of<T: TypeArg + ?Sized>(name: &T) -> Option<&'static EnumTable> {
    let key = member_surface(name)?;
    db().enum_tables.get(&key)
}

/// `is_enum`.
pub fn is_enum<T: TypeArg + ?Sized>(name: &T) -> bool {
    enum_of(name).is_some()
}

/// `enum_ordinal`.
pub fn enum_ordinal<T: TypeArg + ?Sized>(name: &T, member: &str) -> Option<i128> {
    enum_of(name)?.ordinals.get(&lower(member)).copied()
}

/// `enum_name`. (The reference refuses a `bool`; a Rust caller cannot pass one.)
pub fn enum_name<T: TypeArg + ?Sized>(name: &T, ordinal: i128) -> Option<&'static str> {
    enum_of(name)?.names.get(&ordinal).map(String::as_str)
}

/// `enum_storage`.
pub fn enum_storage<T: TypeArg + ?Sized>(name: &T) -> Option<&'static str> {
    enum_of(name)?.storage.as_deref()
}

/// `canonical_member`: the casing the metadata records for a member.
pub fn canonical_member<T: TypeArg + ?Sized>(name: &T, member: &str) -> Option<&'static str> {
    let members = view_members(name)?;
    let key = lower(member);
    members.into_iter().map(|(stored, _)| stored).find(|stored| lower(stored) == key)
}

/// `resolve_member_type`: the type a property of a type holds.
pub fn resolve_member_type<T: TypeArg + ?Sized>(name: &T, member: &str) -> Option<TypeName> {
    let record = member_record(name, member).ok()?;
    if string(record.get("kind")) != Some("property") {
        return None;
    }
    match string(record.get("type")) {
        Some(declared) if !declared.is_empty() => resolve_type(declared),
        _ => None,
    }
}

/// `_overloads`.
fn overloads<T: TypeArg + ?Sized>(name: &T, member: &str, static_: bool) -> Vec<&'static Json> {
    let Some(members) = type_members(name) else {
        return Vec::new();
    };
    let key = lower(member);
    for (stored, record) in members {
        if lower(stored) != key {
            continue;
        }
        if string(record.get("kind")) != Some("method") {
            continue;
        }
        return array(record.get("overloads")).iter().filter(|o| truthy(o.get("static")) == static_).collect();
    }
    Vec::new()
}

/// `static_overloads`.
pub fn static_overloads<T: TypeArg + ?Sized>(name: &T, member: &str) -> Vec<&'static Json> {
    overloads(name, member, true)
}

/// `instance_overloads`.
pub fn instance_overloads<T: TypeArg + ?Sized>(name: &T, member: &str) -> Vec<&'static Json> {
    overloads(name, member, false)
}

/// `_required_reflection_method_keys`.
fn required_reflection_method_keys(entries: &[(&str, &str)]) -> IndexSet<(TypeName, String)> {
    let keys = required_member_keys(entries);
    for (type_key, member) in &keys {
        let ok = match member_record(type_key, member) {
            Ok(record) => string(record.get("kind")) == Some("method") && string(record.get("source")) == Some("reflection"),
            Err(_) => false,
        };
        if !ok {
            panic!(
                "a curated method table names {}.{}, which the collected metadata does not carry as a reflection \
                 method; the data and the table are out of step.",
                type_key, member
            );
        }
    }
    keys
}

/// `CONCRETE_GENERIC_METHODS`.
pub static CONCRETE_GENERIC_METHODS: LazyLock<IndexSet<(TypeName, String)>> = LazyLock::new(|| {
    required_reflection_method_keys(&[
        ("runtime.interopservices.marshal", "destroystructure"),
        ("runtime.interopservices.marshal", "offsetof"),
        ("runtime.interopservices.marshal", "sizeof"),
    ])
});

// ------------------------------------------------------------------------------------------------
// Operators
// ------------------------------------------------------------------------------------------------

/// `OperatorOutcome`: everything one grid cell was observed to produce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorOutcome {
    /// A set in the reference; here in the order of the capture.
    pub types: Vec<TypeName>,
    pub may_throw: bool,
    pub may_be_null: bool,
}

impl OperatorOutcome {
    /// `single_type`.
    pub fn single_type(&self) -> Option<&TypeName> {
        if self.may_throw || self.may_be_null || self.types.len() != 1 {
            return None;
        }
        self.types.first()
    }

    /// `always_throws`.
    pub fn always_throws(&self) -> bool {
        self.may_throw && !self.may_be_null && self.types.is_empty()
    }
}

/// `_outcome`.
fn outcome(recorded: &Json) -> Option<OperatorOutcome> {
    let entries = recorded.as_array()?;
    let mut types: Vec<TypeName> = Vec::new();
    let mut may_throw = false;
    let mut may_be_null = false;
    for entry in entries {
        let entry = entry.as_str().unwrap_or("");
        if entry == "throw" {
            may_throw = true;
            continue;
        }
        if entry == "null" {
            may_be_null = true;
            continue;
        }
        let resolved = resolve_type(entry)?;
        if !types.contains(&resolved) {
            types.push(resolved);
        }
    }
    Some(OperatorOutcome { types, may_throw, may_be_null })
}

struct Grid {
    outcomes: Vec<Option<OperatorOutcome>>,
    operand_axis: HashMap<String, usize>,
    target_axis: HashMap<String, usize>,
    conversions: HashMap<String, Vec<usize>>,
    witnesses: IndexMap<String, Vec<String>>,
    binary_operators: IndexSet<String>,
}

/// `_grid_key`.
fn grid_key<T: TypeArg + ?Sized>(name: &T) -> Option<String> {
    name.resolve().map(|resolved| resolved.to_string())
}

fn axis_index(names: &[Json], what: &str) -> HashMap<String, usize> {
    let mut index = HashMap::new();
    for (position, name) in names.iter().enumerate() {
        let name = name.as_str().unwrap_or("");
        let key = grid_key(name).unwrap_or_else(|| panic!("the {} axis names something that is not a type: {}", what, name));
        index.insert(key, position);
    }
    index
}

fn row(value: &Json) -> Vec<usize> {
    array(Some(value)).iter().map(|c| int(Some(c)).unwrap_or(-1) as usize).collect()
}

fn grid() -> &'static Grid {
    static GRID: OnceLock<Grid> = OnceLock::new();
    GRID.get_or_init(|| {
        let operators = &db().operators;
        let outcomes = array(operators.get("outcomes")).iter().map(outcome).collect();
        let operand_axis = axis_index(array(operators.get("types")), "operand");
        let target_axis = axis_index(array(operators.get("targets")), "cast target");
        let mut conversions = HashMap::new();
        for (target, cells) in items(operators.get("conversions")) {
            let key = grid_key(target.as_str())
                .unwrap_or_else(|| panic!("the conversion grid names a target that is not a type: {}", target));
            conversions.insert(key, row(cells));
        }
        let witnesses = items(operators.get("witnesses"))
            .iter()
            .map(|(name, texts)| (name.clone(), array(Some(texts)).iter().filter_map(Json::as_str).map(str::to_string).collect()))
            .collect();
        let binary_operators = items(operators.get("binary")).iter().map(|(k, _)| k.clone()).collect();
        Grid { outcomes, operand_axis, target_axis, conversions, witnesses, binary_operators }
    })
}

fn axis_position<T: TypeArg + ?Sized>(axis: &HashMap<String, usize>, name: &T) -> Option<usize> {
    axis.get(&grid_key(name)?).copied()
}

fn cell(index: usize) -> Option<&'static OperatorOutcome> {
    grid().outcomes.get(index).and_then(Option::as_ref)
}

fn table_cell(table: &Json, row_index: usize, column: usize) -> Option<usize> {
    let row = array(Some(table)).get(row_index)?;
    int(array(Some(row)).get(column)).map(|i| i as usize)
}

/// `operand_witnesses`.
pub fn operand_witnesses() -> &'static IndexMap<String, Vec<String>> {
    &grid().witnesses
}

/// `binary_operators`.
pub fn binary_operators() -> &'static IndexSet<String> {
    &grid().binary_operators
}

/// `binary_outcome`: what `left <operator> right` was observed to produce, `None` where the grid
/// does not cover it.
pub fn binary_outcome<A: TypeArg + ?Sized, B: TypeArg + ?Sized>(
    operator: &str,
    left: &A,
    right: &B,
) -> Option<&'static OperatorOutcome> {
    let rows = db().operators.get("binary")?.get(&lower(operator))?;
    let grid = grid();
    let row = axis_position(&grid.operand_axis, left)?;
    let column = axis_position(&grid.operand_axis, right)?;
    cell(table_cell(rows, row, column)?)
}

/// `unary_outcome`.
pub fn unary_outcome<A: TypeArg + ?Sized>(operator: &str, operand: &A) -> Option<&'static OperatorOutcome> {
    let row = db().operators.get("unary")?.get(&lower(operator))?;
    let column = axis_position(&grid().operand_axis, operand)?;
    cell(int(array(Some(row)).get(column))? as usize)
}

/// `type_test_outcome`.
pub fn type_test_outcome<A: TypeArg + ?Sized, B: TypeArg + ?Sized>(
    operator: &str,
    source: &A,
    target: &B,
) -> Option<&'static OperatorOutcome> {
    let rows = db().operators.get("type_tests")?.get(&lower(operator))?;
    let grid = grid();
    let row = axis_position(&grid.operand_axis, source)?;
    let column = axis_position(&grid.target_axis, target)?;
    cell(table_cell(rows, row, column)?)
}

/// `conversion_outcome`.
pub fn conversion_outcome<A: TypeArg + ?Sized, B: TypeArg + ?Sized>(target: &A, source: &B) -> Option<&'static OperatorOutcome> {
    let grid = grid();
    let row = grid.conversions.get(&grid_key(target)?)?;
    let column = axis_position(&grid.operand_axis, source)?;
    cell(*row.get(column)?)
}

// ------------------------------------------------------------------------------------------------
// Call facts
// ------------------------------------------------------------------------------------------------

/// `CallKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallKind {
    Static,
    Instance,
    Command,
}

impl CallKind {
    pub fn value(self) -> &'static str {
        match self {
            CallKind::Static => "static",
            CallKind::Instance => "instance",
            CallKind::Command => "command",
        }
    }
}

/// One item of `CallFact.arguments`: the types a position covers, or the parameter a named
/// argument binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallArgument {
    Types(IndexSet<TypeName>),
    Parameter(String),
}

/// `CallFact`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallFact {
    pub kind: CallKind,
    pub owner: Option<TypeName>,
    pub name: String,
    pub arguments: Option<Vec<CallArgument>>,
    pub fails: bool,
    pub returns: Option<TypeName>,
    pub input: bool,
}

/// `_method_fact`.
fn method_fact(kind: CallKind, owner: &str, name: &str, arguments: Option<&[&[&str]]>, fails: bool) -> CallFact {
    let keys = required_reflection_method_keys(&[(owner, name)]);
    let (type_key, member) = keys.into_iter().next().unwrap();
    if arguments.is_none() && !fails {
        panic!(
            "the call fact table claims that {}.{} never fails for any arguments, which no method does; the table \
             states something it cannot have measured.",
            type_key, member
        );
    }
    let mut candidates =
        if kind == CallKind::Static { static_overloads(&type_key, &member) } else { instance_overloads(&type_key, &member) };
    if kind == CallKind::Instance && !type_is_sealed(&type_key) {
        panic!(
            "the call fact table names {}.{}, whose type the collected metadata does not mark sealed; a subtype could \
             override it, so the data and the table are out of step.",
            type_key, member
        );
    }
    if let Some(arguments) = arguments {
        candidates.retain(|o| array(o.get("parameters")).len() == arguments.len());
        if candidates.len() != 1 {
            panic!(
                "the call fact table names {}.{} with {} arguments, for which the collected metadata has {} overloads \
                 rather than one; the data and the table are out of step.",
                type_key,
                member,
                arguments.len(),
                candidates.len()
            );
        }
    }
    let mut returns: Vec<Option<TypeName>> = Vec::new();
    for overload in &candidates {
        if let Some(r) = string(overload.get("returns")).filter(|r| !r.is_empty()) {
            let resolved = resolve_type(r);
            if !returns.contains(&resolved) {
                returns.push(resolved);
            }
        }
    }
    let returned = if returns.len() == 1 { returns.pop().unwrap() } else { None };
    let Some(returned) = returned else {
        panic!(
            "the call fact table names {}.{}, whose overloads do not agree on one return type; the data and the table \
             are out of step.",
            type_key, member
        );
    };
    CallFact {
        kind,
        owner: Some(type_key),
        name: member,
        arguments: arguments.map(|a| a.iter().map(|types| CallArgument::Types(required_type_keys(types))).collect()),
        fails,
        returns: Some(returned),
        input: false,
    }
}

enum FactArgument<'a> {
    Types(&'a [&'a str]),
    Parameter(&'a str),
}

/// `_command_fact`.
fn command_fact(name: &str, arguments: &[FactArgument], fails: bool, returns: Option<&str>, input: bool) -> CallFact {
    if command(name).is_none() {
        panic!("the call fact table names {}, which the collected metadata lacks", name);
    }
    let mut returned = None;
    if let Some(returns) = returns {
        let declared = command_output_types(name);
        let key = required_type_key(returns);
        if returns != "System.Void" && !declared.is_some_and(|d| d.contains(&lower(&key.definition()))) {
            panic!(
                "the call fact table says that {} hands back {}, which is not among the output types the collected \
                 metadata declares for it; the data and the table are out of step.",
                name, key
            );
        }
        returned = Some(key);
    }
    CallFact {
        kind: CallKind::Command,
        owner: None,
        name: lower(name),
        arguments: Some(
            arguments
                .iter()
                .map(|a| match a {
                    FactArgument::Types(types) => CallArgument::Types(required_type_keys(types)),
                    FactArgument::Parameter(p) => CallArgument::Parameter(lower(p)),
                })
                .collect(),
        ),
        fails,
        returns: returned,
        input,
    }
}

/// `_NUMBERS`.
const NUMBERS: &[&str] =
    &["byte", "decimal", "double", "int", "int16", "long", "sbyte", "single", "uint16", "uint32", "uint64"];

type CallKey = (CallKind, Option<TypeName>, String);

/// `CALL_FACTS`: (kind, owner, lowercased name) -> the facts about that call, in table order.
pub static CALL_FACTS: LazyLock<IndexMap<CallKey, Vec<CallFact>>> = LazyLock::new(|| {
    use FactArgument::*;
    let facts = vec![
        method_fact(CallKind::Static, "math", "sqrt", Some(&[NUMBERS]), false),
        method_fact(CallKind::Static, "array", "reverse", Some(&[&["object[]"]]), false),
        method_fact(CallKind::Instance, "int", "gethashcode", Some(&[]), false),
        method_fact(CallKind::Instance, "text.stringbuilder", "tostring", None, true),
        command_fact("get-random", &[], false, Some("int"), false),
        command_fact("out-null", &[], false, Some("System.Void"), true),
        command_fact("get-process", &[], false, None, false),
        command_fact("select-object", &[Parameter("first"), Types(&["int"])], false, None, true),
        command_fact("write-host", &[], false, Some("System.Void"), false),
        command_fact("write-host", &[Types(&["string", "int"])], false, Some("System.Void"), false),
    ];
    let mut table: IndexMap<CallKey, Vec<CallFact>> = IndexMap::new();
    for fact in facts {
        table.entry((fact.kind, fact.owner.clone(), fact.name.clone())).or_default().push(fact);
    }
    table
});

/// `call_facts`: the facts `CALL_FACTS` holds about one call.
pub fn call_facts(kind: CallKind, owner: Option<&TypeName>, name: &str) -> &'static [CallFact] {
    CALL_FACTS.get(&(kind, owner.cloned(), lower(name))).map(Vec::as_slice).unwrap_or(&[])
}
