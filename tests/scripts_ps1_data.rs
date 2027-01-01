//! `crate::scripts::ps1::{dotnet, data, patterns, ast}` against the reference
//! (conformance/core/scripts_ps1_data_*.jsonl, written by
//! conformance/tools/scripts_ps1_data_vectors.py). Results are encoded as the generator encodes
//! them (`enc` there) and compared as canonical JSON; a long result is compared by its SHA-256.
#![cfg(feature = "scripting-ps1")]

use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use rustfinery::json::Json;
use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::ast as A;
use rustfinery::scripts::ps1::data as D;
use rustfinery::scripts::ps1::dotnet::{parse_type_name, TypeName};
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::parser::Parser;
use rustfinery::scripts::ps1::patterns as P;

const LIMIT: usize = 200;

// ------------------------------------------------------------------------------------------------
// Canonical JSON as `json.dumps(value, ensure_ascii=True, separators=(',', ':'))`
// ------------------------------------------------------------------------------------------------

fn canon_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7E && (c as u32) != 0x7F => {
                let code = c as u32;
                // A stored lone surrogate (U+10F800..) is written as the surrogate it stands for.
                if (0x10F800..=0x10FFFF).contains(&code) {
                    out.push_str(&format!("\\u{:04x}", code - 0x10F800 + 0xD800));
                } else if code >= 0x10000 {
                    let v = code - 0x10000;
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", 0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF)));
                } else {
                    out.push_str(&format!("\\u{:04x}", code));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn canon_into(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => canon_str(s, out),
        Value::Array(items) => {
            out.push('[');
            for (k, item) in items.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                canon_into(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (k, (key, item)) in map.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                canon_str(key, out);
                out.push(':');
                canon_into(item, out);
            }
            out.push('}');
        }
    }
}

fn canon(v: &Value) -> String {
    let mut out = String::new();
    canon_into(v, &mut out);
    out
}

fn result(v: Value) -> Value {
    let text = canon(&v);
    if text.len() > LIMIT {
        let digest = Sha256::digest(text.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
        return json!({ "sha": hex });
    }
    v
}

// ------------------------------------------------------------------------------------------------
// The encoder of the generator
// ------------------------------------------------------------------------------------------------

fn tn(t: &TypeName) -> Value {
    json!(["T", t.name, t.arity, t.arguments.iter().map(tn).collect::<Vec<_>>(), t.ranks, t.pointers, t.byref, t.assembly])
}

fn otn(t: Option<&TypeName>) -> Value {
    t.map(tn).unwrap_or(Value::Null)
}

fn set_of(items: impl IntoIterator<Item = Value>) -> Value {
    let mut items: Vec<Value> = items.into_iter().collect();
    items.sort_by_cached_key(canon);
    json!(["S", items])
}

fn sset<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> Value {
    set_of(items.into_iter().map(|s| Value::String(s.as_ref().to_string())))
}

fn dict(pairs: impl IntoIterator<Item = (Value, Value)>) -> Value {
    json!(["D", pairs.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>()])
}

fn sdict<V>(map: &IndexMap<String, V>, f: impl Fn(&V) -> Value) -> Value {
    dict(map.iter().map(|(k, v)| (json!(k), f(v))))
}

fn record(j: &Json) -> Value {
    match j {
        Json::Null => Value::Null,
        Json::Bool(b) => json!(b),
        Json::Int(i) => serde_json::from_str(&i.to_string()).unwrap(),
        Json::Float(_) => panic!("float in a record"),
        Json::Str(s) => json!(s),
        Json::Bytes(_) => panic!("bytes in a record"),
        Json::Array(items) => Value::Array(items.iter().map(record).collect()),
        Json::Object(items) => dict(items.iter().map(|(k, v)| (json!(k), record(v)))),
    }
}

fn opt_str<S: AsRef<str>>(s: Option<S>) -> Value {
    s.map(|s| json!(s.as_ref())).unwrap_or(Value::Null)
}

fn outcome(o: Option<&D::OperatorOutcome>) -> Value {
    match o {
        None => Value::Null,
        Some(o) => json!(["O", set_of(o.types.iter().map(tn)), o.may_throw, o.may_be_null]),
    }
}

fn layout(l: &D::ParameterSetLayout) -> Value {
    json!(["Y", sset(&l.parameters), l.positions, sset(&l.remaining), sset(&l.mandatory), sset(&l.piped)])
}

fn call_fact(f: &D::CallFact) -> Value {
    let arguments = match &f.arguments {
        None => Value::Null,
        Some(a) => Value::Array(
            a.iter()
                .map(|x| match x {
                    D::CallArgument::Types(types) => set_of(types.iter().map(tn)),
                    D::CallArgument::Parameter(p) => json!(p),
                })
                .collect(),
        ),
    };
    json!(["C", f.kind.value(), otn(f.owner.as_ref()), f.name, arguments, f.fails, otn(f.returns.as_ref()), f.input])
}

fn member_record(r: Result<&Json, D::MemberLookup>) -> Value {
    match r {
        Ok(j) => record(j),
        Err(m) => json!(["M", m.value()]),
    }
}

fn records(list: &[&Json]) -> Value {
    Value::Array(list.iter().map(|j| record(j)).collect())
}

fn view(members: Option<Vec<(&str, &Json)>>) -> Value {
    match members {
        None => Value::Null,
        Some(m) => dict(m.into_iter().map(|(k, v)| (json!(k), record(v)))),
    }
}

fn list_of_strs(list: &[&str]) -> Value {
    json!(list)
}

// ------------------------------------------------------------------------------------------------
// Rows
// ------------------------------------------------------------------------------------------------

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

const VIEWS: [D::MemberView; 6] = [
    D::MemberView::Instance,
    D::MemberView::Static,
    D::MemberView::Methods,
    D::MemberView::Properties,
    D::MemberView::Method,
    D::MemberView::Property,
];

fn table(name: &str) -> Value {
    match name {
        "VARIABLE_TYPES" => sdict(&D::VARIABLE_TYPES, |v| json!(v)),
        "ALL_SCOPE_VARIABLES" => sset(D::ALL_SCOPE_VARIABLES.iter()),
        "TYPE_ACCELERATORS" => sset(D::TYPE_ACCELERATORS.iter()),
        "CANONICAL_TYPE_NAMES" => sdict(&D::CANONICAL_TYPE_NAMES, |v| json!(v)),
        "WMI_CLASS_NAMES" => sdict(&D::WMI_CLASS_NAMES, |v| json!(v)),
        "KNOWN_ALIAS" => sdict(&D::KNOWN_ALIAS, |v| json!(v)),
        "KNOWN_PS_OPERATORS" => sdict(&D::KNOWN_PS_OPERATORS, |v| json!(v)),
        "KNOWN_PS_SWITCHES" => sdict(&D::KNOWN_PS_SWITCHES, |v| json!(v)),
        "KNOWN_CMDLETS" => sdict(&D::KNOWN_CMDLETS, |v| json!(v)),
        "KNOWN_COMMAND_NAMES" => sset(D::KNOWN_COMMAND_NAMES.iter()),
        "KNOWN_CMDLET_NAMES" => sset(D::KNOWN_CMDLET_NAMES.iter()),
        "MODULELESS_ALIASES" => sset(D::MODULELESS_ALIASES.iter()),
        "ENGINE_COMMAND_NAMES" => sset(D::ENGINE_COMMAND_NAMES.iter()),
        "CMDLET_PARAMETERS" => sdict(&D::CMDLET_PARAMETERS, |v| json!(v)),
        "ALL_PARAMETER_NAMES" => sdict(&D::ALL_PARAMETER_NAMES, |v| json!(v)),
        "COMMON_PARAMETERS" => sdict(&D::COMMON_PARAMETERS, |v| json!(v)),
        "OUT_VARIABLE_PARAMETERS" => sset(D::OUT_VARIABLE_PARAMETERS.iter()),
        "SESSION_VARIABLES" => sset(D::SESSION_VARIABLES.iter()),
        "RUNTIME_VARIABLES" => sset(D::RUNTIME_VARIABLES.iter()),
        "PS1_KNOWN_VARIABLES" => sdict(&D::PS1_KNOWN_VARIABLES, |v| json!(v)),
        "CONCRETE_GENERIC_METHODS" => set_of(D::CONCRETE_GENERIC_METHODS.iter().map(|(t, m)| json!([tn(t), m]))),
        "PROGRAM_NAMES" => sset(D::PROGRAM_NAMES.iter()),
        "SHAPE_MEMBERS" => sset(D::SHAPE_MEMBERS.iter()),
        "ENGINE_MODULES" => sset(D::ENGINE_MODULES.iter()),
        "PROGRAM_EXTENSIONS" => list_of_strs(D::PROGRAM_EXTENSIONS),
        "LISTING_ENVIRONMENT_NAMES" => sset(D::LISTING_ENVIRONMENT_NAMES.iter()),
        "REQUIRED_OUT_VARIABLE_PARAMETERS" => sset(D::REQUIRED_OUT_VARIABLE_PARAMETERS.iter()),
        "OBJ_COMMANDS" => sset(D::OBJ_COMMANDS.iter()),
        "WMI_COMMANDS" => sset(D::WMI_COMMANDS.iter()),
        "TYPE_ARG_COMMANDS" => sset(D::TYPE_ARG_COMMANDS.iter()),
        "GET_MEMBER_ALIASES" => sset(D::GET_MEMBER_ALIASES.iter()),
        "GET_COMMAND_ALIASES" => sset(D::GET_COMMAND_ALIASES.iter()),
        "FOREACH_ALIASES" => sset(D::FOREACH_ALIASES.iter()),
        "DOTNET_ENCODINGS" => dict(D::DOTNET_ENCODINGS.iter().map(|(k, v)| (json!(k), json!(v)))),
        "BUILTIN_VARIABLES" => sset(D::BUILTIN_VARIABLES.iter()),
        "PS1_AUTOMATIC_VARIABLES" => sset(D::PS1_AUTOMATIC_VARIABLES.iter()),
        "EVENT_ACTION_VARIABLES" => sset(D::EVENT_ACTION_VARIABLES.iter()),
        "CALL_FACTS" => dict(D::CALL_FACTS.iter().map(|((kind, owner, name), facts)| {
            (json!([kind.value(), otn(owner.as_ref()), name]), Value::Array(facts.iter().map(call_fact).collect()))
        })),
        other => panic!("unknown table {}", other),
    }
}

fn data_row(f: &str, a: &[Value]) -> Value {
    match f {
        "parse" => match parse_type_name(s(&a[0])) {
            None => Value::Null,
            Some(p) => json!([tn(&p), p.to_string(), p.definition(), tn(&p.generic_definition()), p.is_array()]),
        },
        "resolve" => match D::resolve_type(s(&a[0])) {
            None => Value::Null,
            Some(r) => json!([tn(&r), r.to_string()]),
        },
        "resolve_parsed" => otn(D::resolve_type(&parse_type_name(s(&a[0])).unwrap()).as_ref()),
        "type_facts" => {
            let x = s(&a[0]);
            json!([
                D::member_order(x).map(|o| json!(o)).unwrap_or(Value::Null),
                D::type_is_sealed(x),
                D::type_is_value_type(x),
                D::is_enumerable(x),
                D::type_names(x).map(|o| json!(o)).unwrap_or(Value::Null),
                D::is_enum(x),
                opt_str(D::enum_storage(x)),
                D::member_names(x).map(|o| json!(o)).unwrap_or(Value::Null),
            ])
        }
        "type_members" => match D::type_members(s(&a[0])) {
            None => Value::Null,
            Some(m) => dict(m.iter().map(|(k, v)| (json!(k), record(v)))),
        },
        "view_members" => view(D::view_members(s(&a[0]))),
        "member_listing" => Value::Array(
            VIEWS.iter().map(|&v| D::member_listing(s(&a[0]), v).map(|l| sset(l.iter())).unwrap_or(Value::Null)).collect(),
        ),
        "member" => {
            let (key, m) = (s(&a[0]), s(&a[1]));
            json!([
                member_record(D::member_record(key, m)),
                opt_str(D::canonical_member(key, m)),
                otn(D::resolve_member_type(key, m).as_ref()),
                records(&D::static_overloads(key, m)),
                records(&D::instance_overloads(key, m)),
            ])
        }
        "enum_ordinal" => match D::enum_ordinal(s(&a[0]), s(&a[1])) {
            None => Value::Null,
            Some(o) => serde_json::from_str(&o.to_string()).unwrap(),
        },
        "enum_name" => opt_str(D::enum_name(s(&a[0]), s(&a[1]).parse::<i128>().unwrap())),
        "engine_member" => D::engine_member(s(&a[0])).map(record).unwrap_or(Value::Null),
        "pair" => json!([D::is_type(s(&a[0]), s(&a[1])), D::is_assignable_to(s(&a[0]), s(&a[1]))]),
        "is_type" => json!(D::is_type(s(&a[0]), s(&a[1]))),
        "collected_type_names" => json!(D::collected_type_names()),
        "operand_witnesses" => sdict(D::operand_witnesses(), |v| json!(v)),
        "binary_operators" => sset(D::binary_operators().iter()),
        "binary_row" => {
            let operands = operands();
            let (op, l) = (s(&a[0]), s(&a[1]));
            return Value::Array(operands.iter().map(|r| result(outcome(D::binary_outcome(op, l, r.as_str())))).collect());
        }
        "unary_row" => Value::Array(operands().iter().map(|o| outcome(D::unary_outcome(s(&a[0]), o.as_str()))).collect()),
        "type_test_row" => Value::Array(
            targets().iter().map(|t| outcome(D::type_test_outcome(s(&a[0]), s(&a[1]), t.as_str()))).collect(),
        ),
        "conversion_row" => {
            Value::Array(operands().iter().map(|o| outcome(D::conversion_outcome(s(&a[0]), o.as_str()))).collect())
        }
        "cmd" => {
            let name = s(&a[0]);
            json!([
                D::command(name).map(record).unwrap_or(Value::Null),
                D::command_output_types(name).map(|t| sset(t.iter())).unwrap_or(Value::Null),
                sset(D::value_parameters(name).iter()),
                D::takes_an_item_path(name),
                sset(D::scriptblock_parameters(name).iter()),
                sdict(D::parameter_sets(name), |v: &IndexSet<String>| sset(v.iter())),
                sset(D::positional_scriptblock_sets(name).iter()),
                D::binds_strictly(name),
                Value::Array(D::parameter_set_layouts(name).iter().map(layout).collect()),
                D::takes_a_path_first(name),
            ])
        }
        "module_qualified_command" => opt_str(D::module_qualified_command(s(&a[0]))),
        "abbr" => Value::Array(strs(&a[1]).iter().map(|w| opt_str(D::abbreviated_parameter(s(&a[0]), w))).collect()),
        "consumes" => Value::Array(strs(&a[1]).iter().map(|w| json!(A::consumes_a_value(s(&a[0]), w))).collect()),
        "table" => table(s(&a[0])),
        "call_facts" => {
            let kind = match s(&a[0]) {
                "static" => D::CallKind::Static,
                "instance" => D::CallKind::Instance,
                _ => D::CallKind::Command,
            };
            let owner = a[1].as_str().map(|o| D::resolve_type(o).unwrap());
            Value::Array(D::call_facts(kind, owner.as_ref(), s(&a[2])).iter().map(call_fact).collect())
        }
        "simple_identifier" => json!(D::is_simple_identifier(s(&a[0]))),
        "format_pattern" => {
            let text = s(&a[0]).as_bytes();
            Value::Array(
                D::FORMAT_PATTERN
                    .find_iter(text, 0, usize::MAX)
                    .map(|m| {
                        Value::Array(
                            (0..4)
                                .map(|g| m.group(g).map(|b| json!(String::from_utf8_lossy(b))).unwrap_or(Value::Null))
                                .collect(),
                        )
                    })
                    .collect(),
            )
        }
        "is_wildcard_pattern" => json!(P::is_wildcard_pattern(s(&a[0]))),
        "literal_name" => opt_str(P::literal_name(s(&a[0]))),
        "wildcard_match" => match P::wildcard_regex(s(&a[0]), a[1].as_bool().unwrap()) {
            None => Value::Null,
            Some(regex) => Value::Array(strs(&a[2]).iter().map(|n| json!(regex.is_match(n))).collect()),
        },
        "wildcard_may_end_with" => {
            Value::Array(strs(&a[1]).iter().map(|x| json!(P::wildcard_may_end_with(s(&a[0]), x))).collect())
        }
        "strings" => {
            let x = s(&a[0]);
            json!([
                A::has_wildcard(x),
                A::normalize_command_name(x),
                A::resolve_command_spelling(x),
                A::implicit_get_retry(x),
                A::normalize_type_expression(x),
                A::normalize_dotnet_type_name(x),
                A::variable_key(x),
                A::variable_table_name(x),
            ])
        }
        "binds_parameter" => json!(A::binds_parameter(s(&a[0]), s(&a[1]))),
        other => panic!("unknown function {}", other),
    }
}

fn operands() -> Vec<String> {
    let mut v: Vec<String> = [
        "System.Byte", "System.SByte", "System.Int16", "System.UInt16", "System.Int32", "System.UInt32",
        "System.Int64", "System.UInt64", "System.Single", "System.Double", "System.Decimal", "System.String",
        "System.Char", "System.Boolean", "System.Object[]", "System.Void",
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    v.extend(["int", "string", "char", "object[]", "System.Guid", "nope", "int[]"].iter().map(|x| x.to_string()));
    v
}

fn targets() -> Vec<String> {
    let mut v: Vec<String> = [
        "byte", "sbyte", "int16", "uint16", "int", "uint32", "long", "uint64", "single", "double", "decimal",
        "string", "char", "bool", "array", "byte[]", "char[]", "int[]", "string[]", "object[]",
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    v.extend(["System.Int32", "System.Guid", "nope", "System.Object[]"].iter().map(|x| x.to_string()));
    v
}

// ------------------------------------------------------------------------------------------------
// ast
// ------------------------------------------------------------------------------------------------

struct Snippet {
    tree: Ps1Tree,
    nodes: Vec<NodeId>,
}

fn x(nodes: &[NodeId], node: Option<NodeId>) -> Value {
    match node {
        None => Value::Null,
        Some(n) => json!(nodes.iter().position(|&m| m == n).map(|i| i as i64).unwrap_or(-1)),
    }
}

fn xl(nodes: &[NodeId], list: Option<Vec<NodeId>>) -> Value {
    match list {
        None => Value::Null,
        Some(list) => Value::Array(list.into_iter().map(|n| x(nodes, Some(n))).collect()),
    }
}

fn node_row(snippet: &mut Snippet, ni: usize) -> Value {
    let nodes = snippet.nodes.clone();
    let tree = &mut snippet.tree;
    let node = nodes[ni];
    let mut out: Vec<Value> = Vec::new();
    let mut put = |name: &str, v: Value| out.push(json!([name, v]));
    put("get_body", xl(&nodes, A::get_body(tree, node).map(|b| b.to_vec())));
    put("get_named_blocks", xl(&nodes, Some(A::get_named_blocks(tree, node))));
    put("get_param_block", x(&nodes, A::get_param_block(tree, node)));
    put(
        "get_statement_owners",
        if tree.kind(node).is_code() { xl(&nodes, Some(A::get_statement_owners(tree, node))) } else { Value::Null },
    );
    let sv = A::string_value(tree, Some(node));
    assert_eq!(sv, A::string_value_ref(tree, Some(node)));
    put("string_value", opt_str(sv));
    let at = A::argument_text(tree, Some(node));
    assert_eq!(at, A::argument_text_ref(tree, Some(node)));
    put("argument_text", opt_str(at));
    put("unwrap_parens", x(&nodes, Some(A::unwrap_parens(tree, node))));
    put("is_builtin_variable", json!(A::is_builtin_variable(tree, Some(node))));
    put("is_builtin_true", json!(A::is_builtin_variable_in(tree, Some(node), &["true"])));
    put("encoding_property", opt_str(A::encoding_property(tree, Some(node))));
    put("is_reference_cast", json!(A::is_reference_cast(tree, Some(node))));
    put("may_be_skipped", json!(A::may_be_skipped_by_a_short_circuit(tree, node)));
    let soft = A::is_soft_error_source(tree, node, None);
    assert_eq!(soft, A::is_soft_error_source_ref(tree, node, None));
    put("is_soft_error_source", json!(soft));
    let caught = A::raises_a_caught_terminating_error(tree, node, None);
    assert_eq!(caught, A::raises_a_caught_terminating_error_ref(tree, node, None));
    put("raises_caught", json!(caught));
    let mut cleared = |t: &Ps1Tree, n: NodeId| matches!(t.kind(n), Ps1::CastExpression { .. });
    put("soft_cleared", json!(A::is_soft_error_source(tree, node, Some(&mut cleared))));
    put("is_void_cast", json!(A::is_void_cast(tree, node)));
    put("is_null_discard", json!(A::is_null_discard(tree, node)));
    put("writes_nothing", json!(A::writes_nothing_as_a_statement(tree, Some(node))));
    put("fault_operand", x(&nodes, A::fault_operand(tree, node)));
    put("point_operands", xl(&nodes, A::point_operands(tree, node)));
    put("unwrap_assignment_target", x(&nodes, A::unwrap_assignment_target(tree, Some(node))));
    put("assignment_target_variables", xl(&nodes, Some(A::assignment_target_variables(tree, Some(node)))));
    put("assignment_target_is_all_variables", json!(A::assignment_target_is_all_variables(tree, Some(node))));
    put("in_evaluation_order", xl(&nodes, Some(A::in_evaluation_order(tree, node))));
    put("assignment_of", x(&nodes, A::assignment_of(tree, node)));
    put("is_piped_into", json!(A::is_piped_into(tree, node)));
    put("stands_in_a_stream", json!(A::stands_in_a_stream(tree, node)));
    put("is_using_statement", json!(A::is_using_statement(tree, Some(node))));
    let kind = tree.kind(node).clone();
    if let Ps1::CommandInvocation { .. } = kind {
        put("standalone_command_statement", x(&nodes, A::standalone_command_statement(tree, node)));
        put("command_name_literal", x(&nodes, A::command_name_literal(tree, node)));
        put("get_command_name", opt_str(A::get_command_name(tree, node)));
        put("resolve_command_name", opt_str(A::resolve_command_name(tree, node)));
        put("resolved_command_names", json!(A::resolved_command_names(tree, node)));
        put(
            "extract_new_object",
            match A::extract_new_object(tree, node) {
                None => Value::Null,
                Some((t, args)) => json!([t, xl(&nodes, Some(args))]),
            },
        );
        put("extract_positional_values", xl(&nodes, Some(A::extract_positional_values(tree, node))));
        let first = A::extract_first_positional_string(tree, node);
        assert_eq!(first, A::extract_first_positional_string_ref(tree, node));
        put("extract_first_positional_string", opt_str(first));
        put("is_opaque_dispatch", json!(A::is_opaque_dispatch(tree, node)));
        put("binding_fails", json!(A::binding_fails(tree, node)));
        let command = A::resolve_command_name(tree, node).unwrap_or_else(|| "set-variable".to_string());
        put("free_positional_values", xl(&nodes, Some(A::free_positional_values(tree, node, &command))));
        let parameters = [
            "name", "value", "recurse", "valueonly", "path", "scope", "force", "n", "literalpath", "filter", "first",
            "object", "membertype", "nonewline",
        ];
        put("switch_setting", Value::Array(parameters.iter().map(|p| json!(A::switch_setting(tree, node, p))).collect()));
        put(
            "bound_argument_value",
            Value::Array(parameters.iter().map(|p| x(&nodes, A::bound_argument_value(tree, node, p))).collect()),
        );
        put(
            "bound_parameter_value",
            Value::Array(parameters.iter().map(|p| x(&nodes, A::bound_parameter_value(tree, node, &command, p))).collect()),
        );
    }
    if let Ps1::FunctionDefinition { .. } = kind {
        let aliases = A::declared_command_aliases(tree, node);
        assert_eq!(aliases, A::declared_command_aliases_ref(tree, node));
        put("declared_command_aliases", json!(aliases));
    }
    if matches!(kind, Ps1::MemberAccess { .. } | Ps1::InvokeMember { .. }) {
        put("get_member_name", opt_str(A::get_member_name(tree, node)));
        put("member_may_be", json!(A::member_may_be(tree, node, &["foo", "invoke"])));
        put("is_scriptblock_create", json!(A::is_scriptblock_create(tree, node)));
        put("may_create_a_scriptblock", json!(A::may_create_a_scriptblock(tree, node)));
        put("is_scriptblock_invoke", json!(A::is_scriptblock_invoke(tree, node)));
        put("is_execution_context_invoke", json!(A::is_execution_context_invoke(tree, node)));
    }
    if let Ps1::Variable { .. } = kind {
        put("binding_key", json!(A::binding_key(tree, node)));
        put(
            "stored_value",
            match A::stored_value(tree, node) {
                None => Value::Null,
                Some(v) => json!([x(&nodes, v.value), v.constraint]),
            },
        );
        put("target_constraint", opt_str(A::target_constraint(tree, node)));
        put("target_constraints", json!(A::target_constraints(tree, node)));
    }
    assert!(!tree.failed(), "a helper failed the tree");
    Value::Array(out)
}

// ------------------------------------------------------------------------------------------------
// The driver
// ------------------------------------------------------------------------------------------------

fn run(name: &str) {
    let path = format!("{}/conformance/core/scripts_ps1_data_{}.jsonl", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).unwrap();
    let mut failures = Vec::new();
    let mut total = 0;
    let mut snippets: IndexMap<i64, Snippet> = IndexMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).unwrap();
        let f = row["f"].as_str().unwrap();
        let a = row["a"].as_array().unwrap();
        let want = &row["r"];
        total += 1;
        let got = match f {
            "snippet" => {
                let si = a[0].as_i64().unwrap();
                let mut tree = Ps1Tree::new();
                let root = Parser::new(s(&a[1]), &mut tree).parse();
                let Some(root) = root else {
                    failures.push(format!("snippet {} does not parse", si));
                    continue;
                };
                let nodes = tree.walk(root);
                let count = json!(nodes.len());
                snippets.insert(si, Snippet { tree, nodes });
                count
            }
            "node" => {
                let si = a[0].as_i64().unwrap();
                let ni = a[1].as_u64().unwrap() as usize;
                let Some(snippet) = snippets.get_mut(&si) else {
                    failures.push(format!("node of missing snippet {}", si));
                    continue;
                };
                if ni >= snippet.nodes.len() {
                    failures.push(format!("node {} of snippet {} missing", ni, si));
                    continue;
                }
                let class = snippet.tree.name(snippet.nodes[ni]);
                if class != s(&a[2]) {
                    failures.push(format!("snippet {} node {}: class {} want {}", si, ni, class, s(&a[2])));
                    continue;
                }
                node_row(snippet, ni)
            }
            "binary_row" => data_row(f, a),
            _ => result(data_row(f, a)),
        };
        let (want_text, got_text) = (canon(want), canon(&got));
        if want_text != got_text {
            failures.push(format!("{} {}:\n  want {}\n  got  {}", f, canon(&row["a"]).chars().take(300).collect::<String>(), want_text, got_text));
        }
    }
    for failure in failures.iter().take(30) {
        println!("{}", failure);
    }
    println!("{}: {} of {} rows pass", name, total - failures.len(), total);
    assert!(failures.is_empty(), "{} of {} {} rows differ", failures.len(), total, name);
}

#[test]
fn types() {
    run("types");
}

#[test]
fn types2() {
    run("types2");
}

#[test]
fn members() {
    run("members");
}

#[test]
fn commands() {
    run("commands");
}

#[test]
fn patterns() {
    run("patterns");
}

#[test]
fn ast() {
    run("ast");
}

#[test]
fn options() {
    use rustfinery::scripts::ps1::options as O;
    let options = O::DeobfuscationOptions { preserve_bare_output: true, trust_eval: false, preserve_environment: true };
    let shared = options.shared();
    assert!(O::bare_output_is_preserved(Some(shared.as_ref())));
    assert!(!O::eval_is_trusted(Some(shared.as_ref())));
    assert!(O::environment_is_preserved(Some(shared.as_ref())));
    let other: std::rc::Rc<dyn std::any::Any> = std::rc::Rc::new(5u32);
    assert!(!O::bare_output_is_preserved(Some(other.as_ref())));
    assert!(!O::eval_is_trusted(None));
}
