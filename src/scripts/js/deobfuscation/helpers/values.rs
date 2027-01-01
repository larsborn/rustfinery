//! The value side of `helpers.py`: the bridges between the tree and the value domain
//! (`extract_literal_value`, `value_to_node`), the own-property read on values, the questions
//! about a value only the program can answer (`coerces_uninterceptably`), and the values a node
//! denotes (`denoted_value`).

use std::collections::HashSet;
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::IndexMap;
use num_bigint::BigInt;

use super::{cached, framed};
use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::js::analysis::cache::ModelCache;
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::environment::SAME_REALM_GLOBAL_OBJECT_ALIASES;
use crate::scripts::js::analysis::model::{is_member_write_target, BindingId, BindingKind, SemanticModel};
use crate::scripts::js::builtins::{
    constructor, has_prototype_method, prototype_function, prototype_methods, CONSTRUCTORS, ITERATOR_METHODS, OBJECT_PROTOTYPE_MEMBERS,
    PROTOTYPE_CHAIN_PROPERTIES,
};
use crate::scripts::js::analysis::intrinsics::prototype_owner;
use crate::scripts::js::model::{strip_parens, Js, JsTree};
use crate::scripts::js::numbers::{canonical_array_index, exact_integer, is_negative_zero, js_number_to_string};
use crate::scripts::js::synth::escape_js_string;
use crate::scripts::js::values::{
    binary_op, converted_operands, converts_uninterceptably, global_value_name, is_coercing_unary_operator, longer_than_a_fold_builds,
    to_boolean, to_string, unary_op, BuiltinFunction, VResult, Value,
};

// ------------------------------------------------------------------------------------------------
// Constants
// ------------------------------------------------------------------------------------------------

/// `PROTO_KEY`.
pub const PROTO_KEY: &str = "__proto__";

/// `SEQUENCE_DATA_PROPERTIES`.
pub const SEQUENCE_DATA_PROPERTIES: &[&str] = &["length"];

/// `MAX_RESULT_ARRAY_LEN`.
pub const MAX_RESULT_ARRAY_LEN: usize = 260;

/// `FUNCTION_MEMBERS`.
pub static FUNCTION_MEMBERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut members: HashSet<&'static str> = OBJECT_PROTOTYPE_MEMBERS.iter().copied().collect();
    members.extend(prototype_methods("Function").unwrap_or(&[]).iter().copied());
    members.extend(["arguments", "caller", "length", "name", "prototype"]);
    members
});

/// `STRING_PROTOTYPE_METHODS`.
pub fn is_string_prototype_method(key: &str) -> bool {
    has_prototype_method("String", key)
}

/// `ARRAY_PROTOTYPE_METHODS`.
pub fn is_array_prototype_method(key: &str) -> bool {
    has_prototype_method("Array", key)
}

/// `_TO_PRIMITIVE_METHODS`.
const TO_PRIMITIVE_METHODS: &[&str] = &["valueOf", "toString", "Symbol.toPrimitive"];

/// `_holes_present`.
pub fn holes_present(values: &[Value]) -> bool {
    values.iter().any(|v| matches!(v, Value::Hole))
}

/// The name of the Python class of `value` (`type(value).__name__`), which is what the reference
/// reads of a value type.
pub fn value_type_name(tree: &JsTree, value: &Value) -> &'static str {
    match value {
        Value::Undefined => "NoneType",
        Value::Null => "_JsNull",
        Value::Hole => "_JsHole",
        Value::Bool(_) => "bool",
        Value::Number(_) => "float",
        Value::Str(_) => "str",
        Value::Array(_) => "list",
        Value::Buffer(_) => "JsBuffer",
        Value::Object(_) => "dict",
        Value::Function(node) => tree.name(*node),
        Value::Builtin(_) => "BuiltinFunction",
        Value::ArrayIterator(_) => "ArrayIterator",
        Value::RegExp(_) => "RegExpObject",
    }
}

fn is_str_type(value_type: &str) -> bool {
    value_type == "str"
}

fn is_list_type(value_type: &str) -> bool {
    matches!(value_type, "list" | "JsBuffer")
}

// ------------------------------------------------------------------------------------------------
// Conversions no program can intercept
// ------------------------------------------------------------------------------------------------

type ChainUntouched = fn(&EffectModel, &mut JsTree, &str) -> bool;

fn read_chain_intact(effects: &EffectModel, tree: &mut JsTree, value_type: &str) -> bool {
    effects.read_chain_intact(tree, value_type, None)
}

fn chain_roots_unwritten(effects: &EffectModel, _tree: &mut JsTree, value_type: &str) -> bool {
    effects.chain_roots_unwritten(value_type)
}

/// `coerces_uninterceptably`.
pub fn coerces_uninterceptably(tree: &mut JsTree, effects: Option<&EffectModel>, value: &Value) -> bool {
    framed(tree, 1, false, |tree| converts_without_installed_code(tree, effects, value, read_chain_intact))
}

/// `coerces_uninterceptably_from_written_chain`.
pub fn coerces_uninterceptably_from_written_chain(tree: &mut JsTree, effects: Option<&EffectModel>, value: &Value) -> bool {
    framed(tree, 1, false, |tree| converts_without_installed_code(tree, effects, value, chain_roots_unwritten))
}

/// `_converts_without_installed_code`.
fn converts_without_installed_code(tree: &mut JsTree, effects: Option<&EffectModel>, value: &Value, chain: ChainUntouched) -> bool {
    let mut cleared: HashSet<usize> = HashSet::new();
    let mut entered: HashSet<usize> = HashSet::new();
    // `_converts_without_installed_code` and its `answers`: two frames.
    framed(tree, 2, false, |tree| answers(tree, effects, value, chain, &mut cleared, &mut entered))
}

/// `answers`, the walk of `_converts_without_installed_code`.
fn answers(
    tree: &mut JsTree,
    effects: Option<&EffectModel>,
    item: &Value,
    chain: ChainUntouched,
    cleared: &mut HashSet<usize>,
    entered: &mut HashSet<usize>,
) -> bool {
    // The leaf call `converts_uninterceptably`.
    if !tree.probe(1) {
        return false;
    }
    if converts_uninterceptably(item) {
        return true;
    }
    match item {
        Value::ArrayIterator(_) => return effects.is_some_and(|e| e.array_iterator_conversion_untouched(tree)),
        Value::RegExp(_) => return false,
        Value::Object(o) => {
            // The generator of `any(...)`.
            if !tree.probe(1) {
                return false;
            }
            let o = o.borrow();
            if TO_PRIMITIVE_METHODS.iter().any(|name| o.contains_key(*name)) {
                return false;
            }
        }
        _ if !item.is_object() => return false,
        _ => {}
    }
    let Some(effects) = effects else { return false };
    let value_type = value_type_name(tree, item);
    if !chain(effects, tree, value_type) {
        return false;
    }
    if let Value::Function(function) = item {
        if !effects.function_conversion_untouched(tree, *function, &[]) {
            return false;
        }
    }
    let Some(list) = item.as_list() else { return true };
    let key = Rc::as_ptr(list) as usize;
    if cleared.contains(&key) {
        return true;
    }
    if entered.contains(&key) {
        return false;
    }
    entered.insert(key);
    let elements: Vec<Value> = list.borrow().clone();
    for element in &elements {
        // `all(...)`: the generator and the nested call are two frames.
        let ok = framed(tree, 2, false, |tree| answers(tree, Some(effects), element, chain, cleared, entered));
        if !ok {
            return false;
        }
    }
    cleared.insert(key);
    true
}

// ------------------------------------------------------------------------------------------------
// Own and inherited properties
// ------------------------------------------------------------------------------------------------

/// `MemberRead`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum MemberRead {
    Found,
    Absent,
    NotData,
}

impl MemberRead {
    pub fn name(self) -> &'static str {
        match self {
            MemberRead::Found => "FOUND",
            MemberRead::Absent => "ABSENT",
            MemberRead::NotData => "NOT_DATA",
        }
    }
}

/// `own_property_keys`.
pub fn own_property_keys(obj: &IndexMap<String, Value>) -> Vec<String> {
    let mut indices: Vec<(u64, &String)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for key in obj.keys() {
        match canonical_array_index(key) {
            None => names.push(key.clone()),
            Some(index) => indices.push((index, key)),
        }
    }
    indices.sort();
    let mut out: Vec<String> = indices.into_iter().map(|(_, k)| k.clone()).collect();
    out.extend(names);
    out
}

/// `read_data_property`.
pub fn read_data_property(obj: &Value, key: &str) -> (MemberRead, Value) {
    match obj {
        Value::Str(text) => {
            if SEQUENCE_DATA_PROPERTIES.contains(&key) {
                return (MemberRead::Found, Value::Number(pystr::len(text) as f64));
            }
            if let Some(index) = canonical_array_index(key) {
                return match text.chars().nth(index as usize) {
                    Some(c) => (MemberRead::Found, Value::Str(c.to_string())),
                    None => (MemberRead::Absent, Value::Undefined),
                };
            }
        }
        Value::Array(list) | Value::Buffer(list) => {
            let list = list.borrow();
            if SEQUENCE_DATA_PROPERTIES.contains(&key) {
                return (MemberRead::Found, Value::Number(list.len() as f64));
            }
            if let Some(index) = canonical_array_index(key) {
                return match list.get(index as usize) {
                    Some(Value::Hole) | None => (MemberRead::Absent, Value::Undefined),
                    Some(value) => (MemberRead::Found, value.clone()),
                };
            }
        }
        Value::Object(o) => {
            if let Some(value) = o.borrow().get(key) {
                return (MemberRead::Found, value.clone());
            }
        }
        _ => {}
    }
    (MemberRead::NotData, Value::Undefined)
}

/// `property_absent_from_written_chain`.
pub fn property_absent_from_written_chain(tree: &mut JsTree, effects: Option<&EffectModel>, value_type: &str, key: &str) -> bool {
    match effects {
        None => absent(tree, value_type, key, None),
        Some(effects) => absent(tree, value_type, key, Some(&mut |_tree: &mut JsTree, kind: &str| effects.chain_roots_unwritten(kind))),
    }
}

/// `property_is_inherited_from_an_intact_chain`.
pub fn property_is_inherited_from_an_intact_chain(tree: &mut JsTree, effects: Option<&EffectModel>, value_type: &str, key: &str) -> bool {
    if !property_is_inherited(value_type, key) {
        return false;
    }
    effects.is_none_or(|e| e.read_chain_intact(tree, value_type, None))
}

/// `property_is_inherited_from_an_unwritten_chain`.
pub fn property_is_inherited_from_an_unwritten_chain(_tree: &mut JsTree, effects: Option<&EffectModel>, value_type: &str, key: &str) -> bool {
    if !property_is_inherited(value_type, key) {
        return false;
    }
    effects.is_none_or(|e| e.chain_roots_unwritten(value_type))
}

/// `property_is_inherited`.
pub fn property_is_inherited(value_type: &str, key: &str) -> bool {
    if OBJECT_PROTOTYPE_MEMBERS.contains(key) || PROTOTYPE_CHAIN_PROPERTIES.contains(key) {
        return true;
    }
    if value_type == "JsBuffer" {
        return false;
    }
    if is_str_type(value_type) {
        return is_string_prototype_method(key);
    }
    if is_list_type(value_type) {
        return is_array_prototype_method(key);
    }
    false
}

/// `property_provably_absent`.
pub fn property_provably_absent(tree: &mut JsTree, effects: Option<&EffectModel>, value_type: &str, key: &str) -> bool {
    match effects {
        None => absent(tree, value_type, key, None),
        Some(effects) => absent(
            tree,
            value_type,
            key,
            Some(&mut |tree: &mut JsTree, kind: &str| effects.builtin_writes_followed() && effects.read_chain_intact(tree, kind, None)),
        ),
    }
}

/// `_absent`.
fn absent(tree: &mut JsTree, value_type: &str, key: &str, chain_unchanged: Option<&mut dyn FnMut(&mut JsTree, &str) -> bool>) -> bool {
    if OBJECT_PROTOTYPE_MEMBERS.contains(key) || PROTOTYPE_CHAIN_PROPERTIES.contains(key) {
        return false;
    }
    if value_type == "JsBuffer" {
        return false;
    }
    if let Some(chain_unchanged) = chain_unchanged {
        if !chain_unchanged(tree, value_type) {
            return false;
        }
    }
    if is_str_type(value_type) {
        return !is_string_prototype_method(key) && !SEQUENCE_DATA_PROPERTIES.contains(&key);
    }
    if is_list_type(value_type) {
        return !is_array_prototype_method(key) && !SEQUENCE_DATA_PROPERTIES.contains(&key);
    }
    value_type == "dict"
}

/// `code_points`.
pub fn code_points(value: &str) -> Vec<String> {
    let chars: Vec<char> = value.chars().collect();
    let high = |c: char| (0xD800..0xDC00).contains(&pystr::ord(c));
    let low = |c: char| (0xDC00..0xE000).contains(&pystr::ord(c));
    let mut points = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        let step = if high(chars[index]) && index + 1 < chars.len() && low(chars[index + 1]) { 2 } else { 1 };
        points.push(chars[index..index + step].iter().collect());
        index += step;
    }
    points
}

// ------------------------------------------------------------------------------------------------
// Literals
// ------------------------------------------------------------------------------------------------

/// `string_value`.
pub fn string_value(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::StringLiteral { value, terminated: true, .. }) => value.clone(),
        _ => None,
    }
}

/// `property_key`.
pub fn property_key(tree: &JsTree, prop: NodeId) -> Option<String> {
    let Js::Property { key, computed, .. } = tree.kind(prop) else { return None };
    if *computed {
        return None;
    }
    match key.map(|k| tree.kind(k)) {
        Some(Js::StringLiteral { value, .. }) => value.clone(),
        Some(Js::Identifier { name, .. }) => Some(name.clone()),
        _ => None,
    }
}

/// `access_key`.
pub fn access_key(tree: &JsTree, node: NodeId) -> Option<String> {
    let Js::MemberExpression { property, computed, .. } = tree.kind(node) else { return None };
    if *computed {
        return string_value(tree, *property);
    }
    match property.map(|p| tree.kind(p)) {
        Some(Js::Identifier { name, .. }) => Some(name.clone()),
        _ => None,
    }
}

/// `names_this_realms_global_object`.
pub fn names_this_realms_global_object(tree: &JsTree, model: &SemanticModel, node: Option<NodeId>) -> bool {
    let Some(base) = strip_parens(tree, node) else { return false };
    let Js::Identifier { name, .. } = tree.kind(base) else { return false };
    if !SAME_REALM_GLOBAL_OBJECT_ALIASES.contains(name.as_str()) {
        return false;
    }
    model.bare_name_reaches_the_host(tree, name, base)
}

/// `never_throws`. The dominance model of the reference holds its semantic model
/// (`dominance.model`); here it is passed beside it.
pub fn never_throws(tree: &JsTree, dominance: &DominanceModel, model: &SemanticModel, statement: NodeId) -> bool {
    if let Js::ReturnStatement { argument } = tree.kind(statement) {
        return match argument {
            None => true,
            Some(argument) => model.evaluation_cannot_throw(tree, Some(*argument), None),
        };
    }
    let mut stores_past_the_dead_zone = |tree: &JsTree, store: NodeId| -> bool {
        let Js::AssignmentExpression { left, .. } = tree.kind(store) else { return false };
        let Some(name) = strip_parens(tree, *left) else { return false };
        if !matches!(tree.kind(name), Js::Identifier { .. }) {
            return false;
        }
        match model.resolve(tree, name) {
            Some(binding) => model.arena[binding].kind == BindingKind::Let && dominance.past_dead_zone(tree, binding, name),
            None => false,
        }
    };
    model.statement_cannot_throw(tree, Some(statement), Some(&mut stores_past_the_dead_zone))
}

/// `never_leaves_for_a_handler`.
pub fn never_leaves_for_a_handler(tree: &JsTree, dominance: &DominanceModel, model: &SemanticModel, block: Option<NodeId>) -> bool {
    match block.map(|b| tree.kind(b)) {
        Some(Js::BlockStatement { body, .. }) => body.clone().into_iter().all(|s| never_throws(tree, dominance, model, s)),
        _ => false,
    }
}

/// `make_string_literal`.
pub fn make_string_literal(tree: &mut JsTree, value: &str) -> NodeId {
    let raw = format!("'{}'", escape_js_string(value, '\''));
    tree.add(Js::StringLiteral { value: Some(value.to_string()), raw, terminated: true })
}

/// `numeric_value`.
pub fn numeric_value(tree: &JsTree, node: NodeId) -> Option<f64> {
    match tree.kind(node) {
        Js::NumericLiteral { value, .. } => Some(*value),
        _ => None,
    }
}

/// `make_numeric_literal`.
pub fn make_numeric_literal(tree: &mut JsTree, value: f64) -> Option<NodeId> {
    if value.is_nan() {
        return None;
    }
    let raw = if value == f64::INFINITY {
        "1e999".to_string()
    } else if value == f64::NEG_INFINITY {
        "-1e999".to_string()
    } else if is_negative_zero(value) {
        "-0".to_string()
    } else {
        js_number_to_string(value)
    };
    Some(tree.add(Js::NumericLiteral { value, raw }))
}

fn zero(tree: &mut JsTree) -> NodeId {
    tree.add(Js::NumericLiteral { value: 0.0, raw: "0".to_string() })
}

/// `make_undefined_expression`.
pub fn make_undefined_expression(tree: &mut JsTree) -> NodeId {
    let operand = zero(tree);
    tree.add(Js::UnaryExpression { operator: "void".to_string(), operand: Some(operand), prefix: true })
}

/// `make_nan_expression`.
pub fn make_nan_expression(tree: &mut JsTree) -> NodeId {
    let left = zero(tree);
    let right = zero(tree);
    tree.add(Js::BinaryExpression { left: Some(left), operator: "/".to_string(), right: Some(right) })
}

/// `denotes_nan`.
pub fn denotes_nan(tree: &JsTree, node: NodeId) -> bool {
    let Js::BinaryExpression { left, operator, right } = tree.kind(node) else { return false };
    operator == "/"
        && matches!(left.map(|n| tree.kind(n)), Some(Js::NumericLiteral { value, .. }) if *value == 0.0)
        && matches!(right.map(|n| tree.kind(n)), Some(Js::NumericLiteral { value, .. }) if *value == 0.0)
}

/// `VOID_LITERAL_OPERANDS`.
fn is_void_literal_operand(kind: &Js) -> bool {
    matches!(kind, Js::NumericLiteral { .. } | Js::StringLiteral { .. } | Js::BooleanLiteral { .. } | Js::NullLiteral {})
}

/// `extract_literal_value`: `None` where the reference answers `(False, None)`.
pub fn extract_literal_value(tree: &mut JsTree, node: NodeId) -> Option<Value> {
    framed(tree, 1, None, |tree| extract_literal_value_inner(tree, node))
}

fn extract_literal_value_inner(tree: &mut JsTree, node: NodeId) -> Option<Value> {
    match tree.kind(node) {
        Js::StringLiteral { value, terminated, .. } => {
            if !terminated {
                return None;
            }
            return value.clone().map(Value::Str);
        }
        Js::NumericLiteral { value, .. } => return Some(Value::Number(*value)),
        Js::BooleanLiteral { value } => return Some(Value::Bool(*value)),
        Js::NullLiteral {} => return Some(Value::Null),
        Js::UnaryExpression { operator, operand, .. } => {
            let operand = operand.map(|o| tree.kind(o));
            if operator == "void" && operand.is_some_and(is_void_literal_operand) {
                return Some(Value::Undefined);
            }
            if let Some(Js::NumericLiteral { value, .. }) = operand {
                match operator.as_str() {
                    "-" => return Some(Value::Number(-value)),
                    "+" => return Some(Value::Number(*value)),
                    "!" => return Some(Value::Bool(*value == 0.0)),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    if denotes_nan(tree, node) {
        return Some(Value::Number(f64::NAN));
    }
    if let Js::ArrayExpression { elements, .. } = tree.kind(node) {
        let elements = elements.clone();
        let mut items = Vec::with_capacity(elements.len());
        for element in elements {
            let element = element?;
            items.push(extract_literal_value(tree, element)?);
        }
        return Some(Value::new_array(items));
    }
    None
}

/// `_spells_more_text_than_a_fold_builds`.
fn spells_more_text_than_a_fold_builds(tree: &JsTree, value: &Value) -> bool {
    let mut total: usize = 0;
    let mut pending: Vec<Value> = vec![value.clone()];
    while let Some(item) = pending.pop() {
        total += match &item {
            Value::Str(s) => pystr::len(s),
            _ => 1,
        };
        if longer_than_a_fold_builds(tree, total) {
            return true;
        }
        match &item {
            Value::Array(list) | Value::Buffer(list) => pending.extend(list.borrow().iter().cloned()),
            Value::Object(o) => {
                let o = o.borrow();
                pending.extend(o.keys().map(|k| Value::Str(k.clone())));
                pending.extend(o.values().cloned());
            }
            _ => {}
        }
    }
    false
}

/// `folded_literal`.
pub fn folded_literal(tree: &mut JsTree, result: &Value) -> Option<NodeId> {
    if let Some(list) = result.as_list() {
        if list.borrow().len() > MAX_RESULT_ARRAY_LEN {
            return None;
        }
    }
    if spells_more_text_than_a_fold_builds(tree, result) {
        return None;
    }
    value_to_node(tree, result)
}

/// `replace_with_value`.
pub fn replace_with_value(tree: &mut JsTree, node: NodeId, result: &Value) -> bool {
    let Some(replacement) = folded_literal(tree, result) else { return false };
    tree.replace_in_parent(node, replacement);
    true
}

/// `value_to_node`.
pub fn value_to_node(tree: &mut JsTree, value: &Value) -> Option<NodeId> {
    framed(tree, 1, None, |tree| value_to_node_inner(tree, value))
}

fn value_to_node_inner(tree: &mut JsTree, value: &Value) -> Option<NodeId> {
    match value {
        Value::Str(s) => Some(make_string_literal(tree, s)),
        Value::Bool(b) => Some(tree.add(Js::BooleanLiteral { value: *b })),
        Value::Number(n) => {
            if n.is_nan() {
                return Some(make_nan_expression(tree));
            }
            make_numeric_literal(tree, *n)
        }
        Value::Buffer(_) => None,
        Value::Array(list) => {
            let items: Vec<Value> = list.borrow().clone();
            if holes_present(&items) {
                return None;
            }
            let mut elements = Vec::with_capacity(items.len());
            for item in &items {
                elements.push(Some(value_to_node(tree, item)?));
            }
            Some(tree.add(Js::ArrayExpression { elements, terminated: true }))
        }
        Value::Object(o) => {
            let entries: Vec<(String, Value)> = o.borrow().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let mut properties = Vec::with_capacity(entries.len());
            for (k, v) in &entries {
                let value = value_to_node(tree, v)?;
                let key = make_string_literal(tree, k);
                properties.push(tree.add(Js::Property {
                    key: Some(key),
                    value: Some(value),
                    computed: k == PROTO_KEY,
                    shorthand: false,
                    method: false,
                    kind: crate::scripts::js::model::PropertyKind::Init,
                }));
            }
            Some(tree.add(Js::ObjectExpression { properties, terminated: true }))
        }
        Value::Null => Some(tree.add(Js::NullLiteral {})),
        Value::Undefined => Some(make_undefined_expression(tree)),
        _ => None,
    }
}

// ------------------------------------------------------------------------------------------------
// The values a node denotes
// ------------------------------------------------------------------------------------------------

/// The callback `uninterceptable` of `denoted_value`.
pub type Uninterceptable<'a, 'b> = &'a mut (dyn FnMut(&mut JsTree, &Value) -> bool + 'b);

/// The thunk `effects` of `denoted_value`: the effect model of the program, asked for on every
/// question.
pub type Effects<'a, 'b> = &'a mut (dyn FnMut(&mut JsTree) -> Rc<EffectModel> + 'b);

/// `name_is_unbound`.
pub fn name_is_unbound(tree: &JsTree, node: NodeId, model: &SemanticModel) -> bool {
    model.resolve(tree, node).is_none() && !model.read_has_dynamic_effect(tree, node) && !model.free_name_reachable_by_direct_eval(tree, node)
}

/// `integer_literal`.
pub fn integer_literal(tree: &JsTree, node: Option<NodeId>) -> Option<BigInt> {
    match strip_parens(tree, node).map(|n| tree.kind(n)) {
        Some(Js::NumericLiteral { value, .. }) => exact_integer(*value),
        _ => None,
    }
}

/// `names_global_value`.
pub fn names_global_value(tree: &JsTree, node: NodeId, model: &SemanticModel) -> bool {
    let Js::Identifier { name, .. } = tree.kind(node) else { return false };
    global_value_name(name).is_some() && name_is_unbound(tree, node, model)
}

/// `denoted_value`: `None` where the reference answers `(False, None)`.
pub fn denoted_value(
    tree: &mut JsTree,
    node: Option<NodeId>,
    model: &SemanticModel,
    uninterceptable: Uninterceptable,
    effects: Option<Effects>,
    undecided: Option<&mut HashSet<NodeId>>,
) -> Option<Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = denoted_value_framed(tree, node, model, uninterceptable, effects, undecided);
    tree.leave(1);
    result
}

fn denoted_value_framed(
    tree: &mut JsTree,
    node: Option<NodeId>,
    model: &SemanticModel,
    uninterceptable: Uninterceptable,
    effects: Option<Effects>,
    mut undecided: Option<&mut HashSet<NodeId>>,
) -> Option<Value> {
    let node = strip_parens(tree, node)?;
    if undecided.as_ref().is_some_and(|u| u.contains(&node)) {
        return None;
    }
    let known = match framed(tree, 1, Err(crate::scripts::js::values::ValueError::Failed), |tree| {
        denoted_value_inner(tree, node, model, uninterceptable, effects, undecided.as_deref_mut())
    }) {
        Ok(known) => known,
        Err(_) => None,
    };
    if known.is_none() {
        if let Some(undecided) = undecided {
            undecided.insert(node);
        }
    }
    known
}

/// `_denoted_value`.
fn denoted_value_inner(
    tree: &mut JsTree,
    node: NodeId,
    model: &SemanticModel,
    uninterceptable: Uninterceptable,
    mut effects: Option<Effects>,
    mut undecided: Option<&mut HashSet<NodeId>>,
) -> VResult<Option<Value>> {
    match tree.kind(node).clone() {
        Js::Identifier { name, .. } => {
            if let Some(effects) = effects.as_deref_mut() {
                if let Some(function) = constructor(&name) {
                    if CONSTRUCTORS.contains_key(name.as_str()) && name_is_unbound(tree, node, model) {
                        let effects = effects(tree);
                        if effects.trusted_intrinsic_name(tree, &name) {
                            return Ok(Some(Value::Builtin(function)));
                        }
                    }
                }
            }
            if !names_global_value(tree, node, model) {
                return Ok(None);
            }
            Ok(global_value_name(&name))
        }
        Js::UnaryExpression { operator, operand, .. } => {
            let Some(apply) = unary_op(&operator) else { return Ok(None) };
            let Some(mut value) = denoted_value(tree, operand, model, &mut *uninterceptable, effects.as_deref_mut(), undecided.as_deref_mut())
            else {
                return Ok(None);
            };
            if is_coercing_unary_operator(&operator) {
                match converted_operand(tree, &value, &mut *uninterceptable, effects.as_deref_mut(), false) {
                    Some(converted) => value = converted,
                    None => return Ok(None),
                }
            }
            Ok(Some(apply(tree, &value)?))
        }
        kind => {
            if let Some(effects) = effects {
                match kind {
                    Js::MemberExpression { .. } if !is_member_write_target(tree, node) => {
                        return framed(tree, 1, Ok(None), |tree| denoted_member_inner(tree, node, model, uninterceptable, effects, undecided));
                    }
                    Js::BinaryExpression { operator, .. } if binary_op(&operator).is_some() => {
                        return Ok(framed(tree, 1, None, |tree| denoted_binary(tree, node, model, uninterceptable, effects, undecided)));
                    }
                    Js::CallExpression { .. } | Js::NewExpression { .. } => {
                        return Ok(framed(tree, 1, None, |tree| denoted_construction(tree, node, model, uninterceptable, effects, undecided)));
                    }
                    Js::RegExpLiteral { pattern, flags, terminated, .. } => {
                        if !flags.is_empty() || !terminated || !is_plain_pattern(&pattern, false) {
                            return Ok(None);
                        }
                        return Ok(Some(Value::new_regexp(&pattern)));
                    }
                    _ => {}
                }
            }
            Ok(framed(tree, 1, None, |tree| extract_literal_value_inner(tree, node)))
        }
    }
}

/// `PLAIN_PATTERN_CHARACTERS`.
pub fn is_plain_pattern_character(c: char) -> bool {
    c.is_ascii_alphanumeric() || " !\"#%&',-:;<=>@_`~".contains(c)
}

/// `is_plain_pattern`.
pub fn is_plain_pattern(pattern: &str, slash: bool) -> bool {
    pattern.chars().all(|c| is_plain_pattern_character(c) || slash && c == '/')
}

/// `_ITERATOR_FUNCTIONS`.
fn is_iterator_function(function: &BuiltinFunction) -> bool {
    ITERATOR_METHODS.iter().any(|m| prototype_function("Array", m).is_some_and(|f| std::ptr::eq(f, function)))
}

/// `_denoted_construction`.
fn denoted_construction(
    tree: &mut JsTree,
    node: NodeId,
    model: &SemanticModel,
    uninterceptable: Uninterceptable,
    effects: Effects,
    mut undecided: Option<&mut HashSet<NodeId>>,
) -> Option<Value> {
    let (callee, arguments, is_new) = match tree.kind(node) {
        Js::CallExpression { optional: true, .. } => return None,
        Js::CallExpression { callee, arguments, .. } => (*callee, arguments.clone(), false),
        Js::NewExpression { callee, arguments, .. } => (*callee, arguments.clone(), true),
        _ => return None,
    };
    let callee = strip_parens(tree, callee);
    let Some(Value::Builtin(function)) = denoted_value(tree, callee, model, &mut *uninterceptable, Some(&mut *effects), undecided.as_deref_mut()) else {
        return None;
    };
    if constructor("RegExp").is_some_and(|r| std::ptr::eq(r, function)) {
        if arguments.is_empty() {
            return Some(Value::new_regexp(""));
        }
        if arguments.len() != 1 {
            return None;
        }
        let pattern = denoted_value(tree, Some(arguments[0]), model, &mut *uninterceptable, Some(&mut *effects), undecided.as_deref_mut());
        return match pattern {
            Some(Value::Str(pattern)) if is_plain_pattern(&pattern, true) => Some(Value::new_regexp(&pattern)),
            _ => None,
        };
    }
    if !is_iterator_function(function) || !arguments.is_empty() || is_new {
        return None;
    }
    let callee = callee?;
    let Js::MemberExpression { object, .. } = tree.kind(callee) else { return None };
    let object = *object;
    let receiver = denoted_value(tree, object, model, &mut *uninterceptable, Some(&mut *effects), undecided.as_deref_mut());
    if !matches!(receiver, Some(Value::Array(_))) {
        return None;
    }
    let effects = effects(tree);
    let environment = *effects.model().environment();
    if !environment.has_function(Some("Array"), &function.name) {
        return None;
    }
    Some(Value::new_array_iterator())
}

/// `_denoted_binary`.
fn denoted_binary(
    tree: &mut JsTree,
    node: NodeId,
    model: &SemanticModel,
    uninterceptable: Uninterceptable,
    effects: Effects,
    mut undecided: Option<&mut HashSet<NodeId>>,
) -> Option<Value> {
    let Js::BinaryExpression { left, operator, right } = tree.kind(node).clone() else { return None };
    let mut left = denoted_value(tree, left, model, &mut *uninterceptable, Some(&mut *effects), undecided.as_deref_mut())?;
    let mut right = denoted_value(tree, right, model, &mut *uninterceptable, Some(&mut *effects), undecided.as_deref_mut())?;
    let (convert_left, convert_right) = converted_operands(&operator, &left, &right);
    if convert_left {
        left = converted_operand(tree, &left, &mut *uninterceptable, Some(&mut *effects), true)?;
    }
    if convert_right {
        right = converted_operand(tree, &right, &mut *uninterceptable, Some(&mut *effects), true)?;
    }
    let apply = binary_op(&operator)?;
    apply(tree, &left, &right).ok()
}

/// `converted_operand`: `None` where the reference answers `(False, None)`.
pub fn converted_operand(tree: &mut JsTree, value: &Value, uninterceptable: Uninterceptable, effects: Option<Effects>, gated: bool) -> Option<Value> {
    let mut effects = effects;
    match value {
        Value::Builtin(function) => {
            let effects = effects?(tree);
            return effects.builtin_function_text(tree, function).map(Value::Str);
        }
        Value::RegExp(regexp) => {
            let effects = effects?(tree);
            return effects.regexp_text(tree, regexp).map(Value::Str);
        }
        _ => {}
    }
    if converts_uninterceptably(value) {
        return Some(value.clone());
    }
    if gated {
        match effects.as_deref_mut() {
            None => return None,
            Some(effects) => {
                if !effects(tree).builtin_writes_followed() {
                    return None;
                }
            }
        }
    }
    if !uninterceptable(tree, value) {
        return None;
    }
    Some(value.clone())
}

/// `denoted_member`: `Err` where the reference raises `HostApproximated` out of it.
pub fn denoted_member(
    tree: &mut JsTree,
    node: NodeId,
    model: &SemanticModel,
    uninterceptable: Uninterceptable,
    effects: Effects,
    undecided: Option<&mut HashSet<NodeId>>,
) -> VResult<Option<Value>> {
    framed(tree, 1, Ok(None), |tree| denoted_member_inner(tree, node, model, uninterceptable, effects, undecided))
}

fn denoted_member_inner(
    tree: &mut JsTree,
    node: NodeId,
    model: &SemanticModel,
    uninterceptable: Uninterceptable,
    effects: Effects,
    mut undecided: Option<&mut HashSet<NodeId>>,
) -> VResult<Option<Value>> {
    let Js::MemberExpression { object, property, computed, .. } = tree.kind(node).clone() else { return Ok(None) };
    let name = if computed {
        let Some(key) = denoted_value(tree, property, model, &mut *uninterceptable, Some(&mut *effects), undecided.as_deref_mut()) else {
            return Ok(None);
        };
        let Some(key) = converted_operand(tree, &key, &mut *uninterceptable, Some(&mut *effects), true) else { return Ok(None) };
        to_string(tree, &key)?
    } else {
        match property.map(|p| tree.kind(p)) {
            Some(Js::Identifier { name, .. }) => name.clone(),
            _ => return Ok(None),
        }
    };
    let Some(obj) = denoted_value(tree, object, model, &mut *uninterceptable, Some(&mut *effects), undecided.as_deref_mut()) else {
        return Ok(None);
    };
    if obj.is_nullish() {
        return Ok(None);
    }
    let (outcome, value) = read_data_property(&obj, &name);
    if outcome == MemberRead::Found {
        return Ok(Some(value));
    }
    let effects = effects(tree);
    Ok(inherited_member(tree, &obj, &name, &effects))
}

/// `inherited_member`: `None` where the reference answers `(False, None)`.
pub fn inherited_member(tree: &mut JsTree, value: &Value, key: &str, effects: &EffectModel) -> Option<Value> {
    if !effects.builtin_writes_followed() {
        return None;
    }
    if let Value::Builtin(function) = value {
        return builtin_function_member(tree, function, key, effects);
    }
    let value_type = value_type_name(tree, value);
    let owner = prototype_owner(value_type);
    if let Some(owner) = owner.filter(|o| CONSTRUCTORS.contains_key(o)) {
        if effects.read_chain_intact(tree, value_type, None) {
            if key == "constructor" {
                return constructor(owner).map(Value::Builtin);
            }
            if prototype_methods(owner).is_none() {
                return None;
            }
            let environment = *effects.model().environment();
            for holder in [owner, "Object"] {
                if let Some(method) = prototype_function(holder, key) {
                    return if environment.has_function(Some(holder), key) { Some(Value::Builtin(method)) } else { None };
                }
            }
        }
    }
    if property_provably_absent(tree, Some(effects), value_type, key) {
        return Some(Value::Undefined);
    }
    None
}

/// `_builtin_function_member`.
fn builtin_function_member(tree: &mut JsTree, function: &'static BuiltinFunction, key: &str, effects: &EffectModel) -> Option<Value> {
    if key == "name" {
        if !effects.builtin_function_named(function) {
            return None;
        }
        return Some(Value::Str(function.name.clone()));
    }
    if key == "constructor" {
        if !effects.builtin_function_constructor_untouched(function) {
            return None;
        }
        return constructor("Function").map(Value::Builtin);
    }
    let method = prototype_function("Function", key)?;
    if !effects.read_chain_intact(tree, "JsFunctionExpression", None) {
        return None;
    }
    Some(Value::Builtin(method))
}

/// `allocated_object_type`.
pub fn allocated_object_type(tree: &JsTree, node: Option<NodeId>) -> Option<&'static str> {
    match strip_parens(tree, node).map(|n| tree.kind(n)) {
        Some(Js::ObjectExpression { .. } | Js::ArrayExpression { .. }) => Some("object"),
        Some(Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } | Js::ClassExpression { .. }) => Some("function"),
        _ => None,
    }
}

/// `_strip_negation`.
fn strip_negation(tree: &JsTree, node: NodeId) -> (Option<NodeId>, bool) {
    let mut negated = false;
    let mut node = Some(node);
    while let Some(n) = node {
        match tree.kind(n) {
            Js::UnaryExpression { operator, operand, .. } if operator == "!" => {
                negated = !negated;
                node = *operand;
            }
            _ => break,
        }
    }
    (node, negated)
}

/// `is_truthy`.
pub fn is_truthy(tree: &mut JsTree, node: NodeId, cache: &Shared<ModelCache>) -> Option<bool> {
    let (operand, negated) = strip_negation(tree, node);
    let shared = cached(tree, cache, |c, tree| c.model(tree))?;
    let model = shared.borrow();
    let mut uninterceptable = |tree: &mut JsTree, converted: &Value| {
        let effects = cached(tree, cache, |c, tree| c.effects(tree));
        coerces_uninterceptably(tree, effects.as_deref(), converted)
    };
    let answer = if let Some(value) = denoted_value(tree, operand, &model, &mut uninterceptable, None, None) {
        to_boolean(&value)
    } else if allocated_object_type(tree, operand).is_some() {
        true
    } else if let Some(operand) = operand.filter(|o| matches!(tree.kind(*o), Js::Identifier { .. })) {
        let binding = model.resolve(tree, operand)?;
        if model.reflection_can_reach(tree, binding) {
            return None;
        }
        established_allocation_of(tree, &model, binding, operand, cache)?;
        true
    } else {
        return None;
    };
    Some(if negated { !answer } else { answer })
}

/// `_established_allocation_of`.
fn established_allocation_of(tree: &mut JsTree, model: &SemanticModel, binding: BindingId, node: NodeId, cache: &Shared<ModelCache>) -> Option<NodeId> {
    let value = model.singular_value(tree, Some(binding))?;
    allocated_object_type(tree, Some(value))?;
    let dominance = cached(tree, cache, |c, tree| c.dominance(tree))?;
    if !dominance.binding_established_before(tree, Some(binding), node) {
        return None;
    }
    Some(value)
}

/// `is_nullish`.
pub fn is_nullish(tree: &mut JsTree, node: NodeId, model: &SemanticModel, uninterceptable: Uninterceptable) -> Option<bool> {
    let value = denoted_value(tree, Some(node), model, uninterceptable, None, None)?;
    Some(value.is_nullish())
}

/// `binding_constant`: `None` where the reference answers `(False, None)`.
pub fn binding_constant(tree: &mut JsTree, effects: &EffectModel, binding: BindingId) -> Option<Value> {
    let value = {
        let model = effects.model();
        let singular = model.singular_value(tree, Some(binding));
        denoted_value(tree, singular, &*model, &mut |tree, converted| coerces_uninterceptably(tree, Some(effects), converted), None, None)?
    };
    held_constant(tree, effects, binding, value)
}

/// `held_constant`.
pub fn held_constant(tree: &mut JsTree, effects: &EffectModel, binding: BindingId, value: Value) -> Option<Value> {
    if matches!(value, Value::Object(_)) {
        return None;
    }
    if let Some(list) = value.as_list() {
        if list.borrow().iter().any(|item| item.as_list().is_some() || matches!(item, Value::Object(_))) {
            return None;
        }
        if !effects.binding_is_immutable_container(tree, binding, None, None, false) {
            return None;
        }
    }
    let model = effects.model();
    if model.reached_from_outside(tree, binding) {
        return None;
    }
    if model.reflection_can_reach(tree, binding) {
        return None;
    }
    Some(value)
}
