//! A port of `refinery.lib.scripts.js.deobfuscation.b91strings`: decode the strings an
//! obfuscator conceals behind base91 decoders.
//!
//! Every string literal becomes a call of an accessor. One kind of accessor decodes an element of
//! a shared table of encoded strings once and keeps the result in a cache; the other slices the
//! encoded string out of one long string and keeps no cache; a third keeps its decoder and cache
//! in two parameters it defaults. A decoder and an accessor are recognized by their templates
//! ([`super::templates`]), whatever their names are and wherever they stand. A call of an accessor
//! whose decoder, table and cache are in place before it runs becomes the string it decodes, and
//! the machinery goes once nothing names it any longer.
//!
//! Port notes: the kinds of accessor (`_Kind`) are [`Kind`]; a table is named by [`TableRef`]
//! (`Binding | JsStringLiteral`); the dictionaries keyed by identity are keyed by the ids.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::IndexMap;

use super::helpers::{batched_looking, batched_submit, cached, coerces_uninterceptably, denoted_value, integer_literal, make_string_literal};
use super::helpers::{nothing_still_names, remove_declarator, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState};
use super::templates::{match_template, matches, Shuffle, Template};
use super::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::completion::reaches_script_completion;
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::{enclosing_function, enclosing_operator, statement_list_of, BindingId, FunctionNames, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::model::{sole_statement, static_property_key, strip_parens, Js, JsTree};
use crate::scripts::js::options::{preserves_script_return, DeobfuscationOptions};
use crate::scripts::js::utf16::to_code_units;
use crate::scripts::js::values::Value;

// ------------------------------------------------------------------------------------------------
// base91
// ------------------------------------------------------------------------------------------------

/// `_decode_base91`: decode a base91-encoded string with the given alphabet; the bytes are read
/// as UTF-8 and the result is given as UTF-16 code units. `None` where the bytes are no UTF-8
/// (the reference raises `ValueError`).
pub fn decode_base91(encoded: &str, alphabet: &str) -> Option<String> {
    let alphabet: Vec<char> = alphabet.chars().collect();
    let mut result: Vec<u8> = Vec::new();
    let mut b: u64 = 0;
    let mut n: u32 = 0;
    let mut v: i64 = -1;
    for ch in encoded.chars() {
        let Some(p) = alphabet.iter().position(|c| *c == ch) else { continue };
        let p = p as i64;
        if v < 0 {
            v = p;
        } else {
            v += p * 91;
            b |= (v as u64) << n;
            n += if (v & 8191) > 88 { 13 } else { 14 };
            loop {
                result.push((b & 0xFF) as u8);
                b >>= 8;
                n -= 8;
                if n <= 7 {
                    break;
                }
            }
            v = -1;
        }
    }
    if v > -1 {
        result.push(((b | ((v as u64) << n)) & 0xFF) as u8);
    }
    let text = String::from_utf8(result).ok()?;
    Some(to_code_units(&text))
}

/// `_is_base91_alphabet`.
pub fn is_base91_alphabet(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    chars.len() == 91 && chars.iter().collect::<HashSet<_>>().len() == 91
}

// ------------------------------------------------------------------------------------------------
// Templates
// ------------------------------------------------------------------------------------------------

const DECODER_BODY: &str = concat!(
    r#"var raw = "" + (str || ""); var len = raw.length; var ret = []; var b = 0; var n = 0; var v = -1;"#,
    r#" for (var i = 0; i < len; i++) { var p = ALPHABET.indexOf(raw[i]); if (p === -1) continue;"#,
    r#" if (v < 0) { v = p; } else { v += p * 91; b |= v << n; n += (v & 8191) > 88 ? 13 : 14;"#,
    r#" do { ret.push(b & 0xff); b >>= 8; n -= 8; } while (n > 7); v = -1; } }"#,
    r#" if (v > -1) { ret.push((b | (v << n)) & 0xff); } return BUFFER(ret);"#,
);

/// `_DECODER_TEMPLATES`.
static DECODER_TEMPLATES: LazyLock<Vec<Template>> = LazyLock::new(|| {
    let reading = DECODER_BODY.replace("ALPHABET.", "table.");
    vec![
        Template::with(format!("function DECODE(str) {{ {} }}", DECODER_BODY), &["ALPHABET", "BUFFER"]),
        Template::with(format!("function DECODE(str) {{ var table = ALPHABET; {} }}", reading), &["ALPHABET", "BUFFER"]),
    ]
});

/// `_CACHING_ACCESSOR`.
static CACHING_ACCESSOR: LazyLock<Vec<Template>> = LazyLock::new(|| {
    vec![
        Template::with(
            concat!(
                r#"function ACCESSOR(index) { if (typeof CACHE[index] === "undefined") {"#,
                r#" return CACHE[index] = DECODE(TABLE[index]); } return CACHE[index]; }"#
            ),
            &["CACHE", "DECODE", "TABLE"],
        ),
        Template::with(
            concat!(
                r#"function ACCESSOR(index) { if (typeof CACHE[index] === "undefined") {"#,
                r#" return CACHE[index] = DECODE(TABLE[index]); } else { return CACHE[index]; } }"#
            ),
            &["CACHE", "DECODE", "TABLE"],
        ),
    ]
});

/// `_SLICING_ACCESSOR`.
static SLICING_ACCESSOR: LazyLock<Vec<Template>> = LazyLock::new(|| {
    vec![Template::with("function ACCESSOR(start, length) { return DECODE(TABLE.slice(start, start + length)); }", &["DECODE", "TABLE"])]
});

const DEFAULTS: &str = concat!(
    r#"if (typeof a === "undefined") { a = DECODE; }"#,
    r#" if (typeof b === "undefined") { b = CACHE; }"#,
    r#" if (x !== y) { return b[x] || (b[x] = a(TABLE[x])); }"#,
);

/// `_DEFAULTED_ACCESSOR`.
static DEFAULTED_ACCESSOR: LazyLock<Vec<Template>> =
    LazyLock::new(|| vec![Template::with(format!("function ACCESSOR(x, y, z, a, b) {{ {} }}", DEFAULTS), &["CACHE", "DECODE", "TABLE"])]);

/// `_DECOYED_ACCESSOR`.
static DECOYED_ACCESSOR: LazyLock<Template> = LazyLock::new(|| {
    Template::shuffled(
        format!(
            concat!(
                "function TEMPLATE(x, y, z, a, b) {{ {}",
                " if (z == x) {{ return y[CACHE[z]] = ACCESSOR(x, y); }}",
                " if (y) {{ [b, y] = [a(b), x || z]; return ACCESSOR(x, b, z); }}",
                " if (z && a !== DECODE) {{ ACCESSOR = DECODE; return ACCESSOR(x, -1, z, a, b); }}",
                " if (a === ACCESSOR) {{ DECODE = y; return DECODE(z); }}",
                " if (a === undefined) {{ ACCESSOR = b; }}",
                " if (z == a) {{ return y ? x[b[y]] : CACHE[x] || (z = b[x] || a, CACHE[x] = z(TABLE[x])); }} }}"
            ),
            DEFAULTS
        ),
        &["ACCESSOR", "CACHE", "DECODE", "TABLE"],
        Shuffle { start: 2, kept: 1 },
    )
});

// ------------------------------------------------------------------------------------------------
// Machinery
// ------------------------------------------------------------------------------------------------

/// `_Held`: a function each of its names holds as its one value, and the node installing it.
#[derive(Clone, Debug)]
pub struct Held {
    pub names: FunctionNames,
    pub function: NodeId,
    pub definition: Option<NodeId>,
}

/// `_Decoder`.
#[derive(Clone, Debug)]
pub struct Decoder {
    pub held: Held,
    pub alphabet: String,
}

/// `Binding | JsStringLiteral`: what stands for a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TableRef {
    Binding(BindingId),
    Literal(NodeId),
}

/// `_Parts`.
#[derive(Clone, Copy, Debug)]
pub struct Parts {
    pub decoder: BindingId,
    pub table: TableRef,
    pub cache: Option<BindingId>,
}

/// `_StringArray | _LongString`.
#[derive(Clone, Debug)]
pub enum Table {
    StringArray { binding: BindingId, strings: Vec<String> },
    LongString { binding: Option<BindingId>, text: Vec<char> },
}

impl Table {
    /// `binding`.
    pub fn binding(&self) -> Option<BindingId> {
        match self {
            Table::StringArray { binding, .. } => Some(*binding),
            Table::LongString { binding, .. } => *binding,
        }
    }

    /// `encoded`.
    pub fn encoded(&self, numbers: &[num_bigint::BigInt]) -> Option<String> {
        use num_traits::ToPrimitive;
        match self {
            Table::StringArray { strings, .. } => {
                if numbers.len() != 1 {
                    return None;
                }
                let index = numbers[0].to_i64()?;
                if index < 0 || index as usize >= strings.len() {
                    return None;
                }
                Some(strings[index as usize].clone())
            }
            Table::LongString { text, .. } => {
                if numbers.len() != 2 {
                    return None;
                }
                let (start, length) = (numbers[0].to_i64()?, numbers[1].to_i64()?);
                if start < 0 || length < 0 || (start as i128 + length as i128) > text.len() as i128 {
                    return None;
                }
                Some(text[start as usize..(start + length) as usize].iter().collect())
            }
        }
    }
}

/// `_Kind`: a kind of accessor, by its index in `_KINDS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Caching,
    Slicing,
    Defaulted,
}

const KINDS: [Kind; 3] = [Kind::Caching, Kind::Slicing, Kind::Defaulted];

impl Kind {
    fn templates(self) -> &'static [Template] {
        match self {
            Kind::Caching => &CACHING_ACCESSOR,
            Kind::Slicing => &SLICING_ACCESSOR,
            Kind::Defaulted => &DEFAULTED_ACCESSOR,
        }
    }

    fn parts(self, tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<Parts> {
        match self {
            Kind::Caching => caching_parts(tree, model, function),
            Kind::Slicing => slicing_parts(tree, model, function),
            Kind::Defaulted => defaulted_parts(tree, model, function),
        }
    }

    fn table(self, tree: &mut JsTree, effects: &EffectModel, table: TableRef) -> Option<Table> {
        match self {
            Kind::Caching | Kind::Defaulted => string_array(tree, effects, table),
            Kind::Slicing => long_string(tree, effects, table),
        }
    }

    fn called(self, tree: &JsTree, model: &SemanticModel, names: Option<FunctionNames>) -> bool {
        match self {
            Kind::Caching | Kind::Slicing => true,
            Kind::Defaulted => called_with_one_argument(tree, model, names),
        }
    }
}

/// `_Accessor`.
#[derive(Clone, Debug)]
pub struct Accessor {
    pub held: Held,
    pub decoder: Decoder,
    pub decoder_name: BindingId,
    pub table: Rc<Table>,
    pub cache: Option<BindingId>,
}

impl Accessor {
    /// `stores`: the names holding the table and the cache.
    pub fn stores(&self) -> Vec<BindingId> {
        self.table.binding().into_iter().chain(self.cache).collect()
    }
}

fn params_of(tree: &JsTree, function: NodeId) -> Vec<NodeId> {
    tree.kind(function).function_params().map(|p| p.to_vec()).unwrap_or_default()
}

/// `_definition`.
fn definition(tree: &JsTree, function: NodeId) -> Option<NodeId> {
    if matches!(tree.kind(function), Js::FunctionDeclaration { .. }) {
        return Some(function);
    }
    let parent = enclosing_operator(tree, function)?;
    match tree.kind(parent) {
        Js::VariableDeclarator { .. } => Some(parent),
        Js::AssignmentExpression { .. } => {
            let statement = tree.parent(parent)?;
            matches!(tree.kind(statement), Js::ExpressionStatement { .. }).then_some(statement)
        }
        _ => None,
    }
}

/// `_held_function`.
fn held_function(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<Held> {
    let names = model.function_names(tree, function)?;
    for binding in names.bindings(&model.arena) {
        if model.arena[binding].declarations.len() != 1 {
            return None;
        }
        if strip_parens(tree, model.singular_value(tree, Some(binding))) != Some(function) {
            return None;
        }
    }
    Some(Held { names, function, definition: definition(tree, function) })
}

/// `_functions_calling`.
fn functions_calling(tree: &JsTree, model: &SemanticModel, decoder: &Held) -> Vec<NodeId> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for binding in decoder.names.bindings(&model.arena) {
        for &read in &model.arena[binding].reads {
            if let Some(function) = enclosing_function(tree, read) {
                if function != decoder.function && seen.insert(function) {
                    out.push(function);
                }
            }
        }
    }
    out
}

/// `_declared_outside`.
fn declared_outside(tree: &JsTree, model: &SemanticModel, function: NodeId, callee: Option<NodeId>) -> bool {
    let mut callee = strip_parens(tree, callee);
    if let Some(Js::SequenceExpression { expressions }) = callee.map(|c| tree.kind(c)) {
        let Some((last, discarded)) = expressions.split_last() else { return false };
        if !discarded.iter().all(|p| matches!(strip_parens(tree, Some(*p)).map(|n| tree.kind(n)), Some(Js::NumericLiteral { .. }))) {
            return false;
        }
        callee = strip_parens(tree, Some(*last));
    }
    while let Some(Js::MemberExpression { object, computed: false, .. }) = callee.map(|c| tree.kind(c)) {
        callee = strip_parens(tree, *object);
    }
    let Some(callee) = callee else { return false };
    if !matches!(tree.kind(callee), Js::Identifier { .. }) {
        return false;
    }
    match model.resolve(tree, callee) {
        None => true,
        Some(binding) => !model.arena[binding].declared_within(tree, &model.arena, function),
    }
}

fn alphabet_literals(tree: &JsTree, function: NodeId) -> Vec<NodeId> {
    walk_scope(tree, function, true)
        .into_iter()
        .filter(|n| matches!(tree.kind(*n), Js::StringLiteral { value: Some(v), .. } if is_base91_alphabet(v)))
        .collect()
}

/// `_decoder`.
fn decoder_of(tree: &mut JsTree, model: &SemanticModel, held: &Held) -> Option<Decoder> {
    let function = held.function;
    if params_of(tree, function).len() != 1 {
        return None;
    }
    if held.names.bindings(&model.arena).into_iter().any(|name| model.reflection_can_reach_from_its_scope(tree, name)) {
        return None;
    }
    let alphabets = alphabet_literals(tree, function);
    let values: HashSet<String> = alphabets
        .iter()
        .filter_map(|n| match tree.kind(*n) {
            Js::StringLiteral { value, .. } => value.clone(),
            _ => None,
        })
        .collect();
    if values.len() != 1 {
        return None;
    }
    let statements = statement_list_of(tree, function)?;
    let last = *statements.last()?;
    let Js::ReturnStatement { argument } = tree.kind(last) else { return None };
    let call = strip_parens(tree, *argument)?;
    let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return None };
    if arguments.len() != 1 {
        return None;
    }
    let callee = *callee;
    if !declared_outside(tree, model, function, callee) {
        return None;
    }
    let mut nodes: HashMap<NodeId, String> = alphabets.iter().map(|n| (*n, "ALPHABET".to_string())).collect();
    if let Some(callee) = callee {
        nodes.insert(callee, "BUFFER".to_string());
    }
    if !matches(tree, model, function, &DECODER_TEMPLATES, &HashMap::new(), &nodes, &[]) {
        return None;
    }
    Some(Decoder { held: held.clone(), alphabet: values.into_iter().next().unwrap() })
}

/// `_outer`.
fn outer(tree: &JsTree, model: &SemanticModel, function: NodeId, node: Option<NodeId>) -> Option<BindingId> {
    let node = strip_parens(tree, node)?;
    if !matches!(tree.kind(node), Js::Identifier { .. }) {
        return None;
    }
    let binding = model.resolve(tree, node)?;
    if model.arena[binding].declared_within(tree, &model.arena, function) {
        return None;
    }
    Some(binding)
}

fn is_empty_object(tree: &JsTree, node: Option<NodeId>) -> bool {
    matches!(node.map(|n| tree.kind(n)), Some(Js::ObjectExpression { properties, .. }) if properties.is_empty())
}

fn is_empty_array(tree: &JsTree, node: Option<NodeId>) -> bool {
    matches!(node.map(|n| tree.kind(n)), Some(Js::ArrayExpression { elements, .. }) if elements.is_empty())
}

/// `_caching_parts`.
fn caching_parts(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<Parts> {
    let params = params_of(tree, function);
    if params.len() != 1 || !matches!(tree.kind(params[0]), Js::Identifier { .. }) {
        return None;
    }
    let count = statement_list_of(tree, function).map_or(0, |s| s.len());
    if !(0 < count && count <= 2) {
        return None;
    }
    let parameter = model.binding_of(tree, params[0]);
    let mut owners: IndexMap<BindingId, BindingId> = IndexMap::new();
    let mut decoder: Option<BindingId> = None;
    let mut table: Option<BindingId> = None;
    let mut decided = false;
    for node in walk_scope(tree, function, true) {
        let Js::MemberExpression { object, property, computed: true, .. } = tree.kind(node) else { continue };
        let (Some(owner), Some(key)) = (strip_parens(tree, *object), strip_parens(tree, *property)) else { continue };
        if !matches!(tree.kind(owner), Js::Identifier { .. }) || !matches!(tree.kind(key), Js::Identifier { .. }) {
            continue;
        }
        if model.resolve(tree, key) != parameter {
            continue;
        }
        let Some(binding) = model.resolve(tree, owner) else { continue };
        owners.insert(binding, binding);
        let Some(call) = enclosing_operator(tree, node) else { continue };
        let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { continue };
        if arguments.len() != 1 {
            continue;
        }
        let callee = strip_parens(tree, *callee);
        if strip_parens(tree, Some(arguments[0])) == Some(node) && matches!(callee.map(|c| tree.kind(c)), Some(Js::Identifier { .. })) {
            decoder = model.resolve(tree, callee.unwrap());
            table = Some(binding);
            decided = true;
        }
    }
    let _ = decided;
    let (Some(decoder), Some(table)) = (decoder, table) else { return None };
    if owners.len() != 2 {
        return None;
    }
    let cache = *owners.values().find(|b| **b != table)?;
    if decoder == cache || decoder == table {
        return None;
    }
    if !is_empty_object(tree, strip_parens(tree, model.singular_value(tree, Some(cache)))) {
        return None;
    }
    Some(Parts { decoder, table: TableRef::Binding(table), cache: Some(cache) })
}

/// `_slicing_parts`.
fn slicing_parts(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<Parts> {
    let statements = statement_list_of(tree, function).unwrap_or_default();
    if params_of(tree, function).len() != 2 || statements.len() != 1 {
        return None;
    }
    let Js::ReturnStatement { argument } = tree.kind(statements[0]) else { return None };
    let call = strip_parens(tree, *argument)?;
    let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return None };
    if arguments.len() != 1 {
        return None;
    }
    let sliced = strip_parens(tree, Some(arguments[0]))?;
    let Js::CallExpression { callee: sliced_callee, .. } = tree.kind(sliced) else { return None };
    let member = strip_parens(tree, *sliced_callee)?;
    let Js::MemberExpression { object, .. } = tree.kind(member) else { return None };
    let decoder = outer(tree, model, function, *callee);
    let text = strip_parens(tree, *object);
    let table = match text.map(|t| tree.kind(t)) {
        Some(Js::StringLiteral { .. }) => Some(TableRef::Literal(text.unwrap())),
        _ => outer(tree, model, function, text).map(TableRef::Binding),
    };
    let (Some(decoder), Some(table)) = (decoder, table) else { return None };
    if table == TableRef::Binding(decoder) {
        return None;
    }
    Some(Parts { decoder, table, cache: None })
}

/// `_default`.
fn default_of(tree: &JsTree, model: &SemanticModel, function: NodeId, statement: Option<NodeId>) -> Option<BindingId> {
    let Js::IfStatement { consequent, alternate: None, .. } = tree.kind(statement?) else { return None };
    let consequent = sole_statement(tree, *consequent)?;
    let Js::ExpressionStatement { expression, .. } = tree.kind(consequent) else { return None };
    let assignment = strip_parens(tree, *expression)?;
    let Js::AssignmentExpression { right, .. } = tree.kind(assignment) else { return None };
    outer(tree, model, function, *right)
}

/// `_defaulted_parts`.
fn defaulted_parts(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<Parts> {
    let params = params_of(tree, function);
    if params.len() != 5 || !params.iter().all(|p| matches!(tree.kind(*p), Js::Identifier { .. })) {
        return None;
    }
    let statements = statement_list_of(tree, function).unwrap_or_default();
    if statements.len() < 3 {
        return None;
    }
    let decoder = default_of(tree, model, function, Some(statements[0]));
    let cache = default_of(tree, model, function, Some(statements[1]));
    let (Some(decoder), Some(cache)) = (decoder, cache) else { return None };
    if decoder == cache {
        return None;
    }
    let index = model.binding_of(tree, params[0]);
    let mut tables: IndexMap<BindingId, BindingId> = IndexMap::new();
    for node in walk_scope(tree, function, true) {
        let Js::MemberExpression { object, property, computed: true, .. } = tree.kind(node) else { continue };
        let Some(key) = strip_parens(tree, *property) else { continue };
        if !matches!(tree.kind(key), Js::Identifier { .. }) || model.resolve(tree, key) != index {
            continue;
        }
        if let Some(owner) = outer(tree, model, function, *object) {
            if owner != cache {
                tables.insert(owner, owner);
            }
        }
    }
    if tables.len() != 1 {
        return None;
    }
    let table = *tables.values().next().unwrap();
    if table == decoder {
        return None;
    }
    if !is_empty_array(tree, strip_parens(tree, model.singular_value(tree, Some(cache)))) {
        return None;
    }
    Some(Parts { decoder, table: TableRef::Binding(table), cache: Some(cache) })
}

/// `_called_with_one_argument`.
fn called_with_one_argument(tree: &JsTree, model: &SemanticModel, names: Option<FunctionNames>) -> bool {
    let Some(names) = names else { return false };
    for binding in names.bindings(&model.arena) {
        let record = &model.arena[binding];
        if !record.dynamic_refs.is_empty() || record.has_indefinite_write() {
            return false;
        }
        let declarations: HashSet<NodeId> = record.declarations.iter().copied().collect();
        for reference in names.references_of(&model.arena, binding) {
            if declarations.contains(&reference) {
                continue;
            }
            let Some(call) = enclosing_operator(tree, reference) else { return false };
            let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return false };
            if strip_parens(tree, *callee) != Some(reference) {
                return false;
            }
            if arguments.len() != 1 || matches!(tree.kind(arguments[0]), Js::SpreadElement { .. }) {
                return false;
            }
        }
    }
    true
}

/// `_table_value`.
fn table_value(tree: &mut JsTree, effects: &EffectModel, table: TableRef) -> Option<Value> {
    let model = effects.model();
    let mut uninterceptable = |tree: &mut JsTree, converted: &Value| coerces_uninterceptably(tree, Some(effects), converted);
    match table {
        TableRef::Literal(literal) => denoted_value(tree, Some(literal), &model, &mut uninterceptable, None, None),
        TableRef::Binding(binding) => {
            if model.reflection_can_reach_from_its_scope(tree, binding) {
                return None;
            }
            let value = model.singular_value(tree, Some(binding));
            denoted_value(tree, value, &model, &mut uninterceptable, None, None)
        }
    }
}

/// `_string_array`.
fn string_array(tree: &mut JsTree, effects: &EffectModel, table: TableRef) -> Option<Table> {
    let TableRef::Binding(binding) = table else { return None };
    let value = table_value(tree, effects, table)?;
    let list = value.as_list()?;
    let items = list.borrow().clone();
    if items.len() < 10 {
        return None;
    }
    let strings: Vec<String> = items.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
    if strings.len() != items.len() || !effects.binding_is_immutable_container(tree, binding, None, None, false) {
        return None;
    }
    Some(Table::StringArray { binding, strings })
}

/// `_long_string`.
fn long_string(tree: &mut JsTree, effects: &EffectModel, table: TableRef) -> Option<Table> {
    let value = table_value(tree, effects, table)?;
    let text = value.as_str()?;
    let binding = match table {
        TableRef::Binding(binding) => Some(binding),
        TableRef::Literal(_) => None,
    };
    Some(Table::LongString { binding, text: text.chars().collect() })
}

/// `_parts`.
fn parts_of(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<(Kind, Parts)> {
    KINDS.iter().find_map(|kind| kind.parts(tree, model, function).map(|parts| (*kind, parts)))
}

/// `_is_accessor`.
fn is_accessor(tree: &mut JsTree, model: &SemanticModel, function: NodeId, kind: Kind, parts: Parts) -> bool {
    let mut placeholders: HashMap<BindingId, String> = HashMap::new();
    placeholders.insert(parts.decoder, "DECODE".to_string());
    let mut nodes: HashMap<NodeId, String> = HashMap::new();
    match parts.table {
        TableRef::Binding(binding) => {
            placeholders.insert(binding, "TABLE".to_string());
        }
        TableRef::Literal(literal) => {
            nodes.insert(literal, "TABLE".to_string());
        }
    }
    if let Some(cache) = parts.cache {
        placeholders.insert(cache, "CACHE".to_string());
    }
    matches(tree, model, function, kind.templates(), &placeholders, &nodes, &[])
}

type Tables = HashMap<(Kind, TableRef), Option<Rc<Table>>>;

/// `_accessor`.
fn accessor_of(tree: &mut JsTree, effects: &EffectModel, held: &Held, decoders: &HashMap<BindingId, Decoder>, tables: &mut Tables) -> Option<Accessor> {
    let (kind, parts, decoder) = {
        let model = effects.model();
        let (kind, parts) = parts_of(tree, &model, held.function)?;
        let decoder = decoders.get(&parts.decoder)?.clone();
        if !is_accessor(tree, &model, held.function, kind, parts) {
            return None;
        }
        if !kind.called(tree, &model, Some(held.names)) {
            return None;
        }
        (kind, parts, decoder)
    };
    let key = (kind, parts.table);
    if !tables.contains_key(&key) {
        let table = kind.table(tree, effects, parts.table).map(Rc::new);
        tables.insert(key, table);
    }
    let table = tables[&key].clone()?;
    Some(Accessor { held: held.clone(), decoder, decoder_name: parts.decoder, table, cache: parts.cache })
}

/// `_cache_confined`.
fn cache_confined(tree: &mut JsTree, model: &SemanticModel, cache: BindingId) -> bool {
    let record = &model.arena[cache];
    let declarator = if record.declarations.len() == 1 { tree.parent(record.declarations[0]) } else { None };
    let sites = model.binding_establishment_sites(tree, Some(cache), false).unwrap_or_default();
    let mut accessors: HashMap<NodeId, bool> = HashMap::new();
    let mut references = model.references(tree, cache, None);
    references.extend(model.dynamic_references(tree, cache, None));
    for reference in references {
        if let Some(declarator) = declarator {
            if tree.is_descendant_of(reference, declarator) {
                continue;
            }
        }
        if sites.iter().any(|site| reference == *site || tree.is_descendant_of(reference, *site)) {
            continue;
        }
        let Some(function) = enclosing_function(tree, reference) else { return false };
        let known = match accessors.get(&function) {
            Some(known) => *known,
            None => {
                let found = parts_of(tree, model, function);
                let known = match found {
                    Some((kind, parts)) => {
                        parts.cache == Some(cache) && is_accessor(tree, model, function, kind, parts) && {
                            let names = model.function_names(tree, function);
                            kind.called(tree, model, names)
                        }
                    }
                    None => false,
                };
                accessors.insert(function, known);
                known
            }
        };
        if !known {
            return false;
        }
    }
    true
}

/// `_decoded_calls`: every call of `accessor` passing integer literals that say which encoded
/// string of its table to decode, with the string the call returns.
fn decoded_calls(tree: &mut JsTree, dominance: &DominanceModel, accessor: &Accessor) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    let mut needed = vec![accessor.decoder_name];
    needed.extend(accessor.stores());
    let reads = accessor.held.names.reads(&dominance.model.borrow().arena);
    for read in reads {
        if !matches!(tree.kind(read), Js::Identifier { .. }) {
            continue;
        }
        let Some(call) = enclosing_operator(tree, read) else { continue };
        let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { continue };
        if strip_parens(tree, *callee) != Some(read) {
            continue;
        }
        let numbers: Vec<num_bigint::BigInt> = arguments.iter().filter_map(|a| integer_literal(tree, Some(*a))).collect();
        if numbers.len() != arguments.len() {
            continue;
        }
        let Some(encoded) = accessor.table.encoded(&numbers) else { continue };
        let resolved = dominance.model.borrow().resolve(tree, read);
        let mut bindings = vec![resolved];
        bindings.extend(needed.iter().map(|b| Some(*b)));
        if !bindings.into_iter().all(|binding| dominance.binding_established_before(tree, binding, call)) {
            continue;
        }
        let Some(decoded) = decode_base91(&encoded, &accessor.decoder.alphabet) else { continue };
        if decoded.starts_with('\u{FEFF}') {
            continue;
        }
        out.push((call, decoded));
    }
    out
}

/// `_stands_in_a_list`.
fn stands_in_a_list(tree: &JsTree, definition: NodeId) -> bool {
    let statement = if matches!(tree.kind(definition), Js::VariableDeclarator { .. }) { tree.parent(definition) } else { Some(definition) };
    let Some(statement) = statement else { return false };
    let Some(holder) = tree.parent(statement) else { return false };
    statement_list_of(tree, holder).unwrap_or_default().contains(&statement)
}

/// `_machinery_to_remove`.
fn machinery_to_remove(tree: &JsTree, model: &SemanticModel, accessors: &[Accessor], replaced: &[NodeId], root: NodeId, keeps_the_end_value: bool) -> Vec<NodeId> {
    let mut inside: HashSet<NodeId> = replaced.iter().flat_map(|call| tree.walk(*call)).collect();
    let mut removed: IndexMap<NodeId, NodeId> = IndexMap::new();
    let mut remove = |definition: Option<NodeId>, bindings: &[BindingId], inside: &mut HashSet<NodeId>| {
        let Some(definition) = definition else { return };
        if removed.contains_key(&definition) {
            return;
        }
        if bindings.iter().any(|b| model.arena[*b].exported) || !stands_in_a_list(tree, definition) {
            return;
        }
        if keeps_the_end_value && matches!(tree.kind(definition), Js::ExpressionStatement { .. }) && reaches_script_completion(tree, definition, root) {
            return;
        }
        let own: HashSet<NodeId> = tree.walk(definition).into_iter().collect();
        for &binding in bindings {
            let mut references = model.references(tree, binding, None);
            references.extend(model.dynamic_references(tree, binding, None));
            for reference in references {
                if !inside.contains(&reference) && !own.contains(&reference) {
                    return;
                }
            }
        }
        removed.insert(definition, definition);
        inside.extend(own);
    };
    for accessor in accessors {
        remove(accessor.held.definition, &accessor.held.names.bindings(&model.arena), &mut inside);
    }
    let mut decoders: IndexMap<NodeId, Held> = IndexMap::new();
    for accessor in accessors {
        decoders.insert(accessor.decoder.held.function, accessor.decoder.held.clone());
    }
    for held in decoders.values() {
        remove(held.definition, &held.names.bindings(&model.arena), &mut inside);
    }
    let mut stores: IndexMap<BindingId, BindingId> = IndexMap::new();
    for accessor in accessors {
        for store in accessor.stores() {
            stores.insert(store, store);
        }
    }
    for &store in stores.values() {
        let record = &model.arena[store];
        let declarator = if record.declarations.len() == 1 { tree.parent(record.declarations[0]) } else { None };
        if let Some(declarator) = declarator {
            if matches!(tree.kind(declarator), Js::VariableDeclarator { .. }) {
                remove(Some(declarator), &[store], &mut inside);
            }
        }
    }
    let mut all: Vec<NodeId> = removed.values().copied().collect();
    if all.is_empty() {
        return Vec::new();
    }
    let doomed = all.clone();
    all.extend(replaced.iter().copied());
    if !nothing_still_names(tree, model, &all) {
        return Vec::new();
    }
    doomed
}

/// `_Decoding`.
pub struct Decoding {
    pub root: NodeId,
    pub accessors: Vec<Accessor>,
    pub replacements: Vec<(NodeId, String)>,
}

/// `_may_be_a_decoder`.
fn may_be_a_decoder(tree: &JsTree, function: NodeId, code: &[NodeId]) -> bool {
    params_of(tree, function).len() == 1
        && code.iter().any(|n| matches!(tree.kind(*n), Js::StringLiteral { value: Some(v), .. } if is_base91_alphabet(v)))
}

fn options_of(state: &TransformerState) -> Option<Rc<DeobfuscationOptions>> {
    state.options.clone().and_then(|o| o.downcast::<DeobfuscationOptions>().ok())
}

fn is_function_node(kind: &Js) -> bool {
    kind.is_function()
}

/// `JsBase91StringDecoder`: replace every call of a base91 string accessor by the string it
/// returns, and remove the machinery nothing names any longer.
#[derive(Default)]
pub struct JsBase91StringDecoder {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Decoding>,
}

impl JsBase91StringDecoder {
    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) || !tree.kind(unit).is_function() {
            return;
        }
        let code = self.code_of(tree, unit);
        if !may_be_a_decoder(tree, unit, &code) {
            return;
        }
        let models = model_cache(&mut self.state, tree, program);
        let Some(model) = cached(tree, &models, |c, t| c.model(t)) else { return };
        model.borrow().noting_the_whole_program();
        drop(model);
        if let Some(decoding) = decided(tree, &models, unit, program) {
            self.submit(decoding);
        }
    }
}

/// `JsBase91StringDecoder._decided`.
fn decided(tree: &mut JsTree, models: &Shared<ModelCache>, function: NodeId, root: NodeId) -> Option<Decoding> {
    let model_rc = cached(tree, models, |c, t| c.model(t))?;
    let (held, decoder, candidates) = {
        let model = model_rc.borrow();
        let held = held_function(tree, &model, function)?;
        let decoder = decoder_of(tree, &model, &held)?;
        let candidates = functions_calling(tree, &model, &held);
        (held, decoder, candidates)
    };
    let decoders: HashMap<BindingId, Decoder> = held.names.bindings(&model_rc.borrow().arena).into_iter().map(|b| (b, decoder.clone())).collect();
    let mut accessors: Vec<Accessor> = Vec::new();
    let mut tables: Tables = HashMap::new();
    let mut confined: HashMap<BindingId, bool> = HashMap::new();
    let mut replacements: Vec<(NodeId, String)> = Vec::new();
    for candidate in candidates {
        if tree.failed() {
            return None;
        }
        let Some(item) = held_function(tree, &model_rc.borrow(), candidate) else { continue };
        let effects = cached(tree, models, |c, t| c.effects(t))?;
        let Some(accessor) = accessor_of(tree, &effects, &item, &decoders, &mut tables) else { continue };
        accessors.push(accessor.clone());
        if let Some(cache) = accessor.cache {
            let known = match confined.get(&cache) {
                Some(known) => *known,
                None => {
                    let known = cache_confined(tree, &model_rc.borrow(), cache);
                    confined.insert(cache, known);
                    known
                }
            };
            if !known {
                continue;
            }
        }
        let dominance = cached(tree, models, |c, t| c.dominance(t))?;
        replacements.extend(decoded_calls(tree, &dominance, &accessor));
    }
    if replacements.is_empty() {
        return None;
    }
    Some(Decoding { root, accessors, replacements })
}

impl Transformer<Js> for JsBase91StringDecoder {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsBase91StringDecoder {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn looks_at(&self) -> Option<fn(&Js) -> bool> {
        Some(is_function_node)
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        super::helpers::batched_look_at_each(self, tree, program, due)
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.look_inner(tree, program, unit);
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsBase91StringDecoder {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

impl BatchedTransformer for JsBase91StringDecoder {}

impl PlanBatch<Decoding> for JsBase91StringDecoder {
    fn plan_state(&mut self) -> &mut PlanState<Decoding> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Decoding) {
        batched_submit(self, plan)
    }

    /// `_apply_plans`: decide the machinery nothing names once every call the batch holds is
    /// replaced, then replace the calls and remove the machinery the tree still holds.
    fn apply_plans(&mut self, tree: &mut JsTree) {
        let plans = std::mem::take(&mut self.plans.plans);
        if plans.is_empty() {
            return;
        }
        let root = plans[0].root;
        let replacements: Vec<(NodeId, String)> = plans.iter().flat_map(|p| p.replacements.iter().cloned()).collect();
        let accessors: Vec<Accessor> = plans.iter().flat_map(|p| p.accessors.iter().cloned()).collect();
        let calls: Vec<NodeId> = replacements.iter().map(|(c, _)| *c).collect();
        let models = model_cache(&mut self.state, tree, root);
        let Some(model) = cached(tree, &models, |c, t| c.model(t)) else { return };
        let options = options_of(&self.state);
        let doomed = machinery_to_remove(tree, &model.borrow(), &accessors, &calls, root, preserves_script_return(options.as_deref()));
        drop(model);
        let mut changed = false;
        for (call, decoded) in replacements {
            let literal = make_string_literal(tree, &decoded);
            changed = tree.replace_in_parent(call, literal) || changed;
        }
        for definition in doomed {
            if !tree.is_attached(definition) {
                continue;
            }
            if matches!(tree.kind(definition), Js::VariableDeclarator { .. }) {
                remove_declarator(tree, definition);
            } else {
                tree.remove_from_parent(definition);
            }
            changed = true;
        }
        if changed {
            self.mark_changed(tree);
        }
    }

    fn apply_plan(&mut self, _tree: &mut JsTree, _plan: Decoding) {
        unreachable!("the plans of the batch are applied together")
    }
}

impl BatchedUnitTransformer<Decoding> for JsBase91StringDecoder {}

// ------------------------------------------------------------------------------------------------
// Decoys
// ------------------------------------------------------------------------------------------------

/// `_index_call`: the call `reference` is the callee of, passing one number literal as its only
/// argument, and that literal.
fn index_call(tree: &mut JsTree, effects: &EffectModel, reference: NodeId) -> Option<(NodeId, NodeId)> {
    let parent = enclosing_operator(tree, reference)?;
    match tree.kind(parent).clone() {
        Js::CallExpression { callee, arguments, .. } if strip_parens(tree, callee) == Some(reference) => {
            if arguments.len() == 1 && matches!(tree.kind(arguments[0]), Js::NumericLiteral { .. }) {
                return Some((parent, arguments[0]));
            }
            None
        }
        Js::MemberExpression { object, optional: member_optional, .. } => {
            if strip_parens(tree, object) != Some(reference) {
                return None;
            }
            let method = static_property_key(tree, parent);
            let call = enclosing_operator(tree, parent);
            let (Some(method), Some(call)) = (method, call) else { return None };
            if method != "call" && method != "apply" {
                return None;
            }
            let Js::CallExpression { callee, arguments, optional, .. } = tree.kind(call).clone() else { return None };
            if strip_parens(tree, callee) != Some(parent) || arguments.len() != 2 {
                return None;
            }
            if member_optional || optional {
                return None;
            }
            if !effects.prototype_name_unwritten("JsFunctionExpression") {
                return None;
            }
            let (receiver, argument) = (arguments[0], arguments[1]);
            let value = {
                let model = effects.model();
                let mut uninterceptable = |tree: &mut JsTree, converted: &Value| coerces_uninterceptably(tree, Some(effects), converted);
                denoted_value(tree, Some(receiver), &model, &mut uninterceptable, None, None)
            };
            if !matches!(value, Some(Value::Undefined)) {
                return None;
            }
            let mut argument = strip_parens(tree, Some(argument));
            if method == "apply" {
                let Some(Js::ArrayExpression { elements, .. }) = argument.map(|a| tree.kind(a)) else { return None };
                if elements.len() != 1 {
                    return None;
                }
                argument = elements[0];
            }
            let argument = argument?;
            if !matches!(tree.kind(argument), Js::NumericLiteral { .. }) {
                return None;
            }
            Some((call, argument))
        }
        _ => None,
    }
}

/// `_written_only_inside`.
fn written_only_inside(tree: &JsTree, model: &SemanticModel, binding: BindingId, function: NodeId, besides: Option<NodeId>) -> bool {
    let record = &model.arena[binding];
    if !record.dynamic_refs.is_empty() || record.has_indefinite_write() || record.exported {
        return false;
    }
    if record.reachable_through_a_handed_object {
        return false;
    }
    if model.reflection_can_reach_from_its_scope(tree, binding) {
        return false;
    }
    for &write in &record.writes {
        if let Some(besides) = besides {
            if write == besides || tree.is_descendant_of(write, besides) {
                continue;
            }
        }
        if !tree.is_descendant_of(write, function) {
            return false;
        }
    }
    true
}

/// `_Decoys`: the decoy branches of a decoyed accessor, and each call of it written through
/// `call` or `apply` with the name it calls and the number it passes.
pub struct Decoys {
    pub decoys: Vec<NodeId>,
    pub calls: Vec<(NodeId, NodeId, NodeId)>,
}

/// `_decoys`.
fn decoys_of(tree: &mut JsTree, effects: &EffectModel, function: NodeId) -> Option<Decoys> {
    if !matches!(tree.kind(function), Js::ArrowFunctionExpression { .. } | Js::FunctionExpression { .. }) {
        return None;
    }
    let declarator = enclosing_operator(tree, function)?;
    let Js::VariableDeclarator { init, .. } = tree.kind(declarator) else { return None };
    if strip_parens(tree, *init) != Some(function) {
        return None;
    }
    let (holder, decoder, fit) = {
        let model = effects.model();
        let names = model.function_names(tree, function)?;
        if model.arena[names.own].declarations.len() != 1 {
            return None;
        }
        let holder = names.own;
        let parts = defaulted_parts(tree, &model, function)?;
        let cache = parts.cache?;
        let decoder = parts.decoder;
        let TableRef::Binding(table) = parts.table else { return None };
        let mut placeholders: HashMap<BindingId, String> = HashMap::new();
        placeholders.insert(holder, "ACCESSOR".to_string());
        placeholders.insert(decoder, "DECODE".to_string());
        placeholders.insert(cache, "CACHE".to_string());
        placeholders.insert(table, "TABLE".to_string());
        let templates = [DECOYED_ACCESSOR.clone()];
        let (_, fit) = match_template(tree, &model, function, &templates, &placeholders, &HashMap::new(), &[])?;
        let record = &model.arena[decoder];
        if record.declarations.len() != 1 {
            return None;
        }
        let declaration = record.declarations[0];
        if !matches!(tree.parent(declaration).map(|p| tree.kind(p)), Some(Js::FunctionDeclaration { .. })) {
            return None;
        }
        if model.binding_of(tree, declaration) != Some(decoder) {
            return None;
        }
        if !written_only_inside(tree, &model, decoder, function, None) {
            return None;
        }
        if !written_only_inside(tree, &model, holder, function, Some(declarator)) {
            return None;
        }
        (holder, decoder, fit)
    };
    let _ = decoder;
    let reads = effects.model().arena[holder].reads.clone();
    let mut calls = Vec::new();
    for reference in reads {
        if tree.is_descendant_of(reference, function) {
            continue;
        }
        if !matches!(tree.kind(reference), Js::Identifier { .. }) {
            return None;
        }
        let (call, number) = index_call(tree, effects, reference)?;
        let Js::CallExpression { callee, .. } = tree.kind(call) else { return None };
        if strip_parens(tree, *callee) != Some(reference) {
            calls.push((call, reference, number));
        }
    }
    let statements = statement_list_of(tree, function).unwrap_or_default();
    let shuffled = DECOYED_ACCESSOR.shuffled?;
    if statements.len() != fit.len() {
        return None;
    }
    let always = shuffled.start + shuffled.kept;
    let decoys: Vec<NodeId> = statements.iter().zip(fit.iter()).filter(|(_, p)| **p >= always).map(|(s, _)| *s).collect();
    if decoys.is_empty() && calls.is_empty() {
        return None;
    }
    Some(Decoys { decoys, calls })
}

fn is_function_expression_or_arrow(kind: &Js) -> bool {
    matches!(kind, Js::ArrowFunctionExpression { .. } | Js::FunctionExpression { .. })
}

/// `JsBase91AccessorDecoys`: remove the decoy branches of a defaulted base91 accessor that no
/// call runs, and write each call of it through `call` or `apply` as a plain call.
#[derive(Default)]
pub struct JsBase91AccessorDecoys {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Decoys>,
}

impl JsBase91AccessorDecoys {
    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        if !is_function_expression_or_arrow(tree.kind(unit)) || params_of(tree, unit).len() != 5 {
            return;
        }
        let models = model_cache(&mut self.state, tree, program);
        let Some(effects) = cached(tree, &models, |c, t| c.effects(t)) else { return };
        effects.model().noting_the_whole_program();
        if let Some(decoys) = decoys_of(tree, &effects, unit) {
            self.submit(decoys);
        }
    }
}

impl Transformer<Js> for JsBase91AccessorDecoys {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsBase91AccessorDecoys {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn looks_at(&self) -> Option<fn(&Js) -> bool> {
        Some(is_function_expression_or_arrow)
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        super::helpers::batched_look_at_each(self, tree, program, due)
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.look_inner(tree, program, unit);
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsBase91AccessorDecoys {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

impl BatchedTransformer for JsBase91AccessorDecoys {}

impl PlanBatch<Decoys> for JsBase91AccessorDecoys {
    fn plan_state(&mut self) -> &mut PlanState<Decoys> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Decoys) {
        batched_submit(self, plan)
    }

    /// `_apply_plan`.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: Decoys) {
        for statement in plan.decoys {
            if tree.is_attached(statement) {
                tree.remove_from_parent(statement);
            }
        }
        for (call, callee, argument) in plan.calls {
            if tree.is_attached(call) {
                let name = match tree.kind(callee) {
                    Js::Identifier { name, .. } => name.clone(),
                    _ => continue,
                };
                let identifier = tree.add(Js::identifier(name));
                let plain = tree.add(Js::CallExpression { callee: Some(identifier), arguments: vec![argument], optional: false, terminated: true });
                tree.replace_in_parent(call, plain);
            }
        }
        self.mark_changed(tree);
    }
}

impl BatchedUnitTransformer<Decoys> for JsBase91AccessorDecoys {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::js::deobfuscation::pipeline::JsSpec;
    use crate::scripts::js::deobfuscation::templates::test_rows::{check_passes, opt_s, pure, s};

    #[test]
    fn base91_vectors() {
        let rows = pure("b91");
        assert!(!rows.is_empty());
        for row in &rows {
            let encoded = s(&row["encoded"]);
            let alphabet = s(&row["alphabet"]);
            assert_eq!(is_base91_alphabet(&alphabet), row["is_alphabet"].as_bool().unwrap(), "{:?}", alphabet);
            if alphabet.is_empty() {
                continue;
            }
            assert_eq!(decode_base91(&encoded, &alphabet), opt_s(&row["out"]), "{:?} {:?}", encoded, alphabet);
        }
    }

    #[test]
    fn string_decoder_alone_vectors() {
        check_passes("JsBase91StringDecoder", JsSpec::unit::<JsBase91StringDecoder>("JsBase91StringDecoder", false));
    }

    #[test]
    fn accessor_decoys_alone_vectors() {
        check_passes("JsBase91AccessorDecoys", JsSpec::unit::<JsBase91AccessorDecoys>("JsBase91AccessorDecoys", false));
    }
}

/// `_held_function`, for the tests of `templates`.
#[cfg(test)]
pub(crate) fn held_function_for_tests(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<Held> {
    held_function(tree, model, function)
}

/// The alphabet `_decoder` reads, for the tests of `templates`.
#[cfg(test)]
pub(crate) fn decoder_for_tests(tree: &mut JsTree, model: &SemanticModel, held: &Held) -> Option<String> {
    decoder_of(tree, model, held).map(|d| d.alphabet)
}

/// The kind `_parts` reads and whether `_is_accessor` agrees, for the tests of `templates`.
#[cfg(test)]
pub(crate) fn parts_for_tests(tree: &mut JsTree, model: &SemanticModel, function: NodeId) -> Option<(usize, bool)> {
    let (kind, parts) = parts_of(tree, model, function)?;
    let index = KINDS.iter().position(|k| *k == kind).unwrap();
    Some((index, is_accessor(tree, model, function, kind, parts)))
}
