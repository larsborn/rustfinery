//! PowerShell constant folding: a port of `refinery.lib.scripts.ps1.deobfuscation.folding`
//! (`Ps1ConstantFolding`).
//!
//! Public API: [`ConstantFolding`] (the pass) and [`spec`].
//!
//! Deviations forced by the port:
//!
//! - The regular expressions run on `textops::strre`; a pattern it cannot run
//!   (`RegexError::Unsupported`) is refused like one Python's `re` rejects.
//! - Where a value computation of the domain notes a raise (`values::take_raised`), or
//!   `apply_string_method` raises the `TypeError` the reference does not catch, the failure is
//!   noted on the tree (`tree.fail_with`) as the exception would end the run in the reference.
//! - Indices are read as `i64`; an index beyond that range is out of range of every string or
//!   array literal, which the reference refuses all the same.

use std::collections::HashSet;
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::error::Error;
use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Variables};
use crate::scripts::ps1::analysis::effects::may_be_dropped;
use crate::scripts::ps1::analysis::environment::stores_the_environment_name;
use crate::scripts::ps1::analysis::model::SemanticModel;
use crate::scripts::ps1::analysis::textops::{
    apply_string_method, convert_method, dotnet_decoded, dotnet_regex_pattern, dotnet_regex_replace, format_arguments,
    format_text, reads_alike_from_the_right, split_operator, string_static, strre, MethodArg, MethodError, MethodValue,
};
use crate::scripts::ps1::analysis::values::{
    apply, apply_unary, coerced_text, collect_byte_array, collect_integers, collect_texts, convert, convert_pattern,
    convert_signed, elements_of, integer_at, integer_of, integer_of_digits, invariant_text, is_fault_free,
    make_string_literal, pattern_at, read, read_operand, render, take_raised, text_of, type_of, type_test,
    unwrap_to_array_literal, Fact, Outcome, Payload, DEFAULT_SETTINGS,
};
use crate::scripts::ps1::analysis::worldflow::WorldReach;
use crate::scripts::ps1::ast::{get_member_name, unwrap_parens};
use crate::scripts::ps1::canonical::canonical;
use crate::scripts::ps1::data::{instance_overloads, member_record, named_type, resolve_type, type_names, MemberLookup, SHAPE_MEMBERS};
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{Ps1, Ps1Tree, ScopeModifier};

use super::constants::PS1_ENV_CONSTANTS;
use super::helpers::{detect_encoding_chain, extract_foreach_scriptblock, is_pipeline_item, is_static_type_call, too_large_to_write};
use super::substitution::{substitute_field, substitute_list, substituted};
use super::typenames::handler;

/// `_REGEX_OPTION_FLAGS`.
fn regex_option_flag(key: &str) -> Option<u32> {
    Some(match key {
        "compiled" => 0,
        "ignorecase" => strre::IGNORECASE,
        "multiline" => strre::MULTILINE,
        "singleline" => strre::DOTALL,
        "ignorepatternwhitespace" => strre::VERBOSE,
        "none" => 0,
        _ => return None,
    })
}

/// `_REGEX_OPTION_INT`.
const REGEX_OPTION_INT: [(u32, u32); 5] =
    [(1, strre::IGNORECASE), (2, strre::MULTILINE), (8, 0), (16, strre::DOTALL), (32, strre::VERBOSE)];

const RIGHT_TO_LEFT: u32 = 64;

/// `_REGEX_OPTION_BITS_READ`.
const REGEX_OPTION_BITS_READ: u32 = 1 + 2 + 8 + 16 + 32 + RIGHT_TO_LEFT;
const MAX_STRING_EXPAND: usize = 0x1000;
const MAX_RANGES_EXPAND: u64 = 15;

/// `_TEXT_OPERATORS`.
const TEXT_OPERATORS: &[&str] = &[
    "-match", "-cmatch", "-imatch", "-notmatch", "-cnotmatch", "-inotmatch", "-like", "-clike", "-ilike", "-notlike",
    "-cnotlike", "-inotlike", "-replace", "-creplace", "-ireplace", "-split", "-csplit", "-isplit", "-join",
];

/// `_CONVERT_TRIM`.
const CONVERT_TRIM: &[char] = &[' ', '\t', '\r', '\n'];

fn char_type() -> TypeName {
    named_type("System.Char")
}

fn int32_type() -> TypeName {
    named_type("System.Int32")
}

fn string_type() -> TypeName {
    named_type("System.String")
}

/// `_is_static_regex_call`.
fn is_static_regex_call(tree: &Ps1Tree, node: NodeId) -> bool {
    is_static_type_call(tree, node, "system.text.regularexpressions.regex")
}

/// `_parse_regex_options`: the `re` flags and the right-to-left switch a `RegexOptions` value names.
fn parse_regex_options(fact: &Fact) -> Option<(u32, bool)> {
    if let Some(text) = text_of(fact) {
        let mut flags = 0;
        let mut right_to_left = false;
        for part in text.split(',') {
            let key = pystr::lower(pystr::strip(part));
            if key.is_empty() {
                continue;
            }
            if key == "righttoleft" {
                right_to_left = true;
                continue;
            }
            flags |= regex_option_flag(&key)?;
        }
        return Some((flags, right_to_left));
    }
    let value = integer_of(fact)?;
    if value.is_negative() {
        return None;
    }
    let value = value.to_u32()?;
    if value & !REGEX_OPTION_BITS_READ != 0 {
        return None;
    }
    let mut flags = 0;
    for (bit, flag) in REGEX_OPTION_INT {
        if value & bit != 0 {
            flags |= flag;
        }
    }
    Some((flags, value & RIGHT_TO_LEFT != 0))
}

fn arguments_of(tree: &Ps1Tree, node: NodeId) -> Vec<NodeId> {
    match tree.kind(node) {
        Ps1::InvokeMember { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    }
}

/// `_iter_regex_matches`, collected: the matched strings of `[Regex]::Match/Matches(input,
/// pattern[, options])`, or `None` where the arguments do not resolve.
fn regex_matches(tree: &Ps1Tree, node: NodeId) -> Option<Vec<String>> {
    let arguments = arguments_of(tree, node);
    if !matches!(arguments.len(), 2 | 3) {
        return None;
    }
    let input = coerced_text(&read(tree, Some(arguments[0])));
    let pattern = coerced_text(&read(tree, Some(arguments[1])));
    let (input, pattern) = (input?, pattern?);
    let (flags, right_to_left) =
        if arguments.len() == 3 { parse_regex_options(&read(tree, Some(arguments[2])))? } else { (0, false) };
    if right_to_left && !reads_alike_from_the_right(&pattern) {
        return None;
    }
    let translated = dotnet_regex_pattern(&pattern).ok()?;
    let compiled = strre::compile(&translated, flags).ok()?;
    let found = compiled.find_iter(&input).ok()?;
    let mut matches: Vec<String> = found.iter().map(|m| m.whole().to_string()).collect();
    if right_to_left {
        matches.reverse();
    }
    Some(matches)
}

fn integer(tree: &mut Ps1Tree, value: impl ToString) -> NodeId {
    tree.add(Ps1::integer(value.to_string()))
}

fn bool_literal(tree: &mut Ps1Tree, result: bool) -> NodeId {
    tree.add(Ps1::variable(if result { "True" } else { "False" }))
}

/// `_foreach_extracts_value`.
fn foreach_extracts_value(tree: &Ps1Tree, sb: NodeId) -> bool {
    let Ps1::ScriptBlock { body, .. } = tree.kind(sb) else { return false };
    if body.len() != 1 {
        return false;
    }
    let Ps1::ExpressionStatement { expression: Some(node) } = tree.kind(body[0]) else { return false };
    let expr = match tree.kind(*node) {
        Ps1::Pipeline { elements } => {
            if elements.len() != 1 {
                return false;
            }
            match tree.kind(elements[0]) {
                Ps1::PipelineElement { expression: Some(e), .. } => *e,
                _ => return false,
            }
        }
        _ => *node,
    };
    let Ps1::MemberAccess { object, member: None, member_name, .. } = tree.kind(expr) else { return false };
    if pystr::lower(member_name) != "value" {
        return false;
    }
    let mut inner = *object;
    while let Some(Ps1::MemberAccess { object, member, member_name, .. }) = inner.map(|i| tree.kind(i)) {
        if member.is_some() {
            return false;
        }
        let prop = pystr::lower(member_name);
        if prop != "groups" && prop != "captures" {
            return false;
        }
        inner = *object;
    }
    is_pipeline_item(tree, inner)
}

/// `_Selection`: what a read out of a literal container carries forward, and what it drops.
struct Selection {
    carried: Option<NodeId>,
    dropped: Vec<NodeId>,
}

/// `_character`: the character at `index`, spelled as the `Char` it is.
fn character(tree: &mut Ps1Tree, text: &[char], index: i64) -> Option<NodeId> {
    let n = text.len() as i64;
    if !(-n <= index && index < n) {
        return None;
    }
    let at = if index < 0 { index + n } else { index } as usize;
    render(tree, &Fact::char(text[at].to_string()))
}

/// Resolved indices: one, or several.
enum Indices {
    One(Option<i64>),
    Many(Vec<Option<i64>>),
}

/// `_resolve_index_values`.
fn resolve_index_values(tree: &Ps1Tree, index: NodeId) -> Option<Indices> {
    if let Some(single) = integer_of(&read(tree, Some(index))) {
        return Some(Indices::One(single.to_i64()));
    }
    let array = unwrap_to_array_literal(tree, index)?;
    let values = collect_integers(tree, Some(array))?;
    Some(Indices::Many(values.iter().map(|v| v.to_i64()).collect()))
}

/// `_index_into_string`.
fn index_into_string(tree: &mut Ps1Tree, s: &str, indices: &Indices) -> Option<Selection> {
    // `_index_into_string`, `_character`, `render`, `_rendered_character`, the constructor and
    // the three frames of its child bookkeeping (measured).
    if !tree.probe(8) {
        return None;
    }
    let text: Vec<char> = s.chars().collect();
    match indices {
        Indices::One(index) => {
            let one = character(tree, &text, (*index)?)?;
            Some(Selection { carried: Some(one), dropped: Vec::new() })
        }
        Indices::Many(indices) => {
            let mut selected = Vec::new();
            for index in indices {
                selected.push(character(tree, &text, (*index)?)?);
            }
            let array = tree.add(Ps1::ArrayLiteral { elements: selected });
            Some(Selection { carried: Some(array), dropped: Vec::new() })
        }
    }
}

/// `_index_into_array`.
fn index_into_array(tree: &mut Ps1Tree, array: NodeId, indices: &Indices) -> Option<Selection> {
    let Ps1::ArrayLiteral { elements } = tree.kind(array) else { return None };
    let elements = elements.clone();
    let n = elements.len() as i64;
    let pick = |index: Option<i64>| -> Option<NodeId> {
        let index = index?;
        if !(-n <= index && index < n) {
            return None;
        }
        Some(elements[if index < 0 { index + n } else { index } as usize])
    };
    let (selected, carried) = match indices {
        Indices::One(index) => {
            let one = pick(*index)?;
            (vec![one], one)
        }
        Indices::Many(indices) => {
            let mut selected = Vec::new();
            for index in indices {
                selected.push(pick(*index)?);
            }
            let distinct: HashSet<NodeId> = selected.iter().copied().collect();
            if distinct.len() != selected.len() {
                return None;
            }
            let carried = tree.add(Ps1::ArrayLiteral { elements: selected.clone() });
            (selected, carried)
        }
    };
    let kept: HashSet<NodeId> = selected.into_iter().collect();
    Some(Selection { carried: Some(carried), dropped: elements.into_iter().filter(|e| !kept.contains(e)).collect() })
}

/// `_same_key`.
fn same_key(one: &Fact, other: &Fact) -> bool {
    if let (Some(a), Some(b)) = (text_of(one), text_of(other)) {
        return pystr::lower(&a) == pystr::lower(&b);
    }
    matches!(one, Fact::Constant(_)) && one == other
}

/// `_lookup_hashtable`.
fn lookup_hashtable(tree: &Ps1Tree, ht: NodeId, index: NodeId) -> Option<Selection> {
    let key = read(tree, Some(index));
    if !matches!(key, Fact::Constant(_)) {
        return None;
    }
    let Ps1::HashLiteral { pairs } = tree.kind(ht) else { return None };
    for pair in pairs {
        if same_key(&key, &read(tree, pair.key)) {
            let value = pair.value;
            let mut dropped = Vec::new();
            for other in pairs {
                for part in [other.key, other.value].into_iter().flatten() {
                    if Some(part) != value {
                        dropped.push(part);
                    }
                }
            }
            return Some(Selection { carried: value, dropped });
        }
    }
    None
}

/// `_pipeline_output`.
fn pipeline_output(tree: &Ps1Tree, value: Option<NodeId>) -> Option<NodeId> {
    let value = value?;
    if let Ps1::ArrayLiteral { elements } = tree.kind(value) {
        if elements.len() == 1 {
            return Some(elements[0]);
        }
        if elements.is_empty() {
            return None;
        }
    }
    Some(value)
}

/// `_member_enumeration`.
fn member_enumeration(tree: &mut Ps1Tree, value: Option<NodeId>) -> Option<NodeId> {
    if let Some(v) = value {
        if matches!(tree.kind(v), Ps1::ArrayLiteral { elements } if elements.is_empty()) {
            return Some(tree.add(Ps1::variable("Null")));
        }
    }
    pipeline_output(tree, value)
}

/// `_argument_value`.
fn argument_value(fact: &Fact, declared: &[Option<TypeName>]) -> Option<MethodArg> {
    let int32 = Some(int32_type());
    if !declared.is_empty() && declared.iter().all(|d| *d == int32) {
        let outcome = convert(fact, &int32_type());
        if outcome.may_throw() {
            return None;
        }
        return integer_of(&outcome.value).map(MethodArg::Int);
    }
    if declared.contains(&int32) {
        return None;
    }
    match type_of(fact) {
        Some(t) if t == string_type() || t == char_type() => {}
        _ => return None,
    }
    coerced_text(fact).map(MethodArg::Str)
}

/// `_method_arguments`.
fn method_arguments(tree: &Ps1Tree, owner: &TypeName, member: &str, nodes: &[NodeId]) -> Option<Vec<MethodArg>> {
    let positions: Vec<&[crate::json::Json]> = instance_overloads(owner, member)
        .into_iter()
        .map(|overload| overload.get("parameters").and_then(|p| p.as_array()).unwrap_or(&[]))
        .filter(|parameters| parameters.len() == nodes.len())
        .collect();
    if positions.is_empty() {
        return None;
    }
    let mut arguments = Vec::new();
    for (index, &argument) in nodes.iter().enumerate() {
        let mut declared: Vec<Option<TypeName>> = Vec::new();
        for parameters in &positions {
            let resolved = parameters[index].get("type").and_then(|t| t.as_str()).and_then(resolve_type);
            if !declared.contains(&resolved) {
                declared.push(resolved);
            }
        }
        arguments.push(argument_value(&read(tree, Some(argument)), &declared)?);
    }
    Some(arguments)
}

/// `_value_to_string`.
fn value_to_string(tree: &mut Ps1Tree, receiver: &Fact, member: &str, arguments: &[MethodArg]) -> Option<NodeId> {
    if member != "tostring" || !arguments.is_empty() {
        return None;
    }
    let text = invariant_text(receiver)?;
    Some(make_string_literal(tree, &text))
}

/// `_as_text`: an operand written as the text it contributes, unless it already is that text.
fn as_text(tree: &mut Ps1Tree, operand: Option<NodeId>) -> Option<NodeId> {
    let operand = operand?;
    let text = coerced_text(&read(tree, Some(operand)))?;
    let spelled = make_string_literal(tree, &text);
    let one = canonical(tree, spelled);
    let two = canonical(tree, operand);
    if tree.failed() {
        return None;
    }
    if one == two {
        None
    } else {
        Some(spelled)
    }
}

/// `_folded`.
fn folded(tree: &mut Ps1Tree, outcome: Outcome) -> Option<NodeId> {
    if outcome.may_throw() || too_large_to_write(&outcome.value) {
        return None;
    }
    render(tree, &outcome.value)
}

/// `_fold_regex_call_result` (a static method of the reference).
fn fold_regex_call_result(tree: &mut Ps1Tree, invoke: NodeId, member_lower: &str) -> Option<NodeId> {
    match member_lower {
        "matches" => {
            let matches = regex_matches(tree, invoke)?;
            let elements: Vec<NodeId> = matches.iter().map(|s| make_string_literal(tree, s)).collect();
            Some(tree.add(Ps1::ArrayLiteral { elements }))
        }
        "match" => {
            let matches = regex_matches(tree, invoke)?;
            let first = matches.into_iter().next().unwrap_or_default();
            Some(make_string_literal(tree, &first))
        }
        _ => None,
    }
}

/// `_try_join_regex_matches`.
fn try_join_regex_matches(tree: &mut Ps1Tree, operand: NodeId) -> Option<NodeId> {
    let unwrapped = unwrap_parens(tree, operand);
    if !matches!(tree.kind(unwrapped), Ps1::InvokeMember { .. }) || !is_static_regex_call(tree, unwrapped) {
        return None;
    }
    let Ps1::InvokeMember { member: None, member_name, .. } = tree.kind(unwrapped) else { return None };
    if pystr::lower(member_name) != "matches" {
        return None;
    }
    let matches = regex_matches(tree, unwrapped)?;
    Some(make_string_literal(tree, &matches.concat()))
}

/// `_CONVERT_INT_METHODS`.
fn convert_int_method(lower: &str) -> Option<TypeName> {
    let name = match lower {
        "tobyte" => "System.Byte",
        "toint16" => "System.Int16",
        "toint32" => "System.Int32",
        "toint64" => "System.Int64",
        "tosbyte" => "System.SByte",
        "touint16" => "System.UInt16",
        "touint32" => "System.UInt32",
        "touint64" => "System.UInt64",
        _ => return None,
    };
    Some(named_type(name))
}

/// `_fold_convert_char`.
fn fold_convert_char(tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
    let arguments = arguments_of(tree, node);
    if arguments.len() != 1 {
        return None;
    }
    let code = integer_of(&read(tree, Some(arguments[0])))?;
    let code = code.to_u32().filter(|c| *c <= 0xFFFF)?;
    render(tree, &Fact::char(pystr::chr(code)?.to_string()))
}

/// `int(text, base)` for a text a `CONVERT_PATTERN` matched.
fn int_of_base(text: &str, base: u32) -> Option<BigInt> {
    let body = if base == 16 { text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text) } else { text };
    BigInt::parse_bytes(body.as_bytes(), base)
}

/// `_fold_convert_int`.
fn fold_convert_int(tree: &mut Ps1Tree, node: NodeId, target: &TypeName) -> Option<NodeId> {
    let arguments = arguments_of(tree, node);
    if arguments.len() == 1 {
        let fact = read(tree, Some(arguments[0]));
        let Some(text) = text_of(&fact) else {
            return folded(tree, convert(&fact, target));
        };
        let digits = text.trim_matches(CONVERT_TRIM);
        if !convert_signed(digits) {
            return None;
        }
        let number = integer_of_digits(digits)?;
        return render(tree, &integer_at(target, &number));
    }
    if arguments.len() != 2 {
        return None;
    }
    let text = text_of(&read(tree, Some(arguments[0])));
    let base = integer_of(&read(tree, Some(arguments[1])));
    let (text, base) = (text?, base?);
    if base == BigInt::from(10) {
        if !convert_signed(&text) {
            return None;
        }
        let number = integer_of_digits(&text)?;
        return render(tree, &integer_at(target, &number));
    }
    let base = base.to_u32()?;
    if convert_pattern(base, &text) != Some(true) {
        return None;
    }
    let magnitude = int_of_base(&text, base)?;
    render(tree, &pattern_at(target, &magnitude))
}

/// `_try_fold_bitconverter_tostring`.
fn try_fold_bitconverter_tostring(tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
    let arguments = arguments_of(tree, node);
    if arguments.is_empty() {
        return None;
    }
    let data = collect_byte_array(tree, Some(arguments[0]))?;
    let size = BigInt::from(data.len());
    let mut offset = BigInt::zero();
    if arguments.len() >= 2 {
        offset = integer_of(&read(tree, Some(arguments[1])))?;
    }
    let mut length = &size - &offset;
    if arguments.len() >= 3 {
        length = integer_of(&read(tree, Some(arguments[2])))?;
    }
    if offset.is_negative() || (offset.is_positive() && offset >= size) {
        return None;
    }
    if length.is_negative() || &offset + &length > size {
        return None;
    }
    let start = offset.to_usize()?;
    let end = start + length.to_usize()?;
    let text: Vec<String> = data[start..end].iter().map(|b| format!("{:02X}", b)).collect();
    Some(make_string_literal(tree, &text.join("-")))
}

/// `_handle_regex_replace`.
fn handle_regex_replace(tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
    let arguments = arguments_of(tree, node);
    if !matches!(arguments.len(), 3 | 4) {
        return None;
    }
    let input = coerced_text(&read(tree, Some(arguments[0])));
    let pattern = coerced_text(&read(tree, Some(arguments[1])));
    let replacement = coerced_text(&read(tree, Some(arguments[2])));
    let (input, pattern, replacement) = (input?, pattern?, replacement?);
    let mut flags = 0;
    if arguments.len() == 4 {
        let (f, right_to_left) = parse_regex_options(&read(tree, Some(arguments[3])))?;
        flags = f;
        if right_to_left && !reads_alike_from_the_right(&pattern) {
            return None;
        }
    }
    let result = dotnet_regex_replace(&pattern, &replacement, &input, flags).ok()?;
    Some(make_string_literal(tree, &result))
}

/// `PS1_ENV_CONSTANTS.get(name)`.
fn env_constant(name: &str) -> Option<String> {
    PS1_ENV_CONSTANTS.get(name).map(|v: &&str| v.to_string())
}

/// `Ps1ConstantFolding`.
#[derive(Default)]
pub struct ConstantFolding {
    state: TransformerState,
    world: Option<Rc<WorldReach>>,
    model: Option<Rc<SemanticModel>>,
    entry: bool,
}

impl ConstantFolding {
    pub fn new() -> Self {
        Self::default()
    }

    fn dispatch(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let result = match tree.kind(node) {
            Ps1::Pipeline { .. } => handler(tree, |tree| self.visit_pipeline(tree, node)),
            Ps1::MemberAccess { .. } => handler(tree, |tree| self.visit_member_access(tree, node)),
            Ps1::UnaryExpression { .. } => handler(tree, |tree| self.visit_unary_expression(tree, node)),
            Ps1::RangeExpression { .. } => handler(tree, |tree| self.visit_range_expression(tree, node)),
            Ps1::IndexExpression { .. } => handler(tree, |tree| self.visit_index_expression(tree, node)),
            Ps1::InvokeMember { .. } => handler(tree, |tree| self.visit_invoke_member(tree, node)),
            Ps1::BinaryExpression { .. } => handler(tree, |tree| self.visit_binary_expression(tree, node)),
            _ => {
                generic_visit(self, tree, node);
                None
            }
        };
        if let Some(message) = take_raised() {
            tree.fail_with(Error::Index(message));
        }
        if tree.failed() {
            return None;
        }
        result
    }

    fn visit_pipeline(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let two = matches!(tree.kind(node), Ps1::Pipeline { elements } if elements.len() == 2);
        if two {
            let folded = self.try_fold_regex_pipeline(tree, node);
            if tree.failed() {
                return None;
            }
            let output = pipeline_output(tree, folded);
            if let Some(result) = substituted(tree, node, output, &[], None::<&Variables>, None) {
                return Some(result);
            }
        }
        generic_visit(self, tree, node);
        None
    }

    /// `_try_fold_regex_pipeline`.
    fn try_fold_regex_pipeline(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let Ps1::Pipeline { elements } = tree.kind(node) else { return None };
        let expression = |e: NodeId| match tree.kind(e) {
            Ps1::PipelineElement { expression, .. } => *expression,
            _ => None,
        };
        let first = expression(elements[0]);
        let second = expression(elements[1]);
        let first = first?;
        if !matches!(tree.kind(first), Ps1::InvokeMember { .. }) || !is_static_regex_call(tree, first) {
            return None;
        }
        let member = get_member_name(tree, first)?;
        let second = second?;
        let cache = model_cache(&mut self.state, tree, node);
        let world = cache.with(|c| c.closed_world(tree));
        if tree.failed() {
            return None;
        }
        let sb = extract_foreach_scriptblock(tree, second, world.shadowed_names())?;
        if !foreach_extracts_value(tree, sb) {
            return None;
        }
        fold_regex_call_result(tree, first, &pystr::lower(&member))
    }

    fn visit_member_access(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let member = get_member_name(tree, node)?;
        let Ps1::MemberAccess { object, .. } = tree.kind(node) else { return None };
        let obj = (*object)?;
        if let Some(shaped) = self.fold_shape_member(tree, node, obj, &member) {
            return Some(shaped);
        }
        if tree.failed() {
            return None;
        }
        let owner = type_of(&read(tree, Some(obj)));
        if let Some(owner) = &owner {
            if pystr::lower(&member) == "pstypenames" {
                if let Some(names) = type_names(owner) {
                    let elements: Vec<NodeId> = names.iter().map(|n| make_string_literal(tree, n)).collect();
                    return Some(tree.add(Ps1::ArrayLiteral { elements }));
                }
            }
            if self.lacks_the_member(tree, owner, &member, node) {
                return Some(tree.add(Ps1::variable("Null")));
            }
        }
        self.try_fold_regex_member_access(tree, node, &member)
    }

    /// `_lacks_the_member`.
    fn lacks_the_member(&mut self, tree: &mut Ps1Tree, owner: &TypeName, member: &str, node: NodeId) -> bool {
        if !matches!(member_record(owner, member), Err(MemberLookup::Absent)) {
            return false;
        }
        match &self.world {
            Some(world) if world.closed_at(tree, node) => {}
            _ => return false,
        }
        !self.strict_v2_may_be_in_force(tree, node)
    }

    /// `_fold_shape_member`.
    fn fold_shape_member(&mut self, tree: &mut Ps1Tree, node: NodeId, obj: NodeId, member: &str) -> Option<NodeId> {
        let name = pystr::lower(member);
        if !SHAPE_MEMBERS.contains(&name.as_str()) {
            return None;
        }
        if let Some(array) = unwrap_to_array_literal(tree, obj) {
            let elements = match tree.kind(array) {
                Ps1::ArrayLiteral { elements } => elements.clone(),
                _ => Vec::new(),
            };
            let count = if name == "rank" { 1 } else { elements.len() };
            let carried = integer(tree, count);
            return self.selected(tree, Some(Selection { carried: Some(carried), dropped: elements }));
        }
        let fact = read(tree, Some(obj));
        if name == "rank" {
            return None;
        }
        if fact.is_null() {
            return if self.strict_v2_may_be_in_force(tree, node) { None } else { Some(integer(tree, 0)) };
        }
        let Fact::Constant(constant) = &fact else { return None };
        if let Payload::Tuple(items) = &constant.payload {
            let carried = integer(tree, items.len());
            return self.selected(tree, Some(Selection { carried: Some(carried), dropped: vec![obj] }));
        }
        if name == "length" {
            if let Some(text) = text_of(&fact) {
                return Some(integer(tree, pystr::len(&text)));
            }
        }
        if self.strict_v2_may_be_in_force(tree, node) {
            return None;
        }
        Some(integer(tree, 1))
    }

    /// `_strict_v2_may_be_in_force`.
    fn strict_v2_may_be_in_force(&mut self, tree: &mut Ps1Tree, node: NodeId) -> bool {
        let cache = model_cache(&mut self.state, tree, node);
        let faults = cache.with(|c| c.faults(tree));
        if tree.failed() {
            return true;
        }
        faults.strict_mode_v2_may_be_in_force(tree)
    }

    /// `_try_fold_regex_member_access`.
    fn try_fold_regex_member_access(&mut self, tree: &mut Ps1Tree, node: NodeId, member: &str) -> Option<NodeId> {
        let mut chain: Vec<String> = vec![member.to_string()];
        let mut inner = match tree.kind(node) {
            Ps1::MemberAccess { object, .. } => *object,
            _ => None,
        };
        while let Some(i) = inner {
            let Ps1::MemberAccess { object, .. } = tree.kind(i) else { break };
            let object = *object;
            chain.push(get_member_name(tree, i)?);
            inner = object;
        }
        chain.reverse();
        let inner = inner?;
        if !matches!(tree.kind(inner), Ps1::InvokeMember { .. }) || !is_static_regex_call(tree, inner) {
            return None;
        }
        let normalized: Vec<String> = chain.iter().map(|c| pystr::lower(c)).collect();
        if normalized.last().map(String::as_str) != Some("value") {
            return None;
        }
        if normalized[..normalized.len() - 1].iter().any(|c| c != "groups" && c != "captures") {
            return None;
        }
        let Ps1::InvokeMember { member: None, member_name, .. } = tree.kind(inner) else { return None };
        let call_member = pystr::lower(member_name);
        let result = fold_regex_call_result(tree, inner, &call_member);
        member_enumeration(tree, result)
    }

    fn visit_unary_expression(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let Ps1::UnaryExpression { operator, operand, .. } = tree.kind(node) else { return None };
        let operand = (*operand)?;
        let op = pystr::lower(operator);
        if op == "-join" {
            if let Some(result) = try_join_regex_matches(tree, operand) {
                return Some(result);
            }
            let parts = collect_texts(tree, Some(operand))?;
            return Some(make_string_literal(tree, &parts.concat()));
        }
        if matches!(op.as_str(), "+" | "-" | "-bnot" | "-not" | "!") {
            let outcome = apply_unary(&op, &read_operand(tree, Some(operand)));
            return folded(tree, outcome);
        }
        None
    }

    fn visit_range_expression(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        if tree.parent(node).is_some_and(|p| matches!(tree.kind(p), Ps1::RangeExpression { .. })) {
            return None;
        }
        let Ps1::RangeExpression { start, end } = tree.kind(node) else { return None };
        let (start, end) = (*start, *end);
        let a = integer_of(&read(tree, start));
        let b = integer_of(&read(tree, end));
        let (a, b) = (a?, b?);
        let count = (&b - &a).abs() + 1;
        if count > BigInt::from(MAX_RANGES_EXPAND) {
            return None;
        }
        if !is_fault_free(tree, Some(node)) {
            return None;
        }
        let up = b >= a;
        let mut elements = Vec::new();
        let mut v = a.clone();
        loop {
            elements.push(integer(tree, &v));
            if v == b {
                break;
            }
            if up {
                v += 1;
            } else {
                v -= 1;
            }
        }
        Some(tree.add(Ps1::ArrayLiteral { elements }))
    }

    /// `_selected`.
    fn selected(&mut self, tree: &mut Ps1Tree, selection: Option<Selection>) -> Option<NodeId> {
        let selection = selection?;
        let world = self.world.clone()?;
        if !selection.dropped.iter().all(|&part| may_be_dropped(tree, part, &world)) {
            return None;
        }
        selection.carried
    }

    fn visit_index_expression(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let Ps1::IndexExpression { object, index } = tree.kind(node) else { return None };
        let (object, index) = (*object, *index);
        let (object, index) = (object?, index?);
        if matches!(tree.kind(object), Ps1::HashLiteral { .. }) {
            let selection = lookup_hashtable(tree, object, index);
            return self.selected(tree, selection);
        }
        let indices = resolve_index_values(tree, index)?;
        if let Some(text) = text_of(&read(tree, Some(object))) {
            let selection = index_into_string(tree, &text, &indices);
            return self.selected(tree, selection);
        }
        if let Some(array) = unwrap_to_array_literal(tree, object) {
            let selection = index_into_array(tree, array, &indices);
            return self.selected(tree, selection);
        }
        None
    }

    fn visit_invoke_member(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let member_name = get_member_name(tree, node)?;
        let lower = pystr::lower(&member_name);
        if let Some(result) = self.try_fold_instance_method(tree, node, &lower) {
            return Some(result);
        }
        if tree.failed() {
            return None;
        }
        self.try_fold_static_method(tree, node, &lower)
    }

    /// `_try_fold_instance_method`.
    fn try_fold_instance_method(&mut self, tree: &mut Ps1Tree, node: NodeId, lower: &str) -> Option<NodeId> {
        let Ps1::InvokeMember { object, arguments, .. } = tree.kind(node) else { return None };
        let (object, arguments) = (*object, arguments.clone());
        let receiver = read(tree, object);
        let owner = type_of(&receiver)?;
        if lower == "tochararray" && arguments.is_empty() && owner == string_type() {
            if let Some(text) = text_of(&receiver) {
                let literal = make_string_literal(tree, &text);
                return Some(tree.add(Ps1::CastExpression { type_name: "char[]".into(), operand: Some(literal) }));
            }
        }
        // `_try_fold_instance_method`, `_method_arguments`, `instance_overloads`, `_overloads`,
        // `type_members`, `_member_surface`, `resolve_type`, `_canonical_type_name`, `definition`.
        if !tree.probe(9) {
            return None;
        }
        let arguments = method_arguments(tree, &owner, lower, &arguments)?;
        let Some(text) = text_of(&receiver) else {
            return value_to_string(tree, &receiver, lower, &arguments);
        };
        let result = match apply_string_method(&text, lower, &arguments) {
            Ok(result) => result,
            Err(MethodError::StringMethod) => return None,
            Err(MethodError::Type) => {
                tree.fail_with(Error::Type(format!("bad argument to the string method {}", lower)));
                return None;
            }
        };
        Some(match result {
            MethodValue::Str(s) => make_string_literal(tree, &s),
            MethodValue::Bool(b) => bool_literal(tree, b),
            MethodValue::Int(i) => integer(tree, i),
            MethodValue::List(parts) => {
                let elements: Vec<NodeId> = parts.iter().map(|p| make_string_literal(tree, p)).collect();
                tree.add(Ps1::ArrayLiteral { elements })
            }
        })
    }

    /// `_may_answer_a_default_for`.
    fn may_answer_a_default_for(&self, name: &str) -> bool {
        match &self.model {
            None => true,
            Some(model) => !stores_the_environment_name(name, model),
        }
    }

    /// `_try_fold_static_method`.
    fn try_fold_static_method(&mut self, tree: &mut Ps1Tree, node: NodeId, lower: &str) -> Option<NodeId> {
        if is_static_type_call(tree, node, "system.convert") {
            return self.try_fold_convert(tree, node, lower);
        }
        let arguments = arguments_of(tree, node);
        if let Some(encoding_name) = detect_encoding_chain(tree, node) {
            if arguments.len() == 1 {
                if let Some(raw_bytes) = collect_byte_array(tree, Some(arguments[0])) {
                    let decoded = dotnet_decoded(&encoding_name, &raw_bytes)?;
                    return Some(make_string_literal(tree, &decoded));
                }
            }
        }
        if is_static_type_call(tree, node, "system.string") && (lower == "concat" || lower == "join") {
            let facts: Vec<Fact> = arguments.iter().map(|&a| read(tree, Some(a))).collect();
            return render(tree, &string_static(lower, &facts, &DEFAULT_SETTINGS));
        }
        if is_static_regex_call(tree, node) && lower == "replace" {
            return handle_regex_replace(tree, node);
        }
        if is_static_type_call(tree, node, "system.bitconverter") && lower == "tostring" {
            return try_fold_bitconverter_tostring(tree, node);
        }
        if is_static_type_call(tree, node, "system.environment") && lower == "getenvironmentvariable" && arguments.len() == 1 {
            if let Some(name) = coerced_text(&read(tree, Some(arguments[0]))) {
                if let Some(value) = env_constant(&pystr::lower(&name)) {
                    if self.may_answer_a_default_for(&name) {
                        return Some(make_string_literal(tree, &value));
                    }
                }
            }
        }
        None
    }

    /// `_try_fold_convert`.
    fn try_fold_convert(&mut self, tree: &mut Ps1Tree, node: NodeId, lower: &str) -> Option<NodeId> {
        let arguments = arguments_of(tree, node);
        if lower == "frombase64string" && arguments.len() == 1 {
            let fact = read(tree, Some(arguments[0]));
            return render(tree, &convert_method(lower, &[fact]));
        }
        if let Some(target) = convert_int_method(lower) {
            return fold_convert_int(tree, node, &target);
        }
        if lower == "tochar" {
            return fold_convert_char(tree, node);
        }
        None
    }

    fn visit_binary_expression(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let Ps1::BinaryExpression { operator, .. } = tree.kind(node) else { return None };
        let op = pystr::lower(operator);
        if let Some(result) = self.folded_operator(tree, node, &op) {
            return Some(result);
        }
        if tree.failed() {
            return None;
        }
        self.spelled_as_text(tree, node, &op)
    }

    fn operands(tree: &Ps1Tree, node: NodeId) -> (Option<NodeId>, Option<NodeId>) {
        match tree.kind(node) {
            Ps1::BinaryExpression { left, right, .. } => (*left, *right),
            _ => (None, None),
        }
    }

    /// `_folded_operator`.
    fn folded_operator(&mut self, tree: &mut Ps1Tree, node: NodeId, op: &str) -> Option<NodeId> {
        match op {
            "-f" => self.handle_format(tree, node),
            "+" => {
                if let Some(result) = Self::handle_arithmetic(tree, node, op) {
                    return Some(result);
                }
                self.handle_concat(tree, node)
            }
            "*" => Self::handle_multiplication(tree, node),
            "-join" => Self::handle_binary_join(tree, node),
            "-replace" | "-creplace" | "-ireplace" => Self::handle_binary_replace(tree, node, op),
            "-split" | "-csplit" | "-isplit" => Self::handle_binary_split(tree, node, op),
            "-is" | "-isnot" => Self::handle_type_test(tree, node, op),
            // `_handle_comparison(node, op) or _handle_arithmetic(node, op)`: both ask `apply`
            // the same question.
            _ => Self::handle_arithmetic(tree, node, op),
        }
    }

    /// `_spelled_as_text`.
    fn spelled_as_text(&mut self, tree: &mut Ps1Tree, node: NodeId, op: &str) -> Option<NodeId> {
        if !TEXT_OPERATORS.contains(&op) {
            return None;
        }
        // `_spelled_as_text`, `_as_text`, `read`, `_array`, `_collected`, a generator, `_pinned`,
        // `read`, the constructor (measured on an array operand).
        if !tree.probe(9) {
            return None;
        }
        let mut changed = false;
        for field in ["left", "right"] {
            let operand = tree.child(node, field);
            let spelled = as_text(tree, operand);
            if tree.failed() {
                return None;
            }
            if let Some(spelled) = spelled {
                if substitute_field(tree, node, field, Some(spelled)) {
                    changed = true;
                }
            }
        }
        let (_, right) = Self::operands(tree, node);
        if let Some(right) = right {
            if let Ps1::ArrayLiteral { elements } = tree.kind(right) {
                let old = elements.clone();
                let mut new = Vec::with_capacity(old.len());
                for &element in &old {
                    let spelled = as_text(tree, Some(element));
                    if tree.failed() {
                        return None;
                    }
                    new.push(spelled.unwrap_or(element));
                }
                if new.iter().zip(&old).any(|(n, o)| n != o) {
                    changed = substitute_list(tree, right, "elements", new) || changed;
                }
            }
        }
        if !changed {
            return None;
        }
        self.mark_changed(tree);
        Some(node)
    }

    /// `_handle_arithmetic` (and `_handle_comparison`, which is the same question).
    fn handle_arithmetic(tree: &mut Ps1Tree, node: NodeId, op: &str) -> Option<NodeId> {
        // The deepest frames of the reference below the handler, measured: `_folded_operator`,
        // `_handle_arithmetic`, then `_folded`, `render`, `make_string_literal` and the four frames
        // of a node's constructor, or for a numeral operand `read_operand`, `_folded_numeral`,
        // `read`, `_numeral`, `_decimal_numeral`, `_widest_needed` and a constructor that the
        // recursion limit meets one frame deeper still (calibrated on `1 + 1 + ...`).
        let (left, right) = Self::operands(tree, node);
        let numeral = [left, right].into_iter().flatten().any(|o| tree.kind(o).is_numeral());
        if !tree.probe(if numeral { 10 } else { 9 }) {
            return None;
        }
        let outcome = apply(op, &read_operand(tree, left), &read_operand(tree, right));
        folded(tree, outcome)
    }

    /// `_handle_multiplication`.
    fn handle_multiplication(tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let (left, right) = Self::operands(tree, node);
        let outcome = apply("*", &read_operand(tree, left), &read_operand(tree, right));
        if let Fact::Constant(c) = &outcome.value {
            if let Payload::Str(s) = &c.payload {
                if pystr::len(s) > MAX_STRING_EXPAND {
                    return None;
                }
            }
        }
        folded(tree, outcome)
    }

    /// `_handle_type_test`.
    fn handle_type_test(tree: &mut Ps1Tree, node: NodeId, op: &str) -> Option<NodeId> {
        let (left, right) = Self::operands(tree, node);
        let Ps1::TypeExpression { name } = tree.kind(right?) else { return None };
        let name = name.clone();
        let verdict = type_test(&read_operand(tree, left), name.as_str())?;
        Some(bool_literal(tree, if op == "-is" { verdict } else { !verdict }))
    }

    /// `_handle_format`.
    fn handle_format(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // `_folded_operator`, `_handle_format`, `coerced_text`, `convert`, `convert_by_the_grid`,
        // `_grid_type`, `_is_array`, `_elements` (measured).
        if !tree.probe(8) {
            return None;
        }
        let (left, right) = Self::operands(tree, node);
        let template = coerced_text(&read(tree, left));
        let arguments = format_arguments(&read(tree, right));
        let (template, arguments) = (template?, arguments?);
        let result = format_text(&template, &arguments)?;
        Some(make_string_literal(tree, &result))
    }

    /// `_handle_concat`.
    fn handle_concat(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if let Some(appended) = Self::appended_to_array(tree, node) {
            return Some(appended);
        }
        if let Some(parent) = tree.parent(node) {
            if let Ps1::BinaryExpression { left, operator, .. } = tree.kind(parent) {
                if operator == "+" && *left == Some(node) {
                    return None;
                }
            }
        }
        let (left, right) = Self::operands(tree, node);
        let left_str = text_of(&read(tree, left));
        if let (Some(right), Some(text)) = (right, &left_str) {
            if matches!(tree.kind(right), Ps1::Variable { .. }) {
                return Some(variable_string_to_expandable(tree, right, text, false));
            }
        }
        let right_str = text_of(&read(tree, right));
        if let (Some(left), Some(text)) = (left, &right_str) {
            if matches!(tree.kind(left), Ps1::Variable { scope: ScopeModifier::Env, .. }) {
                return Some(variable_string_to_expandable(tree, left, text, true));
            }
        }
        None
    }

    /// `_appended_to_array`.
    fn appended_to_array(tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let (left, right) = Self::operands(tree, node);
        let left = left?;
        let Ps1::ArrayLiteral { elements } = tree.kind(left) else { return None };
        let mut all = elements.clone();
        let right = read(tree, Some(right?));
        let tail = elements_of(&right).unwrap_or_else(|| vec![right.clone()]);
        for element in &tail {
            all.push(render(tree, element)?);
        }
        Some(tree.add(Ps1::ArrayLiteral { elements: all }))
    }

    /// `_handle_binary_join`.
    fn handle_binary_join(tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // As `_handle_format` (measured).
        if !tree.probe(8) {
            return None;
        }
        let (left, right) = Self::operands(tree, node);
        let separator = coerced_text(&read(tree, right))?;
        let parts = collect_texts(tree, left)?;
        Some(make_string_literal(tree, &parts.join(&separator)))
    }

    /// `_handle_binary_replace`.
    fn handle_binary_replace(tree: &mut Ps1Tree, node: NodeId, op: &str) -> Option<NodeId> {
        let (left, right) = Self::operands(tree, node);
        let haystack = coerced_text(&read(tree, left))?;
        let Ps1::ArrayLiteral { elements } = tree.kind(right?) else { return None };
        if elements.len() != 2 {
            return None;
        }
        let (a, b) = (elements[0], elements[1]);
        let needle = coerced_text(&read(tree, Some(a)));
        let insert = coerced_text(&read(tree, Some(b)));
        let (needle, insert) = (needle?, insert?);
        let flags = if op != "-creplace" { strre::IGNORECASE } else { 0 };
        let result = dotnet_regex_replace(&needle, &insert, &haystack, flags).ok()?;
        Some(make_string_literal(tree, &result))
    }

    /// `_handle_binary_split`.
    fn handle_binary_split(tree: &mut Ps1Tree, node: NodeId, op: &str) -> Option<NodeId> {
        let (left, right) = Self::operands(tree, node);
        let (left, right) = (left?, right?);
        let fact = split_operator(&read(tree, Some(left)), &read(tree, Some(right)), op == "-csplit");
        render(tree, &fact)
    }
}

/// `_variable_string_to_expandable`.
fn variable_string_to_expandable(tree: &mut Ps1Tree, var: NodeId, text: &str, var_first: bool) -> NodeId {
    let text_part = tree.add(Ps1::string(text));
    let parts = if var_first { vec![var, text_part] } else { vec![text_part, var] };
    tree.add(Ps1::ExpandableString { parts, raw: "\"\"".into() })
}

impl Transformer<Ps1> for ConstantFolding {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // `Ps1ConstantFolding.visit` and `Visitor.visit`.
        if !tree.enter(2) {
            return None;
        }
        let result = if self.entry {
            self.dispatch(tree, node)
        } else {
            self.entry = true;
            let cache = model_cache(&mut self.state, tree, node);
            let (world, model) = cache.with(|c| (c.world_reach(tree), c.model(tree)));
            let result = if tree.failed() {
                None
            } else {
                self.world = Some(world);
                self.model = Some(model);
                self.dispatch(tree, node)
            };
            self.entry = false;
            result
        };
        tree.leave(2);
        result
    }
}

/// The transformer class `Ps1ConstantFolding`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1ConstantFolding", || Box::new(ConstantFolding::new()))
}
