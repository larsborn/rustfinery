//! The AutoIt3 value domain: a port of `refinery.lib.scripts.au3.analysis.values`. The kinds a
//! value can have, the coercions between them, and the result of every operator over known
//! values. A rule the reference does not pin is refused: the operator answers `None`.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::scripts::au3::ast;
use crate::scripts::au3::lexer::{encode_au3_string, is_line_break};
use crate::scripts::au3::limits::MAX_PIECE_SPELLING;
use crate::scripts::au3::model::*;
use crate::scripts::base::{pynum, pystr, NodeId};

pub const INT64_MIN: i64 = i64::MIN;
pub const INT64_MAX: i64 = i64::MAX;

/// The most decimal digits an int64 magnitude spells.
const INT64_DIGITS: usize = 19;

/// The names of the functions a script declares (`frozenset[str]`).
pub type Functions = HashSet<String>;

/// The text of a string value: code points, as a string of the reference is indexed.
pub type Text = Rc<Vec<char>>;

pub fn text_of(text: &str) -> Text {
    Rc::new(text.chars().collect())
}

pub fn string_of(text: &[char]) -> String {
    text.iter().collect()
}

/// `Kind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Kind {
    Int,
    Double,
    String,
    Bool,
    Binary,
    Array,
}

/// `Au3Value`: one AutoIt3 value, a kind and its payload.
#[derive(Clone, Debug)]
pub enum Au3Value {
    Int(i64),
    Double(f64),
    Str(Text),
    Bool(bool),
    Binary(Rc<Vec<u8>>),
    Array(Rc<Vec<Au3Value>>),
}

/// The equality of the frozen dataclass: the kind and the payload, compared the way the
/// reference compares them, so that a negative zero equals a positive one.
impl PartialEq for Au3Value {
    fn eq(&self, other: &Au3Value) -> bool {
        match (self, other) {
            (Au3Value::Int(a), Au3Value::Int(b)) => a == b,
            (Au3Value::Double(a), Au3Value::Double(b)) => a == b,
            (Au3Value::Str(a), Au3Value::Str(b)) => Rc::ptr_eq(a, b) || a == b,
            (Au3Value::Bool(a), Au3Value::Bool(b)) => a == b,
            (Au3Value::Binary(a), Au3Value::Binary(b)) => Rc::ptr_eq(a, b) || a == b,
            (Au3Value::Array(a), Au3Value::Array(b)) => Rc::ptr_eq(a, b) || a == b,
            _ => false,
        }
    }
}

impl Eq for Au3Value {}

impl Hash for Au3Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.kind().hash(state);
        match self {
            Au3Value::Int(v) => v.hash(state),
            Au3Value::Double(v) => (if *v == 0.0 { 0.0f64 } else { *v }).to_bits().hash(state),
            Au3Value::Str(v) => v.hash(state),
            Au3Value::Bool(v) => v.hash(state),
            Au3Value::Binary(v) => v.hash(state),
            Au3Value::Array(v) => v.hash(state),
        }
    }
}

impl Au3Value {
    pub fn kind(&self) -> Kind {
        match self {
            Au3Value::Int(_) => Kind::Int,
            Au3Value::Double(_) => Kind::Double,
            Au3Value::Str(_) => Kind::String,
            Au3Value::Bool(_) => Kind::Bool,
            Au3Value::Binary(_) => Kind::Binary,
            Au3Value::Array(_) => Kind::Array,
        }
    }

    /// A text that spells the kind and the payload exactly, as `repr` of the value does in the
    /// reference: two values with the same text are the same value, a negative zero apart from
    /// a positive one.
    pub fn repr_key(&self, out: &mut String) {
        match self {
            Au3Value::Int(v) => out.push_str(&format!("i{};", v)),
            Au3Value::Double(v) => out.push_str(&format!("d{:016x};", v.to_bits())),
            Au3Value::Str(v) => {
                out.push_str(&format!("s{}:", v.len()));
                out.extend(v.iter());
                out.push(';');
            }
            Au3Value::Bool(v) => out.push_str(if *v { "T;" } else { "F;" }),
            Au3Value::Binary(v) => {
                out.push('b');
                for byte in v.iter() {
                    out.push_str(&format!("{:02x}", byte));
                }
                out.push(';');
            }
            Au3Value::Array(v) => {
                out.push_str(&format!("a{}[", v.len()));
                for element in v.iter() {
                    element.repr_key(out);
                }
                out.push_str("];");
            }
        }
    }
}

pub fn of_int(value: i64) -> Au3Value {
    Au3Value::Int(value)
}

pub fn of_double(value: f64) -> Au3Value {
    Au3Value::Double(value)
}

pub fn of_string(value: &str) -> Au3Value {
    Au3Value::Str(text_of(value))
}

pub fn of_text(value: Vec<char>) -> Au3Value {
    Au3Value::Str(Rc::new(value))
}

pub fn of_bool(value: bool) -> Au3Value {
    Au3Value::Bool(value)
}

pub fn of_binary(value: Vec<u8>) -> Au3Value {
    Au3Value::Binary(Rc::new(value))
}

pub fn of_array(elements: Vec<Au3Value>) -> Au3Value {
    Au3Value::Array(Rc::new(elements))
}

/// A number of the reference: an `int` within the int64 range, or a `float`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number {
    Int(i64),
    Float(f64),
}

impl Number {
    pub fn as_f64(self) -> f64 {
        match self {
            Number::Int(v) => v as f64,
            Number::Float(v) => v,
        }
    }

    pub fn is_int(self) -> bool {
        matches!(self, Number::Int(_))
    }

    pub fn is_zero(self) -> bool {
        match self {
            Number::Int(v) => v == 0,
            Number::Float(v) => v == 0.0,
        }
    }

    /// The comparison of two numbers of the reference, which compares an `int` with a `float`
    /// exactly.
    pub fn compare(self, other: Number) -> Ordering {
        match (self, other) {
            (Number::Int(a), Number::Int(b)) => a.cmp(&b),
            (Number::Float(a), Number::Float(b)) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
            _ => {
                let convert = |n: Number| match n {
                    Number::Int(v) => pynum::Num::Int(BigInt::from(v)),
                    Number::Float(v) => pynum::Num::Float(v),
                };
                pynum::compare(&convert(self), &convert(other)).unwrap_or(Ordering::Equal)
            }
        }
    }
}

pub fn of_number(value: Number) -> Au3Value {
    match value {
        Number::Int(v) => of_int(v),
        Number::Float(v) => of_double(v),
    }
}

pub fn as_string(value: &Au3Value) -> Option<&Text> {
    match value {
        Au3Value::Str(text) => Some(text),
        _ => None,
    }
}

pub fn as_binary(value: &Au3Value) -> Option<&Rc<Vec<u8>>> {
    match value {
        Au3Value::Binary(data) => Some(data),
        _ => None,
    }
}

pub fn as_array(value: &Au3Value) -> Option<&Rc<Vec<Au3Value>>> {
    match value {
        Au3Value::Array(elements) => Some(elements),
        _ => None,
    }
}

/// `format_double`: the text AutoIt prints a double as, `%.15g`.
pub fn format_double(value: f64) -> Option<String> {
    if !value.is_finite() {
        return None;
    }
    crate::format::pyformat::format_float(value, ".15g").ok()
}

pub fn hex_upper(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{:02X}", byte));
    }
    out
}

/// `to_string`: the string a value becomes under `&`, `String`, and the boolean mode of `==`.
pub fn to_string(value: &Au3Value) -> Option<Text> {
    match value {
        Au3Value::Int(v) => Some(text_of(&v.to_string())),
        Au3Value::Double(v) => format_double(*v).map(|t| text_of(&t)),
        Au3Value::Str(v) => Some(v.clone()),
        Au3Value::Bool(v) => Some(text_of(if *v { "True" } else { "False" })),
        Au3Value::Binary(v) => Some(text_of(&format!("0x{}", hex_upper(v)))),
        Au3Value::Array(_) => None,
    }
}

fn is_ascii_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// `_prefix_number`: the number AutoIt reads off the front of a text.
fn prefix_number(text: &[char]) -> Option<Number> {
    let length = text.len();
    let mut i = 0;
    while i < length && matches!(text[i], ' ' | '\t' | '\r' | '\n' | '\x0c' | '\x0b') {
        i += 1;
    }
    let start = i;
    if i < length && matches!(text[i], '+' | '-') {
        i += 1;
    }
    if i + 1 < length && text[i] == '0' && matches!(text[i + 1], 'x' | 'X') {
        let mut end = i + 2;
        while end < length && text[end].is_ascii_hexdigit() {
            end += 1;
        }
        if end > i + 2 {
            let digits: String = text[i + 2..end].iter().collect();
            let value = BigInt::parse_bytes(digits.as_bytes(), 16)?;
            let value = value.to_i64()?;
            return Some(Number::Int(if text[start] == '-' { -value } else { value }));
        }
    }
    let mut j = i;
    while j < length && is_ascii_digit(text[j]) {
        j += 1;
    }
    let mut k = j;
    if k < length && text[k] == '.' && k + 1 < length && is_ascii_digit(text[k + 1]) {
        k += 1;
        while k < length && is_ascii_digit(text[k]) {
            k += 1;
        }
    }
    if k == j && k == i {
        return Some(Number::Int(0));
    }
    if k < length && matches!(text[k], 'e' | 'E') {
        let mut peek = k + 1;
        if peek < length && matches!(text[peek], '+' | '-') {
            peek += 1;
        }
        if peek < length && is_ascii_digit(text[peek]) {
            while peek < length && is_ascii_digit(text[peek]) {
                peek += 1;
            }
            k = peek;
        }
    }
    let matched: String = text[start..k].iter().collect();
    if matched.contains(['.', 'e', 'E']) {
        let result: f64 = matched.parse().ok()?;
        return if result.is_finite() { Some(Number::Float(result)) } else { None };
    }
    let negative = matched.starts_with('-');
    let digits = matched.trim_start_matches(['+', '-']).trim_start_matches('0');
    if digits.len() > INT64_DIGITS {
        return None;
    }
    let magnitude: i128 = if digits.is_empty() { 0 } else { digits.parse().ok()? };
    let result = if negative { -magnitude } else { magnitude };
    i64::try_from(result).ok().map(Number::Int)
}

/// `to_number`: the number a value coerces to under arithmetic.
pub fn to_number(value: &Au3Value) -> Option<Number> {
    match value {
        Au3Value::Int(v) => Some(Number::Int(*v)),
        Au3Value::Double(v) => Some(Number::Float(*v)),
        Au3Value::Bool(v) => Some(Number::Int(*v as i64)),
        Au3Value::Str(v) => prefix_number(v),
        _ => None,
    }
}

fn left_operand(value: &Au3Value) -> Option<Number> {
    match value {
        Au3Value::Bool(v) => Some(Number::Float(if *v { 1.0 } else { 0.0 })),
        _ => to_number(value),
    }
}

fn right_operand(value: &Au3Value) -> Option<Number> {
    match value {
        Au3Value::Int(_) | Au3Value::Double(_) => to_number(value),
        Au3Value::Bool(_) | Au3Value::Str(_) => to_number(value).map(|n| Number::Float(n.as_f64())),
        _ => None,
    }
}

/// `to_bool`.
pub fn to_bool(value: &Au3Value) -> Option<bool> {
    match value {
        Au3Value::Bool(v) => Some(*v),
        Au3Value::Str(v) => Some(!v.is_empty()),
        Au3Value::Int(v) => Some(*v != 0),
        Au3Value::Double(v) => Some(*v != 0.0),
        _ => None,
    }
}

/// `truthy`: whether a value decides a condition.
pub fn truthy(value: &Au3Value) -> Option<bool> {
    match value {
        Au3Value::Bool(v) => Some(*v),
        Au3Value::Str(v) => Some(!v.is_empty()),
        Au3Value::Binary(v) => Some(!v.is_empty()),
        Au3Value::Int(v) => Some(*v != 0),
        Au3Value::Double(v) => Some(*v != 0.0),
        Au3Value::Array(_) => None,
    }
}

/// `of_int_result`: an int the interpreter would hand back for arithmetic, `None` outside the
/// int64 range.
pub fn of_int_result(result: i128) -> Option<Au3Value> {
    i64::try_from(result).ok().map(of_int)
}

pub fn of_double_result(result: f64) -> Option<Au3Value> {
    if !result.is_finite() {
        return None;
    }
    Some(of_double(result))
}

fn is_ascii_text(text: &[char]) -> bool {
    text.iter().all(|c| c.is_ascii())
}

fn lower_ascii(text: &[char]) -> Vec<char> {
    text.iter().map(|c| c.to_ascii_lowercase()).collect()
}

/// `compare`: the result of comparing two known values, or `None` where the comparison is
/// refused.
pub fn compare(operator: &str, left: &Au3Value, right: &Au3Value) -> Option<Au3Value> {
    if matches!(left, Au3Value::Binary(_) | Au3Value::Array(_)) || matches!(right, Au3Value::Binary(_) | Au3Value::Array(_)) {
        return None;
    }
    compare_values(operator, left, right).map(of_bool)
}

fn compare_values(operator: &str, left: &Au3Value, right: &Au3Value) -> Option<bool> {
    let either_bool = matches!(left, Au3Value::Bool(_)) || matches!(right, Au3Value::Bool(_));
    if matches!(operator, "=" | "==" | "<>") {
        if let (Au3Value::Str(one), Au3Value::Str(two)) = (left, right) {
            if operator == "==" {
                return Some(one == two);
            }
            if !is_ascii_text(one) || !is_ascii_text(two) {
                return None;
            }
            // The reference answers here for `<>` as well, without negating.
            return Some(lower_ascii(one) == lower_ascii(two));
        }
        let equal = if either_bool {
            if operator == "==" {
                let one = to_string(left)?;
                let two = to_string(right)?;
                return Some(one == two);
            }
            to_bool(left)? == to_bool(right)?
        } else {
            let one = to_number(left)?;
            let two = to_number(right)?;
            one.compare(two) == Ordering::Equal
        };
        return Some(if operator == "<>" { !equal } else { equal });
    }
    if either_bool {
        return None;
    }
    let ordering = if let (Au3Value::Str(one), Au3Value::Str(two)) = (left, right) {
        if !is_ascii_text(one) || !is_ascii_text(two) {
            return None;
        }
        lower_ascii(one).cmp(&lower_ascii(two))
    } else {
        let one = to_number(left)?;
        let two = to_number(right)?;
        one.compare(two)
    };
    Some(match operator {
        "<" => ordering == Ordering::Less,
        ">" => ordering == Ordering::Greater,
        "<=" => ordering != Ordering::Greater,
        _ => ordering != Ordering::Less,
    })
}

/// `one / two` of the reference for two numbers, the divisor not zero.
fn true_division(one: Number, two: Number) -> Option<f64> {
    match (one, two) {
        (Number::Int(a), Number::Int(b)) => {
            match pynum::truediv(&pynum::Num::Int(BigInt::from(a)), &pynum::Num::Int(BigInt::from(b))) {
                Ok(pynum::Num::Float(f)) => Some(f),
                _ => None,
            }
        }
        _ => Some(one.as_f64() / two.as_f64()),
    }
}

/// `apply_binary`: the result of a binary operator over two known values, or `None` where the
/// operator is refused.
pub fn apply_binary(operator: &str, left: &Au3Value, right: &Au3Value) -> Option<Au3Value> {
    if operator == "&" {
        return concatenate(left, right);
    }
    if operator == "and" || operator == "or" {
        let one = truthy(left)?;
        let two = truthy(right)?;
        return Some(of_bool(if operator == "and" { one && two } else { one || two }));
    }
    let one = left_operand(left)?;
    let two = right_operand(right)?;
    match operator {
        "+" | "-" | "*" => {
            if let (Number::Int(a), Number::Int(b)) = (one, two) {
                let (a, b) = (a as i128, b as i128);
                return of_int_result(match operator {
                    "+" => a + b,
                    "-" => a - b,
                    _ => a * b,
                });
            }
            let (a, b) = (one.as_f64(), two.as_f64());
            of_double_result(match operator {
                "+" => a + b,
                "-" => a - b,
                _ => a * b,
            })
        }
        "/" => {
            if two.is_zero() {
                return None;
            }
            of_double_result(true_division(one, two)?)
        }
        "^" => {
            let base = one.as_f64();
            let negative = match one {
                Number::Int(v) => v < 0,
                Number::Float(v) => v < 0.0,
            };
            if negative {
                if let Number::Float(exponent) = two {
                    if exponent != exponent.trunc() {
                        return None;
                    }
                }
            }
            let exponent = two.as_f64();
            // `math.pow` raises where the result is infinite or undefined, and the reference
            // refuses there.
            let result = base.powf(exponent);
            if base == 0.0 && exponent < 0.0 {
                return None;
            }
            of_double_result(result)
        }
        _ => None,
    }
}

fn concatenate(left: &Au3Value, right: &Au3Value) -> Option<Au3Value> {
    if let (Au3Value::Binary(one), Au3Value::Binary(two)) = (left, right) {
        let mut data = Vec::with_capacity(one.len() + two.len());
        data.extend_from_slice(one);
        data.extend_from_slice(two);
        return Some(of_binary(data));
    }
    let (one, two) = if matches!(right, Au3Value::Binary(_)) {
        match left {
            Au3Value::Str(one) => (one.clone(), to_string(right)?),
            _ => return None,
        }
    } else {
        if matches!(left, Au3Value::Binary(_)) {
            return None;
        }
        (to_string(left)?, to_string(right)?)
    };
    let mut text = Vec::with_capacity(one.len() + two.len());
    text.extend_from_slice(&one);
    text.extend_from_slice(&two);
    Some(of_text(text))
}

/// `apply_unary`.
pub fn apply_unary(operator: &str, operand: &Au3Value) -> Option<Au3Value> {
    if operator == "not" {
        return truthy(operand).map(|verdict| of_bool(!verdict));
    }
    let number = left_operand(operand)?;
    match operator {
        "+" => Some(of_number(number)),
        "-" => match number {
            Number::Int(v) => of_int_result(-(v as i128)),
            Number::Float(v) => of_double_result(-v),
        },
        _ => None,
    }
}

/// The memo of literal attempts a caller may hold for as long as its tree stands.
pub type Literals = HashMap<NodeId, Option<Au3Value>>;

/// `literal_value`: the value an expression holds when it is nothing but a literal shape.
pub fn literal_value(tree: &mut Au3Tree, expression: Option<NodeId>, functions: &Functions, memo: Option<&mut Literals>) -> Option<Au3Value> {
    let expression = expression?;
    if !tree.enter(1) {
        return None;
    }
    let value = match memo {
        None => literal_shape(tree, expression, functions, None),
        Some(memo) => match memo.get(&expression) {
            Some(known) => known.clone(),
            None => {
                let value = literal_shape(tree, expression, functions, Some(memo));
                if !tree.failed() {
                    memo.insert(expression, value.clone());
                }
                value
            }
        },
    };
    tree.leave(1);
    value
}

fn literal_shape(tree: &mut Au3Tree, expression: NodeId, functions: &Functions, mut memo: Option<&mut Literals>) -> Option<Au3Value> {
    if !tree.enter(1) {
        return None;
    }
    let result = (|| {
        let node = ast::unwrap_parens(tree, Some(expression))?;
        // A literal leaf constructs its value: the `of_*` helper and the dataclass `__init__`.
        if matches!(
            tree.kind(node),
            Au3::IntLiteral { .. } | Au3::FloatLiteral { .. } | Au3::StringLiteral { .. } | Au3::BooleanLiteral { .. } | Au3::Macro { .. }
        ) && !tree.probe(2)
        {
            return None;
        }
        match tree.kind(node) {
            Au3::IntLiteral { value, .. } => Some(of_int(*value)),
            Au3::FloatLiteral { value, .. } => {
                if !value.is_finite() {
                    return None;
                }
                Some(of_double(*value))
            }
            Au3::StringLiteral { value, .. } => Some(of_string(value)),
            Au3::BooleanLiteral { value } => Some(of_bool(*value)),
            Au3::Macro { name, .. } => macro_constant(name).map(of_string),
            Au3::BinaryExpression { operator, left, right } => {
                if *operator != "&" || left.is_none() || right.is_none() {
                    return None;
                }
                let (left, right) = (*left, *right);
                let one = literal_value(tree, left, functions, memo.as_deref_mut());
                let two = literal_value(tree, right, functions, memo.as_deref_mut());
                let (one, two) = (one?, two?);
                // `apply_binary`, `_concatenate`, `to_string` / `of_string` and `__init__`.
                if !tree.probe(4) {
                    return None;
                }
                apply_binary("&", &one, &two)
            }
            Au3::Call { .. } => character_literal(tree, node, functions).or_else(|| binary_literal(tree, node, functions)),
            Au3::UnaryExpression { operator, operand } => {
                if *operator != "-" || operand.is_none() {
                    return None;
                }
                let operand = *operand;
                let inner = literal_value(tree, operand, functions, memo.as_deref_mut())?;
                apply_unary("-", &inner)
            }
            Au3::ArrayLiteral { elements } => {
                let elements = elements.clone();
                let mut values = Vec::with_capacity(elements.len());
                for element in elements {
                    values.push(literal_value(tree, Some(element), functions, memo.as_deref_mut())?);
                }
                Some(of_array(values))
            }
            _ => None,
        }
    })();
    tree.leave(1);
    result
}

/// `MACRO_CONSTANTS`: the macros that are the same in every run of every script.
pub fn macro_constant(name: &str) -> Option<&'static str> {
    match name {
        "cr" => Some("\r"),
        "lf" => Some("\n"),
        "crlf" => Some("\r\n"),
        "tab" => Some("\t"),
        _ => None,
    }
}

fn sole_argument(tree: &Au3Tree, call: NodeId) -> Option<NodeId> {
    match tree.arguments(call) {
        [argument] => ast::unwrap_parens(tree, Some(*argument)),
        _ => None,
    }
}

fn character_literal(tree: &Au3Tree, call: NodeId, functions: &Functions) -> Option<Au3Value> {
    let callee = ast::direct_callee_name(tree, call)?;
    if tree.arguments(call).len() != 1 {
        return None;
    }
    let Au3::IntLiteral { value, .. } = tree.kind(sole_argument(tree, call)?) else { return None };
    let code = *value;
    match callee {
        "chr" => {
            if code != 0 || functions.contains("chr") {
                return None;
            }
            Some(of_string("\0"))
        }
        "chrw" => {
            if functions.contains("chrw") {
                return None;
            }
            if !((0xD800..=0xDFFF).contains(&code) || code == 0x2028 || code == 0x2029) {
                return None;
            }
            Some(of_text(vec![pystr::chr(code as u32)?]))
        }
        _ => None,
    }
}

fn binary_literal(tree: &Au3Tree, call: NodeId, functions: &Functions) -> Option<Au3Value> {
    if functions.contains("binary") {
        return None;
    }
    if ast::direct_callee_name(tree, call)? != "binary" {
        return None;
    }
    if tree.arguments(call).len() != 1 {
        return None;
    }
    let digits: Vec<char> = tree.string_value(sole_argument(tree, call)?)?.chars().collect();
    if digits.len() < 4 || digits.len() % 2 != 0 || digits[0] != '0' || !matches!(digits[1], 'x' | 'X') || digits[2..].iter().any(|c| !c.is_ascii_hexdigit()) {
        return None;
    }
    let mut data = Vec::with_capacity(digits.len() / 2 - 1);
    for pair in digits[2..].chunks(2) {
        data.push((pair[0].to_digit(16)? * 16 + pair[1].to_digit(16)?) as u8);
    }
    Some(of_binary(data))
}

/// `_spellable`: whether a string literal can express the character.
fn spellable(c: char) -> bool {
    !(c == '\0' || pystr::is_surrogate(c) || is_line_break(c))
}

/// `render_literal`: the expression node that spells the value in AutoIt3 source, or `None`
/// where no expression can.
pub fn render_literal(tree: &mut Au3Tree, value: &Au3Value, functions: &Functions) -> Option<NodeId> {
    let rendered = render_value(tree, value, functions)?;
    if !within_depth(tree, rendered) {
        return None;
    }
    Some(rendered)
}

fn identifier(tree: &mut Au3Tree, name: &str, raw: &str) -> NodeId {
    tree.add(Au3::Identifier { name: name.into(), raw: raw.into() })
}

fn render_value(tree: &mut Au3Tree, value: &Au3Value, functions: &Functions) -> Option<NodeId> {
    match value {
        Au3Value::Int(v) => render_int(tree, *v),
        Au3Value::Double(number) => {
            let number = *number;
            if !number.is_finite() {
                return None;
            }
            if number == 0.0 && number.is_sign_negative() {
                return None;
            }
            let magnitude = number.abs();
            let literal = tree.add(Au3::FloatLiteral { value: magnitude, raw: crate::value::float_repr(magnitude) });
            if number < 0.0 {
                return Some(tree.add(Au3::UnaryExpression { operator: "-", operand: Some(literal) }));
            }
            Some(literal)
        }
        Au3Value::Str(text) => render_string(tree, text, functions),
        Au3Value::Bool(v) => Some(tree.add(Au3::BooleanLiteral { value: *v })),
        Au3Value::Binary(payload) => {
            if functions.contains("binary") || payload.is_empty() {
                return None;
            }
            Some(render_binary(tree, payload))
        }
        Au3Value::Array(elements) => {
            let mut rendered = Vec::with_capacity(elements.len());
            for element in elements.iter() {
                rendered.push(render_value(tree, element, functions)?);
            }
            Some(tree.add(Au3::ArrayLiteral { elements: rendered }))
        }
    }
}

/// The bytes one `Binary("0x…")` piece of a split binary spells.
const BINARY_PIECE_BYTES: usize = (MAX_PIECE_SPELLING - 12) / 2;

fn string_literal(tree: &mut Au3Tree, value: String) -> NodeId {
    let raw = encode_au3_string(&value);
    tree.add(Au3::StringLiteral { value, raw })
}

fn concat(tree: &mut Au3Tree, pieces: Vec<NodeId>) -> NodeId {
    let mut pieces = pieces.into_iter();
    let mut result = pieces.next().expect("a chain has a first piece");
    for piece in pieces {
        result = tree.add(Au3::BinaryExpression { operator: "&", left: Some(result), right: Some(piece) });
    }
    result
}

fn render_binary(tree: &mut Au3Tree, payload: &[u8]) -> NodeId {
    let mut pieces = Vec::new();
    for chunk in payload.chunks(BINARY_PIECE_BYTES) {
        let digits = format!("0x{}", hex_upper(chunk));
        let callee = identifier(tree, "binary", "Binary");
        let argument = string_literal(tree, digits);
        pieces.push(tree.add(Au3::Call { callee: Some(callee), arguments: vec![argument] }));
    }
    concat(tree, pieces)
}

fn render_string(tree: &mut Au3Tree, text: &[char], functions: &Functions) -> Option<NodeId> {
    let quotes = text.iter().filter(|c| **c == '"').count();
    if text.iter().all(|c| spellable(*c)) && text.len() + quotes + 2 <= MAX_PIECE_SPELLING {
        return Some(string_literal(tree, string_of(text)));
    }
    let mut pieces: Vec<NodeId> = Vec::new();
    let mut run = String::new();
    let mut length = 2;
    let mut index = 0;
    while index < text.len() {
        if text[index] == '\r' && text.get(index + 1) == Some(&'\n') {
            if !run.is_empty() {
                pieces.push(string_literal(tree, std::mem::take(&mut run)));
                length = 2;
            }
            pieces.push(tree.add(Au3::Macro { name: "crlf".into(), raw: "@CRLF".into() }));
            index += 2;
            continue;
        }
        let character = text[index];
        if spellable(character) {
            let width = if character == '"' { 2 } else { 1 };
            if length + width > MAX_PIECE_SPELLING && !run.is_empty() {
                pieces.push(string_literal(tree, std::mem::take(&mut run)));
                length = 2;
            }
            run.push(character);
            length += width;
        } else {
            let piece = rendered_piece(tree, character, functions)?;
            if !run.is_empty() {
                pieces.push(string_literal(tree, std::mem::take(&mut run)));
                length = 2;
            }
            pieces.push(piece);
        }
        index += 1;
    }
    if !run.is_empty() {
        pieces.push(string_literal(tree, run));
    }
    Some(concat(tree, pieces))
}

fn rendered_piece(tree: &mut Au3Tree, character: char, functions: &Functions) -> Option<NodeId> {
    match character {
        '\r' => return Some(tree.add(Au3::Macro { name: "cr".into(), raw: "@CR".into() })),
        '\n' => return Some(tree.add(Au3::Macro { name: "lf".into(), raw: "@LF".into() })),
        '\0' => {
            if functions.contains("chr") {
                return None;
            }
            let callee = identifier(tree, "chr", "Chr");
            let argument = tree.add(Au3::IntLiteral { value: 0, raw: "0".into() });
            return Some(tree.add(Au3::Call { callee: Some(callee), arguments: vec![argument] }));
        }
        _ => {}
    }
    let code = pystr::ord(character);
    if (0xD800..=0xDFFF).contains(&code) || code == 0x2028 || code == 0x2029 {
        if functions.contains("chrw") {
            return None;
        }
        let callee = identifier(tree, "chrw", "ChrW");
        let argument = tree.add(Au3::IntLiteral { value: code as i64, raw: code.to_string() });
        return Some(tree.add(Au3::Call { callee: Some(callee), arguments: vec![argument] }));
    }
    None
}

/// The depth beyond which a rendered literal is refused.
pub const MAX_RENDERED_DEPTH: usize = 128;

fn within_depth(tree: &Au3Tree, node: NodeId) -> bool {
    let mut stack = vec![(node, 1usize)];
    let mut children = Vec::new();
    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_RENDERED_DEPTH {
            return false;
        }
        children.clear();
        tree.children_into(current, &mut children);
        for child in &children {
            stack.push((*child, depth + 1));
        }
    }
    true
}

/// `render_at`: the spelling of the value where the node stands, or `None` where the position
/// accepts none.
pub fn render_at(tree: &mut Au3Tree, node: NodeId, value: &Au3Value, functions: &Functions) -> Option<NodeId> {
    if matches!(value, Au3Value::Array(_)) && !ast::in_declaration_initializer(tree, node) {
        return None;
    }
    render_literal(tree, value, functions)
}

fn render_int(tree: &mut Au3Tree, value: i64) -> Option<NodeId> {
    if value == INT64_MIN {
        return None;
    }
    if value < 0 {
        let literal = tree.add(Au3::IntLiteral { value: -value, raw: (-value).to_string() });
        return Some(tree.add(Au3::UnaryExpression { operator: "-", operand: Some(literal) }));
    }
    Some(tree.add(Au3::IntLiteral { value, raw: value.to_string() }))
}
