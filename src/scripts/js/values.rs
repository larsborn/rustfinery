//! A port of `refinery.lib.scripts.js.values`: the JavaScript value domain ([`Value`]), the
//! ECMA-262 conversions between values ([`to_number`], [`to_string`], [`to_boolean`],
//! [`to_primitive`], [`js_typeof`]) and the operators over them ([`unary_op`], [`binary_op`]).
//!
//! How the Python domain maps to [`Value`]:
//!
//! | Python | Rust |
//! |---|---|
//! | `None` (`undefined`) | `Value::Undefined` |
//! | `JS_NULL`, `JS_HOLE` | `Value::Null`, `Value::Hole` |
//! | `bool` | `Value::Bool` |
//! | `int`, `float` | `Value::Number(f64)` (see below) |
//! | `str` (code units, lone surrogates as in `pystr`) | `Value::Str(String)` |
//! | `list`, `JsBuffer` | `Value::Array(JsArray)`, `Value::Buffer(JsArray)` |
//! | `dict` | `Value::Object(JsObject)` |
//! | a function node | `Value::Function(NodeId)` |
//! | `BuiltinFunction` | `Value::Builtin(&'static BuiltinFunction)` (the instances of `builtins`) |
//! | `ArrayIterator`, `RegExpObject` | `Value::ArrayIterator(Rc<..>)`, `Value::RegExp(Rc<..>)` |
//!
//! Objects (arrays, buffers, dicts, iterators, regular expressions) are shared and compared by
//! identity (`Rc::ptr_eq`), functions by `NodeId`, built-in functions by address.
//!
//! A Python `int` is held as the double `to_js_number` gives it. Every conversion and operator of
//! the reference coerces an integer to that double before it computes, so the two differ only
//! where Python compares two integers exactly: `===`/`==` of two integers above 2^53 that round to
//! the same double. No producer of the reference hands such integers to this module.
//!
//! Errors ([`ValueError`]): `HostApproximated` and its subclass `TextTooLong` are the exceptions
//! of the reference; `Failed` means the tree noted a failure ([`crate::scripts::base::Failure`]),
//! a `RecursionError` (a nested or cyclic array converts through the recursion of the reference)
//! or an exception of the synthesizer writing a function. Every function that can recurse takes
//! `&mut JsTree` and counts the frames of the reference (`tree.enter`/`leave`); a caller must set a
//! frame limit (`Tree::set_frame_limit`) before it converts a value that may be cyclic.
//!
//! `texts_as_long_as` (a `ContextVar` in the reference) is per thread here: [`texts_as_long_as`]
//! installs the callback for the duration of a closure on the current thread and restores the
//! previous one afterwards (also on unwinding). The callback receives the tree of the fold that
//! asks, which is the tree of the run.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::{FromPrimitive, Zero};

use super::model::{Js, JsTree};
use super::numbers::{js_number_to_string, js_string_to_number};
use super::synth::JsSynthesizer;
use super::utf16::to_code_units;
use crate::scripts::base::{pystr, NodeId};

// ------------------------------------------------------------------------------------------------
// The domain
// ------------------------------------------------------------------------------------------------

/// `BuiltinFunction`: a function the language installs. The instances live in
/// [`super::builtins`] (`CONSTRUCTORS`, `PROTOTYPE_FUNCTIONS`); identity is the address.
#[derive(Debug)]
pub struct BuiltinFunction {
    pub name: String,
    pub is_constructor: bool,
}

impl BuiltinFunction {
    pub fn new(name: &str, is_constructor: bool) -> BuiltinFunction {
        BuiltinFunction { name: name.to_string(), is_constructor }
    }

    /// `repr`.
    pub fn repr(&self) -> String {
        format!("BuiltinFunction({})", py_repr(&self.name))
    }
}

/// `ArrayIterator`: every instance equal only to itself.
#[derive(Debug, Default)]
pub struct ArrayIterator {
    // Not zero-sized, so that every `Rc` of one is a distinct allocation in any allocator.
    _tag: u8,
}

/// `RegExpObject`: a regular expression without flags.
#[derive(Debug)]
pub struct RegExpObject {
    pub source: String,
}

/// A shared array (`list` / `JsBuffer`).
pub type JsArray = Rc<RefCell<Vec<Value>>>;

/// A shared plain object (`dict`), keys in insertion order.
pub type JsObject = Rc<RefCell<IndexMap<String, Value>>>;

/// `Value`.
#[derive(Clone)]
pub enum Value {
    Undefined,
    Null,
    Hole,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(JsArray),
    Buffer(JsArray),
    Object(JsObject),
    Function(NodeId),
    Builtin(&'static BuiltinFunction),
    ArrayIterator(Rc<ArrayIterator>),
    RegExp(Rc<RegExpObject>),
}

impl fmt::Debug for Value {
    /// Shallow: an array shows its length only, so a cyclic array prints.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Undefined => write!(f, "None"),
            Value::Null => write!(f, "JS_NULL"),
            Value::Hole => write!(f, "JS_HOLE"),
            Value::Bool(b) => write!(f, "{}", if *b { "True" } else { "False" }),
            Value::Number(n) => write!(f, "{}", crate::value::float_repr(*n)),
            Value::Str(s) => write!(f, "{:?}", s),
            Value::Array(a) => write!(f, "[<{} items>]", a.borrow().len()),
            Value::Buffer(a) => write!(f, "JsBuffer(<{} items>)", a.borrow().len()),
            Value::Object(o) => write!(f, "{{<{} keys>}}", o.borrow().len()),
            Value::Function(n) => write!(f, "Function({:?})", n),
            Value::Builtin(b) => write!(f, "{}", b.repr()),
            Value::ArrayIterator(_) => write!(f, "ArrayIterator()"),
            Value::RegExp(r) => write!(f, "RegExpObject({})", py_repr(&r.source)),
        }
    }
}

fn py_repr(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

impl Value {
    pub fn str(s: impl Into<String>) -> Value {
        Value::Str(s.into())
    }

    pub fn new_array(items: Vec<Value>) -> Value {
        Value::Array(Rc::new(RefCell::new(items)))
    }

    /// `JsBuffer(items)`.
    pub fn new_buffer(items: Vec<Value>) -> Value {
        Value::Buffer(Rc::new(RefCell::new(items)))
    }

    pub fn new_object(items: IndexMap<String, Value>) -> Value {
        Value::Object(Rc::new(RefCell::new(items)))
    }

    /// `ArrayIterator()`: a new one.
    pub fn new_array_iterator() -> Value {
        Value::ArrayIterator(Rc::new(ArrayIterator::default()))
    }

    /// `RegExpObject(source)`: a new one.
    pub fn new_regexp(source: &str) -> Value {
        Value::RegExp(Rc::new(RegExpObject { source: source.to_string() }))
    }

    /// `value is None`.
    pub fn is_undefined(&self) -> bool {
        matches!(self, Value::Undefined)
    }

    /// `value is None or value is JS_NULL`.
    pub fn is_nullish(&self) -> bool {
        matches!(self, Value::Undefined | Value::Null)
    }

    /// `isinstance(value, (int, float)) and not isinstance(value, bool)`.
    pub fn as_number(&self) -> Option<f64> {
        match self {
            Value::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// `isinstance(value, list)`: an array or a buffer (`JsBuffer` derives from `list`).
    pub fn as_list(&self) -> Option<&JsArray> {
        match self {
            Value::Array(a) | Value::Buffer(a) => Some(a),
            _ => None,
        }
    }

    /// `isinstance(value, OBJECT_VALUE_TYPES)`.
    pub fn is_object(&self) -> bool {
        matches!(
            self,
            Value::Array(_)
                | Value::Buffer(_)
                | Value::Object(_)
                | Value::Function(_)
                | Value::Builtin(_)
                | Value::ArrayIterator(_)
                | Value::RegExp(_)
        )
    }

    /// `isinstance(value, FUNCTION_VALUE_TYPES)`.
    pub fn is_function(&self) -> bool {
        matches!(self, Value::Function(_) | Value::Builtin(_))
    }

    /// Python `a is b` for two values of the domain: the same object, the same singleton, or the
    /// same `bool`. Two numbers or strings are never `is`-identical here (Python leaves that to
    /// the interpreter's caching; the reference only asks it of booleans and objects).
    pub fn is(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Undefined, Value::Undefined) | (Value::Null, Value::Null) | (Value::Hole, Value::Hole) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Array(a), Value::Array(b)) | (Value::Buffer(a), Value::Buffer(b)) => Rc::ptr_eq(a, b),
            (Value::Object(a), Value::Object(b)) => Rc::ptr_eq(a, b),
            (Value::Function(a), Value::Function(b)) => a == b,
            (Value::Builtin(a), Value::Builtin(b)) => std::ptr::eq(*a, *b),
            (Value::ArrayIterator(a), Value::ArrayIterator(b)) => Rc::ptr_eq(a, b),
            (Value::RegExp(a), Value::RegExp(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// What a conversion or operator raises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueError {
    /// `HostApproximated`.
    HostApproximated,
    /// `TextTooLong` (a subclass of `HostApproximated`).
    TextTooLong,
    /// The tree noted a failure (`RecursionError`, or an exception of the synthesizer).
    Failed,
}

impl ValueError {
    /// Whether `except HostApproximated` catches it.
    pub fn is_host_approximated(self) -> bool {
        !matches!(self, ValueError::Failed)
    }
}

pub type VResult<T> = std::result::Result<T, ValueError>;

/// Enters `frames` frames of the reference or answers `Failed`.
fn enter(tree: &mut JsTree, frames: usize) -> VResult<()> {
    if tree.enter(frames) {
        Ok(())
    } else {
        Err(ValueError::Failed)
    }
}

/// Runs `body` inside `frames` frames of the reference.
fn framed<T>(tree: &mut JsTree, frames: usize, body: impl FnOnce(&mut JsTree) -> VResult<T>) -> VResult<T> {
    enter(tree, frames)?;
    let result = body(tree);
    tree.leave(frames);
    result
}

fn probe(tree: &mut JsTree, frames: usize) -> VResult<()> {
    if tree.probe(frames) {
        Ok(())
    } else {
        Err(ValueError::Failed)
    }
}

// ------------------------------------------------------------------------------------------------
// Text length
// ------------------------------------------------------------------------------------------------

/// `LONGEST_TEXT`.
pub const LONGEST_TEXT: usize = 1_000_000;

/// The callback of `texts_as_long_as`.
pub type TextLength = Rc<dyn Fn(&JsTree) -> usize>;

thread_local! {
    static LONGEST_TEXT_CALLBACK: RefCell<Option<TextLength>> = const { RefCell::new(None) };
}

/// `longest_text`.
pub fn longest_text(tree: &JsTree) -> usize {
    let length = LONGEST_TEXT_CALLBACK.with(|slot| slot.borrow().clone());
    match length {
        None => LONGEST_TEXT,
        Some(length) => LONGEST_TEXT.max(length(tree)),
    }
}

/// `longer_than_a_fold_builds`.
pub fn longer_than_a_fold_builds(tree: &JsTree, length: usize) -> bool {
    length > LONGEST_TEXT && length > longest_text(tree)
}

/// `texts_as_long_as`: runs `body` with `length` as the callback of [`longest_text`] on this
/// thread, and restores the previous callback afterwards.
pub fn texts_as_long_as<R>(length: impl Fn(&JsTree) -> usize + 'static, body: impl FnOnce() -> R) -> R {
    struct Restore(Option<TextLength>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            LONGEST_TEXT_CALLBACK.with(|slot| *slot.borrow_mut() = previous);
        }
    }
    let callback: TextLength = Rc::new(length);
    let previous = LONGEST_TEXT_CALLBACK.with(|slot| slot.borrow_mut().replace(callback));
    let _restore = Restore(previous);
    body()
}

/// `joined_text` with parts computed one by one: [`TextJoiner::push`] raises `TextTooLong` before
/// the part that takes the text past the limit is joined.
pub struct TextJoiner {
    separator: String,
    separator_len: usize,
    parts: Vec<String>,
    length: isize,
}

impl TextJoiner {
    pub fn new(separator: &str) -> TextJoiner {
        let separator_len = pystr::len(separator);
        TextJoiner { separator: separator.to_string(), separator_len, parts: Vec::new(), length: -(separator_len as isize) }
    }

    pub fn push(&mut self, tree: &JsTree, part: String) -> VResult<()> {
        self.length += (self.separator_len + pystr::len(&part)) as isize;
        if self.length > 0 && longer_than_a_fold_builds(tree, self.length as usize) {
            return Err(ValueError::TextTooLong);
        }
        self.parts.push(part);
        Ok(())
    }

    pub fn finish(self) -> String {
        self.parts.join(&self.separator)
    }
}

/// `joined_text`.
pub fn joined_text(tree: &JsTree, parts: impl IntoIterator<Item = String>, separator: &str) -> VResult<String> {
    let mut joiner = TextJoiner::new(separator);
    for part in parts {
        joiner.push(tree, part)?;
    }
    Ok(joiner.finish())
}

// ------------------------------------------------------------------------------------------------
// Constants
// ------------------------------------------------------------------------------------------------

/// The keys of `GLOBAL_VALUE_NAMES`, in order.
pub const GLOBAL_VALUE_NAMES: [&str; 3] = ["undefined", "NaN", "Infinity"];

/// `GLOBAL_VALUE_NAMES.get(name)`.
pub fn global_value_name(name: &str) -> Option<Value> {
    match name {
        "undefined" => Some(Value::Undefined),
        "NaN" => Some(Value::Number(f64::NAN)),
        "Infinity" => Some(Value::Number(f64::INFINITY)),
        _ => None,
    }
}

/// `converts_uninterceptably`.
pub fn converts_uninterceptably(value: &Value) -> bool {
    matches!(value, Value::Undefined | Value::Null | Value::Hole | Value::Str(_) | Value::Number(_) | Value::Bool(_))
}

// ------------------------------------------------------------------------------------------------
// Integer conversions
// ------------------------------------------------------------------------------------------------

const TWO_32: f64 = 4_294_967_296.0;

/// `_to_int32` for a float.
pub fn to_int32(v: f64) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    v.trunc().rem_euclid(TWO_32) as u32 as i32
}

/// `_to_uint32` for a float.
pub fn to_uint32(v: f64) -> u32 {
    to_int32(v) as u32
}

/// `_to_int32` for a Python `int`.
pub fn to_int32_int(v: &BigInt) -> i32 {
    let m: BigInt = BigInt::from(1u64 << 32);
    let r = ((v % &m) + &m) % &m;
    u32::try_from(r).unwrap_or(0) as i32
}

/// `_to_int` as the float of the integer it is: `0` for `NaN` and the infinities.
fn to_int_float(tree: &mut JsTree, value: &Value) -> VResult<f64> {
    let n = to_number(tree, value)?;
    if !n.is_finite() {
        return Ok(0.0);
    }
    Ok(n.trunc())
}

/// `_to_int`.
pub fn to_int(tree: &mut JsTree, value: &Value) -> VResult<BigInt> {
    let n = framed(tree, 1, |tree| to_int_float(tree, value))?;
    Ok(BigInt::from_f64(n).unwrap_or_else(BigInt::zero))
}

// ------------------------------------------------------------------------------------------------
// Conversions
// ------------------------------------------------------------------------------------------------

/// `to_boolean`.
pub fn to_boolean(value: &Value) -> bool {
    match value {
        Value::Undefined | Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => *n != 0.0 && !n.is_nan(),
        Value::Str(s) => !s.is_empty(),
        other => other.is_object(),
    }
}

/// `to_number`.
pub fn to_number(tree: &mut JsTree, value: &Value) -> VResult<f64> {
    framed(tree, 1, |tree| to_number_inner(tree, value))
}

fn to_number_inner(tree: &mut JsTree, value: &Value) -> VResult<f64> {
    Ok(match value {
        Value::Bool(b) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Value::Number(n) => {
            // `to_js_number`
            probe(tree, 1)?;
            *n
        }
        Value::Str(s) => {
            let n = js_string_to_number(s);
            probe(tree, string_to_number_depth(s, n))?;
            n
        }
        Value::Null => 0.0,
        Value::Array(_) | Value::Buffer(_) => {
            let text = to_string(tree, value)?;
            return to_number(tree, &Value::Str(text));
        }
        _ => f64::NAN,
    })
}

/// The frames of `js_string_to_number` and what it calls for `text`, which reads as `n`.
fn string_to_number_depth(text: &str, n: f64) -> usize {
    if super::numbers::trim(text).is_empty() {
        1
    } else if n.is_nan() {
        // `_read_non_decimal_integer` or `_decimal_literal` answers nothing
        2
    } else {
        // `_decimal_literal` and `apply_sign`, or `_read_non_decimal_integer` and `to_js_number`
        3
    }
}

/// The frames of `js_number_to_string` for `n`: `_significant_digits_to_string` and the generator
/// expression it joins, where the shortest digits are not an integer `repr` spells in full.
fn number_to_string_depth(n: f64) -> usize {
    if !n.is_finite() || n == 0.0 || crate::value::float_repr(n).ends_with(".0") {
        1
    } else {
        3
    }
}

/// The frames below the operator lambda of `**`: `_js_pow` with `to_js_number`, and `_exact_power`
/// with `_odd_power` where the power is decided by them.
fn pow_depth(base: f64, exp: f64) -> usize {
    let reaches_exact_power = exp != 0.0
        && !base.is_nan()
        && !exp.is_nan()
        && !exp.is_infinite()
        && base != 0.0
        && !base.is_infinite()
        && exp == exp.trunc();
    if reaches_exact_power {
        3
    } else {
        2
    }
}

/// `function_source`.
pub fn function_source(tree: &mut JsTree, func: NodeId) -> VResult<String> {
    framed(tree, 1, |tree| {
        if let Some(text) = tree.kind(func).source_text() {
            return Ok(text.to_string());
        }
        let text = JsSynthesizer::default().convert(tree, func);
        if tree.failed() {
            return Err(ValueError::Failed);
        }
        Ok(text)
    })
}

/// `recorded_function_name`.
pub fn recorded_function_name(tree: &JsTree, func: NodeId) -> Option<String> {
    match tree.kind(func) {
        Js::FunctionDeclaration { source_name, .. }
        | Js::FunctionExpression { source_name, .. }
        | Js::ArrowFunctionExpression { source_name, .. } => source_name.clone(),
        _ => None,
    }
}

/// `name_where_nothing_names`.
pub fn name_where_nothing_names(tree: &JsTree, func: NodeId) -> String {
    if let Some(recorded) = recorded_function_name(tree, func) {
        return recorded;
    }
    match tree.kind(func) {
        Js::FunctionExpression { id: Some(id), .. } | Js::FunctionDeclaration { id: Some(id), .. } => tree.kind(*id).identifier_name().unwrap_or("").to_string(),
        _ => String::new(),
    }
}

/// `to_string`.
pub fn to_string(tree: &mut JsTree, value: &Value) -> VResult<String> {
    framed(tree, 1, |tree| to_string_inner(tree, value))
}

fn to_string_inner(tree: &mut JsTree, value: &Value) -> VResult<String> {
    Ok(match value {
        Value::Str(s) => s.clone(),
        Value::Undefined => "undefined".into(),
        Value::Null => "null".into(),
        Value::Bool(b) => (if *b { "true" } else { "false" }).into(),
        Value::Number(n) => {
            probe(tree, number_to_string_depth(*n))?;
            js_number_to_string(*n)
        }
        Value::Buffer(items) => {
            let mut data = Vec::new();
            let mut index = 0;
            loop {
                let item = match items.borrow().get(index) {
                    Some(item) => item.clone(),
                    None => break,
                };
                index += 1;
                // the generator expression and `_to_int`
                let n = framed(tree, 2, |tree| to_int_float(tree, &item))?;
                data.push(n.rem_euclid(256.0) as u8);
            }
            probe(tree, 1)?;
            utf8_text(&data)
        }
        Value::Array(items) => {
            // `joined_text`, the generator expression and `_array_element_string`
            enter(tree, 1)?;
            let result = (|| {
                let mut joiner = TextJoiner::new(",");
                let mut index = 0;
                loop {
                    let item = match items.borrow().get(index) {
                        Some(item) => item.clone(),
                        None => break,
                    };
                    index += 1;
                    let part = framed(tree, 2, |tree| array_element_string_inner(tree, &item))?;
                    joiner.push(tree, part)?;
                }
                Ok(joiner.finish())
            })();
            tree.leave(1);
            return result;
        }
        Value::Function(func) => return function_source(tree, *func),
        Value::Builtin(_) | Value::RegExp(_) => return Err(ValueError::HostApproximated),
        Value::ArrayIterator(_) => "[object Array Iterator]".into(),
        Value::Object(_) | Value::Hole => "[object Object]".into(),
    })
}

/// `utf8_text`.
pub fn utf8_text(data: &[u8]) -> String {
    to_code_units(&String::from_utf8_lossy(data))
}

/// `_array_element_string`.
pub fn array_element_string(tree: &mut JsTree, value: &Value) -> VResult<String> {
    framed(tree, 1, |tree| array_element_string_inner(tree, value))
}

fn array_element_string_inner(tree: &mut JsTree, value: &Value) -> VResult<String> {
    match value {
        Value::Undefined | Value::Null | Value::Hole => Ok(String::new()),
        _ => to_string(tree, value),
    }
}

/// `js_typeof`.
pub fn js_typeof(value: &Value) -> &'static str {
    match value {
        Value::Undefined => "undefined",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::Str(_) => "string",
        Value::Function(_) | Value::Builtin(_) => "function",
        _ => "object",
    }
}

// ------------------------------------------------------------------------------------------------
// Arithmetic
// ------------------------------------------------------------------------------------------------

fn copysign_one_negative(x: f64) -> bool {
    x.is_sign_negative()
}

/// `_js_div`.
pub fn js_div(a: f64, b: f64) -> f64 {
    if b == 0.0 {
        if a == 0.0 || a.is_nan() {
            return f64::NAN;
        }
        let negative = (a < 0.0) != copysign_one_negative(b);
        return if negative { f64::NEG_INFINITY } else { f64::INFINITY };
    }
    a / b
}

/// `_js_mul`.
pub fn js_mul(a: f64, b: f64) -> f64 {
    let result = a * b;
    if result == 0.0 && copysign_one_negative(a) != copysign_one_negative(b) {
        return -0.0;
    }
    result
}

/// `_js_mod`.
pub fn js_mod(a: f64, b: f64) -> f64 {
    if b == 0.0 || a.is_nan() || b.is_nan() {
        return f64::NAN;
    }
    if a.is_infinite() {
        return f64::NAN;
    }
    if b.is_infinite() {
        return a;
    }
    a % b
}

/// Whether the integral float `x` is odd (`int(x) % 2 != 0`).
fn is_odd_integer(x: f64) -> bool {
    x % 2.0 != 0.0
}

/// `_js_pow` (both operands already Numbers).
pub fn js_pow(base: f64, exp: f64) -> VResult<f64> {
    let inf = f64::INFINITY;
    if exp == 0.0 {
        return Ok(1.0);
    }
    if base.is_nan() || exp.is_nan() {
        return Ok(f64::NAN);
    }
    if exp.is_infinite() {
        let magnitude = base.abs();
        if magnitude == 1.0 {
            return Ok(f64::NAN);
        }
        return Ok(if (magnitude > 1.0) == (exp == inf) { inf } else { 0.0 });
    }
    let integral = exp == exp.trunc();
    let odd = integral && is_odd_integer(exp);
    if base == 0.0 || base.is_infinite() {
        let magnitude = if (base != 0.0) == (exp > 0.0) { inf } else { 0.0 };
        return Ok(if odd && copysign_one_negative(base) { -magnitude } else { magnitude });
    }
    if base < 0.0 && !integral {
        return Ok(f64::NAN);
    }
    if integral {
        if let Some(power) = exact_power(base, exp) {
            return Ok(power);
        }
    }
    Err(ValueError::HostApproximated)
}

/// `math.ldexp(x, e)` for an `x` and `e` whose result is a double exactly.
fn ldexp(mut x: f64, mut e: i64) -> f64 {
    let pow2 = |k: i64| f64::from_bits(((k + 1023) as u64) << 52);
    while e > 1000 {
        x *= pow2(1000);
        e -= 1000;
    }
    while e < -1000 {
        x *= pow2(-1000);
        e += 1000;
    }
    x * pow2(e)
}

/// `_exact_power`: `base` finite and nonzero, `exp` a nonzero integral float.
fn exact_power(base: f64, exp: f64) -> Option<f64> {
    let bits = base.abs().to_bits();
    let field = (bits >> 52) as i64;
    let fraction = bits & ((1u64 << 52) - 1);
    let (mut odd, mut twos) = if field == 0 { (fraction, -1074i64) } else { (fraction | (1u64 << 52), field - 1075) };
    let tz = odd.trailing_zeros() as i64;
    odd >>= tz;
    twos += tz;
    // `scale = twos * exp`, exact wherever it is small enough to matter
    let scale = twos as f64 * exp;
    let sign = if base < 0.0 && is_odd_integer(exp) { -1.0 } else { 1.0 };
    if let Some(power) = odd_power(odd, exp) {
        let bit_length = 128 - power.leading_zeros() as i64;
        if bit_length as f64 + scale > 1024.0 {
            return Some(f64::INFINITY.copysign(sign));
        }
        if scale < -1074.0 {
            return None;
        }
        return Some(ldexp(power as f64, scale as i64).copysign(sign));
    }
    if exp * base.abs().log2() >= 1025.0 {
        return Some(f64::INFINITY.copysign(sign));
    }
    None
}

/// `_odd_power`.
fn odd_power(odd: u64, exp: f64) -> Option<u128> {
    if odd == 1 {
        return Some(1);
    }
    let bit_length = 64 - odd.leading_zeros() as i64;
    if exp < 0.0 || exp * (bit_length - 1) as f64 >= 53.0 {
        return None;
    }
    let mut power: u128 = 1;
    for _ in 0..(exp as u32) {
        power = power.checked_mul(odd as u128)?;
    }
    if power >> 53 == 0 {
        Some(power)
    } else {
        None
    }
}

// ------------------------------------------------------------------------------------------------
// Operators
// ------------------------------------------------------------------------------------------------

/// An entry of `UNARY_OPS`.
pub type UnaryOp = fn(&mut JsTree, &Value) -> VResult<Value>;

/// An entry of `BINARY_OPS`.
pub type BinaryOp = fn(&mut JsTree, &Value, &Value) -> VResult<Value>;

/// The keys of `UNARY_OPS`, in order.
pub const UNARY_OPERATORS: [&str; 6] = ["-", "+", "~", "!", "void", "typeof"];

/// The keys of `BINARY_OPS`, in order.
pub const BINARY_OPERATORS: [&str; 20] = [
    "+", "-", "*", "/", "%", "**", "|", "&", "^", "<<", ">>", ">>>", "<", ">", "<=", ">=", "==", "!=", "===", "!==",
];

fn unary_minus(tree: &mut JsTree, v: &Value) -> VResult<Value> {
    framed(tree, 1, |tree| Ok(Value::Number(-to_number(tree, v)?)))
}

fn unary_plus(tree: &mut JsTree, v: &Value) -> VResult<Value> {
    Ok(Value::Number(to_number(tree, v)?))
}

fn unary_not_bits(tree: &mut JsTree, v: &Value) -> VResult<Value> {
    framed(tree, 1, |tree| {
        let n = framed(tree, 1, |tree| to_int_float(tree, v))?;
        probe(tree, 1)?;
        // `~n` modulo 2^32 is `2^32 - 1 - (n mod 2^32)`
        let m = n.rem_euclid(TWO_32) as u32;
        Ok(Value::Number((!m) as i32 as f64))
    })
}

fn unary_not(tree: &mut JsTree, v: &Value) -> VResult<Value> {
    framed(tree, 1, |tree| {
        probe(tree, 1)?;
        Ok(Value::Bool(!to_boolean(v)))
    })
}

fn unary_void(tree: &mut JsTree, _v: &Value) -> VResult<Value> {
    probe(tree, 1)?;
    Ok(Value::Undefined)
}

fn unary_typeof(tree: &mut JsTree, v: &Value) -> VResult<Value> {
    probe(tree, 1)?;
    Ok(Value::str(js_typeof(v)))
}

/// `UNARY_OPS.get(op)`.
pub fn unary_op(op: &str) -> Option<UnaryOp> {
    Some(match op {
        "-" => unary_minus,
        "+" => unary_plus,
        "~" => unary_not_bits,
        "!" => unary_not,
        "void" => unary_void,
        "typeof" => unary_typeof,
        _ => return None,
    })
}

/// `op in COERCING_UNARY_OPERATORS`.
pub fn is_coercing_unary_operator(op: &str) -> bool {
    matches!(op, "+" | "-" | "~")
}

/// `to_primitive`.
pub fn to_primitive(tree: &mut JsTree, value: &Value) -> VResult<Value> {
    framed(tree, 1, |tree| {
        if value.is_object() {
            Ok(Value::Str(to_string(tree, value)?))
        } else {
            Ok(value.clone())
        }
    })
}

/// `js_strict_equal`.
pub fn js_strict_equal(a: &Value, b: &Value) -> bool {
    if matches!(a, Value::Bool(_)) || matches!(b, Value::Bool(_)) {
        return a.is(b);
    }
    if a.is_undefined() || b.is_undefined() {
        return a.is_undefined() && b.is_undefined();
    }
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        _ => a.is(b),
    }
}

/// `js_loose_equal`.
pub fn js_loose_equal(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<bool> {
    framed(tree, 1, |tree| loose_equal_inner(tree, a, b))
}

fn loose_equal_inner(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<bool> {
    let a_nullish = a.is_nullish();
    let b_nullish = b.is_nullish();
    if a_nullish || b_nullish {
        return Ok(a_nullish && b_nullish);
    }
    let number_of_bool = |v: &Value| match v {
        Value::Bool(x) => Value::Number(if *x { 1.0 } else { 0.0 }),
        other => other.clone(),
    };
    let mut a = number_of_bool(a);
    let mut b = number_of_bool(b);
    let a_object = a.is_object();
    let b_object = b.is_object();
    if a_object && b_object {
        probe(tree, 1)?;
        return Ok(js_strict_equal(&a, &b));
    }
    if a_object {
        a = to_primitive(tree, &a)?;
    } else if b_object {
        b = to_primitive(tree, &b)?;
    }
    match (&a, &b) {
        (Value::Str(x), Value::Str(y)) => Ok(x == y),
        (Value::Number(x), Value::Number(y)) => Ok(x == y),
        (Value::Number(_), Value::Str(_)) | (Value::Str(_), Value::Number(_)) => {
            let x = to_number(tree, &a)?;
            let y = to_number(tree, &b)?;
            Ok(x == y)
        }
        _ => {
            probe(tree, 1)?;
            Ok(js_strict_equal(&a, &b))
        }
    }
}

/// `js_add`.
pub fn js_add(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    framed(tree, 1, |tree| {
        let a = to_primitive(tree, a)?;
        let b = to_primitive(tree, b)?;
        if matches!(a, Value::Str(_)) || matches!(b, Value::Str(_)) {
            let x = to_string(tree, &a)?;
            let y = to_string(tree, &b)?;
            // `joined_text` and `longer_than_a_fold_builds`
            probe(tree, 2)?;
            return Ok(Value::Str(joined_text(tree, [x, y], "")?));
        }
        let x = to_number(tree, &a)?;
        let y = to_number(tree, &b)?;
        Ok(Value::Number(x + y))
    })
}

/// `_on_numbers(apply)`: the lambda frame, the two conversions, and `apply` one frame deep.
fn on_numbers(tree: &mut JsTree, a: &Value, b: &Value, depth: usize, apply: impl FnOnce(f64, f64) -> VResult<f64>) -> VResult<Value> {
    framed(tree, 1, |tree| {
        let x = to_number(tree, a)?;
        let y = to_number(tree, b)?;
        let depth = if depth == usize::MAX { pow_depth(x, y) } else { depth };
        if depth > 0 {
            probe(tree, depth)?;
        }
        Ok(Value::Number(apply(x, y)?))
    })
}

fn op_sub(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 0, |x, y| Ok(x - y))
}

fn op_mul(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 1, |x, y| Ok(js_mul(x, y)))
}

fn op_div(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 1, |x, y| Ok(js_div(x, y)))
}

fn op_mod(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 1, |x, y| Ok(js_mod(x, y)))
}

fn op_pow(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, usize::MAX, js_pow)
}

fn op_or(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 2, |x, y| Ok((to_int32(x) | to_int32(y)) as f64))
}

fn op_and(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 2, |x, y| Ok((to_int32(x) & to_int32(y)) as f64))
}

fn op_xor(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 2, |x, y| Ok((to_int32(x) ^ to_int32(y)) as f64))
}

fn op_shl(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 2, |x, y| Ok(((to_int32(x) as u32) << (to_int32(y) as u32 & 0x1F)) as i32 as f64))
}

fn op_sar(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 2, |x, y| Ok((to_int32(x) >> (to_int32(y) as u32 & 0x1F)) as f64))
}

fn op_shr(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    on_numbers(tree, a, b, 3, |x, y| Ok((to_uint32(x) >> (to_uint32(y) & 0x1F)) as f64))
}

/// `_comparing(compare)`.
fn comparing(tree: &mut JsTree, a: &Value, b: &Value, compare: fn(std::cmp::Ordering) -> bool, numeric: fn(f64, f64) -> bool) -> VResult<Value> {
    framed(tree, 1, |tree| {
        let a = to_primitive(tree, a)?;
        let b = to_primitive(tree, b)?;
        if let (Value::Str(x), Value::Str(y)) = (&a, &b) {
            return Ok(Value::Bool(compare(pystr::compare(x, y))));
        }
        let x = to_number(tree, &a)?;
        let y = to_number(tree, &b)?;
        Ok(Value::Bool(numeric(x, y)))
    })
}

fn op_lt(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    comparing(tree, a, b, |o| o.is_lt(), |x, y| x < y)
}

fn op_gt(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    comparing(tree, a, b, |o| o.is_gt(), |x, y| x > y)
}

fn op_le(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    comparing(tree, a, b, |o| o.is_le(), |x, y| x <= y)
}

fn op_ge(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    comparing(tree, a, b, |o| o.is_ge(), |x, y| x >= y)
}

fn op_eq(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    Ok(Value::Bool(js_loose_equal(tree, a, b)?))
}

fn op_ne(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    framed(tree, 1, |tree| Ok(Value::Bool(!js_loose_equal(tree, a, b)?)))
}

fn op_seq(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    probe(tree, 1)?;
    Ok(Value::Bool(js_strict_equal(a, b)))
}

fn op_sne(tree: &mut JsTree, a: &Value, b: &Value) -> VResult<Value> {
    probe(tree, 2)?;
    Ok(Value::Bool(!js_strict_equal(a, b)))
}

/// `BINARY_OPS.get(op)`.
pub fn binary_op(op: &str) -> Option<BinaryOp> {
    Some(match op {
        "+" => js_add,
        "-" => op_sub,
        "*" => op_mul,
        "/" => op_div,
        "%" => op_mod,
        "**" => op_pow,
        "|" => op_or,
        "&" => op_and,
        "^" => op_xor,
        "<<" => op_shl,
        ">>" => op_sar,
        ">>>" => op_shr,
        "<" => op_lt,
        ">" => op_gt,
        "<=" => op_le,
        ">=" => op_ge,
        "==" => op_eq,
        "!=" => op_ne,
        "===" => op_seq,
        "!==" => op_sne,
        _ => return None,
    })
}

/// `op in COERCING_BINARY_OPERATORS`.
pub fn is_coercing_binary_operator(op: &str) -> bool {
    binary_op(op).is_some() && op != "===" && op != "!=="
}

/// `converted_operands`.
pub fn converted_operands(operator: &str, a: &Value, b: &Value) -> (bool, bool) {
    if !is_coercing_binary_operator(operator) {
        return (false, false);
    }
    let a_object = a.is_object();
    let b_object = b.is_object();
    if operator == "==" || operator == "!=" {
        if a_object && b_object {
            return (false, false);
        }
        if a.is_nullish() || b.is_nullish() {
            return (false, false);
        }
    }
    (a_object, b_object)
}

/// Reading `conformance/core/scripts_djs_values.jsonl` (written by `temp/djs/gen/values_vectors.py`),
/// shared by the tests of `values`, `builtins`, `options` and `analysis::environment`.
#[cfg(test)]
pub(crate) mod test_vectors {
    use serde_json::Value as J;

    use crate::scripts::base::pystr;

    pub fn rows() -> Vec<J> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/scripts_djs_values.jsonl");
        let text = std::fs::read_to_string(&path).expect("scripts_djs_values.jsonl");
        text.lines().filter(|l| !l.is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    pub fn rows_of(kind: &str) -> Vec<J> {
        rows().into_iter().filter(|r| r["k"] == kind).collect()
    }

    /// A string: JSON, or `{"h": hex}` of UTF-8 with surrogatepass.
    pub fn s(j: &J) -> String {
        if let Some(text) = j.as_str() {
            return text.to_string();
        }
        let hex = j["h"].as_str().expect("string");
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap()).collect();
        pystr::decode(&bytes, "utf-8", pystr::Errors::SurrogatePass).unwrap()
    }

    /// The encoding of `s`.
    pub fn enc_s(text: &str) -> J {
        if !text.chars().any(pystr::is_surrogate) {
            return J::String(text.to_string());
        }
        let mut hex = String::new();
        for c in text.chars() {
            let code = pystr::ord(c);
            let mut bytes = Vec::new();
            if pystr::is_surrogate(c) {
                bytes.extend([0xE0 | (code >> 12) as u8, 0x80 | ((code >> 6) & 0x3F) as u8, 0x80 | (code & 0x3F) as u8]);
            } else {
                let mut buffer = [0u8; 4];
                bytes.extend(c.encode_utf8(&mut buffer).as_bytes());
            }
            for b in bytes {
                hex.push_str(&format!("{:02x}", b));
            }
        }
        serde_json::json!({ "h": hex })
    }

    pub fn f(j: &J) -> f64 {
        let hex = j["f"].as_str().expect("float");
        f64::from_bits(u64::from_str_radix(hex, 16).unwrap())
    }

    pub fn enc_f(x: f64) -> J {
        serde_json::json!({ "f": format!("{:016x}", x.to_bits()) })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use num_bigint::BigInt;
    use serde_json::{json, Value as J};

    use super::test_vectors::{enc_f, enc_s, f, rows, s};
    use super::*;
    use crate::scripts::base::Failure;
    use crate::scripts::js::builtins::{constructor, prototype_function};
    use crate::scripts::js::numbers::to_js_number;
    use crate::scripts::js::parser::JsParser;

    const SNIPPETS: [&str; 8] = [
        "function f(a, b) { return a + b; }",
        "(function () {})",
        "x = function named() { return 1 }",
        "y = () => 42",
        "async function* g(x = 1, ...r) { yield x; }",
        "z = (function(){ return function inner(){ return [1, \"s\"]; } })()",
        "o = { m() { return 1 }, get p() { return 2 } }",
        "w = async (a) => { await a; }",
    ];

    struct Ctx {
        tree: JsTree,
        functions: HashMap<String, NodeId>,
    }

    impl Ctx {
        fn new() -> Ctx {
            let mut tree = JsTree::new();
            tree.set_frame_limit(1000, 0);
            Ctx { tree, functions: HashMap::new() }
        }

        fn function(&mut self, spec: &J) -> NodeId {
            let key = spec.to_string();
            if let Some(node) = self.functions.get(&key) {
                return *node;
            }
            let snippet = spec[0].as_u64().unwrap() as usize;
            let index = spec[1].as_u64().unwrap() as usize;
            let root = JsParser::new(SNIPPETS[snippet], &mut self.tree).parse().unwrap();
            let node = self.tree.walk_in_order(root)[index];
            let strip = spec[2].as_bool().unwrap();
            let recorded = spec[3].as_str().map(str::to_string);
            match self.tree.kind_mut(node) {
                Js::FunctionDeclaration { source_text, source_name, .. }
                | Js::FunctionExpression { source_text, source_name, .. }
                | Js::ArrowFunctionExpression { source_text, source_name, .. } => {
                    if strip {
                        *source_text = None;
                    }
                    if recorded.is_some() {
                        *source_name = recorded;
                    }
                }
                _ => panic!("not a function"),
            }
            self.functions.insert(key, node);
            node
        }

        fn decode(&mut self, j: &J) -> Value {
            match j {
                J::Bool(b) => Value::Bool(*b),
                J::String(text) => Value::Str(text.clone()),
                J::Object(map) => {
                    if let Some(t) = map.get("t") {
                        return match t.as_str().unwrap() {
                            "undefined" => Value::Undefined,
                            "null" => Value::Null,
                            "hole" => Value::Hole,
                            other => panic!("{}", other),
                        };
                    }
                    if map.contains_key("f") {
                        return Value::Number(f(j));
                    }
                    if let Some(i) = map.get("i") {
                        return Value::Number(to_js_number(&i.as_str().unwrap().parse::<BigInt>().unwrap()));
                    }
                    if map.contains_key("h") {
                        return Value::Str(s(j));
                    }
                    if let Some(rep) = map.get("rep") {
                        return Value::Str(s(&rep[0]).repeat(rep[1].as_u64().unwrap() as usize));
                    }
                    if let Some(items) = map.get("a") {
                        let items = items.as_array().unwrap().iter().map(|v| self.decode(v)).collect();
                        return Value::new_array(items);
                    }
                    if let Some(items) = map.get("buf") {
                        let items = items.as_array().unwrap().iter().map(|v| self.decode(v)).collect();
                        return Value::new_buffer(items);
                    }
                    if let Some(items) = map.get("cyc") {
                        let items = items.as_array().unwrap().iter().map(|v| self.decode(v)).collect();
                        let array = Value::new_array(items);
                        if let Value::Array(a) = &array {
                            a.borrow_mut().push(array.clone());
                        }
                        return array;
                    }
                    if let Some(items) = map.get("o") {
                        let mut object = IndexMap::new();
                        for pair in items.as_array().unwrap() {
                            object.insert(pair[0].as_str().unwrap().to_string(), self.decode(&pair[1]));
                        }
                        return Value::new_object(object);
                    }
                    if let Some(name) = map.get("ctor") {
                        return Value::Builtin(constructor(name.as_str().unwrap()).unwrap());
                    }
                    if let Some(pair) = map.get("bf") {
                        return Value::Builtin(prototype_function(pair[0].as_str().unwrap(), pair[1].as_str().unwrap()).unwrap());
                    }
                    if map.contains_key("it") {
                        return Value::new_array_iterator();
                    }
                    if let Some(source) = map.get("re") {
                        return Value::new_regexp(&s(source));
                    }
                    if let Some(spec) = map.get("fn") {
                        return Value::Function(self.function(spec));
                    }
                    panic!("cannot decode {}", j)
                }
                _ => panic!("cannot decode {}", j),
            }
        }

        fn encode(&self, value: &Value) -> J {
            match value {
                Value::Undefined => json!({"t": "undefined"}),
                Value::Null => json!({"t": "null"}),
                Value::Hole => json!({"t": "hole"}),
                Value::Bool(b) => json!(b),
                Value::Number(n) => enc_f(*n),
                Value::Str(text) => {
                    let n = pystr::len(text);
                    if n > 64 {
                        json!({"slen": n, "head": enc_s(pystr::slice(text, 0, 20)), "tail": enc_s(pystr::slice(text, n - 20, n))})
                    } else {
                        enc_s(text)
                    }
                }
                Value::Array(a) => json!({"a": a.borrow().iter().map(|v| self.encode(v)).collect::<Vec<_>>()}),
                Value::Buffer(a) => json!({"buf": a.borrow().iter().map(|v| self.encode(v)).collect::<Vec<_>>()}),
                Value::Object(o) => json!({"o": o.borrow().iter().map(|(k, v)| json!([k, self.encode(v)])).collect::<Vec<_>>()}),
                Value::Builtin(b) => json!({"builtin": b.name}),
                Value::ArrayIterator(_) => json!({"it": 0}),
                Value::RegExp(r) => json!({"re": enc_s(&r.source)}),
                Value::Function(_) => json!({"fn": "?"}),
            }
        }

        fn result<T>(&mut self, r: VResult<T>, encode: impl FnOnce(&Self, T) -> J) -> J {
            match r {
                Ok(v) => {
                    assert!(!self.tree.failed());
                    encode(self, v)
                }
                Err(ValueError::HostApproximated) => json!({"x": "host"}),
                Err(ValueError::TextTooLong) => json!({"x": "long"}),
                Err(ValueError::Failed) => {
                    let failure = self.tree.take_failure();
                    assert_eq!(self.tree.frame_depth(), 0);
                    match failure {
                        Some(Failure::Recursion) => json!({"x": "rec"}),
                        other => json!({"x": format!("err:{:?}", other)}),
                    }
                }
            }
        }

        fn value_result(&mut self, r: VResult<Value>) -> J {
            self.result(r, |c, v| c.encode(&v))
        }
    }

    /// An expected value: `{"i": n}` as the double it is, every NaN alike.
    fn norm(j: &J) -> J {
        if let Some(i) = j.get("i").and_then(J::as_str) {
            return enc_f(to_js_number(&i.parse::<BigInt>().unwrap()));
        }
        if j.get("f").is_some() && f(j).is_nan() {
            return json!("NaN");
        }
        j.clone()
    }

    fn check(failures: &mut Vec<String>, row: &J, what: &str, expected: &J, actual: &J) {
        if norm(expected) != norm(actual) {
            if failures.len() < 40 {
                let mut shown = row.to_string();
                shown.truncate(400);
                failures.push(format!("{} {}: expected {} got {}", what, shown, expected, actual));
            } else {
                failures.push(String::new());
            }
        }
    }

    #[test]
    fn values_vectors() {
        let mut ctx = Ctx::new();
        let mut failures = Vec::new();
        let mut count = 0usize;
        for row in rows() {
            let kind = row["k"].as_str().unwrap();
            match kind {
                "conv" => {
                    let a = ctx.decode(&row["a"]);
                    let r = to_number(&mut ctx.tree, &a);
                    let got = ctx.result(r, |_, n| enc_f(n));
                    check(&mut failures, &row, "to_number", &row["num"], &got);
                    let r = to_string(&mut ctx.tree, &a);
                    let got = ctx.result(r, |c, t| c.encode(&Value::Str(t)));
                    check(&mut failures, &row, "to_string", &row["str"], &got);
                    check(&mut failures, &row, "to_boolean", &row["bool"], &json!(to_boolean(&a)));
                    check(&mut failures, &row, "typeof", &row["typeof"], &json!(js_typeof(&a)));
                    let r = to_primitive(&mut ctx.tree, &a);
                    let got = ctx.value_result(r);
                    check(&mut failures, &row, "to_primitive", &row["prim"], &got);
                    check(&mut failures, &row, "converts_uninterceptably", &row["cu"], &json!(converts_uninterceptably(&a)));
                    let r = to_int(&mut ctx.tree, &a);
                    let got = ctx.result(r, |_, i| json!({"i": i.to_string()}));
                    if row["int"] != got {
                        failures.push(format!("to_int {}: got {}", row, got));
                    }
                    count += 7;
                }
                "un" => {
                    let a = ctx.decode(&row["a"]);
                    let op = unary_op(row["op"].as_str().unwrap()).unwrap();
                    let r = op(&mut ctx.tree, &a);
                    let got = ctx.value_result(r);
                    check(&mut failures, &row, "unary", &row["r"], &got);
                    count += 1;
                }
                "bin" => {
                    let a = ctx.decode(&row["a"]);
                    let b = if row["same"].as_bool().unwrap() { a.clone() } else { ctx.decode(&row["b"]) };
                    let name = row["op"].as_str().unwrap();
                    let op = binary_op(name).unwrap();
                    let r = op(&mut ctx.tree, &a, &b);
                    let got = ctx.value_result(r);
                    check(&mut failures, &row, "binary", &row["r"], &got);
                    let (x, y) = converted_operands(name, &a, &b);
                    check(&mut failures, &row, "converted_operands", &row["conv"], &json!([x, y]));
                    count += 2;
                }
                "binop" => {
                    let op = row["op"].as_str().unwrap();
                    let got = json!({
                        "coercing": is_coercing_binary_operator(op),
                        "unary": unary_op(op).is_some(),
                        "ucoercing": is_coercing_unary_operator(op),
                    });
                    let expected = json!({"coercing": row["coercing"], "unary": row["unary"], "ucoercing": row["ucoercing"]});
                    check(&mut failures, &row, "binop", &expected, &got);
                    count += 1;
                }
                "pow" => {
                    let r = js_pow(f(&row["a"]), f(&row["b"]));
                    let got = ctx.result(r, |_, n| enc_f(n));
                    check(&mut failures, &row, "pow", &row["r"], &got);
                    count += 1;
                }
                "int32" => {
                    let x = f(&row["a"]);
                    check(&mut failures, &row, "int32", &json!([row["i32"], row["u32"]]), &json!([to_int32(x), to_uint32(x)]));
                    count += 1;
                }
                "fn" => {
                    let func = match ctx.decode(&row["a"]) {
                        Value::Function(func) => func,
                        _ => unreachable!(),
                    };
                    let r = function_source(&mut ctx.tree, func);
                    let got = ctx.result(r, |c, t| c.encode(&Value::Str(t)));
                    check(&mut failures, &row, "function_source", &row["src"], &got);
                    let r = to_string(&mut ctx.tree, &Value::Function(func));
                    let got = ctx.result(r, |c, t| c.encode(&Value::Str(t)));
                    check(&mut failures, &row, "to_string", &row["str"], &got);
                    check(&mut failures, &row, "recorded", &row["rec"], &json!(recorded_function_name(&ctx.tree, func)));
                    check(&mut failures, &row, "nwn", &row["nwn"], &json!(name_where_nothing_names(&ctx.tree, func)));
                    count += 4;
                }
                "long" => {
                    let a = ctx.decode(&row["a"]);
                    let run_kind = row["kind"].as_str().unwrap().to_string();
                    let b = if run_kind == "join" { Value::Str(s(&row["b"])) } else { ctx.decode(&row["b"]) };
                    let tree = &mut ctx.tree;
                    let run = move |tree: &mut JsTree| -> VResult<Value> {
                        match run_kind.as_str() {
                            "add" => js_add(tree, &a, &b),
                            "str" => to_string(tree, &a).map(Value::Str),
                            "cmp" => binary_op(a.as_str().unwrap()).unwrap()(tree, &b, &b),
                            _ => {
                                let parts: Vec<String> =
                                    a.as_list().unwrap().borrow().iter().map(|v| v.as_str().unwrap().to_string()).collect();
                                joined_text(tree, parts, b.as_str().unwrap()).map(Value::Str)
                            }
                        }
                    };
                    let r = match row["limit"].as_u64() {
                        None => run(tree),
                        Some(limit) => texts_as_long_as(move |_| limit as usize, || run(tree)),
                    };
                    let got = ctx.value_result(r);
                    check(&mut failures, &row, "long", &row["r"], &got);
                    count += 1;
                }
                "consts" => {
                    assert_eq!(row["LONGEST_TEXT"], json!(LONGEST_TEXT));
                    assert_eq!(row["longest"], json!(longest_text(&ctx.tree)));
                    for (pair, name) in row["GLOBAL_VALUE_NAMES"].as_array().unwrap().iter().zip(GLOBAL_VALUE_NAMES) {
                        assert_eq!(pair[0], json!(name));
                        let got = ctx.encode(&global_value_name(name).unwrap());
                        check(&mut failures, &row, "global", &pair[1], &got);
                    }
                    assert!(global_value_name("foo").is_none());
                    count += 4;
                }
                _ => {}
            }
        }
        let total = failures.len();
        failures.retain(|f| !f.is_empty());
        assert!(total == 0, "{} of {} checks failed:\n{}", total, count, failures.join("\n"));
        eprintln!("values: {} checks passed", count);
    }

    fn frame_case(tree: &mut JsTree, case: &str, a: &Value) -> VResult<()> {
        let one = Value::Number(1.0);
        match case {
            "str" => to_string(tree, a).map(drop),
            "num" => to_number(tree, a).map(drop),
            "prim" => to_primitive(tree, a).map(drop),
            "int" => to_int(tree, a).map(drop),
            "buf" => to_string(tree, &Value::new_buffer(vec![a.clone()])).map(drop),
            "add" => js_add(tree, a, &one).map(drop),
            "eq" => js_loose_equal(tree, a, &one).map(drop),
            "eqs" => js_loose_equal(tree, a, &Value::str("x")).map(drop),
            _ => {
                if let Some(op) = case.strip_prefix('b') {
                    binary_op(op).unwrap()(tree, a, &one).map(drop)
                } else {
                    unary_op(&case[1..]).unwrap()(tree, a).map(drop)
                }
            }
        }
    }

    #[test]
    fn values_frames() {
        let mut ctx = Ctx::new();
        let mut failures = Vec::new();
        let rows: Vec<J> = rows().into_iter().filter(|r| r["k"] == "frames").collect();
        for row in &rows {
            let a = ctx.decode(&row["a"]);
            let case = row["case"].as_str().unwrap();
            let fits = |ctx: &mut Ctx, limit: usize| {
                ctx.tree.set_frame_limit(limit, 0);
                let result = frame_case(&mut ctx.tree, case, &a);
                let failed = ctx.tree.take_failure().is_some();
                assert_eq!(failed, result == Err(ValueError::Failed));
                !failed
            };
            let (mut lo, mut hi) = (0usize, 600usize);
            while lo < hi {
                let mid = (lo + hi) / 2;
                if fits(&mut ctx, mid) {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            if json!(lo) != row["n"] {
                failures.push(format!("{} {}: expected {} got {}", case, row["a"], row["n"], lo));
            }
        }
        assert!(failures.is_empty(), "{} of {} frame records differ:\n{}", failures.len(), rows.len(), failures.join("\n"));
        eprintln!("values: {} frame records agree", rows.len());
    }
}
