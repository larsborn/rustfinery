//! The arithmetic of the value domain that needs neither the grid nor a tree: numerals, the
//! `System.Decimal` holding rules, the reading of a String as a number, numeric pairs, shifts,
//! the promotion and the stamping of a computed value (`values.py`, `_numeral` .. `_stamped`,
//! `_held`, `_decimal_quotient`, `_from_string`, `_rendered`, `_coerced_numeral`, ...).

use num_bigint::BigInt;
use num_traits::{One, Signed, ToPrimitive, Zero};

use super::decimal::{int_truediv, Context, Decimal, Number, Rounding};
use super::fact::*;
use crate::scripts::base::pystr;
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::MULTIPLIERS;

/// `_Throws`: PowerShell answers the application by throwing; `certain` is whether the throw was
/// computed value-precisely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Throw {
    pub certain: bool,
}

pub const THROW: Throw = Throw { certain: true };

pub type K<T> = Result<T, Throw>;

/// `_DECIMAL_ARITHMETIC`: `decimal.Context(prec=120)`.
pub const DECIMAL_ARITHMETIC: Context = Context::with_prec(120);

/// `_Number`: what a kernel computes in.
#[derive(Clone, Debug)]
pub enum Num {
    Int(BigInt),
    Float(f64),
    Bool(bool),
    Decimal(Decimal),
    Str(String),
    Tuple(Vec<Fact>),
}

impl Num {
    pub fn from_number(n: Number) -> Num {
        match n {
            Number::Int(i) => Num::Int(i),
            Number::Float(f) => Num::Float(f),
            Number::Decimal(d) => Num::Decimal(d),
        }
    }

    pub fn number(&self) -> Option<Number> {
        match self {
            Num::Int(i) => Some(Number::Int(i.clone())),
            Num::Bool(b) => Some(Number::Int(BigInt::from(*b as u8))),
            Num::Float(f) => Some(Number::Float(*f)),
            Num::Decimal(d) => Some(Number::Decimal(d.clone())),
            _ => None,
        }
    }
}

// ------------------------------------------------------------------------------------------------
// A raised Python exception
// ------------------------------------------------------------------------------------------------

thread_local! {
    static RAISED: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Notes that the reference raises an exception here (the unit fails); the first note is kept.
pub fn note_raise(message: &str) {
    RAISED.with(|r| {
        let mut r = r.borrow_mut();
        if r.is_none() {
            *r = Some(message.to_string());
        }
    });
}

/// The exception the reference raised in a value computation since the last call, if any. A
/// caller holding the tree hands it to `tree.fail_with`; see `raise_into`.
pub fn take_raised() -> Option<String> {
    RAISED.with(|r| r.borrow_mut().take())
}

// ------------------------------------------------------------------------------------------------
// Numerals
// ------------------------------------------------------------------------------------------------

fn chars_len(text: &str) -> usize {
    text.chars().count()
}

fn drop_last(text: &str, n: usize) -> &str {
    let count = chars_len(text);
    let keep = count.saturating_sub(n);
    match text.char_indices().nth(keep) {
        Some((i, _)) => &text[..i],
        None => text,
    }
}

fn last_char_lower(text: &str) -> String {
    match text.chars().last() {
        Some(c) => pystr::lower(&c.to_string()),
        None => String::new(),
    }
}

fn ascii_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn hex_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `_REAL_DIGITS.match(text)`: `(?:[0-9]*\.[0-9]+|[0-9]+\.?)(?:e[+-]?[0-9]+)?\Z`, ignoring case.
fn real_digits(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = 0;
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let int_len = i - int_start;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if int_len == 0 && i == frac_start {
            return false;
        }
    } else if int_len == 0 {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
            j += 1;
        }
        let start = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > start {
            i = j;
        }
    }
    i == b.len()
}

/// `_numeral(raw)`: the fact a numeric literal's spelling denotes.
pub fn numeral(raw: &str) -> Fact {
    if raw.contains('_') {
        return Fact::Unknown;
    }
    let mut text = raw;
    let mut sign: i32 = 1;
    if let Some(first) = text.chars().next() {
        if first == '-' || first == '+' {
            sign = if first == '-' { -1 } else { 1 };
            text = &text[1..];
        }
    }
    let mut multiplier: u64 = 1;
    let lowered = pystr::lower(text);
    for (suffix, factor) in MULTIPLIERS {
        if lowered.ends_with(suffix) {
            multiplier = factor;
            text = drop_last(text, suffix.len());
            break;
        }
    }
    let head: String = text.chars().take(2).collect();
    if pystr::lower(&head) == "0x" {
        let rest = match text.char_indices().nth(2) {
            Some((i, _)) => &text[i..],
            None => "",
        };
        return hex_numeral(rest, sign, multiplier);
    }
    decimal_numeral(text, sign, multiplier)
}

fn hex_numeral(digits: &str, sign: i32, multiplier: u64) -> Fact {
    let mut digits = digits;
    let long_suffix = last_char_lower(digits) == "l";
    if long_suffix {
        digits = drop_last(digits, 1);
    }
    if !hex_digits(digits) {
        return Fact::Unknown;
    }
    let magnitude = BigInt::parse_bytes(digits.as_bytes(), 16).unwrap();
    let multiplier = BigInt::from(multiplier);
    if long_suffix {
        if magnitude > BigInt::from(i64::MAX) {
            return Fact::Unknown;
        }
        return long(&(magnitude * sign * multiplier));
    }
    let (width, value) = if magnitude <= BigInt::from(0xFFFF_FFFFu64) {
        let value = if magnitude > BigInt::from(0x7FFF_FFFF) { &magnitude - BigInt::from(1u64 << 32) } else { magnitude };
        (INT32.clone(), value)
    } else if magnitude <= BigInt::from(u64::MAX) {
        let value = if magnitude > BigInt::from(i64::MAX) { &magnitude - (BigInt::one() << 64) } else { magnitude };
        (INT64.clone(), value)
    } else {
        return Fact::Unknown;
    };
    if value.is_negative() && multiplier != BigInt::one() {
        return Fact::Unknown;
    }
    no_narrower_than(&width, &(value * sign * multiplier))
}

fn decimal_numeral(text: &str, sign: i32, multiplier: u64) -> Fact {
    let mut text = text;
    let mut suffix = last_char_lower(text);
    if suffix == "l" || suffix == "d" {
        text = drop_last(text, 1);
    } else {
        suffix.clear();
    }
    if ascii_digits(text) {
        let Some(magnitude) = integer_of_digits(text) else {
            return Fact::Unknown;
        };
        let value = magnitude * multiplier * sign;
        return match suffix.as_str() {
            "l" => long(&value),
            "d" => decimal_at(&Decimal::from_int(&value)),
            _ => widest_needed(&value),
        };
    }
    if !real_digits(text) {
        return Fact::Unknown;
    }
    if !suffix.is_empty() && multiplier != 1 {
        return Fact::Unknown;
    }
    if suffix == "d" {
        let Some(mut spelled) = Decimal::from_str(text) else {
            return Fact::Unknown;
        };
        if sign < 0 {
            spelled = spelled.copy_negate();
        }
        return match expanded(&spelled) {
            Some(e) => decimal_at(&e),
            // Python: a positive exponent this large is spread into that many digits (and `_held`
            // then reads them quadratically: temp/bugs/scripting-ps1.md); no type holds it.
            None => Fact::Unknown,
        };
    }
    if suffix == "l" {
        let Some(spelled) = Decimal::from_str(text) else {
            return Fact::Unknown;
        };
        if spelled.adjusted() > 40 {
            return Fact::Unknown;
        }
        return long(&(spelled.round() * sign));
    }
    let value = pystr::float(text).unwrap_or(f64::NAN);
    double_of_float(sign as f64 * value * multiplier as f64)
}

/// `_decimal_at(value)`.
pub fn decimal_at(value: &Decimal) -> Fact {
    match held(value) {
        Some(h) => Fact::decimal(h),
        None => Fact::Unknown,
    }
}

/// `_widest_needed(value)`: the narrowest type that holds an unsuffixed decimal numeral.
pub fn widest_needed(value: &BigInt) -> Fact {
    if within(value, (-0x8000_0000, 0x7FFF_FFFF)) {
        return Fact::int(&INT32, value.clone());
    }
    if within(value, (i64::MIN as i128, i64::MAX as i128)) {
        return Fact::int(&INT64, value.clone());
    }
    if in_decimal_range(value) {
        return Fact::decimal(Decimal::from_int(value));
    }
    double_of_int(value)
}

/// `_no_narrower_than(floor, value)`.
pub fn no_narrower_than(floor: &TypeName, value: &BigInt) -> Fact {
    let fact = widest_needed(value);
    if *floor == *INT64 && has_type(&fact, &INT32) {
        return Fact::int(&INT64, value.clone());
    }
    fact
}

/// `_long(value)`.
pub fn long(value: &BigInt) -> Fact {
    if within(value, (i64::MIN as i128, i64::MAX as i128)) {
        Fact::int(&INT64, value.clone())
    } else {
        Fact::Unknown
    }
}

/// `_double(value)` of an integer: `UNKNOWN` where `float(value)` overflows.
pub fn double_of_int(value: &BigInt) -> Fact {
    match value.to_f64() {
        Some(f) if f.is_finite() => Fact::double(f),
        _ => Fact::Unknown,
    }
}

/// `_double(value)` of a float (which never overflows).
pub fn double_of_float(value: f64) -> Fact {
    Fact::double(value)
}

// ------------------------------------------------------------------------------------------------
// System.Decimal
// ------------------------------------------------------------------------------------------------

/// `_expanded(value)`: a positive exponent spread into the coefficient. `None` only for a nonzero
/// value whose exponent is so large that no `System.Decimal` holds it (every caller refuses such a
/// value; the reference builds the digits).
pub fn expanded(value: &Decimal) -> Option<Decimal> {
    if value.exponent <= 0 {
        return Some(value.clone());
    }
    if value.is_zero() {
        return Some(Decimal::new(value.negative, num_bigint::BigUint::zero(), 0));
    }
    if value.exponent > 200 {
        return None;
    }
    Some(Decimal::new(value.negative, &value.coefficient * num_bigint::BigUint::from(10u32).pow(value.exponent as u32), 0))
}

/// `_held(value)`: the `Decimal` a `System.Decimal` holds for `value`, or `None` where that asks
/// a rounding. `Err` where the reference raises `IndexError` (a zero written with more than 29
/// places: temp/bugs/scripting-ps1.md).
pub fn held_checked(value: &Decimal) -> Result<Option<Decimal>, ()> {
    let (_, mut digits, mut exponent) = value.as_tuple();
    let max = Decimal::from_int(&DECIMAL_MAX).coefficient;
    let mut coefficient = value.coefficient.clone();
    while exponent < -28 || coefficient > max {
        let Some(&last) = digits.last() else {
            return Err(());
        };
        if exponent >= 0 || last != 0 {
            return Ok(None);
        }
        coefficient /= 10u32;
        digits.pop();
        exponent += 1;
    }
    Ok(Some(Decimal::from_tuple(value.negative, &digits, exponent)))
}

/// `_held(value)`; the reference's `IndexError` is noted (`note_raise`) and answers `None`.
pub fn held(value: &Decimal) -> Option<Decimal> {
    match held_checked(value) {
        Ok(h) => h,
        Err(()) => {
            note_raise("IndexError: tuple index out of range");
            None
        }
    }
}

/// `_DECIMAL_STEP`: `Decimal(1).scaleb(-28)`.
pub fn decimal_step() -> Decimal {
    Decimal::new(false, num_bigint::BigUint::one(), -28)
}

/// `_decimal_quotient(a, b)`.
pub fn decimal_quotient(a: &Decimal, b: &Decimal) -> K<Option<Decimal>> {
    let Some(exact) = a.div(b, &DECIMAL_ARITHMETIC) else {
        return Ok(None);
    };
    if !decimal_in_range(&exact) {
        return Err(THROW);
    }
    if let Some(h) = held(&exact) {
        return Ok(Some(h));
    }
    let step = decimal_step();
    let down = exact.quantize(&step, Rounding::HalfDown, &DECIMAL_ARITHMETIC);
    let up = exact.quantize(&step, Rounding::HalfUp, &DECIMAL_ARITHMETIC);
    match (down, up) {
        (Some(d), Some(u)) if d == u => Ok(Some(d)),
        _ => Ok(None),
    }
}

/// `_decimal_remainder(a, b)`.
pub fn decimal_remainder(a: &Decimal, b: &Decimal) -> Option<Decimal> {
    a.rem(b, &DECIMAL_ARITHMETIC)
}

/// `_decimal_result(value)`.
pub fn decimal_result(value: Num) -> K<Option<Num>> {
    if let Num::Decimal(d) = &value {
        let Some(e) = expanded(d) else {
            return Err(THROW);
        };
        if !decimal_in_range(&e) {
            return Err(THROW);
        }
        return Ok(held(&e).map(Num::Decimal));
    }
    Ok(finite(value))
}

/// `_finite(value)`.
pub fn finite(value: Num) -> Option<Num> {
    match value {
        Num::Float(f) if !f.is_finite() => None,
        other => Some(other),
    }
}

/// The three arithmetic operators of `_ARITHMETIC`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arith {
    Add,
    Sub,
    Mul,
}

impl Arith {
    pub fn of(operator: &str) -> Option<Arith> {
        match operator {
            "+" => Some(Arith::Add),
            "-" => Some(Arith::Sub),
            "*" => Some(Arith::Mul),
            _ => None,
        }
    }
}

fn to_decimal(n: &Num) -> Option<Decimal> {
    match n {
        Num::Decimal(d) => Some(d.clone()),
        Num::Int(i) => Some(Decimal::from_int(i)),
        Num::Bool(b) => Some(Decimal::from_i64(*b as i64)),
        _ => None,
    }
}

fn to_float(n: &Num) -> Option<f64> {
    match n {
        Num::Float(f) => Some(*f),
        Num::Int(i) => i.to_f64().filter(|f| f.is_finite()),
        Num::Bool(b) => Some(*b as u8 as f64),
        Num::Decimal(d) => Some(d.to_f64()),
        _ => None,
    }
}

fn to_int(n: &Num) -> Option<BigInt> {
    match n {
        Num::Int(i) => Some(i.clone()),
        Num::Bool(b) => Some(BigInt::from(*b as u8)),
        _ => None,
    }
}

/// Python's `a <op> b` over two numbers (a `Decimal` beside an `int` converts the `int`; a
/// `Decimal` beside a `float` raises `TypeError` in Python and is `None` here).
pub fn arith(op: Arith, a: &Num, b: &Num, context: &Context) -> Option<Num> {
    let is_dec = matches!(a, Num::Decimal(_)) || matches!(b, Num::Decimal(_));
    let is_float = matches!(a, Num::Float(_)) || matches!(b, Num::Float(_));
    if is_dec {
        if is_float {
            return None;
        }
        let (x, y) = (to_decimal(a)?, to_decimal(b)?);
        let r = match op {
            Arith::Add => x.add(&y, context),
            Arith::Sub => x.sub(&y, context),
            Arith::Mul => x.mul(&y, context),
        }?;
        return Some(Num::Decimal(r));
    }
    if is_float {
        let (x, y) = (to_float(a)?, to_float(b)?);
        return Some(Num::Float(match op {
            Arith::Add => x + y,
            Arith::Sub => x - y,
            Arith::Mul => x * y,
        }));
    }
    let (x, y) = (to_int(a)?, to_int(b)?);
    Some(Num::Int(match op {
        Arith::Add => x + y,
        Arith::Sub => x - y,
        Arith::Mul => x * y,
    }))
}

/// `_computed(arithmetic, a, b)`.
pub fn computed(op: Arith, a: &Num, b: &Num) -> K<Option<Num>> {
    let is_dec = matches!(a, Num::Decimal(_)) || matches!(b, Num::Decimal(_));
    let context = if is_dec { DECIMAL_ARITHMETIC } else { Context::default_context() };
    match arith(op, a, b, &context) {
        Some(value) => decimal_result(value),
        None => Ok(None),
    }
}

/// `a / b` over the numeric pair, Python's `operator.truediv` (with `b` nonzero).
pub fn truediv(a: &Num, b: &Num) -> Option<Num> {
    match (a, b) {
        (Num::Int(x), Num::Int(y)) => int_truediv(x, y).map(Num::Float),
        _ => {
            let (x, y) = (to_float(a)?, to_float(b)?);
            Some(Num::Float(x / y))
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Casts out of a String, and the text of a value
// ------------------------------------------------------------------------------------------------

/// `_CAST_DECIMAL.match(text)`: `[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)\Z`.
fn cast_decimal(text: &str) -> bool {
    let body = text.strip_prefix(['+', '-']).unwrap_or(text);
    let b = body.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 {
        if i < b.len() && b[i] == b'.' {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
        }
        return i == b.len();
    }
    if b.first() == Some(&b'.') {
        return b.len() > 1 && b[1..].iter().all(u8::is_ascii_digit);
    }
    false
}

/// `_CAST_HEX.match(text)`: `0[xX][0-9a-fA-F]+\Z`.
fn cast_hex(text: &str) -> bool {
    (text.starts_with("0x") || text.starts_with("0X")) && hex_digits(&text[2..])
}

/// `_from_string(target, text)`.
pub fn from_string(target: &TypeName, text: &str) -> K<Option<Num>> {
    if *target == *BOOLEAN {
        return Ok(Some(Num::Bool(!text.is_empty())));
    }
    if *target == *CHAR {
        if pystr::len(text) != 1 {
            return Err(THROW);
        }
        return Ok(Some(Num::Str(text.to_string())));
    }
    let Some(bounds) = integer_range(target) else {
        return Ok(None);
    };
    if text.is_empty() {
        return Ok(Some(Num::Int(BigInt::zero())));
    }
    let digits = text.trim_matches([' ', '\t', '\r', '\n']);
    if cast_hex(digits) {
        let magnitude = BigInt::parse_bytes(digits[2..].as_bytes(), 16).unwrap();
        return match pattern_at_width(bounds, &magnitude) {
            Some(v) => Ok(Some(Num::Int(v))),
            None => Err(THROW),
        };
    }
    if !cast_decimal(digits) {
        return Ok(None);
    }
    let Some(spelled) = Decimal::from_str(digits) else {
        return Ok(None);
    };
    let rounded = spelled.round();
    within_or_throw(bounds, rounded).map(|v| Some(Num::Int(v)))
}

/// `_rounded(number)`: the integer a number converts to, half to even.
pub fn rounded(number: &Number) -> Option<BigInt> {
    match number {
        Number::Int(i) => Some(i.clone()),
        Number::Float(f) => pystr::round(*f).ok(),
        Number::Decimal(d) => Some(d.round()),
    }
}

/// `_character(code)`.
pub fn character(code: &BigInt) -> K<String> {
    match code.to_u32() {
        Some(c) if c <= 0xFFFF => Ok(pystr::chr(c).map(String::from).unwrap_or_default()),
        _ => Err(THROW),
    }
}

/// `_within(bounds, value)`.
pub fn within_or_throw(bounds: (i128, i128), value: BigInt) -> K<BigInt> {
    if within(&value, bounds) {
        Ok(value)
    } else {
        Err(THROW)
    }
}

/// `_double_text(payload)`: the text 5.1 writes a `Double` as, `%.15g` with a capital `E`.
pub fn double_text(payload: f64) -> Option<String> {
    if !payload.is_finite() {
        return None;
    }
    if payload == 0.0 && payload.is_sign_negative() {
        return None;
    }
    crate::format::pyformat::format_float(payload, ".15g").ok().map(|t| t.replace('e', "E"))
}

/// `str(payload)`.
pub fn payload_str(payload: &Payload) -> String {
    match payload {
        Payload::Int(i) => i.to_string(),
        Payload::Bool(b) => (if *b { "True" } else { "False" }).to_string(),
        Payload::Float(f) => crate::value::float_repr(*f),
        Payload::Decimal(d) => d.to_sci_string(),
        Payload::Str(s) => s.clone(),
        Payload::Tuple(_) => payload.repr(),
    }
}

/// `_rendered(fact)`: the text a cast to `String` produces.
pub fn rendered(fact: &Constant) -> Option<String> {
    if fact.ty == *STRING {
        return match &fact.payload {
            Payload::Str(s) => Some(s.clone()),
            _ => None,
        };
    }
    if fact.ty == *DECIMAL {
        return match &fact.payload {
            Payload::Decimal(d) => Some(d.format_f()),
            _ => None,
        };
    }
    if fact.ty == *DOUBLE {
        return match &fact.payload {
            Payload::Float(f) => double_text(*f),
            _ => None,
        };
    }
    if is_integer_type(&fact.ty) || fact.ty == *CHAR || fact.ty == *BOOLEAN {
        return Some(payload_str(&fact.payload));
    }
    None
}

/// `_rendered(fact)` of any fact (`None` for one that is not a constant).
pub fn rendered_fact(fact: &Fact) -> Option<String> {
    fact.as_constant().and_then(rendered)
}

/// `_numeric_source(fact)`: the number a cast reads this value as.
pub fn numeric_source(fact: &Constant) -> Option<Number> {
    let payload = &fact.payload;
    if fact.ty == *BOOLEAN {
        if let Payload::Bool(b) = payload {
            return Some(Number::Int(BigInt::from(*b as u8)));
        }
    }
    if is_integer_type(&fact.ty) {
        match payload {
            Payload::Int(i) => return Some(Number::Int(i.clone())),
            Payload::Bool(b) => return Some(Number::Int(BigInt::from(*b as u8))),
            _ => {}
        }
    }
    if fact.ty == *CHAR {
        if let Payload::Str(s) = payload {
            let mut chars = s.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                return Some(Number::Int(BigInt::from(pystr::ord(c))));
            }
        }
    }
    if fact.ty == *DECIMAL {
        if let Payload::Decimal(d) = payload {
            return Some(Number::Decimal(d.clone()));
        }
    }
    if fact.ty == *DOUBLE {
        if let Payload::Float(f) = payload {
            return Some(Number::Float(*f));
        }
    }
    None
}

// ------------------------------------------------------------------------------------------------
// Strings read as numbers
// ------------------------------------------------------------------------------------------------

/// `_coerced_numeral(fact)`: `None` for a fact that is not a String, `UNKNOWN` for one that spells
/// no number, else the numeral it spells.
pub fn coerced_numeral(fact: &Fact) -> Option<Fact> {
    let c = fact.as_constant()?;
    if c.ty != *STRING {
        return None;
    }
    let Payload::Str(text) = &c.payload else {
        return Some(Fact::Unknown);
    };
    let trimmed = text.trim_matches([' ', '\t', '\r', '\n', '\x0b', '\x0c']);
    if trimmed.is_empty() {
        return Some(Fact::int(&INT32, 0));
    }
    let read_as = numeral(trimmed);
    if let Some(rc) = read_as.as_constant() {
        if let Payload::Float(f) = rc.payload {
            if !f.is_finite() {
                return Some(Fact::Unknown);
            }
        }
    }
    Some(read_as)
}

/// `_COERCION_HEX.match(text)`: `(?:0[xX]|&[hH]|#)[0-9a-fA-F]+\Z`.
fn coercion_hex(text: &str) -> bool {
    let rest = if text.starts_with("0x") || text.starts_with("0X") || text.starts_with("&h") || text.starts_with("&H") {
        &text[2..]
    } else if let Some(rest) = text.strip_prefix('#') {
        rest
    } else {
        return false;
    };
    hex_digits(rest)
}

/// `_COERCION_NUMERIC.match(text)`: `[+-]?[0-9,]*\.?[0-9]*(?:[eE][+-]?[0-9]+)?\Z`.
fn coercion_numeric(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b',') {
        i += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
    }
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
            j += 1;
        }
        let start = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > start {
            i = j;
        }
    }
    i == b.len()
}

/// `_coercion_rejects(text)`: whether 5.1 is certain to throw reading a number out of `text`.
pub fn coercion_rejects(text: &str) -> bool {
    let trimmed = pystr::strip(text);
    if trimmed.is_empty() || coercion_hex(trimmed) {
        return false;
    }
    !coercion_numeric(trimmed)
}

/// `_coercion_is_certain_reject(fact)`.
pub fn coercion_is_certain_reject(fact: &Fact) -> bool {
    match text_ref(fact) {
        Some(text) => coercion_rejects(text),
        None => false,
    }
}

/// `_string_cast_certainly_throws(fact, target)`.
pub fn string_cast_certainly_throws(fact: &Fact, target: &TypeName) -> bool {
    is_integer_type(target) && coercion_is_certain_reject(fact)
}

// ------------------------------------------------------------------------------------------------
// Operands
// ------------------------------------------------------------------------------------------------

/// `_is_domain_integer(fact)`.
pub fn is_domain_integer(fact: &Fact) -> bool {
    match fact {
        Fact::Null => true,
        Fact::Constant(c) => matches!(c.payload, Payload::Int(_)) && is_integer_type(&c.ty),
        _ => false,
    }
}

/// `_integer_payload(fact)`.
pub fn integer_payload(fact: &Fact) -> BigInt {
    match fact {
        Fact::Constant(c) => match &c.payload {
            Payload::Int(i) => i.clone(),
            Payload::Bool(b) => BigInt::from(*b as u8),
            _ => BigInt::zero(),
        },
        _ => BigInt::zero(),
    }
}

/// The truthiness of a Python payload.
pub fn payload_truthy(payload: &Payload) -> bool {
    match payload {
        Payload::Int(i) => !i.is_zero(),
        Payload::Bool(b) => *b,
        Payload::Float(f) => *f != 0.0,
        Payload::Decimal(d) => !d.is_zero(),
        Payload::Str(s) => !s.is_empty(),
        Payload::Tuple(t) => !t.is_empty(),
    }
}

/// `_truth_value(fact)`: the number a `Boolean` computes as.
pub fn truth_value(fact: &Fact) -> Option<BigInt> {
    let c = fact.as_constant()?;
    if c.ty != *BOOLEAN {
        return None;
    }
    Some(BigInt::from(payload_truthy(&c.payload) as u8))
}

/// `_char_code(fact)`: the number a `Char` computes as.
pub fn char_code(fact: &Fact) -> Option<BigInt> {
    let c = fact.as_constant()?;
    if c.ty != *CHAR {
        return None;
    }
    let Payload::Str(s) = &c.payload else {
        return None;
    };
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) => Some(BigInt::from(pystr::ord(ch))),
        _ => None,
    }
}

/// `_shift_count(fact)`.
pub fn shift_count(fact: &Fact) -> Option<BigInt> {
    if is_domain_integer(fact) {
        return Some(integer_payload(fact));
    }
    char_code(fact).or_else(|| truth_value(fact))
}

/// `_shifted(value, count, width, left)`.
pub fn shifted(value: &BigInt, count: u32, width: u32, left: bool) -> BigInt {
    if !left {
        return value >> count as usize;
    }
    let span = BigInt::one() << width as usize;
    let mut result = (value << count as usize) & (&span - 1);
    if result < BigInt::zero() {
        result += &span;
    }
    if result >= (&span >> 1usize) {
        result - span
    } else {
        result
    }
}

/// `_bitwise_operand(fact)`.
pub fn bitwise_operand(fact: &Fact) -> K<Option<BigInt>> {
    if is_domain_integer(fact) {
        return Ok(Some(integer_payload(fact)));
    }
    if let Some(code) = char_code(fact) {
        return Ok(Some(code));
    }
    if let Some(truth) = truth_value(fact) {
        return Ok(Some(truth));
    }
    let Some(coerced) = coerced_numeral(fact) else {
        return Ok(None);
    };
    if coerced.as_constant().is_none() {
        return Err(Throw { certain: coercion_is_certain_reject(fact) });
    }
    Ok(if is_domain_integer(&coerced) { Some(integer_payload(&coerced)) } else { None })
}

/// `_numeric_pair(left, right)`: the two operands as numbers that compute as the promoted pair.
pub fn numeric_pair(left: &Fact, right: &Fact) -> K<Option<(Num, Num)>> {
    #[derive(PartialEq)]
    enum Kind {
        I,
        M,
        F,
    }
    let mut kinds = Vec::with_capacity(2);
    let mut values: Vec<Num> = Vec::with_capacity(2);
    for operand in [left, right] {
        let mut fact = operand.clone();
        if let Some(coerced) = coerced_numeral(operand) {
            if coerced.as_constant().is_none() {
                return Err(Throw { certain: coercion_is_certain_reject(operand) });
            }
            fact = coerced;
        }
        if is_domain_integer(&fact) {
            kinds.push(Kind::I);
            values.push(Num::Int(integer_payload(&fact)));
            continue;
        }
        if let Some(number) = char_code(&fact).or_else(|| truth_value(&fact)) {
            kinds.push(Kind::I);
            values.push(Num::Int(number));
            continue;
        }
        let Some(c) = fact.as_constant() else {
            return Ok(None);
        };
        match &c.payload {
            Payload::Decimal(d) if c.ty == *DECIMAL => {
                kinds.push(Kind::M);
                values.push(Num::Decimal(d.clone()));
            }
            Payload::Float(f) if c.ty == *DOUBLE => {
                kinds.push(Kind::F);
                values.push(Num::Float(*f));
            }
            _ => return Ok(None),
        }
    }
    let has_m = kinds.contains(&Kind::M);
    let has_f = kinds.contains(&Kind::F);
    if has_m && has_f {
        return Ok(None);
    }
    let b = values.pop().unwrap();
    let a = values.pop().unwrap();
    if has_m {
        return Ok(Some((Num::Decimal(to_decimal(&a).unwrap()), Num::Decimal(to_decimal(&b).unwrap()))));
    }
    if has_f {
        // `float(int)`: the integers here are inside the 64-bit widths and never overflow.
        return Ok(Some((Num::Float(to_float(&a).unwrap()), Num::Float(to_float(&b).unwrap()))));
    }
    Ok(Some((a, b)))
}

// ------------------------------------------------------------------------------------------------
// Promotion and stamping
// ------------------------------------------------------------------------------------------------

/// The arithmetic `_promotion` selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Promotion {
    Int,
    UInt,
    Long,
    ULong,
    Decimal,
    Double,
}

/// `_TYPE_CODE.get(ty)`.
pub fn type_code(ty: &TypeName) -> Option<u32> {
    if !ty.ranks.is_empty() || !ty.arguments.is_empty() || ty.arity != 0 || ty.pointers != 0 || ty.byref || ty.assembly.is_some() {
        return None;
    }
    Some(match ty.name.as_str() {
        "System.Boolean" => 3,
        "System.Char" => 4,
        "System.SByte" => 5,
        "System.Byte" => 6,
        "System.Int16" => 7,
        "System.UInt16" => 8,
        "System.Int32" => 9,
        "System.UInt32" => 10,
        "System.Int64" => 11,
        "System.UInt64" => 12,
        "System.Double" => 14,
        "System.Decimal" => 15,
        _ => return None,
    })
}

/// `_is_negative(fact)`: whether a signed integer operand carries a negative value.
pub fn is_negative(fact: &Fact) -> bool {
    let Some(c) = fact.as_constant() else {
        return false;
    };
    let signed = c.ty == *SBYTE || c.ty == *INT16 || c.ty == *INT32 || c.ty == *INT64;
    signed && matches!(&c.payload, Payload::Int(i) if i.is_negative())
}

/// `_promotion(left, right)`.
pub fn promotion(left: &Fact, right: &Fact) -> Option<Promotion> {
    if left.is_null() || right.is_null() {
        return None;
    }
    let mut top = 0;
    for fact in [left, right] {
        let coerced = coerced_numeral(fact);
        let name = type_of(coerced.as_ref().unwrap_or(fact))?;
        let code = type_code(&name)?;
        top = top.max(code);
    }
    let negative = || is_negative(left) || is_negative(right);
    Some(if top <= 9 {
        Promotion::Int
    } else if top == 10 {
        if negative() {
            Promotion::Long
        } else {
            Promotion::UInt
        }
    } else if top == 11 {
        Promotion::Long
    } else if top == 12 {
        if negative() {
            Promotion::Decimal
        } else {
            Promotion::ULong
        }
    } else if top == 15 {
        Promotion::Decimal
    } else {
        Promotion::Double
    })
}

/// `_promoted(value, promotion)`.
pub fn promoted(value: &Num, promotion: Promotion) -> Fact {
    let (natural, widened): (&TypeName, Option<&TypeName>) = match promotion {
        Promotion::Int => (&INT32, Some(&DOUBLE)),
        Promotion::UInt => (&UINT32, Some(&DOUBLE)),
        Promotion::Long => (&INT64, Some(&DOUBLE)),
        Promotion::ULong => (&UINT64, Some(&DOUBLE)),
        Promotion::Decimal => (&DECIMAL, None),
        Promotion::Double => (&DOUBLE, None),
    };
    match value {
        Num::Bool(b) => Fact::boolean(*b),
        Num::Int(i) => {
            if let Some(bounds) = integer_range(natural) {
                if within(i, bounds) {
                    return Fact::int(natural, i.clone());
                }
                return if widened.is_none() { Fact::Unknown } else { double_of_int(i) };
            }
            Fact::Unknown
        }
        Num::Decimal(d) => {
            if std::ptr::eq(natural, &*DECIMAL) {
                Fact::decimal(d.clone())
            } else {
                Fact::Unknown
            }
        }
        Num::Float(f) => {
            let is_double = std::ptr::eq(natural, &*DOUBLE) || widened.is_some_and(|w| std::ptr::eq(w, &*DOUBLE));
            if !is_double || !f.is_finite() {
                Fact::Unknown
            } else {
                Fact::double(*f)
            }
        }
        _ => Fact::Unknown,
    }
}

/// `_stamped(value, candidates)`: the fact a computed value has given the types a cell recorded.
pub fn stamped(value: &Num, candidates: &[TypeName]) -> Fact {
    let has = |ty: &TypeName| candidates.iter().any(|c| c == ty);
    match value {
        Num::Bool(b) => {
            if has(&BOOLEAN) {
                Fact::boolean(*b)
            } else {
                Fact::Unknown
            }
        }
        Num::Int(i) => {
            let holders: Vec<&TypeName> =
                integer_widths().into_iter().filter(|(ty, low, high)| has(ty) && within(i, (*low, *high))).map(|(ty, _, _)| ty).collect();
            if holders.len() == 1 {
                return Fact::int(holders[0], i.clone());
            }
            if !holders.is_empty() {
                return Fact::Unknown;
            }
            if has(&DECIMAL) && in_decimal_range(i) {
                return Fact::decimal(Decimal::from_int(i));
            }
            if has(&DOUBLE) {
                double_of_int(i)
            } else {
                Fact::Unknown
            }
        }
        Num::Decimal(d) => {
            if has(&DECIMAL) {
                Fact::decimal(d.clone())
            } else {
                Fact::Unknown
            }
        }
        Num::Str(s) => {
            let holders: Vec<&TypeName> = [&*CHAR, &*STRING].into_iter().filter(|t| has(t)).collect();
            if holders.len() == 1 {
                Fact::constant(holders[0].clone(), Payload::Str(s.clone()))
            } else {
                Fact::Unknown
            }
        }
        Num::Float(f) => {
            if has(&DOUBLE) {
                Fact::double(*f)
            } else {
                Fact::Unknown
            }
        }
        Num::Tuple(items) => {
            if has(&OBJECT_ARRAY) {
                Fact::tuple(OBJECT_ARRAY.clone(), items.clone())
            } else {
                Fact::Unknown
            }
        }
    }
}

/// The value of a payload as a kernel number (`right.payload` handed back by `$null + right`).
pub fn num_of_payload(payload: &Payload) -> Num {
    match payload {
        Payload::Int(i) => Num::Int(i.clone()),
        Payload::Float(f) => Num::Float(*f),
        Payload::Decimal(d) => Num::Decimal(d.clone()),
        Payload::Str(s) => Num::Str(s.clone()),
        Payload::Bool(b) => Num::Bool(*b),
        Payload::Tuple(t) => Num::Tuple(t.clone()),
    }
}

// ------------------------------------------------------------------------------------------------
// Text joins
// ------------------------------------------------------------------------------------------------

/// `_is_text(fact)`: a String or a Char constant.
pub fn is_text(fact: &Fact) -> bool {
    matches!(fact, Fact::Constant(c) if c.ty == *STRING || c.ty == *CHAR)
}

/// `_joined(elements, separator)`.
pub fn joined(elements: &[Fact], separator: Option<&str>) -> Option<String> {
    let mut texts: Vec<String> = Vec::with_capacity(elements.len());
    for one in elements {
        if one.is_null() {
            texts.push(String::new());
            continue;
        }
        if is_array(one) {
            return None;
        }
        let c = one.as_constant()?;
        texts.push(rendered(c)?);
    }
    if texts.len() < 2 {
        return Some(texts.concat());
    }
    separator.map(|s| texts.join(s))
}

/// `_concatenated(left, right, settings)`.
pub fn concatenated(left: &Constant, right: &Fact, settings: &ValueSettings) -> Option<String> {
    let head = rendered(left)?;
    if right.is_null() {
        return Some(head);
    }
    let tail = if let Some(elements) = elements_of(right) {
        joined(&elements, settings.separator.as_deref())
    } else if let Some(c) = right.as_constant() {
        rendered(c)
    } else {
        return None;
    }?;
    if pystr::len(&head) + pystr::len(&tail) > settings.max_size {
        return None;
    }
    Some(head + &tail)
}

/// `_replicated(fact)`: whether a left operand of `*` is repeated rather than multiplied.
pub fn replicated(fact: &Fact) -> bool {
    is_array(fact) || has_type(fact, &STRING) && fact.as_constant().is_some()
}
