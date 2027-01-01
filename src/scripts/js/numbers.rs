//! The JavaScript Number value domain: a port of `refinery.lib.scripts.js.numbers`.
//!
//! A Number is an IEEE-754 double, an `f64` here. A Python `int` that the reference coerces is a
//! [`BigInt`] (`to_js_number`); text that names a Number is read the way the reference reads it.

use num_bigint::BigInt;
use num_traits::{FromPrimitive, Num, ToPrimitive, Zero};

use super::token::{is_line_terminator, is_whitespace};
use crate::error::{Error, Result};

/// `to_js_number` for a Python `int`: the double it rounds to, an infinity past the range.
pub fn to_js_number(value: &BigInt) -> f64 {
    match value.to_f64() {
        Some(f) => f,
        None => {
            if value.sign() == num_bigint::Sign::Minus {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        }
    }
}

/// `TRIMMABLE_WHITESPACE`: WhiteSpace and the line terminators.
pub fn is_trimmable(c: char) -> bool {
    is_whitespace(c) || is_line_terminator(c)
}

/// `text.strip(TRIMMABLE_WHITESPACE)`.
pub fn trim(text: &str) -> &str {
    text.trim_matches(is_trimmable)
}

/// `is_negative_zero`.
pub fn is_negative_zero(value: f64) -> bool {
    value == 0.0 && value.is_sign_negative()
}

/// `ARRAY_INDEX_LIMIT`.
pub const ARRAY_INDEX_LIMIT: u64 = 0xFFFF_FFFF;

/// `canonical_array_index`: the index `key` denotes as an array index.
pub fn canonical_array_index(key: &str) -> Option<u64> {
    if key.is_empty() || key.chars().count() > 10 || !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let index: u64 = key.parse().ok()?;
    if index.to_string() != key || index >= ARRAY_INDEX_LIMIT {
        return None;
    }
    Some(index)
}

/// `exact_integer`: the integer `value` is, or `None`.
pub fn exact_integer(value: f64) -> Option<BigInt> {
    if !value.is_finite() {
        return None;
    }
    let integer = BigInt::from_f64(value.trunc()).unwrap_or_else(BigInt::zero);
    if value.trunc() == value {
        Some(integer)
    } else {
        None
    }
}

/// `exact_integer` for a caller that only needs a machine integer: `None` where the value is no
/// integer or does not fit.
pub fn exact_i64(value: f64) -> Option<i64> {
    if !value.is_finite() || value.trunc() != value {
        return None;
    }
    if (-9.223_372_036_854_776e18..9.223_372_036_854_776e18).contains(&value) {
        Some(value as i64)
    } else {
        None
    }
}

/// `apply_sign`.
pub fn apply_sign(magnitude: f64, negative: bool) -> f64 {
    magnitude.copysign(if negative { -1.0 } else { 1.0 })
}

/// `ImplementationApproximated`: a Number every engine may approximate in its own way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImplementationApproximated;

fn prefixed_radix(c: char) -> Option<u32> {
    match c.to_ascii_lowercase() {
        'b' => Some(2),
        'o' => Some(8),
        'x' => Some(16),
        _ => None,
    }
}

/// `_MAX_DIGITS_IN_A_DOUBLE[radix]`.
pub fn max_digits_in_a_double(radix: u32) -> usize {
    (1024.0 / (radix as f64).log2()).ceil() as usize
}

fn radix_read_exactly(radix: u32) -> bool {
    matches!(radix, 2 | 4 | 8 | 10 | 16 | 32)
}

fn denotes_an_infinity(digits: &str, radix: u32) -> bool {
    let limit = max_digits_in_a_double(radix);
    let count = digits.chars().count();
    count > limit && digits.trim_start_matches('0').chars().count() > limit
}

/// The length in bytes of the StrDecimalLiteral `text` begins with, or `None` (`_STR_DECIMAL_LITERAL.match`).
fn decimal_prefix(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let rest = &text[i..];
    if rest.starts_with("Infinity") {
        return Some(i + 8);
    }
    let digits = |from: usize| -> usize {
        let mut k = from;
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        k
    };
    let exponent = |from: usize| -> usize {
        if from < b.len() && (b[from] == b'e' || b[from] == b'E') {
            let mut k = from + 1;
            if k < b.len() && (b[k] == b'+' || b[k] == b'-') {
                k += 1;
            }
            let end = digits(k);
            if end > k {
                return end;
            }
        }
        from
    };
    let int_end = digits(i);
    if int_end > i {
        if int_end < b.len() && b[int_end] == b'.' {
            let frac_end = digits(int_end + 1);
            return Some(exponent(frac_end));
        }
        return Some(exponent(int_end));
    }
    if i < b.len() && b[i] == b'.' {
        let frac_end = digits(i + 1);
        if frac_end > i + 1 {
            return Some(exponent(frac_end));
        }
    }
    None
}

/// `_STR_DECIMAL_LITERAL.fullmatch(text)`.
fn decimal_full(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    if &text[i..] == "Infinity" {
        return true;
    }
    let digits = |from: usize| -> usize {
        let mut k = from;
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        k
    };
    let int_end = digits(i);
    let mut k = int_end;
    let mut frac = 0;
    if k < b.len() && b[k] == b'.' {
        let frac_end = digits(k + 1);
        frac = frac_end - (k + 1);
        k = frac_end;
    }
    if int_end == i && frac == 0 {
        return false;
    }
    if k < b.len() && (b[k] == b'e' || b[k] == b'E') {
        let mut e = k + 1;
        if e < b.len() && (b[e] == b'+' || b[e] == b'-') {
            e += 1;
        }
        let end = digits(e);
        if end == e {
            return false;
        }
        k = end;
    }
    k == b.len()
}

/// `_decimal_literal` for a matched literal.
fn decimal_literal(literal: &str) -> f64 {
    let negative = literal.starts_with('-');
    let magnitude = literal.strip_prefix(['+', '-']).unwrap_or(literal);
    let value = if magnitude == "Infinity" { f64::INFINITY } else { magnitude.parse::<f64>().unwrap_or(f64::NAN) };
    apply_sign(value, negative)
}

/// `integer_of_numeral`: the integer a NumericLiteral spells once its separators are gone.
/// Raises like `int` does: on text that is no numeral and past the digit limit of a decimal
/// conversion.
pub fn integer_of_numeral(digits: &str) -> Result<BigInt> {
    let chars: Vec<char> = digits.chars().collect();
    if chars.len() > 1 && chars[0] == '0' {
        if let Some(radix) = prefixed_radix(chars[1]) {
            let body: String = chars[2..].iter().collect();
            return py_int(&body, radix);
        }
        if chars.iter().all(|c| ('0'..='7').contains(c)) {
            return py_int(digits, 8);
        }
    }
    py_int(digits, 10)
}

/// `text` with every Unicode decimal digit written as the ASCII digit of its value, which is how
/// Python's `int` and `float` read them. A run of decimal digits in Unicode always starts at a
/// zero, so the value is the distance from the start of the run, modulo ten.
fn ascii_decimal(text: &str) -> std::borrow::Cow<'_, str> {
    if text.is_ascii() {
        return std::borrow::Cow::Borrowed(text);
    }
    let decimal = crate::scripts::base::pystr::is_decimal;
    std::borrow::Cow::Owned(
        text.chars()
            .map(|c| {
                if c.is_ascii() || !decimal(c) {
                    return c;
                }
                let mut start = c as u32;
                while start > 0 && char::from_u32(start - 1).is_some_and(decimal) {
                    start -= 1;
                }
                char::from_digit((c as u32 - start) % 10, 10).unwrap()
            })
            .collect(),
    )
}

/// Python `int(text, radix)` for the texts this module hands it.
fn py_int(text: &str, radix: u32) -> Result<BigInt> {
    let normalized = ascii_decimal(text);
    let text: &str = &normalized;
    let bad = || Error::Value(format!("invalid literal for int() with base {}: {}", radix, crate::value::str_repr(text)));
    if radix == 10 {
        let t = crate::scripts::base::pystr::strip(text);
        let body = t.strip_prefix(['+', '-']).unwrap_or(t);
        let count = body.chars().filter(|c| *c != '_').count();
        if count > 4300 && body.chars().all(|c| c.is_ascii_digit() || c == '_') {
            return Err(Error::Value(format!(
                "Exceeds the limit (4300 digits) for integer string conversion: value has {} digits; use sys.set_int_max_str_digits() to increase the limit",
                count
            )));
        }
        return crate::scripts::base::pystr::int(text).map_err(|_| bad());
    }
    let t = crate::scripts::base::pystr::strip(text);
    let (negative, body) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if body.is_empty() || body.starts_with('_') || body.ends_with('_') || body.contains("__") {
        return Err(bad());
    }
    let clean: String = body.chars().filter(|c| *c != '_').collect();
    if !clean.chars().all(|c| c.is_ascii_alphanumeric() && c.to_digit(36).is_some_and(|d| d < radix)) {
        return Err(bad());
    }
    let value = BigInt::from_str_radix(&clean, radix).map_err(|_| bad())?;
    Ok(if negative { -value } else { value })
}

/// `number_of_numeral`: the Number a NumericLiteral spells once its separators are gone.
pub fn number_of_numeral(digits: &str) -> Result<f64> {
    let chars: Vec<char> = digits.chars().collect();
    if chars.len() > 1
        && chars[0] == '0'
        && (prefixed_radix(chars[1]).is_some() || chars.iter().all(|c| ('0'..='7').contains(c)))
    {
        return Ok(to_js_number(&integer_of_numeral(digits)?));
    }
    crate::scripts::base::pystr::float(&ascii_decimal(digits))
}

fn read_non_decimal_integer(text: &str) -> Option<f64> {
    let b = text.as_bytes();
    if b.len() < 3 || b[0] != b'0' {
        return None;
    }
    let radix = prefixed_radix(b[1] as char)?;
    let body = &text[2..];
    if !body.chars().all(|c| c.is_ascii() && c.is_digit(radix)) {
        return None;
    }
    if denotes_an_infinity(body, radix) {
        return Some(f64::INFINITY);
    }
    Some(to_js_number(&BigInt::from_str_radix(body, radix).ok()?))
}

/// `js_string_to_number`: `Number(string)`.
pub fn js_string_to_number(text: &str) -> f64 {
    let text = trim(text);
    if text.is_empty() {
        return 0.0;
    }
    if let Some(integer) = read_non_decimal_integer(text) {
        return integer;
    }
    if decimal_full(text) {
        decimal_literal(text)
    } else {
        f64::NAN
    }
}

/// `js_parse_float`: `parseFloat(string)`.
pub fn js_parse_float(text: &str) -> f64 {
    let text = text.trim_start_matches(is_trimmable);
    match decimal_prefix(text) {
        Some(end) => decimal_literal(&text[..end]),
        None => f64::NAN,
    }
}

/// `js_parse_int`: `parseInt(string, radix)`; `Ok(None)` is `NaN`, and a radix of 0 is the radix
/// that was not supplied.
pub fn js_parse_int(text: &str, radix: i64) -> std::result::Result<Option<f64>, ImplementationApproximated> {
    let mut text = trim(text);
    if text.is_empty() {
        return Ok(None);
    }
    let mut negative = false;
    if text.starts_with(['+', '-']) {
        negative = text.starts_with('-');
        text = &text[1..];
    }
    let b = text.as_bytes();
    let hex_prefixed = b.len() >= 2 && b[0] == b'0' && (b[1] == b'x' || b[1] == b'X');
    let mut radix = radix;
    if radix == 0 {
        radix = if hex_prefixed { 16 } else { 10 };
    }
    if !(2..=36).contains(&radix) {
        return Ok(None);
    }
    let radix = radix as u32;
    if radix == 16 && hex_prefixed {
        text = &text[2..];
    }
    let significant = text.trim_start_matches('0');
    let mut scanned = significant.len() < text.len();
    let limit = max_digits_in_a_double(radix);
    let approximating = !radix_read_exactly(radix);
    let mut digits = String::new();
    let mut count = 0usize;
    for ch in significant.chars() {
        let digit = match ch {
            '0'..='9' => ch as u32 - '0' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 10,
            'A'..='Z' => ch as u32 - 'A' as u32 + 10,
            _ => break,
        };
        if digit >= radix {
            break;
        }
        scanned = true;
        digits.push(ch);
        count += 1;
        if count > limit {
            if approximating {
                return Err(ImplementationApproximated);
            }
            return Ok(Some(apply_sign(f64::INFINITY, negative)));
        }
    }
    if !scanned {
        return Ok(None);
    }
    let value = if digits.is_empty() { BigInt::zero() } else { BigInt::from_str_radix(&digits, radix).unwrap() };
    if approximating && value >= BigInt::from(1u64 << 53) {
        return Err(ImplementationApproximated);
    }
    Ok(Some(apply_sign(to_js_number(&value), negative)))
}

/// The shortest round-tripping decimal digits of a finite, non-zero `value` (no sign, no
/// trailing zeros) and the position of the decimal point: what the reference reads off
/// `Decimal(repr(abs(value)))`.
pub fn shortest_digits(value: f64) -> (String, i64) {
    let text = crate::value::float_repr(value.abs());
    let (mantissa, exponent) = match text.split_once('e') {
        Some((m, e)) => (m.to_string(), e.parse::<i64>().unwrap()),
        None => (text.clone(), 0),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i.to_string(), f.to_string()),
        None => (mantissa.clone(), String::new()),
    };
    let all = format!("{}{}", int_part, frac_part);
    let stripped = all.trim_start_matches('0');
    let stripped = if stripped.is_empty() { "0" } else { stripped };
    let adjusted = (stripped.len() as i64 - 1) + (exponent - frac_part.len() as i64);
    let digits = stripped.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    (digits.to_string(), adjusted + 1)
}

fn significant_digits_to_string(value: f64) -> String {
    let negative = value < 0.0;
    let (digits, point) = shortest_digits(value);
    let count = digits.len() as i64;
    let result = if count <= point && point <= 21 {
        format!("{}{}", digits, "0".repeat((point - count) as usize))
    } else if 0 < point && point <= 21 {
        format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
    } else if -6 < point && point <= 0 {
        format!("0.{}{}", "0".repeat((-point) as usize), digits)
    } else {
        let mantissa = if count == 1 { digits.clone() } else { format!("{}.{}", &digits[..1], &digits[1..]) };
        let exponent = point - 1;
        format!("{}e{}{}", mantissa, if exponent >= 0 { '+' } else { '-' }, exponent.abs())
    };
    if negative {
        format!("-{}", result)
    } else {
        result
    }
}

/// `js_number_to_string`: `Number.prototype.toString`.
pub fn js_number_to_string(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value == f64::INFINITY {
        return "Infinity".into();
    }
    if value == f64::NEG_INFINITY {
        return "-Infinity".into();
    }
    if value == 0.0 {
        return "0".into();
    }
    let plain = crate::value::float_repr(value);
    if let Some(stripped) = plain.strip_suffix(".0") {
        return stripped.to_string();
    }
    significant_digits_to_string(value)
}

/// `js_number_to_string` for a Python `int`.
pub fn js_int_to_string(value: &BigInt) -> String {
    js_number_to_string(to_js_number(value))
}
