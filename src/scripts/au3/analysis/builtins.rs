//! The AutoIt3 builtin emulation table: a port of
//! `refinery.lib.scripts.au3.analysis.builtins`. The functions a call folds over when every
//! argument is a known value; a case the reference does not pin is refused with `None`.
//!
//! Every evaluator is a pure function of its arguments: nothing here reads the environment,
//! the clock, or a source of randomness.

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{ToPrimitive, Zero};

use super::values::*;
use crate::scripts::au3::functions::is_autoit_function;
use crate::scripts::base::pystr;

const INT32_MIN: i128 = -0x8000_0000;
const INT32_MAX: i128 = 0x7FFF_FFFF;

/// The bound beyond which an int no longer converts to a double exactly.
const EXACT_INT: i128 = 9007199254740992;

fn number_argument(arguments: &[Au3Value], index: usize) -> Option<Number> {
    to_number(arguments.get(index)?)
}

fn int_argument(arguments: &[Au3Value], index: usize) -> Option<i64> {
    match number_argument(arguments, index)? {
        Number::Int(v) => Some(v),
        Number::Float(_) => None,
    }
}

/// `int(number)` for a finite float: the truncation, as an integer of any size.
fn float_to_int(number: f64) -> BigInt {
    pystr::trunc(number).unwrap_or_else(|_| BigInt::zero())
}

/// `_whole_number`: the integer a value contributes to a bitwise builtin.
fn whole_number(value: &Au3Value) -> Option<BigInt> {
    match to_number(value)? {
        Number::Float(f) => {
            if f == f.trunc() {
                Some(float_to_int(f))
            } else {
                None
            }
        }
        Number::Int(v) => Some(BigInt::from(v)),
    }
}

fn optional_int_argument(arguments: &[Au3Value], index: usize, default: i64) -> Option<i64> {
    if index >= arguments.len() {
        return Some(default);
    }
    int_argument(arguments, index)
}

/// `_to_int32`: the 32-bit signed reading of a value.
fn to_int32(value: &BigInt) -> i64 {
    let masked = value.mod_floor(&BigInt::from(0x1_0000_0000u64)).to_i64().unwrap_or(0);
    if masked >= 0x8000_0000 {
        masked - 0x1_0000_0000
    } else {
        masked
    }
}

fn is_hex_shape(text: &[char]) -> bool {
    text.len() >= 4 && text.len() % 2 == 0 && text[0] == '0' && text[1] == 'x' && text[2..].iter().all(|c| c.is_ascii_hexdigit())
}

fn from_hex(digits: &[char]) -> Vec<u8> {
    digits.chunks(2).map(|pair| (pair[0].to_digit(16).unwrap_or(0) * 16 + pair[1].to_digit(16).unwrap_or(0)) as u8).collect()
}

/// `_string_bytes`: the bytes a string argument becomes inside the binary builtins.
fn string_bytes(text: &[char]) -> Option<Vec<u8>> {
    if is_hex_shape(text) {
        return Some(from_hex(&text[2..]));
    }
    if !text.iter().all(|c| c.is_ascii()) {
        return None;
    }
    Some(text.iter().map(|c| *c as u8).collect())
}

fn binary_argument(arguments: &[Au3Value], index: usize) -> Option<Vec<u8>> {
    match arguments.get(index)? {
        Au3Value::Str(text) => string_bytes(text),
        Au3Value::Binary(data) => Some(data.as_ref().clone()),
        _ => None,
    }
}

fn sole(arguments: &[Au3Value]) -> Option<&Au3Value> {
    match arguments {
        [argument] => Some(argument),
        _ => None,
    }
}

fn evaluate_abs(arguments: &[Au3Value]) -> Option<Au3Value> {
    let number = to_number(sole(arguments)?)?;
    of_double_result(match number {
        Number::Int(v) => (v as i128).abs() as f64,
        Number::Float(v) => v.abs(),
    })
}

/// An integer of any size as a result of the domain.
fn of_big_result(value: &BigInt) -> Option<Au3Value> {
    value.to_i64().map(of_int)
}

fn evaluate_int(arguments: &[Au3Value]) -> Option<Au3Value> {
    match to_number(sole(arguments)?)? {
        Number::Int(v) => Some(of_int(v)),
        Number::Float(v) => of_big_result(&float_to_int(v)),
    }
}

fn evaluate_floor(arguments: &[Au3Value]) -> Option<Au3Value> {
    match to_number(sole(arguments)?)? {
        Number::Int(v) => Some(of_int(v)),
        Number::Float(v) => of_big_result(&float_to_int(v.floor())),
    }
}

fn evaluate_ceiling(arguments: &[Au3Value]) -> Option<Au3Value> {
    match to_number(sole(arguments)?)? {
        Number::Int(v) => Some(of_int(v)),
        Number::Float(v) => of_big_result(&float_to_int(v.ceil())),
    }
}

fn evaluate_number(arguments: &[Au3Value]) -> Option<Au3Value> {
    Some(of_number(to_number(sole(arguments)?)?))
}

/// The exact value of a finite float as `mantissa * 2 ** exponent`, the mantissa not negative.
fn decompose(value: f64) -> (BigInt, i64) {
    let bits = value.to_bits();
    let exponent = ((bits >> 52) & 0x7FF) as i64;
    let fraction = bits & 0xF_FFFF_FFFF_FFFF;
    if exponent == 0 {
        (BigInt::from(fraction), -1074)
    } else {
        (BigInt::from(fraction | (1u64 << 52)), exponent - 1075)
    }
}

/// `decimal.Decimal(number).quantize(Decimal(1).scaleb(-digits), ROUND_HALF_UP)`: the
/// magnitude of the result as an integer count of the unit `10 ** -digits`, or `None` where
/// the operation is invalid under the default context of 28 digits.
fn quantize_half_up(number: f64, digits: u32) -> Option<BigInt> {
    let (mantissa, exponent) = decompose(number.abs());
    let scaled = mantissa * BigInt::from(10u32).pow(digits);
    let quotient = if exponent >= 0 {
        scaled << (exponent as usize)
    } else {
        let divisor = BigInt::from(1u32) << ((-exponent) as usize);
        let (quotient, remainder) = scaled.div_rem(&divisor);
        if remainder * 2 >= divisor {
            quotient + 1
        } else {
            quotient
        }
    };
    if !quotient.is_zero() && quotient.to_string().len() > 28 {
        return None;
    }
    Some(quotient)
}

/// `Round`: half-up rounding.
fn evaluate_round(arguments: &[Au3Value]) -> Option<Au3Value> {
    let number = number_argument(arguments, 0)?;
    if arguments.len() > 2 {
        return None;
    }
    if arguments.len() == 1 {
        return match number {
            Number::Int(v) => Some(of_int(v)),
            Number::Float(v) => {
                let magnitude = quantize_half_up(v, 0)?;
                of_big_result(&if v < 0.0 { -magnitude } else { magnitude })
            }
        };
    }
    let digits = int_argument(arguments, 1)?;
    if !(0..=15).contains(&digits) {
        return None;
    }
    let Number::Float(value) = number else { return None };
    let magnitude = quantize_half_up(value, digits as u32)?;
    let mut text = magnitude.to_string();
    let digits = digits as usize;
    if digits > 0 {
        while text.len() <= digits {
            text.insert(0, '0');
        }
        text.insert(text.len() - digits, '.');
    }
    let result: f64 = text.parse().ok()?;
    of_double_result(if value.is_sign_negative() { -result } else { result })
}

fn evaluate_sqrt(arguments: &[Au3Value]) -> Option<Au3Value> {
    let number = to_number(sole(arguments)?)?.as_f64();
    if number < 0.0 {
        return None;
    }
    of_double_result(number.sqrt())
}

/// `_math_evaluator`: a function of `math` over one number; where it raises, and where its
/// result is not finite, the call is refused.
fn evaluate_math(arguments: &[Au3Value], function: fn(f64) -> f64) -> Option<Au3Value> {
    let number = to_number(sole(arguments)?)?.as_f64();
    of_double_result(function(number))
}

fn evaluate_mod(arguments: &[Au3Value]) -> Option<Au3Value> {
    if arguments.len() != 2 {
        return None;
    }
    let one = to_number(&arguments[0])?;
    let two = to_number(&arguments[1])?;
    if two.is_zero() {
        return None;
    }
    let remainder = one.as_f64() % two.as_f64();
    match (&arguments[0], &arguments[1], one, two) {
        (Au3Value::Int(_), Au3Value::Int(_), Number::Int(a), Number::Int(b)) => {
            if (a as i128).abs() > EXACT_INT || (b as i128).abs() > EXACT_INT {
                return None;
            }
            of_big_result(&float_to_int(remainder))
        }
        _ => of_double_result(remainder),
    }
}

fn bitwise_result(arguments: &[Au3Value], combine: fn(i64, i64) -> i64) -> Option<Au3Value> {
    let mut numbers = Vec::with_capacity(arguments.len());
    for argument in arguments {
        numbers.push(to_int32(&whole_number(argument)?));
    }
    if numbers.len() < 2 {
        return None;
    }
    let mut result = numbers[0];
    for number in &numbers[1..] {
        result = combine(result, *number);
    }
    Some(of_int(result))
}

fn evaluate_bitnot(arguments: &[Au3Value]) -> Option<Au3Value> {
    let number = whole_number(sole(arguments)?)?;
    Some(of_int(!to_int32(&number)))
}

fn evaluate_bitshift(arguments: &[Au3Value]) -> Option<Au3Value> {
    if arguments.len() != 2 {
        return None;
    }
    let one = whole_number(&arguments[0])?;
    let Number::Int(two) = number_argument(arguments, 1)? else { return None };
    let value = to_int32(&one);
    if two >= 0 {
        return Some(of_int(if two >= 63 { if value < 0 { -1 } else { 0 } } else { value >> two }));
    }
    if value == 0 {
        return Some(of_int(0));
    }
    if two <= -32 {
        return None;
    }
    let result = (value as i128) << ((-two) as u32);
    if !(INT32_MIN..=INT32_MAX).contains(&result) {
        return None;
    }
    of_int_result(result)
}

fn evaluate_bitrotate(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(1..=3).contains(&arguments.len()) {
        return None;
    }
    let number = int_argument(arguments, 0);
    let shift = optional_int_argument(arguments, 1, 1);
    let width = optional_int_argument(arguments, 2, 16);
    let (number, shift, width) = (number?, shift?, width?);
    if !matches!(width, 8 | 16 | 32) {
        return None;
    }
    let mask: u64 = (1u64 << width) - 1;
    let value = (number as u64) & mask;
    let count = shift.rem_euclid(width) as u32;
    let rotated = ((value << count) | (value >> (width as u32 - count))) & mask;
    if width == 32 {
        return Some(of_int(to_int32(&BigInt::from(rotated))));
    }
    Some(of_int(rotated as i64))
}

/// `_chr_evaluator`: the character for a number; above the limit the empty string, at or below
/// it the uint16 wrap.
fn evaluate_chr(arguments: &[Au3Value], limit: i64) -> Option<Au3Value> {
    let Number::Int(number) = to_number(sole(arguments)?)? else { return None };
    if number > limit {
        return Some(of_string(""));
    }
    Some(of_text(vec![pystr::chr((number & 0xFFFF) as u32)?]))
}

fn evaluate_asc(arguments: &[Au3Value]) -> Option<Au3Value> {
    let text = as_string(sole(arguments)?)?;
    let first = pystr::ord(*text.first()?);
    if first > 0x7F {
        return None;
    }
    Some(of_int(first as i64))
}

fn evaluate_ascw(arguments: &[Au3Value]) -> Option<Au3Value> {
    let text = as_string(sole(arguments)?)?;
    let Some(first) = text.first() else { return Some(of_int(0)) };
    let first = pystr::ord(*first);
    if first > 0xFFFF {
        return Some(of_int((0xD800 + ((first - 0x10000) >> 10)) as i64));
    }
    Some(of_int(first as i64))
}

fn evaluate_dec(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(1..=2).contains(&arguments.len()) {
        return None;
    }
    let text = as_string(&arguments[0]);
    let flag = optional_int_argument(arguments, 1, 0);
    let (text, flag) = (text?, flag?);
    if !matches!(flag, 0 | 1 | 2) || text.is_empty() {
        return None;
    }
    if text.iter().any(|c| !c.is_ascii_hexdigit()) {
        return None;
    }
    let digits: String = text.iter().collect();
    let value = BigInt::parse_bytes(digits.as_bytes(), 16)?;
    let value = value.to_u64()?;
    match flag {
        1 => Some(of_int(to_int32(&BigInt::from(value)))),
        2 => Some(of_int(value as i64)),
        _ => of_int_result(value as i128),
    }
}

fn evaluate_hex(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(1..=2).contains(&arguments.len()) {
        return None;
    }
    let number = match &arguments[0] {
        Au3Value::Double(value) => value.to_bits() as i64,
        _ => int_argument(arguments, 0)?,
    };
    let unsigned = number as u64;
    let length = if arguments.len() == 2 {
        let length = int_argument(arguments, 1)?;
        if !(1..=16).contains(&length) {
            return None;
        }
        length as usize
    } else if (INT32_MIN..=INT32_MAX).contains(&(number as i128)) {
        8
    } else {
        16
    };
    let digits = format!("{:016X}", unsigned);
    Some(of_string(&digits[16 - length..]))
}

fn evaluate_string(arguments: &[Au3Value]) -> Option<Au3Value> {
    to_string(sole(arguments)?).map(Au3Value::Str)
}

fn evaluate_stringlen(arguments: &[Au3Value]) -> Option<Au3Value> {
    Some(of_int(as_string(sole(arguments)?)?.len() as i64))
}

#[derive(Clone, Copy)]
enum Take {
    Left,
    Right,
    TrimLeft,
    TrimRight,
}

/// `_slice_evaluator`: the substring builtin family.
fn evaluate_slice(arguments: &[Au3Value], take: Take) -> Option<Au3Value> {
    if arguments.len() != 2 {
        return None;
    }
    let text = as_string(&arguments[0]);
    let count = int_argument(arguments, 1);
    let (text, count) = (text?, count?);
    if count < 0 {
        return None;
    }
    let length = text.len();
    let count = (count as u64).min(length as u64) as usize;
    let slice = match take {
        Take::Left => &text[..count],
        Take::Right => &text[length - count..],
        Take::TrimLeft => &text[count..],
        Take::TrimRight => &text[..length - count],
    };
    Some(of_text(slice.to_vec()))
}

/// The bounds of the slice `[start - 1 : start - 1 + count]` of a sequence of `length` items.
fn mid_bounds(length: usize, start: i64, count: Option<i64>) -> (usize, usize) {
    let begin = ((start - 1) as u64).min(length as u64) as usize;
    let end = match count {
        Some(count) => ((start as i128 - 1 + count as i128).min(length as i128)) as usize,
        None => length,
    };
    (begin, end.max(begin))
}

fn evaluate_stringmid(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(2..=3).contains(&arguments.len()) {
        return None;
    }
    let text = as_string(&arguments[0]);
    let start = int_argument(arguments, 1);
    let (text, start) = (text?, start?);
    if start < 1 {
        return None;
    }
    let count = if arguments.len() == 3 {
        let count = int_argument(arguments, 2)?;
        if count < 0 {
            return None;
        }
        Some(count)
    } else {
        None
    };
    let (begin, end) = mid_bounds(text.len(), start, count);
    Some(of_text(text[begin..end].to_vec()))
}

fn evaluate_case(arguments: &[Au3Value], upper: bool) -> Option<Au3Value> {
    let text = as_string(sole(arguments)?)?;
    if !text.iter().all(|c| c.is_ascii()) {
        return None;
    }
    Some(of_text(text.iter().map(|c| if upper { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() }).collect()))
}

fn find(haystack: &[char], needle: &[char], from: usize) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    (from..=haystack.len() - needle.len()).find(|at| haystack[*at..*at + needle.len()] == *needle)
}

fn lowered(text: &[char]) -> Vec<char> {
    text.iter().map(|c| c.to_ascii_lowercase()).collect()
}

fn evaluate_stringinstr(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(2..=3).contains(&arguments.len()) {
        return None;
    }
    let haystack = as_string(&arguments[0]);
    let needle = as_string(&arguments[1]);
    let flag = optional_int_argument(arguments, 2, 0);
    let (haystack, needle, flag) = (haystack?, needle?, flag?);
    if !matches!(flag, 0 | 1) || needle.is_empty() {
        return None;
    }
    let position = if flag == 1 {
        find(haystack, needle, 0)
    } else if haystack.iter().all(|c| c.is_ascii()) && needle.iter().all(|c| c.is_ascii()) {
        find(&lowered(haystack), &lowered(needle), 0)
    } else {
        return None;
    };
    Some(of_int(position.map_or(0, |p| p as i64 + 1)))
}

fn evaluate_stringreplace(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(3..=4).contains(&arguments.len()) {
        return None;
    }
    let text = as_string(&arguments[0]);
    let search = as_string(&arguments[1]);
    let replacement = as_string(&arguments[2]);
    let flag = optional_int_argument(arguments, 3, 0);
    let (text, search, replacement, flag) = (text?, search?, replacement?, flag?);
    let ascii = |t: &[char]| t.iter().all(|c| c.is_ascii());
    if !matches!(flag, 0 | 1) || search.is_empty() || !ascii(text) || !ascii(search) || !ascii(replacement) {
        return None;
    }
    // Both modes replace every occurrence from the left, without overlap; the default one
    // matches without regard to ASCII case.
    let (subject, pattern) = if flag == 1 { (text.as_ref().clone(), search.as_ref().clone()) } else { (lowered(text), lowered(search)) };
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while let Some(hit) = find(&subject, &pattern, at) {
        out.extend_from_slice(&text[at..hit]);
        out.extend_from_slice(replacement);
        at = hit + pattern.len();
    }
    out.extend_from_slice(&text[at..]);
    Some(of_text(out))
}

fn evaluate_stringreverse(arguments: &[Au3Value]) -> Option<Au3Value> {
    let text = as_string(sole(arguments)?)?;
    Some(of_text(text.iter().rev().copied().collect()))
}

fn evaluate_stringsplit(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(2..=3).contains(&arguments.len()) {
        return None;
    }
    let text = as_string(&arguments[0]);
    let delimiter = as_string(&arguments[1]);
    let flag = optional_int_argument(arguments, 2, 0);
    let (text, delimiter, flag) = (text?, delimiter?, flag?);
    if !matches!(flag, 0 | 2) {
        return None;
    }
    let mut parts: Vec<Au3Value> = Vec::new();
    if text.is_empty() {
        parts.push(of_string(""));
    } else if delimiter.is_empty() {
        parts.extend(text.iter().map(|c| of_text(vec![*c])));
    } else {
        let mut part = Vec::new();
        for c in text.iter() {
            if delimiter.contains(c) {
                parts.push(of_text(std::mem::take(&mut part)));
            } else {
                part.push(*c);
            }
        }
        parts.push(of_text(part));
    }
    if flag == 2 {
        return Some(of_array(parts));
    }
    let mut elements = Vec::with_capacity(parts.len() + 1);
    elements.push(of_int(parts.len() as i64));
    elements.extend(parts);
    Some(of_array(elements))
}

fn evaluate_binary(arguments: &[Au3Value]) -> Option<Au3Value> {
    let text = as_string(sole(arguments)?)?;
    string_bytes(text).map(of_binary)
}

fn evaluate_binarylen(arguments: &[Au3Value]) -> Option<Au3Value> {
    Some(of_int(as_binary(sole(arguments)?)?.len() as i64))
}

fn evaluate_binarymid(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(2..=3).contains(&arguments.len()) {
        return None;
    }
    let data = as_binary(&arguments[0]);
    let start = int_argument(arguments, 1);
    let (data, start) = (data?, start?);
    if start < 1 {
        return None;
    }
    let count = if arguments.len() == 3 {
        let count = int_argument(arguments, 2)?;
        if count < 0 {
            return None;
        }
        Some(count)
    } else {
        None
    };
    let (begin, end) = mid_bounds(data.len(), start, count);
    Some(of_binary(data[begin..end].to_vec()))
}

fn evaluate_binarytostring(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(1..=2).contains(&arguments.len()) {
        return None;
    }
    let data = binary_argument(arguments, 0);
    let flag = optional_int_argument(arguments, 1, 1);
    let (data, flag) = (data?, flag?);
    if !matches!(flag, 1 | 2) {
        return None;
    }
    if flag == 2 {
        if data.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = data.chunks(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        let mut text = Vec::with_capacity(units.len());
        for decoded in char::decode_utf16(units) {
            text.push(decoded.ok()?);
        }
        return Some(of_text(text));
    }
    if data.iter().any(|byte| *byte >= 0x80) {
        return None;
    }
    Some(of_text(data.iter().map(|byte| *byte as char).collect()))
}

fn evaluate_stringtobinary(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(1..=2).contains(&arguments.len()) {
        return None;
    }
    let text = as_string(&arguments[0]);
    let flag = optional_int_argument(arguments, 1, 1);
    let (text, flag) = (text?, flag?);
    if !matches!(flag, 1 | 2) {
        return None;
    }
    if flag == 2 {
        let mut data = Vec::with_capacity(text.len() * 2);
        let mut units = [0u16; 2];
        for c in text.iter() {
            if pystr::is_surrogate(*c) {
                return None;
            }
            for unit in c.encode_utf16(&mut units) {
                data.extend_from_slice(&unit.to_le_bytes());
            }
        }
        return Some(of_binary(data));
    }
    string_bytes(text).map(of_binary)
}

fn evaluate_ubound(arguments: &[Au3Value]) -> Option<Au3Value> {
    if !(1..=2).contains(&arguments.len()) {
        return None;
    }
    let elements = as_array(&arguments[0]);
    let dimension = optional_int_argument(arguments, 1, 1);
    let elements = elements?;
    if dimension != Some(1) {
        return None;
    }
    Some(of_int(elements.len() as i64))
}

fn evaluate_kind(arguments: &[Au3Value], kind: Kind) -> Option<Au3Value> {
    Some(of_int((sole(arguments)?.kind() == kind) as i64))
}

fn evaluate_isint(arguments: &[Au3Value]) -> Option<Au3Value> {
    match sole(arguments)? {
        Au3Value::Int(_) => Some(of_int(1)),
        Au3Value::Double(number) => Some(of_int((*number == number.trunc()) as i64)),
        Au3Value::Str(_) => Some(of_int(0)),
        _ => None,
    }
}

fn evaluate_isfloat(arguments: &[Au3Value]) -> Option<Au3Value> {
    match sole(arguments)? {
        Au3Value::Double(number) => Some(of_int((*number != number.trunc()) as i64)),
        Au3Value::Int(_) | Au3Value::Str(_) => Some(of_int(0)),
        _ => None,
    }
}

fn evaluate_isnumber(arguments: &[Au3Value]) -> Option<Au3Value> {
    match sole(arguments)? {
        Au3Value::Int(_) | Au3Value::Double(_) => Some(of_int(1)),
        Au3Value::Str(_) => Some(of_int(0)),
        _ => None,
    }
}

fn evaluate_never(arguments: &[Au3Value]) -> Option<Au3Value> {
    sole(arguments)?;
    Some(of_int(0))
}

/// `EMULATED_NAMES`: the builtins `evaluate_builtin` can answer.
pub const EMULATED_NAMES: &[&str] = &[
    "abs",
    "int",
    "floor",
    "ceiling",
    "number",
    "round",
    "sqrt",
    "sin",
    "cos",
    "tan",
    "asin",
    "acos",
    "atan",
    "exp",
    "log",
    "mod",
    "bitand",
    "bitor",
    "bitxor",
    "bitnot",
    "bitshift",
    "bitrotate",
    "chr",
    "chrw",
    "asc",
    "ascw",
    "dec",
    "hex",
    "string",
    "stringlen",
    "stringleft",
    "stringright",
    "stringtrimleft",
    "stringtrimright",
    "stringmid",
    "stringupper",
    "stringlower",
    "stringinstr",
    "stringreplace",
    "stringreverse",
    "stringsplit",
    "binary",
    "binarylen",
    "binarymid",
    "binarytostring",
    "stringtobinary",
    "ubound",
    "isarray",
    "isbinary",
    "isbool",
    "isint",
    "isfloat",
    "isnumber",
    "isstring",
    "iskeyword",
    "isobj",
    "ishwnd",
    "isptr",
];

pub fn is_emulated(name: &str) -> bool {
    EMULATED_NAMES.contains(&name)
}

/// `DISPATCHING_NAMES`: the builtins that run script code the tree does not hold inline.
pub const DISPATCHING_NAMES: &[&str] = &[
    "call",
    "execute",
    "assign",
    "adlibregister",
    "onautoitexitregister",
    "dllcallbackregister",
    "hotkeyset",
    "guiregistermsg",
    "guictrlregisterlistviewsort",
    "guisetonevent",
    "guictrlsetonevent",
    "traysetonevent",
    "trayitemsetonevent",
    "objevent",
];

/// `OPTION_SETTERS`: the builtins that set an interpreter option.
pub const OPTION_SETTERS: &[&str] = &["opt", "autoitsetoption"];

pub fn is_option_setter(name: &str) -> bool {
    OPTION_SETTERS.contains(&name)
}

/// `call_is_bounded`: whether a call to the name can neither write an arbitrary variable nor
/// hold a bare-variable argument by reference nor change what a stored literal means.
pub fn call_is_bounded(name: &str) -> bool {
    is_autoit_function(name) && !DISPATCHING_NAMES.contains(&name) && !OPTION_SETTERS.contains(&name)
}

/// `NAME_PARAMETERS`: the builtins that consume the name of a script function or a variable
/// through an argument, each with every position that argument can take.
pub const NAME_PARAMETERS: &[(&str, &[usize])] = &[
    ("call", &[0]),
    ("assign", &[0]),
    ("eval", &[0]),
    ("isdeclared", &[0]),
    ("isfunc", &[0]),
    ("adlibregister", &[0]),
    ("adlibunregister", &[0]),
    ("onautoitexitregister", &[0]),
    ("onautoitexitunregister", &[0]),
    ("dllcallbackregister", &[0, 1]),
    ("hotkeyset", &[1]),
    ("guiregistermsg", &[1]),
    ("guictrlregisterlistviewsort", &[1]),
    ("guisetonevent", &[1]),
    ("guictrlsetonevent", &[1]),
    ("traysetonevent", &[1]),
    ("trayitemsetonevent", &[1]),
    ("objevent", &[1]),
];

pub fn name_parameters(name: &str) -> Option<&'static [usize]> {
    NAME_PARAMETERS.iter().find(|(builtin, _)| *builtin == name).map(|(_, positions)| *positions)
}

/// `evaluate_builtin`: the value the builtin returns over the arguments; `None` when the
/// builtin is not emulated, the arity is wrong, or an argument sits outside its pinned domain.
pub fn evaluate_builtin(name: &str, arguments: &[Au3Value]) -> Option<Au3Value> {
    match name {
        "abs" => evaluate_abs(arguments),
        "int" => evaluate_int(arguments),
        "floor" => evaluate_floor(arguments),
        "ceiling" => evaluate_ceiling(arguments),
        "number" => evaluate_number(arguments),
        "round" => evaluate_round(arguments),
        "sqrt" => evaluate_sqrt(arguments),
        "sin" => evaluate_math(arguments, f64::sin),
        "cos" => evaluate_math(arguments, f64::cos),
        "tan" => evaluate_math(arguments, f64::tan),
        "asin" => evaluate_math(arguments, f64::asin),
        "acos" => evaluate_math(arguments, f64::acos),
        "atan" => evaluate_math(arguments, f64::atan),
        "exp" => evaluate_math(arguments, f64::exp),
        "log" => evaluate_math(arguments, f64::ln),
        "mod" => evaluate_mod(arguments),
        "bitand" => bitwise_result(arguments, |a, b| a & b),
        "bitor" => bitwise_result(arguments, |a, b| a | b),
        "bitxor" => bitwise_result(arguments, |a, b| a ^ b),
        "bitnot" => evaluate_bitnot(arguments),
        "bitshift" => evaluate_bitshift(arguments),
        "bitrotate" => evaluate_bitrotate(arguments),
        "chr" => evaluate_chr(arguments, 255),
        "chrw" => evaluate_chr(arguments, 65535),
        "asc" => evaluate_asc(arguments),
        "ascw" => evaluate_ascw(arguments),
        "dec" => evaluate_dec(arguments),
        "hex" => evaluate_hex(arguments),
        "string" => evaluate_string(arguments),
        "stringlen" => evaluate_stringlen(arguments),
        "stringleft" => evaluate_slice(arguments, Take::Left),
        "stringright" => evaluate_slice(arguments, Take::Right),
        "stringtrimleft" => evaluate_slice(arguments, Take::TrimLeft),
        "stringtrimright" => evaluate_slice(arguments, Take::TrimRight),
        "stringmid" => evaluate_stringmid(arguments),
        "stringupper" => evaluate_case(arguments, true),
        "stringlower" => evaluate_case(arguments, false),
        "stringinstr" => evaluate_stringinstr(arguments),
        "stringreplace" => evaluate_stringreplace(arguments),
        "stringreverse" => evaluate_stringreverse(arguments),
        "stringsplit" => evaluate_stringsplit(arguments),
        "binary" => evaluate_binary(arguments),
        "binarylen" => evaluate_binarylen(arguments),
        "binarymid" => evaluate_binarymid(arguments),
        "binarytostring" => evaluate_binarytostring(arguments),
        "stringtobinary" => evaluate_stringtobinary(arguments),
        "ubound" => evaluate_ubound(arguments),
        "isarray" => evaluate_kind(arguments, Kind::Array),
        "isbinary" => evaluate_kind(arguments, Kind::Binary),
        "isbool" => evaluate_kind(arguments, Kind::Bool),
        "isint" => evaluate_isint(arguments),
        "isfloat" => evaluate_isfloat(arguments),
        "isnumber" => evaluate_isnumber(arguments),
        "isstring" => evaluate_kind(arguments, Kind::String),
        "iskeyword" | "isobj" | "ishwnd" | "isptr" => evaluate_never(arguments),
        _ => None,
    }
}
