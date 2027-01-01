//! Port of `refinery.lib.inno.delphi.numbers`: Delphi's text of numbers and its parsing of
//! numbers: `Val`, `Str`, the SysUtils functions that convert integers, and `FloatToText`, which
//! formats floating-point values with regional settings.
//!
//! Texts are Rust strings; every position and length counts characters (code points), as in
//! Python.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::OnceLock;

use num_bigint::BigInt;
use num_traits::{One, Signed, ToPrimitive, Zero};

use super::errors::{DResult, DelphiError, SysConst};
use super::fraction::Fraction;
use super::runtime::Runtime;
use super::x87::{self, Real, FPU};
use crate::json::Json;

/// The regional settings that Delphi formats numbers with, named as the fields of Delphi's record
/// `TFormatSettings`. The defaults are those of English (United States).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FormatSettings {
    pub decimal_separator: String,
    pub thousand_separator: String,
    pub currency_string: String,
    pub currency_format: i64,
    pub negative_currency_format: i64,
    pub currency_decimals: i64,
}

impl Default for FormatSettings {
    fn default() -> Self {
        FormatSettings {
            decimal_separator: ".".into(),
            thousand_separator: ",".into(),
            currency_string: "$".into(),
            currency_format: 0,
            negative_currency_format: 0,
            currency_decimals: 2,
        }
    }
}

type LocaleTable = HashMap<String, (String, FormatSettings)>;

fn regional_formats() -> &'static LocaleTable {
    static TABLE: OnceLock<LocaleTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        let data = include_str!("windows-locales.json");
        let json = crate::json::loads(data.as_bytes()).expect("windows-locales.json");
        let mut table = HashMap::new();
        if let Json::Object(items) = json {
            for (key, value) in items {
                let Json::Array(fields) = value else { continue };
                let text = |k: usize| match fields.get(k) {
                    Some(Json::Str(s)) => s.clone(),
                    _ => String::new(),
                };
                let int = |k: usize| match fields.get(k) {
                    Some(Json::Int(i)) => i.to_i64().unwrap_or(0),
                    _ => 0,
                };
                let settings = FormatSettings {
                    decimal_separator: text(1),
                    thousand_separator: text(2),
                    currency_string: text(3),
                    currency_format: int(4),
                    negative_currency_format: int(5),
                    currency_decimals: int(6),
                };
                table.insert(key, (text(0), settings));
            }
        }
        table
    })
}

impl FormatSettings {
    /// The regional settings that Windows 11 has for the locale with the given ID; the error is
    /// the message of Python's `ValueError`.
    pub fn of_locale(lcid: u32) -> Result<FormatSettings, String> {
        match regional_formats().get(&format!("{lcid:04x}")) {
            Some((_, settings)) => Ok(settings.clone()),
            None => Err(format!("Windows has no regional format for the locale 0x{lcid:04X}.")),
        }
    }

    /// The name of the locale (e.g. `en-US`) for an ID that `of_locale` knows.
    pub fn locale_name(lcid: u32) -> Option<&'static str> {
        regional_formats().get(&format!("{lcid:04x}")).map(|(name, _)| name.as_str())
    }

    /// The IDs of all locales in the table, sorted.
    pub fn locale_ids() -> Vec<u32> {
        let mut ids: Vec<u32> = regional_formats().keys().filter_map(|k| u32::from_str_radix(k, 16).ok()).collect();
        ids.sort();
        ids
    }
}

fn decimal_digit(c: char) -> Option<u32> {
    c.to_digit(10)
}

fn hex_digit(c: char) -> Option<u32> {
    if c.is_ascii_hexdigit() {
        c.to_digit(16)
    } else {
        None
    }
}

/// Delphi's `Val` for an integer of the given width: the value and the error code, which is 0 on
/// success and otherwise the position of the first character that is not part of the number,
/// counting from 1.
pub fn val_integer(text: &str, bits: u32) -> (i128, usize) {
    let chars: Vec<char> = text.chars().collect();
    let limit: i128 = (1i128 << (bits - 1)) - 1;
    let wrap: i128 = 1i128 << bits;
    let at = |position: usize| -> char {
        if 1 <= position && position <= chars.len() {
            chars[position - 1]
        } else {
            '\0'
        }
    };
    let signed = |value: i128| -> i128 {
        let v = value.rem_euclid(wrap);
        if v > limit {
            v - wrap
        } else {
            v
        }
    };
    if chars.is_empty() {
        return (0, 1);
    }
    let mut position = 1usize;
    while at(position) == ' ' {
        position += 1;
    }
    let mut negative = false;
    if at(position) == '-' {
        negative = true;
        position += 1;
    } else if at(position) == '+' {
        position += 1;
    }
    let mut result: i128 = 0;
    let mut empty = true;
    let first = at(position);
    if first == '$'
        || first == 'x'
        || first == 'X'
        || (first == '0' && position < chars.len() && matches!(at(position + 1), 'x' | 'X'))
    {
        if first == '0' {
            position += 1;
        }
        position += 1;
        while let Some(digit) = hex_digit(at(position)) {
            if result < 0 || result > limit >> 3 {
                break;
            }
            result = signed((result << 4) + digit as i128);
            position += 1;
            empty = false;
        }
        if negative {
            result = signed(-result);
        }
    } else {
        while let Some(digit) = decimal_digit(at(position)) {
            if result < 0 || result > limit / 10 {
                break;
            }
            result = signed(result * 10 + digit as i128);
            position += 1;
            empty = false;
        }
        if negative {
            result = signed(-result);
        }
        if result != 0 && negative != (result < 0) {
            position -= 1;
        }
    }
    if at(position) != '\0' || empty {
        return (result, position);
    }
    (result, 0)
}

/// Delphi's `Val` for a UInt64: as for an Int64, but a decimal number may fill all 64 bits and
/// only zero may have a minus sign.
pub fn val_unsigned(text: &str) -> (u64, usize) {
    let total = text.chars().count();
    let mut stripped: Vec<char> = text.trim_start_matches(' ').chars().collect();
    let negative = stripped.first() == Some(&'-');
    if negative || stripped.first() == Some(&'+') {
        stripped.remove(0);
    }
    let offset = total - stripped.len();
    if stripped.is_empty() {
        return (0, if total > 0 { offset + 1 } else { 1 });
    }
    let zero_x = stripped.len() >= 2 && stripped[0] == '0' && matches!(stripped[1], 'x' | 'X');
    let hexadecimal = matches!(stripped[0], '$' | 'x' | 'X') || zero_x;
    let body: &[char] = if zero_x {
        &stripped[2..]
    } else if hexadecimal {
        &stripped[1..]
    } else {
        &stripped[..]
    };
    let head = stripped.len() - body.len();
    let base: u128 = if hexadecimal { 16 } else { 10 };
    let mut value: u128 = 0;
    for (k, &character) in body.iter().enumerate() {
        let digit = if hexadecimal { hex_digit(character) } else { decimal_digit(character) };
        let Some(digit) = digit else {
            return (value as u64, offset + head + k + 1);
        };
        value = value * base + digit as u128;
        if value >> 64 != 0 {
            return (0, offset + head + k + 1);
        }
    }
    if body.is_empty() {
        return (0, offset + head + 1);
    }
    if negative && value != 0 {
        return (0, 1);
    }
    (value as u64, 0)
}

/// SysUtils' `StrToInt64`.
pub fn str_to_int64(text: &str) -> DResult<i64> {
    let (value, error) = val_integer(text, 64);
    if error != 0 {
        return Err(DelphiError::EConvertError(SysConst::format(SysConst::SInvalidInteger, text)));
    }
    Ok(value as i64)
}

/// SysUtils' `StrToInt64Def`.
pub fn str_to_int64_default(text: &str, default: i64) -> i64 {
    let (value, error) = val_integer(text, 64);
    if error != 0 {
        default
    } else {
        value as i64
    }
}

/// SysUtils' `StrToUInt64`.
pub fn str_to_uint64(text: &str) -> DResult<u64> {
    let (value, error) = val_unsigned(text);
    if error != 0 {
        return Err(DelphiError::EConvertError(SysConst::format(SysConst::SInvalidInteger, text)));
    }
    Ok(value)
}

/// SysUtils' `StrToUInt64Def`.
pub fn str_to_uint64_default(text: &str, default: u64) -> u64 {
    let (value, error) = val_unsigned(text);
    if error != 0 {
        default
    } else {
        value
    }
}

/// The values of a float that have no digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Special {
    Infinity,
    NegativeInfinity,
    NaN,
}

impl Special {
    pub fn value(self) -> &'static str {
        match self {
            Special::Infinity => "INF",
            Special::NegativeInfinity => "-INF",
            Special::NaN => "NAN",
        }
    }
}

/// The routines of Delphi's run-time library that convert between floats and text, as Delphi
/// builds them for a platform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Library {
    pub unit: FPU,
    pub digits: usize,
    pub table_end: usize,
    pub exponent_limit: Option<i64>,
    pub minimum_power_is_infinite: bool,
}

/// A float as decimal digits: the value is `0.digits * 10 ** exponent`, negative or not
/// (Delphi's `TFloatRec`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Decimal {
    pub negative: bool,
    pub digits: String,
    pub exponent: i64,
}

/// `Decimal | Special`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FloatDecimal {
    Decimal(Decimal),
    Special(Special),
}

const EXTENDED_DENORMAL: i64 = -16382;

/// Delphi's `FloatToDecimal`.
pub fn decimal(
    value: &Real,
    precision: i64,
    decimals: Option<i64>,
    library: &Library,
    denormal_is_zero: bool,
) -> DResult<FloatDecimal> {
    if let Real::Float(f) = value {
        if f.is_nan() {
            return Ok(FloatDecimal::Special(Special::NaN));
        }
        if f.is_infinite() {
            return Ok(FloatDecimal::Special(if *f < 0.0 { Special::NegativeInfinity } else { Special::Infinity }));
        }
    }
    let negative = x87::is_negative(value);
    if value.is_zero() {
        return Ok(FloatDecimal::Decimal(Decimal { negative, digits: String::new(), exponent: 0 }));
    }
    let (mantissa, power) = x87::parts(value);
    if denormal_is_zero && mantissa.bits() as i64 + power <= EXTENDED_DENORMAL {
        return Ok(FloatDecimal::Decimal(Decimal { negative, digits: String::new(), exponent: 0 }));
    }
    let (text, exponent) = stored_digits(value, library)?;
    Ok(FloatDecimal::Decimal(rounded(negative, &text, exponent, precision.min(library.digits as i64), decimals)))
}

/// The 18 decimal digits that Delphi's `FloatToDecimal` stores for a finite value other than
/// zero, and the exponent of the value `0.digits * 10 ** exponent`.
fn stored_digits(value: &Real, library: &Library) -> DResult<(String, i64)> {
    let unit = &library.unit;
    let (mantissa, power) = x87::parts(value);
    let mantissa = mantissa.abs();
    let mut exponent = (((mantissa.bits() as i64 - 1 + power) * 19728) >> 16) + 1;
    let scaled = power_of_ten(library, &x87::real(mantissa, power), 18 - exponent)?;
    let mut scaled = unit.round_integral(&scaled, None)?;
    if unit.compare(&scaled, &Real::Float(1e18))? != Some(-1) {
        scaled = unit.divide(&scaled, &Real::Float(10.0))?;
        exponent += 1;
    }
    let digits = unit.integer(&scaled, None)?;
    if digits >= 1_000_000_000_000_000_000 {
        return Err(DelphiError::Undefined(
            "Delphi stores a value of 19 decimal digits, which the x87 cannot store as 18.".into(),
        ));
    }
    Ok((format!("{digits:018}"), exponent))
}

fn rounded(negative: bool, text: &str, exponent: i64, keep: i64, decimals: Option<i64>) -> Decimal {
    let empty = Decimal { negative, digits: String::new(), exponent: 0 };
    let mut keep = keep;
    let mut exponent = exponent;
    if let Some(d) = decimals {
        keep = keep.min(exponent + d);
    }
    if keep < 0 {
        return empty;
    }
    let mut text = text.to_string();
    let keep_u = keep as usize;
    if keep_u < text.len() {
        let head = &text[..keep_u];
        let mut rounded: i128 = if head.is_empty() { 0 } else { head.parse().unwrap_or(0) };
        if text.as_bytes()[keep_u] >= b'5' {
            rounded += 1;
        }
        if keep == 0 {
            if rounded != 0 {
                return Decimal { negative, digits: "1".into(), exponent: exponent + 1 };
            }
            return empty;
        }
        if rounded >= 10i128.pow(keep as u32) {
            exponent += 1;
        }
        text = format!("{rounded:0keep_u$}");
    }
    let text = text.trim_end_matches('0');
    if text.is_empty() {
        return empty;
    }
    Decimal { negative, digits: text.to_string(), exponent }
}

fn pow10(n: u64) -> BigInt {
    num_traits::pow(BigInt::from(10), n as usize)
}

/// The numerator and denominator of `mantissa * 2 ** power * 10 ** scale`.
fn scaled(mantissa: &BigInt, power: i64, scale: i64) -> (BigInt, BigInt) {
    let mut numerator = mantissa.clone();
    let mut denominator = BigInt::one();
    if power >= 0 {
        numerator <<= power as usize;
    } else {
        denominator <<= (-power) as usize;
    }
    if scale >= 0 {
        numerator *= pow10(scale as u64);
    } else {
        denominator *= pow10((-scale) as u64);
    }
    (numerator, denominator)
}

fn decimal_exponent(mantissa: &BigInt, power: i64) -> i64 {
    let mut e = ((mantissa.bits() as i64 + power - 1) as f64 * std::f64::consts::LOG10_2).floor() as i64 + 1;
    loop {
        let (n, d) = scaled(mantissa, power, 1 - e);
        if n >= d {
            break;
        }
        e -= 1;
    }
    loop {
        let (n, d) = scaled(mantissa, power, -e);
        if n < d {
            break;
        }
        e += 1;
    }
    e
}

/// The formats of Delphi's `FloatToText`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FloatFormat {
    General,
    Exponent,
    Fixed,
    Number,
    Currency,
}

impl FloatFormat {
    pub fn value(self) -> &'static str {
        match self {
            FloatFormat::General => "general",
            FloatFormat::Exponent => "exponent",
            FloatFormat::Fixed => "fixed",
            FloatFormat::Number => "number",
            FloatFormat::Currency => "currency",
        }
    }

    pub fn from_value(value: &str) -> Option<FloatFormat> {
        Some(match value {
            "general" => FloatFormat::General,
            "exponent" => FloatFormat::Exponent,
            "fixed" => FloatFormat::Fixed,
            "number" => FloatFormat::Number,
            "currency" => FloatFormat::Currency,
            _ => return None,
        })
    }
}

const POSITIVE_CURRENCY: [&str; 4] = ["{c}{n}", "{n}{c}", "{c} {n}", "{n} {c}"];

const NEGATIVE_CURRENCY: [&str; 16] = [
    "({c}{n})",
    "-{c}{n}",
    "{c}-{n}",
    "{c}{n}-",
    "({n}{c})",
    "-{n}{c}",
    "{n}-{c}",
    "{n}{c}-",
    "-{n} {c}",
    "-{c} {n}",
    "{n} {c}-",
    "{c} {n}-",
    "{c} -{n}",
    "{n}- {c}",
    "({c} {n})",
    "({n} {c})",
];

/// Python's indexing of a tuple, negative indices counting from the end; out of range is `None`.
fn py_index<'a>(table: &[&'a str], index: i64) -> Option<&'a str> {
    let n = table.len() as i64;
    let i = if index < 0 { index + n } else { index };
    if (0..n).contains(&i) {
        Some(table[i as usize])
    } else {
        None
    }
}

fn currency_pattern(pattern: &str, c: &str, n: &str) -> String {
    pattern.replace("{c}", "\u{0}C").replace("{n}", "\u{0}N").replace("\u{0}C", c).replace("\u{0}N", n)
}

fn exponent_text(e: i64, digits: i64, plus: bool) -> String {
    let sign = if e < 0 {
        "-"
    } else if plus {
        "+"
    } else {
        ""
    };
    let width = digits.max(0) as usize;
    format!("{sign}{:0width$}", e.unsigned_abs())
}

/// Delphi's `FloatToText`.
pub fn float_to_text(value: &Real, style: FloatFormat, precision: i64, digits: i64, runtime: &Runtime) -> DResult<String> {
    let settings = &runtime.settings;
    let library = &runtime.library;
    let mut precision = precision;
    let rounded;
    if style == FloatFormat::General || style == FloatFormat::Exponent {
        precision = precision.min(library.digits as i64);
        rounded = decimal(value, precision, None, library, true)?;
    } else {
        let first = decimal(value, 18, None, library, true)?;
        if let FloatDecimal::Decimal(d) = &first {
            if d.exponent > precision.min(library.digits as i64) {
                return float_to_text(value, FloatFormat::General, precision, digits, runtime);
            }
        }
        rounded = decimal(value, 18, Some(digits), library, true)?;
    }
    let rounded = match rounded {
        FloatDecimal::Special(s) => return Ok(s.value().to_string()),
        FloatDecimal::Decimal(d) => d,
    };
    let point = settings.decimal_separator.as_str();
    if style == FloatFormat::General {
        if rounded.digits.is_empty() {
            return Ok("0".into());
        }
        let sign = if rounded.negative { "-" } else { "" };
        let exponent = rounded.exponent;
        if exponent > precision || exponent < -3 {
            let mut mantissa = rounded.digits[..1].to_string();
            if rounded.digits.len() > 1 {
                mantissa = format!("{mantissa}{point}{}", &rounded.digits[1..]);
            }
            return Ok(format!("{sign}{mantissa}E{}", exponent_text(exponent - 1, digits, false)));
        }
        return Ok(format!("{sign}{}", fixed(&rounded, None, point, "")));
    }
    if style == FloatFormat::Exponent {
        let mut mantissa = rounded.digits.clone();
        while (mantissa.len() as i64) < precision {
            mantissa.push('0');
        }
        let e = if rounded.digits.is_empty() { 0 } else { rounded.exponent - 1 };
        let sign = if rounded.negative && !rounded.digits.is_empty() { "-" } else { "" };
        if precision > 1 {
            mantissa = format!("{}{point}{}", &mantissa[..1], &mantissa[1..]);
        }
        return Ok(format!("{sign}{mantissa}E{}", exponent_text(e, digits, true)));
    }
    let thousands = if style == FloatFormat::Fixed { "" } else { settings.thousand_separator.as_str() };
    let number = fixed(&rounded, Some(digits), point, thousands);
    let negative = rounded.negative && !rounded.digits.is_empty();
    if style == FloatFormat::Currency {
        let c = settings.currency_string.as_str();
        let pattern = if negative {
            py_index(&NEGATIVE_CURRENCY, settings.negative_currency_format)
        } else {
            py_index(&POSITIVE_CURRENCY, settings.currency_format)
        };
        let Some(pattern) = pattern else {
            return Err(DelphiError::Undefined("tuple index out of range".into()));
        };
        return Ok(currency_pattern(pattern, c, &number));
    }
    Ok(if negative { format!("-{number}") } else { number })
}

/// `text[:n]` of Python for a text of ASCII characters.
fn py_prefix(text: &str, n: i64) -> &str {
    let len = text.len() as i64;
    let end = if n < 0 { (len + n).max(0) } else { n.min(len) };
    &text[..end as usize]
}

fn fixed(rounded: &Decimal, decimals: Option<i64>, point: &str, thousands: &str) -> String {
    let digits = rounded.digits.as_str();
    let exponent = rounded.exponent;
    let mut whole;
    let mut fraction;
    if exponent > 0 {
        whole = py_prefix(digits, exponent).to_string();
        while (whole.len() as i64) < exponent {
            whole.push('0');
        }
        fraction = digits.get(exponent as usize..).unwrap_or("").to_string();
    } else {
        whole = "0".to_string();
        fraction = "0".repeat((-exponent) as usize) + digits;
    }
    if !thousands.is_empty() {
        let mut groups = Vec::new();
        while whole.len() > 3 {
            groups.push(whole[whole.len() - 3..].to_string());
            whole.truncate(whole.len() - 3);
        }
        groups.push(whole);
        groups.reverse();
        whole = groups.join(thousands);
    }
    if let Some(d) = decimals {
        fraction = py_prefix(&fraction, d).to_string();
        while (fraction.len() as i64) < d {
            fraction.push('0');
        }
    }
    if !fraction.is_empty() {
        format!("{whole}{point}{fraction}")
    } else {
        whole
    }
}

/// SysUtils' `FloatToStr`: the general format with 15 significant digits.
pub fn float_to_str(value: &Real, runtime: &Runtime) -> DResult<String> {
    float_to_text(value, FloatFormat::General, 15, 0, runtime)
}

/// Delphi's `Str(Value:0:Decimals)`.
pub fn str_fixed(value: &Real, decimals: i64, library: &Library) -> DResult<String> {
    if let Real::Float(f) = value {
        if f.is_nan() {
            return Ok("Nan".into());
        }
        if f.is_infinite() {
            return Ok(if *f < 0.0 { "-Inf" } else { "+Inf" }.into());
        }
    }
    let zero = value.is_zero();
    let in_range = if zero {
        true
    } else {
        let (m, e) = x87::parts(value);
        let top = e + m.bits() as i64 - 1;
        (-116..119).contains(&top)
    };
    if !zero && !in_range {
        let (mut text, mut exponent) = stored_digits(value, library)?;
        if text.starts_with('0') {
            text = text[1..].to_string();
            exponent -= 1;
        }
        let rounded = rounded(x87::is_negative(value), &text, exponent, 2, None);
        let mut mantissa = rounded.digits.clone();
        while mantissa.len() < 2 {
            mantissa.push('0');
        }
        let e = rounded.exponent - 1;
        let sign = if rounded.negative { "-" } else { " " };
        return Ok(format!("{sign}{}.{}E{}", &mantissa[..1], &mantissa[1..2], exponent_text(e, 4, true)));
    }
    let rounded = match decimal(value, 18, Some(decimals), library, false)? {
        FloatDecimal::Decimal(d) => d,
        FloatDecimal::Special(_) => unreachable!(),
    };
    let number = fixed(&rounded, Some(decimals), ".", "");
    Ok(if rounded.negative && !zero { format!("-{number}") } else { number })
}

/// Delphi's `Val` for a float: the value and the error code (0 or the position of the first
/// character that is not part of the number, counting from 1).
pub fn val_float(text: &str, library: &Library) -> DResult<(Option<Real>, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n && chars[i] == ' ' {
        i += 1;
    }
    let spaces = i;
    let mut sign = None;
    if i < n && (chars[i] == '+' || chars[i] == '-') {
        sign = Some(chars[i]);
        i += 1;
    }
    let digits_from = |i: &mut usize| -> String {
        let start = *i;
        while *i < n && chars[*i].is_ascii_digit() {
            *i += 1;
        }
        chars[start..*i].iter().collect()
    };
    let whole = digits_from(&mut i);
    let mut fraction = String::new();
    if i < n && chars[i] == '.' {
        i += 1;
        fraction = digits_from(&mut i);
    }
    let mut exponent_mark = false;
    let mut exponent_sign = None;
    let mut exponent = String::new();
    if i < n && (chars[i] == 'e' || chars[i] == 'E') {
        exponent_mark = true;
        i += 1;
        if i < n && (chars[i] == '+' || chars[i] == '-') {
            exponent_sign = Some(chars[i]);
            i += 1;
        }
        exponent = digits_from(&mut i);
    }
    let end = i;
    if spaces == n {
        return Ok((None, n + 1));
    }
    if exponent_mark && exponent.is_empty() {
        return Ok((None, end + 1));
    }
    if end < n {
        return Ok((None, end + 1));
    }
    let fpu = &library.unit;
    let mut value = Real::Float(0.0);
    let ten = Real::Float(10.0);
    for digit in format!("{whole}{fraction}").trim_start_matches('0').chars() {
        let d = Real::Float(digit.to_digit(10).unwrap() as f64);
        value = fpu.add(&fpu.multiply(&value, &ten)?, &d)?;
        if x87::is_special(&value) {
            break;
        }
    }
    let flen = fraction.chars().count() as i64;
    let mut power = -flen;
    if !exponent.is_empty() {
        let exponent_value = wrapped_exponent(exponent_sign == Some('-'), &exponent);
        if let Some(limit) = library.exponent_limit {
            if exponent_value + flen > limit {
                value = Real::Float(f64::INFINITY);
            }
        }
        power = signed32(power + exponent_value);
    }
    if power == -0x8000_0000 && library.minimum_power_is_infinite {
        value = Real::Float(f64::INFINITY);
    } else {
        value = power_of_ten(library, &value, power)?;
    }
    Ok((Some(if sign == Some('-') { fpu.negate(&value) } else { value }), 0))
}

const POWER_LIMIT: i64 = 5120;

/// The largest sum of the exponent and the number of decimals that 32-bit Delphi's `Val` scales
/// by.
pub const EXPONENT_LIMIT: i64 = 5197;

fn signed32(value: i64) -> i64 {
    value as u32 as i32 as i64
}

fn wrapped_exponent(negative: bool, digits: &str) -> i64 {
    let tail = &digits[digits.len().saturating_sub(32)..];
    let big: BigInt = tail.parse().unwrap();
    let mut value = (big & BigInt::from(0xFFFF_FFFFu32)).to_u32().unwrap();
    if negative {
        value = value.wrapping_neg();
    }
    value as i32 as i64
}

fn bounded_exponent(negative: bool, digits: &str, limit: i64) -> i64 {
    let digits = digits.trim_start_matches('0');
    // Python crashes for an exponent of only zeros: int('') raises (bugs/inno_D.md).
    let exponent = if digits.len() <= limit.to_string().len() { digits.parse::<i64>().unwrap_or(0) } else { limit };
    let exponent = exponent.min(limit);
    if negative {
        -exponent
    } else {
        exponent
    }
}

fn nearest_unit() -> &'static FPU {
    static NEAREST: OnceLock<FPU> = OnceLock::new();
    NEAREST.get_or_init(x87::nearest)
}

fn table(power: u64) -> Real {
    nearest_unit().rational(&pow10(power), &BigInt::one(), Some(x87::Format::Extended)).unwrap()
}

struct Tables {
    powers: Vec<Real>,
    powers32: Vec<Real>,
    powers512: Vec<Real>,
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| Tables {
        powers: (0..32).map(table).collect(),
        powers32: (0..16).map(|k| table(32 * k)).collect(),
        powers512: (0..10).map(|k| table(512 * k)).collect(),
    })
}

/// The value times ten to the given power, as Delphi's `FPower10` computes it.
pub fn power_of_ten(library: &Library, value: &Real, power: i64) -> DResult<Real> {
    if power == 0 {
        return Ok(value.clone());
    }
    if power == -0x8000_0000 {
        return Err(DelphiError::Undefined("Delphi scales by a power of ten from after the end of its table.".into()));
    }
    let negative = power < 0;
    let power = power.abs();
    if power >= POWER_LIMIT {
        return Ok(Real::Float(if negative { 0.0 } else { f64::INFINITY }));
    }
    let fpu = &library.unit;
    let t = tables();
    let scale = |v: &Real, p: &Real| if negative { fpu.divide(v, p) } else { fpu.multiply(v, p) };
    let mut value = scale(value, &t.powers[(power & 31) as usize])?;
    let mut b = ((power >> 5) & 15) as usize;
    if b != 0 {
        let end = library.table_end;
        if b > end {
            value = scale(&value, &t.powers32[b - end])?;
            b = end;
        }
        value = scale(&value, &t.powers32[b])?;
    }
    let c = (power >> 9) as usize;
    if c != 0 {
        value = scale(&value, &t.powers512[c])?;
    }
    Ok(value)
}

/// A number that Windows read from a text, and whether the text wrote it with an exponent.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OleNumber {
    pub value: Fraction,
    pub exponent: bool,
}

const OLE_DIGITS: usize = 800;
const OLE_EXPONENT: i32 = 400;

fn is_ole_whitespace(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// The first code points of the runs of ten Unicode decimal digits (category Nd), which Python's
/// `int` accepts as digits.
const UNICODE_ZEROS: [u32; 68] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66, 0xDE6, 0xE50, 0xED0,
    0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620,
    0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10, 0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0,
    0x112F0, 0x11450, 0x114D0, 0x11650, 0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0, 0x11F50,
    0x16A60, 0x16AC0, 0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E950,
    0x1FBF0,
];

/// The value of a character as a digit of Python's `int(text, base)`.
fn python_digit(c: char) -> Option<u32> {
    if c.is_ascii_alphanumeric() {
        return c.to_digit(36);
    }
    let code = c as u32;
    UNICODE_ZEROS.iter().find(|&&z| code >= z && code < z + 10).map(|z| code - z)
}

/// The number that Windows reads from a text when Delphi converts a Variant that holds a string.
pub fn ole_number(text: &str, settings: &FormatSettings) -> Option<OleNumber> {
    let mut text: Vec<char> = text.trim_matches(is_ole_whitespace).chars().collect();
    let prefix: Vec<char> = text.iter().take(2).flat_map(|c| c.to_uppercase()).collect();
    if prefix == ['&', 'H'] || prefix == ['&', 'O'] {
        let digits: Vec<char> = text[2..].to_vec();
        let base = if prefix[1] == 'H' { 16 } else { 8 };
        if digits.is_empty() || !digits.iter().all(|c| c.is_alphanumeric()) {
            return None;
        }
        let start = digits.iter().position(|&c| c != '0');
        let digits: &[char] = match start {
            Some(s) => &digits[s..],
            None => &['0'],
        };
        if digits.len() > OLE_DIGITS {
            return Some(OleNumber { value: Fraction::from_int(10).pow(OLE_EXPONENT), exponent: false });
        }
        let mut value = BigInt::zero();
        for &c in digits {
            let d = python_digit(c)?;
            if d >= base {
                return None;
            }
            value = value * base + d;
        }
        return Some(OleNumber { value: Fraction::from_int(value), exponent: false });
    }
    let strip = |t: &[char]| -> Vec<char> {
        let s: String = t.iter().collect();
        s.trim_matches(is_ole_whitespace).chars().collect()
    };
    let mut negative = false;
    if text.first() == Some(&'(') && text.last() == Some(&')') {
        negative = true;
        let inner = if text.len() >= 2 { &text[1..text.len() - 1] } else { &[][..] };
        text = strip(inner);
    }
    let currency: Vec<char> = settings.currency_string.chars().collect();
    let mut sign: Option<char> = None;
    if matches!(text.first(), Some('+') | Some('-')) {
        sign = Some(text[0]);
        text = strip(&text[1..]);
    }
    if !currency.is_empty() && text.starts_with(&currency) {
        text = strip(&text[currency.len()..]);
    } else if !currency.is_empty() && text.ends_with(&currency) {
        text = strip(&text[..text.len() - currency.len()]);
    }
    if sign.is_none() && matches!(text.first(), Some('+') | Some('-')) {
        sign = Some(text[0]);
        text = strip(&text[1..]);
    }
    if sign.is_none() && matches!(text.last(), Some('+') | Some('-')) {
        sign = text.last().copied();
        text = strip(&text[..text.len() - 1]);
    }
    if sign.is_some() && negative {
        return None;
    }
    let text: String = text.iter().collect();
    let number = ole_magnitude(&text, settings)?;
    if negative || sign == Some('-') {
        return Some(OleNumber { value: -number.value, exponent: number.exponent });
    }
    Some(number)
}

thread_local! {
    static OLE_PATTERNS: RefCell<HashMap<(String, String), Rc<crate::pyre::Regex>>> = RefCell::new(HashMap::new());
}

fn ole_pattern(thousands: &str, point: &str) -> Rc<crate::pyre::Regex> {
    OLE_PATTERNS.with(|cache| {
        let mut cache = cache.borrow_mut();
        let key = (thousands.to_string(), point.to_string());
        if let Some(regex) = cache.get(&key) {
            return regex.clone();
        }
        let mut pattern = b"([0-9](?:[0-9]|".to_vec();
        pattern.extend(crate::pyre::escape(thousands.as_bytes()));
        pattern.extend_from_slice(b")*)?(?:");
        pattern.extend(crate::pyre::escape(point.as_bytes()));
        pattern.extend_from_slice(b"([0-9]*))?(?:[eE]([+-]?)([0-9]*))?");
        let regex = Rc::new(crate::pyre::Regex::new(&pattern, crate::pyre::Flags::NONE).expect("OLE number pattern"));
        cache.insert(key, regex.clone());
        regex
    })
}

fn ole_magnitude(text: &str, settings: &FormatSettings) -> Option<OleNumber> {
    let thousands = settings.thousand_separator.as_str();
    let point = settings.decimal_separator.as_str();
    let regex = ole_pattern(thousands, point);
    let m = regex.fullmatch(text.as_bytes(), 0, usize::MAX)?;
    let group = |k: usize| m.group(k).map(|g| String::from_utf8_lossy(g).into_owned());
    let mut whole = group(1).unwrap_or_default();
    if !thousands.is_empty() {
        whole = whole.replace(thousands, "");
    }
    let fraction = group(2).unwrap_or_default();
    let exponent_sign = group(3);
    let exponent = group(4);
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    if let Some(e) = &exponent {
        if e.is_empty() {
            return None;
        }
    }
    let written = exponent.is_some();
    let joined = format!("{whole}{fraction}");
    let mut digits = joined.trim_start_matches('0').to_string();
    if digits.is_empty() {
        return Some(OleNumber { value: Fraction::zero(), exponent: written });
    }
    let mut scale = -(fraction.len() as i64);
    if let Some(e) = &exponent {
        if !e.is_empty() {
            let limit = 2 * OLE_EXPONENT as i64 + whole.len() as i64 + fraction.len() as i64;
            scale += bounded_exponent(exponent_sign.as_deref() == Some("-"), e, limit);
        }
    }
    if digits.len() > OLE_DIGITS {
        let sticky = !digits[OLE_DIGITS..].trim_matches('0').is_empty();
        scale += (digits.len() - OLE_DIGITS) as i64;
        digits.truncate(OLE_DIGITS);
        if sticky {
            digits.push('1');
            scale -= 1;
        }
    }
    let top = digits.len() as i64 + scale;
    if top > OLE_EXPONENT as i64 {
        return Some(OleNumber { value: Fraction::from_int(10).pow(OLE_EXPONENT), exponent: written });
    }
    if top < -(OLE_EXPONENT as i64) {
        return Some(OleNumber { value: Fraction::new(1, pow10(OLE_EXPONENT as u64)), exponent: written });
    }
    let n: BigInt = digits.parse().unwrap();
    Some(OleNumber { value: Fraction::from_int(n) * Fraction::from_int(10).pow(scale as i32), exponent: written })
}

/// The shortest text that names the value exactly, in the style of Python's text of a float: for
/// an `Extended`, the fewest significant digits whose nearest Extended is the value.
pub fn shortest(value: &Real) -> String {
    let ext = match value {
        Real::Float(f) => return crate::value::float_repr(*f),
        Real::Extended(e) => e,
    };
    let negative = ext.mantissa.is_negative();
    let mantissa = ext.mantissa.abs();
    let power = ext.exponent;
    let exponent = decimal_exponent(&mantissa, power);
    let target = Real::Extended(x87::Extended { mantissa: mantissa.clone(), exponent: power });
    let nearest = nearest_unit();
    let mut found = None;
    for count in 1..22 {
        let (numerator, denominator) = scaled(&mantissa, power, count - exponent);
        let (mut digits, remainder) = num_integer::Integer::div_rem(&numerator, &denominator);
        let twice = &remainder * 2;
        if twice > denominator || (twice == denominator && num_integer::Integer::is_odd(&digits)) {
            digits += 1;
        }
        let scale = exponent - count;
        let back = if scale >= 0 {
            nearest.rational(&(&digits * pow10(scale as u64)), &BigInt::one(), Some(x87::Format::Extended))
        } else {
            nearest.rational(&digits, &pow10((-scale) as u64), Some(x87::Format::Extended))
        }
        .unwrap();
        if back == target {
            found = Some((digits, scale));
            break;
        }
    }
    // Python raises ValueError for a value that is not on the grid of the Extended format (more
    // than 64 mantissa bits, or below the denormals); this port writes its repr instead
    // (bugs/inno_D.md).
    let Some((digits, scale)) = found else {
        return value.repr();
    };
    let text = digits.to_string();
    let point = scale + text.len() as i64;
    let text = text.trim_end_matches('0');
    let number = if -4 < point && point <= 16 {
        if point <= 0 {
            format!("0.{}{text}", "0".repeat((-point) as usize))
        } else if point >= text.len() as i64 {
            format!("{text}{}.0", "0".repeat(point as usize - text.len()))
        } else {
            format!("{}.{}", &text[..point as usize], &text[point as usize..])
        }
    } else {
        let mantissa_text = if text.len() == 1 { text.to_string() } else { format!("{}.{}", &text[..1], &text[1..]) };
        let e = point - 1;
        format!("{mantissa_text}e{}{:02}", if e < 0 { "-" } else { "+" }, e.unsigned_abs())
    };
    if negative {
        format!("-{number}")
    } else {
        number
    }
}
