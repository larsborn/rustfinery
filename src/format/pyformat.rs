//! Python's format specification mini-language: what `int.__format__`, `float.__format__` and
//! `str.__format__` do with a specification like `>10`, `#010x` or `,.2f`.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

use crate::error::{Error, Result};
use crate::value;

#[derive(Debug, Clone)]
struct Spec {
    fill: char,
    align: char,
    sign: Option<char>,
    no_neg_zero: bool,
    alternate: bool,
    width: Option<usize>,
    /// The separator of digit groups and the size of a group.
    grouping: Option<(char, usize)>,
    precision: Option<usize>,
    ty: Option<char>,
}

fn invalid(message: impl Into<String>) -> Error {
    Error::Value(message.into())
}

fn digits(chars: &[char], pos: &mut usize) -> Result<Option<usize>> {
    let start = *pos;
    let mut value: usize = 0;
    while *pos < chars.len() && chars[*pos].is_ascii_digit() {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(chars[*pos] as usize - '0' as usize))
            .filter(|v| *v <= i32::MAX as usize)
            .ok_or_else(|| invalid("Too many decimal digits in format string"))?;
        *pos += 1;
    }
    Ok((*pos > start).then_some(value))
}

fn parse(spec: &str, default_align: char, type_name: &str) -> Result<Spec> {
    let chars: Vec<char> = spec.chars().collect();
    let is_align = |c: char| matches!(c, '<' | '>' | '=' | '^');
    let mut pos = 0;
    let mut out = Spec {
        fill: ' ',
        align: default_align,
        sign: None,
        no_neg_zero: false,
        alternate: false,
        width: None,
        grouping: None,
        precision: None,
        ty: None,
    };
    let mut fill_specified = false;
    let mut align_specified = false;
    if chars.len() >= 2 && is_align(chars[1]) {
        out.fill = chars[0];
        out.align = chars[1];
        fill_specified = true;
        align_specified = true;
        pos = 2;
    } else if !chars.is_empty() && is_align(chars[0]) {
        out.align = chars[0];
        align_specified = true;
        pos = 1;
    }
    if pos < chars.len() && matches!(chars[pos], '+' | '-' | ' ') {
        out.sign = Some(chars[pos]);
        pos += 1;
    }
    if pos < chars.len() && chars[pos] == 'z' {
        out.no_neg_zero = true;
        pos += 1;
    }
    if pos < chars.len() && chars[pos] == '#' {
        out.alternate = true;
        pos += 1;
    }
    if !fill_specified && pos < chars.len() && chars[pos] == '0' {
        out.fill = '0';
        if !align_specified && default_align == '>' {
            out.align = '=';
        }
        pos += 1;
    }
    out.width = digits(&chars, &mut pos)?;
    if pos < chars.len() && chars[pos] == ',' {
        out.grouping = Some((',', 3));
        pos += 1;
    }
    if pos < chars.len() && chars[pos] == '_' {
        if out.grouping.is_some() {
            return Err(invalid("Cannot specify both ',' and '_'."));
        }
        out.grouping = Some(('_', 3));
        pos += 1;
    }
    if pos < chars.len() && chars[pos] == ',' && matches!(out.grouping, Some(('_', _))) {
        return Err(invalid("Cannot specify both ',' and '_'."));
    }
    if pos < chars.len() && chars[pos] == '.' {
        pos += 1;
        out.precision = Some(digits(&chars, &mut pos)?.ok_or_else(|| invalid("Format specifier missing precision"))?);
    }
    if chars.len() - pos > 1 {
        return Err(invalid(format!("Invalid format specifier '{}' for object of type '{}'", spec, type_name)));
    }
    if pos < chars.len() {
        out.ty = Some(chars[pos]);
    }
    if let Some((separator, _)) = out.grouping {
        let ty = out.ty.unwrap_or(match type_name {
            "str" => 's',
            "int" => 'd',
            _ => '\0',
        });
        match ty {
            'd' | 'e' | 'f' | 'g' | 'E' | 'G' | '%' | 'F' | '\0' => {}
            'b' | 'o' | 'x' | 'X' if separator == '_' => out.grouping = Some(('_', 4)),
            other => return Err(invalid(format!("Cannot specify '{}' with '{}'.", separator, other))),
        }
    }
    Ok(out)
}

fn unknown(ty: char, type_name: &str) -> Error {
    invalid(format!("Unknown format code '{}' for object of type '{}'", ty, type_name))
}

fn pad(spec: &Spec, head: &str, body: &str) -> String {
    let length = head.chars().count() + body.chars().count();
    let total = spec.width.unwrap_or(0).saturating_sub(length);
    let fill = |n: usize| -> String { std::iter::repeat(spec.fill).take(n).collect() };
    match spec.align {
        '<' => format!("{}{}{}", head, body, fill(total)),
        '^' => format!("{}{}{}{}", fill(total / 2), head, body, fill(total - total / 2)),
        '=' => format!("{}{}{}", head, fill(total), body),
        _ => format!("{}{}{}", fill(total), head, body),
    }
}

/// Python's `str.__format__`.
pub fn format_str(text: &str, spec: &str) -> Result<String> {
    if spec.is_empty() {
        return Ok(text.to_string());
    }
    let spec = parse(spec, '<', "str")?;
    if let Some(ty) = spec.ty.filter(|ty| *ty != 's') {
        return Err(unknown(ty, "str"));
    }
    if spec.sign.is_some() {
        return Err(invalid("Sign not allowed in string format specifier"));
    }
    if spec.no_neg_zero {
        return Err(invalid("Negative zero coercion (z) not allowed in string format specifier"));
    }
    if spec.alternate {
        return Err(invalid("Alternate form (#) not allowed in string format specifier"));
    }
    if spec.align == '=' {
        return Err(invalid("'=' alignment not allowed in string format specifier"));
    }
    let body: String = match spec.precision {
        Some(precision) => text.chars().take(precision).collect(),
        None => text.to_string(),
    };
    Ok(pad(&spec, "", &body))
}

/// Inserts the separators of digit groups; with a minimal width, the digits are extended by
/// zeros to that width.
fn group(digits: &str, grouping: Option<(char, usize)>, min_width: usize) -> String {
    let Some((separator, size)) = grouping else {
        let missing = min_width.saturating_sub(digits.len());
        return format!("{}{}", "0".repeat(missing), digits);
    };
    let mut reversed: Vec<char> = Vec::new();
    let mut count = 0;
    for digit in digits.chars().rev() {
        if count == size {
            reversed.push(separator);
            count = 0;
        }
        reversed.push(digit);
        count += 1;
    }
    while reversed.len() < min_width {
        if count == size {
            reversed.push(separator);
            count = 0;
        }
        reversed.push('0');
        count += 1;
    }
    reversed.into_iter().rev().collect()
}

/// Lays out a number: its sign, a prefix like `0x`, the digits before the point with their
/// grouping, and everything after them.
fn number(spec: &Spec, negative: bool, prefix: &str, digits: &str, rest: &str) -> String {
    let sign = if negative {
        "-"
    } else {
        match spec.sign {
            Some('+') => "+",
            Some(' ') => " ",
            _ => "",
        }
    };
    let head = format!("{}{}", sign, prefix);
    let zero_padded = spec.fill == '0' && spec.align == '=';
    let min_width = if zero_padded {
        spec.width.unwrap_or(0).saturating_sub(head.len() + rest.chars().count())
    } else {
        0
    };
    let digits = if spec.grouping.is_some() || zero_padded { group(digits, spec.grouping, min_width) } else { digits.to_string() };
    pad(spec, &head, &format!("{}{}", digits, rest))
}

/// Python's `int.__format__`.
pub fn format_int(value: &BigInt, spec: &str) -> Result<String> {
    if spec.is_empty() {
        return Ok(value.to_string());
    }
    let parsed = parse(spec, '>', "int")?;
    let ty = parsed.ty.unwrap_or('d');
    match ty {
        'b' | 'c' | 'd' | 'o' | 'x' | 'X' | 'n' => {}
        'e' | 'E' | 'f' | 'F' | 'g' | 'G' | '%' => {
            let float = value.to_f64().filter(|f| f.is_finite());
            let float = float.ok_or_else(|| Error::Overflow("int too large to convert to float".into()))?;
            return float_with(float, &parsed, "int");
        }
        other => return Err(unknown(other, "int")),
    }
    if parsed.precision.is_some() {
        return Err(invalid("Precision not allowed in integer format specifier"));
    }
    if parsed.no_neg_zero {
        return Err(invalid("Negative zero coercion (z) not allowed in integer format specifier"));
    }
    if ty == 'c' {
        if parsed.sign.is_some() {
            return Err(invalid("Sign not allowed with integer format specifier 'c'"));
        }
        if parsed.alternate {
            return Err(invalid("Alternate form (#) not allowed with integer format specifier 'c'"));
        }
        let character = value
            .to_u32()
            .and_then(char::from_u32)
            .ok_or_else(|| Error::Overflow("%c arg not in range(0x110000)".into()))?;
        return Ok(pad(&parsed, "", &character.to_string()));
    }
    let magnitude = value.abs();
    let (digits, prefix) = match ty {
        'b' => (magnitude.to_str_radix(2), "0b"),
        'o' => (magnitude.to_str_radix(8), "0o"),
        'x' => (magnitude.to_str_radix(16), "0x"),
        'X' => (magnitude.to_str_radix(16).to_uppercase(), "0X"),
        _ => (magnitude.to_string(), ""),
    };
    let prefix = if parsed.alternate { prefix } else { "" };
    Ok(number(&parsed, value.is_negative(), prefix, &digits, ""))
}

/// Python's `float.__format__`.
pub fn format_float(value: f64, spec: &str) -> Result<String> {
    if spec.is_empty() {
        return Ok(value::float_repr(value));
    }
    let parsed = parse(spec, '>', "float")?;
    float_with(value, &parsed, "float")
}

/// The digits and the decimal exponent of a number in scientific notation with the given
/// number of digits after the point.
fn scientific(value: f64, precision: usize) -> (String, i32) {
    let text = format!("{:.*e}", precision, value);
    let (mantissa, exponent) = text.split_once('e').unwrap();
    (mantissa.to_string(), exponent.parse().unwrap())
}

fn exponent_form(mantissa: &str, exponent: i32, upper: bool) -> String {
    let e = if upper { 'E' } else { 'e' };
    format!("{}{}{}{:02}", mantissa, e, if exponent < 0 { '-' } else { '+' }, exponent.abs())
}

fn strip_zeros(text: &str) -> &str {
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.')
    } else {
        text
    }
}

/// The number formatted like `%g` does it. If `dot_zero` is set, the result looks like a float
/// in any case: this is how Python formats a float when no presentation type is given.
fn general(value: f64, precision: usize, alternate: bool, dot_zero: bool, upper: bool) -> String {
    let precision = precision.max(1);
    let (mantissa, exponent) = scientific(value, precision - 1);
    let decpt = exponent + 1;
    let limit = if dot_zero { precision as i32 - 1 } else { precision as i32 };
    if decpt <= -4 || decpt > limit {
        let mantissa = if alternate {
            if mantissa.contains('.') {
                mantissa
            } else {
                format!("{}.", mantissa)
            }
        } else {
            strip_zeros(&mantissa).to_string()
        };
        return exponent_form(&mantissa, exponent, upper);
    }
    let decimals = (precision as i32 - decpt).max(0) as usize;
    let fixed = format!("{:.*}", decimals, value);
    let mut text = if alternate {
        if fixed.contains('.') {
            fixed
        } else {
            format!("{}.", fixed)
        }
    } else {
        strip_zeros(&fixed).to_string()
    };
    if dot_zero && !text.contains('.') {
        text.push_str(".0");
    }
    text
}

fn float_with(value: f64, spec: &Spec, type_name: &str) -> Result<String> {
    let ty = spec.ty.unwrap_or('\0');
    if !matches!(ty, '\0' | 'e' | 'E' | 'f' | 'F' | 'g' | 'G' | 'n' | '%') {
        return Err(unknown(ty, type_name));
    }
    let upper = matches!(ty, 'E' | 'F' | 'G');
    let scaled = if ty == '%' { value * 100.0 } else { value };
    let magnitude = scaled.abs();
    let mut negative = scaled.is_sign_negative() && !scaled.is_nan();
    let body = if scaled.is_nan() {
        if upper { "NAN".to_string() } else { "nan".to_string() }
    } else if scaled.is_infinite() {
        if upper { "INF".to_string() } else { "inf".to_string() }
    } else {
        match ty {
            '\0' => match spec.precision {
                None => {
                    let text = value::float_repr(magnitude);
                    if spec.alternate && !text.contains('.') {
                        text.replacen('e', ".e", 1)
                    } else {
                        text
                    }
                }
                Some(precision) => general(magnitude, precision, spec.alternate, true, false),
            },
            'e' | 'E' => {
                let precision = spec.precision.unwrap_or(6);
                let (mut mantissa, exponent) = scientific(magnitude, precision);
                if spec.alternate && !mantissa.contains('.') {
                    mantissa.push('.');
                }
                exponent_form(&mantissa, exponent, upper)
            }
            'f' | 'F' | '%' => {
                let mut text = format!("{:.*}", spec.precision.unwrap_or(6), magnitude);
                if spec.alternate && !text.contains('.') {
                    text.push('.');
                }
                text
            }
            _ => general(magnitude, spec.precision.unwrap_or(6), spec.alternate, false, upper),
        }
    };
    if spec.no_neg_zero && negative && !body.chars().any(|c| ('1'..='9').contains(&c)) && scaled.is_finite() {
        negative = false;
    }
    let split = body.find(|c: char| !c.is_ascii_digit()).unwrap_or(body.len());
    let (digits, rest) = if scaled.is_finite() { body.split_at(split) } else { ("", body.as_str()) };
    let rest = if ty == '%' { format!("{}%", rest) } else { rest.to_string() };
    Ok(number(spec, negative, "", digits, &rest))
}
