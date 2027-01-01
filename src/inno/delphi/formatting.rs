//! Port of `refinery.lib.inno.delphi.formatting`: Delphi's function `Format`, which Inno Setup
//! registers for scripts.

use super::errors::{DResult, DelphiError};
use super::numbers::{float_to_text, FloatFormat};
use super::runtime::Runtime;
use super::variants::{self, Object, Variant};
use super::x87::Real;

/// The kinds of values that a Delphi `array of const` holds (the `VType` field of a `TVarRec`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VType {
    Integer = 0x00,
    Boolean = 0x01,
    Char = 0x02,
    Extended = 0x03,
    String = 0x04,
    Pointer = 0x05,
    PChar = 0x06,
    Object = 0x07,
    Class = 0x08,
    WideChar = 0x09,
    PWideChar = 0x0A,
    AnsiString = 0x0B,
    Currency = 0x0C,
    Variant = 0x0D,
    Interface = 0x0E,
    WideString = 0x0F,
    Int64 = 0x10,
    UnicodeString = 0x11,
}

impl VType {
    pub fn from_code(code: u8) -> Option<VType> {
        use VType::*;
        [
            Integer, Boolean, Char, Extended, String, Pointer, PChar, Object, Class, WideChar, PWideChar, AnsiString,
            Currency, Variant, Interface, WideString, Int64, UnicodeString,
        ]
        .into_iter()
        .find(|v| *v as u8 == code)
    }

    fn is_text(self) -> bool {
        matches!(
            self,
            VType::Char
                | VType::String
                | VType::PChar
                | VType::WideChar
                | VType::PWideChar
                | VType::AnsiString
                | VType::WideString
                | VType::UnicodeString
        )
    }

    fn integer_mask(self) -> Option<u64> {
        match self {
            VType::Integer => Some(0xFFFF_FFFF),
            VType::Int64 => Some(u64::MAX),
            _ => None,
        }
    }
}

/// The value of a [`VarRec`]: `int | float | str | object | None` in Python.
#[derive(Clone, Debug, PartialEq)]
pub enum VarRecValue {
    None,
    Int(i128),
    Real(Real),
    Str(String),
    Variant(Variant),
    Object(VarRecObject),
}

/// An opaque object in a [`VarRec`].
#[derive(Clone)]
pub struct VarRecObject(pub Object);

impl std::fmt::Debug for VarRecObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<object>")
    }
}

impl PartialEq for VarRecObject {
    fn eq(&self, other: &Self) -> bool {
        std::rc::Rc::ptr_eq(&self.0, &other.0)
    }
}

/// One element of a Delphi `array of const`: a value and its kind.
#[derive(Clone, Debug, PartialEq)]
pub struct VarRec {
    pub kind: VType,
    pub value: VarRecValue,
}

impl VarRec {
    pub fn new(kind: VType, value: VarRecValue) -> VarRec {
        VarRec { kind, value }
    }
}

/// The most digits of an index, width, or precision that Delphi's `Format` is known to read
/// safely.
const LONGEST_NUMBER: usize = 40;

const INVALID_FORMAT: &str = "Format '%s' invalid or incompatible with argument";
const MISSING_ARGUMENT: &str = "No argument for format '%s'";

fn number(fmt: &[char], cursor: usize) -> DResult<(String, usize)> {
    let mut end = cursor;
    while end < fmt.len() && fmt[end].is_ascii_digit() {
        end += 1;
    }
    if end - cursor > LONGEST_NUMBER {
        return Err(DelphiError::Undefined(format!(
            "Delphi overruns its buffer for a number of {} digits in a format.",
            end - cursor
        )));
    }
    Ok((fmt[cursor..end].iter().collect(), end))
}

/// The value of digits that spell an Integer, and -1 for no digits or a value beyond the range.
fn integer(number: &str) -> i64 {
    let stripped = number.trim_start_matches('0');
    let number = if stripped.is_empty() { &number[..number.len().min(1)] } else { stripped };
    if !number.is_empty() && number.len() <= 10 {
        if let Ok(value) = number.parse::<i64>() {
            if value <= i32::MAX as i64 {
                return value;
            }
        }
    }
    -1
}

fn starts_with(fmt: &[char], cursor: usize, c: char) -> bool {
    fmt.get(cursor) == Some(&c)
}

fn pad(text: &str, width: i64, left: bool) -> String {
    let len = text.chars().count() as i64;
    if width <= len {
        return text.to_string();
    }
    let fill = " ".repeat((width - len) as usize);
    if left {
        format!("{text}{fill}")
    } else {
        format!("{fill}{text}")
    }
}

/// Delphi's `Format` function as Delphi 12 implements it. Before the text grows, `reserve` is
/// called with the length that it would reach; its error is passed on.
pub fn format<E: From<DelphiError>>(
    fmt: &str,
    args: &[VarRec],
    runtime: &Runtime,
    mut reserve: Option<&mut dyn FnMut(i64) -> Result<(), E>>,
) -> Result<String, E> {
    let fmt: Vec<char> = fmt.chars().collect();
    let mut output = String::new();
    let mut length: i64 = 0;
    fn grow(output: &mut String, length: &mut i64, text: &str) {
        *length += text.chars().count() as i64;
        output.push_str(text);
    }
    let head: String = fmt.iter().take(31).collect();
    let error = |message: &str| DelphiError::EConvertError(message.replacen("%s", &head, 1));
    let mut cursor = 0usize;
    let mut index: i64 = -1;

    let argument = |index: i64| -> DResult<&VarRec> {
        if index >= args.len() as i64 || index < 0 {
            return Err(error(MISSING_ARGUMENT));
        }
        Ok(&args[index as usize])
    };
    let spelled = |number: &str| -> DResult<i64> {
        let value = integer(number);
        if value < 0 {
            return Err(error(INVALID_FORMAT));
        }
        Ok(value)
    };

    while let Some(offset) = fmt[cursor..].iter().position(|&c| c == '%') {
        let percent = cursor + offset;
        let literal: String = fmt[cursor..percent].iter().collect();
        grow(&mut output, &mut length, &literal);
        cursor = percent + 1;
        if starts_with(&fmt, cursor, '%') {
            grow(&mut output, &mut length, "%");
            cursor += 1;
            continue;
        }
        index += 1;
        let mut width: i64 = -1;
        let mut precision: i64 = -1;
        let (digits, next) = number(&fmt, cursor)?;
        cursor = next;
        if digits.is_empty() {
            if starts_with(&fmt, cursor, ':') {
                cursor += 1;
                index = 0;
            }
        } else if starts_with(&fmt, cursor, ':') {
            cursor += 1;
            index = spelled(&digits)?;
        } else {
            width = spelled(&digits)?;
        }
        let mut left = starts_with(&fmt, cursor, '-');
        if left {
            cursor += 1;
        }
        let star_width = starts_with(&fmt, cursor, '*');
        if star_width {
            cursor += 1;
        } else {
            let (digits, next) = number(&fmt, cursor)?;
            cursor = next;
            if !digits.is_empty() {
                width = spelled(&digits)?;
            }
        }
        let mut star_precision = false;
        if starts_with(&fmt, cursor, '.') {
            cursor += 1;
            star_precision = starts_with(&fmt, cursor, '*');
            if star_precision {
                cursor += 1;
            } else {
                let (digits, next) = number(&fmt, cursor)?;
                cursor = next;
                precision = integer(&digits);
            }
        }
        let Some(&letter) = fmt.get(cursor).filter(|c| c.is_ascii_alphabetic()) else {
            return Ok(output);
        };
        cursor += 1;
        let asterisk = |index: &mut i64| -> DResult<i64> {
            let rec = argument(*index)?;
            *index += 1;
            if let (VType::Integer | VType::Int64, VarRecValue::Int(value)) = (rec.kind, &rec.value) {
                if (-0x8000_0000..0x8000_0000).contains(value) {
                    return Ok(*value as i64);
                }
            }
            Err(error(INVALID_FORMAT))
        };
        if star_width {
            width = asterisk(&mut index)?;
            if width < 0 {
                left = !left;
                width = -width & 0x7FFF_FFFF;
            }
        }
        if star_precision {
            precision = asterisk(&mut index)?;
        }
        if let Some(reserve) = reserve.as_mut() {
            let p = if "dDuUxX".contains(letter) { precision } else { 0 };
            reserve(length + width.max(p))?;
        }
        let rec = argument(index)?;
        let Some(text) = convert(letter, rec, precision, runtime)? else {
            return Err(error(INVALID_FORMAT).into());
        };
        if let Some(reserve) = reserve.as_mut() {
            reserve(length + width.max(text.chars().count() as i64))?;
        }
        grow(&mut output, &mut length, &pad(&text, width, left));
    }
    let rest: String = fmt[cursor..].iter().collect();
    grow(&mut output, &mut length, &rest);
    Ok(output)
}

fn padded_digits(digits: String, precision: i64) -> String {
    let width = precision.max(0) as usize;
    if digits.len() >= width {
        digits
    } else {
        format!("{}{digits}", "0".repeat(width - digits.len()))
    }
}

fn convert(letter: char, rec: &VarRec, precision: i64, runtime: &Runtime) -> DResult<Option<String>> {
    let conversion = letter.to_ascii_uppercase();
    let kind = rec.kind;
    let value = &rec.value;
    match conversion {
        'D' | 'U' | 'X' => {
            let (Some(mask), VarRecValue::Int(value)) = (kind.integer_mask(), value) else {
                return Ok(None);
            };
            let value = *value;
            Ok(Some(match conversion {
                'D' => {
                    let sign = if value < 0 { "-" } else { "" };
                    format!("{sign}{}", padded_digits(value.unsigned_abs().to_string(), precision))
                }
                'U' => padded_digits(((value as u128 as u64) & mask).to_string(), precision),
                _ => padded_digits(format!("{:X}", (value as u128 as u64) & mask), precision),
            }))
        }
        'S' => {
            let text = match (kind, value) {
                (k, VarRecValue::Str(s)) if k.is_text() => s.clone(),
                (VType::Variant, VarRecValue::Variant(v)) => variants::to_text(v, runtime)?,
                _ => return Ok(None),
            };
            if precision < 0 {
                Ok(Some(text))
            } else {
                Ok(Some(text.chars().take(precision as usize).collect()))
            }
        }
        'P' => {
            if kind != VType::Pointer {
                return Ok(None);
            }
            let v = match value {
                VarRecValue::None => 0,
                VarRecValue::Int(i) => *i,
                _ => return Ok(None),
            };
            let digits = format!("{:X}", v.unsigned_abs());
            Ok(Some(if v < 0 {
                format!("-{}", padded_digits(digits, 7))
            } else {
                padded_digits(digits, 8)
            }))
        }
        'E' | 'F' | 'G' | 'N' | 'M' => {
            let style = match conversion {
                'E' => FloatFormat::Exponent,
                'F' => FloatFormat::Fixed,
                'G' => FloatFormat::General,
                'N' => FloatFormat::Number,
                _ => FloatFormat::Currency,
            };
            let (VType::Extended, VarRecValue::Real(real)) = (kind, value) else {
                return Ok(None);
            };
            let mut precision = precision.min(18);
            if style == FloatFormat::General || style == FloatFormat::Exponent {
                return Ok(Some(float_to_text(real, style, if precision < 0 { 15 } else { precision }, 3, runtime)?));
            }
            if precision < 0 {
                precision = if style == FloatFormat::Currency { runtime.settings.currency_decimals } else { 2 };
            }
            Ok(Some(float_to_text(real, style, 18, precision, runtime)?))
        }
        _ => Ok(None),
    }
}
