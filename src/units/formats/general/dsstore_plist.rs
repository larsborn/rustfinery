//! The reader of XML property lists of `plistlib`, for `dsstore`: a copy of the private part of
//! `plist.rs` (finished work of another unit, which does not export it), unchanged.
#![allow(dead_code)]

use num_bigint::BigInt;

use crate::error::{Error, Result};
use crate::json::{self, Json};
use crate::xml::{self, Element};

use super::csv::decimal_value;

/// `sys.get_int_max_str_digits()`.
const MAX_DIGITS: usize = 4300;
/// The number of nested containers that the conversion to JSON accepts.
const MAX_JSON_DEPTH: usize = 1000;

fn invalid() -> Error {
    Error::Value("Invalid file".into())
}

// ---------------------------------------------------------------------------------------------
// Conversions of the Python standard library.

/// The text as `int` and `float` see it: spaces and decimal digits of all scripts are ASCII,
/// and the text is stripped. `None` for a character that is neither ASCII, a space nor a digit.
fn ascii_number(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii() {
            out.push(c);
        } else if c.is_whitespace() {
            out.push(' ');
        } else {
            out.push(char::from(b'0' + decimal_value(c)? as u8));
        }
    }
    let space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C');
    Some(out.trim_matches(space).to_string())
}

/// Removes the underscores from a number, which can stand between two digits only; `None` if
/// the text is not a sequence of digits of the given base.
fn digits(text: &str, base: u32) -> Option<String> {
    if text.is_empty() || text.starts_with('_') || text.ends_with('_') || text.contains("__") {
        return None;
    }
    let out: String = text.chars().filter(|c| *c != '_').collect();
    out.chars().all(|c| c.is_digit(base)).then_some(out)
}

/// `int(raw)`, or `int(raw, 16)` for text that starts with `0x`.
fn py_int(raw: &str) -> Result<BigInt> {
    let bad = || Error::Value(format!("invalid literal for int(): {}", crate::value::str_repr(raw)));
    let hexadecimal = raw.starts_with("0x") || raw.starts_with("0X");
    let text = ascii_number(raw).ok_or_else(bad)?;
    let (negative, text) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(&text)),
    };
    let value = if hexadecimal {
        let mut body = text;
        if body.starts_with("0x") || body.starts_with("0X") {
            body = &body[2..];
            // One underscore is allowed after the prefix.
            body = body.strip_prefix('_').unwrap_or(body);
        }
        let body = digits(body, 16).ok_or_else(bad)?;
        BigInt::parse_bytes(body.as_bytes(), 16).ok_or_else(bad)?
    } else {
        let body = digits(text, 10).ok_or_else(bad)?;
        if body.len() > MAX_DIGITS {
            return Err(Error::Value(format!(
                "Exceeds the limit ({} digits) for integer string conversion: value has {} digits",
                MAX_DIGITS,
                body.len()
            )));
        }
        body.parse::<BigInt>().map_err(|_| bad())?
    };
    Ok(if negative { -value } else { value })
}

/// `float(raw)`.
fn py_float(raw: &str) -> Result<f64> {
    let bad = || Error::Value(format!("could not convert string to float: {}", crate::value::str_repr(raw)));
    let text = ascii_number(raw).ok_or_else(bad)?;
    let body = text.strip_prefix(['+', '-']).unwrap_or(&text);
    if matches!(body.to_ascii_lowercase().as_str(), "inf" | "infinity" | "nan") {
        return text.parse::<f64>().map_err(|_| bad());
    }
    // An underscore can stand between two digits only.
    let bytes = text.as_bytes();
    for (k, b) in bytes.iter().enumerate() {
        if *b == b'_' {
            let before = k > 0 && bytes[k - 1].is_ascii_digit();
            let after = bytes.get(k + 1).is_some_and(u8::is_ascii_digit);
            if !before || !after {
                return Err(bad());
            }
        } else if !(b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-')) {
            return Err(bad());
        }
    }
    if !bytes.iter().any(u8::is_ascii_digit) {
        return Err(bad());
    }
    text.replace('_', "").parse::<f64>().map_err(|_| bad())
}

/// `binascii.a2b_base64` without strict mode: characters outside of the alphabet are skipped,
/// and the data ends at its padding.
fn a2b_base64(text: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut quad_pos = 0;
    let mut left = 0u8;
    let mut pads = 0;
    for c in text.iter().copied() {
        if c == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    return Ok(out);
                }
            }
            continue;
        }
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        pads = 0;
        match quad_pos {
            0 => {
                quad_pos = 1;
                left = value;
            }
            1 => {
                quad_pos = 2;
                out.push(left << 2 | value >> 4);
                left = value & 0x0F;
            }
            2 => {
                quad_pos = 3;
                out.push(left << 4 | value >> 2);
                left = value & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push(left << 6 | value);
                left = 0;
            }
        }
    }
    match quad_pos {
        0 => Ok(out),
        1 => Err(Error::Value(
            "Invalid base64-encoded string: number of data characters cannot be 1 more than a multiple of 4".into(),
        )),
        _ => Err(Error::Value("Incorrect padding".into())),
    }
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 31,
    }
}

/// `_date_from_string(text).isoformat(' ', 'seconds')`: a date like `2024-01-02T10:11:12Z`, of
/// which everything behind the day is optional.
fn date_from_string(text: &str) -> Result<String> {
    let bytes = text.as_bytes();
    let number = |at: usize, count: usize| -> Option<i64> {
        let part = bytes.get(at..at + count)?;
        part.iter().all(u8::is_ascii_digit).then(|| part.iter().fold(0i64, |acc, b| acc * 10 + (b - b'0') as i64))
    };
    let mut values = Vec::new();
    // The positions behind each component, with the number of components up to there.
    let mut ends = Vec::new();
    if let Some(year) = number(0, 4) {
        values.push(year);
        ends.push(4);
        let mut at = 4;
        for separator in [b'-', b'-', b'T', b':', b':'] {
            if bytes.get(at) != Some(&separator) {
                break;
            }
            let Some(value) = number(at + 1, 2) else { break };
            values.push(value);
            at += 3;
            ends.push(at);
        }
    }
    let Some(count) = ends.iter().rposition(|end| bytes.get(*end) == Some(&b'Z')) else {
        return Err(Error::Value("'NoneType' object has no attribute 'groupdict'".into()));
    };
    values.truncate(count + 1);
    if values.len() < 3 {
        return Err(Error::Type("function missing required argument 'day'".into()));
    }
    values.resize(6, 0);
    let (year, month, day) = (values[0], values[1], values[2]);
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return Err(Error::Value("the date is out of range".into()));
    }
    if values[3] > 23 || values[4] > 59 || values[5] > 59 {
        return Err(Error::Value("the time is out of range".into()));
    }
    Ok(format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, values[3], values[4], values[5]))
}

// ---------------------------------------------------------------------------------------------
// XML property lists.

/// Where a value goes when it is complete.
enum Slot {
    Root,
    Key(String),
    Append,
}

/// The class `_PlistParser`, which listens to the events of an XML parser. The events are
/// replayed from the parsed document here.
struct XmlReader {
    /// The open containers, each a JSON object or array.
    stack: Vec<(Slot, Json)>,
    current_key: Option<String>,
    root: Json,
    /// The character data since the last start of an element.
    data: String,
}

impl XmlReader {
    fn unexpected(what: &str) -> Error {
        Error::Value(format!("unexpected {}", what))
    }

    /// The first half of `add_object`: where the next value goes.
    fn slot(&mut self) -> Result<Slot> {
        if let Some(key) = self.current_key.take() {
            return match self.stack.last() {
                Some((_, Json::Object(_))) => Ok(Slot::Key(key)),
                Some(_) => Err(Self::unexpected("element")),
                None => Err(Error::Index("list index out of range".into())),
            };
        }
        match self.stack.last() {
            None => Ok(Slot::Root),
            Some((_, Json::Array(_))) => Ok(Slot::Append),
            Some(_) => Err(Self::unexpected("element")),
        }
    }

    fn place(&mut self, slot: Slot, value: Json) {
        match (slot, self.stack.last_mut()) {
            (Slot::Key(key), Some((_, Json::Object(items)))) => json::dict_set(items, key, value),
            (Slot::Append, Some((_, Json::Array(items)))) => items.push(value),
            _ => self.root = value,
        }
    }

    fn add_object(&mut self, value: Json) -> Result<()> {
        let slot = self.slot()?;
        self.place(slot, value);
        Ok(())
    }

    fn get_data(&mut self) -> String {
        std::mem::take(&mut self.data)
    }

    fn characters(&mut self, text: &Option<String>) {
        if let Some(text) = text {
            self.data.push_str(text);
        }
    }

    fn begin(&mut self, tag: &str) -> Result<()> {
        self.data.clear();
        let container = match tag {
            "dict" => Json::Object(Vec::new()),
            "array" => Json::Array(Vec::new()),
            _ => return Ok(()),
        };
        let slot = self.slot()?;
        if self.stack.len() >= MAX_JSON_DEPTH {
            return Err(Error::Value(format!("The data is nested more than {} levels deep.", MAX_JSON_DEPTH)));
        }
        self.stack.push((slot, container));
        Ok(())
    }

    fn end(&mut self, tag: &str) -> Result<()> {
        match tag {
            "dict" | "array" => {
                if tag == "dict" && self.current_key.as_ref().is_some_and(|key| !key.is_empty()) {
                    return Err(Error::Value("missing value for key".into()));
                }
                let (slot, value) = self.stack.pop().ok_or_else(|| Error::Index("pop from empty list".into()))?;
                self.place(slot, value);
                Ok(())
            }
            "key" => {
                // A key that is empty does not count as a key that waits for its value.
                if self.current_key.as_ref().is_some_and(|key| !key.is_empty()) {
                    return Err(Self::unexpected("key"));
                }
                match self.stack.last() {
                    Some((_, Json::Object(_))) => {}
                    Some(_) => return Err(Self::unexpected("key")),
                    None => return Err(Error::Index("list index out of range".into())),
                }
                self.current_key = Some(self.get_data());
                Ok(())
            }
            "true" => self.add_object(Json::Bool(true)),
            "false" => self.add_object(Json::Bool(false)),
            "integer" => {
                let value = py_int(&self.get_data())?;
                self.add_object(Json::Int(value))
            }
            "real" => {
                let value = py_float(&self.get_data())?;
                self.add_object(Json::Float(value))
            }
            "string" => {
                let value = self.get_data();
                self.add_object(Json::Str(value))
            }
            "data" => {
                let value = a2b_base64(self.get_data().as_bytes())?;
                self.add_object(Json::Bytes(value))
            }
            "date" => {
                let value = date_from_string(&self.get_data())?;
                self.add_object(Json::Str(value))
            }
            _ => Ok(()),
        }
    }

    fn element(&mut self, element: &Element) -> Result<()> {
        self.begin(&element.tag)?;
        self.characters(&element.text);
        for child in &element.children {
            self.element(child)?;
            self.characters(&child.tail);
        }
        self.end(&element.tag)
    }
}

pub(super) fn read_xml(data: &[u8]) -> Result<Json> {
    // The strict parser reads the document like expat does for `plistlib`: it refuses a
    // reference to an undeclared entity, or drops it if the document type is defined elsewhere.
    let document = xml::strict_parse(data)?;
    let mut reader = XmlReader { stack: Vec::new(), current_key: None, root: Json::Null, data: String::new() };
    reader.element(&document)?;
    Ok(reader.root)
}

// ---------------------------------------------------------------------------------------------
// Binary property lists.

/// An object of a binary property list.

/// `_is_fmt_xml`: whether the data starts like an XML property list, in UTF-8 or UTF-16.
pub(super) fn is_xml(header: &[u8]) -> bool {
    let prefixes: [&[u8]; 2] = [b"<?xml", b"<plist"];
    if prefixes.iter().any(|prefix| header.starts_with(prefix)) {
        return true;
    }
    let wide = |prefix: &[u8], big: bool| -> Vec<u8> {
        prefix.iter().flat_map(|b| if big { [0, *b] } else { [*b, 0] }).collect()
    };
    prefixes.iter().any(|prefix| {
        header.strip_prefix(&[0xEF, 0xBB, 0xBF]).is_some_and(|rest| rest.starts_with(prefix))
            || header.strip_prefix(&[0xFE, 0xFF]).is_some_and(|rest| rest.starts_with(&wide(prefix, true)))
            || header.strip_prefix(&[0xFF, 0xFE]).is_some_and(|rest| rest.starts_with(&wide(prefix, false)))
    })
}

