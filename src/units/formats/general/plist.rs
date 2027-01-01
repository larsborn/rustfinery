//! `plist`: converts Apple property lists to JSON and JSON to binary property lists.
//!
//! A port of `plistlib` of CPython 3.13: the detection of the format, the reader of XML
//! property lists on top of an XML parser, the reader of binary property lists, and the writer
//! of binary property lists.

use std::collections::HashMap;
use std::rc::Rc;

use num_bigint::{BigInt, Sign};
use num_traits::{FromPrimitive, Signed, ToPrimitive};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::encoder;
use crate::json::{self, Json};
use crate::unit::{Out, Unit};
use crate::xml::{self, Element};

use super::csv::{decimal_value, protect_json, restore, spells_surrogates};

/// Parse Apple property list (plist) files and convert them to JSON.
#[derive(Default)]
pub struct Plist;

/// `sys.get_int_max_str_digits()`.
const MAX_DIGITS: usize = 4300;
/// The number of nested containers that the conversion to JSON accepts.
const MAX_JSON_DEPTH: usize = 1000;
/// The number of nested objects that the reader of binary property lists can follow before the
/// recursion limit of Python ends it. The exact number depends on the caller.
const MAX_BINARY_DEPTH: usize = 983;
/// The number of values that are written to JSON before the unit gives up: objects of a binary
/// property list can be shared, and a small file can describe data that grows without bound.
const MAX_VALUES: usize = 20_000_000;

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

fn read_xml(data: &[u8]) -> Result<Json> {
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
enum Node {
    Null,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    /// A date in microseconds since the first day of the year 2001.
    Date(i64),
    Data(Vec<u8>),
    Str(String),
    Uid(u64),
    Array(Vec<Rc<Node>>),
    /// The entries with the number of the object that is the key.
    Dict(Vec<(usize, Rc<Node>, Rc<Node>)>),
}

enum Seen {
    Undefined,
    /// A container whose items are being read.
    Open,
    Done(Rc<Node>),
}

/// `datetime(2001, 1, 1) + timedelta(seconds=seconds)` in microseconds since that day.
fn date_from_seconds(seconds: f64) -> Result<i64> {
    // More than the 999999999 days that a time difference can have.
    if !seconds.is_finite() || seconds.abs() > 8.7e13 {
        return Err(invalid());
    }
    let whole = seconds.trunc();
    let scaled = (seconds - whole) * 1e6;
    let mut micros = whole as i128 * 1_000_000 + scaled.trunc() as i128;
    let leftover = scaled - scaled.trunc();
    if leftover != 0.0 {
        // The rest is rounded to the nearest microsecond, and to an even number from halfway.
        let mut rounded = leftover.round();
        if (rounded - leftover).abs() == 0.5 {
            let odd = (micros & 1) as f64;
            rounded = 2.0 * ((leftover + odd) * 0.5).round() - odd;
        }
        micros += rounded as i128;
    }
    // A date between the years 1 and 9999 is in the range of 64 bits.
    let micros = i64::try_from(micros).map_err(|_| invalid())?;
    date_text(micros)?;
    Ok(micros)
}

/// `isoformat(' ', 'seconds')` of a date in microseconds since the first day of 2001.
fn date_text(micros: i64) -> Result<String> {
    let seconds = micros.div_euclid(1_000_000);
    let (days, time) = (seconds.div_euclid(86400) + 11323, seconds.rem_euclid(86400));
    // The algorithm `civil_from_days` by Howard Hinnant.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    if !(1..=9999).contains(&year) {
        return Err(invalid());
    }
    Ok(format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, time / 3600, time / 60 % 60, time % 60))
}

/// The class `_BinaryPlistParser`.
struct BinaryReader<'a> {
    data: &'a [u8],
    pos: usize,
    ref_size: usize,
    offsets: Vec<u64>,
    objects: Vec<Seen>,
}

impl<'a> BinaryReader<'a> {
    /// `fp.read(size)`: fewer bytes at the end of the file.
    fn read(&mut self, size: u64) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(usize::try_from(size).unwrap_or(usize::MAX)).min(self.data.len());
        self.pos = end;
        &self.data[start..end]
    }

    fn read_exactly(&mut self, size: u64) -> Result<&'a [u8]> {
        let data = self.read(size);
        if data.len() as u64 != size {
            return Err(invalid());
        }
        Ok(data)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.read_exactly(1)?[0])
    }

    /// Reads integers of the given size; a value of more than 64 bits is as good as the largest.
    fn read_ints(&mut self, count: u64, size: usize) -> Result<Vec<u64>> {
        if size == 0 {
            return Err(invalid());
        }
        let total = count.checked_mul(size as u64).ok_or_else(invalid)?;
        let data = self.read_exactly(total)?;
        Ok(data
            .chunks_exact(size)
            .map(|item| {
                let (high, low) = item.split_at(item.len().saturating_sub(8));
                if high.iter().any(|b| *b != 0) {
                    u64::MAX
                } else {
                    low.iter().fold(0u64, |acc, b| acc << 8 | *b as u64)
                }
            })
            .collect())
    }

    fn read_refs(&mut self, count: u64) -> Result<Vec<u64>> {
        self.read_ints(count, self.ref_size)
    }

    fn get_size(&mut self, low: u8) -> Result<u64> {
        if low != 0x0F {
            return Ok(low as u64);
        }
        let size = 1u64 << (self.byte()? & 3);
        Ok(self.read_exactly(size)?.iter().fold(0u64, |acc, b| acc << 8 | *b as u64))
    }

    fn read_object(&mut self, reference: u64, depth: usize) -> Result<Rc<Node>> {
        let index = usize::try_from(reference).ok().filter(|k| *k < self.objects.len()).ok_or_else(invalid)?;
        match &self.objects[index] {
            Seen::Done(node) => return Ok(node.clone()),
            // The reference implementation builds an object that contains itself here, which
            // it cannot write as JSON.
            Seen::Open => return Err(Error::Value("Circular reference detected".into())),
            Seen::Undefined => {}
        }
        if depth > MAX_BINARY_DEPTH {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        self.pos = usize::try_from(self.offsets[index]).unwrap_or(usize::MAX);
        let token = self.byte()?;
        let (high, low) = (token & 0xF0, token & 0x0F);
        let node = match token {
            0x00 => Node::Null,
            0x08 => Node::Bool(false),
            0x09 => Node::Bool(true),
            0x0F => Node::Data(Vec::new()),
            // An integer can be cut off by the end of the file.
            _ if high == 0x10 => {
                let raw = self.read(1 << low);
                if low >= 3 {
                    Node::Int(BigInt::from_signed_bytes_be(raw))
                } else {
                    Node::Int(BigInt::from_bytes_be(Sign::Plus, raw))
                }
            }
            0x22 => {
                let raw = self.read_exactly(4)?;
                Node::Float(f32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as f64)
            }
            0x23 => Node::Float(self.double()?),
            0x33 => Node::Date(date_from_seconds(self.double()?)?),
            _ if high == 0x40 => {
                let size = self.get_size(low)?;
                Node::Data(self.read_exactly(size)?.to_vec())
            }
            _ if high == 0x50 => {
                let size = self.get_size(low)?;
                let raw = self.read_exactly(size)?;
                if !raw.is_ascii() {
                    return Err(invalid());
                }
                Node::Str(String::from_utf8_lossy(raw).into_owned())
            }
            _ if high == 0x60 => {
                let size = self.get_size(low)?.checked_mul(2).ok_or_else(invalid)?;
                let raw = self.read_exactly(size)?;
                let units = raw.chunks_exact(2).map(|unit| u16::from_be_bytes([unit[0], unit[1]]));
                Node::Str(char::decode_utf16(units).collect::<std::result::Result<String, _>>().map_err(|_| invalid())?)
            }
            _ if high == 0x80 => {
                let raw = self.read(1 + low as u64);
                let (head, tail) = raw.split_at(raw.len().saturating_sub(8));
                if head.iter().any(|b| *b != 0) {
                    // UIDs cannot be >= 2**64
                    return Err(invalid());
                }
                Node::Uid(tail.iter().fold(0u64, |acc, b| acc << 8 | *b as u64))
            }
            _ if high == 0xA0 => {
                let size = self.get_size(low)?;
                let references = self.read_refs(size)?;
                self.objects[index] = Seen::Open;
                let mut items = Vec::with_capacity(references.len());
                for reference in references {
                    items.push(self.read_object(reference, depth + 1)?);
                }
                Node::Array(items)
            }
            _ if high == 0xD0 => {
                let size = self.get_size(low)?;
                let keys = self.read_refs(size)?;
                let values = self.read_refs(size)?;
                self.objects[index] = Seen::Open;
                let mut items: Vec<(usize, Rc<Node>, Rc<Node>)> = Vec::with_capacity(keys.len());
                for (key_reference, value_reference) in keys.into_iter().zip(values) {
                    let key = self.read_object(key_reference, depth + 1)?;
                    let value = self.read_object(value_reference, depth + 1)?;
                    if matches!(*key, Node::Array(_) | Node::Dict(_)) {
                        // unhashable type
                        return Err(invalid());
                    }
                    let identity = key_reference as usize;
                    match items.iter_mut().find(|(other, node, _)| *other == identity || same_key(node, &key)) {
                        Some(entry) => entry.2 = value,
                        None => items.push((identity, key, value)),
                    }
                }
                Node::Dict(items)
            }
            _ => return Err(invalid()),
        };
        let node = Rc::new(node);
        self.objects[index] = Seen::Done(node.clone());
        Ok(node)
    }

    fn double(&mut self) -> Result<f64> {
        let raw = self.read_exactly(8)?;
        Ok(f64::from_be_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]))
    }
}

/// Whether two different objects are the same key of a Python dictionary.
fn same_key(a: &Node, b: &Node) -> bool {
    fn integer(node: &Node) -> Option<BigInt> {
        match node {
            Node::Bool(b) => Some(BigInt::from(*b as u8)),
            Node::Int(i) => Some(i.clone()),
            Node::Float(f) if f.is_finite() && f.fract() == 0.0 => BigInt::from_f64(*f),
            _ => None,
        }
    }
    match (a, b) {
        (Node::Null, Node::Null) => true,
        (Node::Str(a), Node::Str(b)) => a == b,
        (Node::Data(a), Node::Data(b)) => a == b,
        (Node::Uid(a), Node::Uid(b)) => a == b,
        (Node::Date(a), Node::Date(b)) => a == b,
        (Node::Float(a), Node::Float(b)) => a == b,
        (Node::Bool(_) | Node::Int(_) | Node::Float(_), Node::Bool(_) | Node::Int(_) | Node::Float(_)) => {
            match (integer(a), integer(b)) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            }
        }
        _ => false,
    }
}

/// The key of a JSON object for a key that is not a string: `refinery.lib.json.convert_key`.
fn key_text(key: &Node) -> Result<String> {
    Ok(match key {
        Node::Null => "None".into(),
        Node::Bool(true) => "True".into(),
        Node::Bool(false) => "False".into(),
        Node::Int(value) => {
            let text = value.abs().to_string();
            if text.len() > MAX_DIGITS {
                return Err(Error::Value(format!(
                    "Exceeds the limit ({} digits) for integer string conversion",
                    MAX_DIGITS
                )));
            }
            value.to_string()
        }
        Node::Float(value) => crate::value::float_repr(*value),
        Node::Date(micros) => date_text(*micros)?,
        Node::Data(data) => crate::value::bytes_repr(data),
        Node::Str(text) => text.clone(),
        Node::Uid(value) => format!("UID({})", value),
        Node::Array(_) | Node::Dict(_) => return Err(Error::Type("unhashable type".into())),
    })
}

fn node_to_json(node: &Node, budget: &mut usize) -> Result<Json> {
    // Python runs out of memory here, see PYTHON_BUGS.md.
    *budget = budget.checked_sub(1).ok_or_else(|| Error::Value("the property list is too large".into()))?;
    Ok(match node {
        Node::Null => Json::Null,
        Node::Bool(value) => Json::Bool(*value),
        Node::Int(value) => Json::Int(value.clone()),
        Node::Float(value) => Json::Float(*value),
        Node::Date(micros) => Json::Str(date_text(*micros)?),
        Node::Data(data) => Json::Bytes(data.clone()),
        Node::Str(text) => Json::Str(text.clone()),
        Node::Uid(_) => return Err(Error::Type("Object of type UID is not JSON serializable".into())),
        Node::Array(items) => {
            Json::Array(items.iter().map(|item| node_to_json(item, budget)).collect::<Result<_>>()?)
        }
        Node::Dict(items) => Json::Object(
            items
                .iter()
                .map(|(_, key, value)| Ok((key_text(key)?, node_to_json(value, budget)?)))
                .collect::<Result<_>>()?,
        ),
    })
}

fn read_binary(data: &[u8]) -> Result<Json> {
    if data.len() < 32 {
        return Err(invalid());
    }
    let trailer = &data[data.len() - 32..];
    let number = |at: usize| trailer[at..at + 8].iter().fold(0u64, |acc, b| acc << 8 | *b as u64);
    let (offset_size, ref_size) = (trailer[6] as usize, trailer[7] as usize);
    let (num_objects, top_object, offset_table_offset) = (number(8), number(16), number(24));
    if offset_table_offset > i64::MAX as u64 {
        return Err(invalid());
    }
    let mut reader = BinaryReader {
        data,
        pos: usize::try_from(offset_table_offset).unwrap_or(usize::MAX),
        ref_size,
        offsets: Vec::new(),
        objects: Vec::new(),
    };
    reader.offsets = reader.read_ints(num_objects, offset_size)?;
    reader.objects = reader.offsets.iter().map(|_| Seen::Undefined).collect();
    let root = reader.read_object(top_object, 1)?;
    let mut budget = MAX_VALUES;
    node_to_json(&root, &mut budget)
}

// ---------------------------------------------------------------------------------------------
// The writer of binary property lists.

/// What makes two scalar values the same object of a property list: their type and value.
#[derive(PartialEq, Eq, Hash)]
enum Scalar {
    Null,
    Bool(bool),
    Int(BigInt),
    Float(u64),
    Str(String),
}

enum Flat<'a> {
    Scalar(&'a Json),
    /// A string: a value or the key of a dictionary.
    Str(&'a str),
    Array(Vec<usize>),
    Dict(Vec<usize>, Vec<usize>),
}

/// The class `_BinaryPlistWriter` with sorted keys.
#[derive(Default)]
struct BinaryWriter<'a> {
    objects: Vec<Flat<'a>>,
    table: HashMap<Scalar, usize>,
}

impl<'a> BinaryWriter<'a> {
    /// Adds a scalar unless one of the same type and value is known, and returns its number.
    fn scalar(&mut self, scalar: Scalar, object: Flat<'a>) -> usize {
        let number = self.objects.len();
        *self.table.entry(scalar).or_insert_with(|| {
            self.objects.push(object);
            number
        })
    }

    /// `_flatten`: gives every object a number, in the order in which the objects are found.
    /// Scalars of the same type and value are one object, containers never are.
    fn flatten(&mut self, value: &'a Json) -> usize {
        let number = self.objects.len();
        match value {
            Json::Null => self.scalar(Scalar::Null, Flat::Scalar(value)),
            Json::Bool(b) => self.scalar(Scalar::Bool(*b), Flat::Scalar(value)),
            Json::Int(i) => self.scalar(Scalar::Int(i.clone()), Flat::Scalar(value)),
            // Every NaN is an object of its own, and the two zeros are the same object.
            Json::Float(f) if f.is_nan() => {
                self.objects.push(Flat::Scalar(value));
                number
            }
            Json::Float(f) => self.scalar(Scalar::Float(if *f == 0.0 { 0 } else { f.to_bits() }), Flat::Scalar(value)),
            Json::Str(s) => self.scalar(Scalar::Str(s.clone()), Flat::Str(s)),
            // The parser of JSON does not return byte strings.
            Json::Bytes(_) => {
                self.objects.push(Flat::Scalar(value));
                number
            }
            Json::Array(items) => {
                self.objects.push(Flat::Array(Vec::new()));
                let references = items.iter().map(|item| self.flatten(item)).collect();
                self.objects[number] = Flat::Array(references);
                number
            }
            Json::Object(items) => {
                self.objects.push(Flat::Array(Vec::new()));
                let mut items: Vec<&'a (String, Json)> = items.iter().collect();
                items.sort_by(|a, b| a.0.cmp(&b.0));
                // All keys are numbered before the values.
                let keys: Vec<usize> =
                    items.iter().map(|item| self.scalar(Scalar::Str(item.0.clone()), Flat::Str(&item.0))).collect();
                let values = items.iter().map(|item| self.flatten(&item.1)).collect();
                self.objects[number] = Flat::Dict(keys, values);
                number
            }
        }
    }
}

fn write_size(out: &mut Vec<u8>, token: u8, size: usize) {
    if size < 15 {
        out.push(token | size as u8);
    } else if size < 1 << 8 {
        out.extend_from_slice(&[token | 0x0F, 0x10, size as u8]);
    } else if size < 1 << 16 {
        out.extend_from_slice(&[token | 0x0F, 0x11]);
        out.extend_from_slice(&(size as u16).to_be_bytes());
    } else if (size as u64) < 1 << 32 {
        out.extend_from_slice(&[token | 0x0F, 0x12]);
        out.extend_from_slice(&(size as u32).to_be_bytes());
    } else {
        out.extend_from_slice(&[token | 0x0F, 0x13]);
        out.extend_from_slice(&(size as u64).to_be_bytes());
    }
}

fn count_to_size(count: usize) -> usize {
    match count as u64 {
        0..=0xFF => 1,
        0x100..=0xFFFF => 2,
        0x10000..=0xFFFF_FFFF => 4,
        _ => 8,
    }
}

fn write_number(out: &mut Vec<u8>, value: usize, size: usize) {
    out.extend_from_slice(&(value as u64).to_be_bytes()[8 - size..]);
}

fn write_string(out: &mut Vec<u8>, text: &str, surrogates: bool) -> Result<()> {
    if text.is_ascii() {
        write_size(out, 0x50, text.len());
        out.extend_from_slice(text.as_bytes());
        return Ok(());
    }
    if surrogates && json::has_lone_surrogate(text) {
        return Err(Error::Value("'utf-16-be' codec can't encode character: surrogates not allowed".into()));
    }
    let units: Vec<u16> = text.encode_utf16().collect();
    write_size(out, 0x60, units.len());
    for unit in units {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    Ok(())
}

fn write_scalar(out: &mut Vec<u8>, value: &Json, surrogates: bool) -> Result<()> {
    match value {
        Json::Null => out.push(0x00),
        Json::Bool(false) => out.push(0x08),
        Json::Bool(true) => out.push(0x09),
        Json::Int(value) => {
            let overflow = || Error::Overflow(value.to_string());
            if value.is_negative() {
                out.push(0x13);
                out.extend_from_slice(&value.to_i64().ok_or_else(overflow)?.to_be_bytes());
            } else {
                let number = value.to_u64().ok_or_else(overflow)?;
                if number < 1 << 8 {
                    out.extend_from_slice(&[0x10, number as u8]);
                } else if number < 1 << 16 {
                    out.push(0x11);
                    out.extend_from_slice(&(number as u16).to_be_bytes());
                } else if number < 1 << 32 {
                    out.push(0x12);
                    out.extend_from_slice(&(number as u32).to_be_bytes());
                } else if number < 1 << 63 {
                    out.push(0x13);
                    out.extend_from_slice(&number.to_be_bytes());
                } else {
                    out.push(0x14);
                    out.extend_from_slice(&(number as u128).to_be_bytes());
                }
            }
        }
        Json::Float(value) => {
            out.push(0x23);
            out.extend_from_slice(&value.to_bits().to_be_bytes());
        }
        Json::Str(text) => write_string(out, text, surrogates)?,
        Json::Bytes(data) => {
            write_size(out, 0x40, data.len());
            out.extend_from_slice(data);
        }
        Json::Array(_) | Json::Object(_) => {}
    }
    Ok(())
}

/// `plistlib.dumps(value, fmt=FMT_BINARY)`; `surrogates` tells whether the characters that stand
/// for lone surrogates are lone surrogates, which cannot be written.
fn write_binary(value: &Json, surrogates: bool) -> Result<Vec<u8>> {
    let mut writer = BinaryWriter::default();
    let top = writer.flatten(value);
    let count = writer.objects.len();
    let ref_size = count_to_size(count);
    let mut out = b"bplist00".to_vec();
    let mut offsets = Vec::with_capacity(count);
    for object in &writer.objects {
        offsets.push(out.len());
        match object {
            Flat::Scalar(value) => write_scalar(&mut out, value, surrogates)?,
            Flat::Str(text) => write_string(&mut out, text, surrogates)?,
            Flat::Array(references) => {
                write_size(&mut out, 0xA0, references.len());
                references.iter().for_each(|r| write_number(&mut out, *r, ref_size));
            }
            Flat::Dict(keys, values) => {
                write_size(&mut out, 0xD0, keys.len());
                keys.iter().chain(values).for_each(|r| write_number(&mut out, *r, ref_size));
            }
        }
    }
    let table = out.len();
    let offset_size = count_to_size(table);
    offsets.iter().for_each(|offset| write_number(&mut out, *offset, offset_size));
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, offset_size as u8, ref_size as u8]);
    for number in [count, top, table] {
        out.extend_from_slice(&(number as u64).to_be_bytes());
    }
    Ok(out)
}

/// `_is_fmt_xml`: whether the data starts like an XML property list, in UTF-8 or UTF-16.
fn is_xml(header: &[u8]) -> bool {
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

impl Unit for Plist {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        encoder::setup(args)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::id::is_likely_plist(data))
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let result = json::on_deep_stack(|| {
            let header = &data[..data.len().min(32)];
            let value = if is_xml(header) {
                read_xml(data)?
            } else if header.starts_with(b"bplist00") {
                read_binary(data)?
            } else {
                return Err(invalid());
            };
            // Text of a property list cannot hold a lone surrogate.
            Ok(restore(encoder::to_json(args, protect_json(value))?))
        })?;
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let value = json::loads(&data.data)?;
        let surrogates = spells_surrogates(&data.data);
        out.emit(json::on_deep_stack(|| write_binary(&value, surrogates))?);
        Ok(())
    }
}
