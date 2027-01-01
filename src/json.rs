//! Reading and writing JSON.
//!
//! A port of `refinery.lib.json`. The reference implementation reads JSON with the library
//! jiter and passes everything that jiter refuses to the standard library, so the grammar that
//! is accepted here is the one of Python's `json` module: it includes `NaN`, `Infinity` and
//! `-Infinity`, integers of any size, repeated keys (the last value wins, at the position of
//! the first), and documents in UTF-16 and UTF-32. Writing follows jiter, which differs from
//! the standard library in the spelling of floats only.
//!
//! - [`loads`] parses a document into a [`Json`] value.
//! - [`dumps`] writes a value, pretty-printed with two spaces or minified.
//! - [`Json::Bytes`] holds a byte string on its way into a document; a unit decides how byte
//!   strings are shown by calling [`Json::convert_bytes`] before writing, see
//!   `crate::extract::encoder`.
//! - [`flattened`] yields the rows of the table view that `JSONTableUnit` prints.
//!
//! Objects keep the order of their keys, and a key can occur more than once in an object that
//! a unit builds, as it can in Python when different keys have the same string conversion.

use num_bigint::BigInt;
use num_traits::{Signed, Zero};

use crate::error::{Error, Result};

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    /// A byte string. It has no representation in JSON and is converted before writing.
    Bytes(Vec<u8>),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn int<T: Into<BigInt>>(value: T) -> Json {
        Json::Int(value.into())
    }

    pub fn str(value: impl Into<String>) -> Json {
        Json::Str(value.into())
    }

    /// The name of the Python type that the value has after `loads`.
    pub fn type_name(&self) -> &'static str {
        match self {
            Json::Null => "NoneType",
            Json::Bool(_) => "bool",
            Json::Int(_) => "int",
            Json::Float(_) => "float",
            Json::Str(_) => "str",
            Json::Bytes(_) => "bytes",
            Json::Array(_) => "list",
            Json::Object(_) => "dict",
        }
    }

    /// Python's `str(value)` for a value that is no container; `convert_key` uses the same
    /// conversion for keys that are not strings.
    pub fn py_str(&self) -> String {
        match self {
            Json::Null => "None".into(),
            Json::Bool(true) => "True".into(),
            Json::Bool(false) => "False".into(),
            Json::Int(i) => i.to_string(),
            Json::Float(f) => crate::value::float_repr(*f),
            Json::Str(s) => s.clone(),
            Json::Bytes(b) => crate::value::bytes_repr(b),
            Json::Array(_) | Json::Object(_) => String::from_utf8_lossy(&dumps(self, false)).into_owned(),
        }
    }

    /// Python's truth value.
    pub fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Int(i) => !i.is_zero(),
            Json::Float(f) => *f != 0.0,
            Json::Str(s) => !s.is_empty(),
            Json::Bytes(b) => !b.is_empty(),
            Json::Array(a) => !a.is_empty(),
            Json::Object(o) => !o.is_empty(),
        }
    }

    /// The value of the last entry with the given key, as a Python dictionary would hold it.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(items) => items.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Replaces every byte string in the value by what the converter returns for it.
    pub fn convert_bytes(self, convert: &mut dyn FnMut(Vec<u8>) -> Result<Json>) -> Result<Json> {
        Ok(match self {
            Json::Bytes(b) => convert(b)?,
            Json::Array(items) => {
                Json::Array(items.into_iter().map(|v| v.convert_bytes(convert)).collect::<Result<_>>()?)
            }
            Json::Object(items) => Json::Object(
                items.into_iter().map(|(k, v)| Ok((k, v.convert_bytes(convert)?))).collect::<Result<_>>()?,
            ),
            other => other,
        })
    }
}

/// Runs the given function on a thread with a large stack. Decoding and writing deeply nested
/// data is recursive; Python permits about a thousand levels, which can be more than the stack
/// of the calling thread holds.
pub fn on_deep_stack<T: Send>(body: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(scope, body);
        match handle {
            Ok(handle) => handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            Err(error) => panic!("cannot start a thread: {}", error),
        }
    })
}

/// Adds an entry to a Python dictionary that is kept as a list of pairs: an existing key keeps
/// its place and gets the new value.
pub fn dict_set<K: PartialEq, V>(items: &mut Vec<(K, V)>, key: K, value: V) {
    match items.iter_mut().find(|(k, _)| *k == key) {
        Some(entry) => entry.1 = value,
        None => items.push((key, value)),
    }
}

/// Python strings can hold a surrogate that is not part of a pair, and JSON can spell one as
/// `\ud800`. A Rust string cannot, so such a code point is kept as a private use character at
/// the end of plane 16: the surrogate U+D800 + k is U+10F800 + k.
///
/// This is a known limitation: a document that really contains one of the 2048 characters
/// from U+10F800 to U+10FFFF is treated as if it had the surrogate in its place, so `dumps`
/// writes it as `\udXXX` and units refuse to encode it. A unit that has to keep such
/// characters apart can check the text of the document before it is parsed.
const SURROGATE_BASE: u32 = 0x10F800;

fn lone_surrogate(code: u32) -> char {
    char::from_u32(SURROGATE_BASE + (code & 0x7FF)).unwrap_or('\u{FFFD}')
}

/// Whether the character stands for a surrogate without a partner; such text cannot be encoded.
pub fn is_lone_surrogate(c: char) -> bool {
    (c as u32) >= SURROGATE_BASE
}

/// Whether the text contains a surrogate without a partner.
pub fn has_lone_surrogate(text: &str) -> bool {
    text.chars().any(is_lone_surrogate)
}

fn error(message: &str, position: usize) -> Error {
    Error::Value(format!("{}: char {}", message, position))
}

/// `json.detect_encoding` and the decoding of a document that is not UTF-8.
fn decode(data: &[u8]) -> Result<String> {
    fn units<const N: usize>(data: &[u8]) -> Result<Vec<[u8; N]>> {
        if data.len() % N != 0 {
            return Err(Error::Value("the document is truncated".into()));
        }
        Ok(data.chunks_exact(N).map(|c| <[u8; N]>::try_from(c).unwrap()).collect())
    }
    fn utf16(data: &[u8], big: bool) -> Result<String> {
        let units: Vec<u16> = units::<2>(data)?
            .into_iter()
            .map(|c| if big { u16::from_be_bytes(c) } else { u16::from_le_bytes(c) })
            .collect();
        Ok(char::decode_utf16(units)
            .map(|c| c.unwrap_or_else(|e| lone_surrogate(e.unpaired_surrogate() as u32)))
            .collect())
    }
    fn utf32(data: &[u8], big: bool) -> Result<String> {
        units::<4>(data)?
            .into_iter()
            .map(|c| if big { u32::from_be_bytes(c) } else { u32::from_le_bytes(c) })
            .map(|c| match c {
                0xD800..=0xDFFF => Ok(lone_surrogate(c)),
                c => char::from_u32(c).ok_or_else(|| Error::Value("code point not in range(0x110000)".into())),
            })
            .collect()
    }
    let b = data;
    if b.starts_with(&[0, 0, 0xFE, 0xFF]) {
        return utf32(&b[4..], true);
    }
    if b.starts_with(&[0xFF, 0xFE, 0, 0]) {
        return utf32(&b[4..], false);
    }
    if b.starts_with(&[0xFE, 0xFF]) {
        return utf16(&b[2..], true);
    }
    if b.starts_with(&[0xFF, 0xFE]) {
        return utf16(&b[2..], false);
    }
    let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b);
    if b.len() == data.len() {
        if b.len() >= 4 {
            if b[0] == 0 {
                return if b[1] != 0 { utf16(b, true) } else { utf32(b, true) };
            }
            if b[1] == 0 {
                return if b[2] != 0 || b[3] != 0 { utf16(b, false) } else { utf32(b, false) };
            }
        } else if b.len() == 2 {
            if b[0] == 0 {
                return utf16(b, true);
            }
            if b[1] == 0 {
                return utf16(b, false);
            }
        }
    }
    match std::str::from_utf8(b) {
        Ok(text) => Ok(text.to_string()),
        Err(e) => Err(Error::Value(format!(
            "'utf-8' codec can't decode byte 0x{:02x} in position {}",
            b[e.valid_up_to()],
            e.valid_up_to()
        ))),
    }
}

/// The deepest nesting that is parsed. Python raises a `RecursionError` for deeply nested data
/// at a depth that depends on the caller, usually below a thousand levels; units that need the
/// exact limit check the depth of what they process themselves.
const MAX_DEPTH: usize = 1000;

struct Parser<'a> {
    text: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn skip_whitespace(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.text.get(self.pos) {
            self.pos += 1;
        }
    }

    fn literal(&mut self, word: &str) -> bool {
        if self.text[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json> {
        if depth > MAX_DEPTH {
            return Err(Error::Value("maximum recursion depth exceeded while decoding a JSON document".into()));
        }
        let Some(first) = self.text.get(self.pos).copied() else {
            return Err(error("Expecting value", self.pos));
        };
        match first {
            b'"' => self.string().map(Json::Str),
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'n' if self.literal("null") => Ok(Json::Null),
            b't' if self.literal("true") => Ok(Json::Bool(true)),
            b'f' if self.literal("false") => Ok(Json::Bool(false)),
            b'N' if self.literal("NaN") => Ok(Json::Float(f64::NAN)),
            b'I' if self.literal("Infinity") => Ok(Json::Float(f64::INFINITY)),
            b'-' if self.literal("-Infinity") => Ok(Json::Float(f64::NEG_INFINITY)),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(error("Expecting value", self.pos)),
        }
    }

    fn number(&mut self) -> Result<Json> {
        let start = self.pos;
        let mut pos = self.pos;
        let digit = |pos: usize| self.text.get(pos).is_some_and(u8::is_ascii_digit);
        if self.text[pos] == b'-' {
            pos += 1;
        }
        match self.text.get(pos) {
            Some(b'0') => pos += 1,
            Some(b'1'..=b'9') => {
                while digit(pos) {
                    pos += 1;
                }
            }
            _ => return Err(error("Expecting value", start)),
        }
        let mut float = false;
        if self.text.get(pos) == Some(&b'.') && digit(pos + 1) {
            float = true;
            pos += 1;
            while digit(pos) {
                pos += 1;
            }
        }
        if let Some(b'e' | b'E') = self.text.get(pos) {
            let mut end = pos + 1;
            if let Some(b'+' | b'-') = self.text.get(end) {
                end += 1;
            }
            if digit(end) {
                float = true;
                while digit(end) {
                    end += 1;
                }
                pos = end;
            }
        }
        self.pos = pos;
        let text = std::str::from_utf8(&self.text[start..pos]).unwrap_or("0");
        if float {
            return text.parse::<f64>().map(Json::Float).map_err(|_| error("Expecting value", start));
        }
        if text.len() > 4300 {
            return Err(Error::Value(
                "Exceeds the limit (4300 digits) for integer string conversion".into(),
            ));
        }
        text.parse::<BigInt>().map(Json::Int).map_err(|_| error("Expecting value", start))
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let digits = self.text.get(at..at + 4)?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    }

    fn string(&mut self) -> Result<String> {
        let begin = self.pos;
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(c) = self.text.get(self.pos).copied() else {
                return Err(error("Unterminated string starting at", begin));
            };
            match c {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                0..=0x1F => return Err(error("Invalid control character at", self.pos)),
                b'\\' => {
                    let Some(escape) = self.text.get(self.pos + 1).copied() else {
                        return Err(error("Unterminated string starting at", begin));
                    };
                    self.pos += 2;
                    let c = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{C}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let Some(mut code) = self.hex4(self.pos) else {
                                return Err(error("Invalid \\uXXXX escape", self.pos - 1));
                            };
                            self.pos += 4;
                            if (0xD800..0xDC00).contains(&code) && self.text[self.pos..].starts_with(b"\\u") {
                                if let Some(low) = self.hex4(self.pos + 2) {
                                    if (0xDC00..0xE000).contains(&low) {
                                        code = 0x10000 + ((code - 0xD800) << 10 | (low - 0xDC00));
                                        self.pos += 6;
                                    }
                                }
                            }
                            char::from_u32(code).unwrap_or_else(|| lone_surrogate(code))
                        }
                        _ => return Err(error("Invalid \\escape", self.pos - 2)),
                    };
                    let mut buffer = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
                }
                _ => {
                    out.push(c);
                    self.pos += 1;
                }
            }
        }
        // The input is valid UTF-8 and was only cut at ASCII characters.
        String::from_utf8(out).map_err(|_| error("Invalid string", begin))
    }

    fn array(&mut self, depth: usize) -> Result<Json> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.text.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_whitespace();
            match self.text.get(self.pos) {
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                Some(b',') => {
                    let comma = self.pos;
                    self.pos += 1;
                    self.skip_whitespace();
                    if self.text.get(self.pos) == Some(&b']') {
                        return Err(error("Illegal trailing comma before end of array", comma));
                    }
                }
                _ => return Err(error("Expecting ',' delimiter", self.pos)),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json> {
        self.pos += 1;
        let mut items: Vec<(String, Json)> = Vec::new();
        let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        self.skip_whitespace();
        if self.text.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(Json::Object(items));
        }
        loop {
            if self.text.get(self.pos) != Some(&b'"') {
                return Err(error("Expecting property name enclosed in double quotes", self.pos));
            }
            let key = self.string()?;
            self.skip_whitespace();
            if self.text.get(self.pos) != Some(&b':') {
                return Err(error("Expecting ':' delimiter", self.pos));
            }
            self.pos += 1;
            self.skip_whitespace();
            let value = self.value(depth + 1)?;
            match index.get(&key) {
                Some(at) => items[*at].1 = value,
                None => {
                    index.insert(key.clone(), items.len());
                    items.push((key, value));
                }
            }
            self.skip_whitespace();
            match self.text.get(self.pos) {
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(items));
                }
                Some(b',') => {
                    let comma = self.pos;
                    self.pos += 1;
                    self.skip_whitespace();
                    if self.text.get(self.pos) == Some(&b'}') {
                        return Err(error("Illegal trailing comma before end of object", comma));
                    }
                }
                _ => return Err(error("Expecting ',' delimiter", self.pos)),
            }
        }
    }
}

/// Reads a JSON document: `refinery.lib.json.loads`.
pub fn loads(data: &[u8]) -> Result<Json> {
    let text = decode(data)?;
    let mut parser = Parser { text: text.as_bytes(), pos: 0 };
    parser.skip_whitespace();
    let value = parser.value(0)?;
    parser.skip_whitespace();
    if parser.pos != parser.text.len() {
        return Err(error("Extra data", parser.pos));
    }
    Ok(value)
}

/// The shortest decimal digits that identify a positive float, and its decimal exponent. When
/// the float is exactly halfway between two candidates, the one with the even last digit is
/// used, as the algorithms of jiter and Python do; the formatting of Rust rounds up there.
fn shortest_digits(value: f64) -> (String, i32) {
    let split = |text: &str| -> (String, i32) {
        let (mantissa, exponent) = text.split_once('e').unwrap_or((text, "0"));
        (mantissa.chars().filter(char::is_ascii_digit).collect(), exponent.parse().unwrap_or(0))
    };
    let (digits, exponent) = split(&format!("{:e}", value));
    let n = digits.len();
    // One more digit of the exact value: only a five can be a tie.
    let (longer, longer_exponent) = split(&format!("{:.*e}", n, value));
    if longer_exponent != exponent || longer.as_bytes().get(n) != Some(&b'5') {
        return (digits, exponent);
    }
    let (exact, _) = split(&format!("{:.*e}", 800, value));
    let tie = exact.as_bytes()[n] == b'5' && exact.as_bytes()[n + 1..].iter().all(|d| *d == b'0');
    let truncated = &exact[..n];
    let even = truncated.as_bytes()[n - 1] % 2 == 0;
    if tie && even && truncated != digits {
        let candidate = format!("{}e{}", truncated, exponent - (n as i32 - 1));
        if candidate.parse::<f64>() == Ok(value) {
            return (truncated.trim_end_matches('0').to_string(), exponent);
        }
    }
    (digits, exponent)
}

/// The spelling of a float in the JSON that jiter writes: the shortest digits that identify the
/// number, as a decimal when the exponent is between -5 and 15 and in scientific notation
/// otherwise.
pub fn float_to_json(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value < 0.0 { "-Infinity".into() } else { "Infinity".into() };
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let (digits, exponent) = shortest_digits(value.abs());
    let mut out = String::new();
    if value < 0.0 {
        out.push('-');
    }
    if (0..16).contains(&exponent) {
        let point = exponent as usize + 1;
        if digits.len() <= point {
            out.push_str(&digits);
            out.extend(std::iter::repeat('0').take(point - digits.len()));
            out.push_str(".0");
        } else {
            out.push_str(&digits[..point]);
            out.push('.');
            out.push_str(&digits[point..]);
        }
    } else if (-5..0).contains(&exponent) {
        out.push_str("0.");
        out.extend(std::iter::repeat('0').take((-exponent - 1) as usize));
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exponent < 0 { '-' } else { '+' });
        out.push_str(&exponent.abs().to_string());
    }
    out
}

fn write_string(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    if has_lone_surrogate(text) {
        // What the codec error handler `backslashreplace` makes of a lone surrogate.
        let mut buffer = [0u8; 4];
        for c in text.chars() {
            if is_lone_surrogate(c) {
                out.extend_from_slice(format!("\\ud{:03x}", 0x800 + (c as u32 - SURROGATE_BASE)).as_bytes());
            } else {
                write_bytes(out, c.encode_utf8(&mut buffer).as_bytes());
            }
        }
    } else {
        write_bytes(out, text.as_bytes());
    }
    out.push(b'"');
}

fn write_bytes(out: &mut Vec<u8>, text: &[u8]) {
    for b in text.iter().copied() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1F => out.extend_from_slice(format!("\\u{:04x}", b).as_bytes()),
            _ => out.push(b),
        }
    }
}

fn newline(out: &mut Vec<u8>, level: usize) {
    out.push(b'\n');
    out.extend(std::iter::repeat(b' ').take(2 * level));
}

/// The bound from which an integer is written as a hexadecimal string.
fn is_long(value: &BigInt) -> bool {
    value.abs() >= (BigInt::from(1) << 64)
}

/// Whether any string in the value contains a lone surrogate. The library jiter refuses such a
/// value, and the reference implementation then writes with the standard library.
fn needs_standard_library(value: &Json) -> bool {
    match value {
        Json::Str(s) => has_lone_surrogate(s),
        Json::Array(items) => items.iter().any(needs_standard_library),
        Json::Object(items) => items.iter().any(|(k, v)| has_lone_surrogate(k) || needs_standard_library(v)),
        _ => false,
    }
}

/// The spelling of a float in the JSON that the standard library of Python writes.
fn float_to_json_builtin(value: f64) -> String {
    if value.is_nan() {
        "NaN".into()
    } else if value.is_infinite() {
        (if value < 0.0 { "-Infinity" } else { "Infinity" }).into()
    } else {
        crate::value::float_repr(value)
    }
}

#[derive(Clone, Copy)]
struct Style {
    pretty: bool,
    builtin: bool,
}

fn write(out: &mut Vec<u8>, value: &Json, style: Style, level: usize) {
    let pretty = style.pretty;
    match value {
        Json::Null => out.extend_from_slice(b"null"),
        Json::Bool(true) => out.extend_from_slice(b"true"),
        Json::Bool(false) => out.extend_from_slice(b"false"),
        Json::Int(i) if is_long(i) => {
            let sign = if i.is_negative() { "-" } else { "" };
            write_string(out, &format!("{}0x{:x}", sign, i.abs()));
        }
        Json::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Json::Float(f) if style.builtin => out.extend_from_slice(float_to_json_builtin(*f).as_bytes()),
        Json::Float(f) => out.extend_from_slice(float_to_json(*f).as_bytes()),
        Json::Str(s) => write_string(out, s),
        Json::Bytes(b) => write_string(out, &b.iter().map(|b| *b as char).collect::<String>()),
        Json::Array(items) => {
            out.push(b'[');
            for (k, item) in items.iter().enumerate() {
                if k > 0 {
                    out.push(b',');
                }
                if pretty {
                    newline(out, level + 1);
                }
                write(out, item, style, level + 1);
            }
            if pretty && !items.is_empty() {
                newline(out, level);
            }
            out.push(b']');
        }
        Json::Object(items) => {
            out.push(b'{');
            for (k, (key, item)) in items.iter().enumerate() {
                if k > 0 {
                    out.push(b',');
                }
                if pretty {
                    newline(out, level + 1);
                }
                write_string(out, key);
                out.push(b':');
                if pretty {
                    out.push(b' ');
                }
                write(out, item, style, level + 1);
            }
            if pretty && !items.is_empty() {
                newline(out, level);
            }
            out.push(b'}');
        }
    }
}

/// Writes the value as UTF-8 encoded JSON: `refinery.lib.json.dumps`. Integers of more than 64
/// bits are written as hexadecimal strings. A byte string that was not converted is written as
/// the string with the same code points.
pub fn dumps(value: &Json, pretty: bool) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, value, Style { pretty, builtin: needs_standard_library(value) }, 0);
    out
}

/// The rows of a flattened view of a JSON value: `refinery.lib.json.flattened`.
pub fn flattened<'a>(data: &'a Json, prefix: &str, separator: &str) -> Vec<(String, &'a Json)> {
    let mut rows = Vec::new();
    flatten(data, prefix.to_string(), separator, &mut rows);
    rows
}

fn flatten<'a>(cursor: &'a Json, prefix: String, separator: &str, rows: &mut Vec<(String, &'a Json)>) {
    match cursor {
        Json::Object(items) => {
            for (key, value) in items {
                let path = if prefix.is_empty() { key.clone() } else { format!("{}{}{}", prefix, separator, key) };
                flatten(value, path, separator, rows);
            }
        }
        Json::Array(items) => {
            let width = format!("{:X}", items.len().saturating_sub(1)).len();
            for (key, value) in items.iter().enumerate() {
                flatten(value, format!("{}[0x{:0width$X}]", prefix, key, width = width), separator, rows);
            }
        }
        other => rows.push((prefix, other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_keys_keep_their_first_place() {
        let value = loads(br#"{"a":1,"b":2,"a":3}"#).unwrap();
        assert_eq!(dumps(&value, false), br#"{"a":3,"b":2}"#);
    }
}
