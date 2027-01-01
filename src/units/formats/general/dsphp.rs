//! `dsphp`: converts data in the format of PHP's `serialize` to JSON and back.

use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::{FromPrimitive, One, Zero};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::json::{self, Json};
use crate::unit::{Out, Unit};

/// Deserialize PHP serialized data and re-serialize as JSON.
#[derive(Default)]
pub struct DsPhp;

/// The nesting of arrays at which the reference implementation fails with a `RecursionError`.
/// It measures the depth of the Python stack, which is three frames per array.
const MAX_DEPTH: usize = 320;

#[derive(Clone, Debug)]
enum Val {
    Null,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    Array(Rc<Vec<(Val, Val)>>),
    Object(Rc<Vec<(Val, Val)>>),
    /// A reference to an array or object that is still being read: it contains itself.
    Cyclic,
}

impl Val {
    fn integer(&self) -> Option<BigInt> {
        match self {
            Val::Bool(b) => Some(if *b { BigInt::one() } else { BigInt::zero() }),
            Val::Int(i) => Some(i.clone()),
            Val::Float(f) if f.is_finite() && f.fract() == 0.0 => BigInt::from_f64(*f),
            _ => None,
        }
    }

    /// Whether two values are the same key of a Python dictionary.
    fn same_key(&self, other: &Val) -> bool {
        match (self, other) {
            (Val::Null, Val::Null) => true,
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::Float(a), Val::Float(b)) => a == b,
            _ => match (self.integer(), other.integer()) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            },
        }
    }
}

/// `bytes.decode('utf-8', 'surrogateescape')`: a byte that is not part of valid UTF-8 becomes
/// the surrogate U+DC00 + byte, which `crate::json` keeps as a private use character.
fn decode_surrogateescape(mut data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    loop {
        match std::str::from_utf8(data) {
            Ok(text) => {
                out.push_str(text);
                return out;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                out.push_str(std::str::from_utf8(&data[..valid]).unwrap_or_default());
                let byte = data[valid];
                out.push(char::from_u32(0x10F800 + 0x400 + byte as u32).unwrap_or('\u{FFFD}'));
                data = &data[valid + 1..];
            }
        }
    }
}

/// `str.encode('utf-8', 'surrogateescape')`.
fn encode_surrogateescape(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if json::is_lone_surrogate(c) {
            let code = c as u32 - 0x10F800;
            if !(0x480..0x500).contains(&code) {
                return Err(Error::Value("'utf-8' codec can't encode character: surrogates not allowed".into()));
            }
            out.push((code - 0x400) as u8);
        } else {
            let mut buffer = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
        }
    }
    Ok(out)
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

fn strip(data: &[u8]) -> &[u8] {
    let start = data.iter().position(|b| !is_space(*b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !is_space(*b)).map_or(start, |k| k + 1);
    &data[start..end]
}

/// Removes the underscores that Python allows between two digits; `None` for any other one.
fn without_underscores(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for (k, byte) in text.iter().enumerate() {
        if *byte == b'_' {
            let before = k > 0 && text[k - 1].is_ascii_digit();
            let after = text.get(k + 1).is_some_and(|b| b.is_ascii_digit());
            if !(before && after) {
                return None;
            }
        } else {
            out.push(*byte);
        }
    }
    Some(out)
}

/// `int(data)` for a byte string.
fn py_int(data: &[u8]) -> Result<BigInt> {
    let bad = || Error::Value(format!("invalid literal for int() with base 10: {}", crate::value::bytes_repr(data)));
    let text = strip(data);
    let (negative, digits) = match text.first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let digits = without_underscores(digits).ok_or_else(bad)?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    if digits.len() > 4300 {
        return Err(Error::Value("Exceeds the limit (4300 digits) for integer string conversion".into()));
    }
    let value = BigInt::parse_bytes(&digits, 10).ok_or_else(bad)?;
    Ok(if negative { -value } else { value })
}

/// `float(data)` for a byte string.
fn py_float(data: &[u8]) -> Result<f64> {
    let bad = || Error::Value(format!("could not convert string to float: {}", crate::value::bytes_repr(data)));
    let text = strip(data);
    let text = without_underscores(text).ok_or_else(bad)?;
    let body = match text.first() {
        Some(b'-') | Some(b'+') => &text[1..],
        _ => &text[..],
    };
    let lower = body.to_ascii_lowercase();
    let special = matches!(&lower[..], b"inf" | b"infinity" | b"nan");
    if !special {
        // digits [. digits] [e [sign] digits], with at least one digit in the mantissa
        let mut k = 0;
        let mut mantissa = 0;
        while k < body.len() && body[k].is_ascii_digit() {
            k += 1;
            mantissa += 1;
        }
        if k < body.len() && body[k] == b'.' {
            k += 1;
            while k < body.len() && body[k].is_ascii_digit() {
                k += 1;
                mantissa += 1;
            }
        }
        if mantissa == 0 {
            return Err(bad());
        }
        if k < body.len() && (body[k] == b'e' || body[k] == b'E') {
            k += 1;
            if k < body.len() && (body[k] == b'+' || body[k] == b'-') {
                k += 1;
            }
            let start = k;
            while k < body.len() && body[k].is_ascii_digit() {
                k += 1;
            }
            if k == start {
                return Err(bad());
            }
        }
        if k != body.len() {
            return Err(bad());
        }
    }
    std::str::from_utf8(&text).ok().and_then(|t| t.parse::<f64>().ok()).ok_or_else(bad)
}

/// Reads PHP serialized data. Like PHP, it numbers every value that it reads, except for array
/// keys and references, so that the references `r` and `R` can name earlier values; an array
/// or object is numbered before its elements.
struct PhpReader<'a> {
    data: &'a [u8],
    pos: usize,
    values: Vec<Val>,
}

impl PhpReader<'_> {
    fn read(&mut self, size: usize) -> &[u8] {
        let end = self.pos.saturating_add(size).min(self.data.len());
        let result = &self.data[self.pos..end];
        self.pos = end;
        result
    }

    fn expect(&mut self, expected: &[u8]) -> Result<()> {
        let got = self.read(expected.len());
        if got != expected {
            return Err(Error::Value(format!(
                "expected {}, got {}",
                crate::value::bytes_repr(expected),
                crate::value::bytes_repr(got)
            )));
        }
        Ok(())
    }

    fn read_until(&mut self, delimiter: u8) -> Result<&[u8]> {
        let rest = &self.data[self.pos..];
        match rest.iter().position(|b| *b == delimiter) {
            Some(k) => {
                self.pos += k + 1;
                Ok(&rest[..k])
            }
            None => {
                self.pos = self.data.len();
                Err(Error::Value("unexpected end of stream".into()))
            }
        }
    }

    fn length(&mut self, delimiter: u8) -> Result<usize> {
        let value = py_int(self.read_until(delimiter)?)?;
        if value < BigInt::zero() {
            // `read` with a negative size reads everything that is left.
            return Ok(usize::MAX);
        }
        Ok(usize::try_from(value).unwrap_or(usize::MAX))
    }

    fn load_array(&mut self, depth: usize) -> Result<Vec<(Val, Val)>> {
        let count = py_int(self.read_until(b':')?)?;
        self.expect(b"{")?;
        let mut result: Vec<(Val, Val)> = Vec::new();
        let mut k = BigInt::zero();
        while k < count {
            k += 1;
            let key = self.unserialize(true, depth + 1)?;
            if matches!(key, Val::Array(_) | Val::Cyclic) {
                // An array cannot be the key of a dictionary. A reference to an object as a key
                // gives a key that the reference implementation spells with a memory address,
                // see bugs/formats1.md; this is an error here.
                return Err(Error::Type("unhashable type: 'dict'".into()));
            }
            let value = self.unserialize(false, depth + 1)?;
            match result.iter_mut().find(|(k, _)| k.same_key(&key)) {
                Some(entry) => entry.1 = value,
                None => result.push((key, value)),
            }
        }
        self.expect(b"}")?;
        Ok(result)
    }

    fn unserialize(&mut self, key: bool, depth: usize) -> Result<Val> {
        if depth > MAX_DEPTH {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        let opcode = self.read(1).first().copied();
        if let Some(opcode @ (b'r' | b'R')) = opcode {
            self.expect(b":")?;
            let index = py_int(self.read_until(b';')?)?;
            let index = usize::try_from(index).ok().filter(|i| *i > 0 && *i <= self.values.len()).ok_or_else(|| {
                Error::Value(format!("reference to a value, but only {} values were read", self.values.len()))
            })?;
            let value = self.values[index - 1].clone();
            if opcode == b'r' && !key {
                self.values.push(value.clone());
            }
            return Ok(value);
        }
        let slot = if key {
            None
        } else {
            self.values.push(Val::Null);
            Some(self.values.len() - 1)
        };
        let value = self.value(opcode.map(|b| b.to_ascii_lowercase()), slot, depth)?;
        if let Some(slot) = slot {
            self.values[slot] = value.clone();
        }
        Ok(value)
    }

    fn value(&mut self, opcode: Option<u8>, slot: Option<usize>, depth: usize) -> Result<Val> {
        match opcode {
            Some(b'n') => {
                self.expect(b";")?;
                Ok(Val::Null)
            }
            // At the end of the data, the empty opcode is found in `b'idb'`.
            Some(b'i') | Some(b'd') | Some(b'b') | None => {
                self.expect(b":")?;
                let value = self.read_until(b';')?;
                match opcode {
                    Some(b'i') => Ok(Val::Int(py_int(value)?)),
                    Some(b'd') => Ok(Val::Float(py_float(value)?)),
                    _ => Ok(Val::Bool(!py_int(value)?.is_zero())),
                }
            }
            Some(b's') => {
                self.expect(b":")?;
                let length = self.length(b':')?;
                self.expect(b"\"")?;
                let value = decode_surrogateescape(self.read(length));
                self.expect(b"\"")?;
                self.expect(b";")?;
                Ok(Val::Str(value))
            }
            Some(b'a') => {
                self.expect(b":")?;
                if let Some(slot) = slot {
                    self.values[slot] = Val::Cyclic;
                }
                Ok(Val::Array(Rc::new(self.load_array(depth)?)))
            }
            Some(b'o') => {
                self.expect(b":")?;
                let length = self.length(b':')?;
                self.expect(b"\"")?;
                let _name = self.read(length);
                self.expect(b"\":")?;
                if let Some(slot) = slot {
                    self.values[slot] = Val::Cyclic;
                }
                Ok(Val::Object(Rc::new(self.load_array(depth)?)))
            }
            Some(other) => {
                Err(Error::Value(format!("unexpected opcode: {}", crate::value::bytes_repr(&[other]))))
            }
        }
    }
}

/// `convert_key`: the string conversion of a key that is not a string.
fn key_text(key: &Val) -> Result<String> {
    Ok(match key {
        Val::Null => "None".into(),
        Val::Bool(true) => "True".into(),
        Val::Bool(false) => "False".into(),
        Val::Int(i) => i.to_string(),
        Val::Float(f) => crate::value::float_repr(*f),
        Val::Str(s) => s.clone(),
        // The reference implementation spells this key with a memory address, see
        // bugs/formats1.md.
        Val::Object(_) => return Err(Error::Type("an object cannot be the key of an array".into())),
        Val::Array(_) | Val::Cyclic => return Err(Error::Type("unhashable type: 'dict'".into())),
    })
}

fn to_json(value: &Val) -> Result<Json> {
    Ok(match value {
        Val::Null => Json::Null,
        Val::Bool(b) => Json::Bool(*b),
        Val::Int(i) => Json::Int(i.clone()),
        Val::Float(f) => Json::Float(*f),
        Val::Str(s) => Json::Str(s.clone()),
        Val::Cyclic => return Err(Error::Value("Circular reference detected".into())),
        Val::Array(items) => {
            let mut object = Vec::with_capacity(items.len());
            for (key, item) in items.iter() {
                object.push((key_text(key)?, to_json(item)?));
            }
            Json::Object(object)
        }
        Val::Object(items) => {
            // `_phpobject._asdict`: the prefix of a private or protected member is removed.
            let mut object: Vec<(String, Json)> = Vec::with_capacity(items.len());
            let mut renamed: Vec<(String, &Val)> = Vec::with_capacity(items.len());
            for (key, item) in items.iter() {
                let Val::Str(key) = key else {
                    return Err(Error::Type("object is not subscriptable".into()));
                };
                let name = match key.chars().next() {
                    Some(first @ (' ' | '\0')) => key.splitn(3, first).last().unwrap_or_default().to_string(),
                    _ => key.clone(),
                };
                match renamed.iter_mut().find(|(k, _)| *k == name) {
                    Some(entry) => entry.1 = item,
                    None => renamed.push((name, item)),
                }
            }
            for (name, item) in renamed {
                object.push((name, to_json(item)?));
            }
            Json::Object(object)
        }
    })
}

fn serialize_str(text: &str, out: &mut Vec<u8>) -> Result<()> {
    let encoded = encode_surrogateescape(text)?;
    out.extend_from_slice(format!("s:{}:\"", encoded.len()).as_bytes());
    out.extend_from_slice(&encoded);
    out.extend_from_slice(b"\";");
    Ok(())
}

/// Serializes a value in the PHP format: `_serialize`.
fn serialize(value: &Json, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Json::Null => out.extend_from_slice(b"N;"),
        Json::Bool(b) => out.extend_from_slice(format!("b:{};", *b as u8).as_bytes()),
        Json::Int(i) => out.extend_from_slice(format!("i:{};", i).as_bytes()),
        Json::Float(f) => out.extend_from_slice(format!("d:{};", crate::value::float_repr(*f)).as_bytes()),
        Json::Str(s) => serialize_str(s, out)?,
        Json::Bytes(b) => {
            out.extend_from_slice(format!("s:{}:\"", b.len()).as_bytes());
            out.extend_from_slice(b);
            out.extend_from_slice(b"\";");
        }
        Json::Object(items) => {
            out.extend_from_slice(format!("a:{}:{{", items.len()).as_bytes());
            for (key, item) in items {
                serialize_str(key, out)?;
                serialize(item, out)?;
            }
            out.push(b'}');
        }
        Json::Array(items) => {
            out.extend_from_slice(format!("a:{}:{{", items.len()).as_bytes());
            for (index, item) in items.iter().enumerate() {
                out.extend_from_slice(format!("i:{};", index).as_bytes());
                serialize(item, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

impl Unit for DsPhp {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let result = json::on_deep_stack(|| -> Result<Vec<u8>> {
            let mut reader = PhpReader { data: &data.data, pos: 0, values: Vec::new() };
            let value = reader.unserialize(false, 0)?;
            drop(reader);
            Ok(json::dumps(&to_json(&value)?, true))
        })?;
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let result = json::on_deep_stack(|| -> Result<Vec<u8>> {
            let value = json::loads(&data.data)?;
            let mut out = Vec::new();
            serialize(&value, &mut out)?;
            Ok(out)
        })?;
        out.emit(result);
        Ok(())
    }
}
