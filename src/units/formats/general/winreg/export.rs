//! Reading registry exports (`.reg` files): `_statements`, `_quoted_name` and
//! `_read_registry_export` of `refinery.units.formats.winreg`, and the decoders of the value data.

use std::collections::HashMap;

use num_bigint::BigInt;
use num_traits::{Signed, Zero};

use crate::error::{Error, Result};

/// `str.isspace` for one character.
pub fn py_isspace(c: char) -> bool {
    matches!(
        c,
        '\t'..='\r'
            | '\u{1c}'..='\u{20}'
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

fn strip(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

/// `_statements`: joins lines that end in a backslash with the next one and leaves out comments.
pub fn statements<'s>(lines: impl Iterator<Item = &'s str>) -> Vec<String> {
    let mut result = Vec::new();
    let mut pending = String::new();
    for line in lines {
        let line = strip(line);
        if pending.is_empty() && line.starts_with(';') {
            continue;
        }
        if let Some(head) = line.strip_suffix('\\') {
            pending.push_str(head);
            continue;
        }
        result.push(format!("{}{}", pending, line));
        pending.clear();
    }
    if !pending.is_empty() {
        result.push(pending);
    }
    result
}

/// `_quoted_name`: the quoted value name at the start of the line and the rest after it.
fn quoted_name(line: &[char]) -> Option<(String, &[char])> {
    let mut name = String::new();
    let mut k = 1;
    while k < line.len() {
        let c = line[k];
        if c == '\\' && matches!(line.get(k + 1), Some('\\' | '"')) {
            name.push(line[k + 1]);
            k += 2;
            continue;
        }
        if c == '"' {
            return Some((name, &line[k + 1..]));
        }
        name.push(c);
        k += 1;
    }
    None
}

pub struct ExportedValue {
    pub name: String,
    pub data: String,
}

pub struct ExportedKey {
    pub name: String,
    pub values: Vec<Option<ExportedValue>>,
    index: HashMap<String, usize>,
}

impl ExportedKey {
    pub fn values(&self) -> impl Iterator<Item = &ExportedValue> {
        self.values.iter().flatten()
    }
}

/// A Python dictionary with string keys that keeps the order of insertion.
struct Ordered<T> {
    items: Vec<Option<(String, T)>>,
    index: HashMap<String, usize>,
}

impl<T> Ordered<T> {
    fn new() -> Self {
        Ordered {
            items: Vec::new(),
            index: HashMap::new(),
        }
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut T> {
        let k = *self.index.get(key)?;
        self.items[k].as_mut().map(|(_, v)| v)
    }

    fn insert(&mut self, key: String, value: T) -> &mut T {
        let k = self.items.len();
        self.items.push(Some((key.clone(), value)));
        self.index.insert(key, k);
        &mut self.items[k].as_mut().unwrap().1
    }

    fn remove(&mut self, key: &str) {
        if let Some(k) = self.index.remove(key) {
            self.items[k] = None;
        }
    }

    fn keys(&self) -> Vec<String> {
        self.items
            .iter()
            .flatten()
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn into_values(self) -> Vec<T> {
        self.items.into_iter().flatten().map(|(_, v)| v).collect()
    }
}

fn set_value(key: &mut ExportedKey, name: String, data: String) {
    let upper = name.to_uppercase();
    if data == "-" {
        if let Some(k) = key.index.remove(&upper) {
            key.values[k] = None;
        }
    } else if let Some(&k) = key.index.get(&upper) {
        if let Some(value) = key.values[k].as_mut() {
            value.data = data;
        }
    } else {
        key.index.insert(upper, key.values.len());
        key.values.push(Some(ExportedValue { name, data }));
    }
}

/// `_read_registry_export`: the keys and values that importing the export leaves behind.
pub fn read_registry_export<'s>(lines: impl Iterator<Item = &'s str>) -> Vec<ExportedKey> {
    let mut keys: Ordered<ExportedKey> = Ordered::new();
    let mut current: Option<String> = None;
    for line in statements(lines) {
        if let Some(body) = line.strip_prefix('[') {
            let Some(end) = body.rfind(']') else {
                current = None;
                continue;
            };
            let name = &body[..end];
            if let Some(deleted) = name.strip_prefix('-') {
                let deleted = deleted.to_uppercase();
                let prefix = format!("{}\\", deleted);
                for upper in keys.keys() {
                    if upper == deleted || upper.starts_with(&prefix) {
                        keys.remove(&upper);
                    }
                }
                current = None;
                continue;
            }
            let upper = name.to_uppercase();
            if keys.get_mut(&upper).is_none() {
                keys.insert(
                    upper.clone(),
                    ExportedKey {
                        name: name.to_string(),
                        values: Vec::new(),
                        index: HashMap::new(),
                    },
                );
            }
            current = Some(upper);
            continue;
        }
        let Some(upper) = &current else { continue };
        let chars: Vec<char> = line.chars().collect();
        let (name, rest): (String, &[char]) = if line.starts_with('@') {
            (String::new(), &chars[1..])
        } else if line.starts_with('"') {
            match quoted_name(&chars) {
                Some(quoted) => quoted,
                None => continue,
            }
        } else {
            continue;
        };
        let rest: String = rest.iter().collect();
        let rest = rest.trim_start_matches(py_isspace);
        let Some((assignment, data)) = rest.split_once('=') else {
            continue;
        };
        if !assignment.is_empty() {
            continue;
        }
        let data = strip(data).to_string();
        if let Some(key) = keys.get_mut(upper) {
            set_value(key, name, data);
        }
    }
    keys.into_values()
}

// -------------------------------------------------------------------------------------------------
// decoders

/// The registry types whose exported data the unit cannot decode: `_Missing`.
pub enum Decoded {
    Missing(&'static str),
    Values(Vec<Vec<u8>>),
}

/// `REG_BINARY`: `bytes.fromhex` of the hexadecimal digits in the data.
fn reg_binary(data: &str) -> Result<Vec<u8>> {
    let digits: Vec<u8> = data.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    if !digits.len().is_multiple_of(2) {
        return Err(Error::Value(format!(
            "non-hexadecimal number found in fromhex() arg at position {}",
            digits.len()
        )));
    }
    Ok(digits
        .chunks_exact(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).unwrap() as u8;
            let lo = (p[1] as char).to_digit(16).unwrap() as u8;
            hi << 4 | lo
        })
        .collect())
}

fn utf16le(data: &[u8]) -> Result<String> {
    super::regf::decode_utf16le(data)
        .ok_or_else(|| Error::Value("'utf-16-le' codec can't decode the exported data".into()))
}

/// `F'0x{value:X}'` of a Python integer.
fn hex_literal(value: &BigInt) -> String {
    let digits = value.abs().to_str_radix(16).to_uppercase();
    if value.is_negative() {
        format!("0x-{}", digits)
    } else {
        format!("0x{}", digits)
    }
}

/// The first code points of the runs of ten decimal digits outside of ASCII (Unicode 15.1, as in
/// Python 3.13), which `int` accepts like the ASCII digits.
const DECIMAL_ZEROS: [u32; 67] = [
    0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xde6,
    0xe50, 0xed0, 0xf20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90, 0x1b50,
    0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10,
    0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0, 0x11650,
    0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16a60, 0x16ac0,
    0x16b50, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e950,
    0x1fbf0,
];

/// The value of a digit of a hexadecimal literal for `int`.
fn hex_digit(c: char) -> Option<u32> {
    if c.is_ascii() {
        return c.to_digit(16);
    }
    let code = c as u32;
    DECIMAL_ZEROS
        .iter()
        .find(|zero| (**zero..**zero + 10).contains(&code))
        .map(|zero| code - zero)
}

/// Python's `int(text, 16)`.
fn int16(text: &str) -> Result<BigInt> {
    let invalid = || {
        Error::Value(format!(
            "invalid literal for int() with base 16: '{}'",
            text
        ))
    };
    let trimmed = strip(text);
    let (negative, mut digits) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    // Python converts decimal digits to ASCII before it looks at the prefix.
    let mut head = digits.chars();
    if let (Some(zero), Some('x' | 'X')) = (head.next(), head.next()) {
        if hex_digit(zero) == Some(0) {
            digits = head.as_str();
            digits = digits.strip_prefix('_').unwrap_or(digits);
        }
    }
    if digits.is_empty() {
        return Err(invalid());
    }
    let mut value = BigInt::zero();
    let mut underscore = true;
    for c in digits.chars() {
        if c == '_' {
            if underscore {
                return Err(invalid());
            }
            underscore = true;
            continue;
        }
        underscore = false;
        let digit = hex_digit(c).ok_or_else(invalid)?;
        value = value * 16u32 + digit;
    }
    if underscore {
        return Err(invalid());
    }
    Ok(if negative { -value } else { value })
}

/// `esc(quoted=True)` applied to the UTF-8 encoding of a string: a copy of the decoding branch of
/// `src/units/encoding/esc.rs` for these options, which has no public function.
fn esc_quoted(data: &[u8]) -> Result<Vec<u8>> {
    fn hex(b: u8) -> Option<u8> {
        (b as char).to_digit(16).map(|v| v as u8)
    }
    fn is_octal(b: u8) -> bool {
        (b'0'..=b'7').contains(&b)
    }
    let mut data = data;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let rawstring = matches!(data[0], b'r' | b'R') && matches!(data.get(1), Some(b'"' | b'\''));
    let skip = rawstring as usize;
    let head = &data[skip..data.len().min(skip + 3)];
    let quote = if head == b"\"\"\"" || head == b"'''" {
        head
    } else {
        &head[..head.len().min(1)]
    };
    let is_quoted = matches!(quote.first(), Some(b'"' | b'\''))
        && data.len() >= skip + 2 * quote.len()
        && data.ends_with(quote);
    if !is_quoted {
        return Err(Error::Value("string is not correctly quoted".into()));
    }
    let strip = &data[skip + quote.len()..data.len() - quote.len()];
    if rawstring {
        return Ok(strip.to_vec());
    }
    let bare = (0..strip.len())
        .any(|k| strip[k..].starts_with(quote) && (k == 0 || strip[k - 1] != b'\\'));
    if !bare {
        data = strip;
    }
    let mut result = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        let c = data[k];
        let Some(&e) = data.get(k + 1).filter(|e| c == b'\\' && **e != b'\n') else {
            result.push(c);
            k += 1;
            continue;
        };
        k += 2;
        if e == b'u' && data.len() >= k + 4 && data[k..k + 4].iter().all(|b| hex(*b).is_some()) {
            let lower = hex(data[k + 2]).unwrap() << 4 | hex(data[k + 3]).unwrap();
            k += 4;
            result.push(lower);
        } else if e == b'x' && data.get(k).is_some_and(|b| hex(*b).is_some()) {
            let mut value = hex(data[k]).unwrap();
            k += 1;
            if let Some(low) = data.get(k).and_then(|b| hex(*b)) {
                value = value << 4 | low;
                k += 1;
            }
            result.push(value);
        } else if is_octal(e) {
            let mut value = (e - b'0') as u32;
            let mut count = 1;
            while count < 3 && data.get(k).is_some_and(|b| is_octal(*b)) {
                value = value << 3 | (data[k] - b'0') as u32;
                k += 1;
                count += 1;
            }
            if count > 1 {
                result.push((value & 0xFF) as u8);
            } else if e == b'0' {
                result.push(0);
            } else {
                // PYTHON_BUGS.md (esc): a single octal digit other than zero is taken literally.
                result.push(e);
            }
        } else if e == b'u' || e == b'x' {
            result.push(b'\\');
            result.push(e);
        } else {
            result.push(match e {
                b'a' => 0x07,
                b'b' => 0x08,
                b'f' => 0x0C,
                b'n' => 0x0A,
                b'r' => 0x0D,
                b't' => 0x09,
                b'v' => 0x0B,
                other => other,
            });
        }
    }
    Ok(result)
}

fn reg_sz(data: &str) -> Result<Vec<Vec<u8>>> {
    Ok(vec![esc_quoted(data.as_bytes())?])
}

fn reg_expand_sz(data: &str) -> Result<Vec<Vec<u8>>> {
    let text = utf16le(&reg_binary(data)?)?;
    Ok(vec![text.trim_end_matches('\0').as_bytes().to_vec()])
}

fn reg_multi_sz(data: &str) -> Result<Vec<Vec<u8>>> {
    let text = utf16le(&reg_binary(data)?)?;
    Ok(text
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec())
        .collect())
}

fn reg_dword(data: &str) -> Result<Vec<Vec<u8>>> {
    Ok(vec![hex_literal(&int16(data)?).into_bytes()])
}

fn reg_qword(data: &str) -> Result<Vec<Vec<u8>>> {
    let value = BigInt::from_bytes_le(num_bigint::Sign::Plus, &reg_binary(data)?);
    Ok(vec![hex_literal(&value).into_bytes()])
}

/// `_decode_registry_export`: the decoded data of an exported value.
pub fn decode(data: &str) -> Result<Decoded> {
    let (prefix, encoded) = data.split_once(':').unwrap_or((data, ""));
    let values = match prefix {
        "hex(0)" | "hex(2)" => reg_expand_sz(encoded)?,
        "hex(1)" => reg_sz(encoded)?,
        "hex(3)" | "hex" => vec![reg_binary(encoded)?],
        "hex(4)" | "dword" => reg_dword(encoded)?,
        "hex(5)" => return Ok(Decoded::Missing("REG_DWORD_BIG_ENDIAN")),
        "hex(6)" => return Ok(Decoded::Missing("REG_LINK")),
        "hex(7)" => reg_multi_sz(encoded)?,
        "hex(8)" => return Ok(Decoded::Missing("REG_RESOURCE_LIST")),
        "hex(9)" => return Ok(Decoded::Missing("REG_FULL_RESOURCE_DESCRIPTOR")),
        "hex(a)" => return Ok(Decoded::Missing("REG_RESOURCE_REQUIREMENTS_LIST")),
        "hex(b)" => reg_qword(encoded)?,
        _ => reg_sz(data)?,
    };
    Ok(Decoded::Values(values))
}
