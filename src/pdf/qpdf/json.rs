//! `Object.to_json(dereference=True)` of pikepdf: qpdf writes the JSON of version 2, parses it
//! again and writes it with indentation. The round trip normalizes string escapes, orders the
//! members of dictionaries by their encoded keys, and fails for numbers that are not valid JSON,
//! such as the real `1.`.

use std::collections::BTreeMap;

use super::document::{Document, QpdfError};
use super::object::Obj;
use crate::pdf::text;

enum J {
    Null,
    Bool(bool),
    Num(String),
    /// The text of a string, already escaped.
    Str(Vec<u8>),
    Arr(Vec<J>),
    Obj(BTreeMap<Vec<u8>, J>),
}

/// `JSON::Writer::encode_string`.
pub fn encode_string(s: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        if (c > 34 && c != b'\\') || c == b' ' || c == 33 {
            out.push(c);
        } else {
            match c {
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'"' => out.extend_from_slice(b"\\\""),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                _ => {
                    out.extend_from_slice(if c < 16 { b"\\u000" } else { b"\\u001" });
                    out.push(HEX[(c % 16) as usize]);
                }
            }
        }
    }
    out
}

/// `QPDF_Name::normalizeName`.
pub fn normalize_name(name: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if name.is_empty() {
        return Vec::new();
    }
    let mut out = vec![name[0]];
    for &ch in &name[1..] {
        if ch == 0 {
            out.push(b'#');
        } else if ch < 33
            || ch > 126
            || matches!(ch, b'#' | b'/' | b'(' | b')' | b'{' | b'}' | b'<' | b'>' | b'[' | b']' | b'%')
        {
            out.push(b'#');
            out.push(HEX[(ch >> 4) as usize]);
            out.push(HEX[(ch & 15) as usize]);
        } else {
            out.push(ch);
        }
    }
    out
}

/// `QPDF_Name::analyzeJSONEncoding`: whether the name is valid UTF-8, and whether it needs no
/// escaping.
fn analyze_json_encoding(name: &[u8]) -> (bool, bool) {
    let mut tail = 0;
    let mut tail2 = false;
    let mut tail3 = false;
    let mut needs_escaping = false;
    for &c in name {
        if tail > 0 {
            if c & 0xc0 != 0x80 {
                return (false, false);
            }
            if tail2 {
                if c & 0xe0 == 0x80 {
                    return (false, false);
                }
                tail2 = false;
            } else if tail3 {
                if c & 0xf0 == 0x80 {
                    return (false, false);
                }
                tail3 = false;
            }
            tail -= 1;
        } else if c < 0x80 {
            if !needs_escaping {
                needs_escaping = !((c > 34 && c != b'\\') || c == b' ' || c == 33);
            }
        } else if c & 0xe0 == 0xc0 {
            if c & 0xfe == 0xc0 {
                return (false, false);
            }
            tail = 1;
        } else if c & 0xf0 == 0xe0 {
            tail2 = c == 0xe0;
            tail = 2;
        } else if c & 0xf8 == 0xf0 {
            tail3 = c == 0xf0;
            tail = 3;
        } else {
            return (false, false);
        }
    }
    (tail == 0, !needs_escaping)
}

/// The JSON key or string of a name.
fn name_json(name: &[u8]) -> Vec<u8> {
    let (valid, _) = analyze_json_encoding(name);
    if valid {
        encode_string(name)
    } else {
        let mut out = b"n:".to_vec();
        out.extend(encode_string(&normalize_name(name)));
        out
    }
}

/// `QPDF_String::useHexString`.
fn use_hex_string(val: &[u8]) -> bool {
    let mut non_ascii = 0usize;
    for &b in val {
        let ch = b as i8;
        if ch > 126 {
            non_ascii += 1;
        } else if ch >= 32 {
            continue;
        } else if ch < 0 || ch >= 24 {
            non_ascii += 1;
        } else if !(ch == b'\n' as i8 || ch == b'\r' as i8 || ch == b'\t' as i8 || ch == 8 || ch == 12) {
            return true;
        }
    }
    5 * non_ascii > val.len()
}

fn string_json(val: &[u8]) -> Vec<u8> {
    let candidate = text::string_to_utf8(val);
    let mut out;
    if text::is_utf16(val) || text::is_explicit_utf8(val) {
        out = b"u:".to_vec();
        out.extend(encode_string(&candidate));
        return out;
    } else if !use_hex_string(val) {
        let (test, okay) = text::utf8_to_pdf_doc(&candidate, b'?');
        if okay && test == val {
            out = b"u:".to_vec();
            out.extend(encode_string(&candidate));
            return out;
        }
    }
    out = b"b:".to_vec();
    for b in val {
        out.extend_from_slice(format!("{:02x}", b).as_bytes());
    }
    out
}

/// The text of a real number in the JSON of qpdf, or an error if the JSON parser of qpdf
/// rejects it.
fn real_json(val: &[u8]) -> Result<String, QpdfError> {
    let text = if val.is_empty() {
        b"0".to_vec()
    } else if val[0] == b'.' {
        let mut t = b"0".to_vec();
        t.extend_from_slice(val);
        t
    } else if val.len() >= 2 && val[0] == b'-' && val[1] == b'.' {
        let mut t = b"-0.".to_vec();
        t.extend_from_slice(&val[2..]);
        t
    } else {
        val.to_vec()
    };
    if !valid_json_number(&text) {
        return Err(QpdfError::Other(format!(
            "JSON: invalid number {}",
            String::from_utf8_lossy(&text)
        )));
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// The grammar of numbers of the JSON parser of qpdf.
fn valid_json_number(t: &[u8]) -> bool {
    let mut i = 0;
    if i < t.len() && t[i] == b'-' {
        i += 1;
    }
    if i >= t.len() {
        return false;
    }
    if t[i] == b'0' {
        i += 1;
        if i < t.len() && t[i].is_ascii_digit() {
            return false;
        }
    } else if t[i].is_ascii_digit() {
        while i < t.len() && t[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return false;
    }
    if i < t.len() && t[i] == b'.' {
        i += 1;
        let start = i;
        while i < t.len() && t[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == t.len()
}

fn convert(doc: &mut Document, obj: &Obj) -> Result<J, QpdfError> {
    Ok(match obj {
        Obj::Null => J::Null,
        Obj::Bool(b) => J::Bool(*b),
        Obj::Int(v) => J::Num(v.to_string()),
        Obj::Real(r) => J::Num(real_json(r)?),
        Obj::Name(n) => J::Str(name_json(n)),
        Obj::Str(s) => J::Str(string_json(s)),
        Obj::Ref(n, g) => J::Str(format!("{} {} R", n, g).into_bytes()),
        Obj::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(convert(doc, item)?);
            }
            J::Arr(out)
        }
        Obj::Dict(d) => {
            let mut out = BTreeMap::new();
            for (key, value) in d {
                if matches!(doc.deref(value), Obj::Null) {
                    continue;
                }
                out.insert(name_json(key), convert(doc, value)?);
            }
            J::Obj(out)
        }
        Obj::Stream(s) => {
            let mut out = BTreeMap::new();
            for (key, value) in &s.dict {
                if matches!(doc.deref(value), Obj::Null) {
                    continue;
                }
                out.insert(name_json(key), convert(doc, value)?);
            }
            J::Obj(out)
        }
    })
}

fn write(j: &J, depth: usize, out: &mut Vec<u8>) {
    match j {
        J::Null => out.extend_from_slice(b"null"),
        J::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        J::Num(n) => out.extend_from_slice(n.as_bytes()),
        J::Str(s) => {
            out.push(b'"');
            out.extend_from_slice(s);
            out.push(b'"');
        }
        J::Arr(items) => {
            out.push(b'[');
            for (k, item) in items.iter().enumerate() {
                out.extend_from_slice(if k == 0 { b"\n" } else { b",\n" });
                out.extend(std::iter::repeat(b' ').take(2 * (depth + 1)));
                write(item, depth + 1, out);
            }
            if !items.is_empty() {
                out.push(b'\n');
                out.extend(std::iter::repeat(b' ').take(2 * depth));
            }
            out.push(b']');
        }
        J::Obj(members) => {
            out.push(b'{');
            for (k, (key, value)) in members.iter().enumerate() {
                out.extend_from_slice(if k == 0 { b"\n" } else { b",\n" });
                out.extend(std::iter::repeat(b' ').take(2 * (depth + 1)));
                out.push(b'"');
                out.extend_from_slice(key);
                out.extend_from_slice(b"\": ");
                write(value, depth + 1, out);
            }
            if !members.is_empty() {
                out.push(b'\n');
                out.extend(std::iter::repeat(b' ').take(2 * depth));
            }
            out.push(b'}');
        }
    }
}

/// `to_json(dereference=True)` of the given object; an indirect object is written as its
/// value, references inside it as strings `"n g R"`.
pub fn to_json(doc: &mut Document, obj: &Obj) -> Result<Vec<u8>, QpdfError> {
    let value = doc.deref(obj);
    let j = convert(doc, &value)?;
    let mut out = Vec::new();
    write(&j, 0, &mut out);
    Ok(out)
}
