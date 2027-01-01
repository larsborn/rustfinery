//! Python's text behaviour that the disassembler needs: `repr` of strings, `str.strip`, the
//! decoding of strings with a Python codec name, and `int` of a byte string.

use crate::error::{Error, Result};

#[allow(dead_code)]
#[path = "../../ole/pcode/printable.rs"]
mod printable;

#[allow(dead_code)]
#[path = "../../units/encoding/charmaps.rs"]
mod charmaps;

/// Python's `str.isprintable` for one code point (surrogates included).
pub fn is_printable(c: u32) -> bool {
    if (0xD800..0xE000).contains(&c) {
        return false;
    }
    printable::NON_PRINTABLE
        .binary_search_by(|&(lo, hi)| {
            if hi < c {
                std::cmp::Ordering::Less
            } else if lo > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_err()
}

/// Python's `repr` of a string given as code points.
pub fn repr_code_points(cps: &[u32]) -> String {
    let squote = cps.contains(&('\'' as u32));
    let dquote = cps.contains(&('"' as u32));
    let quote = if squote && !dquote { '"' } else { '\'' };
    let mut out = String::with_capacity(cps.len() + 2);
    out.push(quote);
    for &c in cps {
        match c {
            0x5C => out.push_str("\\\\"),
            0x0A => out.push_str("\\n"),
            0x0D => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            _ if c == quote as u32 => {
                out.push('\\');
                out.push(quote);
            }
            _ if is_printable(c) => out.push(char::from_u32(c).unwrap_or('\u{FFFD}')),
            _ if c < 0x100 => out.push_str(&format!("\\x{:02x}", c)),
            _ if c < 0x10000 => out.push_str(&format!("\\u{:04x}", c)),
            _ => out.push_str(&format!("\\U{:08x}", c)),
        }
    }
    out.push(quote);
    out
}

/// Python's `repr` of a string.
pub fn repr_str(s: &str) -> String {
    let cps: Vec<u32> = s.chars().map(|c| c as u32).collect();
    repr_code_points(&cps)
}

/// Python's `str.isspace` for one character.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Python's `str.strip()`.
pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// Python's `int(data)` for a byte string in base 10: surrounding ASCII whitespace, a sign, and
/// digits that single underscores may separate. Values beyond the range of `i128` saturate.
pub fn py_int(data: &[u8]) -> Option<i128> {
    let ws = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r');
    let start = data.iter().position(|b| !ws(b))?;
    let end = data.iter().rposition(|b| !ws(b))? + 1;
    let mut s = &data[start..end];
    let mut negative = false;
    if let Some((&first, rest)) = s.split_first() {
        if first == b'+' || first == b'-' {
            negative = first == b'-';
            s = rest;
        }
    }
    if s.is_empty() || !s[0].is_ascii_digit() || !s[s.len() - 1].is_ascii_digit() {
        return None;
    }
    let mut value: i128 = 0;
    let mut previous_underscore = false;
    for &b in s {
        if b == b'_' {
            if previous_underscore {
                return None;
            }
            previous_underscore = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        previous_underscore = false;
        value = value.saturating_mul(10).saturating_add((b - b'0') as i128);
    }
    Some(if negative { -value } else { value })
}

/// The index that Python's `list[index]` reads for a list of the given length.
pub fn py_index(length: usize, index: i128) -> Option<usize> {
    let length = length as i128;
    let k = if index < 0 { index + length } else { index };
    if (0..length).contains(&k) {
        Some(k as usize)
    } else {
        None
    }
}

/// The name of an encoding as `encodings.normalize_encoding` and `codecs.lookup` reduce it.
fn normalize(name: &str) -> String {
    let mut out = String::new();
    let mut punct = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '.' {
            if punct && !out.is_empty() {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
            punct = false;
        } else {
            punct = true;
        }
    }
    out
}

fn canonical(name: &str) -> Result<&'static str> {
    let normalized = normalize(name);
    let table = charmaps::CODEC_NAMES;
    let find = |key: &str| table.binary_search_by(|(k, _)| (*k).cmp(key)).ok().map(|k| table[k].1);
    match find(&normalized).or_else(|| find(&normalized.replace('.', "_"))) {
        Some(c) => Ok(c),
        None if charmaps::CODEC_MISSING.contains(&normalized.as_str()) => {
            Err(Error::NotImplemented(format!("the text encoding {}", name)))
        }
        None => Err(Error::Value(format!("unknown encoding: {}", name))),
    }
}

fn decode_utf16(data: &[u8], bigendian: bool, name: &str) -> Result<String> {
    if data.len() % 2 != 0 {
        return Err(Error::Value(format!("'{}' codec can't decode byte: truncated data", name)));
    }
    let units = data.chunks_exact(2).map(|c| if bigendian { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) });
    char::decode_utf16(units)
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| Error::Value(format!("'{}' codec can't decode bytes: illegal encoding", name)))
}

/// `codecs.decode(data, codec)` with the strict error handler, for the codecs that IFPS strings
/// can sensibly use: UTF-8, UTF-16, ASCII and every single-byte code page of Python.
pub fn decode(data: &[u8], codec: &str) -> Result<String> {
    let name = canonical(codec)?;
    match name {
        "utf-8" => std::str::from_utf8(data)
            .map(str::to_string)
            .map_err(|e| Error::Value(format!("'utf-8' codec can't decode byte in position {}", e.valid_up_to()))),
        "utf-8-sig" => {
            let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(data);
            std::str::from_utf8(data)
                .map(str::to_string)
                .map_err(|e| Error::Value(format!("'utf-8' codec can't decode byte in position {}", e.valid_up_to())))
        }
        "utf-16-le" => decode_utf16(data, false, "utf-16-le"),
        "utf-16-be" => decode_utf16(data, true, "utf-16-be"),
        "utf-16" => match data {
            [0xFF, 0xFE, rest @ ..] => decode_utf16(rest, false, "utf-16"),
            [0xFE, 0xFF, rest @ ..] => decode_utf16(rest, true, "utf-16"),
            _ => decode_utf16(data, false, "utf-16"),
        },
        "ascii" => match data.iter().position(|b| *b >= 0x80) {
            None => Ok(data.iter().map(|b| *b as char).collect()),
            Some(k) => Err(Error::Value(format!("'ascii' codec can't decode byte in position {}", k))),
        },
        other => {
            let Some(map) = charmaps::CHARMAPS.iter().find(|c| c.name == other) else {
                return Err(Error::NotImplemented(format!("the text encoding {}", codec)));
            };
            let mut out = String::with_capacity(data.len());
            for (k, b) in data.iter().enumerate() {
                match char::from_u32(map.decode[*b as usize]) {
                    Some(c) => out.push(c),
                    None => {
                        return Err(Error::Value(format!(
                            "'charmap' codec can't decode byte 0x{:02x} in position {}: character maps to <undefined>",
                            b, k
                        )))
                    }
                }
            }
            Ok(out)
        }
    }
}
