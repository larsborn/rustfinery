//! Python string semantics for script text.
//!
//! The reference works on Python `str` values: sequences of code points that may hold lone
//! surrogates, which come from `surrogateescape` (bytes that are no text), from `surrogatepass`
//! (UTF-16 input) and from the scripts themselves (`ChrW(&HD83D)`). A Rust `String` cannot hold a
//! surrogate, so here every surrogate `U+D800..U+DFFF` is stored as the character
//! `U+10F800..U+10FFFF`, the last 2048 code points of the private use plane 16. [`chr`] and
//! [`ord`] convert, the codecs below decode and encode accordingly, and the character classes
//! treat a stored surrogate as Python treats a surrogate. Text that really holds characters of
//! that range is the one thing this cannot represent: they are read as surrogates.
//!
//! Everything that depends on the Unicode database (`isprintable`, `isalpha`, ...) reads tables
//! generated from the reference interpreter (`unitables.rs`), not the tables of the Rust standard
//! library, which follow different definitions.

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_traits::{FromPrimitive, Zero};

use super::unitables;
use crate::error::{Error, Result};

const SURROGATE_BASE: u32 = 0x10F800;

/// Python `chr`: the character with the given code point; a surrogate is stored in the private
/// range. `None` if the code point is out of range.
pub fn chr(code: u32) -> Option<char> {
    if (0xD800..0xE000).contains(&code) {
        char::from_u32(SURROGATE_BASE + (code - 0xD800))
    } else {
        char::from_u32(code)
    }
}

/// Python `ord`: the code point of a character; a stored surrogate gives the surrogate.
pub fn ord(c: char) -> u32 {
    let code = c as u32;
    if code >= SURROGATE_BASE {
        code - SURROGATE_BASE + 0xD800
    } else {
        code
    }
}

pub fn is_surrogate(c: char) -> bool {
    c as u32 >= SURROGATE_BASE
}

fn in_table(table: &[(u32, u32)], code: u32) -> bool {
    table
        .binary_search_by(|(a, b)| {
            if code < *a {
                Ordering::Greater
            } else if code > *b {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// `str.isprintable` for one character.
pub fn is_printable(c: char) -> bool {
    let code = c as u32;
    if code < 0x7F {
        return code >= 0x20;
    }
    !is_surrogate(c) && in_table(unitables::PRINTABLE, code)
}

/// `str.isalpha` for one character.
pub fn is_alpha(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphabetic();
    }
    !is_surrogate(c) && in_table(unitables::ALPHA, c as u32)
}

/// `str.isalnum` for one character.
pub fn is_alnum(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    !is_surrogate(c) && in_table(unitables::ALNUM, c as u32)
}

/// `str.isdigit` for one character.
pub fn is_digit(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    !is_surrogate(c) && in_table(unitables::DIGIT, c as u32)
}

/// `str.isdecimal` for one character.
pub fn is_decimal(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    !is_surrogate(c) && in_table(unitables::DECIMAL, c as u32)
}

/// `str.isspace` for one character.
pub fn is_space(c: char) -> bool {
    if c.is_ascii() {
        return matches!(c as u32, 9..=13 | 28..=32);
    }
    !is_surrogate(c) && in_table(unitables::SPACE, c as u32)
}

/// `all(c.isprintable() for c in text)`.
pub fn all_printable(text: &str) -> bool {
    text.chars().all(is_printable)
}

/// `len(text)`: the number of code points.
pub fn len(text: &str) -> usize {
    if text.is_ascii() {
        text.len()
    } else {
        text.chars().count()
    }
}

/// The byte offset of the code point with the given index, clamped to the end of the text.
pub fn offset(text: &str, index: usize) -> usize {
    if text.is_ascii() {
        return index.min(text.len());
    }
    text.char_indices().nth(index).map(|(k, _)| k).unwrap_or(text.len())
}

/// `text[start:stop]` for indexes that are not negative.
pub fn slice(text: &str, start: usize, stop: usize) -> &str {
    if stop <= start {
        return "";
    }
    let a = offset(text, start);
    let b = a + offset(&text[a..], stop - start);
    &text[a..b]
}

/// `str.lower`.
pub fn lower(text: &str) -> String {
    if text.is_ascii() {
        text.to_ascii_lowercase()
    } else {
        text.to_lowercase()
    }
}

/// `str.upper`.
pub fn upper(text: &str) -> String {
    if text.is_ascii() {
        text.to_ascii_uppercase()
    } else {
        text.to_uppercase()
    }
}

/// `str.capitalize`: the first character in title case, the rest in lower case.
pub fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out: String = first.to_uppercase().collect();
            out.push_str(&lower(chars.as_str()));
            out
        }
    }
}

/// `str.strip`, `str.lstrip` and `str.rstrip` without arguments.
pub fn strip(text: &str) -> &str {
    text.trim_matches(is_space)
}

pub fn lstrip(text: &str) -> &str {
    text.trim_start_matches(is_space)
}

pub fn rstrip(text: &str) -> &str {
    text.trim_end_matches(is_space)
}

/// The order of two strings in Python, which compares code points: a stored surrogate sorts
/// where the surrogate does, below `U+E000`.
pub fn compare(a: &str, b: &str) -> Ordering {
    let plain = |s: &str| s.chars().all(|c| (c as u32) < 0xD800);
    if plain(a) && plain(b) {
        return a.cmp(b);
    }
    a.chars().map(ord).cmp(b.chars().map(ord))
}

/// Python `float(text)`.
pub fn float(text: &str) -> Result<f64> {
    let bad = || Error::Value(format!("could not convert string to float: {}", crate::value::str_repr(text)));
    let t = strip(text);
    let body = t.strip_prefix(['+', '-']).unwrap_or(t);
    let lowered = body.to_ascii_lowercase();
    if matches!(lowered.as_str(), "inf" | "infinity" | "nan") {
        return t.parse::<f64>().map_err(|_| bad());
    }
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-' | b'_')) {
        return Err(bad());
    }
    // An underscore is allowed between two digits only.
    let bytes = body.as_bytes();
    for (k, b) in bytes.iter().enumerate() {
        if *b == b'_' {
            let before = k > 0 && bytes[k - 1].is_ascii_digit();
            let after = bytes.get(k + 1).is_some_and(u8::is_ascii_digit);
            if !before || !after {
                return Err(bad());
            }
        }
    }
    if !bytes.iter().any(u8::is_ascii_digit) {
        return Err(bad());
    }
    t.replace('_', "").parse::<f64>().map_err(|_| bad())
}

/// Python `int(text)` for a string.
pub fn int(text: &str) -> Result<BigInt> {
    let bad = || Error::Value(format!("invalid literal for int() with base 10: {}", crate::value::str_repr(text)));
    let t = strip(text);
    let (negative, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let bytes = digits.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit() || *b == b'_') {
        return Err(bad());
    }
    if bytes[0] == b'_' || bytes[bytes.len() - 1] == b'_' || digits.contains("__") {
        return Err(bad());
    }
    let digits: String = digits.chars().filter(|c| *c != '_').collect();
    let value: BigInt = digits.parse().map_err(|_| bad())?;
    Ok(if negative { -value } else { value })
}

/// Python `int(f)` for a float: truncation toward zero.
pub fn trunc(f: f64) -> Result<BigInt> {
    if f.is_nan() {
        return Err(Error::Value("cannot convert float NaN to integer".into()));
    }
    if f.is_infinite() {
        return Err(Error::Overflow("cannot convert float infinity to integer".into()));
    }
    Ok(BigInt::from_f64(f.trunc()).unwrap_or_else(BigInt::zero))
}

/// Python `round(f)` for a float: to the nearest integer, a half to the even one.
pub fn round(f: f64) -> Result<BigInt> {
    if f.is_nan() {
        return Err(Error::Value("cannot convert float NaN to integer".into()));
    }
    if f.is_infinite() {
        return Err(Error::Overflow("cannot convert float infinity to integer".into()));
    }
    let r = f.round();
    let r = if (f - f.trunc()).abs() == 0.5 && r % 2.0 != 0.0 { r - f.signum() } else { r };
    Ok(BigInt::from_f64(r).unwrap_or_else(BigInt::zero))
}

/// How a codec handles what it cannot decode or encode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Errors {
    Strict,
    /// `surrogateescape`: a byte that is no text becomes `U+DC80..U+DCFF` and back.
    SurrogateEscape,
    /// `surrogatepass`: surrogates are decoded and encoded like any other code point.
    SurrogatePass,
}

fn decode_error(codec: &str, position: usize, reason: &str) -> Error {
    Error::Value(format!("'{}' codec can't decode bytes in position {}: {}", codec, position, reason))
}

fn escape(out: &mut String, codec: &str, errors: Errors, data: &[u8], start: usize, end: usize, reason: &str) -> Result<()> {
    if errors != Errors::SurrogateEscape {
        return Err(decode_error(codec, start, reason));
    }
    for byte in &data[start..end] {
        if *byte < 0x80 {
            return Err(decode_error(codec, start, reason));
        }
        out.push(chr(0xDC00 + *byte as u32).unwrap());
    }
    Ok(())
}

/// Python `codecs.decode(data, codec, errors)` for the codecs that
/// [`crate::id::guess_text_encoding`] can name.
pub fn decode(data: &[u8], codec: &str, errors: Errors) -> Result<String> {
    match codec {
        "utf8" | "utf-8" => decode_utf8(data, errors),
        "utf7" | "utf-7" => decode_utf7(data, errors),
        "utf-16le" => decode_utf16(data, false, errors),
        "utf-16be" => decode_utf16(data, true, errors),
        "utf-32le" => decode_utf32(data, false, errors),
        "utf-32be" => decode_utf32(data, true, errors),
        other => decode_legacy(data, other, errors),
    }
}

fn decode_utf8(data: &[u8], errors: Errors) -> Result<String> {
    let mut out = String::with_capacity(data.len());
    let mut rest = data;
    let mut position = 0;
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                return Ok(out);
            }
            Err(e) => {
                let good = e.valid_up_to();
                out.push_str(std::str::from_utf8(&rest[..good]).unwrap());
                let at = position + good;
                if errors == Errors::SurrogatePass && rest.len() >= good + 3 {
                    // An encoded surrogate: ED A0..BF 80..BF.
                    let (a, b, c) = (rest[good], rest[good + 1], rest[good + 2]);
                    if a == 0xED && (0xA0..=0xBF).contains(&b) && (0x80..=0xBF).contains(&c) {
                        let code = 0xD000 | ((b as u32 & 0x3F) << 6) | (c as u32 & 0x3F);
                        out.push(chr(code).unwrap());
                        rest = &rest[good + 3..];
                        position = at + 3;
                        continue;
                    }
                }
                // Escaping one byte and going on gives what Python gives for its longer error
                // ranges: the bytes after the first one are continuation bytes, which start
                // nothing.
                escape(&mut out, "utf-8", errors, data, at, at + 1, "invalid start byte")?;
                rest = &rest[good + 1..];
                position = at + 1;
            }
        }
    }
}

fn decode_utf16(data: &[u8], big: bool, errors: Errors) -> Result<String> {
    let codec = if big { "utf-16-be" } else { "utf-16-le" };
    let unit = |k: usize| -> u32 {
        let (a, b) = (data[k] as u32, data[k + 1] as u32);
        if big {
            (a << 8) | b
        } else {
            (b << 8) | a
        }
    };
    let mut out = String::with_capacity(data.len() / 2);
    let mut k = 0;
    while k + 1 < data.len() {
        let u = unit(k);
        if (0xD800..0xDC00).contains(&u) && k + 3 < data.len() {
            let v = unit(k + 2);
            if (0xDC00..0xE000).contains(&v) {
                out.push(char::from_u32(0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00)).unwrap());
                k += 4;
                continue;
            }
        }
        if (0xD800..0xE000).contains(&u) {
            match errors {
                Errors::SurrogatePass => out.push(chr(u).unwrap()),
                _ => escape(&mut out, codec, errors, data, k, k + 2, "illegal UTF-16 surrogate")?,
            }
        } else {
            out.push(char::from_u32(u).unwrap());
        }
        k += 2;
    }
    if k < data.len() {
        // The handler `surrogatepass` needs a whole code unit and raises without one.
        match errors {
            Errors::SurrogateEscape => escape(&mut out, codec, errors, data, k, data.len(), "truncated data")?,
            _ => return Err(decode_error(codec, k, "truncated data")),
        }
    }
    Ok(out)
}

fn decode_utf32(data: &[u8], big: bool, errors: Errors) -> Result<String> {
    let codec = if big { "utf-32-be" } else { "utf-32-le" };
    let mut out = String::with_capacity(data.len() / 4);
    let mut k = 0;
    while k + 3 < data.len() {
        let bytes = [data[k], data[k + 1], data[k + 2], data[k + 3]];
        let code = if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) };
        match char::from_u32(code) {
            Some(c) => out.push(c),
            None if errors == Errors::SurrogatePass && (0xD800..0xE000).contains(&code) => out.push(chr(code).unwrap()),
            None => escape(&mut out, codec, errors, data, k, k + 4, "code point not in range(0x110000)")?,
        }
        k += 4;
    }
    if k < data.len() {
        match errors {
            Errors::SurrogateEscape => escape(&mut out, codec, errors, data, k, data.len(), "truncated data")?,
            _ => return Err(decode_error(codec, k, "truncated data")),
        }
    }
    Ok(out)
}

/// A port of the UTF-7 decoder of CPython.
fn decode_utf7(data: &[u8], errors: Errors) -> Result<String> {
    fn base64(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let direct = |c: u8| c <= 127 && c != b'+';
    let mut out = String::with_capacity(data.len());
    let (mut shifted, mut bits, mut buffer, mut surrogate) = (false, 0u32, 0u32, 0u32);
    let mut start = 0usize;
    let mut s = 0usize;
    while s < data.len() {
        let ch = data[s];
        if shifted {
            if let Some(value) = base64(ch) {
                buffer = (buffer << 6) | value;
                bits += 6;
                s += 1;
                if bits >= 16 {
                    let unit = (buffer >> (bits - 16)) & 0xFFFF;
                    bits -= 16;
                    buffer &= (1 << bits) - 1;
                    if surrogate != 0 {
                        if (0xDC00..0xE000).contains(&unit) {
                            out.push(char::from_u32(0x10000 + ((surrogate - 0xD800) << 10) + (unit - 0xDC00)).unwrap());
                            surrogate = 0;
                            continue;
                        }
                        out.push(chr(surrogate).unwrap());
                        surrogate = 0;
                    }
                    if (0xD800..0xDC00).contains(&unit) {
                        surrogate = unit;
                    } else {
                        out.push(chr(unit).unwrap());
                    }
                }
            } else {
                shifted = false;
                if bits > 0 {
                    if bits >= 6 {
                        s += 1;
                        escape(&mut out, "utf-7", errors, data, start, s, "partial character in shift sequence")?;
                        continue;
                    } else if buffer != 0 {
                        s += 1;
                        escape(&mut out, "utf-7", errors, data, start, s, "non-zero padding bits in shift sequence")?;
                        continue;
                    }
                }
                if surrogate != 0 && direct(ch) {
                    out.push(chr(surrogate).unwrap());
                }
                surrogate = 0;
                if ch == b'-' {
                    s += 1;
                }
            }
        } else if ch == b'+' {
            start = s;
            s += 1;
            if s < data.len() && data[s] == b'-' {
                s += 1;
                out.push('+');
            } else if s < data.len() && base64(data[s]).is_none() {
                s += 1;
                escape(&mut out, "utf-7", errors, data, start, s, "ill-formed sequence")?;
            } else {
                shifted = true;
                surrogate = 0;
                bits = 0;
                buffer = 0;
            }
        } else if direct(ch) {
            s += 1;
            out.push(ch as char);
        } else {
            start = s;
            s += 1;
            escape(&mut out, "utf-7", errors, data, start, s, "unexpected special character")?;
        }
    }
    if shifted && (surrogate != 0 || bits >= 6 || (bits > 0 && buffer != 0)) {
        escape(&mut out, "utf-7", errors, data, start, data.len(), "unterminated shift sequence")?;
    }
    Ok(out)
}

static LEGACY: &[u8] = include_bytes!("codecs.bin");

fn table(offset: usize, index: usize) -> u16 {
    let at = offset + index * 2;
    u16::from_le_bytes([LEGACY[at], LEGACY[at + 1]])
}

fn decode_legacy(data: &[u8], codec: &str, errors: Errors) -> Result<String> {
    let name = match codec {
        "latin1" | "latin-1" | "iso-8859-1" => "iso_8859_1",
        "cp949" => "uhc",
        other => other,
    };
    let Some((_, base, _)) = unitables::CODECS.iter().find(|(n, _, _)| *n == name) else {
        return Err(Error::Value(format!("unknown encoding: {}", codec)));
    };
    let base = *base;
    let leads = table(base, 256) as usize;
    let row_of = |lead: u8| -> Option<usize> {
        (0..leads).map(|k| base + 514 + k * 514).find(|at| table(*at, 0) == lead as u16).map(|at| at + 2)
    };
    let mut out = String::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        let byte = data[k];
        let code = table(base, byte as usize);
        if code != 0xFFFF {
            out.push(char::from_u32(code as u32).unwrap());
            k += 1;
            continue;
        }
        if let Some(row) = row_of(byte) {
            if k + 1 >= data.len() {
                escape(&mut out, codec, errors, data, k, k + 1, "incomplete multibyte sequence")?;
                k += 1;
                continue;
            }
            let code = table(row, data[k + 1] as usize);
            if code != 0xFFFF {
                out.push(char::from_u32(code as u32).unwrap());
                k += 2;
                continue;
            }
        }
        escape(&mut out, codec, errors, data, k, k + 1, "illegal multibyte sequence")?;
        k += 1;
    }
    Ok(out)
}

/// Python `codecs.encode(text, 'utf8', errors)`.
pub fn encode_utf8(text: &str, errors: Errors) -> Result<Vec<u8>> {
    if !text.chars().any(is_surrogate) {
        return Ok(text.as_bytes().to_vec());
    }
    let mut out = Vec::with_capacity(text.len());
    let mut buffer = [0u8; 4];
    for (position, c) in text.chars().enumerate() {
        if !is_surrogate(c) {
            out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            continue;
        }
        let code = ord(c);
        match errors {
            Errors::SurrogateEscape if (0xDC80..=0xDCFF).contains(&code) => out.push((code - 0xDC00) as u8),
            Errors::SurrogatePass => {
                out.push(0xE0 | (code >> 12) as u8);
                out.push(0x80 | ((code >> 6) & 0x3F) as u8);
                out.push(0x80 | (code & 0x3F) as u8);
            }
            _ => {
                return Err(Error::Value(format!(
                    "'utf-8' codec can't encode character '\\u{:04x}' in position {}: surrogates not allowed",
                    code, position
                )))
            }
        }
    }
    Ok(out)
}

/// Python `str(f)` for a float.
pub fn float_str(f: f64) -> String {
    crate::value::float_repr(f)
}
