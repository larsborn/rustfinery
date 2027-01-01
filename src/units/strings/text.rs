//! Text helpers that behave like their Python counterparts, and the `unicoded` decorator.
//!
//! This file is also compiled into the group `misc`, so that neither group needs the other.
#![allow(dead_code)]

use crate::error::{Error, Result};

/// Python's `str.isspace` for one character.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Python's `str.strip()`.
pub fn strip(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// Python's `str.rstrip()`.
pub fn rstrip(text: &str) -> &str {
    text.trim_end_matches(is_space)
}

/// Python's `str.isdigit` for one character, approximately: decimal digits of any script.
pub fn is_digit(c: char) -> bool {
    c.is_ascii_digit() || (!c.is_ascii() && c.is_numeric() && !c.is_alphabetic())
}

/// What `\w` matches in a Python pattern for strings.
pub fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Python's `str.splitlines()` without the line ends.
pub fn splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((k, c)) = chars.next() {
        let is_break = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if !is_break {
            continue;
        }
        lines.push(&text[start..k]);
        let mut end = k + c.len_utf8();
        if c == '\r' {
            if let Some((_, '\n')) = chars.peek() {
                chars.next();
                end += 1;
            }
        }
        start = end;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Python's `str.expandtabs(tabsize)`.
pub fn expandtabs(text: &str, tabsize: usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut column = 0;
    for c in text.chars() {
        match c {
            '\t' => {
                if tabsize > 0 {
                    let fill = tabsize - column % tabsize;
                    out.extend(std::iter::repeat(' ').take(fill));
                    column += fill;
                }
            }
            '\n' | '\r' => {
                out.push(c);
                column = 0;
            }
            c => {
                out.push(c);
                column += 1;
            }
        }
    }
    out
}

/// A port of the decorator `refinery.lib.decorators.unicoded`: the data is decoded as text, the
/// given function is applied to every piece of it that could be decoded, and the bytes that
/// could not be decoded are kept as they are.
pub fn unicoded(data: &[u8], mut method: impl FnMut(&str) -> Result<String>) -> Result<Vec<u8>> {
    if !data.iter().step_by(2).any(|b| *b != 0) {
        // No byte at an even position is set: the reference implementation reads this as
        // UTF-16LE, which makes little sense for anything but the empty string; see
        // PYTHON_BUGS.md.
        if data.len() % 2 != 0 {
            return Err(Error::Value(format!(
                "'utf-16-le' codec can't decode byte 0x{:02x} in position {}: truncated data",
                data[data.len() - 1],
                data.len() - 1
            )));
        }
        let units = data.chunks(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        let text: String = char::decode_utf16(units)
            .collect::<std::result::Result<String, _>>()
            .map_err(|_| Error::Value("'utf-16-le' codec can't decode bytes: illegal UTF-16 surrogate".into()))?;
        if text.is_empty() {
            return Ok(Vec::new());
        }
        return Ok(method(&text)?.into_bytes());
    }
    let mut out = Vec::with_capacity(data.len());
    let mut rest = data;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.extend_from_slice(method(text)?.as_bytes());
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    let text = std::str::from_utf8(&rest[..valid]).unwrap();
                    out.extend_from_slice(method(text)?.as_bytes());
                }
                let skip = error.error_len().unwrap_or(rest.len() - valid);
                // Successive undecodable ranges form one gap; the function does not see it.
                out.extend_from_slice(&rest[valid..valid + skip]);
                rest = &rest[valid + skip..];
            }
        }
    }
    Ok(out)
}
