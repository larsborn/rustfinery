//! Strings as UTF-16 code units: a port of `refinery.lib.scripts.js.utf16`.
//!
//! A JavaScript string is a sequence of code units. The reference holds one as a Python string
//! whose characters are those units, a character above the basic plane being two surrogates. Here
//! a surrogate is stored as `pystr` stores it (`U+10F800 + (unit - 0xD800)`), so a string of code
//! units is a Rust string in which every character is either below `U+10000` or a stored
//! surrogate.

use crate::scripts::base::pystr;

/// The code unit or code point of `c` as the reference sees it (`ord`).
fn unit(c: char) -> u32 {
    pystr::ord(c)
}

fn is_high(c: char) -> bool {
    (0xD800..0xDC00).contains(&unit(c))
}

fn is_low(c: char) -> bool {
    (0xDC00..0xE000).contains(&unit(c))
}

/// Whether `c` is a character above the basic plane that is not a stored surrogate.
fn is_astral(c: char) -> bool {
    c as u32 >= 0x10000 && !pystr::is_surrogate(c)
}

/// `is_well_formed`: whether `text`, read as code units, carries no lone surrogate.
pub fn is_well_formed(text: &str) -> bool {
    if text.is_ascii() {
        return true;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if is_high(c) && i + 1 < chars.len() && is_low(chars[i + 1]) {
            i += 2;
            continue;
        }
        if pystr::is_surrogate(c) {
            return false;
        }
        i += 1;
    }
    true
}

/// `code_units`: the code units a code point is written with.
pub fn code_units(value: u32) -> String {
    let mut out = String::new();
    push_code_units(&mut out, value);
    out
}

/// Appends the code units of `value` to `out`.
pub fn push_code_units(out: &mut String, value: u32) {
    if value <= 0xFFFF {
        if let Some(c) = pystr::chr(value) {
            out.push(c);
        }
        return;
    }
    let v = value - 0x10000;
    out.push(pystr::chr(0xD800 + (v >> 10)).unwrap());
    out.push(pystr::chr(0xDC00 + (v & 0x3FF)).unwrap());
}

/// `to_code_units`: every character above the basic plane becomes the surrogate pair spelling it.
pub fn to_code_units(text: &str) -> String {
    if text.is_ascii() || !text.chars().any(is_astral) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if is_astral(c) {
            push_code_units(&mut out, c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// `from_code_units`: every surrogate pair becomes the code point it encodes.
pub fn from_code_units(text: &str) -> String {
    if text.is_ascii() || !text.chars().any(pystr::is_surrogate) {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if is_high(c) && i + 1 < chars.len() && is_low(chars[i + 1]) {
            let code = 0x10000 + ((unit(c) - 0xD800) << 10) + (unit(chars[i + 1]) - 0xDC00);
            out.push(char::from_u32(code).unwrap());
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}
