//! Python codecs beyond the single-byte code pages and the Unicode transformation formats: the
//! multi-byte codecs of CPython's `cjkcodecs` ([`cjk`]), UTF-7 ([`utf7`]), and the Unicode name
//! database that the escape `\N{...}` reads ([`names`]).
//!
//! This module is part of the core of the crate rather than of the group `encoding`, because
//! the XML parser, the office formats and the encoding units all decode text with these codecs.
//! Every mapping table is generated from the reference interpreter by
//! `conformance/tools/codecs_tables.py` and `conformance/tools/codecs_names.py`; the tests in
//! `tests/codecs_cjk.rs` compare the codecs with CPython for every code point and every class
//! of byte sequences.
//!
//! Text is a sequence of code points rather than a `String`, because a Python string can hold
//! surrogate code points and the error handler `surrogateescape` produces them.

use crate::error::{Error, Result};

mod aliases;
#[allow(dead_code)]
#[path = "../units/encoding/charmaps.rs"]
mod charmaps;
pub mod cjk;
pub mod names;
pub mod utf7;

pub type Text = Vec<u32>;

/// The error handlers of Python's codecs that the units use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handler {
    Strict,
    Ignore,
    Replace,
    XmlRef,
    Backslash,
    Surrogate,
}

impl Handler {
    /// The handler for the name of an element of the enumeration that the unit recode uses.
    pub fn from_option(name: &str) -> Result<Handler> {
        Ok(match name.to_ascii_lowercase().as_str() {
            "strict" => Handler::Strict,
            "ignore" => Handler::Ignore,
            "replace" => Handler::Replace,
            "xmlref" | "xmlcharrefreplace" => Handler::XmlRef,
            "backslash" | "backslashreplace" => Handler::Backslash,
            "surrogate" | "surrogateescape" => Handler::Surrogate,
            _ => return Err(Error::Value(format!("unknown error handler: {}", name))),
        })
    }
}

/// A codec of this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Cjk(cjk::Cjk),
    Utf7,
}

impl Codec {
    /// The name that `codecs.lookup(name).name` gives.
    pub fn name(self) -> &'static str {
        match self {
            Codec::Cjk(c) => c.name(),
            Codec::Utf7 => "utf-7",
        }
    }
}

/// The name of an encoding as `codecs.lookup` normalizes it (`_Py_normalize_encoding`).
pub fn normalize(name: &str) -> String {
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

/// Whether `encodings.search_function` finds the key as the name with its dots replaced by
/// underscores: only keys of `encodings.aliases` are found that way, not names of modules.
pub fn dotted_alias(key: &str) -> bool {
    aliases::MODULES_WITH_UNDERSCORE.binary_search(&key).is_err()
}

/// `codecs.lookup` for the codecs of this module; `None` for any other name. Like
/// `encodings.search_function`, a dot in the name matches an underscore of an alias, but not of
/// the name of a codec module.
pub fn lookup(name: &str) -> Option<Codec> {
    let normalized = normalize(name);
    let find = |key: &str, modules: bool| {
        aliases::ALIASES
            .binary_search_by(|(k, _, _)| (*k).cmp(key))
            .ok()
            .map(|k| aliases::ALIASES[k])
            .filter(|(_, _, alias)| modules || *alias)
            .map(|(_, canonical, _)| canonical)
    };
    let canonical = find(&normalized, true).or_else(|| find(&normalized.replace('.', "_"), false))?;
    if canonical == "utf-7" {
        return Some(Codec::Utf7);
    }
    cjk::Cjk::from_name(canonical).map(Codec::Cjk)
}

/// The table of a single-byte code page of the Python standard library (the generated tables of
/// the group `encoding`): the code point of each byte, `u32::MAX` where the byte is undefined.
/// `None` if the name is not that of such a code page.
pub fn charmap(name: &str) -> Option<&'static [u32; 256]> {
    let normalized = normalize(name);
    let find = |key: &str| {
        charmaps::CODEC_NAMES.binary_search_by(|(k, _)| (*k).cmp(key)).ok().map(|k| charmaps::CODEC_NAMES[k].1)
    };
    let dotted = normalized.replace('.', "_");
    let canonical = find(&normalized).or_else(|| if dotted_alias(&dotted) { find(&dotted) } else { None })?;
    charmaps::CHARMAPS.iter().find(|c| c.name == canonical).map(|c| &c.decode)
}

pub fn decode(codec: Codec, data: &[u8], handler: Handler) -> Result<Text> {
    match codec {
        Codec::Cjk(c) => cjk::decode(c, data, handler),
        Codec::Utf7 => utf7::decode(data, handler),
    }
}

pub fn encode(codec: Codec, text: &[u32], handler: Handler) -> Result<Vec<u8>> {
    match codec {
        Codec::Cjk(c) => cjk::encode(c, text, handler),
        Codec::Utf7 => Ok(utf7::encode(text)),
    }
}

/// `str(UnicodeDecodeError(codec, data, start, end, reason))`
pub fn decode_error_message(codec: &str, data: &[u8], start: usize, end: usize, reason: &str) -> String {
    if start < data.len() && end == start + 1 {
        format!("'{}' codec can't decode byte 0x{:02x} in position {}: {}", codec, data[start], start, reason)
    } else {
        format!("'{}' codec can't decode bytes in position {}-{}: {}", codec, start, end as isize - 1, reason)
    }
}

/// `str(UnicodeEncodeError(codec, text, start, end, reason))`
pub fn encode_error_message(codec: &str, text: &[u32], start: usize, end: usize, reason: &str) -> String {
    if start < text.len() && end == start + 1 {
        let c = text[start];
        let shown = if c <= 0xFF {
            format!("\\x{:02x}", c)
        } else if c <= 0xFFFF {
            format!("\\u{:04x}", c)
        } else {
            format!("\\U{:08x}", c)
        };
        format!("'{}' codec can't encode character '{}' in position {}: {}", codec, shown, start, reason)
    } else {
        format!("'{}' codec can't encode characters in position {}-{}: {}", codec, start, end as isize - 1, reason)
    }
}

/// What the error handler of a decoder does with the bytes `data[start..end]`: the
/// replacement goes to `out`, and the result is the position where decoding resumes.
pub fn decode_error(
    codec: &str,
    data: &[u8],
    start: usize,
    end: usize,
    reason: &str,
    handler: Handler,
    out: &mut Text,
) -> Result<usize> {
    let fail = || Error::Value(decode_error_message(codec, data, start, end, reason));
    match handler {
        Handler::Strict => Err(fail()),
        Handler::Ignore => Ok(end),
        Handler::Replace => {
            out.push(0xFFFD);
            Ok(end)
        }
        Handler::XmlRef => Err(Error::Type("don't know how to handle UnicodeDecodeError in error callback".into())),
        Handler::Backslash => {
            for b in &data[start..end] {
                out.extend(format!("\\x{:02x}", b).chars().map(|c| c as u32));
            }
            Ok(end)
        }
        Handler::Surrogate => {
            let mut consumed = 0;
            while consumed < 4 && start + consumed < end {
                let b = data[start + consumed];
                if b < 128 {
                    break;
                }
                out.push(0xDC00 + b as u32);
                consumed += 1;
            }
            if consumed == 0 {
                return Err(fail());
            }
            Ok(start + consumed)
        }
    }
}

/// What the error handler of an encoder makes of the characters `text[start..end]`.
pub enum Rescue {
    /// Text that the codec has to encode in place of the characters.
    Text(Text),
    /// Bytes that go to the output as they are.
    Bytes(Vec<u8>),
}

/// Calls the error handler of an encoder for the handlers other than `ignore` and `replace`,
/// which every codec implements in its own way. The position where encoding resumes is `end`.
pub fn encode_error(codec: &str, text: &[u32], start: usize, end: usize, reason: &str, handler: Handler) -> Result<Rescue> {
    let fail = || Error::Value(encode_error_message(codec, text, start, end, reason));
    let run = &text[start..end];
    let ascii = |s: String| Rescue::Text(s.chars().map(|c| c as u32).collect());
    Ok(match handler {
        Handler::Strict => return Err(fail()),
        Handler::Ignore => Rescue::Text(Vec::new()),
        Handler::Replace => Rescue::Text(vec![b'?' as u32; run.len()]),
        Handler::XmlRef => ascii(run.iter().map(|c| format!("&#{};", c)).collect()),
        Handler::Backslash => ascii(
            run.iter()
                .map(|c| match *c {
                    c if c <= 0xFF => format!("\\x{:02x}", c),
                    c if c <= 0xFFFF => format!("\\u{:04x}", c),
                    c => format!("\\U{:08x}", c),
                })
                .collect(),
        ),
        Handler::Surrogate => {
            let mut bytes = Vec::with_capacity(run.len());
            for c in run {
                if !(0xDC80..=0xDCFF).contains(c) {
                    return Err(fail());
                }
                bytes.push((c - 0xDC00) as u8);
            }
            Rescue::Bytes(bytes)
        }
    })
}
