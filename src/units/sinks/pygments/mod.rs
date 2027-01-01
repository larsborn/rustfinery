//! A port of the parts of Pygments 2.21.1 that the `hl` units use.
//!
//! The lexers are data: `conformance/tools/pygments_dump.py` imports every lexer class of
//! Pygments and writes its processed token table into `data/pygments.json.z`, which `data`
//! loads and `engine` runs like `RegexLexer` does. The regular expressions are str patterns;
//! they run on `ure`, an adaptation of `crate::pyre` to code points. Lexers and callbacks that
//! are Python code are ported by hand in `lexers`; the others fail with `NotImplemented`.
//! `analyse` has the `analyse_text` functions for `guess_lexer`, `format` the formatters.

pub mod analyse;
pub mod data;
pub mod engine;
pub mod format;
pub mod lexers;
pub mod token;
pub mod ure;

use crate::error::{Error, Result};
use data::data;
pub use engine::{Lexer, Tok};
use format::Formatter;
use token::TokenType;

/// `ClassNotFound`.
pub fn class_not_found(message: String) -> Error {
    Error::Value(message)
}

/// `pygments.util.guess_decode`: UTF-8, then the preferred encoding of the locale, then
/// Latin-1. The locale encoding is taken to be cp1252, the one of the reference environment.
pub fn guess_decode(data: &[u8]) -> Vec<u32> {
    if let Ok(text) = std::str::from_utf8(data) {
        return ure::codepoints(text);
    }
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        if (0x80..0xA0).contains(&b) {
            match CP1252[(b - 0x80) as usize] {
                0 => return data.iter().map(|b| *b as u32).collect(),
                c => out.push(c as u32),
            }
        } else {
            out.push(b as u32);
        }
    }
    out
}

const CP1252: [u16; 32] = [
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC,
    0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
];

/// `get_lexer_by_name(alias)`.
pub fn get_lexer_by_name(alias: &str) -> Result<Lexer> {
    if alias.is_empty() {
        return Err(class_not_found(format!("no lexer for alias {:?} found", alias)));
    }
    let lower = ure::uni::str_lower(alias);
    for (key, _, aliases) in &data().mapping {
        if aliases.iter().any(|a| *a == lower) {
            return Lexer::new(key, Vec::new());
        }
    }
    Err(class_not_found(format!("no lexer for alias '{}' found", alias)))
}

/// `Lexer.get_tokens` for a byte string, which is decoded with `guess_decode`. A byte order
/// mark is kept, as in Pygments.
pub fn lex_bytes(lexer: &Lexer, data: &[u8]) -> Result<Vec<(TokenType, String)>> {
    let text = guess_decode(data);
    lexers::reset_class_state();
    let text = lexer.preprocess_decoded(&text)?;
    Ok(lexer.get_tokens_unprocessed(&text, None)?.into_iter().map(|(_, t, v)| (t, v)).collect())
}

/// `highlight(code, lexer, formatter)` for a byte string.
pub fn highlight(data: &[u8], lexer: &Lexer, formatter: &Formatter) -> Result<String> {
    let tokens = lex_bytes(lexer, data)?;
    formatter.format(&tokens)
}

/// `guess_lexer(text)` for a byte string.
pub fn guess_lexer(data: &[u8]) -> Result<Lexer> {
    let text = guess_decode(data);
    analyse::guess_lexer(&text)
}

/// `get_lexer_for_mimetype(mime)`.
pub fn get_lexer_for_mimetype(mime: &str) -> Result<Lexer> {
    let d = data();
    for (key, _, _) in &d.mapping {
        if d.class(key).is_some_and(|c| c.mimetypes.iter().any(|m| m == mime)) {
            return Lexer::new(key, Vec::new());
        }
    }
    Err(class_not_found(format!("no lexer for mimetype '{}' found", mime)))
}

/// `re.escape` for a str pattern.
pub fn re_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        if "()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
