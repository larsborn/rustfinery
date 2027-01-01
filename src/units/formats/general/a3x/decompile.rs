//! The decompiler of AutoIt bytecode: `a3x_decompile` and `_Operands`.
//!
//! The reference builds Python strings, which can hold lone surrogates: a string operand is a
//! sequence of UTF-16 code units that are read one by one. Here such a code unit is stored as a
//! character of the range `U+10F800..U+10FFFF`, and a line that contains one cannot be encoded,
//! as in the reference.

use std::collections::HashMap;
use std::sync::OnceLock;

use super::tables::{A3X_APICALLS, A3X_KEYWORDS};
use crate::error::{Error, Result};
use crate::structures::StructReader;

#[path = "../../../../scripts/au3/functions.rs"]
#[allow(dead_code)]
mod au3functions;

const SURROGATE_BASE: u32 = 0x10F800;

/// Python's `chr` for a code unit, with surrogates stored in the private range.
fn chr(code: u32) -> char {
    if (0xD800..0xE000).contains(&code) {
        char::from_u32(SURROGATE_BASE + code - 0xD800).unwrap()
    } else {
        char::from_u32(code).unwrap_or('\u{FFFD}')
    }
}

/// Whether the text holds a character that stands for a lone surrogate.
pub fn has_surrogate(text: &str) -> bool {
    text.chars().any(|c| c as u32 >= SURROGATE_BASE)
}

/// `_PRETTY`: lowercase names and the spelling that the decompiler prints for them.
fn pretty_table() -> &'static HashMap<String, &'static str> {
    static TABLE: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = HashMap::new();
        for name in A3X_APICALLS {
            table.insert(name.to_ascii_lowercase(), *name);
        }
        for name in au3functions::AUTOIT_FUNCTIONS {
            table.insert(name.to_lowercase(), *name);
        }
        for name in A3X_KEYWORDS {
            table.insert(name.to_ascii_lowercase(), *name);
        }
        table
    })
}

/// `_pretty`: the lookup folds ASCII letters only.
fn pretty(name: String) -> String {
    match pretty_table().get(&name.to_ascii_lowercase()) {
        Some(spelling) => spelling.to_string(),
        None => name,
    }
}

/// `a3x_number_representation`
fn number_representation(value: Number) -> String {
    match value {
        Number::Int(i) => i.to_string(),
        Number::Float(f) if f.is_nan() || f.is_infinite() => {
            let rep: String = f.to_bits().to_be_bytes().iter().map(|b| format!("{:02X}", b)).collect();
            format!("Dec(\"{}\", 3)", rep)
        }
        Number::Float(f) => crate::value::float_repr(f),
    }
}

#[derive(Clone, Copy)]
enum Number {
    Int(i128),
    Float(f64),
}

fn eof<T>(e: crate::structures::ReadError) -> Result<T> {
    Err(e.into())
}

/// `A3xReader.read_length_prefixed_string`
fn read_length_prefixed_string(reader: &mut StructReader) -> Result<String> {
    let length = reader.i32()?;
    let mut out = String::new();
    for _ in 0..length.max(0) {
        let unit = match reader.u16() {
            Ok(unit) => unit,
            Err(e) => return eof(e),
        };
        out.push(chr(((unit as u32) ^ (length as u32)) & 0xFFFF));
    }
    Ok(out)
}

/// What the bytecode of one opcode below `0x40` becomes: `_Operands.__missing__`.
fn operand(opcode: u8, reader: &mut StructReader, tokens: &mut [String]) -> Result<String> {
    let number = match opcode {
        0x00 => {
            let index = reader.u32()? as usize;
            return A3X_KEYWORDS
                .get(index)
                .map(|k| k.to_string())
                .ok_or_else(|| Error::Index("list index out of range".into()));
        }
        0x01 => {
            let index = reader.u32()? as usize;
            let name = A3X_APICALLS.get(index).ok_or_else(|| Error::Index("list index out of range".into()))?;
            return Ok(pretty(name.to_string()));
        }
        0x05 => Number::Int(reader.i32()? as i128),
        0x10 => Number::Int(reader.i64()? as i128),
        0x20 => Number::Float(reader.f64()?),
        0x30 | 0x31 | 0x34 | 0x37 => return Ok(pretty(read_length_prefixed_string(reader)?)),
        0x32 => return Ok(format!("@{}", pretty(read_length_prefixed_string(reader)?))),
        0x33 => return Ok(format!("${}", pretty(read_length_prefixed_string(reader)?))),
        0x35 => return Ok(format!(".{}", pretty(read_length_prefixed_string(reader)?))),
        0x36 => {
            let string = read_length_prefixed_string(reader)?;
            return Ok(format!("\"{}\"", string.replace('"', "\"\"")));
        }
        _ => return Err(Error::Key(format!("{}", opcode))),
    };
    let negative = match number {
        Number::Int(i) => i < 0,
        Number::Float(f) => f < 0.0,
    };
    let number = if negative && tokens.last().map(String::as_str) == Some("+") {
        *tokens.last_mut().unwrap() = "-".to_string();
        match number {
            Number::Int(i) => Number::Int(-i),
            Number::Float(f) => Number::Float(-f),
        }
    } else {
        number
    };
    Ok(number_representation(number))
}

/// The fixed text of an opcode from `0x40` on.
fn symbol(opcode: u8) -> Option<&'static str> {
    Some(match opcode {
        0x40 => ",",
        0x41 => "=",
        0x42 => ">",
        0x43 => "<",
        0x44 => "<>",
        0x45 => ">=",
        0x46 => "<=",
        0x47 => "(",
        0x48 => ")",
        0x49 => "+",
        0x4a => "-",
        0x4b => "/",
        0x4c => "*",
        0x4d => "&",
        0x4e => "[",
        0x4f => "]",
        0x50 => "==",
        0x51 => "^",
        0x52 => "+=",
        0x53 => "-=",
        0x54 => "/=",
        0x55 => "*=",
        0x56 => "&=",
        0x57 => "?",
        0x58 => ":",
        _ => return None,
    })
}

fn is_operand(opcode: u8) -> bool {
    matches!(opcode, 0x00 | 0x01 | 0x05 | 0x10 | 0x20 | 0x30..=0x37)
}

/// `str.isalnum` for one character.
// Rust's classification differs from Python's for some characters outside of ASCII, such as
// combining marks (the Unicode tables of `scripts::base::pystr` are not compiled with the
// feature `formats`); this only matters for crafted bytecode.
fn is_alnum(c: char) -> bool {
    (c as u32) < SURROGATE_BASE && c.is_alphanumeric()
}

const BLOCK_ENDS: &[&str] = &["endfunc", "endif", "endselect", "endswitch", "endwith", "next", "until", "wend"];

/// The decompiler: produces the lines of the script with their indentation, one at a time.
pub struct Decompiler<'a> {
    reader: StructReader<'a>,
    num_lines: u64,
    line: u64,
    tokens: Vec<String>,
    expected: Vec<&'static str>,
    pending: Option<(usize, String)>,
    done: bool,
}

/// `_PRETTY[expected]` for the terminators that the decompiler expects.
fn spelling(terminator: &str) -> &'static str {
    pretty_table().get(terminator).copied().unwrap_or("")
}

impl<'a> Decompiler<'a> {
    pub fn new(bytecode: &'a [u8]) -> Result<Decompiler<'a>> {
        let mut reader = StructReader::new(bytecode);
        let num_lines = reader.u32()? as u64;
        Ok(Decompiler { reader, num_lines, line: 0, tokens: Vec::new(), expected: Vec::new(), pending: None, done: false })
    }

    fn unexpected(&self, expected: &str) -> Error {
        Error::Value(format!("Unexpected {} in line {}{}.", self.tokens[0], self.line, expected))
    }

    /// The next line and its indentation, `None` at the end.
    fn step(&mut self) -> Result<Option<(usize, String)>> {
        if let Some(line) = self.pending.take() {
            return Ok(Some(line));
        }
        if self.done {
            return Ok(None);
        }
        while self.line < self.num_lines && !self.reader.eof() {
            let opcode = self.reader.u8()?;
            if opcode != 0x7f {
                let token = if is_operand(opcode) {
                    operand(opcode, &mut self.reader, &mut self.tokens)?
                } else {
                    match symbol(opcode) {
                        Some(s) => s.to_string(),
                        None => return Err(Error::Key(format!("{}", opcode))),
                    }
                };
                self.tokens.push(token);
                continue;
            }
            if self.tokens.is_empty() {
                continue;
            }
            let mut indent = self.expected.len() as isize;
            let lt: Vec<String> = self.tokens.iter().map(|t| t.to_ascii_lowercase()).collect();
            let first = lt[0].as_str();
            let last = lt[lt.len() - 1].as_str();
            if first == "if" && last == "then" {
                self.expected.push("endif");
            } else if first == "else" {
                if self.expected.last() != Some(&"endif") {
                    return Err(self.unexpected(""));
                }
                indent -= 1;
            } else if first == "case" {
                if !self.expected.last().is_some_and(|t| t.starts_with("ends")) {
                    return Err(self.unexpected(""));
                }
                indent -= 1;
            } else if first == "while" {
                self.expected.push("wend");
            } else if first == "do" {
                self.expected.push("until");
            } else if first == "for" {
                self.expected.push("next");
            } else if first == "select" {
                self.expected.push("endselect");
            } else if first == "switch" {
                self.expected.push("endswitch");
            } else if first == "func" || (lt.len() >= 2 && first == "volatile" && lt[1] == "func") {
                self.expected.push("endfunc");
            } else if first == "with" {
                self.expected.push("endwith");
            } else if BLOCK_ENDS.contains(&first) {
                let expected = self.expected.pop();
                if Some(first) != expected {
                    let hint = match expected {
                        Some(e) => format!(", expected {}", spelling(e)),
                        None => String::new(),
                    };
                    return Err(self.unexpected(&hint));
                }
                indent -= 1;
            }
            let mut output = String::new();
            for (k, token) in self.tokens.iter().enumerate() {
                let mut space = k > 0;
                space = space && !")],".contains(token.as_str());
                if space && "([".contains(token.as_str()) {
                    match self.tokens[k - 1].chars().last() {
                        Some(c) => space = !is_alnum(c),
                        None => return Err(Error::Index("string index out of range".into())),
                    }
                }
                space = space && !"([".contains(self.tokens[k - 1].as_str());
                space = space && !token.starts_with('.');
                if space {
                    output.push(' ');
                }
                output.push_str(token);
            }
            let line = (indent.max(0) as usize, output);
            self.line += 1;
            self.tokens.clear();
            if indent == 0 && !self.expected.is_empty() {
                self.pending = Some(line);
                return Ok(Some((0, String::new())));
            }
            return Ok(Some(line));
        }
        self.done = true;
        if !self.expected.is_empty() {
            return Err(Error::Value("Script truncated.".into()));
        }
        Ok(None)
    }
}

impl Iterator for Decompiler<'_> {
    type Item = Result<(usize, String)>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.step() {
            Ok(Some(line)) => Some(Ok(line)),
            Ok(None) => None,
            Err(e) => {
                self.done = true;
                self.pending = None;
                Some(Err(e))
            }
        }
    }
}
