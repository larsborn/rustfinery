//! `struct`: parses structured binary data into meta variables.
//!
//! A port of `refinery.units.pattern.struct_parser`. The reader in this file is the part of
//! `StructReaderBits` that the unit uses: it reads bit fields of any size, reads bytes at a
//! position that is not byte-aligned, and unpacks formats of the Python `struct` module with
//! native sizes and alignment (those of 64-bit Windows, which is where the reference runs).

use std::ops::Range;

use num_bigint::{BigInt, Sign};
use num_integer::Integer;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::multibin::{self, Delayed, HVal, Kind, NumSeq};
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::format::{self, pyformat, Formatter, Positional};
use crate::meta;
use crate::pyexpr;
use crate::structures::{decode_utf16le, format_uuid, half_to_f64, signed};
use crate::unit::{Out, Unit};
use crate::value::{self, Value};

/// The name under which an output format refers to the default output of a record.
const REST_MARKER: &str = "#";

/// Why reading a record stopped: Python's `EOFError` ends the parsing without an error, every
/// other exception is an error of the unit.
enum Fail {
    Eof,
    Error(Error),
}

impl From<Error> for Fail {
    fn from(error: Error) -> Fail {
        Fail::Error(error)
    }
}

type Read<T> = std::result::Result<T, Fail>;

// ---------------------------------------------------------------------------------------------
// string.Formatter.parse
// ---------------------------------------------------------------------------------------------

struct Field {
    name: String,
    spec: String,
    conversion: Option<char>,
}

/// One item of what `string.Formatter.parse` yields: literal text and the field that follows.
struct Piece {
    literal: String,
    field: Option<Field>,
}

/// A port of the markup iterator behind `string.Formatter.parse`. Like the generator in Python
/// it reports a syntax error only when it arrives at it.
struct Markup {
    chars: Vec<char>,
    pos: usize,
}

fn syntax(message: &str) -> Error {
    Error::Value(message.to_string())
}

impl Markup {
    fn new(spec: &str) -> Markup {
        Markup { chars: spec.chars().collect(), pos: 0 }
    }

    fn next(&mut self) -> Option<Result<Piece>> {
        if self.pos >= self.chars.len() {
            return None;
        }
        let result = self.item();
        if result.is_err() {
            self.pos = self.chars.len();
        }
        Some(result)
    }

    fn item(&mut self) -> Result<Piece> {
        let chars = &self.chars;
        let end = chars.len();
        let mut pos = self.pos;
        let start = pos;
        let mut c = '\0';
        let mut markup = false;
        while pos < end {
            c = chars[pos];
            pos += 1;
            if c == '{' || c == '}' {
                markup = true;
                break;
            }
        }
        let at_end = pos >= end;
        let mut len = pos - start;
        if markup && c == '}' && (at_end || chars[pos] != '}') {
            return Err(syntax("Single '}' encountered in format string"));
        }
        if markup && at_end && c == '{' {
            return Err(syntax("Single '{' encountered in format string"));
        }
        if markup && !at_end {
            if chars[pos] == c {
                pos += 1;
                markup = false;
            } else {
                len -= 1;
            }
        }
        let literal: String = chars[start..start + len].iter().collect();
        if !markup {
            self.pos = pos;
            return Ok(Piece { literal, field: None });
        }
        // The field name ends at the end of the string, or at one of the characters }:!
        let name_start = pos;
        c = '\0';
        while pos < end {
            c = chars[pos];
            pos += 1;
            match c {
                '{' => return Err(syntax("unexpected '{' in field name")),
                '[' => {
                    while pos < end && chars[pos] != ']' {
                        pos += 1;
                    }
                }
                '}' | ':' | '!' => break,
                _ => {}
            }
        }
        if !matches!(c, '}' | ':' | '!') {
            return Err(syntax("expected '}' before end of string"));
        }
        let name: String = chars[name_start..pos - 1].iter().collect();
        let mut conversion = None;
        let mut spec = String::new();
        if c == '!' || c == ':' {
            let mut closed = false;
            if c == '!' {
                if pos >= end {
                    return Err(syntax("end of string while looking for conversion specifier"));
                }
                conversion = Some(chars[pos]);
                pos += 1;
                if pos < end {
                    c = chars[pos];
                    pos += 1;
                    if c == '}' {
                        closed = true;
                    } else if c != ':' {
                        return Err(syntax("expected ':' after conversion specifier"));
                    }
                }
            }
            if !closed {
                let spec_start = pos;
                let mut count = 1;
                let mut spec_end = None;
                while pos < end {
                    c = chars[pos];
                    pos += 1;
                    if c == '{' {
                        count += 1;
                    } else if c == '}' {
                        count -= 1;
                        if count == 0 {
                            spec_end = Some(pos - 1);
                            break;
                        }
                    }
                }
                let spec_end = spec_end.ok_or_else(|| syntax("unmatched '{' in format spec"))?;
                spec = chars[spec_start..spec_end].iter().collect();
            }
        }
        self.pos = pos;
        Ok(Piece { literal, field: Some(Field { name, spec, conversion }) })
    }
}

/// Python's `template.format_map({'c': code, 'n': n})`, which names the fields that have no name.
fn format_map(template: &str, code: char, n: usize) -> Result<String> {
    let mut out = String::new();
    let mut markup = Markup::new(template);
    while let Some(piece) = markup.next() {
        let piece = piece?;
        out.push_str(&piece.literal);
        let Some(field) = piece.field else { continue };
        let spec = if field.spec.contains('{') { format_map(&field.spec, code, n)? } else { field.spec.clone() };
        let text = match field.name.as_str() {
            "c" => Some(code.to_string()),
            "n" => None,
            "" => return Err(Error::Value("Format string contains positional fields".into())),
            other => return Err(Error::Key(value::str_repr(other))),
        };
        let text = match (field.conversion, text) {
            (None, text) => text,
            (Some('s'), text) => Some(text.unwrap_or_else(|| n.to_string())),
            (Some('r') | Some('a'), text) => Some(text.map_or_else(|| n.to_string(), |t| value::str_repr(&t))),
            (Some(other), _) => {
                return Err(Error::Value(format!("Unknown conversion specifier {}", other)));
            }
        };
        out.push_str(&match text {
            Some(text) => pyformat::format_str(&text, &spec)?,
            None => pyformat::format_int(&BigInt::from(n), &spec)?,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// The struct module
// ---------------------------------------------------------------------------------------------

fn struct_error(message: &str) -> Error {
    Error::Value(message.to_string())
}

/// One format character of a `struct` format with its repeat count and where its data starts.
struct Code {
    code: char,
    count: usize,
    offset: usize,
}

/// The size of the data of a format character, or nothing if it does not exist in this mode.
fn code_size(code: char, native: bool) -> Option<usize> {
    Some(match code {
        'x' | 'c' | 'b' | 'B' | '?' | 's' | 'p' => 1,
        'h' | 'H' | 'e' => 2,
        'i' | 'I' | 'l' | 'L' | 'f' => 4,
        'q' | 'Q' | 'd' => 8,
        // These exist with native sizes only; they have 8 bytes on 64-bit Windows.
        'n' | 'N' | 'P' if native => 8,
        _ => return None,
    })
}

/// A port of `prepare_s` in the `struct` module: the items of a format and its total size.
fn layout(format: &str, native: bool) -> Result<(Vec<Code>, usize)> {
    let too_long = || struct_error("total struct size too long");
    let chars: Vec<char> = format.chars().collect();
    let mut items = Vec::new();
    let mut size = 0usize;
    let mut k = 0;
    while k < chars.len() {
        let mut c = chars[k];
        k += 1;
        if matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r') {
            continue;
        }
        let mut count = 1usize;
        if let Some(digit) = c.to_digit(10) {
            count = digit as usize;
            loop {
                match chars.get(k) {
                    None => return Err(struct_error("repeat count given without format specifier")),
                    Some(next) => {
                        c = *next;
                        k += 1;
                        match c.to_digit(10) {
                            Some(digit) => {
                                count = count
                                    .checked_mul(10)
                                    .and_then(|n| n.checked_add(digit as usize))
                                    .ok_or_else(too_long)?;
                            }
                            None => break,
                        }
                    }
                }
            }
        }
        let item = code_size(c, native).ok_or_else(|| struct_error("bad char in struct format"))?;
        if native && item > 1 && size % item != 0 {
            size = size.checked_add(item - size % item).ok_or_else(too_long)?;
        }
        items.push(Code { code: c, count, offset: size });
        size = count.checked_mul(item).and_then(|n| size.checked_add(n)).ok_or_else(too_long)?;
        if size > isize::MAX as usize {
            return Err(too_long());
        }
    }
    Ok((items, size))
}

fn unsigned(data: &[u8], big: bool) -> u64 {
    let mut value = 0u64;
    if big {
        for b in data {
            value = value << 8 | *b as u64;
        }
    } else {
        for b in data.iter().rev() {
            value = value << 8 | *b as u64;
        }
    }
    value
}

/// `struct.unpack` for a format that was laid out by `layout`.
fn unpack(items: &[Code], data: &[u8], big: bool, native: bool, out: &mut Vec<Value>) {
    for item in items {
        let size = code_size(item.code, native).unwrap_or(1);
        match item.code {
            'x' => {}
            's' => out.push(Value::Bytes(data[item.offset..item.offset + item.count].to_vec())),
            'p' => {
                let field = &data[item.offset..item.offset + item.count];
                let length = field.first().map_or(0, |b| *b as usize).min(item.count.saturating_sub(1));
                out.push(Value::Bytes(field.get(1..1 + length).unwrap_or(b"").to_vec()));
            }
            code => {
                for k in 0..item.count {
                    let at = item.offset + k * size;
                    let raw = &data[at..at + size];
                    out.push(match code {
                        'c' => Value::Bytes(raw.to_vec()),
                        '?' => Value::Bool(raw[0] != 0),
                        'e' => Value::Float(half_to_f64(unsigned(raw, big) as u16)),
                        'f' => Value::Float(f32::from_bits(unsigned(raw, big) as u32) as f64),
                        'd' => Value::Float(f64::from_bits(unsigned(raw, big))),
                        'b' | 'h' | 'i' | 'l' | 'q' | 'n' => Value::int(signed(unsigned(raw, big), size as u32 * 8)),
                        _ => Value::int(unsigned(raw, big)),
                    });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// StructReaderBits
// ---------------------------------------------------------------------------------------------

/// A part of a format for `read_struct`.
enum Part {
    /// Characters for the `struct` module.
    Run(String),
    /// One of the letters that the reader adds, with its repeat count.
    Custom(usize, char),
    /// The marker that peeks the next value.
    Peek,
}

/// Python's `re.split(r'(\d*[auwgk]|:)', spec)` without the empty parts.
fn split_format(spec: &str) -> Vec<Part> {
    let chars: Vec<char> = spec.chars().collect();
    let mut parts = Vec::new();
    let mut run = String::new();
    let mut k = 0;
    while k < chars.len() {
        let mut j = k;
        while j < chars.len() && chars[j].is_ascii_digit() {
            j += 1;
        }
        let special = match chars.get(j) {
            Some(c) if "auwgk".contains(*c) => {
                let digits: String = chars[k..j].iter().collect();
                let count = if digits.is_empty() { 1 } else { digits.parse::<usize>().unwrap_or(usize::MAX) };
                k = j + 1;
                Some(Part::Custom(count, *c))
            }
            _ if chars[k] == ':' => {
                k += 1;
                Some(Part::Peek)
            }
            _ => None,
        };
        match special {
            Some(part) => {
                if !run.is_empty() {
                    parts.push(Part::Run(std::mem::take(&mut run)));
                }
                parts.push(part);
            }
            None => {
                run.push(chars[k]);
                k += 1;
            }
        }
    }
    if !run.is_empty() {
        parts.push(Part::Run(run));
    }
    parts
}

/// The state of a `StructReaderBits`; the data that it reads is passed to each method.
struct Reader {
    cursor: usize,
    /// The bits of the last byte that were not consumed yet, and how many there are.
    bbits: u8,
    nbits: usize,
    bigendian: bool,
}

impl Reader {
    fn remaining_bytes(&self, buf: &[u8]) -> usize {
        buf.len().saturating_sub(self.cursor)
    }

    fn remaining_bits(&self, buf: &[u8]) -> usize {
        8 * self.remaining_bytes(buf) + self.nbits
    }

    /// The position of the reader in bits.
    fn bit_cursor(&self) -> usize {
        8 * self.cursor - self.nbits
    }

    /// Moves the cursor, which empties the bit buffer.
    fn seek(&mut self, buf: &[u8], offset: usize) {
        self.bbits = 0;
        self.nbits = 0;
        self.cursor = offset.min(buf.len());
    }

    /// Empties the bit buffer and moves the cursor forward to a multiple of the block size.
    fn byte_align(&mut self, buf: &[u8], blocksize: &BigInt) {
        self.bbits = 0;
        self.nbits = 0;
        let cursor = BigInt::from(self.cursor);
        let step = (-&cursor).mod_floor(blocksize);
        if !step.is_zero() {
            let target = cursor + step;
            self.cursor = if target.is_negative() { 0 } else { target.to_usize().map_or(buf.len(), |t| t.min(buf.len())) };
        }
    }

    /// Reads up to `size` bytes, or everything that is left; the bit buffer is ignored.
    fn read<'a>(&mut self, buf: &'a [u8], size: Option<usize>, peek: bool) -> &'a [u8] {
        let start = self.cursor.min(buf.len());
        let end = match size {
            None => buf.len(),
            Some(size) => start.saturating_add(size).min(buf.len()),
        };
        if !peek {
            self.cursor = end;
        }
        &buf[start..end]
    }

    fn read_exactly<'a>(&mut self, buf: &'a [u8], size: usize, peek: bool) -> Read<&'a [u8]> {
        if self.nbits != 0 {
            return Err(Error::Value("The bit buffer is not empty.".into()).into());
        }
        let data = self.read(buf, Some(size), peek);
        if data.len() < size {
            return Err(Fail::Eof);
        }
        Ok(data)
    }

    /// Reads an integer of `size` bits.
    fn read_integer(&mut self, buf: &[u8], size: usize, peek: bool) -> Read<BigInt> {
        let nbits = self.nbits;
        if size < nbits {
            let new_count = nbits - size;
            let result;
            if self.bigendian {
                result = self.bbits >> new_count;
                if !peek {
                    self.bbits ^= result << new_count;
                }
            } else {
                result = self.bbits & ((1u8 << size) - 1);
                if !peek {
                    self.bbits >>= size;
                }
            }
            if !peek {
                self.nbits = new_count;
            }
            return Ok(BigInt::from(result));
        }
        let needed = size - nbits;
        let mut bytecount = needed / 8;
        let mut rest = needed % 8;
        if rest != 0 {
            bytecount += 1;
            rest = 8 - rest;
        }
        let bb = self.read(buf, Some(bytecount), true);
        if bb.len() != bytecount {
            return Err(Fail::Eof);
        }
        if !peek {
            self.cursor += bytecount;
        }
        let mut result =
            if self.bigendian { BigInt::from_bytes_be(Sign::Plus, bb) } else { BigInt::from_bytes_le(Sign::Plus, bb) };
        if nbits != 0 || rest != 0 {
            let excess;
            if self.bigendian {
                excess = &result & BigInt::from((1u32 << rest) - 1);
                result >>= rest;
                result ^= BigInt::from(self.bbits) << needed;
            } else {
                excess = &result >> needed;
                result ^= &excess << needed;
                result <<= nbits;
                result |= BigInt::from(self.bbits);
            }
            if !peek {
                self.nbits = rest;
                self.bbits = excess.to_u8().unwrap_or(0);
            }
        }
        Ok(result)
    }

    /// Reads `size` bytes starting at the current bit.
    fn read_bytes(&mut self, buf: &[u8], size: usize, peek: bool) -> Read<Vec<u8>> {
        if self.nbits == 0 {
            return self.read_exactly(buf, size, peek).map(<[u8]>::to_vec);
        }
        if size > self.remaining_bytes(buf) {
            return Err(Fail::Eof);
        }
        let value = self.read_integer(buf, size * 8, peek)?;
        Ok(value::int_to_bytes(&value, size, self.bigendian, false)?)
    }

    /// Reads up to the next terminator whose distance from the cursor is a multiple of the
    /// alignment, and moves the cursor behind it.
    fn read_terminated(&mut self, buf: &[u8], terminator: &[u8], alignment: usize) -> Read<Vec<u8>> {
        let pos = self.cursor;
        let mut from = pos;
        loop {
            let found = buf.get(from..).and_then(|tail| tail.windows(terminator.len()).position(|w| w == terminator));
            let Some(end) = found.map(|p| p + from) else { return Err(Fail::Eof) };
            if (end - pos) % alignment == 0 {
                let result = self.read_exactly(buf, end - pos, false)?.to_vec();
                self.cursor += terminator.len();
                return Ok(result);
            }
            from = end + 1;
        }
    }

    /// Reads the bytes that a run of `struct` format characters describes and unpacks them.
    fn unpack_run(&mut self, buf: &[u8], byteorder: char, run: &str, out: &mut Vec<Value>) -> Read<()> {
        let native = byteorder == '@';
        let (items, size) = layout(run, native)?;
        let data = self.read_bytes(buf, size, false)?;
        unpack(&items, &data, matches!(byteorder, '>' | '!'), native, out);
        Ok(())
    }

    /// A port of `StructReader.read_struct`.
    fn read_struct(&mut self, buf: &[u8], spec: &str, peek: bool) -> Read<Vec<Value>> {
        let mut chars = spec.chars();
        let Some(first) = chars.next() else { return Err(Error::Value("no format specified".into()).into()) };
        let (byteorder, spec) = if "<!=@>".contains(first) {
            (first, chars.as_str())
        } else {
            (if self.bigendian { '>' } else { '<' }, spec)
        };
        let mut data = Vec::new();
        let current_cursor = self.cursor;
        let mut peek_next = false;
        for part in split_format(spec) {
            match part {
                Part::Peek => peek_next = true,
                Part::Custom(count, code) => {
                    let before = self.cursor;
                    for _ in 0..count {
                        data.push(match code {
                            'a' => Value::Bytes(self.read_terminated(buf, b"\0", 1)?),
                            'u' => Value::Bytes(self.read_terminated(buf, b"\0\0", 2)?),
                            'w' => {
                                let raw = self.read_terminated(buf, b"\0\0", 2)?;
                                Value::Str(decode_utf16le(&raw).map_err(Error::from)?)
                            }
                            'g' => {
                                let b = self.read_bytes(buf, 16, false)?;
                                Value::Str(format_uuid(&[
                                    b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12],
                                    b[13], b[14], b[15],
                                ]))
                            }
                            _ => Value::Int(self.read_7bit_encoded_int(buf)?),
                        });
                    }
                    if peek_next {
                        self.seek(buf, before);
                        peek_next = false;
                    }
                }
                Part::Run(run) => {
                    let before = self.cursor;
                    let mut rest = run.as_str();
                    if peek_next {
                        // The first format character with its repeat count: `\s*(\d*\S)`.
                        let start = rest.len() - rest.trim_start().len();
                        let body = &rest[start..];
                        let digits = body.chars().take_while(char::is_ascii_digit).count();
                        let length = match body[digits..].chars().next() {
                            Some(c) => Some(digits + c.len_utf8()),
                            None if digits > 0 => Some(digits),
                            None => None,
                        };
                        if let Some(length) = length {
                            self.unpack_run(buf, byteorder, &body[..length], &mut data)?;
                            self.seek(buf, before);
                            peek_next = false;
                            rest = &body[length..];
                        }
                    }
                    if !rest.is_empty() {
                        self.unpack_run(buf, byteorder, rest, &mut data)?;
                    }
                }
            }
        }
        if peek_next {
            return Err(Error::Value(format!(
                "The format string {} ends with a dangling peek marker.",
                value::str_repr(spec)
            ))
            .into());
        }
        if peek {
            self.seek(buf, current_cursor);
        }
        Ok(data)
    }

    /// Reads an integer that is stored in groups of seven bits. The bytes are taken at the
    /// cursor: the bit buffer is ignored, as it is in the reference implementation.
    fn read_7bit_encoded_int(&mut self, buf: &[u8]) -> Read<BigInt> {
        let mut value = BigInt::zero();
        let mut shift = 0usize;
        loop {
            let Some(b) = buf.get(self.cursor).copied() else { return Err(Fail::Eof) };
            self.cursor += 1;
            if self.bigendian {
                value <<= 7;
                value |= BigInt::from(b & 0x7F);
            } else {
                value |= BigInt::from(b & 0x7F) << shift;
            }
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Format strings with positional values
// ---------------------------------------------------------------------------------------------

/// A positional argument of a format string.
enum Slot<'a> {
    /// The data of the record, which is a part of the input.
    Full,
    Bytes(&'a [u8]),
    Value(&'a Value),
}

impl Slot<'_> {
    fn is_bytes(&self) -> bool {
        !matches!(self, Slot::Value(v) if !matches!(v, Value::Bytes(_)))
    }
}

struct Rendered {
    data: Vec<u8>,
    /// The names of the variables that the format string used.
    used: Vec<String>,
    /// Whether a field of the format string was evaluated as an expression.
    evaluated: bool,
}

/// What Python writes for a builtin that a format field names.
fn builtin_repr(name: &str) -> Option<String> {
    const FUNCTIONS: &[&str] = &[
        "abs", "aiter", "all", "anext", "any", "ascii", "bin", "breakpoint", "callable", "chr", "compile", "delattr",
        "dir", "divmod", "eval", "exec", "format", "getattr", "globals", "hasattr", "hash", "hex", "id", "input",
        "isinstance", "issubclass", "iter", "len", "locals", "max", "min", "next", "oct", "open", "ord", "pow",
        "print", "repr", "round", "setattr", "sorted", "sum", "vars",
    ];
    const CLASSES: &[&str] = &[
        "bool", "bytearray", "bytes", "classmethod", "complex", "dict", "enumerate", "filter", "float", "frozenset",
        "int", "list", "map", "memoryview", "object", "property", "range", "reversed", "set", "slice",
        "staticmethod", "str", "super", "tuple", "type", "zip",
    ];
    if FUNCTIONS.contains(&name) {
        Some(format!("<built-in function {}>", name))
    } else if CLASSES.contains(&name) {
        Some(format!("<class '{}'>", name))
    } else {
        None
    }
}

/// Rewrites a format string for `crate::format::Formatter`, whose positional arguments can only
/// be byte strings: a reference to any other positional value becomes a reference to a variable
/// that holds the value for as long as the string is formatted. On its way, it collects what
/// `LazyMetaOracle.format` reports through its `used` parameter.
struct Rewriter<'a> {
    meta: &'a meta::Meta,
    slots: &'a [Slot<'a>],
    /// The number of positional arguments that the format string can refer to.
    count: usize,
    /// Whether the variables are also given as symbols, with the rest marker among them; the
    /// last slot is then the value of that marker.
    symbols: bool,
    used: Vec<String>,
    evaluated: bool,
    /// The variables to set: the name and the positional argument or the variable to copy.
    temporary: Vec<(String, std::result::Result<usize, String>)>,
    /// The positional argument that the field at hand refers to.
    referenced: Option<usize>,
}

fn push_literal(out: &mut String, text: &str) {
    for c in text.chars() {
        if c == '{' || c == '}' {
            out.push(c);
        }
        out.push(c);
    }
}

impl Rewriter<'_> {
    fn is_symbol(&self, name: &str) -> bool {
        name == meta::INDEX || self.meta.current.contains_key(name) || self.meta.tempval.contains_key(name)
    }

    fn reference(&mut self, index: usize) -> String {
        self.referenced = Some(index);
        if self.slots[index].is_bytes() {
            return index.to_string();
        }
        let name = format!("{}{}", REST_MARKER, index);
        if !self.temporary.iter().any(|(known, _)| *known == name) {
            self.temporary.push((name.clone(), Ok(index)));
        }
        name
    }

    /// The name that the formatter has to look up for a field, or the text that replaces the
    /// field altogether.
    fn resolve(&mut self, name: &str, plain: bool) -> std::result::Result<String, String> {
        let number = pyexpr::parse_int(name, 0).ok();
        if self.symbols {
            if name == REST_MARKER {
                return Ok(self.reference(self.slots.len() - 1));
            }
            if self.is_symbol(name) {
                self.used.push(name.to_string());
                if number.is_none() {
                    return Ok(name.to_string());
                }
                // A variable whose name is a number takes precedence over the positional
                // argument with that number.
                let alias = format!("{}={}", REST_MARKER, name.trim());
                if !self.temporary.iter().any(|(known, _)| *known == alias) {
                    self.temporary.push((alias.clone(), Err(name.to_string())));
                }
                return Ok(alias);
            }
        }
        if let Some(number) = number {
            let index = if number.is_negative() { &number + BigInt::from(self.count) } else { number };
            if let Some(index) = index.to_usize().filter(|k| *k < self.count) {
                return Ok(self.reference(index));
            }
            // Not a positional argument, but an expression; it is written such that the
            // formatter does not take it for the number of an argument either.
            self.evaluated = true;
            return Ok(format!("({})", name.trim()));
        }
        if self.meta.contains(name) {
            self.used.push(name.to_string());
            return Ok(name.to_string());
        }
        let trimmed = name.trim();
        if plain {
            // The formatter does not know the builtins of Python; see PYTHON_BUGS.md.
            if let Some(text) = builtin_repr(trimmed) {
                self.evaluated = true;
                return Err(text);
            }
        }
        if let Ok(expression) = multibin::parse_expression(trimmed) {
            if expression.variables().iter().all(|v| self.is_symbol(v)) {
                self.evaluated = true;
            }
        }
        Ok(name.to_string())
    }

    fn rewrite(&mut self, template: &str) -> Result<String> {
        let mut out = String::new();
        let mut autoindex = 0;
        let mut markup = Markup::new(template);
        while let Some(piece) = markup.next() {
            let piece = piece?;
            push_literal(&mut out, &piece.literal);
            let Some(field) = piece.field else { continue };
            let conversion = field.conversion.map(|c| c.to_lowercase().next().unwrap_or(c));
            let literal = matches!(conversion, Some('s' | 'a' | 'u' | 'h' | 'q' | 'n'));
            let mut name = field.name.clone();
            self.referenced = None;
            if literal {
                // The field is text and not the name of anything.
            } else if field.name.is_empty() {
                if self.count == 0 {
                    return Err(Error::Index(
                        "The format string contains a positional placeholder {} but no positional arguments were given. Use {{ and }} for literal braces.".into(),
                    ));
                }
                name = self.reference(autoindex);
                if autoindex < self.count - 1 {
                    autoindex += 1;
                }
            } else {
                match self.resolve(&field.name, field.spec.is_empty() && conversion.is_none()) {
                    Ok(resolved) => name = resolved,
                    Err(text) => {
                        push_literal(&mut out, &text);
                        continue;
                    }
                }
            }
            if let (Some('r'), Some(Slot::Value(Value::Str(text)))) = (conversion, self.referenced.map(|k| &self.slots[k])) {
                // The formatter would take the text for the value of a variable, which has
                // another representation than a string.
                if field.spec.is_empty() {
                    push_literal(&mut out, &value::str_repr(text));
                    continue;
                }
            }
            out.push('{');
            out.push_str(&name);
            if let Some(c) = field.conversion {
                out.push('!');
                out.push(c);
            }
            if !field.spec.is_empty() {
                out.push(':');
                // The handlers of a field are a format string themselves.
                match self.rewrite(&field.spec) {
                    Ok(spec) => out.push_str(&spec),
                    Err(_) => out.push_str(&field.spec),
                }
            }
            out.push('}');
        }
        Ok(out)
    }
}

/// A port of `LazyMetaOracle.format` for a chunk and positional arguments of any type.
fn render(chunk: &mut Chunk, template: &str, slots: &[Slot], full: Range<usize>, symbols: bool) -> Result<Rendered> {
    let mut rewriter = Rewriter {
        meta: &chunk.meta,
        slots,
        count: if symbols { slots.len() - 1 } else { slots.len() },
        symbols,
        used: Vec::new(),
        evaluated: false,
        temporary: Vec::new(),
        referenced: None,
    };
    let rewritten = rewriter.rewrite(template)?;
    let Rewriter { used, evaluated, temporary, .. } = rewriter;
    let mut names = Vec::new();
    for (name, source) in temporary {
        let value = match source {
            Ok(index) => match &slots[index] {
                Slot::Value(value) => Some((*value).clone()),
                _ => None,
            },
            Err(variable) => chunk.meta.stored(&variable).cloned(),
        };
        if let Some(value) = value {
            chunk.meta.tempval.insert(name.clone(), value);
            names.push(name);
        }
    }
    let result = {
        let args: Vec<Positional> = slots
            .iter()
            .map(|slot| {
                Positional::Bytes(match slot {
                    Slot::Full => chunk.data.get(full.clone()).unwrap_or(&[]),
                    Slot::Bytes(data) => data,
                    Slot::Value(Value::Bytes(data)) => data,
                    Slot::Value(_) => &[],
                })
            })
            .collect();
        Formatter::new(chunk, args, false).format(&rewritten, false)
    };
    for name in names {
        chunk.meta.tempval.shift_remove(&name);
    }
    Ok(Rendered { data: result?, used, evaluated })
}

// ---------------------------------------------------------------------------------------------
// The unit
// ---------------------------------------------------------------------------------------------

/// The value of a meta variable as an expression sees it.
fn variable(chunk: &Chunk, name: &str) -> Option<Value> {
    chunk.meta.get(name, &chunk.data).map(|v| match v {
        Value::Str(s) => Value::Bytes(s.into_bytes()),
        other => other,
    })
}

/// A port of `PythonExpression.Evaluate` with the variables of a chunk.
fn evaluate(chunk: &Chunk, definition: &str) -> Result<Value> {
    let expression = multibin::parse_expression(definition.trim())?;
    for name in expression.variables() {
        if !chunk.meta.contains(&name) {
            return Err(Error::VariableMissing(name));
        }
    }
    expression.eval(&|name| variable(chunk, name))
}

/// A value in the form in which a meta variable holds it.
fn stored(value: &Value) -> Value {
    match value {
        Value::Str(s) => Value::Bytes(s.as_bytes().to_vec()),
        other => other.clone(),
    }
}

/// What the format of a named field evaluates to.
enum Spec {
    /// Read everything that is left.
    Rest,
    /// A number of bytes, or of bits for a bit field.
    Size(BigInt),
    /// A format for `read_struct`.
    Format(String),
    Other(Value),
}

/// Extracts all fields of a single record, as described by the format of the unit.
struct RecordParser<'a> {
    unit: &'a Args,
    reader: &'a mut Reader,
    chunk: &'a mut Chunk,
    byteorder: char,
    field_format: &'a str,
    args: Vec<Value>,
    field_count: usize,
    /// The last byte string field that was read.
    last: Option<Vec<u8>>,
}

impl RecordParser<'_> {
    fn parse(&mut self, spec: &str) -> Read<()> {
        let mut markup = Markup::new(spec);
        while let Some(piece) = markup.next() {
            let piece = piece?;
            let mut prefix = piece.literal;
            let peek = prefix.ends_with(':');
            if peek {
                prefix.pop();
            }
            if !prefix.is_empty() {
                self.read_prefix(&prefix)?;
            }
            if let Some(field) = piece.field {
                self.read_field(&field, peek)?;
            }
        }
        Ok(())
    }

    fn fixorder(&self, spec: &str) -> String {
        match spec.chars().next() {
            Some(c) if "<@=!>".contains(c) => spec.to_string(),
            _ => format!("{}{}", self.byteorder, spec),
        }
    }

    fn read_prefix(&mut self, prefix: &str) -> Read<()> {
        let fields = self.reader.read_struct(&self.chunk.data, &self.fixorder(prefix), false)?;
        if !self.field_format.is_empty() {
            let mut codes: Vec<char> = prefix.chars().filter(|c| "?cbBhHiIlLqQnNefdspPauwgk".contains(*c)).collect();
            if codes.len() != fields.len() {
                codes = vec!['v'; fields.len()];
            }
            for (code, field) in codes.into_iter().zip(&fields) {
                let code = if code == '?' { 'b' } else { code.to_ascii_lowercase() };
                let name = format_map(self.field_format, code, self.field_count)?;
                self.chunk.meta.set(&name, stored(field));
                self.field_count += 1;
            }
        }
        self.args.extend(fields);
        Ok(())
    }

    fn read_field(&mut self, field: &Field, peek: bool) -> Read<()> {
        self.field_count += 1;
        let name = field.name.as_str();
        let decimal = !name.is_empty() && name.chars().all(|c| c.is_ascii_digit());
        if !name.is_empty() && !decimal {
            let problem = if name.chars().count() == 1 && name.to_uppercase() == name && name != meta::TEMPVAL {
                Some("a capitalized single letter, which are reserved for state machines.")
            } else if !meta::is_valid_variable_name(name) {
                Some("not an identifier.")
            } else if meta::is_derived_name(name) {
                Some("reserved for a derived property.")
            } else {
                None
            };
            if let Some(problem) = problem {
                return Err(Error::Value(format!("The variable name \"{}\" is invalid; it is {}", name, problem)).into());
            }
        }
        let bits = self.parse_conversion(field.conversion)?;
        let (spec, pipeline) = field.spec.split_once(':').unwrap_or((&field.spec, ""));
        // Without a format, Python is left with an empty string here, which is not a number.
        let spec = if spec.is_empty() { None } else { Some(self.evaluate_spec(spec)?) };
        let value = if bits {
            let size = match &spec {
                Some(Spec::Size(size)) if !size.is_negative() => size,
                _ => {
                    return Err(Error::Value(format!(
                        "The format of the bit field {} has to specify a number of bits.",
                        name
                    ))
                    .into())
                }
            };
            let size = size.to_usize().filter(|n| *n <= self.reader.remaining_bits(&self.chunk.data));
            let Some(size) = size else { return Err(Fail::Eof) };
            Some(Value::Int(self.reader.read_integer(&self.chunk.data, size, peek)?))
        } else {
            self.read_value(name, spec.unwrap_or(Spec::Rest), peek)?
        };
        let Some(mut value) = value else {
            self.unit.log_debug(format!("field {} was empty, ignoring.", name));
            return Ok(());
        };
        if !pipeline.is_empty() {
            value = self.apply(pipeline, value)?;
        }
        self.args.push(value.clone());
        if decimal {
            let limit = self.args.len() - 1;
            match name.parse::<usize>().ok().filter(|index| *index <= limit) {
                Some(index) => self.args[index] = value,
                None => {
                    self.unit
                        .log_warn(format!("cannot assign index field {}, the highest index is {}", name, limit));
                }
            }
        } else if !name.is_empty() {
            self.chunk.meta.set(name, stored(&value));
        }
        Ok(())
    }

    /// Evaluates the conversion as an alignment and moves the cursor accordingly; returns
    /// whether the field is a bit field, which an alignment of zero requests.
    fn parse_conversion(&mut self, conversion: Option<char>) -> Result<bool> {
        let Some(conversion) = conversion else { return Ok(false) };
        let alignment = match evaluate(self.chunk, &conversion.to_string())? {
            Value::Int(i) => i,
            Value::Bool(b) => BigInt::from(b as u8),
            Value::Float(f) if f == 0.0 => return Ok(true),
            other => {
                return Err(Error::Type(format!(
                    "unsupported operand type(s) for %: 'int' and '{}'",
                    other.type_name()
                )))
            }
        };
        if alignment.is_zero() {
            return Ok(true);
        }
        let before = self.reader.cursor;
        self.reader.byte_align(&self.chunk.data, &alignment);
        let after = self.reader.cursor;
        if before != after {
            self.unit.log_info(format!("aligned from 0x{:X} to 0x{:X}", before, after));
        }
        Ok(false)
    }

    fn evaluate_spec(&mut self, spec: &str) -> Result<Spec> {
        let slots: Vec<Slot> = self.args.iter().map(Slot::Value).collect();
        let formatted = render(self.chunk, spec, &slots, 0..0, false)?.data;
        let spec = String::from_utf8(formatted)
            .map_err(|_| Error::Value("the format of a field is not valid utf-8".into()))?;
        if spec.is_empty() {
            return Ok(Spec::Rest);
        }
        // The reference implementation takes a format that is the name of a Python builtin,
        // like `len` or `id`, for that builtin and fails; see PYTHON_BUGS.md.
        Ok(match evaluate(self.chunk, &spec) {
            Err(Error::Syntax(_)) | Err(Error::VariableMissing(_)) => Spec::Format(spec),
            Err(error) => return Err(error),
            Ok(Value::Int(size)) => Spec::Size(size),
            Ok(Value::Bool(b)) => Spec::Size(BigInt::from(b as u8)),
            Ok(Value::Str(text)) if text.is_empty() => Spec::Rest,
            Ok(Value::Str(text)) => Spec::Format(text),
            Ok(other) => Spec::Other(other),
        })
    }

    /// Reads the data of a field; returns nothing if the format of the field produced no data.
    /// A byte string that is read here also becomes the default output of the record.
    fn read_value(&mut self, name: &str, spec: Spec, peek: bool) -> Read<Option<Value>> {
        let buf = &self.chunk.data;
        match spec {
            Spec::Rest => {
                let data = self.reader.read(buf, None, peek).to_vec();
                self.last = Some(data.clone());
                Ok(Some(Value::Bytes(data)))
            }
            Spec::Size(mut size) => {
                if size.is_negative() {
                    size += BigInt::from(self.reader.remaining_bytes(buf));
                }
                if size.is_negative() {
                    return Err(Error::Value(format!(
                        "The specified negative read offset is {} beyond the cursor.",
                        -size
                    ))
                    .into());
                }
                let Some(size) = size.to_usize() else { return Err(Fail::Eof) };
                let data = self.reader.read_bytes(buf, size, peek)?;
                self.last = Some(data.clone());
                Ok(Some(Value::Bytes(data)))
            }
            Spec::Format(format) => {
                let mut values = self.reader.read_struct(buf, &self.fixorder(&format), peek)?;
                Ok(match values.len() {
                    0 => None,
                    1 => values.pop(),
                    count => {
                        self.unit
                            .log_info(format!("parsing field {} produced {} items reading a tuple", name, count));
                        Some(Value::List(values))
                    }
                })
            }
            Spec::Other(Value::Bytes(_)) => {
                Err(Error::Type("'in <string>' requires string as left operand, not int".into()).into())
            }
            Spec::Other(other) => {
                Err(Error::Type(format!("'{}' object is not subscriptable", other.type_name())).into())
            }
        }
    }

    /// A port of `DelayedNumSeqArgument.Apply`: applies handlers in reverse notation to a value.
    fn apply(&mut self, pipeline: &str, value: Value) -> Result<Value> {
        let seed = match &value {
            Value::Bytes(data) => data.clone(),
            Value::Str(text) => text.as_bytes().to_vec(),
            _ => Vec::new(),
        };
        let chain = Delayed::parse_for_value(pipeline, Kind::NumSeq { typecheck: true }, true, HVal::V(value))?;
        let mut scratch = Chunk::new(seed);
        scratch.meta = self.chunk.meta.clone();
        Ok(match multibin::finish_numseq(chain.evaluate(Some(&mut scratch))?, pipeline, true)? {
            HVal::Seq(NumSeq::Bytes(data)) => Value::Bytes(data),
            HVal::Seq(NumSeq::Repeat(number)) => Value::Int(number),
            HVal::Seq(NumSeq::List(items)) => Value::List(items.into_iter().map(Value::Int).collect()),
            HVal::Seq(NumSeq::Lazy(..)) => {
                return Err(Error::NotImplemented("a field of struct that is an unbounded sequence".into()))
            }
            HVal::V(value) => value,
        })
    }
}

/// Parse structured binary data into meta variables using a parsing language based on the Python
/// struct format.
#[derive(Default)]
pub struct Struct;

impl Struct {
    /// Renders all output templates for one parsed record. Variables that an output template
    /// uses are discarded afterwards, unless they existed before.
    fn format_outputs(
        chunk: &mut Chunk,
        templates: &[String],
        full: Range<usize>,
        values: &[Value],
        last: Option<&[u8]>,
        protected: &[String],
        index: usize,
    ) -> Result<Vec<Vec<u8>>> {
        let mut slots = vec![Slot::Full];
        slots.extend(values.iter().map(Slot::Value));
        slots.push(last.map_or(Slot::Full, Slot::Bytes));
        let mut outputs = Vec::new();
        let mut discarded: Vec<String> = Vec::new();
        let mut leaked = false;
        for template in templates {
            let rendered = render(chunk, template, &slots, full.clone(), true)?;
            outputs.push(rendered.data);
            if rendered.evaluated {
                // To evaluate an expression, the reference implementation writes all symbols
                // of the format string back to the variables of the chunk: what was discarded
                // returns, and the index becomes a variable. See PYTHON_BUGS.md.
                discarded.clear();
                leaked = true;
            }
            for key in rendered.used {
                if !protected.contains(&key) && !discarded.contains(&key) {
                    discarded.push(key);
                }
            }
        }
        for key in discarded {
            chunk.meta.discard(&key);
        }
        if leaked {
            chunk.meta.set(meta::INDEX, Value::int(index));
        }
        Ok(outputs)
    }
}

impl Unit for Struct {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let name = args.opt_str("name")?.unwrap_or("").to_string();
        let format = args.opt_str("format")?.unwrap_or("").to_string();
        if !name.is_empty() && format.is_empty() {
            args.set("format", Arg::Str(format!("{}{{n}}", name)));
        }
        if args.list("outputs").is_empty() {
            args.set("outputs", Arg::List(vec![Arg::Str(format!("{{{}}}", REST_MARKER))]));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let until = args.opt_str("until")?.unwrap_or("");
        let until = if until.is_empty() { None } else { Some(multibin::parse_expression(until.trim())?) };
        let mut mainspec = args.str("spec")?;
        let mut byteorder = '=';
        if let Some(first) = mainspec.chars().next().filter(|c| "<@=!>".contains(*c)) {
            byteorder = first;
            mainspec = &mainspec[1..];
        }
        let count = args.opt_int("count")?.unwrap_or_default();
        let multi = args.flag("multi");
        let field_format = args.opt_str("format")?.unwrap_or("");
        let templates: Vec<String> = args
            .list("outputs")
            .iter()
            .map(|arg| match arg {
                Arg::Str(s) => Ok(s.clone()),
                other => Err(Error::Critical(format!("unexpected output format: {:?}", other))),
            })
            .collect::<Result<_>>()?;

        let mut reader = Reader { cursor: 0, bbits: 0, nbits: 0, bigendian: matches!(byteorder, '>' | '!') };
        let mut protected: Vec<String> = vec![meta::INDEX.to_string()];
        protected.extend(data.meta.current.keys().cloned());

        let mut leftover_start = None;
        let mut index = 0usize;
        loop {
            if index > 0 && !multi {
                break;
            }
            if reader.remaining_bits(&data.data) == 0 {
                break;
            }
            if count.is_positive() && count <= BigInt::from(index) {
                break;
            }
            let bit_cursor = reader.bit_cursor();
            data.meta.index = Some(index);
            args.log_debug(format!("starting new read at bit 0x{:X}", bit_cursor));

            let mut parser = RecordParser {
                unit: args,
                reader: &mut reader,
                chunk: &mut *data,
                byteorder,
                field_format,
                args: Vec::new(),
                field_count: 0,
                last: None,
            };
            match parser.parse(mainspec) {
                Ok(()) => {}
                Err(Fail::Eof) => {
                    leftover_start = Some(bit_cursor);
                    break;
                }
                Err(Fail::Error(error)) => return Err(error),
            }
            let RecordParser { args: values, last, .. } = parser;

            if let Some(until) = &until {
                if until.eval(&|name| variable(data, name))?.truthy() {
                    args.log_info(format!("the expression ({}) evaluated to true; aborting.", until.source));
                    break;
                }
            }
            let end = reader.bit_cursor();
            if multi && end == bit_cursor {
                return Err(Error::Value("The record did not consume any data.".into()));
            }
            let start = bit_cursor / 8;
            let full = start..((end + 7) / 8).max(start);
            let outputs = Self::format_outputs(data, &templates, full, &values, last.as_deref(), &protected, index)?;
            for output in outputs {
                let mut chunk = Chunk::new(output);
                chunk.meta.update_from(&data.meta);
                chunk.fill_batch = Some(index as u32);
                out.emit_chunk(chunk);
            }
            index += 1;
        }

        let leftover_start = leftover_start.unwrap_or_else(|| reader.bit_cursor());
        let leftover = (8 * data.data.len()).saturating_sub(leftover_start);
        if leftover == 0 {
            return Ok(());
        }
        if args.flag("more") {
            out.emit(&data.data[leftover_start / 8..]);
        } else {
            let size = format::size_repr(&BigInt::from((leftover + 7) / 8));
            args.log_info(format!("discarding {} left in buffer", size.trim()));
        }
        Ok(())
    }
}
