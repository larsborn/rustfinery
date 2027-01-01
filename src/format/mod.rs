//! Format strings with meta variables.
//!
//! A port of `LazyMetaOracle.format` in `refinery.lib.meta` and of the representations of its
//! wrapper types.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

use crate::args::multibin::{self, Delayed, HVal, Kind, NumSeq};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::meta;
use crate::pyexpr;
use crate::value::{self, Value};

pub mod pyformat;

/// A positional argument of a format string.
pub enum Positional<'a> {
    /// The chunk that is being processed.
    Chunk(&'a Chunk),
    /// A plain byte string.
    Bytes(&'a [u8]),
}

/// A value on its way into the output.
#[derive(Clone, Debug)]
enum Val {
    /// A byte string or string variable: a `ByteStringWrapper`.
    Wrapped(Vec<u8>),
    /// Any other buffer, with what `repr` returns for it.
    Buffer(Vec<u8>, String),
    Text(String),
    Int(BigInt),
    Bool(bool),
    Float(f64),
    /// A `SizeInt`.
    Size(BigInt),
    /// A `Percentage`.
    Percent(f64),
    Other(Value),
}

/// One item of what `string.Formatter.parse` yields.
struct Piece {
    literal: String,
    /// The field name, the format specification and the conversion character.
    field: Option<(String, String, Option<char>)>,
}

fn syntax(message: &str) -> Error {
    Error::Value(message.to_string())
}

/// A port of the markup iterator that is behind `string.Formatter.parse`.
fn parse(spec: &str) -> Result<Vec<Piece>> {
    let chars: Vec<char> = spec.chars().collect();
    let end = chars.len();
    let mut pieces = Vec::new();
    let mut pos = 0;
    while pos < end {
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
            pieces.push(Piece { literal, field: None });
            continue;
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
        let mut format_spec = String::new();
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
                format_spec = chars[spec_start..spec_end].iter().collect();
            }
        }
        pieces.push(Piece { literal, field: Some((name, format_spec, conversion)) });
    }
    Ok(pieces)
}

fn latin1(text: &str) -> Result<Vec<u8>> {
    text.chars()
        .enumerate()
        .map(|(k, c)| {
            u8::try_from(c as u32).map_err(|_| {
                Error::Value(format!(
                    "'latin-1' codec can't encode character {} in position {}: ordinal not in range(256)",
                    value::str_repr(&c.to_string()),
                    k
                ))
            })
        })
        .collect()
}

/// Python's codec `unicode-escape` for decoding; the result can contain surrogates.
fn unicode_escape(data: &[u8]) -> Result<Vec<u32>> {
    let fail = |position: usize, reason: &str| {
        Error::Value(format!("'unicodeescape' codec can't decode bytes in position {}: {}", position, reason))
    };
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        let b = data[k];
        k += 1;
        if b != b'\\' {
            out.push(b as u32);
            continue;
        }
        let start = k - 1;
        let Some(&c) = data.get(k) else { return Err(fail(start, "\\ at end of string")) };
        k += 1;
        match c {
            b'\n' => {}
            b'\\' | b'\'' | b'"' => out.push(c as u32),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b't' => out.push(9),
            b'n' => out.push(10),
            b'r' => out.push(13),
            b'v' => out.push(11),
            b'a' => out.push(7),
            b'0'..=b'7' => {
                let mut code = (c - b'0') as u32;
                for _ in 0..2 {
                    match data.get(k) {
                        Some(d) if (b'0'..=b'7').contains(d) => {
                            code = code * 8 + (*d - b'0') as u32;
                            k += 1;
                        }
                        _ => break,
                    }
                }
                out.push(code);
            }
            b'x' | b'u' | b'U' => {
                let (count, message) = match c {
                    b'x' => (2, "truncated \\xXX escape"),
                    b'u' => (4, "truncated \\uXXXX escape"),
                    _ => (8, "truncated \\UXXXXXXXX escape"),
                };
                let digits = data.get(k..k + count).filter(|d| d.iter().all(u8::is_ascii_hexdigit));
                let digits = digits.ok_or_else(|| fail(start, message))?;
                let code = u32::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap();
                if code > 0x10FFFF {
                    return Err(fail(start, "illegal Unicode character"));
                }
                k += count;
                out.push(code);
            }
            b'N' => return Err(fail(start, "malformed \\N character escape")),
            other => {
                out.push(b'\\' as u32);
                out.push(other as u32);
            }
        }
    }
    Ok(out)
}

fn encode_utf8(codes: &[u32]) -> Result<String> {
    codes
        .iter()
        .enumerate()
        .map(|(k, code)| {
            char::from_u32(*code).ok_or_else(|| {
                Error::Value(format!(
                    "'utf-8' codec can't encode character '\\u{:04x}' in position {}: surrogates not allowed",
                    code, k
                ))
            })
        })
        .collect()
}

fn unescaped(text: &str) -> Result<String> {
    encode_utf8(&unicode_escape(&latin1(text)?)?)
}

/// Python's `bytes.fromhex`.
fn fromhex(text: &str) -> Result<Vec<u8>> {
    let chars: Vec<char> = text.chars().collect();
    let fail = |k: usize| Error::Value(format!("non-hexadecimal number found in fromhex() arg at position {}", k));
    let mut out = Vec::new();
    let mut k = 0;
    while k < chars.len() {
        if chars[k].is_ascii_whitespace() || chars[k] == '\x0b' {
            k += 1;
            continue;
        }
        let high = chars[k].to_digit(16).ok_or_else(|| fail(k))?;
        let low = chars.get(k + 1).and_then(|c| c.to_digit(16)).ok_or_else(|| fail(k + 1))?;
        out.push((high * 16 + low) as u8);
        k += 2;
    }
    Ok(out)
}

/// Whether a character is printable in the sense of `str.isprintable`. The standard library
/// has no table of character categories, so the format characters, separators and private use
/// characters are listed here.
fn is_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    if c.is_control() || c.is_whitespace() {
        return false;
    }
    !matches!(c as u32,
        0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x890..=0x891 | 0x8E2 | 0x180E
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF
        | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F
        | 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD
        | 0xFFFE | 0xFFFF)
}

/// The characters that can be shown on a command line without quoting; this depends on the
/// operating system in the reference implementation.
fn in_print_safe_table(code: u32) -> bool {
    const HIGH: &str = "¹²³«»¡¿¼½¾¢£¥§©®±µ·÷øÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõöùúûüýþÿ";
    let Some(c) = char::from_u32(code) else { return false };
    let printable = c.is_ascii_graphic() || matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c') || HIGH.contains(c);
    let excluded = if cfg!(windows) { "|<>\t\n\r\x0b^\"" } else { "|<>\t\n\r\x0b&*?'\"" };
    printable && !excluded.contains(c)
}

fn is_print_safe(text: &str) -> bool {
    text.chars().all(is_printable) || !text.chars().any(|c| (c as u32) < 256 && !in_print_safe_table(c as u32))
}

/// A port of `ByteStringWrapper.__repr__`.
pub fn wrapped_repr(data: &[u8]) -> String {
    let mut decoded: Option<(String, char)> = None;
    if !data.is_empty() && !data.iter().skip(1).step_by(2).any(|b| *b != 0) && data.len() % 2 == 0 {
        let units = data.chunks(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        if let Ok(text) = char::decode_utf16(units).collect::<std::result::Result<String, _>>() {
            decoded = Some((text, 'u'));
        }
    }
    let (text, prefix) = decoded.unwrap_or_else(|| wrapped_string(data));
    let pretty = if is_print_safe(&text) {
        Some(text)
    } else {
        match text.strip_suffix('\0') {
            Some(head) if is_print_safe(head) => Some(format!("{}\\0", head)),
            _ => None,
        }
    };
    match pretty {
        Some(pretty) if prefix != 's' || Delayed::starts_with_handler(&pretty, Kind::RegExp) => {
            format!("{}:{}", prefix, pretty)
        }
        Some(pretty) => pretty,
        None => format!("h:{}", meta::hex(data)),
    }
}

/// The string that a `ByteStringWrapper` stands for and the letter of its codec.
fn wrapped_string(data: &[u8]) -> (String, char) {
    match std::str::from_utf8(data) {
        Ok(text) => (text.to_string(), 's'),
        Err(_) => (data.iter().map(|b| *b as char).collect(), 'a'),
    }
}

/// A port of `SizeInt.__repr__`.
pub fn size_repr(size: &BigInt) -> String {
    let mut result = value::bigint_to_f64(size);
    let mut unit = "";
    for (k, name) in ["", "kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"].into_iter().enumerate() {
        unit = name;
        if k > 0 && result / 1000.0 <= 0.1 {
            break;
        }
        result /= 1000.0;
    }
    format!("{:06.3} {}", result, unit)
}

impl Val {
    /// What a meta variable with the given name holds, as `LazyMetaOracle.autowrap` wraps it.
    fn variable(key: &str, value: Value) -> Option<Val> {
        let size = key == "size";
        let percent = key == "entropy" || key == "ic";
        Some(match value {
            Value::None => return None,
            Value::Bytes(b) => Val::Wrapped(b),
            Value::Str(s) => Val::Wrapped(s.into_bytes()),
            Value::Int(i) if size => Val::Size(i),
            Value::Int(i) if percent => Val::Percent(value::bigint_to_f64(&i)),
            Value::Int(i) => Val::Int(i),
            Value::Bool(b) if size => Val::Size(BigInt::from(b as u8)),
            Value::Bool(b) if percent => Val::Percent(b as u8 as f64),
            Value::Bool(b) => Val::Bool(b),
            Value::Float(f) if size && f.is_finite() => {
                Val::Size(num_traits::FromPrimitive::from_f64(f.trunc()).unwrap_or_default())
            }
            Value::Float(f) if percent => Val::Percent(f),
            Value::Float(f) => Val::Float(f),
            other => Val::Other(other),
        })
    }

    /// What an expression evaluated to.
    fn computed(value: Value) -> Option<Val> {
        Some(match value {
            Value::None => return None,
            Value::Bytes(b) => {
                let repr = format!("bytearray({})", value::bytes_repr(&b));
                Val::Buffer(b, repr)
            }
            Value::Str(s) => Val::Text(s),
            Value::Int(i) => Val::Int(i),
            Value::Bool(b) => Val::Bool(b),
            Value::Float(f) => Val::Float(f),
            other => Val::Other(other),
        })
    }

    /// The bytes that are written for the value: the buffer itself, or the encoded `str`.
    fn written(&self) -> Vec<u8> {
        match self {
            Val::Wrapped(b) | Val::Buffer(b, _) => b.clone(),
            other => other.str().into_bytes(),
        }
    }

    fn str(&self) -> String {
        match self {
            Val::Wrapped(b) => wrapped_string(b).0,
            Val::Buffer(_, repr) => repr.clone(),
            Val::Text(s) => s.clone(),
            Val::Int(i) | Val::Size(i) => i.to_string(),
            Val::Bool(b) => if *b { "True" } else { "False" }.to_string(),
            Val::Float(f) => value::float_repr(*f),
            Val::Percent(f) => format!("{:.4}", f),
            Val::Other(v) => v.to_py_str(),
        }
    }

    fn repr(&self) -> String {
        match self {
            Val::Wrapped(b) => wrapped_repr(b),
            Val::Text(s) => value::str_repr(s),
            Val::Size(i) => size_repr(i),
            Val::Percent(f) => format!("{:05.2}%", f * 100.0),
            Val::Other(v) => v.repr(),
            other => other.str(),
        }
    }

    /// Python's `int(value)`.
    fn int(&self) -> Option<BigInt> {
        let parse = |text: &str| pyexpr::parse_int(text, 10).ok();
        match self {
            Val::Int(i) | Val::Size(i) => Some(i.clone()),
            Val::Bool(b) => Some(BigInt::from(*b as u8)),
            Val::Float(f) | Val::Percent(f) => num_traits::FromPrimitive::from_f64(f.trunc()),
            Val::Wrapped(b) | Val::Buffer(b, _) => std::str::from_utf8(b).ok().and_then(parse),
            Val::Text(s) => parse(s),
            Val::Other(_) => None,
        }
    }

    /// Python's `value.__format__(spec)`.
    fn format(&self, spec: &str) -> Result<String> {
        match self {
            Val::Int(i) | Val::Size(i) => pyformat::format_int(i, spec),
            Val::Bool(b) => pyformat::format_int(&BigInt::from(*b as u8), spec),
            Val::Float(f) | Val::Percent(f) => pyformat::format_float(*f, spec),
            Val::Wrapped(b) => pyformat::format_str(&wrapped_string(b).0, spec),
            Val::Text(s) => pyformat::format_str(s, spec),
            Val::Buffer(..) => Err(Error::Type("unsupported format string passed to Chunk.__format__".into())),
            Val::Other(v) => {
                Err(Error::Type(format!("unsupported format string passed to {}.__format__", v.type_name())))
            }
        }
    }
}

/// What a handler chain is applied to.
enum Seed {
    /// A buffer, which is also the data that the handlers read from.
    Buffer(Vec<u8>),
    /// A string that is no buffer.
    Text(String),
    /// Any other value, such as a number or a list; the handlers read from empty data.
    Value(Value),
}

pub struct Formatter<'a> {
    /// The chunk whose meta variables the format string can use.
    pub chunk: &'a Chunk,
    pub args: Vec<Positional<'a>>,
    /// Whether backslash escape sequences in the format string are interpreted.
    pub escaped: bool,
}

impl<'a> Formatter<'a> {
    pub fn new(chunk: &'a Chunk, args: Vec<Positional<'a>>, escaped: bool) -> Formatter<'a> {
        Formatter { chunk, args, escaped }
    }

    fn positional(&self, index: usize) -> Val {
        match &self.args[index] {
            Positional::Bytes(b) => Val::Buffer(b.to_vec(), value::bytes_repr(b)),
            Positional::Chunk(chunk) => {
                let layer: String = chunk
                    .path
                    .iter()
                    .zip(&chunk.view)
                    .map(|(p, visible)| if *visible { format!("/{}", p) } else { format!("/!{}", p) })
                    .collect();
                Val::Buffer(chunk.data.clone(), format!("<chunk{}:{}>", layer, value::bytes_repr(&chunk.data)))
            }
        }
    }

    /// The value of a meta variable as `LazyMetaOracle.__getitem__` returns it.
    fn variable(&self, key: &str) -> Result<Option<Val>> {
        if key == meta::INDEX {
            return Ok(self.chunk.meta.index.map(|i| Val::Int(BigInt::from(i))));
        }
        if let Some(value) = self.chunk.meta.stored(key) {
            return Ok(Val::variable(key, value.clone()));
        }
        if !meta::DERIVATIONS.contains(&key) {
            return Ok(None);
        }
        match meta::derive(key, &self.chunk.data) {
            Some(value) => Ok(Val::variable(key, value)),
            None => Err(Error::NotImplemented(format!("the meta variable {}", key))),
        }
    }

    /// The value of a variable as an expression sees it.
    fn expression_variable(&self, name: &str) -> Option<Value> {
        if name == meta::INDEX {
            return Some(self.chunk.meta.index.map(Value::int).unwrap_or(Value::None));
        }
        self.chunk.meta.stored(name).map(|v| match v {
            Value::Str(s) => Value::Bytes(s.clone().into_bytes()),
            other => other.clone(),
        })
    }

    /// A port of `DelayedNumSeqArgument.Apply`: applies handlers in reverse notation to a value.
    /// The value is the seed of the chain; the data that the handlers read from is the value if
    /// it is a buffer, and empty otherwise.
    fn apply(&self, handlers: &str, seed: Seed) -> Result<Vec<u8>> {
        let (seed, data) = match seed {
            Seed::Buffer(b) => (HVal::V(Value::Bytes(b.clone())), b),
            Seed::Text(s) => (HVal::V(Value::Bytes(s.into_bytes())), Vec::new()),
            Seed::Value(v) => (HVal::V(v), Vec::new()),
        };
        let mut scratch = self.chunk.clone();
        scratch.data = data;
        let value = Delayed::parse_for_value(handlers, Kind::NumSeq { typecheck: true }, true, seed)
            .and_then(|delayed| delayed.evaluate(Some(&mut scratch)))?;
        // What `DelayedNumSeqArgument.__call__` makes of the result, and `str()` of that.
        let unexpected = |type_name: &str| {
            Error::argument(format!(
                "The value computed from {} is of type {} but the unit requested an integer or a sequence of integers.",
                handlers, type_name
            ))
        };
        Ok(match value {
            HVal::Seq(NumSeq::Bytes(b)) | HVal::V(Value::Bytes(b)) => b,
            HVal::V(Value::Str(s)) => s.into_bytes(),
            HVal::Seq(NumSeq::Repeat(i)) => i.to_string().into_bytes(),
            HVal::Seq(NumSeq::List(items)) if items.len() == 1 => items[0].to_string().into_bytes(),
            HVal::Seq(NumSeq::List(items)) => {
                let items: Vec<String> = items.iter().map(BigInt::to_string).collect();
                format!("[{}]", items.join(", ")).into_bytes()
            }
            // A sized iterable with one item becomes a `RepeatedInteger` of that item; any other
            // is returned as it is, without looking at its items.
            HVal::V(Value::List(items)) | HVal::V(Value::Tuple(items)) if items.len() == 1 => match items[0].as_int() {
                Some(i) => i.to_string().into_bytes(),
                None => return Err(Error::Type(format!("int() argument must be a string or a number, not '{}'", items[0].type_name()))),
            },
            HVal::V(v @ (Value::List(_) | Value::Tuple(_) | Value::Dict(_))) => v.to_py_str().into_bytes(),
            // The reference writes `str()` of the iterator object, which contains its address
            // (temp/bugs/misc2.md); this writes the same text without the address.
            HVal::Seq(NumSeq::Lazy(_, true)) => b"<refinery.lib.types.InfiniteIterable object>".to_vec(),
            HVal::Seq(NumSeq::Lazy(_, false)) => b"<generator object>".to_vec(),
            HVal::V(Value::Float(f)) if f.is_finite() && f.fract() == 0.0 => {
                <BigInt as num_traits::FromPrimitive>::from_f64(f).unwrap_or_default().to_string().into_bytes()
            }
            HVal::V(Value::Bool(b)) => (b as u8).to_string().into_bytes(),
            HVal::V(Value::Int(i)) => i.to_string().into_bytes(),
            HVal::V(v) => return Err(unexpected(v.type_name())),
        })
    }

    /// Formats the expression and returns bytes: a port of `LazyMetaOracle.format`.
    pub fn format(&self, spec: &str, lenient: bool) -> Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        let mut autoindex = 0;
        for piece in parse(spec)? {
            if !piece.literal.is_empty() {
                if self.escaped {
                    out.extend_from_slice(unescaped(&piece.literal)?.as_bytes());
                } else {
                    out.extend_from_slice(piece.literal.as_bytes());
                }
            }
            let Some((field, modifier, conversion)) = piece.field else { continue };
            let conversion = conversion.map(|c| c.to_lowercase().next().unwrap_or(c));
            let reconstruct = |out: &mut Vec<u8>| {
                let mut r = format!("{{{}", field);
                if let Some(c) = conversion {
                    r.push('!');
                    r.push(c);
                }
                if !modifier.is_empty() {
                    r.push(':');
                    r.push_str(&modifier);
                }
                r.push('}');
                out.extend_from_slice(r.as_bytes());
            };
            let unresolved = || {
                Error::Key(format!("The expression \"{}\" could not be resolved. Use {{{{ and }}}} for literal braces.", field))
            };
            let mut value: Option<Val> = None;
            if field.is_empty() {
                if self.args.is_empty() {
                    return Err(Error::Index(
                        "The format string contains a positional placeholder {} but no positional arguments were given. Use {{ and }} for literal braces.".into(),
                    ));
                }
                value = Some(self.positional(autoindex));
                if autoindex < self.args.len() - 1 {
                    autoindex += 1;
                }
            }
            let literal = |bytes: Vec<u8>| Some(Val::Buffer(bytes.clone(), value::bytes_repr(&bytes)));
            let mut usepy = false;
            match conversion {
                None | Some('r') | Some('z') => {}
                Some('p') => usepy = true,
                Some('s') => value = literal(field.clone().into_bytes()),
                Some('a') => value = literal(latin1(&field)?),
                Some('u') => value = literal(field.encode_utf16().flat_map(u16::to_le_bytes).collect()),
                Some('h') => value = literal(fromhex(&field)?),
                Some('q') => value = literal(multibin::unquote_to_bytes(&field)),
                Some('n') => {
                    let codes = unicode_escape(&latin1(&field)?)?;
                    let bytes: Option<Vec<u8>> = codes.iter().map(|c| u8::try_from(*c).ok()).collect();
                    let bytes = bytes.ok_or_else(|| {
                        Error::Value("'latin-1' codec can't encode characters: ordinal not in range(256)".into())
                    })?;
                    value = literal(bytes);
                }
                Some(other) => {
                    return Err(Error::Value(format!(
                        "Unknown format modifier !{}; the supported modifiers are: !p, !r, !s, !a, !u, !h, !q, !n, !z.",
                        other
                    )))
                }
            }
            let is_literal = matches!(conversion, Some('s' | 'a' | 'u' | 'h' | 'q' | 'n'));
            if value.is_none() && !is_literal {
                if let Ok(index) = pyexpr::parse_int(&field, 0) {
                    let count = BigInt::from(self.args.len());
                    let index = if index.is_negative() { index + &count } else { index };
                    if let Some(index) = index.to_usize().filter(|k| *k < self.args.len()) {
                        value = Some(self.positional(index));
                    }
                }
            }
            if value.is_none() && !is_literal {
                value = self.variable(&field)?;
            }
            if value.is_none() && !is_literal {
                let resolved = match self.format(&field, false).map(String::from_utf8) {
                    Ok(Ok(resolved)) => resolved,
                    Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
                    _ => field.clone(),
                };
                let known = |name: &str| {
                    name == meta::INDEX
                        || self.chunk.meta.current.contains_key(name)
                        || self.chunk.meta.tempval.contains_key(name)
                };
                let evaluated = match multibin::parse_expression(resolved.trim()) {
                    Ok(expression) if expression.variables().iter().all(|name| known(name)) => {
                        match expression.eval(&|name| self.expression_variable(name)) {
                            // The reference implementation knows every builtin of Python here
                            // and writes things like `<built-in function len>`; such a name is
                            // not resolved here. See PYTHON_BUGS.md.
                            Err(Error::VariableMissing(_)) | Err(Error::Syntax(_)) => None,
                            Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
                            Err(_) => Some(Val::computed(Value::Bytes(Vec::new()))),
                            Ok(value) => Some(Val::computed(value)),
                        }
                    }
                    _ => None,
                };
                match evaluated {
                    Some(computed) => value = computed,
                    None if !modifier.is_empty() => value = Some(Val::Text(resolved)),
                    None if lenient => {
                        reconstruct(&mut out);
                        continue;
                    }
                    None => return Err(unresolved()),
                }
            }
            if conversion == Some('z') {
                let count = match &value {
                    None => pyexpr::parse_int(&field, 10).map_err(|_| {
                        Error::Value(format!("The !z modifier requires an integer, got: {}", field))
                    })?,
                    Some(v) => v.int().ok_or_else(|| {
                        Error::Value(format!("The !z modifier requires an integer, got: {}", v.repr()))
                    })?,
                };
                if count.is_negative() {
                    return Err(Error::Value("negative count".into()));
                }
                let count = count.to_usize().filter(|n| *n <= 0x4000_0000);
                let count = count.ok_or_else(|| Error::Value("the number of zero bytes is too large".into()))?;
                let zeros = vec![0u8; count];
                let repr = value::bytes_repr(&zeros);
                value = Some(Val::Buffer(zeros, repr));
            }
            if conversion == Some('r') {
                value = value.map(|v| Val::Text(v.repr()));
            }
            let Some(value) = value else {
                if lenient {
                    reconstruct(&mut out);
                    continue;
                }
                return Err(unresolved());
            };
            if modifier.is_empty() {
                out.extend_from_slice(&value.written());
                continue;
            }
            if usepy {
                out.extend_from_slice(value.format(&modifier)?.as_bytes());
                continue;
            }
            let seed = match value {
                Val::Wrapped(b) | Val::Buffer(b, _) => Seed::Buffer(b),
                Val::Text(s) => Seed::Buffer(s.into_bytes()),
                Val::Size(_) | Val::Percent(_) => {
                    let text = value.str();
                    if let Ok(formatted) = pyformat::format_str(&text, &modifier) {
                        out.extend_from_slice(formatted.as_bytes());
                        continue;
                    }
                    Seed::Text(text)
                }
                Val::Int(_) | Val::Bool(_) | Val::Float(_) => {
                    if let Ok(formatted) = value.format(&modifier) {
                        out.extend_from_slice(formatted.as_bytes());
                        continue;
                    }
                    Seed::Value(match value {
                        Val::Int(i) => Value::Int(i),
                        Val::Bool(b) => Value::Bool(b),
                        Val::Float(f) => Value::Float(f),
                        _ => unreachable!(),
                    })
                }
                // A list or another object: `object.__format__` rejects any specification, so
                // the value is the seed of the handlers.
                Val::Other(v) => Seed::Value(v),
            };
            let handlers = self.format(modifier.trim_matches(is_space), false)?;
            let handlers = String::from_utf8(handlers)
                .map_err(|_| Error::Value("the handlers of a format field are not valid utf-8".into()))?;
            out.extend_from_slice(&self.apply(&handlers, seed)?);
        }
        Ok(out)
    }
}

/// Python's `str.isspace` for one character.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}
