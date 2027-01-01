//! Helpers shared by the units of this group.

use std::collections::VecDeque;

use num_bigint::BigInt;
use num_traits::FromPrimitive;

use crate::args::multibin::{self, Delayed, HVal, Kind, NumSeq};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::meta;
use crate::value::Value;

/// Turns a state machine into the iterator that a filter returns. Whenever no chunk is waiting
/// to be handed out, `step` is called: it adds chunks to the queue and tells whether it wants to
/// be called again. Like a Python generator, a step must not read more of its input than it
/// needs for the chunks that it adds. An error ends the filter after the chunks that were
/// added before it.
pub fn generate(mut step: impl FnMut(&mut VecDeque<Chunk>) -> Result<bool> + 'static) -> ChunkIter {
    let mut queue: VecDeque<Chunk> = VecDeque::new();
    let mut failure: Option<Error> = None;
    let mut done = false;
    Box::new(std::iter::from_fn(move || loop {
        if let Some(chunk) = queue.pop_front() {
            return Some(Ok(chunk));
        }
        if let Some(error) = failure.take() {
            return Some(Err(error));
        }
        if done {
            return None;
        }
        match step(&mut queue) {
            Ok(true) => {}
            Ok(false) => done = true,
            Err(error) => {
                done = true;
                failure = Some(error);
            }
        }
    }))
}

/// The next chunk of the input of a filter.
pub fn pull(chunks: &mut ChunkIter) -> Result<Option<Chunk>> {
    chunks.next().transpose()
}

/// A port of `refinery.lib.meta.check_variable_name` for names that must not be derived ones.
pub fn check_variable_name(name: &str) -> Result<()> {
    let reason = if name.chars().count() == 1 && name.to_uppercase() == name && name != meta::TEMPVAL {
        "a capitalized single letter, which are reserved for state machines."
    } else if !meta::is_valid_variable_name(name) {
        "not an identifier."
    } else if meta::is_derived_name(name) {
        "reserved for a derived property."
    } else {
        return Ok(());
    };
    Err(Error::Value(format!("The variable name \"{}\" is invalid; it is {}", name, reason)))
}

/// Evaluates a Python expression against the meta variables of a chunk, as
/// `PythonExpression.Evaluate` does: a variable that the chunk does not have is an error.
pub fn evaluate(expression: &str, chunk: &Chunk) -> Result<Value> {
    multibin::parse_expression(expression.trim())?.eval(&|name| multibin::chunk_variable(chunk, name))
}

/// Applies a multibin suffix to the data of a chunk: a port of
/// `DelayedBinaryArgument(suffix, reverse=True, seed=chunk)(chunk)`.
pub fn apply_suffix(suffix: &str, chunk: &mut Chunk) -> Result<Vec<u8>> {
    let chain = Delayed::parse(suffix, Kind::Binary, true, Some(chunk.data.clone()))?;
    let value = chain.evaluate(Some(chunk))?;
    multibin::finish_binary(value, suffix)
}

/// The value of a meta variable as a unit reads it from the dictionary: strings are byte strings.
pub fn lookup(chunk: &Chunk, name: &str) -> Option<Value> {
    multibin::chunk_variable(chunk, name)
}

/// Equality of meta values, where a string equals the byte string that encodes it.
pub fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Str(x), Value::Bytes(y)) | (Value::Bytes(y), Value::Str(x)) => x.as_bytes() == &y[..],
        _ => crate::value::equals(a, b),
    }
}

/// A value as the key of a Python dictionary: equal values are equal keys.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum Key {
    None,
    Int(BigInt),
    Float(u64),
    Str(String),
    Bytes(Vec<u8>),
    Tuple(Vec<Key>),
}

impl Key {
    pub fn of(value: &Value) -> Result<Key> {
        Ok(match value {
            Value::None => Key::None,
            Value::Bool(b) => Key::Int(BigInt::from(*b as u8)),
            Value::Int(i) => Key::Int(i.clone()),
            Value::Float(f) if f.is_finite() && f.fract() == 0.0 => Key::Int(BigInt::from_f64(*f).unwrap_or_default()),
            Value::Float(f) => Key::Float(f.to_bits()),
            Value::Str(s) => Key::Str(s.clone()),
            Value::Bytes(b) => Key::Bytes(b.clone()),
            Value::Tuple(items) => Key::Tuple(items.iter().map(Key::of).collect::<Result<_>>()?),
            other => return Err(Error::Type(format!("unhashable type: '{}'", other.type_name()))),
        })
    }
}

/// What a format string field was resolved from: these are discarded by `jamv`.
pub type Used = Vec<String>;

fn written(key: &str, value: &Value) -> Vec<u8> {
    match value {
        Value::Bytes(b) => b.clone(),
        Value::Str(s) => s.as_bytes().to_vec(),
        // The derived variables entropy and ic are percentages, which print with four digits.
        Value::Float(f) if key == "entropy" || key == "ic" => format!("{:.4}", f).into_bytes(),
        Value::List(items) => {
            // Strings in containers are byte strings after normalization.
            let items: Vec<Value> = items
                .iter()
                .map(|v| match v {
                    Value::Str(s) => Value::Bytes(s.as_bytes().to_vec()),
                    other => other.clone(),
                })
                .collect();
            Value::List(items).to_py_str().into_bytes()
        }
        other => other.to_py_str().into_bytes(),
    }
}

/// Python's `int.__format__` for the presentation types of integers without grouping; `None`
/// if the specification is not valid for an integer or is not supported here.
fn format_int(value: &BigInt, spec: &str) -> Option<String> {
    let chars: Vec<char> = spec.chars().collect();
    let mut i = 0;
    let mut fill = ' ';
    let mut align: Option<char> = None;
    if chars.len() >= 2 && "<>=^".contains(chars[1]) {
        fill = chars[0];
        align = Some(chars[1]);
        i = 2;
    } else if !chars.is_empty() && "<>=^".contains(chars[0]) {
        align = Some(chars[0]);
        i = 1;
    }
    let mut sign = '-';
    if i < chars.len() && "+- ".contains(chars[i]) {
        sign = chars[i];
        i += 1;
    }
    let mut alternate = false;
    if i < chars.len() && chars[i] == '#' {
        alternate = true;
        i += 1;
    }
    if i < chars.len() && chars[i] == '0' {
        if align.is_none() {
            fill = '0';
            align = Some('=');
        }
        i += 1;
    }
    let mut width = 0usize;
    while i < chars.len() && chars[i].is_ascii_digit() {
        width = width.checked_mul(10)?.checked_add(chars[i].to_digit(10)? as usize)?;
        i += 1;
    }
    let kind = match chars.len() - i {
        0 => 'd',
        1 => chars[i],
        _ => return None,
    };
    let magnitude = num_traits::Signed::abs(value);
    let (prefix, digits) = match kind {
        'd' => ("", magnitude.to_string()),
        'x' => ("0x", format!("{:x}", magnitude)),
        'X' => ("0X", format!("{:X}", magnitude)),
        'o' => ("0o", format!("{:o}", magnitude)),
        'b' => ("0b", format!("{:b}", magnitude)),
        _ => return None,
    };
    let mut head = String::new();
    if num_traits::Signed::is_negative(value) {
        head.push('-');
    } else if sign != '-' {
        head.push(sign);
    }
    if alternate {
        head.push_str(prefix);
    }
    let length = head.chars().count() + digits.chars().count();
    let padding = width.saturating_sub(length);
    let pad = |n: usize| std::iter::repeat(fill).take(n).collect::<String>();
    Some(match align.unwrap_or('>') {
        '<' => format!("{}{}{}", head, digits, pad(padding)),
        '^' => format!("{}{}{}{}", pad(padding / 2), head, digits, pad(padding - padding / 2)),
        '=' => format!("{}{}{}", head, pad(padding), digits),
        _ => format!("{}{}{}", pad(padding), head, digits),
    })
}

/// Splits the text between the braces of a format field into the field itself, the conversion
/// after `!`, and the modifier after `:`.
fn split_field(text: &str) -> Result<(String, Option<char>, Option<String>)> {
    let chars: Vec<char> = text.chars().collect();
    let mut brackets = false;
    let mut k = 0;
    while k < chars.len() {
        match chars[k] {
            '[' => brackets = true,
            ']' => brackets = false,
            '!' | ':' if !brackets => break,
            _ => {}
        }
        k += 1;
    }
    let field: String = chars[..k].iter().collect();
    if k == chars.len() {
        return Ok((field, None, None));
    }
    let mut conversion = None;
    if chars[k] == '!' {
        let Some(c) = chars.get(k + 1) else {
            return Err(Error::Value("end of string while looking for conversion specifier".into()));
        };
        conversion = Some(*c);
        k += 2;
        if k < chars.len() && chars[k] != ':' {
            return Err(Error::Value("expected ':' after conversion specifier".into()));
        }
    }
    let modifier: Option<String> = if k < chars.len() { Some(chars[k + 1..].iter().collect()) } else { None };
    Ok((field, conversion, modifier))
}

/// Formats a string with the meta variables of a chunk; the chunk data is the only positional
/// argument. This is a port of `LazyMetaOracle.format` without the conversions (`{x!h}`), which
/// are reported as not implemented, as are modifiers for values other than integers and byte
/// strings.
pub fn format(spec: &str, chunk: &Chunk, used: &mut Used) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let chars: Vec<char> = spec.chars().collect();
    let mut i = 0;
    let mut literal = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c == '}' {
            if chars.get(i + 1) == Some(&'}') {
                literal.push('}');
                i += 2;
                continue;
            }
            return Err(Error::Value("Single '}' encountered in format string".into()));
        }
        if c != '{' {
            literal.push(c);
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'{') {
            literal.push('{');
            i += 2;
            continue;
        }
        out.extend_from_slice(std::mem::take(&mut literal).as_bytes());
        let mut depth = 1;
        let mut k = i + 1;
        let mut text = String::new();
        while k < chars.len() {
            match chars[k] {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            text.push(chars[k]);
            k += 1;
        }
        if depth != 0 {
            return Err(Error::Value("expected '}' before end of string".into()));
        }
        i = k + 1;
        let (field, conversion, modifier) = split_field(&text)?;
        if conversion.is_some() {
            return Err(Error::NotImplemented(format!("the conversion in the format field {{{}}}", text)));
        }
        let modifier = modifier.filter(|m| !m.is_empty());
        let unresolved = || {
            Error::Key(format!("The expression \"{}\" could not be resolved. Use {{{{ and }}}} for literal braces.", field))
        };
        // The name that the value was stored under, and the value.
        let mut value: Option<(String, Value)> = None;
        if field.is_empty() {
            value = Some((String::new(), Value::Bytes(chunk.data.clone())));
        }
        if value.is_none() {
            if let Ok(index) = crate::pyexpr::parse_int(&field, 0) {
                if index == BigInt::from(0) || index == BigInt::from(-1) {
                    value = Some((String::new(), Value::Bytes(chunk.data.clone())));
                }
            }
        }
        if value.is_none() {
            match chunk.var(&field) {
                Some(Value::None) | None => {}
                Some(found) => {
                    used.push(field.clone());
                    value = Some((field.clone(), found));
                }
            }
        }
        if value.is_none() {
            let resolved = match format(&field, chunk, used) {
                Ok(inner) => String::from_utf8(inner).unwrap_or_else(|_| field.clone()),
                Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
                Err(_) => field.clone(),
            };
            let known = chunk.meta.keys();
            let parsed = multibin::parse_expression(resolved.trim())
                .ok()
                .filter(|expression| expression.variables().iter().all(|name| known.contains(name)));
            let computed = match parsed {
                Some(expression) => match expression.eval(&|name| multibin::chunk_variable(chunk, name)) {
                    Ok(Value::None) => return Err(unresolved()),
                    Ok(computed) => computed,
                    Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
                    Err(_) => Value::Bytes(Vec::new()),
                },
                // What cannot be evaluated is itself the value when a modifier is applied to it.
                None if modifier.is_some() => Value::Str(resolved),
                None => return Err(unresolved()),
            };
            value = Some((String::new(), computed));
        }
        let (key, value) = value.unwrap();
        let Some(modifier) = modifier else {
            out.extend_from_slice(&written(&key, &value));
            continue;
        };
        let seed = match &value {
            Value::Int(number) if key != "size" => {
                if let Some(text) = format_int(number, &modifier) {
                    out.extend_from_slice(text.as_bytes());
                    continue;
                }
                // Anything else is a chain of handlers that is applied to the number itself.
                let handlers = format(modifier.trim(), chunk, used)?;
                let handlers =
                    String::from_utf8(handlers).map_err(|_| Error::Value("the modifier is not valid utf-8".into()))?;
                let chain = Delayed::parse_for_value(
                    &handlers,
                    Kind::NumSeq { typecheck: true },
                    true,
                    HVal::V(Value::Int(number.clone())),
                )?;
                let mut scratch = Chunk::new(Vec::new());
                scratch.meta.update_from(&chunk.meta);
                match multibin::finish_numseq(chain.evaluate(Some(&mut scratch))?, &handlers, true)? {
                    HVal::Seq(NumSeq::Bytes(data)) => out.extend_from_slice(&data),
                    HVal::Seq(NumSeq::Repeat(number)) => out.extend_from_slice(number.to_string().as_bytes()),
                    HVal::Seq(NumSeq::List(items)) => {
                        let items = Value::List(items.into_iter().map(Value::Int).collect());
                        out.extend_from_slice(items.to_py_str().as_bytes());
                    }
                    HVal::V(other) => out.extend_from_slice(&written("", &other)),
                    HVal::Seq(NumSeq::Lazy(..)) => {
                        return Err(Error::NotImplemented("formatting an unbounded sequence".into()));
                    }
                }
                continue;
            }
            Value::Bytes(data) => data.clone(),
            Value::Str(data) => data.as_bytes().to_vec(),
            _ => return Err(Error::NotImplemented(format!("the modifier in the format field {{{}}}", text))),
        };
        // The modifier of a byte string is a chain of multibin handlers in reverse notation.
        let handlers = format(modifier.trim(), chunk, used)?;
        let handlers = String::from_utf8(handlers).map_err(|_| Error::Value("the modifier is not valid utf-8".into()))?;
        let chain = Delayed::parse(&handlers, Kind::NumSeq { typecheck: true }, true, Some(seed.clone()))?;
        let mut scratch = Chunk::new(seed);
        scratch.meta.update_from(&chunk.meta);
        match multibin::finish_numseq(chain.evaluate(Some(&mut scratch))?, &handlers, true)? {
            HVal::Seq(NumSeq::Bytes(data)) => out.extend_from_slice(&data),
            HVal::Seq(NumSeq::Repeat(number)) => out.extend_from_slice(number.to_string().as_bytes()),
            HVal::Seq(NumSeq::List(items)) => {
                let items = Value::List(items.into_iter().map(Value::Int).collect());
                out.extend_from_slice(items.to_py_str().as_bytes());
            }
            HVal::V(other) => out.extend_from_slice(&written("", &other)),
            HVal::Seq(NumSeq::Lazy(..)) => {
                return Err(Error::NotImplemented("formatting an unbounded sequence".into()));
            }
        }
    }
    out.extend_from_slice(literal.as_bytes());
    Ok(out)
}

