//! `xj0`: extracts the fields of a JSON dictionary as meta variables; a port of `xj0` in
//! `refinery.units.formats.json`.

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::format::{Formatter, Positional};
use crate::json::{self, Json};
use crate::meta::{is_derived_name, is_valid_variable_name};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Extract a single field from a JSON document at depth 0.
#[derive(Default)]
pub struct Xj0;

/// `is_valid_variable_name(key, allow_derivations=False)`.
fn valid_name(key: &str) -> bool {
    is_valid_variable_name(key) && !is_derived_name(key)
}

/// `_acceptable`
fn acceptable(key: &str, value: &Json, nested: bool, all: bool) -> bool {
    if !valid_name(key) {
        return false;
    }
    match value {
        Json::Float(_) | Json::Int(_) | Json::Bool(_) | Json::Str(_) => true,
        Json::Object(entries) => all && entries.iter().all(|(k, v)| acceptable(k, v, true, all)),
        Json::Array(items) => !nested && items.iter().all(|t| acceptable(key, t, true, all)),
        _ => false,
    }
}

fn encode(text: &str) -> Result<Vec<u8>> {
    if json::has_lone_surrogate(text) {
        return Err(Error::Value("'utf-8' codec can't encode character: surrogates not allowed".into()));
    }
    Ok(text.as_bytes().to_vec())
}

/// `_convert`: the value of a meta variable for a JSON value.
fn convert(value: &Json, raw: bool) -> Result<Value> {
    Ok(match value {
        Json::Null => Value::None,
        Json::Bool(b) => Value::Bool(*b),
        Json::Int(i) => Value::Int(i.clone()),
        Json::Float(f) => Value::Float(*f),
        Json::Str(s) if raw => Value::Str(s.clone()),
        Json::Str(s) => Value::Bytes(encode(s)?),
        Json::Bytes(b) => Value::Bytes(b.clone()),
        Json::Array(items) => Value::List(items.iter().map(|t| convert(t, raw)).collect::<Result<_>>()?),
        Json::Object(entries) => Value::Dict(
            entries
                .iter()
                .map(|(k, v)| {
                    let key = if raw { Value::Str(k.clone()) } else { Value::Bytes(encode(k)?) };
                    Ok((key, convert(v, raw)?))
                })
                .collect::<Result<_>>()?,
        ),
    })
}

/// The names of the given symbols that the format string uses as fields: the set `used` that
/// `LazyMetaOracle.format` fills.
fn used_names(spec: &str, symbols: &[(String, Value)], used: &mut Vec<String>) {
    let chars: Vec<char> = spec.chars().collect();
    let mut k = 0;
    while k < chars.len() {
        let c = chars[k];
        if c == '}' {
            k += if chars.get(k + 1) == Some(&'}') { 2 } else { 1 };
            continue;
        }
        if c != '{' {
            k += 1;
            continue;
        }
        if chars.get(k + 1) == Some(&'{') {
            k += 2;
            continue;
        }
        // The field runs to the matching closing brace.
        let start = k + 1;
        let mut depth = 1;
        let mut end = start;
        while end < chars.len() {
            match chars[end] {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            end += 1;
        }
        let body: Vec<char> = chars[start..end.min(chars.len())].to_vec();
        // The name ends at the first `!` or `:` outside of brackets.
        let mut n = 0;
        let mut bracket = false;
        while n < body.len() {
            match body[n] {
                '[' => bracket = true,
                ']' => bracket = false,
                '!' | ':' if !bracket => break,
                _ => {}
            }
            n += 1;
        }
        let name: String = body[..n].iter().collect();
        let mut conversion = None;
        let mut modifier = String::new();
        if n < body.len() && body[n] == '!' {
            conversion = body.get(n + 1).map(|c| c.to_ascii_lowercase());
            if n + 2 < body.len() && body[n + 2] == ':' {
                modifier = body[n + 3..].iter().collect();
            }
        } else if n < body.len() {
            modifier = body[n + 1..].iter().collect();
        }
        let literal = matches!(conversion, Some('s' | 'a' | 'u' | 'h' | 'q' | 'n'));
        if !literal && !name.is_empty() && symbols.iter().any(|(k, _)| *k == name) && !used.contains(&name) {
            used.push(name);
        }
        if !modifier.is_empty() {
            used_names(modifier.trim(), symbols, used);
        }
        k = end + 1;
    }
}

impl Unit for Xj0 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let document = json::loads(&data.data)?;
        let Json::Object(entries) = document else {
            return Err(Error::Value("The input must be a JSON dictionary.".into()));
        };
        let all = args.flag("all");
        let raw = args.flag("raw");
        let mut symbols: Vec<(String, Value)> = Vec::new();
        for (key, value) in &entries {
            if acceptable(key, value, false, all) {
                symbols.push((key.clone(), convert(value, raw)?));
            }
        }
        let mut fmt = Vec::new();
        for item in args.list("fmt") {
            fmt.push(match item {
                Arg::Str(s) => s.clone(),
                Arg::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                other => return Err(Error::Type(format!("the format is not a string: {:?}", other))),
            });
        }
        let mut used = Vec::new();
        if !fmt.is_empty() {
            let spec = fmt.join(" ");
            let mut scratch = data.clone();
            for (key, value) in &symbols {
                scratch.meta.set(key, value.clone());
            }
            let result = Formatter::new(&scratch, vec![Positional::Chunk(data)], false).format(&spec, false)?;
            used_names(&spec, &symbols, &mut used);
            data.data = result;
        }
        if !args.flag("one") {
            for (key, value) in symbols {
                if !used.contains(&key) {
                    data.meta.set(&key, value);
                }
            }
        }
        out.pass(data);
        Ok(())
    }
}
