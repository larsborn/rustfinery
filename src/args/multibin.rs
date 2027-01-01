//! The multibin argument syntax: `handler[args]:handler:...:seed`.
//!
//! A port of `refinery.lib.argformats`. An argument is a chain of handlers applied to a seed
//! string. Some handlers need the chunk that the unit is processing (`copy`, `cut`, `var`, any
//! expression with a meta variable); an argument that uses one cannot be evaluated when the
//! command line is parsed and is *delayed* until data is available.

use std::sync::Arc;

use num_bigint::BigInt;
use num_traits::{One, Signed, ToPrimitive, Zero};

use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::meta;
use crate::pyexpr::{self, Expression};
use crate::value::{self, Value};

/// A sequence of integers that an argument evaluates to. It can be infinite.
#[derive(Clone)]
pub enum NumSeq {
    /// A single integer that repeats forever.
    Repeat(BigInt),
    Bytes(Vec<u8>),
    List(Vec<BigInt>),
    /// A lazily generated sequence and whether it is known to be infinite.
    Lazy(Arc<dyn Fn() -> Box<dyn Iterator<Item = BigInt>> + Send + Sync>, bool),
}

impl std::fmt::Debug for NumSeq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NumSeq::Repeat(v) => write!(f, "Repeat({})", v),
            NumSeq::Bytes(b) => write!(f, "Bytes({:?})", b),
            NumSeq::List(l) => write!(f, "List({:?})", l),
            NumSeq::Lazy(_, infinite) => write!(f, "Lazy(infinite={})", infinite),
        }
    }
}

impl NumSeq {
    pub fn iter(&self) -> Box<dyn Iterator<Item = BigInt> + '_> {
        match self {
            NumSeq::Repeat(v) => Box::new(std::iter::repeat(v.clone())),
            NumSeq::Bytes(b) => Box::new(b.iter().map(|x| BigInt::from(*x))),
            NumSeq::List(l) => Box::new(l.iter().cloned()),
            NumSeq::Lazy(make, _) => make(),
        }
    }

    pub fn infinite(&self) -> bool {
        matches!(self, NumSeq::Repeat(_) | NumSeq::Lazy(_, true))
    }

    /// The length of a finite, materialized sequence.
    pub fn len(&self) -> Option<usize> {
        match self {
            NumSeq::Bytes(b) => Some(b.len()),
            NumSeq::List(l) => Some(l.len()),
            _ => None,
        }
    }

    /// The same items, repeated forever, as `infinitize` does.
    pub fn cycled(self) -> NumSeq {
        if self.infinite() {
            return self;
        }
        let inner = self;
        NumSeq::Lazy(
            Arc::new(move || {
                let items: Vec<BigInt> = inner.iter().collect();
                if items.is_empty() {
                    Box::new(std::iter::empty())
                } else {
                    Box::new(items.into_iter().cycle())
                }
            }),
            true,
        )
    }
}

/// A value that passes through the handler chain.
#[derive(Clone, Debug)]
pub enum HVal {
    V(Value),
    Seq(NumSeq),
}

impl HVal {
    fn type_name(&self) -> &'static str {
        match self {
            HVal::V(v) => v.type_name(),
            HVal::Seq(_) => "iterable",
        }
    }

    fn into_seq(self) -> Result<NumSeq> {
        match self {
            HVal::Seq(s) => Ok(s),
            HVal::V(Value::Bytes(b)) => Ok(NumSeq::Bytes(b)),
            HVal::V(Value::Str(s)) => Ok(NumSeq::Bytes(s.into_bytes())),
            HVal::V(Value::List(l)) | HVal::V(Value::Tuple(l)) => l
                .iter()
                .map(|v| v.as_int().ok_or_else(|| Error::argument("the sequence contains an item that is not an integer")))
                .collect::<Result<Vec<_>>>()
                .map(NumSeq::List),
            // A handler that expects a sequence of integers receives a single integer as a
            // sequence with one item.
            HVal::V(v) => match v.as_int() {
                Some(i) => Ok(NumSeq::List(vec![i])),
                None => Err(Error::argument(format!("a value of type {} is not a sequence of integers", v.type_name()))),
            },
        }
    }
}

/// A slice or, where a unit permits it, a single integer.
#[derive(Clone, Debug, PartialEq)]
pub enum SliceVal {
    Int(BigInt),
    Slice(Option<BigInt>, Option<BigInt>, Option<BigInt>),
}

impl SliceVal {
    pub fn as_value(&self) -> Value {
        let part = |v: &Option<BigInt>| v.clone().map(Value::Int).unwrap_or(Value::None);
        match self {
            SliceVal::Int(i) => Value::Int(i.clone()),
            SliceVal::Slice(a, b, c) => Value::Slice(Box::new((part(a), part(b), part(c)))),
        }
    }

    /// The slice with its second part read as a length relative to the first, as `relslice`.
    pub fn relative(self) -> SliceVal {
        match self {
            SliceVal::Slice(start, Some(stop), step) => {
                let begin = start.clone().unwrap_or_else(BigInt::zero);
                let stop = stop + &begin;
                let step = match step {
                    None if stop < begin => Some(-BigInt::one()),
                    other => other,
                };
                SliceVal::Slice(Some(begin), Some(stop), step)
            }
            other => other,
        }
    }

    /// Applies the slice to a byte string.
    pub fn apply(&self, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            SliceVal::Int(_) => Err(Error::Type("an integer is not a slice".into())),
            SliceVal::Slice(a, b, c) => {
                let (start, stop, step) = value::slice_indices(a.as_ref(), b.as_ref(), c.as_ref(), data.len())?;
                if step == 1 {
                    return Ok(if start < stop { data[start as usize..stop as usize].to_vec() } else { Vec::new() });
                }
                Ok(value::slice_positions(start, stop, step).into_iter().map(|k| data[k]).collect())
            }
        }
    }

    /// Removes the bytes that the slice selects from a byte string.
    pub fn delete(&self, data: &mut Vec<u8>) -> Result<()> {
        match self {
            SliceVal::Int(_) => Err(Error::Type("an integer is not a slice".into())),
            SliceVal::Slice(a, b, c) => {
                let (start, stop, step) = value::slice_indices(a.as_ref(), b.as_ref(), c.as_ref(), data.len())?;
                if step == 1 {
                    if start < stop {
                        data.drain(start as usize..stop as usize);
                    }
                    return Ok(());
                }
                let mut drop = vec![false; data.len()];
                for k in value::slice_positions(start, stop, step) {
                    drop[k] = true;
                }
                let mut k = 0;
                data.retain(|_| {
                    k += 1;
                    !drop[k - 1]
                });
                Ok(())
            }
        }
    }
}

/// The meta variables of a chunk as expressions see them: strings are byte strings.
pub fn chunk_variable(chunk: &Chunk, name: &str) -> Option<Value> {
    chunk.var(name).map(|v| match v {
        Value::Str(s) => Value::Bytes(s.into_bytes()),
        other => other,
    })
}

/// Parses an expression the way refinery arguments do: string literals are byte strings and
/// the matrix product operator is exclusive or.
pub fn parse_expression(source: &str) -> Result<Expression> {
    Expression::parse(source).map(|e| e.refined())
}

fn too_lazy() -> Error {
    Error::TooLazy
}

fn parse_float_prefix(text: &str) -> Vec<(f64, &str)> {
    // The candidates for a match of `[-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?` at the start,
    // longest first, each with the rest of the text.
    let bytes = text.as_bytes();
    let mut i = 0;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let mut mantissa_end = i;
    if i < bytes.len() && bytes[i] == b'.' {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > i + 1 {
            mantissa_end = j;
        }
    }
    if mantissa_end == digits_start {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut k = mantissa_end;
    if k < bytes.len() && (bytes[k] == b'e' || bytes[k] == b'E') {
        k += 1;
        if k < bytes.len() && (bytes[k] == b'-' || bytes[k] == b'+') {
            k += 1;
        }
        let exponent_digits = k;
        while k < bytes.len() && bytes[k].is_ascii_digit() {
            k += 1;
        }
        if k > exponent_digits {
            if let Ok(v) = text[..k].parse::<f64>() {
                out.push((v, &text[k..]));
            }
        }
    }
    if let Ok(v) = text[..mantissa_end].parse::<f64>() {
        out.push((v, &text[mantissa_end..]));
    }
    out
}

/// The shortcuts that take precedence over Python syntax: `25%` and sizes like `4K` or `1.5MiB`.
fn shorthand(expression: &str) -> Option<Value> {
    let bytes = expression.as_bytes();
    if (2..=3).contains(&bytes.len()) && bytes[bytes.len() - 1] == b'%' {
        let digits = &expression[..expression.len() - 1];
        if digits.bytes().all(|b| b.is_ascii_digit()) && !digits.starts_with('0') {
            return Some(Value::Float(digits.parse::<f64>().unwrap() / 100.0));
        }
    }
    for (base, rest) in parse_float_prefix(expression) {
        let unit = rest.to_ascii_uppercase();
        let mut chars = unit.chars();
        let Some(step) = chars.next().and_then(|c| "KMGTPE".find(c)) else { continue };
        let tail: String = chars.collect();
        let kilo: f64 = match tail.as_str() {
            "" | "B" => 1000.0,
            "I" | "IB" => 1024.0,
            _ => continue,
        };
        let scaled = base * kilo.powi(step as i32 + 1);
        return num_traits::FromPrimitive::from_f64(scaled.trunc()).map(Value::Int);
    }
    None
}

/// What `LazyPythonExpression` returns: a value, or an expression that needs the chunk.
pub enum Lazy {
    Ready(Value),
    Pending(Expression),
}

pub fn lazy_python_expression(expression: &str) -> Result<Lazy> {
    let expression = expression.trim();
    if let Some(v) = shorthand(expression) {
        return Ok(Lazy::Ready(v));
    }
    let parsed = parse_expression(expression)?;
    if parsed.variables().is_empty() {
        Ok(Lazy::Ready(parsed.eval_const()?))
    } else {
        Ok(Lazy::Pending(parsed))
    }
}

/// Evaluates an expression against the variables of a chunk; a missing variable is an error.
pub fn evaluate_with(expression: &str, chunk: &Chunk) -> Result<Value> {
    let expression = expression.trim();
    if let Some(v) = shorthand(expression) {
        return Ok(v);
    }
    parse_expression(expression)?.eval(&|name| chunk_variable(chunk, name))
}

fn evaluate_pending(parsed: &Expression, chunk: &Chunk) -> Result<Value> {
    match parsed.eval(&|name| chunk_variable(chunk, name)) {
        // A byte string can accidentally look like an expression, e.g. `B0fGtH*9/HKlwT`.
        Err(Error::VariableMissing(_)) => Ok(Value::Bytes(parsed.source.as_bytes().to_vec())),
        other => other,
    }
}

fn slice_part(value: Value) -> Result<Option<BigInt>> {
    match value {
        Value::None => Ok(None),
        Value::Bytes(b) if matches!(b.len(), 1 | 2 | 4 | 8 | 16) => Ok(Some(value::int_from_bytes(&b, false))),
        other => match other.as_int() {
            Some(i) => Ok(Some(i)),
            None => Err(Error::Type(format!(
                "The value {} of type {} cannot be used as a slice index.",
                other.repr(),
                other.type_name()
            ))),
        },
    }
}

fn slice_from_value(value: &Value, data: Option<&Chunk>, intok: bool) -> Result<SliceVal> {
    match value {
        Value::Slice(s) => Ok(SliceVal::Slice(slice_part(s.0.clone())?, slice_part(s.1.clone())?, slice_part(s.2.clone())?)),
        Value::Bytes(b) => {
            let text = String::from_utf8(b.clone()).map_err(|_| Error::argument("the slice expression is not valid utf-8"))?;
            sliceobj(&text, data, intok, true)
        }
        Value::Str(s) => sliceobj(s, data, intok, true),
        other => match other.as_int() {
            Some(i) if intok => Ok(SliceVal::Int(i)),
            Some(i) => Ok(SliceVal::Slice(Some(i.clone()), Some(i + 1), Some(BigInt::one()))),
            None => Err(Error::argument(format!("a value of type {} is not a slice", other.type_name()))),
        },
    }
}

/// Parses a slice whose parts are expressions. Without data, a slice that needs a variable is
/// reported as too lazy.
pub fn sliceobj(expression: &str, data: Option<&Chunk>, intok: bool, is_final: bool) -> Result<SliceVal> {
    if let Some(chunk) = data {
        if meta::is_valid_variable_name(expression) {
            if let Some(v) = chunk_variable(chunk, expression) {
                if let Ok(s) = slice_from_value(&v, data, intok) {
                    return Ok(s);
                }
            }
        }
    }
    let parts: Vec<&str> = if expression.is_empty() { vec!["", ""] } else { expression.split(':').collect() };
    if parts.len() > 3 {
        return Err(Error::argument(format!("The expression \"{}\" is not a valid slice.", expression)));
    }
    let mut values: Vec<Value> = Vec::with_capacity(3);
    for part in &parts {
        if part.is_empty() {
            values.push(Value::None);
            continue;
        }
        let evaluated = match data {
            Some(chunk) => evaluate_with(part, chunk),
            None => {
                let trimmed = part.trim();
                match shorthand(trimmed) {
                    Some(v) => Ok(v),
                    None => parse_expression(trimmed).and_then(|e| e.eval_const()),
                }
            }
        };
        match evaluated {
            Ok(v) => values.push(v),
            Err(Error::VariableMissing(name)) => {
                if is_final {
                    return Err(Error::VariableMissing(name));
                }
                return match data {
                    None => Err(too_lazy()),
                    Some(chunk) => {
                        let delayed = Delayed::parse(expression, Kind::NumSeq { typecheck: true }, false, None)?;
                        let mut scratch = chunk.clone();
                        match delayed.evaluate(Some(&mut scratch))? {
                            HVal::V(v) => slice_from_value(&v, data, intok),
                            HVal::Seq(NumSeq::Bytes(b)) => slice_from_value(&Value::Bytes(b), data, intok),
                            HVal::Seq(NumSeq::Repeat(i)) => slice_from_value(&Value::Int(i), data, intok),
                            HVal::Seq(_) => Err(Error::argument("a sequence of integers is not a slice")),
                        }
                    }
                };
            }
            Err(e) => return Err(e),
        }
    }
    if values.len() == 1 {
        let k = values.pop().unwrap();
        if intok {
            return match k {
                Value::None => Ok(SliceVal::Slice(None, None, None)),
                other => match other.as_int() {
                    Some(i) => Ok(SliceVal::Int(i)),
                    None => Err(Error::Type(format!("the value {} is not an integer", other.repr()))),
                },
            };
        }
        let k = k.as_int().ok_or_else(|| Error::Type("a slice index has to be an integer".into()))?;
        let next: BigInt = &k + 1;
        return Ok(if next.is_zero() {
            SliceVal::Slice(Some(k), None, None)
        } else {
            SliceVal::Slice(Some(k), Some(next), None)
        });
    }
    let mut it = values.into_iter().map(slice_part);
    let start = it.next().transpose()?.flatten();
    let stop = it.next().transpose()?.flatten();
    let step = it.next().transpose()?.flatten();
    Ok(SliceVal::Slice(start, stop, step))
}

pub fn relslice(expression: &str, data: Option<&Chunk>) -> Result<SliceVal> {
    sliceobj(expression, data, false, false).map(SliceVal::relative)
}

/// Which kind of argument a handler chain computes; this decides the default handler and the
/// conversion of the final value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Binary,
    Path,
    Number { min: Option<i64>, max: Option<i64> },
    NumSeq { typecheck: bool },
    RegExp,
}

#[derive(Clone, Debug)]
pub struct Delayed {
    pub expression: String,
    pub kind: Kind,
    /// The handlers in the order in which they are applied; `None` is the default handler.
    modifiers: Vec<(Option<String>, Vec<String>)>,
    seed: Seed,
}

#[derive(Clone, Debug)]
enum Seed {
    Text(String),
    Data(Vec<u8>),
    /// A value that is neither text nor a byte string, such as an integer variable.
    Other(HVal),
}

const FINAL: &[&str] = &[
    "s", "S", "u", "U", "a", "A", "h", "H", "q", "Q", "read", "range", "env", "c", "copy", "x", "cut", "v",
    "var", "eat", "rng", "prng", "rand",
];

const HANDLERS: &[&str] = &[
    "s", "S", "u", "U", "a", "A", "!h", "!H", "h", "H", "n", "!n", "q", "Q", "read", "readfrom", "range", "env",
    "pos", "rx", "c", "copy", "x", "cut", "pd", "pb", "pn", "px", "v", "var", "eat", "e", "E", "eval", "btoi",
    "itob", "inc", "dec", "take", "cycle", "rng", "prng", "rand", "be", "le", "reduce",
];

const REGEXP_HANDLERS: &[&str] = &["f", "yara", "y", "Y"];

/// Normalizes all word separators in a name to underscores.
pub fn normalize_to_identifier(words: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in words.chars() {
        if c.is_whitespace() || "-_.,;:/\\".contains(c) {
            gap = true;
        } else {
            if gap && !out.is_empty() {
                out.push('_');
            }
            gap = false;
            out.push(c);
        }
    }
    out
}

fn unit_reference(modifier: &str) -> Option<(String, bool)> {
    let normalized = normalize_to_identifier(modifier);
    match normalized.rfind('!') {
        None => Some((normalized, false)),
        Some(0) => Some((normalized[1..].to_string(), true)),
        Some(_) => None,
    }
}

fn split_expression(expression: &str, reverse: bool) -> (String, Option<String>) {
    let chars: Vec<(usize, char)> = expression.char_indices().collect();
    let (inc, dec) = if reverse { (']', '[') } else { ('[', ']') };
    let mut visited = false;
    let mut brackets = 0usize;
    let order: Box<dyn Iterator<Item = &(usize, char)>> =
        if reverse { Box::new(chars.iter().rev()) } else { Box::new(chars.iter()) };
    for (k, character) in order {
        if *character == inc {
            if brackets == 0 {
                if visited {
                    break;
                }
                visited = true;
            }
            brackets += 1;
            continue;
        }
        if *character == dec {
            if brackets == 0 {
                break;
            }
            brackets -= 1;
            continue;
        }
        if brackets == 0 && *character == ':' {
            let head = expression[..*k].to_string();
            let tail = expression[*k + 1..].to_string();
            return if reverse { (head, Some(tail)) } else { (tail, Some(head)) };
        }
    }
    (expression.to_string(), None)
}

/// Splits the outermost handler off an expression: its name, its arguments, and the rest.
fn split_modifier(sequence: &str, reverse: bool, requires_seed: bool) -> Result<(Option<String>, Vec<String>, String)> {
    let (rest, expression) = split_expression(sequence, reverse);
    let (expression, rest) = match expression {
        Some(e) => (e, rest),
        None => {
            if requires_seed {
                return Ok((None, Vec::new(), rest));
            }
            (rest, String::new())
        }
    };
    let mut name = expression.clone();
    let mut arguments = Vec::new();
    let mut brackets = 0usize;
    let mut offset = 0usize;
    for (k, character) in expression.char_indices() {
        match character {
            '[' => {
                if brackets == 0 {
                    if offset != 0 {
                        return Err(Error::argument(format!(
                            "Unexpected error parsing \"{}\": Double argument list.",
                            expression
                        )));
                    }
                    name = expression[..k].to_string();
                    offset = k + 1;
                }
                brackets += 1;
                continue;
            }
            ']' => {
                if brackets == 1 {
                    arguments.push(expression[offset..k].to_string());
                } else if brackets == 0 {
                    if offset != 0 {
                        return Err(Error::argument(format!(
                            "Unable to parse \"{}\": Too many closing brackets.",
                            expression
                        )));
                    }
                    break;
                }
                brackets -= 1;
                continue;
            }
            ',' => {
                if brackets == 1 {
                    arguments.push(expression[offset..k].to_string());
                    offset = k + 1;
                }
            }
            ':' if brackets == 0 => {
                return Err(Error::argument(format!("Unexpected error parsing \"{}\".", expression)));
            }
            _ => {}
        }
    }
    Ok((Some(name), arguments, rest))
}

impl Delayed {
    fn knows(kind: Kind, name: &str) -> bool {
        HANDLERS.contains(&name) || (kind == Kind::RegExp && REGEXP_HANDLERS.contains(&name))
    }

    fn can_handle(kind: Kind, name: &str, arguments: &[String]) -> Result<bool> {
        if Self::knows(kind, name) {
            return Ok(true);
        }
        let Some((unit, _)) = unit_reference(name) else { return Ok(false) };
        if !crate::unit::exists(&unit) {
            return Ok(false);
        }
        // Building the unit validates its arguments: an invalid argument list is an error of the
        // command line, not a reason to read the expression as plain text.
        crate::unit::Instance::assemble(&unit, arguments).map(|_| true)
    }

    /// Whether the expression starts with a handler, judged by the handler name alone.
    pub fn starts_with_handler(expression: &str, kind: Kind) -> bool {
        match split_modifier(expression, false, true) {
            Ok((Some(name), _, _)) if !name.is_empty() => {
                Self::knows(kind, &name) || unit_reference(&name).map_or(false, |(u, _)| crate::unit::exists(&u))
            }
            _ => false,
        }
    }

    pub fn parse(expression: &str, kind: Kind, reverse: bool, seed: Option<Vec<u8>>) -> Result<Delayed> {
        let requires_seed = seed.is_none();
        let mut modifiers = Vec::new();
        let mut rest = expression.to_string();
        let mut finalized = false;
        while !finalized {
            let (name, arguments, next) = split_modifier(&rest, reverse, requires_seed)?;
            let Some(name) = name.filter(|n| !n.is_empty()) else { break };
            if !Self::can_handle(kind, &name, &arguments)? {
                break;
            }
            finalized = FINAL.contains(&name.as_str()) || (kind == Kind::RegExp && name == "f");
            modifiers.push((Some(name), arguments));
            rest = next;
        }
        let seed = if finalized {
            match seed {
                Some(data) if rest.is_empty() => Seed::Data(data),
                _ => Seed::Text(rest),
            }
        } else if let Some(data) = seed {
            if !rest.is_empty() {
                return Err(Error::Value(format!(
                    "{}expression {} was not fully parsed.",
                    if reverse { "reverse " } else { "" },
                    expression
                )));
            }
            Seed::Data(data)
        } else {
            modifiers.push((None, Vec::new()));
            Seed::Text(rest)
        };
        modifiers.reverse();
        Ok(Delayed { expression: expression.to_string(), kind, modifiers, seed })
    }

    /// Parses a chain of handlers that is applied to a given value, as `DelayedArgument.Apply`
    /// does for the value of a meta variable: the expression consists of handlers only, in
    /// reverse notation if `reverse` is set. Text is passed to the handlers as its UTF-8 encoding.
    pub fn parse_for_value(expression: &str, kind: Kind, reverse: bool, seed: HVal) -> Result<Delayed> {
        let bytes = match &seed {
            HVal::V(Value::Bytes(b)) => Some(b.clone()),
            HVal::V(Value::Str(s)) => Some(s.as_bytes().to_vec()),
            HVal::Seq(NumSeq::Bytes(b)) => Some(b.clone()),
            _ => None,
        };
        let mut delayed = Delayed::parse(expression, kind, reverse, Some(bytes.clone().unwrap_or_default()))?;
        if bytes.is_none() {
            if let Seed::Data(_) = delayed.seed {
                delayed.seed = Seed::Other(seed);
            }
        }
        Ok(delayed)
    }

    /// Applies the handler chain. Without data, an argument that needs it is reported as
    /// `Error::TooLazy`.
    pub fn evaluate(&self, mut data: Option<&mut Chunk>) -> Result<HVal> {
        let mut arg = match &self.seed {
            Seed::Text(s) => HVal::V(Value::Str(s.clone())),
            Seed::Data(d) => HVal::V(Value::Bytes(d.clone())),
            Seed::Other(v) => v.clone(),
        };
        for (name, arguments) in &self.modifiers {
            arg = match self.apply(arg, name.as_deref(), arguments, &mut data) {
                Err(Error::VariableMissing(v)) if data.is_none() => {
                    let _ = v;
                    return Err(too_lazy());
                }
                other => other?,
            };
        }
        Ok(arg)
    }

    fn default_handler(&self, expression: String) -> Result<HVal> {
        match self.kind {
            Kind::Binary => Ok(HVal::V(Value::Bytes(read_file_or_encode(&expression)))),
            Kind::Path => Ok(HVal::V(Value::Bytes(expression.into_bytes()))),
            Kind::Number { .. } => match lazy_python_expression(&expression)? {
                Lazy::Ready(v) => Ok(HVal::V(v)),
                Lazy::Pending(_) => Err(Error::Pending(expression)),
            },
            Kind::NumSeq { .. } => {
                if let Ok(data) = std::fs::read(&expression) {
                    return Ok(HVal::V(Value::Bytes(data)));
                }
                match lazy_python_expression(&expression) {
                    Ok(Lazy::Ready(v)) => Ok(HVal::V(v)),
                    Ok(Lazy::Pending(_)) => Err(Error::Pending(expression)),
                    Err(_) => Ok(HVal::V(Value::Bytes(read_file_or_encode(&expression)))),
                }
            }
            Kind::RegExp => Ok(HVal::V(Value::Bytes(crate::regex::extend_pattern(&expression)?))),
        }
    }

    fn apply(
        &self,
        arg: HVal,
        name: Option<&str>,
        arguments: &[String],
        data: &mut Option<&mut Chunk>,
    ) -> Result<HVal> {
        let text = |arg: &HVal| -> Result<String> {
            match arg {
                HVal::V(Value::Str(s)) => Ok(s.clone()),
                HVal::V(Value::Bytes(b)) => {
                    String::from_utf8(b.clone()).map_err(|_| Error::argument("the handler input is not valid utf-8"))
                }
                other => Err(Error::argument(format!("the handler expects a string, not {}", other.type_name()))),
            }
        };
        let binary = |arg: &HVal| -> Result<Vec<u8>> {
            match arg {
                HVal::V(Value::Bytes(b)) => Ok(b.clone()),
                HVal::V(Value::Str(s)) => Ok(s.as_bytes().to_vec()),
                HVal::Seq(NumSeq::Bytes(b)) => Ok(b.clone()),
                other => Err(Error::argument(format!("the handler expects a byte string, not {}", other.type_name()))),
            }
        };
        // `copy` and `cut` receive the value itself as their region; an integer works as one.
        let region_text = |arg: &HVal| -> Result<String> {
            match arg {
                HVal::V(Value::Bool(b)) => Ok((*b as u8).to_string()),
                HVal::V(Value::Int(i)) | HVal::Seq(NumSeq::Repeat(i)) => Ok(i.to_string()),
                other => text(other),
            }
        };
        // The handlers for integer sequences are annotated with `Iterable[int]`; the dispatcher
        // wraps an integer into a tuple, but a boolean is passed on and is not iterable.
        if matches!(name, Some("itob" | "inc" | "dec" | "take" | "cycle" | "reduce")) {
            if let HVal::V(v @ (Value::Bool(_) | Value::Float(_))) = &arg {
                return Err(Error::Type(format!("'{}' object is not iterable", v.type_name())));
            }
        }
        let parameter = |k: usize| arguments.get(k).map(String::as_str).filter(|s| !s.is_empty());
        let int_parameter = |k: usize| -> Result<Option<BigInt>> {
            parameter(k).map(|s| pyexpr::parse_int(s, 0)).transpose()
        };
        let bytes = |b: Vec<u8>| Ok(HVal::V(Value::Bytes(b)));

        let Some(name) = name else {
            let expression = text(&arg)?;
            return match self.default_handler(expression) {
                Err(Error::Pending(expression)) => {
                    let Some(chunk) = data.as_deref() else { return Err(too_lazy()) };
                    let parsed = parse_expression(expression.trim())?;
                    Ok(HVal::V(evaluate_pending(&parsed, chunk)?))
                }
                other => other,
            };
        };

        match name {
            "s" | "S" => bytes(text(&arg)?.into_bytes()),
            "u" | "U" => bytes(text(&arg)?.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()),
            "a" | "A" => {
                let mut out = Vec::new();
                for c in text(&arg)?.chars() {
                    let code = c as u32;
                    if code > 0xFF {
                        return Err(Error::Value("the string cannot be encoded as latin-1".into()));
                    }
                    out.push(code as u8);
                }
                bytes(out)
            }
            "!h" | "!H" => bytes(binary(&arg)?.iter().flat_map(|b| format!("{:02X}", b).into_bytes()).collect()),
            "h" | "H" => {
                let digits = text(&arg)?;
                if digits.len() % 2 != 0 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::Value("Non-base16 digit found".into()));
                }
                bytes(
                    digits
                        .as_bytes()
                        .chunks(2)
                        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                        .collect(),
                )
            }
            "q" | "Q" => bytes(unquote_to_bytes(&text(&arg)?)),
            "n" => self.apply_unit("esc", false, &[], HVal::V(Value::Bytes(binary(&arg)?)), data),
            "!n" => self.apply_unit("esc", true, &["-q".to_string()], HVal::V(Value::Bytes(binary(&arg)?)), data),
            "env" => {
                let key = text(&arg)?;
                std::env::var(&key).map(|v| HVal::V(Value::Str(v))).map_err(|_| Error::Key(key))
            }
            "rx" => bytes(crate::regex::escape(&binary(&arg)?)),
            "c" | "copy" => {
                let region = region_text(&arg)?;
                let Some(chunk) = data.as_deref() else { return Err(too_lazy()) };
                bytes(relslice(&region, Some(chunk))?.apply(&chunk.data)?)
            }
            "x" | "cut" => {
                let region = region_text(&arg)?;
                let Some(chunk) = data.as_deref_mut() else { return Err(too_lazy()) };
                let bounds = relslice(&region, Some(chunk))?;
                let result = bounds.apply(&chunk.data)?;
                bounds.delete(&mut chunk.data)?;
                bytes(result)
            }
            "v" | "var" | "eat" => {
                let pattern = text(&arg)?;
                let Some(chunk) = data.as_deref_mut() else { return Err(too_lazy()) };
                let mut key = if is_variable_pattern(&pattern) {
                    pattern
                } else {
                    let delayed = Delayed::parse(&pattern, Kind::Binary, false, None)?;
                    match delayed.evaluate(Some(chunk))? {
                        HVal::V(Value::Bytes(b)) => {
                            String::from_utf8(b).map_err(|_| Error::argument("the variable name is not valid utf-8"))?
                        }
                        HVal::V(Value::Str(s)) => s,
                        other => {
                            return Err(Error::argument(format!("a {} cannot name a variable", other.type_name())))
                        }
                    }
                };
                if !chunk.meta.contains(&key) {
                    let options: Vec<String> = chunk.meta.keys().into_iter().filter(|n| fnmatch(n, &key)).collect();
                    if options.len() == 1 {
                        key = options.into_iter().next().unwrap();
                    }
                }
                let value = chunk.var(&key).ok_or_else(|| Error::VariableMissing(key.clone()))?;
                if name == "eat" {
                    chunk.meta.discard(&key);
                }
                interpret_variable(&key, value)
            }
            "e" | "E" | "eval" => {
                let expression = match &arg {
                    HVal::V(Value::Bytes(_)) | HVal::V(Value::Str(_)) => text(&arg)?,
                    _ => return Ok(arg),
                };
                match lazy_python_expression(&expression)? {
                    Lazy::Ready(v) => Ok(HVal::V(v)),
                    Lazy::Pending(parsed) => {
                        let Some(chunk) = data.as_deref() else { return Err(too_lazy()) };
                        Ok(HVal::V(evaluate_pending(&parsed, chunk)?))
                    }
                }
            }
            "range" => {
                let region = text(&arg)?;
                let slice = match sliceobj(&region, data.as_deref(), true, false) {
                    Err(Error::VariableMissing(_)) => return Err(too_lazy()),
                    other => other?,
                };
                let (start, stop, step) = match slice {
                    SliceVal::Int(i) => (None, Some(i), None),
                    SliceVal::Slice(a, b, c) => (a, b, c),
                };
                let min = start.filter(|v| !v.is_zero()).unwrap_or_else(BigInt::zero);
                let inc = step.filter(|v| !v.is_zero()).unwrap_or_else(BigInt::one);
                let max = stop.filter(|v| !v.is_zero());
                if let Some(m) = &max {
                    if m < &min {
                        return Err(Error::Value(format!("The maximum {} is lesser than the minimum {}.", m, min)));
                    }
                }
                if inc.is_negative() {
                    return Err(Error::Value("Negative step size not supported for range expressions.".into()));
                }
                let Some(max) = max else {
                    let (first, inc) = (min, inc);
                    return Ok(HVal::Seq(NumSeq::Lazy(
                        Arc::new(move || {
                            let (mut k, inc) = (first.clone(), inc.clone());
                            Box::new(std::iter::from_fn(move || {
                                let item = k.clone();
                                k += &inc;
                                Some(item)
                            }))
                        }),
                        true,
                    )));
                };
                let max = max - 1;
                let mut items = Vec::new();
                let mut k = min.clone();
                while k <= max {
                    if items.len() > 0x1000_0000 {
                        return Err(Error::Value("the range is too large".into()));
                    }
                    items.push(k.clone());
                    k += &inc;
                }
                if !min.is_negative() && max <= BigInt::from(0x100) && items.iter().all(|v| v < &BigInt::from(0x100)) {
                    return bytes(items.iter().map(|v| v.to_u8().unwrap()).collect());
                }
                Ok(HVal::Seq(NumSeq::List(items)))
            }
            "btoi" => {
                let binary = binary(&arg)?;
                let size = int_parameter(0)?.unwrap_or_else(BigInt::zero);
                let step = int_parameter(1)?.and_then(|s| s.to_usize()).unwrap_or(0);
                let big = size.is_negative();
                let mut size = size.abs().to_usize().ok_or_else(|| Error::Value("the block size is too large".into()))?;
                if size == 0 {
                    size = if binary.len() % 2 != 0 {
                        1
                    } else if binary.len() % 4 != 0 {
                        2
                    } else {
                        4
                    };
                }
                Ok(HVal::Seq(NumSeq::List(crate::chunks::unpack(&binary, size, big, step, false))))
            }
            "itob" => {
                let size = int_parameter(0)?.unwrap_or_else(BigInt::zero);
                let big = size.is_negative();
                let size = size.abs().to_usize().ok_or_else(|| Error::Value("the block size is too large".into()))?;
                let seq = arg.into_seq()?;
                if seq.infinite() {
                    return Err(Error::Value("cannot pack an infinite sequence".into()));
                }
                let mut integers: Vec<BigInt> = seq.iter().collect();
                let size = if size == 0 {
                    integers.iter().map(|n| ((n.bits() + 7) / 8) as usize).max().unwrap_or(1).max(1)
                } else {
                    let mask = (BigInt::one() << (size * 8)) - 1;
                    integers.iter_mut().for_each(|n| *n = &*n & &mask);
                    size
                };
                bytes(crate::chunks::pack(&integers, size, big)?)
            }
            "inc" | "dec" => {
                let precision = int_parameter(0)?.filter(|p| !p.is_zero()).and_then(|p| p.to_u32()).unwrap_or(64);
                let it = arg.into_seq()?.cycled();
                let decrement = name == "dec";
                if data.is_none() {
                    return Err(too_lazy());
                }
                let mask: BigInt = (BigInt::one() << precision) - 1;
                Ok(HVal::Seq(NumSeq::Lazy(
                    Arc::new(move || {
                        let mask = mask.clone();
                        let mut counter = BigInt::zero();
                        let source: Vec<BigInt> = match &it {
                            NumSeq::Repeat(v) => vec![v.clone()],
                            other if !other.infinite() => other.iter().collect(),
                            _ => Vec::new(),
                        };
                        let mut inner: Box<dyn Iterator<Item = BigInt>> = if source.is_empty() {
                            Box::new(OwnedIter::new(it.clone()))
                        } else {
                            Box::new(source.into_iter().cycle())
                        };
                        Box::new(std::iter::from_fn(move || {
                            let a = inner.next()?;
                            let value = if decrement { (&a - &counter) & &mask } else { (&a + &counter) & &mask };
                            counter = (&counter + 1) & &mask;
                            Some(value)
                        }))
                    }),
                    true,
                )))
            }
            "cycle" => Ok(HVal::Seq(arg.into_seq()?.cycled())),
            "take" => {
                let bounds = match parameter(0) {
                    None => SliceVal::Slice(Some(BigInt::one()), None, None),
                    Some(text) => sliceobj(text, data.as_deref(), false, false)?,
                };
                let SliceVal::Slice(a, b, c) = bounds else { unreachable!() };
                let tuple = matches!(arg, HVal::V(Value::Tuple(_)));
                match arg {
                    HVal::V(Value::List(items)) | HVal::V(Value::Tuple(items)) => {
                        let (start, stop, step) = value::slice_indices(a.as_ref(), b.as_ref(), c.as_ref(), items.len())?;
                        let items = value::slice_positions(start, stop, step).into_iter().map(|k| items[k].clone()).collect();
                        Ok(HVal::V(if tuple { Value::Tuple(items) } else { Value::List(items) }))
                    }
                    HVal::V(Value::Int(n)) => {
                        let items = [Value::Int(n)];
                        let (start, stop, step) = value::slice_indices(a.as_ref(), b.as_ref(), c.as_ref(), 1)?;
                        Ok(HVal::V(Value::Tuple(
                            value::slice_positions(start, stop, step).into_iter().map(|k| items[k].clone()).collect(),
                        )))
                    }
                    HVal::V(Value::Bytes(b_)) => bytes(SliceVal::Slice(a, b, c).apply(&b_)?),
                    HVal::Seq(NumSeq::Bytes(b_)) => bytes(SliceVal::Slice(a, b, c).apply(&b_)?),
                    HVal::Seq(NumSeq::List(items)) => {
                        let (start, stop, step) = value::slice_indices(a.as_ref(), b.as_ref(), c.as_ref(), items.len())?;
                        Ok(HVal::Seq(NumSeq::List(
                            value::slice_positions(start, stop, step).into_iter().map(|k| items[k].clone()).collect(),
                        )))
                    }
                    other => {
                        let seq = other.into_seq()?;
                        let non_negative = |v: &Option<BigInt>, what: &str| -> Result<Option<usize>> {
                            match v {
                                None => Ok(None),
                                Some(v) => v.to_usize().map(Some).ok_or_else(|| {
                                    Error::Value(format!("the {} of a slice of an iterator must not be negative", what))
                                }),
                            }
                        };
                        let start = non_negative(&a, "start")?.unwrap_or(0);
                        let stop = non_negative(&b, "stop")?;
                        let step = non_negative(&c, "step")?.unwrap_or(1).max(1);
                        match stop {
                            None => {
                                let infinite = seq.infinite();
                                Ok(HVal::Seq(NumSeq::Lazy(
                                    Arc::new(move || {
                                        let items: Vec<BigInt> = if seq.infinite() { Vec::new() } else { seq.iter().collect() };
                                        if seq.infinite() {
                                            let seq = seq.clone();
                                            Box::new(OwnedIter::new(seq).skip(start).step_by(step))
                                        } else {
                                            Box::new(items.into_iter().skip(start).step_by(step))
                                        }
                                    }),
                                    infinite,
                                )))
                            }
                            Some(stop) => {
                                let items: Vec<BigInt> =
                                    seq.iter().take(stop).skip(start).step_by(step).collect();
                                if items.iter().all(|t| !t.is_negative() && t < &BigInt::from(0x100)) {
                                    bytes(items.iter().map(|t| t.to_u8().unwrap()).collect())
                                } else {
                                    Ok(HVal::Seq(NumSeq::List(items)))
                                }
                            }
                        }
                    }
                }
            }
            "be" | "le" => {
                let big = name == "be";
                let size = int_parameter(0)?;
                match &arg {
                    HVal::V(v) if v.as_int().is_some() => {
                        let n = v.as_int().unwrap();
                        let size = match size {
                            Some(s) => s.to_usize().ok_or_else(|| Error::Value("invalid size".into()))?,
                            None => ((n.bits() + 7) / 8) as usize,
                        };
                        bytes(value::int_to_bytes(&n, size.max(1), big, false)?)
                    }
                    _ => {
                        let b = match &arg {
                            HVal::V(Value::List(items)) | HVal::V(Value::Tuple(items)) => items
                                .iter()
                                .map(|v| v.as_int().and_then(|i| i.to_u8()))
                                .collect::<Option<Vec<u8>>>()
                                .ok_or_else(|| Error::Value("bytes must be in range(0, 256)".into()))?,
                            _ => binary(&arg)?,
                        };
                        let slice = SliceVal::Slice(None, size, None).apply(&b)?;
                        Ok(HVal::V(Value::Int(value::int_from_bytes(&slice, big))))
                    }
                }
            }
            "reduce" => {
                let reduction = parameter(0).ok_or_else(|| Error::argument("the reduce handler requires a reduction"))?;
                let fold = parse_expression(reduction)?;
                let seed = parse_expression(parameter(1).unwrap_or("0"))?;
                let seq = arg.into_seq()?;
                if seq.infinite() {
                    return Err(Error::Value("cannot reduce an infinite sequence".into()));
                }
                let chunk = data.as_deref();
                let lookup = |name: &str| chunk.and_then(|c| chunk_variable(c, name));
                let mut state = seed.eval(&lookup)?;
                for block in seq.iter() {
                    let block = Value::Int(block);
                    state = fold.eval(&|name| match name {
                        "S" => Some(state.clone()),
                        "B" => Some(block.clone()),
                        other => lookup(other),
                    })?;
                }
                Ok(HVal::V(state))
            }
            "rand" => {
                let kind = text(&arg)?;
                let (precision, multiplier, increment, shift): (u32, u64, u64, u32) = match kind.as_str() {
                    "ansi" => (32, 0x041C64E6D, 0x003039, 16),
                    "msvc" => (32, 0x0000343FD, 0x269EC3, 16),
                    "libc" => (32, 0x041C64E6D, 0x003039, 0),
                    "msvb" => (32, 0x043FD43FD, 0xC39EC3, 0),
                    "java" => (64, 0x5DEECE66D, 0x00000B, 0),
                    _ => return Err(Error::argument(format!("The generator type {} is unknown.", kind))),
                };
                let seed_expression = parse_expression(parameter(0).unwrap_or("0"))?;
                let skip = match parameter(1) {
                    None => BigInt::one(),
                    Some(s) => pyexpr::parse_int(s, 0)?,
                };
                let chunk = data.as_deref();
                let seed = seed_expression
                    .eval(&|name| chunk.and_then(|c| chunk_variable(c, name)))?
                    .as_int()
                    .ok_or_else(|| Error::argument("the seed of the generator has to be an integer"))?;
                let mask: BigInt = (BigInt::one() << precision) - 1;
                Ok(HVal::Seq(NumSeq::Lazy(
                    Arc::new(move || {
                        let mask = mask.clone();
                        let mut state = seed.clone();
                        let mut remaining = skip.clone();
                        Box::new(std::iter::from_fn(move || loop {
                            let feed = &state >> shift;
                            let emit = remaining.is_zero();
                            if !emit {
                                remaining -= 1;
                            }
                            state = (&state * multiplier + increment) & &mask;
                            if emit {
                                return Some(feed);
                            }
                        }))
                    }),
                    true,
                )))
            }
            "pd" | "pb" => {
                let input = binary(&arg)?;
                let bounds = if name == "pb" {
                    SliceVal::Slice(Some(BigInt::zero()), Some(BigInt::one()), Some(BigInt::one()))
                } else {
                    match parameter(0) {
                        None => SliceVal::Slice(Some(BigInt::one()), None, Some(BigInt::one())),
                        Some(region) => sliceobj(region, data.as_deref(), false, true)?,
                    }
                };
                let SliceVal::Slice(a, b, c) = bounds else { unreachable!() };
                let mut parts: Vec<Vec<u8>> = input.split(|c| *c == b'/' || *c == b'\\').map(|p| p.to_vec()).collect();
                parts.reverse();
                let (start, stop, step) = value::slice_indices(a.as_ref(), b.as_ref(), c.as_ref(), parts.len())?;
                let mut selected: Vec<Vec<u8>> =
                    value::slice_positions(start, stop, step).into_iter().map(|k| parts[k].clone()).collect();
                selected.reverse();
                bytes(selected.join(&b'/'))
            }
            "pn" | "px" => {
                let path = text(&arg)?;
                let normalized = path.replace('\\', "/");
                let (parent, last) = match normalized.rfind('/') {
                    Some(k) => (&normalized[..=k], &normalized[k + 1..]),
                    None => ("", normalized.as_str()),
                };
                let dot = last.rfind('.').filter(|k| *k > 0 && *k + 1 < last.len());
                match (name, dot) {
                    ("pn", Some(k)) => bytes(format!("{}{}", parent, &last[..k]).into_bytes()),
                    ("pn", None) => bytes(normalized.into_bytes()),
                    (_, Some(k)) => bytes(last[k + 1..].as_bytes().to_vec()),
                    (_, None) => bytes(Vec::new()),
                }
            }
            "read" | "readfrom" => {
                let path = text(&arg)?;
                let region = parameter(0).unwrap_or("");
                read_file(&path, region, data.as_deref())
            }
            "rng" => {
                let size = self.expression_parameter(&text(&arg)?, data)?;
                let size = size.as_usize().ok_or_else(|| Error::Value("the byte count has to be a non-negative integer".into()))?;
                bytes(crate::random::secure_bytes(size))
            }
            "prng" => {
                let size = self.expression_parameter(&text(&arg)?, data)?;
                let size = size.as_usize().ok_or_else(|| Error::Value("the byte count has to be a non-negative integer".into()))?;
                let mut generator = match parameter(0) {
                    None => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_nanos())
                            .unwrap_or(0);
                        crate::random::MersenneTwister::from_int(&BigInt::from(now))
                    }
                    Some(seed) => match self.expression_parameter(seed, data)? {
                        Value::Bytes(b) => crate::random::MersenneTwister::from_bytes(&b),
                        other => match other.as_int() {
                            Some(i) => crate::random::MersenneTwister::from_int(&i),
                            None => {
                                return Err(Error::NotImplemented(format!(
                                    "seeding the generator with a value of type {}",
                                    other.type_name()
                                )))
                            }
                        },
                    },
                };
                bytes(generator.randbytes(size))
            }
            "pos" => {
                let regex = binary(&arg)?;
                if arguments.len() > 1 {
                    return Err(Error::Type("the handler pos takes at most one argument".into()));
                }
                let occurrence = match int_parameter(0)? {
                    None => 0,
                    Some(k) => k.to_i64().ok_or_else(|| Error::Value("the occurrence is too large".into()))?,
                };
                let Some(chunk) = data.as_deref() else { return Err(too_lazy()) };
                Ok(HVal::V(Value::int(crate::regex::position(&regex, &chunk.data, occurrence)?)))
            }
            "f" | "yara" | "y" | "Y" if self.kind == Kind::RegExp => match name {
                "f" => bytes(crate::regex::named_pattern(&text(&arg)?)?),
                _ => bytes(crate::regex::yara_to_regex(&binary(&arg)?)?),
            },
            unit => {
                let (unit_name, reverse) = unit_reference(unit)
                    .ok_or_else(|| Error::argument(format!("failed to build unit {}", unit)))?;
                self.apply_unit(&unit_name, reverse, arguments, arg, data)
            }
        }
    }

    fn expression_parameter(&self, expression: &str, data: &mut Option<&mut Chunk>) -> Result<Value> {
        let parsed = parse_expression(expression)?;
        if parsed.variables().is_empty() {
            return parsed.eval_const();
        }
        let Some(chunk) = data.as_deref() else { return Err(too_lazy()) };
        parsed.eval(&|name| chunk_variable(chunk, name))
    }

    fn apply_unit(
        &self,
        name: &str,
        reverse: bool,
        arguments: &[String],
        arg: HVal,
        data: &mut Option<&mut Chunk>,
    ) -> Result<HVal> {
        let input = match arg {
            HVal::V(Value::Bytes(b)) => b,
            HVal::V(Value::Str(s)) => s.into_bytes(),
            HVal::Seq(NumSeq::Bytes(b)) => b,
            // PYTHON_BUGS.md: the reference turns the value into a chunk, and a chunk that is made
            // from an integer is that many zero bytes.
            HVal::V(Value::Bool(b)) => vec![0u8; b as usize],
            HVal::V(Value::List(items)) | HVal::V(Value::Tuple(items)) => items
                .iter()
                .map(|v| v.as_int().and_then(|i| num_traits::ToPrimitive::to_u8(&i)))
                .collect::<Option<Vec<u8>>>()
                .ok_or_else(|| Error::Value("bytes must be in range(0, 256)".into()))?,
            HVal::Seq(NumSeq::List(items)) => items
                .iter()
                .map(num_traits::ToPrimitive::to_u8)
                .collect::<Option<Vec<u8>>>()
                .ok_or_else(|| Error::Value("bytes must be in range(0, 256)".into()))?,
            HVal::V(Value::Int(n)) | HVal::Seq(NumSeq::Repeat(n)) => {
                use num_traits::ToPrimitive;
                match n.to_usize() {
                    Some(size) if size <= 0x4000_0000 => vec![0u8; size],
                    Some(_) => return Err(Error::Value("cannot allocate a buffer of that size".into())),
                    None => return Err(Error::Value("negative count".into())),
                }
            }
            other => {
                return Err(Error::argument(format!(
                    "failed to apply modifier {} to incoming data: it is of type {}",
                    name,
                    other.type_name()
                )))
            }
        };
        let mut unit = crate::unit::Instance::assemble(name, arguments)?;
        if reverse {
            unit.configure(|generic| generic.reverse = !generic.reverse);
        }
        let mut chunk = Chunk::new(input);
        if let Some(parent) = data.as_deref() {
            chunk.meta.update_from(&parent.meta);
        }
        let outputs = unit.act(chunk)?;
        let mut joined = Vec::new();
        for out in outputs {
            joined.extend(out.data);
        }
        Ok(HVal::V(Value::Bytes(joined)))
    }
}

/// An iterator that owns the sequence it iterates over.
struct OwnedIter {
    inner: Box<dyn Iterator<Item = BigInt>>,
}

impl OwnedIter {
    fn new(seq: NumSeq) -> OwnedIter {
        let inner: Box<dyn Iterator<Item = BigInt>> = match seq {
            NumSeq::Repeat(v) => Box::new(std::iter::repeat(v)),
            NumSeq::Bytes(b) => Box::new(b.into_iter().map(BigInt::from)),
            NumSeq::List(l) => Box::new(l.into_iter()),
            NumSeq::Lazy(make, _) => make(),
        };
        OwnedIter { inner }
    }
}

impl Iterator for OwnedIter {
    type Item = BigInt;
    fn next(&mut self) -> Option<BigInt> {
        self.inner.next()
    }
}

fn interpret_variable(name: &str, value: Value) -> Result<HVal> {
    match value {
        Value::Str(s) => Ok(HVal::V(Value::Bytes(s.into_bytes()))),
        Value::Tuple(items) => Ok(HVal::V(Value::List(items))),
        Value::Bytes(_) | Value::Int(_) | Value::Bool(_) | Value::None | Value::List(_) => Ok(HVal::V(value)),
        other => Err(Error::argument(format!(
            "The meta variable {} is of type {} and no conversion is known.",
            name,
            other.type_name()
        ))),
    }
}

/// Whether a name is an identifier that may contain the wildcards of file name patterns.
fn is_variable_pattern(name: &str) -> bool {
    let mut brackets = 0i32;
    let mut parts: Vec<String> = vec![String::new()];
    for c in name.chars() {
        match c {
            '*' | '?' | '[' | ']' => {
                if c == '[' {
                    brackets += 1;
                }
                if c == ']' {
                    brackets -= 1;
                }
                if brackets < 0 {
                    return false;
                }
                parts.push(String::new());
            }
            c => parts.last_mut().unwrap().push(c),
        }
    }
    if brackets != 0 {
        return false;
    }
    parts.iter().all(|p| meta::is_valid_variable_name(p))
}

/// Unix file name pattern matching, as Python's `fnmatch` does it on a case-sensitive system.
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    fn matches(n: &[char], p: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|k| matches(&n[k..], &p[1..])),
            Some('?') => !n.is_empty() && matches(&n[1..], &p[1..]),
            Some('[') => {
                let Some(close) = p.iter().skip(2).position(|c| *c == ']').map(|k| k + 2) else {
                    return !n.is_empty() && n[0] == '[' && matches(&n[1..], &p[1..]);
                };
                if n.is_empty() {
                    return false;
                }
                let mut set = &p[1..close];
                let negate = set.first() == Some(&'!');
                if negate {
                    set = &set[1..];
                }
                let mut hit = false;
                let mut k = 0;
                while k < set.len() {
                    if k + 2 < set.len() && set[k + 1] == '-' {
                        hit |= set[k] <= n[0] && n[0] <= set[k + 2];
                        k += 3;
                    } else {
                        hit |= set[k] == n[0];
                        k += 1;
                    }
                }
                hit != negate && matches(&n[1..], &p[close + 1..])
            }
            Some(c) => !n.is_empty() && n[0] == *c && matches(&n[1..], &p[1..]),
        }
    }
    let fold = cfg!(windows);
    let prepare = |s: &str| -> Vec<char> {
        if fold {
            s.to_lowercase().replace('/', "\\").chars().collect()
        } else {
            s.chars().collect()
        }
    };
    matches(&prepare(name), &prepare(pattern))
}

fn read_file_or_encode(expression: &str) -> Vec<u8> {
    match std::fs::read(expression) {
        Ok(data) => data,
        Err(_) => expression.as_bytes().to_vec(),
    }
}

fn read_file(path: &str, region: &str, data: Option<&Chunk>) -> Result<HVal> {
    let (offset, length) = if region.is_empty() {
        (0u64, None)
    } else {
        match sliceobj(region, data, true, false)? {
            SliceVal::Int(k) => (0, Some(k)),
            SliceVal::Slice(start, stop, step) => {
                if step.map_or(false, |s| !s.is_one()) {
                    return Err(Error::Value("Step size is not supported for file slices.".into()));
                }
                (start.and_then(|s| s.to_u64()).unwrap_or(0), stop)
            }
        }
    };
    if length.as_ref().map_or(false, |l| l.is_negative()) {
        return Err(Error::Value("The count for a read operation must be non-negative.".into()));
    }
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).map_err(|_| Error::argument(format!("File not found: {}", path)))?;
    file.seek(SeekFrom::Start(offset))?;
    let mut out = Vec::new();
    match length.and_then(|l| l.to_u64()) {
        Some(n) => {
            file.take(n).read_to_end(&mut out)?;
        }
        None => {
            file.read_to_end(&mut out)?;
        }
    }
    Ok(HVal::V(Value::Bytes(out)))
}

/// Python's `urllib.parse.unquote_to_bytes`.
pub fn unquote_to_bytes(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let pair = &bytes[i + 1..i + 3];
            if pair.iter().all(|b| b.is_ascii_hexdigit()) {
                out.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// The value of a number argument after the chain has run.
pub fn finish_number(value: HVal, expression: &str, min: Option<i64>, max: Option<i64>) -> Result<BigInt> {
    let integer = match &value {
        HVal::V(v) => v.as_int(),
        HVal::Seq(NumSeq::Repeat(v)) => Some(v.clone()),
        _ => None,
    };
    let Some(integer) = integer else {
        return Err(Error::argument(format!(
            "The value computed from {} is of type {}, it should be an integer.",
            expression,
            value.type_name()
        )));
    };
    let below = min.map_or(false, |m| integer < BigInt::from(m));
    let above = max.map_or(false, |m| integer > BigInt::from(m));
    if below || above {
        let a = min.map_or("-\u{221e}".to_string(), |m| m.to_string());
        let b = max.map_or("\u{221e}".to_string(), |m| m.to_string());
        return Err(Error::argument(format!("value {} is out of bounds [{},{}]", integer, a, b)));
    }
    Ok(integer)
}

/// The value of a binary argument after the chain has run.
pub fn finish_binary(value: HVal, expression: &str) -> Result<Vec<u8>> {
    match value {
        HVal::V(Value::Bytes(b)) => Ok(b),
        HVal::V(Value::Str(s)) => Ok(s.into_bytes()),
        HVal::Seq(NumSeq::Bytes(b)) => Ok(b),
        HVal::V(v) if !v.truthy() => Ok(Vec::new()),
        other => Err(Error::argument(format!(
            "The expression {} returned a value of type {}, which could not be converted to a byte string.",
            expression,
            other.type_name()
        ))),
    }
}

/// The value of an integer sequence argument after the chain has run.
pub fn finish_numseq(value: HVal, expression: &str, typecheck: bool) -> Result<HVal> {
    match value {
        HVal::Seq(s) => match s {
            NumSeq::List(items) if items.len() == 1 => Ok(HVal::Seq(NumSeq::Repeat(items.into_iter().next().unwrap()))),
            other => Ok(HVal::Seq(other)),
        },
        HVal::V(Value::Bytes(b)) => Ok(HVal::Seq(NumSeq::Bytes(b))),
        HVal::V(Value::Str(s)) => Ok(HVal::Seq(NumSeq::Bytes(s.into_bytes()))),
        HVal::V(Value::List(items)) | HVal::V(Value::Tuple(items)) => {
            if items.len() == 1 {
                if let Some(i) = items[0].as_int() {
                    return Ok(HVal::Seq(NumSeq::Repeat(i)));
                }
            }
            match items.iter().map(Value::as_int).collect::<Option<Vec<BigInt>>>() {
                Some(ints) => Ok(HVal::Seq(NumSeq::List(ints))),
                None if !typecheck => Ok(HVal::V(Value::List(items))),
                None => Err(Error::argument(format!(
                    "The first item of the iterable computed from {} was not an integer.",
                    expression
                ))),
            }
        }
        HVal::V(Value::Float(f)) if f.fract() == 0.0 && f.is_finite() => {
            Ok(HVal::Seq(NumSeq::Repeat(num_traits::FromPrimitive::from_f64(f).unwrap())))
        }
        HVal::V(v) => match v.as_int() {
            Some(i) => Ok(HVal::Seq(NumSeq::Repeat(i))),
            None if !typecheck => Ok(HVal::V(v)),
            None => Err(Error::argument(format!(
                "The value computed from {} is of type {} but the unit requested an integer or a sequence of integers.",
                expression,
                v.type_name()
            ))),
        },
    }
}
