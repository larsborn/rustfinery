//! The dynamic value domain shared by meta variables, argument expressions and handlers.
//!
//! Refinery arguments are Python expressions, and meta variables hold Python values. To never
//! disagree with the reference implementation, values here follow Python semantics: integers are
//! unbounded, division floors, strings and byte strings are distinct.

use std::cmp::Ordering;
use std::fmt;

use num_bigint::{BigInt, Sign};
use num_integer::Integer;
use num_traits::{FromPrimitive, One, Pow, Signed, ToPrimitive, Zero};

use crate::error::{Error, Result};

#[derive(Clone, Debug)]
pub enum Value {
    None,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Tuple(Vec<Value>),
    Dict(Vec<(Value, Value)>),
    Slice(Box<(Value, Value, Value)>),
    /// The value of the literal `...`.
    Ellipsis,
}

impl Value {
    pub fn int<T: Into<BigInt>>(v: T) -> Value {
        Value::Int(v.into())
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Value::None => "NoneType",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Float(_) => "float",
            Value::Str(_) => "str",
            Value::Bytes(_) => "bytes",
            Value::List(_) => "list",
            Value::Tuple(_) => "tuple",
            Value::Dict(_) => "dict",
            Value::Slice(_) => "slice",
            Value::Ellipsis => "ellipsis",
        }
    }

    pub fn truthy(&self) -> bool {
        match self {
            Value::None => false,
            Value::Bool(b) => *b,
            Value::Int(i) => !i.is_zero(),
            Value::Float(f) => *f != 0.0,
            Value::Str(s) => !s.is_empty(),
            Value::Bytes(b) => !b.is_empty(),
            Value::List(l) | Value::Tuple(l) => !l.is_empty(),
            Value::Dict(d) => !d.is_empty(),
            Value::Slice(_) | Value::Ellipsis => true,
        }
    }

    /// The integer that this value is in arithmetic: booleans are integers in Python.
    pub fn as_int(&self) -> Option<BigInt> {
        match self {
            Value::Int(i) => Some(i.clone()),
            Value::Bool(b) => Some(BigInt::from(*b as u8)),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Float(f) => Some(*f),
            Value::Int(i) => Some(bigint_to_f64(i)),
            Value::Bool(b) => Some(*b as u8 as f64),
            _ => None,
        }
    }

    pub fn is_number(&self) -> bool {
        matches!(self, Value::Int(_) | Value::Bool(_) | Value::Float(_))
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.as_int().and_then(|i| i.to_i64())
    }

    pub fn as_usize(&self) -> Option<usize> {
        self.as_int().and_then(|i| i.to_usize())
    }

    /// Python `str(value)`.
    pub fn to_py_str(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            other => other.repr(),
        }
    }

    /// Python `repr(value)`.
    pub fn repr(&self) -> String {
        match self {
            Value::None => "None".into(),
            Value::Bool(true) => "True".into(),
            Value::Bool(false) => "False".into(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => float_repr(*f),
            Value::Str(s) => str_repr(s),
            Value::Bytes(b) => bytes_repr(b),
            Value::List(l) => format!("[{}]", join_repr(l)),
            Value::Tuple(l) => {
                if l.len() == 1 {
                    format!("({},)", l[0].repr())
                } else {
                    format!("({})", join_repr(l))
                }
            }
            Value::Dict(d) => {
                let items: Vec<String> =
                    d.iter().map(|(k, v)| format!("{}: {}", k.repr(), v.repr())).collect();
                format!("{{{}}}", items.join(", "))
            }
            Value::Slice(s) => format!("slice({}, {}, {})", s.0.repr(), s.1.repr(), s.2.repr()),
            Value::Ellipsis => "Ellipsis".into(),
        }
    }
}

fn join_repr(items: &[Value]) -> String {
    items.iter().map(Value::repr).collect::<Vec<_>>().join(", ")
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_py_str())
    }
}

pub fn bigint_to_f64(i: &BigInt) -> f64 {
    i.to_f64().unwrap_or(if i.is_negative() { f64::NEG_INFINITY } else { f64::INFINITY })
}

/// Python `repr` of a float: the shortest string that round-trips, in Python's notation.
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    // The shortest representation tells how many digits are needed. When the number lies exactly
    // halfway between two candidates of that length (781.03521728515625), Rust and Python choose
    // differently; formatting with a fixed number of digits rounds the exact value to even, as
    // Python does.
    let shortest = format!("{:e}", f);
    let count = shortest.split_once('e').unwrap().0.bytes().filter(u8::is_ascii_digit).count();
    let exact = format!("{:.*e}", count - 1, f);
    let chosen = if exact.parse::<f64>() == Ok(f) { exact } else { shortest };
    let (mantissa, exponent) = chosen.split_once('e').unwrap();
    let exponent: i32 = exponent.parse().unwrap();
    let mut digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let mut out = String::new();
    if f < 0.0 {
        out.push('-');
    }
    if (-4..16).contains(&exponent) {
        if exponent >= 0 {
            let whole = exponent as usize + 1;
            while digits.len() < whole {
                digits.push('0');
            }
            out.push_str(&digits[..whole]);
            out.push('.');
            out.push_str(if digits.len() > whole { &digits[whole..] } else { "0" });
        } else {
            out.push_str("0.");
            for _ in 0..(-exponent - 1) {
                out.push('0');
            }
            out.push_str(&digits);
        }
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exponent < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exponent.abs()));
    }
    out
}

pub fn str_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7F => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

pub fn bytes_repr(b: &[u8]) -> String {
    let quote = if b.contains(&b'\'') && !b.contains(&b'"') { b'"' } else { b'\'' };
    let mut out = String::with_capacity(b.len() + 3);
    out.push('b');
    out.push(quote as char);
    for &c in b {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c as char);
            }
            0x20..=0x7E => out.push(c as char),
            c => out.push_str(&format!("\\x{:02x}", c)),
        }
    }
    out.push(quote as char);
    out
}

fn type_error(op: &str, a: &Value, b: &Value) -> Error {
    Error::Type(format!(
        "unsupported operand type(s) for {}: '{}' and '{}'",
        op,
        a.type_name(),
        b.type_name()
    ))
}

fn repeat<T: Clone>(items: &[T], count: &BigInt) -> Result<Vec<T>> {
    if !count.is_positive() {
        return Ok(Vec::new());
    }
    let count = count
        .to_isize()
        .ok_or_else(|| Error::Overflow("cannot fit 'int' into an index-sized integer".into()))? as usize;
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let total = items
        .len()
        .checked_mul(count)
        .filter(|n| *n <= 0x4000_0000)
        .ok_or_else(|| Error::Value("repeated sequence is too large".into()))?;
    let mut out = Vec::with_capacity(total);
    for _ in 0..count {
        out.extend_from_slice(items);
    }
    Ok(out)
}

pub fn add(a: &Value, b: &Value) -> Result<Value> {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => Ok(Value::Str(format!("{}{}", x, y))),
        (Value::Bytes(x), Value::Bytes(y)) => {
            let mut v = x.clone();
            v.extend_from_slice(y);
            Ok(Value::Bytes(v))
        }
        (Value::List(x), Value::List(y)) => Ok(Value::List(x.iter().chain(y).cloned().collect())),
        (Value::Tuple(x), Value::Tuple(y)) => Ok(Value::Tuple(x.iter().chain(y).cloned().collect())),
        _ => numeric(a, b, "+", |x, y| Ok(x + y), |x, y| Ok(x + y)),
    }
}

pub fn sub(a: &Value, b: &Value) -> Result<Value> {
    numeric(a, b, "-", |x, y| Ok(x - y), |x, y| Ok(x - y))
}

pub fn mul(a: &Value, b: &Value) -> Result<Value> {
    match (a, b) {
        (Value::Str(s), n) | (n, Value::Str(s)) if n.as_int().is_some() => {
            let chars: Vec<char> = s.chars().collect();
            Ok(Value::Str(repeat(&chars, &n.as_int().unwrap())?.into_iter().collect()))
        }
        (Value::Bytes(s), n) | (n, Value::Bytes(s)) if n.as_int().is_some() => {
            Ok(Value::Bytes(repeat(s, &n.as_int().unwrap())?))
        }
        (Value::List(s), n) | (n, Value::List(s)) if n.as_int().is_some() => {
            Ok(Value::List(repeat(s, &n.as_int().unwrap())?))
        }
        (Value::Tuple(s), n) | (n, Value::Tuple(s)) if n.as_int().is_some() => {
            Ok(Value::Tuple(repeat(s, &n.as_int().unwrap())?))
        }
        _ => numeric(a, b, "*", |x, y| Ok(x * y), |x, y| Ok(x * y)),
    }
}

fn numeric(
    a: &Value,
    b: &Value,
    op: &str,
    int_op: impl Fn(&BigInt, &BigInt) -> Result<BigInt>,
    float_op: impl Fn(f64, f64) -> Result<f64>,
) -> Result<Value> {
    if let (Some(x), Some(y)) = (a.as_int(), b.as_int()) {
        return Ok(Value::Int(int_op(&x, &y)?));
    }
    if a.is_number() && b.is_number() {
        return Ok(Value::Float(float_op(a.as_f64().unwrap(), b.as_f64().unwrap())?));
    }
    Err(type_error(op, a, b))
}

pub fn truediv(a: &Value, b: &Value) -> Result<Value> {
    if !(a.is_number() && b.is_number()) {
        return Err(type_error("/", a, b));
    }
    if let (Some(x), Some(y)) = (a.as_int(), b.as_int()) {
        if y.is_zero() {
            return Err(Error::ZeroDivision("division by zero".into()));
        }
        return Ok(Value::Float(int_true_div(&x, &y)));
    }
    let y = b.as_f64().unwrap();
    if y == 0.0 {
        return Err(Error::ZeroDivision("float division by zero".into()));
    }
    Ok(Value::Float(a.as_f64().unwrap() / y))
}

/// Correctly rounded quotient of two integers, as Python computes `a / b`.
fn int_true_div(a: &BigInt, b: &BigInt) -> f64 {
    if let (Some(x), Some(y)) = (a.to_i64(), b.to_i64()) {
        if x.unsigned_abs() < (1 << 53) && y.unsigned_abs() < (1 << 53) {
            return x as f64 / y as f64;
        }
    }
    let negative = a.is_negative() != b.is_negative();
    let (a, b) = (a.abs(), b.abs());
    let shift = 64i64 + b.bits() as i64 - a.bits() as i64;
    let scaled = if shift >= 0 { (a << shift as usize) / &b } else { (a >> (-shift) as usize) / &b };
    let mut result = bigint_to_f64(&scaled) * (2f64).powi(-(shift as i32));
    if negative {
        result = -result;
    }
    result
}

pub fn floordiv(a: &Value, b: &Value) -> Result<Value> {
    numeric(
        a,
        b,
        "//",
        |x, y| {
            if y.is_zero() {
                Err(Error::ZeroDivision("integer division or modulo by zero".into()))
            } else {
                Ok(x.div_floor(y))
            }
        },
        |x, y| {
            if y == 0.0 {
                Err(Error::ZeroDivision("float floor division by zero".into()))
            } else {
                Ok(float_divmod(x, y).0)
            }
        },
    )
}

pub fn modulo(a: &Value, b: &Value) -> Result<Value> {
    numeric(
        a,
        b,
        "%",
        |x, y| {
            if y.is_zero() {
                Err(Error::ZeroDivision("integer modulo by zero".into()))
            } else {
                Ok(x.mod_floor(y))
            }
        },
        |x, y| {
            if y == 0.0 {
                Err(Error::ZeroDivision("float modulo".into()))
            } else {
                Ok(float_divmod(x, y).1)
            }
        },
    )
}

/// Floor division and remainder of floats as CPython computes them, including the signs of
/// zero results.
pub fn float_divmod(x: f64, y: f64) -> (f64, f64) {
    let mut remainder = x % y;
    let mut quotient = (x - remainder) / y;
    if remainder != 0.0 {
        if (y < 0.0) != (remainder < 0.0) {
            remainder += y;
            quotient -= 1.0;
        }
    } else {
        remainder = 0.0f64.copysign(y);
    }
    let floor = if quotient != 0.0 {
        let floor = quotient.floor();
        if quotient - floor > 0.5 {
            floor + 1.0
        } else {
            floor
        }
    } else {
        0.0f64.copysign(x / y)
    };
    (floor, remainder)
}

pub fn power(a: &Value, b: &Value) -> Result<Value> {
    if let (Some(x), Some(y)) = (a.as_int(), b.as_int()) {
        if y.is_negative() {
            if x.is_zero() {
                return Err(Error::ZeroDivision("0.0 cannot be raised to a negative power".into()));
            }
            return Ok(Value::Float(bigint_to_f64(&x).powf(bigint_to_f64(&y))));
        }
        let e = y.to_u32().ok_or_else(|| Error::Value("exponent is too large".into()))?;
        if x.bits().saturating_mul(e as u64) > 0x800_0000 {
            return Err(Error::Value("result of the exponentiation is too large".into()));
        }
        return Ok(Value::Int(Pow::pow(&x, e)));
    }
    if a.is_number() && b.is_number() {
        return Ok(Value::Float(a.as_f64().unwrap().powf(b.as_f64().unwrap())));
    }
    Err(type_error("** or pow()", a, b))
}

fn int_only(
    a: &Value,
    b: &Value,
    op: &str,
    f: impl Fn(&BigInt, &BigInt) -> Result<BigInt>,
) -> Result<Value> {
    match (a.as_int(), b.as_int()) {
        (Some(x), Some(y)) => {
            let r = f(&x, &y)?;
            if matches!((a, b), (Value::Bool(_), Value::Bool(_))) && matches!(op, "&" | "|" | "^") {
                return Ok(Value::Bool(!r.is_zero()));
            }
            Ok(Value::Int(r))
        }
        _ => Err(type_error(op, a, b)),
    }
}

pub fn lshift(a: &Value, b: &Value) -> Result<Value> {
    int_only(a, b, "<<", |x, y| {
        if y.is_negative() {
            return Err(Error::Value("negative shift count".into()));
        }
        let n = y.to_usize().filter(|n| *n <= 0x800_0000).ok_or_else(|| Error::Value("shift count is too large".into()))?;
        Ok(x << n)
    })
}

pub fn rshift(a: &Value, b: &Value) -> Result<Value> {
    int_only(a, b, ">>", |x, y| {
        if y.is_negative() {
            return Err(Error::Value("negative shift count".into()));
        }
        match y.to_usize() {
            Some(n) => Ok(x >> n),
            None => Ok(if x.is_negative() { -BigInt::one() } else { BigInt::zero() }),
        }
    })
}

pub fn bitand(a: &Value, b: &Value) -> Result<Value> {
    int_only(a, b, "&", |x, y| Ok(x & y))
}

pub fn bitor(a: &Value, b: &Value) -> Result<Value> {
    int_only(a, b, "|", |x, y| Ok(x | y))
}

pub fn bitxor(a: &Value, b: &Value) -> Result<Value> {
    int_only(a, b, "^", |x, y| Ok(x ^ y))
}

pub fn negate(a: &Value) -> Result<Value> {
    match a {
        Value::Float(f) => Ok(Value::Float(-f)),
        _ => a
            .as_int()
            .map(|i| Value::Int(-i))
            .ok_or_else(|| Error::Type(format!("bad operand type for unary -: '{}'", a.type_name()))),
    }
}

pub fn invert(a: &Value) -> Result<Value> {
    a.as_int()
        .map(|i| Value::Int(-i - 1))
        .ok_or_else(|| Error::Type(format!("bad operand type for unary ~: '{}'", a.type_name())))
}

pub fn equals(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::None, Value::None) => true,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Bytes(x), Value::Bytes(y)) => x == y,
        (Value::List(x), Value::List(y)) | (Value::Tuple(x), Value::Tuple(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| equals(p, q))
        }
        (Value::Dict(x), Value::Dict(y)) => {
            x.len() == y.len()
                && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| equals(k, k2) && equals(v, v2)))
        }
        _ => {
            if let (Some(x), Some(y)) = (a.as_int(), b.as_int()) {
                return x == y;
            }
            if a.is_number() && b.is_number() {
                return compare_numbers(a, b) == Some(Ordering::Equal);
            }
            false
        }
    }
}

fn compare_numbers(a: &Value, b: &Value) -> Option<Ordering> {
    if let (Some(x), Some(y)) = (a.as_int(), b.as_int()) {
        return Some(x.cmp(&y));
    }
    match (a, b) {
        (Value::Float(x), other) if other.as_int().is_some() => compare_float_int(*x, &other.as_int().unwrap()),
        (other, Value::Float(y)) if other.as_int().is_some() => {
            compare_float_int(*y, &other.as_int().unwrap()).map(Ordering::reverse)
        }
        (Value::Float(x), Value::Float(y)) => x.partial_cmp(y),
        _ => None,
    }
}

fn compare_float_int(f: f64, i: &BigInt) -> Option<Ordering> {
    if f.is_nan() {
        return None;
    }
    if f.is_infinite() {
        return Some(if f > 0.0 { Ordering::Greater } else { Ordering::Less });
    }
    let floor = BigInt::from_f64(f.floor())?;
    Some(match floor.cmp(i) {
        Ordering::Equal if f.fract() != 0.0 => Ordering::Greater,
        other => other,
    })
}

/// Ordering as Python's `<` and `>` define it; an error for types that cannot be ordered.
pub fn compare(a: &Value, b: &Value) -> Result<Option<Ordering>> {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => Ok(Some(x.chars().cmp(y.chars()))),
        (Value::Bytes(x), Value::Bytes(y)) => Ok(Some(x.cmp(y))),
        (Value::List(x), Value::List(y)) | (Value::Tuple(x), Value::Tuple(y)) => {
            for (p, q) in x.iter().zip(y) {
                if !equals(p, q) {
                    return compare(p, q);
                }
            }
            Ok(Some(x.len().cmp(&y.len())))
        }
        _ if a.is_number() && b.is_number() => Ok(compare_numbers(a, b)),
        _ => Err(Error::Type(format!(
            "ordering is not supported between instances of '{}' and '{}'",
            a.type_name(),
            b.type_name()
        ))),
    }
}

pub fn contains(container: &Value, item: &Value) -> Result<bool> {
    match (container, item) {
        (Value::Str(s), Value::Str(t)) => Ok(s.contains(t.as_str())),
        (Value::Bytes(s), Value::Bytes(t)) => Ok(t.is_empty() || s.windows(t.len()).any(|w| w == &t[..])),
        (Value::Bytes(s), other) if other.as_int().is_some() => {
            let v = other.as_int().unwrap();
            match v.to_u8() {
                Some(b) => Ok(s.contains(&b)),
                None => Err(Error::Value("byte must be in range(0, 256)".into())),
            }
        }
        (Value::List(l), x) | (Value::Tuple(l), x) => Ok(l.iter().any(|v| equals(v, x))),
        (Value::Dict(d), x) => Ok(d.iter().any(|(k, _)| equals(k, x))),
        _ => Err(Error::Type(format!("argument of type '{}' is not iterable", container.type_name()))),
    }
}

/// The length of a sized value, as Python's `len`.
pub fn length(v: &Value) -> Result<usize> {
    match v {
        Value::Str(s) => Ok(s.chars().count()),
        Value::Bytes(b) => Ok(b.len()),
        Value::List(l) | Value::Tuple(l) => Ok(l.len()),
        Value::Dict(d) => Ok(d.len()),
        _ => Err(Error::Type(format!("object of type '{}' has no len()", v.type_name()))),
    }
}

/// Resolved slice bounds for a sequence of the given length, as `slice.indices` computes them.
pub fn slice_indices(
    start: Option<&BigInt>,
    stop: Option<&BigInt>,
    step: Option<&BigInt>,
    len: usize,
) -> Result<(i64, i64, i64)> {
    let len = len as i64;
    let step = match step {
        None => 1,
        Some(s) if s.is_zero() => return Err(Error::Value("slice step cannot be zero".into())),
        Some(s) => clamp_i64(s),
    };
    let (lower, upper) = if step < 0 { (-1, len - 1) } else { (0, len) };
    let bound = |v: Option<&BigInt>, default: i64| match v {
        None => default,
        Some(v) => {
            let v = clamp_i64(v);
            if v < 0 {
                (v.saturating_add(len)).max(lower)
            } else {
                v.min(upper)
            }
        }
    };
    let start = bound(start, if step < 0 { upper } else { lower });
    let stop = bound(stop, if step < 0 { lower } else { upper });
    Ok((start, stop, step))
}

fn clamp_i64(v: &BigInt) -> i64 {
    v.to_i64().unwrap_or(if v.sign() == Sign::Minus { i64::MIN / 2 } else { i64::MAX / 2 })
}

/// The positions that a slice selects, in order.
pub fn slice_positions(start: i64, stop: i64, step: i64) -> Vec<usize> {
    let mut out = Vec::new();
    let mut k = start;
    if step > 0 {
        while k < stop {
            out.push(k as usize);
            k += step;
        }
    } else {
        while k > stop {
            out.push(k as usize);
            k += step;
        }
    }
    out
}

fn optional_int(v: &Value, what: &str) -> Result<Option<BigInt>> {
    match v {
        Value::None => Ok(None),
        other => other
            .as_int()
            .map(Some)
            .ok_or_else(|| Error::Type(format!("slice {} must be an integer or None", what))),
    }
}

pub fn slice_of<T: Clone>(items: &[T], slice: &(Value, Value, Value)) -> Result<Vec<T>> {
    let start = optional_int(&slice.0, "start")?;
    let stop = optional_int(&slice.1, "stop")?;
    let step = optional_int(&slice.2, "step")?;
    let (a, b, s) = slice_indices(start.as_ref(), stop.as_ref(), step.as_ref(), items.len())?;
    if s == 1 {
        return Ok(if a < b { items[a as usize..b as usize].to_vec() } else { Vec::new() });
    }
    Ok(slice_positions(a, b, s).into_iter().map(|k| items[k].clone()).collect())
}

pub fn subscript(container: &Value, index: &Value) -> Result<Value> {
    if let Value::Slice(s) = index {
        return match container {
            Value::Str(v) => {
                let chars: Vec<char> = v.chars().collect();
                Ok(Value::Str(slice_of(&chars, s)?.into_iter().collect()))
            }
            Value::Bytes(v) => Ok(Value::Bytes(slice_of(v, s)?)),
            Value::List(v) => Ok(Value::List(slice_of(v, s)?)),
            Value::Tuple(v) => Ok(Value::Tuple(slice_of(v, s)?)),
            _ => Err(Error::Type(format!("'{}' object is not subscriptable", container.type_name()))),
        };
    }
    if let Value::Dict(d) = container {
        return d
            .iter()
            .find(|(k, _)| equals(k, index))
            .map(|(_, v)| v.clone())
            .ok_or_else(|| Error::Key(index.repr()));
    }
    let len = length(container).map_err(|_| {
        Error::Type(format!("'{}' object is not subscriptable", container.type_name()))
    })?;
    let i = index
        .as_int()
        .ok_or_else(|| Error::Type(format!("indices must be integers or slices, not {}", index.type_name())))?;
    let i = if i.is_negative() { i + BigInt::from(len) } else { i };
    let i = i.to_usize().filter(|k| *k < len).ok_or_else(|| Error::Index("index out of range".into()))?;
    Ok(match container {
        Value::Str(v) => Value::Str(v.chars().nth(i).unwrap().to_string()),
        Value::Bytes(v) => Value::int(v[i]),
        Value::List(v) | Value::Tuple(v) => v[i].clone(),
        _ => unreachable!(),
    })
}

/// The items of an iterable value, as iterating over it in Python yields them.
pub fn iterate(v: &Value) -> Result<Vec<Value>> {
    match v {
        Value::Str(s) => Ok(s.chars().map(|c| Value::Str(c.to_string())).collect()),
        Value::Bytes(b) => Ok(b.iter().map(|b| Value::int(*b)).collect()),
        Value::List(l) | Value::Tuple(l) => Ok(l.clone()),
        Value::Dict(d) => Ok(d.iter().map(|(k, _)| k.clone()).collect()),
        _ => Err(Error::Type(format!("'{}' object is not iterable", v.type_name()))),
    }
}

/// Big-endian or little-endian bytes to an unsigned integer.
pub fn int_from_bytes(data: &[u8], big_endian: bool) -> BigInt {
    if big_endian {
        BigInt::from_bytes_be(Sign::Plus, data)
    } else {
        BigInt::from_bytes_le(Sign::Plus, data)
    }
}

/// An integer to exactly `size` bytes; an error if it does not fit, as `int.to_bytes`.
pub fn int_to_bytes(value: &BigInt, size: usize, big_endian: bool, signed: bool) -> Result<Vec<u8>> {
    let mut bytes = if value.is_negative() {
        if !signed {
            return Err(Error::Overflow("can't convert negative int to unsigned".into()));
        }
        value.to_signed_bytes_le()
    } else {
        let (_, b) = value.to_bytes_le();
        b
    };
    let fill = if value.is_negative() { 0xFF } else { 0x00 };
    while bytes.len() > size && bytes.last() == Some(&fill) {
        bytes.pop();
    }
    if bytes.len() > size || (value.is_zero() && false) {
        return Err(Error::Overflow("int too big to convert".into()));
    }
    if signed && !bytes.is_empty() && bytes.len() == size {
        let top = bytes[size - 1] & 0x80 != 0;
        if top != value.is_negative() {
            return Err(Error::Overflow("int too big to convert".into()));
        }
    }
    bytes.resize(size, fill);
    if big_endian {
        bytes.reverse();
    }
    Ok(bytes)
}
