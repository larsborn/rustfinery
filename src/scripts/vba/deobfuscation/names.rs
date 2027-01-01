//! VBA name constants, dispatch tables and builtin evaluation: a port of
//! `refinery.lib.scripts.vba.deobfuscation.names`.
//!
//! The builtins compute on Python values in the reference, and what Python does with a value
//! of an unexpected type is part of the result (`Asc(Empty)` is the code of `N`, the first
//! letter of `None`). [`Value`] is that value domain.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::error::Error;
use crate::scripts::base::pynum::{self, Num};
use crate::scripts::base::pystr;

/// `Value = str | int | float | bool | None`, and the complex number a power can produce.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Empty,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Complex(f64, f64),
    Str(String),
}

impl Value {
    pub fn int<T: Into<BigInt>>(v: T) -> Value {
        Value::Int(v.into())
    }

    pub fn from_num(n: Num) -> Value {
        match n {
            Num::Int(i) => Value::Int(i),
            Num::Float(f) => Value::Float(f),
            Num::Complex(re, im) => Value::Complex(re, im),
        }
    }

    /// Python truth of the value.
    pub fn truthy(&self) -> bool {
        match self {
            Value::Empty => false,
            Value::Bool(b) => *b,
            Value::Int(i) => !i.is_zero(),
            Value::Float(f) => *f != 0.0,
            Value::Complex(re, im) => *re != 0.0 || *im != 0.0,
            Value::Str(s) => !s.is_empty(),
        }
    }
}

/// An exception of the reference. The transforms catch `ValueError`, `OverflowError`,
/// `TypeError` and `IndexError` around a builtin (`Caught`); anything else ends the unit.
#[derive(Debug, Clone)]
pub enum Raised {
    Caught,
    Crash(Error),
}

pub type Eval<T> = Result<T, Raised>;

impl From<Error> for Raised {
    fn from(error: Error) -> Raised {
        match error {
            Error::Value(_) | Error::Overflow(_) | Error::Type(_) | Error::Index(_) => Raised::Caught,
            other => Raised::Crash(other),
        }
    }
}

/// The largest string a builtin builds. Python builds any that fits into memory; one of this
/// size takes the reference minutes to print.
const MAX_BUILT_STRING: usize = 1 << 28;

pub fn is_chr_name(name: &str) -> bool {
    matches!(name, "chr" | "chrw" | "chr$" | "chrw$")
}

/// `CompareMode`: the module-level `Option Compare` setting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CompareMode {
    Binary,
    Text,
    Database,
}

/// `str(value)` as Python prints the value.
pub fn py_str(value: &Value) -> Result<String, Error> {
    Ok(match value {
        Value::Empty => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Int(i) => pynum::int_str(i)?,
        Value::Float(f) => pystr::float_str(*f),
        Value::Complex(re, im) => pynum::complex_str(*re, *im),
        Value::Str(s) => s.clone(),
    })
}

/// `str_arg`.
pub fn str_arg(args: &[Value], index: usize) -> Eval<String> {
    match &args[index] {
        Value::Empty => Ok(String::new()),
        other => Ok(py_str(other)?),
    }
}

/// `float(value)`.
fn py_float(value: &Value) -> Eval<f64> {
    match value {
        Value::Empty | Value::Complex(..) => Err(Raised::Caught),
        Value::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
        Value::Int(i) => Ok(pynum::int_to_float(i)?),
        Value::Float(f) => Ok(*f),
        Value::Str(s) => Ok(pystr::float(&pynum::decimal_digits(s).ok_or(Raised::Caught)?)?),
    }
}

/// `int(value)`.
fn py_int(value: &Value) -> Eval<BigInt> {
    match value {
        Value::Empty | Value::Complex(..) => Err(Raised::Caught),
        Value::Bool(b) => Ok(BigInt::from(*b as i32)),
        Value::Int(i) => Ok(i.clone()),
        Value::Float(f) => Ok(pystr::trunc(*f)?),
        Value::Str(s) => {
            let digits = pynum::decimal_digits(s).ok_or(Raised::Caught)?;
            if digits.trim().trim_start_matches(['+', '-']).len() > pynum::MAX_STR_DIGITS {
                return Err(Raised::Caught);
            }
            Ok(pystr::int(&digits)?)
        }
    }
}

/// `vba_long`: coerce a value to a VBA Long the way VBA converts the numeric arguments of its
/// string builtins: round half to even. `True` is `-1`.
pub fn vba_long(value: &Value) -> Eval<BigInt> {
    match value {
        Value::Bool(b) => Ok(BigInt::from(if *b { -1 } else { 0 })),
        Value::Int(i) => Ok(i.clone()),
        other => Ok(pystr::round(py_float(other)?)?),
    }
}

/// `text_compare_safe`: whether a case-insensitive comparison of the string is
/// locale-independent.
pub fn text_compare_safe(value: &str) -> bool {
    value.chars().all(|c| c.is_ascii_digit() || (c.is_ascii_alphabetic() && c != 'I' && c != 'i'))
}

fn use_text_compare(args: &[Value], index: usize, default: CompareMode) -> Eval<bool> {
    if index < args.len() && args[index] != Value::Empty {
        let c = vba_long(&args[index])?;
        if c.is_zero() {
            return Ok(false);
        }
        if c == BigInt::from(1) {
            return Ok(true);
        }
        return Err(Raised::Caught);
    }
    match default {
        CompareMode::Binary => Ok(false),
        CompareMode::Text => Ok(true),
        CompareMode::Database => Err(Raised::Caught),
    }
}

/// An index of a Python slice from an integer that is not negative: beyond every string for
/// one that does not fit.
fn index(i: &BigInt) -> usize {
    i.to_usize().unwrap_or(usize::MAX)
}

fn eval_mid(args: &[Value]) -> Eval<Option<Value>> {
    if args.len() != 2 && args.len() != 3 {
        return Ok(None);
    }
    let s = str_arg(args, 0)?;
    let start: BigInt = vba_long(&args[1])? - 1;
    if start.is_negative() {
        return Err(Raised::Caught);
    }
    let start = index(&start);
    if args.len() == 3 {
        let length = vba_long(&args[2])?;
        if length.is_negative() {
            return Err(Raised::Caught);
        }
        let stop = start.saturating_add(index(&length));
        return Ok(Some(Value::Str(pystr::slice(&s, start, stop).to_string())));
    }
    Ok(Some(Value::Str(pystr::slice(&s, start, usize::MAX).to_string())))
}

fn eval_left(args: &[Value]) -> Eval<Option<Value>> {
    if args.len() != 2 {
        return Ok(None);
    }
    let n = vba_long(&args[1])?;
    if n.is_negative() {
        return Err(Raised::Caught);
    }
    let s = str_arg(args, 0)?;
    Ok(Some(Value::Str(pystr::slice(&s, 0, index(&n)).to_string())))
}

fn eval_right(args: &[Value]) -> Eval<Option<Value>> {
    if args.len() != 2 {
        return Ok(None);
    }
    let n = vba_long(&args[1])?;
    if n.is_negative() {
        return Err(Raised::Caught);
    }
    let s = str_arg(args, 0)?;
    if n.is_zero() {
        return Ok(Some(Value::Str(String::new())));
    }
    let length = pystr::len(&s);
    let start = length.saturating_sub(index(&n));
    Ok(Some(Value::Str(pystr::slice(&s, start, length).to_string())))
}

fn eval_strreverse(args: &[Value]) -> Eval<Option<Value>> {
    if args.len() != 1 {
        return Ok(None);
    }
    Ok(Some(Value::Str(str_arg(args, 0)?.chars().rev().collect())))
}

fn eval_string_fn(args: &[Value]) -> Eval<Option<Value>> {
    if args.len() != 2 {
        return Ok(None);
    }
    let n = vba_long(&args[0])?;
    let c = str_arg(args, 1)?;
    let Some(first) = c.chars().next() else { return Err(Raised::Caught) };
    if !n.is_positive() {
        return Ok(Some(Value::Str(String::new())));
    }
    // An integer that is no index is an `OverflowError`; a string that does not fit into
    // memory is a `MemoryError`, which nothing catches.
    let count = n.to_i64().ok_or(Raised::Caught)? as u64;
    if count.saturating_mul(first.len_utf8() as u64) > MAX_BUILT_STRING as u64 {
        return Err(Raised::Crash(Error::Value("MemoryError".into())));
    }
    Ok(Some(Value::Str(std::iter::repeat(first).take(count as usize).collect())))
}

fn eval_space(args: &[Value]) -> Eval<Option<Value>> {
    if args.len() != 1 {
        return Ok(None);
    }
    let n = vba_long(&args[0])?;
    if n.is_negative() || n > BigInt::from(10000) {
        return Err(Raised::Caught);
    }
    Ok(Some(Value::Str(" ".repeat(index(&n)))))
}

fn eval_replace(args: &[Value], compare_mode: CompareMode) -> Eval<Option<Value>> {
    if !(3..=6).contains(&args.len()) {
        return Ok(None);
    }
    let haystack = str_arg(args, 0)?;
    let needle = str_arg(args, 1)?;
    let insert = str_arg(args, 2)?;
    if needle.is_empty() {
        return Err(Raised::Caught);
    }
    let start = if args.len() > 3 && args[3] != Value::Empty { vba_long(&args[3])? } else { BigInt::from(1) };
    let count = if args.len() > 4 && args[4] != Value::Empty { vba_long(&args[4])? } else { BigInt::from(-1) };
    if start < BigInt::from(1) || count < BigInt::from(-1) {
        return Err(Raised::Caught);
    }
    let haystack = pystr::slice(&haystack, index(&(start - 1)), usize::MAX).to_string();
    if count.is_zero() {
        return Ok(Some(Value::Str(haystack)));
    }
    let limit = if count.is_negative() { usize::MAX } else { index(&count) };
    if use_text_compare(args, 5, compare_mode)? {
        if !(text_compare_safe(&haystack) && text_compare_safe(&needle)) {
            return Err(Raised::Caught);
        }
        // Both are ASCII letters and digits here, so matching without case is matching the
        // ASCII lower case.
        let lowered = haystack.to_ascii_lowercase();
        let pattern = needle.to_ascii_lowercase();
        let mut out = String::new();
        let mut position = 0;
        let mut done = 0;
        while done < limit {
            match lowered[position..].find(&pattern) {
                Some(found) => {
                    out.push_str(&haystack[position..position + found]);
                    out.push_str(&insert);
                    position += found + pattern.len();
                    done += 1;
                }
                None => break,
            }
        }
        out.push_str(&haystack[position..]);
        return Ok(Some(Value::Str(out)));
    }
    if limit == usize::MAX {
        return Ok(Some(Value::Str(haystack.replace(&needle, &insert))));
    }
    Ok(Some(Value::Str(haystack.replacen(&needle, &insert, limit))))
}

/// `haystack.find(needle, start)` in code points; `None` where Python answers `-1`.
fn py_find(haystack: &str, needle: &str, start: usize) -> Option<usize> {
    if start > pystr::len(haystack) {
        return None;
    }
    let from = pystr::offset(haystack, start);
    haystack[from..].find(needle).map(|found| start + pystr::len(&haystack[from..from + found]))
}

/// `haystack.rfind(needle, 0, end)` in code points.
fn py_rfind(haystack: &str, needle: &str, end: Option<usize>) -> Option<usize> {
    let scope = match end {
        Some(end) => pystr::slice(haystack, 0, end),
        None => haystack,
    };
    scope.rfind(needle).map(|found| pystr::len(&scope[..found]))
}

fn eval_instr(args: &[Value], compare_mode: CompareMode) -> Eval<Option<Value>> {
    let (start, haystack, needle) = match args.len() {
        2 => (BigInt::from(1), str_arg(args, 0)?, str_arg(args, 1)?),
        3 | 4 => {
            let start = vba_long(&args[0])?;
            if start < BigInt::from(1) {
                return Err(Raised::Caught);
            }
            (start, str_arg(args, 1)?, str_arg(args, 2)?)
        }
        _ => return Ok(None),
    };
    let start = index(&(start - 1));
    let found = if use_text_compare(args, 3, compare_mode)? {
        if !(text_compare_safe(&haystack) && text_compare_safe(&needle)) {
            return Err(Raised::Caught);
        }
        py_find(&pystr::lower(&haystack), &pystr::lower(&needle), start)
    } else {
        py_find(&haystack, &needle, start)
    };
    Ok(Some(Value::int(found.map(|k| k + 1).unwrap_or(0))))
}

fn eval_instrrev(args: &[Value], compare_mode: CompareMode) -> Eval<Option<Value>> {
    if !(2..=4).contains(&args.len()) {
        return Ok(None);
    }
    let mut haystack = str_arg(args, 0)?;
    let mut needle = str_arg(args, 1)?;
    let mut end = None;
    if args.len() >= 3 && args[2] != Value::Empty {
        let start = vba_long(&args[2])?;
        if start != BigInt::from(-1) {
            if start < BigInt::from(1) {
                return Err(Raised::Caught);
            }
            end = Some(index(&start));
        }
    }
    if use_text_compare(args, 3, compare_mode)? {
        if !(text_compare_safe(&haystack) && text_compare_safe(&needle)) {
            return Err(Raised::Caught);
        }
        haystack = pystr::lower(&haystack);
        needle = pystr::lower(&needle);
    }
    let found = py_rfind(&haystack, &needle, end);
    Ok(Some(Value::int(found.map(|k| k + 1).unwrap_or(0))))
}

fn eval_strcomp(args: &[Value], compare_mode: CompareMode) -> Eval<Option<Value>> {
    if args.len() != 2 && args.len() != 3 {
        return Ok(None);
    }
    let s1 = str_arg(args, 0)?;
    let s2 = str_arg(args, 1)?;
    if use_text_compare(args, 2, compare_mode)? {
        if !(text_compare_safe(&s1) && text_compare_safe(&s2)) {
            return Err(Raised::Caught);
        }
        if pystr::lower(&s1) != pystr::lower(&s2) {
            return Err(Raised::Caught);
        }
        return Ok(Some(Value::int(0)));
    }
    Ok(Some(Value::int(match pystr::compare(&s1, &s2) {
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Greater => 1,
    })))
}

fn eval_str(args: &[Value], then: Option<fn(&str) -> Value>) -> Eval<Option<Value>> {
    if args.len() != 1 {
        return Ok(None);
    }
    let value = str_arg(args, 0)?;
    Ok(Some(match then {
        Some(then) => then(&value),
        None => Value::Str(value),
    }))
}

const BUILTIN_DISPATCH: &[&str] =
    &["mid", "left", "right", "cstr", "strreverse", "lcase", "ucase", "trim", "ltrim", "rtrim", "len", "string", "space"];

const COMPARE_AWARE_DISPATCH: &[&str] = &["replace", "instr", "instrrev", "strcomp"];

/// `eval_builtin`: evaluates a VBA builtin on plain values. The name is lowercased and has no
/// trailing `$`. `None` when the name is not recognized, or the number of arguments is not one
/// the builtin takes.
pub fn eval_builtin(name: &str, args: &[Value], compare_mode: CompareMode) -> Eval<Option<Value>> {
    match name {
        "replace" => eval_replace(args, compare_mode),
        "instr" => eval_instr(args, compare_mode),
        "instrrev" => eval_instrrev(args, compare_mode),
        "strcomp" => eval_strcomp(args, compare_mode),
        "mid" => eval_mid(args),
        "left" => eval_left(args),
        "right" => eval_right(args),
        "cstr" => eval_str(args, None),
        "strreverse" => eval_strreverse(args),
        "lcase" => eval_str(args, Some(|s| Value::Str(pystr::lower(s)))),
        "ucase" => eval_str(args, Some(|s| Value::Str(pystr::upper(s)))),
        "trim" => eval_str(args, Some(|s| Value::Str(pystr::strip(s).to_string()))),
        "ltrim" => eval_str(args, Some(|s| Value::Str(pystr::lstrip(s).to_string()))),
        "rtrim" => eval_str(args, Some(|s| Value::Str(pystr::rstrip(s).to_string()))),
        "len" => eval_str(args, Some(|s| Value::int(pystr::len(s)))),
        "string" => eval_string_fn(args),
        "space" => eval_space(args),
        _ => Ok(None),
    }
}

/// `STRING_BUILTINS`.
pub fn is_string_builtin(name: &str) -> bool {
    BUILTIN_DISPATCH.contains(&name) || COMPARE_AWARE_DISPATCH.contains(&name) || name == "format"
}

const SINGLE_ARG_BUILTINS: &[&str] = &[
    "chr", "chrw", "chr$", "chrw$", "asc", "ascw", "cint", "clng", "cdbl", "csng", "cbool", "abs", "sgn", "int", "fix", "hex", "hex$", "oct",
    "oct$", "cbyte",
];

pub fn is_single_arg_builtin(name: &str) -> bool {
    SINGLE_ARG_BUILTINS.contains(&name)
}

fn single_arg_builtin(name: &str, v: &Value) -> Eval<Value> {
    match name {
        "chr" | "chrw" | "chr$" | "chrw$" => {
            let code = py_int(v)?;
            let c = code.to_u32().and_then(pystr::chr).ok_or(Raised::Caught)?;
            Ok(Value::Str(c.to_string()))
        }
        "asc" | "ascw" => {
            let text = py_str(v)?;
            let first = text.chars().next().ok_or(Raised::Caught)?;
            Ok(Value::int(pystr::ord(first)))
        }
        "cint" | "clng" => Ok(Value::Int(vba_long(v)?)),
        "cdbl" | "csng" => Ok(Value::Float(py_float(v)?)),
        "cbool" => Ok(Value::Bool(v.truthy())),
        "abs" => match v {
            Value::Bool(b) => Ok(Value::int(*b as i32)),
            Value::Int(i) => Ok(Value::Int(i.abs())),
            Value::Float(f) => Ok(Value::Float(f.abs())),
            Value::Complex(re, im) => Ok(Value::Float(re.hypot(*im))),
            _ => Err(Raised::Caught),
        },
        "sgn" => {
            let sign = match v {
                Value::Bool(b) => *b as i32,
                Value::Int(i) => {
                    if i.is_positive() {
                        1
                    } else if i.is_negative() {
                        -1
                    } else {
                        0
                    }
                }
                Value::Float(f) => {
                    if *f > 0.0 {
                        1
                    } else if *f < 0.0 {
                        -1
                    } else {
                        0
                    }
                }
                _ => return Err(Raised::Caught),
            };
            Ok(Value::int(sign))
        }
        "int" => {
            // `_cast_to_int`: through a float, so an integer beyond 2**53 loses its low digits.
            let as_float = py_float(v)?;
            let mut as_int = pystr::trunc(as_float)?;
            if as_float < 0.0 && as_float != as_float.trunc() {
                as_int -= 1;
            }
            Ok(Value::Int(as_int))
        }
        "fix" => Ok(Value::Int(pystr::trunc(py_float(v)?)?)),
        "hex" | "hex$" => {
            let n = vba_long(v)?;
            if n.is_negative() {
                return Err(Raised::Caught);
            }
            Ok(Value::Str(n.to_str_radix(16).to_ascii_uppercase()))
        }
        "oct" | "oct$" => {
            let n = vba_long(v)?;
            if n.is_negative() {
                return Err(Raised::Caught);
            }
            Ok(Value::Str(n.to_str_radix(8)))
        }
        "cbyte" => {
            let n = vba_long(v)?;
            if n.is_negative() || n > BigInt::from(255) {
                return Err(Raised::Caught);
            }
            Ok(Value::Int(n))
        }
        _ => Err(Raised::Caught),
    }
}

/// `dispatch_builtin`: tries the builtins of one argument with the exact lowercased name
/// first, then strips trailing `$` and tries the others. `None` when nothing matched.
pub fn dispatch_builtin(name: &str, args: &[Value], compare_mode: CompareMode) -> Eval<Option<Value>> {
    if is_single_arg_builtin(name) && args.len() == 1 {
        return single_arg_builtin(name, &args[0]).map(Some);
    }
    eval_builtin(name.trim_end_matches('$'), args, compare_mode)
}
