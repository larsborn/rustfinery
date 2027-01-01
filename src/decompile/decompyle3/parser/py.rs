//! Python semantics that the grammar customization and the reduce checks rely on: indexing
//! with negative indices, `token.attr` and `node[i]` on the wrong kind of node (which raise),
//! comparisons of attribute values of any type, and string helpers.
//!
//! The reduce checks run inside a `try`/`except Exception` in `reduce_is_invalid`, so there only
//! *whether* an operation raises matters; the messages follow Python where it is cheap.

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::decompile::scan::Inst;
use crate::decompile::tree::{Node, Offset};
use crate::error::{Error, Result};
use crate::pylib::obj::{py_eq, to_str, Obj};

pub fn index_error() -> Error {
    Error::Index("list index out of range".into())
}

/// `seq[i]` with Python's negative indices.
pub fn at<T: Clone>(seq: &[T], i: i64) -> Result<T> {
    let n = seq.len() as i64;
    let k = if i < 0 { n + i } else { i };
    if k < 0 || k >= n {
        return Err(index_error());
    }
    Ok(seq[k as usize].clone())
}

/// `tokens[i]`
pub fn tok(tokens: &[Node], i: i64) -> Result<Node> {
    at(tokens, i)
}

/// `self.insts[i]`
pub fn inst(insts: &[Inst], i: i64) -> Result<Inst> {
    at(insts, i)
}

/// `node[i]`: a tree indexes its children, a token raises `IndexError`.
pub fn child(n: &Node, i: i64) -> Result<Node> {
    if n.is_token() {
        return Err(Error::Index(String::new()));
    }
    at(&n.children(), i)
}

/// `len(node)`; a token has no length.
pub fn len(n: &Node) -> Result<usize> {
    if n.is_token() {
        return Err(Error::Type("object of type 'Token' has no len()".into()));
    }
    Ok(n.len())
}

fn no_attribute(n: &Node, name: &str) -> Error {
    let class = if n.is_token() { "Token" } else { "SyntaxTree" };
    Error::Value(format!("AttributeError: '{}' object has no attribute '{}'", class, name))
}

/// `node.attr`
pub fn attr(n: &Node) -> Result<Obj> {
    match n.tok() {
        Some(t) => Ok(t.attr.clone()),
        None => Err(no_attribute(n, "attr")),
    }
}

/// `node.pattr`
pub fn pattr(n: &Node) -> Result<Obj> {
    match n.tok() {
        Some(t) => Ok(t.pattr.clone()),
        None => Err(no_attribute(n, "pattr")),
    }
}

/// `node.linestart`
pub fn linestart(n: &Node) -> Result<Option<i64>> {
    match n.tok() {
        Some(t) => Ok(t.linestart),
        None => Err(no_attribute(n, "linestart")),
    }
}

/// `node.offset` as a value.
pub fn offset(n: &Node) -> Result<Obj> {
    match n.tok() {
        Some(t) => Ok(match &t.offset {
            Offset::Int(i) => Obj::int(*i),
            Offset::Str(s) => Obj::str(s),
        }),
        None => Err(no_attribute(n, "offset")),
    }
}

/// `scanners.tok.off2int(offset, prefer_last)`
pub fn off2int_offset(offset: &Offset, prefer_last: bool) -> Result<i64> {
    match offset {
        Offset::Int(i) => Ok(*i),
        Offset::Str(s) => {
            let mut parts = Vec::new();
            for p in s.split('_') {
                parts.push(p.trim().parse::<i64>().map_err(|_| {
                    Error::Value(format!("invalid literal for int() with base 10: '{}'", p))
                })?);
            }
            if parts.len() == 1 {
                return Ok(parts[0]);
            }
            if !(2..=3).contains(&parts.len()) {
                return Err(crate::decompile::decompyle3::parser::assertion(""));
            }
            let (a, b) = (parts[0], parts[1]);
            if a + 2 == b {
                Ok(if prefer_last { b } else { a })
            } else {
                Ok(a)
            }
        }
    }
}

/// `node.off2int(prefer_last)`; trees have no such method.
pub fn off2int(n: &Node, prefer_last: bool) -> Result<i64> {
    match n.tok() {
        Some(t) => off2int_offset(&t.offset, prefer_last),
        None => Err(no_attribute(n, "off2int")),
    }
}

/// `node.first_child()`; tokens have no such method.
pub fn first_child(n: &Node) -> Result<Option<Node>> {
    if n.is_token() {
        return Err(no_attribute(n, "first_child"));
    }
    Ok(n.first_child())
}

/// `node.first_child().off2int(prefer_last)`, where `None` has no `off2int`.
pub fn first_child_off2int(n: &Node, prefer_last: bool) -> Result<i64> {
    match first_child(n)? {
        Some(c) => off2int(&c, prefer_last),
        None => Err(Error::Value("AttributeError: 'NoneType' object has no attribute 'off2int'".into())),
    }
}

/// `SyntaxTree.last_child()`; tokens have no such method. `None` is not possible: an empty tree
/// returns itself.
pub fn last_child(n: &Node) -> Result<Node> {
    if n.is_token() {
        return Err(no_attribute(n, "last_child"));
    }
    if n.is_empty() {
        return Ok(n.clone());
    }
    let mut index = -1i64;
    let mut c = child(n, index)?;
    while c.is_tree() && c.is_empty() {
        index -= 1;
        c = child(n, index)?;
    }
    if c.is_token() {
        return Ok(c);
    }
    last_child(&c)
}

/// `node.kind.startswith(prefix)`
pub fn starts(n: &Node, prefix: &str) -> bool {
    n.kind().starts_with(prefix)
}

/// `node in (kinds...)`, which compares kinds.
pub fn is_in(n: &Node, kinds: &[&str]) -> bool {
    let k = n.kind();
    kinds.iter().any(|x| **x == *k)
}

/// `Obj` of an integer.
pub fn int(i: i64) -> Obj {
    Obj::int(i)
}

enum Num {
    Int(BigInt),
    Float(f64),
}

fn num(o: &Obj) -> Option<Num> {
    match o {
        Obj::Bool(b) => Some(Num::Int(BigInt::from(*b as u8))),
        Obj::Int(v) | Obj::Long(v) => Some(Num::Int(v.clone())),
        Obj::Float(f) => Some(Num::Float(*f)),
        _ => None,
    }
}

fn type_name(o: &Obj) -> &'static str {
    o.type_name()
}

/// Orders two values as Python's `<` does; `None` for unordered floats (NaN).
fn order(a: &Obj, b: &Obj, op: &str) -> Result<Option<Ordering>> {
    if let (Some(x), Some(y)) = (num(a), num(b)) {
        return Ok(match (x, y) {
            (Num::Int(p), Num::Int(q)) => Some(p.cmp(&q)),
            (Num::Int(p), Num::Float(f)) => p.to_f64().and_then(|x| x.partial_cmp(&f)),
            (Num::Float(f), Num::Int(q)) => q.to_f64().and_then(|y| f.partial_cmp(&y)),
            (Num::Float(f), Num::Float(g)) => f.partial_cmp(&g),
        });
    }
    match (a, b) {
        (Obj::Str(x), Obj::Str(y)) => Ok(Some(x.cmp(y))),
        _ => Err(Error::Type(format!(
            "'{}' not supported between instances of '{}' and '{}'",
            op,
            type_name(a),
            type_name(b)
        ))),
    }
}

/// `a < b`
pub fn lt(a: &Obj, b: &Obj) -> Result<bool> {
    Ok(order(a, b, "<")? == Some(Ordering::Less))
}

/// `a <= b`
pub fn le(a: &Obj, b: &Obj) -> Result<bool> {
    Ok(matches!(order(a, b, "<=")?, Some(Ordering::Less | Ordering::Equal)))
}

/// `a > b`
pub fn gt(a: &Obj, b: &Obj) -> Result<bool> {
    Ok(order(a, b, ">")? == Some(Ordering::Greater))
}

/// `a >= b`
pub fn ge(a: &Obj, b: &Obj) -> Result<bool> {
    Ok(matches!(order(a, b, ">=")?, Some(Ordering::Greater | Ordering::Equal)))
}

/// `a == b`
pub fn eq(a: &Obj, b: &Obj) -> bool {
    py_eq(a, b)
}

/// `a + k` and `a - k` for an integer `k`.
pub fn add(a: &Obj, k: i64, op: &str) -> Result<Obj> {
    match num(a) {
        Some(Num::Int(v)) => Ok(Obj::Int(if op == "-" { v - k } else { v + k })),
        Some(Num::Float(f)) => Ok(Obj::Float(if op == "-" { f - k as f64 } else { f + k as f64 })),
        None => Err(Error::Type(format!("unsupported operand type(s) for {}: '{}' and 'int'", op, type_name(a)))),
    }
}

/// `a - b` for two values.
pub fn sub(a: &Obj, b: &Obj) -> Result<Obj> {
    match (num(a), num(b)) {
        (Some(Num::Int(x)), Some(Num::Int(y))) => Ok(Obj::Int(x - y)),
        (Some(Num::Int(x)), Some(Num::Float(y))) => Ok(Obj::Float(x.to_f64().unwrap_or(f64::NAN) - y)),
        (Some(Num::Float(x)), Some(Num::Int(y))) => Ok(Obj::Float(x - y.to_f64().unwrap_or(f64::NAN))),
        (Some(Num::Float(x)), Some(Num::Float(y))) => Ok(Obj::Float(x - y)),
        _ => Err(Error::Type(format!(
            "unsupported operand type(s) for -: '{}' and '{}'",
            type_name(a),
            type_name(b)
        ))),
    }
}

/// The integer value of an `int` or `bool`, as `str * n` and `range(n)` accept it.
pub fn index_int(o: &Obj) -> Option<BigInt> {
    match o {
        Obj::Bool(b) => Some(BigInt::from(*b as u8)),
        Obj::Int(v) | Obj::Long(v) => Some(v.clone()),
        _ => None,
    }
}

/// `s * n`
pub fn mul(s: &str, n: &Obj) -> Result<String> {
    let v = index_int(n)
        .ok_or_else(|| Error::Type(format!("can't multiply sequence by non-int of type '{}'", type_name(n))))?;
    if v <= BigInt::zero() || s.is_empty() {
        return Ok(String::new());
    }
    let k = v.to_usize().filter(|k| k.saturating_mul(s.len()) < (1 << 30)).ok_or_else(|| {
        Error::NotImplemented("a repeated string that does not fit into memory (MemoryError)".into())
    })?;
    Ok(s.repeat(k))
}

/// `s * k` for an integer `k`.
pub fn muli(s: &str, k: i64) -> String {
    if k <= 0 {
        String::new()
    } else {
        s.repeat(k as usize)
    }
}

/// An integer value as `i64` for arithmetic that Python does with arbitrary precision.
pub fn small(o: &Obj, what: &str) -> Result<i64> {
    match index_int(o) {
        Some(v) => v.to_i64().ok_or_else(|| Error::NotImplemented(format!("a huge integer as {}", what))),
        None => Err(Error::Type(format!("unsupported operand type(s) for {}: '{}' and 'int'", what, type_name(o)))),
    }
}

/// `str(o)`
pub fn s(o: &Obj) -> String {
    to_str(o)
}

/// `"%d" % o` / `"%i" % o`
pub fn percent_d(o: &Obj) -> Result<String> {
    match o {
        Obj::Bool(b) => Ok((*b as u8).to_string()),
        Obj::Int(v) | Obj::Long(v) => Ok(v.to_string()),
        Obj::Float(f) => {
            if f.is_nan() {
                Err(Error::Value("cannot convert float NaN to integer".into()))
            } else if f.is_infinite() {
                Err(Error::Overflow("cannot convert float infinity to integer".into()))
            } else {
                Ok(format!("{}", f.trunc() as i128))
            }
        }
        other => Err(Error::Type(format!("%i format: a real number is required, not {}", type_name(other)))),
    }
}

/// `template % args` for templates with `%s` (and `%d` with an argument formatted by the
/// caller) and `%%`.
pub fn fmt(template: &str, args: &[&str]) -> String {
    let mut out = String::new();
    let mut it = template.chars().peekable();
    let mut k = 0;
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('%') => out.push('%'),
            Some('s') | Some('d') | Some('i') => {
                out.push_str(args.get(k).copied().unwrap_or(""));
                k += 1;
            }
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// `opname[: opname.find("_")]`: without an underscore Python slices off the last character.
pub fn head(opname: &str) -> &str {
    match opname.find('_') {
        Some(i) => &opname[..i],
        None => drop_last(opname),
    }
}

/// `opname[: opname.rfind("_")]`
pub fn base(opname: &str) -> &str {
    match opname.rfind('_') {
        Some(i) => &opname[..i],
        None => drop_last(opname),
    }
}

fn drop_last(s: &str) -> &str {
    match s.char_indices().last() {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// `offset2inst_index[key]` for a value.
pub fn key_of(o: &Obj) -> Result<i64> {
    match index_int(o).and_then(|v| v.to_i64()) {
        Some(v) => Ok(v),
        None => Err(Error::Key(crate::pylib::obj::repr(o))),
    }
}

/// `xdis.instruction.Instruction.is_jump()`
pub fn is_jump(i: &Inst) -> bool {
    i.optype == "jabs" || i.optype == "jrel"
}

/// `bool(o)`
pub fn truthy(o: &Obj) -> bool {
    o.truthy()
}
