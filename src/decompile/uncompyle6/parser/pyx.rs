//! Python semantics for the uncompyle6 parsers on top of the helpers of the decompyle3 port
//! ([`crate::decompile::decompyle3::parser::py`]): `==` between tokens and trees, the `off2int`
//! of `uncompyle6.scanners.tok`, and small conversions.

use crate::decompile::tree::{Node, Offset};
use crate::error::{Error, Result};
use crate::pylib::dis::OpModule;
use crate::pylib::obj::Obj;

pub use crate::decompile::decompyle3::parser::py::*;

/// `a == b` for two nodes: tokens compare `kind` and (`pattr` or `attr`), trees compare `kind`
/// and their children, a token and a tree compare their kinds.
pub fn node_eq(a: &Node, b: &Node) -> bool {
    if a.same(b) {
        return true;
    }
    match (a.tok(), b.tok()) {
        (Some(x), Some(y)) => x.kind == y.kind && (eq(&x.pattr, &y.pattr) || eq(&x.attr, &y.attr)),
        (Some(_), None) | (None, Some(_)) => a.kind() == b.kind(),
        (None, None) => {
            if a.kind() != b.kind() {
                return false;
            }
            let (ca, cb) = (a.children(), b.children());
            ca.len() == cb.len() && ca.iter().zip(cb.iter()).all(|(x, y)| node_eq(x, y))
        }
    }
}

/// `scanners.tok.off2int(offset, prefer_last)` of uncompyle6.
pub fn off2int_offset(offset: &Offset, prefer_last: bool) -> Result<i64> {
    match offset {
        Offset::Int(i) => Ok(*i),
        Offset::Str(s) => {
            let mut parts = Vec::new();
            for p in s.split('_') {
                parts.push(int_of_str(p)?);
            }
            if parts.len() == 1 {
                return Ok(parts[0]);
            }
            if parts.len() != 2 {
                return Err(super::assertion(""));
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

/// `int(s)` of a string.
pub fn int_of_str(s: &str) -> Result<i64> {
    let t = s.trim();
    let t2 = t.replace('_', "");
    t2.parse::<i64>().map_err(|_| Error::Value(format!("invalid literal for int() with base 10: {}", repr_str(s))))
}

fn repr_str(s: &str) -> String {
    crate::pylib::obj::repr(&Obj::str(s))
}

/// `node.off2int(prefer_last)`; trees have no such method.
pub fn off2int(n: &Node, prefer_last: bool) -> Result<i64> {
    match n.tok() {
        Some(t) => off2int_offset(&t.offset, prefer_last),
        None => Err(Error::Value("AttributeError: 'SyntaxTree' object has no attribute 'off2int'".into())),
    }
}

/// `int(o)` of a value.
pub fn int_of(o: &Obj) -> Result<Obj> {
    match o {
        Obj::Bool(b) => Ok(Obj::int(*b as i64)),
        Obj::Int(_) | Obj::Long(_) => Ok(o.clone()),
        Obj::Float(f) => {
            if f.is_nan() {
                Err(Error::Value("cannot convert float NaN to integer".into()))
            } else if f.is_infinite() {
                Err(Error::Overflow("cannot convert float infinity to integer".into()))
            } else {
                Ok(Obj::Int(num_bigint::BigInt::from(f.trunc() as i128)))
            }
        }
        Obj::Str(_) | Obj::Unicode2(_) => {
            let s = o.str_data().unwrap_or_default();
            let t = s.trim();
            match t.replace('_', "").parse::<num_bigint::BigInt>() {
                Ok(v) if !t.starts_with('_') && !t.ends_with('_') && !t.contains("__") => Ok(Obj::Int(v)),
                _ => Err(Error::Value(format!("invalid literal for int() with base 10: {}", repr_str(&s)))),
            }
        }
        other => Err(Error::Type(format!(
            "int() argument must be a string, a bytes-like object or a real number, not '{}'",
            other.type_name()
        ))),
    }
}

/// `node.offset` as a value (an integer or a string).
pub fn offset_obj(n: &Node) -> Result<Obj> {
    offset(n)
}

/// `isinstance(token.offset, str)`
pub fn offset_is_str(n: &Node) -> Result<bool> {
    match n.tok() {
        Some(t) => Ok(matches!(t.offset, Offset::Str(_))),
        None => Err(Error::Value("AttributeError: 'SyntaxTree' object has no attribute 'offset'".into())),
    }
}

/// `node.kind.startswith(prefix)`
pub fn kind_starts(n: &Node, prefix: &str) -> bool {
    n.kind().starts_with(prefix)
}

/// `len(node)` where a token raises.
pub fn len_of(n: &Node) -> Result<i64> {
    len(n).map(|k| k as i64)
}

/// `bool(node)`: a tree is true when it has children, a token always.
pub fn truthy_node(n: &Node) -> bool {
    n.is_token() || !n.is_empty()
}

/// `opc.opmap.get(name)`
pub fn opmap(opc: &OpModule, name: &str) -> Option<u32> {
    opc.opname.iter().position(|n| *n == name).map(|i| i as u32)
}

/// `op in opc.JUMP_OPS` (`hasjrel + hasjabs`)
pub fn jump_op(opc: &OpModule, op: u32) -> bool {
    opc.categories.get(op as usize).is_some_and(|c| c & (4 | 8) != 0)
}

/// `xdis.next_offset(op, opc, offset)`: the offset after an instruction of an opcode.
pub fn next_offset(op: Option<u32>, opc: &OpModule, offset: &Obj) -> Result<Obj> {
    let Some(op) = op else {
        return Err(Error::Type("'<' not supported between instances of 'NoneType' and 'int'".into()));
    };
    let size = if opc.version >= (3, 6) {
        2
    } else if op < opc.have_argument {
        1
    } else {
        3
    };
    add(offset, size, "+")
}

/// `"%s" % value` with one conversion: a tuple is the argument list.
pub fn pct_s(template: &str, value: &Obj) -> Result<String> {
    if let Obj::Tuple(t) = value {
        return match t.len() {
            1 => Ok(fmt(template, &[&s(&t[0])])),
            0 => Err(Error::Type("not enough arguments for format string".into())),
            _ => Err(Error::Type("not all arguments converted during string formatting".into())),
        };
    }
    Ok(fmt(template, &[&s(value)]))
}

/// `value * 2` for an integer value (other values raise in the caller's `str * value`).
pub fn times(value: &Obj, k: i64) -> Result<Obj> {
    match index_int(value) {
        Some(v) => Ok(Obj::Int(v * k)),
        None => match value {
            Obj::Float(f) => Ok(Obj::Float(f * k as f64)),
            Obj::Str(_) | Obj::Tuple(_) | Obj::List(_) | Obj::Bytes(_) => {
                Err(Error::Type(format!("can't multiply sequence by non-int of type '{}'", value.type_name())))
            }
            other => Err(Error::Type(format!("unsupported operand type(s) for *: '{}' and 'int'", other.type_name()))),
        },
    }
}

/// An integer value for `range(value)`.
pub fn range_arg(value: &Obj) -> Result<i64> {
    match index_int(value) {
        Some(v) => {
            use num_traits::ToPrimitive;
            v.to_i64().ok_or_else(|| Error::NotImplemented("a huge range".into()))
        }
        None => Err(Error::Type(format!("'{}' object cannot be interpreted as an integer", value.type_name()))),
    }
}

/// `value // k` and `value % k` as Python computes them, for an integer value.
pub fn floordiv_mod(value: &Obj, k: i64, op: &str) -> Result<i64> {
    match index_int(value) {
        Some(v) => {
            use num_integer::Integer;
            use num_traits::ToPrimitive;
            let (q, r) = v.div_mod_floor(&num_bigint::BigInt::from(k));
            let x = if op == "%" { r } else { q };
            x.to_i64().ok_or_else(|| Error::NotImplemented("a huge integer".into()))
        }
        None => Err(Error::Type(format!("unsupported operand type(s) for {}: '{}' and 'int'", op, value.type_name()))),
    }
}
