//! `decompyle3.scanners.tok`: formatting of tokens (`Token.format`, `__repr__`) and `off2int`.

use crate::error::{Error, Result};
use crate::pylib::obj::{repr, to_str, Obj};

use crate::decompile::scan;
use crate::decompile::tree::{Offset, Token};
use crate::decompile::xdis;

/// `off2int(offset, prefer_last)`
pub fn off2int(offset: &Offset, prefer_last: bool) -> Result<i64> {
    match offset {
        Offset::Int(i) => Ok(*i),
        Offset::Str(s) => {
            let mut offsets = Vec::new();
            for p in s.split('_') {
                let v = p.trim().parse::<i64>().map_err(|_| {
                    Error::Value(format!("invalid literal for int() with base 10: {}", repr(&Obj::str(p))))
                })?;
                offsets.push(v);
            }
            if offsets.len() == 1 {
                return Ok(offsets[0]);
            }
            if !(2..=3).contains(&offsets.len()) {
                return Err(Error::Value("AssertionError: ".into()));
            }
            let (a, b) = (offsets[0], offsets[1]);
            if a + 2 == b {
                Ok(if prefer_last { b } else { a })
            } else {
                Ok(a)
            }
        }
    }
}

/// `Token.__repr__`: the kind.
pub fn token_repr(t: &Token) -> String {
    t.kind.to_string()
}

/// `"%Nd" % value` for an `int` object.
fn int_str(o: &Obj) -> Option<String> {
    o.as_bigint().map(|v| v.to_string())
}

/// `Token.format(line_prefix, token_num)`; an exception of the Python code is returned as its
/// `"Class: message"` text (see [`try_format`]).
pub fn format(t: &Token, line_prefix: &str, token_num: Option<usize>) -> String {
    match try_format(t, line_prefix, token_num) {
        Ok(s) => s,
        Err(e) => format!("{}: {}", e.python_name(), crate::decompile::engine::message(&e)),
    }
}

/// `Token.format` with the exceptions that it raises.
pub fn try_format(t: &Token, line_prefix: &str, token_num: Option<usize>) -> Result<String> {
    let prefix_len = 9 + line_prefix.chars().count();
    let linestart = t.linestart.filter(|&l| l != 0);
    let prefix = match token_num {
        Some(n) => match linestart {
            Some(l) => format!("\n({:03}){} L.{:4}  ", n, line_prefix, l),
            None => format!("({:03}){}", n, " ".repeat(prefix_len)),
        },
        None => match linestart {
            Some(l) => format!("\n{} L.{:4}  ", line_prefix, l),
            None => " ".repeat(prefix_len),
        },
    };
    let kind_pad = {
        let n = t.kind.chars().count();
        format!("{}{}", t.kind, " ".repeat(17usize.saturating_sub(n)))
    };
    let offset_opname = format!("{:>8}  {}", t.offset.to_string(), kind_pad);
    if !t.has_arg {
        return Ok(format!("{}{}", prefix, offset_opname));
    }
    let argstr = match int_str(&t.attr) {
        Some(s) => format!("{:>6} ", s),
        None => " ".repeat(7),
    };
    let name: &str = &t.kind;
    let mut pattr: Obj = match &t.tos_str {
        Some(s) => Obj::str(s),
        None => t.pattr.clone(),
    };
    let opc = match t.opc {
        Some(name) => Some(scan::opcode_module(name)?),
        None => None,
    };
    if let Some(opc) = opc {
        let op = t.op;
        let is = |f: fn(&crate::pylib::dis::OpModule, u32) -> bool| op.is_some_and(|o| f(opc, o));
        if is(xdis::is_jrel) {
            let s = startswith_to(&t.pattr)?;
            if !s {
                pattr = Obj::str(&format!("to {}", t.pattr.str_data().unwrap_or_default()));
            }
        } else if is(xdis::is_jabs) {
            // self.pattr = str(self.pattr): see apply_format_side_effect
            let p = to_str(&t.pattr);
            if !p.starts_with("to ") {
                pattr = Obj::str(&format!("to {}", p));
            }
        } else if is(xdis::is_const) {
            if name == "LOAD_STR" {
                pattr = t.attr.clone();
            } else if name == "LOAD_CODE" {
                return Ok(format!("{}{}{} {}", prefix, offset_opname, argstr, to_str(&pattr)));
            } else {
                return Ok(format!("{}{}        {}", prefix, offset_opname, repr(&pattr)));
            }
        } else if is(xdis::is_compare) {
            if let Some(a) = t.attr.as_bigint() {
                // cmp_op is a tuple; negative indices count from the end
                let n = opc.cmp_op.len() as i64;
                let i: Option<i64> = a.try_into().ok();
                match i {
                    Some(i) if i >= 0 && i < n => pattr = Obj::str(opc.cmp_op[i as usize]),
                    Some(i) if i < 0 && i >= -n => pattr = Obj::str(opc.cmp_op[(n + i) as usize]),
                    Some(_) => return Err(Error::Index("tuple index out of range".into())),
                    None => {
                        return Err(Error::Index("cannot fit 'int' into an index-sized integer".into()))
                    }
                }
            }
            return Ok(format!("{}{}{} {}", prefix, offset_opname, argstr, to_str(&pattr)));
        } else if is(xdis::is_vargs) {
            return Ok(format!("{}{}{}", prefix, offset_opname, argstr));
        } else if name == "LOAD_ASSERT" {
            return Ok(format!("{}{}        {}", prefix, offset_opname, to_str(&pattr)));
        } else if is(xdis::is_name) {
            return Ok(format!("{}{}{} {}", prefix, offset_opname, argstr, to_str(&pattr)));
        } else if name == "EXTENDED_ARG" {
            let hex = match t.attr.as_bigint() {
                Some(v) => format!("{:x}", v),
                None => {
                    return Err(Error::Type(format!(
                        "%x format: an integer is required, not {}",
                        t.attr.type_name()
                    )))
                }
            };
            return Ok(format!(
                "{}{}{} 0x{} << {} = {}",
                prefix,
                offset_opname,
                argstr,
                hex,
                xdis::extended_arg_shift(opc),
                to_str(&pattr)
            ));
        }
    }
    Ok(format!("{}{}{} {}", prefix, offset_opname, argstr, repr(&pattr)))
}

/// `self.pattr.startswith("to ")` with the `AttributeError` for a `pattr` that is no string.
fn startswith_to(pattr: &Obj) -> Result<bool> {
    match pattr {
        Obj::Str(s) => Ok(s.starts_with("to ")),
        Obj::Unicode2(_) => Ok(pattr.str_data().unwrap().starts_with("to ")),
        other => Err(Error::Value(format!(
            "AttributeError: '{}' object has no attribute 'startswith'",
            other.type_name()
        ))),
    }
}

/// The side effect of `Token.format`: for a token of an absolute jump, `self.pattr =
/// str(self.pattr)`. decompyle3 only calls `format` when it shows the tokens, but the stage
/// dumps call it on every token before the next stage sees them.
pub fn apply_format_side_effect(t: &mut Token) -> Result<()> {
    if !t.has_arg {
        return Ok(());
    }
    let Some(name) = t.opc else { return Ok(()) };
    let opc = scan::opcode_module(name)?;
    let Some(op) = t.op else { return Ok(()) };
    if xdis::is_jrel(opc, op) {
        return Ok(());
    }
    if xdis::is_jabs(opc, op) {
        t.pattr = Obj::str(&to_str(&t.pattr));
    }
    Ok(())
}
