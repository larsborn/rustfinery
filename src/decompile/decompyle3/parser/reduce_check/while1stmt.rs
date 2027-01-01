//! `reduce_check/while1stmt.py`

use crate::error::{Error, Result};

use super::super::py::{self, add, attr, eq, ge, off2int};
use super::super::PythonParser;
use super::{assert_failed, int, jump_op, opmap, token_opc, Ctx};

/// `while1stmt`
pub fn while1stmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let (first, n) = (c.first, c.n);
    let mut last = c.last;
    let cfl = if last == n || c.t(last - 1)?.is("COME_FROM_LOOP") { last - 1 } else { last };
    if !c.t(cfl)?.is("COME_FROM_LOOP") {
        return Err(assert_failed());
    }
    let mut loop_end = None;
    let mut k = cfl - 1;
    while k > first {
        loop_end = Some(k);
        if !c.t(k)?.is("POP_BLOCK") {
            break;
        }
        k -= 1;
    }
    let Some(mut loop_end) = loop_end else {
        return Err(Error::Value(
            "UnboundLocalError: cannot access local variable 'loop_end' where it is not associated with a value".into(),
        ));
    };
    let le_tok = c.t(loop_end)?;
    if !py::is_in(&le_tok, &["JUMP_LOOP", "RETURN_VALUE", "RAISE_VARARGS_1"]) && !le_tok.kind().starts_with("COME_FROM") {
        return Ok(true);
    }
    if 0 <= last && py::is_in(&c.t(last)?, &["COME_FROM_LOOP", "JUMP_LOOP"]) {
        last += 1;
    }
    if last == n {
        last -= 1;
    }
    let offset = off2int(&c.t(last)?, true)?;
    if !c.t(first)?.is("SETUP_LOOP") {
        return Err(assert_failed());
    }
    if c.t(loop_end)?.is("JUMP_LOOP") {
        loop_end += 1;
    }
    let loop_end_offset = off2int(&c.t(loop_end)?, false)?;
    for t in first + 1..loop_end {
        let token = c.t(t)?;
        let opc = token_opc(p, &token)?;
        if let Some(op) = opmap(opc, &token.kind()) {
            if jump_op(opc, op)? && ge(&attr(&token)?, &int(loop_end_offset))? {
                return Ok(true);
            }
        }
    }
    let a = attr(&c.t(first)?)?;
    Ok(!(eq(&a, &int(offset)) || eq(&a, &add(&int(offset), 2, "+")?)))
}
