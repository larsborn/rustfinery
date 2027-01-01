//! `reduce_check/whilestmt38.py`

use crate::error::Result;

use super::super::py::{attr, eq, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// `whilestmt38_check`
pub fn whilestmt38_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut last = c.last;
    if !c.t(last)?.is("COME_FROM") && c.t(last - 1)?.is("COME_FROM") {
        last -= 1;
    }
    if c.t(last - 1)?.kind().starts_with("RAISE_VARARGS") {
        return Ok(true);
    }
    while c.t(last)?.is("COME_FROM") {
        last -= 1;
    }
    let first_offset = int(off2int(&c.t(c.first)?, true)?);
    let tl = c.t(last)?;
    if tl.is("JUMP_LOOP") && (eq(&attr(&tl)?, &first_offset) || eq(&attr(&c.t(last - 1)?)?, &first_offset)) {
        return Ok(false);
    }
    Ok(true)
}
