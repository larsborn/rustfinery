//! `reduce_check/while1elsestmt.py`

use crate::error::Result;

use super::super::py::{self, attr, gt, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// `while1elsestmt`
pub fn while1elsestmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut last = c.last;
    if last == c.n {
        last -= 1;
    }
    if c.t(last)?.is("COME_FROM_LOOP") {
        last -= 1;
    } else if c.t(last - 1)?.is("COME_FROM_LOOP") {
        last -= 2;
    }
    if py::is_in(&c.t(last)?, &["JUMP_LOOP", "CONTINUE"]) {
        return Ok(true);
    }
    last += 1;
    if p.version >= (3, 8) {
        return Ok(false);
    }
    gt(&attr(&c.t(c.first)?)?, &int(off2int(&c.t(last)?, true)?))
}
