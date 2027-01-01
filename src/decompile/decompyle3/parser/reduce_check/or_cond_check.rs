//! `reduce_check/or_cond_check.py`

use crate::error::Result;

use super::super::py::{attr, gt, lt, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// `or_cond_check_invalid`
pub fn or_cond_check_invalid(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    if c.rule_is("or_cond", &["or_parts", "expr_pjif", "come_froms"]) {
        let t = c.t(c.last - 1)?;
        if t.is("COME_FROM") {
            return lt(&attr(&t)?, &int(off2int(&c.t(c.first)?, true)?));
        }
    }
    let last_offset = off2int(&c.t(c.last)?, true)?;
    for i in c.first..c.last {
        let t = c.t(i)?;
        if t.kind().starts_with("POP_JUMP_IF") && gt(&attr(&t)?, &int(last_offset))? {
            return Ok(true);
        }
    }
    Ok(false)
}
