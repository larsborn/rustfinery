//! `reduce_check/and_not_check.py`

use crate::error::Result;

use super::super::py::{attr, child, eq, le, lt, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// `and_not_check`
pub fn and_not_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let t0 = c.tree(0)?;
    let jmp = if t0.is("expr_pjif") { child(&t0, 1)? } else { c.tree(1)? };
    if jmp.kind().starts_with("POP_JUMP_IF_") {
        if c.last == c.n {
            return Ok(true);
        }
        let jump_target = attr(&jmp)?;
        if le(&int(off2int(&c.t(c.first)?, true)?), &jump_target)?
            && lt(&jump_target, &int(off2int(&c.t(c.last)?, true)?))?
        {
            return Ok(true);
        }
        if c.rule_is("and_not", &["expr_pjif", "expr_pjit"]) {
            let jmp2_target = attr(&child(&c.tree(1)?, 1)?)?;
            return Ok(!eq(&jump_target, &jmp2_target));
        }
        return Ok(!eq(&jump_target, &int(off2int(&c.t(c.last)?, true)?)));
    }
    Ok(false)
}
