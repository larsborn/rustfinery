//! `reduce_check/not_or_check.py`

use crate::error::Result;

use super::super::py::{attr, child, eq, lt, off2int};
use super::super::PythonParser;
use super::{assert_failed, inst, int, o2i, Ctx};

/// `not_or_check`
pub fn not_or_check(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut expr_pjif = c.tree(0)?;
    let end_token = c.t(c.last - 1)?;
    let jump_offset = attr(&end_token)?;
    if end_token.kind().starts_with("POP_JUMP_IF_FALSE") {
        while expr_pjif.is("and_parts") {
            expr_pjif = child(&expr_pjif, 0)?;
        }
        if !expr_pjif.is("expr_pjif") {
            return Err(assert_failed());
        }
        if !eq(&attr(&child(&expr_pjif, -1)?)?, &jump_offset) {
            return Ok(true);
        }
        let first_offset = off2int(&c.t(c.first)?, true)?;
        if lt(&attr(&end_token)?, &int(first_offset))? {
            return Ok(true);
        }
        let jump_target_inst_index = o2i(p, &jump_offset)?;
        inst(p, jump_target_inst_index - 1)?;
        // sic: `if inst.is_jump:` tests the bound method, which is always true
        return Ok(true);
    }
    Ok(false)
}
