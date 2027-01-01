//! `reduce_check/whileTruestmt38.py`

use crate::error::Result;

use super::super::py::{self, attr, child, eq, first_child_off2int, gt, last_child, lt, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// `whileTruestmt38_check`
pub fn while_true_stmt38_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut last = c.last;
    if !c.t(last)?.kind().starts_with("COME_FROM") && c.t(last - 1)?.kind().starts_with("COME_FROM") {
        last -= 1;
    }
    while c.t(last)?.kind().starts_with("COME_FROM") {
        last -= 1;
    }
    let jump_loop = if &*c.rhs_at(-1)? == "\\e__come_froms" { c.tree(-2)? } else { c.t(last)? };
    if jump_loop.is("JUMP_LOOP") {
        let jump_target = attr(&jump_loop)?;
        if lt(&jump_target, &int(off2int(&c.t(c.first)?, false)?))? {
            return Ok(true);
        }
        let c_stmts = c.tree(1)?;
        if c_stmts.is("c_stmts") {
            let c_stmts_offset = first_child_off2int(&c_stmts, true)?;
            let mut first_stmt = child(&c_stmts, 0)?;
            while py::is_in(&first_stmt, &["_stmts", "stmts"]) {
                first_stmt = child(&first_stmt, 0)?;
            }
            if first_stmt.is("ifstmt") {
                let testexpr = child(&first_stmt, 0)?;
                if testexpr.is("testexpr") {
                    let pop_jump_if = last_child(&testexpr)?;
                    if pop_jump_if.kind().starts_with("POP_JUMP_IF")
                        && gt(&attr(&pop_jump_if)?, &int(off2int(&c.t(last)?, true)?))?
                    {
                        return Ok(true);
                    }
                }
            }
            return Ok(!eq(&int(c_stmts_offset), &jump_target));
        }
    }
    Ok(false)
}
