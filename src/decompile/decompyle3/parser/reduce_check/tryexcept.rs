//! `reduce_check/tryexcept.py`

use crate::error::Result;

use super::super::py::{attr, child, gt, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// `tryexcept`
pub fn tryexcept(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let come_from_except = c.tree(-1)?;
    if c.rule_is("try_except", &["SETUP_EXCEPT", "suite_stmts_opt", "POP_BLOCK", "except_handler", "opt_come_from_except"])
        || c.rule_is(
            "c_try_except",
            &["SETUP_EXCEPT", "c_suite_stmts", "POP_BLOCK", "c_except_handler", "opt_come_from_except"],
        )
    {
        if child(&come_from_except, 0)?.is("COME_FROM") {
            return Ok(true);
        }
    } else if c.rule_is(
        "try_except",
        &["SETUP_EXCEPT", "suite_stmts_opt", "POP_BLOCK", "except_handler", "\\e_opt_come_from_except"],
    ) {
        let mut i = c.last;
        while i > c.first {
            if c.t(i)?.is("END_FINALLY") {
                let jump_before_finally = c.t(i - 1)?;
                if jump_before_finally.kind().starts_with("JUMP") {
                    if jump_before_finally.is("JUMP_FORWARD") {
                        return gt(&attr(&c.t(i - 1)?)?, &int(off2int(&c.t(c.last)?, true)?));
                    } else if jump_before_finally.is("JUMP_LOOP") {
                        let except_handler = c.tree(3)?;
                        if except_handler.is("except_handler") && child(&except_handler, 0)?.is("JUMP_FORWARD") {
                            return Ok(true);
                        }
                        return Ok(false);
                    }
                }
            }
            i -= 1;
        }
        return Ok(false);
    }
    Ok(false)
}
