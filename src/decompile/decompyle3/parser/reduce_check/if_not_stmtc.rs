//! `reduce_check/if_not_stmtc.py`

use crate::error::Result;

use super::super::py::{attr, last_child, le, off2int};
use super::super::PythonParser;
use super::{assert_failed, int, Ctx};

/// `if_not_stmtc_invalid`
pub fn if_not_stmtc_invalid(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    if c.tree_len()? < 2 {
        return Err(assert_failed());
    }
    let testexprc = c.tree(0)?;
    let ifstmts_jumpc = c.tree(1)?;
    if !testexprc.is("testexprc") || !ifstmts_jumpc.is("ifstmts_jumpc") {
        return Ok(false);
    }
    let last_offset = off2int(&c.t(c.last)?, true)?;
    let then_jump = last_child(&testexprc)?;
    if !then_jump.kind().starts_with("POP_JUMP_IF_") {
        return Ok(false);
    }
    let then_jump_offset = attr(&then_jump)?;
    le(&then_jump_offset, &int(last_offset))
}
