//! `reduce_check/if_and_stmt.py`

use crate::error::Result;

use super::super::py::{attr, child, eq, lt, off2int};
use super::super::PythonParser;
use super::if_and_elsestmt::jumps_in_range;
use super::{int, Ctx};

/// `if_and_stmt`
pub fn if_and_stmt(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    if let Some(v) = jumps_in_range(c)? {
        return Ok(v);
    }
    if !c.tree_truthy() {
        return Ok(false);
    }
    if c.rhs_slice_is(0, Some(-1), &["expr_pjif", "expr", "COME_FROM", "stmts"]) {
        let a = attr(&c.tree(2)?)?;
        let b = off2int(&child(&c.tree(0)?, 1)?, false)?;
        return Ok(!eq(&a, &int(b)));
    }
    let end_if_jump = c.tree(1)?;
    let end_if_offset = attr(&end_if_jump)?;
    lt(&end_if_offset, &int(off2int(&c.t(c.last)?, false)?))
}
