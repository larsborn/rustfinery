//! `reduce_check/list_if_not.py`

use crate::error::Result;

use super::super::py::{attr, child, lt, off2int};
use super::super::PythonParser;
use super::{assert_failed, int, Ctx};

/// `list_if_not`
pub fn list_if_not(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    if !c.rhs_slice_is(0, Some(-1), &["expr", "list_if_not_end", "list_iter"]) {
        return Err(assert_failed());
    }
    let pop_jump_if = child(&child(&c.tree(1)?, 0)?, 0)?;
    if !pop_jump_if.kind().starts_with("POP_JUMP_IF_TRUE") {
        return Err(assert_failed());
    }
    let a = attr(&pop_jump_if)?;
    if lt(&int(off2int(&c.t(c.first)?, false)?), &a)? && lt(&a, &int(off2int(&c.t(c.last)?, true)?))? {
        let list_iter = c.tree(2)?;
        if !list_iter.is("list_iter") {
            return Err(assert_failed());
        }
        return Ok(!child(&list_iter, 0)?.is("list_if"));
    }
    Ok(false)
}
