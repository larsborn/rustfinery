//! `reduce_check/or_check.py`

use crate::error::Result;
use crate::pylib::obj::Obj;

use super::super::py::{self, add, attr, child, eq, le, lt, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// `NOT_POP_FOLLOW_OPS`
const NOT_POP_FOLLOW_OPS: &[&str] =
    &["LOAD_ASSERT", "RAISE_VARARGS_1", "STORE_FAST", "STORE_DEREF", "STORE_GLOBAL", "STORE_ATTR", "STORE_NAME"];

/// `or_check37_invalid`
pub fn or_check37_invalid(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let (first, last) = (c.first, c.last);
    let mut expr_pjit = c.tree(0)?;
    if py::is_in(&expr_pjit, &["expr_pjit", "or_parts"]) {
        if expr_pjit.is("or_parts") {
            expr_pjit = child(&expr_pjit, 0)?;
        }
        if !expr_pjit.is("expr_pjit") {
            return Ok(false);
        }
        if py::is_in(&c.t(last)?, NOT_POP_FOLLOW_OPS) || py::is_in(&c.t(last - 1)?, NOT_POP_FOLLOW_OPS) {
            return Ok(true);
        }
        let load_global = c.t(last - 1)?;
        if load_global.is("LOAD_GLOBAL") && eq(&attr(&load_global)?, &Obj::str("AssertionError")) {
            return Ok(true);
        }
        let first_offset = off2int(&c.t(first)?, true)?;
        let jump_if_true_target = attr(&child(&expr_pjit, 1)?)?;
        if lt(&jump_if_true_target, &int(first_offset))? {
            return Ok(false);
        }
        let jump_if_false = c.t(last)?;
        if jump_if_false.kind().starts_with("POP_JUMP_IF_FALSE") {
            let jump_if_false_offset = off2int(&jump_if_false, true)?;
            if jump_if_false.is("POP_JUMP_IF_FALSE_LOOP") {
                c.t(last + 1)?;
            }
            let in_range = le(&int(jump_if_false_offset), &jump_if_true_target)?
                && le(&jump_if_true_target, &add(&int(jump_if_false_offset), 2, "+")?)?;
            let before = in_range || lt(&jump_if_true_target, &int(off2int(&c.t(first)?, true)?))?;
            return Ok(!before);
        }
    }
    Ok(false)
}
