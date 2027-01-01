//! `reduce_check/and_cond_check.py`

use crate::error::Result;

use super::super::py::{attr, child, eq};
use super::super::PythonParser;
use super::Ctx;

/// `and_cond_check`
pub fn and_cond_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let r0 = c.rhs_at(0)?;
    if (&*r0 == "and_parts" || &*r0 == "testfalse") && &*c.rhs_at(1)? == "expr_pjif" {
        let and_parts = c.tree(0)?;
        let last_expr_pjif = c.tree(1)?;
        let test_jump_target = attr(&child(&last_expr_pjif, -1)?)?;
        let mut expr_pjif = child(&and_parts, 0)?;
        while expr_pjif.is("and_parts") {
            expr_pjif = child(&expr_pjif, 0)?;
            if expr_pjif.is("expr_pjif") && !eq(&test_jump_target, &attr(&child(&expr_pjif, -1)?)?) {
                return Ok(true);
            }
        }
        if expr_pjif.is("expr_pjif") {
            return Ok(!eq(&test_jump_target, &attr(&child(&expr_pjif, -1)?)?));
        }
    }
    Ok(false)
}
