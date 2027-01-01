//! `reduce_check/if_and_elsestmt.py`

use crate::error::Result;

use super::super::py::{attr, child, eq, gt, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// The loop that `if_and_elsestmt` and `if_and_stmt` share: jumps must not go beyond the end
/// of the statement. `Some(result)` returns from the check.
pub fn jumps_in_range(c: &Ctx) -> Result<Option<bool>> {
    let last_offset = off2int(&c.t(c.last)?, true)?;
    for i in c.first..c.last {
        let t = c.t(i)?;
        if t.kind().starts_with("POP_JUMP_IF_") {
            let pjif_target = attr(&t)?;
            if gt(&pjif_target, &int(last_offset))? {
                let tl = c.t(c.last)?;
                if tl.is("JUMP_FORWARD") {
                    return Ok(Some(!eq(&attr(&tl)?, &pjif_target)));
                }
                return Ok(Some(true));
            } else if c.lhs == "ifstmtc" && gt(&int(off2int(&c.t(c.first)?, true)?), &pjif_target)? {
                return Ok(Some(false));
            }
        }
    }
    Ok(None)
}

/// `if_and_elsestmt`
pub fn if_and_elsestmt(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    if let Some(v) = jumps_in_range(c)? {
        return Ok(v);
    }
    if !c.tree_truthy() {
        return Ok(false);
    }
    if c.rhs_slice_is(0, Some(2), &["expr_pjif", "expr_pjif"]) {
        let a = attr(&child(&c.tree(0)?, 1)?)?;
        let b = attr(&child(&c.tree(1)?, 1)?)?;
        return Ok(!eq(&a, &b));
    }
    Ok(false)
}
