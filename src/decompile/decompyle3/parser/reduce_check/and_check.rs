//! `reduce_check/and_check.py`

use crate::error::Result;
use crate::pylib::obj::Obj;

use super::super::py::{self, add, attr, child, eq, gt, le, lt, off2int};
use super::super::PythonParser;
use super::{int, Ctx};

/// `and_invalid`
pub fn and_invalid(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let (first, last, n) = (c.first, c.last, c.n);
    let ltm1 = c.t(last - 1)?;
    if ltm1.is("LOAD_ASSERT") || (ltm1.is("LOAD_GLOBAL") && eq(&attr(&ltm1)?, &Obj::str("AssertionError"))) {
        return Ok(true);
    }
    let mut expr_pjif = c.tree(0)?;
    let jump;
    if expr_pjif.is("expr_pjif") {
        jump = child(&expr_pjif, 1)?;
    } else if expr_pjif.is("expr_jifop_cfs") {
        let expr_jifop_cfs = expr_pjif.clone();
        let mut j = child(&expr_jifop_cfs, 1)?;
        if child(&child(&expr_jifop_cfs, 0)?, 0)?.is("or") {
            return Ok(true);
        }
        if first > 0 {
            let ftm1 = c.t(first - 1)?;
            if ftm1.is("JUMP_IF_TRUE_OR_POP") && eq(&attr(&ftm1)?, &attr(&j)?) {
                return Ok(true);
            }
        } else {
            j = c.tree(1)?;
        }
        jump = j;
    } else if c.rhs_is(&["and_parts", "expr"]) && child(&expr_pjif, 0)?.is("expr_pjif") {
        expr_pjif = child(&expr_pjif, 0)?;
        jump = child(&expr_pjif, 1)?;
    } else {
        jump = c.tree(1)?;
    }

    if jump.kind().starts_with("POP_JUMP_IF_") {
        if last == n {
            return Ok(true);
        }
        let jump_target = attr(&jump)?;
        let jump_offset = py::offset(&jump)?;
        if le(&int(off2int(&c.t(first)?, true)?), &jump_target)? && lt(&jump_target, &int(off2int(&c.t(last)?, true)?))? {
            return Ok(true);
        }
        if c.rule_is("and", &["expr_pjif", "expr_pjif"]) {
            let jump2_target = attr(&child(&c.tree(1)?, 1)?)?;
            return Ok(!eq(&jump_target, &jump2_target));
        } else if c.rule_is("and", &["expr_pjif", "expr", "POP_JUMP_IF_TRUE"]) {
            let jump2_target = attr(&c.tree(2)?)?;
            return Ok(eq(&jump_target, &jump2_target));
        } else if c.rule_is("and", &["expr_pjif", "expr"]) {
            let tl = c.t(last)?;
            if tl.is("POP_JUMP_IF_FALSE") {
                return Ok(!eq(&jump_target, &attr(&tl)?));
            } else if py::is_in(&tl, &["POP_JUMP_IF_TRUE", "JUMP_IF_TRUE_OR_POP"]) {
                if last + 1 < n && c.t(last + 1)?.is("COME_FROM") {
                    return Ok(!eq(&jump_target, &int(off2int(&c.t(last + 1)?, true)?)));
                }
                return Ok(!eq(&add(&jump_target, 2, "+")?, &attr(&tl)?));
            }
        } else if c.rule_is("and", &["expr_pjif", "expr", "COME_FROM"]) {
            return Ok(!eq(&attr(&c.tree(-1)?)?, &jump_offset));
        } else if c.rule_is("and", &["and_parts", "expr"]) {
            let tl = c.t(last)?;
            if gt(&jump_target, &int(off2int(&tl, true)?))?
                && tl.kind().starts_with("JUMP_IF_")
                && lt(&jump_target, &attr(&tl)?)?
            {
                return Ok(false);
            }
        }
        return Ok(!eq(&jump_target, &int(off2int(&c.t(last)?, true)?)));
    }
    Ok(false)
}
