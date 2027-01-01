//! `reduce_check/iflaststmt.py`

use crate::error::Result;

use super::super::py::{self, attr, child, eq, first_child_off2int, gt, last_child, le, len, lt, off2int};
use super::super::PythonParser;
use super::{inst, int, nofollow, o2ii, opc, Ctx};

/// `iflaststmt`
pub fn iflaststmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let (first, n) = (c.first, c.n);
    let mut last = c.last;
    let mut testexpr = c.tree(0)?;

    if c.t(last)?.is("RETURN_LAST") {
        last -= 1;
    }
    let tl = c.t(last)?;
    if tl.is("COME_FROM") {
        let come_from_offset = attr(&tl)?;
        if le(&int(off2int(&c.t(first)?, true)?), &come_from_offset)?
            && le(&come_from_offset, &int(off2int(&tl, true)?))?
        {
            return Ok(true);
        }
    }

    if c.rhs_slice_is(0, Some(2), &["testexpr", "stmts"])
        || c.rhs_slice_is(0, Some(2), &["testexpr", "c_stmts"])
        || c.rhs_slice_is(0, Some(2), &["testexprc", "c_stmts"])
    {
        let ltm1 = c.t(last - 1)?;
        if ltm1.is("COME_FROM") {
            return Ok(true);
        }
        let then_end = p.off2inst(&ltm1)?;
        if !nofollow(opc(p)?, then_end.opcode)? && !c.t(last)?.is("JUMP_LOOP") {
            return Ok(true);
        }
        let stmt_offset = first_child_off2int(&c.tree(1)?, false)?;
        let inst_offset = o2ii(p, stmt_offset)?;
        let test_expr_offset = first_child_off2int(&c.tree(0)?, false)?;
        let test_inst_offset = o2ii(p, test_expr_offset)?;
        let last_offset = off2int(&c.t(last)?, false)?;
        for i in test_inst_offset..inst_offset {
            let ins = inst(p, i)?;
            if py::is_jump(&ins) && gt(&ins.argval, &int(last_offset))? {
                return Ok(true);
            }
        }
        let testexpr_last_inst = inst(p, inst_offset - 1)?;
        if py::is_jump(&testexpr_last_inst) {
            let target_offset = testexpr_last_inst.argval.clone();
            if !eq(&target_offset, &int(last_offset)) {
                if lt(&target_offset, &int(last_offset))? {
                    return Ok(!c.t(last - 2)?.is("CONTINUE"));
                }
                let mut i = inst_offset;
                let mut ins = inst(p, i)?;
                while lt(&int(ins.offset), &target_offset)? {
                    if py::is_jump(&ins) && eq(&ins.argval, &target_offset) {
                        return Ok(false);
                    }
                    i += 1;
                    ins = inst(p, i)?;
                }
                let last_index = o2ii(p, last_offset)?;
                let last_inst = inst(p, last_index)?;
                if py::is_jump(&last_inst) {
                    return Ok(eq(&target_offset, &int(last_offset)));
                }
                return Ok(true);
            }
        }
    }

    if child(&testexpr, 0)?.is("testexpr") {
        testexpr = child(&testexpr, 0)?;
    }
    let cond = child(&testexpr, 0)?;
    if py::is_in(&cond, &["testtrue", "testtruec", "testfalse", "testfalsec"]) {
        let if_condition = cond;
        let if_condition_len = len(&if_condition)?;
        let if_bool = child(&if_condition, 0)?;
        if if_condition_len == 1 && py::is_in(&if_bool, &["nand", "and"]) && c.rhs_is(&["testexpr", "stmts"]) {
            return Ok(true);
        } else if if_bool.is("not_or") {
            let then_end = child(&if_bool, -1)?;
            let then_end_come_from = if then_end.is_token() { then_end } else { last_child(&child(&if_bool, -2)?)? };
            if then_end_come_from.is("POP_JUMP_IF_FALSE")
                && eq(&attr(&then_end_come_from)?, &int(off2int(&c.t(last)?, true)?))
            {
                return Ok(true);
            }
        }
        if if_condition_len > 1 && child(&if_condition, 1)?.kind().starts_with("POP_JUMP_IF_") {
            if last == n {
                last -= 1;
            }
            let jump_target = attr(&child(&if_condition, 1)?)?;
            let first_offset = off2int(&c.t(first)?, true)?;
            if le(&int(first_offset), &jump_target)? && lt(&jump_target, &int(off2int(&c.t(last)?, true)?))? {
                return Ok(true);
            }
            if last + 1 < n {
                if c.t(last - 1)?.is("JUMP_LOOP") {
                    if gt(&jump_target, &int(first_offset))? {
                        return Ok(true);
                    }
                } else if c.t(last + 1)?.is("COME_FROM_LOOP") && !c.t(last)?.is("BREAK_LOOP") {
                    return Ok(true);
                }
            }
            if first > 0 && c.t(first - 1)?.is("POP_JUMP_IF_FALSE") {
                return Ok(eq(&attr(&c.t(first - 1)?)?, &jump_target));
            }
            if gt(&jump_target, &int(off2int(&c.t(last)?, true)?))? && eq(&jump_target, &attr(&c.t(last - 1)?)?) {
                return Ok(false);
            }
        }
    }
    Ok(false)
}
