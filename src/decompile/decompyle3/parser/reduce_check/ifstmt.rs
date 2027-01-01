//! `reduce_check/ifstmt.py`

use crate::decompile::tree::Node;
use crate::error::Result;

use super::super::py::{self, attr, child, eq, gt, le, len, lt, off2int, sub};
use super::super::PythonParser;
use super::{assert_failed, inst, int, nofollow, o2ii, opc, Ctx};

/// `bool(node)`: a token is always true, a tree when it has children.
fn node_truthy(n: &Node) -> bool {
    n.is_token() || !n.is_empty()
}

/// `ifstmt`
pub fn ifstmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let (first, n, lhs) = (c.first, c.n, c.lhs);
    let mut last = c.last;
    if c.rule_is("ifstmt", &["bool_op", "stmts", "\\e__come_froms"]) {
        return Ok(false);
    }
    let mut ltm1_index = last - 1;
    while c.t(ltm1_index)?.is("COME_FROM") {
        ltm1_index -= 1;
    }
    let ltm1 = c.t(ltm1_index)?;
    let first_offset = off2int(&c.t(first)?, false)?;
    if !c.tree_truthy() {
        return Ok(false);
    }
    let ifstmts_jump = c.tree(1)?;
    if ifstmts_jump.kind().starts_with("ifstmts_jump") {
        let come_from = child(&ifstmts_jump, 0)?;
        if come_from.is("COME_FROM") && lt(&attr(&come_from)?, &int(first_offset))? {
            return Ok(true);
        }
    }
    let testexpr = c.tree(0)?;
    let mut test = child(&testexpr, 0)?;

    if lhs == "ifstmtc" && test.is("testtruec") && ifstmts_jump.is("ifstmts_jumpc") && len(&test)? > 1 {
        return Ok(!child(&test, 1)?.is("POP_JUMP_IF_FALSE_LOOP"));
    }
    if lhs == "if_not_stmtc" && ifstmts_jump.is("ifstmts_jumpc") {
        if test.is("testexpr") {
            test = child(&test, 0)?;
        }
        if py::is_in(&test, &["testfalsec", "testfalse"]) {
            return Ok(true);
        }
        if py::is_in(&test, &["testtruec", "testtrue"]) && ifstmts_jump.is("ifstmts_jumpc") {
            if child(&test, 0)?.is("expr_pjit") {
                test = child(&test, 0)?;
            }
            if len(&test)? > 1 {
                return Ok(child(&test, 1)?.is("POP_JUMP_IF_FALSE_LOOP"));
            }
        }
    }

    if py::is_in(&test, &["testexpr", "testexprc"]) {
        test = child(&test, 0)?;
    }
    let mut pop_jump_if: Option<Node> = None;
    if py::is_in(&test, &["testtrue", "testtruec", "testfalse"]) {
        if len(&test)? == 1 && child(&test, 0)?.kind().starts_with("expr_pji") {
            pop_jump_if = Some(child(&child(&test, 0)?, 1)?);
        } else if len(&test)? > 1 && child(&test, 1)?.kind().starts_with("POP_JUMP_IF_") {
            pop_jump_if = Some(child(&test, 1)?);
        }
        if let Some(pji) = pop_jump_if.clone().filter(node_truthy) {
            let jump_target = attr(&pji)?;
            if last == n {
                last -= 1;
            }
            let mut endif_offset = off2int(&ltm1, true)?;
            if endif_offset == -1 {
                endif_offset = off2int(&c.t(last - 2)?, true)?;
            }
            if le(&int(first_offset), &jump_target)? && lt(&jump_target, &int(endif_offset))? {
                if c.rhs_is(&["testexpr", "stmts", "come_froms"]) {
                    let come_froms = c.tree(2)?;
                    if come_froms.is_tree() {
                        // `jump_target != come_froms.first_child()`: an integer is never equal
                        // to a token or `None`
                        return Ok(true);
                    }
                    if !come_froms.kind().starts_with("COME_FROM") {
                        return Err(assert_failed());
                    }
                    let come_from_offset = off2int(&come_froms, true)?;
                    return Ok(!eq(&jump_target, &int(come_from_offset)));
                } else if &*c.rhs_at(-1)? == "\\e__come_froms" {
                    return Ok(true);
                }
            }
            let mut endif_inst_index = o2ii(p, off2int(&ltm1, false)?)?;
            if ltm1.kind().starts_with("RAISE_VARARGS") {
                endif_inst_index += 2;
            }
            if endif_inst_index + 1 == p.insts.len() as i64 {
                return Ok(false);
            }
            let endif_next_inst = inst(p, endif_inst_index + 1)?;
            if gt(&jump_target, &int(endif_next_inst.offset))? {
                if eq(&jump_target, &attr(&c.t(last - 1)?)?) {
                    return Ok(false);
                }
                if last < n && c.t(last)?.kind().starts_with("JUMP") {
                    if first > 0 {
                        let f1 = c.t(first - 1)?;
                        if f1.kind().starts_with("POP_JUMP_IF_") && eq(&attr(&f1)?, &jump_target) {
                            return Ok(true);
                        }
                    }
                    return Ok(false);
                }
                return Ok(true);
            } else if lt(&jump_target, &int(first_offset))? {
                if !test.is("testtruec") {
                    return Err(assert_failed());
                }
                if ltm1.is("COME_FROM") {
                    let before_come_from = inst(p, o2ii(p, endif_offset)? - 1)?;
                    let no_follow = nofollow(opc(p)?, before_come_from.opcode)?;
                    return Ok(!(py::is_jump(&before_come_from) || no_follow));
                }
            } else if pji.is("POP_JUMP_IF_TRUE") {
                let d = sub(&attr(&pji)?, &int(endif_offset))?;
                return Ok(!(eq(&d, &int(0)) || eq(&d, &int(2))));
            }
        }
    }

    if let Some(pji) = &pop_jump_if {
        if ltm1.is("COME_FROM") && eq(&attr(&ltm1)?, &int(off2int(pji, true)?)) {
            return Ok(false);
        }
    }

    let last_offset = off2int(&c.t(last)?, true)?;
    for i in first..last {
        let t = c.t(i)?;
        if t.kind().starts_with("POP_JUMP_IF_") {
            let pjif_target = attr(&t)?;
            if gt(&pjif_target, &int(last_offset))? {
                let tl = c.t(last)?;
                if tl.is("JUMP_FORWARD") {
                    return Ok(!eq(&attr(&tl)?, &pjif_target));
                }
                return Ok(true);
            }
        }
    }
    if ltm1.is("COME_FROM") {
        return lt(&attr(&ltm1)?, &int(first_offset));
    } else if c.t(last)?.is("COME_FROM") {
        return lt(&attr(&c.t(last)?)?, &int(first_offset));
    }
    Ok(false)
}
