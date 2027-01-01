//! `reduce_check/ifelsestmt.py`

use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::super::py::{self, attr, child, eq, first_child, first_child_off2int, gt, last_child, len, lt, off2int};
use super::super::PythonParser;
use super::{inst, int, nofollow, o2ii, opc, Ctx};

/// `int(o)`
fn py_int(o: &Obj) -> Result<Obj> {
    match o {
        Obj::Bool(_) | Obj::Int(_) | Obj::Long(_) => Ok(Obj::Int(py::index_int(o).unwrap())),
        Obj::Float(f) if f.is_finite() => Ok(Obj::int(f.trunc() as i64)),
        Obj::Str(s) => s
            .trim()
            .replace('_', "")
            .parse::<num_bigint::BigInt>()
            .map(Obj::Int)
            .map_err(|_| Error::Value(format!("invalid literal for int() with base 10: {}", py::s(o)))),
        other => Err(Error::Type(format!(
            "int() argument must be a string, a bytes-like object or a real number, not '{}'",
            other.type_name()
        ))),
    }
}

/// `ifelsestmt`
pub fn ifelsestmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let (first, n) = (c.first, c.n);
    let mut last = c.last;
    if last + 1 < n && c.t(last + 1)?.is("COME_FROM_LOOP") {
        return Ok(true);
    }
    let first_offset = off2int(&c.t(first)?, true)?;
    let mut last_offset = off2int(&c.t(last)?, false)?;

    let mut jf_cfs = None;
    if &*c.rhs_at(2)? == "jf_cfs" {
        let j = c.tree(2)?;
        let jump = child(&j, 0)?;
        if jump.is("JUMP_FORWARD") && gt(&attr(&jump)?, &int(last_offset))? {
            let tl = c.t(last)?;
            if !(tl.is("JUMP_FORWARD") && eq(&attr(&tl)?, &attr(&jump)?)) {
                return Ok(true);
            }
        }
        jf_cfs = Some(j);
    }

    if c.rhs_slice_is(2, Some(4), &["jf_cfs", "\\e_else_suite_opt"]) {
        let j = jf_cfs.clone().expect("set above");
        let come_froms = child(&j, 1)?;
        let come_from_target = if come_froms.is_token() {
            attr(&come_froms)?
        } else {
            if come_froms.is_empty() {
                return Ok(!eq(&int(off2int(&c.t(last)?, true)?), &attr(&child(&j, 0)?)?));
            }
            attr(&child(&come_froms, -1)?)?
        };
        if lt(&come_from_target, &int(first_offset))? {
            return Ok(true);
        }
    }

    if c.tree_len()? == 5 {
        let mut end_come_froms = c.tree(-1)?;
        if end_come_froms.is("opt_come_from_except") && len(&end_come_froms)? > 0 {
            end_come_froms = child(&end_come_froms, 0)?;
        }
        while !end_come_froms.is_token() && !end_come_froms.is_empty() {
            end_come_froms = child(&end_come_froms, -1)?;
        }
        if end_come_froms.is_token() && gt(&int(first_offset), &attr(&end_come_froms)?)? {
            return Ok(true);
        }
    }

    let testexpr = c.tree(0)?;
    let mut if_condition = child(&testexpr, 0)?;
    if !py::is_in(&if_condition, &["testtrue", "testfalse", "and_cond"]) {
        return Ok(false);
    }
    let then_end = c.tree(2)?;
    let mut else_suite = c.tree(3)?;
    if else_suite.is("else_suite_opt") && len(&else_suite)? > 0 {
        else_suite = child(&else_suite, 0)?;
    }
    if !py::is_in(&else_suite, &["else_suite", "else_suitec"]) {
        return Ok(false);
    }
    let then_end_come_from = if then_end.is_token() { then_end.clone() } else { last_child(&then_end)? };
    if then_end_come_from.is("COME_FROM") && lt(&attr(&then_end_come_from)?, &int(first_offset))? {
        return Ok(true);
    }
    let else_start_offset = first_child_off2int(&else_suite, false)?;
    let then_start = first_child(&c.tree(1)?)?;
    if then_start.is_none() {
        return Ok(false);
    }
    let then_start_offset = first_child_off2int(&c.tree(1)?, false)?;
    let mut i = o2ii(p, then_start_offset)?;
    let mut ins = inst(p, i)?;
    while ins.offset < else_start_offset {
        if py::is_jump(&ins) && eq(&ins.argval, &int(else_start_offset)) {
            return Ok(true);
        }
        i += 1;
        ins = inst(p, i)?;
    }
    if last_offset == -1 {
        last_offset = off2int(&c.t(last - 1)?, false)?;
    }
    if else_suite.is("else_suitec") && py::is_in(&then_end, &["jb_elsec", "jb_cfs", "jump_forward_else"]) {
        let stmts = c.tree(1)?;
        let jb_else = then_end.clone();
        let mut come_from = child(&jb_else, -1)?;
        if py::is_in(&come_from, &["come_froms", "_come_froms"]) && len(&come_from)? > 0 {
            come_from = child(&come_from, -1)?;
        }
        if come_from.is("COME_FROM") && gt(&attr(&come_from)?, &int(first_child_off2int(&stmts, true)?))? {
            return Ok(true);
        }
    } else if else_suite.is("else_suite") && then_end.is("jf_cfs") {
        let jf = then_end.clone();
        if lt(&attr(&child(&jf, 0)?)?, &int(last_offset))? {
            return Ok(true);
        }
    }
    if if_condition.is("and_cond") && child(&if_condition, 1)?.is("expr_pjif") {
        if_condition = child(&if_condition, 1)?;
    }
    let if_condition_last = last_child(&if_condition)?;
    if !if_condition_last.kind().starts_with("POP_JUMP_IF_") {
        return Ok(false);
    }
    if last == n {
        last -= 1;
    }
    let jump_target = attr(&if_condition_last)?;
    let mut jump_else_end = c.tree(2)?;
    if jump_else_end.is("jf_cf_pop") {
        jump_else_end = child(&jump_else_end, 0)?;
    }
    if jump_else_end.is("JUMP_FORWARD") {
        let endif_target = py_int(&attr(&jump_else_end)?)?;
        if !eq(&endif_target, &int(last_offset)) {
            return Ok(true);
        }
    }
    if eq(&jump_target, &int(last_offset)) {
        return Ok(true);
    }
    if py::is_in(&jump_else_end, &["jf_cfs", "jump_forward_else"]) && child(&jump_else_end, 0)?.is("JUMP_FORWARD") {
        let jump_else_forward = child(&jump_else_end, 0)?;
        if lt(&attr(&jump_else_forward)?, &int(last_offset))? {
            return Ok(true);
        }
    }
    if py::is_in(&jump_else_end, &["jf_cfs", "come_froms"]) && child(&jump_else_end, -1)?.is("COME_FROM") {
        if !eq(&int(off2int(&child(&jump_else_end, -1)?, true)?), &jump_target) {
            return Ok(true);
        }
        if jump_else_end.is("jb_cfs") {
            let i = o2ii(p, last_offset)?;
            if !py::is_jump(&inst(p, i)?) {
                return Ok(true);
            }
        }
    }
    if py::is_in(&jump_else_end, &["jb_elsec", "jb_cfs"]) && !py::is_in(&c.t(last)?, &["COME_FROM", "JUMP_LOOP", "COME_FROM_LOOP"]) {
        return Ok(true);
    }
    if jump_else_end.is("come_froms") {
        jump_else_end = last_child(&jump_else_end)?;
    }
    if jump_else_end.is("COME_FROM") {
        let come_from_offset = off2int(&jump_else_end, false)?;
        let before_come_from = inst(p, o2ii(p, come_from_offset)? - 1)?;
        let no_follow = nofollow(opc(p)?, before_come_from.opcode)?;
        return Ok(!(py::is_jump(&before_come_from) || no_follow));
    }
    if gt(&int(first_offset), &jump_target)? {
        return Ok(true);
    }
    Ok(gt(&jump_target, &int(last_offset))? && !c.t(last)?.is("JUMP_FORWARD"))
}
