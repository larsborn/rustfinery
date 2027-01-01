//! `reduce_check/c_tryelsestmt.py`

use crate::error::Result;

use super::super::py::{self, attr, child, first_child_off2int};
use super::super::PythonParser;
use super::{assert_failed, inst, int, o2ii, Ctx};

/// `c_tryelsestmt`
pub fn c_tryelsestmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut except_handler = c.tree(3)?;
    if except_handler.is("except_handler_else") {
        except_handler = child(&except_handler, 0)?;
    }
    let come_from = child(&except_handler, -1)?;
    if come_from.is("COME_FROM") {
        // first_come_from = except_handler[-1]
    } else if come_from.is("END_FINALLY") {
        // first_come_from = None
    } else if come_from.is("except_return") {
        return Ok(false);
    } else {
        if !py::is_in(&come_from, &["come_froms", "opt_come_from_except"]) {
            return Err(assert_failed());
        }
        let first_come_from = child(&come_from, 0)?;
        if !first_come_from.is_token() {
            return Ok(false);
        }
    }
    let mut leading_jump = Some(child(&except_handler, 0)?);
    if let Some(l) = &leading_jump {
        if l.is_tree() {
            leading_jump = l.first_child();
        }
    }
    let except_stmt = child(&except_handler, 2)?;
    if py::is_in(&except_stmt, &["c_except_stmts", "except_stmts"]) {
        let first_except = child(&except_stmt, 0)?;
        let first_except_offset = first_child_off2int(&first_except, false)?;
        let mut i = o2ii(p, first_except_offset)?;
        let else_offset = match &leading_jump {
            Some(l) => attr(l)?,
            None => {
                return Err(crate::error::Error::Value(
                    "AttributeError: 'NoneType' object has no attribute 'attr'".into(),
                ))
            }
        };
        let mut ins = inst(p, i)?;
        while py::lt(&int(ins.offset), &else_offset)? {
            if py::is_jump(&ins) && py::eq(&ins.argval, &else_offset) {
                return Ok(true);
            }
            i += 1;
            ins = inst(p, i)?;
        }
    }
    Ok(false)
}
