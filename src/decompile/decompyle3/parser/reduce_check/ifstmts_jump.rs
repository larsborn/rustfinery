//! `reduce_check/ifstmts_jump.py`

use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::super::py::{self, attr, child, gt, lt, off2int};
use super::super::PythonParser;
use super::{int, jump_op, opc, Ctx};

/// `ifstmts_jump_invalid`
pub fn ifstmts_jump_invalid(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let come_froms = c.tree(-1)?;
    let mut pop_jump_index = c.first - 1;
    while pop_jump_index > 0 && py::is_in(&c.t(pop_jump_index)?, &["POP_TOP", "JUMP_FORWARD", "COME_FROM"]) {
        pop_jump_index -= 1;
    }
    if pop_jump_index == 0 {
        return Ok(true);
    }
    let jump_token = c.t(pop_jump_index)?;
    let op = jump_token.tok().and_then(|t| t.op);
    let is_jump = match op {
        Some(op) => jump_op(opc(p)?, op)?,
        None => {
            opc(p)?;
            false
        }
    };
    if !is_jump {
        return Ok(false);
    }
    let jattr = attr(&jump_token)?;
    if gt(&jattr, &int(256))? {
        return Ok(false);
    }
    let pop_jump_offset = off2int(&jump_token, false)?;
    if come_froms.is_token() {
        if lt(&jattr, &int(pop_jump_offset))? && !c.tree(0)?.is("pass") {
            return Ok(false);
        }
        let cf = attr(&come_froms)?;
        return Ok(!matches!(cf, Obj::None) && gt(&int(pop_jump_offset), &cf)?);
    }
    if come_froms.is_empty() {
        return Ok(false);
    }
    let last = child(&come_froms, -1)?;
    if last.is_tree() {
        return Err(Error::Value("AttributeError: 'SyntaxTree' object has no attribute 'attr'".into()));
    }
    gt(&int(pop_jump_offset), &attr(&last)?)
}
