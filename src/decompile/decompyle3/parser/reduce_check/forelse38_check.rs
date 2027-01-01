//! `reduce_check/forelse38_check.py`

use crate::error::{Error, Result};

use super::super::py::{attr, eq, first_child_off2int, le, lt, off2int};
use super::super::PythonParser;
use super::{assert_failed, int, Ctx};

/// `forelse38_invalid`
pub fn forelse38_invalid(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut saw_break = false;
    let mut saw_break_to_last = false;
    let last_offset = off2int(&c.t(c.last)?, true)?;
    let mut else_start = None;
    let Some(tree) = c.ast else {
        return Err(Error::Type("'NoneType' object is not iterable".into()));
    };
    for node in tree {
        if node.kind().starts_with("else") {
            if node.is_token() {
                return Err(Error::Value("AttributeError: 'Token' object has no attribute 'first_child'".into()));
            }
            else_start = Some(first_child_off2int(node, true)?);
        }
    }
    let Some(else_start) = else_start else {
        return Err(assert_failed());
    };
    for i in c.first..c.last {
        let t = c.t(i)?;
        if off2int(&t, true)? >= else_start {
            break;
        }
        if t.is("BREAK_LOOP") {
            let a = attr(&t)?;
            if le(&int(else_start), &a)? && lt(&a, &int(last_offset))? {
                return Ok(true);
            }
            saw_break = true;
            saw_break_to_last = eq(&a, &int(last_offset));
        }
        if t.is("JUMP_FORWARD") && !eq(&attr(&t)?, &int(else_start)) {
            return Ok(true);
        }
    }
    if saw_break {
        return Ok(!saw_break_to_last);
    }
    Ok(true)
}
