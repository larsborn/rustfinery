//! `reduce_check/whilestmt.py`

use crate::error::Result;

use super::super::py;
use super::super::PythonParser;
use super::Ctx;

/// `whilestmt`
pub fn whilestmt(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    Ok(c.t(c.last - 1)?.is("POP_BLOCK") && !py::is_in(&c.t(c.last)?, &["JUMP_FORWARD", "COME_FROM_LOOP", "COME_FROM"]))
}
