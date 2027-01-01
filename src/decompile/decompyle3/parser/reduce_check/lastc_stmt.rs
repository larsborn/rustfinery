//! `reduce_check/lastc_stmt.py`

use crate::error::Result;

use super::super::py;
use super::super::PythonParser;
use super::Ctx;

/// `lastc_stmt`
pub fn lastc_stmt(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut last = c.last;
    if c.t(last)?.is("COME_FROM") {
        last -= 1;
    }
    Ok(!py::is_in(
        &c.t(last)?,
        &["BREAK_LOOP", "COME_FROM_LOOP", "CONTINUE", "JUMP_LOOP", "POP_BLOCK", "RETURN_VALUE"],
    ))
}
