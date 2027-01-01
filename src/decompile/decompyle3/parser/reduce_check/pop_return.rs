//! `reduce_check/pop_return.py`

use crate::error::Result;

use super::super::py::linestart;
use super::super::PythonParser;
use super::Ctx;

/// `pop_return_check`: `tokens[first + 1].linestart`, taken as a truth value.
pub fn pop_return_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    Ok(linestart(&c.t(c.first + 1)?)?.is_some_and(|l| l != 0))
}
