//! `reduce_check/testtrue.py`

use crate::error::Result;

use super::super::PythonParser;
use super::Ctx;

/// `testtrue`: sic, `self.version != 3.7` compares the version tuple with a float, which is
/// always true, so the check never rejects anything.
pub fn testtrue(_p: &PythonParser, _c: &Ctx) -> Result<bool> {
    Ok(false)
}
