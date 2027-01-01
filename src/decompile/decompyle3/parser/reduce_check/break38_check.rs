//! `reduce_check/break38_check.py`

use crate::error::{Error, Result};

use super::super::py::{self, attr};
use super::super::PythonParser;
use super::{inst, int, o2i, Ctx};

/// `break_invalid`
pub fn break_invalid(p: &PythonParser, c: &Ctx) -> Result<bool> {
    if !c.rhs_is(&["POP_EXCEPT", "JUMP_FORWARD"]) {
        return Ok(false);
    }
    if c.last + 1 < c.n && c.t(c.last + 1)?.is("JUMP_LOOP") {
        return Ok(false);
    }
    let index = o2i(p, &attr(&c.t(c.first + 1)?)?)?;
    let prev = inst(p, index - 1)?;
    let is_jump_loop = py::is_jump(&prev) && {
        let arg = match prev.arg {
            Some(a) => int(a),
            None => return Err(Error::Type("'<' not supported between instances of 'NoneType' and 'int'".into())),
        };
        py::lt(&arg, &int(prev.offset))?
    };
    Ok(!is_jump_loop)
}
