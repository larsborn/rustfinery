//! `reduce_check/for38_check.py`

use crate::error::Result;
use crate::pylib::obj::Obj;

use super::super::py::{self, add, gt, lt, off2int, sub};
use super::super::PythonParser;
use super::{inst, int, o2i, o2ii, Ctx};

/// `for38_invalid`
pub fn for38_invalid(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let first_offset = off2int(&c.t(c.first)?, false)?;
    let mut last_offset = off2int(&c.t(c.last)?, false)?;
    if last_offset == -1 {
        last_offset = off2int(&c.t(c.last - 1)?, false)?;
    }
    let start = o2ii(p, first_offset)?;
    let end = o2ii(p, last_offset)?;
    let mut for_body_end_offset: Option<Obj> = None;
    for i in start..end {
        let ins = inst(p, i)?;
        let set = for_body_end_offset.as_ref().is_some_and(|o| o.truthy());
        if !set && ins.opname == "FOR_ITER" {
            let fbe = if &*c.rhs_at(-1)? == "JUMP_LOOP" { ins.argval.clone() } else { sub(&ins.argval, &int(2))? };
            if inst(p, end)?.has_extended_arg {
                last_offset += 2;
            }
            let too_small = lt(&int(last_offset), &fbe)?;
            for_body_end_offset = Some(fbe);
            if too_small {
                return Ok(true);
            }
            continue;
        }
        if let Some(fbe) = for_body_end_offset.as_ref().filter(|o| o.truthy()) {
            if py::is_jump(&ins) && gt(&ins.argval, &add(fbe, 2, "+")?)? {
                let next = inst(p, o2i(p, &add(fbe, 2, "+")?)?)?;
                return Ok(!py::is_jump(&next));
            }
        }
    }
    Ok(false)
}
