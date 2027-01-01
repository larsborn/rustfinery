//! `pecdb`: clears the dynamic base flag of a PE file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::executable::pefile::Pe;
use crate::unit::{Out, Unit};

/// Clear the ASLR flag and set integrity in a PE header to fix the image base.
#[derive(Default)]
pub struct PeCdb;

impl Unit for PeCdb {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut pe = Pe::parse(data.data.to_vec())?;
        let mut dc = pe.opt("DllCharacteristics");
        dc &= !0x40;
        // PYTHON_BUGS (bugs/executable.md): the reference computes `dc & +0x80`, which
        // clears every flag except FORCE_INTEGRITY instead of setting it.
        dc &= 0x80;
        pe.set_opt("DllCharacteristics", dc);
        out.emit(pe.write()?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::is_likely_pe(data).then_some(true)
    }
}
