//! `ifps`: disassembles compiled Pascal script files (IFPS format), using the port of
//! `refinery.lib.inno.ifps` in `crate::inno::ifps`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::inno::ifps::IFPSFile;
use crate::unit::{Out, Unit};

/// Disassemble compiled Pascal script files (IFPS format).
#[derive(Default)]
pub struct Ifps;

impl Unit for Ifps {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let codec = args.str("codec")?;
        let file = IFPSFile::parse(&data.data, codec, None, None)?;
        let text = file.disassembly(args.flag("bytes"), 12)?;
        out.emit(text.into_bytes());
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(IFPSFile::MAGIC))
    }
}
