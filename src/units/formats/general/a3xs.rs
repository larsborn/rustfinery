//! `a3xs`: extracts only the decompiled script from compiled AutoIt bytecode; a port of
//! `refinery.units.formats.a3xs`.

use super::a3x::{next_script, Script, RECORD_MAGIC, SCRIPT_MAGIC};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::log_info;
use crate::id::buffer_contains;
use crate::unit::{Out, Unit};

/// Extract only the decompiled AutoIt script from compiled AutoIt bytecode.
#[derive(Default)]
pub struct A3xs;

impl Unit for A3xs {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let view: &[u8] = &data.data;
        let mut cursor = 0usize;
        while let Some(found) = next_script(view, cursor) {
            cursor = found;
            let script = Script::parse(&view[cursor..]);
            cursor += script.size;
            for record in &script.body {
                if !record.is_script() {
                    continue;
                }
                log_info(args, format!("processing script of type {}", crate::value::bytes_repr(script.stype)));
                record.extract_lines(args, &mut |line| out.emit(line))?;
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(buffer_contains(data, SCRIPT_MAGIC) || buffer_contains(data, RECORD_MAGIC))
    }
}
