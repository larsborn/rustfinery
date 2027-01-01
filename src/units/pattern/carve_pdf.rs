//! `carve_pdf`: PDF documents inside other data.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::structures::find;
use crate::unit::{Out, Unit};
use crate::value::Value;

/// A chunk that was cut from the input, labelled with its bounds: `Unit.carved`.
pub(super) fn carved(data: &[u8], start: usize, end: usize) -> Chunk {
    Chunk::labelled(data.to_vec(), [("start", Value::int(start)), ("end", Value::int(end))])
}

/// Extracts anything from the input data that looks like a PDF document.
#[derive(Default)]
pub struct CarvePdf;

impl Unit for CarvePdf {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut offset = 0;
        while let Some(start) = find(data, b"%PDF-", offset) {
            // PYTHON_BUGS.md: the reference searches the trailer again for every header that
            // follows; when there is none behind this header, there is none behind a later one.
            let Some(end) = find(data, b"%%EOF", start + 1) else { break };
            let mut end = end + 5;
            while end < data.len() && matches!(data[end], b'\r' | b'\n') {
                end += 1;
            }
            out.emit_chunk(carved(&data[start..end], start, end));
            offset = end;
        }
        Ok(())
    }
}
