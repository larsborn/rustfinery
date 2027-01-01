//! `carve_rtf`: RTF documents inside other data.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;

/// The position of the signature `{\rtf` in any letter case at or behind `pos`.
fn signature(data: &[u8], pos: usize) -> Option<usize> {
    data.get(pos..)?.windows(5).position(|w| w[0] == b'{' && w[1] == b'\\' && w[2..].eq_ignore_ascii_case(b"rtf")).map(|p| p + pos)
}

/// Extracts anything from the input data that looks like an RTF document.
#[derive(Default)]
pub struct CarveRtf;

impl Unit for CarveRtf {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut pos = 0;
        while let Some(start) = signature(data, pos) {
            let mut end = start + 1;
            let mut depth = 1usize;
            while depth > 0 && end < data.len() {
                match data[end] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                end += 1;
            }
            if depth > 0 {
                // A document that is not closed ends the search, as in the reference.
                break;
            }
            out.emit_chunk(carved(&data[start..end], start, end));
            pos = end;
        }
        Ok(())
    }
}
