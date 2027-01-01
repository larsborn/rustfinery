//! `carve_png`: PNG images inside other data.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::structures::find;
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1A\n";

const PNG_CHUNK_TYPES: [&[u8; 4]; 22] = [
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"bKGD", b"cHRM", b"cICP", b"dSIG", b"eXIf", b"gAMA", b"hIST", b"iCCP",
    b"iTXt", b"pHYs", b"sBIT", b"sPLT", b"sRGB", b"sTER", b"tEXt", b"tIME", b"tRNS", b"zTXt",
];

/// The end of the image that starts at `start`, if all of its chunks are valid.
fn image_end(data: &[u8], start: usize) -> Option<usize> {
    let u32_at = |pos: usize| data.get(pos..pos + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    let mut pos = start + 8;
    loop {
        let size = u32_at(pos)? as usize;
        pos += 4;
        let block = data.get(pos..pos.checked_add(4 + size)?)?;
        pos += 4 + size;
        let checksum = u32_at(pos)?;
        pos += 4;
        if checksum != crc32fast::hash(block) {
            return None;
        }
        let tag = &block[..4];
        if tag == b"IEND" {
            return Some(pos);
        }
        if !PNG_CHUNK_TYPES.iter().any(|t| &t[..] == tag) {
            return None;
        }
    }
}

/// Extracts anything from the input data that looks like a PNG image file.
#[derive(Default)]
pub struct CarvePng;

impl Unit for CarvePng {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut offset = 0;
        while let Some(start) = find(data, PNG_SIGNATURE, offset) {
            if start == 0 {
                // PYTHON_BUGS.md: a signature at offset zero ends the search in the reference.
                break;
            }
            match image_end(data, start) {
                Some(end) => {
                    args.log_info(format!("{:#x}: accepting, reached the end", start));
                    out.emit_chunk(carved(&data[start..end], start, end));
                    offset = end;
                }
                None => offset = start + 1,
            }
        }
        Ok(())
    }
}
