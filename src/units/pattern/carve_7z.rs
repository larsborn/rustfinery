//! `carve_7z`: 7-Zip archives inside other data.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::structures::find;
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;

const SIGNATURE: &[u8] = b"7z\xBC\xAF\x27\x1C";
const SIGNATURE_HEADER_SIZE: u128 = 32;

/// The size of the archive whose signature header starts the data: `parse_signature_header`
/// and `SignatureHeader.archive_size`. `None` if the header is cut off or its checksum is wrong.
fn archive_size(data: &[u8]) -> Option<u128> {
    let start_crc = u32::from_le_bytes(data.get(8..12)?.try_into().ok()?);
    let tail = &data[12..data.len().min(32)];
    if crc32fast::hash(tail) != start_crc {
        return None;
    }
    if tail.len() < 20 {
        return None;
    }
    let next_header_offset = u64::from_le_bytes(tail[0..8].try_into().ok()?);
    let next_header_size = u64::from_le_bytes(tail[8..16].try_into().ok()?);
    Some(SIGNATURE_HEADER_SIZE + next_header_offset as u128 + next_header_size as u128)
}

/// Extracts anything from the input data that looks like a 7zip archive file.
#[derive(Default)]
pub struct Carve7z;

impl Unit for Carve7z {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut cursor = 0;
        while let Some(start) = find(data, SIGNATURE, cursor) {
            let size = archive_size(&data[start..])
                .filter(|size| *size > SIGNATURE_HEADER_SIZE && start as u128 + size <= data.len() as u128);
            let Some(size) = size else {
                cursor = start + 6;
                continue;
            };
            let size = size as usize;
            args.log_info(format!("identified archive of size 0x{:08X} at offset 0x{:08X}", size, start));
            cursor = start + size;
            out.emit_chunk(carved(&data[start..cursor], start, cursor));
        }
        Ok(())
    }
}
