use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use ruzstd::encoding::{compress_to_vec, CompressionLevel};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const MAX_WINDOW: u64 = 1 << 27;
const MAX_BLOCK: usize = 128 * 1024;

/// ZStandard (ZSTD) compression and decompression.
#[derive(Default)]
pub struct Zstd;

fn failure(what: &str) -> Error {
    Error::Value(format!("Unable to decompress Zstandard data: {}", what))
}

fn incomplete(partial: Vec<u8>) -> Error {
    Error::Partial { message: "Incomplete ZSTD stream.".into(), partial }
}

/// Only the first frame is decoded and what follows it is dropped, see PYTHON_BUGS.md.
/// Decodes the first frame of the input like a single-frame streaming decoder of the zstd
/// library does: data after the frame is ignored, and a frame that ends early gives a partial
/// result that consists of the blocks that are complete.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let head = data.len().min(4);
    if data[..head] != MAGIC[..head] {
        // A skippable frame has no content; the decoder is done when it ends.
        let skip = [0x50u8, 0x2A, 0x4D, 0x18];
        let skippable = head > 0 && data[0] & 0xF0 == 0x50 && data[1..head] == skip[1..head];
        if !skippable {
            return Err(failure("Unknown frame descriptor"));
        }
        if data.len() < 8 {
            return Err(incomplete(Vec::new()));
        }
        let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
        if data.len() - 8 < size {
            return Err(incomplete(Vec::new()));
        }
        return Ok(Vec::new());
    }
    if data.len() < 5 {
        return Err(incomplete(Vec::new()));
    }
    let descriptor = data[4];
    let single = descriptor & 0x20 != 0;
    let checksum = descriptor & 0x04 != 0;
    let dict_size = [0usize, 1, 2, 4][(descriptor & 3) as usize];
    let fcs_size = match descriptor >> 6 {
        0 => single as usize,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let header_size = 5 + (!single) as usize + dict_size + fcs_size;
    if data.len() < header_size {
        return Err(incomplete(Vec::new()));
    }
    if descriptor & 0x08 != 0 {
        return Err(failure("Unsupported frame parameter"));
    }
    let mut at = 5;
    let mut window = 0u64;
    if !single {
        let exponent = (data[at] >> 3) as u64;
        let mantissa = (data[at] & 7) as u64;
        let base = 1u64 << (10 + exponent);
        window = base + base / 8 * mantissa;
        at += 1;
    }
    let dict_id = data[at..at + dict_size].iter().rev().fold(0u64, |a, b| a << 8 | *b as u64);
    at += dict_size;
    let mut content_size = None;
    if fcs_size > 0 {
        let mut size = data[at..at + fcs_size].iter().rev().fold(0u64, |a, b| a << 8 | *b as u64);
        if fcs_size == 2 {
            size += 256;
        }
        content_size = Some(size);
    }
    if single {
        window = content_size.unwrap_or(0);
    }
    if window > MAX_WINDOW {
        return Err(failure("Frame requires too much memory for decoding"));
    }
    if dict_id != 0 {
        return Err(failure("Dictionary mismatch"));
    }
    let block_limit = (window.max(1) as usize).min(MAX_BLOCK);

    // Walk over the blocks to find out which of them are complete.
    let mut pos = header_size;
    let mut last_header = None;
    let mut finished = false;
    let mut broken = None;
    let mut raw_tail: &[u8] = &[];
    loop {
        if data.len() - pos < 3 {
            break;
        }
        let header = data[pos] as usize | (data[pos + 1] as usize) << 8 | (data[pos + 2] as usize) << 16;
        let kind = (header >> 1) & 3;
        let size = header >> 3;
        if kind == 3 {
            broken = Some("Data corruption detected");
            break;
        }
        if size > block_limit {
            broken = Some("Data corruption detected");
            break;
        }
        let stored = if kind == 1 { 1 } else { size };
        if data.len() - pos - 3 < stored {
            if kind == 0 {
                // The library passes on the content of a raw block as it arrives.
                raw_tail = &data[pos + 3..];
            }
            break;
        }
        last_header = Some(pos);
        pos += 3 + stored;
        if header & 1 != 0 {
            finished = true;
            break;
        }
    }
    let out = decode_blocks(data, last_header, pos, checksum)?;
    if let Some(what) = broken {
        return Err(failure(what));
    }
    if !finished {
        let mut out = out;
        out.extend_from_slice(raw_tail);
        return Err(incomplete(out));
    }
    if let Some(size) = content_size {
        if size != out.len() as u64 {
            return Err(failure("Data corruption detected"));
        }
    }
    if checksum {
        if data.len() - pos < 4 {
            // The checksum is missing; all blocks are decoded nevertheless.
            return Err(incomplete(out));
        }
        let stored = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        if stored != xxh64(&out) as u32 {
            return Err(failure("Restored data doesn't match checksum"));
        }
    }
    Ok(out)
}

/// Decodes the blocks of the frame up to the given end; the last of them starts at `last`.
fn decode_blocks(data: &[u8], last: Option<usize>, end: usize, checksum: bool) -> Result<Vec<u8>> {
    let Some(last) = last else { return Ok(Vec::new()) };
    let mut frame = data[..end].to_vec();
    frame[last] |= 1;
    if checksum {
        frame.extend_from_slice(&[0; 4]);
    }
    let mut source = &frame[..];
    let mut decoder = FrameDecoder::new();
    decoder.set_max_window_size(MAX_WINDOW);
    decoder.init(&mut source).map_err(|e| failure(&e.to_string()))?;
    decoder.decode_blocks(&mut source, BlockDecodingStrategy::All).map_err(|_| failure("Data corruption detected"))?;
    Ok(decoder.collect().unwrap_or_default())
}

fn xxh64(data: &[u8]) -> u64 {
    const P1: u64 = 0x9E3779B185EBCA87;
    const P2: u64 = 0xC2B2AE3D27D4EB4F;
    const P3: u64 = 0x165667B19E3779F9;
    const P4: u64 = 0x85EBCA77C2B2AE63;
    const P5: u64 = 0x27D4EB2F165667C5;
    let read64 = |p: &[u8]| u64::from_le_bytes(p[..8].try_into().unwrap());
    let read32 = |p: &[u8]| u32::from_le_bytes(p[..4].try_into().unwrap()) as u64;
    let round = |acc: u64, input: u64| acc.wrapping_add(input.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
    let merge = |acc: u64, value: u64| (acc ^ round(0, value)).wrapping_mul(P1).wrapping_add(P4);
    let mut rest = data;
    let mut hash = if data.len() >= 32 {
        let mut v = [P1.wrapping_add(P2), P2, 0, 0u64.wrapping_sub(P1)];
        while rest.len() >= 32 {
            for (k, item) in v.iter_mut().enumerate() {
                *item = round(*item, read64(&rest[8 * k..]));
            }
            rest = &rest[32..];
        }
        let mut h = v[0]
            .rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18));
        for item in v {
            h = merge(h, item);
        }
        h
    } else {
        P5
    };
    hash = hash.wrapping_add(data.len() as u64);
    while rest.len() >= 8 {
        hash = (hash ^ round(0, read64(rest))).rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        rest = &rest[8..];
    }
    if rest.len() >= 4 {
        hash = (hash ^ read32(rest).wrapping_mul(P1)).rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        rest = &rest[4..];
    }
    for b in rest {
        hash = (hash ^ (*b as u64).wrapping_mul(P5)).rotate_left(11).wrapping_mul(P1);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(P3);
    hash ^ (hash >> 32)
}

impl Unit for Zstd {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(decompress(&data.data)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let frame = compress_to_vec(&data.data[..], CompressionLevel::Fastest);
        // The frame header is rewritten to the one that the zstd library writes by default:
        // a window of 2 MiB, no content size and no checksum.
        let descriptor = frame[4];
        let single = descriptor & 0x20 != 0;
        let fcs_size = match descriptor >> 6 {
            0 => single as usize,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let header_size = 5 + (!single) as usize + [0usize, 1, 2, 4][(descriptor & 3) as usize] + fcs_size;
        let end = frame.len() - if descriptor & 4 != 0 { 4 } else { 0 };
        let mut result = MAGIC.to_vec();
        result.extend_from_slice(&[0x00, 0x58]);
        result.extend_from_slice(&frame[header_size..end]);
        out.emit(result);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.len() >= 4 && data[..4] == MAGIC)
    }
}
