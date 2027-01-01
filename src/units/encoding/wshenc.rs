use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::common;
use super::small_tables::{WSHENC_CHUNKS, WSHENC_ENCODER, WSHENC_OFFSETS};

const MARKER_INIT: &[u8] = b"#@~^BINREF==";
const MARKER_STOP: &[u8] = b"BINREF==^#~@";

fn printable(data: &[u8]) -> bool {
    data.iter().all(|b| (b' '..=b'~').contains(b))
}

/// The first match of the pattern `#@~\^[ -~]{6}==(?:.*?)[ -~]{6}==\^#~@`.
fn find_script(data: &[u8]) -> Option<&[u8]> {
    let head = |k: usize| data[k..].starts_with(b"#@~^") && data.len() >= k + 12 && printable(&data[k + 4..k + 10]) && &data[k + 10..k + 12] == b"==";
    let tail = |k: usize| data.len() >= k + 12 && printable(&data[k..k + 6]) && &data[k + 6..k + 12] == b"==^#~@";
    for start in 0..data.len() {
        if !head(start) {
            continue;
        }
        // The script between the markers cannot contain a line feed.
        let mut k = start + 12;
        loop {
            if tail(k) {
                return Some(&data[start..k + 12]);
            }
            if k >= data.len() || data[k] == b'\n' {
                break;
            }
            k += 1;
        }
    }
    None
}

/// Windows Scripting Host encoding and decoding of VBScript (VBS/VBE) and JScript (JS/JSE).
#[derive(Default)]
pub struct Wshenc;

impl Unit for Wshenc {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut data = &data.data[..];
        if args.flag("marker") {
            let script = find_script(data).ok_or_else(|| Error::Value("Encoded script marker was not found.".into()))?;
            data = &script[12..script.len() - 12];
        }
        // Undo the escape sequences first.
        let mut unescaped = Vec::with_capacity(data.len());
        let mut k = 0;
        while k < data.len() {
            let replacement = match (data[k], data.get(k + 1)) {
                (b'@', Some(b'$')) => Some(b'@'),
                (b'@', Some(b'!')) => Some(b'<'),
                (b'@', Some(b'*')) => Some(b'>'),
                (b'@', Some(b'#')) => Some(b'\r'),
                (b'@', Some(b'&')) => Some(b'\n'),
                _ => None,
            };
            match replacement {
                Some(byte) => {
                    unescaped.push(byte);
                    k += 2;
                }
                None => {
                    unescaped.push(data[k]);
                    k += 1;
                }
            }
        }
        // The position in the cycle of offsets advances with every byte below 128.
        let mut seen = 0usize;
        for byte in unescaped.iter_mut() {
            if *byte < 128 {
                seen += 1;
            }
            if *byte == 9 || ((32..128).contains(byte) && !matches!(*byte, 60 | 62 | 64)) {
                let position = (*byte as usize - 9) * 3 + WSHENC_OFFSETS[(seen - 1) % 64] as usize;
                *byte = *WSHENC_CHUNKS.get(position).ok_or_else(|| Error::Index("tuple index out of range".into()))?;
            }
        }
        out.emit(unescaped);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let marker = args.flag("marker");
        let mut result = Vec::with_capacity(data.data.len() + 24);
        if marker {
            result.extend_from_slice(MARKER_INIT);
        }
        for (i, &byte) in data.data.iter().enumerate() {
            let encoded = match WSHENC_ENCODER.get(byte as usize) {
                Some(sequence) if sequence[0] != 0 => sequence[WSHENC_OFFSETS[i % 64] as usize],
                _ => byte,
            };
            match encoded {
                0x40 => result.extend_from_slice(b"@$"),
                0x3C => result.extend_from_slice(b"@!"),
                0x3E => result.extend_from_slice(b"@*"),
                0x0D => result.extend_from_slice(b"@#"),
                0x0A => result.extend_from_slice(b"@&"),
                other => result.push(other),
            }
        }
        if marker {
            result.extend_from_slice(MARKER_STOP);
        }
        out.emit(result);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        let head = &data[..data.len().min(64)];
        let tail = &data[data.len().saturating_sub(64)..];
        Some(common::find(head, b"#@~^").is_some() && common::find(tail, b"==^#~@").is_some())
    }
}
