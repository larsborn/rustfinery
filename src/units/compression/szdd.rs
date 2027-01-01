use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// Extract files from SZDD archives.
#[derive(Default)]
pub struct Szdd;

fn eof() -> Error {
    Error::Value("Unexpected end of buffer; attempted to read 1 bytes, but got only 0.".into())
}

fn index_error() -> Error {
    Error::Index("bytearray index out of range".into())
}

impl Unit for Szdd {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let src = &data.data[..];
        let mut pos = src.len().min(8);
        if &src[..pos] != b"SZDD\x88\xF0\x27\x33" && args.generic.lenient == 0 {
            return Err(Error::Value("signature missing".into()));
        }
        let read_byte = |pos: &mut usize| -> Result<u8> {
            let b = *src.get(*pos).ok_or_else(eof)?;
            *pos += 1;
            Ok(b)
        };
        if read_byte(&mut pos)? != 0x41 {
            return Err(Error::Value("Unsupported compression mode".into()));
        }
        // ignore the missing file extension letter:
        pos += 1;
        if src.len() < pos + 4 {
            return Err(eof());
        }
        let output_len = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]) as usize;
        pos += 4;
        let mut window_pos = 0x1000 - 0x10;
        let mut output_pos = 0usize;
        let mut output = vec![0u8; output_len];
        let mut window = [0x20u8; 0x1000];
        while pos < src.len() {
            let control = read_byte(&mut pos)?;
            for bit in 0..8 {
                if pos >= src.len() {
                    break;
                }
                if control & (1 << bit) != 0 {
                    let b = read_byte(&mut pos)?;
                    *output.get_mut(output_pos).ok_or_else(index_error)? = b;
                    window[window_pos] = b;
                    output_pos += 1;
                    window_pos = (window_pos + 1) & 0xFFF;
                } else {
                    let mut match_pos = read_byte(&mut pos)? as usize;
                    let match_len = read_byte(&mut pos)? as usize;
                    match_pos |= (match_len & 0xF0) << 4;
                    let match_len = (match_len & 0x0F) + 3;
                    match_pos &= 0xFFF;
                    for _ in 0..match_len {
                        window[window_pos] = window[match_pos];
                        *output.get_mut(output_pos).ok_or_else(index_error)? = window[window_pos];
                        output_pos += 1;
                        window_pos = (window_pos + 1) & 0xFFF;
                        match_pos = (match_pos + 1) & 0xFFF;
                    }
                }
            }
        }
        out.emit(output);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"SZDD"))
    }
}
