use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// Hex-decodes and encodes binary data.
#[derive(Default)]
pub struct Hex;

impl Unit for Hex {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut digits: Vec<u8> = data.data.iter().copied().filter(u8::is_ascii_hexdigit).collect();
        if digits.len() % 2 != 0 {
            digits.pop();
        }
        let nibble = |c: u8| (c as char).to_digit(16).unwrap() as u8;
        out.emit(digits.chunks(2).map(|p| nibble(p[0]) << 4 | nibble(p[1])).collect::<Vec<u8>>());
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        let mut encoded = Vec::with_capacity(data.data.len() * 2);
        for b in &data.data {
            encoded.push(DIGITS[(b >> 4) as usize]);
            encoded.push(DIGITS[(b & 15) as usize]);
        }
        out.emit(encoded);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        // At least two hexadecimal digits, which may be interrupted by whitespace.
        let mut digits = 0usize;
        for b in data {
            if b.is_ascii_hexdigit() {
                digits += 1;
            } else if !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
                return None;
            }
        }
        if digits > 1 && data.first().map_or(false, u8::is_ascii_hexdigit) && data.last().map_or(false, u8::is_ascii_hexdigit) {
            Some(true)
        } else {
            None
        }
    }
}
