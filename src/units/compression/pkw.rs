use std::sync::OnceLock;

use super::pkw_tables::{COPY_LENGTHS, COPY_OFFSETS, LITERALS};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const LIT_BITS: u32 = 13;
const LEN_BITS: u32 = 15;
const OFF_BITS: u32 = 8;
const EMPTY: u32 = 0xFFFF_FFFF;

/// This unit implements PKWare decompression.
#[derive(Default)]
pub struct Pkw;

struct Tables {
    lit: Vec<u32>,
    len: Vec<u32>,
    off: Vec<u32>,
}

/// Peek tables as in `refinery.lib.fast.pkware`: an entry is `(symbol << 8) | code_length`.
fn peek_table(max_bits: u32, source: &[(u8, u16, u16)]) -> Vec<u32> {
    let mut table = vec![EMPTY; 1 << max_bits];
    for &(code_length, code_value, symbol) in source {
        let code_length = code_length as u32;
        let mut reversed = 0u32;
        let mut value = code_value as u32;
        for _ in 0..code_length {
            reversed = (reversed << 1) | (value & 1);
            value >>= 1;
        }
        for ext in 0..(1u32 << (max_bits - code_length)) {
            table[(reversed | (ext << code_length)) as usize] = ((symbol as u32) << 8) | code_length;
        }
    }
    table
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| Tables {
        lit: peek_table(LIT_BITS, &LITERALS),
        len: peek_table(LEN_BITS, &COPY_LENGTHS),
        off: peek_table(OFF_BITS, &COPY_OFFSETS),
    })
}

struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
    bbits: u64,
    nbits: u32,
}

impl Bits<'_> {
    fn fill(&mut self, count: u32) {
        while self.nbits < count && self.pos < self.src.len() {
            self.bbits |= (self.src[self.pos] as u64) << self.nbits;
            self.pos += 1;
            self.nbits += 8;
        }
    }

    fn drop(&mut self, count: u32) {
        self.bbits >>= count;
        self.nbits -= count;
    }
}

enum Step {
    Continue,
    Stop,
}

const SYMBOL_ERROR: &str = "Failed to decode a symbol in the compressed data stream.";

fn step(r: &mut Bits, output: &mut Vec<u8>, codelit: bool, maxdict: u32) -> std::result::Result<Step, String> {
    let t = tables();
    r.fill(1);
    if r.nbits < 1 {
        return Ok(Step::Stop);
    }
    let bit = r.bbits & 1;
    r.drop(1);
    if bit == 0 {
        let code;
        if codelit {
            r.fill(LIT_BITS);
            if r.nbits < 1 {
                return Ok(Step::Stop);
            }
            let entry = t.lit[(r.bbits & ((1 << LIT_BITS) - 1)) as usize];
            if entry == EMPTY {
                return Err(SYMBOL_ERROR.into());
            }
            let bits = entry & 0xFF;
            if bits > r.nbits {
                return Ok(Step::Stop);
            }
            code = entry >> 8;
            r.drop(bits);
        } else {
            r.fill(8);
            if r.nbits < 8 {
                return Ok(Step::Stop);
            }
            code = (r.bbits & 0xFF) as u32;
            r.drop(8);
        }
        output.push(code as u8);
    } else {
        r.fill(LEN_BITS);
        if r.nbits < 1 {
            return Ok(Step::Stop);
        }
        let entry = t.len[(r.bbits & ((1 << LEN_BITS) - 1)) as usize];
        if entry == EMPTY {
            return Err(SYMBOL_ERROR.into());
        }
        let bits = entry & 0xFF;
        if bits > r.nbits {
            return Ok(Step::Stop);
        }
        let length = (entry >> 8) as usize;
        r.drop(bits);
        if length == 519 {
            return Ok(Step::Stop);
        }
        r.fill(OFF_BITS);
        if r.nbits < 1 {
            return Ok(Step::Stop);
        }
        let entry = t.off[(r.bbits & ((1 << OFF_BITS) - 1)) as usize];
        if entry == EMPTY {
            return Err(SYMBOL_ERROR.into());
        }
        let bits = entry & 0xFF;
        if bits > r.nbits {
            return Ok(Step::Stop);
        }
        let mut offset = (entry >> 8) as usize;
        r.drop(bits);
        let more = if length == 2 { 2 } else { maxdict };
        r.fill(more);
        if r.nbits < more {
            return Ok(Step::Stop);
        }
        offset <<= more;
        offset += (r.bbits & ((1 << more) - 1)) as usize;
        r.drop(more);
        offset += 1;
        let cursor = output.len();
        if offset > cursor {
            return Err(format!("Back-reference offset {} exceeds output position {}.", offset, cursor));
        }
        let start = cursor - offset;
        for k in 0..length {
            let b = output[start + k];
            output.push(b);
        }
    }
    Ok(Step::Continue)
}

fn decompress(src: &[u8]) -> Result<Vec<u8>> {
    if src.len() < 2 {
        return Err(Error::Value("PKWARE stream is too short to contain a header.".into()));
    }
    let codelit = src[0];
    let maxdict = src[1];
    if codelit > 1 {
        return Err(Error::Value(format!("Invalid literal encoding value {}.", codelit)));
    }
    if !(4..=6).contains(&maxdict) {
        return Err(Error::Value(format!("Invalid dictionary size {}.", maxdict)));
    }
    let mut r = Bits { src, pos: 2, bbits: 0, nbits: 0 };
    let mut output: Vec<u8> = Vec::with_capacity(src.len() * 4);
    while r.pos < src.len() || r.nbits > 0 {
        match step(&mut r, &mut output, codelit != 0, maxdict as u32) {
            Ok(Step::Continue) => {}
            Ok(Step::Stop) => break,
            Err(message) if output.is_empty() => return Err(Error::Value(message)),
            Err(message) => return Err(Error::Partial { message, partial: output }),
        }
    }
    Ok(output)
}

impl Unit for Pkw {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(decompress(&data.data)?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.len() > 2 && data[0] <= 1 && (4..=6).contains(&data[1]))
    }
}
