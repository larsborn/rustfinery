use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::common;
use super::small_tables::B65536_BLOCK_START;

/// Base65536 encoding and decoding.
/// A relatively esoteric encoding scheme utilizing the UTF-16 / UTF-32 character set.
#[derive(Default)]
pub struct B65536;

impl Unit for B65536 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let text = common::utf8(&data.data)?;
        let mut output = Vec::with_capacity(text.len());
        let mut done = false;
        for ch in text.chars() {
            let code_point = ch as u32;
            let b1 = code_point & 0xFF;
            // Code points outside of the alphabet are skipped.
            let Some(block) = B65536_BLOCK_START.iter().position(|start| *start == code_point - b1) else { continue };
            output.push(b1 as u8);
            if block == 256 {
                if done {
                    return Err(Error::Value("base65536 sequence continued after final byte".into()));
                }
                done = true;
            } else {
                output.push(block as u8);
            }
        }
        out.emit(output);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut output = String::with_capacity(data.data.len() * 2);
        for pair in data.data.chunks(2) {
            let block = pair.get(1).map_or(256, |b| *b as usize);
            let code_point = B65536_BLOCK_START[block] + pair[0] as u32;
            output.push(char::from_u32(code_point).expect("a code point of the alphabet"));
        }
        out.emit(output.into_bytes());
        Ok(())
    }
}
