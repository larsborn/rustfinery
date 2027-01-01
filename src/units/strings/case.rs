//! Units that change the case of latin letters: `clower`, `cupper`, `cswap`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// Convert all latin alphabet characters in the input to lowercase.
#[derive(Default)]
pub struct Clower;

impl Unit for Clower {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(data.data.to_ascii_lowercase());
        Ok(())
    }
}

/// Convert all latin alphabet characters in the input to uppercase.
#[derive(Default)]
pub struct Cupper;

impl Unit for Cupper {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(data.data.to_ascii_uppercase());
        Ok(())
    }
}

/// Swap the case of the input string.
#[derive(Default)]
pub struct Cswap;

impl Unit for Cswap {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        for letter in data.data.iter_mut() {
            if letter.is_ascii_alphabetic() {
                *letter ^= 0x20;
            }
        }
        out.pass(data);
        Ok(())
    }
}
