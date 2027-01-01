//! `imphash`: the import hash of a PE file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::pe::{self, ParserConfig};
use crate::unit::{Out, Unit};

/// Implements the import hash for PE files: `lief.PE.get_imphash` in the mode of `pefile`.
#[derive(Default)]
pub struct ImpHash;

/// The digest that `imphash._algorithm` returns: the bytes of the hexadecimal digest that LIEF
/// computes, which are none if the file has no imports.
pub fn imphash(data: &[u8]) -> Result<Vec<u8>> {
    let binary = pe::parse(data, &ParserConfig::ALL).ok_or_else(|| Error::Value(String::new()))?;
    let text = binary.imphash_pefile();
    Ok((0..text.len() / 2).filter_map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).ok()).collect())
}

impl Unit for ImpHash {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        super::process(data, args, out, imphash)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::is_likely_pe(data).then_some(true)
    }
}
