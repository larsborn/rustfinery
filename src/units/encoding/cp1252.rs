//! The units `cp1252` and `u16`, which convert between UTF-8 and one other text encoding.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::codecs::{self, Codec, Handler};

fn recode(data: &[u8], from: Codec, to: Codec) -> Result<Vec<u8>> {
    codecs::encode(to, &codecs::decode(from, data, Handler::Strict)?, Handler::Strict)
}

/// Encodes and decodes Windows CP 1252 (aka Latin1) encoded string data.
#[derive(Default)]
pub struct Cp1252;

impl Unit for Cp1252 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(recode(&data.data, Codec::Utf8, Codec::Charmap(codecs::charmap("cp1252")))?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(recode(&data.data, Codec::Charmap(codecs::charmap("cp1252")), Codec::Utf8)?);
        Ok(())
    }
}

/// Encodes and decodes UTF-16 encoded string data.
#[derive(Default)]
pub struct U16;

impl Unit for U16 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(recode(&data.data, Codec::Utf16, Codec::Utf8)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(recode(&data.data, Codec::Utf8, Codec::Utf16Le)?);
        Ok(())
    }
}
