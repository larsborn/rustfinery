use ::brotli::enc::BrotliEncoderParams;
use ::brotli::writer::StandardAlloc;
use ::brotli::{BrotliDecompressStream, BrotliResult, BrotliState};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// Brotli compression and decompression.
#[derive(Default)]
pub struct Brotli;

/// Decodes one brotli stream that has to span the whole input, like `brotli.decompress`.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let failed = || Error::Value("brotli: decoder failed".into());
    let mut state = BrotliState::new(StandardAlloc::default(), StandardAlloc::default(), StandardAlloc::default());
    let mut available_in = data.len();
    let mut input_offset = 0usize;
    let mut buffer = vec![0u8; 1 << 16];
    let mut result = Vec::new();
    let mut total = 0usize;
    loop {
        let mut available_out = buffer.len();
        let mut output_offset = 0usize;
        let status = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            data,
            &mut available_out,
            &mut output_offset,
            &mut buffer,
            &mut total,
            &mut state,
        );
        result.extend_from_slice(&buffer[..output_offset]);
        match status {
            BrotliResult::NeedsMoreOutput => continue,
            BrotliResult::ResultSuccess if available_in == 0 => return Ok(result),
            _ => return Err(failed()),
        }
    }
}

impl Unit for Brotli {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(decompress(&data.data)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let params = BrotliEncoderParams::default();
        let mut result = Vec::new();
        ::brotli::BrotliCompress(&mut &data.data[..], &mut result, &params).map_err(|e| Error::Value(e.to_string()))?;
        out.emit(result);
        Ok(())
    }
}
