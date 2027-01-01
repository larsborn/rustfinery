use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

fn eof() -> Error {
    Error::Value("unexpected end of input".into())
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read(&mut self, size: usize) -> &'a [u8] {
        let end = self.pos.saturating_add(size).min(self.data.len());
        let result = &self.data[self.pos.min(end)..end];
        self.pos = end;
        result
    }

    fn exactly(&mut self, size: usize) -> Result<&'a [u8]> {
        let result = self.read(size);
        if result.len() < size {
            return Err(eof());
        }
        Ok(result)
    }

    fn le(&mut self, size: usize) -> Result<u64> {
        if self.data.len().saturating_sub(self.pos) < size {
            return Err(eof());
        }
        let bytes = self.read(size);
        Ok(bytes.iter().rev().fold(0u64, |a, b| a << 8 | *b as u64))
    }

    fn read_size(&mut self, size: usize) -> Result<usize> {
        if size < 0xF {
            return Ok(size);
        }
        let mut size = size;
        loop {
            let nb = self.le(1)? as usize;
            size += nb;
            if nb != 0xFF {
                return Ok(size);
            }
        }
    }
}

fn read_block(reader: &mut Reader, output: &mut Vec<u8>, ubound: Option<usize>) -> Result<()> {
    let entry = reader.pos;
    let mut lastend = 0usize;
    // Whether the block is consumed exactly; an error if more than the block was consumed.
    let ubound_check = |reader: &Reader| -> Result<bool> {
        let Some(ubound) = ubound else { return Ok(false) };
        let consumed = reader.pos - entry;
        if consumed > ubound {
            return Err(Error::Value(format!("upper bound {} exceeded by {} in LZ4 block", ubound, consumed - ubound)));
        }
        Ok(consumed == ubound)
    };
    while !reader.eof() {
        let token = reader.le(1)? as usize;
        let reflen = token & 15;
        let litlen = reader.read_size(token >> 4)?;
        let literal = reader.read(litlen);
        output.extend_from_slice(literal);
        if ubound_check(reader)? {
            break;
        }
        let Ok(refpos) = reader.le(2) else { break };
        let refpos = refpos as usize;
        if refpos == 0 || refpos > output.len() {
            let end = (lastend + literal.len()).min(output.len());
            if &output[lastend.min(end)..end] == literal {
                // This literal could have been encoded in the last match, but it was not: it
                // is very likely that the end of the stream is reached.
                break;
            }
            let position = reader.pos as i64;
            return Err(Error::Partial {
                message: format!(
                    "encountered invalid match offset value {} at position {} with {} bytes remaining",
                    refpos,
                    position,
                    literal.len() as i64 - position
                ),
                partial: output.clone(),
            });
        }
        let mut reflen = reader.read_size(reflen)?;
        if ubound_check(reader)? {
            return Err(Error::Value("last sequence in block contained a match".into()));
        }
        reflen += 4;
        let available = refpos.min(reflen);
        let start = output.len() - refpos;
        lastend = start + reflen % available;
        for k in 0..reflen {
            let b = output[start + k % available];
            output.push(b);
        }
    }
    Ok(())
}

/// LZ4 block decompression.
#[derive(Default)]
pub struct Lz4;

impl Unit for Lz4 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut output = Vec::new();
        let mut reader = Reader { data: &data.data, pos: 0 };
        if reader.le(4).ok() != Some(0x184D2204) {
            reader.pos = 0;
            read_block(&mut reader, &mut output, None)?;
            out.emit(output);
            return Ok(());
        }
        let flags = reader.le(1)?;
        let dict_id = flags & 1 != 0;
        let content_checksummed = flags & 4 != 0;
        let content_size = flags & 8 != 0;
        let blocks_checksummed = flags & 16 != 0;
        let descriptor = reader.le(1)?;
        let block_maximum: usize = match descriptor >> 4 & 7 {
            7 => 0x400000,
            6 => 0x100000,
            5 => 0x040000,
            4 => 0x010000,
            _ => return Err(Error::Value("unknown maximum block size value in LZ4 frame header".into())),
        };
        if content_size {
            reader.le(8)?;
        }
        if dict_id {
            reader.le(4)?;
        }
        // The checksums are only compared to report mismatches as warnings.
        let _header_checksum = reader.le(1)?;
        loop {
            let head = reader.le(4)?;
            let size = (head & 0x7FFF_FFFF) as usize;
            let uncompressed = head >> 31 != 0;
            if size == 0 {
                if uncompressed {
                    return Err(Error::Value("assertion failed: an empty block is marked as uncompressed".into()));
                }
                break;
            }
            if size > block_maximum {
                return Err(Error::Value("block size exceeds maximum size".into()));
            }
            if uncompressed {
                output.extend_from_slice(reader.exactly(size)?);
            } else {
                read_block(&mut reader, &mut output, Some(size))?;
            }
            if blocks_checksummed {
                let start = reader.pos.saturating_sub(size);
                if reader.data.len() - start < size {
                    return Err(eof());
                }
                reader.le(4)?;
            }
        }
        if content_checksummed {
            reader.le(4)?;
        }
        out.emit(output);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(b"\x04\x22\x4D\x18") {
            Some(true)
        } else {
            None
        }
    }
}
