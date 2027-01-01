//! A little-endian `StructReaderBits` over a byte slice, as the records of Inno Setup read them.

use crate::error::{Error, Result};

/// `refinery.lib.structures.EOF`.
pub fn eof(size: usize, got: usize) -> Error {
    Error::Value(format!("Unexpected end of buffer; attempted to read {} bytes, but got only {}.", size, got))
}

#[derive(Clone)]
pub struct Reader<'a> {
    pub data: &'a [u8],
    pub cursor: usize,
    nbits: u32,
    bbits: u64,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, cursor: 0, nbits: 0, bbits: 0 }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn tell(&self) -> usize {
        self.cursor
    }

    pub fn eof(&self) -> bool {
        self.cursor >= self.data.len()
    }

    /// `seek(offset, SEEK_SET)`; the cursor is clamped into the data.
    pub fn seek(&mut self, offset: usize) {
        self.nbits = 0;
        self.bbits = 0;
        self.cursor = offset.min(self.data.len());
    }

    /// `seekset`: a negative offset counts from the end.
    pub fn seekset(&mut self, offset: i64) {
        self.nbits = 0;
        self.bbits = 0;
        let target = if offset < 0 { self.data.len() as i64 + offset } else { offset };
        self.cursor = target.clamp(0, self.data.len() as i64) as usize;
    }

    pub fn seekrel(&mut self, offset: i64) {
        self.nbits = 0;
        self.bbits = 0;
        let target = self.cursor as i64 + offset;
        self.cursor = target.clamp(0, self.data.len() as i64) as usize;
    }

    pub fn byte_align(&mut self) {
        self.nbits = 0;
        self.bbits = 0;
    }

    /// `read(size)`: up to `size` bytes, fewer at the end; ignores the bit buffer.
    pub fn read(&mut self, size: usize) -> &'a [u8] {
        let start = self.cursor.min(self.data.len());
        let end = start.saturating_add(size).min(self.data.len());
        self.cursor = end;
        &self.data[start..end]
    }

    pub fn read_rest(&mut self) -> &'a [u8] {
        let start = self.cursor.min(self.data.len());
        self.cursor = self.data.len();
        &self.data[start..]
    }

    pub fn peek(&self, size: usize) -> &'a [u8] {
        let start = self.cursor.min(self.data.len());
        let end = start.saturating_add(size).min(self.data.len());
        &self.data[start..end]
    }

    pub fn peek_rest(&self) -> &'a [u8] {
        &self.data[self.cursor.min(self.data.len())..]
    }

    pub fn read_exactly(&mut self, size: usize) -> Result<&'a [u8]> {
        if self.nbits > 0 {
            return Err(Error::Value("The bit buffer is not empty.".into()));
        }
        let data = self.read(size);
        if data.len() < size {
            return Err(eof(size, data.len()));
        }
        Ok(data)
    }

    /// `read_integer(size)` of `StructReaderBits` in little-endian bit order.
    pub fn read_integer(&mut self, size: u32) -> Result<u64> {
        if size < self.nbits {
            let result = self.bbits & ((1u64 << size) - 1);
            self.bbits >>= size;
            self.nbits -= size;
            return Ok(result);
        }
        let nbits = self.nbits;
        let bbits = self.bbits;
        let needed = size - nbits;
        let mut bytecount = needed / 8;
        let mut rest = needed % 8;
        if rest > 0 {
            bytecount += 1;
            rest = 8 - rest;
        }
        let bb = self.peek(bytecount as usize);
        if bb.len() != bytecount as usize {
            return Err(eof(bytecount as usize, bb.len()));
        }
        self.cursor += bytecount as usize;
        let mut wide: u128 = 0;
        for (k, b) in bb.iter().enumerate() {
            wide |= (*b as u128) << (8 * k);
        }
        let mut result = wide;
        if nbits > 0 || rest > 0 {
            let excess = result >> needed;
            result ^= excess << needed;
            result <<= nbits;
            result |= bbits as u128;
            self.nbits = rest;
            self.bbits = excess as u64;
        }
        Ok(result as u64)
    }

    pub fn read_bit(&mut self) -> Result<bool> {
        Ok(self.read_integer(1)? != 0)
    }

    pub fn u8(&mut self) -> Result<u64> {
        self.read_integer(8)
    }

    pub fn u16(&mut self) -> Result<u64> {
        self.read_integer(16)
    }

    pub fn u32(&mut self) -> Result<u64> {
        self.read_integer(32)
    }

    pub fn u64(&mut self) -> Result<u64> {
        self.read_integer(64)
    }

    pub fn i32(&mut self) -> Result<i64> {
        Ok(self.read_integer(32)? as u32 as i32 as i64)
    }

    pub fn i64(&mut self) -> Result<i64> {
        Ok(self.read_integer(64)? as i64)
    }

    /// `read_length_prefixed()`: a 32-bit length and up to that many bytes.
    pub fn read_length_prefixed(&mut self) -> Result<&'a [u8]> {
        let size = self.read_integer(32)? as usize;
        Ok(self.read(size))
    }

    /// `read_guid`: a GUID in the text form of Python's `UUID`.
    pub fn read_guid(&mut self) -> Result<String> {
        let b = self.read_exactly(16)?;
        Ok(crate::structures::format_uuid(&[
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
        ]))
    }
}
