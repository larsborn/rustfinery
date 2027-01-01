//! Helpers shared by the bit-oriented decompressors `jcalg` and `nrv2*`: ports of the parts of
//! `refinery.lib.structures.MemoryFile` and `refinery.lib.decompression.BitBufferedReader`
//! that these units use.

use crate::error::{Error, Result};

/// Lengths beyond this are refused: the reference would run out of memory or produce output of
/// several gigabytes.
pub const MAX_COPY: u64 = 1 << 31;

pub fn eof(size: usize, got: usize) -> Error {
    Error::Value(format!("Unexpected end of buffer; attempted to read {} bytes, but got only {}.", size, got))
}

/// The byte reader that the bit buffer draws from; the units also read whole bytes from it.
pub struct Reader<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    pub fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn read_byte(&mut self) -> Result<u8> {
        match self.data.get(self.pos) {
            Some(b) => {
                self.pos += 1;
                Ok(*b)
            }
            None => Err(eof(1, 0)),
        }
    }

    /// Reads a little-endian integer of the given number of bytes (at most 8).
    pub fn read_integer(&mut self, nbytes: usize) -> Result<u64> {
        let rest = &self.data[self.pos.min(self.data.len())..];
        if rest.len() < nbytes {
            self.pos = self.data.len();
            return Err(eof(nbytes, rest.len()));
        }
        let mut value = 0u64;
        for (k, b) in rest[..nbytes].iter().enumerate() {
            value |= (*b as u64) << (8 * k);
        }
        self.pos += nbytes;
        Ok(value)
    }

    pub fn u32(&mut self) -> Result<u32> {
        self.read_integer(4).map(|v| v as u32)
    }
}

/// A port of `BitBufferedReader`: bits are taken from the top of integers of `bits_per_read`
/// bits that are read in little-endian byte order.
pub struct BitBuffered<'a> {
    pub src: Reader<'a>,
    buffer: u128,
    size: u32,
    bits_per_read: i64,
}

impl<'a> BitBuffered<'a> {
    pub fn new(src: Reader<'a>, bits_per_read: i64) -> Self {
        BitBuffered { src, buffer: 0, size: 0, bits_per_read }
    }

    fn collect(&mut self, count: u32) -> Result<u32> {
        if self.size < count {
            let bits = self.bits_per_read;
            if bits == 0 {
                return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
            }
            if bits < 0 {
                return Err(Error::Value("negative shift count".into()));
            }
            let more = (count - self.size) as i64;
            let reads = (more + bits - 1) / bits * bits;
            if reads % 8 != 0 {
                return Err(Error::Value(format!(
                    "A StructReader cannot read {} bits, only multiples of 8 are possible.",
                    reads
                )));
            }
            if reads > 64 {
                return Err(Error::NotImplemented("bit buffers with more than 64 bits per read".into()));
            }
            let value = self.src.read_integer((reads / 8) as usize)?;
            self.buffer = (self.buffer << reads) | value as u128;
            self.size += reads as u32;
        }
        Ok(self.size - count)
    }

    /// Reads up to 63 bits.
    pub fn read(&mut self, count: u32) -> Result<u64> {
        let offset = self.collect(count)?;
        let bits = self.buffer >> offset;
        self.buffer ^= bits << offset;
        self.size -= count;
        Ok(bits as u64)
    }

    pub fn next(&mut self) -> Result<u64> {
        self.read(1)
    }

    /// The unbounded integer of the reference, saturated at a value that no caller can use.
    pub fn variable_length_integer(&mut self) -> Result<u64> {
        let mut value = 1u64;
        loop {
            let chunk = self.read(2)?;
            value = ((value << 1) + (chunk >> 1)).min(1 << 62);
            if chunk & 1 == 0 {
                return Ok(value);
            }
        }
    }
}

/// The output of a decompressor: a `MemoryFile` that is only appended to, optionally with a
/// size limit.
pub struct Output {
    pub data: Vec<u8>,
    limit: Option<usize>,
}

impl Output {
    pub fn new(maxlen: usize) -> Self {
        Output { data: Vec::new(), limit: if maxlen == 0 { None } else { Some(maxlen) } }
    }

    fn limit_exceeded(count: u64) -> Error {
        Error::Value(format!("Unable to write {} data to stream due to limit.", count))
    }

    pub fn write_byte(&mut self, byte: u8) -> Result<()> {
        if let Some(limit) = self.limit {
            if self.data.len() >= limit {
                return Err(Self::limit_exceeded(1));
            }
        }
        self.data.push(byte);
        Ok(())
    }

    /// A port of `MemoryFile.replay`; a replay that does not fit the limit writes nothing.
    pub fn replay(&mut self, offset: u128, length: u64) -> Result<()> {
        let cursor = self.data.len();
        if offset > cursor as u128 {
            return Err(Error::Value(format!("The supplied delta {} is not in the valid range [0,{}].", offset, cursor)));
        }
        if offset == 0 {
            return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
        }
        if length > MAX_COPY {
            return Err(Error::Value(format!("refusing to replay {} bytes", length)));
        }
        let length = length as usize;
        if let Some(limit) = self.limit {
            if length > 0 && cursor + length > limit {
                return Err(Self::limit_exceeded(length as u64));
            }
        }
        let start = cursor - offset as usize;
        self.data.reserve(length);
        for k in 0..length {
            let b = self.data[start + k];
            self.data.push(b);
        }
        Ok(())
    }
}
