use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const LENGTH_DECODE: [usize; 32] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 35, 48, 72, 128,
];

fn eof() -> Error {
    Error::Value("unexpected end of input".into())
}

struct Stream<'a> {
    data: &'a [u8],
    pos: usize,
    encoded_size: usize,
    decoded_size: usize,
    checksum: u32,
    /// `Some(0)` is COPY, `Some(1)` is LZG1.
    method: Option<u8>,
}

impl<'a> Stream<'a> {
    fn u8(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or_else(eof)?;
        self.pos += 1;
        Ok(b)
    }

    fn u32(&mut self) -> Result<u32> {
        if self.data.len() - self.pos < 4 {
            return Err(eof());
        }
        let d = &self.data[self.pos..self.pos + 4];
        self.pos += 4;
        Ok(u32::from_be_bytes([d[0], d[1], d[2], d[3]]))
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Whether the checksum matches the encoded data, allowing for up to 7 more bytes.
    fn checks(&mut self) -> Result<bool> {
        let body = &self.data[self.pos..];
        if body.len() < self.encoded_size {
            return Err(eof());
        }
        let mut a = 1u32;
        let mut b = 0u32;
        for c in &body[..self.encoded_size] {
            a = (a + *c as u32) & 0xFFFF;
            b = (b + a) & 0xFFFF;
        }
        let mut at = self.encoded_size;
        for tolerance in 0..8 {
            if (b << 16 | a) == self.checksum {
                self.encoded_size += tolerance;
                return Ok(true);
            }
            let c = *body.get(at).ok_or_else(eof)?;
            at += 1;
            a = (a + c as u32) & 0xFFFF;
            b = (b + a) & 0xFFFF;
        }
        Ok(false)
    }

    fn parse(data: &'a [u8]) -> Result<Stream<'a>> {
        let mut s = Stream { data, pos: 0, encoded_size: 0, decoded_size: 0, checksum: 0, method: None };
        let has_magic = data.starts_with(b"LZG");
        if has_magic {
            s.pos = 3;
        }
        let mut dec = s.u32()? as usize;
        let mut enc = s.u32()? as usize;
        if enc > dec && !has_magic {
            std::mem::swap(&mut enc, &mut dec);
        }
        s.encoded_size = enc;
        s.decoded_size = dec;
        s.checksum = s.u32()?;
        if s.remaining() < s.encoded_size {
            return Err(Error::Value(format!(
                "Header announces buffer size of {}, but only {} remain in buffer",
                s.encoded_size,
                s.remaining()
            )));
        }
        if s.remaining() == s.encoded_size {
            if s.checks()? {
                s.method = None;
                return Ok(s);
            }
            return Err(Error::Value("Invalid checksum or truncated buffer.".into()));
        }
        let method = s.u8()?;
        if method <= 1 {
            s.method = Some(method);
        } else {
            s.method = None;
            if s.checks()? {
                return Err(Error::Value(format!("Invalid method code {}.", method)));
            }
            s.pos -= 1;
            // Python lets the size go negative here; every path from there is an error.
            s.encoded_size = s.encoded_size.checked_sub(1).ok_or_else(eof)?;
        }
        if s.method == Some(0) && s.encoded_size != s.decoded_size {
            return Err(Error::Value("Header indicates method COPY but encoded and decoded size are different.".into()));
        }
        if s.checks()? {
            return Ok(s);
        }
        Err(Error::Value("Invalid checksum.".into()))
    }

    fn read(&mut self, size: usize) -> &'a [u8] {
        let end = (self.pos + size).min(self.data.len());
        let result = &self.data[self.pos..end];
        self.pos = end;
        result
    }

    fn decompress(mut self) -> Result<Vec<u8>> {
        if self.method == Some(0) {
            return Ok(self.read(self.encoded_size).to_vec());
        }
        let end = self.pos + self.encoded_size;
        let mut out: Vec<u8> = Vec::new();
        let markers = self.read(4);
        if markers.is_empty() {
            return Err(Error::Value("unterminated character set at position 0".into()));
        }
        while self.pos < end {
            let pos = self.pos;
            let Some(hop) = self.data[pos..].iter().position(|b| markers.contains(b)) else {
                out.extend_from_slice(self.read(end - pos));
                break;
            };
            out.extend_from_slice(self.read(hop));
            let code = self.u8()?;
            let arg1 = self.u8()? as usize;
            if arg1 == 0 {
                out.push(code);
                continue;
            }
            let (offset, length);
            if code == markers[0] {
                length = LENGTH_DECODE[arg1 & 0x1F];
                let b2 = self.u8()? as usize;
                offset = (((arg1 & 0xE0) << 11) | (b2 << 8) | self.u8()? as usize) + 2056;
            } else if code == markers[1] {
                length = LENGTH_DECODE[arg1 & 0x1F];
                let b2 = self.u8()? as usize;
                offset = (((arg1 & 0xE0) << 3) | b2) + 8;
            } else if code == markers[2] {
                length = (arg1 >> 6) + 3;
                offset = (arg1 & 0x3F) + 8;
            } else {
                length = LENGTH_DECODE[arg1 & 0x1F];
                offset = (arg1 >> 5) + 1;
            }
            if offset > out.len() {
                return Err(Error::Value(format!(
                    "The supplied delta {} is not in the valid range [0,{}].",
                    offset,
                    out.len()
                )));
            }
            let start = out.len() - offset;
            for k in 0..length {
                let b = out[start + k];
                out.push(b);
            }
        }
        Ok(out)
    }
}

/// LZG decompression.
#[derive(Default)]
pub struct Lzg;

impl Unit for Lzg {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let stream = Stream::parse(&data.data)?;
        let decoded_size = stream.decoded_size;
        let result = stream.decompress()?;
        if result.len() != decoded_size {
            return Err(Error::Partial {
                message: format!(
                    "LZG header announced {} bytes, but decompressed buffer had size {}.",
                    decoded_size,
                    result.len()
                ),
                partial: result,
            });
        }
        out.emit(result);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(b"LZG") {
            Some(true)
        } else {
            None
        }
    }
}
