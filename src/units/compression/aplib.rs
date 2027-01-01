use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// APLib compression and decompression.
#[derive(Default)]
pub struct Aplib;

fn lengthdelta(offset: u64) -> u32 {
    if offset < 0x80 || offset >= 0x7D00 {
        2
    } else if offset >= 0x500 {
        1
    } else {
        0
    }
}

struct BitReader<'a> {
    src: &'a [u8],
    pos: usize,
    tag: u32,
    bitcount: u32,
}

impl BitReader<'_> {
    /// Reads the next byte, or zero past the end of the input; reading past the end moves the
    /// position after the end.
    fn read_byte(&mut self) -> u32 {
        if self.pos >= self.src.len() {
            self.pos = self.src.len() + 1;
            return 0;
        }
        self.pos += 1;
        self.src[self.pos - 1] as u32
    }

    fn read_bit(&mut self) -> u32 {
        if self.bitcount == 0 {
            self.tag = self.read_byte();
            self.bitcount = 8;
        }
        self.bitcount -= 1;
        let bit = (self.tag >> 7) & 1;
        self.tag = (self.tag << 1) & 0xFF;
        bit
    }

    fn read_gamma(&mut self) -> u32 {
        let mut result = 1u32;
        result = (result << 1) | self.read_bit();
        while self.read_bit() != 0 {
            result = (result << 1) | self.read_bit();
        }
        result
    }

    fn ended(&self) -> bool {
        self.pos > self.src.len()
    }
}

enum Failure {
    /// A `ValueError` of the reference, which becomes a partial result.
    Offset(String),
    /// The reference fails to allocate the output.
    Memory,
}

fn back_copy(out: &mut Vec<u8>, offset: u64, length: u32) -> std::result::Result<(), Failure> {
    if offset == 0 || offset > out.len() as u64 {
        return Err(Failure::Offset(format!(
            "aPLib match offset {} is outside the output of size {}",
            offset,
            out.len()
        )));
    }
    if length > 0x7FFF_FFFF {
        return Err(Failure::Memory);
    }
    let start = out.len() - offset as usize;
    for k in 0..length as usize {
        let b = out[start + k];
        out.push(b);
    }
    Ok(())
}

/// A port of `refinery.lib.fast.aplib.aplib_decompress`.
pub fn decompress(src: &[u8]) -> Result<Vec<u8>> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    let mut r = BitReader { src, pos: 0, tag: 0, bitcount: 0 };
    let mut out: Vec<u8> = Vec::with_capacity(src.len() * 4);
    let mut r0: u64 = 0;
    let mut lwm = false;
    out.push(r.read_byte() as u8);
    let mut decode = |out: &mut Vec<u8>| -> std::result::Result<(), Failure> {
        loop {
            if r.read_bit() == 0 {
                let b = r.read_byte();
                if r.ended() {
                    break;
                }
                out.push(b as u8);
                lwm = false;
            } else if r.read_bit() == 0 {
                let mut offs = r.read_gamma() as u64;
                let length;
                if !lwm && offs == 2 {
                    offs = r0;
                    length = r.read_gamma();
                } else {
                    offs = (offs.wrapping_sub(if lwm { 2 } else { 3 }) << 8) | r.read_byte() as u64;
                    length = r.read_gamma().wrapping_add(lengthdelta(offs));
                }
                if r.ended() {
                    break;
                }
                back_copy(out, offs, length)?;
                r0 = offs;
                lwm = true;
            } else if r.read_bit() == 0 {
                let b = r.read_byte();
                if r.ended() || b <= 1 {
                    break;
                }
                let offs = (b >> 1) as u64;
                back_copy(out, offs, 2 + (b & 1))?;
                r0 = offs;
                lwm = true;
            } else {
                let mut offs = 0u64;
                for _ in 0..4 {
                    offs = (offs << 1) | r.read_bit() as u64;
                }
                if r.ended() {
                    break;
                }
                if offs != 0 {
                    back_copy(out, offs, 1)?;
                } else {
                    out.push(0);
                }
                lwm = false;
            }
        }
        Ok(())
    };
    match decode(&mut out) {
        Ok(()) => {}
        Err(Failure::Offset(error)) => {
            return Err(Error::Partial {
                message: format!("Decoding failed after {} bytes: {}", out.len(), error),
                partial: out,
            })
        }
        Err(Failure::Memory) => return Err(Error::Value("out of memory".into())),
    }
    if r.ended() {
        return Err(Error::Partial { message: "The input ended before the end marker.".into(), partial: out });
    }
    Ok(out)
}

struct Compressor {
    out: Vec<u8>,
    bitbuffer: u8,
    bitcount: u32,
    tagoffset: usize,
    is_tagged: bool,
}

impl Compressor {
    fn flush_tag(&mut self) {
        self.out[self.tagoffset] = self.bitbuffer;
    }

    fn write_bit(&mut self, value: u32) {
        if self.bitcount != 0 {
            self.bitcount -= 1;
        } else {
            if !self.is_tagged {
                self.is_tagged = true;
            } else {
                self.flush_tag();
            }
            self.tagoffset = self.out.len();
            self.out.push(0);
            self.bitcount = 7;
            self.bitbuffer = 0;
        }
        if value != 0 {
            self.bitbuffer |= 1 << self.bitcount;
        }
    }

    fn write_byte(&mut self, b: u8) {
        self.out.push(b);
    }

    fn write_fixednumber(&mut self, value: u32, nbbit: u32) {
        for i in (0..nbbit).rev() {
            self.write_bit((value >> i) & 1);
        }
    }

    fn write_gamma(&mut self, value: u32) {
        if value < 2 {
            return;
        }
        let mut length = 0;
        let mut tmp = value >> 2;
        while tmp != 0 {
            length += 1;
            tmp >>= 1;
        }
        self.write_bit((value >> length) & 1);
        for i in (0..length).rev() {
            self.write_bit(1);
            self.write_bit((value >> i) & 1);
        }
        self.write_bit(0);
    }
}

/// `data.rfind(needle, 0, stop)`: the last occurrence that lies entirely before `stop`.
fn rfind(data: &[u8], needle: &[u8], stop: usize) -> Option<usize> {
    let size = needle.len();
    if size > stop {
        return None;
    }
    let first = needle[0];
    if size == 1 {
        return data[..stop].iter().rposition(|b| *b == first);
    }
    // Horspool search from the right: the byte under the start of the needle decides how far
    // the needle can move to the left. Only the head of the needle is used for the table.
    let head = size.min(255);
    let mut shift = [head; 256];
    for k in (1..head).rev() {
        shift[needle[k] as usize] = k;
    }
    let mut p = stop - size;
    loop {
        if data[p] == first && &data[p..p + size] == needle {
            return Some(p);
        }
        let step = shift[data[p] as usize];
        if p < step {
            return None;
        }
        p -= step;
    }
}

fn find_longest_match(data: &[u8], offset: usize) -> (u32, u32) {
    let mut pivot = 0usize;
    let limit = data.len() - offset;
    let mut size = limit;
    let mut rewind = 0usize;
    while size > 0 {
        let stop = (offset + pivot + size).min(data.len());
        let Some(pos) = rfind(data, &data[offset..stop], offset) else {
            size /= 2;
            continue;
        };
        rewind = offset - pos;
        if pivot + size >= limit {
            return (rewind as u32, limit as u32);
        }
        pivot += size;
    }
    if pivot == 0 {
        return (0, 0);
    }
    (rewind as u32, pivot as u32)
}

/// A port of `refinery.lib.fast.aplib.aplib_compress`.
pub fn compress(src: &[u8]) -> Vec<u8> {
    let length = src.len();
    if length == 0 {
        return Vec::new();
    }
    let mut st = Compressor { out: Vec::with_capacity(length), bitbuffer: 0, bitcount: 0, tagoffset: 0, is_tagged: false };
    let mut offset = 0usize;
    let mut lastoffset = 0u32;
    let mut pair = true;
    st.write_byte(src[offset]);
    offset += 1;
    while offset < length {
        let (match_offset, match_length) = find_longest_match(src, offset);
        if match_length == 0 {
            if src[offset] == 0 {
                st.write_bit(1);
                st.write_bit(1);
                st.write_bit(1);
                st.write_fixednumber(0, 4);
            } else {
                st.write_bit(0);
                st.write_byte(src[offset]);
            }
            offset += 1;
            pair = true;
        } else if match_length == 1 && match_offset < 16 {
            st.write_bit(1);
            st.write_bit(1);
            st.write_bit(1);
            st.write_fixednumber(match_offset, 4);
            offset += 1;
            pair = true;
        } else if (2..=3).contains(&match_length) && 0 < match_offset && match_offset <= 127 {
            st.write_bit(1);
            st.write_bit(1);
            st.write_bit(0);
            st.write_byte(((match_offset << 1) + (match_length - 2)) as u8);
            offset += match_length as usize;
            lastoffset = match_offset;
            pair = false;
        } else if match_length > 3 && match_offset >= 2 {
            st.write_bit(1);
            st.write_bit(0);
            if pair && lastoffset == match_offset {
                st.write_gamma(2);
                st.write_gamma(match_length);
            } else {
                let mut high = (match_offset >> 8) + 2;
                if pair {
                    high += 1;
                }
                st.write_gamma(high);
                st.write_byte(match_offset as u8);
                st.write_gamma(match_length - lengthdelta(match_offset as u64));
            }
            offset += match_length as usize;
            lastoffset = match_offset;
            pair = false;
        } else {
            st.write_bit(0);
            st.write_byte(src[offset]);
            offset += 1;
            pair = true;
        }
    }
    st.write_bit(1);
    st.write_bit(1);
    st.write_bit(0);
    st.write_byte(0);
    st.flush_tag();
    st.out
}

impl Unit for Aplib {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let buf = &data.data[..];
        let mut size = 0usize;
        if buf.starts_with(b"AP32") {
            let stop = buf.len().min(8);
            size = buf[4..stop].iter().rev().fold(0usize, |v, b| v << 8 | *b as usize);
            if size > 0x80 {
                size = 0;
            }
        }
        out.emit(decompress(&buf[size.min(buf.len())..])?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(compress(&data.data));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() < 2 {
            return Some(false);
        }
        if data.starts_with(b"AP32") {
            return Some(true);
        }
        None
    }
}
