use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const MAX_LIT: usize = 1 << 5;
const MAX_OFF: i64 = 1 << 13;
const MAX_REF: usize = (1 << 8) + (1 << 3);
const HSLOG: u32 = 16;
const HSIZE: usize = 1 << HSLOG;

fn eof() -> Error {
    Error::Value("unexpected end of input".into())
}

struct Header {
    compressed: bool,
    encoded_size: usize,
}

fn header(data: &[u8], pos: &mut usize) -> Result<Header> {
    let mut p = *pos;
    let magic = &data[p..(p + 2).min(data.len())];
    p += magic.len();
    if magic != b"ZV" {
        return Err(Error::Value("Invalid header magic.".into()));
    }
    let tmp = *data.get(p).ok_or_else(eof)?;
    p += 1;
    if tmp > 1 {
        return Err(Error::Value(format!("Invalid type code: {}", tmp)));
    }
    let compressed = tmp != 0;
    let need = if compressed { 4 } else { 2 };
    if data.len() - p < need {
        return Err(eof());
    }
    let encoded_size = (data[p] as usize) << 8 | data[p + 1] as usize;
    p += need;
    *pos = p;
    Ok(Header { compressed, encoded_size })
}

fn decompress_chunk(data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut ip = 0;
    while ip < data.len() {
        let ctrl = data[ip] as usize;
        ip += 1;
        if ctrl < 0b100000 {
            let n = ctrl + 1;
            if data.len() - ip < n {
                return Err(eof());
            }
            out.extend_from_slice(&data[ip..ip + n]);
            ip += n;
        } else {
            let mut length = ctrl >> 5;
            let mut offset = 1 + ((ctrl & 0b11111) << 8);
            if length == 7 {
                length += *data.get(ip).ok_or_else(eof)? as usize;
                ip += 1;
            }
            offset += *data.get(ip).ok_or_else(eof)? as usize;
            ip += 1;
            length += 2;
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
    }
    Ok(())
}

struct Literals {
    op: Vec<u8>,
    lit: usize,
}

impl Literals {
    fn begin(&mut self) {
        self.op.push(0);
        self.lit = 0;
    }

    fn advance(&mut self, byte: u8) {
        self.lit += 1;
        self.op.push(byte);
        if self.lit == MAX_LIT {
            let k = self.op.len() - self.lit - 1;
            self.op[k] = (self.lit - 1) as u8;
            self.begin();
        }
    }

    fn commit(&mut self) {
        if self.lit > 0 {
            let k = self.op.len() - self.lit - 1;
            self.op[k] = (self.lit - 1) as u8;
        } else {
            self.op.pop();
        }
    }
}

fn compress(d: &[u8], fast: bool) -> Vec<u8> {
    let n = d.len();
    if n == 1 {
        return vec![0, d[0]];
    }
    let hidx = |h: u32| -> usize {
        let h = h as u64;
        let q = if fast { h } else { h ^ (h << 5) };
        ((q >> (3 * 8 - HSLOG)).wrapping_sub(h.wrapping_mul(5)) & (HSIZE as u64 - 1)) as usize
    };
    let next = |v: u32, i: usize| -> u32 { v << 8 | d[i + 2] as u32 };
    let mut i = 0usize;
    let mut hval = (d[0] as u32) << 8 | d[1] as u32;
    let mut htab = vec![0usize; HSIZE];
    let mut w = Literals { op: Vec::new(), lit: 0 };
    w.begin();
    while n - i > 2 {
        hval = next(hval, i);
        let hpos = hidx(hval);
        let mut length = 2usize;
        let r = htab[hpos];
        htab[hpos] = i;
        let off = i as i64 - r as i64 - 1;
        if off >= MAX_OFF || r == 0 || d[r..r + 3] != d[i..i + 3] {
            w.advance(d[i]);
            i += 1;
            continue;
        }
        w.commit();
        let off = off as usize;
        let maxlen = MAX_REF.min(n - i - length);
        loop {
            length += 1;
            if length >= maxlen || d[r + length] != d[i + length] {
                length -= 2;
                break;
            }
        }
        if length < 7 {
            w.op.push(((off >> 8) + (length << 5)) as u8);
        } else {
            w.op.push(((off >> 8) + (7 << 5)) as u8);
            w.op.push((length - 7) as u8);
        }
        w.op.push(off as u8);
        w.begin();
        if n - i <= length + 3 {
            i = (i + length + 2).min(n);
            break;
        }
        if fast {
            i += length;
            hval = (d[i] as u32) << 8 | d[i + 1] as u32;
            for _ in 0..2 {
                hval = next(hval, i);
                htab[hidx(hval)] = i;
                i += 1;
            }
        } else {
            i += 1;
            for _ in 0..length + 1 {
                hval = next(hval, i);
                htab[hidx(hval)] = i;
                i += 1;
            }
        }
    }
    while i < n {
        w.advance(d[i]);
        i += 1;
    }
    w.commit();
    w.op
}

/// LZF compression and decompression.
#[derive(Default)]
pub struct Lzf;

impl Unit for Lzf {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mem = &data.data[..];
        let mut result = Vec::new();
        let mut pos = 0;
        let mut head = match header(mem, &mut pos) {
            Ok(head) => head,
            Err(_) => {
                decompress_chunk(mem, &mut result)?;
                out.emit(result);
                return Ok(());
            }
        };
        let mut k = 0;
        loop {
            k += 1;
            let end = (pos + head.encoded_size).min(mem.len());
            let chunk = &mem[pos..end];
            pos = end;
            if head.compressed {
                decompress_chunk(chunk, &mut result)?;
            } else {
                result.extend_from_slice(chunk);
            }
            if pos >= mem.len() {
                break;
            }
            head = match header(mem, &mut pos) {
                Ok(head) => head,
                Err(e) => {
                    return Err(Error::Partial {
                        message: format!("failed parsing next header after {} chunks: {}", k, e),
                        partial: result,
                    })
                }
            };
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        if data.data.is_empty() {
            out.pass(data);
            return Ok(());
        }
        out.emit(compress(&data.data, args.flag("fast")));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(b"ZV") {
            Some(true)
        } else {
            None
        }
    }
}
