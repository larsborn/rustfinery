use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const HASH_VALUES: usize = 0x1000;
const HASH_MASK: u64 = 0x0FFF;
const UNCONDITIONAL_MATCHLEN: i64 = 6;
const UNCOMPRESSED_END: i64 = 4;

/// This unit implements QuickLZ decompression levels 1 and 3.
#[derive(Default)]
pub struct Qlz;

fn index_error() -> Error {
    Error::Index("index out of bounds on dimension 1".into())
}

/// `int.from_bytes(data[start:start + count], 'little')` with the slice clipped to the data.
fn le(data: &[u8], start: usize, count: usize) -> u64 {
    let start = start.min(data.len());
    let stop = (start + count).min(data.len());
    data[start..stop].iter().rev().fold(0u64, |v, b| v << 8 | *b as u64)
}

impl Unit for Qlz {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let src = &data.data[..];
        let end = src.len();
        let head = *src.first().ok_or_else(index_error)?;
        let clvl = (head >> 2) & 3;
        let size: i64;
        let mut sp: usize;
        if head & 2 != 0 {
            size = le(src, 5, 4) as i64;
            sp = end.min(9);
        } else {
            // PYTHON_BUGS.md: the short header keeps the decompressed size in byte 2, not 3.
            size = *src.get(3).ok_or_else(index_error)? as i64;
            sp = 3;
        }
        if head & 1 != 1 {
            out.emit(src[sp..].to_vec());
            return Ok(());
        }
        let mut codeword: u64 = 1;
        let mut dst: Vec<u8> = Vec::new();
        let mut hashtable = vec![0usize; HASH_VALUES];
        let mut hashvalue: i64 = -1;
        let last_matchstart = size - UNCONDITIONAL_MATCHLEN - UNCOMPRESSED_END - 1;
        let mut fetch: u64 = 0;
        if clvl == 2 {
            return Err(Error::Value("This version only supports level 1 and 3".into()));
        }
        let advance = |sp: usize, n: usize| (sp + n).min(end);
        while sp < end {
            if codeword == 1 {
                codeword = le(src, sp, 4);
                sp = advance(sp, 4);
                if dst.len() as i64 <= last_matchstart {
                    fetch = le(src, sp, if clvl == 1 { 3 } else { 4 });
                }
            }
            if codeword & 1 != 0 {
                codeword >>= 1;
                let offset: usize;
                let matchlen: usize;
                if clvl == 1 {
                    let hash = ((fetch >> 4) & 0xFFF) as usize;
                    offset = hashtable[hash];
                    if fetch & 0xF != 0 {
                        matchlen = (fetch & 0xF) as usize + 2;
                        sp = advance(sp, 2);
                    } else {
                        matchlen = *src.get(sp + 2).ok_or_else(index_error)? as usize;
                        sp = advance(sp, 3);
                    }
                } else {
                    let delta: u64;
                    if fetch & 3 == 0 {
                        delta = (fetch & 0xFF) >> 2;
                        matchlen = 3;
                        sp = advance(sp, 1);
                    } else if fetch & 2 == 0 {
                        delta = (fetch & 0xFFFF) >> 2;
                        matchlen = 3;
                        sp = advance(sp, 2);
                    } else if fetch & 1 == 0 {
                        delta = (fetch & 0xFFFF) >> 6;
                        matchlen = ((fetch >> 2) & 15) as usize + 3;
                        sp = advance(sp, 2);
                    } else if fetch & 127 != 3 {
                        delta = (fetch >> 7) & 0x1FFFF;
                        matchlen = ((fetch >> 2) & 0x1F) as usize + 2;
                        sp = advance(sp, 3);
                    } else {
                        delta = fetch >> 15;
                        matchlen = ((fetch >> 7) & 255) as usize + 3;
                        sp = advance(sp, 4);
                    }
                    offset = ((dst.len() as i64 - delta as i64) & 0xFFFF_FFFF) as usize;
                }
                for i in offset..offset + matchlen {
                    let b = *dst.get(i).ok_or_else(|| Error::Index("bytearray index out of range".into()))?;
                    dst.push(b);
                }
                if clvl == 1 {
                    fetch = le(&dst, (hashvalue + 1) as usize, 3);
                    while hashvalue < dst.len() as i64 - matchlen as i64 {
                        hashvalue += 1;
                        let hash = (((fetch >> 12) ^ fetch) & HASH_MASK) as usize;
                        hashtable[hash] = hashvalue as usize;
                        fetch = (fetch >> 8) & 0xFFFF;
                        if let Some(b) = dst.get(hashvalue as usize + 3) {
                            fetch |= (*b as u64) << 16;
                        }
                    }
                    fetch = le(src, sp, 3);
                } else {
                    fetch = le(src, sp, 4);
                }
                hashvalue = dst.len() as i64 - 1;
            } else if dst.len() as i64 <= last_matchstart {
                dst.push(*src.get(sp).ok_or_else(index_error)?);
                sp += 1;
                codeword >>= 1;
                if clvl == 1 {
                    while hashvalue < dst.len() as i64 - 3 {
                        let fetch2 = le(&dst, (hashvalue + 1) as usize, 3);
                        hashvalue += 1;
                        let hash = (((fetch2 >> 12) ^ fetch2) & HASH_MASK) as usize;
                        hashtable[hash] = hashvalue as usize;
                    }
                    fetch = (fetch >> 8) & 0xFFFF | (*src.get(sp + 2).ok_or_else(index_error)? as u64) << 16;
                } else {
                    fetch = (fetch >> 8) & 0xFFFF;
                    fetch |= (*src.get(sp + 2).ok_or_else(index_error)? as u64) << 16;
                    fetch |= (*src.get(sp + 3).ok_or_else(index_error)? as u64) << 24;
                }
            } else {
                while dst.len() as i64 <= size - 1 {
                    if codeword == 1 {
                        sp = advance(sp, 4);
                        codeword = 0x8000_0000;
                    }
                    dst.push(*src.get(sp).ok_or_else(index_error)?);
                    sp += 1;
                    codeword >>= 1;
                }
                break;
            }
        }
        if dst.len() as i64 != size {
            return Err(Error::Partial {
                message: format!(
                    "Header indicates decompressed size 0x{:X}, but 0x{:X} bytes were decompressed.",
                    size,
                    dst.len()
                ),
                partial: dst,
            });
        }
        out.emit(dst);
        Ok(())
    }
}
