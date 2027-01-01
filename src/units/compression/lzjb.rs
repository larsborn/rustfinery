use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const MATCH_LEN: u32 = 6;
const MATCH_MIN: usize = 3;
const MATCH_MAX: usize = (1 << MATCH_LEN) + (MATCH_MIN - 1);
const OFFSET_MASK: u32 = (1 << (16 - MATCH_LEN)) - 1;
const LEMPEL_SIZE: usize = 0x1000;

/// LZJB compression and decompression.
#[derive(Default)]
pub struct Lzjb;

fn decompress(src: &[u8]) -> Result<Vec<u8>> {
    let end = src.len();
    let mut pos = 0usize;
    let mut dst: Vec<u8> = Vec::with_capacity(end * 3);
    while pos < end {
        let copy_byte = src[pos];
        pos += 1;
        if copy_byte == 0 {
            let copy_len = (end - pos).min(8);
            dst.extend_from_slice(&src[pos..pos + copy_len]);
            pos += copy_len;
            continue;
        }
        let mut mask: u8 = 1;
        while mask != 0 && pos < end {
            if copy_byte & mask == 0 {
                dst.push(src[pos]);
                pos += 1;
            } else {
                if dst.is_empty() {
                    return Err(Error::Value("copy requested against empty buffer".into()));
                }
                if pos + 1 >= end {
                    break;
                }
                let pair = (src[pos] as usize) << 8 | src[pos + 1] as usize;
                pos += 2;
                let match_len = (pair >> 10) + MATCH_MIN;
                let match_pos = pair & 0x3FF;
                if match_pos == 0 || match_pos > dst.len() {
                    return Err(Error::Value("invalid match offset".into()));
                }
                let start = dst.len() - match_pos;
                for k in 0..match_len {
                    let b = dst[start + k];
                    dst.push(b);
                }
            }
            mask <<= 1;
        }
    }
    Ok(dst)
}

fn compress(src: &[u8]) -> Vec<u8> {
    let length = src.len();
    let mut output: Vec<u8> = Vec::with_capacity(length);
    let mut lempel = vec![0u32; LEMPEL_SIZE];
    let mut copymask: u32 = 0x80;
    let mut position = 0usize;
    let mut copy_map = 0usize;
    while position < length {
        copymask <<= 1;
        if copymask >= 0x100 {
            copymask = 1;
            copy_map = output.len();
            output.push(0);
        }
        if position as i64 > length as i64 - MATCH_MAX as i64 {
            output.push(src[position]);
            position += 1;
            continue;
        }
        let mut hsh = ((src[position] as u32) << 16) + ((src[position + 1] as u32) << 8) + src[position + 2] as u32;
        hsh = hsh.wrapping_add(hsh >> 9);
        hsh = hsh.wrapping_add(hsh >> 5);
        let hsh = hsh as usize % LEMPEL_SIZE;
        let offset = (position as u32).wrapping_sub(lempel[hsh]) & OFFSET_MASK;
        lempel[hsh] = position as u32;
        let cpy = position - offset as usize;
        if cpy < position && src[position..position + 3] == src[cpy..cpy + 3] {
            output[copy_map] |= copymask as u8;
            let max_mlen = (length - position).min(MATCH_MAX);
            let mut mlen = MATCH_MIN;
            while mlen < max_mlen {
                if src[position + mlen] != src[cpy + mlen] {
                    break;
                }
                mlen += 1;
            }
            output.push((((mlen - MATCH_MIN) << (8 - MATCH_LEN)) as u32 | (offset >> 8)) as u8);
            output.push(offset as u8);
            position += mlen;
        } else {
            output.push(src[position]);
            position += 1;
        }
    }
    output
}

impl Unit for Lzjb {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(decompress(&data.data)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(compress(&data.data));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() < 3 {
            return Some(false);
        }
        let copy = data[0];
        let mut pos = 1;
        for bit in 0..8 {
            if pos >= data.len() {
                break;
            }
            if copy & (1 << bit) != 0 {
                if pos + 1 >= data.len() {
                    return Some(false);
                }
                let match_pos = ((data[pos] as usize & 0x03) << 8) | data[pos + 1] as usize;
                if match_pos == 0 {
                    return Some(false);
                }
                pos += 2;
            } else {
                pos += 1;
            }
        }
        None
    }
}
