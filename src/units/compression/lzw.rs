use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const INIT_BITS: i64 = 9;
const BITS: i64 = 0x10;
const CLEAR: i64 = 0x100;
const FIRST: i64 = 0x101;
const WSIZE: usize = 0x8000;

/// LZW decompression based on ancient Unix sources.
#[derive(Default)]
pub struct Lzw;

/// A port of `refinery.lib.fast.lzw.lzw_decompress`.
fn decompress(data: &[u8], maxbits: i64, block_mode: bool) -> Result<Vec<u8>> {
    if maxbits > BITS {
        return Err(Error::Value(format!("Compressed with {} bits; cannot handle file.", maxbits)));
    }
    let mut src = data;
    let maxmaxcode: i64 = 1 << maxbits;
    let mut tab_suffix = vec![0u8; WSIZE * 2];
    let mut tab_prefix = vec![0u16; 1 << BITS];
    for (i, entry) in tab_suffix.iter_mut().enumerate().take(256) {
        *entry = i as u8;
    }
    let mut n_bits = INIT_BITS;
    let mut maxcode: i64 = (1 << n_bits) - 1;
    let mut bitmask: i64 = (1 << n_bits) - 1;
    let mut oldcode: i64 = -1;
    let mut finchar: i64 = 0;
    let mut posbits: i64 = 0;
    let mut free_entry: i64 = if block_mode { FIRST } else { 0x100 };
    let mut out: Vec<u8> = Vec::with_capacity(data.len() * 3);
    let mut stack: Vec<u8> = Vec::new();
    let mut resetbuf = true;
    while resetbuf {
        resetbuf = false;
        let consumed = ((posbits >> 3) as usize).min(src.len());
        src = &src[consumed..];
        let src_len = src.len() as i64;
        posbits = 0;
        let inbits = (src_len << 3) - (n_bits - 1);
        while inbits > posbits {
            if free_entry > maxcode {
                let n = n_bits << 3;
                let p = posbits - 1;
                posbits = p + (n - (p + n) % n);
                n_bits += 1;
                maxcode = if n_bits == maxbits { maxmaxcode } else { (1 << n_bits) - 1 };
                bitmask = (1 << n_bits) - 1;
                resetbuf = true;
                break;
            }
            let i = (posbits >> 3) as usize;
            if i >= src.len() {
                break;
            }
            let b0 = src[i] as u32;
            let b1 = src.get(i + 1).copied().unwrap_or(0) as u32;
            let b2 = src.get(i + 2).copied().unwrap_or(0) as u32;
            let mut code = ((b0 | (b1 << 8) | (b2 << 16)) >> (posbits & 7)) as i64 & bitmask;
            posbits += n_bits;
            if oldcode == -1 {
                if code >= 256 {
                    return Err(Error::Value("corrupt input.".into()));
                }
                oldcode = code;
                finchar = oldcode;
                out.push(finchar as u8);
                continue;
            }
            if code == CLEAR && block_mode {
                for entry in tab_prefix.iter_mut().take(0x100) {
                    *entry = 0;
                }
                free_entry = FIRST - 1;
                let n = n_bits << 3;
                let p = posbits - 1;
                posbits = p + (n - (p + n) % n);
                n_bits = INIT_BITS;
                maxcode = (1 << n_bits) - 1;
                bitmask = (1 << n_bits) - 1;
                resetbuf = true;
                break;
            }
            let incode = code;
            stack.clear();
            if code >= free_entry {
                if code > free_entry {
                    return Err(Error::Partial { message: "corrupt input.".into(), partial: out });
                }
                stack.push(finchar as u8);
                code = oldcode;
            }
            while code >= 256 {
                stack.push(tab_suffix[code as usize]);
                code = tab_prefix[code as usize] as i64;
            }
            finchar = tab_suffix[code as usize] as i64;
            stack.push(finchar as u8);
            out.extend(stack.iter().rev());
            code = free_entry;
            if code < maxmaxcode {
                tab_prefix[code as usize] = oldcode as u16;
                tab_suffix[code as usize] = finchar as u8;
                free_entry = code + 1;
            }
            oldcode = incode;
        }
    }
    Ok(out)
}

impl Unit for Lzw {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let src = &data.data[..];
        let (maxbits, block_mode, raw) = if !src.starts_with(b"\x1F\x9D") {
            (BITS, true, src)
        } else {
            let Some(flags) = src.get(2) else {
                return Err(Error::Value("Unexpected end of buffer; attempted to read 1 bytes, but got only 0.".into()));
            };
            ((flags & 0x1F) as i64, flags & 0x80 != 0, &src[3..])
        };
        out.emit(decompress(raw, maxbits, block_mode)?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(b"\x1F\x9D") {
            Some(true)
        } else {
            None
        }
    }
}
