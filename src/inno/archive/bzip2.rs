//! A copy of the bzip2 decoder of `src/units/compression/bz2.rs` that keeps the output of the
//! blocks that were decoded before the data ended or failed, as `BZ2Decompressor` returns it.
//! The decoder there returns no output in that case and is private apart from that function.

#![allow(clippy::all)]

#[path = "../../units/compression/bz2_rand.rs"]
mod bz2_rand;

use bz2_rand::RNUMS;

const RUNA: u16 = 0;
const RUNB: u16 = 1;
const G_SIZE: usize = 50;
const N_GROUPS: usize = 6;
const MAX_ALPHA: usize = 258;
const MAX_SELECTORS: usize = 2 + 900000 / G_SIZE;

fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (k, entry) in table.iter_mut().enumerate() {
        let mut c = (k as u32) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04C1_1DB7 } else { c << 1 };
        }
        *entry = c;
    }
    table
}

// ---------------------------------------------------------------------------------------------
// decompression
// ---------------------------------------------------------------------------------------------

/// Why decoding stopped: the input ended, or it is not a valid stream.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Stop {
    Eof,
    Data,
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn bits(&mut self, n: usize) -> std::result::Result<u32, Stop> {
        // The library reads whole bytes; a value is available when its last bit is.
        if self.pos + n > self.data.len() * 8 {
            self.pos = self.data.len() * 8;
            return Err(Stop::Eof);
        }
        let mut value = 0u32;
        for _ in 0..n {
            let bit = (self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1;
            value = value << 1 | bit as u32;
            self.pos += 1;
        }
        Ok(value)
    }

    fn byte(&mut self) -> std::result::Result<u8, Stop> {
        self.bits(8).map(|b| b as u8)
    }
}

/// Decodes one bzip2 stream from the start of the data. Returns the output and the number of
/// input bytes that the stream occupies.
fn decode_into(data: &[u8], out: &mut Vec<u8>) -> std::result::Result<usize, Stop> {
    let crc = crc_table();
    let mut r = BitReader { data, pos: 0 };
    for magic in [b'B', b'Z', b'h'] {
        if r.byte()? != magic {
            return Err(Stop::Data);
        }
    }
    let level = r.byte()?;
    if !(b'1'..=b'9').contains(&level) {
        return Err(Stop::Data);
    }
    let block_max = 100000 * (level - b'0') as usize;
    let mut combined = 0u32;
    let mut tt: Vec<u32> = Vec::new();
    loop {
        let first = r.byte()?;
        if first == 0x17 {
            for magic in [0x72, 0x45, 0x38, 0x50, 0x90] {
                if r.byte()? != magic {
                    return Err(Stop::Data);
                }
            }
            let mut stored = 0u32;
            for _ in 0..4 {
                stored = stored << 8 | r.byte()? as u32;
            }
            if stored != combined {
                return Err(Stop::Data);
            }
            return Ok((r.pos + 7) / 8);
        }
        if first != 0x31 {
            return Err(Stop::Data);
        }
        for magic in [0x41, 0x59, 0x26, 0x53, 0x59] {
            if r.byte()? != magic {
                return Err(Stop::Data);
            }
        }
        let mut stored_crc = 0u32;
        for _ in 0..4 {
            stored_crc = stored_crc << 8 | r.byte()? as u32;
        }
        let randomised = r.bits(1)? != 0;
        let mut orig_ptr = 0usize;
        for _ in 0..3 {
            orig_ptr = orig_ptr << 8 | r.byte()? as usize;
        }
        if orig_ptr > 10 + block_max {
            return Err(Stop::Data);
        }
        // mapping table
        let mut in_use16 = [false; 16];
        for item in in_use16.iter_mut() {
            *item = r.bits(1)? != 0;
        }
        let mut seq_to_unseq = [0u8; 256];
        let mut n_in_use = 0usize;
        for i in 0..16 {
            if in_use16[i] {
                for j in 0..16 {
                    if r.bits(1)? != 0 {
                        seq_to_unseq[n_in_use] = (i * 16 + j) as u8;
                        n_in_use += 1;
                    }
                }
            }
        }
        if n_in_use == 0 {
            return Err(Stop::Data);
        }
        let alpha_size = n_in_use + 2;
        // selectors
        let n_groups = r.bits(3)? as usize;
        if !(2..=N_GROUPS).contains(&n_groups) {
            return Err(Stop::Data);
        }
        let mut n_selectors = r.bits(15)? as usize;
        if n_selectors < 1 {
            return Err(Stop::Data);
        }
        let mut selector_mtf = Vec::with_capacity(n_selectors.min(MAX_SELECTORS));
        for i in 0..n_selectors {
            let mut j = 0usize;
            loop {
                if r.bits(1)? == 0 {
                    break;
                }
                j += 1;
                if j >= n_groups {
                    return Err(Stop::Data);
                }
            }
            // Since version 1.0.8, selectors beyond the maximum are read and discarded.
            if i < MAX_SELECTORS {
                selector_mtf.push(j as u8);
            }
        }
        if n_selectors > MAX_SELECTORS {
            n_selectors = MAX_SELECTORS;
        }
        let mut selector = vec![0u8; n_selectors];
        {
            let mut pos = [0u8, 1, 2, 3, 4, 5];
            for i in 0..n_selectors {
                let v = selector_mtf[i] as usize;
                let tmp = pos[v];
                for k in (1..=v).rev() {
                    pos[k] = pos[k - 1];
                }
                pos[0] = tmp;
                selector[i] = tmp;
            }
        }
        // coding tables
        let mut len = [[0u8; MAX_ALPHA]; N_GROUPS];
        for table in len.iter_mut().take(n_groups) {
            let mut curr = r.bits(5)? as i32;
            for item in table.iter_mut().take(alpha_size) {
                loop {
                    if !(1..=20).contains(&curr) {
                        return Err(Stop::Data);
                    }
                    if r.bits(1)? == 0 {
                        break;
                    }
                    if r.bits(1)? == 0 {
                        curr += 1;
                    } else {
                        curr -= 1;
                    }
                }
                *item = curr as u8;
            }
        }
        let mut limit = [[0i32; MAX_ALPHA]; N_GROUPS];
        let mut base = [[0i32; MAX_ALPHA]; N_GROUPS];
        let mut perm = [[0u16; MAX_ALPHA]; N_GROUPS];
        let mut min_lens = [0usize; N_GROUPS];
        for t in 0..n_groups {
            let mut min_len = 32usize;
            let mut max_len = 0usize;
            for i in 0..alpha_size {
                max_len = max_len.max(len[t][i] as usize);
                min_len = min_len.min(len[t][i] as usize);
            }
            let mut pp = 0;
            for i in min_len..=max_len {
                for j in 0..alpha_size {
                    if len[t][j] as usize == i {
                        perm[t][pp] = j as u16;
                        pp += 1;
                    }
                }
            }
            for i in 0..alpha_size {
                base[t][len[t][i] as usize + 1] += 1;
            }
            for i in 1..23 {
                base[t][i] += base[t][i - 1];
            }
            let mut vec = 0i32;
            for i in min_len..=max_len {
                vec += base[t][i + 1] - base[t][i];
                limit[t][i] = vec - 1;
                vec <<= 1;
            }
            for i in min_len + 1..=max_len {
                base[t][i] = ((limit[t][i - 1] + 1) << 1) - base[t][i];
            }
            min_lens[t] = min_len;
        }
        // the MTF values
        let eob = (n_in_use + 1) as u16;
        let mut group_no: isize = -1;
        let mut group_pos = 0usize;
        let mut table = 0usize;
        let mut unzftab = [0usize; 256];
        let mut mtf: Vec<u8> = (0..=255).collect();
        tt.clear();
        macro_rules! next_symbol {
            () => {{
                if group_pos == 0 {
                    group_no += 1;
                    if group_no >= n_selectors as isize {
                        return Err(Stop::Data);
                    }
                    group_pos = G_SIZE;
                    table = selector[group_no as usize] as usize;
                }
                group_pos -= 1;
                let mut zn = min_lens[table];
                let mut zvec = r.bits(zn)? as i32;
                loop {
                    if zn > 20 {
                        return Err(Stop::Data);
                    }
                    if zvec <= limit[table][zn] {
                        break;
                    }
                    zn += 1;
                    zvec = zvec << 1 | r.bits(1)? as i32;
                }
                let index = zvec - base[table][zn];
                if index < 0 || index >= MAX_ALPHA as i32 {
                    return Err(Stop::Data);
                }
                perm[table][index as usize]
            }};
        }
        let mut symbol = next_symbol!();
        loop {
            if symbol == eob {
                break;
            }
            if symbol == RUNA || symbol == RUNB {
                let mut es: i64 = -1;
                let mut n: i64 = 1;
                loop {
                    if n >= 2 * 1024 * 1024 {
                        return Err(Stop::Data);
                    }
                    es += if symbol == RUNA { n } else { 2 * n };
                    n *= 2;
                    symbol = next_symbol!();
                    if symbol != RUNA && symbol != RUNB {
                        break;
                    }
                }
                es += 1;
                let uc = seq_to_unseq[mtf[0] as usize];
                unzftab[uc as usize] += es as usize;
                if tt.len() + es as usize > block_max {
                    return Err(Stop::Data);
                }
                tt.resize(tt.len() + es as usize, uc as u32);
            } else {
                if tt.len() >= block_max {
                    return Err(Stop::Data);
                }
                let nn = symbol as usize - 1;
                let value = mtf.remove(nn);
                mtf.insert(0, value);
                let uc = seq_to_unseq[value as usize];
                unzftab[uc as usize] += 1;
                tt.push(uc as u32);
                symbol = next_symbol!();
            }
        }
        let nblock = tt.len();
        if orig_ptr >= nblock {
            return Err(Stop::Data);
        }
        let mut cftab = [0usize; 257];
        for i in 1..=256 {
            cftab[i] = cftab[i - 1] + unzftab[i - 1];
        }
        for i in 0..nblock {
            let uc = (tt[i] & 0xFF) as usize;
            tt[cftab[uc]] |= (i as u32) << 8;
            cftab[uc] += 1;
        }
        // output with the run length decoding
        let mut t_pos = tt[orig_ptr] >> 8;
        let mut r_to_go = 0i32;
        let mut r_pos = 0usize;
        let mut block_crc = 0xFFFF_FFFFu32;
        let mut run = 0usize;
        let mut previous = 256u32;
        let mut k = 0usize;
        let start = out.len();
        while k < nblock {
            let entry = tt[t_pos as usize];
            let mut ch = entry & 0xFF;
            t_pos = entry >> 8;
            k += 1;
            if randomised {
                if r_to_go == 0 {
                    r_to_go = RNUMS[r_pos] as i32;
                    r_pos = (r_pos + 1) % 512;
                }
                r_to_go -= 1;
                if r_to_go == 1 {
                    ch ^= 1;
                }
            }
            if run == 4 {
                out.resize(out.len() + ch as usize, previous as u8);
                run = 0;
                previous = 256;
                continue;
            }
            if ch == previous {
                run += 1;
            } else {
                run = 1;
                previous = ch;
            }
            out.push(ch as u8);
        }
        for b in &out[start..] {
            block_crc = (block_crc << 8) ^ crc[((block_crc >> 24) as u8 ^ *b) as usize];
        }
        block_crc = !block_crc;
        if block_crc != stored_crc {
            return Err(Stop::Data);
        }
        combined = combined.rotate_left(1) ^ block_crc;
    }
}

/// Decodes all the streams in the data like `bz2.decompress` of Python does: data after the

/// Decodes one stream: the output so far and why decoding stopped, if it did not end normally.
pub fn decompress_partial(data: &[u8]) -> (Vec<u8>, Option<Stop>) {
    let mut out = Vec::new();
    match decode_into(data, &mut out) {
        Ok(_) => (out, None),
        Err(stop) => (out, Some(stop)),
    }
}
