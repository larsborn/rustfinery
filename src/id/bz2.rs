//! The trace of a bzip2 stream: what `bz2.BZ2Decompressor` of Python returns when the stream is
//! fed to it in small pieces, see `inflate.rs`. The decoder follows libbzip2 1.0.8, which
//! delivers a block of output once the last bit of the block has been read and fails on the
//! checksum of a block in the same call.

use super::bz2_rand::RNUMS;
use super::inflate::Trace;

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}

enum Stop {
    Starved,
    Invalid,
}

type Step<T> = Result<T, Stop>;

impl Bits<'_> {
    fn bits(&mut self, count: usize) -> Step<u32> {
        if self.pos + count > self.data.len() * 8 {
            self.pos = self.data.len() * 8;
            return Err(Stop::Starved);
        }
        let mut value = 0u32;
        for k in 0..count {
            let p = self.pos + k;
            value = value << 1 | (self.data[p >> 3] >> (7 - (p & 7))) as u32 & 1;
        }
        self.pos += count;
        Ok(value)
    }

    fn byte(&mut self) -> Step<u8> {
        Ok(self.bits(8)? as u8)
    }

    fn consumed(&self) -> usize {
        self.pos.div_ceil(8)
    }
}

const MAX_CODE_LEN: usize = 23;
const MAX_ALPHA_SIZE: usize = 258;
const MAX_SELECTORS: usize = 18002;

fn crc_table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (index, entry) in table.iter_mut().enumerate() {
            let mut value = (index as u32) << 24;
            for _ in 0..8 {
                value = if value & 0x8000_0000 != 0 { value << 1 ^ 0x04C1_1DB7 } else { value << 1 };
            }
            *entry = value;
        }
        table
    })
}

struct Tables {
    limit: [i32; MAX_CODE_LEN],
    base: [i32; MAX_CODE_LEN],
    perm: [i32; MAX_ALPHA_SIZE],
    min_len: usize,
}

/// `BZ2_hbCreateDecodeTables`.
fn decode_tables(length: &[u8], alpha_size: usize) -> Tables {
    let min_len = length[..alpha_size].iter().copied().min().unwrap_or(32).min(32) as usize;
    let max_len = length[..alpha_size].iter().copied().max().unwrap_or(0) as usize;
    let mut tables = Tables { limit: [0; MAX_CODE_LEN], base: [0; MAX_CODE_LEN], perm: [0; MAX_ALPHA_SIZE], min_len };
    let mut pp = 0;
    for i in min_len..=max_len {
        for (j, l) in length[..alpha_size].iter().enumerate() {
            if *l as usize == i {
                tables.perm[pp] = j as i32;
                pp += 1;
            }
        }
    }
    for l in &length[..alpha_size] {
        tables.base[*l as usize + 1] += 1;
    }
    for i in 1..MAX_CODE_LEN {
        tables.base[i] += tables.base[i - 1];
    }
    let mut vec = 0i32;
    for i in min_len..=max_len {
        vec += tables.base[i + 1] - tables.base[i];
        tables.limit[i] = vec - 1;
        vec <<= 1;
    }
    for i in min_len + 1..=max_len {
        tables.base[i] = ((tables.limit[i - 1] + 1) << 1) - tables.base[i];
    }
    tables
}

/// Reads one block behind its magic number and returns its decoded content and the checksum
/// that is stored for it.
fn block(bits: &mut Bits, level: usize) -> Step<(Vec<u8>, u32)> {
    let stored_crc = bits.bits(32)?;
    let randomised = bits.bits(1)? == 1;
    let orig_ptr = bits.bits(24)? as usize;
    if orig_ptr > 10 + 100_000 * level {
        return Err(Stop::Invalid);
    }
    // the bytes that occur in the block
    let mut in_use16 = [false; 16];
    for used in in_use16.iter_mut() {
        *used = bits.bits(1)? == 1;
    }
    let mut seq_to_unseq = Vec::with_capacity(256);
    for (i, used) in in_use16.iter().enumerate() {
        if *used {
            for j in 0..16 {
                if bits.bits(1)? == 1 {
                    seq_to_unseq.push((i * 16 + j) as u8);
                }
            }
        }
    }
    let n_in_use = seq_to_unseq.len();
    if n_in_use == 0 {
        return Err(Stop::Invalid);
    }
    let alpha_size = n_in_use + 2;
    // the selectors
    let n_groups = bits.bits(3)? as usize;
    if !(2..=6).contains(&n_groups) {
        return Err(Stop::Invalid);
    }
    let mut n_selectors = bits.bits(15)? as usize;
    if n_selectors < 1 {
        return Err(Stop::Invalid);
    }
    let mut selector_mtf = Vec::with_capacity(n_selectors.min(MAX_SELECTORS));
    for i in 0..n_selectors {
        let mut j = 0u8;
        while bits.bits(1)? == 1 {
            j += 1;
            if j as usize >= n_groups {
                return Err(Stop::Invalid);
            }
        }
        if i < MAX_SELECTORS {
            selector_mtf.push(j);
        }
    }
    n_selectors = n_selectors.min(MAX_SELECTORS);
    let mut pos: Vec<u8> = (0..n_groups as u8).collect();
    let mut selector = Vec::with_capacity(n_selectors);
    for v in &selector_mtf {
        let v = *v as usize;
        let tmp = pos[v];
        pos.copy_within(0..v, 1);
        pos[0] = tmp;
        selector.push(tmp);
    }
    // the coding tables
    let mut tables = Vec::with_capacity(n_groups);
    for _ in 0..n_groups {
        let mut length = [0u8; MAX_ALPHA_SIZE];
        let mut curr = bits.bits(5)? as i32;
        for l in length.iter_mut().take(alpha_size) {
            loop {
                if !(1..=20).contains(&curr) {
                    return Err(Stop::Invalid);
                }
                if bits.bits(1)? == 0 {
                    break;
                }
                if bits.bits(1)? == 0 {
                    curr += 1;
                } else {
                    curr -= 1;
                }
            }
            *l = curr as u8;
        }
        tables.push(decode_tables(&length, alpha_size));
    }
    // the symbols
    let eob = n_in_use + 1;
    let nblock_max = 100_000 * level;
    let mut yy: Vec<u8> = (0..=255u8).collect();
    let mut tt: Vec<u32> = Vec::new();
    let mut unzftab = [0u32; 256];
    let mut group_no = 0usize;
    let mut group_pos = 0usize;
    let mut table = &tables[0];
    let mut symbol = |bits: &mut Bits| -> Step<usize> {
        if group_pos == 0 {
            if group_no >= n_selectors {
                return Err(Stop::Invalid);
            }
            table = &tables[selector[group_no] as usize];
            group_no += 1;
            group_pos = 50;
        }
        group_pos -= 1;
        let mut zn = table.min_len;
        let mut zvec = bits.bits(zn)? as i32;
        loop {
            if zn > 20 {
                return Err(Stop::Invalid);
            }
            if zvec <= table.limit[zn] {
                break;
            }
            zn += 1;
            zvec = zvec << 1 | bits.bits(1)? as i32;
        }
        let index = zvec - table.base[zn];
        if !(0..MAX_ALPHA_SIZE as i32).contains(&index) {
            return Err(Stop::Invalid);
        }
        Ok(table.perm[index as usize] as usize)
    };
    let mut next = symbol(bits)?;
    loop {
        if next == eob {
            break;
        }
        if next <= 1 {
            // a run of the byte at the front
            let mut es: i64 = -1;
            let mut n: i64 = 1;
            loop {
                if n >= 0x200000 {
                    return Err(Stop::Invalid);
                }
                es += if next == 0 { n } else { 2 * n };
                n *= 2;
                next = symbol(bits)?;
                if next > 1 {
                    break;
                }
            }
            es += 1;
            let uc = seq_to_unseq[yy[0] as usize];
            unzftab[uc as usize] += es as u32;
            if tt.len() as i64 + es > nblock_max as i64 {
                return Err(Stop::Invalid);
            }
            tt.resize(tt.len() + es as usize, uc as u32);
            continue;
        }
        if tt.len() >= nblock_max {
            return Err(Stop::Invalid);
        }
        let nn = next - 1;
        if nn >= yy.len() {
            return Err(Stop::Invalid);
        }
        let front = yy[nn];
        yy.copy_within(0..nn, 1);
        yy[0] = front;
        // The table of the bytes in use has no entry for a position behind them; libbzip2
        // reads a stale byte there, zero in a fresh decoder.
        let uc = seq_to_unseq.get(front as usize).copied().unwrap_or(0);
        unzftab[uc as usize] += 1;
        tt.push(uc as u32);
        next = symbol(bits)?;
    }
    let nblock = tt.len();
    if orig_ptr >= nblock {
        return Err(Stop::Invalid);
    }
    // the inverse Burrows-Wheeler transform
    let mut cftab = [0u32; 257];
    for i in 1..=256 {
        cftab[i] = cftab[i - 1] + unzftab[i - 1];
    }
    for i in 0..nblock {
        let uc = (tt[i] & 0xFF) as usize;
        tt[cftab[uc] as usize] |= (i as u32) << 8;
        cftab[uc] += 1;
    }
    let mut t_pos = (tt[orig_ptr] >> 8) as usize;
    let mut used = 0usize;
    let (mut r_to_go, mut r_pos) = (0i32, 0usize);
    let mut get = |used: &mut usize| -> Step<u8> {
        let Some(entry) = tt.get(t_pos) else { return Err(Stop::Invalid) };
        let mut byte = (entry & 0xFF) as u8;
        t_pos = (entry >> 8) as usize;
        *used += 1;
        if randomised {
            if r_to_go == 0 {
                r_to_go = RNUMS[r_pos] as i32;
                r_pos = (r_pos + 1) % 512;
            }
            r_to_go -= 1;
            byte ^= (r_to_go == 1) as u8;
        }
        Ok(byte)
    };
    // the run-length decoding of the first stage
    let mut out = Vec::with_capacity(nblock);
    let mut k0 = get(&mut used)?;
    loop {
        if used == nblock + 1 {
            break;
        }
        if used > nblock + 1 {
            return Err(Stop::Invalid);
        }
        let ch = k0;
        let mut run = 1usize;
        let mut done = false;
        loop {
            let k1 = get(&mut used)?;
            if used == nblock + 1 {
                done = true;
                break;
            }
            if k1 != ch {
                k0 = k1;
                break;
            }
            run += 1;
            if run == 4 {
                let k1 = get(&mut used)?;
                run = k1 as usize + 4;
                k0 = get(&mut used)?;
                break;
            }
        }
        out.resize(out.len() + run, ch);
        if done {
            break;
        }
    }
    Ok((out, stored_crc))
}

fn stream(bits: &mut Bits, trace: &mut Trace) -> Step<()> {
    for expected in [b'B', b'Z', b'h'] {
        if bits.byte()? != expected {
            return Err(Stop::Invalid);
        }
    }
    let level = bits.byte()?;
    if !(b'1'..=b'9').contains(&level) {
        return Err(Stop::Invalid);
    }
    let level = (level - b'0') as usize;
    let table = crc_table();
    let mut combined = 0u32;
    loop {
        let first = bits.byte()?;
        let magic: &[u8] = match first {
            0x17 => &[0x72, 0x45, 0x38, 0x50, 0x90],
            0x31 => &[0x41, 0x59, 0x26, 0x53, 0x59],
            _ => return Err(Stop::Invalid),
        };
        for expected in magic {
            if bits.byte()? != *expected {
                return Err(Stop::Invalid);
            }
        }
        if first == 0x17 {
            if bits.bits(32)? != combined {
                return Err(Stop::Invalid);
            }
            trace.end = Some(bits.consumed());
            return Ok(());
        }
        let (content, stored) = block(bits, level)?;
        let mut crc = 0xFFFF_FFFFu32;
        for byte in &content {
            crc = crc << 8 ^ table[(crc >> 24) as usize ^ *byte as usize];
        }
        let crc = !crc;
        if crc != stored {
            return Err(Stop::Invalid);
        }
        combined = (combined << 1 | combined >> 31) ^ crc;
        trace.out.extend_from_slice(&content);
        let at = bits.consumed();
        trace.mark(at);
        if trace.satisfied(at) {
            return Err(Stop::Starved);
        }
    }
}

/// The output of `bz2.BZ2Decompressor` when the data is fed to it in pieces of `chunk` bytes
/// until a piece fails or `maximum` bytes have been collected.
pub(super) fn bz2_peek(data: &[u8], chunk: usize, maximum: usize) -> Vec<u8> {
    let mut trace = Trace::new(chunk, maximum);
    let mut bits = Bits { data, pos: 0 };
    if let Err(Stop::Invalid) = stream(&mut bits, &mut trace) {
        trace.error = Some(bits.consumed().max(1));
    }
    trace.replay(data.len(), true).to_vec()
}
