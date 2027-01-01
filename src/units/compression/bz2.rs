//! BZip2: a port of the block coder of libbz2, so that the compressed output is the same.

use super::bz2_rand::RNUMS;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// BZip2 compression and decompression.
#[derive(Default)]
pub struct Bz2;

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
pub fn decompress_stream(data: &[u8]) -> std::result::Result<(Vec<u8>, usize), Stop> {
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
    let mut out = Vec::new();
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
            return Ok((out, (r.pos + 7) / 8));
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
/// first stream that is not a stream is ignored, but a stream that ends early is an error.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    let mut rest = data;
    let mut first = true;
    while !rest.is_empty() {
        match decompress_stream(rest) {
            Ok((out, used)) => {
                result.extend_from_slice(&out);
                rest = &rest[used..];
            }
            Err(Stop::Data) => {
                if first {
                    return Err(Error::Io("Invalid data stream".into()));
                }
                break;
            }
            Err(Stop::Eof) => {
                return Err(Error::Value("Compressed data ended before the end-of-stream marker was reached".into()));
            }
        }
        first = false;
    }
    Ok(result)
}

// ---------------------------------------------------------------------------------------------
// compression
// ---------------------------------------------------------------------------------------------

struct BitWriter {
    out: Vec<u8>,
    buffer: u64,
    live: u32,
}

impl BitWriter {
    fn put(&mut self, n: u32, value: u32) {
        self.buffer = self.buffer << n | value as u64;
        self.live += n;
        while self.live >= 8 {
            self.live -= 8;
            self.out.push((self.buffer >> self.live) as u8);
        }
        self.buffer &= (1u64 << self.live) - 1;
    }

    fn byte(&mut self, value: u8) {
        self.put(8, value as u32);
    }

    fn u32(&mut self, value: u32) {
        for shift in [24, 16, 8, 0] {
            self.put(8, (value >> shift) & 0xFF);
        }
    }

    fn finish(&mut self) {
        if self.live > 0 {
            let pad = 8 - self.live;
            self.put(pad, 0);
        }
    }
}

fn fallback_simple_sort(fmap: &mut [u32], eclass: &[u32], lo: i32, hi: i32) {
    if lo == hi {
        return;
    }
    if hi - lo > 3 {
        let mut i = hi - 4;
        while i >= lo {
            let tmp = fmap[i as usize];
            let ec_tmp = eclass[tmp as usize];
            let mut j = i + 4;
            while j <= hi && ec_tmp > eclass[fmap[j as usize] as usize] {
                fmap[(j - 4) as usize] = fmap[j as usize];
                j += 4;
            }
            fmap[(j - 4) as usize] = tmp;
            i -= 1;
        }
    }
    let mut i = hi - 1;
    while i >= lo {
        let tmp = fmap[i as usize];
        let ec_tmp = eclass[tmp as usize];
        let mut j = i + 1;
        while j <= hi && ec_tmp > eclass[fmap[j as usize] as usize] {
            fmap[(j - 1) as usize] = fmap[j as usize];
            j += 1;
        }
        fmap[(j - 1) as usize] = tmp;
        i -= 1;
    }
}

fn fallback_qsort3(fmap: &mut [u32], eclass: &[u32], lo_start: i32, hi_start: i32) {
    let mut stack: Vec<(i32, i32)> = vec![(lo_start, hi_start)];
    let mut r: u32 = 0;
    while let Some((lo, hi)) = stack.pop() {
        if hi - lo < 10 {
            fallback_simple_sort(fmap, eclass, lo, hi);
            continue;
        }
        r = (r * 7621 + 1) % 32768;
        let med = match r % 3 {
            0 => eclass[fmap[lo as usize] as usize],
            1 => eclass[fmap[((lo + hi) >> 1) as usize] as usize],
            _ => eclass[fmap[hi as usize] as usize],
        } as i64;
        let mut un_lo = lo;
        let mut lt_lo = lo;
        let mut un_hi = hi;
        let mut gt_hi = hi;
        loop {
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = eclass[fmap[un_lo as usize] as usize] as i64 - med;
                if n == 0 {
                    fmap.swap(un_lo as usize, lt_lo as usize);
                    lt_lo += 1;
                    un_lo += 1;
                    continue;
                }
                if n > 0 {
                    break;
                }
                un_lo += 1;
            }
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = eclass[fmap[un_hi as usize] as usize] as i64 - med;
                if n == 0 {
                    fmap.swap(un_hi as usize, gt_hi as usize);
                    gt_hi -= 1;
                    un_hi -= 1;
                    continue;
                }
                if n < 0 {
                    break;
                }
                un_hi -= 1;
            }
            if un_lo > un_hi {
                break;
            }
            fmap.swap(un_lo as usize, un_hi as usize);
            un_lo += 1;
            un_hi -= 1;
        }
        if gt_hi < lt_lo {
            continue;
        }
        let vswap = |fmap: &mut [u32], mut p1: i32, mut p2: i32, mut n: i32| {
            while n > 0 {
                fmap.swap(p1 as usize, p2 as usize);
                p1 += 1;
                p2 += 1;
                n -= 1;
            }
        };
        let n = (lt_lo - lo).min(un_lo - lt_lo);
        vswap(fmap, lo, un_lo - n, n);
        let m = (hi - gt_hi).min(gt_hi - un_hi);
        vswap(fmap, un_lo, hi - m + 1, m);
        let n = lo + un_lo - lt_lo - 1;
        let m = hi - (gt_hi - un_hi) + 1;
        if n - lo > hi - m {
            stack.push((lo, n));
            stack.push((m, hi));
        } else {
            stack.push((m, hi));
            stack.push((lo, n));
        }
    }
}

/// The sorting algorithm that libbz2 uses for small and for repetitive blocks. Where rotations
/// of the block are equal, their order is whatever this algorithm leaves, so it is ported as is.
fn fallback_sort(block: &[u8]) -> Vec<u32> {
    let nblock = block.len();
    let mut fmap = vec![0u32; nblock];
    let mut eclass = vec![0u32; nblock];
    let mut ftab = [0i32; 257];
    for b in block {
        ftab[*b as usize] += 1;
    }
    for i in 1..257 {
        ftab[i] += ftab[i - 1];
    }
    for (i, b) in block.iter().enumerate() {
        let j = *b as usize;
        let k = ftab[j] - 1;
        ftab[j] = k;
        fmap[k as usize] = i as u32;
    }
    let mut bhtab = vec![0u32; 4 + (nblock + 64) / 32];
    macro_rules! set_bh {
        ($z:expr) => {
            bhtab[($z as usize) >> 5] |= 1u32 << (($z as usize) & 31)
        };
    }
    macro_rules! isset_bh {
        ($z:expr) => {
            bhtab[($z as usize) >> 5] & (1u32 << (($z as usize) & 31)) != 0
        };
    }
    for i in 0..256 {
        set_bh!(ftab[i]);
    }
    for i in 0..32 {
        set_bh!(nblock + 2 * i);
        bhtab[(nblock + 2 * i + 1) >> 5] &= !(1u32 << ((nblock + 2 * i + 1) & 31));
    }
    let nb = nblock as i32;
    let mut h: i32 = 1;
    loop {
        let mut j = 0i32;
        for i in 0..nb {
            if isset_bh!(i) {
                j = i;
            }
            let mut k = fmap[i as usize] as i32 - h;
            if k < 0 {
                k += nb;
            }
            eclass[k as usize] = j as u32;
        }
        let mut not_done = 0;
        let mut r: i32 = -1;
        loop {
            let mut k = r + 1;
            while isset_bh!(k) && (k & 31) != 0 {
                k += 1;
            }
            if isset_bh!(k) {
                while bhtab[(k as usize) >> 5] == 0xFFFF_FFFF {
                    k += 32;
                }
                while isset_bh!(k) {
                    k += 1;
                }
            }
            let l = k - 1;
            if l >= nb {
                break;
            }
            while !isset_bh!(k) && (k & 31) != 0 {
                k += 1;
            }
            if !isset_bh!(k) {
                while bhtab[(k as usize) >> 5] == 0 {
                    k += 32;
                }
                while !isset_bh!(k) {
                    k += 1;
                }
            }
            r = k - 1;
            if r >= nb {
                break;
            }
            if r > l {
                not_done += r - l + 1;
                fallback_qsort3(&mut fmap, &eclass, l, r);
                let mut cc: i64 = -1;
                for i in l..=r {
                    let cc1 = eclass[fmap[i as usize] as usize] as i64;
                    if cc != cc1 {
                        set_bh!(i);
                        cc = cc1;
                    }
                }
            }
        }
        h = h.saturating_mul(2);
        if h > nb || not_done == 0 {
            break;
        }
    }
    fmap
}

fn make_code_lengths(len: &mut [u8], freq: &[i32], alpha_size: usize, max_len: i32) {
    let mut heap = [0i32; MAX_ALPHA + 2];
    let mut weight = [0i32; MAX_ALPHA * 2];
    let mut parent = [0i32; MAX_ALPHA * 2];
    for i in 0..alpha_size {
        weight[i + 1] = (if freq[i] == 0 { 1 } else { freq[i] }) << 8;
    }
    loop {
        let mut n_nodes = alpha_size;
        let mut n_heap = 0usize;
        heap[0] = 0;
        weight[0] = 0;
        parent[0] = -2;
        macro_rules! upheap {
            ($z:expr) => {{
                let mut zz = $z;
                let tmp = heap[zz];
                while weight[tmp as usize] < weight[heap[zz >> 1] as usize] {
                    heap[zz] = heap[zz >> 1];
                    zz >>= 1;
                }
                heap[zz] = tmp;
            }};
        }
        macro_rules! downheap {
            ($z:expr) => {{
                let mut zz: usize = $z;
                let tmp = heap[zz];
                loop {
                    let mut yy = zz << 1;
                    if yy > n_heap {
                        break;
                    }
                    if yy < n_heap && weight[heap[yy + 1] as usize] < weight[heap[yy] as usize] {
                        yy += 1;
                    }
                    if weight[tmp as usize] < weight[heap[yy] as usize] {
                        break;
                    }
                    heap[zz] = heap[yy];
                    zz = yy;
                }
                heap[zz] = tmp;
            }};
        }
        for i in 1..=alpha_size {
            parent[i] = -1;
            n_heap += 1;
            heap[n_heap] = i as i32;
            upheap!(n_heap);
        }
        while n_heap > 1 {
            let n1 = heap[1] as usize;
            heap[1] = heap[n_heap];
            n_heap -= 1;
            downheap!(1);
            let n2 = heap[1] as usize;
            heap[1] = heap[n_heap];
            n_heap -= 1;
            downheap!(1);
            n_nodes += 1;
            parent[n1] = n_nodes as i32;
            parent[n2] = n_nodes as i32;
            let (w1, w2) = (weight[n1] as u32, weight[n2] as u32);
            weight[n_nodes] = ((w1 & 0xFFFF_FF00).wrapping_add(w2 & 0xFFFF_FF00) | (1 + (w1 & 0xFF).max(w2 & 0xFF))) as i32;
            parent[n_nodes] = -1;
            n_heap += 1;
            heap[n_heap] = n_nodes as i32;
            upheap!(n_heap);
        }
        let mut too_long = false;
        for i in 1..=alpha_size {
            let mut j = 0;
            let mut k = i;
            while parent[k] >= 0 {
                k = parent[k] as usize;
                j += 1;
            }
            len[i - 1] = j as u8;
            if j > max_len {
                too_long = true;
            }
        }
        if !too_long {
            break;
        }
        for i in 1..=alpha_size {
            let j = 1 + (weight[i] >> 8) / 2;
            weight[i] = j << 8;
        }
    }
}

struct Compressor {
    w: BitWriter,
    crc: [u32; 256],
    block: Vec<u8>,
    in_use: [bool; 256],
    block_crc: u32,
    combined_crc: u32,
    block_no: u32,
    block_max: usize,
    level: u8,
    state_ch: u32,
    state_len: u32,
}

impl Compressor {
    fn update_crc(&mut self, ch: u8) {
        self.block_crc = (self.block_crc << 8) ^ self.crc[((self.block_crc >> 24) as u8 ^ ch) as usize];
    }

    fn add_pair(&mut self) {
        let ch = self.state_ch as u8;
        for _ in 0..self.state_len {
            self.update_crc(ch);
        }
        self.in_use[ch as usize] = true;
        match self.state_len {
            1 => self.block.push(ch),
            2 => self.block.extend_from_slice(&[ch, ch]),
            3 => self.block.extend_from_slice(&[ch, ch, ch]),
            n => {
                self.in_use[(n - 4) as usize] = true;
                self.block.extend_from_slice(&[ch, ch, ch, ch, (n - 4) as u8]);
            }
        }
    }

    fn add_char(&mut self, zchh: u8) {
        let z = zchh as u32;
        if z != self.state_ch && self.state_len == 1 {
            let ch = self.state_ch as u8;
            self.update_crc(ch);
            self.in_use[ch as usize] = true;
            self.block.push(ch);
            self.state_ch = z;
        } else if z != self.state_ch || self.state_len == 255 {
            if self.state_ch < 256 {
                self.add_pair();
            }
            self.state_ch = z;
            self.state_len = 1;
        } else {
            self.state_len += 1;
        }
    }

    fn compress_block(&mut self, last: bool) {
        let nblock = self.block.len();
        let mut ptr = Vec::new();
        if nblock > 0 {
            self.block_crc = !self.block_crc;
            self.combined_crc = self.combined_crc.rotate_left(1) ^ self.block_crc;
            ptr = fallback_sort(&self.block);
        }
        if self.block_no == 1 {
            for b in [b'B', b'Z', b'h', b'0' + self.level] {
                self.w.byte(b);
            }
        }
        if nblock > 0 {
            for b in [0x31, 0x41, 0x59, 0x26, 0x53, 0x59] {
                self.w.byte(b);
            }
            self.w.u32(self.block_crc);
            self.w.put(1, 0);
            let orig_ptr = ptr.iter().position(|p| *p == 0).unwrap();
            self.w.put(24, orig_ptr as u32);
            self.send_mtf_values(&ptr);
        }
        if last {
            for b in [0x17, 0x72, 0x45, 0x38, 0x50, 0x90] {
                self.w.byte(b);
            }
            self.w.u32(self.combined_crc);
            self.w.finish();
        }
        // prepare the next block
        self.block.clear();
        self.block_crc = 0xFFFF_FFFF;
        self.in_use = [false; 256];
        self.block_no += 1;
    }

    fn send_mtf_values(&mut self, ptr: &[u32]) {
        let nblock = self.block.len();
        // generate the MTF values
        let mut unseq_to_seq = [0u8; 256];
        let mut n_in_use = 0usize;
        for i in 0..256 {
            if self.in_use[i] {
                unseq_to_seq[i] = n_in_use as u8;
                n_in_use += 1;
            }
        }
        let eob = n_in_use + 1;
        let mut mtf_freq = [0i32; MAX_ALPHA];
        let mut mtfv: Vec<u16> = Vec::with_capacity(nblock + 1);
        let mut yy: Vec<u8> = (0..n_in_use as u32).map(|v| v as u8).collect();
        let mut z_pend: i32 = 0;
        macro_rules! flush_run {
            () => {
                if z_pend > 0 {
                    z_pend -= 1;
                    loop {
                        let symbol = if z_pend & 1 != 0 { RUNB } else { RUNA };
                        mtfv.push(symbol);
                        mtf_freq[symbol as usize] += 1;
                        if z_pend < 2 {
                            break;
                        }
                        z_pend = (z_pend - 2) / 2;
                    }
                }
            };
        }
        for i in 0..nblock {
            let j = if ptr[i] == 0 { nblock - 1 } else { ptr[i] as usize - 1 };
            let ll_i = unseq_to_seq[self.block[j] as usize];
            if yy[0] == ll_i {
                z_pend += 1;
            } else {
                flush_run!();
                z_pend = 0;
                let j = yy.iter().position(|v| *v == ll_i).unwrap();
                yy.remove(j);
                yy.insert(0, ll_i);
                mtfv.push(j as u16 + 1);
                mtf_freq[j + 1] += 1;
            }
        }
        flush_run!();
        mtfv.push(eob as u16);
        mtf_freq[eob] += 1;
        let n_mtf = mtfv.len();

        let alpha_size = n_in_use + 2;
        let mut len = [[15u8; MAX_ALPHA]; N_GROUPS];
        let n_groups = match n_mtf {
            n if n < 200 => 2,
            n if n < 600 => 3,
            n if n < 1200 => 4,
            n if n < 2400 => 5,
            _ => 6,
        };
        {
            let mut n_part = n_groups as i32;
            let mut rem_f = n_mtf as i32;
            let mut gs: i32 = 0;
            while n_part > 0 {
                let t_freq = rem_f / n_part;
                let mut ge = gs - 1;
                let mut a_freq = 0;
                while a_freq < t_freq && ge < alpha_size as i32 - 1 {
                    ge += 1;
                    a_freq += mtf_freq[ge as usize];
                }
                if ge > gs && n_part != n_groups as i32 && n_part != 1 && (n_groups as i32 - n_part) % 2 == 1 {
                    a_freq -= mtf_freq[ge as usize];
                    ge -= 1;
                }
                for v in 0..alpha_size as i32 {
                    len[(n_part - 1) as usize][v as usize] = if v >= gs && v <= ge { 0 } else { 15 };
                }
                n_part -= 1;
                gs = ge + 1;
                rem_f -= a_freq;
            }
        }
        let mut selector: Vec<u8> = Vec::new();
        let mut rfreq = vec![[0i32; MAX_ALPHA]; N_GROUPS];
        for _ in 0..4 {
            for table in rfreq.iter_mut() {
                *table = [0; MAX_ALPHA];
            }
            selector.clear();
            let mut gs = 0usize;
            while gs < n_mtf {
                let ge = (gs + G_SIZE - 1).min(n_mtf - 1);
                let mut cost = [0u32; N_GROUPS];
                for symbol in &mtfv[gs..=ge] {
                    for t in 0..n_groups {
                        cost[t] += len[t][*symbol as usize] as u32;
                    }
                }
                let mut bc = 999999999u32;
                let mut bt = 0usize;
                for t in 0..n_groups {
                    if cost[t] < bc {
                        bc = cost[t];
                        bt = t;
                    }
                }
                selector.push(bt as u8);
                for symbol in &mtfv[gs..=ge] {
                    rfreq[bt][*symbol as usize] += 1;
                }
                gs = ge + 1;
            }
            for t in 0..n_groups {
                make_code_lengths(&mut len[t], &rfreq[t], alpha_size, 17);
            }
        }
        let n_selectors = selector.len();
        let mut selector_mtf = Vec::with_capacity(n_selectors);
        {
            let mut pos = [0u8, 1, 2, 3, 4, 5];
            for s in &selector {
                let j = pos.iter().position(|p| p == s).unwrap();
                for k in (1..=j).rev() {
                    pos[k] = pos[k - 1];
                }
                pos[0] = *s;
                selector_mtf.push(j);
            }
        }
        let mut code = [[0u32; MAX_ALPHA]; N_GROUPS];
        for t in 0..n_groups {
            let min_len = *len[t][..alpha_size].iter().min().unwrap();
            let max_len = *len[t][..alpha_size].iter().max().unwrap();
            let mut vec = 0u32;
            for n in min_len..=max_len {
                for i in 0..alpha_size {
                    if len[t][i] == n {
                        code[t][i] = vec;
                        vec += 1;
                    }
                }
                vec <<= 1;
            }
        }
        // the mapping table
        let mut in_use16 = [false; 16];
        for i in 0..16 {
            in_use16[i] = (0..16).any(|j| self.in_use[i * 16 + j]);
        }
        for flag in in_use16 {
            self.w.put(1, flag as u32);
        }
        for i in 0..16 {
            if in_use16[i] {
                for j in 0..16 {
                    self.w.put(1, self.in_use[i * 16 + j] as u32);
                }
            }
        }
        // the selectors
        self.w.put(3, n_groups as u32);
        self.w.put(15, n_selectors as u32);
        for j in &selector_mtf {
            for _ in 0..*j {
                self.w.put(1, 1);
            }
            self.w.put(1, 0);
        }
        // the coding tables
        for t in 0..n_groups {
            let mut curr = len[t][0];
            self.w.put(5, curr as u32);
            for i in 0..alpha_size {
                while curr < len[t][i] {
                    self.w.put(2, 2);
                    curr += 1;
                }
                while curr > len[t][i] {
                    self.w.put(2, 3);
                    curr -= 1;
                }
                self.w.put(1, 0);
            }
        }
        // the block data
        let mut gs = 0usize;
        let mut sel = 0usize;
        while gs < n_mtf {
            let ge = (gs + G_SIZE - 1).min(n_mtf - 1);
            let t = selector[sel] as usize;
            for symbol in &mtfv[gs..=ge] {
                self.w.put(len[t][*symbol as usize] as u32, code[t][*symbol as usize]);
            }
            gs = ge + 1;
            sel += 1;
        }
    }
}

pub fn compress(data: &[u8], level: u8) -> Vec<u8> {
    let mut c = Compressor {
        w: BitWriter { out: Vec::new(), buffer: 0, live: 0 },
        crc: crc_table(),
        block: Vec::new(),
        in_use: [false; 256],
        block_crc: 0xFFFF_FFFF,
        combined_crc: 0,
        block_no: 1,
        block_max: 100000 * level as usize - 19,
        level,
        state_ch: 256,
        state_len: 0,
    };
    for b in data {
        if c.block.len() >= c.block_max {
            c.compress_block(false);
        }
        c.add_char(*b);
    }
    // A block that the last byte filled is written before the pending run is flushed.
    if c.block.len() >= c.block_max {
        c.compress_block(false);
    }
    if c.state_ch < 256 {
        c.add_pair();
    }
    c.compress_block(true);
    c.w.out
}

impl Unit for Bz2 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(decompress(&data.data)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let level = args.i64("level")?;
        if !(1..=9).contains(&level) {
            return Err(Error::Value("compresslevel must be between 1 and 9".into()));
        }
        out.emit(compress(&data.data, level as u8));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.len() >= 3 && &data[..3] == b"BZh")
    }
}
