//! A port of the compressor of zlib-ng 2.3.3 as built by default for x86-64 (`deflate.c`,
//! `deflate_{stored,quick,fast,medium,slow,rle,huff}.c`, `insert_string*.c`, `match_tpl.h`):
//! window bits 15, `HASH_SIZE` 65536, `LIT_MEM`, the new strategies (quick, medium) enabled.
//!
//! The SIMD variants selected by the function table (`compare256_*`, `longest_match_*`,
//! `slide_hash_*`, `adler32_*`) all compute the same values as the C fallbacks, and the
//! hash used by `insert_string` is not part of the function table, so the output does not
//! depend on the CPU.
//!
//! The `z_stream` interface is modelled closely (`avail_in`, `avail_out`, flush modes),
//! because the output of `deflate_stored` and `deflate_medium` depends on how input arrives
//! and on when the output buffer runs full.

use super::trees::{Trees, STATIC_TREES};

pub const Z_NO_FLUSH: i32 = 0;
pub const Z_FINISH: i32 = 4;
pub const Z_BLOCK: i32 = 5;

pub const Z_OK: i32 = 0;
pub const Z_STREAM_END: i32 = 1;
pub const Z_STREAM_ERROR: i32 = -2;
pub const Z_BUF_ERROR: i32 = -5;

pub const Z_FILTERED: i32 = 1;
pub const Z_HUFFMAN_ONLY: i32 = 2;
pub const Z_RLE: i32 = 3;
pub const Z_FIXED: i32 = 4;

const STD_MIN_MATCH: u32 = 3;
const STD_MAX_MATCH: u32 = 258;
const WANT_MIN_MATCH: u32 = 4;
const MIN_LOOKAHEAD: u32 = STD_MAX_MATCH + STD_MIN_MATCH + 1;
const HASH_SIZE: usize = 65536;
const HASH_MASK: u32 = (HASH_SIZE - 1) as u32;
const MAX_STORED: u32 = 65535;

const INIT_STATE: i32 = 1;
const BUSY_STATE: i32 = 2;
const FINISH_STATE: i32 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BlockState {
    NeedMore,
    BlockDone,
    FinishStarted,
    FinishDone,
}
use BlockState::*;

#[derive(Clone, Copy)]
enum Func {
    Stored,
    Quick,
    Fast,
    Medium,
    Slow,
}

struct Config {
    good: u32,
    lazy: u32,
    nice: u32,
    chain: u32,
    func: Func,
}

const CONFIG: [Config; 10] = [
    Config { good: 0, lazy: 0, nice: 0, chain: 0, func: Func::Stored },
    Config { good: 0, lazy: 0, nice: 0, chain: 0, func: Func::Quick },
    Config { good: 4, lazy: 4, nice: 8, chain: 4, func: Func::Fast },
    Config { good: 4, lazy: 6, nice: 16, chain: 6, func: Func::Medium },
    Config { good: 4, lazy: 12, nice: 32, chain: 24, func: Func::Medium },
    Config { good: 8, lazy: 16, nice: 32, chain: 32, func: Func::Medium },
    Config { good: 8, lazy: 16, nice: 128, chain: 128, func: Func::Medium },
    Config { good: 8, lazy: 32, nice: 128, chain: 256, func: Func::Slow },
    Config { good: 32, lazy: 128, nice: 258, chain: 1024, func: Func::Slow },
    Config { good: 32, lazy: 258, nice: 258, chain: 4096, func: Func::Slow },
];

#[inline]
fn rank(f: i32) -> i32 {
    f * 2 - if f > 4 { 9 } else { 0 }
}

pub fn adler32(adler: u32, data: &[u8]) -> u32 {
    let mut a = adler & 0xffff;
    let mut b = adler >> 16;
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    a | (b << 16)
}

#[derive(Clone, Copy, Default)]
struct Match {
    match_start: u16,
    match_length: u16,
    strstart: u16,
    orgstart: u16,
}

/// A deflate stream (`z_stream` plus `deflate_state`) with the zlib wrapper.
pub struct Deflate {
    // z_stream
    in_buf: Vec<u8>,
    in_pos: usize,
    pub out: Vec<u8>,
    pub avail_out: usize,
    adler: u32,
    // deflate_state
    t: Trees,
    status: i32,
    wrap: i32,
    last_flush: i32,
    block_open: i32,
    w_size: u32,
    w_bits: u32,
    w_mask: u32,
    lookahead: u32,
    window_size: u32,
    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    ins_h: u32,
    block_start: i64,
    prev_match: u16,
    match_available: bool,
    strstart: u32,
    match_start: u32,
    prev_length: u32,
    max_chain_length: u32,
    max_lazy_match: u32,
    roll: bool,
    level: i32,
    strategy: i32,
    good_match: u32,
    nice_match: u32,
    insert: u32,
}

impl Deflate {
    /// `deflateInit2(level, Z_DEFLATED, 15, mem_level, strategy)`; `None` where zlib-ng
    /// returns `Z_STREAM_ERROR`.
    pub fn new(level: i32, mem_level: i32, strategy: i32) -> Option<Deflate> {
        let level = if level == -1 { 6 } else { level };
        if !(1..=9).contains(&mem_level) || !(0..=9).contains(&level) || !(0..=Z_FIXED).contains(&strategy) {
            return None;
        }
        let w_bits = 15u32;
        let w_size = 1u32 << w_bits;
        let lit_bufsize = 1usize << (mem_level + 6);
        let mut s = Deflate {
            in_buf: Vec::new(),
            in_pos: 0,
            out: Vec::new(),
            avail_out: 0,
            adler: 1,
            t: Trees::new(lit_bufsize),
            status: INIT_STATE,
            wrap: 1,
            last_flush: -2,
            block_open: 0,
            w_size,
            w_bits,
            w_mask: w_size - 1,
            lookahead: 0,
            window_size: 2 * w_size,
            window: vec![0; 2 * w_size as usize + 64],
            prev: vec![0; w_size as usize],
            head: vec![0; HASH_SIZE],
            ins_h: 0,
            block_start: 0,
            prev_match: 0,
            match_available: false,
            strstart: 0,
            match_start: 0,
            prev_length: 0,
            max_chain_length: 0,
            max_lazy_match: 0,
            roll: false,
            level,
            strategy,
            good_match: 0,
            nice_match: 0,
            insert: 0,
        };
        s.lm_set_level(level);
        Some(s)
    }

    fn lm_set_level(&mut self, level: i32) {
        let c = &CONFIG[level as usize];
        self.max_lazy_match = c.lazy;
        self.good_match = c.good;
        self.nice_match = c.nice;
        self.max_chain_length = c.chain;
        self.roll = self.max_chain_length > 1024;
        self.level = level;
    }

    /// Replace the input (`next_in`/`avail_in`).
    pub fn set_input(&mut self, data: &[u8]) {
        self.in_buf.clear();
        self.in_buf.extend_from_slice(data);
        self.in_pos = 0;
    }

    #[inline]
    pub fn avail_in(&self) -> usize {
        self.in_buf.len() - self.in_pos
    }

    #[inline]
    fn max_dist(&self) -> u32 {
        self.w_size - MIN_LOOKAHEAD
    }

    // ---------------------------------------------------------------- stream helpers

    fn flush_pending(&mut self) {
        self.t.flush_bits();
        let len = self.t.pending.min(self.avail_out);
        if len == 0 {
            return;
        }
        let p = self.t.pending_out;
        self.out.extend_from_slice(&self.t.pending_buf[p..p + len]);
        self.t.pending_out += len;
        self.avail_out -= len;
        self.t.pending -= len;
        if self.t.pending == 0 {
            self.t.pending_out = 0;
        }
    }

    /// Before putting bytes into the pending buffer, move unread bytes to its start (the C
    /// code writes at `pending_buf + pending` relative to `pending_out == pending_buf`, which
    /// holds whenever something is written).
    #[inline]
    fn compact_pending(&mut self) {
        if self.t.pending_out != 0 {
            let p = self.t.pending_out;
            let n = self.t.pending;
            self.t.pending_buf.copy_within(p..p + n, 0);
            self.t.pending_out = 0;
        }
    }

    /// `read_buf` into the window at `pos`.
    fn read_buf_window(&mut self, pos: usize, size: usize) -> usize {
        let len = self.avail_in().min(size);
        if len == 0 {
            return 0;
        }
        let src = &self.in_buf[self.in_pos..self.in_pos + len];
        self.window[pos..pos + len].copy_from_slice(src);
        if self.wrap == 1 {
            self.adler = adler32(self.adler, src);
        }
        self.in_pos += len;
        len
    }

    /// `read_buf` into `next_out`.
    fn read_buf_out(&mut self, len: usize) {
        let len = self.avail_in().min(len);
        let src = &self.in_buf[self.in_pos..self.in_pos + len];
        self.out.extend_from_slice(src);
        if self.wrap == 1 {
            self.adler = adler32(self.adler, src);
        }
        self.in_pos += len;
    }

    // ---------------------------------------------------------------- hashing

    /// The byte at `window[i]`; for `i >= window_size` this reads the memory that follows the
    /// window in zlib-ng's single allocation, which is the `prev` table (little endian).
    #[inline]
    fn wbyte(&self, i: usize) -> u8 {
        let ws = self.window_size as usize;
        if i < ws {
            self.window[i]
        } else {
            let k = i - ws;
            (self.prev[k / 2] >> (8 * (k % 2))) as u8
        }
    }

    #[inline]
    fn hash_int(&self, str: u32) -> u32 {
        let p = str as usize;
        let val = if p + 3 < self.window_size as usize {
            u32::from_le_bytes([self.window[p], self.window[p + 1], self.window[p + 2], self.window[p + 3]])
        } else {
            u32::from_le_bytes([self.wbyte(p), self.wbyte(p + 1), self.wbyte(p + 2), self.wbyte(p + 3)])
        };
        (val.wrapping_mul(2654435761) >> 16) & HASH_MASK
    }

    /// `quick_insert_string` (integer hash).
    #[inline]
    fn quick_insert_int(&mut self, str: u32) -> u16 {
        let hm = self.hash_int(str) as usize;
        let head = self.head[hm];
        if head as u32 != str {
            self.prev[(str & self.w_mask) as usize] = head;
            self.head[hm] = str as u16;
        }
        head
    }

    /// `insert_string` (integer hash).
    fn insert_int(&mut self, str: u32, count: u32) {
        let mut idx = str as u16;
        for p in str..str + count {
            let hm = self.hash_int(p) as usize;
            let head = self.head[hm];
            if head != idx {
                self.prev[(idx as u32 & self.w_mask) as usize] = head;
                self.head[hm] = idx;
            }
            idx = idx.wrapping_add(1);
        }
    }

    #[inline]
    fn update_hash_roll(h: u32, val: u32) -> u32 {
        ((h << 5) ^ (val & 0xff)) & 32767
    }

    fn quick_insert_roll(&mut self, str: u32) -> u16 {
        let val = self.window[(str + 2) as usize] as u32;
        self.ins_h = Self::update_hash_roll(self.ins_h, val);
        let hm = self.ins_h as usize;
        let head = self.head[hm];
        if head as u32 != str {
            self.prev[(str & self.w_mask) as usize] = head;
            self.head[hm] = str as u16;
        }
        head
    }

    fn insert_roll(&mut self, str: u32, count: u32) {
        let mut idx = str as u16;
        for p in str..str + count {
            let val = self.window[(p + 2) as usize] as u32;
            self.ins_h = Self::update_hash_roll(self.ins_h, val);
            let hm = self.ins_h as usize;
            let head = self.head[hm];
            if head != idx {
                self.prev[(idx as u32 & self.w_mask) as usize] = head;
                self.head[hm] = idx;
            }
            idx = idx.wrapping_add(1);
        }
    }

    /// `s->quick_insert_string` (depends on the level).
    #[inline]
    fn s_quick_insert(&mut self, str: u32) -> u16 {
        if self.roll {
            self.quick_insert_roll(str)
        } else {
            self.quick_insert_int(str)
        }
    }

    /// `s->insert_string`.
    #[inline]
    fn s_insert(&mut self, str: u32, count: u32) {
        if self.roll {
            self.insert_roll(str, count)
        } else {
            self.insert_int(str, count)
        }
    }

    fn slide_hash(&mut self) {
        let wsize = self.w_size as u16;
        for h in self.head.iter_mut() {
            *h = if *h >= wsize { *h - wsize } else { 0 };
        }
        for h in self.prev.iter_mut() {
            *h = if *h >= wsize { *h - wsize } else { 0 };
        }
    }

    // ---------------------------------------------------------------- fill_window

    fn fill_window(&mut self) {
        let wsize = self.w_size;
        loop {
            let mut more = self.window_size - self.lookahead - self.strstart;
            if self.strstart >= wsize + self.max_dist() {
                let w = wsize as usize;
                self.window.copy_within(w..2 * w, 0);
                if self.match_start >= wsize {
                    self.match_start -= wsize;
                } else {
                    self.match_start = 0;
                    self.prev_length = 0;
                }
                self.strstart -= wsize;
                self.block_start -= wsize as i64;
                if self.insert > self.strstart {
                    self.insert = self.strstart;
                }
                self.slide_hash();
                more += wsize;
            }
            if self.avail_in() == 0 {
                break;
            }
            let pos = (self.strstart + self.lookahead) as usize;
            let n = self.read_buf_window(pos, more as usize);
            self.lookahead += n as u32;
            if self.lookahead + self.insert >= STD_MIN_MATCH {
                let str = self.strstart - self.insert;
                if self.max_chain_length > 1024 {
                    self.ins_h = Self::update_hash_roll(self.window[str as usize] as u32, self.window[(str + 1) as usize] as u32);
                } else if str >= 1 {
                    self.s_quick_insert(str + 2 - STD_MIN_MATCH);
                }
                let mut count = self.insert;
                if self.lookahead == 1 {
                    count = count.wrapping_sub(1);
                }
                if count > 0 {
                    self.s_insert(str, count);
                    self.insert -= count;
                }
            }
            if !(self.lookahead < MIN_LOOKAHEAD && self.avail_in() != 0) {
                break;
            }
        }
        // high_water: the window is zero-initialised here, so zeroing bytes that were never
        // written is a no-op.
    }

    // ---------------------------------------------------------------- longest_match

    #[inline]
    fn compare256(&self, a: usize, b: usize) -> u32 {
        let w = &self.window;
        let mut len = 0;
        while len < 256 {
            if w[a + len] != w[b + len] {
                return len as u32;
            }
            len += 1;
        }
        256
    }

    #[inline]
    fn eq_n(&self, a: usize, b: usize, n: usize) -> bool {
        self.window[a..a + n] == self.window[b..b + n]
    }

    fn longest_match(&mut self, cur_match: u16, slow: bool) -> u32 {
        let strstart = self.strstart;
        let wmask = self.w_mask;
        let scan = strstart as usize;
        let mut mbase_start: i64 = 0;
        let mut mbase_end: i64;
        let lookahead = self.lookahead;
        let mut match_offset: u32 = 0;
        let mut cur_match = cur_match as u32;

        let mut best_len = if self.prev_length != 0 { self.prev_length } else { STD_MIN_MATCH - 1 };
        let mut offset = best_len - 1;
        if best_len >= 4 {
            offset -= 2;
            if best_len >= 8 {
                offset -= 4;
            }
        }
        let mut scan_end = scan + offset as usize;
        mbase_end = mbase_start + offset as i64;

        let mut chain_length = self.max_chain_length;
        if best_len >= self.good_match {
            chain_length >>= 2;
        }
        let nice_match = self.nice_match;
        let limit_base: u32 = if strstart > self.max_dist() { strstart - self.max_dist() } else { 0 };
        let mut limit = limit_base;
        let early_exit = self.level < 5;

        if slow && best_len >= STD_MIN_MATCH {
            let w = &self.window;
            let mut hash = Self::update_hash_roll(0, w[scan + 1] as u32);
            hash = Self::update_hash_roll(hash, w[scan + 2] as u32);
            for i in 3..=best_len {
                hash = Self::update_hash_roll(hash, w[scan + i as usize] as u32);
                let pos = self.head[hash as usize] as u32;
                if pos < cur_match {
                    match_offset = (i - 2) & 0xffff;
                    cur_match = pos;
                }
            }
            limit = (limit_base + match_offset) & 0xffff;
            if cur_match <= limit {
                return self.break_matching(best_len);
            }
            mbase_start -= match_offset as i64;
            mbase_end -= match_offset as i64;
        }

        'outer: loop {
            if cur_match >= strstart {
                break;
            }
            // Skip candidates that cannot be longer.
            let n = if best_len < 4 { 2 } else if best_len >= 8 { 8 } else { 4 };
            loop {
                let me = (mbase_end + cur_match as i64) as usize;
                let ms = (mbase_start + cur_match as i64) as usize;
                if self.eq_n(me, scan_end, n) && self.eq_n(ms, scan, n) {
                    break;
                }
                chain_length -= 1;
                if chain_length != 0 {
                    cur_match = self.prev[(cur_match & wmask) as usize] as u32;
                    if cur_match > limit {
                        continue;
                    }
                }
                return best_len;
            }
            let ms = (mbase_start + cur_match as i64) as usize;
            let len = self.compare256(scan + 2, ms + 2) + 2;
            if len > best_len {
                let match_start = cur_match.wrapping_sub(match_offset) & 0xffff;
                self.match_start = match_start;
                if len >= lookahead {
                    return lookahead;
                }
                best_len = len;
                if best_len >= nice_match {
                    return best_len;
                }
                offset = best_len - 1;
                if best_len >= 4 {
                    offset -= 2;
                    if best_len >= 8 {
                        offset -= 4;
                    }
                }
                scan_end = scan + offset as usize;
                if slow && len > STD_MIN_MATCH && match_start + len < strstart {
                    cur_match = cur_match.wrapping_sub(match_offset) & 0xffff;
                    match_offset = 0;
                    let mut next_pos = cur_match;
                    for i in 0..=(len - STD_MIN_MATCH) {
                        let pos = self.prev[((cur_match + i) & wmask) as usize] as u32;
                        if pos < next_pos {
                            if pos <= limit_base + i {
                                return self.break_matching(best_len);
                            }
                            next_pos = pos;
                            match_offset = i;
                        }
                    }
                    cur_match = next_pos;
                    let se = scan + len as usize - (STD_MIN_MATCH as usize + 1);
                    let w = &self.window;
                    let mut hash = Self::update_hash_roll(0, w[se] as u32);
                    hash = Self::update_hash_roll(hash, w[se + 1] as u32);
                    hash = Self::update_hash_roll(hash, w[se + 2] as u32);
                    let pos = self.head[hash as usize] as u32;
                    if pos < cur_match {
                        match_offset = (len - (STD_MIN_MATCH + 1)) & 0xffff;
                        if pos <= limit_base + match_offset {
                            return self.break_matching(best_len);
                        }
                        cur_match = pos;
                    }
                    limit = (limit_base + match_offset) & 0xffff;
                    mbase_start = -(match_offset as i64);
                    mbase_end = mbase_start + offset as i64;
                    continue 'outer;
                }
                mbase_end = mbase_start + offset as i64;
            } else if !slow && early_exit {
                break;
            }
            chain_length -= 1;
            if chain_length != 0 {
                cur_match = self.prev[(cur_match & wmask) as usize] as u32;
                if cur_match > limit {
                    continue;
                }
            }
            return best_len;
        }
        best_len
    }

    fn break_matching(&self, best_len: u32) -> u32 {
        if best_len < self.lookahead {
            best_len
        } else {
            self.lookahead
        }
    }

    // ---------------------------------------------------------------- block flushing

    fn flush_block_only(&mut self, last: bool) {
        self.compact_pending();
        let stored_len = (self.strstart as i64 - self.block_start) as u32;
        let (level, strategy) = (self.level, self.strategy);
        if self.block_start >= 0 {
            let b = self.block_start as usize;
            let buf = self.window[b..b + stored_len as usize].to_vec();
            self.t.flush_block(Some(&buf), stored_len, last, level, strategy);
        } else {
            self.t.flush_block(None, stored_len, last, level, strategy);
        }
        self.block_start = self.strstart as i64;
        self.flush_pending();
    }

    // ---------------------------------------------------------------- strategies

    fn deflate_stored(&mut self, flush: i32) -> BlockState {
        let mut min_block = (self.t.pending_buf_size as u32 - 5).min(self.w_size);
        let mut len: u32;
        let mut left: u32;
        let mut have: u32;
        let mut last = false;
        let mut used = self.avail_in() as u32;
        loop {
            len = MAX_STORED;
            have = (self.t.bi_valid + 42) >> 3;
            if (self.avail_out as u32) < have {
                break;
            }
            have = self.avail_out as u32 - have;
            left = (self.strstart as i64 - self.block_start) as u32;
            let ai = self.avail_in() as u32;
            if len as u64 > left as u64 + ai as u64 {
                len = left + ai;
            }
            len = len.min(have);
            if len < min_block && ((len == 0 && flush != Z_FINISH) || flush == Z_NO_FLUSH || len != left + ai) {
                break;
            }
            last = flush == Z_FINISH && len == left + ai;
            self.compact_pending();
            self.t.stored_block(&[], last);
            self.t.pending -= 4;
            self.t.put_short(len as u16);
            self.t.put_short(!(len as u16));
            self.flush_pending();
            if left != 0 {
                left = left.min(len);
                let b = self.block_start as usize;
                let src = self.window[b..b + left as usize].to_vec();
                self.out.extend_from_slice(&src);
                self.avail_out -= left as usize;
                self.block_start += left as i64;
                len -= left;
            }
            if len != 0 {
                self.read_buf_out(len as usize);
                self.avail_out -= len as usize;
            }
            if last {
                break;
            }
        }
        used -= self.avail_in() as u32;
        if used != 0 {
            let w = self.w_size as usize;
            if used >= self.w_size {
                self.t.matches = 2;
                let start = self.in_pos - w;
                let src = self.in_buf[start..self.in_pos].to_vec();
                self.window[..w].copy_from_slice(&src);
                self.strstart = self.w_size;
                self.insert = self.strstart;
            } else {
                if self.window_size - self.strstart <= used {
                    self.strstart -= self.w_size;
                    let ss = self.strstart as usize;
                    self.window.copy_within(w..w + ss, 0);
                    if self.t.matches < 2 {
                        self.t.matches += 1;
                    }
                    self.insert = self.insert.min(self.strstart);
                }
                let ss = self.strstart as usize;
                let start = self.in_pos - used as usize;
                let src = self.in_buf[start..self.in_pos].to_vec();
                self.window[ss..ss + used as usize].copy_from_slice(&src);
                self.strstart += used;
                self.insert += used.min(self.w_size - self.insert);
            }
            self.block_start = self.strstart as i64;
        }
        if last {
            return FinishDone;
        }
        if flush != Z_NO_FLUSH && flush != Z_FINISH && self.avail_in() == 0 && self.strstart as i64 == self.block_start {
            return BlockDone;
        }
        have = self.window_size - self.strstart;
        if self.avail_in() as u32 > have && self.block_start >= self.w_size as i64 {
            self.block_start -= self.w_size as i64;
            self.strstart -= self.w_size;
            let w = self.w_size as usize;
            let ss = self.strstart as usize;
            self.window.copy_within(w..w + ss, 0);
            if self.t.matches < 2 {
                self.t.matches += 1;
            }
            have += self.w_size;
            self.insert = self.insert.min(self.strstart);
        }
        have = have.min(self.avail_in() as u32);
        if have != 0 {
            let ss = self.strstart as usize;
            self.read_buf_window(ss, have as usize);
            self.strstart += have;
            self.insert += have.min(self.w_size - self.insert);
        }
        have = (self.t.bi_valid + 42) >> 3;
        have = (self.t.pending_buf_size as u32 - have).min(MAX_STORED);
        min_block = have.min(self.w_size);
        left = (self.strstart as i64 - self.block_start) as u32;
        if left >= min_block
            || ((left != 0 || flush == Z_FINISH) && flush != Z_NO_FLUSH && self.avail_in() == 0 && left <= have)
        {
            len = left.min(have);
            last = flush == Z_FINISH && self.avail_in() == 0 && len == left;
            self.compact_pending();
            let b = self.block_start as usize;
            let src = self.window[b..b + len as usize].to_vec();
            self.t.stored_block(&src, last);
            self.block_start += len as i64;
            self.flush_pending();
        }
        if last {
            FinishStarted
        } else {
            NeedMore
        }
    }

    fn quick_start_block(&mut self, last: bool) {
        self.compact_pending();
        self.t.emit_tree(STATIC_TREES, last);
        self.block_open = 1 + last as i32;
        self.block_start = self.strstart as i64;
    }

    /// `QUICK_END_BLOCK`; returns `Some(state)` where the macro returns.
    fn quick_end_block(&mut self, last: bool) -> Option<BlockState> {
        if self.block_open != 0 {
            self.compact_pending();
            self.t.emit_end_block_static(last);
            self.block_open = 0;
            self.block_start = self.strstart as i64;
            self.flush_pending();
            if self.avail_out == 0 {
                return Some(if last { FinishStarted } else { NeedMore });
            }
        }
        None
    }

    fn deflate_quick(&mut self, flush: i32) -> BlockState {
        let last = flush == Z_FINISH;
        if last && self.block_open != 2 {
            if let Some(r) = self.quick_end_block(false) {
                return r;
            }
            self.quick_start_block(last);
        } else if self.block_open == 0 && self.lookahead > 0 {
            self.quick_start_block(last);
        }
        loop {
            if self.t.pending + 8 >= self.t.pending_buf_size {
                self.flush_pending();
                if self.avail_out == 0 {
                    return if last && self.avail_in() == 0 && self.t.bi_valid == 0 && self.block_open == 0 {
                        FinishStarted
                    } else {
                        NeedMore
                    };
                }
            }
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
                if self.block_open == 0 {
                    self.quick_start_block(last);
                }
            }
            self.compact_pending();
            if self.lookahead >= WANT_MIN_MATCH {
                let hash_head = self.quick_insert_int(self.strstart) as u32;
                let dist = self.strstart as i64 - hash_head as i64;
                if dist <= self.max_dist() as i64 && dist > 0 {
                    let s = self.strstart as usize;
                    let m = hash_head as usize;
                    if self.window[s] == self.window[m] && self.window[s + 1] == self.window[m + 1] {
                        let mut match_len = self.compare256(s + 2, m + 2) + 2;
                        if match_len >= WANT_MIN_MATCH {
                            if match_len > self.lookahead {
                                match_len = self.lookahead;
                            }
                            if match_len > STD_MAX_MATCH {
                                match_len = STD_MAX_MATCH;
                            }
                            self.t.emit_dist_static(match_len - STD_MIN_MATCH, dist as u32);
                            self.lookahead -= match_len;
                            self.strstart += match_len;
                            continue;
                        }
                    }
                }
            }
            let c = self.window[self.strstart as usize] as usize;
            self.t.emit_lit_static(c);
            self.strstart += 1;
            self.lookahead -= 1;
        }
        self.insert = if self.strstart < STD_MIN_MATCH - 1 { self.strstart } else { STD_MIN_MATCH - 1 };
        if last {
            if let Some(r) = self.quick_end_block(true) {
                return r;
            }
            return FinishDone;
        }
        if let Some(r) = self.quick_end_block(false) {
            return r;
        }
        BlockDone
    }

    fn deflate_fast(&mut self, flush: i32) -> BlockState {
        let mut match_len: u32 = 0;
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
            }
            if self.lookahead >= WANT_MIN_MATCH {
                let hash_head = self.quick_insert_int(self.strstart);
                let dist = self.strstart as i64 - hash_head as i64;
                if dist <= self.max_dist() as i64 && dist > 0 && hash_head != 0 {
                    match_len = self.longest_match(hash_head, false);
                }
            }
            let bflush;
            if match_len >= WANT_MIN_MATCH {
                bflush = self.t.tally_dist(self.strstart - self.match_start, match_len - STD_MIN_MATCH);
                self.lookahead -= match_len;
                if match_len <= self.max_lazy_match && self.lookahead >= WANT_MIN_MATCH {
                    match_len -= 1;
                    self.strstart += 1;
                    self.insert_int(self.strstart, match_len);
                    self.strstart += match_len;
                } else {
                    self.strstart += match_len;
                    self.quick_insert_int(self.strstart + 2 - STD_MIN_MATCH);
                }
                match_len = 0;
            } else {
                let c = self.window[self.strstart as usize];
                bflush = self.t.tally_lit(c);
                self.lookahead -= 1;
                self.strstart += 1;
            }
            if bflush {
                self.flush_block_only(false);
                if self.avail_out == 0 {
                    return NeedMore;
                }
            }
        }
        self.insert = if self.strstart < STD_MIN_MATCH - 1 { self.strstart } else { STD_MIN_MATCH - 1 };
        self.finish_tail(flush)
    }

    /// The common end of `deflate_fast`/`medium`/`slow`/`rle`/`huff`.
    fn finish_tail(&mut self, flush: i32) -> BlockState {
        if flush == Z_FINISH {
            self.flush_block_only(true);
            if self.avail_out == 0 {
                return FinishStarted;
            }
            return FinishDone;
        }
        if self.t.sym_next != 0 {
            self.flush_block_only(false);
            if self.avail_out == 0 {
                return NeedMore;
            }
        }
        BlockDone
    }

    fn emit_match(&mut self, m: Match) -> bool {
        let mut bflush = false;
        let mut m = m;
        if (m.match_length as u32) < WANT_MIN_MATCH {
            while m.match_length != 0 {
                let c = self.window[m.strstart as usize];
                bflush |= self.t.tally_lit(c);
                self.lookahead -= 1;
                m.strstart = m.strstart.wrapping_add(1);
                m.match_length -= 1;
            }
            return bflush;
        }
        bflush |= self.t.tally_dist(m.strstart as u32 - m.match_start as u32, m.match_length as u32 - STD_MIN_MATCH);
        self.lookahead -= m.match_length as u32;
        bflush
    }

    fn insert_match(&mut self, m: Match) {
        let mut m = m;
        if self.lookahead <= m.match_length as u32 + WANT_MIN_MATCH {
            return;
        }
        if (m.match_length as u32) < WANT_MIN_MATCH {
            m.strstart = m.strstart.wrapping_add(1);
            m.match_length = m.match_length.wrapping_sub(1);
            if m.match_length > 0 && m.strstart >= m.orgstart {
                if m.strstart as u32 + m.match_length as u32 - 1 >= m.orgstart as u32 {
                    self.insert_int(m.strstart as u32, m.match_length as u32);
                } else {
                    self.insert_int(m.strstart as u32, m.orgstart as u32 - m.strstart as u32 + 1);
                }
            }
            return;
        }
        if (m.match_length as u32) <= 16 * self.max_lazy_match && self.lookahead >= WANT_MIN_MATCH {
            m.match_length -= 1;
            m.strstart = m.strstart.wrapping_add(1);
            let (ss, ml, os) = (m.strstart as u32, m.match_length as u32, m.orgstart as u32);
            if ss >= os {
                if ss + ml - 1 >= os {
                    self.insert_int(ss, ml);
                } else {
                    self.insert_int(ss, os - ss + 1);
                }
            } else if os < ss + ml {
                self.insert_int(os, ss + ml - os);
            }
        } else {
            let ss = m.strstart as u32 + m.match_length as u32;
            let ss16 = ss as u16 as u32;
            if ss16 >= STD_MIN_MATCH - 2 {
                self.quick_insert_int(ss16 + 2 - STD_MIN_MATCH);
            }
        }
    }

    fn fizzle_matches(&self, current: &mut Match, next: &mut Match) {
        if current.match_length <= 1 {
            return;
        }
        if current.match_length as u32 > 1 + next.match_start as u32 {
            return;
        }
        if current.match_length as u32 > 1 + next.strstart as u32 {
            return;
        }
        let w = &self.window;
        let mi = (next.match_start as i64 - current.match_length as i64 + 1) as usize;
        let oi = (next.strstart as i64 - current.match_length as i64 + 1) as usize;
        if w[mi] != w[oi] {
            return;
        }
        let mut c = *current;
        let mut n = *next;
        let limit: u16 = if next.strstart as u32 > self.max_dist() { (next.strstart as u32 - self.max_dist()) as u16 } else { 0 };
        let mut mp = n.match_start as i64 - 1;
        let mut op = n.strstart as i64 - 1;
        let mut changed = 0;
        while w[mp as usize] == w[op as usize] {
            if c.match_length < 1 {
                break;
            }
            if n.strstart <= limit {
                break;
            }
            if n.match_length >= 256 {
                break;
            }
            if n.match_start <= 1 {
                break;
            }
            n.strstart -= 1;
            n.match_start -= 1;
            n.match_length += 1;
            c.match_length -= 1;
            mp -= 1;
            op -= 1;
            changed += 1;
        }
        if changed == 0 {
            return;
        }
        if c.match_length <= 1 && n.match_length != 2 {
            n.orgstart = n.orgstart.wrapping_add(1);
            *current = c;
            *next = n;
        }
    }

    fn deflate_medium(&mut self, flush: i32) -> BlockState {
        let early_exit = self.level < 5;
        let mut current = Match::default();
        let mut next = Match::default();
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
                next.match_length = 0;
            }
            if !early_exit && next.match_length > 0 {
                current = next;
                next.match_length = 0;
            } else {
                let mut hash_head = 0u16;
                if self.lookahead >= WANT_MIN_MATCH {
                    hash_head = self.quick_insert_int(self.strstart);
                }
                current.strstart = self.strstart as u16;
                current.orgstart = current.strstart;
                let dist = self.strstart as i64 - hash_head as i64;
                if dist <= self.max_dist() as i64 && dist > 0 && hash_head != 0 {
                    current.match_length = self.longest_match(hash_head, false) as u16;
                    current.match_start = self.match_start as u16;
                    if (current.match_length as u32) < WANT_MIN_MATCH {
                        current.match_length = 1;
                    }
                    if current.match_start >= current.strstart {
                        current.match_length = 1;
                    }
                } else {
                    current.match_start = 0;
                    current.match_length = 1;
                }
            }
            self.insert_match(current);
            if !early_exit
                && self.lookahead > MIN_LOOKAHEAD
                && (current.strstart as u32 + current.match_length as u32) < self.window_size - MIN_LOOKAHEAD
            {
                self.strstart = current.strstart as u32 + current.match_length as u32;
                let hash_head = self.quick_insert_int(self.strstart);
                next.strstart = self.strstart as u16;
                next.orgstart = next.strstart;
                let dist = self.strstart as i64 - hash_head as i64;
                if dist <= self.max_dist() as i64 && dist > 0 && hash_head != 0 {
                    next.match_length = self.longest_match(hash_head, false) as u16;
                    next.match_start = self.match_start as u16;
                    if next.match_start >= next.strstart {
                        next.match_length = 1;
                    }
                    if (next.match_length as u32) < WANT_MIN_MATCH {
                        next.match_length = 1;
                    } else {
                        self.fizzle_matches(&mut current, &mut next);
                    }
                } else {
                    next.match_start = 0;
                    next.match_length = 1;
                }
                self.strstart = current.strstart as u32;
            } else {
                next.match_length = 0;
            }
            let bflush = self.emit_match(current);
            self.strstart += current.match_length as u32;
            if bflush {
                self.flush_block_only(false);
                if self.avail_out == 0 {
                    return NeedMore;
                }
            }
        }
        self.insert = if self.strstart < STD_MIN_MATCH - 1 { self.strstart } else { STD_MIN_MATCH - 1 };
        self.finish_tail(flush)
    }

    fn deflate_slow(&mut self, flush: i32) -> BlockState {
        let slow = self.max_chain_length > 1024;
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0u16;
            if self.lookahead >= WANT_MIN_MATCH {
                hash_head = self.s_quick_insert(self.strstart);
            }
            self.prev_match = self.match_start as u16;
            let mut match_len = STD_MIN_MATCH - 1;
            let dist = self.strstart as i64 - hash_head as i64;
            if dist <= self.max_dist() as i64 && dist > 0 && self.prev_length < self.max_lazy_match && hash_head != 0 {
                match_len = self.longest_match(hash_head, slow);
                if match_len <= 5 && self.strategy == Z_FILTERED {
                    match_len = STD_MIN_MATCH - 1;
                }
            }
            if self.prev_length >= STD_MIN_MATCH && match_len <= self.prev_length {
                let max_insert = self.strstart + self.lookahead - STD_MIN_MATCH;
                let bflush =
                    self.t.tally_dist(self.strstart - 1 - self.prev_match as u32, self.prev_length - STD_MIN_MATCH);
                self.prev_length -= 1;
                self.lookahead -= self.prev_length;
                let mov_fwd = self.prev_length - 1;
                if max_insert > self.strstart {
                    let mut insert_cnt = mov_fwd;
                    if insert_cnt > max_insert - self.strstart {
                        insert_cnt = max_insert - self.strstart;
                    }
                    self.s_insert(self.strstart + 1, insert_cnt);
                }
                self.prev_length = 0;
                self.match_available = false;
                self.strstart += mov_fwd + 1;
                if bflush {
                    self.flush_block_only(false);
                    if self.avail_out == 0 {
                        return NeedMore;
                    }
                }
            } else if self.match_available {
                let c = self.window[(self.strstart - 1) as usize];
                let bflush = self.t.tally_lit(c);
                if bflush {
                    self.flush_block_only(false);
                }
                self.prev_length = match_len;
                self.strstart += 1;
                self.lookahead -= 1;
                if self.avail_out == 0 {
                    return NeedMore;
                }
            } else {
                self.prev_length = match_len;
                self.match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            let c = self.window[(self.strstart - 1) as usize];
            self.t.tally_lit(c);
            self.match_available = false;
        }
        self.insert = if self.strstart < STD_MIN_MATCH - 1 { self.strstart } else { STD_MIN_MATCH - 1 };
        self.finish_tail(flush)
    }

    fn deflate_rle(&mut self, flush: i32) -> BlockState {
        let mut match_len: u32 = 0;
        loop {
            if self.lookahead <= STD_MAX_MATCH {
                self.fill_window();
                if self.lookahead <= STD_MAX_MATCH && flush == Z_NO_FLUSH {
                    return NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
            }
            if self.lookahead >= STD_MIN_MATCH && self.strstart > 0 {
                let scan = (self.strstart - 1) as usize;
                let w = &self.window;
                if w[scan] == w[scan + 1] && w[scan + 1] == w[scan + 2] {
                    let mut n = 0usize;
                    while n < 256 && w[scan + 3 + n] == w[scan] {
                        n += 1;
                    }
                    match_len = n as u32 + 2;
                    match_len = match_len.min(self.lookahead);
                    match_len = match_len.min(STD_MAX_MATCH);
                }
            }
            let bflush;
            if match_len >= STD_MIN_MATCH {
                bflush = self.t.tally_dist(1, match_len - STD_MIN_MATCH);
                self.lookahead -= match_len;
                self.strstart += match_len;
                match_len = 0;
            } else {
                let c = self.window[self.strstart as usize];
                bflush = self.t.tally_lit(c);
                self.lookahead -= 1;
                self.strstart += 1;
            }
            if bflush {
                self.flush_block_only(false);
                if self.avail_out == 0 {
                    return NeedMore;
                }
            }
        }
        self.insert = 0;
        self.finish_tail(flush)
    }

    fn deflate_huff(&mut self, flush: i32) -> BlockState {
        loop {
            if self.lookahead == 0 {
                self.fill_window();
                if self.lookahead == 0 {
                    if flush == Z_NO_FLUSH {
                        return NeedMore;
                    }
                    break;
                }
            }
            let c = self.window[self.strstart as usize];
            let bflush = self.t.tally_lit(c);
            self.lookahead -= 1;
            self.strstart += 1;
            if bflush {
                self.flush_block_only(false);
                if self.avail_out == 0 {
                    return NeedMore;
                }
            }
        }
        self.insert = 0;
        self.finish_tail(flush)
    }

    // ---------------------------------------------------------------- deflate()

    /// `deflate(strm, flush)` for `Z_NO_FLUSH` and `Z_FINISH` (and `Z_BLOCK`).
    pub fn deflate(&mut self, flush: i32) -> i32 {
        if self.status == FINISH_STATE && flush != Z_FINISH {
            return Z_STREAM_ERROR;
        }
        if self.avail_out == 0 {
            return Z_BUF_ERROR;
        }
        let old_flush = self.last_flush;
        self.last_flush = flush;
        if self.t.pending != 0 {
            self.flush_pending();
            if self.avail_out == 0 {
                self.last_flush = -1;
                return Z_OK;
            }
        } else if self.avail_in() == 0 && rank(flush) <= rank(old_flush) && flush != Z_FINISH {
            return Z_BUF_ERROR;
        }
        if self.status == FINISH_STATE && self.avail_in() != 0 {
            return Z_BUF_ERROR;
        }
        if self.status == INIT_STATE {
            let mut header: u32 = (8 + ((self.w_bits - 8) << 4)) << 8;
            let level_flags: u32 = if self.strategy >= Z_HUFFMAN_ONLY || self.level < 2 {
                0
            } else if self.level < 6 {
                1
            } else if self.level == 6 {
                2
            } else {
                3
            };
            header |= level_flags << 6;
            header += 31 - (header % 31);
            self.compact_pending();
            self.t.put_short_msb(header as u16);
            self.adler = 1;
            self.status = BUSY_STATE;
            self.flush_pending();
            if self.t.pending != 0 {
                self.last_flush = -1;
                return Z_OK;
            }
        }
        if self.avail_in() != 0 || self.lookahead != 0 || (flush != Z_NO_FLUSH && self.status != FINISH_STATE) {
            let bstate = if self.level == 0 {
                self.deflate_stored(flush)
            } else if self.strategy == Z_HUFFMAN_ONLY {
                self.deflate_huff(flush)
            } else if self.strategy == Z_RLE {
                self.deflate_rle(flush)
            } else {
                match CONFIG[self.level as usize].func {
                    Func::Stored => self.deflate_stored(flush),
                    Func::Quick => self.deflate_quick(flush),
                    Func::Fast => self.deflate_fast(flush),
                    Func::Medium => self.deflate_medium(flush),
                    Func::Slow => self.deflate_slow(flush),
                }
            };
            if bstate == FinishStarted || bstate == FinishDone {
                self.status = FINISH_STATE;
            }
            if bstate == NeedMore || bstate == FinishStarted {
                if self.avail_out == 0 {
                    self.last_flush = -1;
                }
                return Z_OK;
            }
            if bstate == BlockDone {
                if flush != Z_BLOCK {
                    // Z_PARTIAL_FLUSH / Z_SYNC_FLUSH / Z_FULL_FLUSH are not used here.
                    self.compact_pending();
                    self.t.stored_block(&[], false);
                }
                self.flush_pending();
                if self.avail_out == 0 {
                    self.last_flush = -1;
                    return Z_OK;
                }
            }
        }
        if flush != Z_FINISH {
            return Z_OK;
        }
        if self.wrap == 1 {
            self.compact_pending();
            let a = self.adler;
            self.t.put_uint32_msb(a);
        }
        self.flush_pending();
        if self.wrap > 0 {
            self.wrap = -self.wrap;
        }
        if self.t.pending == 0 {
            return Z_STREAM_END;
        }
        Z_OK
    }
}
