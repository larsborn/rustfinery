//! Stock zlib 1.3.1 `compress2` for the levels that use `deflate_slow` (4..9), with the
//! classic rolling hash (`hash_bits = memLevel + 7`) and `longest_match`. This is what
//! CPython's `zlib.compress(data)` (level 6, memLevel 8) produces when CPython is linked with
//! stock zlib, as the oracle's Python 3.13 is. The whole input arrives in one call with
//! `Z_FINISH`; `deflate_slow` keeps all its state in the stream, so the size of the output
//! buffers does not influence the result.

use super::deflate::adler32;
use super::trees::Trees;

const MIN_MATCH: u32 = 3;
const MAX_MATCH: u32 = 258;
const MIN_LOOKAHEAD: u32 = MAX_MATCH + MIN_MATCH + 1;
const TOO_FAR: u32 = 4096;

struct Stock<'a> {
    input: &'a [u8],
    in_pos: usize,
    t: Trees,
    out: Vec<u8>,
    w_size: u32,
    w_mask: u32,
    window_size: u32,
    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    ins_h: u32,
    hash_mask: u32,
    hash_shift: u32,
    block_start: i64,
    match_length: u32,
    prev_match: u32,
    match_available: bool,
    strstart: u32,
    match_start: u32,
    lookahead: u32,
    prev_length: u32,
    max_chain_length: u32,
    max_lazy_match: u32,
    good_match: u32,
    nice_match: u32,
    insert: u32,
    adler: u32,
}

impl<'a> Stock<'a> {
    #[inline]
    fn update_hash(&self, h: u32, c: u8) -> u32 {
        ((h << self.hash_shift) ^ c as u32) & self.hash_mask
    }

    #[inline]
    fn insert_string(&mut self, str: u32) -> u32 {
        self.ins_h = self.update_hash(self.ins_h, self.window[(str + MIN_MATCH - 1) as usize]);
        let h = self.head[self.ins_h as usize];
        self.prev[(str & self.w_mask) as usize] = h;
        self.head[self.ins_h as usize] = str as u16;
        h as u32
    }

    fn max_dist(&self) -> u32 {
        self.w_size - MIN_LOOKAHEAD
    }

    fn slide_hash(&mut self) {
        let wsize = self.w_size as u16;
        for h in self.head.iter_mut().chain(self.prev.iter_mut()) {
            *h = if *h >= wsize { *h - wsize } else { 0 };
        }
    }

    fn fill_window(&mut self) {
        let wsize = self.w_size;
        loop {
            let mut more = self.window_size - self.lookahead - self.strstart;
            if self.strstart >= wsize + self.max_dist() {
                let w = wsize as usize;
                let n = (wsize - more) as usize;
                self.window.copy_within(w..w + n, 0);
                self.match_start = self.match_start.wrapping_sub(wsize);
                self.strstart -= wsize;
                self.block_start -= wsize as i64;
                if self.insert > self.strstart {
                    self.insert = self.strstart;
                }
                self.slide_hash();
                more += wsize;
            }
            let avail = self.input.len() - self.in_pos;
            if avail == 0 {
                break;
            }
            let n = avail.min(more as usize);
            let pos = (self.strstart + self.lookahead) as usize;
            let src = &self.input[self.in_pos..self.in_pos + n];
            self.window[pos..pos + n].copy_from_slice(src);
            self.adler = adler32(self.adler, src);
            self.in_pos += n;
            self.lookahead += n as u32;
            if self.lookahead + self.insert >= MIN_MATCH {
                let mut str = self.strstart - self.insert;
                self.ins_h = self.window[str as usize] as u32;
                self.ins_h = self.update_hash(self.ins_h, self.window[(str + 1) as usize]);
                while self.insert != 0 {
                    self.ins_h = self.update_hash(self.ins_h, self.window[(str + MIN_MATCH - 1) as usize]);
                    self.prev[(str & self.w_mask) as usize] = self.head[self.ins_h as usize];
                    self.head[self.ins_h as usize] = str as u16;
                    str += 1;
                    self.insert -= 1;
                    if self.lookahead + self.insert < MIN_MATCH {
                        break;
                    }
                }
            }
            if !(self.lookahead < MIN_LOOKAHEAD && self.in_pos < self.input.len()) {
                break;
            }
        }
    }

    fn longest_match(&mut self, mut cur_match: u32) -> u32 {
        let mut chain_length = self.max_chain_length;
        let scan = self.strstart as usize;
        let mut best_len = self.prev_length as usize;
        let mut nice_match = self.nice_match as usize;
        let limit = if self.strstart > self.max_dist() { self.strstart - self.max_dist() } else { 0 };
        let w = &self.window;
        let strend = scan + MAX_MATCH as usize;
        let mut scan_end1 = w[scan + best_len - 1];
        let mut scan_end = w[scan + best_len];
        if self.prev_length >= self.good_match {
            chain_length >>= 2;
        }
        if nice_match > self.lookahead as usize {
            nice_match = self.lookahead as usize;
        }
        loop {
            let m = cur_match as usize;
            if !(w[m + best_len] != scan_end || w[m + best_len - 1] != scan_end1 || w[m] != w[scan] || w[m + 1] != w[scan + 1]) {
                let mut s = scan + 2;
                let mut mm = m + 2;
                loop {
                    s += 1;
                    mm += 1;
                    if !(w[s] == w[mm] && s < strend) {
                        break;
                    }
                }
                let s = s.min(strend);
                let len = MAX_MATCH as usize - (strend - s);
                if len > best_len {
                    self.match_start = cur_match;
                    best_len = len;
                    if len >= nice_match {
                        break;
                    }
                    scan_end1 = w[scan + best_len - 1];
                    scan_end = w[scan + best_len];
                }
            }
            cur_match = self.prev[(cur_match & self.w_mask) as usize] as u32;
            if cur_match <= limit {
                break;
            }
            chain_length -= 1;
            if chain_length == 0 {
                break;
            }
        }
        if best_len as u32 <= self.lookahead {
            best_len as u32
        } else {
            self.lookahead
        }
    }

    fn flush_block(&mut self, last: bool) {
        let stored_len = (self.strstart as i64 - self.block_start) as u32;
        if self.block_start >= 0 {
            let b = self.block_start as usize;
            let buf = self.window[b..b + stored_len as usize].to_vec();
            self.t.flush_block(Some(&buf), stored_len, last, 6, 0);
        } else {
            self.t.flush_block(None, stored_len, last, 6, 0);
        }
        self.block_start = self.strstart as i64;
        self.drain();
    }

    fn drain(&mut self) {
        self.t.flush_bits();
        let n = self.t.pending;
        self.out.extend_from_slice(&self.t.pending_buf[..n]);
        self.t.pending = 0;
        self.t.pending_out = 0;
    }

    /// `deflate_slow(s, Z_FINISH)` with unlimited output.
    fn deflate_slow(&mut self) {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0;
            if self.lookahead >= MIN_MATCH {
                hash_head = self.insert_string(self.strstart);
            }
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH - 1;
            if hash_head != 0 && self.prev_length < self.max_lazy_match && self.strstart - hash_head <= self.max_dist() {
                self.match_length = self.longest_match(hash_head);
                if self.match_length <= 5 && (self.match_length == MIN_MATCH && self.strstart - self.match_start > TOO_FAR) {
                    self.match_length = MIN_MATCH - 1;
                }
            }
            if self.prev_length >= MIN_MATCH && self.match_length <= self.prev_length {
                let max_insert = self.strstart + self.lookahead - MIN_MATCH;
                let bflush = self.t.tally_dist(self.strstart - 1 - self.prev_match, self.prev_length - MIN_MATCH);
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        self.insert_string(self.strstart);
                    }
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                self.match_available = false;
                self.match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if bflush {
                    self.flush_block(false);
                }
            } else if self.match_available {
                let c = self.window[(self.strstart - 1) as usize];
                if self.t.tally_lit(c) {
                    self.flush_block(false);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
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
        self.flush_block(true);
    }
}

/// `compress2(level)` of stock zlib 1.3.1 for levels 4..9 (`deflate_slow`).
pub fn compress(level: i32, data: &[u8]) -> Vec<u8> {
    // good, lazy, nice, chain of configuration_table
    let (good, lazy, nice, chain) = match level {
        4 => (4, 4, 16, 16),
        5 => (8, 16, 32, 32),
        7 => (8, 32, 128, 256),
        8 => (32, 128, 258, 1024),
        9 => (32, 258, 258, 4096),
        _ => (8, 16, 128, 128),
    };
    let mem_level = 8;
    let w_size = 1u32 << 15;
    let hash_bits = mem_level + 7;
    let mut s = Stock {
        input: data,
        in_pos: 0,
        t: Trees::new(1 << (mem_level + 6)),
        out: Vec::new(),
        w_size,
        w_mask: w_size - 1,
        window_size: 2 * w_size,
        window: vec![0; 2 * w_size as usize + MAX_MATCH as usize + 16],
        prev: vec![0; w_size as usize],
        head: vec![0; 1 << hash_bits],
        ins_h: 0,
        hash_mask: (1 << hash_bits) - 1,
        hash_shift: (hash_bits + MIN_MATCH - 1) / MIN_MATCH,
        block_start: 0,
        match_length: MIN_MATCH - 1,
        prev_match: 0,
        match_available: false,
        strstart: 0,
        match_start: 0,
        lookahead: 0,
        prev_length: MIN_MATCH - 1,
        max_chain_length: chain,
        max_lazy_match: lazy,
        good_match: good,
        nice_match: nice,
        insert: 0,
        adler: 1,
    };
    let level_flags: u32 = match level {
        0 | 1 => 0,
        2..=5 => 1,
        6 | -1 => 2,
        _ => 3,
    };
    let mut header: u32 = (8 + (7 << 4)) << 8 | (level_flags << 6);
    header += 31 - (header % 31);
    s.out.extend_from_slice(&(header as u16).to_be_bytes());
    s.deflate_slow();
    let a = s.adler;
    s.out.extend_from_slice(&a.to_be_bytes());
    s.out
}
