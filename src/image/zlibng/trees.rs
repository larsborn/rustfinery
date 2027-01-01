//! Huffman tree construction and block emission, a port of `trees.c` / `trees_emit.h` of
//! zlib-ng 2.3.3 (the bit stream is identical to that of stock zlib's `trees.c`).
//!
//! The 64-bit bit buffer and the points at which it spills into the pending buffer are
//! reproduced exactly, because `pending` decides how much output a `deflate()` call writes
//! and therefore how the stream reacts to a full output buffer.

pub const LENGTH_CODES: usize = 29;
pub const LITERALS: usize = 256;
pub const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
pub const D_CODES: usize = 30;
pub const BL_CODES: usize = 19;
pub const HEAP_SIZE: usize = 2 * L_CODES + 1;
pub const MAX_BITS: usize = 15;
const MAX_BL_BITS: u32 = 7;
pub const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;

pub const STORED_BLOCK: u32 = 0;
pub const STATIC_TREES: u32 = 1;
pub const DYN_TREES: u32 = 2;

pub const EXTRA_LBITS: [u32; LENGTH_CODES] =
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
pub const EXTRA_DBITS: [u32; D_CODES] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const EXTRA_BLBITS: [u32; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// The static tables of `trees_tbl.h`, computed as `tr_static_init` of zlib does.
pub struct Tables {
    pub sl_code: [u16; L_CODES + 2],
    pub sl_len: [u16; L_CODES + 2],
    pub sd_code: [u16; D_CODES],
    pub sd_len: [u16; D_CODES],
    pub length_code: [u8; 256],
    pub dist_code: [u8; 512],
    pub base_length: [u32; LENGTH_CODES],
    pub base_dist: [u32; D_CODES],
}

fn bi_reverse(code: u32, len: u32) -> u16 {
    let mut res = 0u32;
    let mut c = code;
    for _ in 0..len {
        res = (res << 1) | (c & 1);
        c >>= 1;
    }
    res as u16
}

fn gen_codes(code: &mut [u16], len: &[u16], max_code: i32, bl_count: &[u16; MAX_BITS + 1]) {
    let mut next_code = [0u16; MAX_BITS + 1];
    let mut c: u32 = 0;
    for bits in 1..=MAX_BITS {
        c = (c + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = c as u16;
    }
    for n in 0..=(max_code.max(-1)) {
        let n = n as usize;
        let l = len[n] as usize;
        if l == 0 {
            continue;
        }
        code[n] = bi_reverse(next_code[l] as u32, l as u32);
        next_code[l] = next_code[l].wrapping_add(1);
    }
}

impl Tables {
    pub fn new() -> Tables {
        let mut t = Tables {
            sl_code: [0; L_CODES + 2],
            sl_len: [0; L_CODES + 2],
            sd_code: [0; D_CODES],
            sd_len: [0; D_CODES],
            length_code: [0; 256],
            dist_code: [0; 512],
            base_length: [0; LENGTH_CODES],
            base_dist: [0; D_CODES],
        };
        let mut length = 0usize;
        let mut code = 0usize;
        while code < LENGTH_CODES - 1 {
            t.base_length[code] = length as u32;
            for _ in 0..(1 << EXTRA_LBITS[code]) {
                t.length_code[length] = code as u8;
                length += 1;
            }
            code += 1;
        }
        t.length_code[length - 1] = code as u8;
        let mut dist = 0usize;
        for code in 0..16 {
            t.base_dist[code] = dist as u32;
            for _ in 0..(1 << EXTRA_DBITS[code]) {
                t.dist_code[dist] = code as u8;
                dist += 1;
            }
        }
        dist >>= 7;
        for code in 16..D_CODES {
            t.base_dist[code] = (dist << 7) as u32;
            for _ in 0..(1 << (EXTRA_DBITS[code] - 7)) {
                t.dist_code[256 + dist] = code as u8;
                dist += 1;
            }
        }
        let mut bl_count = [0u16; MAX_BITS + 1];
        for n in 0..=287usize {
            let l = match n {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
            t.sl_len[n] = l;
            bl_count[l as usize] += 1;
        }
        let lens = t.sl_len;
        gen_codes(&mut t.sl_code, &lens, (L_CODES + 1) as i32, &bl_count);
        for n in 0..D_CODES {
            t.sd_len[n] = 5;
            t.sd_code[n] = bi_reverse(n as u32, 5);
        }
        t
    }

    #[inline]
    pub fn d_code(&self, dist: u32) -> usize {
        if dist < 256 {
            self.dist_code[dist as usize] as usize
        } else {
            self.dist_code[256 + (dist >> 7) as usize] as usize
        }
    }
}

/// A dynamic tree: `fc` is the union `Freq`/`Code`, `dl` the union `Dad`/`Len` of `ct_data`.
#[derive(Clone)]
pub struct Tree {
    pub fc: Vec<u16>,
    pub dl: Vec<u16>,
    pub max_code: i32,
}

impl Tree {
    fn new(n: usize) -> Tree {
        Tree { fc: vec![0; n], dl: vec![0; n], max_code: 0 }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Which {
    L,
    D,
    BL,
}

/// Tree, heap and bit buffer state of a deflate stream, plus the pending buffer.
pub struct Trees {
    pub ltree: Tree,
    pub dtree: Tree,
    pub bltree: Tree,
    heap: Vec<i32>,
    heap_len: i32,
    heap_max: i32,
    depth: Vec<u8>,
    bl_count: [u16; MAX_BITS + 1],
    /// `opt_len` and `static_len` are `unsigned long`, 32 bits on Windows.
    pub opt_len: u32,
    pub static_len: u32,
    pub bi_buf: u64,
    pub bi_valid: u32,
    pub pending_buf: Vec<u8>,
    pub pending: usize,
    pub pending_out: usize,
    pub pending_buf_size: usize,
    pub d_buf: Vec<u16>,
    pub l_buf: Vec<u8>,
    pub sym_next: usize,
    pub sym_end: usize,
    pub matches: u32,
    pub tables: Tables,
}

impl Trees {
    pub fn new(lit_bufsize: usize) -> Trees {
        let mut t = Trees {
            ltree: Tree::new(HEAP_SIZE),
            dtree: Tree::new(2 * D_CODES + 1),
            bltree: Tree::new(2 * BL_CODES + 1),
            heap: vec![0; 2 * L_CODES + 1],
            heap_len: 0,
            heap_max: 0,
            depth: vec![0; 2 * L_CODES + 1],
            bl_count: [0; MAX_BITS + 1],
            opt_len: 0,
            static_len: 0,
            bi_buf: 0,
            bi_valid: 0,
            pending_buf: vec![0; lit_bufsize * 4 + 64],
            pending: 0,
            pending_out: 0,
            pending_buf_size: lit_bufsize * 4,
            d_buf: vec![0; lit_bufsize],
            l_buf: vec![0; lit_bufsize],
            sym_next: 0,
            sym_end: lit_bufsize - 1,
            matches: 0,
            tables: Tables::new(),
        };
        t.init_block();
        t
    }

    pub fn init_block(&mut self) {
        for n in 0..L_CODES {
            self.ltree.fc[n] = 0;
        }
        for n in 0..D_CODES {
            self.dtree.fc[n] = 0;
        }
        for n in 0..BL_CODES {
            self.bltree.fc[n] = 0;
        }
        self.ltree.fc[END_BLOCK] = 1;
        self.opt_len = 0;
        self.static_len = 0;
        self.sym_next = 0;
        self.matches = 0;
    }

    // ---------------------------------------------------------------- pending buffer

    #[inline]
    fn ensure(&mut self, n: usize) {
        if self.pending + n > self.pending_buf.len() {
            self.pending_buf.resize(self.pending + n + 1024, 0);
        }
    }

    #[inline]
    pub fn put_byte(&mut self, b: u8) {
        self.ensure(1);
        self.pending_buf[self.pending] = b;
        self.pending += 1;
    }

    #[inline]
    pub fn put_short(&mut self, w: u16) {
        self.ensure(2);
        self.pending_buf[self.pending..self.pending + 2].copy_from_slice(&w.to_le_bytes());
        self.pending += 2;
    }

    #[inline]
    pub fn put_short_msb(&mut self, w: u16) {
        self.ensure(2);
        self.pending_buf[self.pending..self.pending + 2].copy_from_slice(&w.to_be_bytes());
        self.pending += 2;
    }

    #[inline]
    pub fn put_uint32(&mut self, w: u32) {
        self.ensure(4);
        self.pending_buf[self.pending..self.pending + 4].copy_from_slice(&w.to_le_bytes());
        self.pending += 4;
    }

    #[inline]
    pub fn put_uint32_msb(&mut self, w: u32) {
        self.ensure(4);
        self.pending_buf[self.pending..self.pending + 4].copy_from_slice(&w.to_be_bytes());
        self.pending += 4;
    }

    #[inline]
    fn put_uint64(&mut self, w: u64) {
        self.ensure(8);
        self.pending_buf[self.pending..self.pending + 8].copy_from_slice(&w.to_le_bytes());
        self.pending += 8;
    }

    pub fn put_bytes(&mut self, data: &[u8]) {
        self.ensure(data.len());
        self.pending_buf[self.pending..self.pending + data.len()].copy_from_slice(data);
        self.pending += data.len();
    }

    // ---------------------------------------------------------------- bit output

    #[inline]
    pub fn send_bits(&mut self, val: u64, len: u32) {
        let total_bits = self.bi_valid + len;
        if total_bits < 64 && self.bi_valid < 64 {
            self.bi_buf |= val << self.bi_valid;
            self.bi_valid = total_bits;
        } else if self.bi_valid >= 64 {
            let b = self.bi_buf;
            self.put_uint64(b);
            self.bi_buf = val;
            self.bi_valid = len;
        } else {
            self.bi_buf |= val << self.bi_valid;
            let b = self.bi_buf;
            self.put_uint64(b);
            self.bi_buf = if self.bi_valid == 0 { 0 } else { val >> (64 - self.bi_valid) };
            self.bi_valid = total_bits - 64;
        }
    }

    pub fn bi_windup(&mut self) {
        if self.bi_valid > 56 {
            let b = self.bi_buf;
            self.put_uint64(b);
        } else {
            // bi_valid is an int32_t: it may become negative here.
            let mut valid = self.bi_valid as i32;
            if valid > 24 {
                let b = self.bi_buf as u32;
                self.put_uint32(b);
                self.bi_buf >>= 32;
                valid -= 32;
            }
            if valid > 8 {
                let b = self.bi_buf as u16;
                self.put_short(b);
                self.bi_buf >>= 16;
                valid -= 16;
            }
            if valid > 0 {
                let b = self.bi_buf as u8;
                self.put_byte(b);
            }
        }
        self.bi_buf = 0;
        self.bi_valid = 0;
    }

    /// `zng_tr_flush_bits`: flush the bit buffer, keeping at most 7 bits in it.
    pub fn flush_bits(&mut self) {
        if self.bi_valid >= 48 {
            let b = self.bi_buf;
            self.put_uint32(b as u32);
            self.put_short((b >> 32) as u16);
            self.bi_buf >>= 48;
            self.bi_valid -= 48;
        } else if self.bi_valid >= 32 {
            let b = self.bi_buf;
            self.put_uint32(b as u32);
            self.bi_buf >>= 32;
            self.bi_valid -= 32;
        }
        if self.bi_valid >= 16 {
            let b = self.bi_buf;
            self.put_short(b as u16);
            self.bi_buf >>= 16;
            self.bi_valid -= 16;
        }
        if self.bi_valid >= 8 {
            let b = self.bi_buf;
            self.put_byte(b as u8);
            self.bi_buf >>= 8;
            self.bi_valid -= 8;
        }
    }

    #[inline]
    pub fn emit_tree(&mut self, typ: u32, last: bool) {
        self.send_bits(((typ << 1) + last as u32) as u64, 3);
    }

    #[inline]
    pub fn emit_lit_static(&mut self, c: usize) {
        let (code, len) = (self.tables.sl_code[c], self.tables.sl_len[c]);
        self.send_bits(code as u64, len as u32);
    }

    #[inline]
    pub fn emit_end_block_static(&mut self, last: bool) {
        self.emit_lit_static(END_BLOCK);
        if last {
            self.bi_windup();
        }
    }

    /// `zng_emit_dist` with the static trees; `lc` is the length - 3, `dist` the distance.
    pub fn emit_dist_static(&mut self, lc: u32, dist: u32) {
        let (bits, len) = self.dist_bits(true, lc, dist);
        self.send_bits(bits, len);
    }

    fn dist_bits(&self, stat: bool, mut lc: u32, mut dist: u32) -> (u64, u32) {
        let t = &self.tables;
        let code = t.length_code[lc as usize] as usize;
        let c = code + LITERALS + 1;
        let (lcode, llen) = if stat { (t.sl_code[c], t.sl_len[c]) } else { (self.ltree.fc[c], self.ltree.dl[c]) };
        let mut match_bits = lcode as u64;
        let mut match_bits_len = llen as u32;
        let extra = EXTRA_LBITS[code];
        if extra != 0 {
            lc -= t.base_length[code];
            match_bits |= (lc as u64) << match_bits_len;
            match_bits_len += extra;
        }
        dist -= 1;
        let code = t.d_code(dist);
        let (dcode, dlen) = if stat { (t.sd_code[code], t.sd_len[code]) } else { (self.dtree.fc[code], self.dtree.dl[code]) };
        match_bits |= (dcode as u64) << match_bits_len;
        match_bits_len += dlen as u32;
        let extra = EXTRA_DBITS[code];
        if extra != 0 {
            dist -= t.base_dist[code];
            match_bits |= (dist as u64) << match_bits_len;
            match_bits_len += extra;
        }
        (match_bits, match_bits_len)
    }

    // ---------------------------------------------------------------- tallying

    #[inline]
    pub fn tally_lit(&mut self, c: u8) -> bool {
        self.d_buf[self.sym_next] = 0;
        self.l_buf[self.sym_next] = c;
        self.sym_next += 1;
        self.ltree.fc[c as usize] = self.ltree.fc[c as usize].wrapping_add(1);
        self.sym_next == self.sym_end
    }

    #[inline]
    pub fn tally_dist(&mut self, dist: u32, len: u32) -> bool {
        self.d_buf[self.sym_next] = dist as u16;
        self.l_buf[self.sym_next] = len as u8;
        self.sym_next += 1;
        self.matches = self.matches.wrapping_add(1);
        let d = dist - 1;
        let lcode = self.tables.length_code[len as usize] as usize + LITERALS + 1;
        self.ltree.fc[lcode] = self.ltree.fc[lcode].wrapping_add(1);
        let dc = self.tables.d_code(d);
        self.dtree.fc[dc] = self.dtree.fc[dc].wrapping_add(1);
        self.sym_next == self.sym_end
    }

    // ---------------------------------------------------------------- tree construction

    fn tree_mut(&mut self, w: Which) -> &mut Tree {
        match w {
            Which::L => &mut self.ltree,
            Which::D => &mut self.dtree,
            Which::BL => &mut self.bltree,
        }
    }

    #[inline]
    fn smaller(tree: &Tree, depth: &[u8], n: i32, m: i32) -> bool {
        let (n, m) = (n as usize, m as usize);
        tree.fc[n] < tree.fc[m] || (tree.fc[n] == tree.fc[m] && depth[n] <= depth[m])
    }

    fn pqdownheap(tree: &Tree, depth: &[u8], heap: &mut [i32], heap_len: i32, mut k: i32) {
        let mut j = k << 1;
        let v = heap[k as usize];
        while j <= heap_len {
            if j < heap_len && Self::smaller(tree, depth, heap[(j + 1) as usize], heap[j as usize]) {
                j += 1;
            }
            if Self::smaller(tree, depth, v, heap[j as usize]) {
                break;
            }
            heap[k as usize] = heap[j as usize];
            k = j;
            j <<= 1;
        }
        heap[k as usize] = v;
    }

    fn build_tree(&mut self, w: Which) {
        let (has_stree, elems, extra, base, max_length): (bool, usize, &[u32], usize, u32) = match w {
            Which::L => (true, L_CODES, &EXTRA_LBITS, LITERALS + 1, MAX_BITS as u32),
            Which::D => (true, D_CODES, &EXTRA_DBITS, 0, MAX_BITS as u32),
            Which::BL => (false, BL_CODES, &EXTRA_BLBITS, 0, MAX_BL_BITS),
        };
        let mut tree = std::mem::replace(self.tree_mut(w), Tree::new(0));
        let slen = |n: usize, t: &Tables| -> u32 {
            match w {
                Which::L => t.sl_len[n] as u32,
                Which::D => t.sd_len[n] as u32,
                Which::BL => 0,
            }
        };
        let mut max_code: i32 = -1;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE as i32;
        for n in 0..elems {
            if tree.fc[n] != 0 {
                self.heap_len += 1;
                self.heap[self.heap_len as usize] = n as i32;
                max_code = n as i32;
                self.depth[n] = 0;
            } else {
                tree.dl[n] = 0;
            }
        }
        while self.heap_len < 2 {
            let node = if max_code < 2 {
                max_code += 1;
                max_code
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len as usize] = node;
            tree.fc[node as usize] = 1;
            self.depth[node as usize] = 0;
            self.opt_len = self.opt_len.wrapping_sub(1);
            if has_stree {
                self.static_len = self.static_len.wrapping_sub(slen(node as usize, &self.tables));
            }
        }
        tree.max_code = max_code;
        let mut n = self.heap_len / 2;
        while n >= 1 {
            Self::pqdownheap(&tree, &self.depth, &mut self.heap, self.heap_len, n);
            n -= 1;
        }
        let mut node = elems as i32;
        loop {
            // pqremove
            let n = self.heap[1];
            self.heap[1] = self.heap[self.heap_len as usize];
            self.heap_len -= 1;
            Self::pqdownheap(&tree, &self.depth, &mut self.heap, self.heap_len, 1);
            let m = self.heap[1];
            self.heap_max -= 1;
            self.heap[self.heap_max as usize] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max as usize] = m;
            let (nu, mu, nd) = (n as usize, m as usize, node as usize);
            tree.fc[nd] = tree.fc[nu].wrapping_add(tree.fc[mu]);
            self.depth[nd] = (if self.depth[nu] >= self.depth[mu] { self.depth[nu] } else { self.depth[mu] }).wrapping_add(1);
            tree.dl[nu] = node as u16;
            tree.dl[mu] = node as u16;
            self.heap[1] = node;
            node += 1;
            Self::pqdownheap(&tree, &self.depth, &mut self.heap, self.heap_len, 1);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max as usize] = self.heap[1];

        // gen_bitlen
        for b in 0..=MAX_BITS {
            self.bl_count[b] = 0;
        }
        let root = self.heap[self.heap_max as usize] as usize;
        tree.dl[root] = 0;
        let mut overflow: i32 = 0;
        let mut h = self.heap_max as usize + 1;
        while h < HEAP_SIZE {
            let n = self.heap[h] as usize;
            let mut bits = tree.dl[tree.dl[n] as usize] as u32 + 1;
            if bits > max_length {
                bits = max_length;
                overflow += 1;
            }
            tree.dl[n] = bits as u16;
            h += 1;
            if n as i32 > max_code {
                continue;
            }
            self.bl_count[bits as usize] += 1;
            let mut xbits = 0;
            if n >= base {
                xbits = extra[n - base];
            }
            let f = tree.fc[n] as u32;
            self.opt_len = self.opt_len.wrapping_add(f.wrapping_mul(bits + xbits));
            if has_stree {
                self.static_len = self.static_len.wrapping_add(f.wrapping_mul(slen(n, &self.tables) + xbits));
            }
        }
        if overflow != 0 {
            loop {
                let mut bits = max_length as usize - 1;
                while self.bl_count[bits] == 0 {
                    bits -= 1;
                }
                self.bl_count[bits] -= 1;
                self.bl_count[bits + 1] += 2;
                self.bl_count[max_length as usize] -= 1;
                overflow -= 2;
                if overflow <= 0 {
                    break;
                }
            }
            let mut h = HEAP_SIZE;
            let mut bits = max_length as usize;
            while bits != 0 {
                let mut n = self.bl_count[bits];
                while n != 0 {
                    h -= 1;
                    let m = self.heap[h] as usize;
                    if m as i32 > max_code {
                        continue;
                    }
                    if tree.dl[m] as usize != bits {
                        self.opt_len = self.opt_len.wrapping_add((bits as u32).wrapping_mul(tree.fc[m] as u32));
                        self.opt_len = self.opt_len.wrapping_sub((tree.dl[m] as u32).wrapping_mul(tree.fc[m] as u32));
                        tree.dl[m] = bits as u16;
                    }
                    n -= 1;
                }
                bits -= 1;
            }
        }
        let dl = tree.dl.clone();
        let bl_count = self.bl_count;
        gen_codes(&mut tree.fc, &dl, max_code, &bl_count);
        *self.tree_mut(w) = tree;
    }

    fn scan_tree(&mut self, w: Which) {
        let tree = if w == Which::L { &mut self.ltree } else { &mut self.dtree };
        let max_code = tree.max_code;
        let mut prevlen: i32 = -1;
        let mut nextlen = tree.dl[0] as i32;
        let mut count: u16 = 0;
        let mut max_count: u16 = 7;
        let mut min_count: u16 = 4;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        tree.dl[(max_code + 1) as usize] = 0xffff;
        let bl = &mut self.bltree.fc;
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = tree.dl[(n + 1) as usize] as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                bl[curlen as usize] = bl[curlen as usize].wrapping_add(count);
            } else if curlen != 0 {
                if curlen != prevlen {
                    bl[curlen as usize] = bl[curlen as usize].wrapping_add(1);
                }
                bl[REP_3_6] = bl[REP_3_6].wrapping_add(1);
            } else if count <= 10 {
                bl[REPZ_3_10] = bl[REPZ_3_10].wrapping_add(1);
            } else {
                bl[REPZ_11_138] = bl[REPZ_11_138].wrapping_add(1);
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    #[inline]
    fn send_bl_code(&mut self, c: usize) {
        let (code, len) = (self.bltree.fc[c], self.bltree.dl[c]);
        self.send_bits(code as u64, len as u32);
    }

    fn send_tree(&mut self, w: Which, max_code: i32) {
        let lens: Vec<u16> = if w == Which::L { self.ltree.dl.clone() } else { self.dtree.dl.clone() };
        let mut prevlen: i32 = -1;
        let mut nextlen = lens[0] as i32;
        let mut count: i32 = 0;
        let mut max_count = 7;
        let mut min_count = 4;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = lens[(n + 1) as usize] as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                loop {
                    self.send_bl_code(curlen as usize);
                    count -= 1;
                    if count == 0 {
                        break;
                    }
                }
            } else if curlen != 0 {
                if curlen != prevlen {
                    self.send_bl_code(curlen as usize);
                    count -= 1;
                }
                self.send_bl_code(REP_3_6);
                self.send_bits((count - 3) as u64, 2);
            } else if count <= 10 {
                self.send_bl_code(REPZ_3_10);
                self.send_bits((count - 3) as u64, 3);
            } else {
                self.send_bl_code(REPZ_11_138);
                self.send_bits((count - 11) as u64, 7);
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    fn build_bl_tree(&mut self) -> usize {
        self.scan_tree(Which::L);
        self.scan_tree(Which::D);
        self.build_tree(Which::BL);
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 {
            if self.bltree.dl[BL_ORDER[max_blindex]] != 0 {
                break;
            }
            max_blindex -= 1;
        }
        self.opt_len = self.opt_len.wrapping_add(3 * (max_blindex as u32 + 1) + 5 + 5 + 4);
        max_blindex
    }

    fn send_all_trees(&mut self, lcodes: usize, dcodes: usize, blcodes: usize) {
        self.send_bits((lcodes - 257) as u64, 5);
        self.send_bits((dcodes - 1) as u64, 5);
        self.send_bits((blcodes - 4) as u64, 4);
        for rank in 0..blcodes {
            let l = self.bltree.dl[BL_ORDER[rank]];
            self.send_bits(l as u64, 3);
        }
        self.send_tree(Which::L, lcodes as i32 - 1);
        self.send_tree(Which::D, dcodes as i32 - 1);
    }

    /// `zng_tr_stored_block`.
    pub fn stored_block(&mut self, buf: &[u8], last: bool) {
        self.emit_tree(STORED_BLOCK, last);
        self.bi_windup();
        let len = buf.len() as u16;
        self.put_short(len);
        self.put_short(!len);
        self.put_bytes(buf);
    }

    fn compress_block(&mut self, stat: bool) {
        let sym_next = self.sym_next;
        let mut sx = 0;
        while sx < sym_next {
            let dist = self.d_buf[sx] as u32;
            let lc = self.l_buf[sx] as u32;
            sx += 1;
            if dist == 0 {
                let (code, len) = if stat {
                    (self.tables.sl_code[lc as usize], self.tables.sl_len[lc as usize])
                } else {
                    (self.ltree.fc[lc as usize], self.ltree.dl[lc as usize])
                };
                self.send_bits(code as u64, len as u32);
            } else {
                let (bits, len) = self.dist_bits(stat, lc, dist);
                self.send_bits(bits, len);
            }
        }
        let (code, len) = if stat {
            (self.tables.sl_code[END_BLOCK], self.tables.sl_len[END_BLOCK])
        } else {
            (self.ltree.fc[END_BLOCK], self.ltree.dl[END_BLOCK])
        };
        self.send_bits(code as u64, len as u32);
    }

    /// `zng_tr_flush_block`: `buf` is the block's input if it is still in the window.
    pub fn flush_block(&mut self, buf: Option<&[u8]>, stored_len: u32, last: bool, level: i32, strategy: i32) {
        let mut opt_lenb: u32;
        let static_lenb: u32;
        let mut max_blindex = 0;
        if self.sym_next == 0 {
            opt_lenb = 0;
            static_lenb = 0;
            self.static_len = 7;
        } else if level > 0 {
            self.build_tree(Which::L);
            self.build_tree(Which::D);
            max_blindex = self.build_bl_tree();
            opt_lenb = self.opt_len.wrapping_add(3 + 7) >> 3;
            static_lenb = self.static_len.wrapping_add(3 + 7) >> 3;
            if static_lenb <= opt_lenb || strategy == super::deflate::Z_FIXED {
                opt_lenb = static_lenb;
            }
        } else {
            opt_lenb = stored_len.wrapping_add(5);
            static_lenb = opt_lenb;
        }
        if stored_len.wrapping_add(4) <= opt_lenb && buf.is_some() {
            self.stored_block(buf.unwrap(), last);
        } else if static_lenb == opt_lenb {
            self.emit_tree(STATIC_TREES, last);
            self.compress_block(true);
        } else {
            self.emit_tree(DYN_TREES, last);
            let (l, d) = (self.ltree.max_code as usize + 1, self.dtree.max_code as usize + 1);
            self.send_all_trees(l, d, max_blindex + 1);
            self.compress_block(false);
        }
        self.init_block();
        if last {
            self.bi_windup();
        }
    }
}
