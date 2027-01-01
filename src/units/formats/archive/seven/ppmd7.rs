//! The PPMd method of 7z archives: PPMd variant H by Dmitry Shkarin with the range coder of 7z,
//! as implemented by `Ppmd7.c` and `Ppmd7Dec.c` of 7-Zip, which the reference uses through
//! `pyppmd.Ppmd7Decoder`.
//!
//! The model lives in one block of memory in which contexts, symbol statistics and the text
//! refer to each other by offsets, as in the original; the layout of the records matters,
//! since the model is restarted when the memory is exhausted. The structure follows the port of
//! variant I in `src/units/formats/archive/zip/ppmd8.rs`.

const MAX_FREQ: u32 = 124;
const UNIT_SIZE: u32 = 12;
const NUM_INDEXES: usize = 38;
const INT_BITS: u32 = 7;
const PERIOD_BITS: u32 = 7;
const BIN_SCALE: u32 = 1 << (INT_BITS + PERIOD_BITS);
const TOP: u32 = 1 << 24;
const MAX_ORDER: usize = 64;

const INIT_BIN_ESC: [u16; 8] = [0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051];
const EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

/// The input ended.
struct NeedInput;

#[derive(Clone, Copy, Default)]
struct See {
    summ: u16,
    shift: u8,
    count: u8,
}

#[derive(Clone, Copy)]
enum SeeRef {
    Dummy,
    At(usize, usize),
}

/// `CPpmd_State`: a symbol, its frequency and the reference to what follows it.
#[derive(Clone, Copy, Default)]
struct State {
    symbol: u8,
    freq: u8,
    successor: u32,
}

struct Ppmd7<'a> {
    mem: Vec<u8>,
    min_context: u32,
    max_context: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
    hi_bits_flag: u32,
    run_length: i32,
    init_rl: i32,
    size: u32,
    glue_count: u32,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    units_start: u32,
    align_offset: u32,
    range: u32,
    code: u32,
    indx2units: [u8; NUM_INDEXES],
    units2indx: [u8; 128],
    free_list: [u32; NUM_INDEXES],
    ns2indx: [u8; 256],
    ns2bsindx: [u8; 256],
    hb2flag: [u8; 256],
    dummy_see: See,
    see: [[See; 16]; 25],
    bin_summ: Box<[[u16; 64]; 128]>,
    input: &'a [u8],
    position: usize,
}

/// Allocates zeroed memory, or fails like `malloc` does. The pages are not touched, so that a
/// large model that is barely used costs little.
fn zeroed(size: usize) -> Option<Vec<u8>> {
    let layout = std::alloc::Layout::array::<u8>(size).ok()?;
    if size == 0 {
        return Some(Vec::new());
    }
    // SAFETY: the layout has a nonzero size; the memory is owned by the vector, which frees it
    // with the global allocator and the same layout (alignment 1, capacity `size`).
    unsafe {
        let ptr = std::alloc::alloc_zeroed(layout);
        if ptr.is_null() {
            return None;
        }
        Some(Vec::from_raw_parts(ptr, size, size))
    }
}

impl<'a> Ppmd7<'a> {
    fn new(input: &'a [u8], max_order: u32, size: u32) -> Option<Ppmd7<'a>> {
        let align_offset = 4 - (size & 3);
        let mem = zeroed(align_offset as usize + size as usize + UNIT_SIZE as usize)?;
        let mut p = Ppmd7 {
            mem,
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order,
            hi_bits_flag: 0,
            run_length: 0,
            init_rl: 0,
            size,
            glue_count: 0,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            align_offset,
            range: 0xFFFF_FFFF,
            code: 0,
            indx2units: [0; NUM_INDEXES],
            units2indx: [0; 128],
            free_list: [0; NUM_INDEXES],
            ns2indx: [0; 256],
            ns2bsindx: [0; 256],
            hb2flag: [0; 256],
            dummy_see: See::default(),
            see: [[See::default(); 16]; 25],
            bin_summ: Box::new([[0; 64]; 128]),
            input,
            position: 0,
        };
        let mut k = 0usize;
        for i in 0..NUM_INDEXES {
            let step = if i >= 12 { 4 } else { (i >> 2) + 1 };
            for _ in 0..step {
                p.units2indx[k] = i as u8;
                k += 1;
            }
            p.indx2units[i] = k as u8;
        }
        p.ns2bsindx[0] = 0;
        p.ns2bsindx[1] = 2;
        p.ns2bsindx[2..11].fill(4);
        p.ns2bsindx[11..].fill(6);
        for i in 0..3 {
            p.ns2indx[i] = i as u8;
        }
        let (mut m, mut k) = (3u32, 1u32);
        for i in 3..256 {
            p.ns2indx[i] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
        }
        p.hb2flag[0x40..].fill(8);
        p.restart_model();
        p.dummy_see = See { summ: 0, shift: PERIOD_BITS as u8, count: 64 };
        Some(p)
    }

    // -----------------------------------------------------------------------------------------
    // records in the memory

    fn u16_at(&self, at: u32) -> u32 {
        let at = at as usize;
        u16::from_le_bytes([self.mem[at], self.mem[at + 1]]) as u32
    }

    fn set_u16(&mut self, at: u32, value: u32) {
        let at = at as usize;
        self.mem[at..at + 2].copy_from_slice(&(value as u16).to_le_bytes());
    }

    fn u32_at(&self, at: u32) -> u32 {
        let at = at as usize;
        u32::from_le_bytes([self.mem[at], self.mem[at + 1], self.mem[at + 2], self.mem[at + 3]])
    }

    fn set_u32(&mut self, at: u32, value: u32) {
        let at = at as usize;
        self.mem[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    // A context: NumStats (u16), SummFreq (u16), Stats (u32), Suffix (u32).
    fn num_stats(&self, c: u32) -> u32 {
        self.u16_at(c)
    }

    fn set_num_stats(&mut self, c: u32, v: u32) {
        self.set_u16(c, v);
    }

    fn summ_freq(&self, c: u32) -> u32 {
        self.u16_at(c + 2)
    }

    fn set_summ_freq(&mut self, c: u32, v: u32) {
        self.set_u16(c + 2, v);
    }

    fn stats(&self, c: u32) -> u32 {
        self.u32_at(c + 4)
    }

    fn set_stats(&mut self, c: u32, v: u32) {
        self.set_u32(c + 4, v);
    }

    fn suffix(&self, c: u32) -> u32 {
        self.u32_at(c + 8)
    }

    fn set_suffix(&mut self, c: u32, v: u32) {
        self.set_u32(c + 8, v);
    }

    fn one_state(c: u32) -> u32 {
        c + 2
    }

    // A state: Symbol (u8), Freq (u8), Successor (u32 in two halves).
    fn symbol(&self, s: u32) -> u8 {
        self.mem[s as usize]
    }

    fn freq(&self, s: u32) -> u32 {
        self.mem[s as usize + 1] as u32
    }

    fn set_freq(&mut self, s: u32, v: u32) {
        self.mem[s as usize + 1] = v as u8;
    }

    fn successor(&self, s: u32) -> u32 {
        self.u32_at(s + 2)
    }

    fn set_successor(&mut self, s: u32, v: u32) {
        self.set_u32(s + 2, v);
    }

    fn state(&self, s: u32) -> State {
        State { symbol: self.symbol(s), freq: self.mem[s as usize + 1], successor: self.successor(s) }
    }

    fn set_state(&mut self, s: u32, state: State) {
        self.mem[s as usize] = state.symbol;
        self.mem[s as usize + 1] = state.freq;
        self.set_successor(s, state.successor);
    }

    fn swap_states(&mut self, a: u32, b: u32) {
        let (x, y) = (self.state(a), self.state(b));
        self.set_state(a, y);
        self.set_state(b, x);
    }

    fn copy_units(&mut self, to: u32, from: u32, units: u32) {
        let length = (units * UNIT_SIZE) as usize;
        self.mem.copy_within(from as usize..from as usize + length, to as usize);
    }

    // -----------------------------------------------------------------------------------------
    // the allocator

    fn i2u(&self, index: usize) -> u32 {
        self.indx2units[index] as u32
    }

    fn u2i(&self, units: u32) -> usize {
        self.units2indx[(units as usize).clamp(1, 128) - 1] as usize
    }

    fn insert_node(&mut self, node: u32, index: usize) {
        self.set_u32(node, self.free_list[index]);
        self.free_list[index] = node;
    }

    fn remove_node(&mut self, index: usize) -> u32 {
        let node = self.free_list[index];
        self.free_list[index] = self.u32_at(node);
        node
    }

    fn split_block(&mut self, ptr: u32, old_index: usize, new_index: usize) {
        let nu = self.i2u(old_index) - self.i2u(new_index);
        let ptr = ptr + self.i2u(new_index) * UNIT_SIZE;
        let mut i = self.u2i(nu);
        if self.i2u(i) != nu {
            i -= 1;
            let k = self.i2u(i);
            self.insert_node(ptr + k * UNIT_SIZE, (nu - k - 1) as usize);
        }
        self.insert_node(ptr, i);
    }

    // A node of the list of free blocks: Stamp (u16), NU (u16), Next (u32), Prev (u32).
    fn glue_free_blocks(&mut self) {
        let head = self.align_offset + self.size;
        let mut n = head;
        self.glue_count = 255;
        for i in 0..NUM_INDEXES {
            let nu = self.i2u(i);
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            while next != 0 {
                let node = next;
                self.set_u32(node + 4, n);
                self.set_u32(n + 8, next);
                n = next;
                next = self.u32_at(node);
                self.set_u16(node, 0);
                self.set_u16(node + 2, nu);
            }
        }
        self.set_u16(head, 1);
        self.set_u32(head + 4, n);
        self.set_u32(n + 8, head);
        if self.lo_unit != self.hi_unit {
            self.set_u16(self.lo_unit, 1);
        }
        while n != head {
            let node = n;
            let mut nu = self.u16_at(node + 2);
            loop {
                let node2 = node + nu * UNIT_SIZE;
                nu += self.u16_at(node2 + 2);
                if self.u16_at(node2) != 0 || nu >= 0x10000 {
                    break;
                }
                let prev2 = self.u32_at(node2 + 8);
                let next2 = self.u32_at(node2 + 4);
                self.set_u32(prev2 + 4, next2);
                self.set_u32(next2 + 8, prev2);
                self.set_u16(node + 2, nu);
            }
            n = self.u32_at(node + 4);
        }
        n = self.u32_at(head + 4);
        while n != head {
            let mut node = n;
            let next = self.u32_at(node + 4);
            let mut nu = self.u16_at(node + 2);
            while nu > 128 {
                self.insert_node(node, NUM_INDEXES - 1);
                nu -= 128;
                node += 128 * UNIT_SIZE;
            }
            let mut i = self.u2i(nu);
            if self.i2u(i) != nu {
                i -= 1;
                let k = self.i2u(i);
                self.insert_node(node + k * UNIT_SIZE, (nu - k - 1) as usize);
            }
            self.insert_node(node, i);
            n = next;
        }
    }

    fn alloc_units_rare(&mut self, index: usize) -> Option<u32> {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free_list[index] != 0 {
                return Some(self.remove_node(index));
            }
        }
        let mut i = index;
        loop {
            i += 1;
            if i == NUM_INDEXES {
                let bytes = self.i2u(index) * UNIT_SIZE;
                self.glue_count = self.glue_count.wrapping_sub(1) & 0xFF;
                if self.units_start - self.text > bytes {
                    self.units_start -= bytes;
                    return Some(self.units_start);
                }
                return None;
            }
            if self.free_list[i] != 0 {
                break;
            }
        }
        let block = self.remove_node(i);
        self.split_block(block, i, index);
        Some(block)
    }

    fn alloc_units(&mut self, index: usize) -> Option<u32> {
        if self.free_list[index] != 0 {
            return Some(self.remove_node(index));
        }
        let bytes = self.i2u(index) * UNIT_SIZE;
        if bytes <= self.hi_unit - self.lo_unit {
            let block = self.lo_unit;
            self.lo_unit += bytes;
            return Some(block);
        }
        self.alloc_units_rare(index)
    }

    fn shrink_units(&mut self, old: u32, old_nu: u32, new_nu: u32) -> u32 {
        let i0 = self.u2i(old_nu);
        let i1 = self.u2i(new_nu);
        if i0 == i1 {
            return old;
        }
        if self.free_list[i1] != 0 {
            let block = self.remove_node(i1);
            self.copy_units(block, old, new_nu);
            self.insert_node(old, i0);
            return block;
        }
        self.split_block(old, i0, i1);
        old
    }

    // -----------------------------------------------------------------------------------------
    // the model

    fn restart_model(&mut self) {
        self.free_list = [0; NUM_INDEXES];
        self.text = self.align_offset;
        self.hi_unit = self.text + self.size;
        self.units_start = self.hi_unit - self.size / 8 / UNIT_SIZE * 7 * UNIT_SIZE;
        self.lo_unit = self.units_start;
        self.glue_count = 0;
        self.order_fall = self.max_order;
        self.init_rl = -(self.max_order.min(12) as i32) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        self.hi_unit -= UNIT_SIZE;
        let root = self.hi_unit;
        self.min_context = root;
        self.max_context = root;
        self.set_suffix(root, 0);
        self.set_num_stats(root, 256);
        self.set_summ_freq(root, 256 + 1);
        self.found_state = self.lo_unit;
        self.set_stats(root, self.lo_unit);
        for i in 0..256u32 {
            self.set_state(self.lo_unit + i * 6, State { symbol: i as u8, freq: 1, successor: 0 });
        }
        self.lo_unit += 128 * UNIT_SIZE;
        for i in 0..128 {
            for k in 0..8 {
                let value = (BIN_SCALE - INIT_BIN_ESC[k] as u32 / (i as u32 + 2)) as u16;
                for m in (0..64).step_by(8) {
                    self.bin_summ[i][k + m] = value;
                }
            }
        }
        for i in 0..25 {
            for k in 0..16 {
                let shift = PERIOD_BITS - 4;
                self.see[i][k] = See { summ: ((5 * i as u32 + 10) << shift) as u16, shift: shift as u8, count: 4 };
            }
        }
    }

    fn create_successors(&mut self, skip: bool) -> Option<u32> {
        let mut c = self.min_context;
        let up_branch = self.successor(self.found_state);
        let found_symbol = self.symbol(self.found_state);
        let mut ps: Vec<u32> = Vec::with_capacity(MAX_ORDER);
        if !skip {
            ps.push(self.found_state);
        }
        while self.suffix(c) != 0 {
            c = self.suffix(c);
            let s = if self.num_stats(c) != 1 {
                let mut s = self.stats(c);
                while self.symbol(s) != found_symbol {
                    s += 6;
                }
                s
            } else {
                Self::one_state(c)
            };
            let successor = self.successor(s);
            if successor != up_branch {
                c = successor;
                if ps.is_empty() {
                    return Some(c);
                }
                break;
            }
            ps.push(s);
        }
        let up_symbol = self.mem[up_branch as usize];
        let mut up_state = State { symbol: up_symbol, freq: 0, successor: up_branch + 1 };
        if self.num_stats(c) == 1 {
            up_state.freq = self.freq(Self::one_state(c)) as u8;
        } else {
            let mut s = self.stats(c);
            while self.symbol(s) != up_symbol {
                s += 6;
            }
            let cf = self.freq(s) - 1;
            let s0 = self.summ_freq(c) - self.num_stats(c) - cf;
            let value = if 2 * cf <= s0 { (5 * cf > s0) as u32 } else { (2 * cf + 3 * s0 - 1) / (2 * s0) };
            up_state.freq = (1 + value) as u8;
        }
        while let Some(state) = ps.pop() {
            let c1 = if self.hi_unit != self.lo_unit {
                self.hi_unit -= UNIT_SIZE;
                self.hi_unit
            } else if self.free_list[0] != 0 {
                self.remove_node(0)
            } else {
                self.alloc_units_rare(0)?
            };
            self.set_num_stats(c1, 1);
            self.set_state(Self::one_state(c1), up_state);
            self.set_suffix(c1, c);
            self.set_successor(state, c1);
            c = c1;
        }
        Some(c)
    }

    fn update_model(&mut self) {
        let fs = self.found_state;
        let f_symbol = self.symbol(fs);
        let mut f_successor = self.successor(fs);
        if self.freq(fs) < MAX_FREQ / 4 && self.suffix(self.min_context) != 0 {
            let c = self.suffix(self.min_context);
            if self.num_stats(c) == 1 {
                let s = Self::one_state(c);
                if self.freq(s) < 32 {
                    self.set_freq(s, self.freq(s) + 1);
                }
            } else {
                let mut s = self.stats(c);
                if self.symbol(s) != f_symbol {
                    loop {
                        s += 6;
                        if self.symbol(s) == f_symbol {
                            break;
                        }
                    }
                    if self.freq(s) >= self.freq(s - 6) {
                        self.swap_states(s, s - 6);
                        s -= 6;
                    }
                }
                if self.freq(s) < MAX_FREQ - 9 {
                    self.set_freq(s, self.freq(s) + 2);
                    self.set_summ_freq(c, self.summ_freq(c) + 2);
                }
            }
        }
        if self.order_fall == 0 {
            match self.create_successors(true) {
                None => self.restart_model(),
                Some(c) => {
                    self.min_context = c;
                    self.max_context = c;
                    self.set_successor(self.found_state, c);
                }
            }
            return;
        }
        self.mem[self.text as usize] = f_symbol;
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restart_model();
            return;
        }
        if f_successor != 0 {
            if f_successor <= successor {
                match self.create_successors(false) {
                    None => {
                        self.restart_model();
                        return;
                    }
                    Some(cs) => f_successor = cs,
                }
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = f_successor;
                if self.max_context != self.min_context {
                    self.text -= 1;
                }
            }
        } else {
            self.set_successor(self.found_state, successor);
            f_successor = self.min_context;
        }
        let ns = self.num_stats(self.min_context);
        let f_freq = self.freq(self.found_state);
        let s0 = self.summ_freq(self.min_context).wrapping_sub(ns).wrapping_sub(f_freq.wrapping_sub(1));
        let mut c = self.max_context;
        while c != self.min_context {
            let ns1 = self.num_stats(c);
            if ns1 != 1 {
                if ns1 & 1 == 0 {
                    let old_nu = ns1 >> 1;
                    let i = self.u2i(old_nu);
                    if i != self.u2i(old_nu + 1) {
                        let Some(block) = self.alloc_units(i + 1) else {
                            self.restart_model();
                            return;
                        };
                        let old = self.stats(c);
                        self.copy_units(block, old, old_nu);
                        self.insert_node(old, i);
                        self.set_stats(c, block);
                    }
                }
                let sf = self.summ_freq(c);
                let add = (2 * ns1 < ns) as u32 + 2 * ((4 * ns1 <= ns) as u32 & (sf <= 8 * ns1) as u32);
                self.set_summ_freq(c, sf + add);
            } else {
                let Some(s) = self.alloc_units(0) else {
                    self.restart_model();
                    return;
                };
                let mut state = self.state(Self::one_state(c));
                self.set_stats(c, s);
                if (state.freq as u32) < MAX_FREQ / 4 - 1 {
                    state.freq <<= 1;
                } else {
                    state.freq = (MAX_FREQ - 4) as u8;
                }
                self.set_state(s, state);
                self.set_summ_freq(c, state.freq as u32 + self.init_esc + (ns > 3) as u32);
            }
            let mut cf = 2 * f_freq * (self.summ_freq(c) + 6);
            let sf = s0.wrapping_add(self.summ_freq(c));
            if cf < 6 * sf {
                cf = 1 + (cf > sf) as u32 + (cf >= 4 * sf) as u32;
                self.set_summ_freq(c, self.summ_freq(c) + 3);
            } else {
                cf = 4 + (cf >= 9 * sf) as u32 + (cf >= 12 * sf) as u32 + (cf >= 15 * sf) as u32;
                self.set_summ_freq(c, self.summ_freq(c) + cf);
            }
            let s = self.stats(c) + ns1 * 6;
            self.set_state(s, State { symbol: f_symbol, freq: cf as u8, successor });
            self.set_num_stats(c, ns1 + 1);
            c = self.suffix(c);
        }
        self.max_context = f_successor;
        self.min_context = f_successor;
    }

    fn rescale(&mut self) {
        let ctx = self.min_context;
        let stats = self.stats(ctx);
        let mut s = self.found_state;
        if s != stats {
            let found = self.state(s);
            while s != stats {
                let previous = self.state(s - 6);
                self.set_state(s, previous);
                s -= 6;
            }
            self.set_state(s, found);
        }
        let mut esc_freq = self.summ_freq(ctx).wrapping_sub(self.freq(s));
        self.set_freq(s, self.freq(s) + 4);
        let adder = (self.order_fall != 0) as u32;
        let scaled = (self.freq(s) + adder) >> 1;
        self.set_freq(s, scaled);
        let mut sum_freq = self.freq(s);
        let mut i = self.num_stats(ctx) - 1;
        loop {
            s += 6;
            esc_freq = esc_freq.wrapping_sub(self.freq(s));
            let scaled = (self.freq(s) + adder) >> 1;
            self.set_freq(s, scaled);
            sum_freq += scaled;
            if scaled > self.freq(s - 6) {
                let moved = self.state(s);
                let mut s1 = s;
                loop {
                    let previous = self.state(s1 - 6);
                    self.set_state(s1, previous);
                    s1 -= 6;
                    if s1 == stats || moved.freq as u32 <= self.freq(s1 - 6) {
                        break;
                    }
                }
                self.set_state(s1, moved);
            }
            i -= 1;
            if i == 0 {
                break;
            }
        }
        if self.freq(s) == 0 {
            let num_stats = self.num_stats(ctx);
            loop {
                i += 1;
                s -= 6;
                if self.freq(s) != 0 {
                    break;
                }
            }
            esc_freq = esc_freq.wrapping_add(i);
            self.set_num_stats(ctx, num_stats - i);
            if self.num_stats(ctx) == 1 {
                let mut state = self.state(stats);
                loop {
                    state.freq -= state.freq >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                let index = self.u2i((num_stats + 1) >> 1);
                self.insert_node(stats, index);
                self.found_state = Self::one_state(ctx);
                self.set_state(self.found_state, state);
                return;
            }
            let n0 = (num_stats + 1) >> 1;
            let n1 = (self.num_stats(ctx) + 1) >> 1;
            if n0 != n1 {
                let shrunk = self.shrink_units(stats, n0, n1);
                self.set_stats(ctx, shrunk);
            }
        }
        self.set_summ_freq(ctx, sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1));
        self.found_state = self.stats(ctx);
    }

    fn make_esc_freq(&mut self, num_masked: u32) -> (SeeRef, u32) {
        let ctx = self.min_context;
        let ns = self.num_stats(ctx);
        let non_masked = ns - num_masked;
        if ns == 256 {
            return (SeeRef::Dummy, 1);
        }
        let row = self.ns2indx[(non_masked as usize).wrapping_sub(1) & 0xFF] as usize;
        let suffix_ns = self.num_stats(self.suffix(ctx));
        let column = (non_masked < suffix_ns.wrapping_sub(ns)) as usize
            + 2 * (self.summ_freq(ctx) < 11 * ns) as usize
            + 4 * (num_masked > non_masked) as usize
            + self.hi_bits_flag as usize;
        let see = &mut self.see[row][column];
        let r = (see.summ >> see.shift) as u32;
        see.summ = see.summ.wrapping_sub(r as u16);
        (SeeRef::At(row, column), r + (r == 0) as u32)
    }

    fn see_mut(&mut self, see: SeeRef) -> &mut See {
        match see {
            SeeRef::Dummy => &mut self.dummy_see,
            SeeRef::At(row, column) => &mut self.see[row][column],
        }
    }

    fn next_context(&mut self) {
        let c = self.successor(self.found_state);
        if self.order_fall == 0 && c > self.text {
            self.min_context = c;
            self.max_context = c;
        } else {
            self.update_model();
        }
    }

    fn update1(&mut self) {
        let mut s = self.found_state;
        self.set_freq(s, self.freq(s) + 4);
        self.set_summ_freq(self.min_context, self.summ_freq(self.min_context) + 4);
        if self.freq(s) > self.freq(s - 6) {
            self.swap_states(s, s - 6);
            s -= 6;
            self.found_state = s;
            if self.freq(s) > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    fn update1_0(&mut self) {
        let s = self.found_state;
        self.prev_success = (2 * self.freq(s) > self.summ_freq(self.min_context)) as u32;
        self.run_length += self.prev_success as i32;
        self.set_summ_freq(self.min_context, self.summ_freq(self.min_context) + 4);
        self.set_freq(s, self.freq(s) + 4);
        if self.freq(s) > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    fn update_bin(&mut self) {
        let s = self.found_state;
        self.set_freq(s, self.freq(s) + (self.freq(s) < 128) as u32);
        self.prev_success = 1;
        self.run_length += 1;
        self.next_context();
    }

    fn update2(&mut self) {
        let s = self.found_state;
        self.set_freq(s, self.freq(s) + 4);
        self.set_summ_freq(self.min_context, self.summ_freq(self.min_context) + 4);
        if self.freq(s) > MAX_FREQ {
            self.rescale();
        }
        self.run_length = self.init_rl;
        self.update_model();
    }

    // -----------------------------------------------------------------------------------------
    // the decoder with the range coder of 7z

    fn read_byte(&mut self) -> Result<u32, NeedInput> {
        let byte = *self.input.get(self.position).ok_or(NeedInput)?;
        self.position += 1;
        Ok(byte as u32)
    }

    /// `Ppmd7z_RangeDec_Init`; false when the stream does not start like a range coder stream.
    fn range_init(&mut self) -> Result<bool, NeedInput> {
        self.code = 0;
        self.range = 0xFFFF_FFFF;
        if self.read_byte()? != 0 {
            return Ok(false);
        }
        for _ in 0..4 {
            self.code = self.code << 8 | self.read_byte()?;
        }
        Ok(self.code < 0xFFFF_FFFF)
    }

    fn normalize(&mut self) -> Result<(), NeedInput> {
        if self.range < TOP {
            self.code = self.code << 8 | self.read_byte()?;
            self.range <<= 8;
            if self.range < TOP {
                self.code = self.code << 8 | self.read_byte()?;
                self.range <<= 8;
            }
        }
        Ok(())
    }

    fn threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range
    }

    fn range_decode(&mut self, start: u32, size: u32) -> Result<(), NeedInput> {
        self.code = self.code.wrapping_sub(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalize()
    }

    /// Decodes one symbol: -1 for the end mark and -2 for invalid data.
    fn decode_symbol(&mut self) -> Result<i32, NeedInput> {
        let mut mask = [true; 256];
        let ctx = self.min_context;
        if self.num_stats(ctx) != 1 {
            let mut s = self.stats(ctx);
            let summ = self.summ_freq(ctx);
            if summ == 0 || self.range / summ == 0 {
                return Ok(-2);
            }
            let count = self.threshold(summ);
            let mut hi = self.freq(s);
            if count < hi {
                self.range_decode(0, hi)?;
                self.found_state = s;
                let symbol = self.symbol(s);
                self.update1_0();
                return Ok(symbol as i32);
            }
            self.prev_success = 0;
            let mut i = self.num_stats(ctx) - 1;
            loop {
                s += 6;
                hi += self.freq(s);
                if hi > count {
                    let freq = self.freq(s);
                    self.range_decode(hi - freq, freq)?;
                    self.found_state = s;
                    let symbol = self.symbol(s);
                    self.update1();
                    return Ok(symbol as i32);
                }
                i -= 1;
                if i == 0 {
                    break;
                }
            }
            if count >= summ {
                return Ok(-2);
            }
            self.hi_bits_flag = self.hb2flag[self.symbol(self.found_state) as usize] as u32;
            self.range_decode(hi, summ - hi)?;
            let stats = self.stats(ctx);
            for k in 0..self.num_stats(ctx) {
                mask[self.symbol(stats + k * 6) as usize] = false;
            }
        } else {
            let one = Self::one_state(ctx);
            let row = (self.freq(one) as usize).wrapping_sub(1) & 0x7F;
            self.hi_bits_flag = self.hb2flag[self.symbol(self.found_state) as usize] as u32;
            let column = self.prev_success as usize
                + self.ns2bsindx[(self.num_stats(self.suffix(ctx)) as usize).wrapping_sub(1) & 0xFF] as usize
                + self.hi_bits_flag as usize
                + 2 * self.hb2flag[self.symbol(one) as usize] as usize
                + ((self.run_length >> 26) & 0x20) as usize;
            let prob = self.bin_summ[row][column & 63] as u32;
            let bound = (self.range >> 14) * prob;
            if self.code < bound {
                self.range = bound;
                self.normalize()?;
                self.bin_summ[row][column & 63] =
                    (prob + (1 << INT_BITS) - ((prob + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS)) as u16;
                self.found_state = one;
                let symbol = self.symbol(one);
                self.update_bin();
                return Ok(symbol as i32);
            }
            self.code -= bound;
            self.range -= bound;
            self.normalize()?;
            let prob = prob - ((prob + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS);
            self.bin_summ[row][column & 63] = prob as u16;
            self.init_esc = EXP_ESCAPE[(prob >> 10) as usize] as u32;
            mask[self.symbol(one) as usize] = false;
            self.prev_success = 0;
        }
        let mut ps = [0u32; 256];
        loop {
            let num_masked = self.num_stats(self.min_context);
            loop {
                self.order_fall += 1;
                if self.suffix(self.min_context) == 0 {
                    return Ok(-1);
                }
                self.min_context = self.suffix(self.min_context);
                if self.num_stats(self.min_context) != num_masked {
                    break;
                }
            }
            let ctx = self.min_context;
            let ns = self.num_stats(ctx);
            if ns < num_masked {
                return Ok(-2);
            }
            let mut hi = 0u32;
            let mut s = self.stats(ctx);
            let last = s + (ns - 1) * 6;
            let mut i = 0usize;
            let num = (ns - num_masked) as usize;
            while i != num {
                if s > last {
                    return Ok(-2);
                }
                if mask[self.symbol(s) as usize] {
                    hi += self.freq(s);
                    ps[i] = s;
                    i += 1;
                }
                s += 6;
            }
            let (see, esc_freq) = self.make_esc_freq(num_masked);
            let freq_sum = esc_freq + hi;
            if self.range / freq_sum == 0 {
                return Ok(-2);
            }
            let count = self.threshold(freq_sum);
            if count < hi {
                let mut k = 0;
                let mut hi = 0u32;
                loop {
                    hi += self.freq(ps[k]);
                    if hi > count {
                        break;
                    }
                    k += 1;
                }
                let s = ps[k];
                let freq = self.freq(s);
                self.range_decode(hi - freq, freq)?;
                let see = self.see_mut(see);
                if (see.shift as u32) < PERIOD_BITS {
                    see.count = see.count.wrapping_sub(1);
                    if see.count == 0 {
                        see.summ = see.summ.wrapping_shl(1);
                        see.count = (3u32 << see.shift) as u8;
                        see.shift += 1;
                    }
                }
                self.found_state = s;
                let symbol = self.symbol(s);
                self.update2();
                return Ok(symbol as i32);
            }
            if count >= freq_sum {
                return Ok(-2);
            }
            self.range_decode(hi, freq_sum - hi)?;
            let see = self.see_mut(see);
            see.summ = see.summ.wrapping_add(freq_sum as u16);
            for state in &ps[..i] {
                mask[self.symbol(*state) as usize] = false;
            }
        }
    }
}

/// `pyppmd.Ppmd7Decoder(order, mem_size).decode(data, length)`: the result is what was decoded
/// until `length` bytes, the end mark or the end of the input; the error messages are those of
/// pyppmd.
pub fn decode(order: u32, mem_size: u64, data: &[u8], length: u64) -> Result<Vec<u8>, String> {
    // The C extension of pyppmd that the reference uses clamps both parameters to their valid
    // ranges (its cffi variant rejects them instead).
    let order = order.clamp(2, MAX_ORDER as u32);
    let mem_size = mem_size.clamp(1 << 11, 0xFFFF_FFFF - 12 * 3);
    if data.len() < 5 {
        return Err("Not enough data for starting decompression.".into());
    }
    let Some(mut model) = Ppmd7::new(data, order, mem_size as u32) else {
        return Err("Ppmd7Decoder: failed to allocate model memory.".into());
    };
    match model.range_init() {
        Ok(true) => {}
        _ => return Err("Failed to initialize range decoder.".into()),
    }
    let mut output = Vec::new();
    while (output.len() as u64) < length {
        match model.decode_symbol() {
            Ok(symbol) if symbol >= 0 => output.push(symbol as u8),
            Ok(-1) | Err(NeedInput) => break,
            Ok(_) => return Err("DecodeError.".into()),
        }
    }
    Ok(output)
}
