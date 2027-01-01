//! The PPMd compression method of ZIP archives: PPMd variant I revision 1 by Dmitry Shkarin, as
//! implemented by `Ppmd8.c` and `Ppmd8Dec.c` of 7-Zip, which the reference uses through pyppmd.
//!
//! The model lives in one block of memory in which contexts, symbol statistics and the text
//! refer to each other by offsets, as in the original; the layout of the records is part of
//! the format, since the model is rebuilt when the memory is exhausted.

const MAX_FREQ: u32 = 124;
const UNIT_SIZE: u32 = 12;
const NUM_INDEXES: usize = 38;
const INT_BITS: u32 = 7;
const PERIOD_BITS: u32 = 7;
const BIN_SCALE: u32 = 1 << 14;
const TOP: u32 = 1 << 24;
const BOT: u32 = 1 << 15;
const EMPTY_NODE: u32 = 0xFFFF_FFFF;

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

/// A symbol with its frequency and the reference to what follows it: `CPpmd_State`.
#[derive(Clone, Copy, Default)]
struct State {
    symbol: u8,
    freq: u8,
    successor: u32,
}

struct Ppmd8<'a> {
    mem: Vec<u8>,
    min_context: u32,
    max_context: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
    run_length: i32,
    init_rl: i32,
    size: u32,
    glue_count: u32,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    units_start: u32,
    align_offset: u32,
    restore_method: u32,
    range: u32,
    code: u32,
    low: u32,
    indx2units: [u8; NUM_INDEXES],
    units2indx: [u8; 128],
    free_list: [u32; NUM_INDEXES],
    stamps: [u32; NUM_INDEXES],
    ns2bsindx: [u8; 256],
    ns2indx: [u8; 260],
    dummy_see: See,
    see: [[See; 32]; 24],
    bin_summ: [[u16; 64]; 25],
    input: &'a [u8],
    position: usize,
}

impl<'a> Ppmd8<'a> {
    fn new(input: &'a [u8], max_order: u32, size: u32, restore_method: u32) -> Ppmd8<'a> {
        let align_offset = 4 - (size & 3);
        let mut p = Ppmd8 {
            mem: vec![0; (align_offset + size) as usize + UNIT_SIZE as usize],
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order,
            run_length: 0,
            init_rl: 0,
            size,
            glue_count: 0,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            align_offset,
            restore_method,
            range: 0xFFFF_FFFF,
            code: 0,
            low: 0,
            indx2units: [0; NUM_INDEXES],
            units2indx: [0; 128],
            free_list: [0; NUM_INDEXES],
            stamps: [0; NUM_INDEXES],
            ns2bsindx: [0; 256],
            ns2indx: [0; 260],
            dummy_see: See { summ: 0, shift: PERIOD_BITS as u8, count: 64 },
            see: [[See::default(); 32]; 24],
            bin_summ: [[0; 64]; 25],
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
        for i in 0..5 {
            p.ns2indx[i] = i as u8;
        }
        let (mut m, mut k) = (5u32, 1u32);
        for i in 5..260 {
            p.ns2indx[i] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 4;
            }
        }
        p.restart_model();
        p
    }

    // -----------------------------------------------------------------------------------------
    // access to the records in the memory
    // -----------------------------------------------------------------------------------------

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

    // A context: the number of its symbols less one, flags, the sum of the frequencies, and the
    // references to its symbols and to the context that is one symbol shorter.
    fn num_stats(&self, c: u32) -> u32 {
        self.mem[c as usize] as u32
    }

    fn set_num_stats(&mut self, c: u32, value: u32) {
        self.mem[c as usize] = value as u8;
    }

    fn flags(&self, c: u32) -> u32 {
        self.mem[c as usize + 1] as u32
    }

    fn set_flags(&mut self, c: u32, value: u32) {
        self.mem[c as usize + 1] = value as u8;
    }

    fn summ_freq(&self, c: u32) -> u32 {
        self.u16_at(c + 2)
    }

    fn set_summ_freq(&mut self, c: u32, value: u32) {
        self.set_u16(c + 2, value);
    }

    fn stats(&self, c: u32) -> u32 {
        self.u32_at(c + 4)
    }

    fn set_stats(&mut self, c: u32, value: u32) {
        self.set_u32(c + 4, value);
    }

    fn suffix(&self, c: u32) -> u32 {
        self.u32_at(c + 8)
    }

    fn set_suffix(&mut self, c: u32, value: u32) {
        self.set_u32(c + 8, value);
    }

    /// The single symbol of a context with one symbol, which is stored in the context.
    fn one_state(c: u32) -> u32 {
        c + 2
    }

    fn symbol(&self, s: u32) -> u8 {
        self.mem[s as usize]
    }

    fn freq(&self, s: u32) -> u32 {
        self.mem[s as usize + 1] as u32
    }

    fn set_freq(&mut self, s: u32, value: u32) {
        self.mem[s as usize + 1] = value as u8;
    }

    fn successor(&self, s: u32) -> u32 {
        self.u32_at(s + 2)
    }

    fn set_successor(&mut self, s: u32, value: u32) {
        self.set_u32(s + 2, value);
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
    // -----------------------------------------------------------------------------------------

    fn i2u(&self, index: usize) -> u32 {
        self.indx2units[index] as u32
    }

    fn u2i(&self, units: u32) -> usize {
        self.units2indx[units as usize - 1] as usize
    }

    fn insert_node(&mut self, node: u32, index: usize) {
        self.set_u32(node, EMPTY_NODE);
        self.set_u32(node + 4, self.free_list[index]);
        self.set_u32(node + 8, self.i2u(index));
        self.free_list[index] = node;
        self.stamps[index] = self.stamps[index].wrapping_add(1);
    }

    fn remove_node(&mut self, index: usize) -> u32 {
        let node = self.free_list[index];
        self.free_list[index] = self.u32_at(node + 4);
        self.stamps[index] = self.stamps[index].wrapping_sub(1);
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

    fn glue_free_blocks(&mut self) {
        self.glue_count = 1 << 13;
        self.stamps = [0; NUM_INDEXES];
        if self.lo_unit != self.hi_unit {
            self.set_u32(self.lo_unit, 0);
        }
        // The blocks are chained into one list: `head` is its first node, and `prev` is the
        // node whose link is set next.
        let mut head = 0u32;
        let mut prev: Option<u32> = None;
        for i in 0..NUM_INDEXES {
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            while next != 0 {
                let node = next;
                if self.u32_at(node + 8) != 0 {
                    match prev {
                        None => head = next,
                        Some(prev) => self.set_u32(prev + 4, next),
                    }
                    prev = Some(node);
                    loop {
                        let node2 = node + self.u32_at(node + 8) * UNIT_SIZE;
                        if self.u32_at(node2) != EMPTY_NODE {
                            break;
                        }
                        let merged = self.u32_at(node + 8) + self.u32_at(node2 + 8);
                        self.set_u32(node + 8, merged);
                        self.set_u32(node2 + 8, 0);
                    }
                }
                next = self.u32_at(node + 4);
            }
        }
        match prev {
            None => head = 0,
            Some(prev) => self.set_u32(prev + 4, 0),
        }
        while head != 0 {
            let mut node = head;
            head = self.u32_at(node + 4);
            let mut nu = self.u32_at(node + 8);
            if nu == 0 {
                continue;
            }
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
                self.glue_count = self.glue_count.wrapping_sub(1);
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

    fn free_units(&mut self, block: u32, nu: u32) {
        let index = self.u2i(nu);
        self.insert_node(block, index);
    }

    fn special_free_unit(&mut self, block: u32) {
        if block != self.units_start {
            self.insert_node(block, 0);
        } else {
            self.units_start += UNIT_SIZE;
        }
    }

    fn move_units_up(&mut self, old: u32, nu: u32) -> u32 {
        let index = self.u2i(nu);
        if old > self.units_start + 16 * 1024 || old > self.free_list[index] {
            return old;
        }
        let block = self.remove_node(index);
        self.copy_units(block, old, nu);
        if old != self.units_start {
            self.insert_node(old, index);
        } else {
            self.units_start += self.i2u(index) * UNIT_SIZE;
        }
        block
    }

    fn expand_text_area(&mut self) {
        let mut count = [0u32; NUM_INDEXES];
        if self.lo_unit != self.hi_unit {
            self.set_u32(self.lo_unit, 0);
        }
        let mut node = self.units_start;
        while self.u32_at(node) == EMPTY_NODE {
            self.set_u32(node, 0);
            let nu = self.u32_at(node + 8);
            count[self.u2i(nu)] += 1;
            node += nu * UNIT_SIZE;
        }
        self.units_start = node;
        for i in 0..NUM_INDEXES {
            // `link` is the node whose reference to the next node is looked at; none for the
            // head of the list.
            let mut link: Option<u32> = None;
            while count[i] != 0 {
                let mut node = match link {
                    None => self.free_list[i],
                    Some(link) => self.u32_at(link + 4),
                };
                while self.u32_at(node) == 0 {
                    let next = self.u32_at(node + 4);
                    match link {
                        None => self.free_list[i] = next,
                        Some(link) => self.set_u32(link + 4, next),
                    }
                    node = next;
                    self.stamps[i] = self.stamps[i].wrapping_sub(1);
                    count[i] -= 1;
                    if count[i] == 0 {
                        break;
                    }
                }
                link = Some(node);
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // the model
    // -----------------------------------------------------------------------------------------

    fn restart_model(&mut self) {
        self.free_list = [0; NUM_INDEXES];
        self.stamps = [0; NUM_INDEXES];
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
        self.set_num_stats(root, 255);
        self.set_flags(root, 0);
        self.set_summ_freq(root, 256 + 1);
        self.found_state = self.lo_unit;
        self.lo_unit += 128 * UNIT_SIZE;
        self.set_stats(root, self.found_state);
        for i in 0..256u32 {
            self.set_state(self.found_state + i * 6, State { symbol: i as u8, freq: 1, successor: 0 });
        }
        let mut i = 0usize;
        for m in 0..25 {
            while self.ns2indx[i] as usize == m {
                i += 1;
            }
            for k in 0..8 {
                let value = (BIN_SCALE - INIT_BIN_ESC[k] as u32 / (i as u32 + 1)) as u16;
                for r in (0..64).step_by(8) {
                    self.bin_summ[m][k + r] = value;
                }
            }
        }
        let mut i = 0usize;
        for m in 0..24 {
            while self.ns2indx[i + 3] as usize == m + 3 {
                i += 1;
            }
            let shift = PERIOD_BITS - 4;
            for k in 0..32 {
                self.see[m][k] = See { summ: ((2 * i as u32 + 5) << shift) as u16, shift: shift as u8, count: 7 };
            }
        }
    }

    fn refresh(&mut self, ctx: u32, old_nu: u32, scale: u32) {
        let mut i = self.num_stats(ctx);
        let stats = self.stats(ctx);
        let mut s = self.shrink_units(stats, old_nu, (i + 2) >> 1);
        self.set_stats(ctx, s);
        let high = |symbol: u8| 0x08 * (symbol >= 0x40) as u32;
        let mut flags = (self.flags(ctx) & (0x10 + 0x04 * scale)) + high(self.symbol(s));
        let mut esc_freq = self.summ_freq(ctx).wrapping_sub(self.freq(s));
        let scaled = (self.freq(s) + scale) >> scale;
        self.set_freq(s, scaled);
        let mut sum_freq = scaled;
        loop {
            s += 6;
            esc_freq = esc_freq.wrapping_sub(self.freq(s));
            let scaled = (self.freq(s) + scale) >> scale;
            self.set_freq(s, scaled);
            sum_freq += scaled;
            flags |= high(self.symbol(s));
            i -= 1;
            if i == 0 {
                break;
            }
        }
        self.set_summ_freq(ctx, sum_freq.wrapping_add(esc_freq.wrapping_add(scale) >> scale));
        self.set_flags(ctx, flags);
    }

    fn cut_off(&mut self, ctx: u32, order: u32) -> u32 {
        if self.num_stats(ctx) == 0 {
            let s = Self::one_state(ctx);
            if self.successor(s) >= self.units_start {
                if order < self.max_order {
                    let next = self.cut_off(self.successor(s), order + 1);
                    self.set_successor(s, next);
                } else {
                    self.set_successor(s, 0);
                }
                if self.successor(s) != 0 || order <= 9 {
                    return ctx;
                }
            }
            self.special_free_unit(ctx);
            return 0;
        }
        let tmp = (self.num_stats(ctx) + 2) >> 1;
        let moved = self.move_units_up(self.stats(ctx), tmp);
        self.set_stats(ctx, moved);
        let stats = moved;
        let mut i = self.num_stats(ctx) as i32;
        let mut s = stats + i as u32 * 6;
        loop {
            if self.successor(s) < self.units_start {
                let s2 = stats + i as u32 * 6;
                i -= 1;
                self.set_successor(s, 0);
                self.swap_states(s, s2);
            } else if order < self.max_order {
                let next = self.cut_off(self.successor(s), order + 1);
                self.set_successor(s, next);
            } else {
                self.set_successor(s, 0);
            }
            if s == stats {
                break;
            }
            s -= 6;
        }
        if i != self.num_stats(ctx) as i32 && order != 0 {
            self.set_num_stats(ctx, i as u32);
            let s = self.stats(ctx);
            if i < 0 {
                self.free_units(s, tmp);
                self.special_free_unit(ctx);
                return 0;
            }
            if i == 0 {
                let state = self.state(s);
                self.set_flags(ctx, (self.flags(ctx) & 0x10) + 0x08 * (state.symbol >= 0x40) as u32);
                self.set_state(Self::one_state(ctx), state);
                self.free_units(s, tmp);
                let one = Self::one_state(ctx);
                self.set_freq(one, (self.freq(one) + 11) >> 3);
            } else {
                let scale = (self.summ_freq(ctx) > 16 * i as u32) as u32;
                self.refresh(ctx, tmp, scale);
            }
        }
        ctx
    }

    fn used_memory(&self) -> u32 {
        let mut v = 0u32;
        for i in 0..NUM_INDEXES {
            v = v.wrapping_add(self.stamps[i].wrapping_mul(self.i2u(i)));
        }
        self.size
            .wrapping_sub(self.hi_unit - self.lo_unit)
            .wrapping_sub(self.units_start - self.text)
            .wrapping_sub(v.wrapping_mul(UNIT_SIZE))
    }

    fn restore_model(&mut self, c1: u32) {
        self.text = self.align_offset;
        let mut c = self.max_context;
        while c != c1 {
            let n = self.num_stats(c).wrapping_sub(1) & 0xFF;
            self.set_num_stats(c, n);
            if n == 0 {
                let s = self.stats(c);
                let state = self.state(s);
                self.set_flags(c, (self.flags(c) & 0x10) + 0x08 * (state.symbol >= 0x40) as u32);
                self.set_state(Self::one_state(c), state);
                self.special_free_unit(s);
                let one = Self::one_state(c);
                self.set_freq(one, (self.freq(one) + 11) >> 3);
            } else {
                self.refresh(c, (n + 3) >> 1, 0);
            }
            c = self.suffix(c);
        }
        while c != self.min_context {
            let n = self.num_stats(c);
            if n == 0 {
                let one = Self::one_state(c);
                self.set_freq(one, self.freq(one) - (self.freq(one) >> 1));
            } else {
                let summ = (self.summ_freq(c) + 4) & 0xFFFF;
                self.set_summ_freq(c, summ);
                if summ > 128 + 4 * n {
                    self.refresh(c, (n + 2) >> 1, 1);
                }
            }
            c = self.suffix(c);
        }
        if self.restore_method == 0 || self.used_memory() < (self.size >> 1) {
            self.restart_model();
        } else {
            while self.suffix(self.max_context) != 0 {
                self.max_context = self.suffix(self.max_context);
            }
            loop {
                self.cut_off(self.max_context, 0);
                self.expand_text_area();
                if self.used_memory() <= 3 * (self.size >> 2) {
                    break;
                }
            }
            self.glue_count = 0;
            self.order_fall = self.max_order;
        }
    }

    fn find_state(&self, ctx: u32, symbol: u8) -> u32 {
        let mut s = self.stats(ctx);
        while self.symbol(s) != symbol {
            s += 6;
        }
        s
    }

    fn create_successors(&mut self, skip: bool, mut s1: Option<u32>, mut c: u32) -> Option<u32> {
        let up_branch = self.successor(self.found_state);
        let found_symbol = self.symbol(self.found_state);
        let mut ps: Vec<u32> = Vec::with_capacity(17);
        if !skip {
            ps.push(self.found_state);
        }
        while self.suffix(c) != 0 {
            c = self.suffix(c);
            let s;
            if let Some(given) = s1.take() {
                s = given;
            } else if self.num_stats(c) != 0 {
                s = self.find_state(c, found_symbol);
                if self.freq(s) < MAX_FREQ - 9 {
                    self.set_freq(s, self.freq(s) + 1);
                    self.set_summ_freq(c, self.summ_freq(c) + 1);
                }
            } else {
                s = Self::one_state(c);
                let bump = (self.num_stats(self.suffix(c)) == 0 && self.freq(s) < 24) as u32;
                self.set_freq(s, self.freq(s) + bump);
            }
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
        let flags = 0x10 * (found_symbol >= 0x40) as u32 + 0x08 * (up_symbol >= 0x40) as u32;
        if self.num_stats(c) == 0 {
            up_state.freq = self.freq(Self::one_state(c)) as u8;
        } else {
            let s = self.find_state(c, up_symbol);
            let cf = self.freq(s) - 1;
            let s0 = self.summ_freq(c) - self.num_stats(c) - cf;
            up_state.freq =
                (1 + if 2 * cf <= s0 { (5 * cf > s0) as u32 } else { (cf + 2 * s0 - 3) / s0 }) as u8;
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
            self.set_num_stats(c1, 0);
            self.set_flags(c1, flags);
            self.set_state(Self::one_state(c1), up_state);
            self.set_suffix(c1, c);
            self.set_successor(state, c1);
            c = c1;
        }
        Some(c)
    }

    fn reduce_order(&mut self, mut s1: Option<u32>, mut c: u32) -> Option<u32> {
        let c1 = c;
        let up_branch = self.text;
        let found_symbol = self.symbol(self.found_state);
        self.set_successor(self.found_state, up_branch);
        self.order_fall += 1;
        let mut s;
        loop {
            if let Some(given) = s1.take() {
                c = self.suffix(c);
                s = given;
            } else {
                if self.suffix(c) == 0 {
                    return Some(c);
                }
                c = self.suffix(c);
                if self.num_stats(c) != 0 {
                    s = self.find_state(c, found_symbol);
                    if self.freq(s) < MAX_FREQ - 9 {
                        self.set_freq(s, self.freq(s) + 2);
                        self.set_summ_freq(c, self.summ_freq(c) + 2);
                    }
                } else {
                    s = Self::one_state(c);
                    self.set_freq(s, self.freq(s) + (self.freq(s) < 32) as u32);
                }
            }
            if self.successor(s) != 0 {
                break;
            }
            self.set_successor(s, up_branch);
            self.order_fall += 1;
        }
        if self.successor(s) <= up_branch {
            let saved = self.found_state;
            self.found_state = s;
            let successor = self.create_successors(false, None, c);
            self.set_successor(s, successor.unwrap_or(0));
            self.found_state = saved;
        }
        if self.order_fall == 1 && c1 == self.max_context {
            self.set_successor(self.found_state, self.successor(s));
            self.text -= 1;
        }
        match self.successor(s) {
            0 => None,
            successor => Some(successor),
        }
    }

    fn update_model(&mut self) {
        let mut f_successor = self.successor(self.found_state);
        let f_freq = self.freq(self.found_state);
        let f_symbol = self.symbol(self.found_state);
        let mut s: Option<u32> = None;
        if f_freq < MAX_FREQ / 4 && self.suffix(self.min_context) != 0 {
            let c = self.suffix(self.min_context);
            if self.num_stats(c) == 0 {
                let one = Self::one_state(c);
                if self.freq(one) < 32 {
                    self.set_freq(one, self.freq(one) + 1);
                }
                s = Some(one);
            } else {
                let mut state = self.stats(c);
                if self.symbol(state) != f_symbol {
                    state = self.find_state(c, f_symbol);
                    if self.freq(state) >= self.freq(state - 6) {
                        self.swap_states(state, state - 6);
                        state -= 6;
                    }
                }
                if self.freq(state) < MAX_FREQ - 9 {
                    self.set_freq(state, self.freq(state) + 2);
                    self.set_summ_freq(c, self.summ_freq(c) + 2);
                }
                s = Some(state);
            }
        }
        let mut c = self.max_context;
        if self.order_fall == 0 && f_successor != 0 {
            match self.create_successors(true, s, self.min_context) {
                None => {
                    self.set_successor(self.found_state, 0);
                    self.restore_model(c);
                }
                Some(cs) => {
                    self.set_successor(self.found_state, cs);
                    self.max_context = cs;
                }
            }
            return;
        }
        self.mem[self.text as usize] = f_symbol;
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restore_model(c);
            return;
        }
        if f_successor == 0 {
            match self.reduce_order(s, self.min_context) {
                None => {
                    self.restore_model(c);
                    return;
                }
                Some(cs) => f_successor = cs,
            }
        } else if f_successor < self.units_start {
            match self.create_successors(false, s, self.min_context) {
                None => {
                    self.restore_model(c);
                    return;
                }
                Some(cs) => f_successor = cs,
            }
        }
        self.order_fall -= 1;
        if self.order_fall == 0 {
            successor = f_successor;
            self.text -= (self.max_context != self.min_context) as u32;
        }
        let ns = self.num_stats(self.min_context);
        let s0 = self.summ_freq(self.min_context) - ns - f_freq;
        let flag = 0x08 * (f_symbol >= 0x40) as u32;
        while c != self.min_context {
            let ns1 = self.num_stats(c);
            if ns1 != 0 {
                if ns1 & 1 != 0 {
                    // The symbols need one more unit.
                    let old_nu = (ns1 + 1) >> 1;
                    let i = self.u2i(old_nu);
                    if i != self.u2i(old_nu + 1) {
                        let Some(block) = self.alloc_units(i + 1) else {
                            self.restore_model(c);
                            return;
                        };
                        let old = self.stats(c);
                        self.copy_units(block, old, old_nu);
                        self.insert_node(old, i);
                        self.set_stats(c, block);
                    }
                }
                self.set_summ_freq(c, self.summ_freq(c) + (3 * ns1 + 1 < ns) as u32);
            } else {
                let Some(s2) = self.alloc_units(0) else {
                    self.restore_model(c);
                    return;
                };
                let mut state = self.state(Self::one_state(c));
                state.freq = if (state.freq as u32) < MAX_FREQ / 4 - 1 { state.freq << 1 } else { (MAX_FREQ - 4) as u8 };
                self.set_state(s2, state);
                self.set_stats(c, s2);
                self.set_summ_freq(c, state.freq as u32 + self.init_esc + (ns > 2) as u32);
            }
            let mut cf = 2 * f_freq * (self.summ_freq(c) + 6);
            let sf = s0 + self.summ_freq(c);
            if cf < 6 * sf {
                cf = 1 + (cf > sf) as u32 + (cf >= 4 * sf) as u32;
                self.set_summ_freq(c, self.summ_freq(c) + 4);
            } else {
                cf = 4 + (cf > 9 * sf) as u32 + (cf > 12 * sf) as u32 + (cf > 15 * sf) as u32;
                self.set_summ_freq(c, self.summ_freq(c) + cf);
            }
            let s2 = self.stats(c) + (ns1 + 1) * 6;
            self.set_state(s2, State { symbol: f_symbol, freq: cf as u8, successor });
            self.set_flags(c, self.flags(c) | flag);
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
        // The symbol that was found moves to the front.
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
        let adder = (self.order_fall != 0) as u32;
        let scaled = (self.freq(s) + 4 + adder) >> 1;
        self.set_freq(s, scaled);
        let mut sum_freq = scaled;
        let mut i = self.num_stats(ctx);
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
            if self.num_stats(ctx) == 0 {
                let mut state = self.state(stats);
                let freq = ((2 * state.freq as u32 + esc_freq - 1) / esc_freq).min(MAX_FREQ / 3);
                state.freq = freq as u8;
                let index = self.u2i((num_stats + 2) >> 1);
                self.insert_node(stats, index);
                self.set_flags(ctx, (self.flags(ctx) & 0x10) + 0x08 * (state.symbol >= 0x40) as u32);
                self.found_state = Self::one_state(ctx);
                self.set_state(self.found_state, state);
                return;
            }
            let n0 = (num_stats + 2) >> 1;
            let n1 = (self.num_stats(ctx) + 2) >> 1;
            if n0 != n1 {
                let shrunk = self.shrink_units(stats, n0, n1);
                self.set_stats(ctx, shrunk);
            }
            let mut flags = self.flags(ctx) & !0x08;
            let mut s = self.stats(ctx);
            flags |= 0x08 * (self.symbol(s) >= 0x40) as u32;
            for _ in 0..self.num_stats(ctx) {
                s += 6;
                flags |= 0x08 * (self.symbol(s) >= 0x40) as u32;
            }
            self.set_flags(ctx, flags);
        }
        self.set_summ_freq(ctx, sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1));
        self.set_flags(ctx, self.flags(ctx) | 0x04);
        self.found_state = self.stats(ctx);
    }

    fn make_esc_freq(&mut self, num_masked: u32) -> (SeeRef, u32) {
        let ctx = self.min_context;
        let n = self.num_stats(ctx);
        if n == 0xFF {
            return (SeeRef::Dummy, 1);
        }
        let row = self.ns2indx[n as usize + 2] as usize - 3;
        let column = (self.summ_freq(ctx) > 11 * (n + 1)) as usize
            + 2 * (2 * n < self.num_stats(self.suffix(ctx)) + num_masked) as usize
            + self.flags(ctx) as usize;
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
        if self.order_fall == 0 && c >= self.units_start {
            self.min_context = c;
            self.max_context = c;
        } else {
            self.update_model();
            self.min_context = self.max_context;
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
        self.prev_success = (2 * self.freq(s) >= self.summ_freq(self.min_context)) as u32;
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
        self.set_freq(s, self.freq(s) + (self.freq(s) < 196) as u32);
        self.prev_success = 1;
        self.run_length += 1;
        self.next_context();
    }

    fn update2(&mut self) {
        let s = self.found_state;
        self.set_summ_freq(self.min_context, self.summ_freq(self.min_context) + 4);
        self.set_freq(s, self.freq(s) + 4);
        if self.freq(s) > MAX_FREQ {
            self.rescale();
        }
        self.run_length = self.init_rl;
        self.update_model();
        self.min_context = self.max_context;
    }

    // -----------------------------------------------------------------------------------------
    // the decoder
    // -----------------------------------------------------------------------------------------

    fn read_byte(&mut self) -> Result<u32, NeedInput> {
        let byte = *self.input.get(self.position).ok_or(NeedInput)?;
        self.position += 1;
        Ok(byte as u32)
    }

    fn range_init(&mut self) -> Result<(), NeedInput> {
        self.low = 0;
        self.range = 0xFFFF_FFFF;
        self.code = 0;
        for _ in 0..4 {
            self.code = self.code << 8 | self.read_byte()?;
        }
        Ok(())
    }

    fn threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range
    }

    fn range_decode(&mut self, start: u32, size: u32) -> Result<(), NeedInput> {
        let start = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(start);
        self.code = self.code.wrapping_sub(start);
        self.range = self.range.wrapping_mul(size);
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= TOP {
                if self.range >= BOT {
                    break;
                }
                self.range = 0u32.wrapping_sub(self.low) & (BOT - 1);
            }
            self.code = self.code << 8 | self.read_byte()?;
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }

    /// Decodes one symbol: -1 for the end mark and -2 for invalid data.
    fn decode_symbol(&mut self) -> Result<i32, NeedInput> {
        let mut mask = [true; 256];
        if self.num_stats(self.min_context) != 0 {
            let ctx = self.min_context;
            let mut s = self.stats(ctx);
            let summ = self.summ_freq(ctx);
            if summ == 0 {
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
            let mut i = self.num_stats(ctx);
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
            self.range_decode(hi, summ - hi)?;
            let stats = self.stats(ctx);
            for k in 0..=self.num_stats(ctx) {
                mask[self.symbol(stats + k * 6) as usize] = false;
            }
        } else {
            let ctx = self.min_context;
            let one = Self::one_state(ctx);
            let row = self.ns2indx[(self.freq(one) as usize).wrapping_sub(1) & 0xFF] as usize;
            let column = self.ns2bsindx[self.num_stats(self.suffix(ctx)) as usize] as usize
                + self.prev_success as usize
                + self.flags(ctx) as usize
                + ((self.run_length >> 26) & 0x20) as usize;
            let (row, column) = (row.min(24), column.min(63));
            let prob = self.bin_summ[row][column] as u32;
            self.range >>= 14;
            if self.code / self.range.max(1) < prob {
                self.range_decode(0, prob)?;
                self.bin_summ[row][column] = (prob + (1 << INT_BITS) - ((prob + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS)) as u16;
                self.found_state = one;
                let symbol = self.symbol(one);
                self.update_bin();
                return Ok(symbol as i32);
            }
            self.range_decode(prob, BIN_SCALE - prob)?;
            let prob = prob - ((prob + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS);
            self.bin_summ[row][column] = prob as u16;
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
            if self.num_stats(ctx) < num_masked {
                return Ok(-2);
            }
            let mut hi = 0u32;
            let mut s = self.stats(ctx);
            let mut i = 0usize;
            let num = (self.num_stats(ctx) - num_masked) as usize;
            let last = s + self.num_stats(ctx) * 6;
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

/// Decompresses the data of a ZIP entry with the PPMd method: two bytes with the parameters of
/// the model, followed by the stream. The result is what was decoded until the end mark or
/// until the end of the input; `Err` for invalid parameters or data.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let (Some(low), Some(high)) = (data.first(), data.get(1)) else {
        return Err("Unexpected end of buffer".into());
    };
    let header = u16::from_le_bytes([*low, *high]) as u32;
    // An order of one is not possible; pyppmd uses the smallest order instead.
    let order = ((header & 0xF) + 1).max(2);
    let size = (((header >> 4) & 0xFF) + 1) << 20;
    let restore_method = header >> 12;
    let stream = &data[2..];
    if restore_method > 1 {
        return Err("restore_method should be 0 (restart) or 1 (cut off).".into());
    }
    if stream.is_empty() {
        return Err("No enough data is provided for decompression.".into());
    }
    if stream.len() <= 4 {
        return Err("Not enough data for starting decompression.".into());
    }
    let mut output = Vec::new();
    let mut model = Ppmd8::new(stream, order, size, restore_method);
    if model.range_init().is_err() {
        return Ok(output);
    }
    loop {
        match model.decode_symbol() {
            Ok(symbol) if symbol >= 0 => output.push(symbol as u8),
            Ok(-1) | Err(NeedInput) => return Ok(output),
            Ok(_) => return Err("Corrupted input data".into()),
        }
    }
}
