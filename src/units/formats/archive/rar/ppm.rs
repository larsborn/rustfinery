//! The PPMd model H of RAR 3: a port of `_SubAllocator`, `_PPMHeap`, `_SEE2Context`,
//! `_RangeCoder` and `_ModelPPM` in `refinery.lib.unrar.unpack30`.
//!
//! The reference keeps the model in a Python `bytearray` that it addresses with integers. On
//! corrupt input these integers can be negative or point past the end; the accessors here have
//! the semantics of Python indexing, slicing and `struct`, so that the same errors occur.

use super::reader::BitInput;
use super::{RarError, R};

const MAX_O: usize = 64;
const MAX_FREQ: i64 = 124;
const INT_BITS: u32 = 7;
const PERIOD_BITS: i64 = 7;
const TOT_BITS: u32 = INT_BITS + PERIOD_BITS as u32;
const INTERVAL: i64 = 1 << INT_BITS;
const BIN_SCALE: i64 = 1 << TOT_BITS;
const TOP: u32 = 1 << 24;
const BOT: u32 = 1 << 15;

const N1: usize = 4;
const N2: usize = 4;
const N3: usize = 4;
const N4: usize = (128 + 3 - N1 - 2 * N2 - 3 * N3) / 4;
const N_INDEXES: usize = N1 + N2 + N3 + N4;
const UNIT_SIZE: i64 = 12;
const FIXED_UNIT_SIZE: i64 = 12;
const STATE_SIZE: i64 = 6;

const EXP_ESCAPE: [i64; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

fn index_error() -> RarError {
    RarError::Other("bytearray index out of range".into())
}

/// Python's index into a list of the given length.
fn py_index(length: usize, index: i64) -> R<usize> {
    let resolved = if index < 0 { index + length as i64 } else { index };
    if resolved < 0 || resolved >= length as i64 {
        return Err(RarError::Other("list index out of range".into()));
    }
    Ok(resolved as usize)
}

/// The heap of the model, a Python `bytearray`.
#[derive(Default)]
pub struct Heap {
    pub h: Vec<u8>,
}

impl Heap {
    fn len(&self) -> i64 {
        self.h.len() as i64
    }

    fn index(&self, p: i64) -> R<usize> {
        let resolved = if p < 0 { p + self.len() } else { p };
        if resolved < 0 || resolved >= self.len() {
            return Err(index_error());
        }
        Ok(resolved as usize)
    }

    fn get(&self, p: i64) -> R<i64> {
        Ok(self.h[self.index(p)?] as i64)
    }

    fn set(&mut self, p: i64, v: i64) -> R<()> {
        let k = self.index(p)?;
        self.h[k] = v as u8;
        Ok(())
    }

    /// The offset of `struct.unpack_from` and `struct.pack_into`.
    fn offset(&self, p: i64, size: i64) -> R<usize> {
        let resolved = if p < 0 { p + self.len() } else { p };
        if resolved < 0 {
            return Err(RarError::Other(format!("offset {} out of range for {}-byte buffer", p, self.len())));
        }
        if resolved + size > self.len() {
            return Err(RarError::Other(format!(
                "requires a buffer of at least {} bytes for {} bytes at offset {} (actual buffer size is {})",
                resolved + size,
                size,
                p,
                self.len()
            )));
        }
        Ok(resolved as usize)
    }

    fn u16(&self, p: i64) -> R<i64> {
        let k = self.offset(p, 2)?;
        Ok(u16::from_le_bytes([self.h[k], self.h[k + 1]]) as i64)
    }

    fn u32(&self, p: i64) -> R<i64> {
        let k = self.offset(p, 4)?;
        Ok(u32::from_le_bytes(self.h[k..k + 4].try_into().unwrap()) as i64)
    }

    fn put_u16(&mut self, p: i64, v: i64) -> R<()> {
        let k = self.offset(p, 2)?;
        self.h[k..k + 2].copy_from_slice(&((v & 0xFFFF) as u16).to_le_bytes());
        Ok(())
    }

    fn put_u32(&mut self, p: i64, v: i64) -> R<()> {
        if !(0..=0xFFFF_FFFF).contains(&v) {
            return Err(RarError::Other("argument out of range".into()));
        }
        let k = self.offset(p, 4)?;
        self.h[k..k + 4].copy_from_slice(&(v as u32).to_le_bytes());
        Ok(())
    }

    fn bounds(&self, a: i64, b: i64) -> (usize, usize) {
        let n = self.len();
        let clamp = |x: i64| -> i64 {
            let x = if x < 0 { x + n } else { x };
            x.clamp(0, n)
        };
        let (a, b) = (clamp(a), clamp(b));
        (a as usize, b.max(a) as usize)
    }

    /// `h[a:b]`.
    fn slice(&self, a: i64, b: i64) -> Vec<u8> {
        let (a, b) = self.bounds(a, b);
        self.h[a..b].to_vec()
    }

    /// `h[a:b] = data`, which resizes the buffer if the lengths differ.
    fn assign(&mut self, a: i64, b: i64, data: &[u8]) {
        let (a, b) = self.bounds(a, b);
        self.h.splice(a..b, data.iter().copied());
    }

    // The accessors of `_PPMHeap`.

    fn st_symbol(&self, p: i64) -> R<i64> {
        self.get(p)
    }
    fn st_set_symbol(&mut self, p: i64, v: i64) -> R<()> {
        self.set(p, v & 0xFF)
    }
    fn st_freq(&self, p: i64) -> R<i64> {
        self.get(p + 1)
    }
    fn st_set_freq(&mut self, p: i64, v: i64) -> R<()> {
        self.set(p + 1, v & 0xFF)
    }
    fn st_successor(&self, p: i64) -> R<i64> {
        self.u32(p + 2)
    }
    fn st_set_successor(&mut self, p: i64, v: i64) -> R<()> {
        self.put_u32(p + 2, v & 0xFFFF_FFFF)
    }
    fn st_copy(&mut self, dst: i64, src: i64) {
        let data = self.slice(src, src + STATE_SIZE);
        self.assign(dst, dst + STATE_SIZE, &data);
    }
    fn st_swap(&mut self, a: i64, b: i64) {
        let t = self.slice(a, a + STATE_SIZE);
        let u = self.slice(b, b + STATE_SIZE);
        self.assign(a, a + STATE_SIZE, &u);
        self.assign(b, b + STATE_SIZE, &t);
    }
    fn ctx_num_stats(&self, c: i64) -> R<i64> {
        self.u16(c)
    }
    fn ctx_set_num_stats(&mut self, c: i64, v: i64) -> R<()> {
        self.put_u16(c, v)
    }
    fn ctx_summ_freq(&self, c: i64) -> R<i64> {
        self.u16(c + 2)
    }
    fn ctx_set_summ_freq(&mut self, c: i64, v: i64) -> R<()> {
        self.put_u16(c + 2, v)
    }
    fn ctx_stats(&self, c: i64) -> R<i64> {
        self.u32(c + 4)
    }
    fn ctx_set_stats(&mut self, c: i64, v: i64) -> R<()> {
        self.put_u32(c + 4, v & 0xFFFF_FFFF)
    }
    fn ctx_suffix(&self, c: i64) -> R<i64> {
        self.u32(c + 8)
    }
    fn ctx_set_suffix(&mut self, c: i64, v: i64) -> R<()> {
        self.put_u32(c + 8, v & 0xFFFF_FFFF)
    }
}

fn ctx_one_state(c: i64) -> i64 {
    c + 2
}

fn state_at(stats: i64, i: i64) -> i64 {
    stats + i * STATE_SIZE
}

/// `_SubAllocator`, which owns the heap.
pub struct SubAllocator {
    pub heap: Heap,
    heap_start: i64,
    heap_end: i64,
    p_text: i64,
    units_start: i64,
    lo_unit: i64,
    hi_unit: i64,
    fake_units_start: i64,
    glue_count: i64,
    sub_allocator_size: i64,
    free_list: [i64; N_INDEXES],
    indx2units: [i64; N_INDEXES],
    units2indx: [i64; 128],
}

impl SubAllocator {
    fn new() -> SubAllocator {
        SubAllocator {
            heap: Heap::default(),
            heap_start: 0,
            heap_end: 0,
            p_text: 0,
            units_start: 0,
            lo_unit: 0,
            hi_unit: 0,
            fake_units_start: 0,
            glue_count: 0,
            sub_allocator_size: 0,
            free_list: [0; N_INDEXES],
            indx2units: [0; N_INDEXES],
            units2indx: [0; 128],
        }
    }

    fn start(&mut self, mb_count: i64) -> R<()> {
        let t = mb_count << 20;
        if self.sub_allocator_size == t {
            return Ok(());
        }
        let alloc_size = t / FIXED_UNIT_SIZE * UNIT_SIZE + 2 * UNIT_SIZE;
        self.heap = Heap { h: super::unpack::allocate(alloc_size as usize)? };
        self.heap_start = 0;
        self.heap_end = alloc_size - UNIT_SIZE;
        self.sub_allocator_size = t;
        Ok(())
    }

    fn stop(&mut self) {
        self.sub_allocator_size = 0;
        self.heap = Heap::default();
    }

    fn init(&mut self) {
        self.free_list = [0; N_INDEXES];
        self.p_text = self.heap_start;
        let size2 = FIXED_UNIT_SIZE * (self.sub_allocator_size / 8 / FIXED_UNIT_SIZE * 7);
        let real_size2 = size2 / FIXED_UNIT_SIZE * UNIT_SIZE;
        let size1 = self.sub_allocator_size - size2;
        let real_size1 = size1 / FIXED_UNIT_SIZE * UNIT_SIZE + UNIT_SIZE;
        self.units_start = self.heap_start + real_size1;
        self.lo_unit = self.units_start;
        self.fake_units_start = self.heap_start + size1;
        self.hi_unit = self.lo_unit + real_size2;
        let mut i = 0;
        let mut k = 1;
        for _ in 0..N1 {
            self.indx2units[i] = k;
            i += 1;
            k += 1;
        }
        k += 1;
        for _ in 0..N2 {
            self.indx2units[i] = k;
            i += 1;
            k += 2;
        }
        k += 1;
        for _ in 0..N3 {
            self.indx2units[i] = k;
            i += 1;
            k += 3;
        }
        k += 1;
        for _ in 0..N4 {
            self.indx2units[i] = k;
            i += 1;
            k += 4;
        }
        self.glue_count = 0;
        let mut i = 0usize;
        for j in 0..128 {
            if i < N_INDEXES && self.indx2units[i] < j as i64 + 1 {
                i += 1;
            }
            self.units2indx[j] = i.min(N_INDEXES - 1) as i64;
        }
    }

    fn u2i(&self, index: i64) -> R<i64> {
        Ok(self.units2indx[py_index(128, index)?])
    }

    fn i2u(&self, index: i64) -> R<i64> {
        Ok(self.indx2units[py_index(N_INDEXES, index)?])
    }

    fn insert_node(&mut self, p: i64, indx: i64) -> R<()> {
        let k = py_index(N_INDEXES, indx)?;
        self.heap.put_u32(p, self.free_list[k])?;
        self.free_list[k] = p;
        Ok(())
    }

    fn remove_node(&mut self, indx: i64) -> R<i64> {
        let k = py_index(N_INDEXES, indx)?;
        let ret = self.free_list[k];
        self.free_list[k] = self.heap.u32(ret)?;
        Ok(ret)
    }

    fn free(&self, indx: i64) -> R<i64> {
        Ok(self.free_list[py_index(N_INDEXES, indx)?])
    }

    fn split_block(&mut self, pv: i64, old_indx: i64, new_indx: i64) -> R<()> {
        let mut u_diff = self.i2u(old_indx)? - self.i2u(new_indx)?;
        let mut p = pv + UNIT_SIZE * self.i2u(new_indx)?;
        let mut i = if u_diff > 0 { self.u2i(u_diff - 1)? } else { 0 };
        if (i as usize) < N_INDEXES && self.i2u(i)? != u_diff {
            i -= 1;
            self.insert_node(p, i)?;
            p += UNIT_SIZE * self.i2u(i)?;
            u_diff -= self.i2u(i)?;
        }
        if u_diff > 0 {
            let index = self.u2i(u_diff - 1)?;
            self.insert_node(p, index)?;
        }
        Ok(())
    }

    fn alloc_context(&mut self) -> R<i64> {
        if self.hi_unit != self.lo_unit {
            self.hi_unit -= UNIT_SIZE;
            return Ok(self.hi_unit);
        }
        if self.free_list[0] != 0 {
            return self.remove_node(0);
        }
        self.alloc_units_rare(0)
    }

    fn alloc_units(&mut self, nu: i64) -> R<i64> {
        let indx = self.u2i((nu - 1).min(127))?;
        if self.free(indx)? != 0 {
            return self.remove_node(indx);
        }
        let ret = self.lo_unit;
        self.lo_unit += UNIT_SIZE * self.i2u(indx)?;
        if self.lo_unit <= self.hi_unit {
            return Ok(ret);
        }
        self.lo_unit -= UNIT_SIZE * self.i2u(indx)?;
        self.alloc_units_rare(indx)
    }

    fn alloc_units_rare(&mut self, indx: i64) -> R<i64> {
        if self.glue_count == 0 {
            self.glue_count = 255;
            self.glue_free_blocks()?;
            if self.free(indx)? != 0 {
                return self.remove_node(indx);
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i == N_INDEXES as i64 {
                self.glue_count -= 1;
                let i_bytes = UNIT_SIZE * self.i2u(indx)?;
                let j = FIXED_UNIT_SIZE * self.i2u(indx)?;
                if self.fake_units_start - self.p_text > j {
                    self.fake_units_start -= j;
                    self.units_start -= i_bytes;
                    return Ok(self.units_start);
                }
                return Ok(0);
            }
            if self.free(i)? != 0 {
                break;
            }
        }
        let ret = self.remove_node(i)?;
        self.split_block(ret, i, indx)?;
        Ok(ret)
    }

    fn glue_free_blocks(&mut self) -> R<()> {
        let mut all_blocks: Vec<(i64, i64)> = Vec::new();
        for i in 0..N_INDEXES {
            while self.free_list[i] != 0 {
                let p = self.remove_node(i as i64)?;
                all_blocks.push((p, self.indx2units[i]));
            }
        }
        all_blocks.sort();
        let mut merged: Vec<(i64, i64)> = Vec::new();
        for (addr, nu) in all_blocks {
            if let Some(last) = merged.last_mut() {
                if last.0 + UNIT_SIZE * last.1 == addr {
                    last.1 += nu;
                    continue;
                }
            }
            merged.push((addr, nu));
        }
        for (mut addr, mut nu) in merged {
            while nu > 128 {
                self.insert_node(addr, N_INDEXES as i64 - 1)?;
                addr += UNIT_SIZE * 128;
                nu -= 128;
            }
            if nu > 0 {
                let mut idx = self.u2i((nu - 1).min(127))?;
                if (idx as usize) < N_INDEXES && self.i2u(idx)? != nu {
                    let k = if idx > 0 { nu - self.i2u(idx - 1)? } else { nu };
                    if k > 0 && k <= 128 {
                        let p2 = addr + UNIT_SIZE * (nu - k);
                        let index = self.u2i((k - 1).min(127))?;
                        self.insert_node(p2, index)?;
                    }
                    if idx > 0 {
                        idx -= 1;
                    }
                }
                self.insert_node(addr, idx)?;
            }
        }
        Ok(())
    }

    fn expand_units(&mut self, old_ptr: i64, old_nu: i64) -> R<i64> {
        let i0 = self.u2i((old_nu - 1).min(127))?;
        let i1 = self.u2i(old_nu.min(127))?;
        if i0 == i1 {
            return Ok(old_ptr);
        }
        let ptr = self.alloc_units(old_nu + 1)?;
        if ptr != 0 {
            let size = UNIT_SIZE * old_nu;
            let data = self.heap.slice(old_ptr, old_ptr + size);
            self.heap.assign(ptr, ptr + size, &data);
            self.insert_node(old_ptr, i0)?;
        }
        Ok(ptr)
    }

    fn shrink_units(&mut self, old_ptr: i64, old_nu: i64, new_nu: i64) -> R<i64> {
        let i0 = self.u2i((old_nu - 1).min(127))?;
        let i1 = self.u2i((new_nu - 1).min(127))?;
        if i0 == i1 {
            return Ok(old_ptr);
        }
        if self.free(i1)? != 0 {
            let ptr = self.remove_node(i1)?;
            let size = UNIT_SIZE * new_nu;
            let data = self.heap.slice(old_ptr, old_ptr + size);
            self.heap.assign(ptr, ptr + size, &data);
            self.insert_node(old_ptr, i0)?;
            Ok(ptr)
        } else {
            self.split_block(old_ptr, i0, i1)?;
            Ok(old_ptr)
        }
    }

    fn free_units(&mut self, ptr: i64, old_nu: i64) -> R<()> {
        let index = self.u2i((old_nu - 1).min(127))?;
        self.insert_node(ptr, index)
    }
}

#[derive(Clone, Copy, Default)]
struct See2Context {
    summ: i64,
    shift: i64,
    count: i64,
}

impl See2Context {
    fn init(&mut self, init_val: i64) {
        self.shift = PERIOD_BITS - 4;
        self.summ = (init_val << self.shift) & 0xFFFF;
        self.count = 4;
    }

    fn get_mean(&mut self) -> i64 {
        let ret = (self.summ & 0xFFFF) >> self.shift;
        self.summ = (self.summ - ret) & 0xFFFF;
        ret + if ret == 0 { 1 } else { 0 }
    }

    fn update(&mut self) {
        if self.shift < PERIOD_BITS {
            self.count -= 1;
            if self.count == 0 {
                self.summ = (self.summ + self.summ) & 0xFFFF;
                self.count = 3 << self.shift;
                self.shift += 1;
            }
        }
    }
}

const M32: i64 = 0xFFFF_FFFF;

#[derive(Default)]
struct RangeCoder {
    low: i64,
    code: i64,
    range: i64,
    low_count: i64,
    high_count: i64,
    scale: i64,
}

impl RangeCoder {
    fn init_decoder(&mut self, inp: &mut BitInput) {
        self.low = 0;
        self.code = 0;
        self.range = M32;
        for _ in 0..4 {
            self.code = ((self.code << 8) | inp.get_char() as i64) & M32;
        }
    }

    fn get_current_count(&mut self) -> R<i64> {
        if self.scale == 0 {
            return Err(RarError::Other("integer division or modulo by zero".into()));
        }
        self.range = self.range.div_euclid(self.scale) & M32;
        if self.range == 0 {
            self.range = 1;
        }
        Ok(((self.code - self.low) & M32) / self.range)
    }

    fn get_current_shift_count(&mut self, shift: u32) -> i64 {
        self.range = (self.range >> shift) & M32;
        if self.range == 0 {
            self.range = 1;
        }
        ((self.code - self.low) & M32) / self.range
    }

    fn decode(&mut self) {
        self.low = ((self.low as i128 + self.range as i128 * self.low_count as i128) & M32 as i128) as i64;
        self.range = ((self.range as i128 * (self.high_count - self.low_count) as i128) & M32 as i128) as i64;
    }

    fn normalize(&mut self, inp: &mut BitInput) -> R<()> {
        loop {
            if ((self.low ^ ((self.low + self.range) & M32)) & M32) >= TOP as i64 {
                if (self.range & M32) >= BOT as i64 {
                    break;
                }
                self.range = (-(self.low & M32)) & (BOT as i64 - 1) & M32;
            }
            if self.range == 0 {
                // The reference loops forever here; see temp/arc1/rar/bugs.md.
                return Err(RarError::Other("the PPM range decoder has no range left".into()));
            }
            self.code = ((self.code << 8) | inp.get_char() as i64) & M32;
            self.range = (self.range << 8) & M32;
            self.low = (self.low << 8) & M32;
        }
        Ok(())
    }
}

/// `_ModelPPM`.
pub struct ModelPpm {
    pub sa: SubAllocator,
    coder: RangeCoder,
    min_context: i64,
    max_context: i64,
    found_state: i64,
    num_masked: i64,
    init_esc: i64,
    order_fall: i64,
    max_order: i64,
    run_length: i64,
    init_rl: i64,
    esc_count: i64,
    prev_success: i64,
    hi_bits_flag: i64,
    char_mask: [i64; 256],
    ns2indx: [i64; 256],
    ns2bs_indx: [i64; 256],
    hb2flag: [i64; 256],
    bin_summ: Vec<[i64; 64]>,
    see2_cont: Vec<[See2Context; 16]>,
}

/// Which SEE2 context `_make_esc_freq2` chose.
enum See2 {
    Dummy,
    At(usize, usize),
}

impl ModelPpm {
    pub fn new() -> ModelPpm {
        ModelPpm {
            sa: SubAllocator::new(),
            coder: RangeCoder { range: M32, ..RangeCoder::default() },
            min_context: 0,
            max_context: 0,
            found_state: 0,
            num_masked: 0,
            init_esc: 0,
            order_fall: 0,
            max_order: 0,
            run_length: 0,
            init_rl: 0,
            esc_count: 0,
            prev_success: 0,
            hi_bits_flag: 0,
            char_mask: [0; 256],
            ns2indx: [0; 256],
            ns2bs_indx: [0; 256],
            hb2flag: [0; 256],
            bin_summ: vec![[0; 64]; 128],
            see2_cont: vec![[See2Context::default(); 16]; 25],
        }
    }

    fn restart_model_rare(&mut self) -> R<()> {
        self.char_mask = [0; 256];
        self.sa.init();
        self.init_rl = -(self.max_order.min(12)) - 1;
        self.min_context = self.sa.alloc_context()?;
        self.max_context = self.min_context;
        if self.min_context == 0 {
            return Ok(());
        }
        let ctx = self.min_context;
        self.sa.heap.ctx_set_suffix(ctx, 0)?;
        self.order_fall = self.max_order;
        self.sa.heap.ctx_set_num_stats(ctx, 256)?;
        self.sa.heap.ctx_set_summ_freq(ctx, 257)?;
        let stats = self.sa.alloc_units(128)?;
        if stats == 0 {
            return Ok(());
        }
        self.sa.heap.ctx_set_stats(ctx, stats)?;
        self.found_state = stats;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        for i in 0..256 {
            let s = state_at(stats, i);
            self.sa.heap.st_set_symbol(s, i)?;
            self.sa.heap.st_set_freq(s, 1)?;
            self.sa.heap.st_set_successor(s, 0)?;
        }
        const INIT_BIN_ESC: [i64; 8] = [0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051];
        for i in 0..128 {
            for k in 0..8 {
                for m in (0..64).step_by(8) {
                    self.bin_summ[i][k + m] = BIN_SCALE - INIT_BIN_ESC[k] / (i as i64 + 2);
                }
            }
        }
        for i in 0..25 {
            for k in 0..16 {
                self.see2_cont[i][k].init(5 * i as i64 + 10);
            }
        }
        Ok(())
    }

    fn start_model_rare(&mut self, max_order: i64) -> R<()> {
        self.esc_count = 1;
        self.max_order = max_order;
        self.restart_model_rare()?;
        self.ns2bs_indx[0] = 0;
        self.ns2bs_indx[1] = 2;
        for i in 2..11 {
            self.ns2bs_indx[i] = 4;
        }
        for i in 11..256 {
            self.ns2bs_indx[i] = 6;
        }
        for i in 0..3 {
            self.ns2indx[i] = i as i64;
        }
        let mut m = 3;
        let mut step = 1;
        let mut k = step;
        for i in 3..256 {
            self.ns2indx[i] = m;
            k -= 1;
            if k == 0 {
                step += 1;
                k = step;
                m += 1;
            }
        }
        for i in 0..0x40 {
            self.hb2flag[i] = 0;
        }
        for i in 0x40..0x100 {
            self.hb2flag[i] = 0x08;
        }
        Ok(())
    }

    /// `decode_init`: reads the header of a PPM block.
    pub fn decode_init(&mut self, inp: &mut BitInput, esc_char: &mut i64) -> R<bool> {
        let max_order = inp.get_char() as i64;
        let reset = max_order & 0x20 != 0;
        let mut max_mb = 0;
        if reset {
            max_mb = inp.get_char() as i64;
        } else if self.sa.sub_allocator_size == 0 {
            return Ok(false);
        }
        if max_order & 0x40 != 0 {
            *esc_char = inp.get_char() as i64;
        }
        self.coder.init_decoder(inp);
        if reset {
            let mut order = (max_order & 0x1F) + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            if order == 1 {
                self.sa.stop();
                return Ok(false);
            }
            self.sa.start(max_mb + 1)?;
            self.start_model_rare(order)?;
        }
        Ok(self.min_context != 0)
    }

    /// `cleanup`.
    pub fn cleanup(&mut self) -> R<()> {
        self.sa.stop();
        self.sa.start(1)?;
        self.start_model_rare(2)
    }

    /// `decode_char`: the next byte, or -1.
    pub fn decode_char(&mut self, inp: &mut BitInput) -> R<i64> {
        if self.min_context == 0 {
            return Ok(-1);
        }
        if self.min_context >= self.sa.heap_end || self.min_context < self.sa.p_text {
            return Ok(-1);
        }
        let ctx = self.min_context;
        if self.sa.heap.ctx_num_stats(ctx)? != 1 {
            let stats = self.sa.heap.ctx_stats(ctx)?;
            if stats < self.sa.p_text || stats >= self.sa.heap_end {
                return Ok(-1);
            }
            if !self.decode_symbol1(ctx)? {
                return Ok(-1);
            }
        } else {
            self.decode_bin_symbol(ctx)?;
        }
        self.coder.decode();
        while self.found_state == 0 {
            self.coder.normalize(inp)?;
            loop {
                self.order_fall += 1;
                self.min_context = self.sa.heap.ctx_suffix(self.min_context)?;
                if self.min_context == 0 || self.min_context < self.sa.p_text || self.min_context >= self.sa.heap_end {
                    return Ok(-1);
                }
                if self.sa.heap.ctx_num_stats(self.min_context)? != self.num_masked {
                    break;
                }
            }
            if !self.decode_symbol2(self.min_context)? {
                return Ok(-1);
            }
            self.coder.decode();
        }
        let symbol = self.sa.heap.st_symbol(self.found_state)?;
        let successor = self.sa.heap.st_successor(self.found_state)?;
        if self.order_fall == 0 && successor > self.sa.p_text {
            self.min_context = successor;
            self.max_context = successor;
        } else {
            self.update_model()?;
            if self.esc_count == 0 {
                self.clear_mask();
            }
        }
        self.coder.normalize(inp)?;
        Ok(symbol)
    }

    fn hb2(&self, symbol: i64) -> R<i64> {
        Ok(self.hb2flag[py_index(256, symbol)?])
    }

    fn decode_bin_symbol(&mut self, ctx: i64) -> R<()> {
        let os = ctx_one_state(ctx);
        let rs_freq = self.sa.heap.st_freq(os)?;
        let rs_symbol = self.sa.heap.st_symbol(os)?;
        let suffix = self.sa.heap.ctx_suffix(ctx)?;
        self.hi_bits_flag = if self.found_state != 0 { self.hb2(self.sa.heap.st_symbol(self.found_state)?)? } else { 0 };
        let ns = if suffix != 0 { self.sa.heap.ctx_num_stats(suffix)? } else { 1 };
        let bs_idx = ((rs_freq - 1) & 0x7F) as usize;
        let mut bs_off = self.prev_success
            + self.ns2bs_indx[py_index(256, (ns - 1).min(255))?]
            + self.hi_bits_flag
            + 2 * self.hb2(rs_symbol)?
            + ((self.run_length >> 26) & 0x20);
        bs_off = bs_off.min(63);
        let bs_off = py_index(64, bs_off)?;
        let bs = self.bin_summ[bs_idx][bs_off];
        if self.coder.get_current_shift_count(TOT_BITS) < bs {
            self.found_state = os;
            if rs_freq < 128 {
                self.sa.heap.st_set_freq(os, rs_freq + 1)?;
            }
            self.coder.low_count = 0;
            self.coder.high_count = bs;
            self.bin_summ[bs_idx][bs_off] = (bs + INTERVAL - get_mean(bs, PERIOD_BITS, 2)).min(0xFFFF) & 0xFFFF;
            self.prev_success = 1;
            self.run_length += 1;
        } else {
            self.coder.low_count = bs;
            let bs = (bs - get_mean(bs, PERIOD_BITS, 2)).max(0) & 0xFFFF;
            self.bin_summ[bs_idx][bs_off] = bs;
            self.coder.high_count = BIN_SCALE;
            self.init_esc = EXP_ESCAPE[(bs >> 10).min(15) as usize];
            self.num_masked = 1;
            self.char_mask[py_index(256, rs_symbol)?] = self.esc_count;
            self.prev_success = 0;
            self.found_state = 0;
        }
        Ok(())
    }

    fn decode_symbol1(&mut self, ctx: i64) -> R<bool> {
        self.coder.scale = self.sa.heap.ctx_summ_freq(ctx)?;
        let stats = self.sa.heap.ctx_stats(ctx)?;
        let count = self.coder.get_current_count()?;
        if count >= self.coder.scale {
            return Ok(false);
        }
        let mut p = stats;
        let mut hi_cnt = self.sa.heap.st_freq(p)?;
        if count < hi_cnt {
            self.prev_success = if 2 * hi_cnt > self.coder.scale { 1 } else { 0 };
            self.coder.high_count = hi_cnt;
            self.run_length += self.prev_success;
            self.found_state = p;
            hi_cnt += 4;
            self.sa.heap.st_set_freq(p, hi_cnt.min(255))?;
            let summ_freq = self.sa.heap.ctx_summ_freq(ctx)? + 4;
            self.sa.heap.ctx_set_summ_freq(ctx, summ_freq.min(0xFFFF))?;
            if hi_cnt > MAX_FREQ {
                self.rescale(ctx)?;
            }
            self.coder.low_count = 0;
            return Ok(true);
        } else if self.found_state == 0 {
            return Ok(false);
        }
        self.prev_success = 0;
        let num_stats = self.sa.heap.ctx_num_stats(ctx)?;
        let mut i = num_stats - 1;
        let mut found = false;
        while i > 0 {
            p += STATE_SIZE;
            hi_cnt += self.sa.heap.st_freq(p)?;
            if hi_cnt > count {
                found = true;
                break;
            }
            i -= 1;
        }
        if !found && hi_cnt <= count {
            self.hi_bits_flag = if self.found_state != 0 { self.hb2(self.sa.heap.st_symbol(self.found_state)?)? } else { 0 };
            self.coder.low_count = hi_cnt;
            let symbol = self.sa.heap.st_symbol(p)?;
            self.char_mask[py_index(256, symbol)?] = self.esc_count;
            self.num_masked = num_stats;
            let mut i = num_stats - 1;
            self.found_state = 0;
            while i > 0 {
                p -= STATE_SIZE;
                let symbol = self.sa.heap.st_symbol(p)?;
                self.char_mask[py_index(256, symbol)?] = self.esc_count;
                i -= 1;
            }
            self.coder.high_count = self.coder.scale;
            return Ok(true);
        }
        self.coder.low_count = hi_cnt - self.sa.heap.st_freq(p)?;
        self.coder.high_count = hi_cnt;
        self.update1(ctx, p)?;
        Ok(true)
    }

    fn update1(&mut self, ctx: i64, p: i64) -> R<()> {
        self.found_state = p;
        let freq = self.sa.heap.st_freq(p)? + 4;
        self.sa.heap.st_set_freq(p, freq.min(255))?;
        let summ = self.sa.heap.ctx_summ_freq(ctx)? + 4;
        self.sa.heap.ctx_set_summ_freq(ctx, summ.min(0xFFFF))?;
        let stats = self.sa.heap.ctx_stats(ctx)?;
        if p > stats && self.sa.heap.st_freq(p)? > self.sa.heap.st_freq(p - STATE_SIZE)? {
            self.sa.heap.st_swap(p, p - STATE_SIZE);
            self.found_state = p - STATE_SIZE;
            let p = self.found_state;
            if self.sa.heap.st_freq(p)? > MAX_FREQ {
                self.rescale(ctx)?;
            }
        }
        Ok(())
    }

    fn decode_symbol2(&mut self, ctx: i64) -> R<bool> {
        let num_stats = self.sa.heap.ctx_num_stats(ctx)?;
        let diff = num_stats - self.num_masked;
        let see2c = self.make_esc_freq2(ctx, diff)?;
        let stats = self.sa.heap.ctx_stats(ctx)?;
        let mut ps: Vec<i64> = Vec::new();
        let mut hi_cnt = 0;
        let mut p = stats - STATE_SIZE;
        let mut i = diff;
        while i > 0 {
            p += STATE_SIZE;
            while self.char_mask[py_index(256, self.sa.heap.st_symbol(p)?)?] == self.esc_count {
                p += STATE_SIZE;
            }
            hi_cnt += self.sa.heap.st_freq(p)?;
            ps.push(p);
            i -= 1;
        }
        self.coder.scale += hi_cnt;
        let count = self.coder.get_current_count()?;
        if count >= self.coder.scale {
            return Ok(false);
        }
        if count < hi_cnt {
            let mut hi2 = 0;
            let mut idx = 0;
            let mut p = ps[0];
            loop {
                hi2 += self.sa.heap.st_freq(p)?;
                if hi2 > count {
                    break;
                }
                idx += 1;
                if idx >= ps.len() {
                    return Ok(false);
                }
                p = ps[idx];
            }
            self.coder.low_count = hi2 - self.sa.heap.st_freq(p)?;
            self.coder.high_count = hi2;
            if let See2::At(a, b) = see2c {
                self.see2_cont[a][b].update();
            }
            self.update2(ctx, p)?;
        } else {
            self.coder.low_count = hi_cnt;
            self.coder.high_count = self.coder.scale;
            for pp in &ps {
                let symbol = self.sa.heap.st_symbol(*pp)?;
                self.char_mask[py_index(256, symbol)?] = self.esc_count;
            }
            if let See2::At(a, b) = see2c {
                let c = &mut self.see2_cont[a][b];
                c.summ = (c.summ + self.coder.scale) & 0xFFFF;
            }
            self.num_masked = num_stats;
        }
        Ok(true)
    }

    fn update2(&mut self, ctx: i64, p: i64) -> R<()> {
        self.found_state = p;
        let freq = self.sa.heap.st_freq(p)? + 4;
        self.sa.heap.st_set_freq(p, freq.min(255))?;
        let summ = self.sa.heap.ctx_summ_freq(ctx)? + 4;
        self.sa.heap.ctx_set_summ_freq(ctx, summ.min(0xFFFF))?;
        if self.sa.heap.st_freq(p)? > MAX_FREQ {
            self.rescale(ctx)?;
        }
        self.esc_count += 1;
        self.run_length = self.init_rl;
        Ok(())
    }

    fn make_esc_freq2(&mut self, ctx: i64, diff: i64) -> R<See2> {
        let num_stats = self.sa.heap.ctx_num_stats(ctx)?;
        if num_stats != 256 {
            let ns_idx = self.ns2indx[py_index(256, (diff - 1).min(255))?];
            let suffix = self.sa.heap.ctx_suffix(ctx)?;
            let suffix_ns = if suffix != 0 { self.sa.heap.ctx_num_stats(suffix)? } else { 1 };
            let mut off = (diff < suffix_ns - num_stats) as i64
                + 2 * (self.sa.heap.ctx_summ_freq(ctx)? < 11 * num_stats) as i64
                + 4 * (self.num_masked > diff) as i64
                + self.hi_bits_flag;
            off = off.min(15);
            let a = py_index(25, ns_idx.min(24))?;
            let b = py_index(16, off)?;
            self.coder.scale = self.see2_cont[a][b].get_mean();
            Ok(See2::At(a, b))
        } else {
            self.coder.scale = 1;
            Ok(See2::Dummy)
        }
    }

    fn rescale(&mut self, ctx: i64) -> R<()> {
        let mut num_stats = self.sa.heap.ctx_num_stats(ctx)?;
        let mut stats = self.sa.heap.ctx_stats(ctx)?;
        if self.found_state != 0 && self.found_state != stats {
            let mut p = self.found_state;
            while p > stats {
                self.sa.heap.st_swap(p, p - STATE_SIZE);
                p -= STATE_SIZE;
            }
        }
        let freq0 = self.sa.heap.st_freq(stats)?;
        self.sa.heap.st_set_freq(stats, (freq0 + 4).min(255))?;
        let summ_freq = self.sa.heap.ctx_summ_freq(ctx)? + 4;
        let mut esc_freq = summ_freq - self.sa.heap.st_freq(stats)?;
        let adder = if self.order_fall != 0 { 1 } else { 0 };
        let new_freq = (self.sa.heap.st_freq(stats)? + adder) >> 1;
        self.sa.heap.st_set_freq(stats, new_freq.max(1))?;
        let mut new_summ = self.sa.heap.st_freq(stats)?;
        let mut i = num_stats - 1;
        let mut p = stats + STATE_SIZE;
        while i > 0 {
            esc_freq -= self.sa.heap.st_freq(p)?;
            let f = ((self.sa.heap.st_freq(p)? + adder) >> 1).max(0);
            self.sa.heap.st_set_freq(p, f)?;
            new_summ += f;
            if f > self.sa.heap.st_freq(p - STATE_SIZE)? {
                let tmp = self.sa.heap.slice(p, p + STATE_SIZE);
                let mut q = p;
                while q > stats && f > self.sa.heap.st_freq(q - STATE_SIZE)? {
                    self.sa.heap.st_copy(q, q - STATE_SIZE);
                    q -= STATE_SIZE;
                }
                self.sa.heap.assign(q, q + STATE_SIZE, &tmp);
            }
            p += STATE_SIZE;
            i -= 1;
        }
        let mut p = stats + (num_stats - 1) * STATE_SIZE;
        let mut zero_count = 0;
        while p > stats && self.sa.heap.st_freq(p)? == 0 {
            zero_count += 1;
            p -= STATE_SIZE;
        }
        if zero_count > 0 {
            esc_freq += zero_count;
            num_stats -= zero_count;
            self.sa.heap.ctx_set_num_stats(ctx, num_stats)?;
            if num_stats == 1 {
                let tmp_sym = self.sa.heap.st_symbol(stats)?;
                let mut tmp_freq = self.sa.heap.st_freq(stats)?;
                let tmp_succ = self.sa.heap.st_successor(stats)?;
                loop {
                    tmp_freq -= tmp_freq >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                let old_nu = ((num_stats + zero_count) + 1) >> 1;
                self.sa.free_units(stats, old_nu)?;
                let os = ctx_one_state(ctx);
                self.sa.heap.st_set_symbol(os, tmp_sym)?;
                self.sa.heap.st_set_freq(os, tmp_freq)?;
                self.sa.heap.st_set_successor(os, tmp_succ)?;
                self.found_state = os;
                return Ok(());
            } else {
                let old_n = ((num_stats + zero_count) + 1) >> 1;
                let new_n = (num_stats + 1) >> 1;
                if old_n != new_n {
                    let new_stats = self.sa.shrink_units(stats, old_n, new_n)?;
                    self.sa.heap.ctx_set_stats(ctx, new_stats)?;
                    stats = new_stats;
                }
            }
        }
        let _ = stats;
        esc_freq -= esc_freq >> 1;
        new_summ += esc_freq.max(1);
        self.sa.heap.ctx_set_summ_freq(ctx, new_summ.min(0xFFFF))?;
        self.found_state = self.sa.heap.ctx_stats(ctx)?;
        Ok(())
    }

    fn find_symbol(&self, mut p: i64, symbol: i64) -> R<i64> {
        if self.sa.heap.st_symbol(p)? != symbol {
            while self.sa.heap.st_symbol(p)? != symbol {
                p += STATE_SIZE;
            }
        }
        Ok(p)
    }

    fn create_successors(&mut self, skip: bool, p1: i64) -> R<i64> {
        let mut pc = self.min_context;
        let up_branch = self.sa.heap.st_successor(self.found_state)?;
        let mut ps: Vec<i64> = Vec::new();
        let mut p1 = p1;
        if !skip {
            ps.push(self.found_state);
            if self.sa.heap.ctx_suffix(pc)? == 0 {
                p1 = 0;
            }
        }
        if p1 != 0 {
            let mut p = p1;
            pc = self.sa.heap.ctx_suffix(pc)?;
            if self.sa.heap.st_successor(p)? != up_branch {
                pc = self.sa.heap.st_successor(p)?;
            } else {
                if ps.len() >= MAX_O {
                    return Ok(0);
                }
                ps.push(p);
                while self.sa.heap.ctx_suffix(pc)? != 0 {
                    pc = self.sa.heap.ctx_suffix(pc)?;
                    if self.sa.heap.ctx_num_stats(pc)? != 1 {
                        let symbol = self.sa.heap.st_symbol(self.found_state)?;
                        p = self.find_symbol(self.sa.heap.ctx_stats(pc)?, symbol)?;
                    } else {
                        p = ctx_one_state(pc);
                    }
                    if self.sa.heap.st_successor(p)? != up_branch {
                        pc = self.sa.heap.st_successor(p)?;
                        break;
                    }
                    if ps.len() >= MAX_O {
                        return Ok(0);
                    }
                    ps.push(p);
                }
            }
        } else if self.sa.heap.ctx_suffix(pc)? != 0 {
            pc = self.sa.heap.ctx_suffix(pc)?;
            loop {
                let p;
                if self.sa.heap.ctx_num_stats(pc)? != 1 {
                    let symbol = self.sa.heap.st_symbol(self.found_state)?;
                    p = self.find_symbol(self.sa.heap.ctx_stats(pc)?, symbol)?;
                } else {
                    p = ctx_one_state(pc);
                }
                if self.sa.heap.st_successor(p)? != up_branch {
                    pc = self.sa.heap.st_successor(p)?;
                    break;
                }
                if ps.len() >= MAX_O {
                    return Ok(0);
                }
                ps.push(p);
                if self.sa.heap.ctx_suffix(pc)? == 0 {
                    break;
                }
                pc = self.sa.heap.ctx_suffix(pc)?;
            }
        }
        if ps.is_empty() {
            return Ok(pc);
        }
        if up_branch >= self.sa.heap.len() || up_branch < 1 {
            return Ok(0);
        }
        let up_symbol = self.sa.heap.get(up_branch)?;
        let up_successor = up_branch + 1;
        let up_freq;
        if self.sa.heap.ctx_num_stats(pc)? != 1 {
            if pc <= self.sa.p_text {
                return Ok(0);
            }
            let pp = self.find_symbol(self.sa.heap.ctx_stats(pc)?, up_symbol)?;
            let cf = self.sa.heap.st_freq(pp)? - 1;
            let s0 = self.sa.heap.ctx_summ_freq(pc)? - self.sa.heap.ctx_num_stats(pc)? - cf;
            up_freq = if s0 <= 0 {
                1
            } else if 2 * cf <= s0 {
                1 + if 5 * cf > s0 { 1 } else { 0 }
            } else {
                1 + ((2 * cf + 3 * s0 - 1).div_euclid(2 * s0)).min(255)
            };
        } else {
            up_freq = self.sa.heap.st_freq(ctx_one_state(pc))?;
        }
        while let Some(p_state) = ps.pop() {
            let new_ctx = self.sa.alloc_context()?;
            if new_ctx == 0 {
                return Ok(0);
            }
            self.sa.heap.ctx_set_num_stats(new_ctx, 1)?;
            let os = ctx_one_state(new_ctx);
            self.sa.heap.st_set_symbol(os, up_symbol)?;
            self.sa.heap.st_set_freq(os, up_freq)?;
            self.sa.heap.st_set_successor(os, up_successor)?;
            self.sa.heap.ctx_set_suffix(new_ctx, pc)?;
            self.sa.heap.st_set_successor(p_state, new_ctx)?;
            pc = new_ctx;
        }
        Ok(pc)
    }

    fn restart(&mut self) -> R<()> {
        self.restart_model_rare()?;
        self.esc_count = 0;
        Ok(())
    }

    fn update_model(&mut self) -> R<()> {
        let fs = self.found_state;
        let fs_symbol = self.sa.heap.st_symbol(fs)?;
        let fs_freq = self.sa.heap.st_freq(fs)?;
        let mut fs_successor = self.sa.heap.st_successor(fs)?;
        let mut p = 0;
        let suffix = self.sa.heap.ctx_suffix(self.min_context)?;
        if fs_freq < MAX_FREQ / 4 && suffix != 0 {
            if self.sa.heap.ctx_num_stats(suffix)? != 1 {
                let stats = self.sa.heap.ctx_stats(suffix)?;
                p = stats;
                if self.sa.heap.st_symbol(p)? != fs_symbol {
                    while self.sa.heap.st_symbol(p)? != fs_symbol {
                        p += STATE_SIZE;
                    }
                    if self.sa.heap.st_freq(p)? >= self.sa.heap.st_freq(p - STATE_SIZE)? {
                        self.sa.heap.st_swap(p, p - STATE_SIZE);
                        p -= STATE_SIZE;
                    }
                }
                if self.sa.heap.st_freq(p)? < MAX_FREQ - 9 {
                    let f = self.sa.heap.st_freq(p)? + 2;
                    self.sa.heap.st_set_freq(p, f)?;
                    let summ = self.sa.heap.ctx_summ_freq(suffix)? + 2;
                    self.sa.heap.ctx_set_summ_freq(suffix, summ.min(0xFFFF))?;
                }
            } else {
                p = ctx_one_state(suffix);
                if self.sa.heap.st_freq(p)? < 32 {
                    let f = self.sa.heap.st_freq(p)? + 1;
                    self.sa.heap.st_set_freq(p, f)?;
                }
            }
        }
        if self.order_fall == 0 {
            let successor = self.create_successors(true, p)?;
            if successor == 0 {
                return self.restart();
            }
            self.min_context = successor;
            self.max_context = successor;
            self.sa.heap.st_set_successor(self.found_state, successor)?;
            return Ok(());
        }
        if self.sa.p_text < self.sa.heap.len() {
            self.sa.heap.set(self.sa.p_text, fs_symbol & 0xFF)?;
        }
        self.sa.p_text += 1;
        let mut successor_ptr = self.sa.p_text;
        if self.sa.p_text >= self.sa.fake_units_start {
            return self.restart();
        }
        if fs_successor != 0 {
            if fs_successor <= self.sa.p_text {
                let new_succ = self.create_successors(false, p)?;
                if new_succ == 0 {
                    return self.restart();
                }
                self.sa.heap.st_set_successor(self.found_state, new_succ)?;
                fs_successor = new_succ;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor_ptr = fs_successor;
                if self.max_context != self.min_context {
                    self.sa.p_text -= 1;
                }
            }
        } else {
            self.sa.heap.st_set_successor(self.found_state, successor_ptr)?;
            fs_successor = self.min_context;
        }
        let ns = self.sa.heap.ctx_num_stats(self.min_context)?;
        let mut s0 = self.sa.heap.ctx_summ_freq(self.min_context)? - ns - (fs_freq - 1);
        if s0 < 1 {
            s0 = 1;
        }
        let mut pc = self.max_context;
        while pc != self.min_context {
            let ns1 = self.sa.heap.ctx_num_stats(pc)?;
            if ns1 != 1 {
                if ns1 & 1 == 0 {
                    let new_stats = self.sa.expand_units(self.sa.heap.ctx_stats(pc)?, ns1 >> 1)?;
                    if new_stats == 0 {
                        return self.restart();
                    }
                    self.sa.heap.ctx_set_stats(pc, new_stats)?;
                }
                let mut summ = self.sa.heap.ctx_summ_freq(pc)?;
                summ += (2 * ns1 < ns) as i64 + 2 * ((4 * ns1 <= ns) && (summ <= 8 * ns1)) as i64;
                self.sa.heap.ctx_set_summ_freq(pc, summ.min(0xFFFF))?;
            } else {
                let pp = self.sa.alloc_units(1)?;
                if pp == 0 {
                    return self.restart();
                }
                let os = ctx_one_state(pc);
                let data = self.sa.heap.slice(os, os + STATE_SIZE);
                self.sa.heap.assign(pp, pp + STATE_SIZE, &data);
                self.sa.heap.ctx_set_stats(pc, pp)?;
                let f = self.sa.heap.st_freq(pp)?;
                if f < MAX_FREQ / 4 - 1 {
                    self.sa.heap.st_set_freq(pp, (f + f).min(255))?;
                } else {
                    self.sa.heap.st_set_freq(pp, MAX_FREQ - 4)?;
                }
                let summ = self.sa.heap.st_freq(pp)? + self.init_esc + (ns > 3) as i64;
                self.sa.heap.ctx_set_summ_freq(pc, summ.min(0xFFFF))?;
            }
            let summ_pc = self.sa.heap.ctx_summ_freq(pc)?;
            let cf = 2 * fs_freq * (summ_pc + 6);
            let sf = s0 + summ_pc;
            let new_cf;
            if cf < 6 * sf {
                new_cf = 1 + (cf > sf) as i64 + (cf >= 4 * sf) as i64;
                let summ = self.sa.heap.ctx_summ_freq(pc)? + 3;
                self.sa.heap.ctx_set_summ_freq(pc, summ.min(0xFFFF))?;
            } else {
                new_cf = 4 + (cf >= 9 * sf) as i64 + (cf >= 12 * sf) as i64 + (cf >= 15 * sf) as i64;
                let summ = self.sa.heap.ctx_summ_freq(pc)? + new_cf;
                self.sa.heap.ctx_set_summ_freq(pc, summ.min(0xFFFF))?;
            }
            let new_state = state_at(self.sa.heap.ctx_stats(pc)?, ns1);
            self.sa.heap.st_set_successor(new_state, successor_ptr)?;
            self.sa.heap.st_set_symbol(new_state, fs_symbol)?;
            self.sa.heap.st_set_freq(new_state, new_cf)?;
            self.sa.heap.ctx_set_num_stats(pc, ns1 + 1)?;
            pc = self.sa.heap.ctx_suffix(pc)?;
        }
        self.max_context = fs_successor;
        self.min_context = fs_successor;
        Ok(())
    }

    fn clear_mask(&mut self) {
        self.esc_count = 1;
        self.char_mask = [0; 256];
    }
}

fn get_mean(summ: i64, shift: i64, rnd: i64) -> i64 {
    (summ + (1 << (shift - rnd))) >> shift
}
