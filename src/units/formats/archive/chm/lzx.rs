//! LZX decompression with history between calls: a port of the class `LzxDecoder` of
//! `refinery.lib.seven.lzx` (the compiled variant, which is the one that the reference runs).
//!
//! The decoder of `src/units/compression/lzx.rs` decodes a whole stream in one call, without an
//! expected size and without history. CHM sections and cabinet folders are decoded block by
//! block: every block has an expected size, and all blocks but the first of a reset interval
//! continue the window, the block state and the tables of the block before. The constants, the
//! bit reader, the Huffman decoders and `read_table` below are copies from that file; this module
//! should be merged with it.

use crate::error::{Error, Result};

const BLOCK_TYPE_NUM_BITS: u32 = 3;
const BLOCK_TYPE_ALIGNED: u32 = 2;
const BLOCK_TYPE_UNCOMPRESSED: u32 = 3;
const NUM_HUFFMAN_BITS: u32 = 16;
const NUM_REPS: usize = 3;
const NUM_LEN_SLOTS: u32 = 8;
const MATCH_MIN_LEN: u32 = 2;
const NUM_LEN_SYMBOLS: usize = 249;
const NUM_ALIGN_BITS: i32 = 3;
const ALIGN_TABLE_SIZE: usize = 8;
const LZX_TABLE_SIZE: usize = 256 + 50 * 8;
const LVL_TABLE_SIZE: usize = 20;
const NUM_LEVEL_BITS: u32 = 4;
const LEVEL_SYM_ZERO: u32 = 17;
const LEVEL_SYM_SAME: u32 = 19;
const NUM_DICT_BITS_MIN: i64 = 15;
const NUM_DICT_BITS_MAX: i64 = 21;
const NUM_LINEAR_POS_SLOT_BITS: i32 = 17;
const NUM_POWER_POS_SLOTS: u32 = 38;

fn out_of_bounds(place: &str, what: &str, value: i64, limit: i64) -> Error {
    Error::Value(format!("While {}: The {} {} exceeded the maximum value {}.", place, what, value, limit))
}

fn bits_reader_eof(when: &str) -> Error {
    let when = if when.is_empty() { String::new() } else { format!(" while {}", when) };
    Error::Value(format!("The bits reader went out of bounds{}.", when))
}

fn nonzero_skipped_byte() -> Error {
    Error::Value("A skipped byte was nonzero.".into())
}

struct BitDecoder<'a> {
    buf: &'a [u8],
    pos: i64,
    bitpos: i32,
    value: u32,
    overflow: i32,
}

impl<'a> BitDecoder<'a> {
    fn len(&self) -> i64 {
        self.buf.len() as i64
    }

    fn get_remaining_bytes(&self) -> i64 {
        self.len() - self.pos
    }

    fn normalize_small(&mut self) {
        if self.bitpos > 16 {
            return;
        }
        let val;
        if self.pos >= self.len() - 1 {
            val = 0xFFFF;
            self.overflow += 2;
        } else {
            let p = self.pos as usize;
            val = self.buf[p] as u32 | (self.buf[p + 1] as u32) << 8;
            self.pos += 2;
        }
        self.value = ((self.value & 0xFFFF) << 16) | val;
        self.bitpos += 16;
    }

    fn normalize_big(&mut self) {
        self.normalize_small();
        self.normalize_small();
    }

    fn mask(num_bits: u32) -> u32 {
        1u32.wrapping_shl(num_bits).wrapping_sub(1)
    }

    fn get_value(&self, num_bits: u32) -> u32 {
        self.value.wrapping_shr((self.bitpos - num_bits as i32) as u32) & Self::mask(num_bits)
    }

    fn move_position(&mut self, num_bits: u32) {
        self.bitpos -= num_bits as i32;
        self.normalize_small();
    }

    fn read_bits_small(&mut self, num_bits: u32) -> u32 {
        self.bitpos -= num_bits as i32;
        let val = self.value.wrapping_shr(self.bitpos as u32) & Self::mask(num_bits);
        self.normalize_small();
        val
    }

    fn read_bits_big(&mut self, num_bits: u32) -> u32 {
        self.bitpos -= num_bits as i32;
        let val = self.value.wrapping_shr(self.bitpos as u32) & Self::mask(num_bits);
        self.normalize_big();
        val
    }

    fn prepare_uncompressed(&mut self) -> Result<bool> {
        if self.overflow > 0 {
            return Err(bits_reader_eof(""));
        }
        let num_bits = (self.bitpos - 16) as u32;
        if (self.value >> 16) & Self::mask(num_bits) != 0 {
            return Ok(false);
        }
        self.pos -= 2;
        self.bitpos = 0;
        Ok(true)
    }

    fn read_int32(&mut self) -> u32 {
        let p = self.pos as usize;
        self.pos += 4;
        u32::from_le_bytes([self.buf[p], self.buf[p + 1], self.buf[p + 2], self.buf[p + 3]])
    }

    fn is_one_direct_byte_left(&self) -> bool {
        self.pos == self.len() - 1 && self.overflow == 0
    }

    fn direct_read_byte(&mut self) -> u32 {
        if self.pos >= self.len() {
            self.overflow += 1;
            return 0xFF;
        }
        let b = self.buf[self.pos as usize];
        self.pos += 1;
        b as u32
    }
}

struct Huff {
    num_bits_max: u32,
    num_symbols: usize,
    num_table_bits: u32,
    limits: Vec<u32>,
    poses: Vec<u32>,
    lens: Vec<u32>,
    symbols: Vec<u32>,
}

impl Huff {
    fn new(num_bits_max: u32, num_symbols: usize, num_table_bits: u32) -> Huff {
        Huff {
            num_bits_max,
            num_symbols,
            num_table_bits,
            limits: vec![0; num_bits_max as usize + 2],
            poses: vec![0; num_bits_max as usize + 1],
            lens: vec![0; 1 << num_table_bits],
            symbols: vec![0; num_symbols],
        }
    }

    fn build(&mut self, lens: &[u8]) -> Result<()> {
        let nbm = self.num_bits_max as usize;
        let ntb = self.num_table_bits as usize;
        let max_value = 1u32 << nbm;
        let mut counts = vec![0u32; nbm + 1];
        for sym in 0..self.num_symbols {
            counts[lens[sym] as usize] += 1;
        }
        self.limits[0] = 0;
        let mut start_pos = 0u32;
        let mut count_sum = 0u32;
        for i in 1..=nbm {
            let count = counts[i];
            start_pos = start_pos.wrapping_add(count << (nbm - i));
            if start_pos > max_value {
                return Err(out_of_bounds("building Huffman table", "start position", start_pos as i64, max_value as i64));
            }
            self.limits[i] = start_pos;
            counts[i] = count_sum;
            self.poses[i] = count_sum;
            count_sum = count_sum.wrapping_add(count);
        }
        counts[0] = count_sum;
        self.poses[0] = count_sum;
        self.limits[nbm + 1] = max_value;
        for sym in 0..self.num_symbols {
            let length = lens[sym] as usize;
            if length == 0 {
                continue;
            }
            let mut offset = counts[length];
            counts[length] += 1;
            self.symbols[offset as usize] = sym as u32;
            if length <= ntb {
                offset -= self.poses[length];
                let num = 1usize << (ntb - length);
                let val = length as u32 | ((sym as u32) << 4);
                let pos = (self.limits[length - 1] >> (nbm - ntb)) as usize + ((offset as usize) << (ntb - length));
                for k in 0..num {
                    if let Some(slot) = self.lens.get_mut(pos + k) {
                        *slot = val;
                    }
                }
            }
        }
        Ok(())
    }

    fn decode(&self, bits: &mut BitDecoder) -> u32 {
        let nbm = self.num_bits_max;
        let ntb = self.num_table_bits;
        let val = bits.get_value(nbm);
        if val < self.limits[ntb as usize] {
            let pair = self.lens[(val >> (nbm - ntb)) as usize];
            bits.move_position(pair & 15);
            return pair >> 4;
        }
        let mut num_bits = ntb + 1;
        while val >= self.limits[num_bits as usize] {
            num_bits += 1;
        }
        if num_bits > nbm {
            return 0xFFFFFFFF;
        }
        bits.move_position(num_bits);
        let index = self.poses[num_bits as usize] + ((val - self.limits[num_bits as usize - 1]) >> (nbm - num_bits));
        self.symbols.get(index as usize).copied().unwrap_or(0)
    }
}

struct Huff7b {
    lens: [u8; 128],
}

impl Huff7b {
    fn build(&mut self, lens: &[u8]) -> Result<()> {
        const MAX: usize = 7;
        let mut counts = [0u32; MAX + 1];
        let mut poses = [0u32; MAX + 1];
        let mut limits = [0u32; MAX + 1];
        for &l in lens.iter().take(ALIGN_TABLE_SIZE) {
            counts[l as usize] += 1;
        }
        let max_value = 1u32 << MAX;
        let mut start_pos = 0u32;
        let mut count_sum = 0u32;
        for i in 1..=MAX {
            let count = counts[i];
            start_pos += count << (MAX - i);
            if start_pos > max_value {
                return Err(out_of_bounds("building Huffman table", "start position", start_pos as i64, max_value as i64));
            }
            limits[i] = start_pos;
            counts[i] = count_sum;
            poses[i] = count_sum;
            count_sum += count;
        }
        counts[0] = count_sum;
        for (sym, &l) in lens.iter().take(ALIGN_TABLE_SIZE).enumerate() {
            let length = l as usize;
            if length == 0 {
                continue;
            }
            let mut offset = counts[length];
            counts[length] += 1;
            offset -= poses[length];
            let num = 1usize << (MAX - length);
            let val = (length | (sym << 3)) as u8;
            let pos = limits[length - 1] as usize + ((offset as usize) << (MAX - length));
            for k in 0..num {
                if let Some(slot) = self.lens.get_mut(pos + k) {
                    *slot = val;
                }
            }
        }
        for slot in &mut self.lens[limits[MAX] as usize..] {
            *slot = 0xF8;
        }
        Ok(())
    }

    fn decode(&self, bits: &mut BitDecoder) -> u32 {
        let pair = self.lens[bits.get_value(7) as usize];
        bits.move_position((pair & 7) as u32);
        (pair >> 3) as u32
    }
}

fn read_table(bits: &mut BitDecoder, level_decoder: &mut Huff, levels: &mut [u8], num_symbols: usize) -> Result<()> {
    let mut lvls = [0u8; LVL_TABLE_SIZE];
    for l in lvls.iter_mut() {
        *l = bits.read_bits_small(NUM_LEVEL_BITS) as u8;
    }
    level_decoder.build(&lvls)?;
    let delta = |level: u8, sym: u32| -> u8 {
        let mut delta = level as i32 - sym as i32;
        if delta < 0 {
            delta += NUM_HUFFMAN_BITS as i32 + 1;
        }
        delta as u8
    };
    let mut i = 0usize;
    while i < num_symbols {
        let mut sym = level_decoder.decode(bits);
        let mut num = 0usize;
        if sym <= NUM_HUFFMAN_BITS {
            levels[i] = delta(levels[i], sym);
            i += 1;
            continue;
        }
        let symbol;
        if sym < LEVEL_SYM_SAME {
            sym -= LEVEL_SYM_ZERO;
            num += bits.read_bits_small(4 + sym) as usize;
            num += 4;
            num += (sym << 4) as usize;
            symbol = 0;
        } else if sym == LEVEL_SYM_SAME {
            num += 4;
            num += bits.read_bits_small(1) as usize;
            sym = level_decoder.decode(bits);
            if sym > NUM_HUFFMAN_BITS {
                return Err(out_of_bounds("reading table", "bit count", sym as i64, NUM_HUFFMAN_BITS as i64));
            }
            symbol = delta(levels[i], sym);
        } else {
            return Err(out_of_bounds("reading table", "symbol", sym as i64, LEVEL_SYM_SAME as i64));
        }
        let idx = i + num;
        if idx > num_symbols {
            return Err(out_of_bounds("reading table", "table index", idx as i64, num_symbols as i64));
        }
        loop {
            levels[i] = symbol;
            i += 1;
            if i >= idx {
                break;
            }
        }
    }
    Ok(())
}

/// `LzxDecoder`: a decoder that keeps its window between the blocks that it is given.
pub struct LzxDecoder {
    win: Vec<u8>,
    win_size: u32,
    pos: usize,
    write_pos: usize,
    /// Whether the next block continues the previous one; without history, the decoder starts
    /// over at the beginning of its window.
    pub keep_history: bool,
    wim_mode: bool,
    num_dict_bits: i64,
    unpack_block_size: u32,
    over_dict: bool,
    is_uncompressed_block: bool,
    skip_byte: bool,
    num_align_bits: i32,
    reps: [u32; 3],
    num_pos_len_slots: u32,
    x86_translate_size: u32,
    x86_processed_size: u32,
    x86_buf: Option<Vec<u8>>,
    bit_value: u32,
    lzx_decoder: Huff,
    len_decoder: Huff,
    align_decoder: Huff7b,
    level_decoder: Huff,
    lzx_levels: Vec<u8>,
    len_levels: Vec<u8>,
}

/// `_x86_filter`: the translation of the operands of E8 calls. The sizes are C integers in the
/// compiled reference.
fn x86_filter(buf: &mut [u8], size: i32, processed_size: i32, translate_size: i32) {
    let size = size - 10;
    if size <= 0 {
        return;
    }
    let size = size as usize;
    let save = buf[size + 4];
    buf[size + 4] = 0xE8;
    let mut i = 0usize;
    loop {
        while buf[i] != 0xE8 {
            i += 1;
        }
        if i >= size {
            break;
        }
        i += 1;
        let mut v = i32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        let pos = 1i32.wrapping_sub(processed_size.wrapping_add(i as i32));
        if v >= pos && v < translate_size {
            v = v.wrapping_add(if v >= 0 { pos } else { translate_size });
            buf[i..i + 4].copy_from_slice(&v.to_le_bytes());
        }
        i += 4;
    }
    buf[size + 4] = save;
}

impl LzxDecoder {
    pub fn new(wim_mode: bool) -> LzxDecoder {
        LzxDecoder {
            win: Vec::new(),
            win_size: 0,
            pos: 0,
            write_pos: 0,
            keep_history: false,
            wim_mode,
            num_dict_bits: 15,
            unpack_block_size: 0,
            over_dict: false,
            is_uncompressed_block: false,
            skip_byte: false,
            num_align_bits: 0,
            reps: [0; 3],
            num_pos_len_slots: 0,
            x86_translate_size: 0,
            x86_processed_size: 0,
            x86_buf: None,
            bit_value: 0,
            lzx_decoder: Huff::new(NUM_HUFFMAN_BITS, LZX_TABLE_SIZE, 9),
            len_decoder: Huff::new(NUM_HUFFMAN_BITS, NUM_LEN_SYMBOLS, 9),
            align_decoder: Huff7b { lens: [0; 128] },
            level_decoder: Huff::new(NUM_HUFFMAN_BITS, LVL_TABLE_SIZE, 7),
            lzx_levels: vec![0u8; LZX_TABLE_SIZE],
            len_levels: vec![0u8; NUM_LEN_SYMBOLS],
        }
    }

    /// `set_params_and_alloc`: sets the size of the window, given as its number of bits.
    pub fn set_params_and_alloc(&mut self, num_dict_bits: i64) -> Result<()> {
        if !(NUM_DICT_BITS_MIN..=NUM_DICT_BITS_MAX).contains(&num_dict_bits) {
            return Err(Error::Value(format!(
                "Invalid window size {}, must be in range [{};{}].",
                num_dict_bits, NUM_DICT_BITS_MIN, NUM_DICT_BITS_MAX
            )));
        }
        self.num_dict_bits = num_dict_bits;
        let num_pos_slots = if num_dict_bits < 20 { num_dict_bits * 2 } else { 34 + (1 << (num_dict_bits - 17)) };
        self.num_pos_len_slots = (num_pos_slots * NUM_LEN_SLOTS as i64) as u32;
        let new_win_size = 1u32 << num_dict_bits;
        if self.win.is_empty() || new_win_size != self.win_size {
            self.win = vec![0u8; new_win_size as usize];
        }
        self.win_size = new_win_size;
        Ok(())
    }

    fn read_tables(&mut self, bits: &mut BitDecoder) -> Result<()> {
        if self.skip_byte && bits.direct_read_byte() != 0 {
            return Err(nonzero_skipped_byte());
        }
        bits.normalize_big();
        let block_type = bits.read_bits_small(BLOCK_TYPE_NUM_BITS);
        if block_type > BLOCK_TYPE_UNCOMPRESSED {
            return Err(Error::Value(format!("Unknown block type {}.", block_type)));
        }
        self.unpack_block_size = 1 << 15;
        if !self.wim_mode || bits.read_bits_small(1) == 0 {
            self.unpack_block_size = bits.read_bits_small(16);
            if !self.wim_mode || self.num_dict_bits >= 16 {
                self.unpack_block_size <<= 8;
                self.unpack_block_size |= bits.read_bits_small(8);
            }
        }
        self.is_uncompressed_block = block_type == BLOCK_TYPE_UNCOMPRESSED;
        self.skip_byte = false;
        if self.is_uncompressed_block {
            self.skip_byte = self.unpack_block_size & 1 != 0;
            if !bits.prepare_uncompressed()? {
                return Err(Error::Value("Invalid data before uncompressed block.".into()));
            }
            if bits.get_remaining_bytes() < NUM_REPS as i64 * 4 {
                return Err(Error::Value("Not enough space left in buffer to read table reps.".into()));
            }
            for i in 0..NUM_REPS {
                let rep = bits.read_int32();
                if rep > self.win_size {
                    return Err(out_of_bounds("reading table reps", "rep value", rep as i64, self.win_size as i64));
                }
                self.reps[i] = rep;
            }
            return Ok(());
        } else if block_type == BLOCK_TYPE_ALIGNED {
            let mut levels = [0u8; ALIGN_TABLE_SIZE];
            self.num_align_bits = NUM_ALIGN_BITS;
            for l in levels.iter_mut() {
                *l = bits.read_bits_small(3) as u8;
            }
            self.align_decoder.build(&levels)?;
        } else {
            self.num_align_bits = 64;
        }
        let slots = self.num_pos_len_slots as usize;
        read_table(bits, &mut self.level_decoder, &mut self.lzx_levels[..], 256)?;
        read_table(bits, &mut self.level_decoder, &mut self.lzx_levels[256..], slots)?;
        self.lzx_levels[256 + slots..].fill(0);
        self.lzx_decoder.build(&self.lzx_levels)?;
        read_table(bits, &mut self.level_decoder, &mut self.len_levels[..], NUM_LEN_SYMBOLS)?;
        self.len_decoder.build(&self.len_levels)?;
        Ok(())
    }

    /// `_decompress`: decodes `expected` bytes, or until the input ends when that is zero.
    fn run(&mut self, bits: &mut BitDecoder, expected: i64) -> Result<()> {
        let win_size = self.win_size as i64;
        let mask = self.win_size.wrapping_sub(1);
        if !self.keep_history || !self.is_uncompressed_block {
            bits.normalize_big();
        }
        if !self.keep_history {
            self.skip_byte = false;
            self.unpack_block_size = 0;
            self.lzx_levels.fill(0);
            self.len_levels.fill(0);
            if self.wim_mode {
                self.x86_translate_size = 12000000;
            } else {
                self.x86_translate_size = 0;
                if bits.read_bits_small(1) != 0 {
                    let mut v = bits.read_bits_small(16) << 16;
                    v |= bits.read_bits_small(16);
                    self.x86_translate_size = v;
                }
            }
            self.x86_processed_size = 0;
            self.reps = [1, 1, 1];
        }
        let (mut cur_size, eof_halt) = if expected == 0 { (i64::MAX, true) } else { (expected, false) };
        let mut pos = self.pos;

        while cur_size > 0 {
            if bits.overflow > 4 {
                return Err(bits_reader_eof(""));
            }
            if self.unpack_block_size == 0 {
                self.pos = pos;
                self.read_tables(bits)?;
                continue;
            }
            let mut next = (self.unpack_block_size as i64).min(cur_size);
            if self.is_uncompressed_block {
                let rem = bits.get_remaining_bytes();
                if rem == 0 {
                    if eof_halt {
                        self.pos = pos;
                        return Ok(());
                    }
                    return Err(bits_reader_eof("reading an uncompressed block"));
                }
                if next > rem {
                    next = rem;
                }
                if pos as i64 + next > win_size {
                    return Err(out_of_bounds("decompressing LZX", "output position", pos as i64 + next, win_size));
                }
                let n = next as usize;
                let p = bits.pos as usize;
                self.win[pos..pos + n].copy_from_slice(&bits.buf[p..p + n]);
                bits.pos += next;
                pos += n;
                cur_size -= next;
                self.unpack_block_size -= next as u32;
                if self.skip_byte && self.unpack_block_size == 0 && cur_size == 0 && bits.is_one_direct_byte_left() {
                    self.skip_byte = false;
                    if bits.direct_read_byte() != 0 {
                        return Err(nonzero_skipped_byte());
                    }
                }
                continue;
            }
            if pos as i64 + next > win_size {
                return Err(out_of_bounds("decompressing LZX", "output position", pos as i64 + next, win_size));
            }
            cur_size -= next;
            self.unpack_block_size -= next as u32;
            let mut reps = self.reps;
            let num_align_bits = self.num_align_bits;

            while next > 0 {
                if bits.overflow > 4 {
                    return Err(bits_reader_eof(""));
                }
                let mut sym = self.lzx_decoder.decode(bits);
                if eof_halt && bits.overflow > 2 {
                    self.pos = pos;
                    self.reps = reps;
                    return Ok(());
                }
                if sym < 256 {
                    self.win[pos] = sym as u8;
                    next -= 1;
                    pos += 1;
                    continue;
                }
                sym -= 256;
                if sym >= self.num_pos_len_slots {
                    return Err(out_of_bounds(
                        "reading compressed block",
                        "huffman length slot",
                        sym as i64,
                        self.num_pos_len_slots as i64,
                    ));
                }
                let pos_slot = sym / NUM_LEN_SLOTS;
                let len_slot = sym % NUM_LEN_SLOTS;
                let mut length = MATCH_MIN_LEN + len_slot;
                if len_slot == NUM_LEN_SLOTS - 1 {
                    let len_temp = self.len_decoder.decode(bits);
                    if len_temp >= NUM_LEN_SYMBOLS as u32 {
                        return Err(out_of_bounds(
                            "reading compressed block",
                            "huffman length symbol",
                            len_temp as i64,
                            NUM_LEN_SYMBOLS as i64,
                        ));
                    }
                    length = MATCH_MIN_LEN + NUM_LEN_SLOTS - 1 + len_temp;
                }
                let dist;
                if (pos_slot as usize) < NUM_REPS {
                    dist = reps[pos_slot as usize];
                    reps[pos_slot as usize] = reps[0];
                    reps[0] = dist;
                } else {
                    let num_direct_bits: i32;
                    let mut d: u32;
                    if pos_slot < NUM_POWER_POS_SLOTS {
                        num_direct_bits = (pos_slot >> 1) as i32 - 1;
                        d = (2 | (pos_slot & 1)) << num_direct_bits;
                    } else {
                        num_direct_bits = NUM_LINEAR_POS_SLOT_BITS;
                        d = (pos_slot - 0x22) << NUM_LINEAR_POS_SLOT_BITS;
                    }
                    if num_direct_bits >= num_align_bits {
                        d = d.wrapping_add(
                            bits.read_bits_small((num_direct_bits - NUM_ALIGN_BITS) as u32) << NUM_ALIGN_BITS,
                        );
                        let align_temp = self.align_decoder.decode(bits);
                        if align_temp >= ALIGN_TABLE_SIZE as u32 {
                            return Err(out_of_bounds(
                                "reading compressed block",
                                "align symbol",
                                align_temp as i64,
                                ALIGN_TABLE_SIZE as i64,
                            ));
                        }
                        d = d.wrapping_add(align_temp);
                    } else {
                        d = d.wrapping_add(bits.read_bits_big(num_direct_bits as u32));
                    }
                    d = d.wrapping_sub(NUM_REPS as u32 - 1);
                    dist = d;
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = dist;
                }
                if length as i64 > next {
                    return Err(out_of_bounds("reading compressed block", "replay data length", length as i64, next));
                }
                if dist > pos as u32 && !self.over_dict {
                    return Err(out_of_bounds("reading compressed block", "replay data distance", dist as i64, pos as i64));
                }
                next -= length as i64;
                let mut src = ((pos as u32).wrapping_sub(dist) & mask) as usize;
                for _ in 0..length {
                    self.win[pos] = self.win[src];
                    pos += 1;
                    src += 1;
                    if src == self.win.len() {
                        src = 0;
                    }
                }
            }
            self.reps = reps;
        }
        self.pos = pos;
        Ok(())
    }

    /// `decompress`: decodes one block of the given size and returns it. With `keep_history`,
    /// the block continues the one that was decoded before. A size of zero decodes until the
    /// input ends. The state of the decoder is undefined after an error.
    pub fn decompress(&mut self, data: &[u8], expected_output_size: i32) -> Result<Vec<u8>> {
        if !self.keep_history {
            self.pos = 0;
            self.over_dict = false;
        } else if self.pos == self.win_size as usize {
            self.pos = 0;
            self.over_dict = true;
        }
        if self.win.is_empty() {
            return Err(Error::Value("the LZX decoder has no window".into()));
        }
        self.write_pos = self.pos;
        let available = (self.win_size as i64 - self.pos as i64) as i32;
        if expected_output_size > available {
            return Err(out_of_bounds(
                "preparing to decompress",
                "expected output size",
                expected_output_size as i64,
                self.win_size as i64 - self.pos as i64,
            ));
        }
        let mut bits = BitDecoder { buf: data, pos: 0, bitpos: 0, value: self.bit_value, overflow: 0 };
        let outcome = self.run(&mut bits, expected_output_size as i64);
        self.bit_value = bits.value;
        outcome?;
        self.flush()
    }

    /// `_flush` and `get_output_data`.
    fn flush(&mut self) -> Result<Vec<u8>> {
        let cur_size = self.pos - self.write_pos;
        let output = &self.win[self.write_pos..self.pos];
        if self.x86_translate_size == 0 {
            return Ok(output.to_vec());
        }
        let chunk_size = 1usize << 15;
        if cur_size > chunk_size {
            return Err(match self.x86_buf {
                None => out_of_bounds("flushing input", "remaining size", cur_size as i64, chunk_size as i64),
                Some(_) => Error::Value("memoryview assignment: lvalue and rvalue have different structures".into()),
            });
        }
        let buf = self.x86_buf.get_or_insert_with(|| vec![0u8; chunk_size]);
        buf[..cur_size].copy_from_slice(output);
        x86_filter(buf, cur_size as i32, self.x86_processed_size as i32, self.x86_translate_size as i32);
        self.x86_processed_size = self.x86_processed_size.wrapping_add(cur_size as u32);
        if self.x86_processed_size >= 1 << 30 {
            self.x86_translate_size = 0;
        }
        Ok(buf[..cur_size].to_vec())
    }
}
