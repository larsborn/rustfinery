//! LZMS decompression: a port of `refinery.lib.lzms`, and the Huffman decode table that it
//! shares with the XPRESS decoder (`refinery.lib.decompression.make_huffman_decode_table`).

use crate::error::{Error, Result};

use super::lzms_tables::{EXTRA_LENGTH_BITS, EXTRA_OFFSET_BITS, LENGTH_SLOT_BASE, OFFSET_SLOT_BASE};

pub const DECODE_TABLE_SYMBOL_SHIFT: u32 = 4;
pub const DECODE_TABLE_LENGTH_MASK: u32 = 15;

const PROB_BITS: u32 = 6;
const PROB_DENOM: i32 = 1 << PROB_BITS;
const INITIAL_PROB: i32 = 48;
const INITIAL_BITS: u64 = 0x0000000055555555;

const NUM_MAIN_PROBS: usize = 16;
const NUM_MATCH_PROBS: usize = 32;
const NUM_LZ_PROBS: usize = 64;
const NUM_LZ_REP_PROBS: usize = 64;
const NUM_DELTA_PROBS: usize = 64;
const NUM_DELTA_REP_PROBS: usize = 64;

const NUM_LITERAL_SYMS: usize = 256;
const NUM_LENGTH_SYMS: usize = 54;
const NUM_DELTA_POWER_SYMS: usize = 8;
const MAX_NUM_OFFSET_SYMS: usize = 799;
const MAX_CODEWORD_LENGTH: usize = 15;

const X86_ID_WINDOW_SIZE: i64 = 65535;
const X86_MAX_TRANSLATION_OFF: i64 = 1023;

fn entry(symbol: usize, length: usize) -> Result<u16> {
    let v = (symbol << DECODE_TABLE_SYMBOL_SHIFT) | length;
    if v > 0xFFFF {
        return Err(Error::Value("a decode table entry does not fit into 16 bits".into()));
    }
    Ok(v as u16)
}

fn store(table: &mut Vec<u16>, from: usize, to: usize, value: u16) {
    if table.len() < to {
        table.resize(to, 0);
    }
    for slot in &mut table[from..to] {
        *slot = value;
    }
}

/// Builds the two-level decode table of a canonical Huffman code from its codeword lengths.
pub fn make_huffman_decode_table(table_data: &[u8], table_bits: usize, max_codeword_len: usize) -> Result<Vec<u16>> {
    let mut decode_table = vec![0u16; 1 << table_bits];
    let sym_count = table_data.len();
    let mut len_counts = [0i64; 256];
    for &b in table_data {
        len_counts[b as usize] += 1;
    }
    let mut remainder: i64 = 1;
    for len in 1..=max_codeword_len {
        remainder = (remainder << 1) - len_counts[len];
        if remainder < 0 {
            return Err(Error::Overflow("Lengths have overflowed the code space.".into()));
        }
    }
    if remainder != 0 {
        if remainder != 1 << max_codeword_len {
            return Err(Error::Value("Incomplete & nonempty code encountered.".into()));
        }
        return Ok(decode_table);
    }
    let mut offsets = vec![0usize; max_codeword_len + 1];
    for len in 0..max_codeword_len {
        offsets[len + 1] = offsets[len] + len_counts[len] as usize;
    }
    let mut sorted_syms = vec![0usize; sym_count];
    for (i, &len) in table_data.iter().enumerate() {
        let len = len as usize;
        if len > max_codeword_len {
            // Longer lengths do not occur: the code would not be complete.
            continue;
        }
        if let Some(slot) = sorted_syms.get_mut(offsets[len]) {
            *slot = i;
        }
        offsets[len] += 1;
    }
    let mut sym_index = offsets[0];
    let mut codeword_length = 1usize;
    let mut entry_pos = 0usize;
    let mut stores_per_loop = 1usize << (table_bits - codeword_length);
    while stores_per_loop > 0 {
        let end_sym_idx = sym_index + len_counts[codeword_length] as usize;
        for k in sym_index..end_sym_idx {
            let e = entry(sorted_syms[k], codeword_length)?;
            store(&mut decode_table, entry_pos, entry_pos + stores_per_loop, e);
            entry_pos += stores_per_loop;
        }
        codeword_length += 1;
        sym_index = end_sym_idx;
        stores_per_loop >>= 1;
    }
    if sym_index >= sym_count {
        return Ok(decode_table);
    }
    let mut codeword = entry_pos * 2;
    let mut subtable_pos = 1usize << table_bits;
    let mut subtable_bits = table_bits;
    let mut subtable_prefix = usize::MAX;
    while sym_index < sym_count {
        while len_counts[codeword_length] == 0 {
            if codeword_length > sym_count || codeword_length >= 255 {
                return Err(Error::Index("Error computing codeword".into()));
            }
            codeword_length += 1;
            codeword <<= 1;
        }
        let prefix = codeword >> (codeword_length - table_bits);
        if prefix != subtable_prefix {
            subtable_prefix = prefix;
            subtable_bits = codeword_length - table_bits;
            let mut remainder: i64 = 1 << subtable_bits;
            loop {
                remainder -= len_counts[table_bits + subtable_bits];
                if remainder <= 0 {
                    break;
                }
                subtable_bits += 1;
                remainder <<= 1;
            }
            let e = entry(subtable_pos, subtable_bits)?;
            store(&mut decode_table, subtable_prefix, subtable_prefix + 1, e);
        }
        let e = entry(sorted_syms[sym_index], codeword_length - table_bits)?;
        let count = 1usize << (table_bits + subtable_bits - codeword_length);
        let end = subtable_pos + count;
        store(&mut decode_table, subtable_pos, end, e);
        subtable_pos = end;
        len_counts[codeword_length] -= 1;
        codeword += 1;
        sym_index += 1;
    }
    Ok(decode_table)
}

fn get_num_offset_slots(uncompressed_size: usize) -> usize {
    if uncompressed_size < 2 {
        return 0;
    }
    let target = (uncompressed_size - 1) as u64;
    let (mut lo, mut hi) = (0usize, MAX_NUM_OFFSET_SYMS - 1);
    loop {
        let mid = (lo + hi) / 2;
        if target >= OFFSET_SLOT_BASE[mid] as u64 {
            if target < OFFSET_SLOT_BASE[mid + 1] as u64 {
                return mid + 1;
            }
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
}

#[derive(Clone, Copy)]
struct Prob {
    num_recent_zero_bits: i32,
    recent_bits: u64,
}

impl Prob {
    fn new() -> Prob {
        Prob { num_recent_zero_bits: INITIAL_PROB, recent_bits: INITIAL_BITS }
    }

    fn update(&mut self, bit: u32) {
        let delta = (self.recent_bits >> (PROB_DENOM - 1)) as i32 - bit as i32;
        self.num_recent_zero_bits += delta;
        self.recent_bits = (self.recent_bits << 1) | bit as u64;
    }

    fn probability(&self) -> u32 {
        let mut p = self.num_recent_zero_bits;
        if p == 0 {
            p = 1;
        }
        if p == PROB_DENOM {
            p = PROB_DENOM - 1;
        }
        p as u32
    }
}

/// The bit stream that is read backwards from the end of the input.
struct BitStream<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bitcount: i64,
}

impl<'a> BitStream<'a> {
    fn ensure(&mut self, n: i64) {
        while self.bitcount < n {
            if self.pos < 2 {
                return;
            }
            self.pos -= 2;
            let word = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]) as u64;
            let avail = 64 - self.bitcount;
            self.bitbuf |= word.checked_shl((avail - 16) as u32).unwrap_or(0);
            self.bitcount += 16;
        }
    }

    fn peek(&self, n: u32) -> usize {
        ((self.bitbuf >> 1) >> (63 - n)) as usize
    }

    fn remove(&mut self, n: u32) {
        self.bitbuf <<= n;
        self.bitcount -= n as i64;
    }

    fn read(&mut self, n: u32) -> u64 {
        if n == 0 {
            return 0;
        }
        self.ensure(n as i64);
        let val = self.peek(n) as u64;
        self.remove(n);
        val
    }
}

/// The range decoder that reads forwards from the start of the input.
struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> RangeDecoder<'a> {
        let mut rd = RangeDecoder { data, pos: 0, range: 0xFFFFFFFF, code: 0 };
        let hi = rd.read_u16();
        let lo = rd.read_u16();
        rd.code = (hi << 16) | lo;
        rd
    }

    fn read_u16(&mut self) -> u32 {
        if self.pos + 2 > self.data.len() {
            return 0;
        }
        let val = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        val as u32
    }

    fn decode_bit(&mut self, state: &mut usize, probs: &mut [Prob]) -> bool {
        let num_states = probs.len();
        let entry = &mut probs[*state];
        *state = (*state << 1) & (num_states - 1);
        let prob = entry.probability();
        if self.range & 0xFFFF0000 == 0 {
            self.range <<= 16;
            self.code = (self.code << 16) | self.read_u16();
        }
        let bound = (self.range >> PROB_BITS) * prob;
        if self.code < bound {
            self.range = bound;
            entry.update(0);
            false
        } else {
            self.range -= bound;
            self.code -= bound;
            entry.update(1);
            *state |= 1;
            true
        }
    }
}

/// Computes the codeword lengths of the canonical Huffman code that LZMS derives from the
/// given symbol frequencies.
fn code_lengths(freqs: &[u32]) -> Vec<u8> {
    let mut leaves: Vec<usize> = (0..freqs.len()).collect();
    leaves.sort_by_key(|&s| (freqs[s], s));
    let leaf_weights: Vec<u64> = leaves.iter().map(|&s| freqs[s] as u64).collect();
    let num_leaves = leaves.len();
    let num_nodes = num_leaves - 1;
    let mut node_weights = vec![0u64; num_nodes];
    let mut node_parents = vec![0usize; num_nodes];
    let (mut next_leaf, mut next_node) = (0usize, 0usize);

    for new in 0..num_nodes {
        let weight;
        if next_leaf + 1 < num_leaves && (next_node == new || leaf_weights[next_leaf + 1] <= node_weights[next_node]) {
            weight = leaf_weights[next_leaf] + leaf_weights[next_leaf + 1];
            next_leaf += 2;
        } else if next_node + 2 <= new && (next_leaf >= num_leaves || node_weights[next_node + 1] < leaf_weights[next_leaf]) {
            weight = node_weights[next_node] + node_weights[next_node + 1];
            node_parents[next_node] = new;
            node_parents[next_node + 1] = new;
            next_node += 2;
        } else {
            weight = leaf_weights[next_leaf] + node_weights[next_node];
            node_parents[next_node] = new;
            next_leaf += 1;
            next_node += 1;
        }
        node_weights[new] = weight;
    }

    let mut length_counts = [0usize; MAX_CODEWORD_LENGTH + 1];
    length_counts[1] = 2;
    let mut node_depths = vec![0usize; num_nodes];
    if num_nodes >= 2 {
        for node in (0..=num_nodes - 2).rev() {
            let mut length = node_depths[node_parents[node]] + 1;
            node_depths[node] = length;
            if length >= MAX_CODEWORD_LENGTH {
                length = MAX_CODEWORD_LENGTH - 1;
                while length_counts[length] == 0 {
                    length -= 1;
                }
            }
            length_counts[length] -= 1;
            length_counts[length + 1] += 2;
        }
    }

    let mut lengths = vec![0u8; num_leaves];
    let mut next_leaf = 0;
    for length in (1..=MAX_CODEWORD_LENGTH).rev() {
        for _ in 0..length_counts[length] {
            lengths[leaves[next_leaf]] = length as u8;
            next_leaf += 1;
        }
    }
    lengths
}

struct Huffman {
    num_syms: usize,
    rebuild_freq: u32,
    table_bits: u32,
    freqs: Vec<u32>,
    syms_until_rebuild: u32,
    table: Option<Vec<u16>>,
}

impl Huffman {
    fn new(num_syms: usize, rebuild_freq: u32, table_bits: u32) -> Result<Huffman> {
        let mut h = Huffman { num_syms, rebuild_freq, table_bits, freqs: vec![1; num_syms], syms_until_rebuild: 0, table: None };
        h.build()?;
        Ok(h)
    }

    fn build(&mut self) -> Result<()> {
        if self.num_syms >= 2 {
            self.table = Some(make_huffman_decode_table(&code_lengths(&self.freqs), self.table_bits as usize, MAX_CODEWORD_LENGTH)?);
        }
        self.syms_until_rebuild = self.rebuild_freq;
        Ok(())
    }

    fn decode(&mut self, bs: &mut BitStream) -> Result<usize> {
        let tb = self.table_bits;
        let Some(table) = &self.table else {
            return Err(Error::Value(format!("LZMS: cannot decode a symbol from an alphabet of size {}", self.num_syms)));
        };
        let oob = || Error::Index("list index out of range".into());
        bs.ensure(MAX_CODEWORD_LENGTH as i64);
        let mut entry = *table.get(bs.peek(tb)).ok_or_else(oob)? as u32;
        let mut symbol = (entry >> DECODE_TABLE_SYMBOL_SHIFT) as usize;
        let mut length = entry & DECODE_TABLE_LENGTH_MASK;
        if entry >= (1 << (tb + DECODE_TABLE_SYMBOL_SHIFT)) {
            bs.remove(tb);
            entry = *table.get(symbol + bs.peek(length)).ok_or_else(oob)? as u32;
            symbol = (entry >> DECODE_TABLE_SYMBOL_SHIFT) as usize;
            length = entry & DECODE_TABLE_LENGTH_MASK;
        }
        bs.remove(length);
        let sym = symbol;
        *self.freqs.get_mut(sym).ok_or_else(oob)? += 1;
        self.syms_until_rebuild -= 1;
        if self.syms_until_rebuild == 0 {
            self.build()?;
            for f in &mut self.freqs {
                *f = (*f >> 1) + 1;
            }
        }
        Ok(sym)
    }
}

fn x86_filter(data: &mut [u8], size: usize) {
    if size <= 17 {
        return;
    }
    let is_opcode = |b: u8| matches!(b, 0x48 | 0x4C | 0xE8 | 0xE9 | 0xF0 | 0xFF);
    let mut last_x86_pos: i64 = -X86_MAX_TRANSLATION_OFF - 1;
    let mut last_target_usages = vec![-X86_ID_WINDOW_SIZE - 1; 65536];
    let tail = size - 16;
    let mut i = 1usize;
    while i < tail {
        if !is_opcode(data[i]) {
            i += 1;
            continue;
        }
        let opcode = data[i];
        let mut max_trans_off = X86_MAX_TRANSLATION_OFF;
        let mut opcode_nbytes = 0usize;
        if opcode >= 0xF0 {
            if opcode & 0x0F != 0 {
                if i + 1 < size && data[i + 1] == 0x15 {
                    opcode_nbytes = 2;
                }
            } else if i + 2 < size && data[i + 1] == 0x83 && data[i + 2] == 0x05 {
                opcode_nbytes = 3;
            }
        } else if opcode <= 0x4C {
            if i + 2 < size && (data[i + 2] & 0x07) == 0x05 {
                if data[i + 1] == 0x8D || (data[i + 1] == 0x8B && (data[i] & 0x04) == 0 && (data[i + 2] & 0xF0) == 0) {
                    opcode_nbytes = 3;
                }
            }
        } else if opcode & 0x01 != 0 {
            i += 5;
            continue;
        } else {
            opcode_nbytes = 1;
            max_trans_off >>= 1;
        }
        if opcode_nbytes == 0 {
            i += 1;
            continue;
        }
        let pos = i;
        i += opcode_nbytes;
        if i + 4 > size {
            break;
        }
        if pos as i64 - last_x86_pos <= max_trans_off {
            let n = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            let n = n.wrapping_sub(pos as u32);
            data[i..i + 4].copy_from_slice(&n.to_le_bytes());
        }
        let target16 = (pos + u16::from_le_bytes([data[i], data[i + 1]]) as usize) & 0xFFFF;
        let check_pos = (pos + opcode_nbytes + 3) as i64;
        if check_pos - last_target_usages[target16] <= X86_ID_WINDOW_SIZE {
            last_x86_pos = check_pos;
        }
        last_target_usages[target16] = check_pos;
        i += 4;
    }
}

/// Decompresses one LZMS chunk to exactly `target` bytes.
pub fn lzms_decompress(src: &[u8], target: usize) -> Result<Vec<u8>> {
    if src.len() < 4 || src.len() & 1 != 0 {
        return Ok(Vec::new());
    }
    let num_offset_slots = get_num_offset_slots(target);
    let mut rd = RangeDecoder::new(src);
    let mut bs = BitStream { data: src, pos: src.len(), bitbuf: 0, bitcount: 0 };

    let mut literal_dec = Huffman::new(NUM_LITERAL_SYMS, 1024, 10)?;
    let mut lz_offset_dec = Huffman::new(num_offset_slots, 1024, 11)?;
    let mut length_dec = Huffman::new(NUM_LENGTH_SYMS, 512, 9)?;
    let mut delta_power_dec = Huffman::new(NUM_DELTA_POWER_SYMS, 512, 7)?;
    let mut delta_offset_dec = Huffman::new(num_offset_slots, 1024, 11)?;

    let mut main_probs = [Prob::new(); NUM_MAIN_PROBS];
    let mut match_probs = [Prob::new(); NUM_MATCH_PROBS];
    let mut lz_probs = [Prob::new(); NUM_LZ_PROBS];
    let mut delta_probs = [Prob::new(); NUM_DELTA_PROBS];
    let mut lz_rep_probs = [[Prob::new(); NUM_LZ_REP_PROBS]; 2];
    let mut delta_rep_probs = [[Prob::new(); NUM_DELTA_REP_PROBS]; 2];

    let (mut main_state, mut match_state, mut lz_state, mut delta_state) = (0usize, 0usize, 0usize, 0usize);
    let mut lz_rep_states = [0usize; 2];
    let mut delta_rep_states = [0usize; 2];

    let mut recent_lz_offsets: [u64; 4] = [1, 2, 3, 4];
    let mut recent_delta_pairs: [u64; 4] = [1, 2, 3, 4];
    let mut prev_item_type = 0usize;
    // The reference grows its output as it goes; the capacity is only a hint here because the
    // target of a raw stream is a guess.
    let mut output: Vec<u8> = Vec::with_capacity(target.min(1 << 20));

    fn decode_length(dec: &mut Huffman, bs: &mut BitStream) -> Result<u64> {
        let slot = dec.decode(bs)?;
        Ok(LENGTH_SLOT_BASE[slot] as u64 + bs.read(EXTRA_LENGTH_BITS[slot] as u32))
    }
    fn decode_offset(dec: &mut Huffman, bs: &mut BitStream) -> Result<u64> {
        let slot = dec.decode(bs)?;
        Ok(OFFSET_SLOT_BASE[slot] as u64 + bs.read(EXTRA_OFFSET_BITS[slot] as u32))
    }

    while output.len() < target {
        if !rd.decode_bit(&mut main_state, &mut main_probs) {
            output.push(literal_dec.decode(&mut bs)? as u8);
            prev_item_type = 0;
        } else if !rd.decode_bit(&mut match_state, &mut match_probs) {
            let offset;
            if !rd.decode_bit(&mut lz_state, &mut lz_probs) {
                offset = decode_offset(&mut lz_offset_dec, &mut bs)?;
                recent_lz_offsets[3] = recent_lz_offsets[2];
                recent_lz_offsets[2] = recent_lz_offsets[1];
                recent_lz_offsets[1] = recent_lz_offsets[0];
            } else {
                let adj = prev_item_type & 1;
                if !rd.decode_bit(&mut lz_rep_states[0], &mut lz_rep_probs[0]) {
                    offset = recent_lz_offsets[adj];
                    recent_lz_offsets[adj] = recent_lz_offsets[0];
                } else if !rd.decode_bit(&mut lz_rep_states[1], &mut lz_rep_probs[1]) {
                    offset = recent_lz_offsets[1 + adj];
                    recent_lz_offsets[1 + adj] = recent_lz_offsets[1];
                    recent_lz_offsets[1] = recent_lz_offsets[0];
                } else {
                    offset = recent_lz_offsets[2 + adj];
                    recent_lz_offsets[2 + adj] = recent_lz_offsets[2];
                    recent_lz_offsets[2] = recent_lz_offsets[1];
                    recent_lz_offsets[1] = recent_lz_offsets[0];
                }
            }
            recent_lz_offsets[0] = offset;
            prev_item_type = 1;
            let length = decode_length(&mut length_dec, &mut bs)?;
            let pos = output.len();
            if offset > pos as u64 {
                return Err(Error::Value(format!("LZMS: LZ offset {} exceeds position {}", offset, pos)));
            }
            if length > (target - pos) as u64 {
                return Err(Error::Value(format!("LZMS: LZ length {} exceeds remaining {}", length, target - pos)));
            }
            let start = pos - offset as usize;
            for k in 0..length as usize {
                let b = output[start + k];
                output.push(b);
            }
        } else {
            let adj = prev_item_type >> 1;
            let pair;
            if !rd.decode_bit(&mut delta_state, &mut delta_probs) {
                let power = delta_power_dec.decode(&mut bs)? as u64;
                let raw_offset = decode_offset(&mut delta_offset_dec, &mut bs)?;
                pair = (power << 32) | raw_offset;
                recent_delta_pairs[3] = recent_delta_pairs[2];
                recent_delta_pairs[2] = recent_delta_pairs[1];
                recent_delta_pairs[1] = recent_delta_pairs[0];
            } else if !rd.decode_bit(&mut delta_rep_states[0], &mut delta_rep_probs[0]) {
                pair = recent_delta_pairs[adj];
                recent_delta_pairs[adj] = recent_delta_pairs[0];
            } else if !rd.decode_bit(&mut delta_rep_states[1], &mut delta_rep_probs[1]) {
                pair = recent_delta_pairs[1 + adj];
                recent_delta_pairs[1 + adj] = recent_delta_pairs[1];
                recent_delta_pairs[1] = recent_delta_pairs[0];
            } else {
                pair = recent_delta_pairs[2 + adj];
                recent_delta_pairs[2 + adj] = recent_delta_pairs[2];
                recent_delta_pairs[2] = recent_delta_pairs[1];
                recent_delta_pairs[1] = recent_delta_pairs[0];
            }
            let power = pair >> 32;
            let raw_offset = pair & 0xFFFFFFFF;
            recent_delta_pairs[0] = pair;
            prev_item_type = 2;
            let length = decode_length(&mut length_dec, &mut bs)?;
            let span = 1u64 << power;
            let offset = raw_offset << power;
            let pos = output.len();
            if offset + span > pos as u64 {
                return Err(Error::Value("LZMS: delta offset+span exceeds position".into()));
            }
            if length > (target - pos) as u64 {
                return Err(Error::Value(format!("LZMS: delta length {} exceeds remaining {}", length, target - pos)));
            }
            let (offset, span) = (offset as usize, span as usize);
            for k in 0..length as usize {
                let p = pos + k;
                let b = output[p - offset].wrapping_add(output[p - span]).wrapping_sub(output[p - span - offset]);
                output.push(b);
            }
        }
    }
    x86_filter(&mut output, target);
    Ok(output)
}
