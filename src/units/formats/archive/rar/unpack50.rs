//! RAR 5.0 decompression: a port of the Cython module `refinery.lib.unrar.unpack50`
//! (`unpack50.pyx`), which is what the reference loads.

use super::filters::{apply_filter, FILTER_DELTA, FILTER_NONE};
use super::reader::BitInput;
use super::unpack::{decode_number, make_decode_tables, Base, DecodeTable, Unpacker, R};
use super::RarError;

const NC: usize = 306;
const DCB: usize = 64;
const DCX: usize = 80;
const LDC: usize = 16;
const RC: usize = 44;
const BC: usize = 20;
const MAX_UNPACK_FILTERS: usize = 8192;
const MAX_FILTER_BLOCK_SIZE: u64 = 0x400000;
const UNPACK_MAX_WRITE: usize = 0x400000;
const MAX_INC_LZ_MATCH: usize = 0x1001 + 3;

#[derive(Default)]
struct BlockHeader {
    block_size: i64,
    block_bit_size: u32,
    block_start: usize,
    last_block: bool,
    table_present: bool,
}

#[derive(Default)]
struct BlockTables {
    ld: DecodeTable,
    dd: DecodeTable,
    ldd: DecodeTable,
    rd: DecodeTable,
    bd: DecodeTable,
}

#[derive(Clone)]
struct Filter {
    kind: u32,
    block_start: usize,
    block_length: usize,
    channels: u32,
    next_window: bool,
}

fn slot_to_length(inp: &mut BitInput, slot: usize) -> usize {
    let (l_bits, mut length) = if slot < 8 { (0, 2 + slot) } else {
        let l_bits = slot / 4 - 1;
        (l_bits, 2 + ((4 | (slot & 3)) << l_bits))
    };
    if l_bits > 0 {
        length += (inp.getbits() >> (16 - l_bits)) as usize;
        inp.addbits(l_bits as u32);
    }
    length
}

fn read_block_header(inp: &mut BitInput, header: &mut BlockHeader) -> bool {
    inp.addbits((8 - inp.in_bit) & 7);
    let buf_len = inp.buf.len();
    if inp.in_addr >= buf_len {
        return false;
    }
    let block_flags = inp.getbits() >> 8;
    inp.addbits(8);
    let byte_count = ((block_flags >> 3) & 3) + 1;
    if byte_count == 4 || (buf_len as i64 - inp.in_addr as i64) < 1 + byte_count as i64 {
        return false;
    }
    header.block_bit_size = (block_flags & 7) + 1;
    let saved_checksum = inp.getbits() >> 8;
    inp.addbits(8);
    let mut block_size: i64 = 0;
    for i in 0..byte_count {
        block_size += ((inp.getbits() >> 8) as i64) << (i * 8);
        inp.addbits(8);
    }
    header.block_size = block_size;
    let checksum = (0x5A ^ block_flags as i64 ^ (block_size & 0xFF) ^ ((block_size >> 8) & 0xFF) ^ ((block_size >> 16) & 0xFF)) & 0xFF;
    if checksum != saved_checksum as i64 {
        return false;
    }
    header.block_start = inp.in_addr;
    header.last_block = block_flags & 0x40 != 0;
    header.table_present = block_flags & 0x80 != 0;
    true
}

fn read_tables(inp: &mut BitInput, header: &BlockHeader, tables: &mut BlockTables, distance_codes: usize) -> bool {
    if !header.table_present {
        return true;
    }
    let mut bit_length = [0u8; BC];
    let mut i = 0;
    while i < BC {
        let length = (inp.getbits() >> 12) & 0xF;
        inp.addbits(4);
        if length == 15 {
            let mut zero_count = (inp.getbits() >> 12) & 0xF;
            inp.addbits(4);
            if zero_count == 0 {
                bit_length[i] = 15;
            } else {
                zero_count += 2;
                while zero_count > 0 && i < BC {
                    bit_length[i] = 0;
                    i += 1;
                    zero_count -= 1;
                }
                continue;
            }
        } else {
            bit_length[i] = length as u8;
        }
        i += 1;
    }
    make_decode_tables(&bit_length, &mut tables.bd, BC);
    let table_size = NC + distance_codes + RC + LDC;
    let mut table = vec![0u8; table_size];
    let mut i = 0;
    while i < table_size {
        let number = decode_number(inp, &tables.bd);
        if number < 16 {
            table[i] = number as u8;
            i += 1;
        } else if number < 18 {
            let mut n;
            if number == 16 {
                n = ((inp.getbits() >> 13) & 7) + 3;
                inp.addbits(3);
            } else {
                n = ((inp.getbits() >> 9) & 0x7F) + 11;
                inp.addbits(7);
            }
            if i == 0 {
                return false;
            }
            while n > 0 && i < table_size {
                table[i] = table[i - 1];
                i += 1;
                n -= 1;
            }
        } else {
            let mut n;
            if number == 18 {
                n = ((inp.getbits() >> 13) & 7) + 3;
                inp.addbits(3);
            } else {
                n = ((inp.getbits() >> 9) & 0x7F) + 11;
                inp.addbits(7);
            }
            while n > 0 && i < table_size {
                table[i] = 0;
                i += 1;
                n -= 1;
            }
        }
    }
    make_decode_tables(&table, &mut tables.ld, NC);
    let mut off = NC;
    make_decode_tables(&table[off..], &mut tables.dd, distance_codes);
    off += distance_codes;
    make_decode_tables(&table[off..], &mut tables.ldd, LDC);
    off += LDC;
    make_decode_tables(&table[off..], &mut tables.rd, RC);
    true
}

fn block_consumed(inp: &BitInput, header: &BlockHeader) -> bool {
    let last = header.block_start as i64 + header.block_size - 1;
    let addr = inp.in_addr as i64;
    addr > last || (addr == last && inp.in_bit >= header.block_bit_size)
}

fn read_filter_data(inp: &mut BitInput) -> u64 {
    let byte_count = ((inp.getbits() >> 14) & 3) + 1;
    inp.addbits(2);
    let mut data: u64 = 0;
    for i in 0..byte_count {
        data += (((inp.getbits() >> 8) & 0xFF) as u64) << (i * 8);
        inp.addbits(8);
    }
    data
}

pub struct Unpack50 {
    base: Base,
    distance_codes: usize,
    filters: Vec<Filter>,
    tables_read: bool,
    header: BlockHeader,
    tables: BlockTables,
    write_border: usize,
}

impl Unpacker for Unpack50 {
    fn base(&mut self) -> &mut Base {
        &mut self.base
    }

    fn write_buf(&mut self) {
        let base = &mut self.base;
        let mut written_border = base.wr_ptr;
        let mask = base.win_mask;
        let full_write_size = base.unp_ptr.wrapping_sub(written_border) & mask;
        let mut write_size_left = full_write_size;
        let count = self.filters.len();
        for i in 0..count {
            let flt = self.filters[i].clone();
            if flt.kind == FILTER_NONE {
                continue;
            }
            if flt.next_window {
                if flt.block_start.wrapping_sub(base.wr_ptr) & mask <= full_write_size {
                    self.filters[i].next_window = false;
                }
                continue;
            }
            let block_start = flt.block_start;
            let block_length = flt.block_length;
            if block_start.wrapping_sub(written_border) & mask < write_size_left {
                if written_border != block_start {
                    base.write_area(written_border, block_start);
                    written_border = block_start;
                    write_size_left = base.unp_ptr.wrapping_sub(written_border) & mask;
                }
                if block_length <= write_size_left {
                    if block_length > 0 {
                        let block_end = (block_start + block_length) & mask;
                        let mut mem = Vec::with_capacity(block_length);
                        if block_start < block_end || block_end == 0 {
                            mem.extend_from_slice(&base.window[block_start..block_start + block_length]);
                        } else {
                            mem.extend_from_slice(&base.window[block_start..]);
                            mem.extend_from_slice(&base.window[..block_end]);
                        }
                        let out = apply_filter(mem, flt.kind, flt.channels, base.written as u64);
                        self.filters[i].kind = FILTER_NONE;
                        base.write_data(&out);
                        written_border = block_end;
                        write_size_left = base.unp_ptr.wrapping_sub(written_border) & mask;
                    }
                } else {
                    base.wr_ptr = written_border;
                    for f in &mut self.filters[i..] {
                        if f.kind != FILTER_NONE {
                            f.next_window = false;
                        }
                    }
                    self.filters.retain(|f| f.kind != FILTER_NONE);
                    self.write_border = (base.unp_ptr + base.win_size.min(UNPACK_MAX_WRITE)) & mask;
                    return;
                }
            }
        }
        self.filters.retain(|f| f.kind != FILTER_NONE);
        let end = base.unp_ptr;
        base.write_area(written_border, end);
        base.wr_ptr = base.unp_ptr;
        self.write_border = (base.unp_ptr + base.win_size.min(UNPACK_MAX_WRITE)) & mask;
    }
}

/// The window size of the engine for the dictionary size of an entry: a power of two of at
/// least 256 KB.
fn window_size(win_size: u128) -> R<usize> {
    let bits = 128 - (win_size.saturating_sub(1)).leading_zeros();
    let size = (1u128 << bits).max(0x40000);
    usize::try_from(size).map_err(|_| RarError::Memory)
}

impl Unpack50 {
    pub fn new(data: Vec<u8>, unp_size: Option<u128>, win_size: u128, solid: bool, extended: bool) -> R<Unpack50> {
        let size = window_size(win_size)?;
        let base = Base::new(data, unp_size, size, solid)?;
        let write_border = size.min(UNPACK_MAX_WRITE) & base.win_mask;
        Ok(Unpack50 {
            base,
            distance_codes: if extended { DCX } else { DCB },
            filters: Vec::new(),
            tables_read: false,
            header: BlockHeader { block_size: -1, ..BlockHeader::default() },
            tables: BlockTables::default(),
            write_border,
        })
    }

    pub fn init_solid(&mut self, data: Vec<u8>, dest_size: Option<u128>, extended: bool) {
        self.base.init_solid(data, dest_size);
        self.distance_codes = if extended { DCX } else { DCB };
        self.filters.clear();
    }

    fn ran_out(&self) -> bool {
        let base = &self.base;
        if base.dest_size.is_none() {
            let header = &self.header;
            return !(header.last_block
                && block_consumed(&base.inp, header)
                && header.block_start as i64 + header.block_size <= base.inp.buf.len() as i64);
        }
        base.ended_short(base.pending())
    }

    fn read_filter(&mut self) -> Filter {
        let inp = &mut self.base.inp;
        let block_start = read_filter_data(inp);
        let mut block_length = read_filter_data(inp);
        if block_length > MAX_FILTER_BLOCK_SIZE {
            block_length = 0;
        }
        let kind = (inp.getbits() >> 13) & 7;
        inp.addbits(3);
        let mut channels = 0;
        if kind == FILTER_DELTA {
            channels = ((inp.getbits() >> 11) & 0x1F) + 1;
            inp.addbits(5);
        }
        Filter { kind, block_start: block_start as usize, block_length: block_length as usize, channels, next_window: false }
    }

    /// Decompresses the data and returns the file.
    pub fn decompress(&mut self) -> R<Vec<u8>> {
        let mask = self.base.win_mask;
        let ok = read_block_header(&mut self.base.inp, &mut self.header)
            && read_tables(&mut self.base.inp, &self.header, &mut self.tables, self.distance_codes)
            && (self.tables_read || self.header.table_present);
        if !ok {
            if self.base.ended_early(self.base.pending()) {
                return Err(self.corrupt("RAR5.0 truncated or corrupt block header."));
            }
            return Ok(std::mem::take(&mut self.base.output));
        }
        self.tables_read = true;
        let solid = self.base.solid;
        let win_size = self.base.win_size;
        let inp_len = self.base.inp.buf.len();
        let mut produced: u128 = self.base.written + self.base.pending() as u128;

        loop {
            self.base.unp_ptr &= mask;
            if self.base.inp.in_addr >= inp_len {
                if self.ran_out() {
                    return Err(self.corrupt("RAR5.0 stream consumed past end of input."));
                }
                break;
            }
            while block_consumed(&self.base.inp, &self.header) {
                if self.header.last_block {
                    self.write_buf();
                    return Ok(std::mem::take(&mut self.base.output));
                }
                let ok = read_block_header(&mut self.base.inp, &mut self.header)
                    && read_tables(&mut self.base.inp, &self.header, &mut self.tables, self.distance_codes);
                if !ok {
                    if self.base.ended_early(self.base.pending()) {
                        return Err(self.corrupt("RAR5.0 truncated or corrupt block header."));
                    }
                    self.write_buf();
                    return Ok(std::mem::take(&mut self.base.output));
                }
            }
            let unp_ptr = self.base.unp_ptr;
            if (self.write_border.wrapping_sub(unp_ptr) & mask) < MAX_INC_LZ_MATCH && self.write_border != unp_ptr {
                self.write_buf();
                if self.base.overran() {
                    return Ok(std::mem::take(&mut self.base.output));
                }
            }
            let main_slot = decode_number(&mut self.base.inp, &self.tables.ld);
            if main_slot < 256 {
                self.base.put(main_slot as u8);
                produced += 1;
                continue;
            }
            if main_slot == 256 {
                let mut flt = self.read_filter();
                let base = &self.base;
                flt.next_window = base.wr_ptr != base.unp_ptr
                    && (base.wr_ptr.wrapping_sub(base.unp_ptr) & mask) <= flt.block_start;
                flt.block_start = flt.block_start.wrapping_add(base.unp_ptr) & mask;
                if self.filters.len() >= MAX_UNPACK_FILTERS {
                    self.write_buf();
                    if self.filters.len() >= MAX_UNPACK_FILTERS {
                        self.filters.clear();
                    }
                }
                self.filters.push(flt);
                continue;
            }
            let length;
            let distance;
            if main_slot >= 262 {
                let inp = &mut self.base.inp;
                let mut len = slot_to_length(inp, main_slot - 262);
                let dist_slot = decode_number(inp, &self.tables.dd);
                let d_bits;
                let mut dist: u64;
                if dist_slot < 4 {
                    d_bits = 0;
                    dist = 1 + dist_slot as u64;
                } else {
                    d_bits = dist_slot / 2 - 1;
                    dist = 1u64.wrapping_add(((2 | (dist_slot & 1)) as u64).wrapping_shl(d_bits as u32));
                }
                if d_bits > 0 {
                    if d_bits >= 4 {
                        if d_bits > 36 {
                            dist = dist.wrapping_add((inp.getbits64() >> (68 - d_bits)) << 4);
                            inp.addbits(d_bits as u32 - 4);
                        } else if d_bits > 4 {
                            dist = dist.wrapping_add(((inp.getbits32() >> (36 - d_bits)) as u64) << 4);
                            inp.addbits(d_bits as u32 - 4);
                        }
                        let low_dist = decode_number(inp, &self.tables.ldd);
                        dist = dist.wrapping_add(low_dist as u64);
                    } else {
                        dist = dist.wrapping_add((inp.getbits32() >> (32 - d_bits)) as u64);
                        inp.addbits(d_bits as u32);
                    }
                }
                if dist > 0x100 {
                    len += 1;
                    if dist > 0x2000 {
                        len += 1;
                        if dist > 0x40000 {
                            len += 1;
                        }
                    }
                }
                self.base.insert_old_dist(dist);
                self.base.last_length = len as u64;
                length = len as u64;
                distance = dist;
            } else if main_slot == 257 {
                if self.base.last_length == 0 {
                    continue;
                }
                distance = self.base.old_dist[0];
                length = self.base.last_length;
            } else {
                let dist_num = main_slot - 258;
                let old = &mut self.base.old_dist;
                distance = old[dist_num];
                for idx in (1..=dist_num).rev() {
                    old[idx] = old[idx - 1];
                }
                old[0] = distance;
                let length_slot = decode_number(&mut self.base.inp, &self.tables.rd);
                length = slot_to_length(&mut self.base.inp, length_slot) as u64;
                self.base.last_length = length;
            }
            if distance == 0 || distance > win_size as u64 || (!solid && distance as u128 > produced) {
                self.check_distance(distance)?;
            }
            self.copy_unchecked(length, distance);
            produced += length as u128;
        }
        self.write_buf();
        Ok(std::mem::take(&mut self.base.output))
    }

    fn copy_unchecked(&mut self, length: u64, distance: u64) {
        let base = &mut self.base;
        let mask = base.win_mask;
        let mut dst = base.unp_ptr;
        let mut src = dst.wrapping_sub(distance as usize) & mask;
        let window = &mut base.window[..];
        for _ in 0..length {
            window[dst] = window[src];
            src = (src + 1) & mask;
            dst = (dst + 1) & mask;
        }
        base.unp_ptr = dst;
    }
}
