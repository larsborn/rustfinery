//! RAR 3.0 decompression: a port of `Unpack30` in `refinery.lib.unrar.unpack30`.

use super::filters::{execute_v3_filter, identify_v3_filter, VMSF_NONE};
use super::ppm::ModelPpm;
use super::reader::BitInput;
use super::unpack::{
    decode_number, make_decode_tables, Base, DecodeTable, Unpacker, L_BITS, L_DECODE, R, SD_BITS, SD_DECODE,
};
use super::RarError;

const NC30: usize = 299;
const DC30: usize = 60;
const LDC30: usize = 17;
const RC30: usize = 28;
const BC30: usize = 20;
const HUFF_TABLE_SIZE30: usize = NC30 + DC30 + RC30 + LDC30;
const LOW_DIST_REP_COUNT: u32 = 16;
const MAX3_UNPACK_FILTERS: usize = 8192;
const M32: u64 = 0xFFFF_FFFF;

/// `_DDecode` and `_DBits`.
fn dist_tables() -> ([u64; DC30], [u32; DC30]) {
    let mut dd = [0u64; DC30];
    let mut db = [0u32; DC30];
    let counts = [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12];
    let mut dist = 0u64;
    let mut bit_length = 0u32;
    let mut slot = 0;
    for count in counts {
        for _ in 0..count {
            if slot < DC30 {
                dd[slot] = dist;
                db[slot] = bit_length;
                slot += 1;
                dist += 1 << bit_length;
            }
        }
        bit_length += 1;
    }
    (dd, db)
}

/// `vm_read_data`.
fn vm_read_data(inp: &mut BitInput) -> u64 {
    let data = inp.getbits();
    match data & 0xC000 {
        0 => {
            inp.addbits(6);
            ((data >> 10) & 0xF) as u64
        }
        0x4000 => {
            if data & 0x3C00 == 0 {
                inp.addbits(14);
                (0xFFFFFF00 | ((data >> 2) & 0xFF)) as u64
            } else {
                inp.addbits(10);
                ((data >> 6) & 0xFF) as u64
            }
        }
        0x8000 => {
            inp.addbits(2);
            let val = inp.getbits();
            inp.addbits(16);
            (val & 0xFFFF) as u64
        }
        _ => {
            inp.addbits(2);
            let mut val = ((inp.getbits() as u64) << 16) & M32;
            inp.addbits(16);
            val |= inp.getbits() as u64;
            inp.addbits(16);
            val & M32
        }
    }
}

#[derive(Clone, Default)]
struct Filter30 {
    block_start: usize,
    block_length: u64,
    next_window: bool,
    parent_filter: usize,
    prg_type: u32,
    init_r: [u64; 8],
}

#[derive(Default)]
struct Tables {
    ld: DecodeTable,
    dd: DecodeTable,
    ldd: DecodeTable,
    rd: DecodeTable,
    bd: DecodeTable,
}

const BLOCK_LZ: u32 = 0;
const BLOCK_PPM: u32 = 1;

pub struct Unpack30 {
    base: Base,
    tables_read: bool,
    block_type: u32,
    tables: Tables,
    unp_old_table: Vec<u8>,
    ppm: ModelPpm,
    ppm_esc_char: i64,
    prev_low_dist: u64,
    low_dist_rep_count: u32,
    filters: Vec<Filter30>,
    old_filter_lengths: Vec<u64>,
    prgstack: Vec<Option<Filter30>>,
    last_filter: u64,
    error: Option<RarError>,
    d_decode: [u64; DC30],
    d_bits: [u32; DC30],
}

impl Unpacker for Unpack30 {
    fn base(&mut self) -> &mut Base {
        &mut self.base
    }

    fn take_error(&mut self) -> Option<RarError> {
        self.error.take()
    }

    fn write_buf(&mut self) {
        if let Err(error) = self.write_buf_checked() {
            self.error = Some(error);
        }
    }
}

impl Unpack30 {
    pub fn new(data: Vec<u8>, unp_size: Option<u128>, win_size: u128, solid: bool) -> R<Unpack30> {
        let size = usize::try_from(win_size.max(0x40000)).map_err(|_| RarError::Memory)?;
        let (d_decode, d_bits) = dist_tables();
        Ok(Unpack30 {
            base: Base::new(data, unp_size, size, solid)?,
            tables_read: false,
            block_type: BLOCK_LZ,
            tables: Tables::default(),
            unp_old_table: vec![0; HUFF_TABLE_SIZE30],
            ppm: ModelPpm::new(),
            ppm_esc_char: 2,
            prev_low_dist: 0,
            low_dist_rep_count: 0,
            filters: Vec::new(),
            old_filter_lengths: Vec::new(),
            prgstack: Vec::new(),
            last_filter: 0,
            error: None,
            d_decode,
            d_bits,
        })
    }

    pub fn init_solid(&mut self, data: Vec<u8>, dest_size: Option<u128>) {
        self.base.init_solid(data, dest_size);
        self.init_filters(true);
    }

    fn write_buf_checked(&mut self) -> R<()> {
        let mask = self.base.win_mask;
        let mut written_border = self.base.wr_ptr;
        let mut write_size = self.base.unp_ptr.wrapping_sub(written_border) & mask;
        let mut i = 0;
        while i < self.prgstack.len() {
            let Some(flt) = self.prgstack[i].as_mut() else {
                i += 1;
                continue;
            };
            if flt.next_window {
                flt.next_window = false;
                i += 1;
                continue;
            }
            let block_start = flt.block_start;
            let block_length = flt.block_length;
            if block_start.wrapping_sub(written_border) & mask < write_size {
                if written_border != block_start {
                    self.base.write_area(written_border, block_start);
                    written_border = block_start;
                    write_size = self.base.unp_ptr.wrapping_sub(written_border) & mask;
                }
                if block_length <= write_size as u64 {
                    let block_length = block_length as usize;
                    let block_end = (block_start + block_length) & mask;
                    let window = &self.base.window;
                    let mut mem = Vec::with_capacity(block_length);
                    if block_start < block_end || block_end == 0 {
                        mem.extend_from_slice(&window[block_start..block_start + block_length]);
                    } else {
                        mem.extend_from_slice(&window[block_start..]);
                        mem.extend_from_slice(&window[..block_end]);
                    }
                    let written = (self.base.written as u64) & M32;
                    let flt = self.prgstack[i].as_mut().unwrap();
                    flt.init_r[6] = written;
                    let mut out = if flt.prg_type != VMSF_NONE {
                        execute_v3_filter(flt.prg_type, mem, block_length, &flt.init_r)?
                    } else {
                        mem
                    };
                    self.prgstack[i] = None;
                    while i + 1 < self.prgstack.len() {
                        let Some(nf) = self.prgstack[i + 1].as_mut() else { break };
                        if nf.block_start != block_start || nf.block_length != out.len() as u64 || nf.next_window {
                            break;
                        }
                        nf.init_r[6] = written;
                        if nf.prg_type != VMSF_NONE {
                            let size = out.len();
                            out = execute_v3_filter(nf.prg_type, out, size, &nf.init_r)?;
                        }
                        i += 1;
                        self.prgstack[i] = None;
                    }
                    self.base.write_data(&out);
                    written_border = block_end;
                    write_size = self.base.unp_ptr.wrapping_sub(written_border) & mask;
                } else {
                    for f in self.prgstack[i..].iter_mut().flatten() {
                        f.next_window = false;
                    }
                    self.base.wr_ptr = written_border;
                    return Ok(());
                }
            }
            i += 1;
        }
        let end = self.base.unp_ptr;
        self.base.write_area(written_border, end);
        self.base.wr_ptr = self.base.unp_ptr;
        Ok(())
    }

    /// `_write_buf` with the error that it may raise.
    fn flush(&mut self) -> R<()> {
        self.write_buf();
        match self.error.take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn read_end_of_block(&mut self) -> R<bool> {
        let bit_field = self.base.inp.getbits();
        let new_table;
        let new_file;
        if bit_field & 0x8000 != 0 {
            new_table = true;
            new_file = false;
            self.base.inp.addbits(1);
        } else {
            new_file = true;
            new_table = bit_field & 0x4000 != 0;
            self.base.inp.addbits(2);
        }
        self.tables_read = !new_table;
        if new_file {
            return Ok(false);
        }
        self.read_tables()
    }

    fn read_vm_code(&mut self) -> bool {
        let inp = &mut self.base.inp;
        let first_byte = (inp.getbits() >> 8) as u64;
        inp.addbits(8);
        let mut length = (first_byte & 7) + 1;
        if length == 7 {
            length = (inp.getbits() >> 8) as u64 + 7;
            inp.addbits(8);
        } else if length == 8 {
            length = inp.getbits() as u64;
            inp.addbits(16);
        }
        if length == 0 {
            return false;
        }
        let mut code = vec![0u8; length as usize];
        for byte in code.iter_mut() {
            *byte = ((inp.getbits() >> 8) & 0xFF) as u8;
            inp.addbits(8);
        }
        self.add_vm_code(first_byte, code)
    }

    fn read_vm_code_ppm(&mut self) -> R<bool> {
        let first_byte = self.ppm.decode_char(&mut self.base.inp)?;
        if first_byte < 0 {
            return Ok(false);
        }
        let mut length = (first_byte & 7) + 1;
        if length == 7 {
            let b1 = self.ppm.decode_char(&mut self.base.inp)?;
            if b1 < 0 {
                return Ok(false);
            }
            length = b1 + 7;
        } else if length == 8 {
            let b1 = self.ppm.decode_char(&mut self.base.inp)?;
            if b1 < 0 {
                return Ok(false);
            }
            let b2 = self.ppm.decode_char(&mut self.base.inp)?;
            if b2 < 0 {
                return Ok(false);
            }
            length = b1 * 256 + b2;
        }
        if length == 0 {
            return Ok(false);
        }
        let mut code = vec![0u8; length as usize];
        for byte in code.iter_mut() {
            let ch = self.ppm.decode_char(&mut self.base.inp)?;
            if ch < 0 {
                return Ok(false);
            }
            *byte = (ch & 0xFF) as u8;
        }
        Ok(self.add_vm_code(first_byte as u64, code))
    }

    fn add_vm_code(&mut self, first_byte: u64, code: Vec<u8>) -> bool {
        let mut vm_inp = BitInput::new(code);
        let mut filt_pos: u64;
        if first_byte & 0x80 != 0 {
            filt_pos = vm_read_data(&mut vm_inp);
            if filt_pos == 0 {
                self.init_filters(false);
                filt_pos = 0;
            } else {
                filt_pos -= 1;
            }
        } else {
            filt_pos = self.last_filter;
        }
        if filt_pos > self.filters.len() as u64 || filt_pos > self.old_filter_lengths.len() as u64 {
            return false;
        }
        let filt_pos = filt_pos as usize;
        self.last_filter = filt_pos as u64;
        let new_filter = filt_pos == self.filters.len();
        let mut stack_filter = Filter30::default();
        if new_filter {
            if filt_pos > MAX3_UNPACK_FILTERS {
                return false;
            }
            self.filters.push(Filter30::default());
            stack_filter.parent_filter = self.filters.len() - 1;
            self.old_filter_lengths.push(0);
        } else {
            stack_filter.parent_filter = filt_pos;
        }
        let before = self.prgstack.len();
        self.prgstack.retain(|x| x.is_some());
        if self.prgstack.len() == before && self.prgstack.len() > MAX3_UNPACK_FILTERS {
            return false;
        }
        let mask = self.base.win_mask;
        let mut block_start = vm_read_data(&mut vm_inp);
        if first_byte & 0x40 != 0 {
            block_start += 258;
        }
        stack_filter.block_start = (block_start as usize).wrapping_add(self.base.unp_ptr) & mask;
        if first_byte & 0x20 != 0 {
            stack_filter.block_length = vm_read_data(&mut vm_inp);
            if filt_pos < self.old_filter_lengths.len() {
                self.old_filter_lengths[filt_pos] = stack_filter.block_length;
            }
        } else {
            stack_filter.block_length = self.old_filter_lengths.get(filt_pos).copied().unwrap_or(0);
        }
        stack_filter.next_window = self.base.wr_ptr != self.base.unp_ptr
            && (self.base.wr_ptr.wrapping_sub(self.base.unp_ptr) & mask) as u64 <= block_start;
        stack_filter.init_r = [0; 8];
        stack_filter.init_r[4] = stack_filter.block_length;
        if first_byte & 0x10 != 0 {
            let init_mask = vm_inp.getbits() >> 9;
            vm_inp.addbits(7);
            for ii in 0..7 {
                if init_mask & (1 << ii) != 0 {
                    stack_filter.init_r[ii] = vm_read_data(&mut vm_inp);
                }
            }
        }
        // The stack holds the filter from here on; it is completed in place.
        self.prgstack.push(Some(stack_filter));
        let index = self.prgstack.len() - 1;
        if new_filter {
            let vm_code_size = vm_read_data(&mut vm_inp);
            if vm_code_size >= 0x10000 || vm_code_size == 0 {
                return false;
            }
            if vm_inp.in_addr as u64 + vm_code_size > vm_inp.buf.len() as u64 {
                return false;
            }
            let mut vm_code = vec![0u8; vm_code_size as usize];
            for byte in vm_code.iter_mut() {
                *byte = ((vm_inp.getbits() >> 8) & 0xFF) as u8;
                vm_inp.addbits(8);
            }
            let code_crc = crc32fast::hash(&vm_code);
            self.filters[filt_pos].prg_type = identify_v3_filter(code_crc);
        }
        let parent = self.prgstack[index].as_ref().unwrap().parent_filter;
        let prg_type = self.filters[parent].prg_type;
        self.prgstack[index].as_mut().unwrap().prg_type = prg_type;
        true
    }

    fn init_filters(&mut self, solid: bool) {
        if !solid {
            self.old_filter_lengths.clear();
            self.last_filter = 0;
            self.filters.clear();
        }
        self.prgstack.clear();
    }

    fn read_tables(&mut self) -> R<bool> {
        let inp = &mut self.base.inp;
        inp.addbits((8 - inp.in_bit) & 7);
        let bit_field = inp.getbits();
        if bit_field & 0x8000 != 0 {
            self.block_type = BLOCK_PPM;
            let mut esc = self.ppm_esc_char;
            let result = self.ppm.decode_init(&mut self.base.inp, &mut esc)?;
            self.ppm_esc_char = esc;
            return Ok(result);
        }
        self.block_type = BLOCK_LZ;
        self.prev_low_dist = 0;
        self.low_dist_rep_count = 0;
        if bit_field & 0x4000 == 0 {
            self.unp_old_table = vec![0; HUFF_TABLE_SIZE30];
        }
        inp.addbits(2);
        let mut bit_length = [0u8; BC30];
        let mut i = 0;
        while i < BC30 {
            let length = (inp.getbits() >> 12) & 0xF;
            inp.addbits(4);
            if length == 15 {
                let mut zero_count = (inp.getbits() >> 12) & 0xF;
                inp.addbits(4);
                if zero_count == 0 {
                    bit_length[i] = 15;
                } else {
                    zero_count += 2;
                    while zero_count > 0 && i < BC30 {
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
        make_decode_tables(&bit_length, &mut self.tables.bd, BC30);
        let mut table = vec![0u8; HUFF_TABLE_SIZE30];
        let mut i = 0;
        while i < HUFF_TABLE_SIZE30 {
            let number = decode_number(inp, &self.tables.bd);
            if number < 16 {
                table[i] = (number as u8).wrapping_add(self.unp_old_table[i]) & 0xF;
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
                    return Ok(false);
                }
                while n > 0 && i < HUFF_TABLE_SIZE30 {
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
                while n > 0 && i < HUFF_TABLE_SIZE30 {
                    table[i] = 0;
                    i += 1;
                    n -= 1;
                }
            }
        }
        self.tables_read = true;
        make_decode_tables(&table, &mut self.tables.ld, NC30);
        let mut off = NC30;
        make_decode_tables(&table[off..], &mut self.tables.dd, DC30);
        off += DC30;
        make_decode_tables(&table[off..], &mut self.tables.ldd, LDC30);
        off += LDC30;
        make_decode_tables(&table[off..], &mut self.tables.rd, RC30);
        self.unp_old_table = table;
        Ok(true)
    }

    fn put(&mut self, byte: u8) {
        self.base.put(byte);
    }

    /// Decompresses the data and returns the file.
    pub fn decompress(&mut self) -> R<Vec<u8>> {
        let mask = self.base.win_mask;
        if !self.base.solid {
            self.tables_read = false;
            self.unp_old_table = vec![0; HUFF_TABLE_SIZE30];
            self.ppm_esc_char = 2;
            self.block_type = BLOCK_LZ;
            self.init_filters(false);
        }
        if (!self.base.solid || !self.tables_read) && !self.read_tables()? {
            return Ok(std::mem::take(&mut self.base.output));
        }
        let inp_len = self.base.inp.buf.len();
        loop {
            self.base.unp_ptr &= mask;
            if self.base.inp.in_addr >= inp_len {
                if self.base.ended_short(self.base.pending()) {
                    return Err(self.corrupt("RAR3.0 stream consumed past end of input."));
                }
                break;
            }
            if (self.base.wr_ptr.wrapping_sub(self.base.unp_ptr) & mask) < 260 && self.base.wr_ptr != self.base.unp_ptr {
                self.flush()?;
                if self.base.overran() {
                    return Ok(std::mem::take(&mut self.base.output));
                }
            }
            if self.block_type == BLOCK_PPM {
                let ch = self.ppm.decode_char(&mut self.base.inp)?;
                if ch < 0 {
                    self.ppm.cleanup()?;
                    self.block_type = BLOCK_LZ;
                    break;
                }
                if ch == self.ppm_esc_char {
                    let next_ch = self.ppm.decode_char(&mut self.base.inp)?;
                    if next_ch < 0 {
                        break;
                    }
                    if next_ch == 0 {
                        if !self.read_tables()? {
                            break;
                        }
                        continue;
                    }
                    if next_ch == 2 {
                        break;
                    }
                    if next_ch == 3 {
                        if !self.read_vm_code_ppm()? {
                            break;
                        }
                        continue;
                    }
                    if next_ch == 4 {
                        let mut distance: u64 = 0;
                        let mut length: u64 = 0;
                        let mut failed = false;
                        for ii in 0..4 {
                            let c = self.ppm.decode_char(&mut self.base.inp)?;
                            if c < 0 {
                                failed = true;
                                break;
                            }
                            if ii == 3 {
                                length = (c & 0xFF) as u64;
                            } else {
                                distance = (distance << 8) + (c & 0xFF) as u64;
                            }
                        }
                        if failed {
                            break;
                        }
                        self.copy_string(length + 32, distance + 2)?;
                        continue;
                    }
                    if next_ch == 5 {
                        let ll = self.ppm.decode_char(&mut self.base.inp)?;
                        if ll < 0 {
                            break;
                        }
                        self.copy_string(ll as u64 + 4, 1)?;
                        continue;
                    }
                }
                self.put((ch & 0xFF) as u8);
                continue;
            }

            let number = decode_number(&mut self.base.inp, &self.tables.ld);
            if number < 256 {
                self.put(number as u8);
                continue;
            }
            if number >= 271 {
                let num = number - 271;
                let inp = &mut self.base.inp;
                let mut length = L_DECODE[num] + 3;
                let bits = L_BITS[num];
                if bits > 0 {
                    length += (inp.getbits() >> (16 - bits)) as u64;
                    inp.addbits(bits);
                }
                let dist_number = decode_number(inp, &self.tables.dd);
                let mut distance = self.d_decode[dist_number] + 1;
                let d_bits = self.d_bits[dist_number];
                if d_bits > 0 {
                    if dist_number > 9 {
                        if d_bits > 4 {
                            distance += ((inp.getbits() >> (20 - d_bits)) as u64) << 4;
                            inp.addbits(d_bits - 4);
                        }
                        if self.low_dist_rep_count > 0 {
                            self.low_dist_rep_count -= 1;
                            distance += self.prev_low_dist;
                        } else {
                            let low_dist = decode_number(inp, &self.tables.ldd) as u64;
                            if low_dist == 16 {
                                self.low_dist_rep_count = LOW_DIST_REP_COUNT - 1;
                                distance += self.prev_low_dist;
                            } else {
                                distance += low_dist;
                                self.prev_low_dist = low_dist;
                            }
                        }
                    } else {
                        distance += (inp.getbits() >> (16 - d_bits)) as u64;
                        inp.addbits(d_bits);
                    }
                }
                if distance >= 0x2000 {
                    length += 1;
                    if distance >= 0x40000 {
                        length += 1;
                    }
                }
                self.base.insert_old_dist(distance);
                self.base.last_length = length;
                self.copy_string(length, distance)?;
                continue;
            }
            if number == 256 {
                if !self.read_end_of_block()? {
                    break;
                }
                continue;
            }
            if number == 257 {
                if !self.read_vm_code() {
                    break;
                }
                continue;
            }
            if number == 258 {
                if self.base.last_length != 0 {
                    let (length, distance) = (self.base.last_length, self.base.old_dist[0]);
                    self.copy_string(length, distance)?;
                }
                continue;
            }
            if number < 263 {
                let dist_num = number - 259;
                let old = &mut self.base.old_dist;
                let distance = old[dist_num];
                for idx in (1..=dist_num).rev() {
                    old[idx] = old[idx - 1];
                }
                old[0] = distance;
                let inp = &mut self.base.inp;
                let length_number = decode_number(inp, &self.tables.rd);
                let mut length = L_DECODE[length_number] + 2;
                let bits = L_BITS[length_number];
                if bits > 0 {
                    length += (inp.getbits() >> (16 - bits)) as u64;
                    inp.addbits(bits);
                }
                self.base.last_length = length;
                self.copy_string(length, distance)?;
                continue;
            }
            // number < 272
            let num = number - 263;
            let inp = &mut self.base.inp;
            let mut distance = SD_DECODE[num] + 1;
            let bits = SD_BITS[num];
            if bits > 0 {
                distance += (inp.getbits() >> (16 - bits)) as u64;
                inp.addbits(bits);
            }
            self.base.insert_old_dist(distance);
            self.base.last_length = 2;
            self.copy_string(2, distance)?;
        }
        self.flush()?;
        Ok(std::mem::take(&mut self.base.output))
    }
}
