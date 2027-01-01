//! RAR 1.5 decompression: a port of `refinery.lib.unrar.unpack15`.

use super::reader::BitInput;
use super::unpack::{index_error, Base, Unpacker, R};

const DEC_L1: [u32; 11] = [0x8000, 0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200, 0xF200, 0xFFFF];
const POS_L1: [u32; 13] = [0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32];
const START_L1: u32 = 2;

const DEC_L2: [u32; 10] = [0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200, 0xF240, 0xFFFF];
const POS_L2: [u32; 13] = [0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36];
const START_L2: u32 = 3;

const DEC_HF0: [u32; 9] = [0x8000, 0xC000, 0xE000, 0xF200, 0xF200, 0xF200, 0xF200, 0xF200, 0xFFFF];
const POS_HF0: [u32; 13] = [0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33];
const START_HF0: u32 = 4;

const DEC_HF1: [u32; 8] = [0x2000, 0xC000, 0xE000, 0xF000, 0xF200, 0xF200, 0xF7E0, 0xFFFF];
const POS_HF1: [u32; 13] = [0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127];
const START_HF1: u32 = 5;

const DEC_HF2: [u32; 8] = [0x1000, 0x2400, 0x8000, 0xC000, 0xFA00, 0xFFFF, 0xFFFF, 0xFFFF];
const POS_HF2: [u32; 13] = [0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0];
const START_HF2: u32 = 5;

const DEC_HF3: [u32; 7] = [0x800, 0x2400, 0xEE00, 0xFE80, 0xFFFF, 0xFFFF, 0xFFFF];
const POS_HF3: [u32; 13] = [0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0];
const START_HF3: u32 = 6;

const DEC_HF4: [u32; 6] = [0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF];
const POS_HF4: [u32; 13] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0];
const START_HF4: u32 = 8;

const SHORT_LEN1: [u32; 16] = [1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0];
const SHORT_XOR1: [u32; 15] = [0, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE, 0xFF, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0];
const SHORT_LEN2: [u32; 16] = [2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0];
const SHORT_XOR2: [u32; 15] = [0, 0x40, 0x60, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8, 0xFC, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0];

/// Decodes a number with one of the fixed tables.
fn decode_num(inp: &mut BitInput, num: u32, start_pos: u32, dec_tab: &[u32], pos_tab: &[u32; 13]) -> R<u32> {
    let num = num & 0xFFF0;
    let mut start_pos = start_pos;
    let mut i = 0;
    while *dec_tab.get(i).ok_or_else(index_error)? <= num {
        start_pos += 1;
        i += 1;
    }
    inp.addbits(start_pos);
    let prev = if i > 0 { dec_tab[i - 1] } else { 0 };
    Ok(((num - prev) >> (16 - start_pos)) + *pos_tab.get(start_pos as usize).ok_or_else(index_error)?)
}

/// Corrects a table of characters after an overflow.
fn corr_huff(char_set: &mut [u32; 256], num_to_place: &mut [u32; 256]) {
    let mut idx = 0;
    for i in (0..8).rev() {
        for _ in 0..32 {
            char_set[idx] = (char_set[idx] & !0xFF) | i;
            idx += 1;
        }
    }
    *num_to_place = [0; 256];
    for i in (0..7).rev() {
        num_to_place[i] = (7 - i as u32) * 32;
    }
}

pub struct Unpack15 {
    base: Base,
    remaining: i128,
    old_dist_ptr: usize,
    last_dist: u64,
    ch_set: [u32; 256],
    ch_set_a: [u32; 256],
    ch_set_b: [u32; 256],
    ch_set_c: [u32; 256],
    n_to_pl: [u32; 256],
    n_to_pl_b: [u32; 256],
    n_to_pl_c: [u32; 256],
    avr_plc: u32,
    avr_plc_b: u32,
    avr_ln1: u32,
    avr_ln2: u32,
    avr_ln3: u32,
    nhfb: u32,
    nlzb: u32,
    max_dist3: u32,
    num_huf: u32,
    st_mode: bool,
    lcount: u32,
    flags_cnt: i32,
    flag_buf: u32,
    buf60: u32,
}

impl Unpacker for Unpack15 {
    fn base(&mut self) -> &mut Base {
        &mut self.base
    }

    fn write_buf(&mut self) {
        self.base.write_buf();
    }
}

fn at(table: &[u32; 256], index: u32) -> R<u32> {
    table.get(index as usize).copied().ok_or_else(index_error)
}

impl Unpack15 {
    pub fn new(data: Vec<u8>, unp_size: Option<u128>, solid: bool) -> R<Unpack15> {
        Ok(Unpack15 {
            base: Base::new(data, unp_size, 0x10000, solid)?,
            remaining: 0,
            old_dist_ptr: 0,
            last_dist: 0,
            ch_set: [0; 256],
            ch_set_a: [0; 256],
            ch_set_b: [0; 256],
            ch_set_c: [0; 256],
            n_to_pl: [0; 256],
            n_to_pl_b: [0; 256],
            n_to_pl_c: [0; 256],
            avr_plc: 0,
            avr_plc_b: 0,
            avr_ln1: 0,
            avr_ln2: 0,
            avr_ln3: 0,
            nhfb: 0,
            nlzb: 0,
            max_dist3: 0,
            num_huf: 0,
            st_mode: false,
            lcount: 0,
            flags_cnt: 0,
            flag_buf: 0,
            buf60: 0,
        })
    }

    pub fn init_solid(&mut self, data: Vec<u8>, dest_size: Option<u128>) {
        self.base.init_solid(data, dest_size);
    }

    fn init_data(&mut self) {
        self.avr_plc_b = 0;
        self.avr_ln1 = 0;
        self.avr_ln2 = 0;
        self.avr_ln3 = 0;
        self.num_huf = 0;
        self.buf60 = 0;
        self.avr_plc = 0x3500;
        self.max_dist3 = 0x2001;
        self.nhfb = 0x80;
        self.nlzb = 0x80;
        self.flags_cnt = 0;
        self.flag_buf = 0;
        self.st_mode = false;
        self.lcount = 0;
    }

    fn init_huff(&mut self) {
        for i in 0..256u32 {
            self.ch_set[i as usize] = i << 8;
            self.ch_set_b[i as usize] = i << 8;
            self.ch_set_a[i as usize] = i;
            self.ch_set_c[i as usize] = (i.wrapping_neg() & 0xFF) << 8;
        }
        self.n_to_pl = [0; 256];
        self.n_to_pl_b = [0; 256];
        self.n_to_pl_c = [0; 256];
        corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
    }

    /// The copy of this engine, which takes the distance first.
    fn copy(&mut self, distance: u64, length: u64) -> R<()> {
        self.copy_string(length, distance)?;
        Ok(())
    }

    fn get_flags_buf(&mut self) -> R<()> {
        let bits = self.base.inp.getbits();
        let flags_place = decode_num(&mut self.base.inp, bits, START_HF2, &DEC_HF2, &POS_HF2)?;
        if flags_place >= 256 {
            return Ok(());
        }
        let flags_place = flags_place & 0xFF;
        let mut flags;
        let mut new_flags_place;
        loop {
            flags = self.ch_set_c[flags_place as usize];
            self.flag_buf = (flags >> 8) & 0xFF;
            let slot = (flags & 0xFF) as usize;
            new_flags_place = self.n_to_pl_c[slot];
            self.n_to_pl_c[slot] += 1;
            flags += 1;
            if flags & 0xFF != 0 {
                break;
            }
            corr_huff(&mut self.ch_set_c, &mut self.n_to_pl_c);
        }
        self.ch_set_c[flags_place as usize] = at(&self.ch_set_c, new_flags_place)?;
        self.ch_set_c[new_flags_place as usize] = flags;
        Ok(())
    }

    fn short_len1(&self, pos: usize) -> u32 {
        if pos == 1 {
            self.buf60 + 3
        } else {
            SHORT_LEN1[pos]
        }
    }

    fn short_len2(&self, pos: usize) -> u32 {
        if pos == 3 {
            self.buf60 + 3
        } else {
            SHORT_LEN2[pos]
        }
    }

    fn short_lz(&mut self) -> R<()> {
        self.num_huf = 0;
        let mut bit_field = self.base.inp.getbits();
        if self.lcount == 2 {
            self.base.inp.addbits(1);
            if bit_field >= 0x8000 {
                self.copy(self.last_dist, self.base.last_length)?;
                self.remaining -= self.base.last_length as i128;
                return Ok(());
            }
            bit_field <<= 1;
            self.lcount = 0;
        }
        bit_field >>= 8;
        bit_field &= 0xFF;

        let mask_of = |slen: u32| if slen < 8 { !(0xFFu32 >> slen) & 0xFF } else { 0xFF };
        let mut length: usize = 0;
        if self.avr_ln1 < 37 {
            loop {
                let slen = self.short_len1(length);
                if (bit_field ^ SHORT_XOR1[length]) & mask_of(slen) == 0 {
                    break;
                }
                length += 1;
                if length >= 15 {
                    break;
                }
            }
            let bits = self.short_len1(length);
            self.base.inp.addbits(bits);
        } else {
            loop {
                let slen = self.short_len2(length);
                if (bit_field ^ SHORT_XOR2[length]) & mask_of(slen) == 0 {
                    break;
                }
                length += 1;
                if length >= 15 {
                    break;
                }
            }
            let bits = self.short_len2(length);
            self.base.inp.addbits(bits);
        }
        let mut length = length as u64;

        if length >= 9 {
            if length == 9 {
                self.lcount += 1;
                self.copy(self.last_dist, self.base.last_length)?;
                self.remaining -= self.base.last_length as i128;
                return Ok(());
            }
            if length == 14 {
                self.lcount = 0;
                let bits = self.base.inp.getbits();
                length = decode_num(&mut self.base.inp, bits, START_L2, &DEC_L2, &POS_L2)? as u64 + 5;
                let distance = ((self.base.inp.getbits() >> 1) | 0x8000) as u64;
                self.base.inp.addbits(15);
                self.base.last_length = length;
                self.last_dist = distance;
                self.copy(distance, length)?;
                self.remaining -= length as i128;
                return Ok(());
            }
            self.lcount = 0;
            let save_length = length;
            let distance = self.base.old_dist[self.old_dist_ptr.wrapping_sub((length - 9) as usize) & 3];
            let bits = self.base.inp.getbits();
            length = decode_num(&mut self.base.inp, bits, START_L1, &DEC_L1, &POS_L1)? as u64 + 2;
            if length == 0x101 && save_length == 10 {
                self.buf60 ^= 1;
                return Ok(());
            }
            if distance > 256 {
                length += 1;
            }
            if distance >= self.max_dist3 as u64 {
                length += 1;
            }
            self.base.old_dist[self.old_dist_ptr] = distance;
            self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
            self.base.last_length = length;
            self.last_dist = distance;
            self.copy(distance, length)?;
            self.remaining -= length as i128;
            return Ok(());
        }

        self.lcount = 0;
        self.avr_ln1 += length as u32;
        self.avr_ln1 -= self.avr_ln1 >> 4;

        let bits = self.base.inp.getbits();
        let distance_place = (decode_num(&mut self.base.inp, bits, START_HF2, &DEC_HF2, &POS_HF2)? & 0xFF) as usize;
        let mut distance = self.ch_set_a[distance_place] as u64;
        if distance_place > 0 {
            let last_distance = self.ch_set_a[distance_place - 1];
            self.ch_set_a[distance_place] = last_distance;
            self.ch_set_a[distance_place - 1] = distance as u32;
        }
        length += 2;
        distance += 1;
        self.base.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.base.last_length = length;
        self.last_dist = distance;
        self.copy(distance, length)?;
        self.remaining -= length as i128;
        Ok(())
    }

    fn long_lz(&mut self) -> R<()> {
        self.num_huf = 0;
        self.nlzb += 16;
        if self.nlzb > 0xFF {
            self.nlzb = 0x90;
            self.nhfb >>= 1;
        }
        let old_avr2 = self.avr_ln2;

        let bit_field = self.base.inp.getbits();
        let mut length: u64;
        if self.avr_ln2 >= 122 {
            length = decode_num(&mut self.base.inp, bit_field, START_L2, &DEC_L2, &POS_L2)? as u64;
        } else if self.avr_ln2 >= 64 {
            length = decode_num(&mut self.base.inp, bit_field, START_L1, &DEC_L1, &POS_L1)? as u64;
        } else if bit_field < 0x100 {
            length = bit_field as u64;
            self.base.inp.addbits(16);
        } else {
            length = 0;
            while (bit_field << length) & 0x8000 == 0 {
                length += 1;
            }
            self.base.inp.addbits(length as u32 + 1);
        }
        self.avr_ln2 += length as u32;
        self.avr_ln2 -= self.avr_ln2 >> 5;

        let bit_field = self.base.inp.getbits();
        let distance_place = if self.avr_plc_b > 0x28FF {
            decode_num(&mut self.base.inp, bit_field, START_HF2, &DEC_HF2, &POS_HF2)?
        } else if self.avr_plc_b > 0x6FF {
            decode_num(&mut self.base.inp, bit_field, START_HF1, &DEC_HF1, &POS_HF1)?
        } else {
            decode_num(&mut self.base.inp, bit_field, START_HF0, &DEC_HF0, &POS_HF0)?
        };
        self.avr_plc_b += distance_place;
        self.avr_plc_b -= self.avr_plc_b >> 8;

        let place = (distance_place & 0xFF) as usize;
        let mut distance;
        let mut new_distance_place;
        loop {
            distance = self.ch_set_b[place];
            let slot = (distance & 0xFF) as usize;
            new_distance_place = self.n_to_pl_b[slot];
            self.n_to_pl_b[slot] += 1;
            distance += 1;
            if distance & 0xFF != 0 {
                break;
            }
            corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
        }
        self.ch_set_b[place] = at(&self.ch_set_b, new_distance_place)?;
        self.ch_set_b[new_distance_place as usize] = distance;

        let distance = (((distance & 0xFF00) | ((self.base.inp.getbits() >> 8) & 0xFF)) >> 1) as u64;
        self.base.inp.addbits(7);

        let old_avr3 = self.avr_ln3;
        if length != 1 && length != 4 {
            if length == 0 && distance <= self.max_dist3 as u64 {
                self.avr_ln3 += 1;
                self.avr_ln3 -= self.avr_ln3 >> 8;
            } else if self.avr_ln3 > 0 {
                self.avr_ln3 -= 1;
            }
        }
        length += 3;
        if distance >= self.max_dist3 as u64 {
            length += 1;
        }
        if distance <= 256 {
            length += 8;
        }
        if old_avr3 > 0xB0 || (self.avr_plc >= 0x2A00 && old_avr2 < 0x40) {
            self.max_dist3 = 0x7F00;
        } else {
            self.max_dist3 = 0x2001;
        }
        self.base.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.base.last_length = length;
        self.last_dist = distance;
        self.copy(distance, length)?;
        self.remaining -= length as i128;
        Ok(())
    }

    fn huff_decode(&mut self) -> R<()> {
        let mut bit_field = self.base.inp.getbits();
        let inp = &mut self.base.inp;
        let byte_place = if self.avr_plc > 0x75FF {
            decode_num(inp, bit_field, START_HF4, &DEC_HF4, &POS_HF4)?
        } else if self.avr_plc > 0x5DFF {
            decode_num(inp, bit_field, START_HF3, &DEC_HF3, &POS_HF3)?
        } else if self.avr_plc > 0x35FF {
            decode_num(inp, bit_field, START_HF2, &DEC_HF2, &POS_HF2)?
        } else if self.avr_plc > 0x0DFF {
            decode_num(inp, bit_field, START_HF1, &DEC_HF1, &POS_HF1)?
        } else {
            decode_num(inp, bit_field, START_HF0, &DEC_HF0, &POS_HF0)?
        };
        let mut byte_place = (byte_place & 0xFF) as i32;

        if self.st_mode {
            if byte_place == 0 && bit_field > 0xFFF {
                byte_place = 0x100;
            }
            byte_place -= 1;
            if byte_place == -1 {
                bit_field = self.base.inp.getbits();
                self.base.inp.addbits(1);
                if bit_field & 0x8000 != 0 {
                    self.num_huf = 0;
                    self.st_mode = false;
                    return Ok(());
                }
                let length: u64 = if bit_field & 0x4000 != 0 { 4 } else { 3 };
                self.base.inp.addbits(1);
                let bits = self.base.inp.getbits();
                let mut distance = decode_num(&mut self.base.inp, bits, START_HF2, &DEC_HF2, &POS_HF2)? as u64;
                distance = (distance << 5) | (self.base.inp.getbits() >> 11) as u64;
                self.base.inp.addbits(5);
                if distance == 0 {
                    return Err(self.corrupt("RAR1.5 zero-distance back-reference."));
                }
                self.copy(distance, length)?;
                self.remaining -= length as i128;
                return Ok(());
            }
        } else {
            if self.num_huf >= 16 && self.flags_cnt == 0 {
                self.st_mode = true;
            }
            self.num_huf += 1;
        }
        let byte_place = byte_place as usize;

        self.avr_plc += byte_place as u32;
        self.avr_plc -= self.avr_plc >> 8;
        self.nhfb += 16;
        if self.nhfb > 0xFF {
            self.nhfb = 0x90;
            self.nlzb >>= 1;
        }

        self.base.put(((self.ch_set[byte_place] >> 8) & 0xFF) as u8);
        self.remaining -= 1;

        let mut cur_byte;
        let mut new_byte_place;
        loop {
            cur_byte = self.ch_set[byte_place];
            let slot = (cur_byte & 0xFF) as usize;
            new_byte_place = self.n_to_pl[slot];
            self.n_to_pl[slot] += 1;
            cur_byte += 1;
            if cur_byte & 0xFF > 0xA1 {
                corr_huff(&mut self.ch_set, &mut self.n_to_pl);
            } else {
                break;
            }
        }
        self.ch_set[byte_place] = at(&self.ch_set, new_byte_place)?;
        self.ch_set[new_byte_place as usize] = cur_byte;
        Ok(())
    }

    /// Decompresses the data and returns the file.
    pub fn decompress(&mut self) -> R<Vec<u8>> {
        if !self.base.solid {
            self.init_data();
            self.init_huff();
            self.base.unp_ptr = 0;
        } else {
            self.base.unp_ptr = self.base.wr_ptr;
        }
        self.flags_cnt = 0;
        self.flag_buf = 0;
        self.st_mode = false;
        self.lcount = 0;

        self.remaining = self.base.known_size("RAR 1.5")? as i128 - 1;
        if self.remaining >= 0 {
            self.get_flags_buf()?;
            self.flags_cnt = 8;
        }

        while self.remaining >= 0 {
            self.base.unp_ptr &= self.base.win_mask;
            if self.base.inp.overread() {
                return Err(self.corrupt("RAR1.5 stream consumed past end of input."));
            }
            let base = &mut self.base;
            if (base.wr_ptr.wrapping_sub(base.unp_ptr) & base.win_mask) < 270 && base.wr_ptr != base.unp_ptr {
                base.write_buf();
            }
            if self.st_mode {
                self.huff_decode()?;
                continue;
            }
            self.flags_cnt -= 1;
            if self.flags_cnt < 0 {
                self.get_flags_buf()?;
                self.flags_cnt = 7;
            }
            if self.flag_buf & 0x80 != 0 {
                self.flag_buf = (self.flag_buf << 1) & 0xFF;
                if self.nlzb > self.nhfb {
                    self.long_lz()?;
                } else {
                    self.huff_decode()?;
                }
            } else {
                self.flag_buf = (self.flag_buf << 1) & 0xFF;
                self.flags_cnt -= 1;
                if self.flags_cnt < 0 {
                    self.get_flags_buf()?;
                    self.flags_cnt = 7;
                }
                if self.flag_buf & 0x80 != 0 {
                    self.flag_buf = (self.flag_buf << 1) & 0xFF;
                    if self.nlzb > self.nhfb {
                        self.huff_decode()?;
                    } else {
                        self.long_lz()?;
                    }
                } else {
                    self.flag_buf = (self.flag_buf << 1) & 0xFF;
                    self.short_lz()?;
                }
            }
        }
        self.base.write_buf();
        Ok(std::mem::take(&mut self.base.output))
    }
}
