//! RAR 2.0 decompression: a port of `refinery.lib.unrar.unpack20`.

use super::unpack::{decode_number, make_decode_tables, Base, DecodeTable, Unpacker, L_BITS, L_DECODE, R, SD_BITS, SD_DECODE};

const NC20: usize = 298;
const DC20: usize = 48;
const RC20: usize = 28;
const BC20: usize = 19;
const MC20: usize = 257;

const D_DECODE: [u64; 48] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192,
    12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360,
    720896, 786432, 851968, 917504, 983040,
];
const D_BITS: [u32; 48] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];

#[derive(Default, Clone)]
struct AudioVariables {
    k: [i64; 5],
    d1: i64,
    d2: i64,
    d3: i64,
    d4: i64,
    last_delta: i64,
    dif: [i64; 11],
    byte_count: u64,
    last_char: i64,
}

pub struct Unpack20 {
    base: Base,
    old_dist_ptr: usize,
    last_dist: u64,
    tables_read: bool,
    ld: DecodeTable,
    dd: DecodeTable,
    rd: DecodeTable,
    bd: DecodeTable,
    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    channel_delta: i64,
    aud_v: [AudioVariables; 4],
    old_table: Vec<u8>,
    md: [DecodeTable; 4],
}

impl Unpacker for Unpack20 {
    fn base(&mut self) -> &mut Base {
        &mut self.base
    }

    fn write_buf(&mut self) {
        self.base.write_buf();
    }
}

impl Unpack20 {
    pub fn new(data: Vec<u8>, unp_size: Option<u128>, solid: bool) -> R<Unpack20> {
        Ok(Unpack20 {
            base: Base::new(data, unp_size, 0x100000, solid)?,
            old_dist_ptr: 0,
            last_dist: 0,
            tables_read: false,
            ld: DecodeTable::default(),
            dd: DecodeTable::default(),
            rd: DecodeTable::default(),
            bd: DecodeTable::default(),
            audio_block: false,
            channels: 1,
            cur_channel: 0,
            channel_delta: 0,
            aud_v: Default::default(),
            old_table: vec![0; MC20 * 4],
            md: Default::default(),
        })
    }

    pub fn init_solid(&mut self, data: Vec<u8>, dest_size: Option<u128>) {
        self.base.init_solid(data, dest_size);
    }

    fn copy(&mut self, length: u64, distance: u64) -> R<()> {
        self.last_dist = distance;
        self.base.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.base.last_length = length;
        self.copy_string(length, distance)
    }

    fn decode_audio(&mut self, delta: i64) -> u8 {
        let channel_delta = self.channel_delta;
        let v = &mut self.aud_v[self.cur_channel];
        v.byte_count += 1;
        v.d4 = v.d3;
        v.d3 = v.d2;
        v.d2 = v.last_delta - v.d1;
        v.d1 = v.last_delta;

        let k = v.k;
        let pch = 8 * v.last_char + k[0] * v.d1 + k[1] * v.d2 + k[2] * v.d3 + k[3] * v.d4 + k[4] * channel_delta;
        let pch = (pch >> 3) & 0xFF;
        let ch = (pch - delta) & 0xFF;

        let d = if delta < 128 { delta } else { delta - 256 };
        let d_s = d << 3;

        v.dif[0] += d_s.abs();
        v.dif[1] += (d_s - v.d1).abs();
        v.dif[2] += (d_s + v.d1).abs();
        v.dif[3] += (d_s - v.d2).abs();
        v.dif[4] += (d_s + v.d2).abs();
        v.dif[5] += (d_s - v.d3).abs();
        v.dif[6] += (d_s + v.d3).abs();
        v.dif[7] += (d_s - v.d4).abs();
        v.dif[8] += (d_s + v.d4).abs();
        v.dif[9] += (d_s - channel_delta).abs();
        v.dif[10] += (d_s + channel_delta).abs();

        let diff = (ch - v.last_char) & 0xFF;
        v.last_delta = if diff < 128 { diff } else { diff - 256 };
        self.channel_delta = v.last_delta;
        v.last_char = ch;

        if v.byte_count & 0x1F == 0 {
            let mut min_dif = v.dif[0];
            let mut num_min_dif = 0;
            v.dif[0] = 0;
            for i in 1..11 {
                if v.dif[i] < min_dif {
                    min_dif = v.dif[i];
                    num_min_dif = i;
                }
                v.dif[i] = 0;
            }
            if num_min_dif >= 1 {
                let index = (num_min_dif - 1) / 2;
                if num_min_dif % 2 == 1 {
                    if v.k[index] >= -16 {
                        v.k[index] -= 1;
                    }
                } else if v.k[index] < 16 {
                    v.k[index] += 1;
                }
            }
        }
        (ch & 0xFF) as u8
    }

    fn read_tables(&mut self) -> bool {
        let inp = &mut self.base.inp;
        let bit_field = inp.getbits();
        self.audio_block = bit_field & 0x8000 != 0;
        if bit_field & 0x4000 == 0 {
            self.old_table = vec![0; MC20 * 4];
        }
        inp.addbits(2);

        let table_size;
        if self.audio_block {
            self.channels = ((bit_field >> 12) & 3) as usize + 1;
            if self.cur_channel >= self.channels {
                self.cur_channel = 0;
            }
            inp.addbits(2);
            table_size = MC20 * self.channels;
        } else {
            table_size = NC20 + DC20 + RC20;
        }

        let mut bit_length = [0u8; BC20];
        for length in bit_length.iter_mut() {
            *length = ((inp.getbits() >> 12) & 0xF) as u8;
            inp.addbits(4);
        }
        make_decode_tables(&bit_length, &mut self.bd, BC20);

        let mut table = vec![0u8; table_size];
        let mut i = 0;
        while i < table_size {
            let number = decode_number(inp, &self.bd);
            if number < 16 {
                table[i] = (number as u8).wrapping_add(self.old_table[i]) & 0xF;
                i += 1;
            } else if number == 16 {
                let mut n = ((inp.getbits() >> 14) & 3) + 3;
                inp.addbits(2);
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
                if number == 17 {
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

        self.tables_read = true;
        if self.audio_block {
            for ch in 0..self.channels {
                make_decode_tables(&table[ch * MC20..], &mut self.md[ch], MC20);
            }
        } else {
            make_decode_tables(&table, &mut self.ld, NC20);
            make_decode_tables(&table[NC20..], &mut self.dd, DC20);
            make_decode_tables(&table[NC20 + DC20..], &mut self.rd, RC20);
        }
        self.old_table[..table_size].copy_from_slice(&table);
        true
    }

    /// Decompresses the data and returns the file.
    pub fn decompress(&mut self) -> R<Vec<u8>> {
        if (!self.base.solid || !self.tables_read) && !self.read_tables() {
            return Ok(std::mem::take(&mut self.base.output));
        }
        let mut remaining = self.base.known_size("RAR 2.0")? as i128 - 1;
        while remaining >= 0 {
            let mask = self.base.win_mask;
            self.base.unp_ptr &= mask;

            if self.base.inp.overread() {
                return Err(self.corrupt("RAR2.0 stream consumed past end of input."));
            }
            if (self.base.wr_ptr.wrapping_sub(self.base.unp_ptr) & mask) < 270 && self.base.wr_ptr != self.base.unp_ptr {
                self.base.write_buf();
            }

            if self.audio_block {
                let audio_number = decode_number(&mut self.base.inp, &self.md[self.cur_channel]);
                if audio_number == 256 {
                    if !self.read_tables() {
                        if self.base.inp.overread() {
                            return Err(self.corrupt("RAR2.0 truncated table block."));
                        }
                        break;
                    }
                    continue;
                }
                let byte = self.decode_audio(audio_number as i64);
                self.base.put(byte);
                self.cur_channel = (self.cur_channel + 1) % self.channels;
                remaining -= 1;
                continue;
            }

            let number = decode_number(&mut self.base.inp, &self.ld);
            if number < 256 {
                self.base.put(number as u8);
                remaining -= 1;
                continue;
            }
            if number > 269 {
                let idx = number - 270;
                let mut length = L_DECODE[idx] + 3;
                let bits = L_BITS[idx];
                if bits > 0 {
                    length += (self.base.inp.getbits() >> (16 - bits)) as u64;
                    self.base.inp.addbits(bits);
                }
                let dist_number = decode_number(&mut self.base.inp, &self.dd);
                let mut distance = D_DECODE[dist_number] + 1;
                let bits = D_BITS[dist_number];
                if bits > 0 {
                    distance += (self.base.inp.getbits() >> (16 - bits)) as u64;
                    self.base.inp.addbits(bits);
                }
                if distance >= 0x2000 {
                    length += 1;
                    if distance >= 0x40000 {
                        length += 1;
                    }
                }
                self.copy(length, distance)?;
                remaining -= length as i128;
                continue;
            }
            if number == 269 {
                if !self.read_tables() {
                    if self.base.inp.overread() {
                        return Err(self.corrupt("RAR2.0 truncated table block."));
                    }
                    break;
                }
                continue;
            }
            if number == 256 {
                if self.base.last_length == 0 {
                    return Err(self.corrupt("RAR2.0 repeat with no preceding match."));
                }
                let (length, distance) = (self.base.last_length, self.last_dist);
                self.copy(length, distance)?;
                remaining -= length as i128;
                continue;
            }
            if number < 261 {
                let distance = self.base.old_dist[self.old_dist_ptr.wrapping_sub(number - 256) & 3];
                let length_number = decode_number(&mut self.base.inp, &self.rd);
                let mut length = L_DECODE[length_number] + 2;
                let bits = L_BITS[length_number];
                if bits > 0 {
                    length += (self.base.inp.getbits() >> (16 - bits)) as u64;
                    self.base.inp.addbits(bits);
                }
                if distance >= 0x101 {
                    length += 1;
                    if distance >= 0x2000 {
                        length += 1;
                        if distance >= 0x40000 {
                            length += 1;
                        }
                    }
                }
                self.copy(length, distance)?;
                remaining -= length as i128;
                continue;
            }
            // number < 270
            let idx = number - 261;
            let mut distance = SD_DECODE[idx] + 1;
            let bits = SD_BITS[idx];
            if bits > 0 {
                distance += (self.base.inp.getbits() >> (16 - bits)) as u64;
                self.base.inp.addbits(bits);
            }
            self.copy(2, distance)?;
            remaining -= 2;
        }
        self.base.write_buf();
        Ok(std::mem::take(&mut self.base.output))
    }
}
