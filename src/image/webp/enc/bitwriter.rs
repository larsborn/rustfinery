//! The boolean encoder of VP8 (`VP8BitWriter` in `utils/bit_writer_utils.c` of libwebp).

use super::tables::{kNewRange, kNorm};

#[derive(Clone, Default)]
pub(super) struct BitWriter {
    range: i32,
    value: i32,
    run: i32,
    nb_bits: i32,
    pub buf: Vec<u8>,
}

impl BitWriter {
    /// `VP8BitWriterInit`.
    pub fn new() -> BitWriter {
        BitWriter { range: 255 - 1, value: 0, run: 0, nb_bits: -8, buf: Vec::new() }
    }

    fn flush(&mut self) {
        let s = 8 + self.nb_bits;
        let bits = self.value >> s;
        self.value -= bits << s;
        self.nb_bits -= 8;
        if (bits & 0xff) != 0xff {
            if bits & 0x100 != 0 {
                if let Some(last) = self.buf.last_mut() {
                    *last = last.wrapping_add(1);
                }
            }
            if self.run > 0 {
                let value = if bits & 0x100 != 0 { 0x00 } else { 0xff };
                while self.run > 0 {
                    self.buf.push(value);
                    self.run -= 1;
                }
            }
            self.buf.push((bits & 0xff) as u8);
        } else {
            self.run += 1;
        }
    }

    /// `VP8PutBit`.
    pub fn put_bit(&mut self, bit: bool, prob: i32) -> bool {
        let split = (self.range * prob) >> 8;
        if bit {
            self.value += split + 1;
            self.range -= split + 1;
        } else {
            self.range = split;
        }
        if self.range < 127 {
            let shift = kNorm[self.range as usize] as i32;
            self.range = kNewRange[self.range as usize] as i32;
            self.value <<= shift;
            self.nb_bits += shift;
            if self.nb_bits > 0 {
                self.flush();
            }
        }
        bit
    }

    /// `VP8PutBitUniform`.
    pub fn put_bit_uniform(&mut self, bit: bool) -> bool {
        let split = self.range >> 1;
        if bit {
            self.value += split + 1;
            self.range -= split + 1;
        } else {
            self.range = split;
        }
        if self.range < 127 {
            self.range = kNewRange[self.range as usize] as i32;
            self.value <<= 1;
            self.nb_bits += 1;
            if self.nb_bits > 0 {
                self.flush();
            }
        }
        bit
    }

    /// `VP8PutBits`.
    pub fn put_bits(&mut self, value: u32, nb_bits: i32) {
        let mut mask = 1u32 << (nb_bits - 1);
        while mask != 0 {
            self.put_bit_uniform(value & mask != 0);
            mask >>= 1;
        }
    }

    /// `VP8PutSignedBits`.
    pub fn put_signed_bits(&mut self, value: i32, nb_bits: i32) {
        if !self.put_bit_uniform(value != 0) {
            return;
        }
        if value < 0 {
            self.put_bits((((-value) << 1) | 1) as u32, nb_bits + 1);
        } else {
            self.put_bits((value << 1) as u32, nb_bits + 1);
        }
    }

    /// `VP8BitWriterFinish`.
    pub fn finish(&mut self) {
        let n = 9 - self.nb_bits;
        self.put_bits(0, n);
        self.nb_bits = 0;
        self.flush();
    }
}
