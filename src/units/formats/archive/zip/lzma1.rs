//! A decoder for raw LZMA1 streams that behaves like the one of liblzma, which the reference
//! uses through `lzma.LZMADecompressor(FORMAT_RAW)`: the stream has no known size, and when the
//! input ends, the output of all symbols that were decoded completely is the result.
//!
//! The decoder of the unit `lzma` (`src/units/compression/lzma.rs`) does the same but is not
//! public; this is the part of it that a ZIP archive needs.

const IS_MATCH: usize = 0;
const IS_REP: usize = IS_MATCH + (12 << 4);
const IS_REP_G0: usize = IS_REP + 12;
const IS_REP_G1: usize = IS_REP_G0 + 12;
const IS_REP_G2: usize = IS_REP_G1 + 12;
const IS_REP0_LONG: usize = IS_REP_G2 + 12;
const POS_SLOT: usize = IS_REP0_LONG + (12 << 4);
const SPEC_POS: usize = POS_SLOT + (4 << 6);
const ALIGN: usize = SPEC_POS + 128;
const LEN_CODER: usize = ALIGN + 16;
const LEN_SIZE: usize = 2 + (16 << 3) + (16 << 3) + 256;
const REP_LEN_CODER: usize = LEN_CODER + LEN_SIZE;
const LITERAL: usize = REP_LEN_CODER + LEN_SIZE;

enum Stop {
    /// The input ended.
    Need,
    /// The input is not valid.
    Bad,
}

type Step<T> = Result<T, Stop>;

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    out: Vec<u8>,
    lc: u32,
    lp: u32,
    pb: u32,
    dict_size: usize,
    probs: Vec<u16>,
    state: usize,
    reps: [u32; 4],
    range: u32,
    code: u32,
}

impl Decoder<'_> {
    fn pull(&mut self) -> Step<u8> {
        let byte = *self.data.get(self.pos).ok_or(Stop::Need)?;
        self.pos += 1;
        Ok(byte)
    }

    #[inline]
    fn normalize(&mut self) -> Step<()> {
        if self.range < (1 << 24) {
            let byte = self.pull()?;
            self.range <<= 8;
            self.code = self.code << 8 | byte as u32;
        }
        Ok(())
    }

    #[inline]
    fn bit(&mut self, index: usize) -> Step<u32> {
        self.normalize()?;
        let prob = self.probs[index] as u32;
        let bound = (self.range >> 11) * prob;
        if self.code < bound {
            self.range = bound;
            self.probs[index] = (prob + ((2048 - prob) >> 5)) as u16;
            Ok(0)
        } else {
            self.range -= bound;
            self.code -= bound;
            self.probs[index] = (prob - (prob >> 5)) as u16;
            Ok(1)
        }
    }

    fn tree(&mut self, base: usize, bits: u32) -> Step<u32> {
        let mut m = 1usize;
        for _ in 0..bits {
            m = m << 1 | self.bit(base + m)? as usize;
        }
        Ok(m as u32 - (1 << bits))
    }

    fn reverse_tree(&mut self, base: usize, bits: u32) -> Step<u32> {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for k in 0..bits {
            let bit = self.bit(base + m)?;
            m = m << 1 | bit as usize;
            symbol |= bit << k;
        }
        Ok(symbol)
    }

    fn length(&mut self, base: usize, pos_state: usize) -> Step<usize> {
        if self.bit(base)? == 0 {
            return Ok(2 + self.tree(base + 2 + (pos_state << 3), 3)? as usize);
        }
        if self.bit(base + 1)? == 0 {
            return Ok(10 + self.tree(base + 2 + (16 << 3) + (pos_state << 3), 3)? as usize);
        }
        Ok(18 + self.tree(base + 2 + (32 << 3), 8)? as usize)
    }

    fn distance_valid(&self, distance: u32) -> bool {
        self.out.len().min(self.dict_size) > distance as usize
    }

    fn run(&mut self) -> Step<()> {
        for k in 0..5 {
            let byte = self.pull()?;
            // The first byte of the range coder is always zero, and liblzma insists on it.
            if k == 0 && byte != 0 {
                return Err(Stop::Bad);
            }
            self.code = self.code << 8 | byte as u32;
        }
        let pos_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        loop {
            // The output of a symbol only counts once the symbol is complete.
            let position = self.out.len();
            let pos_state = position & pos_mask;
            if self.bit(IS_MATCH + (self.state << 4) + pos_state)? == 0 {
                let previous = if position == 0 { 0 } else { self.out[position - 1] as usize };
                let base = LITERAL + 0x300 * (((position & lp_mask) << self.lc) + (previous >> (8 - self.lc)));
                let mut symbol = 1usize;
                if self.state < 7 {
                    while symbol < 0x100 {
                        symbol = symbol << 1 | self.bit(base + symbol)? as usize;
                    }
                } else {
                    let mut matched = self.out[position - self.reps[0] as usize - 1] as usize;
                    let mut offset = 0x100usize;
                    while symbol < 0x100 {
                        matched <<= 1;
                        let match_bit = matched & offset;
                        let bit = self.bit(base + offset + match_bit + symbol)? as usize;
                        symbol = symbol << 1 | bit;
                        offset &= if bit != 0 { match_bit } else { !match_bit };
                    }
                }
                self.out.push(symbol as u8);
                self.state = match self.state {
                    0..=3 => 0,
                    4..=9 => self.state - 3,
                    _ => self.state - 6,
                };
                continue;
            }
            let length;
            if self.bit(IS_REP + self.state)? == 0 {
                self.reps = [self.reps[0], self.reps[0], self.reps[1], self.reps[2]];
                length = self.length(LEN_CODER, pos_state)?;
                self.state = if self.state < 7 { 7 } else { 10 };
                let slot = self.tree(POS_SLOT + ((length - 2).min(3) << 6), 6)?;
                if slot < 4 {
                    self.reps[0] = slot;
                } else {
                    let direct = (slot >> 1) - 1;
                    let mut distance = (2 | (slot & 1)) << direct;
                    if slot < 14 {
                        distance += self.reverse_tree(SPEC_POS + distance as usize - slot as usize, direct)?;
                    } else {
                        let mut value = 0u32;
                        for _ in 0..direct - 4 {
                            self.normalize()?;
                            self.range >>= 1;
                            self.code = self.code.wrapping_sub(self.range);
                            let t = 0u32.wrapping_sub(self.code >> 31);
                            self.code = self.code.wrapping_add(self.range & t);
                            value = (value << 1).wrapping_add(t.wrapping_add(1));
                        }
                        distance = distance.wrapping_add(value << 4);
                        distance = distance.wrapping_add(self.reverse_tree(ALIGN, 4)?);
                    }
                    self.reps[0] = distance;
                }
                if self.reps[0] == 0xFFFF_FFFF {
                    // The end marker.
                    self.normalize()?;
                    return if self.code == 0 { Ok(()) } else { Err(Stop::Bad) };
                }
                if !self.distance_valid(self.reps[0]) {
                    return Err(Stop::Bad);
                }
            } else {
                if !self.distance_valid(0) {
                    return Err(Stop::Bad);
                }
                if self.bit(IS_REP_G0 + self.state)? == 0 {
                    if self.bit(IS_REP0_LONG + (self.state << 4) + pos_state)? == 0 {
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let byte = self.out[position - self.reps[0] as usize - 1];
                        self.out.push(byte);
                        continue;
                    }
                } else {
                    let distance;
                    if self.bit(IS_REP_G1 + self.state)? == 0 {
                        distance = self.reps[1];
                    } else {
                        if self.bit(IS_REP_G2 + self.state)? == 0 {
                            distance = self.reps[2];
                        } else {
                            distance = self.reps[3];
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = distance;
                }
                self.state = if self.state < 7 { 8 } else { 11 };
                length = self.length(REP_LEN_CODER, pos_state)?;
            }
            let from = position - self.reps[0] as usize - 1;
            for k in 0..length {
                let byte = self.out[from + k];
                self.out.push(byte);
            }
        }
    }
}

/// Decodes a raw LZMA1 stream. `None` if the stream is invalid.
pub fn decode(lc: u32, lp: u32, pb: u32, dict_size: u64, data: &[u8]) -> Option<Vec<u8>> {
    let mut decoder = Decoder {
        data,
        pos: 0,
        out: Vec::new(),
        lc,
        lp,
        pb,
        dict_size: ((dict_size.max(4096) + 15) & !15) as usize,
        probs: vec![1024; LITERAL + (0x300 << (lc + lp))],
        state: 0,
        reps: [0; 4],
        range: 0xFFFF_FFFF,
        code: 0,
    };
    match decoder.run() {
        Ok(()) | Err(Stop::Need) => Some(decoder.out),
        Err(Stop::Bad) => None,
    }
}
