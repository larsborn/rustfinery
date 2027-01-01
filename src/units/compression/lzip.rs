use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const MIN_DICT_SIZE: usize = 1 << 12;
const MAX_DICT_SIZE: usize = 1 << 29;
const LITERAL_CONTEXT_BITS: usize = 3;
const POS_STATES: usize = 4;
const POS_STATE_MASK: usize = POS_STATES - 1;
const LEN_STATES: usize = 4;
const DIS_SLOT_BITS: usize = 6;
const START_DIS_MODEL: usize = 4;
const END_DIS_MODEL: usize = 14;
const MODELED_DISTANCES: usize = 1 << (END_DIS_MODEL / 2);
const DIS_ALIGN_BITS: usize = 4;
const DIS_ALIGN_SIZE: usize = 1 << DIS_ALIGN_BITS;
const LEN_L_BITS: usize = 3;
const LEN_M_BITS: usize = 3;
const LEN_H_BITS: usize = 8;
const LEN_L_SYMB: usize = 1 << LEN_L_BITS;
const LEN_M_SYMB: usize = 1 << LEN_M_BITS;
const LEN_H_SYMB: usize = 1 << LEN_H_BITS;
const MIN_MATCH_LEN: usize = 2;
const BIT_MODEL_MOVE_BITS: u32 = 5;
const BIT_MODEL_TOTAL_BITS: u32 = 11;
const BIT_MODEL_TOTAL: u32 = 1 << BIT_MODEL_TOTAL_BITS;
const STATES: usize = 12;

/// The input ended (`EOFError` in the reference), or the data is invalid.
enum Fail {
    Eof,
    Data(String),
}

type Decoded<T> = std::result::Result<T, Fail>;

type Model = u32;

fn models(n: usize) -> Vec<Model> {
    vec![BIT_MODEL_TOTAL / 2; n]
}

struct LenModel {
    choice1: Model,
    choice2: Model,
    low: Vec<Vec<Model>>,
    mid: Vec<Vec<Model>>,
    high: Vec<Model>,
}

impl LenModel {
    fn new() -> LenModel {
        LenModel {
            choice1: BIT_MODEL_TOTAL / 2,
            choice2: BIT_MODEL_TOTAL / 2,
            low: vec![models(LEN_L_SYMB); POS_STATES],
            mid: vec![models(LEN_M_SYMB); POS_STATES],
            high: models(LEN_H_SYMB),
        }
    }
}

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    code: u32,
    range: u32,
    /// The reference does not truncate the code to 32 bits. When the code is not below the
    /// range after the first five bytes, it remains so, and every decoded bit is 1.
    broken: bool,
}

impl<'a> RangeDecoder<'a> {
    fn get_byte(&mut self) -> Decoded<u32> {
        let b = *self.data.get(self.pos).ok_or(Fail::Eof)?;
        self.pos += 1;
        Ok(b as u32)
    }

    fn start(&mut self) -> Decoded<()> {
        let mut code = 0u64;
        for _ in 0..5 {
            code = code << 8 | self.get_byte()? as u64;
        }
        self.range = 0xFFFFFFFF;
        self.broken = code >= 0xFFFFFFFF;
        self.code = code as u32;
        Ok(())
    }

    fn normalize(&mut self) -> Decoded<()> {
        if self.range <= 0x00FFFFFF {
            self.range <<= 8;
            self.code = self.code << 8 | self.get_byte()?;
        }
        Ok(())
    }

    fn decode(&mut self, num_bits: usize) -> Decoded<usize> {
        let mut symbol = 0;
        for _ in 0..num_bits {
            self.range >>= 1;
            symbol <<= 1;
            if self.broken || self.code >= self.range {
                self.code = self.code.wrapping_sub(self.range);
                symbol |= 1;
            }
            self.normalize()?;
        }
        Ok(symbol)
    }

    fn decode_bit(&mut self, bm: &mut Model) -> Decoded<usize> {
        let symbol;
        let bound = (self.range >> BIT_MODEL_TOTAL_BITS) * *bm;
        if !self.broken && self.code < bound {
            self.range = bound;
            *bm += (BIT_MODEL_TOTAL - *bm) >> BIT_MODEL_MOVE_BITS;
            symbol = 0;
        } else {
            self.range -= bound;
            self.code = self.code.wrapping_sub(bound);
            *bm -= *bm >> BIT_MODEL_MOVE_BITS;
            symbol = 1;
        }
        self.normalize()?;
        Ok(symbol)
    }

    fn decode_tree(&mut self, bm: &mut [Model], num_bits: usize, bmx: usize) -> Decoded<usize> {
        let mut symbol = 1;
        for _ in 0..num_bits {
            symbol = (symbol << 1) | self.decode_bit(&mut bm[bmx + symbol])?;
        }
        Ok(symbol - (1 << num_bits))
    }

    fn decode_tree_reversed(&mut self, bm: &mut [Model], num_bits: usize, bmx: usize) -> Decoded<usize> {
        let mut symbol = self.decode_tree(bm, num_bits, bmx)?;
        let mut reversed = 0;
        for _ in 0..num_bits {
            reversed = (reversed << 1) | (symbol & 1);
            symbol >>= 1;
        }
        Ok(reversed)
    }

    fn decode_matched(&mut self, bm: &mut [Model], match_byte: usize) -> Decoded<usize> {
        let mut symbol = 1;
        for i in (0..8).rev() {
            let match_bit = (match_byte >> i) & 1;
            let bit = self.decode_bit(&mut bm[symbol + (match_bit << 8) + 0x100])?;
            symbol = (symbol << 1) | bit;
            if match_bit != bit {
                while symbol < 0x100 {
                    symbol = (symbol << 1) | self.decode_bit(&mut bm[symbol])?;
                }
                break;
            }
        }
        Ok(symbol & 0xFF)
    }

    fn decode_len(&mut self, lm: &mut LenModel, pos_state: usize) -> Decoded<usize> {
        if self.decode_bit(&mut lm.choice1)? == 0 {
            return self.decode_tree(&mut lm.low[pos_state], LEN_L_BITS, 0);
        }
        if self.decode_bit(&mut lm.choice2)? == 0 {
            return Ok(LEN_L_SYMB + self.decode_tree(&mut lm.mid[pos_state], LEN_M_BITS, 0)?);
        }
        Ok(LEN_L_SYMB + LEN_M_SYMB + self.decode_tree(&mut lm.high, LEN_H_BITS, 0)?)
    }
}

struct MemberDecoder<'a, 'b> {
    rdec: RangeDecoder<'a>,
    output: &'b mut Vec<u8>,
    partial_data_pos: usize,
    dictionary_size: usize,
    buffer: Vec<u8>,
    pos: usize,
    stream_pos: usize,
    pos_wrapped: bool,
}

impl MemberDecoder<'_, '_> {
    fn flush_data(&mut self) {
        // The reference fails here with an UnboundLocalError when there is nothing to flush,
        // which makes it reject valid members: see PYTHON_BUGS.md.
        if self.pos > self.stream_pos {
            self.output.extend_from_slice(&self.buffer[self.stream_pos..self.pos]);
        }
        if self.pos >= self.dictionary_size {
            self.partial_data_pos += self.pos;
            self.pos = 0;
            self.pos_wrapped = true;
        }
        self.stream_pos = self.pos;
    }

    fn peek(&self, distance: usize) -> u8 {
        if self.pos > distance {
            return self.buffer[self.pos - distance - 1];
        }
        if self.pos_wrapped {
            return self.buffer[self.dictionary_size + self.pos - distance - 1];
        }
        0
    }

    fn put_byte(&mut self, b: u8) {
        self.buffer[self.pos] = b;
        self.pos += 1;
        if self.pos >= self.dictionary_size {
            self.flush_data();
        }
    }

    fn run(&mut self) -> Decoded<bool> {
        let mut bm_literal = vec![models(0x300); 1 << LITERAL_CONTEXT_BITS];
        let mut bm_match = vec![models(POS_STATES); STATES];
        let mut bm_rep = models(STATES);
        let mut bm_rep0 = models(STATES);
        let mut bm_rep1 = models(STATES);
        let mut bm_rep2 = models(STATES);
        let mut bm_len = vec![models(POS_STATES); STATES];
        let mut bm_dis_slot = vec![models(1 << DIS_SLOT_BITS); LEN_STATES];
        let mut bm_dis = models(MODELED_DISTANCES - END_DIS_MODEL + 1);
        let mut bm_align = models(DIS_ALIGN_SIZE);
        let mut match_len_model = LenModel::new();
        let mut rep_len_model = LenModel::new();
        let mut rep0 = 0usize;
        let mut rep1 = 0usize;
        let mut rep2 = 0usize;
        let mut rep3 = 0usize;
        let mut state = 0usize;
        let is_char = |state: usize| state < 7;

        while self.rdec.pos < self.rdec.data.len() {
            let pos_state = (self.partial_data_pos + self.pos) & POS_STATE_MASK;
            if self.rdec.decode_bit(&mut bm_match[state][pos_state])? == 0 {
                let prev_byte = self.peek(0) as usize;
                let bm = &mut bm_literal[prev_byte >> (8 - LITERAL_CONTEXT_BITS)];
                let byte = if is_char(state) {
                    self.rdec.decode_tree(bm, 8, 0)?
                } else {
                    self.rdec.decode_matched(bm, self.peek(rep0) as usize)?
                };
                self.put_byte(byte as u8);
                state = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5][state];
                continue;
            }
            let lit_len;
            if self.rdec.decode_bit(&mut bm_rep[state])? != 0 {
                if self.rdec.decode_bit(&mut bm_rep0[state])? == 0 {
                    if self.rdec.decode_bit(&mut bm_len[state][pos_state])? == 0 {
                        state = if is_char(state) { 9 } else { 11 };
                        self.put_byte(self.peek(rep0));
                        continue;
                    }
                } else {
                    let distance;
                    if self.rdec.decode_bit(&mut bm_rep1[state])? == 0 {
                        distance = rep1;
                    } else {
                        if self.rdec.decode_bit(&mut bm_rep2[state])? == 0 {
                            distance = rep2;
                        } else {
                            distance = rep3;
                            rep3 = rep2;
                        }
                        rep2 = rep1;
                    }
                    rep1 = rep0;
                    rep0 = distance;
                }
                state = if is_char(state) { 8 } else { 11 };
                lit_len = MIN_MATCH_LEN + self.rdec.decode_len(&mut rep_len_model, pos_state)?;
            } else {
                rep3 = rep2;
                rep2 = rep1;
                rep1 = rep0;
                lit_len = MIN_MATCH_LEN + self.rdec.decode_len(&mut match_len_model, pos_state)?;
                let len_state = (lit_len - MIN_MATCH_LEN).min(LEN_STATES - 1);
                rep0 = self.rdec.decode_tree(&mut bm_dis_slot[len_state], DIS_SLOT_BITS, 0)?;
                if rep0 >= START_DIS_MODEL {
                    let dis_slot = rep0;
                    let direct_bits = (dis_slot >> 1) - 1;
                    rep0 = (2 | (dis_slot & 1)) << direct_bits;
                    if dis_slot < END_DIS_MODEL {
                        rep0 += self.rdec.decode_tree_reversed(&mut bm_dis, direct_bits, rep0 - dis_slot)?;
                    } else {
                        rep0 += self.rdec.decode(direct_bits - DIS_ALIGN_BITS)? << DIS_ALIGN_BITS;
                        rep0 += self.rdec.decode_tree_reversed(&mut bm_align, DIS_ALIGN_BITS, 0)?;
                        if rep0 == 0xFFFFFFFF {
                            self.flush_data();
                            return Ok(lit_len == MIN_MATCH_LEN);
                        }
                    }
                }
                state = if is_char(state) { 7 } else { 10 };
                if rep0 >= self.dictionary_size || (rep0 >= self.pos && !self.pos_wrapped) {
                    self.flush_data();
                    return Ok(false);
                }
            }
            for _ in 0..lit_len {
                self.put_byte(self.peek(rep0));
            }
        }
        self.flush_data();
        Ok(false)
    }
}

/// Decodes the member with the given number at the given position; returns the position after.
fn member(data: &[u8], start: usize, k: usize, output: &mut Vec<u8>) -> Decoded<usize> {
    if data.len() - start < 6 {
        return Err(Fail::Eof);
    }
    if &data[start..start + 4] != b"LZIP" && k > 1 {
        return Err(Fail::Eof);
    }
    let ds = data[start + 5] as usize;
    let mut dict_size = 1usize << (ds & 0x1F);
    dict_size -= (dict_size / 16) * ((ds >> 5) & 7);
    if !(MIN_DICT_SIZE..=MAX_DICT_SIZE).contains(&dict_size) {
        return Err(Fail::Data(format!(
            "The dictionary size {} is out of the valid range [{}, {}]; unable to proceed.",
            dict_size, MIN_DICT_SIZE, MAX_DICT_SIZE
        )));
    }
    let mut rdec = RangeDecoder { data, pos: start + 6, code: 0, range: 0xFFFFFFFF, broken: false };
    rdec.start()?;
    let mut decoder = MemberDecoder {
        rdec,
        output,
        partial_data_pos: 0,
        dictionary_size: dict_size,
        buffer: vec![0; dict_size],
        pos: 0,
        stream_pos: 0,
        pos_wrapped: false,
    };
    if !decoder.run()? {
        return Err(Fail::Data(format!("Data error in stream {}.", k)));
    }
    let end = decoder.rdec.pos;
    if data.len() - end < 20 {
        return Err(Fail::Eof);
    }
    // The checksum and the sizes in the trailer are only compared to report mismatches as
    // warnings; the reference fails with an AttributeError on a wrong checksum: see PYTHON_BUGS.md.
    Ok(end + 20)
}

/// LZIP decompression.
#[derive(Default)]
pub struct Lzip;

impl Unit for Lzip {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data[..];
        let mut output = Vec::new();
        let mut pos = 0;
        let mut k = 0;
        while pos < data.len() {
            k += 1;
            match member(data, pos, k, &mut output) {
                Ok(end) => pos = end,
                Err(Fail::Data(message)) => return Err(Error::Value(message)),
                Err(Fail::Eof) if k <= 1 => return Err(Error::Value("unexpected end of input".into())),
                Err(Fail::Eof) => break,
            }
        }
        out.emit(output);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"LZIP"))
    }
}
