//! LZMA: decoders for the formats of liblzma (xz, lzma-alone, raw LZMA1 and LZMA2), and the
//! unit around them.
//!
//! The unit feeds a decompressor of liblzma with all the data at once or byte by byte, and what
//! it returns depends on how much output the library has produced when it finds an error or
//! runs out of input. The decoders here read their input lazily in the order in which liblzma
//! (the version that Python ships) does, so that the same questions have the same answers.

use std::io::Write;

use lzma_rust2::{Lzma2Options, Lzma2Writer, LzmaOptions, LzmaWriter};
use sha2::{Digest, Sha256};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// LZMA compression and decompression.
#[derive(Default)]
pub struct Lzma;

// ---------------------------------------------------------------------------------------------
// input and output of a decoder
// ---------------------------------------------------------------------------------------------

/// Why a decoder stopped before the end of its stream.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Stop {
    /// The input ended.
    Need,
    /// The input is not valid.
    Bad,
}

type Step<T> = std::result::Result<T, Stop>;

struct Stream<'a> {
    data: &'a [u8],
    pos: usize,
    /// Reading at or beyond this offset is an error: the end of a part with a known size.
    fence: Option<usize>,
    /// The output of the filter that currently decodes, before other filters are applied.
    out: Vec<u8>,
    /// The output of the blocks that are complete.
    done: Vec<u8>,
    /// The length of all output at the time when the last input byte was read.
    mark: usize,
}

impl Stream<'_> {
    fn pull(&mut self) -> Step<u8> {
        if let Some(fence) = self.fence {
            if self.pos >= fence && self.pos < self.data.len() {
                self.pos += 1;
                self.mark = self.done.len() + self.out.len();
                return Err(Stop::Bad);
            }
        }
        if self.pos >= self.data.len() {
            return Err(Stop::Need);
        }
        self.mark = self.done.len() + self.out.len();
        let byte = self.data[self.pos];
        self.pos += 1;
        Ok(byte)
    }

    fn vli(&mut self) -> Step<u64> {
        let mut value = 0u64;
        for k in 0..9 {
            let byte = self.pull()?;
            value |= ((byte & 0x7F) as u64) << (7 * k);
            if byte & 0x80 == 0 {
                if byte == 0 && k > 0 {
                    return Err(Stop::Bad);
                }
                return Ok(value);
            }
        }
        Err(Stop::Bad)
    }
}

// ---------------------------------------------------------------------------------------------
// LZMA
// ---------------------------------------------------------------------------------------------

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

/// Decodes the properties byte of LZMA; liblzma refuses those with `lc + lp > 4`.
fn lclppb(byte: u8) -> Option<(u32, u32, u32)> {
    if byte > (4 * 5 + 4) * 9 + 8 {
        return None;
    }
    let pb = byte as u32 / 45;
    let rest = byte as u32 - pb * 45;
    let lp = rest / 9;
    let lc = rest - lp * 9;
    if lc + lp > 4 {
        return None;
    }
    Some((lc, lp, pb))
}

struct LzmaDecoder {
    lc: u32,
    lp: u32,
    pb: u32,
    /// The size of the dictionary buffer of liblzma, which bounds the distances.
    dict_size: usize,
    /// Where the dictionary begins in the output.
    dict_start: usize,
    probs: Vec<u16>,
    state: usize,
    reps: [u32; 4],
    range: u32,
    code: u32,
    init_left: u32,
}

impl LzmaDecoder {
    fn new(props: (u32, u32, u32), dict_size: u64) -> LzmaDecoder {
        let mut decoder = LzmaDecoder {
            lc: 0,
            lp: 0,
            pb: 0,
            dict_size: ((dict_size.max(4096) + 15) & !15) as usize,
            dict_start: 0,
            probs: Vec::new(),
            state: 0,
            reps: [0; 4],
            range: 0xFFFF_FFFF,
            code: 0,
            init_left: 5,
        };
        decoder.reset(props);
        decoder
    }

    /// Resets the state of the coder, with new properties.
    fn reset(&mut self, (lc, lp, pb): (u32, u32, u32)) {
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        self.probs.clear();
        self.probs.resize(LITERAL + (0x300 << (lc + lp)), 1024);
        self.state = 0;
        self.reps = [0; 4];
        self.rc_reset();
    }

    fn reset_state(&mut self) {
        self.reset((self.lc, self.lp, self.pb));
    }

    fn rc_reset(&mut self) {
        self.range = 0xFFFF_FFFF;
        self.code = 0;
        self.init_left = 5;
    }

    #[inline]
    fn normalize(&mut self, s: &mut Stream) -> Step<()> {
        if self.range < (1 << 24) {
            let byte = s.pull()?;
            self.range <<= 8;
            self.code = self.code << 8 | byte as u32;
        }
        Ok(())
    }

    #[inline]
    fn bit(&mut self, s: &mut Stream, index: usize) -> Step<u32> {
        self.normalize(s)?;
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

    fn tree(&mut self, s: &mut Stream, base: usize, bits: u32) -> Step<u32> {
        let mut m = 1usize;
        for _ in 0..bits {
            m = m << 1 | self.bit(s, base + m)? as usize;
        }
        Ok(m as u32 - (1 << bits))
    }

    fn reverse_tree(&mut self, s: &mut Stream, base: usize, bits: u32) -> Step<u32> {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for k in 0..bits {
            let bit = self.bit(s, base + m)?;
            m = m << 1 | bit as usize;
            symbol |= bit << k;
        }
        Ok(symbol)
    }

    fn length(&mut self, s: &mut Stream, base: usize, pos_state: usize) -> Step<usize> {
        if self.bit(s, base)? == 0 {
            return Ok(2 + self.tree(s, base + 2 + (pos_state << 3), 3)? as usize);
        }
        if self.bit(s, base + 1)? == 0 {
            return Ok(10 + self.tree(s, base + 2 + (16 << 3) + (pos_state << 3), 3)? as usize);
        }
        Ok(18 + self.tree(s, base + 2 + (32 << 3), 8)? as usize)
    }

    fn distance_valid(&self, s: &Stream, distance: u32) -> bool {
        let full = (s.out.len() - self.dict_start).min(self.dict_size);
        full > distance as usize
    }

    /// Decodes until the output has the given length, or until the end marker if there is no
    /// such limit. Returns when the stream of the range coder is complete.
    fn run(&mut self, s: &mut Stream, limit: Option<usize>) -> Step<()> {
        while self.init_left > 0 {
            let byte = s.pull()?;
            // The first byte of the range coder is always zero, and liblzma insists on it.
            if self.init_left == 5 && byte != 0 {
                return Err(Stop::Bad);
            }
            self.code = self.code << 8 | byte as u32;
            self.init_left -= 1;
        }
        let pos_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        loop {
            if limit == Some(s.out.len()) {
                break;
            }
            let position = s.out.len() - self.dict_start;
            let pos_state = position & pos_mask;
            if self.bit(s, IS_MATCH + (self.state << 4) + pos_state)? == 0 {
                let previous = if position == 0 { 0 } else { s.out[s.out.len() - 1] as usize };
                let base = LITERAL + 0x300 * (((position & lp_mask) << self.lc) + (previous >> (8 - self.lc)));
                let mut symbol = 1usize;
                if self.state < 7 {
                    while symbol < 0x100 {
                        symbol = symbol << 1 | self.bit(s, base + symbol)? as usize;
                    }
                } else {
                    let mut matched = s.out[s.out.len() - self.reps[0] as usize - 1] as usize;
                    let mut offset = 0x100usize;
                    while symbol < 0x100 {
                        matched <<= 1;
                        let match_bit = matched & offset;
                        let bit = self.bit(s, base + offset + match_bit + symbol)? as usize;
                        symbol = symbol << 1 | bit;
                        offset &= if bit != 0 { match_bit } else { !match_bit };
                    }
                }
                s.out.push(symbol as u8);
                self.state = match self.state {
                    0..=3 => 0,
                    4..=9 => self.state - 3,
                    _ => self.state - 6,
                };
                continue;
            }
            let length;
            if self.bit(s, IS_REP + self.state)? == 0 {
                self.reps = [self.reps[0], self.reps[0], self.reps[1], self.reps[2]];
                length = self.length(s, LEN_CODER, pos_state)?;
                self.state = if self.state < 7 { 7 } else { 10 };
                let slot = self.tree(s, POS_SLOT + ((length - 2).min(3) << 6), 6)?;
                if slot < 4 {
                    self.reps[0] = slot;
                } else {
                    let direct = (slot >> 1) - 1;
                    let mut distance = (2 | (slot & 1)) << direct;
                    if slot < 14 {
                        distance += self.reverse_tree(s, SPEC_POS + distance as usize - slot as usize, direct)?;
                    } else {
                        let mut value = 0u32;
                        for _ in 0..direct - 4 {
                            self.normalize(s)?;
                            self.range >>= 1;
                            self.code = self.code.wrapping_sub(self.range);
                            let t = 0u32.wrapping_sub(self.code >> 31);
                            self.code = self.code.wrapping_add(self.range & t);
                            value = (value << 1).wrapping_add(t.wrapping_add(1));
                        }
                        distance = distance.wrapping_add(value << 4);
                        distance = distance.wrapping_add(self.reverse_tree(s, ALIGN, 4)?);
                    }
                    self.reps[0] = distance;
                }
                if self.reps[0] == 0xFFFF_FFFF {
                    // The end marker, which a stream of a known size must not have.
                    if limit.is_some() {
                        return Err(Stop::Bad);
                    }
                    self.normalize(s)?;
                    return self.finish();
                }
                if !self.distance_valid(s, self.reps[0]) {
                    return Err(Stop::Bad);
                }
            } else {
                if !self.distance_valid(s, 0) {
                    return Err(Stop::Bad);
                }
                if self.bit(s, IS_REP_G0 + self.state)? == 0 {
                    if self.bit(s, IS_REP0_LONG + (self.state << 4) + pos_state)? == 0 {
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let byte = s.out[s.out.len() - self.reps[0] as usize - 1];
                        s.out.push(byte);
                        continue;
                    }
                } else {
                    let distance;
                    if self.bit(s, IS_REP_G1 + self.state)? == 0 {
                        distance = self.reps[1];
                    } else {
                        if self.bit(s, IS_REP_G2 + self.state)? == 0 {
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
                length = self.length(s, REP_LEN_CODER, pos_state)?;
            }
            let from = s.out.len() - self.reps[0] as usize - 1;
            let room = limit.map(|l| l - s.out.len()).unwrap_or(usize::MAX);
            for k in 0..length.min(room) {
                let byte = s.out[from + k];
                s.out.push(byte);
            }
            if length > room {
                // The match is longer than the rest of the stream.
                return Err(Stop::Bad);
            }
        }
        self.normalize(s)?;
        self.finish()
    }

    fn finish(&mut self) -> Step<()> {
        let finished = self.code == 0;
        self.rc_reset();
        if finished {
            Ok(())
        } else {
            Err(Stop::Bad)
        }
    }
}

fn lzma2(s: &mut Stream, dict_size: u64) -> Step<()> {
    let mut lzma = LzmaDecoder::new((0, 0, 0), dict_size);
    let mut need_properties = true;
    let mut need_dictionary_reset = true;
    loop {
        let control = s.pull()?;
        if control == 0 {
            return Ok(());
        }
        if control >= 0xE0 || control == 1 {
            need_properties = true;
            need_dictionary_reset = true;
        } else if need_dictionary_reset {
            return Err(Stop::Bad);
        }
        if control >= 0x80 {
            let mut new_properties = false;
            if control >= 0xC0 {
                need_properties = false;
                new_properties = true;
            } else if need_properties {
                return Err(Stop::Bad);
            } else if control >= 0xA0 {
                lzma.reset_state();
            }
            if need_dictionary_reset {
                need_dictionary_reset = false;
                lzma.dict_start = s.out.len();
            }
            let mut uncompressed = ((control & 0x1F) as usize) << 16;
            uncompressed += (s.pull()? as usize) << 8;
            uncompressed += s.pull()? as usize + 1;
            let mut compressed = (s.pull()? as usize) << 8;
            compressed += s.pull()? as usize + 1;
            if new_properties {
                let Some(props) = lclppb(s.pull()?) else { return Err(Stop::Bad) };
                lzma.reset(props);
            }
            let start = s.pos;
            let outer = s.fence;
            let fence = start + compressed;
            s.fence = Some(outer.map_or(fence, |o| o.min(fence)));
            let result = lzma.run(s, Some(s.out.len() + uncompressed));
            s.fence = outer;
            result?;
            if s.pos - start != compressed {
                return Err(Stop::Bad);
            }
        } else {
            if control > 2 {
                return Err(Stop::Bad);
            }
            if need_dictionary_reset {
                need_dictionary_reset = false;
                lzma.dict_start = s.out.len();
            }
            let mut size = (s.pull()? as usize) << 8;
            size += s.pull()? as usize + 1;
            for _ in 0..size {
                let byte = s.pull()?;
                s.out.push(byte);
            }
        }
    }
}

fn alone(s: &mut Stream) -> Step<()> {
    let Some(props) = lclppb(s.pull()?) else { return Err(Stop::Bad) };
    let mut dict_size = 0u32;
    for k in 0..4 {
        dict_size |= (s.pull()? as u32) << (8 * k);
    }
    // The automatic detection of liblzma only accepts dictionary sizes of the forms 2^n and
    // 2^n + 2^(n-1), to tell the format from random data.
    if dict_size != u32::MAX {
        let mut d = dict_size.wrapping_sub(1);
        d |= d >> 2;
        d |= d >> 3;
        d |= d >> 4;
        d |= d >> 8;
        d |= d >> 16;
        d = d.wrapping_add(1);
        if d != dict_size {
            return Err(Stop::Bad);
        }
    }
    let mut size = 0u64;
    for k in 0..8 {
        size |= (s.pull()? as u64) << (8 * k);
    }
    if size != u64::MAX && size >= 1 << 38 {
        return Err(Stop::Bad);
    }
    let mut lzma = LzmaDecoder::new(props, dict_size as u64);
    let limit = if size == u64::MAX { None } else { Some(size as usize) };
    lzma.run(s, limit)
}

// ---------------------------------------------------------------------------------------------
// xz
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Bcj {
    X86,
    PowerPc,
    Ia64,
    Arm,
    ArmThumb,
    Sparc,
}

enum Filter {
    Delta(usize),
    Bcj(Bcj, u32),
}

fn crc64(data: &[u8]) -> u64 {
    let mut table = [0u64; 256];
    for (k, entry) in table.iter_mut().enumerate() {
        let mut c = k as u64;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xC96C_5795_D787_0F42 } else { c >> 1 };
        }
        *entry = c;
    }
    let mut crc = !0u64;
    for b in data {
        crc = table[((crc as u8) ^ *b) as usize] ^ (crc >> 8);
    }
    !crc
}

fn vli_size(value: u64) -> u64 {
    let mut size = 1;
    let mut v = value >> 7;
    while v != 0 {
        size += 1;
        v >>= 7;
    }
    size
}

fn vli_from(buffer: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for k in 0..9 {
        let byte = *buffer.get(*at)?;
        *at += 1;
        value |= ((byte & 0x7F) as u64) << (7 * k);
        if byte & 0x80 == 0 {
            if byte == 0 && k > 0 {
                return None;
            }
            return Some(value);
        }
    }
    None
}

/// Undoes a branch filter in place. Returns how many bytes are final: a filter does not pass on
/// the bytes at the end that may belong to an instruction that is not complete yet.
fn unbcj(kind: Bcj, start: u32, buffer: &mut [u8]) -> usize {
    let size = buffer.len();
    let read32 = |b: &[u8], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let read32be = |b: &[u8], i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    match kind {
        Bcj::X86 => {
            const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
            const BIT_NUMBER: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
            let msb = |b: u8| b == 0 || b == 0xFF;
            if size < 5 {
                return 0;
            }
            let mut prev_mask = 0u32;
            let mut prev_pos = start.wrapping_sub(5);
            let limit = size - 5;
            let mut i = 0usize;
            while i <= limit {
                let b = buffer[i];
                if b != 0xE8 && b != 0xE9 {
                    i += 1;
                    continue;
                }
                let now = start.wrapping_add(i as u32);
                let offset = now.wrapping_sub(prev_pos);
                prev_pos = now;
                if offset > 5 {
                    prev_mask = 0;
                } else {
                    for _ in 0..offset {
                        prev_mask &= 0x77;
                        prev_mask <<= 1;
                    }
                }
                let b = buffer[i + 4];
                if msb(b) && ALLOWED[((prev_mask >> 1) & 7) as usize] && (prev_mask >> 1) < 0x10 {
                    let mut src = read32(buffer, i + 1);
                    let mut dest;
                    loop {
                        dest = src.wrapping_sub(now.wrapping_add(5));
                        if prev_mask == 0 {
                            break;
                        }
                        let k = BIT_NUMBER[(prev_mask >> 1) as usize];
                        let b = (dest >> (24 - k * 8)) as u8;
                        if !msb(b) {
                            break;
                        }
                        src = dest ^ ((1u32 << (32 - k * 8)).wrapping_sub(1));
                    }
                    buffer[i + 4] = !(((dest >> 24) & 1).wrapping_sub(1)) as u8;
                    buffer[i + 3] = (dest >> 16) as u8;
                    buffer[i + 2] = (dest >> 8) as u8;
                    buffer[i + 1] = dest as u8;
                    i += 5;
                    prev_mask = 0;
                } else {
                    i += 1;
                    prev_mask |= 1;
                    if msb(b) {
                        prev_mask |= 0x10;
                    }
                }
            }
            i
        }
        Bcj::PowerPc => {
            let mut i = 0;
            while i + 4 <= size {
                if buffer[i] >> 2 == 0x12 && buffer[i + 3] & 3 == 1 {
                    let src = read32be(buffer, i) & 0x03FF_FFFC;
                    let dest = src.wrapping_sub(start.wrapping_add(i as u32));
                    buffer[i] = 0x48 | ((dest >> 24) & 3) as u8;
                    buffer[i + 1] = (dest >> 16) as u8;
                    buffer[i + 2] = (dest >> 8) as u8;
                    buffer[i + 3] = (buffer[i + 3] & 3) | (dest as u8 & !3);
                }
                i += 4;
            }
            i
        }
        Bcj::Arm => {
            let mut i = 0;
            while i + 4 <= size {
                if buffer[i + 3] == 0xEB {
                    let src = ((buffer[i + 2] as u32) << 16 | (buffer[i + 1] as u32) << 8 | buffer[i] as u32) << 2;
                    let dest = src.wrapping_sub(start.wrapping_add(i as u32).wrapping_add(8)) >> 2;
                    buffer[i + 2] = (dest >> 16) as u8;
                    buffer[i + 1] = (dest >> 8) as u8;
                    buffer[i] = dest as u8;
                }
                i += 4;
            }
            i
        }
        Bcj::ArmThumb => {
            let mut i = 0;
            while i + 4 <= size {
                if buffer[i + 1] & 0xF8 == 0xF0 && buffer[i + 3] & 0xF8 == 0xF8 {
                    let src = (((buffer[i + 1] as u32 & 7) << 19)
                        | ((buffer[i] as u32) << 11)
                        | ((buffer[i + 3] as u32 & 7) << 8)
                        | buffer[i + 2] as u32)
                        << 1;
                    let dest = src.wrapping_sub(start.wrapping_add(i as u32).wrapping_add(4)) >> 1;
                    buffer[i + 1] = 0xF0 | ((dest >> 19) & 7) as u8;
                    buffer[i] = (dest >> 11) as u8;
                    buffer[i + 3] = 0xF8 | ((dest >> 8) & 7) as u8;
                    buffer[i + 2] = dest as u8;
                    i += 2;
                }
                i += 2;
            }
            i
        }
        Bcj::Sparc => {
            let mut i = 0;
            while i + 4 <= size {
                if (buffer[i] == 0x40 && buffer[i + 1] & 0xC0 == 0) || (buffer[i] == 0x7F && buffer[i + 1] & 0xC0 == 0xC0) {
                    let src = read32be(buffer, i) << 2;
                    let mut dest = src.wrapping_sub(start.wrapping_add(i as u32)) >> 2;
                    dest = ((0u32.wrapping_sub((dest >> 22) & 1) << 22) & 0x3FFF_FFFF) | (dest & 0x3F_FFFF) | 0x4000_0000;
                    buffer[i..i + 4].copy_from_slice(&dest.to_be_bytes());
                }
                i += 4;
            }
            i
        }
        Bcj::Ia64 => {
            const BRANCH: [u32; 32] =
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
            let mut i = 0;
            while i + 16 <= size {
                let mask = BRANCH[(buffer[i] & 0x1F) as usize];
                let mut bit_pos = 5usize;
                for slot in 0..3 {
                    if (mask >> slot) & 1 != 0 {
                        let byte_pos = bit_pos >> 3;
                        let bit_res = bit_pos & 7;
                        let mut instruction = 0u64;
                        for j in 0..6 {
                            instruction += (buffer[i + j + byte_pos] as u64) << (8 * j);
                        }
                        let mut norm = instruction >> bit_res;
                        if (norm >> 37) & 0xF == 0x5 && (norm >> 9) & 0x7 == 0 {
                            let mut src = ((norm >> 13) & 0xFFFFF) as u32;
                            src |= (((norm >> 36) & 1) as u32) << 20;
                            src <<= 4;
                            let dest = src.wrapping_sub(start.wrapping_add(i as u32)) >> 4;
                            norm &= !(0x8FFFFFu64 << 13);
                            norm |= ((dest & 0xFFFFF) as u64) << 13;
                            norm |= ((dest & 0x100000) as u64) << (36 - 20);
                            instruction &= (1u64 << bit_res) - 1;
                            instruction |= norm << bit_res;
                            for j in 0..6 {
                                buffer[i + j + byte_pos] = (instruction >> (8 * j)) as u8;
                            }
                        }
                    }
                    bit_pos += 41;
                }
                i += 16;
            }
            i
        }
    }
}

/// Applies the filters of a block other than LZMA2 to its output. While the block is not
/// complete, a branch filter holds back the bytes that it cannot convert yet.
fn unfilter(filters: &[Filter], data: &mut Vec<u8>, complete: bool) {
    for filter in filters.iter().rev() {
        match filter {
            Filter::Delta(distance) => {
                for k in *distance..data.len() {
                    data[k] = data[k].wrapping_add(data[k - distance]);
                }
            }
            Filter::Bcj(kind, start) => {
                let converted = unbcj(*kind, *start, data);
                if !complete {
                    data.truncate(converted);
                }
            }
        }
    }
}

struct Xz {
    filters: Vec<Filter>,
}

impl Xz {
    fn decode(&mut self, s: &mut Stream) -> Step<()> {
        let mut header = [0u8; 12];
        for byte in header.iter_mut() {
            *byte = s.pull()?;
        }
        if header[..6] != [0xFD, b'7', b'z', b'X', b'Z', 0] {
            return Err(Stop::Bad);
        }
        if crc32fast::hash(&header[6..8]).to_le_bytes() != header[8..12] {
            return Err(Stop::Bad);
        }
        if header[6] != 0 || header[7] & 0xF0 != 0 {
            return Err(Stop::Bad);
        }
        let check = header[7];
        let check_size = [0usize, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64][check as usize];
        let mut blocks: Vec<(u64, u64)> = Vec::new();
        loop {
            let block_start = s.pos;
            let first = s.pull()?;
            if first == 0 {
                break;
            }
            let size = (first as usize + 1) * 4;
            let mut head = vec![first];
            for _ in 1..size {
                head.push(s.pull()?);
            }
            let (dict_size, compressed, uncompressed) = self.block_header(&head).ok_or(Stop::Bad)?;
            // the data of the block
            let data_start = s.pos;
            let outer = s.fence;
            if let Some(c) = compressed {
                s.fence = Some(data_start + c as usize);
            }
            let result = lzma2(s, dict_size);
            s.fence = outer;
            result?;
            let used = (s.pos - data_start) as u64;
            if compressed.is_some_and(|c| c != used) || uncompressed.is_some_and(|u| u != s.out.len() as u64) {
                return Err(Stop::Bad);
            }
            let mut output = std::mem::take(&mut s.out);
            unfilter(&self.filters, &mut output, true);
            let from = s.done.len();
            s.done.extend_from_slice(&output);
            self.filters.clear();
            while (s.pos - data_start) % 4 != 0 {
                if s.pull()? != 0 {
                    return Err(Stop::Bad);
                }
            }
            let mut stored = Vec::with_capacity(check_size);
            for _ in 0..check_size {
                stored.push(s.pull()?);
            }
            let output = &s.done[from..];
            let valid = match check {
                1 => stored == crc32fast::hash(output).to_le_bytes(),
                4 => stored == crc64(output).to_le_bytes(),
                10 => stored[..] == Sha256::digest(output)[..],
                _ => true,
            };
            if !valid {
                return Err(Stop::Bad);
            }
            blocks.push(((data_start - block_start) as u64 + used + check_size as u64, output.len() as u64));
        }
        // the index
        let index_start = s.pos - 1;
        let ceil4 = |v: u64| (v + 3) & !3;
        let count = s.vli()?;
        if count != blocks.len() as u64 {
            return Err(Stop::Bad);
        }
        let total = |list: &[(u64, u64)]| {
            list.iter().fold((0u64, 0u64, 0u64), |a, r| (a.0 + ceil4(r.0), a.1 + r.1, a.2 + vli_size(r.0) + vli_size(r.1)))
        };
        let expected = total(&blocks);
        let mut records: Vec<(u64, u64)> = Vec::new();
        for _ in 0..count {
            let unpadded = s.vli()?;
            if !(5..=(i64::MAX as u64 & !3)).contains(&unpadded) {
                return Err(Stop::Bad);
            }
            let uncompressed = s.vli()?;
            records.push((unpadded, uncompressed));
            let sums = total(&records);
            if expected.0 < sums.0 || expected.1 < sums.1 || expected.2 < sums.2 {
                return Err(Stop::Bad);
            }
        }
        while (s.pos - index_start) % 4 != 0 {
            if s.pull()? != 0 {
                return Err(Stop::Bad);
            }
        }
        if records != blocks {
            return Err(Stop::Bad);
        }
        let crc = crc32fast::hash(&s.data[index_start..s.pos]).to_le_bytes();
        for expected in crc {
            if s.pull()? != expected {
                return Err(Stop::Bad);
            }
        }
        let index_size = (s.pos - index_start) as u64;
        // the footer
        let mut footer = [0u8; 12];
        for byte in footer.iter_mut() {
            *byte = s.pull()?;
        }
        if footer[10..] != *b"YZ" {
            return Err(Stop::Bad);
        }
        if crc32fast::hash(&footer[4..10]).to_le_bytes() != footer[..4] {
            return Err(Stop::Bad);
        }
        if footer[8] != 0 || footer[9] & 0xF0 != 0 {
            return Err(Stop::Bad);
        }
        let backward = (u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]) as u64 + 1) * 4;
        if backward != index_size || footer[8..10] != header[6..8] {
            return Err(Stop::Bad);
        }
        Ok(())
    }

    /// Checks the header of a block and sets up its filters. Returns the size of the dictionary
    /// and the sizes of the block, if the header has them.
    fn block_header(&mut self, head: &[u8]) -> Option<(u64, Option<u64>, Option<u64>)> {
        let size = head.len();
        if crc32fast::hash(&head[..size - 4]).to_le_bytes() != head[size - 4..] {
            return None;
        }
        let body = &head[..size - 4];
        let flags = body[1];
        if flags & 0x3C != 0 {
            return None;
        }
        let mut at = 2usize;
        let mut compressed = None;
        let mut uncompressed = None;
        if flags & 0x40 != 0 {
            let value = vli_from(body, &mut at)?;
            if value == 0 || value > (i64::MAX as u64) {
                return None;
            }
            compressed = Some(value);
        }
        if flags & 0x80 != 0 {
            uncompressed = Some(vli_from(body, &mut at)?);
        }
        let count = (flags & 3) as usize + 1;
        let mut dict_size = None;
        self.filters.clear();
        for k in 0..count {
            let id = vli_from(body, &mut at)?;
            let props_size = vli_from(body, &mut at)? as usize;
            if id >= 1 << 62 || body.len() - at < props_size {
                return None;
            }
            let props = &body[at..at + props_size];
            at += props_size;
            let last = k + 1 == count;
            match id {
                0x21 => {
                    if !last || props_size != 1 || props[0] > 40 {
                        return None;
                    }
                    let p = props[0] as u64;
                    dict_size = Some(if p == 40 { u32::MAX as u64 } else { (2 | (p & 1)) << (p / 2 + 11) });
                }
                0x03 => {
                    if last || props_size != 1 {
                        return None;
                    }
                    self.filters.push(Filter::Delta(props[0] as usize + 1));
                }
                0x04..=0x09 => {
                    let (kind, alignment) = match id {
                        0x04 => (Bcj::X86, 1),
                        0x05 => (Bcj::PowerPc, 4),
                        0x06 => (Bcj::Ia64, 16),
                        0x07 => (Bcj::Arm, 4),
                        0x08 => (Bcj::ArmThumb, 2),
                        _ => (Bcj::Sparc, 4),
                    };
                    let start = match props_size {
                        0 => 0,
                        4 => u32::from_le_bytes([props[0], props[1], props[2], props[3]]),
                        _ => return None,
                    };
                    if last || start % alignment != 0 {
                        return None;
                    }
                    self.filters.push(Filter::Bcj(kind, start));
                }
                _ => return None,
            }
        }
        if body[at..].iter().any(|b| *b != 0) {
            return None;
        }
        Some((dict_size?, compressed, uncompressed))
    }
}

// ---------------------------------------------------------------------------------------------
// the decompressor objects of Python
// ---------------------------------------------------------------------------------------------

/// The formats that a decompressor is created for.
#[derive(Clone, Copy)]
pub enum Format {
    /// xz or lzma-alone, whichever the data starts with.
    Auto,
    /// A raw LZMA1 stream with the given properties and dictionary size.
    Lzma1((u32, u32, u32), u64),
    /// A raw LZMA2 stream with the given dictionary size.
    Lzma2(u64),
}

/// What decoding all of the data gives.
struct Decoded {
    /// The output of the parts of the data that are complete.
    done: Vec<u8>,
    /// The output of the part that is not complete, before the filters in front of it.
    rest: Vec<u8>,
    filters: Vec<Filter>,
    /// How the decoder stopped; `Ok` when the stream is complete.
    end: Step<()>,
    /// The number of input bytes that were read.
    used: usize,
    /// The length of the output at the time when the last input byte was read.
    mark: usize,
}

fn decode(format: Format, data: &[u8]) -> Decoded {
    let mut s = Stream { data, pos: 0, fence: None, out: Vec::new(), done: Vec::new(), mark: 0 };
    let mut xz = Xz { filters: Vec::new() };
    let end = match format {
        Format::Auto => {
            if data.first() == Some(&0xFD) {
                xz.decode(&mut s)
            } else {
                alone(&mut s)
            }
        }
        Format::Lzma1(props, dict_size) => LzmaDecoder::new(props, dict_size).run(&mut s, None),
        Format::Lzma2(dict_size) => lzma2(&mut s, dict_size),
    };
    Decoded { done: std::mem::take(&mut s.done), rest: std::mem::take(&mut s.out), filters: xz.filters, end, used: s.pos, mark: s.mark }
}

impl Decoded {
    /// The first bytes of the output, as many as existed when the decoder had produced the
    /// given number of bytes in total.
    fn output(mut self, length: usize) -> Vec<u8> {
        if length <= self.done.len() {
            self.done.truncate(length);
            return self.done;
        }
        self.rest.truncate(length - self.done.len());
        unfilter(&self.filters, &mut self.rest, false);
        self.done.extend_from_slice(&self.rest);
        self.done
    }
}

type Partial = (String, Vec<u8>);

/// What the method `_decompress` of the unit does with a new decompressor: the data is fed to
/// it at once, or byte by byte when partial results are wanted.
fn decompress(data: &[u8], format: Format, partial: bool) -> std::result::Result<Vec<u8>, Partial> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let decoded = decode(format, data);
    let used = decoded.used;
    match decoded.end {
        Err(Stop::Bad) => {
            // The output of the call that fails is lost.
            let offset = if partial { used.saturating_sub(1) } else { 0 };
            let length = if partial { decoded.mark } else { 0 };
            Err((format!("Compression failed at offset {}: Corrupt input data", offset), decoded.output(length)))
        }
        Ok(()) if used < data.len() => {
            if partial {
                Err((format!("Compression failed at offset {}: Already at end of stream", used), decoded.output(usize::MAX)))
            } else {
                let unused = data.len() - used;
                Err((format!("Data stream is truncated, {} bytes unused.", unused), decoded.output(usize::MAX)))
            }
        }
        _ => Ok(decoded.output(usize::MAX)),
    }
}

/// The parameters of the search for a raw stream behind an unknown header.
pub struct Search {
    pub min_dict: u64,
    pub max_dict: u64,
    pub max_blow: f64,
    pub skip1: &'static [usize],
    pub skip2: &'static [usize],
    pub attempt_partial: bool,
}

/// The search of the unit `lzma`.
pub const SEARCH: Search = Search {
    min_dict: 0x1_0000,
    max_dict: 0x1000_0000,
    max_blow: 1.2,
    skip1: &[0, 1, 2, 3, 4, 5, 6, 7, 8],
    skip2: &[0, 8, 16, 24, 4, 12, 20, 2, 6, 10, 14, 18, 22],
    attempt_partial: true,
};

/// The narrower search that the unit `decompress` uses (`_auto_decompress_lzma`).
pub const SEARCH_AUTO: Search = Search {
    min_dict: 0x1_0000,
    max_dict: 0x100_0000,
    max_blow: 1.5,
    skip1: &[0],
    skip2: &[0, 8, 16, 4],
    attempt_partial: false,
};

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A port of `parse_lzma_properties` followed by the checks that liblzma makes when a raw
/// decoder is created with the filter.
fn parse_properties(data: &[u8], version: u32, search: &Search) -> Option<Format> {
    let pv = *data.first()?;
    let dict_size;
    let format;
    if version == 1 {
        dict_size = data[1..].iter().rev().fold(0u64, |a, b| a << 8 | *b as u64);
        let (rest, lc) = (pv as u32 / 9, pv as u32 % 9);
        let (pb, lp) = (rest / 5, rest % 5);
        if pb > 4 {
            return None;
        }
        if dict_size > search.max_dict || dict_size < search.min_dict {
            return None;
        }
        if lc + lp > 4 {
            return None;
        }
        format = Format::Lzma1((lc, lp, pb), dict_size);
    } else {
        if pv > 40 {
            return None;
        }
        dict_size = if pv == 40 { 0xFFFF_FFFF } else { ((pv as u64 % 2) + 2) << (pv as u64 / 2 + 11) };
        if dict_size > search.max_dict || dict_size < search.min_dict {
            return None;
        }
        format = Format::Lzma2(dict_size);
    }
    Some(format)
}

fn search(data: &[u8], partial: bool, search: &Search) -> Result<Option<Vec<u8>>> {
    let mut best: Option<Partial> = match decompress(data, Format::Auto, partial) {
        Ok(out) => return Ok(Some(out)),
        Err(p) => Some(p),
    };
    let length = data.len() as f64;
    let min_original_size = [((length - 64_000.0) / 1.100).trunc(), ((length - 1_000.0) / 1.001).trunc()];
    for (version, p) in [(1u32, 5usize), (2, 1)] {
        for offset_prop in search.skip1 {
            for to_data in search.skip2 {
                let offset = offset_prop + p + to_data;
                if offset_prop + to_data > p + 20 {
                    continue;
                }
                let lower = (*offset_prop).min(data.len());
                let upper = (offset_prop + p).min(data.len());
                let Some(format) = parse_properties(&data[lower..upper], version, search) else { continue };
                let header = &data[..offset.min(data.len())];
                let attempt = decompress(&data[offset.min(data.len())..], format, partial);
                let result = match attempt {
                    Ok(result) => result,
                    Err(p) => {
                        if best.as_ref().map_or(true, |b| b.1.len() < p.1.len()) {
                            best = Some(p);
                        }
                        continue;
                    }
                };
                if !contains(header, &(result.len() as u64).to_le_bytes()) {
                    if (result.len() as f64) < min_original_size[version as usize - 1] {
                        continue;
                    }
                    if result.len() as f64 * search.max_blow < length {
                        continue;
                    }
                }
                return Ok(Some(result));
            }
        }
    }
    if partial || !search.attempt_partial {
        if let Some((message, partial)) = best {
            if !partial.is_empty() {
                return Err(Error::Partial { message, partial });
            }
        }
        return Err(Error::Value("unable to find an LZMA stream".into()));
    }
    Ok(None)
}

/// `lzma.decompress(data)` of the Python standard library: the streams in the xz or lzma-alone
/// format one after the other; data after the first stream that is not a stream is ignored.
pub fn decompress_stdlib(data: &[u8]) -> Result<Vec<u8>> {
    let mut results = Vec::new();
    let mut rest = data;
    let mut first = true;
    loop {
        let decoded = decode(Format::Auto, rest);
        let used = decoded.used;
        match decoded.end {
            Err(Stop::Bad) if first => return Err(Error::Value("Corrupt input data".into())),
            Err(Stop::Bad) => break,
            Err(Stop::Need) => {
                return Err(Error::Value("Compressed data ended before the end-of-stream marker was reached".into()))
            }
            Ok(()) => {}
        }
        results.extend_from_slice(&decoded.output(usize::MAX));
        rest = &rest[used.min(rest.len())..];
        first = false;
        if rest.is_empty() || used == 0 {
            break;
        }
    }
    Ok(results)
}

/// Decompresses the data like the unit `lzma` does, with the given search parameters.
pub fn decompress_with(data: &[u8], parameters: &Search) -> Result<Vec<u8>> {
    if let Some(out) = search(data, false, parameters)? {
        if !out.is_empty() {
            return Ok(out);
        }
    }
    Ok(search(data, true, parameters)?.unwrap_or_default())
}

// ---------------------------------------------------------------------------------------------
// compression
// ---------------------------------------------------------------------------------------------

fn failed(error: impl std::fmt::Display) -> Error {
    Error::Value(error.to_string())
}

/// The options of a preset. The dictionary is not made larger than the data needs; the size
/// that the preset stands for is returned as well, since that is what the headers state.
fn options(level: u32, length: usize) -> (LzmaOptions, u32) {
    let mut options = LzmaOptions::with_preset(level);
    let preset = options.dict_size;
    options.dict_size = preset.min((length.max(4096) as u64).next_power_of_two().min(1 << 30) as u32);
    (options, preset)
}

fn delta_encode(data: &[u8], distance: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    for k in distance..data.len() {
        out[k] = data[k].wrapping_sub(data[k - distance]);
    }
    out
}

fn compress_lzma2(data: &[u8], level: u32) -> Result<(Vec<u8>, u32)> {
    let (lzma_options, preset) = options(level, data.len());
    let mut options = Lzma2Options::with_preset(level);
    options.lzma_options = lzma_options;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(data).map_err(failed)?;
    Ok((writer.finish().map_err(failed)?, preset))
}

fn put_vli(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn compress_xz(data: &[u8], level: u32, delta: usize) -> Result<Vec<u8>> {
    let mut out = vec![0xFD, b'7', b'z', b'X', b'Z', 0, 0, 4];
    out.extend_from_slice(&crc32fast::hash(&[0, 4]).to_le_bytes());
    let mut index = vec![0u8];
    if data.is_empty() {
        index.push(0);
    } else {
        let filtered = if delta > 0 { delta_encode(data, delta) } else { data.to_vec() };
        let (body, dict_size) = compress_lzma2(&filtered, level)?;
        let mut header = vec![0u8, (delta > 0) as u8];
        if delta > 0 {
            header.extend_from_slice(&[0x03, 0x01, (delta - 1) as u8]);
        }
        let prop = (0..=40u64).find(|p| *p == 40 || ((2 | (p & 1)) << (p / 2 + 11)) >= dict_size as u64).unwrap();
        header.extend_from_slice(&[0x21, 0x01, prop as u8]);
        while header.len() % 4 != 0 {
            header.push(0);
        }
        header[0] = (header.len() / 4) as u8;
        let crc = crc32fast::hash(&header);
        header.extend_from_slice(&crc.to_le_bytes());
        let unpadded = header.len() + body.len() + 8;
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&crc64(data).to_le_bytes());
        index.push(1);
        put_vli(&mut index, unpadded as u64);
        put_vli(&mut index, data.len() as u64);
    }
    while index.len() % 4 != 0 {
        index.push(0);
    }
    let crc = crc32fast::hash(&index);
    index.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&index);
    let mut footer = ((index.len() / 4 - 1) as u32).to_le_bytes().to_vec();
    footer.extend_from_slice(&[0, 4]);
    out.extend_from_slice(&crc32fast::hash(&footer).to_le_bytes());
    out.extend_from_slice(&footer);
    out.extend_from_slice(b"YZ");
    Ok(out)
}

impl Unit for Lzma {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let modes = [args.flag("raw"), args.flag("alone"), args.flag("xz")];
        if modes.iter().filter(|m| **m).count() > 1 {
            return Err(Error::Value("Only one container format can be enabled.".into()));
        }
        if !(0..=9).contains(&args.i64("level")?) {
            return Err(Error::Value("Compression level must be a number between 0 and 9.".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        // The format switches are ignored here, so raw output cannot be read back, see PYTHON_BUGS.md.
        out.emit(decompress_with(&data.data, &SEARCH)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let level = args.i64("level")? as u32;
        let delta = args.i64("delta")?;
        let data = &data.data[..];
        if delta > 256 {
            return Err(Error::Value("Invalid or unsupported options".into()));
        }
        let delta = delta.max(0) as usize;
        if args.flag("alone") {
            if delta > 0 {
                return Err(Error::Value("Invalid filter chain for FORMAT_ALONE - must be a single LZMA1 filter".into()));
            }
            let (options, preset) = options(level, data.len());
            let mut result = vec![options.get_props()];
            result.extend_from_slice(&preset.to_le_bytes());
            result.extend_from_slice(&[0xFF; 8]);
            let mut writer = LzmaWriter::new_no_header(result, &options, true).map_err(failed)?;
            writer.write_all(data).map_err(failed)?;
            out.emit(writer.finish().map_err(failed)?);
        } else if args.flag("raw") {
            let filtered = if delta > 0 { delta_encode(data, delta) } else { data.to_vec() };
            out.emit(compress_lzma2(&filtered, level)?.0);
        } else {
            out.emit(compress_xz(data, level, delta)?);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() < 4 {
            return None;
        }
        if data[..3] == [0x5D, 0, 0] && (0..8).any(|lb| data[3] == 1 << lb) {
            return Some(true);
        }
        if data.starts_with(&[0xFD, b'7', b'z', b'X', b'Z']) {
            return Some(true);
        }
        None
    }
}
