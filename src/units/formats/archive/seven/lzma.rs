//! LZMA and LZMA2 decoders that behave like liblzma behind `lzma.LZMADecompressor(FORMAT_RAW)`
//! with `max_length`, which is how the reference decodes 7z folders: decoding stops when the
//! output reaches the limit, the output of the symbols that were decoded completely is the
//! result when the input ends, and invalid data is an error without output.
//!
//! The LZMA symbol decoder follows `src/units/formats/archive/zip/lzma1.rs` (whose decoder has no
//! output limit and no LZMA2); it is copied here and extended.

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

pub enum LzmaError {
    Data,
    Options,
}

impl LzmaError {
    pub fn message(&self) -> &'static str {
        match self {
            LzmaError::Data => "Corrupt input data",
            LzmaError::Options => "Invalid or unsupported options",
        }
    }
}

enum Stop {
    /// The input ended.
    Need,
    /// The input is not valid.
    Bad,
}

type Step<T> = Result<T, Stop>;

/// How a call of the symbol decoder ended.
enum Ended {
    Limit,
    Marker,
}

struct Rc<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl Rc<'_> {
    fn pull(&mut self) -> Step<u8> {
        let byte = *self.data.get(self.pos).ok_or(Stop::Need)?;
        self.pos += 1;
        Ok(byte)
    }

    fn init(&mut self) -> Step<()> {
        self.range = 0xFFFF_FFFF;
        self.code = 0;
        for k in 0..5 {
            let byte = self.pull()?;
            if k == 0 && byte != 0 {
                return Err(Stop::Bad);
            }
            self.code = self.code << 8 | byte as u32;
        }
        Ok(())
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
}

struct Lzma {
    lc: u32,
    lp: u32,
    pb: u32,
    dict_size: usize,
    probs: Vec<u16>,
    state: usize,
    reps: [u32; 4],
}

impl Lzma {
    fn new(lc: u32, lp: u32, pb: u32, dict_size: u64) -> Lzma {
        let mut lzma = Lzma {
            lc,
            lp,
            pb,
            dict_size: ((dict_size.max(4096) + 15) & !15) as usize,
            probs: Vec::new(),
            state: 0,
            reps: [0; 4],
        };
        lzma.reset();
        lzma
    }

    fn reset(&mut self) {
        let n = LITERAL + (0x300 << (self.lc + self.lp));
        self.probs.clear();
        self.probs.resize(n, 1024);
        self.state = 0;
        self.reps = [0; 4];
    }

    #[inline]
    fn bit(&mut self, rc: &mut Rc, index: usize) -> Step<u32> {
        rc.normalize()?;
        let prob = self.probs[index] as u32;
        let bound = (rc.range >> 11) * prob;
        if rc.code < bound {
            rc.range = bound;
            self.probs[index] = (prob + ((2048 - prob) >> 5)) as u16;
            Ok(0)
        } else {
            rc.range -= bound;
            rc.code -= bound;
            self.probs[index] = (prob - (prob >> 5)) as u16;
            Ok(1)
        }
    }

    fn tree(&mut self, rc: &mut Rc, base: usize, bits: u32) -> Step<u32> {
        let mut m = 1usize;
        for _ in 0..bits {
            m = m << 1 | self.bit(rc, base + m)? as usize;
        }
        Ok(m as u32 - (1 << bits))
    }

    fn reverse_tree(&mut self, rc: &mut Rc, base: usize, bits: u32) -> Step<u32> {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for k in 0..bits {
            let bit = self.bit(rc, base + m)?;
            m = m << 1 | bit as usize;
            symbol |= bit << k;
        }
        Ok(symbol)
    }

    fn length(&mut self, rc: &mut Rc, base: usize, pos_state: usize) -> Step<usize> {
        if self.bit(rc, base)? == 0 {
            return Ok(2 + self.tree(rc, base + 2 + (pos_state << 3), 3)? as usize);
        }
        if self.bit(rc, base + 1)? == 0 {
            return Ok(10 + self.tree(rc, base + 2 + (16 << 3) + (pos_state << 3), 3)? as usize);
        }
        Ok(18 + self.tree(rc, base + 2 + (32 << 3), 8)? as usize)
    }

    /// Decodes symbols until the output reaches `limit`, the input ends or an end marker is
    /// found. `start` is where the dictionary begins in the output. A match that crosses the
    /// limit leaves its remaining length in `pending`.
    fn decode(
        &mut self,
        rc: &mut Rc,
        out: &mut Vec<u8>,
        start: usize,
        limit: usize,
        pending: &mut usize,
        allow_marker: bool,
    ) -> Step<Ended> {
        let pos_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        while *pending > 0 && out.len() < limit {
            let byte = out[out.len() - self.reps[0] as usize - 1];
            out.push(byte);
            *pending -= 1;
        }
        loop {
            if out.len() >= limit {
                return Ok(Ended::Limit);
            }
            let position = out.len() - start;
            let full = position.min(self.dict_size);
            let pos_state = position & pos_mask;
            if self.bit(rc, IS_MATCH + (self.state << 4) + pos_state)? == 0 {
                let previous = if position == 0 { 0 } else { out[out.len() - 1] as usize };
                let base = LITERAL + 0x300 * (((position & lp_mask) << self.lc) + (previous >> (8 - self.lc)));
                let mut symbol = 1usize;
                if self.state < 7 {
                    while symbol < 0x100 {
                        symbol = symbol << 1 | self.bit(rc, base + symbol)? as usize;
                    }
                } else {
                    let mut matched = out[out.len() - self.reps[0] as usize - 1] as usize;
                    let mut offset = 0x100usize;
                    while symbol < 0x100 {
                        matched <<= 1;
                        let match_bit = matched & offset;
                        let bit = self.bit(rc, base + offset + match_bit + symbol)? as usize;
                        symbol = symbol << 1 | bit;
                        offset &= if bit != 0 { match_bit } else { !match_bit };
                    }
                }
                out.push(symbol as u8);
                self.state = match self.state {
                    0..=3 => 0,
                    4..=9 => self.state - 3,
                    _ => self.state - 6,
                };
                continue;
            }
            let length;
            if self.bit(rc, IS_REP + self.state)? == 0 {
                let saved = self.reps;
                let saved_state = self.state;
                self.reps = [self.reps[0], self.reps[0], self.reps[1], self.reps[2]];
                length = self.length(rc, LEN_CODER, pos_state)?;
                self.state = if self.state < 7 { 7 } else { 10 };
                let slot = self.tree(rc, POS_SLOT + ((length - 2).min(3) << 6), 6)?;
                if slot < 4 {
                    self.reps[0] = slot;
                } else {
                    let direct = (slot >> 1) - 1;
                    let mut distance = (2 | (slot & 1)) << direct;
                    if slot < 14 {
                        distance += self.reverse_tree(rc, SPEC_POS + distance as usize - slot as usize, direct)?;
                    } else {
                        let mut value = 0u32;
                        for _ in 0..direct - 4 {
                            rc.normalize()?;
                            rc.range >>= 1;
                            rc.code = rc.code.wrapping_sub(rc.range);
                            let t = 0u32.wrapping_sub(rc.code >> 31);
                            rc.code = rc.code.wrapping_add(rc.range & t);
                            value = (value << 1).wrapping_add(t.wrapping_add(1));
                        }
                        distance = distance.wrapping_add(value << 4);
                        distance = distance.wrapping_add(self.reverse_tree(rc, ALIGN, 4)?);
                    }
                    self.reps[0] = distance;
                }
                if self.reps[0] == 0xFFFF_FFFF {
                    if !allow_marker {
                        return Err(Stop::Bad);
                    }
                    rc.normalize()?;
                    let _ = (saved, saved_state);
                    return if rc.code == 0 { Ok(Ended::Marker) } else { Err(Stop::Bad) };
                }
                if self.reps[0] as usize >= full {
                    return Err(Stop::Bad);
                }
            } else {
                if full == 0 {
                    return Err(Stop::Bad);
                }
                if self.bit(rc, IS_REP_G0 + self.state)? == 0 {
                    if self.bit(rc, IS_REP0_LONG + (self.state << 4) + pos_state)? == 0 {
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let byte = out[out.len() - self.reps[0] as usize - 1];
                        out.push(byte);
                        continue;
                    }
                } else {
                    let distance;
                    if self.bit(rc, IS_REP_G1 + self.state)? == 0 {
                        distance = self.reps[1];
                    } else {
                        if self.bit(rc, IS_REP_G2 + self.state)? == 0 {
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
                length = self.length(rc, REP_LEN_CODER, pos_state)?;
            }
            let from = out.len() - self.reps[0] as usize - 1;
            let copy = length.min(limit - out.len());
            for k in 0..copy {
                let byte = out[from + k];
                out.push(byte);
            }
            *pending = length - copy;
        }
    }
}

/// `lzma.LZMADecompressor(FORMAT_RAW, filters=[LZMA1]).decompress(data, max_length=limit)`.
pub fn decode_lzma1(lc: u32, lp: u32, pb: u32, dict_size: u64, data: &[u8], limit: usize) -> Result<Vec<u8>, LzmaError> {
    if lc + lp > 4 {
        return Err(LzmaError::Options);
    }
    let mut lzma = Lzma::new(lc, lp, pb, dict_size);
    let mut rc = Rc { data, pos: 0, range: 0xFFFF_FFFF, code: 0 };
    let mut out = Vec::new();
    match rc.init() {
        Ok(()) => {}
        Err(Stop::Need) => return Ok(out),
        Err(Stop::Bad) => return Err(LzmaError::Data),
    }
    let mut pending = 0usize;
    match lzma.decode(&mut rc, &mut out, 0, limit, &mut pending, true) {
        Ok(_) | Err(Stop::Need) => Ok(out),
        Err(Stop::Bad) => Err(LzmaError::Data),
    }
}

/// `lzma.LZMADecompressor(FORMAT_RAW, filters=[LZMA2]).decompress(data, max_length=limit)`.
pub fn decode_lzma2(dict_size: u64, data: &[u8], limit: usize) -> Result<Vec<u8>, LzmaError> {
    let mut out = Vec::new();
    match lzma2(dict_size, data, limit, &mut out) {
        Ok(()) | Err(Stop::Need) => Ok(out),
        Err(Stop::Bad) => Err(LzmaError::Data),
    }
}

fn lzma2(dict_size: u64, data: &[u8], limit: usize, out: &mut Vec<u8>) -> Step<()> {
    let mut pos = 0usize;
    let mut need_dictionary_reset = true;
    let mut need_properties = true;
    let mut lzma: Option<Lzma> = None;
    let mut start = 0usize;
    let pull = |pos: &mut usize| -> Step<usize> {
        let b = *data.get(*pos).ok_or(Stop::Need)?;
        *pos += 1;
        Ok(b as usize)
    };
    loop {
        if out.len() >= limit {
            return Ok(());
        }
        let control = pull(&mut pos)?;
        if control == 0 {
            return Ok(());
        }
        if control >= 0xE0 || control == 1 {
            need_properties = true;
            need_dictionary_reset = true;
        } else if need_dictionary_reset {
            return Err(Stop::Bad);
        }
        let mut reset_state = false;
        let mut new_props = false;
        let uncompressed;
        if control >= 0x80 {
            let hi = pull(&mut pos)?;
            let lo = pull(&mut pos)?;
            uncompressed = ((control & 0x1F) << 16) + (hi << 8) + lo + 1;
            if control >= 0xC0 {
                need_properties = false;
                new_props = true;
            } else if need_properties {
                return Err(Stop::Bad);
            } else if control >= 0xA0 {
                reset_state = true;
            }
        } else {
            if control > 2 {
                return Err(Stop::Bad);
            }
            uncompressed = 0;
        }
        if need_dictionary_reset {
            need_dictionary_reset = false;
            start = out.len();
        }
        let hi = pull(&mut pos)?;
        let lo = pull(&mut pos)?;
        let compressed = (hi << 8) + lo + 1;
        if control < 0x80 {
            // An uncompressed chunk: what is there of it is copied.
            let available = compressed.min(data.len() - pos);
            let take = available.min(limit - out.len());
            out.extend_from_slice(&data[pos..pos + take]);
            if take < compressed {
                return if out.len() >= limit { Ok(()) } else { Err(Stop::Need) };
            }
            pos += compressed;
            continue;
        }
        if new_props {
            let byte = pull(&mut pos)?;
            if byte > (4 * 5 + 4) * 9 + 8 {
                return Err(Stop::Bad);
            }
            let lc = byte % 9;
            let lp = (byte / 9) % 5;
            let pb = byte / 45;
            if lc + lp > 4 {
                return Err(Stop::Bad);
            }
            lzma = Some(Lzma::new(lc as u32, lp as u32, pb as u32, dict_size));
        } else if reset_state {
            if let Some(l) = lzma.as_mut() {
                l.reset();
            }
        }
        let Some(decoder) = lzma.as_mut() else { return Err(Stop::Bad) };
        let chunk_end = (pos + compressed).min(data.len());
        // Within a chunk that the data holds completely, running out of input is an error,
        // because liblzma cannot make progress with the rest of the data.
        let truncated = chunk_end < pos + compressed;
        let need = |stop: Stop| match stop {
            Stop::Need if !truncated => Stop::Bad,
            other => other,
        };
        let mut rc = Rc { data: &data[..chunk_end], pos, range: 0xFFFF_FFFF, code: 0 };
        rc.init().map_err(need)?;
        let target = out.len() + uncompressed;
        let stop = target.min(limit);
        let mut pending = 0usize;
        match decoder.decode(&mut rc, out, start, stop, &mut pending, false).map_err(need)? {
            Ended::Marker => return Err(Stop::Bad),
            Ended::Limit => {}
        }
        if stop < target {
            return Ok(());
        }
        if pending > 0 {
            return Err(Stop::Bad);
        }
        // Once the chunk is complete, liblzma checks that its compressed size was used up, even
        // when the data ends before the stored compressed size.
        rc.normalize().map_err(need)?;
        if rc.code != 0 || rc.pos != pos + compressed {
            return Err(Stop::Bad);
        }
        pos += compressed;
    }
}
