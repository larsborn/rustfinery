//! The LZMA decoding of NSIS archives, as Python's `lzma.LZMAFile` performs it: the stream is
//! either an LZMA-alone stream (`FORMAT_AUTO`, with the dictionary checks of liblzma's automatic
//! format detection) or a raw LZMA1 stream that is followed by the x86 BCJ filter.
//!
//! The symbol decoder is a copy of the one in `src/units/formats/archive/seven/lzma.rs`, which is
//! private there.

#![allow(dead_code)]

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
        marks: &mut Vec<(usize, usize)>,
    ) -> Step<Ended> {
        let pos_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        while *pending > 0 && out.len() < limit {
            let byte = out[out.len() - self.reps[0] as usize - 1];
            out.push(byte);
            *pending -= 1;
        }
        loop {
            marks.push((rc.pos, out.len()));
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


/// How a decoded LZMA stream ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The end marker was found; reading after the output ends gives no more data.
    End,
    /// The input ended before the end marker; reading after the output is an `EOFError`.
    Truncated,
    /// The input is invalid at the end of the output; reading after it is an `LZMAError`.
    Corrupt,
}

/// The decoded output of an LZMA stream and how it ended. Only `available` bytes of the output
/// can be read: the x86 filter holds back the bytes it has not processed until the stream ends.
pub struct Decoded {
    pub data: Vec<u8>,
    pub available: usize,
    pub status: Status,
    /// After every decoded symbol: the number of input bytes consumed and of bytes produced.
    marks: Vec<(usize, usize)>,
    /// The number of input bytes consumed when the stream ended or the error was detected.
    stop_in: usize,
    /// The positions at which the x86 filter converted an instruction, if it was used.
    jumps: Option<Vec<usize>>,
}

impl Decoded {
    fn failed(status: Status) -> Decoded {
        Decoded { data: Vec::new(), available: 0, status, marks: Vec::new(), stop_in: 0, jumps: None }
    }

    /// The number of bytes that the LZMA decoder produces from the first `k` input bytes.
    fn lzma_output(&self, k: usize) -> usize {
        let index = self.marks.partition_point(|m| m.0 <= k);
        if index == 0 {
            0
        } else {
            self.marks[index - 1].1
        }
    }

    /// The number of bytes that leave the decoder chain from the first `k` input bytes.
    fn output(&self, k: usize) -> usize {
        if self.status == Status::End && k >= self.stop_in {
            return self.data.len();
        }
        let n = self.lzma_output(k);
        match &self.jumps {
            None => n,
            Some(jumps) => x86_processed(jumps, n),
        }
    }
}

/// The number of bytes that the x86 filter has processed in a prefix of `length` bytes, given
/// the positions at which it converted instructions in the entire buffer: the filter visits the
/// same positions in the prefix as in the entire buffer as long as it can see five bytes.
fn x86_processed(jumps: &[usize], length: usize) -> usize {
    if length < 5 {
        return 0;
    }
    let p = length - 4;
    let k = jumps.partition_point(|j| *j < p);
    if k > 0 && jumps[k - 1] + 5 > p {
        return jumps[k - 1] + 5;
    }
    p
}

fn raw(lc: u32, lp: u32, pb: u32, dict_size: u64, data: &[u8]) -> Decoded {
    let mut lzma = Lzma::new(lc, lp, pb, dict_size);
    let mut rc = Rc { data, pos: 0, range: 0xFFFF_FFFF, code: 0 };
    let mut out = Vec::new();
    match rc.init() {
        Ok(()) => {}
        Err(Stop::Need) => return Decoded::failed(Status::Truncated),
        Err(Stop::Bad) => {
            let mut d = Decoded::failed(Status::Corrupt);
            d.stop_in = 1;
            return d;
        }
    }
    let mut pending = 0usize;
    let mut marks = Vec::new();
    let status = match lzma.decode(&mut rc, &mut out, 0, usize::MAX, &mut pending, true, &mut marks) {
        Ok(Ended::Marker) => Status::End,
        Ok(Ended::Limit) => Status::End,
        Err(Stop::Need) => Status::Truncated,
        Err(Stop::Bad) => Status::Corrupt,
    };
    let available = out.len();
    Decoded { data: out, available, status, marks, stop_in: rc.pos, jumps: None }
}

/// `lzma.LZMAFile` with `FORMAT_AUTO` on an LZMA-alone stream whose 13 byte header is given in
/// `header` (properties, dictionary size, and an unknown uncompressed size) and whose compressed
/// data follows in `data`. `Err` is an error that liblzma reports before any output.
pub fn alone(header: &[u8], data: &[u8]) -> Decoded {
    if header.len() < 13 {
        return Decoded::failed(Status::Truncated);
    }
    let props = header[0];
    if props > (4 * 5 + 4) * 9 + 8 {
        return Decoded::failed(Status::Corrupt);
    }
    let pb = props as u32 / (9 * 5);
    let rest = props as u32 - pb * 9 * 5;
    let lp = rest / 9;
    let lc = rest - lp * 9;
    if lc + lp > 4 {
        return Decoded::failed(Status::Corrupt);
    }
    let dict_size = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
    if dict_size != u32::MAX {
        // liblzma only accepts 2^n and 2^n + 2^(n-1) when it detects the format automatically.
        let mut d = dict_size.wrapping_sub(1);
        d |= d >> 2;
        d |= d >> 3;
        d |= d >> 4;
        d |= d >> 8;
        d |= d >> 16;
        d = d.wrapping_add(1);
        if d != dict_size {
            return Decoded::failed(Status::Corrupt);
        }
    }
    let size = u64::from_le_bytes(header[5..13].try_into().unwrap());
    if size != u64::MAX && size >= 1 << 38 {
        return Decoded::failed(Status::Corrupt);
    }
    // The header of NSIS streams always gives an unknown size.
    raw(lc, lp, pb, dict_size as u64, data)
}

/// `lzma.LZMAFile` with `FORMAT_RAW` and the filters `[x86, lzma1]`.
pub fn raw_bcj(lc: u32, lp: u32, pb: u32, dict_size: u64, data: &[u8]) -> Decoded {
    let mut decoded = raw(lc, lp, pb, dict_size, data);
    let mut jumps = Vec::new();
    let processed = x86_decode(&mut decoded.data, &mut jumps);
    decoded.available = if decoded.status == Status::End { decoded.data.len() } else { processed };
    decoded.jumps = Some(jumps);
    decoded
}

fn test86(b: u8) -> bool {
    b == 0x00 || b == 0xFF
}

/// The x86 BCJ decoder of liblzma (`simple/x86.c`) applied to an entire buffer that starts at
/// stream position zero. Returns the number of bytes that the filter has processed; the rest
/// is passed on unchanged when the stream ends.
pub fn x86_decode(buffer: &mut [u8], jumps: &mut Vec<usize>) -> usize {
    const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const BIT_NUMBER: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let size = buffer.len();
    if size < 5 {
        return 0;
    }
    let now_pos: u32 = 0;
    let mut prev_mask: u32 = 0;
    let mut prev_pos: u32 = now_pos.wrapping_sub(5);
    let limit = size - 5;
    let mut pos = 0usize;
    while pos <= limit {
        let b = buffer[pos];
        if b != 0xE8 && b != 0xE9 {
            pos += 1;
            continue;
        }
        let offset = now_pos.wrapping_add(pos as u32).wrapping_sub(prev_pos);
        prev_pos = now_pos.wrapping_add(pos as u32);
        if offset > 5 {
            prev_mask = 0;
        } else {
            for _ in 0..offset {
                prev_mask &= 0x77;
                prev_mask <<= 1;
            }
        }
        let b = buffer[pos + 4];
        if test86(b) && ALLOWED[((prev_mask >> 1) & 7) as usize] && (prev_mask >> 1) < 0x10 {
            let mut src = (b as u32) << 24
                | (buffer[pos + 3] as u32) << 16
                | (buffer[pos + 2] as u32) << 8
                | buffer[pos + 1] as u32;
            let mut dest;
            loop {
                dest = src.wrapping_sub(now_pos.wrapping_add(pos as u32).wrapping_add(5));
                if prev_mask == 0 {
                    break;
                }
                let i = BIT_NUMBER[((prev_mask >> 1) & 7) as usize];
                let b = (dest >> (24 - i * 8)) as u8;
                if !test86(b) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - i * 8)).wrapping_sub(1));
            }
            buffer[pos + 4] = !(((dest >> 24) & 1).wrapping_sub(1)) as u8;
            buffer[pos + 3] = (dest >> 16) as u8;
            buffer[pos + 2] = (dest >> 8) as u8;
            buffer[pos + 1] = dest as u8;
            jumps.push(pos);
            pos += 5;
            prev_mask = 0;
        } else {
            pos += 1;
            prev_mask |= 1;
            if test86(b) {
                prev_mask |= 0x10;
            }
        }
    }
    pos
}

/// How Python reads a decoded LZMA stream: `lzma.LZMAFile`, whose `DecompressReader` feeds the
/// decompressor with blocks of 8192 bytes and asks it for at most as many bytes as it was asked
/// for, behind an `io.BufferedReader` with a buffer of 8192 bytes. This decides which reads fail
/// when the stream is damaged: the output of a call to the decompressor that fails is lost.
pub struct Reader {
    decoded: Decoded,
    input: usize,
    first_chunk: usize,
    fed: usize,
    produced: usize,
    needs_input: bool,
    eof: bool,
    reader_eof: bool,
    buffer: (usize, usize),
}

const BUFFER_SIZE: usize = 8192;

/// Why a read of a [`Reader`] fails.
#[derive(Debug)]
pub enum ReadError {
    /// `EOFError`: the input ended before the end of the stream.
    Truncated,
    /// `LZMAError`.
    Corrupt,
}

impl Reader {
    /// A reader for the given decoded stream whose compressed data has `input` bytes; the first
    /// block that the decompressor receives contains `first_chunk` of them.
    pub fn new(decoded: Decoded, input: usize, first_chunk: usize) -> Reader {
        Reader {
            decoded,
            input,
            first_chunk: first_chunk.max(1),
            fed: 0,
            produced: 0,
            needs_input: true,
            eof: false,
            reader_eof: false,
            buffer: (0, 0),
        }
    }

    /// One call of `decompress(rawblock, size)`; returns the number of bytes produced.
    fn decompress(&mut self, size: usize) -> Result<usize, ReadError> {
        let d = &self.decoded;
        let target = self.produced.saturating_add(size);
        if d.status == Status::Corrupt && self.fed >= d.stop_in {
            let bad = d.data.len();
            let reach = match &d.jumps {
                None => target > bad,
                Some(_) => target.saturating_add(4) > bad,
            };
            if reach {
                return Err(ReadError::Corrupt);
            }
        }
        let available = d.output(self.fed);
        let end = target.min(available).max(self.produced);
        let count = end - self.produced;
        self.produced = end;
        if d.status == Status::End && self.fed >= d.stop_in && end == d.data.len() && target > end {
            self.eof = true;
            self.needs_input = false;
        } else {
            self.needs_input = end < target;
        }
        Ok(count)
    }

    /// `DecompressReader.read(size)`.
    fn raw_read(&mut self, size: usize) -> Result<usize, ReadError> {
        if size == 0 || self.reader_eof {
            return Ok(0);
        }
        while !self.eof {
            if self.needs_input {
                if self.fed >= self.input {
                    return Err(ReadError::Truncated);
                }
                let chunk = if self.fed == 0 { self.first_chunk } else { BUFFER_SIZE };
                self.fed = (self.fed + chunk).min(self.input);
            }
            let count = self.decompress(size)?;
            if count > 0 {
                return Ok(count);
            }
        }
        // Data after the end of the stream is not taken to be another stream.
        self.reader_eof = true;
        Ok(0)
    }

    /// `BufferedReader.read(n)`.
    pub fn read(&mut self, n: usize) -> Result<Vec<u8>, ReadError> {
        let (bpos, bend) = self.buffer;
        let buffered = bend - bpos;
        if n <= buffered {
            self.buffer.0 += n;
            return Ok(self.decoded.data[bpos..bpos + n].to_vec());
        }
        let mut out = self.decoded.data[bpos..bend].to_vec();
        self.buffer = (bend, bend);
        let mut remaining = n - buffered;
        loop {
            let r = remaining & !(BUFFER_SIZE - 1);
            if r == 0 {
                break;
            }
            let start = self.produced;
            let got = self.raw_read(r)?;
            if got == 0 {
                self.buffer = (self.produced, self.produced);
                return Ok(out);
            }
            out.extend_from_slice(&self.decoded.data[start..start + got]);
            remaining -= got;
        }
        let base = self.produced;
        self.buffer = (base, base);
        while remaining > 0 && self.buffer.1 - base < BUFFER_SIZE {
            let start = self.produced;
            let got = self.raw_read(BUFFER_SIZE - (self.buffer.1 - base))?;
            if got == 0 {
                return Ok(out);
            }
            self.buffer.1 = start + got;
            let take = remaining.min(got);
            out.extend_from_slice(&self.decoded.data[self.buffer.0..self.buffer.0 + take]);
            self.buffer.0 += take;
            remaining -= take;
        }
        Ok(out)
    }
}
