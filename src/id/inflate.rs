//! What a streaming decompressor returns when a buffer is fed to it in small pieces.
//!
//! `FileMagicInfo` of the reference looks into gzip and bzip2 streams by feeding them to the
//! decompressors of Python sixteen bytes at a time until an error occurs or enough output has
//! been collected. The output of a call that fails is lost, so that the result depends on which
//! piece of the input completes which part of the output. A `Trace` records that: for a
//! decompressed stream, how many bytes of input are needed for every part of the output, and
//! where the stream fails or ends. This module has the trace of a gzip stream, as zlib decodes
//! it; `bz2.rs` has the one of a bzip2 stream.

use crate::digest::crc32;

#[derive(Default)]
pub(super) struct Trace {
    pub out: Vec<u8>,
    /// Pairs of a number of input bytes and the length of the output that is available once
    /// that many bytes have been consumed; both ascend.
    pub marks: Vec<(usize, usize)>,
    /// The number of input bytes with which the decompressor fails.
    pub error: Option<usize>,
    /// The number of input bytes with which the stream ends.
    pub end: Option<usize>,
    /// Decoding stops once the input is consumed up to this point: the output is complete.
    limit: Option<usize>,
    maximum: usize,
    chunk: usize,
}

impl Trace {
    pub fn new(chunk: usize, maximum: usize) -> Trace {
        Trace { chunk, maximum, ..Trace::default() }
    }

    /// Records that all output so far is available after `at` bytes of input.
    pub fn mark(&mut self, at: usize) {
        match self.marks.last_mut() {
            Some(last) if last.0 == at => last.1 = self.out.len(),
            _ => self.marks.push((at, self.out.len())),
        }
        if self.limit.is_none() && self.out.len() >= self.maximum {
            // the piece that completes the wanted output is the last one that is looked at
            self.limit = Some(at.div_ceil(self.chunk) * self.chunk);
        }
    }

    /// Whether nothing that is decoded behind `at` bytes of input can change the result.
    pub fn satisfied(&self, at: usize) -> bool {
        self.limit.is_some_and(|limit| at > limit)
    }

    /// The output that is collected from pieces of the input until a piece fails, the stream
    /// has ended (if `stop_at_end`, as the bzip2 decompressor of Python refuses more input), or
    /// the output has reached the wanted size.
    pub fn replay(&self, length: usize, stop_at_end: bool) -> &[u8] {
        let mut collected = 0;
        let mut cursor = 0;
        let mut marks = self.marks.iter().peekable();
        while cursor < length {
            let consumed = (cursor + self.chunk).min(length);
            if self.end.is_some_and(|end| end <= cursor) {
                if stop_at_end {
                    break;
                }
            } else if self.error.is_some_and(|error| error <= consumed) {
                break;
            }
            while let Some((_, size)) = marks.next_if(|(at, _)| *at <= consumed) {
                collected = *size;
            }
            cursor += self.chunk;
            if collected >= self.maximum {
                break;
            }
        }
        &self.out[..collected]
    }
}

struct Bits<'a> {
    data: &'a [u8],
    /// The position in bits.
    pos: usize,
}

/// The input is exhausted.
struct Starved;

enum Stop {
    Starved,
    Invalid,
}

impl From<Starved> for Stop {
    fn from(_: Starved) -> Stop {
        Stop::Starved
    }
}

impl Bits<'_> {
    fn bits(&mut self, count: usize) -> Result<u32, Starved> {
        if self.pos + count > self.data.len() * 8 {
            // zlib consumes all the input that it has before it asks for more
            self.pos = self.data.len() * 8;
            return Err(Starved);
        }
        let mut value = 0u32;
        for k in 0..count {
            let p = self.pos + k;
            value |= ((self.data[p >> 3] >> (p & 7)) as u32 & 1) << k;
        }
        self.pos += count;
        Ok(value)
    }

    /// The number of input bytes that hold everything that was read.
    fn consumed(&self) -> usize {
        self.pos.div_ceil(8)
    }
}

/// A canonical Huffman code: the number of codes of every length, the symbols in the order of
/// their codes, and the length of the longest code.
struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
    max: usize,
}

#[derive(PartialEq)]
enum Kind {
    Codes,
    Lens,
    Dists,
}

impl Huffman {
    /// Builds the code like `inflate_table` of zlib does, which rejects a set of lengths that is
    /// over-subscribed, or incomplete unless it has a single code of one bit.
    fn new(lengths: &[u8], kind: Kind) -> Option<Huffman> {
        let mut count = [0u16; 16];
        for length in lengths {
            count[*length as usize] += 1;
        }
        let max = (1..16).rev().find(|k| count[*k] != 0).unwrap_or(0);
        let mut left = 1i32;
        for length in 1..16 {
            left <<= 1;
            left -= count[length] as i32;
            if left < 0 {
                return None;
            }
        }
        if max != 0 && left > 0 && (kind == Kind::Codes || max != 1) {
            return None;
        }
        let mut offsets = [0u16; 16];
        for length in 1..15 {
            offsets[length + 1] = offsets[length] + count[length];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (index, length) in lengths.iter().enumerate() {
            if *length != 0 {
                symbol[offsets[*length as usize] as usize] = index as u16;
                offsets[*length as usize] += 1;
            }
        }
        count[0] = 0;
        Some(Huffman { count, symbol, max })
    }

    /// Decodes a symbol. Bits that are not the start of any code are invalid as soon as they
    /// are longer than the longest code, which an incomplete code can make happen.
    fn decode(&self, bits: &mut Bits) -> Result<u16, Stop> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for length in 1..=self.max {
            code |= bits.bits(1)? as i32;
            let count = self.count[length] as i32;
            if code - count < first {
                return Ok(self.symbol[(index + (code - first)) as usize]);
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        if self.max == 0 {
            // a code without symbols: zlib needs one bit to see that
            bits.bits(1)?;
        }
        Err(Stop::Invalid)
    }
}

const LENGTH_BASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn codes(bits: &mut Bits, base: usize, trace: &mut Trace, lencode: &Huffman, distcode: &Huffman) -> Result<(), Stop> {
    loop {
        let symbol = lencode.decode(bits)? as usize;
        if symbol < 256 {
            trace.out.push(symbol as u8);
        } else if symbol == 256 {
            return Ok(());
        } else {
            let symbol = symbol - 257;
            if symbol >= 29 {
                return Err(Stop::Invalid);
            }
            let length = LENGTH_BASE[symbol] as usize + bits.bits(LENGTH_EXTRA[symbol] as usize)? as usize;
            let symbol = distcode.decode(bits)? as usize;
            if symbol >= 30 {
                return Err(Stop::Invalid);
            }
            let distance = DIST_BASE[symbol] as usize + bits.bits(DIST_EXTRA[symbol] as usize)? as usize;
            if distance > trace.out.len() {
                return Err(Stop::Invalid);
            }
            let from = trace.out.len() - distance;
            for k in 0..length {
                let byte = trace.out[from + k];
                trace.out.push(byte);
            }
        }
        let at = base + bits.consumed();
        trace.mark(at);
        if trace.satisfied(at) {
            return Err(Stop::Starved);
        }
    }
}

fn dynamic(bits: &mut Bits) -> Result<(Huffman, Huffman), Stop> {
    let nlen = bits.bits(5)? as usize + 257;
    let ndist = bits.bits(5)? as usize + 1;
    let ncode = bits.bits(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err(Stop::Invalid);
    }
    let mut lengths = [0u8; 320];
    for position in ORDER.iter().take(ncode) {
        lengths[*position] = bits.bits(3)? as u8;
    }
    let lencode = Huffman::new(&lengths[..19], Kind::Codes).ok_or(Stop::Invalid)?;
    let mut lengths = [0u8; 320];
    let mut index = 0;
    while index < nlen + ndist {
        let symbol = lencode.decode(bits)?;
        if symbol < 16 {
            lengths[index] = symbol as u8;
            index += 1;
            continue;
        }
        let (value, repeat) = match symbol {
            16 => {
                if index == 0 {
                    return Err(Stop::Invalid);
                }
                (lengths[index - 1], 3 + bits.bits(2)? as usize)
            }
            17 => (0, 3 + bits.bits(3)? as usize),
            _ => (0, 11 + bits.bits(7)? as usize),
        };
        if index + repeat > nlen + ndist {
            return Err(Stop::Invalid);
        }
        for _ in 0..repeat {
            lengths[index] = value;
            index += 1;
        }
    }
    if lengths[256] == 0 {
        return Err(Stop::Invalid);
    }
    let lencode = Huffman::new(&lengths[..nlen], Kind::Lens).ok_or(Stop::Invalid)?;
    let distcode = Huffman::new(&lengths[nlen..nlen + ndist], Kind::Dists).ok_or(Stop::Invalid)?;
    Ok((lencode, distcode))
}

/// Decodes a raw deflate stream that starts at `base` in the input. Returns the offset behind
/// the stream if it ends.
fn inflate(bits: &mut Bits, base: usize, trace: &mut Trace) -> Result<usize, Stop> {
    loop {
        let last = bits.bits(1)? == 1;
        match bits.bits(2)? {
            0 => {
                bits.pos = bits.pos.div_ceil(8) * 8;
                let length = bits.bits(16)?;
                let inverse = bits.bits(16)?;
                if length != inverse ^ 0xFFFF {
                    return Err(Stop::Invalid);
                }
                let start = bits.pos / 8;
                for k in 0..length as usize {
                    let Some(byte) = bits.data.get(start + k) else {
                        bits.pos = bits.data.len() * 8;
                        return Err(Stop::Starved);
                    };
                    trace.out.push(*byte);
                    let at = base + start + k + 1;
                    trace.mark(at);
                    if trace.satisfied(at) {
                        return Err(Stop::Starved);
                    }
                }
                bits.pos += length as usize * 8;
            }
            1 => {
                let mut lengths = [8u8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                let lencode = Huffman::new(&lengths, Kind::Lens).ok_or(Stop::Invalid)?;
                let distcode = Huffman::new(&[5u8; 32], Kind::Dists).ok_or(Stop::Invalid)?;
                codes(bits, base, trace, &lencode, &distcode)?;
            }
            2 => {
                let (lencode, distcode) = dynamic(bits)?;
                codes(bits, base, trace, &lencode, &distcode)?;
            }
            _ => return Err(Stop::Invalid),
        }
        if last {
            return Ok(base + bits.consumed());
        }
    }
}

/// The length of the gzip header at the start of the data; `Stop::Invalid` with the number of
/// bytes at which zlib rejects it is returned as the error.
fn gzip_header(data: &[u8]) -> Result<usize, Option<usize>> {
    let need = |count: usize| if data.len() >= count { Ok(()) } else { Err(None) };
    need(2)?;
    if data[..2] != [0x1F, 0x8B] {
        return Err(Some(2));
    }
    need(4)?;
    let flags = data[3];
    if data[2] != 8 || flags & 0xE0 != 0 {
        return Err(Some(4));
    }
    let mut position = 10;
    need(position)?;
    if flags & 4 != 0 {
        need(position + 2)?;
        position += 2 + u16::from_le_bytes([data[position], data[position + 1]]) as usize;
        need(position)?;
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            let Some(end) = data[position..].iter().position(|b| *b == 0) else { return Err(None) };
            position += end + 1;
        }
    }
    if flags & 2 != 0 {
        need(position + 2)?;
        let stored = u16::from_le_bytes([data[position], data[position + 1]]) as u32;
        if stored != crc32(&data[..position]) & 0xFFFF {
            return Err(Some(position + 2));
        }
        position += 2;
    }
    Ok(position)
}

/// The output of `zlib.decompressobj(16)` when the data is fed to it in pieces of `chunk` bytes
/// until a piece fails or `maximum` bytes have been collected.
pub(super) fn gzip_peek(data: &[u8], chunk: usize, maximum: usize) -> Vec<u8> {
    let mut trace = Trace::new(chunk, maximum);
    match gzip_header(data) {
        Err(error) => trace.error = error,
        Ok(base) => {
            let mut bits = Bits { data: &data[base..], pos: 0 };
            match inflate(&mut bits, base, &mut trace) {
            Err(Stop::Starved) => {}
            // the stream fails where the reader is when it finds the error
            Err(Stop::Invalid) => trace.error = Some(base + bits.consumed()),
            Ok(end) => {
                // the trailer: the checksum of the output and its length
                let field = |at: usize| data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                match field(end) {
                    None => {}
                    Some(sum) if sum != crc32(&trace.out) => trace.error = Some(end + 4),
                    Some(_) => match field(end + 4) {
                        None => {}
                        Some(size) if size != trace.out.len() as u32 => trace.error = Some(end + 8),
                        Some(_) => trace.end = Some(end + 8),
                    },
                }
            }
            }
        }
    }
    trace.replay(data.len(), false).to_vec()
}
