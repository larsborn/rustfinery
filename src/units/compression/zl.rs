//! ZLib: an inflater that behaves like `zlib.decompressobj` of Python, and the unit around it.
//!
//! The unit depends on details of zlib that no decoder library exposes: what a decompressor
//! returns for a stream that ends early, where exactly a stream ends, which window sizes are
//! refused, and how much output exists when an error is found. The inflater here follows the
//! state machine of zlib closely enough to answer these questions the same way.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// ZLib compression and decompression.
#[derive(Default)]
pub struct Zl;

const LENGTH_BASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193,
    12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CODE_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// The sizes of the blocks in which Python collects the output of one call to the decompressor.
/// Each block is filled by one call to `inflate`, which matters for the distance check.
const OUTPUT_BLOCKS: [usize; 17] = [
    32 << 10,
    64 << 10,
    256 << 10,
    1 << 20,
    4 << 20,
    8 << 20,
    16 << 20,
    16 << 20,
    32 << 20,
    32 << 20,
    32 << 20,
    32 << 20,
    64 << 20,
    64 << 20,
    128 << 20,
    128 << 20,
    256 << 20,
];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Codes,
    Lens,
    Dists,
}

#[derive(Default, Clone)]
struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
    /// The code has no or only one symbol; a bit that does not decode is an invalid code.
    incomplete: bool,
}

impl Huffman {
    /// Builds the code like `inflate_table` does and refuses the same sets of lengths.
    fn new(lens: &[u8], kind: Kind) -> Option<Huffman> {
        let mut h = Huffman::default();
        for l in lens {
            h.count[*l as usize] += 1;
        }
        h.count[0] = 0;
        let max = (1..16).rev().find(|l| h.count[*l] != 0).unwrap_or(0);
        if max == 0 {
            h.incomplete = true;
            return Some(h);
        }
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= h.count[len] as i32;
            if left < 0 {
                return None;
            }
        }
        if left > 0 {
            if kind == Kind::Codes || max != 1 {
                return None;
            }
            h.incomplete = true;
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + h.count[len];
        }
        h.symbol = vec![0; lens.len()];
        for (sym, l) in lens.iter().enumerate() {
            if *l != 0 {
                h.symbol[offs[*l as usize] as usize] = sym as u16;
                offs[*l as usize] += 1;
            }
        }
        Some(h)
    }
}

enum Decoded {
    Symbol(u16),
    Invalid,
    Need,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Head,
    Gzip,
    DictId,
    Type,
    StoredLen,
    Stored,
    Codes,
    Match,
    Check,
    Length,
    Done,
}

enum Step {
    Go,
    Need,
    Fail(&'static str),
}

/// What a call to the decompressor ended with.
pub enum Outcome {
    /// The stream is complete.
    Eof,
    /// All available input was used and the stream goes on.
    More,
}

pub struct Inflater<'a> {
    data: &'a [u8],
    /// The number of bytes of the data that the decompressor has been given so far.
    limit: usize,
    /// The position in the data, in bits.
    pos: usize,
    wrap: u8,
    wbits: u32,
    mode: Mode,
    last: bool,
    gzip: bool,
    pub out: Vec<u8>,
    /// Where the output of the current call to `inflate` begins.
    base: usize,
    /// Where the output block ends that the current call to `inflate` fills.
    block_end: usize,
    block_index: usize,
    /// The number of bytes in the window that earlier calls to `inflate` have left.
    whave: usize,
    stored_left: usize,
    match_left: usize,
    match_dist: usize,
    lencode: Huffman,
    distcode: Huffman,
    /// The offset of the first byte after the stream, once it is complete.
    pub end: usize,
}

impl<'a> Inflater<'a> {
    /// Creates a decompressor with the `wbits` argument of `zlib.decompressobj`.
    pub fn new(data: &'a [u8], wbits: i32) -> Inflater<'a> {
        let (wrap, bits) = if wbits < 0 {
            (0u8, (-wbits) as u32)
        } else if wbits & 0x20 != 0 {
            (3, (wbits & 15) as u32)
        } else if wbits & 0x10 != 0 {
            (2, (wbits & 15) as u32)
        } else {
            (1, wbits as u32)
        };
        Inflater {
            data,
            limit: 0,
            pos: 0,
            wrap,
            wbits: bits,
            mode: if wrap == 0 { Mode::Type } else { Mode::Head },
            last: false,
            gzip: false,
            out: Vec::new(),
            base: 0,
            block_end: 0,
            block_index: 0,
            whave: 0,
            stored_left: 0,
            match_left: 0,
            match_dist: 0,
            lencode: Huffman::default(),
            distcode: Huffman::default(),
            end: 0,
        }
    }

    pub fn eof(&self) -> bool {
        self.mode == Mode::Done
    }

    fn have(&self, cursor: usize, bits: usize) -> bool {
        cursor + bits <= self.limit * 8
    }

    fn peek(&self, cursor: usize, bits: usize) -> u32 {
        let mut value = 0u32;
        for k in 0..bits {
            let at = cursor + k;
            value |= (((self.data[at >> 3] >> (at & 7)) & 1) as u32) << k;
        }
        value
    }

    fn decode(&self, code: &Huffman, cursor: &mut usize) -> Decoded {
        let mut value: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            if !self.have(*cursor, 1) {
                return Decoded::Need;
            }
            value |= self.peek(*cursor, 1) as i32;
            *cursor += 1;
            let count = code.count[len] as i32;
            if value - count < first {
                return Decoded::Symbol(code.symbol[(index + (value - first)) as usize]);
            }
            if code.incomplete {
                return Decoded::Invalid;
            }
            index += count;
            first += count;
            first <<= 1;
            value <<= 1;
        }
        Decoded::Invalid
    }

    /// Begins a call to `inflate`: what the previous call has written is now the window.
    fn invocation(&mut self) {
        let wsize = 1usize << self.wbits.clamp(8, 15);
        self.whave = (self.whave + (self.out.len() - self.base)).min(wsize);
        self.base = self.out.len();
    }

    /// Gives the decompressor the data up to the given offset, as one call of the method
    /// `decompress` of a Python decompressor does. On an error, the output of this call is lost.
    pub fn feed(&mut self, limit: usize) -> std::result::Result<Outcome, &'static str> {
        self.limit = limit;
        let start = self.out.len();
        self.invocation();
        self.block_index = 0;
        self.block_end = start + OUTPUT_BLOCKS[0];
        loop {
            if self.out.len() >= self.block_end && self.mode != Mode::Done {
                // The output block is full; Python adds another one and calls inflate again.
                self.block_index += 1;
                let size = OUTPUT_BLOCKS[self.block_index.min(OUTPUT_BLOCKS.len() - 1)];
                self.block_end = self.out.len() + size;
                self.invocation();
            }
            match self.step() {
                Step::Go => {
                    if self.mode == Mode::Done {
                        return Ok(Outcome::Eof);
                    }
                }
                Step::Need => return Ok(Outcome::More),
                Step::Fail(message) => {
                    self.out.truncate(start);
                    return Err(message);
                }
            }
        }
    }

    fn step(&mut self) -> Step {
        match self.mode {
            Mode::Head => self.head(),
            Mode::Gzip => self.gzip_head(),
            Mode::DictId => {
                if !self.have(self.pos, 32) {
                    return Step::Need;
                }
                Step::Fail("a preset dictionary is required")
            }
            Mode::Type => self.block_type(),
            Mode::StoredLen => {
                if !self.have(self.pos, 32) {
                    return Step::Need;
                }
                let len = self.peek(self.pos, 16);
                let inv = self.peek(self.pos + 16, 16);
                if len != (inv ^ 0xFFFF) {
                    return Step::Fail("invalid stored block lengths");
                }
                self.pos += 32;
                self.stored_left = len as usize;
                self.mode = Mode::Stored;
                Step::Go
            }
            Mode::Stored => {
                if self.stored_left == 0 {
                    self.mode = Mode::Type;
                    return Step::Go;
                }
                let at = self.pos / 8;
                let copy = self.stored_left.min(self.limit - at).min(self.block_end - self.out.len());
                if copy == 0 {
                    return Step::Need;
                }
                self.out.extend_from_slice(&self.data[at..at + copy]);
                self.pos += copy * 8;
                self.stored_left -= copy;
                Step::Go
            }
            Mode::Codes => self.symbol(),
            Mode::Match => {
                // A match that was interrupted by the end of the output block: the distance is
                // checked again, now against the window alone.
                if self.match_dist > self.out.len() - self.base && self.match_dist - (self.out.len() - self.base) > self.whave {
                    return Step::Fail("invalid distance too far back");
                }
                self.copy_match();
                Step::Go
            }
            Mode::Check => {
                if self.wrap == 0 {
                    self.finish();
                    return Step::Go;
                }
                if !self.have(self.pos, 32) {
                    return Step::Need;
                }
                let at = self.pos / 8;
                let bytes = [self.data[at], self.data[at + 1], self.data[at + 2], self.data[at + 3]];
                if self.gzip {
                    if u32::from_le_bytes(bytes) != crc32fast::hash(&self.out) {
                        return Step::Fail("incorrect data check");
                    }
                    self.pos += 32;
                    self.mode = Mode::Length;
                } else {
                    if u32::from_be_bytes(bytes) != adler32(&self.out) {
                        return Step::Fail("incorrect data check");
                    }
                    self.pos += 32;
                    self.finish();
                }
                Step::Go
            }
            Mode::Length => {
                if !self.have(self.pos, 32) {
                    return Step::Need;
                }
                if self.peek(self.pos, 32) != self.out.len() as u32 {
                    return Step::Fail("incorrect length check");
                }
                self.pos += 32;
                self.finish();
                Step::Go
            }
            Mode::Done => Step::Go,
        }
    }

    fn finish(&mut self) {
        self.mode = Mode::Done;
        self.end = self.pos / 8;
    }

    fn head(&mut self) -> Step {
        if !self.have(self.pos, 16) {
            return Step::Need;
        }
        let hold = self.peek(self.pos, 16);
        if self.wrap & 2 != 0 && hold == 0x8B1F {
            if self.wbits == 0 {
                self.wbits = 15;
            }
            self.gzip = true;
            self.pos += 16;
            self.mode = Mode::Gzip;
            return Step::Go;
        }
        if self.wrap & 1 == 0 || (((hold & 0xFF) << 8) + (hold >> 8)) % 31 != 0 {
            return Step::Fail("incorrect header check");
        }
        if hold & 15 != 8 {
            return Step::Fail("unknown compression method");
        }
        let len = ((hold >> 4) & 15) + 8;
        if self.wbits == 0 {
            self.wbits = len;
        }
        if len > 15 || len > self.wbits {
            return Step::Fail("invalid window size");
        }
        self.pos += 16;
        self.mode = if hold & 0x2000 != 0 { Mode::DictId } else { Mode::Type };
        Step::Go
    }

    /// The header of a gzip member after its magic number.
    fn gzip_head(&mut self) -> Step {
        let mut at = self.pos / 8;
        if self.limit - at < 2 {
            return Step::Need;
        }
        let flags = self.data[at + 1];
        if self.data[at] != 8 {
            return Step::Fail("unknown compression method");
        }
        if flags & 0xE0 != 0 {
            return Step::Fail("unknown header flags set");
        }
        at += 2;
        // modification time, extra flags and operating system
        if self.limit - at < 6 {
            return Step::Need;
        }
        at += 6;
        if flags & 4 != 0 {
            if self.limit - at < 2 {
                return Step::Need;
            }
            let len = self.data[at] as usize | (self.data[at + 1] as usize) << 8;
            at += 2;
            if self.limit - at < len {
                return Step::Need;
            }
            at += len;
        }
        for flag in [8u8, 16] {
            if flags & flag != 0 {
                match self.data[at..self.limit].iter().position(|b| *b == 0) {
                    Some(k) => at += k + 1,
                    None => return Step::Need,
                }
            }
        }
        if flags & 2 != 0 {
            if self.limit - at < 2 {
                return Step::Need;
            }
            let stored = self.data[at] as u32 | (self.data[at + 1] as u32) << 8;
            if stored != crc32fast::hash(&self.data[..at]) & 0xFFFF {
                return Step::Fail("header crc mismatch");
            }
            at += 2;
        }
        self.pos = at * 8;
        self.mode = Mode::Type;
        Step::Go
    }

    fn block_type(&mut self) -> Step {
        if self.last {
            self.pos = (self.pos + 7) & !7;
            self.mode = Mode::Check;
            return Step::Go;
        }
        if !self.have(self.pos, 3) {
            return Step::Need;
        }
        let last = self.peek(self.pos, 1) != 0;
        match self.peek(self.pos + 1, 2) {
            0 => {
                self.last = last;
                self.pos = (self.pos + 3 + 7) & !7;
                self.mode = Mode::StoredLen;
                Step::Go
            }
            1 => {
                let mut lens = [8u8; 288];
                lens[144..256].fill(9);
                lens[256..280].fill(7);
                self.lencode = Huffman::new(&lens, Kind::Lens).unwrap();
                self.distcode = Huffman::new(&[5u8; 32], Kind::Dists).unwrap();
                self.last = last;
                self.pos += 3;
                self.mode = Mode::Codes;
                Step::Go
            }
            2 => self.table(last),
            _ => Step::Fail("invalid block type"),
        }
    }

    /// The code lengths of a block with dynamic codes; nothing is used up unless all is there.
    fn table(&mut self, last: bool) -> Step {
        let mut c = self.pos + 3;
        if !self.have(c, 14) {
            return Step::Need;
        }
        let nlen = self.peek(c, 5) as usize + 257;
        let ndist = self.peek(c + 5, 5) as usize + 1;
        let ncode = self.peek(c + 10, 4) as usize + 4;
        c += 14;
        if nlen > 286 || ndist > 30 {
            return Step::Fail("too many length or distance symbols");
        }
        let mut lens = [0u8; 19];
        for k in 0..ncode {
            if !self.have(c, 3) {
                return Step::Need;
            }
            lens[CODE_ORDER[k]] = self.peek(c, 3) as u8;
            c += 3;
        }
        let Some(codes) = Huffman::new(&lens, Kind::Codes) else {
            return Step::Fail("invalid code lengths set");
        };
        let mut lens = [0u8; 320];
        let mut have = 0usize;
        while have < nlen + ndist {
            let before = c;
            let symbol = match self.decode(&codes, &mut c) {
                Decoded::Need => return Step::Need,
                Decoded::Symbol(s) => s as usize,
                // An empty code: the table of zlib reads this as a zero of one bit.
                Decoded::Invalid => {
                    c = before + 1;
                    0
                }
            };
            if symbol < 16 {
                lens[have] = symbol as u8;
                have += 1;
                continue;
            }
            let (bits, base) = match symbol {
                16 => (2, 3),
                17 => (3, 3),
                _ => (7, 11),
            };
            if !self.have(c, bits) {
                return Step::Need;
            }
            let mut len = 0u8;
            if symbol == 16 {
                if have == 0 {
                    return Step::Fail("invalid bit length repeat");
                }
                len = lens[have - 1];
            }
            let copy = base + self.peek(c, bits) as usize;
            c += bits;
            if have + copy > nlen + ndist {
                return Step::Fail("invalid bit length repeat");
            }
            for _ in 0..copy {
                lens[have] = len;
                have += 1;
            }
        }
        if lens[256] == 0 {
            return Step::Fail("invalid code -- missing end-of-block");
        }
        let Some(lencode) = Huffman::new(&lens[..nlen], Kind::Lens) else {
            return Step::Fail("invalid literal/lengths set");
        };
        let Some(distcode) = Huffman::new(&lens[nlen..nlen + ndist], Kind::Dists) else {
            return Step::Fail("invalid distances set");
        };
        self.lencode = lencode;
        self.distcode = distcode;
        self.last = last;
        self.pos = c;
        self.mode = Mode::Codes;
        Step::Go
    }

    /// Decodes one literal, one match or the end of the block.
    fn symbol(&mut self) -> Step {
        let mut c = self.pos;
        let symbol = match self.decode(&self.lencode, &mut c) {
            Decoded::Need => return Step::Need,
            Decoded::Invalid => return Step::Fail("invalid literal/length code"),
            Decoded::Symbol(s) => s as usize,
        };
        if symbol < 256 {
            self.out.push(symbol as u8);
            self.pos = c;
            return Step::Go;
        }
        if symbol == 256 {
            self.pos = c;
            self.mode = Mode::Type;
            return Step::Go;
        }
        if symbol > 285 {
            return Step::Fail("invalid literal/length code");
        }
        let extra = LENGTH_EXTRA[symbol - 257] as usize;
        if !self.have(c, extra) {
            return Step::Need;
        }
        let length = LENGTH_BASE[symbol - 257] as usize + self.peek(c, extra) as usize;
        c += extra;
        let symbol = match self.decode(&self.distcode, &mut c) {
            Decoded::Need => return Step::Need,
            Decoded::Invalid => return Step::Fail("invalid distance code"),
            Decoded::Symbol(s) => s as usize,
        };
        if symbol > 29 {
            return Step::Fail("invalid distance code");
        }
        let extra = DIST_EXTRA[symbol] as usize;
        if !self.have(c, extra) {
            return Step::Need;
        }
        let dist = DIST_BASE[symbol] as usize + self.peek(c, extra) as usize;
        c += extra;
        let written = self.out.len() - self.base;
        if dist > written && dist - written > self.whave {
            return Step::Fail("invalid distance too far back");
        }
        self.pos = c;
        self.match_left = length;
        self.match_dist = dist;
        self.copy_match();
        Step::Go
    }

    fn copy_match(&mut self) {
        let copy = self.match_left.min(self.block_end - self.out.len());
        let from = self.out.len() - self.match_dist;
        for k in 0..copy {
            let b = self.out[from + k];
            self.out.push(b);
        }
        self.match_left -= copy;
        self.mode = if self.match_left > 0 { Mode::Match } else { Mode::Codes };
    }
}

pub fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for chunk in data.chunks(5552) {
        for byte in chunk {
            a += *byte as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

fn zlib_error(message: &str) -> Error {
    Error::Value(format!("Error -3 while decompressing data: {}", message))
}

/// Decompresses one stream from the start of the data with the given mode, feeding the
/// decompressor in pieces of the given size. Returns the output and where the stream ends.
pub fn decompress_data(data: &[u8], mode: i32, step: usize) -> Result<(Vec<u8>, usize)> {
    let mut zl = Inflater::new(data, mode);
    let mut memory = 0usize;
    let mut result = 0usize;
    while !zl.eof() {
        let read = step.min(data.len() - memory);
        match zl.feed(memory + read) {
            Err(message) => {
                if result == 0 {
                    return Err(zlib_error(message));
                }
                let mut partial = std::mem::take(&mut zl.out);
                partial.truncate(result);
                return Err(Error::Partial { message: format!("Error -3 while decompressing data: {}", message), partial });
            }
            Ok(Outcome::Eof) => {
                result = zl.out.len();
                memory = zl.end.max(memory);
            }
            Ok(Outcome::More) => {
                result = zl.out.len();
                if read == 0 {
                    break;
                }
                memory += read;
            }
        }
    }
    Ok((zl.out, memory))
}

fn size_repr(size: usize) -> String {
    let mut value = size as f64;
    let mut unit = "kB";
    value /= 1000.0;
    for next in ["MB", "GB", "TB"] {
        if value < 1000.0 {
            break;
        }
        value /= 1000.0;
        unit = next;
    }
    format!("{:06.3} {}", value, unit)
}

// ---------------------------------------------------------------------------------------------
// compression
// ---------------------------------------------------------------------------------------------

struct BitWriter {
    out: Vec<u8>,
    buffer: u64,
    count: u32,
}

impl BitWriter {
    fn put(&mut self, value: u32, bits: u32) {
        self.buffer |= (value as u64) << self.count;
        self.count += bits;
        while self.count >= 8 {
            self.out.push(self.buffer as u8);
            self.buffer >>= 8;
            self.count -= 8;
        }
    }

    /// Writes a Huffman code, which is stored with its most significant bit first.
    fn code(&mut self, code: u32, bits: u32) {
        self.put(code.reverse_bits() >> (32 - bits), bits);
    }

    fn literal(&mut self, value: usize) {
        match value {
            0..=143 => self.code(0x30 + value as u32, 8),
            144..=255 => self.code(0x190 + (value as u32 - 144), 9),
            256..=279 => self.code(value as u32 - 256, 7),
            _ => self.code(0xC0 + (value as u32 - 280), 8),
        }
    }
}

fn deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    let mut blocks = data.chunks(0xFFFF).peekable();
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xFF, 0xFF]);
    }
    while let Some(block) = blocks.next() {
        out.push(blocks.peek().is_none() as u8);
        out.extend_from_slice(&(block.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(block.len() as u16)).to_le_bytes());
        out.extend_from_slice(block);
    }
    out
}

/// A simple deflate compressor whose matches stay within the given window, for the window
/// sizes that the deflate library in use cannot be limited to. It writes one block with the
/// fixed codes.
fn deflate_window(data: &[u8], wbits: u32, level: u32) -> Vec<u8> {
    const HASH_BITS: u32 = 15;
    let max_dist = (1usize << wbits) - 262;
    let max_chain = 4usize << level.min(8);
    let mut w = BitWriter { out: Vec::new(), buffer: 0, count: 0 };
    w.put(1, 1);
    w.put(1, 2);
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; data.len()];
    let hash = |p: usize| {
        let v = (data[p] as u32) | (data[p + 1] as u32) << 8 | (data[p + 2] as u32) << 16;
        (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
    };
    let insert = |p: usize, head: &mut Vec<usize>, prev: &mut Vec<usize>| {
        if p + 3 <= data.len() {
            let h = hash(p);
            prev[p] = head[h];
            head[h] = p;
        }
    };
    let mut p = 0usize;
    while p < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if p + 3 <= data.len() {
            let limit = (data.len() - p).min(258);
            let mut candidate = head[hash(p)];
            let mut chain = max_chain;
            while candidate != usize::MAX && p - candidate <= max_dist && chain > 0 {
                let mut len = 0usize;
                while len < limit && data[candidate + len] == data[p + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_dist = p - candidate;
                    if len == limit {
                        break;
                    }
                }
                candidate = prev[candidate];
                chain -= 1;
            }
        }
        if best_len >= 3 {
            let ls = (0..29).rev().find(|k| LENGTH_BASE[*k] as usize <= best_len).unwrap();
            w.literal(257 + ls);
            w.put((best_len - LENGTH_BASE[ls] as usize) as u32, LENGTH_EXTRA[ls] as u32);
            let ds = (0..30).rev().find(|k| DIST_BASE[*k] as usize <= best_dist).unwrap();
            w.code(ds as u32, 5);
            w.put((best_dist - DIST_BASE[ds] as usize) as u32, DIST_EXTRA[ds] as u32);
            for k in 0..best_len {
                insert(p + k, &mut head, &mut prev);
            }
            p += best_len;
        } else {
            w.literal(data[p] as usize);
            insert(p, &mut head, &mut prev);
            p += 1;
        }
    }
    w.literal(256);
    if w.count > 0 {
        w.put(0, 8 - w.count);
    }
    w.out
}

impl Unit for Zl {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if args.flag("zlib_header") && args.flag("gzip_header") {
            return Err(Error::Value("You can only specify one header type (ZLIB or GZIP).".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let window = args.i64("window")? as i32;
        let data = &data.data[..];
        if data.is_empty() {
            // The reference indexes the empty input, see PYTHON_BUGS.md.
            return Err(Error::Index("bytearray index out of range".into()));
        }
        let mut modes = if data[0] == 0x78 || data.starts_with(&[0x1F, 0x8B]) || args.flag("zlib_header") || args.flag("gzip_header") {
            vec![window | 0x20, -window]
        } else {
            vec![-window, window | 0x20]
        };
        modes.extend([0x10 | window, 0]);
        let step = if args.generic.lenient > 0 { 32 } else { data.len() };
        let mut view = 0usize;
        let mut rest;
        let mut count = 0;
        loop {
            // The first of the modes that works is used; when none does, the first error counts.
            let mut error = None;
            let mut found = None;
            for mode in &modes {
                match decompress_data(&data[view..], *mode, step) {
                    Ok((output, end)) => {
                        found = Some((*mode, output, view + end));
                        break;
                    }
                    Err(e) => {
                        error.get_or_insert(e);
                    }
                }
            }
            let Some((mode, output, end)) = found else {
                if count > 0 {
                    rest = view;
                    break;
                }
                return Err(error.unwrap_or_else(|| Error::Value("Could not detect any zlib stream.".into())));
            };
            out.emit(output);
            count += 1;
            modes = vec![mode];
            rest = end;
            if rest >= data.len() || rest == view {
                break;
            }
            view = rest;
        }
        if rest < data.len() {
            let tail = data[rest..].to_vec();
            return Err(Error::Partial { message: format!("{} excess data after compressed stream", size_repr(tail.len())), partial: tail });
        }
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let window = args.i64("window")? as u32;
        let level = args.i64("level")? as u32;
        let zlib = args.flag("zlib_header");
        let gzip = args.flag("gzip_header");
        if !(8..=15).contains(&window) || level > 9 || (window == 8 && !zlib) {
            return Err(Error::Value("Invalid initialization option".into()));
        }
        // Like zlib, which does not support a window of 256 bytes.
        let wbits = window.max(9);
        let data = &data.data[..];
        let body = if level == 0 {
            deflate_stored(data)
        } else if wbits == 15 {
            miniz_oxide::deflate::compress_to_vec(data, level as u8)
        } else {
            deflate_window(data, wbits, level)
        };
        let mut result = Vec::with_capacity(body.len() + 18);
        if zlib {
            let flags = match level {
                0 | 1 => 0u32,
                2..=5 => 1,
                6 => 2,
                _ => 3,
            };
            let mut header = (8 + ((wbits - 8) << 4)) << 8 | flags << 6;
            header += 31 - header % 31;
            result.extend_from_slice(&(header as u16).to_be_bytes());
            result.extend_from_slice(&body);
            result.extend_from_slice(&adler32(data).to_be_bytes());
        } else if gzip {
            let xfl = match level {
                9 => 2,
                0 | 1 => 4,
                _ => 0,
            };
            result.extend_from_slice(&[0x1F, 0x8B, 8, 0, 0, 0, 0, 0, xfl, 10]);
            result.extend_from_slice(&body);
            result.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
            result.extend_from_slice(&(data.len() as u32).to_le_bytes());
        } else {
            result = body;
        }
        out.emit(result);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        for signature in [[0x1F, 0x8B], [0x78, 0x01], [0x78, 0x9C], [0x78, 0xDA]] {
            if data.starts_with(&signature) {
                return Some(true);
            }
        }
        None
    }
}
