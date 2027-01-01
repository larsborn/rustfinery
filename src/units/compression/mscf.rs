//! The Microsoft Compression Format (MSZIP, XPRESS, XPRESS with Huffman, LZMS): a port of
//! `refinery.units.compression.mscf` and of `refinery.lib.fast.xpress`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::lzms::{lzms_decompress, make_huffman_decode_table, DECODE_TABLE_LENGTH_MASK, DECODE_TABLE_SYMBOL_SHIFT};

const XPRESS_NUM_CHARS: usize = 256;
const XPRESS_NUM_SYMBOLS: usize = 512;
const XPRESS_MAX_CODEWORD_LEN: i32 = 15;
const XPRESS_MIN_MATCH_LEN: i64 = 3;
const XPRESS_TABLEBITS: i32 = 11;
const XPRESS_END_OF_DATA: usize = 256;

const COMPRESS_MAX_CHUNK: u32 = 0x4000000;
const SIGNATURE: &[u8] = b"\x0A\x51\xE5\xC0";

/// A replay longer than this is refused; the reference would try to allocate the memory.
const MAX_REPLAY: i64 = 1 << 31;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Mszip = 2,
    Xpress = 3,
    XpressHuff = 4,
    Lzms = 5,
}

impl Mode {
    pub fn from_code(code: u8) -> Option<Mode> {
        Some(match code {
            2 => Mode::Mszip,
            3 => Mode::Xpress,
            4 => Mode::XpressHuff,
            5 => Mode::Lzms,
            _ => return None,
        })
    }

    pub fn from_name(name: &str) -> Option<Mode> {
        Some(match name.to_ascii_lowercase().replace('_', "-").as_str() {
            "mszip" | "2" => Mode::Mszip,
            "xpress" | "3" => Mode::Xpress,
            "xpress-huff" | "4" => Mode::XpressHuff,
            "lzms" | "5" => Mode::Lzms,
            _ => return None,
        })
    }
}

fn replay(out: &mut Vec<u8>, offset: usize, length: i64) -> Result<()> {
    if length > MAX_REPLAY {
        return Err(Error::Value("out of memory".into()));
    }
    let start = out.len() - offset;
    out.reserve(length as usize);
    for k in 0..length as usize {
        let b = out[start + k];
        out.push(b);
    }
    Ok(())
}

/// XPRESS (plain) decompression. The `target` is the exact output size; without it, the
/// decompression continues until the input ends.
pub fn xpress_decompress(src: &[u8], target: Option<usize>) -> Result<Vec<u8>> {
    let end = src.len();
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut flags: u32 = 0;
    let mut flag_cnt = 0;
    let mut nibble_cache: Option<i64> = None;

    while pos < end || flag_cnt > 0 {
        if Some(out.len()) == target {
            break;
        }
        if flag_cnt == 0 {
            if pos + 3 >= end {
                break;
            }
            flags = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
            pos += 4;
            flag_cnt = 32;
        }
        let is_match = flags >> 31 != 0;
        flags <<= 1;
        flag_cnt -= 1;
        if !is_match {
            if pos >= end {
                break;
            }
            out.push(src[pos]);
            pos += 1;
            continue;
        }
        if pos + 1 >= end {
            break;
        }
        let val = u16::from_le_bytes([src[pos], src[pos + 1]]) as usize;
        pos += 2;
        let offset = (val >> 3) + 1;
        let mut length = (val & 7) as i64;
        if length == 7 {
            if let Some(cached) = nibble_cache.take() {
                length = cached;
            } else {
                if pos >= end {
                    break;
                }
                let pair = src[pos] as i64;
                pos += 1;
                nibble_cache = Some(pair >> 4);
                length = pair & 0xF;
            }
            if length == 15 {
                if pos >= end {
                    break;
                }
                length = src[pos] as i64;
                pos += 1;
                if length == 0xFF {
                    if pos + 1 >= end {
                        break;
                    }
                    length = u16::from_le_bytes([src[pos], src[pos + 1]]) as i64;
                    pos += 2;
                    if length == 0 {
                        if pos + 3 >= end {
                            break;
                        }
                        length = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]) as i64;
                        pos += 4;
                    }
                    length -= 22;
                    if length < 0 {
                        return Err(Error::Value("Invalid match length".into()));
                    }
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        if let Some(size) = target {
            if length > (size - out.len()) as i64 {
                return Err(Error::Value(format!("A match of length {} runs past the output size {}.", length, size)));
            }
        }
        if offset > out.len() {
            return Err(Error::Value("offset exceeds output".into()));
        }
        replay(&mut out, offset, length)?;
    }
    Ok(out)
}

/// XPRESS with Huffman decompression. The `target` is the exact output size; without it, the
/// stream ends with the end-of-data symbol 256, after which the input holds only zero bits.
/// Input that ends before it, or that cannot be decoded after some output, is a partial result.
pub fn xpress_huffman_decompress(src: &[u8], target: Option<usize>, max_chunk_size: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    match xpress_huffman(src, target, max_chunk_size, &mut out) {
        Ok(()) => Ok(out),
        Err(error @ Error::Partial { .. }) => Err(error),
        Err(error) => {
            if target.is_some() || out.is_empty() {
                Err(error)
            } else {
                Err(Error::Partial { message: format!("Decoding failed after {} bytes: {}", out.len(), error), partial: out })
            }
        }
    }
}

fn xpress_huffman(src: &[u8], target: Option<usize>, max_chunk_size: usize, out: &mut Vec<u8>) -> Result<()> {
    let end = src.len();
    let size_known = target.is_some();
    let mut data_end = end;
    if !size_known {
        while data_end > 0 && src[data_end - 1] == 0 {
            data_end -= 1;
        }
    }
    let mut pos = 0usize;
    let no_end = |out: &Vec<u8>| Error::Partial { message: "The input ended before the end-of-data symbol.".into(), partial: out.clone() };
    let tablebits = XPRESS_TABLEBITS as u32;

    while pos < end {
        if XPRESS_NUM_SYMBOLS / 2 > end - pos {
            if !size_known {
                break;
            }
            return Err(Error::Index(format!(
                "There are only {} bytes remaining, but at least {} are required for a Huffman table.",
                end - pos,
                XPRESS_NUM_SYMBOLS / 2
            )));
        }
        let mut table_data = [0u8; XPRESS_NUM_SYMBOLS];
        for (i, slot) in table_data.iter_mut().enumerate() {
            *slot = (src[pos + i / 2] >> (4 * (i & 1))) & 0xF;
        }
        if table_data.iter().all(|b| *b == 0) {
            return Err(Error::Value("The Huffman code of a block has no codewords.".into()));
        }
        pos += XPRESS_NUM_SYMBOLS / 2;
        let decode_table = make_huffman_decode_table(&table_data, XPRESS_TABLEBITS as usize, XPRESS_MAX_CODEWORD_LEN as usize)?;
        let lookup = |index: usize| decode_table.get(index).copied().unwrap_or(0) as u32;

        let limit = out.len() + max_chunk_size;
        let mut last_block = false;
        let mut bit_buf: u64 = 0;
        let mut bit_cnt: i32 = 0;

        macro_rules! fill {
            ($need:expr) => {
                if bit_cnt < $need && pos + 1 < end {
                    bit_buf = (bit_buf << 16) | src[pos] as u64 | ((src[pos + 1] as u64) << 8);
                    bit_cnt += 16;
                    pos += 2;
                }
            };
        }

        loop {
            if Some(out.len()) == target {
                return Ok(());
            }
            if out.len() >= limit && !last_block {
                let next_block = if bit_cnt < 16 && pos + 1 < end { pos + 2 } else { pos };
                if !size_known && (next_block >= data_end || end - next_block < XPRESS_NUM_SYMBOLS / 2) {
                    last_block = true;
                } else {
                    pos = next_block;
                    break;
                }
            }
            fill!(XPRESS_MAX_CODEWORD_LEN);
            if bit_cnt < XPRESS_TABLEBITS {
                break;
            }
            let only_zero_bits_remain = !size_known && pos >= data_end && bit_buf & ((1u64 << bit_cnt) - 1) == 0;

            let top_bits = bit_buf >> (bit_cnt - XPRESS_TABLEBITS);
            let mut entry = lookup((top_bits & ((1 << tablebits) - 1)) as usize);
            let mut sym = (entry >> DECODE_TABLE_SYMBOL_SHIFT) as usize;
            let mut length = (entry & DECODE_TABLE_LENGTH_MASK) as i32;

            if entry >= (1 << (tablebits + DECODE_TABLE_SYMBOL_SHIFT)) {
                bit_cnt -= XPRESS_TABLEBITS;
                fill!(XPRESS_MAX_CODEWORD_LEN);
                if bit_cnt < length {
                    break;
                }
                let top_bits = bit_buf >> (bit_cnt - length);
                entry = lookup(sym + (top_bits & ((1u64 << length) - 1)) as usize);
                sym = (entry >> DECODE_TABLE_SYMBOL_SHIFT) as usize;
                length = (entry & DECODE_TABLE_LENGTH_MASK) as i32;
            }
            bit_cnt -= length;
            if bit_cnt < 0 {
                // Cannot happen with a complete code; the reference would read out of bounds.
                break;
            }

            if only_zero_bits_remain && sym != XPRESS_END_OF_DATA {
                return Err(no_end(out));
            }
            if sym < XPRESS_NUM_CHARS {
                out.push(sym as u8);
                continue;
            }
            if sym == XPRESS_END_OF_DATA && !size_known && pos >= data_end && bit_buf & ((1u64 << bit_cnt) - 1) == 0 {
                return Ok(());
            }
            let mut match_length = (sym & 0xF) as i64;
            let offsetlog = ((sym >> 4) & 0xF) as i32;
            fill!(16);
            if bit_cnt < offsetlog {
                break;
            }
            let offset;
            if offsetlog > 0 {
                let top_bits = bit_buf >> (bit_cnt - offsetlog);
                offset = (1usize << offsetlog) | (top_bits & ((1u64 << offsetlog) - 1)) as usize;
                bit_cnt -= offsetlog;
            } else {
                offset = 1;
            }
            if match_length == 0xF {
                if pos >= end {
                    break;
                }
                let nudge = src[pos] as i64;
                pos += 1;
                if nudge < 0xFF {
                    match_length += nudge;
                } else {
                    if pos + 1 >= end {
                        break;
                    }
                    match_length = u16::from_le_bytes([src[pos], src[pos + 1]]) as i64;
                    pos += 2;
                    if match_length == 0 {
                        if pos + 3 >= end {
                            break;
                        }
                        match_length = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]) as i64;
                        pos += 4;
                    }
                }
            }
            match_length += XPRESS_MIN_MATCH_LEN;
            if let Some(size) = target {
                if match_length > (size - out.len()) as i64 {
                    return Err(Error::Value(format!("A match of length {} runs past the output size {}.", match_length, size)));
                }
            }
            if offset > out.len() {
                return Err(Error::Value("offset exceeds output".into()));
            }
            replay(out, offset, match_length)?;
        }
    }
    if !size_known {
        return Err(no_end(out));
    }
    Ok(())
}

/// A raw DEFLATE decoder that behaves like `zlib.decompressobj(-15, zdict=...)`: it returns
/// what could be decoded when the input ends early, ignores what follows the final block, and
/// fails on invalid data.
pub mod inflate {
    use crate::error::{Error, Result};

    struct Bits<'a> {
        src: &'a [u8],
        pos: usize,
        hold: u64,
        bits: u32,
    }

    impl<'a> Bits<'a> {
        fn fill(&mut self) {
            while self.bits <= 56 && self.pos < self.src.len() {
                self.hold |= (self.src[self.pos] as u64) << self.bits;
                self.pos += 1;
                self.bits += 8;
            }
        }

        /// Reads `n` bits; `None` when the input does not have them.
        fn read(&mut self, n: u32) -> Option<u32> {
            if self.bits < n {
                self.fill();
                if self.bits < n {
                    return None;
                }
            }
            let value = (self.hold & ((1u64 << n) - 1)) as u32;
            self.hold >>= n;
            self.bits -= n;
            Some(value)
        }
    }

    enum Sym {
        Value(u16),
        /// The input ended inside the code.
        Short,
        /// The bits are not a codeword of an incomplete code.
        Invalid,
    }

    struct Code {
        counts: [u16; 16],
        symbols: Vec<u16>,
    }

    impl Code {
        /// Builds a canonical code. An incomplete code is accepted only where zlib accepts it:
        /// a length or distance code with at most one codeword of one bit.
        fn new(lengths: &[u8], is_code_lengths: bool) -> Option<Code> {
            let mut counts = [0u16; 16];
            for &l in lengths {
                counts[l as usize] += 1;
            }
            let max = (1..16).rev().find(|&l| counts[l] != 0).unwrap_or(0);
            let mut left: i32 = 1;
            for len in 1..16 {
                left <<= 1;
                left -= counts[len] as i32;
                if left < 0 {
                    return None;
                }
            }
            if max != 0 && left > 0 && (is_code_lengths || max != 1) {
                return None;
            }
            let mut offsets = [0u16; 16];
            for len in 1..15 {
                offsets[len + 1] = offsets[len] + counts[len];
            }
            let mut symbols = vec![0u16; lengths.len()];
            for (sym, &l) in lengths.iter().enumerate() {
                if l != 0 {
                    symbols[offsets[l as usize] as usize] = sym as u16;
                    offsets[l as usize] += 1;
                }
            }
            counts[0] = 0;
            if max == 0 && is_code_lengths {
                symbols.clear();
            }
            Some(Code { counts, symbols })
        }

        fn decode(&self, bits: &mut Bits) -> Sym {
            bits.fill();
            if self.symbols.is_empty() {
                // zlib decodes a code without codewords as the symbol 0 of one bit; this only
                // has an effect for the code length code.
                return match bits.read(1) {
                    Some(_) => Sym::Value(0),
                    None => Sym::Short,
                };
            }
            let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
            let mut hold = bits.hold;
            for len in 1..16u32 {
                if bits.bits < len {
                    return Sym::Short;
                }
                code |= (hold & 1) as i32;
                hold >>= 1;
                let count = self.counts[len as usize] as i32;
                if code - count < first {
                    bits.hold >>= len;
                    bits.bits -= len;
                    return Sym::Value(self.symbols[(index + (code - first)) as usize]);
                }
                index += count;
                first += count;
                first <<= 1;
                code <<= 1;
            }
            Sym::Invalid
        }
    }

    const LENGTH_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    fn bad(message: &str) -> Error {
        Error::Value(format!("Error -3 while decompressing data: {}", message))
    }

    /// Appends the decoded data to `out`. The dictionary is what precedes the output.
    pub fn inflate_raw(src: &[u8], dict: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let dict = &dict[dict.len().saturating_sub(32768)..];
        let start = out.len();
        let mut bits = Bits { src, pos: 0, hold: 0, bits: 0 };
        loop {
            let Some(header) = bits.read(3) else { return Ok(()) };
            let last = header & 1 != 0;
            match header >> 1 {
                0 => {
                    let drop = bits.bits % 8;
                    bits.read(drop);
                    let Some(lens) = bits.read(32) else { return Ok(()) };
                    if (lens & 0xFFFF) != ((lens >> 16) ^ 0xFFFF) {
                        return Err(bad("invalid stored block lengths"));
                    }
                    let mut length = (lens & 0xFFFF) as usize;
                    while length > 0 {
                        let Some(b) = bits.read(8) else { return Ok(()) };
                        out.push(b as u8);
                        length -= 1;
                    }
                }
                kind @ (1 | 2) => {
                    let (lencode, distcode);
                    if kind == 1 {
                        let mut lengths = [8u8; 288];
                        lengths[144..256].fill(9);
                        lengths[256..280].fill(7);
                        lencode = Code::new(&lengths, false).unwrap();
                        distcode = Code { counts: { let mut c = [0u16; 16]; c[5] = 32; c }, symbols: (0..32).collect() };
                    } else {
                        let Some(counts) = bits.read(14) else { return Ok(()) };
                        let nlen = (counts & 31) as usize + 257;
                        let ndist = ((counts >> 5) & 31) as usize + 1;
                        let ncode = ((counts >> 10) & 15) as usize + 4;
                        if nlen > 286 || ndist > 30 {
                            return Err(bad("too many length or distance symbols"));
                        }
                        let mut lengths = [0u8; 320];
                        for &slot in ORDER.iter().take(ncode) {
                            let Some(l) = bits.read(3) else { return Ok(()) };
                            lengths[slot] = l as u8;
                        }
                        let Some(code) = Code::new(&lengths[..19], true) else {
                            return Err(bad("invalid code lengths set"));
                        };
                        lengths = [0u8; 320];
                        let mut have = 0usize;
                        while have < nlen + ndist {
                            let sym = match code.decode(&mut bits) {
                                Sym::Value(sym) => sym,
                                Sym::Short => return Ok(()),
                                Sym::Invalid => return Err(bad("invalid bit length repeat")),
                            };
                            if sym < 16 {
                                lengths[have] = sym as u8;
                                have += 1;
                                continue;
                            }
                            let (extra, base, value) = match sym {
                                16 => {
                                    if have == 0 {
                                        return Err(bad("invalid bit length repeat"));
                                    }
                                    (2, 3, lengths[have - 1])
                                }
                                17 => (3, 3, 0),
                                _ => (7, 11, 0),
                            };
                            let Some(repeat) = bits.read(extra) else { return Ok(()) };
                            let repeat = base + repeat as usize;
                            if have + repeat > nlen + ndist {
                                return Err(bad("invalid bit length repeat"));
                            }
                            lengths[have..have + repeat].fill(value);
                            have += repeat;
                        }
                        if lengths[256] == 0 {
                            return Err(bad("invalid code -- missing end-of-block"));
                        }
                        let Some(l) = Code::new(&lengths[..nlen], false) else {
                            return Err(bad("invalid literal/lengths set"));
                        };
                        let Some(d) = Code::new(&lengths[nlen..nlen + ndist], false) else {
                            return Err(bad("invalid distances set"));
                        };
                        lencode = l;
                        distcode = d;
                    }
                    loop {
                        let sym = match lencode.decode(&mut bits) {
                            Sym::Value(sym) => sym as usize,
                            Sym::Short => return Ok(()),
                            Sym::Invalid => return Err(bad("invalid literal/length code")),
                        };
                        if sym < 256 {
                            out.push(sym as u8);
                            continue;
                        }
                        if sym == 256 {
                            break;
                        }
                        if sym > 285 {
                            return Err(bad("invalid literal/length code"));
                        }
                        macro_rules! need {
                            ($value:expr) => {
                                match $value {
                                    Some(value) => value,
                                    None => return Ok(()),
                                }
                            };
                        }
                        let length = LENGTH_BASE[sym - 257] as usize + need!(bits.read(LENGTH_EXTRA[sym - 257] as u32)) as usize;
                        let dsym = match distcode.decode(&mut bits) {
                            Sym::Value(sym) => sym as usize,
                            Sym::Short => return Ok(()),
                            Sym::Invalid => return Err(bad("invalid distance code")),
                        };
                        if dsym > 29 {
                            return Err(bad("invalid distance code"));
                        }
                        let dist = DIST_BASE[dsym] as usize + need!(bits.read(DIST_EXTRA[dsym] as u32)) as usize;
                        let produced = out.len() - start;
                        if dist > produced + dict.len() {
                            return Err(bad("invalid distance too far back"));
                        }
                        for _ in 0..length {
                            let produced = out.len() - start;
                            let b = if dist > produced { dict[dict.len() - (dist - produced)] } else { out[out.len() - dist] };
                            out.push(b);
                        }
                    }
                }
                _ => return Err(bad("invalid block type")),
            }
            if last {
                return Ok(());
            }
        }
    }
}

fn decompress_lzms(src: &[u8], out: &mut Vec<u8>, target: Option<usize>) -> Result<()> {
    if src.len() < 4 || src.len() & 1 != 0 {
        return Err(Error::Value("Invalid Input for LZMS.".into()));
    }
    // The size of a raw stream is a guess that rarely holds; see PYTHON_BUGS.md.
    let target = target.unwrap_or(src.len() * 16);
    out.extend(lzms_decompress(src, target)?);
    Ok(())
}

fn decompress_mszip(src: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let header = &src[..src.len().min(2)];
    if header != b"CK" {
        return Err(Error::Value(format!("chunk did not begin with CK header, got {:?} instead", String::from_utf8_lossy(header))));
    }
    let dict = out.clone();
    inflate::inflate_raw(&src[2..], &dict, out)
}

/// Decompresses one chunk (or a raw stream, when there is no `target`) and appends the result
/// to `out`, which already holds what the previous chunks produced.
pub fn decompress_chunk(mode: Mode, src: &[u8], out: &mut Vec<u8>, target: Option<usize>) -> Result<()> {
    match mode {
        Mode::Mszip => decompress_mszip(src, out),
        Mode::Lzms => decompress_lzms(src, out, target),
        Mode::Xpress => {
            out.extend(xpress_decompress(src, target)?);
            Ok(())
        }
        Mode::XpressHuff => {
            out.extend(xpress_huffman_decompress(src, target, 0x10000)?);
            Ok(())
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read(&mut self, n: usize) -> &'a [u8] {
        let end = self.pos.saturating_add(n).min(self.data.len());
        let result = &self.data[self.pos..end];
        self.pos = end;
        result
    }

    fn exact(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.data.len() - self.pos < n {
            return Err(Error::Value("the input ended unexpectedly".into()));
        }
        Ok(self.read(n))
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.exact(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.exact(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// What the unit `mscf` does: `mode` is the manually selected algorithm, if any.
pub fn mscf_decompress(data: &[u8], mode: Option<Mode>) -> Result<Vec<u8>> {
    let mut mode = mode;
    let mut reader = Reader { data, pos: 0 };
    let mut writer: Vec<u8> = Vec::new();
    let magic = reader.read(4);
    if magic != SIGNATURE {
        if let Some(mode) = mode {
            decompress_chunk(mode, data, &mut writer, None)?;
            return Ok(writer);
        }
    }
    let _header_size = reader.u16()?;
    let _crc32byte = reader.u8()?;
    let mode_code = reader.u8()?;
    match Mode::from_code(mode_code) {
        None => {
            if mode.is_none() {
                return Err(Error::Value(format!("header contains unknown compression type code {}", mode_code)));
            }
        }
        Some(header_mode) => {
            if mode.is_none() {
                mode = Some(header_mode);
            }
        }
    }
    let mode = mode.unwrap();
    let final_size = reader.u32()? as usize;
    let _unknown_1 = reader.u32()?;
    let chunk_size = reader.u32()?;
    let _unknown_2 = reader.u32()?;
    if chunk_size > COMPRESS_MAX_CHUNK {
        return Err(Error::Value("the header chunk size is greater than the maximum value".into()));
    }
    while writer.len() < final_size {
        let src_size = reader.u32()? as usize;
        let src_data = reader.read(src_size);
        if src_data.len() != src_size {
            return Err(Error::Index(format!("Attempted to read {} bytes, but got only {}.", src_size, src_data.len())));
        }
        if src_size + writer.len() == final_size {
            writer.extend_from_slice(src_data);
            break;
        }
        let start = writer.len();
        let target = (chunk_size as usize).min(final_size - writer.len());
        decompress_chunk(mode, src_data, &mut writer, Some(target))?;
        let written = writer.len() - start;
        if written != target {
            // The message names the chunk size like the reference does; see PYTHON_BUGS.md.
            return Err(Error::Value(format!("decompressed output had unexpected size {} instead of {}", written, chunk_size)));
        }
    }
    Ok(writer)
}

/// Decompress data using the Microsoft Compression Format (MSZIP, XPRESS, LZMS).
#[derive(Default)]
pub struct Mscf;

impl Unit for Mscf {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mode = match args.opt_str("mode")? {
            None => None,
            Some(name) => Some(Mode::from_name(name).ok_or_else(|| Error::Value(format!("unknown mode {}", name)))?),
        };
        out.emit(mscf_decompress(&data.data, mode)?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(SIGNATURE) {
            Some(true)
        } else {
            None
        }
    }
}
