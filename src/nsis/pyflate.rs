//! A port of the parts of `refinery.lib.thirdparty.pyflate` that the NSIS extractor uses: the
//! decoders `BZip2File` and `GZipFile` in their NSIS mode (`nsis=True`). NSIS writes bzip2 blocks
//! without the stream header, with one-byte block markers and without checksums, and deflate
//! streams whose stored blocks have no complemented length.
//!
//! The decoders keep the behaviour of the Python code on damaged data, including the cases in
//! which it raises an `IndexError` or `ValueError`: the Huffman decoder accepts incomplete and
//! over-subscribed tables, a back reference before the start of the output copies what Python's
//! slicing copies, and a block is read as a whole before any of its data is returned.

use std::collections::HashMap;

/// An error of the Python decoder; the message is informational.
#[derive(Debug, Clone)]
pub struct PyflateError(pub String);

type Res<T> = Result<T, PyflateError>;

fn fail<T>(message: impl Into<String>) -> Res<T> {
    Err(PyflateError(message.into()))
}

/// The source that a decoder reads from: a byte slice with a cursor, like a `MemoryFile`.
#[derive(Clone)]
pub struct Source<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Source<'a> {
    pub fn new(data: &'a [u8]) -> Source<'a> {
        Source { data, pos: 0 }
    }

    pub fn read(&mut self, size: usize) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(size).min(self.data.len());
        self.pos = end;
        &self.data[start..end]
    }

    pub fn read_byte(&mut self) -> Option<u8> {
        let b = self.data.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }
}

/// The bit readers `RBitfield` (most significant bit first) and `LBitfield`.
struct Bits<'a> {
    src: Source<'a>,
    bits: u32,
    field: u128,
    msb: bool,
}

impl<'a> Bits<'a> {
    fn new(src: Source<'a>, msb: bool) -> Bits<'a> {
        Bits { src, bits: 0, field: 0, msb }
    }

    fn more(&mut self) -> Res<()> {
        let Some(c) = self.src.read_byte() else {
            return fail("length error");
        };
        if self.bits > 120 {
            return fail("bit field overflow");
        }
        if self.msb {
            self.field = (self.field << 8) | c as u128;
        } else {
            self.field |= (c as u128) << self.bits;
        }
        self.bits += 8;
        Ok(())
    }

    fn need(&mut self, n: u32) -> Res<()> {
        while self.bits < n {
            self.more()?;
        }
        Ok(())
    }

    fn mask(n: u32) -> u128 {
        if n >= 128 {
            u128::MAX
        } else {
            (1u128 << n) - 1
        }
    }

    fn snoop(&mut self, n: u32) -> Res<u128> {
        if n > self.bits {
            self.need(n)?;
        }
        Ok(if self.msb {
            (self.field >> (self.bits - n)) & Self::mask(n)
        } else {
            self.field & Self::mask(n)
        })
    }

    fn read(&mut self, n: u32) -> Res<u64> {
        if n > self.bits {
            self.need(n)?;
        }
        if self.msb {
            let r = (self.field >> (self.bits - n)) & Self::mask(n);
            self.bits -= n;
            self.field &= !(Self::mask(n) << self.bits);
            Ok(r as u64)
        } else {
            let r = self.field & Self::mask(n);
            self.bits -= n;
            self.field = if n >= 128 { 0 } else { self.field >> n };
            Ok(r as u64)
        }
    }

    fn align(&mut self) -> Res<()> {
        let skip = self.bits & 7;
        self.read(skip).map(|_| ())
    }
}

/// `reverse_bits`: the lowest `n` bits of `v` in reverse order.
fn reverse_bits(v: u128, n: i64) -> u128 {
    let mut z = 0u128;
    for k in 0..n {
        if (v >> k) & 1 != 0 {
            z |= 1u128 << (n - 1 - k);
        }
    }
    z
}

/// A Huffman table as `HuffmanTable` with `populate_huffman_symbols` builds it: the codes are
/// sorted by their length and then by their value, and a code is found by trying the lengths in
/// ascending order. For every length, the first code in that order with a matching pattern wins.
struct Table {
    levels: Vec<(u32, HashMap<u128, u32>)>,
}

impl Table {
    /// Builds the table from (code, length) pairs; lengths of zero are skipped.
    fn new(mut entries: Vec<(u32, i64)>) -> Res<Table> {
        entries.retain(|e| e.1 != 0);
        entries.sort_by_key(|e| (e.1, e.0));
        let mut levels: Vec<(u32, HashMap<u128, u32>)> = Vec::new();
        let mut bits: i64 = -1;
        let mut symbol: i128 = -1;
        for (code, length) in entries {
            symbol += 1;
            if length != bits {
                let shift = length - bits;
                if shift < 0 {
                    return fail("negative shift count");
                }
                if shift > 120 || (symbol != 0 && (symbol.leading_zeros() as i64) <= shift + 1) {
                    return fail("Huffman code too long");
                }
                symbol <<= shift;
                bits = length;
            }
            if length - 1 < 0 {
                // `reverse_bits` computes `1 << (n - 1)` first.
                return fail("negative shift count");
            }
            if length > 120 {
                return fail("Huffman code too long");
            }
            let n = length as u32;
            if levels.last().map(|l| l.0) != Some(n) {
                levels.push((n, HashMap::new()));
            }
            let level = &mut levels.last_mut().unwrap().1;
            level.entry(symbol as u128).or_insert(code);
        }
        Ok(Table { levels })
    }

    /// `find_next_symbol(field, reversed=False)`.
    fn next(&self, bits: &mut Bits) -> Res<u32> {
        for (n, codes) in &self.levels {
            let cached = bits.snoop(*n)?;
            if let Some(code) = codes.get(&cached) {
                bits.read(*n)?;
                return Ok(*code);
            }
        }
        fail("symbol not found even after end of table")
    }
}

/// A table for the reversed (deflate) lookup with a precomputed map of reversed patterns.
struct RTable {
    levels: Vec<(u32, HashMap<u128, u32>)>,
}

impl RTable {
    fn new(entries: Vec<(u32, i64)>) -> Res<RTable> {
        // The first code in table order wins among codes whose reversed patterns collide.
        let mut sorted: Vec<(u32, i64)> = entries.into_iter().filter(|e| e.1 != 0).collect();
        sorted.sort_by_key(|e| (e.1, e.0));
        let mut levels: Vec<(u32, HashMap<u128, u32>)> = Vec::new();
        let mut bits: i64 = -1;
        let mut symbol: i128 = -1;
        for (code, length) in sorted {
            symbol += 1;
            if length != bits {
                symbol <<= length - bits;
                bits = length;
            }
            let n = length as u32;
            if levels.last().map(|l| l.0) != Some(n) {
                levels.push((n, HashMap::new()));
            }
            let pattern = reverse_bits(symbol as u128, length);
            levels.last_mut().unwrap().1.entry(pattern).or_insert(code);
        }
        Ok(RTable { levels })
    }

    fn next(&self, bits: &mut Bits) -> Res<u32> {
        for (n, codes) in &self.levels {
            let cached = bits.snoop(*n)?;
            if let Some(code) = codes.get(&cached) {
                bits.read(*n)?;
                return Ok(*code);
            }
        }
        fail("symbol not found even after end of table")
    }
}

fn ordered(lengths: &[i64]) -> Vec<(u32, i64)> {
    lengths.iter().enumerate().map(|(k, l)| (k as u32, *l)).collect()
}

fn move_to_front<T: Copy>(array: &mut Vec<T>, index: usize) {
    let item = array.remove(index);
    array.insert(0, item);
}

/// `bwt_reverse`.
fn bwt_reverse(data: &[u8], end: usize) -> Res<Vec<u8>> {
    let n = data.len();
    let mut out = vec![0u8; n];
    if n == 0 {
        return Ok(out);
    }
    let mut counts = [0usize; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let mut base = [0usize; 256];
    let mut total = 0;
    for k in 0..256 {
        base[k] = total;
        total += counts[k];
    }
    let mut pointers = vec![0usize; n];
    for (i, symbol) in data.iter().enumerate() {
        pointers[base[*symbol as usize]] = i;
        base[*symbol as usize] += 1;
    }
    let mut end = end;
    for slot in out.iter_mut() {
        end = *pointers.get(end).ok_or_else(|| PyflateError("list index out of range".into()))?;
        *slot = data[end];
    }
    Ok(out)
}

/// The decoders of `_DecompressionFile`: the data of decoded blocks waits in `current` until it
/// is read.
pub struct Decoder<'a> {
    bits: Bits<'a>,
    kind: Kind,
    done: bool,
    current: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    BZip2,
    GZip,
}

const BZIP2_BLOCKSIZE: usize = 900_000;

const CODE_LENGTH_ORDERS: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

const DISTANCE_BASE: [u64; 30] = [
    0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0007, 0x0009, 0x000D, 0x0011, 0x0019, 0x0021, 0x0031, 0x0041,
    0x0061, 0x0081, 0x00C1, 0x0101, 0x0181, 0x0201, 0x0301, 0x0401, 0x0601, 0x0801, 0x0C01, 0x1001, 0x1801,
    0x2001, 0x3001, 0x4001, 0x6001,
];

const LENGTH_BASE: [u64; 29] = [
    0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000A, 0x000B, 0x000D, 0x000F, 0x0011, 0x0013,
    0x0017, 0x001B, 0x001F, 0x0023, 0x002B, 0x0033, 0x003B, 0x0043, 0x0053, 0x0063, 0x0073, 0x0083, 0x00A3,
    0x00C3, 0x00E3, 0x0102,
];

fn extra_distance_bits(n: u32) -> u32 {
    if n <= 1 {
        0
    } else {
        (n >> 1) - 1
    }
}

fn extra_length_bits(n: u32) -> u32 {
    if (257..=260).contains(&n) || n == 285 {
        0
    } else {
        ((n - 257) >> 2) - 1
    }
}

/// Python's `out[start:stop]` for possibly negative bounds.
fn pyslice(len: usize, start: i64, stop: Option<i64>) -> (usize, usize) {
    let fix = |v: i64| -> usize {
        if v < 0 {
            (len as i64 + v).max(0) as usize
        } else {
            (v as usize).min(len)
        }
    };
    let a = fix(start);
    let b = match stop {
        None => len,
        Some(s) => fix(s),
    };
    (a, b.max(a))
}

impl<'a> Decoder<'a> {
    /// `BZip2File(data, nsis=True)`.
    pub fn bzip2(src: Source<'a>) -> Decoder<'a> {
        Decoder { bits: Bits::new(src, true), kind: Kind::BZip2, done: false, current: Vec::new() }
    }

    /// `GZipFile(data, nsis=True)`.
    pub fn gzip(src: Source<'a>) -> Decoder<'a> {
        Decoder { bits: Bits::new(src, false), kind: Kind::GZip, done: false, current: Vec::new() }
    }

    /// `read(size)`; `None` reads everything.
    pub fn read(&mut self, size: Option<usize>) -> Res<Vec<u8>> {
        loop {
            let satisfied = match size {
                Some(n) => n < self.current.len(),
                None => false,
            };
            if satisfied {
                break;
            }
            if !self.readblock()? {
                break;
            }
        }
        match size {
            Some(n) if n < self.current.len() => {
                let rest = self.current.split_off(n);
                Ok(std::mem::replace(&mut self.current, rest))
            }
            _ => Ok(std::mem::take(&mut self.current)),
        }
    }

    fn readblock(&mut self) -> Res<bool> {
        if self.done {
            return Ok(false);
        }
        match self.kind {
            Kind::BZip2 => self.bzip2_block(),
            Kind::GZip => self.gzip_block(),
        }
    }

    fn bzip2_block(&mut self) -> Res<bool> {
        let br = &mut self.bits;
        let blocktype = br.read(8)?;
        if blocktype == 0x17 {
            br.align()?;
            self.done = true;
            return Ok(false);
        }
        if blocktype != 0x31 {
            return fail(format!("unknown BZip2 block value 0x{:02X}", blocktype));
        }
        let pointer = br.read(24)? as usize;
        let used_map = br.read(16)?;
        let mut used = Vec::with_capacity(256);
        let mut map_mask = 1u64 << 15;
        while map_mask > 0 {
            if used_map & map_mask != 0 {
                let bitmap = br.read(16)?;
                let mut bit_mask = 1u64 << 15;
                while bit_mask > 0 {
                    used.push(bitmap & bit_mask != 0);
                    bit_mask >>= 1;
                }
            } else {
                used.extend(std::iter::repeat_n(false, 16));
            }
            map_mask >>= 1;
        }
        let groups = br.read(3)? as usize;
        if !(2..=6).contains(&groups) {
            return fail("BZip2 number of Huffman groups not in range 2..6");
        }
        let selectors_used = br.read(15)?;
        let mut mtf: Vec<usize> = (0..groups).collect();
        let mut selectors = Vec::new();
        for _ in 0..selectors_used {
            let mut c = 0usize;
            while br.read(1)? != 0 {
                c += 1;
                if c >= groups {
                    return fail("BZip2 chosen selector greater than number of groups (max 6)");
                }
            }
            move_to_front(&mut mtf, c);
            selectors.push(mtf[0]);
        }
        let symbols_in_use = used.iter().filter(|u| **u).count() + 2;
        let mut tables = Vec::with_capacity(groups);
        let mut all_lengths = Vec::with_capacity(groups);
        for _ in 0..groups {
            let mut length = br.read(5)? as i64;
            let mut lengths = Vec::with_capacity(symbols_in_use);
            for _ in 0..symbols_in_use {
                if !(0..=20).contains(&length) {
                    return fail("BZip2 Huffman length code outside range 0..20");
                }
                while br.read(1)? != 0 {
                    length -= (br.read(1)? as i64) * 2 - 1;
                }
                lengths.push(length);
            }
            all_lengths.push(lengths);
        }
        for lengths in &all_lengths {
            tables.push(Table::new(ordered(lengths))?);
        }
        let mut favourites: Vec<u8> = used.iter().enumerate().filter(|(_, u)| **u).map(|(y, _)| y as u8).collect();
        let mut selector_pointer = 0usize;
        let mut decoded: i64 = 0;
        let mut repeat: u64 = 0;
        let mut repeat_power: u64 = 0;
        let mut buffer: Vec<u8> = Vec::new();
        let mut t: Option<usize> = None;
        loop {
            if buffer.len() as u64 + repeat > BZIP2_BLOCKSIZE as u64 {
                return fail(format!("BZip2 block is longer than the block size of {} bytes", BZIP2_BLOCKSIZE));
            }
            decoded -= 1;
            if decoded <= 0 {
                decoded = 50;
                if selector_pointer <= selectors.len() {
                    let index = *selectors
                        .get(selector_pointer)
                        .ok_or_else(|| PyflateError("list index out of range".into()))?;
                    t = Some(index);
                    selector_pointer += 1;
                }
            }
            let table = &tables[t.expect("a table was selected")];
            let r = table.next(br)? as usize;
            if r <= 1 {
                if repeat == 0 {
                    repeat_power = 1;
                }
                repeat = repeat.saturating_add(repeat_power << r);
                repeat_power = repeat_power.saturating_mul(2);
                continue;
            } else if repeat > 0 {
                let first = *favourites.first().ok_or_else(|| PyflateError("list index out of range".into()))?;
                buffer.extend(std::iter::repeat_n(first, repeat as usize));
                repeat = 0;
            }
            if r == symbols_in_use - 1 {
                break;
            }
            let o = favourites[r - 1];
            move_to_front(&mut favourites, r - 1);
            buffer.push(o);
        }
        let nt = bwt_reverse(&buffer, pointer)?;
        let n = nt.len();
        let mut i = 0usize;
        let out = &mut self.current;
        while i < n {
            if i + 4 < n && nt[i] == nt[i + 1] && nt[i] == nt[i + 2] && nt[i] == nt[i + 3] {
                let count = nt[i + 4] as usize + 4;
                out.extend(std::iter::repeat_n(nt[i], count));
                i += 5;
            } else {
                out.push(nt[i]);
                i += 1;
            }
        }
        Ok(true)
    }

    fn gzip_block(&mut self) -> Res<bool> {
        let br = &mut self.bits;
        let lastbit = br.read(1)?;
        let blocktype = br.read(2)?;
        let out = &mut self.current;
        match blocktype {
            0 => {
                br.align()?;
                let length = br.read(16)? as usize;
                if br.bits == 0 {
                    let data = br.src.read(length);
                    out.extend_from_slice(data);
                } else {
                    for _ in 0..length {
                        let b = br.read(8)?;
                        out.push(b as u8);
                    }
                }
            }
            1 | 2 => {
                let (literals, distances) = if blocktype == 1 {
                    let mut lit = Vec::with_capacity(288);
                    for c in 0..288u32 {
                        let bits = match c {
                            0..=143 => 8,
                            144..=255 => 9,
                            256..=279 => 7,
                            _ => 8,
                        };
                        lit.push((c, bits));
                    }
                    let dist: Vec<(u32, i64)> = (0..32u32).map(|c| (c, 5)).collect();
                    (RTable::new(lit)?, RTable::new(dist)?)
                } else {
                    let len_codes = br.read(5)? as usize;
                    let nlit = len_codes + 257;
                    let ndist = br.read(5)? as usize + 1;
                    let ncl = br.read(4)? as usize + 4;
                    let mut table = [0i64; 19];
                    for k in 0..ncl {
                        table[CODE_LENGTH_ORDERS[k]] = br.read(3)? as i64;
                    }
                    let dynamic = RTable::new(ordered(&table))?;
                    let mut code_lengths: Vec<i64> = Vec::new();
                    let mut n = 0usize;
                    while n < nlit + ndist {
                        let r = dynamic.next(br)?;
                        let (count, what) = match r {
                            0..=15 => (1usize, r as i64),
                            16 => {
                                let count = 3 + br.read(2)? as usize;
                                let what = *code_lengths
                                    .last()
                                    .ok_or_else(|| PyflateError("list index out of range".into()))?;
                                (count, what)
                            }
                            17 => (3 + br.read(3)? as usize, 0),
                            18 => (11 + br.read(7)? as usize, 0),
                            _ => return fail("next code length is outside of the range 0 <= r <= 18"),
                        };
                        code_lengths.extend(std::iter::repeat_n(what, count));
                        n += count;
                    }
                    let split = nlit.min(code_lengths.len());
                    (RTable::new(ordered(&code_lengths[..split]))?, RTable::new(ordered(&code_lengths[split..]))?)
                };
                loop {
                    let r = literals.next(br)?;
                    if r <= 255 {
                        out.push(r as u8);
                    } else if r == 256 {
                        break;
                    } else if (257..=285).contains(&r) {
                        let extra = br.read(extra_length_bits(r))?;
                        let mut length = (LENGTH_BASE[(r - 257) as usize] + extra) as i64;
                        let r1 = distances.next(br)?;
                        if r1 <= 29 {
                            let distance = (DISTANCE_BASE[r1 as usize] + br.read(extra_distance_bits(r1))?) as i64;
                            while length > distance {
                                let (a, b) = pyslice(out.len(), -distance, None);
                                out.extend_from_within(a..b);
                                length -= distance;
                            }
                            let (a, b) = if length == distance {
                                pyslice(out.len(), -distance, None)
                            } else {
                                pyslice(out.len(), -distance, Some(length - distance))
                            };
                            out.extend_from_within(a..b);
                        } else if r1 <= 31 {
                            return fail("illegal unused distance symbol");
                        }
                    } else {
                        return fail("illegal unused literal/length symbol");
                    }
                }
            }
            _ => return fail("illegal unused blocktype"),
        }
        if lastbit != 0 {
            self.done = true;
            br.align()?;
            if br.read(32).is_ok() {
                let _ = br.read(32);
            }
            return Ok(false);
        }
        Ok(true)
    }
}
