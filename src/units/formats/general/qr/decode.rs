//! Port of `refinery.lib.qr.decode`: reads the data of a grid of modules.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::correct::rs_correct;
use super::tables::{
    char_count_bits, ec_blocks, ec_reserved, format_places, function_modules, mask, mode,
    size_version, ALPHANUMERIC_CHARSET, FORMAT_INFO_STRINGS, TIMING_LINE,
};

/// The place of a code in a series (structured append).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Series {
    pub part: u32,
    pub parts: u32,
    pub identifier: u32,
}

/// A decoded code.
#[derive(Clone, Debug)]
pub struct Code {
    pub payload: Vec<u8>,
    pub series: Option<Series>,
    pub unknown: Option<u32>,
    pub missing: usize,
}

/// The data modules in reading order.
fn reading_order(size: usize) -> std::sync::Arc<Vec<usize>> {
    static CACHE: OnceLock<Mutex<HashMap<usize, std::sync::Arc<Vec<usize>>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().unwrap().get(&size) {
        return v.clone();
    }
    let reserved = function_modules(size);
    let mut places = Vec::new();
    let mut right = size as i64 - 1;
    while right > 0 {
        let going_up = ((size as i64 - 1 - right) / 2) % 2 == 0;
        let mut r = right;
        if r <= TIMING_LINE as i64 {
            r -= 1;
        }
        let rows: Vec<usize> = if going_up { (0..size).rev().collect() } else { (0..size).collect() };
        for row in rows {
            for column in [r, r - 1] {
                let column = column as usize;
                if reserved[row * size + column].is_none() {
                    places.push(row * size + column);
                }
            }
        }
        right -= 2;
    }
    places.truncate(places.len() / 8 * 8);
    let v = std::sync::Arc::new(places);
    cache.lock().unwrap().insert(size, v.clone());
    v
}

fn nearest_format(bits: u32) -> Option<(usize, usize)> {
    let (distance, best) =
        FORMAT_INFO_STRINGS.iter().enumerate().map(|(k, &known)| ((bits ^ known).count_ones(), k)).min().unwrap();
    if distance > 3 {
        return None;
    }
    Some((best >> 3, best & 7))
}

fn format_info(grid: &[u8], size: usize) -> Option<(usize, usize)> {
    for copy in format_places(size) {
        let mut bits = 0u32;
        for (r, c) in copy {
            bits = (bits << 1) | (grid[r * size + c] != 0) as u32;
        }
        if let Some(known) = nearest_format(bits) {
            return Some(known);
        }
    }
    None
}

fn corrected(codewords: &[u8], version: usize, level: usize) -> Option<Vec<u8>> {
    let (count, extra) = ec_blocks(version, level);
    let capacity = (extra - ec_reserved(version, level)) / 2;
    let end = codewords.len() - count * extra;
    let longer = end % count;
    let mut result = Vec::new();
    for k in 0..count {
        let mut block: Vec<u8> = codewords[k..end - longer].iter().step_by(count).copied().collect();
        if k >= count - longer {
            block.push(codewords[end - count + k]);
        }
        block.extend(codewords[end + k..].iter().step_by(count));
        result.extend(rs_correct(&block, extra, capacity)?);
    }
    Some(result)
}

/// Reads numbers of any width; all bits after the end are zero.
struct BitStream<'a> {
    data: &'a [u8],
    remaining: i64,
}

impl<'a> BitStream<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitStream { data, remaining: 8 * data.len() as i64 }
    }

    fn read(&mut self, count: usize) -> u64 {
        let total = 8 * self.data.len() as i64;
        let start = total - self.remaining;
        self.remaining -= count as i64;
        let mut v = 0u64;
        for k in 0..count as i64 {
            let pos = start + k;
            let bit = if pos >= 0 && pos < total { (self.data[(pos / 8) as usize] >> (7 - pos % 8)) & 1 } else { 0 };
            v = (v << 1) | bit as u64;
        }
        v
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Digits,
    Letters,
    Byte,
    Kanji,
    Hanzi,
}

impl Kind {
    fn of(m: u32) -> Option<Kind> {
        Some(match m {
            mode::NUMERIC => Kind::Digits,
            mode::ALPHANUMERIC => Kind::Letters,
            mode::BYTE => Kind::Byte,
            mode::KANJI => Kind::Kanji,
            mode::HANZI => Kind::Hanzi,
            _ => return None,
        })
    }

    fn bits(self) -> &'static [usize] {
        match self {
            Kind::Digits => &[4, 7, 10],
            Kind::Letters => &[6, 11],
            Kind::Byte => &[8],
            Kind::Kanji | Kind::Hanzi => &[13],
        }
    }

    fn subset(self) -> usize {
        match self {
            Kind::Hanzi => 4,
            _ => 0,
        }
    }

    fn text(self, number: u64, count: usize) -> Option<Vec<u8>> {
        match self {
            Kind::Digits => {
                if number >= 10u64.pow(count as u32) {
                    return None;
                }
                Some(format!("{:0width$}", number, width = count).into_bytes())
            }
            Kind::Letters => {
                let base = ALPHANUMERIC_CHARSET.len() as u64;
                if number >= base.pow(count as u32) {
                    return None;
                }
                let (q, r) = (number / base, number % base);
                let pair = [q, r];
                Some(pair[2 - count..].iter().map(|&k| ALPHANUMERIC_CHARSET[k as usize]).collect())
            }
            Kind::Byte => Some(vec![number as u8]),
            Kind::Kanji => {
                let (high, low) = (number / 0xC0, number % 0xC0);
                let h = high + if high < 0x1F { 0x81 } else { 0xC1 };
                Some(vec![h as u8, (low + 0x40) as u8])
            }
            Kind::Hanzi => {
                let (high, low) = (number / 0x60, number % 0x60);
                if low >= 94 {
                    return None;
                }
                let h = high + if high < 0x0A { 0xA1 } else { 0xA6 };
                Some(vec![h as u8, (low + 0xA1) as u8])
            }
        }
    }
}

fn read_text(stream: &mut BitStream, kind: Kind, count: u64, text: &mut Vec<u8>) -> usize {
    let mut missing = 0usize;
    let mut count = count as i64;
    let table = kind.bits();
    while count > 0 {
        let size = (count as usize).min(table.len());
        let bits = table[size - 1];
        if stream.remaining < bits as i64 {
            stream.read(bits);
            return missing + count as usize;
        }
        count -= size as i64;
        match kind.text(stream.read(bits), size) {
            None => missing += size,
            Some(group) => text.extend(group),
        }
    }
    missing
}

fn with_separators(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k + 1 < text.len() + 1 {
        if k + 2 <= text.len() && &text[k..k + 2] == b"%%" {
            parts.push(&text[start..k]);
            k += 2;
            start = k;
        } else {
            k += 1;
        }
    }
    parts.push(&text[start..]);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b'%');
        }
        out.extend(part.iter().map(|&b| if b == b'%' { 0x1D } else { b }));
    }
    out
}

fn decode_eci(stream: &mut BitStream) {
    let first = stream.read(8);
    if first & 0x80 == 0 {
    } else if first & 0xC0 == 0x80 {
        stream.read(8);
    } else if first & 0xE0 == 0xC0 {
        stream.read(16);
    }
}

fn parse_bitstream(data: &[u8], version: usize) -> (Vec<u8>, Option<Series>, Option<u32>, usize) {
    let mut stream = BitStream::new(data);
    let mut result = Vec::new();
    let mut series = None;
    let mut unknown = None;
    let mut missing = 0usize;
    let mut product_data = false;
    while stream.remaining >= 4 {
        let m = stream.read(4) as u32;
        if m == mode::END {
            break;
        } else if m == mode::SERIES {
            let part = stream.read(4) as u32 + 1;
            let parts = stream.read(4) as u32 + 1;
            let identifier = stream.read(8) as u32;
            series = Some(Series { part, parts, identifier });
        } else if m == mode::PRODUCT_DATA {
            product_data = true;
        } else if m == mode::CHARACTER_SET {
            decode_eci(&mut stream);
        } else if m == mode::INDUSTRY {
            product_data = true;
            let value = stream.read(8);
            if value < 100 {
                result.extend(format!("{:02}", value).into_bytes());
            } else {
                result.push((value - 100) as u8);
            }
        } else if let Some(kind) = Kind::of(m) {
            stream.read(kind.subset());
            let mut text = Vec::new();
            let count = stream.read(char_count_bits(m, version));
            missing += read_text(&mut stream, kind, count, &mut text);
            if product_data && m == mode::ALPHANUMERIC {
                result.extend(with_separators(&text));
            } else {
                result.extend(text);
            }
        } else {
            unknown = Some(m);
            break;
        }
    }
    (result, series, unknown, missing)
}

/// `decode(grid, size)`: the code with these modules (every value but zero is dark), which may
/// be seen in a mirror.
pub fn decode(grid: &[u8], size: usize) -> Option<Code> {
    let version = size_version(size);
    let order = reading_order(size);
    let transposed: Vec<u8> = (0..size).flat_map(|k| grid.iter().skip(k).step_by(size).copied().collect::<Vec<_>>()).collect();
    for modules in [grid, &transposed[..]] {
        let Some((level, mask_pattern)) = format_info(modules, size) else { continue };
        let nbytes = order.len() / 8;
        let mut codewords = vec![0u8; nbytes];
        for (k, &place) in order.iter().enumerate() {
            let bit = (modules[place] != 0) ^ mask(mask_pattern, place / size, place % size);
            if bit {
                codewords[k / 8] |= 0x80 >> (k % 8);
            }
        }
        let Some(data) = corrected(&codewords, version, level) else { continue };
        let (payload, series, unknown, missing) = parse_bitstream(&data, version);
        if !payload.is_empty() || unknown.is_some() || missing > 0 {
            return Some(Code { payload, series, unknown, missing });
        }
    }
    None
}
