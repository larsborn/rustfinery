//! Smart Install Maker installers for `xtsim`: the trailer that locates the parts of the
//! installer, Python's `int` for the numbers in its string table, and `difflib`'s longest
//! common substring, with which the reference guesses a language from its name.
//!
//! The cabinets of an installer are read with `cab`, a copy of `super::cab` (ported by another
//! agent at the same time) that should be merged with it. The reference reads them with
//! `no_magic=True`: the disks lack their signature, and the offsets in them count from the
//! missing signature, so they are read here as cabinets after the signature is put back.

pub mod cab;
pub mod codepage;

use std::collections::HashMap;

pub const SIM_NAME: &[u8] = b"Smart Install Maker v.";
const SIGNATURE: u8 = 0xF1;

/// `SIMOffsets`.
#[derive(Clone, Copy, Debug)]
pub struct Offsets {
    pub archive_end: i128,
    pub strings_offset: i128,
    pub runtime_length: i128,
    pub runtime_offset: i128,
    pub content_offset: i128,
    pub runtime_is_cab: bool,
    pub nr_of_runtime: u8,
    pub nr_of_strings: u8,
    pub sim_signature: u8,
}

impl Offsets {
    fn unpack(archive_end: i128, raw: &[u8]) -> Offsets {
        let q = |k: usize| u64::from_le_bytes(raw[8 * k..8 * k + 8].try_into().unwrap()) as i128;
        Offsets {
            archive_end,
            strings_offset: q(0),
            runtime_length: q(1),
            runtime_offset: q(2),
            content_offset: q(3),
            runtime_is_cab: raw[32] != 0,
            nr_of_runtime: raw[33],
            nr_of_strings: raw[34],
            sim_signature: raw[35],
        }
    }

    fn rebase(self, strings_offset: i128) -> Offsets {
        let delta = strings_offset - self.strings_offset;
        Offsets {
            strings_offset: self.strings_offset + delta,
            runtime_offset: self.runtime_offset + delta,
            content_offset: self.content_offset + delta,
            ..self
        }
    }

    fn sane(&self) -> bool {
        if self.sim_signature != SIGNATURE {
            return false;
        }
        let range = 0x1000..0x1_0000_0000i128;
        if ![self.strings_offset, self.runtime_offset, self.content_offset].iter().all(|o| range.contains(o)) {
            return false;
        }
        if self.strings_offset >= self.runtime_offset {
            return false;
        }
        self.content_offset >= self.runtime_offset + self.runtime_length
    }
}

fn find(data: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > data.len() || needle.len() > data.len() - from {
        return None;
    }
    data[from..].windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

fn rfind(data: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > data.len() {
        return None;
    }
    data.windows(needle.len()).rposition(|w| w == needle)
}

/// `xtsim._get_offsets`.
pub fn offsets(data: &[u8]) -> Option<Offsets> {
    if data.len() < 0x1000 {
        return None;
    }
    let end = data.len() - 0x24;
    let offsets = Offsets::unpack(end as i128, &data[end..]);
    if offsets.sane() {
        let pos = offsets.strings_offset as usize;
        if data.get(pos..pos + SIM_NAME.len()) == Some(SIM_NAME) {
            return Some(offsets);
        }
        if let Some(pos) = rfind(data, SIM_NAME).filter(|p| *p > 0) {
            return Some(offsets.rebase(pos as i128));
        }
    }
    // `re.finditer(rb'MZ.{78}This program must be run under Win', data)`, where `.` does not
    // match a line feed.
    const STUB: &[u8] = b"This program must be run under Win";
    let mut start = 0;
    while let Some(pos_zero) = find(data, b"MZ", start) {
        let fits = pos_zero + 80 + STUB.len() <= data.len()
            && !data[pos_zero + 2..pos_zero + 80].contains(&b'\n')
            && &data[pos_zero + 80..pos_zero + 80 + STUB.len()] == STUB;
        if !fits {
            start = pos_zero + 1;
            continue;
        }
        start = pos_zero + 80 + STUB.len();
        let Some(pos_data) = find(data, SIM_NAME, pos_zero) else { continue };
        let needle = ((pos_data - pos_zero) as u64).to_le_bytes();
        let view = &data[pos_zero..];
        let mut j = 0;
        let found = loop {
            let Some(k) = find(view, &needle, j) else { break None };
            if k + 36 <= view.len() && !view[k + 8..k + 35].contains(&b'\n') && view[k + 35] == SIGNATURE {
                break Some(k);
            }
            j = k + 1;
        };
        if let Some(k) = found {
            let offsets = Offsets::unpack(k as i128, &view[k..k + 36]);
            if offsets.sane() {
                // The reference rebases the offsets to the start of the stub, not to the
                // position of the name, see bugs/archives2.md.
                return Some(offsets.rebase(pos_zero as i128));
            }
        }
    }
    None
}

/// Python's `int(text)` for a byte string or a string of ASCII characters.
pub fn py_int(text: &[u8]) -> Option<num_bigint::BigInt> {
    let trimmed = text.trim_ascii();
    let (negative, digits) = match trimmed.first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    if digits.is_empty() || digits[0] == b'_' || digits[digits.len() - 1] == b'_' {
        return None;
    }
    if digits.windows(2).any(|w| w == b"__") {
        return None;
    }
    let clean: Vec<u8> = digits.iter().copied().filter(|b| *b != b'_').collect();
    if !clean.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = num_bigint::BigInt::parse_bytes(&clean, 10)?;
    Some(if negative { -value } else { value })
}

/// `difflib.SequenceMatcher(None, a, b).find_longest_match(0, len(a), 0, len(b)).size`.
pub fn longest_common_substring(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut b2j: HashMap<char, Vec<usize>> = HashMap::new();
    for (j, c) in b.iter().enumerate() {
        b2j.entry(*c).or_default().push(j);
    }
    let n = b.len();
    if n >= 200 {
        let ntest = n / 100 + 1;
        b2j.retain(|_, positions| positions.len() <= ntest);
    }
    let (mut besti, mut bestj, mut bestsize) = (0usize, 0usize, 0usize);
    let mut j2len: HashMap<usize, usize> = HashMap::new();
    for (i, c) in a.iter().enumerate() {
        let mut next: HashMap<usize, usize> = HashMap::new();
        if let Some(positions) = b2j.get(c) {
            for &j in positions {
                let k = if j > 0 { j2len.get(&(j - 1)).copied().unwrap_or(0) } else { 0 } + 1;
                next.insert(j, k);
                if k > bestsize {
                    besti = i + 1 - k;
                    bestj = j + 1 - k;
                    bestsize = k;
                }
            }
        }
        j2len = next;
    }
    while besti > 0 && bestj > 0 && a[besti - 1] == b[bestj - 1] {
        besti -= 1;
        bestj -= 1;
        bestsize += 1;
    }
    while besti + bestsize < a.len() && bestj + bestsize < n && a[besti + bestsize] == b[bestj + bestsize] {
        bestsize += 1;
    }
    bestsize
}
