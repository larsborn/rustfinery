//! Whether a buffer has a known file format: a port of `get_structured_data_type` from
//! `refinery.lib.id`, reduced to the question of whether any format is recognized. The checks
//! run in the order of the reference and fail where the reference raises an exception.

use std::sync::OnceLock;

use super::structured_tables::{LEGACY, NONTEXT_LEGACY, NONTEXT_UTF};
use crate::error::{Error, Result};

/// A slice with the semantics of Python: negative offsets count from the end, and offsets
/// beyond the buffer are clamped.
fn pyslice(data: &[u8], start: isize, stop: isize) -> &[u8] {
    let n = data.len() as isize;
    let fix = |k: isize| if k < 0 { (k + n).max(0) } else { k.min(n) };
    let (a, b) = (fix(start), fix(stop));
    if a >= b {
        &[]
    } else {
        &data[a as usize..b as usize]
    }
}

fn sub(data: &[u8], start: usize, stop: usize) -> &[u8] {
    let stop = stop.min(data.len());
    if start >= stop {
        &[]
    } else {
        &data[start..stop]
    }
}

fn int_le(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0u64, |a, b| a << 8 | *b as u64)
}

fn int_be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |a, b| a << 8 | *b as u64)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let last = haystack.len() - needle.len();
    let mut k = 0;
    while k <= last {
        match haystack[k..=last].iter().position(|b| *b == first) {
            None => return false,
            Some(p) => {
                k += p;
                if &haystack[k..k + needle.len()] == needle {
                    return true;
                }
                k += 1;
            }
        }
    }
    false
}

fn index_error() -> Error {
    Error::Index("index out of range".into())
}

fn at(data: &[u8], k: usize) -> Result<u8> {
    data.get(k).copied().ok_or_else(index_error)
}

fn pe(data: &[u8]) -> Result<bool> {
    if sub(data, 0, 2) != b"MZ" {
        return Ok(false);
    }
    let nt = sub(data, 0x3C, 0x3E);
    if nt.len() < 2 {
        return Ok(false);
    }
    let nt = int_le(nt) as usize;
    if sub(data, nt, nt + 4) != b"PE\0\0" {
        return Ok(false);
    }
    let arch = sub(data, nt + 4, nt + 6);
    if arch != b"\x4C\x01" && arch != b"\x64\x86" {
        return Ok(false);
    }
    // PYTHON_BUGS.md: a truncated header raises an IndexError here in the reference.
    if at(data, nt + 0x17)? & 0x20 != 0 {
        return Ok(true);
    }
    match data.get(nt + 0x5C) {
        Some(s) => Ok((1..=3).contains(s)),
        None => Ok(false),
    }
}

fn elf(data: &[u8]) -> bool {
    if sub(data, 0, 4) != b"\x7FELF" || data.len() < 0x40 || data[6] != 1 {
        return false;
    }
    matches!(sub(data, 4, 6), b"\x01\x01" | b"\x01\x02" | b"\x02\x01" | b"\x02\x02")
}

fn macho(data: &[u8]) -> bool {
    if data.len() < 30 {
        return false;
    }
    let magic = int_le(&data[..4]);
    let (big, fat) = match magic {
        0xCEFAEDFE | 0xCFFAEDFE => (true, false),
        0xFEEDFACE | 0xFEEDFACF => (false, false),
        0xCAFEBABE | 0xBEBAFECA => (false, true),
        _ => return false,
    };
    let field = if fat { &data[8..12] } else { &data[4..8] };
    let cpu = if big { int_be(field) } else { int_le(field) };
    matches!(cpu, 1 | 2 | 4..=0x12 | 0x01000007 | 0x0100000C | 0x01000012)
}

fn reg(data: &[u8]) -> bool {
    sub(data, 0, 4) == b"regf" || sub(data, 0, 31) == b"Windows Registry Editor Version"
}

fn microsoft(data: &[u8]) -> bool {
    if sub(data, 0, 19) == b"\0\x01\0\0Standard ACE DB" || sub(data, 0, 19) == b"\0\x01\0\0Standard Jet DB" {
        return true;
    }
    if sub(data, 0, 4) != b"\xD0\xCF\x11\xE0" {
        return false;
    }
    if sub(data, 4, 8) != b"\xA1\xB1\x1A\xE1" && sub(data, 4, 12).iter().any(|b| *b != 0) {
        return false;
    }
    // Every path of the reference that follows returns a format; the last one is a generic
    // compound file.
    true
}

fn office_xml(data: &[u8]) -> bool {
    if sub(data, 0, 2) != b"PK" {
        return false;
    }
    if contains(data, b"application/vnd.oasis.opendocument.text")
        && (contains(data, b"settings.xml") || contains(data, b"META-INF/manifest.xml"))
    {
        return true;
    }
    if !contains(data, b"_rels/.rels") || !contains(data, b"[Content_Types].xml") {
        return false;
    }
    [&b"word/document.xml"[..], b"xl/document.xml", b"xl/workbook.xml", b"xl/worksheets/", b"ppt/presentation.xml"]
        .iter()
        .any(|marker| contains(data, marker))
}

fn compression(data: &[u8]) -> bool {
    const T: bool = true;
    const F: bool = false;
    const LOOK_AT: usize = 0x2000;
    let size = data.len() as isize;
    if sub(data, 0, 4) == b"\x04\0\0\0" && sub(data, 0x10, 0x18) == b"{\"files\"" {
        return true;
    }
    let signatures: &[(bool, isize, &[u8])] = &[
        (T, 0, b"AP32"),
        (F, 7, b"**ACE**"),
        (T, 0, b"BZh"),
        (T, 0, b"JC"),
        (T, 0, b"\x5D\0\0\0"),
        (T, 0, b"\xFD7zXZ"),
        (T, 0, b"RNC\x01"),
        (T, 0, b"RNC\x02"),
        (T, 0, b"ZV"),
        (T, 0, b"LZG"),
        (T, 0, b"LZIP"),
        (T, 0, b"\x04\x22\x4D\x18"),
        (F, 0, b"\x89\x4c\x5a\x4f\x00\x0d\x0a\x1a\x0a"),
        (T, 0, b"\x1F\xA0"),
        (T, 0, b"\x1F\x9D"),
        (T, 0, b"\x1F\x8B"),
        (F, 0, b"\xFD\x37\x7A\x58\x5A\x00"),
        (T, 0, b"\x0A\x51\xE5\xC0"),
        (T, 0, b"Rar!\x1A\x07"),
        (T, 0, b"RE\x7E\x5E"),
        (T, 0, b"xar!"),
        (T, 0, b"SZDD"),
        (T, 0, b"\x78\x01"),
        (T, 0, b"\x78\x5E"),
        (T, 0, b"\x78\x9C"),
        (T, 0, b"\x78\xDA"),
        (T, 0, b"\x78\x20"),
        (T, 0, b"\x78\x7D"),
        (T, 0, b"\x78\xBB"),
        (T, 0, b"\x78\xF9"),
        (T, 0, b"bvx2"),
        (T, 0, b"\x28\xB5\x2F\xFD"),
        (T, 0, b"7z\xBC\xAF\x27\x1C"),
        (T, 0, b"MSCF"),
        (T, 0, b"ITSF"),
        (F, 0, b"070701"),
        (F, 0, b"070702"),
        (F, 0, b"070707"),
        (T, 0, b"PK\x03\x04"),
        (T, 0, b"PK\x05\x06"),
        (T, 0, b"PK\x07\x08"),
        (F, 0x8001, b"CD001"),
        (F, 0x8801, b"CD001"),
        (F, 0x9001, b"CD001"),
        (T, 0, b"IsZ!"),
        (F, 257, b"ustar"),
        (T, 0, b"OAR"),
        (T, 0, b"7kSt\xA01\x83\xD3\x8C\xB2\x28\xB0\xD3zPQ"),
        (T, 0, b"KDM"),
        (T, 0, b"# Disk Descripto"),
        (T, 0, b"conectix"),
        (T, 0, b"vhdxfile"),
        (T, size - 512, b"koly"),
    ];
    // PYTHON_BUGS.md: the reference cuts the start off its view when it measures the entropy
    // and keeps looking for the remaining signatures in what is left.
    let mut view = data;
    for (entropy_required, offset, signature) in signatures {
        if pyslice(view, *offset, *offset + signature.len() as isize) != *signature {
            continue;
        }
        if !entropy_required || data.len() < 0x100 {
            return true;
        }
        let Some(start) =
            [0x1000usize, 0x400, 0x200, 0x100, 0x80, 0x40, 0x20, 0x10].into_iter().find(|s| view.len() >= s + LOOK_AT)
        else {
            return true;
        };
        view = &view[start..];
        if crate::meta::entropy(sub(view, 0, LOOK_AT)) >= 0.7 {
            return true;
        }
    }
    false
}

fn image(data: &[u8]) -> Result<bool> {
    if sub(data, 0, 4) == b"\0\0\x01\0" {
        let count = int_le(sub(data, 4, 6));
        if !(1..=100).contains(&count) {
            return Ok(false);
        }
        let fields = sub(data, 6, 10);
        if fields.len() != 4 {
            return Err(Error::Value(format!("not enough values to unpack (expected 4, got {})", fields.len())));
        }
        let (w, h, r) = (fields[0], fields[1], fields[3]);
        if r != 0 {
            return Ok(false);
        }
        let p = int_le(sub(data, 10, 12));
        let b = int_le(sub(data, 12, 14));
        return Ok(w == h || p == 1 || matches!(b, 1 | 2 | 4 | 8 | 16 | 24 | 32 | 64 | 96 | 128 | 256));
    }
    if sub(data, 0, 3) == b"\xFF\xD8\xFF" {
        let marker = at(data, 3)?;
        return Ok(matches!(marker, 0xDB | 0xEE | 0xE0) || (marker == 0xE1 && sub(data, 6, 12) == b"Exif\0\0"));
    }
    if sub(data, 0, 4) == b"FORM" {
        let kinds: [&[u8]; 12] = [
            b"ILBM", b"8SVX", b"ACBM", b"ANBM", b"ANIM", b"FAXX", b"FTXT", b"SMUS", b"CMUS", b"YUVN", b"FANT", b"AIFF",
        ];
        return Ok(kinds.contains(&sub(data, 8, 12)));
    }
    let signatures: &[&[u8]] = &[
        b"ftypheic",
        b"GIF87a",
        b"GIF89a",
        b"\x49\x49\x2A\x00",
        b"\x4D\x4D\x00\x2A",
        b"\x49\x49\x2B\x00",
        b"\x4D\x4D\x00\x2B",
        b"\x80\x2A\x5F\xD7",
        b"NURUIMG",
        b"NURUPAL",
        b"SDPX",
        b"XPDS",
        b"BPG\xFB",
        b"\x76\x2F\x31\x01",
        b"\x00\x00\x00\x0C\x6A\x50\x20\x20\x0D\x0A\x87\x0A",
        b"\xFF\x4F\xFF\x51",
        b"\x71\x6f\x69\x66",
        b"\x89\x50\x4E\x47\x0D\x0A\x1A\x0A",
        b"8BPS",
        b"BM",
        b"FLIF",
        b"\xCF\x84\x01",
        b"#?RADIANCE\n",
        b"IDA1",
        b"IDA2",
    ];
    Ok(signatures.iter().any(|s| data.starts_with(s)))
}

fn media(data: &[u8]) -> bool {
    if sub(data, 0, 4) == b"RIFF" {
        return matches!(sub(data, 8, 12), b"WAVE" | b"AVI ");
    }
    let signatures: &[&[u8]] = &[
        b"OggS",
        b"\xFF\xFB",
        b"\xFF\xF3",
        b"\xFF\xF2",
        b"ID3",
        b"#EXTM3U",
        b"\0\0\x01\xBA",
        b"\0\0\x01\xB3",
        b"fLaC",
        b"MThd",
        b"\x1A\x45\xDF\xA3",
        b"CWS",
        b"FWS",
        b"ZWS",
        b"#!SILK\n",
    ];
    if signatures.iter().any(|s| data.starts_with(s)) {
        return true;
    }
    if matches!(sub(data, 4, 12), b"ftypisom" | b"ftypMSNV") || sub(data, 4, 10) == b"ftypM4" {
        return true;
    }
    if data.len() < 0x1000 {
        return false;
    }
    let stop = data.len().min(0x10000);
    if (0..stop).step_by(188).all(|i| data[i] == 0x47) {
        // The byte before the first packet is the last byte of the buffer, as in the reference.
        return (0..stop).step_by(188).any(|i| data[if i == 0 { data.len() - 1 } else { i - 1 }] != 0x47);
    }
    false
}

fn serialization(data: &[u8]) -> Result<bool> {
    if sub(data, 0, 6) == b"bplist" || sub(data, 0, 4) == b"\xAC\xED\x00\x05" {
        return Ok(true);
    }
    if sub(data, 0, 17) == b"\0\x01\0\0\0\xFF\xFF\xFF\xFF\x01\0\0\0\0\0\0\0" {
        let kind = at(data, 17)?;
        return Ok(kind < 18 || (0x14..0x17).contains(&kind));
    }
    Ok(false)
}

fn quarantine(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let prefixes: &[&[u8]] = &[
        b"AhnLab Inc. 2006",
        b"-chest- ",
        b"AntiVir Qua",
        b"CMC Quarantined Malware",
        b"QUARF",
        b"\xA9\xAC\xBD\xA7",
        b"KLQB",
        b"KSS",
        b"\xD3\x45",
        b"\x0B\xAD",
    ];
    prefixes.iter().any(|p| data.starts_with(p))
}

/// `PycMagicPattern.fullmatch` for the first four bytes.
fn pyc_magic(m: &[u8]) -> bool {
    if m.len() != 4 {
        return false;
    }
    if matches!(m[0], 2 | 3) && m[1..] == [0x99, 0x99, 0x00] {
        return true;
    }
    if m[2..] != [0x0D, 0x0A] {
        return false;
    }
    let a = m[0];
    match m[1] {
        0xFE => a == 0xCA,
        0x2E => a == 0x89,
        0x17 => a == 0x04,
        0x4E => a == 0x99,
        0xC4 => a == 0xFC,
        0xC6 => a == 0x87,
        0x34 => a == 0x65,
        0x61 => a == 0x31,
        0xEB => a == 0x2A,
        0xED => a == 0x2D,
        0xF2 => matches!(
            a,
            0x3b | 0x45 | 0x59 | 0x63 | 0x6d | 0x77 | 0x81 | 0x8b | 0x8c | 0x95 | 0x9f | 0xa9 | 0xb3 | 0xb7 | 0xc7 | 0xd1
                | 0xdb | 0xe5 | 0xef | 0xf9
        ),
        0xF3 => matches!(a, 0x03 | 0x0a),
        0x0A => a == 0x61,
        0x0B => matches!(a, 0xb8 | 0xc2 | 0xcc | 0xd6 | 0xe0 | 0xea | 0xf4 | 0xf5 | 0xff),
        0x0C => matches!(
            a,
            0x09 | 0x13 | 0x1d | 0x1f | 0x27 | 0x3b | 0x45 | 0x4f | 0x58 | 0x62 | 0x6c | 0x73 | 0x76 | 0x80 | 0x94 | 0x8a
                | 0x9e | 0xb2 | 0xbc | 0xc6 | 0xd0 | 0xda | 0xe4 | 0xee | 0xf8
        ),
        0x0D => matches!(
            a,
            0x02 | 0x0c | 0x16 | 0x17 | 0x20 | 0x21 | 0x2a..=0x2d | 0x2f..=0x33 | 0x3e..=0x42 | 0x48 | 0x49 | 0x52..=0x55
                | 0x5c..=0x61 | 0x66..=0x6f | 0x7a..=0xa7 | 0xac..=0xcb | 0xde..=0xf3
        ),
        0x0E => matches!(a, 0x10..=0x18 | 0x1a | 0x1b | 0x1d..=0x29 | 0x2b | 0x47),
        0x00 => matches!(a, 0x30 | 0x40 | 0x70 | 0xa0 | 0xc0 | 0xe0 | 0xf0),
        0x01 => matches!(a, 0x00 | 0x40 | 0x50 | 0x80 | 0xa0),
        0x32 | 0x31 => a == 0x61,
        0x52 => a == 0x9E,
        0x53 => matches!(a, 0x20 | 0x2a),
        0x03 => a == 0xF3,
        0x56 => a == 0x7A,
        _ => false,
    }
}

fn misc_binary(data: &[u8]) -> bool {
    if data.len() >= 0x30 && pyc_magic(&data[..4]) && [8usize, 12, 16].iter().any(|k| data[*k] & 0x7F == 0x63) {
        return true;
    }
    let signatures: &[&[u8]] = &[
        b"%PDF-",
        b"\xA3\x48\x4B\xBE\x98\x6C\x4A\xA9\x99\x4C\x53\x0A\x86\xD6\x48\x7D\x41\x55\x33\x21",
        b"ITSF",
        b"\0\0\0\x01Bud1",
        b"AT&TFORM",
        b"dex\n035\0",
        b"IFPS",
        b"\xCA\xFE\xBA\xBE",
        b"\0asm",
        b"\x1BLua",
        b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0F",
        b"MDMP",
        b"\xD4\xC3\xB2\xA1",
        b"\xA1\xB2\xC3\xD4",
        b"\x4D\x3C\xB2\xA1",
        b"\xA1\xB2\x3C\x4D",
        b"\n\r\n\r",
        b"SMSNF200",
        b"SQLite format 3\0",
        b"PuTTY-User-Key-File-",
        b"MSWIM\0\0\0\xD0\0\0\0\0",
        b"LfLe",
        b"ElfFile",
    ];
    signatures.iter().any(|s| data.starts_with(s))
}

// ---------------------------------------------------------------------------------------------
// Text: a port of `guess_text_encoding`.

const WINDOW_SIZE: usize = 0x1000;
const SAMPLE_COUNT: usize = 10;
const ASCII_RATIO: f64 = 0.98;
const ESCALATION: usize = 10;
const MAX_CHARACTER_SIZE: usize = 4;

#[derive(Clone, Copy, PartialEq)]
enum Codec {
    Utf8,
    Utf7,
    Utf16 { big: bool },
    Utf32 { big: bool },
    Legacy(usize),
}

/// For every character of the basic multilingual plane: bit 0 if it counts against text in a
/// Unicode transformation format, bit 1 if it does in a legacy codec.
fn classes() -> &'static [u8] {
    static CLASSES: OnceLock<Vec<u8>> = OnceLock::new();
    CLASSES.get_or_init(|| {
        let mut table = vec![0u8; 0x10000];
        for (ranges, bit) in [(NONTEXT_UTF, 1u8), (NONTEXT_LEGACY, 2u8)] {
            for (a, b) in ranges {
                for cp in *a as usize..=*b as usize {
                    table[cp] |= bit;
                }
            }
        }
        table
    })
}

/// For every legacy codec: the classes of the trail bytes, 256 for every lead byte, and the row
/// of every lead byte.
fn doubles() -> &'static [(Vec<u8>, [u16; 256])] {
    static DOUBLES: OnceLock<Vec<(Vec<u8>, [u16; 256])>> = OnceLock::new();
    DOUBLES.get_or_init(|| {
        LEGACY
            .iter()
            .map(|codec| {
                let mut flat = Vec::new();
                for (count, class) in codec.double {
                    flat.extend(std::iter::repeat(*class).take(*count as usize));
                }
                let mut rows = [0u16; 256];
                let mut next = 0u16;
                for (byte, class) in codec.single.iter().enumerate() {
                    if *class == 3 {
                        rows[byte] = next;
                        next += 1;
                    }
                }
                (flat, rows)
            })
            .collect()
    })
}

struct Decoded {
    total: i64,
    bad: i64,
    ends_with_nul: bool,
}

/// The error position that stands for an unterminated shift sequence of UTF-7.
const UNTERMINATED: usize = usize::MAX;

/// A port of the UTF-7 decoder of CPython with strict error handling.
fn decode_utf7(view: &[u8]) -> std::result::Result<Decoded, usize> {
    let classes = classes();
    let mut out = Decoded { total: 0, bad: 0, ends_with_nul: false };
    let mut write = |cp: u32| {
        out.total += 1;
        if cp < 0x10000 && classes[cp as usize] & 1 != 0 {
            out.bad += 1;
        }
    };
    let base64 = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let direct = |c: u8| c <= 127 && c != b'+';
    let (mut shifted, mut bits, mut buffer, mut surrogate, mut start) = (false, 0u32, 0u32, 0u32, 0usize);
    let mut s = 0;
    while s < view.len() {
        let ch = view[s];
        if shifted {
            if let Some(value) = base64(ch) {
                buffer = buffer << 6 | value;
                bits += 6;
                s += 1;
                if bits >= 16 {
                    let unit = buffer >> (bits - 16);
                    bits -= 16;
                    buffer &= (1 << bits) - 1;
                    if surrogate != 0 {
                        if (0xDC00..0xE000).contains(&unit) {
                            write(0x10000 + ((surrogate - 0xD800) << 10) + (unit - 0xDC00));
                            surrogate = 0;
                            continue;
                        }
                        write(surrogate);
                        surrogate = 0;
                    }
                    if (0xD800..0xDC00).contains(&unit) {
                        surrogate = unit;
                    } else {
                        write(unit);
                    }
                }
            } else {
                shifted = false;
                if bits >= 6 || (bits > 0 && buffer != 0) {
                    // a partial character or non-zero padding bits in the shift sequence
                    return Err(start);
                }
                if surrogate != 0 && direct(ch) {
                    write(surrogate);
                }
                surrogate = 0;
                if ch == b'-' {
                    s += 1;
                }
            }
        } else if ch == b'+' {
            start = s;
            s += 1;
            if s < view.len() && view[s] == b'-' {
                s += 1;
                write(b'+' as u32);
            } else if s < view.len() && base64(view[s]).is_none() {
                return Err(start);
            } else {
                shifted = true;
                surrogate = 0;
                bits = 0;
                buffer = 0;
            }
        } else if direct(ch) {
            s += 1;
            write(ch as u32);
        } else {
            return Err(s);
        }
    }
    if shifted && (surrogate != 0 || bits >= 6 || (bits > 0 && buffer != 0)) {
        return Err(UNTERMINATED);
    }
    Ok(out)
}

/// Decodes a window and counts its characters; the error is the offset of the first byte that
/// does not decode, as the Python decoders report it.
fn decode(view: &[u8], codec: Codec) -> std::result::Result<Decoded, usize> {
    let classes = classes();
    let mut out = Decoded { total: 0, bad: 0, ends_with_nul: false };
    match codec {
        Codec::Utf7 => return decode_utf7(view),
        Codec::Utf8 => {
            let text = match std::str::from_utf8(view) {
                Ok(text) => text,
                Err(error) => return Err(error.valid_up_to()),
            };
            for c in text.chars() {
                out.total += 1;
                let cp = c as usize;
                if cp < 0x10000 && classes[cp] & 1 != 0 {
                    out.bad += 1;
                }
            }
        }
        Codec::Utf16 { big } => {
            let unit = |k: usize| {
                let pair = [view[k], view[k + 1]];
                (if big { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) }) as usize
            };
            let end = view.len() - view.len() % 2;
            if end != view.len() {
                return Err(end);
            }
            let mut k = 0;
            let mut last = usize::MAX;
            while k < end {
                let u = unit(k);
                k += 2;
                out.total += 1;
                if (0xD800..0xDC00).contains(&u) && k < end && (0xDC00..0xE000).contains(&unit(k)) {
                    // a surrogate pair is one character above the basic plane, which is text
                    k += 2;
                    last = 0x10000;
                    continue;
                }
                last = u;
                if classes[u] & 1 != 0 {
                    out.bad += 1;
                }
            }
            out.ends_with_nul = last == 0;
        }
        Codec::Utf32 { big } => {
            let end = view.len() - view.len() % 4;
            let mut last = usize::MAX;
            for k in (0..end).step_by(4) {
                let quad = [view[k], view[k + 1], view[k + 2], view[k + 3]];
                let cp = (if big { u32::from_be_bytes(quad) } else { u32::from_le_bytes(quad) }) as usize;
                if cp > 0x10FFFF {
                    return Err(k);
                }
                out.total += 1;
                if cp < 0x10000 && classes[cp] & 1 != 0 {
                    out.bad += 1;
                }
                last = cp;
            }
            if end != view.len() {
                return Err(end);
            }
            out.ends_with_nul = last == 0;
        }
        Codec::Legacy(index) => {
            let single = &LEGACY[index].single;
            let (flat, rows) = &doubles()[index];
            let mut k = 0;
            while k < view.len() {
                let class = match single[view[k] as usize] {
                    3 => {
                        let Some(trail) = view.get(k + 1) else { return Err(k) };
                        let class = flat[rows[view[k] as usize] as usize * 256 + *trail as usize];
                        if class == 2 {
                            return Err(k);
                        }
                        k += 2;
                        class
                    }
                    2 => return Err(k),
                    class => {
                        k += 1;
                        class
                    }
                };
                out.total += 1;
                out.bad += class as i64;
            }
        }
    }
    Ok(out)
}

fn window_offsets(length: usize, window: usize, count: usize, step: usize) -> Vec<usize> {
    if count == 0 || length <= window {
        return vec![0];
    }
    let span = length - window;
    let count = count.min(span);
    let mut offsets: Vec<usize> = Vec::with_capacity(count + 1);
    for k in 0..=count {
        let mut offset = k * span / count;
        if step > 1 {
            offset -= offset % step;
        }
        if !offsets.contains(&offset) {
            offsets.push(offset);
        }
    }
    offsets
}

fn decode_window(view: &[u8], mut start: usize, mut end: usize, codec: Codec, step: usize) -> Option<Decoded> {
    let mut skipped = 0;
    let mut extended = 0;
    loop {
        let position = match decode(sub(view, start, end), codec) {
            Ok(decoded) => return Some(decoded),
            Err(position) => position,
        };
        if position == UNTERMINATED {
            // a window that ends inside a shifted run of UTF-7 is extended over the rest of it
            let run_end = (end..view.len()).find(|k| !(view[*k].is_ascii_alphanumeric() || matches!(view[*k], b'+' | b'/')));
            let Some(run_end) = run_end else { return None };
            if extended == MAX_CHARACTER_SIZE - 1 {
                return None;
            }
            end = run_end + 1;
            extended += 1;
        } else if position < MAX_CHARACTER_SIZE {
            if start == 0 || step > 1 || skipped == MAX_CHARACTER_SIZE - 1 {
                return None;
            }
            start += step;
            skipped += 1;
        } else if position as isize > end as isize - start as isize - MAX_CHARACTER_SIZE as isize {
            if extended == MAX_CHARACTER_SIZE - 1 {
                return None;
            }
            end += step;
            extended += 1;
        } else {
            return None;
        }
    }
}

fn windows_hold_text(view: &[u8], offsets: &[usize], window: usize, codec: Codec, step: usize, maxbad: f64) -> bool {
    let capacity = ((window + MAX_CHARACTER_SIZE) / step) as i64;
    let mut total = 0i64;
    let mut bad = 0i64;
    for (index, offset) in offsets.iter().enumerate() {
        let Some(decoded) = decode_window(view, *offset, offset + window, codec, step) else { return false };
        total += decoded.total;
        bad += decoded.bad;
        if step > 1 && decoded.ends_with_nul && offset + window >= view.len() {
            bad -= 1;
        }
        let remaining = (offsets.len() - index - 1) as i64;
        if bad > (maxbad * (total + remaining * capacity) as f64) as i64 {
            return false;
        }
    }
    bad <= (maxbad * total as f64) as i64
}

/// The number of bytes that are printable ASCII or white space; a terminating null byte counts.
fn ascii_count(bytes: &[u8]) -> usize {
    let mut count = bytes.iter().filter(|b| matches!(**b, 0x20..=0x7F | 9 | 10 | 13)).count();
    if bytes.last() == Some(&0) && count > 0 {
        count += 1;
    }
    count
}

fn strided(view: &[u8], start: usize, stop: usize, step: usize) -> Vec<u8> {
    let stop = stop.min(view.len());
    (start..stop).step_by(step).map(|k| view[k]).collect()
}

/// Whether `guess_text_encoding` finds an encoding under which the data is text.
fn text(data: &[u8]) -> bool {
    let view = data;
    let maxbad = 1.0 - ASCII_RATIO;
    let (mut step, mut bom, mut lsb) = (1usize, 0usize, 0usize);
    let mut enc: Option<Codec> = None;

    if data.starts_with(b"\xEF\xBB\xBF") {
        bom = 3;
        enc = Some(Codec::Utf8);
    } else if data.starts_with(b"\xFF\xFE\0\0") {
        (step, bom, lsb) = (4, 4, 4);
        enc = Some(Codec::Utf32 { big: false });
    } else if data.starts_with(b"\0\0\xFE\xFF") {
        (step, bom, lsb) = (4, 4, 7);
        enc = Some(Codec::Utf32 { big: true });
    } else if data.starts_with(b"\xFF\xFE") {
        (step, bom, lsb) = (2, 2, 2);
        enc = Some(Codec::Utf16 { big: false });
    } else if data.starts_with(b"\xFE\xFF") {
        (step, bom, lsb) = (2, 2, 3);
        enc = Some(Codec::Utf16 { big: true });
    } else if data.len() >= 4 && data.starts_with(b"+/v") && matches!(data[3], b'8' | b'9' | b'+' | b'/') {
        bom = if data.get(4) == Some(&b'-') { 5 } else { 4 };
        enc = Some(Codec::Utf7);
    } else if view.len() % 2 == 0 {
        let sparse = |start: usize| {
            let win = strided(view, start, WINDOW_SIZE, 2);
            !win.is_empty() && ascii_count(&win) as f64 / win.len() as f64 <= maxbad
        };
        let u16le = sparse(1);
        let u16be = sparse(0);
        if u16le {
            if u16be {
                return false;
            }
            enc = Some(Codec::Utf16 { big: false });
            (step, lsb) = (2, 0);
        } else if u16be {
            enc = Some(Codec::Utf16 { big: true });
            (step, lsb) = (2, 1);
        }
    }

    let win = strided(view, lsb, WINDOW_SIZE, step);

    if data.len() <= bom {
        return false;
    }

    let mut window = WINDOW_SIZE.min(view.len());
    if step > 1 {
        window = step.max(window - window % step);
    }
    let offsets = window_offsets(view.len(), window, SAMPLE_COUNT, step);
    // A buffer shorter than one character of a multi-byte format has a window that is longer
    // than itself; the reference rejects it below before the span is used for anything.
    let span = view.len().saturating_sub(window);
    let mut more: Vec<usize> = if SAMPLE_COUNT * ESCALATION * window > span {
        (0..span).step_by(window).chain([span]).collect()
    } else {
        let mut all = offsets.clone();
        all.extend(window_offsets(view.len(), window, SAMPLE_COUNT * ESCALATION, step));
        all
    };
    more.sort_unstable();
    more.dedup();

    let codec_holds_text = |codec: Codec| -> bool {
        if windows_hold_text(view, &offsets, window, codec, step, maxbad) {
            return true;
        }
        if matches!(codec, Codec::Legacy(_)) {
            return false;
        }
        windows_hold_text(view, &more, window, codec, step, maxbad)
    };

    if step > 1 {
        if data.len() % step != 0 {
            return false;
        }
        if bom == 0 && (win.is_empty() || (ascii_count(&win) as f64 / win.len() as f64) < ASCII_RATIO) {
            return false;
        }
        return codec_holds_text(enc.unwrap());
    }

    match enc {
        Some(codec) => codec_holds_text(codec),
        None => {
            // The order of `ENCODINGS` in the reference, where the first entry is UTF-8.
            if codec_holds_text(Codec::Utf8) {
                return true;
            }
            (0..LEGACY.len()).any(|index| codec_holds_text(Codec::Legacy(index)))
        }
    }
}

/// Whether the data adheres to a known file format: `get_structured_data_type(data) is not None`.
/// Fails where the reference raises an exception, which it does for some truncated headers.
pub fn has_structure(data: &[u8]) -> Result<bool> {
    Ok(pe(data)?
        || elf(data)
        || macho(data)
        || reg(data)
        || microsoft(data)
        || office_xml(data)
        || compression(data)
        || image(data)?
        || media(data)
        || serialization(data)?
        || quarantine(data)
        || misc_binary(data)
        || text(data))
}
