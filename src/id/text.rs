//! Whether a buffer is text, and in which encoding: a port of `guess_text_encoding` from
//! `refinery.lib.id`.
//!
//! The reference decodes windows of the buffer with the codecs of Python and counts the
//! characters that do not belong into text. Here, every codec is a decoder that reports the same
//! error offsets as the one of Python and classifies the characters with tables that were
//! generated from Python's `unicodedata` and codecs (see `tables.rs`).

use std::sync::OnceLock;

use super::sub;
use super::tables::{LEGACY, NONTEXT_LEGACY, NONTEXT_UTF};
use crate::error::{Error, Result};

/// The codecs that are tried for text without a byte order mark, in this order.
pub const ENCODINGS: [&str; 17] = [
    "utf8",
    "cp1252",
    "cp1250",
    "cp1251",
    "cp1253",
    "cp1254",
    "cp1255",
    "cp1256",
    "cp1257",
    "cp1258",
    "gbk",
    "iso_8859_1",
    "iso_8859_14",
    "big5",
    "cp874",
    "shift_jis",
    "uhc",
];

/// The encoding of a text: the name of the Python codec, the offset behind the byte order mark
/// (zero if there is none), the offset of the first low byte of a character (odd for big endian
/// encodings), and the size of an encoded character in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextEncoding {
    pub codec: &'static str,
    pub bom: usize,
    pub lsb: usize,
    pub step: usize,
}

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

impl Codec {
    fn name(self) -> &'static str {
        match self {
            Codec::Utf8 => "utf8",
            Codec::Utf7 => "utf7",
            Codec::Utf16 { big: false } => "utf-16le",
            Codec::Utf16 { big: true } => "utf-16be",
            Codec::Utf32 { big: false } => "utf-32le",
            Codec::Utf32 { big: true } => "utf-32be",
            Codec::Legacy(index) => LEGACY[index].name,
        }
    }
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

/// The start offsets of the windows through which a buffer is inspected: the window at its
/// start and `count` further windows spread evenly over the rest, aligned to whole characters.
fn window_offsets(length: usize, window: usize, count: usize, step: usize) -> Vec<usize> {
    if count == 0 || length <= window {
        return vec![0];
    }
    let span = length - window;
    let count = count.min(span);
    let mut offsets: Vec<usize> = Vec::with_capacity(count.min(0x1000) + 1);
    let mut last = usize::MAX;
    for k in 0..=count {
        let mut offset = (k as u128 * span as u128 / count as u128) as usize;
        if step > 1 {
            offset -= offset % step;
        }
        // the offsets ascend, so that a duplicate is a repetition of the last one
        if offset != last {
            offsets.push(offset);
            last = offset;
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

/// The least significant byte of every character of a text in the given encoding.
pub(crate) fn low_bytes(data: &[u8], encoding: &TextEncoding) -> Vec<u8> {
    strided(data, encoding.lsb, data.len(), encoding.step)
}

/// Whether the input is likely text, and in which encoding; `None` if it is unlikely to be
/// text. The window size is 4096 bytes, ten further windows are sampled from a buffer that is
/// longer, and no more than 2% of the characters may be characters that text does not hold.
pub fn guess_text_encoding(data: &[u8]) -> Option<TextEncoding> {
    guess(data, 0x1000, 10, 0.98)
}

/// `guess_text_encoding` with its parameters. A buffer that is longer than `window_size` is
/// inspected through the window at its start and `sample_count` further windows spread evenly
/// over the rest; it counts as text when every window decodes in the same codec and the
/// decoded characters hold no more than the fraction `1 - ascii_ratio` of non-text characters.
/// Fails if the window size is zero.
pub fn guess_text_encoding_with(
    data: &[u8],
    window_size: usize,
    sample_count: usize,
    ascii_ratio: f64,
) -> Result<Option<TextEncoding>> {
    if window_size < 1 {
        return Err(Error::Value("the window size must be a positive number of bytes".into()));
    }
    Ok(guess(data, window_size, sample_count, ascii_ratio))
}

fn guess(data: &[u8], window_size: usize, sample_count: usize, ascii_ratio: f64) -> Option<TextEncoding> {
    let view = data;
    let maxbad = 1.0 - ascii_ratio;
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
        // The mark of UTF-7 is a shifted run, closed by a dash when the text behind it starts
        // with a character of the ASCII alphabet; the offset skips that dash.
        bom = if data.get(4) == Some(&b'-') { 5 } else { 4 };
        enc = Some(Codec::Utf7);
    } else if view.len() % 2 == 0 {
        let sparse = |start: usize| {
            let win = strided(view, start, window_size, 2);
            !win.is_empty() && ascii_count(&win) as f64 / win.len() as f64 <= maxbad
        };
        let u16le = sparse(1);
        let u16be = sparse(0);
        if u16le {
            if u16be {
                return None;
            }
            enc = Some(Codec::Utf16 { big: false });
            (step, lsb) = (2, 0);
        } else if u16be {
            enc = Some(Codec::Utf16 { big: true });
            (step, lsb) = (2, 1);
        }
    }

    let win = strided(view, lsb, window_size, step);

    if data.len() <= bom {
        return None;
    }

    let mut window = window_size.min(view.len());
    if step > 1 {
        window = step.max(window - window % step);
    }
    let offsets = window_offsets(view.len(), window, sample_count, step);
    // A buffer shorter than one character of a multi-byte format has a window that is longer
    // than itself; the reference rejects it below before the span is used for anything.
    let span = view.len().saturating_sub(window);
    // The wider sample is computed only when a transformation format asks for it.
    let more = || -> Vec<usize> {
        let mut more: Vec<usize> = if (sample_count as u128) * (ESCALATION as u128) * (window as u128) > span as u128 {
            (0..span).step_by(window).chain([span]).collect()
        } else {
            let mut all = offsets.clone();
            all.extend(window_offsets(view.len(), window, sample_count * ESCALATION, step));
            all
        };
        more.sort_unstable();
        more.dedup();
        more
    };

    let codec_holds_text = |codec: Codec| -> bool {
        if windows_hold_text(view, &offsets, window, codec, step, maxbad) {
            return true;
        }
        if matches!(codec, Codec::Legacy(_)) {
            return false;
        }
        windows_hold_text(view, &more(), window, codec, step, maxbad)
    };

    let found = |codec: Codec| TextEncoding { codec: codec.name(), bom, lsb, step };

    if step > 1 {
        if data.len() % step != 0 {
            return None;
        }
        if bom == 0 && (win.is_empty() || (ascii_count(&win) as f64 / win.len() as f64) < ascii_ratio) {
            return None;
        }
        let codec = enc?;
        return codec_holds_text(codec).then(|| found(codec));
    }

    match enc {
        Some(codec) => codec_holds_text(codec).then(|| found(codec)),
        None => {
            // The order of `ENCODINGS` in the reference, where the first entry is UTF-8.
            if codec_holds_text(Codec::Utf8) {
                return Some(found(Codec::Utf8));
            }
            (0..LEGACY.len()).map(Codec::Legacy).find(|codec| codec_holds_text(*codec)).map(found)
        }
    }
}

/// If the input looks like text, the least significant byte of each encoded character;
/// otherwise `None`. For text with one byte per character, this is the input itself.
pub fn ascii_view(data: &[u8]) -> Option<Vec<u8>> {
    guess_text_encoding(data).map(|encoding| low_bytes(data, &encoding))
}

/// `ascii_view` with the parameters of `guess_text_encoding_with`.
pub fn ascii_view_with(data: &[u8], window_size: usize, sample_count: usize, ascii_ratio: f64) -> Result<Option<Vec<u8>>> {
    Ok(guess_text_encoding_with(data, window_size, sample_count, ascii_ratio)?.map(|encoding| low_bytes(data, &encoding)))
}
