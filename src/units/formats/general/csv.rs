//! `csv`: converts the rows of a CSV document with header into JSON and back.
//!
//! The reference implementation reads with `csv.reader` of the standard library through a text
//! wrapper. Both are ported here: the text wrapper decodes the input in chunks and translates
//! all line ends, and the reader is the state machine of `Modules/_csv.c` for the dialect
//! `excel` with `skipinitialspace`.

use num_bigint::BigInt;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::json::{self, Json};
use crate::unit::{Out, Unit};

/// Extracts the rows of a CSV document with header and converts them into JSON chunks.
#[derive(Default)]
pub struct Csv;

/// `csv.field_size_limit()`.
const FIELD_LIMIT: usize = 131072;
/// The number of bytes that `io.TextIOWrapper` reads and decodes at a time.
const CHUNK_SIZE: usize = 8192;
/// `sys.get_int_max_str_digits()`.
const MAX_DIGITS: usize = 4300;

/// The first character of every range of ten decimal digits in Unicode 15.1, which is the
/// version of the Unicode database in the reference interpreter.
static DECIMAL_ZEROS: [u32; 68] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66, 0xDE6, 0xE50, 0xED0,
    0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620,
    0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10, 0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0,
    0x112F0, 0x11450, 0x114D0, 0x11650, 0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0, 0x11F50,
    0x16A60, 0x16AC0, 0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E950,
    0x1FBF0,
];

/// The characters for which `str.isdigit` is true and `str.isdecimal` is not: superscripts,
/// circled digits and the like.
static OTHER_DIGITS: [(u32, u32); 20] = [
    (0xB2, 0xB3),
    (0xB9, 0xB9),
    (0x1369, 0x1371),
    (0x19DA, 0x19DA),
    (0x2070, 0x2070),
    (0x2074, 0x2079),
    (0x2080, 0x2089),
    (0x2460, 0x2468),
    (0x2474, 0x247C),
    (0x2488, 0x2490),
    (0x24EA, 0x24EA),
    (0x24F5, 0x24FD),
    (0x24FF, 0x24FF),
    (0x2776, 0x277E),
    (0x2780, 0x2788),
    (0x278A, 0x2792),
    (0x10A40, 0x10A43),
    (0x10E60, 0x10E68),
    (0x11052, 0x1105A),
    (0x1F100, 0x1F10A),
];

/// `str.isprintable` for the characters from U+0080 on, as the lengths of alternating runs of
/// characters that are not printable and characters that are; the first run is not printable.
/// Generated from the Unicode database of the reference interpreter (Unicode 15.1).
#[rustfmt::skip]
static PRINTABLE_RUNS: [u32; 1423] = [
    33, 12, 1, 714, 2, 6, 4, 7, 1, 1, 1, 20, 1, 397, 1, 38, 2, 50, 2, 3, 1, 55, 8, 27, 4, 6, 17, 22, 1, 192, 1, 48,
    2, 59, 2, 101, 14, 59, 2, 49, 2, 15, 1, 28, 2, 1, 1, 11, 5, 31, 9, 74, 1, 161, 1, 8, 2, 2, 2, 22, 1, 7, 1, 1, 3,
    4, 2, 9, 2, 2, 2, 4, 8, 1, 4, 2, 1, 5, 2, 25, 2, 3, 1, 6, 4, 2, 2, 22, 1, 7, 1, 2, 1, 2, 1, 2, 2, 1, 1, 5, 4, 2,
    2, 3, 3, 1, 7, 4, 1, 1, 7, 17, 10, 3, 1, 9, 1, 3, 1, 22, 1, 7, 1, 2, 1, 5, 2, 10, 1, 3, 1, 3, 2, 1, 15, 4, 2,
    12, 7, 7, 1, 3, 1, 8, 2, 2, 2, 22, 1, 7, 1, 2, 1, 5, 2, 9, 2, 2, 2, 3, 7, 3, 4, 2, 1, 5, 2, 18, 10, 2, 1, 6, 3,
    3, 1, 4, 3, 2, 1, 1, 1, 2, 3, 2, 3, 3, 3, 12, 4, 5, 3, 3, 1, 4, 2, 1, 6, 1, 14, 21, 5, 13, 1, 3, 1, 23, 1, 16,
    2, 9, 1, 3, 1, 4, 7, 2, 1, 3, 2, 1, 2, 4, 2, 10, 7, 22, 1, 3, 1, 23, 1, 10, 1, 5, 2, 9, 1, 3, 1, 4, 7, 2, 6, 2,
    1, 4, 2, 10, 1, 3, 12, 13, 1, 3, 1, 51, 1, 3, 1, 6, 4, 16, 2, 26, 1, 3, 1, 18, 3, 24, 1, 9, 1, 1, 2, 7, 3, 1, 4,
    6, 1, 1, 1, 8, 6, 10, 2, 3, 12, 58, 4, 29, 37, 2, 1, 1, 1, 5, 1, 24, 1, 1, 1, 23, 2, 5, 1, 1, 1, 7, 1, 10, 2, 4,
    32, 72, 1, 36, 4, 39, 1, 36, 1, 15, 1, 13, 37, 198, 1, 1, 5, 1, 2, 377, 1, 4, 2, 7, 1, 1, 1, 4, 2, 41, 1, 4, 2,
    33, 1, 4, 2, 7, 1, 1, 1, 4, 2, 15, 1, 57, 1, 4, 2, 67, 2, 32, 3, 26, 6, 86, 2, 6, 2, 640, 1, 28, 3, 89, 7, 22,
    9, 24, 9, 20, 12, 13, 1, 3, 1, 2, 12, 94, 2, 10, 6, 10, 6, 14, 1, 11, 6, 89, 7, 43, 5, 70, 10, 31, 1, 12, 4, 12,
    4, 1, 3, 42, 2, 5, 11, 44, 4, 26, 6, 11, 3, 62, 2, 65, 1, 29, 2, 11, 6, 10, 6, 14, 2, 31, 49, 77, 3, 47, 1, 116,
    8, 60, 3, 15, 3, 60, 7, 43, 2, 11, 8, 43, 5, 534, 2, 6, 2, 38, 2, 6, 2, 8, 1, 1, 1, 1, 1, 1, 1, 31, 2, 53, 1,
    15, 1, 14, 2, 6, 1, 19, 2, 3, 1, 9, 17, 24, 8, 47, 17, 2, 2, 27, 1, 13, 3, 33, 15, 33, 15, 140, 4, 663, 25, 11,
    21, 1812, 2, 32, 1, 349, 5, 45, 1, 1, 5, 1, 2, 56, 7, 2, 14, 24, 9, 7, 1, 7, 1, 7, 1, 7, 1, 7, 1, 7, 1, 7, 1, 7,
    1, 126, 34, 26, 1, 89, 12, 214, 26, 16, 1, 63, 1, 86, 2, 103, 5, 43, 1, 94, 1, 84, 11, 48, 1, 29293, 3, 55, 9,
    348, 20, 184, 8, 203, 5, 2, 1, 1, 1, 5, 24, 59, 3, 10, 6, 56, 8, 70, 8, 12, 6, 116, 11, 30, 3, 78, 1, 11, 4, 33,
    1, 55, 9, 14, 2, 10, 2, 103, 24, 28, 10, 6, 2, 6, 2, 6, 9, 7, 1, 7, 1, 60, 4, 126, 2, 10, 6, 11172, 12, 23, 4,
    49, 8452, 366, 2, 106, 38, 7, 12, 5, 5, 26, 1, 5, 1, 1, 1, 2, 1, 2, 1, 125, 16, 445, 2, 54, 7, 1, 32, 42, 6, 51,
    1, 19, 1, 4, 4, 5, 1, 135, 4, 190, 3, 6, 2, 6, 2, 6, 2, 3, 3, 7, 1, 7, 13, 2, 2, 12, 1, 26, 1, 19, 1, 2, 1, 15,
    2, 14, 34, 123, 5, 3, 4, 45, 3, 88, 1, 13, 3, 1, 47, 46, 130, 29, 3, 49, 15, 28, 4, 36, 9, 30, 5, 43, 5, 30, 1,
    37, 4, 14, 42, 158, 2, 10, 6, 36, 4, 36, 4, 40, 8, 52, 11, 12, 1, 15, 1, 7, 1, 2, 1, 11, 1, 15, 1, 7, 1, 2, 67,
    311, 9, 22, 10, 8, 24, 6, 1, 42, 1, 9, 69, 6, 2, 1, 1, 44, 1, 2, 3, 1, 2, 23, 1, 72, 8, 9, 48, 19, 1, 2, 5, 33,
    3, 27, 5, 1, 64, 56, 4, 20, 2, 50, 1, 2, 5, 8, 1, 3, 1, 29, 2, 3, 4, 10, 7, 9, 7, 64, 32, 39, 4, 12, 9, 54, 3,
    29, 2, 27, 5, 26, 7, 4, 12, 7, 80, 73, 55, 51, 13, 51, 7, 46, 8, 10, 294, 31, 1, 42, 1, 3, 2, 2, 75, 43, 8, 42,
    22, 26, 38, 28, 20, 23, 9, 78, 4, 36, 9, 62, 1, 5, 13, 25, 7, 10, 6, 53, 1, 18, 8, 39, 9, 96, 1, 20, 11, 18, 1,
    47, 62, 7, 1, 1, 1, 4, 1, 15, 1, 11, 6, 59, 5, 10, 6, 4, 1, 8, 2, 2, 2, 22, 1, 7, 1, 2, 1, 5, 1, 10, 2, 2, 2, 3,
    2, 1, 6, 1, 5, 7, 2, 7, 3, 5, 139, 92, 1, 5, 30, 72, 8, 10, 166, 54, 2, 38, 34, 69, 11, 10, 6, 13, 19, 58, 6,
    10, 54, 27, 2, 15, 4, 23, 185, 60, 100, 83, 12, 8, 2, 1, 2, 8, 1, 2, 1, 30, 1, 2, 2, 12, 9, 10, 70, 8, 2, 46, 2,
    11, 27, 72, 8, 83, 13, 73, 7, 10, 246, 9, 1, 45, 1, 14, 10, 29, 3, 32, 2, 22, 1, 14, 73, 7, 1, 2, 1, 44, 3, 1,
    1, 2, 1, 9, 8, 10, 6, 6, 1, 2, 1, 37, 1, 2, 1, 6, 7, 10, 310, 25, 7, 17, 1, 41, 3, 28, 86, 1, 15, 50, 13, 923,
    102, 111, 1, 5, 11, 196, 2636, 99, 13, 1072, 16, 22, 4010, 583, 8633, 569, 7, 31, 1, 10, 4, 81, 1, 10, 6, 30, 2,
    6, 10, 70, 10, 10, 1, 7, 1, 21, 5, 19, 688, 91, 101, 75, 4, 57, 7, 17, 64, 5, 11, 2, 14, 6136, 8, 1238, 42, 9,
    8935, 4, 1, 7, 1, 2, 1, 291, 15, 1, 29, 3, 2, 1, 14, 4, 8, 396, 2308, 107, 5, 13, 3, 9, 7, 10, 2, 4, 4704, 46,
    2, 23, 9, 116, 60, 246, 10, 39, 2, 74, 8, 112, 21, 70, 122, 20, 12, 20, 12, 87, 9, 25, 135, 85, 1, 71, 1, 2, 2,
    1, 2, 2, 2, 4, 1, 12, 1, 1, 1, 7, 1, 65, 1, 4, 2, 8, 1, 7, 1, 28, 1, 4, 1, 5, 1, 1, 3, 7, 1, 340, 2, 292, 2,
    702, 15, 5, 1, 15, 1104, 31, 6, 6, 213, 7, 1, 17, 2, 7, 1, 2, 1, 5, 5, 62, 33, 1, 112, 45, 3, 14, 2, 10, 4, 2,
    320, 31, 17, 58, 5, 1, 464, 42, 742, 7, 1, 4, 1, 2, 1, 15, 1, 197, 2, 16, 41, 76, 4, 10, 4, 2, 785, 68, 76, 61,
    194, 4, 1, 27, 1, 2, 1, 1, 2, 1, 1, 10, 1, 4, 1, 1, 1, 1, 6, 1, 4, 1, 1, 1, 1, 1, 1, 3, 1, 2, 1, 1, 2, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 2, 4, 1, 7, 1, 4, 1, 4, 1, 1, 1, 10, 1, 17, 5, 3, 1, 5, 1, 17, 52, 2, 270, 44, 4,
    100, 12, 15, 2, 15, 1, 15, 1, 37, 10, 174, 56, 29, 13, 44, 4, 9, 7, 2, 14, 6, 154, 984, 4, 17, 3, 13, 3, 119, 4,
    95, 6, 12, 4, 1, 15, 12, 4, 56, 8, 10, 6, 40, 8, 30, 2, 2, 78, 340, 12, 14, 2, 13, 3, 9, 7, 46, 1, 7, 8, 14, 4,
    9, 7, 9, 7, 147, 1, 55, 37, 10, 1030, 42720, 32, 4154, 6, 222, 2, 5762, 14, 7473, 15, 622, 2466, 542, 1506,
    4939, 5, 4192, 712016, 240, 196112,
];

/// `str.isprintable` for one character.
fn is_printable(c: char) -> bool {
    let code = c as u32;
    if code < 0x80 {
        return (0x20..0x7F).contains(&code);
    }
    let mut start = 0x80;
    for (k, run) in PRINTABLE_RUNS.iter().enumerate() {
        start += run;
        if code < start {
            return k % 2 == 1;
        }
    }
    false
}

/// The module `crate::json` keeps a surrogate without partner, which only JSON can spell, as
/// one of the last 2048 characters of plane 16, and writes each of these characters as a lone
/// surrogate. Text that is not read from JSON can really hold them, so they are replaced by a
/// pair of other private use characters with [`protect`] before the text is written as JSON,
/// and [`restore`] puts them back into what was written.
const PROTECTION: char = '\u{10F7FF}';

/// See [`PROTECTION`].
pub(super) fn protect(text: String) -> String {
    if !text.chars().any(|c| c >= PROTECTION) {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c < PROTECTION {
            out.push(c);
            continue;
        }
        out.push(PROTECTION);
        out.push(if c == PROTECTION { c } else { char::from_u32(c as u32 - 0x1000).unwrap_or(c) });
    }
    out
}

/// See [`PROTECTION`].
pub(super) fn protect_json(value: Json) -> Json {
    match value {
        Json::Str(text) => Json::Str(protect(text)),
        Json::Array(items) => Json::Array(items.into_iter().map(protect_json).collect()),
        Json::Object(items) => {
            Json::Object(items.into_iter().map(|(key, item)| (protect(key), protect_json(item))).collect())
        }
        other => other,
    }
}

/// See [`PROTECTION`].
pub(super) fn restore(written: Vec<u8>) -> Vec<u8> {
    let mut marker = [0u8; 4];
    let marker = PROTECTION.encode_utf8(&mut marker).as_bytes();
    if !written.windows(4).any(|window| window == marker) {
        return written;
    }
    let Ok(text) = std::str::from_utf8(&written) else { return written };
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != PROTECTION {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(PROTECTION) | None => out.push(PROTECTION),
            Some(c) => out.push(char::from_u32(c as u32 + 0x1000).unwrap_or(c)),
        }
    }
    out.into_bytes()
}

/// Whether the JSON document spells a surrogate without partner with an escape sequence. If it
/// does not, then the characters that stand for lone surrogates in the parsed document are what
/// they are.
pub(super) fn spells_surrogates(document: &[u8]) -> bool {
    // A document in UTF-16 or UTF-32 is the same text with zero bytes in between.
    let text: Vec<u8> = document.iter().copied().filter(|b| *b != 0).collect();
    let escape = |at: usize| -> Option<u32> {
        let digits = text.get(at..at + 6)?.strip_prefix(b"\\u")?;
        u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    };
    let mut k = 0;
    while k < text.len() {
        if text[k] != b'\\' {
            k += 1;
            continue;
        }
        match escape(k) {
            Some(0xD800..=0xDBFF) if matches!(escape(k + 6), Some(0xDC00..=0xDFFF)) => k += 12,
            Some(0xD800..=0xDFFF) => return true,
            Some(_) => k += 6,
            None => k += 2,
        }
    }
    false
}

/// The value of a decimal digit: `unicodedata.decimal`.
pub(super) fn decimal_value(c: char) -> Option<u32> {
    let code = c as u32;
    let at = DECIMAL_ZEROS.partition_point(|zero| *zero <= code);
    let zero = *DECIMAL_ZEROS.get(at.checked_sub(1)?)?;
    (code - zero < 10).then_some(code - zero)
}

/// `str.isdigit` for one character.
fn is_digit(c: char) -> bool {
    let code = c as u32;
    decimal_value(c).is_some() || OTHER_DIGITS.iter().any(|(a, b)| (*a..=*b).contains(&code))
}

/// The quote character and the delimiter, after the checks of `csv.Dialect`.
struct Dialect {
    quote: char,
    delim: char,
    /// Whether the characters that stand for lone surrogates are lone surrogates.
    surrogates: bool,
}

fn dialect(args: &Args) -> Result<Dialect> {
    fn character(name: &str, raw: &[u8]) -> Result<char> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| Error::Value(format!("'utf-8' codec can't decode the {} character", name)))?;
        let mut chars = text.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => Ok(c),
            _ => Err(Error::Type(format!("\"{}\" must be a 1-character string", name))),
        }
    }
    let quote = character("quotechar", args.bytes("quote")?)?;
    let delim = character("delimiter", args.bytes("delim")?)?;
    if matches!(delim, '\r' | '\n') {
        return Err(Error::Value("bad delimiter value".into()));
    }
    // A space cannot be the quote character of a dialect that skips initial spaces.
    if matches!(quote, '\r' | '\n' | ' ') {
        return Err(Error::Value("bad quotechar value".into()));
    }
    if delim == quote {
        return Err(Error::Value("bad delimiter or quotechar value".into()));
    }
    Ok(Dialect { quote, delim, surrogates: false })
}

/// The lines that `io.TextIOWrapper(MemoryFile(data), 'utf8')` returns, with their line ends
/// translated to line feeds. The wrapper decodes chunks of 8192 bytes, so that all lines which
/// end before a chunk with invalid UTF-8 are read before the error is raised.
struct Lines {
    text: String,
    error: Option<Error>,
    pos: usize,
}

impl Lines {
    fn new(data: &[u8]) -> Lines {
        let mut text = String::with_capacity(data.len());
        let mut error = None;
        // The bytes of an incomplete character at the end of the last chunk.
        let mut pending: Vec<u8> = Vec::new();
        let mut pending_cr = false;
        let mut position = 0;
        loop {
            let chunk = &data[position..(position + CHUNK_SIZE).min(data.len())];
            let last = chunk.is_empty();
            let start = position - pending.len();
            position += chunk.len();
            pending.extend_from_slice(chunk);
            let decoded = match std::str::from_utf8(&pending) {
                Ok(decoded) => decoded,
                Err(e) if e.error_len().is_none() && !last => {
                    std::str::from_utf8(&pending[..e.valid_up_to()]).unwrap_or_default()
                }
                Err(e) => {
                    let at = e.valid_up_to();
                    error = Some(Error::Value(format!(
                        "'utf-8' codec can't decode byte 0x{:02x} in position {}",
                        pending[at],
                        start + at
                    )));
                    break;
                }
            };
            let consumed = decoded.len();
            // The decoder for universal newlines holds back a carriage return at the end of a
            // chunk until it knows whether a line feed follows.
            let mut output = String::with_capacity(decoded.len() + 1);
            if pending_cr && (!decoded.is_empty() || last) {
                output.push('\r');
                pending_cr = false;
            }
            output.push_str(decoded);
            if output.ends_with('\r') && !last {
                output.pop();
                pending_cr = true;
            }
            if output.contains('\r') {
                output = output.replace("\r\n", "\n").replace('\r', "\n");
            }
            text.push_str(&output);
            pending.drain(..consumed);
            if last {
                break;
            }
        }
        if error.is_some() {
            // Only complete lines were returned before the chunk that failed.
            let complete = text.rfind('\n').map_or(0, |at| at + 1);
            text.truncate(complete);
        }
        Lines { text, error, pos: 0 }
    }

    /// The next line with its line end, `None` at the end of the input.
    fn next(&mut self) -> Result<Option<&str>> {
        let rest = &self.text[self.pos..];
        if rest.is_empty() {
            return match self.error.take() {
                Some(error) => Err(error),
                None => Ok(None),
            };
        }
        let end = rest.find('\n').map_or(rest.len(), |at| at + 1);
        self.pos += end;
        Ok(Some(&rest[..end]))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    StartRecord,
    StartField,
    InField,
    InQuotedField,
    QuoteInQuotedField,
    EatCrnl,
}

/// `csv.reader` for a dialect without escape character, with double quotes and without strict
/// mode: a port of `Reader_iternext` and `parse_process_char`.
struct Reader<'a> {
    lines: Lines,
    dialect: &'a Dialect,
    state: State,
    fields: Vec<String>,
    field: String,
    field_len: usize,
}

impl Reader<'_> {
    fn save_field(&mut self) {
        self.fields.push(std::mem::take(&mut self.field));
        self.field_len = 0;
    }

    fn add_char(&mut self, c: char) -> Result<()> {
        if self.field_len >= FIELD_LIMIT {
            return Err(Error::Value(format!("field larger than field limit ({})", FIELD_LIMIT)));
        }
        self.field.push(c);
        self.field_len += 1;
        Ok(())
    }

    /// Processes one character; `None` is the end of a line.
    fn process_char(&mut self, c: Option<char>) -> Result<()> {
        let newline = matches!(c, Some('\n' | '\r'));
        let end = |c: Option<char>| if c.is_none() { State::StartRecord } else { State::EatCrnl };
        let mut state = self.state;
        if state == State::StartRecord {
            match c {
                // An empty line is an empty record.
                None => return Ok(()),
                Some(_) if newline => {
                    self.state = State::EatCrnl;
                    return Ok(());
                }
                Some(_) => state = State::StartField,
            }
        }
        match state {
            State::StartRecord => {}
            State::StartField => {
                if newline || c.is_none() {
                    self.save_field();
                    state = end(c);
                } else if c == Some(self.dialect.quote) {
                    state = State::InQuotedField;
                } else if c == Some(' ') {
                    // Spaces at the start of a field are skipped.
                } else if c == Some(self.dialect.delim) {
                    self.save_field();
                } else if let Some(c) = c {
                    self.add_char(c)?;
                    state = State::InField;
                }
            }
            State::InField => {
                if newline || c.is_none() {
                    self.save_field();
                    state = end(c);
                } else if c == Some(self.dialect.delim) {
                    self.save_field();
                    state = State::StartField;
                } else if let Some(c) = c {
                    self.add_char(c)?;
                }
            }
            State::InQuotedField => {
                if c == Some(self.dialect.quote) {
                    state = State::QuoteInQuotedField;
                } else if let Some(c) = c {
                    self.add_char(c)?;
                }
            }
            State::QuoteInQuotedField => {
                if c == Some(self.dialect.quote) {
                    // A doubled quote is one quote.
                    self.add_char(self.dialect.quote)?;
                    state = State::InQuotedField;
                } else if c == Some(self.dialect.delim) {
                    self.save_field();
                    state = State::StartField;
                } else if newline || c.is_none() {
                    self.save_field();
                    state = end(c);
                } else if let Some(c) = c {
                    self.add_char(c)?;
                    state = State::InField;
                }
            }
            State::EatCrnl => {
                if newline {
                } else if c.is_none() {
                    state = State::StartRecord;
                } else {
                    return Err(Error::Value(
                        "new-line character seen in unquoted field - do you need to open the file with newline=''?"
                            .into(),
                    ));
                }
            }
        }
        self.state = state;
        Ok(())
    }

    /// The next record, `None` at the end of the input.
    fn next(&mut self) -> Result<Option<Vec<String>>> {
        self.fields = Vec::new();
        self.field.clear();
        self.field_len = 0;
        self.state = State::StartRecord;
        loop {
            let line = match self.lines.next()? {
                Some(line) => line.to_string(),
                None => {
                    if self.field_len != 0 || self.state == State::InQuotedField {
                        self.save_field();
                        break;
                    }
                    return Ok(None);
                }
            };
            for c in line.chars() {
                self.process_char(Some(c))?;
            }
            self.process_char(None)?;
            if self.state == State::StartRecord {
                break;
            }
        }
        Ok(Some(std::mem::take(&mut self.fields)))
    }
}

/// Reads exactly `count` ASCII digits; the text ends with a zero byte like a C string.
fn parse_digits(text: &[u8], p: usize, count: usize) -> Option<(usize, i64)> {
    let mut value = 0i64;
    for k in 0..count {
        let digit = text.get(p + k).copied().unwrap_or(0).wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        value = value * 10 + digit as i64;
    }
    Some((p + count, value))
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 31,
    }
}

/// The proleptic Gregorian ordinal of the first day of a year; the first of January in year one
/// is day one.
fn first_day_of_year(year: i64) -> i64 {
    let y = year - 1;
    y * 365 + y / 4 - y / 100 + y / 400 + 1
}

/// `iso_to_ymd`: the calendar date of a day in an ISO week.
fn iso_to_ymd(iso_year: i64, iso_week: i64, iso_day: i64) -> Option<(i64, i64, i64)> {
    if !(1..=9999).contains(&iso_year) {
        return None;
    }
    let first_day = first_day_of_year(iso_year);
    let first_weekday = (first_day + 6) % 7;
    if iso_week <= 0 || iso_week >= 53 {
        // A year has 53 weeks if it starts on a Thursday, or on a Wednesday in a leap year.
        let long = iso_week == 53 && (first_weekday == 3 || (first_weekday == 2 && is_leap(iso_year)));
        if !long {
            return None;
        }
    }
    if iso_day <= 0 || iso_day >= 8 {
        return None;
    }
    let mut week1_monday = first_day - first_weekday;
    if first_weekday > 3 {
        week1_monday += 7;
    }
    let mut ordinal = week1_monday + (iso_week - 1) * 7 + iso_day - 1;
    let mut year = iso_year;
    if ordinal < first_day {
        year -= 1;
    } else if ordinal >= first_day_of_year(iso_year + 1) {
        year += 1;
    }
    ordinal -= first_day_of_year(year);
    let mut month = 1;
    while ordinal >= days_in_month(year, month) {
        ordinal -= days_in_month(year, month);
        month += 1;
    }
    Some((year, month, ordinal + 1))
}

/// `_find_isoformat_datetime_separator`: where the date ends.
fn find_separator(text: &[u8]) -> Option<usize> {
    let len = text.len();
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    if len == 7 {
        return Some(7);
    }
    if at(4) == b'-' {
        if at(5) == b'W' {
            if len < 8 {
                return None;
            }
            if len > 8 && at(8) == b'-' {
                if len == 9 {
                    return None;
                }
                if len > 10 && at(10).is_ascii_digit() {
                    return Some(8);
                }
                return Some(10);
            }
            return Some(8);
        }
        return Some(10);
    }
    if at(4) == b'W' {
        let mut idx = 7;
        while idx < len && at(idx).is_ascii_digit() {
            idx += 1;
        }
        if idx < 9 {
            return Some(idx);
        }
        return Some(if idx % 2 == 0 { 7 } else { 8 });
    }
    Some(8)
}

/// `parse_isoformat_date`; `len` is the position of the separator.
fn parse_date(text: &[u8], len: usize) -> Option<(i64, i64, i64)> {
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    let (mut p, year) = parse_digits(text, 0, 4)?;
    let uses_separator = at(p) == b'-';
    if uses_separator {
        p += 1;
    }
    if at(p) == b'W' {
        p += 1;
        let (next, week) = parse_digits(text, p, 2)?;
        p = next;
        let mut day = 1;
        if p < len {
            if uses_separator {
                p += 1;
                if at(p - 1) != b'-' {
                    return None;
                }
            }
            day = parse_digits(text, p, 1)?.1;
        }
        return iso_to_ymd(year, week, day);
    }
    let (next, month) = parse_digits(text, p, 2)?;
    p = next;
    if uses_separator {
        p += 1;
        if at(p - 1) != b'-' {
            return None;
        }
    }
    let (_, day) = parse_digits(text, p, 2)?;
    Some((year, month, day))
}

/// `parse_hh_mm_ss_ff` for the text from `start` to `end`: the hour, minute, second and
/// microsecond, and whether the text goes on behind what was parsed.
fn parse_hh_mm_ss_ff(text: &[u8], start: usize, end: usize) -> Option<([i64; 4], bool)> {
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    let mut values = [0i64; 4];
    let mut p = start;
    let mut has_separator = true;
    for k in 0..3 {
        let (next, value) = parse_digits(text, p, 2)?;
        values[k] = value;
        p = next;
        let c = at(p);
        p += 1;
        if k == 0 {
            has_separator = c == b':';
        }
        if p >= end {
            return Some((values, c != 0));
        } else if has_separator && c == b':' {
            continue;
        } else if c == b'.' || c == b',' {
            break;
        } else if !has_separator {
            p -= 1;
        } else {
            return None;
        }
    }
    // the fraction of a second
    let to_parse = end.checked_sub(p).filter(|n| *n > 0)?.min(6);
    let (next, mut microsecond) = parse_digits(text, p, to_parse)?;
    p = next;
    for _ in to_parse..6 {
        microsecond *= 10;
    }
    values[3] = microsecond;
    while at(p).is_ascii_digit() {
        p += 1;
    }
    Some((values, at(p) != 0))
}

/// `datetime.fromisoformat(text).isoformat(' ', 'seconds')` of CPython 3.13, `None` where the
/// former raises a `ValueError`.
fn fromisoformat(text: &[u8]) -> Option<String> {
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    let separator = find_separator(text)?;
    let (year, month, day) = parse_date(text, separator)?;
    let mut time = [0i64; 4];
    // The offset from UTC in microseconds.
    let mut offset: Option<i64> = None;
    if text.len() > separator {
        // Any character can separate the date and the time.
        let mut p = separator;
        p += match at(p) {
            lead if lead & 0x80 == 0 => 1,
            lead if lead & 0xF0 == 0xE0 => 3,
            lead if lead & 0xF0 == 0xF0 => 4,
            _ => 2,
        };
        let end = text.len();
        let mut zone = p;
        loop {
            if matches!(at(zone), b'Z' | b'+' | b'-') {
                break;
            }
            zone += 1;
            if zone >= end {
                break;
            }
        }
        let (values, more) = parse_hh_mm_ss_ff(text, p, zone)?;
        time = values;
        if zone == end {
            if more {
                return None;
            }
        } else if at(zone) == b'Z' {
            if at(zone + 1) != 0 {
                return None;
            }
            offset = Some(0);
        } else {
            let sign = if at(zone) == b'-' { -1 } else { 1 };
            let (tz, more) = parse_hh_mm_ss_ff(text, zone + 1, end)?;
            if more {
                return None;
            }
            let seconds = sign * (tz[0] * 3600 + tz[1] * 60 + tz[2]);
            // An offset of zero seconds is UTC, whatever its fraction is.
            offset = Some(if seconds == 0 { 0 } else { seconds * 1_000_000 + sign * tz[3] });
        }
    }
    if let Some(offset) = offset {
        if offset.abs() >= 86400 * 1_000_000 {
            return None;
        }
    }
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if time[0] > 23 || time[1] > 59 || time[2] > 59 {
        return None;
    }
    let mut out = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, time[0], time[1], time[2]);
    if let Some(offset) = offset {
        let sign = if offset < 0 { '-' } else { '+' };
        let offset = offset.abs();
        let (seconds, microseconds) = (offset / 1_000_000, offset % 1_000_000);
        out.push_str(&format!("{}{:02}:{:02}", sign, seconds / 3600, seconds / 60 % 60));
        if microseconds != 0 {
            out.push_str(&format!(":{:02}.{:06}", seconds % 60, microseconds));
        } else if seconds % 60 != 0 {
            out.push_str(&format!(":{:02}", seconds % 60));
        }
    }
    Some(out)
}

/// `refinery.lib.dt.isodate`, formatted with `isoformat(' ', 'seconds')`.
fn isodate(field: &str) -> Option<String> {
    let count = field.chars().count();
    if !(16..=24).contains(&count) {
        return None;
    }
    let end = field.char_indices().nth(19).map_or(field.len(), |(at, _)| at);
    let iso = field[..end].replacen(' ', "T", 1);
    fromisoformat(iso.as_bytes())
}

/// The conversion of a field: numbers become integers and dates are normalized.
fn convert(field: &str) -> Result<Json> {
    if !field.is_empty() && !field.starts_with('0') && field.chars().all(is_digit) {
        // The reference implementation asks `str.isdigit`, which is also true for digits that
        // `int` does not accept, see PYTHON_BUGS.md.
        let mut digits = String::with_capacity(field.len());
        for c in field.chars() {
            let Some(value) = decimal_value(c) else {
                return Err(Error::Value(format!("invalid literal for int() with base 10: '{}'", field)));
            };
            digits.push(char::from(b'0' + value as u8));
        }
        if digits.len() > MAX_DIGITS {
            return Err(Error::Value(format!(
                "Exceeds the limit ({} digits) for integer string conversion: value has {} digits",
                MAX_DIGITS,
                digits.len()
            )));
        }
        let value: BigInt = digits.parse().map_err(|_| Error::Value("invalid literal for int()".into()))?;
        return Ok(Json::Int(value));
    }
    Ok(Json::Str(isodate(field).unwrap_or_else(|| field.to_string())))
}

/// `repr` of a Python string.
fn str_repr(text: &str, surrogates: bool, out: &mut String) {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    out.push(quote);
    for c in text.chars() {
        let code = c as u32;
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            // A lone surrogate, which a Rust string holds as a private use character.
            c if surrogates && json::is_lone_surrogate(c) => out.push_str(&format!("\\ud{:03x}", 0x800 + (code & 0x7FF))),
            _ if code < 0x20 || code == 0x7F => out.push_str(&format!("\\x{:02x}", code)),
            _ if code < 0x7F => out.push(c),
            _ if !is_printable(c) => {
                if code < 0x100 {
                    out.push_str(&format!("\\x{:02x}", code));
                } else if code < 0x10000 {
                    out.push_str(&format!("\\u{:04x}", code));
                } else {
                    out.push_str(&format!("\\U{:08x}", code));
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
}

/// `repr` of a value that `json.loads` returns.
fn py_repr(value: &Json, surrogates: bool, out: &mut String) {
    match value {
        Json::Str(text) => str_repr(text, surrogates, out),
        Json::Array(items) => {
            out.push('[');
            for (k, item) in items.iter().enumerate() {
                if k > 0 {
                    out.push_str(", ");
                }
                py_repr(item, surrogates, out);
            }
            out.push(']');
        }
        Json::Object(items) => {
            out.push('{');
            for (k, (key, item)) in items.iter().enumerate() {
                if k > 0 {
                    out.push_str(", ");
                }
                str_repr(key, surrogates, out);
                out.push_str(": ");
                py_repr(item, surrogates, out);
            }
            out.push('}');
        }
        other => out.push_str(&other.py_str()),
    }
}

/// `str` of a value that `json.loads` returns.
fn py_str(value: &Json, surrogates: bool) -> String {
    match value {
        Json::Str(text) => text.clone(),
        other => {
            let mut out = String::new();
            py_repr(other, surrogates, &mut out);
            out
        }
    }
}

/// `csv.writer` with minimal quoting and the line terminator of the dialect `excel`.
struct Writer<'a> {
    dialect: &'a Dialect,
    out: String,
}

impl Writer<'_> {
    fn row<S: AsRef<str>>(&mut self, fields: &[S]) -> Result<()> {
        let (quote, delim) = (self.dialect.quote, self.dialect.delim);
        for (k, field) in fields.iter().enumerate() {
            let field = field.as_ref();
            if self.dialect.surrogates && json::has_lone_surrogate(field) {
                return Err(Error::Value("'utf-8' codec can't encode character: surrogates not allowed".into()));
            }
            if k > 0 {
                self.out.push(delim);
            }
            let quoted = field.chars().any(|c| c == delim || c == quote || c == '\n' || c == '\r')
                || (field.is_empty() && (fields.len() == 1 || delim == ' '));
            if !quoted {
                self.out.push_str(field);
                continue;
            }
            self.out.push(quote);
            for c in field.chars() {
                if c == quote {
                    self.out.push(quote);
                }
                self.out.push(c);
            }
            self.out.push(quote);
        }
        self.out.push_str("\r\n");
        Ok(())
    }
}

/// The function `json_to_csv` of the reference implementation.
fn json_to_csv(table: Json, dialect: &Dialect) -> Result<Vec<u8>> {
    let table: Vec<Json> = match table {
        Json::Object(items) => items
            .into_iter()
            .map(|(name, value)| Json::Object(vec![("Name".to_string(), Json::Str(name)), ("Value".to_string(), value)]))
            .collect(),
        Json::Array(items) => items,
        _ => return Err(Error::Value("Input must be a JSON list.".into())),
    };

    // A list of lists of strings is written as it is.
    let mut writer = Writer { dialect, out: String::new() };
    let mut plain = true;
    for row in &table {
        let strings: Option<Vec<&str>> = row.as_array().and_then(|items| items.iter().map(Json::as_str).collect());
        match strings {
            Some(strings) => writer.row(&strings)?,
            None => {
                plain = false;
                break;
            }
        }
    }
    if plain {
        return Ok(writer.out.into_bytes());
    }

    // Everything else is a list of objects whose keys are the columns. A row that is a list or a
    // string is iterated for its keys like an object by the reference implementation.
    let mut keys: Vec<String> = Vec::new();
    let mut add = |key: &str| {
        if !keys.iter().any(|k| k == key) {
            keys.push(key.to_string());
        }
    };
    for row in &table {
        match row {
            Json::Object(items) => items.iter().for_each(|(key, _)| add(key)),
            Json::Array(items) => items.iter().filter_map(Json::as_str).for_each(&mut add),
            Json::Str(text) => {
                let mut buffer = [0u8; 4];
                text.chars().for_each(|c| add(c.encode_utf8(&mut buffer)));
            }
            other => return Err(Error::Type(format!("'{}' object is not iterable", other.type_name()))),
        }
    }
    let mut writer = Writer { dialect, out: String::new() };
    writer.row(&keys)?;
    for row in &table {
        let mut cells = Vec::with_capacity(keys.len());
        for key in &keys {
            if !matches!(row, Json::Object(_)) {
                return Err(Error::Type(format!("'{}' object has no attribute 'get'", row.type_name())));
            }
            cells.push(row.get(key).map(|cell| py_str(cell, dialect.surrogates)).unwrap_or_default());
        }
        writer.row(&cells)?;
    }
    Ok(writer.out.into_bytes())
}

/// `bytes.splitlines`.
fn splitlines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k < data.len() {
        match data[k] {
            b'\n' | b'\r' => {
                lines.push(&data[start..k]);
                if data[k] == b'\r' && data.get(k + 1) == Some(&b'\n') {
                    k += 1;
                }
                start = k + 1;
            }
            _ => {}
        }
        k += 1;
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    lines
}

impl Unit for Csv {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let dialect = dialect(args)?;
        let pretty = args.flag("pretty");
        let mut reader = Reader {
            lines: Lines::new(&data.data),
            dialect: &dialect,
            state: State::StartRecord,
            fields: Vec::new(),
            field: String::new(),
            field_len: 0,
        };
        // The reference implementation asks for the header with `next` inside of a generator;
        // for an empty input this is the error "generator raised StopIteration".
        let Some(keys) = reader.next()? else {
            return Err(Error::Value("generator raised StopIteration".into()));
        };
        while let Some(row) = reader.next()? {
            let mut items: Vec<(String, Json)> = Vec::new();
            for (key, value) in keys.iter().zip(row.iter()) {
                json::dict_set(&mut items, key.clone(), convert(value)?);
            }
            out.emit(restore(json::dumps(&protect_json(Json::Object(items)), pretty)));
        }
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let table = match json::loads(&data.data) {
            Ok(table) => table,
            Err(_) => {
                Json::Array(splitlines(&data.data).into_iter().map(json::loads).collect::<Result<Vec<Json>>>()?)
            }
        };
        let mut dialect = dialect(args)?;
        dialect.surrogates = spells_surrogates(&data.data);
        out.emit(json::on_deep_stack(|| json_to_csv(table, &dialect))?);
        Ok(())
    }
}
