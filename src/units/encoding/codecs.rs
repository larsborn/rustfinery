//! Text codecs with the behaviour of Python's `codecs` module, as far as the encoding units
//! need them: the Unicode transformation formats, ASCII, the escape codecs, Punycode, and every
//! single-byte code page of the Python standard library. The multi-byte codecs and UTF-7 are
//! those of `crate::pycodecs`.
//!
//! Text is a sequence of code points rather than a `String`, because a Python string can hold
//! surrogate code points and the error handler `surrogateescape` produces them.

use crate::error::{Error, Result};

use super::charmaps::{Charmap, CHARMAPS, CODEC_MISSING, CODEC_NAMES};

pub type Text = Vec<u32>;

pub use crate::pycodecs::Handler;

#[derive(Clone, Copy)]
pub enum Codec {
    Utf8,
    Utf8Sig,
    Utf16,
    Utf16Le,
    Utf16Be,
    Utf32,
    Utf32Le,
    Utf32Be,
    Ascii,
    UnicodeEscape,
    RawUnicodeEscape,
    Punycode,
    Idna,
    Charmap(&'static Charmap),
    /// A multi-byte codec or UTF-7.
    Py(crate::pycodecs::Codec),
}

/// The name of an encoding as `encodings.normalize_encoding` and `codecs.lookup` reduce it.
fn normalize(name: &str) -> String {
    let mut out = String::new();
    let mut punct = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '.' {
            if punct && !out.is_empty() {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
            punct = false;
        } else {
            punct = true;
        }
    }
    out
}

pub fn lookup(name: &str) -> Result<Codec> {
    let normalized = normalize(name);
    let find = |key: &str| CODEC_NAMES.binary_search_by(|(k, _)| (*k).cmp(key)).ok().map(|k| CODEC_NAMES[k].1);
    // A dot matches the underscore of an alias, not that of a module name (`utf.8` is unknown).
    let dotted = normalized.replace('.', "_");
    let canonical =
        find(&normalized).or_else(|| if crate::pycodecs::dotted_alias(&dotted) { find(&dotted) } else { None });
    let Some(canonical) = canonical else {
        if let Some(codec) = crate::pycodecs::lookup(name) {
            return Ok(Codec::Py(codec));
        }
        if CODEC_MISSING.contains(&normalized.as_str()) {
            return Err(Error::NotImplemented(format!("the text encoding {}", name)));
        }
        return Err(Error::Value(format!("unknown encoding: {}", name)));
    };
    Ok(match canonical {
        "utf-8" => Codec::Utf8,
        "utf-8-sig" => Codec::Utf8Sig,
        "utf-16" => Codec::Utf16,
        "utf-16-le" => Codec::Utf16Le,
        "utf-16-be" => Codec::Utf16Be,
        "utf-32" => Codec::Utf32,
        "utf-32-le" => Codec::Utf32Le,
        "utf-32-be" => Codec::Utf32Be,
        "ascii" => Codec::Ascii,
        "unicode-escape" => Codec::UnicodeEscape,
        "raw-unicode-escape" => Codec::RawUnicodeEscape,
        "punycode" => Codec::Punycode,
        "idna" => Codec::Idna,
        other => match CHARMAPS.iter().find(|c| c.name == other) {
            Some(charmap) => Codec::Charmap(charmap),
            None => return Err(Error::NotImplemented(format!("the text encoding {}", name))),
        },
    })
}

pub fn charmap(name: &str) -> &'static Charmap {
    CHARMAPS.iter().find(|c| c.name == name).expect("a code page of the generated table")
}

pub fn from_str(text: &str) -> Text {
    text.chars().map(|c| c as u32).collect()
}

/// The text as a string, if it holds no surrogate code points.
pub fn to_string(text: &[u32]) -> Option<String> {
    text.iter().map(|c| char::from_u32(*c)).collect()
}

fn is_surrogate(c: u32) -> bool {
    (0xD800..0xE000).contains(&c)
}

struct Decoder<'a> {
    name: &'static str,
    data: &'a [u8],
    handler: Handler,
    out: Text,
}

impl Decoder<'_> {
    /// Handles an error in the given range and returns the position where decoding goes on.
    fn error(&mut self, start: usize, end: usize, reason: &str) -> Result<usize> {
        let end = end.min(self.data.len()).max(start);
        let fail = || {
            Error::Value(match self.data.get(start) {
                Some(byte) if end - start <= 1 => {
                    format!("'{}' codec can't decode byte 0x{:02x} in position {}: {}", self.name, byte, start, reason)
                }
                _ => format!(
                    "'{}' codec can't decode bytes in position {}-{}: {}",
                    self.name,
                    start,
                    end.saturating_sub(1),
                    reason
                ),
            })
        };
        match self.handler {
            Handler::Strict => Err(fail()),
            Handler::XmlRef => Err(Error::Type("don't know how to handle UnicodeDecodeError in error callback".into())),
            Handler::Ignore => Ok(end),
            Handler::Replace => {
                self.out.push(0xFFFD);
                Ok(end)
            }
            Handler::Backslash => {
                for b in &self.data[start..end] {
                    self.out.extend(format!("\\x{:02x}", b).chars().map(|c| c as u32));
                }
                Ok(end)
            }
            Handler::Surrogate => {
                let mut consumed = 0;
                while consumed < 4 && start + consumed < end {
                    let b = self.data[start + consumed];
                    if b < 128 {
                        break;
                    }
                    self.out.push(0xDC00 + b as u32);
                    consumed += 1;
                }
                if consumed == 0 {
                    return Err(fail());
                }
                Ok(start + consumed)
            }
        }
    }
}

pub fn decode(codec: Codec, data: &[u8], handler: Handler) -> Result<Text> {
    let mut d = Decoder { name: "utf-8", data, handler, out: Vec::with_capacity(data.len()) };
    match codec {
        Codec::Utf8 => decode_utf8(&mut d, 0)?,
        Codec::Utf8Sig => {
            let skip = if data.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
            decode_utf8(&mut d, skip)?
        }
        Codec::Utf16 => {
            d.name = "utf-16";
            match data {
                [0xFF, 0xFE, ..] => decode_utf16(&mut d, 2, false)?,
                [0xFE, 0xFF, ..] => decode_utf16(&mut d, 2, true)?,
                _ => decode_utf16(&mut d, 0, false)?,
            }
        }
        Codec::Utf16Le => {
            d.name = "utf-16-le";
            decode_utf16(&mut d, 0, false)?
        }
        Codec::Utf16Be => {
            d.name = "utf-16-be";
            decode_utf16(&mut d, 0, true)?
        }
        Codec::Utf32 => {
            d.name = "utf-32";
            match data {
                [0xFF, 0xFE, 0, 0, ..] => decode_utf32(&mut d, 4, false)?,
                [0, 0, 0xFE, 0xFF, ..] => decode_utf32(&mut d, 4, true)?,
                _ => decode_utf32(&mut d, 0, false)?,
            }
        }
        Codec::Utf32Le => {
            d.name = "utf-32-le";
            decode_utf32(&mut d, 0, false)?
        }
        Codec::Utf32Be => {
            d.name = "utf-32-be";
            decode_utf32(&mut d, 0, true)?
        }
        Codec::Ascii => {
            d.name = "ascii";
            let mut k = 0;
            while k < data.len() {
                if data[k] < 128 {
                    d.out.push(data[k] as u32);
                    k += 1;
                } else {
                    k = d.error(k, k + 1, "ordinal not in range(128)")?;
                }
            }
        }
        Codec::Charmap(map) => {
            d.name = "charmap";
            let mut k = 0;
            while k < data.len() {
                let c = map.decode[data[k] as usize];
                if c != u32::MAX {
                    d.out.push(c);
                    k += 1;
                } else {
                    k = d.error(k, k + 1, "character maps to <undefined>")?;
                }
            }
        }
        Codec::UnicodeEscape => {
            d.name = "unicodeescape";
            decode_unicode_escape(&mut d)?
        }
        Codec::RawUnicodeEscape => {
            d.name = "rawunicodeescape";
            decode_raw_unicode_escape(&mut d)?
        }
        Codec::Punycode => return punycode_decode(data, handler),
        Codec::Py(codec) => return crate::pycodecs::decode(codec, data, handler),
        Codec::Idna => {
            if handler != Handler::Strict {
                return Err(Error::Value("Unsupported error handling".into()));
            }
            return super::puny::idna_decode(data);
        }
    }
    Ok(d.out)
}

fn decode_utf8(d: &mut Decoder, skip: usize) -> Result<()> {
    let mut position = skip;
    for chunk in d.data[skip..].utf8_chunks() {
        d.out.extend(chunk.valid().chars().map(|c| c as u32));
        position += chunk.valid().len();
        let invalid = chunk.invalid().len();
        if invalid > 0 {
            let reason = match d.data[position] {
                0x80..=0xBF | 0xC0 | 0xC1 | 0xF5..=0xFF => "invalid start byte",
                _ if position + invalid == d.data.len() && invalid < 4 => "unexpected end of data",
                _ => "invalid continuation byte",
            };
            let resume = d.error(position, position + invalid, reason)?;
            if resume != position + invalid {
                // Only a part of the invalid sequence was consumed: decode the rest again.
                return decode_utf8(d, resume);
            }
            position = resume;
        }
    }
    Ok(())
}

fn decode_utf16(d: &mut Decoder, skip: usize, big: bool) -> Result<()> {
    let data = d.data;
    let unit = |k: usize| {
        let pair = [data[k], data[k + 1]];
        if big {
            u16::from_be_bytes(pair) as u32
        } else {
            u16::from_le_bytes(pair) as u32
        }
    };
    let mut k = skip;
    while k < data.len() {
        if data.len() - k < 2 {
            k = d.error(k, data.len(), "truncated data")?;
            continue;
        }
        let c = unit(k);
        if !is_surrogate(c) {
            d.out.push(c);
            k += 2;
        } else if c >= 0xDC00 {
            k = d.error(k, k + 2, "illegal encoding")?;
        } else if data.len() - k < 4 {
            k = d.error(k, data.len(), "unexpected end of data")?;
        } else {
            let low = unit(k + 2);
            if (0xDC00..0xE000).contains(&low) {
                d.out.push(0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00));
                k += 4;
            } else {
                k = d.error(k, k + 2, "illegal UTF-16 surrogate")?;
            }
        }
    }
    Ok(())
}

fn decode_utf32(d: &mut Decoder, skip: usize, big: bool) -> Result<()> {
    let data = d.data;
    let mut k = skip;
    while k < data.len() {
        if data.len() - k < 4 {
            k = d.error(k, data.len(), "truncated data")?;
            continue;
        }
        let quad = [data[k], data[k + 1], data[k + 2], data[k + 3]];
        let c = if big { u32::from_be_bytes(quad) } else { u32::from_le_bytes(quad) };
        if is_surrogate(c) {
            k = d.error(k, k + 4, "code point in surrogate code point range(0xd800, 0xe000)")?;
        } else if c > 0x10FFFF {
            k = d.error(k, k + 4, "code point not in range(0x110000)")?;
        } else {
            d.out.push(c);
            k += 4;
        }
    }
    Ok(())
}

fn hex_value(b: u8) -> Option<u32> {
    (b as char).to_digit(16)
}

fn decode_unicode_escape(d: &mut Decoder) -> Result<()> {
    let data = d.data;
    let mut s = 0;
    while s < data.len() {
        if data[s] != b'\\' {
            d.out.push(data[s] as u32);
            s += 1;
            continue;
        }
        let start = s;
        s += 1;
        if s >= data.len() {
            s = d.error(start, s, "\\ at end of string")?;
            continue;
        }
        let c = data[s];
        s += 1;
        let (count, reason) = match c {
            b'\n' => continue,
            b'\\' | b'\'' | b'"' => {
                d.out.push(c as u32);
                continue;
            }
            b'b' | b'f' | b't' | b'n' | b'r' | b'v' | b'a' => {
                d.out.push(match c {
                    b'b' => 8,
                    b'f' => 12,
                    b't' => 9,
                    b'n' => 10,
                    b'r' => 13,
                    b'v' => 11,
                    _ => 7,
                });
                continue;
            }
            b'0'..=b'7' => {
                let mut x = (c - b'0') as u32;
                for _ in 0..2 {
                    match data.get(s) {
                        Some(o @ b'0'..=b'7') => {
                            x = (x << 3) + (o - b'0') as u32;
                            s += 1;
                        }
                        _ => break,
                    }
                }
                d.out.push(x);
                continue;
            }
            b'x' => (2, "truncated \\xXX escape"),
            b'u' => (4, "truncated \\uXXXX escape"),
            b'U' => (8, "truncated \\UXXXXXXXX escape"),
            b'N' => {
                // `\N{name}`: the error covers the escape up to the closing brace, or up to the
                // end of the data if there is none.
                const MALFORMED: &str = "malformed \\N character escape";
                if data.get(s) != Some(&b'{') {
                    s = d.error(start, s, MALFORMED)?;
                    continue;
                }
                let Some(length) = data[s + 1..].iter().position(|b| *b == b'}') else {
                    s = d.error(start, data.len(), MALFORMED)?;
                    continue;
                };
                if length == 0 {
                    s = d.error(start, s + 1, MALFORMED)?;
                    continue;
                }
                let name = &data[s + 1..s + 1 + length];
                s += length + 2;
                match crate::pycodecs::names::lookup(name) {
                    Some(c) => d.out.push(c),
                    None => s = d.error(start, s, "unknown Unicode character name")?,
                }
                continue;
            }
            other => {
                d.out.push(b'\\' as u32);
                d.out.push(other as u32);
                continue;
            }
        };
        let mut ch = 0u32;
        let mut failed = false;
        for _ in 0..count {
            match data.get(s).and_then(|b| hex_value(*b)) {
                Some(v) => {
                    ch = ch << 4 | v;
                    s += 1;
                }
                None => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            s = d.error(start, s, reason)?;
        } else if ch > 0x10FFFF {
            s = d.error(start, s, "illegal Unicode character")?;
        } else {
            d.out.push(ch);
        }
    }
    Ok(())
}

fn decode_raw_unicode_escape(d: &mut Decoder) -> Result<()> {
    let data = d.data;
    let mut s = 0;
    while s < data.len() {
        let c = data[s];
        s += 1;
        if c != b'\\' || s >= data.len() {
            d.out.push(c as u32);
            continue;
        }
        let c = data[s];
        s += 1;
        let (count, reason) = match c {
            b'u' => (4, "truncated \\uXXXX escape"),
            b'U' => (8, "truncated \\UXXXXXXXX escape"),
            other => {
                d.out.push(b'\\' as u32);
                d.out.push(other as u32);
                continue;
            }
        };
        let start = s - 2;
        let mut ch = 0u32;
        let mut failed = false;
        for _ in 0..count {
            match data.get(s).and_then(|b| hex_value(*b)) {
                Some(v) => {
                    ch = ch << 4 | v;
                    s += 1;
                }
                None => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            s = d.error(start, s, reason)?;
        } else if ch > 0x10FFFF {
            s = d.error(start, s, "\\Uxxxxxxxx out of range")?;
        } else {
            d.out.push(ch);
        }
    }
    Ok(())
}

/// What an error handler makes of a run of characters that cannot be encoded.
enum Rescue {
    /// Text that the codec has to encode in place of the characters.
    Text(Text),
    /// Bytes that go to the output as they are.
    Bytes(Vec<u8>),
}

fn rescue(name: &str, text: &[u32], start: usize, end: usize, handler: Handler, reason: &str) -> Result<Rescue> {
    let fail = || {
        Error::Value(if end - start == 1 {
            let c = text[start];
            let shown = if c <= 0xFF {
                format!("\\x{:02x}", c)
            } else if c <= 0xFFFF {
                format!("\\u{:04x}", c)
            } else {
                format!("\\U{:08x}", c)
            };
            format!("'{}' codec can't encode character '{}' in position {}: {}", name, shown, start, reason)
        } else {
            format!("'{}' codec can't encode characters in position {}-{}: {}", name, start, end - 1, reason)
        })
    };
    let run = &text[start..end];
    let ascii = |s: String| Rescue::Text(s.chars().map(|c| c as u32).collect());
    Ok(match handler {
        Handler::Strict => return Err(fail()),
        Handler::Ignore => Rescue::Text(Vec::new()),
        Handler::Replace => Rescue::Text(vec![b'?' as u32; run.len()]),
        Handler::XmlRef => ascii(run.iter().map(|c| format!("&#{};", c)).collect()),
        Handler::Backslash => ascii(
            run.iter()
                .map(|c| match *c {
                    c if c <= 0xFF => format!("\\x{:02x}", c),
                    c if c <= 0xFFFF => format!("\\u{:04x}", c),
                    c => format!("\\U{:08x}", c),
                })
                .collect(),
        ),
        Handler::Surrogate => {
            let mut bytes = Vec::with_capacity(run.len());
            for c in run {
                if !(0xDC80..=0xDCFF).contains(c) {
                    return Err(fail());
                }
                bytes.push((c - 0xDC00) as u8);
            }
            Rescue::Bytes(bytes)
        }
    })
}

/// Encodes with a codec that maps every character to one byte or not at all.
fn encode_bytewise(
    name: &str,
    text: &[u32],
    handler: Handler,
    reason: &str,
    map: impl Fn(u32) -> Option<u8>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut k = 0;
    while k < text.len() {
        if let Some(b) = map(text[k]) {
            out.push(b);
            k += 1;
            continue;
        }
        let mut end = k + 1;
        while end < text.len() && map(text[end]).is_none() {
            end += 1;
        }
        match rescue(name, text, k, end, handler, reason)? {
            Rescue::Bytes(bytes) => out.extend(bytes),
            Rescue::Text(replacement) => {
                for c in replacement {
                    match map(c) {
                        Some(b) => out.push(b),
                        None => return Err(Error::Value(format!("'{}' codec can't encode characters in position {}-{}: {}", name, k, end - 1, reason))),
                    }
                }
            }
        }
        k = end;
    }
    Ok(out)
}

/// Encodes with a Unicode transformation format: only surrogates cannot be encoded.
fn encode_utf(
    name: &str,
    text: &[u32],
    handler: Handler,
    unit: usize,
    mut put: impl FnMut(&mut Vec<u8>, u32),
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * unit);
    let mut k = 0;
    while k < text.len() {
        if !is_surrogate(text[k]) {
            put(&mut out, text[k]);
            k += 1;
            continue;
        }
        // Only the encoder of UTF-8 hands a whole run of surrogates to the error handler.
        let mut end = k + 1;
        while unit == 1 && end < text.len() && is_surrogate(text[end]) {
            end += 1;
        }
        match rescue(name, text, k, end, handler, "surrogates not allowed")? {
            Rescue::Bytes(bytes) => {
                if bytes.len() % unit != 0 {
                    return Err(Error::Value(format!("'{}' codec can't encode characters in position {}-{}: surrogates not allowed", name, k, end - 1)));
                }
                out.extend(bytes)
            }
            Rescue::Text(replacement) => {
                for c in replacement {
                    if c >= 0x80 {
                        return Err(Error::Value(format!("'{}' codec can't encode characters in position {}-{}: surrogates not allowed", name, k, end - 1)));
                    }
                    put(&mut out, c);
                }
            }
        }
        k = end;
    }
    Ok(out)
}

fn put_utf8(out: &mut Vec<u8>, c: u32) {
    let mut buffer = [0u8; 4];
    out.extend_from_slice(char::from_u32(c).unwrap_or('\u{FFFD}').encode_utf8(&mut buffer).as_bytes());
}

fn put_utf16(out: &mut Vec<u8>, c: u32, big: bool) {
    let mut buffer = [0u16; 2];
    for unit in char::from_u32(c).unwrap_or('\u{FFFD}').encode_utf16(&mut buffer) {
        out.extend_from_slice(&if big { unit.to_be_bytes() } else { unit.to_le_bytes() });
    }
}

pub fn encode(codec: Codec, text: &[u32], handler: Handler) -> Result<Vec<u8>> {
    match codec {
        Codec::Utf8 => encode_utf("utf-8", text, handler, 1, put_utf8),
        Codec::Utf8Sig => {
            let mut out = vec![0xEF, 0xBB, 0xBF];
            out.extend(encode_utf("utf-8", text, handler, 1, put_utf8)?);
            Ok(out)
        }
        Codec::Utf16 => {
            let mut out = vec![0xFF, 0xFE];
            out.extend(encode_utf("utf-16", text, handler, 2, |o, c| put_utf16(o, c, false))?);
            Ok(out)
        }
        Codec::Utf16Le => encode_utf("utf-16-le", text, handler, 2, |o, c| put_utf16(o, c, false)),
        Codec::Utf16Be => encode_utf("utf-16-be", text, handler, 2, |o, c| put_utf16(o, c, true)),
        Codec::Utf32 => {
            let mut out = vec![0xFF, 0xFE, 0, 0];
            out.extend(encode_utf("utf-32", text, handler, 4, |o, c| o.extend_from_slice(&c.to_le_bytes()))?);
            Ok(out)
        }
        Codec::Utf32Le => encode_utf("utf-32-le", text, handler, 4, |o, c| o.extend_from_slice(&c.to_le_bytes())),
        Codec::Utf32Be => encode_utf("utf-32-be", text, handler, 4, |o, c| o.extend_from_slice(&c.to_be_bytes())),
        Codec::Ascii => {
            encode_bytewise("ascii", text, handler, "ordinal not in range(128)", |c| (c < 128).then_some(c as u8))
        }
        Codec::Charmap(map) => {
            encode_bytewise("charmap", text, handler, "character maps to <undefined>", |c| {
                if c == u32::MAX {
                    return None;
                }
                map.decode.iter().rposition(|d| *d == c).map(|b| b as u8)
            })
        }
        Codec::UnicodeEscape => {
            let mut out = Vec::with_capacity(text.len());
            for &c in text {
                match c {
                    0x5C => out.extend_from_slice(b"\\\\"),
                    0x09 => out.extend_from_slice(b"\\t"),
                    0x0A => out.extend_from_slice(b"\\n"),
                    0x0D => out.extend_from_slice(b"\\r"),
                    0x20..=0x7E => out.push(c as u8),
                    0..=0xFF => out.extend(format!("\\x{:02x}", c).bytes()),
                    0x100..=0xFFFF => out.extend(format!("\\u{:04x}", c).bytes()),
                    _ => out.extend(format!("\\U{:08x}", c).bytes()),
                }
            }
            Ok(out)
        }
        Codec::RawUnicodeEscape => {
            let mut out = Vec::with_capacity(text.len());
            for &c in text {
                match c {
                    0..=0xFF => out.push(c as u8),
                    0x100..=0xFFFF => out.extend(format!("\\u{:04x}", c).bytes()),
                    _ => out.extend(format!("\\U{:08x}", c).bytes()),
                }
            }
            Ok(out)
        }
        Codec::Punycode => Ok(punycode_encode(text)),
        Codec::Py(codec) => crate::pycodecs::encode(codec, text, handler),
        Codec::Idna => {
            if handler != Handler::Strict {
                return Err(Error::Value("Unsupported error handling".into()));
            }
            super::puny::idna_encode(text)
        }
    }
}

// ---- Punycode, a port of `encodings.punycode`

fn threshold(j: u64, bias: u64) -> u64 {
    (36 * (j + 1)).saturating_sub(bias).clamp(1, 26)
}

fn adapt(delta: u64, first: bool, numchars: u64) -> u64 {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / numchars;
    let mut divisions = 0;
    while delta > 455 {
        delta /= 35;
        divisions += 36;
    }
    divisions + (36 * delta / (delta + 38))
}

pub fn punycode_encode(text: &[u32]) -> Vec<u8> {
    const DIGITS: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let base: Vec<u8> = text.iter().filter(|c| **c < 128).map(|c| *c as u8).collect();
    let mut extended: Vec<u32> = text.iter().copied().filter(|c| *c >= 128).collect();
    extended.sort_unstable();
    extended.dedup();
    // Insertion unsort coding.
    let mut deltas: Vec<u64> = Vec::new();
    let mut oldchar = 0x80i128;
    let mut oldindex = -1i128;
    for &c in &extended {
        let curlen = text.iter().filter(|x| **x < c).count() as i128;
        let mut delta = (curlen + 1) * (c as i128 - oldchar);
        let mut index = -1i128;
        for &x in text {
            if x == c {
                index += 1;
                delta += index - oldindex;
                deltas.push((delta - 1) as u64);
                oldindex = index;
                delta = 0;
            } else if x < c {
                index += 1;
            }
        }
        oldchar = c as i128;
    }
    // Generalized variable-length integers with bias adaptation.
    let mut out = Vec::new();
    let mut bias = 72;
    for (points, &delta) in deltas.iter().enumerate() {
        let mut n = delta;
        let mut j = 0;
        loop {
            let t = threshold(j, bias);
            if n < t {
                out.push(DIGITS[n as usize]);
                break;
            }
            out.push(DIGITS[(t + (n - t) % (36 - t)) as usize]);
            n = (n - t) / (36 - t);
            j += 1;
        }
        bias = adapt(delta, points == 0, (base.len() + points + 1) as u64);
    }
    if base.is_empty() {
        return out;
    }
    let mut result = base;
    result.push(b'-');
    result.extend(out);
    result
}

pub fn punycode_decode(data: &[u8], handler: Handler) -> Result<Text> {
    let strict = handler == Handler::Strict;
    let (mut base, extended): (Text, Vec<u8>) = match data.iter().rposition(|b| *b == b'-') {
        None => (Vec::new(), data.to_ascii_uppercase()),
        Some(pos) => (decode(Codec::Ascii, &data[..pos], handler)?, data[pos + 1..].to_ascii_uppercase()),
    };
    let fail = |message: String| Error::Value(format!("'punycode' codec can't decode the data: {}", message));
    let mut char = 0x80u128;
    let mut pos: i128 = -1;
    let mut bias = 72u64;
    let mut extpos = 0;
    while extpos < extended.len() {
        // A generalized variable-length integer.
        let first = extpos == 0;
        let mut cursor = extpos;
        let mut result: u128 = 0;
        let mut w: u128 = 1;
        let mut j = 0;
        let delta = loop {
            let Some(&c) = extended.get(cursor) else {
                if strict {
                    return Err(fail("incomplete punycode string".into()));
                }
                return Ok(base);
            };
            cursor += 1;
            let digit = match c {
                b'A'..=b'Z' => (c - 0x41) as u128,
                b'0'..=b'9' => (c - 22) as u128,
                _ if strict => return Err(fail(format!("Invalid extended code point '{}'", c))),
                _ => return Ok(base),
            };
            let t = threshold(j, bias) as u128;
            result = result.checked_add(digit.checked_mul(w).ok_or_else(|| fail("overflow".into()))?).ok_or_else(|| fail("overflow".into()))?;
            if digit < t {
                break result;
            }
            w = w.checked_mul(36 - t).ok_or_else(|| fail("overflow".into()))?;
            j += 1;
        };
        if delta > u64::MAX as u128 {
            return Err(fail("overflow".into()));
        }
        pos += delta as i128 + 1;
        let size = base.len() as i128 + 1;
        char += (pos / size) as u128;
        let mut c = char;
        if char > 0x10FFFF {
            if strict {
                return Err(fail(format!("Invalid character U+{:x}", char)));
            }
            c = b'?' as u128;
            // The reference goes on counting from the replacement character.
            char = c;
        }
        pos %= size;
        base.insert(pos as usize, c as u32);
        bias = adapt(delta as u64, first, base.len() as u64);
        extpos = cursor;
    }
    Ok(base)
}
