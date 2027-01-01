//! `mimewords`: decodes the encoded words of RFC 2047.
//!
//! The reference decodes each word with `email.header.decode_header`; the parts of the Python
//! modules `email.header`, `email.quoprimime` and `email.base64mime` that this involves for a
//! single word are ported here.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::urlguards::{a2b_base64, unicoded};

// The text codecs belong to the group `encoding`, which keeps them private; with that feature,
// the files are compiled into this module as well. Without it, only UTF-8, ASCII and Latin-1 are
// available here.
#[cfg(feature = "encoding")]
#[allow(dead_code)]
#[path = "../encoding/charmaps.rs"]
mod charmaps;
#[cfg(feature = "encoding")]
#[allow(dead_code)]
#[path = "../encoding/codecs.rs"]
mod codecs;
#[cfg(feature = "encoding")]
#[allow(dead_code)]
#[path = "../encoding/puny.rs"]
mod puny;

/// Text as a sequence of code points: decoding with the error handler `surrogateescape` yields
/// surrogate code points, which a string of Rust cannot hold.
type Text = Vec<u32>;

/// The codecs for the names of character sets that Python does not know.
const CODEC_BY_CHARSET: &[(&str, &str)] =
    &[("iso-8859-8-e", "iso-8859-8"), ("iso-8859-8-i", "iso-8859-8"), ("windows-874", "cp874")];

/// `bytes.decode(codec)` or `bytes.decode(codec, 'surrogateescape')`. The result is `None`
/// where Python raises a `LookupError` or a `ValueError`.
#[cfg(feature = "encoding")]
fn decode(codec: &str, data: &[u8], escape: bool) -> Result<Option<Text>> {
    use codecs::{Codec, Handler};
    let codec = match codecs::lookup(codec) {
        Ok(codec) => codec,
        Err(error @ Error::NotImplemented(_)) => return Err(error),
        Err(_) => return Ok(None),
    };
    if escape && matches!(codec, Codec::Punycode | Codec::Idna) {
        // These codecs of Python refuse the error handler.
        return Ok(None);
    }
    match codecs::decode(codec, data, if escape { Handler::Surrogate } else { Handler::Strict }) {
        Ok(text) => Ok(Some(text)),
        Err(error @ Error::NotImplemented(_)) => Err(error),
        Err(_) => Ok(None),
    }
}

#[cfg(not(feature = "encoding"))]
fn decode(codec: &str, data: &[u8], escape: bool) -> Result<Option<Text>> {
    // `encodings.normalize_encoding` after the conversion to lower case of `codecs.lookup`.
    let mut name = String::new();
    let mut punct = false;
    for c in codec.chars() {
        if c.is_alphanumeric() || c == '.' {
            if punct && !name.is_empty() {
                name.push('_');
            }
            if c.is_ascii() {
                name.push(c.to_ascii_lowercase());
            }
            punct = false;
        } else {
            punct = true;
        }
    }
    let escaped = |byte: u8| 0xDC00 + byte as u32;
    match name.as_str() {
        // No codec has a name without letters or digits.
        "" => Ok(None),
        "utf_8" | "utf8" | "u8" | "utf" | "utf8_ucs2" | "utf8_ucs4" | "cp65001" => {
            let mut text = Text::with_capacity(data.len());
            for chunk in data.utf8_chunks() {
                text.extend(chunk.valid().chars().map(|c| c as u32));
                if !chunk.invalid().is_empty() {
                    if !escape {
                        return Ok(None);
                    }
                    text.extend(chunk.invalid().iter().map(|b| escaped(*b)));
                }
            }
            Ok(Some(text))
        }
        "ascii" | "646" | "ansi_x3.4_1968" | "ansi_x3_4_1968" | "ansi_x3.4_1986" | "cp367" | "csascii" | "ibm367"
        | "iso646_us" | "iso_646.irv_1991" | "iso_ir_6" | "us" | "us_ascii" => {
            if !escape && !data.is_ascii() {
                return Ok(None);
            }
            Ok(Some(data.iter().map(|b| if b.is_ascii() { *b as u32 } else { escaped(*b) }).collect()))
        }
        "latin_1" | "8859" | "cp819" | "csisolatin1" | "ibm819" | "iso8859" | "iso8859_1" | "iso_8859_1"
        | "iso_8859_1_1987" | "iso_ir_100" | "l1" | "latin" | "latin1" => {
            Ok(Some(data.iter().map(|b| *b as u32).collect()))
        }
        _ => Err(Error::NotImplemented(format!("the character set {} without the feature encoding", codec))),
    }
}

/// Decoding of data that may be empty: Python does not even look up the codec for no data.
fn decode_part(codec: &str, data: &[u8], escape: bool) -> Result<Option<Text>> {
    if data.is_empty() {
        return Ok(Some(Text::new()));
    }
    decode(codec, data, escape)
}

/// `str.encode('raw-unicode-escape')` for text without surrogates.
fn raw_unicode_escape(text: impl IntoIterator<Item = char>) -> Vec<u8> {
    let mut out = Vec::new();
    for c in text {
        match c as u32 {
            n @ 0..=0xFF => out.push(n as u8),
            n @ 0x100..=0xFFFF => out.extend_from_slice(format!("\\u{:04x}", n).as_bytes()),
            n => out.extend_from_slice(format!("\\U{:08x}", n).as_bytes()),
        }
    }
    out
}

/// `email.quoprimime.header_decode`, and the conversion to bytes that follows it.
fn decode_q(encoded: &[char]) -> Vec<u8> {
    let mut text = Vec::with_capacity(encoded.len());
    let mut k = 0;
    while k < encoded.len() {
        let c = encoded[k];
        if c == '=' && k + 2 < encoded.len() {
            if let (Some(high), Some(low)) = (hex(encoded[k + 1]), hex(encoded[k + 2])) {
                text.push(char::from((high << 4 | low) as u8));
                k += 3;
                continue;
            }
        }
        text.push(if c == '_' { ' ' } else { c });
        k += 1;
    }
    raw_unicode_escape(text)
}

fn hex(c: char) -> Option<u32> {
    if c.is_ascii() {
        c.to_digit(16)
    } else {
        None
    }
}

/// The base64 branch of `decode_header`; `None` for a `HeaderParseError`.
fn decode_b(encoded: &[char]) -> Option<Vec<u8>> {
    // Postel's law: add missing padding.
    let mut data = raw_unicode_escape(encoded.iter().copied());
    let paderr = encoded.len() % 4;
    if paderr != 0 {
        data.resize(data.len() + 4 - paderr, b'=');
    }
    a2b_base64(&data).ok()
}

/// A word that can be decoded.
struct Word {
    data: Vec<u8>,
    codec: String,
}

/// Whether `str.splitlines` splits the text at this character.
fn is_line_boundary(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\x0B' | '\x0C' | '\x1C' | '\x1D' | '\x1E' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Parses a single MIME word of the form `=?charset?encoding?text?=`; the result is `None` if
/// the word cannot be decoded.
fn parse(word: &[char]) -> Result<Option<Word>> {
    // `decode_header` looks for encoded words in each line of its input.
    if word.iter().any(|c| is_line_boundary(*c)) {
        return Ok(None);
    }
    let mut fields = word[2..word.len() - 2].split(|c| *c == '?');
    let (Some(charset), Some(encoding), Some(encoded)) = (fields.next(), fields.next(), fields.next()) else {
        return Ok(None);
    };
    let data = match encoding {
        ['q' | 'Q'] => decode_q(encoded),
        ['b' | 'B'] => match decode_b(encoded) {
            Some(data) => data,
            None => return Ok(None),
        },
        _ => return Ok(None),
    };
    let charset = charset.iter().collect::<String>().to_lowercase();
    // A language can follow the character set.
    let codec = charset.split('*').next().unwrap_or("");
    let codec = CODEC_BY_CHARSET.iter().find(|(name, _)| *name == codec).map_or(codec, |(_, codec)| codec);
    if codec.contains('\0') {
        return Ok(None);
    }
    // A word without data passes for any character set, because Python does not look up the
    // codec in order to decode nothing; see PYTHON_BUGS.md.
    if decode_part(codec, &data, true)?.is_none() {
        return Ok(None);
    }
    Ok(Some(Word { data, codec: codec.to_string() }))
}

/// Decodes words that have nothing but space between them. Each word should be complete by
/// itself, but some mail programs split a character between two words. If a word is not
/// complete, all adjacent words with the same codec are therefore decoded as one.
fn decode_adjacent(words: &[Word], output: &mut Text) -> Result<()> {
    let mut k = 0;
    while k < words.len() {
        let codec = words[k].codec.as_str();
        let count = words[k..].iter().take_while(|word| word.codec == codec).count();
        let parts: Vec<&[u8]> = words[k..k + count].iter().map(|word| word.data.as_slice()).collect();
        k += count;

        let each = |escape: bool| -> Result<Option<Text>> {
            let mut text = Text::new();
            for part in &parts {
                match decode_part(codec, part, escape)? {
                    Some(decoded) => text.extend(decoded),
                    None => return Ok(None),
                }
            }
            Ok(Some(text))
        };
        if let Some(text) = each(false)? {
            output.extend(text);
        } else if let Some(text) = decode_part(codec, &parts.concat(), false)? {
            output.extend(text);
        } else if let Some(text) = each(true)? {
            output.extend(text);
        } else {
            return Err(Error::Value(format!("'{}' codec can't decode the words", codec)));
        }
    }
    Ok(())
}

/// The next match of the pattern `=(?:\?[^\?]*){3}\?=` at or after the given position.
fn next_word(text: &[char], from: usize) -> Option<(usize, usize)> {
    let mut start = from;
    while start + 1 < text.len() {
        if text[start] == '=' && text[start + 1] == '?' {
            // The question marks that follow the first one.
            let mut marks = text[start + 2..].iter().enumerate().filter(|(_, c)| **c == '?').map(|(k, _)| k + start + 2);
            if let (Some(_), Some(_), Some(last)) = (marks.next(), marks.next(), marks.next()) {
                if text.get(last + 1) == Some(&'=') {
                    return Some((start, last + 2));
                }
            } else {
                // Fewer question marks follow than any word needs.
                return None;
            }
        }
        start += 1;
    }
    None
}

/// Whether the text is space that folds a header: `(?:[ \t]|\r?\n(?=[ \t]))*`.
fn is_folded_space(space: &[char]) -> bool {
    let blank = |k: usize| matches!(space.get(k), Some(' ' | '\t'));
    let mut k = 0;
    while k < space.len() {
        match space[k] {
            ' ' | '\t' => k += 1,
            '\n' if blank(k + 1) => k += 1,
            '\r' if space.get(k + 1) == Some(&'\n') && blank(k + 2) => k += 2,
            _ => return false,
        }
    }
    true
}

/// Decodes all MIME words in the given text, except for those that cannot be decoded. The space
/// between two adjacent decoded words is not part of the text and is removed.
fn convert(text: &str) -> Result<Text> {
    let text: Vec<char> = text.chars().collect();
    let plain = |output: &mut Text, piece: &[char]| output.extend(piece.iter().map(|c| *c as u32));
    let mut output = Text::with_capacity(text.len());
    let mut adjacent: Vec<Word> = Vec::new();
    let mut cursor = 0;

    while let Some((start, end)) = next_word(&text, cursor) {
        let space = &text[cursor..start];
        cursor = end;
        let word = parse(&text[start..end])?;
        if word.is_none() || !is_folded_space(space) {
            decode_adjacent(&adjacent, &mut output)?;
            plain(&mut output, space);
            adjacent.clear();
        } else if adjacent.is_empty() {
            plain(&mut output, space);
        }
        match word {
            None => plain(&mut output, &text[start..end]),
            Some(word) => adjacent.push(word),
        }
    }
    decode_adjacent(&adjacent, &mut output)?;
    plain(&mut output, &text[cursor..]);
    Ok(output)
}

/// `str.encode('utf-8', 'surrogateescape')`.
fn encode(text: &[u32]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut buffer = [0u8; 4];
    for (position, code) in text.iter().enumerate() {
        match (*code, char::from_u32(*code)) {
            (_, Some(c)) => out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes()),
            (0xDC80..=0xDCFF, None) => out.push((*code - 0xDC00) as u8),
            _ => {
                return Err(Error::Value(format!(
                    "'utf-8' codec can't encode character '\\u{:04x}' in position {}: surrogates not allowed",
                    code, position
                )))
            }
        }
    }
    Ok(out)
}

/// Implements the decoding of MIME encoded-word syntax from RFC-2047. Words that cannot be
/// decoded, for example because they name an unknown charset, are left unchanged.
#[derive(Default)]
pub struct MimeWords;

impl Unit for MimeWords {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(unicoded(&data.data, |text| encode(&convert(text)?))?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> Vec<u8> {
        encode(&convert(text).unwrap()).unwrap()
    }

    #[test]
    fn words() {
        assert_eq!(run("(=?ISO-8859-1?Q?a?=  =?ISO-8859-1?Q?b?=)"), b"(ab)");
        assert_eq!(run("=?utf-8?Q?M=C3?= =?utf-8?Q?=A4rz?="), "M\u{E4}rz".as_bytes());
        assert_eq!(run("=?utf-8?B?QUI?= =?utf-8?X?a?= =?utf-8?q?=41=4?="), b"AB =?utf-8?X?a?= A=4");
        assert_eq!(run("=?utf-8?Q?=FF?="), b"\xFF");
        assert_eq!(next_word(&"a=?b?=?c?d?e?=".chars().collect::<Vec<_>>(), 0), Some((5, 14)));
    }
}
