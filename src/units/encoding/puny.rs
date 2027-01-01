use stringprep::tables;
use unicode_normalization::UnicodeNormalization;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::codecs::{self, Codec, Handler, Text};

const ACE_PREFIX: &[u8] = b"xn--";

fn idna_error(reason: &str) -> Error {
    Error::Value(format!("'idna' codec can't convert the label: {}", reason))
}

/// The case folding of table B.2. Python derives the table from the lower case of a character,
/// so that it also folds characters which are more recent than the table of the standard.
fn case_fold(c: char) -> String {
    let table = |c: char| tables::case_fold_for_nfkc(c).collect::<String>();
    let folded = table(c);
    if !folded.chars().eq(std::iter::once(c)) {
        return folded;
    }
    let lower: String = c.to_lowercase().collect();
    let normalized: String = lower.nfkc().collect();
    let refolded: String = normalized.chars().map(table).collect::<String>().nfkc().collect();
    if normalized != refolded {
        refolded
    } else {
        lower
    }
}

/// Nameprep as `encodings.idna` implements it, where unassigned code points are allowed.
fn nameprep(label: &str) -> Result<String> {
    let mapped: String = label.chars().filter(|c| !tables::commonly_mapped_to_nothing(*c)).map(case_fold).collect();
    let normalized: String = mapped.nfkc().collect();
    let prohibited = |c: char| {
        tables::non_ascii_space_character(c)
            || tables::non_ascii_control_character(c)
            || tables::private_use(c)
            || tables::non_character_code_point(c)
            || tables::surrogate_code(c)
            || tables::inappropriate_for_plain_text(c)
            || tables::inappropriate_for_canonical_representation(c)
            || tables::change_display_properties_or_deprecated(c)
            || tables::tagging_character(c)
    };
    if let Some(c) = normalized.chars().find(|c| prohibited(*c)) {
        return Err(idna_error(&format!("Invalid character U+{:04X}", c as u32)));
    }
    if normalized.chars().any(tables::bidi_r_or_al) {
        if normalized.chars().any(tables::bidi_l) {
            return Err(idna_error("Violation of BIDI requirement 2"));
        }
        let first = normalized.chars().next().is_some_and(tables::bidi_r_or_al);
        let last = normalized.chars().next_back().is_some_and(tables::bidi_r_or_al);
        if !first || !last {
            return Err(idna_error("Violation of BIDI requirement 3"));
        }
    }
    Ok(normalized)
}

fn check_size(label: Vec<u8>) -> Result<Vec<u8>> {
    match label.len() {
        0 => Err(idna_error("label empty")),
        1..=63 => Ok(label),
        _ => Err(idna_error("label too long")),
    }
}

fn to_ascii(label: &[u32]) -> Result<Vec<u8>> {
    if label.iter().all(|c| *c < 128) {
        return check_size(label.iter().map(|c| *c as u8).collect());
    }
    let label = codecs::to_string(label).ok_or_else(|| idna_error("Invalid character"))?;
    let label = nameprep(&label)?;
    if label.is_ascii() {
        return check_size(label.into_bytes());
    }
    if label.to_lowercase().starts_with("xn--") {
        return Err(idna_error("Label starts with ACE prefix"));
    }
    let mut result = ACE_PREFIX.to_vec();
    result.extend(codecs::punycode_encode(&codecs::from_str(&label)));
    if result.len() < 64 {
        Ok(result)
    } else {
        Err(idna_error("label too long"))
    }
}

fn to_unicode(label: &[u8]) -> Result<Text> {
    if label.len() > 1024 {
        return Err(idna_error("label way too long"));
    }
    if !label.to_ascii_lowercase().starts_with(ACE_PREFIX) {
        return codecs::decode(Codec::Ascii, label, Handler::Strict);
    }
    let result = codecs::punycode_decode(&label[ACE_PREFIX.len()..], Handler::Strict)?;
    let round_trip = to_ascii(&result)?;
    if !label.is_ascii() || label.to_ascii_lowercase() != round_trip {
        return Err(idna_error("IDNA does not round-trip"));
    }
    Ok(result)
}

/// Decoding with the codec `idna`.
pub fn idna_decode(data: &[u8]) -> Result<Text> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let lower = data.to_ascii_lowercase();
    if !lower.windows(ACE_PREFIX.len()).any(|w| w == ACE_PREFIX) && data.is_ascii() {
        return Ok(data.iter().map(|b| *b as u32).collect());
    }
    let mut labels: Vec<&[u8]> = data.split(|b| *b == b'.').collect();
    let trailing_dot = labels.last().is_some_and(|l| l.is_empty());
    if trailing_dot {
        labels.pop();
    }
    let mut result = Vec::with_capacity(data.len());
    for (k, label) in labels.iter().enumerate() {
        if k > 0 {
            result.push('.' as u32);
        }
        result.extend(to_unicode(label)?);
    }
    if trailing_dot {
        result.push('.' as u32);
    }
    Ok(result)
}

/// Encoding with the codec `idna`.
pub fn idna_encode(text: &[u32]) -> Result<Vec<u8>> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if text.iter().all(|c| *c < 128) {
        let result: Vec<u8> = text.iter().map(|c| *c as u8).collect();
        let labels: Vec<&[u8]> = result.split(|b| *b == b'.').collect();
        if labels[..labels.len() - 1].iter().any(|l| l.is_empty()) {
            return Err(idna_error("label empty"));
        }
        if labels.iter().any(|l| l.len() >= 64) {
            return Err(idna_error("label too long"));
        }
        return Ok(result);
    }
    let mut labels: Vec<&[u32]> = text.split(|c| matches!(*c, 0x2E | 0x3002 | 0xFF0E | 0xFF61)).collect();
    let trailing_dot = labels.last().is_some_and(|l| l.is_empty());
    if trailing_dot {
        labels.pop();
    }
    let mut result = Vec::with_capacity(text.len() * 2);
    for label in labels {
        if !result.is_empty() {
            result.push(b'.');
        }
        result.extend(to_ascii(label)?);
    }
    if trailing_dot {
        result.push(b'.');
    }
    Ok(result)
}

/// Punycode encoding and decoding as defined in RFC 3492.
#[derive(Default)]
pub struct Puny;

fn codec(args: &Args) -> Codec {
    if args.flag("raw") {
        Codec::Punycode
    } else {
        Codec::Idna
    }
}

impl Unit for Puny {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let text = codecs::decode(codec(args), &data.data, Handler::Strict)?;
        out.emit(codecs::encode(Codec::Utf8, &text, Handler::Strict)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let text = codecs::decode(Codec::Utf8, &data.data, Handler::Strict)?;
        out.emit(codecs::encode(codec(args), &text, Handler::Strict)?);
        Ok(())
    }
}
