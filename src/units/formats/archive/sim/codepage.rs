//! Strict decoding with the code pages that `xtsim` uses: Python's `bytes.decode(codec)`, which
//! fails on a byte that the code page does not define.
//!
//! The tables are those of `src/units/encoding/charmaps.rs`, included by path because the
//! module `units::encoding::codecs` is private and only compiled with the feature `encoding`.
//! The multi-byte code pages (big5, shift_jis, uhc) are not available; text in them that is
//! not plain ASCII cannot be decoded here.

#[allow(dead_code)]
#[path = "../../../encoding/charmaps.rs"]
mod charmaps;

use crate::error::{Error, Result};

/// Python's normalization of an encoding name for the lookup.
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

/// `Ok(Some(text))` if the data decodes, `Ok(None)` if it does not (`UnicodeDecodeError`).
pub fn decode(data: &[u8], codec: &str) -> Result<Option<String>> {
    let normalized = normalize(codec);
    if matches!(normalized.as_str(), "latin1" | "latin_1" | "iso_8859_1" | "iso8859_1" | "l1") {
        return Ok(Some(data.iter().map(|b| *b as char).collect()));
    }
    let find = |key: &str| {
        charmaps::CODEC_NAMES.binary_search_by(|(k, _)| (*k).cmp(key)).ok().map(|k| charmaps::CODEC_NAMES[k].1)
    };
    let canonical = find(&normalized).or_else(|| find(&normalized.replace('.', "_")));
    let map = canonical.and_then(|name| charmaps::CHARMAPS.iter().find(|c| c.name == name));
    let Some(map) = map else {
        if data.is_ascii() {
            return Ok(Some(data.iter().map(|b| *b as char).collect()));
        }
        return Err(Error::NotImplemented(format!("xtsim: the codec {}", codec)));
    };
    let mut out = String::with_capacity(data.len());
    for &b in data {
        let c = map.decode[b as usize];
        match char::from_u32(c) {
            Some(c) if c as u32 != u32::MAX => out.push(c),
            _ => return Ok(None),
        }
    }
    Ok(Some(out))
}
