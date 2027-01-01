//! Text decoding shared by the office areas: Python's `codecs.decode(data, name, 'replace')`
//! for the single-byte code pages of the Python standard library.
//!
//! The tables are those of `src/units/encoding/charmaps.rs` (generated from the reference),
//! included here by path because the module `units::encoding::codecs` is private and only
//! compiled with the feature `encoding`.
//!
//! The multi-byte codecs and UTF-7 of `crate::pycodecs` are available to `decode` (not to
//! `canonical`, whose callers expect a single-byte code page or a UTF codec). Not available: the
//! multi-byte code pages that `crate::pycodecs` does not have (cp936, cp949, cp950, cp1361, ...).
//! `decode` answers `None` for them like for a name that Python does not know, so a caller
//! cannot tell the two apart; where Python decodes such text, the port deviates.

#[allow(dead_code)]
#[path = "../units/encoding/charmaps.rs"]
mod charmaps;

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

/// The canonical name of a codec as `codecs.lookup(name).name` spells it, for the codecs that
/// the encoding units know (single-byte code pages, UTF codecs, ASCII).
pub fn canonical(name: &str) -> Option<&'static str> {
    let normalized = normalize(name);
    let find = |key: &str| {
        charmaps::CODEC_NAMES.binary_search_by(|(k, _)| (*k).cmp(key)).ok().map(|k| charmaps::CODEC_NAMES[k].1)
    };
    // A dot matches the underscore of an alias, not that of a module name (`utf.8` is unknown).
    let dotted = normalized.replace('.', "_");
    find(&normalized).or_else(|| if crate::pycodecs::dotted_alias(&dotted) { find(&dotted) } else { None })
}

/// Whether Python knows a codec of this name that `canonical` does not know; `decode` may still
/// have it (see the module documentation).
pub fn is_missing(name: &str) -> bool {
    charmaps::CODEC_MISSING.contains(&normalize(name).as_str())
}

/// `codecs.decode(data, name, errors='replace')` for a single-byte code page, Latin-1, ASCII,
/// UTF-8, UTF-16 and the codecs of `crate::pycodecs`; `None` if the codec is unknown or not
/// available.
pub fn decode(data: &[u8], name: &str) -> Option<String> {
    let Some(canonical) = canonical(name) else {
        let codec = crate::pycodecs::lookup(name)?;
        let text = crate::pycodecs::decode(codec, data, crate::pycodecs::Handler::Replace).ok()?;
        // Only UTF-7 can decode to a lone surrogate, which a Rust string cannot hold.
        return Some(text.into_iter().map(|c| char::from_u32(c).unwrap_or('\u{FFFD}')).collect());
    };
    match canonical {
        "utf-8" => Some(String::from_utf8_lossy(data).into_owned()),
        "utf-16-le" => Some(crate::ole::text::utf16le(data)),
        "ascii" => Some(data.iter().map(|&b| if b < 128 { b as char } else { '\u{FFFD}' }).collect()),
        other => {
            let map = charmaps::CHARMAPS.iter().find(|c| c.name == other)?;
            Some(
                data.iter()
                    .map(|&b| {
                        let c = map.decode[b as usize];
                        if c == u32::MAX {
                            '\u{FFFD}'
                        } else {
                            char::from_u32(c).unwrap_or('\u{FFFD}')
                        }
                    })
                    .collect(),
            )
        }
    }
}

/// `codecs.decode(data, 'utf-16-le', errors='replace')`. Like CPython, a high surrogate in the
/// last complete code unit followed by one odd byte is a single error ("unexpected end of
/// data") and becomes one replacement character, not two.
pub fn utf16le(data: &[u8]) -> String {
    let units = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut out: String = char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect();
    if data.len() % 2 == 1 {
        let n = data.len() - 1;
        let last_is_high = n >= 2 && (0xD8..=0xDB).contains(&data[n - 1]);
        if !last_is_high {
            out.push('\u{FFFD}');
        }
    }
    out
}

/// `codecs.decode(data, 'latin-1')`
pub fn latin1(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}
