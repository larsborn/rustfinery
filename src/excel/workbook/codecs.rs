//! Strict text decoding by the name of a Python codec, for the code pages that BIFF workbooks
//! name in their CODEPAGE record: `bytes.decode(name)` with `errors='strict'`.
//!
//! The single-byte tables are those of `src/units/encoding/charmaps.rs` (generated from the
//! reference), included here by path because `units::encoding` is private and only compiled
//! with the feature `encoding` (the same is done by `crate::ole::text`). The multi-byte code
//! pages use the tables of `crate::scripts::base::pystr`: `gbk` (cp936) and `uhc` (cp949) are
//! exact; cp932 and cp950 are decoded with the tables of `shift_jis` and `big5`, which differ
//! from them in a few extensions. `johab` (cp1361) is decoded with `crate::pycodecs`.

#[allow(dead_code)]
#[path = "../../units/encoding/charmaps.rs"]
mod charmaps;

use crate::scripts::base::pystr;

/// Why a byte string does not decode: Python's `UnicodeDecodeError`, or a codec that is not
/// available in this port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Invalid(String),
    Unavailable(String),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Invalid(m) => f.write_str(m),
            DecodeError::Unavailable(c) => write!(f, "the codec {} is not available", c),
        }
    }
}

fn invalid(codec: &str, position: usize, reason: &str) -> DecodeError {
    DecodeError::Invalid(format!("'{}' codec can't decode byte in position {}: {}", codec, position, reason))
}

/// `bytes(data).decode('utf_16_le')`
pub fn utf16le(data: &[u8]) -> Result<String, DecodeError> {
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut out = String::with_capacity(units.len());
    for (k, r) in char::decode_utf16(units.iter().copied()).enumerate() {
        match r {
            Ok(c) => out.push(c),
            Err(_) => return Err(invalid("utf-16-le", 2 * k, "illegal UTF-16 surrogate")),
        }
    }
    if data.len() % 2 != 0 {
        return Err(invalid("utf-16-le", data.len() - 1, "truncated data"));
    }
    Ok(out)
}

/// `bytes(data).decode('latin_1')`
pub fn latin1(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}

/// `bytes(data).decode(codec)` for the codec names that `_encoding_of_codepage` of the BIFF
/// reader produces (and their usual spellings).
pub fn decode(data: &[u8], codec: &str) -> Result<String, DecodeError> {
    let key = codec.to_ascii_lowercase().replace('_', "-");
    match key.as_str() {
        "utf-16-le" | "utf-16le" => return utf16le(data),
        "latin-1" | "latin1" | "iso-8859-1" | "iso8859-1" | "l1" => return Ok(latin1(data)),
        "ascii" | "us-ascii" => {
            return match data.iter().position(|b| *b >= 0x80) {
                Some(k) => Err(invalid("ascii", k, "ordinal not in range(128)")),
                None => Ok(latin1(data)),
            };
        }
        "gbk" | "cp936" => return pystr::decode(data, "gbk", pystr::Errors::Strict).map_err(|e| DecodeError::Invalid(e.to_string())),
        "cp949" | "uhc" => return pystr::decode(data, "uhc", pystr::Errors::Strict).map_err(|e| DecodeError::Invalid(e.to_string())),
        // deviation: cp932 and cp950 extend these tables
        "cp932" => return pystr::decode(data, "shift_jis", pystr::Errors::Strict).map_err(|e| DecodeError::Invalid(e.to_string())),
        "cp950" => return pystr::decode(data, "big5", pystr::Errors::Strict).map_err(|e| DecodeError::Invalid(e.to_string())),
        "johab" | "cp1361" | "ms1361" => {
            let codec = crate::pycodecs::Codec::Cjk(crate::pycodecs::cjk::Cjk::Johab);
            return crate::pycodecs::decode(codec, data, crate::pycodecs::Handler::Strict)
                .map(|text| text.iter().map(|&c| char::from_u32(c).unwrap()).collect())
                .map_err(|e| DecodeError::Invalid(e.to_string()));
        }
        _ => {}
    }
    let canonical = canonical(codec).ok_or_else(|| DecodeError::Unavailable(codec.to_string()))?;
    let map = charmaps::CHARMAPS.iter().find(|c| c.name == canonical).ok_or_else(|| DecodeError::Unavailable(codec.to_string()))?;
    let mut out = String::with_capacity(data.len());
    for (k, &b) in data.iter().enumerate() {
        match char::from_u32(map.decode[b as usize]) {
            Some(c) => out.push(c),
            None => return Err(invalid(canonical, k, "character maps to <undefined>")),
        }
    }
    Ok(out)
}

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

fn canonical(name: &str) -> Option<&'static str> {
    let normalized = normalize(name);
    let find = |key: &str| {
        charmaps::CODEC_NAMES.binary_search_by(|(k, _)| (*k).cmp(key)).ok().map(|k| charmaps::CODEC_NAMES[k].1)
    };
    find(&normalized).or_else(|| find(&normalized.replace('.', "_")))
}

/// `codecs.lookup(F'cp{codepage}').name` for the code pages from 300 to 1999 that Python knows.
fn cp_lookup(codepage: u32) -> Option<&'static str> {
    Some(match codepage {
        367 => "ascii",
        424 => "cp424",
        437 => "cp437",
        500 => "cp500",
        720 => "cp720",
        737 => "cp737",
        775 => "cp775",
        819 => "iso8859-1",
        850 => "cp850",
        852 => "cp852",
        855 => "cp855",
        856 => "cp856",
        857 => "cp857",
        858 => "cp858",
        860 => "cp860",
        861 => "cp861",
        862 => "cp862",
        863 => "cp863",
        864 => "cp864",
        865 => "cp865",
        866 => "cp866",
        869 => "cp869",
        874 => "cp874",
        875 => "cp875",
        932 => "cp932",
        936 => "gbk",
        949 => "cp949",
        950 => "cp950",
        1006 => "cp1006",
        1026 => "cp1026",
        1051 => "hp-roman8",
        1125 => "cp1125",
        1140 => "cp1140",
        1250 => "cp1250",
        1251 => "cp1251",
        1252 => "cp1252",
        1253 => "cp1253",
        1254 => "cp1254",
        1255 => "cp1255",
        1256 => "cp1256",
        1257 => "cp1257",
        1258 => "cp1258",
        1361 => "johab",
        _ => return None,
    })
}

/// `_encoding_of_codepage` of the BIFF reader: the codec for the Windows code page of a CODEPAGE
/// record, Latin-1 for a code page that Python has no codec for.
pub fn encoding_of_codepage(codepage: u32) -> &'static str {
    match codepage {
        1200 => "utf_16_le",
        10000 => "mac_roman",
        10006 => "mac_greek",
        10007 => "mac_cyrillic",
        10029 => "mac_latin2",
        10079 => "mac_iceland",
        10081 => "mac_turkish",
        32768 => "mac_roman",
        32769 => "cp1252",
        300..=1999 => cp_lookup(codepage).unwrap_or("iso-8859-1"),
        _ => "iso-8859-1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict() {
        assert!(decode(b"\x81", "cp1252").is_err());
        assert_eq!(decode(b"\x80", "cp1252").unwrap(), "\u{20AC}");
        assert_eq!(decode(b"\x80", "mac_roman").unwrap(), "\u{C4}");
        assert!(decode(b"a\x00b", "utf_16_le").is_err());
        assert!(decode(b"\x00\xd8", "utf_16_le").is_err());
    }
}
