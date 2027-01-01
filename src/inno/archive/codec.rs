//! The text codecs that Inno Setup installers use, with the behaviour of Python's `codecs`.
//!
//! Single-byte code pages come from the generated tables of the encoding units (included with
//! `#[path]`, since that module is behind another feature). The multi-byte code pages of Python
//! (cp932, cp936, cp949, cp950) are not available in the crate; they are decoded as Latin-1,
//! which differs from the reference for non-ASCII text.

#[allow(dead_code)]
#[path = "../../units/encoding/charmaps.rs"]
mod charmaps;

use charmaps::CHARMAPS;

/// Why decoding failed: `LookupError` or `UnicodeDecodeError`.
#[derive(Debug, Clone)]
pub enum CodecError {
    Lookup(String),
    Decode(String),
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CodecError::Lookup(m) | CodecError::Decode(m) => f.write_str(m),
        }
    }
}

impl From<CodecError> for crate::error::Error {
    fn from(e: CodecError) -> Self {
        crate::error::Error::Value(e.to_string())
    }
}

fn normalize(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace(['-', ' '], "_")
}

enum Kind {
    Latin1,
    Ascii,
    Utf8,
    Utf16Le,
    Charmap(&'static [u32; 256]),
    Multibyte,
}

fn kind(codec: &str) -> Result<Kind, CodecError> {
    let n = normalize(codec);
    Ok(match n.as_str() {
        "latin1" | "latin_1" | "iso8859_1" | "iso_8859_1" | "l1" | "8859" | "cp819" | "latin" => Kind::Latin1,
        "ascii" | "us_ascii" | "646" => Kind::Ascii,
        "utf8" | "utf_8" | "u8" => Kind::Utf8,
        "utf_16le" | "utf_16_le" | "utf16le" => Kind::Utf16Le,
        "cp932" | "cp936" | "cp949" | "cp950" | "ms932" | "mbcs" | "gbk" | "shift_jis" | "big5" => Kind::Multibyte,
        _ => {
            let target = match n.strip_prefix("cp") {
                Some(number) if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) => format!("cp{}", number),
                _ => n.clone(),
            };
            match CHARMAPS.iter().find(|c| c.name == target) {
                Some(c) => Kind::Charmap(&c.decode),
                None => return Err(CodecError::Lookup(format!("unknown encoding: {}", codec))),
            }
        }
    })
}

/// Whether Python knows the codec.
pub fn known(codec: &str) -> bool {
    kind(codec).is_ok()
}

/// `codecs.decode(data, codec)` with the error handler `strict`.
pub fn decode(data: &[u8], codec: &str) -> Result<String, CodecError> {
    decode_with(data, codec, false)
}

/// `codecs.decode(data, codec, errors='replace')`.
pub fn decode_replace(data: &[u8], codec: &str) -> Result<String, CodecError> {
    decode_with(data, codec, true)
}

fn decode_with(data: &[u8], codec: &str, replace: bool) -> Result<String, CodecError> {
    match kind(codec)? {
        Kind::Latin1 | Kind::Multibyte => Ok(data.iter().map(|b| *b as char).collect()),
        Kind::Ascii => {
            let mut out = String::with_capacity(data.len());
            for (k, b) in data.iter().enumerate() {
                if *b < 0x80 {
                    out.push(*b as char);
                } else if replace {
                    out.push('\u{FFFD}');
                } else {
                    return Err(CodecError::Decode(format!(
                        "'ascii' codec can't decode byte 0x{:02x} in position {}: ordinal not in range(128)",
                        b, k
                    )));
                }
            }
            Ok(out)
        }
        Kind::Utf8 => match std::str::from_utf8(data) {
            Ok(s) => Ok(s.to_string()),
            Err(_) if replace => Ok(String::from_utf8_lossy(data).into_owned()),
            Err(e) => Err(CodecError::Decode(format!("'utf-8' codec can't decode bytes: {}", e))),
        },
        Kind::Utf16Le => {
            let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let mut out = String::with_capacity(units.len());
            for (k, r) in char::decode_utf16(units.iter().copied()).enumerate() {
                match r {
                    Ok(c) => out.push(c),
                    Err(_) if replace => out.push('\u{FFFD}'),
                    Err(_) => {
                        return Err(CodecError::Decode(format!(
                            "'utf-16-le' codec can't decode bytes in position {}: illegal UTF-16 surrogate",
                            2 * k
                        )))
                    }
                }
            }
            if data.len() % 2 == 1 {
                if replace {
                    out.push('\u{FFFD}');
                } else {
                    return Err(CodecError::Decode(format!(
                        "'utf-16-le' codec can't decode byte 0x{:02x} in position {}: truncated data",
                        data[data.len() - 1],
                        data.len() - 1
                    )));
                }
            }
            Ok(out)
        }
        Kind::Charmap(table) => {
            let mut out = String::with_capacity(data.len());
            for (k, b) in data.iter().enumerate() {
                match char::from_u32(table[*b as usize]) {
                    Some(c) if table[*b as usize] != 0xFFFF_FFFF => out.push(c),
                    _ if replace => out.push('\u{FFFD}'),
                    _ => {
                        return Err(CodecError::Decode(format!(
                            "'charmap' codec can't decode byte 0x{:02x} in position {}: character maps to <undefined>",
                            b, k
                        )))
                    }
                }
            }
            Ok(out)
        }
    }
}

/// `str.encode(codec)` for the codecs of passwords; characters that the codec cannot encode are
/// an error.
pub fn encode(text: &str, codec: &str) -> Result<Vec<u8>, CodecError> {
    match kind(codec)? {
        Kind::Utf16Le => Ok(text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()),
        Kind::Utf8 => Ok(text.as_bytes().to_vec()),
        Kind::Latin1 | Kind::Multibyte => text
            .chars()
            .map(|c| u8::try_from(c as u32).map_err(|_| CodecError::Decode(format!("'latin-1' codec can't encode character {:?}", c))))
            .collect(),
        Kind::Ascii => text
            .chars()
            .map(|c| if (c as u32) < 0x80 { Ok(c as u8) } else { Err(CodecError::Decode(format!("'ascii' codec can't encode character {:?}", c))) })
            .collect(),
        Kind::Charmap(table) => text
            .chars()
            .map(|c| {
                (0..256usize)
                    .rev()
                    .find(|b| table[*b] == c as u32)
                    .map(|b| b as u8)
                    .ok_or_else(|| CodecError::Decode(format!("'charmap' codec can't encode character {:?}", c)))
            })
            .collect(),
    }
}
