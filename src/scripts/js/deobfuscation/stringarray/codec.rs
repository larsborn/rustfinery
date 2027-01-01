//! A port of `refinery.lib.scripts.js.deobfuscation.stringarray.codec`: the encodings a string
//! array may hold its strings in, and what each decodes to.

use super::arithmetic::{EvaluationError, Evaluated};
use crate::scripts::base::pystr;
use crate::scripts::js::deobfuscation::interpreter::forgiving_base64_decode;
use crate::scripts::js::utf16::to_code_units;

/// `B64_ALPHABET`.
pub const B64_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=";

/// `B64_STANDARD`.
pub const B64_STANDARD: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";

/// `Encoding`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Encoding {
    None,
    B64,
    Rc4,
}

impl Encoding {
    pub fn value(self) -> &'static str {
        match self {
            Encoding::None => "none",
            Encoding::B64 => "base64",
            Encoding::Rc4 => "rc4",
        }
    }

    pub fn from_value(value: &str) -> Option<Encoding> {
        match value {
            "none" => Some(Encoding::None),
            "base64" => Some(Encoding::B64),
            "rc4" => Some(Encoding::Rc4),
            _ => None,
        }
    }
}

/// `Base64`: how an accessor reads base64: the `alphabet` it reads the letters by, and whether
/// it takes the padding off the end of a string first (`padded`). One that does not reads `=` as
/// one more letter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Base64 {
    pub alphabet: &'static str,
    pub padded: bool,
}

/// `OWN_BASE64`.
pub const OWN_BASE64: Base64 = Base64 { alphabet: B64_ALPHABET, padded: false };

/// `OWN_BASE64_PADDED`.
pub const OWN_BASE64_PADDED: Base64 = Base64 { alphabet: B64_ALPHABET, padded: true };

/// `HOST_BASE64`.
pub const HOST_BASE64: Base64 = Base64 { alphabet: B64_STANDARD, padded: true };

/// `decode_string`: decode a raw string from the array according to the encoding mode, reading
/// its base64 as `form` says. For RC4, a key must be supplied. Raises [`EvaluationError`] when
/// decoding is not possible.
pub fn decode_string(raw: &str, encoding: Encoding, key: Option<&str>, form: Base64) -> Evaluated<String> {
    match encoding {
        Encoding::None => Ok(raw.to_string()),
        Encoding::B64 => decode_base64(raw, form),
        Encoding::Rc4 => match key {
            Some(key) if !key.is_empty() => decrypt_rc4(raw, key, form),
            _ => Err(EvaluationError),
        },
    }
}

/// `str.maketrans(B64_ALPHABET, B64_STANDARD)` applied to one character.
fn translate(c: char) -> char {
    if c.is_ascii_lowercase() {
        c.to_ascii_uppercase()
    } else if c.is_ascii_uppercase() {
        c.to_ascii_lowercase()
    } else {
        c
    }
}

/// The value of a letter of the standard alphabet, `None` for any other byte.
fn standard_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `base64.b64decode(s)` without validation (`binascii.a2b_base64` outside strict mode): a
/// string holding a character beyond ASCII and one of an invalid length or padding raise
/// `ValueError`, every other byte outside the alphabet is skipped.
pub fn b64decode_lenient(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut quad_pos = 0u8;
    let mut left: u8 = 0;
    let mut pads = 0usize;
    for &b in text.as_bytes() {
        if b == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos as usize + pads >= 4 {
                    return Some(out);
                }
            }
            continue;
        }
        let Some(v) = standard_value(b) else { continue };
        pads = 0;
        match quad_pos {
            0 => {
                quad_pos = 1;
                left = v;
            }
            1 => {
                quad_pos = 2;
                out.push((left << 2) | (v >> 4));
                left = v & 0x0f;
            }
            2 => {
                quad_pos = 3;
                out.push((left << 4) | (v >> 2));
                left = v & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push((left << 6) | v);
                left = 0;
            }
        }
    }
    if quad_pos != 0 {
        return None;
    }
    Some(out)
}

/// `_b64decode`: the bytes the base64 string `s` spells where it is read as `form` says.
fn b64decode(s: &str, form: Base64) -> Evaluated<Vec<u8>> {
    if form == HOST_BASE64 {
        let decoded = forgiving_base64_decode(s).ok_or(EvaluationError)?;
        // `decoded.encode('latin-1')`: every character is a byte
        return decoded.chars().map(|c| u8::try_from(pystr::ord(c)).map_err(|_| EvaluationError)).collect();
    }
    let mut s: String = if form.padded { s.trim_end_matches('=').to_string() } else { s.to_string() };
    if s.contains('=') {
        return Err(EvaluationError);
    }
    if form.alphabet == B64_ALPHABET {
        s = s.chars().map(translate).collect();
    }
    let pad = pystr::len(&s) % 4;
    if pad != 0 {
        s.extend(std::iter::repeat_n('=', 4 - pad));
    }
    b64decode_lenient(&s).ok_or(EvaluationError)
}

/// `_decode_base64`: the result holds one UTF-16 code unit to a character, as every JavaScript
/// string does, so a character above the basic plane is its surrogate pair.
fn decode_base64(s: &str, form: Base64) -> Evaluated<String> {
    let data = b64decode(s, form)?;
    let text = String::from_utf8(data).map_err(|_| EvaluationError)?;
    Ok(to_code_units(&text))
}

/// `_decrypt_rc4`: base64-decode, UTF-8-decode, then RC4-decrypt a string using the given key,
/// on the character codes.
fn decrypt_rc4(s: &str, key: &str, form: Base64) -> Evaluated<String> {
    let data = decode_base64(s, form)?;
    let key: Vec<u32> = key.chars().map(pystr::ord).collect();
    let mut sbox: Vec<u32> = (0..256).collect();
    let mut j: u32 = 0;
    for i in 0..256usize {
        j = (j + sbox[i] + key[i % key.len()]) % 256;
        sbox.swap(i, j as usize);
    }
    let (mut i, mut j) = (0usize, 0usize);
    let mut out = String::with_capacity(data.len());
    for ch in data.chars() {
        i = (i + 1) % 256;
        j = (j + sbox[i] as usize) % 256;
        sbox.swap(i, j);
        let k = sbox[(sbox[i] as usize + sbox[j] as usize) % 256];
        out.push(pystr::chr(pystr::ord(ch) ^ k).expect("a code unit xor a byte is a code unit"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value as Json};

    use super::*;
    use crate::scripts::js::keys::testkit::{dec, enc, rows, Tally};

    fn form_of(name: &str) -> Base64 {
        match name {
            "own" => OWN_BASE64,
            "own_padded" => OWN_BASE64_PADDED,
            "host" => HOST_BASE64,
            other => panic!("unknown form {}", other),
        }
    }

    #[test]
    fn codec_vectors() {
        let mut tally = Tally::new("stringarray codec");
        for row in rows("scripts_djs_stringarray_codec") {
            let raw = dec(&row["raw"]);
            let encoding = Encoding::from_value(row["encoding"].as_str().unwrap()).unwrap();
            let key = if row["key"].is_null() { None } else { Some(dec(&row["key"])) };
            let form = form_of(row["form"].as_str().unwrap());
            tally.total += 1;
            let got = match decode_string(&raw, encoding, key.as_deref(), form) {
                Ok(text) => enc(&text),
                Err(_) => json!({"error": true}),
            };
            let expected: &Json = &row["out"];
            tally.check("decode", &row, expected, &got);
        }
        tally.finish();
    }
}
