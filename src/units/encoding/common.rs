//! Helpers shared by the encoding units: ports of the parts of Python's `base64` and `binascii`
//! modules that the reference implementation relies on, and of the `unicoded` decorator.

use crate::error::{Error, Result};

/// Whether `\s` matches the byte in a Python regular expression for byte strings.
pub fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

/// Whether `\s` matches the character in a Python regular expression for strings.
pub fn is_space_char(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Removes everything that `\s` matches, as `re.sub(br'\s+', b'', data)` does.
pub fn strip_spaces(data: &[u8]) -> Vec<u8> {
    data.iter().copied().filter(|b| !is_space(*b)).collect()
}

/// `bytes.translate` with the table that `bytes.maketrans(from, to)` builds.
pub fn translate(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut table = [0u8; 256];
    for (k, t) in table.iter_mut().enumerate() {
        *t = k as u8;
    }
    for (a, b) in from.iter().zip(to) {
        table[*a as usize] = *b;
    }
    data.iter().map(|b| table[*b as usize]).collect()
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn replace(data: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        if data[k..].starts_with(old) {
            out.extend_from_slice(new);
            k += old.len();
        } else {
            out.push(data[k]);
            k += 1;
        }
    }
    out
}

/// Decodes UTF-8 like Python does with the error handler `strict`.
pub fn utf8(data: &[u8]) -> Result<&str> {
    std::str::from_utf8(data).map_err(|e| {
        Error::Value(format!(
            "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid data",
            data[e.valid_up_to()],
            e.valid_up_to()
        ))
    })
}

/// A port of the decorator `unicoded`: the data is decoded as text, the method is applied to
/// every part that could be decoded, and the parts that could not be decoded stay as they are.
pub fn unicoded(data: &[u8], mut method: impl FnMut(&str) -> Result<String>) -> Result<Vec<u8>> {
    if !data.iter().step_by(2).any(|b| *b != 0) {
        // The reference takes data without any nonzero byte at an even offset for UTF-16.
        if data.len() % 2 != 0 {
            return Err(Error::Value("'utf-16-le' codec can't decode the data: truncated data".into()));
        }
        let units: Vec<u16> = data.chunks(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
        let text = String::from_utf16(&units)
            .map_err(|_| Error::Value("'utf-16-le' codec can't decode the data: illegal encoding".into()))?;
        if text.is_empty() {
            return Ok(Vec::new());
        }
        return Ok(method(&text)?.into_bytes());
    }
    let mut out = Vec::with_capacity(data.len());
    let mut pending = String::new();
    for chunk in data.utf8_chunks() {
        pending.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            if !pending.is_empty() {
                out.extend(method(&pending)?.into_bytes());
                pending.clear();
            }
            out.extend_from_slice(chunk.invalid());
        }
    }
    if !pending.is_empty() {
        out.extend(method(&pending)?.into_bytes());
    }
    Ok(out)
}

pub const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
pub const B85_ALPHABET: &[u8; 85] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

/// `base64.b64encode`.
pub fn b64encode(data: &[u8], altchars: Option<&[u8; 2]>) -> Vec<u8> {
    let mut alphabet = *B64_ALPHABET;
    if let Some(alt) = altchars {
        alphabet[62] = alt[0];
        alphabet[63] = alt[1];
    }
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for block in data.chunks(3) {
        let b = [block[0], *block.get(1).unwrap_or(&0), *block.get(2).unwrap_or(&0)];
        out.push(alphabet[(b[0] >> 2) as usize]);
        out.push(alphabet[((b[0] & 3) << 4 | b[1] >> 4) as usize]);
        out.push(if block.len() > 1 { alphabet[((b[1] & 15) << 2 | b[2] >> 6) as usize] } else { b'=' });
        out.push(if block.len() > 2 { alphabet[(b[2] & 63) as usize] } else { b'=' });
    }
    out
}

/// `base64.b64decode`, which is `binascii.a2b_base64` after the alternative characters were
/// replaced. Without `validate`, characters that are not part of the alphabet are skipped.
pub fn b64decode(data: &[u8], altchars: Option<&[u8; 2]>, validate: bool) -> Result<Vec<u8>> {
    let translated;
    let data = match altchars {
        Some(alt) => {
            translated = translate(data, alt, b"+/");
            &translated[..]
        }
        None => data,
    };
    let error = |m: &str| Error::Value(m.to_string());
    let mut lookup = [0xFFu8; 256];
    for (k, c) in B64_ALPHABET.iter().enumerate() {
        lookup[*c as usize] = k as u8;
    }
    if validate && data.first() == Some(&b'=') {
        return Err(error("Leading padding not allowed"));
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut pads = 0u8;
    let mut padding_started = false;
    let mut characters = 0usize;
    for (k, &c) in data.iter().enumerate() {
        let remaining = data.len() - k;
        if c == b'=' {
            padding_started = true;
            if validate && quad == 0 {
                return Err(error(if k == 0 { "Leading padding not allowed" } else { "Excess padding not allowed" }));
            }
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    if validate && remaining > 1 {
                        return Err(error("Excess data after padding"));
                    }
                    return Ok(out);
                }
            }
            continue;
        }
        let v = lookup[c as usize];
        if v >= 64 {
            if validate {
                return Err(error("Only base64 data is allowed"));
            }
            continue;
        }
        if validate && padding_started {
            return Err(error("Discontinuous padding not allowed"));
        }
        pads = 0;
        characters += 1;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push(left << 2 | v >> 4);
                left = v & 0x0F;
            }
            2 => {
                quad = 3;
                out.push(left << 4 | v >> 2);
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push(left << 6 | v);
                left = 0;
            }
        }
    }
    match quad {
        0 => Ok(out),
        1 => Err(Error::Value(format!(
            "Invalid base64-encoded string: number of data characters ({}) cannot be 1 more than a multiple of 4",
            characters
        ))),
        _ => Err(error("Incorrect padding")),
    }
}

/// `base64.b32encode`.
pub fn b32encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(5) * 8);
    for block in data.chunks(5) {
        let mut padded = [0u8; 5];
        padded[..block.len()].copy_from_slice(block);
        let acc = padded.iter().fold(0u64, |a, b| a << 8 | *b as u64);
        for k in (0..8).rev() {
            out.push(B32_ALPHABET[(acc >> (5 * k) & 31) as usize]);
        }
        let pad = match block.len() {
            1 => 6,
            2 => 4,
            3 => 3,
            4 => 1,
            _ => 0,
        };
        let n = out.len();
        for c in &mut out[n - pad..] {
            *c = b'=';
        }
    }
    out
}

/// `base64.b32decode`.
pub fn b32decode(data: &[u8], casefold: bool) -> Result<Vec<u8>> {
    if data.len() % 8 != 0 {
        return Err(Error::Value("Incorrect padding".into()));
    }
    let upper;
    let data = if casefold {
        upper = data.to_ascii_uppercase();
        &upper[..]
    } else {
        data
    };
    let total = data.len();
    let stripped = data.iter().rposition(|b| *b != b'=').map_or(0, |k| k + 1);
    let padchars = total - stripped;
    let data = &data[..stripped];
    let mut lookup = [0xFFu8; 256];
    for (k, c) in B32_ALPHABET.iter().enumerate() {
        lookup[*c as usize] = k as u8;
    }
    let mut out = Vec::with_capacity(data.len() / 8 * 5 + 5);
    let mut acc = 0u64;
    for quanta in data.chunks(8) {
        acc = 0;
        for c in quanta {
            let v = lookup[*c as usize];
            if v == 0xFF {
                return Err(Error::Value("Non-base32 digit found".into()));
            }
            acc = (acc << 5) + v as u64;
        }
        out.extend_from_slice(&acc.to_be_bytes()[3..]);
    }
    if !matches!(padchars, 0 | 1 | 3 | 4 | 6) {
        return Err(Error::Value("Incorrect padding".into()));
    }
    if padchars > 0 && !out.is_empty() {
        acc <<= 5 * padchars;
        let last = acc.to_be_bytes();
        let leftover = (43 - 5 * padchars) / 8;
        out.truncate(out.len() - 5);
        out.extend_from_slice(&last[3..3 + leftover]);
    }
    Ok(out)
}

fn encode85(data: &[u8], alphabet: &[u8], offset_alphabet: bool, foldnuls: bool) -> Vec<u8> {
    let padding = (4 - data.len() % 4) % 4;
    let mut out = Vec::with_capacity(data.len().div_ceil(4) * 5);
    let blocks = data.len().div_ceil(4);
    for (k, block) in data.chunks(4).enumerate() {
        let mut padded = [0u8; 4];
        padded[..block.len()].copy_from_slice(block);
        let word = u32::from_be_bytes(padded);
        let last = k + 1 == blocks;
        if foldnuls && word == 0 && !(last && padding > 0) {
            out.push(b'z');
            continue;
        }
        let mut digits = [0u8; 5];
        let mut rest = word;
        for d in digits.iter_mut().rev() {
            let r = (rest % 85) as u8;
            *d = if offset_alphabet { 33 + r } else { alphabet[r as usize] };
            rest /= 85;
        }
        out.extend_from_slice(&digits);
    }
    out.truncate(out.len() - padding);
    out
}

/// `base64.b85encode` without padding.
pub fn b85encode(data: &[u8]) -> Vec<u8> {
    encode85(data, B85_ALPHABET, false, false)
}

/// `base64.a85encode` with its default options.
pub fn a85encode(data: &[u8]) -> Vec<u8> {
    encode85(data, &[], true, true)
}

/// `base64.b85decode`.
pub fn b85decode(data: &[u8]) -> Result<Vec<u8>> {
    let mut lookup = [0xFFu8; 256];
    for (k, c) in B85_ALPHABET.iter().enumerate() {
        lookup[*c as usize] = k as u8;
    }
    let padding = (5 - data.len() % 5) % 5;
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat(b'~').take(padding));
    let mut out = Vec::with_capacity(padded.len() / 5 * 4);
    for (i, chunk) in padded.chunks(5).enumerate() {
        let mut acc = 0u64;
        for (j, c) in chunk.iter().enumerate() {
            let v = lookup[*c as usize];
            if v == 0xFF {
                return Err(Error::Value(format!("bad base85 character at position {}", i * 5 + j)));
            }
            acc = acc * 85 + v as u64;
        }
        if acc > u32::MAX as u64 {
            return Err(Error::Value(format!("base85 overflow in hunk starting at byte {}", i * 5)));
        }
        out.extend_from_slice(&(acc as u32).to_be_bytes());
    }
    out.truncate(out.len() - padding);
    Ok(out)
}

/// `base64.a85decode` with its default options.
pub fn a85decode(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 5 * 4 + 4);
    let mut curr: Vec<u8> = Vec::with_capacity(5);
    for &x in data.iter().chain(b"uuuu") {
        if (b'!'..=b'u').contains(&x) {
            curr.push(x);
            if curr.len() == 5 {
                let acc = curr.iter().fold(0u64, |a, c| 85 * a + (*c - 33) as u64);
                if acc > u32::MAX as u64 {
                    return Err(Error::Value("Ascii85 overflow".into()));
                }
                out.extend_from_slice(&(acc as u32).to_be_bytes());
                curr.clear();
            }
        } else if x == b'z' {
            if !curr.is_empty() {
                return Err(Error::Value("z inside Ascii85 5-tuple".into()));
            }
            out.extend_from_slice(&[0, 0, 0, 0]);
        } else if matches!(x, b' ' | b'\t' | b'\n' | b'\r' | 0x0B) {
            continue;
        } else {
            return Err(Error::Value(format!("Non-Ascii85 digit found: {}", x as char)));
        }
    }
    let padding = 4 - curr.len();
    if padding > 0 {
        out.truncate(out.len().saturating_sub(padding));
    }
    Ok(out)
}
