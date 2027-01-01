//! Python buffer semantics that smda relies on: slicing and indexing with negative indices,
//! slice assignment to a `bytearray` (which can change its length), and `struct.unpack`.

use super::SmdaError;

/// `data[lower:upper]`.
pub(crate) fn slice(data: &[u8], lower: i128, upper: i128) -> &[u8] {
    crate::executable::py_slice(data, lower, upper)
}

/// `data[offset:offset + size]`.
pub(crate) fn take(data: &[u8], offset: i128, size: i128) -> &[u8] {
    slice(data, offset, offset + size)
}

/// `data[index]`; `None` where Python raises an `IndexError`.
pub(crate) fn index(data: &[u8], index: i128) -> Option<u8> {
    let n = data.len() as i128;
    let k = if index < 0 { index + n } else { index };
    if k < 0 || k >= n {
        None
    } else {
        Some(data[k as usize])
    }
}

/// `array[lower:upper] = content` for a `bytearray`.
pub(crate) fn set_slice(array: &mut Vec<u8>, lower: i128, upper: i128, content: &[u8]) {
    let n = array.len() as i128;
    let clamp = |index: i128| -> usize {
        let index = if index < 0 { index + n } else { index };
        index.clamp(0, n) as usize
    };
    let lo = clamp(lower);
    let hi = clamp(upper).max(lo);
    array.splice(lo..hi, content.iter().copied());
}

/// `struct.unpack("I", data)[0]`; raises `struct.error` unless there are exactly 4 bytes.
pub(crate) fn unpack_u32(data: &[u8]) -> Result<u32, SmdaError> {
    if data.len() != 4 {
        return Err(SmdaError::new("error", "unpack requires a buffer of 4 bytes"));
    }
    Ok(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
}

/// `struct.unpack("Q", data)[0]`.
pub(crate) fn unpack_u64(data: &[u8]) -> Result<u64, SmdaError> {
    if data.len() != 8 {
        return Err(SmdaError::new("error", "unpack requires a buffer of 8 bytes"));
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(data);
    Ok(u64::from_le_bytes(b))
}

/// `int.from_bytes(data, "little")` for up to 8 bytes.
pub(crate) fn from_le(data: &[u8]) -> u64 {
    let mut v = 0u64;
    for (k, b) in data.iter().take(8).enumerate() {
        v |= (*b as u64) << (8 * k);
    }
    v
}

/// Finds all non-overlapping occurrences of a literal byte string (`re.finditer(re.escape(x))`).
pub(crate) fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return out;
    }
    let mut k = 0;
    let first = needle[0];
    while k + needle.len() <= haystack.len() {
        match haystack[k..haystack.len() - needle.len() + 1].iter().position(|b| *b == first) {
            None => break,
            Some(p) => {
                let at = k + p;
                if &haystack[at..at + needle.len()] == needle {
                    out.push(at);
                    k = at + needle.len();
                } else {
                    k = at + 1;
                }
            }
        }
    }
    out
}

/// `re.search(r"0x[a-fA-F0-9]+", text)` converted with `int(..., 16)`, or 0 without a match:
/// `getReferencedAddr` of the disassembler.
pub(crate) fn referenced_addr(text: &str) -> i128 {
    let b = text.as_bytes();
    for k in 0..b.len().saturating_sub(1) {
        if &b[k..k + 2] == b"0x" {
            let mut e = k + 2;
            while e < b.len() && b[e].is_ascii_hexdigit() {
                e += 1;
            }
            if e > k + 2 {
                return parse_hex(&text[k + 2..e]);
            }
        }
    }
    0
}

/// `int(digits, 16)` for hex digits without prefix; saturates where Python would not (only
/// reached for more than 32 digits).
pub(crate) fn parse_hex(digits: &str) -> i128 {
    let mut v: i128 = 0;
    for c in digits.bytes() {
        let d = (c as char).to_digit(16).unwrap_or(0) as i128;
        v = v.saturating_mul(16).saturating_add(d);
    }
    v
}

/// `int(text, 16)`, which accepts an optional `0x` prefix, surrounding whitespace and
/// underscores between digits; `None` where Python raises a `ValueError`.
pub(crate) fn int16(text: &str) -> Option<i128> {
    let t = text.trim();
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if t.is_empty() || t.starts_with('_') || t.ends_with('_') || t.contains("__") {
        return None;
    }
    let digits: String = t.chars().filter(|c| *c != '_').collect();
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let v = parse_hex(&digits);
    Some(if neg { -v } else { v })
}
