//! Parsing floats like Python's `float()` and like CPython's `PyOS_string_to_double`.

/// `PyOS_string_to_double` without a fail position: a decimal or hexadecimal-free float
/// literal, `inf`, `infinity` or `nan` with an optional sign, nothing else.
pub fn c_string_to_double(s: &[u8]) -> Option<f64> {
    // the marshal module passes a NUL-terminated copy, parsing stops at the first NUL
    let s = match s.iter().position(|&b| b == 0) {
        Some(k) => &s[..k],
        None => s,
    };
    let text = std::str::from_utf8(s).ok()?;
    parse_literal(text, false)
}

/// `float(bytes)`: surrounding whitespace and single underscores between digits are allowed.
pub fn py_float(s: &[u8]) -> Option<f64> {
    let text = std::str::from_utf8(s).ok()?;
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b' || c == '\x0c');
    parse_literal(text, true)
}

/// `float(str)` for a string that was decoded as latin1: Unicode whitespace is stripped.
pub fn py_float_str(s: &str) -> Option<f64> {
    let ws = |c: char| c.is_whitespace() || matches!(c, '\x1c'..='\x1f');
    let text = s.trim_matches(ws);
    if !text.is_ascii() {
        return None;
    }
    parse_literal(text, true)
}

fn parse_literal(text: &str, underscores: bool) -> Option<f64> {
    let (sign, body) = match text.as_bytes().first() {
        Some(b'-') => (-1.0, &text[1..]),
        Some(b'+') => (1.0, &text[1..]),
        _ => (1.0, text),
    };
    let lower = body.to_ascii_lowercase();
    if lower == "inf" || lower == "infinity" {
        return Some(sign * f64::INFINITY);
    }
    if lower == "nan" {
        return Some(if sign < 0.0 { -f64::NAN } else { f64::NAN });
    }
    let bytes = body.as_bytes();
    let mut cleaned = String::with_capacity(bytes.len());
    let mut k = 0;
    let mut digits_before = 0;
    let mut digits_after = 0;
    let is_digit = |b: u8| b.is_ascii_digit();
    // digits with optional underscores between digits
    let run = |k: &mut usize, cleaned: &mut String| -> Option<usize> {
        let mut count = 0;
        while *k < bytes.len() {
            let b = bytes[*k];
            if is_digit(b) {
                cleaned.push(b as char);
                count += 1;
                *k += 1;
            } else if b == b'_' && underscores {
                if count == 0 || *k + 1 >= bytes.len() || !is_digit(bytes[*k + 1]) {
                    return None;
                }
                *k += 1;
            } else {
                break;
            }
        }
        Some(count)
    };
    digits_before += run(&mut k, &mut cleaned)?;
    if k < bytes.len() && bytes[k] == b'.' {
        cleaned.push('.');
        k += 1;
        digits_after += run(&mut k, &mut cleaned)?;
    }
    if digits_before + digits_after == 0 {
        return None;
    }
    if k < bytes.len() && (bytes[k] == b'e' || bytes[k] == b'E') {
        cleaned.push('e');
        k += 1;
        if k < bytes.len() && (bytes[k] == b'+' || bytes[k] == b'-') {
            cleaned.push(bytes[k] as char);
            k += 1;
        }
        if run(&mut k, &mut cleaned)? == 0 {
            return None;
        }
    }
    if k != bytes.len() {
        return None;
    }
    let value: f64 = cleaned.parse().ok()?;
    Some(sign * value)
}
