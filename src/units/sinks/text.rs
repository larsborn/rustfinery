//! Text handling for previews: ports of `refinery.lib.colors`, of the parts of `textwrap` and
//! `str` that `peek` uses, and of the strict decoders for the codecs that it tries.

use crate::error::{Error, Result};

use super::unicode_tables as tables;

fn within(table: &[(u32, u32)], c: char) -> bool {
    let code = c as u32;
    table
        .binary_search_by(|(a, b)| {
            if code < *a {
                std::cmp::Ordering::Greater
            } else if code > *b {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Whether the category of the character is one of Cc, Cf, Co and Cs.
pub fn is_unprintable(c: char) -> bool {
    within(tables::UNPRINTABLE, c)
}

/// `str.isspace` for one character.
pub fn is_space(c: char) -> bool {
    within(tables::SPACE, c)
}

pub fn is_decimal(c: char) -> bool {
    c.is_ascii_digit() || (!c.is_ascii() && within(tables::DECIMAL, c))
}

/// The number of terminal cells that a character takes: a port of `unicode_char_width`.
pub fn char_width(c: char) -> i64 {
    if within(tables::COMBINING, c) {
        0
    } else if within(tables::WIDE, c) {
        2
    } else {
        1
    }
}

/// A slice of the first `end` items as Python computes `items[:end]`.
fn head<T>(items: &[T], end: i64) -> &[T] {
    let length = items.len() as i64;
    let end = if end < 0 { (length + end).max(0) } else { end.min(length) };
    &items[..end as usize]
}

/// Matches the pattern `AnsiColor` of `refinery.lib.patterns` at the given position and returns
/// the position after the match.
fn ansi_at(text: &[char], start: usize) -> Option<usize> {
    let at = |k: usize| text.get(k).copied();
    if at(start) != Some('\x1b') || at(start + 1) != Some('[') {
        return None;
    }
    let p = start + 2;
    let tail = |mut k: usize| -> Option<usize> {
        for _ in 0..20 {
            if at(k) != Some(';') || !at(k + 1).is_some_and(is_decimal) {
                break;
            }
            k += 2;
            while at(k).is_some_and(is_decimal) {
                k += 1;
            }
        }
        (at(k) == Some('m')).then_some(k + 1)
    };
    let mut candidates: Vec<usize> = Vec::new();
    let (a, b, c) = (at(p), at(p + 1), at(p + 2));
    if a == Some('2') && b == Some('2') {
        candidates.push(p + 2);
    }
    if matches!(a, Some('3' | '4')) && b.is_some_and(is_decimal) {
        candidates.push(p + 2);
    }
    if a == Some('9') && matches!(b, Some('0'..='8')) {
        candidates.push(p + 2);
    }
    if a == Some('1') && b == Some('0') && matches!(c, Some('0'..='8')) {
        candidates.push(p + 3);
    }
    if a == Some('0') && matches!(b, Some('0'..='2')) {
        candidates.push(p + 2);
    }
    if matches!(a, Some('0'..='2')) {
        candidates.push(p + 1);
    }
    candidates.into_iter().find_map(tail)
}

/// The spans of all ANSI colour sequences in the text.
fn ansi_spans(text: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut k = 0;
    while k < text.len() {
        match ansi_at(text, k) {
            Some(end) => {
                spans.push((k, end));
                k = end;
            }
            None => k += 1,
        }
    }
    spans
}

/// Removes all ANSI colour sequences: a port of `colored_text_bleach`.
pub fn bleach(text: &str) -> String {
    if !text.contains('\x1b') {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut cursor = 0;
    for (a, b) in ansi_spans(&chars) {
        out.extend(&chars[cursor..a]);
        cursor = b;
    }
    out.extend(&chars[cursor..]);
    out
}

/// The display length of text with ANSI colour sequences: a port of `colored_text_length`.
pub fn display_length(text: &str) -> i64 {
    let chars: Vec<char> = text.chars().collect();
    let n: i64 = if text.is_ascii() { chars.len() as i64 } else { chars.iter().map(|c| char_width(*c)).sum() };
    n - ansi_spans(&chars).iter().map(|(a, b)| (b - a) as i64).sum::<i64>()
}

/// Truncates coloured text to a display length: a port of `colored_text_truncate`.
pub fn truncate(text: &str, end: i64) -> String {
    let chars: Vec<char> = text.chars().collect();
    let spans = ansi_spans(&chars);
    if text.is_ascii() {
        let mut length = 0i64;
        let mut cursor = 0usize;
        let mut clipat = end;
        for (a, b) in spans {
            length += (a - cursor) as i64;
            if length >= end {
                break;
            }
            cursor = b;
            clipat += (b - a) as i64;
        }
        return head(&chars, clipat).iter().collect();
    }
    let mut length = 0i64;
    let mut parts = String::new();
    let mut consume = |segment: &[char], parts: &mut String| -> bool {
        if segment.iter().all(|c| c.is_ascii()) {
            let remaining = end - length;
            if segment.len() as i64 <= remaining {
                length += segment.len() as i64;
                parts.extend(segment);
                return false;
            }
            parts.extend(head(segment, remaining));
            return true;
        }
        for (k, c) in segment.iter().enumerate() {
            let w = char_width(*c);
            if length + w > end {
                parts.extend(&segment[..k]);
                if length < end {
                    parts.push(' ');
                }
                return true;
            }
            length += w;
        }
        parts.extend(segment);
        false
    };
    let mut cursor = 0;
    for (a, b) in spans {
        if consume(&chars[cursor..a], &mut parts) {
            return parts;
        }
        parts.extend(&chars[a..b]);
        cursor = b;
    }
    consume(&chars[cursor..], &mut parts);
    parts
}

/// `str.splitlines()` without the line ends.
pub fn splitlines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut pending = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                lines.push(std::mem::take(&mut current));
                pending = false;
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                lines.push(std::mem::take(&mut current));
                pending = false;
            }
            c => {
                current.push(c);
                pending = true;
            }
        }
    }
    if pending {
        lines.push(current);
    }
    lines
}

/// `str.expandtabs(tabsize)`.
fn expandtabs(text: &str, tabsize: usize) -> String {
    let mut out = String::new();
    let mut column = 0;
    for c in text.chars() {
        match c {
            '\t' => {
                if tabsize > 0 {
                    let fill = tabsize - column % tabsize;
                    out.extend(std::iter::repeat(' ').take(fill));
                    column += fill;
                }
            }
            '\n' | '\r' => {
                out.push(c);
                column = 0;
            }
            c => {
                out.push(c);
                column += 1;
            }
        }
    }
    out
}

fn blank(chunk: &[char]) -> bool {
    chunk.iter().all(|c| is_space(*c))
}

/// `textwrap.wrap` with the options that `peek` passes: long words are broken, hyphens are no
/// break points, white space is neither dropped nor replaced, and tabs are four columns wide.
pub fn wrap(text: &str, width: i64, max_lines: Option<i64>) -> Result<Vec<String>> {
    const PLACEHOLDER: &str = " [...]";
    let text = expandtabs(text, 4);
    let is_separator = |c: char| matches!(c, '\t' | '\n' | '\x0b' | '\x0c' | '\r' | ' ');
    let mut chunks: Vec<Vec<char>> = Vec::new();
    for c in text.chars() {
        match chunks.last_mut() {
            Some(last) if is_separator(last[0]) == is_separator(c) => last.push(c),
            _ => chunks.push(vec![c]),
        }
    }
    let mut lines: Vec<String> = Vec::new();
    if width <= 0 {
        return Err(Error::Value(format!("invalid width {} (must be > 0)", width)));
    }
    if max_lines.is_some() && PLACEHOLDER.trim_start().len() as i64 > width {
        return Err(Error::Value("placeholder too large for max width".into()));
    }
    chunks.reverse();
    let length = |line: &[Vec<char>]| line.iter().map(|c| c.len() as i64).sum::<i64>();
    let join = |line: &[Vec<char>]| line.iter().flatten().collect::<String>();
    while !chunks.is_empty() {
        let mut cur_line: Vec<Vec<char>> = Vec::new();
        let mut cur_len = 0i64;
        while let Some(last) = chunks.last() {
            let l = last.len() as i64;
            if cur_len + l <= width {
                cur_line.push(chunks.pop().unwrap());
                cur_len += l;
            } else {
                break;
            }
        }
        if chunks.last().is_some_and(|c| c.len() as i64 > width) {
            let space_left = (width - cur_len).max(0) as usize;
            let chunk = chunks.last_mut().unwrap();
            let end = space_left.min(chunk.len());
            let rest = chunk.split_off(end);
            cur_line.push(std::mem::replace(chunk, rest));
            cur_len = length(&cur_line);
        }
        if cur_line.is_empty() {
            continue;
        }
        let fits = match max_lines {
            None => true,
            Some(limit) => (lines.len() as i64 + 1 < limit) || (chunks.is_empty() && cur_len <= width),
        };
        if fits {
            lines.push(join(&cur_line));
            continue;
        }
        let mut placed = false;
        while let Some(last) = cur_line.last() {
            if !blank(last) && cur_len + PLACEHOLDER.len() as i64 <= width {
                lines.push(format!("{}{}", join(&cur_line), PLACEHOLDER));
                placed = true;
                break;
            }
            cur_len -= last.len() as i64;
            cur_line.pop();
        }
        if !placed {
            if let Some(previous) = lines.last_mut() {
                let stripped: Vec<char> = previous.chars().collect();
                let keep = stripped.iter().rposition(|c| !is_space(*c)).map(|k| k + 1).unwrap_or(0);
                if (keep + PLACEHOLDER.len()) as i64 <= width {
                    *previous = format!("{}{}", stripped[..keep].iter().collect::<String>(), PLACEHOLDER);
                    break;
                }
            }
            lines.push(PLACEHOLDER.trim_start().to_string());
        }
        break;
    }
    Ok(lines)
}

/// The codecs that `peek` tries, in its order.
pub const CODECS: [&str; 6] = ["utf8", "cp1251", "cp1252", "utf-16le", "utf-16", "utf-16be"];

fn codepage(data: &[u8], table: &[u16; 128]) -> Option<String> {
    data.iter()
        .map(|b| match b {
            0..=0x7F => Some(*b as char),
            _ => match table[(*b - 0x80) as usize] {
                0 => None,
                code => char::from_u32(code as u32),
            },
        })
        .collect()
}

fn utf16(data: &[u8], big_endian: bool) -> Option<String> {
    if data.len() % 2 != 0 {
        return None;
    }
    let units = data.chunks(2).map(|pair| {
        if big_endian {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from_le_bytes([pair[0], pair[1]])
        }
    });
    char::decode_utf16(units).collect::<std::result::Result<String, _>>().ok()
}

/// Decodes the data with one of the codecs in `CODECS`; `None` if the data is not valid.
pub fn decode(data: &[u8], codec: &str) -> Option<String> {
    match codec {
        "utf8" => std::str::from_utf8(data).ok().map(str::to_string),
        "cp1251" => codepage(data, &tables::CP1251),
        "cp1252" => codepage(data, &tables::CP1252),
        "utf-16le" => utf16(data, false),
        "utf-16be" => utf16(data, true),
        "utf-16" => match data {
            [0xFF, 0xFE, rest @ ..] => utf16(rest, false),
            [0xFE, 0xFF, rest @ ..] => utf16(rest, true),
            _ => utf16(data, cfg!(target_endian = "big")),
        },
        _ => None,
    }
}
