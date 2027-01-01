use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::common;
use super::html_tables::{HTML5, INVALID_CHARREFS, INVALID_CODEPOINTS};

fn entity(name: &str) -> Option<&'static str> {
    HTML5.binary_search_by(|(k, _)| k.as_bytes().cmp(name.as_bytes())).ok().map(|k| HTML5[k].1)
}

/// The replacement for a numeric character reference, given its digits.
fn numeric(digits: &str, radix: u32) -> String {
    // A number that does not fit is beyond the last code point in any case.
    let digits = digits.trim_start_matches('0');
    let num = if digits.len() > 8 { u32::MAX } else { u32::from_str_radix(digits, radix).unwrap_or(if digits.is_empty() { 0 } else { u32::MAX }) };
    if let Ok(k) = INVALID_CHARREFS.binary_search_by(|(n, _)| n.cmp(&num)) {
        return char::from_u32(INVALID_CHARREFS[k].1).unwrap().to_string();
    }
    if (0xD800..=0xDFFF).contains(&num) || num > 0x10FFFF {
        return "\u{FFFD}".to_string();
    }
    if INVALID_CODEPOINTS.binary_search(&num).is_ok() {
        return String::new();
    }
    char::from_u32(num).unwrap().to_string()
}

/// `html.unescape`.
fn unescape(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut k = 0;
    while k < chars.len() {
        if chars[k] != '&' {
            out.push(chars[k]);
            k += 1;
            continue;
        }
        let start = k + 1;
        let run = |from: usize, test: fn(char) -> bool| chars[from..].iter().take_while(|c| test(**c)).count();
        // The three alternatives of the pattern that the reference uses, in its order.
        let mut matched = None;
        if chars.get(start) == Some(&'#') {
            let decimal = run(start + 1, |c| c.is_ascii_digit());
            if decimal > 0 {
                let digits: String = chars[start + 1..start + 1 + decimal].iter().collect();
                matched = Some((start + 1 + decimal, numeric(&digits, 10)));
            } else if matches!(chars.get(start + 1), Some('x' | 'X')) {
                let hex = run(start + 2, |c| c.is_ascii_hexdigit());
                if hex > 0 {
                    let digits: String = chars[start + 2..start + 2 + hex].iter().collect();
                    matched = Some((start + 2 + hex, numeric(&digits, 16)));
                }
            }
            if let Some((end, replacement)) = matched {
                out.push_str(&replacement);
                k = if chars.get(end) == Some(&';') { end + 1 } else { end };
                continue;
            }
        } else {
            let length = run(start, |c| !matches!(c, '\t' | '\n' | '\x0c' | ' ' | '<' | '&' | '#' | ';')).min(32);
            if length > 0 {
                let mut end = start + length;
                if chars.get(end) == Some(&';') {
                    end += 1;
                }
                let name: String = chars[start..end].iter().collect();
                if let Some(value) = entity(&name) {
                    out.push_str(value);
                } else {
                    // The longest prefix that is the name of an entity, if there is one.
                    let letters: Vec<char> = name.chars().collect();
                    let mut found = false;
                    for x in (2..letters.len()).rev() {
                        let prefix: String = letters[..x].iter().collect();
                        if let Some(value) = entity(&prefix) {
                            out.push_str(value);
                            out.extend(&letters[x..]);
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        out.push('&');
                        out.push_str(&name);
                    }
                }
                k = end;
                continue;
            }
        }
        out.push('&');
        k += 1;
    }
    out
}

/// `html.escape`.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

/// Encodes and decodes HTML entities.
#[derive(Default)]
pub struct Htmlesc;

impl Unit for Htmlesc {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::unicoded(&data.data, |text| Ok(unescape(text)))?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::unicoded(&data.data, |text| Ok(escape(text)))?);
        Ok(())
    }
}
