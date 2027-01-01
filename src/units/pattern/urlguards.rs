//! `urlguards`: restores the URLs that mail protection services have rewritten.
//!
//! The reference works on text with regular expressions for strings. The expressions here are
//! applied to a byte string that has one byte for each character of the text: an ASCII character
//! is itself, and any other character is a byte that tells whether it is a word character or a
//! digit. Offsets of a match are therefore offsets of characters, as in the reference.

use std::sync::OnceLock;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::pyre::{Flags, Match, Regex};
use crate::unit::{Out, Unit};
use crate::value::str_repr;

use super::url::{parse_qsl_text, unquote_text, urlparse_text};

// The table of named character references belongs to the group `encoding`, which keeps it
// private; with that feature, the file is compiled into this module as well.
#[cfg(feature = "encoding")]
#[allow(dead_code)]
#[path = "../encoding/html_tables.rs"]
mod html_tables;

/// The byte that stands for a word character beyond ASCII.
const WORD: u8 = 0x80;
/// The byte that stands for a decimal digit beyond ASCII, which is a word character, too.
const DIGIT: u8 = 0x81;
/// The byte that stands for any other character beyond ASCII.
const OTHER: u8 = 0x82;

/// The decimal digits beyond ASCII (the category `Nd` of Unicode 15.1), which `\d` matches in
/// a pattern for strings.
const DIGITS: &[(u32, u32)] = &[
    (0x660, 0x669),
    (0x6F0, 0x6F9),
    (0x7C0, 0x7C9),
    (0x966, 0x96F),
    (0x9E6, 0x9EF),
    (0xA66, 0xA6F),
    (0xAE6, 0xAEF),
    (0xB66, 0xB6F),
    (0xBE6, 0xBEF),
    (0xC66, 0xC6F),
    (0xCE6, 0xCEF),
    (0xD66, 0xD6F),
    (0xDE6, 0xDEF),
    (0xE50, 0xE59),
    (0xED0, 0xED9),
    (0xF20, 0xF29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x17E0, 0x17E9),
    (0x1810, 0x1819),
    (0x1946, 0x194F),
    (0x19D0, 0x19D9),
    (0x1A80, 0x1A89),
    (0x1A90, 0x1A99),
    (0x1B50, 0x1B59),
    (0x1BB0, 0x1BB9),
    (0x1C40, 0x1C49),
    (0x1C50, 0x1C59),
    (0xA620, 0xA629),
    (0xA8D0, 0xA8D9),
    (0xA900, 0xA909),
    (0xA9D0, 0xA9D9),
    (0xA9F0, 0xA9F9),
    (0xAA50, 0xAA59),
    (0xABF0, 0xABF9),
    (0xFF10, 0xFF19),
    (0x104A0, 0x104A9),
    (0x10D30, 0x10D39),
    (0x11066, 0x1106F),
    (0x110F0, 0x110F9),
    (0x11136, 0x1113F),
    (0x111D0, 0x111D9),
    (0x112F0, 0x112F9),
    (0x11450, 0x11459),
    (0x114D0, 0x114D9),
    (0x11650, 0x11659),
    (0x116C0, 0x116C9),
    (0x11730, 0x11739),
    (0x118E0, 0x118E9),
    (0x11950, 0x11959),
    (0x11C50, 0x11C59),
    (0x11D50, 0x11D59),
    (0x11DA0, 0x11DA9),
    (0x11F50, 0x11F59),
    (0x16A60, 0x16A69),
    (0x16AC0, 0x16AC9),
    (0x16B50, 0x16B59),
    (0x1D7CE, 0x1D7FF),
    (0x1E140, 0x1E149),
    (0x1E2F0, 0x1E2F9),
    (0x1E4F0, 0x1E4F9),
    (0x1E950, 0x1E959),
    (0x1FBF0, 0x1FBF9),
];

fn is_decimal(c: char) -> bool {
    let c = c as u32;
    DIGITS.binary_search_by(|(first, last)| {
        if c < *first {
            std::cmp::Ordering::Greater
        } else if c > *last {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

/// A port of the decorator `refinery.lib.decorators.unicoded`: the data is decoded as text, the
/// method is applied to every piece of it that could be decoded, and the bytes that could not
/// be decoded stay as they are. The method returns its text encoded as UTF-8.
pub(super) fn unicoded(data: &[u8], mut method: impl FnMut(&str) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    if !data.iter().step_by(2).any(|b| *b != 0) {
        // No byte at an even position is set: the reference reads this as UTF-16LE, which makes
        // little sense for anything but the empty string; see PYTHON_BUGS.md.
        if data.len() % 2 != 0 {
            return Err(Error::Value(format!(
                "'utf-16-le' codec can't decode byte 0x{:02x} in position {}: truncated data",
                data[data.len() - 1],
                data.len() - 1
            )));
        }
        let units = data.chunks(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        let text: String = char::decode_utf16(units)
            .collect::<std::result::Result<String, _>>()
            .map_err(|_| Error::Value("'utf-16-le' codec can't decode bytes: illegal UTF-16 surrogate".into()))?;
        if text.is_empty() {
            return Ok(Vec::new());
        }
        return method(&text);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut pending = String::new();
    for chunk in data.utf8_chunks() {
        pending.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            if !pending.is_empty() {
                out.extend(method(&pending)?);
                pending.clear();
            }
            out.extend_from_slice(chunk.invalid());
        }
    }
    if !pending.is_empty() {
        out.extend(method(&pending)?);
    }
    Ok(out)
}

/// The text as the regular expressions see it. Python decides with `str.isalnum` what a word
/// character is; the test here is the one of the Rust standard library, which differs for a few
/// characters.
fn shadow(text: &[char], ignorecase: bool) -> Vec<u8> {
    text.iter()
        .map(|c| match *c {
            c if c.is_ascii() => c as u8,
            // The characters beyond ASCII that match an ASCII letter when case is ignored.
            '\u{17F}' if ignorecase => b's',
            '\u{212A}' if ignorecase => b'k',
            '\u{130}' | '\u{131}' if ignorecase => b'i',
            c if is_decimal(c) => DIGIT,
            c if c.is_alphanumeric() => WORD,
            _ => OTHER,
        })
        .collect()
}

fn compile(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern.as_bytes(), Flags::IGNORECASE).expect("valid pattern"))
}

fn group<'a>(text: &'a [char], m: &Match, group: usize) -> &'a [char] {
    m.span(group).map_or(&[], |(start, end)| &text[start..end])
}

fn string(text: &[char]) -> String {
    text.iter().collect()
}

/// `re.sub` with a function for the replacement.
fn substitute(
    text: Vec<char>,
    regex: &Regex,
    mut replacement: impl FnMut(&Match, &[char]) -> Result<Vec<char>>,
) -> Result<Vec<char>> {
    let subject = shadow(&text, true);
    let mut out: Vec<char> = Vec::new();
    let mut cursor = 0;
    for m in regex.find_iter(&subject, 0, usize::MAX) {
        out.extend_from_slice(&text[cursor..m.start()]);
        out.extend(replacement(&m, &text)?);
        cursor = m.end();
    }
    if cursor == 0 {
        return Ok(text);
    }
    out.extend_from_slice(&text[cursor..]);
    Ok(out)
}

/// What a named character reference stands for.
enum Entity {
    Known(&'static str),
    Unknown,
    /// The table of names is not part of this build.
    #[allow(dead_code)]
    Unavailable,
}

#[cfg(feature = "encoding")]
fn entity(name: &str) -> Entity {
    let table = html_tables::HTML5;
    match table.binary_search_by(|(key, _)| key.as_bytes().cmp(name.as_bytes())) {
        Ok(k) => Entity::Known(table[k].1),
        Err(_) => Entity::Unknown,
    }
}

#[cfg(not(feature = "encoding"))]
fn entity(name: &str) -> Entity {
    const BASIC: &[(&str, &str)] = &[
        ("amp", "&"),
        ("amp;", "&"),
        ("apos;", "'"),
        ("gt", ">"),
        ("gt;", ">"),
        ("lt", "<"),
        ("lt;", "<"),
        ("nbsp", "\u{A0}"),
        ("nbsp;", "\u{A0}"),
        ("quot", "\""),
        ("quot;", "\""),
    ];
    if let Some((_, value)) = BASIC.iter().find(|(key, _)| *key == name) {
        return Entity::Known(value);
    }
    // Every name in the table is a letter that letters and digits follow, and it may end with
    // a semicolon.
    let bytes = name.strip_suffix(';').unwrap_or(name).as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || !bytes.iter().all(u8::is_ascii_alphanumeric) {
        return Entity::Unknown;
    }
    Entity::Unavailable
}

/// The replacement for a numeric character reference.
fn numeric_reference(digits: &[char], radix: u32) -> Result<String> {
    if radix == 10 && digits.len() > 4300 {
        // The reference converts the digits with `int`, which has a limit.
        return Err(Error::Value(format!(
            "Exceeds the limit (4300 digits) for integer string conversion: value has {} digits; use sys.set_int_max_str_digits() to increase the limit",
            digits.len()
        )));
    }
    // A number that does not fit is beyond the last code point in any case.
    let mut num = 0u32;
    for digit in digits {
        num = num.saturating_mul(radix).saturating_add(digit.to_digit(radix).unwrap_or(0));
    }
    const WINDOWS: [u32; 32] = [
        0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D,
        0x017D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
        0x0153, 0x9D, 0x017E, 0x0178,
    ];
    let replacement = match num {
        0 => 0xFFFD,
        0x0D => 0x0D,
        0x80..=0x9F => WINDOWS[(num - 0x80) as usize],
        0xD800..=0xDFFF => 0xFFFD,
        _ if num > 0x10FFFF => 0xFFFD,
        0x01..=0x08 | 0x0B | 0x0E..=0x1F | 0x7F | 0xFDD0..=0xFDEF => return Ok(String::new()),
        _ if num & 0xFFFE == 0xFFFE => return Ok(String::new()),
        _ => num,
    };
    Ok(char::from_u32(replacement).map(String::from).unwrap_or_default())
}

/// `html.unescape`.
fn unescape(text: &str) -> Result<String> {
    if !text.contains('&') {
        return Ok(text.to_string());
    }
    let chars: Vec<char> = text.chars().collect();
    let run = |from: usize, test: fn(char) -> bool| chars[from.min(chars.len())..].iter().take_while(|c| test(**c)).count();
    let mut out = String::with_capacity(text.len());
    let mut k = 0;
    while k < chars.len() {
        if chars[k] != '&' {
            out.push(chars[k]);
            k += 1;
            continue;
        }
        let start = k + 1;
        if chars.get(start) == Some(&'#') {
            // A numeric reference, decimal or hexadecimal.
            let mut matched = None;
            let decimal = run(start + 1, |c| c.is_ascii_digit());
            if decimal > 0 {
                let end = start + 1 + decimal;
                matched = Some((end, numeric_reference(&chars[start + 1..end], 10)?));
            } else if matches!(chars.get(start + 1), Some('x' | 'X')) {
                let hex = run(start + 2, |c| c.is_ascii_hexdigit());
                if hex > 0 {
                    let end = start + 2 + hex;
                    matched = Some((end, numeric_reference(&chars[start + 2..end], 16)?));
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
                let name = &chars[start..end];
                // The name, or else the longest prefix of it that is the name of an entity.
                let mut resolved = None;
                for x in (2..=name.len()).rev() {
                    match entity(&string(&name[..x])) {
                        Entity::Known(value) => {
                            resolved = Some((value, x));
                            break;
                        }
                        Entity::Unknown => {}
                        Entity::Unavailable => {
                            return Err(Error::NotImplemented(format!(
                                "the character reference &{} without the feature encoding",
                                string(name)
                            )))
                        }
                    }
                }
                if resolved.is_none() && name.len() == 1 {
                    if let Entity::Known(value) = entity(&string(name)) {
                        resolved = Some((value, 1));
                    }
                }
                match resolved {
                    Some((value, x)) => {
                        out.push_str(value);
                        out.extend(&name[x..]);
                    }
                    None => {
                        out.push('&');
                        out.extend(name);
                    }
                }
                k = end;
                continue;
            }
        }
        out.push('&');
        k += 1;
    }
    Ok(out)
}

/// `binascii.a2b_base64` without strict mode: characters that are not in the alphabet are
/// skipped.
pub(super) fn a2b_base64(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut pads = 0u8;
    let mut characters = 0usize;
    for &c in data {
        if c == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    return Ok(out);
                }
            }
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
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
        _ => Err(Error::Value("Incorrect padding".into())),
    }
}

/// The part of the query of a Proofpoint URL that holds the encoded URL: what the group in
/// `^u=(.+?)&(?:amp;)?K=` matches, where `K` depends on the version.
fn proofpoint_argument(query: &[char], version: u8) -> Option<&[char]> {
    if !query.starts_with(&['u', '=']) {
        return None;
    }
    let keys: &[char] = if version == 1 { &['k'] } else { &['d', 'c'] };
    for end in 3..query.len() {
        if query[end] != '&' {
            continue;
        }
        let rest = &query[end + 1..];
        let candidates = [rest.strip_prefix(&['a', 'm', 'p', ';'][..]), Some(rest)];
        for candidate in candidates.into_iter().flatten() {
            if candidate.len() >= 2 && keys.contains(&candidate[0]) && candidate[1] == '=' {
                return Some(&query[2..end]);
            }
        }
    }
    None
}

/// How Python displays a match.
fn match_repr(m: &Match, text: &[char]) -> String {
    format!("<re.Match object; span=({}, {}), match={}>", m.start(), m.end(), str_repr(&string(group(text, m, 0))))
}

fn proofpoint_v2(text: Vec<char>, args: &Args) -> Result<Vec<char>> {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = compile(
        &PATTERN,
        r"https?://urldefense(?:\.proofpoint)?\.com/v([12])/url\?([:;/_=!?#&.,\w\x80\x81\%\-\+|]+)",
    );
    substitute(text, pattern, |m, text| {
        let version = if group(text, m, 1) == ['1'] { 1 } else { 2 };
        args.log_info(format!("proofpoint match: {}", version));
        let Some(encoded) = proofpoint_argument(group(text, m, 2), version) else {
            args.log_warn(format!("not able to translate unexpected proofpoint format: {}", match_repr(m, text)));
            return Ok(group(text, m, 0).to_vec());
        };
        let encoded: String = if version == 2 {
            encoded
                .iter()
                .map(|c| match c {
                    '-' => '%',
                    '_' => '/',
                    other => *other,
                })
                .collect()
        } else {
            string(encoded)
        };
        Ok(unescape(&unquote_text(&encoded))?.chars().collect())
    })
}

/// The length of a run in a Proofpoint URL of version 3.
fn run_length(letter: char) -> Option<usize> {
    Some(match letter {
        'A'..='Z' => letter as usize - 'A' as usize + 2,
        'a'..='z' => letter as usize - 'a' as usize + 28,
        '0'..='9' => letter as usize - '0' as usize + 54,
        '-' => 64,
        '_' => 65,
        _ => return None,
    })
}

fn proofpoint_v3(text: Vec<char>, args: &Args) -> Result<Vec<char>> {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern =
        compile(&PATTERN, r"https?://urldefense(?:\.proofpoint)?\.com/v3/__(.+?)__;(.*?)![-\w\x80\x81!?$]+");
    substitute(text, pattern, |m, text| {
        let data: Vec<char> = unquote_text(&string(group(text, m, 1))).chars().collect();
        let encoded = group(text, m, 2);
        if !encoded.iter().all(char::is_ascii) {
            return Err(Error::Value("string argument should contain only ASCII characters".into()));
        }
        let mut cmap: Vec<u8> = encoded
            .iter()
            .map(|c| match c {
                '-' => b'+',
                '_' => b'/',
                other => *other as u8,
            })
            .collect();
        cmap.resize(cmap.len() + (4 - cmap.len() % 4) % 4, b'=');
        let cmap = String::from_utf8(a2b_base64(&cmap)?).map_err(|e| {
            Error::Value(format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid data",
                e.as_bytes()[e.utf8_error().valid_up_to()],
                e.utf8_error().valid_up_to()
            ))
        })?;
        let cmap: Vec<char> = cmap.chars().collect();
        let out_of_range = || Error::Index("string index out of range".into());
        let mut cursor = 0;
        let mut result: Vec<char> = Vec::new();
        for k in 0..cmap.len() {
            let Some(mut ast) = data[cursor..].iter().position(|c| *c == '*').map(|n| n + cursor) else {
                break;
            };
            result.extend_from_slice(&data[cursor..ast]);
            // An asterisk at the very end fails in the reference; see PYTHON_BUGS.md.
            if *data.get(ast + 1).ok_or_else(out_of_range)? == '*' {
                let letter = *data.get(ast + 2).ok_or_else(out_of_range)?;
                let end = run_length(letter).ok_or_else(|| Error::Key(str_repr(&letter.to_string())))?;
                // The reference takes the length of the run for the index of its end, and it
                // advances by one character only; see PYTHON_BUGS.md.
                if k < end {
                    result.extend_from_slice(&cmap[k..end.min(cmap.len())]);
                }
                ast += 2;
            } else {
                result.push(cmap[k]);
            }
            cursor = ast + 1;
        }
        if args.logs(crate::log::Level::Debug) {
            args.log_debug(string(&result));
            args.log_debug(string(&data[cursor..]));
        }
        result.extend_from_slice(&data[cursor..]);
        Ok(result)
    })
}

/// The value of the parameter `url` in the query of the given URL, or else the URL itself.
fn url_parameter(matched: &[char]) -> Result<Vec<char>> {
    let parsed = urlparse_text(&string(matched))?;
    for (name, value) in parse_qsl_text(&parsed.query) {
        if name == "url" {
            return Ok(unquote_text(&value).chars().collect());
        }
    }
    Ok(matched.to_vec())
}

fn outlook(text: Vec<char>, args: &Args) -> Result<Vec<char>> {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = compile(
        &PATTERN,
        r"https?://[\w\x80\x81]+.safelinks\.protection\.outlook\.com/([:;/_=!?#&.,\w\x80\x81\%\-\+|]+)",
    );
    substitute(text, pattern, |m, text| {
        let matched = group(text, m, 0);
        if args.logs(crate::log::Level::Info) {
            args.log_info(format!("outlook match: {}", string(matched)));
        }
        url_parameter(matched)
    })
}

fn outlook_image_proxy(text: Vec<char>, _args: &Args) -> Result<Vec<char>> {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern =
        compile(&PATTERN, r"https?://outlook.office.com/actions/ei\?u=([:;/_=!?#&.,\w\x80\x81\%\-\+|]+)");
    substitute(text, pattern, |m, text| Ok(unquote_text(&string(group(text, m, 1))).chars().collect()))
}

fn trendmicro(text: Vec<char>, args: &Args) -> Result<Vec<char>> {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = compile(
        &PATTERN,
        r"https?://(?:[\w\x80\x81-]+\.)?trendmicro.com(?::[\d\x81]+)?/wis/clicktime/v[12]/(?:query|clickthrough)[:;/_=!?#&.,\w\x80\x81\%\-\+|]+",
    );
    substitute(text, pattern, |m, text| {
        let matched = group(text, m, 0);
        if args.logs(crate::log::Level::Info) {
            args.log_info(format!("trendmicro match: {}", string(matched)));
        }
        url_parameter(matched)
    })
}

fn convert(text: &str, args: &Args) -> Result<String> {
    let mut data: Vec<char> = text.chars().collect();
    let mut size = data.len();
    let mut newsize = 0;
    // The handlers are applied until the length of the text is the same twice in a row.
    type Handler = fn(Vec<char>, &Args) -> Result<Vec<char>>;
    let handlers: [Handler; 5] = [proofpoint_v2, proofpoint_v3, outlook, outlook_image_proxy, trendmicro];
    while newsize != size {
        for handler in handlers {
            data = handler(data, args)?;
        }
        size = newsize;
        newsize = data.len();
    }
    Ok(string(&data))
}

/// Restores the original URLs from their 'protected' versions as generated by Outlook
/// protection and ProofPoint.
#[derive(Default)]
pub struct UrlGuards;

impl Unit for UrlGuards {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        out.emit(unicoded(&data.data, |text| Ok(convert(text, args)?.into_bytes()))?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references() {
        assert_eq!(unescape("a&amp;b&#65;&#x41;&lt&#0;&#x80;&").unwrap(), "a&bAA<\u{FFFD}\u{20AC}&");
        assert_eq!(unescape("?a=1&=2&1x").unwrap(), "?a=1&=2&1x");
        let query: Vec<char> = "u=http-3A__a.b&amp;d=x".chars().collect();
        assert_eq!(proofpoint_argument(&query, 2).map(string), Some("http-3A__a.b".to_string()));
        assert_eq!(proofpoint_argument(&query, 1), None);
    }
}
