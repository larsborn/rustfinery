//! `carve_xml`: XML documents inside other data.
//!
//! The reference finds candidates with a scanner of its own and accepts those that
//! `defusedxml.minidom.parseString` can parse. Every `<` of a candidate was read as the start
//! of a tag by the scanner, so a candidate never holds a comment, a CDATA section or a document
//! type declaration; [`well_formed`] decides for what remains (an XML declaration, processing
//! instructions, tags, text and references) what expat decides, with namespaces.

use std::collections::HashMap;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::structures::find;
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Character classes of Python.
#[allow(dead_code)]
#[path = "../../scripts/base/unitables.rs"]
mod unitables;

const MAX_TAG_SIZE: usize = 0x8000;

fn within<T: Copy + Into<u32>>(table: &[(T, T)], c: char) -> bool {
    let code = c as u32;
    table.binary_search_by(|&(low, high)| {
        if code < low.into() {
            std::cmp::Ordering::Greater
        } else if code > high.into() {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

/// `\w` of Python's regular expressions for text.
fn is_word(c: char) -> bool {
    c == '_' || within(unitables::ALNUM, c)
}

/// `re.sub('\\s+', '', s).isprintable()`
fn printable(text: &str) -> bool {
    text.chars().all(|c| within(unitables::SPACE, c) || within(unitables::PRINTABLE, c))
}

/// What cp1252 has in place of the C1 controls; zero where it has nothing.
const CP1252: [u16; 32] = [
    0x20AC, 0, 0x201A, 0x192, 0x201E, 0x2026, 0x2020, 0x2021, 0x2C6, 0x2030, 0x160, 0x2039, 0x152, 0, 0x17D, 0, 0, 0x2018,
    0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x2DC, 0x2122, 0x161, 0x203A, 0x153, 0, 0x17E, 0x178,
];

fn decode_cp1252(data: &[u8]) -> Option<String> {
    data.iter()
        .map(|&b| match b {
            0x80..=0x9F => char::from_u32(CP1252[(b - 0x80) as usize] as u32).filter(|c| *c != '\0'),
            b => Some(b as char),
        })
        .collect()
}

/// Decodes a candidate region and reports how many bytes of it were consumed:
/// `XMLCarver._try_decode`.
fn try_decode(data: &[u8]) -> Option<(String, usize)> {
    if let Ok(text) = std::str::from_utf8(data) {
        if printable(text) {
            return Some((text.to_string(), data.len()));
        }
    }
    if let Some(text) = decode_cp1252(data).filter(|text| printable(text)) {
        return Some((text, data.len()));
    }
    let text: String = data.iter().map(|b| *b as char).collect();
    if printable(&text) {
        return Some((text, data.len()));
    }
    // For a UTF-16 encoded document, the region can end one byte short of a full character.
    let mut units: Vec<u16> = data.chunks(2).map(|c| u16::from_le_bytes([c[0], c.get(1).copied().unwrap_or(0)])).collect();
    let size = units.len() * 2;
    let text: String = char::decode_utf16(units.drain(..)).collect::<std::result::Result<_, _>>().ok()?;
    printable(&text).then_some((text, size))
}

/// `XMLTag`: the name of a tag and whether it opens, closes or is an instruction.
struct XmlTag {
    name: String,
    /// `/`, `?` or nothing.
    modifier: Option<char>,
}

impl XmlTag {
    fn parse(tag: &str) -> Option<XmlTag> {
        let mut chars = tag.chars().peekable();
        if chars.next() != Some('<') {
            return None;
        }
        let modifier = chars.next_if(|c| matches!(c, '/' | '?'));
        let first = chars.next().filter(|c| is_word(*c) && !within(unitables::DECIMAL, *c))?;
        let mut name = String::from(first);
        while let Some(c) = chars.next_if(|c| matches!(c, '-' | ':' | '.') || is_word(*c)) {
            name.push(c);
        }
        Some(XmlTag { name, modifier })
    }

    fn delta(&self) -> i64 {
        match self.modifier {
            Some('/') => -1,
            Some(_) => 0,
            None => 1,
        }
    }
}

struct XmlCarver<'a> {
    data: &'a [u8],
    /// `None` is the position that a failed search leaves behind in the reference.
    cursor: Option<usize>,
}

impl XmlCarver<'_> {
    fn seek_tag(&self, start: usize) -> Option<usize> {
        let mut quote = None;
        let mut escaped = false;
        for end in start + 1..self.data.len().min(start + MAX_TAG_SIZE) {
            let byte = self.data[end];
            match quote {
                None => match byte {
                    b'>' => return Some(end + 1),
                    b'<' => return None,
                    b'\'' | b'"' => quote = Some(byte),
                    _ => {}
                },
                Some(_) if escaped => escaped = false,
                Some(_) if byte == b'\\' => escaped = true,
                Some(q) if byte == q => quote = None,
                Some(_) => {}
            }
        }
        None
    }

    fn read_tag(&mut self) -> Option<XmlTag> {
        let cursor = self.cursor?;
        let end = self.seek_tag(cursor)?;
        let (decoded, _) = try_decode(&self.data[cursor..end])?;
        let tag = XmlTag::parse(&decoded)?;
        self.cursor = Some(end);
        Some(tag)
    }

    fn find_xml_end(&mut self, tag: &XmlTag) -> bool {
        let mut stack = 1i64;
        while stack != 0 {
            self.cursor = self.cursor.and_then(|cursor| find(self.data, b"<", cursor));
            if self.cursor.is_none() {
                return false;
            }
            let Some(t) = self.read_tag() else { return false };
            if t.name == tag.name {
                stack += t.delta();
            }
        }
        true
    }

    /// The next document: where it starts, where it ends, and its text.
    fn next(&mut self) -> Option<(usize, usize, String)> {
        loop {
            let start = find(self.data, b"<", self.cursor?)?;
            self.cursor = Some(start);
            let mut tag = self.read_tag();
            if tag.as_ref().is_some_and(|tag| tag.modifier == Some('?') && tag.name.to_lowercase() == "xml") {
                self.cursor = Some(find(self.data, b"<", self.cursor?)?);
                tag = self.read_tag();
            }
            let Some(tag) = tag else {
                self.cursor = self.cursor.map(|cursor| cursor + 1);
                continue;
            };
            if self.find_xml_end(&tag) {
                if let Some(end) = self.cursor {
                    if let Some((decoded, size)) = try_decode(&self.data[start..end]) {
                        if well_formed(&decoded) {
                            return Some((start, start + size, decoded));
                        }
                    }
                }
            }
            self.cursor = Some(start + 1);
        }
    }
}

// The characters that can start a name and those that can only continue one, beyond ASCII, as
// expat has them: the classes of the fourth edition of XML 1.0. No character outside of the
// basic multilingual plane is part of a name.

const NAME_START: [(u16, u16); 202] = [
    (0xC0, 0xD6), (0xD8, 0xF6), (0xF8, 0x131), (0x134, 0x13E), (0x141, 0x148), (0x14A, 0x17E), (0x180, 0x1C3),
    (0x1CD, 0x1F0), (0x1F4, 0x1F5), (0x1FA, 0x217), (0x250, 0x2A8), (0x2BB, 0x2C1), (0x386, 0x386), (0x388, 0x38A),
    (0x38C, 0x38C), (0x38E, 0x3A1), (0x3A3, 0x3CE), (0x3D0, 0x3D6), (0x3DA, 0x3DA), (0x3DC, 0x3DC), (0x3DE, 0x3DE),
    (0x3E0, 0x3E0), (0x3E2, 0x3F3), (0x401, 0x40C), (0x40E, 0x44F), (0x451, 0x45C), (0x45E, 0x481), (0x490, 0x4C4),
    (0x4C7, 0x4C8), (0x4CB, 0x4CC), (0x4D0, 0x4EB), (0x4EE, 0x4F5), (0x4F8, 0x4F9), (0x531, 0x556), (0x559, 0x559),
    (0x561, 0x586), (0x5D0, 0x5EA), (0x5F0, 0x5F2), (0x621, 0x63A), (0x641, 0x64A), (0x671, 0x6B7), (0x6BA, 0x6BE),
    (0x6C0, 0x6CE), (0x6D0, 0x6D3), (0x6D5, 0x6D5), (0x6E5, 0x6E6), (0x905, 0x939), (0x93D, 0x93D), (0x958, 0x961),
    (0x985, 0x98C), (0x98F, 0x990), (0x993, 0x9A8), (0x9AA, 0x9B0), (0x9B2, 0x9B2), (0x9B6, 0x9B9), (0x9DC, 0x9DD),
    (0x9DF, 0x9E1), (0x9F0, 0x9F1), (0xA05, 0xA0A), (0xA0F, 0xA10), (0xA13, 0xA28), (0xA2A, 0xA30), (0xA32, 0xA33),
    (0xA35, 0xA36), (0xA38, 0xA39), (0xA59, 0xA5C), (0xA5E, 0xA5E), (0xA72, 0xA74), (0xA85, 0xA8B), (0xA8D, 0xA8D),
    (0xA8F, 0xA91), (0xA93, 0xAA8), (0xAAA, 0xAB0), (0xAB2, 0xAB3), (0xAB5, 0xAB9), (0xABD, 0xABD), (0xAE0, 0xAE0),
    (0xB05, 0xB0C), (0xB0F, 0xB10), (0xB13, 0xB28), (0xB2A, 0xB30), (0xB32, 0xB33), (0xB36, 0xB39), (0xB3D, 0xB3D),
    (0xB5C, 0xB5D), (0xB5F, 0xB61), (0xB85, 0xB8A), (0xB8E, 0xB90), (0xB92, 0xB95), (0xB99, 0xB9A), (0xB9C, 0xB9C),
    (0xB9E, 0xB9F), (0xBA3, 0xBA4), (0xBA8, 0xBAA), (0xBAE, 0xBB5), (0xBB7, 0xBB9), (0xC05, 0xC0C), (0xC0E, 0xC10),
    (0xC12, 0xC28), (0xC2A, 0xC33), (0xC35, 0xC39), (0xC60, 0xC61), (0xC85, 0xC8C), (0xC8E, 0xC90), (0xC92, 0xCA8),
    (0xCAA, 0xCB3), (0xCB5, 0xCB9), (0xCDE, 0xCDE), (0xCE0, 0xCE1), (0xD05, 0xD0C), (0xD0E, 0xD10), (0xD12, 0xD28),
    (0xD2A, 0xD39), (0xD60, 0xD61), (0xE01, 0xE2E), (0xE30, 0xE30), (0xE32, 0xE33), (0xE40, 0xE45), (0xE81, 0xE82),
    (0xE84, 0xE84), (0xE87, 0xE88), (0xE8A, 0xE8A), (0xE8D, 0xE8D), (0xE94, 0xE97), (0xE99, 0xE9F), (0xEA1, 0xEA3),
    (0xEA5, 0xEA5), (0xEA7, 0xEA7), (0xEAA, 0xEAB), (0xEAD, 0xEAE), (0xEB0, 0xEB0), (0xEB2, 0xEB3), (0xEBD, 0xEBD),
    (0xEC0, 0xEC4), (0xF40, 0xF47), (0xF49, 0xF69), (0x10A0, 0x10C5), (0x10D0, 0x10F6), (0x1100, 0x1100),
    (0x1102, 0x1103), (0x1105, 0x1107), (0x1109, 0x1109), (0x110B, 0x110C), (0x110E, 0x1112), (0x113C, 0x113C),
    (0x113E, 0x113E), (0x1140, 0x1140), (0x114C, 0x114C), (0x114E, 0x114E), (0x1150, 0x1150), (0x1154, 0x1155),
    (0x1159, 0x1159), (0x115F, 0x1161), (0x1163, 0x1163), (0x1165, 0x1165), (0x1167, 0x1167), (0x1169, 0x1169),
    (0x116D, 0x116E), (0x1172, 0x1173), (0x1175, 0x1175), (0x119E, 0x119E), (0x11A8, 0x11A8), (0x11AB, 0x11AB),
    (0x11AE, 0x11AF), (0x11B7, 0x11B8), (0x11BA, 0x11BA), (0x11BC, 0x11C2), (0x11EB, 0x11EB), (0x11F0, 0x11F0),
    (0x11F9, 0x11F9), (0x1E00, 0x1E9B), (0x1EA0, 0x1EF9), (0x1F00, 0x1F15), (0x1F18, 0x1F1D), (0x1F20, 0x1F45),
    (0x1F48, 0x1F4D), (0x1F50, 0x1F57), (0x1F59, 0x1F59), (0x1F5B, 0x1F5B), (0x1F5D, 0x1F5D), (0x1F5F, 0x1F7D),
    (0x1F80, 0x1FB4), (0x1FB6, 0x1FBC), (0x1FBE, 0x1FBE), (0x1FC2, 0x1FC4), (0x1FC6, 0x1FCC), (0x1FD0, 0x1FD3),
    (0x1FD6, 0x1FDB), (0x1FE0, 0x1FEC), (0x1FF2, 0x1FF4), (0x1FF6, 0x1FFC), (0x2126, 0x2126), (0x212A, 0x212B),
    (0x212E, 0x212E), (0x2180, 0x2182), (0x3007, 0x3007), (0x3021, 0x3029), (0x3041, 0x3094), (0x30A1, 0x30FA),
    (0x3105, 0x312C), (0x4E00, 0x9FA5), (0xAC00, 0xD7A3),
];

const NAME_ONLY: [(u16, u16); 108] = [
    (0xB7, 0xB7), (0x2D0, 0x2D1), (0x300, 0x345), (0x360, 0x361), (0x387, 0x387), (0x483, 0x486), (0x591, 0x5A1),
    (0x5A3, 0x5B9), (0x5BB, 0x5BD), (0x5BF, 0x5BF), (0x5C1, 0x5C2), (0x5C4, 0x5C4), (0x640, 0x640), (0x64B, 0x652),
    (0x660, 0x669), (0x670, 0x670), (0x6D6, 0x6E4), (0x6E7, 0x6E8), (0x6EA, 0x6ED), (0x6F0, 0x6F9), (0x901, 0x903),
    (0x93C, 0x93C), (0x93E, 0x94D), (0x951, 0x954), (0x962, 0x963), (0x966, 0x96F), (0x981, 0x983), (0x9BC, 0x9BC),
    (0x9BE, 0x9C4), (0x9C7, 0x9C8), (0x9CB, 0x9CD), (0x9D7, 0x9D7), (0x9E2, 0x9E3), (0x9E6, 0x9EF), (0xA02, 0xA02),
    (0xA3C, 0xA3C), (0xA3E, 0xA42), (0xA47, 0xA48), (0xA4B, 0xA4D), (0xA66, 0xA71), (0xA81, 0xA83), (0xABC, 0xABC),
    (0xABE, 0xAC5), (0xAC7, 0xAC9), (0xACB, 0xACD), (0xAE6, 0xAEF), (0xB01, 0xB03), (0xB3C, 0xB3C), (0xB3E, 0xB43),
    (0xB47, 0xB48), (0xB4B, 0xB4D), (0xB56, 0xB57), (0xB66, 0xB6F), (0xB82, 0xB83), (0xBBE, 0xBC2), (0xBC6, 0xBC8),
    (0xBCA, 0xBCD), (0xBD7, 0xBD7), (0xBE7, 0xBEF), (0xC01, 0xC03), (0xC3E, 0xC44), (0xC46, 0xC48), (0xC4A, 0xC4D),
    (0xC55, 0xC56), (0xC66, 0xC6F), (0xC82, 0xC83), (0xCBE, 0xCC4), (0xCC6, 0xCC8), (0xCCA, 0xCCD), (0xCD5, 0xCD6),
    (0xCE6, 0xCEF), (0xD02, 0xD03), (0xD3E, 0xD43), (0xD46, 0xD48), (0xD4A, 0xD4D), (0xD57, 0xD57), (0xD66, 0xD6F),
    (0xE31, 0xE31), (0xE34, 0xE3A), (0xE46, 0xE4E), (0xE50, 0xE59), (0xEB1, 0xEB1), (0xEB4, 0xEB9), (0xEBB, 0xEBC),
    (0xEC6, 0xEC6), (0xEC8, 0xECD), (0xED0, 0xED9), (0xF18, 0xF19), (0xF20, 0xF29), (0xF35, 0xF35), (0xF37, 0xF37),
    (0xF39, 0xF39), (0xF3E, 0xF3F), (0xF71, 0xF84), (0xF86, 0xF8B), (0xF90, 0xF95), (0xF97, 0xF97), (0xF99, 0xFAD),
    (0xFB1, 0xFB7), (0xFB9, 0xFB9), (0x20D0, 0x20DC), (0x20E1, 0x20E1), (0x3005, 0x3005), (0x302A, 0x302F),
    (0x3031, 0x3035), (0x3099, 0x309A), (0x309D, 0x309E), (0x30FC, 0x30FE),
];

const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || (c as u32 >= 0x80 && (c as u32) < 0x10000 && within(&NAME_START, c))
}

fn is_name_char(c: char) -> bool {
    is_name_start(c) || c.is_ascii_digit() || matches!(c, '-' | '.') || ((c as u32) < 0x10000 && within(&NAME_ONLY, c))
}

fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

/// A reader of a candidate document. Every method returns `None` where expat reports an error.
struct Document<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Document<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn eat(&mut self, token: &str) -> bool {
        let found = self.rest().starts_with(token);
        if found {
            self.pos += token.len();
        }
        found
    }

    fn skip_space(&mut self) -> bool {
        let rest = self.rest();
        let skipped = rest.len() - rest.trim_start_matches(is_xml_space).len();
        self.pos += skipped;
        skipped > 0
    }

    /// A name without a colon.
    fn ncname(&mut self) -> Option<&'a str> {
        let start = self.pos;
        let first = self.peek().filter(|c| is_name_start(*c))?;
        self.pos += first.len_utf8();
        while let Some(c) = self.peek().filter(|c| is_name_char(*c)) {
            self.pos += c.len_utf8();
        }
        Some(&self.text[start..self.pos])
    }

    /// A name with at most one colon, which separates two names.
    fn qname(&mut self) -> Option<&'a str> {
        let start = self.pos;
        self.ncname()?;
        if self.eat(":") {
            self.ncname()?;
            if self.peek() == Some(':') {
                return None;
            }
        }
        Some(&self.text[start..self.pos])
    }

    /// A reference behind the ampersand; returns the character that it stands for.
    fn reference(&mut self) -> Option<char> {
        if self.eat("#") {
            let radix = if self.eat("x") { 16 } else { 10 };
            let rest = self.rest();
            let digits = &rest[..rest.len() - rest.trim_start_matches(|c: char| c.is_digit(radix)).len()];
            self.pos += digits.len();
            if digits.is_empty() || !self.eat(";") {
                return None;
            }
            let mut code = 0u32;
            for digit in digits.chars() {
                code = code * radix + digit.to_digit(radix)?;
                if code >= 0x110000 {
                    return None;
                }
            }
            return char::from_u32(code).filter(|c| is_xml_char(*c));
        }
        let name = self.ncname()?;
        if !self.eat(";") {
            return None;
        }
        // No entity can be declared, so only the predefined ones exist.
        Some(match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => return None,
        })
    }

    fn attribute_value(&mut self) -> Option<String> {
        let quote = self.peek().filter(|c| matches!(c, '"' | '\''))?;
        self.pos += 1;
        let mut value = String::new();
        loop {
            let c = self.peek()?;
            self.pos += c.len_utf8();
            match c {
                c if c == quote => return Some(value),
                '<' => return None,
                '&' => value.push(self.reference()?),
                '\t' | '\n' | '\r' => value.push(' '),
                c if !is_xml_char(c) => return None,
                c => value.push(c),
            }
        }
    }

    /// One pseudo attribute of the XML declaration, or `Some(None)` at its end:
    /// `parsePseudoAttribute` of expat.
    fn pseudo_attribute(&mut self, end: usize) -> Option<Option<(&'a str, &'a str)>> {
        if self.pos == end {
            return Some(None);
        }
        if !self.skip_space() {
            return None;
        }
        if self.pos == end {
            return Some(None);
        }
        let start = self.pos;
        let name_end = loop {
            if self.pos >= end {
                return None;
            }
            let c = self.peek().filter(char::is_ascii)?;
            if c == '=' {
                break self.pos;
            }
            if is_xml_space(c) {
                let name_end = self.pos;
                self.skip_space();
                if self.peek() != Some('=') {
                    return None;
                }
                break name_end;
            }
            self.pos += 1;
        };
        if name_end == start {
            return None;
        }
        self.pos += 1;
        self.skip_space();
        let quote = self.peek().filter(|c| matches!(c, '"' | '\''))?;
        self.pos += 1;
        let value_start = self.pos;
        loop {
            if self.pos >= end {
                return None;
            }
            let c = self.peek()?;
            if c == quote {
                break;
            }
            if !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
                return None;
            }
            self.pos += 1;
        }
        let value = &self.text[value_start..self.pos];
        self.pos += 1;
        Some(Some((&self.text[start..name_end], value)))
    }

    /// The XML declaration behind `<?xml`: `doParseXmlDecl` of expat. The encoding that it
    /// names does not matter, because the parser is given text.
    fn declaration(&mut self) -> Option<()> {
        let end = self.pos + self.rest().find("?>")?;
        let body_end = end;
        let (name, _) = self.pseudo_attribute(body_end)??;
        if name != "version" {
            return None;
        }
        let mut next = self.pseudo_attribute(body_end)?;
        if let Some(("encoding", value)) = next {
            if !value.starts_with(|c: char| c.is_ascii_alphabetic()) {
                return None;
            }
            next = self.pseudo_attribute(body_end)?;
        }
        if let Some((name, value)) = next {
            if name != "standalone" || !matches!(value, "yes" | "no") {
                return None;
            }
            self.skip_space();
            if self.pos != body_end {
                return None;
            }
        }
        self.pos = end + 2;
        Some(())
    }

    /// A processing instruction behind `<?`.
    fn instruction(&mut self) -> Option<()> {
        let target = self.ncname()?;
        if target.eq_ignore_ascii_case("xml") {
            // the declaration is only allowed at the start, and the other spellings never
            return None;
        }
        if !self.rest().starts_with("?>") && !self.peek().is_some_and(is_xml_space) {
            return None;
        }
        let length = self.rest().find("?>")?;
        if !self.rest()[..length].chars().all(is_xml_char) {
            return None;
        }
        self.pos += length + 2;
        Some(())
    }

    /// Whitespace and processing instructions outside of the root element.
    fn misc(&mut self) -> Option<()> {
        loop {
            self.skip_space();
            if !self.eat("<?") {
                return Some(());
            }
            self.instruction()?;
        }
    }

    fn document(&mut self) -> Option<()> {
        if self.rest().starts_with("<?xml") && !self.rest()[5..].starts_with(|c: char| is_name_char(c) || c == ':') {
            self.pos += 5;
            self.declaration()?;
        }
        self.misc()?;
        if !self.rest().starts_with('<') {
            return None;
        }
        self.element()?;
        self.misc()?;
        (self.pos == self.text.len()).then_some(())
    }

    /// The root element with everything in it.
    fn element(&mut self) -> Option<()> {
        // The open elements, each with the prefixes that it declares and what they were
        // bound to before.
        let mut open: Vec<(&'a str, Vec<(&'a str, Option<String>)>)> = Vec::new();
        let mut bound: HashMap<&'a str, String> = HashMap::new();
        bound.insert("xml", XML_NAMESPACE.to_string());
        loop {
            let c = self.peek()?;
            if c != '<' {
                self.pos += c.len_utf8();
                match c {
                    '&' => {
                        self.reference()?;
                    }
                    ']' if self.rest().starts_with("]>") => return None,
                    c if !is_xml_char(c) => return None,
                    _ => {}
                }
                continue;
            }
            if self.eat("<?") {
                self.instruction()?;
            } else if self.eat("</") {
                let name = self.qname()?;
                self.skip_space();
                if !self.eat(">") {
                    return None;
                }
                let (tag, declared) = open.pop()?;
                if tag != name {
                    return None;
                }
                for (prefix, before) in declared.into_iter().rev() {
                    match before {
                        Some(uri) => bound.insert(prefix, uri),
                        None => bound.remove(prefix),
                    };
                }
                if open.is_empty() {
                    return Some(());
                }
            } else {
                self.pos += 1;
                let name = self.qname()?;
                let mut attributes: Vec<(&'a str, String)> = Vec::new();
                let closed = loop {
                    let spaced = self.skip_space();
                    if self.eat(">") {
                        break false;
                    }
                    if self.eat("/>") {
                        break true;
                    }
                    if !spaced {
                        return None;
                    }
                    let key = self.qname()?;
                    self.skip_space();
                    if !self.eat("=") {
                        return None;
                    }
                    self.skip_space();
                    let value = self.attribute_value()?;
                    if attributes.iter().any(|(k, _)| *k == key) {
                        return None;
                    }
                    attributes.push((key, value));
                };
                let mut declared = Vec::new();
                for (key, value) in &attributes {
                    let reserved = value == XML_NAMESPACE || value == XMLNS_NAMESPACE;
                    // The reference separates a namespace from a name with a space, which the
                    // parser therefore refuses in the name of a namespace.
                    if (*key == "xmlns" || key.starts_with("xmlns:")) && value.contains(' ') {
                        return None;
                    }
                    if *key == "xmlns" {
                        if reserved {
                            return None;
                        }
                    } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                        match prefix {
                            "xmlns" => return None,
                            "xml" if value != XML_NAMESPACE => return None,
                            "xml" => {}
                            _ if value.is_empty() || reserved => return None,
                            _ => declared.push((prefix, bound.insert(prefix, value.clone()))),
                        }
                    }
                }
                let prefix_of = |name: &'a str| name.split_once(':').map(|(prefix, _)| prefix);
                if let Some(prefix) = prefix_of(name) {
                    if !bound.contains_key(prefix) {
                        return None;
                    }
                }
                let mut expanded: Vec<(&str, &str)> = Vec::new();
                for (key, _) in &attributes {
                    if *key == "xmlns" || key.starts_with("xmlns:") {
                        continue;
                    }
                    if let Some((prefix, local)) = key.split_once(':') {
                        let uri = bound.get(prefix)?.as_str();
                        if expanded.contains(&(uri, local)) {
                            return None;
                        }
                        expanded.push((uri, local));
                    }
                }
                if closed {
                    for (prefix, before) in declared.into_iter().rev() {
                        match before {
                            Some(uri) => bound.insert(prefix, uri),
                            None => bound.remove(prefix),
                        };
                    }
                    if open.is_empty() {
                        return Some(());
                    }
                } else {
                    open.push((name, declared));
                }
            }
        }
    }
}

/// Whether the reference can parse the text as an XML document.
fn well_formed(text: &str) -> bool {
    Document { text, pos: 0 }.document().is_some()
}

/// Extracts anything from the input data that looks like XML.
#[derive(Default)]
pub struct CarveXml;

impl Unit for CarveXml {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut carver = XmlCarver { data: &data.data, cursor: Some(0) };
        while let Some((start, end, text)) = carver.next() {
            out.emit_labelled(text.into_bytes(), [("start", Value::int(start)), ("end", Value::int(end))]);
        }
        Ok(())
    }
}
