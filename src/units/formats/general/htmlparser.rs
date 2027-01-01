//! A port of `html.parser.HTMLParser` of CPython 3.13.2 with `convert_charrefs=False`, of
//! the parts of `_markupbase.ParserBase` that it reaches, and of `html.unescape`.
//!
//! The parser reports what it finds to a [`Handler`]. Only what one call of `feed` without a
//! following `close` does is implemented: text that the parser holds back because it could be
//! the beginning of something longer is never reported.
//!
//! The text is processed as a sequence of code points, like a Python string. The regular
//! expressions of the Python module are patterns for strings, while `crate::pyre` matches
//! bytes; the ones that need backtracking run on a shadow of the text that has one byte for
//! each code point: an ASCII character is itself, and all other characters are represented by
//! `0x85` if they are whitespace and by `0x80` otherwise. No pattern tells more characters
//! apart than this, so that the matches are the same when `\s` is written as a class of the
//! whitespace bytes of the shadow.

use std::sync::OnceLock;

use crate::error::{Error, Result};
use crate::pyre::{Flags, Regex};

use super::html_entities::HTML5;

/// Whether the character is whitespace for `str.isspace` and for `\s` in a string pattern.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// The whitespace of the shadow as the body of a character class.
macro_rules! ws {
    () => {
        r"\t-\r\x1c-\x20\x85"
    };
}

/// `(?:\s|/(?!>))*`
macro_rules! gap {
    () => {
        concat!("(?:[", ws!(), "]|/(?!>))*")
    };
}

const ENTITYREF: &str = "&([a-zA-Z][-.a-zA-Z0-9]*)[^a-zA-Z0-9]";
const CHARREF: &str = "&#(?:[0-9]+|[xX][0-9a-fA-F]+)[^0-9a-fA-F]";
const COMMENTCLOSE: &str = concat!("--[", ws!(), "]*>");
const TAGFIND_TOLERANT: &str = concat!(r"([a-zA-Z][^\t\n\r\f />\x00]*)", gap!());
const ATTRFIND_TOLERANT: &str = concat!(
    "((?<=['\"/",
    ws!(),
    "])[^/>",
    ws!(),
    "][^/=>",
    ws!(),
    "]*)([",
    ws!(),
    "]*=+[",
    ws!(),
    "]*('[^']*'|\"[^\"]*\"|(?!['\"])[^>",
    ws!(),
    "]*))?",
    gap!()
);
const LOCATESTARTTAGEND_TOLERANT: &str = concat!(
    r"<[a-zA-Z][^\t\n\r\f />\x00]*",
    "(?:[/",
    ws!(),
    "]*(?:(?<=['\"/",
    ws!(),
    "])[^/>",
    ws!(),
    "][^/=>",
    ws!(),
    "]*(?:[",
    ws!(),
    "]*=+[",
    ws!(),
    "]*(?:'[^']*'|\"[^\"]*\"|(?!['\"])[^>",
    ws!(),
    "]*)[",
    ws!(),
    "]*)?",
    gap!(),
    ")*)?[",
    ws!(),
    "]*"
);
const ENDTAGFIND: &str = concat!("</[", ws!(), "]*([a-zA-Z][-.a-zA-Z0-9:_]*)[", ws!(), "]*>");
const DECLNAME: &str = concat!("[a-zA-Z][-_.a-zA-Z0-9]*[", ws!(), "]*");
const MARKEDSECTIONCLOSE: &str = concat!("][", ws!(), "]*][", ws!(), "]*>");
const MSMARKEDSECTIONCLOSE: &str = concat!("][", ws!(), "]*>");

fn regex(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern.as_bytes(), Flags::NONE).expect("a pattern of the HTML parser"))
}

macro_rules! pattern {
    ($name:ident, $source:expr) => {
        fn $name() -> &'static Regex {
            static CELL: OnceLock<Regex> = OnceLock::new();
            regex(&CELL, $source)
        }
    };
}

pattern!(entityref, ENTITYREF);
pattern!(charref, CHARREF);
pattern!(commentclose, COMMENTCLOSE);
pattern!(tagfind_tolerant, TAGFIND_TOLERANT);
pattern!(attrfind_tolerant, ATTRFIND_TOLERANT);
pattern!(locatestarttagend_tolerant, LOCATESTARTTAGEND_TOLERANT);
pattern!(endtagfind, ENDTAGFIND);
pattern!(declname, DECLNAME);
pattern!(markedsectionclose, MARKEDSECTIONCLOSE);
pattern!(msmarkedsectionclose, MSMARKEDSECTIONCLOSE);

/// The elements whose content is not parsed: `HTMLParser.CDATA_CONTENT_ELEMENTS`.
const CDATA_CONTENT_ELEMENTS: [&str; 2] = ["script", "style"];

const ALL: usize = usize::MAX;

/// What the parser knows while it reports a start tag.
pub struct StartTag<'t> {
    /// `get_starttag_text()`: the source of the tag.
    pub text: &'t [char],
    /// `getpos()`: the number of the line, counted from one, and the offset in it where the
    /// tag begins.
    pub position: (usize, usize),
}

/// The methods of `HTMLParser` that a subclass overrides. Comments, declarations and
/// processing instructions are parsed, but not reported: no user of this parser needs them.
pub trait Handler {
    /// `handle_starttag`. The names of the tag and of the attributes are in lower case; the
    /// value of an attribute without one is `None`.
    fn handle_starttag(&mut self, tag: &str, attrs: Vec<(String, Option<String>)>, at: &StartTag);

    /// `handle_startendtag`.
    fn handle_startendtag(&mut self, tag: &str, attrs: Vec<(String, Option<String>)>, at: &StartTag);

    /// `handle_endtag`.
    fn handle_endtag(&mut self, tag: &str);

    /// `handle_data`.
    fn handle_data(&mut self, data: &[char]);

    /// `handle_entityref`.
    fn handle_entityref(&mut self, name: &str);

    /// `handle_charref`.
    fn handle_charref(&mut self, name: &str);

    /// An extension of `parse_starttag` in a subclass that runs after the method of the base
    /// class, whatever that returned: it is given `lasttag` and returns the element whose
    /// content is not to be parsed from here on. That element also becomes `lasttag`.
    fn after_starttag(&mut self, _lasttag: &str) -> Option<String> {
        None
    }
}

/// `str.lower()` for a part of the text.
fn lower(text: &[char]) -> String {
    text.iter().collect::<String>().to_lowercase()
}

/// `str.strip()` for a part of the text.
fn strip(text: &[char]) -> &[char] {
    let start = text.iter().position(|c| !is_space(*c)).unwrap_or(text.len());
    let end = text.iter().rposition(|c| !is_space(*c)).map_or(start, |at| at + 1);
    &text[start..end]
}

/// Whether a character of the text matches a lower case ASCII letter of a pattern for strings
/// that ignores case. Python lowers the character of the text and has more equivalents for
/// some letters.
fn same_letter(c: char, letter: char) -> bool {
    if c.is_ascii() {
        return c.to_ascii_lowercase() == letter;
    }
    match letter {
        'i' => c == '\u{130}' || c == '\u{131}',
        's' => c == '\u{17f}',
        'k' => c == '\u{212a}',
        _ => false,
    }
}

/// The state of an `HTMLParser` that was fed once.
pub struct Parser<'h, H: Handler> {
    handler: &'h mut H,
    rawdata: Vec<char>,
    shadow: Vec<u8>,
    lasttag: String,
    cdata_elem: Option<String>,
    lineno: usize,
    offset: usize,
}

/// Feeds the text to a new parser, as `HTMLParser(convert_charrefs=False).feed(text)` does.
/// The parser fails where Python raises an `AssertionError`.
pub fn feed<H: Handler>(handler: &mut H, text: Vec<char>) -> Result<()> {
    let shadow = text
        .iter()
        .map(|c| match *c {
            c if c.is_ascii() => c as u8,
            c if is_space(c) => 0x85,
            _ => 0x80,
        })
        .collect();
    let mut parser = Parser {
        handler,
        rawdata: text,
        shadow,
        lasttag: "???".to_string(),
        cdata_elem: None,
        lineno: 1,
        offset: 0,
    };
    parser.goahead()
}

impl<H: Handler> Parser<'_, H> {
    fn startswith(&self, prefix: &str, at: usize) -> bool {
        let mut k = at;
        for c in prefix.chars() {
            if self.rawdata.get(k) != Some(&c) {
                return false;
            }
            k += 1;
        }
        true
    }

    /// `rawdata.find(c, start)`
    fn find(&self, c: char, start: usize) -> Option<usize> {
        let start = start.min(self.rawdata.len());
        self.rawdata[start..].iter().position(|x| *x == c).map(|at| at + start)
    }

    /// `ParserBase.updatepos`
    fn updatepos(&mut self, i: usize, j: usize) -> usize {
        if i >= j {
            return j;
        }
        let part = &self.rawdata[i..j];
        let nlines = part.iter().filter(|c| **c == '\n').count();
        if nlines > 0 {
            self.lineno += nlines;
            let pos = i + part.iter().rposition(|c| *c == '\n').unwrap_or(0);
            self.offset = j - (pos + 1);
        } else {
            self.offset += j - i;
        }
        j
    }

    fn set_cdata_mode(&mut self, elem: &str) {
        self.cdata_elem = Some(elem.to_lowercase());
    }

    fn clear_cdata_mode(&mut self) {
        self.cdata_elem = None;
    }

    /// `self.interesting.search(rawdata, i)`: the next `&` or `<`, or the next end tag of the
    /// element whose content is not parsed.
    fn interesting(&self, i: usize) -> Option<usize> {
        let raw = &self.rawdata;
        let Some(elem) = &self.cdata_elem else {
            return raw[i..].iter().position(|c| matches!(c, '&' | '<')).map(|at| at + i);
        };
        let n = raw.len();
        let mut j = i;
        while let Some(at) = self.find('<', j) {
            j = at + 1;
            if raw.get(j) != Some(&'/') {
                continue;
            }
            let mut k = j + 1;
            while k < n && is_space(raw[k]) {
                k += 1;
            }
            let mut matched = true;
            for letter in elem.chars() {
                if k < n && same_letter(raw[k], letter) {
                    k += 1;
                } else {
                    matched = false;
                    break;
                }
            }
            if !matched {
                continue;
            }
            while k < n && is_space(raw[k]) {
                k += 1;
            }
            if raw.get(k) == Some(&'>') {
                return Some(at);
            }
        }
        None
    }

    /// `HTMLParser.goahead(0)`
    fn goahead(&mut self) -> Result<()> {
        let n = self.rawdata.len();
        let mut i = 0;
        while i < n {
            let j = match self.interesting(i) {
                Some(j) => j,
                None => {
                    if self.cdata_elem.is_some() {
                        break;
                    }
                    n
                }
            };
            if i < j {
                self.handler.handle_data(&self.rawdata[i..j]);
            }
            i = self.updatepos(i, j);
            if i == n {
                break;
            }
            if self.rawdata[i] == '<' {
                let k = if self.rawdata.get(i + 1).is_some_and(char::is_ascii_alphabetic) {
                    self.parse_starttag_extended(i)
                } else if self.startswith("</", i) {
                    self.parse_endtag(i)
                } else if self.startswith("<!--", i) {
                    self.parse_comment(i)
                } else if self.startswith("<?", i) {
                    self.parse_pi(i)
                } else if self.startswith("<!", i) {
                    self.parse_html_declaration(i)?
                } else if i + 1 < n {
                    self.handler.handle_data(&['<']);
                    Some(i + 1)
                } else {
                    break;
                };
                // Without the end of the input, something incomplete waits for more text.
                let Some(k) = k else { break };
                i = self.updatepos(i, k);
            } else if self.startswith("&#", i) {
                if let Some(m) = charref().match_at(&self.shadow, i, ALL) {
                    let name: String = self.rawdata[i + 2..m.end() - 1].iter().collect();
                    self.handler.handle_charref(&name);
                    let mut k = m.end();
                    if self.rawdata[k - 1] != ';' {
                        k -= 1;
                    }
                    i = self.updatepos(i, k);
                    continue;
                }
                if self.rawdata[i..].contains(&';') {
                    // bail by consuming &#
                    self.handler.handle_data(&self.rawdata[i..i + 2]);
                    self.updatepos(i, i + 2);
                }
                break;
            } else if self.rawdata[i] == '&' {
                if let Some(m) = entityref().match_at(&self.shadow, i, ALL) {
                    let (start, end) = m.span(1).unwrap_or((i + 1, i + 1));
                    let name: String = self.rawdata[start..end].iter().collect();
                    self.handler.handle_entityref(&name);
                    let mut k = m.end();
                    if self.rawdata[k - 1] != ';' {
                        k -= 1;
                    }
                    i = self.updatepos(i, k);
                    continue;
                }
                let incomplete = self.rawdata.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == '#');
                if incomplete {
                    break;
                } else if i + 1 < n {
                    // not the end of the buffer, and can't be confused with some other construct
                    self.handler.handle_data(&['&']);
                    i = self.updatepos(i, i + 1);
                } else {
                    break;
                }
            } else {
                return Err(Error::Value("interesting.search() lied".into()));
            }
        }
        Ok(())
    }

    /// `HTMLParser.parse_html_declaration`: the end of the declaration, or `None` if it is not
    /// terminated.
    fn parse_html_declaration(&mut self, i: usize) -> Result<Option<usize>> {
        if self.startswith("<!--", i) {
            return Ok(self.parse_comment(i));
        }
        if self.startswith("<![", i) {
            return self.parse_marked_section(i);
        }
        let end = (i + 9).min(self.rawdata.len());
        let head: String = self.rawdata[i..end].iter().collect();
        if head.eq_ignore_ascii_case("<!doctype") {
            return Ok(self.find('>', i + 9).map(|gtpos| gtpos + 1));
        }
        Ok(self.parse_bogus_comment(i))
    }

    /// `HTMLParser.parse_bogus_comment`
    fn parse_bogus_comment(&mut self, i: usize) -> Option<usize> {
        self.find('>', i + 2).map(|pos| pos + 1)
    }

    /// `HTMLParser.parse_pi`
    fn parse_pi(&mut self, i: usize) -> Option<usize> {
        self.find('>', i + 2).map(|pos| pos + 1)
    }

    /// `ParserBase.parse_comment`
    fn parse_comment(&mut self, i: usize) -> Option<usize> {
        commentclose().search(&self.shadow, i + 4, ALL).map(|m| m.end())
    }

    /// `ParserBase.parse_marked_section`
    fn parse_marked_section(&mut self, i: usize) -> Result<Option<usize>> {
        let Some((name, j)) = self.scan_name(i + 3, i)? else {
            return Ok(None);
        };
        let close = match name.as_str() {
            // look for standard ]]> ending
            "temp" | "cdata" | "ignore" | "include" | "rcdata" => markedsectionclose(),
            // look for MS Office ]> ending
            "if" | "else" | "endif" => msmarkedsectionclose(),
            _ => {
                let keyword: String = self.rawdata[i + 3..j].iter().collect();
                return Err(Error::Value(format!("unknown status keyword '{}' in marked section", keyword)));
            }
        };
        Ok(close.search(&self.shadow, i + 3, ALL).map(|m| m.end()))
    }

    /// `ParserBase._scan_name`: the name in lower case and the position behind it, or `None`
    /// at the end of the text.
    fn scan_name(&mut self, i: usize, declstartpos: usize) -> Result<Option<(String, usize)>> {
        let n = self.rawdata.len();
        if i == n {
            return Ok(None);
        }
        let Some(m) = declname().match_at(&self.shadow, i, ALL) else {
            let end = (declstartpos + 20).min(n);
            let token: String = self.rawdata[declstartpos..end].iter().collect();
            return Err(Error::Value(format!("expected name token at '{}'", token)));
        };
        if m.end() == n {
            // end of buffer
            return Ok(None);
        }
        Ok(Some((lower(strip(&self.rawdata[i..m.end()])), m.end())))
    }

    /// `parse_starttag` as a subclass extends it, see [`Handler::after_starttag`].
    fn parse_starttag_extended(&mut self, i: usize) -> Option<usize> {
        let end = self.parse_starttag(i);
        if let Some(elem) = self.handler.after_starttag(&self.lasttag) {
            self.set_cdata_mode(&elem);
            self.lasttag = elem;
        }
        end
    }

    /// `HTMLParser.parse_starttag`: the end of the tag, or `None` if it is not terminated.
    fn parse_starttag(&mut self, i: usize) -> Option<usize> {
        let endpos = self.check_for_whole_start_tag(i)?;

        // Now parse the data between i+1 and j into a tag and attrs
        let mut attrs: Vec<(String, Option<String>)> = Vec::new();
        let m = tagfind_tolerant().match_at(&self.shadow, i + 1, ALL)?;
        let mut k = m.end();
        let (start, end) = m.span(1)?;
        let tag = lower(&self.rawdata[start..end]);
        self.lasttag = tag.clone();
        while k < endpos {
            let Some(m) = attrfind_tolerant().match_at(&self.shadow, k, ALL) else { break };
            let (start, end) = m.span(1)?;
            let attrname = lower(&self.rawdata[start..end]);
            let mut attrvalue: Option<String> = None;
            if m.span(2).is_some_and(|(start, end)| start < end) {
                let (start, end) = m.span(3)?;
                let mut value = &self.rawdata[start..end];
                if let (Some(first), Some(last)) = (value.first(), value.last()) {
                    if first == last && matches!(first, '\'' | '"') {
                        value = if value.len() > 1 { &value[1..value.len() - 1] } else { &value[1..] };
                    }
                }
                attrvalue = Some(if value.is_empty() { String::new() } else { unescape(value) });
            }
            attrs.push((attrname, attrvalue));
            k = m.end();
        }

        let rest = if k < endpos { strip(&self.rawdata[k..endpos]) } else { &[] };
        let closed = matches!(rest, ['>']);
        let empty = matches!(rest, ['/', '>']);
        if !closed && !empty {
            self.handler.handle_data(&self.rawdata[i..endpos]);
            return Some(endpos);
        }
        let at = StartTag { text: &self.rawdata[i..endpos], position: (self.lineno, self.offset) };
        if empty {
            // XHTML-style empty tag: <span attr="value" />
            self.handler.handle_startendtag(&tag, attrs, &at);
        } else {
            self.handler.handle_starttag(&tag, attrs, &at);
            if CDATA_CONTENT_ELEMENTS.contains(&tag.as_str()) {
                self.set_cdata_mode(&tag);
            }
        }
        Some(endpos)
    }

    /// `HTMLParser.check_for_whole_start_tag`: the end of the start tag, or `None` if it is
    /// incomplete.
    fn check_for_whole_start_tag(&self, i: usize) -> Option<usize> {
        let m = locatestarttagend_tolerant().match_at(&self.shadow, i, ALL)?;
        let j = m.end();
        match self.rawdata.get(j) {
            Some('>') => Some(j + 1),
            Some('/') => {
                if self.startswith("/>", j) {
                    Some(j + 2)
                } else {
                    // buffer boundary
                    None
                }
            }
            // end of input
            None => None,
            // end of input in or before attribute value, or we have the '/' from a '/>' ending
            Some(c) if c.is_ascii_alphabetic() || *c == '=' => None,
            Some(_) => Some(if j > i { j } else { i + 1 }),
        }
    }

    /// `HTMLParser.parse_endtag`: the end of the tag, or `None` if it is incomplete.
    fn parse_endtag(&mut self, i: usize) -> Option<usize> {
        let gtpos = self.find('>', i + 1)? + 1;
        let Some(m) = endtagfind().match_at(&self.shadow, i, ALL) else {
            if self.cdata_elem.is_some() {
                self.handler.handle_data(&self.rawdata[i..gtpos]);
                return Some(gtpos);
            }
            // find the name: w3.org/TR/html5/tokenization.html#tag-name-state
            let Some(namematch) = tagfind_tolerant().match_at(&self.shadow, i + 2, ALL) else {
                // w3.org/TR/html5/tokenization.html#end-tag-open-state
                if self.startswith("</>", i) {
                    return Some(i + 3);
                }
                return self.parse_bogus_comment(i);
            };
            let (start, end) = namematch.span(1)?;
            let tagname = lower(&self.rawdata[start..end]);
            // consume and ignore other stuff between the name and the >
            let gtpos = self.find('>', namematch.end())?;
            self.handler.handle_endtag(&tagname);
            return Some(gtpos + 1);
        };
        let (start, end) = m.span(1)?;
        // script or style
        let elem = lower(&self.rawdata[start..end]);
        if let Some(cdata_elem) = &self.cdata_elem {
            if elem != *cdata_elem {
                self.handler.handle_data(&self.rawdata[i..gtpos]);
                return Some(gtpos);
            }
        }
        self.handler.handle_endtag(&elem);
        self.clear_cdata_mode();
        Some(gtpos)
    }
}

/// `html._invalid_charrefs`
fn invalid_charref(num: u32) -> Option<char> {
    const WINDOWS_1252: [char; 32] = [
        '\u{20ac}', '\u{81}', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}', '\u{2c6}',
        '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8d}', '\u{17d}', '\u{8f}', '\u{90}', '\u{2018}', '\u{2019}',
        '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}', '\u{2dc}', '\u{2122}', '\u{161}', '\u{203a}',
        '\u{153}', '\u{9d}', '\u{17e}', '\u{178}',
    ];
    match num {
        0x00 => Some('\u{fffd}'),
        0x0d => Some('\r'),
        0x80..=0x9f => Some(WINDOWS_1252[(num - 0x80) as usize]),
        _ => None,
    }
}

/// `html._invalid_codepoints`
fn invalid_codepoint(num: u32) -> bool {
    matches!(num, 0x1..=0x8 | 0xb | 0xe..=0x1f | 0x7f..=0x9f | 0xfdd0..=0xfdef)
        || (num & 0xfffe == 0xfffe && num <= 0x10ffff)
}

fn html5(name: &str) -> Option<&'static str> {
    HTML5.binary_search_by(|(key, _)| (*key).cmp(name)).ok().map(|at| HTML5[at].1)
}

/// `html._replace_charref` for a reference without the ampersand.
fn replace_charref(s: &[char], out: &mut String) {
    if s[0] == '#' {
        // numeric charref
        let (digits, radix) = if matches!(s[1], 'x' | 'X') { (&s[2..], 16) } else { (&s[1..], 10) };
        let mut num: u32 = 0;
        for c in digits {
            let Some(digit) = c.to_digit(radix) else { break };
            num = num.saturating_mul(radix).saturating_add(digit);
        }
        if let Some(c) = invalid_charref(num) {
            out.push(c);
        } else if (0xd800..=0xdfff).contains(&num) || num > 0x10ffff {
            out.push('\u{fffd}');
        } else if !invalid_codepoint(num) {
            out.extend(char::from_u32(num));
        }
        return;
    }
    // named charref
    let name: String = s.iter().collect();
    if let Some(value) = html5(&name) {
        out.push_str(value);
        return;
    }
    // find the longest matching name (as defined by the standard)
    for x in (2..s.len()).rev() {
        let prefix: String = s[..x].iter().collect();
        if let Some(value) = html5(&prefix) {
            out.push_str(value);
            out.extend(&s[x..]);
            return;
        }
    }
    out.push('&');
    out.push_str(&name);
}

/// `html.unescape`: replaces the named and numeric character references by the rules of
/// HTML 5.
pub fn unescape(s: &[char]) -> String {
    let n = s.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    while i < n {
        if s[i] != '&' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        // &(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)
        let start = i + 1;
        let mut end = start;
        if s.get(start) == Some(&'#') {
            let mut k = start + 1;
            while k < n && s[k].is_ascii_digit() {
                k += 1;
            }
            if k == start + 1 && matches!(s.get(k), Some('x' | 'X')) {
                let mut h = k + 1;
                while h < n && s[h].is_ascii_hexdigit() {
                    h += 1;
                }
                if h > k + 1 {
                    end = h;
                }
            } else if k > start + 1 {
                end = k;
            }
        } else {
            while end < n && end - start < 32 && !matches!(s[end], '\t' | '\n' | '\x0c' | ' ' | '<' | '&' | '#' | ';') {
                end += 1;
            }
        }
        if end == start {
            out.push('&');
            i += 1;
            continue;
        }
        if s.get(end) == Some(&';') {
            end += 1;
        }
        replace_charref(&s[start..end], &mut out);
        i = end;
    }
    out
}
