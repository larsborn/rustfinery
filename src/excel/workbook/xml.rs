//! The XML parsing that the OOXML and XLSB readers do through `defusedxml.ElementTree`:
//! `fromstring` and `iterparse` with expat in its namespace mode, as `xml.etree.ElementTree`
//! configures it. Tags and attribute names in a namespace are written `{uri}local`, the
//! declarations of namespaces are not attributes, an unbound prefix is an error, a reference to
//! an entity that is not declared is an error (unless the document has an external subset that
//! expat does not read and is not standalone), and a declaration of an entity is refused as
//! defusedxml refuses it.
//!
//! The parser is derived from the private parser of `crate::xml`, which parses without
//! namespaces and with the forgiving entity handling of `refinery.lib.xml`; the encoding
//! handling and the character classes are copied from there.
//!
//! `iterparse` delivers the events of a document up to the place where it is defective, which
//! is what a reader that streams a sheet needs to yield the cells before a defect: [`events`]
//! returns the events before the error together with the error.

/// One event of the parser.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Start(String, Vec<(String, String)>),
    Data(String),
    End,
}

/// An element of a [`Tree`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Node {
    pub tag: String,
    pub attrib: Vec<(String, String)>,
    pub text: Option<String>,
    pub tail: Option<String>,
    pub children: Vec<usize>,
}

/// The elements that `xml.etree.ElementTree.TreeBuilder` builds, in an arena.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    pub nodes: Vec<Node>,
    pub root: Option<usize>,
}

impl Tree {
    pub fn node(&self, id: usize) -> &Node {
        &self.nodes[id]
    }

    /// `Element.get(key)`
    pub fn get(&self, id: usize, key: &str) -> Option<&str> {
        self.nodes[id].attrib.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    pub fn tag(&self, id: usize) -> &str {
        &self.nodes[id].tag
    }

    pub fn text(&self, id: usize) -> Option<&str> {
        self.nodes[id].text.as_deref()
    }

    pub fn children(&self, id: usize) -> &[usize] {
        &self.nodes[id].children
    }

    /// `Element.iter()`: the element and all elements below it in document order.
    pub fn iter(&self, id: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack = vec![id];
        while let Some(top) = stack.pop() {
            out.push(top);
            for child in self.nodes[top].children.iter().rev() {
                stack.push(*child);
            }
        }
        out
    }

    /// `Element.clear()`
    pub fn clear(&mut self, id: usize) {
        let node = &mut self.nodes[id];
        node.children.clear();
        node.attrib.clear();
        node.text = None;
        node.tail = None;
    }
}

/// `TreeBuilder` fed with events one by one.
#[derive(Default)]
pub struct Builder {
    pub tree: Tree,
    stack: Vec<usize>,
    last: Option<usize>,
    tail: bool,
    data: String,
}

impl Builder {
    fn flush(&mut self) {
        if self.data.is_empty() {
            return;
        }
        let data = std::mem::take(&mut self.data);
        let Some(last) = self.last else { return };
        let node = &mut self.tree.nodes[last];
        let slot = if self.tail { &mut node.tail } else { &mut node.text };
        match slot {
            Some(text) => text.push_str(&data),
            None => *slot = Some(data),
        }
    }

    /// Feeds one event; returns the element that an end event closes.
    pub fn feed(&mut self, event: Event) -> Option<usize> {
        match event {
            Event::Start(tag, attrib) => {
                self.flush();
                let id = self.tree.nodes.len();
                self.tree.nodes.push(Node { tag, attrib, ..Node::default() });
                match self.stack.last() {
                    Some(&parent) => self.tree.nodes[parent].children.push(id),
                    None => self.tree.root = Some(id),
                }
                self.stack.push(id);
                self.last = Some(id);
                self.tail = false;
                None
            }
            Event::Data(text) => {
                self.data.push_str(&text);
                None
            }
            Event::End => {
                self.flush();
                let id = self.stack.pop()?;
                self.last = Some(id);
                self.tail = true;
                Some(id)
            }
        }
    }
}

/// `defusedxml.ElementTree.fromstring(data)`: the tree, or the message of the `ParseError` or
/// `DefusedXmlException`.
pub fn fromstring(data: &[u8]) -> Result<Tree, String> {
    let (events, error) = events(data, false);
    if let Some(error) = error {
        return Err(error);
    }
    let mut builder = Builder::default();
    for event in events {
        builder.feed(event);
    }
    Ok(builder.tree)
}

/// The events of the document up to its first defect, and the defect. With `partial`, the data
/// is only the start of a document, and ending early is not a defect: the events of the tokens
/// that are complete are returned.
pub fn events(data: &[u8], partial: bool) -> (Vec<Event>, Option<String>) {
    let (events, error) = positioned_events(data, partial);
    (events.into_iter().map(|(e, _)| e).collect(), error)
}

/// The read size of `iterparse`: the parser is fed this many bytes at a time, and the events of
/// one feed are handed out after the whole feed was parsed.
pub const CHUNK: usize = 16 * 1024;

/// Like [`events`], with the index of the chunk of [`CHUNK`] bytes whose feed produces each event
/// (the chunk that holds the end of its token). The byte position is exact for UTF-8 documents
/// and estimated for others.
pub fn positioned_events(data: &[u8], partial: bool) -> (Vec<(Event, usize)>, Option<String>) {
    let (decoded, trailing) = match decode(data, partial) {
        Ok(decoded) => decoded,
        Err(e) => return (Vec::new(), Some(e)),
    };
    let bom = if data.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
    let exact = data.get(bom..).is_some_and(|body| body.starts_with(decoded.as_bytes()));
    // the byte position of each position of the normalized text
    let mut map: Option<Vec<usize>> = None;
    let text = if decoded.contains('\r') {
        let mut normalized = String::with_capacity(decoded.len());
        let mut positions = Vec::with_capacity(decoded.len() + 1);
        let bytes = decoded.as_bytes();
        let mut k = 0;
        while k < bytes.len() {
            let c = decoded[k..].chars().next().unwrap();
            let width = c.len_utf8();
            if c == '\r' {
                let skip = if bytes.get(k + 1) == Some(&b'\n') { 2 } else { 1 };
                normalized.push('\n');
                positions.push(k);
                k += skip;
                continue;
            }
            normalized.push(c);
            for j in 0..width {
                positions.push(k + j);
            }
            k += width;
        }
        positions.push(bytes.len());
        map = Some(positions);
        normalized
    } else {
        decoded.clone()
    };
    let scale = |pos: usize| -> usize {
        let original = match &map {
            Some(m) => m[pos.min(m.len() - 1)],
            None => pos,
        };
        if exact {
            bom + original
        } else if decoded.is_empty() {
            0
        } else {
            (original as u128 * data.len() as u128 / decoded.len().max(1) as u128) as usize
        }
    };
    let mut parser = Parser {
        text: &text,
        pos: 0,
        partial: partial || trailing.is_some(),
        external: false,
        standalone: false,
        events: Vec::new(),
        ends: Vec::new(),
        scopes: Vec::new(),
    };
    let result = parser.document();
    let events: Vec<(Event, usize)> = std::mem::take(&mut parser.events)
        .into_iter()
        .zip(parser.ends.iter())
        .map(|(e, end)| (e, scale(end.saturating_sub(1)) / CHUNK))
        .collect();
    match result {
        Ok(()) => (events, None),
        Err(Stop::End) => (events, trailing),
        Err(Stop::Error(e)) => (events, Some(e)),
    }
}

enum Stop {
    /// The data ended where the document goes on, in partial mode.
    End,
    Error(String),
}

type Res<T> = Result<T, Stop>;

fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == ':' || (!c.is_ascii() && c.is_alphabetic())
}

fn is_name_char(c: char) -> bool {
    is_name_start(c)
        || c.is_ascii_digit()
        || c == '-'
        || c == '.'
        || (!c.is_ascii() && (c.is_alphanumeric() || c == '\u{B7}' || ('\u{300}'..='\u{36F}').contains(&c)))
}

/// The encoding that the XML declaration at the start of the document names.
fn parser_encoding(data: &[u8]) -> Option<String> {
    let rest = data.strip_prefix(b"<?xml")?;
    let end = crate::structures::find(rest, b"?>", 0)?;
    let head = &rest[..end];
    let at = crate::structures::find(head, b"encoding", 0)?;
    let mut value = head[at + 8..].trim_ascii_start();
    value = value.strip_prefix(b"=")?.trim_ascii_start();
    let quote = *value.first().filter(|q| matches!(q, b'"' | b'\''))?;
    let value = &value[1..];
    let length = value.iter().position(|b| *b == quote)?;
    Some(String::from_utf8_lossy(&value[..length]).to_ascii_lowercase())
}

/// Whether the name is one of the usual single-byte encodings.
fn single_byte_codec(name: &str) -> bool {
    let name = name.replace('_', "-");
    let name = name.as_str();
    let numbered = |prefix: &str, valid: std::ops::RangeInclusive<u32>| {
        name.strip_prefix(prefix).and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| valid.contains(&n))
    };
    matches!(name, "us-ascii" | "ascii" | "latin1" | "latin-1" | "l1" | "koi8-r" | "koi8-u" | "macroman" | "mac-roman" | "macintosh")
        || numbered("iso-8859-", 1..=16)
        || numbered("iso8859-", 1..=16)
        || numbered("windows-", 1250..=1258)
        || numbered("cp", 1250..=1258)
        || matches!(name, "cp437" | "cp850" | "cp852" | "cp855" | "cp866" | "ibm437" | "ibm850" | "ibm866")
}

const WINDOWS_1252: [char; 32] = [
    '\u{20AC}', '\u{81}', '\u{201A}', '\u{192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}', '\u{2C6}',
    '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8D}', '\u{17D}', '\u{8F}', '\u{90}', '\u{2018}',
    '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}', '\u{2DC}', '\u{2122}', '\u{161}',
    '\u{203A}', '\u{153}', '\u{9D}', '\u{17E}', '\u{178}',
];

const INVALID_TOKEN: &str = "not well-formed (invalid token)";

fn decode_utf16(data: &[u8], big: bool) -> Result<String, String> {
    if data.len() % 2 != 0 {
        return Err(INVALID_TOKEN.into());
    }
    let units = data.chunks_exact(2).map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) });
    char::decode_utf16(units).collect::<Result<String, _>>().map_err(|_| INVALID_TOKEN.to_string())
}

/// Decodes a document to text the way expat does. A UTF-8 document with an invalid byte is
/// decoded up to that byte, and the error is returned as the second value: expat reports the
/// events before the byte first. In partial mode, an incomplete sequence at the end is dropped.
fn decode(data: &[u8], partial: bool) -> Result<(String, Option<String>), String> {
    for (mark, big) in [([0xFF, 0xFE], false), ([0xFE, 0xFF], true)] {
        if data.starts_with(&mark) {
            let body = &data[2..];
            let body = if partial { &body[..body.len() & !1] } else { body };
            let text = decode_utf16(body, big)?;
            return match parser_encoding(text.as_bytes()).as_deref() {
                None | Some("utf-16" | "utf16") => Ok((text, None)),
                Some(_) => Err("encoding specified in XML declaration is incorrect".into()),
            };
        }
    }
    let body = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let declared = parser_encoding(body);
    match std::str::from_utf8(body) {
        Ok(text) => match declared.as_deref() {
            None | Some("utf-8" | "utf8") => return Ok((text.to_string(), None)),
            Some("us-ascii" | "ascii") if !text.is_ascii() => {
                let good = text.bytes().position(|b| b >= 0x80).unwrap_or(text.len());
                return Ok((text[..good].to_string(), Some(INVALID_TOKEN.into())));
            }
            Some("utf-16" | "utf16") => {}
            Some(name) if !single_byte_codec(name) => return Err(format!("unknown encoding: {}", name)),
            Some(_) if text.is_ascii() => return Ok((text.to_string(), None)),
            Some(_) => {}
        },
        Err(e) => {
            if matches!(declared.as_deref(), None | Some("utf-8" | "utf8")) {
                let good = std::str::from_utf8(&body[..e.valid_up_to()]).unwrap_or("").to_string();
                if partial && e.error_len().is_none() {
                    return Ok((good, None));
                }
                return Ok((good, Some(INVALID_TOKEN.into())));
            }
        }
    }
    match declared.as_deref() {
        None | Some("utf-8" | "utf8" | "us-ascii" | "ascii") => Err(INVALID_TOKEN.into()),
        Some("iso-8859-1" | "latin1" | "latin-1" | "iso8859-1" | "l1") => Ok((body.iter().map(|b| *b as char).collect(), None)),
        Some("windows-1252" | "cp1252") => Ok((
            body.iter()
                .map(|b| match b {
                    0x80..=0x9F => WINDOWS_1252[(*b - 0x80) as usize],
                    b => *b as char,
                })
                .collect(),
            None,
        )),
        Some("utf-16" | "utf16") => Err("encoding specified in XML declaration is incorrect".into()),
        Some(other) if single_byte_codec(other) => Err(format!("XML documents in the encoding {} are not supported", other)),
        Some(other) => Err(format!("unknown encoding: {}", other)),
    }
}

const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    partial: bool,
    /// Whether the document type declaration names an external subset.
    external: bool,
    /// Whether the XML declaration says that the document is standalone.
    standalone: bool,
    events: Vec<Event>,
    /// The position in the text behind the token of each event.
    ends: Vec<usize>,
    /// The namespace declarations of the open elements: (prefix, uri); prefix "" is the default.
    scopes: Vec<Vec<(String, String)>>,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn emit(&mut self, event: Event) {
        self.events.push(event);
        self.ends.push(self.pos);
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn fail<T>(&self, message: &str) -> Res<T> {
        let before = &self.text[..self.pos.min(self.text.len())];
        let line = before.matches('\n').count() + 1;
        let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count());
        Err(Stop::Error(format!("{}: line {}, column {}", message, line, column)))
    }

    /// The data ends inside a token.
    fn unclosed<T>(&self, message: &str) -> Res<T> {
        if self.partial {
            return Err(Stop::End);
        }
        self.fail(message)
    }

    fn skip_space(&mut self) -> bool {
        let start = self.pos;
        while let Some(c) = self.peek().filter(|c| is_xml_space(*c)) {
            self.pos += c.len_utf8();
        }
        self.pos > start
    }

    fn name(&mut self) -> Res<&'a str> {
        let start = self.pos;
        match self.peek() {
            Some(c) if is_name_start(c) => self.pos += c.len_utf8(),
            Some(_) => return self.fail(INVALID_TOKEN),
            None => return self.unclosed("unclosed token"),
        }
        while let Some(c) = self.peek().filter(|c| is_name_char(*c)) {
            self.pos += c.len_utf8();
        }
        if self.pos >= self.text.len() && self.partial {
            return Err(Stop::End);
        }
        Ok(&self.text[start..self.pos])
    }

    fn until(&mut self, terminator: &str, unclosed: &str) -> Res<&'a str> {
        match self.rest().find(terminator) {
            Some(at) => {
                let skipped = &self.rest()[..at];
                self.pos += at + terminator.len();
                Ok(skipped)
            }
            None => {
                self.pos = self.text.len();
                self.unclosed(unclosed)
            }
        }
    }

    fn reference(&mut self, out: &mut String, attribute: bool) -> Res<()> {
        let start = self.pos;
        self.pos += 1;
        if self.rest().starts_with('#') {
            self.pos += 1;
            let hex = self.rest().starts_with('x');
            if hex {
                self.pos += 1;
            }
            let digits_start = self.pos;
            while let Some(c) = self.peek().filter(|c| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }) {
                self.pos += c.len_utf8();
            }
            let digits = &self.text[digits_start..self.pos];
            if self.peek().is_none() {
                return self.unclosed("unclosed token");
            }
            if digits.is_empty() || self.peek() != Some(';') {
                return self.fail(INVALID_TOKEN);
            }
            self.pos += 1;
            let code = u32::from_str_radix(digits, if hex { 16 } else { 10 }).unwrap_or(u32::MAX);
            return match char::from_u32(code).filter(|c| is_xml_char(*c)) {
                Some(c) => {
                    out.push(c);
                    Ok(())
                }
                None => {
                    self.pos = start;
                    self.fail("reference to invalid character number")
                }
            };
        }
        let name = self.name()?;
        if self.peek().is_none() {
            return self.unclosed("unclosed token");
        }
        if self.peek() != Some(';') {
            return self.fail(INVALID_TOKEN);
        }
        self.pos += 1;
        match name {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            // in an attribute, expat skips an entity that an external subset could declare; in
            // text, the default handler of ElementTree raises for every undeclared entity
            _ if attribute && self.external && !self.standalone => {}
            _ => {
                self.pos = start;
                return self.fail("undefined entity");
            }
        }
        Ok(())
    }

    fn attribute_value(&mut self) -> Res<String> {
        let quote = match self.peek() {
            Some(c @ ('"' | '\'')) => c,
            None => return self.unclosed("unclosed token"),
            _ => return self.fail(INVALID_TOKEN),
        };
        self.pos += 1;
        let mut value = String::new();
        loop {
            let Some(c) = self.peek() else { return self.unclosed("unclosed token") };
            match c {
                c if c == quote => {
                    self.pos += 1;
                    return Ok(value);
                }
                '<' => return self.fail(INVALID_TOKEN),
                '&' => self.reference(&mut value, true)?,
                '\t' | '\n' | '\r' => {
                    value.push(' ');
                    self.pos += 1;
                }
                c if !is_xml_char(c) => return self.fail(INVALID_TOKEN),
                c => {
                    value.push(c);
                    self.pos += c.len_utf8();
                }
            }
        }
    }

    fn comment(&mut self) -> Res<()> {
        let start = self.pos;
        let body = self.until("--", "unclosed token")?;
        if body.chars().any(|c| !is_xml_char(c)) {
            self.pos = start;
            return self.fail(INVALID_TOKEN);
        }
        if self.peek().is_none() {
            return self.unclosed("unclosed token");
        }
        if !self.rest().starts_with('>') {
            return self.fail(INVALID_TOKEN);
        }
        self.pos += 1;
        Ok(())
    }

    fn instruction(&mut self) -> Res<()> {
        let target = self.name()?;
        if target.eq_ignore_ascii_case("xml") {
            self.pos -= target.len() + 2;
            return self.fail("XML or text declaration not at start of entity");
        }
        if !self.rest().starts_with("?>") && !self.peek().is_some_and(is_xml_space) {
            if self.peek().is_none() || self.rest() == "?" {
                return self.unclosed("unclosed token");
            }
            return self.fail(INVALID_TOKEN);
        }
        self.until("?>", "unclosed token")?;
        Ok(())
    }

    fn doctype(&mut self) -> Res<()> {
        if self.peek().is_none() {
            return self.unclosed("unclosed token");
        }
        if !self.skip_space() {
            return self.fail("syntax error");
        }
        self.name()?;
        self.skip_space();
        if self.rest().starts_with("SYSTEM") || self.rest().starts_with("PUBLIC") {
            self.external = true;
        }
        loop {
            let Some(c) = self.peek() else { return self.unclosed("unclosed token") };
            match c {
                '>' => {
                    self.pos += 1;
                    return Ok(());
                }
                '"' | '\'' => {
                    self.pos += 1;
                    self.until(&c.to_string(), "unclosed token")?;
                }
                '[' => {
                    self.pos += 1;
                    self.internal_subset()?;
                }
                c => self.pos += c.len_utf8(),
            }
        }
    }

    fn internal_subset(&mut self) -> Res<()> {
        loop {
            let rest = self.rest();
            let Some(c) = rest.chars().next() else { return self.unclosed("unclosed token") };
            if rest.starts_with("<!--") {
                self.pos += 4;
                self.comment()?;
            } else if rest.starts_with("<?") {
                self.pos += 2;
                self.until("?>", "unclosed token")?;
            } else if rest.starts_with("<!ENTITY") {
                return Err(Stop::Error("EntitiesForbidden: the document declares an entity".into()));
            } else if c == '"' || c == '\'' {
                self.pos += 1;
                self.until(&c.to_string(), "unclosed token")?;
            } else if c == ']' {
                self.pos += 1;
                return Ok(());
            } else {
                self.pos += c.len_utf8();
            }
        }
    }

    /// Whether the rest of the data could still become the given markup.
    fn prefix_of(&self, markup: &str) -> bool {
        let rest = self.rest();
        !rest.is_empty() && rest.len() < markup.len() && markup.starts_with(rest)
    }

    fn misc(&mut self, doctype_allowed: bool) -> Res<()> {
        let mut doctype_allowed = doctype_allowed;
        loop {
            self.skip_space();
            let rest = self.rest();
            if rest.starts_with("<!--") {
                self.pos += 4;
                self.comment()?;
            } else if rest.starts_with("<?") {
                self.pos += 2;
                self.instruction()?;
            } else if rest.starts_with("<!DOCTYPE") && doctype_allowed {
                self.pos += 9;
                self.doctype()?;
                doctype_allowed = false;
            } else if self.partial && (self.prefix_of("<!--") || self.prefix_of("<!DOCTYPE") || rest == "<") {
                return Err(Stop::End);
            } else {
                return Ok(());
            }
        }
    }

    fn document(&mut self) -> Res<()> {
        if self.rest().starts_with('\u{FEFF}') {
            self.pos += 3;
        }
        if self.partial && self.prefix_of("<?xml ") {
            return Err(Stop::End);
        }
        if self.rest().starts_with("<?xml") && self.rest()[5..].starts_with(is_xml_space) {
            self.pos += 5;
            let declaration = self.until("?>", "unclosed token")?;
            if !declaration.trim_start().starts_with("version") {
                self.pos = 0;
                return self.fail("XML declaration not well-formed");
            }
            let compact: String = declaration.chars().filter(|c| !is_xml_space(*c)).collect();
            self.standalone = compact.contains("standalone=\"yes\"") || compact.contains("standalone='yes'");
        }
        self.misc(true)?;
        if self.pos >= self.text.len() {
            return self.unclosed("no element found");
        }
        if !self.rest().starts_with('<') {
            return self.fail("syntax error");
        }
        self.element()?;
        self.misc(false)?;
        if self.pos < self.text.len() {
            return self.fail("junk after document element");
        }
        Ok(())
    }

    fn resolve(&self, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return Some(XML_NAMESPACE);
        }
        for scope in self.scopes.iter().rev() {
            if let Some((_, uri)) = scope.iter().rev().find(|(p, _)| p == prefix) {
                return Some(uri);
            }
        }
        None
    }

    /// Applies the namespace declarations of a start tag and expands its names.
    fn expand(&mut self, at: usize, name: &str, raw: Vec<(String, String)>) -> Res<(String, Vec<(String, String)>)> {
        let mut scope = Vec::new();
        let mut plain = Vec::new();
        for (key, value) in raw {
            if key == "xmlns" {
                scope.push((String::new(), value));
            } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                if value.is_empty() {
                    self.pos = at;
                    return self.fail("cannot undeclare a prefix");
                }
                if prefix == "xmlns" || (prefix == "xml") != (value == XML_NAMESPACE) {
                    self.pos = at;
                    return self.fail("reserved prefix (xml) must not be undeclared or bound to another namespace name");
                }
                scope.push((prefix.to_string(), value));
            } else {
                plain.push((key, value));
            }
        }
        self.scopes.push(scope);
        let tag = match name.split_once(':') {
            Some((prefix, local)) => match self.resolve(prefix) {
                Some(uri) => format!("{{{}}}{}", uri, local),
                None => {
                    self.pos = at;
                    return self.fail("unbound prefix");
                }
            },
            None => match self.resolve("") {
                Some(uri) if !uri.is_empty() => format!("{{{}}}{}", uri, name),
                _ => name.to_string(),
            },
        };
        let mut attrib: Vec<(String, String)> = Vec::with_capacity(plain.len());
        for (key, value) in plain {
            let expanded = match key.split_once(':') {
                Some((prefix, local)) => match self.resolve(prefix) {
                    Some(uri) => format!("{{{}}}{}", uri, local),
                    None => {
                        self.pos = at;
                        return self.fail("unbound prefix");
                    }
                },
                None => key,
            };
            if attrib.iter().any(|(k, _)| *k == expanded) {
                self.pos = at;
                return self.fail("duplicate attribute");
            }
            attrib.push((expanded, value));
        }
        Ok((tag, attrib))
    }

    fn element(&mut self) -> Res<()> {
        let mut stack: Vec<&'a str> = Vec::new();
        let mut data = String::new();
        loop {
            let rest = self.rest();
            let Some(c) = rest.chars().next() else {
                return self.unclosed(if stack.is_empty() { "no element found" } else { "unclosed token" });
            };
            if c != '<' {
                match c {
                    '&' => self.reference(&mut data, false)?,
                    ']' if rest.starts_with("]]>") => return self.fail(INVALID_TOKEN),
                    c if !is_xml_char(c) => return self.fail(INVALID_TOKEN),
                    c => {
                        data.push(c);
                        self.pos += c.len_utf8();
                    }
                }
                continue;
            }
            if !data.is_empty() {
                self.emit(Event::Data(std::mem::take(&mut data)));
            }
            if self.partial && (self.prefix_of("<!--") || self.prefix_of("<![CDATA[") || rest == "<") {
                return Err(Stop::End);
            }
            if rest.starts_with("<!--") {
                self.pos += 4;
                self.comment()?;
            } else if rest.starts_with("<![CDATA[") {
                self.pos += 9;
                let start = self.pos;
                let body = self.until("]]>", "unclosed CDATA section")?;
                if body.chars().any(|c| !is_xml_char(c)) {
                    self.pos = start;
                    return self.fail(INVALID_TOKEN);
                }
                if !body.is_empty() {
                    self.emit(Event::Data(body.to_string()));
                }
            } else if rest.starts_with("<?") {
                self.pos += 2;
                self.instruction()?;
            } else if rest.starts_with("</") {
                self.pos += 2;
                let at = self.pos;
                let name = self.name()?;
                self.skip_space();
                if self.peek().is_none() {
                    return self.unclosed("unclosed token");
                }
                if self.peek() != Some('>') {
                    return self.fail(INVALID_TOKEN);
                }
                self.pos += 1;
                let Some(open) = stack.pop() else { return self.fail("syntax error") };
                if open != name {
                    self.pos = at;
                    return self.fail("mismatched tag");
                }
                self.scopes.pop();
                self.emit(Event::End);
                if stack.is_empty() {
                    return Ok(());
                }
            } else {
                let at = self.pos;
                self.pos += 1;
                let name = self.name()?;
                let mut raw: Vec<(String, String)> = Vec::new();
                let closed = loop {
                    let spaced = self.skip_space();
                    match self.peek() {
                        Some('>') => {
                            self.pos += 1;
                            break false;
                        }
                        Some('/') if self.rest().starts_with("/>") => {
                            self.pos += 2;
                            break true;
                        }
                        Some('/') if self.rest() == "/" => return self.unclosed("unclosed token"),
                        Some(_) if spaced => {
                            let key_at = self.pos;
                            let key = self.name()?;
                            self.skip_space();
                            if self.peek().is_none() {
                                return self.unclosed("unclosed token");
                            }
                            if self.peek() != Some('=') {
                                return self.fail(INVALID_TOKEN);
                            }
                            self.pos += 1;
                            self.skip_space();
                            let value = self.attribute_value()?;
                            if raw.iter().any(|(k, _)| k == key) {
                                self.pos = key_at;
                                return self.fail("duplicate attribute");
                            }
                            raw.push((key.to_string(), value));
                        }
                        Some(_) => return self.fail(INVALID_TOKEN),
                        None => return self.unclosed("unclosed token"),
                    }
                };
                let (tag, attrib) = self.expand(at, name, raw)?;
                self.emit(Event::Start(tag, attrib));
                if closed {
                    self.scopes.pop();
                    self.emit(Event::End);
                    if stack.is_empty() {
                        return Ok(());
                    }
                } else {
                    stack.push(name);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces() {
        let tree = fromstring(b"<a xmlns='u' xmlns:r='v'><b r:id='1' x='2'>t</b></a>").unwrap();
        let root = tree.root.unwrap();
        assert_eq!(tree.tag(root), "{u}a");
        let b = tree.children(root)[0];
        assert_eq!(tree.get(b, "{v}id"), Some("1"));
        assert_eq!(tree.get(b, "x"), Some("2"));
        assert_eq!(tree.text(b), Some("t"));
        assert!(fromstring(b"<a><r:b/></a>").is_err());
        assert!(fromstring(b"<a>&nbsp;</a>").is_err());
    }

    #[test]
    fn partial() {
        let (got, error) = events(b"<a><b/><c x='", true);
        assert!(error.is_none());
        assert_eq!(got.len(), 3);
        let (got, error) = events(b"<a><b/>\xff<c/></a>", false);
        assert!(error.is_some());
        assert_eq!(got.len(), 3);
    }
}
