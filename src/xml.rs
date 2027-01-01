//! A forgiving XML parser and the node model on top of it.
//!
//! A port of `refinery.lib.xml`. The reference implementation parses with expat through
//! `defusedxml.ElementTree`, with two changes: namespaces are not processed, so tags and
//! attribute names keep their prefixes, and a reference to an entity that is not declared is
//! not an error. The parser here is written for that configuration: it builds the same tree of
//! elements with `text` and `tail` and rejects what expat rejects as not well-formed, as far
//! as that can be decided without a DTD.
//!
//! - [`forgiving_parse`] returns the root [`Element`]: `ForgivingParse(data).getroot()`.
//! - [`parse`] does the same and numbers repeated tags: `refinery.lib.xml.parse`. An element
//!   is at the same time the `XMLNode` of the reference implementation: [`Element::content`],
//!   [`Element::index`], and the trait `crate::extract::xmlpath::Node`.
//! - [`Element::write`] serializes like `ElementTree.write`.
//! - [`pretty`] is the unit `ppxml`: it indents a document and writes it as UTF-8.
//!
//! A reference to an undeclared entity like `&nbsp;` is kept in the text between the
//! characters [`ENTITY_OPEN`] and [`ENTITY_CLOSE`], which cannot occur in XML; the serializer
//! writes it back as it was. `Element::content` and `Element::attribute` return text in which
//! these are resolved to `&name;` again. The reference implementation puts a random UUID in
//! place of the reference, which `ppxml` replaces by the reference after writing.

use crate::error::{Error, Result};

/// Starts the name of an undeclared entity in the text of an element.
pub const ENTITY_OPEN: char = '\u{FFFF}';
/// Ends the name of an undeclared entity in the text of an element.
pub const ENTITY_CLOSE: char = '\u{FFFE}';

/// Replaces the markers of undeclared entities by the references that they stand for.
pub fn resolve_entities(text: &str) -> String {
    if !text.contains(ENTITY_OPEN) {
        return text.to_string();
    }
    text.chars()
        .map(|c| match c {
            ENTITY_OPEN => '&',
            ENTITY_CLOSE => ';',
            c => c,
        })
        .collect()
}

/// An element of a parsed document: `xml.etree.ElementTree.Element` and `XMLNode` in one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Element {
    pub tag: String,
    /// The attributes in the order of the document.
    pub attrib: Vec<(String, String)>,
    /// The text before the first child.
    pub text: Option<String>,
    /// The text between the end of this element and the next sibling.
    pub tail: Option<String>,
    pub children: Vec<Element>,
    /// The position among the siblings with the same tag, counted from one, if there are
    /// several; set by `reindex`.
    pub index: Option<usize>,
}

impl Element {
    pub fn new(tag: impl Into<String>) -> Element {
        Element { tag: tag.into(), ..Element::default() }
    }

    /// `XMLNode.content`: the text of the element, or the text that follows it if it has none.
    pub fn content(&self) -> String {
        let text = self.text.as_deref().filter(|t| !t.is_empty());
        let tail = self.tail.as_deref().filter(|t| !t.is_empty());
        resolve_entities(text.or(tail).unwrap_or(""))
    }

    /// The value of an attribute.
    pub fn attribute(&self, key: &str) -> Option<&str> {
        self.attrib.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// `XMLNodeBase.basename`: the tag, with the index if there is one.
    pub fn basename(&self) -> String {
        match self.index {
            Some(index) => format!("{}[{}]", self.tag, index),
            None => self.tag.clone(),
        }
    }

    /// The first child with the given tag: `XMLNodeBase.child`.
    pub fn child(&self, tag: &str) -> Option<&Element> {
        self.children.iter().find(|child| child.tag == tag)
    }

    /// Computes the index values of all elements below this one: `XMLNodeBase.reindex`.
    pub fn reindex(&mut self) {
        let mut total: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for child in &self.children {
            *total.entry(child.tag.clone()).or_default() += 1;
        }
        let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for child in &mut self.children {
            if total[&child.tag] == 1 {
                child.index = None;
            } else {
                let count = seen.entry(child.tag.clone()).or_default();
                *count += 1;
                child.index = Some(*count);
            }
            child.reindex();
        }
    }

    /// All elements of the tree in document order: `XMLNodeBase.subtree`.
    pub fn subtree(&self) -> Vec<&Element> {
        let mut out = vec![self];
        for child in &self.children {
            out.extend(child.subtree());
        }
        out
    }

    /// Serializes the element like `ElementTree(element).write(stream, encoding, declaration)`.
    /// The text that follows the element is written as well. With [`Encoding::Ascii`], which is
    /// the default of `ElementTree.write`, other characters are written as references.
    pub fn write(&self, encoding: Encoding, declaration: bool) -> Vec<u8> {
        let mut out = String::new();
        if declaration {
            let name = match encoding {
                Encoding::Ascii => "us-ascii",
                Encoding::Utf8 => "UTF8",
            };
            out.push_str(&format!("<?xml version='1.0' encoding='{}'?>\n", name));
        }
        self.serialize(&mut out);
        match encoding {
            Encoding::Utf8 => out.into_bytes(),
            Encoding::Ascii => {
                let mut bytes = Vec::with_capacity(out.len());
                for c in out.chars() {
                    if c.is_ascii() {
                        bytes.push(c as u8);
                    } else {
                        bytes.extend_from_slice(format!("&#{};", c as u32).as_bytes());
                    }
                }
                bytes
            }
        }
    }

    fn serialize(&self, out: &mut String) {
        out.push('<');
        out.push_str(&self.tag);
        for (key, value) in &self.attrib {
            out.push(' ');
            out.push_str(key);
            out.push_str("=\"");
            escape(out, value, true);
            out.push('"');
        }
        let text = self.text.as_deref().filter(|t| !t.is_empty());
        if text.is_some() || !self.children.is_empty() {
            out.push('>');
            if let Some(text) = text {
                escape(out, text, false);
            }
            for child in &self.children {
                child.serialize(out);
            }
            out.push_str("</");
            out.push_str(&self.tag);
            out.push('>');
        } else {
            out.push_str(" />");
        }
        if let Some(tail) = self.tail.as_deref().filter(|t| !t.is_empty()) {
            escape(out, tail, false);
        }
    }

    /// Indents the tree for printing, with `pad` for each level: the function `_indent` of the
    /// unit `ppxml`.
    pub fn indent(&mut self, pad: &str) {
        self.indent_at(pad, 0, false);
    }

    fn indent_at(&mut self, pad: &str, level: usize, more_siblings: bool) {
        fn blank(text: &Option<String>) -> bool {
            text.as_deref().map_or(true, |t| t.chars().all(is_space))
        }
        let mut indentation = String::from("\n");
        if level > 0 {
            indentation.push_str(&pad.repeat(level - 1));
        }
        let count = self.children.len();
        if count > 0 {
            if blank(&self.text) {
                let mut text = format!("{}{}", indentation, pad);
                if level > 0 {
                    text.push_str(pad);
                }
                self.text = Some(text);
            }
            for (k, child) in self.children.iter_mut().enumerate() {
                child.indent_at(pad, level + 1, k + 1 < count);
            }
        }
        if level > 0 && blank(&self.tail) {
            let mut tail = indentation;
            if more_siblings {
                tail.push_str(pad);
            }
            self.tail = Some(tail);
        }
    }
}

impl crate::extract::xmlpath::Node for Element {
    fn tag(&self) -> Option<&str> {
        Some(&self.tag)
    }

    fn index(&self) -> Option<usize> {
        self.index
    }

    fn attributes(&self) -> &[(String, String)] {
        &self.attrib
    }

    fn children(&self) -> &[Element] {
        &self.children
    }
}

/// The encodings that `Element::write` supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Ascii,
    Utf8,
}

/// `_escape_cdata` and `_escape_attrib` of ElementTree. References to undeclared entities are
/// written as they were in the document.
fn escape(out: &mut String, text: &str, attribute: bool) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\r' if attribute => out.push_str("&#13;"),
            '\n' if attribute => out.push_str("&#10;"),
            '\t' if attribute => out.push_str("&#09;"),
            ENTITY_OPEN => out.push('&'),
            ENTITY_CLOSE => out.push(';'),
            c => out.push(c),
        }
    }
}

/// Whether Python's `str.isspace` holds for the character.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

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
    is_name_start(c) || c.is_ascii_digit() || c == '-' || c == '.' || (!c.is_ascii() && (c.is_alphanumeric() || c == '\u{B7}' || ('\u{300}'..='\u{36F}').contains(&c)))
}

/// The encoding that the XML declaration names, as `ForgivingParse` looks for it.
fn declared_encoding(data: &[u8]) -> Option<String> {
    let mut pos = 0;
    while pos < data.len() && matches!(data[pos], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        pos += 1;
    }
    let rest = data[pos..].strip_prefix(b"<?xml")?;
    let end = rest.iter().position(|b| *b == b'>').unwrap_or(rest.len());
    let head = &rest[..end];
    let at = crate::structures::find(head, b"encoding=", 1)?;
    let mut value = &head[at + 9..];
    if value.first() == Some(&b'"') {
        value = &value[1..];
    }
    let length = value.iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'-' || **b == b'_').count();
    if length == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&value[..length]).to_ascii_lowercase())
}

/// The encoding that the XML declaration at the start of the document names, as the parser
/// reads it: the value can be in single or double quotes.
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

/// Whether the name is one of the usual single-byte encodings. The parser of the reference
/// implementation accepts every single-byte codec that Python has and no other one.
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

fn invalid_token() -> Error {
    Error::Value("not well-formed (invalid token)".into())
}

fn decode_utf16(data: &[u8], big: bool) -> Result<String> {
    if data.len() % 2 != 0 {
        return Err(invalid_token());
    }
    let units = data.chunks_exact(2).map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) });
    char::decode_utf16(units).collect::<std::result::Result<String, _>>().map_err(|_| invalid_token())
}

/// Decodes a document to text the way expat does. With `forgiving`, this includes the
/// re-encoding step of `ForgivingParse`: a document that is valid UTF-8 is then read as UTF-8
/// whatever its declaration says, if the declaration is written with double quotes.
fn decode(data: &[u8], forgiving: bool) -> Result<String> {
    for (mark, big) in [([0xFF, 0xFE], false), ([0xFE, 0xFF], true)] {
        if data.starts_with(&mark) {
            let text = decode_utf16(&data[2..], big)?;
            // A document in UTF-16 cannot declare another encoding.
            return match parser_encoding(text.as_bytes()).as_deref() {
                None | Some("utf-16" | "utf16") => Ok(text),
                Some(_) => Err(Error::Value("encoding specified in XML declaration is incorrect".into())),
            };
        }
    }
    let body = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    // The encoding that the parser reads from the declaration.
    let declared = parser_encoding(body);
    if let Ok(text) = std::str::from_utf8(body) {
        // `ForgivingParse` encodes a document that is UTF-8 with the encoding that it finds in
        // the declaration, so that the parser decodes it to the same text again.
        let reencoded = forgiving && declared_encoding(data).is_some();
        match declared.as_deref() {
            None | Some("utf-8" | "utf8") => return Ok(text.to_string()),
            Some("us-ascii" | "ascii") if !text.is_ascii() => return Err(invalid_token()),
            Some("utf-16" | "utf16") => {}
            Some(name) if !single_byte_codec(name) => {
                return Err(Error::Value(format!("unknown encoding: {}", name)));
            }
            Some(_) if reencoded || text.is_ascii() => return Ok(text.to_string()),
            Some(_) => {}
        }
    }
    match declared.as_deref() {
        None | Some("utf-8" | "utf8" | "us-ascii" | "ascii") => Err(invalid_token()),
        Some("iso-8859-1" | "latin1" | "latin-1" | "iso8859-1" | "l1") => Ok(body.iter().map(|b| *b as char).collect()),
        Some("windows-1252" | "cp1252") => Ok(body
            .iter()
            .map(|b| match b {
                0x80..=0x9F => WINDOWS_1252[(*b - 0x80) as usize],
                b => *b as char,
            })
            .collect()),
        Some("utf-16" | "utf16") => Err(Error::Value("encoding specified in XML declaration is incorrect".into())),
        // pyexpat gives expat the table of the Python codec; a byte that the codec does not
        // define is not well-formed.
        Some(other) if single_byte_codec(other) => match crate::pycodecs::charmap(other) {
            Some(map) => body.iter().map(|b| char::from_u32(map[*b as usize]).ok_or_else(invalid_token)).collect(),
            None => Err(Error::NotImplemented(format!("XML documents in the encoding {}", other))),
        },
        Some(other) => Err(Error::Value(format!("unknown encoding: {}", other))),
    }
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    /// Whether a reference to an entity that is not declared is accepted.
    forgiving: bool,
    /// Whether the document type declaration names an external subset.
    external: bool,
    /// Whether the XML declaration says that the document is standalone.
    standalone: bool,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn fail<T>(&self, message: &str) -> Result<T> {
        let before = &self.text[..self.pos.min(self.text.len())];
        let line = before.matches('\n').count() + 1;
        let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count());
        Err(Error::Value(format!("{}: line {}, column {}", message, line, column)))
    }

    fn skip_space(&mut self) -> bool {
        let start = self.pos;
        while let Some(c) = self.peek().filter(|c| is_xml_space(*c)) {
            self.pos += c.len_utf8();
        }
        self.pos > start
    }

    fn name(&mut self) -> Result<&'a str> {
        let start = self.pos;
        match self.peek() {
            Some(c) if is_name_start(c) => self.pos += c.len_utf8(),
            Some(_) => return self.fail("not well-formed (invalid token)"),
            None => return self.fail("unclosed token"),
        }
        while let Some(c) = self.peek().filter(|c| is_name_char(*c)) {
            self.pos += c.len_utf8();
        }
        Ok(&self.text[start..self.pos])
    }

    /// Skips to the given terminator and returns what was skipped.
    fn until(&mut self, terminator: &str, unclosed: &str) -> Result<&'a str> {
        match self.rest().find(terminator) {
            Some(at) => {
                let skipped = &self.rest()[..at];
                self.pos += at + terminator.len();
                Ok(skipped)
            }
            None => {
                self.pos = self.text.len();
                self.fail(unclosed)
            }
        }
    }

    /// Reads a reference behind the ampersand and adds what it stands for to `out`.
    fn reference(&mut self, out: &mut String, attribute: bool) -> Result<()> {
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
            if digits.is_empty() || self.peek() != Some(';') {
                return self.fail("not well-formed (invalid token)");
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
        if self.peek() != Some(';') {
            return self.fail("not well-formed (invalid token)");
        }
        self.pos += 1;
        match name {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            // Without the changes of `ForgivingParse`, the parser skips such a reference if the
            // entity could be declared in an external subset that it does not read.
            _ if !self.forgiving && self.external && !self.standalone => {}
            _ if !self.forgiving => {
                self.pos = start;
                return self.fail("undefined entity");
            }
            // An entity that is not declared is kept in text and dropped from attributes.
            _ if attribute => {}
            _ => {
                out.push(ENTITY_OPEN);
                out.push_str(name);
                out.push(ENTITY_CLOSE);
            }
        }
        Ok(())
    }

    fn attribute_value(&mut self) -> Result<String> {
        let quote = match self.peek() {
            Some(c @ ('"' | '\'')) => c,
            _ => return self.fail("not well-formed (invalid token)"),
        };
        self.pos += 1;
        let mut value = String::new();
        loop {
            let Some(c) = self.peek() else { return self.fail("unclosed token") };
            match c {
                c if c == quote => {
                    self.pos += 1;
                    return Ok(value);
                }
                '<' => return self.fail("not well-formed (invalid token)"),
                '&' => self.reference(&mut value, true)?,
                '\t' | '\n' | '\r' => {
                    value.push(' ');
                    self.pos += 1;
                }
                c if !is_xml_char(c) => return self.fail("not well-formed (invalid token)"),
                c => {
                    value.push(c);
                    self.pos += c.len_utf8();
                }
            }
        }
    }

    fn comment(&mut self) -> Result<()> {
        // The cursor is behind `<!--`.
        let start = self.pos;
        let body = self.until("--", "unclosed token")?;
        if body.chars().any(|c| !is_xml_char(c)) {
            self.pos = start;
            return self.fail("not well-formed (invalid token)");
        }
        if !self.rest().starts_with('>') {
            return self.fail("not well-formed (invalid token)");
        }
        self.pos += 1;
        Ok(())
    }

    fn instruction(&mut self) -> Result<()> {
        // The cursor is behind `<?`.
        let target = self.name()?;
        if target.eq_ignore_ascii_case("xml") {
            self.pos -= target.len() + 2;
            return self.fail("XML or text declaration not at start of entity");
        }
        if !self.rest().starts_with("?>") && !self.peek().is_some_and(is_xml_space) {
            return self.fail("not well-formed (invalid token)");
        }
        self.until("?>", "unclosed token")?;
        Ok(())
    }

    fn doctype(&mut self) -> Result<()> {
        // The cursor is behind `<!DOCTYPE`.
        if !self.skip_space() {
            return self.fail("syntax error");
        }
        self.name()?;
        self.skip_space();
        if self.rest().starts_with("SYSTEM") || self.rest().starts_with("PUBLIC") {
            self.external = true;
        }
        loop {
            let Some(c) = self.peek() else { return self.fail("unclosed token") };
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

    fn internal_subset(&mut self) -> Result<()> {
        loop {
            let rest = self.rest();
            let Some(c) = rest.chars().next() else { return self.fail("unclosed token") };
            if rest.starts_with("<!--") {
                self.pos += 4;
                self.comment()?;
            } else if rest.starts_with("<?") {
                self.pos += 2;
                self.until("?>", "unclosed token")?;
            } else if rest.starts_with("<!ENTITY") {
                // The reference implementation parses with defusedxml, which refuses entities.
                return Err(Error::Value("EntitiesForbidden: the document declares an entity".into()));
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

    /// Comments, instructions and whitespace outside of the root element.
    fn misc(&mut self, doctype_allowed: bool) -> Result<()> {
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
            } else {
                return Ok(());
            }
        }
    }

    fn document(&mut self) -> Result<Element> {
        if self.rest().starts_with('\u{FEFF}') {
            self.pos += 3;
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
            return self.fail("no element found");
        }
        if !self.rest().starts_with('<') {
            return self.fail("syntax error");
        }
        let root = self.element()?;
        self.misc(false)?;
        if self.pos < self.text.len() {
            return self.fail("junk after document element");
        }
        Ok(root)
    }

    /// Parses the element whose start tag is at the cursor. The tree is built without
    /// recursion, so that deeply nested documents do not exhaust the stack.
    fn element(&mut self) -> Result<Element> {
        let mut stack: Vec<Element> = Vec::new();
        // The text that was read since the last tag, and whether it follows an end tag.
        let mut data = String::new();
        let mut after_end = false;
        fn flush(stack: &mut [Element], data: &mut String, after_end: bool) {
            if data.is_empty() {
                return;
            }
            let text = std::mem::take(data);
            let Some(top) = stack.last_mut() else { return };
            if after_end {
                if let Some(last) = top.children.last_mut() {
                    last.tail = Some(text);
                }
            } else {
                top.text = Some(text);
            }
        }
        loop {
            let rest = self.rest();
            let Some(c) = rest.chars().next() else {
                return self.fail(if stack.is_empty() { "no element found" } else { "unclosed token" });
            };
            if c != '<' {
                match c {
                    '&' => self.reference(&mut data, false)?,
                    ']' if rest.starts_with("]]>") => return self.fail("not well-formed (invalid token)"),
                    c if !is_xml_char(c) => return self.fail("not well-formed (invalid token)"),
                    c => {
                        data.push(c);
                        self.pos += c.len_utf8();
                    }
                }
                continue;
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
                    return self.fail("not well-formed (invalid token)");
                }
                data.push_str(body);
            } else if rest.starts_with("<?") {
                self.pos += 2;
                self.instruction()?;
            } else if rest.starts_with("</") {
                self.pos += 2;
                let at = self.pos;
                let name = self.name()?;
                self.skip_space();
                if self.peek() != Some('>') {
                    return self.fail("not well-formed (invalid token)");
                }
                self.pos += 1;
                flush(&mut stack, &mut data, after_end);
                let Some(element) = stack.pop() else { return self.fail("syntax error") };
                if element.tag != name {
                    self.pos = at;
                    return self.fail("mismatched tag");
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => return Ok(element),
                }
                after_end = true;
            } else {
                self.pos += 1;
                let name = self.name()?;
                let mut element = Element::new(name);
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
                        Some(_) if spaced => {
                            let at = self.pos;
                            let key = self.name()?;
                            self.skip_space();
                            if self.peek() != Some('=') {
                                return self.fail("not well-formed (invalid token)");
                            }
                            self.pos += 1;
                            self.skip_space();
                            let value = self.attribute_value()?;
                            if element.attrib.iter().any(|(k, _)| k == key) {
                                self.pos = at;
                                return self.fail("duplicate attribute");
                            }
                            element.attrib.push((key.to_string(), value));
                        }
                        Some(_) => return self.fail("not well-formed (invalid token)"),
                        None => return self.fail("unclosed token"),
                    }
                };
                flush(&mut stack, &mut data, after_end);
                if closed {
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(element),
                        None => return Ok(element),
                    }
                    after_end = true;
                } else {
                    stack.push(element);
                    after_end = false;
                }
            }
        }
    }
}

/// Parses a document and returns its root element: `ForgivingParse(data).getroot()`.
pub fn forgiving_parse(data: &[u8]) -> Result<Element> {
    parse_document(data, true)
}

/// Parses a document like expat does without the changes of `ForgivingParse`, which is what
/// other users of expat in the standard library of Python get, such as `plistlib`: the text is
/// decoded as the declaration says, and a reference to an undeclared entity is an error. A
/// declaration of an entity is refused in both modes.
pub fn strict_parse(data: &[u8]) -> Result<Element> {
    parse_document(data, false)
}

fn parse_document(data: &[u8], forgiving: bool) -> Result<Element> {
    let text = decode(data, forgiving)?;
    // The parser reads line ends as single line feeds.
    let text = if text.contains('\r') { text.replace("\r\n", "\n").replace('\r', "\n") } else { text };
    if text.contains([ENTITY_OPEN, ENTITY_CLOSE]) {
        return Err(invalid_token());
    }
    Parser { text: &text, pos: 0, forgiving, external: false, standalone: false }.document()
}

/// Parses a document and numbers the elements that share their tag with a sibling: the
/// function `refinery.lib.xml.parse`.
pub fn parse(data: &[u8]) -> Result<Element> {
    let mut root = forgiving_parse(data)?;
    root.reindex();
    Ok(root)
}

/// Formats a document with the given number of spaces for each level, optionally with an XML
/// declaration: what the unit `ppxml` does. `None` if the data cannot be parsed as XML, in which
/// case that unit returns its input.
pub fn pretty(data: &[u8], indent: usize, header: bool) -> Option<Vec<u8>> {
    let mut root = forgiving_parse(data).ok()?;
    root.indent(&" ".repeat(indent));
    Some(root.write(Encoding::Utf8, header))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_tail() {
        let root = forgiving_parse(b"<a x='1'>t<b/>u<c>v</c>w</a>").unwrap();
        assert_eq!(root.text.as_deref(), Some("t"));
        assert_eq!(root.children[0].tail.as_deref(), Some("u"));
        assert_eq!(root.children[1].text.as_deref(), Some("v"));
        assert_eq!(root.children[1].tail.as_deref(), Some("w"));
        assert_eq!(root.write(Encoding::Ascii, false), b"<a x=\"1\">t<b />u<c>v</c>w</a>");
    }

    #[test]
    fn errors() {
        for bad in ["", "<a>", "<a></b>", "<a/><b/>", "<a x=1/>", "<a x='1' x='2'/>", "x<a/>", "<a>&#0;</a>"] {
            assert!(forgiving_parse(bad.as_bytes()).is_err(), "{}", bad);
        }
    }
}
