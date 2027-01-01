//! Unit `doctxt`.
#![cfg(any(not(office_only), office_doc))]
//!
//! A port of `refinery.units.formats.office.doctxt`: the text body of Word documents in the
//! legacy OLE format, of DOCX and of OpenDocument text files.
//!
//! The reference parses the XML of DOCX and ODT files with `defusedxml.ElementTree`, which
//! resolves namespaces. Here the document is read with `crate::xml::strict_parse`, which keeps
//! the prefixes, and the namespaces are resolved afterwards.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::read_part;
use crate::ole::file::{OleFile, OleFileLike};
use crate::structures::StructReader;
use crate::unit::{Out, Unit};
use crate::xml::Element;

const W_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const TEXT_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";
const OFFICE_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";

/// An element whose tag is resolved to a namespace and a local name, as ElementTree has it.
struct Node<'e> {
    ns: String,
    local: String,
    element: &'e Element,
    children: Vec<Node<'e>>,
}

impl Node<'_> {
    fn is(&self, ns: &str, local: &str) -> bool {
        self.ns == ns && self.local == local
    }

    fn tag(&self) -> String {
        if self.ns.is_empty() {
            self.local.clone()
        } else {
            format!("{{{}}}{}", self.ns, self.local)
        }
    }

    /// `Element.iter(tag)`: this node and all nodes below it in document order.
    fn iter<'s>(&'s self, ns: &str, local: &str, out: &mut Vec<&'s Node<'s>>) {
        if self.is(ns, local) {
            out.push(self);
        }
        for child in &self.children {
            child.iter(ns, local, out);
        }
    }
}

/// Resolves the namespace prefixes of the tree as expat does with namespace processing.
fn resolve<'e>(element: &'e Element, scope: &[(String, String)]) -> Result<Node<'e>> {
    let mut scope = scope.to_vec();
    for (key, value) in &element.attrib {
        if key == "xmlns" {
            scope.push((String::new(), value.clone()));
        } else if let Some(prefix) = key.strip_prefix("xmlns:") {
            if value.is_empty() {
                return Err(Error::Value("unbound prefix".into()));
            }
            scope.push((prefix.to_string(), value.clone()));
        }
    }
    let lookup = |prefix: &str| scope.iter().rev().find(|(p, _)| p == prefix).map(|(_, uri)| uri.clone());
    let (ns, local) = match element.tag.split_once(':') {
        Some((prefix, local)) => match lookup(prefix) {
            Some(uri) => (uri, local.to_string()),
            None => return Err(Error::Value("unbound prefix".into())),
        },
        None => (lookup("").unwrap_or_default(), element.tag.clone()),
    };
    for (key, _) in &element.attrib {
        if let Some((prefix, _)) = key.split_once(':') {
            if prefix != "xmlns" && prefix != "xml" && lookup(prefix).is_none() {
                return Err(Error::Value("unbound prefix".into()));
            }
        }
    }
    let children = element.children.iter().map(|child| resolve(child, &scope)).collect::<Result<_>>()?;
    Ok(Node { ns, local, element, children })
}

/// `defusedxml.ElementTree.XML`
fn parse_xml(data: &[u8]) -> Result<(Element, Vec<(String, String)>)> {
    let root = crate::xml::strict_parse(data)?;
    Ok((root, vec![("xml".to_string(), "http://www.w3.org/XML/1998/namespace".to_string())]))
}

/// `codecs.decode(raw, 'utf16')`: a byte order mark selects the byte order, which is little
/// endian otherwise; strict.
fn decode_utf16(raw: &[u8]) -> Result<String> {
    let (big, body) = if raw.starts_with(b"\xFF\xFE") {
        (false, &raw[2..])
    } else if raw.starts_with(b"\xFE\xFF") {
        (true, &raw[2..])
    } else {
        (false, raw)
    };
    if body.len() % 2 != 0 {
        return Err(Error::Value("'utf-16' codec can't decode byte: truncated data".into()));
    }
    let units = body.chunks_exact(2).map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) });
    char::decode_utf16(units)
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| Error::Value("'utf-16' codec can't decode bytes: illegal encoding".into()))
}

/// `codecs.decode(raw, 'cp1252')`, strict.
fn decode_cp1252(raw: &[u8]) -> Result<String> {
    match crate::ole::text::decode(raw, "cp1252") {
        Some(text) if !text.contains('\u{FFFD}') => Ok(text),
        _ => Err(Error::Value("'charmap' codec can't decode byte".into())),
    }
}

/// Python's `doc[start:end]` for a start that is not negative.
fn py_slice(data: &[u8], start: i64, end: i64) -> &[u8] {
    let len = data.len() as i64;
    let clamp = |k: i64| if k < 0 { (len + k).max(0) } else { k.min(len) };
    let (start, end) = (clamp(start), clamp(end));
    if start >= end {
        &[]
    } else {
        &data[start as usize..end as usize]
    }
}

fn load_piece_table(table: &[u8]) -> Result<Option<&[u8]>> {
    let mut reader = StructReader::new(table);
    while !reader.eof() {
        let entry_type = reader.u8()?;
        if entry_type == 1 {
            let skip = reader.u8()?;
            reader.seekrel(skip as i64);
            continue;
        }
        if entry_type == 2 {
            let length = reader.u32()? as usize;
            return Ok(Some(reader.read(Some(length))));
        }
        return Err(Error::Value(format!("Unsupported table entry type value 0x{:X}.", entry_type)));
    }
    Ok(None)
}

fn get_text(doc: &[u8], piece_table: &[u8]) -> Result<String> {
    let piece_count = 1 + (piece_table.len() as i64 - 4).div_euclid(12);
    let mut reader = StructReader::new(piece_table);
    let mut positions = Vec::new();
    for _ in 0..piece_count.max(0) {
        positions.push(reader.u32()? as i64);
    }
    let mut text = String::new();
    for i in 0..(piece_count - 1).max(0) as usize {
        let (cp_start, cp_end) = (positions[i], positions[i + 1]);
        let record = reader.read_exactly(8)?;
        let fc_value = u32::from_le_bytes([record[2], record[3], record[4], record[5]]) as i64;
        let is_ansi = (fc_value >> 30) & 1 == 1;
        let mut fc = fc_value & 0xBFFF_FFFF;
        let mut cb = cp_end - cp_start;
        let decoded = if is_ansi {
            fc /= 2;
            decode_cp1252(py_slice(doc, fc, fc + cb))?
        } else {
            cb *= 2;
            decode_utf16(py_slice(doc, fc, fc + cb))?
        };
        text.push_str(&decoded.replace('\r', "\n"));
    }
    Ok(text)
}

fn extract_ole(data: &[u8]) -> Result<String> {
    let ole = OleFile::new(data)?;
    let doc = ole.openstream("WordDocument")?;
    let flags = *doc.get(11).ok_or_else(|| Error::Index("index out of range".into()))?;
    let table_name = format!("{}Table", (flags >> 1) & 1);
    let mut reader = StructReader::new(&doc);
    reader.seekset(0x1A2);
    let offset = reader.u32()? as i64;
    let length = reader.u32()? as usize;
    let stream = ole.openstream(&table_name)?;
    let mut reader = StructReader::new(&stream);
    reader.seekset(offset);
    let table = reader.read(Some(length));
    match load_piece_table(table)? {
        Some(piece_table) => get_text(&doc, piece_table),
        None => Err(Error::Type("object of type 'NoneType' has no len()".into())),
    }
}

/// The arguments of the fresh `xtzip` unit that the reference creates.
fn fresh(args: &Args) -> Args {
    let mut fresh = args.clone();
    fresh.generic.lenient = 0;
    fresh
}

#[cfg(feature = "formats-archive")]
fn zip_part(data: &[u8], args: &Args, name: &str) -> Result<Option<Vec<u8>>> {
    use crate::units::formats::archive::xtzip::XtZip;
    read_part(&mut XtZip::default(), data, &fresh(args), name)
}

#[cfg(not(feature = "formats-archive"))]
fn zip_part(_data: &[u8], _args: &Args, _name: &str) -> Result<Option<Vec<u8>>> {
    Err(Error::NotImplemented("doctxt: zip input needs the feature formats-archive".into()))
}

fn extract_docx(data: &[u8], args: &Args) -> Result<String> {
    let chunk = zip_part(data, args, "word/document.xml")?;
    let Some(chunk) = chunk.filter(|c| !c.is_empty()) else {
        return Err(Error::Value("No document.xml file found.".into()));
    };
    let (root, scope) = parse_xml(&chunk)?;
    let root = resolve(&root, &scope)?;
    let mut paragraphs = Vec::new();
    root.iter(W_NS, "p", &mut paragraphs);
    let mut output = String::new();
    for (index, paragraph) in paragraphs.iter().enumerate() {
        if index > 0 {
            output.push('\n');
        }
        let mut texts = Vec::new();
        paragraph.iter(W_NS, "t", &mut texts);
        for node in texts {
            if let Some(text) = &node.element.text {
                output.push_str(text);
            }
        }
    }
    Ok(output)
}

fn extract_odt_text(node: &Node, args: &Args, out: &mut String) {
    for element in &node.children {
        let text = element.element.text.as_deref().unwrap_or("");
        let tail = element.element.tail.as_deref().unwrap_or("");
        let paragraph = element.is(TEXT_NS, "p");
        if paragraph || element.is(TEXT_NS, "span") {
            out.push_str(text);
        } else if element.is(TEXT_NS, "s") {
            out.push(' ');
        } else {
            args.log_debug(format!("unknown tag: {}", element.tag()));
        }
        extract_odt_text(element, args, out);
        out.push_str(tail);
        if paragraph {
            out.push('\n');
        }
    }
}

fn extract_odt(data: &[u8], args: &Args) -> Result<String> {
    let Some(content) = zip_part(data, args, "content.xml")? else {
        return Err(Error::Value("found no text".into()));
    };
    let (root, scope) = parse_xml(&content)?;
    let root = resolve(&root, &scope)?;
    let none = || Error::Value("'NoneType' object has no attribute 'find'".into());
    let body = root.children.iter().find(|c| c.is(OFFICE_NS, "body")).ok_or_else(none)?;
    let text = body.children.iter().find(|c| c.is(OFFICE_NS, "text")).ok_or_else(none)?;
    let mut out = String::new();
    extract_odt_text(text, args, &mut out);
    Ok(out)
}

/// Extracts the text body from Word documents.
#[derive(Default)]
pub struct DocTxt;

#[derive(Clone, Copy, PartialEq)]
enum Extractor {
    Doc,
    Docx,
    Odt,
}

impl Unit for DocTxt {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut order = vec![Extractor::Doc, Extractor::Docx, Extractor::Odt];
        if data.starts_with(b"PK") {
            args.log_debug("document contains zip file signature, likely a odt or docx file");
            order = vec![Extractor::Docx, Extractor::Odt, Extractor::Doc];
            let mimetype = zip_part(data, args, "mimetype")?;
            if mimetype.is_some_and(|m| crate::structures::find(&m, b"opendocument", 0).is_some()) {
                args.log_debug("odt signature detected");
                order = vec![Extractor::Odt, Extractor::Docx, Extractor::Doc];
            }
        }
        for extractor in order {
            let name = match extractor {
                Extractor::Doc => "doc",
                Extractor::Docx => "docx",
                Extractor::Odt => "odt",
            };
            args.log_debug(format!("trying to extract as {}", name));
            let result = match extractor {
                Extractor::Doc => extract_ole(data),
                Extractor::Docx => extract_docx(data, args),
                Extractor::Odt => extract_odt(data, args),
            };
            match result {
                Ok(text) => {
                    out.emit(text.into_bytes());
                    return Ok(());
                }
                Err(error @ Error::NotImplemented(_)) => return Err(error),
                Err(error) => {
                    args.log_info(format!("failed extractring as {}: {}", name, error));
                }
            }
        }
        Err(Error::Value(
            "All extractors failed, the input data is not recognized as any known document format.".into(),
        ))
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if crate::id::is_likely_doc(data) {
            Some(true)
        } else {
            None
        }
    }
}
