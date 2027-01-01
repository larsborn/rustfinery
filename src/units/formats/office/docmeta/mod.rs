//! Unit `docmeta`.
#![cfg(any(not(office_only), office_doc))]
//!
//! A port of `refinery.units.formats.office.docmeta`: the metadata of OLE, OOXML and
//! OpenDocument files, Access databases, PDF and RTF documents as JSON.
//!
//! Not ported: PDF documents, whose metadata the reference reads with `pymupdf` (a full PDF
//! library); for such input the unit reports that it is not implemented. Access databases and
//! RTF documents need the areas `office_mdb` and `office_rtf` (`AccessDatabase`, `RtfInfoParser`);
//! a build without them reports that these are not implemented.

mod isodate;

use num_bigint::BigInt;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{read_part, read_parts, table};
use crate::id::{buffer_contains, get_microsoft_format, get_office_xml_type, Fmt};
use crate::json::{dict_set, Json};
use crate::ole::file::{OleFile, PropValue};
use crate::unit::{Out, Unit};
use crate::units::formats::office::xtdoc::XtDoc;
use crate::xml::Element;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Access,
    Ole,
    Ooxml,
    OpenDocument,
    Pdf,
    Rtf,
}

/// Python's `bytes.isspace` for one byte, which is what `\s` matches in a bytes pattern.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

/// `re.match(BR'\s{0,500}\{\\rtf', data[:505])`
fn is_rtf(data: &[u8]) -> bool {
    let data = &data[..data.len().min(505)];
    let spaces = data.iter().take(500).take_while(|b| is_space(**b)).count();
    data[spaces..].starts_with(b"{\\rtf")
}

/// `docmeta._classify`
fn classify(data: &[u8]) -> Option<Kind> {
    if data.len() >= 19 && data[..4] == [0, 1, 0, 0] && (&data[4..19] == b"Standard ACE DB" || &data[4..19] == b"Standard Jet DB") {
        return Some(Kind::Access);
    }
    if data.starts_with(b"%PDF-") {
        return Some(Kind::Pdf);
    }
    if is_rtf(data) {
        return Some(Kind::Rtf);
    }
    if data.starts_with(b"PK") {
        if matches!(get_office_xml_type(data), Some(Fmt::DOCX | Fmt::XLSX | Fmt::PPTX)) {
            return Some(Kind::Ooxml);
        }
        if buffer_contains(data, b"vnd.oasis.opendocument") {
            return Some(Kind::OpenDocument);
        }
        return None;
    }
    if matches!(get_microsoft_format(data), Some(Fmt::DOC | Fmt::XLS | Fmt::PPT | Fmt::CFF)) {
        return Some(Kind::Ole);
    }
    None
}

/// `_interpret`: digits become an integer, `true` and `false` a boolean, a date in ISO format
/// a date. Python's `int` fails for digits that are not decimal and for more than 4300 digits.
fn interpret(value: &str) -> Result<Json> {
    if !value.is_empty() && value.chars().all(isodate::is_digit) {
        let mut digits = String::with_capacity(value.len());
        for c in value.chars() {
            let Some(digit) = isodate::decimal_value(c) else {
                return Err(Error::Value(format!("invalid literal for int() with base 10: '{}'", value)));
            };
            digits.push(char::from(b'0' + digit as u8));
        }
        if digits.len() > 4300 {
            return Err(Error::Value("Exceeds the limit (4300 digits) for integer string conversion".into()));
        }
        if let Ok(number) = digits.parse::<BigInt>() {
            return Ok(Json::Int(number));
        }
    }
    match value.to_lowercase().as_str() {
        "false" => return Ok(Json::Bool(false)),
        "true" => return Ok(Json::Bool(true)),
        _ => {}
    }
    Ok(match isodate::isodate(value) {
        Some(date) => Json::Str(date),
        None => Json::Str(value.to_string()),
    })
}

/// Python's `str.strip()`.
fn py_strip(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

/// A property value as `refinery.lib.json` writes it.
fn prop_json(value: &PropValue) -> Result<Json> {
    Ok(match value {
        PropValue::Int(i) => Json::Int(BigInt::from(*i)),
        PropValue::Float(f) => Json::Float(*f),
        PropValue::Bool(b) => Json::Bool(*b),
        PropValue::Str(s) => Json::Str(s.clone()),
        PropValue::Time(t) => {
            let mut text = t.isoformat(' ');
            // `isoformat(' ', 'seconds')` has no fraction of a second.
            if let Some(dot) = text.find('.') {
                text.replace_range(dot..dot + 7, "");
            }
            Json::Str(text)
        }
        PropValue::Blob(_) => {
            return Err(Error::Type("Object of type memoryview is not JSON serializable".into()));
        }
        PropValue::List(items) => Json::Array(
            items
                .iter()
                .map(|item| match item {
                    Some(item) => prop_json(item),
                    None => Ok(Json::Null),
                })
                .collect::<Result<_>>()?,
        ),
    })
}

/// The arguments with which a fresh extractor runs: Python creates it with its defaults.
fn fresh(args: &Args) -> Args {
    let mut fresh = args.clone();
    fresh.generic.lenient = 0;
    fresh
}

/// Extract metadata from documents.
#[derive(Default)]
pub struct DocMeta;

impl DocMeta {
    fn json(&self, data: &[u8], args: &Args) -> Result<Option<Json>> {
        let Some(kind) = classify(data) else { return Ok(None) };
        match kind {
            Kind::Access => json_access(data),
            Kind::Ole => json_ole(data),
            Kind::Ooxml => json_ooxml(data, args),
            Kind::OpenDocument => json_opendocument(data, args),
            Kind::Pdf => Err(Error::NotImplemented("docmeta: PDF metadata (the reference uses pymupdf)".into())),
            Kind::Rtf => json_rtf(data),
        }
    }
}

/// `_json_access`
#[cfg(any(not(office_only), office_mdb))]
fn json_access(data: &[u8]) -> Result<Option<Json>> {
    use crate::ole::access::AccessDatabase;
    let meta = AccessDatabase::new(data)?.metadata();
    let date = |d: &Option<crate::ole::access::AccessDate>| match d {
        Some(d) => Json::Str(d.isoformat_seconds(' ')),
        None => Json::Null,
    };
    let mut out = vec![
        ("Engine".to_string(), Json::Str(meta.engine.clone())),
        ("Created".to_string(), date(&meta.created)),
        ("Updated".to_string(), date(&meta.updated)),
    ];
    let list = |items: &[String]| Json::Array(items.iter().map(|s| Json::Str(s.clone())).collect());
    if !meta.import_export_paths.is_empty() {
        out.push(("ImportExportPaths".to_string(), list(&meta.import_export_paths)));
    }
    if !meta.vba_profile_paths.is_empty() {
        out.push(("VBAProfilePaths".to_string(), list(&meta.vba_profile_paths)));
    }
    Ok(Some(Json::Object(out)))
}

#[cfg(not(any(not(office_only), office_mdb)))]
fn json_access(_data: &[u8]) -> Result<Option<Json>> {
    Err(Error::NotImplemented("docmeta: Access databases (needs the area office_mdb)".into()))
}

/// `_json_rtf`
#[cfg(any(not(office_only), office_rtf))]
fn json_rtf(data: &[u8]) -> Result<Option<Json>> {
    use crate::ole::rtf::{InfoValue, RtfInfoParser};
    let info = RtfInfoParser::new(data).info;
    if info.is_empty() {
        return Ok(None);
    }
    let items = info
        .into_iter()
        .map(|(name, value)| {
            let value = match value {
                InfoValue::Text(text) => Json::Str(text),
                InfoValue::Date(date) => Json::Str(date.isoformat()),
                InfoValue::Int(number) => Json::int(number),
            };
            (name, value)
        })
        .collect();
    Ok(Some(Json::Object(items)))
}

#[cfg(not(any(not(office_only), office_rtf)))]
fn json_rtf(_data: &[u8]) -> Result<Option<Json>> {
    Err(Error::NotImplemented("docmeta: RTF documents (needs the area office_rtf)".into()))
}

/// `_json_ole`
fn json_ole(data: &[u8]) -> Result<Option<Json>> {
    let ole = OleFile::new(data)?;
    let mut meta: Vec<(String, Json)> = Vec::new();
    for (name, value) in ole.get_metadata().dump() {
        if matches!(name, "codepage" | "codepage_doc" | "thumbnail") {
            continue;
        }
        meta.push((name.to_string(), prop_json(&value)?));
    }
    Ok((!meta.is_empty()).then_some(Json::Object(meta)))
}

/// `dom = dom.children[0]` until the tag matches; Python fails with an `IndexError` for a node
/// without children.
fn descend<'e>(mut dom: &'e Element, matches: impl Fn(&str) -> bool) -> Result<&'e Element> {
    while !matches(&dom.tag) {
        dom = dom.children.first().ok_or_else(|| Error::Index("list index out of range".into()))?;
    }
    Ok(dom)
}

/// `_json_ooxml`
fn json_ooxml(data: &[u8], args: &Args) -> Result<Option<Json>> {
    let props = [("app", "docProps/app.xml"), ("core", "docProps/core.xml"), ("custom", "docProps/custom.xml")];
    let paths: Vec<&str> = props.iter().map(|(_, path)| *path).collect();
    let pages = read_parts(&mut XtDoc, data, &fresh(args), &paths)?;
    let mut result: Vec<(String, Json)> = Vec::new();
    for ((prop, _path), page) in props.iter().zip(pages) {
        let Some(page) = page else { continue };
        let dom = crate::xml::parse(&page)?;
        let mut contents: Vec<(String, String)> = Vec::new();
        match *prop {
            "custom" => {
                let dom = descend(&dom, |tag| tag.to_lowercase() == "properties")?;
                for node in &dom.children {
                    if node.tag.to_lowercase() != "property" || node.children.len() != 1 {
                        return Err(Error::Value("AssertionError".into()));
                    }
                    let content = node.children[0].content();
                    let name = node.attribute("name").ok_or_else(|| Error::Key("'name'".into()))?;
                    dict_set(&mut contents, name.to_string(), py_strip(&content).to_string());
                }
            }
            "app" => {
                let dom = descend(&dom, |tag| tag.to_lowercase() == "properties")?;
                for node in &dom.children {
                    let content = node.content();
                    if content.is_empty() {
                        continue;
                    }
                    dict_set(&mut contents, node.tag.clone(), content);
                }
            }
            _ => {
                let dom = descend(&dom, |tag| tag.to_lowercase() == "cp:coreproperties")?;
                for node in &dom.children {
                    let Some((_, name)) = node.tag.split_once(':') else { continue };
                    if name.is_empty() {
                        continue;
                    }
                    let content = node.content();
                    if content.is_empty() {
                        continue;
                    }
                    dict_set(&mut contents, name.to_string(), content);
                }
            }
        }
        let contents = contents.into_iter().map(|(name, value)| Ok((name, interpret(&value)?))).collect::<Result<_>>()?;
        dict_set(&mut result, prop.to_string(), Json::Object(contents));
    }
    Ok(Some(Json::Object(result)))
}

/// `_json_opendocument`
#[cfg(feature = "formats-archive")]
fn json_opendocument(data: &[u8], args: &Args) -> Result<Option<Json>> {
    use crate::units::formats::archive::xtzip::XtZip;
    let meta = read_part(&mut XtZip::default(), data, &fresh(args), "meta.xml")?;
    let Some(meta) = meta.filter(|m| !m.is_empty()) else { return Ok(None) };
    let root = crate::xml::parse(&meta)?;
    let mut dom = &root;
    let base = |tag: &str| tag.rsplit(':').next().unwrap_or("").to_lowercase();
    while base(&dom.tag) != "document-meta" {
        let Some(first) = dom.children.first() else { return Ok(None) };
        dom = first;
    }
    let mut contents: Vec<(String, Json)> = Vec::new();
    for wrapper in &dom.children {
        if base(&wrapper.tag) != "meta" {
            continue;
        }
        for node in &wrapper.children {
            let name = node.tag.split_once(':').map(|(_, n)| n).unwrap_or("");
            let content = node.content();
            if !content.is_empty() {
                let key = if name.is_empty() { node.tag.clone() } else { name.to_string() };
                dict_set(&mut contents, key, interpret(py_strip(&content))?);
            } else {
                for (key, value) in &node.attrib {
                    let subname = key.split_once(':').map(|(_, n)| n).unwrap_or("");
                    let key = if subname.is_empty() { key.clone() } else { subname.to_string() };
                    dict_set(&mut contents, key, interpret(value)?);
                }
            }
        }
    }
    if contents.is_empty() {
        return Ok(None);
    }
    Ok(Some(Json::Object(vec![("meta".to_string(), Json::Object(contents))])))
}

#[cfg(not(feature = "formats-archive"))]
fn json_opendocument(_data: &[u8], _args: &Args) -> Result<Option<Json>> {
    Err(Error::NotImplemented("docmeta: OpenDocument needs the feature formats-archive".into()))
}

impl Unit for DocMeta {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let parsed = self.json(&data.data, args)?;
        table::emit(args, parsed.as_ref(), out);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(classify(data).is_some())
    }
}
