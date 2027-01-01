//! The containers of compound files that may hold VBA projects: `vba_containers` and the
//! functions that it tries in turn.

use std::rc::Rc;

use super::zipfile::{Exc, ZipFile};
use crate::error::{Error, Result};
use crate::id::buffer_contains;
use crate::ole::file::{OleFile, OleFileLike, MAGIC as OLE_MAGIC};
use crate::xml::Element;

const NAMESPACE_WORD2003: &str = "http://schemas.microsoft.com/office/word/2003/wordml";
const NAMESPACE_FLATOPC: &str = "http://schemas.microsoft.com/office/2006/xmlPackage";
const CTYPE_VBAPROJECT: &str = "application/vnd.ms-office.vbaProject";
const MSO_ACTIVEMIME_HEADER: &[u8] = b"ActiveMime";

/// `FileOpenError`: the input is none of the supported containers.
#[derive(Debug)]
pub struct FileOpenError;

/// Why `vba_containers` found nothing.
pub enum ContainerError {
    /// `FileOpenError`
    NotSupported,
    /// An error that Python raises from `vba_containers` (reading an Access database).
    Error(Error),
}

type Opener<'a> = Box<dyn Fn() -> Result<Rc<dyn OleFileLike>> + 'a>;

/// `VBAContainer`: a compound file of the input; `part` is `None` for the input itself. The
/// compound file is read when `open` is called.
pub struct VBAContainer<'a> {
    pub part: Option<String>,
    pub open: Opener<'a>,
}

fn open_ole(data: &[u8]) -> Result<Rc<dyn OleFileLike>> {
    Ok(Rc::new(OleFile::new(data)?))
}

fn exc(error: Exc) -> Error {
    match error {
        Exc::BadZip(m) | Exc::Runtime(m) | Exc::Other(m) => Error::Value(m),
    }
}

/// `_is_mso_file`
pub(crate) fn is_mso_file(data: &[u8]) -> bool {
    data.starts_with(MSO_ACTIVEMIME_HEADER)
}

/// `zlib.decompress`: a complete zlib stream; data after its end is ignored.
fn zlib_decompress(data: &[u8]) -> Option<Vec<u8>> {
    miniz_oxide::inflate::decompress_to_vec_zlib(data).ok()
}

/// `_mso_file_extract`: the compound file inside an ActiveMime container.
pub(crate) fn mso_file_extract(data: &[u8]) -> Result<Vec<u8>> {
    let mut offsets: Vec<usize> = Vec::new();
    if data.len() >= 0x20 {
        offsets.push(u16::from_le_bytes([data[0x1E], data[0x1F]]) as usize + 46);
    }
    offsets.extend([0x32, 0x22A]);
    for start in offsets {
        if let Some(out) = zlib_decompress(data.get(start..).unwrap_or(&[])) {
            return Ok(out);
        }
    }
    for start in 0..data.len() {
        if data[start] == 0x78 {
            if let Some(out) = zlib_decompress(&data[start..]) {
                return Ok(out);
            }
        }
    }
    Err(Error::Value("unable to decompress data from MSO/ActiveMime file".into()))
}

/// The position of the first match of a byte string, ignoring ASCII case: `re.search(b'(?i)...')`.
fn find_caseless(data: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > data.len() {
        return None;
    }
    (0..=data.len() - needle.len()).find(|&k| data[k..k + needle.len()].eq_ignore_ascii_case(needle))
}

/// `_is_mhtml`
pub(crate) fn is_mhtml(data: &[u8]) -> bool {
    let Some(mime) = find_caseless(data, b"mime") else { return false };
    let Some(version) = find_caseless(data, b"version") else { return false };
    if find_caseless(data, b"multipart").is_none() {
        return false;
    }
    (version as i64 - mime as i64).abs() < 20
}

#[cfg(any(not(office_only), office_mdb))]
fn is_access_database(data: &[u8]) -> bool {
    crate::ole::access::is_access_database(data)
}

#[cfg(not(any(not(office_only), office_mdb)))]
fn is_access_database(_data: &[u8]) -> bool {
    false
}

/// `is_vba_container`
pub fn is_vba_container(data: &[u8]) -> bool {
    if data.starts_with(&OLE_MAGIC) || is_access_database(data) {
        return true;
    }
    if data.starts_with(b"PK") {
        return buffer_contains(data, b"[Content_Types].xml");
    }
    if buffer_contains(data, NAMESPACE_WORD2003.as_bytes()) || buffer_contains(data, NAMESPACE_FLATOPC.as_bytes()) {
        return true;
    }
    is_mhtml(data)
}

fn ole_containers(data: &[u8]) -> Vec<VBAContainer<'_>> {
    if !data.starts_with(&OLE_MAGIC) {
        return Vec::new();
    }
    vec![VBAContainer { part: None, open: Box::new(move || open_ole(data)) }]
}

fn zip_containers(data: &[u8]) -> Vec<VBAContainer<'_>> {
    if !data.starts_with(b"PK") {
        return Vec::new();
    }
    let Ok(archive) = ZipFile::new(data) else { return Vec::new() };
    let archive = Rc::new(archive);
    let mut containers = Vec::new();
    for index in 0..archive.infos.len() {
        let info = &archive.infos[index];
        let is_ole = match archive.head(info, 8) {
            Ok(head) => head == OLE_MAGIC,
            Err(_) => true,
        };
        if is_ole {
            let name = info.filename.replace('\\', "/");
            let archive = archive.clone();
            containers.push(VBAContainer {
                part: Some(name),
                open: Box::new(move || {
                    let data = archive.read_member(&archive.infos[index], None).map_err(exc)?;
                    Ok(Rc::new(OleFile::from_vec(data)?) as Rc<dyn OleFileLike>)
                }),
            });
        }
    }
    containers
}

/// `base64.b64decode` without validation: characters outside of the alphabet are skipped.
pub(crate) fn b64decode(text: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut pads = 0usize;
    let mut characters = 0usize;
    for &c in text {
        if c == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad as usize + pads >= 4 {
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

/// `base64.b64decode` of a `str`: only ASCII characters are accepted.
fn b64decode_str(text: &str) -> Result<Vec<u8>> {
    if !text.is_ascii() {
        return Err(Error::Value("string argument should contain only ASCII characters".into()));
    }
    b64decode(text.as_bytes())
}

/// The namespace URI of a prefix in the scope of an element: `None` for an unbound prefix.
fn resolve_namespace<'e>(scopes: &[&'e Element], prefix: Option<&str>) -> Option<Option<&'e str>> {
    let key = match prefix {
        Some(prefix) => format!("xmlns:{}", prefix),
        None => "xmlns".to_string(),
    };
    for element in scopes.iter().rev() {
        if let Some(uri) = element.attribute(&key) {
            return Some(if uri.is_empty() { None } else { Some(uri) });
        }
    }
    match prefix {
        None => Some(None),
        Some("xml") => Some(Some("http://www.w3.org/XML/1998/namespace")),
        Some(_) => None,
    }
}

/// `{uri}local` for a qualified name as ElementTree with namespace processing spells it;
/// `None` for an unbound prefix, which expat rejects.
fn expand(scopes: &[&Element], name: &str, attribute: bool) -> Option<String> {
    let (prefix, local) = match name.split_once(':') {
        Some((prefix, local)) => (Some(prefix), local),
        None => (None, name),
    };
    if prefix == Some("xmlns") || (prefix.is_none() && local == "xmlns" && attribute) {
        return Some(name.to_string());
    }
    if attribute && prefix.is_none() {
        return Some(name.to_string());
    }
    match resolve_namespace(scopes, prefix)? {
        Some(uri) => Some(format!("{{{}}}{}", uri, local)),
        None => Some(local.to_string()),
    }
}

/// An element with its tag and attributes in the notation of ElementTree with namespaces.
pub(crate) struct NsElement<'e> {
    pub tag: String,
    pub attrib: Vec<(String, String)>,
    pub element: &'e Element,
    pub children: Vec<NsElement<'e>>,
}

impl<'e> NsElement<'e> {
    fn build(element: &'e Element, scopes: &mut Vec<&'e Element>) -> Option<NsElement<'e>> {
        scopes.push(element);
        let tag = expand(scopes, &element.tag, false)?;
        let mut attrib = Vec::new();
        for (key, value) in &element.attrib {
            if key == "xmlns" || key.starts_with("xmlns:") {
                continue;
            }
            attrib.push((expand(scopes, key, true)?, value.clone()));
        }
        let mut children = Vec::new();
        for child in &element.children {
            children.push(NsElement::build(child, scopes)?);
        }
        scopes.pop();
        Some(NsElement { tag, attrib, element, children })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.attrib.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// `Element.iter(tag)`: this element and all below it in document order.
    pub fn iter<'s>(&'s self, tag: &str, out: &mut Vec<&'s NsElement<'e>>) {
        if self.tag == tag {
            out.push(self);
        }
        for child in &self.children {
            child.iter(tag, out);
        }
    }

    /// `element.text or ''`
    pub fn text(&self) -> String {
        self.element.text.clone().map(|t| crate::xml::resolve_entities(&t)).unwrap_or_default()
    }
}

/// `defusedxml.ElementTree.fromstring` with namespace processing.
fn fromstring(data: &[u8]) -> Option<Element> {
    crate::xml::strict_parse(data).ok()
}

fn word2003_containers(data: &[u8]) -> Vec<VBAContainer<'static>> {
    if !buffer_contains(data, NAMESPACE_WORD2003.as_bytes()) {
        return Vec::new();
    }
    let Some(document) = fromstring(data) else { return Vec::new() };
    let Some(document) = NsElement::build(&document, &mut Vec::new()) else { return Vec::new() };
    let tag = format!("{{{}}}binData", NAMESPACE_WORD2003);
    let attr = format!("{{{}}}name", NAMESPACE_WORD2003);
    let mut found = Vec::new();
    document.iter(&tag, &mut found);
    let mut containers = Vec::new();
    for bindata in found {
        let text = bindata.text();
        let decoded = b64decode_str(&text).ok();
        if let Some(decoded) = &decoded {
            if !is_mso_file(decoded) {
                continue;
            }
        }
        let name = bindata.get(&attr).unwrap_or("noname.mso").to_string();
        containers.push(VBAContainer {
            part: Some(name),
            open: Box::new(move || {
                let decoded = match &decoded {
                    Some(decoded) => decoded.clone(),
                    None => b64decode_str(&text)?,
                };
                Ok(Rc::new(OleFile::from_vec(mso_file_extract(&decoded)?)?) as Rc<dyn OleFileLike>)
            }),
        });
    }
    containers
}

fn flatopc_containers(data: &[u8]) -> Vec<VBAContainer<'static>> {
    if !buffer_contains(data, NAMESPACE_FLATOPC.as_bytes()) {
        return Vec::new();
    }
    let Some(document) = fromstring(data) else { return Vec::new() };
    let Some(document) = NsElement::build(&document, &mut Vec::new()) else { return Vec::new() };
    let tag_part = format!("{{{}}}part", NAMESPACE_FLATOPC);
    let attr_name = format!("{{{}}}name", NAMESPACE_FLATOPC);
    let attr_type = format!("{{{}}}contentType", NAMESPACE_FLATOPC);
    let tag_bin = format!("{{{}}}binaryData", NAMESPACE_FLATOPC);
    let mut parts = Vec::new();
    document.iter(&tag_part, &mut parts);
    let mut containers = Vec::new();
    for part in parts {
        if part.get(&attr_type).unwrap_or("unknown") != CTYPE_VBAPROJECT {
            continue;
        }
        let name = part.get(&attr_name).unwrap_or("unknown").to_string();
        for bindata in part.children.iter().filter(|c| c.tag == tag_bin) {
            let text = bindata.text();
            containers.push(VBAContainer {
                part: Some(name.clone()),
                open: Box::new(move || Ok(Rc::new(OleFile::from_vec(b64decode_str(&text)?)?) as Rc<dyn OleFileLike>)),
            });
        }
    }
    containers
}

fn mhtml_containers(data: &[u8]) -> Vec<VBAContainer<'static>> {
    if !is_mhtml(data) {
        return Vec::new();
    }
    let Some(parts) = super::mhtml::payloads(data) else { return Vec::new() };
    let mut containers = Vec::new();
    for (filename, payload) in parts {
        if is_mso_file(&payload) {
            let name = filename.unwrap_or_else(|| "editdata.mso".to_string());
            containers.push(VBAContainer {
                part: Some(name),
                open: Box::new(move || Ok(Rc::new(OleFile::from_vec(mso_file_extract(&payload)?)?) as Rc<dyn OleFileLike>)),
            });
        } else if payload.starts_with(&OLE_MAGIC) {
            let name = filename.unwrap_or_else(|| "embedded.ole".to_string());
            containers.push(VBAContainer {
                part: Some(name),
                open: Box::new(move || Ok(Rc::new(OleFile::new(&payload)?) as Rc<dyn OleFileLike>)),
            });
        }
    }
    containers
}

#[cfg(any(not(office_only), office_mdb))]
fn access_containers(data: &[u8]) -> Result<Vec<VBAContainer<'static>>> {
    use crate::ole::access::AccessDatabase;
    if !is_access_database(data) {
        return Ok(Vec::new());
    }
    let database = AccessDatabase::new(data)?;
    let Some(ole) = database.open_vba()? else { return Ok(Vec::new()) };
    let ole: Rc<dyn OleFileLike> = Rc::from(ole);
    Ok(vec![VBAContainer { part: None, open: Box::new(move || Ok(ole.clone())) }])
}

#[cfg(not(any(not(office_only), office_mdb)))]
fn access_containers(_data: &[u8]) -> Result<Vec<VBAContainer<'static>>> {
    Ok(Vec::new())
}

/// `vba_containers`: the compound files of the input that may hold VBA projects, in the order
/// in which the input stores them.
pub fn vba_containers(data: &[u8]) -> std::result::Result<Vec<VBAContainer<'_>>, ContainerError> {
    let containers = ole_containers(data);
    if !containers.is_empty() {
        return Ok(containers);
    }
    let containers = access_containers(data).map_err(ContainerError::Error)?;
    if !containers.is_empty() {
        return Ok(containers);
    }
    let containers = zip_containers(data);
    if !containers.is_empty() {
        return Ok(containers);
    }
    let containers = word2003_containers(data);
    if !containers.is_empty() {
        return Ok(containers);
    }
    let containers = flatopc_containers(data);
    if !containers.is_empty() {
        return Ok(containers);
    }
    let containers = mhtml_containers(data);
    if !containers.is_empty() {
        return Ok(containers);
    }
    Err(ContainerError::NotSupported)
}
