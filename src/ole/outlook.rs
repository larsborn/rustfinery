//! Port of `refinery.lib.outlook`: Outlook MSG files.
//!
//! A message is a compound file whose properties are streams named `__substg1.0_<tag>` and a
//! table of fixed-size properties in `__properties_version1.0`; attachments and embedded
//! messages are storages below it.
#![cfg(any(not(office_only), office_mail))]

use std::collections::HashMap;
use std::rc::Rc;

use crate::error::{Error, Result};
use crate::ole::file::{filetime, OleDateTime, OleFile, OleFileLike, STGTY};

// The text codecs belong to the group `encoding`, which keeps them private; their files are
// compiled into this module as well (read-only use, see the report of the office_mail area).
#[allow(dead_code)]
#[path = "../units/encoding/charmaps.rs"]
mod charmaps;
#[allow(dead_code)]
#[path = "../units/encoding/codecs.rs"]
pub(crate) mod codecs;
#[allow(dead_code, unused_imports)]
#[path = "../units/encoding/puny.rs"]
mod puny;

const PSETID_APPOINTMENT: [u8; 16] =
    [0x02, 0x20, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
const LID_LOCATION: u32 = 0x8208;

const CODEPAGE_OVERRIDES: &[(u32, &str)] = &[
    (20127, "ascii"),
    (20932, "euc-jp"),
    (28591, "iso-8859-1"),
    (28592, "iso-8859-2"),
    (28593, "iso-8859-3"),
    (28594, "iso-8859-4"),
    (28595, "iso-8859-5"),
    (28596, "iso-8859-6"),
    (28597, "iso-8859-7"),
    (28598, "iso-8859-8"),
    (28599, "iso-8859-9"),
    (28603, "iso-8859-13"),
    (28605, "iso-8859-15"),
    (50220, "iso-2022-jp"),
    (50221, "iso-2022-jp"),
    (50225, "iso-2022-kr"),
    (51932, "euc-jp"),
    (51949, "euc-kr"),
];

/// `_codepage_to_codec`: the name of the codec for a code page.
pub fn codepage_to_codec(cp: u32) -> String {
    if let Some((_, name)) = CODEPAGE_OVERRIDES.iter().find(|(k, _)| *k == cp) {
        return name.to_string();
    }
    let name = format!("cp{}", cp);
    if let Some(canonical) = crate::ole::text::canonical(&name) {
        return canonical.to_string();
    }
    if crate::ole::text::is_missing(&name) {
        // Python knows the codec; decoding with it is not available here.
        return name;
    }
    "cp1252".into()
}

/// `codecs.decode(data, codec)`: `Ok(None)` where Python raises a `UnicodeDecodeError` or a
/// `LookupError`; `Err(NotImplemented)` for codecs that Python has and this port has not.
pub fn decode_strict(data: &[u8], codec: &str) -> Result<Option<String>> {
    let codec = match codecs::lookup(codec) {
        Ok(c) => c,
        Err(e @ Error::NotImplemented(_)) => return Err(e),
        Err(_) => return Ok(None),
    };
    match codecs::decode(codec, data, codecs::Handler::Strict) {
        Ok(text) => Ok(codecs::to_string(&text)),
        Err(e @ Error::NotImplemented(_)) => Err(e),
        Err(_) => Ok(None),
    }
}

/// `_read_string_property`: the Unicode stream is read before the 8-bit one, and a stream that
/// does not decode is skipped.
fn read_string_property(
    read: &dyn Fn(&str) -> Result<Option<Vec<u8>>>,
    path: &str,
    ansi_codec: &str,
) -> Result<Option<String>> {
    for (suffix, codec) in [("001F", "utf-16-le"), ("001E", ansi_codec)] {
        if let Some(data) = read(&format!("{}{}", path, suffix))? {
            if let Some(text) = decode_strict(&data, codec)? {
                return Ok(Some(text.trim_end_matches('\0').to_string()));
            }
        }
    }
    Ok(None)
}

fn read_stream(ole: &OleFile, storage: usize, path: &str) -> Result<Option<Vec<u8>>> {
    match ole.find(path, Some(storage)) {
        None => Ok(None),
        Some(entry) => Ok(Some(ole.openentry(entry)?)),
    }
}

/// A value of the property table: an integer (type 0x0003) or a time (type 0x0040), which is
/// `None` where `refinery.lib.dt.filetime` gives `None`.
#[derive(Clone, Debug, PartialEq)]
pub enum Property {
    Int(u32),
    Time(Option<OleDateTime>),
}

type Properties = Vec<(String, Property)>;

fn prop<'a>(props: &'a Properties, tag: &str) -> Option<&'a Property> {
    props.iter().find(|(k, _)| k == tag).map(|(_, v)| v)
}

fn prop_time(props: &Properties, tag: &str) -> Option<OleDateTime> {
    match prop(props, tag) {
        Some(Property::Time(t)) => *t,
        _ => None,
    }
}

fn parse_properties(ole: &OleFile, storage: usize, header_size: usize) -> Result<Properties> {
    let Some(data) = read_stream(ole, storage, "__properties_version1.0")? else {
        return Ok(Vec::new());
    };
    if data.is_empty() || data.len() < header_size + 16 {
        return Ok(Vec::new());
    }
    let mut props: Properties = Vec::new();
    let mut offset = header_size;
    while offset + 16 <= data.len() {
        let record = &data[offset..offset + 16];
        let prop_type = u16::from_le_bytes([record[0], record[1]]);
        let prop_id = u16::from_le_bytes([record[2], record[3]]);
        let tag = format!("{:04X}{:04X}", prop_id, prop_type);
        if prop_type == 0x0003 {
            let v = u32::from_le_bytes(record[8..12].try_into().unwrap());
            crate::json::dict_set(&mut props, tag, Property::Int(v));
        } else if prop_type == 0x0040 {
            let ft = u64::from_le_bytes(record[8..16].try_into().unwrap());
            crate::json::dict_set(&mut props, tag, Property::Time(filetime(ft)));
        }
        offset += 16;
    }
    Ok(props)
}

/// The data of an attachment.
pub enum AttachmentData {
    Bytes(Vec<u8>),
    Message(Box<MsgFile>),
}

/// An attachment of a [`MsgFile`].
pub struct MsgAttachment {
    ole: Rc<OleFile>,
    storage: usize,
    ansi_codec: String,
    props: Properties,
}

impl MsgAttachment {
    fn stream(&self, path: &str) -> Result<Option<Vec<u8>>> {
        read_stream(&self.ole, self.storage, path)
    }

    fn read_string(&self, prop_id: &str) -> Result<Option<String>> {
        read_string_property(&|p| self.stream(p), &format!("__substg1.0_{}", prop_id), &self.ansi_codec)
    }

    pub fn attach_method(&self) -> u32 {
        match prop(&self.props, "37050003") {
            Some(Property::Int(v)) => *v,
            _ => 1,
        }
    }

    pub fn content_id(&self) -> Result<Option<String>> {
        self.read_string("3712")
    }

    pub fn mime_type(&self) -> Result<Option<String>> {
        self.read_string("370E")
    }

    pub fn long_filename(&self) -> Result<Option<String>> {
        self.read_string("3707")
    }

    pub fn short_filename(&self) -> Result<Option<String>> {
        self.read_string("3704")
    }

    pub fn data(&self) -> Result<AttachmentData> {
        let method = self.attach_method();
        if method == 5 {
            if let Some(embedded) = self.ole.find("__substg1.0_3701000D", Some(self.storage)) {
                return Ok(AttachmentData::Message(Box::new(MsgFile::from_ole(self.ole.clone(), embedded)?)));
            }
        }
        if method == 6 {
            if let Some(binary) = self.stream("__substg1.0_37010102")? {
                return Ok(AttachmentData::Bytes(binary));
            }
        }
        if matches!(method, 2 | 3 | 4 | 7) {
            let mut reference = self.read_string("3701")?.filter(|s| !s.is_empty());
            if reference.is_none() {
                reference = self.long_filename()?.filter(|s| !s.is_empty());
            }
            return Ok(AttachmentData::Bytes(reference.map(String::into_bytes).unwrap_or_default()));
        }
        Ok(AttachmentData::Bytes(self.stream("__substg1.0_37010102")?.unwrap_or_default()))
    }
}

/// An Outlook message.
pub struct MsgFile {
    ole: Rc<OleFile>,
    storage: usize,
    props: Properties,
    ansi_codec: String,
    named_props: HashMap<(Vec<u8>, u32), u32>,
}

impl MsgFile {
    pub fn new(data: &[u8]) -> Result<MsgFile> {
        let ole = Rc::new(OleFile::new(data)?);
        let root = ole.root();
        MsgFile::from_ole(ole, root)
    }

    fn from_ole(ole: Rc<OleFile>, storage: usize) -> Result<MsgFile> {
        let header_size = if storage == ole.root() { 32 } else { 24 };
        let props = parse_properties(&ole, storage, header_size)?;
        let cp = match prop(&props, "3FFD0003") {
            Some(Property::Int(v)) if *v != 0 => Some(*v),
            _ => match prop(&props, "3FDE0003") {
                Some(Property::Int(v)) if *v != 0 => Some(*v),
                _ => None,
            },
        };
        let ansi_codec = cp.map_or_else(|| "cp1252".to_string(), codepage_to_codec);
        let mut msg = MsgFile { ole, storage, props, ansi_codec, named_props: HashMap::new() };
        msg.named_props = msg.parse_named_properties()?;
        Ok(msg)
    }

    fn read_stream(&self, path: &str) -> Result<Option<Vec<u8>>> {
        read_stream(&self.ole, self.storage, path)
    }

    fn read_string(&self, prop_id: &str) -> Result<Option<String>> {
        read_string_property(&|p| self.read_stream(p), &format!("__substg1.0_{}", prop_id), &self.ansi_codec)
    }

    /// `a or b` for two strings, where the empty string is false.
    fn read_either(&self, a: &str, b: &str) -> Result<Option<String>> {
        match self.read_string(a)? {
            Some(s) if !s.is_empty() => Ok(Some(s)),
            _ => self.read_string(b),
        }
    }

    fn read_binary(&self, prop_id: &str) -> Result<Option<Vec<u8>>> {
        self.read_stream(&format!("__substg1.0_{}0102", prop_id))
    }

    fn parse_named_properties(&self) -> Result<HashMap<(Vec<u8>, u32), u32>> {
        let mut result = HashMap::new();
        let root = self.ole.root();
        let guid_stream = read_stream(&self.ole, root, "__nameid_version1.0/__substg1.0_00020102")?;
        let data_stream = read_stream(&self.ole, root, "__nameid_version1.0/__substg1.0_00030102")?;
        let (Some(guid_stream), Some(data_stream)) = (guid_stream, data_stream) else {
            return Ok(result);
        };
        if guid_stream.is_empty() || data_stream.is_empty() {
            return Ok(result);
        }
        let guids: Vec<&[u8]> = guid_stream.chunks(16).collect();
        let mut i = 0;
        while i + 8 <= data_stream.len() {
            let lid = u32::from_le_bytes(data_stream[i..i + 4].try_into().unwrap());
            let info = u16::from_le_bytes([data_stream[i + 4], data_stream[i + 5]]) as usize;
            if info & 1 == 0 {
                let guid_idx = info >> 1;
                if guid_idx >= 3 && guid_idx - 3 < guids.len() {
                    result.insert((guids[guid_idx - 3].to_vec(), lid), 0x8000 + (i / 8) as u32);
                }
            }
            i += 8;
        }
        Ok(result)
    }

    fn resolve_named_prop(&self, guid: &[u8], lid: u32) -> Option<String> {
        self.named_props.get(&(guid.to_vec(), lid)).map(|p| format!("{:04X}", p))
    }

    pub fn subject(&self) -> Result<Option<String>> {
        self.read_string("0037")
    }

    pub fn message_class(&self) -> Result<String> {
        Ok(match self.read_string("001A")? {
            Some(s) if !s.is_empty() => s,
            _ => "IPM.Note".into(),
        }
        .to_uppercase())
    }

    pub fn sender(&self) -> Result<Option<String>> {
        self.read_either("0C1A", "0065")
    }

    pub fn to(&self) -> Result<Option<String>> {
        self.read_string("0E04")
    }

    pub fn cc(&self) -> Result<Option<String>> {
        self.read_string("0E03")
    }

    pub fn bcc(&self) -> Result<Option<String>> {
        self.read_string("0E02")
    }

    pub fn message_id(&self) -> Result<Option<String>> {
        self.read_string("1035")
    }

    pub fn date(&self) -> Option<OleDateTime> {
        prop_time(&self.props, "0E060040").or_else(|| prop_time(&self.props, "00390040"))
    }

    /// The raw transport headers (`007D`), which `header` parses with `HeaderParser`.
    pub fn transport_headers(&self) -> Result<Option<String>> {
        self.read_string("007D")
    }

    pub fn body(&self) -> Result<Option<String>> {
        self.read_string("1000")
    }

    pub fn html_body(&self) -> Result<Option<Vec<u8>>> {
        self.read_binary("1013")
    }

    pub fn rtf_body(&self) -> Result<Option<Vec<u8>>> {
        match self.read_binary("1009")? {
            None => Ok(None),
            Some(data) => Ok(Some(rtfc_decompress(&data)?)),
        }
    }

    pub fn attachments(&self) -> Result<Vec<MsgAttachment>> {
        let mut result = Vec::new();
        for kid in self.ole.entry_kids(self.storage) {
            if self.ole.entry_type(kid) != STGTY::STORAGE {
                continue;
            }
            if !is_attachment_name(self.ole.entry_name(kid)) {
                continue;
            }
            let props = parse_properties(&self.ole, kid, 8)?;
            result.push(MsgAttachment { ole: self.ole.clone(), storage: kid, ansi_codec: self.ansi_codec.clone(), props });
        }
        Ok(result)
    }

    pub fn display_name(&self) -> Result<Option<String>> {
        self.read_string("3001")
    }

    pub fn company(&self) -> Result<Option<String>> {
        self.read_string("3A16")
    }

    pub fn job_title(&self) -> Result<Option<String>> {
        self.read_string("3A17")
    }

    pub fn business_phone(&self) -> Result<Option<String>> {
        self.read_string("3A08")
    }

    pub fn home_phone(&self) -> Result<Option<String>> {
        self.read_string("3A09")
    }

    pub fn mobile_phone(&self) -> Result<Option<String>> {
        self.read_string("3A1C")
    }

    pub fn start_time(&self) -> Option<OleDateTime> {
        prop_time(&self.props, "00600040")
    }

    pub fn end_time(&self) -> Option<OleDateTime> {
        prop_time(&self.props, "00610040")
    }

    pub fn location(&self) -> Result<Option<String>> {
        match self.resolve_named_prop(&PSETID_APPOINTMENT, LID_LOCATION) {
            Some(prop_id) => self.read_string(&prop_id),
            None => Ok(None),
        }
    }

    /// The table of fixed-size properties, for tests.
    pub fn properties(&self) -> &[(String, Property)] {
        &self.props
    }

    /// The codec of 8-bit strings, for tests.
    pub fn ansi_codec(&self) -> &str {
        &self.ansi_codec
    }
}

/// `re.match(r'__attach_version1\.0_#[0-9A-F]{8}\Z', name, re.IGNORECASE)`
fn is_attachment_name(name: &str) -> bool {
    let prefix = "__attach_version1.0_#";
    if name.len() != prefix.len() + 8 || !name.is_char_boundary(prefix.len()) {
        return false;
    }
    name[..prefix.len()].eq_ignore_ascii_case(prefix) && name[prefix.len()..].bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(any(not(office_only), office_rtf))]
fn rtfc_decompress(data: &[u8]) -> Result<Vec<u8>> {
    crate::ole::rtfc::decompress(data)
}

#[cfg(not(any(not(office_only), office_rtf)))]
fn rtfc_decompress(_data: &[u8]) -> Result<Vec<u8>> {
    Err(Error::NotImplemented("compressed RTF without the area office_rtf".into()))
}
