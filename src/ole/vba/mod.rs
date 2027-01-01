//! Port of `refinery.lib.ole.vba`: VBA projects.
#![cfg(any(not(office_only), office_vba))]
//!
//! MS-OVBA decompression and the parsing of the dir stream of a VBA project. VBA projects are
//! stored in compound files: the input itself, a part of an OpenXML (ZIP) document, a Word 2003
//! XML or Flat OPC document, an MHTML file, or the VBA storage of a Microsoft Access database.
//! [`vba_containers`] lists the compound files of an input, [`vba_compound_files`] opens them and
//! lists the VBA projects inside each, and every [`VBAProject`] lists its modules as
//! [`VBAModule`]s. The forms of a compound file are listed by [`vba_form_storages`].
//!
//! Errors that Python passes to a `Reporter` are passed to a closure here; a closure returns an
//! error to stop everything, which is how an `Error::NotImplemented` (a code page that is not
//! ported) reaches the caller instead of being skipped.

pub mod containers;
mod mhtml;
pub mod zipfile;

use std::rc::Rc;

use crate::error::{Error, Result};
use crate::ole::file::{OleFileLike, STGTY};

pub use containers::{is_vba_container, vba_containers, FileOpenError, VBAContainer};

/// `Reporter`: receives the location of a part of the input that cannot be read and the error.
/// Returning an error stops the enumeration with that error.
pub type Reporter<'r> = dyn FnMut(&str, Error) -> Result<()> + 'r;

/// `_CODEPAGE_OVERRIDES`
fn codepage_override(cp: u32) -> Option<&'static str> {
    Some(match cp {
        10000 => "mac-roman",
        10006 => "mac-greek",
        10007 => "mac-cyrillic",
        10029 => "mac-latin2",
        10079 => "mac-iceland",
        10081 => "mac-turkish",
        20127 => "ascii",
        20866 => "koi8-r",
        20932 => "euc-jp",
        21866 => "koi8-u",
        28591 => "iso-8859-1",
        28592 => "iso-8859-2",
        28593 => "iso-8859-3",
        28594 => "iso-8859-4",
        28595 => "iso-8859-5",
        28596 => "iso-8859-6",
        28597 => "iso-8859-7",
        28598 => "iso-8859-8",
        28599 => "iso-8859-9",
        28603 => "iso-8859-13",
        28605 => "iso-8859-15",
        50220 => "iso-2022-jp",
        50225 => "iso-2022-kr",
        51932 => "euc-jp",
        51949 => "euc-kr",
        65000 => "utf-7",
        65001 => "utf-8",
        _ => return None,
    })
}

/// `_codepage_to_codec`: the name of the Python codec for a code page. A code page that Python
/// knows but that is not ported (the CJK code pages) keeps its name `cp<number>`, for which
/// [`decode`] fails with `Error::NotImplemented`.
pub fn codepage_to_codec(cp: u32) -> String {
    if let Some(name) = codepage_override(cp) {
        return name.to_string();
    }
    let name = format!("cp{}", cp);
    if let Some(canonical) = crate::ole::text::canonical(&name) {
        return canonical.to_string();
    }
    if crate::ole::text::is_missing(&name) {
        return name;
    }
    "cp1252".to_string()
}

/// `codecs.decode(data, codec, 'replace')`.
pub fn decode(data: &[u8], codec: &str) -> Result<String> {
    crate::ole::text::decode(data, codec)
        .ok_or_else(|| Error::NotImplemented(format!("decoding text with the codec {} is not ported", codec)))
}

/// `copytoken_help`: (length_mask, offset_mask, bit_count, maximum_length) per MS-OVBA
/// 2.4.1.3.19.1.
pub fn copytoken_help(decompressed_current: usize, decompressed_chunk_start: usize) -> (u16, u16, u32, usize) {
    let difference = decompressed_current - decompressed_chunk_start;
    let bit_count = if difference < 2 {
        4
    } else {
        // ceil(log2(difference)), computed exactly
        let ceil_log = usize::BITS - (difference - 1).leading_zeros();
        ceil_log.max(4)
    };
    let length_mask = if bit_count >= 16 { 0 } else { 0xFFFFu16 >> bit_count };
    // A chunk that decompresses to more than 64 KiB has a bit count above 16, for which Python
    // fails with a negative shift count in `decompress_stream`.
    let offset_mask = !length_mask;
    let maximum_length = length_mask as usize + 3;
    (length_mask, offset_mask, bit_count, maximum_length)
}

/// `decompress_stream`: decompresses a VBA compressed container (MS-OVBA 2.4.1).
pub fn decompress_stream(view: &[u8]) -> Result<Vec<u8>> {
    if view.is_empty() {
        return Err(Error::Value("empty compressed container".into()));
    }
    if view[0] != 0x01 {
        return Err(Error::Value(format!("invalid signature byte 0x{:02X}, expected 1", view[0])));
    }
    let mut decompressed: Vec<u8> = Vec::new();
    let mut pos = 1usize;
    while pos < view.len() {
        if pos + 2 > view.len() {
            break;
        }
        let header = u16::from_le_bytes([view[pos], view[pos + 1]]);
        let chunk_size = (header & 0x0FFF) as usize + 3;
        let signature = (header >> 12) & 0x07;
        let flag = (header >> 15) & 1;
        if signature != 0b011 {
            return Err(Error::Value("Invalid CompressedChunkSignature in VBA stream".into()));
        }
        if flag == 1 && chunk_size > 4098 {
            return Err(Error::Value(format!("CompressedChunkSize {} > 4098 but CompressedChunkFlag == 1", chunk_size)));
        }
        if flag == 0 && chunk_size != 4098 {
            return Err(Error::Value(format!("CompressedChunkSize {} != 4098 but CompressedChunkFlag == 0", chunk_size)));
        }
        let end = view.len().min(pos + chunk_size);
        let mut current = pos + 2;
        if flag == 0 {
            let stop = view.len().min(current + 4096);
            decompressed.extend_from_slice(&view[current.min(stop)..stop]);
        } else {
            let chunk_start = decompressed.len();
            while current < end {
                let flags = view[current];
                current += 1;
                for bit in 0..8 {
                    if current >= end {
                        break;
                    }
                    if (flags >> bit) & 1 == 0 {
                        decompressed.push(view[current]);
                        current += 1;
                    } else {
                        if current + 2 > view.len() {
                            break;
                        }
                        let token = u16::from_le_bytes([view[current], view[current + 1]]);
                        let (length_mask, offset_mask, bit_count, _) = copytoken_help(decompressed.len(), chunk_start);
                        let length = (token & length_mask) as usize + 3;
                        if bit_count > 16 {
                            return Err(Error::Value("negative shift count".into()));
                        }
                        let offset = ((token & offset_mask) as usize >> (16 - bit_count)) + 1;
                        let size = decompressed.len();
                        if offset > size {
                            // Python indexes with a negative number and reads from the end; see
                            // bugs/office-vba.md.
                            for k in 0..length {
                                let index = size as isize - offset as isize + k as isize;
                                let n = decompressed.len() as isize;
                                let index = if index < 0 { index + n } else { index };
                                if index < 0 || index >= n {
                                    return Err(Error::Index("bytearray index out of range".into()));
                                }
                                let byte = decompressed[index as usize];
                                decompressed.push(byte);
                            }
                        } else {
                            let source = size - offset;
                            for k in source..source + length {
                                let byte = decompressed[k];
                                decompressed.push(byte);
                            }
                        }
                        current += 2;
                    }
                }
            }
        }
        pos = end;
    }
    Ok(decompressed)
}

fn dir_path(storage: &str) -> String {
    format!("{}VBA/dir", storage)
}

fn location(part: Option<&str>, path: &str) -> String {
    match part {
        None => path.to_string(),
        Some(part) => format!("{}/{}", part, path),
    }
}

/// `_find_vba_projects`: the storages of all VBA projects of a compound file, as path prefixes
/// that are empty for the root storage and otherwise end with a slash.
pub fn find_vba_projects(ole: &dyn OleFileLike) -> Vec<String> {
    let mut storages = Vec::new();
    for (storage, entry) in ole.walk(false, true) {
        let Some(last) = storage.last() else { continue };
        if last.to_uppercase() != "VBA" || ole.find(&storage.join("/"), None) != Some(entry) {
            continue;
        }
        let mut root = storage[..storage.len() - 1].join("/");
        if !root.is_empty() {
            root.push('/');
        }
        if ole.get_type(&format!("{}PROJECT", root)) != STGTY::STREAM {
            continue;
        }
        if ole.get_type(&format!("{}VBA/_VBA_PROJECT", root)) != STGTY::STREAM {
            continue;
        }
        if ole.get_type(&dir_path(&root)) != STGTY::STREAM {
            continue;
        }
        storages.push(root);
    }
    storages
}

/// `vba_form_storages`: the paths of all storages that hold a stream `f` and a stream `o`.
pub fn vba_form_storages(ole: &dyn OleFileLike) -> Vec<String> {
    let mut forms = Vec::new();
    for (storage, entry) in ole.walk(false, true) {
        let prefix = storage.join("/");
        if ole.find(&prefix, None) != Some(entry) {
            continue;
        }
        if ole.get_type(&format!("{}/o", prefix)) == STGTY::STREAM && ole.get_type(&format!("{}/f", prefix)) == STGTY::STREAM {
            forms.push(prefix);
        }
    }
    forms
}

/// `vba_form_strings`: the runs of at least five bytes of `[\t\r\n\x20-\xFF]` in the `o` stream
/// of a form storage, except `Tahoma`.
pub fn vba_form_strings(ole: &dyn OleFileLike, storage: &str) -> Result<Vec<Vec<u8>>> {
    let data = ole.openstream(&format!("{}/o", storage))?;
    let printable = |b: u8| b == b'\t' || b == b'\r' || b == b'\n' || b >= 0x20;
    let mut strings = Vec::new();
    let mut k = 0;
    while k < data.len() {
        if !printable(data[k]) {
            k += 1;
            continue;
        }
        let start = k;
        while k < data.len() && printable(data[k]) {
            k += 1;
        }
        if k - start >= 5 && &data[start..k] != b"Tahoma" {
            strings.push(data[start..k].to_vec());
        }
    }
    Ok(strings)
}

/// `DirRecord`
pub mod dir_record {
    pub const PROJECTSYSKIND: u16 = 0x0001;
    pub const PROJECTLCID: u16 = 0x0002;
    pub const PROJECTCODEPAGE: u16 = 0x0003;
    pub const PROJECTNAME: u16 = 0x0004;
    pub const PROJECTHELPCONTEXT: u16 = 0x0007;
    pub const PROJECTLIBFLAGS: u16 = 0x0008;
    pub const PROJECTVERSION: u16 = 0x0009;
    pub const PROJECTMODULES: u16 = 0x000F;
    pub const PROJECTCOOKIE: u16 = 0x0013;
    pub const PROJECTLCIDINVOKE: u16 = 0x0014;
    pub const MODULENAME: u16 = 0x0019;
    pub const MODULESTREAMNAME: u16 = 0x001A;
    pub const MODULEHELPCONTEXT: u16 = 0x001E;
    pub const MODULETYPEPROCEDURAL: u16 = 0x0021;
    pub const MODULETYPEDOCUMENT: u16 = 0x0022;
    pub const MODULEREADONLY: u16 = 0x0025;
    pub const MODULEPRIVATE: u16 = 0x0028;
    pub const MODULETERMINATOR: u16 = 0x002B;
    pub const MODULECOOKIE: u16 = 0x002C;
    pub const MODULEOFFSET: u16 = 0x0031;
    pub const MODULESTREAMNAMEUNICODE: u16 = 0x0032;
    pub const MODULENAMEUNICODE: u16 = 0x0047;
    pub const PROJECTCOMPATVERSION: u16 = 0x004A;
}

/// `_FIXED_BODY_SIZES`
fn fixed_body_size(id: u16) -> Option<usize> {
    use dir_record::*;
    Some(match id {
        PROJECTSYSKIND | PROJECTLCID | PROJECTHELPCONTEXT | PROJECTLIBFLAGS | PROJECTLCIDINVOKE => 4,
        PROJECTCODEPAGE | PROJECTMODULES | PROJECTCOOKIE | MODULECOOKIE => 2,
        PROJECTVERSION => 6,
        MODULEHELPCONTEXT | MODULEOFFSET | PROJECTCOMPATVERSION => 4,
        MODULETYPEPROCEDURAL | MODULETYPEDOCUMENT | MODULEREADONLY | MODULEPRIVATE | MODULETERMINATOR => 0,
        _ => return None,
    })
}

/// A reader over a decompressed dir stream with the errors of `StructReader`.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

fn eof(size: usize, got: usize) -> Error {
    crate::structures::ReadError::Eof { size, rest: vec![0; got] }.into()
}

impl<'a> Reader<'a> {
    fn read_exactly(&mut self, size: usize) -> Result<&'a [u8]> {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(size).min(self.data.len());
        self.pos = end;
        if end - start < size {
            return Err(eof(size, end - start));
        }
        Ok(&self.data[start..end])
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.read_exactly(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.read_exactly(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `_DirStreamRecord`
    fn record(&mut self) -> Result<(u16, &'a [u8])> {
        let id = self.u16()?;
        let size = self.u32()?;
        let size = fixed_body_size(id).unwrap_or(size as usize);
        Ok((id, self.read_exactly(size)?))
    }
}

fn int_le(body: &[u8]) -> u64 {
    body.iter().rev().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

/// `VBAModuleRecord`: the MODULE record of a dir stream.
#[derive(Clone, Debug)]
pub struct VBAModuleRecord {
    pub name: String,
    pub name_unicode: Option<String>,
    pub stream_name: Option<String>,
    pub stream_name_unicode: Option<String>,
    pub text_offset: Option<u64>,
}

impl VBAModuleRecord {
    fn parse(reader: &mut Reader, codec: &str) -> Result<VBAModuleRecord> {
        use dir_record::*;
        let (id, body) = reader.record()?;
        if id != MODULENAME {
            return Err(Error::Value(format!("Expected a module record, found a record with id 0x{:04X}.", id)));
        }
        let mut record = VBAModuleRecord {
            name: decode(body, codec)?,
            name_unicode: None,
            stream_name: None,
            stream_name_unicode: None,
            text_offset: None,
        };
        loop {
            let (id, body) = reader.record()?;
            match id {
                MODULETERMINATOR => break,
                MODULENAMEUNICODE => record.name_unicode = Some(crate::ole::text::utf16le(body)),
                MODULESTREAMNAME => record.stream_name = Some(decode(body, codec)?),
                MODULESTREAMNAMEUNICODE => record.stream_name_unicode = Some(crate::ole::text::utf16le(body)),
                MODULEOFFSET => record.text_offset = Some(int_le(body)),
                _ => {}
            }
        }
        Ok(record)
    }

    /// The names under which the stream of the module may be stored, in the order in which they
    /// are tried: the names of the stream, then the names of the module.
    pub fn stream_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        let candidates = [&self.stream_name, &self.stream_name_unicode, &Some(self.name.clone()), &self.name_unicode];
        for name in candidates.into_iter().flatten() {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        names
    }
}

/// `VBADirectory`: the decompressed dir stream of a VBA project.
#[derive(Clone, Debug)]
pub struct VBADirectory {
    pub syskind: u64,
    pub codepage: u64,
    pub codec: String,
    pub name: String,
    pub module_count: u64,
    module_data: Vec<u8>,
}

impl VBADirectory {
    /// `VBADirectory.Parse`
    pub fn parse(data: &[u8]) -> Result<VBADirectory> {
        use dir_record::*;
        let mut reader = Reader { data, pos: 0 };
        let mut information: Vec<(u16, &[u8])> = Vec::new();
        let module_count = loop {
            let (id, body) = reader.record()?;
            if id == PROJECTMODULES {
                break int_le(body);
            }
            match information.iter_mut().find(|(k, _)| *k == id) {
                Some(entry) => entry.1 = body,
                None => information.push((id, body)),
            }
        };
        let module_data = data[reader.pos.min(data.len())..].to_vec();
        let field = |id: u16, name: &str| -> Result<&[u8]> {
            information
                .iter()
                .find(|(k, _)| *k == id)
                .map(|(_, body)| *body)
                .ok_or_else(|| Error::Value(format!("The dir stream has no {} record.", name)))
        };
        let syskind = int_le(field(PROJECTSYSKIND, "PROJECTSYSKIND")?);
        let codepage_body = field(PROJECTCODEPAGE, "PROJECTCODEPAGE")?;
        let codepage = int_le(codepage_body);
        let codec = codepage_to_codec(codepage as u32);
        let name = decode(field(PROJECTNAME, "PROJECTNAME")?, &codec)?;
        Ok(VBADirectory { syskind, codepage, codec, name, module_count, module_data })
    }

    pub fn is_64bit(&self) -> bool {
        self.syskind == 3
    }

    /// `module_records`: the module records in their order. The result lists the records that
    /// could be read; the error of the first record that cannot be read ends the list.
    pub fn module_records(&self) -> (Vec<VBAModuleRecord>, Option<Error>) {
        let mut records = Vec::new();
        let mut reader = Reader { data: &self.module_data, pos: 0 };
        let peek = match reader.read_exactly(2) {
            Ok(b) => u16::from_le_bytes([b[0], b[1]]),
            Err(e) => return (records, Some(e)),
        };
        reader.pos = 0;
        if peek == dir_record::PROJECTCOOKIE {
            if let Err(e) = reader.record() {
                return (records, Some(e));
            }
        }
        for _ in 0..self.module_count {
            match VBAModuleRecord::parse(&mut reader, &self.codec) {
                Ok(record) => records.push(record),
                Err(e) => return (records, Some(e)),
            }
        }
        (records, None)
    }
}

/// `VBAProject`: a VBA project in a compound file of the input. The part is the name under
/// which the input stores the compound file, `None` for the input itself; the storage is the
/// path prefix of the project (empty or ending with a slash).
#[derive(Clone)]
pub struct VBAProject {
    pub part: Option<String>,
    pub ole: Rc<dyn OleFileLike>,
    pub storage: String,
    pub directory: Rc<VBADirectory>,
}

impl VBAProject {
    pub fn dir_path(&self) -> String {
        dir_path(&self.storage)
    }

    /// The modules of the project in the order of the dir stream; the error of the first module
    /// record that cannot be read ends the list.
    pub fn modules(&self) -> (Vec<VBAModule>, Option<Error>) {
        let (records, error) = self.directory.module_records();
        (records.into_iter().map(|record| VBAModule::new(self, record)).collect(), error)
    }

    pub fn name(&self) -> &str {
        &self.directory.name
    }

    pub fn codec(&self) -> &str {
        &self.directory.codec
    }

    pub fn is_64bit(&self) -> bool {
        self.directory.is_64bit()
    }

    /// The location of a stream of the compound file of this project.
    pub fn location(&self, path: &str) -> String {
        location(self.part.as_deref(), path)
    }
}

/// `VBAModule`: a module of a [`VBAProject`].
#[derive(Clone)]
pub struct VBAModule {
    pub project: VBAProject,
    pub record: VBAModuleRecord,
    pub name: String,
    pub path: String,
    pub location: String,
}

impl VBAModule {
    fn new(project: &VBAProject, record: VBAModuleRecord) -> VBAModule {
        let code = format!("{}VBA/", project.storage);
        let names = record.stream_names();
        let stored = names.iter().find(|name| project.ole.get_type(&format!("{}{}", code, name)) == STGTY::STREAM);
        let name = stored.unwrap_or(&names[0]).clone();
        let path = format!("{}{}", code, name);
        let location = project.location(&path);
        VBAModule { project: project.clone(), record, name, path, location }
    }

    /// The content of the module stream.
    pub fn read(&self) -> Result<Vec<u8>> {
        Ok(self.project.ole.openstream(&self.path)?)
    }

    /// The decompressed source code of the module.
    pub fn source(&self) -> Result<String> {
        let Some(offset) = self.record.text_offset else {
            return Err(Error::Value("The module record has no offset of the source code.".into()));
        };
        let data = self.read()?;
        if offset >= data.len() as u64 {
            return Err(Error::Value(format!(
                "The source code offset {} lies outside the stream of {} bytes.",
                offset,
                data.len()
            )));
        }
        let text = decompress_stream(&data[offset as usize..])?;
        decode(&text, self.project.codec())
    }
}

/// `VBACompoundFile`: a compound file of the input and its VBA projects.
pub struct VBACompoundFile {
    pub part: Option<String>,
    pub ole: Rc<dyn OleFileLike>,
    pub projects: Vec<VBAProject>,
}

impl VBACompoundFile {
    pub fn location(&self, path: &str) -> String {
        location(self.part.as_deref(), path)
    }
}

/// `vba_compound_files`: the compound files of the input with their VBA projects. A part that
/// cannot be opened and a project whose dir stream cannot be read are passed to `report`; when
/// the input itself cannot be opened, the error is returned.
pub fn vba_compound_files(data: &[u8], report: &mut Reporter) -> Result<Vec<VBACompoundFile>> {
    let containers = match vba_containers(data) {
        Ok(containers) => containers,
        Err(containers::ContainerError::NotSupported) => return Ok(Vec::new()),
        Err(containers::ContainerError::Error(error)) => return Err(error),
    };
    let mut files = Vec::new();
    for container in containers {
        let ole = match (container.open)() {
            Ok(ole) => ole,
            Err(error) => {
                match &container.part {
                    None => return Err(error),
                    Some(part) => report(part, error)?,
                }
                continue;
            }
        };
        let part = container.part;
        let mut projects = Vec::new();
        for storage in find_vba_projects(ole.as_ref()) {
            let path = dir_path(&storage);
            let parsed = ole
                .openstream(&path)
                .map_err(Error::from)
                .and_then(|stream| decompress_stream(&stream))
                .and_then(|data| VBADirectory::parse(&data));
            match parsed {
                Ok(directory) => projects.push(VBAProject {
                    part: part.clone(),
                    ole: ole.clone(),
                    storage,
                    directory: Rc::new(directory),
                }),
                Err(error @ Error::NotImplemented(_)) => return Err(error),
                Err(error) => report(&location(part.as_deref(), &path), error)?,
            }
        }
        files.push(VBACompoundFile { part, ole, projects });
    }
    Ok(files)
}

/// `vba_projects`: the VBA projects of all compound files of the input.
pub fn vba_projects(data: &[u8], report: &mut Reporter) -> Result<Vec<VBAProject>> {
    Ok(vba_compound_files(data, report)?.into_iter().flat_map(|file| file.projects).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copytoken() {
        assert_eq!(copytoken_help(0, 0), (0x0FFF, 0xF000, 4, 0x1002));
        assert_eq!(copytoken_help(17, 0), (0x07FF, 0xF800, 5, 0x0802));
        assert_eq!(copytoken_help(4096, 0), (0x000F, 0xFFF0, 12, 18));
    }
}
