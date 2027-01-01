//! Port of what `xtone` uses of pyOneNote.
#![cfg(any(not(office_only), office_one))]
//!
//! The third-party package pyOneNote parses a OneNote section (MS-ONESTORE revision store file)
//! completely when the document is opened: the header, the tree of file node lists, every file
//! node of the types it knows, the property sets of object declarations and the file data store
//! objects. `xtone` then asks for `get_files`. This module reads the same bytes in the same order
//! with the same file position semantics (a `refinery.lib.structures.MemoryFile`), so that it fails
//! exactly where pyOneNote fails, including its quirks:
//!
//! - a node of a type that pyOneNote does not parse is not skipped by its size; the next node is
//!   read right behind its 4-byte header;
//! - a node with base type 2 whose parsed data has no `ref` attribute raises `AttributeError`;
//! - the identity of an embedded file is looked up in the global identification table of the
//!   revision that was current when the node was read, and a missing entry raises `KeyError`;
//! - a file that is only declared by an `ObjectDeclarationFileData3RefCountFND` has the string
//!   `''` as its content, which `xtone` cannot turn into a chunk.
//!
//! Two inputs make pyOneNote loop forever or recurse until Python gives up; the port fails with an
//! error instead (see `bugs/office-one.md`).

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::error::{Error, Result};

/// The GUID that every OneNote section begins with, in its byte layout: `xtone.handles` searches it.
pub const ONE_GUID_BYTES: [u8; 16] =
    [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3];

/// Nesting of file node lists beyond which the port gives up; pyOneNote fails with a
/// `RecursionError` somewhat deeper than this.
const MAX_DEPTH: usize = 300;

fn struct_error(message: &str) -> Error {
    Error::Value(format!("struct.error: {}", message))
}

/// A `refinery.lib.structures.MemoryFile` over the input.
struct File<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> File<'a> {
    fn tell(&self) -> u128 {
        self.pos as u128
    }

    /// `seek(offset)`: a negative offset fails, a large one moves to the end.
    fn seek(&mut self, offset: i128) -> Result<()> {
        if offset < 0 {
            return Err(Error::Value("no negative offsets allowed for SEEK_SET.".into()));
        }
        self.pos = offset.min(self.data.len() as i128) as usize;
        Ok(())
    }

    /// `read(size)`: what is there, up to `size` bytes.
    fn read(&mut self, size: u128) -> &'a [u8] {
        let end = (self.pos as u128 + size).min(self.data.len() as u128) as usize;
        let out = &self.data[self.pos..end];
        self.pos = end;
        out
    }

    /// `struct.unpack` of `read(size)` with a format of that size.
    fn exact(&mut self, size: u128) -> Result<&'a [u8]> {
        let out = self.read(size);
        if out.len() as u128 != size {
            return Err(struct_error(&format!("unpack requires a buffer of {} bytes", size)));
        }
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.exact(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.exact(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.exact(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.exact(8)?.try_into().unwrap()))
    }
}

/// `str(uuid.UUID(bytes_le=data))`.
fn uuid_le(data: &[u8]) -> String {
    let b = data;
    let be = [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]];
    crate::structures::format_uuid(&be)
}

/// A file chunk reference: only the position and the size are used.
#[derive(Clone, Copy)]
struct ChunkRef {
    stp: u128,
    cb: u128,
    invalid: u128,
}

impl ChunkRef {
    fn is_nil(&self) -> bool {
        self.stp & self.invalid == self.invalid && self.cb == 0
    }
}

/// `FileNodeChunkReference`.
fn read_fncr(file: &mut File, stp_format: u32, cb_format: u32) -> Result<ChunkRef> {
    let (stp_size, invalid, stp_compressed) = match stp_format {
        0 => (8, 0xFFFF_FFFF_FFFF_FFFFu128, false),
        1 => (4, 0xFFFF_FFFF, false),
        2 => (2, 0x7FFF8, true),
        _ => (4, 0x7_FFFF_FFF8, true),
    };
    let (cb_size, cb_compressed) = match cb_format {
        0 => (4, false),
        1 => (8, false),
        2 => (1, true),
        _ => (2, true),
    };
    let raw = file.exact(stp_size + cb_size)?;
    let int = |bytes: &[u8]| bytes.iter().rev().fold(0u128, |acc, b| (acc << 8) | *b as u128);
    let mut stp = int(&raw[..stp_size as usize]);
    let mut cb = int(&raw[stp_size as usize..]);
    if stp_compressed {
        stp *= 8;
    }
    if cb_compressed {
        cb *= 8;
    }
    Ok(ChunkRef { stp, cb, invalid })
}

/// `FileChunkReference64x32`.
fn read_fcr64x32(file: &mut File) -> Result<ChunkRef> {
    let raw = file.exact(12)?;
    let stp = u64::from_le_bytes(raw[..8].try_into().unwrap()) as u128;
    let cb = u32::from_le_bytes(raw[8..].try_into().unwrap()) as u128;
    Ok(ChunkRef { stp, cb, invalid: 0xFFFF_FFFF_FFFF_FFFF })
}

/// `StringInStorageBuffer`: `cch` UTF-16 code units, decoded with Python's `utf-16` codec.
fn read_storage_string(file: &mut File) -> Result<String> {
    let cch = file.u32()? as u128;
    let data = file.exact(cch * 2)?;
    let (data, big) = match data {
        [0xFF, 0xFE, rest @ ..] => (rest, false),
        [0xFE, 0xFF, rest @ ..] => (rest, true),
        _ => (data, false),
    };
    let units = data.chunks_exact(2).map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) });
    char::decode_utf16(units)
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| Error::Value("'utf-16' codec can't decode bytes: illegal encoding".into()))
}

/// What `get_files` looks at, in the order in which the nodes are traversed.
enum Event {
    /// `FileDataStoreObjectReferenceFND`.
    Store { guid: String, content: Vec<u8> },
    /// `ObjectDeclarationFileData3RefCountFND`.
    FileData { guid: String, extension: String, revision: u64, index: u32 },
}

/// One file of `get_files`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneFile {
    pub guid: String,
    pub extension: String,
    /// `None` if the content is the string `''` that pyOneNote leaves when it found no data.
    pub content: Option<Vec<u8>>,
}

/// The kind of data that a file node has after parsing.
enum Data {
    /// The node type is not parsed: no `data` attribute.
    Missing,
    /// `data` is `None`.
    None,
    /// Parsed data that has a reference (`.ref`).
    WithRef(ChunkRef),
    /// Parsed data without a reference.
    Plain,
}

struct Parser<'a> {
    file: File<'a>,
    revisions: u64,
    current: u64,
    global_ids: HashSet<(u64, u32)>,
    events: Vec<Event>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn extended_guid(&mut self) -> Result<()> {
        self.file.exact(20)?;
        Ok(())
    }

    /// `CompactID`: the global id index and the revision that was current.
    fn compact_id(&mut self) -> Result<(u64, u32)> {
        let data = self.file.u32()?;
        Ok((self.current, data >> 8))
    }

    fn new_revision(&mut self) {
        self.revisions += 1;
        self.current = self.revisions;
    }

    /// `FileNodeList`.
    fn node_list(&mut self, mut reference: ChunkRef) -> Result<()> {
        if self.depth >= MAX_DEPTH {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        self.depth += 1;
        self.file.seek(reference.stp as i128)?;
        let mut seen: HashSet<(u128, u128)> = HashSet::new();
        loop {
            // pyOneNote follows a chain of fragments that loops forever; see office-one.md.
            if !seen.insert((reference.stp, reference.cb)) {
                return Err(Error::Value("the fragments of a file node list form a cycle".into()));
            }
            let end = reference.stp + reference.cb;
            self.fragment(end)?;
            self.file.seek(end as i128 - 20)?;
            let next = read_fcr64x32(&mut self.file)?;
            self.file.u64()?;
            if next.is_nil() {
                break;
            }
            reference = next;
            self.file.seek(next.stp as i128)?;
        }
        self.depth -= 1;
        Ok(())
    }

    /// `FileNodeListFragment`.
    fn fragment(&mut self, end: u128) -> Result<()> {
        self.file.exact(16)?;
        while self.file.tell() + 24 < end {
            let id = self.node()?;
            if id == 0xFF || id == 0 {
                break;
            }
        }
        Ok(())
    }

    /// `FileNode`; returns the node id.
    fn node(&mut self) -> Result<u32> {
        let header = self.file.u32()?;
        let id = header & 0x3FF;
        let stp_format = (header >> 23) & 3;
        let cb_format = (header >> 25) & 3;
        let base_type = (header >> 27) & 0xF;
        let data = match id {
            0x0B4 | 0x00C | 0x05A | 0x004 | 0x08C => {
                // ObjectGroupStart, ObjectSpaceManifestListStart, DataSignatureGroupDefinition,
                // ObjectSpaceManifestRoot: one extended GUID; RootObjectReference3: and a role.
                self.extended_guid()?;
                if id == 0x05A {
                    self.file.u32()?;
                }
                Data::Plain
            }
            0x008 | 0x0B0 => {
                let reference = read_fncr(&mut self.file, stp_format, cb_format)?;
                self.extended_guid()?;
                Data::WithRef(reference)
            }
            0x010 | 0x090 => Data::WithRef(read_fncr(&mut self.file, stp_format, cb_format)?),
            0x014 => {
                self.extended_guid()?;
                self.file.read(4);
                Data::Plain
            }
            0x01B => {
                self.extended_guid()?;
                self.extended_guid()?;
                self.file.exact(14)?;
                self.new_revision();
                Data::Plain
            }
            0x01E => {
                self.extended_guid()?;
                self.extended_guid()?;
                self.file.exact(6)?;
                self.new_revision();
                Data::Plain
            }
            0x01F => {
                self.extended_guid()?;
                self.extended_guid()?;
                self.file.exact(6)?;
                self.extended_guid()?;
                self.new_revision();
                Data::Plain
            }
            0x024 => {
                let raw = self.file.exact(20)?;
                let index = u32::from_le_bytes(raw[..4].try_into().unwrap());
                self.global_ids.insert((self.current, index));
                Data::Plain
            }
            0x0A4 => {
                let reference = read_fncr(&mut self.file, stp_format, cb_format)?;
                self.compact_id()?;
                let jcid = self.file.u32()?;
                self.file.u8()?;
                self.file.u8()?;
                let offset = self.file.tell();
                if (jcid >> 17) & 1 == 1 {
                    self.file.seek(reference.stp as i128)?;
                    self.property_set_object()?;
                }
                self.file.seek(offset as i128)?;
                Data::WithRef(reference)
            }
            0x0C5 => {
                read_fncr(&mut self.file, stp_format, cb_format)?;
                self.compact_id()?;
                self.file.u32()?;
                self.file.u8()?;
                self.file.u32()?;
                self.file.exact(16)?;
                Data::Plain
            }
            0x0C4 => {
                read_fncr(&mut self.file, stp_format, cb_format)?;
                self.compact_id()?;
                self.file.u32()?;
                self.file.u8()?;
                self.file.u8()?;
                self.file.exact(16)?;
                Data::Plain
            }
            0x094 => {
                let reference = read_fncr(&mut self.file, stp_format, cb_format)?;
                let guid = uuid_le(self.file.exact(16)?);
                let offset = self.file.tell();
                self.file.seek(reference.stp as i128)?;
                let content = self.file_data_store_object(reference)?;
                self.file.seek(offset as i128)?;
                self.events.push(Event::Store { guid, content });
                Data::WithRef(reference)
            }
            0x084 => {
                let reference = read_fncr(&mut self.file, stp_format, cb_format)?;
                if reference.is_nil() {
                    let c8 = self.file.u32()?;
                    let c32 = self.file.u32()?;
                    self.file.u32()?;
                    for _ in 0..c8 {
                        self.compact_id()?;
                        self.file.u8()?;
                    }
                    for _ in 0..c32 {
                        self.compact_id()?;
                        self.file.u32()?;
                    }
                }
                Data::WithRef(reference)
            }
            0x059 => {
                self.compact_id()?;
                self.file.u32()?;
                Data::Plain
            }
            0x072 => {
                let (revision, index) = self.compact_id()?;
                self.file.u32()?;
                self.file.u8()?;
                let reference = read_storage_string(&mut self.file)?;
                let extension = read_storage_string(&mut self.file)?;
                let guid = reference.replace("<ifndf>{", "").replace('}', "").to_lowercase();
                self.events.push(Event::FileData { guid, extension, revision, index });
                Data::Plain
            }
            0x05C => {
                self.extended_guid()?;
                self.file.u32()?;
                Data::Plain
            }
            0x05D => {
                self.extended_guid()?;
                self.file.u32()?;
                self.extended_guid()?;
                Data::Plain
            }
            0x01C | 0x0B8 => Data::None,
            _ => Data::Missing,
        };
        let offset = self.file.tell();
        if base_type == 2 {
            match data {
                Data::WithRef(reference) => self.node_list(reference)?,
                Data::Missing => return Err(Error::Value("'FileNode' object has no attribute 'data'".into())),
                Data::None => return Err(Error::Value("'NoneType' object has no attribute 'ref'".into())),
                Data::Plain => return Err(Error::Value("the data of the file node has no attribute 'ref'".into())),
            }
        }
        self.file.seek(offset as i128)?;
        Ok(id)
    }

    /// `FileDataStoreObject`: the file data.
    fn file_data_store_object(&mut self, reference: ChunkRef) -> Result<Vec<u8>> {
        let head = self.file.exact(36)?;
        let length = u64::from_le_bytes(head[16..24].try_into().unwrap()) as u128;
        let content = self.file.exact(length)?.to_vec();
        self.file.seek(reference.stp as i128 + reference.cb as i128 - 16)?;
        self.file.exact(16)?;
        Ok(content)
    }

    /// `ObjectSpaceObjectStreamOfIDs`: returns whether the stream says that the OSID stream is
    /// absent, whether extended streams are present, and the number of IDs.
    fn stream_of_ids(&mut self) -> Result<(bool, bool, u32)> {
        let header = self.file.u32()?;
        let count = header & 0xFF_FFFF;
        for _ in 0..count {
            self.compact_id()?;
        }
        Ok(((header >> 31) & 1 == 1, (header >> 30) & 1 == 1, count))
    }

    /// `ObjectSpaceObjectPropSet`.
    fn property_set_object(&mut self) -> Result<()> {
        let (osid_absent, extended, _) = self.stream_of_ids()?;
        let osids = if !osid_absent { Some(self.stream_of_ids()?) } else { None };
        let contexts = if extended { Some(self.stream_of_ids()?) } else { None };
        let count = self.file.u16()?;
        let mut types = Vec::with_capacity(count as usize);
        for _ in 0..count {
            types.push((self.file.u32()? >> 26) & 0x1F);
        }
        for kind in types {
            match kind {
                0x1 | 0x2 => {}
                0x3 => {
                    self.file.exact(1)?;
                }
                0x4 => {
                    self.file.exact(2)?;
                }
                0x5 => {
                    self.file.exact(4)?;
                }
                0x6 => {
                    self.file.exact(8)?;
                }
                0x7 => {
                    let size = self.file.u32()? as u128;
                    self.file.exact(size)?;
                }
                0x8 => {}
                0x9 => {
                    self.file.u32()?;
                }
                0xA | 0xB | 0xC | 0xD => {
                    let count = if kind & 1 == 1 { self.file.u32()? } else { 1 };
                    let stream = if kind <= 0xB { &osids } else { &contexts };
                    if count > 0 && stream.is_none() {
                        return Err(Error::Value("'NoneType' object has no attribute 'read'".into()));
                    }
                }
                // NotImplementedError in Python; not Error::NotImplemented, which would mean
                // that the port is incomplete.
                0x10 => return Err(Error::Value("ArrayOfPropertyValues is not implement".into())),
                0x11 => {
                    return Err(Error::Type("PropertySet.__init__() missing 4 required positional arguments".into()))
                }
                _ => return Err(Error::Value("rgPrids[i].type is not valid".into())),
            }
        }
        Ok(())
    }
}

/// `OneDocment`: a parsed OneNote section.
pub struct OneDocument {
    events: Vec<Event>,
    global_ids: HashSet<(u64, u32)>,
}

impl OneDocument {
    /// Parses the document like the constructor of pyOneNote's `OneDocment`.
    pub fn new(data: &[u8]) -> Result<OneDocument> {
        let mut parser = Parser {
            file: File { data, pos: 0 },
            revisions: 0,
            current: 0,
            global_ids: HashSet::new(),
            events: Vec::new(),
            depth: 0,
        };
        let header = parser.file.exact(1024)?;
        let mut root = File { data: &header[172..184], pos: 0 };
        let root = read_fcr64x32(&mut root)?;
        parser.node_list(root)?;
        Ok(OneDocument { events: parser.events, global_ids: parser.global_ids })
    }

    /// `get_files`: the embedded files by GUID, in the order in which they were first seen.
    pub fn get_files(&self) -> Result<Vec<OneFile>> {
        let mut files: IndexMap<String, OneFile> = IndexMap::new();
        let blank = |guid: &str| OneFile { guid: guid.to_string(), extension: String::new(), content: None };
        for event in &self.events {
            match event {
                Event::Store { guid, content } => {
                    files.entry(guid.clone()).or_insert_with(|| blank(guid)).content = Some(content.clone());
                }
                Event::FileData { guid, extension, revision, index } => {
                    files.entry(guid.clone()).or_insert_with(|| blank(guid)).extension = extension.clone();
                    // str(node.data.oid) looks the GUID up in the global identification table.
                    if !self.global_ids.contains(&(*revision, *index)) {
                        return Err(Error::Key(format!("{}", index)));
                    }
                }
            }
        }
        Ok(files.into_values().collect())
    }
}
