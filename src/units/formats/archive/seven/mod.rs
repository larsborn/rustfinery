//! A 7z archive reader: a port of `refinery.lib.un7z` with its decoders.
//!
//! - [`headers`]: `refinery.lib.un7z.headers`, the parser of the archive headers.
//! - [`coders`]: `refinery.lib.un7z.coders`, the folder decoder, the branch filters and AES.
//! - [`bcj2`]: `refinery.lib.un7z.bcj2`.
//! - [`lzma`]: LZMA and LZMA2 as liblzma decodes them through `lzma.LZMADecompressor`.
//! - [`ppmd7`]: PPMd variant H with the range coder of 7z, which the reference takes from pyppmd.
//! - [`pe`]: the size of a PE file, for the detection of self-extracting archives.
//!
//! The decoded data of a folder is computed once and kept while files that take data from it
//! have not been read; this replaces `refinery.lib.solid.SolidStream`, which for a 7z folder
//! decodes the whole folder as one piece.

pub mod bcj2;
pub mod coders;
pub mod headers;
pub mod lzma;
pub mod pe;
pub mod ppmd7;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use headers::{ArchiveHeader, FileEntry, Folder, FileTime, Reader, SignatureHeader, SIGNATURE_HEADER_SIZE};

pub use headers::SIGNATURE;

/// The exceptions of `refinery.lib.un7z`, and the generic ones that its code can raise.
#[derive(Clone, Debug)]
pub enum SzError {
    PasswordRequired(String),
    InvalidPassword(String),
    Corrupt(String),
    /// `SzChecksumMismatch`, a `SzCorruptArchive` with the data that was decoded.
    Checksum(String, Vec<u8>),
    Unsupported(String),
    /// `refinery.lib.structures.EOF`, which is not an `SzException`.
    Eof(String),
    /// Any other exception that is not an `SzException`.
    Other(String),
    /// A decoder of this crate that is not available in this build; passed on unchanged.
    NotImplemented(String),
}

pub type SzResult<T> = std::result::Result<T, SzError>;

impl SzError {
    pub fn message(&self) -> &str {
        match self {
            SzError::PasswordRequired(m)
            | SzError::InvalidPassword(m)
            | SzError::Corrupt(m)
            | SzError::Checksum(m, _)
            | SzError::Unsupported(m)
            | SzError::Eof(m)
            | SzError::Other(m)
            | SzError::NotImplemented(m) => m,
        }
    }

    /// An instance of `SzException`.
    pub fn is_sz(&self) -> bool {
        !matches!(self, SzError::Eof(_) | SzError::Other(_))
    }

    /// An instance of `SzCorruptArchive`.
    pub fn is_corrupt(&self) -> bool {
        matches!(self, SzError::Corrupt(_) | SzError::Checksum(..))
    }

    /// An instance of `SzCannotUnpack`.
    pub fn cannot_unpack(&self) -> bool {
        matches!(
            self,
            SzError::PasswordRequired(_) | SzError::InvalidPassword(_) | SzError::Corrupt(_) | SzError::Checksum(..)
        )
    }
}

impl std::fmt::Display for SzError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl From<SzError> for crate::error::Error {
    fn from(error: SzError) -> crate::error::Error {
        match error {
            SzError::Checksum(message, partial) => crate::error::Error::Partial { message, partial },
            SzError::NotImplemented(message) => crate::error::Error::NotImplemented(message),
            other => crate::error::Error::Value(other.message().to_string()),
        }
    }
}

pub fn encrypted(folder: &Folder) -> bool {
    folder.coders.iter().any(|c| c.codec_id == coders::CODEC_AES256SHA256)
}

/// `_decoding_failure`: a wrong password when the folder is encrypted and a password was given,
/// and damage otherwise.
fn decoding_failure(folder: &Folder, password: Option<&str>, message: String) -> SzError {
    if password.is_some() && encrypted(folder) {
        SzError::InvalidPassword(message)
    } else {
        SzError::Corrupt(message)
    }
}

/// `decompress_folder` with the conversion of exceptions that are not `SzException`.
fn decode_folder(folder: &Folder, packed: &[&[u8]], password: Option<&str>, prefix: &str) -> SzResult<Vec<u8>> {
    match coders::decompress_folder(folder, packed, password) {
        Ok(data) => Ok(data),
        Err(e) if e.is_sz() => Err(e),
        Err(e) => Err(decoding_failure(folder, password, format!("{}{}", prefix, e.message()))),
    }
}

/// The data of a file: where it is in which folder, or why it cannot be read.
#[derive(Clone, Debug)]
enum Location {
    Empty,
    Missing,
    Unlocated(usize),
    Unsized(usize),
    At { folder: usize, stream: u64, offset: u128, size: u128 },
}

/// One file of the archive: `SzFile`.
#[derive(Clone, Debug)]
pub struct SzFile {
    pub entry: FileEntry,
    pub folder_index: Option<usize>,
    pub stream_index: Option<u64>,
    pub offset: Option<u128>,
}

impl SzFile {
    pub fn name(&self) -> &str {
        &self.entry.name
    }

    pub fn size(&self) -> Option<u128> {
        self.entry.size
    }

    pub fn crc(&self) -> Option<u32> {
        self.entry.crc
    }

    pub fn is_dir(&self) -> bool {
        self.entry.is_dir
    }

    pub fn mtime(&self) -> Option<FileTime> {
        self.entry.mtime
    }

    pub fn ctime(&self) -> Option<FileTime> {
        self.entry.ctime
    }

    fn location(&self) -> Location {
        if self.entry.is_dir || !self.entry.has_stream {
            return Location::Empty;
        }
        let Some(folder) = self.folder_index else { return Location::Missing };
        let Some(offset) = self.offset else { return Location::Unlocated(folder) };
        let Some(size) = self.entry.size else { return Location::Unsized(folder) };
        Location::At { folder, stream: self.stream_index.unwrap_or(0), offset, size }
    }
}

type FolderData = Rc<SzResult<Vec<u8>>>;

struct FolderCache {
    /// The result of decoding a folder with a password, and how many unread claims it has.
    entries: HashMap<(usize, Option<String>), (Option<FolderData>, usize)>,
}

/// An opened archive: `SzArchive`.
pub struct SzArchive<'a> {
    view: &'a [u8],
    password: Option<String>,
    pub warnings: Vec<String>,
    pub signature_header: SignatureHeader,
    header: ArchiveHeader,
    files: Vec<SzFile>,
    packed: RefCell<Option<Rc<Vec<Vec<&'a [u8]>>>>>,
    cache: RefCell<FolderCache>,
}

/// Reads the data of one file when called: what `SzFile.extractor` returns.
pub struct Extractor<'a> {
    archive: Rc<SzArchive<'a>>,
    file: usize,
    password: Option<String>,
    claimed: bool,
}

impl<'a> SzArchive<'a> {
    pub fn new(data: &'a [u8], password: Option<&str>) -> SzResult<SzArchive<'a>> {
        let signature_header = headers::parse_signature_header(data)?;
        let mut archive = SzArchive {
            view: data,
            password: password.map(str::to_string),
            warnings: Vec::new(),
            signature_header,
            header: ArchiveHeader::default(),
            files: Vec::new(),
            packed: RefCell::new(None),
            cache: RefCell::new(FolderCache { entries: HashMap::new() }),
        };
        archive.header = archive.read_header()?;
        archive.files = archive.build_file_list();
        Ok(archive)
    }

    pub fn files(&self) -> &[SzFile] {
        &self.files
    }

    fn read_header(&mut self) -> SzResult<ArchiveHeader> {
        let sh = &self.signature_header;
        let n = self.view.len() as u128;
        let start = (SIGNATURE_HEADER_SIZE as u128 + sh.next_header_offset as u128).min(n) as usize;
        let end = (SIGNATURE_HEADER_SIZE as u128 + sh.next_header_offset as u128 + sh.next_header_size as u128)
            .min(n) as usize;
        let header_view = if start < end { &self.view[start..end] } else { &self.view[0..0] };
        let crc = crc32fast::hash(header_view);
        if crc != sh.next_header_crc {
            return Err(SzError::Corrupt(format!(
                "Next header CRC mismatch: expected {:#010x}, computed {:#010x}.",
                sh.next_header_crc, crc
            )));
        }
        if sh.next_header_size == 0 {
            if sh.next_header_offset != 0 {
                return Err(SzError::Corrupt(format!(
                    "An empty next header is stored at offset {:#x}.",
                    sh.next_header_offset
                )));
            }
            return Ok(ArchiveHeader::default());
        }
        let mut reader = Reader::new(header_view);
        let prop_id = reader.u8()?;
        if prop_id == headers::prop::HEADER {
            return headers::parse_header(&mut reader);
        }
        if prop_id == headers::prop::ENCODED_HEADER {
            return self.decode_encoded_header(&mut reader);
        }
        Err(SzError::Corrupt(format!("Unexpected top-level property: {:#x}", prop_id)))
    }

    fn decode_encoded_header(&mut self, reader: &mut Reader) -> SzResult<ArchiveHeader> {
        let enc = headers::parse_encoded_header(reader)?;
        if enc.pack_info.is_none() || enc.folders.is_empty() {
            return Err(SzError::Corrupt("Encoded header has no pack info or folders.".into()));
        }
        let table = enc.packed_streams(self.view)?;
        let packed = &table[0];
        let folder = &enc.folders[0];
        let password = self.password.clone();
        let data = decode_folder(folder, packed, password.as_deref(), "The encoded header cannot be decoded: ")?;
        if let Some(stored) = folder.crc {
            let computed = crc32fast::hash(&data);
            if computed != stored {
                self.warnings.push(format!(
                    "The checksum of the decoded header is {:#010x}, but the archive stores {:#010x}; the file list may be damaged.",
                    computed, stored
                ));
            }
        }
        if data.first() != Some(&headers::prop::HEADER) {
            return Err(decoding_failure(
                folder,
                password.as_deref(),
                "The encoded header does not decode to a plain header.".into(),
            ));
        }
        match headers::parse_header(&mut Reader::new(&data[1..])) {
            Err(e) if e.is_corrupt() => Err(decoding_failure(folder, password.as_deref(), e.message().to_string())),
            other => other,
        }
    }

    fn build_file_list(&mut self) -> Vec<SzFile> {
        let header = &self.header;
        let mut streams = header.unpack_streams();
        let mut files = Vec::with_capacity(header.files.len());
        for entry in &header.files {
            let stream = if entry.has_stream { streams.next() } else { None };
            match stream {
                None => files.push(SzFile { entry: entry.clone(), folder_index: None, stream_index: None, offset: None }),
                Some(stream) => {
                    let mut entry = entry.clone();
                    entry.size = stream.size;
                    entry.crc = stream.crc;
                    files.push(SzFile {
                        entry,
                        folder_index: Some(stream.folder_index),
                        stream_index: Some(stream.index),
                        offset: stream.offset,
                    });
                }
            }
        }
        files
    }

    pub fn folder_encrypted(&self, folder_index: usize) -> bool {
        encrypted(&self.header.folders[folder_index])
    }

    /// Whether the file is in an encrypted folder: `SzFile.encrypted`.
    pub fn file_encrypted(&self, file: &SzFile) -> bool {
        file.folder_index.map(|fi| self.folder_encrypted(fi)).unwrap_or(false)
    }

    fn packed_streams(&self, folder_index: usize) -> SzResult<Rc<Vec<Vec<&'a [u8]>>>> {
        let mut packed = self.packed.borrow_mut();
        if packed.is_none() {
            *packed = Some(Rc::new(self.header.packed_streams(self.view)?));
        }
        let table = packed.as_ref().unwrap().clone();
        let _ = folder_index;
        Ok(table)
    }

    fn decompress_folder(&self, folder_index: usize, password: Option<&str>) -> SzResult<Vec<u8>> {
        let folder = &self.header.folders[folder_index];
        if password.is_none() && encrypted(folder) {
            return Err(SzError::PasswordRequired("Password required for encrypted archive.".into()));
        }
        let table = self.packed_streams(folder_index)?;
        decode_folder(folder, &table[folder_index], password, "")
    }

    fn claim(&self, folder: usize, password: &Option<String>) {
        let mut cache = self.cache.borrow_mut();
        cache.entries.entry((folder, password.clone())).or_insert((None, 0)).1 += 1;
    }

    fn folder_data(&self, folder: usize, password: &Option<String>) -> FolderData {
        let key = (folder, password.clone());
        if let Some((Some(data), _)) = self.cache.borrow().entries.get(&key) {
            return data.clone();
        }
        let data = Rc::new(self.decompress_folder(folder, password.as_deref()));
        let mut cache = self.cache.borrow_mut();
        let entry = cache.entries.entry(key).or_insert((None, 0));
        entry.0 = Some(data.clone());
        data
    }

    fn release(&self, folder: usize, password: &Option<String>) {
        let mut cache = self.cache.borrow_mut();
        let key = (folder, password.clone());
        if let Some(entry) = cache.entries.get_mut(&key) {
            entry.1 = entry.1.saturating_sub(1);
            if entry.1 == 0 {
                cache.entries.remove(&key);
            }
        }
    }
}

/// `SzFile.extractor`: a function that returns the data of the file.
pub fn extractor<'a>(archive: &Rc<SzArchive<'a>>, file: usize, password: Option<&str>) -> Extractor<'a> {
    let pw = match password {
        Some(p) if !p.is_empty() => Some(p.to_string()),
        _ => archive.password.clone(),
    };
    let mut claimed = false;
    if let Location::At { folder, .. } = archive.files[file].location() {
        archive.claim(folder, &pw);
        claimed = true;
    }
    Extractor { archive: archive.clone(), file, password: pw, claimed }
}

impl Extractor<'_> {
    pub fn read(&mut self) -> SzResult<Vec<u8>> {
        let archive = self.archive.clone();
        let file = &archive.files[self.file];
        match file.location() {
            Location::Empty => Ok(Vec::new()),
            Location::Missing => Err(SzError::Corrupt(format!("The header holds no data stream for {}.", file.name()))),
            Location::Unlocated(fi) => Err(SzError::Corrupt(format!(
                "The header stores no sizes for the substreams of folder {}, so the data of {} cannot be located.",
                fi,
                file.name()
            ))),
            Location::Unsized(fi) => Err(SzError::Corrupt(format!(
                "The stored sizes of the other substreams of folder {} exceed the folder, so no data is left for {}.",
                fi,
                file.name()
            ))),
            Location::At { folder, stream, offset, size } => {
                let data = if size == 0 {
                    Vec::new()
                } else {
                    let decoded = archive.folder_data(folder, &self.password);
                    let result = match &*decoded {
                        Ok(bytes) => {
                            let n = bytes.len() as u128;
                            let a = offset.min(n) as usize;
                            let b = (offset + size).min(n) as usize;
                            if a < b {
                                bytes[a..b].to_vec()
                            } else {
                                Vec::new()
                            }
                        }
                        Err(e) => {
                            let e = e.clone();
                            self.done();
                            return Err(e);
                        }
                    };
                    result
                };
                self.done();
                if let Some(crc) = file.crc() {
                    let computed = crc32fast::hash(&data);
                    if computed != crc {
                        return Err(SzError::Checksum(
                            format!(
                                "CRC mismatch for stream {} in folder {}: expected {:#010x}, computed {:#010x}.",
                                stream, folder, crc, computed
                            ),
                            data,
                        ));
                    }
                }
                Ok(data)
            }
        }
    }

    fn done(&mut self) {
        if self.claimed {
            self.claimed = false;
            if let Location::At { folder, .. } = self.archive.files[self.file].location() {
                self.archive.release(folder, &self.password);
            }
        }
    }
}

impl Drop for Extractor<'_> {
    fn drop(&mut self) {
        self.done();
    }
}
