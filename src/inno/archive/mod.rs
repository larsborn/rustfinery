//! Port of `refinery.lib.inno.archive`: parsing Inno Setup installers.
//!
//! - [`InnoArchive::new`] finds the setup data, detects the version by trial parsing as the
//!   reference does, and lists the files.
//! - The records are dynamic ([`value::Rec`]): attributes in the order of the Python classes, so
//!   that `struct_to_json` is reproduced for `meta/setup.json` and `meta/files.json`.
//! - [`InnoArchive::extractor`] reads the data of a file: decrypt, decompress (shared per chunk
//!   like the `SolidStream` of the reference), and undo the call filter.
//!
//! The parts that need the emulator of the setup script (`expand_constants`, `guess_password`,
//! the release narrowing by the setup program and the messages) have hooks here; see
//! [`InnoArchive::expand_constants`].

pub mod bzip2;
pub mod codec;
pub mod crypto;
pub mod decompress;
pub mod loader;
pub mod reader;
pub mod records;
pub mod releases;
pub mod value;
pub mod version;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crypto::EncryptionHeader;
use loader::{OffsetTable, CHUNK_PREFIX};
use reader::Reader;
use records::{TData, TSetup, SETUP_DATA_ENTRY_FLAGS, SETUP_FILE_FLAGS};
use value::Rec;
use version::{InnoVersion, DEFAULT_INNO_VERSION};

/// `InvalidPassword`.
pub fn invalid_password(given: bool) -> Error {
    if given {
        Error::Value("The given password is not correct.".into())
    } else {
        Error::Value("A password is required and none was given.".into())
    }
}

/// `StreamHeader`.
#[derive(Clone, Debug)]
pub struct StreamHeader {
    pub header_crc: u64,
    pub compressed_size: u64,
    pub stored_size: u64,
    /// `StreamCompressionMethod`: 0 store, 1 flate, 2 LZMA1.
    pub compression: u8,
}

impl StreamHeader {
    pub fn parse(reader: &mut Reader, v: &InnoVersion) -> Result<StreamHeader> {
        let header_crc = reader.u32()?;
        let size = if v.ge(6, 7, 0) { reader.u64()? } else { reader.u32()? };
        if v.ge(4, 0, 9) {
            let compression = if reader.u8()? == 0 {
                0
            } else if v.ge(4, 1, 6) {
                2
            } else {
                1
            };
            Ok(StreamHeader { header_crc, compressed_size: size, stored_size: size, compression })
        } else {
            let uncompressed = reader.u32()?;
            let (mut stored, compression) = if size == 0xFFFF_FFFF { (uncompressed, 0) } else { (size, 1) };
            stored += 4 * stored.div_ceil(4096);
            Ok(StreamHeader { header_crc, compressed_size: size, stored_size: stored, compression })
        }
    }
}

/// `InnoStream`: the header and the data of the CRC blocks.
#[derive(Clone, Debug)]
pub struct InnoStream {
    pub header: StreamHeader,
    pub blocks: Vec<Vec<u8>>,
    pub data: Option<Vec<u8>>,
}

impl InnoStream {
    fn parse(reader: &mut Reader, v: &InnoVersion) -> Result<InnoStream> {
        let header = StreamHeader::parse(reader, v)?;
        let mut blocks = Vec::new();
        let mut to_read = header.stored_size as i128;
        while to_read > 4 {
            let size = (to_read - 4).min(0x1000) as usize;
            let _crc = reader.u32()?;
            let data = reader.read(size).to_vec();
            to_read -= 4 + data.len() as i128;
            blocks.push(data);
        }
        Ok(InnoStream { header, blocks, data: None })
    }
}

/// `InnoArchive.read_stream`: decompress the blocks of a stream.
pub fn read_stream(stream: &InnoStream) -> Result<Vec<u8>> {
    match stream.header.compression {
        0 => Ok(stream.blocks.concat()),
        2 => {
            let Some(first) = stream.blocks.first() else {
                return Err(Error::Value("StopIteration".into()));
            };
            let props = &first[..first.len().min(5)];
            let mut data = first[props.len()..].to_vec();
            for block in &stream.blocks[1..] {
                data.extend_from_slice(block);
            }
            decompress::lzma1_all(props, &data)
        }
        1 => decompress::inflate_all(&stream.blocks.concat()),
        c => Err(Error::Value(format!("Invalid compression value {}", c))),
    }
}

/// `InnoFile`.
#[derive(Clone)]
pub struct InnoFile {
    pub index: usize,
    pub version: InnoVersion,
    /// The `SetupDataEntry`.
    pub meta: Rec,
    pub path: String,
    pub dupe: bool,
    /// The index of the `SetupFile` in `TSetup.files`.
    pub setup: Option<usize>,
    /// `CompressionMethod` of the header.
    pub compression_method: Option<i64>,
    pub crypto: Option<EncryptionHeader>,
    /// The flags of the `SetupFile` (`SetupFileFlags`).
    pub setup_flags: u64,
}

impl InnoFile {
    pub fn tags(&self) -> u64 {
        if self.setup.is_some() {
            self.setup_flags
        } else {
            0
        }
    }

    /// The names of the `SetupFileFlags` of the file.
    pub fn tag_names(&self) -> Vec<&'static str> {
        SETUP_FILE_FLAGS.names(self.tags())
    }

    pub fn unicode(&self) -> bool {
        self.version.unicode()
    }

    pub fn flags(&self) -> u64 {
        self.meta.int("Flags") as u64
    }

    /// `compression`: the method, or store if the chunk is not compressed.
    pub fn compression(&self) -> Option<i64> {
        if self.flags() & SETUP_DATA_ENTRY_FLAGS.value("ChunkCompressed") as u64 != 0 {
            self.compression_method
        } else {
            Some(0)
        }
    }

    pub fn offset(&self) -> u64 {
        self.meta.u64("Offset")
    }

    pub fn size(&self) -> u64 {
        self.meta.u64("FileSize")
    }

    pub fn date(&self) -> Option<String> {
        records::date_text(self.meta.v("FileTime"))
    }

    pub fn first_slice(&self) -> u64 {
        self.meta.u64("FirstSlice")
    }

    pub fn chunk_offset(&self) -> u64 {
        self.meta.u64("ChunkOffset")
    }

    pub fn chunk_length(&self) -> u64 {
        self.meta.u64("ChunkSize")
    }

    pub fn checksum(&self) -> &[u8] {
        self.meta.bytes("Checksum").unwrap_or(&[])
    }

    pub fn checksum_type(&self) -> i64 {
        self.meta.int("ChecksumType") as i64
    }

    pub fn encrypted(&self) -> bool {
        self.flags() & SETUP_DATA_ENTRY_FLAGS.value("ChunkEncrypted") as u64 != 0
    }

    pub fn filtered(&self) -> bool {
        self.flags() & SETUP_DATA_ENTRY_FLAGS.value("CallInstructionOptimized") as u64 != 0
    }

    /// `check`: the checksum of the data, `None` without a checksum.
    pub fn check(&self, data: &[u8]) -> Option<Vec<u8>> {
        use md5::Digest as _;
        match self.checksum_type() {
            0 => None,
            1 => Some(crate::units::compression::zl::adler32(data).to_le_bytes().to_vec()),
            2 => Some(crc32fast::hash(data).to_le_bytes().to_vec()),
            3 => Some(md5::Md5::digest(data).to_vec()),
            4 => Some(sha1::Sha1::digest(data).to_vec()),
            _ => Some(sha2::Sha256::digest(data).to_vec()),
        }
    }
}

/// `InnoParseResult`.
pub struct ParseResult {
    pub version: InnoVersion,
    pub streams: Vec<InnoStream>,
    pub files: Vec<InnoFile>,
    pub warnings: usize,
    pub failures: Vec<String>,
    pub setup_info: Option<TSetup>,
    pub setup_data: Option<TData>,
    pub encryption: Option<EncryptionHeader>,
}

impl ParseResult {
    fn ok(&self) -> bool {
        self.warnings == 0 && self.failures.is_empty()
    }
}

/// The logging of the unit that uses the archive.
#[derive(Clone, Copy, Default)]
pub struct Logger<'a> {
    pub args: Option<&'a crate::args::Args>,
}

impl Logger<'_> {
    pub fn debug(&self, message: impl AsRef<str>) {
        if let Some(args) = self.args {
            args.log_debug(message.as_ref());
        }
    }

    pub fn info(&self, message: impl AsRef<str>) {
        if let Some(args) = self.args {
            args.log_info(message.as_ref());
        }
    }

    pub fn warn(&self, message: impl AsRef<str>) {
        if let Some(args) = self.args {
            args.log_warn(message.as_ref());
        }
    }
}

/// A decoded chunk, shared by the files in it: the `SolidStream` of the reference.
struct Chunked {
    data: Vec<u8>,
    error: Option<String>,
}

/// `InnoArchive`.
pub struct InnoArchive {
    pub meta: OffsetTable,
    pub data: Rc<Vec<u8>>,
    /// Where the blobs of the file data are in `data`.
    pub blobs: (usize, usize),
    pub version: InnoVersion,
    pub codec: String,
    pub script_codec: String,
    pub setup_info: TSetup,
    pub setup_data: TData,
    pub files: Vec<InnoFile>,
    pub streams: Vec<InnoStream>,
    pub encryption: Option<EncryptionHeader>,
    password: RefCell<Option<String>>,
    password_guessed: Cell<bool>,
    chunks: RefCell<HashMap<(u64, u64, Option<String>), Rc<Chunked>>>,
    /// The cached `release` and `_constants_without_script` (agent E1, `releases.rs`).
    pub(crate) host_cache: releases::ArchiveCache,
    /// `_script_emulator` (agent E2A): the emulator of the script, built once; `None` inside when
    /// the archive has no script or the script cannot be emulated.
    pub(crate) script_emulator: RefCell<Option<Option<Box<crate::inno::emulator::IFPSEmulator>>>>,
}

pub const OFFSETS_PATH: &str = "RCDATA/11111";

/// The resource with the offset table: `data | perc('RCDATA/11111')`, exactly one.
#[cfg(feature = "formats-pe")]
fn offsets_resource(data: &[u8]) -> Result<Vec<u8>> {
    use crate::chunk::Chunk;
    use crate::unit::Out;
    let interface = crate::unit::interface("perc").ok_or_else(|| Error::Critical("the unit perc is missing".into()))?;
    let mut args = crate::args::Args::from_command_line(interface, &[OFFSETS_PATH.to_string()])?;
    args.generic.quiet = true;
    let mut perc = crate::units::formats::pe::perc::PeRc;
    let mut out = Out::default();
    crate::extract::extract(&mut perc, &Chunk::new(data.to_vec()), &args, &mut out)?;
    let mut chunks = out.chunks.into_iter();
    match (chunks.next(), chunks.next()) {
        (Some(chunk), None) => Ok(chunk.data),
        _ => Err(Error::Value("expected exactly one resource".into())),
    }
}

impl InnoArchive {
    pub fn new(data: Vec<u8>, log: Logger) -> Result<InnoArchive> {
        let leniency = log.args.map(|a| a.generic.lenient).unwrap_or(0);
        let meta = match OffsetTable::find_in_binary(&data)? {
            Some(meta) => meta,
            None => {
                let resource = offsets_resource(&data).map_err(|_| {
                    Error::Value(format!("Could not find TSetupOffsets PE resource at {}", OFFSETS_PATH))
                })?;
                OffsetTable::parse(&resource)?
            }
        };
        let base = (meta.base as usize).min(data.len());
        let end = (meta.base.saturating_add(meta.total_size) as usize).min(data.len()).max(base);
        let inno_data = &data[base..end];
        let mut inno = Reader::new(inno_data);
        let blobsize = meta.info_offset - meta.data_offset;
        inno.seek(meta.data_offset.max(0) as usize);
        let blob_start = base + inno.tell();
        let blob = if blobsize < 0 { inno.read_rest() } else { inno.read(blobsize as usize) };
        let blobs = (blob_start, blob_start + blob.len());
        let mut header = inno.read(16).to_vec();
        let version;
        let method;
        let header_text;
        match InnoVersion::parse_legacy(&header) {
            Ok(v) => {
                version = v;
                let end = header.iter().position(|b| *b == 0x1A).unwrap_or(header.len());
                header_text = header[..end].iter().map(|b| *b as char).collect::<String>();
                method = "legacy";
            }
            Err(_) => {
                header.extend_from_slice(inno.read(64 - 16));
                match InnoVersion::parse(&header) {
                    Ok(v) => {
                        version = v;
                        let end = header.iter().position(|b| *b == 0).unwrap_or(header.len());
                        header_text = header[..end].iter().map(|b| *b as char).collect::<String>();
                        method = "modern";
                    }
                    Err(_) => {
                        if let Some(iv) = meta.iv {
                            version = iv;
                            method = "magic";
                            header_text = crate::value::bytes_repr(&header);
                        } else {
                            let end = header.iter().position(|b| *b == 0).unwrap_or(header.len());
                            let name = &header[..end];
                            let rest = &header[end.min(header.len())..];
                            let rest = if rest.is_empty() { rest } else { &rest[1..] };
                            let text = if rest.iter().any(|b| *b != 0) {
                                name.iter().map(|b| format!("{:02x}", b)).collect::<String>()
                            } else {
                                name.iter().map(|b| *b as char).collect::<String>()
                            };
                            if leniency < 1 {
                                return Err(Error::Value(format!("unable to parse header identifier \"{}\"", text)));
                            }
                            version = DEFAULT_INNO_VERSION;
                            method = "broken";
                            header_text = text;
                        }
                    }
                }
            }
        }
        log.info(format!("inno {} via {} header: {}", version, method, header_text));
        let inno_start = inno.tell();

        let all = version::versions();
        let index = if !version.is_ambiguous() {
            all.iter().position(|v| *v == version).unwrap_or(0)
        } else {
            all.iter().enumerate().filter(|(_, v)| **v <= version).map(|(k, _)| k).max().unwrap_or(0)
        };
        let mut lower = index;
        let upper = index + 1;
        loop {
            let prev = if lower == 0 { all.len() - 1 } else { lower - 1 };
            let cond = (lower > 0 && version::ambiguous(&all[prev])) || all[prev].semver() == all[lower].semver();
            if !cond {
                break;
            }
            if lower == 0 {
                // The reference would index with -1 and loop; this cannot happen with the table.
                break;
            }
            lower -= 1;
        }
        let mut candidates = vec![version];
        candidates.extend_from_slice(&all[lower..upper.min(all.len())]);
        candidates.extend_from_slice(&all[upper.min(all.len())..]);
        candidates.extend_from_slice(&all[..lower]);

        let blob_view = &data[blobs.0..blobs.1];
        let mut results: Vec<ParseResult> = Vec::new();
        let mut best: Option<InnoVersion> = None;
        let mut best_score = 0usize;
        let mut first_error: Option<Error> = None;
        let mut result: Option<ParseResult> = None;
        let mut success = false;
        for v in candidates {
            inno.seekset(inno_start as i64);
            if inno.eof() {
                return Err(Error::Value("EOFError".into()));
            }
            if v.legacy() {
                inno.seekrel(-48);
            }
            let parsed = Self::try_parse_as(&mut inno, blob_view, &v, &log);
            let current = match parsed {
                Ok(r) => r,
                Err(e) => {
                    log.info(format!("exception while parsing as {}: {}", v, e));
                    let message = e.to_string();
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                    ParseResult {
                        version: v,
                        streams: vec![],
                        files: vec![],
                        warnings: 1,
                        failures: vec![message],
                        setup_info: None,
                        setup_data: None,
                        encryption: None,
                    }
                }
            };
            if current.ok() {
                success = true;
                if v != version {
                    log.info(format!("inno {} via closest match: {}", v, header_text));
                }
                result = Some(current);
                break;
            }
            // Only a parse without an exception can be the best one, since an exception is a
            // failure. A version that is tried twice parses the same way twice.
            if current.failures.is_empty() && (best.is_none() || current.warnings < best_score) {
                best_score = current.warnings;
                best = Some(current.version);
            }
            if current.setup_info.is_some() {
                match results.iter().position(|r| r.version == current.version) {
                    Some(k) => results[k] = current,
                    None => results.push(current),
                }
            }
        }
        let result = match (success, result) {
            (true, Some(r)) => r,
            _ => {
                if let Some(k) = best.and_then(|v| results.iter().position(|r| r.version == v)) {
                    let b = results.swap_remove(k);
                    log.warn(format!("using parse result for {} with {} warnings", b.version, b.warnings));
                    b
                } else {
                    if results.is_empty() {
                        return Err(first_error.unwrap_or_else(|| Error::Value("no parser for any known Inno version worked".into())));
                    }
                    let mut k = 0;
                    for (j, r) in results.iter().enumerate() {
                        if r.failures.len() < results[k].failures.len() {
                            k = j;
                        }
                    }
                    let r = results.swap_remove(k);
                    log.warn(format!("using parse result for {} with {} failures", r.version, r.failures.len()));
                    for (j, failure) in r.failures.iter().enumerate() {
                        log.info(format!("failure {}: {}", j + 1, failure));
                    }
                    r
                }
            }
        };
        let version = result.version;
        let setup_info = result.setup_info.ok_or_else(|| Error::Value("no setup information".into()))?;
        let setup_data = result.setup_data.ok_or_else(|| Error::Value("no setup data".into()))?;
        let codec = setup_info.codec.clone();
        let script_codec = if version.unicode() { "latin1".to_string() } else { codec.clone() };
        let mut archive = InnoArchive {
            meta,
            data: Rc::new(data),
            blobs,
            version,
            codec,
            script_codec,
            setup_info,
            setup_data,
            files: result.files,
            streams: result.streams,
            encryption: result.encryption,
            password: RefCell::new(None),
            password_guessed: Cell::new(false),
            chunks: RefCell::new(HashMap::new()),
            host_cache: releases::ArchiveCache::default(),
            script_emulator: RefCell::new(None),
        };
        let mut paths = Vec::new();
        for file in &archive.files {
            let path = match archive.expand_constants(&file.path) {
                Ok(p) => p,
                Err(e) => {
                    log.warn(format!("keeping the constants of {}: {}", file.path, e));
                    file.path.clone()
                }
            };
            let path = path.replace('\\', "/");
            let path = match path.rfind(":/") {
                Some(k) => {
                    let drive = &path[..k];
                    let rest = &path[k + 2..];
                    if drive.chars().count() == 1 {
                        format!("{}/{}", drive, rest)
                    } else {
                        rest.to_string()
                    }
                }
                None => path,
            };
            paths.push(format!("data/{}", path));
        }
        for (file, path) in archive.files.iter_mut().zip(paths) {
            file.path = path;
        }
        Ok(archive)
    }

    fn try_parse_as(inno: &mut Reader, blobs: &[u8], v: &InnoVersion, log: &Logger) -> Result<ParseResult> {
        let _ = blobs;
        let encryption = if v.ge(6, 5, 0) {
            let expected = inno.u32()? as u32;
            let e = EncryptionHeader::parse_v3(inno)?;
            let computed = crc32fast::hash(&e.raw);
            if expected != computed {
                return Err(Error::Value("Encryption header failed the CRC check.".into()));
            }
            if e.scope == 2 {
                return Err(Error::Value("This archive uses full encryption, support has not yet been added.".into()));
            }
            Some(e)
        } else {
            None
        };
        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(InnoStream::parse(inno, v)?);
        }
        log.debug(format!("{} parsing stream 1 (TData)", v));
        let data1 = read_stream(&streams[1])?;
        let stream1 = TData::parse(&data1, v)?;
        streams[1].data = Some(data1);
        let mut files: Vec<InnoFile> = stream1
            .entries
            .iter()
            .enumerate()
            .map(|(index, meta)| InnoFile {
                index,
                version: *v,
                meta: meta.clone(),
                path: String::new(),
                dupe: false,
                setup: None,
                compression_method: None,
                crypto: None,
                setup_flags: 0,
            })
            .collect();
        log.debug(format!("{} parsing stream 0 (TSetup)", v));
        let data0 = read_stream(&streams[0])?;
        let stream0 = TSetup::parse(&data0, v, encryption.as_ref())?;
        streams[0].data = Some(data0);
        let method = stream0.header.rec.get("CompressionMethod").map(|m| m.as_int() as i64);
        for file in files.iter_mut() {
            file.compression_method = method;
            file.crypto = Some(stream0.header.encryption.clone());
        }
        let mut path_dedup: IndexMap<String, Vec<usize>> = IndexMap::new();
        for (k, sf) in stream0.files.iter().enumerate() {
            let location = sf.u64("Location");
            let source = sf.str("Source").unwrap_or("");
            let kind = sf.int("Type");
            if location == records::EXTERNAL_LOCATION || kind != 0 || !source.is_empty() {
                let mut msg = format!(
                    "skipping file: offset=0x{:08X} type={}",
                    location,
                    sf.v("Type").enum_name().unwrap_or("?")
                );
                if !source.is_empty() {
                    msg = format!("{} src={}", msg, source);
                }
                log.debug(msg);
                continue;
            }
            if location as usize >= files.len() {
                log.warn(format!(
                    "parsed {} entries, ignoring invalid setup reference to entry {}",
                    files.len(),
                    location + 1
                ));
                continue;
            }
            let path = sf.str("Destination").unwrap_or("").replace('\\', "/");
            path_dedup.entry(path.clone()).or_default().push(k);
            let f = &mut files[location as usize];
            f.setup = Some(k);
            f.setup_flags = sf.flags("Flags");
            f.path = path;
        }
        let snapshot: Vec<(String, Vec<usize>)> = path_dedup.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        for (path, infos) in snapshot {
            if infos.len() == 1 {
                continue;
            }
            path_dedup.shift_remove(&path);
            for k in infos {
                let sf = &stream0.files[k];
                let check = sf.rec("Condition").and_then(|c| c.str("Check")).unwrap_or("");
                if !check.is_empty() {
                    let condition = collapse_whitespace(check);
                    let np = format!("{}/{}", condition, path);
                    path_dedup.entry(np).or_default().push(k);
                }
            }
        }
        for (path, infos) in path_dedup.iter() {
            let location = |k: usize| stream0.files[k].u64("Location") as usize;
            if infos.len() == 1 {
                files[location(infos[0])].path = path.clone();
                continue;
            }
            let mut bycheck: IndexMap<(Vec<u8>, u64), usize> = IndexMap::new();
            let mut onefile: Option<usize> = None;
            for &info in infos {
                let at = location(info);
                let file = &mut files[at];
                if file.checksum_type() < 3 {
                    bycheck.clear();
                    break;
                }
                let key = (file.checksum().to_vec(), file.size());
                if bycheck.contains_key(&key) {
                    log.debug(format!("skipping exact duplicate: {}", path));
                    file.dupe = true;
                    continue;
                }
                bycheck.insert(key, info);
                onefile = Some(at);
            }
            let mut list = infos.clone();
            if !bycheck.is_empty() {
                if bycheck.len() == 1 {
                    if let Some(at) = onefile {
                        files[at].path = path.clone();
                    }
                    continue;
                }
                list = bycheck.values().copied().collect();
            }
            for (k, info) in list.iter().enumerate() {
                files[location(*info)].path = format!("{}[{}]", path, k);
            }
        }
        let width = files.len().to_string().len();
        for (k, file) in files.iter_mut().enumerate() {
            if file.dupe {
                continue;
            }
            if file.path.is_empty() {
                log.debug(format!("file {} does not have a path", k));
                file.path = format!("raw/FileData{:0width$}", k, width = width);
            }
        }
        let warnings = files.iter().filter(|f| f.setup.is_none()).count();
        let mut failures = Vec::new();
        for file in files.iter().filter(|f| f.size() > 0) {
            if failures.len() >= 5 {
                break;
            }
            if file.setup.is_none() {
                failures.push(format!("file {} had no associated metadata", file.path));
            }
        }
        Ok(ParseResult {
            version: *v,
            streams,
            files,
            warnings,
            failures,
            setup_info: Some(stream0),
            setup_data: Some(stream1),
            encryption,
        })
    }

    /// The decompressed setup header stream (`streams.TSetup.data`).
    pub fn tsetup_data(&self) -> Option<&[u8]> {
        self.streams.first().and_then(|s| s.data.as_deref())
    }

    /// The decompressed file entry stream (`streams.TData.data`).
    pub fn tdata_data(&self) -> Option<&[u8]> {
        self.streams.get(1).and_then(|s| s.data.as_deref())
    }

    pub fn uninstaller(&self) -> Result<Vec<u8>> {
        match self.streams.get(2) {
            Some(stream) => read_stream(stream),
            None => Err(Error::Value("no uninstaller stream".into())),
        }
    }

    /// `ifps`: the arguments of `IFPSFile.Parse` for the embedded script: the script, its codec,
    /// whether the setup is a Unicode one, and the load flags of DLL imports.
    pub fn script_parameters(&self) -> Option<(&[u8], &str, bool, Option<u32>)> {
        let script = self.setup_info.header.compiled_code.as_deref()?;
        if script.is_empty() {
            return None;
        }
        let flags = if self.version.ge(5, 2, 0) { Some(2) } else { None };
        Some((script, &self.script_codec, self.version.unicode(), flags))
    }

    /// `expand_constants`: expands the constants in a text of the installer as Setup would on the
    /// machine that the archive assumes.
    ///
    /// PHASE 2 HOOK: the reference runs the script emulator (`emulator.reset().expand_constant`)
    /// when there is a script and `SetupConstants.expand` of `host.py` otherwise. Until those
    /// are ported, this is a passthrough that only resolves the escape `{{`.
    pub fn expand_constants(&self, text: &str) -> Result<String> {
        // With a script, the reference expands through the emulator (`_script_emulator`), whose
        // constants are those of `_constants_without_script` but for code constants, which run a
        // function of the script.
        if self.script_emulator.borrow().is_none() {
            let emulator = if self.script_parameters().is_some() {
                crate::inno::emulator::IFPSEmulator::of_archive(self, crate::inno::config::archive_config()).ok().map(Box::new)
            } else {
                None
            };
            *self.script_emulator.borrow_mut() = Some(emulator);
        }
        if let Some(Some(emulator)) = self.script_emulator.borrow_mut().as_mut() {
            emulator.reset(false).map_err(|e| Error::Value(e.to_display_string()))?;
            return emulator.expand_constant(text, None).map_err(|e| Error::Value(e.to_display_string()));
        }
        let host = self.constants_without_script().map_err(|e| Error::Value(e.to_display_string()))?;
        host.expand(text, None, None).map_err(|e| Error::Value(e.to_display_string()))
    }

    /// `get_encrypted_sample`: the smallest encrypted file.
    pub fn get_encrypted_sample(&self) -> Option<&InnoFile> {
        let mut best: Option<&InnoFile> = None;
        for f in &self.files {
            let key = (!f.encrypted(), f.size());
            match best {
                None => best = Some(f),
                Some(b) if key < (!b.encrypted(), b.size()) => best = Some(f),
                _ => {}
            }
        }
        best.filter(|f| f.encrypted())
    }

    /// `guess_password`: emulates the installation (agent E2C) with Setup's test of the password
    /// against the smallest encrypted file, and takes the first password that the script reveals
    /// and that passes the test.
    pub fn guess_password(&self, timeout: u64, log: &Logger) -> bool {
        use crate::inno::emulation::Event;
        if self.password_guessed.get() {
            return self.password.borrow().is_some();
        }
        self.password_guessed.set(true);
        if let Some(file) = self.get_encrypted_sample() {
            log.debug("attempting to automatically determine password from the embedded script");
            if self.script_parameters().is_none() {
                log.info("the archive has no script to determine the password from");
                return false;
            }
            if self.script_emulator.borrow().is_none() {
                match crate::inno::emulator::IFPSEmulator::of_archive(self, crate::inno::config::archive_config()) {
                    Ok(emulator) => *self.script_emulator.borrow_mut() = Some(Some(Box::new(emulator))),
                    Err(error) => {
                        *self.script_emulator.borrow_mut() = Some(None);
                        log.info(format!("emuluation failed: {}", error.to_display_string()));
                        return false;
                    }
                }
            }
            let mut cache = self.script_emulator.borrow_mut();
            let Some(Some(emulator)) = cache.as_mut() else {
                log.info("emuluation failed: the script cannot be emulated");
                return false;
            };
            // Python lets an error of the test end the emulation; the test here reports it as a
            // failed test and remembers it.
            let test_error: RefCell<Option<String>> = RefCell::new(None);
            let password_test = |candidate: &str| -> bool {
                match self.check_password(file, candidate) {
                    Ok(ok) => ok,
                    Err(error) => {
                        test_error.borrow_mut().get_or_insert_with(|| error.to_string());
                        false
                    }
                }
            };
            let mut found: Option<String> = None;
            let mut sink = |event: &Event| -> bool {
                match event {
                    Event::ScriptError(e) => {
                        log.info(e.to_string());
                        true
                    }
                    Event::EmulationError(e) => {
                        log.info(e.to_string());
                        true
                    }
                    Event::Password(p) if password_test(p) => {
                        log.info(format!("found password via emulation: {p}"));
                        found = Some(p.clone());
                        false
                    }
                    _ => true,
                }
            };
            let info = &self.setup_info;
            let result = emulator.emulate_installation(Some(info), "", Some(timeout as f64), Some(&password_test), &mut sink);
            drop(cache);
            if let Some(password) = found {
                *self.password.borrow_mut() = Some(password);
                return true;
            }
            if let Some(error) = test_error.into_inner() {
                log.info(format!("emuluation failed: {error}"));
                return false;
            }
            match result {
                Ok(()) => log.info("no valid password found via emulation"),
                Err(error) => log.info(format!("emuluation failed: {}", error.to_display_string())),
            }
            false
        } else {
            *self.password.borrow_mut() = Some(String::new());
            true
        }
    }

    pub fn set_password(&self, password: Option<String>) {
        *self.password.borrow_mut() = password;
    }

    pub fn password(&self) -> Option<String> {
        self.password.borrow().clone()
    }

    /// `check_password`.
    pub fn check_password(&self, file: &InnoFile, password: &str) -> Result<bool> {
        match self.read_stored_chunk(file, Some(password), true) {
            Ok(_) => Ok(true),
            Err(ChunkError::InvalidPassword(_)) => Ok(false),
            Err(ChunkError::Other(e)) => Err(e),
        }
    }

    fn read_stored_chunk(&self, file: &InnoFile, password: Option<&str>, check_only: bool) -> std::result::Result<Vec<u8>, ChunkError> {
        let stored = self.password.borrow().clone();
        let password = password.map(str::to_string).or(stored);
        let blobs = &self.data[self.blobs.0..self.blobs.1];
        let offset = file.chunk_offset();
        let mut length = file.chunk_length();
        if offset as u128 + length as u128 > blobs.len() as u128 {
            return Err(ChunkError::Other(Error::Key(format!(
                "Chunk spans 0x{:X} bytes; data is located at 0x{:X}-0x{:X}.",
                blobs.len(),
                offset,
                offset as u128 + length as u128
            ))));
        }
        let mut reader = Reader::new(blobs);
        reader.seek(offset as usize);
        let prefix = reader.read(4);
        if prefix != CHUNK_PREFIX {
            return Err(ChunkError::Other(Error::Value(format!(
                "Error reading chunk at offset 0x{:X}; invalid magic {}.",
                offset,
                prefix.iter().map(|b| format!("{:02x}", b)).collect::<String>()
            ))));
        }
        let mut password_bytes = None;
        if file.encrypted() {
            let Some(crypto) = &file.crypto else {
                return Err(ChunkError::Other(Error::Value(format!(
                    "File {} is encrypted, but no password type was set.",
                    file.path
                ))));
            };
            let Some(password) = &password else {
                return Err(ChunkError::InvalidPassword(false));
            };
            let codec_name = if file.unicode() { "utf-16le" } else { self.script_codec.as_str() };
            let bytes = codec::encode(password, codec_name).map_err(|e| ChunkError::Other(e.into()))?;
            if !crypto.test(&bytes).map_err(ChunkError::Other)? {
                return Err(ChunkError::InvalidPassword(true));
            }
            length += crypto.salt_length() as u64;
            password_bytes = Some(bytes);
        }
        if check_only {
            return Ok(Vec::new());
        }
        let data = reader.read_exactly(length as usize).map_err(ChunkError::Other)?;
        match (&password_bytes, &file.crypto) {
            (Some(pw), Some(crypto)) => crypto
                .decrypt(pw, data, file.chunk_offset(), file.first_slice() as u32)
                .map_err(ChunkError::Other),
            _ => Ok(data.to_vec()),
        }
    }

    /// `_chunk_pieces`, decoded completely: the data and the error that ended it.
    fn decode_chunk(&self, file: &InnoFile, password: Option<&str>, log: &Logger) -> Chunked {
        let stored = match self.read_stored_chunk(file, password, false) {
            Ok(data) => data,
            Err(ChunkError::InvalidPassword(given)) => {
                return Chunked { data: Vec::new(), error: Some(invalid_password(given).to_string()) }
            }
            Err(ChunkError::Other(e)) => return Chunked { data: Vec::new(), error: Some(e.to_string()) },
        };
        let method = file.compression();
        let name = method.and_then(|m| records::COMPRESSION_METHOD.name_of(m)).unwrap_or("None");
        log.debug(format!("decompressing chunk at {:#010x} using {}", file.chunk_offset(), name));
        let decoded = match method {
            None | Some(0) => decompress::Decoded { data: stored, error: None },
            Some(3) => match decompress::lzma1_properties(&stored[..stored.len().min(5)]) {
                Ok(props) => decompress::lzma1(props, &stored[stored.len().min(5)..]),
                Err(e) => decompress::Decoded { data: Vec::new(), error: Some(e) },
            },
            Some(4) => match decompress::lzma2_properties(&stored[..stored.len().min(1)]) {
                Ok(ds) => decompress::lzma2(ds, &stored[stored.len().min(1)..]),
                Err(e) => decompress::Decoded { data: Vec::new(), error: Some(e) },
            },
            Some(2) => decompress::bzip2(&stored),
            Some(1) => decompress::inflate(&stored),
            _ => decompress::Decoded { data: stored, error: None },
        };
        let error = decoded.error.map(|e| {
            if file.encrypted() {
                invalid_password(password.is_some()).to_string()
            } else {
                e.to_string()
            }
        });
        Chunked { data: decoded.data, error }
    }

    /// `extractor(file, password)()`: the data of a file without checks.
    pub fn read_file(&self, file: &InnoFile, password: Option<&str>, log: &Logger) -> Result<Vec<u8>> {
        if file.encrypted() && password.is_none() && self.password.borrow().is_none() {
            return Err(invalid_password(false));
        }
        let size = file.size() as usize;
        let mut data = if size == 0 {
            Vec::new()
        } else {
            let key = (file.chunk_offset(), file.chunk_length(), password.map(str::to_string));
            let known = self.chunks.borrow().get(&key).cloned();
            let chunk = match known {
                Some(c) => c,
                None => {
                    let c = Rc::new(self.decode_chunk(file, password, log));
                    self.chunks.borrow_mut().insert(key, c.clone());
                    c
                }
            };
            let offset = file.offset() as usize;
            let end = offset.saturating_add(size);
            if chunk.data.len() >= end {
                chunk.data[offset..end].to_vec()
            } else if let Some(error) = &chunk.error {
                return Err(Error::Value(error.clone()));
            } else {
                // `SolidStreamTruncated`: the reference returns the partial data.
                chunk.data.get(offset..).map(|d| d.to_vec()).unwrap_or_default()
            }
        };
        if file.filtered() {
            if file.version.ge(5, 2, 0) {
                data = filter_new(data, file.version.ge(5, 3, 9));
            } else {
                filter_old(&mut data);
            }
        }
        Ok(data)
    }

    /// `check_file`: the data, or `InnoChecksumMismatch` as a partial result.
    pub fn check_file(&self, file: &InnoFile, data: Vec<u8>) -> Result<Vec<u8>> {
        if let Some(cs) = file.check(&data) {
            if cs.as_slice() != file.checksum() {
                let hex = |b: &[u8]| b.iter().map(|b| format!("{:02X}", b)).collect::<String>();
                return Err(Error::Partial {
                    message: format!("checksum error; computed:{} expected:{}", hex(&cs), hex(file.checksum())),
                    partial: data,
                });
            }
        }
        Ok(data)
    }
}

enum ChunkError {
    InvalidPassword(bool),
    Other(Error),
}

/// `re.sub('\\s+', '-', text)` with the whitespace of Python's `str`.
fn collapse_whitespace(text: &str) -> String {
    let mut out = String::new();
    let mut in_space = false;
    for c in text.chars() {
        let space = c.is_whitespace() || ('\x1c'..='\x1f').contains(&c);
        if space {
            if !in_space {
                out.push('-');
            }
            in_space = true;
        } else {
            out.push(c);
            in_space = false;
        }
    }
    out
}

/// `_filter_new`: undo the call/jump filter of 5.2.0 and later.
pub fn filter_new(data: Vec<u8>, flip_high_byte: bool) -> Vec<u8> {
    let block_size = 0x10000usize;
    let mut out = data;
    let n = out.len();
    let mut i = 0usize;
    while n - i >= 5 {
        let c = out[i];
        let left = block_size - (i % block_size);
        i += 1;
        if (c == 0xE8 || c == 0xE9) && left >= 5 {
            let a = [out[i], out[i + 1], out[i + 2], out[i + 3]];
            i += 4;
            if a[3] == 0 || a[3] == 0xFF {
                let mut rel = (a[0] as u32 | (a[1] as u32) << 8 | (a[2] as u32) << 16) as i64;
                rel -= (i & 0xFFFFFF) as i64;
                out[i - 4] = (rel & 0xFF) as u8;
                out[i - 3] = ((rel >> 8) & 0xFF) as u8;
                out[i - 2] = ((rel >> 16) & 0xFF) as u8;
                if flip_high_byte && (rel & 0x800000) != 0 {
                    out[i - 1] = !out[i - 1];
                }
            }
        }
    }
    out
}

/// `_filter_old`: undo the call filter before 5.2.0.
pub fn filter_old(data: &mut [u8]) {
    let mut left = 0u32;
    let addr_offset: u32 = 5;
    let mut addr: u32 = 0;
    for c in data.iter_mut() {
        if left == 0 {
            if *c == 0xE8 || *c == 0xE9 {
                addr = (!addr_offset).wrapping_add(1);
                left = 4;
            }
        } else {
            addr = addr.wrapping_add(*c as u32);
            *c = (addr & 0xFF) as u8;
            addr >>= 8;
            left -= 1;
        }
    }
}

/// `is_inno_setup`.
pub fn is_inno_setup(data: &[u8]) -> bool {
    if !data.starts_with(b"MZ") {
        return false;
    }
    if !crate::id::buffer_contains(data, CHUNK_PREFIX) {
        return false;
    }
    for marker in [
        &b"Inno Setup Setup Data"[..],
        b"Inno Setup Messages",
        b"<description>Inno Setup</description>",
        b"InnoSetupLdrWindow",
        b"This installation was built with Inno Setup",
    ] {
        if crate::id::buffer_contains(data, marker) {
            return true;
        }
    }
    loader::SETUP_MAGIC_TO_VERSION.iter().any(|(m, _)| crate::id::buffer_contains(data, m.as_slice()))
}
