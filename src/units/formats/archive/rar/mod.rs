//! A RAR archive reader: a port of `refinery.lib.unrar`.
//!
//! [`RarFile`] parses the headers of one volume and decompresses its members. The reference
//! reads the members of a solid archive through `refinery.lib.solid.SolidStream`; this port
//! decodes each solid chain once, in order, and keeps the result of every member, which yields
//! the same data and the same errors for every member, whatever the order in which they are read.

pub mod crc;
pub mod crypt;
pub mod filters;
pub mod headers;
pub mod pe;
pub mod ppm;
pub mod reader;
pub mod unpack;
pub mod unpack15;
pub mod unpack20;
pub mod unpack30;
pub mod unpack50;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use headers::{FileEntry, HashType, MainHeader, RarFormat};
use unpack15::Unpack15;
use unpack20::Unpack20;
use unpack30::Unpack30;
use unpack50::Unpack50;

pub use headers::{RAR_HEADER_V14, RAR_HEADER_V15, RAR_HEADER_V50};

/// The exceptions of `refinery.lib.unrar`, and the Python exceptions that can occur in it.
#[derive(Clone, Debug)]
pub enum RarError {
    /// `RarMissingPassword`.
    MissingPassword(Option<String>),
    /// `RarInvalidPassword`.
    InvalidPassword,
    /// `RarInvalidChecksum`.
    InvalidChecksum { hash_type: &'static str, name: String, data: Vec<u8>, expected: Vec<u8>, computed: Vec<u8> },
    /// `RarCorruptArchive`, with the index of the member that is corrupt.
    Corrupt { message: String, partial: Option<Vec<u8>>, entry: Option<usize> },
    /// `MemoryError`.
    Memory,
    /// Any other exception of the reference.
    Other(String),
}

pub type R<T> = std::result::Result<T, RarError>;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

impl std::fmt::Display for RarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RarError::MissingPassword(_) => f.write_str("Password required for extraction."),
            RarError::InvalidPassword => f.write_str("The provided password is incorrect."),
            RarError::InvalidChecksum { hash_type, name, expected, computed, .. } => write!(
                f,
                "Invalid {} for {}; computed {}, expected {}.",
                hash_type,
                name,
                hex(computed),
                hex(expected)
            ),
            RarError::Corrupt { message, .. } => f.write_str(message),
            RarError::Memory => f.write_str(""),
            RarError::Other(message) => f.write_str(message),
        }
    }
}

fn corrupt(message: impl Into<String>) -> RarError {
    RarError::Corrupt { message: message.into(), partial: None, entry: None }
}

/// The largest dictionary that the reference decoder accepts, 64 GB.
const MAX_DICTIONARY: u128 = 0x1000000000;
/// The room that a member of unknown size takes in the decompressed stream of its archive.
const UNKNOWN_SIZE_ROOM: u128 = 1 << 64;

/// `detect_format`.
pub fn detect_format(data: &[u8]) -> Option<RarFormat> {
    if data.starts_with(RAR_HEADER_V50) {
        return Some(RarFormat::Rar50);
    }
    if data.starts_with(RAR_HEADER_V15) {
        return Some(RarFormat::Rar15);
    }
    if data.starts_with(RAR_HEADER_V14) {
        return Some(RarFormat::Rar14);
    }
    None
}

enum Engine {
    U15(Box<Unpack15>),
    U20(Box<Unpack20>),
    U30(Box<Unpack30>),
    U50(Box<Unpack50>),
}

impl Engine {
    fn decompress(&mut self) -> R<Vec<u8>> {
        match self {
            Engine::U15(e) => e.decompress(),
            Engine::U20(e) => e.decompress(),
            Engine::U30(e) => e.decompress(),
            Engine::U50(e) => e.decompress(),
        }
    }
}

/// The decoding state of one solid chain for one password.
struct Chain {
    outputs: HashMap<usize, Vec<u8>>,
    next: usize,
    end: usize,
    engine: Option<Engine>,
    failure: Option<(usize, RarError)>,
}

/// A RAR archive in one volume: `RarFile`.
pub struct RarFile<'a> {
    data: &'a [u8],
    format: RarFormat,
    password: Option<String>,
    main: Option<MainHeader>,
    raw_entries: Vec<FileEntry>,
    pub entries: Vec<FileEntry>,
    positions: Vec<u128>,
    starts: Vec<usize>,
    start_positions: Vec<u128>,
    idle: HashSet<usize>,
    chains: RefCell<HashMap<(Option<String>, usize), Chain>>,
}

impl<'a> RarFile<'a> {
    pub fn new(data: &'a [u8], password: Option<&str>) -> R<RarFile<'a>> {
        let Some(format) = detect_format(data) else {
            return Err(corrupt("Unrecognized archive signature"));
        };
        let headers = headers::parse_headers(data, format, password)?;
        let mut rar = RarFile {
            data,
            format,
            password: password.map(str::to_string),
            main: headers.main,
            raw_entries: headers.entries,
            entries: Vec::new(),
            positions: Vec::new(),
            starts: Vec::new(),
            start_positions: Vec::new(),
            idle: HashSet::new(),
            chains: RefCell::new(HashMap::new()),
        };
        rar.merge_entries();
        rar.layout();
        Ok(rar)
    }

    /// Whether the headers are encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.main.as_ref().map(|m| m.is_encrypted).unwrap_or(false)
    }

    fn merge_entries(&mut self) {
        let mut merged: Vec<FileEntry> = Vec::new();
        let mut pending: Option<FileEntry> = None;
        for entry in &self.raw_entries {
            if entry.is_service {
                continue;
            }
            if let Some(split) = pending.as_mut() {
                if entry.split_before && entry.name == split.name {
                    split.packed_size += entry.packed_size;
                    split.crc32 = entry.crc32;
                    split.use_hash_key = entry.use_hash_key;
                    split.hash_type = entry.hash_type;
                    split.hash_digest = entry.hash_digest.clone();
                    if !entry.split_after {
                        merged.push(pending.take().unwrap());
                    }
                    continue;
                } else {
                    merged.push(pending.take().unwrap());
                }
            }
            if entry.split_after && !entry.split_before {
                pending = Some(entry.clone());
                continue;
            }
            if !entry.split_before {
                merged.push(entry.clone());
            }
        }
        if let Some(split) = pending {
            merged.push(split);
        }
        self.entries = merged;
    }

    fn room(entry: &FileEntry) -> u128 {
        entry.size.unwrap_or(UNKNOWN_SIZE_ROOM)
    }

    fn layout(&mut self) {
        let mut position: u128 = 0;
        for (k, entry) in self.entries.iter().enumerate() {
            self.positions.push(position);
            if entry.is_dir {
                continue;
            }
            if !entry.solid || self.starts.is_empty() {
                self.starts.push(k);
                self.start_positions.push(position);
            }
            position += Self::room(entry);
        }
        let mut continued = false;
        for k in (0..self.entries.len()).rev() {
            let entry = &self.entries[k];
            if entry.is_dir {
                continue;
            }
            if entry.size == Some(0) && !continued {
                self.idle.insert(k);
            }
            continued = entry.solid;
        }
    }

    /// `_chain`: the member at which decompression starts for the given offset.
    fn chain(&self, offset: u128) -> usize {
        let index = self.start_positions.partition_point(|p| *p <= offset);
        self.starts[index - 1]
    }

    fn compressed_data(&self, entry: &FileEntry) -> Vec<u8> {
        let slice = |e: &FileEntry| -> &[u8] {
            let length = self.data.len() as u128;
            let start = e.data_offset.min(length) as usize;
            let end = (e.data_offset + e.data_size).min(length) as usize;
            &self.data[start..end.max(start)]
        };
        if !entry.split_after {
            return slice(entry).to_vec();
        }
        let mut result = Vec::new();
        for raw in &self.raw_entries {
            if raw.name == entry.name && !raw.is_service {
                result.extend_from_slice(slice(raw));
            }
        }
        result
    }

    fn decrypt(&self, data: &[u8], entry: &FileEntry, password: &str) -> R<Vec<u8>> {
        let params = crypt::CryptParams {
            salt: &entry.salt,
            iv: &entry.init_v,
            lg2_count: entry.lg2_count,
            use_psw_check: entry.use_psw_check,
            psw_check: &entry.psw_check,
        };
        Ok(crypt::decrypt(entry.crypt_method, password, &params, data)?.unwrap_or_else(|| data.to_vec()))
    }

    fn unsupported(entry: &FileEntry) -> RarError {
        corrupt(format!("Unsupported compression version {} for {}", entry.unp_ver, entry.name))
    }

    fn algorithm_changed(entry: &FileEntry) -> RarError {
        corrupt(format!("The solid member {} uses another compression algorithm than its chain.", entry.name))
    }

    /// `_decompress`: the output of the member, with the engine of the chain.
    fn decompress(&self, data: Vec<u8>, entry: &FileEntry, engine: &mut Option<Engine>) -> R<Vec<u8>> {
        if entry.method == 0 {
            let mut data = data;
            if let Some(size) = entry.size {
                if data.len() as u128 > size {
                    data.truncate(size as usize);
                }
            }
            return Ok(data);
        }
        let unp_ver = entry.unp_ver;
        let win_size = if entry.win_size == 0 { 0x400000 } else { entry.win_size };
        let fresh = !entry.solid || engine.is_none();
        if self.format == RarFormat::Rar50 || unp_ver >= 50 {
            if unp_ver > 51 {
                return Err(Self::unsupported(entry));
            }
            if entry.win_size > MAX_DICTIONARY {
                return Err(corrupt(format!("The dictionary of {} exceeds the 64 GB limit of RAR.", entry.name)));
            }
            let extended = unp_ver == 51;
            if fresh {
                *engine = Some(Engine::U50(Box::new(Unpack50::new(data, entry.size, win_size, entry.solid, extended)?)));
            } else if let Some(Engine::U50(e)) = engine {
                e.init_solid(data, entry.size, extended);
            } else {
                return Err(Self::algorithm_changed(entry));
            }
        } else if unp_ver >= 29 {
            if fresh {
                *engine = Some(Engine::U30(Box::new(Unpack30::new(data, entry.size, win_size, entry.solid)?)));
            } else if let Some(Engine::U30(e)) = engine {
                e.init_solid(data, entry.size);
            } else {
                return Err(Self::algorithm_changed(entry));
            }
        } else if unp_ver >= 20 {
            if fresh {
                *engine = Some(Engine::U20(Box::new(Unpack20::new(data, entry.size, entry.solid)?)));
            } else if let Some(Engine::U20(e)) = engine {
                e.init_solid(data, entry.size);
            } else {
                return Err(Self::algorithm_changed(entry));
            }
        } else if unp_ver >= 15 {
            if fresh {
                *engine = Some(Engine::U15(Box::new(Unpack15::new(data, entry.size, entry.solid)?)));
            } else if let Some(Engine::U15(e)) = engine {
                e.init_solid(data, entry.size);
            } else {
                return Err(Self::algorithm_changed(entry));
            }
        } else {
            return Err(Self::unsupported(entry));
        }
        engine.as_mut().unwrap().decompress()
    }

    /// Decodes one member of a chain: the body of the loop in `_decode`.
    fn decode_member(&self, k: usize, password: Option<&str>, engine: &mut Option<Engine>) -> R<Vec<u8>> {
        let entry = &self.entries[k];
        let result = (|| {
            let mut data = self.compressed_data(entry);
            if entry.is_encrypted {
                let Some(password) = password else {
                    return Err(RarError::MissingPassword(Some(entry.name.clone())));
                };
                data = self.decrypt(&data, entry, password)?;
            }
            self.decompress(data, entry, engine)
        })();
        match result {
            Err(RarError::Corrupt { message, partial, .. }) => Err(RarError::Corrupt { message, partial, entry: Some(k) }),
            other => other,
        }
    }

    /// The data of the member with the given index as its claim on the stream returns it:
    /// the decompressed data, cut at the size of the member.
    fn claim(&self, k: usize, password: Option<&str>) -> R<Vec<u8>> {
        let entry = &self.entries[k];
        let room = Self::room(entry);
        if room == 0 {
            return Ok(Vec::new());
        }
        let position = self.positions[k];
        let start = self.chain(position);
        let key = (password.map(str::to_string), start);
        let mut chains = self.chains.borrow_mut();
        let chain = chains.entry(key).or_insert_with(|| {
            let end = self.starts.iter().copied().find(|s| *s > start).unwrap_or(self.entries.len());
            Chain { outputs: HashMap::new(), next: start, end, engine: None, failure: None }
        });
        while chain.failure.is_none() && chain.next <= k && chain.next < chain.end {
            let j = chain.next;
            chain.next += 1;
            let member = &self.entries[j];
            if member.is_dir || self.idle.contains(&j) {
                continue;
            }
            match self.decode_member(j, password, &mut chain.engine) {
                Ok(output) => {
                    chain.outputs.insert(j, output);
                }
                Err(RarError::Memory) => {
                    // The reference does not remember a memory error; it decodes again.
                    chain.next = start;
                    chain.engine = None;
                    chain.outputs.clear();
                    return Err(RarError::Memory);
                }
                Err(error) => chain.failure = Some((j, error)),
            }
        }
        if let Some((j, error)) = &chain.failure {
            if *j <= k && position + room > self.positions[*j] {
                return Err(error.clone());
            }
        }
        let mut data = chain.outputs.get(&k).cloned().unwrap_or_default();
        if data.len() as u128 > room {
            data.truncate(room as usize);
        }
        Ok(data)
    }

    /// `extractor(entry, password)()`: the contents of the member, verified.
    pub fn read(&self, k: usize, password: Option<&str>) -> R<Vec<u8>> {
        let entry = &self.entries[k];
        if entry.is_dir {
            return Ok(Vec::new());
        }
        let pw = password.or(self.password.as_deref());
        if entry.is_encrypted && pw.is_none() {
            return Err(RarError::MissingPassword(Some(entry.name.clone())));
        }
        let data = match self.claim(k, pw) {
            Ok(data) => data,
            Err(RarError::Corrupt { message, partial, entry: Some(j) }) if j != k => {
                let _ = partial;
                return Err(RarError::Corrupt {
                    message: format!(
                        "The member {} that this one continues is corrupt: {}",
                        self.entries[j].name, message
                    ),
                    partial: None,
                    entry: Some(j),
                });
            }
            Err(error) => return Err(error),
        };
        self.verify(data, entry, pw)
    }

    fn hash_key(entry: &FileEntry, password: &str) -> Vec<u8> {
        crypt::rar5_pbkdf2(password, &entry.salt, entry.lg2_count).1
    }

    fn verify(&self, data: Vec<u8>, entry: &FileEntry, password: Option<&str>) -> R<Vec<u8>> {
        let checksum = |hash_type: &'static str, expected: Vec<u8>, computed: Vec<u8>, data: Vec<u8>| RarError::InvalidChecksum {
            hash_type,
            name: entry.name.clone(),
            data,
            expected,
            computed,
        };
        match entry.hash_type {
            HashType::Crc32 => {
                let computed = crc32fast::hash(&data);
                let expected = entry.crc32;
                if let (true, Some(password)) = (entry.use_hash_key, password) {
                    let mac = crc::crc_mac(&Self::hash_key(entry, password), computed);
                    if mac != expected {
                        return Err(checksum("CRC32-HMAC", expected.to_le_bytes().to_vec(), mac.to_le_bytes().to_vec(), data));
                    }
                    return Ok(data);
                }
                if computed != expected {
                    return Err(checksum("CRC32", expected.to_le_bytes().to_vec(), computed.to_le_bytes().to_vec(), data));
                }
            }
            HashType::Rar14 => {
                let computed = crc::checksum14(&data);
                let expected = entry.crc32;
                if computed != expected {
                    return Err(checksum(
                        "CRC14",
                        (expected as u16).to_le_bytes().to_vec(),
                        (computed as u16).to_le_bytes().to_vec(),
                        data,
                    ));
                }
            }
            HashType::Blake2 => {
                let computed = crc::blake2sp_hash(&data);
                if let (true, Some(password)) = (entry.use_hash_key, password) {
                    let mac = crc::blake2_mac(&Self::hash_key(entry, password), &computed);
                    if mac[..] != entry.hash_digest[..] {
                        return Err(checksum("BLAKE2sp-HMAC", entry.hash_digest.clone(), mac.to_vec(), data));
                    }
                    return Ok(data);
                }
                if computed[..] != entry.hash_digest[..] {
                    return Err(checksum("BLAKE2sp", entry.hash_digest.clone(), computed.to_vec(), data));
                }
            }
            HashType::None => {}
        }
        Ok(data)
    }
}

