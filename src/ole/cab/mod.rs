//! Port of `refinery.lib.cab`: cabinet archives (for xtmsi).
#![cfg(any(not(office_only), office_msi))]
//!
//! Copied from `src/units/formats/archive/cab/` (the port of the arc1 area, which is not
//! registered as a module yet); the two copies should be merged once that one is compiled.
//!
//! Parsing of CAB archives: a port of `refinery.lib.cab`.
//!
//! A [`Cabinet`] collects the disks of one or more cabinet sets. After [`Cabinet::process`] has
//! linked the files to their folders and merged the folders that continue on the next disk,
//! every file is read through a [`FolderStream`], which decodes a folder forward and block by
//! block. This replaces `refinery.lib.solid.SolidStream` with the part of its behaviour that a
//! cabinet can show: a file that ends before the first block that fails is extracted, any other
//! file fails with the error of that block, and a file that extends beyond the end of the
//! decoded folder fails because it does not have the correct size.

pub mod lzx;
pub mod quantum;

use std::cell::RefCell;
use std::rc::Rc;

use crate::error::{Error, Result};
use crate::extract::date::{days_in_month, DateTime};
use crate::structures::{decode_ascii, decode_latin1, decode_utf8, StructReader};

/// `CabDisk.MAGIC`.
pub const MAGIC: &[u8] = b"MSCF";

const FLAG_HAS_PREV: u16 = 1;
const FLAG_HAS_NEXT: u16 = 2;
const FLAG_RESERVE: u16 = 4;

const ATTR_NAME_UTF8: u16 = 0x80;

const INDEX_HAS_PREV: u16 = 0xFFFD;
const INDEX_HAS_NEXT: u16 = 0xFFFE;
const INDEX_HAS_BOTH: u16 = 0xFFFF;

/// `CabMethod`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Nothing,
    Deflate,
    Quantum,
    Lzx,
}

/// `cab_data_checksum`: the XOR of all little-endian 32-bit words of the data, combined with
/// the big-endian value of the one to three bytes that remain.
pub fn checksum(data: &[u8], seed: u32) -> u32 {
    let mut acc = seed;
    let mut words = data.chunks_exact(4);
    for word in &mut words {
        acc ^= u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
    }
    let mut tail = 0u32;
    for byte in words.remainder() {
        tail = tail << 8 | *byte as u32;
    }
    acc ^ tail
}

/// `CabRef`: the name of a neighbouring cabinet file and of its disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CabRef {
    pub name: String,
    pub disk: String,
}

fn show(reference: &Option<CabRef>) -> String {
    match reference {
        Some(reference) => format!("{} ({})", reference.disk, reference.name),
        None => "None".to_string(),
    }
}

/// What `Cabinet.check` reports.
pub enum CheckError {
    /// `CabVolumeMissing`: a disk of a set is not there.
    Missing(String),
    /// `CabSequenceMismatch`: two disks disagree about the disk between them.
    Mismatch(String),
}

impl CheckError {
    pub fn message(&self) -> &str {
        match self {
            CheckError::Missing(message) | CheckError::Mismatch(message) => message,
        }
    }
}

/// `CabCompressedBlock`: a data block of a folder. The data is a range of its disk.
#[derive(Clone)]
pub struct Block {
    pub provided_checksum: u32,
    seed: u32,
    pub decompressed_size: u16,
    disk: Rc<Vec<u8>>,
    start: usize,
    end: usize,
}

impl Block {
    fn parse(reader: &mut StructReader, disk: &Rc<Vec<u8>>, skip_per_data: u8) -> Result<Block> {
        let provided_checksum = reader.u32()?;
        let seed = reader.peek_u32()?;
        let size = reader.u16()?;
        let decompressed_size = reader.u16()?;
        reader.seekrel(skip_per_data as i64);
        let start = reader.tell();
        reader.read_exactly(size as usize)?;
        Ok(Block { provided_checksum, seed, decompressed_size, disk: disk.clone(), start, end: reader.tell() })
    }

    pub fn data(&self) -> &[u8] {
        &self.disk[self.start..self.end]
    }

    pub fn computed_checksum(&self) -> u32 {
        checksum(self.data(), self.seed)
    }

    /// Whether the data matches the checksum of the block; a block with checksum zero has none.
    pub fn intact(&self) -> bool {
        self.provided_checksum == 0 || self.provided_checksum == self.computed_checksum()
    }
}

/// `CabFolder`.
pub struct Folder {
    pub method: (u8, u8),
    pub compression: Method,
    pub blocks: Vec<Block>,
}

impl Folder {
    fn parse(reader: &mut StructReader, disk: &Rc<Vec<u8>>, skip_per_fldr: u8, skip_per_data: u8) -> Result<Folder> {
        let start = reader.u32()?;
        let count = reader.u16()?;
        let method = (reader.u8()?, reader.u8()?);
        let compression = match method.0 & 0xF {
            0 => Method::Nothing,
            1 => Method::Deflate,
            2 => Method::Quantum,
            3 => Method::Lzx,
            other => return Err(Error::Value(format!("{} is not a valid CabMethod", other))),
        };
        reader.seekrel(skip_per_fldr as i64);
        let blocks = reader.detour(|reader| -> Result<Vec<Block>> {
            reader.seekset(start as i64);
            let mut blocks = Vec::new();
            for _ in 0..count {
                blocks.push(Block::parse(reader, disk, skip_per_data)?);
            }
            Ok(blocks)
        })?;
        Ok(Folder { method, compression, blocks })
    }
}

/// `CabFile`: the entry of a file. `folder` is set by `Cabinet::process`.
pub struct File {
    pub size: u32,
    pub offset: u32,
    index: u16,
    date: Option<(u32, u32, u32)>,
    time: Option<(u32, u32, u32)>,
    pub attributes: u16,
    pub name: String,
}

impl File {
    fn parse(reader: &mut StructReader) -> Result<File> {
        let size = reader.u32()?;
        let offset = reader.u32()?;
        let index = reader.u16()?;
        let d = reader.u16()? as u32;
        let t = reader.u16()? as u32;
        let s = (t & 0x1F) << 1;
        let date = {
            let (year, month, day) = (((d & 0xFE00) >> 9) + 1980, (d & 0x01E0) >> 5, d & 0x001F);
            let valid = (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year as i64, month);
            valid.then_some((year, month, day))
        };
        let time = {
            let (hour, minute, second) = ((t & 0xF800) >> 11, (t & 0x07E0) >> 5, if s == 60 { 59 } else { s });
            (hour < 24 && minute < 60 && second < 60).then_some((hour, minute, second))
        };
        let attributes = reader.u16()?;
        let name = reader.read_c_string()?;
        let name = if attributes & ATTR_NAME_UTF8 != 0 { decode_utf8(name)? } else { decode_latin1(name) };
        Ok(File { size, offset, index, date, time, attributes, name })
    }

    pub fn has_prev(&self) -> bool {
        self.index == INDEX_HAS_PREV || self.index == INDEX_HAS_BOTH
    }

    pub fn has_next(&self) -> bool {
        self.index == INDEX_HAS_NEXT || self.index == INDEX_HAS_BOTH
    }

    /// `datetime.combine(date, time)` if both are valid.
    pub fn timestamp(&self) -> Option<DateTime> {
        let (year, month, day) = self.date?;
        let (hour, minute, second) = self.time?;
        DateTime::new(year as i64, month, day, hour, minute, second)
    }

    /// `CabFile.__repr__`.
    pub fn repr(&self) -> String {
        let index = match self.index {
            INDEX_HAS_PREV => "PP".to_string(),
            INDEX_HAS_NEXT => "NN".to_string(),
            INDEX_HAS_BOTH => "PN".to_string(),
            index => format!("{:02}", index),
        };
        let date = match self.date {
            Some((year, month, day)) => format!("{:04}-{:02}-{:02}", year, month, day),
            None => "????-??-??".to_string(),
        };
        let time = match self.time {
            Some((hour, minute, second)) => format!("{:02}:{:02}:{:02}", hour, minute, second),
            None => "??:??:??".to_string(),
        };
        format!("<file:{}:{}T{}:{}>", index, date, time, self.name)
    }
}

/// `CabDisk`: one cabinet file. The folders are indices into the folders of the cabinet.
pub struct Disk {
    pub signature: Vec<u8>,
    reserved: [u32; 3],
    pub size: u32,
    pub file_offset: u32,
    pub version: (u8, u8),
    pub flags: u16,
    pub id: u16,
    pub index: u16,
    pub prev: Option<CabRef>,
    pub next: Option<CabRef>,
    folders: Vec<usize>,
    files: Vec<File>,
}

impl Disk {
    fn parse(data: &Rc<Vec<u8>>, arena: &mut Vec<Folder>) -> Result<Disk> {
        let mut reader = StructReader::new(&data[..]);
        let reader = &mut reader;
        let signature = reader.read(Some(4)).to_vec();
        let mut reserved = [0u32; 3];
        reserved[0] = reader.u32()?;
        let size = reader.u32()?;
        reserved[1] = reader.u32()?;
        let file_offset = reader.u32()?;
        reserved[2] = reader.u32()?;
        let version = (reader.u8()?, reader.u8()?);
        let nr_of_folders = reader.u16()?;
        let nr_of_files = reader.u16()?;
        let flags = reader.u16()?;
        let id = reader.u16()?;
        let index = reader.u16()?;
        let (skip_per_disk, skip_per_fldr, skip_per_data) =
            if flags & FLAG_RESERVE != 0 { (reader.u16()?, reader.u8()?, reader.u8()?) } else { (0, 0, 0) };
        reader.seekrel(skip_per_disk as i64);
        let mut reference = |present: bool| -> Result<Option<CabRef>> {
            if !present {
                return Ok(None);
            }
            let name = decode_ascii(reader.read_c_string()?)?;
            let disk = decode_ascii(reader.read_c_string()?)?;
            Ok(Some(CabRef { name, disk }))
        };
        let prev = reference(flags & FLAG_HAS_PREV != 0)?;
        let next = reference(flags & FLAG_HAS_NEXT != 0)?;
        let mut folders = Vec::new();
        for _ in 0..nr_of_folders {
            let folder = Folder::parse(reader, data, skip_per_fldr, skip_per_data)?;
            folders.push(arena.len());
            arena.push(folder);
        }
        reader.seekset(file_offset as i64);
        let mut files = Vec::new();
        for _ in 0..nr_of_files {
            files.push(File::parse(reader)?);
        }
        Ok(Disk { signature, reserved, size, file_offset, version, flags, id, index, prev, next, folders, files })
    }

    /// `CabDisk.check`, which the unit does not call.
    pub fn check(&self) -> Result<()> {
        if self.signature != MAGIC {
            let hex: String = self.signature.iter().map(|b| format!("{:02x}", b)).collect();
            return Err(Error::Value(format!("Invalid signature: {}", hex)));
        }
        if self.flags > 7 {
            return Err(Error::Value(format!("Invalid flags: {}.", self.flags)));
        }
        if self.reserved.iter().any(|r| *r != 0) {
            return Err(Error::Value("Reserved field was nonzero.".into()));
        }
        if self.size < 36 {
            return Err(Error::Value(format!("Archive header specifies invalid size of {} bytes.", self.size)));
        }
        Ok(())
    }
}

/// A file of a processed cabinet with the stream of its folder.
pub struct Entry {
    pub name: String,
    pub timestamp: Option<DateTime>,
    pub offset: u32,
    pub size: u32,
    pub stream: Rc<RefCell<FolderStream>>,
    repr: String,
}

impl Entry {
    /// `repr(CabFile)`.
    pub fn repr(&self) -> &str {
        &self.repr
    }

    /// `CabFile.extractor`: a function that returns the data of the file. The folder is decoded
    /// when a file of it is first read.
    pub fn extractor(&self) -> impl FnMut() -> Result<Vec<u8>> + 'static {
        let stream = self.stream.clone();
        let claim = stream.borrow_mut().claim(self.offset as u64, self.size as u64);
        let repr = self.repr.clone();
        move || stream.borrow_mut().read(claim, &repr)
    }
}

/// `Cabinet`: the disks of cabinet sets, by the identifier of the set.
#[derive(Default)]
pub struct Cabinet {
    disks: Vec<(u16, Vec<Disk>)>,
    folders: Vec<Folder>,
}

impl Cabinet {
    /// The disks of all sets, in the order of the sets and of the disk numbers.
    pub fn disks(&self) -> impl Iterator<Item = &Disk> {
        self.disks.iter().flat_map(|(_, disks)| disks.iter())
    }

    pub fn is_empty(&self) -> bool {
        self.disks.is_empty()
    }

    /// The number of disks.
    pub fn len(&self) -> usize {
        self.disks.iter().map(|(_, disks)| disks.len()).sum()
    }

    /// Parses a disk and adds it to its set, which is kept in the order of the disk numbers.
    pub fn append(&mut self, data: Rc<Vec<u8>>) -> Result<()> {
        let disk = Disk::parse(&data, &mut self.folders)?;
        let position = match self.disks.iter().position(|(id, _)| *id == disk.id) {
            Some(position) => position,
            None => {
                self.disks.push((disk.id, Vec::new()));
                self.disks.len() - 1
            }
        };
        self.disks[position].1.push(disk);
        for (_, disks) in self.disks.iter_mut() {
            disks.sort_by_key(|disk| disk.index);
        }
        Ok(())
    }

    /// Checks that every disk of every set is present and that the disks are in sequence.
    pub fn check(&self) -> std::result::Result<(), CheckError> {
        for (_, disks) in &self.disks {
            for (k, disk) in disks.iter().enumerate() {
                if disk.index as usize != k {
                    return Err(CheckError::Missing(format!("Missing CAB volume: Disk {}", k)));
                }
            }
            let (Some(first), Some(last)) = (disks.first(), disks.last()) else { continue };
            if first.prev.is_some() {
                return Err(CheckError::Missing(format!("Missing CAB volume: {}", show(&first.prev))));
            }
            if last.next.is_some() {
                return Err(CheckError::Missing(format!("Missing CAB volume: {}", show(&last.next))));
            }
            for k in 2..disks.len() {
                let prev = &disks[k].prev;
                let next = &disks[k - 2].next;
                if prev != next {
                    return Err(CheckError::Mismatch(format!(
                        "CAB disk sequence mismatch at {}. Disk {} expected {} as the next one, but disk {} expected {} as its predecessor.",
                        k,
                        k - 1,
                        show(next),
                        k + 1,
                        show(prev)
                    )));
                }
            }
        }
        Ok(())
    }

    /// `Cabinet.needs_more_disks`; fails if the disks are not in sequence.
    pub fn needs_more_disks(&self) -> Result<bool> {
        if self.disks.is_empty() {
            return Ok(true);
        }
        match self.check() {
            Ok(()) => Ok(false),
            Err(CheckError::Missing(_)) => Ok(true),
            Err(CheckError::Mismatch(message)) => Err(Error::Value(message)),
        }
    }

    /// `Cabinet.process`: links every file to its folder, where a folder that continues on the
    /// next disk is merged with its continuation. Returns the files of every set; a file that
    /// continues on the next disk is listed by its entry there.
    pub fn process(self) -> Result<Vec<(u16, Vec<Entry>)>> {
        let Cabinet { disks, mut folders } = self;
        let mut linked: Vec<(u16, Vec<(File, usize)>)> = Vec::new();
        for (id, disks) in disks {
            let mut files: Vec<(File, usize)> = Vec::new();
            let mut partial: Option<usize> = None;
            let mut current: Vec<usize> = Vec::new();
            for disk in disks {
                current.clear();
                for folder in disk.folders {
                    let Some(target) = partial else {
                        current.push(folder);
                        continue;
                    };
                    if folders[target].method != folders[folder].method {
                        return Err(Error::Value("Mismatching methods for continued folder.".into()));
                    }
                    if target != folder {
                        let blocks = std::mem::take(&mut folders[folder].blocks);
                        folders[target].blocks.extend(blocks);
                    }
                    current.push(target);
                    partial = None;
                }
                for file in disk.files {
                    let position = if file.has_prev() {
                        current.first()
                    } else if file.has_next() {
                        current.last()
                    } else {
                        current.get(file.index as usize)
                    };
                    let Some(folder) = position.copied() else {
                        return Err(Error::Index("list index out of range".into()));
                    };
                    if file.has_next() {
                        partial = Some(folder);
                    } else {
                        files.push((file, folder));
                    }
                }
            }
            linked.push((id, files));
        }
        let mut streams: Vec<Option<Rc<RefCell<FolderStream>>>> = folders.iter().map(|_| None).collect();
        let mut folders: Vec<Option<Folder>> = folders.into_iter().map(Some).collect();
        let mut result = Vec::new();
        for (id, files) in linked {
            let mut entries = Vec::new();
            for (file, index) in files {
                let stream = match (&streams[index], folders[index].take()) {
                    (Some(stream), _) => stream.clone(),
                    (None, Some(folder)) => {
                        let stream = Rc::new(RefCell::new(FolderStream::new(folder)));
                        streams[index] = Some(stream.clone());
                        stream
                    }
                    (None, None) => return Err(Error::Critical("a CAB folder has no data".into())),
                };
                entries.push(Entry {
                    timestamp: file.timestamp(),
                    offset: file.offset,
                    size: file.size,
                    stream,
                    repr: file.repr(),
                    name: file.name,
                });
            }
            result.push((id, entries));
        }
        Ok(result)
    }
}

enum Codec {
    Nothing,
    Deflate(Vec<u8>),
    Lzx(lzx::LzxDecoder),
    Quantum(quantum::QuantumDecoder),
}

/// The state of decoding a folder: the next data block, and the number of decoded pieces, where
/// a piece is a data block together with the blocks that continue it.
struct Decoding {
    codec: Codec,
    block: usize,
    piece: usize,
}

#[derive(Clone, Copy)]
struct Claim {
    offset: u64,
    size: u64,
    read: bool,
}

/// The decoded data of a folder, from which its files are read.
///
/// The folder is decoded forward as far as the file that is read needs it. Decoded bytes are
/// kept from the start of the first file that was not read yet; when a file before that is
/// read, the folder is decoded again from its start.
pub struct FolderStream {
    folder: Folder,
    state: Option<Decoding>,
    /// The decoded data from the position `base`.
    buffer: Vec<u8>,
    base: u64,
    /// Where decoding failed, and the error.
    failure: Option<(u64, Error)>,
    /// The size of the decoded folder, when its end was reached.
    total: Option<u64>,
    claims: Vec<Claim>,
    /// The start positions of the files that were not read yet, with their number.
    waiting: std::collections::BTreeMap<u64, usize>,
}

#[cfg(feature = "compression")]
fn inflate(data: &[u8], dictionary: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match crate::units::compression::mscf::inflate::inflate_raw(data, dictionary, &mut out) {
        Ok(()) => Ok(out),
        Err(_) => Err(Error::Value("Failed to inflate CAB data block.".into())),
    }
}

#[cfg(not(feature = "compression"))]
fn inflate(_data: &[u8], _dictionary: &[u8]) -> Result<Vec<u8>> {
    Err(Error::NotImplemented("deflate (the feature `compression` is not enabled)".into()))
}

impl FolderStream {
    fn new(folder: Folder) -> FolderStream {
        FolderStream {
            folder,
            state: None,
            buffer: Vec::new(),
            base: 0,
            failure: None,
            total: None,
            claims: Vec::new(),
            waiting: Default::default(),
        }
    }

    /// Registers a file that will be read from the stream.
    pub fn claim(&mut self, offset: u64, size: u64) -> usize {
        self.claims.push(Claim { offset, size, read: false });
        if size > 0 {
            *self.waiting.entry(offset).or_default() += 1;
        }
        self.claims.len() - 1
    }

    fn position(&self) -> u64 {
        self.base + self.buffer.len() as u64
    }

    /// `CabFolder._verify`.
    fn verify(&self, index: usize) -> Result<()> {
        let block = &self.folder.blocks[index];
        if block.intact() {
            return Ok(());
        }
        Err(Error::Value(format!(
            "Data block {} of the folder fails its checksum; provided value was {:08X}, computed value {:08X}.",
            index,
            block.provided_checksum,
            block.computed_checksum()
        )))
    }

    /// What `CabFolder._pieces` does before it decodes the first block.
    fn begin(&mut self) -> Result<()> {
        self.buffer.clear();
        self.base = 0;
        let codec = match self.folder.compression {
            Method::Nothing => Codec::Nothing,
            Method::Deflate => Codec::Deflate(Vec::new()),
            Method::Lzx => Codec::Lzx(lzx::LzxDecoder::new(self.folder.method.1 as u32)?),
            Method::Quantum => Codec::Quantum(quantum::QuantumDecoder::new((self.folder.method.1 & 0x1F) as usize)?),
        };
        self.state = Some(Decoding { codec, block: 0, piece: 0 });
        Ok(())
    }

    /// Decodes the next piece of the folder; `None` at its end. A block without a decompressed
    /// size continues in the next block and is decoded together with it.
    fn piece(&mut self) -> Result<Option<Vec<u8>>> {
        if self.state.is_none() {
            self.begin()?;
        }
        let count = self.folder.blocks.len();
        let Some(mut index) = self.state.as_ref().map(|state| state.block) else { return Ok(None) };
        if index >= count {
            return Ok(None);
        }
        self.verify(index)?;
        let mut size = self.folder.blocks[index].decompressed_size as usize;
        let mut merged: Option<Vec<u8>> = None;
        let first = index;
        index += 1;
        if size == 0 {
            let mut data = self.folder.blocks[first].data().to_vec();
            while size == 0 {
                if index >= count {
                    // An `EOFError` without a message.
                    return Err(Error::Value(String::new()));
                }
                self.verify(index)?;
                let tail = &self.folder.blocks[index];
                data.extend_from_slice(tail.data());
                size = tail.decompressed_size as usize;
                index += 1;
            }
            merged = Some(data);
        }
        let data: &[u8] = match &merged {
            Some(data) => data,
            None => self.folder.blocks[first].data(),
        };
        let Some(state) = self.state.as_mut() else { return Ok(None) };
        state.block = index;
        let k = state.piece;
        let out = match &mut state.codec {
            Codec::Nothing => return Ok(Some(data.to_vec())),
            Codec::Deflate(dictionary) => {
                if !data.starts_with(b"CK") {
                    return Err(Error::Value("Corrupted MSZip block with invalid header.".into()));
                }
                let out = inflate(&data[2..], dictionary)?;
                dictionary.clear();
                dictionary.extend_from_slice(&out);
                out
            }
            Codec::Lzx(decoder) => decoder.decompress(data, size, k > 0)?,
            Codec::Quantum(decoder) => decoder.decompress(data, size, k > 0)?,
        };
        if out.len() != size {
            return Err(Error::Value(format!(
                "Data block {} of the folder decompressed to {} bytes, but its header states {} bytes.",
                k,
                out.len(),
                size
            )));
        }
        state.piece += 1;
        Ok(Some(out))
    }

    fn fill(&mut self, offset: u64, size: u64, repr: &str) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let end = offset + size;
        loop {
            if let Some((position, error)) = &self.failure {
                if *position < end {
                    return Err(error.clone());
                }
            }
            if self.total.is_some_and(|total| total < end) {
                return Err(Error::Value(format!("The extracted file does not have the correct size: {}", repr)));
            }
            if offset < self.base {
                self.state = None;
                self.buffer.clear();
                self.base = 0;
            }
            if self.position() >= end {
                let start = (offset - self.base) as usize;
                return Ok(self.buffer[start..start + size as usize].to_vec());
            }
            match self.piece() {
                Ok(Some(piece)) => self.buffer.extend_from_slice(&piece),
                Ok(None) => self.total = Some(self.position()),
                Err(error @ Error::NotImplemented(_)) => return Err(error),
                Err(error) => {
                    self.failure = Some((self.position(), error));
                    self.state = None;
                }
            }
        }
    }

    /// Returns the data of a claimed file.
    pub fn read(&mut self, claim: usize, repr: &str) -> Result<Vec<u8>> {
        let Claim { offset, size, read } = self.claims[claim];
        let result = self.fill(offset, size, repr);
        if !read && size > 0 {
            self.claims[claim].read = true;
            if let Some(count) = self.waiting.get_mut(&offset) {
                *count -= 1;
                if *count == 0 {
                    self.waiting.remove(&offset);
                }
            }
        }
        // Drop the data that no file is waiting for.
        let keep = self.waiting.keys().next().copied().unwrap_or(u64::MAX);
        if keep > self.base {
            let drop = ((keep - self.base).min(self.buffer.len() as u64)) as usize;
            self.buffer.drain(..drop);
            self.base += drop as u64;
        }
        result
    }
}
