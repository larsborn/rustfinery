//! Parsing of Windows Imaging Format (WIM) files, including the solid variant that is also
//! known as the ESD format: a port of `refinery.lib.wim`.
//!
//! A [`WimArchive`] provides the blobs that a WIM file stores, keyed by their SHA-1 hash, and
//! the metadata blob of each image. A WIM file can be split into several parts; each part is
//! read as a [`WimPart`], and an archive combines the parts that are given. The function
//! [`walk_image`] parses the directory tree from the metadata of an image. Each
//! [`WimDirectoryEntry`] lists the streams of a file, which include its contents, its NTFS
//! alternate data streams, and its reparse data.
//!
//! The reference reads the ranges of a chunked resource through `refinery.lib.solid`, which
//! keeps decoded chunks for the files that are still to be read. The chunks of a WIM resource
//! are compressed independently, so reading a range directly gives the same data and the same
//! errors; this port keeps the chunk that was decoded last instead.

pub mod lzx;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::rc::Rc;

use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::structures::StructReader;
use crate::units::compression::lzms::lzms_decompress;
use crate::units::compression::mscf::xpress_huffman_decompress;

pub const WIM_MAGIC: &[u8] = b"MSWIM\0\0\0";

const WIM_HEADER_SIZE: u32 = 208;
const WIM_DEFAULT_CHUNK_SIZE: u32 = 0x8000;
const SOLID_RESOURCE_MAGIC: u64 = 0x100000000;
const DIRECTORY_ENTRY_SIZE: u128 = 0x66;
const STREAM_ENTRY_SIZE: u128 = 0x26;
const TABLE_ENTRY_SIZE: usize = 50;

pub const HEADER_FLAG_COMPRESSION: u32 = 0x00000002;
pub const HEADER_FLAG_COMPRESS_XPRESS: u32 = 0x00020000;
pub const HEADER_FLAG_COMPRESS_LZX: u32 = 0x00040000;
pub const HEADER_FLAG_COMPRESS_LZMS: u32 = 0x00080000;
pub const HEADER_FLAG_COMPRESS_XPRESS_2: u32 = 0x00200000;

pub const RESOURCE_FLAG_METADATA: u8 = 0x02;
pub const RESOURCE_FLAG_COMPRESSED: u8 = 0x04;
pub const RESOURCE_FLAG_SOLID: u8 = 0x10;

pub const ATTRIBUTE_DIRECTORY: u32 = 0x0010;
pub const ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
pub const ATTRIBUTE_ENCRYPTED: u32 = 0x4000;

/// The data of a file: borrowed from the chunk that the unit processes, or shared.
#[derive(Clone)]
pub enum Buffer<'a> {
    Borrowed(&'a [u8]),
    Shared(Rc<Vec<u8>>),
}

impl Deref for Buffer<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Buffer::Borrowed(data) => data,
            Buffer::Shared(data) => data,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WimVersion {
    Default = 0x10D00,
    Solid = 0x00E00,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WimCompression {
    None = 0,
    Xpress = 1,
    Lzx = 2,
    Lzms = 3,
}

impl WimCompression {
    fn name(self) -> &'static str {
        match self {
            WimCompression::None => "NONE",
            WimCompression::Xpress => "XPRESS",
            WimCompression::Lzx => "LZX",
            WimCompression::Lzms => "LZMS",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WimStreamKind {
    Data,
    Reparse,
    Efs,
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Python's `{value:#x}` for an integer that can be negative.
fn hex_int(value: i128) -> String {
    if value < 0 {
        format!("-{:#x}", value.unsigned_abs())
    } else {
        format!("{:#x}", value)
    }
}

/// The message of `WimHashMismatch`; the error is an [`Error::Partial`] that holds the data.
pub fn hash_mismatch(hash: &[u8], data: Vec<u8>) -> Error {
    Error::Partial {
        message: format!("The data of the blob {} does not match its SHA-1 hash.", hex(hash)),
        partial: data,
    }
}

/// The runs of part numbers between 1 and `total` that are not given.
fn missing_runs(given: &[u16], total: u16) -> Vec<(u32, u32)> {
    let mut numbers: Vec<u32> = given.iter().map(|n| *n as u32).filter(|n| 0 < *n && *n <= total as u32).collect();
    numbers.sort_unstable();
    numbers.dedup();
    let mut runs = Vec::new();
    let mut low = 0u32;
    for high in numbers.into_iter().chain(std::iter::once(total as u32 + 1)) {
        if high - low > 1 {
            runs.push((low + 1, high));
        }
        low = high;
    }
    runs
}

/// The message of `WimPartMissing`.
fn part_missing(digest: &[u8], given: &[u16], total: u16) -> Error {
    let runs = missing_runs(given, total);
    let count: u32 = runs.iter().map(|(low, high)| high - low).sum();
    let plural = if count > 1 { "s" } else { "" };
    let ranges: Vec<String> = runs
        .iter()
        .map(|(low, high)| if high - low == 1 { low.to_string() } else { format!("{}-{}", low, high - 1) })
        .collect();
    Error::Key(format!(
        "The data with the SHA-1 hash {} is not stored in the given parts; the split WIM with {} parts is given without part{} {}.",
        hex(digest),
        total,
        plural,
        ranges.join(", ")
    ))
}

fn align8(value: u128) -> u128 {
    (value + 7) & !7
}

fn check_chunk_size(method: WimCompression, chunk_size: u32) -> Result<u32> {
    if chunk_size == 0 || chunk_size & (chunk_size - 1) != 0 {
        return Err(Error::Value(format!("The chunk size {:#x} is not a power of two.", chunk_size)));
    }
    let limits = match method {
        WimCompression::None => None,
        WimCompression::Xpress => Some((0x1000u32, 0x10000u32)),
        WimCompression::Lzx => Some((0x8000, 0x200000)),
        WimCompression::Lzms => Some((0x8000, 0x40000000)),
    };
    if let Some((lower, upper)) = limits {
        if !(lower..=upper).contains(&chunk_size) {
            return Err(Error::Value(format!("The chunk size {:#x} is invalid for {}.", chunk_size, method.name())));
        }
    }
    Ok(chunk_size)
}

/// `codecs.decode(data, 'utf-16le', errors='replace')` for data of even length.
fn utf16(data: &[u8]) -> String {
    let units = data.chunks(2).map(|pair| u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    char::decode_utf16(units).map(|unit| unit.unwrap_or('\u{FFFD}')).collect()
}

/// `refinery.lib.dt.filetime`: the date of a Windows `FILETIME` value in UTC; `None` for zero
/// and for a value that is not a valid date.
pub fn filetime(value: u64) -> Option<DateTime> {
    if value == 0 {
        return None;
    }
    DateTime::from_timestamp_utc((value / 10_000_000) as i64 - 11_644_473_600)
}

/// The location of a resource in the WIM file: its offset, the number of bytes it occupies in
/// the file, and the number of bytes it holds when decompressed.
#[derive(Clone, Copy, Debug)]
pub struct WimResourceHeader {
    pub stored_size: u64,
    pub flags: u8,
    pub offset: u64,
    pub size: u64,
}

impl WimResourceHeader {
    fn parse(reader: &mut StructReader) -> Result<WimResourceHeader> {
        let stored = reader.read_exactly(7)?;
        let mut bytes = [0u8; 8];
        bytes[..7].copy_from_slice(stored);
        Ok(WimResourceHeader {
            stored_size: u64::from_le_bytes(bytes),
            flags: reader.u8()?,
            offset: reader.u64()?,
            size: reader.u64()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct WimHeader {
    pub version: WimVersion,
    pub flags: u32,
    pub guid: [u8; 16],
    pub part_number: u16,
    pub total_parts: u16,
    pub image_count: u32,
    pub blob_table: WimResourceHeader,
    pub xml_data: WimResourceHeader,
    pub boot_metadata: WimResourceHeader,
    pub boot_index: u32,
    pub integrity_table: WimResourceHeader,
    pub compression: WimCompression,
    pub chunk_size: u32,
}

impl WimHeader {
    pub fn parse(data: &[u8]) -> Result<WimHeader> {
        let mut reader = StructReader::new(data);
        let magic = reader.read_exactly(8)?;
        if magic != WIM_MAGIC {
            return Err(Error::Value(format!("Invalid WIM signature: {}", hex(magic))));
        }
        let header_size = reader.u32()?;
        if header_size != WIM_HEADER_SIZE {
            return Err(Error::Value(format!("Unsupported WIM header size {}.", header_size)));
        }
        let version = match reader.u32()? {
            0x10D00 => WimVersion::Default,
            0x00E00 => WimVersion::Solid,
            version => return Err(Error::Value(format!("Unsupported WIM format version {:#x}.", version))),
        };
        let flags = reader.u32()?;
        let chunk_size = match reader.u32()? {
            0 => WIM_DEFAULT_CHUNK_SIZE,
            size => size,
        };
        let mut guid = [0u8; 16];
        guid.copy_from_slice(reader.read_exactly(16)?);
        let part_number = reader.u16()?;
        let total_parts = reader.u16()?;
        let image_count = reader.u32()?;
        let blob_table = WimResourceHeader::parse(&mut reader)?;
        let xml_data = WimResourceHeader::parse(&mut reader)?;
        let boot_metadata = WimResourceHeader::parse(&mut reader)?;
        let boot_index = reader.u32()?;
        let integrity_table = WimResourceHeader::parse(&mut reader)?;
        reader.read_exactly(WIM_HEADER_SIZE as usize - reader.tell())?;
        if !(0 < part_number && part_number <= total_parts) {
            return Err(Error::Value(format!("Invalid WIM part number {} of {}.", part_number, total_parts)));
        }
        let compression = if flags & HEADER_FLAG_COMPRESSION == 0 {
            WimCompression::None
        } else if flags & HEADER_FLAG_COMPRESS_LZX != 0 {
            WimCompression::Lzx
        } else if flags & (HEADER_FLAG_COMPRESS_XPRESS | HEADER_FLAG_COMPRESS_XPRESS_2) != 0 {
            WimCompression::Xpress
        } else if flags & HEADER_FLAG_COMPRESS_LZMS != 0 {
            WimCompression::Lzms
        } else {
            return Err(Error::Value("The WIM header sets the compression flag but names no method.".into()));
        };
        let chunk_size = check_chunk_size(compression, chunk_size)?;
        Ok(WimHeader {
            version,
            flags,
            guid,
            part_number,
            total_parts,
            image_count,
            blob_table,
            xml_data,
            boot_metadata,
            boot_index,
            integrity_table,
            compression,
            chunk_size,
        })
    }

    /// The GUID and the number of parts; the parts of one split WIM share both.
    pub fn split_id(&self) -> ([u8; 16], u16) {
        (self.guid, self.total_parts)
    }
}

/// Decompresses one chunk of a resource: `_WimChunkDecoder.decode`.
fn decode_chunk(method: WimCompression, chunk_size: u32, chunk: &[u8], size: usize) -> Result<Vec<u8>> {
    if chunk.len() == size {
        return Ok(chunk.to_vec());
    }
    if !(0 < chunk.len() && chunk.len() < size) {
        return Err(Error::Value(format!("A chunk of {} bytes is stored in {} bytes.", size, chunk.len())));
    }
    let output = match method {
        WimCompression::Xpress => xpress_huffman_decompress(chunk, Some(size), 0x10000)?,
        WimCompression::Lzx => lzx::lzx_decompress_chunk(chunk, 31 - chunk_size.leading_zeros() as i64, size)?,
        WimCompression::Lzms => lzms_decompress(chunk, size)?,
        WimCompression::None => {
            return Err(Error::Value("A chunk is compressed, but the resource names no compression method.".into()))
        }
    };
    if output.len() != size {
        return Err(Error::Value(format!("A chunk of {} bytes decompressed to {} bytes.", size, output.len())));
    }
    Ok(output)
}

/// The way in which a resource stores its data. A raw resource stores the data as is. The
/// other layouts divide the data into chunks of a fixed size that are compressed
/// independently; a chunk that would not become smaller is stored as is. In the chunked
/// layout, a table of chunk offsets precedes the chunks. A solid resource holds several blobs
/// and begins with a header that states its size, chunk size, and compression method,
/// followed by a table of chunk sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WimResourceLayout {
    Raw,
    Chunked,
    Solid,
}

/// The state of a resource that reading it changes.
#[derive(Default)]
struct ResourceState {
    /// The first and the last offset of every chunk in the file.
    chunk_bounds: Option<Rc<Vec<(u128, u128)>>>,
    /// The messages of the chunks that cannot be decompressed.
    errors: HashMap<u64, String>,
    /// The chunk that was decompressed last.
    last: Option<(u64, Rc<Vec<u8>>)>,
}

/// A resource in a WIM file; see [`WimResourceLayout`] for how it stores its data.
pub struct WimResource<'a> {
    view: Buffer<'a>,
    pub offset: u64,
    pub stored_size: u64,
    pub layout: WimResourceLayout,
    pub size: u64,
    pub method: WimCompression,
    pub chunk_size: u32,
    state: RefCell<ResourceState>,
}

impl<'a> WimResource<'a> {
    fn new(
        view: &Buffer<'a>,
        header: &WimResourceHeader,
        layout: WimResourceLayout,
        size: u64,
        method: WimCompression,
        chunk_size: u32,
    ) -> WimResource<'a> {
        WimResource {
            view: view.clone(),
            offset: header.offset,
            stored_size: header.stored_size,
            layout,
            size,
            method,
            chunk_size,
            state: RefCell::new(ResourceState::default()),
        }
    }

    pub fn raw(view: &Buffer<'a>, header: &WimResourceHeader) -> Result<WimResource<'a>> {
        if header.stored_size != header.size {
            return Err(Error::Value(format!(
                "The uncompressed resource at {:#x} has size {:#x}, but occupies {:#x} bytes.",
                header.offset, header.size, header.stored_size
            )));
        }
        Ok(WimResource::new(view, header, WimResourceLayout::Raw, header.size, WimCompression::None, 0))
    }

    pub fn chunked(
        view: &Buffer<'a>,
        header: &WimResourceHeader,
        method: WimCompression,
        chunk_size: u32,
    ) -> WimResource<'a> {
        WimResource::new(view, header, WimResourceLayout::Chunked, header.size, method, chunk_size)
    }

    pub fn solid(view: &Buffer<'a>, header: &WimResourceHeader) -> Result<WimResource<'a>> {
        let start = (header.offset as u128).min(view.len() as u128) as usize;
        let end = (header.offset as u128 + header.stored_size as u128).min(view.len() as u128) as usize;
        let mut reader = StructReader::new(&view[start..end]);
        let size = reader.u64()?;
        let chunk_size = reader.u32()?;
        let method = match reader.u32()? {
            0 => WimCompression::None,
            1 => WimCompression::Xpress,
            2 => WimCompression::Lzx,
            3 => WimCompression::Lzms,
            method => {
                return Err(Error::Value(format!(
                    "Unknown compression method {} in the solid resource at {:#x}.",
                    method, header.offset
                )))
            }
        };
        let chunk_size = check_chunk_size(method, chunk_size)?;
        Ok(WimResource::new(view, header, WimResourceLayout::Solid, size, method, chunk_size))
    }

    fn compute_chunk_bounds(&self) -> Result<Vec<(u128, u128)>> {
        let chunk_size = self.chunk_size as i128;
        let count = (self.size as i128 + chunk_size - 1) / chunk_size;
        let stored_size = self.stored_size as i128;
        let solid = self.layout == WimResourceLayout::Solid;
        let (table_start, entry_size, entry_count) = if solid {
            (16i128, 4i128, count)
        } else {
            (0, if self.size > 0xFFFFFFFF { 8 } else { 4 }, count - 1)
        };
        let table_end = table_start + entry_count * entry_size;
        if table_end > stored_size {
            return Err(Error::Value(format!("The chunk table of the resource at {:#x} exceeds it.", self.offset)));
        }
        let view: &[u8] = &self.view;
        let length = view.len() as i128;
        let offset = self.offset as i128;
        let lower = (offset + table_start).clamp(0, length) as usize;
        let upper = (offset + table_end).clamp(0, length) as usize;
        let table = &view[lower..upper.max(lower)];
        let entry_count = entry_count.max(0);
        let entry_size = entry_size as usize;
        if (table.len() as i128) < entry_count * entry_size as i128 {
            // The reference fails when it reads the first entry that the file does not hold.
            let rest = &table[table.len() - table.len() % entry_size..];
            return Err(crate::structures::ReadError::eof(entry_size, rest).into());
        }
        let entries = table.chunks_exact(entry_size).map(|entry| {
            let mut bytes = [0u8; 8];
            bytes[..entry_size].copy_from_slice(entry);
            u64::from_le_bytes(bytes) as i128
        });
        let mut starts: Vec<i128> = Vec::with_capacity(entry_count as usize + 2);
        starts.push(0);
        if solid {
            let mut total = 0i128;
            for size in entries {
                total += size;
                starts.push(total);
            }
        } else {
            starts.extend(entries);
            starts.push(stored_size - table_end);
        }
        let base = offset + table_end;
        Ok((0..count.max(0) as usize).map(|k| ((base + starts[k]) as u128, (base + starts[k + 1]) as u128)).collect())
    }

    fn corrupt(&self, index: u64, error: &str) -> Error {
        Error::Value(format!("Chunk {} of the resource at {:#x} is corrupt: {}", index, self.offset, error))
    }

    fn chunk(&self, index: u64) -> Result<Rc<Vec<u8>>> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = state.errors.get(&index) {
            return Err(self.corrupt(index, error));
        }
        if let Some((last, chunk)) = &state.last {
            if *last == index {
                return Ok(chunk.clone());
            }
        }
        let bounds = match &state.chunk_bounds {
            Some(bounds) => bounds.clone(),
            None => {
                let bounds = Rc::new(self.compute_chunk_bounds()?);
                state.chunk_bounds = Some(bounds.clone());
                bounds
            }
        };
        let Some((start, end)) = bounds.get(index as usize).copied() else {
            return Err(Error::Index("list index out of range".into()));
        };
        let view: &[u8] = &self.view;
        let offset = self.offset as u128;
        let limit = (offset + self.stored_size as u128).min(view.len() as u128);
        if !(offset <= start && start <= end && end <= limit) {
            return Err(Error::Value(format!("Chunk {} of the resource at {:#x} exceeds it.", index, self.offset)));
        }
        let chunk_size = self.chunk_size as u64;
        let size = chunk_size.min(self.size - index * chunk_size) as usize;
        match decode_chunk(self.method, self.chunk_size, &view[start as usize..end as usize], size) {
            Ok(chunk) => {
                let chunk = Rc::new(chunk);
                state.last = Some((index, chunk.clone()));
                Ok(chunk)
            }
            Err(error) => {
                let message = error.to_string();
                let corrupt = self.corrupt(index, &message);
                state.errors.insert(index, message);
                Err(corrupt)
            }
        }
    }

    /// Reads the given range of the decompressed resource. Chunks are decompressed only when
    /// a read covers them.
    pub fn read(&self, offset: i128, size: i128) -> Result<Vec<u8>> {
        if offset < 0 || size < 0 || offset + size > self.size as i128 {
            return Err(Error::Value(format!(
                "Cannot read {} bytes at offset {} from {:#x} bytes.",
                hex_int(size),
                hex_int(offset),
                self.size
            )));
        }
        let (offset, size) = (offset as u128, size as u128);
        if self.layout == WimResourceLayout::Raw {
            let start = self.offset as u128 + offset;
            if start + size > self.view.len() as u128 {
                return Err(Error::Value(format!("The resource at offset {:#x} exceeds the file.", self.offset)));
            }
            return Ok(self.view[start as usize..(start + size) as usize].to_vec());
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        let chunk_size = self.chunk_size as u128;
        let first = offset / chunk_size;
        let last = (offset + size - 1) / chunk_size;
        let skip = (offset - first * chunk_size) as usize;
        if first == last {
            let chunk = self.chunk(first as u64)?;
            return Ok(chunk[skip..skip + size as usize].to_vec());
        }
        let mut output = self.chunk(first as u64)?[skip..].to_vec();
        for index in first + 1..last {
            output.extend_from_slice(&self.chunk(index as u64)?);
        }
        let chunk = self.chunk(last as u64)?;
        output.extend_from_slice(&chunk[..(offset + size - last * chunk_size) as usize]);
        Ok(output)
    }
}

/// A blob in a WIM file: data that is identified by its SHA-1 hash. The blob is stored in the
/// given resource at the given offset, in the part of a split WIM with the given number.
#[derive(Clone)]
pub struct WimBlob<'a> {
    pub hash: [u8; 20],
    pub size: u64,
    pub part: u16,
    pub references: u32,
    pub resource: Rc<WimResource<'a>>,
    pub offset: i128,
}

impl WimBlob<'_> {
    /// Returns the data of the blob. The error is an [`Error::Partial`] with the data when it
    /// does not match the hash of the blob (`WimHashMismatch`); no other error is partial.
    pub fn data(&self) -> Result<Vec<u8>> {
        let data = match self.resource.read(self.offset, self.size as i128) {
            Ok(data) => data,
            Err(Error::Partial { message, .. }) => return Err(Error::Value(message)),
            Err(error) => return Err(error),
        };
        if crate::digest::sha1(&data)[..] != self.hash[..] {
            return Err(hash_mismatch(&self.hash, data));
        }
        Ok(data)
    }
}

struct WimTableEntry {
    header: WimResourceHeader,
    part: u16,
    references: u32,
    hash: [u8; 20],
}

impl WimTableEntry {
    fn parse(reader: &mut StructReader) -> Result<WimTableEntry> {
        let header = WimResourceHeader::parse(reader)?;
        let part = reader.u16()?;
        let references = reader.u32()?;
        let mut hash = [0u8; 20];
        hash.copy_from_slice(reader.read_exactly(20)?);
        Ok(WimTableEntry { header, part, references, hash })
    }
}

/// Parses the header and the blob table of a WIM file, which is either a whole WIM or one part
/// of a split WIM. The field `blobs` maps the SHA-1 hash of each blob that this file stores to
/// a [`WimBlob`], and the field `images` lists the metadata blob of each image; only the first
/// part of a split WIM lists the images. Entries of the blob table for blobs that another part
/// stores are ignored.
pub struct WimPart<'a> {
    view: Buffer<'a>,
    pub header: WimHeader,
    pub blobs: HashMap<[u8; 20], WimBlob<'a>>,
    pub images: Vec<WimBlob<'a>>,
}

impl<'a> WimPart<'a> {
    pub fn new(view: Buffer<'a>) -> Result<WimPart<'a>> {
        let header = WimHeader::parse(&view)?;
        let mut part = WimPart { view, header, blobs: HashMap::new(), images: Vec::new() };
        let table_header = part.header.blob_table;
        let table = part.resource(&table_header)?.read(0, table_header.size as i128)?;
        let mut reader = StructReader::new(&table);
        let mut entries = Vec::with_capacity(table.len() / TABLE_ENTRY_SIZE);
        for _ in 0..table.len() / TABLE_ENTRY_SIZE {
            entries.push(WimTableEntry::parse(&mut reader)?);
        }
        let mut start = 0;
        while start < entries.len() {
            let solid = part.is_solid(&entries[start]);
            let mut end = start + 1;
            while end < entries.len() && part.is_solid(&entries[end]) == solid {
                end += 1;
            }
            let run = &entries[start..end];
            if solid {
                part.register_solid_run(run)?;
            } else {
                for entry in run {
                    if entry.part == part.header.part_number {
                        let resource = Rc::new(part.resource(&entry.header)?);
                        part.register(entry, entry.header.size, resource, 0);
                    }
                }
            }
            start = end;
        }
        Ok(part)
    }

    fn is_solid(&self, entry: &WimTableEntry) -> bool {
        self.header.version == WimVersion::Solid && entry.header.flags & RESOURCE_FLAG_SOLID != 0
    }

    fn resource(&self, header: &WimResourceHeader) -> Result<WimResource<'a>> {
        if header.flags & RESOURCE_FLAG_COMPRESSED == 0 {
            return WimResource::raw(&self.view, header);
        }
        Ok(WimResource::chunked(&self.view, header, self.header.compression, self.header.chunk_size))
    }

    fn register_solid_run(&mut self, run: &[WimTableEntry]) -> Result<()> {
        let mut resources: Vec<Rc<WimResource<'a>>> = Vec::new();
        for entry in run {
            if entry.header.size != SOLID_RESOURCE_MAGIC {
                continue;
            }
            if entry.part != self.header.part_number {
                return Err(Error::Value(format!("A solid resource is stored in part {} of a split WIM.", entry.part)));
            }
            resources.push(Rc::new(WimResource::solid(&self.view, &entry.header)?));
        }
        for entry in run {
            if entry.header.size == SOLID_RESOURCE_MAGIC || entry.part != self.header.part_number {
                continue;
            }
            let mut offset = entry.header.offset as i128;
            let size = entry.header.stored_size;
            let mut found = None;
            for resource in &resources {
                if offset + size as i128 <= resource.size as i128 {
                    found = Some(resource.clone());
                    break;
                }
                offset -= resource.size as i128;
            }
            let Some(resource) = found else {
                return Err(Error::Value(format!("The blob {} lies outside of its solid run.", hex(&entry.hash))));
            };
            self.register(entry, size, resource, offset);
        }
        Ok(())
    }

    fn register(&mut self, entry: &WimTableEntry, size: u64, resource: Rc<WimResource<'a>>, offset: i128) {
        if entry.hash == [0u8; 20] || size == 0 {
            return;
        }
        let blob =
            WimBlob { hash: entry.hash, size, part: entry.part, references: entry.references, resource, offset };
        if entry.header.flags & RESOURCE_FLAG_METADATA == 0 {
            self.blobs.entry(blob.hash).or_insert(blob);
            return;
        }
        if entry.references != 0
            && self.header.part_number == 1
            && (self.images.len() as u64) < self.header.image_count as u64
        {
            self.images.push(blob);
        }
    }
}

/// A WIM file that is made of one or more parts, which are given in any order. The field
/// `parts` lists the given parts in the order of their numbers, and `header` is the header of
/// the first of them. The field `images` lists the metadata blob of each image, which only
/// the first part stores. The field `blobs` maps the SHA-1 hash of each blob that a given
/// part stores to a [`WimBlob`]; a blob that several parts store is taken from the part with
/// the lowest number. The field `missing_parts` lists the numbers of the parts that are not
/// given.
pub struct WimArchive<'a> {
    pub header: WimHeader,
    pub given: Vec<u16>,
    pub images: Vec<WimBlob<'a>>,
    pub blobs: HashMap<[u8; 20], WimBlob<'a>>,
    pub missing_parts: Vec<u32>,
}

impl<'a> WimArchive<'a> {
    pub fn new(mut parts: Vec<WimPart<'a>>) -> Result<WimArchive<'a>> {
        if parts.is_empty() {
            return Err(Error::Value("A WIM file has at least one part.".into()));
        }
        parts.sort_by_key(|part| part.header.part_number);
        let header = parts[0].header.clone();
        let mut numbers: HashSet<u16> = HashSet::new();
        for part in &parts {
            if part.header.split_id() != header.split_id() {
                return Err(Error::Value("The given parts belong to different split WIMs.".into()));
            }
            let number = part.header.part_number;
            if !numbers.insert(number) {
                return Err(Error::Value(format!("Part {} of the split WIM is given twice.", number)));
            }
        }
        let given: Vec<u16> = parts.iter().map(|part| part.header.part_number).collect();
        let mut blobs: HashMap<[u8; 20], WimBlob<'a>> = HashMap::new();
        let mut images = Vec::new();
        for (index, part) in parts.into_iter().enumerate() {
            if index == 0 {
                images = part.images;
            }
            for (digest, blob) in part.blobs {
                blobs.entry(digest).or_insert(blob);
            }
        }
        let missing_parts =
            missing_runs(&given, header.total_parts).into_iter().flat_map(|(low, high)| low..high).collect();
        Ok(WimArchive { header, given, images, blobs, missing_parts })
    }

    /// The error for a blob that no given part stores: `WimPartMissing` if parts are missing
    /// and a `LookupError` otherwise.
    pub fn missing(&self, digest: &[u8]) -> Error {
        if !self.missing_parts.is_empty() {
            return part_missing(digest, &self.given, self.header.total_parts);
        }
        Error::Key(format!("The WIM file contains no data with the SHA-1 hash {}.", hex(digest)))
    }
}

/// A stream of a file in a WIM image. The name is empty for the unnamed stream, and the hash
/// is all zeros for a stream without data.
#[derive(Clone, Debug)]
pub struct WimStream {
    pub name: String,
    pub kind: WimStreamKind,
    pub hash: [u8; 20],
}

impl WimStream {
    pub fn has_data(&self) -> bool {
        self.hash != [0u8; 20]
    }
}

fn assign_stream_kinds(attributes: u32, streams: Vec<(String, [u8; 20])>) -> Vec<WimStream> {
    let any = |digest: &[u8; 20]| *digest != [0u8; 20];
    if attributes & ATTRIBUTE_ENCRYPTED != 0 {
        for (name, digest) in streams {
            if name.is_empty() && any(&digest) {
                return vec![WimStream { name, kind: WimStreamKind::Efs, hash: digest }];
            }
        }
        return Vec::new();
    }
    let is_reparse_point = attributes & ATTRIBUTE_REPARSE_POINT != 0;
    let mut assigned: Vec<WimStream> = Vec::new();
    let (mut found_reparse, mut found_data) = (false, false);
    let first = streams[0].clone();
    for (index, (name, digest)) in streams.into_iter().enumerate() {
        if !name.is_empty() {
            assigned.push(WimStream { name, kind: WimStreamKind::Data, hash: digest });
        } else if index != 0 || any(&digest) {
            if is_reparse_point && !found_reparse {
                found_reparse = true;
                assigned.push(WimStream { name, kind: WimStreamKind::Reparse, hash: digest });
            } else if !found_data {
                found_data = true;
                assigned.push(WimStream { name, kind: WimStreamKind::Data, hash: digest });
            }
        }
    }
    if !found_reparse && !found_data {
        let kind = if is_reparse_point { WimStreamKind::Reparse } else { WimStreamKind::Data };
        assigned.insert(0, WimStream { name: first.0, kind, hash: first.1 });
    }
    assigned
}

/// The name and the hash of an additional stream of a directory entry: `_WimStreamEntry`.
fn stream_entry(reader: &mut StructReader) -> Result<(String, [u8; 20])> {
    let start = reader.tell();
    let length = align8(reader.u64()? as u128);
    if !(STREAM_ENTRY_SIZE <= length && length <= (reader.len() - start) as u128) {
        return Err(Error::Value(format!("Invalid length {:#x} of the stream entry at {:#x}.", length, start)));
    }
    reader.u64()?;
    let mut hash = [0u8; 20];
    hash.copy_from_slice(reader.read_exactly(20)?);
    let name_size = reader.u16()? as u128;
    if name_size & 1 != 0 || STREAM_ENTRY_SIZE + name_size > length {
        return Err(Error::Value(format!(
            "Invalid name length {:#x} of the stream entry at {:#x}.",
            name_size, start
        )));
    }
    let name = utf16(reader.read_exactly(name_size as usize)?);
    reader.seekset((start as u128 + length) as i64);
    Ok((name, hash))
}

/// An entry in the directory tree of a WIM image. The field `path` holds the names of all
/// entries below the root of the image down to this one; the path of the root is empty. The
/// streams of the entry are listed in `streams`.
#[derive(Clone, Debug)]
pub struct WimDirectoryEntry {
    pub attributes: u32,
    pub security_id: i32,
    pub child_list: u64,
    pub creation_time: Option<DateTime>,
    pub access_time: Option<DateTime>,
    pub write_time: Option<DateTime>,
    pub reparse_tag: Option<u32>,
    pub hard_link_group: u64,
    pub name: String,
    pub short_name: String,
    pub streams: Vec<WimStream>,
    pub path: Vec<String>,
}

impl WimDirectoryEntry {
    fn parse(reader: &mut StructReader, parent: Option<&[String]>) -> Result<WimDirectoryEntry> {
        let start = reader.tell();
        let length = align8(reader.u64()? as u128);
        if !(DIRECTORY_ENTRY_SIZE <= length && length <= (reader.len() - start) as u128) {
            return Err(Error::Value(format!(
                "Invalid length {:#x} of the directory entry at {:#x}.",
                length, start
            )));
        }
        let attributes = reader.u32()?;
        let security_id = reader.i32()?;
        let child_list = reader.u64()?;
        reader.seekrel(16);
        let creation_time = filetime(reader.u64()?);
        let access_time = filetime(reader.u64()?);
        let write_time = filetime(reader.u64()?);
        let mut main_hash = [0u8; 20];
        main_hash.copy_from_slice(reader.read_exactly(20)?);
        reader.u32()?;
        let mut reparse_tag = None;
        let mut hard_link_group = 0;
        if attributes & ATTRIBUTE_REPARSE_POINT != 0 {
            reparse_tag = Some(reader.u32()?);
            reader.u32()?;
        } else {
            hard_link_group = reader.u64()?;
        }
        let stream_count = reader.u16()?;
        let short_name_size = reader.u16()? as u128;
        let name_size = reader.u16()? as u128;
        if (short_name_size | name_size) & 1 != 0 {
            return Err(Error::Value(format!("Invalid name length for the directory entry at offset {:#x}.", start)));
        }
        let mut required = DIRECTORY_ENTRY_SIZE;
        if name_size != 0 {
            required += name_size + 2;
        }
        if short_name_size != 0 {
            required += short_name_size + 2;
        }
        if required > length {
            return Err(Error::Value(format!("The names of the directory entry at {:#x} exceed it.", start)));
        }
        let name = utf16(reader.read_exactly(name_size as usize)?);
        if name_size != 0 {
            reader.seekrel(2);
        }
        let short_name = utf16(reader.read_exactly(short_name_size as usize)?);
        reader.seekset((start as u128 + length) as i64);
        let mut streams = vec![(String::new(), main_hash)];
        for _ in 0..stream_count {
            streams.push(stream_entry(reader)?);
        }
        let streams = assign_stream_kinds(attributes, streams);
        let path = match parent {
            None => Vec::new(),
            Some(parent) => {
                let mut path = parent.to_vec();
                path.push(name.clone());
                path
            }
        };
        Ok(WimDirectoryEntry {
            attributes,
            security_id,
            child_list,
            creation_time,
            access_time,
            write_time,
            reparse_tag,
            hard_link_group,
            name,
            short_name,
            streams,
            path,
        })
    }

    pub fn is_directory(&self) -> bool {
        self.attributes & ATTRIBUTE_DIRECTORY != 0
    }

    pub fn has_valid_name(&self) -> bool {
        let name = &self.name;
        !name.is_empty() && name != "." && name != ".." && !name.contains('\0')
    }
}

fn read_entry(
    reader: &mut StructReader,
    offset: u64,
    parent: Option<&[String]>,
) -> Result<Option<WimDirectoryEntry>> {
    if offset as u128 + 8 > reader.len() as u128 {
        return Err(Error::Value(format!("The directory entry at offset {:#x} exceeds the metadata.", offset)));
    }
    reader.seekset(offset as i64);
    if align8(reader.peek_u64()? as u128) <= 8 {
        return Ok(None);
    }
    Ok(Some(WimDirectoryEntry::parse(reader, parent)?))
}

/// Parses the directory tree from the metadata of a WIM image and passes its entries to `visit`
/// in depth-first order, starting with the root. Entries that have no name, are named `.` or
/// `..`, or whose name contains a null character are skipped with their subtree. The children
/// of an entry that is not a directory are ignored. A directory tree that reaches the same
/// entry along more than one path is rejected; the entries before that point are still
/// visited, as the reference generates them before it fails.
pub fn walk_image(metadata: &[u8], mut visit: impl FnMut(WimDirectoryEntry) -> Result<()>) -> Result<()> {
    let mut reader = StructReader::new(metadata);
    let security_size = match align8(reader.u32()? as u128) as u64 {
        0 => 8,
        size => size,
    };
    let Some(root) = read_entry(&mut reader, security_size, None)? else {
        return Ok(());
    };
    if !root.is_directory() {
        return Err(Error::Value("The root of the WIM image is not a directory.".into()));
    }
    let mut visited: HashSet<u64> = HashSet::new();
    visited.insert(security_size);
    let mut pending: Vec<(u64, Rc<Vec<String>>)> = Vec::new();
    if root.child_list != 0 {
        pending.push((root.child_list, Rc::new(root.path.clone())));
    }
    visit(root)?;
    while let Some((offset, parent)) = pending.pop() {
        if visited.contains(&offset) {
            return Err(Error::Value(format!("The directory tree reaches the entry at offset {:#x} twice.", offset)));
        }
        let Some(entry) = read_entry(&mut reader, offset, Some(&parent))? else {
            continue;
        };
        visited.insert(offset);
        pending.push((reader.tell() as u64, parent));
        if !entry.has_valid_name() {
            continue;
        }
        let descend = (entry.is_directory() && entry.child_list != 0).then(|| (entry.child_list, Rc::new(entry.path.clone())));
        visit(entry)?;
        pending.extend(descend);
    }
    Ok(())
}
