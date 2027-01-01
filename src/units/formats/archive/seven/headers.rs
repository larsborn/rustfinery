//! The headers of 7z archives: a port of `refinery.lib.un7z.headers`.
//!
//! Every count and size is read as the reference reads it, including where the reference is
//! lenient: a property is read within its declared size and as far as its data lasts, and the
//! file list holds one entry for every file that the header describes or that a stream backs.

use super::{SzError, SzResult};

pub const SIGNATURE: &[u8] = b"7z\xBC\xAF\x27\x1C";
pub const SIGNATURE_HEADER_SIZE: u64 = 32;

/// The largest count or index that a header may hold.
pub const MAX_COUNT: u64 = 0x7FFF_FFFF;

pub mod prop {
    pub const END: u8 = 0x00;
    pub const HEADER: u8 = 0x01;
    pub const ARCHIVE_PROPS: u8 = 0x02;
    pub const ADDITIONAL_STREAM: u8 = 0x03;
    pub const MAIN_STREAM: u8 = 0x04;
    pub const FILES_INFO: u8 = 0x05;
    pub const PACK_INFO: u8 = 0x06;
    pub const UNPACK_INFO: u8 = 0x07;
    pub const SUBSTREAMS_INFO: u8 = 0x08;
    pub const SIZE: u8 = 0x09;
    pub const CRC: u8 = 0x0A;
    pub const FOLDER: u8 = 0x0B;
    pub const CODER_UNPACK_SIZE: u8 = 0x0C;
    pub const NUM_UNPACK_STREAM: u8 = 0x0D;
    pub const EMPTY_STREAM: u8 = 0x0E;
    pub const EMPTY_FILE: u8 = 0x0F;
    pub const ANTI: u8 = 0x10;
    pub const NAME: u8 = 0x11;
    pub const CTIME: u8 = 0x12;
    pub const ATIME: u8 = 0x13;
    pub const MTIME: u8 = 0x14;
    pub const WIN_ATTRIBUTES: u8 = 0x15;
    pub const ENCODED_HEADER: u8 = 0x17;
}

/// `StructReader` over a buffer with the semantics that the parser relies on: reads past the
/// end raise `EOF`, `read` returns what is left, and seeking is clamped to the buffer.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

pub fn eof(size: u128, got: usize) -> SzError {
    SzError::Eof(format!("Unexpected end of buffer; attempted to read {} bytes, but got only {}.", size, got))
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn u8(&mut self) -> SzResult<u8> {
        match self.data.get(self.pos) {
            Some(b) => {
                self.pos += 1;
                Ok(*b)
            }
            None => Err(eof(1, 0)),
        }
    }

    pub fn read_exactly(&mut self, size: u128) -> SzResult<&'a [u8]> {
        let got = self.read(size);
        if (got.len() as u128) < size {
            return Err(eof(size, got.len()));
        }
        Ok(got)
    }

    pub fn read(&mut self, size: u128) -> &'a [u8] {
        let end = (self.pos as u128 + size).min(self.data.len() as u128) as usize;
        let result = &self.data[self.pos..end];
        self.pos = end;
        result
    }

    pub fn u32(&mut self) -> SzResult<u32> {
        let b = self.read_exactly(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> SzResult<u64> {
        let b = self.read_exactly(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    pub fn seekrel(&mut self, offset: u64) {
        self.pos = (self.pos as u128 + offset as u128).min(self.data.len() as u128) as usize;
    }

    pub fn seekset(&mut self, offset: usize) {
        self.pos = offset.min(self.data.len());
    }
}

pub fn read_7z_uint64(reader: &mut Reader) -> SzResult<u64> {
    let first = reader.u8()? as u64;
    let mut mask = 0x80u64;
    let mut value = 0u64;
    for i in 0..8 {
        if first & mask == 0 {
            value |= (first & (mask - 1)) << (8 * i);
            return Ok(value);
        }
        value |= (reader.u8()? as u64) << (8 * i);
        mask >>= 1;
    }
    Ok(value)
}

pub fn read_7z_count(reader: &mut Reader) -> SzResult<u64> {
    let count = read_7z_uint64(reader)?;
    if count > MAX_COUNT {
        return Err(SzError::Unsupported(format!(
            "The count {} exceeds the largest supported count {}.",
            count, MAX_COUNT
        )));
    }
    Ok(count)
}

#[derive(Clone, Debug)]
pub struct SignatureHeader {
    pub major_version: u8,
    pub minor_version: u8,
    pub start_header_crc: u32,
    pub next_header_offset: u64,
    pub next_header_size: u64,
    pub next_header_crc: u32,
}

#[derive(Clone, Debug)]
pub struct Coder {
    pub codec_id: Vec<u8>,
    pub num_in_streams: u64,
    pub num_out_streams: u64,
    pub properties: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct BindPair {
    pub in_index: u64,
    pub out_index: u64,
}

#[derive(Clone, Debug)]
pub struct Folder {
    pub coders: Vec<Coder>,
    pub bind_pairs: Vec<BindPair>,
    pub packed_indices: Vec<u64>,
    pub unpack_sizes: Vec<u64>,
    pub crc: Option<u32>,
}

impl Folder {
    pub fn total_in_streams(&self) -> u64 {
        self.coders.iter().map(|c| c.num_in_streams).sum()
    }

    pub fn total_out_streams(&self) -> u64 {
        self.coders.iter().map(|c| c.num_out_streams).sum()
    }

    pub fn main_out_stream(&self) -> u64 {
        let bound: std::collections::HashSet<u64> = self.bind_pairs.iter().map(|bp| bp.out_index).collect();
        let total = self.total_out_streams();
        let mut i = 0u64;
        while i < total {
            if !bound.contains(&i) {
                return i;
            }
            i += 1;
        }
        0
    }

    pub fn main_unpack_size(&self) -> u64 {
        let index = self.main_out_stream();
        usize::try_from(index).ok().and_then(|i| self.unpack_sizes.get(i)).copied().unwrap_or(0)
    }

    pub fn coder_of_out_stream(&self, out_index: u64) -> SzResult<usize> {
        let mut end = 0u64;
        for (coder_index, coder) in self.coders.iter().enumerate() {
            end += coder.num_out_streams;
            if out_index < end {
                return Ok(coder_index);
            }
        }
        Err(SzError::Corrupt(format!("Output stream {} does not exist.", out_index)))
    }

    pub fn in_streams_of(&self, coder_index: usize) -> std::ops::Range<u64> {
        let start: u64 = self.coders[..coder_index].iter().map(|c| c.num_in_streams).sum();
        start..start + self.coders[coder_index].num_in_streams
    }

    pub fn bound_out_stream(&self, in_index: u64) -> Option<u64> {
        self.bind_pairs.iter().find(|bp| bp.in_index == in_index).map(|bp| bp.out_index)
    }

    pub fn packed_stream(&self, in_index: u64) -> SzResult<usize> {
        self.packed_indices
            .iter()
            .position(|i| *i == in_index)
            .ok_or_else(|| SzError::Corrupt(format!("Input stream {} is neither bound nor packed.", in_index)))
    }
}

#[derive(Clone, Debug)]
pub struct PackInfo {
    pub pack_pos: u64,
    pub num_pack_streams: u64,
    pub sizes: Vec<u64>,
    pub crcs: Vec<Option<u32>>,
}

#[derive(Clone, Debug)]
pub struct SubstreamsInfo {
    pub num_unpack_streams: Vec<u64>,
    pub sizes: Option<Vec<Vec<u64>>>,
    pub digests: Vec<Option<u32>>,
}

#[derive(Clone, Debug)]
pub struct UnpackStream {
    pub folder_index: usize,
    pub index: u64,
    pub offset: Option<u128>,
    pub size: Option<u128>,
    pub crc: Option<u32>,
}

/// `refinery.lib.dt.filetime`: microseconds since the start of 1601, UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileTime(pub i64);

/// The microseconds from the start of the year 1601 to the start of the year 10000.
const FILETIME_END: i128 = 3_067_671 * 86_400 * 1_000_000;
/// The seconds from the start of the year 1601 to the start of the year 1970.
const FILETIME_EPOCH: i64 = 11_644_473_600;

impl FileTime {
    pub fn new(value: u64) -> Option<FileTime> {
        if value == 0 {
            return None;
        }
        let microseconds = (value / 10) as i128;
        if microseconds >= FILETIME_END {
            return None;
        }
        Some(FileTime(microseconds as i64))
    }

    /// `datetime.isoformat(' ', 'seconds')` of the time, which has the time zone UTC.
    pub fn isoformat(&self) -> String {
        let date = crate::extract::date::DateTime::from_timestamp_utc(self.0.div_euclid(1_000_000) - FILETIME_EPOCH);
        match date {
            Some(date) => format!("{}+00:00", date.isoformat()),
            None => String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub name: String,
    pub size: Option<u128>,
    pub crc: Option<u32>,
    pub has_stream: bool,
    pub is_dir: bool,
    pub is_anti: bool,
    pub ctime: Option<FileTime>,
    pub atime: Option<FileTime>,
    pub mtime: Option<FileTime>,
    pub attributes: u32,
}

impl Default for FileEntry {
    fn default() -> Self {
        FileEntry {
            name: String::new(),
            size: Some(0),
            crc: None,
            has_stream: true,
            is_dir: false,
            is_anti: false,
            ctime: None,
            atime: None,
            mtime: None,
            attributes: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ArchiveHeader {
    pub pack_info: Option<PackInfo>,
    pub folders: Vec<Folder>,
    pub substreams: Option<SubstreamsInfo>,
    pub files: Vec<FileEntry>,
}

fn item<T: Clone>(vector: &[T], index: u128, default: T) -> T {
    if index < vector.len() as u128 {
        vector[index as usize].clone()
    } else {
        default
    }
}

impl ArchiveHeader {
    pub fn unpack_stream_count(&self) -> u128 {
        match &self.substreams {
            None => self.folders.len() as u128,
            Some(s) if s.sizes.is_none() => s.num_unpack_streams.iter().map(|c| (*c).min(1) as u128).sum(),
            Some(s) => s.num_unpack_streams.iter().map(|c| *c as u128).sum(),
        }
    }

    fn folder_substream_count(&self, folder_index: usize) -> u64 {
        match &self.substreams {
            None => 1,
            Some(s) => item(&s.num_unpack_streams, folder_index as u128, 1),
        }
    }

    /// Whether the substreams of the folder take their checksums from the stored digests.
    fn folder_has_digests(&self, folder_index: usize) -> bool {
        if self.substreams.is_none() {
            return false;
        }
        !(self.folder_substream_count(folder_index) == 1 && self.folders[folder_index].crc.is_some())
    }

    fn folder_digest_count(&self, folder_index: usize) -> u128 {
        if self.folder_has_digests(folder_index) {
            self.folder_substream_count(folder_index) as u128
        } else {
            0
        }
    }

    fn folder_sizes(&self, folder_index: usize) -> Option<Vec<Option<u128>>> {
        let folder = &self.folders[folder_index];
        let count = self.folder_substream_count(folder_index);
        let stored: Vec<u64> = match &self.substreams {
            Some(SubstreamsInfo { sizes: Some(sizes), .. }) => item(sizes, folder_index as u128, Vec::new()),
            _ => {
                if count > 1 {
                    return None;
                }
                Vec::new()
            }
        };
        if count == 0 {
            return Some(Vec::new());
        }
        let total: i128 = stored.iter().map(|s| *s as i128).sum();
        let rest = folder.main_unpack_size() as i128 - total;
        let mut sizes: Vec<Option<u128>> = stored.iter().map(|s| Some(*s as u128)).collect();
        sizes.push(if rest >= 0 { Some(rest as u128) } else { None });
        Some(sizes)
    }

    /// The streams of data of all folders, in the order in which the files take them, produced
    /// on demand.
    pub fn unpack_streams(&self) -> UnpackStreams<'_> {
        UnpackStreams { header: self, folder: 0, digest_index: 0, current: None }
    }

    pub fn packed_streams<'v>(&self, archive: &'v [u8]) -> SzResult<Vec<Vec<&'v [u8]>>> {
        let Some(pack_info) = &self.pack_info else {
            return Err(SzError::Corrupt("No pack info in header.".into()));
        };
        let sizes = &pack_info.sizes;
        let mut offsets = Vec::with_capacity(sizes.len() + 1);
        let mut offset = SIGNATURE_HEADER_SIZE as u128 + pack_info.pack_pos as u128;
        offsets.push(offset);
        for size in sizes {
            offset += *size as u128;
            offsets.push(offset);
        }
        let slice = |start: u128, size: u64| -> &'v [u8] {
            let n = archive.len() as u128;
            let a = start.min(n) as usize;
            let b = (start + size as u128).min(n) as usize;
            if a >= b {
                &archive[0..0]
            } else {
                &archive[a..b]
            }
        };
        let mut table = Vec::with_capacity(self.folders.len());
        let mut start = 0usize;
        for folder in &self.folders {
            let mut streams = Vec::new();
            let count = folder.packed_indices.len();
            for index in start..start + count {
                if index < sizes.len() {
                    streams.push(slice(offsets[index], sizes[index]));
                } else {
                    streams.push(&archive[0..0]);
                }
            }
            table.push(streams);
            start = (start + count).min(sizes.len());
        }
        Ok(table)
    }
}

struct FolderCursor {
    index: u64,
    count: u64,
    sizes: Option<Vec<Option<u128>>>,
    digests: bool,
    offset: u128,
}

pub struct UnpackStreams<'h> {
    header: &'h ArchiveHeader,
    folder: usize,
    digest_index: u128,
    current: Option<FolderCursor>,
}

impl Iterator for UnpackStreams<'_> {
    type Item = UnpackStream;

    fn next(&mut self) -> Option<UnpackStream> {
        let header = self.header;
        loop {
            if self.current.is_none() {
                if self.folder >= header.folders.len() {
                    return None;
                }
                let count = header.folder_substream_count(self.folder);
                let sizes = header.folder_sizes(self.folder);
                let n = match &sizes {
                    Some(s) => s.len() as u64,
                    None => count,
                };
                self.current = Some(FolderCursor {
                    index: 0,
                    count: n,
                    sizes,
                    digests: header.folder_has_digests(self.folder),
                    offset: 0,
                });
            }
            let fi = self.folder;
            let cursor = self.current.as_mut().unwrap();
            if cursor.index >= cursor.count {
                self.digest_index += header.folder_digest_count(fi);
                self.folder += 1;
                self.current = None;
                continue;
            }
            let index = cursor.index;
            cursor.index += 1;
            let crc = if cursor.digests {
                let digests = &header.substreams.as_ref().unwrap().digests;
                item(digests, self.digest_index + index as u128, None)
            } else {
                header.folders[fi].crc
            };
            return Some(match &cursor.sizes {
                None => UnpackStream { folder_index: fi, index, offset: None, size: None, crc },
                Some(sizes) => {
                    let size = sizes[index as usize];
                    let offset = cursor.offset;
                    if let Some(size) = size {
                        cursor.offset += size;
                    }
                    UnpackStream { folder_index: fi, index, offset: Some(offset), size, crc }
                }
            });
        }
    }
}

fn read_bit_vector(reader: &mut Reader, count: u64) -> SzResult<Vec<bool>> {
    let need = (count as u128 + 7) / 8;
    if (reader.remaining() as u128) < need {
        reader.seekrel(u64::MAX);
        return Err(eof(1, 0));
    }
    let bytes = reader.read(need);
    let mut bits = Vec::with_capacity(count as usize);
    for k in 0..count as usize {
        bits.push(bytes[k >> 3] & (0x80 >> (k & 7)) != 0);
    }
    Ok(bits)
}

/// Which entries are defined: `None` when all of them are.
fn read_defined_vector(reader: &mut Reader, count: u64) -> SzResult<Option<Vec<bool>>> {
    if reader.u8()? != 0 {
        return Ok(None);
    }
    Ok(Some(read_bit_vector(reader, count)?))
}

fn read_crcs(reader: &mut Reader, count: u64) -> SzResult<Vec<Option<u32>>> {
    let defined = read_defined_vector(reader, count)?;
    let mut crcs = Vec::new();
    match defined {
        None => {
            for _ in 0..count {
                crcs.push(Some(reader.u32()?));
            }
        }
        Some(bits) => {
            for bit in bits {
                crcs.push(if bit { Some(reader.u32()?) } else { None });
            }
        }
    }
    Ok(crcs)
}

/// `_BitVector`: a vector of bits that holds at most `count` bits, fewer when its data ends.
#[derive(Clone, Debug, Default)]
pub struct BitVector {
    data: Vec<u8>,
    count: usize,
}

impl BitVector {
    fn new(data: &[u8], count: Option<usize>) -> BitVector {
        let count = count.unwrap_or(8 * data.len());
        let take = ((count as u128 + 7) / 8).min(data.len() as u128) as usize;
        let view = &data[..take];
        BitVector { data: view.to_vec(), count: count.min(8 * view.len()) }
    }

    fn len(&self) -> usize {
        self.count
    }

    fn get(&self, index: usize) -> bool {
        index < self.count && self.data[index >> 3] & (0x80 >> (index & 7)) != 0
    }

    fn clear_bits(&self, start: usize) -> impl Iterator<Item = usize> + '_ {
        let first = start >> 3;
        let count = self.count;
        self.data.iter().enumerate().skip(first).filter(|(_, b)| **b != 0xFF).flat_map(move |(k, byte)| {
            let offset = 8 * k;
            let byte = *byte;
            (offset.max(start)..(offset + 8).min(count)).filter(move |index| byte & (0x80 >> (index - offset)) == 0)
        })
    }
}

#[derive(Default)]
struct FileProperties {
    names: Vec<String>,
    empty_streams: BitVector,
    empty_files: BitVector,
    anti_items: BitVector,
    ctimes: Vec<Option<FileTime>>,
    atimes: Vec<Option<FileTime>>,
    mtimes: Vec<Option<FileTime>>,
    attributes: Vec<Option<u32>>,
}

impl FileProperties {
    fn vector_over_files_without_data(&self, data: &[u8]) -> BitVector {
        BitVector::new(data, if self.empty_streams.len() > 0 { None } else { Some(0) })
    }

    fn num_described_files(&self) -> usize {
        self.names
            .len()
            .max(self.ctimes.len())
            .max(self.atimes.len())
            .max(self.mtimes.len())
            .max(self.attributes.len())
    }

    fn entries(&self, num_files: u64, num_streams: u128) -> Vec<FileEntry> {
        let mut entries = Vec::new();
        let mut empty_index = 0usize;
        let described = (num_files as usize).min(self.num_described_files());
        for index in 0..described {
            let i = index as u128;
            let mut entry = FileEntry {
                name: item(&self.names, i, String::new()),
                ctime: item(&self.ctimes, i, None),
                atime: item(&self.atimes, i, None),
                mtime: item(&self.mtimes, i, None),
                attributes: item(&self.attributes, i, None).unwrap_or(0),
                ..FileEntry::default()
            };
            if self.empty_streams.get(index) {
                entry.has_stream = false;
                entry.is_dir = !self.empty_files.get(empty_index);
                entry.is_anti = self.anti_items.get(empty_index);
                empty_index += 1;
            }
            entries.push(entry);
        }
        let taken = entries.iter().filter(|e| e.has_stream).count() as i128;
        let untaken = num_streams as i128 - taken;
        if untaken > 0 {
            let vector = &self.empty_streams;
            let later = vector
                .clear_bits(described)
                .map(|x| x as u64)
                .chain((described.max(vector.len()) as u64)..num_files);
            for _ in later.take(untaken.min(usize::MAX as i128) as usize) {
                entries.push(FileEntry::default());
            }
        }
        entries
    }
}

fn read_name(reader: &mut Reader) -> SzResult<String> {
    let mut units = Vec::new();
    loop {
        let c = reader.read_exactly(2)?;
        if c == b"\0\0" {
            break;
        }
        units.push(u16::from_le_bytes([c[0], c[1]]));
    }
    Ok(String::from_utf16_lossy(&units))
}

/// The values of a file property, collected until the data ends.
fn read_file_values<T>(body: &mut Reader, count: u64, read: impl Fn(&mut Reader) -> SzResult<T>) -> Vec<Option<T>> {
    let mut collected = Vec::new();
    let defined = match read_defined_vector(body, count) {
        Ok(d) => d,
        Err(_) => return collected,
    };
    match body.u8() {
        Ok(0) => {}
        _ => return collected,
    }
    let mut k = 0u64;
    while k < count {
        let is_defined = match &defined {
            None => true,
            Some(bits) => bits[k as usize],
        };
        if is_defined {
            match read(body) {
                Ok(v) => collected.push(Some(v)),
                Err(_) => break,
            }
        } else {
            collected.push(None);
        }
        k += 1;
    }
    collected
}

fn parse_files_info(reader: &mut Reader, num_files: u64, num_streams: u128) -> Vec<FileEntry> {
    let mut p = FileProperties::default();
    loop {
        let Ok(prop_id) = reader.u8() else { break };
        if prop_id == prop::END {
            break;
        }
        let Ok(size) = read_7z_uint64(reader) else { break };
        let data = reader.read(size as u128);
        let mut body = Reader::new(data);
        match prop_id {
            prop::NAME => {
                let mut names = Vec::new();
                if let Ok(0) = body.u8() {
                    let mut k = 0u64;
                    while k < num_files {
                        match read_name(&mut body) {
                            Ok(name) => names.push(name),
                            Err(_) => break,
                        }
                        k += 1;
                    }
                }
                p.names = names;
            }
            prop::EMPTY_STREAM => p.empty_streams = BitVector::new(data, Some(num_files as usize)),
            prop::EMPTY_FILE => p.empty_files = p.vector_over_files_without_data(data),
            prop::ANTI => p.anti_items = p.vector_over_files_without_data(data),
            prop::CTIME | prop::ATIME | prop::MTIME => {
                let times: Vec<Option<FileTime>> = read_file_values(&mut body, num_files, |r| r.u64())
                    .into_iter()
                    .map(|v| v.and_then(FileTime::new))
                    .collect();
                match prop_id {
                    prop::CTIME => p.ctimes = times,
                    prop::ATIME => p.atimes = times,
                    _ => p.mtimes = times,
                }
            }
            prop::WIN_ATTRIBUTES => p.attributes = read_file_values(&mut body, num_files, |r| r.u32()),
            _ => {}
        }
    }
    p.entries(num_files, num_streams)
}

pub fn parse_signature_header(view: &[u8]) -> SzResult<SignatureHeader> {
    if view.get(..6) != Some(SIGNATURE) {
        return Err(SzError::Corrupt("Invalid 7z signature.".into()));
    }
    let mut reader = Reader::new(view);
    reader.seekset(6);
    let major = reader.u8()?;
    let minor = reader.u8()?;
    let start_crc = reader.u32()?;
    let tail = &view[12.min(view.len())..32.min(view.len())];
    let computed = crc32fast::hash(tail);
    if computed != start_crc {
        return Err(SzError::Corrupt(format!(
            "Start header CRC mismatch: expected {:#010x}, computed {:#010x}.",
            start_crc, computed
        )));
    }
    let next_header_offset = reader.u64()?;
    let next_header_size = reader.u64()?;
    let next_header_crc = reader.u32()?;
    Ok(SignatureHeader {
        major_version: major,
        minor_version: minor,
        start_header_crc: start_crc,
        next_header_offset,
        next_header_size,
        next_header_crc,
    })
}

fn parse_pack_info(reader: &mut Reader) -> SzResult<PackInfo> {
    let pack_pos = read_7z_uint64(reader)?;
    let num_pack_streams = read_7z_count(reader)?;
    let mut sizes = Vec::new();
    let mut crcs = Vec::new();
    loop {
        let prop_id = reader.u8()?;
        match prop_id {
            prop::END => break,
            prop::SIZE => {
                for _ in 0..num_pack_streams {
                    sizes.push(read_7z_uint64(reader)?);
                }
            }
            prop::CRC => crcs = read_crcs(reader, num_pack_streams)?,
            _ => {
                let skip = read_7z_uint64(reader)?;
                reader.seekrel(skip);
            }
        }
    }
    Ok(PackInfo { pack_pos, num_pack_streams, sizes, crcs })
}

fn parse_folder(reader: &mut Reader) -> SzResult<Folder> {
    let num_coders = read_7z_count(reader)?;
    let mut coders = Vec::new();
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    for _ in 0..num_coders {
        let flags = reader.u8()?;
        let codec_size = (flags & 0x0F) as u128;
        let is_complex = flags & 0x10 != 0;
        let has_attrs = flags & 0x20 != 0;
        let codec_id = reader.read_exactly(codec_size)?.to_vec();
        let (num_in, num_out) = if is_complex {
            let i = read_7z_count(reader)?;
            let o = read_7z_count(reader)?;
            (i, o)
        } else {
            (1, 1)
        };
        let mut properties = Vec::new();
        if has_attrs {
            let size = read_7z_count(reader)?;
            properties = reader.read_exactly(size as u128)?.to_vec();
        }
        coders.push(Coder { codec_id, num_in_streams: num_in, num_out_streams: num_out, properties });
        total_in += num_in;
        total_out += num_out;
    }
    if total_out == 0 {
        return Err(SzError::Corrupt("A folder has no output stream.".into()));
    }
    let mut bind_pairs = Vec::new();
    for _ in 0..total_out - 1 {
        let in_index = read_7z_count(reader)?;
        let out_index = read_7z_count(reader)?;
        bind_pairs.push(BindPair { in_index, out_index });
    }
    let num_packed = total_in as i128 - (total_out as i128 - 1);
    let mut packed_indices = Vec::new();
    if num_packed == 1 {
        let bound: std::collections::HashSet<u64> = bind_pairs.iter().map(|bp| bp.in_index).collect();
        for i in 0..total_in {
            if !bound.contains(&i) {
                packed_indices.push(i);
                break;
            }
        }
    } else {
        let mut k = 0i128;
        while k < num_packed {
            packed_indices.push(read_7z_count(reader)?);
            k += 1;
        }
    }
    Ok(Folder { coders, bind_pairs, packed_indices, unpack_sizes: Vec::new(), crc: None })
}

fn parse_unpack_info(reader: &mut Reader) -> SzResult<Vec<Folder>> {
    let prop_id = reader.u8()?;
    if prop_id != prop::FOLDER {
        return Err(SzError::Corrupt(format!("Expected FOLDER property, got {:#x}.", prop_id)));
    }
    let num_folders = read_7z_count(reader)?;
    if reader.u8()? != 0 {
        return Err(SzError::Unsupported("External folder references are not supported.".into()));
    }
    let mut folders = Vec::new();
    for _ in 0..num_folders {
        folders.push(parse_folder(reader)?);
    }
    let prop_id = reader.u8()?;
    if prop_id != prop::CODER_UNPACK_SIZE {
        return Err(SzError::Corrupt(format!("Expected CODER_UNPACK_SIZE, got {:#x}.", prop_id)));
    }
    for folder in folders.iter_mut() {
        let mut sizes = Vec::new();
        for _ in 0..folder.total_out_streams() {
            sizes.push(read_7z_uint64(reader)?);
        }
        folder.unpack_sizes = sizes;
    }
    loop {
        let prop_id = reader.u8()?;
        match prop_id {
            prop::END => break,
            prop::CRC => {
                let crcs = read_crcs(reader, num_folders)?;
                for (i, folder) in folders.iter_mut().enumerate() {
                    folder.crc = crcs[i];
                }
            }
            _ => {
                let skip = read_7z_uint64(reader)?;
                reader.seekrel(skip);
            }
        }
    }
    Ok(folders)
}

fn parse_substreams_info(reader: &mut Reader, folders: &[Folder]) -> SzResult<SubstreamsInfo> {
    let mut num_unpack_streams = vec![1u64; folders.len()];
    let mut sizes: Option<Vec<Vec<u64>>> = None;
    let mut digests = Vec::new();
    loop {
        let prop_id = reader.u8()?;
        match prop_id {
            prop::END => break,
            prop::NUM_UNPACK_STREAM => {
                let mut counts = Vec::with_capacity(folders.len());
                for _ in folders {
                    counts.push(read_7z_count(reader)?);
                }
                num_unpack_streams = counts;
            }
            prop::SIZE => {
                let mut all = Vec::with_capacity(num_unpack_streams.len());
                for count in &num_unpack_streams {
                    let mut stored = Vec::new();
                    for _ in 1..(*count).max(1) {
                        stored.push(read_7z_uint64(reader)?);
                    }
                    all.push(stored);
                }
                sizes = Some(all);
            }
            prop::CRC => {
                let num_digests: u64 = num_unpack_streams
                    .iter()
                    .zip(folders)
                    .filter(|(ns, folder)| **ns != 1 || folder.crc.is_none())
                    .map(|(ns, _)| *ns)
                    .sum();
                digests = read_crcs(reader, num_digests)?;
            }
            _ => {
                let skip = read_7z_uint64(reader)?;
                reader.seekrel(skip);
            }
        }
    }
    if let Some(sizes) = &sizes {
        for (stored, count) in sizes.iter().zip(&num_unpack_streams) {
            if stored.len() as u64 != count.saturating_sub(1) {
                return Err(SzError::Corrupt(format!(
                    "The header holds {} sizes for a folder of {} substreams.",
                    stored.len(),
                    count
                )));
            }
        }
    }
    Ok(SubstreamsInfo { num_unpack_streams, sizes, digests })
}

fn wrap_eof<T>(result: SzResult<T>) -> SzResult<T> {
    match result {
        Err(SzError::Eof(message)) => Err(SzError::Corrupt(format!("The header ends inside a record: {}", message))),
        other => other,
    }
}

pub fn parse_header(reader: &mut Reader) -> SzResult<ArchiveHeader> {
    wrap_eof(parse_header_inner(reader))
}

pub fn parse_encoded_header(reader: &mut Reader) -> SzResult<ArchiveHeader> {
    wrap_eof(parse_main_streams_info(reader))
}

fn parse_header_inner(reader: &mut Reader) -> SzResult<ArchiveHeader> {
    let mut header = ArchiveHeader::default();
    loop {
        let Ok(prop_id) = reader.u8() else { break };
        match prop_id {
            prop::END => break,
            prop::ARCHIVE_PROPS => loop {
                let p = reader.u8()?;
                if p == prop::END {
                    break;
                }
                let skip = read_7z_uint64(reader)?;
                reader.seekrel(skip);
            },
            prop::ADDITIONAL_STREAM => {
                let skip = read_7z_uint64(reader)?;
                reader.seekrel(skip);
            }
            prop::MAIN_STREAM => {
                let inner = parse_main_streams_info(reader)?;
                header.pack_info = inner.pack_info;
                header.folders = inner.folders;
                header.substreams = inner.substreams;
            }
            prop::FILES_INFO => {
                let num_files = read_7z_count(reader)?;
                let count = header.unpack_stream_count();
                header.files = parse_files_info(reader, num_files, count);
            }
            _ => {
                let skip = read_7z_uint64(reader)?;
                reader.seekrel(skip);
            }
        }
    }
    Ok(header)
}

fn parse_main_streams_info(reader: &mut Reader) -> SzResult<ArchiveHeader> {
    let mut header = ArchiveHeader::default();
    loop {
        let prop_id = reader.u8()?;
        match prop_id {
            prop::END => break,
            prop::PACK_INFO => header.pack_info = Some(parse_pack_info(reader)?),
            prop::UNPACK_INFO => header.folders = parse_unpack_info(reader)?,
            prop::SUBSTREAMS_INFO => header.substreams = Some(parse_substreams_info(reader, &header.folders)?),
            _ => {
                let skip = read_7z_uint64(reader)?;
                reader.seekrel(skip);
            }
        }
    }
    Ok(header)
}
