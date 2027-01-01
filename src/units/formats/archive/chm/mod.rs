//! Parsing of CHM (compiled HTML help) files: a port of `refinery.lib.chm`.
//!
//! A CHM file has a directory of named entries, each of which lies in a content section. The
//! first section is stored; the others are LZX streams that are stored as entries of the first
//! one, together with their control data and a reset table that lists where the compressed
//! blocks begin. The LZX stream starts over every few blocks (the reset interval), so an entry
//! is read by decoding only the intervals that it touches.
//!
//! The reference reads an entry through `refinery.lib.solid.SolidStream`, which decodes forward
//! from the reset point before an entry and remembers a failure for the reset point before it.
//! Decoding is deterministic and every reset interval is decoded independently of the others,
//! so the same data and the same failures are obtained here by decoding whole reset intervals
//! on demand and keeping the last few of them.

pub mod lcid;
pub mod lzx;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use num_traits::ToPrimitive;

use crate::error::{Error, Result};
use crate::structures::{decode_utf16le, decode_utf8, format_uuid, StructReader};

use self::lzx::LzxDecoder;

/// `ChmHeader.Magic`.
pub const MAGIC: &[u8] = b"ITSF";

const LZX_HLP: &str = "0A9007C6-4076-11D3-8789-0000F8105754";
const LZX_CHM: &str = "7FC28940-9D31-11D0-9B27-00A0C91E9C7C";
const DIRECTORY_GUID: &str = "5d02926a-212e-11d0-9df9-00a0c922e6ec";

/// The number of decoded reset intervals that are kept for the entries that are read next.
const CACHED_INTERVALS: usize = 8;

/// The exceptions `NotImplementedError` and `LookupError` of the reference have no variant of
/// their own in `crate::error::Error`: `Error::NotImplemented` means that this implementation
/// lacks something, which is not the case here.
fn not_implemented(message: impl Into<String>) -> Error {
    Error::Value(message.into())
}

fn lookup_error(message: impl Into<String>) -> Error {
    Error::Value(message.into())
}

fn hex(data: &[u8], upper: bool) -> String {
    let parts: Vec<String> =
        data.iter().map(|b| if upper { format!("{:02X}", b) } else { format!("{:02x}", b) }).collect();
    parts.join(":")
}

/// `ChmStruct._check_magic`.
fn check_magic(reader: &StructReader, who: &str, magic: &[u8]) -> Result<()> {
    let found = reader.peek(Some(magic.len()));
    if found != magic {
        return Err(Error::Value(format!(
            "Invalid {} signature {}, should be {}.",
            who,
            hex(found, true),
            hex(magic, true)
        )));
    }
    Ok(())
}

/// `reader.seek(offset)` for an offset of any size: the cursor stays within the data.
fn seek(reader: &mut StructReader, offset: u128) {
    let offset = offset.min(reader.len() as u128) as i64;
    reader.seekset(offset);
}

/// `reader.read_7bit_encoded_int(64, bigendian=True)`: up to ten groups of seven bits.
fn encint(reader: &mut StructReader) -> Result<u128> {
    let value = reader.read_7bit_encoded_bigint(64, Some(true))?;
    Ok(value.to_u128().unwrap_or(u128::MAX))
}

/// `reader.read_bytes(size)` for a size of any magnitude.
fn read_bytes<'a>(reader: &mut StructReader<'a>, size: u128) -> Result<&'a [u8]> {
    Ok(reader.read_bytes(usize::try_from(size).unwrap_or(usize::MAX))?)
}

/// `_caseless`: names are compared as UTF-8 with ASCII letters in lower case.
fn caseless(name: &str) -> Vec<u8> {
    name.as_bytes().to_ascii_lowercase()
}

/// `SectionHeader`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SectionHeader {
    pub offset: u64,
    pub length: u64,
}

impl SectionHeader {
    fn parse(reader: &mut StructReader) -> Result<SectionHeader> {
        Ok(SectionHeader { offset: reader.u64()?, length: reader.u64()? })
    }
}

/// `ChmHeader`.
#[derive(Clone, Debug)]
pub struct ChmHeader {
    pub version: u32,
    pub header_size: u32,
    pub unknown: u32,
    pub timestamp: u32,
    pub language: u32,
    pub guid1: String,
    pub guid2: String,
    pub section_file_size: SectionHeader,
    pub section_directory: SectionHeader,
    pub content_offset: u64,
}

impl ChmHeader {
    fn parse(reader: &mut StructReader) -> Result<ChmHeader> {
        check_magic(reader, "ChmHeader", MAGIC)?;
        reader.read_bytes(4)?;
        let version = reader.u32()?;
        if version < 3 {
            return Err(not_implemented(format!("Parsing of HelpV{} not yet implemented.", version)));
        }
        Ok(ChmHeader {
            version,
            header_size: reader.u32()?,
            unknown: reader.u32()?,
            timestamp: reader.u32()?,
            language: reader.u32()?,
            guid1: reader.read_guid()?,
            guid2: reader.read_guid()?,
            section_file_size: SectionHeader::parse(reader)?,
            section_directory: SectionHeader::parse(reader)?,
            content_offset: reader.u64()?,
        })
    }

    /// `LanguageMixin.codepage`.
    pub fn codepage(&self) -> Option<&'static str> {
        lcid::default_codepage(self.language)
    }

    /// `LanguageMixin.language_name`.
    pub fn language_name(&self) -> &'static str {
        lcid::language_name(self.language).unwrap_or("Unknown")
    }
}

/// `FileSizeHeader`.
#[derive(Clone, Copy, Debug)]
pub struct FileSizeHeader {
    pub signature: u32,
    pub file_size: u64,
}

impl FileSizeHeader {
    fn parse(reader: &mut StructReader) -> Result<FileSizeHeader> {
        check_magic(reader, "FileSizeHeader", b"\xFE\x01\0\0")?;
        let signature = reader.u32()?;
        reader.skip(4);
        let file_size = reader.u64()?;
        reader.skip(8);
        Ok(FileSizeHeader { signature, file_size })
    }
}

/// `DirectoryHeader`.
#[derive(Clone, Debug)]
pub struct DirectoryHeader {
    pub version: u32,
    pub header_length_1: u32,
    pub chunk_size: u32,
    pub density: u32,
    pub tree_depth: u32,
    pub root_chunk: u32,
    pub listing_first: u32,
    pub listing_last: u32,
    pub total_chunks: u32,
    pub language: u32,
    pub header_length_2: u32,
}

impl DirectoryHeader {
    fn parse(reader: &mut StructReader) -> Result<DirectoryHeader> {
        check_magic(reader, "DirectoryHeader", b"ITSP\x01\0\0\0")?;
        reader.read_bytes(4)?;
        let version = reader.u32()?;
        if version != 1 {
            return Err(not_implemented(""));
        }
        let header_length_1 = reader.u32()?;
        reader.skip(4);
        let chunk_size = reader.u32()?;
        let density = reader.u32()?;
        let tree_depth = reader.u32()?;
        let root_chunk = reader.u32()?;
        let listing_first = reader.u32()?;
        let listing_last = reader.u32()?;
        reader.skip(4);
        let total_chunks = reader.u32()?;
        let language = reader.u32()?;
        if !reader.read_guid()?.eq_ignore_ascii_case(DIRECTORY_GUID) {
            return Err(not_implemented(""));
        }
        let header_length_2 = reader.u32()?;
        reader.skip(12);
        Ok(DirectoryHeader {
            version,
            header_length_1,
            chunk_size,
            density,
            tree_depth,
            root_chunk,
            listing_first,
            listing_last,
            total_chunks,
            language,
            header_length_2,
        })
    }
}

/// `DirectoryListingEntry`: a named range of a content section.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub section_index: u128,
    pub offset: u128,
    pub length: u128,
}

impl Entry {
    fn parse(reader: &mut StructReader) -> Result<Entry> {
        let size = encint(reader)?;
        let name = decode_utf8(read_bytes(reader, size)?)?;
        Ok(Entry { name, section_index: encint(reader)?, offset: encint(reader)?, length: encint(reader)? })
    }
}

/// `IndexChunk` and `ListingChunk`.
#[derive(Clone, Debug)]
pub enum DirectoryChunk {
    /// The lowest name of every chunk below this one, with the number of that chunk.
    Index(Vec<(String, u128)>),
    Listing(Vec<Entry>),
}

/// `Chunk.__init__`: returns the number of entries, which is stored at the end of the chunk.
fn chunk_header(reader: &mut StructReader) -> Result<(u16, u32)> {
    let cursor = reader.tell();
    reader.seekend(-2);
    let num_entries = reader.u16();
    reader.seekset(cursor as i64);
    let num_entries = num_entries?;
    reader.read_bytes(4)?;
    let extra_size = reader.u32()?;
    Ok((num_entries, extra_size))
}

/// `Chunk._quick_refs`: reads the table at the end of a chunk. Its content is not used; what
/// matters is that a chunk without room for it is an error.
fn quick_refs(reader: &mut StructReader, density: u32, num_entries: u16) -> Result<()> {
    // n = 1 + (1 << density)
    let mut count: i64 = if density >= 17 { 0 } else { num_entries as i64 / (1 + (1i64 << density)) };
    let mut skips = reader.remaining_bytes() as i64 - 2 * (count + 1);
    while skips < 0 {
        count -= 1;
        skips += 2;
    }
    reader.skip(skips as usize);
    for _ in 0..count.max(0) {
        reader.u16()?;
    }
    if reader.u16()? != num_entries {
        return Err(Error::Value(String::new()));
    }
    Ok(())
}

fn index_chunk(body: &[u8], density: u32) -> Result<DirectoryChunk> {
    let mut reader = StructReader::new(body);
    let end = body.len() as i64;
    let (num_entries, extra_size) = chunk_header(&mut reader)?;
    let end = end - extra_size as i64;
    let mut entries = Vec::new();
    while (reader.tell() as i64) < end {
        let size = encint(&mut reader)?;
        let name = decode_utf8(read_bytes(&mut reader, size)?)?;
        entries.push((name, encint(&mut reader)?));
    }
    quick_refs(&mut reader, density, num_entries)?;
    Ok(DirectoryChunk::Index(entries))
}

fn listing_chunk(body: &[u8], density: u32) -> Result<DirectoryChunk> {
    let mut reader = StructReader::new(body);
    let (num_entries, _) = chunk_header(&mut reader)?;
    reader.skip(4);
    let _nr_prev = reader.u32()?;
    let _nr_next = reader.u32()?;
    let mut entries = Vec::with_capacity(num_entries as usize);
    for _ in 0..num_entries {
        entries.push(Entry::parse(&mut reader)?);
    }
    quick_refs(&mut reader, density, num_entries)?;
    Ok(DirectoryChunk::Listing(entries))
}

/// `ContentSectionsName`: the name of a content section and the paths that belong to it.
#[derive(Clone, Debug)]
pub struct SectionName {
    pub name: String,
}

impl SectionName {
    fn parse(reader: &mut StructReader) -> Result<SectionName> {
        let name = decode_utf16le(reader.read_length_prefixed(16, 2)?)?;
        let terminator = reader.u16()?;
        if terminator != 0 {
            return Err(Error::Value(format!(
                "Expected a zero WORD after content section name, got 0x{:X}.",
                terminator
            )));
        }
        Ok(SectionName { name })
    }

    pub fn path(&self) -> String {
        format!("::DataSpace/Storage/{}/", self.name)
    }

    pub fn path_content(&self) -> String {
        format!("{}Content", self.path())
    }

    pub fn path_ctrl_data(&self) -> String {
        format!("{}ControlData", self.path())
    }

    pub fn path_span_info(&self) -> String {
        format!("{}SpanInfo", self.path())
    }

    pub fn path_reset_table(&self, guid: &str) -> String {
        format!("{}Transform/{{{}}}/InstanceData/ResetTable", self.path(), guid)
    }
}

/// `ContentSection`: where a section lies and how it is decoded.
#[derive(Clone, Debug, Default)]
pub struct ContentSection {
    pub offset: u128,
    pub length: u128,
    /// The section that contains the data of this one; `None` for a section of the file itself.
    pub base_section: Option<usize>,
    pub uncompressed: Option<u64>,
    /// The size of the LZX window in bits; zero for a section that is not compressed.
    pub window_size: i64,
    pub reset_interval: u32,
    pub block_size: u64,
    pub block_offsets: Vec<u64>,
}

/// The decoded blocks of one reset interval, and why the block after them could not be decoded.
struct Interval {
    blocks: Vec<Vec<u8>>,
    failure: Option<Error>,
}

/// `CHM`: a parsed help file.
pub struct Chm<'a> {
    data: &'a [u8],
    pub header: ChmHeader,
    pub file_size: FileSizeHeader,
    pub directory: DirectoryHeader,
    pub chunks: Vec<DirectoryChunk>,
    pub section_names: Vec<SectionName>,
    pub sections: Vec<ContentSection>,
    intervals: RefCell<HashMap<(usize, u128), Rc<Interval>>>,
}

impl<'a> Chm<'a> {
    /// `CHM.Parse`.
    pub fn parse(data: &'a [u8]) -> Result<Chm<'a>> {
        let mut reader = StructReader::new(data);
        let header = ChmHeader::parse(&mut reader)?;

        let resume = reader.tell();
        seek(&mut reader, header.section_file_size.offset as u128);
        let file_size = FileSizeHeader::parse(&mut reader)?;

        seek(&mut reader, header.section_directory.offset as u128);
        let directory = DirectoryHeader::parse(&mut reader)?;
        let mut chunks = Vec::new();
        for k in 0..directory.total_chunks {
            let body = reader.read_exactly(directory.chunk_size as usize)?;
            let magic = &body[..body.len().min(4)];
            if magic == b"PMGI" {
                chunks.push(index_chunk(body, directory.density)?);
            } else if magic == b"PMGL" {
                if !(directory.listing_first <= k && k <= directory.listing_last) {
                    return Err(Error::Value(format!("Chunk {} has magic PMGL but is out of listing range.", k)));
                }
                chunks.push(listing_chunk(body, directory.density)?);
            } else {
                return Err(Error::Value(format!("Unknown chunk magic: {}", hex(magic, false))));
            }
        }
        reader.seekset(resume as i64);

        let mut chm = Chm {
            data,
            header,
            file_size,
            directory,
            chunks,
            section_names: Vec::new(),
            sections: Vec::new(),
            intervals: RefCell::new(HashMap::new()),
        };

        let co = chm.header.content_offset as u128;
        seek(&mut reader, co);
        let total_size = reader.remaining_bytes() as u128;
        let Some(names) = chm.find("::DataSpace/NameList") else {
            return Err(lookup_error("could not find the list of content sections"));
        };
        seek(&mut reader, co + names.offset);
        let _file_size = reader.u16()?;
        let count = reader.u16()?;
        for _ in 0..count {
            chm.section_names.push(SectionName::parse(&mut reader)?);
        }

        for section in chm.section_names.clone() {
            if section.name.to_lowercase() == "uncompressed" {
                chm.sections.push(ContentSection { offset: co, length: total_size, ..Default::default() });
                continue;
            }
            let Some(content) = chm.find(&section.path_content()) else {
                return Err(lookup_error(format!("could not find content file for section {}", section.name)));
            };
            let mut cs = ContentSection { offset: content.offset, length: content.length, ..Default::default() };
            let base = chm.section(content.section_index)?;
            let base_offset = base.offset;
            cs.base_section = Some(content.section_index as usize);
            seek(&mut reader, base_offset + cs.offset);

            if chm.seekto(&mut reader, &section.path_ctrl_data())? {
                // ContentSectionsControlData
                let field_count = reader.u32()?;
                check_magic(&reader, "ContentSectionsControlData", b"LZXC")?;
                reader.read_bytes(4)?;
                let _version = reader.u32()?;
                let reset_interval = reader.u32()?;
                let window_size = reader.u32()?;
                let _cache_size = reader.u32()?;
                for _ in 5..field_count {
                    reader.u32()?;
                }
                cs.reset_interval = reset_interval;
                if window_size == 0 {
                    return Err(Error::Value("math domain error".into()));
                }
                cs.window_size = 15 + window_size.ilog2() as i64;
            }

            if chm.seekto(&mut reader, &section.path_span_info())? {
                cs.uncompressed = Some(reader.u64()?);
            }

            let mut found = false;
            for guid in [LZX_CHM, LZX_HLP] {
                if chm.seekto(&mut reader, &section.path_reset_table(guid))? {
                    found = true;
                    break;
                }
            }
            if found {
                // ContentSectionsResetTable
                let start = reader.tell() as u64;
                let version = reader.u32()?;
                if version != 2 && version != 3 {
                    return Err(not_implemented(""));
                }
                let n = reader.u32()?;
                if reader.u32()? != 8 {
                    return Err(not_implemented(""));
                }
                let header_size = reader.u32()?;
                let _size_uncompressed = reader.u64()?;
                let _size_compressed = reader.u64()?;
                cs.block_size = reader.u64()?;
                if reader.tell() as u64 != header_size as u64 + start {
                    return Err(not_implemented(""));
                }
                let mut entries = Vec::new();
                for _ in 0..n {
                    entries.push(reader.u64()?);
                }
                cs.block_offsets = entries;
            }

            if cs.base_section != Some(0) {
                return Err(Error::Value(format!("Invalid base section {}", content.section_index)));
            }
            chm.sections.push(cs);
        }
        Ok(chm)
    }

    /// `self.sections[index]`.
    fn section(&self, index: u128) -> Result<&ContentSection> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.sections.get(index))
            .ok_or_else(|| Error::Index("list index out of range".into()))
    }

    /// `CHM.seekto`: moves the reader to the entry with the given name if there is one.
    fn seekto(&self, reader: &mut StructReader, path: &str) -> Result<bool> {
        match self.find(path) {
            Some(content) => {
                let offset = self.section(content.section_index)?.offset + content.offset;
                seek(reader, offset);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// `CHM.entries`: every entry of the directory in the order of the file.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.chunks
            .iter()
            .filter_map(|chunk| match chunk {
                DirectoryChunk::Listing(entries) => Some(entries.iter()),
                DirectoryChunk::Index(_) => None,
            })
            .flatten()
    }

    /// `CHM.find`: looks the name up through the directory index, ignoring the case of ASCII
    /// letters. Without an index, only the first listing chunk is searched.
    pub fn find(&self, name: &str) -> Option<&Entry> {
        let key = caseless(name);
        let count = self.chunks.len() as i128;
        let mut number = self.directory.root_chunk as i128;
        if number >= count {
            number = self.directory.listing_first as i128;
        }
        let mut visited = vec![false; self.chunks.len()];
        while 0 <= number && number < count && !visited[number as usize] {
            visited[number as usize] = true;
            match &self.chunks[number as usize] {
                DirectoryChunk::Listing(entries) => {
                    return entries.iter().find(|entry| caseless(&entry.name) == key);
                }
                DirectoryChunk::Index(entries) => {
                    number = -1;
                    for (lower_bound, target) in entries {
                        if caseless(lower_bound) > key {
                            break;
                        }
                        number = i128::try_from(*target).unwrap_or(i128::MAX);
                    }
                }
            }
        }
        None
    }

    /// `CHM._stored`: the data of a section as it is stored.
    fn stored(&self, index: usize) -> &'a [u8] {
        let cs = &self.sections[index];
        let base = match cs.base_section {
            None => self.data,
            Some(base) => self.stored(base),
        };
        let start = cs.offset.min(base.len() as u128) as usize;
        let end = (start as u128 + cs.length).min(base.len() as u128) as usize;
        &base[start..end]
    }

    /// `CHM._decode` for the blocks of one reset interval.
    fn decode(&self, index: usize, interval: u128) -> Interval {
        let cs = &self.sections[index];
        let mut blocks = Vec::new();
        let mut decode = || -> Result<()> {
            let data = self.stored(index);
            let mut lzx = LzxDecoder::new(false);
            lzx.set_params_and_alloc(cs.window_size)?;
            let offsets = &cs.block_offsets;
            let interval_size = cs.reset_interval as u128;
            let first = interval * interval_size;
            for nr in first..(first + interval_size).min(offsets.len() as u128) {
                let nr = nr as usize;
                lzx.keep_history = nr as u128 % interval_size != 0;
                let clamp = |offset: u64| offset.min(data.len() as u64) as usize;
                let start = clamp(offsets[nr]);
                let end = offsets.get(nr + 1).map_or(data.len(), |offset| clamp(*offset));
                let block = if start < end { &data[start..end] } else { &data[..0] };
                // The size is a C integer in the compiled decoder.
                let Ok(size) = i32::try_from(cs.block_size) else {
                    return Err(Error::Overflow("Python int too large to convert to C int".into()));
                };
                blocks.push(lzx.decompress(block, size)?);
            }
            Ok(())
        };
        let failure = decode().err();
        Interval { blocks, failure }
    }

    fn interval(&self, index: usize, interval: u128) -> Rc<Interval> {
        if let Some(decoded) = self.intervals.borrow().get(&(index, interval)) {
            return decoded.clone();
        }
        let decoded = Rc::new(self.decode(index, interval));
        let mut cache = self.intervals.borrow_mut();
        if cache.len() >= CACHED_INTERVALS {
            cache.clear();
        }
        cache.insert((index, interval), decoded.clone());
        decoded
    }

    /// `CHM.read`: the data of the given entry. A compressed section is decoded as far as
    /// necessary. Data that the section does not contain is missing from the result.
    pub fn read(&self, entry: &Entry) -> Result<Vec<u8>> {
        let Some(index) = usize::try_from(entry.section_index).ok().filter(|index| *index < self.sections.len())
        else {
            return Err(Error::Index(format!("The archive has no section {}.", entry.section_index)));
        };
        let cs = &self.sections[index];
        if cs.window_size == 0 || cs.block_offsets.is_empty() {
            let data = self.stored(index);
            let start = entry.offset.min(data.len() as u128) as usize;
            let end = (start as u128 + entry.length).min(data.len() as u128) as usize;
            return Ok(data[start..end].to_vec());
        }
        let mut out = Vec::new();
        if entry.length == 0 {
            return Ok(out);
        }
        // CHM._restart
        if cs.block_size == 0 {
            return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
        }
        if cs.reset_interval == 0 {
            return Err(Error::ZeroDivision("integer modulo by zero".into()));
        }
        let block_size = cs.block_size as u128;
        let interval_size = cs.reset_interval as u128;
        let mut next = entry.offset;
        let end = entry.offset.saturating_add(entry.length);
        while next < end {
            let block = next / block_size;
            if block >= cs.block_offsets.len() as u128 {
                // SolidStreamTruncated: the entry is returned as far as the section goes.
                break;
            }
            let decoded = self.interval(index, block / interval_size);
            let Some(data) = decoded.blocks.get((block % interval_size) as usize) else {
                return Err(match &decoded.failure {
                    Some(error) => error.clone(),
                    None => Error::Value(format!("The decoded stream has no data at offset {:#x}.", next)),
                });
            };
            let position = block * block_size;
            let start = (next - position) as usize;
            let stop = (end - position).min(data.len() as u128) as usize;
            if stop <= start {
                break;
            }
            out.extend_from_slice(&data[start..stop]);
            next += (stop - start) as u128;
        }
        Ok(out)
    }
}

/// The paths of the reset table of a section for both known LZX transforms.
pub fn format_guid(bytes: &[u8]) -> String {
    format_uuid(bytes)
}
