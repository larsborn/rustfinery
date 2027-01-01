//! Minidump parsing for `xtdmp`: the part of the package `minidump` (version 0.0.24) that the
//! reference relies on, and a minimal PE reader and writer in [`pe`] that reproduces what the
//! reference does with `pefile` to unmap a module.
//!
//! The package reads the file through a stream whose position is clamped to its end: a read
//! past the end returns fewer bytes, and `int.from_bytes` turns them into a smaller number. The
//! functions of [`Stream`] reproduce that.

pub mod pe;

use crate::error::{Error, Result};

/// A stream over bytes with the semantics of `refinery.lib.structures.MemoryFile` and
/// `io.BytesIO` for the operations that the package uses.
pub struct Stream<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Stream<'a> {
    pub fn new(data: &'a [u8]) -> Stream<'a> {
        Stream { data, pos: 0 }
    }

    pub fn seek(&mut self, offset: u64) {
        self.pos = usize::try_from(offset).unwrap_or(usize::MAX).min(self.data.len());
    }

    pub fn tell(&self) -> usize {
        self.pos
    }

    pub fn read(&mut self, size: u64) -> &'a [u8] {
        let end = usize::try_from(size).ok().and_then(|s| self.pos.checked_add(s)).unwrap_or(usize::MAX);
        let end = end.min(self.data.len());
        let chunk = &self.data[self.pos..end];
        self.pos = end;
        chunk
    }

    /// `int.from_bytes(buff.read(n), 'little')`.
    pub fn uint(&mut self, size: u64) -> u64 {
        self.read(size).iter().rev().fold(0u64, |acc, b| (acc << 8) | *b as u64)
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

/// `PROCESSOR_ARCHITECTURE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Architecture {
    Amd64,
    Arm,
    Ia64,
    Intel,
    Aarch64,
    Unknown,
}

impl Architecture {
    fn parse(value: u64) -> Result<Architecture> {
        Ok(match value {
            9 => Architecture::Amd64,
            5 => Architecture::Arm,
            6 => Architecture::Ia64,
            0 => Architecture::Intel,
            0x8003 => Architecture::Aarch64,
            0xFFFF => Architecture::Unknown,
            _ => return Err(Error::Value(format!("{} is not a valid PROCESSOR_ARCHITECTURE", value))),
        })
    }
}

/// `MinidumpMemorySegment`.
#[derive(Clone, Debug)]
pub struct Segment {
    pub start: u64,
    pub size: u64,
    pub end: u128,
    pub file: u64,
}

impl Segment {
    pub fn inrange(&self, address: u128) -> bool {
        (self.start as u128) <= address && address < self.end
    }
}

/// `MinidumpModule`: the fields that the reference uses.
#[derive(Clone, Debug)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u64,
}

/// `MinidumpFile`: the parts that the reference uses.
pub struct Minidump<'a> {
    pub data: &'a [u8],
    /// The field that the package calls `Reserved`, which is the time stamp of the dump.
    pub reserved: u32,
    pub architecture: Option<Architecture>,
    pub modules: Option<Vec<Module>>,
    pub segments: Option<Vec<Segment>>,
    pub segments64: Option<Vec<Segment>>,
}

/// `MINIDUMP_STRING.get_from_rva`.
fn string_at(file: &mut Stream, rva: u64) -> String {
    let position = file.tell();
    file.seek(rva);
    let length = file.uint(4);
    let buffer = file.read(length);
    file.seek(position as u64);
    if buffer.len() % 2 != 0 {
        return "<STRING_DECODE_FAILED>".into();
    }
    let units: Vec<u16> = buffer.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16(&units).unwrap_or_else(|_| "<STRING_DECODE_FAILED>".into())
}

/// The error for a list whose count claims far more entries than its stream holds; the
/// reference reads empty entries until the count is reached, which takes forever.
fn too_many(what: &str) -> Error {
    Error::Value(format!("the minidump claims more {} than it contains", what))
}

/// The stream types that `MINIDUMP_STREAM_TYPE` knows.
fn known_stream_type(value: u64) -> bool {
    value <= 22 || (24..=37).contains(&value) || value == 0xFFFF
}

impl<'a> Minidump<'a> {
    /// `MinidumpFile.parse_buff`.
    pub fn parse(data: &'a [u8]) -> Result<Minidump<'a>> {
        let mut file = Stream::new(data);
        // `buff.read(4).decode()[::-1]` must give `PMDM`.
        let signature = file.read(4);
        if signature != b"MDMP" {
            return Err(Error::Value(format!(
                "minidump header signature mismatch: {}",
                String::from_utf8_lossy(signature)
            )));
        }
        let _version = file.uint(2);
        let _implementation = file.uint(2);
        let streams = file.uint(4);
        let directory = file.uint(4);
        let _checksum = file.uint(4);
        let reserved = file.uint(4) as u32;
        let _timestamp = file.uint(4);
        let _flags = file.uint(4);

        let mut directories: Vec<(u64, u64, u64)> = Vec::new();
        for index in 0..streams {
            let offset = directory + index * 12;
            // An entry that lies behind the end of the file reads as an unused stream, which
            // is ignored; the reference spends one step on each of them.
            if offset >= data.len() as u64 {
                break;
            }
            file.seek(offset);
            let kind = file.uint(4);
            if kind > 0xFFFF && !known_stream_type(kind) {
                continue;
            }
            if !known_stream_type(kind) {
                return Err(Error::Value(format!("{} is not a valid MINIDUMP_STREAM_TYPE", kind)));
            }
            let size = file.uint(4);
            let rva = file.uint(4);
            directories.push((kind, size, rva));
        }

        let mut dump = Minidump {
            data,
            reserved,
            architecture: None,
            modules: None,
            segments: None,
            segments64: None,
        };
        for (kind, size, rva) in directories {
            file.seek(rva);
            let chunk = file.read(size);
            match kind {
                4 => {
                    let mut list = Stream::new(chunk);
                    let count = list.uint(4);
                    let mut modules = Vec::new();
                    for _ in 0..count {
                        // Behind the end of the stream, a module reads as zeros; the reference
                        // spends one step on each of the modules that the count claims, which
                        // does not end for large counts. See bugs/archives2.md.
                        if list.remaining() == 0 && modules.len() > 1 << 16 {
                            return Err(too_many("modules"));
                        }
                        let base = list.uint(8);
                        let size = list.uint(4);
                        let _checksum = list.uint(4);
                        let _timestamp = list.uint(4);
                        let name = list.uint(4);
                        list.read(13 * 4 + 8 + 8 + 8 + 8);
                        modules.push(Module { name: string_at(&mut file, name), base, size });
                    }
                    dump.modules = Some(modules);
                }
                5 => {
                    let mut list = Stream::new(chunk);
                    let count = list.uint(4);
                    let mut segments = Vec::new();
                    for _ in 0..count {
                        if list.remaining() == 0 && segments.len() > 1 << 16 {
                            return Err(too_many("memory ranges"));
                        }
                        let start = list.uint(8);
                        let size = list.uint(4);
                        let file = list.uint(4);
                        segments.push(Segment { start, size, end: start as u128 + size as u128, file });
                    }
                    dump.segments = Some(segments);
                }
                7 => {
                    let mut info = Stream::new(chunk);
                    let architecture = Architecture::parse(info.uint(2))?;
                    let _level = info.uint(2);
                    let _revision = info.uint(2);
                    let _processors = info.uint(1);
                    let product = info.uint(1);
                    if product > 3 {
                        return Err(Error::Value(format!("{} is not a valid PRODUCT_TYPE", product)));
                    }
                    let _major = info.uint(4);
                    let _minor = info.uint(4);
                    let _build = info.uint(4);
                    let platform = info.uint(4);
                    if !matches!(platform, 0 | 1 | 2 | 0x8101 | 0x8102 | 0x8201..=0x8206 | 0xFFFFFFFF) {
                        return Err(Error::Value(format!("{} is not a valid PLATFORM_ID", platform)));
                    }
                    dump.architecture = Some(architecture);
                }
                9 => {
                    let mut list = Stream::new(chunk);
                    let total = chunk.len();
                    let count = list.uint(8);
                    let mut rva = list.uint(8) as u128;
                    let mut segments = Vec::new();
                    let mut index = 0u64;
                    while index < count {
                        let start = list.uint(8);
                        let size = list.uint(8);
                        let file = u64::try_from(rva).unwrap_or(u64::MAX);
                        segments.push(Segment { start, size, end: start as u128 + size as u128, file });
                        rva += size as u128;
                        index += 1;
                        if list.tell() == total {
                            break;
                        }
                    }
                    dump.segments64 = Some(segments);
                }
                10 => {
                    if std::str::from_utf8(chunk).is_err() {
                        return Err(Error::Value("'utf-8' codec can't decode the comment stream".into()));
                    }
                }
                11 => {
                    let units: Vec<u16> = chunk.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    if chunk.len() % 2 != 0 || String::from_utf16(&units).is_err() {
                        return Err(Error::Value("'utf-16-le' codec can't decode the comment stream".into()));
                    }
                }
                _ => {}
            }
        }
        Ok(dump)
    }

    /// The memory segments in the order in which the reference searches them: those of the
    /// 64-bit list first.
    pub fn all_segments(&self) -> Vec<&Segment> {
        let mut all = Vec::new();
        for list in [&self.segments64, &self.segments].into_iter().flatten() {
            all.extend(list.iter());
        }
        all
    }

    /// The function `read` of `xtdmp.unpack`.
    pub fn read(&self, address: u64, size: u64) -> Result<Vec<u8>> {
        let segments = self.all_segments();
        let mut result = Vec::new();
        let mut address = address as u128;
        let mut size = size as u128;
        while size > 0 {
            let mut ok = false;
            for segment in &segments {
                if segment.inrange(address) {
                    let n = (segment.end - address).min(size);
                    // `MinidumpMemorySegment.read` seeks in the file, which clamps.
                    let offset = segment.file as u128 + (address - segment.start as u128);
                    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(self.data.len());
                    let end = usize::try_from(offset + n).unwrap_or(usize::MAX).min(self.data.len()).max(start);
                    let length = end - start;
                    result.try_reserve(length).map_err(|_| Error::Value("MemoryError".into()))?;
                    result.extend_from_slice(&self.data[start..end]);
                    address += n;
                    size -= n;
                    ok = true;
                }
            }
            if !ok {
                return Err(Error::Value(format!("Failed to read {:#x} bytes from {:#x}.", size, address)));
            }
        }
        Ok(result)
    }
}
