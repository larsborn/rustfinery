//! Parsers for the Microsoft Virtual Hard Disk container formats: a port of `refinery.lib.vhd`.
//!
//! - [`VirtualDisk`]: the legacy VHD format (fixed, dynamic, differencing) and VHDX.
//! - [`disk`]: MBR and GPT partition tables.
//! - [`fat`]: FAT12, FAT16 and FAT32.
//! - [`ntfs`]: NTFS.
//!
//! The reference works on Python buffers and unbounded integers, and what it does with a
//! damaged image is defined by what slices, indices and `int.from_bytes` do there: a slice
//! that leaves the buffer is shorter, an index that leaves it is an error. The helpers in this
//! module ([`slice`], [`index`], [`le`]) have these semantics, and offsets are `i128`, which
//! is wide enough for every value that the formats can store.

pub mod crc;
pub mod disk;
pub mod fat;
pub mod ntfs;

use crate::error::Error;

const SECTOR: i128 = 512;

const VHD_COOKIE: &[u8] = b"conectix";
const VHD_DYNAMIC_COOKIE: &[u8] = b"cxsparse";
const VHDX_SIGNATURE: &[u8] = b"vhdxfile";

const VHD_TYPE_FIXED: u32 = 2;
const VHD_TYPE_DYNAMIC: u32 = 3;
const VHD_TYPE_DIFFERENCING: u32 = 4;

const VHD_UNUSED_BLOCK: u32 = 0xFFFF_FFFF;

/// The largest buffer that is allocated at once. The reference fails with a `MemoryError`
/// where the machine cannot provide the memory; this port fails above this size.
pub const MAX_ALLOCATION: i128 = 1 << 32;

/// What can go wrong while reading a disk image, by the class of the Python exception.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VhdError {
    /// `VirtualDiskError`
    Disk(String),
    /// `FatError`
    Fat(String),
    /// `NtfsError`
    Ntfs(String),
    /// `IndexError`
    Index(String),
    /// `ValueError`
    Value(String),
    /// `EOF` of a `StructReader`
    Eof(String),
    /// `MemoryError`
    Memory,
}

pub type VhdResult<T> = std::result::Result<T, VhdError>;

impl VhdError {
    /// `exception_to_string`: the description of the error for a log message.
    pub fn message(&self) -> String {
        match self {
            VhdError::Disk(m) | VhdError::Fat(m) | VhdError::Ntfs(m) => m.clone(),
            VhdError::Index(m) | VhdError::Value(m) | VhdError::Eof(m) => m.clone(),
            VhdError::Memory => "MemoryError".to_string(),
        }
    }

    /// Whether the error is one that the file system parsers raise on purpose.
    pub fn is_file_system_error(&self) -> bool {
        matches!(self, VhdError::Fat(_) | VhdError::Ntfs(_))
    }
}

impl From<VhdError> for Error {
    fn from(error: VhdError) -> Error {
        match error {
            VhdError::Index(m) => Error::Index(m),
            VhdError::Memory => Error::Value("MemoryError".into()),
            other => Error::Value(other.message()),
        }
    }
}

/// `buffer[start:stop]`
pub fn slice(buffer: &[u8], start: i128, stop: i128) -> &[u8] {
    let length = buffer.len() as i128;
    let clamp = |k: i128| -> usize {
        let k = if k < 0 { k.saturating_add(length) } else { k };
        k.clamp(0, length) as usize
    };
    let (start, stop) = (clamp(start), clamp(stop));
    if stop <= start {
        &[]
    } else {
        &buffer[start..stop]
    }
}

/// `buffer[position]`
pub fn index(buffer: &[u8], position: i128) -> VhdResult<u8> {
    let length = buffer.len() as i128;
    let k = if position < 0 { position.saturating_add(length) } else { position };
    if k < 0 || k >= length {
        return Err(VhdError::Index("index out of range".into()));
    }
    Ok(buffer[k as usize])
}

/// `int.from_bytes(data, 'little')` for at most 16 bytes.
pub fn le_bytes(data: &[u8]) -> u128 {
    let mut value = 0u128;
    for (k, byte) in data.iter().take(16).enumerate() {
        value |= (*byte as u128) << (8 * k);
    }
    value
}

/// `int.from_bytes(buffer[start:stop], 'little')` for at most 15 bytes.
pub fn le(buffer: &[u8], start: i128, stop: i128) -> i128 {
    le_bytes(slice(buffer, start, stop)) as i128
}

/// `value.bit_length() - 1`
pub fn log2(value: i128) -> i128 {
    127 - value.unsigned_abs().leading_zeros() as i128
}

/// `value << count` for a count that is not negative; the result saturates.
pub fn shl(value: i128, count: i128) -> i128 {
    if value == 0 {
        return 0;
    }
    let saturated = if value < 0 { i128::MIN } else { i128::MAX };
    if count >= 127 {
        return saturated;
    }
    let shifted = value.wrapping_shl(count as u32);
    if shifted >> count != value {
        return saturated;
    }
    shifted
}

/// `bytes(length)`
pub fn zeros(length: i128) -> VhdResult<Vec<u8>> {
    if length > MAX_ALLOCATION {
        return Err(VhdError::Memory);
    }
    Ok(vec![0u8; length.max(0) as usize])
}

/// Reads a big-endian integer like a `StructReader` that was positioned with `seekset`.
fn be(buffer: &[u8], offset: usize, size: usize) -> VhdResult<u64> {
    let offset = offset.min(buffer.len());
    let data = &buffer[offset..buffer.len().min(offset + size)];
    if data.len() < size {
        return Err(VhdError::Eof(format!(
            "Unexpectedly reached the end of the stream while trying to read {} bytes.",
            size
        )));
    }
    Ok(data.iter().fold(0u64, |value, byte| value << 8 | *byte as u64))
}

/// `_phys`: a part of the input, padded with zero bytes where the input ends.
fn phys(view: &[u8], offset: i128, length: i128) -> VhdResult<Vec<u8>> {
    if length > MAX_ALLOCATION {
        return Err(VhdError::Memory);
    }
    let mut chunk = slice(view, offset, offset.saturating_add(length)).to_vec();
    chunk.resize(length.max(0) as usize, 0);
    Ok(chunk)
}

/// A source of bytes with random access: the protocols `DiskSource` and `VolumeSource`.
pub trait Source {
    fn size(&self) -> i128;

    /// The bytes of a range; fewer where the source ends.
    fn read(&self, offset: i128, length: i128) -> VhdResult<Vec<u8>>;

    /// Calls `sink` for the parts of a range for which the container stores data, until it
    /// returns `false`.
    fn stored(&self, offset: i128, length: i128, sink: &mut dyn FnMut(i128, i128) -> bool) -> VhdResult<()>;

    /// Whether the container stores any data for a range.
    fn allocated(&self, offset: i128, length: i128) -> VhdResult<bool> {
        // In the reference, the ranges are pairs, and a pair is only false if it is empty.
        let mut any = false;
        self.stored(offset, length, &mut |_, _| {
            any = true;
            false
        })?;
        Ok(any)
    }
}

/// `VirtualDisk`: the virtual disk of a VHD or VHDX image.
pub enum VirtualDisk<'a> {
    Vhd(VhdImage<'a>),
    Vhdx(VhdxImage<'a>),
}

impl<'a> VirtualDisk<'a> {
    pub fn new(data: &'a [u8]) -> VhdResult<VirtualDisk<'a>> {
        if is_vhdx(data) {
            Ok(VirtualDisk::Vhdx(VhdxImage::new(data)?))
        } else if is_vhd(data) {
            Ok(VirtualDisk::Vhd(VhdImage::new(data)?))
        } else {
            Err(VhdError::Disk("input is not a VHD or VHDX image".into()))
        }
    }

    pub fn warnings(&self) -> &[String] {
        match self {
            VirtualDisk::Vhd(image) => &image.warnings,
            VirtualDisk::Vhdx(image) => &image.warnings,
        }
    }
}

impl Source for VirtualDisk<'_> {
    fn size(&self) -> i128 {
        match self {
            VirtualDisk::Vhd(image) => image.size,
            VirtualDisk::Vhdx(image) => image.size,
        }
    }

    fn read(&self, offset: i128, length: i128) -> VhdResult<Vec<u8>> {
        match self {
            VirtualDisk::Vhd(image) => image.read(offset, length),
            VirtualDisk::Vhdx(image) => image.read(offset, length),
        }
    }

    fn stored(&self, offset: i128, length: i128, sink: &mut dyn FnMut(i128, i128) -> bool) -> VhdResult<()> {
        match self {
            VirtualDisk::Vhd(image) => image.stored(offset, length, sink),
            VirtualDisk::Vhdx(image) => image.stored(offset, length, sink),
        }
    }
}

/// `VhdImage`: the virtual disk of a legacy VHD image. The blocks that the parent of a
/// differencing disk would provide are zero.
pub struct VhdImage<'a> {
    view: &'a [u8],
    pub warnings: Vec<String>,
    pub size: i128,
    kind: u32,
    block_size: i128,
    bitmap_size: i128,
    bat: Vec<u32>,
}

impl<'a> VhdImage<'a> {
    pub fn new(view: &'a [u8]) -> VhdResult<VhdImage<'a>> {
        let mut footer = slice(view, 0, SECTOR);
        if !footer.starts_with(VHD_COOKIE) {
            footer = slice(view, -SECTOR, i128::MAX);
        }
        let data_offset = be(footer, 0x10, 8)? as i128;
        let size = be(footer, 0x30, 8)? as i128;
        let kind = be(footer, 0x3C, 4)? as u32;
        let mut image = VhdImage { view, warnings: Vec::new(), size, kind, block_size: 0, bitmap_size: 0, bat: Vec::new() };
        if ![VHD_TYPE_FIXED, VHD_TYPE_DYNAMIC, VHD_TYPE_DIFFERENCING].contains(&kind) {
            return Err(VhdError::Disk(format!("unsupported VHD disk type {}", kind)));
        }
        if kind == VHD_TYPE_FIXED {
            return Ok(image);
        }
        if kind == VHD_TYPE_DIFFERENCING {
            image
                .warnings
                .push("differencing VHD: parent image is not available, missing blocks read as zero".to_string());
        }
        let dynamic = slice(view, data_offset, data_offset + 1024);
        if slice(dynamic, 0, 8) != VHD_DYNAMIC_COOKIE {
            return Err(VhdError::Disk("invalid dynamic VHD header".into()));
        }
        let table_offset = be(dynamic, 0x10, 8)? as i128;
        let max_entries = be(dynamic, 0x1C, 4)? as i128;
        let block_size = be(dynamic, 0x20, 4)? as i128;
        if block_size & (block_size - 1) != 0 || block_size < SECTOR {
            return Err(VhdError::Disk(format!("invalid VHD block size {}", block_size)));
        }
        image.block_size = block_size;
        let sectors_per_block = block_size / SECTOR;
        let bitmap_sectors = (sectors_per_block + SECTOR * 8 - 1) / (SECTOR * 8);
        image.bitmap_size = bitmap_sectors * SECTOR;
        let table = slice(view, table_offset, table_offset + max_entries * 4);
        if (table.len() as i128) < max_entries * 4 {
            return Err(VhdError::Eof("Unexpectedly reached the end of the stream while trying to read 4 bytes.".into()));
        }
        image.bat = table.chunks_exact(4).map(|entry| u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]])).collect();
        Ok(image)
    }

    fn block_offset(&self, block: i128) -> VhdResult<Option<i128>> {
        let count = self.bat.len() as i128;
        if block >= count {
            return Ok(None);
        }
        let position = if block < 0 { block + count } else { block };
        if position < 0 {
            return Err(VhdError::Index("list index out of range".into()));
        }
        let sector = self.bat[position as usize];
        if sector == VHD_UNUSED_BLOCK {
            return Ok(None);
        }
        Ok(Some(sector as i128 * SECTOR))
    }

    pub fn read(&self, offset: i128, length: i128) -> VhdResult<Vec<u8>> {
        let mut offset = offset;
        let end = offset.saturating_add(length).min(self.size);
        let view = self.view;
        if self.kind == VHD_TYPE_FIXED {
            return phys(view, offset, (end - offset).max(0));
        }
        if end - offset > MAX_ALLOCATION {
            return Err(VhdError::Memory);
        }
        let mut out = Vec::new();
        let block_size = self.block_size;
        let shift = log2(block_size);
        while offset < end {
            let block = offset >> shift;
            let off_in_block = offset & (block_size - 1);
            let count = (block_size - off_in_block).min(end - offset);
            match self.block_offset(block)? {
                None => out.resize(out.len() + count as usize, 0),
                Some(base) => {
                    let bitmap = slice(view, base, base + self.bitmap_size);
                    let data_pos = base + self.bitmap_size + off_in_block;
                    let start = out.len();
                    out.extend_from_slice(&phys(view, data_pos, count)?);
                    Self::apply_bitmap(bitmap, &mut out, start, off_in_block)?;
                }
            }
            offset += count;
        }
        Ok(out)
    }

    pub fn stored(&self, offset: i128, length: i128, sink: &mut dyn FnMut(i128, i128) -> bool) -> VhdResult<()> {
        let mut offset = offset;
        let mut end = offset.saturating_add(length).min(self.size);
        let view = self.view;
        if self.kind == VHD_TYPE_FIXED {
            end = end.min(view.len() as i128 - SECTOR);
            if offset < end {
                sink(offset, end);
            }
            return Ok(());
        }
        let block_size = self.block_size;
        let shift = log2(block_size);
        while offset < end {
            let block = offset >> shift;
            if block >= self.bat.len() as i128 {
                return Ok(());
            }
            let off_in_block = offset & (block_size - 1);
            let count = (block_size - off_in_block).min(end - offset);
            if let Some(base) = self.block_offset(block)? {
                let bitmap = slice(view, base, base + self.bitmap_size);
                if Self::any_sector_present(bitmap, off_in_block, count) && !sink(offset, offset + count) {
                    return Ok(());
                }
            }
            offset += count;
        }
        Ok(())
    }

    fn any_sector_present(bitmap: &[u8], off_in_block: i128, length: i128) -> bool {
        let first = off_in_block >> 9;
        let last = (off_in_block + length - 1) >> 9;
        let head = first >> 3;
        let bits = slice(bitmap, head, (last >> 3) + 1);
        let total = bits.len() as i128 * 8;
        let lo = first - head * 8;
        let hi = (last - head * 8).min(total - 1);
        if lo > hi {
            return false;
        }
        // The bits are numbered from the most significant bit of the first byte.
        let (lo, hi) = (lo as usize, hi as usize);
        let mut k = lo;
        while k <= hi {
            if k % 8 == 0 && k + 7 <= hi {
                if bits[k / 8] != 0 {
                    return true;
                }
                k += 8;
                continue;
            }
            if bits[k / 8] >> (7 - k % 8) & 1 != 0 {
                return true;
            }
            k += 1;
        }
        false
    }

    fn apply_bitmap(bitmap: &[u8], out: &mut [u8], start: usize, off_in_block: i128) -> VhdResult<()> {
        let mut position = start;
        while position < out.len() {
            let offset = off_in_block + (position - start) as i128;
            let sector_index = offset >> 9;
            let rem = ((SECTOR - (offset & (SECTOR - 1))) as usize).min(out.len() - position);
            let present = index(bitmap, sector_index >> 3)? >> (7 - (sector_index & 7)) & 1;
            if present == 0 {
                out[position..position + rem].fill(0);
            }
            position += rem;
        }
        Ok(())
    }
}

const VHDX_HEADER_OFFSET: i128 = 1 << 16;
const VHDX_HEADER_SIZE: i128 = 1 << 12;
const VHDX_REGION_OFFSET: i128 = 3 << 16;
const VHDX_REGION_SIZE: i128 = 1 << 16;

const VHDX_GUID_BAT: [u8; 16] =
    [0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08];
const VHDX_GUID_METADATA: [u8; 16] =
    [0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E];
const VHDX_GUID_FILE_PARAMETERS: [u8; 16] =
    [0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B];
const VHDX_GUID_VIRTUAL_DISK_SIZE: [u8; 16] =
    [0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8];
const VHDX_GUID_LOGICAL_SECTOR_SIZE: [u8; 16] =
    [0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F];

const VHDX_PAYLOAD_BLOCK_FULLY_PRESENT: i128 = 6;

const VHDX_FLAG_HAS_PARENT: i128 = 2;

/// `VhdxImage`: the virtual disk of a VHDX image. The log is not replayed.
pub struct VhdxImage<'a> {
    view: &'a [u8],
    pub warnings: Vec<String>,
    pub size: i128,
    block_size_log: i128,
    sector_size_log: i128,
    flags: i128,
    chunk_ratio_log: i128,
    bat: &'a [u8],
}

impl<'a> VhdxImage<'a> {
    pub fn new(view: &'a [u8]) -> VhdResult<VhdxImage<'a>> {
        let mut image = VhdxImage {
            view,
            warnings: Vec::new(),
            size: 0,
            block_size_log: 0,
            sector_size_log: 0,
            flags: 0,
            chunk_ratio_log: 0,
            bat: &[],
        };
        let (sequence, log_has_data) = Self::select_header(view);
        if sequence.is_none() {
            return Err(VhdError::Disk("no valid VHDX header found".into()));
        }
        if log_has_data {
            image.warnings.push("VHDX contains a non-empty log that was not replayed".to_string());
        }
        let (bat_offset, bat_length, meta_offset, meta_length) = Self::parse_regions(view)?;
        image.parse_metadata(slice(view, meta_offset, meta_offset + meta_length))?;
        if image.flags & VHDX_FLAG_HAS_PARENT != 0 {
            image
                .warnings
                .push("differencing VHDX: parent image is not available, missing blocks read as zero".to_string());
        }
        image.chunk_ratio_log = 20 + 3 + image.sector_size_log - image.block_size_log;
        image.bat = slice(view, bat_offset, bat_offset + bat_length);
        Ok(image)
    }

    fn select_header(view: &[u8]) -> (Option<u64>, bool) {
        let mut best_sequence: Option<u64> = None;
        let mut best_valid = false;
        let mut log_has_data = false;
        for index in 0..2 {
            let base = VHDX_HEADER_OFFSET * (1 + index);
            let mut block = slice(view, base, base + VHDX_HEADER_SIZE).to_vec();
            if (block.len() as i128) < VHDX_HEADER_SIZE || &block[..4] != b"head" {
                continue;
            }
            let stored_crc = le(&block, 4, 8) as u32;
            block[4..8].fill(0);
            let valid = crc::crc32c(&block, 0) == stored_crc;
            let sequence = le(&block, 8, 16) as u64;
            let log_length = le(&block, 0x44, 0x48);
            let log_guid = &block[0x30..0x40];
            let better = match best_sequence {
                None => true,
                Some(best) => (valid && !best_valid) || (valid == best_valid && sequence > best),
            };
            if better {
                best_sequence = Some(sequence);
                best_valid = valid;
                log_has_data = log_length != 0 && log_guid.iter().any(|b| *b != 0);
            }
        }
        (best_sequence, log_has_data)
    }

    fn parse_regions(view: &[u8]) -> VhdResult<(i128, i128, i128, i128)> {
        let mut bat = None;
        let mut meta = None;
        for index in 0..2 {
            let base = VHDX_REGION_OFFSET + index * VHDX_REGION_SIZE;
            let mut block = slice(view, base, base + VHDX_REGION_SIZE).to_vec();
            if (block.len() as i128) < VHDX_REGION_SIZE || &block[..4] != b"regi" {
                continue;
            }
            let stored_crc = le(&block, 4, 8) as u32;
            block[4..8].fill(0);
            if crc::crc32c(&block, 0) != stored_crc {
                continue;
            }
            let count = le(&block, 8, 12);
            for entry in 0..count {
                let start = 0x10 + 0x20 * entry;
                // The reference goes through all entries that the table claims to have; the
                // ones behind the end of the table are empty and match nothing.
                if start >= block.len() as i128 {
                    break;
                }
                let guid = slice(&block, start, start + 16);
                let offset = le(&block, start + 0x10, start + 0x18);
                let length = le(&block, start + 0x18, start + 0x1C);
                if guid == VHDX_GUID_BAT {
                    bat = Some((offset, length));
                } else if guid == VHDX_GUID_METADATA {
                    meta = Some((offset, length));
                }
            }
            if bat.is_some() && meta.is_some() {
                break;
            }
        }
        match (bat, meta) {
            (Some(bat), Some(meta)) => Ok((bat.0, bat.1, meta.0, meta.1)),
            _ => Err(VhdError::Disk("VHDX region table is missing the BAT or metadata region".into())),
        }
    }

    fn parse_metadata(&mut self, table: &[u8]) -> VhdResult<()> {
        self.block_size_log = 0;
        self.sector_size_log = 0;
        self.flags = 0;
        let mut size = None;
        if slice(table, 0, 8) != b"metadata" {
            return Err(VhdError::Disk("invalid VHDX metadata table".into()));
        }
        let count = le(table, 10, 12);
        for index in 0..count {
            let start = 32 + 32 * index;
            let guid = slice(table, start, start + 16);
            let offset = le(table, start + 0x10, start + 0x14);
            let item = slice(table, offset, i128::MAX);
            if guid == VHDX_GUID_FILE_PARAMETERS {
                let block_size = le(item, 0, 4);
                self.flags = le(item, 4, 8);
                self.block_size_log = log2(block_size);
            } else if guid == VHDX_GUID_VIRTUAL_DISK_SIZE {
                size = Some(le(item, 0, 8));
            } else if guid == VHDX_GUID_LOGICAL_SECTOR_SIZE {
                let sector_size = le(item, 0, 4);
                self.sector_size_log = log2(sector_size);
            }
        }
        match size {
            Some(size) if self.block_size_log > 0 && self.sector_size_log > 0 => {
                self.size = size;
                Ok(())
            }
            _ => Err(VhdError::Disk("VHDX metadata is missing required entries".into())),
        }
    }

    /// `1 << self._chunk_ratio_log`
    fn chunk_ratio(&self) -> VhdResult<i128> {
        if self.chunk_ratio_log < 0 {
            return Err(VhdError::Value("negative shift count".into()));
        }
        Ok(1 << self.chunk_ratio_log)
    }

    fn block_offset(&self, block: i128) -> VhdResult<Option<i128>> {
        let chunk_ratio = self.chunk_ratio()?;
        let chunk_index = block >> self.chunk_ratio_log;
        let entry_index = chunk_index * (chunk_ratio + 1) + (block & (chunk_ratio - 1));
        let entry = le(self.bat, entry_index * 8, entry_index * 8 + 8);
        if entry & 7 != VHDX_PAYLOAD_BLOCK_FULLY_PRESENT {
            return Ok(None);
        }
        Ok(Some(entry & !0xFFFFF))
    }

    pub fn read(&self, offset: i128, length: i128) -> VhdResult<Vec<u8>> {
        let mut offset = offset;
        let end = offset.saturating_add(length).min(self.size);
        let block_size = 1i128 << self.block_size_log;
        if offset < end && end - offset > MAX_ALLOCATION {
            // The first block is looked up before anything is allocated.
            self.block_offset(offset >> self.block_size_log)?;
            return Err(VhdError::Memory);
        }
        let mut out = Vec::new();
        while offset < end {
            let block_offset = self.block_offset(offset >> self.block_size_log)?;
            let off_in_block = offset & (block_size - 1);
            let count = (block_size - off_in_block).min(end - offset);
            match block_offset {
                Some(block_offset) => out.extend_from_slice(&phys(self.view, block_offset + off_in_block, count)?),
                None => out.resize(out.len() + count as usize, 0),
            }
            offset += count;
        }
        Ok(out)
    }

    pub fn stored(&self, offset: i128, length: i128, sink: &mut dyn FnMut(i128, i128) -> bool) -> VhdResult<()> {
        let end = offset.saturating_add(length).min(self.size);
        let chunk_ratio = self.chunk_ratio()?;
        let entries = self.bat.len() as i128 / 8;
        let (chunks, rest) = (entries / (chunk_ratio + 1), entries % (chunk_ratio + 1));
        let blocks = chunks * chunk_ratio + rest.min(chunk_ratio);
        let shift = self.block_size_log;
        let first = offset >> shift;
        let last = ((end - 1) >> shift).min(blocks - 1);
        let mut block = first;
        while block <= last {
            if self.block_offset(block)?.is_some() && !sink(offset.max(block << shift), end.min((block + 1) << shift)) {
                break;
            }
            block += 1;
        }
        Ok(())
    }
}

/// Whether the input looks like a legacy VHD image: the cookie `conectix` is at the start of
/// the file or of its last sector.
pub fn is_vhd(data: &[u8]) -> bool {
    if (data.len() as i128) < SECTOR {
        return false;
    }
    if data.starts_with(VHD_COOKIE) {
        return true;
    }
    data[data.len() - SECTOR as usize..].starts_with(VHD_COOKIE)
}

/// Whether the input looks like a VHDX image.
pub fn is_vhdx(data: &[u8]) -> bool {
    data.starts_with(VHDX_SIGNATURE)
}
