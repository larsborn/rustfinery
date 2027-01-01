//! The UDF file system (ECMA-167): a port of `refinery.lib.iso.udf`.
//!
//! Offsets into the image are kept instead of slices, so that the archive does not borrow the
//! image.

use std::collections::{HashMap, HashSet};

use crate::error::Result;
use crate::extract::date::DateTime;

use super::{extend_zeros, stamp, sub};

pub const ANCHOR_SECTOR: usize = 256;

const TAG_ID_ANCHOR: u16 = 2;
const TAG_ID_PARTITION: u16 = 5;
const TAG_ID_LOGICAL_VOLUME: u16 = 6;
const TAG_ID_TERMINATOR: u16 = 8;
const TAG_ID_FILE_SET: u16 = 256;
const TAG_ID_FILE_ID: u16 = 257;
const TAG_ID_FILE_ENTRY: u16 = 261;
const TAG_ID_EXTENDED_FILE_ENTRY: u16 = 266;

const ICB_DESC_TYPE_SHORT: u16 = 0;
const ICB_DESC_TYPE_LONG: u16 = 1;
const ICB_DESC_TYPE_EXTENDED: u16 = 2;
const ICB_DESC_TYPE_INLINE: u16 = 3;

const MAX_DIR_DEPTH: usize = 256;
const MAX_ITEMS: usize = 0x100000;

/// A file identifier descriptor has at most this many bytes: its fixed part, the implementation
/// use, the name, and the padding.
const MAX_FILE_ID_SIZE: usize = 38 + 0xFFFF + 0xFF + 3;

struct LogicalVolumeDescriptor {
    fsd_location: u32,
    fsd_partition: u16,
}

/// A file or directory of the image.
#[derive(Clone, Debug)]
pub struct UdfRef {
    pub path: String,
    pub date: Option<String>,
    /// The extents as pairs of an offset in the image and a size in bytes.
    pub extents: Vec<(usize, usize)>,
    pub is_dir: bool,
    /// The range of the image that holds the content of a file that is stored in its file entry.
    pub inline_data: Option<(usize, usize)>,
    pub file_version: u16,
    /// The size of the file according to its file entry; the content is cut off there.
    pub info_length: Option<u64>,
}

fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

/// The identifier of the descriptor tag at the given offset if its checksum is right.
pub fn verify_tag(data: &[u8], offset: usize) -> Option<u16> {
    let tag = data.get(offset..offset + 16)?;
    let checksum = tag.iter().enumerate().filter(|(i, _)| *i != 4).fold(0u8, |sum, (_, b)| sum.wrapping_add(*b));
    (checksum == tag[4]).then(|| read_u16(tag, 0))
}

fn parse_timestamp(data: &[u8], offset: usize) -> Option<String> {
    if offset + 12 > data.len() {
        return None;
    }
    let type_and_tz = read_u16(data, offset);
    let year = read_u16(data, offset + 2) as i16;
    let (month, day) = (data[offset + 4] as u32, data[offset + 5] as u32);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut tz_raw = (type_and_tz & 0x0FFF) as i32;
    if tz_raw & 0x0800 != 0 {
        tz_raw -= 0x1000;
    }
    if !(-1440..=1440).contains(&tz_raw) {
        tz_raw = 0;
    }
    let (hour, minute, second) = (data[offset + 6] as u32, data[offset + 7] as u32, data[offset + 8] as u32);
    stamp(DateTime::new(year as i64, month, day, hour, minute, second)?, tz_raw)
}

/// The header of a file entry: the range of the entry in the image, the type of its allocation
/// descriptors, the size of the file, its date, and the range of the allocation descriptors
/// within the entry.
struct FileEntry {
    range: (usize, usize),
    desc_type: u16,
    info_length: u64,
    date: Option<String>,
    ad_offset: usize,
    ad_length: usize,
}

#[derive(Default)]
pub struct UdfArchive {
    pub refs: Vec<UdfRef>,
    sector_size: usize,
    partitions: HashMap<u16, (u32, u32)>,
    logical_volumes: Vec<LogicalVolumeDescriptor>,
}

impl UdfArchive {
    /// Reads the directory tree. An error is what makes the reference give up on the UDF file
    /// system of the image, which only happens when the memory does not suffice.
    pub fn open(&mut self, data: &[u8]) -> Result<()> {
        if !self.find_anchor(data) {
            return Ok(());
        }
        self.read_volume_descriptor_sequence(data);
        self.read_file_sets(data)
    }

    fn find_anchor(&mut self, data: &[u8]) -> bool {
        for sector_size in [2048, 512, 4096] {
            self.sector_size = sector_size;
            if verify_tag(data, ANCHOR_SECTOR * sector_size) == Some(TAG_ID_ANCHOR) {
                return true;
            }
        }
        false
    }

    fn partition_offset(&self, partition_num: u16, block: u32) -> usize {
        let mut partition = self.partitions.get(&partition_num);
        if partition.is_none() && self.partitions.len() == 1 {
            partition = self.partitions.values().next();
        }
        match partition {
            Some((start_sector, _)) => (*start_sector as usize + block as usize) * self.sector_size,
            None => block as usize * self.sector_size,
        }
    }

    fn read_volume_descriptor_sequence(&mut self, data: &[u8]) {
        let anchor_pos = ANCHOR_SECTOR * self.sector_size;
        let anchor_data = sub(data, anchor_pos, anchor_pos + 512);
        if anchor_data.len() < 32 {
            return;
        }
        let main_extent_len = read_u32(anchor_data, 16) as usize;
        let main_extent_loc = read_u32(anchor_data, 20) as usize;

        let mut sector = main_extent_loc;
        for _ in 0..main_extent_len / self.sector_size {
            let pos = sector * self.sector_size;
            let Some(sector_data) = data.get(pos..pos + self.sector_size) else {
                break;
            };
            match verify_tag(sector_data, 0) {
                None | Some(TAG_ID_TERMINATOR) => break,
                Some(TAG_ID_PARTITION) => {
                    let partition_number = read_u16(sector_data, 22);
                    let start_location = read_u32(sector_data, 188);
                    let length = read_u32(sector_data, 192);
                    self.partitions.insert(partition_number, (start_location, length));
                }
                Some(TAG_ID_LOGICAL_VOLUME) => {
                    self.logical_volumes.push(LogicalVolumeDescriptor {
                        fsd_location: read_u32(sector_data, 252),
                        fsd_partition: read_u16(sector_data, 256),
                    });
                }
                _ => {}
            }
            sector += 1;
        }
    }

    fn read_file_sets(&mut self, data: &[u8]) -> Result<()> {
        for index in 0..self.logical_volumes.len() {
            let lv = &self.logical_volumes[index];
            let offset = self.partition_offset(lv.fsd_partition, lv.fsd_location);
            if offset + 512 > data.len() {
                continue;
            }
            let fsd_data = &data[offset..offset + 512];
            if verify_tag(fsd_data, 0) != Some(TAG_ID_FILE_SET) {
                continue;
            }
            let root_icb_loc = read_u32(fsd_data, 404);
            let root_icb_part = read_u16(fsd_data, 408);
            self.read_directory(data, root_icb_loc, root_icb_part, "", &mut HashSet::new(), 0)?;
        }
        Ok(())
    }

    fn read_directory(
        &mut self,
        data: &[u8],
        icb_loc: u32,
        icb_part: u16,
        parent_path: &str,
        visited: &mut HashSet<u64>,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_DIR_DEPTH {
            return Ok(());
        }
        if !visited.insert((icb_part as u64) << 32 | icb_loc as u64) {
            return Ok(());
        }
        let Some(dir_data) = self.read_file_entry(data, icb_loc, icb_part)? else {
            return Ok(());
        };
        let dir_data: &[u8] = &dir_data;

        let mut pos = 0;
        let mut item_count = 0;
        while pos < dir_data.len() && item_count < MAX_ITEMS {
            if pos + 38 > dir_data.len() {
                break;
            }
            if verify_tag(dir_data, pos) != Some(TAG_ID_FILE_ID) {
                break;
            }
            pos += self.parse_file_identifier(data, dir_data, pos, parent_path, visited, depth)?;
            item_count += 1;
        }
        Ok(())
    }

    /// Reads the file identifier descriptor at the given offset of a directory, adds the file
    /// or the directory with its content, and returns the size of the descriptor.
    fn parse_file_identifier(
        &mut self,
        image: &[u8],
        data: &[u8],
        offset: usize,
        parent_path: &str,
        visited: &mut HashSet<u64>,
        depth: usize,
    ) -> Result<usize> {
        let file_version = read_u16(data, offset + 16);
        let file_char = data[offset + 18];
        let icb_loc = read_u32(data, offset + 24);
        let icb_part = read_u16(data, offset + 28);
        let impl_use_len = read_u16(data, offset + 36) as usize;
        let name_len = data[offset + 19] as usize;

        let mut total_len = 38 + impl_use_len + name_len;
        total_len += (4 - (total_len % 4)) % 4;

        let is_parent = file_char & 0x08 != 0;
        let is_deleted = file_char & 0x04 != 0;
        let is_dir = file_char & 0x02 != 0;

        if is_parent || is_deleted {
            return Ok(total_len);
        }

        let name_start = offset + 38 + impl_use_len;
        if name_start + name_len > data.len() {
            return Ok(total_len);
        }

        let name = decode_name(&data[name_start..name_start + name_len]);
        if name.is_empty() {
            return Ok(total_len);
        }

        let path = if parent_path.is_empty() { name } else { format!("{}/{}", parent_path, name) };
        let mut file = UdfRef {
            path: path.clone(),
            date: None,
            extents: Vec::new(),
            is_dir,
            inline_data: None,
            file_version,
            info_length: None,
        };

        if is_dir {
            self.refs.push(file);
            self.read_directory(image, icb_loc, icb_part, &path, visited, depth + 1)?;
        } else {
            file.info_length = Some(0);
            if let Some(entry) = self.read_file_entry_raw(image, icb_loc, icb_part) {
                file.date = entry.date.clone();
                file.info_length = Some(entry.info_length);
                if entry.desc_type == ICB_DESC_TYPE_INLINE {
                    let (start, end) = entry.range;
                    let ad_start = (start + entry.ad_offset).min(end);
                    file.inline_data = Some((ad_start, (ad_start + entry.ad_length).min(end)));
                } else {
                    file.extents = self.collect_extents(image, &entry, icb_part);
                }
            }
            self.refs.push(file);
        }

        Ok(total_len)
    }

    /// Parses the common header of a file entry or an extended file entry. `None` when there
    /// is no valid file entry at the given location.
    fn read_file_entry_raw(&self, data: &[u8], icb_loc: u32, icb_part: u16) -> Option<FileEntry> {
        let offset = self.partition_offset(icb_part, icb_loc);
        if offset + 176 > data.len() {
            return None;
        }
        let entry_data = sub(data, offset, offset + self.sector_size);
        let tag_id = verify_tag(entry_data, 0);
        let is_extended = tag_id == Some(TAG_ID_EXTENDED_FILE_ENTRY);
        if tag_id != Some(TAG_ID_FILE_ENTRY) && !is_extended {
            return None;
        }
        if is_extended && entry_data.len() < 212 {
            return None;
        }

        let desc_type = read_u16(entry_data, 34) & 0x07;
        let info_length = read_u64(entry_data, 56);

        let (ea_length, mut ad_length, header) = match is_extended {
            true => (read_u32(entry_data, 204) as usize, read_u32(entry_data, 208) as usize, 212),
            false => (read_u32(entry_data, 168) as usize, read_u32(entry_data, 172) as usize, 176),
        };
        let ad_offset = header + ea_length;
        let date = parse_timestamp(entry_data, if is_extended { 92 } else { 84 });

        if ad_offset + ad_length > entry_data.len() {
            ad_length = entry_data.len().saturating_sub(ad_offset);
        }

        Some(FileEntry {
            range: (offset, offset + entry_data.len()),
            desc_type,
            info_length,
            date,
            ad_offset,
            ad_length,
        })
    }

    /// The content of a directory, cut off at the size that its file entry states.
    fn read_file_entry(&self, data: &[u8], icb_loc: u32, icb_part: u16) -> Result<Option<Vec<u8>>> {
        let Some(entry) = self.read_file_entry_raw(data, icb_loc, icb_part) else {
            return Ok(None);
        };
        let limit = usize::try_from(entry.info_length).unwrap_or(usize::MAX);
        if entry.desc_type == ICB_DESC_TYPE_INLINE {
            let entry_data = &data[entry.range.0..entry.range.1];
            let inline = sub(entry_data, entry.ad_offset, entry.ad_offset + entry.ad_length);
            return Ok(Some(inline[..inline.len().min(limit)].to_vec()));
        }
        let mut result = Vec::new();
        for (byte_offset, length) in self.collect_extents(data, &entry, icb_part) {
            if result.len() >= limit {
                break;
            }
            let length = length.min(limit - result.len());
            if byte_offset < data.len() {
                result.extend_from_slice(sub(data, byte_offset, byte_offset + length));
            } else if length > 2 * MAX_FILE_ID_SIZE {
                // An extent behind the end of the image reads as zeros, and zeros end a
                // directory: what follows a long run of them is never read. The reference
                // fills in up to a gigabyte for each such extent.
                extend_zeros(&mut result, 2 * MAX_FILE_ID_SIZE)?;
                break;
            } else {
                extend_zeros(&mut result, length)?;
            }
        }
        Ok(Some(result))
    }

    /// The extents that the allocation descriptors of a file entry name, as pairs of an offset
    /// in the image and a size in bytes.
    fn collect_extents(&self, data: &[u8], entry: &FileEntry, partition: u16) -> Vec<(usize, usize)> {
        let entry_data = &data[entry.range.0..entry.range.1];
        let mut extents = Vec::new();
        let mut pos = entry.ad_offset;
        let end_pos = entry.ad_offset + entry.ad_length;
        let size = match entry.desc_type {
            ICB_DESC_TYPE_SHORT => 8,
            ICB_DESC_TYPE_LONG => 16,
            ICB_DESC_TYPE_EXTENDED => 20,
            _ => return extents,
        };
        while pos + size <= end_pos {
            let length = (read_u32(entry_data, pos) & 0x3FFFFFFF) as usize;
            let (block, part) = match entry.desc_type {
                ICB_DESC_TYPE_SHORT => (read_u32(entry_data, pos + 4), partition),
                ICB_DESC_TYPE_LONG => (read_u32(entry_data, pos + 4), read_u16(entry_data, pos + 8)),
                _ => (read_u32(entry_data, pos + 12), read_u16(entry_data, pos + 16)),
            };
            if length == 0 {
                break;
            }
            extents.push((self.partition_offset(part, block), length));
            pos += size;
        }
        extents
    }

    /// The content of a file: its extents in sequence or the data in its file entry, cut off
    /// at the size that the file entry states. An extent that starts behind the end of the
    /// image reads as zeros, and one that ends there is cut off.
    pub fn extract(&self, data: &[u8], file: &UdfRef) -> Result<Vec<u8>> {
        let limit = file.info_length.map_or(usize::MAX, |size| usize::try_from(size).unwrap_or(usize::MAX));
        let mut result = Vec::new();
        match file.inline_data {
            Some((start, end)) => result.extend_from_slice(&data[start..end]),
            None => {
                for (offset, length) in &file.extents {
                    // What exceeds the size of the file is cut off in the end.
                    if result.len() >= limit {
                        break;
                    }
                    if *offset >= data.len() {
                        let count = (*length).min(limit - result.len());
                        extend_zeros(&mut result, count)?;
                    } else {
                        result.extend_from_slice(sub(data, *offset, *offset + *length));
                    }
                }
            }
        }
        result.truncate(limit);
        Ok(result)
    }
}

/// The name in a file identifier: a compression identifier and the characters in 8 or 16 bits.
fn decode_name(raw: &[u8]) -> String {
    let name: String = match raw.first() {
        None => return String::new(),
        Some(8) => raw[1..].iter().map(|b| *b as char).collect(),
        Some(16) => decode_utf16be_lossy(&raw[1..]),
        Some(_) => return raw.iter().map(|b| *b as char).collect(),
    };
    match name.find('\0') {
        Some(nul) => name[..nul].to_string(),
        None => name,
    }
}

/// Python's `bytes.decode('utf-16-be', errors='replace')`.
fn decode_utf16be_lossy(raw: &[u8]) -> String {
    let units: Vec<u16> = raw.chunks_exact(2).map(|unit| u16::from_be_bytes([unit[0], unit[1]])).collect();
    let mut name: String = char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect();
    // A single byte at the end is replaced, unless it follows the first half of a surrogate
    // pair: then both are one error.
    let truncated_pair = units.last().is_some_and(|unit| (0xD800..0xDC00).contains(unit));
    if raw.len() % 2 != 0 && !truncated_pair {
        name.push('\u{FFFD}');
    }
    name
}
