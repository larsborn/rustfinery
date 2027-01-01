//! The ISO 9660 file system with the Joliet and Rock Ridge extensions and El Torito boot images:
//! a port of `refinery.lib.iso.iso9660`.
//!
//! The parser never fails: whatever cannot be read is left out, as in the reference. Offsets
//! into the image are kept instead of slices, so that the archive does not borrow the image.

use std::collections::HashSet;

use crate::error::Result;
use crate::extract::date::DateTime;

use super::digits::is_digit;
use super::eltorito::BootCatalog;
use super::fat::parse_fat_image;
use super::{extend_zeros, stamp, sub, FileSystemType};

const BLOCK_SIZE: usize = 2048;
const START_POS: usize = 0x8000;

const VD_TYPE_BOOT: u8 = 0;
const VD_TYPE_PRIMARY: u8 = 1;
const VD_TYPE_SUPPLEMENTARY: u8 = 2;
const VD_TYPE_TERMINATOR: u8 = 255;

const FILE_FLAG_DIR: u8 = 0x02;
const FILE_FLAG_NON_FINAL_EXTENT: u8 = 0x80;

const MAX_DIR_DEPTH: usize = 256;
const MAX_DIR_RECORDS: usize = 0x100000;

/// The size of a directory record without a name.
const RECORD_SIZE: usize = 34;

fn u32le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
}

/// The recording date of a directory record, with its offset from UTC in quarters of an hour.
fn parse_recording_datetime(data: &[u8]) -> Option<String> {
    if data.len() < 7 {
        return None;
    }
    let (month, day) = (data[1] as u32, data[2] as u32);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let offset = 15 * (data[6] as i8) as i32;
    let date = DateTime::new(data[0] as i64 + 1900, month, day, data[3] as u32, data[4] as u32, data[5] as u32)?;
    stamp(date, offset)
}

/// A directory record. The identifier and the system use area are ranges of the image.
#[derive(Clone, Debug, Default)]
struct DirRecord {
    extent_location: u32,
    data_length: u32,
    date: Option<String>,
    file_flags: u8,
    file_id: (usize, usize),
    system_use: (usize, usize),
}

impl DirRecord {
    fn is_dir(&self) -> bool {
        self.file_flags & FILE_FLAG_DIR != 0
    }

    fn is_non_final_extent(&self) -> bool {
        self.file_flags & FILE_FLAG_NON_FINAL_EXTENT != 0
    }

    /// Parses the record in the given range of the image, which has at least 34 bytes.
    fn parse(image: &[u8], base: usize, length: usize) -> Option<DirRecord> {
        if length < RECORD_SIZE {
            return None;
        }
        let data = &image[base..base + length];
        let record_len = (data[0] as usize).max(RECORD_SIZE);
        let mut file_id_len = data[32] as usize;
        if 33 + file_id_len > length {
            file_id_len = length - 33;
        }
        let mut su_start = 33 + file_id_len;
        if file_id_len % 2 == 0 {
            su_start += 1;
        }
        let system_use = if su_start < length { (base + su_start, base + length.min(record_len).max(su_start)) } else { (0, 0) };
        Some(DirRecord {
            extent_location: u32le(data, 2),
            data_length: u32le(data, 10),
            date: parse_recording_datetime(&data[18..25]),
            file_flags: data[25],
            file_id: (base + 33, base + 33 + file_id_len),
            system_use,
        })
    }
}

#[derive(Clone, Debug)]
struct VolumeDescriptor {
    is_supplementary: bool,
    escape_sequence: [u8; 3],
    root_dir_record: DirRecord,
}

impl VolumeDescriptor {
    fn is_joliet(&self) -> bool {
        self.is_supplementary && matches!(&self.escape_sequence, b"%/@" | b"%/C" | b"%/E")
    }
}

/// A file or directory of the image.
#[derive(Clone, Debug)]
pub struct IsoRef {
    pub path: String,
    pub date: Option<String>,
    /// The extents as pairs of a block number and a size in bytes.
    pub extents: Vec<(u32, u32)>,
    pub is_dir: bool,
    /// The content of a file from a FAT boot image.
    pub inline: Option<Vec<u8>>,
}

impl IsoRef {
    fn new(path: String, date: Option<String>, is_dir: bool) -> IsoRef {
        IsoRef { path, date, extents: Vec::new(), is_dir, inline: None }
    }
}

/// The position and the length of the first entry with the given tag in a system use area,
/// starting at the given offset.
fn find_susp_entry(system_use: &[u8], tag: &[u8; 2], offset: usize) -> Option<(usize, usize)> {
    let mut pos = offset;
    while pos + 4 <= system_use.len() {
        let entry_len = system_use[pos + 2] as usize;
        if entry_len < 4 || pos + entry_len > system_use.len() {
            break;
        }
        if &system_use[pos..pos + 2] == tag {
            return Some((pos, entry_len));
        }
        pos += entry_len;
    }
    None
}

/// The continuation area that a `CE` entry names: block, offset and length.
fn get_susp_ce(system_use: &[u8], susp_offset: usize) -> Option<(usize, usize, usize)> {
    let (pos, length) = find_susp_entry(system_use, b"CE", susp_offset)?;
    if length < 28 {
        return None;
    }
    let entry = &system_use[pos..pos + length];
    Some((u32le(entry, 4) as usize, u32le(entry, 12) as usize, u32le(entry, 20) as usize))
}

/// The number of bytes to skip in every system use area if the root directory announces the
/// system use sharing protocol, and `None` otherwise.
fn check_susp(system_use: &[u8]) -> Option<usize> {
    for offset in [0, 14] {
        if let Some((pos, length)) = find_susp_entry(system_use, b"SP", offset) {
            let sp = &system_use[pos..pos + length];
            if length >= 7 && sp[4] == 0xBE && sp[5] == 0xEF {
                return Some(offset + sp[6] as usize);
            }
        }
    }
    None
}

fn has_rr(system_use: &[u8], susp_offset: usize) -> bool {
    find_susp_entry(system_use, b"RR", susp_offset).is_some() || find_susp_entry(system_use, b"PX", susp_offset).is_some()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// The Rock Ridge name of a record: the `NM` entries of its system use area and of the
/// continuation areas, joined.
fn get_name_rr(image: &[u8], system_use: (usize, usize), susp_offset: usize) -> Option<String> {
    let mut parts: Vec<u8> = Vec::new();
    let mut found = false;
    let (mut start, mut end) = system_use;
    let mut su_off = susp_offset;
    let mut visited_ce: HashSet<usize> = HashSet::new();
    let mut states: HashSet<(usize, usize, usize, usize)> = HashSet::new();
    loop {
        let su = &image[start..end];
        let Some((pos, length)) = find_susp_entry(su, b"NM", su_off) else {
            break;
        };
        if length < 5 {
            break;
        }
        let nm = &su[pos..pos + length];
        parts.extend_from_slice(&nm[5..]);
        found = true;
        if nm[4] & 0x01 == 0 {
            break;
        }
        // The reference asks `buffer_offset` where the entry is. For two views of the image,
        // the answer is the distance of the entry from the offset where the search started,
        // not from the start of the area; only for an area at the very start of the image, it
        // is the first position where the bytes of the entry occur. See bugs/archives2.md.
        let su_off_next = if start + su_off == 0 { find(su, nm).unwrap_or(pos) + length } else { pos - su_off + length };
        if let Some((block, offset, size)) = get_susp_ce(su, su_off) {
            let ce_pos = block * BLOCK_SIZE + offset;
            if !visited_ce.contains(&ce_pos) && ce_pos + size <= image.len() {
                visited_ce.insert(ce_pos);
                (start, end) = (ce_pos, ce_pos + size);
                su_off = 0;
                continue;
            }
        }
        su_off = su_off_next;
        // The reference never leaves this loop when it returns to an offset that it has seen:
        // it hangs and exhausts the memory. See bugs/archives2.md.
        if !states.insert((start, end, su_off, visited_ce.len())) {
            break;
        }
    }
    found.then(|| String::from_utf8_lossy(&parts).into_owned())
}

fn decode_latin1(raw: &[u8]) -> String {
    raw.iter().map(|b| *b as char).collect()
}

/// Python's strict `bytes.decode('utf-16-be')`.
fn decode_utf16be(raw: &[u8]) -> Option<String> {
    if raw.len() % 2 != 0 {
        return None;
    }
    let units = raw.chunks_exact(2).map(|unit| u16::from_be_bytes([unit[0], unit[1]]));
    char::decode_utf16(units).collect::<std::result::Result<String, _>>().ok()
}

/// Removes the version of a file identifier: `NAME.EXT;1`.
fn strip_revision(name: &str) -> &str {
    match name.split_once(';') {
        Some((base, revision))
            if !revision.is_empty() && revision.chars().all(is_digit) =>
        {
            base
        }
        _ => name,
    }
}

#[derive(Debug, Default)]
pub struct Iso9660Archive {
    pub refs: Vec<IsoRef>,
    pub filesystem_type: FileSystemType,
    primary_vd: Option<VolumeDescriptor>,
    joliet_vd: Option<VolumeDescriptor>,
    boot_record_found: bool,
    boot_catalog_location: u32,
}

/// What `_walk_directory` passes down unchanged.
#[derive(Clone, Copy)]
struct Names {
    is_joliet: bool,
    has_rr: bool,
    susp_offset: Option<usize>,
}

impl Iso9660Archive {
    pub fn open(&mut self, data: &[u8]) {
        let mut volume_descriptors: Vec<VolumeDescriptor> = Vec::new();
        let mut pos = START_POS;
        while pos + BLOCK_SIZE <= data.len() {
            let block = &data[pos..pos + BLOCK_SIZE];
            let vd_type = block[0];
            if &block[1..6] != b"CD001" {
                break;
            }
            match vd_type {
                VD_TYPE_TERMINATOR => break,
                VD_TYPE_BOOT => self.parse_boot_record(block),
                VD_TYPE_PRIMARY | VD_TYPE_SUPPLEMENTARY => {
                    if let Some(root) = DirRecord::parse(data, pos + 156, RECORD_SIZE) {
                        let is_supplementary = vd_type == VD_TYPE_SUPPLEMENTARY;
                        volume_descriptors.push(VolumeDescriptor {
                            is_supplementary,
                            escape_sequence: [block[88], block[89], block[90]],
                            root_dir_record: root,
                        });
                    }
                }
                _ => {}
            }
            pos += BLOCK_SIZE;
        }

        let mut primary = None;
        let mut joliet = None;
        for vd in volume_descriptors {
            if vd.is_joliet() {
                joliet = Some(vd);
            } else if !vd.is_supplementary {
                primary = Some(vd);
            }
        }
        self.primary_vd = primary;
        self.joliet_vd = joliet;

        if let Some(vd) = self.joliet_vd.clone() {
            self.read_directory_tree(data, &vd, true);
        } else if let Some(vd) = self.primary_vd.clone() {
            self.read_directory_tree(data, &vd, false);
        }

        if self.boot_record_found {
            self.extract_boot_images(data);
        }
    }

    fn parse_boot_record(&mut self, block: &[u8]) {
        let mut boot_system_id = &block[7..39];
        while let [rest @ .., 0] = boot_system_id {
            boot_system_id = rest;
        }
        while let [rest @ .., b' '] = boot_system_id {
            boot_system_id = rest;
        }
        if boot_system_id == b"EL TORITO SPECIFICATION" {
            self.boot_record_found = true;
            self.boot_catalog_location = u32le(block, 71);
        }
    }

    fn read_directory_tree(&mut self, data: &[u8], vd: &VolumeDescriptor, is_joliet: bool) {
        let root = &vd.root_dir_record;
        let mut susp_offset = None;
        let mut rock_ridge = false;

        if !is_joliet {
            let actual_root = Self::read_root_dot_entry(data, root);
            let (start, end) = actual_root.as_ref().unwrap_or(root).system_use;
            let system_use = &data[start..end];
            susp_offset = check_susp(system_use);
            if let Some(offset) = susp_offset {
                rock_ridge = has_rr(system_use, offset);
            }
        }

        self.filesystem_type = if is_joliet {
            FileSystemType::Joliet
        } else if rock_ridge {
            FileSystemType::Rr
        } else {
            FileSystemType::Iso
        };

        // The reference also forgets the boot images here, which it only adds when it opens the
        // image. See bugs/archives2.md.
        self.refs.clear();
        let names = Names { is_joliet, has_rr: rock_ridge, susp_offset };
        self.walk_directory(data, root.extent_location, root.data_length, "", names, &mut HashSet::new(), 0);
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_directory(
        &mut self,
        data: &[u8],
        extent_loc: u32,
        extent_size: u32,
        parent_path: &str,
        names: Names,
        visited: &mut HashSet<u32>,
        depth: usize,
    ) {
        if depth > MAX_DIR_DEPTH {
            return;
        }
        if !visited.insert(extent_loc) {
            return;
        }

        let dir_pos = extent_loc as usize * BLOCK_SIZE;
        let dir_end = (dir_pos + extent_size as usize).min(data.len());

        let mut pos = dir_pos;
        let mut record_count = 0;
        let mut pending_ref: Option<usize> = None;

        while pos < dir_end && record_count < MAX_DIR_RECORDS {
            let record_len = data[pos] as usize;
            if record_len == 0 {
                let next_block = ((pos - dir_pos) / BLOCK_SIZE + 1) * BLOCK_SIZE + dir_pos;
                if next_block >= dir_end {
                    break;
                }
                pos = next_block;
                continue;
            }
            if record_len < RECORD_SIZE {
                pos += 1;
                continue;
            }
            let end = pos + record_len;
            if end > data.len() {
                break;
            }

            let rec = DirRecord::parse(data, pos, record_len);
            pos = end;
            record_count += 1;

            let Some(rec) = rec else {
                continue;
            };
            let file_id = &data[rec.file_id.0..rec.file_id.1];
            if file_id == b"\x00" || file_id == b"\x01" {
                continue;
            }

            let name = Self::decode_name(data, &rec, names);
            if name.is_empty() {
                continue;
            }

            let full_path = if parent_path.is_empty() { name } else { format!("{}/{}", parent_path, name) };
            let extent = (rec.extent_location, rec.data_length);
            let pending = pending_ref.filter(|index| self.refs[*index].path == full_path);

            if rec.is_non_final_extent() && !rec.is_dir() {
                let index = match pending {
                    Some(index) => index,
                    None => {
                        self.refs.push(IsoRef::new(full_path, rec.date, false));
                        self.refs.len() - 1
                    }
                };
                pending_ref = Some(index);
                self.refs[index].extents.push(extent);
                continue;
            }
            pending_ref = None;
            if let Some(index) = pending {
                self.refs[index].extents.push(extent);
                continue;
            }

            if rec.is_dir() {
                self.refs.push(IsoRef::new(full_path.clone(), rec.date, true));
                self.walk_directory(data, rec.extent_location, rec.data_length, &full_path, names, visited, depth + 1);
            } else {
                let mut file = IsoRef::new(full_path, rec.date, false);
                file.extents.push(extent);
                self.refs.push(file);
            }
        }
    }

    fn decode_name(data: &[u8], rec: &DirRecord, names: Names) -> String {
        if let (true, Some(susp_offset)) = (names.has_rr, names.susp_offset) {
            if let Some(name) = get_name_rr(data, rec.system_use, susp_offset) {
                if !name.is_empty() {
                    return name;
                }
            }
        }
        let file_id = &data[rec.file_id.0..rec.file_id.1];
        let name = match names.is_joliet {
            true => decode_utf16be(file_id).unwrap_or_else(|| decode_latin1(file_id)),
            false => decode_latin1(file_id),
        };
        let name = strip_revision(&name);
        name.strip_suffix('.').unwrap_or(name).to_string()
    }

    /// Reads the directory tree of the given file system and returns whether the image contains
    /// it. The tree remains unchanged when the image has no volume descriptor for it, and Rock
    /// Ridge falls back to plain ISO 9660 names when the primary volume lacks its extensions.
    pub fn select_filesystem(&mut self, data: &[u8], fs: FileSystemType) -> bool {
        let vd = if fs == FileSystemType::Joliet { &self.joliet_vd } else { &self.primary_vd };
        let Some(vd) = vd.clone() else {
            return false;
        };
        if fs == self.filesystem_type {
            return true;
        }
        match fs {
            FileSystemType::Joliet => self.read_directory_tree(data, &vd, true),
            FileSystemType::Rr => self.read_directory_tree(data, &vd, false),
            FileSystemType::Iso => self.read_directory_tree_plain(data, &vd),
            _ => {}
        }
        fs == self.filesystem_type
    }

    fn read_directory_tree_plain(&mut self, data: &[u8], vd: &VolumeDescriptor) {
        let root = &vd.root_dir_record;
        self.filesystem_type = FileSystemType::Iso;
        self.refs.clear();
        let names = Names { is_joliet: false, has_rr: false, susp_offset: None };
        self.walk_directory(data, root.extent_location, root.data_length, "", names, &mut HashSet::new(), 0);
    }

    /// Reads the entry for the root directory itself from the directory. The copy of the root
    /// directory record in the volume descriptor has 34 bytes and lacks the system use area,
    /// which the first entry of the directory has.
    fn read_root_dot_entry(data: &[u8], root: &DirRecord) -> Option<DirRecord> {
        let dir_pos = root.extent_location as usize * BLOCK_SIZE;
        let rec_len = *data.get(dir_pos)? as usize;
        if rec_len < RECORD_SIZE || dir_pos + rec_len > data.len() {
            return None;
        }
        DirRecord::parse(data, dir_pos, rec_len)
    }

    fn extract_boot_images(&mut self, data: &[u8]) {
        let catalog_pos = self.boot_catalog_location as usize * BLOCK_SIZE;
        if catalog_pos + 2048 > data.len() {
            return;
        }
        let Some(catalog) = BootCatalog::parse(&data[catalog_pos..catalog_pos + 2048]) else {
            return;
        };
        let existing_extents: HashSet<u32> =
            self.refs.iter().flat_map(|file| file.extents.iter().map(|(block, _)| *block)).collect();
        for entry in &catalog.entries {
            if !entry.is_bootable || existing_extents.contains(&entry.load_rba) {
                continue;
            }
            let img_pos = entry.load_rba as usize * BLOCK_SIZE;
            if img_pos >= data.len() {
                continue;
            }
            let img_size = entry.image_size().min(data.len() - img_pos);
            if img_size == 0 {
                continue;
            }
            match parse_fat_image(&data[img_pos..img_pos + img_size]) {
                Some(files) => {
                    for (path, date, content) in files {
                        let mut file = IsoRef::new(path, date, false);
                        file.inline = Some(content);
                        self.refs.push(file);
                    }
                }
                None => {
                    let mut file = IsoRef::new(entry.name.clone(), None, false);
                    file.extents.push((entry.load_rba, img_size as u32));
                    self.refs.push(file);
                }
            }
        }
    }

    /// The content of a file: its extents in sequence. An extent that starts behind the end of
    /// the image reads as zeros, and one that ends there is cut off.
    pub fn extract(&self, data: &[u8], file: &IsoRef) -> Result<Vec<u8>> {
        if let Some(inline) = &file.inline {
            return Ok(inline.clone());
        }
        let mut result = Vec::new();
        for (block, size) in &file.extents {
            let start = *block as usize * BLOCK_SIZE;
            if start >= data.len() {
                extend_zeros(&mut result, *size as usize)?;
            } else {
                result.extend_from_slice(sub(data, start, start + *size as usize));
            }
        }
        Ok(result)
    }
}
