//! FAT12, FAT16 and FAT32: a port of `refinery.lib.vhd.fat`.
//!
//! Directories are read one cluster at a time up to their end marker and files only up to
//! their size. The entries of a directory are produced lazily, like the generators of the
//! reference: an error while reading a directory leaves the entries that were listed before.

use std::collections::{HashMap, HashSet};

use crate::extract::date::DateTime;

use super::{index, le, Source, VhdError, VhdResult};

const DIR_ENTRY_SIZE: usize = 32;
const SECTOR_SIZES: [i128; 4] = [512, 1024, 2048, 4096];
const MAX_PATH: usize = 32767;
const PATH_SKIPPED: &str = "entries whose path exceeds 32767 characters were skipped with their contents";
const CHAINS_OVERLAP: &str = "directory cluster chains loop or overlap, each cluster was listed once";

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LONG_NAME: u8 = 0x0F;

const LFN_LAST_MASK: u8 = 0x40;
const LFN_INDEX_MASK: u8 = 0x3F;

const FLAG_NAME_LOWER: u8 = 0x08;
const FLAG_EXT_LOWER: u8 = 0x10;

/// A file or directory of a FAT file system. A deleted entry is read contiguously from its
/// first cluster, because the allocation table does not describe its chain anymore.
#[derive(Clone, Debug)]
pub struct FatFile {
    pub path: String,
    pub date: Option<DateTime>,
    pub size: i128,
    pub is_dir: bool,
    pub cluster: i128,
    pub btime: Option<DateTime>,
    pub mtime: Option<DateTime>,
    pub atime: Option<DateTime>,
    pub attributes: u8,
    pub deleted: bool,
}

impl FatFile {
    /// `ctime`: the same as the time of the last modification.
    pub fn ctime(&self) -> Option<DateTime> {
        self.mtime
    }
}

/// The number of days from 1970-01-01 to a date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// `_dos_datetime`; the fraction of a second is not kept, because dates are shown in seconds.
fn dos_datetime(date: i128, time: i128, centiseconds: u8) -> Option<DateTime> {
    if date == 0 {
        return None;
    }
    let day = (date & 0x1F) as u32;
    let month = ((date >> 5) & 0x0F) as u32;
    let year = 1980 + (date >> 9) as i64;
    let second = ((time & 0x1F) * 2) as u32;
    let minute = ((time >> 5) & 0x3F) as u32;
    let hour = ((time >> 11) & 0x1F) as u32;
    let result = DateTime::new(year, month, day, hour, minute, second)?;
    if centiseconds == 0 {
        return Some(result);
    }
    let seconds = days_from_civil(year, month, day) * 86400 + (hour * 3600 + minute * 60 + second) as i64;
    DateTime::from_timestamp_utc(seconds + centiseconds as i64 / 100)
}

/// Where the entries of a directory come from: the root directory of FAT12 and FAT16 is one
/// buffer, every other directory is a list of clusters that are read when they are needed.
enum Pieces {
    Buffer(Option<Vec<u8>>),
    Clusters(std::vec::IntoIter<i128>),
}

/// The state of the generator `FatVolume._entries`.
struct Entries {
    pieces: Pieces,
    piece: Vec<u8>,
    position: usize,
    lfn_parts: HashMap<u8, [u8; DIR_ENTRY_SIZE]>,
    expected: u8,
    checksum: i32,
    done: bool,
}

impl Entries {
    fn new(pieces: Pieces) -> Entries {
        Entries { pieces, piece: Vec::new(), position: 0, lfn_parts: HashMap::new(), expected: 0, checksum: -1, done: false }
    }

    /// The next record of `_records`.
    fn record<S: Source>(&mut self, volume: &FatVolume<S>) -> VhdResult<Option<[u8; DIR_ENTRY_SIZE]>> {
        loop {
            if self.position + DIR_ENTRY_SIZE <= self.piece.len() {
                let mut entry = [0u8; DIR_ENTRY_SIZE];
                entry.copy_from_slice(&self.piece[self.position..self.position + DIR_ENTRY_SIZE]);
                self.position += DIR_ENTRY_SIZE;
                return Ok(Some(entry));
            }
            self.position = 0;
            self.piece = match &mut self.pieces {
                Pieces::Buffer(buffer) => match buffer.take() {
                    Some(buffer) => buffer,
                    None => return Ok(None),
                },
                Pieces::Clusters(clusters) => match clusters.next() {
                    Some(cluster) => volume.cluster(cluster)?,
                    None => return Ok(None),
                },
            };
        }
    }

    fn next<S: Source>(&mut self, volume: &FatVolume<S>, recover: bool) -> VhdResult<Option<FatFile>> {
        if self.done {
            return Ok(None);
        }
        loop {
            let Some(entry) = self.record(volume)? else {
                self.done = true;
                return Ok(None);
            };
            let first = entry[0];
            if first == 0x00 {
                self.done = true;
                return Ok(None);
            }
            let attrib = entry[0x0B];
            if first == 0xE5 {
                self.lfn_parts.clear();
                self.expected = 0;
                if recover {
                    if let Some(recovered) = volume.recover_entry(&entry) {
                        return Ok(Some(recovered));
                    }
                }
                continue;
            }
            if attrib & 0x3F == ATTR_LONG_NAME {
                let number = first & LFN_INDEX_MASK;
                if first & LFN_LAST_MASK != 0 {
                    self.lfn_parts.clear();
                    self.expected = number;
                    self.checksum = entry[0x0D] as i32;
                }
                self.lfn_parts.insert(number, entry);
                continue;
            }
            if attrib & ATTR_VOLUME_ID != 0 {
                self.lfn_parts.clear();
                self.expected = 0;
                continue;
            }
            let name = assemble_name(&entry, &self.lfn_parts, self.expected, self.checksum);
            self.lfn_parts.clear();
            self.expected = 0;
            self.checksum = -1;
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            return Ok(Some(volume.file(&entry, name, attrib & ATTR_DIRECTORY != 0, false)));
        }
    }
}

fn assemble_name(entry: &[u8; DIR_ENTRY_SIZE], lfn_parts: &HashMap<u8, [u8; DIR_ENTRY_SIZE]>, expected: u8, checksum: i32) -> String {
    if expected != 0 && lfn_parts.len() == expected as usize && short_checksum(entry) as i32 == checksum {
        let mut raw: Vec<u8> = Vec::new();
        for number in 1..=expected {
            match lfn_parts.get(&number) {
                None => {
                    raw.clear();
                    break;
                }
                Some(part) => {
                    raw.extend_from_slice(&part[1..11]);
                    raw.extend_from_slice(&part[14..26]);
                    raw.extend_from_slice(&part[28..32]);
                }
            }
        }
        if !raw.is_empty() {
            let units: Vec<u16> = raw.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
            let mut name = String::from_utf16_lossy(&units);
            if let Some(terminator) = name.find('\0') {
                name.truncate(terminator);
            }
            if !name.is_empty() {
                return name;
            }
        }
    }
    short_name(entry)
}

fn short_checksum(entry: &[u8; DIR_ENTRY_SIZE]) -> u8 {
    let mut checksum = 0u8;
    for byte in &entry[..11] {
        checksum = ((checksum >> 1) | ((checksum & 1) << 7)).wrapping_add(*byte);
    }
    checksum
}

fn latin1(raw: &[u8]) -> String {
    let end = raw.iter().rposition(|b| *b != b' ').map_or(0, |k| k + 1);
    raw[..end].iter().map(|b| *b as char).collect()
}

fn short_name(entry: &[u8; DIR_ENTRY_SIZE]) -> String {
    let flags = entry[0x0C];
    let mut raw = [0u8; 11];
    raw.copy_from_slice(&entry[..11]);
    if raw[0] == 0x05 {
        raw[0] = 0xE5;
    }
    let mut base = latin1(&raw[..8]);
    let mut ext = latin1(&raw[8..11]);
    if flags & FLAG_NAME_LOWER != 0 {
        base = base.to_lowercase();
    }
    if flags & FLAG_EXT_LOWER != 0 {
        ext = ext.to_lowercase();
    }
    if ext.is_empty() {
        base
    } else {
        format!("{}.{}", base, ext)
    }
}

/// `FatVolume`: a FAT12, FAT16 or FAT32 volume. The width of the entries of the allocation
/// table follows from the number of clusters. Each cluster belongs to at most one directory:
/// a directory ends at the first cluster that another directory has claimed.
pub struct FatVolume<S: Source> {
    source: S,
    pub warnings: Vec<String>,
    pub bytes_per_sector: i128,
    pub sectors_per_cluster: i128,
    pub num_fats: i128,
    pub fat_size_sectors: i128,
    pub root_entries: i128,
    pub root_dir_sector: i128,
    pub data_sector: i128,
    pub root_cluster: i128,
    pub bits: u32,
    bad_cluster: i128,
    fat_offset: i128,
    fat_entries: i128,
}

impl<S: Source> FatVolume<S> {
    pub fn new(source: S) -> VhdResult<FatVolume<S>> {
        let boot = source.read(0, DIR_ENTRY_SIZE as i128 + 512)?;
        if le(&boot, 0x1FE, 0x200) != 0xAA55 {
            return Err(VhdError::Fat("missing boot sector signature".into()));
        }
        let bytes_per_sector = le(&boot, 0x0B, 0x0D);
        let sectors_per_cluster = index(&boot, 0x0D)? as i128;
        let reserved_sectors = le(&boot, 0x0E, 0x10);
        let num_fats = index(&boot, 0x10)? as i128;
        let root_entries = le(&boot, 0x11, 0x13);
        let mut total_sectors = le(&boot, 0x13, 0x15);
        let mut fat_size = le(&boot, 0x16, 0x18);
        if !SECTOR_SIZES.contains(&bytes_per_sector) {
            return Err(VhdError::Fat(format!("invalid FAT sector size {}", bytes_per_sector)));
        }
        if sectors_per_cluster == 0 || num_fats == 0 {
            return Err(VhdError::Fat("invalid FAT BIOS parameter block".into()));
        }
        if total_sectors == 0 {
            total_sectors = le(&boot, 0x20, 0x24);
        }
        if fat_size == 0 {
            fat_size = le(&boot, 0x24, 0x28);
        }
        let root_dir_sectors = (root_entries * DIR_ENTRY_SIZE as i128 + bytes_per_sector - 1) / bytes_per_sector;
        let root_dir_sector = reserved_sectors + num_fats * fat_size;
        let data_sector = root_dir_sector + root_dir_sectors;
        let root_cluster = le(&boot, 0x2C, 0x30);
        if total_sectors < data_sector {
            return Err(VhdError::Fat("FAT data region exceeds volume size".into()));
        }
        let num_clusters = (total_sectors - data_sector) / sectors_per_cluster;
        let bits = if num_clusters < 0xFF5 {
            12
        } else if num_clusters < 0xFFF5 {
            16
        } else {
            32
        };
        let bad_cluster = if bits != 32 { 0x0FFF_FFF7 & ((1i128 << bits) - 1) } else { 0x0FFF_FFF7 };
        Ok(FatVolume {
            source,
            warnings: Vec::new(),
            bytes_per_sector,
            sectors_per_cluster,
            num_fats,
            fat_size_sectors: fat_size,
            root_entries,
            root_dir_sector,
            data_sector,
            root_cluster,
            bits,
            bad_cluster,
            fat_offset: reserved_sectors * bytes_per_sector,
            fat_entries: fat_size * bytes_per_sector * 8 / bits as i128,
        })
    }

    pub fn cluster_size(&self) -> i128 {
        self.bytes_per_sector * self.sectors_per_cluster
    }

    fn is_eoc(&self, cluster: i128) -> bool {
        cluster > self.bad_cluster
    }

    fn cluster_offset(&self, cluster: i128) -> i128 {
        let sector = self.data_sector + (cluster - 2) * self.sectors_per_cluster;
        sector * self.bytes_per_sector
    }

    fn next(&self, cluster: i128) -> VhdResult<i128> {
        if self.bits == 12 {
            let pair = self.source.read(self.fat_offset + cluster * 3 / 2, 2)?;
            return Ok((le(&pair, 0, 2) >> ((cluster & 1) << 2)) & 0xFFF);
        }
        let width = self.bits as i128 / 8;
        let entry = self.source.read(self.fat_offset + cluster * width, width)?;
        Ok(le(&entry, 0, width) & 0x0FFF_FFFF)
    }

    /// Whether the chain goes on with this cluster: the condition of `_chain`.
    fn in_chain(&self, cluster: i128) -> bool {
        2 <= cluster && cluster < self.fat_entries && !self.is_eoc(cluster)
    }

    /// `_runs`: the contiguous parts of the first `size` bytes of a cluster chain, as offsets
    /// and lengths.
    fn runs(&self, cluster: i128, size: i128) -> VhdResult<Vec<(i128, i128)>> {
        let cluster_size = self.cluster_size();
        let mut size = size;
        let mut runs = Vec::new();
        let mut seen: HashSet<i128> = HashSet::new();
        let (mut lower, mut upper) = (0i128, 0i128);
        let mut remaining = -((-size).div_euclid(cluster_size));
        let mut cluster = cluster;
        while remaining > 0 && self.in_chain(cluster) {
            remaining -= 1;
            if seen.contains(&cluster) {
                break;
            }
            seen.insert(cluster);
            if cluster != upper {
                if lower < upper {
                    let length = (upper - lower) * cluster_size;
                    runs.push((self.cluster_offset(lower), length));
                    size -= length;
                }
                lower = cluster;
            }
            upper = cluster + 1;
            if remaining > 0 {
                cluster = self.next(cluster)?;
            }
        }
        if lower < upper {
            runs.push((self.cluster_offset(lower), size.min((upper - lower) * cluster_size)));
        }
        Ok(runs)
    }

    fn read_chain(&self, cluster: i128, size: i128) -> VhdResult<Vec<u8>> {
        let mut out = Vec::new();
        for (offset, length) in self.runs(cluster, size)? {
            out.extend_from_slice(&self.source.read(offset, length)?);
        }
        Ok(out)
    }

    fn read_contiguous(&self, cluster: i128, size: i128) -> VhdResult<Vec<u8>> {
        if cluster < 2 || size <= 0 {
            return Ok(Vec::new());
        }
        self.source.read(self.cluster_offset(cluster), size)
    }

    /// The contents of a file.
    pub fn extract(&self, file: &FatFile) -> VhdResult<Vec<u8>> {
        if file.deleted {
            self.read_contiguous(file.cluster, file.size)
        } else {
            self.read_chain(file.cluster, file.size)
        }
    }

    fn warn(&mut self, warning: &str) {
        if !self.warnings.iter().any(|known| known == warning) {
            self.warnings.push(warning.to_string());
        }
    }

    fn cluster(&self, cluster: i128) -> VhdResult<Vec<u8>> {
        self.source.read(self.cluster_offset(cluster), self.cluster_size())
    }

    /// `_directory`: the clusters of a directory, up to the cluster with its end marker.
    fn directory(&mut self, cluster: i128, seen: &mut HashSet<i128>) -> VhdResult<Pieces> {
        let mut clusters = Vec::new();
        let mut cluster = cluster;
        while self.in_chain(cluster) {
            if seen.contains(&cluster) {
                self.warn(CHAINS_OVERLAP);
                break;
            }
            seen.insert(cluster);
            clusters.push(cluster);
            let content = self.cluster(cluster)?;
            if content.chunks_exact(DIR_ENTRY_SIZE).any(|record| record[0] == 0) {
                break;
            }
            cluster = self.next(cluster)?;
        }
        Ok(Pieces::Clusters(clusters.into_iter()))
    }

    /// Adds the files and directories of the volume to `files`, each with its full path. When
    /// this fails, the entries that were listed before the failure remain.
    pub fn files(&mut self, recover: bool, files: &mut Vec<FatFile>) -> VhdResult<()> {
        let mut seen: HashSet<i128> = HashSet::new();
        let root = if self.bits == 32 {
            self.directory(self.root_cluster, &mut seen)?
        } else {
            let root_offset = self.root_dir_sector * self.bytes_per_sector;
            Pieces::Buffer(Some(self.source.read(root_offset, self.root_entries * DIR_ENTRY_SIZE as i128)?))
        };
        // The path of the directory, and its length in characters.
        let mut directory = String::new();
        let mut directory_chars;
        let mut stack: Vec<(Entries, usize, usize)> = vec![(Entries::new(root), 0, 0)];
        while let Some((entries, length, chars)) = stack.last_mut() {
            directory.truncate(*length);
            directory_chars = *chars;
            let mut descend = None;
            loop {
                let Some(mut file) = entries.next(self, recover)? else {
                    break;
                };
                if directory_chars + file.path.chars().count() > MAX_PATH {
                    if !self.warnings.iter().any(|known| known == PATH_SKIPPED) {
                        self.warnings.push(PATH_SKIPPED.to_string());
                    }
                    continue;
                }
                file.path = format!("{}{}", directory, file.path);
                let enter = file.is_dir && file.cluster >= 2;
                if enter {
                    descend = Some((file.path.clone(), file.cluster));
                }
                files.push(file);
                if enter {
                    break;
                }
            }
            match descend {
                None => {
                    stack.pop();
                }
                Some((path, cluster)) => {
                    directory = format!("{}/", path);
                    directory_chars = directory.chars().count();
                    let table = self.directory(cluster, &mut seen)?;
                    stack.push((Entries::new(table), directory.len(), directory_chars));
                }
            }
        }
        Ok(())
    }

    fn entry_cluster(&self, entry: &[u8; DIR_ENTRY_SIZE]) -> i128 {
        let mut cluster = le(entry, 0x1A, 0x1C);
        if self.bits > 16 {
            cluster |= le(entry, 0x14, 0x16) << 16;
        }
        cluster
    }

    fn file(&self, entry: &[u8; DIR_ENTRY_SIZE], name: String, is_dir: bool, deleted: bool) -> FatFile {
        let modified = dos_datetime(le(entry, 0x18, 0x1A), le(entry, 0x16, 0x18), 0);
        let created = dos_datetime(le(entry, 0x10, 0x12), le(entry, 0x0E, 0x10), entry[0x0D]);
        let accessed = dos_datetime(le(entry, 0x12, 0x14), 0, 0);
        FatFile {
            path: name,
            date: modified,
            size: le(entry, 0x1C, 0x20),
            is_dir,
            cluster: self.entry_cluster(entry),
            btime: created,
            mtime: modified,
            atime: accessed,
            attributes: entry[0x0B],
            deleted,
        }
    }

    fn recover_entry(&self, entry: &[u8; DIR_ENTRY_SIZE]) -> Option<FatFile> {
        let attrib = entry[0x0B];
        if attrib & 0x3F == ATTR_LONG_NAME || attrib & ATTR_VOLUME_ID != 0 {
            return None;
        }
        if attrib & ATTR_DIRECTORY != 0 {
            return None;
        }
        let name = short_name(entry);
        if name.is_empty() || name == "." || name == ".." {
            return None;
        }
        let mut chars = name.chars();
        chars.next();
        let name = format!("_{}", chars.as_str());
        Some(self.file(entry, name, false, true))
    }
}

/// Whether the start of a volume looks like a FAT boot sector.
pub fn is_fat(data: &[u8]) -> bool {
    if data.len() < 512 {
        return false;
    }
    if le(data, 0x1FE, 0x200) != 0xAA55 {
        return false;
    }
    SECTOR_SIZES.contains(&le(data, 0x0B, 0x0D)) && data[0x0D] != 0
}
