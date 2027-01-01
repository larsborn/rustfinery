//! NTFS: a port of `refinery.lib.vhd.ntfs`.
//!
//! The Master File Table is located through the boot sector and read as a file; each of its
//! records is parsed after the fixups of its update sequence array were applied. The data of
//! a file is the unnamed data attribute of its record, resident or given by data runs, which
//! can be sparse or LZNT1 compressed. Paths follow the parent references of the file names.
//! Alternate data streams, attribute lists, security descriptors and reparse points are not
//! read.

use std::collections::{HashMap, HashSet};

use crate::extract::date::DateTime;

use super::{le, le_bytes, log2, shl, slice, zeros, Source, VhdError, VhdResult, MAX_ALLOCATION};

const FILE_MAGIC: &[u8] = b"FILE";

const ATTR_STANDARD_INFO: i128 = 0x10;
const ATTR_FILE_NAME: i128 = 0x30;
const ATTR_DATA: i128 = 0x80;
const ATTR_END: i128 = 0xFFFF_FFFF;

const FILE_NAME_DOS: u8 = 2;

const FLAG_IN_USE: i128 = 0x0001;
const FLAG_DIRECTORY: i128 = 0x0002;

const RECORD_ROOT: i128 = 5;
const NUM_SYSTEM_RECORDS: i128 = 16;

const EMPTY_EXTENT: i128 = -1;

/// The largest compression unit, as a power of two of clusters, that is read. The reference
/// builds a list with one item for every cluster of each unit, see bugs/archives2.md.
const MAX_COMPRESSION_UNIT: u8 = 20;

/// A time stamp of NTFS that `refinery.lib.dt.filetime` can represent: the microseconds
/// since the start of the year 1601, in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileTime(pub i64);

/// The microseconds from the start of the year 1601 to the end of the year 9999.
const FILETIME_END: i128 = 3_067_671 * 86_400 * 1_000_000;

/// The seconds from the start of the year 1601 to the start of the year 1970.
const FILETIME_EPOCH: i64 = 11_644_473_600;

impl FileTime {
    /// `filetime`: `None` for zero and for a value after the year 9999.
    pub fn new(value: u128) -> Option<FileTime> {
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
        let date = DateTime::from_timestamp_utc(self.0.div_euclid(1_000_000) - FILETIME_EPOCH);
        match date {
            Some(date) => format!("{}+00:00", date.isoformat()),
            None => String::new(),
        }
    }
}

fn filetime(data: &[u8], start: i128) -> Option<FileTime> {
    FileTime::new(le_bytes(slice(data, start, start + 8)))
}

#[derive(Clone, Debug, Default)]
struct Attr {
    kind: i128,
    name: String,
    non_resident: bool,
    data: Vec<u8>,
    compression_unit: u8,
    low_vcn: i128,
    allocated_size: i128,
    real_size: i128,
    initialized_size: i128,
}

#[derive(Clone, Debug)]
struct FileName {
    parent: i128,
    name: String,
    name_type: u8,
    created: Option<FileTime>,
    modified: Option<FileTime>,
    changed: Option<FileTime>,
    accessed: Option<FileTime>,
}

#[derive(Clone, Debug)]
struct Record {
    index: i128,
    in_use: bool,
    is_dir: bool,
    file_names: Vec<FileName>,
    data_attrs: Vec<Attr>,
    date: Option<FileTime>,
    created: Option<FileTime>,
    changed: Option<FileTime>,
    accessed: Option<FileTime>,
    attributes: i128,
}

/// A file or directory of an NTFS volume. The times and attributes are those of
/// `$STANDARD_INFORMATION`; the times with the prefix `fn_` are those of `$FILE_NAME`.
#[derive(Clone, Debug)]
pub struct NtfsFile {
    pub path: String,
    pub date: Option<FileTime>,
    pub size: i128,
    pub is_dir: bool,
    pub record: i128,
    pub allocated: i128,
    pub attributes: i128,
    pub btime: Option<FileTime>,
    pub mtime: Option<FileTime>,
    pub atime: Option<FileTime>,
    pub ctime: Option<FileTime>,
    pub fn_btime: Option<FileTime>,
    pub fn_mtime: Option<FileTime>,
    pub fn_atime: Option<FileTime>,
    pub fn_ctime: Option<FileTime>,
    pub deleted: bool,
}

/// `bytes.decode('utf-16le', 'replace')`
fn utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let mut text = String::from_utf16_lossy(&units);
    if data.len() % 2 != 0 {
        text.push('\u{FFFD}');
    }
    text
}

/// `NtfsVolume`: an NTFS volume.
pub struct NtfsVolume<S: Source> {
    source: S,
    pub warnings: Vec<String>,
    sector_size_log: i128,
    cluster_size_log: i128,
    pub num_sectors: i128,
    pub num_clusters: i128,
    pub mft_cluster: i128,
    /// The size of a record of the MFT; a size above `2**100` is stored as `2**100`, which
    /// no record reaches either.
    record_size: i128,
    cluster_size: i128,
    records: Vec<Option<Record>>,
}

impl<S: Source> NtfsVolume<S> {
    pub fn new(source: S) -> VhdResult<NtfsVolume<S>> {
        let boot = source.read(0, 512)?;
        if slice(&boot, 3, 11) != b"NTFS    " {
            return Err(VhdError::Ntfs("missing NTFS boot sector signature".into()));
        }
        let bytes_per_sector = le(&boot, 0x0B, 0x0D);
        let sectors_per_cluster = super::index(&boot, 0x0D)? as i128;
        if bytes_per_sector == 0 || sectors_per_cluster == 0 {
            return Err(VhdError::Ntfs("invalid NTFS BIOS parameter block".into()));
        }
        let sector_size_log = log2(bytes_per_sector);
        let cluster_size_log = sector_size_log + log2(sectors_per_cluster);
        let num_sectors = le(&boot, 0x28, 0x30);
        let num_clusters = num_sectors >> log2(sectors_per_cluster);
        let mft_cluster = le(&boot, 0x30, 0x38);
        let descriptor = slice(&boot, 0x40, 0x44);
        // `int.from_bytes(..., signed=True)` of up to four bytes.
        let mut record_descriptor = le_bytes(descriptor) as i128;
        if descriptor.last().is_some_and(|byte| byte & 0x80 != 0) {
            record_descriptor -= 1i128 << (8 * descriptor.len());
        }
        let record_size_log = if 0 < record_descriptor && record_descriptor < 0x80 {
            log2(record_descriptor) + cluster_size_log
        } else {
            0x100 - (record_descriptor & 0xFF)
        };
        let mut volume = NtfsVolume {
            source,
            warnings: Vec::new(),
            sector_size_log,
            cluster_size_log,
            num_sectors,
            num_clusters,
            mft_cluster,
            record_size: 1i128 << record_size_log.min(100),
            cluster_size: 1i128 << cluster_size_log,
            records: Vec::new(),
        };
        volume.load_mft()?;
        Ok(volume)
    }

    fn read_clusters(&self, cluster: i128, count: i128) -> VhdResult<Vec<u8>> {
        self.source.read(shl(cluster, self.cluster_size_log), shl(count, self.cluster_size_log))
    }

    fn load_mft(&mut self) -> VhdResult<()> {
        let first = self.read_clusters(self.mft_cluster, (self.record_size >> self.cluster_size_log).max(1))?;
        let Some(record) = self.parse_record(slice(&first, 0, self.record_size), 0) else {
            return Err(VhdError::Ntfs("failed to parse the $MFT record".into()));
        };
        let Some(data) = Self::find_unnamed_data(&record) else {
            return Err(VhdError::Ntfs("the $MFT record has no data attribute".into()));
        };
        if !self.stores(data.real_size)? {
            return Err(VhdError::Ntfs("the $MFT is larger than the data stored for the volume".into()));
        }
        let mft = self.read_attr_data(data, &[])?;
        let size = self.record_size as usize;
        let count = mft.len() / size;
        let mut records = Vec::with_capacity(count);
        for position in 0..count {
            records.push(self.parse_record(&mft[position * size..(position + 1) * size], position as i128));
        }
        self.records = records;
        Ok(())
    }

    /// Whether the container stores at least `size` bytes for the volume.
    fn stores(&self, size: i128) -> VhdResult<bool> {
        let mut size = size;
        self.source.stored(0, self.source.size(), &mut |lower, upper| {
            size -= upper - lower;
            size > 0
        })?;
        Ok(size <= 0)
    }

    fn apply_fixups(&self, record: &mut Vec<u8>) -> bool {
        let usa_offset = le(record, 0x04, 0x06);
        let usa_count = le(record, 0x06, 0x08);
        if usa_count == 0 {
            return false;
        }
        let usn = slice(record, usa_offset, usa_offset + 2).to_vec();
        for position in 1..usa_count {
            let tail = (position << self.sector_size_log) - 2;
            if tail + 2 > record.len() as i128 {
                return false;
            }
            let tail = tail as usize;
            if record[tail..tail + 2] != usn[..] {
                return false;
            }
            let source = usa_offset + position * 2;
            // An assignment to a slice: a replacement that is shorter than two bytes makes
            // the record shorter.
            let replacement = slice(record, source, source + 2).to_vec();
            record.splice(tail..tail + 2, replacement);
        }
        true
    }

    fn parse_record(&self, raw: &[u8], position: i128) -> Option<Record> {
        let mut record = raw.to_vec();
        if (record.len() as i128) < self.record_size || !record.starts_with(FILE_MAGIC) {
            return None;
        }
        if !self.apply_fixups(&mut record) {
            return None;
        }
        let record = &record[..];
        let flags = le(record, 0x16, 0x18);
        let attr_offset = le(record, 0x14, 0x16);
        let bytes_in_use = le(record, 0x18, 0x1C);
        let limit = bytes_in_use.min(record.len() as i128);

        let mut parsed = Record {
            index: position,
            in_use: flags & FLAG_IN_USE != 0,
            is_dir: flags & FLAG_DIRECTORY != 0,
            file_names: Vec::new(),
            data_attrs: Vec::new(),
            date: None,
            created: None,
            changed: None,
            accessed: None,
            attributes: 0,
        };

        let mut position = attr_offset;
        while position + 4 <= limit {
            if le(record, position, position + 4) == ATTR_END {
                break;
            }
            let Some((attr, length)) = Self::parse_attr(record, position, limit) else {
                break;
            };
            position += length;
            if attr.kind == ATTR_FILE_NAME {
                if let Some(name) = Self::parse_file_name(&attr.data) {
                    parsed.file_names.push(name);
                }
            } else if attr.kind == ATTR_STANDARD_INFO {
                if attr.data.len() >= 0x24 {
                    parsed.created = filetime(&attr.data, 0x00);
                    parsed.date = filetime(&attr.data, 0x08);
                    parsed.changed = filetime(&attr.data, 0x10);
                    parsed.accessed = filetime(&attr.data, 0x18);
                    parsed.attributes = le(&attr.data, 0x20, 0x24);
                } else if attr.data.len() >= 8 {
                    parsed.date = filetime(&attr.data, 0x08);
                }
            } else if attr.kind == ATTR_DATA {
                parsed.data_attrs.push(attr);
            }
        }
        Some(parsed)
    }

    fn parse_attr(record: &[u8], offset: i128, limit: i128) -> Option<(Attr, i128)> {
        if offset + 0x18 > limit {
            return None;
        }
        let kind = le(record, offset, offset + 4);
        let length = le(record, offset + 4, offset + 8);
        if length == 0 || length & 7 != 0 || offset + length > limit {
            return None;
        }
        let at = |position: i128| record[(offset + position) as usize];
        let non_resident = at(8) != 0;
        let name_length = at(9) as i128;
        let name_offset = le(record, offset + 0x0A, offset + 0x0C);
        let mut name = String::new();
        if name_length != 0 {
            let start = offset + name_offset;
            name = utf16(slice(record, start, start + name_length * 2));
        }
        if non_resident {
            if length < 0x40 {
                return None;
            }
            let data_offset = le(record, offset + 0x20, offset + 0x22);
            let attr = Attr {
                kind,
                name,
                non_resident: true,
                data: slice(record, offset + data_offset, offset + length).to_vec(),
                compression_unit: at(0x22),
                low_vcn: le(record, offset + 0x10, offset + 0x18),
                allocated_size: le(record, offset + 0x28, offset + 0x30),
                real_size: le(record, offset + 0x30, offset + 0x38),
                initialized_size: le(record, offset + 0x38, offset + 0x40),
            };
            Some((attr, length))
        } else {
            let data_size = le(record, offset + 0x10, offset + 0x14);
            let data_offset = le(record, offset + 0x14, offset + 0x16);
            if data_offset + data_size > length {
                return None;
            }
            let data = slice(record, offset + data_offset, offset + data_offset + data_size).to_vec();
            Some((Attr { kind, name, non_resident: false, data, ..Attr::default() }, length))
        }
    }

    fn parse_file_name(data: &[u8]) -> Option<FileName> {
        if data.len() < 0x42 {
            return None;
        }
        let name_length = data[0x40] as usize;
        let name_type = data[0x41];
        if 0x42 + name_length * 2 > data.len() {
            return None;
        }
        Some(FileName {
            parent: le(data, 0, 6),
            name: utf16(&data[0x42..0x42 + name_length * 2]),
            name_type,
            created: filetime(data, 0x08),
            modified: filetime(data, 0x10),
            changed: filetime(data, 0x18),
            accessed: filetime(data, 0x20),
        })
    }

    fn find_unnamed_data(record: &Record) -> Option<&Attr> {
        record.data_attrs.iter().find(|attr| attr.name.is_empty())
    }

    /// `_read_attr_data`: the data of an attribute; `extra` are the attributes whose data
    /// runs continue it.
    fn read_attr_data(&self, attr: &Attr, extra: &[&Attr]) -> VhdResult<Vec<u8>> {
        if !attr.non_resident {
            return Ok(attr.data.clone());
        }
        let mut attrs: Vec<&Attr> = vec![attr];
        for other in extra {
            if !attrs.iter().any(|known| std::ptr::eq(*known, *other)) {
                attrs.push(other);
            }
        }
        attrs.sort_by_key(|a| a.low_vcn);
        let extents = Self::parse_extents(&attrs);
        self.read_extents(&extents, attr)
    }

    /// The data runs as virtual cluster, logical cluster and length.
    fn parse_extents(attrs: &[&Attr]) -> Vec<(i128, i128, i128)> {
        let mut extents = Vec::new();
        for attr in attrs {
            let mut vcn = attr.low_vcn;
            let mut lcn = 0i128;
            let data = &attr.data[..];
            let mut position = 0usize;
            while position < data.len() {
                let header = data[position];
                position += 1;
                if header == 0 {
                    break;
                }
                let run_len = (header & 0x0F) as usize;
                let run_off = (header >> 4) as usize;
                if run_len == 0 || position + run_len > data.len() {
                    break;
                }
                let length = le_bytes(&data[position..position + run_len]) as i128;
                position += run_len;
                if run_off == 0 {
                    extents.push((vcn, EMPTY_EXTENT, length));
                    vcn = vcn.saturating_add(length);
                    continue;
                }
                if position + run_off > data.len() {
                    break;
                }
                let field = &data[position..position + run_off];
                let mut delta = le_bytes(field) as i128;
                if field[run_off - 1] & 0x80 != 0 {
                    delta -= 1i128 << (8 * run_off);
                }
                position += run_off;
                lcn = lcn.saturating_add(delta);
                extents.push((vcn, lcn, length));
                vcn = vcn.saturating_add(length);
            }
        }
        extents
    }

    /// Cuts the data to the size of the attribute, fills it up with zero bytes, and clears
    /// what is not initialized.
    fn finish(out: &mut Vec<u8>, attr: &Attr) -> VhdResult<()> {
        if attr.real_size > MAX_ALLOCATION {
            return Err(VhdError::Memory);
        }
        out.resize(attr.real_size as usize, 0);
        if attr.initialized_size < attr.real_size {
            out[attr.initialized_size as usize..].fill(0);
        }
        Ok(())
    }

    fn read_extents(&self, extents: &[(i128, i128, i128)], attr: &Attr) -> VhdResult<Vec<u8>> {
        if attr.compression_unit != 0 {
            return self.read_compressed(extents, attr);
        }
        let mut out: Vec<u8> = Vec::new();
        for (_, lcn, length) in extents {
            let size = shl(*length, self.cluster_size_log).min(attr.real_size - out.len() as i128);
            if size <= 0 {
                break;
            }
            if *lcn == EMPTY_EXTENT {
                out.extend_from_slice(&zeros(size)?);
            } else {
                let count = (size + self.cluster_size - 1) >> self.cluster_size_log;
                out.extend_from_slice(&self.read_clusters(*lcn, count)?);
            }
        }
        Self::finish(&mut out, attr)?;
        Ok(out)
    }

    fn read_compressed(&self, extents: &[(i128, i128, i128)], attr: &Attr) -> VhdResult<Vec<u8>> {
        let total_clusters = (attr.real_size + self.cluster_size - 1) >> self.cluster_size_log;
        let mut out: Vec<u8> = Vec::new();
        if total_clusters > 0 {
            if attr.compression_unit > MAX_COMPRESSION_UNIT {
                return Err(VhdError::Memory);
            }
            let unit = 1i128 << attr.compression_unit;
            let limit = -((-total_clusters).div_euclid(unit)) * unit;
            // The reference fills a dictionary with every cluster of every run; a later run
            // replaces the clusters of an earlier one.
            let ranges: Vec<(i128, i128, i128)> = extents
                .iter()
                .filter(|(_, lcn, _)| *lcn != EMPTY_EXTENT)
                .map(|(vcn, lcn, length)| (*vcn, *lcn, (*length).min(limit.saturating_sub(*vcn)).max(0)))
                .filter(|(_, _, count)| *count > 0)
                .collect();
            let lookup = |vcn: i128| -> Option<i128> {
                ranges.iter().rev().find(|(start, _, count)| *start <= vcn && vcn - *start < *count).map(|(start, lcn, _)| lcn.saturating_add(vcn - start))
            };
            let unit_size = shl(unit, self.cluster_size_log);
            let mut vcn = 0i128;
            while vcn < total_clusters {
                if out.len() as i128 > MAX_ALLOCATION {
                    return Err(VhdError::Memory);
                }
                let block: Vec<Option<i128>> = (0..unit).map(|k| lookup(vcn + k)).collect();
                if block.iter().all(|c| c.is_none()) {
                    out.extend_from_slice(&zeros(unit_size)?);
                } else if block.iter().all(|c| c.is_some()) {
                    for cluster in block.iter().flatten() {
                        out.extend_from_slice(&self.read_clusters(*cluster, 1)?);
                    }
                } else {
                    let mut compressed = Vec::new();
                    for cluster in &block {
                        let Some(cluster) = cluster else {
                            break;
                        };
                        compressed.extend_from_slice(&self.read_clusters(*cluster, 1)?);
                    }
                    out.extend_from_slice(&lznt1_decompress(&compressed, unit_size));
                }
                vcn += unit;
            }
        }
        Self::finish(&mut out, attr)?;
        Ok(out)
    }

    /// The contents of the file with the given record: its unnamed data attributes.
    pub fn extract(&self, record: i128) -> VhdResult<Vec<u8>> {
        let Some(Some(record)) = usize::try_from(record).ok().and_then(|k| self.records.get(k)) else {
            return Ok(Vec::new());
        };
        let attrs: Vec<&Attr> = record.data_attrs.iter().filter(|attr| attr.name.is_empty()).collect();
        if attrs.is_empty() {
            return Ok(Vec::new());
        }
        let primary = attrs.iter().find(|a| a.low_vcn == 0).unwrap_or(&attrs[0]);
        self.read_attr_data(primary, &attrs)
    }

    /// The files and directories of the volume that are not system files, each with its full
    /// path; with `recover`, also the files of records that are not in use.
    pub fn files(&self, recover: bool) -> Vec<NtfsFile> {
        let mut files = Vec::new();
        let mut order: Vec<i128> = Vec::new();
        let mut names: HashMap<i128, &FileName> = HashMap::new();
        for record in self.records.iter().flatten() {
            if !record.in_use || record.index < NUM_SYSTEM_RECORDS {
                continue;
            }
            if let Some(chosen) = Self::select_name(record) {
                names.insert(record.index, chosen);
                order.push(record.index);
            }
        }
        for position in &order {
            let Some(record) = &self.records[*position as usize] else {
                continue;
            };
            let Some(path) = Self::build_path(*position, &names, None) else {
                continue;
            };
            files.push(Self::make_file(record, names[position], path, false));
        }
        if recover {
            for record in self.records.iter().flatten() {
                if record.in_use || record.index < NUM_SYSTEM_RECORDS {
                    continue;
                }
                if Self::find_unnamed_data(record).is_none() {
                    continue;
                }
                let Some(chosen) = Self::select_name(record) else {
                    continue;
                };
                let path = Self::build_path(record.index, &names, Some(chosen)).unwrap_or_else(|| format!("?/{}", chosen.name));
                files.push(Self::make_file(record, chosen, path, true));
            }
        }
        files
    }

    fn make_file(record: &Record, chosen: &FileName, path: String, deleted: bool) -> NtfsFile {
        let data = Self::find_unnamed_data(record);
        NtfsFile {
            path,
            date: record.date,
            size: match data {
                None => 0,
                Some(attr) if attr.non_resident => attr.real_size,
                Some(attr) => attr.data.len() as i128,
            },
            is_dir: record.is_dir,
            record: record.index,
            allocated: match data {
                Some(attr) if attr.non_resident => attr.allocated_size,
                _ => 0,
            },
            attributes: record.attributes,
            btime: record.created,
            mtime: record.date,
            ctime: record.changed,
            atime: record.accessed,
            fn_btime: chosen.created,
            fn_mtime: chosen.modified,
            fn_ctime: chosen.changed,
            fn_atime: chosen.accessed,
            deleted,
        }
    }

    fn select_name(record: &Record) -> Option<&FileName> {
        let mut chosen: Option<&FileName> = None;
        for name in &record.file_names {
            if name.name_type == FILE_NAME_DOS {
                continue;
            }
            if chosen.is_none_or(|c| name.name_type >= c.name_type) {
                chosen = Some(name);
            }
        }
        chosen.or(record.file_names.first())
    }

    fn build_path(position: i128, names: &HashMap<i128, &FileName>, start: Option<&FileName>) -> Option<String> {
        let mut parts: Vec<&str> = Vec::new();
        let mut current = position;
        let mut seen: HashSet<i128> = HashSet::new();
        let join = |parts: &[&str], unknown: bool| -> String {
            let mut path: Vec<&str> = if unknown { vec!["?"] } else { Vec::new() };
            path.extend(parts.iter().rev());
            path.join("/")
        };
        if let Some(start) = start {
            parts.push(&start.name);
            let parent = start.parent;
            if parent == RECORD_ROOT || parent == current {
                return Some(start.name.clone());
            }
            if parent < NUM_SYSTEM_RECORDS {
                return Some(format!("?/{}", start.name));
            }
            current = parent;
        }
        loop {
            if !seen.insert(current) {
                return None;
            }
            let Some(name) = names.get(&current) else {
                if !parts.is_empty() {
                    return Some(join(&parts, true));
                }
                return None;
            };
            parts.push(&name.name);
            let parent = name.parent;
            if parent == RECORD_ROOT || parent == current {
                break;
            }
            if parent < NUM_SYSTEM_RECORDS {
                return None;
            }
            current = parent;
        }
        Some(join(&parts, false))
    }
}

/// `_lznt1_decompress`: the decompression of the reference for one compression unit. It stops
/// without an error where the data is damaged.
fn lznt1_decompress(src: &[u8], out_limit: i128) -> Vec<u8> {
    let mut dest: Vec<u8> = Vec::new();
    let mut position = 0usize;
    while position + 2 <= src.len() {
        let header = u16::from_le_bytes([src[position], src[position + 1]]);
        if header == 0 {
            break;
        }
        position += 2;
        let block_size = (header & 0x0FFF) as usize + 1;
        if position + block_size > src.len() {
            break;
        }
        let block = &src[position..position + block_size];
        position += block_size;
        if header & 0x8000 == 0 {
            dest.extend_from_slice(block);
            continue;
        }
        dest.extend_from_slice(&lznt1_block(block));
        if dest.len() as i128 >= out_limit {
            break;
        }
    }
    dest
}

fn lznt1_block(block: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut position = 0usize;
    while position < block.len() {
        let flags = block[position];
        position += 1;
        for bit in 0..8 {
            if position >= block.len() {
                break;
            }
            if (flags >> bit) & 1 == 0 {
                out.push(block[position]);
                position += 1;
                continue;
            }
            if position + 2 > block.len() {
                return out;
            }
            let token = u16::from_le_bytes([block[position], block[position + 1]]) as usize;
            position += 2;
            let current = out.len();
            if current == 0 {
                return out;
            }
            let mut distance_bits = 4;
            while (current - 1) >> distance_bits != 0 {
                distance_bits += 1;
            }
            let length_mask = 0xFFFFusize >> distance_bits;
            let length = (token & length_mask) + 3;
            let distance = (token >> (16 - distance_bits)) + 1;
            if distance > current {
                return out;
            }
            let start = current - distance;
            for offset in 0..length {
                out.push(out[start + offset]);
            }
        }
    }
    out
}

/// Whether the start of a volume looks like an NTFS boot sector.
pub fn is_ntfs(data: &[u8]) -> bool {
    if data.len() < 512 {
        return false;
    }
    if le(data, 0x1FE, 0x200) != 0xAA55 {
        return false;
    }
    &data[3..11] == b"NTFS    "
}
