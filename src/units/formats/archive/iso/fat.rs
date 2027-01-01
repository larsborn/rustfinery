//! FAT12 and FAT16 images of El Torito boot entries: a port of `_parse_fat_image` and
//! `_walk_fat_directory` in `refinery.lib.iso.iso9660`.

use std::collections::HashSet;

use crate::extract::date::DateTime;

use super::sub;

/// A file of a FAT image: its path, its date, and its content.
pub type FatFile = (String, Option<String>, Vec<u8>);

fn u16le(data: &[u8], offset: usize) -> usize {
    u16::from_le_bytes([data[offset], data[offset + 1]]) as usize
}

fn u32le(data: &[u8], offset: usize) -> usize {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]]) as usize
}

/// The date of a directory entry; it has no time zone.
fn fat_datetime(entry: &[u8]) -> Option<String> {
    let time = u16le(entry, 22) as u32;
    let date = u16le(entry, 24) as u32;
    if date == 0 {
        return None;
    }
    DateTime::new(
        (((date >> 9) & 0x7F) + 1980) as i64,
        (date >> 5) & 0xF,
        date & 0x1F,
        (time >> 11) & 0x1F,
        (time >> 5) & 0x3F,
        (time & 0x1F) * 2,
    )
    .map(|date| date.isoformat())
}

struct Volume<'a> {
    data: &'a [u8],
    fat: &'a [u8],
    is_fat16: bool,
    end_mark: usize,
    data_offset: usize,
    cluster_bytes: usize,
}

impl Volume<'_> {
    fn next_cluster(&self, c: usize) -> usize {
        if self.is_fat16 {
            let off = c * 2;
            if off + 2 > self.fat.len() {
                return 0xFFFF;
            }
            return u16le(self.fat, off);
        }
        let off = c * 3 / 2;
        if off + 2 > self.fat.len() {
            return 0xFFF;
        }
        let val = u16le(self.fat, off);
        if c % 2 == 0 {
            val & 0xFFF
        } else {
            val >> 4
        }
    }

    /// Reads the cluster chain of a file or directory from its first cluster and its size.
    fn extract_chain(&self, start: usize, size: usize) -> Vec<u8> {
        let mut result = Vec::new();
        let mut remaining = size;
        let mut chain: HashSet<usize> = HashSet::new();
        let mut c = start;
        while c >= 2 && c < self.end_mark && remaining > 0 && !chain.contains(&c) {
            chain.insert(c);
            let cluster_off = self.data_offset + (c - 2) * self.cluster_bytes;
            let chunk = self.cluster_bytes.min(remaining);
            if cluster_off + chunk > self.data.len() {
                break;
            }
            result.extend_from_slice(&self.data[cluster_off..cluster_off + chunk]);
            remaining -= chunk;
            c = self.next_cluster(c);
        }
        result.truncate(size);
        result
    }

    /// Lists every file in the given directory and in its subdirectories, each subdirectory in
    /// place of its entry. A subdirectory whose first cluster is in `walked` was listed already
    /// and is skipped.
    fn walk(&self, dir_data: &[u8], prefix: &str, depth: usize, walked: &mut HashSet<usize>, files: &mut Vec<FatFile>) {
        if depth > 16 {
            return;
        }
        let mut i = 0;
        while i + 31 < dir_data.len() {
            let entry = sub(dir_data, i, i + 32);
            i += 32;
            if entry[0] == 0 {
                break;
            }
            if entry[0] == 0xE5 {
                continue;
            }
            let attr = entry[11];
            if attr == 0x0F || attr & 0x08 != 0 {
                continue;
            }
            let raw_name = trim_spaces(&entry[0..8]);
            let raw_ext = trim_spaces(&entry[8..11]);
            if !raw_name.is_ascii() || !raw_ext.is_ascii() {
                continue;
            }
            let mut fname: String = raw_name.iter().map(|b| *b as char).collect();
            if !raw_ext.is_empty() {
                fname.push('.');
                fname.extend(raw_ext.iter().map(|b| *b as char));
            }
            let fname = fname.to_ascii_lowercase();
            let cluster = u16le(entry, 26);
            let size = u32le(entry, 28);
            let date = fat_datetime(entry);
            let full_path = if prefix.is_empty() { fname.clone() } else { format!("{}/{}", prefix, fname) };
            if attr & 0x10 != 0 {
                if fname == "." || fname == ".." || walked.contains(&cluster) {
                    continue;
                }
                walked.insert(cluster);
                let directory = self.extract_chain(cluster, self.cluster_bytes * 256);
                self.walk(&directory, &full_path, depth + 1, walked, files);
            } else {
                files.push((full_path, date, self.extract_chain(cluster, size)));
            }
        }
    }
}

fn trim_spaces(mut raw: &[u8]) -> &[u8] {
    while let [rest @ .., b' '] = raw {
        raw = rest;
    }
    raw
}

/// Parses a FAT12 or FAT16 floppy or hard disk image and returns its files. `None` when the
/// image does not look like a FAT volume or contains no files.
pub fn parse_fat_image(data: &[u8]) -> Option<Vec<FatFile>> {
    if data.len() < 512 {
        return None;
    }
    let bps = u16le(data, 11);
    if ![512, 1024, 2048, 4096].contains(&bps) {
        return None;
    }
    let spc = data[13] as usize;
    if spc == 0 || spc & (spc - 1) != 0 {
        return None;
    }
    let reserved = u16le(data, 14);
    let num_fats = data[16] as usize;
    let root_entries = u16le(data, 17);
    let mut total_sectors = u16le(data, 19);
    if total_sectors == 0 {
        total_sectors = u32le(data, 32);
    }
    let spf = u16le(data, 22);
    if num_fats == 0 || spf == 0 || root_entries == 0 {
        return None;
    }

    let fat_offset = reserved * bps;
    let root_dir_offset = fat_offset + num_fats * spf * bps;
    let root_dir_size = root_entries * 32;
    let data_offset = root_dir_offset + root_dir_size;
    if data_offset > data.len() {
        return None;
    }

    let root_dir_sectors = (root_entries * 32 + bps - 1) / bps;
    let total_data_sectors = total_sectors as i64 - (reserved + num_fats * spf + root_dir_sectors) as i64;
    let total_clusters = total_data_sectors.div_euclid(spc as i64);
    let is_fat16 = total_clusters >= 4085;

    let volume = Volume {
        data,
        fat: sub(data, fat_offset, fat_offset + spf * bps),
        is_fat16,
        end_mark: if is_fat16 { 0xFFF8 } else { 0xFF8 },
        data_offset,
        cluster_bytes: spc * bps,
    };
    let root = sub(data, root_dir_offset, root_dir_offset + root_dir_size);
    let mut files = Vec::new();
    volume.walk(root, "", 0, &mut HashSet::new(), &mut files);
    (!files.is_empty()).then_some(files)
}
