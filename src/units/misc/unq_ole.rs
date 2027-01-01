//! What the McAfee decoder needs of `refinery.lib.ole.file.OleFile`: the streams of a compound
//! file in the order of `walk`, and their contents. Every failure is the same to the decoder, so
//! `None` stands for any exception of the reference implementation.

use std::collections::HashSet;

const MAXREGSECT: u32 = 0xFFFF_FFFA;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FREESECT: u32 = 0xFFFF_FFFF;
const NOSTREAM: u32 = 0xFFFF_FFFF;

const STORAGE: u8 = 1;
const STREAM: u8 = 2;
const ROOT: u8 = 5;

fn u16le(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(offset..offset + 2)?.try_into().ok()?))
}

fn u32le(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(offset..offset + 4)?.try_into().ok()?))
}

struct Entry {
    name: String,
    entry_type: u8,
    sid_left: u32,
    sid_right: u32,
    sid_child: u32,
    start: u32,
    size: u64,
    is_minifat: bool,
    kids: Vec<usize>,
    used: bool,
}

pub struct OleFile<'a> {
    data: &'a [u8],
    sector_size: i128,
    mini_sector_shift: u16,
    mini_stream_cutoff: u32,
    first_mini_fat_sector: u32,
    num_mini_fat_sectors: u32,
    nb_sect: i128,
    fat: Vec<u32>,
    entries: Vec<Option<Entry>>,
    mini: Option<(Vec<u32>, Vec<u8>)>,
}

/// A port of `_read_chain`. The sector size is a power of two that may exceed every offset.
fn read_chain(
    source: &[u8],
    fat: &[u32],
    start_sector: u32,
    sector_shift: u32,
    sector_offset: i128,
    declared_size: Option<u64>,
    max_sectors: i128,
) -> Option<Vec<u8>> {
    if declared_size == Some(0) {
        return Some(Vec::new());
    }
    if sector_shift > 1023 && declared_size.is_some() {
        // The reference implementation divides by the sector size as a floating point number.
        return None;
    }
    let shift = sector_shift.min(90);
    let sector_size: i128 = 1 << shift;
    let nb_sectors = match declared_size {
        Some(size) => (i128::from(size) + sector_size - 1) >> shift,
        None => max_sectors,
    };
    let mut result = Vec::new();
    let mut sect = start_sector;
    let mut visited = HashSet::new();
    let mut k = 0;
    while k < nb_sectors {
        k += 1;
        if sect > MAXREGSECT || !visited.insert(sect) {
            break;
        }
        let offset = sector_offset + i128::from(sect) * sector_size;
        if offset < source.len() as i128 {
            let offset = offset as usize;
            let end = (offset as i128 + sector_size).min(source.len() as i128) as usize;
            result.extend_from_slice(&source[offset..end]);
        }
        let Some(&next) = fat.get(sect as usize) else { break };
        sect = next;
        if sect == ENDOFCHAIN || sect == FREESECT {
            break;
        }
    }
    if let Some(size) = declared_size {
        if result.len() as u64 > size {
            result.truncate(size as usize);
        }
    }
    Some(result)
}

impl<'a> OleFile<'a> {
    pub fn new(data: &'a [u8]) -> Option<OleFile<'a>> {
        if data.len() < 1536 || data[..8] != [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
            return None;
        }
        let sector_shift = u32::from(u16le(data, 30)?);
        let mini_sector_shift = u16le(data, 32)?;
        let first_dir_sector = u32le(data, 48)?;
        let mini_stream_cutoff = u32le(data, 56)?;
        let first_mini_fat_sector = u32le(data, 60)?;
        let num_mini_fat_sectors = u32le(data, 64)?;
        let first_difat_sector = u32le(data, 68)?;
        let num_difat_sectors = u32le(data, 72)?;
        let length = data.len() as i128;
        // A sector that is larger than the file leaves no sectors: the directory is empty then.
        if sector_shift >= 64 || (1i128 << sector_shift) > length {
            return None;
        }
        let sector_size: i128 = 1 << sector_shift;
        let nb_sect = (length - sector_size) / sector_size;
        let mut ole = OleFile {
            data,
            sector_size,
            mini_sector_shift,
            mini_stream_cutoff,
            first_mini_fat_sector,
            num_mini_fat_sectors,
            nb_sect,
            fat: Vec::new(),
            entries: Vec::new(),
            mini: None,
        };
        ole.load_fat(first_difat_sector, num_difat_sectors)?;
        ole.load_directory(first_dir_sector, sector_shift)?;
        Some(ole)
    }

    fn sector(&self, sect: u32) -> Option<Vec<u8>> {
        let size = self.sector_size;
        let offset = size * (i128::from(sect) + 1);
        let length = self.data.len() as i128;
        if offset >= length {
            return None;
        }
        let end = (offset + size).min(length);
        let mut out = self.data[offset as usize..end as usize].to_vec();
        out.resize(size as usize, 0);
        Some(out)
    }

    fn load_fat(&mut self, first_difat_sector: u32, num_difat_sectors: u32) -> Option<()> {
        let mut indices = Vec::new();
        for k in 0..109 {
            let index = u32le(self.data, 76 + 4 * k)?;
            if index == FREESECT || index == ENDOFCHAIN {
                break;
            }
            if index <= MAXREGSECT {
                indices.push(index);
            }
        }
        let sector_ints = (self.sector_size / 4) as usize;
        let mut fat: Vec<u32> = Vec::new();
        let mut complete = false;
        // The sectors of the table are requested one at a time, and no more than needed.
        for &index in &indices {
            if fat.len() as i128 >= self.nb_sect {
                complete = true;
                break;
            }
            let sector = self.sector(index)?;
            fat.extend((0..sector_ints).map(|k| u32le(&sector, 4 * k).unwrap_or(0)));
        }
        if !complete {
            let mut difat_sect = first_difat_sector;
            let mut visited = HashSet::new();
            'outer: for _ in 0..num_difat_sectors {
                if difat_sect == ENDOFCHAIN || difat_sect == FREESECT || !visited.insert(difat_sect) {
                    break;
                }
                let difat = self.sector(difat_sect)?;
                // A sector of fewer than four bytes has no room for the link to the next one.
                let per_sector = sector_ints.checked_sub(1)?;
                for k in 0..per_sector {
                    let index = u32le(&difat, 4 * k)?;
                    if index <= MAXREGSECT {
                        if fat.len() as i128 >= self.nb_sect {
                            break 'outer;
                        }
                        let sector = self.sector(index)?;
                        fat.extend((0..sector_ints).map(|k| u32le(&sector, 4 * k).unwrap_or(0)));
                    }
                }
                difat_sect = u32le(&difat, 4 * per_sector)?;
            }
        }
        fat.truncate(self.nb_sect.max(0) as usize);
        self.fat = fat;
        Some(())
    }

    fn load_directory(&mut self, first_dir_sector: u32, sector_shift: u32) -> Option<()> {
        let directory = read_chain(self.data, &self.fat, first_dir_sector, sector_shift, self.sector_size, None, self.nb_sect)?;
        let count = directory.len() / 128;
        let mut entries: Vec<Option<Entry>> = Vec::with_capacity(count);
        for sid in 0..count {
            let chunk = &directory[sid * 128..sid * 128 + 128];
            let entry_type = chunk[66];
            if entry_type == 0 {
                entries.push(None);
                continue;
            }
            let name_length = usize::from(u16le(chunk, 64)?).min(64);
            let mut name = &chunk[..name_length];
            if name.ends_with(&[0, 0]) {
                name = &name[..name.len() - 2];
            }
            let units: Vec<u16> = name.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
            let mut text = String::from_utf16_lossy(&units);
            if name.len() % 2 != 0 {
                text.push('\u{FFFD}');
            }
            let size_low = u64::from(u32le(chunk, 120)?);
            let size_high = u64::from(u32le(chunk, 124)?);
            let size = if self.sector_size == 512 { size_low } else { size_low + (size_high << 32) };
            entries.push(Some(Entry {
                name: text,
                entry_type,
                sid_left: u32le(chunk, 68)?,
                sid_right: u32le(chunk, 72)?,
                sid_child: u32le(chunk, 76)?,
                start: u32le(chunk, 116)?,
                size,
                is_minifat: matches!(entry_type, 2 | 3 | 4) && size < u64::from(self.mini_stream_cutoff),
                kids: Vec::new(),
                used: false,
            }));
        }
        entries.first()?.as_ref()?;
        // A port of `DirectoryEntry.build_storage_tree`.
        entries[0].as_mut()?.used = true;
        let mut pending = vec![0usize];
        while let Some(storage) = pending.pop() {
            let child = entries[storage].as_ref()?.sid_child;
            if child != NOSTREAM && (child as usize) < entries.len() && entries[child as usize].is_some() {
                let mut kids = std::mem::take(&mut entries[storage].as_mut()?.kids);
                let mut stack = vec![child as usize];
                while let Some(current) = stack.pop() {
                    let Some(entry) = entries.get_mut(current).and_then(Option::as_mut) else { continue };
                    if entry.used {
                        continue;
                    }
                    entry.used = true;
                    kids.push(current);
                    for sid in [entry.sid_left, entry.sid_right] {
                        if sid != NOSTREAM && (sid as usize) < count {
                            stack.push(sid as usize);
                        }
                    }
                }
                kids.sort_by_cached_key(|&kid| entries[kid].as_ref().map(|e| e.name.to_lowercase()).unwrap_or_default());
                entries[storage].as_mut()?.kids = kids;
            }
            for &kid in &entries[storage].as_ref()?.kids {
                if matches!(entries[kid].as_ref()?.entry_type, STORAGE | ROOT) {
                    pending.push(kid);
                }
            }
        }
        self.entries = entries;
        Some(())
    }

    /// The streams in the order of `OleFile.walk`.
    pub fn streams(&self) -> Vec<usize> {
        fn list(ole: &OleFile, node: usize, result: &mut Vec<usize>, depth: usize) {
            let Some(entry) = ole.entries[node].as_ref() else { return };
            for &kid in &entry.kids {
                match ole.entries[kid].as_ref().map(|e| e.entry_type) {
                    Some(STREAM) => result.push(kid),
                    // Every entry is the child of one storage only, which bounds the depth.
                    Some(STORAGE | ROOT) if depth < ole.entries.len() => list(ole, kid, result, depth + 1),
                    _ => {}
                }
            }
        }
        let mut result = Vec::new();
        list(self, 0, &mut result, 0);
        result
    }

    fn load_ministream(&mut self) -> Option<()> {
        if self.mini.is_some() {
            return Some(());
        }
        if self.first_mini_fat_sector == ENDOFCHAIN || self.num_mini_fat_sectors == 0 {
            self.mini = Some((Vec::new(), Vec::new()));
            return Some(());
        }
        let shift = self.sector_size.trailing_zeros();
        let size = u64::from(self.num_mini_fat_sectors) * self.sector_size as u64;
        let raw = read_chain(self.data, &self.fat, self.first_mini_fat_sector, shift, self.sector_size, Some(size), self.nb_sect)?;
        let mut minifat: Vec<u32> = raw.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        let root = self.entries[0].as_ref()?;
        if root.size > 0 {
            let used = if self.mini_sector_shift >= 64 { 0 } else { root.size >> self.mini_sector_shift };
            if minifat.len() as u64 > used {
                minifat.truncate(used as usize);
            }
        }
        let stream = read_chain(self.data, &self.fat, root.start, shift, self.sector_size, Some(root.size), self.nb_sect)?;
        self.mini = Some((minifat, stream));
        Some(())
    }

    /// The contents of a stream: a port of `OleFile._open_stream`.
    pub fn read(&mut self, sid: usize) -> Option<Vec<u8>> {
        let entry = self.entries.get(sid)?.as_ref()?;
        let (start, size, is_minifat) = (entry.start, entry.size, entry.is_minifat);
        if is_minifat {
            self.load_ministream()?;
            let (minifat, stream) = self.mini.as_ref()?;
            read_chain(stream, minifat, start, self.mini_sector_shift.into(), 0, Some(size), minifat.len() as i128)
        } else {
            let shift = self.sector_size.trailing_zeros();
            read_chain(self.data, &self.fat, start, shift, self.sector_size, Some(size), self.nb_sect)
        }
    }
}
