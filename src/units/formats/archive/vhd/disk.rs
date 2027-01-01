//! MBR and GPT partition tables: a port of `refinery.lib.vhd.disk`.
//!
//! A disk without a partition table is a single volume that spans the whole disk.

use std::rc::Rc;

use super::{le, slice, Source, VhdResult};

const SECTOR: i128 = 512;

const MBR_SIGNATURE: i128 = 0xAA55;
const MBR_TYPE_GPT_PROTECTIVE: u8 = 0xEE;
const MBR_TYPE_EMPTY: u8 = 0x00;

const GPT_SIGNATURE: &[u8] = b"EFI PART";

/// A partition of a disk. The `index` is the position in the partition table, the `label`
/// is the name of a GPT partition and empty for MBR partitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    pub index: i128,
    pub label: String,
    pub offset: i128,
    pub size: i128,
    pub whole_disk: bool,
}

/// `VolumeView`: one partition of a disk as a volume; offsets are relative to its start.
pub struct VolumeView<D: Source> {
    disk: Rc<D>,
    offset: i128,
    size: i128,
}

impl<D: Source> Clone for VolumeView<D> {
    fn clone(&self) -> Self {
        VolumeView { disk: self.disk.clone(), offset: self.offset, size: self.size }
    }
}

impl<D: Source> VolumeView<D> {
    pub fn new(disk: Rc<D>, partition: &Partition) -> VolumeView<D> {
        VolumeView { disk, offset: partition.offset, size: partition.size }
    }
}

impl<D: Source> Source for VolumeView<D> {
    fn size(&self) -> i128 {
        self.size
    }

    fn read(&self, offset: i128, length: i128) -> VhdResult<Vec<u8>> {
        self.disk.read(self.offset.saturating_add(offset), length)
    }

    fn stored(&self, offset: i128, length: i128, sink: &mut dyn FnMut(i128, i128) -> bool) -> VhdResult<()> {
        let base = self.offset;
        self.disk.stored(base.saturating_add(offset), length, &mut |lower, upper| sink(lower - base, upper - base))
    }
}

/// The partitions of a disk. A GPT is read if the MBR has a protective entry.
pub fn partitions(disk: &dyn Source) -> VhdResult<Vec<Partition>> {
    let mut found = Vec::new();
    let mbr = disk.read(0, SECTOR)?;
    if mbr.len() as i128 >= SECTOR && le(&mbr, 0x1FE, 0x200) == MBR_SIGNATURE {
        let entries: Vec<&[u8]> = (0..4).map(|k| &mbr[0x1BE + 16 * k..0x1BE + 16 * (k + 1)]).collect();
        if entries.iter().any(|entry| entry[4] == MBR_TYPE_GPT_PROTECTIVE) {
            parse_gpt(disk, &mut found)?;
        } else {
            for (index, entry) in entries.iter().enumerate() {
                let kind = entry[4];
                let start = le(entry, 8, 12);
                let count = le(entry, 12, 16);
                if kind == MBR_TYPE_EMPTY || count == 0 {
                    continue;
                }
                found.push(Partition {
                    index: index as i128,
                    label: String::new(),
                    offset: start * SECTOR,
                    size: count * SECTOR,
                    whole_disk: false,
                });
            }
        }
    }
    if found.is_empty() {
        found.push(Partition { index: 0, label: String::new(), offset: 0, size: disk.size(), whole_disk: true });
    }
    Ok(found)
}

/// `bytes.decode('utf-16le')` up to the first zero character; `None` for data that is not
/// valid UTF-16.
fn partition_name(raw: &[u8]) -> Option<String> {
    if raw.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = raw.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let name = String::from_utf16(&units).ok()?;
    Some(match name.find('\0') {
        Some(end) => name[..end].to_string(),
        None => name,
    })
}

fn parse_gpt(disk: &dyn Source, found: &mut Vec<Partition>) -> VhdResult<()> {
    let header = disk.read(SECTOR, SECTOR)?;
    if slice(&header, 0, 8) != GPT_SIGNATURE {
        return Ok(());
    }
    let entry_lba = le(&header, 0x48, 0x50);
    let entry_count = le(&header, 0x50, 0x54);
    let entry_size = le(&header, 0x54, 0x58);
    let table = disk.read(entry_lba * SECTOR, entry_count * entry_size)?;
    for position in 0..entry_count {
        // The entries behind the end of the table are empty; the reference skips each of
        // them, see bugs/archives2.md.
        if position * entry_size >= table.len() as i128 {
            break;
        }
        let entry = slice(&table, position * entry_size, (position + 1) * entry_size);
        if entry.len() < 0x38 || !entry[..16].iter().any(|b| *b != 0) {
            continue;
        }
        let first = le(entry, 0x20, 0x28);
        let last = le(entry, 0x28, 0x30);
        if last < first {
            continue;
        }
        let label = partition_name(slice(entry, 0x38, 0x38 + 72)).unwrap_or_default();
        found.push(Partition {
            index: position,
            label,
            offset: first * SECTOR,
            size: (last - first + 1) * SECTOR,
            whole_disk: false,
        });
    }
    Ok(())
}
