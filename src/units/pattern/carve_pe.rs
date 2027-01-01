//! `carve_pe`: Portable Executable files inside other data.
//!
//! The reference reads each candidate with LIEF and computes its size from the sections and
//! the data directories. [`Pe`] reads what that takes from the headers, the way LIEF 0.17 does
//! with the fast configuration of `refinery.lib.lief.load_pe_fast`: nothing but the headers is
//! parsed, and nothing in them is checked but the two signatures.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::{Item, PathExtractor};
use crate::id::{FileMagicInfo, MagicType};
use crate::structures::find;
use crate::value::Value;

struct Section {
    virtual_address: u64,
    virtual_size: u64,
    pointerto_raw_data: u64,
    sizeof_raw_data: u64,
}

/// What LIEF reads from the headers of a PE file.
struct Pe {
    size: usize,
    section_alignment: u64,
    file_alignment: u64,
    sizeof_headers: u64,
    /// The sixteen data directories as address and size; LIEF reads all of them whatever the
    /// header says about their number.
    data_directories: Vec<(u64, u64)>,
    sections: Vec<Section>,
}

const CERTIFICATE_TABLE: usize = 4;

fn align(value: u64, alignment: u64) -> u64 {
    if alignment == 0 {
        return value;
    }
    value.div_ceil(alignment).wrapping_mul(alignment)
}

impl Pe {
    /// `lief.PE.parse`: `None` where LIEF refuses the data.
    fn parse(data: &[u8]) -> Option<Pe> {
        let u16_at = |pos: usize| data.get(pos..pos.checked_add(2)?).map(|b| u16::from_le_bytes([b[0], b[1]]) as u64);
        let u32_at = |pos: usize| data.get(pos..pos.checked_add(4)?).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
        if !data.starts_with(b"MZ") {
            return None;
        }
        let nt = usize::try_from(u32_at(0x3C)?).ok()?;
        if data.get(nt..nt.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        // The signature, the file header and an optional header for 32 bits have to be there.
        let optional = nt + 24;
        if data.len() < optional.checked_add(96)? {
            return None;
        }
        let numberof_sections = u16_at(nt + 6)?;
        let sizeof_optional_header = u16_at(nt + 20)? as usize;
        // Without a known magic, the size of the optional header tells the two formats apart.
        let is64 = match (u16_at(optional)?, sizeof_optional_header) {
            (0x10B, _) => false,
            (0x20B, _) => true,
            (_, 0xE0) => false,
            (_, 0xF0) => true,
            _ => return None,
        };
        let mut data_directories = Vec::with_capacity(16);
        let directories = optional + if is64 { 112 } else { 96 };
        for index in 0..16 {
            let pos = directories + 8 * index;
            data_directories.push(match (u32_at(pos), u32_at(pos + 4)) {
                (Some(rva), Some(size)) => (rva, size),
                _ => (0, 0),
            });
        }
        let mut sections = Vec::new();
        for index in 0..numberof_sections as usize {
            let pos = optional + sizeof_optional_header + 40 * index;
            if data.len() < pos + 40 {
                break;
            }
            sections.push(Section {
                virtual_size: u32_at(pos + 8)?,
                virtual_address: u32_at(pos + 12)?,
                sizeof_raw_data: u32_at(pos + 16)?,
                pointerto_raw_data: u32_at(pos + 20)?,
            });
        }
        Some(Pe {
            size: data.len(),
            section_alignment: u32_at(optional + 32)?,
            file_alignment: u32_at(optional + 36)?,
            sizeof_headers: u32_at(optional + 60)?,
            data_directories,
            sections,
        })
    }

    /// Where the data behind the last section starts; zero if there is none.
    fn overlay_offset(&self) -> u64 {
        let last = self.sections.iter().map(|s| s.pointerto_raw_data + s.sizeof_raw_data).max().unwrap_or(0);
        if last < self.size as u64 {
            last
        } else {
            0
        }
    }

    /// `Binary.rva_to_offset` of LIEF: the result wraps around like its unsigned arithmetic.
    fn rva_to_offset(&self, rva: u64) -> u64 {
        let section = self.sections.iter().find(|s| {
            let size = s.virtual_size.max(s.sizeof_raw_data);
            s.virtual_address <= rva && rva < s.virtual_address + size
        });
        let Some(section) = section else { return rva };
        let file_alignment = self.file_alignment;
        let section_alignment = if self.section_alignment < 0x1000 { file_alignment } else { self.section_alignment };
        let section_va = align(section.virtual_address, section_alignment);
        let section_offset = align(section.pointerto_raw_data, file_alignment);
        rva.wrapping_sub(section_va).wrapping_add(section_offset)
    }

    /// `refinery.units.formats.pe.get_pe_size`
    fn computed_size(&self, memdump: bool) -> u128 {
        let overlay = self.overlay_offset() as u128;
        let sections = self.sections.iter().map(|s| (s.pointerto_raw_data + s.sizeof_raw_data) as u128).max().unwrap_or(0);
        let memory = if memdump {
            self.sections.iter().map(|s| (s.virtual_address + s.virtual_size) as u128).max().unwrap_or(0)
        } else {
            0
        };
        let mut directories = 0;
        for (index, &(rva, size)) in self.data_directories.iter().enumerate() {
            // The certificate table is given as a file offset rather than a virtual address.
            let start = if index == CERTIFICATE_TABLE { rva } else { self.rva_to_offset(rva) };
            directories = directories.max(start as u128 + size as u128);
        }
        overlay.max(sections).max(directories).max(memory)
    }
}

/// What the magic database of the reference says about data that starts like an executable,
/// as far as it decides the file extension. The database itself is not available here; these
/// are its answers for the data that this unit asks about, which starts with `MZ` unless the
/// computed size of a file is less than three bytes.
fn magic(data: &[u8]) -> MagicType {
    let answer = |mime: &str, description: &str| MagicType { mime: mime.into(), description: description.into() };
    if data.is_empty() {
        return answer("application/octet-stream", "empty UTF-8 text");
    }
    if data.len() < 3 {
        return answer("text/plain", "ASCII text");
    }
    let nt = data.get(0x3C..0x40).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let signed = nt.is_some_and(|nt| nt.checked_add(4).and_then(|end| data.get(nt..end)) == Some(b"PE\0\0"));
    match nt {
        Some(nt) if signed && data.len() >= nt + 24 => {
            answer("application/vnd.microsoft.portable-executable", "PE32 executable for MS Windows")
        }
        // The database gives up on a file header that is cut off.
        Some(_) if signed => answer("application/octet-stream", "data"),
        _ => answer("application/x-dosexec", "MS-DOS executable, MZ for MS-DOS"),
    }
}

/// Extracts anything from the input data that looks like a Portable Executable (PE) file.
#[derive(Default)]
pub struct CarvePe;

impl PathExtractor for CarvePe {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let data: &'a [u8] = &data.data;
        let recursive = args.flag("recursive");
        let keep_root = args.flag("keep_root");
        let memdump = args.flag("memdump");
        // PYTHON_BUGS.md: the file information that `-f` asks for is never available in the
        // reference, because it reads the executables without resources and exports.
        let mut cursor = 0;
        while let Some(offset) = find(data, b"MZ", cursor) {
            cursor = offset + 2;
            let Some(ntoffset) = data.get(offset + 0x3C..offset + 0x3E) else { return Ok(()) };
            let ntoffset = offset + u16::from_le_bytes([ntoffset[0], ntoffset[1]]) as usize;
            if data.get(ntoffset..ntoffset + 2) != Some(b"PE") {
                args.log_debug(format!("invalid NT header signature for candidate at 0x{:08X}", offset));
                continue;
            }
            let Some(pe) = Pe::parse(&data[offset..]) else {
                args.log_debug(format!("parsing of PE header at 0x{:08X} failed:", offset));
                continue;
            };
            let pesize = pe.computed_size(memdump);
            let available = (data.len() - offset) as u128;
            let pedata = &data[offset..offset + pesize.min(available) as usize];
            if offset == 0 && !keep_root {
                args.log_info(format!("ignored root file of size 0x{:08X} from 0x{:08X}", pesize, offset));
                continue;
            }
            let extension = FileMagicInfo::try_with_database(pedata, "bin", true, &magic)?.extension;
            let path = format!("carve-0x{:08X}.{}", offset, extension);
            let end = num_bigint::BigInt::from(offset) + num_bigint::BigInt::from(pesize);
            items.push(Item::new(path, pedata).with("start", Value::int(offset)).with("end", Value::Int(end)));
            args.log_info(format!("extracted PE file of size 0x{:08X} from 0x{:08X}", pesize, offset));
            if offset == 0 || recursive {
                cursor = cursor.saturating_add(usize::try_from(pe.sizeof_headers).unwrap_or(usize::MAX));
            } else if pesize >= 2 {
                cursor = cursor.saturating_add(usize::try_from(pesize - 2).unwrap_or(usize::MAX));
            } else if pesize == 1 {
                cursor = offset + 1;
            }
            // PYTHON_BUGS.md: a file of size zero makes the reference find it again and again;
            // here the search continues behind its signature.
        }
        Ok(())
    }
}
