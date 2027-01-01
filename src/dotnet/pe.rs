//! A minimal reader of PE files for the .NET parsers.
//!
//! The reference implementation locates the CLI header with the library LIEF. This module
//! reproduces exactly what the .NET code asks of it, including its tolerance for damaged files:
//! whether the file is accepted at all (`lief.PE.parse`), the data directories, and the
//! conversions between file offsets and relative virtual addresses (`rva_to_offset`,
//! `offset_to_virtual_address`). It follows LIEF 0.17.6.

const DOS_HEADER_SIZE: usize = 64;
const PE_HEADER_SIZE: usize = 24;
const OPTIONAL_HEADER_32: usize = 96;
const OPTIONAL_HEADER_64: usize = 112;
const SECTION_HEADER_SIZE: usize = 40;
const MAX_SECTIONS: usize = 1000;
const DIRECTORY_COUNT: usize = 16;

/// The index of the data directory of the CLI header.
pub const CLR_RUNTIME_HEADER: usize = 14;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub sizeof_raw_data: u32,
    pub pointerto_raw_data: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataDirectory {
    pub rva: u32,
    pub size: u32,
}

/// What LIEF knows about a PE file after parsing it.
#[derive(Clone, Debug, Default)]
pub struct Pe {
    pub is64: bool,
    pub imagebase: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub sections: Vec<Section>,
    /// Empty when the headers could not be parsed; otherwise 16 entries, where entries that
    /// could not be read are zero.
    pub directories: Vec<DataDirectory>,
}

fn sub(data: &[u8], offset: u64, size: usize) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(size)?;
    data.get(start..end)
}

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u32_at(data, offset) as u64 | (u32_at(data, offset + 4) as u64) << 32
}

fn align(value: u64, align_on: u64) -> u64 {
    if align_on == 0 {
        return value;
    }
    match value % align_on {
        0 => value,
        r => value.wrapping_add(align_on - r),
    }
}

impl Pe {
    /// Parses the file like `refinery.lib.lief.load_pe`; `None` where that raises an error.
    pub fn load(data: &[u8]) -> Option<Pe> {
        // is_pe
        let dos = sub(data, 0, DOS_HEADER_SIZE)?;
        if u16_at(dos, 0) != 0x5A4D {
            return None;
        }
        let lfanew = u32_at(dos, 0x3C);
        if sub(data, lfanew as u64, 4)? != b"PE\0\0" {
            return None;
        }
        // get_type_from_stream
        let header = sub(data, lfanew as u64, PE_HEADER_SIZE)?;
        let number_of_sections = u16_at(header, 6) as usize;
        let sizeof_optional_header = u16_at(header, 20) as usize;
        let optional = sub(data, lfanew as u64 + PE_HEADER_SIZE as u64, OPTIONAL_HEADER_32)?;
        let is64 = match u16_at(optional, 0) {
            0x10B => false,
            0x20B => true,
            _ if sizeof_optional_header == 0xE0 => false,
            _ if sizeof_optional_header == 0xF0 => true,
            _ => return None,
        };
        let mut pe = Pe { is64, ..Pe::default() };
        // parse_headers: when the optional header cannot be read, LIEF returns the binary
        // without sections and without data directories.
        let optional_size = if is64 { OPTIONAL_HEADER_64 } else { OPTIONAL_HEADER_32 };
        let Some(optional) = sub(data, lfanew as u64 + PE_HEADER_SIZE as u64, optional_size) else {
            return Some(pe);
        };
        pe.imagebase = if is64 { u64_at(optional, 24) } else { u32_at(optional, 28) as u64 };
        pe.section_alignment = u32_at(optional, 32);
        pe.file_alignment = u32_at(optional, 36);
        // parse_sections; LIEF computes these offsets with 32 bits.
        let optional_offset = lfanew.wrapping_add(PE_HEADER_SIZE as u32);
        let mut offset = optional_offset.wrapping_add(sizeof_optional_header as u32) as u64;
        for _ in 0..number_of_sections.min(MAX_SECTIONS) {
            let Some(raw) = sub(data, offset, SECTION_HEADER_SIZE) else {
                break;
            };
            pe.sections.push(Section {
                virtual_size: u32_at(raw, 8),
                virtual_address: u32_at(raw, 12),
                sizeof_raw_data: u32_at(raw, 16),
                pointerto_raw_data: u32_at(raw, 20),
            });
            offset += SECTION_HEADER_SIZE as u64;
        }
        // parse_data_directories: always sixteen entries behind the optional header.
        pe.directories = vec![DataDirectory::default(); DIRECTORY_COUNT];
        let mut offset = optional_offset.wrapping_add(optional_size as u32) as u64;
        for directory in pe.directories.iter_mut() {
            let Some(raw) = sub(data, offset, 8) else {
                break;
            };
            *directory = DataDirectory { rva: u32_at(raw, 0), size: u32_at(raw, 4) };
            offset += 8;
        }
        Some(pe)
    }

    /// `Binary.data_directory`; `None` when the headers could not be parsed.
    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        self.directories.get(index).copied()
    }

    /// `Binary.rva_to_offset`. An address outside of all sections is its own offset.
    pub fn rva_to_offset(&self, rva: u64) -> u64 {
        let section = self.sections.iter().find(|s| {
            let size = s.virtual_size.max(s.sizeof_raw_data) as u64;
            s.virtual_address as u64 <= rva && rva < s.virtual_address as u64 + size
        });
        let Some(section) = section else {
            return rva;
        };
        let file_alignment = self.file_alignment;
        let section_alignment = if self.section_alignment < 0x1000 { file_alignment } else { self.section_alignment };
        let section_va = align(section.virtual_address as u64, section_alignment as u64);
        let section_offset = align(section.pointerto_raw_data as u64, file_alignment as u64);
        rva.wrapping_sub(section_va).wrapping_add(section_offset)
    }

    /// `Binary.offset_to_virtual_address` without a slide. Despite its name, LIEF returns a
    /// relative virtual address, and an offset outside of all sections is returned unchanged.
    pub fn offset_to_virtual_address(&self, offset: u64) -> u64 {
        let section = self.sections.iter().find(|s| {
            let start = s.pointerto_raw_data as u64;
            offset >= start && offset < start + s.sizeof_raw_data as u64
        });
        match section {
            Some(s) => (s.virtual_address as u64).wrapping_sub(s.pointerto_raw_data as u64).wrapping_add(offset),
            None => offset,
        }
    }

    /// The part of the data that the given range of relative virtual addresses maps to, as
    /// the Python slice `data[start:start + size]` returns it.
    pub fn slice<'a>(&self, data: &'a [u8], rva: u32, size: u32) -> &'a [u8] {
        let start = self.rva_to_offset(rva as u64);
        let end = start.saturating_add(size as u64);
        let length = data.len() as u64;
        let start = start.min(length) as usize;
        let end = end.min(length) as usize;
        &data[start..end.max(start)]
    }
}
