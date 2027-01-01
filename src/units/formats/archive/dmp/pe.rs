//! What `xtdmp` does with `pefile` to unmap a module: `pefile.PE(data=..., fast_load=True)`,
//! then the raw offset and size of every section are set to its virtual address and size, the
//! image size is set to the end of the last section, and `pe.write()` packs every parsed header
//! structure back into a copy of the data.
//!
//! Only the headers that `pefile` parses with `fast_load` matter: the DOS header, the NT
//! signature, the file header, the optional header (twice for PE32+, and padded with zeros when
//! the data ends inside it), the data directory entries and the section headers. `pe.write()`
//! assigns each structure to a slice of a `bytearray`, so a structure that reaches past the end
//! of the data extends it.

use crate::error::{Error, Result};

fn u16_at(data: &[u8], offset: usize) -> u64 {
    u16::from_le_bytes([data[offset], data[offset + 1]]) as u64
}

fn u32_at(data: &[u8], offset: usize) -> u64 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]]) as u64
}

fn put_u32(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

fn slice(data: &[u8], start: usize, length: usize) -> &[u8] {
    let start = start.min(data.len());
    let end = start.saturating_add(length).min(data.len());
    &data[start..end]
}

fn error(message: &str) -> Error {
    Error::Value(message.to_string())
}

/// A header structure: its file offset and its packed bytes.
struct Structure {
    offset: usize,
    bytes: Vec<u8>,
}

/// `bytearray[offset:offset + len(value)] = value`.
fn assign(target: &mut Vec<u8>, offset: usize, value: &[u8]) {
    let start = offset.min(target.len());
    let end = offset.saturating_add(value.len()).min(target.len()).max(start);
    target.splice(start..end, value.iter().copied());
}

const OPT32_SIZE: usize = 96;
const OPT64_SIZE: usize = 112;
const SECTION_SIZE: usize = 40;
const MAX_SECTIONS: u64 = 0x800;

/// `cache_adjust_SectionAlignment` of `pefile`.
fn adjust_section_alignment(value: u64, section_alignment: u64, file_alignment: u64) -> u64 {
    let alignment = if section_alignment < 0x1000 { file_alignment } else { section_alignment };
    if alignment != 0 && value % alignment != 0 {
        return alignment * (value / alignment);
    }
    value
}

/// Unmaps a module image as `xtdmp` does.
pub fn unmap(data: &[u8]) -> Result<Vec<u8>> {
    let mut structures: Vec<Structure> = Vec::new();
    if data.len() < 64 {
        return Err(error("Unable to read the DOS Header, possibly a truncated file."));
    }
    let magic = u16_at(data, 0);
    if magic == 0x4D5A {
        return Err(error("Probably a ZM Executable (not a PE file)."));
    }
    if magic != 0x5A4D {
        return Err(error("DOS Header magic not found."));
    }
    let lfanew = u32_at(data, 0x3C);
    if lfanew > data.len() as u64 {
        return Err(error("Invalid e_lfanew value, probably not a PE file"));
    }
    let nt = lfanew as usize;
    structures.push(Structure { offset: 0, bytes: data[..64].to_vec() });

    let signature = slice(data, nt, 8);
    if signature.len() < 4 {
        return Err(error("NT Headers not found."));
    }
    let signature = u32_at(signature, 0);
    if signature == 0 {
        return Err(error("NT Headers not found."));
    }
    if matches!(signature & 0xFFFF, 0x454E | 0x454C | 0x584C | 0x5A56) || signature != 0x4550 {
        return Err(error("Invalid NT Headers signature."));
    }
    structures.push(Structure { offset: nt, bytes: signature.to_le_bytes()[..4].to_vec() });

    let file_header = slice(data, nt + 4, 32);
    if file_header.len() < 20 {
        return Err(error("File Header missing"));
    }
    let file_header = file_header[..20].to_vec();
    let number_of_sections = u16_at(&file_header, 2);
    let optional_size = u16_at(&file_header, 16) as usize;
    structures.push(Structure { offset: nt + 4, bytes: file_header });

    let optional_offset = nt + 24;
    let sections_offset = optional_offset + optional_size;
    let raw = slice(data, optional_offset, 0x200);
    let padded = |size: usize| -> Vec<u8> {
        let mut bytes = raw.to_vec();
        bytes.resize(raw.len() + 128, 0);
        bytes.truncate(size);
        bytes
    };
    let optional32 = if raw.len() >= OPT32_SIZE {
        raw[..OPT32_SIZE].to_vec()
    } else if raw.len() >= 69 {
        padded(OPT32_SIZE)
    } else {
        return Err(error("No Optional Header found, invalid PE32 or PE32+ file."));
    };
    let magic = u16_at(&optional32, 0);
    structures.push(Structure { offset: optional_offset, bytes: optional32 });
    let mut optional_index = structures.len() - 1;
    if magic == 0x20B {
        let optional64 = if raw.len() >= OPT64_SIZE {
            raw[..OPT64_SIZE].to_vec()
        } else if raw.len() >= 73 {
            padded(OPT64_SIZE)
        } else {
            return Err(error("No Optional Header found, invalid PE32 or PE32+ file."));
        };
        structures.push(Structure { offset: optional_offset, bytes: optional64 });
        optional_index = structures.len() - 1;
    }
    let optional = &structures[optional_index].bytes;
    let optional_length = optional.len();
    let section_alignment = u32_at(optional, 32);
    let file_alignment = u32_at(optional, 36);
    let size_of_image = u32_at(optional, 56);
    let rva_count = u32_at(optional, optional_length - 4) & 0x7FFFFFFF;

    let mut offset = optional_offset + optional_length;
    for _ in 0..rva_count {
        if data.len() == offset {
            break;
        }
        let mut entry = slice(data, offset, 8).to_vec();
        entry.resize(8, 0);
        structures.push(Structure { offset, bytes: entry });
        offset += 8;
        if offset >= optional_offset + optional_length + 8 * 16 {
            break;
        }
    }

    // (index of the structure, virtual address, virtual size)
    let mut sections: Vec<(usize, u64, u64)> = Vec::new();
    for index in 0..number_of_sections {
        if index >= MAX_SECTIONS {
            break;
        }
        let at = sections_offset + SECTION_SIZE * index as usize;
        let header = slice(data, at, SECTION_SIZE);
        if header.len() == SECTION_SIZE && header.iter().all(|b| *b == 0) {
            break;
        }
        if header.is_empty() {
            break;
        }
        if header.len() < SECTION_SIZE {
            return Err(error("Data length less than expected header length."));
        }
        let virtual_size = u32_at(header, 8);
        let virtual_address = u32_at(header, 12);
        let raw_size = u32_at(header, 16);
        let raw_pointer = u32_at(header, 20);
        structures.push(Structure { offset: at, bytes: header.to_vec() });
        let mut errors = 0;
        if raw_size + raw_pointer > data.len() as u64 {
            errors += 1;
        }
        if raw_pointer & !0x1FF > data.len() as u64 {
            errors += 1;
        }
        if virtual_size > 0x10000000 {
            errors += 1;
        }
        if adjust_section_alignment(virtual_address, section_alignment, file_alignment) > 0x10000000 {
            errors += 1;
        }
        if file_alignment != 0 && raw_pointer % file_alignment != 0 {
            errors += 1;
        }
        if errors >= 3 {
            break;
        }
        sections.push((structures.len() - 1, virtual_address, virtual_size));
    }
    sections.sort_by_key(|(_, address, _)| *address);

    let mut last = size_of_image;
    for (index, address, size) in &sections {
        let header = &mut structures[*index].bytes;
        put_u32(header, 20, *address);
        put_u32(header, 16, *size);
        last = address + size;
    }
    if last > 0xFFFFFFFF {
        return Err(Error::Value("'I' format requires 0 <= number <= 4294967295".into()));
    }
    put_u32(&mut structures[optional_index].bytes, 56, last);

    let mut output = data.to_vec();
    for structure in &structures {
        assign(&mut output, structure.offset, &structure.bytes);
    }
    Ok(output)
}
