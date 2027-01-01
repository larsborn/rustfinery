//! A minimal `get_pe_size` (`refinery.units.formats.pe.get_pe_size`), which the reference
//! computes with LIEF: the largest of the end of the section data and the ends of the data
//! directories, the certificate table counted by its file offset. The port of the PE units is
//! not part of the feature set of the archive units, hence this copy.

fn u16_at(data: &[u8], k: usize) -> Option<u64> {
    Some(u16::from_le_bytes(data.get(k..k + 2)?.try_into().ok()?) as u64)
}

fn u32_at(data: &[u8], k: usize) -> Option<u64> {
    Some(u32::from_le_bytes(data.get(k..k + 4)?.try_into().ok()?) as u64)
}

struct Section {
    virtual_address: u64,
    virtual_size: u64,
    raw_size: u64,
    raw_pointer: u64,
}

/// The size of the PE file in the given data, or `None` where its headers cannot be read.
pub fn get_pe_size(data: &[u8]) -> Option<u64> {
    let nt = u32_at(data, 0x3C)? as usize;
    if data.get(nt..nt + 4)? != b"PE\0\0" {
        return None;
    }
    let section_count = u16_at(data, nt + 6)? as usize;
    let optional_size = u16_at(data, nt + 20)? as usize;
    let optional = nt + 24;
    let magic = u16_at(data, optional)?;
    let (count_offset, directory_offset) = match magic {
        0x10B => (92, 96),
        0x20B => (108, 112),
        _ => return None,
    };
    let directory_count = (u32_at(data, optional + count_offset)? as usize).min(16);
    let table = optional + optional_size;
    let mut sections = Vec::with_capacity(section_count);
    for k in 0..section_count {
        let s = table + 40 * k;
        sections.push(Section {
            virtual_size: u32_at(data, s + 8)?,
            virtual_address: u32_at(data, s + 12)?,
            raw_size: u32_at(data, s + 16)?,
            raw_pointer: u32_at(data, s + 20)?,
        });
    }
    let sections_value = sections.iter().map(|s| s.raw_pointer + s.raw_size).max().unwrap_or(0);
    let rva_to_offset = |rva: u64| -> u64 {
        for s in &sections {
            let size = s.virtual_size.max(s.raw_size);
            if s.virtual_address <= rva && rva < s.virtual_address + size {
                return rva - s.virtual_address + s.raw_pointer;
            }
        }
        rva
    };
    let mut directories_value = 0;
    let mut cert_value = 0;
    for k in 0..directory_count {
        let d = optional + directory_offset + 8 * k;
        let rva = u32_at(data, d)?;
        let size = u32_at(data, d + 4)?;
        if k == 4 {
            cert_value = rva + size;
        } else {
            directories_value = directories_value.max(rva_to_offset(rva) + size);
        }
    }
    Some(sections_value.max(directories_value).max(cert_value))
}
