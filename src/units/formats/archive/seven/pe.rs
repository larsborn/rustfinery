//! A minimal version of `refinery.units.formats.pe.get_pe_size` with its default arguments, for
//! the detection of self-extracting 7z archives: the largest of the end of the section data,
//! the end of each data directory and the end of the certificate table. The reference computes
//! this with LIEF; `crate::executable` is not used because it is being ported concurrently.

fn u16_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?]) as u64)
}

fn u32_at(data: &[u8], at: usize) -> Option<u64> {
    let b = data.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
}

struct Section {
    virtual_address: u64,
    virtual_size: u64,
    raw_offset: u64,
    raw_size: u64,
}

/// The size of the PE file; `None` if it cannot be parsed.
pub fn get_pe_size(data: &[u8]) -> Option<u64> {
    let nt = u32_at(data, 0x3C)? as usize;
    if data.get(nt..nt + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = nt + 4;
    let num_sections = u16_at(data, coff + 2)? as usize;
    let optional_size = u16_at(data, coff + 16)? as usize;
    let optional = coff + 20;
    let magic = u16_at(data, optional)?;
    let (dirs, count_at) = match magic {
        0x10B => (optional + 96, optional + 92),
        0x20B => (optional + 112, optional + 108),
        _ => return None,
    };
    let num_dirs = u32_at(data, count_at)?.min(16) as usize;
    let mut sections = Vec::new();
    let table = optional + optional_size;
    for k in 0..num_sections {
        let at = table + 40 * k;
        sections.push(Section {
            virtual_size: u32_at(data, at + 8)?,
            virtual_address: u32_at(data, at + 12)?,
            raw_size: u32_at(data, at + 16)?,
            raw_offset: u32_at(data, at + 20)?,
        });
    }
    let sections_value = sections.iter().map(|s| s.raw_offset + s.raw_size).max().unwrap_or(0);
    let overlay_value = if sections_value < data.len() as u64 { sections_value } else { 0 };
    let rva_to_offset = |rva: u64| -> u64 {
        for s in &sections {
            let size = s.virtual_size.max(s.raw_size);
            if s.virtual_address <= rva && rva < s.virtual_address + size {
                return rva - s.virtual_address + s.raw_offset;
            }
        }
        rva
    };
    let mut directories_value = 0u64;
    let mut cert_value = 0u64;
    for k in 0..num_dirs {
        let rva = u32_at(data, dirs + 8 * k)?;
        let size = u32_at(data, dirs + 8 * k + 4)?;
        if k == 4 {
            cert_value = rva + size;
        } else {
            directories_value = directories_value.max(rva_to_offset(rva) + size);
        }
    }
    directories_value = directories_value.max(cert_value);
    Some(overlay_value.max(sections_value).max(directories_value))
}
