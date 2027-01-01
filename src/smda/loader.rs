//! `smda.utility.FileLoader` with `map_file=True` (`PeFileLoader`, `ElfFileLoader`,
//! `MachoFileLoader`), `BinaryInfo.getOep` / `getSections`, and the label providers that
//! contribute function start candidates or API addresses (`ElfSymbolProvider`,
//! `WinApiResolver`, `ElfApiResolver`).
//!
//! smda asks LIEF for most of this. PE and Mach-O files are read with the ports of LIEF in
//! `crate::executable`; ELF section and segment headers (including the flags and alignments
//! that `crate::executable::elf` does not expose) are read here from the file, and the ELF
//! symbols and relocations come from `crate::executable::elf::image`.

use std::collections::HashSet;

use super::util::{set_slice, slice, take};
use super::SmdaError;
use crate::executable::{self, ImageRelocation, ImageSymbol};

/// What the file loader produces.
pub(crate) struct Loaded {
    pub binary: Vec<u8>,
    pub base_addr: i128,
    pub bitness: u32,
    pub code_areas: Vec<(i128, i128)>,
}

fn attribute_error(what: &str) -> SmdaError {
    SmdaError::new("AttributeError", format!("'NoneType' object has no attribute '{}'", what))
}

/// `mergeCodeAreas`, including its quirk of returning the merged list.
fn merge_code_areas(areas: Vec<(i128, i128)>) -> Vec<(i128, i128)> {
    let mut merged = areas;
    merged.sort();
    let mut index = 0usize;
    while index + 1 < merged.len() {
        let this = merged[index];
        let next = merged[index + 1];
        if this.1 != next.0 {
            index += 1;
        } else {
            merged.splice(index..index + 2, [(this.0, next.1)]);
        }
    }
    merged
}

fn align(v: i128, alignment: i128) -> i128 {
    let r = v.rem_euclid(alignment);
    if r == 0 {
        v
    } else {
        v + (alignment - r)
    }
}

/// The mapped image may not exceed this size; Python would try to allocate it.
const MAX_MAPPED: i128 = 1 << 31;

fn check_size(size: i128) -> Result<(), SmdaError> {
    if size > MAX_MAPPED {
        return Err(SmdaError::new("MemoryError", format!("cannot map an image of 0x{:x} bytes", size)));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------
// PE

fn pe_offset(raw: &[u8]) -> i128 {
    if raw.len() >= 0x40 {
        u16::from_le_bytes([raw[0x3c], raw[0x3d]]) as i128
    } else {
        0
    }
}

fn u32_at(raw: &[u8], offset: i128) -> u32 {
    let b = take(raw, offset, 4);
    super::util::from_le(b) as u32
}

fn pe_bitness(raw: &[u8]) -> u32 {
    let pe = pe_offset(raw);
    let mut id = 0u16;
    if pe != 0 && raw.len() as i128 >= pe + 6 {
        let b = take(raw, pe + 4, 2);
        id = super::util::from_le(b) as u16;
    }
    match id {
        0x14c => 32,
        0x8664 => 64,
        _ => 0,
    }
}

fn pe_base(raw: &[u8]) -> i128 {
    let pe = pe_offset(raw);
    if pe != 0 && raw.len() as i128 >= pe + 0x38 {
        match pe_bitness(raw) {
            32 => return u32_at(raw, pe + 0x34) as i128,
            64 => return super::util::from_le(take(raw, pe + 0x30, 8)) as i128,
            _ => {}
        }
    }
    0
}

fn pe_map(raw: &[u8]) -> Result<Vec<u8>, SmdaError> {
    let mut mapped: Vec<u8> = Vec::new();
    let pe = pe_offset(raw);
    if pe == 0 {
        return Ok(mapped);
    }
    let n = raw.len() as i128;
    let mut num_sections = 0i128;
    let mut header_size = 0xF8i128;
    if n >= pe + 8 {
        num_sections = super::util::from_le(take(raw, pe + 6, 2)) as i128;
        if pe_bitness(raw) == 64 {
            header_size = 0x108;
        }
    }
    let mut infos = Vec::new();
    if num_sections != 0 && n >= pe + header_size + num_sections * 0x28 {
        for k in 0..num_sections {
            let at = pe + header_size + k * 0x28 + 8;
            let vs = u32_at(raw, at) as i128;
            let vo = u32_at(raw, at + 4) as i128;
            let rs = u32_at(raw, at + 8) as i128;
            let ro = u32_at(raw, at + 12) as i128;
            infos.push((vs, vo, rs, ro));
        }
    }
    let mut max_virt = 0i128;
    let mut min_raw = 0xFFFF_FFFFi128;
    for &(vs, vo, rs, ro) in &infos {
        max_virt = max_virt.max(vs + vo).max(rs + vo);
        if ro > 0x200 {
            min_raw = min_raw.min(ro);
        }
    }
    if max_virt != 0 && max_virt < 100 * 1024 * 1024 {
        mapped = vec![0u8; max_virt as usize];
        let head = slice(raw, 0, min_raw).to_vec();
        set_slice(&mut mapped, 0, min_raw, &head);
    }
    for &(_, vo, rs, ro) in &infos {
        let content = slice(raw, ro, ro + rs).to_vec();
        check_size(mapped.len() as i128 + content.len() as i128)?;
        set_slice(&mut mapped, vo, vo + rs, &content);
    }
    Ok(mapped)
}

fn pe_code_areas(raw: &[u8]) -> Vec<(i128, i128)> {
    let Some(binary) = executable::pe::parse(raw, &executable::pe::ParserConfig::ALL) else {
        return Vec::new();
    };
    let base = pe_base(raw);
    let mut areas = Vec::new();
    for section in &binary.sections {
        if section.characteristics & 0x2000_0000 != 0 {
            let start = base + section.virtual_address as i128;
            let size = align(section.virtual_size as i128, 0x1000);
            areas.push((start, start + size));
        }
    }
    merge_code_areas(areas)
}

// ------------------------------------------------------------------------------------------
// ELF

struct ElfSection {
    typ: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    align: u64,
}

struct ElfSegment {
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

struct Elf {
    machine: u16,
    entry: u64,
    sections: Vec<ElfSection>,
    segments: Vec<ElfSegment>,
}

struct Rd<'a> {
    data: &'a [u8],
    big: bool,
}

impl Rd<'_> {
    fn get(&self, offset: u64, size: usize) -> Option<u64> {
        let start = usize::try_from(offset).ok()?;
        let b = self.data.get(start..start.checked_add(size)?)?;
        let mut v = 0u64;
        for k in 0..size {
            let byte = if self.big { b[k] } else { b[size - 1 - k] };
            v = (v << 8) | byte as u64;
        }
        Some(v)
    }
}

fn parse_elf(raw: &[u8]) -> Option<Elf> {
    if raw.len() < 16 || &raw[..4] != b"\x7FELF" {
        return None;
    }
    let is64 = match raw[4] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let r = Rd { data: raw, big: raw[5] == 2 };
    let w = if is64 { 8 } else { 4 };
    let machine = r.get(18, 2)? as u16;
    let entry = r.get(24, w)?;
    let (phoff, shoff) = (r.get(24 + w as u64, w)?, r.get(24 + 2 * w as u64, w)?);
    let base = 24 + 3 * w as u64 + 4 + 2;
    let phentsize = r.get(base, 2)?;
    let phnum = r.get(base + 2, 2)?;
    let shentsize = r.get(base + 4, 2)?;
    let shnum = r.get(base + 6, 2)?;
    let mut sections = Vec::new();
    if shoff != 0 && shentsize != 0 {
        for k in 0..shnum {
            let at = shoff + k * shentsize;
            let item = if is64 {
                (|| {
                    Some(ElfSection {
                        typ: r.get(at + 4, 4)? as u32,
                        flags: r.get(at + 8, 8)?,
                        addr: r.get(at + 16, 8)?,
                        offset: r.get(at + 24, 8)?,
                        size: r.get(at + 32, 8)?,
                        align: r.get(at + 48, 8)?,
                    })
                })()
            } else {
                (|| {
                    Some(ElfSection {
                        typ: r.get(at + 4, 4)? as u32,
                        flags: r.get(at + 8, 4)?,
                        addr: r.get(at + 12, 4)?,
                        offset: r.get(at + 16, 4)?,
                        size: r.get(at + 20, 4)?,
                        align: r.get(at + 32, 4)?,
                    })
                })()
            };
            match item {
                Some(s) => sections.push(s),
                None => break,
            }
        }
    }
    let mut segments = Vec::new();
    if phoff != 0 && phentsize != 0 {
        for k in 0..phnum {
            let at = phoff + k * phentsize;
            let item = if is64 {
                (|| {
                    Some(ElfSegment {
                        flags: r.get(at + 4, 4)? as u32,
                        offset: r.get(at + 8, 8)?,
                        vaddr: r.get(at + 16, 8)?,
                        filesz: r.get(at + 32, 8)?,
                        memsz: r.get(at + 40, 8)?,
                        align: r.get(at + 48, 8)?,
                    })
                })()
            } else {
                (|| {
                    Some(ElfSegment {
                        offset: r.get(at + 4, 4)?,
                        vaddr: r.get(at + 8, 4)?,
                        filesz: r.get(at + 16, 4)?,
                        memsz: r.get(at + 20, 4)?,
                        flags: r.get(at + 24, 4)? as u32,
                        align: r.get(at + 28, 4)?,
                    })
                })()
            };
            match item {
                Some(s) => segments.push(s),
                None => break,
            }
        }
    }
    Some(Elf { machine, entry, sections, segments })
}

/// `lief.parse(data)` for an ELF file; `None` where LIEF returns `None`.
fn lief_elf(raw: &[u8]) -> Option<Elf> {
    executable::elf::image(raw)?;
    parse_elf(raw)
}

const SHT_NOBITS: u32 = 8;

fn section_content<'a>(raw: &'a [u8], s: &ElfSection) -> &'a [u8] {
    if s.typ == SHT_NOBITS || s.size == 0 {
        return &[];
    }
    match s.offset.checked_add(s.size) {
        Some(end) if end <= raw.len() as u64 => &raw[s.offset as usize..end as usize],
        _ => &[],
    }
}

fn segment_content<'a>(raw: &'a [u8], s: &ElfSegment) -> &'a [u8] {
    match s.offset.checked_add(s.filesz) {
        Some(end) if end <= raw.len() as u64 => &raw[s.offset as usize..end as usize],
        _ => &[],
    }
}

const SYS_MAXSIZE: i128 = i64::MAX as i128;

fn has_bogus_sections(elf: &Elf, base: i128) -> bool {
    let mut max_va = 0i128;
    for s in &elf.sections {
        if s.addr != 0 {
            max_va = max_va.max(s.size as i128 + s.addr as i128);
        }
    }
    max_va - base > SYS_MAXSIZE
}

fn elf_base(elf: &Elf) -> i128 {
    let mut candidates = vec![0xFFFF_FFFF_FFFF_FFFFi128];
    if !has_bogus_sections(elf, 0) {
        for s in &elf.sections {
            if s.addr != 0 {
                let addr = s.addr as i128 - s.offset as i128;
                if addr >= 0 {
                    candidates.push(addr);
                }
            }
        }
    } else {
        for s in &elf.segments {
            if s.vaddr != 0 {
                candidates.push(s.vaddr as i128);
            }
        }
    }
    if candidates.len() > 1 {
        *candidates.iter().min().unwrap()
    } else {
        0
    }
}

fn elf_map(raw: &[u8], elf: &Elf) -> Result<Vec<u8>, SmdaError> {
    let base = elf_base(elf);
    let mut max_va = 0i128;
    let mut min_raw = 0xFFFF_FFFF_FFFF_FFFFi128;
    let mut sections: Vec<&ElfSection> = elf.sections.iter().collect();
    sections.sort_by(|a, b| b.size.cmp(&a.size));
    if !has_bogus_sections(elf, 0) {
        for s in &sections {
            if s.addr == 0 {
                continue;
            }
            max_va = max_va.max(s.size as i128 + s.addr as i128);
            min_raw = min_raw.min(s.offset as i128);
        }
    }
    for s in &elf.segments {
        if s.vaddr == 0 {
            continue;
        }
        max_va = max_va.max(s.memsz as i128 + s.vaddr as i128);
        min_raw = min_raw.min(s.offset as i128);
    }
    if max_va == 0 {
        return Ok(Vec::new());
    }
    let virtual_size = max_va - base;
    let size = align(virtual_size, 0x1000);
    check_size(size)?;
    let mut mapped = vec![0u8; size.max(0) as usize];
    let mut segments: Vec<&ElfSegment> = elf.segments.iter().collect();
    segments.sort_by(|a, b| b.filesz.cmp(&a.filesz));
    for s in segments {
        if s.vaddr == 0 {
            continue;
        }
        let rva = s.vaddr as i128 - base;
        let content = segment_content(raw, s);
        let phys = s.filesz as i128;
        let clen = content.len() as i128;
        check_size(rva + phys)?;
        if clen != phys {
            if clen < phys {
                set_slice(&mut mapped, rva, rva + clen, content);
                let zeros = vec![0u8; (phys - clen) as usize];
                set_slice(&mut mapped, rva + clen, rva + phys, &zeros);
            } else {
                return Err(SmdaError::new(
                    "AssertionError",
                    "Received more content than physical size, which should never be possible?",
                ));
            }
        } else {
            set_slice(&mut mapped, rva, rva + phys, content);
        }
    }
    if !has_bogus_sections(elf, base) {
        for s in sections {
            if s.addr == 0 {
                continue;
            }
            let rva = s.addr as i128 - base;
            let mut content = section_content(raw, s).to_vec();
            check_size(rva + s.size as i128)?;
            if (content.len() as u64) < s.size {
                content.resize(s.size as usize, 0);
            }
            set_slice(&mut mapped, rva, rva + s.size as i128, &content);
        }
    }
    if min_raw != 0 {
        let head = slice(raw, 0, min_raw).to_vec();
        set_slice(&mut mapped, 0, min_raw, &head);
    }
    Ok(mapped)
}

fn elf_code_areas(elf: &Elf) -> Result<Vec<(i128, i128)>, SmdaError> {
    let zero = || SmdaError::new("ZeroDivisionError", "integer modulo by zero");
    let mut areas = Vec::new();
    for s in &elf.sections {
        if s.flags & 4 != 0 {
            let start = s.addr as i128;
            let mut size = s.size as i128;
            let alignment = s.align as i128;
            if alignment == 0 {
                return Err(zero());
            }
            if size % alignment != 0 {
                size += alignment - size % alignment;
            }
            areas.push((start, start + size));
        }
    }
    let mut segments: Vec<&ElfSegment> = elf.segments.iter().collect();
    segments.sort_by(|a, b| b.filesz.cmp(&a.filesz));
    for s in segments {
        // smda tests the segment flags for the section flag `SHF_EXECINSTR` (4), which is the
        // segment flag `PF_R`.
        if s.flags & 4 != 0 {
            let start = s.vaddr as i128;
            let mut size = s.memsz as i128;
            let alignment = s.align as i128;
            if alignment == 0 {
                return Err(zero());
            }
            if size % alignment != 0 {
                size += alignment - size % alignment;
            }
            areas.push((start, start + size));
        }
    }
    Ok(merge_code_areas(areas))
}

// ------------------------------------------------------------------------------------------
// Mach-O

const MACHO_CPU_X86_64: u32 = 0x0100_0007;

fn macho_section_content<'a>(raw: &'a [u8], s: &executable::macho::Section) -> &'a [u8] {
    let kind = s.flags & 0xFF;
    if matches!(kind, 0x01 | 0x0C | 0x12) {
        return &[];
    }
    let end = s.offset as u64 + s.size;
    if end <= raw.len() as u64 {
        &raw[s.offset as usize..end as usize]
    } else {
        &[]
    }
}

fn macho_base(binary: &executable::macho::Binary) -> i128 {
    let mut candidates = vec![0xFFFF_FFFF_FFFF_FFFFi128, binary.imagebase() as i128];
    for s in &binary.sections {
        if s.virtual_address != 0 {
            candidates.push(s.virtual_address as i128 - s.offset as i128);
        }
    }
    *candidates.iter().min().unwrap()
}

fn macho_load(raw: &[u8]) -> Result<Loaded, SmdaError> {
    let binaries = executable::macho::parse(raw).ok_or_else(|| attribute_error("sections"))?;
    let binary = binaries.first().ok_or_else(|| attribute_error("sections"))?;
    let base = macho_base(binary);
    // mapBinary
    let mut max_va = 0i128;
    let mut min_raw = 0xFFFF_FFFF_FFFF_FFFFi128;
    let mut sections: Vec<&executable::macho::Section> = binary.sections.iter().collect();
    sections.sort_by(|a, b| b.size.cmp(&a.size));
    for s in &sections {
        if s.virtual_address == 0 {
            continue;
        }
        max_va = max_va.max(s.size as i128 + s.virtual_address as i128);
        min_raw = min_raw.min(s.offset as i128);
    }
    for s in &binary.segments {
        if s.virtual_address == 0 {
            continue;
        }
        max_va = max_va.max(s.virtual_size as i128 + s.virtual_address as i128);
        min_raw = min_raw.min(s.file_offset as i128);
    }
    let mut mapped = Vec::new();
    if max_va != 0 {
        let size = align(max_va - base, 0x1000);
        check_size(size)?;
        mapped = vec![0u8; size.max(0) as usize];
        let mut order: Vec<usize> = (0..binary.segments.len()).collect();
        order.sort_by(|a, b| binary.segments[*b].file_size.cmp(&binary.segments[*a].file_size));
        for k in order {
            let s = &binary.segments[k];
            if s.virtual_address == 0 {
                continue;
            }
            let rva = s.virtual_address as i128 - base;
            let content = binary.segment_content(k);
            if content.len() as u64 != s.file_size {
                return Err(SmdaError::new("AssertionError", ""));
            }
            check_size(rva + s.file_size as i128)?;
            set_slice(&mut mapped, rva, rva + s.file_size as i128, content);
        }
        for s in sections {
            if s.virtual_address == 0 {
                continue;
            }
            let rva = s.virtual_address as i128 - base;
            let content = macho_section_content(raw, s);
            if content.len() as u64 == s.size {
                check_size(rva + s.size as i128)?;
                set_slice(&mut mapped, rva, rva + s.size as i128, content);
            }
        }
        if min_raw != 0 {
            let head = slice(raw, 0, min_raw).to_vec();
            set_slice(&mut mapped, 0, min_raw, &head);
        }
    }
    let bitness = if binary.header.cpu_type == MACHO_CPU_X86_64 {
        64
    } else {
        // `lief.MachO.Header.CPU_TYPES` does not exist in the LIEF that smda runs with.
        return Err(SmdaError::new(
            "AttributeError",
            "type object 'lief._lief.MachO.Header' has no attribute 'CPU_TYPES'",
        ));
    };
    let ins_flags: u32 = 0x8000_0000 | 0x0400_0000 | 0x400;
    let mut areas = Vec::new();
    for s in &binary.sections {
        if s.flags & 0xFFFF_FF00 & ins_flags != 0 {
            let start = s.virtual_address as i128;
            let mut size = s.size as i128;
            let alignment = s.align as i128;
            if alignment != 0 && size % alignment != 0 {
                size += alignment - size % alignment;
            }
            areas.push((start, start + size));
        }
    }
    Ok(Loaded { binary: mapped, base_addr: base, bitness, code_areas: merge_code_areas(areas) })
}

// ------------------------------------------------------------------------------------------

/// `MemoryFileLoader(buffer, map_file=True)`.
pub(crate) fn load(raw: &[u8]) -> Result<Loaded, SmdaError> {
    if raw.starts_with(b"MZ") {
        return Ok(Loaded {
            binary: pe_map(raw)?,
            base_addr: pe_base(raw),
            bitness: pe_bitness(raw),
            code_areas: pe_code_areas(raw),
        });
    }
    if raw.starts_with(b"\x7FELF") {
        let elf = lief_elf(raw).ok_or_else(|| attribute_error("sections"))?;
        let binary = elf_map(raw, &elf)?;
        let base_addr = elf_base(&elf);
        let bitness = match elf.machine {
            62 => 64,
            3 => 32,
            _ => 0,
        };
        let code_areas = elf_code_areas(&elf)?;
        return Ok(Loaded { binary, base_addr, bitness, code_areas });
    }
    if raw.starts_with(b"\xCE\xFA\xED\xFE") || raw.starts_with(b"\xCF\xFA\xED\xFE") {
        return macho_load(raw);
    }
    if raw.starts_with(b"IDR Knowledge Base File") {
        return Err(SmdaError::new("NotImplementedError", "Delphi knowledge base files are not supported"));
    }
    Ok(Loaded { binary: Vec::new(), base_addr: 0, bitness: 0, code_areas: Vec::new() })
}

/// `BinaryInfo.getOep()`: the entry point as LIEF reports it (an RVA for PE files, an address
/// for ELF files).
pub(crate) fn oep(raw: &[u8]) -> Option<i128> {
    if raw.starts_with(b"MZ") {
        let binary = executable::pe::parse(raw, &executable::pe::ParserConfig::ALL)?;
        return Some(binary.optional_header.addressof_entrypoint as i128);
    }
    if raw.starts_with(b"\x7FELF") {
        return lief_elf(raw).map(|e| e.entry as i128);
    }
    None
}

/// `BinaryInfo.getSections()`: name, start and end of every PE section.
pub(crate) fn pe_sections(raw: &[u8], base: i128) -> Vec<(String, i128, i128)> {
    if !raw.starts_with(b"MZ") {
        return Vec::new();
    }
    let Some(binary) = executable::pe::parse(raw, &executable::pe::ParserConfig::ALL) else {
        return Vec::new();
    };
    binary
        .sections
        .iter()
        .map(|s| {
            let start = base + s.virtual_address as i128;
            let size = align(s.virtual_size as i128, 0x1000);
            (executable::ascii(s.name()), start, start + size)
        })
        .collect()
}

/// The addresses that the API resolvers know (`WinApiResolver` for the import address table
/// of a PE file, `ElfApiResolver` for relocations of imported functions in an ELF file).
pub(crate) fn api_addresses(raw: &[u8], base: i128) -> HashSet<i128> {
    let mut out = HashSet::new();
    if raw.starts_with(b"MZ") {
        if let Some(binary) = executable::pe::parse(raw, &executable::pe::ParserConfig::ALL) {
            for import in &binary.imports {
                for entry in &import.entries {
                    if !entry.name.is_empty() || entry.is_ordinal() {
                        out.insert(entry.iat_address as i128 + base);
                    }
                }
            }
        }
    } else if raw.starts_with(b"\x7FELF") {
        if let Some(image) = executable::elf::image(raw) {
            let imported: HashSet<&str> = image
                .symbols
                .iter()
                .filter_map(|s| match s {
                    ImageSymbol::Elf { name, imported: true, function: true, .. } => Some(name.as_str()),
                    _ => None,
                })
                .collect();
            for binding in &image.bindings {
                if let Some(name) = &binding.symbol {
                    if imported.contains(name.as_str()) {
                        out.insert(binding.address as i128);
                    }
                }
            }
        }
    }
    out
}

/// The function symbols of `ElfSymbolProvider` (entry point, exported functions, function
/// symbols, and the addresses of relocations with a symbol).
pub(crate) fn elf_symbol_addresses(raw: &[u8]) -> Vec<i128> {
    let mut out = Vec::new();
    if !raw.starts_with(b"\x7FELF") {
        return out;
    }
    let (Some(elf), Some(image)) = (parse_elf(raw), executable::elf::image(raw)) else {
        return out;
    };
    out.push(elf.entry as i128);
    for s in &image.symbols {
        if let ImageSymbol::Elf { value, exported: true, function: true, .. } = s {
            out.push(*value as i128);
        }
    }
    for s in &image.symbols {
        if let ImageSymbol::Elf { value, function: true, .. } = s {
            if *value != 0 {
                out.push(*value as i128);
            }
        }
    }
    for binding in &image.bindings {
        if binding.symbol.is_some() {
            out.push(binding.address as i128);
        }
    }
    for r in &image.relocations {
        if let ImageRelocation::Elf { symbol: Some(_), address, .. } = r {
            out.push(*address as i128);
        }
    }
    out
}
