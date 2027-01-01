//! The properties of ELF files that the reference reads from LIEF.
//!
//! A port of the parts of `LIEF::ELF::Parser` (LIEF 0.17.6, `src/ELF/Parser.cpp` and
//! `Parser.tcc`) that determine what `refinery.lib.executable` reads: the header, sections,
//! segments, the dynamic table, dynamic and static symbols and the relocations. It follows the
//! parser step by step, including its limits, the order in which it reads, and the quirks of its
//! stream (see [`Stream`]), because all of these change what LIEF reports for malformed files.

mod reloc_types;

use super::{
    ascii, modes, ElfRelocationKind, Format, Image, ImageBinding, ImageRelocation, ImageSection, ImageSegment,
    ImageSymbol, LiefArch,
};

const NB_MAX_SYMBOLS: u32 = 1_000_000;
const DELTA_NB_SYMBOLS: u32 = 3000;
const NB_MAX_SEGMENTS: u32 = 10_000;
const NB_MAX_RELOCATIONS: u32 = 3_000_000;
const NB_MAX_DYNAMIC_ENTRIES: usize = 1000;
const MAX_SEGMENT_SIZE: u64 = 3 << 30;
const MAX_SECTION_SIZE: u64 = 2 << 30;
const MAX_MEMORY_SIZE: u64 = 6 << 30;

// e_machine values
const EM_SPARC: u16 = 2;
const EM_386: u16 = 3;
const EM_M68K: u16 = 4;
const EM_IAMCU: u16 = 6;
const EM_MIPS: u16 = 8;
const EM_MIPS_RS3_LE: u16 = 10;
const EM_PPC: u16 = 20;
const EM_PPC64: u16 = 21;
const EM_S390: u16 = 22;
const EM_ARM: u16 = 40;
const EM_ALPHA: u16 = 41;
const EM_SH: u16 = 42;
const EM_SPARCV9: u16 = 43;
const EM_ARC: u16 = 45;
const EM_H8_300: u16 = 46;
const EM_IA_64: u16 = 50;
const EM_X86_64: u16 = 62;
const EM_CRIS: u16 = 76;
const EM_OPENRISC: u16 = 92;
const EM_XTENSA: u16 = 94;
const EM_ALTERA_NIOS2: u16 = 113;
const EM_HEXAGON: u16 = 164;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;
const EM_BPF: u16 = 247;
const EM_LOONGARCH: u16 = 258;

// section types
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHF_ALLOC: u64 = 2;

// segment types
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

// dynamic tags, as LIEF maps them with `DynamicEntry::from_value`
const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_HASH: u64 = 4;
const DT_GNU_HASH: u64 = 0x6FFF_FEF5;
const DT_ANDROID_REL: u64 = 0x6000_000F;
const DT_ANDROID_RELSZ: u64 = 0x6000_0010;
const DT_ANDROID_RELA: u64 = 0x6000_0011;
const DT_ANDROID_RELASZ: u64 = 0x6000_0012;
const DT_ANDROID_RELR: u64 = 0x6FFF_E000;
const DT_ANDROID_RELRSZ: u64 = 0x6FFF_E001;
const DT_UNKNOWN: u64 = u64::MAX;

/// The stream from which LIEF parses: the data handler of the binary. Its buffer can grow when
/// LIEF reserves room for a section or segment beyond its end; the added bytes are zeros, which
/// is modelled with a size that can exceed the data.
struct Stream<'a> {
    data: &'a [u8],
    size: u64,
    pos: u64,
    big: bool,
}

impl<'a> Stream<'a> {
    fn bytes(&self, offset: u64, n: u64) -> Option<Vec<u8>> {
        if offset > self.size || offset.checked_add(n)? > self.size {
            return None;
        }
        Some((offset..offset + n).map(|k| self.data.get(k as usize).copied().unwrap_or(0)).collect())
    }

    fn byte_at(&self, offset: u64) -> u8 {
        self.data.get(offset as usize).copied().unwrap_or(0)
    }

    fn uint_at(&self, offset: u64, n: u64) -> Option<u64> {
        let b = self.bytes(offset, n)?;
        let mut value = 0u64;
        if self.big {
            for x in b.iter() {
                value = value << 8 | *x as u64;
            }
        } else {
            for x in b.iter().rev() {
                value = value << 8 | *x as u64;
            }
        }
        Some(value)
    }

    fn read(&mut self, n: u64) -> Option<u64> {
        let value = self.uint_at(self.pos, n)?;
        self.pos += n;
        Some(value)
    }

    fn ok(&self) -> bool {
        self.pos < self.size
    }

    /// `BinaryStream::peek_string_at`: it never fails, but a string that runs into the end of
    /// the stream loses its last character, and one that starts on the last byte is empty.
    fn string_at(&self, offset: u64) -> Vec<u8> {
        let size = self.size;
        if !(offset < size && offset.wrapping_add(1) < size) {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut off = offset;
        loop {
            let c = self.byte_at(off);
            off += 1;
            out.push(c);
            if c == 0 || off >= size {
                break;
            }
        }
        out.pop();
        if let Some(end) = out.iter().position(|b| *b == 0) {
            out.truncate(end);
        }
        out
    }

    /// `BinaryStream::read_sleb128`, with the shift semantics of x86.
    fn sleb128(&mut self) -> Option<u64> {
        let mut value: i64 = 0;
        let mut shift: u32 = 0;
        let mut byte;
        loop {
            byte = self.read(1)? as u8;
            value = value.wrapping_add(((byte & 0x7F) as i64).wrapping_shl(shift));
            shift += 7;
            if byte < 128 {
                break;
            }
        }
        if byte & 0x40 != 0 {
            value |= (-1i64).wrapping_shl(shift);
        }
        Some(value as u64)
    }
}

/// A view of a byte span with the reading functions of the stream.
fn span_stream<'a>(data: &'a [u8], big: bool) -> Stream<'a> {
    Stream { data, size: data.len() as u64, pos: 0, big }
}

#[derive(Debug, Clone, Default)]
struct Section {
    name: Vec<u8>,
    typ: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    /// `sh_info`: the section that a relocation section applies to; not reported.
    #[allow(dead_code)]
    info: u32,
    align: u64,
    /// Whether the data handler has a node for the content of the section.
    has_node: bool,
}

#[derive(Debug, Clone, Default)]
struct Segment {
    typ: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    handler_size: u64,
    sections: Vec<usize>,
}

impl Segment {
    fn is_load(&self) -> bool {
        self.typ == PT_LOAD
    }
}

#[derive(Debug, Clone, Default)]
struct Symbol {
    name: Vec<u8>,
    value: u64,
    size: u64,
    typ: u8,
    bind: u8,
    shndx: u16,
    section: Option<usize>,
}

impl Symbol {
    fn is_function(&self) -> bool {
        self.typ == 2
    }

    fn is_exported(&self, _arch: u16) -> bool {
        self.shndx != 0
            && (self.value != 0 || self.size > 0)
            && (self.bind == 1 || self.bind == 2)
            && matches!(self.typ, 1 | 2 | 10)
    }

    fn is_imported(&self, arch: u16) -> bool {
        let mut imported = self.shndx == 0;
        let lenient = matches!(arch, EM_MIPS | 51 | EM_MIPS_RS3_LE | EM_PPC | EM_PPC64 | EM_RISCV);
        if !lenient {
            imported = imported && self.value == 0;
        }
        imported && !self.name.is_empty() && (self.bind == 1 || self.bind == 2) && matches!(self.typ, 1 | 2 | 10)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    None,
    PltGot,
    Dynamic,
    Object,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymRef {
    Dynamic(usize),
    Symtab(usize),
}

#[derive(Debug, Clone)]
struct Relocation {
    address: u64,
    typ: u32,
    info: u32,
    addend: i64,
    symbol: Option<SymRef>,
    purpose: Purpose,
}

struct Parser<'a> {
    s: Stream<'a>,
    /// `Header::CLASS` as determined by the parser: true for ELF64.
    is64: bool,
    ident: [u8; 16],
    file_type: u16,
    machine: u16,
    entrypoint: u64,
    phoff: u64,
    shoff: u64,
    phnum: u32,
    shnum: u32,
    shstrndx: u32,
    sections: Vec<Section>,
    segments: Vec<Segment>,
    dynamic: Vec<(u64, u64)>,
    dynsyms: Vec<Symbol>,
    symtab: Vec<Symbol>,
    relocations: Vec<Relocation>,
}

fn endianness_of_machine(machine: u16) -> Option<bool> {
    match machine {
        EM_H8_300 | EM_SPARC | EM_SPARCV9 | EM_S390 | EM_M68K | EM_OPENRISC => Some(true),
        EM_HEXAGON | EM_ALPHA | EM_ALTERA_NIOS2 | EM_CRIS | EM_386 | EM_X86_64 | EM_LOONGARCH => Some(false),
        _ => None,
    }
}

const BOTH_ENDIANNESS: [u16; 9] = [EM_AARCH64, EM_ARM, EM_SH, EM_XTENSA, EM_ARC, EM_MIPS, EM_PPC, EM_PPC64, EM_IA_64];

/// `determine_elf_endianess`: whether the parser reads the file as big endian.
fn determine_big_endian(data: &[u8]) -> bool {
    let mut from_ident: Option<bool> = None;
    if data.len() >= 16 {
        match data[5] {
            1 => from_ident = Some(false),
            2 => from_ident = Some(true),
            _ => {}
        }
    }
    let (mut machine, mut swapped) = (0u16, 0u16);
    if data.len() >= 20 {
        machine = u16::from_le_bytes([data[18], data[19]]);
        swapped = u16::from_be_bytes([data[18], data[19]]);
    }
    if let Some(big) = endianness_of_machine(machine) {
        return big;
    }
    if let Some(big) = endianness_of_machine(swapped) {
        return big;
    }
    if BOTH_ENDIANNESS.contains(&machine) {
        return false;
    }
    if BOTH_ENDIANNESS.contains(&swapped) {
        return true;
    }
    from_ident.unwrap_or(false)
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8]) -> Parser<'a> {
        let big = determine_big_endian(data);
        Parser {
            s: Stream { data, size: data.len() as u64, pos: 0, big },
            is64: false,
            ident: [0; 16],
            file_type: 0,
            machine: 0,
            entrypoint: 0,
            phoff: 0,
            shoff: 0,
            phnum: 0,
            shnum: 0,
            shstrndx: 0,
            sections: Vec::new(),
            segments: Vec::new(),
            dynamic: Vec::new(),
            dynsyms: Vec::new(),
            symtab: Vec::new(),
            relocations: Vec::new(),
        }
    }

    fn word(&self) -> u64 {
        if self.is64 {
            8
        } else {
            4
        }
    }

    fn sym_size(&self) -> u64 {
        if self.is64 {
            24
        } else {
            16
        }
    }

    fn dyn_size(&self) -> u64 {
        if self.is64 {
            16
        } else {
            8
        }
    }

    fn rel_size(&self, rela: bool) -> u64 {
        match (self.is64, rela) {
            (true, true) => 24,
            (true, false) => 16,
            (false, true) => 12,
            (false, false) => 8,
        }
    }

    /// `Parser::init`, followed by `parse_binary`. Returns false if nothing beyond the
    /// identification could be parsed.
    fn run(&mut self) {
        let data = self.s.data;
        if data.len() < 16 {
            return;
        }
        let mut ident = [0u8; 16];
        ident.copy_from_slice(&data[..16]);
        // determine_elf_target
        let from_ident = match ident[4] {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        };
        let file_type = self.s.uint_at(16, 2).map(|v| v as u16).unwrap_or(0);
        let mut from_machine = None;
        if let Some(machine) = self.s.uint_at(18, 2) {
            from_machine = match machine as u16 {
                EM_AARCH64 | EM_X86_64 | EM_PPC64 | EM_SPARCV9 => Some(true),
                EM_386 | EM_ARM | EM_PPC => Some(false),
                _ => None,
            };
        }
        let class = match (from_machine, from_ident) {
            (Some(m), Some(i)) => {
                let machine = self.s.uint_at(18, 2).unwrap_or(0) as u16;
                if m == i || file_type == 1 || (!i && (machine == EM_X86_64 || machine == EM_AARCH64)) {
                    Some(i)
                } else {
                    Some(m)
                }
            }
            (Some(m), None) => Some(m),
            (None, i) => i,
        };
        let Some(is64) = class else { return };
        self.is64 = is64;
        self.parse_header();
        if self.shoff > 0 {
            self.parse_sections();
        }
        if self.phoff > 0 {
            self.parse_segments();
        }
        if let Some(index) = self.segments.iter().position(|s| s.typ == PT_DYNAMIC) {
            self.parse_dyn_table(index);
        }
        self.process_dynamic_table();
        if let Some(symtab) = self.sections.iter().position(|s| s.typ == SHT_SYMTAB) {
            let section = &self.sections[symtab];
            let count = ((section.size / self.sym_size()) as u32).min(NB_MAX_SYMBOLS);
            let link = section.link as usize;
            if !(link == 0 || link >= self.sections.len()) {
                let (offset, strings) = (section.offset, self.sections[link].offset);
                self.parse_symtab_symbols(offset, count, strings);
            }
        }
        let skip_allocated = !self.relocations.is_empty();
        for index in 0..self.sections.len() {
            let section = &self.sections[index];
            if skip_allocated && section.flags & SHF_ALLOC != 0 {
                continue;
            }
            match section.typ {
                SHT_REL => self.parse_section_relocations(index, false),
                SHT_RELA => self.parse_section_relocations(index, true),
                _ => {}
            }
        }
    }

    fn parse_header(&mut self) {
        let s = &mut self.s;
        s.pos = 0;
        self.ident.copy_from_slice(&s.data[..16]);
        s.pos = 16;
        let word = if self.is64 { 8 } else { 4 };
        macro_rules! field {
            ($n:expr) => {
                match s.read($n) {
                    Some(v) => v,
                    None => return,
                }
            };
        }
        self.file_type = field!(2) as u16;
        self.machine = field!(2) as u16;
        let _version = field!(4);
        self.entrypoint = field!(word);
        self.phoff = field!(word);
        self.shoff = field!(word);
        let _flags = field!(4);
        let _ehsize = field!(2);
        let _phentsize = field!(2);
        self.phnum = match s.read(2) {
            Some(v) => v as u32,
            None => match s.read(1) {
                Some(v) => v as u32,
                None => return,
            },
        };
        let _shentsize = field!(2);
        self.shnum = field!(2) as u32;
        self.shstrndx = field!(2) as u32;
    }

    fn parse_sections(&mut self) {
        let mut names: Vec<u32> = Vec::new();
        self.s.pos = self.shoff;
        for _ in 0..self.shnum {
            let Some(header) = self.read_shdr() else { break };
            let (mut section, name) = header;
            let start = section.offset;
            let end = start.wrapping_add(section.size);
            let access = !(start > self.s.size || end > self.s.size);
            if section.size > 0 && access {
                let mut read_size = section.size;
                if (read_size as u32 as i32) < 0 {
                    read_size = MAX_SECTION_SIZE;
                }
                if read_size > MAX_SECTION_SIZE {
                    read_size = MAX_SECTION_SIZE;
                }
                if !self.reserve(section.offset, read_size) {
                    break;
                }
                section.has_node = read_size == section.size;
            }
            names.push(name);
            self.sections.push(section);
        }
        let index = self.shstrndx as usize;
        if index >= self.sections.len() {
            return;
        }
        let base = self.sections[index].offset;
        for (k, name) in names.iter().enumerate() {
            let text = self.s.string_at(base.wrapping_add(*name as u64));
            self.sections[k].name = text;
        }
    }

    /// `DataHandler::Handler::reserve`.
    fn reserve(&mut self, offset: u64, size: u64) -> bool {
        let full = (offset as i64).wrapping_add(size as i64);
        if full < 0 || full as u64 > MAX_MEMORY_SIZE {
            return false;
        }
        let end = offset.wrapping_add(size);
        if self.s.size < end {
            self.s.size = end;
        }
        true
    }

    fn read_shdr(&mut self) -> Option<(Section, u32)> {
        let w = self.word();
        let start = self.s.pos;
        let size = if self.is64 { 64 } else { 40 };
        self.s.bytes(start, size)?;
        let s = &mut self.s;
        let name = s.read(4)? as u32;
        let typ = s.read(4)? as u32;
        let flags = s.read(w)?;
        let addr = s.read(w)?;
        let offset = s.read(w)?;
        let size = s.read(w)?;
        let link = s.read(4)? as u32;
        let info = s.read(4)? as u32;
        let align = s.read(w)?;
        let _entsize = s.read(w)?;
        Some((Section { name: Vec::new(), typ, flags, addr, offset, size, link, info, align, has_node: false }, name))
    }

    fn parse_segments(&mut self) {
        let count = self.phnum.min(NB_MAX_SEGMENTS);
        self.s.pos = self.phoff;
        for _ in 0..count {
            let size = if self.is64 { 56 } else { 32 };
            if self.s.bytes(self.s.pos, size).is_none() {
                break;
            }
            let s = &mut self.s;
            let mut seg = Segment::default();
            if self.is64 {
                seg.typ = s.read(4).unwrap_or(0) as u32;
                let _flags = s.read(4);
                seg.offset = s.read(8).unwrap_or(0);
                seg.vaddr = s.read(8).unwrap_or(0);
                let _paddr = s.read(8);
                seg.filesz = s.read(8).unwrap_or(0);
                seg.memsz = s.read(8).unwrap_or(0);
                let _align = s.read(8);
            } else {
                seg.typ = s.read(4).unwrap_or(0) as u32;
                seg.offset = s.read(4).unwrap_or(0);
                seg.vaddr = s.read(4).unwrap_or(0);
                let _paddr = s.read(4);
                seg.filesz = s.read(4).unwrap_or(0);
                seg.memsz = s.read(4).unwrap_or(0);
                let _flags = s.read(4);
                let _align = s.read(4);
            }
            seg.handler_size = seg.filesz;
            if 0 < seg.filesz && seg.filesz < MAX_SEGMENT_SIZE {
                let mut read_size = seg.filesz;
                if read_size > self.s.size {
                    read_size = self.s.size;
                }
                seg.handler_size = read_size;
                let corrupted = seg.offset > self.s.size || seg.offset.wrapping_add(read_size) > self.s.size;
                if !corrupted && !self.reserve(seg.offset, read_size) {
                    break;
                }
            }
            for (k, section) in self.sections.iter().enumerate() {
                if check_section_in_segment(section, &seg) {
                    seg.sections.push(k);
                }
            }
            self.segments.push(seg);
        }
    }

    /// `Segment::content`.
    fn segment_content(&self, index: usize) -> (u64, u64) {
        let seg = &self.segments[index];
        let size = self.s.size;
        let hs = if seg.handler_size > 0 { seg.handler_size } else { seg.filesz };
        if seg.offset >= size {
            return (0, 0);
        }
        match seg.offset.checked_add(hs) {
            Some(end) if end <= size => (seg.offset, hs),
            _ => (0, 0),
        }
    }

    fn virtual_address_to_offset(&self, address: u64) -> Option<u64> {
        let seg = self.segments.iter().find(|s| {
            s.is_load() && s.vaddr <= address && address < s.vaddr.wrapping_add(s.memsz)
        })?;
        let base = seg.vaddr.wrapping_sub(seg.offset);
        Some(address.wrapping_sub(base))
    }

    fn segment_from_virtual_address(&self, address: u64) -> Option<usize> {
        self.segments.iter().position(|s| s.vaddr <= address && address < s.vaddr.wrapping_add(s.memsz))
    }

    fn get(&self, tag: u64) -> Option<u64> {
        self.dynamic.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v)
    }


    /// `DynamicEntry::from_value`.
    fn tag(&self, raw: u64) -> u64 {
        let os = (0x6000_0000..=0x6FFF_FFFF).contains(&raw);
        let proc = (0x7000_0000..=0x7FFF_FFFF).contains(&raw);
        if os && self.machine == EM_IA_64 {
            return 0x8_0000_0000 + raw;
        }
        if proc {
            let disc: u64 = match self.machine {
                EM_AARCH64 => 0x2_0000_0000,
                EM_MIPS_RS3_LE | EM_MIPS => 0x1_0000_0000,
                EM_HEXAGON => 0x3_0000_0000,
                EM_PPC => 0x4_0000_0000,
                EM_PPC64 => 0x5_0000_0000,
                EM_RISCV => 0x6_0000_0000,
                EM_X86_64 => 0x7_0000_0000,
                EM_IA_64 => 0x8_0000_0000,
                _ => return DT_UNKNOWN,
            };
            return disc + raw;
        }
        raw
    }

    fn read_dyn(&self, s: &mut Stream) -> Option<(u64, u64)> {
        let size = self.dyn_size();
        s.bytes(s.pos, size)?;
        if self.is64 {
            let tag = s.read(8)?;
            let value = s.read(8)?;
            Some((tag, value))
        } else {
            let tag = s.read(4)? as u32 as i32 as i64 as u64;
            let value = s.read(4)?;
            Some((tag, value))
        }
    }

    fn parse_dyn_table(&mut self, dyn_index: usize) {
        let pt = self.segments[dyn_index].clone();
        let dyn_start = pt.vaddr;
        let dyn_end = dyn_start.wrapping_add(pt.memsz);
        let mut wrapping: Option<usize> = None;
        for (k, seg) in self.segments.iter().enumerate() {
            if !seg.is_load() {
                continue;
            }
            let load_start = seg.vaddr;
            let load_end = load_start.wrapping_add(seg.memsz);
            if !(load_start <= dyn_start && dyn_start < load_end) {
                continue;
            }
            if !(load_start < dyn_end && dyn_end <= load_end) {
                continue;
            }
            wrapping = Some(k);
        }
        match wrapping {
            None => {
                let saved = self.s.pos;
                self.s.pos = pt.offset;
                // get_dynamic_string_table(&stream) on the main stream: if it finds no DT_STRTAB
                // in the scan, its fallback moves the main stream to after the PT_DYNAMIC entries.
                let strtab_found = self.scan_for_strtab_main();
                if !strtab_found {
                    self.fallback_strtab_from_segment();
                }
                let mut s = Stream { data: self.s.data, size: self.s.size, pos: self.s.pos, big: self.s.big };
                self.parse_dynamic_entries(&mut s);
                self.s.pos = saved;
            }
            Some(k) => {
                let (offset, length) = self.segment_content(k);
                if length == 0 {
                    return;
                }
                let rel = (pt.vaddr as i64).wrapping_sub(self.segments[k].vaddr as i64);
                if rel < 0 || rel as u64 >= length {
                    return;
                }
                let start = offset + rel as u64;
                let end = offset + length;
                let data = self.s.data;
                let slice: Vec<u8> = (start..end).map(|i| data.get(i as usize).copied().unwrap_or(0)).collect();
                let mut s = span_stream(&slice, self.s.big);
                self.parse_dynamic_entries(&mut s);
            }
        }
    }

    /// The scan of `get_dynamic_string_table_from_segments` over the main stream, which starts
    /// at its current position and restores it. True if it found a `DT_STRTAB`, after which the
    /// function returns whether or not the address can be translated.
    fn scan_for_strtab_main(&mut self) -> bool {
        let mut s = Stream { data: self.s.data, size: self.s.size, pos: self.s.pos, big: self.s.big };
        let mut count = 0;
        while s.ok() {
            count += 1;
            if count > NB_MAX_DYNAMIC_ENTRIES {
                break;
            }
            let Some((tag, value)) = self.read_dyn(&mut s) else { break };
            if self.tag(tag) == DT_STRTAB {
                let _ = value;
                return true;
            }
        }
        false
    }

    /// The last part of `get_dynamic_string_table_from_segments`, which reads the entries of the
    /// `PT_DYNAMIC` segment with the main stream.
    fn fallback_strtab_from_segment(&mut self) {
        let Some(index) = self.segments.iter().position(|s| s.typ == PT_DYNAMIC) else { return };
        let (offset, size) = (self.segments[index].offset, self.segments[index].filesz);
        self.s.pos = offset;
        let count = size / self.dyn_size();
        let mut s = Stream { data: self.s.data, size: self.s.size, pos: self.s.pos, big: self.s.big };
        for _ in 0..count {
            let Some((tag, _)) = self.read_dyn(&mut s) else { break };
            if self.tag(tag) == DT_STRTAB {
                break;
            }
        }
        self.s.pos = s.pos;
    }

    fn parse_dynamic_entries(&mut self, s: &mut Stream) {
        while s.ok() {
            let Some((tag, value)) = self.read_dyn(s) else { break };
            let tag = self.tag(tag);
            self.dynamic.push((tag, value));
            if tag == DT_NULL {
                break;
            }
        }
    }

    /// `get_dynamic_string_table()` without a stream.
    fn dynamic_string_table(&mut self) -> u64 {
        if let Some(value) = self.get(DT_STRTAB) {
            if let Some(offset) = self.virtual_address_to_offset(value) {
                return offset;
            }
            return self.dynamic_string_table_from_sections();
        }
        let Some(index) = self.segments.iter().position(|s| s.typ == PT_DYNAMIC) else { return 0 };
        let (offset, size) = (self.segments[index].offset, self.segments[index].filesz);
        self.s.pos = offset;
        let count = size / self.dyn_size();
        let mut s = Stream { data: self.s.data, size: self.s.size, pos: self.s.pos, big: self.s.big };
        let mut result = Some(0);
        for _ in 0..count {
            let Some((tag, value)) = self.read_dyn(&mut s) else { break };
            if self.tag(tag) == DT_STRTAB {
                result = self.virtual_address_to_offset(value);
                break;
            }
        }
        self.s.pos = s.pos;
        match result {
            Some(offset) => offset,
            None => self.dynamic_string_table_from_sections(),
        }
    }

    fn dynamic_string_table_from_sections(&self) -> u64 {
        self.sections.iter().find(|s| s.name == b".dynstr" && s.typ == SHT_STRTAB).map_or(0, |s| s.offset)
    }

    fn process_dynamic_table(&mut self) {
        if let Some(address) = self.get(DT_SYMTAB) {
            if let Some(offset) = self.virtual_address_to_offset(address) {
                self.parse_dynamic_symbols(offset);
            }
        }
        if let (Some(address), Some(size)) = (self.get(DT_RELA), self.get(DT_RELASZ)) {
            if let Some(offset) = self.virtual_address_to_offset(address) {
                self.parse_dynamic_relocations(offset, size, true);
            }
        }
        if let (Some(address), Some(size)) = (self.get(DT_REL), self.get(DT_RELSZ)) {
            if let Some(offset) = self.virtual_address_to_offset(address) {
                self.parse_dynamic_relocations(offset, size, false);
            }
        }
        for (tag, tag_size) in [(DT_RELR, DT_RELRSZ), (DT_ANDROID_RELR, DT_ANDROID_RELRSZ)] {
            if let (Some(address), Some(size)) = (self.get(tag), self.get(tag_size)) {
                if let Some(offset) = self.virtual_address_to_offset(address) {
                    self.parse_relative_relocations(offset, size);
                }
            }
        }
        {
            let (mut rela, mut relasz) = (self.get(DT_ANDROID_RELA), self.get(DT_ANDROID_RELASZ));
            if rela.is_none() {
                rela = self.get(DT_ANDROID_REL);
                relasz = self.get(DT_ANDROID_RELSZ);
            }
            if let (Some(address), Some(size)) = (rela, relasz) {
                if let Some(offset) = self.virtual_address_to_offset(address) {
                    self.parse_packed_relocations(offset, size);
                }
            }
        }
        if let (Some(address), Some(size)) = (self.get(DT_JMPREL), self.get(DT_PLTRELSZ)) {
            let rela = match self.get(DT_PLTREL) {
                Some(value) => self.tag(value) == DT_RELA,
                None => self.is64,
            };
            if let Some(offset) = self.virtual_address_to_offset(address) {
                self.parse_pltgot_relocations(offset, size, rela);
            }
        }
    }

    fn max_relocation_index(&mut self, offset: u64, size: u64, rela: bool) -> u32 {
        let entry = self.rel_size(rela);
        let count = (size / entry) as u32;
        let mut index = 0u32;
        self.s.pos = offset;
        for _ in 0..count {
            let Some((_, r_info, _)) = self.read_rel(rela) else { break };
            let shift = if self.is64 { 32 } else { 8 };
            index = index.max((r_info >> shift) as u32);
        }
        index.wrapping_add(1)
    }

    fn read_rel(&mut self, rela: bool) -> Option<(u64, u64, i64)> {
        let entry = self.rel_size(rela);
        self.s.bytes(self.s.pos, entry)?;
        let w = self.word();
        let offset = self.s.read(w)?;
        let info = self.s.read(w)?;
        let addend = if rela {
            let a = self.s.read(w)?;
            if self.is64 {
                a as i64
            } else {
                a as u32 as i32 as i64
            }
        } else {
            0
        };
        Some((offset, info, addend))
    }

    fn nb_dynsym_relocations(&mut self) -> u32 {
        let mut count = 0u32;
        if let (Some(address), Some(size)) = (self.get(DT_RELA), self.get(DT_RELASZ)) {
            if let Some(offset) = self.virtual_address_to_offset(address) {
                count = count.max(self.max_relocation_index(offset, size, true));
            }
        }
        if let (Some(address), Some(size)) = (self.get(DT_REL), self.get(DT_RELSZ)) {
            if let Some(offset) = self.virtual_address_to_offset(address) {
                count = count.max(self.max_relocation_index(offset, size, false));
            }
        }
        if let (Some(address), Some(size)) = (self.get(DT_JMPREL), self.get(DT_PLTRELSZ)) {
            let rela = match self.get(DT_PLTREL) {
                Some(value) => self.tag(value) == DT_RELA,
                None => self.is64,
            };
            if let Some(offset) = self.virtual_address_to_offset(address) {
                count = count.max(self.max_relocation_index(offset, size, rela));
            }
        }
        count
    }

    fn nb_dynsym_section(&self) -> u32 {
        match self.sections.iter().find(|s| s.typ == SHT_DYNSYM) {
            None => 0,
            Some(section) => (section.size / self.sym_size()) as u32,
        }
    }

    fn nb_dynsym_hash(&mut self) -> u32 {
        if let Some(address) = self.get(DT_HASH) {
            let Some(offset) = self.virtual_address_to_offset(address) else { return 0 };
            self.s.pos = offset.wrapping_add(4);
            return self.s.read(4).map_or(0, |v| v as u32);
        }
        if let Some(address) = self.get(DT_GNU_HASH) {
            let Some(index) = self.segment_from_virtual_address(address) else { return 0 };
            let (offset, length) = self.segment_content(index);
            let data = self.s.data;
            let slice: Vec<u8> = (offset..offset + length).map(|i| data.get(i as usize).copied().unwrap_or(0)).collect();
            let mut s = span_stream(&slice, self.s.big);
            s.pos = address.wrapping_sub(self.segments[index].vaddr);
            return gnu_hash_count(&mut s, self.word());
        }
        0
    }

    fn number_of_dynamic_symbols(&mut self) -> u32 {
        let nb_reloc = self.nb_dynsym_relocations();
        let nb_section = self.nb_dynsym_section();
        let nb_hash = self.nb_dynsym_hash();
        if nb_hash > 0 && nb_section == nb_hash {
            return nb_hash;
        }
        let mut candidate = nb_reloc;
        if nb_section < NB_MAX_SYMBOLS && nb_section > nb_reloc && (nb_section - nb_reloc) < DELTA_NB_SYMBOLS {
            candidate = nb_section;
        }
        if nb_hash == 0 {
            return candidate;
        }
        if nb_hash < NB_MAX_SYMBOLS && nb_hash > candidate && (nb_hash - candidate) < DELTA_NB_SYMBOLS {
            candidate = nb_hash;
        }
        candidate
    }

    fn read_sym(&mut self) -> Option<(Symbol, u32)> {
        let size = self.sym_size();
        self.s.bytes(self.s.pos, size)?;
        let s = &mut self.s;
        let mut sym = Symbol::default();
        let name;
        let info;
        if self.is64 {
            name = s.read(4)? as u32;
            info = s.read(1)? as u8;
            let _other = s.read(1)?;
            sym.shndx = s.read(2)? as u16;
            sym.value = s.read(8)?;
            sym.size = s.read(8)?;
        } else {
            name = s.read(4)? as u32;
            sym.value = s.read(4)?;
            sym.size = s.read(4)?;
            info = s.read(1)? as u8;
            let _other = s.read(1)?;
            sym.shndx = s.read(2)? as u16;
        }
        sym.typ = info & 0x0F;
        sym.bind = info >> 4;
        Some((sym, name))
    }

    fn link_symbol_section(&self, sym: &mut Symbol) {
        let index = sym.shndx;
        if index == 0xFFF1 || index == 0 {
            return;
        }
        if (index as usize) < self.sections.len() {
            sym.section = Some(index as usize);
        }
    }

    fn parse_dynamic_symbols(&mut self, offset: u64) {
        let count = self.number_of_dynamic_symbols();
        let strings = self.dynamic_string_table();
        if strings == 0 {
            return;
        }
        self.s.pos = offset;
        for _ in 0..count {
            let Some((mut sym, name)) = self.read_sym() else { break };
            if name > 0 {
                sym.name = self.s.string_at(strings.wrapping_add(name as u64));
            }
            self.link_symbol_section(&mut sym);
            self.dynsyms.push(sym);
        }
    }

    fn parse_symtab_symbols(&mut self, offset: u64, count: u32, strings: u64) {
        self.s.pos = offset;
        for _ in 0..count {
            let Some((mut sym, name)) = self.read_sym() else { break };
            sym.name = self.s.string_at(strings.wrapping_add(name as u64));
            self.link_symbol_section(&mut sym);
            self.symtab.push(sym);
        }
    }

    fn reloc_type(&self, raw: u64) -> u32 {
        let bits: u32 = match self.machine {
            EM_X86_64 => 1,
            EM_AARCH64 => 2,
            EM_386 => 5,
            EM_ARM => 3,
            EM_HEXAGON => 4,
            EM_LOONGARCH => 6,
            EM_MIPS => 7,
            EM_PPC => 8,
            EM_PPC64 => 9,
            EM_SPARC => 10,
            EM_RISCV => 12,
            EM_BPF => 13,
            EM_SH => 14,
            EM_S390 => 11,
            _ => return u32::MAX,
        };
        (raw as u32) | bits << 27
    }

    /// The relocation that LIEF constructs from a raw `Elf_Rel` or `Elf_Rela`.
    fn make_relocation(&self, offset: u64, info: u64, addend: i64, purpose: Purpose) -> Relocation {
        let (typ, index) = if self.is64 {
            (self.reloc_type(info & 0xFFFF_FFFF), (info >> 32) as u32)
        } else {
            (self.reloc_type(info & 0xFF), (info as u32) >> 8)
        };
        Relocation { address: offset, typ, info: index, addend, symbol: None, purpose }
    }

    fn bind_symbol(&self, rel: &mut Relocation) {
        if (rel.info as usize) < self.dynsyms.len() {
            rel.symbol = Some(SymRef::Dynamic(rel.info as usize));
        }
    }

    fn parse_dynamic_relocations(&mut self, offset: u64, size: u64, rela: bool) {
        if self.relocations.iter().any(|r| r.purpose == Purpose::Dynamic) {
            return;
        }
        let count = ((size / self.rel_size(rela)) as u32).min(NB_MAX_RELOCATIONS);
        self.s.pos = offset;
        for _ in 0..count {
            let Some((r_offset, info, addend)) = self.read_rel(rela) else { break };
            let mut rel = self.make_relocation(r_offset, info, addend, Purpose::Dynamic);
            self.bind_symbol(&mut rel);
            self.relocations.push(rel);
        }
    }

    fn parse_pltgot_relocations(&mut self, offset: u64, size: u64, rela: bool) {
        if self.relocations.iter().any(|r| r.purpose == Purpose::PltGot) {
            return;
        }
        let count = ((size / self.rel_size(rela)) as u32).min(NB_MAX_RELOCATIONS);
        self.s.pos = offset;
        for _ in 0..count {
            let Some((r_offset, info, addend)) = self.read_rel(rela) else { break };
            let mut rel = self.make_relocation(r_offset, info, addend, Purpose::PltGot);
            self.bind_symbol(&mut rel);
            self.relocations.push(rel);
        }
    }

    fn parse_relative_relocations(&mut self, offset: u64, size: u64) {
        let saved = self.s.pos;
        self.s.pos = offset;
        let typ: u32 = match self.machine {
            EM_AARCH64 => 0x403 | 2 << 27,
            EM_X86_64 => 8 | 1 << 27,
            EM_ARM => 0x17 | 3 << 27,
            EM_HEXAGON => 35 | 4 << 27,
            EM_PPC64 => 22 | 9 << 27,
            EM_PPC => 22 | 8 << 27,
            EM_386 | EM_IAMCU => 8 | 5 << 27,
            _ => u32::MAX,
        };
        let w = self.word();
        let mask = if self.is64 { u64::MAX } else { 0xFFFF_FFFF };
        let mut base: u64 = 0;
        let end = offset.wrapping_add(size);
        while self.s.pos < end {
            let Some(mut rel) = self.s.read(w) else { break };
            let push = |relocations: &mut Vec<Relocation>, address: u64| {
                relocations.push(Relocation {
                    address,
                    typ,
                    info: 0,
                    addend: 0,
                    symbol: None,
                    purpose: Purpose::Dynamic,
                });
            };
            if rel & 1 == 0 {
                push(&mut self.relocations, rel);
                base = rel.wrapping_add(w) & mask;
            } else {
                let mut address = base;
                loop {
                    rel >>= 1;
                    if rel == 0 {
                        break;
                    }
                    if rel & 1 != 0 {
                        push(&mut self.relocations, address);
                    }
                    address = address.wrapping_add(w) & mask;
                }
                base = base.wrapping_add((8 * w - 1) * w) & mask;
            }
        }
        self.s.pos = saved;
    }

    fn parse_packed_relocations(&mut self, offset: u64, size: u64) {
        if size < 4 {
            return;
        }
        let saved = self.s.pos;
        self.s.pos = offset;
        self.packed_relocations();
        self.s.pos = saved;
    }

    fn packed_relocations(&mut self) {
        let mut magic = [0u8; 4];
        for m in magic.iter_mut() {
            *m = self.s.read(1).unwrap_or(0) as u8;
        }
        if &magic != b"APS2" {
            return;
        }
        let Some(mut count) = self.s.sleb128() else { return };
        let Some(mut r_offset) = self.s.sleb128() else { return };
        let mut addend: u64 = 0;
        while count > 0 {
            let Some(group) = self.s.sleb128() else { break };
            if group > count {
                break;
            }
            count -= group;
            let Some(flags) = self.s.sleb128() else { break };
            let by_info = flags & 1 != 0;
            let by_offset_delta = flags & 2 != 0;
            let by_addend = flags & 4 != 0;
            let has_addend = flags & 8 != 0;
            let offset_delta = if by_offset_delta { self.s.sleb128().unwrap_or(0) } else { 0 };
            let group_info = if by_info { self.s.sleb128().unwrap_or(0) } else { 0 };
            if by_addend && has_addend {
                addend = addend.wrapping_add(self.s.sleb128().unwrap_or(0));
            }
            if !has_addend {
                addend = 0;
            }
            let mut i: u64 = 0;
            while i < group {
                i += 1;
                if !self.s.ok() {
                    break;
                }
                let delta = if by_offset_delta { offset_delta } else { self.s.sleb128().unwrap_or(0) };
                r_offset = r_offset.wrapping_add(delta);
                let info = if by_info { group_info } else { self.s.sleb128().unwrap_or(0) };
                if has_addend && !by_addend {
                    addend = addend.wrapping_add(self.s.sleb128().unwrap_or(0));
                }
                let (o, n, a) = if self.is64 {
                    (r_offset, info, addend as i64)
                } else {
                    (r_offset & 0xFFFF_FFFF, info & 0xFFFF_FFFF, addend as u32 as i32 as i64)
                };
                let mut rel = self.make_relocation(o, n, a, Purpose::Dynamic);
                self.bind_symbol(&mut rel);
                self.relocations.push(rel);
            }
        }
    }

    fn symbol_name(&self, symbol: Option<SymRef>) -> Option<&[u8]> {
        match symbol? {
            SymRef::Dynamic(k) => Some(&self.dynsyms[k].name),
            SymRef::Symtab(k) => Some(&self.symtab[k].name),
        }
    }

    fn parse_section_relocations(&mut self, index: usize, rela: bool) {
        let section = self.sections[index].clone();
        let symbol_table = match section.link as usize {
            0 => None,
            link if link < self.sections.len() => Some(self.sections[link].typ),
            _ => None,
        };
        let content: Vec<u8> = if section.size == 0 || section.size > MAX_SECTION_SIZE || !section.has_node {
            Vec::new()
        } else {
            match section.offset.checked_add(section.size) {
                Some(end) if end <= self.s.size => {
                    let data = self.s.data;
                    (section.offset..end).map(|i| data.get(i as usize).copied().unwrap_or(0)).collect()
                }
                _ => Vec::new(),
            }
        };
        let is_object = self.file_type == 1 && self.segments.is_empty();
        // LIEF reads the relocation sections with a new stream on which it does not enable the
        // byte swapping: they are always read as little endian.
        let mut s = span_stream(&content, false);
        let entry = self.rel_size(rela);
        let w = self.word();
        let mut seen: Vec<(u64, u32, i64, u32, Option<Vec<u8>>)> = Vec::new();
        while s.ok() {
            if s.bytes(s.pos, entry).is_none() {
                break;
            }
            let r_offset = s.read(w).unwrap_or(0);
            let info = s.read(w).unwrap_or(0);
            let addend = if rela {
                let a = s.read(w).unwrap_or(0);
                if self.is64 {
                    a as i64
                } else {
                    a as u32 as i32 as i64
                }
            } else {
                0
            };
            let purpose = if is_object { Purpose::Object } else { Purpose::None };
            let mut rel = self.make_relocation(r_offset, info, addend, purpose);
            let idx = rel.info as usize;
            let from_dynsym = idx > 0 && idx < self.dynsyms.len() && symbol_table.is_none_or(|t| t == SHT_DYNSYM);
            let from_symtab = idx < self.symtab.len() && symbol_table.is_none_or(|t| t == SHT_SYMTAB);
            if from_dynsym {
                rel.symbol = Some(SymRef::Dynamic(idx));
            } else if from_symtab {
                rel.symbol = Some(SymRef::Symtab(idx));
            }
            let key = (rel.address, rel.typ, rel.addend, rel.info, self.symbol_name(rel.symbol).map(|n| n.to_vec()));
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            self.relocations.push(rel);
        }
    }

    fn image_section(&self, index: usize) -> ImageSection {
        let s = &self.sections[index];
        ImageSection {
            name: ascii(&s.name),
            offset: s.offset,
            size: s.size,
            virtual_address: s.addr,
            alignment: Some(s.align),
            virtual_size: None,
        }
    }

    fn symbol(&self, sym: &Symbol) -> ImageSymbol {
        ImageSymbol::Elf {
            value: sym.value,
            size: sym.size,
            name: ascii(&sym.name),
            imported: sym.is_imported(self.machine),
            exported: sym.is_exported(self.machine),
            function: sym.is_function(),
            section: sym.section.map(|k| self.image_section(k)),
        }
    }

    fn image(&self) -> Image {
        let architecture = match self.machine {
            EM_X86_64 => LiefArch::X86_64,
            EM_386 => LiefArch::X86,
            EM_ARM => LiefArch::Arm,
            EM_AARCH64 => LiefArch::Arm64,
            EM_MIPS => LiefArch::Mips,
            EM_PPC => LiefArch::Ppc,
            EM_PPC64 => LiefArch::Ppc64,
            EM_RISCV => LiefArch::Riscv,
            EM_LOONGARCH => LiefArch::Loongarch,
            _ => LiefArch::Unknown,
        };
        let modes = match self.ident[4] {
            1 => modes::BITS_32,
            2 => modes::BITS_64,
            _ => 0,
        };
        let mut imagebase = u64::MAX;
        for seg in self.segments.iter().filter(|s| s.is_load()) {
            imagebase = imagebase.min(seg.vaddr.wrapping_sub(seg.offset));
        }
        let sections = (0..self.sections.len()).map(|k| self.image_section(k)).collect();
        let segments = self
            .segments
            .iter()
            .map(|seg| ImageSegment {
                file_offset: seg.offset,
                file_size: seg.filesz,
                virtual_address: seg.vaddr,
                virtual_size: seg.memsz,
                name: None,
                sections: seg.sections.iter().map(|k| self.image_section(*k)).collect(),
            })
            .collect();
        let mut bindings = Vec::new();
        for purpose in [Purpose::PltGot, Purpose::Dynamic] {
            for rel in self.relocations.iter().filter(|r| r.purpose == purpose) {
                bindings.push(ImageBinding {
                    symbol: self.symbol_name(rel.symbol).map(ascii),
                    address: rel.address,
                });
            }
        }
        let symbols = self.dynsyms.iter().chain(self.symtab.iter()).map(|s| self.symbol(s)).collect();
        let relocations = self
            .relocations
            .iter()
            .filter(|r| r.purpose == Purpose::Object)
            .map(|r| ImageRelocation::Elf {
                symbol: r.symbol.map(|s| match s {
                    SymRef::Dynamic(k) => self.dynsyms[k].value,
                    SymRef::Symtab(k) => self.symtab[k].value,
                }),
                kind: relocation_kind(r.typ),
                address: r.address,
                addend: r.addend,
            })
            .collect();
        Image {
            format: Format::Elf,
            architecture,
            modes,
            big_endian: self.ident[5] == 2,
            imagebase,
            entrypoint: self.entrypoint,
            sections,
            segments,
            imports: Vec::new(),
            bindings,
            symbols,
            relocations,
        }
    }
}

fn relocation_kind(typ: u32) -> ElfRelocationKind {
    match reloc_types::TYPES.binary_search_by_key(&typ, |(v, _)| *v) {
        Ok(k) => reloc_types::TYPES[k].1,
        Err(_) => ElfRelocationKind::Invalid,
    }
}

/// `GnuHash::nb_symbols`.
fn gnu_hash_count(s: &mut Stream, word: u64) -> u32 {
    let Some(nbuckets) = s.read(4) else { return 0 };
    let Some(symndx) = s.read(4) else { return 0 };
    let Some(maskwords) = s.read(4) else { return 0 };
    let (nbuckets, symndx, maskwords) = (nbuckets as u32, symndx as u32, maskwords as u32);
    s.pos = s.pos.wrapping_add(4);
    if maskwords & maskwords.wrapping_sub(1) != 0 {
        return 0;
    }
    s.pos = s.pos.wrapping_add(word.wrapping_mul(maskwords as u64));
    let mut max_bucket = 0u32;
    for _ in 0..nbuckets {
        let Some(bucket) = s.read(4) else { break };
        max_bucket = max_bucket.max(bucket as u32);
    }
    if max_bucket == 0 {
        return 0;
    }
    s.pos = s.pos.wrapping_add(4u64.wrapping_mul(max_bucket.wrapping_sub(symndx) as u64));
    let mut nsyms: u32 = 0;
    loop {
        if !(s.pos < s.size && s.pos.wrapping_add(4) < s.size) {
            return 0;
        }
        let Some(value) = s.read(4) else { return 0 };
        nsyms = nsyms.wrapping_add(1);
        if value & 1 != 0 {
            break;
        }
    }
    max_bucket.wrapping_add(nsyms)
}

fn check_section_in_segment(section: &Section, segment: &Segment) -> bool {
    if section.addr > 0 {
        let seg_end = segment.vaddr.wrapping_add(segment.memsz);
        return segment.vaddr <= section.addr && section.addr.wrapping_add(section.size) <= seg_end;
    }
    if section.offset > 0 {
        let seg_end = segment.offset.wrapping_add(segment.filesz);
        return segment.offset <= section.offset && section.offset.wrapping_add(section.size) <= seg_end;
    }
    false
}

/// What LIEF tells the reference about the file; `None` if LIEF does not parse it.
pub fn image(data: &[u8]) -> Option<Image> {
    if data.len() < 4 || &data[..4] != b"\x7FELF" {
        return None;
    }
    let mut parser = Parser::new(data);
    parser.run();
    Some(parser.image())
}
