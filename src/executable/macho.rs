//! The properties of Mach-O files that the reference reads from LIEF.
//!
//! A port of the parts of `LIEF::MachO::Parser` and `BinaryParser` (LIEF 0.17.6,
//! `src/MachO/Parser.cpp`, `BinaryParser.cpp` and `BinaryParser.tcc`) that determine what
//! `refinery.lib.executable` and the unit `machometa` read: the header, the load commands, segments
//! and sections, the symbol table, the export tries, the dyld binding and rebase opcodes, the
//! chained fixups and the section relocations. It follows the parser step by step, including its
//! limits, the order in which it reads and creates objects, and the quirks of its stream (see
//! [`Reader`]), because all of these change what LIEF reports for malformed files.
//!
//! [`parse`] is `lief.MachO.parse` with the configuration of `refinery.lib.lief.load_macho`: it
//! returns the binaries of the (possibly fat) file, and [`image`] what the reference reads from
//! the first of them.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::{modes, Format, Image, ImageBinding, ImageRelocation, ImageSection, ImageSegment, ImageSymbol, LiefArch};

pub const MAGIC: u32 = 0xFEED_FACE;
pub const CIGAM: u32 = 0xCEFA_EDFE;
pub const MAGIC_64: u32 = 0xFEED_FACF;
pub const CIGAM_64: u32 = 0xCFFA_EDFE;
pub const MAGIC_FAT: u32 = 0xCAFE_BABE;
pub const CIGAM_FAT: u32 = 0xBEBA_FECA;
pub const NEURAL_MODEL: u32 = 0xBEEF_FACE;

/// `LoadCommand::TYPE`.
pub mod lc {
    pub const SEGMENT: u32 = 0x1;
    pub const SYMTAB: u32 = 0x2;
    pub const THREAD: u32 = 0x4;
    pub const UNIXTHREAD: u32 = 0x5;
    pub const DYSYMTAB: u32 = 0xB;
    pub const LOAD_DYLIB: u32 = 0xC;
    pub const ID_DYLIB: u32 = 0xD;
    pub const LOAD_DYLINKER: u32 = 0xE;
    pub const ID_DYLINKER: u32 = 0xF;
    pub const ROUTINES: u32 = 0x11;
    pub const SUB_FRAMEWORK: u32 = 0x12;
    pub const SUB_CLIENT: u32 = 0x14;
    pub const TWOLEVEL_HINTS: u32 = 0x16;
    pub const LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
    pub const SEGMENT_64: u32 = 0x19;
    pub const ROUTINES_64: u32 = 0x1A;
    pub const UUID: u32 = 0x1B;
    pub const RPATH: u32 = 0x8000_001C;
    pub const CODE_SIGNATURE: u32 = 0x1D;
    pub const SEGMENT_SPLIT_INFO: u32 = 0x1E;
    pub const REEXPORT_DYLIB: u32 = 0x8000_001F;
    pub const LAZY_LOAD_DYLIB: u32 = 0x20;
    pub const ENCRYPTION_INFO: u32 = 0x21;
    pub const DYLD_INFO: u32 = 0x22;
    pub const DYLD_INFO_ONLY: u32 = 0x8000_0022;
    pub const LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
    pub const VERSION_MIN_MACOSX: u32 = 0x24;
    pub const VERSION_MIN_IPHONEOS: u32 = 0x25;
    pub const FUNCTION_STARTS: u32 = 0x26;
    pub const DYLD_ENVIRONMENT: u32 = 0x27;
    pub const MAIN: u32 = 0x8000_0028;
    pub const DATA_IN_CODE: u32 = 0x29;
    pub const SOURCE_VERSION: u32 = 0x2A;
    pub const DYLIB_CODE_SIGN_DRS: u32 = 0x2B;
    pub const ENCRYPTION_INFO_64: u32 = 0x2C;
    pub const LINKER_OPTIMIZATION_HINT: u32 = 0x2E;
    pub const VERSION_MIN_TVOS: u32 = 0x2F;
    pub const VERSION_MIN_WATCHOS: u32 = 0x30;
    pub const NOTE: u32 = 0x31;
    pub const BUILD_VERSION: u32 = 0x32;
    pub const DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
    pub const DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
    pub const FILESET_ENTRY: u32 = 0x8000_0035;
    pub const ATOM_INFO: u32 = 0x36;
    pub const FUNCTION_VARIANTS: u32 = 0x37;
    pub const FUNCTION_VARIANT_FIXUPS: u32 = 0x38;
}

/// `Header::CPU_TYPE`.
pub mod cpu {
    pub const ANY: u32 = 0xFFFF_FFFF;
    pub const X86: u32 = 7;
    pub const X86_64: u32 = 7 | 0x0100_0000;
    pub const MIPS: u32 = 8;
    pub const ARM: u32 = 12;
    pub const ARM64: u32 = 12 | 0x0100_0000;
    pub const SPARC: u32 = 14;
    pub const POWERPC: u32 = 18;
    pub const POWERPC64: u32 = 18 | 0x0100_0000;
}

const MAX_COMMANDS: usize = 0xFFFF;
const MAX_RELOCATIONS: u32 = 0xFFFF;
const MAX_FAT_ARCH: u32 = 30;

// ---------------------------------------------------------------------------------------------
// The stream.
// ---------------------------------------------------------------------------------------------

/// A view of bytes with the reading functions of LIEF's `BinaryStream`: reads of whole objects
/// fail when they do not fit (`peek`), while `can_read` is strict, so that `peek_string` returns
/// an empty string for a string that starts on the last byte and drops the last character of a
/// string that runs into the end. Integers are byte-swapped when `swap` is set; structures that
/// LIEF does not swap are read with the `le_*` functions.
#[derive(Clone, Copy)]
struct Reader<'a> {
    data: &'a [u8],
    swap: bool,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], swap: bool) -> Reader<'a> {
        Reader { data, swap }
    }

    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn bytes(&self, offset: u64, n: u64) -> Option<&'a [u8]> {
        let end = offset.checked_add(n)?;
        if offset > self.size() || end > self.size() {
            return None;
        }
        Some(&self.data[offset as usize..end as usize])
    }

    fn le(&self, offset: u64, n: u64) -> Option<u64> {
        let b = self.bytes(offset, n)?;
        Some(b.iter().rev().fold(0u64, |v, x| v << 8 | *x as u64))
    }

    fn int(&self, offset: u64, n: u64) -> Option<u64> {
        let b = self.bytes(offset, n)?;
        if self.swap {
            Some(b.iter().fold(0u64, |v, x| v << 8 | *x as u64))
        } else {
            Some(b.iter().rev().fold(0u64, |v, x| v << 8 | *x as u64))
        }
    }

    fn u8(&self, offset: u64) -> Option<u8> {
        self.bytes(offset, 1).map(|b| b[0])
    }

    fn u16(&self, offset: u64) -> Option<u16> {
        self.int(offset, 2).map(|v| v as u16)
    }

    fn u32(&self, offset: u64) -> Option<u32> {
        self.int(offset, 4).map(|v| v as u32)
    }

    fn u64(&self, offset: u64) -> Option<u64> {
        self.int(offset, 8)
    }

    fn le_u32(&self, offset: u64) -> Option<u32> {
        self.le(offset, 4).map(|v| v as u32)
    }

    fn le_u64(&self, offset: u64) -> Option<u64> {
        self.le(offset, 8)
    }

    /// `BinaryStream::peek_data`: whether the range can be read (an empty one always can).
    fn can_peek_data(&self, offset: u64, n: u64) -> bool {
        if n == 0 {
            return true;
        }
        offset <= self.size()
            && offset.wrapping_add(n) <= self.size()
            && (offset as i64) >= 0
            && (n as i64) >= 0
            && (offset.wrapping_add(n) as i64) >= 0
    }

    /// `BinaryStream::peek_string_at`.
    fn string_at(&self, offset: u64) -> Vec<u8> {
        let size = self.size();
        if !(offset < size && offset.wrapping_add(1) < size) {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut off = offset;
        loop {
            let c = self.data[off as usize];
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

    /// `BinaryStream::read_string`: the string and the position after it.
    fn read_string(&self, pos: &mut u64) -> Vec<u8> {
        let s = self.string_at(*pos);
        *pos = pos.wrapping_add(s.len() as u64 + 1);
        s
    }

    /// `BinaryStream::read_uleb128`, with the shift semantics of x86.
    fn uleb(&self, pos: &mut u64) -> Option<u64> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.u8(*pos)?;
            *pos += 1;
            value = value.wrapping_add(((byte & 0x7F) as u64).wrapping_shl(shift));
            shift = shift.wrapping_add(7);
            if byte < 128 {
                break;
            }
        }
        Some(value)
    }

    /// `BinaryStream::read_sleb128`, with the shift semantics of x86.
    fn sleb(&self, pos: &mut u64) -> Option<i64> {
        let mut value: i64 = 0;
        let mut shift: u32 = 0;
        let mut byte;
        loop {
            byte = self.u8(*pos)?;
            *pos += 1;
            value = value.wrapping_add(((byte & 0x7F) as i64).wrapping_shl(shift));
            shift = shift.wrapping_add(7);
            if byte < 128 {
                break;
            }
        }
        if byte & 0x40 != 0 {
            value |= (-1i64).wrapping_shl(shift);
        }
        Some(value)
    }

    fn sub(&self, offset: u64, n: u64) -> Reader<'a> {
        match self.bytes(offset, n) {
            Some(b) => Reader::new(b, self.swap),
            None => Reader::new(&[], self.swap),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The model.
// ---------------------------------------------------------------------------------------------

/// `lief.MachO.Header`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub magic: u32,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub nb_cmds: u32,
    pub sizeof_cmds: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl Default for Header {
    fn default() -> Header {
        Header {
            magic: 0,
            cpu_type: cpu::ANY,
            cpu_subtype: 0,
            file_type: 0,
            nb_cmds: 0,
            sizeof_cmds: 0,
            flags: 0,
            reserved: 0,
        }
    }
}

/// What LIEF keeps of a load command, by its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandKind {
    /// `SegmentCommand`, with the index into [`Binary::segments`].
    Segment(usize),
    /// `DylibCommand`.
    Dylib { name: Vec<u8> },
    /// `ThreadCommand`, with the program counter that `pc()` computes.
    Thread { pc: u64 },
    /// `MainCommand`.
    Main { entryoff: u64 },
    /// `SymbolCommand`.
    Symtab { symoff: u32, nsyms: u32, stroff: u32, strsize: u32 },
    /// `DynamicSymbolCommand`.
    Dysymtab { ilocal: u32, nlocal: u32, iextdef: u32, nextdef: u32, iundef: u32, nundef: u32 },
    /// `DyldInfo`: offset and size of rebase, bind, weak bind, lazy bind and export opcodes.
    DyldInfo { rebase: (u32, u32), bind: (u32, u32), weak: (u32, u32), lazy: (u32, u32), export: (u32, u32) },
    /// A command with a `linkedit_data_command` structure.
    LinkeditData { dataoff: u32, datasize: u32 },
    /// `SourceVersion`.
    SourceVersion { version: u64 },
    /// `BuildVersion`.
    BuildVersion { platform: u32, minos: u32, sdk: u32, ntools: usize },
    /// `UUIDCommand`.
    Uuid { uuid: [u8; 16] },
    /// Any other class.
    Other,
    /// `UnknownCommand`: a type that LIEF does not parse.
    Unknown,
}

/// `lief.MachO.LoadCommand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// `command`: the raw type.
    pub typ: u32,
    /// `size`: the command size, or 0 if its raw data could not be read.
    pub size: u32,
    /// `command_offset`.
    pub offset: u64,
    /// The range of the raw data (`data`) in the file data, empty if it could not be read.
    pub raw: (usize, usize),
    pub kind: CommandKind,
}

impl Command {
    /// `command.__name__`: the name of the type that LIEF stores for the command. A segment has
    /// the type that matches the bitness of the file, and a command that LIEF does not parse has
    /// the type `LIEF_UNKNOWN`.
    pub fn type_name(&self, is64: bool) -> &'static str {
        match self.kind {
            CommandKind::Segment(_) => {
                if is64 {
                    "SEGMENT_64"
                } else {
                    "SEGMENT"
                }
            }
            CommandKind::Unknown => "LIEF_UNKNOWN",
            _ => command_name(self.typ),
        }
    }
}

/// The name of a member of `LoadCommand.TYPE`.
pub fn command_name(typ: u32) -> &'static str {
    match typ {
        0x01 => "SEGMENT",
        0x02 => "SYMTAB",
        0x03 => "SYMSEG",
        0x04 => "THREAD",
        0x05 => "UNIXTHREAD",
        0x06 => "LOADFVMLIB",
        0x07 => "IDFVMLIB",
        0x08 => "IDENT",
        0x09 => "FVMFILE",
        0x0A => "PREPAGE",
        0x0B => "DYSYMTAB",
        0x0C => "LOAD_DYLIB",
        0x0D => "ID_DYLIB",
        0x0E => "LOAD_DYLINKER",
        0x0F => "ID_DYLINKER",
        0x10 => "PREBOUND_DYLIB",
        0x11 => "ROUTINES",
        0x12 => "SUB_FRAMEWORK",
        0x13 => "SUB_UMBRELLA",
        0x14 => "SUB_CLIENT",
        0x15 => "SUB_LIBRARY",
        0x16 => "TWOLEVEL_HINTS",
        0x17 => "PREBIND_CKSUM",
        0x8000_0018 => "LOAD_WEAK_DYLIB",
        0x19 => "SEGMENT_64",
        0x1A => "ROUTINES_64",
        0x1B => "UUID",
        0x8000_001C => "RPATH",
        0x1D => "CODE_SIGNATURE",
        0x1E => "SEGMENT_SPLIT_INFO",
        0x8000_001F => "REEXPORT_DYLIB",
        0x20 => "LAZY_LOAD_DYLIB",
        0x21 => "ENCRYPTION_INFO",
        0x22 => "DYLD_INFO",
        0x8000_0022 => "DYLD_INFO_ONLY",
        0x8000_0023 => "LOAD_UPWARD_DYLIB",
        0x24 => "VERSION_MIN_MACOSX",
        0x25 => "VERSION_MIN_IPHONEOS",
        0x26 => "FUNCTION_STARTS",
        0x27 => "DYLD_ENVIRONMENT",
        0x8000_0028 => "MAIN",
        0x29 => "DATA_IN_CODE",
        0x2A => "SOURCE_VERSION",
        0x2B => "DYLIB_CODE_SIGN_DRS",
        0x2C => "ENCRYPTION_INFO_64",
        0x2D => "LINKER_OPTION",
        0x2E => "LINKER_OPTIMIZATION_HINT",
        0x2F => "VERSION_MIN_TVOS",
        0x30 => "VERSION_MIN_WATCHOS",
        0x31 => "NOTE",
        0x32 => "BUILD_VERSION",
        0x8000_0033 => "DYLD_EXPORTS_TRIE",
        0x8000_0034 => "DYLD_CHAINED_FIXUPS",
        0x8000_0035 => "FILESET_ENTRY",
        0x36 => "ATOM_INFO",
        0x37 => "FUNCTION_VARIANTS",
        0x38 => "FUNCTION_VARIANT_FIXUPS",
        0x39 => "TARGET_TRIPLE",
        _ => "LIEF_UNKNOWN",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reloc {
    address: u64,
    size: u64,
}

/// `lief.MachO.SegmentCommand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub name: Vec<u8>,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    /// Indices into [`Binary::sections`].
    pub sections: Vec<usize>,
    /// The range of the content in the file data; empty if it could not be read.
    content: (usize, usize),
    relocations: Vec<Reloc>,
}

/// `lief.MachO.Section`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: Vec<u8>,
    pub virtual_address: u64,
    pub size: u64,
    pub offset: u32,
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    relocations: Vec<Reloc>,
}

/// `Symbol::ORIGIN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Unknown,
    DyldExport,
    DyldBind,
    Symtab,
}

/// `Symbol::CATEGORY`, as far as the parser sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    None,
    Local,
    External,
    Undefined,
}

/// `lief.MachO.Symbol`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: Vec<u8>,
    pub value: u64,
    pub typ: u8,
    pub origin: Origin,
    pub category: Category,
    /// `has_export_info`.
    pub export_info: bool,
}

impl Symbol {
    fn new(name: Vec<u8>, origin: Origin) -> Symbol {
        Symbol { name, value: 0, typ: 0, origin, category: Category::None, export_info: false }
    }

    /// `is_external`.
    pub fn is_external(&self) -> bool {
        self.typ & 0x0E == 0
    }

    /// `Binary.is_imported`.
    pub fn is_imported(&self) -> bool {
        self.is_external() && !self.export_info
    }

    /// `Binary.is_exported`.
    pub fn is_exported(&self) -> bool {
        !self.is_external() && self.export_info
    }
}

/// `lief.MachO.Binary`.
#[derive(Debug, Clone)]
pub struct Binary<'a> {
    /// The data of this binary (of its slice, in a fat file).
    pub data: &'a [u8],
    pub is64: bool,
    pub header: Header,
    pub commands: Vec<Command>,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    /// `dyld_chained_fixups.bindings` (symbol index, address); `None` without that command.
    pub chained_bindings: Option<Vec<(usize, u64)>>,
    /// `dyld_info.bindings` (symbol index, address); `None` without that command.
    pub dyld_bindings: Option<Vec<(usize, u64)>>,
}

impl<'a> Binary<'a> {
    fn new(data: &'a [u8]) -> Binary<'a> {
        Binary {
            data,
            is64: false,
            header: Header::default(),
            commands: Vec::new(),
            segments: Vec::new(),
            sections: Vec::new(),
            symbols: Vec::new(),
            chained_bindings: None,
            dyld_bindings: None,
        }
    }

    /// The raw data of a command.
    pub fn command_data(&self, command: &Command) -> &'a [u8] {
        &self.data[command.raw.0..command.raw.1]
    }

    /// The content of a segment.
    pub fn segment_content(&self, index: usize) -> &'a [u8] {
        match self.segments.get(index) {
            Some(s) => &self.data[s.content.0..s.content.1],
            None => &[],
        }
    }

    fn first_command(&self, types: &[u32]) -> Option<&Command> {
        self.commands.iter().find(|c| types.contains(&c.typ))
    }

    /// `get_segment(name)`.
    pub fn get_segment(&self, name: &[u8]) -> Option<usize> {
        self.segments.iter().position(|s| s.name == name)
    }

    /// `imagebase`.
    pub fn imagebase(&self) -> u64 {
        match self.get_segment(b"__TEXT") {
            Some(k) => self.segments[k].virtual_address,
            None => 0,
        }
    }

    fn va_ranges(&self) -> (u64, u64) {
        let mut min = u64::MAX;
        let mut max = 0u64;
        for s in &self.segments {
            if s.name == b"__PAGEZERO" {
                continue;
            }
            min = min.min(s.virtual_address);
            max = max.max(s.virtual_address.wrapping_add(s.virtual_size));
        }
        if min == u64::MAX {
            return (0, 0);
        }
        (min, max)
    }

    /// `entrypoint`.
    pub fn entrypoint(&self) -> u64 {
        if let Some(Command { kind: CommandKind::Main { entryoff }, .. }) = self.first_command(&[lc::MAIN]) {
            return self.imagebase().wrapping_add(*entryoff);
        }
        if let Some(Command { kind: CommandKind::Thread { pc }, .. }) =
            self.first_command(&[lc::THREAD, lc::UNIXTHREAD])
        {
            let (start, end) = self.va_ranges();
            if start <= *pc && *pc < end {
                return *pc;
            }
            return self.imagebase().wrapping_add(*pc);
        }
        0
    }

    /// The first `LC_CODE_SIGNATURE` command (`code_signature`) and its content, which is
    /// empty if it lies outside of its segment.
    pub fn code_signature(&self) -> Option<&'a [u8]> {
        let cmd = self.first_command(&[lc::CODE_SIGNATURE])?;
        let CommandKind::LinkeditData { dataoff, datasize } = cmd.kind else { return Some(&[]) };
        Some(self.linkedit_span(dataoff as u64, datasize as u64).unwrap_or(&[]))
    }

    /// The content of the segment that contains the offset, cut to the given range, as the
    /// post-processing of LIEF computes it for linkedit data commands.
    fn linkedit_span(&self, offset: u64, size: u64) -> Option<&'a [u8]> {
        let k = segment_from_offset(&self.offset_seg(), &self.segments, offset)?;
        let content = self.segment_content(k);
        let rel = offset.wrapping_sub(self.segments[k].file_offset);
        if rel > content.len() as u64 || rel.wrapping_add(size) > content.len() as u64 {
            return None;
        }
        Some(&content[rel as usize..(rel + size) as usize])
    }

    fn offset_seg(&self) -> BTreeMap<u64, usize> {
        let mut map = BTreeMap::new();
        for (k, s) in self.segments.iter().enumerate() {
            if can_cache_segment(s) {
                map.insert(s.file_offset, k);
            }
        }
        map
    }

    /// `binary.abstract.header`: architecture, modes and whether the byte order is big endian.
    pub fn abstract_header(&self) -> (LiefArch, u64, bool) {
        let mut m = 0u64;
        let magic = self.header.magic;
        if magic == MAGIC_64 || magic == CIGAM_64 {
            m |= modes::BITS_64;
        }
        if magic == MAGIC || magic == CIGAM {
            m |= modes::BITS_32;
        }
        let (arch, big) = match self.header.cpu_type {
            cpu::ARM => (LiefArch::Arm, false),
            cpu::ARM64 => {
                if self.header.cpu_subtype & !0xFF00_0000 == 2 {
                    m |= modes::ARM64E;
                }
                (LiefArch::Arm64, false)
            }
            cpu::X86 => (LiefArch::X86, false),
            cpu::X86_64 => (LiefArch::X86_64, false),
            cpu::MIPS => (LiefArch::Mips, false),
            cpu::POWERPC64 => (LiefArch::Ppc64, true),
            cpu::POWERPC => (LiefArch::Ppc, true),
            cpu::SPARC => (LiefArch::Sparc, true),
            _ => (LiefArch::Unknown, false),
        };
        (arch, m, big)
    }

    /// The relocations of the abstract binary: a set ordered by address over the relocations of
    /// the segments and then those of the sections; of several with the same address, the first
    /// one stays.
    fn relocations(&self) -> Vec<Reloc> {
        let mut set: BTreeMap<u64, u64> = BTreeMap::new();
        let all = self
            .segments
            .iter()
            .flat_map(|s| s.relocations.iter())
            .chain(self.sections.iter().flat_map(|s| s.relocations.iter()));
        for r in all {
            set.entry(r.address).or_insert(r.size);
        }
        set.into_iter().map(|(address, size)| Reloc { address, size }).collect()
    }

    fn image_section(&self, s: &Section) -> ImageSection {
        ImageSection {
            name: super::ascii(&s.name),
            offset: s.offset as u64,
            size: s.size,
            virtual_address: s.virtual_address,
            alignment: Some(s.align as u64),
            virtual_size: None,
        }
    }

    /// What the reference reads from this binary.
    pub fn image(&self) -> Image {
        let (architecture, modes, big_endian) = self.abstract_header();
        let segments = self
            .segments
            .iter()
            .map(|s| ImageSegment {
                file_offset: s.file_offset,
                file_size: s.file_size,
                virtual_address: s.virtual_address,
                virtual_size: s.virtual_size,
                name: Some(super::ascii(&s.name)),
                sections: s.sections.iter().map(|k| self.image_section(&self.sections[*k])).collect(),
            })
            .collect();
        let mut bindings = Vec::new();
        for list in [&self.chained_bindings, &self.dyld_bindings].into_iter().flatten() {
            for (symbol, address) in list {
                bindings.push(ImageBinding {
                    symbol: Some(super::ascii(&self.symbols[*symbol].name)),
                    address: *address,
                });
            }
        }
        let symbols = self
            .symbols
            .iter()
            .map(|s| ImageSymbol::MachO {
                value: s.value,
                size: 0,
                name: super::ascii(&s.name),
                external: s.is_external(),
                export_info: s.export_info,
            })
            .collect();
        let relocations = self
            .relocations()
            .into_iter()
            .map(|r| ImageRelocation::MachO { address: r.address, size: r.size })
            .collect();
        Image {
            format: Format::MachO,
            architecture,
            modes,
            big_endian,
            imagebase: self.imagebase(),
            entrypoint: self.entrypoint(),
            sections: Vec::new(),
            segments,
            imports: Vec::new(),
            bindings,
            symbols,
            relocations,
        }
    }
}

fn can_cache_segment(s: &Segment) -> bool {
    (s.file_offset > 0 && s.file_size > 0) || s.name == b"__TEXT"
}

fn segment_contains(s: &Segment, offset: u64) -> bool {
    s.file_offset <= offset && offset < s.file_offset.wrapping_add(s.file_size)
}

/// `Binary::segment_from_offset`.
fn segment_from_offset(map: &BTreeMap<u64, usize>, segments: &[Segment], offset: u64) -> Option<usize> {
    let (&first, _) = map.iter().next()?;
    if offset < first {
        return None;
    }
    let it = map.range(offset..).next();
    if let Some((&key, &k)) = it {
        if key == offset || key == first {
            if segment_contains(&segments[k], offset) {
                return Some(k);
            }
        }
    }
    let (&last_key, &last) = map.iter().next_back()?;
    if it.is_none() && offset >= last_key && segment_contains(&segments[last], offset) {
        return Some(last);
    }
    let prev = match it {
        Some((&key, _)) => {
            if key == first {
                return None;
            }
            map.range(..key).next_back().map(|(_, k)| *k)?
        }
        None => last,
    };
    if segment_contains(&segments[prev], offset) {
        return Some(prev);
    }
    None
}

// ---------------------------------------------------------------------------------------------
// The parser.
// ---------------------------------------------------------------------------------------------

/// `is_macho`.
pub fn is_macho(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    if data[..4] == [0xCA, 0xFE, 0xBA, 0xBE] {
        let major = u16::from_be_bytes([data[6], data[7]]);
        if (45..=69).contains(&major) {
            return false;
        }
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    matches!(magic, MAGIC | CIGAM | MAGIC_64 | CIGAM_64 | MAGIC_FAT | CIGAM_FAT | NEURAL_MODEL)
}

/// `lief.MachO.parse`: the binaries of the file, `None` if LIEF returns `None`. An empty list is
/// a fat file of which no binary could be parsed.
pub fn parse(data: &[u8]) -> Option<Vec<Binary<'_>>> {
    if !is_macho(data) {
        return None;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let mut binaries = Vec::new();
    if magic == MAGIC_FAT || magic == CIGAM_FAT {
        let r = Reader::new(data, false);
        let count = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if count > MAX_FAT_ARCH {
            return Some(binaries);
        }
        for i in 0..count as u64 {
            let at = 8 + 20 * i;
            if r.bytes(at, 20).is_none() {
                break;
            }
            let offset = r.bytes(at + 8, 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
            let size = r.bytes(at + 12, 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
            if !r.can_peek_data(offset as u64, size as u64) {
                continue;
            }
            let slice = if size == 0 { &data[0..0] } else { &data[offset as usize..offset as usize + size as usize] };
            if !is_macho(slice) {
                continue;
            }
            binaries.push(parse_binary(slice));
        }
    } else {
        binaries.push(parse_binary(data));
    }
    Some(binaries)
}

/// What the reference reads from the first binary that LIEF returns; `None` if LIEF does not
/// parse the data.
pub fn image(data: &[u8]) -> Option<Image> {
    let binaries = parse(data)?;
    binaries.first().map(|b| b.image())
}

fn parse_binary(data: &[u8]) -> Binary<'_> {
    let mut visited = HashSet::new();
    let mut swap = false;
    let mut parser = Parser::new(data, &mut swap, &mut visited);
    parser.init_and_parse(0);
    parser.bin
}

struct Parser<'a, 'b> {
    data: &'a [u8],
    swap: &'b mut bool,
    visited: &'b mut HashSet<u64>,
    bin: Binary<'a>,
    offset_seg: BTreeMap<u64, usize>,
    memoized: HashMap<Vec<u8>, usize>,
    first_by_name: HashMap<Vec<u8>, usize>,
    dyld_reloc_addrs: HashSet<u64>,
    /// `chained_fixups_->internal_bindings_`: the symbols of the chained imports.
    internal_bindings: Vec<usize>,
    /// The fixup content of the first `LC_DYLD_CHAINED_FIXUPS` command, if it was located.
    chained_content: HashMap<usize, (usize, usize)>,
    /// The nesting depth of fileset entries.
    depth: usize,
}

impl<'a, 'b> Parser<'a, 'b> {
    fn new(data: &'a [u8], swap: &'b mut bool, visited: &'b mut HashSet<u64>) -> Parser<'a, 'b> {
        Parser {
            data,
            swap,
            visited,
            bin: Binary::new(data),
            offset_seg: BTreeMap::new(),
            memoized: HashMap::new(),
            first_by_name: HashMap::new(),
            dyld_reloc_addrs: HashSet::new(),
            internal_bindings: Vec::new(),
            chained_content: HashMap::new(),
            depth: 0,
        }
    }

    fn r(&self) -> Reader<'a> {
        Reader::new(self.data, *self.swap)
    }

    fn ptr(&self) -> u64 {
        if self.bin.is64 {
            8
        } else {
            4
        }
    }

    fn add_symbol(&mut self, symbol: Symbol) -> usize {
        let k = self.bin.symbols.len();
        self.first_by_name.entry(symbol.name.clone()).or_insert(k);
        self.bin.symbols.push(symbol);
        k
    }

    /// `BinaryParser::init_and_parse`, starting at the given position of the stream.
    fn init_and_parse(&mut self, pos: u64) {
        let size = self.data.len() as u64;
        if !(pos < size && pos + 4 < size) {
            return;
        }
        let Some(magic) = self.r().u32(pos) else { return };
        self.bin.is64 = matches!(magic, MAGIC_64 | CIGAM_64 | NEURAL_MODEL);
        *self.swap = matches!(magic, CIGAM_64 | CIGAM);
        self.parse(pos);
    }

    fn parse(&mut self, pos: u64) {
        let mut pos = pos;
        self.parse_header(&mut pos);
        if self.bin.header.nb_cmds > 0 {
            self.parse_load_commands(pos);
        }
        if let Some(k) = self.bin.commands.iter().position(|c| c.typ == lc::SYMTAB) {
            self.post_process_symtab(k);
        }
        if let Some(k) = self.bin.commands.iter().position(|c| c.typ == lc::DYSYMTAB) {
            self.post_process_dysymtab(k);
        }
        for k in 0..self.bin.sections.len() {
            self.parse_relocations(k);
        }
        let dyld_info = self.bin.commands.iter().position(|c| matches!(c.typ, lc::DYLD_INFO | lc::DYLD_INFO_ONLY));
        if let Some(k) = dyld_info {
            self.bin.dyld_bindings = Some(Vec::new());
            if let CommandKind::DyldInfo { rebase, bind, weak, lazy, export } = self.bin.commands[k].kind.clone() {
                self.parse_dyldinfo_export(export);
                self.parse_dyldinfo_generic_bind(bind);
                self.parse_dyldinfo_weak_bind(weak);
                self.parse_dyldinfo_lazy_bind(lazy);
                self.parse_dyldinfo_rebases(rebase);
            }
        }
        if let Some(k) = self.bin.commands.iter().position(|c| c.typ == lc::DYLD_EXPORTS_TRIE) {
            if let CommandKind::LinkeditData { dataoff, datasize } = self.bin.commands[k].kind {
                self.parse_export_trie_command(dataoff, datasize);
            }
        }
        if let Some(k) = self.bin.commands.iter().position(|c| c.typ == lc::DYLD_CHAINED_FIXUPS) {
            self.bin.chained_bindings = Some(Vec::new());
            if let Some(&(start, end)) = self.chained_content.get(&k) {
                let stream = Reader::new(&self.data[start..end], *self.swap);
                self.parse_chained_payload(stream);
            }
        }
    }

    fn parse_header(&mut self, pos: &mut u64) {
        let r = self.r();
        let n = if self.bin.is64 { 32 } else { 28 };
        if r.bytes(*pos, n).is_none() {
            return;
        }
        let at = |k: u64| r.u32(*pos + 4 * k).unwrap_or(0);
        self.bin.header = Header {
            magic: at(0),
            cpu_type: at(1),
            cpu_subtype: at(2),
            file_type: at(3),
            nb_cmds: at(4),
            sizeof_cmds: at(5),
            flags: at(6),
            reserved: if self.bin.is64 { at(7) } else { 0 },
        };
        *pos += n;
    }

    fn parse_load_commands(&mut self, start: u64) {
        let size = self.data.len() as u64;
        let mut offset = start;
        if offset.wrapping_add(self.bin.header.sizeof_cmds as u64) > size {
            return;
        }
        let nbcmds = (self.bin.header.nb_cmds as usize).min(MAX_COMMANDS);
        let cpu_type = self.bin.header.cpu_type;
        for _ in 0..nbcmds {
            let r = self.r();
            let (Some(cmd), Some(cmdsize)) = (r.u32(offset), r.u32(offset.wrapping_add(4))) else { break };
            // Whether the structure of the command could be read, and what LIEF keeps of it.
            let mut kind: Option<CommandKind> = None;
            let mut size_field = cmdsize;
            let mut chained: Option<(usize, usize)> = None;
            match cmd {
                lc::SEGMENT | lc::SEGMENT_64 => {
                    if let Some(k) = self.parse_segment(offset) {
                        kind = Some(CommandKind::Segment(k));
                    }
                }
                lc::LOAD_WEAK_DYLIB
                | lc::ID_DYLIB
                | lc::LOAD_DYLIB
                | lc::REEXPORT_DYLIB
                | lc::LOAD_UPWARD_DYLIB
                | lc::LAZY_LOAD_DYLIB => {
                    if r.bytes(offset, 24).is_some() {
                        let name_offset = r.u32(offset + 8).unwrap_or(0);
                        let name = r.string_at(offset.wrapping_add(name_offset as u64));
                        kind = Some(CommandKind::Dylib { name });
                    }
                }
                lc::RPATH | lc::LOAD_DYLINKER | lc::ID_DYLINKER | lc::SUB_FRAMEWORK | lc::SUB_CLIENT
                | lc::DYLD_ENVIRONMENT => {
                    if r.bytes(offset, 12).is_some() {
                        kind = Some(CommandKind::Other);
                    }
                }
                lc::UUID => {
                    if let Some(b) = r.bytes(offset, 24) {
                        let mut uuid = [0u8; 16];
                        uuid.copy_from_slice(&b[8..24]);
                        kind = Some(CommandKind::Uuid { uuid });
                    }
                }
                lc::THREAD | lc::UNIXTHREAD => {
                    if r.bytes(offset, 16).is_some() {
                        let state = offset.wrapping_add(16);
                        let (n, at, wide) = match cpu_type {
                            cpu::X86 => (64, 40, false),
                            cpu::X86_64 => (168, 128, true),
                            cpu::ARM => (68, 60, false),
                            cpu::ARM64 => (272, 256, true),
                            cpu::POWERPC => (160, 0, false),
                            cpu::POWERPC64 => (312, 0, true),
                            _ => (0, 0, false),
                        };
                        let mut pc = 0;
                        if n > 0 && r.can_peek_data(state, n) {
                            pc = if wide { r.le_u64(state + at).unwrap_or(0) } else { r.le_u32(state + at).unwrap_or(0) as u64 };
                        }
                        kind = Some(CommandKind::Thread { pc });
                    }
                }
                lc::ROUTINES_64 => {
                    if r.bytes(offset, 72).is_some() {
                        kind = Some(CommandKind::Other);
                    }
                }
                lc::ROUTINES => {
                    if r.bytes(offset, 40).is_some() {
                        kind = Some(CommandKind::Other);
                    }
                }
                lc::SYMTAB => {
                    if r.bytes(offset, 24).is_some() {
                        let f = |k: u64| r.u32(offset + 8 + 4 * k).unwrap_or(0);
                        kind = Some(CommandKind::Symtab { symoff: f(0), nsyms: f(1), stroff: f(2), strsize: f(3) });
                    }
                }
                lc::DYSYMTAB => {
                    if r.bytes(offset, 80).is_some() {
                        let f = |k: u64| r.u32(offset + 8 + 4 * k).unwrap_or(0);
                        kind = Some(CommandKind::Dysymtab {
                            ilocal: f(0),
                            nlocal: f(1),
                            iextdef: f(2),
                            nextdef: f(3),
                            iundef: f(4),
                            nundef: f(5),
                        });
                    }
                }
                lc::DYLD_INFO | lc::DYLD_INFO_ONLY => {
                    if r.bytes(offset, 48).is_some() {
                        let f = |k: u64| r.u32(offset + 8 + 4 * k).unwrap_or(0);
                        kind = Some(CommandKind::DyldInfo {
                            rebase: (f(0), f(1)),
                            bind: (f(2), f(3)),
                            weak: (f(4), f(5)),
                            lazy: (f(6), f(7)),
                            export: (f(8), f(9)),
                        });
                    }
                }
                lc::SOURCE_VERSION => {
                    if r.bytes(offset, 16).is_some() {
                        kind = Some(CommandKind::SourceVersion { version: r.u64(offset + 8).unwrap_or(0) });
                    }
                }
                lc::VERSION_MIN_MACOSX | lc::VERSION_MIN_IPHONEOS | lc::VERSION_MIN_TVOS | lc::VERSION_MIN_WATCHOS => {
                    if r.bytes(offset, 16).is_some() {
                        kind = Some(CommandKind::Other);
                    }
                }
                lc::BUILD_VERSION => {
                    if r.bytes(offset, 24).is_some() {
                        let f = |k: u64| r.u32(offset + 8 + 4 * k).unwrap_or(0);
                        let ntools = f(3);
                        let mut count = 0usize;
                        for i in 0..ntools as u64 {
                            if r.bytes(offset.wrapping_add(24 + 8 * i), 8).is_none() {
                                break;
                            }
                            count += 1;
                        }
                        kind = Some(CommandKind::BuildVersion { platform: f(0), minos: f(1), sdk: f(2), ntools: count });
                    }
                }
                lc::DYLIB_CODE_SIGN_DRS
                | lc::CODE_SIGNATURE
                | lc::DATA_IN_CODE
                | lc::FUNCTION_STARTS
                | lc::ATOM_INFO
                | lc::SEGMENT_SPLIT_INFO
                | lc::DYLD_EXPORTS_TRIE
                | lc::LINKER_OPTIMIZATION_HINT
                | lc::FUNCTION_VARIANTS
                | lc::FUNCTION_VARIANT_FIXUPS
                | lc::DYLD_CHAINED_FIXUPS => {
                    if r.bytes(offset, 16).is_some() {
                        let dataoff = r.u32(offset + 8).unwrap_or(0);
                        let datasize = r.u32(offset + 12).unwrap_or(0);
                        if cmd == lc::DYLD_CHAINED_FIXUPS {
                            chained = self.locate_chained_fixups(dataoff, datasize);
                        }
                        kind = Some(CommandKind::LinkeditData { dataoff, datasize });
                    }
                }
                lc::MAIN => {
                    if r.bytes(offset, 24).is_some() {
                        kind = Some(CommandKind::Main { entryoff: r.u64(offset + 8).unwrap_or(0) });
                    }
                }
                lc::ENCRYPTION_INFO | lc::ENCRYPTION_INFO_64 => {
                    if r.bytes(offset, 20).is_some() {
                        kind = Some(CommandKind::Other);
                    }
                }
                lc::FILESET_ENTRY => {
                    if r.bytes(offset, 32).is_some() {
                        kind = Some(CommandKind::Other);
                        let fileoff = r.u64(offset + 16).unwrap_or(0);
                        self.parse_fileset(fileoff);
                    }
                }
                lc::TWOLEVEL_HINTS => {
                    if r.bytes(offset, 16).is_some() {
                        kind = Some(CommandKind::Other);
                    }
                }
                lc::NOTE => {
                    if r.bytes(offset, 40).is_some() {
                        // LIEF does not swap the bytes of this structure.
                        size_field = r.le_u32(offset + 4).unwrap_or(0);
                        kind = Some(CommandKind::Other);
                    }
                }
                _ => {
                    kind = Some(CommandKind::Unknown);
                }
            }
            if let Some(kind) = kind {
                let r = self.r();
                let (raw, size) = if r.can_peek_data(offset, cmdsize as u64) {
                    if cmdsize == 0 {
                        ((0, 0), size_field)
                    } else {
                        ((offset as usize, offset as usize + cmdsize as usize), size_field)
                    }
                } else {
                    ((0, 0), 0)
                };
                let k = self.bin.commands.len();
                if let Some(content) = chained {
                    self.chained_content.insert(k, content);
                }
                self.bin.commands.push(Command { typ: cmd, size, offset, raw, kind });
            }
            offset = offset.wrapping_add(cmdsize as u64);
        }
    }

    fn parse_segment(&mut self, offset: u64) -> Option<usize> {
        let r = self.r();
        let is64 = self.bin.is64;
        let (n, sn) = if is64 { (72u64, 80u64) } else { (56u64, 68u64) };
        let raw = r.bytes(offset, n)?;
        let name = cstr(&raw[8..24]);
        let (vmaddr, vmsize, fileoff, filesize, nsects) = if is64 {
            (
                r.u64(offset + 24)?,
                r.u64(offset + 32)?,
                r.u64(offset + 40)?,
                r.u64(offset + 48)?,
                r.u32(offset + 64)?,
            )
        } else {
            (
                r.u32(offset + 24)? as u64,
                r.u32(offset + 28)? as u64,
                r.u32(offset + 32)? as u64,
                r.u32(offset + 36)? as u64,
                r.u32(offset + 48)?,
            )
        };
        let k = self.bin.segments.len();
        let mut segment = Segment {
            name,
            virtual_address: vmaddr,
            virtual_size: vmsize,
            file_offset: fileoff,
            file_size: filesize,
            sections: Vec::new(),
            content: (0, 0),
            relocations: Vec::new(),
        };
        if can_cache_segment(&segment) {
            self.offset_seg.insert(fileoff, k);
        }
        if filesize > 0 && r.can_peek_data(fileoff, filesize) {
            segment.content = (fileoff as usize, (fileoff + filesize) as usize);
        }
        let mut local = offset + n;
        for _ in 0..nsects {
            let Some(raw) = r.bytes(local, sn) else { break };
            let f = |at: u64| r.u32(local + at).unwrap_or(0);
            let section = if is64 {
                Section {
                    name: cstr(&raw[0..16]),
                    virtual_address: r.u64(local + 32).unwrap_or(0),
                    size: r.u64(local + 40).unwrap_or(0),
                    offset: f(48),
                    align: f(52),
                    reloff: f(56),
                    nreloc: f(60),
                    flags: f(64),
                    reserved1: f(68),
                    reserved2: f(72),
                    relocations: Vec::new(),
                }
            } else {
                Section {
                    name: cstr(&raw[0..16]),
                    virtual_address: f(32) as u64,
                    size: f(36) as u64,
                    offset: f(40),
                    align: f(44),
                    reloff: f(48),
                    nreloc: f(52),
                    flags: f(56),
                    reserved1: f(60),
                    reserved2: f(64),
                    relocations: Vec::new(),
                }
            };
            segment.sections.push(self.bin.sections.len());
            self.bin.sections.push(section);
            local += sn;
        }
        self.bin.segments.push(segment);
        Some(k)
    }

    fn segment_from_offset(&self, offset: u64) -> Option<usize> {
        segment_from_offset(&self.offset_seg, &self.bin.segments, offset)
    }

    fn content(&self, k: usize) -> (usize, usize) {
        self.bin.segments[k].content
    }

    /// The part of the content of the segment that contains the offset, checked as the
    /// post-processing functions of LIEF do; `__LINKEDIT` is the fallback if `linkedit` is set.
    fn span(&self, offset: u64, size: u64, linkedit: bool) -> Option<(usize, usize)> {
        let k = match self.segment_from_offset(offset) {
            Some(k) => k,
            None if linkedit => self.bin.get_segment(b"__LINKEDIT")?,
            None => return None,
        };
        let (start, end) = self.content(k);
        let len = (end - start) as u64;
        let rel = offset.wrapping_sub(self.bin.segments[k].file_offset);
        if rel > len || rel.wrapping_add(size) > len {
            return None;
        }
        Some((start + rel as usize, start + (rel + size) as usize))
    }

    fn locate_chained_fixups(&self, dataoff: u32, datasize: u32) -> Option<(usize, usize)> {
        let k = self.segment_from_offset(dataoff as u64)?;
        if (datasize as i32) < 0 || (dataoff as i32) < 0 {
            return None;
        }
        let (start, end) = self.content(k);
        let fileoff = self.bin.segments[k].file_offset;
        if (dataoff + datasize) as u64 > fileoff.wrapping_add((end - start) as u64) {
            return None;
        }
        let rel = (dataoff as u64).checked_sub(fileoff)?;
        let lower = (start as u64).checked_add(rel)?;
        let upper = lower.checked_add(datasize as u64)?;
        if upper > end as u64 {
            return None;
        }
        Some((lower as usize, upper as usize))
    }

    fn parse_fileset(&mut self, fileoff: u64) {
        let Some(magic) = self.r().u32(fileoff) else { return };
        if magic == MAGIC_FAT || magic == CIGAM_FAT {
            return;
        }
        if !self.visited.insert(fileoff) {
            return;
        }
        if self.depth >= MAX_FILESET_DEPTH {
            return;
        }
        let mut nested = Parser::new(self.data, &mut *self.swap, &mut *self.visited);
        nested.depth = self.depth + 1;
        nested.init_and_parse(fileoff);
    }

    // -----------------------------------------------------------------------------------------
    // Symbols
    // -----------------------------------------------------------------------------------------

    fn post_process_symtab(&mut self, k: usize) {
        let CommandKind::Symtab { symoff, nsyms, stroff, strsize } = self.bin.commands[k].kind else { return };
        let nlist = if self.bin.is64 { 16u64 } else { 12u64 };
        let size = nlist * nsyms as u64;
        let r = self.r();
        let nl = self.segment_from_offset(symoff as u64);
        let sl = self.segment_from_offset(stroff as u64);
        let (nlist_s, string_s) = if nl.is_none() || sl.is_none() {
            if !r.can_peek_data(symoff as u64, size) {
                return;
            }
            if !r.can_peek_data(stroff as u64, strsize as u64) {
                return;
            }
            (r.sub(symoff as u64, size), r.sub(stroff as u64, strsize as u64))
        } else {
            let Some((a, b)) = self.span(symoff as u64, size, false) else { return };
            let Some((c, d)) = self.span(stroff as u64, strsize as u64, false) else { return };
            (Reader::new(&self.data[a..b], *self.swap), Reader::new(&self.data[c..d], *self.swap))
        };
        let mut pos = 0u64;
        while pos < nlist_s.size() {
            if nlist_s.bytes(pos, nlist).is_none() {
                return;
            }
            let strx = nlist_s.u32(pos).unwrap_or(0);
            let typ = nlist_s.u8(pos + 4).unwrap_or(0);
            let value = if self.bin.is64 {
                nlist_s.u64(pos + 8).unwrap_or(0)
            } else {
                nlist_s.u32(pos + 8).unwrap_or(0) as u64
            };
            let mut symbol = Symbol::new(Vec::new(), Origin::Symtab);
            symbol.typ = typ;
            symbol.value = value;
            let idx = self.bin.symbols.len();
            if strx > 0 {
                let name = string_s.string_at(strx as u64);
                self.memoized.insert(name.clone(), idx);
                symbol.name = name;
            }
            self.add_symbol(symbol);
            pos += nlist;
        }
    }

    fn post_process_dysymtab(&mut self, k: usize) {
        let CommandKind::Dysymtab { ilocal, nlocal, iextdef, nextdef, iundef, nundef } = self.bin.commands[k].kind
        else {
            return;
        };
        let within = |isym: u64, first: u32, count: u32| {
            count > 0 && first as u64 <= isym && isym < first.wrapping_add(count) as u64
        };
        let mut isym = 0u64;
        for symbol in self.bin.symbols.iter_mut() {
            if symbol.origin != Origin::Symtab {
                continue;
            }
            if within(isym, ilocal, nlocal) {
                symbol.category = Category::Local;
            }
            if within(isym, iextdef, nextdef) {
                symbol.category = Category::External;
            }
            if within(isym, iundef, nundef) {
                symbol.category = Category::Undefined;
            }
            isym += 1;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Section relocations
    // -----------------------------------------------------------------------------------------

    fn parse_relocations(&mut self, k: usize) {
        let nreloc = self.bin.sections[k].nreloc;
        if nreloc == 0 {
            return;
        }
        let r = self.r();
        let mut offset = self.bin.sections[k].reloff as u64;
        let count = nreloc.min(MAX_RELOCATIONS) as u64;
        if offset + count * 8 > r.size() {
            return;
        }
        for _ in 0..count {
            let Some(w0) = r.u32(offset) else { break };
            if r.bytes(offset, 8).is_none() {
                break;
            }
            let (address, length, target) = if w0 & 0x8000_0000 != 0 {
                ((w0 & 0xFF_FFFF) as u64, (w0 >> 28) & 3, k)
            } else {
                let w1 = r.u32(offset + 4).unwrap_or(0);
                let symbolnum = w1 & 0xFF_FFFF;
                let external = (w1 >> 27) & 1;
                let mut target = k;
                if external == 0 && symbolnum != 0 && (symbolnum as usize) < self.bin.sections.len() {
                    target = symbolnum as usize;
                }
                (w0 as u64, (w1 >> 25) & 3, target)
            };
            let size = if length < 2 { (length as u64 + 1) * 8 } else { 32 };
            let address = address.wrapping_add(self.bin.sections[target].offset as u64);
            self.bin.sections[k].relocations.push(Reloc { address, size });
            offset += 8;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Export tries
    // -----------------------------------------------------------------------------------------

    fn parse_dyldinfo_export(&mut self, (offset, size): (u32, u32)) {
        if offset == 0 || size == 0 {
            return;
        }
        let Some((a, b)) = self.span(offset as u64, size as u64, true) else { return };
        self.parse_export_trie(Reader::new(&self.data[a..b], false));
    }

    fn parse_export_trie_command(&mut self, offset: u32, size: u32) {
        self.parse_dyldinfo_export((offset, size));
    }

    /// `BinaryParser::parse_export_trie`, with an explicit stack instead of the recursion.
    fn parse_export_trie(&mut self, t: Reader<'a>) {
        struct Frame {
            prefix: Vec<u8>,
            pos: u64,
            remaining: u32,
        }
        let mut stack: Vec<Frame> = Vec::new();
        if let Some((pos, remaining)) = self.export_node(&t, 0, &[]) {
            stack.push(Frame { prefix: Vec::new(), pos, remaining });
        }
        while let Some(top) = stack.last_mut() {
            if top.remaining == 0 {
                stack.pop();
                continue;
            }
            top.remaining -= 1;
            let mut pos = top.pos;
            let suffix = t.read_string(&mut pos);
            let mut name = top.prefix.clone();
            name.extend_from_slice(&suffix);
            let child = t.uleb(&mut pos);
            top.pos = pos;
            let child = match child {
                Some(child) if child as u32 != 0 => child as u32 as u64,
                _ => {
                    top.remaining = 0;
                    continue;
                }
            };
            if !self.visited.insert(child) {
                top.remaining = 0;
                continue;
            }
            if let Some((pos, remaining)) = self.export_node(&t, child, &name) {
                stack.push(Frame { prefix: name, pos, remaining });
            }
        }
    }

    /// The part of `parse_export_trie` before the loop over the children: returns the position
    /// of the first child and the number of children, or `None` where LIEF returns.
    fn export_node(&mut self, t: &Reader<'a>, pos: u64, prefix: &[u8]) -> Option<(u64, u32)> {
        if pos >= t.size() {
            return None;
        }
        if self.memoized.is_empty() {
            for (k, symbol) in self.bin.symbols.iter().enumerate() {
                if !symbol.name.is_empty() {
                    self.memoized.insert(symbol.name.clone(), k);
                }
            }
        }
        let terminal_size = t.u8(pos)?;
        let pos = pos + 1;
        let children = pos + terminal_size as u64;
        if terminal_size != 0 {
            let mut p = pos;
            let flags = t.uleb(&mut p)?;
            let symbol = match self.memoized.get(prefix) {
                Some(&k) => k,
                None => {
                    let k = self.add_symbol(Symbol::new(prefix.to_vec(), Origin::DyldExport));
                    self.memoized.insert(prefix.to_vec(), k);
                    k
                }
            };
            self.bin.symbols[symbol].export_info = true;
            if flags & 0x08 != 0 {
                t.uleb(&mut p)?;
                let mut imported = t.string_at(p);
                if imported.is_empty() {
                    imported = self.bin.symbols[symbol].name.clone();
                }
                match self.memoized.get(&imported) {
                    Some(&k) => {
                        self.bin.symbols[k].export_info = true;
                        self.bin.symbols[k].value = 0;
                    }
                    None => {
                        let mut alias = Symbol::new(prefix.to_vec(), Origin::DyldExport);
                        alias.export_info = true;
                        let k = self.add_symbol(alias);
                        self.memoized.insert(prefix.to_vec(), k);
                    }
                }
            } else {
                t.uleb(&mut p)?;
            }
            if flags & 0x10 != 0 {
                t.uleb(&mut p)?;
            }
        }
        let count = t.u8(children)?;
        Some((children + 1, count as u32))
    }

    // -----------------------------------------------------------------------------------------
    // Dyld info: bindings and rebases
    // -----------------------------------------------------------------------------------------

    /// The checks that all opcode parsers of `LC_DYLD_INFO` make before they start.
    fn opcodes(&self, (offset, size): (u32, u32)) -> Option<(u64, u64)> {
        if offset == 0 || size == 0 {
            return None;
        }
        if (offset as i32) < 0 || (size as i32) < 0 {
            return None;
        }
        self.span(offset as u64, size as u64, false)?;
        Some((offset as u64, offset as u64 + size as u64))
    }

    fn find_symbol(&mut self, name: &[u8], origin: Origin) -> usize {
        if let Some(&k) = self.memoized.get(name) {
            return k;
        }
        if let Some(&k) = self.first_by_name.get(name) {
            return k;
        }
        self.add_symbol(Symbol::new(name.to_vec(), origin))
    }

    /// Whether the address of a segment offset lies in the segment, as `do_bind` and `do_rebase`
    /// check it.
    fn bindable(&self, segment: usize, offset: u64) -> Option<u64> {
        let s = self.bin.segments.get(segment)?;
        let address = s.virtual_address.wrapping_add(offset);
        if address > s.virtual_address.wrapping_add(s.virtual_size) {
            return None;
        }
        Some(address)
    }

    fn do_bind(&mut self, segment: u8, offset: u64, name: &[u8]) {
        let Some(address) = self.bindable(segment as usize, offset) else { return };
        if self.bin.dyld_bindings.as_ref().map_or(0, |b| b.len()) >= MAX_BINDINGS {
            return;
        }
        let symbol = self.find_symbol(name, Origin::DyldBind);
        if let Some(bindings) = self.bin.dyld_bindings.as_mut() {
            bindings.push((symbol, address));
        }
    }

    fn do_rebase(&mut self, typ: u8, segment: u8, offset: u64) {
        let Some(address) = self.bindable(segment as usize, offset) else { return };
        if self.section_from_virtual_address(address).is_none() {
            return;
        }
        let size = match typ {
            1 | 102 => self.ptr() * 8,
            2 | 3 => 32,
            _ => 0,
        };
        if self.dyld_reloc_addrs.insert(address) {
            self.bin.segments[segment as usize].relocations.push(Reloc { address, size });
        }
    }

    fn section_from_virtual_address(&self, address: u64) -> Option<usize> {
        self.bin
            .sections
            .iter()
            .position(|s| s.virtual_address <= address && address < s.virtual_address.wrapping_add(s.size))
    }

    /// Whether `count` more steps of the given size from the segment offset can still reach an
    /// address that is accepted; if not, the loops of LIEF only add to the offset.
    fn exhausted(&self, segment: u8, offset: u64, count: u64, step: u64, rebase: bool) -> bool {
        let Some(s) = self.bin.segments.get(segment as usize) else { return true };
        let address = s.virtual_address.wrapping_add(offset);
        let reach = address as u128 + count as u128 * step as u128;
        if reach < (1u128 << 64) {
            if address > s.virtual_address.wrapping_add(s.virtual_size) {
                return true;
            }
            if rebase {
                let top = self
                    .bin
                    .sections
                    .iter()
                    .filter_map(|x| x.virtual_address.checked_add(x.size))
                    .max()
                    .unwrap_or(0);
                if address >= top {
                    return true;
                }
            }
        }
        false
    }

    fn bind_times(&mut self, segment: u8, offset: &mut u64, name: &[u8], count: u64, step: u64) {
        for i in 0..count {
            if self.exhausted(segment, *offset, count - i, step, false) {
                *offset = offset.wrapping_add((count - i).wrapping_mul(step));
                return;
            }
            self.do_bind(segment, *offset, name);
            *offset = offset.wrapping_add(step);
        }
    }

    fn rebase_times(&mut self, typ: u8, segment: u8, offset: &mut u64, count: u64, step: u64) {
        for i in 0..count {
            if self.exhausted(segment, *offset, count - i, step, true) {
                *offset = offset.wrapping_add((count - i).wrapping_mul(step));
                return;
            }
            self.do_rebase(typ, segment, *offset);
            *offset = offset.wrapping_add(step);
        }
    }

    fn parse_dyldinfo_generic_bind(&mut self, range: (u32, u32)) {
        let Some((start, end)) = self.opcodes(range) else { return };
        let r = self.r();
        let ptr = self.ptr();
        let mut pos = start;
        let mut segment: u8 = 0;
        let mut offset: u64 = 0;
        let mut name: Vec<u8> = Vec::new();
        let mut done = false;
        let mut table_size: u64 = 0;
        let mut threaded = false;
        let mut table: Vec<Vec<u8>> = Vec::new();
        while !done && pos < end {
            let Some(val) = r.u8(pos) else { break };
            pos += 1;
            let imm = val & 0x0F;
            match val & 0xF0 {
                0x00 => done = true,
                0x20 => {
                    let _ = r.uleb(&mut pos);
                }
                0x40 => name = r.read_string(&mut pos),
                0x60 => {
                    let _ = r.sleb(&mut pos);
                }
                0x70 => {
                    if let Some(v) = r.uleb(&mut pos) {
                        segment = imm;
                        offset = v;
                    }
                }
                0x80 => {
                    if let Some(v) = r.uleb(&mut pos) {
                        offset = offset.wrapping_add(v);
                    }
                }
                0x90 => {
                    if !threaded {
                        self.do_bind(segment, offset, &name);
                        offset = offset.wrapping_add(ptr);
                    } else {
                        table.push(name.clone());
                    }
                }
                0xA0 => {
                    self.do_bind(segment, offset, &name);
                    if let Some(v) = r.uleb(&mut pos) {
                        offset = offset.wrapping_add(v).wrapping_add(ptr);
                    }
                }
                0xB0 => {
                    self.do_bind(segment, offset, &name);
                    offset = offset.wrapping_add(imm as u64 * ptr + ptr);
                }
                0xC0 => {
                    let Some(count) = r.uleb(&mut pos) else { continue };
                    let Some(skip) = r.uleb(&mut pos) else { continue };
                    let (count, skip) = (count as u32 as u64, skip as u32 as u64);
                    self.bind_times(segment, &mut offset, &name, count, skip + ptr);
                }
                0xD0 => match imm {
                    0x01 => {
                        let Some(seg) = self.bin.segments.get(segment as usize) else { return };
                        let (vaddr, vsize) = (seg.virtual_address, seg.virtual_size);
                        let (cs, ce) = seg.content;
                        let content = &self.data[cs..ce];
                        loop {
                            let address = vaddr.wrapping_add(offset);
                            let len = content.len() as u64;
                            if offset >= len || offset.wrapping_add(8) >= len {
                                break;
                            }
                            let at = offset as usize;
                            let mut value = u64::from_le_bytes([
                                content[at],
                                content[at + 1],
                                content[at + 2],
                                content[at + 3],
                                content[at + 4],
                                content[at + 5],
                                content[at + 6],
                                content[at + 7],
                            ]);
                            if value & (1 << 62) == 0 {
                                self.do_rebase(1, segment, offset);
                            } else {
                                let ordinal = (value & 0xFFFF) as u64;
                                if ordinal >= table_size || ordinal >= table.len() as u64 {
                                    break;
                                }
                                if address < vaddr || address >= vaddr.wrapping_add(vsize) {
                                    break;
                                }
                                let symbol = table[ordinal as usize].clone();
                                self.do_bind(segment, offset, &symbol);
                            }
                            value &= !(1u64 << 62);
                            let delta = (value & 0x3FF8_0000_0000_0000) >> 51;
                            offset = offset.wrapping_add(delta.wrapping_mul(ptr));
                            if delta == 0 {
                                break;
                            }
                        }
                    }
                    0x00 => {
                        let Some(count) = r.uleb(&mut pos) else { continue };
                        let count = count as u32;
                        if count > 65535 {
                            continue;
                        }
                        table_size = count as u64 + 1;
                        threaded = true;
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    fn parse_dyldinfo_weak_bind(&mut self, range: (u32, u32)) {
        let Some((start, end)) = self.opcodes(range) else { return };
        let r = self.r();
        let ptr = self.ptr();
        let mut pos = start;
        let mut segment: u8 = 0;
        let mut offset: u64 = 0;
        let mut name: Vec<u8> = Vec::new();
        let mut done = false;
        while !done && pos < end {
            let Some(val) = r.u8(pos) else { break };
            pos += 1;
            let imm = val & 0x0F;
            match val & 0xF0 {
                0x00 => done = true,
                0x40 => name = r.read_string(&mut pos),
                0x60 => {
                    let _ = r.sleb(&mut pos);
                }
                0x70 => {
                    if let Some(v) = r.uleb(&mut pos) {
                        segment = imm;
                        offset = v;
                    }
                }
                0x80 => {
                    if let Some(v) = r.uleb(&mut pos) {
                        offset = offset.wrapping_add(v);
                    }
                }
                0x90 => {
                    self.do_bind(segment, offset, &name);
                    offset = offset.wrapping_add(ptr);
                }
                0xA0 => {
                    self.do_bind(segment, offset, &name);
                    if let Some(v) = r.uleb(&mut pos) {
                        offset = offset.wrapping_add(v).wrapping_add(ptr);
                    }
                }
                0xB0 => {
                    self.do_bind(segment, offset, &name);
                    offset = offset.wrapping_add(imm as u64 * ptr + ptr);
                }
                0xC0 => {
                    let Some(count) = r.uleb(&mut pos) else { continue };
                    let Some(skip) = r.uleb(&mut pos) else { continue };
                    let (count, skip) = (count as u32 as u64, skip as u32 as u64);
                    self.bind_times(segment, &mut offset, &name, count, skip + ptr);
                }
                _ => {}
            }
        }
    }

    fn parse_dyldinfo_lazy_bind(&mut self, range: (u32, u32)) {
        let Some((start, end)) = self.opcodes(range) else { return };
        let r = self.r();
        let ptr = self.ptr();
        let mut pos = start;
        let mut segment: u8 = 0;
        let mut offset: u64 = 0;
        let mut name: Vec<u8> = Vec::new();
        while pos < end {
            let Some(val) = r.u8(pos) else { break };
            pos += 1;
            let imm = val & 0x0F;
            match val & 0xF0 {
                0x20 => {
                    let _ = r.uleb(&mut pos);
                }
                0x40 => name = r.read_string(&mut pos),
                0x60 => {
                    let _ = r.sleb(&mut pos);
                }
                0x70 => {
                    if let Some(v) = r.uleb(&mut pos) {
                        segment = imm;
                        offset = v;
                    }
                }
                0x90 => {
                    self.do_bind(segment, offset, &name);
                    offset = offset.wrapping_add(ptr);
                }
                _ => {}
            }
        }
    }

    fn parse_dyldinfo_rebases(&mut self, range: (u32, u32)) {
        let Some((start, end)) = self.opcodes(range) else { return };
        let r = self.r();
        let ptr = self.ptr();
        let mut pos = start;
        let mut done = false;
        let mut typ: u8 = 0;
        let mut segment: u8 = 0;
        let mut offset: u64 = 0;
        while !done && pos < end {
            let Some(val) = r.u8(pos) else { break };
            pos += 1;
            let imm = val & 0x0F;
            match val & 0xF0 {
                0x00 => done = true,
                0x10 => typ = imm,
                0x20 => {
                    if let Some(v) = r.uleb(&mut pos) {
                        segment = imm;
                        offset = v;
                        if segment as usize >= self.bin.segments.len() {
                            done = true;
                        }
                    }
                }
                0x30 => {
                    if let Some(v) = r.uleb(&mut pos) {
                        offset = offset.wrapping_add(v);
                    }
                }
                0x40 => offset = offset.wrapping_add(imm as u64 * ptr),
                0x50 => self.rebase_times(typ, segment, &mut offset, imm as u64, ptr),
                0x60 => {
                    if let Some(count) = r.uleb(&mut pos) {
                        self.rebase_times(typ, segment, &mut offset, count as u32 as u64, ptr);
                    }
                }
                0x70 => {
                    self.do_rebase(typ, segment, offset);
                    if let Some(v) = r.uleb(&mut pos) {
                        offset = offset.wrapping_add(v).wrapping_add(ptr);
                    }
                }
                0x80 => {
                    let Some(count) = r.uleb(&mut pos) else { continue };
                    let Some(skip) = r.uleb(&mut pos) else { continue };
                    let (count, skip) = (count as u32 as u64, skip as u32 as u64);
                    self.rebase_times(typ, segment, &mut offset, count, skip + ptr);
                }
                _ => {}
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Chained fixups
    // -----------------------------------------------------------------------------------------

    fn parse_chained_payload(&mut self, stream: Reader<'a>) {
        if stream.bytes(0, 28).is_none() {
            return;
        }
        let h = |k: u64| stream.le_u32(4 * k).unwrap_or(0);
        let (starts_offset, imports_offset, symbols_offset, imports_count, imports_format) = (h(1), h(2), h(3), h(4), h(5));
        let size = stream.size();
        if symbols_offset as u64 > size {
            return;
        }
        let pool = stream.sub(symbols_offset as u64, size - symbols_offset as u64);
        // parse_chained_import
        if imports_offset as u64 > size || symbols_offset as u64 > size {
            return;
        }
        if imports_count >= 0xFF_FFFF {
            return;
        }
        let (width, name_of): (u64, fn(u64) -> u64) = match imports_format {
            1 => (4, |v| v >> 9 & 0x7F_FFFF),
            2 => (8, |v| v >> 9 & 0x7F_FFFF),
            3 => (16, |v| v >> 32),
            _ => (0, |_| 0),
        };
        if width > 0 {
            let mut pos = imports_offset as u64;
            for _ in 0..imports_count {
                if stream.bytes(pos, width).is_none() {
                    break;
                }
                let v = if width == 16 { stream.le_u64(pos).unwrap_or(0) } else { stream.le_u32(pos).unwrap_or(0) as u64 };
                pos += width;
                let name = pool.string_at(name_of(v));
                let symbol = self.find_symbol(&name, Origin::Unknown);
                self.internal_bindings.push(symbol);
            }
        }
        // parse_chained_fixup
        let mut pos = starts_offset as u64;
        let Some(seg_count) = stream.le_u32(pos) else { return };
        pos += 4;
        let count = (seg_count as usize).min(self.bin.segments.len());
        for seg_idx in 0..count {
            let Some(seg_info_offset) = stream.u32(pos) else { break };
            pos += 4;
            if seg_info_offset == 0 {
                continue;
            }
            let offset = starts_offset as u64 + seg_info_offset as u64;
            self.parse_fixup_seg(&stream, offset, seg_idx);
        }
    }

    fn parse_fixup_seg(&mut self, stream: &Reader<'a>, offset: u64, seg_idx: usize) {
        if stream.bytes(offset, 22).is_none() {
            return;
        }
        let info = SegInfo {
            page_size: stream.le(offset + 4, 2).unwrap_or(0),
            pointer_format: stream.le(offset + 6, 2).unwrap_or(0) as u16,
            segment_offset: stream.le_u64(offset + 8).unwrap_or(0),
            max_valid_pointer: stream.le_u32(offset + 16).unwrap_or(0),
            page_count: stream.le(offset + 20, 2).unwrap_or(0) as u32,
        };
        let seg = stream.sub(offset, stream.size() - offset);
        let imagebase = self.bin.imagebase();
        let (vaddr, fileoff) = (self.bin.segments[seg_idx].virtual_address, self.bin.segments[seg_idx].file_offset);
        let chain = |page_idx: u32, offset_in_page: u64| {
            let page_content_start = info.segment_offset.wrapping_add((page_idx.wrapping_mul(info.page_size as u32)) as u64);
            let address = imagebase.wrapping_add(page_content_start).wrapping_add(offset_in_page);
            let offset = address.wrapping_sub(vaddr).wrapping_add(fileoff);
            (address, offset)
        };
        for page_idx in 0..info.page_count {
            let Some(offset_in_page) = seg.u16(22 + 2 * page_idx as u64) else { break };
            if offset_in_page == 0xFFFF {
                continue;
            }
            if offset_in_page & 0x8000 != 0 {
                let mut overflow_index = (offset_in_page & 0x7FFF) as u64;
                loop {
                    let Some(value) = seg.u16(22 + overflow_index * 2) else { break };
                    let (address, offset) = chain(page_idx, (value & 0x7FFF) as u64);
                    self.walk_chain(seg_idx, address, offset, &info);
                    overflow_index += 1;
                    if value & 0x8000 != 0 {
                        break;
                    }
                }
            } else {
                let (address, offset) = chain(page_idx, offset_in_page as u64);
                self.walk_chain(seg_idx, address, offset, &info);
            }
        }
    }

    fn walk_chain(&mut self, seg_idx: usize, mut address: u64, mut offset: u64, info: &SegInfo) {
        loop {
            if !self.process_fixup(seg_idx, address, offset, info) {
                return;
            }
            match self.next_chain(&mut address, offset, info) {
                Some(next) => offset = next,
                None => return,
            }
            if offset == 0 {
                return;
            }
        }
    }

    fn next_chain(&self, address: &mut u64, offset: u64, info: &SegInfo) -> Option<u64> {
        let r = self.r();
        let fmt = info.pointer_format;
        let stride = stride(fmt);
        match fmt {
            1 | 7 | 9 | 12 | 10 | 2 | 6 => {
                let v = r.le_u64(offset)?;
                let next = if matches!(fmt, 2 | 6) { (v >> 51) & 0xFFF } else { (v >> 51) & 0x7FF };
                if next == 0 {
                    return Some(0);
                }
                let delta = (next as u32).wrapping_mul(stride) as u64;
                *address = address.wrapping_add(delta);
                Some(offset.wrapping_add(delta))
            }
            3 => {
                let v = r.le_u32(offset)?;
                let next = (v >> 26) & 0x1F;
                if next == 0 {
                    return Some(0);
                }
                let mut offset = offset;
                let delta = (next * stride) as u64;
                offset = offset.wrapping_add(delta);
                *address = address.wrapping_add(delta);
                let Some(mut v) = r.le_u32(offset) else { return Some(0) };
                while (v >> 31) == 0 && (v & 0x3FF_FFFF) > info.max_valid_pointer {
                    let delta = (((v >> 26) & 0x1F) * stride) as u64;
                    if delta == 0 {
                        // LIEF loops forever here.
                        return Some(0);
                    }
                    offset = offset.wrapping_add(delta);
                    *address = address.wrapping_add(delta);
                    let Some(next) = r.le_u32(offset) else { return Some(0) };
                    v = next;
                }
                Some(offset)
            }
            _ => None,
        }
    }

    fn process_fixup(&mut self, seg_idx: usize, address: u64, offset: u64, info: &SegInfo) -> bool {
        let r = self.r();
        let fmt = info.pointer_format;
        let size = stride(fmt) as u64 * 8;
        let (bind, ordinal) = match fmt {
            1 | 7 | 9 | 12 => {
                let Some(v) = r.le_u64(offset) else { return false };
                let bind = (v >> 62) & 1 == 1;
                let ordinal = if fmt == 12 { v & 0xFF_FFFF } else { v & 0xFFFF };
                (bind, ordinal)
            }
            2 | 6 => {
                let Some(v) = r.le_u64(offset) else { return false };
                (v >> 63 == 1, v & 0xFF_FFFF)
            }
            3 => {
                let Some(v) = r.le_u32(offset) else { return false };
                (v >> 31 == 1, (v & 0xF_FFFF) as u64)
            }
            _ => return false,
        };
        if bind {
            if ordinal >= self.internal_bindings.len() as u64 {
                return false;
            }
            let symbol = self.internal_bindings[ordinal as usize];
            if let Some(bindings) = self.bin.chained_bindings.as_mut() {
                bindings.push((symbol, address));
            }
            return true;
        }
        self.bin.segments[seg_idx].relocations.push(Reloc { address, size });
        true
    }
}

const MAX_FILESET_DEPTH: usize = 64;
const MAX_BINDINGS: usize = 20_000_000;

/// `dyld_chained_starts_in_segment`, as far as it is read.
struct SegInfo {
    page_size: u64,
    pointer_format: u16,
    segment_offset: u64,
    max_valid_pointer: u32,
    page_count: u32,
}

/// `ChainedPointerAnalysis::stride`.
fn stride(fmt: u16) -> u32 {
    match fmt {
        1 | 9 | 12 | 13 => 8,
        7 | 10 | 5 | 2 | 6 | 3 | 4 | 8 | 14 => 4,
        11 => 1,
        _ => 0,
    }
}

/// A fixed-size name field, cut at the first zero byte.
fn cstr(raw: &[u8]) -> Vec<u8> {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    raw[..end].to_vec()
}

#[cfg(test)]
mod tests {
    /// A debugging aid: `MACHO_DUMP=<file with one path per line>` writes the image of every file
    /// as one JSON line to `MACHO_DUMP_OUT`, in the format of `temp/exe/macho/scripts/dump.py`.
    #[test]
    fn dump() {
        use serde_json::json;
        let Ok(list) = std::env::var("MACHO_DUMP") else { return };
        let out = std::env::var("MACHO_DUMP_OUT").unwrap_or_else(|_| "macho_dump.jsonl".into());
        let mut lines = Vec::new();
        for path in std::fs::read_to_string(list).unwrap_or_default().lines() {
            let path = path.trim();
            if path.is_empty() {
                continue;
            }
            let data = std::fs::read(path).unwrap_or_default();
            let image = match super::image(&data) {
                None => json!({"error": "ValueError"}),
                Some(image) => {
                    let segments: Vec<_> = image
                        .segments
                        .iter()
                        .map(|s| {
                            let sections: Vec<_> = s
                                .sections
                                .iter()
                                .map(|x| json!([x.name, x.offset, x.size, x.virtual_address, x.alignment]))
                                .collect();
                            json!([s.file_offset, s.file_size, s.virtual_address, s.virtual_size, s.name, sections])
                        })
                        .collect();
                    let bindings: Vec<_> = image.bindings.iter().map(|b| json!([b.symbol, b.address])).collect();
                    let symbols: Vec<_> = image
                        .symbols
                        .iter()
                        .map(|s| match s {
                            super::ImageSymbol::MachO { value, size, name, external, export_info } => {
                                json!([value, size, name, external, export_info])
                            }
                            _ => json!(null),
                        })
                        .collect();
                    let relocations: Vec<_> = image
                        .relocations
                        .iter()
                        .map(|r| match r {
                            super::ImageRelocation::MachO { address, size } => json!([address, size]),
                            _ => json!(null),
                        })
                        .collect();
                    let arch = format!("{:?}", image.architecture).to_uppercase();
                    json!({
                        "arch": arch,
                        "modes": image.modes,
                        "big": image.big_endian,
                        "imagebase": image.imagebase,
                        "entrypoint": image.entrypoint,
                        "segments": segments,
                        "bindings": bindings,
                        "symbols": symbols,
                        "relocations": relocations,
                    })
                }
            };
            lines.push(json!({"src": path, "image": image}).to_string());
        }
        let _ = std::fs::write(out, lines.join("\n") + "\n");
    }
}
