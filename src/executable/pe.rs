//! A model of what LIEF 0.17.6 (`lief.PE.parse`) returns for a PE file, for exactly the
//! properties that refinery reads, and the abstract [`Image`] view built from it.
//!
//! [`parse`] follows `LIEF::PE::Parser` step by step, with LIEF's limits and its leniency for
//! malformed files: it returns `None` exactly where `lief.PE.parse` returns `None` (no `MZ`, no
//! `PE\0\0` signature, or headers too short to tell PE32 from PE32+), and otherwise a [`Binary`]
//! with whatever LIEF managed to read.
//!
//! Names are kept as the bytes that LIEF stores in its `std::string`; the Python bindings expose
//! them as `str` if they are valid UTF-8 and as `bytes` otherwise (see [`super::ascii`]).

pub mod resources;

use super::Image;

/// `lief.PE.ParserConfig`, with the flags that `refinery.lib.lief.load_pe` sets. LIEF's
/// `parse_exceptions` and `parse_arm64x_binary` stay off, as in the reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserConfig {
    pub parse_exports: bool,
    pub parse_imports: bool,
    pub parse_reloc: bool,
    pub parse_rsrc: bool,
    pub parse_signature: bool,
}

impl ParserConfig {
    /// The defaults of `refinery.lib.lief.load_pe`: everything is parsed.
    pub const ALL: ParserConfig =
        ParserConfig { parse_exports: true, parse_imports: true, parse_reloc: true, parse_rsrc: true, parse_signature: true };
    /// The defaults of `refinery.lib.lief.load_pe_fast`: nothing optional is parsed.
    pub const FAST: ParserConfig = ParserConfig {
        parse_exports: false,
        parse_imports: false,
        parse_reloc: false,
        parse_rsrc: false,
        parse_signature: false,
    };
}

impl Default for ParserConfig {
    fn default() -> Self {
        ParserConfig::ALL
    }
}

/// `lief.PE.PE_TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeType {
    /// `PE32` (0x10B).
    Pe32,
    /// `PE32_PLUS` (0x20B).
    Pe32Plus,
}

/// `lief.PE.DosHeader`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DosHeader {
    pub magic: u16,
    pub used_bytes_in_last_page: u16,
    pub file_size_in_pages: u16,
    pub numberof_relocation: u16,
    pub header_size_in_paragraphs: u16,
    pub minimum_extra_paragraphs: u16,
    pub maximum_extra_paragraphs: u16,
    pub initial_relative_ss: u16,
    pub initial_sp: u16,
    pub checksum: u16,
    pub initial_ip: u16,
    pub initial_relative_cs: u16,
    pub addressof_relocation_table: u16,
    pub overlay_number: u16,
    pub reserved: [u16; 4],
    pub oem_id: u16,
    pub oem_info: u16,
    pub reserved2: [u16; 10],
    pub addressof_new_exeheader: u32,
}

/// `lief.PE.Header` (the COFF file header).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    /// `header.machine` as the raw value (`lief.PE.Header.MACHINE_TYPES`).
    pub machine: u16,
    pub numberof_sections: u16,
    /// `header.time_date_stamps`.
    pub time_date_stamps: u32,
    pub pointerto_symbol_table: u32,
    pub numberof_symbols: u32,
    pub sizeof_optional_header: u16,
    /// `header.characteristics` as the raw value.
    pub characteristics: u16,
}

/// Values of `lief.PE.Header.MACHINE_TYPES` that the code distinguishes.
pub mod machine {
    pub const UNKNOWN: u16 = 0x0;
    pub const I386: u16 = 0x14C;
    pub const AMD64: u16 = 0x8664;
    pub const IA64: u16 = 0x200;
    pub const ARM: u16 = 0x1C0;
    pub const THUMB: u16 = 0x1C2;
    pub const ARMNT: u16 = 0x1C4;
    pub const ARM64: u16 = 0xAA64;
    pub const RISCV32: u16 = 0x5032;
    pub const RISCV64: u16 = 0x5064;
}

/// `lief.PE.OptionalHeader`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptionalHeader {
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub sizeof_code: u32,
    pub sizeof_initialized_data: u32,
    pub sizeof_uninitialized_data: u32,
    pub addressof_entrypoint: u32,
    pub baseof_code: u32,
    /// Only present in PE32 files; zero for PE32+.
    pub baseof_data: u32,
    pub imagebase: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_operating_system_version: u16,
    pub minor_operating_system_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub sizeof_image: u32,
    pub sizeof_headers: u32,
    pub checksum: u32,
    /// `optional_header.subsystem` as the raw value.
    pub subsystem: u16,
    /// `optional_header.dll_characteristics` as the raw value.
    pub dll_characteristics: u16,
    pub sizeof_stack_reserve: u64,
    pub sizeof_stack_commit: u64,
    pub sizeof_heap_reserve: u64,
    pub sizeof_heap_commit: u64,
    pub loader_flags: u32,
    pub numberof_rva_and_size: u32,
}

/// `lief.PE.DataDirectory.TYPES`: the index of the directory in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectoryType {
    ExportTable = 0,
    ImportTable = 1,
    ResourceTable = 2,
    ExceptionTable = 3,
    CertificateTable = 4,
    BaseRelocationTable = 5,
    Debug = 6,
    Architecture = 7,
    GlobalPtr = 8,
    TlsTable = 9,
    LoadConfigTable = 10,
    BoundImport = 11,
    Iat = 12,
    DelayImportDescriptor = 13,
    ClrRuntimeHeader = 14,
    Reserved = 15,
    /// `UNKNOWN`: the type of a directory that LIEF never read.
    Unknown = 16,
}

impl DirectoryType {
    pub fn from_index(index: usize) -> DirectoryType {
        use DirectoryType::*;
        const ALL: [DirectoryType; 16] = [
            ExportTable,
            ImportTable,
            ResourceTable,
            ExceptionTable,
            CertificateTable,
            BaseRelocationTable,
            Debug,
            Architecture,
            GlobalPtr,
            TlsTable,
            LoadConfigTable,
            BoundImport,
            Iat,
            DelayImportDescriptor,
            ClrRuntimeHeader,
            Reserved,
        ];
        ALL.get(index).copied().unwrap_or(Unknown)
    }
}

/// `lief.PE.DataDirectory`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDirectory {
    /// `directory.type`.
    pub kind: DirectoryType,
    /// `directory.rva`; for the certificate table this is a file offset.
    pub rva: u32,
    pub size: u32,
    /// `directory.section`: the index into [`Binary::sections`] of the section that contains
    /// the file offset `rva_to_offset(rva)`, if any.
    pub section: Option<usize>,
}

/// `lief.PE.Section`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Section {
    /// The name as LIEF keeps it: all 8 bytes of the header field, including trailing zeros.
    /// Use [`Section::name`] for what `section.name` returns in Python.
    pub raw_name: Vec<u8>,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub sizeof_raw_data: u32,
    pub pointerto_raw_data: u32,
    pub pointerto_relocation: u32,
    pub pointerto_line_numbers: u32,
    pub numberof_relocations: u16,
    pub numberof_line_numbers: u16,
    pub characteristics: u32,
    /// `section.content`: the file range `(offset, size)` that LIEF read as the content; empty
    /// if it could not read it.
    pub content_range: (u64, u64),
}

impl Section {
    /// `section.name`, as bytes: the header field up to the first zero byte.
    pub fn name(&self) -> &[u8] {
        let end = self.raw_name.iter().position(|b| *b == 0).unwrap_or(self.raw_name.len());
        &self.raw_name[..end]
    }

    /// `section.offset` (= `pointerto_raw_data`).
    pub fn offset(&self) -> u64 {
        self.pointerto_raw_data as u64
    }

    /// `section.size` (= `sizeof_raw_data`).
    pub fn size(&self) -> u64 {
        self.sizeof_raw_data as u64
    }

    /// `section.content`.
    pub fn content<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        let (offset, size) = self.content_range;
        let start = (offset as usize).min(data.len());
        let end = (offset.saturating_add(size) as usize).min(data.len());
        &data[start..end.max(start)]
    }
}

/// `lief.PE.ImportEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportEntry {
    pub name: Vec<u8>,
    /// `entry.data`: the value of the lookup table (or of the IAT if the former is zero).
    pub data: u64,
    pub hint: u16,
    pub iat_value: u64,
    pub ilt_value: u64,
    /// `entry.iat_address`: the RVA of the IAT slot.
    pub iat_address: u64,
    /// Whether the file is PE32 (the ordinal flag is bit 31) or PE32+ (bit 63).
    pub pe32: bool,
}

impl ImportEntry {
    /// `entry.is_ordinal`.
    pub fn is_ordinal(&self) -> bool {
        is_ordinal(self.data, self.pe32)
    }

    /// `entry.ordinal`.
    pub fn ordinal(&self) -> u16 {
        if self.is_ordinal() {
            (self.data & 0xFFFF) as u16
        } else {
            0
        }
    }

    /// `entry.value` (the abstract symbol value, which LIEF never sets for import entries).
    pub fn value(&self) -> u64 {
        0
    }
}

fn is_ordinal(data: u64, pe32: bool) -> bool {
    let mask: u64 = if pe32 { 0x8000_0000 } else { 0x8000_0000_0000_0000 };
    data & mask != 0 && (data & !mask) >> 16 == 0
}

/// `lief.PE.Import`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Import {
    pub name: Vec<u8>,
    pub import_lookup_table_rva: u32,
    pub timedatestamp: u32,
    pub forwarder_chain: u32,
    pub name_rva: u32,
    pub import_address_table_rva: u32,
    pub entries: Vec<ImportEntry>,
}

/// `lief.PE.DelayImportEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DelayImportEntry {
    pub name: Vec<u8>,
    pub data: u64,
    pub hint: u16,
    pub iat_value: u64,
    /// `entry.value`: the RVA of the IAT slot, or zero if LIEF could not read the slot.
    pub value: u64,
    pub pe32: bool,
}

impl DelayImportEntry {
    /// `entry.is_ordinal`; unlike for import entries, LIEF requires bits 15 to 30 (62) to be
    /// zero here.
    pub fn is_ordinal(&self) -> bool {
        let mask: u64 = if self.pe32 { 0x8000_0000 } else { 0x8000_0000_0000_0000 };
        self.data & mask != 0 && (self.data & !mask) >> 15 == 0
    }

    /// `entry.ordinal`: the lower 16 bits of the data, whether it is an ordinal or not.
    pub fn ordinal(&self) -> u16 {
        (self.data & 0xFFFF) as u16
    }
}

/// `lief.PE.DelayImport`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DelayImport {
    pub name: Vec<u8>,
    pub attribute: u32,
    pub handle: u32,
    pub iat: u32,
    pub names_table: u32,
    pub biat: u32,
    pub uiat: u32,
    pub timestamp: u32,
    pub entries: Vec<DelayImportEntry>,
}

/// `lief.PE.ExportEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportEntry {
    pub name: Vec<u8>,
    pub ordinal: u16,
    /// `entry.address` (= `entry.value`): zero for a forwarded (external) entry.
    pub address: u32,
    pub is_extern: bool,
    pub function_rva: u32,
    /// `entry.forward_information` (library, function) if `entry.is_forwarded`.
    pub forward: Option<(Vec<u8>, Vec<u8>)>,
}

/// `lief.PE.Export`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Export {
    pub name: Vec<u8>,
    pub export_flags: u32,
    pub timestamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub ordinal_base: u32,
    pub name_rva: u32,
    pub entries: Vec<ExportEntry>,
}

/// `lief.PE.RelocationEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelocationEntry {
    /// `entry.position`: the lower 12 bits of the raw value.
    pub position: u16,
    /// The raw type: the upper 4 bits of the raw value. `HIGHLOW` is 3 and `DIR64` is 10 for
    /// every architecture.
    pub raw_type: u8,
    /// `entry.address`: the page RVA of the block plus the position.
    pub address: u64,
}

impl RelocationEntry {
    pub const HIGHLOW: u8 = 3;
    pub const DIR64: u8 = 10;
}

/// `lief.PE.Relocation` (one block of the base relocation table).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Relocation {
    pub virtual_address: u32,
    pub block_size: u32,
    pub entries: Vec<RelocationEntry>,
}

/// `lief.COFF.Symbol` from the COFF symbol table of a PE file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoffSymbol {
    /// `symbol.name`: the short name up to its first zero byte, or the string of the string
    /// table at the given offset (empty if LIEF knows no string at exactly that offset).
    pub name: Vec<u8>,
    pub value: u32,
    pub section_idx: i16,
    /// `symbol.type`.
    pub kind: u16,
    pub storage_class: u8,
    pub numberof_aux_symbols: u8,
}

impl CoffSymbol {
    /// `symbol.complex_type` as the raw value (`FUNCTION` is 2).
    pub fn complex_type(&self) -> u8 {
        ((self.kind & 0x30) >> 4) as u8
    }

    /// `symbol.is_function`.
    pub fn is_function(&self) -> bool {
        self.complex_type() == 2
    }

    /// `symbol.is_external`.
    pub fn is_external(&self) -> bool {
        self.storage_class == 2
    }
}

/// The CodeView PDB information of a debug entry (`lief.PE.CodeViewPDB`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeViewPdb {
    /// `entry.cv_signature` (`RSDS` for PDB 7.0, `NB10` for PDB 2.0).
    pub cv_signature: u32,
    /// The 16 bytes of `entry.signature` (zero for PDB 2.0).
    pub signature: [u8; 16],
    pub age: u32,
    pub filename: Vec<u8>,
}

impl CodeViewPdb {
    /// `entry.guid`, formatted as LIEF does.
    pub fn guid(&self) -> String {
        let s = &self.signature;
        let c1 = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        let c2 = u16::from_le_bytes([s[4], s[5]]);
        let c3 = u16::from_le_bytes([s[6], s[7]]);
        let c4 = u16::from_be_bytes([s[8], s[9]]);
        let c5 = u16::from_be_bytes([s[10], s[11]]);
        let c6 = u32::from_be_bytes([s[12], s[13], s[14], s[15]]);
        format!("{:08x}-{:04x}-{:04x}-{:04x}-{:04x}{:08x}", c1, c2, c3, c4, c5, c6)
    }
}

/// The class of a debug entry in Python.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebugKind {
    /// `lief.PE.CodeViewPDB`.
    CodeViewPdb(CodeViewPdb),
    /// `lief.PE.CodeView` with another signature (or a PDB structure that did not fit).
    CodeView { cv_signature: u32 },
    /// Any other class (`Pogo`, `Repro`, `PDBChecksum`, ..., or the plain `Debug`).
    Other,
}

/// One item of `binary.debug` (`lief.PE.Debug` or a subclass).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Debug {
    pub characteristics: u32,
    pub timestamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    /// `entry.type` as the raw value (`CODEVIEW` is 2).
    pub kind_raw: u32,
    pub sizeof_data: u32,
    pub addressof_rawdata: u32,
    pub pointerto_rawdata: u32,
    pub kind: DebugKind,
}

impl Debug {
    pub const CODEVIEW: u32 = 2;
}

/// `lief.PE.RichEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RichEntry {
    pub id: u16,
    pub build_id: u16,
    pub count: u32,
}

/// `lief.PE.RichHeader`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RichHeader {
    pub key: u32,
    pub entries: Vec<RichEntry>,
}

/// `lief.PE.TLS`, as far as it is parsed here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tls {
    pub addressof_raw_data: (u64, u64),
    pub addressof_index: u64,
    pub addressof_callbacks: u64,
    pub sizeof_zero_fill: u32,
    pub characteristics: u32,
    pub callbacks: Vec<u64>,
}

/// One entry of the certificate table as LIEF reads it in `parse_signature`.
///
/// LIEF only keeps the entries whose PKCS#7 content its own parser accepts
/// (`binary.signatures`); this model keeps every entry that was read completely, and does not
/// decode the content.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificateEntry {
    /// The file offset of the entry header.
    pub offset: u64,
    pub length: u32,
    pub revision: u16,
    pub certificate_type: u16,
    /// The `length - 8` bytes that follow the header.
    pub raw: Vec<u8>,
}

/// `lief.PE.Binary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binary {
    /// `binary.type`.
    pub pe_type: PeType,
    /// The size of the parsed data (`binary.original_size`).
    pub original_size: u64,
    pub dos_header: DosHeader,
    /// `binary.dos_stub`, as a file range `(offset, size)`; empty if unreadable.
    pub dos_stub: (u64, u64),
    pub header: Header,
    pub optional_header: OptionalHeader,
    /// `binary.data_directories`: 16 entries, or none at all if LIEF stopped before it read
    /// them. Entries that LIEF could not read have type [`DirectoryType::Unknown`].
    pub data_directories: Vec<DataDirectory>,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub delay_imports: Vec<DelayImport>,
    /// `binary.get_export()`, `None` unless `binary.has_exports`.
    pub export: Option<Export>,
    /// `binary.relocations`.
    pub relocations: Vec<Relocation>,
    /// `binary.symbols`: the COFF symbols.
    pub symbols: Vec<CoffSymbol>,
    pub debug: Vec<Debug>,
    /// `binary.rich_header`, `None` unless `binary.has_rich_header`.
    pub rich_header: Option<RichHeader>,
    pub tls: Option<Tls>,
    /// `binary.resources`, `None` unless `binary.has_resources`.
    pub resources: Option<resources::Node>,
    /// The entries of the certificate table that were read (see [`CertificateEntry`]).
    pub certificates: Vec<CertificateEntry>,
    /// `binary.overlay_offset`: zero if there is no overlay.
    pub overlay_offset: u64,
    /// `binary.overlay` as a file range `(offset, size)`.
    pub overlay: (u64, u64),
}

impl Binary {
    /// `binary.has_exports`.
    pub fn has_exports(&self) -> bool {
        self.export.is_some()
    }

    /// `binary.has_imports`.
    pub fn has_imports(&self) -> bool {
        !self.imports.is_empty()
    }

    /// `binary.has_debug`.
    pub fn has_debug(&self) -> bool {
        !self.debug.is_empty()
    }

    /// `binary.has_resources`.
    pub fn has_resources(&self) -> bool {
        self.resources.is_some()
    }

    /// `binary.has_rich_header`.
    pub fn has_rich_header(&self) -> bool {
        self.rich_header.is_some()
    }

    /// `binary.imagebase` (= `optional_header.imagebase`).
    pub fn imagebase(&self) -> u64 {
        self.optional_header.imagebase
    }

    /// `binary.entrypoint`: the image base plus the entry point RVA.
    pub fn entrypoint(&self) -> u64 {
        self.optional_header.imagebase.wrapping_add(self.optional_header.addressof_entrypoint as u64)
    }

    /// `binary.data_directory(type)`; `None` where LIEF returns a null pointer (the table was
    /// never read).
    pub fn data_directory(&self, kind: DirectoryType) -> Option<&DataDirectory> {
        self.data_directories.get(kind as usize)
    }

    /// `binary.rva_to_offset(rva)`.
    pub fn rva_to_offset(&self, rva: u64) -> u64 {
        rva_to_offset(&self.sections, &self.optional_header, rva)
    }

    /// `binary.section_from_offset(offset)`: the index of the section. LIEF computes the end
    /// of the section with 32-bit integers, which can wrap around.
    pub fn section_from_offset(&self, offset: u64) -> Option<usize> {
        self.sections.iter().position(|s| {
            let end = s.pointerto_raw_data.wrapping_add(s.sizeof_raw_data) as u64;
            s.pointerto_raw_data as u64 <= offset && offset < end
        })
    }

    /// `binary.section_from_rva(rva)`: the index of the section.
    pub fn section_from_rva(&self, rva: u64) -> Option<usize> {
        self.sections.iter().position(|s| {
            let start = s.virtual_address as u64;
            start <= rva && rva < start + s.virtual_size as u64
        })
    }

    /// `lief.PE.get_imphash(binary, IMPHASH_MODE.PEFILE)`: the hexadecimal MD5 digest, or the
    /// empty string if the binary has no imports.
    pub fn imphash_pefile(&self) -> String {
        if !self.has_imports() {
            return String::new();
        }
        let lower = |text: &[u8]| -> Vec<u8> { text.to_ascii_lowercase() };
        let mut list: Vec<u8> = Vec::new();
        for (k, import) in self.imports.iter().enumerate() {
            // `resolve_ordinals(import, strict=false, use_std=true)`; the tables that LIEF ends
            // up using are those of its own namespace, which have the same content.
            let resolver: Option<fn(u32) -> Option<&'static str>> = if import.entries.iter().all(|e| !e.is_ordinal()) {
                None
            } else {
                match lower(&import.name).as_slice() {
                    b"ws2_32.dll" | b"wsock32.dll" => Some(ws2_32_ordinal),
                    b"oleaut32.dll" => Some(oleaut32_ordinal),
                    _ => None,
                }
            };
            let name: &[u8] = &import.name;
            let mut base = name;
            if let Some(dot) = name.iter().rposition(|b| *b == b'.') {
                if matches!(lower(&name[dot + 1..]).as_slice(), b"dll" | b"ocx" | b"sys") {
                    base = &name[..dot];
                }
            }
            let mut entries: Vec<u8> = Vec::new();
            for entry in &import.entries {
                let mut function: Vec<u8> = if entry.is_ordinal() {
                    format!("ord{}", entry.ordinal()).into_bytes()
                } else {
                    entry.name.clone()
                };
                if entry.is_ordinal() {
                    if let Some(resolved) = resolver.and_then(|r| r(entry.ordinal() as u32)) {
                        function = resolved.as_bytes().to_vec();
                    }
                }
                if !entries.is_empty() {
                    entries.push(b',');
                }
                entries.extend_from_slice(base);
                entries.push(b'.');
                entries.extend_from_slice(&function);
            }
            if k > 0 {
                list.push(b',');
            }
            list.extend(lower(&entries));
        }
        use md5::Digest;
        let digest = md5::Md5::digest(&list);
        digest.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// The abstract view of the binary that `refinery.lib.executable` reads.
    pub fn image(&self) -> Image {
        use super::{ascii, modes, Format, ImageImport, ImageImportEntry, ImageRelocation, ImageSection, ImageSymbol, LiefArch};
        let mut mode = match self.pe_type {
            PeType::Pe32 => modes::BITS_32,
            PeType::Pe32Plus => modes::BITS_64,
        };
        let architecture = match self.header.machine {
            machine::AMD64 => LiefArch::X86_64,
            machine::ARMNT | machine::ARM => LiefArch::Arm,
            machine::ARM64 => LiefArch::Arm64,
            machine::I386 => LiefArch::X86,
            machine::RISCV32 | machine::RISCV64 => LiefArch::Riscv,
            machine::THUMB => {
                mode |= modes::THUMB;
                LiefArch::Arm
            }
            _ => LiefArch::Unknown,
        };
        let sections = self
            .sections
            .iter()
            .map(|s| ImageSection {
                name: ascii(s.name()),
                offset: s.offset(),
                size: s.size(),
                virtual_address: s.virtual_address as u64,
                alignment: None,
                virtual_size: Some(s.virtual_size as u64),
            })
            .collect();
        let imports = self
            .imports
            .iter()
            .map(|i| ImageImport {
                name: ascii(&i.name),
                entries: i
                    .entries
                    .iter()
                    .map(|e| ImageImportEntry {
                        is_ordinal: e.is_ordinal(),
                        ordinal: e.ordinal() as u64,
                        name: ascii(&e.name),
                        iat_address: e.iat_address,
                    })
                    .collect(),
            })
            .collect();
        let mut symbols = Vec::new();
        for s in &self.symbols {
            symbols.push(ImageSymbol::Coff {
                value: s.value as u64,
                size: 0,
                name: ascii(&s.name),
                function: s.is_function(),
                external: s.is_external(),
                section: None,
            });
        }
        if let Some(export) = &self.export {
            for e in &export.entries {
                symbols.push(ImageSymbol::PeExport { value: e.address as u64, name: ascii(&e.name) });
            }
        }
        for i in &self.imports {
            symbols.extend(i.entries.iter().map(|_| ImageSymbol::PeImport));
        }
        for i in &self.delay_imports {
            for e in &i.entries {
                symbols.push(ImageSymbol::Other { value: e.value, size: 0, name: ascii(&e.name) });
            }
        }
        let mut relocations = Vec::new();
        for block in &self.relocations {
            for e in &block.entries {
                let bits = match e.raw_type {
                    RelocationEntry::HIGHLOW => Some(32),
                    RelocationEntry::DIR64 => Some(64),
                    _ => None,
                };
                relocations.push(ImageRelocation::Pe { address: e.address, bits });
            }
        }
        Image {
            format: Format::Pe,
            architecture,
            modes: mode,
            big_endian: false,
            imagebase: self.imagebase(),
            entrypoint: self.entrypoint(),
            sections,
            segments: Vec::new(),
            imports,
            bindings: Vec::new(),
            symbols,
            relocations,
        }
    }
}

fn rva_to_offset(sections: &[Section], optional_header: &OptionalHeader, rva: u64) -> u64 {
    let found = sections.iter().find(|s| {
        let adjusted = (s.virtual_size as u64).max(s.sizeof_raw_data as u64);
        s.virtual_address as u64 <= rva && rva < s.virtual_address as u64 + adjusted
    });
    let Some(section) = found else { return rva };
    let mut section_alignment = optional_header.section_alignment as u64;
    let file_alignment = optional_header.file_alignment as u64;
    if section_alignment < 0x1000 {
        section_alignment = file_alignment;
    }
    let va = lief_align(section.virtual_address as u64, section_alignment);
    let offset = lief_align(section.pointerto_raw_data as u64, file_alignment);
    rva.wrapping_sub(va).wrapping_add(offset)
}

/// `LIEF::align`.
fn lief_align(value: u64, align_on: u64) -> u64 {
    if align_on == 0 {
        return value;
    }
    let r = value % align_on;
    if r > 0 {
        value.wrapping_add(align_on - r)
    } else {
        value
    }
}

// ---------------------------------------------------------------------------------------------
// LIEF's BinaryStream on a buffer.
// ---------------------------------------------------------------------------------------------

/// The reading primitives of `LIEF::BinaryStream` (as a `SpanStream`/`VectorStream`), with
/// their exact bounds checks.
#[derive(Clone, Copy)]
struct Stream<'a> {
    data: &'a [u8],
}

impl<'a> Stream<'a> {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    /// `read_at`/`peek_in`: the bytes `[offset, offset + size)` if they are all available.
    fn bytes(&self, offset: u64, size: u64) -> Option<&'a [u8]> {
        let total = self.size();
        if offset > total || size > total - offset {
            return None;
        }
        Some(&self.data[offset as usize..(offset + size) as usize])
    }

    fn u16(&self, offset: u64) -> Option<u16> {
        self.bytes(offset, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&self, offset: u64) -> Option<u32> {
        self.bytes(offset, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&self, offset: u64) -> Option<u64> {
        self.bytes(offset, 8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    /// A pointer-sized value: 4 bytes for PE32, 8 bytes for PE32+.
    fn uint(&self, offset: u64, pe32: bool) -> Option<u64> {
        if pe32 {
            self.u32(offset).map(|v| v as u64)
        } else {
            self.u64(offset)
        }
    }

    /// `peek_data`: the range `(offset, size)` if it can be read; a zero size always succeeds
    /// (with an empty range at the offset).
    fn range(&self, offset: u64, size: u64) -> Option<(u64, u64)> {
        if size == 0 {
            return Some((offset, 0));
        }
        let total = self.size();
        let end = offset.checked_add(size)?;
        if offset > total || end > total || (offset as i64) < 0 || (size as i64) < 0 || (end as i64) < 0 {
            return None;
        }
        Some((offset, size))
    }

    /// `peek_string_at(offset, maxsize)`, which never fails: nothing if fewer than two bytes
    /// are left; otherwise the bytes up to a zero byte, `maxsize` bytes or the end of the data,
    /// of which the last one is always dropped.
    fn string(&self, offset: u64, maxsize: u64) -> Vec<u8> {
        let total = self.size();
        if offset >= total || offset + 1 >= total {
            return Vec::new();
        }
        let rest = &self.data[offset as usize..];
        let mut n = (rest.len() as u64).min(maxsize.max(1)) as usize;
        if let Some(zero) = rest[..n].iter().position(|b| *b == 0) {
            n = zero + 1;
        }
        let mut s = rest[..n].to_vec();
        s.pop();
        s
    }
}

fn read_u16_at(b: &[u8], k: usize) -> u16 {
    u16::from_le_bytes([b[k], b[k + 1]])
}

fn read_u32_at(b: &[u8], k: usize) -> u32 {
    u32::from_le_bytes([b[k], b[k + 1], b[k + 2], b[k + 3]])
}

fn read_u64_at(b: &[u8], k: usize) -> u64 {
    u64::from_le_bytes([b[k], b[k + 1], b[k + 2], b[k + 3], b[k + 4], b[k + 5], b[k + 6], b[k + 7]])
}

/// `is_printable` of LIEF's internal utilities, and `::isprint` in the C locale.
fn printable(text: &[u8]) -> bool {
    text.iter().all(|c| (b' '..=b'~').contains(c))
}

const MAX_DATA_SIZE: u64 = 3 << 30;
const MAX_IMPORT_ENTRIES: usize = 0x10000;
const MAX_IMPORT_NAME_SIZE: u64 = 0x1000;
const MAX_DLL_NAME_SIZE: u64 = 255;
const MAX_TLS_CALLBACKS: usize = 3000;
const MAX_EXPORT_NAME_SIZE: usize = 4096;

/// `Parser::is_valid_dll_name`.
fn is_valid_dll_name(name: &[u8]) -> bool {
    name.len() >= 4 && name.len() as u64 <= MAX_DLL_NAME_SIZE && printable(name)
}

/// `Parser::is_valid_import_name`.
fn is_valid_import_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() as u64 <= MAX_IMPORT_NAME_SIZE && printable(name)
}

// ---------------------------------------------------------------------------------------------
// The parser.
// ---------------------------------------------------------------------------------------------

/// `is_pe`: an `MZ` header with a `PE\0\0` signature at `e_lfanew`.
fn is_pe(s: &Stream) -> bool {
    let Some(dos) = s.bytes(0, 64) else { return false };
    if read_u16_at(dos, 0) != 0x5A4D {
        return false;
    }
    let lfanew = read_u32_at(dos, 0x3C) as u64;
    matches!(s.bytes(lfanew, 4), Some(b"PE\0\0"))
}

/// `get_type_from_stream`.
fn get_type(s: &Stream) -> Option<PeType> {
    let dos = s.bytes(0, 64)?;
    let lfanew = read_u32_at(dos, 0x3C) as u64;
    // `can_read<pe_header>()` is strict: one more byte must follow the header.
    if !(lfanew < s.size() && lfanew + 24 < s.size()) {
        return None;
    }
    let header = s.bytes(lfanew, 24)?;
    let sizeof_opt_header = read_u16_at(header, 20);
    let optional = s.bytes(lfanew + 24, 96)?;
    match read_u16_at(optional, 0) {
        0x10B => return Some(PeType::Pe32),
        0x20B => return Some(PeType::Pe32Plus),
        _ => {}
    }
    match sizeof_opt_header {
        0xE0 => Some(PeType::Pe32),
        0xF0 => Some(PeType::Pe32Plus),
        _ => None,
    }
}

fn parse_dos_header(b: &[u8]) -> DosHeader {
    let w = |k: usize| read_u16_at(b, k);
    let mut reserved = [0u16; 4];
    for (k, r) in reserved.iter_mut().enumerate() {
        *r = w(0x1C + 2 * k);
    }
    let mut reserved2 = [0u16; 10];
    for (k, r) in reserved2.iter_mut().enumerate() {
        *r = w(0x28 + 2 * k);
    }
    DosHeader {
        magic: w(0),
        used_bytes_in_last_page: w(2),
        file_size_in_pages: w(4),
        numberof_relocation: w(6),
        header_size_in_paragraphs: w(8),
        minimum_extra_paragraphs: w(10),
        maximum_extra_paragraphs: w(12),
        initial_relative_ss: w(14),
        initial_sp: w(16),
        checksum: w(18),
        initial_ip: w(20),
        initial_relative_cs: w(22),
        addressof_relocation_table: w(24),
        overlay_number: w(26),
        reserved,
        oem_id: w(0x24),
        oem_info: w(0x26),
        reserved2,
        addressof_new_exeheader: read_u32_at(b, 0x3C),
    }
}

fn parse_optional_header(b: &[u8], pe32: bool) -> OptionalHeader {
    let mut h = OptionalHeader {
        magic: read_u16_at(b, 0),
        major_linker_version: b[2],
        minor_linker_version: b[3],
        sizeof_code: read_u32_at(b, 4),
        sizeof_initialized_data: read_u32_at(b, 8),
        sizeof_uninitialized_data: read_u32_at(b, 12),
        addressof_entrypoint: read_u32_at(b, 16),
        baseof_code: read_u32_at(b, 20),
        ..Default::default()
    };
    // The fields from the section alignment on, which follow the image base.
    let k = if pe32 {
        h.baseof_data = read_u32_at(b, 24);
        h.imagebase = read_u32_at(b, 28) as u64;
        32
    } else {
        h.imagebase = read_u64_at(b, 24);
        32
    };
    h.section_alignment = read_u32_at(b, k);
    h.file_alignment = read_u32_at(b, k + 4);
    h.major_operating_system_version = read_u16_at(b, k + 8);
    h.minor_operating_system_version = read_u16_at(b, k + 10);
    h.major_image_version = read_u16_at(b, k + 12);
    h.minor_image_version = read_u16_at(b, k + 14);
    h.major_subsystem_version = read_u16_at(b, k + 16);
    h.minor_subsystem_version = read_u16_at(b, k + 18);
    h.win32_version_value = read_u32_at(b, k + 20);
    h.sizeof_image = read_u32_at(b, k + 24);
    h.sizeof_headers = read_u32_at(b, k + 28);
    h.checksum = read_u32_at(b, k + 32);
    h.subsystem = read_u16_at(b, k + 36);
    h.dll_characteristics = read_u16_at(b, k + 38);
    let k = k + 40;
    if pe32 {
        h.sizeof_stack_reserve = read_u32_at(b, k) as u64;
        h.sizeof_stack_commit = read_u32_at(b, k + 4) as u64;
        h.sizeof_heap_reserve = read_u32_at(b, k + 8) as u64;
        h.sizeof_heap_commit = read_u32_at(b, k + 12) as u64;
        h.loader_flags = read_u32_at(b, k + 16);
        h.numberof_rva_and_size = read_u32_at(b, k + 20);
    } else {
        h.sizeof_stack_reserve = read_u64_at(b, k);
        h.sizeof_stack_commit = read_u64_at(b, k + 8);
        h.sizeof_heap_reserve = read_u64_at(b, k + 16);
        h.sizeof_heap_commit = read_u64_at(b, k + 24);
        h.loader_flags = read_u32_at(b, k + 32);
        h.numberof_rva_and_size = read_u32_at(b, k + 36);
    }
    h
}

struct Parser<'a, 'c> {
    s: Stream<'a>,
    config: &'c ParserConfig,
    bin: Binary,
    /// The COFF string table: offset (counted from the start of the table) to string.
    strings: Vec<(u32, Vec<u8>)>,
}

impl<'a, 'c> Parser<'a, 'c> {
    fn pe32(&self) -> bool {
        self.bin.pe_type == PeType::Pe32
    }

    fn rva_to_offset(&self, rva: u64) -> u64 {
        self.bin.rva_to_offset(rva)
    }

    fn find_string(&self, offset: u32) -> Option<&Vec<u8>> {
        self.strings.binary_search_by_key(&offset, |(o, _)| *o).ok().map(|k| &self.strings[k].1)
    }

    fn run(&mut self) {
        if !self.parse_headers() {
            return;
        }
        self.parse_dos_stub();
        self.parse_rich_header();
        self.parse_string_table();
        self.parse_sections();
        self.parse_data_directories();
        // The load configuration and the exceptions are parsed by LIEF, but nothing that the
        // reference reads depends on them (`parse_exceptions` and `parse_arm64x_binary` are
        // off).
        self.parse_overlay();
        self.parse_debug();
        self.parse_symbols();
    }

    fn parse_headers(&mut self) -> bool {
        let s = self.s;
        let Some(dos) = s.bytes(0, 64) else { return false };
        self.bin.dos_header = parse_dos_header(dos);
        let lfanew = self.bin.dos_header.addressof_new_exeheader as u64;
        let Some(h) = s.bytes(lfanew, 24) else { return false };
        self.bin.header = Header {
            machine: read_u16_at(h, 4),
            numberof_sections: read_u16_at(h, 6),
            time_date_stamps: read_u32_at(h, 8),
            pointerto_symbol_table: read_u32_at(h, 12),
            numberof_symbols: read_u32_at(h, 16),
            sizeof_optional_header: read_u16_at(h, 20),
            characteristics: read_u16_at(h, 22),
        };
        let pe32 = self.pe32();
        let Some(o) = s.bytes(lfanew + 24, if pe32 { 96 } else { 112 }) else { return false };
        self.bin.optional_header = parse_optional_header(o, pe32);
        true
    }

    fn parse_dos_stub(&mut self) {
        let lfanew = self.bin.dos_header.addressof_new_exeheader as u64;
        if lfanew < 64 {
            return;
        }
        if let Some(range) = self.s.range(64, lfanew - 64) {
            self.bin.dos_stub = range;
        }
    }

    fn parse_rich_header(&mut self) {
        let (offset, size) = self.bin.dos_stub;
        let stub = &self.s.data[offset as usize..(offset + size) as usize];
        let Some(rich) = stub.windows(4).position(|w| w == b"Rich") else { return };
        let st = Stream { data: stub };
        let Some(key) = st.u32(rich as u64 + 4) else { return };
        let mut header = RichHeader { key, entries: Vec::new() };
        let mut current = rich as i64 - 4;
        while current > 0 && !stub.is_empty() {
            let Some(count) = st.u32(current as u64) else { break };
            let count = count ^ key;
            current -= 4;
            let Some(value) = (if current < 0 { None } else { st.u32(current as u64) }) else { break };
            let value = value ^ key;
            current -= 4;
            if value == 0 && count == 0 {
                continue;
            }
            const DANS: u32 = 0x536E_6144;
            if value == DANS || count == DANS {
                break;
            }
            header.entries.push(RichEntry { id: (value >> 16) as u16, build_id: (value & 0xFFFF) as u16, count });
        }
        self.bin.rich_header = Some(header);
    }

    fn parse_string_table(&mut self) {
        let h = &self.bin.header;
        if h.pointerto_symbol_table == 0 {
            return;
        }
        let offset = h.pointerto_symbol_table.wrapping_add(h.numberof_symbols.wrapping_mul(18)) as u64;
        let Some(size) = self.s.u32(offset) else { return };
        if size <= 4 {
            return;
        }
        let Some((start, length)) = self.s.range(offset + 4, size as u64 - 4) else { return };
        let table = Stream { data: &self.s.data[start as usize..(start + length) as usize] };
        let mut pos: u64 = 0;
        while pos < table.size() {
            let string = table.string(pos, u64::MAX);
            let advance = string.len() as u64 + 1;
            self.strings.push((pos as u32 + 4, string));
            pos += advance;
        }
    }

    fn parse_sections(&mut self) {
        const NB_MAX_SECTIONS: usize = 1000;
        let lfanew = self.bin.dos_header.addressof_new_exeheader;
        let sections_offset =
            lfanew.wrapping_add(24).wrapping_add(self.bin.header.sizeof_optional_header as u32) as u64;
        let count = (self.bin.header.numberof_sections as usize).min(NB_MAX_SECTIONS);
        let size = self.s.size();
        for i in 0..count {
            let Some(raw) = self.s.bytes(sections_offset + 40 * i as u64, 40) else { break };
            let mut section = Section {
                raw_name: raw[..8].to_vec(),
                virtual_size: read_u32_at(raw, 8),
                virtual_address: read_u32_at(raw, 12),
                sizeof_raw_data: read_u32_at(raw, 16),
                pointerto_raw_data: read_u32_at(raw, 20),
                pointerto_relocation: read_u32_at(raw, 24),
                pointerto_line_numbers: read_u32_at(raw, 28),
                numberof_relocations: read_u16_at(raw, 32),
                numberof_line_numbers: read_u16_at(raw, 34),
                characteristics: read_u32_at(raw, 36),
                content_range: (0, 0),
            };
            let offset = section.pointerto_raw_data;
            let mut size_to_read = if section.virtual_size > 0 {
                section.virtual_size.min(section.sizeof_raw_data)
            } else {
                section.sizeof_raw_data
            };
            let end = offset.wrapping_add(size_to_read);
            if end as u64 > size {
                let delta = (end as u64).wrapping_sub(size) as u32;
                size_to_read = size_to_read.wrapping_sub(delta);
            }
            if (size_to_read as u64) <= MAX_DATA_SIZE {
                if let Some(range) = self.s.range(offset as u64, size_to_read as u64) {
                    section.content_range = if range.1 == 0 { (0, 0) } else { range };
                }
            }
            self.bin.sections.push(section);
        }
    }

    fn parse_data_directories(&mut self) {
        let lfanew = self.bin.dos_header.addressof_new_exeheader;
        let optional = if self.pe32() { 96 } else { 112 };
        let offset = lfanew.wrapping_add(24).wrapping_add(optional) as u64;
        self.bin.data_directories =
            (0..16).map(|_| DataDirectory { kind: DirectoryType::Unknown, rva: 0, size: 0, section: None }).collect();
        for i in 0..16usize {
            let Some(raw) = self.s.bytes(offset + 8 * i as u64, 8) else { return };
            let rva = read_u32_at(raw, 0);
            let size = read_u32_at(raw, 4);
            let section = if rva > 0 { self.bin.section_from_offset(self.rva_to_offset(rva as u64)) } else { None };
            self.bin.data_directories[i] = DataDirectory { kind: DirectoryType::from_index(i), rva, size, section };
        }
        let rvas: Vec<u32> = self.bin.data_directories.iter().map(|d| d.rva).collect();
        let dir = |k: DirectoryType| -> u32 { rvas[k as usize] };
        if dir(DirectoryType::ImportTable) > 0 && self.config.parse_imports {
            self.parse_import_table();
        }
        if dir(DirectoryType::ExportTable) > 0 && self.config.parse_exports {
            self.parse_exports();
        }
        if dir(DirectoryType::CertificateTable) > 0 && self.config.parse_signature {
            self.parse_signature();
        }
        if dir(DirectoryType::TlsTable) > 0 {
            self.parse_tls();
        }
        if dir(DirectoryType::BaseRelocationTable) > 0 && self.config.parse_reloc {
            self.parse_relocations();
        }
        if dir(DirectoryType::ResourceTable) > 0 && self.config.parse_rsrc {
            self.parse_resources();
        }
        if dir(DirectoryType::DelayImportDescriptor) > 0 {
            self.parse_delay_imports();
        }
    }

    fn parse_import_table(&mut self) {
        let s = self.s;
        let pe32 = self.pe32();
        let ptr = if pe32 { 4u64 } else { 8u64 };
        let dir = self.bin.data_directories[DirectoryType::ImportTable as usize].clone();
        let import_offset = self.rva_to_offset(dir.rva as u64);
        let import_end = import_offset.wrapping_add(dir.size as u64);
        let mut pos = import_offset;
        while pos < import_end {
            let Some(raw) = s.bytes(pos, 20) else { break };
            pos += 20;
            if raw.iter().all(|b| *b == 0) {
                break;
            }
            let mut import = Import {
                import_lookup_table_rva: read_u32_at(raw, 0),
                timedatestamp: read_u32_at(raw, 4),
                forwarder_chain: read_u32_at(raw, 8),
                name_rva: read_u32_at(raw, 12),
                import_address_table_rva: read_u32_at(raw, 16),
                ..Default::default()
            };
            if import.name_rva == 0 {
                break;
            }
            import.name = s.string(self.rva_to_offset(import.name_rva as u64), u64::MAX);
            if !is_valid_dll_name(&import.name) {
                continue;
            }
            let mut lt_offset = if import.import_lookup_table_rva > 0 {
                self.rva_to_offset(import.import_lookup_table_rva as u64)
            } else {
                0
            };
            let mut iat_offset = if import.import_address_table_rva > 0 {
                self.rva_to_offset(import.import_address_table_rva as u64)
            } else {
                0
            };
            let mut iat: u64 = 0;
            let mut table: u64 = 0;
            if iat_offset > 0 {
                if let Some(v) = s.uint(iat_offset, pe32) {
                    iat = v;
                    table = v;
                    iat_offset += ptr;
                }
            }
            if lt_offset > 0 {
                if let Some(v) = s.uint(lt_offset, pe32) {
                    table = v;
                    lt_offset += ptr;
                }
            }
            let mut idx: usize = 0;
            while (table != 0 || iat != 0) && idx < MAX_IMPORT_ENTRIES {
                let mut entry = ImportEntry {
                    iat_value: iat,
                    ilt_value: table,
                    data: if table > 0 { table } else { iat },
                    iat_address: (import.import_address_table_rva as u64).wrapping_add(ptr * idx as u64),
                    pe32,
                    ..Default::default()
                };
                idx += 1;
                if !entry.is_ordinal() {
                    let hint_off = self.rva_to_offset(entry.data);
                    let name_off = hint_off.wrapping_add(2);
                    entry.name = s.string(name_off, MAX_IMPORT_NAME_SIZE);
                    if let Some(hint) = s.u16(hint_off) {
                        entry.hint = hint;
                    }
                    if is_valid_import_name(&entry.name) {
                        import.entries.push(entry);
                    }
                } else {
                    import.entries.push(entry);
                }
                if iat_offset > 0 {
                    match s.uint(iat_offset, pe32) {
                        Some(v) => {
                            iat = v;
                            iat_offset += ptr;
                        }
                        None => iat = 0,
                    }
                } else {
                    iat = 0;
                }
                if lt_offset > 0 {
                    match s.uint(lt_offset, pe32) {
                        Some(v) => {
                            table = v;
                            lt_offset += ptr;
                        }
                        None => table = 0,
                    }
                } else {
                    table = 0;
                }
            }
            self.bin.imports.push(import);
        }
    }

    fn parse_exports(&mut self) {
        const NB_ENTRIES_LIMIT: u32 = 0x100_0000;
        let s = self.s;
        let dir = self.bin.data_directories[DirectoryType::ExportTable as usize].clone();
        let to_off32 = |p: &Self, rva: u64| p.rva_to_offset(rva) as u32 as u64;
        let range_start = dir.rva;
        let range_end = dir.rva.wrapping_add(dir.size);
        let exports_offset = to_off32(self, dir.rva as u64);
        let Some(t) = s.bytes(exports_offset, 40) else { return };
        let mut export = Export {
            export_flags: read_u32_at(t, 0),
            timestamp: read_u32_at(t, 4),
            major_version: read_u16_at(t, 8),
            minor_version: read_u16_at(t, 10),
            name_rva: read_u32_at(t, 12),
            ordinal_base: read_u32_at(t, 16),
            ..Default::default()
        };
        let nbof_addr_entries = read_u32_at(t, 20);
        let nbof_name_ptr = read_u32_at(t, 24);
        let address_table_rva = read_u32_at(t, 28);
        let name_pointer_rva = read_u32_at(t, 32);
        let ordinal_table_rva = read_u32_at(t, 36);
        let name = s.string(to_off32(self, export.name_rva as u64), MAX_DLL_NAME_SIZE);
        if is_valid_dll_name(&name) {
            export.name = name;
        }
        let ordinal_base = export.ordinal_base as u16;
        let address_table_offset = to_off32(self, address_table_rva as u64);
        let ordinal_table_offset = to_off32(self, ordinal_table_rva as u64);
        let name_table_offset = to_off32(self, name_pointer_rva as u64);
        if nbof_addr_entries > NB_ENTRIES_LIMIT || nbof_name_ptr > NB_ENTRIES_LIMIT {
            return;
        }
        let mut entries: Vec<ExportEntry> = Vec::new();
        let mut corrupted: std::collections::HashSet<u16> = std::collections::HashSet::new();
        for i in 0..nbof_addr_entries as u64 {
            let Some(addr_value) = s.u32(address_table_offset + 4 * i) else { break };
            let ordinal = (i as u16).wrapping_add(ordinal_base);
            let is_extern = range_start <= addr_value && addr_value < range_end;
            let address = if is_extern { 0 } else { addr_value };
            let mut entry = ExportEntry { address, is_extern, ordinal, function_rva: addr_value, ..Default::default() };
            if addr_value == 0 {
                corrupted.insert(ordinal);
            }
            if is_extern && addr_value > 0 {
                let name = s.string(to_off32(self, addr_value as u64), u64::MAX);
                if name.len() > MAX_EXPORT_NAME_SIZE || !printable(&name) {
                    entry.name.clear();
                } else {
                    entry.name = name;
                }
            }
            entries.push(entry);
        }
        for i in 0..nbof_name_ptr as u64 {
            let Some(ordinal) = s.u16(ordinal_table_offset + 2 * i) else { break };
            if ordinal as usize >= entries.len() {
                break;
            }
            let name_value = s.u32(name_table_offset + 4 * i);
            let entry = &mut entries[ordinal as usize];
            if entry.name.is_empty() {
                let Some(name_rva) = name_value else {
                    corrupted.insert(entry.ordinal);
                    continue;
                };
                let name = s.string(self.bin.rva_to_offset(name_rva as u64) as u32 as u64, u64::MAX);
                if name.is_empty() || name.len() > MAX_EXPORT_NAME_SIZE {
                    corrupted.insert(entry.ordinal);
                } else {
                    entry.name = name;
                }
            }
            if entry.is_extern && !entry.name.is_empty() {
                let forward = entry.name.clone();
                let (library, function) = match forward.iter().position(|b| *b == b'.') {
                    Some(dot) => {
                        if let Some(name_rva) = name_value {
                            let name = s.string(self.bin.rva_to_offset(name_rva as u64) as u32 as u64, u64::MAX);
                            if !name.is_empty() && name.len() <= MAX_EXPORT_NAME_SIZE && printable(&name) {
                                entry.name = name;
                            }
                        }
                        (forward[..dot].to_vec(), forward[dot + 1..].to_vec())
                    }
                    None => (Vec::new(), forward),
                };
                entry.forward = Some((library, function));
            }
        }
        export.entries = entries.into_iter().filter(|e| !corrupted.contains(&e.ordinal)).collect();
        self.bin.export = Some(export);
    }

    fn parse_signature(&mut self) {
        let s = self.s;
        let dir = self.bin.data_directories[DirectoryType::CertificateTable as usize].clone();
        let end = dir.rva.wrapping_add(dir.size) as u64;
        let mut pos = dir.rva as u64;
        while pos < end {
            let current = pos;
            let Some(length) = s.u32(pos) else { return };
            pos += 4;
            if length <= 8 {
                break;
            }
            let Some(revision) = s.u16(pos) else { break };
            pos += 2;
            let Some(certificate_type) = s.u16(pos) else { break };
            pos += 2;
            let Some((start, size)) = s.range(pos, length as u64 - 8) else { break };
            pos += size;
            self.bin.certificates.push(CertificateEntry {
                offset: current,
                length,
                revision,
                certificate_type,
                raw: s.data[start as usize..(start + size) as usize].to_vec(),
            });
            pos = lief_align(pos, 8);
            if pos <= current {
                break;
            }
        }
    }

    fn parse_tls(&mut self) {
        let s = self.s;
        let pe32 = self.pe32();
        let dir = self.bin.data_directories[DirectoryType::TlsTable as usize].clone();
        let offset = self.rva_to_offset(dir.rva as u64);
        let mut tls = Tls::default();
        let ptr = if pe32 { 4 } else { 8 };
        let Some(raw) = s.bytes(offset, if pe32 { 24 } else { 40 }) else { return };
        let get = |k: usize| if pe32 { read_u32_at(raw, 4 * k) as u64 } else { read_u64_at(raw, 8 * k) };
        tls.addressof_raw_data = (get(0), get(1));
        tls.addressof_index = get(2);
        tls.addressof_callbacks = get(3);
        tls.sizeof_zero_fill = read_u32_at(raw, 4 * ptr);
        tls.characteristics = read_u32_at(raw, 4 * ptr + 4);
        let imagebase = self.bin.optional_header.imagebase;
        if tls.addressof_callbacks > imagebase {
            let mut position = self.rva_to_offset(tls.addressof_callbacks - imagebase);
            while tls.callbacks.len() < MAX_TLS_CALLBACKS {
                let Some(callback) = s.uint(position, pe32) else { break };
                position += ptr as u64;
                if callback as u32 == 0 {
                    break;
                }
                tls.callbacks.push(callback);
            }
        }
        self.bin.tls = Some(tls);
    }

    fn parse_relocations(&mut self) {
        const MAX_RELOCATION_ENTRIES: usize = 100_000;
        let s = self.s;
        let dir = self.bin.data_directories[DirectoryType::BaseRelocationTable as usize].clone();
        let offset = self.rva_to_offset(dir.rva as u64) as u32;
        let max_offset = offset.wrapping_add(dir.size);
        let mut current = offset;
        let sizeof_image = self.bin.optional_header.sizeof_image;
        while let Some(raw) = s.bytes(current as u64, 8) {
            let page = read_u32_at(raw, 0);
            let block_size = read_u32_at(raw, 4);
            if current >= max_offset || page == 0 {
                break;
            }
            if block_size < 8 || block_size > sizeof_image {
                break;
            }
            let count = (((block_size - 8) / 2) as usize).min(MAX_RELOCATION_ENTRIES);
            let mut block = Relocation { virtual_address: page, block_size, entries: Vec::new() };
            for i in 0..count {
                let Some(value) = s.u16(current as u64 + 8 + 2 * i as u64) else { break };
                let position = value & 0xFFF;
                block.entries.push(RelocationEntry {
                    position,
                    raw_type: (value >> 12) as u8,
                    address: page as u64 + position as u64,
                });
            }
            self.bin.relocations.push(block);
            current = current.wrapping_add(block_size);
        }
    }

    fn parse_resources(&mut self) {
        let dir = self.bin.data_directories[DirectoryType::ResourceTable as usize].clone();
        let sections = &self.bin.sections;
        let optional = &self.bin.optional_header;
        let to_offset = |rva: u64| Some(rva_to_offset(sections, optional, rva));
        self.bin.resources = resources::parse(self.s.data, &to_offset, dir.rva as u64, dir.size as u64);
    }

    /// `DataDirectory::content`: the bytes of the directory inside the content of its section.
    fn directory_content(&self, dir: &DataDirectory) -> &'a [u8] {
        let Some(section) = dir.section.and_then(|k| self.bin.sections.get(k)) else { return &[] };
        let content = section.content(self.s.data);
        if content.is_empty() {
            return &[];
        }
        let rel = (dir.rva as u64).wrapping_sub(section.virtual_address as u64) as i64;
        if rel < 0 || rel as u64 >= content.len() as u64 || rel as u64 + dir.size as u64 > content.len() as u64 {
            return &[];
        }
        &content[rel as usize..rel as usize + dir.size as usize]
    }

    fn parse_delay_imports(&mut self) {
        let s = self.s;
        let pe32 = self.pe32();
        let ptr: u64 = if pe32 { 4 } else { 8 };
        let dir = self.bin.data_directories[DirectoryType::DelayImportDescriptor as usize].clone();
        if dir.rva == 0 || dir.size == 0 {
            return;
        }
        let table = Stream { data: self.directory_content(&dir) };
        let mut pos: u64 = 0;
        loop {
            let Some(raw) = table.bytes(pos, 32) else { return };
            pos += 32;
            if raw.iter().all(|b| *b == 0) {
                return;
            }
            let field = |k: usize| read_u32_at(raw, 4 * k);
            let mut import = DelayImport {
                attribute: field(0),
                handle: field(2),
                iat: field(3),
                names_table: field(4),
                biat: field(5),
                uiat: field(6),
                timestamp: field(7),
                ..Default::default()
            };
            let name = s.string(self.rva_to_offset(field(1) as u64), u64::MAX);
            if !name.is_empty() && is_valid_dll_name(&name) {
                import.name = name;
            }
            let names_offset = if import.names_table > 0 { self.rva_to_offset(import.names_table as u64) } else { 0 };
            let iat_offset = if import.iat > 0 { self.rva_to_offset(import.iat as u64) } else { 0 };
            if names_offset > 0 {
                // `parse_delay_names_table` takes both offsets as 32-bit integers.
                let names_offset = names_offset as u32 as u64;
                let iat_offset = iat_offset as u32 as u64;
                let mut position = names_offset;
                let mut value = s.uint(position, pe32);
                if value.is_some() {
                    position += ptr;
                }
                while let Some(data) = value {
                    if data == 0 || position >= s.size() {
                        break;
                    }
                    let mut entry = DelayImportEntry { data, pe32, ..Default::default() };
                    let index = (position - names_offset) / ptr - 1;
                    let iat_pos = (index * ptr) as u32;
                    if let Some(iat_value) = s.uint((iat_offset as u32).wrapping_add(iat_pos) as u64, pe32) {
                        entry.value = import.iat.wrapping_add(iat_pos) as u64;
                        entry.iat_value = iat_value;
                    }
                    if !entry.is_ordinal() {
                        let hint_off = self.rva_to_offset(data);
                        entry.name = s.string(hint_off.wrapping_add(2), u64::MAX);
                        if let Some(hint) = s.u16(hint_off) {
                            entry.hint = hint;
                        }
                        if is_valid_import_name(&entry.name) {
                            import.entries.push(entry);
                        }
                    } else {
                        import.entries.push(entry);
                    }
                    value = s.uint(position, pe32);
                    if value.is_none() {
                        break;
                    }
                    position += ptr;
                }
            }
            self.bin.delay_imports.push(import);
        }
    }

    fn parse_overlay(&mut self) {
        let last = self.bin.sections.iter().map(|s| s.offset() + s.size()).max().unwrap_or(0);
        if last < self.s.size() {
            self.bin.overlay_offset = last;
            self.bin.overlay = (last, self.s.size() - last);
        }
    }

    /// `get_payload` of the debug parser.
    fn debug_payload(&self, raw: &[u8]) -> &'a [u8] {
        let data = self.s.data;
        let size = read_u32_at(raw, 16);
        let rva = read_u32_at(raw, 20);
        let pointer = read_u32_at(raw, 24);
        if size == 0 {
            return &[];
        }
        let section = self.bin.section_from_offset(pointer as u64).or_else(|| self.bin.section_from_rva(rva as u64));
        let (overlay_offset, overlay_size) = self.bin.overlay;
        if section.is_none() && overlay_size > 0 && self.bin.overlay_offset <= pointer as u64 {
            if pointer == 0 {
                return &[];
            }
            let delta = (pointer as i32).wrapping_sub(self.bin.overlay_offset as i32);
            if delta < 0 || delta as u64 >= overlay_size {
                return &[];
            }
            let delta = delta as u64;
            if delta > overlay_size || size as u64 > overlay_size - delta {
                return &[];
            }
            let start = (overlay_offset + delta) as usize;
            return &data[start..start + size as usize];
        }
        let Some(section) = section.map(|k| &self.bin.sections[k]) else { return &[] };
        let content = section.content(data);
        let length = content.len() as u64;
        if content.is_empty() || length < size as u64 {
            return &[];
        }
        let rel = (pointer as i32).wrapping_sub(section.pointerto_raw_data as i32);
        if rel < 0 {
            return &[];
        }
        let rel = rel as u32;
        if rel as u64 >= length || rel.wrapping_add(size) as u64 > length {
            return &[];
        }
        if rel as u64 > length || size as u64 > length - rel as u64 {
            return &[];
        }
        &content[rel as usize..rel as usize + size as usize]
    }

    fn parse_debug(&mut self) {
        let s = self.s;
        let Some(dir) = self.bin.data_directories.get(DirectoryType::Debug as usize).cloned() else { return };
        if dir.rva == 0 || dir.size == 0 {
            return;
        }
        let offset = self.rva_to_offset(dir.rva as u64) as u32;
        let end = offset.wrapping_add(dir.size) as u64;
        let mut pos = offset as u64;
        while pos < end {
            let Some(raw) = s.bytes(pos, 28) else { break };
            pos += 28;
            let payload = self.debug_payload(raw);
            let kind_raw = read_u32_at(raw, 12);
            let p = Stream { data: payload };
            let kind = match kind_raw {
                2 => {
                    let Some(signature) = p.u32(0) else { continue };
                    match signature {
                        0x5344_5352 => match p.bytes(0, 24) {
                            Some(b) => {
                                let mut sig = [0u8; 16];
                                sig.copy_from_slice(&b[4..20]);
                                DebugKind::CodeViewPdb(CodeViewPdb {
                                    cv_signature: signature,
                                    signature: sig,
                                    age: read_u32_at(b, 20),
                                    filename: p.string(24, u64::MAX),
                                })
                            }
                            None => DebugKind::CodeView { cv_signature: signature },
                        },
                        0x3031_424E => match p.bytes(0, 16) {
                            Some(b) => DebugKind::CodeViewPdb(CodeViewPdb {
                                cv_signature: signature,
                                signature: [0; 16],
                                age: read_u32_at(b, 12),
                                filename: p.string(16, u64::MAX),
                            }),
                            None => DebugKind::CodeView { cv_signature: signature },
                        },
                        _ => DebugKind::CodeView { cv_signature: signature },
                    }
                }
                // POGO and EX_DLLCHARACTERISTICS need four bytes, REPRO none or at least four,
                // PDBCHECKSUM at least one; otherwise LIEF drops the entry.
                13 | 20 if payload.len() < 4 => continue,
                16 if !payload.is_empty() && payload.len() < 4 => continue,
                19 if payload.is_empty() => continue,
                _ => DebugKind::Other,
            };
            self.bin.debug.push(Debug {
                characteristics: read_u32_at(raw, 0),
                timestamp: read_u32_at(raw, 4),
                major_version: read_u16_at(raw, 8),
                minor_version: read_u16_at(raw, 10),
                kind_raw,
                sizeof_data: read_u32_at(raw, 16),
                addressof_rawdata: read_u32_at(raw, 20),
                pointerto_rawdata: read_u32_at(raw, 24),
                kind,
            });
        }
    }

    fn parse_symbols(&mut self) {
        let s = self.s;
        let h = self.bin.header.clone();
        if h.pointerto_symbol_table == 0 || h.numberof_symbols == 0 {
            return;
        }
        let mut pos = h.pointerto_symbol_table as u64;
        let mut idx: u64 = 0;
        while idx < h.numberof_symbols as u64 {
            let Some(raw) = s.bytes(pos, 18) else { break };
            pos += 18;
            let name = if read_u32_at(raw, 0) == 0 {
                self.find_string(read_u32_at(raw, 4)).cloned().unwrap_or_default()
            } else {
                let end = raw[..8].iter().position(|b| *b == 0).unwrap_or(8);
                raw[..end].to_vec()
            };
            let symbol = CoffSymbol {
                name,
                value: read_u32_at(raw, 8),
                section_idx: read_u16_at(raw, 12) as i16,
                kind: read_u16_at(raw, 14),
                storage_class: raw[16],
                numberof_aux_symbols: raw[17],
            };
            idx += symbol.numberof_aux_symbols as u64 + 1;
            for _ in 0..symbol.numberof_aux_symbols {
                if s.bytes(pos, 18).is_none() {
                    break;
                }
                pos += 18;
            }
            self.bin.symbols.push(symbol);
        }
    }
}

/// `lief.PE.parse(data, config)`; `None` where LIEF returns `None`.
pub fn parse(data: &[u8], config: &ParserConfig) -> Option<Binary> {
    let s = Stream { data };
    if !is_pe(&s) {
        return None;
    }
    let pe_type = get_type(&s)?;
    let bin = Binary {
        pe_type,
        original_size: s.size(),
        dos_header: DosHeader::default(),
        dos_stub: (0, 0),
        header: Header::default(),
        optional_header: OptionalHeader { magic: 0x10B, ..Default::default() },
        data_directories: Vec::new(),
        sections: Vec::new(),
        imports: Vec::new(),
        delay_imports: Vec::new(),
        export: None,
        relocations: Vec::new(),
        symbols: Vec::new(),
        debug: Vec::new(),
        rich_header: None,
        tls: None,
        resources: None,
        certificates: Vec::new(),
        overlay_offset: 0,
        overlay: (0, 0),
    };
    let mut parser = Parser { s, config, bin, strings: Vec::new() };
    parser.run();
    Some(parser.bin)
}

/// What LIEF tells the reference about the file; `None` if LIEF does not parse it.
pub fn image(data: &[u8]) -> Option<Image> {
    parse(data, &ParserConfig::ALL).map(|binary| binary.image())
}
fn ws2_32_ordinal(ordinal: u32) -> Option<&'static str> {
    Some(match ordinal {
        0x001b => "FreeAddrInfoW",
        0x0018 => "GetAddrInfoW",
        0x0019 => "GetNameInfoW",
        0x01f4 => "WEP",
        0x001c => "WPUCompleteOverlappedRequest",
        0x001d => "WSAAccept",
        0x001e => "WSAAddressToStringA",
        0x001f => "WSAAddressToStringW",
        0x0066 => "WSAAsyncGetHostByAddr",
        0x0067 => "WSAAsyncGetHostByName",
        0x0069 => "WSAAsyncGetProtoByName",
        0x0068 => "WSAAsyncGetProtoByNumber",
        0x006b => "WSAAsyncGetServByName",
        0x006a => "WSAAsyncGetServByPort",
        0x0065 => "WSAAsyncSelect",
        0x006c => "WSACancelAsyncRequest",
        0x0071 => "WSACancelBlockingCall",
        0x0074 => "WSACleanup",
        0x0020 => "WSACloseEvent",
        0x0021 => "WSAConnect",
        0x0022 => "WSACreateEvent",
        0x0023 => "WSADuplicateSocketA",
        0x0024 => "WSADuplicateSocketW",
        0x0025 => "WSAEnumNameSpaceProvidersA",
        0x0026 => "WSAEnumNameSpaceProvidersW",
        0x0027 => "WSAEnumNetworkEvents",
        0x0028 => "WSAEnumProtocolsA",
        0x0029 => "WSAEnumProtocolsW",
        0x002a => "WSAEventSelect",
        0x006f => "WSAGetLastError",
        0x002b => "WSAGetOverlappedResult",
        0x002c => "WSAGetQOSByName",
        0x002d => "WSAGetServiceClassInfoA",
        0x002e => "WSAGetServiceClassInfoW",
        0x002f => "WSAGetServiceClassNameByClassIdA",
        0x0030 => "WSAGetServiceClassNameByClassIdW",
        0x0031 => "WSAHtonl",
        0x0032 => "WSAHtons",
        0x003a => "WSAInstallServiceClassA",
        0x003b => "WSAInstallServiceClassW",
        0x003c => "WSAIoctl",
        0x0072 => "WSAIsBlocking",
        0x003d => "WSAJoinLeaf",
        0x003e => "WSALookupServiceBeginA",
        0x003f => "WSALookupServiceBeginW",
        0x0040 => "WSALookupServiceEnd",
        0x0041 => "WSALookupServiceNextA",
        0x0042 => "WSALookupServiceNextW",
        0x0043 => "WSANSPIoctl",
        0x0044 => "WSANtohl",
        0x0045 => "WSANtohs",
        0x0046 => "WSAProviderConfigChange",
        0x0047 => "WSARecv",
        0x0048 => "WSARecvDisconnect",
        0x0049 => "WSARecvFrom",
        0x004a => "WSARemoveServiceClass",
        0x004b => "WSAResetEvent",
        0x004c => "WSASend",
        0x004d => "WSASendDisconnect",
        0x004e => "WSASendTo",
        0x006d => "WSASetBlockingHook",
        0x004f => "WSASetEvent",
        0x0070 => "WSASetLastError",
        0x0050 => "WSASetServiceA",
        0x0051 => "WSASetServiceW",
        0x0052 => "WSASocketA",
        0x0053 => "WSASocketW",
        0x0073 => "WSAStartup",
        0x0054 => "WSAStringToAddressA",
        0x0055 => "WSAStringToAddressW",
        0x006e => "WSAUnhookBlockingHook",
        0x0056 => "WSAWaitForMultipleEvents",
        0x001a => "WSApSetPostRoutine",
        0x0057 => "WSCDeinstallProvider",
        0x0058 => "WSCEnableNSProvider",
        0x0059 => "WSCEnumProtocols",
        0x005a => "WSCGetProviderPath",
        0x005b => "WSCInstallNameSpace",
        0x005c => "WSCInstallProvider",
        0x005d => "WSCUnInstallNameSpace",
        0x005e => "WSCUpdateProvider",
        0x005f => "WSCWriteNameSpaceOrder",
        0x0060 => "WSCWriteProviderOrder",
        0x0097 => "__WSAFDIsSet",
        0x0001 => "accept",
        0x0002 => "bind",
        0x0003 => "closesocket",
        0x0004 => "connect",
        0x0061 => "freeaddrinfo",
        0x0062 => "getaddrinfo",
        0x0033 => "gethostbyaddr",
        0x0034 => "gethostbyname",
        0x0039 => "gethostname",
        0x0063 => "getnameinfo",
        0x0005 => "getpeername",
        0x0035 => "getprotobyname",
        0x0036 => "getprotobynumber",
        0x0037 => "getservbyname",
        0x0038 => "getservbyport",
        0x0006 => "getsockname",
        0x0007 => "getsockopt",
        0x0008 => "htonl",
        0x0009 => "htons",
        0x000b => "inet_addr",
        0x000c => "inet_ntoa",
        0x000a => "ioctlsocket",
        0x000d => "listen",
        0x000e => "ntohl",
        0x000f => "ntohs",
        0x0010 => "recv",
        0x0011 => "recvfrom",
        0x0012 => "select",
        0x0013 => "send",
        0x0014 => "sendto",
        0x0015 => "setsockopt",
        0x0016 => "shutdown",
        0x0017 => "socket",
        _ => return None,
    })
}

fn oleaut32_ordinal(ordinal: u32) -> Option<&'static str> {
    Some(match ordinal {
        0x011e => "BSTR_UserFree",
        0x011c => "BSTR_UserMarshal",
        0x011b => "BSTR_UserSize",
        0x011d => "BSTR_UserUnmarshal",
        0x019e => "BstrFromVector",
        0x00ab => "ClearCustData",
        0x001f => "CreateDispTypeInfo",
        0x00ca => "CreateErrorInfo",
        0x0020 => "CreateStdDispatch",
        0x00a0 => "CreateTypeLib",
        0x00b4 => "CreateTypeLib2",
        0x0092 => "DispCallFunc",
        0x001d => "DispGetIDsOfNames",
        0x001c => "DispGetParam",
        0x001e => "DispInvoke",
        0x0090 => "DllCanUnloadNow",
        0x0091 => "DllGetClassObject",
        0x0097 => "DllRegisterServer",
        0x012c => "DllUnregisterServer",
        0x000e => "DosDateTimeToVariantTime",
        0x0023 => "GetActiveObject",
        0x014c => "GetAltMonthNames",
        0x00c8 => "GetErrorInfo",
        0x0142 => "GetRecordInfoFromGuids",
        0x0143 => "GetRecordInfoFromTypeInfo",
        0x0146 => "GetVarConversionLocaleSetting",
        0x00a5 => "LHashValOfNameSys",
        0x00a6 => "LHashValOfNameSysA",
        0x0128 => "LPSAFEARRAY_Marshal",
        0x0127 => "LPSAFEARRAY_Size",
        0x0129 => "LPSAFEARRAY_Unmarshal",
        0x0126 => "LPSAFEARRAY_UserFree",
        0x0124 => "LPSAFEARRAY_UserMarshal",
        0x0123 => "LPSAFEARRAY_UserSize",
        0x0125 => "LPSAFEARRAY_UserUnmarshal",
        0x00a2 => "LoadRegTypeLib",
        0x00a1 => "LoadTypeLib",
        0x00b7 => "LoadTypeLibEx",
        0x012d => "OACreateTypeLib2",
        0x00aa => "OaBuildVersion",
        0x01a4 => "OleCreateFontIndirect",
        0x01a3 => "OleCreatePictureIndirect",
        0x01a1 => "OleCreatePropertyFrame",
        0x01a0 => "OleCreatePropertyFrameIndirect",
        0x019f => "OleIconToCursor",
        0x01a2 => "OleLoadPicture",
        0x0191 => "OleLoadPictureEx",
        0x01a6 => "OleLoadPictureFile",
        0x0192 => "OleLoadPictureFileEx",
        0x01a8 => "OleLoadPicturePath",
        0x01a7 => "OleSavePictureFile",
        0x01a5 => "OleTranslateColor",
        0x00a4 => "QueryPathOfRegTypeLib",
        0x0021 => "RegisterActiveObject",
        0x00a3 => "RegisterTypeLib",
        0x01ba => "RegisterTypeLibForUser",
        0x0022 => "RevokeActiveObject",
        0x0017 => "SafeArrayAccessData",
        0x0025 => "SafeArrayAllocData",
        0x0024 => "SafeArrayAllocDescriptor",
        0x0029 => "SafeArrayAllocDescriptorEx",
        0x001b => "SafeArrayCopy",
        0x019c => "SafeArrayCopyData",
        0x000f => "SafeArrayCreate",
        0x002a => "SafeArrayCreateEx",
        0x019b => "SafeArrayCreateVector",
        0x002b => "SafeArrayCreateVectorEx",
        0x0010 => "SafeArrayDestroy",
        0x0027 => "SafeArrayDestroyData",
        0x0026 => "SafeArrayDestroyDescriptor",
        0x0011 => "SafeArrayGetDim",
        0x0019 => "SafeArrayGetElement",
        0x0012 => "SafeArrayGetElemsize",
        0x0043 => "SafeArrayGetIID",
        0x0014 => "SafeArrayGetLBound",
        0x002d => "SafeArrayGetRecordInfo",
        0x0013 => "SafeArrayGetUBound",
        0x004d => "SafeArrayGetVartype",
        0x0015 => "SafeArrayLock",
        0x0094 => "SafeArrayPtrOfIndex",
        0x001a => "SafeArrayPutElement",
        0x0028 => "SafeArrayRedim",
        0x0039 => "SafeArraySetIID",
        0x002c => "SafeArraySetRecordInfo",
        0x0018 => "SafeArrayUnaccessData",
        0x0016 => "SafeArrayUnlock",
        0x00c9 => "SetErrorInfo",
        0x0147 => "SetOaNoCache",
        0x0145 => "SetVarConversionLocaleSetting",
        0x0002 => "SysAllocString",
        0x0096 => "SysAllocStringByteLen",
        0x0004 => "SysAllocStringLen",
        0x0006 => "SysFreeString",
        0x0003 => "SysReAllocString",
        0x0005 => "SysReAllocStringLen",
        0x0095 => "SysStringByteLen",
        0x0007 => "SysStringLen",
        0x00b8 => "SystemTimeToVariantTime",
        0x00ba => "UnRegisterTypeLib",
        0x01bb => "UnRegisterTypeLibForUser",
        0x0122 => "VARIANT_UserFree",
        0x0120 => "VARIANT_UserMarshal",
        0x011f => "VARIANT_UserSize",
        0x0121 => "VARIANT_UserUnmarshal",
        0x00a8 => "VarAbs",
        0x008d => "VarAdd",
        0x008e => "VarAnd",
        0x007c => "VarBoolFromCy",
        0x007b => "VarBoolFromDate",
        0x00ec => "VarBoolFromDec",
        0x007e => "VarBoolFromDisp",
        0x00e9 => "VarBoolFromI1",
        0x0077 => "VarBoolFromI2",
        0x0078 => "VarBoolFromI4",
        0x0172 => "VarBoolFromI8",
        0x0079 => "VarBoolFromR4",
        0x007a => "VarBoolFromR8",
        0x007d => "VarBoolFromStr",
        0x0076 => "VarBoolFromUI1",
        0x00ea => "VarBoolFromUI2",
        0x00eb => "VarBoolFromUI4",
        0x0173 => "VarBoolFromUI8",
        0x0139 => "VarBstrCat",
        0x013a => "VarBstrCmp",
        0x0074 => "VarBstrFromBool",
        0x0071 => "VarBstrFromCy",
        0x0072 => "VarBstrFromDate",
        0x00e8 => "VarBstrFromDec",
        0x0073 => "VarBstrFromDisp",
        0x00e5 => "VarBstrFromI1",
        0x006d => "VarBstrFromI2",
        0x006e => "VarBstrFromI4",
        0x0170 => "VarBstrFromI8",
        0x006f => "VarBstrFromR4",
        0x0070 => "VarBstrFromR8",
        0x006c => "VarBstrFromUI1",
        0x00e6 => "VarBstrFromUI2",
        0x00e7 => "VarBstrFromUI4",
        0x0171 => "VarBstrFromUI8",
        0x013e => "VarCat",
        0x00b0 => "VarCmp",
        0x0132 => "VarCyAbs",
        0x012b => "VarCyAdd",
        0x0137 => "VarCyCmp",
        0x0138 => "VarCyCmpR8",
        0x0133 => "VarCyFix",
        0x006a => "VarCyFromBool",
        0x0067 => "VarCyFromDate",
        0x00e4 => "VarCyFromDec",
        0x0069 => "VarCyFromDisp",
        0x00e1 => "VarCyFromI1",
        0x0063 => "VarCyFromI2",
        0x0064 => "VarCyFromI4",
        0x016e => "VarCyFromI8",
        0x0065 => "VarCyFromR4",
        0x0066 => "VarCyFromR8",
        0x0068 => "VarCyFromStr",
        0x0062 => "VarCyFromUI1",
        0x00e2 => "VarCyFromUI2",
        0x00e3 => "VarCyFromUI4",
        0x016f => "VarCyFromUI8",
        0x0134 => "VarCyInt",
        0x012f => "VarCyMul",
        0x0130 => "VarCyMulI4",
        0x0149 => "VarCyMulI8",
        0x0135 => "VarCyNeg",
        0x0136 => "VarCyRound",
        0x0131 => "VarCySub",
        0x0060 => "VarDateFromBool",
        0x005d => "VarDateFromCy",
        0x00e0 => "VarDateFromDec",
        0x005f => "VarDateFromDisp",
        0x00dd => "VarDateFromI1",
        0x0059 => "VarDateFromI2",
        0x005a => "VarDateFromI4",
        0x016c => "VarDateFromI8",
        0x005b => "VarDateFromR4",
        0x005c => "VarDateFromR8",
        0x005e => "VarDateFromStr",
        0x0058 => "VarDateFromUI1",
        0x00de => "VarDateFromUI2",
        0x00df => "VarDateFromUI4",
        0x016d => "VarDateFromUI8",
        0x014a => "VarDateFromUdate",
        0x013f => "VarDateFromUdateEx",
        0x00b6 => "VarDecAbs",
        0x00b1 => "VarDecAdd",
        0x00cc => "VarDecCmp",
        0x012a => "VarDecCmpR8",
        0x00b2 => "VarDecDiv",
        0x00bb => "VarDecFix",
        0x00c7 => "VarDecFromBool",
        0x00c4 => "VarDecFromCy",
        0x00c3 => "VarDecFromDate",
        0x00c6 => "VarDecFromDisp",
        0x00f1 => "VarDecFromI1",
        0x00bf => "VarDecFromI2",
        0x00c0 => "VarDecFromI4",
        0x0176 => "VarDecFromI8",
        0x00c1 => "VarDecFromR4",
        0x00c2 => "VarDecFromR8",
        0x00c5 => "VarDecFromStr",
        0x00be => "VarDecFromUI1",
        0x00f2 => "VarDecFromUI2",
        0x00f3 => "VarDecFromUI4",
        0x0177 => "VarDecFromUI8",
        0x00bc => "VarDecInt",
        0x00b3 => "VarDecMul",
        0x00bd => "VarDecNeg",
        0x00cb => "VarDecRound",
        0x00b5 => "VarDecSub",
        0x008f => "VarDiv",
        0x0098 => "VarEqv",
        0x00a9 => "VarFix",
        0x0057 => "VarFormat",
        0x007f => "VarFormatCurrency",
        0x0061 => "VarFormatDateTime",
        0x008b => "VarFormatFromTokens",
        0x006b => "VarFormatNumber",
        0x0075 => "VarFormatPercent",
        0x00fd => "VarI1FromBool",
        0x00fa => "VarI1FromCy",
        0x00f9 => "VarI1FromDate",
        0x0100 => "VarI1FromDec",
        0x00fc => "VarI1FromDisp",
        0x00f5 => "VarI1FromI2",
        0x00f6 => "VarI1FromI4",
        0x0178 => "VarI1FromI8",
        0x00f7 => "VarI1FromR4",
        0x00f8 => "VarI1FromR8",
        0x00fb => "VarI1FromStr",
        0x00f4 => "VarI1FromUI1",
        0x00fe => "VarI1FromUI2",
        0x00ff => "VarI1FromUI4",
        0x0179 => "VarI1FromUI8",
        0x0038 => "VarI2FromBool",
        0x0034 => "VarI2FromCy",
        0x0035 => "VarI2FromDate",
        0x00d0 => "VarI2FromDec",
        0x0037 => "VarI2FromDisp",
        0x00cd => "VarI2FromI1",
        0x0031 => "VarI2FromI4",
        0x015a => "VarI2FromI8",
        0x0032 => "VarI2FromR4",
        0x0033 => "VarI2FromR8",
        0x0036 => "VarI2FromStr",
        0x0030 => "VarI2FromUI1",
        0x00ce => "VarI2FromUI2",
        0x00cf => "VarI2FromUI4",
        0x015b => "VarI2FromUI8",
        0x0042 => "VarI4FromBool",
        0x003e => "VarI4FromCy",
        0x003f => "VarI4FromDate",
        0x00d4 => "VarI4FromDec",
        0x0041 => "VarI4FromDisp",
        0x00d1 => "VarI4FromI1",
        0x003b => "VarI4FromI2",
        0x015c => "VarI4FromI8",
        0x003c => "VarI4FromR4",
        0x003d => "VarI4FromR8",
        0x0040 => "VarI4FromStr",
        0x003a => "VarI4FromUI1",
        0x00d2 => "VarI4FromUI2",
        0x00d3 => "VarI4FromUI4",
        0x015d => "VarI4FromUI8",
        0x0155 => "VarI8FromBool",
        0x0151 => "VarI8FromCy",
        0x0152 => "VarI8FromDate",
        0x0159 => "VarI8FromDec",
        0x0154 => "VarI8FromDisp",
        0x0156 => "VarI8FromI1",
        0x014e => "VarI8FromI2",
        0x014f => "VarI8FromR4",
        0x0150 => "VarI8FromR8",
        0x0153 => "VarI8FromStr",
        0x014d => "VarI8FromUI1",
        0x0157 => "VarI8FromUI2",
        0x0158 => "VarI8FromUI4",
        0x01ab => "VarI8FromUI8",
        0x0099 => "VarIdiv",
        0x009a => "VarImp",
        0x00ac => "VarInt",
        0x009b => "VarMod",
        0x0081 => "VarMonthName",
        0x009c => "VarMul",
        0x00ad => "VarNeg",
        0x00ae => "VarNot",
        0x002f => "VarNumFromParseNum",
        0x009d => "VarOr",
        0x002e => "VarParseNumFromStr",
        0x009e => "VarPow",
        0x013c => "VarR4CmpR8",
        0x004c => "VarR4FromBool",
        0x0048 => "VarR4FromCy",
        0x0049 => "VarR4FromDate",
        0x00d8 => "VarR4FromDec",
        0x004b => "VarR4FromDisp",
        0x00d5 => "VarR4FromI1",
        0x0045 => "VarR4FromI2",
        0x0046 => "VarR4FromI4",
        0x0168 => "VarR4FromI8",
        0x0047 => "VarR4FromR8",
        0x004a => "VarR4FromStr",
        0x0044 => "VarR4FromUI1",
        0x00d6 => "VarR4FromUI2",
        0x00d7 => "VarR4FromUI4",
        0x0169 => "VarR4FromUI8",
        0x0056 => "VarR8FromBool",
        0x0052 => "VarR8FromCy",
        0x0053 => "VarR8FromDate",
        0x00dc => "VarR8FromDec",
        0x0055 => "VarR8FromDisp",
        0x00d9 => "VarR8FromI1",
        0x004f => "VarR8FromI2",
        0x0050 => "VarR8FromI4",
        0x016a => "VarR8FromI8",
        0x0051 => "VarR8FromR4",
        0x0054 => "VarR8FromStr",
        0x004e => "VarR8FromUI1",
        0x00da => "VarR8FromUI2",
        0x00db => "VarR8FromUI4",
        0x016b => "VarR8FromUI8",
        0x013b => "VarR8Pow",
        0x013d => "VarR8Round",
        0x00af => "VarRound",
        0x009f => "VarSub",
        0x008c => "VarTokenizeFormatString",
        0x008a => "VarUI1FromBool",
        0x0086 => "VarUI1FromCy",
        0x0087 => "VarUI1FromDate",
        0x00f0 => "VarUI1FromDec",
        0x0089 => "VarUI1FromDisp",
        0x00ed => "VarUI1FromI1",
        0x0082 => "VarUI1FromI2",
        0x0083 => "VarUI1FromI4",
        0x0174 => "VarUI1FromI8",
        0x0084 => "VarUI1FromR4",
        0x0085 => "VarUI1FromR8",
        0x0088 => "VarUI1FromStr",
        0x00ee => "VarUI1FromUI2",
        0x00ef => "VarUI1FromUI4",
        0x0175 => "VarUI1FromUI8",
        0x010a => "VarUI2FromBool",
        0x0107 => "VarUI2FromCy",
        0x0106 => "VarUI2FromDate",
        0x010d => "VarUI2FromDec",
        0x0109 => "VarUI2FromDisp",
        0x010b => "VarUI2FromI1",
        0x0102 => "VarUI2FromI2",
        0x0103 => "VarUI2FromI4",
        0x017a => "VarUI2FromI8",
        0x0104 => "VarUI2FromR4",
        0x0105 => "VarUI2FromR8",
        0x0108 => "VarUI2FromStr",
        0x0101 => "VarUI2FromUI1",
        0x010c => "VarUI2FromUI4",
        0x017b => "VarUI2FromUI8",
        0x0117 => "VarUI4FromBool",
        0x0114 => "VarUI4FromCy",
        0x0113 => "VarUI4FromDate",
        0x011a => "VarUI4FromDec",
        0x0116 => "VarUI4FromDisp",
        0x0118 => "VarUI4FromI1",
        0x010f => "VarUI4FromI2",
        0x0110 => "VarUI4FromI4",
        0x01a9 => "VarUI4FromI8",
        0x0111 => "VarUI4FromR4",
        0x0112 => "VarUI4FromR8",
        0x0115 => "VarUI4FromStr",
        0x010e => "VarUI4FromUI1",
        0x0119 => "VarUI4FromUI2",
        0x01aa => "VarUI4FromUI8",
        0x01b5 => "VarUI8FromBool",
        0x01b1 => "VarUI8FromCy",
        0x01b2 => "VarUI8FromDate",
        0x01b9 => "VarUI8FromDec",
        0x01b4 => "VarUI8FromDisp",
        0x01b6 => "VarUI8FromI1",
        0x01ae => "VarUI8FromI2",
        0x01ac => "VarUI8FromI8",
        0x01af => "VarUI8FromR4",
        0x01b0 => "VarUI8FromR8",
        0x01b3 => "VarUI8FromStr",
        0x01ad => "VarUI8FromUI1",
        0x01b7 => "VarUI8FromUI2",
        0x01b8 => "VarUI8FromUI4",
        0x014b => "VarUdateFromDate",
        0x0080 => "VarWeekdayName",
        0x00a7 => "VarXor",
        0x000c => "VariantChangeType",
        0x0093 => "VariantChangeTypeEx",
        0x0009 => "VariantClear",
        0x000a => "VariantCopy",
        0x000b => "VariantCopyInd",
        0x0008 => "VariantInit",
        0x000d => "VariantTimeToDosDateTime",
        0x00b9 => "VariantTimeToSystemTime",
        0x019d => "VectorFromBstr",
        _ => return None,
    })
}

/// A field-level comparison with LIEF: `PE_FIELDS=<file> cargo test --lib executable::pe`,
/// where the file comes from `temp/exe/pe/scripts/fields.py` (skipped without the variable).
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn h(b: &[u8]) -> Value {
        json!(b.iter().map(|x| format!("{:02x}", x)).collect::<String>())
    }

    fn dump(bin: &Binary, data: &[u8]) -> Value {
        let hd = &bin.header;
        let o = &bin.optional_header;
        let dirs: Vec<Value> = bin
            .data_directories
            .iter()
            .map(|d| json!([d.kind as u32, d.rva, d.size, d.section.map(|k| h(bin.sections[k].name()))]))
            .collect();
        let sections: Vec<Value> = bin
            .sections
            .iter()
            .map(|s| {
                json!([h(s.name()), s.virtual_size, s.virtual_address, s.sizeof_raw_data, s.pointerto_raw_data,
                    s.characteristics, s.content(data).len()])
            })
            .collect();
        let imports: Vec<Value> = bin
            .imports
            .iter()
            .map(|i| {
                let e: Vec<Value> = i
                    .entries
                    .iter()
                    .map(|e| json!([h(&e.name), e.is_ordinal(), e.ordinal(), e.iat_address, e.iat_value, e.hint, e.data]))
                    .collect();
                json!([h(&i.name), i.timedatestamp, i.import_address_table_rva, e])
            })
            .collect();
        let delay: Vec<Value> = bin
            .delay_imports
            .iter()
            .map(|i| {
                let e: Vec<Value> = i
                    .entries
                    .iter()
                    .map(|e| json!([h(&e.name), e.is_ordinal(), e.ordinal(), e.value, e.iat_value, e.hint]))
                    .collect();
                json!([h(&i.name), i.timestamp, i.iat, e])
            })
            .collect();
        let export = bin.export.as_ref().map(|e| {
            let entries: Vec<Value> = e
                .entries
                .iter()
                .map(|x| {
                    let forward = x
                        .forward
                        .as_ref()
                        .filter(|(l, f)| !l.is_empty() || !f.is_empty())
                        .map(|(l, f)| json!([h(l), h(f)]));
                    json!([h(&x.name), x.ordinal, x.address, x.is_extern, x.function_rva, forward])
                })
                .collect();
            json!([h(&e.name), e.timestamp, e.ordinal_base, entries])
        });
        let relocs: Vec<Value> = bin
            .relocations
            .iter()
            .map(|r| {
                let e: Vec<Value> = r
                    .entries
                    .iter()
                    .map(|x| {
                        let size = match x.raw_type {
                            1 | 2 | 4 => 16,
                            3 => 32,
                            10 => 64,
                            _ => 0,
                        };
                        json!([x.position, x.address, size])
                    })
                    .collect();
                json!([r.virtual_address, r.block_size, e])
            })
            .collect();
        let symbols: Vec<Value> =
            bin.symbols.iter().map(|s| json!([h(&s.name), s.value, s.section_idx, s.kind, s.storage_class])).collect();
        let debug: Vec<Value> = bin
            .debug
            .iter()
            .map(|d| {
                let class = match (&d.kind, d.kind_raw) {
                    (DebugKind::CodeViewPdb(_), _) => "CodeViewPDB",
                    (DebugKind::CodeView { .. }, _) => "CodeView",
                    (_, 3) => "FPO",
                    (_, 12) => "VCFeature",
                    (_, 13) => "Pogo",
                    (_, 16) => "Repro",
                    (_, 19) => "PDBChecksum",
                    (_, 20) => "ExDllCharacteristics",
                    _ => "Debug",
                };
                let mut item = vec![
                    json!(if d.kind_raw > i32::MAX as u32 { d.kind_raw as i32 as i64 } else { d.kind_raw as i64 }),
                    json!(d.timestamp),
                    json!(d.sizeof_data),
                    json!(d.addressof_rawdata),
                    json!(d.pointerto_rawdata),
                    json!(class),
                ];
                if let DebugKind::CodeViewPdb(cv) = &d.kind {
                    item.extend([h(&cv.filename), json!(cv.guid()), json!(cv.age)]);
                }
                Value::Array(item)
            })
            .collect();
        let rich = bin.rich_header.as_ref().map(|r| {
            let e: Vec<Value> = r.entries.iter().map(|e| json!([e.id, e.build_id, e.count])).collect();
            json!([r.key, e])
        });
        json!({
            "header": [hd.machine, hd.numberof_sections, hd.time_date_stamps, hd.pointerto_symbol_table,
                hd.numberof_symbols, hd.sizeof_optional_header, hd.characteristics],
            "optional": [o.magic, o.addressof_entrypoint, o.imagebase, o.section_alignment, o.file_alignment,
                o.major_operating_system_version, o.minor_operating_system_version, o.sizeof_image, o.subsystem,
                o.dll_characteristics, o.numberof_rva_and_size, o.checksum],
            "dirs": dirs,
            "sections": sections,
            "imports": imports,
            "delay": delay,
            "export": export,
            "relocs": relocs,
            "symbols": symbols,
            "debug": debug,
            "rich": rich,
            "tls": bin.tls.as_ref().map(|t| json!(t.callbacks)),
            "overlay": [bin.overlay_offset, bin.overlay.1],
            "resources": bin.has_resources(),
            "imphash": bin.imphash_pefile(),
            "entry": bin.entrypoint(),
        })
    }

    #[test]
    fn lief_fields() {
        let Ok(path) = std::env::var("PE_FIELDS") else { return };
        let text = std::fs::read_to_string(path).unwrap();
        let (mut failed, mut total) = (0, 0);
        for line in text.lines() {
            let record: Value = serde_json::from_str(line).unwrap();
            let data = std::fs::read(record["path"].as_str().unwrap()).unwrap();
            let config = if record["fast"].as_bool().unwrap() { ParserConfig::FAST } else { ParserConfig::ALL };
            let ours = parse(&data, &config).map(|b| dump(&b, &data)).unwrap_or(Value::Null);
            let theirs = &record["lief"];
            total += 1;
            let mismatch: Vec<String> = match (theirs, &ours) {
                (Value::Object(t), Value::Object(r)) => t
                    .iter()
                    // Resources are parsed by another module and are not compared here.
                    .filter(|(k, v)| k.as_str() != "resources" && r.get(k.as_str()) != Some(v))
                    .map(|(k, v)| format!("{}: lief={} ours={}", k, v, r.get(k.as_str()).unwrap_or(&Value::Null)))
                    .collect(),
                (t, r) if t == r => Vec::new(),
                (t, r) => vec![format!("lief={} ours={}", t, r)],
            };
            if !mismatch.is_empty() {
                failed += 1;
                if failed <= 30 {
                    let src = record["src"].as_str().unwrap();
                    for m in mismatch {
                        let m: String = m.chars().take(600).collect();
                        println!("{} fast={}: {}", src, record["fast"], m);
                    }
                }
            }
        }
        println!("fields: {} records, {} failed", total, failed);
        assert_eq!(failed, 0);
    }
}
