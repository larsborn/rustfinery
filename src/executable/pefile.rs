//! A model of what the units `pecdb`, `pefix` and `pedebloat` use of the Python library `pefile`
//! (version 2024.8.26): `PE(data=..., fast_load=True)`, the structures it records, the address
//! translation with its caches, the resource directory with the version information, and
//! `write()`.
//!
//! Values are Python integers (`i128`); `write()` fails like `struct.pack` when a modified value
//! does not fit its field. Structures are kept in the order in which pefile records them, because
//! `write()` packs them in that order with the semantics of Python slice assignment.

use std::fmt;

/// `pefile.PEFormatError`, or another exception raised while working with the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeError {
    /// The name of the Python exception class.
    pub kind: &'static str,
    pub message: String,
}

impl PeError {
    fn format(message: impl Into<String>) -> PeError {
        PeError { kind: "PEFormatError", message: message.into() }
    }

    pub fn new(kind: &'static str, message: impl Into<String>) -> PeError {
        PeError { kind, message: message.into() }
    }
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<PeError> for crate::error::Error {
    fn from(e: PeError) -> crate::error::Error {
        match e.kind {
            "AttributeError" | "KeyError" | "IndexError" => crate::error::Error::Key(e.message),
            "TypeError" => crate::error::Error::Type(e.message),
            "RuntimeError" | "struct.error" | "ZeroDivisionError" => crate::error::Error::Value(e.message),
            _ => crate::error::Error::Value(e.message),
        }
    }
}

pub type PeResult<T> = std::result::Result<T, PeError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    B,
    H,
    I,
    Q,
    S(usize),
}

impl Ty {
    fn size(self) -> usize {
        match self {
            Ty::B => 1,
            Ty::H => 2,
            Ty::I => 4,
            Ty::Q => 8,
            Ty::S(n) => n,
        }
    }
}

/// The value of a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Val {
    Int(i128),
    Bytes(Vec<u8>),
}

/// A structure format of pefile: its name and its fields.
pub struct Format {
    pub name: &'static str,
    pub fields: &'static [(Ty, &'static str)],
}

macro_rules! pe_format {
    ($id:ident, $name:expr, [$(($ty:expr, $field:expr)),* $(,)?]) => {
        pub static $id: Format = Format { name: $name, fields: &[$(($ty, $field)),*] };
    };
}

use Ty::*;

pe_format!(DOS_HEADER, "IMAGE_DOS_HEADER", [
    (H, "e_magic"), (H, "e_cblp"), (H, "e_cp"), (H, "e_crlc"), (H, "e_cparhdr"), (H, "e_minalloc"),
    (H, "e_maxalloc"), (H, "e_ss"), (H, "e_sp"), (H, "e_csum"), (H, "e_ip"), (H, "e_cs"), (H, "e_lfarlc"),
    (H, "e_ovno"), (S(8), "e_res"), (H, "e_oemid"), (H, "e_oeminfo"), (S(20), "e_res2"), (I, "e_lfanew"),
]);
pe_format!(NT_HEADERS, "IMAGE_NT_HEADERS", [(I, "Signature")]);
pe_format!(FILE_HEADER, "IMAGE_FILE_HEADER", [
    (H, "Machine"), (H, "NumberOfSections"), (I, "TimeDateStamp"), (I, "PointerToSymbolTable"),
    (I, "NumberOfSymbols"), (H, "SizeOfOptionalHeader"), (H, "Characteristics"),
]);
pe_format!(DATA_DIRECTORY, "IMAGE_DATA_DIRECTORY", [(I, "VirtualAddress"), (I, "Size")]);
pe_format!(OPTIONAL_HEADER, "IMAGE_OPTIONAL_HEADER", [
    (H, "Magic"), (B, "MajorLinkerVersion"), (B, "MinorLinkerVersion"), (I, "SizeOfCode"),
    (I, "SizeOfInitializedData"), (I, "SizeOfUninitializedData"), (I, "AddressOfEntryPoint"), (I, "BaseOfCode"),
    (I, "BaseOfData"), (I, "ImageBase"), (I, "SectionAlignment"), (I, "FileAlignment"),
    (H, "MajorOperatingSystemVersion"), (H, "MinorOperatingSystemVersion"), (H, "MajorImageVersion"),
    (H, "MinorImageVersion"), (H, "MajorSubsystemVersion"), (H, "MinorSubsystemVersion"), (I, "Reserved1"),
    (I, "SizeOfImage"), (I, "SizeOfHeaders"), (I, "CheckSum"), (H, "Subsystem"), (H, "DllCharacteristics"),
    (I, "SizeOfStackReserve"), (I, "SizeOfStackCommit"), (I, "SizeOfHeapReserve"), (I, "SizeOfHeapCommit"),
    (I, "LoaderFlags"), (I, "NumberOfRvaAndSizes"),
]);
pe_format!(OPTIONAL_HEADER64, "IMAGE_OPTIONAL_HEADER64", [
    (H, "Magic"), (B, "MajorLinkerVersion"), (B, "MinorLinkerVersion"), (I, "SizeOfCode"),
    (I, "SizeOfInitializedData"), (I, "SizeOfUninitializedData"), (I, "AddressOfEntryPoint"), (I, "BaseOfCode"),
    (Q, "ImageBase"), (I, "SectionAlignment"), (I, "FileAlignment"),
    (H, "MajorOperatingSystemVersion"), (H, "MinorOperatingSystemVersion"), (H, "MajorImageVersion"),
    (H, "MinorImageVersion"), (H, "MajorSubsystemVersion"), (H, "MinorSubsystemVersion"), (I, "Reserved1"),
    (I, "SizeOfImage"), (I, "SizeOfHeaders"), (I, "CheckSum"), (H, "Subsystem"), (H, "DllCharacteristics"),
    (Q, "SizeOfStackReserve"), (Q, "SizeOfStackCommit"), (Q, "SizeOfHeapReserve"), (Q, "SizeOfHeapCommit"),
    (I, "LoaderFlags"), (I, "NumberOfRvaAndSizes"),
]);
pe_format!(SECTION_HEADER, "IMAGE_SECTION_HEADER", [
    (S(8), "Name"), (I, "Misc_VirtualSize"), (I, "VirtualAddress"), (I, "SizeOfRawData"), (I, "PointerToRawData"),
    (I, "PointerToRelocations"), (I, "PointerToLinenumbers"), (H, "NumberOfRelocations"),
    (H, "NumberOfLinenumbers"), (I, "Characteristics"),
]);
pe_format!(RESOURCE_DIRECTORY, "IMAGE_RESOURCE_DIRECTORY", [
    (I, "Characteristics"), (I, "TimeDateStamp"), (H, "MajorVersion"), (H, "MinorVersion"),
    (H, "NumberOfNamedEntries"), (H, "NumberOfIdEntries"),
]);
pe_format!(RESOURCE_DIRECTORY_ENTRY, "IMAGE_RESOURCE_DIRECTORY_ENTRY", [(I, "Name"), (I, "OffsetToData")]);
pe_format!(RESOURCE_DATA_ENTRY, "IMAGE_RESOURCE_DATA_ENTRY", [
    (I, "OffsetToData"), (I, "Size"), (I, "CodePage"), (I, "Reserved"),
]);
pe_format!(VS_VERSIONINFO, "VS_VERSIONINFO", [(H, "Length"), (H, "ValueLength"), (H, "Type")]);
pe_format!(VS_FIXEDFILEINFO, "VS_FIXEDFILEINFO", [
    (I, "Signature"), (I, "StrucVersion"), (I, "FileVersionMS"), (I, "FileVersionLS"), (I, "ProductVersionMS"),
    (I, "ProductVersionLS"), (I, "FileFlagsMask"), (I, "FileFlags"), (I, "FileOS"), (I, "FileType"),
    (I, "FileSubtype"), (I, "FileDateMS"), (I, "FileDateLS"),
]);
pe_format!(STRING_FILE_INFO, "StringFileInfo", [(H, "Length"), (H, "ValueLength"), (H, "Type")]);
pe_format!(STRING_TABLE, "StringTable", [(H, "Length"), (H, "ValueLength"), (H, "Type")]);
pe_format!(STRING, "String", [(H, "Length"), (H, "ValueLength"), (H, "Type")]);
pe_format!(VAR, "Var", [(H, "Length"), (H, "ValueLength"), (H, "Type")]);

impl Format {
    pub fn size(&self) -> usize {
        self.fields.iter().map(|(t, _)| t.size()).sum()
    }
}

/// An unpacked structure.
#[derive(Debug, Clone)]
pub struct Structure {
    pub format: &'static Format,
    pub offset: i128,
    pub values: Vec<Val>,
    /// Whether the structure is a `SectionStructure`.
    pub is_section: bool,
    /// False once the structure was removed from `__structures__`.
    pub alive: bool,
}

impl fmt::Debug for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

impl Structure {
    /// `Structure.__unpack__`: fails if the data is shorter than the structure.
    fn unpack(format: &'static Format, data: &[u8], offset: i128) -> Option<Structure> {
        if data.len() < format.size() {
            return None;
        }
        let mut values = Vec::new();
        let mut pos = 0;
        for (ty, _) in format.fields {
            let n = ty.size();
            let chunk = &data[pos..pos + n];
            pos += n;
            values.push(match ty {
                Ty::S(_) => Val::Bytes(chunk.to_vec()),
                _ => {
                    let mut v: i128 = 0;
                    for b in chunk.iter().rev() {
                        v = v << 8 | *b as i128;
                    }
                    Val::Int(v)
                }
            });
        }
        Some(Structure { format, offset, values, is_section: false, alive: true })
    }

    pub fn sizeof(&self) -> usize {
        self.format.size()
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.format.fields.iter().position(|(_, n)| *n == name)
    }

    pub fn has(&self, name: &str) -> bool {
        self.index(name).is_some()
    }

    /// The integer value of a field; 0 if the structure has no such field.
    pub fn get(&self, name: &str) -> i128 {
        match self.index(name).map(|k| &self.values[k]) {
            Some(Val::Int(v)) => *v,
            _ => 0,
        }
    }

    pub fn bytes(&self, name: &str) -> &[u8] {
        match self.index(name).map(|k| &self.values[k]) {
            Some(Val::Bytes(v)) => v,
            _ => &[],
        }
    }

    pub fn set(&mut self, name: &str, value: i128) {
        if let Some(k) = self.index(name) {
            self.values[k] = Val::Int(value);
        }
    }

    /// `Structure.__pack__`.
    pub fn pack(&self) -> PeResult<Vec<u8>> {
        let mut out = Vec::with_capacity(self.sizeof());
        for ((ty, _), value) in self.format.fields.iter().zip(self.values.iter()) {
            match (ty, value) {
                (Ty::S(n), Val::Bytes(b)) => {
                    let mut b = b.clone();
                    b.resize(*n, 0);
                    out.extend_from_slice(&b);
                }
                (ty, Val::Int(v)) => {
                    let n = ty.size();
                    let max = if n >= 16 { i128::MAX } else { (1i128 << (8 * n)) - 1 };
                    if *v < 0 || *v > max {
                        return Err(PeError::new("struct.error", "argument out of range"));
                    }
                    out.extend_from_slice(&v.to_le_bytes()[..n]);
                }
                _ => return Err(PeError::new("struct.error", "required argument is not an integer")),
            }
        }
        Ok(out)
    }
}

/// `data[start:stop] = value` for a Python bytearray.
pub fn slice_assign(data: &mut Vec<u8>, start: i128, stop: i128, value: &[u8]) {
    let length = data.len() as i128;
    let clamp = |index: i128| -> usize {
        let index = if index < 0 { index + length } else { index };
        index.clamp(0, length) as usize
    };
    let a = clamp(start);
    let b = clamp(stop).max(a);
    data.splice(a..b, value.iter().copied());
}

/// `data[start:stop]` for a Python buffer.
pub fn slice(data: &[u8], start: i128, stop: Option<i128>) -> &[u8] {
    crate::executable::py_slice(data, start, stop.unwrap_or(i128::MAX))
}

/// The state that pefile keeps on a `SectionStructure`, besides the structure itself.
#[derive(Debug, Clone, Default)]
pub struct Section {
    /// The index of the structure in [`Pe::structures`].
    pub index: usize,
    pub next_section_virtual_address: Option<i128>,
    ptr_adj: Option<i128>,
    va_adj: Option<i128>,
    min_max: Option<(i128, i128)>,
}

/// A string of the resource tree (`UnicodeStringWrapperPostProcessor`).
#[derive(Debug, Clone)]
pub struct ResourceName {
    pub rva: i128,
    /// The rendered string (UTF-8 bytes with escaped surrogates), if rendering succeeded.
    pub string: Option<Vec<u8>>,
}

impl ResourceName {
    /// `str(name)`.
    pub fn text(&self) -> String {
        match &self.string {
            None => String::new(),
            Some(s) => String::from_utf8_lossy(s).into_owned(),
        }
    }
}

/// `ResourceDirEntryData`.
#[derive(Debug, Clone)]
pub struct ResourceEntry {
    /// The index of the `IMAGE_RESOURCE_DIRECTORY_ENTRY` structure.
    pub structure: usize,
    pub name: Option<ResourceName>,
    pub id: Option<i128>,
    pub data_is_directory: bool,
    pub directory: Option<ResourceDirectory>,
    /// The index of the `IMAGE_RESOURCE_DATA_ENTRY` structure.
    pub data: Option<usize>,
}

/// `ResourceDirData`.
#[derive(Debug, Clone)]
pub struct ResourceDirectory {
    pub structure: usize,
    pub entries: Vec<ResourceEntry>,
}

/// One entry of a version string table that `write()` writes back.
#[derive(Debug, Clone)]
struct VersionString {
    key: Vec<u8>,
    value: Vec<u8>,
    value_offset: i128,
    value_length: usize,
}

/// `pefile.PE`.
#[derive(Debug, Clone)]
pub struct Pe {
    /// `__data__`.
    pub data: Vec<u8>,
    /// `header`: a copy of the headers made while parsing.
    header: Vec<u8>,
    pub structures: Vec<Structure>,
    pub dos_header: usize,
    pub nt_headers: usize,
    pub file_header: usize,
    pub optional_header: usize,
    pub data_directory: Vec<usize>,
    pub sections: Vec<Section>,
    last_section: Option<usize>,
    pub resources: Option<ResourceDirectory>,
    /// The string tables of the version information, in the order of `FileInfo`.
    version_strings: Vec<Vec<VersionString>>,
    has_version_info: bool,
    total_resource_entries: usize,
}

const MAX_SECTIONS: i128 = 0x800;
const MAX_RESOURCE_DEPTH: usize = 32;
const MAX_RESOURCE_ENTRIES: usize = 0x8000;
const STRING_U_DEFAULT: i128 = 0x10000;

fn int_div_trunc(a: i128, b: i128) -> i128 {
    // `int(a / b)` with float division; exact for the magnitudes that occur here.
    ((a as f64) / (b as f64)) as i128
}

impl Pe {
    pub fn s(&self, index: usize) -> &Structure {
        &self.structures[index]
    }

    pub fn s_mut(&mut self, index: usize) -> &mut Structure {
        &mut self.structures[index]
    }

    pub fn opt(&self, name: &str) -> i128 {
        self.structures[self.optional_header].get(name)
    }

    pub fn set_opt(&mut self, name: &str, value: i128) {
        let k = self.optional_header;
        self.structures[k].set(name, value);
    }

    pub fn section(&self, k: usize) -> &Structure {
        &self.structures[self.sections[k].index]
    }

    fn push(&mut self, s: Structure) -> usize {
        self.structures.push(s);
        self.structures.len() - 1
    }

    /// `__unpack_data__`.
    fn unpack(&mut self, format: &'static Format, data: &[u8], offset: i128) -> Option<usize> {
        let s = Structure::unpack(format, data, offset)?;
        Some(self.push(s))
    }

    /// `PE(data=data, fast_load=True)`.
    pub fn parse(data: Vec<u8>) -> PeResult<Pe> {
        let mut pe = Pe {
            data,
            header: Vec::new(),
            structures: Vec::new(),
            dos_header: 0,
            nt_headers: 0,
            file_header: 0,
            optional_header: 0,
            data_directory: Vec::new(),
            sections: Vec::new(),
            last_section: None,
            resources: None,
            version_strings: Vec::new(),
            has_version_info: false,
            total_resource_entries: 0,
        };
        pe.parse_headers()?;
        Ok(pe)
    }

    fn parse_headers(&mut self) -> PeResult<()> {
        if self.data.len() < 64 {
            return Err(PeError::format("Unable to read the DOS Header, possibly a truncated file."));
        }
        let head = self.data[..64].to_vec();
        self.dos_header = self.unpack(&DOS_HEADER, &head, 0).unwrap_or(0);
        let magic = self.s(self.dos_header).get("e_magic");
        if magic == 0x4D5A {
            return Err(PeError::format("Probably a ZM Executable (not a PE file)."));
        }
        if magic != 0x5A4D {
            return Err(PeError::format("DOS Header magic not found."));
        }
        let lfanew = self.s(self.dos_header).get("e_lfanew");
        let length = self.data.len() as i128;
        if lfanew > length {
            return Err(PeError::format("Invalid e_lfanew value, probably not a PE file"));
        }
        let nt = lfanew;
        let chunk = slice(&self.data, nt, Some(nt + 8)).to_vec();
        let Some(nt_index) = self.unpack(&NT_HEADERS, &chunk, nt) else {
            return Err(PeError::format("NT Headers not found."));
        };
        self.nt_headers = nt_index;
        let signature = self.s(nt_index).get("Signature");
        if signature == 0 {
            return Err(PeError::format("NT Headers not found."));
        }
        match signature & 0xFFFF {
            0x454E => return Err(PeError::format("Invalid NT Headers signature. Probably a NE file")),
            0x454C => return Err(PeError::format("Invalid NT Headers signature. Probably a LE file")),
            0x584C => return Err(PeError::format("Invalid NT Headers signature. Probably a LX file")),
            0x5A56 => return Err(PeError::format("Invalid NT Headers signature. Probably a TE file")),
            _ => {}
        }
        if signature != 0x4550 {
            return Err(PeError::format("Invalid NT Headers signature."));
        }
        let chunk = slice(&self.data, nt + 4, Some(nt + 4 + 32)).to_vec();
        let Some(fh) = self.unpack(&FILE_HEADER, &chunk, nt + 4) else {
            return Err(PeError::format("File Header missing"));
        };
        self.file_header = fh;
        let oh_offset = nt + 4 + FILE_HEADER.size() as i128;
        let sections_offset = oh_offset + self.s(fh).get("SizeOfOptionalHeader");
        let chunk = slice(&self.data, oh_offset, Some(oh_offset + 256)).to_vec();
        let mut oh = self.unpack(&OPTIONAL_HEADER, &chunk, oh_offset);
        let window = slice(&self.data, oh_offset, Some(oh_offset + 0x200)).to_vec();
        if oh.is_none() && window.len() >= 69 {
            let mut padded = window.clone();
            padded.extend_from_slice(&[0u8; 128]);
            oh = self.unpack(&OPTIONAL_HEADER, &padded, oh_offset);
        }
        if let Some(k) = oh {
            if self.s(k).get("Magic") == 0x20B {
                oh = self.unpack(&OPTIONAL_HEADER64, &window, oh_offset);
                if oh.is_none() && window.len() >= 73 {
                    let mut padded = window.clone();
                    padded.extend_from_slice(&[0u8; 128]);
                    oh = self.unpack(&OPTIONAL_HEADER64, &padded, oh_offset);
                }
            }
        }
        let Some(oh) = oh else {
            return Err(PeError::format("No Optional Header found, invalid PE32 or PE32+ file."));
        };
        self.optional_header = oh;
        let mut offset = oh_offset + self.s(oh).sizeof() as i128;
        let count = 0x7FFF_FFFF & self.s(oh).get("NumberOfRvaAndSizes");
        let limit = oh_offset + self.s(oh).sizeof() as i128 + 8 * 16;
        let mut i = 0;
        while i < count {
            let length = self.data.len() as i128;
            if length - offset == 0 {
                break;
            }
            let chunk = if length - offset < 8 {
                let mut c = slice(&self.data, offset, None).to_vec();
                c.extend_from_slice(&[0u8; 8]);
                c
            } else {
                slice(&self.data, offset, Some(offset + 0x100)).to_vec()
            };
            let Some(entry) = self.unpack(&DATA_DIRECTORY, &chunk, offset) else { break };
            if i >= 16 {
                break;
            }
            offset += 8;
            self.data_directory.push(entry);
            if offset >= limit {
                break;
            }
            i += 1;
        }
        let offset = self.parse_sections(sections_offset)?;
        let pointers: Vec<i128> = self
            .sections
            .iter()
            .map(|s| self.structures[s.index].get("PointerToRawData"))
            .filter(|p| *p > 0)
            .map(|p| p & !0x1FF)
            .collect();
        let lowest = pointers.iter().min().copied();
        self.header = match lowest {
            Some(low) if low != 0 && low >= offset => slice(&self.data, 0, Some(low)).to_vec(),
            _ => slice(&self.data, 0, Some(offset)).to_vec(),
        };
        // The check whether the entry point lies in a section fills the caches of the sections.
        let ep = self.opt("AddressOfEntryPoint");
        if self.get_section_by_rva(ep).is_some() {
            let _ = self.get_offset_from_rva(ep);
        }
        Ok(())
    }

    fn parse_sections(&mut self, offset: i128) -> PeResult<i128> {
        let count = self.s(self.file_header).get("NumberOfSections");
        let size = SECTION_HEADER.size() as i128;
        let fa = self.opt("FileAlignment");
        let sa = self.opt("SectionAlignment");
        let mut i = 0;
        while i < count {
            if i >= MAX_SECTIONS {
                break;
            }
            let section_offset = offset + size * i;
            let chunk = slice(&self.data, section_offset, Some(section_offset + size)).to_vec();
            if chunk.iter().filter(|b| **b == 0).count() as i128 == size {
                break;
            }
            if chunk.is_empty() {
                break;
            }
            let Some(mut s) = Structure::unpack(&SECTION_HEADER, &chunk, section_offset) else {
                return Err(PeError::format("Data length less than expected header length."));
            };
            s.is_section = true;
            let index = self.push(s);
            let s = &self.structures[index];
            let length = self.data.len() as i128;
            let mut errors = 0;
            if s.get("SizeOfRawData") + s.get("PointerToRawData") > length {
                errors += 1;
            }
            if (s.get("PointerToRawData") & !0x1FF) > length {
                errors += 1;
            }
            if s.get("Misc_VirtualSize") > 0x1000_0000 {
                errors += 1;
            }
            if adjust_section_alignment(s.get("VirtualAddress"), sa, fa) > 0x1000_0000 {
                errors += 1;
            }
            if fa != 0 && s.get("PointerToRawData") % fa != 0 {
                errors += 1;
            }
            if errors >= 3 {
                break;
            }
            self.sections.push(Section { index, ..Default::default() });
            i += 1;
        }
        let structures = &self.structures;
        self.sections.sort_by_key(|s| structures[s.index].get("VirtualAddress"));
        for k in 0..self.sections.len() {
            self.sections[k].next_section_virtual_address =
                self.sections.get(k + 1).map(|n| self.structures[n.index].get("VirtualAddress"));
        }
        if count > 0 && !self.sections.is_empty() {
            Ok(offset + size * count)
        } else {
            Ok(offset)
        }
    }

    fn ptr_adj(&mut self, k: usize) -> i128 {
        if let Some(v) = self.sections[k].ptr_adj {
            return v;
        }
        let s = &self.structures[self.sections[k].index];
        let mut ptr = s.get("PointerToRawData") & !0x1FF;
        if self.opt("SectionAlignment") < 0x1000 && s.get("PointerToRawData") == s.get("VirtualAddress") {
            ptr = s.get("VirtualAddress");
        }
        self.sections[k].ptr_adj = Some(ptr);
        ptr
    }

    fn va_adj(&mut self, k: usize) -> i128 {
        if let Some(v) = self.sections[k].va_adj {
            return v;
        }
        let va = self.structures[self.sections[k].index].get("VirtualAddress");
        let v = adjust_section_alignment(va, self.opt("SectionAlignment"), self.opt("FileAlignment"));
        self.sections[k].va_adj = Some(v);
        v
    }

    fn contains_offset(&mut self, k: usize, offset: i128) -> bool {
        let p = self.ptr_adj(k);
        let size = self.section(k).get("SizeOfRawData");
        p <= offset && offset < p + size
    }

    fn contains_rva(&mut self, k: usize, rva: i128) -> bool {
        if let Some((lo, hi)) = self.sections[k].min_max {
            return lo <= rva && rva < hi;
        }
        let va = self.va_adj(k);
        let p = self.ptr_adj(k);
        let s = self.section(k);
        let (raw, vs, va_raw) = (s.get("SizeOfRawData"), s.get("Misc_VirtualSize"), s.get("VirtualAddress"));
        let mut size = if self.data.len() as i128 - p < raw { vs } else { raw.max(vs) };
        if let Some(next) = self.sections[k].next_section_virtual_address {
            if next > va_raw && va + size > next {
                size = next - va;
            }
        }
        self.sections[k].min_max = Some((va, va + size));
        va <= rva && rva < va + size
    }

    pub fn get_section_by_offset(&mut self, offset: i128) -> Option<usize> {
        (0..self.sections.len()).find(|k| self.contains_offset(*k, offset))
    }

    pub fn get_section_by_rva(&mut self, rva: i128) -> Option<usize> {
        if let Some(k) = self.last_section {
            if self.contains_rva(k, rva) {
                return Some(k);
            }
        }
        for k in 0..self.sections.len() {
            if self.contains_rva(k, rva) {
                self.last_section = Some(k);
                return Some(k);
            }
        }
        None
    }

    /// `get_rva_from_offset`.
    pub fn get_rva_from_offset(&mut self, offset: i128) -> Option<i128> {
        match self.get_section_by_offset(offset) {
            Some(k) => Some(offset - self.ptr_adj(k) + self.va_adj(k)),
            None => {
                if self.sections.is_empty() {
                    return Some(offset);
                }
                let (sa, fa) = (self.opt("SectionAlignment"), self.opt("FileAlignment"));
                let lowest = (0..self.sections.len())
                    .map(|k| adjust_section_alignment(self.section(k).get("VirtualAddress"), sa, fa))
                    .min()
                    .unwrap_or(0);
                if offset < lowest {
                    Some(offset)
                } else {
                    None
                }
            }
        }
    }

    /// `get_offset_from_rva`.
    pub fn get_offset_from_rva(&mut self, rva: i128) -> PeResult<i128> {
        match self.get_section_by_rva(rva) {
            Some(k) => Ok(rva - self.va_adj(k) + self.ptr_adj(k)),
            None => {
                if rva < self.data.len() as i128 {
                    Ok(rva)
                } else {
                    Err(PeError::format(format!("data at RVA 0x{:x} can't be fetched", rva)))
                }
            }
        }
    }

    fn section_get_data(&mut self, k: usize, start: i128, length: Option<i128>) -> Vec<u8> {
        let offset = start - self.va_adj(k) + self.ptr_adj(k);
        let s = self.section(k);
        let (ptr, raw) = (s.get("PointerToRawData"), s.get("SizeOfRawData"));
        let mut end = match length {
            Some(n) => offset + n,
            None => offset + raw,
        };
        if end > ptr + raw {
            end = ptr + raw;
        }
        slice(&self.data, offset, Some(end)).to_vec()
    }

    /// `get_data(rva, length)`.
    pub fn get_data(&mut self, rva: i128, length: Option<i128>) -> PeResult<Vec<u8>> {
        match self.get_section_by_rva(rva) {
            Some(k) => Ok(self.section_get_data(k, rva, length)),
            None => {
                let end = length.map(|n| rva + n);
                if rva < self.header.len() as i128 {
                    return Ok(slice(&self.header, rva, end).to_vec());
                }
                if rva < self.data.len() as i128 {
                    return Ok(slice(&self.data, rva, end).to_vec());
                }
                Err(PeError::format("data at RVA can't be fetched. Corrupt header?"))
            }
        }
    }

    /// `get_string_u_at_rva`: the UTF-16 units of the string, which the caller encodes.
    fn get_string_u_units(&mut self, rva: i128, max_length: i128) -> PeResult<Vec<u16>> {
        if max_length == 0 {
            return Ok(Vec::new());
        }
        self.get_data(rva, Some(2))?;
        let max_length = max_length << 1;
        let mut requested = max_length.min(256);
        let mut data = self.get_data(rva, Some(requested))?;
        let mut null_index: i128 = -1;
        if max_length < 0 {
            // PYTHON_BUGS (bugs/executable.md): pefile loops forever here.
            return Err(PeError::new("RecursionError", "negative string length"));
        }
        loop {
            let from = (null_index + 1).max(0) as usize;
            let found = if from <= data.len() {
                data[from..].windows(2).position(|w| w == [0, 0]).map(|p| (p + from) as i128)
            } else {
                None
            };
            match found {
                None => {
                    let length = data.len() as i128;
                    if length < requested || length == max_length {
                        null_index = length >> 1;
                        break;
                    }
                    let more = self.get_data(rva + length, Some(max_length - length))?;
                    data.extend_from_slice(&more);
                    null_index = requested - 1;
                    requested = max_length;
                }
                Some(k) => {
                    null_index = k;
                    if k % 2 == 0 {
                        null_index >>= 1;
                        break;
                    }
                }
            }
        }
        let n = (null_index.max(0) as usize).min(data.len() / 2);
        Ok((0..n).map(|i| u16::from_le_bytes([data[2 * i], data[2 * i + 1]])).collect())
    }

    fn get_string_u_at_rva(&mut self, rva: i128, max_length: i128, ascii: bool) -> PeResult<Vec<u8>> {
        let units = self.get_string_u_units(rva, max_length)?;
        Ok(encode_units(&units, ascii))
    }

    /// `parse_data_directories(directories=[RESOURCE])`.
    pub fn parse_resource_directory(&mut self) {
        // The loop over the directory parsers stops at the first index that does not exist:
        // IMPORT (1), EXPORT (0), then RESOURCE (2).
        if self.data_directory.len() < 3 {
            return;
        }
        let entry = self.data_directory[2];
        let (rva, size) = (self.s(entry).get("VirtualAddress"), self.s(entry).get("Size"));
        if rva == 0 {
            return;
        }
        if let Some(root) = self.parse_resources(rva, size, rva, 0, vec![rva]) {
            // `if value:` on a ResourceDirData object is always true.
            self.resources = Some(root);
        }
    }

    fn parse_resources(
        &mut self,
        rva: i128,
        size: i128,
        base: i128,
        level: usize,
        dirs: Vec<i128>,
    ) -> Option<ResourceDirectory> {
        if level > MAX_RESOURCE_DEPTH {
            return None;
        }
        let data = self.get_data(rva, Some(RESOURCE_DIRECTORY.size() as i128)).ok()?;
        let offset = self.get_offset_from_rva(rva).ok()?;
        let dir = self.unpack(&RESOURCE_DIRECTORY, &data, offset)?;
        let mut rva = rva + RESOURCE_DIRECTORY.size() as i128;
        let count = (self.s(dir).get("NumberOfNamedEntries") + self.s(dir).get("NumberOfIdEntries")) as usize;
        if count > 4096 {
            return None;
        }
        self.total_resource_entries += count;
        if self.total_resource_entries > MAX_RESOURCE_ENTRIES {
            return None;
        }
        let mut entries: Vec<ResourceEntry> = Vec::new();
        let mut strings: Vec<(usize, i128)> = Vec::new();
        let mut last_name: Option<(i128, i128)> = None;
        for _ in 0..count {
            let Some(res) = self.parse_resource_entry(rva) else { break };
            let name_field = self.s(res).get("Name");
            let offset_field = self.s(res).get("OffsetToData");
            let mut entry_name: Option<ResourceName> = None;
            let mut entry_id = None;
            if (name_field & 0x8000_0000) >> 31 == 0 {
                entry_id = Some(name_field);
            } else {
                let ustr = base + (name_field & 0x7FFF_FFFF);
                let length = self.pascal_length(ustr);
                if let Some((lo, hi)) = last_name {
                    if lo < ustr && hi >= ustr {
                        strings.pop();
                        break;
                    }
                }
                last_name = Some((ustr, ustr + length));
                entry_name = Some(ResourceName { rva: ustr, string: None });
                strings.push((entries.len(), ustr));
            }
            let is_dir = (offset_field & 0x8000_0000) >> 31 != 0;
            let target = base + (offset_field & 0x7FFF_FFFF);
            if is_dir {
                if dirs.contains(&target) {
                    break;
                }
                let mut next = dirs.clone();
                next.push(target);
                let Some(sub) = self.parse_resources(target, size - (rva - base), base, level + 1, next) else {
                    break;
                };
                entries.push(ResourceEntry {
                    structure: res,
                    name: entry_name,
                    id: entry_id,
                    data_is_directory: true,
                    directory: Some(sub),
                    data: None,
                });
            } else {
                let Some(data_entry) = self.parse_resource_data_entry(target) else { break };
                entries.push(ResourceEntry {
                    structure: res,
                    name: entry_name,
                    id: entry_id,
                    data_is_directory: false,
                    directory: None,
                    data: Some(data_entry),
                });
            }
            if level == 0 && (name_field & 0xFFFF) == 16 {
                let versions: Vec<usize> = entries
                    .last()
                    .and_then(|e| e.directory.as_ref())
                    .and_then(|d| d.entries.first())
                    .and_then(|e| e.directory.as_ref())
                    .map(|d| d.entries.iter().filter_map(|e| e.data).collect())
                    .unwrap_or_default();
                for v in versions {
                    self.parse_version_information(v);
                }
            }
            rva += RESOURCE_DIRECTORY_ENTRY.size() as i128;
        }
        // The names are rendered after all entries are parsed.
        let names: Vec<(usize, i128)> = strings;
        for (k, ustr) in names {
            let length = self.pascal_length(ustr);
            let rendered = self.get_string_u_at_rva(ustr + 2, length, false).ok();
            if let Some(name) = entries.get_mut(k).and_then(|e| e.name.as_mut()) {
                name.string = rendered;
            }
        }
        Some(ResourceDirectory { structure: dir, entries })
    }

    /// `get_pascal_16_length`, where `False` counts as zero.
    fn pascal_length(&mut self, rva: i128) -> i128 {
        match self.get_data(rva, Some(2)) {
            Ok(d) if d.len() >= 2 => u16::from_le_bytes([d[0], d[1]]) as i128,
            _ => 0,
        }
    }

    fn parse_resource_entry(&mut self, rva: i128) -> Option<usize> {
        let data = self.get_data(rva, Some(8)).ok()?;
        let offset = self.get_offset_from_rva(rva).ok()?;
        self.unpack(&RESOURCE_DIRECTORY_ENTRY, &data, offset)
    }

    fn parse_resource_data_entry(&mut self, rva: i128) -> Option<usize> {
        let data = self.get_data(rva, Some(16)).ok()?;
        let offset = self.get_offset_from_rva(rva).ok()?;
        self.unpack(&RESOURCE_DATA_ENTRY, &data, offset)
    }

    fn dword_align(offset: i128, base: i128) -> i128 {
        ((offset + base + 3) & 0xFFFF_FFFC) - (base & 0xFFFF_FFFC)
    }

    fn parse_version_information(&mut self, data_entry: usize) {
        let _ = self.version_information(data_entry);
    }

    fn version_information(&mut self, data_entry: usize) -> Option<()> {
        let base = self.s(data_entry).get("OffsetToData");
        let size = self.s(data_entry).get("Size");
        let start = self.get_offset_from_rva(base).ok()?;
        let raw = slice(&self.data, start, Some(start + size)).to_vec();
        let vinfo = self.unpack(&VS_VERSIONINFO, &raw, start)?;
        let vinfo_size = VS_VERSIONINFO.size() as i128;
        let ustr = base + vinfo_size;
        let section_end = self.get_section_by_rva(ustr).map(|k| {
            let s = self.section(k);
            s.get("VirtualAddress") + s.get("SizeOfRawData").max(s.get("Misc_VirtualSize"))
        });
        let key = match section_end {
            None => self.get_string_u_at_rva(ustr, STRING_U_DEFAULT, true),
            Some(end) => self.get_string_u_at_rva(ustr, (end - ustr) >> 1, true),
        }
        .ok()?;
        if key != b"VS_VERSION_INFO" {
            return None;
        }
        self.has_version_info = true;
        let fixed_offset = Self::dword_align(vinfo_size + 2 * (key.len() as i128 + 1), base);
        let fixed = self.unpack(&VS_FIXEDFILEINFO, slice(&raw, fixed_offset, None), start + fixed_offset)?;
        let _ = fixed;
        let mut sfi_offset = Self::dword_align(fixed_offset + VS_FIXEDFILEINFO.size() as i128, base);
        let vinfo_length = self.s(vinfo).get("Length");
        let mut tables: Vec<VersionString> = Vec::new();
        let mut finfo: Vec<Vec<VersionString>> = Vec::new();
        let result = (|| -> Option<()> {
            loop {
                let sfi = self.unpack(&STRING_FILE_INFO, slice(&raw, sfi_offset, None), start + sfi_offset)?;
                let ustr = base + sfi_offset + vinfo_size;
                let Ok(sfi_key) = self.get_string_u_at_rva(ustr, STRING_U_DEFAULT, false) else { break };
                let (sfi_len, sfi_vlen, sfi_type) =
                    (self.s(sfi).get("Length"), self.s(sfi).get("ValueLength"), self.s(sfi).get("Type"));
                if sfi_key.starts_with(b"StringFileInfo") {
                    if matches!(sfi_type, 0 | 1) && sfi_vlen == 0 {
                        let mut st_offset = Self::dword_align(
                            sfi_offset + STRING_FILE_INFO.size() as i128 + 2 * (sfi_key.len() as i128 + 1),
                            base,
                        );
                        loop {
                            let Some(st) =
                                self.unpack(&STRING_TABLE, slice(&raw, st_offset, None), start + st_offset)
                            else {
                                break;
                            };
                            let ustr = base + st_offset + STRING_TABLE.size() as i128;
                            let Ok(lang) = self.get_string_u_at_rva(ustr, STRING_U_DEFAULT, false) else { break };
                            let st_length = self.s(st).get("Length");
                            let mut entry_offset = Self::dword_align(
                                st_offset + STRING_TABLE.size() as i128 + 2 * (lang.len() as i128 + 1),
                                base,
                            );
                            while entry_offset < st_offset + st_length {
                                let Some(string) =
                                    self.unpack(&STRING, slice(&raw, entry_offset, None), start + entry_offset)
                                else {
                                    break;
                                };
                                let ustr = base + entry_offset + STRING.size() as i128;
                                let Ok(key) = self.get_string_u_at_rva(ustr, STRING_U_DEFAULT, false) else { break };
                                if self.get_offset_from_rva(ustr).is_err() {
                                    break;
                                }
                                let value_offset = Self::dword_align(
                                    2 * (key.len() as i128 + 1) + entry_offset + STRING.size() as i128,
                                    base,
                                );
                                let ustr = base + value_offset;
                                let vlen = self.s(string).get("ValueLength");
                                let Ok(value) = self.get_string_u_at_rva(ustr, vlen, false) else { break };
                                let Ok(value_file_offset) = self.get_offset_from_rva(ustr) else { break };
                                let s_length = self.s(string).get("Length");
                                if s_length == 0 {
                                    entry_offset = st_offset + st_length;
                                } else {
                                    entry_offset = Self::dword_align(s_length + entry_offset, base);
                                }
                                let item = VersionString {
                                    key: key.clone(),
                                    value_length: value.len(),
                                    value,
                                    value_offset: value_file_offset,
                                };
                                match tables.iter_mut().find(|t| t.key == key) {
                                    Some(t) => *t = item,
                                    None => tables.push(item),
                                }
                            }
                            let new_offset = Self::dword_align(st_length + st_offset, base);
                            // Each string table has its own dictionary of entries.
                            finfo.push(std::mem::take(&mut tables));
                            if new_offset == st_offset {
                                break;
                            }
                            st_offset = new_offset;
                            if st_offset >= sfi_len {
                                break;
                            }
                        }
                    }
                } else if sfi_key.starts_with(b"VarFileInfo") && matches!(sfi_type, 0 | 1) && sfi_vlen == 0 {
                    let mut var_offset = Self::dword_align(
                        sfi_offset + STRING_FILE_INFO.size() as i128 + 2 * (sfi_key.len() as i128 + 1),
                        base,
                    );
                    loop {
                        let Some(var) = self.unpack(&VAR, slice(&raw, var_offset, None), start + var_offset) else {
                            break;
                        };
                        let ustr = base + var_offset + VAR.size() as i128;
                        if self.get_string_u_at_rva(ustr, STRING_U_DEFAULT, false).is_err() {
                            break;
                        }
                        let var_length = self.s(var).get("Length");
                        var_offset = Self::dword_align(var_offset + var_length, base);
                        // `if var_offset <= var_offset + var_struct.Length: break`
                        if var_length >= 0 {
                            break;
                        }
                    }
                }
                sfi_offset = Self::dword_align(sfi_len + sfi_offset, base);
                if sfi_len == 0 || sfi_offset >= vinfo_length {
                    break;
                }
            }
            Some(())
        })();
        // When a StringFileInfo cannot be unpacked, pefile returns without adding the parsed
        // tables to `FileInfo`, and `write()` does not see them.
        if result.is_some() {
            self.version_strings.extend(finfo);
        }
        Some(())
    }

    /// `write()`.
    pub fn write(&self) -> PeResult<Vec<u8>> {
        let mut out = self.data.clone();
        for s in self.structures.iter().filter(|s| s.alive) {
            let packed = s.pack()?;
            slice_assign(&mut out, s.offset, s.offset + packed.len() as i128, &packed);
        }
        if self.has_version_info {
            for table in &self.version_strings {
                for entry in table {
                    let text = String::from_utf8_lossy(&entry.value);
                    let encoded: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                    if entry.value.len() > entry.value_length {
                        let cut = &encoded[..(entry.value_length * 2).min(encoded.len())];
                        slice_assign(&mut out, entry.value_offset, entry.value_offset + entry.value_length as i128 * 2, cut);
                    } else {
                        slice_assign(&mut out, entry.value_offset, entry.value_offset + encoded.len() as i128, &encoded);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// `cache_adjust_SectionAlignment`.
pub fn adjust_section_alignment(value: i128, section_alignment: i128, file_alignment: i128) -> i128 {
    let sa = if section_alignment < 0x1000 { file_alignment } else { section_alignment };
    if sa != 0 && value.rem_euclid(sa) != 0 {
        return sa * int_div_trunc(value, sa);
    }
    value
}

/// Encodes UTF-16 code units as pefile does: each unit becomes one character, which is encoded
/// as UTF-8 or ASCII with backslash escapes for what cannot be encoded.
fn encode_units(units: &[u16], ascii: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &u in units {
        let c = u as u32;
        if ascii {
            if c < 0x80 {
                out.push(c as u8);
            } else if c < 0x100 {
                out.extend_from_slice(format!("\\x{:02x}", c).as_bytes());
            } else {
                out.extend_from_slice(format!("\\u{:04x}", c).as_bytes());
            }
        } else if (0xD800..0xE000).contains(&c) {
            out.extend_from_slice(format!("\\u{:04x}", c).as_bytes());
        } else {
            let ch = char::from_u32(c).unwrap_or('\u{FFFD}');
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}
