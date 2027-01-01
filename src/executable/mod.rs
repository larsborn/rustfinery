//! A common view of PE, ELF and Mach-O executables.
//!
//! A port of `refinery.lib.executable`: sections, segments, symbols, relocations, the
//! translation between file offsets and virtual addresses, architecture and byte order.
//!
//! The reference delegates the parsing of the file formats to the LIEF library and then only
//! looks at a handful of properties of what LIEF returns. This module is split the same way:
//!
//! - [`Image`] is exactly the set of LIEF properties that `refinery.lib.executable` reads. The
//!   format modules [`pe`], [`elf`] and [`macho`] each have a function `image(data)` that
//!   computes it with their own parser, which has to agree with LIEF 0.17 for these properties
//!   (including LIEF's leniency and its limits for malformed files).
//! - [`Executable`] is the port of the Python classes `Executable` and `LIEF`, and
//!   [`Executable::blob`] the one of `ExecutableCodeBlob`. It contains everything that the
//!   reference computes itself, with the same arithmetic, the same order and the same errors.
//!
//! [`pefile`] is unrelated to LIEF: it models what the units `pecdb`, `pefix` and `pedebloat`
//! use of the Python library of that name.
//!
//! Addresses are `i128`, because the reference computes with unbounded integers and rebasing
//! can make an address negative.
//!
//! ```ignore
//! let exe = Executable::load(&data, None)?;
//! for section in exe.sections() { ... }
//! let offset = exe.location_from_address(address)?.physical.position;
//! ```

pub mod elf;
pub mod macho;
pub mod pe;
pub mod pefile;

use std::fmt;

use crate::error::Error;

/// An exception of the reference, with the name of its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExeError {
    /// The name of the Python exception class, like `LookupError`.
    pub kind: &'static str,
    pub message: String,
}

impl ExeError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> ExeError {
        ExeError { kind, message: message.into() }
    }

    /// Whether the exception is a `LookupError` in Python.
    pub fn is_lookup(&self) -> bool {
        matches!(self.kind, "LookupError" | "CompartmentNotFound" | "KeyError" | "IndexError")
    }
}

impl fmt::Display for ExeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<ExeError> for Error {
    fn from(e: ExeError) -> Error {
        match e.kind {
            "NotImplementedError" => Error::NotImplemented(e.message),
            "TypeError" => Error::Type(e.message),
            "KeyError" | "LookupError" | "CompartmentNotFound" => Error::Key(e.message),
            "IndexError" => Error::Index(e.message),
            _ => Error::Value(e.message),
        }
    }
}

pub type ExeResult<T> = std::result::Result<T, ExeError>;

/// The items that a Python generator yielded before it finished or raised an exception.
pub type Generated<T> = (Vec<T>, Option<ExeError>);

/// `ParsingFailure`.
pub fn parsing_failure(kind: &str) -> ExeError {
    ExeError::new("ParsingFailure", format!("unable to parse input as {} file", kind))
}

/// Computes the boundary to which a value is aligned: the next higher one, or with `down` the
/// next lower one.
pub fn align(alignment: i128, mut value: i128, down: bool) -> i128 {
    if alignment >= 2 {
        let incomplete = value.rem_euclid(alignment);
        if incomplete > 0 {
            if !down {
                value += alignment - incomplete;
            } else {
                value -= incomplete;
            }
        }
    }
    value
}

/// What the Python wrappers of LIEF and `Executable.ascii` together make of a byte string that
/// LIEF returns as a name: LIEF hands out a `str` if the bytes are valid UTF-8 and `bytes`
/// otherwise; `Executable.ascii` leaves a `str` alone, and cuts `bytes` at the first zero byte
/// and decodes them as Latin-1.
pub fn ascii(name: &[u8]) -> String {
    match std::str::from_utf8(name) {
        Ok(text) => text.to_string(),
        Err(_) => {
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            name[..end].iter().map(|b| *b as char).collect()
        }
    }
}

/// A range of bytes with a lower and an upper bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub lower: i128,
    pub upper: i128,
}

impl Range {
    pub fn new(lower: i128, upper: i128) -> Range {
        Range { lower, upper }
    }

    /// `len(range)`: the difference of the bounds, which can be negative for a malformed range
    /// (Python then fails; callers here get the number).
    pub fn len(&self) -> i128 {
        self.upper - self.lower
    }

    pub fn is_empty(&self) -> bool {
        self.upper <= self.lower
    }

    pub fn contains(&self, address: i128) -> bool {
        self.lower <= address && address < self.upper
    }

    /// The parts of this range that remain when the other one is removed.
    pub fn subtract(&self, them: &Range) -> Vec<Range> {
        let mut pieces = Vec::new();
        if self.lower < them.lower {
            pieces.push(Range::new(self.lower, them.lower.min(self.upper)));
        }
        if them.upper < self.upper {
            pieces.push(Range::new(self.lower.max(them.upper), self.upper));
        }
        pieces
    }

    /// The bytes of this range in the data, with the semantics of a Python slice.
    pub fn slice<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        py_slice(data, self.lower, self.upper)
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}:0x{}", upper_hex(self.lower), upper_hex(self.upper))
    }
}

/// `format(value, 'X')` for a Python integer.
pub fn upper_hex(value: i128) -> String {
    if value < 0 {
        format!("-{:X}", value.unsigned_abs())
    } else {
        format!("{:X}", value)
    }
}

/// `data[lower:upper]` for a Python buffer.
pub fn py_slice(data: &[u8], lower: i128, upper: i128) -> &[u8] {
    let length = data.len() as i128;
    let clamp = |index: i128| -> usize {
        let index = if index < 0 { index + length } else { index };
        index.clamp(0, length) as usize
    };
    let (lower, upper) = (clamp(lower), clamp(upper));
    if lower >= upper {
        &data[0..0]
    } else {
        &data[lower..upper]
    }
}

/// An offset together with the range of available bytes at that location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxedOffset {
    pub bounds: Range,
    pub position: i128,
}

impl fmt::Display for BoxedOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{} in {}", upper_hex(self.position), self.bounds)
    }
}

/// A location in an executable, as a file offset and as a virtual address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    pub physical: BoxedOffset,
    pub virt: BoxedOffset,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "V={}; P={}", self.virt, self.physical)
    }
}

/// The supported architectures and their register sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X32,
    X64,
    Arm32,
    Arm64,
    Mips16,
    Mips32,
    Mips64,
    Ppc32,
    Ppc64,
    Sparc32,
    Sparc64,
}

impl Arch {
    /// The size of a pointer in bits.
    pub fn pointer_size(self) -> u32 {
        match self {
            Arch::Mips16 => 16,
            Arch::X32 | Arch::Arm32 | Arch::Mips32 | Arch::Ppc32 | Arch::Sparc32 => 32,
            Arch::X64 | Arch::Arm64 | Arch::Mips64 | Arch::Ppc64 | Arch::Sparc64 => 64,
        }
    }

    /// The name of the member in Python.
    pub fn id(self) -> &'static str {
        match self {
            Arch::X32 => "X32",
            Arch::X64 => "X64",
            Arch::Arm32 => "ARM32",
            Arch::Arm64 => "ARM64",
            Arch::Mips16 => "MIPS16",
            Arch::Mips32 => "MIPS32",
            Arch::Mips64 => "MIPS64",
            Arch::Ppc32 => "PPC32",
            Arch::Ppc64 => "PPC64",
            Arch::Sparc32 => "SPARC32",
            Arch::Sparc64 => "SPARC64",
        }
    }
}

/// Whether a location is a file offset or a virtual address: `LT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationType {
    Physical,
    Virtual,
}

impl LocationType {
    pub fn value(self) -> &'static str {
        match self {
            LocationType::Physical => "offset",
            LocationType::Virtual => "address",
        }
    }
}

/// The type of an executable: `ET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExeType {
    Elf,
    MachO,
    Pe,
    Blob,
}

impl ExeType {
    pub fn value(self) -> &'static str {
        match self {
            ExeType::Elf => "ELF",
            ExeType::MachO => "MachO",
            ExeType::Pe => "PE",
            ExeType::Blob => "BLOB",
        }
    }
}

/// The byte order: `BO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Big,
    Little,
}

impl ByteOrder {
    pub fn value(self) -> &'static str {
        match self {
            ByteOrder::Big => "big",
            ByteOrder::Little => "little",
        }
    }
}

/// A section of an executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub physical: Range,
    pub virt: Range,
    pub synthetic: bool,
}

impl Section {
    pub fn as_segment(&self, populate_sections: bool) -> Segment {
        Segment {
            physical: self.physical,
            virt: self.virt,
            sections: if populate_sections { Some(vec![self.clone()]) } else { None },
            name: Some(self.name.clone()),
        }
    }
}

impl fmt::Display for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_segment(false))
    }
}

/// A segment of an executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub physical: Range,
    pub virt: Range,
    pub sections: Option<Vec<Section>>,
    pub name: Option<String>,
}

impl Segment {
    pub fn as_section(&self) -> ExeResult<Section> {
        match &self.name {
            None => Err(ExeError::new("ValueError", "Unable to convert nameless segment to section.")),
            Some(name) => {
                Ok(Section { name: name.clone(), physical: self.physical, virt: self.virt, synthetic: false })
            }
        }
    }
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = &self.name {
            write!(f, "{}:", name)?;
        }
        write!(f, "P=[{}];V=[{}]", self.physical, self.virt)
    }
}

/// An integer of the given size at the given address has to be patched to the given value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relocation {
    pub address: i128,
    pub value: i128,
    pub size: i128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub address: i128,
    pub name: Option<String>,
    pub size: Option<i128>,
    pub function: bool,
    pub exported: bool,
    pub imported: bool,
    pub is_entry: bool,
    pub section: Option<Section>,
}

impl Symbol {
    pub fn get_name(&self) -> String {
        if let Some(name) = &self.name {
            return name.clone();
        }
        if self.is_entry {
            return "entry".to_string();
        }
        let digits = upper_hex(self.address);
        let (sign, digits) = match digits.strip_prefix('-') {
            Some(rest) => ("-", rest.to_string()),
            None => ("", digits),
        };
        let width = 8usize.saturating_sub(sign.len());
        let prefix = if self.function { "sub" } else { "sym" };
        format!("{}_{}{:0>width$}", prefix, sign, digits, width = width)
    }
}

/// `CompartmentNotFound`.
pub fn compartment_not_found(lt: LocationType, location: i128) -> ExeError {
    let sign = if location < 0 { "-" } else { "" };
    ExeError::new(
        "CompartmentNotFound",
        format!(
            "Unable to find a segment that contains the {} {}0x{:x}.",
            lt.value(),
            sign,
            location.unsigned_abs()
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// What LIEF tells the reference.
// ---------------------------------------------------------------------------------------------

/// `lief.Binary.FORMATS`, as far as the reference loads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pe,
    Elf,
    MachO,
}

/// `lief.Header.ARCHITECTURES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiefArch {
    Unknown,
    Arm,
    Arm64,
    Mips,
    X86,
    X86_64,
    Ppc,
    Sparc,
    Sysz,
    Xcore,
    Riscv,
    Loongarch,
    Ppc64,
}

/// `lief.Header.MODES`: the flags of `Image::modes`.
pub mod modes {
    pub const BITS_16: u64 = 1 << 0;
    pub const BITS_32: u64 = 1 << 1;
    pub const BITS_64: u64 = 1 << 2;
    pub const THUMB: u64 = 1 << 3;
    pub const ARM64E: u64 = 1 << 4;
}

/// A `lief.Section` (of the abstract layer, or the format's own class), as far as
/// `LIEF._convert_section` reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImageSection {
    /// `Executable.ascii(section.name)`; use [`ascii`] on the bytes of the name as LIEF keeps
    /// them (a `std::string`, which for most formats ends at the first zero byte).
    pub name: String,
    /// `section.offset`.
    pub offset: u64,
    /// `section.size`.
    pub size: u64,
    /// `section.virtual_address`.
    pub virtual_address: u64,
    /// `section.alignment` where the class has this attribute (ELF, Mach-O), else `None` (PE).
    pub alignment: Option<u64>,
    /// `section.virtual_size` where the class has this attribute (PE), else `None`.
    pub virtual_size: Option<u64>,
}

/// A `lief.ELF.Segment` or `lief.MachO.SegmentCommand`, as far as `LIEF._segments` reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImageSegment {
    /// `segment.file_offset`.
    pub file_offset: u64,
    /// `segment.file_size` (Mach-O) or `segment.physical_size` (ELF).
    pub file_size: u64,
    /// `segment.virtual_address`.
    pub virtual_address: u64,
    /// `segment.virtual_size`.
    pub virtual_size: u64,
    /// `Executable.ascii(segment.name)` for Mach-O; `None` for ELF, whose segments have no
    /// name.
    pub name: Option<String>,
    /// `segment.sections`.
    pub sections: Vec<ImageSection>,
}

/// An entry of a `lief.PE.Import`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImageImportEntry {
    /// `entry.is_ordinal`.
    pub is_ordinal: bool,
    /// `entry.ordinal`.
    pub ordinal: u64,
    /// `Executable.ascii(entry.name)`.
    pub name: String,
    /// `entry.iat_address`.
    pub iat_address: u64,
}

/// A `lief.PE.Import`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImageImport {
    /// `Executable.ascii(imp.name)`.
    pub name: String,
    pub entries: Vec<ImageImportEntry>,
}

/// A binding of a Mach-O file (`dyld_chained_fixups.bindings`, then `dyld_info.bindings`) or a
/// relocation of an ELF file (`pltgot_relocations`, then `dynamic_relocations`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImageBinding {
    /// `Executable.ascii(binding.symbol.name)`, or `None` if `binding.symbol` is `None`; the
    /// reference then fails with an `AttributeError`.
    pub symbol: Option<String>,
    /// `binding.address`.
    pub address: u64,
}

/// One item of the abstract `lief.Binary.symbols`, by its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSymbol {
    /// `lief.COFF.Symbol` (the symbol table of a PE file).
    Coff {
        value: u64,
        size: u64,
        name: String,
        /// `symbol.is_function or symbol.complex_type == COMPLEX_TYPE.FUNCTION`.
        function: bool,
        /// `symbol.is_external`.
        external: bool,
        /// `symbol.section`.
        section: Option<ImageSection>,
    },
    /// `lief.PE.ImportEntry`: skipped by the reference.
    PeImport,
    /// `lief.PE.ExportEntry`.
    PeExport { value: u64, name: String },
    /// `lief.ELF.Symbol`.
    Elf {
        value: u64,
        size: u64,
        name: String,
        /// `symbol.imported`.
        imported: bool,
        /// `symbol.exported`.
        exported: bool,
        /// `symbol.is_function`.
        function: bool,
        /// `symbol.section`.
        section: Option<ImageSection>,
    },
    /// `lief.MachO.Symbol`.
    MachO {
        value: u64,
        size: u64,
        name: String,
        /// `symbol.is_external`.
        external: bool,
        /// `symbol.has_export_info`.
        export_info: bool,
    },
    /// Any other class, like `lief.PE.DelayImportEntry`.
    Other { value: u64, size: u64, name: String },
}

/// How the reference treats an ELF relocation, which it decides by the name of its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfRelocationKind {
    /// The name of the type contains `_RELATIVE`.
    Relative,
    /// The name of the type ends with `GLOB_DAT` or `JUMP_SLOT`.
    Symbol,
    Other,
    /// The type is not a member of `lief.ELF.Relocation.TYPE`: LIEF then returns an `int`, which
    /// has no attribute `name`.
    Invalid,
}

/// One relocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageRelocation {
    /// An item of `lief.ELF.Binary.object_relocations`.
    Elf {
        /// `rel.symbol.value`, or `None` if the relocation has no symbol.
        symbol: Option<u64>,
        kind: ElfRelocationKind,
        /// `rel.address`.
        address: u64,
        /// `rel.addend`.
        addend: i64,
    },
    /// An item of the abstract `lief.Binary.relocations` that is a `lief.MachO.Relocation`.
    MachO {
        /// `rel.address`.
        address: u64,
        /// `rel.size`, in bits.
        size: u64,
    },
    /// An item of the abstract `lief.Binary.relocations` that is a `lief.PE.RelocationEntry`.
    Pe {
        /// `entry.address`.
        address: u64,
        /// 32 for the type `HIGHLOW`, 64 for `DIR64`, `None` for any other type.
        bits: Option<u32>,
    },
}

/// What `refinery.lib.executable` reads from the object that LIEF returns for a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub format: Format,
    /// `binary.abstract.header.architecture`.
    pub architecture: LiefArch,
    /// `binary.abstract.header.modes`, see [`modes`].
    pub modes: u64,
    /// `binary.abstract.header.endianness == ENDIANNESS.BIG`.
    pub big_endian: bool,
    /// `binary.abstract.imagebase`.
    pub imagebase: u64,
    /// `binary.abstract.entrypoint`.
    pub entrypoint: u64,
    /// `binary.abstract.sections`; only read for PE and ELF.
    pub sections: Vec<ImageSection>,
    /// `binary.segments`; only read for ELF and Mach-O.
    pub segments: Vec<ImageSegment>,
    /// `binary.imports`, for PE.
    pub imports: Vec<ImageImport>,
    /// For Mach-O: the bindings of `dyld_chained_fixups`, then those of `dyld_info`. For ELF:
    /// `pltgot_relocations`, then `dynamic_relocations`.
    pub bindings: Vec<ImageBinding>,
    /// `binary.abstract.symbols`.
    pub symbols: Vec<ImageSymbol>,
    /// For ELF: `binary.object_relocations`. Otherwise: `binary.abstract.relocations`.
    pub relocations: Vec<ImageRelocation>,
}

/// `refinery.lib.lief.load`: chooses the parser by the first bytes of the data. An error means
/// that the reference fails to load the data (with a `ValueError`).
pub fn load_image(data: &[u8]) -> ExeResult<Image> {
    let failure = || ExeError::new("ValueError", "LIEF was unable to parse the input.");
    let head = &data[..data.len().min(4)];
    if head.starts_with(b"MZ") {
        return pe::image(data).ok_or_else(failure);
    }
    if head == b"\x7FELF" {
        return elf::image(data).ok_or_else(failure);
    }
    if head.iter().all(|b| matches!(b, 0xFE | 0xED | 0xFA | 0xCE | 0xCF)) {
        return macho::image(data).ok_or_else(failure);
    }
    Err(failure())
}

// ---------------------------------------------------------------------------------------------
// The executable.
// ---------------------------------------------------------------------------------------------

/// A parsed executable: the Python classes `LIEF` and `ExecutableCodeBlob`.
#[derive(Debug, Clone)]
pub struct Executable<'a> {
    data: &'a [u8],
    image: Option<Image>,
    base: Option<i128>,
    blob_arch: Arch,
    blob_order: ByteOrder,
}

impl<'a> Executable<'a> {
    /// `Executable.Load`: parses the data. The base address replaces the one that the image
    /// defines.
    pub fn load(data: &'a [u8], base: Option<i128>) -> ExeResult<Executable<'a>> {
        let image = load_image(data)?;
        Ok(Executable { data, image: Some(image), base, blob_arch: Arch::X32, blob_order: ByteOrder::Little })
    }

    /// An executable for an image that was already parsed.
    pub fn from_image(data: &'a [u8], image: Image, base: Option<i128>) -> Executable<'a> {
        Executable { data, image: Some(image), base, blob_arch: Arch::X32, blob_order: ByteOrder::Little }
    }

    /// `ExecutableCodeBlob`: an unstructured blob of code.
    pub fn blob(data: &'a [u8], base: Option<i128>, arch: Arch, byte_order: ByteOrder) -> Executable<'a> {
        Executable { data, image: None, base, blob_arch: arch, blob_order: byte_order }
    }

    /// What LIEF knows about the file; `None` for a blob.
    pub fn image(&self) -> Option<&Image> {
        self.image.as_ref()
    }

    pub fn is_blob(&self) -> bool {
        self.image.is_none()
    }

    pub fn is_pe(&self) -> bool {
        matches!(&self.image, Some(i) if i.format == Format::Pe)
    }

    pub fn is_elf(&self) -> bool {
        matches!(&self.image, Some(i) if i.format == Format::Elf)
    }

    pub fn is_macho(&self) -> bool {
        matches!(&self.image, Some(i) if i.format == Format::MachO)
    }

    /// `Executable.type`.
    pub fn exe_type(&self) -> ExeType {
        match &self.image {
            None => ExeType::Blob,
            Some(image) => match image.format {
                Format::Pe => ExeType::Pe,
                Format::Elf => ExeType::Elf,
                Format::MachO => ExeType::MachO,
            },
        }
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The base address that the image defines.
    pub fn image_defined_base(&self) -> i128 {
        match &self.image {
            None => 0,
            Some(image) => image.imagebase as i128,
        }
    }

    /// The base address when mapped to memory: the one given at construction, or the one that
    /// the image defines.
    pub fn base(&self) -> i128 {
        self.base.unwrap_or_else(|| self.image_defined_base())
    }

    pub fn set_base(&mut self, base: Option<i128>) {
        self.base = base;
    }

    pub fn rebase_usr_to_img(&self, addr: i128) -> i128 {
        addr - self.base() + self.image_defined_base()
    }

    pub fn rebase_img_to_usr(&self, addr: i128) -> i128 {
        addr - self.image_defined_base() + self.base()
    }

    pub fn byte_order(&self) -> ByteOrder {
        match &self.image {
            None => self.blob_order,
            Some(image) if image.big_endian => ByteOrder::Big,
            Some(_) => ByteOrder::Little,
        }
    }

    /// The architecture for which the executable was built.
    pub fn arch(&self) -> ExeResult<Arch> {
        let Some(image) = &self.image else {
            return Ok(self.blob_arch);
        };
        let mode = image.modes;
        match image.architecture {
            LiefArch::Unknown => return Err(ExeError::new("ValueError", "No architecture set.")),
            LiefArch::Arm => return Ok(Arch::Arm32),
            LiefArch::Arm64 => return Ok(Arch::Arm64),
            LiefArch::Mips => match mode {
                modes::BITS_16 => return Ok(Arch::Mips16),
                modes::BITS_32 => return Ok(Arch::Mips32),
                modes::BITS_64 => return Ok(Arch::Mips64),
                _ => {}
            },
            LiefArch::Ppc => match mode {
                modes::BITS_32 => return Ok(Arch::Ppc32),
                modes::BITS_64 => return Ok(Arch::Ppc64),
                _ => {}
            },
            LiefArch::Sparc => match mode {
                modes::BITS_32 => return Ok(Arch::Sparc32),
                modes::BITS_64 => return Ok(Arch::Sparc64),
                _ => {}
            },
            LiefArch::X86_64 => {
                if mode != modes::BITS_64 {
                    return Err(ExeError::new("AssertionError", ""));
                }
                return Ok(Arch::X64);
            }
            LiefArch::X86 => match mode {
                modes::BITS_32 => return Ok(Arch::X32),
                modes::BITS_64 => return Ok(Arch::X64),
                _ => {}
            },
            _ => {}
        }
        Err(ExeError::new("NotImplementedError", ""))
    }

    /// The size of a pointer in bits.
    pub fn pointer_size(&self) -> ExeResult<u32> {
        Ok(self.arch()?.pointer_size())
    }

    pub fn pointer_size_in_bytes(&self) -> ExeResult<u32> {
        Ok(self.pointer_size()? / 8)
    }

    fn convert_section(&self, section: &ImageSection, segment_name: Option<&str>) -> Section {
        let p_lower = section.offset as i128;
        let p_upper = p_lower + section.size as i128;
        let mut v_lower = section.virtual_address as i128;
        if self.is_pe() {
            v_lower += self.image_defined_base();
        }
        let v_lower = self.rebase_img_to_usr(v_lower);
        let v_align = section.alignment.unwrap_or(1) as i128;
        let v_size = section.virtual_size.unwrap_or(section.size) as i128;
        let v_upper = v_lower + align(v_align, v_size, false);
        let name = match segment_name {
            Some(segment) => format!("{}/{}", segment, section.name),
            None => section.name.clone(),
        };
        Section {
            name,
            physical: Range::new(p_lower, p_upper),
            virt: Range::new(v_lower, v_upper),
            synthetic: false,
        }
    }

    /// `_sections`: the sections that the file defines.
    fn defined_sections(&self) -> Vec<Section> {
        let Some(image) = &self.image else {
            let length = self.data.len() as i128;
            return vec![Section {
                name: "blob".into(),
                physical: Range::new(0, length),
                virt: Range::new(self.base(), self.base() + length),
                synthetic: false,
            }];
        };
        if image.format != Format::MachO {
            return image.sections.iter().filter(|s| s.size != 0).map(|s| self.convert_section(s, None)).collect();
        }
        let mut sections = Vec::new();
        for segment in self.defined_segments(true) {
            if let Some(name) = segment.name.as_ref().filter(|name| !name.is_empty()) {
                sections.push(Section {
                    name: name.clone(),
                    physical: segment.physical,
                    virt: segment.virt,
                    synthetic: false,
                });
            }
            sections.extend(segment.sections.unwrap_or_default());
        }
        sections
    }

    /// `_segments` for ELF and Mach-O.
    fn defined_segments(&self, populate_sections: bool) -> Vec<Segment> {
        let Some(image) = &self.image else { return Vec::new() };
        let mut segments = Vec::new();
        for segment in &image.segments {
            let p_lower = segment.file_offset as i128;
            let p_upper = p_lower + segment.file_size as i128;
            let v_lower = self.rebase_img_to_usr(segment.virtual_address as i128);
            if v_lower < 0 {
                // __PAGEZERO
                continue;
            }
            let v_upper = v_lower + segment.virtual_size as i128;
            let sections = populate_sections.then(|| {
                segment.sections.iter().map(|s| self.convert_section(s, segment.name.as_deref())).collect()
            });
            segments.push(Segment {
                physical: Range::new(p_lower, p_upper),
                virt: Range::new(v_lower, v_upper),
                sections,
                name: segment.name.clone(),
            });
        }
        segments
    }

    /// All sections of the executable: those that the file defines, followed by synthesized
    /// ones for the parts of the file that no section covers.
    pub fn sections(&self) -> Vec<Section> {
        let ib = self.image_defined_base();
        let length = self.data.len() as i128;
        let mut missing = vec![Range::new(0, length)];
        // The virtual address of the last section that starts at the file offset zero.
        let mut zero: Option<i128> = None;
        let mut sections = self.defined_sections();
        for section in &sections {
            missing = missing.iter().flat_map(|patch| patch.subtract(&section.physical)).collect();
            if section.physical.lower == 0 {
                zero = Some(section.virt.lower);
            }
        }
        if missing.is_empty() {
            return sections;
        }
        for gap in missing {
            // PYTHON_BUGS.md: the reference means to continue the addresses of the closest
            // section below the gap, but selects the lowest file offset that it knows, which is
            // always zero.
            let (p_floor, v_floor) = (0, zero.unwrap_or(ib));
            let v_lower = v_floor + (gap.lower - p_floor);
            let v_upper = v_lower + gap.len();
            let name = if gap.lower == 0 {
                "synthesized/.header".to_string()
            } else if gap.upper == length {
                "synthesized/.overlay".to_string()
            } else if gap.slice(self.data).iter().any(|b| *b != 0) {
                format!("synthesized/.gap-{:08X}-{:08X}", gap.lower, gap.upper)
            } else {
                format!("synthesized/.zeros-{:08X}", gap.lower)
            };
            sections.push(Section { name, physical: gap, virt: Range::new(v_lower, v_upper), synthetic: true });
        }
        sections
    }

    /// All segments of the executable.
    pub fn segments(&self, populate_sections: bool) -> Vec<Segment> {
        if self.image.is_none() || self.is_pe() {
            return self.sections().iter().map(|s| s.as_segment(populate_sections)).collect();
        }
        self.defined_segments(populate_sections)
    }

    /// The sections followed by the segments, as ranges: where locations are looked up.
    fn compartments(&self) -> Vec<(Range, Range)> {
        let mut parts: Vec<(Range, Range)> = self.sections().iter().map(|s| (s.physical, s.virt)).collect();
        parts.extend(self.segments(false).iter().map(|s| (s.physical, s.virt)));
        parts
    }

    fn lookup_in(parts: &[(Range, Range)], location: i128, lt: LocationType) -> ExeResult<Location> {
        for (phys, virt) in parts {
            match lt {
                LocationType::Physical if phys.contains(location) => {
                    return Ok(Location {
                        physical: BoxedOffset { bounds: *phys, position: location },
                        virt: BoxedOffset { bounds: *virt, position: virt.lower + location - phys.lower },
                    });
                }
                LocationType::Virtual if virt.contains(location) => {
                    return Ok(Location {
                        physical: BoxedOffset { bounds: *phys, position: phys.lower + location - virt.lower },
                        virt: BoxedOffset { bounds: *virt, position: location },
                    });
                }
                _ => {}
            }
        }
        Err(compartment_not_found(lt, location))
    }

    /// For an address or a file offset, computes the corresponding location.
    pub fn lookup_location(&self, location: i128, lt: LocationType) -> ExeResult<Location> {
        Self::lookup_in(&self.compartments(), location, lt)
    }

    pub fn location_from_address(&self, address: i128) -> ExeResult<Location> {
        self.lookup_location(address, LocationType::Virtual)
    }

    pub fn location_from_offset(&self, offset: i128) -> ExeResult<Location> {
        self.lookup_location(offset, LocationType::Physical)
    }

    pub fn offset_to_address(&self, offset: i128) -> ExeResult<i128> {
        Ok(self.location_from_offset(offset)?.virt.position)
    }

    pub fn address_to_offset(&self, address: i128) -> ExeResult<i128> {
        Ok(self.location_from_address(address)?.physical.position)
    }

    fn read_in(&self, parts: &[(Range, Range)], start: i128, stop: Option<i128>) -> ExeResult<&'a [u8]> {
        if let Some(stop) = stop {
            if stop < start {
                return Err(ExeError::new("LookupError", "The slice end must lie after the slice start."));
            }
        }
        let location = Self::lookup_in(parts, start, LocationType::Virtual)?;
        let end = match stop {
            None => location.physical.bounds.upper,
            Some(stop) if stop <= location.virt.bounds.upper => location.physical.position + (stop - start),
            Some(stop) => {
                return Err(ExeError::new(
                    "LookupError",
                    format!(
                        "The end address 0x{} is beyond the section end 0x{}.",
                        upper_hex(stop),
                        upper_hex(location.virt.bounds.upper)
                    ),
                ));
            }
        };
        Ok(py_slice(self.data, location.physical.position, end))
    }

    /// Reads the bytes from the virtual address `start` up to the address `stop`, or up to the
    /// end of the section if there is none: `exe[start:stop]`.
    pub fn read(&self, start: i128, stop: Option<i128>) -> ExeResult<&'a [u8]> {
        self.read_in(&self.compartments(), start, stop)
    }

    /// Reads one byte: `exe[address]`.
    pub fn read_byte(&self, address: i128) -> ExeResult<&'a [u8]> {
        if address < 0 {
            return Err(ExeError::new(
                "LookupError",
                format!("Reading from negative address -0x{}.", upper_hex(-address)),
            ));
        }
        self.read(address, Some(address + 1))
    }

    /// `address in exe`.
    pub fn contains(&self, address: i128) -> bool {
        self.read_byte(address).is_ok()
    }

    /// Reads an unsigned integer of the given size in bytes, which defaults to the size of a
    /// pointer. As in the reference, fewer bytes are read if the file ends early.
    pub fn read_integer(&self, address: i128, size: Option<i128>) -> ExeResult<num_bigint::BigInt> {
        let size = match size {
            Some(size) => size,
            None => self.pointer_size_in_bytes()? as i128,
        };
        let bytes = self.read(address, Some(address + size))?;
        Ok(match self.byte_order() {
            ByteOrder::Big => num_bigint::BigInt::from_bytes_be(num_bigint::Sign::Plus, bytes),
            ByteOrder::Little => num_bigint::BigInt::from_bytes_le(num_bigint::Sign::Plus, bytes),
        })
    }

    /// The size of the executable on disk.
    pub fn image_defined_size(&self) -> i128 {
        let mut size = 0;
        for segment in self.segments(false) {
            size = size.max(segment.physical.upper);
        }
        for section in self.sections() {
            size = size.max(section.physical.upper);
        }
        size
    }

    /// The address space of the executable in memory.
    pub fn image_defined_address_space(&self) -> ExeResult<Range> {
        let mut upper = 0;
        let mut lower: Option<i128> = None;
        let virtuals = self.segments(false).into_iter().map(|s| s.virt).chain(self.sections().into_iter().map(|s| s.virt));
        for virt in virtuals {
            upper = upper.max(virt.upper);
            lower = Some(lower.map_or(virt.lower, |l| l.min(virt.lower)));
        }
        match lower {
            Some(lower) if upper >= lower => Ok(Range::new(lower, upper)),
            Some(lower) => Err(ExeError::new(
                "RuntimeError",
                format!(
                    "The computed address space upper bound 0x{} is less than the computed lower bound 0x{}.",
                    upper_hex(upper),
                    upper_hex(lower)
                ),
            )),
            // The reference fails to format the message for a bound that is not an integer.
            None => Err(ExeError::new("TypeError", "unsupported format string passed to INF.__format__")),
        }
    }

    /// `_symbols`: all symbols, before those without a mapped address are removed.
    fn defined_symbols(&self) -> Generated<Symbol> {
        let mut out = Vec::new();
        let Some(image) = &self.image else {
            let section = self.defined_sections().into_iter().next();
            out.push(Symbol {
                address: self.base(),
                name: None,
                size: None,
                function: true,
                exported: true,
                imported: false,
                is_entry: true,
                section,
            });
            return (out, None);
        };
        out.push(Symbol {
            address: self.rebase_img_to_usr(image.entrypoint as i128),
            name: None,
            size: None,
            function: true,
            exported: true,
            imported: false,
            is_entry: true,
            section: None,
        });
        let ps = match self.pointer_size_in_bytes() {
            Ok(ps) => ps as i128,
            Err(error) => return (out, Some(error)),
        };
        let mut imports_done: Vec<&str> = Vec::new();
        let imported = |address: i128, name: String| Symbol {
            address,
            name: Some(name),
            size: Some(ps),
            function: true,
            exported: false,
            imported: true,
            is_entry: false,
            section: None,
        };
        match image.format {
            Format::Pe => {
                for import in &image.imports {
                    let dll = import.name.to_lowercase();
                    let dll = match dll.rfind('.') {
                        None => dll.clone(),
                        Some(0) => dll[1..].to_string(),
                        Some(dot) => dll[..dot].to_string(),
                    };
                    for entry in &import.entries {
                        let name = if entry.is_ordinal { format!("@{}", entry.ordinal) } else { entry.name.clone() };
                        out.push(imported(entry.iat_address as i128 + self.base(), format!("{}.{}", dll, name)));
                    }
                }
            }
            Format::MachO | Format::Elf => {
                for binding in &image.bindings {
                    let Some(name) = &binding.symbol else {
                        let error = "'NoneType' object has no attribute 'demangled_name'";
                        return (out, Some(ExeError::new("AttributeError", error)));
                    };
                    imports_done.push(name);
                    out.push(imported(self.rebase_img_to_usr(binding.address as i128), name.clone()));
                }
            }
        }
        for symbol in &image.symbols {
            match symbol {
                ImageSymbol::PeImport => {}
                ImageSymbol::Coff { value, size, name, function, external, section } => out.push(Symbol {
                    address: self.rebase_img_to_usr(*value as i128),
                    name: Some(name.clone()),
                    size: Some(*size as i128),
                    function: *function,
                    exported: *external,
                    imported: !*external,
                    is_entry: false,
                    section: section.as_ref().map(|s| self.convert_section(s, None)),
                }),
                ImageSymbol::PeExport { value, name } => out.push(Symbol {
                    address: *value as i128 + self.base(),
                    name: Some(name.clone()),
                    size: Some(ps),
                    function: true,
                    exported: true,
                    imported: false,
                    is_entry: false,
                    section: None,
                }),
                ImageSymbol::Elf { value, size, name, imported, exported, function, section } => {
                    if *imported && *function {
                        continue;
                    }
                    let address = self.rebase_img_to_usr(*value as i128);
                    if address == 0 || imports_done.contains(&name.as_str()) {
                        continue;
                    }
                    out.push(Symbol {
                        address,
                        name: Some(name.clone()),
                        size: Some(*size as i128),
                        function: *function,
                        exported: *exported,
                        imported: *imported,
                        is_entry: false,
                        section: section.as_ref().map(|s| self.convert_section(s, None)),
                    });
                }
                ImageSymbol::MachO { value, size, name, external, export_info } => {
                    let address = self.rebase_img_to_usr(*value as i128);
                    if address == 0 || imports_done.contains(&name.as_str()) {
                        continue;
                    }
                    out.push(Symbol {
                        address,
                        name: Some(name.clone()),
                        size: Some(*size as i128),
                        function: true,
                        exported: *export_info,
                        imported: *external,
                        is_entry: false,
                        section: None,
                    });
                }
                ImageSymbol::Other { value, size, name } => out.push(Symbol {
                    address: self.rebase_img_to_usr(*value as i128),
                    name: Some(name.clone()),
                    size: Some(*size as i128),
                    function: false,
                    exported: false,
                    imported: false,
                    is_entry: false,
                    section: None,
                }),
            }
        }
        (out, None)
    }

    /// The symbols of the executable whose address is mapped. The second item is the exception
    /// with which the generator of the reference stops after it yielded the first item.
    pub fn symbols(&self) -> Generated<Symbol> {
        let (symbols, error) = self.defined_symbols();
        let parts = self.compartments();
        let mapped = |address: i128| address >= 0 && Self::lookup_in(&parts, address, LocationType::Virtual).is_ok();
        (symbols.into_iter().filter(|s| mapped(s.address)).collect(), error)
    }

    /// The relocations that the executable defines, with the exception that stops the generator
    /// of the reference, if any.
    pub fn relocations(&self) -> Generated<Relocation> {
        let mut out = Vec::new();
        let Some(image) = &self.image else { return (out, None) };
        let ps = match self.pointer_size_in_bytes() {
            Ok(ps) => ps as i128,
            Err(error) => return (out, Some(error)),
        };
        if image.format == Format::Elf {
            for rel in &image.relocations {
                let ImageRelocation::Elf { symbol, kind, address, addend } = rel else { continue };
                let Some(symbol) = symbol else { continue };
                let base = match kind {
                    ElfRelocationKind::Relative => self.base(),
                    ElfRelocationKind::Symbol => *symbol as i128,
                    ElfRelocationKind::Other => continue,
                    ElfRelocationKind::Invalid => {
                        return (out, Some(ExeError::new("AttributeError", "'int' object has no attribute 'name'")));
                    }
                };
                out.push(Relocation {
                    address: self.rebase_img_to_usr(*address as i128),
                    value: base + *addend as i128,
                    size: ps,
                });
            }
            return (out, None);
        }
        let base = self.image_defined_base();
        let delta = self.base() - base;
        if delta == 0 {
            return (out, None);
        }
        let parts = self.compartments();
        for rel in &image.relocations {
            let (address, size) = match rel {
                ImageRelocation::MachO { address, size } => (*address as i128, *size as i128),
                ImageRelocation::Pe { address, bits: Some(bits) } => (base + *address as i128, *bits as i128),
                _ => continue,
            };
            let address = self.rebase_img_to_usr(address);
            // PYTHON_BUGS.md: the reference passes the size in bits as the number of bytes to
            // read, so that it fails for a relocation close to the end of a section.
            let bytes = match self.read_in(&parts, address, Some(address + size)) {
                Ok(bytes) => bytes,
                Err(error) => return (out, Some(error)),
            };
            use num_bigint::{BigInt, Sign};
            use num_traits::ToPrimitive;
            let value = match self.byte_order() {
                ByteOrder::Big => BigInt::from_bytes_be(Sign::Plus, bytes),
                ByteOrder::Little => BigInt::from_bytes_le(Sign::Plus, bytes),
            };
            let bits = size.clamp(0, 120) as u32;
            let mask = (BigInt::from(1) << bits) - 1;
            let sum: BigInt = value + BigInt::from(delta);
            let masked: BigInt = sum & mask;
            let value = masked.to_i128().unwrap_or(0);
            out.push(Relocation { address, value, size: size.div_euclid(8) });
        }
        (out, None)
    }
}
