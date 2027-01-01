//! Identification of file formats from their content.
//!
//! A port of `refinery.lib.id`, `refinery.lib.mime` and `refinery.lib.magic`. The functions have
//! the names of the reference. Every detection function returns what the reference returns for
//! the same buffer; where the reference raises an exception for a truncated header, the function
//! returns `None` and its sibling with the prefix `try_` returns the error.
//!
//! ```
//! use rustfinery::id::{get_structured_data_type, Fmt, FileMagicInfo};
//! assert_eq!(get_structured_data_type(b"GIF89a\x01\0\x01\0"), Some(Fmt::GIF));
//! assert_eq!(FileMagicInfo::new(b"{\"a\": [1, 2]}").extension, "json");
//! ```

mod bz2;
mod bz2_rand;
mod formats;
mod inflate;
mod mime;
mod tables;
mod text;

use std::fmt;
use std::sync::OnceLock;

use crate::error::{Error, Result};
use crate::pyre::{Flags, Regex};

pub use formats::{Fmt, ALL as FORMATS, FILE_TYPE_MAP, MIME_BY_EXTENSION};
pub use mime::{file_extension, magicparse, magicparse_fallback, FileMagicInfo, MagicType};
pub use text::{ascii_view, ascii_view_with, guess_text_encoding, guess_text_encoding_with, TextEncoding, ENCODINGS};

/// The category of a format; `FormatCategory` of the reference, with the same numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum FormatCategory {
    Executable = 1,
    Text = 2,
    Document = 3,
    Image = 4,
    Binary = 5,
    Media = 6,
    Archive = 7,
    Compression = 8,
    Serialized = 9,
}

impl FormatCategory {
    /// The name of the category, as the reference spells it.
    pub fn name(self) -> &'static str {
        match self {
            FormatCategory::Executable => "Executable",
            FormatCategory::Text => "Text",
            FormatCategory::Document => "Document",
            FormatCategory::Image => "Image",
            FormatCategory::Binary => "Binary",
            FormatCategory::Media => "Media",
            FormatCategory::Archive => "Archive",
            FormatCategory::Compression => "Compression",
            FormatCategory::Serialized => "Serialized",
        }
    }
}

impl Fmt {
    fn info(self) -> &'static (&'static str, FormatCategory, &'static str, &'static str, &'static str, &'static str) {
        &formats::INFO[self as usize]
    }

    /// The name of the member in the reference, like `PE32GUI`.
    pub fn name(self) -> &'static str {
        self.info().0
    }

    pub fn category(self) -> FormatCategory {
        self.info().1
    }

    /// The file extension, without a dot.
    pub fn extension(self) -> &'static str {
        self.info().2
    }

    /// The short name, like `PE/32/GUI`; this is what the format prints as.
    pub fn mnemonic(self) -> &'static str {
        self.info().3
    }

    /// The human-readable description.
    pub fn details(self) -> &'static str {
        self.info().4
    }

    pub fn mime(self) -> &'static str {
        self.info().5
    }

    /// The format with the given member name.
    pub fn from_name(name: &str) -> Option<Fmt> {
        FORMATS.iter().copied().find(|f| f.name() == name)
    }

    /// The format with the given mnemonic: `FormatDetails` of the reference.
    pub fn from_mnemonic(mnemonic: &str) -> Option<Fmt> {
        FORMATS.iter().copied().find(|f| f.mnemonic() == mnemonic)
    }

    /// The order of the formats: a more general format is below a more specific one, like
    /// `Fmt::TEXT.le(Fmt::ASCII)`. The parts of the mnemonic of the general format are a subset
    /// of the parts of the specific one.
    pub fn le(self, other: Fmt) -> bool {
        let mine = self.mnemonic();
        let theirs = other.mnemonic();
        mine.split('/').all(|part| theirs.split('/').any(|p| p == part))
    }

    /// The reverse of `le`.
    pub fn ge(self, other: Fmt) -> bool {
        other.le(self)
    }
}

impl fmt::Display for Fmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.mnemonic())
    }
}

/// The mime type of a file extension according to `MimeByExtension`.
pub fn mime_by_extension(extension: &str) -> Option<&'static str> {
    MIME_BY_EXTENSION.iter().find(|(e, _)| *e == extension).map(|(_, m)| *m)
}

// ---------------------------------------------------------------------------------------------
// Helpers with the semantics of Python.

/// A slice with the semantics of Python: negative offsets count from the end, and offsets
/// beyond the buffer are clamped.
pub(crate) fn pyslice(data: &[u8], start: isize, stop: isize) -> &[u8] {
    let n = data.len() as isize;
    let fix = |k: isize| if k < 0 { (k + n).max(0) } else { k.min(n) };
    let (a, b) = (fix(start), fix(stop));
    if a >= b {
        &[]
    } else {
        &data[a as usize..b as usize]
    }
}

pub(crate) fn sub(data: &[u8], start: usize, stop: usize) -> &[u8] {
    let stop = stop.min(data.len());
    if start >= stop {
        &[]
    } else {
        &data[start..stop]
    }
}

fn int_le(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0u64, |a, b| a << 8 | *b as u64)
}

fn int_be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |a, b| a << 8 | *b as u64)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let last = haystack.len() - needle.len();
    let mut k = 0;
    while k <= last {
        let p = haystack[k..=last].iter().position(|b| *b == first)?;
        k += p;
        if &haystack[k..k + needle.len()] == needle {
            return Some(k);
        }
        k += 1;
    }
    None
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).rev().find(|k| &haystack[*k..*k + needle.len()] == needle)
}

/// The offset of `needle` in `haystack[start:end]`, counted from the start of the haystack, or
/// `None` if it does not occur: `buffer_offset` of the reference, which is `bytes.find` or, with
/// `back2front`, `bytes.rfind`. As in the reference, an empty needle is found at offset zero
/// whatever the bounds are, and nothing else is found in an empty haystack.
pub fn buffer_offset(haystack: &[u8], needle: &[u8], start: usize, end: Option<usize>, back2front: bool) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.is_empty() {
        return None;
    }
    let end = end.unwrap_or(haystack.len()).min(haystack.len());
    if start > end {
        return None;
    }
    let window = &haystack[start..end];
    let found = if back2front { rfind(window, needle) } else { find(window, needle) };
    found.map(|k| k + start)
}

/// Whether `haystack` contains `needle`.
pub fn buffer_contains(haystack: &[u8], needle: &[u8]) -> bool {
    buffer_offset(haystack, needle, 0, None, false).is_some()
}

/// A Python slice object: start, stop and step, each of which can be absent.
pub type PySlice = (Option<i64>, Option<i64>, Option<i64>);

/// Assuming that haystack and needle are used to slice the same buffer, the offset of that
/// needle in the haystack, or -1 if the haystack would not contain the needle.
pub fn slice_offset(haystack: PySlice, needle: PySlice) -> i64 {
    // Floor division and the remainder of Python; the steps are positive in any sensible use,
    // but the reference does not check, and neither does this function.
    fn divmod(a: i64, b: i64) -> (i64, i64) {
        let (q, r) = (a.wrapping_div(b), a.wrapping_rem(b));
        if r != 0 && ((r < 0) != (b < 0)) {
            (q - 1, r + b)
        } else {
            (q, r)
        }
    }
    let nonzero = |v: Option<i64>| match v {
        Some(0) | None => 1,
        Some(v) => v,
    };
    let h_start = haystack.0.unwrap_or(0);
    let h_step = nonzero(haystack.2);
    let n_start = needle.0.unwrap_or(0);
    let n_step = nonzero(needle.2);
    let (offset, remainder) = divmod(n_start - h_start, h_step);
    let mut single_byte = false;
    if let Some(h_stop) = haystack.1 {
        let Some(n_stop) = needle.1 else { return -1 };
        let (mut h_length, hr) = divmod(h_stop - h_start, h_step);
        let (mut n_length, nr) = divmod(n_stop - n_start, n_step);
        h_length += (hr != 0) as i64;
        n_length += (nr != 0) as i64;
        if n_length == 0 {
            return 0;
        }
        if n_length + offset > h_length {
            return -1;
        }
        if n_length == 1 {
            single_byte = true;
        }
    }
    if n_step != h_step && !single_byte {
        return -1;
    }
    if offset < 0 || remainder != 0 {
        return -1;
    }
    offset
}

fn index_error() -> Error {
    Error::Index("index out of range".into())
}

fn at(data: &[u8], k: usize) -> Result<u8> {
    data.get(k).copied().ok_or_else(index_error)
}

fn regex(cell: &'static OnceLock<Regex>, pattern: &[u8], flags: Flags) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern, flags).expect("a pattern of the reference compiles"))
}

// ---------------------------------------------------------------------------------------------
// Executables.

/// The type of a PE file, or `None` if the input is unlikely to be a portable executable. A
/// header that ends before the characteristics is not one.
pub fn get_pe_type(data: &[u8]) -> Option<Fmt> {
    // PYTHON_BUGS.md: the reference raises an IndexError for a truncated header.
    try_get_pe_type(data).unwrap_or(None)
}

/// `get_pe_type` with the failures of the reference: an `IndexError` when the header ends
/// before the characteristics.
pub fn try_get_pe_type(data: &[u8]) -> Result<Option<Fmt>> {
    if sub(data, 0, 2) != b"MZ" {
        return Ok(None);
    }
    let nt = sub(data, 0x3C, 0x3E);
    if nt.len() < 2 {
        return Ok(None);
    }
    let nt = int_le(nt) as usize;
    if sub(data, nt, nt + 4) != b"PE\0\0" {
        return Ok(None);
    }
    let (dll, subs) = match sub(data, nt + 4, nt + 6) {
        b"\x4C\x01" => (Fmt::PE32DLL, [Fmt::PE32SYS, Fmt::PE32GUI, Fmt::PE32CUI]),
        b"\x64\x86" => (Fmt::PE64DLL, [Fmt::PE64SYS, Fmt::PE64GUI, Fmt::PE64CUI]),
        _ => return Ok(None),
    };
    if at(data, nt + 0x17)? & 0x20 != 0 {
        return Ok(Some(dll));
    }
    Ok(match data.get(nt + 0x5C) {
        Some(s @ 1..=3) => Some(subs[*s as usize - 1]),
        _ => None,
    })
}

/// Architecture and byte order of an ELF file, or `None` if the input is unlikely to be one.
pub fn get_elf_type(data: &[u8]) -> Option<Fmt> {
    if sub(data, 0, 4) != b"\x7FELF" || data.len() < 0x40 || data[6] != 1 {
        return None;
    }
    match sub(data, 4, 6) {
        b"\x01\x01" => Some(Fmt::ELF32LE),
        b"\x01\x02" => Some(Fmt::ELF32BE),
        // PYTHON_BUGS.md: the reference reports 64-bit little endian files as big endian.
        b"\x02\x01" => Some(Fmt::ELF64BE),
        b"\x02\x02" => Some(Fmt::ELF64BE),
        _ => None,
    }
}

/// Architecture and byte order of a Mach-O file, or `None` if the input is unlikely to be one.
pub fn get_macho_type(data: &[u8]) -> Option<Fmt> {
    if data.len() < 30 {
        return None;
    }
    let magic = int_le(&data[..4]);
    // PYTHON_BUGS.md: the names of the formats do not match the byte order that the magic
    // number has, and the header of a universal binary is read in the wrong byte order.
    let (mtype, big, fat) = match magic {
        0xCEFAEDFE => (Fmt::MACHO32BE, true, false),
        0xCFFAEDFE => (Fmt::MACHO64BE, true, false),
        0xFEEDFACE => (Fmt::MACHO32LE, false, false),
        0xFEEDFACF => (Fmt::MACHO64BE, false, false),
        0xCAFEBABE => (Fmt::MACHOuvLE, false, true),
        0xBEBAFECA => (Fmt::MACHOuvBE, false, true),
        _ => return None,
    };
    let field = if fat { &data[8..12] } else { &data[4..8] };
    let cpu = if big { int_be(field) } else { int_le(field) };
    matches!(cpu, 1 | 2 | 4..=0x12 | 0x01000007 | 0x0100000C | 0x01000012).then_some(mtype)
}

/// The type of an executable: PE, ELF, Mach-O or an Android package.
pub fn get_executable_type(data: &[u8]) -> Option<Fmt> {
    executable_type(data, get_pe_type(data))
}

/// `get_executable_type` with the failures of the reference, see `try_get_pe_type`.
pub fn try_get_executable_type(data: &[u8]) -> Result<Option<Fmt>> {
    Ok(executable_type(data, try_get_pe_type(data)?))
}

fn executable_type(data: &[u8], pe: Option<Fmt>) -> Option<Fmt> {
    if let Some(t) = pe.or_else(|| get_elf_type(data)).or_else(|| get_macho_type(data)) {
        return Some(t);
    }
    if sub(data, 0, 4) == b"PK\x03\x04"
        && (buffer_contains(data, b"AndroidManifest.xml") || buffer_contains(data, b"APK Sig Block 42"))
    {
        return Some(Fmt::APK);
    }
    None
}

/// Whether the input is likely a PE file: the first two bytes and the start of the NT header
/// are checked.
pub fn is_likely_pe(data: &[u8]) -> bool {
    get_pe_type(data).is_some()
}

/// `is_likely_pe` with the failures of the reference, see `try_get_pe_type`.
pub fn try_is_likely_pe(data: &[u8]) -> Result<bool> {
    Ok(try_get_pe_type(data)?.is_some())
}

/// Whether the input is likely a .NET PE file: a PE file that contains the strings `BSJB`,
/// `#Strings` and `#Blob`.
pub fn is_likely_pe_dotnet(data: &[u8]) -> bool {
    is_likely_pe(data)
        && buffer_contains(data, b"BSJB")
        && buffer_contains(data, b"#Strings")
        && buffer_contains(data, b"#Blob")
}

/// `is_likely_pe_dotnet` with the failures of the reference, see `try_get_pe_type`.
pub fn try_is_likely_pe_dotnet(data: &[u8]) -> Result<bool> {
    Ok(try_is_likely_pe(data)? && is_likely_pe_dotnet(data))
}

/// Whether the input is a Windows registry hive or an export of the registry editor.
pub fn get_reg_export_type(data: &[u8]) -> Option<Fmt> {
    if sub(data, 0, 4) == b"regf" {
        return Some(Fmt::REG_HIVE);
    }
    if sub(data, 0, 31) == b"Windows Registry Editor Version" {
        return Some(Fmt::REG_TEXT);
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Text formats.

/// `Fmt::XML` or `Fmt::HTM` if the data starts like a document of that kind, or `None` if it
/// does not look like either of them.
pub fn xml_or_html(view: &[u8]) -> Option<Fmt> {
    static TAG: OnceLock<Regex> = OnceLock::new();
    let tag = regex(
        &TAG,
        br"(?x)
        ^               # at the very start of the document
        \s{0,10}        # allow for some leading white space
        <               # a tag opens
        ([?!]?          # allow for question or exclamation mark
         [-:\w]{3,64})  # the tag name
        \s{0,20}        # white space after tag name
        (/?>            # the tag may end here, or:
        |[-:\w]{3,32})  # we have an attribute.
    ",
        Flags::DOTALL,
    );
    let m = tag.search(view, 0, usize::MAX)?;
    let name = m.group(1).unwrap_or(&[]).to_ascii_lowercase();
    let end = m.group(2).unwrap_or(&[]).to_ascii_lowercase();
    if name == b"?xml" {
        return Some(Fmt::XML);
    }
    if name == b"html" || name == b"body" {
        return Some(Fmt::HTM);
    }
    if name == b"!doctype" && end == b"html" {
        return Some(Fmt::HTM);
    }
    if end.starts_with(b"xml") {
        Some(Fmt::XML)
    } else {
        Some(Fmt::HTM)
    }
}

const EML_MARKERS: [&[u8]; 9] = [
    b"\nReceived:\x20from",
    b"\nSubject:\x20",
    b"\nTo:\x20",
    b"\nFrom:\x20",
    b"\nMessage-ID:\x20",
    b"\nBcc:\x20",
    b"\nContent-Transfer-Encoding:\x20",
    b"\nContent-Type:\x20",
    b"\nReturn-Path:\x20",
];

/// Whether the input is text that holds at least two of the common headers of an email.
pub fn is_likely_eml(data: &[u8]) -> bool {
    is_likely_eml_with(data, 0x10000, false)
}

/// `is_likely_eml` with its parameters: only the first `window_size` bytes are inspected, and
/// with `text_checked` the caller vouches for the data to be text.
pub fn is_likely_eml_with(data: &[u8], window_size: usize, text_checked: bool) -> bool {
    let view = sub(data, 0, window_size);
    if !text_checked && get_text_format(view).is_none() {
        return false;
    }
    EML_MARKERS.iter().filter(|marker| buffer_contains(view, marker)).count() >= 2
}

/// Whether the input contains the markers of an encoded Visual Basic script at its start and
/// at its end.
pub fn is_likely_vbe(data: &[u8]) -> bool {
    buffer_contains(pyslice(data, 0, 64), b"#@~^") && buffer_contains(pyslice(data, -64, isize::MAX), b"==^#~@")
}

/// A fast check for whether the input looks like JSON: a sequence of valid JSON tokens that
/// starts with a brace or bracket and ends with the matching one. The nesting is not checked.
pub fn is_likely_json(data: &[u8]) -> bool {
    static JSON: OnceLock<Regex> = OnceLock::new();
    let json = JSON.get_or_init(|| {
        let tokens: [&[u8]; 6] = [
            br#""(?:[^"\\\r\n]++|\\[^\r\n])*+""#,
            br"true",
            br"false",
            br"null",
            br"[-+]?+(?:\d++(?:\.\d++)?+|\.\d++)(?:[eE][-+]?+\d++)?+",
            br"[{}\[\]:,]",
        ];
        let token = tokens.join(&b"|"[..]);
        let mut pattern = Vec::new();
        pattern.extend_from_slice(br"\s*+(?:\{(?:\s*+(?:");
        pattern.extend_from_slice(&token);
        pattern.extend_from_slice(br"))*+(?<=\})|\[(?:\s*+(?:");
        pattern.extend_from_slice(&token);
        pattern.extend_from_slice(br"))*+(?<=\]))\s*+");
        Regex::new(&pattern, Flags::NONE).expect("the pattern of the reference compiles")
    });
    json.fullmatch(data, 0, usize::MAX).is_some()
}

/// The text format of the input: an encoded script, RTF, an email, XML, HTML, a property list,
/// JSON, or plain text in one of several encodings. `None` if the input is unlikely to be text.
pub fn get_text_format(data: &[u8]) -> Option<Fmt> {
    let encoding = guess_text_encoding(data)?;
    let step = encoding.step;
    // the least significant byte of every character
    let strided: Vec<u8>;
    let view: &[u8] = if step == 1 && encoding.lsb == 0 {
        data
    } else {
        strided = text::low_bytes(data, &encoding);
        &strided
    };
    if is_likely_vbe(view) {
        return Some(Fmt::VBE);
    }
    if buffer_contains(sub(view, 0, 200), br"{\rtf") {
        return Some(Fmt::RTF);
    }
    if step == 1 && is_likely_eml_with(data, 0x10000, true) {
        return Some(Fmt::EML);
    }
    if let Some(format) = xml_or_html(view) {
        if format == Fmt::XML && buffer_contains(sub(view, 0, 500), b"<!DOCTYPE plist") {
            return Some(Fmt::PLIST);
        }
        return Some(format);
    }
    if is_likely_json(view) {
        return Some(Fmt::JSON);
    }
    Some(match step {
        1 if encoding.codec == "utf8" => Fmt::UTF08,
        1 => Fmt::ASCII,
        2 => Fmt::UTF16,
        _ => Fmt::UTF32,
    })
}

fn contiguity_error() -> Error {
    Error::Type("expected string or bytes-like object, got 'memoryview'".into())
}

/// The low bytes of the characters of a text, and whether the reference can search them: it
/// fails on the view of a text with more than one byte per character.
fn text_view(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    let encoding = guess_text_encoding(data)?;
    let view = text::low_bytes(data, &encoding);
    // An empty view is false in the reference, like no view at all. A view of a single byte is
    // contiguous whatever its stride is.
    let searchable = encoding.step == 1 || view.len() == 1;
    (!view.is_empty()).then_some((view, searchable))
}

/// Whether the input is likely an XML document. Text in UTF-16 and UTF-32 is inspected through
/// the low bytes of its characters.
pub fn is_likely_xml(data: &[u8]) -> bool {
    // PYTHON_BUGS.md: the reference raises a TypeError for text in UTF-16 and UTF-32.
    text_view(data).is_some_and(|(view, _)| xml_or_html(&view) == Some(Fmt::XML))
}

/// `is_likely_xml` with the failure of the reference: a `TypeError` for UTF-16 and UTF-32 text.
pub fn try_is_likely_xml(data: &[u8]) -> Result<bool> {
    match text_view(data) {
        Some((_, false)) => Err(contiguity_error()),
        Some((view, true)) => Ok(xml_or_html(&view) == Some(Fmt::XML)),
        None => Ok(false),
    }
}

/// Whether the input is likely an HTML document. Text in UTF-16 and UTF-32 is inspected through
/// the low bytes of its characters.
pub fn is_likely_htm(data: &[u8]) -> bool {
    // PYTHON_BUGS.md: the reference raises a TypeError for text in UTF-16 and UTF-32.
    text_view(data).is_some_and(|(view, _)| xml_or_html(&view) == Some(Fmt::HTM))
}

/// `is_likely_htm` with the failure of the reference: a `TypeError` for UTF-16 and UTF-32 text.
pub fn try_is_likely_htm(data: &[u8]) -> Result<bool> {
    match text_view(data) {
        Some((_, false)) => Err(contiguity_error()),
        Some((view, true)) => Ok(xml_or_html(&view) == Some(Fmt::HTM)),
        None => Ok(false),
    }
}

/// Whether the input is likely an Apple property list, in binary or XML format.
pub fn is_likely_plist(data: &[u8]) -> bool {
    if sub(data, 0, 6) == b"bplist" {
        return true;
    }
    // PYTHON_BUGS.md: the reference raises a TypeError for text in UTF-16 and UTF-32.
    text_view(data).is_some_and(|(view, _)| {
        xml_or_html(&view) == Some(Fmt::XML) && buffer_contains(sub(&view, 0, 500), b"<!DOCTYPE plist")
    })
}

/// `is_likely_plist` with the failure of the reference: a `TypeError` for UTF-16 and UTF-32 text.
pub fn try_is_likely_plist(data: &[u8]) -> Result<bool> {
    if sub(data, 0, 6) == b"bplist" {
        return Ok(true);
    }
    match text_view(data) {
        Some((_, false)) => Err(contiguity_error()),
        Some(_) => Ok(is_likely_plist(data)),
        None => Ok(false),
    }
}

// ---------------------------------------------------------------------------------------------
// Documents.

/// Microsoft formats: Access databases, and the compound documents of OneNote, Outlook, Word,
/// PowerPoint, Excel and the Windows installer.
pub fn get_microsoft_format(data: &[u8]) -> Option<Fmt> {
    if sub(data, 0, 19) == b"\0\x01\0\0Standard ACE DB" || sub(data, 0, 19) == b"\0\x01\0\0Standard Jet DB" {
        return Some(Fmt::MDB);
    }
    if sub(data, 0, 4) != b"\xD0\xCF\x11\xE0" {
        return None;
    }
    if sub(data, 4, 8) != b"\xA1\xB1\x1A\xE1" && sub(data, 4, 12).iter().any(|b| *b != 0) {
        return None;
    }
    fn wide(text: &str) -> Vec<u8> {
        text.bytes().flat_map(|b| [b, 0]).collect()
    }
    if buffer_contains(data, b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3") {
        return Some(Fmt::ONE);
    }
    // PYTHON_BUGS.md: the marker for `__substg1.0_` is misspelled by octal escapes in the
    // reference and holds these bytes, which the name of no stream contains.
    if buffer_contains(data, b"_\0_\0s\0u\0b\0s\0t\0g\x01\0.\0\0_\0") {
        return Some(Fmt::MSG);
    }
    for marker in ["__nameid_version", "__recip_version", "__properties_version"] {
        if buffer_contains(data, &wide(marker)) {
            return Some(Fmt::MSG);
        }
    }
    for (marker, format) in [
        ("WordDocument", Fmt::DOC),
        ("PowerPoint", Fmt::PPT),
        ("Workbook", Fmt::XLS),
        ("Book", Fmt::XLS),
        ("EncryptedPackage", Fmt::OFFICECRYPT),
    ] {
        if buffer_contains(data, &wide(marker)) {
            return Some(format);
        }
    }
    for word in [
        &b"Property"[..],
        b"ProductCode",
        b"UpgradeCode",
        b"PackageCode",
        b"InstallExecuteSequence",
        b"Component",
        b"Feature",
        b"File",
        b"Media",
    ] {
        if buffer_contains(data, word) {
            return Some(Fmt::MSI);
        }
    }
    static MSI: OnceLock<Regex> = OnceLock::new();
    if regex(&MSI, b"Msi(?:[A-Z][a-z]{2,30}){2,5}", Flags::NONE).search(data, 0, usize::MAX).is_some() {
        return Some(Fmt::MSI);
    }
    for k in (0x200..0x10000).step_by(0x200) {
        match int_le(sub(data, k, k + 4)) {
            0x00C1A5EC => return Some(Fmt::DOC),
            0x00100809 if sub(data, k + 4, k + 8) == b"\x00\x06\x05\x00" => return Some(Fmt::XLS),
            0xF01D46A0 | 0xF01E6E00 | 0x03E8000F => return Some(Fmt::PPT),
            _ => {}
        }
    }
    Some(Fmt::CFF)
}

/// The XML based office documents: DOCX, XLSX, PPTX and ODT.
pub fn get_office_xml_type(data: &[u8]) -> Option<Fmt> {
    if sub(data, 0, 2) != b"PK" {
        return None;
    }
    if buffer_contains(data, b"application/vnd.oasis.opendocument.text")
        && (buffer_contains(data, b"settings.xml") || buffer_contains(data, b"META-INF/manifest.xml"))
    {
        return Some(Fmt::ODT);
    }
    if !buffer_contains(data, b"_rels/.rels") || !buffer_contains(data, b"[Content_Types].xml") {
        return None;
    }
    for (marker, format) in [
        (&b"word/document.xml"[..], Fmt::DOCX),
        (b"xl/document.xml", Fmt::XLSX),
        (b"xl/workbook.xml", Fmt::XLSX),
        (b"xl/worksheets/", Fmt::XLSX),
        (b"ppt/presentation.xml", Fmt::PPTX),
    ] {
        if buffer_contains(data, marker) {
            return Some(format);
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Compression and archives.

/// Looks for the signatures of compression and archive formats. For most of them, a window of
/// the data behind the signature also has to have a high entropy.
pub fn get_compression_type(data: &[u8]) -> Option<Fmt> {
    get_compression_type_with(data, 0.7, 0x2000)
}

/// `get_compression_type` with its parameters: the least entropy that is required, and the
/// size of the window whose entropy is measured.
pub fn get_compression_type_with(data: &[u8], entropy_minimum: f64, entropy_look_at: usize) -> Option<Fmt> {
    const T: bool = true;
    const F: bool = false;
    let size = data.len() as isize;
    if sub(data, 0, 4) == b"\x04\0\0\0" && sub(data, 0x10, 0x18) == b"{\"files\"" {
        return Some(Fmt::ASAR);
    }
    let signatures: &[(Fmt, bool, isize, &[u8])] = &[
        (Fmt::APLIB, T, 0, b"AP32"),
        (Fmt::ACE, F, 7, b"**ACE**"),
        (Fmt::BZ2, T, 0, b"BZh"),
        (Fmt::JCALG, T, 0, b"JC"),
        (Fmt::LZMA, T, 0, b"\x5D\0\0\0"),
        (Fmt::LZMA, T, 0, b"\xFD7zXZ"),
        (Fmt::RNC, T, 0, b"RNC\x01"),
        (Fmt::RNC, T, 0, b"RNC\x02"),
        (Fmt::LZF, T, 0, b"ZV"),
        (Fmt::LZG, T, 0, b"LZG"),
        (Fmt::LZIP, T, 0, b"LZIP"),
        (Fmt::LZ4, T, 0, b"\x04\x22\x4D\x18"),
        (Fmt::LZO, F, 0, b"\x89\x4c\x5a\x4f\x00\x0d\x0a\x1a\x0a"),
        (Fmt::LZH, T, 0, b"\x1F\xA0"),
        (Fmt::LZW, T, 0, b"\x1F\x9D"),
        (Fmt::GZIP, T, 0, b"\x1F\x8B"),
        (Fmt::XZ, F, 0, b"\xFD\x37\x7A\x58\x5A\x00"),
        (Fmt::MSCF, T, 0, b"\x0A\x51\xE5\xC0"),
        (Fmt::RAR, T, 0, b"Rar!\x1A\x07"),
        (Fmt::RAR, T, 0, b"RE\x7E\x5E"),
        (Fmt::XAR, T, 0, b"xar!"),
        (Fmt::SZDD, T, 0, b"SZDD"),
        (Fmt::ZLIB0, T, 0, b"\x78\x01"),
        (Fmt::ZLIB1, T, 0, b"\x78\x5E"),
        (Fmt::ZLIB2, T, 0, b"\x78\x9C"),
        (Fmt::ZLIB3, T, 0, b"\x78\xDA"),
        (Fmt::ZLIB4, T, 0, b"\x78\x20"),
        (Fmt::ZLIB5, T, 0, b"\x78\x7D"),
        (Fmt::ZLIB6, T, 0, b"\x78\xBB"),
        (Fmt::ZLIB7, T, 0, b"\x78\xF9"),
        (Fmt::LZFSE, T, 0, b"bvx2"),
        (Fmt::ZSTD, T, 0, b"\x28\xB5\x2F\xFD"),
        (Fmt::ZIP7, T, 0, b"7z\xBC\xAF\x27\x1C"),
        (Fmt::CAB, T, 0, b"MSCF"),
        (Fmt::CHM, T, 0, b"ITSF"),
        (Fmt::CPIO, F, 0, b"070701"),
        (Fmt::CPIO, F, 0, b"070702"),
        (Fmt::CPIO, F, 0, b"070707"),
        (Fmt::ZIP, T, 0, b"PK\x03\x04"),
        (Fmt::ZIP, T, 0, b"PK\x05\x06"),
        (Fmt::ZIP, T, 0, b"PK\x07\x08"),
        (Fmt::ISO, F, 0x8001, b"CD001"),
        (Fmt::ISO, F, 0x8801, b"CD001"),
        (Fmt::ISO, F, 0x9001, b"CD001"),
        (Fmt::ISZ, T, 0, b"IsZ!"),
        (Fmt::TAR, F, 257, b"ustar"),
        (Fmt::OAR, T, 0, b"OAR"),
        (Fmt::ZPQ, T, 0, b"7kSt\xA01\x83\xD3\x8C\xB2\x28\xB0\xD3zPQ"),
        (Fmt::VMDK, T, 0, b"KDM"),
        (Fmt::VMDK, T, 0, b"# Disk Descripto"),
        (Fmt::VHD, T, 0, b"conectix"),
        (Fmt::VHD, T, 0, b"vhdxfile"),
        (Fmt::DMG, T, size - 512, b"koly"),
    ];
    // PYTHON_BUGS.md: the reference cuts the start off its view when it measures the entropy
    // and keeps looking for the remaining signatures in what is left.
    let mut view = data;
    for (format, entropy_required, offset, signature) in signatures {
        if pyslice(view, *offset, *offset + signature.len() as isize) != *signature {
            continue;
        }
        if !entropy_required || data.len() < 0x100 {
            return Some(*format);
        }
        let Some(start) = [0x1000usize, 0x400, 0x200, 0x100, 0x80, 0x40, 0x20, 0x10]
            .into_iter()
            .find(|s| view.len() >= s.saturating_add(entropy_look_at))
        else {
            return Some(*format);
        };
        view = &view[start..];
        if crate::meta::entropy(sub(view, 0, entropy_look_at)) >= entropy_minimum {
            return Some(*format);
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Images and media.

/// An image format by its signature, or `None`. A truncated icon or JPEG header is none.
pub fn get_image_format(data: &[u8]) -> Option<Fmt> {
    // PYTHON_BUGS.md: the reference raises for an icon header of less than 10 bytes and for
    // the three bytes of a JPEG signature alone.
    try_get_image_format(data).unwrap_or(None)
}

/// `get_image_format` with the failures of the reference: a `ValueError` for a truncated icon
/// header and an `IndexError` for a truncated JPEG header.
pub fn try_get_image_format(data: &[u8]) -> Result<Option<Fmt>> {
    if sub(data, 0, 4) == b"\0\0\x01\0" {
        let count = int_le(sub(data, 4, 6));
        if !(1..=100).contains(&count) {
            return Ok(None);
        }
        let fields = sub(data, 6, 10);
        if fields.len() != 4 {
            return Err(Error::Value(format!("not enough values to unpack (expected 4, got {})", fields.len())));
        }
        let (w, h, r) = (fields[0], fields[1], fields[3]);
        if r != 0 {
            return Ok(None);
        }
        let p = int_le(sub(data, 10, 12));
        let b = int_le(sub(data, 12, 14));
        let icon = w == h || p == 1 || matches!(b, 1 | 2 | 4 | 8 | 16 | 24 | 32 | 64 | 96 | 128 | 256);
        return Ok(icon.then_some(Fmt::ICO));
    }
    if sub(data, 0, 3) == b"\xFF\xD8\xFF" {
        let marker = at(data, 3)?;
        let jpeg = matches!(marker, 0xDB | 0xEE | 0xE0) || (marker == 0xE1 && sub(data, 6, 12) == b"Exif\0\0");
        return Ok(jpeg.then_some(Fmt::JPG));
    }
    if sub(data, 0, 4) == b"FORM" {
        let kinds: [&[u8]; 12] = [
            b"ILBM", b"8SVX", b"ACBM", b"ANBM", b"ANIM", b"FAXX", b"FTXT", b"SMUS", b"CMUS", b"YUVN", b"FANT", b"AIFF",
        ];
        return Ok(kinds.contains(&sub(data, 8, 12)).then_some(Fmt::IFF));
    }
    let signatures: &[(Fmt, &[u8])] = &[
        (Fmt::HIC, b"ftypheic"),
        (Fmt::GIF, b"GIF87a"),
        (Fmt::GIF, b"GIF89a"),
        (Fmt::TIF, b"\x49\x49\x2A\x00"),
        (Fmt::TIF, b"\x4D\x4D\x00\x2A"),
        (Fmt::TIF, b"\x49\x49\x2B\x00"),
        (Fmt::TIF, b"\x4D\x4D\x00\x2B"),
        (Fmt::CIN, b"\x80\x2A\x5F\xD7"),
        (Fmt::NUI, b"NURUIMG"),
        (Fmt::NUI, b"NURUPAL"),
        (Fmt::DPX, b"SDPX"),
        (Fmt::DPX, b"XPDS"),
        (Fmt::BPG, b"BPG\xFB"),
        (Fmt::EXR, b"\x76\x2F\x31\x01"),
        (Fmt::JP2, b"\x00\x00\x00\x0C\x6A\x50\x20\x20\x0D\x0A\x87\x0A"),
        (Fmt::JP2, b"\xFF\x4F\xFF\x51"),
        (Fmt::QOI, b"\x71\x6f\x69\x66"),
        (Fmt::PNG, b"\x89\x50\x4E\x47\x0D\x0A\x1A\x0A"),
        (Fmt::PSD, b"8BPS"),
        (Fmt::BMP, b"BM"),
        (Fmt::FIF, b"FLIF"),
        (Fmt::LEP, b"\xCF\x84\x01"),
        (Fmt::HDR, b"#?RADIANCE\n"),
        (Fmt::IDB, b"IDA1"),
        (Fmt::I64, b"IDA2"),
    ];
    Ok(signatures.iter().find(|(_, s)| data.starts_with(s)).map(|(f, _)| *f))
}

/// A multi-media format by its signature, or `None`.
pub fn get_media_format(data: &[u8]) -> Option<Fmt> {
    if sub(data, 0, 4) == b"RIFF" {
        return match sub(data, 8, 12) {
            b"WAVE" => Some(Fmt::WAV),
            b"AVI " => Some(Fmt::AVI),
            _ => None,
        };
    }
    let signatures: &[(Fmt, &[u8])] = &[
        (Fmt::OGG, b"OggS"),
        (Fmt::MP3, b"\xFF\xFB"),
        (Fmt::MP3, b"\xFF\xF3"),
        (Fmt::MP3, b"\xFF\xF2"),
        (Fmt::MP3, b"ID3"),
        (Fmt::M3U, b"#EXTM3U"),
        (Fmt::MPG, b"\0\0\x01\xBA"),
        (Fmt::MPG, b"\0\0\x01\xB3"),
        (Fmt::FLC, b"fLaC"),
        (Fmt::MID, b"MThd"),
        (Fmt::MKV, b"\x1A\x45\xDF\xA3"),
        (Fmt::SWF, b"CWS"),
        (Fmt::SWF, b"FWS"),
        (Fmt::SWF, b"ZWS"),
        (Fmt::SIL, b"#!SILK\n"),
    ];
    if let Some((format, _)) = signatures.iter().find(|(_, s)| data.starts_with(s)) {
        return Some(*format);
    }
    if matches!(sub(data, 4, 12), b"ftypisom" | b"ftypMSNV") {
        return Some(Fmt::MPG);
    }
    if sub(data, 4, 10) == b"ftypM4" {
        return Some(Fmt::MP4);
    }
    if data.len() < 0x1000 {
        return None;
    }
    let stop = data.len().min(0x10000);
    if (0..stop).step_by(188).all(|i| data[i] == 0x47) {
        // PYTHON_BUGS.md: the byte before the first packet is the last byte of the buffer.
        let before = |i: usize| data[if i == 0 { data.len() - 1 } else { i - 1 }];
        if (0..stop).step_by(188).any(|i| before(i) != 0x47) {
            return Some(Fmt::MPG);
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Other binary formats.

/// Known serialization formats: binary property lists, Java and .NET serialized objects. The
/// prefix of a .NET stream without the record type that follows it is none.
pub fn get_serialization_format(data: &[u8]) -> Option<Fmt> {
    // PYTHON_BUGS.md: the reference raises an IndexError for the 17 byte prefix alone.
    try_get_serialization_format(data).unwrap_or(None)
}

/// `get_serialization_format` with the failure of the reference: an `IndexError` when the
/// data ends behind the prefix of a .NET stream.
pub fn try_get_serialization_format(data: &[u8]) -> Result<Option<Fmt>> {
    if sub(data, 0, 6) == b"bplist" {
        return Ok(Some(Fmt::PLIST));
    }
    if sub(data, 0, 4) == b"\xAC\xED\x00\x05" {
        return Ok(Some(Fmt::S_JAV));
    }
    if sub(data, 0, 17) == b"\0\x01\0\0\0\xFF\xFF\xFF\xFF\x01\0\0\0\0\0\0\0" {
        let kind = at(data, 17)?;
        if kind < 18 || (0x14..0x17).contains(&kind) {
            return Ok(Some(Fmt::S_DOT));
        }
    }
    Ok(None)
}

/// Whether the input is a known antivirus quarantine format.
pub fn get_quarantine_format(data: &[u8]) -> Option<Fmt> {
    if data.len() < 8 {
        return None;
    }
    let prefixes: &[(Fmt, &[u8])] = &[
        (Fmt::QV3B, b"AhnLab Inc. 2006"),
        (Fmt::QAVAST, b"-chest- "),
        (Fmt::QAVIRA, b"AntiVir Qua"),
        (Fmt::QCMC, b"CMC Quarantined Malware"),
        (Fmt::QFORTI, b"QUARF"),
        (Fmt::QVSBX, b"\xA9\xAC\xBD\xA7"),
        (Fmt::QKLQ, b"KLQB"),
        (Fmt::QFPROT, b"KSS"),
        (Fmt::QMSDEF, b"\xD3\x45"),
        (Fmt::QMSDEF, b"\x0B\xAD"),
    ];
    prefixes.iter().find(|(_, p)| data.starts_with(p)).map(|(f, _)| *f)
}

/// The source of `PycMagicPattern`: the magic numbers of all versions of Python bytecode.
pub const PYC_MAGIC_PATTERN: &[u8] = br"(?x)
   [\x02\x03]\x99\x99\x00
  |(?:
  | \xca\xfe
  | \x89\x2e
  | \x04\x17
  | \x99\x4e
  | \xfc\xc4
  | \x87\xc6
  | \x65\x34
  | \x31\x61
  | \x2a\xeb
  | \x2d\xed
  |[\x3b\x45\x59\x63\x6d\x77\x81\x8b\x8c\x95\x9f\xa9\xb3\xb7\xc7\xd1\xdb\xe5\xef\xf9]\xf2
  |[\x03\x0a]\xf3
  | \x61\x0a
  |[\xb8\xc2\xcc\xd6\xe0\xea\xf4\xf5\xff]\x0b
  |[\x09\x13\x1d\x1f\x27\x3b\x45\x4f\x58\x62\x6c\x73\x76\x80\x94\x8a\x9e\xb2\xbc\xc6\xd0\xda\xe4\xee\xf8]\x0c
  |[\x02\x0c\x16\x17\x20\x21\x2a-\x2d\x2f-\x33\x3e-\x42\x48\x49\x52-\x55\x5c-\x61\x66-\x6f\x7a-\xa7\xac-\xcb\xde-\xf3]\x0d
  |[\x10-\x18\x1a\x1b\x1d-\x29\x2b\x47]\x0e
  |[\x30\x40\x70\xa0\xc0\xe0\xf0]\x00
  |[\x00\x40\x50\x80\xa0]\x01
  | \x61\x32
  | \x61\x31
  | \x9e\x52
  |[\x20\x2a]\x53
  | \xf3\x03
  | \x7a\x56
  ) \x0D\x0A
";

/// `PycMagicPattern` of the reference as a compiled regular expression, for the units that
/// search for the magic numbers of Python bytecode.
pub fn pyc_magic_pattern() -> &'static Regex {
    static PYC: OnceLock<Regex> = OnceLock::new();
    regex(&PYC, PYC_MAGIC_PATTERN, Flags::NONE)
}

/// Whether the four bytes are the magic number of a version of Python bytecode:
/// `PycMagicPattern.fullmatch`.
pub fn is_pyc_magic(magic: &[u8]) -> bool {
    pyc_magic_pattern().fullmatch(magic, 0, usize::MAX).is_some()
}

/// Various other binary formats: Python bytecode, PDF, compiled scripts, packet captures,
/// databases, event logs and more.
pub fn get_misc_binary_formats(data: &[u8]) -> Option<Fmt> {
    if data.len() >= 0x30 && is_pyc_magic(&data[..4]) && [8usize, 12, 16].iter().any(|k| data[*k] & 0x7F == 0x63) {
        return Some(Fmt::PYC);
    }
    let signatures: &[(Fmt, &[u8])] = &[
        (Fmt::PDF, b"%PDF-"),
        (Fmt::A3X, b"\xA3\x48\x4B\xBE\x98\x6C\x4A\xA9\x99\x4C\x53\x0A\x86\xD6\x48\x7D\x41\x55\x33\x21"),
        (Fmt::CHM, b"ITSF"),
        (Fmt::DSS, b"\0\0\0\x01Bud1"),
        (Fmt::DJV, b"AT&TFORM"),
        (Fmt::DEX, b"dex\n035\0"),
        (Fmt::IFPS, b"IFPS"),
        (Fmt::JAVA, b"\xCA\xFE\xBA\xBE"),
        (Fmt::WASM, b"\0asm"),
        (Fmt::LUAC, b"\x1BLua"),
        (Fmt::LNK, b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0F"),
        (Fmt::DMP, b"MDMP"),
        (Fmt::PCAP, b"\xD4\xC3\xB2\xA1"),
        (Fmt::PCAP, b"\xA1\xB2\xC3\xD4"),
        (Fmt::PCAP, b"\x4D\x3C\xB2\xA1"),
        (Fmt::PCAP, b"\xA1\xB2\x3C\x4D"),
        (Fmt::PCAPNG, b"\n\r\n\r"),
        (Fmt::SSP, b"SMSNF200"),
        (Fmt::SQLITE, b"SQLite format 3\0"),
        (Fmt::PPK, b"PuTTY-User-Key-File-"),
        (Fmt::WIM, b"MSWIM\0\0\0\xD0\0\0\0\0"),
        (Fmt::EVT, b"LfLe"),
        (Fmt::EVTX, b"ElfFile"),
    ];
    signatures.iter().find(|(_, s)| data.starts_with(s)).map(|(f, _)| *f)
}

// ---------------------------------------------------------------------------------------------
// The combined check.

/// Whether the input adheres to a known file format, and which one; `None` for a blob without
/// a known structure. The checks run in the order of the reference: executables, registry
/// files, Microsoft documents, office documents, compression and archives, images, media,
/// serialization, quarantine files, other binary formats, and text at last.
pub fn get_structured_data_type(data: &[u8]) -> Option<Fmt> {
    // PYTHON_BUGS.md: the reference raises where a check fails on a truncated header; here
    // such a check finds nothing and the remaining checks run.
    get_pe_type(data)
        .or_else(|| get_elf_type(data))
        .or_else(|| get_macho_type(data))
        .or_else(|| get_reg_export_type(data))
        .or_else(|| get_microsoft_format(data))
        .or_else(|| get_office_xml_type(data))
        .or_else(|| get_compression_type(data))
        .or_else(|| get_image_format(data))
        .or_else(|| get_media_format(data))
        .or_else(|| get_serialization_format(data))
        .or_else(|| get_quarantine_format(data))
        .or_else(|| get_misc_binary_formats(data))
        .or_else(|| get_text_format(data))
}

/// `get_structured_data_type` with the failures of the reference: the error of the first check
/// that fails on a truncated header, see `try_get_pe_type`, `try_get_image_format` and
/// `try_get_serialization_format`.
pub fn try_get_structured_data_type(data: &[u8]) -> Result<Option<Fmt>> {
    if let Some(t) = try_get_pe_type(data)? {
        return Ok(Some(t));
    }
    if let Some(t) = get_elf_type(data)
        .or_else(|| get_macho_type(data))
        .or_else(|| get_reg_export_type(data))
        .or_else(|| get_microsoft_format(data))
        .or_else(|| get_office_xml_type(data))
        .or_else(|| get_compression_type(data))
    {
        return Ok(Some(t));
    }
    if let Some(t) = try_get_image_format(data)? {
        return Ok(Some(t));
    }
    if let Some(t) = get_media_format(data) {
        return Ok(Some(t));
    }
    if let Some(t) = try_get_serialization_format(data)? {
        return Ok(Some(t));
    }
    Ok(get_quarantine_format(data).or_else(|| get_misc_binary_formats(data)).or_else(|| get_text_format(data)))
}

/// Whether the input is likely a Windows installer database.
pub fn is_likely_msi(data: &[u8]) -> bool {
    get_microsoft_format(data) == Some(Fmt::MSI)
}

/// Whether the input is likely a plain-text or Outlook email document.
pub fn is_likely_email(data: &[u8]) -> bool {
    is_likely_eml(data) || get_microsoft_format(data) == Some(Fmt::MSG)
}

/// Whether the input is likely a Word or OpenDocument text document.
pub fn is_likely_doc(data: &[u8]) -> bool {
    get_microsoft_format(data) == Some(Fmt::DOC) || matches!(get_office_xml_type(data), Some(Fmt::DOCX | Fmt::ODT))
}
