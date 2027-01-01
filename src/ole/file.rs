//! Port of `refinery.lib.ole.file`: OLE compound files and property sets.
#![cfg(any(not(office_only), office_olefile))]
//!
//! The Python class works on node objects that point at each other; here a directory entry is
//! addressed by its stream id (`sid`, an index into `OleFile::entries`), and the entries of a
//! `VirtualOleFile` by an index into its arena. `OleFileLike` is the interface that both
//! readers share (`OleFileLike = OleFile | VirtualOleFile` in Python).
//!
//! What the reference does with broken files is kept, including the cases where it fails with
//! an exception that is not an `OleFileError` (see `OleError`).

use std::cell::OnceCell;
use std::collections::HashSet;
use std::fmt;

use indexmap::IndexMap;

pub const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
pub const MINIMAL_OLEFILE_SIZE: usize = 1536;

pub const MAXREGSECT: u32 = 0xFFFF_FFFA;
pub const DIFSECT: u32 = 0xFFFF_FFFC;
pub const FATSECT: u32 = 0xFFFF_FFFD;
pub const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
pub const FREESECT: u32 = 0xFFFF_FFFF;

pub const MAXREGSID: u32 = 0xFFFF_FFFA;
pub const NOSTREAM: u32 = 0xFFFF_FFFF;

/// The storage types of a directory entry. The entry type of a file is a raw byte and may be
/// any value, so these are constants rather than an enumeration.
#[allow(clippy::upper_case_acronyms)]
pub struct STGTY;

impl STGTY {
    pub const EMPTY: u8 = 0;
    pub const STORAGE: u8 = 1;
    pub const STREAM: u8 = 2;
    pub const LOCKBYTES: u8 = 3;
    pub const PROPERTY: u8 = 4;
    pub const ROOT: u8 = 5;
}

pub const VT_EMPTY: u32 = 0;
pub const VT_NULL: u32 = 1;
pub const VT_I2: u32 = 2;
pub const VT_I4: u32 = 3;
pub const VT_R4: u32 = 4;
pub const VT_R8: u32 = 5;
pub const VT_CY: u32 = 6;
pub const VT_DATE: u32 = 7;
pub const VT_BSTR: u32 = 8;
pub const VT_DISPATCH: u32 = 9;
pub const VT_ERROR: u32 = 10;
pub const VT_BOOL: u32 = 11;
pub const VT_VARIANT: u32 = 12;
pub const VT_UNKNOWN: u32 = 13;
pub const VT_DECIMAL: u32 = 14;
pub const VT_I1: u32 = 16;
pub const VT_UI1: u32 = 17;
pub const VT_UI2: u32 = 18;
pub const VT_UI4: u32 = 19;
pub const VT_I8: u32 = 20;
pub const VT_UI8: u32 = 21;
pub const VT_INT: u32 = 22;
pub const VT_UINT: u32 = 23;
pub const VT_VOID: u32 = 24;
pub const VT_HRESULT: u32 = 25;
pub const VT_PTR: u32 = 26;
pub const VT_SAFEARRAY: u32 = 27;
pub const VT_CARRAY: u32 = 28;
pub const VT_USERDEFINED: u32 = 29;
pub const VT_LPSTR: u32 = 30;
pub const VT_LPWSTR: u32 = 31;
pub const VT_FILETIME: u32 = 64;
pub const VT_BLOB: u32 = 65;
pub const VT_STREAM: u32 = 66;
pub const VT_STORAGE: u32 = 67;
pub const VT_STREAMED_OBJECT: u32 = 68;
pub const VT_STORED_OBJECT: u32 = 69;
pub const VT_BLOB_OBJECT: u32 = 70;
pub const VT_CF: u32 = 71;
pub const VT_CLSID: u32 = 72;
pub const VT_VECTOR: u32 = 0x1000;

/// A sector size that no file reaches; it stands for `1 << shift` with a shift of 62 or more,
/// which Python computes as a big integer.
const HUGE: u64 = 1 << 62;

/// What the reference raises while it reads a compound file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OleError {
    /// `NotOleFileError`: the data is too small or has no compound file magic.
    NotOle(String),
    /// `OleFileError`
    Ole(String),
    /// `EOFError`: a FAT or DIFAT sector is outside of the file.
    Eof(String),
    /// `IndexError`: the directory is empty (the reference does not check for it).
    Index(String),
    /// `struct.error`: a DIFAT sector of a file whose sector size is below four bytes.
    Struct(String),
    /// `ValueError`: `write_stream` along a chain that leaves the file.
    Value(String),
}

impl OleError {
    pub fn message(&self) -> &str {
        match self {
            OleError::NotOle(m)
            | OleError::Ole(m)
            | OleError::Eof(m)
            | OleError::Index(m)
            | OleError::Struct(m)
            | OleError::Value(m) => m,
        }
    }

    /// Whether Python's `except OleFileError` catches this error.
    pub fn is_ole_file_error(&self) -> bool {
        matches!(self, OleError::NotOle(_) | OleError::Ole(_))
    }
}

impl fmt::Display for OleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for OleError {}

impl From<OleError> for crate::Error {
    fn from(e: OleError) -> crate::Error {
        match e {
            OleError::NotOle(m) | OleError::Ole(m) => crate::Error::Io(m),
            OleError::Eof(m) | OleError::Struct(m) | OleError::Value(m) => crate::Error::Value(m),
            OleError::Index(m) => crate::Error::Index(m),
        }
    }
}

pub type OleResult<T> = std::result::Result<T, OleError>;

/// `repr` of a Python string, for the messages of the reference.
fn repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7F => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// The string form of a class id: empty for sixteen zero bytes (`_clsid`).
pub fn clsid(data: &[u8]) -> String {
    if data.len() != 16 || data.iter().all(|&b| b == 0) {
        return String::new();
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        data[3], data[2], data[1], data[0], data[5], data[4], data[7], data[6], data[8], data[9], data[10], data[11],
        data[12], data[13], data[14], data[15]
    )
}

pub fn is_ole_file(data: &[u8]) -> bool {
    data.len() >= 8 && data[..8] == MAGIC
}

fn u16_at(data: &[u8], offset: usize) -> u32 {
    u16::from_le_bytes([data[offset], data[offset + 1]]) as u32
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(b)
}

/// `codecs.decode(data, 'utf-16-le', errors='replace')`
pub fn decode_utf16le_replace(data: &[u8]) -> String {
    crate::ole::text::utf16le(data)
}

/// A point in time as `refinery.lib.dt.filetime` returns it: a `datetime` in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OleDateTime {
    pub year: u32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub microsecond: u32,
}

impl OleDateTime {
    /// `datetime.isoformat(sep)`, time zone included.
    pub fn isoformat(&self, sep: char) -> String {
        let mut out = format!(
            "{:04}-{:02}-{:02}{}{:02}:{:02}:{:02}",
            self.year, self.month, self.day, sep, self.hour, self.minute, self.second
        );
        if self.microsecond != 0 {
            out.push_str(&format!(".{:06}", self.microsecond));
        }
        out.push_str("+00:00");
        out
    }

    /// Seconds since 1970-01-01 (`datetime.timestamp()` without the fraction).
    pub fn timestamp(&self) -> i64 {
        let y = self.year as i64 - (self.month <= 2) as i64;
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let m = self.month as i64;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + self.day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        days * 86400 + self.hour as i64 * 3600 + self.minute as i64 * 60 + self.second as i64
    }
}

impl fmt::Display for OleDateTime {
    /// `str(datetime)`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.isoformat(' '))
    }
}

/// `refinery.lib.dt.filetime`: a Windows `FILETIME` as a time in UTC. Zero and every value
/// that a `datetime` cannot represent (after the year 9999) give `None`.
pub fn filetime(value: u64) -> Option<OleDateTime> {
    if value == 0 {
        return None;
    }
    let micros = value / 10;
    let days = (micros / 86_400_000_000) as i64;
    let rest = micros % 86_400_000_000;
    // 1601-01-01 is day -134774 of the Unix epoch.
    let z = days - 134774 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + (month <= 2) as i64;
    if year > 9999 {
        return None;
    }
    let seconds = rest / 1_000_000;
    Some(OleDateTime {
        year: year as u32,
        month: month as u32,
        day: day as u32,
        hour: (seconds / 3600) as u32,
        minute: (seconds / 60 % 60) as u32,
        second: (seconds % 60) as u32,
        microsecond: (rest % 1_000_000) as u32,
    })
}

/// A single 128-byte directory entry.
#[derive(Debug, Clone)]
pub struct DirectoryEntry {
    pub sid: usize,
    pub name: String,
    pub entry_type: u8,
    pub color: u8,
    pub sid_left: u32,
    pub sid_right: u32,
    pub sid_child: u32,
    pub clsid: [u8; 16],
    pub user_flags: u32,
    pub create_time: u64,
    pub modify_time: u64,
    pub start: u32,
    pub size: u64,
    pub is_minifat: bool,
    /// The stream ids of the children, sorted by lower-case name.
    pub kids: Vec<usize>,
    pub used: bool,
    /// The stream id of the storage that lists this entry as a child.
    pub parent: Option<usize>,
}

impl DirectoryEntry {
    fn new(sid: usize, entry: &[u8], sector_size: u64, mini_stream_cutoff: u32) -> DirectoryEntry {
        let mut name_length = u16_at(entry, 64) as usize;
        let entry_type = entry[66];
        if name_length > 64 {
            name_length = 64;
        }
        let mut name_bytes = &entry[..name_length];
        if name_bytes.len() >= 2 && name_bytes[name_bytes.len() - 2..] == [0, 0] {
            name_bytes = &name_bytes[..name_bytes.len() - 2];
        }
        let size_low = u32_at(entry, 120) as u64;
        let size_high = u32_at(entry, 124) as u64;
        let size = if sector_size == 512 { size_low } else { size_low + (size_high << 32) };
        let mut clsid = [0u8; 16];
        clsid.copy_from_slice(&entry[80..96]);
        DirectoryEntry {
            sid,
            name: decode_utf16le_replace(name_bytes),
            entry_type,
            color: entry[67],
            sid_left: u32_at(entry, 68),
            sid_right: u32_at(entry, 72),
            sid_child: u32_at(entry, 76),
            clsid,
            user_flags: u32_at(entry, 96),
            create_time: u64_at(entry, 100),
            modify_time: u64_at(entry, 108),
            start: u32_at(entry, 116),
            size,
            is_minifat: matches!(entry_type, STGTY::STREAM | STGTY::LOCKBYTES | STGTY::PROPERTY)
                && size < mini_stream_cutoff as u64,
            kids: Vec::new(),
            used: false,
            parent: None,
        }
    }

    pub fn clsid_str(&self) -> String {
        clsid(&self.clsid)
    }
}

fn build_storage_tree(entries: &mut [Option<DirectoryEntry>], root: usize) {
    entries[root].as_mut().unwrap().used = true;
    let mut pending = vec![root];
    while let Some(storage) = pending.pop() {
        let sid_child = entries[storage].as_ref().unwrap().sid_child;
        if sid_child != NOSTREAM && (sid_child as usize) < entries.len() && entries[sid_child as usize].is_some() {
            walk_tree(entries, storage, sid_child as usize);
            let mut kids = std::mem::take(&mut entries[storage].as_mut().unwrap().kids);
            kids.sort_by_cached_key(|&k| entries[k].as_ref().unwrap().name.to_lowercase());
            entries[storage].as_mut().unwrap().kids = kids;
        }
        for &kid in &entries[storage].as_ref().unwrap().kids {
            if matches!(entries[kid].as_ref().unwrap().entry_type, STGTY::STORAGE | STGTY::ROOT) {
                pending.push(kid);
            }
        }
    }
}

fn walk_tree(entries: &mut [Option<DirectoryEntry>], storage: usize, node: usize) {
    let count = entries.len();
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        let Some(entry) = entries[current].as_mut() else { continue };
        if entry.used {
            continue;
        }
        entry.used = true;
        entry.parent = Some(storage);
        let (left, right) = (entry.sid_left, entry.sid_right);
        entries[storage].as_mut().unwrap().kids.push(current);
        for sid in [left, right] {
            if sid != NOSTREAM && (sid as usize) < count {
                stack.push(sid as usize);
            }
        }
    }
}

/// The key by which the compound file format orders the names of siblings: a shorter name comes
/// first, and names of equal length are compared in upper case.
fn ordinal(name: &str) -> (usize, String) {
    let mut upper = String::with_capacity(name.len());
    for c in name.chars() {
        let mut up = c.to_uppercase();
        match (up.next(), up.next()) {
            (Some(u), None) => upper.push(u),
            _ => upper.push(c),
        }
    }
    (name.encode_utf16().count() * 2, upper)
}

/// `re.split(r'[\\/]+', path)`
fn split_path(path: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut chars = path.char_indices().peekable();
    while let Some((k, c)) = chars.next() {
        if c == '\\' || c == '/' {
            parts.push(&path[start..k]);
            let mut end = k + 1;
            while let Some(&(j, d)) = chars.peek() {
                if d == '\\' || d == '/' {
                    end = j + 1;
                    chars.next();
                } else {
                    break;
                }
            }
            start = end;
        }
    }
    parts.push(&path[start..]);
    parts
}

/// `1 << shift`, where a shift of 62 or more gives `HUGE`.
fn shift_size(shift: u32) -> u64 {
    if shift >= 62 {
        HUGE
    } else {
        1u64 << shift
    }
}

/// `math.ceil(size / (1 << shift))` with Python's correctly rounded true division: for a very
/// large shift the quotient underflows to zero and no sector is read.
fn chain_length(size: u64, shift: u32) -> u64 {
    if shift < 62 {
        return (size as f64 / (1u64 << shift) as f64).ceil() as u64;
    }
    if shift >= 1139 {
        return 0;
    }
    let mut value = size as f64;
    let mut rest = shift;
    while rest > 0 {
        let step = rest.min(100);
        value *= 2f64.powi(-(step as i32));
        rest -= step;
    }
    value.ceil() as u64
}

/// `_read_chain`: `declared_size` is `None` for the Python value `-1` (read `max_sectors`).
fn read_chain(
    fp: &[u8],
    fat: &[u32],
    start_sector: u32,
    sector_shift: u32,
    sector_offset: u64,
    declared_size: Option<u64>,
    max_sectors: i64,
) -> Vec<u8> {
    let sector_size = shift_size(sector_shift);
    let nb_sectors: u64 = match declared_size {
        Some(0) => return Vec::new(),
        Some(size) => chain_length(size, sector_shift),
        None => max_sectors.max(0) as u64,
    };
    let mut result = Vec::new();
    let mut sect = start_sector;
    let mut visited: HashSet<u32> = HashSet::new();
    let mut count = 0u64;
    while count < nb_sectors {
        count += 1;
        if sect > MAXREGSECT {
            break;
        }
        if !visited.insert(sect) {
            break;
        }
        let offset = sector_offset as u128 + sect as u128 * sector_size as u128;
        if offset < fp.len() as u128 {
            let offset = offset as usize;
            let end = (offset as u128 + sector_size as u128).min(fp.len() as u128) as usize;
            result.extend_from_slice(&fp[offset..end]);
        }
        if sect as usize >= fat.len() {
            break;
        }
        sect = fat[sect as usize];
        if sect == ENDOFCHAIN || sect == FREESECT {
            break;
        }
    }
    if let Some(size) = declared_size {
        if result.len() as u64 > size {
            result.truncate(size as usize);
        }
    }
    result
}

pub const SUMMARY_ATTRIBS: [&str; 19] = [
    "codepage",
    "title",
    "subject",
    "author",
    "keywords",
    "comments",
    "template",
    "last_saved_by",
    "revision_number",
    "total_edit_time",
    "last_printed",
    "create_time",
    "last_saved_time",
    "num_pages",
    "num_words",
    "num_chars",
    "thumbnail",
    "creating_application",
    "security",
];

pub const DOCSUM_ATTRIBS: [&str; 28] = [
    "codepage_doc",
    "category",
    "presentation_target",
    "bytes",
    "lines",
    "paragraphs",
    "slides",
    "notes",
    "hidden_slides",
    "mm_clips",
    "scale_crop",
    "heading_pairs",
    "titles_of_parts",
    "manager",
    "company",
    "links_dirty",
    "chars_with_spaces",
    "unused",
    "shared_doc",
    "link_base",
    "hlinks",
    "hlinks_changed",
    "version",
    "dig_sig",
    "content_type",
    "content_status",
    "language",
    "doc_version",
];

/// The value of a property of a property set, as Python has it.
#[derive(Debug, Clone, PartialEq)]
pub enum PropValue {
    /// `int`
    Int(i128),
    /// `float` (a `VT_R4` is the single precision value widened to a double, as `struct` does)
    Float(f64),
    /// `bool`
    Bool(bool),
    /// `str`
    Str(String),
    /// `datetime`: a converted `VT_FILETIME`
    Time(OleDateTime),
    /// `memoryview`: `VT_BLOB` and `VT_CF`
    Blob(Vec<u8>),
    /// `list`; an element that could not be read is `None`
    List(Vec<Option<PropValue>>),
}

/// Python's `str.isspace` for one character.
fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `_clean_property`
pub fn clean_property(value: &PropValue) -> Option<PropValue> {
    match value {
        PropValue::Str(s) => {
            let s = s.trim_matches('\0').trim_matches(py_isspace);
            if s.is_empty() {
                None
            } else {
                Some(PropValue::Str(s.to_string()))
            }
        }
        PropValue::List(items) => {
            let items: Vec<Option<PropValue>> =
                items.iter().filter_map(|i| i.as_ref().and_then(clean_property)).map(Some).collect();
            if items.is_empty() {
                None
            } else {
                Some(PropValue::List(items))
            }
        }
        other => Some(other.clone()),
    }
}

/// The standard metadata of the streams `\x05SummaryInformation` and
/// `\x05DocumentSummaryInformation`.
#[derive(Debug, Clone, Default)]
pub struct OleMetadata {
    /// Attribute name and value of every attribute that is not `None`, in the order of
    /// `SUMMARY_ATTRIBS` followed by `DOCSUM_ATTRIBS`.
    pub attributes: Vec<(&'static str, PropValue)>,
}

impl OleMetadata {
    fn parse(ole: &OleFile) -> OleMetadata {
        let mut attributes = Vec::new();
        let sets: [(&str, &[&'static str], &[u32]); 2] = [
            ("\x05SummaryInformation", &SUMMARY_ATTRIBS, &[10]),
            ("\x05DocumentSummaryInformation", &DOCSUM_ATTRIBS, &[]),
        ];
        for (stream_name, attribs, no_conversion) in sets {
            if !ole.exists(stream_name) {
                continue;
            }
            let Ok(props) = ole.getproperties(stream_name, true, no_conversion) else { continue };
            for (k, name) in attribs.iter().enumerate() {
                if let Some(value) = props.get(&(k as u32 + 1)) {
                    attributes.push((*name, value.clone()));
                }
            }
        }
        OleMetadata { attributes }
    }

    /// The value of an attribute; `None` where Python has `None`.
    pub fn get(&self, name: &str) -> Option<&PropValue> {
        self.attributes.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    /// `OleMetadata.dump()`: the cleaned attributes that are not `None`.
    pub fn dump(&self) -> Vec<(&'static str, PropValue)> {
        self.attributes.iter().filter_map(|(n, v)| clean_property(v).map(|v| (*n, v))).collect()
    }
}

/// The interface that `OleFile` and `VirtualOleFile` share. An entry is identified by an id
/// that is only meaningful for the reader that returned it.
pub trait OleFileLike {
    /// The entry of the root storage.
    fn root(&self) -> usize;
    fn entry_name(&self, entry: usize) -> &str;
    fn entry_type(&self, entry: usize) -> u8;
    /// The children of a storage in the order in which Python iterates `entry.kids`.
    fn entry_kids(&self, entry: usize) -> Vec<usize>;
    /// The entry at the given path below the given storage, or below the root storage.
    fn find(&self, path: &str, storage: Option<usize>) -> Option<usize>;
    /// Opens the stream of an entry as listed by `walk`.
    fn openentry(&self, entry: usize) -> OleResult<Vec<u8>>;

    /// Path and entry of every stream and, if requested, every storage.
    fn walk(&self, streams: bool, storages: bool) -> Vec<(Vec<String>, usize)> {
        fn recurse<T: OleFileLike + ?Sized>(
            ole: &T,
            node: usize,
            path: &[String],
            result: &mut Vec<(Vec<String>, usize)>,
            streams: bool,
            storages: bool,
        ) {
            for kid in ole.entry_kids(node) {
                let mut current: Vec<String> = path.to_vec();
                current.push(ole.entry_name(kid).to_string());
                let kind = ole.entry_type(kid);
                if kind == STGTY::STREAM {
                    if streams {
                        result.push((current, kid));
                    }
                } else if kind == STGTY::STORAGE || kind == STGTY::ROOT {
                    if storages {
                        result.push((current.clone(), kid));
                    }
                    recurse(ole, kid, &current, result, streams, storages);
                }
            }
        }
        let mut result = Vec::new();
        recurse(self, self.root(), &[], &mut result, streams, storages);
        result
    }

    fn listdir(&self, streams: bool, storages: bool) -> Vec<Vec<String>> {
        self.walk(streams, storages).into_iter().map(|(path, _)| path).collect()
    }

    fn openstream(&self, filename: &str) -> OleResult<Vec<u8>> {
        let Some(entry) = self.find(filename, None) else {
            return Err(OleError::Ole(format!("Stream not found: {}", repr(filename))));
        };
        if self.entry_type(entry) != STGTY::STREAM {
            return Err(OleError::Ole(format!("Not a stream: {}", repr(filename))));
        }
        self.openentry(entry)
    }

    fn exists(&self, filename: &str) -> bool {
        self.find(filename, None).is_some()
    }

    fn get_type(&self, path: &str) -> u8 {
        self.find(path, None).map_or(STGTY::EMPTY, |e| self.entry_type(e))
    }
}

/// Parser for OLE2 compound binary files with in-place stream writing support.
#[derive(Debug, Clone)]
pub struct OleFile {
    data: Vec<u8>,
    pub header_clsid: [u8; 16],
    pub minor_version: u16,
    pub dll_version: u16,
    /// `1 << shift`; a value that Python computes with a shift of 62 or more is `1 << 62`.
    pub sector_size: u64,
    pub mini_sector_size: u64,
    /// The sector shifts of the header (`sector_size == 1 << sector_shift` below 62).
    pub sector_shift: u32,
    pub mini_sector_shift: u32,
    pub num_dir_sectors: u32,
    pub num_fat_sectors: u32,
    pub first_dir_sector: u32,
    pub transaction_sig: u32,
    pub mini_stream_cutoff: u32,
    pub first_mini_fat_sector: u32,
    pub num_mini_fat_sectors: u32,
    pub first_difat_sector: u32,
    pub num_difat_sectors: u32,
    initial_difat: Vec<u32>,
    nb_sect: i64,
    fat: Vec<u32>,
    entries: Vec<Option<DirectoryEntry>>,
    /// The mini FAT and the mini stream, loaded when the first small stream is opened.
    mini: OnceCell<(Vec<u32>, Vec<u8>)>,
}

impl OleFile {
    /// Parses a compound file. The data is copied; `write_stream` changes the copy, which
    /// `data` and `into_data` return.
    pub fn new(data: &[u8]) -> OleResult<OleFile> {
        OleFile::from_vec(data.to_vec())
    }

    pub fn from_vec(data: Vec<u8>) -> OleResult<OleFile> {
        if data.len() < MINIMAL_OLEFILE_SIZE {
            return Err(OleError::NotOle("Data too small to be an OLE2 file.".into()));
        }
        if data[..8] != MAGIC {
            return Err(OleError::NotOle("Not an OLE2 file (invalid magic bytes).".into()));
        }
        let shift = shift_size;
        let dll_version = u16_at(&data, 26) as u16;
        let sector_size = shift(u16_at(&data, 30));
        let nb_sect = if sector_size > data.len() as u64 {
            -1
        } else {
            ((data.len() as u64 - sector_size) / sector_size) as i64
        };
        let mut header_clsid = [0u8; 16];
        header_clsid.copy_from_slice(&data[8..24]);
        let mut ole = OleFile {
            header_clsid,
            minor_version: u16_at(&data, 24) as u16,
            dll_version,
            sector_size,
            mini_sector_size: shift(u16_at(&data, 32)),
            sector_shift: u16_at(&data, 30),
            mini_sector_shift: u16_at(&data, 32),
            num_dir_sectors: if dll_version == 4 { u32_at(&data, 40) } else { 0 },
            num_fat_sectors: u32_at(&data, 44),
            first_dir_sector: u32_at(&data, 48),
            transaction_sig: u32_at(&data, 52),
            mini_stream_cutoff: u32_at(&data, 56),
            first_mini_fat_sector: u32_at(&data, 60),
            num_mini_fat_sectors: u32_at(&data, 64),
            first_difat_sector: u32_at(&data, 68),
            num_difat_sectors: u32_at(&data, 72),
            initial_difat: (0..109).map(|k| u32_at(&data, 76 + 4 * k)).collect(),
            nb_sect,
            fat: Vec::new(),
            entries: Vec::new(),
            mini: OnceCell::new(),
            data,
        };
        ole.load_fat()?;
        ole.load_directory()?;
        Ok(ole)
    }

    /// The file contents, including what `write_stream` changed.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    fn getsect(&self, sect: u32) -> OleResult<Vec<u8>> {
        let size = self.sector_size as u128;
        let offset = size * (sect as u128 + 1);
        let len = self.data.len() as u128;
        if offset >= len {
            return Err(OleError::Eof(format!(
                "Attempting to read sector at {:#x}, which is out of bound.",
                offset
            )));
        }
        let end = offset + size;
        let mut out = self.data[offset as usize..end.min(len) as usize].to_vec();
        out.resize(size as usize, 0);
        Ok(out)
    }

    fn load_fat(&mut self) -> OleResult<()> {
        let mut fat: Vec<u32> = Vec::new();
        let sector_ints = (self.sector_size / 4) as usize;
        // Python pulls the sector indices from a generator; `take` is the body of the loop
        // that consumes it and answers whether the loop goes on.
        let take = |ole: &OleFile, fat: &mut Vec<u32>, sect_index: u32| -> OleResult<bool> {
            if fat.len() as i64 >= ole.nb_sect {
                return Ok(false);
            }
            let sector = ole.getsect(sect_index)?;
            fat.extend((0..sector_ints).map(|k| u32_at(&sector, 4 * k)));
            Ok(true)
        };
        let mut more = true;
        for k in 0..self.initial_difat.len() {
            let sect_index = self.initial_difat[k];
            if sect_index == FREESECT || sect_index == ENDOFCHAIN {
                break;
            }
            if sect_index <= MAXREGSECT && !take(self, &mut fat, sect_index)? {
                more = false;
                break;
            }
        }
        if more {
            let entries_per_difat = (self.sector_size / 4) as i64 - 1;
            let mut difat_sect = self.first_difat_sector;
            let mut visited: HashSet<u32> = HashSet::new();
            'difat: for _ in 0..self.num_difat_sectors {
                if difat_sect == ENDOFCHAIN || difat_sect == FREESECT || !visited.insert(difat_sect) {
                    break;
                }
                let difat_data = self.getsect(difat_sect)?;
                if entries_per_difat < 0 {
                    return Err(OleError::Struct("bad char in struct format".into()));
                }
                for k in 0..entries_per_difat as usize {
                    let sect_index = u32_at(&difat_data, 4 * k);
                    if sect_index <= MAXREGSECT && !take(self, &mut fat, sect_index)? {
                        break 'difat;
                    }
                }
                difat_sect = u32_at(&difat_data, entries_per_difat as usize * 4);
            }
        }
        if self.nb_sect >= 0 {
            fat.truncate(self.nb_sect as usize);
        }
        self.fat = fat;
        Ok(())
    }

    fn load_directory(&mut self) -> OleResult<()> {
        let dir_data = read_chain(
            &self.data,
            &self.fat,
            self.first_dir_sector,
            self.sector_shift,
            self.sector_size,
            None,
            self.nb_sect,
        );
        let max_entries = dir_data.len() / 128;
        let mut entries: Vec<Option<DirectoryEntry>> = Vec::with_capacity(max_entries);
        for sid in 0..max_entries {
            let chunk = &dir_data[sid * 128..sid * 128 + 128];
            if chunk[66] == STGTY::EMPTY {
                entries.push(None);
            } else {
                entries.push(Some(DirectoryEntry::new(sid, chunk, self.sector_size, self.mini_stream_cutoff)));
            }
        }
        // The reference indexes the empty list (see bugs/office-olefile.md).
        if entries.is_empty() {
            return Err(OleError::Index("list index out of range".into()));
        }
        if entries[0].is_none() {
            return Err(OleError::Ole("Root directory entry not found.".into()));
        }
        build_storage_tree(&mut entries, 0);
        self.entries = entries;
        Ok(())
    }

    fn ministream(&self) -> &(Vec<u32>, Vec<u8>) {
        self.mini.get_or_init(|| {
            if self.first_mini_fat_sector == ENDOFCHAIN || self.num_mini_fat_sectors == 0 {
                return (Vec::new(), Vec::new());
            }
            let minifat_data = read_chain(
                &self.data,
                &self.fat,
                self.first_mini_fat_sector,
                self.sector_shift,
                self.sector_size,
                Some((self.num_mini_fat_sectors as u128 * self.sector_size as u128).min(u64::MAX as u128) as u64),
                self.nb_sect,
            );
            let mut minifat: Vec<u32> = minifat_data.chunks_exact(4).map(|c| u32_at(c, 0)).collect();
            let root = self.root_entry();
            if root.size > 0 {
                let used_entries = (root.size / self.mini_sector_size) as usize;
                if minifat.len() > used_entries {
                    minifat.truncate(used_entries);
                }
            }
            let mini_data = read_chain(
                &self.data,
                &self.fat,
                root.start,
                self.sector_shift,
                self.sector_size,
                Some(root.size),
                self.nb_sect,
            );
            (minifat, mini_data)
        })
    }

    fn open_stream(&self, entry: &DirectoryEntry) -> Vec<u8> {
        if entry.is_minifat {
            let (minifat, ministream) = self.ministream();
            read_chain(
                ministream,
                minifat,
                entry.start,
                self.mini_sector_shift,
                0,
                Some(entry.size),
                minifat.len() as i64,
            )
        } else {
            read_chain(
                &self.data,
                &self.fat,
                entry.start,
                self.sector_shift,
                self.sector_size,
                Some(entry.size),
                self.nb_sect,
            )
        }
    }

    /// The directory entry of the root storage.
    pub fn root_entry(&self) -> &DirectoryEntry {
        self.entries[0].as_ref().unwrap()
    }

    /// All directory entries by stream id; unused directory slots are `None`.
    pub fn entries(&self) -> &[Option<DirectoryEntry>] {
        &self.entries
    }

    /// The directory entry with the given stream id, which has to come from this file.
    pub fn entry(&self, sid: usize) -> &DirectoryEntry {
        self.entries[sid].as_ref().unwrap()
    }

    /// The file allocation table.
    pub fn fat(&self) -> &[u32] {
        &self.fat
    }

    /// `find(filename)` as a directory entry.
    pub fn find_entry(&self, filename: &str) -> Option<&DirectoryEntry> {
        self.find(filename, None).map(|sid| self.entry(sid))
    }

    fn child(&self, storage: usize, name: &str) -> Option<usize> {
        let key = ordinal(name);
        let mut visited: HashSet<u32> = HashSet::new();
        let mut sid = self.entries[storage].as_ref()?.sid_child;
        while (sid as usize) < self.entries.len() && visited.insert(sid) {
            let node = self.entries[sid as usize].as_ref()?;
            if node.parent != Some(storage) {
                return None;
            }
            let other = ordinal(&node.name);
            match key.cmp(&other) {
                std::cmp::Ordering::Less => sid = node.sid_left,
                std::cmp::Ordering::Greater => sid = node.sid_right,
                std::cmp::Ordering::Equal => return Some(sid as usize),
            }
        }
        None
    }

    pub fn get_size(&self, filename: &str) -> OleResult<u64> {
        match self.find_entry(filename) {
            Some(entry) => Ok(entry.size),
            None => Err(OleError::Ole(format!("Entry not found: {}", repr(filename)))),
        }
    }

    pub fn get_rootentry_name(&self) -> &str {
        &self.root_entry().name
    }

    pub fn getclsid(&self, filename: &str) -> OleResult<String> {
        match self.find_entry(filename) {
            Some(entry) => Ok(entry.clsid_str()),
            None => Err(OleError::Ole(format!("Entry not found: {}", repr(filename)))),
        }
    }

    pub fn getmtime(&self, filename: &str) -> Option<OleDateTime> {
        filetime(self.find_entry(filename)?.modify_time)
    }

    pub fn getctime(&self, filename: &str) -> Option<OleDateTime> {
        filetime(self.find_entry(filename)?.create_time)
    }

    /// The properties of the first section of a property set stream by property id. Only a
    /// failure to open the stream is an error; a set that cannot be parsed is empty.
    pub fn getproperties(
        &self,
        filename: &str,
        convert_time: bool,
        no_conversion: &[u32],
    ) -> OleResult<IndexMap<u32, PropValue>> {
        let raw = self.openstream(filename)?;
        Ok(parse_property_set(&raw, convert_time, no_conversion))
    }

    pub fn get_metadata(&self) -> OleMetadata {
        OleMetadata::parse(self)
    }

    /// Overwrites the data of an existing stream in place. The new data must have the length
    /// of the stream.
    pub fn write_stream(&mut self, filename: &str, data: &[u8]) -> OleResult<()> {
        let Some(sid) = self.find(filename, None) else {
            return Err(OleError::Ole(format!("Stream not found: {}", repr(filename))));
        };
        let entry = self.entry(sid).clone();
        if entry.entry_type != STGTY::STREAM {
            return Err(OleError::Ole(format!("Not a stream: {}", repr(filename))));
        }
        if data.len() as u64 != entry.size {
            return Err(OleError::Ole(format!(
                "Data length {} does not match stream size {}",
                data.len(),
                entry.size
            )));
        }
        if data.is_empty() {
            return Ok(());
        }
        if entry.is_minifat {
            self.ministream();
            let (minifat, mut ministream) = self.mini.take().unwrap();
            // Python assigns to a slice of a bytearray, which may be shorter than the data
            // and then changes the length of the mini stream.
            write_chain(&mut ministream, &minifat, entry.start, self.mini_sector_size, 0, data, true)?;
            let root_start = self.root_entry().start;
            let fat = std::mem::take(&mut self.fat);
            let size = self.sector_size;
            let result = write_chain(&mut self.data, &fat, root_start, size, size, &ministream, false);
            self.fat = fat;
            let _ = self.mini.set((minifat, ministream));
            result
        } else {
            let fat = std::mem::take(&mut self.fat);
            let size = self.sector_size;
            let result = write_chain(&mut self.data, &fat, entry.start, size, size, data, false);
            self.fat = fat;
            result
        }
    }
}

/// Writes data along a sector chain. Python assigns slices: into the file (a `memoryview`,
/// `resizable` false) a slice that reaches over the end cannot be assigned and the reference
/// fails with a `ValueError` after the chunks before it were written; into the mini stream (a
/// `bytearray`) such an assignment replaces what is there and appends the rest.
fn write_chain(
    target: &mut Vec<u8>,
    fat: &[u32],
    start: u32,
    sector_size: u64,
    sector_offset: u64,
    data: &[u8],
    resizable: bool,
) -> OleResult<()> {
    let mut sect = start;
    let mut offset = 0usize;
    let mut remaining = data.len();
    let mut visited: HashSet<u32> = HashSet::new();
    while remaining > 0 && sect <= MAXREGSECT && visited.insert(sect) {
        let chunk_size = (sector_size.min(remaining as u64)) as usize;
        let position = sector_offset as u128 + sector_size as u128 * sect as u128;
        let chunk = &data[offset..offset + chunk_size];
        if position + chunk_size as u128 <= target.len() as u128 {
            let position = position as usize;
            target[position..position + chunk_size].copy_from_slice(chunk);
        } else if resizable {
            let position = position.min(target.len() as u128) as usize;
            target.truncate(position);
            target.extend_from_slice(chunk);
        } else {
            return Err(OleError::Value("memoryview assignment: lvalue and rvalue have different structures".into()));
        }
        offset += chunk_size;
        remaining -= chunk_size;
        if (sect as usize) < fat.len() {
            sect = fat[sect as usize];
        } else {
            break;
        }
    }
    Ok(())
}

impl OleFileLike for OleFile {
    fn root(&self) -> usize {
        0
    }

    fn entry_name(&self, entry: usize) -> &str {
        &self.entry(entry).name
    }

    fn entry_type(&self, entry: usize) -> u8 {
        self.entry(entry).entry_type
    }

    fn entry_kids(&self, entry: usize) -> Vec<usize> {
        self.entry(entry).kids.clone()
    }

    /// Each name is looked up as the compound file format defines it: by a descent through the
    /// tree of the storage's children, which finds one entry also when several siblings have
    /// the same name or names that differ only by case.
    fn find(&self, path: &str, storage: Option<usize>) -> Option<usize> {
        let mut node = storage.unwrap_or(0);
        for part in split_path(path) {
            node = self.child(node, part)?;
        }
        Some(node)
    }

    fn openentry(&self, entry: usize) -> OleResult<Vec<u8>> {
        let entry = self.entry(entry);
        if entry.entry_type != STGTY::STREAM {
            return Err(OleError::Ole(format!("Not a stream: {}", repr(&entry.name))));
        }
        Ok(self.open_stream(entry))
    }
}

#[derive(Debug, Clone)]
struct VirtualEntry {
    name: String,
    entry_type: u8,
    data: Option<Vec<u8>>,
    /// Lower-case name to arena index, in insertion order.
    kids: IndexMap<String, usize>,
}

/// A read-only view that presents an in-memory storage tree through the interface of
/// `OleFile`. It is constructed from a list of entries: a path, a storage type and the stream
/// data (`None` for storages). Missing ancestor storages are synthesized.
#[derive(Debug, Clone)]
pub struct VirtualOleFile {
    nodes: Vec<VirtualEntry>,
}

impl VirtualOleFile {
    pub fn new<S: AsRef<str>>(entries: impl IntoIterator<Item = (S, u8, Option<Vec<u8>>)>) -> VirtualOleFile {
        let mut ole = VirtualOleFile {
            nodes: vec![VirtualEntry {
                name: "Root Entry".into(),
                entry_type: STGTY::ROOT,
                data: None,
                kids: IndexMap::new(),
            }],
        };
        for (path, entry_type, data) in entries {
            ole.insert(path.as_ref(), entry_type, data);
        }
        ole
    }

    fn add(&mut self, name: &str, entry_type: u8, data: Option<Vec<u8>>) -> usize {
        self.nodes.push(VirtualEntry { name: name.to_string(), entry_type, data, kids: IndexMap::new() });
        self.nodes.len() - 1
    }

    fn insert(&mut self, path: &str, entry_type: u8, data: Option<Vec<u8>>) {
        let parts: Vec<&str> = split_path(path).into_iter().filter(|p| !p.is_empty()).collect();
        let Some((leaf, parents)) = parts.split_last() else { return };
        let mut node = 0;
        for part in parents {
            let key = part.to_lowercase();
            node = match self.nodes[node].kids.get(&key) {
                Some(&child) => child,
                None => {
                    let child = self.add(part, STGTY::STORAGE, None);
                    self.nodes[node].kids.insert(key, child);
                    child
                }
            };
        }
        let key = leaf.to_lowercase();
        match self.nodes[node].kids.get(&key) {
            None => {
                let child = self.add(leaf, entry_type, data);
                self.nodes[node].kids.insert(key, child);
            }
            Some(&existing) => {
                if entry_type == STGTY::STREAM {
                    self.nodes[existing].entry_type = entry_type;
                    self.nodes[existing].data = data;
                }
            }
        }
    }
}

impl OleFileLike for VirtualOleFile {
    fn root(&self) -> usize {
        0
    }

    fn entry_name(&self, entry: usize) -> &str {
        &self.nodes[entry].name
    }

    fn entry_type(&self, entry: usize) -> u8 {
        self.nodes[entry].entry_type
    }

    fn entry_kids(&self, entry: usize) -> Vec<usize> {
        self.nodes[entry].kids.values().copied().collect()
    }

    /// Names are compared without regard to case.
    fn find(&self, path: &str, storage: Option<usize>) -> Option<usize> {
        let mut node = storage.unwrap_or(0);
        for part in split_path(path) {
            if part.is_empty() {
                continue;
            }
            node = *self.nodes[node].kids.get(&part.to_lowercase())?;
        }
        Some(node)
    }

    fn openentry(&self, entry: usize) -> OleResult<Vec<u8>> {
        let entry = &self.nodes[entry];
        if entry.entry_type != STGTY::STREAM {
            return Err(OleError::Ole(format!("Not a stream: {}", repr(&entry.name))));
        }
        Ok(entry.data.clone().unwrap_or_default())
    }
}

/// `codecs.decode(raw, codec, errors='replace')` for the codec that the reference derives from
/// a code page property, with its fallback to Latin-1 for code pages that Python does not know.
/// `codepage` is the value of the property with the id 1 when that is an integer.
pub fn decode_codepage(raw: &[u8], codepage: Option<i128>) -> String {
    let latin1 = || raw.iter().map(|&b| b as char).collect::<String>();
    let Some(codepage) = codepage else { return latin1() };
    if codepage == 1200 {
        return decode_utf16le_replace(raw);
    }
    if codepage == 65001 || codepage >= 65535 {
        return String::from_utf8_lossy(raw).into_owned();
    }
    if codepage < 0 {
        return latin1();
    }
    if let Some(text) = crate::ole::text::decode(raw, &format!("cp{}", codepage)) {
        return text;
    }
    latin1()
}

/// `_parse_property_set`, with the exception handler of `getproperties`: a set that the
/// reference fails to parse is empty.
pub fn parse_property_set(data: &[u8], convert_time: bool, no_conversion: &[u32]) -> IndexMap<u32, PropValue> {
    let mut props = IndexMap::new();
    // The reference reads the section offset at 44 without a check; shorter data raises
    // struct.error, which getproperties turns into an empty result.
    if data.len() < 48 {
        return props;
    }
    let num_sections = u32_at(data, 24);
    if num_sections < 1 {
        return props;
    }
    let section_offset = u32_at(data, 44) as usize;
    if section_offset >= data.len() {
        return props;
    }
    let section = &data[section_offset..];
    if section.len() < 8 {
        return props;
    }
    let num_props = u32_at(section, 4) as usize;
    let mut codepage: Option<i128> = None;
    for i in 0..num_props {
        let entry_offset = 8 + i * 8;
        if entry_offset + 8 > section.len() {
            break;
        }
        let prop_id = u32_at(section, entry_offset);
        let prop_offset = u32_at(section, entry_offset + 4) as usize;
        if prop_offset + 4 > section.len() {
            continue;
        }
        let prop_type = u32_at(section, prop_offset) & 0xFFFF;
        let base_type = prop_type & 0x0FFF;
        let value = if prop_type & VT_VECTOR != 0 {
            parse_vector_property(section, prop_offset, base_type, prop_id, convert_time, no_conversion, codepage)
                .map(PropValue::List)
        } else {
            parse_basic_property(section, prop_offset + 4, base_type, prop_id, convert_time, no_conversion, codepage)
        };
        if prop_id == 1 {
            match &value {
                Some(PropValue::Int(v)) => codepage = Some(*v),
                Some(PropValue::Bool(v)) => codepage = Some(*v as i128),
                _ => {}
            }
        }
        if let Some(value) = value {
            props.insert(prop_id, value);
        }
    }
    props
}

fn parse_vector_property(
    data: &[u8],
    offset: usize,
    base_type: u32,
    prop_id: u32,
    convert_time: bool,
    no_conversion: &[u32],
    codepage: Option<i128>,
) -> Option<Vec<Option<PropValue>>> {
    let mut value_offset = offset + 4;
    if value_offset + 4 > data.len() {
        return None;
    }
    let count = u32_at(data, value_offset);
    value_offset += 4;
    let mut result = Vec::new();
    for _ in 0..count {
        if value_offset >= data.len() {
            break;
        }
        let val;
        if base_type == VT_VARIANT {
            if value_offset + 4 > data.len() {
                break;
            }
            let variant_type = u32_at(data, value_offset) & 0xFFFF;
            val = parse_basic_property(
                data,
                value_offset + 4,
                variant_type,
                prop_id,
                convert_time,
                no_conversion,
                codepage,
            );
            value_offset += 4 + property_size(data, value_offset + 4, variant_type);
        } else {
            val = parse_basic_property(data, value_offset, base_type, prop_id, convert_time, no_conversion, codepage);
            let size = property_size(data, value_offset, base_type);
            if size == 0 {
                break;
            }
            value_offset += size;
        }
        result.push(val);
        value_offset += (4 - value_offset % 4) % 4;
    }
    Some(result)
}

fn property_size(data: &[u8], offset: usize, vt: u32) -> usize {
    match vt {
        VT_I2 | VT_UI2 | VT_BOOL => 2,
        VT_I4 | VT_UI4 | VT_INT | VT_UINT | VT_ERROR | VT_R4 => 4,
        VT_I8 | VT_UI8 | VT_R8 | VT_CY | VT_FILETIME => 8,
        VT_UI1 => 1,
        VT_CLSID => 16,
        VT_BSTR | VT_LPSTR | VT_BLOB | VT_CF => {
            if offset + 4 > data.len() {
                4
            } else {
                4 + u32_at(data, offset) as usize
            }
        }
        VT_LPWSTR => {
            if offset + 4 > data.len() {
                4
            } else {
                4 + u32_at(data, offset) as usize * 2
            }
        }
        _ => 0,
    }
}

/// `_remove_trailing_nullbytes`: its loop leaves one zero byte of data that is all zeros (see
/// bugs/office-olefile.md).
fn remove_trailing_nullbytes(m: &[u8]) -> &[u8] {
    let end = m.iter().rposition(|&b| b != 0).map_or(m.len().min(1), |k| k + 1);
    &m[..end]
}

fn parse_basic_property(
    data: &[u8],
    offset: usize,
    vt: u32,
    prop_id: u32,
    convert_time: bool,
    no_conversion: &[u32],
    codepage: Option<i128>,
) -> Option<PropValue> {
    let len = data.len();
    let slice = |start: usize, end: usize| &data[start.min(len)..end.min(len).max(start.min(len))];
    match vt {
        VT_I2 => {
            if offset + 2 > len {
                return None;
            }
            Some(PropValue::Int(u16_at(data, offset) as u16 as i16 as i128))
        }
        VT_UI2 => {
            if offset + 2 > len {
                return None;
            }
            Some(PropValue::Int(u16_at(data, offset) as i128))
        }
        VT_I4 | VT_INT => {
            if offset + 4 > len {
                return None;
            }
            Some(PropValue::Int(u32_at(data, offset) as i32 as i128))
        }
        VT_ERROR | VT_UI4 | VT_UINT => {
            if offset + 4 > len {
                return None;
            }
            Some(PropValue::Int(u32_at(data, offset) as i128))
        }
        VT_I8 => {
            if offset + 8 > len {
                return None;
            }
            Some(PropValue::Int(u64_at(data, offset) as i64 as i128))
        }
        VT_UI8 => {
            if offset + 8 > len {
                return None;
            }
            Some(PropValue::Int(u64_at(data, offset) as i128))
        }
        VT_R4 => {
            if offset + 4 > len {
                return None;
            }
            Some(PropValue::Float(f32::from_bits(u32_at(data, offset)) as f64))
        }
        VT_R8 => {
            if offset + 8 > len {
                return None;
            }
            Some(PropValue::Float(f64::from_bits(u64_at(data, offset))))
        }
        VT_BOOL => {
            if offset + 2 > len {
                return None;
            }
            Some(PropValue::Bool(u16_at(data, offset) != 0))
        }
        VT_BSTR | VT_LPSTR => {
            let so = offset + 4;
            if so > len {
                return None;
            }
            let length = u32_at(data, offset) as usize;
            let raw = remove_trailing_nullbytes(slice(so, so.saturating_add(length)));
            Some(PropValue::Str(decode_codepage(raw, codepage)))
        }
        VT_LPWSTR => {
            let so = offset + 4;
            if so > len {
                return None;
            }
            let length = u32_at(data, offset) as usize * 2;
            // The reference strips zero BYTES before it decodes, which cuts the last code unit
            // of every string that ends in a character below U+0100 (see
            // bugs/office-olefile.md).
            let raw = remove_trailing_nullbytes(slice(so, so.saturating_add(length)));
            let text = decode_utf16le_replace(raw);
            Some(PropValue::Str(text.trim_end_matches('\0').to_string()))
        }
        VT_FILETIME => {
            if offset + 8 > len {
                return None;
            }
            let stamp = u64_at(data, offset);
            if convert_time && !no_conversion.contains(&prop_id) {
                filetime(stamp).map(PropValue::Time)
            } else {
                Some(PropValue::Int(stamp as i128))
            }
        }
        VT_UI1 => {
            if offset >= len {
                return None;
            }
            Some(PropValue::Int(data[offset] as i128))
        }
        VT_CLSID => {
            if offset + 16 > len {
                return None;
            }
            Some(PropValue::Str(clsid(&data[offset..offset + 16])))
        }
        VT_BLOB | VT_CF => {
            if offset + 4 > len {
                return None;
            }
            let length = u32_at(data, offset) as usize;
            Some(PropValue::Blob(slice(offset + 4, (offset + 4).saturating_add(length)).to_vec()))
        }
        _ => None,
    }
}
