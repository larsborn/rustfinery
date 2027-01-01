//! Unit `xtmsi`.
#![cfg(any(not(office_only), office_msi))]
//!
//! A port of `refinery.units.formats.msi`: extracts the streams, the tables, the scripts of
//! custom actions and the files of embedded cabinets from a Windows Installer database.
//!
//! The values of table cells are kept as Python has them, an integer or a string
//! ([`Val`]), because the formatting of strings and the resolution of install paths fail in
//! Python where a cell that they expect to be a string is an integer.

use std::collections::HashMap;
use std::rc::Rc;

use indexmap::IndexMap;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{log_info, log_warn, Item, PathExtractor};
use crate::json::Json;
use crate::ole::cab::Cabinet;
use crate::ole::file::{OleFile, OleFileLike};
use crate::structures::StructReader;
use crate::units::formats::office::xtdoc::{msi_table_stream_name, XtDoc};

const TYPE_LONG: u32 = 0x104;
const TYPE_SHORT: u32 = 0x502;

/// `MSITableColumnInfo`.
#[derive(Clone, Copy, Debug)]
struct ColumnInfo {
    attributes: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MsiType {
    Long,
    Short,
    Other,
}

impl ColumnInfo {
    fn is_integer(&self) -> bool {
        self.attributes & 0x0F00 < 0x800
    }

    fn kind(&self) -> MsiType {
        if !self.is_integer() {
            return MsiType::Other;
        }
        match self.attributes & 0xFFF {
            TYPE_LONG => MsiType::Long,
            TYPE_SHORT => MsiType::Short,
            _ => MsiType::Other,
        }
    }

    /// The size of a cell in the stream of the table: `struct_format`.
    fn size(&self) -> usize {
        if self.kind() == MsiType::Long {
            4
        } else {
            2
        }
    }
}

/// The value of a table cell: a Python `int` or `str`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Val {
    Int(i64),
    Str(String),
}

impl Val {
    fn truthy(&self) -> bool {
        match self {
            Val::Int(i) => *i != 0,
            Val::Str(s) => !s.is_empty(),
        }
    }

    /// `str(value)`
    fn py_str(&self) -> String {
        match self {
            Val::Int(i) => i.to_string(),
            Val::Str(s) => s.clone(),
        }
    }

    /// The value as a string, where Python calls a method of `str` on it.
    fn as_str(&self, method: &str) -> Result<&str> {
        match self {
            Val::Str(s) => Ok(s),
            Val::Int(_) => Err(Error::Value(format!("'int' object has no attribute '{}'", method))),
        }
    }

    fn json(&self) -> Json {
        match self {
            Val::Int(i) => Json::int(*i),
            Val::Str(s) => Json::Str(s.clone()),
        }
    }
}

type Row = Vec<(String, Val)>;
type Tables = Vec<(String, Vec<Row>)>;

fn get<'r>(row: &'r Row, key: &str) -> Option<&'r Val> {
    row.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn table<'t>(tables: &'t Tables, name: &str) -> &'t [Row] {
    tables.iter().find(|(n, _)| n == name).map(|(_, rows)| rows.as_slice()).unwrap_or(&[])
}

fn key_error(key: &str) -> Error {
    Error::Key(format!("'{}'", key))
}

fn index_error() -> Error {
    Error::Index("list index out of range".into())
}

/// `MSIStringData`: the string pool of the database.
struct StringData {
    strings: Vec<Vec<u8>>,
    provided: Vec<u32>,
    computed: Vec<u32>,
    codepage: u16,
    codec: Option<Codec>,
}

#[derive(Clone, Copy)]
enum Codec {
    Utf8,
    Utf16Le,
    Latin1,
    /// A code page of the module `crate::ole::text`, by its canonical name.
    Table(&'static str),
}

impl StringData {
    fn new(string_data: &[u8], string_pool: &[u8]) -> Result<StringData> {
        let mut data = StructReader::new(string_data);
        let mut pool = StructReader::new(string_pool);
        let codepage = pool.u16()?;
        let _unknown = pool.u16()?;
        let (mut strings, mut provided, mut computed) = (Vec::new(), Vec::new(), Vec::new());
        while !pool.eof() {
            let mut size = pool.u16()? as usize;
            let rc = pool.u16()?;
            if size == 0 && rc != 0 {
                size = pool.u32()? as usize;
            }
            strings.push(data.read_bytes(size)?.to_vec());
            provided.push(rc as u32);
            computed.push(0);
        }
        Ok(StringData { strings, provided, computed, codepage, codec: None })
    }

    fn len(&self) -> usize {
        self.strings.len()
    }

    fn contains(&self, index: i64) -> bool {
        0 < index && index as usize <= self.len()
    }

    /// `codecs.lookup(F'cp{codepage}').name`, or Latin-1 if there is no such codec.
    fn codec(&mut self, args: &Args) -> Result<Codec> {
        if let Some(codec) = self.codec {
            return Ok(codec);
        }
        let name = format!("cp{}", self.codepage);
        let canonical = crate::ole::text::canonical(&name).or_else(|| crate::pycodecs::lookup(&name).map(|c| c.name()));
        let codec = match canonical {
            Some("utf-8") => Codec::Utf8,
            Some("utf-16-le") => Codec::Utf16Le,
            Some("latin-1") | Some("iso8859-1") => Codec::Latin1,
            Some(other) => {
                if crate::ole::text::decode(b"", other).is_none() {
                    return Err(Error::NotImplemented(format!("xtmsi: the codec {}", other)));
                }
                Codec::Table(other)
            }
            None if crate::ole::text::is_missing(&name) => {
                return Err(Error::NotImplemented(format!("xtmsi: the codec {}", name)));
            }
            None => {
                args.log_info(format!("failed looking up codec {}", self.codepage));
                Codec::Latin1
            }
        };
        self.codec = Some(codec);
        Ok(codec)
    }

    /// `MSIStringData.ref`: the string of the given index, decoded strictly with the code page
    /// of the database and with Latin-1 if that fails.
    fn reference(&mut self, index: i64, args: &Args) -> Result<String> {
        if index <= 0 {
            return Err(Error::Value("AssertionError".into()));
        }
        let k = (index - 1) as usize;
        if k >= self.len() {
            return Err(index_error());
        }
        self.computed[k] += 1;
        let codec = self.codec(args)?;
        let raw = &self.strings[k];
        let latin1 = || crate::ole::text::latin1(raw);
        Ok(match codec {
            Codec::Utf8 => match std::str::from_utf8(raw) {
                Ok(text) => text.to_string(),
                Err(_) => latin1(),
            },
            Codec::Utf16Le => {
                let units = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
                match (raw.len() % 2, char::decode_utf16(units).collect::<std::result::Result<String, _>>()) {
                    (0, Ok(text)) => text,
                    _ => latin1(),
                }
            }
            Codec::Latin1 => latin1(),
            Codec::Table(name) => match crate::ole::text::decode(raw, name) {
                Some(text) if !text.contains('\u{FFFD}') => text,
                _ => latin1(),
            },
        })
    }
}

/// `stream_to_rows`: the rows of a table stream, which stores the table column by column.
fn stream_to_rows(data: &[u8], columns: &[ColumnInfo]) -> Vec<Vec<i64>> {
    let row_size: usize = columns.iter().map(ColumnInfo::size).sum();
    if row_size == 0 {
        return Vec::new();
    }
    let count = data.len() / row_size;
    let mut cells: Vec<Vec<i64>> = Vec::with_capacity(columns.len());
    let mut offset = 0;
    for column in columns {
        let size = column.size();
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let cell = &data[offset..offset + size];
            values.push(if size == 4 {
                u32::from_le_bytes([cell[0], cell[1], cell[2], cell[3]]) as i64
            } else {
                u16::from_le_bytes([cell[0], cell[1]]) as i64
            });
            offset += size;
        }
        cells.push(values);
    }
    (0..count).map(|i| cells.iter().map(|c| c[i]).collect()).collect()
}

const CUSTOM_ACTION_TYPES: &[(i64, &str)] = &[
    (0x01, "DLL file stored in a Binary table stream."),
    (0x02, "EXE file stored in a Binary table stream."),
    (0x05, "JScript file stored in a Binary table stream."),
    (0x06, "VBScript file stored in a Binary table stream."),
    (0x11, "DLL file that is installed with a product."),
    (0x12, "EXE file that is installed with a product."),
    (0x13, "Displays a specified error message and returns failure, terminating the installation."),
    (0x15, "JScript file that is installed with a product."),
    (0x16, "VBScript file that is installed with a product."),
    (0x22, "EXE file having a path referencing a directory."),
    (0x23, "Directory set with formatted text."),
    (0x25, "JScript text stored in this sequence table."),
    (0x26, "VBScript text stored in this sequence table."),
    (0x32, "EXE file having a path specified by a property value."),
    (0x33, "Property set with formatted text."),
    (0x35, "JScript text specified by a property value."),
    (0x36, "VBScript text specified by a property value."),
];

const MSI_FOLDER_PROPERTIES: &[&str] = &[
    "AdminToolsFolder",
    "AppDataFolder",
    "CommonAppDataFolder",
    "CommonFiles64Folder",
    "CommonFilesFolder",
    "DesktopFolder",
    "FavoritesFolder",
    "FontsFolder",
    "LocalAppDataFolder",
    "MyPicturesFolder",
    "NetHoodFolder",
    "PersonalFolder",
    "PrintHoodFolder",
    "ProgramFiles64Folder",
    "ProgramFilesFolder",
    "ProgramMenuFolder",
    "RecentFolder",
    "SendToFolder",
    "StartMenuFolder",
    "StartupFolder",
    "System16Folder",
    "System64Folder",
    "SystemFolder",
    "TempFolder",
    "TemplateFolder",
    "WindowsFolder",
    "WindowsVolume",
];

const NEGATED_MSI_SIGNATURE: &[u8] = b"\x2F\x30\xEE\x1F\x5E\x4E\xE5\x1E";

/// The values that bracketed names in a string of the type Formatted refer to.
struct Formatting {
    properties: IndexMap<Val, Val>,
    files: IndexMap<Val, Val>,
    components: IndexMap<Val, Val>,
}

/// `_formatting_tables`
fn formatting_tables(tables: &Tables) -> Result<Formatting> {
    let column = |row: &Row, k: usize| -> Result<Val> { row.get(k).map(|(_, v)| v.clone()).ok_or_else(index_error) };
    let mut properties = IndexMap::new();
    for row in table(tables, "Property") {
        properties.insert(column(row, 0)?, column(row, 1)?);
    }
    let mut files = IndexMap::new();
    for row in table(tables, "File") {
        files.insert(column(row, 0)?, column(row, 2)?);
    }
    let mut components = IndexMap::new();
    for row in table(tables, "Component") {
        components.insert(column(row, 0)?, Val::Str(format!("%{}%", column(row, 2)?.py_str())));
    }
    Ok(Formatting { properties, files, components })
}

/// `_formatted_name`
fn formatted_name(name: &str, f: &Formatting) -> Val {
    let lookup = |map: &IndexMap<Val, Val>, key: &str| map.get(&Val::Str(key.to_string())).cloned().unwrap_or(Val::Str(String::new()));
    let first = name.chars().next();
    if first.is_none() || matches!(first, Some('~' | '\\')) || name.contains('{') || name.contains('}') {
        return Val::Str(format!("[{}]", name));
    }
    let prefix = first.unwrap();
    let key = &name[prefix.len_utf8()..];
    if !"%$!#".contains(prefix) || key.is_empty() {
        return lookup(&f.properties, name);
    }
    match prefix {
        '%' => Val::Str(format!("%{}%", key.trim_end_matches('%').to_uppercase())),
        '$' => lookup(&f.components, key),
        _ => lookup(&f.files, key),
    }
}

/// `''.join(pieces)`, which fails for a piece that is an integer.
fn join(pieces: &[Val]) -> Result<String> {
    let mut out = String::new();
    for (k, piece) in pieces.iter().enumerate() {
        match piece {
            Val::Str(s) => out.push_str(s),
            Val::Int(_) => return Err(Error::Type(format!("sequence item {}: expected str instance, int found", k))),
        }
    }
    Ok(out)
}

/// `_format`: formats a string of the type Formatted like Windows Installer.
fn format_string(string: &str, f: &Formatting) -> Result<String> {
    let chars: Vec<char> = string.chars().collect();
    let mut stack: Vec<Vec<Val>> = vec![Vec::new()];
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '[' && chars.get(i + 1) == Some(&'\\') && i + 3 < chars.len() && chars[i + 3] == ']' {
            stack.last_mut().unwrap().push(Val::Str(chars[i + 2].to_string()));
            i += 4;
        } else if c == '[' && chars.get(i + 1) == Some(&'~') && chars.get(i + 2) == Some(&']') {
            stack.last_mut().unwrap().push(Val::Str("\0".into()));
            i += 3;
        } else if c == '[' {
            stack.push(Vec::new());
            i += 1;
        } else if c == ']' && stack.len() > 1 {
            let name = join(&stack.pop().unwrap())?;
            let value = formatted_name(&name, f);
            stack.last_mut().unwrap().push(value);
            i += 1;
        } else if c == ']' {
            stack.last_mut().unwrap().push(Val::Str("]".into()));
            i += 1;
        } else {
            let start = i;
            while i < chars.len() && chars[i] != '[' && chars[i] != ']' {
                i += 1;
            }
            stack.last_mut().unwrap().push(Val::Str(chars[start..i].iter().collect()));
        }
    }
    while stack.len() > 1 {
        let rest = join(&stack.pop().unwrap())?;
        stack.last_mut().unwrap().push(Val::Str(format!("[{}", rest)));
    }
    join(&stack[0])
}

/// `_default_dir_target`
fn default_dir_target(default_dir: &str) -> String {
    let target = default_dir.split(':').next().unwrap_or("");
    match target.split_once('|') {
        Some((short, long)) => if long.is_empty() { short } else { long }.to_string(),
        None => target.to_string(),
    }
}

/// `re.split(r'\[([^\[\]]*)\]', part)`
fn split_brackets(part: &str) -> Vec<String> {
    let chars: Vec<char> = part.chars().collect();
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '[' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '[' && chars[j] != ']' {
                j += 1;
            }
            if j < chars.len() && chars[j] == ']' {
                pieces.push(chars[start..i].iter().collect());
                pieces.push(chars[i + 1..j].iter().collect());
                start = j + 1;
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    pieces.push(chars[start..].iter().collect());
    pieces
}

/// `_property_segments`
fn property_segments(value: &Val, properties: &IndexMap<Val, Val>, visiting: &[String]) -> Result<Vec<String>> {
    let value = value.as_str("replace")?;
    let mut segments = Vec::new();
    for part in value.replace('\\', "/").split('/') {
        let pc: Vec<char> = part.chars().collect();
        if part.is_empty() || (pc.len() == 2 && pc[1] == ':') {
            continue;
        }
        for (index, piece) in split_brackets(part).into_iter().enumerate() {
            if piece.is_empty() {
                continue;
            }
            if index % 2 == 0 {
                segments.push(piece);
                continue;
            }
            if !visiting.contains(&piece) {
                if let Some(inner) = properties.get(&Val::Str(piece.clone())) {
                    let mut deeper = visiting.to_vec();
                    deeper.push(piece.clone());
                    segments.extend(property_segments(inner, properties, &deeper)?);
                    continue;
                }
            }
            segments.push(piece);
        }
    }
    Ok(segments)
}

/// `_install_directories`: the path segments of the install location of every directory.
fn install_directories(tables: &Tables, args: &Args) -> Result<HashMap<Val, Vec<String>>> {
    let mut properties: IndexMap<Val, Val> = IndexMap::new();
    for row in table(tables, "Property") {
        let Some(key) = get(row, "Property") else { continue };
        let value = get(row, "Value").ok_or_else(|| key_error("Value"))?;
        properties.insert(key.clone(), value.clone());
    }
    let mut parent_of: IndexMap<Val, Val> = IndexMap::new();
    let mut target_of: HashMap<Val, String> = HashMap::new();
    let empty = Val::Str(String::new());
    for row in table(tables, "Directory") {
        let Some(key) = get(row, "Directory").filter(|k| k.truthy()) else { continue };
        let parent = get(row, "Directory_Parent").filter(|p| p.truthy()).unwrap_or(&empty);
        parent_of.insert(key.clone(), if parent == key { empty.clone() } else { parent.clone() });
        let default_dir = get(row, "DefaultDir").filter(|d| d.truthy()).unwrap_or(&empty);
        target_of.insert(key.clone(), default_dir_target(default_dir.as_str("partition")?));
    }
    let anchored = |key: &Val| -> Result<Option<Vec<String>>> {
        if let Val::Str(name) = key {
            if MSI_FOLDER_PROPERTIES.contains(&name.as_str()) {
                return Ok(Some(vec![name.clone()]));
            }
        }
        match properties.get(key) {
            Some(value) => Ok(Some(property_segments(value, &properties, &[])?)),
            None => Ok(None),
        }
    };
    let mut resolved: HashMap<Val, Vec<String>> = HashMap::new();
    let keys: Vec<Val> = parent_of.keys().cloned().collect();
    for key in keys {
        let mut chain: Vec<Val> = Vec::new();
        let mut current = key.clone();
        while !resolved.contains_key(&current) {
            if let Some(segments) = anchored(&current)? {
                resolved.insert(current.clone(), segments);
                break;
            }
            let mut parent = parent_of[&current].clone();
            if parent.truthy() && !parent_of.contains_key(&parent) {
                log_warn(
                    args,
                    format!("directory {} has an unknown parent directory {}", current.py_str(), parent.py_str()),
                );
                parent = empty.clone();
            }
            let cycle = chain.contains(&current);
            if !parent.truthy() || cycle {
                if cycle {
                    log_warn(args, format!("the parent directories of {} form a cycle", current.py_str()));
                }
                resolved.insert(current.clone(), Vec::new());
                break;
            }
            chain.push(current.clone());
            current = parent;
        }
        let mut segments = resolved[&current].clone();
        for member in chain.iter().rev() {
            segments.push(target_of[member].clone());
            segments.retain(|s| !s.is_empty() && s != ".");
            resolved.insert(member.clone(), segments.clone());
        }
    }
    Ok(resolved)
}

/// `json_to_csv` of the unit `csv` for a list of rows with the same keys, as `xtmsi` calls it:
/// a header with the keys and one line per row, with minimal quoting.
fn rows_to_csv(rows: &[Row]) -> Vec<u8> {
    fn line(out: &mut String, fields: &[String]) {
        for (k, field) in fields.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            let quoted = field.chars().any(|c| c == ',' || c == '"' || c == '\n' || c == '\r')
                || (field.is_empty() && fields.len() == 1);
            if !quoted {
                out.push_str(field);
                continue;
            }
            out.push('"');
            for c in field.chars() {
                if c == '"' {
                    out.push('"');
                }
                out.push(c);
            }
            out.push('"');
        }
        out.push_str("\r\n");
    }
    let mut keys: Vec<String> = Vec::new();
    for row in rows {
        for (key, _) in row {
            if !keys.contains(key) {
                keys.push(key.clone());
            }
        }
    }
    let mut out = String::new();
    line(&mut out, &keys);
    for row in rows {
        let cells: Vec<String> = keys.iter().map(|key| get(row, key).map(Val::py_str).unwrap_or_default()).collect();
        line(&mut out, &cells);
    }
    out.into_bytes()
}

/// The data of an output of the unit.
enum Data {
    Ready(Vec<u8>),
    Lazy(Box<dyn FnMut() -> Result<Vec<u8>>>),
}

/// `UnpackResult`.
struct Res {
    path: String,
    data: Data,
}

impl Res {
    fn ready(path: impl Into<String>, data: Vec<u8>) -> Res {
        Res { path: path.into(), data: Data::Ready(data) }
    }
}

/// Extract files and metadata from Microsoft Installer (MSI) archives.
#[derive(Default)]
pub struct XtMsi;

/// `get_pe_size`, which the reference computes with LIEF: a copy of the minimal version in
/// `src/units/formats/archive/rar/pe.rs` (the largest end of the section data and of the data
/// directories, the certificate table counted by its file offset).
mod pe {
    fn u16_at(data: &[u8], k: usize) -> Option<u64> {
        Some(u16::from_le_bytes(data.get(k..k + 2)?.try_into().ok()?) as u64)
    }

    fn u32_at(data: &[u8], k: usize) -> Option<u64> {
        Some(u32::from_le_bytes(data.get(k..k + 4)?.try_into().ok()?) as u64)
    }

    pub fn get_pe_size(data: &[u8]) -> Option<u64> {
        let nt = u32_at(data, 0x3C)? as usize;
        if data.get(nt..nt + 4)? != b"PE\0\0" {
            return None;
        }
        let section_count = u16_at(data, nt + 6)? as usize;
        let optional_size = u16_at(data, nt + 20)? as usize;
        let optional = nt + 24;
        let (count_offset, directory_offset) = match u16_at(data, optional)? {
            0x10B => (92, 96),
            0x20B => (108, 112),
            _ => return None,
        };
        let directory_count = (u32_at(data, optional + count_offset)? as usize).min(16);
        let table = optional + optional_size;
        // virtual address, virtual size, raw size, raw pointer
        let mut sections = Vec::with_capacity(section_count);
        for k in 0..section_count {
            let s = table + 40 * k;
            sections.push((u32_at(data, s + 12)?, u32_at(data, s + 8)?, u32_at(data, s + 16)?, u32_at(data, s + 20)?));
        }
        let sections_value = sections.iter().map(|s| s.3 + s.2).max().unwrap_or(0);
        let rva_to_offset = |rva: u64| -> u64 {
            for &(va, vs, rs, rp) in &sections {
                if va <= rva && rva < va + vs.max(rs) {
                    return rva - va + rp;
                }
            }
            rva
        };
        let (mut directories_value, mut cert_value) = (0, 0);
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
}

/// The data behind the PE file in the input.
fn pe_overlay(data: &[u8]) -> Result<&[u8]> {
    let Some(size) = pe::get_pe_size(data) else {
        return Err(Error::NotImplemented("xtmsi: the size of a PE file whose headers LIEF may read".into()));
    };
    Ok(&data[(size as usize).min(data.len())..])
}

/// `_get_msi_from_overlay`.
fn msi_from_overlay(data: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    use crate::id::{buffer_offset, is_likely_msi, is_likely_pe};
    if is_likely_pe(data) {
        let overlay = pe_overlay(data)?;
        if is_likely_msi(overlay) {
            return Ok(std::borrow::Cow::Borrowed(overlay));
        }
        if let Some(start) = buffer_offset(overlay, NEGATED_MSI_SIGNATURE, 0, Some(0x1000), false) {
            if let Some(nulls) = buffer_offset(overlay, &[0u8; 8], start, Some(start + 0x1000), false) {
                let mut decoded: Vec<u8> = overlay[start..nulls].iter().map(|b| !b).collect();
                decoded.extend_from_slice(&overlay[nulls..]);
                if is_likely_msi(&decoded) {
                    return Ok(std::borrow::Cow::Owned(decoded));
                }
            }
        }
    }
    Ok(std::borrow::Cow::Borrowed(data))
}

impl XtMsi {
    fn unpack_results(&mut self, data: &[u8], args: &Args) -> Result<Vec<Res>> {
        let source = msi_from_overlay(data)?;
        let document = OleFile::new(&source)?;
        let mut streams: Vec<Option<Res>> = Vec::new();
        let mut by_entry: HashMap<usize, usize> = HashMap::new();
        for stream in XtDoc::streams(&document, args)? {
            by_entry.insert(stream.entry, streams.len());
            streams.push(Some(Res::ready(stream.path, stream.data)));
        }
        let mut read: Vec<bool> = vec![false; streams.len()];

        let table_stream = |name: &str, read: &[bool]| -> Option<usize> {
            let entry = document.find(&msi_table_stream_name(name), None)?;
            let index = *by_entry.get(&entry)?;
            (!read[index]).then_some(index)
        };
        let stream = |name: &str, read: &mut Vec<bool>, streams: &mut Vec<Option<Res>>| -> Result<Vec<u8>> {
            let Some(index) = table_stream(name, read) else {
                return Err(Error::Key(format!("'table stream not found: {}'", name)));
            };
            read[index] = true;
            match streams[index].as_mut().map(|r| std::mem::replace(&mut r.data, Data::Ready(Vec::new()))) {
                Some(Data::Ready(data)) => Ok(data),
                _ => Ok(Vec::new()),
            }
        };

        let string_data = stream("_StringData", &mut read, &mut streams)?;
        let string_pool = stream("_StringPool", &mut read, &mut streams)?;
        let mut strings = StringData::new(&string_data, &string_pool)?;

        let mut tables: Vec<(String, Vec<(String, ColumnInfo)>)> = Vec::new();
        let columns = stream("_Columns", &mut read, &mut streams)?;
        let shape = [ColumnInfo { attributes: 0x502 }; 4];
        for row in stream_to_rows(&columns, &shape) {
            let table_name = strings.reference(row[0], args)?;
            let column_name = strings.reference(row[2], args)?;
            let info = ColumnInfo { attributes: row[3] as u32 };
            let position = match tables.iter().position(|(n, _)| *n == table_name) {
                Some(p) => p,
                None => {
                    tables.push((table_name, Vec::new()));
                    tables.len() - 1
                }
            };
            crate::json::dict_set(&mut tables[position].1, column_name, info);
        }

        let given_stream = stream("_Tables", &mut read, &mut streams)?;
        let mut given: Vec<String> = Vec::new();
        for pair in given_stream.chunks_exact(2) {
            let name = strings.reference(u16::from_le_bytes([pair[0], pair[1]]) as i64, args)?;
            if !given.contains(&name) {
                given.push(name);
            }
        }
        for (name, _) in &tables {
            if !given.contains(name) {
                log_warn(args, format!("table name known but not given: {}", name));
            }
        }
        for name in &given {
            if !tables.iter().any(|(n, _)| n == name) {
                log_warn(args, format!("table name given but not known: {}", name));
            }
        }

        let mut processed: Tables = Vec::new();
        // The row index and the extension of every script of a custom action.
        let mut postprocessing: Vec<(usize, Option<&'static str>)> = Vec::new();

        for (table_name, columns) in &tables {
            if table_stream(table_name, &read).is_none() {
                continue;
            }
            let info: Vec<ColumnInfo> = columns.iter().map(|(_, i)| *i).collect();
            let mut keys: Vec<String> = columns.iter().map(|(k, _)| k.clone()).collect();
            let stripped: Vec<String> = keys.iter().map(|k| k.trim_matches('_').to_string()).collect();
            let mut unique = stripped.clone();
            unique.sort();
            unique.dedup();
            if unique.len() == keys.len() {
                keys = stripped;
            }
            let content = stream(table_name, &mut read, &mut streams)?;
            let mut rows: Vec<Row> = Vec::new();
            for (r, row) in stream_to_rows(&content, &info).into_iter().enumerate() {
                let mut entry: Row = Vec::with_capacity(row.len());
                for (index, value) in row.iter().enumerate() {
                    let column = info[index];
                    let value = match column.kind() {
                        MsiType::Long => Val::Int(if *value != 0 { value - 0x8000_0000 } else { 0 }),
                        MsiType::Short => Val::Int(if *value != 0 { value - 0x8000 } else { 0 }),
                        _ if strings.contains(*value) => Val::Str(strings.reference(*value, args)?),
                        _ if !column.is_integer() => Val::Str(String::new()),
                        _ => Val::Int(*value),
                    };
                    entry.push((keys[index].clone(), value));
                }
                if table_name == "MsiFileHash" {
                    if row.len() < 6 {
                        return Err(index_error());
                    }
                    let mut hash = String::new();
                    for part in &row[2..6] {
                        for byte in ((*part as u32) ^ 0x8000_0000).to_le_bytes() {
                            hash.push_str(&format!("{:02x}", byte));
                        }
                    }
                    crate::json::dict_set(&mut entry, "Hash".to_string(), Val::Str(hash));
                }
                if table_name == "CustomAction" {
                    let code = *row.get(1).ok_or_else(index_error)? & 0x3F;
                    if let Some((_, comment)) = CUSTOM_ACTION_TYPES.iter().find(|(c, _)| *c == code) {
                        crate::json::dict_set(&mut entry, "Comment".to_string(), Val::Str(comment.to_string()));
                    }
                    let target = keys.iter().position(|k| k == "Target").map(|k| info[k]);
                    let extension = match code {
                        0x25 => Some(Some("js")),
                        0x26 => Some(Some("vbs")),
                        0x33 => Some(None),
                        _ => None,
                    };
                    if let (Some(extension), Some(target)) = (extension, target) {
                        if !target.is_integer() {
                            postprocessing.push((r, extension));
                        }
                    }
                }
                rows.push(entry);
            }
            if !rows.is_empty() {
                processed.push((table_name.clone(), rows));
            }
        }

        let mut results: Vec<Res> =
            streams.into_iter().zip(read.iter()).filter(|(_, read)| !**read).filter_map(|(r, _)| r).collect();

        if let Some(custom_actions) = processed.iter().find(|(n, _)| n == "CustomAction").map(|(_, rows)| rows) {
            let formatting = formatting_tables(&processed)?;
            for (row_index, extension) in &postprocessing {
                let entry = &custom_actions[*row_index];
                let (Some(action), Some(target)) = (get(entry, "Action"), get(entry, "Target")) else { continue };
                let root = format!("Action/{}", action.py_str());
                let target = target.as_str("encode")?;
                if let Some(extension) = extension {
                    results.push(Res::ready(format!("{}.{}", root, extension), target.as_bytes().to_vec()));
                    continue;
                }
                let target = format_string(target, &formatting)?;
                let parts: Vec<Option<(&str, &str)>> = target.split('\u{1}').map(|p| p.split_once('\u{2}')).collect();
                if parts.iter().any(Option::is_none) {
                    continue;
                }
                for (name, script) in parts.into_iter().flatten() {
                    if !name.to_lowercase().starts_with("script") || script.is_empty() {
                        continue;
                    }
                    results.push(Res::ready(format!("{}.{}", root, name), script.as_bytes().to_vec()));
                }
            }
        }

        let mut meta: Vec<Res> = Vec::new();
        for ignored in ["SummaryInformation", "DocumentSummaryInformation", "DigitalSignature", "MsiDigitalSignatureEx"] {
            let path = format!("[5]{}", ignored);
            let (summary, rest): (Vec<Res>, Vec<Res>) = results.into_iter().partition(|r| r.path == path);
            results = rest;
            for mut result in summary {
                result.path = format!("Meta/{}", ignored);
                meta.push(result);
            }
        }

        if strings.len() == 0 {
            // Python computes the maximum of the empty lists of reference counts and fails,
            // see bugs/office-msi.md.
            return Err(Error::Value("max() iterable argument is empty".into()));
        }
        let inconsistent = (0..strings.len()).filter(|k| strings.computed[*k] != strings.provided[*k]);
        if args.logs(crate::log::Level::Debug) {
            let w1 = strings.len().to_string().len();
            let top = strings.computed.iter().chain(strings.provided.iter()).max().copied().unwrap_or(0);
            let w2 = top.to_string().len();
            for k in inconsistent {
                args.log_debug(format!(
                    "string {:0w1$} reference count computed={:0w2$} provided={:0w2$}",
                    k,
                    strings.computed[k],
                    strings.provided[k],
                    w1 = w1,
                    w2 = w2
                ));
            }
        } else {
            let count = inconsistent.count();
            if count > 0 {
                log_info(args, format!("found {} incorrect string reference counts", count));
            }
        }

        let is_table = |prefix: &str| processed.iter().any(|(n, _)| n == prefix);

        let mut cabs: Vec<usize> = Vec::new();
        if !args.flag("nocab") {
            let media = table(&processed, "Media");
            for (k, result) in results.iter().enumerate() {
                let reference = Val::Str(format!("#{}", result.path));
                if media.iter().any(|item| get(item, "Cabinet") == Some(&reference)) {
                    log_info(args, format!("found cab file: {}", result.path));
                    cabs.push(k);
                }
            }
        }
        if !cabs.is_empty() {
            let directories = install_directories(&processed, args)?;
            let mut component_directory: HashMap<Val, Val> = HashMap::new();
            for info in table(&processed, "Component") {
                let (Some(component), Some(directory)) = (get(info, "Component"), get(info, "Directory")) else { continue };
                component_directory.insert(component.clone(), directory.clone());
            }
            let mut file_paths: HashMap<Val, String> = HashMap::new();
            for info in table(&processed, "File") {
                let (Some(source), Some(target), Some(component)) =
                    (get(info, "File"), get(info, "FileName"), get(info, "Component"))
                else {
                    continue;
                };
                let target = target.as_str("partition")?;
                let target = match target.split_once('|') {
                    Some((_, long)) if !long.is_empty() => long,
                    _ => target,
                };
                let directory = component_directory.get(component);
                let mut segments: Vec<String> = match directory {
                    Some(directory) if directory.truthy() => directories.get(directory).cloned().unwrap_or_default(),
                    _ => Vec::new(),
                };
                segments.push(target.to_string());
                file_paths.insert(source.clone(), segments.join("/"));
            }
            for k in cabs {
                let path = results[k].path.clone();
                let Data::Ready(content) = &results[k].data else { continue };
                let entries = (|| -> Result<_> {
                    let mut cabinet = Cabinet::default();
                    cabinet.append(Rc::new(content.clone()))?;
                    let mut sets = cabinet.process()?;
                    if sets.len() != 1 {
                        return Err(Error::Key(String::new()));
                    }
                    Ok(sets.pop().unwrap().1)
                })();
                let entries = match entries {
                    Ok(entries) => entries,
                    Err(error) => {
                        log_info(args, format!("unable to extract embedded cab file: {}", error));
                        continue;
                    }
                };
                let base = match path.rsplit_once('.') {
                    Some((base, ext)) if ext.to_lowercase() == "cab" => base.to_string(),
                    _ => {
                        results[k].path = format!("{}.cab", path);
                        path.clone()
                    }
                };
                for entry in entries {
                    let name = Val::Str(entry.name.clone());
                    let sub = file_paths.get(&name).cloned().unwrap_or_else(|| entry.name.clone());
                    results.push(Res { path: format!("{}/{}", base, sub), data: Data::Lazy(Box::new(entry.extractor())) });
                }
            }
        }

        for result in results.iter_mut() {
            if let Some((prefix, name)) = result.path.split_once('.') {
                if is_table(prefix) {
                    result.path = format!("{}/{}", prefix, name);
                }
            }
        }
        let json = Json::Object(
            processed
                .iter()
                .map(|(name, rows)| {
                    let rows = rows.iter().map(|row| Json::Object(row.iter().map(|(k, v)| (k.clone(), v.json())).collect()));
                    (name.clone(), Json::Array(rows.collect()))
                })
                .collect(),
        );
        results.push(Res::ready("MsiTables.json", crate::json::dumps(&json, true)));
        for (key, rows) in &processed {
            let stripped = key.trim_matches('_');
            let key = if is_table(stripped) { key.as_str() } else { stripped };
            results.push(Res::ready(format!("MsiTables/{}.csv", key), rows_to_csv(rows)));
        }
        results.sort_by(|a, b| a.path.cmp(&b.path));
        meta.extend(results);
        Ok(meta)
    }
}

impl PathExtractor for XtMsi {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        for result in self.unpack_results(&data.data, args)? {
            items.push(match result.data {
                Data::Ready(content) => Item::new(result.path, content),
                Data::Lazy(compute) => Item::lazy(result.path, compute),
            });
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if crate::id::is_likely_msi(data) {
            return Some(true);
        }
        if crate::id::is_likely_pe(data) {
            let Ok(overlay) = pe_overlay(data) else { return None };
            if crate::id::is_likely_msi(overlay) || overlay.starts_with(NEGATED_MSI_SIGNATURE) {
                return Some(true);
            }
        }
        Some(false)
    }
}
