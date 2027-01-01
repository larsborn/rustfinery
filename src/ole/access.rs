//! Port of `refinery.lib.access`: Access databases.
#![cfg(any(not(office_only), office_mdb))]
//!
//! A parser for Microsoft Access database files (.mdb / .accdb): Jet3 (Access 97), Jet4 (Access
//! 2000-2003), ACE12 (Access 2007) and ACE14 (Access 2010 and later).
//!
//! The values of a table are [`Cell`]s, which stand for the Python objects that the reference
//! stores in its lists (`int`, `bool`, `float`, `str`, `bytes`, `datetime`, `UUID`, `None`).
//! Wherever the Python code raises an exception that the reference does not catch, the port
//! returns an error; where it catches one, the port does the same thing as the handler.
//!
//! The reconstruction of the VBA project storage (`open_vba`, `vba_references`,
//! `import_export_paths`, `metadata`) needs the OLE reader and is only compiled together with
//! the area `office_olefile`.

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::structures::StructReader;

const TABLE_MAGIC: &[u8] = b"\x02\x01";
const DATA_MAGIC: &[u8] = b"\x01\x01";
const ACCESS_MAGIC: &[u8] = b"\x00\x01\x00\x00";
const ACCESS_ENGINES: [&[u8]; 2] = [b"Standard ACE DB", b"Standard Jet DB"];

/// `is_access_database`: whether the data begins with the signature of the Jet or ACE engine.
pub fn is_access_database(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == ACCESS_MAGIC && {
        let engine = &data[4.min(data.len())..19.min(data.len())];
        ACCESS_ENGINES.contains(&engine)
    }
}

/// `JetVersion`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JetVersion {
    V3 = 0,
    V4 = 1,
    V5 = 2,
    V2010 = 3,
}

impl JetVersion {
    /// The name of the engine as `metadata` reports it.
    pub fn engine_name(self) -> &'static str {
        match self {
            JetVersion::V3 => "Jet3",
            JetVersion::V4 => "Jet4",
            JetVersion::V5 => "ACE12",
            JetVersion::V2010 => "ACE14",
        }
    }
}

/// `ColumnType`.
pub mod column_type {
    pub const BOOLEAN: u8 = 1;
    pub const INT8: u8 = 2;
    pub const INT16: u8 = 3;
    pub const INT32: u8 = 4;
    pub const MONEY: u8 = 5;
    pub const FLOAT32: u8 = 6;
    pub const FLOAT64: u8 = 7;
    pub const DATETIME: u8 = 8;
    pub const BINARY: u8 = 9;
    pub const TEXT: u8 = 10;
    pub const OLE: u8 = 11;
    pub const MEMO: u8 = 12;
    pub const GUID: u8 = 15;
    pub const NUMERIC: u8 = 16;
    pub const COMPLEX: u8 = 18;
}
use column_type as ct;

// ------------------------------------------------------------------------------------------------
// Dates

const US_PER_DAY: i64 = 86_400_000_000;
/// The ordinal of 1899-12-30, the epoch of Access dates (`date.toordinal`).
const EPOCH_ORDINAL: i64 = 693_594;
/// The ordinal of 9999-12-31.
const MAX_ORDINAL: i64 = 3_652_059;

/// A naive `datetime` with microseconds, as microseconds since 0001-01-01 00:00:00.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccessDate {
    pub micros: i64,
}

impl AccessDate {
    fn epoch() -> AccessDate {
        AccessDate { micros: (EPOCH_ORDINAL - 1) * US_PER_DAY }
    }

    fn in_range(micros: i64) -> bool {
        (0..MAX_ORDINAL * US_PER_DAY).contains(&micros)
    }

    /// Year, month, day, hour, minute, second, microsecond.
    pub fn components(&self) -> (i64, u32, u32, u32, u32, u32, u32) {
        let days = self.micros.div_euclid(US_PER_DAY);
        let rest = self.micros.rem_euclid(US_PER_DAY);
        // Days since 1970-01-01; ordinal 1 is 0001-01-01, which is 719162 days earlier.
        let z = days - 719_162 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
        let seconds = rest / 1_000_000;
        let us = (rest % 1_000_000) as u32;
        (year, month, day, (seconds / 3600) as u32, (seconds / 60 % 60) as u32, (seconds % 60) as u32, us)
    }

    /// `datetime.isoformat(sep, 'seconds')`.
    pub fn isoformat_seconds(&self, sep: char) -> String {
        let (y, mo, d, h, mi, s, _) = self.components();
        format!("{:04}-{:02}-{:02}{}{:02}:{:02}:{:02}", y, mo, d, sep, h, mi, s)
    }

    /// `datetime.isoformat(sep)`: with microseconds unless they are zero.
    pub fn isoformat(&self, sep: char) -> String {
        let (_, _, _, _, _, _, us) = self.components();
        let mut text = self.isoformat_seconds(sep);
        if us != 0 {
            text.push_str(&format!(".{:06}", us));
        }
        text
    }
}

/// `timedelta(days=frac)` for a float strictly between -1 and 1, in microseconds, computed like
/// the constructor of CPython's `timedelta`.
fn fractional_days_to_us(frac: f64) -> i64 {
    if frac == 0.0 {
        return 0;
    }
    let dnum = US_PER_DAY as f64 * frac;
    let int_part = dnum.trunc();
    let leftover = dnum - int_part;
    let x = int_part as i64;
    if leftover == 0.0 {
        return x;
    }
    let mut whole_us = leftover.round();
    if (whole_us - leftover).abs() == 0.5 {
        let odd = (x & 1) as f64;
        whole_us = 2.0 * ((leftover + odd) * 0.5).round() - odd;
    }
    x + whole_us as i64
}

/// `_mdb_date`.
pub fn mdb_date(raw: u64) -> Option<AccessDate> {
    let value = f64::from_bits(raw);
    if !value.is_finite() {
        return None;
    }
    let whole = value.trunc();
    let frac = value - whole;
    // timedelta(days=whole) overflows beyond 999999999 days.
    if whole.abs() > 999_999_999.0 {
        return None;
    }
    let ordinal = EPOCH_ORDINAL + whole as i64;
    if !(1..=MAX_ORDINAL).contains(&ordinal) {
        return None;
    }
    let micros = (ordinal - 1) * US_PER_DAY + fractional_days_to_us(frac);
    if !AccessDate::in_range(micros) {
        return None;
    }
    let result = AccessDate { micros };
    if result == AccessDate::epoch() {
        return None;
    }
    Some(result)
}

// ------------------------------------------------------------------------------------------------
// Values

/// A value in a table: the Python object that the reference stores.
#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Date(AccessDate),
    /// A `UUID`, given by its 16 bytes in big-endian order (`UUID.bytes`).
    Guid([u8; 16]),
}

impl Cell {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Cell::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The value as an integer if it is a Python `int` (not a `bool`).
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Cell::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Cell::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_date(&self) -> Option<AccessDate> {
        match self {
            Cell::Date(d) => Some(*d),
            _ => None,
        }
    }

    /// Python's `value == number` for an integer.
    pub fn equals_int(&self, number: i64) -> bool {
        match self {
            Cell::Int(v) => *v == number,
            Cell::Bool(b) => (*b as i64) == number,
            Cell::Float(f) => *f == number as f64,
            _ => false,
        }
    }

    /// Python's `str(value)`, except for `None` and `bytes`, which give `None`.
    pub fn to_py_str(&self) -> Option<String> {
        match self {
            Cell::Bool(true) => Some("True".into()),
            Cell::Bool(false) => Some("False".into()),
            Cell::Int(v) => Some(v.to_string()),
            Cell::Float(f) => Some(crate::value::float_repr(*f)),
            Cell::Str(s) => Some(s.clone()),
            Cell::Guid(b) => Some(crate::structures::format_uuid(b)),
            Cell::Date(d) => Some(d.isoformat(' ')),
            _ => None,
        }
    }

    fn table_offset(&self, page_size: usize) -> Result<Option<i128>> {
        let ps = page_size as i128;
        match self {
            Cell::Int(v) => Ok(Some(*v as i128 * ps)),
            Cell::Bool(b) => Ok(Some(*b as i128 * ps)),
            Cell::Float(f) => {
                let product = f * page_size as f64;
                if product.is_finite() && product.fract() == 0.0 && product.abs() < 1e30 {
                    Ok(Some(product as i128))
                } else {
                    Ok(None)
                }
            }
            Cell::Str(_) | Cell::Bytes(_) => Ok(None),
            Cell::None => Err(Error::Type("unsupported operand type(s) for *: 'NoneType' and 'int'".into())),
            Cell::Date(_) => Err(Error::Type("unsupported operand type(s) for *: 'datetime.datetime' and 'int'".into())),
            Cell::Guid(_) => Err(Error::Type("unsupported operand type(s) for *: 'UUID' and 'int'".into())),
        }
    }
}

/// A parsed table: column name to the list of row values, in the order of first appearance.
pub type Table = IndexMap<String, Vec<Cell>>;

/// Python's `codecs.decode(data, 'utf-16-le', errors)` with `ignore` or `replace`.
fn decode_utf16le_lossy(data: &[u8], replace: bool) -> String {
    let even = data.len() & !1;
    let units: Vec<u16> = data[..even].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let odd = data.len() % 2 == 1;
    // A high surrogate in the last complete unit is reported together with the odd byte.
    let merged_tail = odd && units.last().is_some_and(|u| (0xD800..0xDC00).contains(u));
    let mut out = String::with_capacity(units.len());
    for item in char::decode_utf16(units.iter().copied()) {
        match item {
            Ok(c) => out.push(c),
            Err(_) => {
                if replace {
                    out.push('\u{FFFD}');
                }
            }
        }
    }
    if odd && replace && !merged_tail {
        out.push('\u{FFFD}');
    }
    out
}

/// `_decode_text`: UTF-8, or Latin-1 if that fails.
fn decode_text(data: &[u8]) -> String {
    match std::str::from_utf8(data) {
        Ok(text) => text.to_string(),
        Err(_) => crate::structures::decode_latin1(data),
    }
}

fn struct_error(need: usize, have: usize) -> Error {
    Error::Value(format!(
        "unpack_from requires a buffer of at least {} bytes for unpacking {} bytes at offset 0 (actual buffer size is {})",
        need, need, have
    ))
}

fn take<const N: usize>(data: &[u8]) -> Result<[u8; N]> {
    if data.len() < N {
        return Err(struct_error(N, data.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&data[..N]);
    Ok(out)
}

/// `_parse_type`.
pub fn parse_type(column_type: u8, data: &[u8], length: Option<usize>, is_v3: bool) -> Result<Cell> {
    let limited = |data: &[u8]| match length {
        Some(n) => data[..n.min(data.len())].to_vec(),
        None => data.to_vec(),
    };
    Ok(match column_type {
        ct::INT8 => Cell::Int(i8::from_le_bytes(take::<1>(data)?) as i64),
        ct::INT16 => Cell::Int(i16::from_le_bytes(take::<2>(data)?) as i64),
        ct::INT32 | ct::COMPLEX => Cell::Int(i32::from_le_bytes(take::<4>(data)?) as i64),
        ct::MONEY => Cell::Int(i64::from_le_bytes(take::<8>(data)?)),
        ct::FLOAT32 => Cell::Float(f32::from_le_bytes(take::<4>(data)?) as f64),
        ct::FLOAT64 => Cell::Float(f64::from_le_bytes(take::<8>(data)?)),
        ct::DATETIME => match mdb_date(u64::from_le_bytes(take::<8>(data)?)) {
            Some(date) => Cell::Date(date),
            None => Cell::None,
        },
        ct::BINARY => Cell::Bytes(limited(data)),
        ct::OLE => Cell::Bytes(data.to_vec()),
        ct::GUID => {
            if data.len() < 16 {
                return Err(Error::Value("bytes_le is not a 16-char string".into()));
            }
            let le = &data[..16];
            let mut be = [0u8; 16];
            be[0..4].copy_from_slice(&[le[3], le[2], le[1], le[0]]);
            be[4..6].copy_from_slice(&[le[5], le[4]]);
            be[6..8].copy_from_slice(&[le[7], le[6]]);
            be[8..16].copy_from_slice(&le[8..16]);
            Cell::Guid(be)
        }
        ct::NUMERIC => Cell::Bytes(data[..17.min(data.len())].to_vec()),
        ct::TEXT => {
            let text = if !is_v3 {
                if data.len() >= 2 && (data[..2] == [0xFE, 0xFF] || data[..2] == [0xFF, 0xFE]) {
                    decode_text(&data[2..])
                } else {
                    decode_utf16le_lossy(data, false)
                }
            } else {
                decode_text(data)
            };
            Cell::Str(text.replace('\0', ""))
        }
        _ => Cell::Bytes(limited(data)),
    })
}

/// `_numeric_to_string`; the data has at least 17 bytes.
pub fn numeric_to_string(data: &[u8], scale: usize) -> String {
    let neg = data[0];
    let word = |k: usize| u32::from_le_bytes([data[k], data[k + 1], data[k + 2], data[k + 3]]) as u128;
    let full = (word(1) << 96) + (word(5) << 64) + (word(9) << 32) + word(13);
    let mut digits = full.to_string();
    if digits.len() > scale {
        let dot = digits.len() - scale;
        digits = format!("{}.{}", &digits[..dot], &digits[dot..]);
    }
    if neg != 0 {
        format!("-{}", digits)
    } else {
        digits
    }
}

// ------------------------------------------------------------------------------------------------
// Page structures

/// `_parse_data_page_header`: the owner and the record offsets of a data page.
fn parse_data_page_header(page: &[u8], is_v3: bool) -> Result<(u32, Vec<u16>)> {
    let mut reader = StructReader::new(page);
    if reader.read(Some(2)) != DATA_MAGIC {
        return Err(Error::Value("invalid data page magic".into()));
    }
    reader.u16()?;
    let owner = reader.u32()?;
    if !is_v3 {
        reader.u32()?;
    }
    let count = reader.u16()?;
    let mut offsets = Vec::with_capacity(count as usize);
    for _ in 0..count {
        offsets.push(reader.u16()?);
    }
    Ok((owner, offsets))
}

/// `_parse_tdef_header`: the next page and the end of the header.
fn parse_tdef_header(reader: &mut StructReader) -> Result<(u32, usize)> {
    if reader.read(Some(2)) != TABLE_MAGIC {
        return Err(Error::Value("invalid table definition magic".into()));
    }
    reader.u16()?;
    let next_page = reader.u32()?;
    Ok((next_page, reader.tell()))
}

struct TableHead {
    next_page: u32,
    variable_columns: u16,
    column_count: u16,
    index_count: u32,
    real_index_count: u32,
    header_end: usize,
}

fn parse_table_head(page: &[u8], is_v3: bool) -> Result<TableHead> {
    let mut reader = StructReader::new(page);
    let (next_page, _) = parse_tdef_header(&mut reader)?;
    reader.skip(if is_v3 { 4 } else { 8 });
    let _row_count = reader.u32()?;
    reader.skip(if is_v3 { 7 } else { 23 });
    let variable_columns = reader.u16()?;
    let column_count = reader.u16()?;
    let index_count = reader.u32()?;
    let real_index_count = reader.u32()?;
    reader.skip(8);
    Ok(TableHead { next_page, variable_columns, column_count, index_count, real_index_count, header_end: reader.tell() })
}

/// `_Column`.
#[derive(Clone, Debug)]
pub struct Column {
    pub column_type: u8,
    pub column_id: u16,
    pub variable_column_number: u16,
    pub column_index: u16,
    pub fixed_length: bool,
    pub fixed_offset: u16,
    pub length: u16,
    pub name: String,
    pub collation: Option<u16>,
    pub code_page: Option<u16>,
    pub precision: Option<u8>,
    pub scale: Option<u8>,
}

/// `_parse_columns`.
fn parse_columns(data: &[u8], column_count: u16, real_index_count: u32, _index_count: u32, is_v3: bool) -> Result<Vec<Column>> {
    let mut reader = StructReader::new(data);
    reader.skip(real_index_count as usize * if is_v3 { 8 } else { 12 });
    let mut columns = Vec::with_capacity(column_count as usize);
    for _ in 0..column_count {
        let column_type = reader.u8()?;
        if !is_v3 {
            reader.skip(4);
        }
        let column_id = reader.u16()?;
        let variable_column_number = reader.u16()?;
        let column_index = reader.u16()?;
        let (mut collation, mut code_page, mut precision, mut scale) = (None, None, None, None);
        match column_type {
            ct::BINARY | ct::TEXT | ct::OLE | ct::MEMO => {
                if is_v3 {
                    collation = Some(reader.u16()?);
                    code_page = Some(reader.u16()?);
                    reader.skip(2);
                } else {
                    collation = Some(reader.u16()?);
                    reader.skip(2);
                }
            }
            ct::NUMERIC => {
                precision = Some(reader.u8()?);
                scale = Some(reader.u8()?);
                reader.skip(if is_v3 { 4 } else { 2 });
            }
            _ => reader.skip(if is_v3 { 6 } else { 4 }),
        }
        let flags = reader.u8()?;
        if !is_v3 {
            reader.skip(5);
        }
        let fixed_offset = reader.u16()?;
        let length = reader.u16()?;
        columns.push(Column {
            column_type,
            column_id,
            variable_column_number,
            column_index,
            fixed_length: flags & 1 != 0,
            fixed_offset,
            length,
            name: String::new(),
            collation,
            code_page,
            precision,
            scale,
        });
    }
    for column in columns.iter_mut() {
        if is_v3 {
            let size = reader.u8()? as usize;
            column.name = String::from_utf8_lossy(reader.read(Some(size))).into_owned();
        } else {
            let size = reader.u16()? as usize;
            column.name = decode_utf16le_lossy(reader.read(Some(size)), true);
        }
    }
    Ok(columns)
}

struct VarLenMeta {
    field_count: u16,
    field_offsets: Vec<u16>,
    var_len_count: u16,
    jump_table: Vec<u8>,
}

/// `_parse_var_length_metadata`; reads the reversed record big-endian.
fn parse_var_length_metadata(reverse: &[u8], is_v3: bool, jump_table_count: usize) -> Option<VarLenMeta> {
    let mut reader = StructReader::with_order(reverse, true);
    let mut body = || -> Result<VarLenMeta> {
        if is_v3 {
            let field_count = reader.u8()? as u16;
            let mut jump_table = Vec::new();
            for _ in 0..jump_table_count {
                jump_table.push(reader.u8()?);
            }
            let mut offsets = Vec::new();
            for _ in 0..field_count {
                offsets.push(reader.u8()? as u16);
            }
            let var_len_count = reader.u8()? as u16;
            Ok(VarLenMeta { field_count, field_offsets: offsets, var_len_count, jump_table })
        } else {
            let field_count = reader.u16()?;
            let mut offsets = Vec::new();
            for _ in 0..(field_count & 0xFF) {
                offsets.push(reader.u16()?);
            }
            let var_len_count = reader.u16()?;
            Ok(VarLenMeta { field_count, field_offsets: offsets, var_len_count, jump_table: Vec::new() })
        }
    };
    body().ok()
}

/// Python's slice `data[start:end]` for non-negative bounds.
fn slice(data: &[u8], start: usize, end: usize) -> &[u8] {
    let end = end.min(data.len());
    let start = start.min(end);
    &data[start..end]
}

/// `_TableObj`: a table definition page with the data pages that belong to it.
struct TableObj {
    offset: usize,
    linked_pages: Vec<usize>,
}

/// `AccessDatabase`.
pub struct AccessDatabase<'a> {
    data: &'a [u8],
    version: JetVersion,
    is_v3: bool,
    page_size: usize,
    table_defs: IndexMap<usize, &'a [u8]>,
    data_pages: IndexMap<usize, &'a [u8]>,
    tables_with_data: IndexMap<usize, TableObj>,
    objects: Table,
    /// The name and the ID of every user table in the order of the catalog, and MSysObjects.
    pub tables: Vec<(String, Cell)>,
}

impl<'a> AccessDatabase<'a> {
    pub fn new(data: &'a [u8]) -> Result<AccessDatabase<'a>> {
        let mut reader = StructReader::new(data);
        if reader.read(Some(4)) != ACCESS_MAGIC {
            return Err(Error::Value("not a valid Access database file".into()));
        }
        while reader.u8()? != 0 {}
        let version = match reader.u32()? {
            1 => JetVersion::V4,
            2 => JetVersion::V5,
            3 => JetVersion::V2010,
            _ => JetVersion::V3,
        };
        let is_v3 = version == JetVersion::V3;
        let page_size = if is_v3 { 0x800 } else { 0x1000 };
        let mut db = AccessDatabase {
            data,
            version,
            is_v3,
            page_size,
            table_defs: IndexMap::new(),
            data_pages: IndexMap::new(),
            tables_with_data: IndexMap::new(),
            objects: Table::new(),
            tables: Vec::new(),
        };
        db.categorize_pages();
        db.link_tables_to_data();
        db.objects = match db.tables_with_data.get(&(2 * page_size)) {
            Some(catalog) => db.do_parse_table(catalog)?,
            None => Table::new(),
        };
        db.tables = db.parse_catalog();
        Ok(db)
    }

    pub fn version(&self) -> JetVersion {
        self.version
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// The system table MSysObjects, read from its fixed place on the third page.
    pub fn objects(&self) -> &Table {
        &self.objects
    }

    fn categorize_pages(&mut self) {
        let mut offset = 0;
        while offset < self.data.len() {
            let page = &self.data[offset..(offset + self.page_size).min(self.data.len())];
            if page.len() >= 2 {
                if &page[..2] == TABLE_MAGIC {
                    self.table_defs.insert(offset, page);
                } else if &page[..2] == DATA_MAGIC {
                    self.data_pages.insert(offset, page);
                }
            }
            offset += self.page_size;
        }
    }

    fn link_tables_to_data(&mut self) {
        for (offset, page) in self.data_pages.iter() {
            let Ok((owner, _)) = parse_data_page_header(page, self.is_v3) else { continue };
            let page_offset = owner as usize * self.page_size;
            if !self.table_defs.contains_key(&page_offset) {
                continue;
            }
            self.tables_with_data
                .entry(page_offset)
                .or_insert_with(|| TableObj { offset: page_offset, linked_pages: Vec::new() })
                .linked_pages
                .push(*offset);
        }
    }

    fn parse_catalog(&self) -> Vec<(String, Cell)> {
        let parsed = &self.objects;
        if parsed.is_empty() {
            return Vec::new();
        }
        let empty = Vec::new();
        let names = parsed.get("Name").unwrap_or(&empty);
        let ids = parsed.get("Id").unwrap_or(&empty);
        let types = parsed.get("Type").unwrap_or(&empty);
        let flags = parsed.get("Flags").unwrap_or(&empty);
        let mut tables = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let Cell::Str(name) = name else { continue };
            if name == "MSysObjects" {
                if let Some(id) = ids.get(i) {
                    tables.push((name.clone(), id.clone()));
                }
                continue;
            }
            if types.get(i).is_some_and(|t| t.equals_int(1)) {
                let system = |f: &Cell| [-0x8000_0000i64, -2, 0x8000_0000, 2].iter().any(|v| f.equals_int(*v));
                if flags.get(i).is_some_and(|f| !system(f)) {
                    if let Some(id) = ids.get(i) {
                        tables.push((name.clone(), id.clone()));
                    }
                }
            }
        }
        tables
    }

    /// `table_id`: the ID of the first table in `tables` with the given name, or else of the
    /// first object in MSysObjects with that name.
    pub fn table_id(&self, name: &str) -> Option<Cell> {
        for (candidate, id) in &self.tables {
            if candidate == name {
                return Some(id.clone());
            }
        }
        let empty = Vec::new();
        let ids = self.objects.get("Id").unwrap_or(&empty);
        for (i, candidate) in self.objects.get("Name").unwrap_or(&empty).iter().enumerate() {
            if candidate.as_str() == Some(name) {
                if let Some(id) = ids.get(i) {
                    return Some(id.clone());
                }
            }
        }
        None
    }

    /// `parse_table`.
    pub fn parse_table(&self, name: &str) -> Result<Table> {
        match self.table_id(name) {
            None | Some(Cell::None) => Ok(Table::new()),
            Some(id) => self.parse_table_id(&id),
        }
    }

    /// `parse_table_id`. Fails like Python when the ID cannot be multiplied with the page size.
    pub fn parse_table_id(&self, table_id: &Cell) -> Result<Table> {
        let Some(offset) = table_id.table_offset(self.page_size)? else {
            return Ok(Table::new());
        };
        let Ok(offset) = usize::try_from(offset) else {
            return Ok(Table::new());
        };
        if let Some(table) = self.tables_with_data.get(&offset) {
            return self.do_parse_table(table);
        }
        if self.table_defs.contains_key(&offset) {
            return self.do_parse_table(&TableObj { offset, linked_pages: Vec::new() });
        }
        Ok(Table::new())
    }

    fn do_parse_table(&self, table: &TableObj) -> Result<Table> {
        let Ok((columns, variable_columns, column_count)) = self.get_table_columns(table) else {
            return Ok(Table::new());
        };
        if columns.is_empty() {
            return Ok(Table::new());
        }
        let mut parsed = Table::new();
        if table.linked_pages.is_empty() {
            for column in columns.values() {
                parsed.insert(column.name.clone(), Vec::new());
            }
            return Ok(parsed);
        }
        for page_offset in &table.linked_pages {
            let chunk = self.data_pages[page_offset];
            let Ok((_, record_offsets)) = parse_data_page_header(chunk, self.is_v3) else { continue };
            let mut last_offset: Option<usize> = None;
            for rec_offset in record_offsets {
                if rec_offset & 0x8000 != 0 {
                    last_offset = Some((rec_offset & 0xFFF) as usize);
                    continue;
                }
                if rec_offset & 0x4000 != 0 {
                    let ptr_offset = (rec_offset & 0xFFF) as usize;
                    last_offset = Some(ptr_offset);
                    if ptr_offset + 4 <= chunk.len() {
                        let pointer = u32::from_le_bytes(chunk[ptr_offset..ptr_offset + 4].try_into().unwrap());
                        if let Some(record) = self.get_overflow_record(pointer) {
                            if !record.is_empty() {
                                self.parse_row(record, &columns, variable_columns, column_count, &mut parsed)?;
                            }
                        }
                    }
                    continue;
                }
                let start = rec_offset as usize;
                let record = match last_offset {
                    None => slice(chunk, start, chunk.len()),
                    Some(end) => slice(chunk, start, end),
                };
                last_offset = Some(start);
                if !record.is_empty() {
                    self.parse_row(record, &columns, variable_columns, column_count, &mut parsed)?;
                }
            }
        }
        Ok(parsed)
    }

    fn get_table_columns(&self, table: &TableObj) -> Result<(IndexMap<i64, Column>, u16, u16)> {
        let page = self.table_defs[&table.offset];
        let head = parse_table_head(page, self.is_v3)?;
        let merged = self.merge_tdef_pages(table, page, &head)?;
        let list = parse_columns(&merged, head.column_count, head.real_index_count, head.index_count, self.is_v3)?;
        let offset = list.iter().map(|c| c.column_index as i64).min().unwrap_or(0);
        let mut columns: IndexMap<i64, Column> = IndexMap::new();
        for column in &list {
            columns.insert(column.column_index as i64 - offset, column.clone());
        }
        if columns.len() != list.len() {
            columns.clear();
            for column in &list {
                columns.insert(column.column_id as i64, column.clone());
            }
        }
        Ok((columns, head.variable_columns, head.column_count))
    }

    fn merge_tdef_pages(&self, table: &TableObj, page: &[u8], head: &TableHead) -> Result<Vec<u8>> {
        let mut merged = page[head.header_end.min(page.len())..].to_vec();
        if head.next_page == 0 {
            return Ok(merged);
        }
        let mut visited: HashSet<usize> = HashSet::from([table.offset]);
        let mut next_page = head.next_page;
        while next_page != 0 {
            let offset = next_page as usize * self.page_size;
            if visited.contains(&offset) {
                break;
            }
            let Some(page) = self.table_defs.get(&offset) else { break };
            visited.insert(offset);
            let (next, header_end) = parse_tdef_header(&mut StructReader::new(page))?;
            next_page = next;
            merged.extend_from_slice(&page[header_end.min(page.len())..]);
        }
        Ok(merged)
    }

    fn parse_row(
        &self,
        record: &[u8],
        columns: &IndexMap<i64, Column>,
        variable_columns_count: u16,
        column_count: u16,
        parsed: &mut Table,
    ) -> Result<()> {
        fn push(parsed: &mut Table, name: &str, value: Cell) {
            match parsed.get_mut(name) {
                Some(list) => list.push(value),
                None => {
                    parsed.insert(name.to_string(), vec![value]);
                }
            }
        }
        if record.is_empty() {
            return Ok(());
        }
        let null_table_len = (column_count as usize).div_ceil(8);
        if null_table_len >= record.len() {
            return Ok(());
        }
        let null_bytes = &record[record.len() - null_table_len..];
        let null_table: Vec<bool> = (0..null_table_len * 8).map(|i| null_bytes[i / 8] & (1 << (i % 8)) != 0).collect();
        let row_data = if self.is_v3 { &record[1..] } else { &record[2.min(record.len())..] };
        let has_value = |column: &Column| null_table.get(column.column_id as usize).copied().unwrap_or(true);

        let mut var_columns: Vec<(i64, &Column)> = Vec::new();
        for (index, column) in columns.iter() {
            if !column.fixed_length {
                var_columns.push((*index, column));
                continue;
            }
            let present = has_value(column);
            if column.column_type == ct::BOOLEAN {
                push(parsed, &column.name, Cell::Bool(present));
                continue;
            }
            if !present || column.fixed_offset as usize >= row_data.len() {
                push(parsed, &column.name, Cell::None);
                continue;
            }
            let field = &row_data[column.fixed_offset as usize..];
            let value = parse_type(column.column_type, field, Some(column.length as usize), self.is_v3)?;
            push(parsed, &column.name, value);
        }
        if var_columns.is_empty() {
            return Ok(());
        }
        var_columns.sort_by_key(|(index, _)| *index);
        let reverse: Vec<u8> = record.iter().rev().copied().collect();
        let reverse_after_null = &reverse[null_table_len..];
        let jump_table_count = if self.is_v3 { (record.len() - 1) / 256 } else { 0 };
        let mut metadata = parse_var_length_metadata(reverse_after_null, self.is_v3, jump_table_count);
        let Some(first) = &metadata else { return Ok(()) };
        if self.is_v3 && first.field_count != variable_columns_count {
            let search = (variable_columns_count & 0xFF) as u8;
            match reverse_after_null.iter().position(|b| *b == search) {
                Some(pos) if pos < 10 => {
                    metadata = parse_var_length_metadata(&reverse_after_null[pos..], self.is_v3, jump_table_count);
                }
                _ => return Ok(()),
            }
        }
        let Some(metadata) = metadata else { return Ok(()) };
        if metadata.field_offsets.is_empty() {
            return Ok(());
        }
        let offsets = &metadata.field_offsets;
        let mut jump_addition = 0usize;
        for (i, (_, column)) in var_columns.iter().enumerate() {
            if !has_value(column) {
                push(parsed, &column.name, Cell::None);
                continue;
            }
            if self.is_v3 && i < 256 && metadata.jump_table.contains(&(i as u8)) {
                jump_addition += 0x100;
            }
            if i >= offsets.len() {
                push(parsed, &column.name, Cell::None);
                continue;
            }
            let rel_start = offsets[i] as usize;
            let rel_end = if i + 1 < offsets.len() { offsets[i + 1] as usize } else { metadata.var_len_count as usize };
            if rel_start == rel_end {
                push(parsed, &column.name, Cell::Str(String::new()));
                continue;
            }
            let field = slice(record, rel_start + jump_addition, rel_end + jump_addition);
            let value = match column.column_type {
                ct::MEMO => self.parse_memo(field, false).unwrap_or_else(|_| Cell::Bytes(field.to_vec())),
                ct::OLE => self.parse_memo(field, true).unwrap_or_else(|_| Cell::Bytes(field.to_vec())),
                ct::NUMERIC => {
                    if field.len() == 17 {
                        numeric_to_string(field, column.scale.map(|s| s as usize).unwrap_or(6)).into()
                    } else {
                        Cell::Bytes(field.to_vec())
                    }
                }
                _ => parse_type(column.column_type, field, Some(field.len()), self.is_v3)?,
            };
            push(parsed, &column.name, value);
        }
        Ok(())
    }

    /// `_parse_memo`: the value of a long value (memo or OLE) column.
    fn parse_memo(&self, data: &[u8], raw: bool) -> Result<Cell> {
        if data.len() < 12 {
            return Ok(Cell::Bytes(data.to_vec()));
        }
        let memo_length = u32::from_le_bytes(data[0..4].try_into().unwrap());
        let pointer = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let memo: Vec<u8> = if memo_length & 0x8000_0000 != 0 {
            let inline = (memo_length & 0x3FFF_FFFF) as usize;
            slice(data, 12, 12 + inline).to_vec()
        } else if memo_length & 0x4000_0000 != 0 {
            match self.get_overflow_record(pointer) {
                None => return Ok(Cell::None),
                Some(record) => record.to_vec(),
            }
        } else {
            self.read_lval_chain(pointer, memo_length as usize)?
        };
        if memo.is_empty() {
            return Ok(Cell::None);
        }
        if raw {
            return Ok(Cell::Bytes(memo));
        }
        parse_type(ct::TEXT, &memo, Some(memo.len()), self.is_v3)
    }

    fn read_lval_chain(&self, mut pointer: u32, length: usize) -> Result<Vec<u8>> {
        let mut parts = Vec::new();
        let mut visited: HashSet<u32> = HashSet::new();
        while pointer != 0 && !visited.contains(&pointer) && parts.len() < length {
            visited.insert(pointer);
            let Some(record) = self.get_overflow_record(pointer) else { break };
            pointer = u32::from_le_bytes(take::<4>(record)?);
            parts.extend_from_slice(&record[4..]);
        }
        parts.truncate(length);
        Ok(parts)
    }

    /// `_get_overflow_record`.
    fn get_overflow_record(&self, pointer: u32) -> Option<&'a [u8]> {
        let record_offset = (pointer & 0xFF) as usize;
        let page_num = (pointer >> 8) as usize;
        let page = *self.data_pages.get(&(page_num * self.page_size))?;
        let (_, offsets) = parse_data_page_header(page, self.is_v3).ok()?;
        if record_offset >= offsets.len() {
            return None;
        }
        let mut start = offsets[record_offset] as usize;
        if start & 0x8000 != 0 {
            start &= 0xFFF;
        }
        if record_offset == 0 {
            return Some(slice(page, start, page.len()));
        }
        let mut end = offsets[record_offset - 1] as usize;
        if end & 0x8000 != 0 && end & 0xFF != 0 {
            end &= 0xFFF;
        }
        Some(slice(page, start, end))
    }
}

impl From<String> for Cell {
    fn from(value: String) -> Cell {
        Cell::Str(value)
    }
}

// ------------------------------------------------------------------------------------------------
// VBA project storage and metadata

/// `VbaReference`: a type-library reference of a VBA project (MS-OVBA LIBID grammar).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VbaReference {
    pub guid: String,
    pub version: String,
    pub lcid: String,
    pub path: String,
    pub description: String,
}

/// `_parse_libid`.
fn parse_libid(text: &str) -> Option<VbaReference> {
    if !text.starts_with("*\\") {
        return None;
    }
    let body: String = text.chars().skip(3).collect();
    if !body.starts_with('{') {
        return None;
    }
    let fields: Vec<&str> = body.split('#').collect();
    if fields.len() < 4 {
        return None;
    }
    Some(VbaReference {
        guid: fields[0].trim_matches(['{', '}']).to_string(),
        version: fields[1].to_string(),
        lcid: fields[2].to_string(),
        path: fields[3].to_string(),
        description: fields.get(4).map(|s| s.to_string()).unwrap_or_default(),
    })
}

/// `_parse_vba_references`: the references in the PerformanceCache of a `_VBA_PROJECT` stream.
pub fn parse_vba_references(stream: &[u8]) -> Vec<VbaReference> {
    const SENTINEL: &[u8] = b"*\0\\\0";
    if stream.len() < 7 || u16::from_le_bytes([stream[0], stream[1]]) != 0x61CC {
        return Vec::new();
    }
    let mut references = Vec::new();
    let mut search = 0;
    while let Some(pos) = crate::structures::find(stream, SENTINEL, search) {
        search = pos + 2;
        if pos < 2 {
            continue;
        }
        let length = u16::from_le_bytes([stream[pos - 2], stream[pos - 1]]) as usize;
        let end = pos + length;
        if length == 0 || length % 2 != 0 || end > stream.len() {
            continue;
        }
        let segment = &stream[pos..end];
        if segment.chunks_exact(2).any(|c| c[0] == 0 && c[1] == 0) {
            continue;
        }
        let text = decode_utf16le_lossy(segment, true);
        if text.contains('\u{FFFD}') {
            continue;
        }
        if let Some(reference) = parse_libid(&text) {
            references.push(reference);
            search = end;
        }
    }
    references
}

/// `_parse_import_export_spec`: the path of an import/export specification.
pub fn parse_import_export_spec(blob: &[u8]) -> Option<String> {
    let closing: Vec<u8> = "</ImportExportSpecification>".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let end = crate::structures::find(blob, &closing, 0)?;
    let document = &blob[..end + closing.len()];
    let text = crate::structures::decode_utf16le(document).ok()?;
    let root = crate::xml::forgiving_parse(text.as_bytes()).ok()?;
    let tag = root.tag.rsplit('}').next().unwrap_or("");
    if tag != "ImportExportSpecification" {
        return None;
    }
    root.attribute("Path").filter(|p| !p.is_empty()).map(str::to_string)
}

/// `_USER_PROFILE_PATH.match`: `(?i)^[A-Za-z]:[\\/]Users[\\/][^\\/]+`, with the case folding of
/// Python's regular expressions for `str`.
pub fn is_profile_path(path: &str) -> bool {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() < 10 {
        return false;
    }
    let letter = |c: char| c.is_ascii_alphabetic() || matches!(c, '\u{130}' | '\u{131}' | '\u{17F}' | '\u{212A}');
    let sep = |c: char| c == '\\' || c == '/';
    let literal = |c: char, want: char| c.eq_ignore_ascii_case(&want) || (want == 's' && c == '\u{17F}');
    letter(chars[0])
        && chars[1] == ':'
        && sep(chars[2])
        && "users".chars().zip(&chars[3..8]).all(|(w, c)| literal(*c, w))
        && sep(chars[8])
        && !sep(chars[9])
}

/// `AccessDatabase._profile_paths`: the sorted, distinct paths within a user profile directory.
pub fn profile_paths<S: AsRef<str>>(paths: &[S]) -> Vec<String> {
    let mut found: Vec<String> = paths.iter().map(|p| p.as_ref()).filter(|p| is_profile_path(p)).map(str::to_string).collect();
    found.sort();
    found.dedup();
    found
}

/// The result of `AccessDatabase.metadata`.
#[derive(Clone, Debug, PartialEq)]
pub struct AccessMetadata {
    /// `Engine`.
    pub engine: String,
    /// `Created`: the earliest `DateCreate` in MSysObjects; the key is always present.
    pub created: Option<AccessDate>,
    /// `Updated`: the latest `DateUpdate` in MSysObjects; the key is always present.
    pub updated: Option<AccessDate>,
    /// `ImportExportPaths`, present only when not empty.
    pub import_export_paths: Vec<String>,
    /// `VBAProfilePaths`, present only when not empty.
    pub vba_profile_paths: Vec<String>,
}

#[cfg(any(not(office_only), office_olefile))]
mod vba_storage {
    use super::*;
    use crate::ole::file::{OleError, OleFile, OleFileLike, VirtualOleFile, MAGIC, STGTY};
    use std::collections::HashMap;

    impl<'a> AccessDatabase<'a> {
        /// `open_vba`: the VBA project storage tree from MSysAccessStorage or MSysAccessObjects,
        /// or `None` if there is none.
        pub fn open_vba(&self) -> Result<Option<Box<dyn OleFileLike>>> {
            if let Some(ole) = self.open_vba_storage()? {
                return Ok(Some(Box::new(ole)));
            }
            Ok(self.open_vba_objects()?.map(|ole| Box::new(ole) as Box<dyn OleFileLike>))
        }

        fn open_vba_storage(&self) -> Result<Option<VirtualOleFile>> {
            let table = self.parse_table("MSysAccessStorage")?;
            let Some(ids) = table.get("Id").filter(|ids| !ids.is_empty()) else { return Ok(None) };
            let empty = Vec::new();
            let names = table.get("Name").unwrap_or(&empty);
            let parents = table.get("ParentId").unwrap_or(&empty);
            let types = table.get("Type").unwrap_or(&empty);
            let values = table.get("Lv").unwrap_or(&empty);

            // Node IDs are dictionary keys in Python; ints and bools with equal values collide.
            fn key(cell: &Cell) -> Option<CellKey> {
                match cell {
                    Cell::Int(v) => Some(CellKey::Int(*v)),
                    Cell::Bool(b) => Some(CellKey::Int(*b as i64)),
                    Cell::Float(f) if f.fract() == 0.0 && f.abs() < 9e18 => Some(CellKey::Int(*f as i64)),
                    Cell::Float(f) => Some(CellKey::Float(f.to_bits())),
                    Cell::Str(s) => Some(CellKey::Str(s.clone())),
                    Cell::Bytes(b) => Some(CellKey::Bytes(b.clone())),
                    Cell::None => Some(CellKey::None),
                    Cell::Date(d) => Some(CellKey::Date(d.micros)),
                    Cell::Guid(g) => Some(CellKey::Guid(*g)),
                }
            }
            let mut name_of: HashMap<CellKey, String> = HashMap::new();
            let mut parent_of: HashMap<CellKey, CellKey> = HashMap::new();
            for (i, node) in ids.iter().enumerate() {
                let Some(Cell::Str(name)) = names.get(i) else { continue };
                let node = key(node).unwrap();
                name_of.insert(node.clone(), name.clone());
                // isinstance(parent, int) is also true for a bool.
                if let Some(parent @ (Cell::Int(_) | Cell::Bool(_))) = parents.get(i) {
                    parent_of.insert(node, key(parent).unwrap());
                }
            }
            let full_path = |node: &CellKey| -> String {
                let mut parts = vec![name_of[node].clone()];
                let mut seen: HashSet<CellKey> = HashSet::from([node.clone()]);
                let mut parent = parent_of.get(node);
                while let Some(p) = parent {
                    let Some(parent_name) = name_of.get(p) else { break };
                    if seen.contains(p) {
                        break;
                    }
                    seen.insert(p.clone());
                    if parent_name.ends_with("_ROOT") || parent_name.ends_with("_SCRATCH") {
                        break;
                    }
                    parts.push(parent_name.clone());
                    parent = parent_of.get(p);
                }
                parts.reverse();
                parts.join("/")
            };
            let mut entries: Vec<(String, u8, Option<Vec<u8>>)> = Vec::new();
            for (i, node) in ids.iter().enumerate() {
                let node = key(node).unwrap();
                let Some(name) = name_of.get(&node) else { continue };
                if name.ends_with("_ROOT") || name.ends_with("_SCRATCH") {
                    continue;
                }
                let path = full_path(&node);
                if path.is_empty() {
                    continue;
                }
                let kind = types.get(i);
                if kind.is_some_and(|k| k.equals_int(1)) {
                    entries.push((path, STGTY::STORAGE, None));
                } else if kind.is_some_and(|k| k.equals_int(2)) {
                    if let Some(Cell::Bytes(value)) = values.get(i) {
                        entries.push((path, STGTY::STREAM, Some(value.clone())));
                    }
                }
            }
            if entries.is_empty() {
                return Ok(None);
            }
            Ok(Some(VirtualOleFile::new(entries)))
        }

        fn open_vba_objects(&self) -> Result<Option<OleFile>> {
            let table = self.parse_table("MSysAccessObjects")?;
            let (Some(ids), Some(data)) = (table.get("ID"), table.get("Data")) else { return Ok(None) };
            if ids.is_empty() || data.is_empty() {
                return Ok(None);
            }
            let mut rows: Vec<(&Cell, &Cell)> = ids.iter().zip(data.iter()).collect();
            // sorted(key=row[0] if isinstance(row[0], int) else 0); stable.
            let sort_key = |c: &Cell| match c {
                Cell::Int(v) => *v,
                Cell::Bool(b) => *b as i64,
                _ => 0,
            };
            rows.sort_by_key(|(id, _)| sort_key(id));
            let mut blob = Vec::new();
            for (_, value) in rows {
                if let Cell::Bytes(b) = value {
                    blob.extend_from_slice(b);
                }
            }
            let Some(start) = crate::structures::find(&blob, &MAGIC, 0) else { return Ok(None) };
            match OleFile::from_vec(blob[start..].to_vec()) {
                Ok(ole) => Ok(Some(ole)),
                // except (OleFileError, NotOleFileError, ValueError)
                Err(error) if error.is_ole_file_error() || matches!(error, OleError::Value(_)) => Ok(None),
                Err(error) => Err(error.into()),
            }
        }

        /// `vba_references`.
        pub fn vba_references(&self, vba: Option<&dyn OleFileLike>) -> Vec<VbaReference> {
            let opened;
            let vba = match vba {
                Some(vba) => vba,
                None => {
                    opened = self.open_vba().ok().flatten();
                    match &opened {
                        Some(vba) => vba.as_ref(),
                        None => return Vec::new(),
                    }
                }
            };
            let mut references = Vec::new();
            for (parts, entry) in vba.walk(true, false) {
                if parts.last().map(String::as_str) != Some("_VBA_PROJECT") {
                    continue;
                }
                let Ok(stream) = vba.openentry(entry) else { continue };
                references.extend(parse_vba_references(&stream));
            }
            references
        }

        /// `import_export_paths`.
        pub fn import_export_paths(&self, vba: Option<&dyn OleFileLike>) -> Vec<String> {
            let opened;
            let vba = match vba {
                Some(vba) => vba,
                None => {
                    opened = self.open_vba().ok().flatten();
                    match &opened {
                        Some(vba) => vba.as_ref(),
                        None => return Vec::new(),
                    }
                }
            };
            let mut paths: Vec<String> = Vec::new();
            for (parts, entry) in vba.walk(true, false) {
                if parts.last().map(String::as_str) != Some("Blob") {
                    continue;
                }
                let Ok(blob) = vba.openentry(entry) else { continue };
                if let Some(path) = parse_import_export_spec(&blob) {
                    if !paths.contains(&path) {
                        paths.push(path);
                    }
                }
            }
            paths
        }

        /// `metadata`: best effort, never fails.
        pub fn metadata(&self) -> AccessMetadata {
            let empty = Vec::new();
            let created = self.objects.get("DateCreate").unwrap_or(&empty).iter().filter_map(Cell::as_date).min();
            let updated = self.objects.get("DateUpdate").unwrap_or(&empty).iter().filter_map(Cell::as_date).max();
            let mut result = AccessMetadata {
                engine: self.version.engine_name().to_string(),
                created,
                updated,
                import_export_paths: Vec::new(),
                vba_profile_paths: Vec::new(),
            };
            let vba = self.open_vba().ok().flatten();
            if let Some(vba) = vba {
                let mut paths = self.import_export_paths(Some(vba.as_ref()));
                paths.sort();
                paths.dedup();
                result.import_export_paths = paths;
                let references: Vec<String> =
                    self.vba_references(Some(vba.as_ref())).into_iter().map(|r| r.path).collect();
                result.vba_profile_paths = profile_paths(&references);
            }
            result
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    enum CellKey {
        None,
        Int(i64),
        Float(u64),
        Str(String),
        Bytes(Vec<u8>),
        Date(i64),
        Guid([u8; 16]),
    }
}
