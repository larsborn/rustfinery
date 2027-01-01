//! A minimal reader of SQLite 3 database files for `xtsql`, which the reference implements with
//! the module `sqlite3` of the Python standard library: `SELECT * FROM` every table that stores
//! its own rows, with the values as SQLite returns them when the text factory is `bytes`.
//!
//! What is read: the database header, table b-trees (rowid tables) and index b-trees (tables
//! `WITHOUT ROWID`) with overflow pages, records with all serial types, the schema in
//! `sqlite_master`, and from each `CREATE TABLE` statement the column names, the declared types
//! (for the REAL affinity, under which an integer that is stored is read as a float), an
//! `INTEGER PRIMARY KEY` (which reads the rowid), the primary key of a table `WITHOUT ROWID`
//! (whose columns come first in its records), and the defaults of columns that were added
//! after a row was written. Text in UTF-16 databases is converted to UTF-8 as SQLite does.
//!
//! Not supported: virtual generated columns (their values would have to be computed), default
//! values that are expressions or the current time, and the many checks with which SQLite
//! recognizes a damaged file; a damaged b-tree page fails the table that uses it.

use std::collections::HashSet;

use crate::error::{Error, Result};

const MAGIC: &[u8] = b"SQLite format 3\0";

/// The error that SQLite raises for a damaged file.
fn corrupt() -> Error {
    Error::Value("database disk image is malformed".into())
}

/// A value of a column.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Float(f64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
}

/// The text encoding of a database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// SQLite's conversion of UTF-16 to UTF-8: surrogate pairs are combined and every other unit
/// is written as it is, a lone surrogate included; a trailing odd byte is dropped.
fn utf16_to_utf8(data: &[u8], big_endian: bool) -> Vec<u8> {
    let units: Vec<u32> = data
        .chunks_exact(2)
        .map(|c| if big_endian { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) } as u32)
        .collect();
    let mut out = Vec::with_capacity(units.len() * 2);
    let mut k = 0;
    while k < units.len() {
        let mut c = units[k];
        k += 1;
        if (0xD800..0xDC00).contains(&c) && k < units.len() && (0xDC00..0xE000).contains(&units[k]) {
            c = 0x10000 + ((c - 0xD800) << 10) + (units[k] - 0xDC00);
            k += 1;
        }
        if c < 0x80 {
            out.push(c as u8);
        } else if c < 0x800 {
            out.push(0xC0 | (c >> 6) as u8);
            out.push(0x80 | (c & 0x3F) as u8);
        } else if c < 0x10000 {
            out.push(0xE0 | (c >> 12) as u8);
            out.push(0x80 | ((c >> 6) & 0x3F) as u8);
            out.push(0x80 | (c & 0x3F) as u8);
        } else {
            out.push(0xF0 | (c >> 18) as u8);
            out.push(0x80 | ((c >> 12) & 0x3F) as u8);
            out.push(0x80 | ((c >> 6) & 0x3F) as u8);
            out.push(0x80 | (c & 0x3F) as u8);
        }
    }
    out
}

fn varint(data: &[u8], pos: &mut usize) -> Result<i64> {
    let mut value: u64 = 0;
    for k in 0..9 {
        let b = *data.get(*pos).ok_or_else(corrupt)?;
        *pos += 1;
        if k == 8 {
            value = (value << 8) | b as u64;
            return Ok(value as i64);
        }
        value = (value << 7) | (b & 0x7F) as u64;
        if b & 0x80 == 0 {
            break;
        }
    }
    Ok(value as i64)
}

fn be(data: &[u8], offset: usize, size: usize) -> Result<u64> {
    let bytes = data.get(offset..offset + size).ok_or_else(corrupt)?;
    Ok(bytes.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64))
}

/// A database file.
pub struct Database<'a> {
    data: &'a [u8],
    page_size: usize,
    usable: usize,
    pages: usize,
    encoding: Encoding,
}

/// The kind of a b-tree.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tree {
    Table,
    Index,
}

impl<'a> Database<'a> {
    pub fn open(data: &'a [u8]) -> Result<Database<'a>> {
        if data.len() < 100 || &data[..16] != MAGIC {
            return Err(Error::Value("file is not a database".into()));
        }
        let raw = be(data, 16, 2)? as usize;
        let page_size = if raw == 1 { 65536 } else { raw };
        if page_size < 512 || page_size > 65536 || !page_size.is_power_of_two() {
            return Err(Error::Value("file is not a database".into()));
        }
        let reserved = data[20] as usize;
        let usable = page_size.checked_sub(reserved).filter(|u| *u >= 480).ok_or_else(|| Error::Value("file is not a database".into()))?;
        // the read version: 1 for a rollback journal, 2 for a WAL, which an in-memory database
        // cannot open; the write version does not matter for reading
        if data[19] == 2 {
            return Err(Error::Value("unable to open database file".into()));
        }
        if data[19] > 2 {
            return Err(Error::Value("file is not a database".into()));
        }
        if data[21] != 64 || data[22] != 32 || data[23] != 32 {
            return Err(Error::Value("file is not a database".into()));
        }
        let encoding = match be(data, 56, 4)? & 3 {
            0 | 1 => Encoding::Utf8,
            2 => Encoding::Utf16Le,
            _ => Encoding::Utf16Be,
        };
        if be(data, 44, 4)? > 4 {
            return Err(Error::Value("unsupported file format".into()));
        }
        let file_pages = data.len().div_ceil(page_size);
        let header_pages = be(data, 28, 4)? as usize;
        let valid = header_pages != 0 && be(data, 24, 4)? == be(data, 92, 4)?;
        let pages = if valid { header_pages } else { file_pages };
        if pages > file_pages {
            return Err(corrupt());
        }
        Ok(Database { data, page_size, usable, pages, encoding })
    }

    /// The bytes of a page; the part behind the end of the file reads as zeros.
    fn page(&self, number: u64) -> Result<Vec<u8>> {
        if number == 0 || number as usize > self.pages {
            return Err(corrupt());
        }
        let start = (number as usize - 1) * self.page_size;
        let mut page = vec![0u8; self.page_size];
        if start < self.data.len() {
            let end = (start + self.page_size).min(self.data.len());
            page[..end - start].copy_from_slice(&self.data[start..end]);
        }
        Ok(page)
    }

    /// The payload of a cell: the local part and the overflow chain.
    fn payload(&self, page: &[u8], pos: usize, size: usize, tree: Tree) -> Result<Vec<u8>> {
        let u = self.usable;
        let x = match tree {
            Tree::Table => u - 35,
            Tree::Index => (u - 12) * 64 / 255 - 23,
        };
        if size <= x {
            return Ok(page.get(pos..pos + size).ok_or_else(corrupt)?.to_vec());
        }
        let m = (u - 12) * 32 / 255 - 23;
        let k = m + (size - m) % (u - 4);
        let local = if k <= x { k } else { m };
        let mut out = page.get(pos..pos + local).ok_or_else(corrupt)?.to_vec();
        let mut next = be(page, pos + local, 4)?;
        let mut seen = HashSet::new();
        while out.len() < size {
            if !seen.insert(next) {
                return Err(corrupt());
            }
            let overflow = self.page(next)?;
            next = be(&overflow, 0, 4)?;
            let take = (size - out.len()).min(u - 4);
            out.extend_from_slice(&overflow[4..4 + take]);
        }
        Ok(out)
    }

    /// Calls `visit` with the rowid (tables) and the payload of every entry of a b-tree, in
    /// the order of the keys.
    fn walk(&self, root: u64, tree: Tree, visit: &mut dyn FnMut(i64, Vec<u8>) -> Result<()>) -> Result<()> {
        let mut seen = HashSet::new();
        self.walk_page(root, tree, visit, &mut seen, 0)
    }

    fn walk_page(
        &self,
        number: u64,
        tree: Tree,
        visit: &mut dyn FnMut(i64, Vec<u8>) -> Result<()>,
        seen: &mut HashSet<u64>,
        depth: usize,
    ) -> Result<()> {
        if depth > 64 || !seen.insert(number) {
            return Err(corrupt());
        }
        let page = self.page(number)?;
        let base = if number == 1 { 100 } else { 0 };
        let kind = page[base];
        let interior = match (tree, kind) {
            (Tree::Table, 5) | (Tree::Index, 2) => true,
            (Tree::Table, 13) | (Tree::Index, 10) => false,
            _ => return Err(corrupt()),
        };
        let cells = be(&page, base + 3, 2)? as usize;
        let header = if interior { 12 } else { 8 };
        for k in 0..cells {
            // SQLite masks the cell pointer with the page size and checks no more.
            let pointer = be(&page, base + header + 2 * k, 2)? as usize & (self.page_size - 1);
            let mut pos = pointer;
            match (tree, interior) {
                (Tree::Table, true) => {
                    let child = be(&page, pos, 4)?;
                    self.walk_page(child, tree, visit, seen, depth + 1)?;
                }
                (Tree::Table, false) => {
                    let size = varint(&page, &mut pos)?;
                    let rowid = varint(&page, &mut pos)?;
                    let size = usize::try_from(size).map_err(|_| corrupt())?;
                    if size > self.pages * self.page_size {
                        return Err(corrupt());
                    }
                    visit(rowid, self.payload(&page, pos, size, tree)?)?;
                }
                (Tree::Index, true) => {
                    let child = be(&page, pos, 4)?;
                    pos += 4;
                    self.walk_page(child, tree, visit, seen, depth + 1)?;
                    let size = usize::try_from(varint(&page, &mut pos)?).map_err(|_| corrupt())?;
                    if size > self.pages * self.page_size {
                        return Err(corrupt());
                    }
                    visit(0, self.payload(&page, pos, size, tree)?)?;
                }
                (Tree::Index, false) => {
                    let size = usize::try_from(varint(&page, &mut pos)?).map_err(|_| corrupt())?;
                    if size > self.pages * self.page_size {
                        return Err(corrupt());
                    }
                    visit(0, self.payload(&page, pos, size, tree)?)?;
                }
            }
        }
        if interior {
            let right = be(&page, base + 8, 4)?;
            self.walk_page(right, tree, visit, seen, depth + 1)?;
        }
        Ok(())
    }

    /// The values of a record.
    /// The values of the first `columns` fields of a record, with the checks of `OP_Column`:
    /// a header that is empty or shorter than its own size field has no fields, and a header
    /// that is read to its end has to describe exactly the bytes of the payload.
    fn record(&self, payload: &[u8], columns: usize) -> Result<Vec<Value>> {
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        let mut pos = 0;
        let header = varint(payload, &mut pos)? as u64;
        if header > 98307 || header > payload.len() as u64 {
            return Err(corrupt());
        }
        let header = header as usize;
        let mut types = Vec::new();
        if pos < header {
            let mut offset = header as u64;
            while types.len() < columns && pos < header {
                let t = varint(payload, &mut pos)?;
                offset += match t {
                    0 | 8 | 9 | 10 | 11 => 0,
                    1 => 1,
                    2 => 2,
                    3 => 3,
                    4 => 4,
                    5 => 6,
                    6 | 7 => 8,
                    n => ((n - 12) / 2) as u64,
                };
                types.push(t);
            }
            if (pos >= header && (pos > header || offset != payload.len() as u64)) || offset > payload.len() as u64 {
                return Err(corrupt());
            }
        }
        let mut body = header;
        let mut values = Vec::with_capacity(types.len());
        for t in types {
            let take = |body: &mut usize, n: usize| -> Result<&[u8]> {
                let slice = payload.get(*body..*body + n).ok_or_else(corrupt)?;
                *body += n;
                Ok(slice)
            };
            let int = |bytes: &[u8]| -> i64 {
                let mut v: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
                for b in bytes {
                    v = (v << 8) | *b as i64;
                }
                v
            };
            values.push(match t {
                0 => Value::Null,
                1 => Value::Int(int(take(&mut body, 1)?)),
                2 => Value::Int(int(take(&mut body, 2)?)),
                3 => Value::Int(int(take(&mut body, 3)?)),
                4 => Value::Int(int(take(&mut body, 4)?)),
                5 => Value::Int(int(take(&mut body, 6)?)),
                6 => Value::Int(int(take(&mut body, 8)?)),
                7 => {
                    let bytes = take(&mut body, 8)?;
                    let f = f64::from_be_bytes(bytes.try_into().unwrap());
                    // SQLite reads a NaN as NULL.
                    if f.is_nan() { Value::Null } else { Value::Float(f) }
                }
                8 => Value::Int(0),
                9 => Value::Int(1),
                10 | 11 => return Err(corrupt()),
                n if n % 2 == 0 => Value::Blob(take(&mut body, ((n - 12) / 2) as usize)?.to_vec()),
                n => Value::Text(self.text(take(&mut body, ((n - 13) / 2) as usize)?)),
            });
        }
        Ok(values)
    }

    /// Text of the database as UTF-8.
    fn text(&self, raw: &[u8]) -> Vec<u8> {
        match self.encoding {
            Encoding::Utf8 => raw.to_vec(),
            Encoding::Utf16Le => utf16_to_utf8(raw, false),
            Encoding::Utf16Be => utf16_to_utf8(raw, true),
        }
    }

    /// The rows of `sqlite_master`: (type, name, rootpage, sql).
    pub fn schema(&self) -> Result<Vec<SchemaEntry>> {
        let mut entries = Vec::new();
        let mut damaged: Option<String> = None;
        self.walk(1, Tree::Table, &mut |_, payload| {
            let values = self.record(&payload, 5)?;
            let text = |k: usize| match values.get(k) {
                Some(Value::Text(t)) | Some(Value::Blob(t)) => t.clone(),
                _ => Vec::new(),
            };
            let root = match values.get(3) {
                Some(Value::Int(i)) => *i,
                _ => 0,
            };
            // `sqlite3InitCallback`: a row without a root page, or one whose SQL is neither
            // empty nor a CREATE statement, or that has no name, damages the schema.
            let null = |k: usize| matches!(values.get(k), None | Some(Value::Null));
            let sql = text(4);
            let creates = sql.len() >= 2 && sql[..2].eq_ignore_ascii_case(b"cr");
            if damaged.is_none() && (null(3) || (!creates && (null(1) || !sql.is_empty()))) {
                damaged = Some(if null(1) { "?".into() } else { String::from_utf8_lossy(&text(1)).into_owned() });
            }
            entries.push(SchemaEntry { kind: text(0), name: text(1), root, sql });
            Ok(())
        })?;
        if let Some(name) = damaged {
            return Err(Error::Value(format!("malformed database schema ({})", name)));
        }
        // SQLite parses the whole schema before the first statement; a statement that cannot
        // be parsed and a root page that does not exist fail every statement.
        for entry in &entries {
            let malformed = || {
                Error::Value(format!("malformed database schema ({})", String::from_utf8_lossy(&entry.name)))
            };
            if entry.sql.is_empty() {
                continue;
            }
            let sql = String::from_utf8_lossy(&entry.sql).into_owned();
            let tokens = tokenize(&sql).map_err(|_| malformed())?;
            if !is_word(tokens.first(), "CREATE") {
                return Err(malformed());
            }
            let stores = match entry.kind.as_slice() {
                b"table" => !entry.is_virtual(),
                b"index" => true,
                _ => false,
            };
            if entry.kind == b"table" && !entry.is_virtual() {
                match parse_create_table(&sql) {
                    Err(Error::NotImplemented(_)) | Ok(_) => {}
                    Err(_) => return Err(malformed()),
                }
            }
            if stores && (entry.root < 1 || entry.root as u64 > self.pages as u64) {
                return Err(Error::Value(format!(
                    "malformed database schema ({}) - invalid rootpage",
                    String::from_utf8_lossy(&entry.name)
                )));
            }
        }
        Ok(entries)
    }

    /// `SELECT * FROM` a table: the column names and the rows.
    pub fn select(&self, entry: &SchemaEntry) -> Result<(Vec<String>, Vec<Vec<Value>>)> {
        let sql = String::from_utf8_lossy(&entry.sql).into_owned();
        let table = parse_create_table(&sql)?;
        let names: Vec<String> = table.columns.iter().map(|c| c.name.clone()).collect();
        let mut rows = Vec::new();
        let root = u64::try_from(entry.root).map_err(|_| corrupt())?;
        if table.without_rowid {
            let order = table.storage_order();
            self.walk(root, Tree::Index, &mut |_, payload| {
                let stored = self.record(&payload, table.columns.len())?;
                let mut row = vec![Value::Null; table.columns.len()];
                for (position, column) in order.iter().enumerate() {
                    row[*column] = match stored.get(position) {
                        Some(value) => value.clone(),
                        None => table.columns[*column].default.clone(),
                    };
                }
                rows.push(table.finish(row));
                Ok(())
            })?;
        } else {
            let alias = table.rowid_alias();
            self.walk(root, Tree::Table, &mut |rowid, payload| {
                let stored = self.record(&payload, table.columns.iter().filter(|c| !c.generated_virtual).count())?;
                let mut row = Vec::with_capacity(table.columns.len());
                let mut position = 0;
                for (k, column) in table.columns.iter().enumerate() {
                    if column.generated_virtual {
                        row.push(Value::Null);
                        continue;
                    }
                    let value = stored.get(position).cloned();
                    position += 1;
                    if Some(k) == alias {
                        row.push(Value::Int(rowid));
                        continue;
                    }
                    row.push(value.unwrap_or_else(|| column.default.clone()));
                }
                rows.push(table.finish(row));
                Ok(())
            })?;
        }
        // The values of virtual generated columns would have to be computed; a table with such
        // columns and any rows fails like the reference does when computing them fails.
        if !rows.is_empty() && table.columns.iter().any(|c| c.generated_virtual) {
            return Err(Error::Value("the values of virtual generated columns cannot be computed".into()));
        }
        Ok((names, rows))
    }
}

/// A row of `sqlite_master`.
#[derive(Clone, Debug)]
pub struct SchemaEntry {
    pub kind: Vec<u8>,
    pub name: Vec<u8>,
    pub root: i64,
    pub sql: Vec<u8>,
}

impl SchemaEntry {
    /// Whether the entry is a virtual table, which does not store its own rows.
    pub fn is_virtual(&self) -> bool {
        let sql = String::from_utf8_lossy(&self.sql).to_ascii_uppercase();
        let words: Vec<&str> = sql.split_whitespace().take(3).collect();
        words.len() == 3 && words[0] == "CREATE" && words[1] == "VIRTUAL" && words[2] == "TABLE"
    }
}

// ---------------------------------------------------------------------------------------------
// CREATE TABLE
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Affinity {
    Integer,
    Text,
    Blob,
    Real,
    Numeric,
}

/// The affinity of a declared type.
fn affinity(declared: &str) -> Affinity {
    let t = declared.to_ascii_uppercase();
    if t.contains("INT") {
        Affinity::Integer
    } else if t.contains("CHAR") || t.contains("CLOB") || t.contains("TEXT") {
        Affinity::Text
    } else if t.contains("BLOB") || t.is_empty() {
        Affinity::Blob
    } else if t.contains("REAL") || t.contains("FLOA") || t.contains("DOUB") {
        Affinity::Real
    } else {
        Affinity::Numeric
    }
}

#[derive(Clone, Debug)]
struct Column {
    name: String,
    declared: String,
    primary_key: bool,
    primary_desc: bool,
    default: Value,
    generated_virtual: bool,
}

#[derive(Clone, Debug)]
struct Table {
    columns: Vec<Column>,
    /// The columns of a PRIMARY KEY table constraint.
    primary: Vec<usize>,
    without_rowid: bool,
}

impl Table {
    fn rowid_alias(&self) -> Option<usize> {
        if self.without_rowid {
            return None;
        }
        let mut keys: Vec<usize> = self.columns.iter().enumerate().filter(|(_, c)| c.primary_key).map(|(k, _)| k).collect();
        let from_constraint = keys.is_empty();
        if from_constraint {
            keys = self.primary.clone();
        }
        if keys.len() != 1 {
            return None;
        }
        let column = &self.columns[keys[0]];
        if !column.declared.eq_ignore_ascii_case("INTEGER") {
            return None;
        }
        if !from_constraint && column.primary_desc {
            return None;
        }
        Some(keys[0])
    }

    /// The order of the columns in the records of a table `WITHOUT ROWID`.
    fn storage_order(&self) -> Vec<usize> {
        let mut keys: Vec<usize> = self.columns.iter().enumerate().filter(|(_, c)| c.primary_key).map(|(k, _)| k).collect();
        if keys.is_empty() {
            keys = self.primary.clone();
        }
        let mut order = Vec::new();
        for k in keys {
            if !order.contains(&k) {
                order.push(k);
            }
        }
        for k in 0..self.columns.len() {
            if !order.contains(&k) {
                order.push(k);
            }
        }
        order
    }

    /// Applies the REAL affinity: an integer is read as a float.
    fn finish(&self, mut row: Vec<Value>) -> Vec<Value> {
        for (value, column) in row.iter_mut().zip(&self.columns) {
            if affinity(&column.declared) == Affinity::Real {
                if let Value::Int(i) = value {
                    *value = Value::Float(*i as f64);
                }
            }
        }
        row
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Word(String),
    Quoted(String),
    Str(String),
    Number(String),
    Blob(Vec<u8>),
    Punct(char),
}

fn tokenize(sql: &str) -> Result<Vec<Token>> {
    let chars: Vec<char> = sql.chars().collect();
    let mut tokens = Vec::new();
    let mut k = 0;
    let bad = || Error::Value("malformed database schema".into());
    while k < chars.len() {
        let c = chars[k];
        if c.is_whitespace() {
            k += 1;
        } else if c == '-' && chars.get(k + 1) == Some(&'-') {
            while k < chars.len() && chars[k] != '\n' {
                k += 1;
            }
        } else if c == '/' && chars.get(k + 1) == Some(&'*') {
            k += 2;
            while k < chars.len() && !(chars[k] == '*' && chars.get(k + 1) == Some(&'/')) {
                k += 1;
            }
            k += 2;
        } else if c == '"' || c == '`' || c == '\'' {
            let mut text = String::new();
            k += 1;
            loop {
                let d = *chars.get(k).ok_or_else(bad)?;
                k += 1;
                if d == c {
                    if chars.get(k) == Some(&c) {
                        text.push(c);
                        k += 1;
                        continue;
                    }
                    break;
                }
                text.push(d);
            }
            tokens.push(if c == '\'' { Token::Str(text) } else { Token::Quoted(text) });
        } else if c == '[' {
            let mut text = String::new();
            k += 1;
            loop {
                let d = *chars.get(k).ok_or_else(bad)?;
                k += 1;
                if d == ']' {
                    break;
                }
                text.push(d);
            }
            tokens.push(Token::Quoted(text));
        } else if (c == 'x' || c == 'X') && chars.get(k + 1) == Some(&'\'') {
            let mut hex = String::new();
            k += 2;
            loop {
                let d = *chars.get(k).ok_or_else(bad)?;
                k += 1;
                if d == '\'' {
                    break;
                }
                hex.push(d);
            }
            if hex.len() % 2 != 0 {
                return Err(bad());
            }
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| bad()))
                .collect::<Result<Vec<u8>>>()?;
            tokens.push(Token::Blob(bytes));
        } else if c.is_ascii_digit() || (c == '.' && chars.get(k + 1).is_some_and(|d| d.is_ascii_digit())) {
            let start = k;
            while k < chars.len() && (chars[k].is_ascii_alphanumeric() || chars[k] == '.') {
                if (chars[k] == 'e' || chars[k] == 'E') && matches!(chars.get(k + 1), Some('+') | Some('-')) {
                    k += 1;
                }
                k += 1;
            }
            tokens.push(Token::Number(chars[start..k].iter().collect()));
        } else if c.is_alphanumeric() || c == '_' || c == '$' || (c as u32) >= 0x80 {
            let start = k;
            while k < chars.len() && (chars[k].is_alphanumeric() || chars[k] == '_' || chars[k] == '$' || (chars[k] as u32) >= 0x80) {
                k += 1;
            }
            tokens.push(Token::Word(chars[start..k].iter().collect()));
        } else {
            tokens.push(Token::Punct(c));
            k += 1;
        }
    }
    Ok(tokens)
}

fn is_word(token: Option<&Token>, word: &str) -> bool {
    matches!(token, Some(Token::Word(w)) if w.eq_ignore_ascii_case(word))
}

/// The name in a token that names something.
fn name_of(token: &Token) -> Option<String> {
    match token {
        Token::Word(w) | Token::Quoted(w) | Token::Str(w) => Some(w.clone()),
        _ => None,
    }
}

/// Skips a parenthesized group that starts at `k`; returns the index after it.
fn skip_group(tokens: &[Token], mut k: usize) -> Result<usize> {
    let mut depth = 0;
    loop {
        match tokens.get(k) {
            Some(Token::Punct('(')) => depth += 1,
            Some(Token::Punct(')')) => {
                depth -= 1;
                if depth == 0 {
                    return Ok(k + 1);
                }
            }
            None => return Err(Error::Value("malformed database schema".into())),
            _ => {}
        }
        k += 1;
    }
}

const COLUMN_CONSTRAINTS: &[&str] =
    &["CONSTRAINT", "PRIMARY", "NOT", "NULL", "UNIQUE", "CHECK", "DEFAULT", "COLLATE", "REFERENCES", "GENERATED", "AS"];
const TABLE_CONSTRAINTS: &[&str] = &["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"];

/// The value of a DEFAULT clause with the affinity of the column applied, as SQLite fills in a
/// column that a record does not store.
fn default_value(tokens: &[Token], k: &mut usize, declared: &str) -> Result<Value> {
    let bad = || Error::Value("malformed database schema".into());
    let mut negative = false;
    let mut token = tokens.get(*k).ok_or_else(bad)?.clone();
    if token == Token::Punct('(') {
        let end = skip_group(tokens, *k)?;
        let inner = &tokens[*k + 1..end - 1];
        *k = end;
        if inner.len() == 1 || (inner.len() == 2 && matches!(inner[0], Token::Punct('-') | Token::Punct('+'))) {
            let mut j = 0;
            return default_value(inner, &mut j, declared);
        }
        return Err(Error::NotImplemented("xtsql: a default value that is an expression".into()));
    }
    if matches!(token, Token::Punct('-') | Token::Punct('+')) {
        negative = token == Token::Punct('-');
        *k += 1;
        token = tokens.get(*k).ok_or_else(bad)?.clone();
    }
    *k += 1;
    let value = match token {
        Token::Number(text) => {
            let lower = text.to_ascii_lowercase();
            if lower.starts_with("0x") {
                let v = u64::from_str_radix(&lower[2..], 16).map_err(|_| bad())? as i64;
                Value::Int(if negative { v.wrapping_neg() } else { v })
            } else if let Ok(v) = text.parse::<i64>() {
                Value::Int(if negative { -v } else { v })
            } else {
                let v: f64 = text.parse().map_err(|_| bad())?;
                Value::Float(if negative { -v } else { v })
            }
        }
        Token::Str(text) => Value::Text(text.into_bytes()),
        Token::Blob(bytes) => Value::Blob(bytes),
        Token::Word(w) if w.eq_ignore_ascii_case("NULL") => Value::Null,
        Token::Word(w) if w.eq_ignore_ascii_case("TRUE") => Value::Int(1),
        Token::Word(w) if w.eq_ignore_ascii_case("FALSE") => Value::Int(0),
        Token::Word(w) if w.to_ascii_uppercase().starts_with("CURRENT_") => {
            return Err(Error::NotImplemented("xtsql: a default value with the current time".into()));
        }
        _ => return Err(Error::NotImplemented("xtsql: a default value that is an expression".into())),
    };
    Ok(apply_affinity(value, affinity(declared)))
}

/// SQLite's conversion of a value under an affinity.
fn apply_affinity(value: Value, affinity: Affinity) -> Value {
    match (affinity, value) {
        (Affinity::Text, Value::Int(i)) => Value::Text(i.to_string().into_bytes()),
        (Affinity::Text, Value::Float(f)) => Value::Text(sqlite_float(f).into_bytes()),
        (Affinity::Integer | Affinity::Numeric | Affinity::Real, Value::Text(t)) => {
            let s = String::from_utf8_lossy(&t).trim().to_string();
            if let Ok(i) = s.parse::<i64>() {
                if affinity == Affinity::Real { Value::Float(i as f64) } else { Value::Int(i) }
            } else if let Some(f) = s.parse::<f64>().ok().filter(|f| f.is_finite()) {
                if affinity != Affinity::Real && f.fract() == 0.0 && f.abs() < 9.2e18 {
                    Value::Int(f as i64)
                } else {
                    Value::Float(f)
                }
            } else {
                Value::Text(t)
            }
        }
        (Affinity::Integer | Affinity::Numeric, Value::Float(f)) if f.fract() == 0.0 && f.abs() < 9.2e18 => {
            Value::Int(f as i64)
        }
        (_, value) => value,
    }
}

/// The text of a float as SQLite writes it (`%!.15g`).
fn sqlite_float(f: f64) -> String {
    let text = format!("{:.14e}", f);
    let (mantissa, exponent) = text.split_once('e').unwrap();
    let exponent: i32 = exponent.parse().unwrap();
    let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
    if (-5..15).contains(&exponent) {
        let value = format!("{:.*}", (14 - exponent).max(0) as usize, f);
        let value = if value.contains('.') { value.trim_end_matches('0').trim_end_matches('.').to_string() } else { value };
        if value.contains('.') { value } else { format!("{}.0", value) }
    } else {
        format!("{}e{}{:02}", mantissa, if exponent < 0 { '-' } else { '+' }, exponent.abs())
    }
}

fn parse_create_table(sql: &str) -> Result<Table> {
    let bad = || Error::Value("malformed database schema".into());
    let tokens = tokenize(sql)?;
    let mut k = 0;
    if !is_word(tokens.get(k), "CREATE") {
        return Err(bad());
    }
    k += 1;
    while is_word(tokens.get(k), "TEMP") || is_word(tokens.get(k), "TEMPORARY") {
        k += 1;
    }
    if !is_word(tokens.get(k), "TABLE") {
        return Err(bad());
    }
    k += 1;
    if is_word(tokens.get(k), "IF") {
        k += 3;
    }
    k += 1;
    if tokens.get(k) == Some(&Token::Punct('.')) {
        k += 2;
    }
    if is_word(tokens.get(k), "AS") {
        return Err(Error::NotImplemented("xtsql: CREATE TABLE AS".into()));
    }
    if tokens.get(k) != Some(&Token::Punct('(')) {
        return Err(bad());
    }
    let end = skip_group(&tokens, k)?;
    let body = &tokens[k + 1..end - 1];
    let mut table = Table { columns: Vec::new(), primary: Vec::new(), without_rowid: false };
    // the definitions, split at top-level commas
    let mut parts: Vec<&[Token]> = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for (j, token) in body.iter().enumerate() {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => depth -= 1,
            Token::Punct(',') if depth == 0 => {
                parts.push(&body[start..j]);
                start = j + 1;
            }
            _ => {}
        }
    }
    parts.push(&body[start..]);
    let mut constraints = false;
    for part in parts {
        if part.is_empty() {
            return Err(bad());
        }
        let first_is_constraint = TABLE_CONSTRAINTS.iter().any(|w| is_word(part.first(), w))
            && !matches!(part.get(1), None | Some(Token::Punct(',')));
        if constraints || (first_is_constraint && matches!(part[0], Token::Word(_))) {
            constraints = true;
            let mut j = 0;
            if is_word(part.get(j), "CONSTRAINT") {
                j += 2;
            }
            if is_word(part.get(j), "PRIMARY") {
                let open = j + 2;
                let close = skip_group(part, open)?;
                let mut names = Vec::new();
                let mut depth = 0;
                let mut expect = true;
                for token in &part[open + 1..close - 1] {
                    match token {
                        Token::Punct('(') => depth += 1,
                        Token::Punct(')') => depth -= 1,
                        Token::Punct(',') if depth == 0 => expect = true,
                        t if expect && depth == 0 => {
                            if let Some(n) = name_of(t) {
                                names.push(n);
                            }
                            expect = false;
                        }
                        _ => {}
                    }
                }
                for name in names {
                    let index = table
                        .columns
                        .iter()
                        .position(|c| c.name.eq_ignore_ascii_case(&name))
                        .ok_or_else(bad)?;
                    table.primary.push(index);
                }
            }
            continue;
        }
        let name = name_of(&part[0]).ok_or_else(bad)?;
        let mut j = 1;
        let mut declared: Vec<String> = Vec::new();
        while j < part.len() {
            let token = &part[j];
            if COLUMN_CONSTRAINTS.iter().any(|w| is_word(Some(token), w)) {
                break;
            }
            match token {
                Token::Word(w) | Token::Quoted(w) => declared.push(w.clone()),
                Token::Punct('(') => {
                    let close = skip_group(part, j)?;
                    let inner: Vec<String> = part[j..close]
                        .iter()
                        .map(|t| match t {
                            Token::Word(w) | Token::Number(w) | Token::Quoted(w) => w.clone(),
                            Token::Punct(c) => c.to_string(),
                            _ => String::new(),
                        })
                        .collect();
                    let last = declared.pop().unwrap_or_default();
                    declared.push(format!("{}{}", last, inner.join("")));
                    j = close;
                    continue;
                }
                _ => {}
            }
            j += 1;
        }
        let mut column = Column {
            name,
            declared: declared.join(" "),
            primary_key: false,
            primary_desc: false,
            default: Value::Null,
            generated_virtual: false,
        };
        while j < part.len() {
            let token = &part[j];
            if is_word(Some(token), "PRIMARY") {
                column.primary_key = true;
                j += 2;
                if is_word(part.get(j), "DESC") {
                    column.primary_desc = true;
                }
                continue;
            }
            if is_word(Some(token), "DEFAULT") {
                j += 1;
                column.default = default_value(part, &mut j, &column.declared)?;
                continue;
            }
            if is_word(Some(token), "GENERATED") || is_word(Some(token), "AS") {
                let mut m = j;
                while m < part.len() && part[m] != Token::Punct('(') {
                    m += 1;
                }
                let close = skip_group(part, m)?;
                column.generated_virtual = !is_word(part.get(close), "STORED");
                j = close;
                continue;
            }
            if token == &Token::Punct('(') {
                j = skip_group(part, j)?;
                continue;
            }
            j += 1;
        }
        table.columns.push(column);
    }
    let mut rest = end;
    while rest < tokens.len() {
        if is_word(tokens.get(rest), "WITHOUT") && is_word(tokens.get(rest + 1), "ROWID") {
            table.without_rowid = true;
        }
        rest += 1;
    }
    if table.columns.is_empty() {
        return Err(bad());
    }
    Ok(table)
}
