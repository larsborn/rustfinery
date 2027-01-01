//! A port of the parts of python-idb 0.8.0 that the unit `idb` reaches: the IDB/I64 container
//! (`idb.fileformat.IDB`), the B-tree of the ID0 section, netnodes (`idb.netnode`), the sections
//! ID1, NAM and TIL as far as parsing them can fail, the type deserialisation of the TIL section
//! (`idb.typeinf`), and `idb.analysis.Root` with its `IdaInfo` structure.
//!
//! python-idb parses with `vstruct`, which has peculiar semantics that are reproduced here: byte
//! fields are cut silently at the end of the buffer while numeric fields fail; offsets can run
//! past the end of the buffer or become negative, and slices then follow Python's slice rules.
//! Errors keep the Python exception class ([`Kind`]) because python-idb catches some of them
//! (`KeyError`, `IndexError`, `OverflowError`) and lets the others through.

pub mod btree;
pub mod netnode;
pub mod sections;
pub mod typeinf;

use std::fmt;

pub use btree::{Cursor, Id0};
pub use netnode::{make_key, NodeId};

/// The Python exception class of a failure in python-idb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Key,
    Index,
    Attribute,
    Overflow,
    Type,
    /// `struct.error`
    Struct,
    Value,
    Runtime,
    /// `zlib.error`
    Zlib,
    /// A plain `Exception`, raised by vstruct.
    Exception,
    UnicodeDecode,
    NotImplemented,
    Recursion,
    Memory,
    /// Python does not terminate (or exhausts the memory slowly); the port stops with an error.
    Hang,
}

impl Kind {
    /// The name of the Python exception class.
    pub fn python_name(self) -> &'static str {
        match self {
            Kind::Key => "KeyError",
            Kind::Index => "IndexError",
            Kind::Attribute => "AttributeError",
            Kind::Overflow => "OverflowError",
            Kind::Type => "TypeError",
            Kind::Struct => "error",
            Kind::Value => "ValueError",
            Kind::Runtime => "RuntimeError",
            Kind::Zlib => "error",
            Kind::Exception => "Exception",
            Kind::UnicodeDecode => "UnicodeDecodeError",
            Kind::NotImplemented => "NotImplementedError",
            Kind::Recursion => "RecursionError",
            Kind::Memory => "MemoryError",
            Kind::Hang => "Hang",
        }
    }
}

/// An exception raised by python-idb.
#[derive(Debug, Clone)]
pub struct PyErr {
    pub kind: Kind,
    pub message: String,
}

impl PyErr {
    pub fn new(kind: Kind, message: impl Into<String>) -> PyErr {
        PyErr { kind, message: message.into() }
    }

    pub fn is(&self, kind: Kind) -> bool {
        self.kind == kind
    }
}

impl fmt::Display for PyErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.python_name(), self.message)
    }
}

impl From<PyErr> for crate::error::Error {
    fn from(e: PyErr) -> Self {
        use crate::error::Error;
        let text = e.to_string();
        match e.kind {
            Kind::Key => Error::Key(text),
            Kind::Index => Error::Index(text),
            Kind::Type => Error::Type(text),
            Kind::Overflow => Error::Overflow(text),
            _ => Error::Value(text),
        }
    }
}

pub type PyResult<T> = std::result::Result<T, PyErr>;

pub(crate) fn err<T>(kind: Kind, message: impl Into<String>) -> PyResult<T> {
    Err(PyErr::new(kind, message))
}

/// Requests for memory beyond this size fail with `MemoryError` in the port. vstruct pads byte
/// fields to their declared length (`bytes.ljust`) before it parses them, so a damaged length
/// field makes Python allocate that much; whether that succeeds depends on the machine.
pub const MEMORY_LIMIT: u128 = 1 << 32;

/// `bytes.ljust(size)` as vstruct calls it for a byte field of the given length.
pub(crate) fn allocation(size: u128) -> PyResult<()> {
    if size > i64::MAX as u128 {
        return err(Kind::Overflow, "cannot fit 'int' into an index-sized integer");
    }
    if size >= MEMORY_LIMIT {
        return err(Kind::Memory, "");
    }
    Ok(())
}

/// `buf[start:stop]` with Python's rules for negative and out of range indices.
pub fn pyslice(buf: &[u8], start: i128, stop: i128) -> &[u8] {
    let len = buf.len() as i128;
    let norm = |i: i128| if i < 0 { (i + len).max(0) } else { i.min(len) };
    let (a, b) = (norm(start), norm(stop));
    if b <= a {
        &[]
    } else {
        &buf[a as usize..b as usize]
    }
}

/// `struct.unpack('<' + fmt, buf[offset:offset + n])` for an unsigned integer of `n` bytes, as a
/// vstruct number field parses it.
pub fn unpack_le(buf: &[u8], offset: i128, n: usize) -> PyResult<u64> {
    let b = pyslice(buf, offset, offset + n as i128);
    if b.len() != n {
        return err(Kind::Struct, format!("unpack requires a buffer of {} bytes", n));
    }
    Ok(b.iter().rev().fold(0u64, |acc, &x| (acc << 8) | x as u64))
}

/// `bytes.find(b'\0', offset)`
pub(crate) fn find_nul(buf: &[u8], offset: usize) -> Option<usize> {
    if offset > buf.len() {
        return None;
    }
    buf[offset..].iter().position(|&b| b == 0).map(|p| p + offset)
}

/// The value of a section of the file; `None` for an offset of zero.
#[derive(Debug, Clone)]
pub struct Section {
    pub compressed: bool,
    pub contents: Vec<u8>,
}

/// A parsed IDA database: `idb.fileformat.IDB` after `vsParse`.
pub struct Idb {
    pub wordsize: usize,
    pub version: u16,
    pub sections: Vec<Option<Section>>,
    pub id0: Option<Id0>,
    pub til: Option<sections::Til>,
}

const SECTION_NAMES: [&str; 6] = ["id0", "id1", "nam", "seg", "til", "id2"];

impl Idb {
    /// `idb.from_buffer(data)`: parses the header, all sections, and the sections ID0, ID1, NAM
    /// and TIL; the TIL section also reads `Root(db).idainfo`.
    pub fn parse(data: &[u8]) -> PyResult<Idb> {
        // FileHeader.__init__ reads the version before anything else
        let version = unpack_le(data, 0x1E, 2)? as u16;
        let offsets: Vec<u64> = if version <= 4 {
            if data.len() < 64 {
                return err(Kind::Struct, "Failed to parse field `FileHeader`");
            }
            let mut o: Vec<u64> = (0..5).map(|k| unpack_le(data, 6 + 4 * k, 4).unwrap()).collect();
            o.push(unpack_le(data, 56, 4)?);
            o
        } else {
            if data.len() < 88 {
                return err(Kind::Struct, "Failed to parse field `FileHeader`");
            }
            vec![
                unpack_le(data, 6, 8)?,
                unpack_le(data, 14, 8)?,
                unpack_le(data, 32, 8)?,
                unpack_le(data, 40, 8)?,
                unpack_le(data, 48, 8)?,
                unpack_le(data, 76, 8)?,
            ]
        };
        let wordsize = match &data[..4] {
            b"IDA1" => 4,
            b"IDA2" => 8,
            other => {
                return err(Kind::Runtime, format!("unexpected file signature: {:?}", other));
            }
        };
        let mut idb = Idb { wordsize, version, sections: Vec::new(), id0: None, til: None };
        for &offset in &offsets {
            if offset == 0 {
                idb.sections.push(None);
                continue;
            }
            let start = (offset as u128).min(data.len() as u128) as usize;
            idb.sections.push(Some(parse_section(&data[start..], version)?));
        }
        for (i, name) in SECTION_NAMES.iter().enumerate() {
            let Some(section) = idb.sections[i].as_ref() else { continue };
            let contents = section.contents.clone();
            match *name {
                "id0" => idb.id0 = Some(Id0::parse(contents, wordsize)?),
                "id1" => sections::parse_id1(&contents, wordsize)?,
                "nam" => sections::parse_nam(&contents, wordsize)?,
                "til" => {
                    let til = sections::Til::parse(&contents)?;
                    // s.inf = Root(self).idainfo
                    let root = Root::new(&idb)?;
                    let info = root.supval(0x41B994, 'S')?;
                    sections::check_idainfo(&info, wordsize)?;
                    idb.til = Some(til);
                }
                _ => {}
            }
        }
        Ok(idb)
    }

    /// The ID0 section; python-idb fails with `AttributeError` on `None.find` without it.
    pub fn id0(&self) -> PyResult<&Id0> {
        match &self.id0 {
            Some(id0) => Ok(id0),
            None => err(Kind::Attribute, "'NoneType' object has no attribute 'find'"),
        }
    }

    /// `Netnode(db, name)` for a string: resolves the name to a node id.
    pub fn netnode(&self, name: &str) -> PyResult<NodeId> {
        let cursor = self.id0()?.find(&netnode::name_key(name))?;
        Ok(netnode::as_uint(&cursor.value()))
    }

    /// `Netnode.get_val(index, tag)`
    pub fn get_val(&self, node: NodeId, tag: char, index: Option<i64>) -> PyResult<Vec<u8>> {
        let key = make_key(node, tag, index, self.wordsize)?;
        let id0 = self.id0()?;
        Ok(id0.find(&key)?.value())
    }

    /// `IDAPython(db)`: the constructor of `ida_struct` iterates the netnode `$ structs` and that
    /// of `ida_typeinf` reads `db.til.types`.
    pub fn idapython(&self) -> PyResult<()> {
        let node = self.netnode("$ structs")?;
        let id0 = self.id0()?;
        for entry in id0.tag_entries(node, 'A', self.wordsize)? {
            let (_, value) = entry?;
            // idb.netnode.as_uint(entry.value) - 1: as_uint returns a RuntimeError instance for
            // other lengths, and subtracting from it fails
            if !matches!(value.len(), 1 | 2 | 4 | 8) {
                return err(Kind::Type, "unsupported operand type(s) for -: 'RuntimeError' and 'int'");
            }
        }
        if self.til.is_none() {
            return err(Kind::Attribute, "'NoneType' object has no attribute 'types'");
        }
        Ok(())
    }
}

/// `Section.vsParse` for the section at the start of `buf`.
fn parse_section(buf: &[u8], version: u16) -> PyResult<Section> {
    let method = unpack_le(buf, 0, 1)?;
    let (length, head) = if version <= 4 { (unpack_le(buf, 1, 4)?, 5) } else { (unpack_le(buf, 1, 8)?, 9) };
    allocation(length as u128)?;
    let raw = pyslice(buf, head, head + length as i128);
    if method == 0 {
        return Ok(Section { compressed: false, contents: raw.to_vec() });
    }
    match crate::image::inflate::zlib_decompress(raw) {
        Some(contents) => Ok(Section { compressed: true, contents }),
        None => err(Kind::Zlib, "Error while decompressing data"),
    }
}

/// `idb.analysis.Root(db)`: resolves the netnode `Root Node` and reads its version altval.
pub struct Root<'a> {
    pub idb: &'a Idb,
    pub node: NodeId,
}

impl<'a> Root<'a> {
    pub fn new(idb: &'a Idb) -> PyResult<Root<'a>> {
        let node = idb.netnode("Root Node")?;
        // idb_version = Netnode(db, "Root Node").altval(index=-1); the value is not used
        let again = idb.netnode("Root Node")?;
        idb.get_val(again, 'A', Some(-1))?;
        Ok(Root { idb, node })
    }

    pub fn supval(&self, index: i64, tag: char) -> PyResult<Vec<u8>> {
        self.idb.get_val(self.node, tag, Some(index))
    }

    /// The default value of the node (tag `V` without index).
    pub fn valobj(&self, tag: char) -> PyResult<Vec<u8>> {
        self.idb.get_val(self.node, tag, None)
    }
}
