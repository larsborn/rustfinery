//! `xtpyi`: extracts files from a PyInstaller archive.
//!
//! A port of `refinery/units/formats/archive/xtpyi.py`. The CArchive is found by its cookie,
//! or for a PE file without a cookie by a search for a damaged one behind the PE body. Its
//! entries are listed with the meta variable `type`; Python modules get the `.pyc` extension
//! and the magic header of the embedded PYZ archive. With `-y`, the PYZ archives are opened as
//! well: their table of contents is a marshalled Python object (see [`marshal`]).
//!
//! The decompiled items of `-c` and `-yy` come from `refinery.lib.py.decompile_buffer`, which is
//! `crate::pylib::decompile_buffer` with the decompilers of `crate::decompile`. A module whose
//! name ends in `crypto_key` is decompiled while the archive is parsed: the first string literal
//! of 16 characters in its source is the AES key of the encrypted PYZ entries.

mod magics;
pub mod marshal;

use std::borrow::Cow;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::pe::{self, DirectoryType, ParserConfig};
use crate::extract::{number_repeated_names, Item, PathExtractor};
use crate::units::compression::zl::{Inflater, Outcome};
use crate::value::Value;

use marshal::Obj;

// The character classes of Python 3.13, shared with the script deobfuscators by path.
#[path = "../../../scripts/base/unitables.rs"]
#[allow(dead_code)]
mod unitables;

/// Extracts and decompiles files from a Python Installer (aka PyInstaller) archive.
#[derive(Default)]
pub struct XtPyi;

const COOKIE: &[u8] = b"MEI\x0C\x0B\x0A\x0B\x0E";

/// `decompile_buffer(data, name)`
fn decompile_buffer(data: &[u8], name: &str) -> Result<Vec<u8>> {
    crate::pylib::decompile_buffer(data, Some(name))
}

/// The extraction function of `make_decompiled_item`: a module of the CArchive, which lacks the
/// magic header, is decompiled with each magic signature of the PYZ archives until that works.
fn decompile_module(data: &[u8], magics: &[Vec<u8>], name: &str) -> Result<Vec<u8>> {
    if magics.iter().any(|m| data.len() >= 4 && data[..4] == m[..4]) {
        return decompile_buffer(data, name);
    }
    let mut error = None;
    for magic in magics {
        let mut prefixed = magic.clone();
        prefixed.extend_from_slice(data);
        match decompile_buffer(&prefixed, name) {
            Ok(result) => return Ok(result),
            Err(e) => error = Some(crate::decompile::engine::message(&e)),
        }
    }
    let error = error.unwrap_or_else(|| "None".to_string());
    let lines: Vec<String> =
        crate::decompile::engine::splitlines_keepends(&error).iter().map(|line| format!("# {}", line)).collect();
    Ok(lines.join("\n").into_bytes())
}

/// `AES.new(key, AES.MODE_CFB, data[:16]).decrypt(data[16:])` with the default segment size of
/// pycryptodome, 8 bits, followed by `zlib.decompress`.
fn decrypt_entry(data: &[u8], key: &[u8; 16]) -> Result<Vec<u8>> {
    use cipher::{BlockCipherEncrypt, KeyInit};
    let cipher = aes::Aes128::new_from_slice(key).map_err(|_| Error::Value("Incorrect AES key length".into()))?;
    if data.len() < 16 {
        return Err(Error::Value(format!("Incorrect IV length (it must be 16 bytes long)")));
    }
    let mut register = [0u8; 16];
    register.copy_from_slice(&data[..16]);
    let mut plain = Vec::with_capacity(data.len() - 16);
    for &c in &data[16..] {
        let mut block = register;
        cipher.encrypt_block((&mut block).into());
        plain.push(c ^ block[0]);
        register.copy_within(1.., 0);
        register[15] = c;
    }
    inflate(&plain)
}

fn in_table(table: &[(u32, u32)], code: u32) -> bool {
    table
        .binary_search_by(|(a, b)| {
            if code < *a {
                std::cmp::Ordering::Greater
            } else if code > *b {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// `str.isspace` for one character.
fn is_space(c: char) -> bool {
    if c.is_ascii() {
        return matches!(c as u32, 9..=13 | 28..=32);
    }
    in_table(unitables::SPACE, c as u32)
}

/// `str.isprintable` for one character.
fn is_printable(c: char) -> bool {
    let code = c as u32;
    if code < 0x7F {
        return code >= 0x20;
    }
    in_table(unitables::PRINTABLE, code)
}

/// `bytes.decode('utf8', 'backslashreplace')`.
fn decode_backslashreplace(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.utf8_chunks() {
        out.push_str(chunk.valid());
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{:02x}", b));
        }
    }
    out
}

/// `ntpath.splitext`: the path without its extension.
fn splitext(path: &str) -> &str {
    let sep = path.rfind(['\\', '/']).map(|k| k as i64).unwrap_or(-1);
    let Some(dot) = path.rfind('.') else { return path };
    if dot as i64 <= sep {
        return path;
    }
    let filename = (sep + 1) as usize;
    if path[filename..dot].bytes().any(|b| b != b'.') {
        return &path[..dot];
    }
    path
}

/// `zlib.decompress(data)`.
fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut z = Inflater::new(data, 15);
    match z.feed(data.len()) {
        Ok(Outcome::Eof) => Ok(std::mem::take(&mut z.out)),
        Ok(Outcome::More) => {
            Err(Error::Value("Error -5 while decompressing data: incomplete or truncated stream".into()))
        }
        Err(message) => Err(Error::Value(format!("Error -3 while decompressing data: {}", message))),
    }
}

/// `decompress_peek`: whether the first 512 bytes decompress to something without an error.
fn decompress_peek(data: &[u8]) -> bool {
    let head = &data[..data.len().min(512)];
    let mut z = Inflater::new(head, 15);
    z.feed(head.len()).is_ok() && !z.out.is_empty()
}

/// A cursor on a buffer with the semantics of refinery's `StructReader`.
struct Stream<'a> {
    data: &'a [u8],
    pos: usize,
}

fn eof(size: usize) -> Error {
    Error::Value(format!("Unexpected end of buffer while reading {} bytes.", size))
}

impl<'a> Stream<'a> {
    fn new(data: &'a [u8]) -> Stream<'a> {
        Stream { data, pos: 0 }
    }

    /// `seekset`: a negative offset counts from the end.
    fn seekset(&mut self, offset: i128) {
        let len = self.data.len() as i128;
        let pos = if offset < 0 { (len + offset).max(0) } else { offset.min(len) };
        self.pos = pos as usize;
    }

    /// `seek` with `SEEK_SET`, which refuses negative offsets.
    fn seek(&mut self, offset: i128) -> Result<()> {
        if offset < 0 {
            return Err(Error::Value("no negative offsets allowed for SEEK_SET.".into()));
        }
        self.seekset(offset);
        Ok(())
    }

    /// `read(size)`: everything that is left for a negative size or `None`.
    fn read(&mut self, size: Option<i128>) -> &'a [u8] {
        let rest = self.data.len() - self.pos;
        let n = match size {
            Some(n) if n >= 0 => (n.min(rest as i128)) as usize,
            _ => rest,
        };
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        out
    }

    fn read_exactly(&mut self, size: usize) -> Result<&'a [u8]> {
        let out = self.read(Some(size as i128));
        if out.len() < size {
            return Err(eof(size));
        }
        Ok(out)
    }

    fn i32(&mut self) -> Result<i32> {
        let b = self.read_exactly(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(self.i32()? as u32)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.read_exactly(1)?[0])
    }
}

/// `PiType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PiType {
    Binary,
    Dependency,
    Pyz,
    Package,
    Module,
    Source,
    Data,
    RuntimeOption,
    Splash,
    Unknown,
    Decompiled,
    UserCode,
}

impl PiType {
    fn from_code(code: &[u8]) -> Option<PiType> {
        Some(match code {
            b"b" => PiType::Binary,
            b"d" => PiType::Dependency,
            b"z" | b"Z" => PiType::Pyz,
            b"M" => PiType::Package,
            b"m" => PiType::Module,
            b"s" => PiType::Source,
            b"x" => PiType::Data,
            b"o" => PiType::RuntimeOption,
            b"l" => PiType::Splash,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            PiType::Binary => "BINARY",
            PiType::Dependency => "DEPENDENCY",
            PiType::Pyz => "PYZ",
            PiType::Package => "PACKAGE",
            PiType::Module => "MODULE",
            PiType::Source => "SOURCE",
            PiType::Data => "DATA",
            PiType::RuntimeOption => "RUNTIME_OPTION",
            PiType::Splash => "SPLASH",
            PiType::Unknown => "UNKNOWN",
            PiType::Decompiled => "DECOMPILED",
            PiType::UserCode => "USERCODE",
        }
    }
}

/// The data of a file in the archive.
enum Content<'a> {
    Ready(Cow<'a, [u8]>),
    Zlib(Cow<'a, [u8]>),
    /// A PYZ entry that is encrypted with the key from the `crypto_key` module.
    Encrypted(Cow<'a, [u8]>, [u8; 16]),
    /// `make_decompiled_item`: a module of the CArchive, decompiled.
    Decompiled { data: Vec<u8>, magics: Vec<Vec<u8>>, name: String },
    /// A module of a PYZ archive, decompiled after the magic of the archive was put in front.
    PyzDecompiled { data: Box<Content<'a>>, magic: Vec<u8>, name: String },
}

impl Content<'_> {
    /// Computes the data.
    fn compute(&self) -> Result<Vec<u8>> {
        match self {
            Content::Ready(data) => Ok(data.to_vec()),
            Content::Zlib(data) => inflate(data),
            Content::Encrypted(data, key) => decrypt_entry(data, key),
            Content::Decompiled { data, magics, name } => decompile_module(data, magics, name),
            Content::PyzDecompiled { data, magic, name } => {
                let mut data = data.compute()?;
                if data[..data.len().min(4)] != magic[..4] {
                    let mut prefixed = magic.clone();
                    prefixed.extend_from_slice(&data);
                    data = prefixed;
                }
                decompile_buffer(&data, name)
            }
        }
    }
}

/// `PiMeta`.
struct PiMeta<'a> {
    ty: PiType,
    name: String,
    content: Content<'a>,
}

impl<'a> PiMeta<'a> {
    /// `PiMeta.unpack`: computes the data now and keeps it.
    fn unpack(&mut self) -> Result<&[u8]> {
        if !matches!(self.content, Content::Ready(_)) {
            let data = self.content.compute()?;
            self.content = Content::Ready(Cow::Owned(data));
        }
        match &self.content {
            Content::Ready(data) => Ok(data),
            _ => unreachable!(),
        }
    }

}

/// `PiTOCEntry`.
struct TocEntry {
    offset: i32,
    size_of_compressed_data: i32,
    is_compressed: bool,
    ty: PiType,
    name: String,
}

fn toc_entry(reader: &mut Stream, args: &Args) -> Result<TocEntry> {
    let start = reader.pos;
    let size_of_entry = reader.i32()?;
    let offset = reader.i32()?;
    let size_of_compressed_data = reader.i32()?;
    let _size_of_uncompressed_data = reader.i32()?;
    let is_compressed = reader.byte()? != 0;
    let entry_type = reader.read(Some(1));
    let name_length = size_of_entry as i128 - (reader.pos - start) as i128;
    if name_length > 0x1000 {
        return Err(Error::Value(format!("Refusing to process TOC entry with name of size {}.", name_length)));
    }
    let raw = reader.read(Some(name_length));
    let raw = match raw.iter().position(|b| *b == 0) {
        Some(k) => &raw[..k],
        None => raw,
    };
    let name = decode_backslashreplace(raw);
    if !name.chars().all(|c| is_space(c) || is_printable(c)) {
        return Err(Error::Value("Refusing to process TOC entry with non-printable name.".into()));
    }
    let ty = match PiType::from_code(entry_type) {
        Some(ty) => ty,
        None => {
            args.log_warn(format!("unknown type {} in field {}", crate::value::bytes_repr(entry_type), name));
            PiType::Unknown
        }
    };
    Ok(TocEntry { offset, size_of_compressed_data, is_compressed, ty, name })
}

/// `version2tuple` for the version string of the cookie: the digits of a number joined by dots.
fn version_padding(version: &str) -> Result<usize> {
    let invalid = || Error::Value(version.to_string());
    let digits: Vec<u32> = version.split('.').map(|d| d.parse::<u32>().unwrap_or(0)).collect();
    // `^(\d)\.(\d+)(?:\.(\d+))?`: the string has a dot after its first digit.
    if digits.len() < 2 {
        return Err(invalid());
    }
    let vtuple = (digits[0], digits[1], digits.get(2).copied().unwrap_or(0));
    let mut padding = 4;
    if vtuple >= (3, 3, 0) {
        padding += 4;
    }
    if vtuple >= (3, 7, 0) {
        padding += 4;
    }
    Ok(padding)
}

/// `PYZ`: the header of a PYZ archive in a buffer.
struct Pyz<'a> {
    buffer: Cow<'a, [u8]>,
    base: usize,
    magic: Vec<u8>,
    toc_offset: i32,
}

impl<'a> Pyz<'a> {
    fn parse(buffer: Cow<'a, [u8]>, base: usize, version: &str) -> Result<Pyz<'a>> {
        let (magic, toc_offset) = {
            let mut reader = Stream::new(&buffer);
            reader.pos = base;
            let _signature = reader.read(Some(4));
            let magic = reader.read(Some(4)).to_vec();
            let known = magics::MAGICS.iter().find(|(m, _)| m[..] == magic[..]).map(|(_, p)| *p as usize);
            let padding = match known {
                Some(padding) => padding,
                None => version_padding(version)?,
            };
            let mut magic = magic;
            magic.resize(magic.len() + padding, 0);
            (magic, reader.i32()?)
        };
        Ok(Pyz { buffer, base, magic, toc_offset })
    }

    /// A slice of the buffer of the archive.
    fn slice(&self, data: &[u8]) -> Cow<'a, [u8]> {
        match &self.buffer {
            Cow::Borrowed(buffer) => {
                let start = data.as_ptr() as usize - buffer.as_ptr() as usize;
                Cow::Borrowed(&buffer[start..start + data.len()])
            }
            Cow::Owned(_) => Cow::Owned(data.to_vec()),
        }
    }

    /// `PYZ.unpack`: the entries of the archive.
    fn unpack(&self, decompile: bool, key: Option<[u8; 16]>, args: &Args) -> Result<Vec<PiMeta<'a>>> {
        let mut reader = Stream::new(&self.buffer);
        reader.seek(self.base as i128 + self.toc_offset as i128)?;
        let toc = marshal::loads(reader.read(None))?;
        let toc = match toc {
            Obj::Dict(items) => items,
            Obj::List(list) => match dict_from_list(list) {
                Some(items) => items,
                None => return Ok(Vec::new()),
            },
            _ => return Err(Error::Type("the table of contents is not a dictionary".into())),
        };
        let attempts = toc.len();
        let mut failures = 0usize;
        let mut entries = Vec::new();
        for (name, value) in toc {
            let name = match name {
                Obj::Str(name) => name,
                Obj::Bytes(name) => String::from_utf8(name)
                    .map_err(|_| Error::Value("'utf-8' codec can't decode the name of a PYZ entry".into()))?,
                _ => return Err(Error::Type("decoding to str: need a bytes-like object".into())),
            };
            let [pzt, offset, length] = unpack_three(value)?;
            let pzt = match pzt {
                Obj::Bool(_) | Obj::Int(_) | Obj::Float(_) | Obj::Complex(..) => {
                    [0, 1, 2].into_iter().find(|k| pzt.py_eq(&Obj::Int(*k))).unwrap_or(2)
                }
                _ => 2,
            };
            let mut name = name.replace('.', "/");
            if pzt == 1 {
                name = format!("{}/__init__", name);
            }
            let offset = int_of(&offset).ok_or_else(|| Error::Type("invalid offset of a PYZ entry".into()))?;
            let length = match length {
                Obj::None => None,
                other => Some(int_of(&other).ok_or_else(|| Error::Type("invalid length of a PYZ entry".into()))?),
            };
            reader.seek(self.base as i128 + offset)?;
            let data = reader.read(length);
            let content = if let Some(key) = key {
                Content::Encrypted(self.slice(data), key)
            } else if decompress_peek(data) {
                Content::Zlib(self.slice(data))
            } else {
                failures += 1;
                continue;
            };
            let ty = if decompile && pzt <= 1 {
                let data = Box::new(match &content {
                    Content::Encrypted(data, key) => Content::Encrypted(data.clone(), *key),
                    Content::Zlib(data) => Content::Zlib(data.clone()),
                    _ => unreachable!(),
                });
                let decompiled = Content::PyzDecompiled { data, magic: self.magic.clone(), name: name.clone() };
                entries.push(PiMeta { ty: PiType::Decompiled, name: format!("{}.py", name), content: decompiled });
                name = format!("{}.pyc", name);
                PiType::Source
            } else {
                PiType::Data
            };
            entries.push(PiMeta { ty, name, content });
        }
        if key.is_some() {
            if failures >= 6 {
                args.log_warn(format!("pyz decompression failed for {} additional items", failures - 5));
            }
        } else if failures * 10 > attempts * 7 {
            args.log_debug(format!("decompression failed for {} of {} PYZ entries", failures, attempts));
            entries.clear();
        }
        Ok(entries)
    }
}

/// An integer as Python uses it for arithmetic; `bool` is an integer.
fn int_of(obj: &Obj) -> Option<i128> {
    match obj {
        Obj::Int(i) => Some(*i),
        Obj::Bool(b) => Some(*b as i128),
        _ => None,
    }
}

/// The items of an iterable that has to have exactly the given number of them.
fn unpack_items(obj: Obj, count: usize) -> Option<Vec<Obj>> {
    let items: Vec<Obj> = match obj {
        Obj::Tuple(items) | Obj::List(items) => items,
        Obj::Bytes(bytes) => bytes.into_iter().map(|b| Obj::Int(b as i128)).collect(),
        Obj::Str(text) => text.chars().map(|c| Obj::Str(c.to_string())).collect(),
        Obj::Dict(items) => items.into_iter().map(|(k, _)| k).collect(),
        // A set iterates in the order in which marshal wrote it, which is how it was iterated
        // when it was written.
        Obj::Set(items) | Obj::FrozenSet(items) => items,
        _ => return None,
    };
    (items.len() == count).then_some(items)
}

fn unpack_three(value: Obj) -> Result<[Obj; 3]> {
    match unpack_items(value, 3) {
        Some(items) => {
            let mut it = items.into_iter();
            Ok([it.next().unwrap(), it.next().unwrap(), it.next().unwrap()])
        }
        None => Err(Error::Value("cannot unpack the value of a PYZ entry into three items".into())),
    }
}

/// `dict(list)`; `None` where that fails.
fn dict_from_list(list: Vec<Obj>) -> Option<Vec<(Obj, Obj)>> {
    let mut items = Vec::new();
    for element in list {
        let pair = unpack_items(element, 2)?;
        let mut it = pair.into_iter();
        let (key, value) = (it.next().unwrap(), it.next().unwrap());
        if !key.hashable() {
            return None;
        }
        marshal::dict_insert(&mut items, key, value);
    }
    Some(items)
}

/// `_read_libname`: the name of the Python library after the cookie, if there is one.
fn read_libname(reader: &mut Stream) -> Option<String> {
    let position = reader.pos;
    let Ok(block) = reader.read_exactly(64) else {
        reader.pos = position;
        return None;
    };
    let valid = (|| {
        let k = block.iter().position(|b| *b == 0)?;
        let rest = &block[k + 1..];
        let libname = std::str::from_utf8(&block[..k]).ok()?;
        let ok = rest.iter().all(|b| *b == 0)
            && rest.len() >= 10
            && !libname.is_empty()
            && libname.chars().all(|c| is_space(c) || ('!'..='~').contains(&c));
        ok.then(|| libname.to_string())
    })();
    if valid.is_none() {
        reader.pos = position;
    }
    valid
}

/// `PyInstallerArchiveEpilogue`: the files of the archive whose cookie is at the given offset.
fn parse_archive<'a>(data: &'a [u8], cookie: usize, unmarshal: u8, decompile: bool, args: &Args) -> Result<Vec<PiMeta<'a>>> {
    let mut reader = Stream::new(data);
    reader.seekset(cookie as i128);
    let signature = reader.read_exactly(8)?;
    let size = reader.i32()?;
    let toc_offset = reader.i32()?;
    let toc_length = reader.i32()?;
    let py_version = reader.u32()?.to_string().chars().map(String::from).collect::<Vec<_>>().join(".");
    let py_libname = read_libname(&mut reader);
    let offset = reader.pos as i128 - size as i128;
    args.log_info(format!("Signature: {}", crate::value::bytes_repr(signature)));
    if let Some(libname) = &py_libname {
        args.log_debug(format!("python library: {}", libname));
    }

    let mut toc: Vec<TocEntry> = Vec::new();
    let toc_end = offset + toc_offset as i128 + toc_length as i128;
    reader.seekset(offset + toc_offset as i128);
    while (reader.pos as i128) < toc_end {
        match toc_entry(&mut reader, args) {
            Ok(entry) => toc.push(entry),
            Err(Error::Value(message)) if message.starts_with("Unexpected end of buffer") => {
                args.log_warn("end of file while reading TOC");
                break;
            }
            Err(error) => {
                args.log_warn(format!("unexpected error while reading TOC: {}", error.message()));
                break;
            }
        }
    }

    for entry in toc.iter_mut() {
        if entry.ty == PiType::Pyz && splitext(&entry.name) == entry.name {
            entry.name = format!("{}.pyz", entry.name);
        }
    }

    // `extract`: the data of every entry.
    let mut items: Vec<PiMeta<'a>> = Vec::with_capacity(toc.len());
    for entry in &toc {
        reader.seek(offset + entry.offset as i128)?;
        let chunk = reader.read(Some(entry.size_of_compressed_data as i128));
        let content = if entry.is_compressed { Content::Zlib(Cow::Borrowed(chunk)) } else { Content::Ready(Cow::Borrowed(chunk)) };
        items.push(PiMeta { ty: entry.ty, name: entry.name.clone(), content });
    }

    let mut pyz_entries: Vec<(String, Pyz<'a>)> = Vec::new();
    for (entry, item) in toc.iter().zip(items.iter_mut()) {
        if entry.ty != PiType::Pyz {
            continue;
        }
        let name = splitext(&entry.name).to_string();
        reader.seekset(offset + entry.offset as i128);
        let pyz = if entry.is_compressed {
            Pyz::parse(Cow::Owned(item.unpack()?.to_vec()), 0, &py_version)?
        } else {
            Pyz::parse(Cow::Borrowed(data), reader.pos, &py_version)?
        };
        pyz_entries.push((name, pyz));
    }

    let mut magics: Vec<Vec<u8>> = Vec::new();
    for (_, pyz) in &pyz_entries {
        if !magics.contains(&pyz.magic) {
            magics.push(pyz.magic.clone());
        }
    }
    if magics.is_empty() {
        args.log_warn(
            "the archive contains no embedded pyzip archive from which to recover the magic signature that source file \
             entries lack; it will not be possible to decompile them.",
        );
    } else if magics.len() > 1 {
        args.log_warn("more than one magic signature was recovered; this is unusual.");
    }

    let mut files: Vec<PiMeta<'a>> = Vec::with_capacity(items.len());
    let mut key: Option<[u8; 16]> = None;
    for (entry, mut extracted) in toc.iter().zip(items) {
        if !matches!(entry.ty, PiType::Source | PiType::Module) {
            files.push(extracted);
            continue;
        }
        let name = splitext(&extracted.name).to_string();
        extracted.name = format!("{}.pyc", name);
        let data = extracted.unpack()?.to_vec();
        if magics.is_empty() {
            files.push(extracted);
            continue;
        }
        if magics.len() == 1 && data[..data.len().min(4)] != magics[0][..4] {
            let mut prefixed = magics[0].clone();
            prefixed.extend_from_slice(&data);
            extracted.content = Content::Ready(Cow::Owned(prefixed));
        }
        files.push(extracted);
        let is_crypto_key = name.ends_with("crypto_key");
        if is_crypto_key || decompile {
            let ty = if entry.ty == PiType::Source { PiType::UserCode } else { PiType::Decompiled };
            let content = Content::Decompiled { data, magics: magics.clone(), name: name.clone() };
            let mut decompiled = PiMeta { ty, name: format!("{}.py", name), content };
            if is_crypto_key {
                key = find_key(decompiled.unpack()?)?;
                if let Some(key) = &key {
                    args.log_info(format!("found key: {}", String::from_utf8_lossy(key)));
                }
            }
            files.push(decompiled);
        }
    }

    if unmarshal == 0 {
        return Ok(files);
    }

    let names: Vec<String> = pyz_entries.iter().map(|(name, _)| name.clone()).collect();
    let names = number_repeated_names(&names, "/");
    for (name, (_, pyz)) in names.iter().zip(&pyz_entries) {
        for mut unpacked in pyz.unpack(unmarshal >= 2, key, args)? {
            unpacked.name = format!("{}/{}", name, unpacked.name);
            files.push(unpacked);
        }
    }
    Ok(files)
}

/// `carve('string', decode=True)` on the decompiled key module: the first string literal that
/// decodes to 16 bytes.
fn find_key(source: &[u8]) -> Result<Option<[u8; 16]>> {
    let stage = vec!["carve".to_string(), "string".to_string(), "--decode".to_string()];
    let feed = crate::pipeline::Pipeline::from_stages(&[stage])?.run(source)?;
    Ok(feed.chunks.iter().find_map(|c| <[u8; 16]>::try_from(&c.data[..]).ok()))
}

/// `get_pe_size(pe, certificate=False)`.
fn pe_size(data: &[u8]) -> Result<usize> {
    let binary = pe::parse(data, &ParserConfig::FAST).ok_or_else(|| Error::Value("unable to parse PE file".into()))?;
    let overlay = binary.overlay_offset as i128;
    let sections =
        binary.sections.iter().map(|s| s.pointerto_raw_data as i128 + s.sizeof_raw_data as i128).max().unwrap_or(0);
    let directories = binary
        .data_directories
        .iter()
        .filter(|d| d.kind != DirectoryType::CertificateTable)
        .map(|d| binary.rva_to_offset(d.rva as u64) as i128 + d.size as i128)
        .max()
        .unwrap_or(0);
    Ok(overlay.max(sections).max(directories).clamp(0, data.len() as i128) as usize)
}

/// `_search_pyi_start`: the offset of a cookie without signature behind the body of a PE file.
fn search_pyi_start(data: &[u8], args: &Args) -> Result<Option<usize>> {
    if !crate::id::is_likely_pe(data) {
        return Ok(None);
    }
    let overlay = pe_size(data)?;
    let size = u32::try_from(data.len()).map_err(|_| Error::Overflow("int too big to convert".into()))?;
    let size_bytes = size.to_be_bytes();
    let mut options = Vec::new();
    for (k, b) in size_bytes.iter().enumerate() {
        if *b == 0 {
            continue;
        }
        let mut option: String = size_bytes[..k].iter().map(|h| format!("\\x{:02X}", h)).collect();
        option.push_str(&format!("[\\0-\\x{:02X}]", b - 1));
        option.push_str(&".".repeat(3 - k));
        options.push(option);
    }
    let pattern = format!("(?s).(?=.{{7}}({}){{3}}\\0\\0[\\0-\\x02].)", options.join("|"));
    args.log_info(format!("no signature found; searching for malformed headers starting at offset {:#x}", overlay));
    let regex = crate::pyre::Regex::new(pattern.as_bytes(), crate::pyre::Flags::NONE)?;
    let view = &data[overlay..];
    for candidate in regex.find_iter(view, 0, usize::MAX) {
        let offset = candidate.start();
        let mut reader = Stream::new(view);
        reader.seekset(offset as i128 + 8);
        let pkg_len = reader.i32()? as i64;
        let toc_pos = reader.i32()? as i64;
        let toc_len = reader.i32()? as i64;
        let version = reader.i32()? as i64;
        if !(0 < pkg_len && pkg_len < data.len() as i64) {
            continue;
        }
        if !(0 < toc_pos + toc_len && toc_pos + toc_len < pkg_len) {
            continue;
        }
        if !(20..=400).contains(&version) {
            continue;
        }
        return Ok(Some(offset + overlay));
    }
    Ok(None)
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut k = 0;
    while k + needle.len() <= haystack.len() {
        if &haystack[k..k + needle.len()] == needle {
            positions.push(k);
            k += needle.len();
        } else {
            k += 1;
        }
    }
    positions
}

impl PathExtractor for XtPyi {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let data: &'a [u8] = &data.data;
        let unmarshal = args.count("unmarshal").min(2) as u8;
        args.log_debug(format!("unmarshal mode: {}", ["No", "Yes", "YesAndDecompile"][unmarshal as usize]));
        let mut positions = find_all(data, COOKIE);
        if positions.is_empty() {
            // A cookie at offset zero counts as not found in the reference.
            if let Some(p) = search_pyi_start(data, args)?.filter(|p| *p != 0) {
                positions.push(p);
            }
        }
        let Some(last) = positions.last().copied() else {
            return Err(Error::Value("unable to find PyInstaller signature".into()));
        };
        if positions.len() > 2 {
            let width = positions.iter().map(|p| format!("{:X}", p).len()).max().unwrap_or(0);
            for position in &positions {
                args.log_info(format!("magic signature found at offset 0x{:0width$X}", position, width = width));
            }
            args.log_warn(format!(
                "found {} potential PyInstaller epilogue markers; using last one.",
                positions.len() - 1
            ));
        }
        let decompile = args.flag("decompile");
        let user_code = args.flag("user_code");
        let uc_target = if decompile { PiType::UserCode } else { PiType::Source };
        for file in parse_archive(data, last, unmarshal, decompile, args)? {
            if user_code && (file.ty != uc_target || file.name.starts_with("pyiboot")) {
                continue;
            }
            let ty = Value::Str(file.ty.name().to_string());
            let item = match file.content {
                Content::Ready(data) => Item::new(file.name, data),
                content => Item::lazy(file.name, move || content.compute()),
            };
            items.push(item.with("type", ty));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(!find_all(data, COOKIE).is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions() {
        assert_eq!(splitext("a/b.c"), "a/b");
        assert_eq!(splitext("a.b/c"), "a.b/c");
        assert_eq!(splitext(".hidden"), ".hidden");
        assert_eq!(splitext("..a"), "..a");
        assert_eq!(splitext("x\\..a.b"), "x\\..a");
        assert_eq!(splitext("PYZ-00.pyz"), "PYZ-00");
    }

    #[test]
    fn versions() {
        assert_eq!(version_padding("3.8").unwrap(), 12);
        assert_eq!(version_padding("3.1.1").unwrap(), 4);
        assert_eq!(version_padding("3.4").unwrap(), 8);
        assert!(version_padding("5").is_err());
    }
}
