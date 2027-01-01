//! `xtrpa`: extracts the files of a Ren'Py archive.
//!
//! The archive is a header line with the offset of the index and the keys that obfuscate it,
//! the data of the files, and the index: a pickled dictionary, compressed with zlib, that maps
//! each path to a list of `(offset, length[, prefix])` entries.

#[path = "xtrpa/pickle.rs"]
mod pickle;

use std::borrow::Cow;

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};

use pickle::{Heap, Id, Obj};

/// Extract files and metadata from RenPy Archives.
#[derive(Default)]
pub struct XtRpa;

const SIGNATURE: &[u8] = b"RPA-";

/// `zlib.decompress(data)`.
#[cfg(feature = "compression")]
fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    use crate::units::compression::zl::{Inflater, Outcome};
    let mut inflater = Inflater::new(data, 15);
    match inflater.feed(data.len()) {
        Ok(Outcome::Eof) => Ok(inflater.out),
        Ok(Outcome::More) => {
            Err(Error::Value("Error -5 while decompressing data: incomplete or truncated stream".into()))
        }
        Err(message) => Err(Error::Value(format!("Error -3 while decompressing data: {}", message))),
    }
}

#[cfg(not(feature = "compression"))]
fn inflate(_data: &[u8]) -> Result<Vec<u8>> {
    Err(Error::NotImplemented("zlib (the feature `compression` is not enabled)".into()))
}

/// `hash(object)` for an object that can be the item of a set.
fn hash(heap: &Heap, id: Id, depth: usize) -> Result<i64> {
    use crate::pyset;
    if depth > 500 {
        return Err(Error::NotImplemented("xtrpa: keys nested deeper than 500 levels".into()));
    }
    Ok(match heap.get(id) {
        Obj::None => pyset::HASH_NONE,
        Obj::Bool(b) => *b as i64,
        Obj::Int(i) => pyset::hash_int(i),
        Obj::Float(f) => pyset::hash_float(*f).ok_or_else(|| {
            Error::NotImplemented("xtrpa: the iteration order of a set with NaN, whose hash is its address".into())
        })?,
        Obj::Str(s) if s.is_empty() => 0,
        Obj::Bytes(b) if b.is_empty() => 0,
        Obj::Str(_) | Obj::Bytes(_) => {
            return Err(Error::NotImplemented(
                "xtrpa: the iteration order of a set of strings, whose hashes Python randomizes per process".into(),
            ))
        }
        Obj::Tuple(items) => {
            let hashes = items.iter().map(|item| hash(heap, *item, depth + 1)).collect::<Result<Vec<_>>>()?;
            pyset::hash_tuple(&hashes)
        }
        Obj::FrozenSet(items) => {
            let hashes = items.iter().map(|item| hash(heap, *item, depth + 1)).collect::<Result<Vec<_>>>()?;
            pyset::hash_frozenset(&hashes)
        }
        Obj::ByteArray(_) | Obj::List(_) | Obj::Dict(_) | Obj::Set(_) => {
            return Err(Error::Type(format!("unhashable type: '{}'", heap.type_name(id))))
        }
    })
}

/// The items of a set in the order in which Python iterates them. The unpickler keeps them in
/// the order in which they were added, without duplicates; the order of the set follows from
/// adding them to a model of the CPython set.
fn set_order(heap: &Heap, items: &[Id]) -> Result<Vec<Id>> {
    if items.len() < 2 {
        return Ok(items.to_vec());
    }
    let mut set = crate::pyset::PySet::default();
    for item in items {
        set.insert(hash(heap, *item, 0)?, *item);
    }
    Ok(set.iter().copied().collect())
}

/// `repr(object)`.
fn repr(heap: &Heap, id: Id, depth: usize) -> Result<String> {
    if depth > 500 {
        return Err(Error::NotImplemented("xtrpa: keys nested deeper than 500 levels".into()));
    }
    Ok(match heap.get(id) {
        Obj::None => "None".into(),
        Obj::Bool(true) => "True".into(),
        Obj::Bool(false) => "False".into(),
        Obj::Int(i) => {
            // Python refuses to convert an integer with more than 4300 digits to a string.
            let text = i.to_string();
            if text.trim_start_matches('-').len() > 4300 {
                return Err(Error::Value("Exceeds the limit (4300 digits) for integer string conversion".into()));
            }
            text
        }
        Obj::Float(f) => crate::value::float_repr(*f),
        Obj::Str(s) => crate::value::str_repr(s),
        Obj::Bytes(b) => crate::value::bytes_repr(b),
        Obj::Tuple(items) => {
            let parts = items.iter().map(|item| repr(heap, *item, depth + 1)).collect::<Result<Vec<_>>>()?;
            match parts.len() {
                1 => format!("({},)", parts[0]),
                _ => format!("({})", parts.join(", ")),
            }
        }
        Obj::FrozenSet(items) => match items.len() {
            0 => "frozenset()".into(),
            _ => {
                let parts = set_order(heap, items)?
                    .into_iter()
                    .map(|item| repr(heap, item, depth + 1))
                    .collect::<Result<Vec<_>>>()?;
                format!("frozenset({{{}}})", parts.join(", "))
            }
        },
        // These cannot be the key of a dictionary, and only keys are shown.
        Obj::ByteArray(_) | Obj::List(_) | Obj::Dict(_) | Obj::Set(_) => {
            return Err(Error::Type(format!("unhashable type: '{}'", heap.type_name(id))))
        }
    })
}

/// `len(object)`.
fn length(heap: &Heap, id: Id) -> Result<usize> {
    Ok(match heap.get(id) {
        Obj::Str(s) => s.chars().count(),
        Obj::Bytes(b) | Obj::ByteArray(b) => b.len(),
        Obj::List(l) | Obj::Tuple(l) | Obj::Set(l) | Obj::FrozenSet(l) => l.len(),
        Obj::Dict(d) => d.items.len(),
        _ => return Err(Error::Type(format!("object of type '{}' has no len()", heap.type_name(id)))),
    })
}

/// `list(object)` for an object whose items can be an entry of the index or part of one.
fn items(heap: &mut Heap, id: Id) -> Result<Vec<Id>> {
    let bytes = match heap.get(id) {
        Obj::List(l) | Obj::Tuple(l) => return Ok(l.clone()),
        Obj::Dict(d) => return Ok(d.items.iter().map(|(key, _)| *key).collect()),
        Obj::Set(l) | Obj::FrozenSet(l) => return set_order(heap, l),
        Obj::Bytes(b) | Obj::ByteArray(b) => b.clone(),
        Obj::Str(s) => {
            let characters: Vec<String> = s.chars().map(String::from).collect();
            return Ok(characters.into_iter().map(|c| heap.add(Obj::Str(c))).collect());
        }
        _ => return Err(Error::Type(format!("cannot unpack non-iterable {} object", heap.type_name(id)))),
    };
    Ok(bytes.into_iter().map(|b| heap.add(Obj::Int(BigInt::from(b)))).collect())
}

/// One entry of the index: `offset, length, *_p = entry`, with the key applied.
struct Entry {
    offset: BigInt,
    length: BigInt,
    prefix: Option<Id>,
}

fn entry(heap: &mut Heap, id: Id, key: &BigInt) -> Result<Entry> {
    let parts = items(heap, id)?;
    if parts.len() < 2 {
        return Err(Error::Value(format!(
            "not enough values to unpack (expected at least 2, got {})",
            parts.len()
        )));
    }
    let number = |id: Id| {
        heap.int(id).map(|n| n ^ key).ok_or_else(|| {
            Error::Type(format!("unsupported operand type(s) for ^=: '{}' and 'int'", heap.type_name(id)))
        })
    };
    let prefix = parts.get(2).copied().filter(|p| heap.truthy(*p));
    // Python applies the key to the offset first, and fails there before it looks at the length.
    Ok(Entry { offset: number(parts[0])?, length: number(parts[1])?, prefix })
}

/// `reader.seek(offset)` and `reader.read_exactly(length)`.
fn read<'a>(data: &'a [u8], offset: &BigInt, length: &BigInt) -> Result<&'a [u8]> {
    if offset.is_negative() {
        return Err(Error::Value("no negative offsets allowed for SEEK_SET.".into()));
    }
    let start = offset.to_usize().map_or(data.len(), |k| k.min(data.len()));
    let rest = &data[start..];
    if length.is_negative() {
        return Ok(rest);
    }
    match length.to_usize() {
        Some(size) if size <= rest.len() => Ok(&rest[..size]),
        _ => Err(Error::Value(format!(
            "Unexpected end of buffer; attempted to read {} bytes, but got only {}.",
            length,
            rest.len()
        ))),
    }
}

/// What `MemoryFile.write` appends for the prefix of an entry.
fn prefix_bytes(heap: &mut Heap, id: Id) -> Result<Vec<u8>> {
    match heap.get(id) {
        Obj::Str(text) => text
            .chars()
            .map(|c| u8::try_from(c as u32))
            .collect::<std::result::Result<Vec<u8>, _>>()
            .map_err(|_| Error::Value("'latin-1' codec can't encode the prefix".into())),
        Obj::Bytes(b) | Obj::ByteArray(b) => Ok(b.clone()),
        Obj::List(_) | Obj::Tuple(_) | Obj::Dict(_) | Obj::Set(_) | Obj::FrozenSet(_) => {
            let parts = items(heap, id)?;
            parts.into_iter().map(|part| heap.byte(part)).collect()
        }
        _ => Err(Error::Type(format!("'{}' object is not iterable", heap.type_name(id)))),
    }
}

struct Header {
    position: BigInt,
    key: BigInt,
}

fn header(data: &[u8]) -> Result<Header> {
    if data.starts_with(b"\x78\x9c") {
        return Ok(Header { position: BigInt::zero(), key: BigInt::zero() });
    }
    if !data.starts_with(SIGNATURE) {
        return Err(Error::Value("Unknown header.".into()));
    }
    let end = data.iter().position(|b| *b == b'\n').map_or(data.len(), |k| k + 1);
    let line = &data[..end];
    if !line.is_ascii() {
        return Err(Error::Value("'ascii' codec can't decode the header".into()));
    }
    // `str.split` without an argument also splits at the four separator control characters.
    let mut meta =
        line.split(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C | 0x1C..=0x1F)).filter(|t| !t.is_empty());
    let missing = || Error::Value("generator raised StopIteration".into());
    let version_info = meta.next().ok_or_else(missing)?;
    if version_info.len() > 0x100 {
        return Err(Error::Value("Invalid version info.".into()));
    }
    let numbers = &version_info[SIGNATURE.len()..];
    let version = numbers
        .split(|b| *b == b'.')
        .map(|part| pickle::py_int(part, 10))
        .collect::<Option<Vec<BigInt>>>()
        .ok_or_else(|| Error::Value("Invalid version info.".into()))?;
    if version.len() != 2 {
        return Err(Error::Value(format!(
            "Version {} had an unexpected format.",
            String::from_utf8_lossy(numbers)
        )));
    }
    let hex = |text: &[u8]| {
        pickle::py_int(text, 16).ok_or_else(|| {
            Error::Value(format!(
                "invalid literal for int() with base 16: {}",
                crate::value::str_repr(&String::from_utf8_lossy(text))
            ))
        })
    };
    let position = hex(meta.next().ok_or_else(missing)?)?;
    if version >= vec![BigInt::from(3), BigInt::from(2)] {
        meta.next().ok_or_else(missing)?;
    }
    let mut key = BigInt::zero();
    for part in meta {
        key ^= hex(part)?;
    }
    Ok(Header { position, key })
}

impl PathExtractor for XtRpa {
    fn unpack<'a>(&mut self, chunk: &'a Chunk, _args: &Args, results: &mut Vec<Item<'a>>) -> Result<()> {
        let data: &'a [u8] = &chunk.data;
        let Header { position, key } = header(data)?;
        let index = inflate(read(data, &position, &BigInt::from(-1))?)?;
        let (mut heap, root) = pickle::loads(&index)?;
        let files: Vec<(Id, Id)> = match heap.get(root) {
            Obj::Dict(dict) => dict.items.clone(),
            _ => {
                return Err(Error::Value(format!(
                    "Index data was not a dictionary but a {}.",
                    heap.type_name(root)
                )))
            }
        };
        for (path, entries) in files {
            let heap = &mut heap;
            // The path is formatted into the pattern that joins it with the root path, which
            // turns a key that is not a string into its representation.
            let name = match heap.get(path) {
                Obj::Str(text) => text.clone(),
                _ => repr(heap, path, 0)?,
            };
            let count = length(heap, entries)?;
            if count == 1 {
                // `entries[0]`
                let zero = heap.add(Obj::Int(BigInt::zero()));
                let first = match heap.get(entries) {
                    Obj::Dict(dict) => heap.dict_get(dict, zero).ok_or_else(|| Error::Key("0".into()))?,
                    Obj::Set(_) | Obj::FrozenSet(_) => {
                        return Err(Error::Type(format!(
                            "'{}' object is not subscriptable",
                            heap.type_name(entries)
                        )))
                    }
                    _ => items(heap, entries)?[0],
                };
                let single = entry(heap, first, &key)?;
                if single.prefix.is_none() {
                    results.push(Item::new(name, Cow::Borrowed(read(data, &single.offset, &single.length)?)));
                    continue;
                }
            }
            let mut out = Vec::new();
            for part in items(heap, entries)? {
                let part = entry(heap, part, &key)?;
                // The reader seeks before the prefix is written.
                if part.offset.is_negative() {
                    read(data, &part.offset, &part.length)?;
                }
                if let Some(prefix) = part.prefix {
                    out.extend(prefix_bytes(heap, prefix)?);
                }
                out.extend_from_slice(read(data, &part.offset, &part.length)?);
            }
            results.push(Item::new(name, out));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(SIGNATURE) {
            return Some(true);
        }
        if !data.starts_with(b"\x78\x9c") {
            return Some(false);
        }
        None
    }
}
