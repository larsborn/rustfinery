//! `xtgz`: extracts the file from a GZip archive.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::{archive, path_variable, Item, Join, PathExtractor};
use crate::structures::{decode_latin1, StructReader};
use crate::value::Value;

use super::codecs;

/// Extract a file from a GZip archive.
#[derive(Default)]
pub struct XtGz;

const FHCRC: u8 = 2;
const FEXTRA: u8 = 4;
const FNAME: u8 = 8;
const FCOMMENT: u8 = 16;

fn eof() -> Error {
    Error::Value("Compressed file ended before the end-of-stream marker was reached".into())
}

/// Reads the header of a member like the module `gzip` of Python does and returns where the
/// compressed data starts.
fn member_header(data: &[u8]) -> Result<usize> {
    let mut reader = StructReader::new(data);
    let magic = reader.read(Some(2));
    if magic != b"\x1F\x8B" {
        return Err(Error::Value(format!("Not a gzipped file ({})", crate::value::bytes_repr(magic))));
    }
    let fixed = reader.read_exactly(8).map_err(|_| eof())?;
    if fixed[0] != 8 {
        return Err(Error::Value("Unknown compression method".into()));
    }
    let flags = fixed[1];
    if flags & FEXTRA != 0 {
        let size = reader.u16().map_err(|_| eof())?;
        reader.read_exactly(size as usize).map_err(|_| eof())?;
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            reader.read_c_string().map_err(|_| eof())?;
        }
    }
    if flags & FHCRC != 0 {
        reader.read_exactly(2).map_err(|_| eof())?;
    }
    Ok(reader.tell())
}

/// Decompresses all members of a gzip file: `GzipFile(fileobj=stream).read()`. Zero bytes
/// behind a member are skipped, anything else there has to be another member.
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    let mut first = true;
    loop {
        if !first {
            while data.get(pos) == Some(&0) {
                pos += 1;
            }
            if pos >= data.len() {
                return Ok(out);
            }
        }
        if first && data.is_empty() {
            return Ok(out);
        }
        first = false;
        pos += member_header(&data[pos..])?;
        let (member, used) = match codecs::inflate_raw(&data[pos..]) {
            Ok(result) => result,
            Err(Error::Value(message)) if message.contains("truncated") => return Err(eof()),
            Err(error) => return Err(error),
        };
        pos += used;
        let Some(trailer) = data.get(pos..pos + 8) else { return Err(eof()) };
        let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if crc != codecs::crc32(&member) {
            return Err(Error::Value(format!("CRC check failed {:#x} != {:#x}", crc, codecs::crc32(&member))));
        }
        if size != member.len() as u32 {
            return Err(Error::Value("Incorrect length of data produced".into()));
        }
        pos += 8;
        out.extend_from_slice(&member);
    }
}

/// What `pathlib.Path(path)` makes of a path on its way to `as_posix`: one kind of slash, no
/// repeated slashes and no components that are a single dot.
fn posix(path: &str) -> String {
    let unified = path.replace('\\', "/");
    let absolute = unified.starts_with('/');
    let parts: Vec<&str> = unified.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
    let joined = parts.join("/");
    match (absolute, joined.is_empty()) {
        (true, _) => format!("/{}", joined),
        (false, true) => ".".to_string(),
        (false, false) => joined,
    }
}

/// The path of the archive without the suffix that marks it as compressed.
fn without_suffix(path: &str) -> String {
    let path = posix(path);
    let name_start = path.rfind('/').map_or(0, |at| at + 1);
    let name = &path[name_start..];
    // The suffix of a name starts at its last dot, unless that is its first or last character.
    let suffix_at = match name.rfind('.') {
        Some(at) if at > 0 && at + 1 < name.len() => Some(name_start + at),
        _ => None,
    };
    let Some(at) = suffix_at else { return path };
    match path[at..].to_lowercase().as_str() {
        ".tgz" => format!("{}.tar", &path[..at]),
        ".gz" => path[..at].to_string(),
        _ => path,
    }
}

impl PathExtractor for XtGz {
    fn join(&self) -> Join {
        Join::Replace
    }

    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let buffer = &data.data;
        // The reference implementation creates the decompressor first, which reads the header.
        if !buffer.is_empty() {
            member_header(buffer)?;
        }
        let mut reader = StructReader::new(buffer);
        reader.read(Some(2));
        let _method = reader.u8()?;
        let flags = reader.u8()?;
        let mtime = reader.u32()?;
        reader.skip(2);
        let mut name = None;
        if flags & FEXTRA != 0 {
            let size = reader.u16()?;
            reader.read(Some(size as usize));
        }
        if flags & FNAME != 0 {
            name = Some(decode_latin1(reader.read_c_string()?));
        }
        let content = gunzip(buffer)?;
        let date = match mtime {
            0 => None,
            mtime => Some(
                DateTime::from_timestamp_local(mtime as i64)
                    .ok_or_else(|| Error::Io("[Errno 22] Invalid argument".into()))?,
            ),
        };
        let path = match name {
            Some(name) => name,
            None => match data.meta.stored(&path_variable(args)?) {
                None => String::new(),
                Some(Value::Str(path)) => without_suffix(path),
                Some(Value::Bytes(path)) => without_suffix(&String::from_utf8_lossy(path)),
                Some(other) => {
                    return Err(Error::Type(format!(
                        "expected str, bytes or os.PathLike object, not {}",
                        other.type_name()
                    )))
                }
            },
        };
        items.push(archive::pack(args, path, date, content)?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"\x1F\x8B"))
    }
}
