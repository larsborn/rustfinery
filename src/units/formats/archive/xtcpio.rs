//! `xtcpio`: extracts files from a CPIO archive in the "new ASCII" format.
//!
//! This is the worked example of a path extractor: `unpack` lists the entries of the archive
//! as items with a path, a date and data, and the shared code in `crate::extract` does the
//! rest.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::{archive, Item, PathExtractor};
use crate::structures::{decode_ascii, StructReader};

/// Extract files from a CPIO archive.
#[derive(Default)]
pub struct XtCpio;

/// Python's `int(text, 16)` for a byte string.
fn int16(text: &[u8]) -> Result<i64> {
    let invalid = || {
        Error::Value(format!("invalid literal for int() with base 16: {}", crate::value::bytes_repr(text)))
    };
    let trimmed = text.trim_ascii();
    let (negative, digits) = match trimmed.first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    let mut digits = digits;
    if digits.len() > 2 && digits[0] == b'0' && (digits[1] | 0x20) == b'x' {
        digits = &digits[2..];
        digits = digits.strip_prefix(b"_").unwrap_or(digits);
    }
    if digits.is_empty() {
        return Err(invalid());
    }
    let mut value: i64 = 0;
    let mut underscore = true;
    for b in digits {
        if *b == b'_' {
            if underscore {
                return Err(invalid());
            }
            underscore = true;
            continue;
        }
        underscore = false;
        let digit = (*b as char).to_digit(16).ok_or_else(invalid)?;
        value = value.checked_mul(16).and_then(|v| v.checked_add(digit as i64)).ok_or_else(invalid)?;
    }
    if underscore {
        return Err(invalid());
    }
    Ok(if negative { -value } else { value })
}

struct Entry<'a> {
    name: String,
    mtime: Option<DateTime>,
    data: &'a [u8],
}

/// Python's `reader.read(size)`, which reads everything that is left for a negative size.
fn read<'a>(reader: &mut StructReader<'a>, size: i64) -> &'a [u8] {
    reader.read(usize::try_from(size).ok())
}

fn entry<'a>(reader: &mut StructReader<'a>) -> Result<Entry<'a>> {
    if reader.read(Some(6)) != b"070701" {
        return Err(Error::Value("invalid CPIO header signature".into()));
    }
    let readint = |reader: &mut StructReader<'a>| int16(reader.read(Some(8)));
    let _inode = readint(reader)?;
    let _mode = readint(reader)?;
    let _uid = readint(reader)?;
    let _gid = readint(reader)?;
    let _nlinks = readint(reader)?;
    let mtime = readint(reader)?;
    let mtime = DateTime::from_timestamp_utc(mtime).filter(|_| mtime >= 0);
    let Some(mtime) = mtime else {
        return Err(Error::Io("[Errno 22] Invalid argument".into()));
    };
    let size = readint(reader)?;
    let _dev = (readint(reader)?, readint(reader)?);
    let _rdev = (readint(reader)?, readint(reader)?);
    let namesize = readint(reader)?;
    let _checksum = readint(reader)?;
    let name = decode_ascii(read(reader, namesize))?;
    let name = name.trim_end_matches('\0').to_string();
    reader.byte_align(4);
    let data = read(reader, size);
    reader.byte_align(4);
    Ok(Entry { name, mtime: Some(mtime), data })
}

impl PathExtractor for XtCpio {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let mut reader = StructReader::new(&data.data);
        loop {
            let entry = entry(&mut reader)?;
            if entry.name == "TRAILER!!!" {
                break;
            }
            items.push(archive::pack(args, entry.name, entry.mtime, entry.data)?);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"070701"))
    }
}
