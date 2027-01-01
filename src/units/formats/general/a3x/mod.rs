//! `a3x`: extracts the resources of compiled AutoIt scripts and decompiles their bytecode; a port
//! of `refinery.units.formats.a3x` and `refinery.lib.fast.a3x`.

pub mod crypto;
pub mod decompile;
pub mod tables;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::{log_info, log_warn, Item, PathExtractor};
use crate::id::buffer_contains;
use crate::structures::{find, StructReader};
use crate::value::Value;

use decompile::{has_surrogate, Decompiler};

pub const SCRIPT_MAGIC: &[u8] = b"\xA3\x48\x4B\xBE\x98\x6C\x4A\xA9\x99\x4C\x53\x0A\x86\xD6\x48\x7D";
pub const SCRIPT_WIDTH: usize = 0x28;
pub const RECORD_MAGIC: &[u8] = b"\x6B\x43\xCA\x52";

pub const TYPE_UNICODE: &str = "AUTOIT UNICODE SCRIPT";
pub const TYPE_SCRIPT: &str = "AUTOIT SCRIPT";
pub const TYPE_NOEXEC: &str = "AUTOIT NO CMDEXECUTE";
pub const TYPE_AHK_SCRIPT: &str = "AUTOHOTKEY SCRIPT";
pub const TYPE_AHK_WITH_ICON: &str = "AHK WITH ICON";

/// `A3xEncryptionType`: the keys of a format version.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Encryption {
    pub version: &'static [u8],
    pub tag_size: u32,
    pub tag: u32,
    pub path_size: u32,
    pub path: u32,
    pub compressed_size: u32,
    pub decompressed_size: u32,
    pub checksum: u32,
    pub data: u32,
    pub is_current: bool,
}

pub const EA06: Encryption = Encryption {
    version: b"AU3!EA06",
    tag_size: 0xADBC,
    tag: 0xB33F,
    path_size: 0xF820,
    path: 0xF479,
    compressed_size: 0x87BC,
    decompressed_size: 0x87BC,
    checksum: 0xA685,
    data: 0x2477,
    is_current: true,
};

pub const EA05: Encryption = Encryption {
    version: b"AU3!EA05",
    tag_size: 0x29BC,
    tag: 0xA25E,
    path_size: 0x29AC,
    path: 0xF25E,
    compressed_size: 0x45AA,
    decompressed_size: 0x45AA,
    checksum: 0xC3D2,
    data: 0x22AF,
    is_current: false,
};

/// A record that could not be read: Python's `ValueError` or `EOFError`.
struct Invalid;

impl From<crate::structures::ReadError> for Invalid {
    fn from(_: crate::structures::ReadError) -> Invalid {
        Invalid
    }
}

/// `A3xReader.read_encrypted_data`
fn read_encrypted_data<'a>(reader: &mut StructReader<'a>, size_key: u32, seed: u32, current: bool) -> std::result::Result<Vec<u8>, Invalid> {
    let value = (reader.u32()? ^ size_key) as u64;
    let (size, seed) = if current { (2 * value, value + seed as u64) } else { (value, value + seed as u64) };
    let size = usize::try_from(size).map_err(|_| Invalid)?;
    let data = reader.read_exactly(size)?;
    Ok(crypto::decrypt(data, seed as u32, current))
}

/// Strict UTF-16LE decoding.
fn decode_utf16le(data: &[u8]) -> Option<String> {
    if data.len() % 2 != 0 {
        return None;
    }
    let units = data.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]]));
    char::decode_utf16(units).collect::<std::result::Result<String, _>>().ok()
}

/// `A3xReader.read_encrypted_string`
fn read_encrypted_string(reader: &mut StructReader, size_key: u32, seed: u32, current: bool) -> std::result::Result<String, Invalid> {
    let data = read_encrypted_data(reader, size_key, seed, current)?;
    if current {
        decode_utf16le(&data).ok_or(Invalid)
    } else {
        String::from_utf8(data).map_err(|_| Invalid)
    }
}

/// `refinery.lib.dt.filetime` in the form `isoformat(' ', 'seconds')` of an aware date.
fn filetime(value: u64) -> Option<String> {
    if value == 0 {
        return None;
    }
    let seconds = (value / 10_000_000) as i64 - 11_644_473_600;
    DateTime::from_timestamp_utc(seconds).map(|date| format!("{}+00:00", date.isoformat()))
}

fn read_time(reader: &mut StructReader) -> std::result::Result<Option<String>, Invalid> {
    let high = reader.u32()? as u64;
    let low = reader.u32()? as u64;
    Ok(filetime((high << 32) | low))
}

/// `A3xRecord`
#[derive(Clone)]
pub struct Record<'a> {
    pub encryption: Encryption,
    pub rtype: String,
    pub src_path: String,
    pub is_compressed: bool,
    pub created: Option<String>,
    pub written: Option<String>,
    pub data: &'a [u8],
}

impl<'a> Record<'a> {
    fn parse(reader: &mut StructReader<'a>, encryption: Encryption) -> std::result::Result<Record<'a>, Invalid> {
        let e = encryption;
        reader.read(Some(4));
        let rtype = read_encrypted_string(reader, e.tag_size, e.tag, e.is_current)?;
        let rtype = rtype.trim_start_matches('>').trim_end_matches('<').to_string();
        let src_path = read_encrypted_string(reader, e.path_size, e.path, e.is_current)?;
        let is_compressed = reader.u8()? != 0;
        let size = (reader.u32()? ^ e.compressed_size) as usize;
        let _size_decompressed = reader.u32()? ^ e.decompressed_size;
        let _checksum = reader.u32()? ^ e.checksum;
        let created = read_time(reader)?;
        let written = read_time(reader)?;
        let data = reader.read_exactly(size)?;
        Ok(Record { encryption, rtype, src_path, is_compressed, created, written, data })
    }

    /// `A3xRecord.path`: `None` for a record that is not extracted.
    pub fn path(&self) -> Option<String> {
        Some(match self.rtype.as_str() {
            TYPE_SCRIPT => "script.au3".into(),
            TYPE_UNICODE => "unicode-script.au3".into(),
            TYPE_NOEXEC => return None,
            TYPE_AHK_SCRIPT | TYPE_AHK_WITH_ICON => "script.ahk".into(),
            other => other.to_string(),
        })
    }

    pub fn is_script(&self) -> bool {
        self.rtype == TYPE_SCRIPT || self.rtype == TYPE_UNICODE
    }

    /// The decrypted and decompressed data of the record.
    fn plain(&self, args: &Args) -> Result<Vec<u8>> {
        let path = self.path().unwrap_or_else(|| "None".into());
        log_info(args, format!("decryption: {}", path));
        let e = self.encryption;
        let key = if e.is_current { e.data } else { e.data + 0x849 };
        let mut data = crypto::decrypt(self.data, key, e.is_current);
        if self.is_compressed {
            log_info(args, format!("decompress: {}", path));
            data = crypto::decompress(&data, e.is_current)?;
        }
        Ok(data)
    }

    /// `A3xRecord.extract_linewise`: hands the lines to the sink, one at a time. An error that
    /// ends the lines is returned after the lines that came before it.
    pub fn extract_lines(&self, args: &Args, sink: &mut dyn FnMut(Vec<u8>)) -> Result<()> {
        let data = self.plain(args)?;
        if self.rtype == TYPE_UNICODE {
            let text = decode_utf16(&data)?;
            for line in splitlines(&text) {
                sink(line.as_bytes().to_vec());
            }
            return Ok(());
        }
        if self.rtype == TYPE_SCRIPT && self.encryption.is_current {
            log_info(args, "decompiler: script.au3");
            for line in Decompiler::new(&data)? {
                let (indent, line) = line?;
                let line = format!("{}{}", " ".repeat(indent * 4), line);
                if has_surrogate(&line) {
                    return Err(Error::Value("'utf-8' codec can't encode character: surrogates not allowed".into()));
                }
                sink(line.into_bytes());
            }
            return Ok(());
        }
        if self.rtype == TYPE_SCRIPT {
            for line in bytes_splitlines(&data) {
                sink(line.to_vec());
            }
            return Ok(());
        }
        sink(data);
        Ok(())
    }

    /// `A3xRecord.extract`: the lines joined by line breaks.
    pub fn extract(&self, args: &Args) -> Result<Vec<u8>> {
        let mut lines: Vec<Vec<u8>> = Vec::new();
        self.extract_lines(args, &mut |line| lines.push(line))?;
        if lines.is_empty() {
            // The reference calls `next` on the exhausted generator.
            return Err(Error::Value("StopIteration".into()));
        }
        Ok(lines.join(&b'\n'))
    }
}

/// Python's `codecs.decode(data, 'utf16')`: a byte order mark selects the order, the default is
/// little endian, and the decoding is strict.
fn decode_utf16(data: &[u8]) -> Result<String> {
    let (body, big) = if data.starts_with(b"\xFF\xFE") {
        (&data[2..], false)
    } else if data.starts_with(b"\xFE\xFF") {
        (&data[2..], true)
    } else {
        (data, false)
    };
    let fail = || Error::Value("'utf-16' codec can't decode the data".into());
    if body.len() % 2 != 0 {
        return Err(fail());
    }
    let units = body.chunks_exact(2).map(|p| if big { u16::from_be_bytes([p[0], p[1]]) } else { u16::from_le_bytes([p[0], p[1]]) });
    char::decode_utf16(units).collect::<std::result::Result<String, _>>().map_err(|_| fail())
}

/// Python's `str.splitlines()`.
fn splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((k, c)) = chars.next() {
        let is_break = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if !is_break {
            continue;
        }
        lines.push(&text[start..k]);
        let mut end = k + c.len_utf8();
        if c == '\r' {
            if let Some((_, '\n')) = chars.peek() {
                chars.next();
                end += 1;
            }
        }
        start = end;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Python's `bytes.splitlines()`.
fn bytes_splitlines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k < data.len() {
        let c = data[k];
        if c == b'\n' || c == b'\r' {
            lines.push(&data[start..k]);
            k += if c == b'\r' && data.get(k + 1) == Some(&b'\n') { 2 } else { 1 };
            start = k;
        } else {
            k += 1;
        }
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    lines
}

/// `A3xScript`
pub struct Script<'a> {
    pub magic: &'a [u8],
    pub stype: &'a [u8],
    pub body: Vec<Record<'a>>,
    pub truncated: bool,
    /// The number of bytes that were read: `len(script)`.
    pub size: usize,
}

impl<'a> Script<'a> {
    pub fn parse(data: &'a [u8]) -> Script<'a> {
        let mut reader = StructReader::new(data);
        let magic = reader.read(Some(0x10));
        let stype = reader.read(Some(8));
        reader.read(Some(16));
        let mut script = Script { magic, stype, body: Vec::new(), truncated: false, size: 0 };
        if !stype.starts_with(b"AU3!") {
            script.size = reader.tell();
            return script;
        }
        let mut last_known_good_position = reader.tell();
        let encryption = if stype == EA05.version { EA05 } else { EA06 };
        while !reader.eof() {
            let pos = reader.tell();
            match Record::parse(&mut reader, encryption) {
                Ok(record) => {
                    script.body.push(record);
                    last_known_good_position = pos;
                }
                Err(Invalid) => {
                    reader.seekset(pos as i64);
                    break;
                }
            }
        }
        if reader.read(Some(8)) != stype {
            script.truncated = true;
            reader.seekset(last_known_good_position as i64);
            script.body.pop();
        }
        script.size = reader.tell();
        script
    }

    pub fn has_valid_magic(&self) -> bool {
        self.magic == SCRIPT_MAGIC
    }
}

/// The offset of the next script at or after the cursor, found by its magic or by the magic of
/// its first record; `None` if there is none.
pub fn next_script(data: &[u8], cursor: usize) -> Option<usize> {
    if let Some(found) = find(data, SCRIPT_MAGIC, cursor) {
        return Some(found);
    }
    let record = find(data, RECORD_MAGIC, cursor)?;
    let rp = record as i64 - SCRIPT_WIDTH as i64;
    if rp <= cursor as i64 {
        return None;
    }
    Some(rp as usize)
}

/// Extract resources and decompile bytecode from compiled AutoIt scripts and executables.
#[derive(Default)]
pub struct A3x;

fn package<'a>(records: Vec<Record<'a>>, args: &Args, items: &mut Vec<Item<'a>>) {
    for (k, record) in records.into_iter().enumerate() {
        log_info(args, format!("record {} type: {}", k + 1, record.rtype));
        log_info(args, format!("record {} path: {}", k + 1, record.src_path));
        let Some(path) = record.path() else { continue };
        let srcpath = Value::Str(record.src_path.clone());
        let created = record.created.clone().map(Value::Str).unwrap_or(Value::None);
        let written = record.written.clone().map(Value::Str).unwrap_or(Value::None);
        let args = args.clone();
        let item = Item::lazy(path, move || record.extract(&args))
            .with("srcpath", srcpath)
            .with("created", created)
            .with("written", written);
        items.push(item);
    }
}

impl PathExtractor for A3x {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let view: &'a [u8] = &data.data;
        let mut cursor = 0usize;
        let mut truncated: Vec<Record<'a>> = Vec::new();
        let mut intact: Vec<String> = Vec::new();
        while cursor < view.len() {
            let Some(found) = next_script(view, cursor) else { break };
            cursor = found;
            let script = Script::parse(&view[cursor..]);
            let valid = script.has_valid_magic();
            if script.body.is_empty() {
                cursor += SCRIPT_WIDTH;
                if !valid {
                    cursor += RECORD_MAGIC.len();
                }
                continue;
            }
            // The reference keeps the records in sets that identify a record by its path and
            // its type, and the path depends on the type alone.
            if script.truncated {
                for record in &script.body {
                    if !truncated.iter().any(|r| r.rtype == record.rtype) {
                        truncated.push(record.clone());
                    }
                }
            } else {
                for record in &script.body {
                    if !intact.contains(&record.rtype) {
                        intact.push(record.rtype.clone());
                    }
                }
            }
            log_info(
                args,
                format!(
                    "{} script of type {} and length 0x{:08X} with {} records and {} magic",
                    if script.truncated { "truncated" } else { "intact" },
                    crate::value::bytes_repr(script.stype),
                    script.size,
                    script.body.len(),
                    if valid { "correct" } else { "invalid" },
                ),
            );
            cursor += script.size;
            if script.truncated {
                if !valid {
                    cursor += RECORD_MAGIC.len();
                }
                continue;
            }
            package(script.body, args, items);
        }
        // bugs/formats3.md: the reference emits these records in the order of a set,
        // which depends on the hash seed of the process; here they keep the order of the input.
        let remaining: Vec<Record<'a>> = truncated.into_iter().filter(|r| !intact.contains(&r.rtype)).collect();
        if !remaining.is_empty() {
            log_warn(args, "emitting records from truncated scripts");
            package(remaining, args, items);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(buffer_contains(data, SCRIPT_MAGIC) || buffer_contains(data, RECORD_MAGIC))
    }
}
