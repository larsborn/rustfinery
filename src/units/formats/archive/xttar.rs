//! `xttar`: extracts the files from a tar archive.
//!
//! The reference implementation lets the module `tarfile` of the standard library do the work,
//! so this is a port of the reading half of `tarfile` as it is in CPython 3.13: the header
//! formats v7, ustar, GNU and pax, long names, extended and global pax headers, the old and the
//! three pax variants of GNU sparse files, and archives that are compressed with gzip, bzip2,
//! xz or lzma. The functions carry the names of the methods that they are ported from.
//!
//! Things to know about `tarfile`, all of which are reproduced:
//! - The magic of a header is not checked, only its checksum.
//! - The first block of zeros ends the archive, and so does a header that is not valid, a
//!   header that is cut off, and the end of the data: without an error, except for the first
//!   header. An archive whose first block is zero is an empty archive.
//! - When the data of a member is cut off, the members up to this one are known, but reading
//!   the next header fails and with it the unit; nothing is extracted then.
//! - If the archive cannot be opened, the unit looks for the first `ustar` in the input and
//!   tries again at the header that would contain it. `tarfile` then reads from an offset that
//!   is not zero and no longer treats the first header in a special way: damaged data behind a
//!   stray `ustar` is an empty archive and not an error.
//! - Compressed archives are tried first (gzip, bzip2, xz), then the plain one. The compressed
//!   data is read on demand, see `tar/stream.rs`.
//!
//! Names are decoded as UTF-8 with the error handler `surrogateescape`. A Rust string cannot
//! hold the lone surrogates that Python makes of bytes which are not UTF-8, so such a byte
//! `0xNN` becomes the private use character `U+10DCNN` here. The reference fails when it emits
//! an item with such a name (the name cannot be encoded), after it has emitted the items in
//! front of it; [`XtTar`] does the same. The path extractor [`Tar`], which other code can use
//! to read an archive, lists these items with the replaced characters.
//!
//! Where this differs from the reference:
//! - A member with a size below -511 that is not the first one makes `tarfile` read the same
//!   header forever. That is an error here; see PYTHON_BUGS.md.
//! - A pattern is matched against the UTF-8 form of a path, so a `.` of a regular expression
//!   does not match one of the private use characters above. That is how the shared code for
//!   path patterns treats every character outside of ASCII.
//! - Digits outside of ASCII in numbers of pax headers are understood for the scripts that
//!   Unicode 15 knows, by a table in this file.
//! - The reference reads headers recursively and fails at a depth that depends on the Python
//!   stack; the limit here is the one of a unit that runs on its own.
//! - For a compressed archive that is damaged, the offset of the output at which the damage
//!   shows is known only as well as the decoders tell: for xz and lzma that is the output at
//!   the time when the decoder was given the byte that it rejects. The read of `tarfile` that
//!   fails can therefore be a different one, by the output of the last few symbols. The same
//!   holds for the first call of a decompressor for data behind a stream, whose errors Python
//!   ignores: the amount of output that this call may return is taken to be one buffer.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::{archive, log_debug, log_warn, path_variable, selection, Item, Join, PathExtractor};
use crate::unit::{Out, Unit};
use crate::value::Value;

#[path = "tar/bunzip.rs"]
mod bunzip;
#[path = "tar/stream.rs"]
mod stream;

use stream::{Fault, FileObj, Packed};

/// Extract files from a Tar archive.
#[derive(Default)]
pub struct XtTar;

/// The path extractor for tar archives. It differs from the unit only for names that are not
/// valid UTF-8: the unit fails when it gets to such an item, this lists it.
#[derive(Default)]
pub struct Tar;

const BLOCKSIZE: i128 = 512;

/// The number of nested calls of `fromtarfile` at which Python reaches its recursion limit: a
/// long name or an extended header is one call, and so is the member that they belong to.
const MAX_DEPTH: usize = 328;

/// The size from which on the data of a sparse member is not assembled.
const MAX_SPARSE: i128 = 1 << 34;

// ---------------------------------------------------------------------------------------------
// strings and numbers
// ---------------------------------------------------------------------------------------------

/// A Python string that was decoded with `surrogateescape`.
#[derive(Clone, Default)]
struct Text {
    text: String,
    /// Whether the string contains bytes that are not UTF-8, as private use characters.
    escaped: bool,
}

/// `bytes.decode('utf-8', 'surrogateescape')`.
fn decode(mut bytes: &[u8]) -> Text {
    let mut text = String::with_capacity(bytes.len());
    let mut escaped = false;
    loop {
        match std::str::from_utf8(bytes) {
            Ok(valid) => {
                text.push_str(valid);
                return Text { text, escaped };
            }
            Err(error) => {
                let (valid, rest) = bytes.split_at(error.valid_up_to());
                text.push_str(&String::from_utf8_lossy(valid));
                let bad = error.error_len().unwrap_or(rest.len());
                for byte in &rest[..bad] {
                    text.push(char::from_u32(0x10DC00 + *byte as u32).unwrap_or('\u{FFFD}'));
                }
                escaped = true;
                bytes = &rest[bad..];
            }
        }
    }
}

/// `nts`: decodes a field that ends at the first zero.
fn nts(field: &[u8]) -> Text {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    decode(&field[..end])
}

/// Whether `str.strip` removes the character.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// The first characters of the ranges of decimal digits in Unicode.
const DIGIT_ZEROS: &[u32] = &[
    0x0030, 0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66, 0x0DE6,
    0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40,
    0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10, 0x104A0, 0x10D30, 0x11066, 0x110F0,
    0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0, 0x11650, 0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50,
    0x11DA0, 0x11F50, 0x16A60, 0x16AC0, 0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0,
    0x1E4F0, 0x1E950, 0x1FBF0,
];

/// The value of a decimal digit of any script.
fn digit(c: char) -> Option<u32> {
    let code = c as u32;
    let index = DIGIT_ZEROS.partition_point(|zero| *zero <= code).checked_sub(1)?;
    let value = code - DIGIT_ZEROS[index];
    (value < 10).then_some(value)
}

/// `int(text, base)` for base 8 or 10: white space around the number, a sign, the prefix `0o`
/// for base 8, and single underscores between digits. A number that does not fit is clamped,
/// which is as good as the number for a size or an offset.
fn py_int(text: &str, base: u32) -> Option<i128> {
    let text = text.trim_matches(is_space);
    let (negative, mut digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let mut underscore = true;
    if base == 8 {
        if let Some(rest) = digits.strip_prefix("0o").or_else(|| digits.strip_prefix("0O")) {
            digits = rest;
            underscore = false;
        }
    }
    let mut value: i128 = 0;
    let mut count = 0;
    for c in digits.chars() {
        if c == '_' {
            if underscore {
                return None;
            }
            underscore = true;
            continue;
        }
        let d = digit(c).filter(|d| *d < base)?;
        value = value.saturating_mul(base as i128).saturating_add(d as i128);
        underscore = false;
        count += 1;
    }
    if count == 0 || underscore {
        return None;
    }
    Some(if negative { -value } else { value })
}

/// `int(data)` for bytes: only ASCII is a number.
fn py_int_bytes(data: &[u8]) -> Option<i128> {
    if !data.is_ascii() || data.iter().any(|b| (0x1C..=0x1F).contains(b)) {
        return None;
    }
    py_int(std::str::from_utf8(data).ok()?, 10)
}

/// `float(text)`.
fn py_float(text: &str) -> Option<f64> {
    let text = text.trim_matches(is_space);
    let chars: Vec<char> = text.chars().map(|c| digit(c).and_then(|d| char::from_digit(d, 10)).unwrap_or(c)).collect();
    let mut plain = String::with_capacity(chars.len());
    for (k, c) in chars.iter().enumerate() {
        if *c == '_' {
            // An underscore has to stand between two digits.
            let before = k.checked_sub(1).is_some_and(|k| chars[k].is_ascii_digit());
            let after = chars.get(k + 1).is_some_and(|c| c.is_ascii_digit());
            if !before || !after {
                return None;
            }
            continue;
        }
        if !c.is_ascii() {
            return None;
        }
        plain.push(*c);
    }
    plain.parse::<f64>().ok()
}

/// What a header can fail with: the subclasses of `HeaderError`, and everything else.
enum Hdr {
    Empty,
    Truncated,
    Eof,
    Invalid,
    Subsequent,
    /// An exception of the file object.
    Fault(Fault),
    /// An exception that `tarfile` does not expect: `ValueError`, `IndexError`, `RecursionError`.
    Other(&'static str),
}

impl From<Fault> for Hdr {
    fn from(fault: Fault) -> Hdr {
        Hdr::Fault(fault)
    }
}

/// `nti`: converts a number field, which holds octal digits or, behind a byte 0x80 or 0xFF, a
/// big endian number.
fn nti(field: &[u8]) -> std::result::Result<i128, Hdr> {
    let Some(first) = field.first() else { return Err(Hdr::Other("index out of range")) };
    if *first == 0o200 || *first == 0o377 {
        let mut n: i128 = 0;
        for byte in &field[1..] {
            n = n << 8 | *byte as i128;
        }
        if *first == 0o377 {
            n -= 1 << (8 * (field.len() - 1));
        }
        return Ok(n);
    }
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    let text = std::str::from_utf8(&field[..end]).ok().filter(|text| text.is_ascii()).ok_or(Hdr::Invalid)?;
    let text = text.trim_matches(is_space);
    if text.is_empty() {
        return Ok(0);
    }
    py_int(text, 8).ok_or(Hdr::Invalid)
}

/// `TarInfo._block`: rounds a size up to whole blocks, like Python does it for negative sizes.
fn block(count: i128) -> i128 {
    let mut blocks = count.div_euclid(BLOCKSIZE);
    if count.rem_euclid(BLOCKSIZE) != 0 {
        blocks += 1;
    }
    blocks.saturating_mul(BLOCKSIZE)
}

/// A slice like Python makes it: what is out of range is left out.
fn slice(data: &[u8], start: usize, end: usize) -> &[u8] {
    &data[start.min(data.len())..end.min(data.len())]
}

// ---------------------------------------------------------------------------------------------
// members
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Mtime {
    Int(i128),
    Float(f64),
}

/// The pax headers that apply: a dictionary that keeps the order of its keys.
type Pax = Vec<(String, Text)>;

fn pax_set(headers: &mut Pax, key: String, value: Text) {
    match headers.iter_mut().find(|(name, _)| *name == key) {
        Some(entry) => entry.1 = value,
        None => headers.push((key, value)),
    }
}

fn pax_get<'p>(headers: &'p Pax, key: &str) -> Option<&'p Text> {
    headers.iter().find(|(name, _)| name == key).map(|(_, value)| value)
}

/// `TarInfo`, with the attributes that matter for the extraction of files.
struct Info {
    name: Text,
    size: i128,
    mtime: Mtime,
    kind: u8,
    offset_data: i128,
    sparse: Option<Vec<(i128, i128)>>,
    structs: Option<SparseStructs>,
}

/// `_sparse_structs`: the map of an old GNU sparse header, whether it continues, and the size
/// of the file.
type SparseStructs = (Vec<(i128, i128)>, bool, i128);

impl Info {
    /// `isreg`, which is also `isfile`.
    fn isreg(&self) -> bool {
        matches!(self.kind, b'0' | 0 | b'7' | b'S')
    }

    /// Whether the data of the member follows its header: it does for regular files and for
    /// members of a type that `tarfile` does not know.
    fn has_data(&self) -> bool {
        self.isreg() || !matches!(self.kind, b'1' | b'2' | b'3' | b'4' | b'5' | b'6' | b'L' | b'K')
    }

    fn isdir(&self) -> bool {
        self.kind == b'5'
    }

    /// `frombuf`: parses a header block.
    fn frombuf(buf: &[u8]) -> std::result::Result<Info, Hdr> {
        if buf.is_empty() {
            return Err(Hdr::Empty);
        }
        if buf.len() != BLOCKSIZE as usize {
            return Err(Hdr::Truncated);
        }
        if buf.iter().all(|b| *b == 0) {
            return Err(Hdr::Eof);
        }
        // Some programs sum up the header as signed characters.
        let chksum = nti(&buf[148..156])?;
        let summed = buf[..148].iter().chain(&buf[156..]);
        let unsigned: i128 = 256 + summed.clone().map(|b| *b as i128).sum::<i128>();
        let signed: i128 = 256 + summed.map(|b| *b as i8 as i128).sum::<i128>();
        if chksum != unsigned && chksum != signed {
            return Err(Hdr::Invalid);
        }
        let mut name = nts(&buf[0..100]);
        let _mode = nti(&buf[100..108])?;
        let _uid = nti(&buf[108..116])?;
        let _gid = nti(&buf[116..124])?;
        let size = nti(&buf[124..136])?;
        let mtime = nti(&buf[136..148])?;
        let mut kind = buf[156];
        let _devmajor = nti(&buf[329..337])?;
        let _devminor = nti(&buf[337..345])?;
        let prefix = nts(&buf[345..500]);
        // The old v7 format represents a directory as a regular file with a trailing slash.
        if kind == 0 && name.text.ends_with('/') {
            kind = b'5';
        }
        let mut structs = None;
        if kind == b'S' {
            let mut map = Vec::new();
            let mut pos = 386;
            for _ in 0..4 {
                map.push((nti(&buf[pos..pos + 12])?, nti(&buf[pos + 12..pos + 24])?));
                pos += 24;
            }
            structs = Some((map, buf[482] != 0, nti(&buf[483..495])?));
        }
        if kind == b'5' {
            name.text.truncate(name.text.trim_end_matches('/').len());
        }
        if !prefix.text.is_empty() && !matches!(kind, b'L' | b'K' | b'S') {
            name = Text { text: format!("{}/{}", prefix.text, name.text), escaped: prefix.escaped || name.escaped };
        }
        Ok(Info { name, size, mtime: Mtime::Int(mtime), kind, offset_data: 0, sparse: None, structs })
    }

    /// `_apply_pax_info`: replaces attributes by the values of pax headers.
    fn apply_pax_info(&mut self, headers: &Pax) -> std::result::Result<(), Hdr> {
        for (keyword, value) in headers {
            match keyword.as_str() {
                "GNU.sparse.name" => self.name = value.clone(),
                "GNU.sparse.size" | "GNU.sparse.realsize" => {
                    self.size = py_int(&value.text, 10).ok_or(Hdr::Other("invalid literal for int()"))?;
                }
                "path" => {
                    let stripped = value.text.trim_end_matches('/');
                    self.name = Text { text: stripped.to_string(), escaped: value.escaped };
                }
                "size" => self.size = py_int(&value.text, 10).unwrap_or(0),
                "mtime" => self.mtime = py_float(&value.text).map_or(Mtime::Int(0), Mtime::Float),
                _ => {}
            }
        }
        Ok(())
    }
}

/// The conversion that `SubsequentHeaderError` stands for: a header behind a long name or an
/// extended header that is not valid is an error, wherever it is.
fn subsequent(error: Hdr) -> Hdr {
    match error {
        Hdr::Empty | Hdr::Truncated | Hdr::Eof | Hdr::Invalid | Hdr::Subsequent => Hdr::Subsequent,
        other => other,
    }
}

/// Why the next member cannot be read.
enum Failure {
    /// `ReadError`.
    Read(&'static str),
    Fault(Fault),
    Other(&'static str),
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Error {
        match failure {
            Failure::Read(message) | Failure::Other(message) => Error::Value(message.to_string()),
            Failure::Fault(fault) => Error::Value(fault.message().to_string()),
        }
    }
}

/// `TarFile` in read mode.
struct Reader<'a> {
    file: FileObj<'a>,
    /// Where the next header is.
    offset: i128,
    /// The global pax headers.
    pax_headers: Pax,
}

impl<'a> Reader<'a> {
    fn new(file: FileObj<'a>) -> Reader<'a> {
        let offset = file.tell();
        Reader { file, offset, pax_headers: Vec::new() }
    }

    /// `next`: the next member, or `None` at the end of the archive.
    fn next(&mut self) -> std::result::Result<Option<Info>, Failure> {
        if self.offset != self.file.tell() {
            if self.offset == 0 {
                return Ok(None);
            }
            self.file.seek(self.offset - 1).map_err(Failure::Fault)?;
            if self.file.read(1).map_err(Failure::Fault)?.is_empty() {
                return Err(Failure::Read("unexpected end of data"));
            }
        }
        let start = self.offset;
        let outcome = self.fromtarfile(0);
        // A header that is not valid is an error only for the first member, which `tarfile`
        // recognizes by the offset of the next header. A member behind an extended header has
        // already changed that offset when the extended header turns out to be invalid.
        let first = self.offset == 0;
        let ended = |message: &'static str| if first { Err(Failure::Read(message)) } else { Ok(None) };
        match outcome {
            Ok(info) => {
                // A member with a negative size makes the reference read a header again that it
                // has read before, without end; see PYTHON_BUGS.md.
                if self.offset != 0 && self.offset <= start {
                    return Err(Failure::Other("the size of a member is negative"));
                }
                Ok(Some(info))
            }
            Err(Hdr::Eof) => Ok(None),
            Err(Hdr::Invalid) => ended("invalid header"),
            Err(Hdr::Empty) => ended("empty file"),
            Err(Hdr::Truncated) => ended("truncated header"),
            Err(Hdr::Subsequent) => Err(Failure::Read("invalid header behind an extended header")),
            Err(Hdr::Fault(Fault::Zlib)) => Err(Failure::Read("zlib error")),
            Err(Hdr::Fault(fault)) => Err(Failure::Fault(fault)),
            Err(Hdr::Other(message)) => Err(Failure::Other(message)),
        }
    }

    /// `fromtarfile` and `_proc_member`: reads a header and what belongs to it.
    fn fromtarfile(&mut self, depth: usize) -> std::result::Result<Info, Hdr> {
        if depth >= MAX_DEPTH {
            return Err(Hdr::Other("maximum recursion depth exceeded"));
        }
        let buf = self.file.read(BLOCKSIZE)?;
        let info = Info::frombuf(&buf)?;
        match info.kind {
            b'L' | b'K' => self.proc_gnulong(info, depth),
            b'S' => self.proc_sparse(info),
            b'x' | b'g' | b'X' => self.proc_pax(info, depth),
            _ => self.proc_builtin(info),
        }
    }

    /// `_proc_builtin`: a member of a common type, or of a type that is not known.
    fn proc_builtin(&mut self, mut info: Info) -> std::result::Result<Info, Hdr> {
        info.offset_data = self.file.tell();
        let mut offset = info.offset_data;
        if info.has_data() {
            offset = offset.saturating_add(block(info.size));
        }
        self.offset = offset;
        info.apply_pax_info(&self.pax_headers)?;
        if info.isdir() {
            info.name.text.truncate(info.name.text.trim_end_matches('/').len());
        }
        Ok(info)
    }

    /// `_proc_gnulong`: the name or the link target of the next member.
    fn proc_gnulong(&mut self, info: Info, depth: usize) -> std::result::Result<Info, Hdr> {
        let buf = self.file.read(block(info.size))?;
        let mut next = self.fromtarfile(depth + 1).map_err(subsequent)?;
        if info.kind == b'L' {
            next.name = nts(&buf);
        }
        if next.isdir() {
            if let Some(stripped) = next.name.text.strip_suffix('/') {
                next.name.text.truncate(stripped.len());
            }
        }
        Ok(next)
    }

    /// `_proc_sparse`: a sparse file in the old GNU format, whose map can continue in blocks
    /// behind the header.
    fn proc_sparse(&mut self, mut info: Info) -> std::result::Result<Info, Hdr> {
        let (mut structs, mut isextended, origsize) = info.structs.take().unwrap_or_default();
        while isextended {
            let buf = self.file.read(BLOCKSIZE)?;
            let mut pos = 0;
            for _ in 0..21 {
                let offset = nti(slice(&buf, pos, pos + 12))?;
                let numbytes = nti(slice(&buf, pos + 12, pos + 24))?;
                if offset != 0 && numbytes != 0 {
                    structs.push((offset, numbytes));
                }
                pos += 24;
            }
            isextended = *buf.get(504).ok_or(Hdr::Other("index out of range"))? != 0;
        }
        info.sparse = Some(structs);
        info.offset_data = self.file.tell();
        self.offset = info.offset_data.saturating_add(block(info.size));
        info.size = origsize;
        Ok(info)
    }

    /// `_proc_pax`: an extended header for the next member, or a global one.
    fn proc_pax(&mut self, info: Info, depth: usize) -> std::result::Result<Info, Hdr> {
        let buf = self.file.read(block(info.size))?;
        let global = info.kind == b'g';
        // A record is "%d %s=%s\n" with the length of the record in front.
        let mut raw_headers: Vec<(&[u8], &[u8])> = Vec::new();
        let mut pos = 0;
        while buf.len() > pos && buf[pos] != 0 {
            let mut digits = pos;
            while digits < buf.len() && digits - pos < 20 && buf[digits].is_ascii_digit() {
                digits += 1;
            }
            if digits == pos || buf.get(digits) != Some(&b' ') {
                return Err(Hdr::Invalid);
            }
            let length = buf[pos..digits].iter().fold(0u128, |n, d| n * 10 + (*d - b'0') as u128);
            if length < 5 || length > (buf.len() - pos) as u128 {
                return Err(Hdr::Invalid);
            }
            let last = pos + length as usize - 1;
            let record = slice(&buf, digits + 1, last.max(digits + 1));
            let equals = record.iter().position(|b| *b == b'=');
            let Some(equals) = equals.filter(|at| *at > 0 && buf[last] == b'\n') else { return Err(Hdr::Invalid) };
            raw_headers.push((&record[..equals], &record[equals + 1..]));
            pos += length as usize;
        }
        // The charset of the header does not matter: a value that is not UTF-8 is decoded with
        // the encoding of the archive, which is UTF-8 as well, and with its error handler.
        let mut local = if global { Vec::new() } else { self.pax_headers.clone() };
        for (keyword, value) in &raw_headers {
            let target = if global { &mut self.pax_headers } else { &mut local };
            pax_set(target, decode(keyword).text, decode(value));
        }
        let mut next = self.fromtarfile(depth + 1).map_err(subsequent)?;
        // A global header is the dictionary of the archive itself, with what the headers that
        // follow have added to it.
        let headers = if global { self.pax_headers.clone() } else { local };
        if let Some(map) = pax_get(&headers, "GNU.sparse.map") {
            // GNU extended sparse format version 0.1.
            let mut numbers = Vec::new();
            for number in map.text.split(',') {
                numbers.push(py_int(number, 10).ok_or(Hdr::Other("invalid literal for int()"))?);
            }
            next.sparse = Some(numbers.chunks_exact(2).map(|pair| (pair[0], pair[1])).collect());
        } else if pax_get(&headers, "GNU.sparse.size").is_some() {
            // GNU extended sparse format version 0.0: the map is in the records of this header.
            let mut offsets = Vec::new();
            let mut numbytes = Vec::new();
            for (keyword, value) in &raw_headers {
                let list = match *keyword {
                    b"GNU.sparse.offset" => &mut offsets,
                    b"GNU.sparse.numbytes" => &mut numbytes,
                    _ => continue,
                };
                let text = std::str::from_utf8(value).map_err(|_| Hdr::Invalid)?;
                list.push(py_int(text, 10).ok_or(Hdr::Invalid)?);
            }
            next.sparse = Some(offsets.into_iter().zip(numbytes).collect());
        } else if pax_get(&headers, "GNU.sparse.major").is_some_and(|v| v.text == "1")
            && pax_get(&headers, "GNU.sparse.minor").is_some_and(|v| v.text == "0")
        {
            self.proc_gnusparse_10(&mut next)?;
        }
        if matches!(info.kind, b'x' | b'X') {
            next.apply_pax_info(&headers)?;
            if pax_get(&headers, "size").is_some() {
                // The header replaces the size, so the next header is somewhere else.
                let mut offset = next.offset_data;
                if next.has_data() {
                    offset = offset.saturating_add(block(next.size));
                }
                self.offset = offset;
            }
        }
        Ok(next)
    }

    /// `_proc_gnusparse_10`: GNU extended sparse format version 1.0, where the map is in
    /// front of the data: lines with decimal numbers, in whole blocks.
    fn proc_gnusparse_10(&mut self, next: &mut Info) -> std::result::Result<(), Hdr> {
        const UNPACK: Hdr = Hdr::Other("not enough values to unpack");
        const NUMBER: Hdr = Hdr::Other("invalid literal for int()");
        let mut buf = self.file.read(BLOCKSIZE)?;
        let line = |buf: &mut Vec<u8>, file: &mut FileObj, more: bool| -> std::result::Result<i128, Hdr> {
            if more && !buf.contains(&b'\n') {
                buf.extend_from_slice(&file.read(BLOCKSIZE)?);
            }
            let end = buf.iter().position(|b| *b == b'\n').ok_or(UNPACK)?;
            let number = py_int_bytes(&buf[..end]).ok_or(NUMBER);
            buf.drain(..=end);
            number
        };
        let fields = line(&mut buf, &mut self.file, false)?;
        let mut sparse: Vec<i128> = Vec::new();
        while (sparse.len() as i128) < fields.saturating_mul(2) {
            sparse.push(line(&mut buf, &mut self.file, true)?);
        }
        next.offset_data = self.file.tell();
        next.sparse = Some(sparse.chunks_exact(2).map(|pair| (pair[0], pair[1])).collect());
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// archives
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Method {
    Gz,
    Bz2,
    Xz,
    Tar,
}

/// `tarfile.open(fileobj=stream)` for a stream at the given offset: tries the compressions and
/// then the plain archive, and reads the first member.
fn open(data: &[u8], base: usize) -> Result<(Reader<'_>, Option<Info>)> {
    for method in [Method::Gz, Method::Bz2, Method::Xz, Method::Tar] {
        let packed = |decoded| FileObj::Packed(Box::new(Packed::new(decoded)));
        let file = match method {
            Method::Gz => packed(stream::gunzip(&data[base..])),
            Method::Bz2 => packed(stream::bunzip2(&data[base..])),
            Method::Xz => packed(stream::unxz(&data[base..])),
            Method::Tar => FileObj::Memory(data, base),
        };
        let mut reader = Reader::new(file);
        // Each method turns the errors of its file object into a `ReadError`, and after a
        // `ReadError` the next method is tried. Anything else ends the attempt to open.
        let expected: &[Fault] = match method {
            Method::Gz => &[Fault::Os],
            Method::Bz2 => &[Fault::Os, Fault::Eof],
            Method::Xz => &[Fault::Lzma, Fault::Eof],
            Method::Tar => &[],
        };
        match reader.next() {
            Ok(first) => return Ok((reader, first)),
            Err(Failure::Read(_)) => continue,
            Err(Failure::Fault(fault)) if expected.contains(&fault) => continue,
            Err(failure) => return Err(failure.into()),
        }
    }
    Err(Error::Value("file could not be opened successfully".into()))
}

/// The members of the archive in the data and the file object to read them from: what the
/// unit does to get to `archive.getmembers()`.
fn members(data: &[u8]) -> Result<(FileObj<'_>, Vec<Info>)> {
    let (mut reader, first) = match open(data, 0) {
        Ok(opened) => opened,
        Err(error) => match crate::structures::find(data, b"ustar", 0) {
            Some(ustar) if ustar >= 257 => open(data, ustar - 257)?,
            _ => return Err(error),
        },
    };
    let mut members = Vec::new();
    if let Some(first) = first {
        members.push(first);
        while let Some(info) = reader.next()? {
            members.push(info);
        }
    }
    Ok((reader.file, members))
}

/// `datetime.fromtimestamp(mtime)`.
fn date(mtime: Mtime) -> Result<DateTime> {
    let range = || Error::Overflow("timestamp out of range for platform time_t".into());
    let seconds = match mtime {
        Mtime::Int(seconds) => i64::try_from(seconds).map_err(|_| range())?,
        Mtime::Float(value) => {
            if value.is_nan() {
                return Err(Error::Value("Invalid value NaN (not a number)".into()));
            }
            // The fraction is rounded to microseconds, which can carry into the seconds.
            let mut whole = value.trunc();
            let micros = ((value - whole) * 1e6).round_ties_even();
            if micros >= 1e6 {
                whole += 1.0;
            } else if micros < 0.0 {
                whole -= 1.0;
            }
            if !(-9.223372036854776e18..9.223372036854776e18).contains(&whole) {
                return Err(range());
            }
            whole as i64
        }
    };
    DateTime::from_timestamp_local(seconds).ok_or_else(|| Error::Io("[Errno 22] Invalid argument".into()))
}

/// `ExFileObject.read`: the data of a member, which is put together from the parts of the
/// file that the map of a sparse member lists, and zeros in between.
fn read_member(file: &mut FileObj, offset_data: i128, size: i128, sparse: Option<&[(i128, i128)]>) -> Result<Vec<u8>> {
    let short = || Error::Value("unexpected end of data".into());
    if size <= 0 {
        return Ok(Vec::new());
    }
    if size >= MAX_SPARSE {
        return Err(Error::Value(format!("a member of {} bytes is too large", size)));
    }
    // The map of `_FileInFile`: whether a range is data, where it starts and ends in the member,
    // and where its data is in the file.
    let mut map: Vec<(bool, i128, i128, i128)> = Vec::new();
    let mut lastpos: i128 = 0;
    let mut realpos = offset_data;
    for (offset, numbytes) in sparse.unwrap_or(&[(0, size)]) {
        if *offset > lastpos {
            map.push((false, lastpos, *offset, 0));
        }
        map.push((true, *offset, offset.saturating_add(*numbytes), realpos));
        realpos = realpos.saturating_add(*numbytes);
        lastpos = offset.saturating_add(*numbytes);
    }
    if lastpos < size {
        map.push((false, lastpos, size, 0));
    }
    let mut buf = Vec::new();
    let mut position: i128 = 0;
    let mut index = 0;
    while position < size {
        let mut steps = 0;
        let (data, start, stop, offset) = loop {
            let entry = map[index];
            if entry.1 <= position && position < entry.2 {
                break entry;
            }
            index = (index + 1) % map.len();
            steps += 1;
            if steps > map.len() {
                return Err(Error::Value("the map of the sparse member does not cover it".into()));
            }
        };
        let length = (size - position).min(stop - position);
        if data {
            file.seek(offset.saturating_add(position - start)).map_err(|fault| Error::Value(fault.message().into()))?;
            let part = file.read(length).map_err(|fault| Error::Value(fault.message().into()))?;
            if part.len() as i128 != length {
                return Err(short());
            }
            buf.extend_from_slice(&part);
        } else {
            buf.try_reserve(length as usize).map_err(|_| Error::Value("out of memory".into()))?;
            buf.resize(buf.len() + length as usize, 0);
        }
        position += length;
    }
    Ok(buf)
}

/// Lists the files of the archive as items; `escaped` receives for each of them whether its
/// name is not valid UTF-8.
fn unpack<'a>(data: &'a [u8], args: &Args, items: &mut Vec<Item<'a>>, escaped: &mut Vec<bool>) -> Result<()> {
    let (file, members) = members(data)?;
    let file = Rc::new(RefCell::new(file));
    for info in members {
        if !info.isreg() {
            continue;
        }
        let date = Some(date(info.mtime)?);
        let Info { name, size, offset_data, sparse, .. } = info;
        escaped.push(name.escaped);
        let borrowed = match &sparse {
            None if size <= 0 => Some(&[][..]),
            None => file.borrow().part(offset_data, size),
            Some(_) => None,
        };
        items.push(match borrowed {
            Some(content) => archive::pack(args, name.text, date, content)?,
            None => {
                let file = file.clone();
                let read = move || read_member(&mut file.borrow_mut(), offset_data, size, sparse.as_deref());
                archive::pack_lazy(args, name.text, date, read)?
            }
        });
    }
    Ok(())
}

fn handles(data: &[u8]) -> Option<bool> {
    Some(data.get(257..262) == Some(b"ustar"))
}

impl PathExtractor for Tar {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        unpack(&data.data, args, items, &mut Vec::new())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }
}

impl Unit for XtTar {
    /// `PathExtractorUnit.process`, like `crate::extract::extract`, except that an item whose
    /// name cannot be encoded ends the unit when it is its turn.
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let data: &Chunk = data;
        let metavar = path_variable(args)?;
        let mut items: Vec<Item> = Vec::new();
        let mut escaped = Vec::new();
        unpack(&data.data, args, &mut items, &mut escaped)?;
        let selected = selection(&mut items, data, args, &metavar, None, Join::Below)?;
        let mut remaining: HashMap<usize, usize> = HashMap::new();
        for index in &selected {
            *remaining.entry(*index).or_default() += 1;
        }
        let list = args.flag("list");
        let drop = args.flag("drop_path");
        let unencodable = |path: &str| {
            let position = path.chars().position(|c| ('\u{10DC80}'..='\u{10DCFF}').contains(&c)).unwrap_or(0);
            Error::Value(format!("'utf-8' codec can't encode character in position {}: surrogates not allowed", position))
        };
        for index in selected {
            let count = remaining.entry(index).or_default();
            *count -= 1;
            let last = *count == 0;
            let fails = escaped.get(index).copied().unwrap_or(false);
            let item = &mut items[index];
            if list {
                if fails {
                    return Err(unencodable(&item.path));
                }
                let mut chunk = Chunk::new(item.path.as_bytes().to_vec());
                for (name, value) in &item.meta {
                    chunk.meta.set(name, value.clone());
                }
                out.emit_chunk(chunk);
                continue;
            }
            if !drop {
                let path = item.path.clone();
                item.set(metavar.clone(), Value::Str(path));
            }
            let bytes = match item.get_data().map(|bytes| if last { None } else { Some(bytes.to_vec()) }) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => item.release().unwrap_or_default(),
                Err(error) => {
                    if log_debug(args) {
                        return Err(error);
                    }
                    let mut message = error.to_string();
                    if !message.contains(&item.path) {
                        message = format!("extraction failure for {}: {}", item.path, message);
                    }
                    log_warn(args, message);
                    continue;
                }
            };
            if let Some((name, _)) = item.meta.iter().find(|(name, _)| crate::meta::is_derived_name(name)) {
                return Err(Error::Value(format!(
                    "A unit attempted to set the meta variable \"{}\", but that name is reserved for a property that is derived from the chunk.",
                    name
                )));
            }
            if fails && !drop {
                return Err(unencodable(&item.path));
            }
            let mut chunk = Chunk::new(bytes);
            for (name, value) in &item.meta {
                chunk.meta.set(name, value.clone());
            }
            out.emit_chunk(chunk);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }
}
