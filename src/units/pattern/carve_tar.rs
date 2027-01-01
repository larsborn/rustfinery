//! `carve_tar`: tar archives inside other data.
//!
//! The reference opens every candidate with `tarfile.open(mode='r|*')` of the standard library
//! and walks its members; the archive ends where the stream reader of that module stopped
//! reading. This file follows the header processing of `tarfile` as far as it decides whether
//! the walk succeeds and how far it reads.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::structures::find;
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;

const BLOCKSIZE: usize = 512;
/// The size of the buffer that the stream reader fills from its file.
const BUFSIZE: usize = 20 * BLOCKSIZE;
/// Headers that refer to the next header nest; the reference runs into its recursion limit at
/// this depth when the unit is called directly, see PYTHON_BUGS.md.
const MAX_NESTING: usize = 329;

/// Why a header cannot be processed: the exception classes of `tarfile`, and `Other` for every
/// exception that is not a `HeaderError`.
#[derive(Debug, PartialEq)]
enum Fault {
    Empty,
    Truncated,
    Eof,
    Invalid,
    Subsequent,
    Other,
}

type Step<T> = std::result::Result<T, Fault>;

/// `tarfile._Stream` over `_StreamProxy` over the input: it reads one block when it is created
/// and then fills its buffer in steps of `BUFSIZE`.
struct Stream<'a> {
    data: &'a [u8],
    /// The position of the stream.
    pos: usize,
    /// The end of the buffer of the stream.
    buffered: usize,
    /// How much was read from the input.
    fetched: usize,
    /// Whether the block that was read at the start was handed to the stream.
    started: bool,
}

impl<'a> Stream<'a> {
    fn new(data: &'a [u8]) -> Stream<'a> {
        Stream { data, pos: 0, buffered: 0, fetched: data.len().min(BLOCKSIZE), started: false }
    }

    fn fetch(&mut self) -> bool {
        if self.started {
            self.fetched += (self.data.len() - self.fetched).min(BUFSIZE);
        }
        self.started = true;
        let more = self.fetched > self.buffered;
        self.buffered = self.fetched;
        more
    }

    fn read(&mut self, size: i128) -> &'a [u8] {
        if size < 0 {
            // A negative size keeps that many bytes in the buffer and returns what precedes them.
            let keep = usize::try_from(-size).unwrap_or(usize::MAX);
            let start = self.pos;
            if self.buffered - start >= keep {
                self.pos = self.buffered - keep;
            }
            return &self.data[start..self.pos];
        }
        let size = usize::try_from(size).unwrap_or(usize::MAX).min(usize::MAX / 2);
        while self.buffered - self.pos < size {
            if !self.fetch() {
                break;
            }
        }
        let start = self.pos;
        self.pos = self.buffered.min(start + size);
        &self.data[start..self.pos]
    }

    fn seek(&mut self, target: i128) -> Step<()> {
        if target < self.pos as i128 {
            return Err(Fault::Other);
        }
        // PYTHON_BUGS.md: the reference reads one buffer after the other up to the target even
        // behind the end of the data, which takes forever for the sizes that a header can claim.
        self.read(target - self.pos as i128);
        Ok(())
    }
}

/// `int(text, base)` for ASCII text, with numbers that do not fit clamped. `None` is the
/// `ValueError` of Python.
fn py_int(text: &[u8], base: u32) -> Option<i128> {
    let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C | 0x1C..=0x1F);
    let start = text.iter().position(|b| !space(b))?;
    let end = text.iter().rposition(|b| !space(b))? + 1;
    let mut text = &text[start..end];
    let negative = text.first() == Some(&b'-');
    if matches!(text.first(), Some(b'-' | b'+')) {
        text = &text[1..];
    }
    let mut after_prefix = false;
    if base == 8 && (text.starts_with(b"0o") || text.starts_with(b"0O")) {
        text = &text[2..];
        after_prefix = true;
    }
    if after_prefix && text.first() == Some(&b'_') {
        text = &text[1..];
    }
    let mut value: i128 = 0;
    let mut digit_before = false;
    for &byte in text {
        if byte == b'_' {
            if !digit_before {
                return None;
            }
            digit_before = false;
            continue;
        }
        let digit = (byte as char).to_digit(base)? as i128;
        value = value.saturating_mul(base as i128).saturating_add(digit);
        digit_before = true;
    }
    if !digit_before {
        return None;
    }
    Some(if negative { -value } else { value })
}

/// `tarfile.nti`: a number field of a header.
fn nti(field: &[u8]) -> Step<i128> {
    // an empty field is an `IndexError` in the reference
    let first = *field.first().ok_or(Fault::Other)?;
    if first == 0o200 || first == 0o377 {
        let mut n: i128 = 0;
        for &byte in &field[1..] {
            n = n << 8 | byte as i128;
        }
        if first == 0o377 {
            n -= 1i128 << (8 * (field.len() - 1));
        }
        return Ok(n);
    }
    let text = field.split(|b| *b == 0).next().unwrap_or(field);
    if !text.is_ascii() {
        return Err(Fault::Invalid);
    }
    if text.iter().all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C | 0x1C..=0x1F)) {
        return Ok(0);
    }
    py_int(text, 8).ok_or(Fault::Invalid)
}

/// `TarInfo._block`: a byte count rounded up to blocks.
fn block(count: i128) -> i128 {
    let blocks = count.div_euclid(BLOCKSIZE as i128) + (count.rem_euclid(BLOCKSIZE as i128) != 0) as i128;
    blocks.saturating_mul(BLOCKSIZE as i128)
}

/// What the walk needs to know of a `TarInfo`.
struct Member {
    kind: u8,
    size: i128,
    offset_data: i128,
    /// For the old GNU sparse format: whether extended headers follow, and the original size.
    sparse: Option<(bool, i128)>,
}

impl Member {
    /// Whether the data of the member follows its header: `isreg() or type not in
    /// SUPPORTED_TYPES`.
    fn has_data(&self) -> bool {
        // regular types are 0, NUL, 7 and S; the other supported ones have no data
        !matches!(self.kind, b'1' | b'2' | b'3' | b'4' | b'5' | b'6' | b'L' | b'K')
    }
}

/// `TarInfo.frombuf`
fn frombuf(buf: &[u8]) -> Step<Member> {
    if buf.is_empty() {
        return Err(Fault::Empty);
    }
    if buf.len() != BLOCKSIZE {
        return Err(Fault::Truncated);
    }
    if buf.iter().all(|b| *b == 0) {
        return Err(Fault::Eof);
    }
    let chksum = nti(&buf[148..156])?;
    let summed = |signed: bool| {
        256 + buf
            .iter()
            .enumerate()
            .filter(|(k, _)| !(148..156).contains(k))
            .map(|(_, b)| if signed { *b as i8 as i128 } else { *b as i128 })
            .sum::<i128>()
    };
    if chksum != summed(false) && chksum != summed(true) {
        return Err(Fault::Invalid);
    }
    // mode, uid and gid
    nti(&buf[100..108])?;
    nti(&buf[108..116])?;
    nti(&buf[116..124])?;
    let size = nti(&buf[124..136])?;
    // mtime, devmajor and devminor
    nti(&buf[136..148])?;
    nti(&buf[329..337])?;
    nti(&buf[337..345])?;
    let mut kind = buf[156];
    let name = buf[..100].split(|b| *b == 0).next().unwrap_or(&[]);
    if kind == 0 && name.ends_with(b"/") {
        kind = b'5';
    }
    let mut sparse = None;
    if kind == b'S' {
        for pos in (386..482).step_by(12) {
            nti(&buf[pos..pos + 12])?;
        }
        sparse = Some((buf[482] != 0, nti(&buf[483..495])?));
    }
    Ok(Member { kind, size, offset_data: 0, sparse })
}

/// The records of pax headers in the order in which they were first set.
type PaxHeaders = Vec<(Vec<u8>, Vec<u8>)>;

fn pax_get<'h>(headers: &'h PaxHeaders, key: &[u8]) -> Option<&'h [u8]> {
    headers.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_slice())
}

/// The reader of an archive: `TarFile` in stream mode.
struct TarFile<'a> {
    stream: Stream<'a>,
    /// Where the header of the next member starts.
    offset: i128,
    /// The global pax headers.
    pax_headers: PaxHeaders,
}

impl<'a> TarFile<'a> {
    /// `TarInfo.fromtarfile`
    fn fromtarfile(&mut self, depth: usize) -> Step<Member> {
        if depth > MAX_NESTING {
            return Err(Fault::Other);
        }
        let buf = self.stream.read(BLOCKSIZE as i128);
        let member = frombuf(buf)?;
        match member.kind {
            b'L' | b'K' => self.proc_gnulong(member, depth),
            b'S' => self.proc_sparse(member),
            b'x' | b'g' | b'X' => self.proc_pax(member, depth),
            _ => self.proc_builtin(member),
        }
    }

    /// The header behind a header that describes it.
    fn subsequent(&mut self, depth: usize) -> Step<Member> {
        self.fromtarfile(depth + 1).map_err(|fault| match fault {
            Fault::Other => Fault::Other,
            _ => Fault::Subsequent,
        })
    }

    fn proc_builtin(&mut self, mut member: Member) -> Step<Member> {
        member.offset_data = self.stream.pos as i128;
        self.offset = member.offset_data + if member.has_data() { block(member.size) } else { 0 };
        let headers = self.pax_headers.clone();
        apply_pax_info(&mut member, &headers)?;
        Ok(member)
    }

    fn proc_gnulong(&mut self, member: Member, depth: usize) -> Step<Member> {
        self.stream.read(block(member.size));
        self.subsequent(depth)
    }

    fn proc_sparse(&mut self, mut member: Member) -> Step<Member> {
        let (mut isextended, origsize) = member.sparse.take().unwrap_or((false, 0));
        while isextended {
            let buf = self.stream.read(BLOCKSIZE as i128);
            for pos in (0..504).step_by(12) {
                nti(buf.get(pos..buf.len().min(pos + 12)).unwrap_or(&[]))?;
            }
            isextended = *buf.get(504).ok_or(Fault::Other)? != 0;
        }
        member.offset_data = self.stream.pos as i128;
        self.offset = member.offset_data + block(member.size);
        member.size = origsize;
        Ok(member)
    }

    fn proc_pax(&mut self, member: Member, depth: usize) -> Step<Member> {
        let buf = self.stream.read(block(member.size));
        let mut pax_headers = self.pax_headers.clone();
        let mut raw_headers: Vec<(&[u8], &[u8])> = Vec::new();
        let mut pos = 0;
        while buf.len() > pos && buf[pos] != 0 {
            // one to twenty digits and a space
            let digits = buf[pos..].iter().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0 || digits > 20 || buf.get(pos + digits) != Some(&b' ') {
                return Err(Fault::Invalid);
            }
            let length = buf[pos..pos + digits].iter().fold(0u128, |n, b| n * 10 + (b - b'0') as u128);
            if length < 5 || pos as u128 + length > buf.len() as u128 {
                return Err(Fault::Invalid);
            }
            let length = length as usize;
            let value_end = pos + length - 1;
            let keyword_and_value = buf.get(pos + digits + 1..value_end).unwrap_or(&[]);
            let Some(equals) = keyword_and_value.iter().position(|b| *b == b'=') else { return Err(Fault::Invalid) };
            let (keyword, value) = (&keyword_and_value[..equals], &keyword_and_value[equals + 1..]);
            if keyword.is_empty() || buf[value_end] != b'\n' {
                return Err(Fault::Invalid);
            }
            raw_headers.push((keyword, value));
            pos += length;
        }
        for (keyword, value) in &raw_headers {
            match pax_headers.iter_mut().find(|(k, _)| k == keyword) {
                Some(entry) => entry.1 = value.to_vec(),
                None => pax_headers.push((keyword.to_vec(), value.to_vec())),
            }
        }
        if member.kind == b'g' {
            self.pax_headers = pax_headers.clone();
        }
        let mut next = self.subsequent(depth)?;

        if let Some(map) = pax_get(&pax_headers, b"GNU.sparse.map") {
            // GNU extended sparse format version 0.1
            for number in map.split(|b| *b == b',') {
                py_int(number, 10).ok_or(Fault::Other)?;
            }
        } else if pax_get(&pax_headers, b"GNU.sparse.size").is_some() {
            // GNU extended sparse format version 0.0
            for (keyword, value) in &raw_headers {
                if matches!(*keyword, b"GNU.sparse.offset" | b"GNU.sparse.numbytes") {
                    py_int(value, 10).ok_or(Fault::Invalid)?;
                }
            }
        } else if pax_get(&pax_headers, b"GNU.sparse.major") == Some(b"1") && pax_get(&pax_headers, b"GNU.sparse.minor") == Some(b"0") {
            // GNU extended sparse format version 1.0
            let mut buf = self.stream.read(BLOCKSIZE as i128).to_vec();
            let line = |buf: &mut Vec<u8>, stream: &mut Stream| -> Step<i128> {
                if !buf.contains(&b'\n') {
                    buf.extend_from_slice(stream.read(BLOCKSIZE as i128));
                }
                let end = buf.iter().position(|b| *b == b'\n').ok_or(Fault::Other)?;
                let number = py_int(&buf[..end], 10).ok_or(Fault::Other);
                buf.drain(..=end);
                number
            };
            let end = buf.iter().position(|b| *b == b'\n').ok_or(Fault::Other)?;
            let fields = py_int(&buf[..end], 10).ok_or(Fault::Other)?;
            buf.drain(..=end);
            let mut count: i128 = 0;
            while count < fields.saturating_mul(2) {
                line(&mut buf, &mut self.stream)?;
                count += 1;
            }
            next.offset_data = self.stream.pos as i128;
        }

        if matches!(member.kind, b'x' | b'X') {
            apply_pax_info(&mut next, &pax_headers)?;
            if pax_get(&pax_headers, b"size").is_some() {
                self.offset = next.offset_data + if next.has_data() { block(next.size) } else { 0 };
            }
        }
        Ok(next)
    }

    /// `TarFile.next`: the next member, or `None` at the end of the archive.
    fn next(&mut self) -> Step<Option<Member>> {
        if self.offset != self.stream.pos as i128 {
            if self.offset == 0 {
                return Ok(None);
            }
            self.stream.seek(self.offset - 1)?;
            if self.stream.read(1).is_empty() {
                // unexpected end of data
                return Err(Fault::Other);
            }
        }
        match self.fromtarfile(0) {
            Ok(member) => Ok(Some(member)),
            Err(Fault::Eof) => Ok(None),
            Err(Fault::Invalid | Fault::Empty | Fault::Truncated) if self.offset != 0 => Ok(None),
            Err(_) => Err(Fault::Other),
        }
    }
}

/// `TarInfo._apply_pax_info`, for the fields that matter here.
fn apply_pax_info(member: &mut Member, pax_headers: &PaxHeaders) -> Step<()> {
    for (keyword, value) in pax_headers {
        match keyword.as_slice() {
            b"GNU.sparse.size" | b"GNU.sparse.realsize" => member.size = py_int(value, 10).ok_or(Fault::Other)?,
            b"size" => member.size = py_int(value, 10).unwrap_or(0),
            _ => {}
        }
    }
    Ok(())
}

/// How much of the data the reference reads when it walks the archive that starts the data;
/// `None` if the walk fails or finds no member.
fn walk(data: &[u8]) -> Option<usize> {
    let head = &data[..data.len().min(BLOCKSIZE)];
    // The reference would decompress such a stream; a tar header does not survive that.
    let gz = head.starts_with(b"\x1f\x8b\x08");
    let bz2 = head.get(0..3) == Some(b"BZh") && head.get(4..10) == Some(b"1AY&SY");
    let xz = head.starts_with(b"\x5d\x00\x00\x80") || head.starts_with(b"\xfd7zXZ");
    if gz || bz2 || xz {
        return None;
    }
    let mut tar = TarFile { stream: Stream::new(data), offset: 0, pax_headers: Vec::new() };
    // The first member is read when the archive is opened. When there is none, the reference
    // still asks for the next one, and an invalid header behind a pax header lets it find one.
    let mut success = tar.next().ok()?.is_some();
    while tar.next().ok()?.is_some() {
        success = true;
    }
    success.then_some(tar.stream.fetched)
}

/// Extracts anything from the input data that looks like a tar archive file.
#[derive(Default)]
pub struct CarveTar;

impl Unit for CarveTar {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut offset = 0;
        while let Some(p) = find(data, b"ustar", offset).filter(|p| *p > 0) {
            // A magic this close to the start of the input makes the reference read a header
            // from the end of the input, which is too short to hold one.
            let read = if p >= 0x101 { walk(&data[p - 0x101..]) } else { None };
            match read {
                Some(read) => {
                    let start = p - 0x101;
                    // PYTHON_BUGS.md: the archive ends where the buffered reader stopped, which
                    // is up to twenty blocks behind its last block.
                    offset = start + read - read % BLOCKSIZE;
                    out.emit_chunk(carved(&data[start..offset], start, offset));
                }
                None => offset = p + 1,
            }
        }
        Ok(())
    }
}
