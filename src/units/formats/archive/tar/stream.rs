//! The file objects that `tarfile` reads an archive from.
//!
//! An archive without compression is read from the input itself, which behaves like the
//! `MemoryFile` of the reference: a read behind the end returns less, a seek behind the end
//! stops at the end.
//!
//! A compressed archive is read through `GzipFile`, `BZ2File` or `LZMAFile`. These decompress
//! on demand, and `tarfile` stops reading at the block of zeros that ends an archive. A stream
//! that is damaged or cut off behind that block is therefore no problem for the reference,
//! while a stream that is damaged in front of it fails as soon as the reader gets there. Here,
//! the stream is decompressed at once as far as possible ([`Decoded`]), and [`Packed`] then
//! replays what the Python objects would do with it: it is a port of `io.BufferedReader` on top
//! of a `_compression.DecompressReader`, with the same read-ahead, so that an error is raised
//! by the same call as in Python.
//!
//! What a call of a decompressor returns depends on how much of the file it has been given.
//! Python reads a bzip2 or xz file in pieces of 8 KiB and a gzip file in pieces of 128 KiB, and
//! a call returns what it has when a piece is used up. These points are part of [`Decoded`].

use super::bunzip;

/// The size of the buffer of an `io.BufferedReader`, and the number of compressed bytes that a
/// `DecompressReader` gets from the file at once.
pub const BUFFER: usize = 8192;

/// The number of compressed bytes that a `GzipFile` gets from the file at once.
#[cfg(feature = "compression")]
const GZIP_BUFFER: usize = 128 * 1024;

/// The size of an xz or lzma stream up to which the points are computed where a piece of the
/// file is used up, if the stream is damaged: that takes one more decoding per piece.
#[cfg(feature = "compression")]
const LZMA_PIECEWISE: usize = 1 << 20;

/// The Python exception that a file object raises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// `EOFError`: the compressed stream ended early.
    Eof,
    /// `OSError`: `BadGzipFile`, or the error of the bzip2 decompressor.
    Os,
    /// `zlib.error`.
    #[cfg_attr(not(feature = "compression"), allow(dead_code))]
    Zlib,
    /// `LZMAError`.
    Lzma,
    /// `ValueError` for a negative offset or length, `MemoryError` for a length without reason.
    Value,
}

impl Fault {
    pub fn message(self) -> &'static str {
        match self {
            Fault::Eof => "Compressed file ended before the end-of-stream marker was reached",
            Fault::Os => "Invalid data stream",
            Fault::Zlib => "Error -3 while decompressing data",
            Fault::Lzma => "Corrupt input data",
            Fault::Value => "invalid offset or length",
        }
    }
}

/// How a decompressed stream ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The stream is complete.
    Clean,
    /// A read that starts at the end of the data fails; everything before can be read.
    Soft(Fault),
    /// The decompressor fails in the call that gets to the end of the data, and it loses what
    /// it has produced in that call: all three decompressors look at what follows before they
    /// return the last byte. If the damage is in a piece of the file that the decompressor has
    /// not been given by then, this is like `Soft`.
    Hard(Fault),
    /// The data from the given offset on is the last block of a bzip2 file that ends with this
    /// block. The decompressor has no input left when it has decoded the block, and the module
    /// `bz2` then asks for more input although there is output left: the call that decodes the
    /// block succeeds, the next one fails.
    Starved(usize),
}

/// A compressed stream, decompressed as far as possible.
pub struct Decoded {
    pub data: Vec<u8>,
    /// Offsets that a single call of the decompressor does not read across: where a member of
    /// a gzip file or a stream of a bzip2 or xz file ends, and where the decompressor has used
    /// up a piece of the file.
    pub stops: Vec<usize>,
    pub end: End,
}

// ---------------------------------------------------------------------------------------------
// gzip
// ---------------------------------------------------------------------------------------------

/// Reads the header of a gzip member like `gzip._read_gzip_header` and returns its size.
#[cfg(feature = "compression")]
fn gzip_header(data: &[u8]) -> Result<usize, Fault> {
    if data.len() < 10 {
        return Err(Fault::Eof);
    }
    if data[2] != 8 {
        return Err(Fault::Os);
    }
    let flags = data[3];
    let mut pos = 10;
    if flags & 4 != 0 {
        let size = data.get(pos..pos + 2).ok_or(Fault::Eof)?;
        pos += 2 + u16::from_le_bytes([size[0], size[1]]) as usize;
        if pos > data.len() {
            return Err(Fault::Eof);
        }
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            // A string that is not terminated ends with the file, without an error.
            match data[pos..].iter().position(|b| *b == 0) {
                Some(end) => pos += end + 1,
                None => pos = data.len(),
            }
        }
    }
    if flags & 2 != 0 {
        pos += 2;
        if pos > data.len() {
            return Err(Fault::Eof);
        }
    }
    Ok(pos)
}

#[cfg(feature = "compression")]
enum Inflated {
    /// The stream is complete and occupies this many bytes.
    Done(usize),
    Truncated,
    Invalid,
}

/// Inflates a raw deflate stream and appends the output; for a stream that is not valid, the
/// output that zlib has produced before it notices.
#[cfg(feature = "compression")]
fn inflate(data: &[u8], out: &mut Vec<u8>, stops: &mut Vec<usize>) -> Inflated {
    use crate::units::compression::zl::{Inflater, Outcome};
    let start = out.len();
    let mut inflater = Inflater::new(data, -15);
    let mut good = 0;
    while good < data.len() || data.is_empty() {
        let limit = (good + GZIP_BUFFER).min(data.len());
        match inflater.feed(limit) {
            Ok(Outcome::Eof) => {
                out.extend_from_slice(&inflater.out);
                return Inflated::Done(inflater.end);
            }
            Ok(Outcome::More) if limit == data.len() => {
                out.extend_from_slice(&inflater.out);
                return Inflated::Truncated;
            }
            Ok(Outcome::More) => stops.push(start + inflater.out.len()),
            Err(_) => break,
        }
        good = limit;
    }
    // The decompressor drops the output of a call that fails. To keep what is in front of the
    // damage, the piece that fails is given in steps: first in large ones to find the step
    // that fails, then that step again byte by byte.
    const STEP: usize = 4096;
    let mut steps = vec![good];
    for refined in [STEP, 1] {
        let mut inflater = Inflater::new(data, -15);
        let mut reached = 0;
        for step in &steps {
            if *step > reached && inflater.feed(*step).is_ok() {
                reached = *step;
            }
        }
        while reached < data.len() {
            let limit = (reached + refined).min(data.len());
            if inflater.feed(limit).is_err() {
                break;
            }
            reached = limit;
        }
        steps.push(reached);
        if refined == 1 {
            out.extend_from_slice(&inflater.out);
        }
    }
    Inflated::Invalid
}

/// What a `GzipFile` reads from the data.
#[cfg(feature = "compression")]
pub fn gunzip(data: &[u8]) -> Decoded {
    let mut out = Vec::new();
    let mut stops = Vec::new();
    let mut pos = 0;
    let mut first = true;
    let end = loop {
        if !first {
            // Zeros between members are skipped.
            while data.get(pos) == Some(&0) {
                pos += 1;
            }
        }
        let magic = &data[pos..data.len().min(pos + 2)];
        if magic.is_empty() {
            break End::Clean;
        }
        if magic != b"\x1F\x8B" {
            break End::Soft(Fault::Os);
        }
        match gzip_header(&data[pos..]) {
            Ok(size) => pos += size,
            Err(fault) => break End::Soft(fault),
        }
        let start = out.len();
        match inflate(&data[pos..], &mut out, &mut stops) {
            Inflated::Done(used) => pos += used,
            Inflated::Truncated => break End::Soft(Fault::Eof),
            Inflated::Invalid => break End::Hard(Fault::Zlib),
        }
        let Some(trailer) = data.get(pos..pos + 8) else { break End::Soft(Fault::Eof) };
        let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if crc != crate::digest::crc32(&out[start..]) || size != (out.len() - start) as u32 {
            break End::Soft(Fault::Os);
        }
        pos += 8;
        if out.len() > start {
            stops.push(out.len());
        }
        first = false;
    };
    Decoded { data: out, stops, end }
}

#[cfg(not(feature = "compression"))]
pub fn gunzip(_data: &[u8]) -> Decoded {
    Decoded { data: Vec::new(), stops: Vec::new(), end: End::Soft(Fault::Os) }
}

// ---------------------------------------------------------------------------------------------
// bzip2 and xz
// ---------------------------------------------------------------------------------------------

/// Why a stream could not be decoded to its end.
enum Stop {
    /// The data ends within the stream.
    Eof,
    /// The data ends with a block of the stream, which starts at this offset of the output.
    Starved(usize),
    /// The stream is not valid. The flag tells whether the damage is in the first piece of the
    /// file that the decompressor for this stream gets.
    Data(bool),
}

/// The offset where the piece of the file ends that contains the byte at the given offset.
fn piece_end(offset: usize) -> usize {
    (offset / BUFFER + 1) * BUFFER
}

/// What a `DecompressReader` makes of a file with several streams: they are concatenated. Data
/// behind the first stream that the decompressor rejects in its first call is ignored; a stream
/// that ends early is an error wherever it is. The function that decodes a stream gets the
/// data from the start of the stream on and the offset of the stream; it appends the output,
/// and the offsets of the output where a piece of the file is used up.
fn streams(
    data: &[u8],
    fault: Fault,
    decode: impl Fn(&[u8], usize, &mut Vec<u8>, &mut Vec<usize>) -> Result<usize, Stop>,
) -> Decoded {
    let mut out = Vec::new();
    let mut stops = Vec::new();
    let mut pos = 0;
    let mut first = true;
    let end = loop {
        let rest = &data[pos..];
        if rest.is_empty() {
            break if first { End::Soft(Fault::Eof) } else { End::Clean };
        }
        let start = out.len();
        match decode(rest, pos, &mut out, &mut stops) {
            Ok(used) => {
                if out.len() > start {
                    stops.push(out.len());
                }
                if used == 0 {
                    break End::Clean;
                }
                pos += used;
                first = false;
            }
            Err(Stop::Eof) => break End::Soft(Fault::Eof),
            Err(Stop::Starved(from)) => break End::Starved(from),
            // The first call for a stream gets at most one buffer of output.
            Err(Stop::Data(true)) if !first && out.len() - start < BUFFER => {
                out.truncate(start);
                stops.retain(|stop| *stop <= start);
                break End::Clean;
            }
            Err(Stop::Data(_)) => break End::Hard(fault),
        }
    };
    Decoded { data: out, stops, end }
}

/// What a `BZ2File` reads from the data.
pub fn bunzip2(data: &[u8]) -> Decoded {
    streams(data, Fault::Os, |rest, offset, out, stops| {
        let start = out.len();
        let mut report = bunzip::Report::default();
        let result = bunzip::stream(rest, out, &mut report);
        // A block is decoded when the decompressor has all of it. Where a piece of the file
        // ends, it has returned the blocks that are complete by then.
        let given = match result {
            Ok(used) => used,
            Err(_) => report.stopped,
        };
        let mut blocks = report.blocks.iter().peekable();
        let mut complete = start;
        let mut piece = piece_end(offset) - offset;
        while piece < given {
            while let Some((_, end)) = blocks.next_if(|(consumed, _)| *consumed <= piece) {
                complete = *end;
            }
            if complete > start {
                stops.push(complete);
            }
            piece += BUFFER;
        }
        result.map_err(|stop| match (stop, report.starved) {
            (bunzip::Stop::Eof, Some(from)) => Stop::Starved(from),
            (bunzip::Stop::Eof, None) => Stop::Eof,
            (bunzip::Stop::Data, _) => Stop::Data(offset + report.stopped < piece_end(offset)),
        })
    })
}

/// The size of an xz stream without blocks, and of a stream of the legacy tool `lzma` that
/// consists of the marker for its end.
#[cfg(feature = "compression")]
const EMPTY_XZ: usize = 32;
#[cfg(feature = "compression")]
const EMPTY_ALONE: usize = 23;

/// The checks that liblzma makes for the header of the legacy format when it detects the
/// format, byte by byte as the header comes in.
#[cfg(feature = "compression")]
fn alone_header(data: &[u8]) -> Result<u64, Stop> {
    let properties = data[0] as u32;
    if properties > 224 || properties % 9 + properties / 9 % 5 > 4 {
        return Err(Stop::Data(true));
    }
    let Some(field) = data.get(1..5) else { return Err(Stop::Eof) };
    let dictionary = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
    if dictionary != u32::MAX {
        // The size has to be a power of two or the sum of two adjacent ones.
        let mut d = dictionary.wrapping_sub(1);
        d |= d >> 2;
        d |= d >> 3;
        d |= d >> 4;
        d |= d >> 8;
        d |= d >> 16;
        if d.wrapping_add(1) != dictionary {
            return Err(Stop::Data(true));
        }
    }
    let Some(field) = data.get(5..13) else { return Err(Stop::Eof) };
    let size = u64::from_le_bytes([field[0], field[1], field[2], field[3], field[4], field[5], field[6], field[7]]);
    if size != u64::MAX && size >= 1 << 38 {
        return Err(Stop::Data(true));
    }
    Ok(size)
}

/// Decodes one stream in the format xz or in the format of the legacy tool `lzma` like an
/// `LZMADecompressor` does, with the decoder of the unit `lzma`. That one tells by its messages
/// how the stream ends; it does not tell a stream without output that is complete from one
/// that is not, so these are recognized by their form.
#[cfg(feature = "compression")]
fn lzma_stream(data: &[u8], out: &mut Vec<u8>) -> Result<usize, Stop> {
    use crate::error::Error;
    use crate::units::compression::lzma::{decompress_with, Search};
    // No search for raw streams behind an unknown header.
    const PLAIN: Search =
        Search { min_dict: 0, max_dict: 0, max_blow: 0.0, skip1: &[], skip2: &[], attempt_partial: true };
    const BEHIND: &str = "Already at end of stream";
    let xz = data[0] == 0xFD;
    let mut empty = EMPTY_XZ;
    if !xz {
        empty = EMPTY_ALONE;
        if alone_header(data)? == 0 {
            // A stream of no bytes is the five bytes that set up the range decoder: a zero and
            // a code, which has to be zero for a stream that ends here.
            let body = &data[13..data.len().min(18)];
            if body.first().is_some_and(|b| *b != 0) {
                return Err(Stop::Data(true));
            }
            if body.len() < 5 {
                return Err(Stop::Eof);
            }
            return if body.iter().all(|b| *b == 0) { Ok(18) } else { Err(Stop::Data(true)) };
        }
    }
    let is_empty = |data: &[u8]| {
        let form = match xz {
            true => data.ends_with(b"YZ"),
            false => data[5..13] == [0xFF; 8] && data[13..] == [0x00, 0x83, 0xFF, 0xFB, 0xFF, 0xFF, 0xC0, 0x00, 0x00, 0x00],
        };
        form && decompress_with(data, &PLAIN).is_ok_and(|decoded| decoded.is_empty())
    };
    match decompress_with(data, &PLAIN) {
        Ok(decoded) if decoded.is_empty() => match data.len() == empty && is_empty(data) {
            true => Ok(empty),
            false => Err(Stop::Eof),
        },
        Ok(decoded) => {
            out.extend_from_slice(&decoded);
            // The stream is complete or it is cut off. If it is complete, then one more byte is
            // a byte behind the stream.
            let mut longer = data.to_vec();
            longer.push(0);
            match decompress_with(&longer, &PLAIN) {
                Err(Error::Partial { message, .. }) if message.contains(BEHIND) => Ok(data.len()),
                _ => Err(Stop::Eof),
            }
        }
        Err(Error::Partial { message, partial }) => {
            out.extend_from_slice(&partial);
            if !message.contains(BEHIND) {
                return Err(Stop::Data(true));
            }
            // "Compression failed at offset N: Already at end of stream"
            let offset = message.split("offset ").nth(1).and_then(|text| text.split(':').next());
            Ok(offset.and_then(|n| n.parse().ok()).unwrap_or(data.len()))
        }
        // Nothing was decoded: the stream is not valid, or it is empty and data follows.
        Err(_) => match data.len() > empty && is_empty(&data[..empty]) {
            true => Ok(empty),
            false => Err(Stop::Data(true)),
        },
    }
}

/// What an `LZMAFile` reads from the data.
#[cfg(feature = "compression")]
pub fn unxz(data: &[u8]) -> Decoded {
    streams(data, Fault::Lzma, |rest, offset, out, stops| {
        let start = out.len();
        let result = lzma_stream(rest, out);
        if !matches!(result, Err(Stop::Data(_))) {
            return result;
        }
        // Where the damage is in the file is not known, only what was decoded in front of it.
        // What the decompressor returns for each piece of the file tells which piece it is.
        let first = piece_end(offset) - offset;
        if rest.len() > LZMA_PIECEWISE {
            return Err(Stop::Data(rest.len() <= first));
        }
        let mut early = true;
        let mut piece = first;
        while piece < rest.len() {
            let mut partial = Vec::new();
            match lzma_stream(&rest[..piece], &mut partial) {
                Err(Stop::Eof) => {
                    early = false;
                    if !partial.is_empty() {
                        stops.push(out.len().min(start + partial.len()));
                    }
                }
                _ => break,
            }
            piece += BUFFER;
        }
        Err(Stop::Data(early))
    })
}

#[cfg(not(feature = "compression"))]
pub fn unxz(_data: &[u8]) -> Decoded {
    Decoded { data: Vec::new(), stops: Vec::new(), end: End::Soft(Fault::Eof) }
}

// ---------------------------------------------------------------------------------------------
// file objects
// ---------------------------------------------------------------------------------------------

/// The file object of a compressed archive: an `io.BufferedReader` that reads from a
/// `DecompressReader`. The fields and methods follow `Modules/_io/bufferedio.c`.
pub struct Packed {
    decoded: Decoded,
    /// The position of the decompressor in its output.
    raw: usize,
    /// The decompressor has failed; it does so again until it is created anew.
    failed: bool,
    /// The decompressor has no input left and the module `bz2` asks for more.
    starved: bool,
    /// Where the buffered reader believes the decompressor to be.
    abs_pos: usize,
    buffer: Vec<u8>,
    pos: usize,
    /// The number of valid bytes in the buffer, or `None` when the buffer is not valid.
    read_end: Option<usize>,
    /// The position in the buffer that belongs to the position of the decompressor.
    raw_pos: Option<usize>,
}

impl Packed {
    pub fn new(decoded: Decoded) -> Packed {
        Packed {
            decoded,
            raw: 0,
            failed: false,
            starved: false,
            abs_pos: 0,
            buffer: vec![0; BUFFER],
            pos: 0,
            read_end: None,
            raw_pos: None,
        }
    }

    /// `DecompressReader.read`: the next part of the output, at most `size` bytes of it.
    fn decompress(&mut self, size: usize) -> Result<std::ops::Range<usize>, Fault> {
        let length = self.decoded.data.len();
        let fault = match self.decoded.end {
            End::Clean => None,
            End::Soft(fault) | End::Hard(fault) => Some(fault),
            End::Starved(_) => Some(Fault::Eof),
        };
        if size == 0 {
            return Ok(self.raw..self.raw);
        }
        if self.failed || self.starved {
            return Err(fault.unwrap_or(Fault::Os));
        }
        if self.raw >= length {
            return match fault {
                None => Ok(self.raw..self.raw),
                Some(fault) => Err(fault),
            };
        }
        let mut end = self.raw.saturating_add(size).min(length);
        let next = self.decoded.stops.partition_point(|stop| *stop <= self.raw);
        if let Some(stop) = self.decoded.stops.get(next) {
            end = end.min(*stop);
        }
        // A call that ends where a piece of the file is used up has not seen what follows.
        let stopped = self.decoded.stops.binary_search(&end).is_ok();
        match self.decoded.end {
            End::Hard(fault) if end == length && !stopped => {
                self.failed = true;
                return Err(fault);
            }
            End::Starved(from) if end > from || (end == from && !stopped) => self.starved = true,
            _ => {}
        }
        let range = self.raw..end;
        self.raw = end;
        Ok(range)
    }

    /// `_bufferedreader_raw_read`.
    fn raw_read(&mut self, size: usize) -> Result<std::ops::Range<usize>, Fault> {
        let range = self.decompress(size)?;
        self.abs_pos += range.len();
        Ok(range)
    }

    fn readahead(&self) -> usize {
        self.read_end.map_or(0, |end| end.saturating_sub(self.pos))
    }

    fn raw_offset(&self) -> i128 {
        match (self.read_end, self.raw_pos) {
            (Some(_), Some(raw_pos)) => raw_pos as i128 - self.pos as i128,
            _ => 0,
        }
    }

    fn tell(&self) -> i128 {
        (self.abs_pos as i128 - self.raw_offset()).max(0)
    }

    /// `_bufferedreader_read_generic`.
    fn read(&mut self, n: usize) -> Result<Vec<u8>, Fault> {
        let available = self.readahead();
        if n <= available {
            let out = self.buffer[self.pos..self.pos + n].to_vec();
            self.pos += n;
            return Ok(out);
        }
        // Python allocates the result before it reads.
        if n >= 1 << 40 {
            return Err(Fault::Value);
        }
        let mut out = Vec::new();
        if available > 0 {
            out.extend_from_slice(&self.buffer[self.pos..self.pos + available]);
            self.pos += available;
        }
        let mut remaining = n - available;
        self.read_end = None;
        while remaining > 0 {
            let whole = remaining & !(BUFFER - 1);
            if whole == 0 {
                break;
            }
            let range = self.raw_read(whole)?;
            if range.is_empty() {
                return Ok(out);
            }
            remaining -= range.len();
            out.extend_from_slice(&self.decoded.data[range]);
        }
        self.pos = 0;
        self.raw_pos = Some(0);
        self.read_end = Some(0);
        while remaining > 0 {
            let start = self.read_end.unwrap_or(0);
            if start >= BUFFER {
                break;
            }
            let range = self.raw_read(BUFFER - start)?;
            if range.is_empty() {
                return Ok(out);
            }
            let size = range.len();
            self.buffer[start..start + size].copy_from_slice(&self.decoded.data[range]);
            self.read_end = Some(start + size);
            self.raw_pos = Some(start + size);
            let taken = remaining.min(size);
            out.extend_from_slice(&self.buffer[self.pos..self.pos + taken]);
            self.pos += taken;
            remaining -= taken;
        }
        Ok(out)
    }

    /// `buffered_seek` with an absolute position.
    fn seek(&mut self, target: i128) -> Result<(), Fault> {
        let available = self.readahead() as i128;
        if available > 0 {
            let offset = target - (self.abs_pos as i128 - self.raw_offset());
            if offset >= -(self.pos as i128) && offset <= available {
                self.pos = (self.pos as i128 + offset) as usize;
                return Ok(());
            }
        }
        // `DecompressReader.seek`: going back means to decompress from the start again.
        if target < self.raw as i128 {
            self.raw = 0;
            self.failed = false;
            self.starved = false;
        }
        let target = usize::try_from(target.max(0)).unwrap_or(usize::MAX);
        while self.raw < target {
            let range = self.decompress(BUFFER.min(target - self.raw))?;
            if range.is_empty() {
                break;
            }
        }
        self.abs_pos = self.raw;
        self.raw_pos = None;
        self.read_end = None;
        Ok(())
    }
}

/// The file object that an archive is read from.
pub enum FileObj<'a> {
    /// The input of the unit, with the position in it.
    Memory(&'a [u8], usize),
    Packed(Box<Packed>),
}

impl<'a> FileObj<'a> {
    pub fn tell(&self) -> i128 {
        match self {
            FileObj::Memory(_, pos) => *pos as i128,
            FileObj::Packed(packed) => packed.tell(),
        }
    }

    /// `read(n)`: a negative size reads everything from a `MemoryFile` and is an error for the
    /// other file objects.
    pub fn read(&mut self, n: i128) -> Result<Vec<u8>, Fault> {
        match self {
            FileObj::Memory(data, pos) => {
                let end = match usize::try_from(n) {
                    Ok(n) => pos.saturating_add(n).min(data.len()),
                    Err(_) => data.len(),
                };
                let out = data[*pos..end].to_vec();
                *pos = end;
                Ok(out)
            }
            FileObj::Packed(packed) => match usize::try_from(n) {
                Ok(n) => packed.read(n),
                Err(_) => Err(Fault::Value),
            },
        }
    }

    pub fn seek(&mut self, target: i128) -> Result<(), Fault> {
        match self {
            FileObj::Memory(data, pos) => {
                if target < 0 {
                    return Err(Fault::Value);
                }
                *pos = usize::try_from(target).unwrap_or(usize::MAX).min(data.len());
                Ok(())
            }
            FileObj::Packed(packed) => packed.seek(target),
        }
    }

    /// The part of the input with the given offset and size if the file object is the input
    /// itself and contains this part.
    pub fn part(&self, offset: i128, size: i128) -> Option<&'a [u8]> {
        let FileObj::Memory(data, _) = self else { return None };
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        data.get(start..end)
    }
}
