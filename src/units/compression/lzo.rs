use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

const SIGNATURE: &[u8] = b"\x89\x4c\x5a\x4f\x00\x0d\x0a\x1a\x0a";

const F_ADLER32_C: u32 = 0x0000_0002;
const F_H_EXTRA_FIELD: u32 = 0x0000_0040;
const F_CRC32_C: u32 = 0x0000_0200;
const F_H_FILTER: u32 = 0x0000_0800;
const F_H_CRC32: u32 = 0x0000_1000;

/// Why parsing or decompression failed: `Lzo` is the `LZOError` of the reference, which makes
/// the unit fall back to raw stream decompression when it occurs in the archive header.
enum Fail {
    Lzo(String),
    Eof,
}

impl From<Fail> for Error {
    fn from(fail: Fail) -> Error {
        match fail {
            Fail::Lzo(message) => Error::Value(message),
            Fail::Eof => Error::Value("unexpected end of input".into()),
        }
    }
}

type Parsed<T> = std::result::Result<T, Fail>;

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read(&mut self, size: usize) -> &'a [u8] {
        let end = self.pos.saturating_add(size).min(self.data.len());
        let result = &self.data[self.pos.min(end)..end];
        self.pos = end;
        result
    }

    fn exactly(&mut self, size: usize) -> Parsed<&'a [u8]> {
        let result = self.read(size);
        if result.len() < size {
            return Err(Fail::Eof);
        }
        Ok(result)
    }

    fn byte(&mut self) -> Parsed<usize> {
        let b = *self.data.get(self.pos).ok_or(Fail::Eof)?;
        self.pos += 1;
        Ok(b as usize)
    }

    fn u16le(&mut self) -> Parsed<usize> {
        let b = self.exactly(2)?;
        Ok(b[0] as usize | (b[1] as usize) << 8)
    }

    fn u16(&mut self) -> Parsed<u32> {
        let b = self.exactly(2)?;
        Ok((b[0] as u32) << 8 | b[1] as u32)
    }

    fn u32(&mut self) -> Parsed<u32> {
        let b = self.exactly(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for chunk in data.chunks(5552) {
        for c in chunk {
            a += *c as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

struct Archive<'a> {
    reader: Reader<'a>,
    flags: u32,
    mtime: u32,
    name: &'a [u8],
}

fn parse(data: &[u8]) -> Parsed<Archive<'_>> {
    let mut reader = Reader { data, pos: 0 };
    let signature = reader.read(9);
    if signature != SIGNATURE {
        return Err(Fail::Lzo("Invalid Signature".into()));
    }
    let version = reader.u16()?;
    if version < 0x0900 {
        return Err(Fail::Lzo(format!("Invalid Version: 0x{:04X}", version)));
    }
    let _lib_version = reader.u16()?;
    if version >= 0x0940 {
        let _req_version = reader.u16()?;
    }
    let method = reader.byte()?;
    if version >= 0x0940 {
        let level = reader.byte()?;
        if level > 9 {
            return Err(Fail::Lzo(format!("Invalid level: {}", level)));
        }
    }
    if !(1..=3).contains(&method) {
        return Err(Fail::Lzo(format!("Unknown method: {}", method)));
    }
    let flags = reader.u32()?;
    if flags & F_H_FILTER != 0 {
        return Err(Fail::Lzo("The header specifies a filter, which is not supported.".into()));
    }
    let _mode = reader.u32()?;
    let mtime = reader.u32()?;
    if version >= 0x0940 {
        let _gmtdiff = reader.u32()?;
    }
    let size = reader.byte()?;
    let name = reader.exactly(size)?;
    let algorithm = if flags & F_H_CRC32 != 0 { crate::digest::crc32 } else { adler32 };
    let checksum = algorithm(&data[9..reader.pos]);
    let header_checksum = reader.u32()?;
    if header_checksum != checksum {
        return Err(Fail::Lzo(format!("Header checksum is 0x{:X}, header value is 0x{:X}.", checksum, header_checksum)));
    }
    if flags & F_H_EXTRA_FIELD != 0 {
        let size = reader.u32()? as usize;
        reader.read(size);
        let ec = reader.u32()?;
        // The reference computes the checksum of the extra field over no data: see PYTHON_BUGS.md.
        let checksum = algorithm(&[]);
        if ec != checksum {
            return Err(Fail::Lzo(format!("Extra checksum is 0x{:X}, header value is 0x{:X}.", checksum, ec)));
        }
    }
    Ok(Archive { reader, flags, mtime, name })
}

/// Reads the next chunk of an archive; `None` at the end.
fn next_chunk<'a>(reader: &mut Reader<'a>, flags: u32) -> Option<&'a [u8]> {
    if reader.eof() {
        return None;
    }
    let mut read = || -> Parsed<&'a [u8]> {
        let dst_len = reader.u32()?;
        let src_len = reader.u32()?;
        // The reference always reads one checksum of the decompressed data: see PYTHON_BUGS.md.
        let _checksum_decompressed = reader.u32()?;
        if flags & F_ADLER32_C != 0 {
            reader.u32()?;
        }
        if flags & F_CRC32_C != 0 {
            reader.u32()?;
        }
        if src_len < dst_len {
            if flags & F_ADLER32_C != 0 {
                reader.u32()?;
            }
            if flags & F_CRC32_C != 0 {
                reader.u32()?;
            }
        }
        Ok(reader.read(src_len as usize))
    };
    match read() {
        Ok(data) if !data.is_empty() => Some(data),
        _ => None,
    }
}

fn integer(src: &mut Reader) -> Parsed<usize> {
    let mut length = 0;
    loop {
        let byte = src.byte()?;
        if byte != 0 {
            return Ok(length + byte);
        }
        length += 0xFF;
        if length > 0x100000 {
            return Err(Fail::Lzo("Too many zeros in integer encoding.".into()));
        }
    }
}

fn copy(dst: &mut Vec<u8>, distance: usize, length: usize) -> Parsed<()> {
    if distance > dst.len() {
        return Err(Fail::Lzo(format!("Distance {} > bufsize {}", distance, dst.len())));
    }
    let start = dst.len() - distance;
    for k in 0..length {
        let b = dst[start + k];
        dst.push(b);
    }
    Ok(())
}

fn literal(src: &mut Reader, dst: &mut Vec<u8>, count: usize) -> Parsed<()> {
    dst.extend_from_slice(src.exactly(count)?);
    Ok(())
}

fn decompress_stream(data: &[u8]) -> Parsed<Vec<u8>> {
    let mut src = Reader { data, pos: 0 };
    let mut dst: Vec<u8> = Vec::new();
    let mut state;
    let first = src.byte()?;
    if first == 0x10 {
        return Err(Fail::Lzo("Invalid first stream byte 0x10.".into()));
    } else if first <= 0x12 {
        src.pos -= 1;
        state = 0;
    } else if first <= 0x15 {
        state = first - 0x11;
        literal(&mut src, &mut dst, state)?;
    } else {
        state = 4;
        literal(&mut src, &mut dst, first - 0x11)?;
    }
    loop {
        let instruction = src.byte()?;
        if instruction < 0x10 {
            if state == 0 {
                let length = if instruction != 0 { instruction } else { integer(&mut src)? + 15 };
                state = length + 3;
            } else {
                let previous = state;
                state = instruction & 0b0011;
                let d = (instruction & 0b1100) >> 2;
                let h = src.byte()?;
                let mut distance = (h << 2) + d + 1;
                let length;
                // The reference tests the new state here, which is never 4 or more, so that the
                // case of a preceding long literal run is not handled: see PYTHON_BUGS.md.
                let _ = previous;
                if state >= 4 {
                    distance += 0x800;
                    length = 3;
                } else {
                    length = 2;
                }
                copy(&mut dst, distance, length)?;
            }
        } else if instruction < 0x20 {
            let l = instruction & 0b0111;
            let h = instruction & 0b1000;
            let length = if l != 0 { l } else { integer(&mut src)? + 7 };
            let argument = src.u16le()?;
            state = argument & 3;
            let distance = (h << 11) + (argument >> 2);
            if distance == 0 {
                return Ok(dst);
            }
            copy(&mut dst, distance + 0x4000, length + 2)?;
        } else if instruction < 0x40 {
            let l = instruction & 0b11111;
            let length = if l != 0 { l } else { integer(&mut src)? + 31 };
            let argument = src.u16le()?;
            state = argument & 3;
            let distance = (argument >> 2) + 1;
            copy(&mut dst, distance, length + 2)?;
        } else {
            let length = if instruction < 0x80 { 3 + ((instruction >> 5) & 1) } else { 5 + ((instruction >> 5) & 3) };
            let h = src.byte()?;
            let d = (instruction & 0b11100) >> 2;
            state = instruction & 3;
            let distance = (h << 3) + d + 1;
            copy(&mut dst, distance, length)?;
        }
        if state != 0 {
            literal(&mut src, &mut dst, state)?;
        }
    }
}

/// Formats a UTC timestamp like `datetime.isoformat(' ', 'seconds')`.
fn isoformat(timestamp: u32) -> String {
    let days = (timestamp / 86400) as i64;
    let secs = timestamp % 86400;
    // civil from days, after Howard Hinnant
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, secs / 3600, secs / 60 % 60, secs % 60)
}

/// LZO decompression.
#[derive(Default)]
pub struct Lzo;

impl Unit for Lzo {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut archive = match parse(&data.data) {
            Ok(archive) => archive,
            Err(Fail::Lzo(_)) => {
                out.emit(decompress_stream(&data.data)?);
                return Ok(());
            }
            Err(fail) => return Err(fail.into()),
        };
        let mut output = Vec::new();
        while let Some(chunk) = next_chunk(&mut archive.reader, archive.flags) {
            output.extend_from_slice(&decompress_stream(chunk)?);
        }
        out.emit_labelled(
            output,
            [("path", Value::Bytes(archive.name.to_vec())), ("date", Value::Str(isoformat(archive.mtime)))],
        );
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(SIGNATURE) {
            Some(true)
        } else {
            None
        }
    }
}
