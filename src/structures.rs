//! Readers for binary structures.
//!
//! A port of the parts of `refinery.lib.structures` that units use.
//!
//! - [`StructReader`] is a cursor over a byte slice. Every read that can run out of data
//!   returns a [`Result`] and fails at the same point as the Python reader raises `EOF`; the
//!   lenient reads (`read`, `peek`, `read_length_prefixed`) return what is there, as in Python.
//! - [`BitReader`] is `StructReaderBits`: it reads integers of any number of bits.
//! - [`MemoryFile`] is a growable output buffer with a cursor, a size limit and `replay`.
//! - [`Struct`] is implemented by types that are parsed from a reader.
//!
//! The error type [`ReadError`] converts into [`crate::Error`], so `?` works in unit code, while
//! code that has to tell the end of the data from other failures (`except EOFError`) can match
//! on [`ReadError::Eof`].

use std::fmt;

use num_bigint::{BigInt, Sign};

/// Why a read failed. The variants are the exception classes of the reference implementation.
#[derive(Clone, Debug, PartialEq)]
pub enum ReadError {
    /// `EOF`, a subclass of `EOFError`: fewer bytes were available than requested. Contains the
    /// requested size and the data of the incomplete read.
    Eof { size: usize, rest: Vec<u8> },
    /// `ValueError`.
    Value(String),
    /// `OverflowError`.
    Overflow(String),
    /// `UnicodeDecodeError`.
    Decode(String),
    /// `StructReader.Unaligned`, a `RuntimeError`: the bit buffer is not empty.
    Unaligned,
    /// `LimitExceeded`, a subclass of `EOFError`: a write went beyond the size limit.
    Limit { rest: Vec<u8> },
}

impl ReadError {
    pub fn eof(size: usize, rest: &[u8]) -> ReadError {
        ReadError::Eof { size, rest: rest.to_vec() }
    }

    /// Whether Python would catch this error with `except EOFError`.
    pub fn is_eof(&self) -> bool {
        matches!(self, ReadError::Eof { .. } | ReadError::Limit { .. })
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Eof { size, rest } => write!(
                f,
                "Unexpected end of buffer; attempted to read {} bytes, but got only {}.",
                size,
                rest.len()
            ),
            ReadError::Value(m) | ReadError::Overflow(m) | ReadError::Decode(m) => f.write_str(m),
            ReadError::Unaligned => f.write_str("The bit buffer is not empty."),
            ReadError::Limit { rest } => write!(f, "Unable to write {} data to stream due to limit.", rest.len()),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<ReadError> for crate::Error {
    fn from(error: ReadError) -> crate::Error {
        match &error {
            ReadError::Overflow(m) => crate::Error::Overflow(m.clone()),
            _ => crate::Error::Value(error.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, ReadError>;

/// If `k` is an integer of the given bit size, casts it to a signed one.
pub fn signed(k: u64, bitsize: u32) -> i64 {
    if bitsize >= 64 {
        return k as i64;
    }
    let m = 1u64 << bitsize;
    let k = k & (m - 1);
    if k >> (bitsize - 1) != 0 {
        (k as i64) - (m as i64)
    } else {
        k as i64
    }
}

/// `codecs.decode(data, 'latin1')`.
pub fn decode_latin1(data: &[u8]) -> String {
    data.iter().map(|b| *b as char).collect()
}

/// `codecs.decode(data, 'utf8')`.
pub fn decode_utf8(data: &[u8]) -> Result<String> {
    match std::str::from_utf8(data) {
        Ok(text) => Ok(text.to_string()),
        Err(error) => {
            let position = error.valid_up_to();
            Err(ReadError::Decode(format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid utf-8",
                data[position], position
            )))
        }
    }
}

/// `codecs.decode(data, 'ascii')`.
pub fn decode_ascii(data: &[u8]) -> Result<String> {
    match data.iter().position(|b| *b >= 0x80) {
        None => Ok(data.iter().map(|b| *b as char).collect()),
        Some(position) => Err(ReadError::Decode(format!(
            "'ascii' codec can't decode byte 0x{:02x} in position {}: ordinal not in range(128)",
            data[position], position
        ))),
    }
}

/// `codecs.decode(data, 'utf-16le')`: fails for a truncated code unit and for lone surrogates.
pub fn decode_utf16le(data: &[u8]) -> Result<String> {
    if data.len() % 2 != 0 {
        return Err(ReadError::Decode(format!(
            "'utf-16-le' codec can't decode byte 0x{:02x} in position {}: truncated data",
            data[data.len() - 1],
            data.len() - 1
        )));
    }
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut out = String::with_capacity(units.len());
    for (index, item) in char::decode_utf16(units.iter().copied()).enumerate() {
        match item {
            Ok(c) => out.push(c),
            Err(_) => {
                return Err(ReadError::Decode(format!(
                    "'utf-16-le' codec can't decode bytes in position {}: illegal encoding",
                    index * 2
                )))
            }
        }
    }
    Ok(out)
}

/// The position of the first occurrence of `needle` in `haystack` at or behind `start`.
pub fn find(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if start > haystack.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(start);
    }
    haystack[start..].windows(needle.len()).position(|w| w == needle).map(|p| p + start)
}

/// The position of the last occurrence of `needle` in `haystack`.
pub fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Where a seek offset is counted from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whence {
    Set,
    Cur,
    End,
}

/// One value that `read_struct` unpacked.
#[derive(Clone, Debug, PartialEq)]
pub enum Unpacked {
    Int(i128),
    Bool(bool),
    Float(f64),
    Bytes(Vec<u8>),
    Str(String),
}

impl Unpacked {
    pub fn as_int(&self) -> Option<i128> {
        match self {
            Unpacked::Int(i) => Some(*i),
            Unpacked::Bool(b) => Some(*b as i128),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_int().and_then(|i| u64::try_from(i).ok())
    }

    pub fn as_usize(&self) -> Option<usize> {
        self.as_int().and_then(|i| usize::try_from(i).ok())
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Unpacked::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Unpacked::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// A cursor over a byte slice that reads structured data: `refinery.lib.structures.StructReader`.
///
/// The cursor can be moved behind the end of the data with `skip`, exactly as in Python; reads
/// then find no data.
#[derive(Clone, Debug)]
pub struct StructReader<'a> {
    data: &'a [u8],
    cursor: usize,
    /// The byte order of integers and floats that are read.
    pub bigendian: bool,
}

macro_rules! integer_readers {
    ($($name:ident, $peek:ident, $ty:ty, $size:expr;)*) => {
        $(
            pub fn $name(&mut self) -> Result<$ty> {
                let bytes: [u8; $size] = self.read_array::<$size>(false)?;
                Ok(if self.bigendian { <$ty>::from_be_bytes(bytes) } else { <$ty>::from_le_bytes(bytes) })
            }

            /// Reads the value without moving the cursor.
            pub fn $peek(&mut self) -> Result<$ty> {
                let bytes: [u8; $size] = self.read_array::<$size>(true)?;
                Ok(if self.bigendian { <$ty>::from_be_bytes(bytes) } else { <$ty>::from_le_bytes(bytes) })
            }
        )*
    };
}

impl<'a> StructReader<'a> {
    /// A little-endian reader at the start of the data.
    pub fn new(data: &'a [u8]) -> StructReader<'a> {
        StructReader { data, cursor: 0, bigendian: false }
    }

    pub fn with_order(data: &'a [u8], bigendian: bool) -> StructReader<'a> {
        StructReader { data, cursor: 0, bigendian }
    }

    /// The entire data that the reader was created for: `getvalue` and `getbuffer`.
    pub fn getvalue(&self) -> &'a [u8] {
        self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn tell(&self) -> usize {
        self.cursor
    }

    pub fn eof(&self) -> bool {
        self.cursor >= self.data.len()
    }

    /// The number of bytes between the cursor and the end; negative if the cursor is behind it.
    pub fn remaining_bytes(&self) -> isize {
        self.data.len() as isize - self.cursor as isize
    }

    /// Moves the cursor and returns its new position, which is always within the data.
    pub fn seek(&mut self, offset: i64, whence: Whence) -> Result<usize> {
        let target = match whence {
            Whence::Set => {
                if offset < 0 {
                    return Err(ReadError::Value("no negative offsets allowed for SEEK_SET.".into()));
                }
                offset
            }
            Whence::Cur => self.cursor as i64 + offset,
            Whence::End => self.data.len() as i64 + offset,
        };
        self.cursor = target.clamp(0, self.data.len() as i64) as usize;
        Ok(self.cursor)
    }

    /// Moves the cursor to an absolute position; a negative one is counted from the end.
    pub fn seekset(&mut self, offset: i64) -> usize {
        let whence = if offset < 0 { Whence::End } else { Whence::Set };
        self.seek(offset, whence).unwrap_or(self.cursor)
    }

    pub fn seekrel(&mut self, offset: i64) -> usize {
        self.seek(offset, Whence::Cur).unwrap_or(self.cursor)
    }

    pub fn seekend(&mut self, offset: i64) -> usize {
        self.seek(offset, Whence::End).unwrap_or(self.cursor)
    }

    /// Moves the cursor forward without any check; it may end up behind the end of the data.
    pub fn skip(&mut self, n: usize) {
        self.cursor = self.cursor.saturating_add(n);
    }

    /// Runs `body` and then moves the cursor back to where it was: a `StreamDetour` without an
    /// offset. Seek inside `body` to read from somewhere else.
    pub fn detour<T>(&mut self, body: impl FnOnce(&mut StructReader<'a>) -> T) -> T {
        let cursor = self.cursor;
        let result = body(self);
        self.cursor = cursor.min(self.data.len());
        result
    }

    fn window(&self, size: Option<usize>) -> (usize, usize) {
        let length = self.data.len();
        let end = match size {
            None => length,
            Some(size) => self.cursor.saturating_add(size).min(length),
        };
        (self.cursor.min(end), end)
    }

    /// Reads up to `size` bytes, or everything that remains for `None`. Never fails: when less
    /// data is available, less is returned.
    pub fn read(&mut self, size: Option<usize>) -> &'a [u8] {
        let (start, end) = self.window(size);
        self.cursor = end;
        &self.data[start..end]
    }

    /// Everything from the cursor to the end; the cursor moves to the end.
    pub fn read_rest(&mut self) -> &'a [u8] {
        self.read(None)
    }

    /// Up to `size` bytes at the cursor, or everything that remains, without moving the cursor.
    pub fn peek(&self, size: Option<usize>) -> &'a [u8] {
        let (start, end) = self.window(size);
        &self.data[start..end]
    }

    /// Moves the cursor behind `value` if the data continues with it, and returns whether it did.
    pub fn readif(&mut self, value: &[u8]) -> bool {
        let matched = self.peek(Some(value.len())) == value;
        if matched {
            self.cursor += value.len();
        }
        matched
    }

    /// Reads exactly `size` bytes. When fewer are available, the cursor moves to the end and the
    /// error contains what was read.
    pub fn read_exactly(&mut self, size: usize) -> Result<&'a [u8]> {
        let data = self.read(Some(size));
        if data.len() < size {
            return Err(ReadError::eof(size, data));
        }
        Ok(data)
    }

    /// Like `read_exactly`, but the cursor does not move.
    pub fn peek_exactly(&self, size: usize) -> Result<&'a [u8]> {
        let data = self.peek(Some(size));
        if data.len() < size {
            return Err(ReadError::eof(size, data));
        }
        Ok(data)
    }

    /// The same as `read_exactly`; in Python this one returns `bytes`.
    pub fn read_bytes(&mut self, size: usize) -> Result<&'a [u8]> {
        self.read_exactly(size)
    }

    fn read_array<const N: usize>(&mut self, peek: bool) -> Result<[u8; N]> {
        let data = if peek { self.peek(Some(N)) } else { self.read(Some(N)) };
        if data.len() < N {
            return Err(ReadError::eof(N, data));
        }
        let mut out = [0u8; N];
        out.copy_from_slice(data);
        Ok(out)
    }

    /// Reads one byte. At the end of the data, the cursor does not move.
    pub fn u8(&mut self) -> Result<u8> {
        match self.data.get(self.cursor) {
            Some(b) => {
                self.cursor += 1;
                Ok(*b)
            }
            None => Err(ReadError::eof(1, b"")),
        }
    }

    pub fn peek_u8(&self) -> Result<u8> {
        self.data.get(self.cursor).copied().ok_or_else(|| ReadError::eof(1, b""))
    }

    pub fn read_byte(&mut self) -> Result<u8> {
        self.u8()
    }

    pub fn i8(&mut self) -> Result<i8> {
        self.u8().map(|b| b as i8)
    }

    integer_readers! {
        u16, peek_u16, u16, 2;
        u32, peek_u32, u32, 4;
        u64, peek_u64, u64, 8;
        i16, peek_i16, i16, 2;
        i32, peek_i32, i32, 4;
        i64, peek_i64, i64, 8;
    }

    pub fn f32(&mut self) -> Result<f32> {
        let bytes = self.read_array::<4>(false)?;
        Ok(if self.bigendian { f32::from_be_bytes(bytes) } else { f32::from_le_bytes(bytes) })
    }

    pub fn f64(&mut self) -> Result<f64> {
        let bytes = self.read_array::<8>(false)?;
        Ok(if self.bigendian { f64::from_be_bytes(bytes) } else { f64::from_le_bytes(bytes) })
    }

    /// Reads a half-precision float.
    pub fn f16(&mut self) -> Result<f64> {
        let bytes = self.read_array::<2>(false)?;
        let bits = if self.bigendian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) };
        Ok(half_to_f64(bits))
    }

    pub fn read_bool_byte(&mut self, strict: bool) -> Result<bool> {
        let value = self.u8()?;
        if strict && value > 1 {
            return Err(ReadError::Value(format!("Invalid boolean byte value {:#02x}.", value)));
        }
        Ok(value != 0)
    }

    fn check_bits(size: usize) -> Result<usize> {
        if size % 8 != 0 {
            return Err(ReadError::Value(format!(
                "A StructReader cannot read {} bit{}, only multiples of 8 are possible.",
                size,
                if size > 1 { "s" } else { "" }
            )));
        }
        Ok(size / 8)
    }

    /// Reads an unsigned integer of `size` bits, which has to be a multiple of 8 of at most 64.
    pub fn read_integer(&mut self, size: usize) -> Result<u64> {
        let nbytes = Self::check_bits(size)?;
        if nbytes > 8 {
            return Err(ReadError::Overflow(format!("an integer of {} bits does not fit 64 bits", size)));
        }
        let data = self.read(Some(nbytes));
        if data.len() < nbytes {
            return Err(ReadError::eof(nbytes, data));
        }
        let mut value = 0u64;
        if self.bigendian {
            for b in data {
                value = value << 8 | *b as u64;
            }
        } else {
            for b in data.iter().rev() {
                value = value << 8 | *b as u64;
            }
        }
        Ok(value)
    }

    /// Reads a signed integer of `size` bits, which has to be a multiple of 8 of at most 64.
    pub fn read_signed_integer(&mut self, size: usize) -> Result<i64> {
        let value = self.read_integer(size)?;
        Ok(if size == 0 { 0 } else { signed(value, size as u32) })
    }

    /// Reads an integer of any size in bits, which has to be a multiple of 8.
    pub fn read_bigint(&mut self, size: usize, signed: bool) -> Result<BigInt> {
        let nbytes = Self::check_bits(size)?;
        let data = self.read(Some(nbytes));
        if data.len() < nbytes {
            return Err(ReadError::eof(nbytes, data));
        }
        Ok(match (signed, self.bigendian) {
            (true, true) => BigInt::from_signed_bytes_be(data),
            (true, false) => BigInt::from_signed_bytes_le(data),
            (false, true) => BigInt::from_bytes_be(Sign::Plus, data),
            (false, false) => BigInt::from_bytes_le(Sign::Plus, data),
        })
    }

    /// Reads integers that form a bit field whose sizes sum to a multiple of 8 of at most 64.
    pub fn read_bit_field(&mut self, sizes: &[u32]) -> Result<Vec<u64>> {
        let total: u32 = sizes.iter().sum();
        let mut data = self.read_integer(total as usize)?;
        let mut fields = Vec::with_capacity(sizes.len());
        let mut take = |size: u32| {
            let mask = if size >= 64 { u64::MAX } else { (1u64 << size) - 1 };
            fields.push(data & mask);
            data = if size >= 64 { 0 } else { data >> size };
        };
        if self.bigendian {
            sizes.iter().rev().for_each(|s| take(*s));
            fields.reverse();
        } else {
            sizes.iter().for_each(|s| take(*s));
        }
        Ok(fields)
    }

    /// The bits of `read_integer(nbits)` one by one: the most significant bit first for a big
    /// endian reader, the least significant one first otherwise.
    pub fn read_bits(&mut self, nbits: usize) -> Result<Vec<u8>> {
        let chunk = self.read_integer(nbits)?;
        let bit = |k: usize| (chunk >> k & 1) as u8;
        Ok(if self.bigendian { (0..nbits).rev().map(bit).collect() } else { (0..nbits).map(bit).collect() })
    }

    pub fn read_flags(&mut self, nbits: usize, reverse: bool) -> Result<Vec<bool>> {
        let mut bits: Vec<bool> = self.read_bits(nbits)?.into_iter().map(|b| b != 0).collect();
        if reverse {
            bits.reverse();
        }
        Ok(bits)
    }

    /// Moves the cursor forward to the next multiple of `blocksize`.
    pub fn byte_align(&mut self, blocksize: usize) {
        if blocksize > 1 {
            let rest = self.cursor % blocksize;
            if rest != 0 {
                self.seekrel((blocksize - rest) as i64);
            }
        }
    }

    /// Reads up to the next occurrence of `terminator` whose distance from the cursor is a
    /// multiple of `alignment`, and moves the cursor behind the terminator.
    pub fn read_terminated_array(&mut self, terminator: &[u8], alignment: usize) -> Result<&'a [u8]> {
        let pos = self.cursor;
        let n = terminator.len();
        let mut from = pos;
        let end = loop {
            match find(self.data, terminator, from) {
                None => break None,
                Some(end) if (end - pos) % alignment.max(1) == 0 => break Some(end),
                Some(end) => from = end + 1,
            }
        };
        match end {
            Some(end) => {
                let result = self.read_exactly(end - pos)?;
                self.skip(n);
                Ok(result)
            }
            None => Err(ReadError::eof((self.data.len() + n).saturating_sub(pos), b"")),
        }
    }

    /// Reads a string that ends with a zero byte, without that byte.
    pub fn read_c_string(&mut self) -> Result<&'a [u8]> {
        self.read_terminated_array(b"\0", 1)
    }

    /// Reads a UTF-16 string that ends with a zero code unit, without that unit and undecoded.
    pub fn read_w_string(&mut self) -> Result<&'a [u8]> {
        self.read_terminated_array(b"\0\0", 2)
    }

    /// `read_w_string('utf-16le')`.
    pub fn read_w_string_decoded(&mut self) -> Result<String> {
        let data = self.read_w_string()?;
        decode_utf16le(data)
    }

    /// Reads an integer of `prefix_size` bits and then that many blocks of `block_size` bytes.
    /// As in Python, the data is not checked for its length: at the end, less is returned.
    pub fn read_length_prefixed(&mut self, prefix_size: usize, block_size: usize) -> Result<&'a [u8]> {
        let prefix = self.read_integer(prefix_size)?;
        let size = usize::try_from(prefix).unwrap_or(usize::MAX).saturating_mul(block_size);
        Ok(self.read(Some(size)))
    }

    pub fn read_length_prefixed_ascii(&mut self, prefix_size: usize) -> Result<String> {
        self.read_length_prefixed(prefix_size, 1).map(decode_latin1)
    }

    pub fn read_length_prefixed_utf8(&mut self, prefix_size: usize) -> Result<String> {
        let data = self.read_length_prefixed(prefix_size, 1)?;
        decode_utf8(data)
    }

    /// The prefix counts code units unless `bytecount` is set.
    pub fn read_length_prefixed_utf16(&mut self, prefix_size: usize, bytecount: bool) -> Result<String> {
        let data = self.read_length_prefixed(prefix_size, if bytecount { 1 } else { 2 })?;
        decode_utf16le(data)
    }

    /// Reads an integer that is stored in groups of seven bits, each in a byte whose high bit
    /// tells whether another byte follows. With `max_bits > 0`, an integer with more bits is an
    /// error. `bigendian` overrides the byte order of the reader.
    pub fn read_7bit_encoded_bigint(&mut self, max_bits: usize, bigendian: Option<bool>) -> Result<BigInt> {
        let bigendian = bigendian.unwrap_or(self.bigendian);
        let mut value = BigInt::from(0);
        let mut shift = 0usize;
        loop {
            let b = self.u8()?;
            if bigendian {
                value <<= 7;
                value |= BigInt::from(b & 0x7F);
            } else {
                value |= BigInt::from(b & 0x7F) << shift;
            }
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if max_bits > 0 && shift > max_bits {
                return Err(ReadError::Overflow("Maximum bits were exceeded by encoded integer.".into()));
            }
        }
    }

    /// `read_7bit_encoded_bigint` for integers that fit 64 bits; larger ones are an overflow.
    pub fn read_7bit_encoded_int(&mut self, max_bits: usize) -> Result<u64> {
        let value = self.read_7bit_encoded_bigint(max_bits, None)?;
        u64::try_from(&value).map_err(|_| ReadError::Overflow("the encoded integer does not fit 64 bits".into()))
    }

    /// Reads a GUID in its mixed-endian layout and returns it in the usual notation.
    pub fn read_guid(&mut self) -> Result<String> {
        let b = self.read_bytes(16)?;
        Ok(format_uuid(&[
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
        ]))
    }

    /// Reads a UUID in big-endian layout and returns it in the usual notation.
    pub fn read_uuid(&mut self) -> Result<String> {
        let b = self.read_bytes(16)?;
        Ok(format_uuid(b))
    }

    /// Reads values in a format of the Python `struct` module with standard sizes. The format
    /// can start with a byte order character; otherwise the byte order of the reader is used.
    /// In addition to the `struct` characters, these are available: `a` for a C string, `u` for
    /// an undecoded and `w` for a decoded UTF-16 string, `g` for a GUID and `k` for a 7-bit
    /// encoded integer. A colon peeks the value that follows it.
    pub fn read_struct(&mut self, spec: &str) -> Result<Vec<Unpacked>> {
        if spec.is_empty() {
            return Err(ReadError::Value("no format specified".into()));
        }
        let mut chars = spec.chars().peekable();
        let mut bigendian = self.bigendian;
        if let Some(c) = chars.peek().copied() {
            if "<!=@>".contains(c) {
                bigendian = c == '>' || c == '!';
                chars.next();
            }
        }
        // The items of the format: a character with its repeat count.
        let mut items: Vec<(char, Option<usize>)> = Vec::new();
        let mut count: Option<usize> = None;
        for c in chars {
            if c.is_ascii_whitespace() {
                continue;
            }
            if let Some(d) = c.to_digit(10) {
                count = Some(count.unwrap_or(0) * 10 + d as usize);
                continue;
            }
            items.push((c, count.take()));
        }
        let special = |c: char| matches!(c, 'a' | 'u' | 'w' | 'g' | 'k');
        let mut out = Vec::new();
        let mut peek_next = false;
        let mut k = 0;
        while k < items.len() {
            let (code, count) = items[k];
            let before = self.cursor;
            if code == ':' {
                peek_next = true;
                k += 1;
                continue;
            }
            // Python reads a run of characters of the module `struct` in one piece: when the
            // data ends within the run, nothing of it is unpacked. A peeked item is a run.
            let mut end = k + 1;
            if !special(code) && !peek_next {
                while end < items.len() && !special(items[end].0) && items[end].0 != ':' {
                    end += 1;
                }
            }
            let saved = self.bigendian;
            self.bigendian = bigendian;
            let result = if special(code) {
                self.read_struct_item(code, count, &mut out)
            } else {
                self.read_struct_run(&items[k..end], &mut out)
            };
            self.bigendian = saved;
            result?;
            if peek_next {
                self.cursor = before;
                peek_next = false;
            }
            k = end;
        }
        if peek_next {
            return Err(ReadError::Value(format!(
                "The format string {} ends with a dangling peek marker.",
                crate::value::str_repr(spec)
            )));
        }
        Ok(out)
    }

    fn read_struct_run(&mut self, items: &[(char, Option<usize>)], out: &mut Vec<Unpacked>) -> Result<()> {
        let mut size = 0usize;
        for (code, count) in items {
            let width = match code {
                's' | 'p' | 'x' | 'c' | 'b' | 'B' | '?' => 1,
                'h' | 'H' | 'e' => 2,
                'i' | 'I' | 'l' | 'L' | 'f' => 4,
                'q' | 'Q' | 'n' | 'N' | 'P' | 'd' => 8,
                other => return Err(ReadError::Value(format!("bad char in struct format: {}", other))),
            };
            size += width * count.unwrap_or(1);
        }
        let data = self.read_bytes(size)?;
        let mut run = StructReader::with_order(data, self.bigendian);
        for (code, count) in items {
            run.read_struct_item(*code, *count, out)?;
        }
        Ok(())
    }

    fn read_struct_item(&mut self, code: char, count: Option<usize>, out: &mut Vec<Unpacked>) -> Result<()> {
        match code {
            's' => {
                let data = self.read_bytes(count.unwrap_or(1))?;
                out.push(Unpacked::Bytes(data.to_vec()));
                return Ok(());
            }
            'p' => {
                let size = count.unwrap_or(1);
                let data = self.read_bytes(size)?;
                let length = data.first().map(|b| *b as usize).unwrap_or(0).min(size.saturating_sub(1));
                out.push(Unpacked::Bytes(data.get(1..1 + length).unwrap_or(b"").to_vec()));
                return Ok(());
            }
            'x' => {
                self.read_bytes(count.unwrap_or(1))?;
                return Ok(());
            }
            _ => {}
        }
        for _ in 0..count.unwrap_or(1) {
            let item = match code {
                'c' => Unpacked::Bytes(self.read_bytes(1)?.to_vec()),
                'b' => Unpacked::Int(self.read_signed_integer(8)? as i128),
                'B' => Unpacked::Int(self.read_integer(8)? as i128),
                '?' => Unpacked::Bool(self.read_integer(8)? != 0),
                'h' => Unpacked::Int(self.i16()? as i128),
                'H' => Unpacked::Int(self.u16()? as i128),
                'i' | 'l' => Unpacked::Int(self.i32()? as i128),
                'I' | 'L' => Unpacked::Int(self.u32()? as i128),
                'q' | 'n' => Unpacked::Int(self.i64()? as i128),
                'Q' | 'N' | 'P' => Unpacked::Int(self.u64()? as i128),
                'e' => Unpacked::Float(self.f16()?),
                'f' => Unpacked::Float(self.f32()? as f64),
                'd' => Unpacked::Float(self.f64()?),
                'a' => Unpacked::Bytes(self.read_c_string()?.to_vec()),
                'u' => Unpacked::Bytes(self.read_w_string()?.to_vec()),
                'w' => Unpacked::Str(self.read_w_string_decoded()?),
                'g' => Unpacked::Str(self.read_guid()?),
                'k' => {
                    let value = self.read_7bit_encoded_bigint(0, None)?;
                    Unpacked::Int(i128::try_from(&value).map_err(|_| ReadError::Overflow("integer too large".into()))?)
                }
                other => return Err(ReadError::Value(format!("bad char in struct format: {}", other))),
            };
            out.push(item);
        }
        Ok(())
    }
}

/// The value of an IEEE 754 half-precision float.
pub fn half_to_f64(bits: u16) -> f64 {
    let sign = if bits >> 15 != 0 { -1.0 } else { 1.0 };
    let exponent = (bits >> 10 & 0x1F) as i32;
    let fraction = (bits & 0x3FF) as f64;
    let magnitude = match exponent {
        0 => fraction * 2f64.powi(-24),
        0x1F => {
            if fraction == 0.0 {
                f64::INFINITY
            } else {
                f64::NAN
            }
        }
        _ => (1.0 + fraction / 1024.0) * 2f64.powi(exponent - 15),
    };
    sign * magnitude
}

/// The usual notation of a UUID that is given by its 16 bytes in big-endian layout.
pub fn format_uuid(b: &[u8]) -> String {
    let hex: String = b.iter().map(|b| format!("{:02x}", b)).collect();
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

/// A reader of integers with any number of bits: `refinery.lib.structures.StructReaderBits`.
///
/// Bits are taken from whole bytes; what is left of the last byte waits in a bit buffer. A
/// little-endian reader takes the bits of a byte from the least significant one, a big-endian
/// reader from the most significant one.
#[derive(Clone, Debug)]
pub struct BitReader<'a> {
    reader: StructReader<'a>,
    bbits: u64,
    nbits: u32,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> BitReader<'a> {
        BitReader { reader: StructReader::new(data), bbits: 0, nbits: 0 }
    }

    pub fn with_order(data: &'a [u8], bigendian: bool) -> BitReader<'a> {
        BitReader { reader: StructReader::with_order(data, bigendian), bbits: 0, nbits: 0 }
    }

    pub fn bigendian(&self) -> bool {
        self.reader.bigendian
    }

    pub fn tell(&self) -> usize {
        self.reader.tell()
    }

    pub fn eof(&self) -> bool {
        self.reader.eof()
    }

    pub fn remaining_bytes(&self) -> isize {
        self.reader.remaining_bytes()
    }

    pub fn remaining_bits(&self) -> isize {
        8 * self.reader.remaining_bytes() + self.nbits as isize
    }

    /// The number of bits that wait in the bit buffer.
    pub fn bits_in_buffer(&self) -> u32 {
        self.nbits
    }

    /// Empties the bit buffer and moves the cursor.
    pub fn seek(&mut self, offset: i64, whence: Whence) -> Result<usize> {
        self.bbits = 0;
        self.nbits = 0;
        self.reader.seek(offset, whence)
    }

    /// Empties the bit buffer and moves the cursor to the next multiple of `blocksize`.
    pub fn byte_align(&mut self, blocksize: usize) {
        self.nbits = 0;
        self.bbits = 0;
        self.reader.byte_align(blocksize);
    }

    /// Reads up to `size` bytes, or everything that remains, ignoring the bit buffer.
    pub fn read(&mut self, size: Option<usize>) -> &'a [u8] {
        self.reader.read(size)
    }

    /// Reads exactly `size` bytes, which is an error unless the bit buffer is empty.
    pub fn read_exactly(&mut self, size: usize) -> Result<&'a [u8]> {
        if self.nbits != 0 {
            return Err(ReadError::Unaligned);
        }
        self.reader.read_exactly(size)
    }

    /// Reads `size` bytes starting at the current bit.
    pub fn read_bytes(&mut self, size: usize) -> Result<Vec<u8>> {
        if self.nbits == 0 {
            return self.reader.read_exactly(size).map(<[u8]>::to_vec);
        }
        // Python reads one integer of this size, so nothing is consumed when the data is short.
        let needed = (size * 8).saturating_sub(self.nbits as usize).div_ceil(8);
        let available = self.reader.peek(Some(needed));
        if available.len() < needed {
            return Err(ReadError::eof(needed, available));
        }
        let mut out = Vec::with_capacity(size);
        for _ in 0..size {
            out.push(self.read_integer(8)? as u8);
        }
        Ok(out)
    }

    fn take(&mut self, size: u32, peek: bool) -> Result<u64> {
        let bigendian = self.reader.bigendian;
        if size < self.nbits {
            let new_count = self.nbits - size;
            let result;
            if bigendian {
                result = self.bbits >> new_count;
                if !peek {
                    self.bbits ^= result << new_count;
                }
            } else {
                result = self.bbits & ((1u64 << size) - 1);
                if !peek {
                    self.bbits >>= size;
                }
            }
            if !peek {
                self.nbits = new_count;
            }
            return Ok(result);
        }
        let (nbits, bbits) = (self.nbits, self.bbits as u128);
        let needed = size - nbits;
        let mut bytecount = (needed / 8) as usize;
        let mut rest = needed % 8;
        if rest != 0 {
            bytecount += 1;
            rest = 8 - rest;
        }
        let bb = self.reader.peek(Some(bytecount));
        if bb.len() != bytecount {
            return Err(ReadError::eof(bytecount, bb));
        }
        if !peek {
            self.reader.skip(bytecount);
        }
        let mut result: u128 = 0;
        if bigendian {
            for b in bb {
                result = result << 8 | *b as u128;
            }
        } else {
            for b in bb.iter().rev() {
                result = result << 8 | *b as u128;
            }
        }
        if nbits != 0 || rest != 0 {
            let excess;
            if bigendian {
                excess = result & ((1u128 << rest) - 1);
                result >>= rest;
                result ^= bbits << needed;
            } else {
                excess = result >> needed;
                result ^= excess << needed;
                result <<= nbits;
                result |= bbits;
            }
            if !peek {
                self.nbits = rest;
                self.bbits = excess as u64;
            }
        }
        Ok(result as u64)
    }

    /// Reads `size` bits as an unsigned integer; `size` can be at most 64.
    pub fn read_integer(&mut self, size: u32) -> Result<u64> {
        if size > 64 {
            return Err(ReadError::Overflow(format!("an integer of {} bits does not fit 64 bits", size)));
        }
        self.take(size, false)
    }

    /// Like `read_integer`, but neither the cursor nor the bit buffer change.
    pub fn peek_integer(&mut self, size: u32) -> Result<u64> {
        if size > 64 {
            return Err(ReadError::Overflow(format!("an integer of {} bits does not fit 64 bits", size)));
        }
        self.take(size, true)
    }

    pub fn read_signed_integer(&mut self, size: u32) -> Result<i64> {
        let value = self.read_integer(size)?;
        Ok(if size == 0 { 0 } else { signed(value, size) })
    }

    pub fn read_bit(&mut self) -> Result<u8> {
        self.read_integer(1).map(|b| b as u8)
    }

    pub fn read_nibble(&mut self) -> Result<u8> {
        self.read_integer(4).map(|b| b as u8)
    }

    pub fn read_byte(&mut self) -> Result<u8> {
        self.read_integer(8).map(|b| b as u8)
    }
}

/// A growable byte buffer with a cursor: what units use `MemoryFile` for when they write.
#[derive(Clone, Debug, Default)]
pub struct MemoryFile {
    data: Vec<u8>,
    cursor: usize,
    maxlen: Option<usize>,
}

impl MemoryFile {
    pub fn new() -> MemoryFile {
        MemoryFile::default()
    }

    /// A buffer that refuses to grow beyond `maxlen` bytes; zero means no limit.
    pub fn with_limit(maxlen: usize) -> MemoryFile {
        MemoryFile { data: Vec::new(), cursor: 0, maxlen: (maxlen > 0).then_some(maxlen) }
    }

    pub fn from_vec(data: Vec<u8>) -> MemoryFile {
        MemoryFile { data, cursor: 0, maxlen: None }
    }

    pub fn getvalue(&self) -> &[u8] {
        &self.data
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn tell(&self) -> usize {
        self.cursor
    }

    pub fn seek(&mut self, offset: i64, whence: Whence) -> Result<usize> {
        let target = match whence {
            Whence::Set => {
                if offset < 0 {
                    return Err(ReadError::Value("no negative offsets allowed for SEEK_SET.".into()));
                }
                offset
            }
            Whence::Cur => self.cursor as i64 + offset,
            Whence::End => self.data.len() as i64 + offset,
        };
        self.cursor = target.clamp(0, self.data.len() as i64) as usize;
        Ok(self.cursor)
    }

    /// Reads up to `size` bytes at the cursor, or everything that remains.
    pub fn read(&mut self, size: Option<usize>) -> &[u8] {
        let length = self.data.len();
        let end = match size {
            None => length,
            Some(size) => self.cursor.saturating_add(size).min(length),
        };
        let start = self.cursor.min(end);
        self.cursor = end;
        &self.data[start..end]
    }

    /// Removes everything behind `size`, or behind the cursor for `None`.
    pub fn truncate(&mut self, size: Option<usize>) -> Result<usize> {
        if let Some(size) = size {
            if size > self.data.len() {
                return Err(ReadError::Value("invalid size value".into()));
            }
            self.cursor = size;
        }
        self.data.truncate(self.cursor);
        Ok(self.cursor)
    }

    pub fn write_byte(&mut self, byte: u8) -> Result<()> {
        if self.maxlen.is_some_and(|limit| self.cursor >= limit) {
            return Err(ReadError::Limit { rest: vec![byte] });
        }
        if self.cursor < self.data.len() {
            self.data[self.cursor] = byte;
        } else {
            self.data.push(byte);
        }
        self.cursor += 1;
        Ok(())
    }

    /// Writes the data at the cursor, overwriting what is there and growing the buffer. Nothing
    /// is written if the data does not fit the limit.
    pub fn write(&mut self, data: &[u8]) -> Result<usize> {
        let beginning = self.cursor;
        if let Some(limit) = self.maxlen {
            if !data.is_empty() && beginning + data.len() > limit {
                return Err(ReadError::Limit { rest: data.to_vec() });
            }
        }
        let stop = beginning + data.len();
        if beginning >= self.data.len() {
            self.data.extend_from_slice(data);
        } else {
            let tail_start = stop.min(self.data.len());
            let tail: Vec<u8> = self.data[tail_start..].to_vec();
            self.data.truncate(beginning);
            self.data.extend_from_slice(data);
            self.data.extend_from_slice(&tail);
        }
        self.cursor = stop;
        Ok(data.len())
    }

    /// Writes `length` bytes that repeat the data which starts `offset` bytes before the cursor.
    pub fn replay(&mut self, offset: usize, length: usize) -> Result<()> {
        let cursor = self.cursor;
        if offset > cursor || offset == 0 {
            return Err(ReadError::Value(format!(
                "The supplied delta {} is not in the valid range [0,{}].",
                offset, cursor
            )));
        }
        let start = cursor - offset;
        let end = cursor.min(self.data.len());
        let window: Vec<u8> = self.data[start.min(end)..end].to_vec();
        if window.is_empty() {
            return Ok(());
        }
        let replay: Vec<u8> = window.iter().copied().cycle().take(length).collect();
        self.write(&replay).map(|_| ())
    }
}

/// A structure that is parsed from a reader: `refinery.lib.structures.Struct`.
///
/// Python structures remember the bytes that they were parsed from; `parse_spanned` returns
/// that range of the data along with the structure.
pub trait Struct<'a>: Sized {
    /// Parses the structure at the cursor of the reader.
    fn read(reader: &mut StructReader<'a>) -> Result<Self>;

    /// Parses the structure from the start of the data: `Struct.Parse(data)`.
    fn parse(data: &'a [u8]) -> Result<Self> {
        Self::read(&mut StructReader::new(data))
    }

    /// Parses the structure and returns it with the range of the data that it covers.
    fn parse_spanned(reader: &mut StructReader<'a>) -> Result<(Self, std::ops::Range<usize>)> {
        let start = reader.tell();
        let value = Self::read(reader)?;
        let end = reader.tell().min(reader.len()).max(start);
        Ok((value, start..end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eof_keeps_the_rest() {
        let mut r = StructReader::new(b"abc");
        assert_eq!(r.read_exactly(5), Err(ReadError::eof(5, b"abc")));
        assert_eq!(r.tell(), 3);
        assert_eq!(r.u8(), Err(ReadError::eof(1, b"")));
    }

    #[test]
    fn bits_little_and_big() {
        let mut r = BitReader::new(&[0b1010_0101, 0xFF]);
        assert_eq!(r.read_integer(3).unwrap(), 0b101);
        assert_eq!(r.read_integer(7).unwrap(), 0b11_10100);
        let mut r = BitReader::with_order(&[0b1010_0101, 0xFF], true);
        assert_eq!(r.read_integer(3).unwrap(), 0b101);
        assert_eq!(r.read_integer(7).unwrap(), 0b0_0101_11);
    }
}
