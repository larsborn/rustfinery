//! The reader for .NET structures: a port of `DotNetStructReader`.

use std::ops::{Deref, DerefMut};

use crate::dotnet::error::{DnError, DnResult};
use crate::structures::{decode_latin1, decode_utf16le, decode_utf8, StructReader};

/// The codecs that the parsers decode strings with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Latin1,
    Utf8,
    Utf16le,
}

fn decode_with(data: &[u8], codec: Codec) -> DnResult<String> {
    Ok(match codec {
        Codec::Latin1 => decode_latin1(data),
        Codec::Utf8 => decode_utf8(data)?,
        Codec::Utf16le => decode_utf16le(data)?,
    })
}

/// `codecs.decode(data, 'UNICODE_ESCAPE')`.
pub fn decode_unicode_escape(data: &[u8]) -> DnResult<String> {
    let fail = |position: usize, what: &str| {
        DnError::Decode(format!("'unicodeescape' codec can't decode bytes in position {}: {}", position, what))
    };
    let mut out = String::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        let b = data[k];
        if b != b'\\' {
            out.push(b as char);
            k += 1;
            continue;
        }
        let start = k;
        k += 1;
        let Some(&e) = data.get(k) else {
            return Err(fail(start, "\\ at end of string"));
        };
        k += 1;
        let hex = |k: &mut usize, digits: usize, what: &str| -> DnResult<u32> {
            let mut value = 0u32;
            for _ in 0..digits {
                let digit = data.get(*k).and_then(|d| (*d as char).to_digit(16)).ok_or_else(|| fail(start, what))?;
                value = value << 4 | digit;
                *k += 1;
            }
            Ok(value)
        };
        match e {
            b'\n' => {}
            b'\\' => out.push('\\'),
            b'\'' => out.push('\''),
            b'"' => out.push('"'),
            b'a' => out.push('\x07'),
            b'b' => out.push('\x08'),
            b'f' => out.push('\x0c'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'v' => out.push('\x0b'),
            b'0'..=b'7' => {
                let mut value = (e - b'0') as u32;
                for _ in 0..2 {
                    match data.get(k) {
                        Some(d @ b'0'..=b'7') => {
                            value = value << 3 | (*d - b'0') as u32;
                            k += 1;
                        }
                        _ => break,
                    }
                }
                out.push(char::from_u32(value).unwrap_or('\u{fffd}'));
            }
            b'x' => {
                let value = hex(&mut k, 2, "truncated \\xXX escape")?;
                out.push(char::from_u32(value).unwrap_or('\u{fffd}'));
            }
            b'u' | b'U' => {
                let (digits, what) =
                    if e == b'u' { (4, "truncated \\uXXXX escape") } else { (8, "truncated \\UXXXXXXXX escape") };
                let value = hex(&mut k, digits, what)?;
                match char::from_u32(value) {
                    Some(c) => out.push(c),
                    // A lone surrogate has no place in a Rust string.
                    None if value < 0x110000 => out.push('\u{fffd}'),
                    None => return Err(fail(start, "illegal Unicode character")),
                }
            }
            b'N' => return Err(fail(start, "malformed \\N character escape")),
            other => {
                out.push('\\');
                out.push(other as char);
            }
        }
    }
    Ok(out)
}

/// `DotNetStructReader._decode`: decodes with the codec and removes trailing zeros; data that
/// the codec refuses is decoded in other ways.
pub fn decode(data: &[u8], codec: Codec) -> DnResult<String> {
    if let Ok(text) = decode_with(data, codec) {
        return Ok(text.trim_end_matches('\0').to_string());
    }
    let second = if data.iter().skip(1).step_by(2).any(|b| *b != 0) { Codec::Latin1 } else { Codec::Utf16le };
    if let Ok(text) = decode_with(data, second) {
        return Ok(text);
    }
    decode_unicode_escape(data)
}

/// A `StructReader` with the readers of .NET metadata.
#[derive(Clone, Debug)]
pub struct DnReader<'a> {
    inner: StructReader<'a>,
}

impl<'a> Deref for DnReader<'a> {
    type Target = StructReader<'a>;

    fn deref(&self) -> &StructReader<'a> {
        &self.inner
    }
}

impl<'a> DerefMut for DnReader<'a> {
    fn deref_mut(&mut self) -> &mut StructReader<'a> {
        &mut self.inner
    }
}

impl<'a> DnReader<'a> {
    pub fn new(data: &'a [u8]) -> DnReader<'a> {
        DnReader { inner: StructReader::new(data) }
    }

    /// `_dn_raise`: a `ParserException` with the position of the cursor.
    pub fn dn_error(&self, message: impl AsRef<str>) -> DnError {
        DnError::Parser(format!("At offset 0x{:06x}: {}", self.tell(), message.as_ref()))
    }

    /// Reads one byte without a check for the end of the data, where Python raises `IndexError`.
    pub fn u8fast(&mut self) -> DnResult<u8> {
        let position = self.inner.tell();
        match self.inner.getvalue().get(position) {
            Some(b) => {
                self.inner.skip(1);
                Ok(*b)
            }
            None => Err(DnError::index()),
        }
    }

    pub fn eu8(&mut self) -> DnResult<u8> {
        Ok(self.inner.u8()?)
    }

    pub fn eu16(&mut self) -> DnResult<u16> {
        Ok(self.inner.u16()?)
    }

    pub fn eu32(&mut self) -> DnResult<u32> {
        Ok(self.inner.u32()?)
    }

    pub fn eu64(&mut self) -> DnResult<u64> {
        Ok(self.inner.u64()?)
    }

    pub fn ei32(&mut self) -> DnResult<i32> {
        Ok(self.inner.i32()?)
    }

    pub fn exactly(&mut self, size: usize) -> DnResult<&'a [u8]> {
        Ok(self.inner.read_exactly(size)?)
    }

    pub fn read_dn_length_prefix(&mut self) -> DnResult<u32> {
        let size = self.u8fast()? as u32;
        if size & 0x80 == 0 {
            Ok(size)
        } else if size & 0x40 == 0 {
            Ok((size & 0x3f) << 8 | self.u8fast()? as u32)
        } else if size & 0x20 == 0 {
            let mut size = size & 0x1f;
            for _ in 0..3 {
                size = size << 8 | self.u8fast()? as u32;
            }
            Ok(size)
        } else {
            Err(self.dn_error("Invalid length prefix."))
        }
    }

    pub fn read_dn_blob(&mut self) -> DnResult<&'a [u8]> {
        let size = self.read_dn_length_prefix()?;
        self.exactly(size as usize)
    }

    pub fn read_dn_signed_compressed(&mut self) -> DnResult<i64> {
        let b = self.u8fast()? as i64;
        let (value, sign) = if b & 0x80 == 0 {
            (b, 0x40)
        } else if b & 0x40 == 0 {
            ((b & 0x3f) << 8 | self.u8fast()? as i64, 0x2000)
        } else if b & 0x20 == 0 {
            let mut value = (b & 0x1f) << 24;
            value |= (self.u8fast()? as i64) << 16;
            value |= (self.u8fast()? as i64) << 8;
            value |= self.u8fast()? as i64;
            (value, 0x10000000)
        } else {
            return Err(self.dn_error("Invalid compressed integer."));
        };
        let mut result = value >> 1;
        if value & 1 != 0 {
            result -= sign;
        }
        Ok(result)
    }

    /// `read_7bit_encoded_int(35, bigendian=False)`.
    pub fn read_dn_encoded_integer(&mut self) -> DnResult<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.inner.u8()?;
            value |= ((b & 0x7F) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift > 35 {
                return Err(DnError::Overflow("Maximum bits were exceeded by encoded integer.".into()));
            }
        }
    }

    /// `read_dn_string_primitive`: a string of the given size, or with a 7-bit encoded size.
    pub fn read_dn_string_primitive(&mut self, size: Option<usize>, align: usize, codec: Codec) -> DnResult<String> {
        let size = match size {
            Some(size) => size,
            None => usize::try_from(self.read_dn_encoded_integer()?).unwrap_or(usize::MAX),
        };
        let data = self.exactly(size)?;
        if align > 1 {
            self.inner.byte_align(align);
        }
        decode(data, codec)
    }

    pub fn read_dn_length_prefixed_string(&mut self, codec: Codec) -> DnResult<String> {
        self.read_dn_string_primitive(None, 1, codec)
    }

    pub fn read_dn_unicode_string(&mut self) -> DnResult<String> {
        let data = self.read_dn_blob()?;
        if data.is_empty() {
            return Ok(String::new());
        }
        if data.len() % 2 == 0 {
            return Err(DnError::Parser("Unicode String without terminator.".into()));
        }
        decode(&data[..data.len() - 1], Codec::Utf16le)
    }

    pub fn read_dn_null_terminated_string(&mut self, align: usize) -> DnResult<String> {
        let result = decode_latin1(self.inner.read_c_string()?);
        self.inner.byte_align(align);
        Ok(result)
    }

    /// The GUID at the cursor in the notation of Python's `str(UUID)`.
    pub fn read_dn_uuid(&mut self) -> DnResult<String> {
        Ok(self.inner.read_guid()?)
    }
}
