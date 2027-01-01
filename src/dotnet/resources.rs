//! Managed .NET resources: resource directories that begin with the magic `0xBEEFCACE`.
//!
//! A port of `refinery.lib.dotnet.resources`.

use num_bigint::BigInt;

use crate::dotnet::deserialize::{self, format_date_time, Options};
use crate::dotnet::error::{DnError, DnResult};
use crate::dotnet::reader::{Codec, DnReader};
use crate::id::buffer_contains;

/// The value of a resource entry.
#[derive(Clone, Debug, PartialEq)]
pub enum RsrcValue<'a> {
    None,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    /// A byte string that is a part of the resource data.
    Data(&'a [u8]),
    /// A byte string that the deserializer computed.
    Bytes(Vec<u8>),
    /// A date as JSON shows it.
    DateTime(String),
    /// A time span in microseconds.
    TimeDelta(i64),
}

impl RsrcValue<'_> {
    /// `asbuffer(value)`.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            RsrcValue::Data(data) => Some(data),
            RsrcValue::Bytes(data) => Some(data),
            _ => None,
        }
    }
}

/// An entry of a managed resource: `NetResource`.
#[derive(Clone, Debug)]
pub struct NetResource<'a> {
    pub name: String,
    pub offset: u64,
    pub size: i64,
    pub type_name: String,
    pub error: Option<String>,
    pub data: &'a [u8],
    pub value: RsrcValue<'a>,
}

/// `RsrcPrimitive(code).name`.
fn primitive_name(code: u64) -> Option<&'static str> {
    Some(match code {
        0x00 => "Null",
        0x01 => "String",
        0x02 => "Boolean",
        0x03 => "Char",
        0x04 => "Byte",
        0x05 => "SByte",
        0x06 => "Int16",
        0x07 => "UInt16",
        0x08 => "Int32",
        0x09 => "UInt32",
        0x0A => "Int64",
        0x0B => "UInt64",
        0x0C => "Single",
        0x0D => "Double",
        0x0E => "Decimal",
        0x0F => "DateTime",
        0x10 => "TimeSpan",
        0x20 => "ByteArray",
        0x21 => "Stream",
        _ => return None,
    })
}

/// `re.match(r"^System\.Resources\.ResourceReader,\s*mscorlib", name)` on a string.
fn is_resource_reader(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("System.Resources.ResourceReader,") else {
        return false;
    };
    // `\s` of a Python string pattern matches what `str.isspace` accepts.
    let is_space = |c: char| {
        matches!(c, '\t'..='\r' | '\x1c'..='\x1f' | ' ' | '\u{85}' | '\u{a0}') || (c > '\u{ff}' && c.is_whitespace())
    };
    rest.trim_start_matches(is_space).starts_with("mscorlib")
}

const USER_TYPE_BASE: u64 = 0x40;

/// `round(x)` with ties to even, as `timedelta` rounds a fraction of a microsecond.
fn round_half_even(x: f64) -> f64 {
    let r = x.round();
    if (x - x.trunc()).abs() == 0.5 {
        2.0 * (x / 2.0).round()
    } else {
        r
    }
}

/// `RsrcPrimitiveDispatch[code](DotNetStructReader(data))`.
fn primitive<'a>(code: u64, data: &'a [u8]) -> DnResult<RsrcValue<'a>> {
    let mut reader = DnReader::new(data);
    let r = &mut reader;
    Ok(match code {
        0x00 => RsrcValue::None,
        0x01 => RsrcValue::Str(r.read_dn_length_prefixed_string(Codec::Utf8)?),
        0x02 => RsrcValue::Bool(r.eu8()? != 0),
        // `read_char` reads one byte, see bugs/dotnet.md.
        0x03 => RsrcValue::Str((r.eu8()? as char).to_string()),
        0x04 => RsrcValue::Int(BigInt::from(r.eu8()?)),
        0x05 => RsrcValue::Int(BigInt::from(r.i8()?)),
        0x06 => RsrcValue::Int(BigInt::from(r.i16()?)),
        0x07 => RsrcValue::Int(BigInt::from(r.u16()?)),
        0x08 => RsrcValue::Int(BigInt::from(r.i32()?)),
        0x09 => RsrcValue::Int(BigInt::from(r.u32()?)),
        0x0A => RsrcValue::Int(BigInt::from(r.i64()?)),
        0x0B => RsrcValue::Int(BigInt::from(r.eu64()?)),
        0x0C => RsrcValue::Float(r.f32()? as f64),
        0x0D => RsrcValue::Float(r.f64()?),
        0x0E => RsrcValue::Int(BigInt::from_bytes_be(num_bigint::Sign::Plus, r.exactly(16)?)),
        0x0F => RsrcValue::DateTime(format_date_time(r.eu64()?)?),
        0x10 => RsrcValue::TimeDelta(round_half_even(0.1 * r.i64()? as f64) as i64),
        _ => {
            // ByteArray and Stream: `read_length_prefixed`, which does not check the length.
            let size = r.eu32()? as usize;
            RsrcValue::Data(r.read(Some(size)))
        }
    })
}

/// `NetStructuredResources`: parses a managed resource. Fails with `NoManagedResource` if the
/// data does not begin with the magic.
pub fn parse(data: &[u8]) -> DnResult<Vec<NetResource<'_>>> {
    let mut reader = DnReader::new(data);
    let r = &mut reader;
    let signature = r.eu32()?;
    if signature != 0xBEEFCACE {
        return Err(DnError::NoManagedResource);
    }
    let _reader_count = r.eu32()?;
    let reader_type_length = r.eu32()?;
    let mut tr = DnReader::new(r.exactly(reader_type_length as usize)?);
    let reader_type = tr.read_dn_string_primitive(None, 1, Codec::Latin1)?;
    let _resource_set_type = tr.read_dn_string_primitive(None, 1, Codec::Latin1)?;
    if !is_resource_reader(&reader_type) {
        return Err(DnError::Assertion("unknown resource reader".into()));
    }
    let _version = r.eu32()?;
    let resource_count = r.eu32()?;
    let type_count = r.eu32()?;
    let mut types = Vec::new();
    for _ in 0..type_count {
        types.push(r.read_dn_length_prefixed_string(Codec::Utf8)?);
    }
    r.byte_align(8);
    for _ in 0..resource_count {
        r.eu32()?;
    }
    let mut name_offsets = Vec::new();
    for _ in 0..resource_count {
        name_offsets.push(r.eu32()?);
    }
    let base = r.eu32()? as u64;
    let mut entries: Vec<NetResource> = Vec::new();
    let position = r.tell();
    for offset in name_offsets {
        r.seekset(position as i64);
        r.seekrel(offset as i64);
        let name = r.read_dn_length_prefixed_string(Codec::Utf16le)?;
        let offset = r.eu32()? as u64 + base;
        entries.push(NetResource {
            name,
            offset,
            size: 0,
            type_name: String::new(),
            error: None,
            data: b"",
            value: RsrcValue::None,
        });
    }
    r.seekset(position as i64);
    entries.sort_by_key(|e| e.offset);
    let length = data.len() as i64;
    for k in 0..entries.len() {
        let end = entries.get(k + 1).map(|e| e.offset as i64).unwrap_or(length);
        entries[k].size = end - entries[k].offset as i64 - 1;
    }
    for entry in entries.iter_mut() {
        r.seekset(entry.offset.min(i64::MAX as u64) as i64);
        let code = r.read_dn_encoded_integer()?;
        // A negative size reads the rest of the data, as Python's `read_exactly` does.
        entry.data = if entry.size < 0 { r.read(None) } else { r.exactly(entry.size as usize)? };
        entry.value = RsrcValue::Data(entry.data);
        if code >= USER_TYPE_BASE {
            entry.type_name = usize::try_from(code - USER_TYPE_BASE)
                .ok()
                .and_then(|k| types.get(k))
                .ok_or_else(|| DnError::Index("list index out of range".into()))?
                .clone();
            let options = Options { keep_meta: false, dereference: false, ignore_errors: false };
            let deserialized = match deserialize::parse(entry.data, options) {
                Ok(deserialized) => deserialized,
                Err(error) => {
                    entry.error = Some(format!("Failed to deserialize entry data: {}", error));
                    continue;
                }
            };
            if deserialized.entries.len() != 4 {
                entry.error = Some(format!(
                    "Deserialized entry has {} records, 4 were expected.",
                    deserialized.entries.len()
                ));
                continue;
            }
            let last = deserialized.entries[3];
            match deserialized.as_bytes(last) {
                None => {
                    entry.error = Some(format!(
                        "The computed entry value is of type {}, not a byte string.",
                        deserialized.python_type_name(last)
                    ));
                }
                Some(buffer) if !buffer_contains(entry.data, buffer) => {
                    entry.error = Some("The computed entry value is not a substring of the entry data.".into());
                }
                Some(buffer) => entry.value = RsrcValue::Bytes(buffer.to_vec()),
            }
        } else {
            match primitive_name(code) {
                None => entry.type_name = format!("UnknownType[{:#x}]", code),
                Some(name) => {
                    entry.type_name = name.to_string();
                    entry.value = primitive(code, entry.data)?;
                }
            }
        }
    }
    Ok(entries)
}
