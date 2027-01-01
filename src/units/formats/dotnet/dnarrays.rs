//! `dnarrays`: arrays of strings or integers that .NET code builds with IL opcodes.

use std::collections::BTreeMap;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::dotnet::codepath::CodePath;
use crate::dotnet::error::DnError;
use crate::dotnet::header::{col, table, DotNetHeader, Heap, StrU};
use crate::error::{Error, Result};
use crate::json::{self, Json};
use crate::structures::StructReader;
use crate::unit::{Out, Unit};

use super::{fail, handles_dotnet};

/// Extracts arrays of strings or integers that are encoded in the .NET binary as IL opcodes.
#[derive(Default)]
pub struct DnArrays;

/// The length of the instruction that loads an integer at the given position, if there is one:
/// `[\x16-\x1E]|\x1F.|\x20.{4}`.
fn int_load(data: &[u8], p: usize) -> Option<usize> {
    let size = match *data.get(p)? {
        0x16..=0x1E => 1,
        0x1F => 2,
        0x20 => 5,
        _ => return None,
    };
    (p + size <= data.len()).then_some(size)
}

fn byte_at(data: &[u8], p: usize, value: u8) -> bool {
    data.get(p) == Some(&value)
}

/// The end of a match of `_STACK_ARRAY_PATTERN_STR` at the given position.
fn match_str_array(data: &[u8], p: usize) -> Option<usize> {
    let mut q = p + int_load(data, p)?;
    if !byte_at(data, q, 0x8D) || !byte_at(data, q + 4, 0x01) {
        return None;
    }
    q += 5;
    let mut count = 0;
    loop {
        let mut r = q;
        if !byte_at(data, r, 0x25) {
            break;
        }
        r += 1;
        let Some(n) = int_load(data, r) else { break };
        r += n;
        if !byte_at(data, r, 0x72) || !byte_at(data, r + 4, 0x70) || !byte_at(data, r + 5, 0xA2) {
            break;
        }
        q = r + 6;
        count += 1;
    }
    (count >= 4).then_some(q)
}

/// The end of a match of `_STACK_ARRAY_PATTERN_INT` at the given position.
fn match_int_array(data: &[u8], p: usize) -> Option<usize> {
    let variable = match *data.get(p)? {
        0x12 if p + 2 <= data.len() => &data[p..p + 2],
        0xFE if p + 4 <= data.len() && data[p + 1] == 0x0D => &data[p..p + 4],
        _ => return None,
    };
    let mut q = p + variable.len();
    q += int_load(data, q)?;
    if !byte_at(data, q, 0x52) {
        return None;
    }
    q += 1;
    let mut count = 0;
    loop {
        let mut r = q;
        if data.get(r..r + variable.len()) != Some(variable) {
            break;
        }
        r += variable.len();
        let Some(n) = int_load(data, r) else { break };
        r += n;
        if !byte_at(data, r, 0x58) {
            break;
        }
        r += 1;
        let Some(n) = int_load(data, r) else { break };
        r += n;
        if !byte_at(data, r, 0x52) {
            break;
        }
        q = r + 1;
        count += 1;
    }
    (count >= 4).then_some(q)
}

/// The non-overlapping matches of a pattern, as `finditer` finds them.
fn find_all(data: &[u8], matcher: fn(&[u8], usize) -> Option<usize>) -> Vec<(usize, usize)> {
    let mut matches = Vec::new();
    let mut p = 0;
    while p < data.len() {
        match matcher(data, p) {
            Some(end) => {
                matches.push((p, end));
                p = end;
            }
            None => p += 1,
        }
    }
    matches
}

/// `_read_int`.
fn read_int(reader: &mut StructReader) -> Result<u64> {
    let value = reader.read_byte()? as i64 - 0x16;
    match value {
        0..=8 => Ok(value as u64),
        9 => Ok(reader.read_byte()? as u64),
        10 => Ok(reader.u32()? as u64),
        _ => Err(Error::Value(String::new())),
    }
}

fn runtime() -> Error {
    Error::Value("RuntimeError".into())
}

enum Array {
    Ints(Vec<u64>),
    Strs(Vec<String>),
}

fn int_arrays(data: &[u8], args: &Args, arrays: &mut BTreeMap<usize, Array>) -> Result<()> {
    for (start, end) in find_all(data, match_int_array) {
        args.log_info(format!("int array pattern at 0x{:X}", start));
        let mut reader = StructReader::new(&data[start..end]);
        let skip = if data[start] == 0x12 { 2 } else { 4 };
        reader.seekrel(skip);
        let mut result = Vec::new();
        let mut index = 1;
        loop {
            result.push(read_int(&mut reader)?);
            if reader.read_byte()? != 0x52 {
                return Err(Error::Value("AssertionError".into()));
            }
            if reader.eof() {
                arrays.insert(start, Array::Ints(result));
                break;
            }
            reader.seekrel(skip);
            if read_int(&mut reader)? != index {
                args.log_info("index inconsistency; aborting");
                break;
            }
            if reader.read_byte()? != 0x58 {
                return Err(Error::Value("AssertionError".into()));
            }
            index += 1;
        }
    }
    Ok(())
}

fn str_arrays(
    data: &[u8],
    args: &Args,
    header: &DotNetHeader,
    us: &mut Option<Heap<'_, StrU>>,
    arrays: &mut BTreeMap<usize, Array>,
) -> Result<()> {
    let tables = header.tables().map_err(fail)?;
    let type_refs = tables.table(table::TYPE_REF);
    for (start, end) in find_all(data, match_str_array) {
        let mut reader = StructReader::new(&data[start..end]);
        let size = read_int(&mut reader)?;
        if reader.read_byte()? != 0x8D {
            return Err(runtime());
        }
        let stt = reader.read_integer(24)?;
        if reader.read_byte()? != 0x01 {
            return Err(runtime());
        }
        if stt < 1 {
            continue;
        }
        let type_ref = type_refs.get(stt as usize - 1).ok_or_else(|| Error::Index("list index out of range".into()))?;
        if type_ref.str(col::TYPE_REF_NAME) != "String" {
            continue;
        }
        args.log_info(format!("str array pattern at 0x{:X}, size {}", start, size));
        let mut result = Vec::new();
        let mut complete = true;
        for k in 0..size {
            if reader.read_byte()? != 0x25 {
                return Err(runtime());
            }
            if read_int(&mut reader)? != k {
                complete = false;
                break;
            }
            if reader.read_byte()? != 0x72 {
                return Err(Error::Value(String::new()));
            }
            let token = reader.read_integer(24)?;
            let heap = us
                .as_mut()
                .ok_or_else(|| DnError::Attribute("'NetMetaDataStreams' object has no attribute 'US'".into()))
                .map_err(fail)?;
            result.push(heap.get(token as i64).map_err(fail)?);
            if reader.read_byte()? != 0x70 {
                return Err(Error::Value(String::new()));
            }
            if reader.read_byte()? != 0xA2 {
                return Err(runtime());
            }
        }
        if complete {
            arrays.insert(start, Array::Strs(result));
        }
    }
    Ok(())
}

impl Unit for DnArrays {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut header = DotNetHeader::new(&data.data, true).map_err(fail)?;
        header.tables().map_err(fail)?;
        let mut us = header.meta.streams.stru.take();
        let mut cp = CodePath::new(&header).map_err(fail)?;
        let mut arrays = BTreeMap::new();
        int_arrays(&data.data, args, &mut arrays)?;
        str_arrays(&data.data, args, &header, &mut us, &mut arrays)?;
        let mut result: Vec<(String, Vec<Json>)> = Vec::new();
        for (offset, array) in arrays {
            let spec = cp.method_spec(offset as u64).map_err(fail)?;
            let value = match array {
                Array::Ints(v) => Json::Array(v.into_iter().map(Json::int).collect()),
                Array::Strs(v) => Json::Array(v.into_iter().map(Json::Str).collect()),
            };
            match result.iter_mut().find(|(m, _)| *m == spec) {
                Some((_, list)) => list.push(value),
                None => result.push((spec, vec![value])),
            }
        }
        let document = Json::Object(
            result
                .into_iter()
                .map(|(m, t)| {
                    let entries =
                        t.into_iter().enumerate().map(|(k, v)| (format!("v{}", k + 1), v)).collect::<Vec<_>>();
                    (m, Json::Object(entries))
                })
                .collect(),
        );
        out.emit(json::dumps(&document, true));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles_dotnet(data)
    }
}
