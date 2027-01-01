//! The serialized form of frames, as units exchange it over pipes between processes.
//!
//! The format is that of the Python reference implementation, so that units of both
//! implementations can be mixed in one shell pipeline: a magic signature and the frame depth,
//! followed by one msgpack array `[path, view, meta, fill_scope, data]` per chunk.

use indexmap::IndexMap;
use num_bigint::{BigInt, Sign};
use num_traits::{Signed, ToPrimitive};
use rmpv::Value as Pack;

use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::{Feed, Stream};
use crate::meta::{History, Meta, Slot};
use crate::value::Value;

/// The signature that serialized frame data starts with.
pub const MAGIC: [u8; 10] = [0xFE, 0xED, 0x19, 0x85, 0xC0, 0xCA, 0xC0, 0x1A, 0xC0, 0xDE];

const BIGINT: &str = "__bi__";
const BIGNEG: &str = "__bn__";

fn to_pack(value: &Value) -> Result<Pack> {
    Ok(match value {
        Value::None => Pack::Nil,
        Value::Bool(b) => Pack::Boolean(*b),
        Value::Int(i) => {
            if let Some(v) = i.to_i64() {
                Pack::from(v)
            } else if let Some(v) = i.to_u64() {
                Pack::from(v)
            } else {
                let (_, magnitude) = i.to_bytes_be();
                let key = if i.is_negative() { BIGNEG } else { BIGINT };
                Pack::Map(vec![(Pack::from(key), Pack::Binary(magnitude))])
            }
        }
        Value::Float(f) => Pack::F64(*f),
        Value::Str(s) => Pack::from(s.as_str()),
        Value::Bytes(b) => Pack::Binary(b.clone()),
        Value::List(items) | Value::Tuple(items) => Pack::Array(items.iter().map(to_pack).collect::<Result<_>>()?),
        Value::Dict(items) => Pack::Map(
            items.iter().map(|(k, v)| Ok((to_pack(k)?, to_pack(v)?))).collect::<Result<Vec<_>>>()?,
        ),
        Value::Slice(_) | Value::Ellipsis => {
            return Err(Error::Type(format!("a value of type {} cannot be serialized as a meta variable", value.type_name())))
        }
    })
}

fn from_pack(pack: &Pack) -> Result<Value> {
    Ok(match pack {
        Pack::Nil => Value::None,
        Pack::Boolean(b) => Value::Bool(*b),
        Pack::Integer(i) => match (i.as_i64(), i.as_u64()) {
            (Some(v), _) => Value::int(v),
            (_, Some(v)) => Value::int(v),
            _ => return Err(Error::Value("invalid integer in frame stream".into())),
        },
        Pack::F32(f) => Value::Float(*f as f64),
        Pack::F64(f) => Value::Float(*f),
        Pack::String(s) => match s.as_str() {
            Some(text) => Value::Str(text.to_string()),
            None => Value::Bytes(s.as_bytes().to_vec()),
        },
        Pack::Binary(b) => Value::Bytes(b.clone()),
        Pack::Array(items) => Value::List(items.iter().map(from_pack).collect::<Result<_>>()?),
        Pack::Map(items) => {
            if let [(Pack::String(key), Pack::Binary(magnitude))] = &items[..] {
                match key.as_str() {
                    Some(BIGINT) => return Ok(Value::Int(BigInt::from_bytes_be(Sign::Plus, magnitude))),
                    Some(BIGNEG) => return Ok(Value::Int(-BigInt::from_bytes_be(Sign::Plus, magnitude))),
                    _ => {}
                }
            }
            Value::Dict(items.iter().map(|(k, v)| Ok((from_pack(k)?, from_pack(v)?))).collect::<Result<Vec<_>>>()?)
        }
        Pack::Ext(..) => return Err(Error::Value("unsupported extension type in frame stream".into())),
    })
}

fn history_to_pack(history: &History) -> Result<Pack> {
    let mut entries = Vec::with_capacity(history.len());
    for (key, stack) in history {
        let slots = stack
            .iter()
            .map(|slot| {
                Ok(match slot {
                    Slot::Link(k) => Pack::Array(vec![Pack::Boolean(true), Pack::from(*k as u64)]),
                    Slot::Val(None) => Pack::Array(vec![Pack::Boolean(false), Pack::Nil]),
                    Slot::Val(Some(v)) => Pack::Array(vec![Pack::Boolean(false), to_pack(v)?]),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        entries.push((Pack::from(key.as_str()), Pack::Array(slots)));
    }
    Ok(Pack::Map(entries))
}

fn history_from_pack(pack: &Pack) -> Result<History> {
    let bad = || Error::Value("The frame stream contains invalid meta data.".into());
    let Pack::Map(entries) = pack else { return Err(bad()) };
    let mut history: History = IndexMap::new();
    for (key, stack) in entries {
        let key = match key {
            Pack::String(s) => s.as_str().ok_or_else(bad)?.to_string(),
            _ => return Err(bad()),
        };
        let Pack::Array(slots) = stack else {
            return Err(Error::Type("Encountered a history item that is not a list.".into()));
        };
        let mut out = Vec::with_capacity(slots.len());
        for slot in slots {
            let Pack::Array(pair) = slot else { return Err(bad()) };
            let [link, value] = &pair[..] else { return Err(bad()) };
            out.push(match link {
                Pack::Boolean(true) => Slot::Link(value.as_u64().ok_or_else(bad)? as usize),
                _ => match value {
                    Pack::Nil => Slot::Val(None),
                    other => Slot::Val(Some(from_pack(other)?)),
                },
            });
        }
        history.insert(key, out);
    }
    Ok(history)
}

/// Serializes framed output; unframed output is written as it is.
pub fn write(feed: &Feed) -> Result<Vec<u8>> {
    let Some(depth) = feed.depth else { return Ok(feed.to_bytes()) };
    let mut out = MAGIC.to_vec();
    out.push(depth);
    for chunk in &feed.chunks {
        let record = Pack::Array(vec![
            Pack::Array(chunk.path.iter().map(|p| Pack::from(*p)).collect()),
            Pack::Array(chunk.view.iter().map(|v| Pack::Boolean(*v)).collect()),
            history_to_pack(&chunk.meta.serialize(chunk.scope())?)?,
            match chunk.fill_scope {
                Some(b) => Pack::Boolean(b),
                None => Pack::Nil,
            },
            Pack::Binary(chunk.data.clone()),
        ]);
        rmpv::encode::write_value(&mut out, &record).map_err(|e| Error::Io(e.to_string()))?;
    }
    Ok(out)
}

fn truncated() -> Error {
    Error::Value("The frame stream ended in the middle of a chunk.".into())
}

/// Reads the input of a pipeline. Data that does not start with the frame signature is one
/// unframed chunk. A damaged frame stream yields the chunks that precede the damage together
/// with the error, because a unit processes those chunks before it reports the error.
pub fn read(input: Vec<u8>) -> Stream {
    if !input.starts_with(&MAGIC) {
        return Stream::unframed(input);
    }
    let Some(&depth) = input.get(MAGIC.len()) else {
        let error = Error::Value("The frame stream ended after the frame magic.".into());
        return Stream { depth: Some(0), framebreak: false, chunks: Box::new(std::iter::once(Err(error))) };
    };
    let mut position = MAGIC.len() + 1;
    let mut failed = false;
    let chunks = std::iter::from_fn(move || {
        if failed || position >= input.len() {
            return None;
        }
        let mut cursor = &input[position..];
        let result = read_chunk(&mut cursor, depth);
        position = input.len() - cursor.len();
        failed = result.is_err();
        Some(result)
    });
    Stream { depth: Some(depth), framebreak: false, chunks: Box::new(chunks) }
}

fn read_chunk(cursor: &mut &[u8], depth: u8) -> Result<Chunk> {
    let record = rmpv::decode::read_value(cursor).map_err(|e| {
        use rmpv::decode::Error as E;
        match e {
            E::InvalidMarkerRead(io) | E::InvalidDataRead(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
                truncated()
            }
            other => Error::Value(format!("The frame stream is damaged: {}", other)),
        }
    })?;
    let not_a_chunk = || Error::Value("The frame stream contains an item that is not a serialized chunk.".into());
    let Pack::Array(items) = record else { return Err(not_a_chunk()) };
    let [path, view, meta, fill_scope, data] = &items[..] else { return Err(not_a_chunk()) };
    let Pack::Binary(data) = data else {
        return Err(Error::Value("The frame stream contains a chunk whose data is not a byte string.".into()));
    };
    let path: Vec<u32> = match path {
        Pack::Array(p) => p.iter().map(|v| v.as_u64().map(|x| x as u32).ok_or_else(not_a_chunk)).collect::<Result<_>>()?,
        _ => return Err(not_a_chunk()),
    };
    let view: Vec<bool> = match view {
        Pack::Array(v) => v.iter().map(|b| b.as_bool().ok_or_else(not_a_chunk)).collect::<Result<_>>()?,
        _ => return Err(not_a_chunk()),
    };
    if view.len() != path.len() {
        return Err(Error::Value("view must have the same length as path".into()));
    }
    if path.len() != depth as usize {
        return Err(Error::Critical(format!(
            "Frame of depth {} contained chunk of scope {}.",
            depth,
            path.len()
        )));
    }
    let scope = path.len();
    Ok(Chunk {
        data: data.clone(),
        meta: Meta::from_seed(scope, history_from_pack(meta)?)?,
        path,
        view,
        fill_scope: fill_scope.as_bool(),
        ..Chunk::new(Vec::new())
    })
}
