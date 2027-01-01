//! Netnode keys and value casts of `idb.netnode`.

use super::{err, Kind, PyResult};

/// The node id of a netnode. `as_uint` returns (not raises) a `RuntimeError` instance for values
/// of an unexpected length, and python-idb then uses that object as the node id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeId {
    Int(u64),
    Bad,
}

/// `make_key(name)` for a string node id.
pub fn name_key(name: &str) -> Vec<u8> {
    let mut key = b"N".to_vec();
    key.extend_from_slice(name.as_bytes());
    key
}

/// `make_key(nodeid, tag, index, wordsize)` for an integer node id.
pub fn make_key(node: NodeId, tag: char, index: Option<i64>, wordsize: usize) -> PyResult<Vec<u8>> {
    let NodeId::Int(id) = node else {
        return err(Kind::Value, "unexpected type of nodeid: <class 'RuntimeError'>");
    };
    let mut key = vec![b'.'];
    if wordsize == 4 {
        if id > u32::MAX as u64 {
            return err(Kind::Struct, "argument out of range");
        }
        key.extend_from_slice(&(id as u32).to_be_bytes());
    } else {
        key.extend_from_slice(&id.to_be_bytes());
    }
    key.push(tag as u8);
    if let Some(index) = index {
        if wordsize == 4 {
            key.extend_from_slice(&(index as u32).to_be_bytes());
        } else {
            key.extend_from_slice(&(index as u64).to_be_bytes());
        }
    }
    Ok(key)
}

/// `as_uint(buf)`
pub fn as_uint(buf: &[u8]) -> NodeId {
    match buf.len() {
        1 | 2 | 4 | 8 => NodeId::Int(buf.iter().rev().fold(0u64, |acc, &b| (acc << 8) | b as u64)),
        _ => NodeId::Bad,
    }
}

/// `as_int(buf)`: `None` stands for the `RuntimeError` instance that python-idb returns for a
/// value of an unexpected length.
pub fn as_int(buf: &[u8]) -> Option<i64> {
    Some(match buf.len() {
        1 => buf[0] as i8 as i64,
        2 => i16::from_le_bytes([buf[0], buf[1]]) as i64,
        4 => i32::from_le_bytes(buf.try_into().unwrap()) as i64,
        8 => i64::from_le_bytes(buf.try_into().unwrap()),
        _ => return None,
    })
}

/// `as_string(buf)`: strips trailing NUL bytes and decodes strictly as UTF-8.
pub fn as_string(buf: &[u8]) -> PyResult<String> {
    let mut end = buf.len();
    while end > 0 && buf[end - 1] == 0 {
        end -= 1;
    }
    match std::str::from_utf8(&buf[..end]) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => err(Kind::UnicodeDecode, "'utf-8' codec can't decode bytes"),
    }
}
