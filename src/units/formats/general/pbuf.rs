//! `pbuf`: converts ProtoBuf messages to JSON without their definition.

use num_bigint::BigInt;
use num_traits::{FromPrimitive, ToPrimitive};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::encoder;
use crate::json::Json;
use crate::structures::StructReader;
use crate::unit::{Out, Unit};

/// Convert ProtoBuf messages to JSON.
#[derive(Default)]
pub struct Pbuf;

/// The nesting of messages at which the reference implementation runs into Python's recursion
/// limit; the message at that depth then counts as one that cannot be parsed.
const MAX_DEPTH: usize = 960;

#[derive(Clone, Debug)]
enum Val {
    /// What `_as_map` returns when a map switches its key twice, see bugs/formats1.md.
    Null,
    Int(BigInt),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Val>),
    Dict(Vec<(Val, Val)>),
}

impl Val {
    fn kind(&self) -> u8 {
        match self {
            Val::Null => 0,
            Val::Int(_) => 1,
            Val::Float(_) => 2,
            Val::Str(_) => 3,
            Val::Bytes(_) => 4,
            Val::List(_) => 5,
            Val::Dict(_) => 6,
        }
    }

    /// Whether the value can be the key of a Python dictionary. The byte strings are views
    /// of writable memory, which cannot be hashed.
    fn hashable(&self) -> Result<()> {
        match self {
            Val::Bytes(_) => Err(Error::Value("cannot hash writable memoryview object".into())),
            Val::List(_) => Err(Error::Type("unhashable type: 'list'".into())),
            Val::Dict(_) => Err(Error::Type("unhashable type: 'dict'".into())),
            _ => Ok(()),
        }
    }

    /// Whether two hashable values are the same key of a Python dictionary.
    fn same_key(&self, other: &Val) -> bool {
        match (self, other) {
            (Val::Null, Val::Null) => true,
            (Val::Int(a), Val::Int(b)) => a == b,
            (Val::Float(a), Val::Float(b)) => a == b,
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::Int(a), Val::Float(b)) | (Val::Float(b), Val::Int(a)) => {
                b.is_finite() && b.fract() == 0.0 && BigInt::from_f64(*b).as_ref() == Some(a)
            }
            _ => false,
        }
    }
}

fn lookup<'a>(dict: &'a [(Val, Val)], key: &Val) -> Option<&'a Val> {
    dict.iter().find(|(k, _)| k.same_key(key)).map(|(_, v)| v)
}

/// `ProtoBufReader._same_type`
fn same_type(a: &Val, b: &Val) -> bool {
    if a.kind() != b.kind() {
        return false;
    }
    if let (Val::Dict(a), Val::Dict(b)) = (a, b) {
        if a.len() != b.len() || !a.iter().all(|(k, _)| lookup(b, k).is_some()) {
            return false;
        }
        for (key, value) in a {
            match lookup(b, key) {
                Some(other) if same_type(value, other) => {}
                _ => return false,
            }
        }
    }
    true
}

/// `ProtoBufReader._decode_as_bytes`
fn decode_as_bytes(msg: &Val) -> bool {
    match msg {
        Val::Null | Val::Bytes(_) | Val::Float(_) => true,
        Val::List(items) => items.len() <= 1,
        Val::Dict(items) => match items.len() {
            0 => true,
            1 => decode_as_bytes(&items[0].1),
            _ => false,
        },
        _ => false,
    }
}

/// `ProtoBufReader._as_map`: a repeated message with two fields is shown as a dictionary if
/// one of the fields can be its key.
fn as_map(value: Val) -> Result<Val> {
    let Val::List(entries) = &value else { return Ok(value) };
    let mut switch = false;
    let mut map: Vec<(Val, Val)> = Vec::new();
    let mut numbers: Option<(Val, Val)> = None;
    let mut first: Option<(Val, Val)> = None;
    for entry in entries {
        let Val::Dict(entry) = entry else { return Ok(value) };
        if entry.len() != 2 {
            return Ok(value);
        }
        if map.is_empty() {
            numbers = Some((entry[0].0.clone(), entry[1].0.clone()));
        }
        let (key_nr, val_nr) = numbers.as_ref().unwrap();
        let (Some(key), Some(val)) = (lookup(entry, key_nr), lookup(entry, val_nr)) else {
            return Ok(value);
        };
        let (mut key, mut val) = (key.clone(), val.clone());
        if map.is_empty() {
            first = Some((key.clone(), val.clone()));
        } else {
            let (key_01, val_01) = first.as_ref().unwrap();
            if !same_type(&key, key_01) || !same_type(&val, val_01) {
                return Ok(value);
            }
        }
        key.hashable()?;
        if lookup(&map, &key).is_none() {
            map.push((key, val));
            continue;
        } else if switch {
            // The reference leaves its loop here and returns nothing.
            return Ok(Val::Null);
        }
        switch = true;
        numbers = numbers.map(|(a, b)| (b, a));
        first = first.map(|(a, b)| (b, a));
        std::mem::swap(&mut key, &mut val);
        let mut temp: Vec<(Val, Val)> = Vec::new();
        for (k, v) in &map {
            v.hashable()?;
            if lookup(&temp, v).is_some() {
                return Ok(value);
            }
            temp.push((v.clone(), k.clone()));
        }
        key.hashable()?;
        if lookup(&temp, &key).is_some() {
            return Ok(value);
        }
        temp.push((key, val));
        map = temp;
    }
    Ok(Val::Dict(map))
}

/// `str.isspace` for one character, which is what `\s` matches in a pattern for strings.
fn is_space(c: char) -> bool {
    matches!(c,
        '\t'..='\r' | '\x1c'..='\x1f' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
        | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

fn insert(msg: &mut Vec<(Val, Val)>, key: &BigInt, val: Val) {
    match msg.iter_mut().find(|(k, _)| matches!(k, Val::Int(k) if k == key)) {
        Some((_, Val::List(items))) => items.push(val),
        Some((_, slot)) => {
            let previous = std::mem::replace(slot, Val::Null);
            *slot = Val::List(vec![previous, val]);
        }
        None => msg.push((Val::Int(key.clone()), val)),
    }
}

struct Reader<'a> {
    reader: StructReader<'a>,
    try_repeated: bool,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<BigInt> {
        Ok(self.reader.read_7bit_encoded_bigint(64, None)?)
    }

    fn read_message(&mut self, gid: Option<&BigInt>, depth: usize) -> Result<Val> {
        if depth > MAX_DEPTH {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        let mut msg: Vec<(Val, Val)> = Vec::new();
        while !self.reader.eof() {
            let tag = self.varint()?;
            let nr: BigInt = &tag >> 3;
            let wt = (&tag & BigInt::from(7)).to_u8().unwrap_or(7);
            if wt > 5 {
                return Err(Error::Value(format!("{} is not a valid WireType", wt)));
            }
            if nr < BigInt::from(1) || nr >= BigInt::from(536_870_911) {
                return Err(Error::Value(String::new()));
            }
            match wt {
                4 => {
                    if Some(&nr) == gid {
                        break;
                    }
                    return Err(Error::Value(String::new()));
                }
                3 => {
                    let group = self.read_message(Some(&nr), depth + 1)?;
                    insert(&mut msg, &nr, group);
                }
                0 => {
                    let value = self.varint()?;
                    insert(&mut msg, &nr, Val::Int(value));
                }
                1 => {
                    let value = self.reader.f64()?;
                    insert(&mut msg, &nr, Val::Float(value));
                }
                5 => {
                    let value = self.reader.f32()?;
                    insert(&mut msg, &nr, Val::Float(value as f64));
                }
                _ => {
                    let size = self.varint()?;
                    let size = size.to_usize().unwrap_or(usize::MAX);
                    let blob = self.reader.read_exactly(size)?;
                    let mut data = Val::Bytes(blob.to_vec());
                    if let Ok(text) = std::str::from_utf8(blob) {
                        if !text.is_empty() && text.chars().all(|c| is_space(c) || ('!'..='~').contains(&c)) {
                            insert(&mut msg, &nr, Val::Str(text.to_string()));
                            continue;
                        }
                        // The reference keeps the decoded string when the data is no message.
                        data = Val::Str(text.to_string());
                    }
                    // The reader of the embedded message is a new one that does not look for
                    // repeated integers.
                    let mut wire = Reader { reader: StructReader::new(blob), try_repeated: false };
                    match wire.read_message(None, depth + 1) {
                        Ok(message) => data = message,
                        Err(_) => {
                            if self.try_repeated && blob.iter().any(|b| b & 0x80 != 0) {
                                wire.reader.seekset(0);
                                let mut items = Vec::new();
                                let mut failed = false;
                                while !wire.reader.eof() {
                                    match wire.varint() {
                                        Ok(value) => items.push(Val::Int(value)),
                                        Err(_) => {
                                            failed = true;
                                            break;
                                        }
                                    }
                                }
                                data = if failed { Val::Bytes(blob.to_vec()) } else { Val::List(items) };
                            }
                        }
                    }
                    if decode_as_bytes(&data) {
                        data = Val::Bytes(blob.to_vec());
                    }
                    insert(&mut msg, &nr, data);
                }
            }
        }
        let mut result = Vec::with_capacity(msg.len());
        for (nr, value) in msg {
            result.push((nr, as_map(value)?));
        }
        Ok(Val::Dict(result))
    }
}

fn to_json(value: Val) -> Json {
    match value {
        Val::Null => Json::Null,
        Val::Int(i) => Json::Int(i),
        Val::Float(f) => Json::Float(f),
        Val::Str(s) => Json::Str(s),
        Val::Bytes(b) => Json::Bytes(b),
        Val::List(items) => Json::Array(items.into_iter().map(to_json).collect()),
        Val::Dict(items) => Json::Object(
            items
                .into_iter()
                .map(|(key, item)| {
                    let key = match key {
                        Val::Null => "None".to_string(),
                        Val::Int(i) => i.to_string(),
                        Val::Float(f) => crate::value::float_repr(f),
                        Val::Str(s) => s,
                        _ => String::new(),
                    };
                    (key, to_json(item))
                })
                .collect(),
        ),
    }
}

impl Unit for Pbuf {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        encoder::setup(args)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let try_repeated = args.flag("try_repeated");
        let message = crate::json::on_deep_stack(|| {
            let mut reader = Reader { reader: StructReader::new(&data.data), try_repeated };
            reader.read_message(None, 0).map(to_json)
        })?;
        out.emit(crate::json::on_deep_stack(|| encoder::to_json(args, message))?);
        Ok(())
    }
}
