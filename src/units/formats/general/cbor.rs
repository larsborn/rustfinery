//! `cbor`: parses CBOR data and converts it to JSON. A port of `refinery.lib.cbor`.

use num_bigint::{BigInt, Sign};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::encoder;
use crate::json::Json;
use crate::structures::StructReader;
use crate::unit::{Out, Unit};

/// Parse CBOR data and convert it to JSON.
#[derive(Default)]
pub struct Cbor;

/// A decoded item. Python compares the keys of a map as numbers where they are numbers.
#[derive(Clone, Debug)]
enum Item {
    Null,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Item>),
    Map(Vec<(Item, Item)>),
    /// The stop code of an item of indefinite length.
    Break,
}

impl Item {
    fn number(&self) -> Option<f64> {
        match self {
            Item::Bool(b) => Some(*b as u8 as f64),
            Item::Float(f) => Some(*f),
            _ => None,
        }
    }

    fn integer(&self) -> Option<BigInt> {
        match self {
            Item::Bool(b) => Some(BigInt::from(*b as u8)),
            Item::Int(i) => Some(i.clone()),
            Item::Float(f) if f.fract() == 0.0 && f.abs() < 1e300 => {
                use num_traits::FromPrimitive;
                BigInt::from_f64(*f)
            }
            _ => None,
        }
    }

    /// Whether two keys are the same key of a Python dictionary.
    fn same_key(&self, other: &Item) -> bool {
        match (self, other) {
            (Item::Null, Item::Null) => true,
            (Item::Str(a), Item::Str(b)) => a == b,
            (Item::Bytes(a), Item::Bytes(b)) => a == b,
            (Item::Break, Item::Break) => true,
            _ => match (self.integer(), other.integer()) {
                (Some(a), Some(b)) => a == b,
                (None, None) => match (self.number(), other.number()) {
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                },
                _ => false,
            },
        }
    }

    fn hashable(&self) -> bool {
        !matches!(self, Item::List(_) | Item::Map(_))
    }
}

fn float_item(value: f64) -> Item {
    if value.is_nan() {
        Item::Str("NaN".into())
    } else if value.is_infinite() {
        Item::Str(if value < 0.0 { "-Infinity" } else { "Infinity" }.into())
    } else {
        Item::Float(value)
    }
}

fn simple(value: u8) -> Item {
    match value {
        20 => Item::Bool(false),
        21 => Item::Bool(true),
        22 | 23 => Item::Null,
        other => Item::Str(format!("simple({})", other)),
    }
}

/// The deepest nesting that is decoded; Python fails with a `RecursionError` for deeper data.
const MAX_DEPTH: usize = 900;

struct Reader<'a> {
    reader: StructReader<'a>,
}

impl Reader<'_> {
    fn argument(&mut self, additional: u8) -> Result<u64> {
        Ok(match additional {
            0..=23 => additional as u64,
            24 => self.reader.u8()? as u64,
            25 => self.reader.u16()? as u64,
            26 => self.reader.u32()? as u64,
            27 => self.reader.u64()?,
            other => return Err(Error::Value(format!("Invalid additional information value: {}", other))),
        })
    }

    fn insert(pairs: &mut Vec<(Item, Item)>, key: Item, value: Item) -> Result<()> {
        if !key.hashable() {
            return Err(Error::Type("unhashable type".into()));
        }
        match pairs.iter_mut().find(|(k, _)| k.same_key(&key)) {
            Some(entry) => entry.1 = value,
            None => pairs.push((key, value)),
        }
        Ok(())
    }

    fn item(&mut self, depth: usize) -> Result<Item> {
        if depth > MAX_DEPTH {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        let ib = self.reader.u8()?;
        let major = ib >> 5;
        let additional = ib & 0x1F;
        match major {
            0 => Ok(Item::Int(BigInt::from(self.argument(additional)?))),
            1 => Ok(Item::Int(BigInt::from(-1) - BigInt::from(self.argument(additional)?))),
            2 => {
                if additional == 31 {
                    let mut out = Vec::new();
                    loop {
                        match self.item(depth + 1)? {
                            Item::Break => break,
                            Item::Bytes(chunk) => out.extend_from_slice(&chunk),
                            _ => {
                                return Err(Error::Value(
                                    "Indefinite-length byte string contains non-byte-string chunk.".into(),
                                ))
                            }
                        }
                    }
                    return Ok(Item::Bytes(out));
                }
                let length = self.argument(additional)?;
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                Ok(Item::Bytes(self.reader.read_exactly(length)?.to_vec()))
            }
            3 => {
                if additional == 31 {
                    let mut out = String::new();
                    loop {
                        match self.item(depth + 1)? {
                            Item::Break => break,
                            Item::Str(chunk) => out.push_str(&chunk),
                            _ => {
                                return Err(Error::Value(
                                    "Indefinite-length text string contains non-text-string chunk.".into(),
                                ))
                            }
                        }
                    }
                    return Ok(Item::Str(out));
                }
                let length = self.argument(additional)?;
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                let data = self.reader.read_exactly(length)?;
                Ok(Item::Str(crate::structures::decode_utf8(data)?))
            }
            4 => {
                let mut items = Vec::new();
                if additional == 31 {
                    loop {
                        match self.item(depth + 1)? {
                            Item::Break => break,
                            item => items.push(item),
                        }
                    }
                } else {
                    for _ in 0..self.argument(additional)? {
                        items.push(self.item(depth + 1)?);
                    }
                }
                Ok(Item::List(items))
            }
            5 => {
                let mut pairs = Vec::new();
                if additional == 31 {
                    loop {
                        let key = self.item(depth + 1)?;
                        if matches!(key, Item::Break) {
                            break;
                        }
                        let value = self.item(depth + 1)?;
                        Self::insert(&mut pairs, key, value)?;
                    }
                } else {
                    for _ in 0..self.argument(additional)? {
                        let key = self.item(depth + 1)?;
                        let value = self.item(depth + 1)?;
                        Self::insert(&mut pairs, key, value)?;
                    }
                }
                Ok(Item::Map(pairs))
            }
            6 => {
                let tag = self.argument(additional)?;
                let content = self.item(depth + 1)?;
                Ok(match (tag, content) {
                    (2, Item::Bytes(b)) => Item::Int(BigInt::from_bytes_be(Sign::Plus, &b)),
                    (3, Item::Bytes(b)) => Item::Int(BigInt::from(-1) - BigInt::from_bytes_be(Sign::Plus, &b)),
                    (tag, content) => Item::Map(vec![
                        (Item::Str("tag".into()), Item::Int(BigInt::from(tag))),
                        (Item::Str("value".into()), content),
                    ]),
                })
            }
            _ => match additional {
                31 => Ok(Item::Break),
                0..=23 => Ok(simple(additional)),
                24 => Ok(simple(self.reader.u8()?)),
                25 => Ok(float_item(self.reader.f16()?)),
                26 => Ok(float_item(self.reader.f32()? as f64)),
                27 => Ok(float_item(self.reader.f64()?)),
                other => Err(Error::Value(format!("Invalid additional information for major type 7: {}", other))),
            },
        }
    }
}

/// The key of a JSON object for a key that is not a string: `str(key)`.
fn key_text(key: &Item) -> Result<String> {
    Ok(match key {
        Item::Null => "None".into(),
        Item::Bool(true) => "True".into(),
        Item::Bool(false) => "False".into(),
        Item::Int(i) => i.to_string(),
        Item::Float(f) => crate::value::float_repr(*f),
        Item::Str(s) => s.clone(),
        Item::Bytes(b) => crate::value::bytes_repr(b),
        // The reference implementation uses the address of an internal object as the key
        // here, see PYTHON_BUGS.md.
        Item::Break => return Err(Error::Type("a stop code cannot be the key of a map".into())),
        Item::List(_) | Item::Map(_) => return Err(Error::Type("unhashable type".into())),
    })
}

fn to_json(item: Item) -> Result<Json> {
    Ok(match item {
        Item::Null => Json::Null,
        Item::Bool(b) => Json::Bool(b),
        Item::Int(i) => Json::Int(i),
        Item::Float(f) => Json::Float(f),
        Item::Str(s) => Json::Str(s),
        Item::Bytes(b) => Json::Bytes(b),
        Item::List(items) => Json::Array(items.into_iter().map(to_json).collect::<Result<_>>()?),
        Item::Map(pairs) => Json::Object(
            pairs.into_iter().map(|(k, v)| Ok((key_text(&k)?, to_json(v)?))).collect::<Result<_>>()?,
        ),
        Item::Break => return Err(Error::Type("a stop code outside of an item of indefinite length".into())),
    })
}

impl Unit for Cbor {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        encoder::setup(args)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let message = crate::json::on_deep_stack(|| {
            let mut reader = Reader { reader: StructReader::with_order(&data.data, true) };
            let message = reader.item(0)?;
            to_json(message)
        })?;
        out.emit(crate::json::on_deep_stack(|| encoder::to_json(args, message))?);
        Ok(())
    }
}
