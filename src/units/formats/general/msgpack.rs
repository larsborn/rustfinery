//! `msgpack`: converts a MessagePack buffer to JSON and back.

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::json::{self, Json};
use crate::unit::{Out, Unit};

/// Converts a MessagePack buffer to JSON and vice-versa.
#[derive(Default)]
pub struct Msgpack;

/// Why an item could not be unpacked.
enum Failure {
    /// `msgpack.OutOfData`: the buffer ends within the item.
    OutOfData,
    Other(String),
}

/// The deepest nesting that the unpacker of the reference implementation accepts.
const MAX_DEPTH: usize = 1024;

struct Unpacker<'a> {
    data: &'a [u8],
    pos: usize,
    /// Whether an item was read that has no representation in JSON: binary data or an
    /// extension type, for which writing JSON fails with a `TypeError`.
    unwritable: bool,
}

impl<'a> Unpacker<'a> {
    fn take(&mut self, size: usize) -> std::result::Result<&'a [u8], Failure> {
        let end = self.pos.checked_add(size).filter(|end| *end <= self.data.len()).ok_or(Failure::OutOfData)?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn uint(&mut self, size: usize) -> std::result::Result<u64, Failure> {
        Ok(self.take(size)?.iter().fold(0u64, |acc, b| acc << 8 | *b as u64))
    }

    fn text(&mut self, size: usize) -> std::result::Result<Json, Failure> {
        let raw = self.take(size)?;
        match std::str::from_utf8(raw) {
            Ok(text) => Ok(Json::Str(text.to_string())),
            Err(_) => Err(Failure::Other("'utf-8' codec can't decode bytes".into())),
        }
    }

    fn binary(&mut self, size: usize) -> std::result::Result<Json, Failure> {
        self.unwritable = true;
        Ok(Json::Bytes(self.take(size)?.to_vec()))
    }

    fn extension(&mut self, size: usize) -> std::result::Result<Json, Failure> {
        self.unwritable = true;
        let code = self.take(1)?[0] as i8;
        let data = self.take(size)?.to_vec();
        Ok(Json::Array(vec![Json::int(code), Json::Bytes(data)]))
    }

    fn array(&mut self, count: usize, depth: usize) -> std::result::Result<Json, Failure> {
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(self.item(depth + 1)?);
        }
        Ok(Json::Array(items))
    }

    fn map(&mut self, count: usize, depth: usize) -> std::result::Result<Json, Failure> {
        #[derive(PartialEq)]
        enum Key {
            Str(String),
            Bytes(Vec<u8>),
        }
        let mut items: Vec<(Key, Json)> = Vec::new();
        for _ in 0..count {
            let unwritable = self.unwritable;
            let key = match self.item(depth + 1)? {
                Json::Str(key) => Key::Str(key),
                // A byte string is a valid key; it is shown as Python prints it.
                Json::Bytes(key) => {
                    self.unwritable = unwritable;
                    Key::Bytes(key)
                }
                other => {
                    return Err(Failure::Other(format!(
                        "{} is not allowed for map key when strict_map_key=True",
                        other.type_name()
                    )))
                }
            };
            let value = self.item(depth + 1)?;
            json::dict_set(&mut items, key, value);
        }
        let items = items.into_iter().map(|(key, value)| match key {
            Key::Str(key) => (key, value),
            Key::Bytes(key) => (crate::value::bytes_repr(&key), value),
        });
        Ok(Json::Object(items.collect()))
    }

    fn item(&mut self, depth: usize) -> std::result::Result<Json, Failure> {
        if depth > MAX_DEPTH {
            return Err(Failure::Other("Unpack failed: error = -2".into()));
        }
        let marker = self.take(1)?[0];
        Ok(match marker {
            0x00..=0x7F => Json::int(marker),
            0x80..=0x8F => self.map((marker & 0x0F) as usize, depth)?,
            0x90..=0x9F => self.array((marker & 0x0F) as usize, depth)?,
            0xA0..=0xBF => self.text((marker & 0x1F) as usize)?,
            0xC0 => Json::Null,
            0xC1 => return Err(Failure::Other("Unpack failed: error = -1".into())),
            0xC2 => Json::Bool(false),
            0xC3 => Json::Bool(true),
            0xC4..=0xC6 => {
                let size = self.uint(1 << (marker - 0xC4))?;
                self.binary(size as usize)?
            }
            0xC7..=0xC9 => {
                let size = self.uint(1 << (marker - 0xC7))?;
                self.extension(size as usize)?
            }
            0xCA => Json::Float(f32::from_bits(self.uint(4)? as u32) as f64),
            0xCB => Json::Float(f64::from_bits(self.uint(8)?)),
            0xCC..=0xCF => Json::int(self.uint(1 << (marker - 0xCC))?),
            0xD0 => Json::int(self.uint(1)? as u8 as i8),
            0xD1 => Json::int(self.uint(2)? as u16 as i16),
            0xD2 => Json::int(self.uint(4)? as u32 as i32),
            0xD3 => Json::int(self.uint(8)? as i64),
            0xD4..=0xD8 => self.extension(1 << (marker - 0xD4))?,
            0xD9..=0xDB => {
                let size = self.uint(1 << (marker - 0xD9))?;
                self.text(size as usize)?
            }
            0xDC => {
                let count = self.uint(2)?;
                self.array(count as usize, depth)?
            }
            0xDD => {
                let count = self.uint(4)?;
                self.array(count as usize, depth)?
            }
            0xDE => {
                let count = self.uint(2)?;
                self.map(count as usize, depth)?
            }
            0xDF => {
                let count = self.uint(4)?;
                self.map(count as usize, depth)?
            }
            0xE0..=0xFF => Json::int(marker as i8),
        })
    }
}

fn pack(out: &mut Vec<u8>, value: &Json) -> Result<()> {
    fn header(out: &mut Vec<u8>, size: usize, fix: (u8, usize), wide: &[u8]) -> Result<()> {
        if size <= fix.1 {
            out.push(fix.0 | size as u8);
        } else if wide.len() == 3 && size < 0x100 {
            out.push(wide[0]);
            out.push(size as u8);
        } else if size < 0x10000 {
            out.push(wide[wide.len() - 2]);
            out.extend_from_slice(&(size as u16).to_be_bytes());
        } else if size <= u32::MAX as usize {
            out.push(wide[wide.len() - 1]);
            out.extend_from_slice(&(size as u32).to_be_bytes());
        } else {
            return Err(Error::Value("the value is too large for MessagePack".into()));
        }
        Ok(())
    }
    match value {
        Json::Null => out.push(0xC0),
        Json::Bool(b) => out.push(0xC2 + *b as u8),
        Json::Int(i) => pack_int(out, i)?,
        Json::Float(f) => {
            out.push(0xCB);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        Json::Str(s) => {
            if json::has_lone_surrogate(s) {
                return Err(Error::Value("'utf-8' codec can't encode character: surrogates not allowed".into()));
            }
            header(out, s.len(), (0xA0, 31), &[0xD9, 0xDA, 0xDB])?;
            out.extend_from_slice(s.as_bytes());
        }
        Json::Bytes(b) => {
            header(out, b.len(), (0, 0), &[0xC4, 0xC5, 0xC6]).ok();
            out.extend_from_slice(b);
        }
        Json::Array(items) => {
            header(out, items.len(), (0x90, 15), &[0xDC, 0xDD])?;
            for item in items {
                pack(out, item)?;
            }
        }
        Json::Object(items) => {
            header(out, items.len(), (0x80, 15), &[0xDE, 0xDF])?;
            for (key, item) in items {
                pack(out, &Json::Str(key.clone()))?;
                pack(out, item)?;
            }
        }
    }
    Ok(())
}

fn pack_int(out: &mut Vec<u8>, value: &BigInt) -> Result<()> {
    if let Some(v) = value.to_u64() {
        match v {
            0..=0x7F => out.push(v as u8),
            0x80..=0xFF => out.extend_from_slice(&[0xCC, v as u8]),
            0x100..=0xFFFF => {
                out.push(0xCD);
                out.extend_from_slice(&(v as u16).to_be_bytes());
            }
            0x10000..=0xFFFF_FFFF => {
                out.push(0xCE);
                out.extend_from_slice(&(v as u32).to_be_bytes());
            }
            _ => {
                out.push(0xCF);
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        return Ok(());
    }
    let Some(v) = value.to_i64() else {
        return Err(Error::Overflow("Integer value out of range".into()));
    };
    if v >= -32 {
        out.push(v as i8 as u8);
    } else if v >= i8::MIN as i64 {
        out.extend_from_slice(&[0xD0, v as i8 as u8]);
    } else if v >= i16::MIN as i64 {
        out.push(0xD1);
        out.extend_from_slice(&(v as i16).to_be_bytes());
    } else if v >= i32::MIN as i64 {
        out.push(0xD2);
        out.extend_from_slice(&(v as i32).to_be_bytes());
    } else {
        out.push(0xD3);
        out.extend_from_slice(&v.to_be_bytes());
    }
    Ok(())
}

impl Unit for Msgpack {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let buffer = &data.data;
        let mut unpacker = Unpacker { data: buffer, pos: 0, unwritable: false };
        let mut k = 0usize;
        loop {
            let last = unpacker.pos;
            unpacker.unwritable = false;
            let item = json::on_deep_stack(|| unpacker.item(0));
            match item {
                Ok(item) => {
                    if unpacker.unwritable {
                        return Err(Error::Type("Object of type bytes is not JSON serializable".into()));
                    }
                    out.emit(json::on_deep_stack(|| json::dumps(&item, false)));
                }
                // The reference implementation only ends quietly after exactly one item; for
                // any other number of items it reports a partial result, see PYTHON_BUGS.md.
                Err(Failure::OutOfData) if k == 1 => break,
                Err(failure) => {
                    let message = match failure {
                        Failure::OutOfData => "Unpack failed: incomplete input".to_string(),
                        Failure::Other(message) => message,
                    };
                    return Err(Error::Partial { message, partial: buffer[last..].to_vec() });
                }
            }
            k += 1;
        }
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let parsed = match json::loads(&data.data) {
            Ok(parsed) => parsed,
            Err(error) => {
                let mut wrapped = Vec::with_capacity(data.data.len() + 2);
                wrapped.push(b'[');
                wrapped.extend_from_slice(&data.data);
                wrapped.push(b']');
                json::loads(&wrapped).map_err(|_| error)?
            }
        };
        let mut packed = Vec::new();
        pack(&mut packed, &parsed)?;
        out.emit(packed);
        Ok(())
    }
}
