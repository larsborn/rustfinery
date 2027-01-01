//! `pym`: converts Python-marshaled objects; code objects become pyc files.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::json::Json;
use crate::pylib::marshal::{code_header_sys, int_to_blob, version2tuple, Marshal};
use crate::pylib::obj::{to_str, Obj};
use crate::pylib::tables::SYS_VERSION;
use crate::pylib::xdis::native_loads;
use crate::unit::{Out, Unit};

/// Convert Python-Marshaled code objects to PYC format.
#[derive(Default)]
pub struct Pym;

/// `json.dumps(data, pretty=False, tojson=json.bytes_as_string)` for unmarshalled objects.
fn to_json(o: &Obj) -> Result<Json> {
    Ok(match o {
        Obj::None => Json::Null,
        Obj::Bool(b) => Json::Bool(*b),
        Obj::Int(v) | Obj::Long(v) => Json::Int(v.clone()),
        Obj::Float(f) => Json::Float(*f),
        Obj::Str(_) | Obj::Unicode2(_) => Json::Str(o.str_data().unwrap()),
        Obj::Bytes(b) => Json::Str(b.iter().map(|&c| c as char).collect()),
        Obj::Tuple(_) | Obj::List(_) => Json::Array(o.seq_items().unwrap().iter().map(to_json).collect::<Result<_>>()?),
        Obj::Set(s) | Obj::FrozenSet(s) => Json::Array(s.iter().map(to_json).collect::<Result<_>>()?),
        Obj::Dict(d) => {
            let mut items: Vec<(String, Json)> = Vec::new();
            for (k, v) in d.borrow().iter() {
                let key = match k {
                    Obj::Str(s) => s.to_string(),
                    Obj::Int(_) | Obj::Bool(_) | Obj::Float(_) | Obj::None => to_str(k),
                    other => {
                        return Err(Error::Type(format!("keys must be str, int, float, bool or None, not {}", other.type_name())))
                    }
                };
                crate::json::dict_set(&mut items, key, to_json(v)?);
            }
            Json::Object(items)
        }
        other => return Err(Error::Type(format!("Object of type {} is not JSON serializable", other.type_name()))),
    })
}

fn toblob(o: &Obj, args: &Args) -> Result<Vec<u8>> {
    match o {
        Obj::Bytes(b) => {
            args.log_info("unmarshalled a byte string, returning as is");
            Ok(b.as_ref().clone())
        }
        Obj::Str(s) => {
            args.log_info("unmarshalled a string object, encoding as utf8");
            Ok(s.as_bytes().to_vec())
        }
        Obj::Code(_) => {
            // marshal.dumps of a code object depends on reference counts; see bugs/pylib.md
            let _ = code_header_sys();
            Err(Error::NotImplemented("pym: marshal.dumps of a code object".into()))
        }
        Obj::Int(_) | Obj::Bool(_) | Obj::Long(_) => {
            args.log_info("unmarshalled an integer, returning big endian encoding");
            int_to_blob(&o.as_bigint().unwrap())
        }
        Obj::Dict(_) => Ok(crate::json::dumps(&to_json(o)?, false)),
        other => Err(Error::Type(format!(
            "NotImplementedError: No serialization implemented for object of type {}",
            match other {
                Obj::StopIteration => "type",
                Obj::Unicode2(_) => "UnicodeForPython3",
                _ => other.type_name(),
            }
        ))),
    }
}

impl Unit for Pym {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let version = match args.opt_str("version")? {
            Some(v) if !v.is_empty() => Some(version2tuple(&v)?),
            _ => None,
        };
        let system = args.flag("system");
        let redump = args.flag("redump");
        let mut result: Option<Obj> = None;
        if !(version.is_some() && version != Some(SYS_VERSION) || !system) {
            match native_loads(&data.data) {
                Ok(o) => {
                    let (a, b, c) = SYS_VERSION;
                    args.log_info(format!("unmarshaled using the {}.{}.{} built-in marshal.loads", a, b, c));
                    result = Some(o);
                }
                Err(Error::NotImplemented(m)) => return Err(Error::NotImplemented(m)),
                Err(e) => {
                    args.log_info(format!("the marshal.loads method failed: {}", e));
                }
            }
        }
        let result = match result {
            Some(o) => o,
            None => Marshal::new(&data.data, !redump, version).object()?,
        };
        match &result {
            Obj::List(_) | Obj::Tuple(_) | Obj::Set(_) | Obj::FrozenSet(_) => {
                args.log_info("object is a collection, converting each item individually");
                let items = match &result {
                    Obj::Set(s) | Obj::FrozenSet(s) => s.as_ref().clone(),
                    other => other.seq_items().unwrap(),
                };
                for item in items.iter() {
                    out.emit(toblob(item, args)?);
                }
            }
            other => out.emit(toblob(other, args)?),
        }
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut blob = Vec::with_capacity(data.data.len() + 5);
        blob.push(0xF3);
        blob.extend_from_slice(&(data.data.len() as u32).to_le_bytes());
        blob.extend_from_slice(&data.data);
        out.emit(blob);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() >= 4 && crate::id::is_pyc_magic(&data[..4]) {
            Some(true)
        } else {
            None
        }
    }
}
