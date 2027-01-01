//! `idb`: metadata of IDA databases, a port of `refinery.units.formats.idbmeta` on top of the
//! port of python-idb in [`crate::idb`].

use num_bigint::BigUint;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::table;
use crate::idb::netnode::{as_int, as_string};
use crate::idb::{Idb as Database, Kind, PyErr, PyResult, Root};
use crate::json::{dict_set, Json};
use crate::unit::{Out, Unit};

/// Extract metadata from IDA Database files. The unit only works up to Version 7.5 of IDA.
#[derive(Default)]
pub struct Idb;

const MODULUS: &str = concat!(
    "93AF7A8E3A6EB93D1B4D1FB7EC29299D2BC8F3CE5F84BFE88E47DDBDD5550C3C",
    "E3D2B16A2E2FBD0FBD919E8038BB05752EC92DD1498CB283AA087A93184F1DD9",
    "DD5D5DF7857322DFCD70890F814B58448071BBABB0FC8A7868B62EB29CC2664C",
    "8FE61DFBC5DB0EE8BF6ECF0B65250514576C4384582211896E5478F95C42FDED",
);

/// `_decrypt_user_data`
fn decrypt_user_data(data: &[u8]) -> Vec<u8> {
    let encrypted = BigUint::from_bytes_le(&data[..data.len().min(128)]);
    let modulus = BigUint::parse_bytes(MODULUS.as_bytes(), 16).unwrap();
    let user = encrypted.modpow(&BigUint::from(0x13u32), &modulus).to_bytes_be();
    let mut out = vec![0u8; 128 - user.len()];
    out.extend_from_slice(&user);
    out[1..].to_vec()
}

fn is_encrypted(data: &[u8]) -> bool {
    data.windows(4).position(|w| w == [0, 0, 0, 0]).map_or(false, |p| p >= 0x7F)
}

fn timestamp(seconds: u32) -> String {
    let date = DateTime::from_timestamp_utc(seconds as i64).expect("a 32-bit timestamp is a valid date");
    format!("{}+00:00", date.isoformat())
}

/// `IdbUserData`
struct UserData {
    name: String,
    version: u16,
    times: Option<(String, String)>,
}

fn user_data(blob: &[u8]) -> std::result::Result<UserData, String> {
    if blob.len() != 0x7F {
        return Err("Invalid user data.".into());
    }
    let u32_at = |o: usize| u32::from_le_bytes(blob[o..o + 4].try_into().unwrap());
    let version = u16::from_le_bytes([blob[2], blob[3]]);
    let ts0 = u32_at(4);
    let (start, times) = if version == 0 {
        if ts0 == 0x10000 {
            return Err("NotImplementedError".into());
        }
        (0x27, None)
    } else if version > 750 {
        return Err("NotImplementedError".into());
    } else {
        (0x22, Some((timestamp(u32_at(0x10)), timestamp(u32_at(0x18)))))
    };
    let Some(end) = blob[start..].iter().position(|&b| b == 0) else {
        return Err("EOF".into());
    };
    let name = std::str::from_utf8(&blob[start..start + end]).map_err(|e| e.to_string())?;
    Ok(UserData { name: name.to_string(), version, times })
}

fn user_info(db: &Database, tag: &str) -> std::result::Result<UserData, String> {
    let node = db.netnode(tag).map_err(|e| e.to_string())?;
    let data = db.get_val(node, 'S', Some(0)).map_err(|e| e.to_string())?;
    let blob = if is_encrypted(&data) { decrypt_user_data(&data) } else { data[..data.len().min(0x7F)].to_vec() };
    user_data(&blob)
}

/// A value of the result: python-idb's `as_int` returns a `RuntimeError` instance for values of
/// an unexpected size, which `libjson.dumps` cannot write.
enum Value {
    Json(Json),
    RuntimeError,
}

fn root_field(root: &Root, key: &str) -> PyResult<Option<Value>> {
    let raw = match key {
        "imagebase" => root.supval(-6, 'A'),
        "open_count" => root.supval(-4, 'A'),
        "created" => root.supval(-2, 'A'),
        "md5" => root.supval(1302, 'S'),
        "sha256" => root.supval(1349, 'S'),
        "crc" => root.supval(-5, 'A'),
        "version_string" => root.supval(1303, 'S'),
        _ => root.valobj('V'),
    };
    let raw = match raw {
        Ok(raw) => raw,
        Err(e) if e.is(Kind::Key) || e.is(Kind::Attribute) => return Ok(None),
        Err(e) => return Err(e),
    };
    let value = match key {
        "imagebase" | "open_count" | "crc" => match as_int(&raw) {
            Some(v) => Value::Json(Json::int(v)),
            None => Value::RuntimeError,
        },
        "created" => {
            if raw.len() < 4 {
                return Err(PyErr::new(Kind::Struct, "unpack_from requires a buffer of at least 4 bytes"));
            }
            Value::Json(Json::str(timestamp(u32::from_le_bytes(raw[..4].try_into().unwrap()))))
        }
        "md5" | "sha256" => Value::Json(Json::str(raw.iter().map(|b| format!("{:02x}", b)).collect::<String>())),
        _ => Value::Json(Json::str(as_string(&raw)?)),
    };
    Ok(Some(value))
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Json(j) => j.truthy(),
        Value::RuntimeError => true,
    }
}

impl Unit for Idb {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let db = Database::parse(&data.data)?;
        db.idapython()?;
        let mut result: Vec<(String, Value)> = Vec::new();
        for tag in ["$ original user", "$ user1"] {
            let info = match user_info(&db, tag) {
                Ok(info) => info,
                Err(_) => {
                    args.log_info(format!("failed to parse: {}", tag));
                    continue;
                }
            };
            dict_set(&mut result, "name".to_string(), Value::Json(Json::str(info.name)));
            dict_set(&mut result, "version".to_string(), Value::Json(Json::int(info.version)));
            if let Some((ts1, ts2)) = info.times {
                dict_set(&mut result, "ts1".to_string(), Value::Json(Json::str(ts1)));
                dict_set(&mut result, "ts2".to_string(), Value::Json(Json::str(ts2)));
            }
        }
        let root = Root::new(&db)?;
        for (key, field) in [
            ("imagebase", "imagebase"),
            ("open_count", "open_count"),
            ("created", "created"),
            ("md5", "md5"),
            ("sha256", "sha256"),
            ("crc", "crc32"),
            ("version_string", "version"),
            ("input_file_path", "path"),
        ] {
            let Some(value) = root_field(&root, key)? else { continue };
            if truthy(&value) {
                dict_set(&mut result, field.to_string(), value);
            }
        }
        let tabular = args.flag("tabular");
        let mut items = Vec::with_capacity(result.len());
        for (key, value) in result {
            let value = match value {
                Value::Json(j) => j,
                Value::RuntimeError if tabular => Json::str("unexpected buf size"),
                Value::RuntimeError => {
                    return Err(Error::Type("Type is not JSON serializable: RuntimeError".into()));
                }
            };
            items.push((key, value));
        }
        table::emit(args, Some(&Json::Object(items)), out);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"IDA2") || data.starts_with(b"IDA1"))
    }
}
