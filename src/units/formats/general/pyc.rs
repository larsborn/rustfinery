//! `pyc`: decompiles Python bytecode (PYC) files back to source code.
//!
//! The reference decompiles with decompyle3 and uncompyle6 (see `crate::decompile`). Where
//! both fail, for instance for every version of Python that neither of them supports (3.9 and
//! later), the unit prints their errors and a disassembly instead (see `crate::pylib`).

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::{archive, path_variable, Item, PathExtractor};
use crate::pylib::decompile::{decompile_code, extract_code_from_buffer};
use crate::pylib::obj::Obj;
use crate::value::Value;

/// Decompile Python bytecode (PYC) files back to source code.
#[derive(Default)]
pub struct Pyc;

impl PathExtractor for Pyc {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let input_path = match data.meta.stored(&path_variable(args)?) {
            Some(Value::Str(s)) => Some(s.clone()),
            Some(Value::Bytes(b)) => Some(String::from_utf8_lossy(b).to_string()),
            _ => None,
        };
        for (k, code) in extract_code_from_buffer(&data.data, input_path.as_deref())?.into_iter().enumerate() {
            let co = match &code.container {
                Obj::None => return Err(Error::Value("could not find code in buffer".into())),
                Obj::Code(c) => c.clone(),
                other => {
                    return Err(Error::Value(format!(
                        "AttributeError: '{}' object has no attribute 'co_filename'",
                        other.type_name()
                    )))
                }
            };
            let path = match &co.filename {
                f if !f.truthy() => format!("__unknown_name_{:02}.py", k),
                Obj::Str(s) => s.to_string(),
                Obj::Unicode2(_) => co.filename.str_data().unwrap(),
                // the unit uses a file name of type bytes as a path, which becomes its repr
                other => crate::pylib::obj::repr(other),
            };
            let timestamp = code
                .timestamp
                .ok_or_else(|| Error::Type("'NoneType' object cannot be interpreted as an integer".into()))?;
            let date = DateTime::from_timestamp_local(timestamp as i64)
                .ok_or_else(|| Error::Io("[Errno 22] Invalid argument".into()))?;
            let output = decompile_code(&code)?;
            items.push(archive::pack(args, path, Some(date), output)?);
        }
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
