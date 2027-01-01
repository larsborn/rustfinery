//! Units that show parsed data as JSON: a port of `JSONEncoderUnit`.
//!
//! Such a unit builds a [`Json`] value in which byte strings are `Json::Bytes` and returns
//! `to_json(args, value)`. The arguments `-e`, `-d` and `-a` decide how byte strings are shown;
//! without any of them they become strings with the same code points.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::json::{self, Json};
use crate::unit::Instance;

/// The check of the constructor: at most one option for byte strings can be set. Call this in
/// `setup`.
pub fn setup(args: &Args) -> Result<()> {
    let set = [!args.get("encode").is_empty(), !args.get("digest").is_empty(), args.flag("arrays")];
    if set.iter().filter(|x| **x).count() > 1 {
        return Err(Error::Value("Can only set one option for byte string encoding.".into()));
    }
    Ok(())
}

/// Runs a unit on a byte string and returns its output as a string: `data | unit | str`.
fn through(unit: &mut Instance, data: Vec<u8>) -> Result<Json> {
    let mut out = Vec::new();
    for chunk in unit.act(Chunk::new(data))? {
        out.extend_from_slice(&chunk.data);
    }
    String::from_utf8(out).map(Json::Str).map_err(|_| Error::Value("the encoded data is not valid UTF-8".into()))
}

/// Writes the value as pretty-printed JSON: `JSONEncoderUnit.to_json`.
pub fn to_json(args: &Args, value: Json) -> Result<Vec<u8>> {
    let none: [&str; 0] = [];
    let converted = if args.flag("arrays") {
        value.convert_bytes(&mut |b| Ok(Json::Array(b.into_iter().map(Json::int).collect())))?
    } else if let Some(name) = args.opt_str("encode")?.filter(|u| !u.is_empty()) {
        let mut unit = Instance::assemble(name, &none)?;
        unit.configure(|generic| generic.reverse = true);
        value.convert_bytes(&mut |b| through(&mut unit, b))?
    } else if let Some(name) = args.opt_str("digest")?.filter(|u| !u.is_empty()) {
        // The reference implementation loads the unit with an argument that no unit has, see
        // PYTHON_BUGS.md; this is what was meant.
        let mut unit = Instance::assemble(name, &["-t"])?;
        value.convert_bytes(&mut |b| through(&mut unit, b))?
    } else {
        value
    };
    Ok(json::dumps(&converted, true))
}
