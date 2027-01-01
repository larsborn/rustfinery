//! `xtasar`: extracts files from Atom Shell Archives (ASAR).

use num_bigint::BigInt;
use num_traits::{FromPrimitive, ToPrimitive};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{log_warn, Item, PathExtractor};
use crate::json::{self, Json};
use crate::structures::{rfind, StructReader};
use crate::value::Value;

/// Extract files from Atom Shell Archives (ASAR).
#[derive(Default)]
pub struct XtAsar;

/// What `int(value)` does in Python.
enum Int {
    Value(BigInt),
    /// A `TypeError`: the value is no number.
    Type,
    /// Any other error, which the unit does not handle.
    Other(Error),
}

fn python_int(value: &Json) -> Int {
    match value {
        Json::Int(i) => Int::Value(i.clone()),
        Json::Bool(b) => Int::Value(BigInt::from(*b as u8)),
        Json::Float(f) if f.is_nan() => Int::Other(Error::Value("cannot convert float NaN to integer".into())),
        Json::Float(f) if f.is_infinite() => {
            Int::Other(Error::Overflow("cannot convert float infinity to integer".into()))
        }
        Json::Float(f) => BigInt::from_f64(f.trunc()).map_or(Int::Type, Int::Value),
        Json::Str(s) => {
            let text: String = s.trim().to_string();
            let (sign, digits) = match text.strip_prefix('-') {
                Some(rest) => ("-", rest),
                None => ("", text.strip_prefix('+').unwrap_or(&text)),
            };
            let valid = !digits.is_empty()
                && !digits.starts_with('_')
                && !digits.ends_with('_')
                && !digits.contains("__")
                && digits.chars().all(|c| c.is_ascii_digit() || c == '_');
            match format!("{}{}", sign, digits.replace('_', "")).parse::<BigInt>() {
                Ok(value) if valid => Int::Value(value),
                _ => Int::Other(Error::Value(format!(
                    "invalid literal for int() with base 10: {}",
                    crate::value::str_repr(s)
                ))),
            }
        }
        _ => Int::Type,
    }
}

/// The bounds of the Python slice `data[a:b]` for data of the given length.
fn slice_bounds(a: &BigInt, b: &BigInt, length: usize) -> (usize, usize) {
    let clamp = |index: &BigInt| -> usize {
        let length = length as i128;
        let index = index.to_i128().unwrap_or(if index.sign() == num_bigint::Sign::Minus { i128::MIN } else { i128::MAX });
        let index = if index < 0 { index.saturating_add(length) } else { index };
        index.clamp(0, length) as usize
    };
    let (start, end) = (clamp(a), clamp(b));
    (start, end.max(start))
}

fn missing(what: &str) -> Error {
    Error::Type(format!("the directory of the archive is damaged: {}", what))
}

fn walk<'a>(
    args: &Args,
    data: &'a [u8],
    base: usize,
    dir: &Json,
    path: &mut Vec<String>,
    items: &mut Vec<Item<'a>>,
) -> Result<()> {
    let Json::Object(_) = dir else { return Err(missing("an entry is no dictionary")) };
    match dir.get("files") {
        None => {}
        Some(Json::Object(files)) => {
            for (name, listing) in files {
                path.push(name.clone());
                walk(args, data, base, listing, path, items)?;
                path.pop();
            }
        }
        Some(_) => return Err(missing("the files of an entry are no dictionary")),
    }
    let (Some(offset), Some(size)) = (dir.get("offset"), dir.get("size")) else { return Ok(()) };
    let offset_number = match python_int(offset) {
        Int::Value(value) => Some(value + BigInt::from(base)),
        Int::Type => None,
        Int::Other(error) => return Err(error),
    };
    let size_number = match (&offset_number, python_int(size)) {
        (None, _) => None,
        (Some(_), Int::Value(value)) => Some(value),
        (Some(_), Int::Type) => None,
        (Some(_), Int::Other(error)) => return Err(error),
    };
    let (Some(offset), Some(size)) = (offset_number, size_number) else {
        log_warn(args, format!("unable to convert offset \"{}\" and size \"{}\" to integers", offset.py_str(), size.py_str()));
        return Ok(());
    };
    let end = size + &offset;
    if path.is_empty() {
        log_warn(args, format!("not processing item at root with offset {} and size {}", offset, end));
        return Ok(());
    }
    let (a, b) = slice_bounds(&offset, &end, data.len());
    let item = Item::new(path.join("/"), &data[a..b]);
    items.push(item.with("start", Value::Int(offset)).with("end", Value::Int(end)));
    Ok(())
}

impl PathExtractor for XtAsar {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let mut reader = StructReader::new(&data.data);
        if reader.u32()? != 4 {
            return Err(Error::Value("Not an ASAR file.".into()));
        }
        // Python reads everything that is left when the size is negative.
        let size = (reader.u32()? as usize).checked_sub(8);
        reader.seekrel(8);
        let mut directory = reader.read(size).to_vec();
        let Some(end) = rfind(&directory, b"}") else {
            return Err(Error::Critical("Directory not terminated".into()));
        };
        directory.truncate(end);
        let opened = directory.iter().filter(|b| **b == b'{').count();
        let closed = directory.iter().filter(|b| **b == b'}').count();
        if closed < opened {
            directory.extend(std::iter::repeat(b'}').take(opened - closed));
        }
        let directory = json::loads(&directory)?;
        let base = reader.tell();
        walk(args, &data.data, base, &directory, &mut Vec::new(), items)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"\x04\0\0\0") && data.get(0x10..0x18) == Some(b"{\"files\""))
    }
}
