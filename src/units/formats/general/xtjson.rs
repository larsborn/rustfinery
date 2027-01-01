//! `xtjson`: extracts values from a JSON document.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};
use crate::json::{self, Json};
use crate::value::Value;

/// Extract values from a JSON document.
#[derive(Default)]
pub struct XtJson;

/// The data of an extracted value: containers as JSON, anything else as Python prints it.
fn extract(item: &Json) -> Result<Vec<u8>> {
    if matches!(item, Json::Array(_) | Json::Object(_)) {
        return Ok(json::dumps(item, true));
    }
    let dumped = item.py_str();
    if json::has_lone_surrogate(&dumped) {
        return Err(Error::Value("'utf-8' codec can't encode character: surrogates not allowed".into()));
    }
    if dumped.chars().all(|c| (c as u32) < 0x100) {
        Ok(dumped.chars().map(|c| c as u8).collect())
    } else {
        Ok(dumped.into_bytes())
    }
}

/// The deepest nesting for which the reference implementation does not exceed the recursion
/// limit of Python.
const MAX_DEPTH: usize = 992;

/// Lists the values below the cursor before the cursor itself.
fn crawl<'a>(path: String, cursor: &Json, depth: usize, items: &mut Vec<Item<'a>>) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::Value("maximum recursion depth exceeded".into()));
    }
    match cursor {
        Json::Object(entries) => {
            for (key, value) in entries {
                crawl(format!("{}.{}", path, key), value, depth + 1, items)?;
            }
        }
        Json::Array(entries) => {
            for (key, value) in entries.iter().enumerate() {
                crawl(format!("{}.{}", path, key), value, depth + 1, items)?;
            }
        }
        _ => {}
    }
    if !path.is_empty() {
        let value = cursor.clone();
        let item = Item::lazy(path, move || extract(&value));
        items.push(item.with("type", Value::Str(cursor.type_name().to_string())));
    }
    Ok(())
}

impl PathExtractor for XtJson {
    fn separator(&self) -> Option<&'static str> {
        Some(".")
    }

    fn unpack<'a>(&mut self, data: &'a Chunk, _args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let document = json::loads(&data.data)?;
        crawl(String::new(), &document, 0, items)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::id::is_likely_json(data))
    }
}
