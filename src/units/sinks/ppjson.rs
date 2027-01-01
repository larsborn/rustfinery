use std::sync::OnceLock;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::table;
use crate::json;
use crate::pyre::{Flags, Regex};
use crate::unit::{Out, Unit};

/// Expects JSON input data and outputs it in a neatly formatted manner.
#[derive(Default)]
pub struct PpJson;

/// A comma before a closing brace or bracket.
fn trailing_comma() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(br",\s*(}|])", Flags::default()).expect("the pattern is valid"))
}

/// Parses the data as JSON after removing commas before closing braces and brackets, unless
/// they are inside a string.
fn parse(data: &[u8]) -> Result<json::Json> {
    let pattern = trailing_comma();
    if pattern.search(data, 0, usize::MAX).is_none() {
        return json::loads(data);
    }
    let strings: Vec<(usize, usize)> = match crate::patterns::formats().get("str") {
        Some(string) => string.bin()?.find_iter(data, 0, usize::MAX).map(|m| (m.start(), m.end())).collect(),
        None => Vec::new(),
    };
    let fixed = pattern.sub_with(data, 0, |m| {
        let k = m.start();
        let group = if strings.iter().any(|(a, b)| (*a..*b).contains(&k)) { 0 } else { 1 };
        Ok(m.group(group).unwrap_or_default().to_vec())
    })?;
    json::loads(&fixed)
}

impl Unit for PpJson {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::is_likely_json(data).then_some(true)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let parsed = parse(&data.data)?;
        if !args.flag("tabular") || !parsed.truthy() {
            table::emit(args, Some(&parsed), out);
            return Ok(());
        }
        // A string with half a surrogate pair cannot be encoded: the rows of the table before
        // the first row with such a string are emitted, and then the unit fails.
        let rows = json::flattened(&parsed, "", ".");
        if rows.is_empty() {
            // PYTHON_BUGS.md: the reference fails for a document without any values in it,
            // like a list of empty lists, when it computes the width of the longest key.
            return Err(Error::Value("max() iterable argument is empty".into()));
        }
        let unencodable = rows.iter().position(|(key, value)| {
            json::has_lone_surrogate(key) || matches!(value, json::Json::Str(text) if json::has_lone_surrogate(text))
        });
        let Some(limit) = unencodable else {
            table::emit(args, Some(&parsed), out);
            return Ok(());
        };
        let width = rows.iter().map(|(key, _)| key.chars().count()).max().unwrap_or(0);
        let starts: Vec<Vec<u8>> =
            rows.iter().map(|(key, _)| format!("{:<width$} : ", key, width = width).into_bytes()).collect();
        let mut table = Out::default();
        table::emit(args, Some(&parsed), &mut table);
        let mut next = 0;
        for chunk in table.chunks {
            // A line that begins like one of the rows that follow starts that row.
            if let Some(row) = (next..rows.len()).find(|row| chunk.data.starts_with(&starts[*row])) {
                if row >= limit {
                    break;
                }
                next = row + 1;
            }
            out.emit_chunk(chunk);
        }
        Err(Error::Value("'utf-8' codec can't encode character: surrogates not allowed".into()))
    }
}
