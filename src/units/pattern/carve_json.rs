//! `carve_json`: JSON documents inside other data.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::structures::find;
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;

const MAX_PARSE_DEPTH: usize = 200;

/// The position behind the bracket that closes the one at `start`: `JSONCarver.find_end`.
fn find_end(data: &[u8], start: usize) -> Option<usize> {
    let terminator = |token: u8| match token {
        b'[' => Some(b']'),
        b'{' => Some(b'}'),
        _ => None,
    };
    let mut scope = vec![terminator(data[start])?];
    let mut cursor = start;
    while let Some(&expected) = scope.last() {
        if scope.len() >= MAX_PARSE_DEPTH {
            return None;
        }
        cursor = cursor + 1 + data.get(cursor + 1..)?.iter().position(|b| matches!(b, b'[' | b']' | b'{' | b'}' | b'"'))?;
        let token = data[cursor];
        if token == b'"' {
            loop {
                cursor = cursor + 1 + data[cursor + 1..].iter().position(|b| *b == b'"')?;
                if data[cursor - 1] != b'\\' {
                    break;
                }
            }
            continue;
        }
        if token == expected {
            scope.pop();
        } else {
            scope.push(terminator(token)?);
        }
    }
    Some(cursor + 1)
}

/// Whether the data is a JSON document that is not empty. The error is the one that the
/// reference does not catch.
fn accepted(data: &[u8]) -> Result<bool> {
    match crate::json::loads(data) {
        Ok(value) => Ok(value.truthy()),
        // PYTHON_BUGS.md: an integer with more than 4300 digits ends the unit with an error.
        Err(Error::Value(message)) if message.starts_with("Exceeds the limit") => Err(Error::Value(message)),
        Err(_) => Ok(false),
    }
}

/// Extracts anything from the input data that looks like JSON.
#[derive(Default)]
pub struct CarveJson;

impl Unit for CarveJson {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let dictonly = !args.flag("all");
        let mut cursor = 0;
        loop {
            let mut start = find(data, b"{", cursor);
            if !dictonly {
                if data.is_empty() {
                    // PYTHON_BUGS.md: the reference divides by the length of the input.
                    return Err(Error::ZeroDivision("integer modulo by zero".into()));
                }
                // PYTHON_BUGS.md: a list that opens with the last byte of the input hides
                // behind the position that stands for "no dictionary" in the reference.
                let start_dict = start.unwrap_or(data.len() - 1);
                if let Some(start_list) = find(data, b"[", cursor) {
                    if start_dict > start_list {
                        start = Some(start_list);
                    }
                }
            }
            let Some(start) = start else { break };
            cursor = start + 1;
            let Some(end) = find_end(data, start) else { continue };
            if !accepted(&data[start..end])? {
                continue;
            }
            cursor = end + 1;
            out.emit_chunk(carved(&data[start..end], start, end));
        }
        Ok(())
    }
}
