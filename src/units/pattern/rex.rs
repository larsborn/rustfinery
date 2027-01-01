//! `rex`, `resub` and `resplit`: the units that apply a regular expression of the user.

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::format::{Formatter, Positional};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::base::{self, Found, Options, Refined};

/// The name under which a format string can refer to the input data.
const FORWARD_VAR: &str = ".";

/// The names of the fields that a format string refers to directly.
fn fields(spec: &str) -> Vec<String> {
    let chars: Vec<char> = spec.chars().collect();
    let mut names = Vec::new();
    let mut k = 0;
    while k < chars.len() {
        match chars[k] {
            '{' if chars.get(k + 1) == Some(&'{') => k += 2,
            '}' if chars.get(k + 1) == Some(&'}') => k += 2,
            '{' => {
                let mut depth = 1;
                let mut name = String::new();
                let mut in_name = true;
                k += 1;
                while k < chars.len() && depth > 0 {
                    let c = chars[k];
                    match c {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        '!' | ':' if depth == 1 => in_name = false,
                        _ => {}
                    }
                    if in_name && depth > 0 {
                        name.push(c);
                    }
                    k += 1;
                }
                names.push(name);
            }
            _ => k += 1,
        }
    }
    names
}

/// Formats a specification for a match: the groups are the positional arguments, the named
/// groups are variables. Returns the result and the names of the groups that were used.
fn format_match(
    scratch: &mut Chunk,
    spec: &str,
    refined: &Refined,
    found: &Found,
    data: &[u8],
    escaped: bool,
    empty_for_unmatched: bool,
) -> Result<Vec<u8>> {
    let named = refined.groupdict(found, data);
    for (name, value) in &named {
        match value {
            Some(value) => scratch.meta.set(name, Value::Bytes(value.to_vec())),
            None if empty_for_unmatched => scratch.meta.set(name, Value::Bytes(Vec::new())),
            // A named group that did not take part in the match cannot be resolved.
            None => {
                scratch.meta.discard(name);
            }
        }
    }
    let groups = refined.grouplist(found, data);
    // The reference writes the number of a group that did not take part in the match; see
    // PYTHON_BUGS.md.
    let numbers: Vec<String> = (0..groups.len()).map(|k| k.to_string()).collect();
    let args: Vec<Positional> = groups
        .iter()
        .zip(&numbers)
        .map(|(group, number)| Positional::Bytes(group.unwrap_or(number.as_bytes())))
        .collect();
    Formatter::new(scratch, args, escaped).format(spec, false)
}

/// Apply a regular expression and extract matches, optionally applying multibin suffix
/// transformations.
#[derive(Default)]
pub struct Rex;

enum Transformation {
    Group(usize),
    Format(String),
}

impl Unit for Rex {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut options = Options::read(args)?;
        options.utf16 = args.flag("unicode");
        options.ascii = true;
        options.duplicates = !args.flag("unique");

        let mut specs: Vec<String> = args
            .list("transformation")
            .iter()
            .map(|arg| match arg {
                Arg::Str(s) => Ok(s.clone()),
                other => Err(Error::Critical(format!("unexpected transformation: {:?}", other))),
            })
            .collect::<Result<_>>()?;
        if specs.is_empty() {
            specs.push("{0}".into());
        }
        let transformations: Vec<Transformation> = specs
            .into_iter()
            .map(|spec| {
                let group = spec.strip_prefix('{').and_then(|s| s.strip_suffix('}'));
                // Python's `str.isdigit` and `int` accept more than ASCII digits; this does not.
                match group.filter(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit())) {
                    Some(group) => match group.parse::<usize>() {
                        Ok(group) => Transformation::Group(group),
                        Err(_) => Transformation::Group(usize::MAX),
                    },
                    None => Transformation::Format(spec),
                }
            })
            .collect();

        let regex = base::compile_argument(args)?;
        let refined = Refined::new(&regex);
        let matches = base::matches_filtered(&options, &data.data, &regex)?;
        let subject: &[u8] = &matches.data;

        let mut scratch: Option<Chunk> = None;
        for (k, found) in matches.found.iter().enumerate() {
            for transformation in &transformations {
                match transformation {
                    Transformation::Group(group) => {
                        let Some(value) = refined.group(found, subject, *group)? else { continue };
                        let named = refined.groupdict(found, subject);
                        base::check_variable_names_of_unit(named.iter().map(|(name, _)| *name))?;
                        let mut chunk = base::output(value, found, k);
                        for (name, value) in named {
                            chunk.set_var(name, value.map_or(Value::None, |v| Value::Bytes(v.to_vec())));
                        }
                        out.emit_chunk(chunk);
                    }
                    Transformation::Format(spec) => {
                        let scratch = scratch.get_or_insert_with(|| {
                            let mut scratch = data.clone();
                            // The input data, as it is and not stripped of whitespace.
                            scratch.meta.set(FORWARD_VAR, Value::Bytes(data.data.clone()));
                            scratch
                        });
                        let item = format_match(scratch, spec, &refined, found, subject, false, true)?;
                        let used = fields(spec);
                        let mut chunk = Chunk::new(item);
                        for (name, value) in refined.groupdict(found, subject) {
                            let value = value.unwrap_or(&[]);
                            if value.is_empty() || used.iter().any(|field| field == name) {
                                continue;
                            }
                            // The reference fails with an internal error when a group has the
                            // name of a derived variable and is not used; see PYTHON_BUGS.md.
                            base::check_variable_names_of_unit([name])?;
                            chunk.set_var(name, Value::Bytes(value.to_vec()));
                        }
                        base::label(&mut chunk, found, k);
                        out.emit_chunk(chunk);
                    }
                }
            }
        }
        Ok(())
    }
}

/// A unit for performing substitutions based on a binary regular expression pattern.
#[derive(Default)]
pub struct Resub;

impl Unit for Resub {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let escaped = args.flag("unesc");
        // The substitution is decoded as ASCII, with other bytes replaced by an escape sequence.
        let mut spec = String::new();
        for b in args.bytes("subst")? {
            if b.is_ascii() {
                spec.push(*b as char);
            } else {
                spec.push_str(&format!("\\x{:02x}", b));
            }
        }
        let regex = base::compile_argument(args)?;
        let refined = Refined::new(&regex);
        let count = args.i64("count")?;
        if count < 0 {
            // A negative count makes Python substitute nothing.
            out.emit(data.data.clone());
            return Ok(());
        }
        let mut scratch = data.clone();
        let subject = data.data.as_slice();
        let result = regex.sub_with(subject, count as usize, |m| {
            let found = Found::plain(m);
            format_match(&mut scratch, &spec, &refined, &found, subject, escaped, false)
        })?;
        out.emit(result);
        Ok(())
    }
}

/// Splits the data at the given regular expression and returns the sequence of chunks between
/// these separators. By default, the input is split along line breaks.
#[derive(Default)]
pub struct Resplit;

impl Unit for Resplit {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let regex = base::compile_argument(args)?;
        let count = args.i64("count")?;
        let view = data.data.as_slice();
        let mut cursor = 0;
        for (k, m) in regex.find_iter(view, 0, usize::MAX).enumerate() {
            let k = k as i64 + 2;
            // A separator before the cursor yields an empty piece, like a slice in Python.
            out.emit(view.get(cursor..m.start()).unwrap_or(&[]));
            cursor = m.end();
            for group in m.groups() {
                // A group that did not take part in the match yields an empty chunk.
                out.emit(group.unwrap_or(&[]));
            }
            if k > count && count > 0 {
                break;
            }
        }
        out.emit(&view[cursor..]);
        Ok(())
    }
}
