//! The unit `pf`.

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::meta;
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::format::{Formatter, Positional};

/// Constructs its output from data, variables, and expressions using string format expressions.
#[derive(Default)]
pub struct Pf;

/// The check that `Unit.labelled` makes: a unit cannot set a variable that is derived from the
/// chunk.
pub fn check_label(name: &str) -> Result<()> {
    if meta::is_derived_name(name) {
        return Err(Error::Value(format!(
            "A unit attempted to set the meta variable \"{}\", but that name is reserved for a property that is derived from the chunk.",
            name
        )));
    }
    Ok(())
}

fn formats(args: &Args) -> Result<Vec<String>> {
    let mut formats = Vec::new();
    for item in args.list("formats") {
        let text = match item {
            Arg::Bytes(b) => String::from_utf8(b.clone()).map_err(|e| {
                Error::Value(format!("'utf-8' codec can't decode the format string: {}", e.utf8_error()))
            })?,
            Arg::Str(s) => s.clone(),
            other => return Err(Error::Type(format!("the format is not a string: {:?}", other))),
        };
        formats.push(text);
    }
    if !args.flag("multiplex") {
        let separator = args.opt_str("separator")?.unwrap_or(" ");
        formats = vec![formats.join(separator)];
    }
    Ok(formats)
}

impl Unit for Pf {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        // Format strings that do not depend on the data are checked when the unit is built.
        if !args.list("formats").iter().any(Arg::pending) {
            formats(args)?;
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let variable = args.opt_str("variable")?.unwrap_or("");
        let escaped = !args.flag("raw");
        for spec in formats(args)? {
            let result = {
                let formatter = Formatter::new(data, vec![Positional::Chunk(data)], escaped);
                formatter.format(&spec, true)?
            };
            if variable.is_empty() {
                out.emit(result);
            } else {
                check_label(variable)?;
                data.meta.set(variable, Value::Bytes(result));
                out.pass(data);
            }
        }
        Ok(())
    }
}
