use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::log::{self, Level};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Expects XML input data and outputs it in a neatly formatted manner.
#[derive(Default)]
pub struct PpXml;

impl Unit for PpXml {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::id::is_likely_xml(data))
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        // A negative number of spaces is no indentation, as a string that is repeated a
        // negative number of times is empty.
        let indent = args.i64("indent")?.max(0) as usize;
        match crate::xml::pretty(&data.data, indent, args.flag("header")) {
            Some(result) => out.emit(result),
            None => {
                let mut message = "error parsing as XML, returning original content".to_string();
                match data.meta.stored("path") {
                    Some(Value::Str(path)) if !path.is_empty() => message = format!("{}: {}", message, path),
                    Some(Value::Bytes(path)) if !path.is_empty() => {
                        message = format!("{}: {}", message, String::from_utf8_lossy(path))
                    }
                    _ => {}
                }
                log::log(args.interface.name, &args.generic, Level::Warning, &message);
                out.pass(data);
            }
        }
        Ok(())
    }
}
