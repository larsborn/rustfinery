//! Small units that produce or annotate chunks: `emit`, `chop`, `put`, `push`.

use num_bigint::BigInt;

use crate::args::multibin::NumSeq;
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::meta;
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Emits one or more chunks of literal data or file contents.
#[derive(Default)]
pub struct Emit;

impl Unit for Emit {
    fn process(&mut self, _data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let items = args.list("data");
        if items.is_empty() {
            return Err(Error::NotImplemented("reading the clipboard with emit".into()));
        }
        for item in items {
            match item {
                Arg::Bytes(b) => out.emit(b.clone()),
                other => return Err(Error::Critical(format!("emit received an argument that is not data: {:?}", other))),
            }
        }
        Ok(())
    }
}

/// Splits data into chunks of equal size.
#[derive(Default)]
pub struct Chop;

impl Unit for Chop {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = args.int("size")?;
        if size < BigInt::from(1) {
            return Err(Error::Value("The chunk size has to be a positive integer value.".into()));
        }
        let size = args.usize("size")?;
        let step = args.opt_int("step")?;
        let truncate = args.flag("truncate");
        let view = &data.data;
        if view.len() <= size {
            if !truncate || view.len() == size {
                out.emit(view.clone());
            }
            return Ok(());
        }
        let step = match step {
            None => size,
            Some(step) => {
                use num_traits::ToPrimitive;
                match step.to_usize() {
                    Some(0) => return Err(Error::Value("range() arg 3 must not be zero".into())),
                    Some(step) => step,
                    // A negative step yields an empty range, and so does one beyond the data.
                    None => return Ok(()),
                }
            }
        };
        let mut k = 0;
        while k < view.len() {
            let chunk = &view[k..(k + size).min(view.len())];
            if chunk.len() < size && truncate {
                break;
            }
            out.emit(chunk.to_vec());
            k += step;
        }
        Ok(())
    }
}

/// Stores a value in a meta variable on the current chunk.
#[derive(Default)]
pub struct Put;

impl Unit for Put {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let name = args.str("name")?;
        if !meta::is_valid_variable_name(name) {
            let reason = if name.chars().count() == 1 {
                "a capitalized single letter, which are reserved for state machines."
            } else {
                "not an identifier."
            };
            return Err(Error::Value(format!("The variable name \"{}\" is invalid; it is {}", name, reason)));
        }
        if meta::is_derived_name(name) {
            return Err(Error::Value(format!(
                "The variable name \"{}\" is invalid; it is reserved for a derived property.",
                name
            )));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let value = match args.get("value") {
            Arg::None => Value::Bytes(data.data.clone()),
            Arg::Bytes(b) | Arg::Seq(NumSeq::Bytes(b)) => Value::Bytes(b.clone()),
            Arg::Int(i) | Arg::Seq(NumSeq::Repeat(i)) => Value::Int(i.clone()),
            Arg::Float(f) => Value::Float(*f),
            Arg::Seq(NumSeq::List(items)) => Value::List(items.iter().cloned().map(Value::Int).collect()),
            Arg::Val(Value::Float(f)) => Value::Float(*f),
            Arg::Val(v @ (Value::List(_) | Value::Dict(_))) => v.clone(),
            Arg::Val(Value::Tuple(items)) => Value::List(items.clone()),
            Arg::Val(Value::Str(s)) => Value::List(s.chars().map(|c| Value::Str(c.to_string())).collect()),
            other => {
                return Err(Error::NotImplemented(format!("put does not support the value {:?}", other)));
            }
        };
        data.meta.set(args.str("name")?, value);
        out.pass(data);
        Ok(())
    }
}

/// Duplicates data inside a frame; the second copy is made invisible.
#[derive(Default)]
pub struct Push;

impl Unit for Push {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let source = args.bytes("data")?;
        let mut tos = data.shell(true);
        tos.data = if source.is_empty() { data.data.clone() } else { source.to_vec() };
        if args.generic.nesting > 0 {
            data.fill_scope = Some(false);
        } else if data.view.is_empty() {
            args.log_warn("application has no effect outside frame.");
        } else {
            data.set_visible(false)?;
        }
        out.pass(data);
        out.emit_chunk(tos);
        Ok(())
    }
}
