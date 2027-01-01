//! Units that work on the meta variables of chunks: `cm`, `eat`, `mvg`, `rmv`, `scan`, `swap`.

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::multibin::{self, Delayed, HVal, Kind, NumSeq};
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::meta::{self, Slot};
use crate::unit::{Out, Shared, Unit};
use crate::value::Value;

use super::util;

fn strings(args: &Args, name: &str) -> Result<Vec<String>> {
    args.list(name)
        .iter()
        .map(|item| match item {
            Arg::Str(s) => Ok(s.clone()),
            Arg::Bytes(b) => String::from_utf8(b.clone()).map_err(|_| Error::Value("the name is not valid utf-8".into())),
            other => Err(Error::Type(format!("Invalid type for name: {:?}", other))),
        })
        .collect()
}

/// Populates the meta variables of the current chunk with commonly used metadata.
#[derive(Default)]
pub struct Cm;

impl Unit for Cm {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        // The reference implementation collects the names in a set; here, they keep their order.
        let mut names: Vec<String> = Vec::new();
        for name in strings(args, "names")? {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let hashes = args.flag("hashes");
        let switches = [
            ("size", false),
            ("ext", false),
            ("entropy", false),
            ("ic", false),
            ("magic", false),
            ("sha1", hashes),
            ("sha256", hashes),
            ("crc32", hashes),
            ("md5", hashes),
        ];
        for (name, implied) in switches {
            if (implied || args.flag(name)) && !names.iter().any(|n| n == name) {
                names.push(name.to_string());
            }
        }
        if names.is_empty() && !args.flag("reset") {
            names.push("size".to_string());
        }
        if args.flag("all") {
            if args.flag("invert") {
                return Err(Error::Value("invert and all are both enabled, resulting in empty configuration.".into()));
            }
            names = meta::DERIVATIONS.iter().map(|n| n.to_string()).collect();
        } else if args.flag("invert") {
            names = meta::DERIVATIONS.iter().filter(|d| !names.iter().any(|n| n == *d)).map(|n| n.to_string()).collect();
        }
        args.set("names", Arg::List(names.into_iter().map(Arg::Str).collect()));
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        util::generate(move |queue| {
            let Some(mut chunk) = util::pull(&mut chunks)? else { return Ok(false) };
            if chunk.visible() {
                let args = args.get();
                let names = strings(&args, "names")?;
                let mut values = Vec::with_capacity(names.len());
                let reset = args.flag("reset");
                if reset {
                    chunk.meta.current.clear();
                    chunk.meta.tempval.clear();
                }
                for name in &names {
                    let value = match chunk.var(name) {
                        Some(Value::None) | None => {
                            return Err(Error::Key(format!("The meta variable {} is unknown.", name)));
                        }
                        Some(value) => value,
                    };
                    values.push(value);
                }
                for (name, value) in names.iter().zip(values) {
                    chunk.meta.set(name, value);
                }
            }
            queue.push_back(chunk);
            Ok(true)
        })
    }
}

/// Consumes a meta variable and replaces the contents of the current chunk with it.
#[derive(Default)]
pub struct Eat;

fn byte_sequence<'a>(items: impl Iterator<Item = &'a Value>) -> Option<Vec<u8>> {
    items.map(|item| item.as_int().and_then(|i| i.to_u8())).collect()
}

impl Unit for Eat {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        util::check_variable_name(args.str("name")?)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let name = args.str("name")?;
        let value = data
            .meta
            .stored(name)
            .cloned()
            .ok_or_else(|| Error::Key(format!("The meta variable {} is unknown.", name)))?;
        data.meta.discard(name);
        let converted = match &value {
            Value::Bytes(b) => Some(b.clone()),
            Value::Str(s) => Some(s.as_bytes().to_vec()),
            Value::Int(_) | Value::Bool(_) => Some(value.to_py_str().into_bytes()),
            Value::List(items) | Value::Tuple(items) => byte_sequence(items.iter()),
            Value::Dict(items) => byte_sequence(items.iter().map(|(k, _)| k)),
            _ => None,
        };
        if converted.is_none() {
            args.log_warn(format!(
                "variable {} is of type \"{}\", unable to convert to byte string - data is lost",
                name,
                value.type_name()
            ));
        }
        out.emit(converted.unwrap_or_default());
        Ok(())
    }
}

/// The names that `LazyMetaOracle.variable_names` yields.
fn variable_names(chunk: &Chunk) -> Vec<String> {
    std::iter::once(meta::INDEX.to_string()).chain(chunk.meta.current.keys().cloned()).collect()
}

/// Removes meta variables from the current frame.
#[derive(Default)]
pub struct Rmv;

impl Unit for Rmv {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut names = strings(args, "names")?;
        if names.is_empty() {
            names = variable_names(data);
        }
        for name in &names {
            data.meta.discard(name);
        }
        out.pass(data);
        Ok(())
    }
}

/// A port of `LazyMetaOracle.get_scope`; `None` if the chunk does not have the variable.
fn get_scope(chunk: &Chunk, key: &str) -> Option<i64> {
    let value = chunk.meta.current.get(key)?;
    let scope = chunk.meta.scope as i64;
    let Some(stack) = chunk.meta.history.get(key) else { return Some(scope) };
    for (k, slot) in stack.iter().rev().enumerate() {
        let mut slot = slot;
        let resolved = loop {
            match slot {
                Slot::Link(next) => slot = &stack[*next],
                Slot::Val(v) => break v,
            }
        };
        if resolved.as_ref().map_or(false, |v| util::same(v, value)) {
            continue;
        }
        return Some(scope - k as i64 + 1);
    }
    Some(scope)
}

/// Moves meta variables into the scope of the parent frame.
#[derive(Default)]
pub struct Mvg;

impl Unit for Mvg {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        // A chunk outside of any frame has no variables that could be moved.
        if data.scope() == 0 {
            out.pass(data);
            return Ok(());
        }
        let nest = args.generic.nesting as i64;
        let spot = if nest < 0 && !args.flag("top") { data.meta.scope as i64 + nest } else { 1 };
        let mut names = strings(args, "names")?;
        if names.is_empty() {
            names = variable_names(data);
        }
        for name in &names {
            // A variable that is not defined is skipped.
            let Some(scope) = get_scope(data, name) else { continue };
            if scope <= spot {
                continue;
            }
            data.meta.set_scope(name, spot.max(1) as usize)?;
        }
        out.pass(data);
        Ok(())
    }
}

/// Swaps the contents of a variable with the contents of the chunk or with another variable.
#[derive(Default)]
pub struct Swap;

fn swap(chunk: &mut Chunk, src: &str, dst: Option<&str>) -> Result<()> {
    let Some(dst) = dst else {
        let value = match chunk.meta.stored(src) {
            None => Vec::new(),
            Some(Value::Bytes(b)) => b.clone(),
            Some(Value::Str(s)) => s.as_bytes().to_vec(),
            Some(other) => {
                return Err(Error::Value(format!(
                    "Unable to swap data with variable {} because it has type {}.",
                    src,
                    other.type_name()
                )));
            }
        };
        if chunk.data.is_empty() {
            chunk.meta.discard(src);
        } else {
            let data = Value::Bytes(std::mem::take(&mut chunk.data));
            chunk.meta.set(src, data);
        }
        chunk.data = value;
        return Ok(());
    };
    let value = chunk.meta.stored(src).cloned().ok_or_else(|| Error::Key(format!("The variable {} does not exist.", src)))?;
    chunk.meta.discard(src);
    match chunk.meta.stored(dst).cloned() {
        None => chunk.meta.set(dst, value),
        Some(other) => {
            chunk.meta.discard(dst);
            chunk.meta.set(src, other);
            chunk.meta.set(dst, value);
        }
    }
    Ok(())
}

impl Unit for Swap {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        util::check_variable_name(args.str("src")?)?;
        if let Some(dst) = args.opt_str("dst")? {
            util::check_variable_name(dst)?;
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        util::generate(move |queue| {
            let Some(mut chunk) = util::pull(&mut chunks)? else { return Ok(false) };
            if chunk.visible() {
                let args = args.get();
                swap(&mut chunk, args.str("src")?, args.opt_str("dst")?)?;
            }
            queue.push_back(chunk);
            Ok(true)
        })
    }
}

/// Scans the frame, threading an accumulator through the chunks.
#[derive(Default)]
pub struct Scan;

struct Register {
    name: String,
    expression: String,
    value: Option<Value>,
}

/// Evaluates the update expression of a register: a port of calling a reversed
/// `DelayedNumSeqArgument` on the chunk.
fn update(expression: &str, chunk: &mut Chunk) -> Result<Value> {
    let chain = Delayed::parse(expression, Kind::NumSeq { typecheck: true }, true, None)?;
    let value = chain.evaluate(Some(chunk))?;
    Ok(match multibin::finish_numseq(value, expression, true)? {
        HVal::Seq(NumSeq::Repeat(i)) => Value::Int(i),
        HVal::Seq(NumSeq::Bytes(b)) => Value::Bytes(b),
        HVal::Seq(NumSeq::List(items)) => Value::List(items.into_iter().map(Value::Int).collect()),
        HVal::Seq(NumSeq::Lazy(..)) => {
            return Err(Error::Value("cannot store an unbounded sequence in a variable".into()));
        }
        HVal::V(v) => v,
    })
}

/// The neutral elements that stand in for a register that has no value yet. The reference
/// implementation uses a wildcard object that becomes the neutral element of the type that it
/// is combined with; the expression evaluator has no such value, so the candidates are tried
/// in turn and the first one that the expression accepts is used.
fn neutral_elements() -> [Value; 2] {
    [Value::Int(BigInt::from(0)), Value::Bytes(Vec::new())]
}

impl Unit for Scan {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if args.list("registers").is_empty() {
            return Err(Error::Value("At least one register must be specified.".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let mut registers: Option<Vec<Register>> = None;
        util::generate(move |queue| {
            if registers.is_none() {
                let mut parsed = Vec::new();
                for spec in strings(&args.get(), "registers")? {
                    let Some((name, expression)) = spec.split_once('=') else {
                        return Err(Error::Value(String::new()));
                    };
                    parsed.push(Register { name: name.to_string(), expression: expression.to_string(), value: None });
                }
                registers = Some(parsed);
            }
            let registers = registers.as_mut().unwrap();
            let Some(mut chunk) = util::pull(&mut chunks)? else { return Ok(false) };
            if !chunk.visible() {
                queue.push_back(chunk);
                return Ok(true);
            }
            let mut empty: Vec<String> = Vec::new();
            for register in registers.iter() {
                match &register.value {
                    Some(value) => chunk.meta.set(&register.name, value.clone()),
                    None => {
                        if !chunk.meta.contains(&register.name) && !empty.contains(&register.name) {
                            empty.push(register.name.clone());
                        }
                    }
                }
            }
            for register in registers.iter_mut() {
                let value = if empty.is_empty() {
                    update(&register.expression, &mut chunk)?
                } else {
                    let mut result = Err(Error::Value(String::new()));
                    for neutral in neutral_elements() {
                        let mut trial = chunk.clone();
                        for name in &empty {
                            trial.meta.set(name, neutral.clone());
                        }
                        result = update(&register.expression, &mut trial);
                        if result.is_ok() {
                            for name in &empty {
                                trial.meta.discard(name);
                            }
                            chunk = trial;
                            break;
                        }
                    }
                    result?
                };
                chunk.meta.set(&register.name, value.clone());
                register.value = Some(value);
                empty.retain(|name| name != &register.name);
            }
            queue.push_back(chunk);
            Ok(true)
        })
    }
}
