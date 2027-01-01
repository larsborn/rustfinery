//! Units that apply something to chunks repeatedly or insert chunks: `loop`, `reduce`, `pad`,
//! `qb`, `qf`.

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::args::multibin::{Delayed, Kind};
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};
use crate::value::{self, Value};

use super::util;

/// Reports a suffix that uses a unit which is not implemented yet when the unit is built: the
/// frame engine would otherwise treat that like any other failure of the suffix.
fn unimplemented_handler(suffix: &str) -> Result<()> {
    match Delayed::parse(suffix, Kind::Binary, true, Some(Vec::new())) {
        Err(Error::NotImplemented(what)) => Err(Error::NotImplemented(what)),
        _ => Ok(()),
    }
}

/// Applies a multibin suffix to the input chunk repeatedly.
#[derive(Default)]
pub struct Loop;

impl Unit for Loop {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        unimplemented_handler(args.str("statements")?)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let count = args.int("iterations")?;
        let statements = args.str("statements")?;
        // `RegexUnit._make_matcher`: without -M a dot matches line breaks; -U matches the whole data.
        let matcher = |name: &str| -> Result<Option<crate::pyre::Regex>> {
            let Some(pattern) = args.opt_bytes(name)? else { return Ok(None) };
            use crate::pyre::Flags;
            let mut flags = if args.flag("multiline") { Flags::MULTILINE } else { Flags::DOTALL };
            if args.flag("ignorecase") {
                flags |= Flags::IGNORECASE;
            }
            Ok(Some(crate::pyre::Regex::new(pattern, flags)?))
        };
        let full = args.flag("fullmatch");
        let hit = |regex: &crate::pyre::Regex, data: &[u8]| {
            if full {
                regex.fullmatch(data, 0, usize::MAX).is_some()
            } else {
                regex.search(data, 0, usize::MAX).is_some()
            }
        };
        let while_ = matcher("do_while")?;
        let until = matcher("do_until")?;
        let width = count.to_string().len();
        let mut k = BigInt::zero();
        while k < count {
            if let Some(regex) = &while_ {
                if !hit(regex, &data.data) {
                    args.log_info(format!("step {:0width$}: stopping, while-condition violated", k, width = width));
                    break;
                }
            }
            if let Some(regex) = &until {
                if hit(regex, &data.data) {
                    args.log_info(format!("step {:0width$}: stopping, until-condition satisfied", k, width = width));
                    break;
                }
            }
            match util::apply_suffix(statements, data) {
                Ok(result) if result.is_empty() => break,
                Ok(result) => data.data = result,
                Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
                Err(_) => {
                    return Err(Error::Partial {
                        message: format!("Stopped after {} steps, increase verbosity for additional details.", k),
                        partial: data.data.clone(),
                    });
                }
            }
            k += 1;
        }
        out.pass(data);
        Ok(())
    }
}

/// Applies a multibin suffix repeatedly to reduce a complete frame to a single chunk.
#[derive(Default)]
pub struct Reduce;

impl Unit for Reduce {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        unimplemented_handler(args.str("suffix")?)
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let mut accu: Option<Chunk> = None;
        let mut reduced = BigInt::zero();
        let mut finished = false;
        util::generate(move |queue| {
            if finished {
                // The chunks that remain after the reduction are passed on.
                return Ok(match util::pull(&mut chunks)? {
                    Some(chunk) => {
                        queue.push_back(chunk);
                        true
                    }
                    None => false,
                });
            }
            let args = args.get();
            let just = args.int("just")?;
            let name = args.str("temp")?;
            if accu.is_none() {
                let Some(chunk) = util::pull(&mut chunks)? else { return Ok(false) };
                if chunk.visible() {
                    accu = Some(chunk);
                } else {
                    queue.push_back(chunk);
                }
                return Ok(true);
            }
            let total = accu.as_mut().unwrap();
            if let Some(mut chunk) = util::pull(&mut chunks)? {
                if !chunk.visible() {
                    queue.push_back(chunk);
                    return Ok(true);
                }
                chunk.meta.set(name, Value::Bytes(total.data.clone()));
                total.data = util::apply_suffix(args.str("suffix")?, &mut chunk)?;
                reduced += 1;
                if reduced != just {
                    return Ok(true);
                }
            }
            let mut total = accu.take().unwrap();
            total.meta.discard(name);
            queue.push_back(total);
            finished = true;
            Ok(true)
        })
    }
}

/// Pads the input data to a multiple of a block size or to an absolute size.
#[derive(Default)]
pub struct Pad;

impl Unit for Pad {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let width = args.int("width")?;
        let length = BigInt::from(data.data.len());
        if args.flag("absolute") && length >= width {
            out.pass(data);
            return Ok(());
        }
        let length = Value::Int(length);
        let width = Value::Int(width);
        let q = value::floordiv(&length, &width)?.as_int().unwrap_or_default();
        let r = value::modulo(&length, &width)?.as_int().unwrap_or_default();
        let blocks = if r.is_zero() { q } else { q + 1 };
        let size = blocks * width.as_int().unwrap_or_default();
        let missing = size - length.as_int().unwrap_or_default();
        if missing <= BigInt::zero() {
            out.pass(data);
            return Ok(());
        }
        let missing = missing.to_usize().ok_or_else(|| Error::Overflow("cannot fit 'int' into an index-sized integer".into()))?;
        let mut padding = args.bytes("padding")?.to_vec();
        if missing > padding.len() {
            if padding.is_empty() {
                return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
            }
            // `(sequence * (missing // len(sequence) + 1))`: one extra repeat so the slice below
            // always has at least `missing` bytes to take.
            padding = padding.repeat(missing / padding.len() + 1);
        }
        padding.truncate(missing);
        if args.flag("left") {
            padding.extend_from_slice(&data.data);
            out.emit(padding);
        } else {
            data.data.extend_from_slice(&padding);
            out.pass(data);
        }
        Ok(())
    }
}

/// Inserts new chunks at the beginning (`qf`) or at the end (`qb`) of the current frame.
fn queue(mut chunks: ChunkIter, args: &Shared, front: bool) -> ChunkIter {
    let args = args.clone();
    let mut template: Option<Chunk> = None;
    util::generate(move |queue| {
        let insert = |queue: &mut std::collections::VecDeque<Chunk>, template: &Chunk| -> Result<()> {
            let args = args.get();
            let mut items: Vec<Vec<u8>> = Vec::new();
            for item in args.list("data") {
                match item {
                    Arg::Bytes(data) => items.push(data.clone()),
                    other => return Err(Error::Critical(format!("the queued data was not evaluated: {:?}", other))),
                }
            }
            if items.is_empty() {
                items.push(Vec::new());
            }
            for data in items {
                let mut chunk = template.shell(true);
                chunk.meta.index = None;
                chunk.set_visible(true)?;
                chunk.data = data;
                queue.push_back(chunk);
            }
            Ok(())
        };
        let Some(template) = &template else {
            let Some(head) = util::pull(&mut chunks)? else {
                return Err(Error::Value("unexpected empty frame: cannot determine depth".into()));
            };
            let shell = head.shell(true);
            if front {
                insert(queue, &shell)?;
            }
            queue.push_back(head);
            template = Some(shell);
            return Ok(true);
        };
        match util::pull(&mut chunks)? {
            Some(chunk) => {
                queue.push_back(chunk);
                Ok(true)
            }
            None => {
                if !front {
                    insert(queue, template)?;
                }
                Ok(false)
            }
        }
    })
}

/// Inserts new chunks at the beginning of the current frame.
#[derive(Default)]
pub struct Qf;

/// Inserts new chunks at the end of the current frame.
#[derive(Default)]
pub struct Qb;

impl Unit for Qf {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, chunks: ChunkIter, args: &Shared) -> ChunkIter {
        queue(chunks, args, true)
    }
}

impl Unit for Qb {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, chunks: ChunkIter, args: &Shared) -> ChunkIter {
        queue(chunks, args, false)
    }
}
