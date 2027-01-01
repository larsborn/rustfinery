//! Units that select or reorder the chunks of a frame: `dedup`, `max`, `min`, `sorted`.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashSet;

use indexmap::IndexMap;

use crate::args::multibin;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::pyexpr::Expression;
use crate::unit::{Out, Shared, Unit};
use crate::value::{self, Value};

use super::util::{self, Key};

/// Deduplicates the chunks of the current frame.
#[derive(Default)]
pub struct Dedup;

fn identity(chunk: &Chunk, key: Option<&str>) -> Result<Key> {
    match key {
        None => Ok(Key::Bytes(chunk.data.clone())),
        Some(expression) => Key::of(&util::evaluate(expression, chunk)?),
    }
}

impl Unit for Dedup {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let mut seen: HashSet<Key> = HashSet::new();
        let mut counted: IndexMap<Key, (Chunk, u64)> = IndexMap::new();
        util::generate(move |queue| {
            let args = args.get();
            let key = args.opt_str("key")?;
            let count = args.flag("count");
            loop {
                let Some(chunk) = util::pull(&mut chunks)? else { break };
                if !chunk.visible() {
                    queue.push_back(chunk);
                    return Ok(true);
                }
                let uid = identity(&chunk, key)?;
                if count {
                    counted.entry(uid).or_insert((chunk, 0)).1 += 1;
                } else if seen.insert(uid) {
                    queue.push_back(chunk);
                    return Ok(true);
                }
            }
            for (_, (mut chunk, count)) in std::mem::take(&mut counted) {
                chunk.meta.set("count", Value::int(count));
                queue.push_back(chunk);
            }
            Ok(false)
        })
    }
}

/// Picks the maximum of all chunks in the current frame.
#[derive(Default)]
pub struct Max;

/// Picks the minimum of all chunks in the current frame.
#[derive(Default)]
pub struct Min;

fn extreme(mut chunks: ChunkIter, args: &Shared, wanted: Ordering) -> ChunkIter {
    let args = args.clone();
    let mut best: Option<(Chunk, Value)> = None;
    util::generate(move |queue| {
        let args = args.get();
        let key = args.opt_str("key")?;
        let Some(chunk) = util::pull(&mut chunks)? else {
            queue.extend(best.take().map(|(chunk, _)| chunk));
            return Ok(false);
        };
        if !chunk.visible() {
            queue.push_back(chunk);
            return Ok(true);
        }
        let value = match key {
            None => Value::Bytes(chunk.data.clone()),
            // PYTHON_BUGS.md: the key is looked up as a variable name, it is not evaluated.
            Some(key) => util::lookup(&chunk, key).unwrap_or(Value::None),
        };
        let better = match &best {
            None => true,
            Some((_, current)) => match value::compare(&value, current) {
                Ok(ordering) => ordering == Some(wanted),
                // Values that cannot be compared: a chunk without the variable always loses.
                Err(_) => matches!(current, Value::None),
            },
        };
        if better {
            best = Some((chunk, value));
        }
        Ok(true)
    })
}

impl Unit for Max {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, chunks: ChunkIter, args: &Shared) -> ChunkIter {
        extreme(chunks, args, Ordering::Greater)
    }
}

impl Unit for Min {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, chunks: ChunkIter, args: &Shared) -> ChunkIter {
        extreme(chunks, args, Ordering::Less)
    }
}

/// Sorts the chunks of the current frame.
#[derive(Default)]
pub struct Sorted;

fn order(a: &Value, b: &Value) -> Result<Ordering> {
    if value::equals(a, b) {
        return Ok(Ordering::Equal);
    }
    match value::compare(a, b) {
        Ok(ordering) => Ok(ordering.unwrap_or(Ordering::Equal)),
        Err(_) => Err(Error::Type(format!(
            "'<' not supported between instances of '{}' and '{}'",
            a.type_name(),
            b.type_name()
        ))),
    }
}

fn sort(buffer: &mut Vec<Chunk>, key: Option<&Expression>, descending: bool) -> Result<Vec<Chunk>> {
    let mut items: Vec<(Option<Value>, Chunk)> = Vec::with_capacity(buffer.len());
    for chunk in buffer.drain(..) {
        let value = match key {
            None => None,
            Some(key) => Some(key.eval(&|name| multibin::chunk_variable(&chunk, name))?),
        };
        items.push((value, chunk));
    }
    let failure: RefCell<Option<Error>> = RefCell::new(None);
    let compare = |a: &(Option<Value>, Chunk), b: &(Option<Value>, Chunk)| -> Ordering {
        if let (Some(x), Some(y)) = (&a.0, &b.0) {
            match order(x, y) {
                Ok(Ordering::Equal) => {}
                Ok(ordering) => return ordering,
                Err(error) => {
                    failure.borrow_mut().get_or_insert(error);
                    return Ordering::Equal;
                }
            }
        }
        a.1.data.cmp(&b.1.data)
    };
    if descending {
        items.sort_by(|a, b| compare(b, a));
    } else {
        items.sort_by(|a, b| compare(a, b));
    }
    if let Some(error) = failure.into_inner() {
        return Err(error);
    }
    Ok(items.into_iter().map(|(_, chunk)| chunk).collect())
}

impl Unit for Sorted {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let mut buffer: Vec<Chunk> = Vec::new();
        let mut invisibles: Vec<Chunk> = Vec::new();
        let mut key: Option<Option<Expression>> = None;
        util::generate(move |queue| {
            let args = args.get();
            if key.is_none() {
                key = Some(match args.opt_str("key")? {
                    Some(expression) => Some(multibin::parse_expression(expression.trim())?),
                    None => None,
                });
            }
            let expression = key.as_ref().unwrap().as_ref();
            let descending = !args.flag("ascending");
            match util::pull(&mut chunks)? {
                Some(chunk) if chunk.visible() => {
                    queue.extend(invisibles.drain(..));
                    buffer.push(chunk);
                    Ok(true)
                }
                Some(chunk) => {
                    queue.extend(sort(&mut buffer, expression, descending)?);
                    invisibles.push(chunk);
                    Ok(true)
                }
                None => {
                    queue.extend(invisibles.drain(..));
                    queue.extend(sort(&mut buffer, expression, descending)?);
                    Ok(false)
                }
            }
        })
    }
}
