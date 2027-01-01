use std::cell::RefCell;
use std::rc::Rc;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::FromPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};
use crate::value::{self, Value};

use super::util;

/// The chunks that were counted so far, each with its count, and the part of the frame tree
/// that they were counted in.
#[derive(Default)]
struct Store {
    trunk: Option<Vec<u32>>,
    counts: IndexMap<Vec<u8>, (Chunk, BigInt)>,
}

/// Counts chunk occurrences across multiple frames.
#[derive(Default)]
pub struct Xfcc {
    store: Rc<RefCell<Store>>,
}

/// The chunks that were counted, each labelled with its count; a port of `xfcc.finish`.
fn counted(store: &RefCell<Store>, args: &Args) -> Result<Vec<Chunk>> {
    let name = args.str("variable")?;
    let relative = args.flag("relative");
    let counts = std::mem::take(&mut store.borrow_mut().counts);
    let maximum = counts.values().map(|(_, count)| count.clone()).max().unwrap_or_default();
    let mut out = Vec::with_capacity(counts.len());
    for (index, (_, (mut chunk, count))) in counts.into_iter().enumerate() {
        let count = if relative { value::truediv(&Value::Int(count), &Value::Int(maximum.clone()))? } else { Value::Int(count) };
        let depth = chunk.path.len();
        chunk.path[depth - 2] = 0;
        chunk.path[depth - 1] = index as u32;
        chunk.meta.set(name, count);
        chunk.meta.set_scope(name, chunk.scope() - 1)?;
        out.push(chunk);
    }
    Ok(out)
}

/// The number of occurrences that a chunk stands for.
fn occurrences(chunk: &Chunk, name: &str) -> Result<BigInt> {
    let invalid = |text: &str| Error::Value(format!("invalid literal for int() with base 10: {}", value::str_repr(text)));
    Ok(match util::lookup(chunk, name) {
        Some(Value::Int(count)) => count,
        Some(Value::Bool(b)) => BigInt::from(b as u8),
        Some(Value::Float(f)) => match BigInt::from_f64(f.trunc()) {
            Some(count) => count,
            None if f.is_nan() => return Err(Error::Value("cannot convert float NaN to integer".into())),
            None => return Err(Error::Overflow("cannot convert float infinity to integer".into())),
        },
        Some(Value::Bytes(digits)) => {
            let text = String::from_utf8_lossy(&digits).to_string();
            text.trim().replace('_', "").parse::<BigInt>().map_err(|_| invalid(&text))?
        }
        Some(Value::Str(text)) => text.trim().replace('_', "").parse::<BigInt>().map_err(|_| invalid(&text))?,
        _ => BigInt::from(1),
    })
}

impl Unit for Xfcc {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn finish(&mut self, args: &Args) -> Result<Vec<Chunk>> {
        counted(&self.store, args)
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let store = self.store.clone();
        let mut started = false;
        let mut passing = false;
        util::generate(move |queue| {
            let Some(chunk) = util::pull(&mut chunks)? else { return Ok(false) };
            if passing {
                queue.push_back(chunk);
                return Ok(true);
            }
            let args = args.get();
            if !started {
                started = true;
                let depth = chunk.path.len();
                if depth < 2 {
                    args.log_warn(format!(
                        "the current frame is nested {} layers deep, at least two layers are required.",
                        depth
                    ));
                    passing = true;
                    queue.push_back(chunk);
                    return Ok(true);
                }
                let trunk = chunk.path[..depth - 2].to_vec();
                if store.borrow().trunk.as_ref() != Some(&trunk) {
                    queue.extend(counted(&store, &args)?);
                    store.borrow_mut().trunk = Some(trunk);
                }
            }
            let count = occurrences(&chunk, args.str("variable")?)?;
            let mut store = store.borrow_mut();
            let key = chunk.data.clone();
            store.counts.entry(key).or_insert_with(|| (chunk, BigInt::from(0))).1 += count;
            Ok(true)
        })
    }
}
