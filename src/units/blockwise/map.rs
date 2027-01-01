//! The unit `map`.

use std::collections::{HashMap, HashSet};

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::args::multibin::NumSeq;
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::chunks;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::base;

/// A sequence argument as the unit sees it.
enum Sequence {
    Bytes(Vec<u8>),
    List(Vec<BigInt>),
    /// A single integer, which is not a sequence of known length: only allowed as a default.
    Int(BigInt),
}

fn sequence(arg: &Arg) -> Result<Sequence> {
    Ok(match arg {
        Arg::Seq(NumSeq::Bytes(b)) => Sequence::Bytes(b.clone()),
        Arg::Bytes(b) => Sequence::Bytes(b.clone()),
        Arg::Str(s) => Sequence::Bytes(s.clone().into_bytes()),
        Arg::Seq(NumSeq::List(l)) => Sequence::List(l.clone()),
        Arg::List(items) if items.is_empty() => Sequence::List(Vec::new()),
        Arg::None => Sequence::List(Vec::new()),
        Arg::Seq(NumSeq::Repeat(i)) => Sequence::Int(i.clone()),
        Arg::Int(i) => Sequence::Int(i.clone()),
        _ => return Err(Error::Type("the argument has no length".into())),
    })
}

/// The items of a sequence; byte strings are split into blocks unless the blocks are bytes.
fn items(sequence: Sequence, size: usize) -> Result<Vec<BigInt>> {
    match sequence {
        Sequence::Bytes(b) if size == 1 => Ok(b.into_iter().map(BigInt::from).collect()),
        Sequence::Bytes(b) => Ok(chunks::unpack(&b, size, false, 0, false)),
        Sequence::List(l) => Ok(l),
        // PYTHON_BUGS.md: the reference implementation never returns when the index is a single
        // integer, because it collects the endless repetition of that integer into a set.
        Sequence::Int(_) => Err(Error::Type("object of type 'int' has no len()".into())),
    }
}

/// Replace multiple characters by other characters simultaneously.
#[derive(Default)]
pub struct Map;

fn transform(data: &mut Chunk, args: &Args, out: &mut Out, index: &str, image: &str) -> Result<()> {
    let size = base::blocksize(args)?;
    let index = items(sequence(args.get(index))?, size)?;
    let image = items(sequence(args.get(image))?, size)?;
    let default = match sequence(args.get("default"))? {
        // a single integer repeats forever, unless it is zero: that counts as no default
        Sequence::Int(i) if i.is_zero() => Vec::new(),
        Sequence::Int(i) => vec![i],
        other => items(other, size)?,
    };
    if index.iter().collect::<HashSet<_>>().len() != index.len() {
        return Err(Error::Value("The index sequence contains duplicates.".into()));
    }
    if index.len() > image.len() {
        return Err(Error::Value("The index sequence is longer than the image sequence.".into()));
    }
    if size == 1 {
        let mapping: HashMap<&BigInt, &BigInt> = index.iter().zip(image.iter()).collect();
        let mut table = [0u8; 256];
        for (c, slot) in table.iter_mut().enumerate() {
            *slot = match mapping.get(&BigInt::from(c)) {
                Some(v) => v.to_u8().ok_or_else(|| Error::Value("bytes must be in range(0, 256)".into()))?,
                // PYTHON_BUGS.md: the default value is never used for single bytes; a byte
                // without an image is an error as soon as a default is given.
                None if !default.is_empty() => {
                    return Err(Error::Type("'itertools.cycle' object cannot be interpreted as an integer".into()))
                }
                None => c as u8,
            };
        }
        for b in data.data.iter_mut() {
            *b = table[*b as usize];
        }
        out.pass(data);
        return Ok(());
    }
    let mapping: HashMap<BigInt, BigInt> = index.into_iter().zip(image).collect();
    let whole = data.data.len() / size * size;
    let mut result = Vec::with_capacity(whole);
    let mut position = 0;
    for block in data.data[..whole].chunks(size) {
        let key = crate::value::int_from_bytes(block, false);
        let fallback = if default.is_empty() {
            None
        } else {
            let v = &default[position];
            position = (position + 1) % default.len();
            Some(v)
        };
        match mapping.get(&key).or(fallback) {
            None => result.extend_from_slice(block),
            Some(v) => result.extend(
                base::write_big(v, size, false)
                    .map_err(|_| Error::Overflow(format!("the value {} does not fit into a block", v)))?,
            ),
        }
    }
    out.emit(result);
    Ok(())
}

impl Unit for Map {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        transform(data, args, out, "index", "image")
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        transform(data, args, out, "image", "index")
    }
}
