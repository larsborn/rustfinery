//! Small units that rearrange the bytes of a chunk: `cca`, `ccp`, `rep`, `snip`.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

use crate::args::multibin::{NumSeq, SliceVal};
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Appends a given binary string to the input data.
#[derive(Default)]
pub struct Cca;

impl Unit for Cca {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        data.data.extend_from_slice(args.bytes("data")?);
        out.pass(data);
        Ok(())
    }
}

/// Prepends a given binary string to the input data.
#[derive(Default)]
pub struct Ccp;

impl Unit for Ccp {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut joined = args.bytes("data")?.to_vec();
        joined.extend_from_slice(&data.data);
        data.data = joined;
        out.pass(data);
        Ok(())
    }
}

/// Duplicates the input data a given number of times.
#[derive(Default)]
pub struct Rep;

impl Unit for Rep {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let too_many = || Error::Value("the number of repetitions is too large".into());
        let count = args.get("count");
        let integer = match count {
            Arg::Int(i) | Arg::Seq(NumSeq::Repeat(i)) => Some(i.clone()),
            _ => None,
        };
        let items: Option<Vec<BigInt>> = match count {
            Arg::Seq(seq) if integer.is_none() => {
                if seq.infinite() {
                    return Err(Error::Value("cannot repeat the input for every item of an unbounded sequence".into()));
                }
                Some(seq.iter().collect())
            }
            _ => None,
        };
        let total = match (&integer, &items) {
            (Some(i), _) if i.is_negative() => 0,
            (Some(i), _) => i.to_usize().ok_or_else(too_many)?,
            (None, Some(items)) => items.len(),
            (None, None) => return Err(Error::Critical(format!("invalid repetition count: {:?}", count))),
        };
        if args.generic.squeeze {
            let size = data.data.len().checked_mul(total).ok_or_else(too_many)?;
            let mut repeated = Vec::with_capacity(size);
            for _ in 0..total {
                repeated.extend_from_slice(&data.data);
            }
            out.emit(repeated);
            return Ok(());
        }
        let label = args.opt_str("label")?.unwrap_or("");
        if label.is_empty() {
            for _ in 0..total {
                out.pass(data);
            }
            return Ok(());
        }
        let counters: Vec<BigInt> = match items {
            Some(items) => items,
            None => (0..total).map(BigInt::from).collect(),
        };
        for counter in counters {
            data.meta.set(label, Value::Int(counter));
            out.pass(data);
        }
        Ok(())
    }
}

/// Extracts data from input using Python slice syntax.
#[derive(Default)]
pub struct Snip;

impl Unit for Snip {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let stream = args.flag("stream");
        let remove = args.flag("remove");
        let length = args.flag("length");
        let slices = args.slices("slices")?;
        let size = BigInt::from(data.data.len());
        let nonzero = |v: &Option<BigInt>| v.as_ref().map_or(false, |v| !num_traits::Zero::is_zero(v));
        // The reference implementation tests `b.step or 1 < 0`, which is true for every slice
        // that has a step at all; see PYTHON_BUGS.md.
        if stream && slices.iter().any(|s| matches!(s, SliceVal::Slice(_, _, step) if nonzero(step))) {
            return Err(Error::Value("Streaming is incompatible with negative step slices.".into()));
        }
        let mut offset = BigInt::from(0);
        for bounds in slices {
            let (mut start, mut stop, step) = match bounds {
                SliceVal::Slice(a, b, c) => (a, b, c),
                SliceVal::Int(i) => (Some(i.clone()), Some(i + 1), None),
            };
            let negative = step.as_ref().map_or(false, |s| s.is_negative());
            if length {
                if let Some(end) = stop.as_mut() {
                    match &start {
                        None => {
                            if negative {
                                *end += &size;
                            }
                        }
                        Some(begin) => *end += begin,
                    }
                }
            }
            if stream {
                let begin = start.clone().filter(|v| nonzero(&Some(v.clone()))).unwrap_or_default() + &offset;
                let end = stop.clone().filter(|v| nonzero(&Some(v.clone()))).unwrap_or_else(|| size.clone()) + &offset;
                start = Some(begin);
                stop = Some(end);
            }
            let selection = SliceVal::Slice(start, stop.clone(), step);
            if remove {
                let mut rest = data.data.clone();
                selection.delete(&mut rest)?;
                out.emit(rest);
            } else {
                out.emit(selection.apply(&data.data)?);
            }
            if stream {
                offset = stop.unwrap_or_default();
            }
        }
        Ok(())
    }
}
