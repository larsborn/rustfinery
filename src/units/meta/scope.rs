use std::collections::VecDeque;

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::multibin::SliceVal;
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};

/// Restricts subsequent frame operations to selected chunks only.
#[derive(Default)]
pub struct Scope;

type Slice = (Option<i64>, Option<i64>, i64);

fn slices(args: &Args) -> Result<Vec<Slice>> {
    let bound = |v: &Option<BigInt>| v.as_ref().map(|v| v.to_i64().unwrap_or(if v.is_negative() { i64::MIN } else { i64::MAX }));
    args.slices("slice")?
        .into_iter()
        .map(|s| match s {
            SliceVal::Slice(a, b, c) => {
                let step = c.filter(|c| !c.is_zero()).and_then(|c| c.to_i64()).unwrap_or(1);
                Ok((bound(&a), bound(&b), step))
            }
            SliceVal::Int(i) => {
                let i = i.to_i64().unwrap_or(i64::MAX);
                Ok((Some(i), Some(i.saturating_add(1)), 1))
            }
        })
        .collect()
}

impl Unit for Scope {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let mut items: Vec<Arg> = args.list("slice").to_vec();
        for item in &items {
            if let Arg::Slice(SliceVal::Slice(_, _, Some(step))) = item {
                if step.is_negative() {
                    return Err(Error::Value("negative slice steps are not supported here".into()));
                }
            }
        }
        if items.iter().all(|item| matches!(item, Arg::Slice(_))) {
            let key = |item: &Arg| match item {
                Arg::Slice(SliceVal::Slice(a, b, _)) => (a.clone().unwrap_or_default(), b.clone().unwrap_or_default()),
                Arg::Slice(SliceVal::Int(i)) => (i.clone(), i + 1),
                _ => Default::default(),
            };
            items.sort_by(|x, y| key(y).cmp(&key(x)));
            args.set("slice", Arg::List(items));
        }
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        // Once a negative offset is used, the rest of the frame is read to learn its size.
        let mut consumed: Option<VecDeque<Chunk>> = None;
        let mut size: i64 = 0;
        let mut k: i64 = 0;
        let mut done = false;
        Box::new(std::iter::from_fn(move || {
            if done {
                return None;
            }
            let mut chunk = match consumed.as_mut() {
                Some(buffer) => buffer.pop_front()?,
                None => match chunks.next()? {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        done = true;
                        return Some(Err(error));
                    }
                },
            };
            let current = args.get();
            let visible = current.flag("visible");
            let bounds = match slices(&current) {
                Ok(bounds) => bounds,
                Err(error) => {
                    done = true;
                    return Some(Err(error));
                }
            };
            let mut selected = false;
            for (start, stop, step) in bounds {
                let mut failure = None;
                let mut shift = |offset: Option<i64>, default: i64| -> i64 {
                    let Some(offset) = offset else { return default };
                    if offset >= 0 {
                        return offset;
                    }
                    if consumed.is_none() {
                        let mut buffer = VecDeque::new();
                        for item in chunks.by_ref() {
                            match item {
                                Ok(chunk) => buffer.push_back(chunk),
                                Err(error) => {
                                    failure = Some(error);
                                    break;
                                }
                            }
                        }
                        size = buffer.len() as i64 + k + 1;
                        consumed = Some(buffer);
                    }
                    (offset.saturating_add(size)).max(0)
                };
                let lower = shift(start, 0);
                let upper = shift(stop, k + 1);
                if let Some(error) = failure {
                    done = true;
                    return Some(Err(error));
                }
                if lower <= k && k < upper && (k - lower) % step == 0 {
                    selected = true;
                    break;
                }
            }
            let target = if selected { visible } else { !visible };
            if let Err(error) = chunk.set_visible(target) {
                done = true;
                return Some(Err(error));
            }
            k += 1;
            Some(Ok(chunk))
        }))
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }
}
