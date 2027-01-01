use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

use crate::args::multibin::SliceVal;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};
use crate::value;

type Slice = (Option<BigInt>, Option<BigInt>, Option<BigInt>);

/// What the filter of `pick` hands to its `process`: for every slice, the filter yields one
/// placeholder chunk, and `process` then takes the selected chunks from the frame.
#[derive(Default)]
struct State {
    slices: VecDeque<Slice>,
    chunks: Option<ChunkIter>,
    accessor: Option<Slice>,
    consumed: bool,
    discarded: i64,
    remaining: Vec<Chunk>,
}

impl State {
    /// Whether the chunks before the end of the current slice are not needed by a later slice.
    fn discardable(&self) -> bool {
        let Some((_, stop, step)) = &self.accessor else { return false };
        let Some(stop) = stop else { return false };
        if !stop.is_positive() {
            return false;
        }
        if step.as_ref().map_or(false, |s| !s.is_positive()) {
            return false;
        }
        self.slices.iter().all(|(start, _, _)| start.as_ref().map_or(false, |s| s >= stop))
    }

    fn pull(&mut self) -> Option<Result<Chunk>> {
        self.chunks.as_mut().and_then(|chunks| chunks.next())
    }
}

/// Selects specific chunks from a frame using Python slice syntax.
#[derive(Default)]
pub struct Pick {
    /// The slices of the units that are shortcuts for `pick` with fixed arguments.
    fixed: Option<Slice>,
    state: Rc<RefCell<State>>,
}

impl Pick {
    fn with(start: Option<i64>, stop: Option<i64>, step: Option<i64>) -> Pick {
        Pick { fixed: Some((start.map(BigInt::from), stop.map(BigInt::from), step.map(BigInt::from))), ..Pick::default() }
    }

    fn slices(&self, args: &Args) -> Result<Vec<Slice>> {
        if let Some(fixed) = &self.fixed {
            return Ok(vec![fixed.clone()]);
        }
        args.slices("bounds")?
            .into_iter()
            .map(|s| match s {
                SliceVal::Slice(a, b, c) => Ok((a, b, c)),
                SliceVal::Int(i) => Ok((Some(i.clone()), Some(i + 1), Some(BigInt::from(1)))),
            })
            .collect()
    }
}

macro_rules! shortcut {
    ($(#[$doc:meta])* $name:ident, $start:expr, $stop:expr, $step:expr) => {
        $(#[$doc])*
        pub struct $name(Pick);

        impl Default for $name {
            fn default() -> $name {
                $name(Pick::with($start, $stop, $step))
            }
        }

        impl Unit for $name {
            fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
                self.0.process(data, args, out)
            }
            fn filter(&mut self, chunks: ChunkIter, args: &Shared) -> ChunkIter {
                self.0.filter(chunks, args)
            }
        }
    };
}

shortcut!(
    /// A shortcut for `pick` with the argument `0:1`.
    P1, Some(0), Some(1), None
);
shortcut!(
    /// A shortcut for `pick` with the argument `0:2`.
    P2, Some(0), Some(2), None
);
shortcut!(
    /// A shortcut for `pick` with the argument `0:3`.
    P3, Some(0), Some(3), None
);
shortcut!(
    /// Reorders the chunks in the current frame in reverse order.
    B2f, None, None, Some(-1)
);

impl Unit for Pick {
    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let state = self.state.clone();
        let args = args.clone();
        let fixed = self.fixed.clone();
        let this = Pick { fixed, state: state.clone() };
        let mut container: Option<Chunk> = None;
        let mut started = false;
        let mut done = false;
        let mut backlog: VecDeque<Chunk> = VecDeque::new();
        Box::new(std::iter::from_fn(move || {
            if done {
                return None;
            }
            if let Some(chunk) = backlog.pop_front() {
                return Some(Ok(chunk));
            }
            if !started {
                started = true;
                let head = match chunks.next() {
                    None => {
                        done = true;
                        return None;
                    }
                    Some(Err(error)) => {
                        done = true;
                        return Some(Err(error));
                    }
                    Some(Ok(head)) => head,
                };
                if head.scope() < 1 {
                    done = true;
                    return Some(Err(Error::Value(
                        "pick cannot be used outside a frame; maybe you meant to use snip?".into(),
                    )));
                }
                let slices = match this.slices(&args.get()) {
                    Ok(slices) => slices,
                    Err(error) => {
                        done = true;
                        return Some(Err(error));
                    }
                };
                let mut placeholder = head.clone();
                placeholder.id = Chunk::new(Vec::new()).id;
                let _ = placeholder.set_visible(true);
                container = Some(placeholder);
                let rest = std::mem::replace(&mut chunks, Box::new(std::iter::empty()));
                let fused: ChunkIter = Box::new(std::iter::once(Ok(head)).chain(rest));
                let mut state = state.borrow_mut();
                *state = State { slices: slices.into(), chunks: Some(fused), ..State::default() };
            }
            let mut state = state.borrow_mut();
            let Some(accessor) = state.slices.pop_front() else {
                done = true;
                return None;
            };
            state.accessor = Some(accessor);
            if !state.consumed && !state.discardable() {
                while let Some(chunk) = state.pull() {
                    match chunk {
                        Err(error) => {
                            done = true;
                            return Some(Err(error));
                        }
                        Ok(chunk) if !chunk.visible() => backlog.push_back(chunk),
                        Ok(chunk) => state.remaining.push(chunk),
                    }
                }
                state.consumed = true;
            }
            backlog.push_back(container.clone()?);
            backlog.pop_front().map(Ok)
        }))
    }

    fn process(&mut self, _data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut state = self.state.borrow_mut();
        let Some((start, stop, step)) = state.accessor.clone() else { return Ok(()) };
        let discarded = BigInt::from(state.discarded);
        let lower = start.map(|v| v - &discarded);
        let upper = stop.map(|v| v - &discarded);
        if state.consumed {
            let (a, b, s) = value::slice_indices(lower.as_ref(), upper.as_ref(), step.as_ref(), state.remaining.len())?;
            for k in value::slice_positions(a, b, s) {
                out.emit_chunk(state.remaining[k].clone());
            }
            return Ok(());
        }
        let mut lower = lower.and_then(|v| v.to_i64()).unwrap_or(0);
        let mut upper = upper.and_then(|v| v.to_i64());
        while lower != 0 {
            match state.pull() {
                None => {
                    upper = None;
                    break;
                }
                Some(chunk) => {
                    let chunk = chunk?;
                    if chunk.visible() {
                        lower -= 1;
                        if let Some(upper) = upper.as_mut() {
                            *upper -= 1;
                        }
                        state.discarded += 1;
                    } else {
                        out.emit_chunk(chunk);
                    }
                }
            }
        }
        let Some(mut upper) = upper else {
            while let Some(chunk) = state.pull() {
                out.emit_chunk(chunk?);
            }
            return Ok(());
        };
        while upper != 0 {
            let Some(chunk) = state.pull() else { break };
            let chunk = chunk?;
            if chunk.visible() {
                upper -= 1;
                state.discarded += 1;
            }
            out.emit_chunk(chunk);
        }
        Ok(())
    }
}
