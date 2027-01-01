//! Units whose filter collects chunks of the frame and hands them to `process` together:
//! `group`, `groupby`, `jamv`, `transpose`, `urn`.
//!
//! In the reference implementation, the filter attaches the collected chunks to the chunk that
//! it yields (`Chunk.temp`). Here, the filter stores them in a slot that it shares with
//! `process` right before it yields that chunk; the frame engine processes a chunk before it
//! asks the filter for the next one.

use std::cell::RefCell;
use std::rc::Rc;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::args::multibin::{self, SliceVal};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};
use crate::value::Value;

use super::util::{self, Key};

type Slot<T> = Rc<RefCell<Option<T>>>;

/// Emits the chunks that the filter collected: the first one is the input chunk itself.
fn emit_members(data: &Chunk, members: Vec<Chunk>, out: &mut Out) {
    for (k, member) in members.into_iter().enumerate() {
        if k == 0 {
            out.pass(data);
        } else {
            out.emit_chunk(member);
        }
    }
}

/// Groups incoming chunks into frames of the given size.
#[derive(Default)]
pub struct Group {
    members: Slot<Vec<Chunk>>,
}

impl Unit for Group {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        if let Some(members) = self.members.borrow_mut().take() {
            emit_members(data, members, out);
        }
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let slot = self.members.clone();
        let mut members: Vec<Chunk> = Vec::new();
        util::generate(move |queue| {
            let size = args.get().int("size")?;
            loop {
                let Some(chunk) = util::pull(&mut chunks)? else { break };
                if !chunk.visible() {
                    queue.push_back(chunk);
                    return Ok(true);
                }
                members.push(chunk);
                if BigInt::from(members.len()) < size {
                    continue;
                }
                queue.push_back(members[0].clone());
                *slot.borrow_mut() = Some(std::mem::take(&mut members));
                return Ok(true);
            }
            if !members.is_empty() {
                queue.push_back(members[0].clone());
                *slot.borrow_mut() = Some(std::mem::take(&mut members));
            }
            Ok(false)
        })
    }
}

/// Groups incoming chunks by the contents of a meta variable.
#[derive(Default)]
pub struct Groupby {
    members: Slot<Vec<Chunk>>,
}

impl Unit for Groupby {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        util::check_variable_name(args.str("name")?)
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let members = self.members.borrow_mut().take();
        let Some(members) = members else {
            return Err(Error::Type("'NoneType' object is not iterable".into()));
        };
        emit_members(data, members, out);
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let slot = self.members.clone();
        let mut groups: IndexMap<Key, Vec<Chunk>> = IndexMap::new();
        let mut collected: Option<std::vec::IntoIter<Vec<Chunk>>> = None;
        util::generate(move |queue| {
            if collected.is_none() {
                let args = args.get();
                let name = args.str("name")?;
                loop {
                    let Some(chunk) = util::pull(&mut chunks)? else { break };
                    if !chunk.visible() {
                        queue.push_back(chunk);
                        return Ok(true);
                    }
                    let value = match chunk.meta.stored(name) {
                        Some(Value::Str(s)) => Value::Bytes(s.as_bytes().to_vec()),
                        Some(other) => other.clone(),
                        None => Value::None,
                    };
                    groups.entry(Key::of(&value)?).or_default().push(chunk);
                }
                let groups: Vec<Vec<Chunk>> = std::mem::take(&mut groups).into_values().collect();
                collected = Some(groups.into_iter());
            }
            match collected.as_mut().and_then(|groups| groups.next()) {
                Some(members) => {
                    queue.push_back(members[0].clone());
                    *slot.borrow_mut() = Some(members);
                    Ok(true)
                }
                None => Ok(false),
            }
        })
    }
}

/// Interprets the chunks of the frame as rows of a matrix and emits its columns.
#[derive(Default)]
pub struct Transpose {
    rows: Slot<Vec<Vec<u8>>>,
}

impl Unit for Transpose {
    fn process(&mut self, _data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let rows = self.rows.borrow_mut().take();
        let Some(mut rows) = rows else { return Ok(()) };
        if rows.is_empty() {
            return Ok(());
        }
        let width = rows.iter().map(Vec::len).max().unwrap_or(0);
        let padding = args.bytes("padding")?;
        if !padding.is_empty() {
            for row in rows.iter_mut() {
                while row.len() < width {
                    row.extend_from_slice(padding);
                }
                row.truncate(width);
            }
        }
        for k in 0..width {
            let column: Vec<u8> = rows.iter().filter(|row| row.len() > k).map(|row| row[k]).collect();
            out.emit(column);
        }
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, _args: &Shared) -> ChunkIter {
        let slot = self.rows.clone();
        let mut rows: Vec<Vec<u8>> = Vec::new();
        let mut matrix: Option<Chunk> = None;
        util::generate(move |queue| {
            loop {
                let Some(chunk) = util::pull(&mut chunks)? else { break };
                if !chunk.visible() {
                    queue.push_back(chunk);
                    return Ok(true);
                }
                rows.push(chunk.data.clone());
                if matrix.is_none() {
                    matrix = Some(chunk);
                }
            }
            if let Some(matrix) = matrix.take() {
                *slot.borrow_mut() = Some(std::mem::take(&mut rows));
                queue.push_back(matrix);
            }
            Ok(false)
        })
    }
}

/// How the sequences of `urn` are drawn; these are the generators of Python's `itertools`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Draw {
    Product,
    Combinations,
    CombinationsWithReplacement,
    Permutations,
}

/// Generates the index tuples of one of the `itertools` generators, in their order.
struct Draws {
    method: Draw,
    n: usize,
    r: usize,
    indices: Vec<usize>,
    cycles: Vec<usize>,
    started: bool,
    done: bool,
}

impl Draws {
    fn new(method: Draw, n: usize, r: usize) -> Draws {
        let indices = match method {
            Draw::Product | Draw::CombinationsWithReplacement => vec![0; r],
            Draw::Combinations => (0..r).collect(),
            Draw::Permutations => (0..n).collect(),
        };
        let cycles = if method == Draw::Permutations && r <= n { (n - r + 1..=n).rev().collect() } else { Vec::new() };
        let empty = match method {
            Draw::Product | Draw::CombinationsWithReplacement => n == 0 && r > 0,
            Draw::Combinations | Draw::Permutations => r > n,
        };
        Draws { method, n, r, indices, cycles, started: false, done: empty }
    }

    fn current(&self) -> Vec<usize> {
        self.indices[..self.r].to_vec()
    }
}

impl Iterator for Draws {
    type Item = Vec<usize>;

    fn next(&mut self) -> Option<Vec<usize>> {
        if self.done {
            return None;
        }
        if !self.started {
            self.started = true;
            return Some(self.current());
        }
        let (n, r) = (self.n, self.r);
        match self.method {
            Draw::Product => {
                let mut k = r;
                loop {
                    if k == 0 {
                        self.done = true;
                        return None;
                    }
                    k -= 1;
                    if self.indices[k] + 1 < n {
                        self.indices[k] += 1;
                        break;
                    }
                    self.indices[k] = 0;
                }
            }
            Draw::Combinations => {
                let Some(i) = (0..r).rev().find(|&i| self.indices[i] != i + n - r) else {
                    self.done = true;
                    return None;
                };
                self.indices[i] += 1;
                for j in i + 1..r {
                    self.indices[j] = self.indices[j - 1] + 1;
                }
            }
            Draw::CombinationsWithReplacement => {
                let Some(i) = (0..r).rev().find(|&i| self.indices[i] != n - 1) else {
                    self.done = true;
                    return None;
                };
                let value = self.indices[i] + 1;
                for j in i..r {
                    self.indices[j] = value;
                }
            }
            Draw::Permutations => {
                let mut advanced = false;
                for i in (0..r).rev() {
                    self.cycles[i] -= 1;
                    if self.cycles[i] == 0 {
                        let moved = self.indices.remove(i);
                        self.indices.push(moved);
                        self.cycles[i] = n - i;
                    } else {
                        let j = n - self.cycles[i];
                        self.indices.swap(i, j);
                        advanced = true;
                        break;
                    }
                }
                if !advanced {
                    self.done = true;
                    return None;
                }
            }
        }
        Some(self.current())
    }
}

/// Treats the chunks of the frame as items in an urn and produces every sequence of draws.
#[derive(Default)]
pub struct Urn {
    drawn: Slot<Vec<Vec<u8>>>,
}

struct UrnState {
    head: Chunk,
    buffer: Vec<Vec<u8>>,
    method: Draw,
    /// The lengths of the sequences that remain: start, stop and step of a range.
    lengths: (BigInt, BigInt, BigInt),
    draws: Option<Draws>,
}

impl Unit for Urn {
    fn process(&mut self, _data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let drawn = self.drawn.borrow_mut().take();
        let Some(drawn) = drawn else {
            return Err(Error::Type("'NoneType' object is not iterable".into()));
        };
        for item in drawn {
            out.emit(item);
        }
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let slot = self.drawn.clone();
        let mut buffer: Vec<Vec<u8>> = Vec::new();
        let mut first: Option<Chunk> = None;
        let mut state: Option<UrnState> = None;
        util::generate(move |queue| {
            if state.is_none() {
                loop {
                    let Some(chunk) = util::pull(&mut chunks)? else { break };
                    if !chunk.visible() {
                        queue.push_back(chunk);
                        return Ok(true);
                    }
                    buffer.push(chunk.data.clone());
                    if first.is_none() {
                        first = Some(chunk);
                    }
                }
                let Some(first) = first.take() else { return Ok(false) };
                let args = args.get();
                let mut head = first.shell(true);
                head.meta.index = None;
                head.meta.set("N", Value::int(buffer.len()));
                let (start, stop, step) = match multibin::sliceobj(args.str("size")?, Some(&head), false, false)? {
                    SliceVal::Slice(a, b, c) => (a, b, c),
                    SliceVal::Int(i) => (Some(i.clone()), Some(i + 1), None),
                };
                let a = start.filter(|v| !v.is_zero()).unwrap_or_else(|| BigInt::from(1));
                let b = stop.filter(|v| !v.is_zero()).unwrap_or_else(|| BigInt::from(buffer.len()));
                let b = b.max(&a + 1);
                let c = step.filter(|v| !v.is_zero()).unwrap_or_else(|| BigInt::from(1));
                // PYTHON_BUGS.md: keep alone ignores the order, keep and sort together do not.
                let method = match (args.flag("sort"), args.flag("keep")) {
                    (false, false) => Draw::Product,
                    (false, true) => Draw::Combinations,
                    (true, false) => Draw::CombinationsWithReplacement,
                    (true, true) => Draw::Permutations,
                };
                state = Some(UrnState { head, buffer: std::mem::take(&mut buffer), method, lengths: (a, b, c), draws: None });
            }
            let state = state.as_mut().unwrap();
            loop {
                if let Some(indices) = state.draws.as_mut().and_then(|draws| draws.next()) {
                    *slot.borrow_mut() = Some(indices.into_iter().map(|k| state.buffer[k].clone()).collect());
                    queue.push_back(state.head.clone());
                    return Ok(true);
                }
                let (a, b, c) = state.lengths.clone();
                let within = if c > BigInt::from(0) { a < b } else { a > b };
                if !within {
                    return Ok(false);
                }
                let Some(length) = a.to_usize() else {
                    return Err(Error::Value("r must be non-negative".into()));
                };
                state.lengths.0 = a + c;
                state.draws = Some(Draws::new(state.method, state.buffer.len(), length));
            }
        })
    }
}

/// Joins all chunks in the current frame by storing each as a meta variable.
#[derive(Default)]
pub struct Jamv {
    variables: Slot<Vec<(String, Vec<u8>)>>,
}

impl Unit for Jamv {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let variables = self.variables.borrow_mut().take();
        let Some(variables) = variables else {
            return Err(Error::Value("this unit can only be used inside a frame".into()));
        };
        for (name, value) in variables {
            data.meta.set(&name, Value::Bytes(value));
        }
        data.data = args.bytes("data")?.to_vec();
        out.pass(data);
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let args = args.clone();
        let slot = self.variables.clone();
        let mut head: Option<Chunk> = None;
        let mut variables: IndexMap<String, Vec<u8>> = IndexMap::new();
        util::generate(move |queue| {
            let spec = args.get().str("name")?.to_string();
            loop {
                let Some(mut chunk) = util::pull(&mut chunks)? else { break };
                if !chunk.visible() {
                    queue.push_back(chunk);
                    return Ok(true);
                }
                let mut used = Vec::new();
                let name = util::format(&spec, &chunk, &mut used)?;
                let name = String::from_utf8(name).map_err(|_| Error::Value("the variable name is not valid utf-8".into()))?;
                if variables.contains_key(&name) {
                    args.get().log_warn(format!("overwriting duplicate variable: {}", name));
                }
                variables.insert(name, chunk.data.clone());
                if head.is_none() {
                    for name in &used {
                        chunk.meta.discard(name);
                    }
                    head = Some(chunk);
                }
            }
            // PYTHON_BUGS.md: a frame whose first visible chunk is empty yields nothing.
            if let Some(head) = head.take().filter(|head| !head.data.is_empty()) {
                *slot.borrow_mut() = Some(std::mem::take(&mut variables).into_iter().collect());
                queue.push_back(head);
            }
            Ok(false)
        })
    }
}
