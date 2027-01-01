//! Frames: how a unit is applied to nested lists of chunks.
//!
//! A port of `refinery.lib.frame.Framed` and of the error handling in `refinery.units.Unit`.
//! The input of a unit is either one unframed chunk or a frame tree of some depth, flattened
//! into a stream of chunks whose `path` tells which frame each belongs to. The trailing bracket
//! argument of a unit decides whether its outputs open a new layer, stay in the current one,
//! or close layers.
//!
//! Everything here is lazy: a unit pulls its input chunk by chunk, and the `filter` of a unit is
//! advanced only when the unit is ready to process the next chunk. Units rely on this, because
//! their filter and their processing share state.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{inherit, Instance};
use crate::value::Value;

pub type ChunkIter = Box<dyn Iterator<Item = Result<Chunk>>>;

/// The data that flows from one unit to the next, produced on demand.
pub struct Stream {
    /// The depth of the frame tree; `None` for unframed data.
    pub depth: Option<u8>,
    /// Whether the chunks of unframed output are separated by line breaks.
    pub framebreak: bool,
    pub chunks: ChunkIter,
}

/// A stream that has been read to its end.
#[derive(Clone, Debug, Default)]
pub struct Feed {
    pub depth: Option<u8>,
    pub framebreak: bool,
    pub chunks: Vec<Chunk>,
}

impl Stream {
    pub fn unframed(data: impl Into<Vec<u8>>) -> Stream {
        Stream { depth: None, framebreak: false, chunks: Box::new(std::iter::once(Ok(Chunk::new(data)))) }
    }

    /// Reads the stream to its end.
    pub fn collect(self) -> Result<Feed> {
        let mut feed = Feed { depth: self.depth, framebreak: self.framebreak, chunks: Vec::new() };
        for chunk in self.chunks {
            feed.chunks.push(chunk?);
        }
        Ok(feed)
    }

    /// The stream as the next unit in the same process reads it. Unframed output is read to its
    /// end and becomes a single chunk, exactly as if it had been written to a pipe.
    fn into_input(self) -> Result<Stream> {
        if self.depth.is_some() {
            return Ok(self);
        }
        let data = self.collect()?.to_bytes();
        Ok(Stream::unframed(data))
    }
}

impl Feed {
    /// The bytes that a pipeline writes for this output when it is not serialized: the data of
    /// all chunks, with line breaks between the chunks of unframed output that asks for them.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut separate = false;
        for chunk in &self.chunks {
            if self.depth.is_none() {
                if separate {
                    out.push(b'\n');
                }
                separate = self.framebreak && !chunk.data.ends_with(b"\n");
            }
            out.extend_from_slice(&chunk.data);
        }
        out
    }
}

enum Verdict {
    Raise(Error),
    Replace(Option<Vec<u8>>),
}

/// Decides what happens after a unit failed on an input: a port of `Unit._exception_handler`.
fn handle(unit: &Instance, error: Error, data: Option<&Chunk>) -> Verdict {
    // Something that this implementation cannot do yet is never papered over by leniency.
    if matches!(error, Error::NotImplemented(_)) {
        return Verdict::Raise(error);
    }
    let generic = &unit.args().generic;
    // A quiet unit is never detached: its log level is below the level that makes errors reach
    // the caller, so it drops what it cannot process without a word.
    let detached = unit.detached && !generic.quiet;
    if let Error::Partial { partial, .. } = &error {
        if generic.lenient >= 1 {
            return Verdict::Replace(Some(partial.clone()));
        }
        if !detached {
            if !generic.trypass {
                crate::log::log(
                    unit.name(),
                    generic,
                    crate::log::Level::Warning,
                    &format!("A partial result was returned, use the -L switch to retrieve it: {}", error),
                );
            }
            return Verdict::Replace(None);
        }
        return Verdict::Raise(error);
    }
    if generic.lenient >= 1 {
        if let Some(data) = data {
            return Verdict::Replace(Some(data.data.clone()));
        }
    }
    if generic.trypass {
        return Verdict::Replace(None);
    }
    if detached {
        return Verdict::Raise(error);
    }
    if let Error::Critical(message) = &error {
        crate::log::log(
            unit.name(),
            generic,
            crate::log::Level::Warning,
            &format!("critical error, terminating: {}", message),
        );
        return Verdict::Raise(error);
    }
    log(unit, &format!("exception of type {}; {}", error.python_name(), error));
    Verdict::Replace(None)
}

fn log(unit: &Instance, message: &str) {
    crate::log::log(unit.name(), &unit.args().generic, crate::log::Level::Failure, message);
}

/// Whether an error that ends the run of a unit has to reach the caller: a port of
/// `Unit._escapes`. Otherwise the output of the unit simply ends where the error occurred.
pub fn escapes(unit: &Instance, error: &Error) -> bool {
    if matches!(error, Error::Critical(_)) {
        return false;
    }
    matches!(handle(unit, error.clone(), None), Verdict::Raise(_))
}

/// The outputs of the unit for one input chunk, without their place in the frame.
fn generate_bytes(unit: &mut Instance, chunk: &mut Chunk) -> Result<Vec<Chunk>> {
    let acted = unit.act_on(chunk);
    let mut outputs = acted.outputs;
    if let Some(error) = acted.error {
        let message = {
            let text = error.to_string();
            let text = text.trim();
            if text.is_empty() {
                "unknown".to_string()
            } else {
                text.to_string()
            }
        };
        match handle(unit, error, Some(chunk)) {
            Verdict::Raise(e) => return Err(e),
            Verdict::Replace(None) => {}
            Verdict::Replace(Some(data)) => {
                let mut replacement = Chunk::new(data);
                replacement.meta.set("error", Value::Str(message));
                outputs.push(replacement);
            }
        }
    }
    if unit.args().generic.squeeze {
        outputs = merged(outputs).into_iter().collect();
    }
    Ok(outputs)
}

/// Concatenates chunks into at most one chunk that keeps the meta variables they share.
fn merged(pieces: Vec<Chunk>) -> Option<Chunk> {
    let mut it = pieces.into_iter();
    let first = it.next()?;
    let mut rest = it.peekable();
    if rest.peek().is_none() {
        return Some(first);
    }
    let mut merged = first.shell(true);
    merged.data = first.data;
    let mut shared = true;
    for piece in rest {
        if shared {
            merged.intersect(&piece);
            shared = !merged.meta.current.is_empty() || !merged.meta.tempval.is_empty();
        }
        merged.data.extend_from_slice(&piece.data);
    }
    Some(merged)
}

/// The outputs of the unit for one input chunk, placed where the input is and with its meta
/// variables. An invisible chunk is passed on unchanged.
fn results(unit: &mut Instance, mut chunk: Chunk) -> Result<Vec<Chunk>> {
    if !chunk.visible() {
        return Ok(vec![chunk]);
    }
    let origin = if unit.args().generic.squeeze { Some(chunk.shell(true)) } else { None };
    let mut outputs = generate_bytes(unit, &mut chunk)?;
    let parent = origin.as_ref().unwrap_or(&chunk);
    for out in outputs.iter_mut() {
        inherit(out, parent);
    }
    Ok(outputs)
}

/// Reads the input of a unit frame by frame: a port of `FrameUnpacker`.
struct Unpacker {
    source: ChunkIter,
    next_chunk: Option<Chunk>,
    /// Set when the next chunk was handed out; the source is advanced on the next request.
    yielded: bool,
    depth: usize,
    trunk: Vec<u32>,
    check: Vec<u32>,
    finished: bool,
    framed: bool,
    scopable: bool,
}

impl Unpacker {
    fn new(input: Stream) -> Result<Unpacker> {
        let mut unpacker = Unpacker {
            source: input.chunks,
            next_chunk: None,
            yielded: false,
            depth: input.depth.unwrap_or(0) as usize,
            trunk: Vec::new(),
            check: Vec::new(),
            finished: false,
            framed: input.depth.is_some(),
            scopable: true,
        };
        if unpacker.framed {
            unpacker.advance()?;
        } else {
            let mut chunk = match unpacker.source.next() {
                Some(chunk) => chunk?,
                None => Chunk::new(Vec::new()),
            };
            chunk.path.clear();
            chunk.view.clear();
            unpacker.next_chunk = Some(chunk);
        }
        Ok(unpacker)
    }

    fn advance(&mut self) -> Result<bool> {
        self.next_chunk = None;
        self.yielded = false;
        if !self.finished {
            if let Some(chunk) = self.source.next() {
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        self.finished = true;
                        return Err(error);
                    }
                };
                if chunk.scope() != self.depth {
                    self.finished = true;
                    return Err(Error::Critical(format!(
                        "Frame of depth {} contained chunk of scope {}.",
                        self.depth,
                        chunk.scope()
                    )));
                }
                self.check = chunk.path.clone();
                self.scopable = chunk.scopable();
                self.next_chunk = Some(chunk);
                return Ok(true);
            }
        }
        self.finished = true;
        Ok(false)
    }

    fn nextframe(&mut self) -> bool {
        if self.finished {
            return false;
        }
        self.trunk = self.check.clone();
        true
    }

    /// Whether the current frame was fully consumed.
    fn eol(&self) -> bool {
        self.trunk != self.check
    }

    /// Skips what remains of the current frame.
    fn abort(&mut self) -> Result<()> {
        if self.depth > 1 {
            while !self.finished && self.trunk == self.check {
                self.advance()?;
            }
        } else {
            self.source = Box::new(std::iter::empty());
            self.next_chunk = None;
            self.finished = true;
        }
        Ok(())
    }

    /// The next chunk of the current frame.
    fn pull(&mut self) -> Option<Result<Chunk>> {
        if self.yielded {
            if !self.framed {
                self.next_chunk = None;
                self.finished = true;
                self.yielded = false;
                return None;
            }
            if let Err(error) = self.advance() {
                return Some(Err(error));
            }
        }
        if self.finished || (self.framed && self.trunk != self.check) {
            return None;
        }
        self.yielded = true;
        self.next_chunk.take().map(Ok)
    }
}

/// The chunks of the current frame, each labelled with its index in the frame.
struct FrameIter {
    unpacker: Rc<RefCell<Unpacker>>,
    index: usize,
}

impl Iterator for FrameIter {
    type Item = Result<Chunk>;

    fn next(&mut self) -> Option<Result<Chunk>> {
        let item = self.unpacker.borrow_mut().pull()?;
        Some(item.map(|mut chunk| {
            chunk.meta.index = Some(self.index);
            self.index += 1;
            chunk
        }))
    }
}

/// One unit of a pipeline, applied to its input on demand: a port of `Framed.__iter__`.
struct Stage {
    unit: Instance,
    unpacker: Rc<RefCell<Unpacker>>,
    nesting: i32,
    scope: usize,
    framed: bool,
    current: Option<ChunkIter>,
    position: u32,
    queue: VecDeque<Chunk>,
    /// The chunks of the group that is merged next, when frame layers are closed.
    group: Vec<Chunk>,
    done: bool,
}

impl Stage {
    fn place(&mut self, outputs: Vec<Chunk>) -> Result<()> {
        if self.nesting > 0 {
            for chunk in outputs {
                self.queue.push_back(chunk.transfer(self.nesting, self.position)?);
            }
        } else if !self.framed {
            self.queue.extend(outputs);
        } else if self.nesting == 0 {
            for chunk in outputs {
                self.queue.push_back(chunk.transfer(0, 0)?);
            }
        } else if self.scope == 0 {
            for mut chunk in outputs {
                chunk.truncate(0);
                self.queue.push_back(chunk);
            }
        } else {
            let check = self.scope + 1;
            for chunk in outputs {
                let same = match self.group.first() {
                    Some(head) => head.path[..check.min(head.path.len())] == chunk.path[..check.min(chunk.path.len())],
                    None => true,
                };
                if !same {
                    self.flush()?;
                }
                self.group.push(chunk);
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        if let Some(chunk) = merged(std::mem::take(&mut self.group)) {
            self.queue.push_back(chunk.transfer(self.nesting, 0)?);
        }
        Ok(())
    }

    fn feed(&mut self, chunk: Chunk) -> Result<()> {
        let outputs = if self.framed || self.nesting > 0 {
            results(&mut self.unit, chunk)?
        } else {
            let mut chunk = chunk;
            generate_bytes(&mut self.unit, &mut chunk)?
        };
        self.place(outputs)?;
        self.position += 1;
        Ok(())
    }

    fn step(&mut self) -> Result<()> {
        if self.current.is_none() {
            let scopable = {
                let mut unpacker = self.unpacker.borrow_mut();
                if !unpacker.nextframe() {
                    drop(unpacker);
                    self.flush()?;
                    self.done = true;
                    return Ok(());
                }
                unpacker.scopable
            };
            let frame: ChunkIter = Box::new(FrameIter { unpacker: self.unpacker.clone(), index: 0 });
            self.current = Some(if scopable || self.unit.interface.filter_everything {
                self.unit.filter(frame)
            } else {
                frame
            });
            self.position = 0;
        }
        match self.current.as_mut().unwrap().next() {
            Some(chunk) => self.feed(chunk?),
            None => {
                self.current = None;
                let finished = {
                    let mut unpacker = self.unpacker.borrow_mut();
                    if !unpacker.eol() {
                        unpacker.abort()?;
                    }
                    unpacker.finished
                };
                if finished {
                    for chunk in self.unit.finish()? {
                        self.feed(chunk)?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl Iterator for Stage {
    type Item = Result<Chunk>;

    fn next(&mut self) -> Option<Result<Chunk>> {
        loop {
            if let Some(chunk) = self.queue.pop_front() {
                return Some(Ok(chunk));
            }
            if self.done {
                return None;
            }
            if let Err(error) = self.step() {
                self.done = true;
                self.current = None;
                if escapes(&self.unit, &error) {
                    return Some(Err(error));
                }
                return None;
            }
        }
    }
}

/// Applies a unit to a stream. The result is computed as it is read.
pub fn run(unit: Instance, input: Stream) -> Result<Stream> {
    let nesting = unit.args().generic.nesting;
    let input = match input.into_input().and_then(Unpacker::new) {
        Ok(unpacker) => unpacker,
        Err(error) => {
            // An error while the input is opened is handled like an error of the run.
            if escapes(&unit, &error) {
                return Err(error);
            }
            return Ok(Stream { depth: None, framebreak: false, chunks: Box::new(std::iter::empty()) });
        }
    };
    let framed = input.framed;
    let depth = input.depth as i32;
    let scope = (depth + nesting).max(0);
    if scope > 0xFF {
        return Err(Error::Value("Maximum frame depth exceeded.".into()));
    }
    let framebreak = if framed { nesting + depth < 0 } else { nesting < 1 };
    let done = input.finished;
    let stage = Stage {
        unit,
        unpacker: Rc::new(RefCell::new(input)),
        nesting,
        scope: scope as usize,
        framed,
        current: None,
        position: 0,
        queue: VecDeque::new(),
        group: Vec::new(),
        done,
    };
    Ok(Stream { depth: if scope > 0 { Some(scope as u8) } else { None }, framebreak, chunks: Box::new(stage) })
}
