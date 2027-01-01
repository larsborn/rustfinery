//! The generic stream cipher unit: a port of `StreamCipherUnit`.
//!
//! The key stream is XORed onto the data. With `--stateful`, the filter of the unit keeps one
//! key stream for all the chunks of a frame.

use std::cell::RefCell;
use std::rc::Rc;

use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};

use super::core::{check_key_size, KeySizes};

/// The source of a key stream.
pub struct Source {
    /// Produces the next piece of the key stream by appending it to the buffer.
    more: Box<dyn FnMut(&mut Vec<u8>) -> Result<()>>,
    /// Set for the ciphers whose key stream is an object with an `__iter__` method in the
    /// reference rather than a generator: see `KeyStream::reiterate`.
    restart: Option<Box<dyn FnMut()>>,
}

impl Source {
    pub fn new(more: impl FnMut(&mut Vec<u8>) -> Result<()> + 'static) -> Source {
        Source { more: Box::new(more), restart: None }
    }

    pub fn with_restart(mut self, restart: impl FnMut() + 'static) -> Source {
        self.restart = Some(Box::new(restart));
        self
    }
}

pub struct KeyStream {
    source: Source,
    buffer: Vec<u8>,
    position: usize,
    failed: bool,
}

impl KeyStream {
    pub fn new(source: Source) -> KeyStream {
        KeyStream { source, buffer: Vec::new(), position: 0, failed: false }
    }

    /// What `iter(keystream)` does when a stateful unit turns to the next chunk of a frame. A
    /// generator just continues. A cipher object starts a new iteration over its current
    /// state instead: the part of the key stream that was computed but not used is lost, and
    /// the cipher resumes wherever its `__iter__` method begins.
    // PYTHON_BUGS.md: for hc128, rabbit and seal, the key stream of a stateful unit therefore
    // has gaps or repeats itself at the chunk boundaries.
    pub fn reiterate(&mut self) {
        if let Some(restart) = self.source.restart.as_mut() {
            restart();
            self.buffer.clear();
            self.position = 0;
        }
    }

    fn fill(&mut self, count: usize) -> Result<()> {
        if self.failed {
            return Err(Error::Value("iterator too short".into()));
        }
        if self.position > 0 && self.position == self.buffer.len() {
            self.buffer.clear();
            self.position = 0;
        }
        while self.buffer.len() - self.position < count {
            let before = self.buffer.len();
            if let Err(error) = (self.source.more)(&mut self.buffer) {
                self.failed = true;
                return Err(error);
            }
            if self.buffer.len() == before {
                self.failed = true;
                return Err(Error::Value("iterator too short".into()));
            }
        }
        Ok(())
    }

    pub fn skip(&mut self, mut count: usize) -> Result<()> {
        while count > 0 {
            let step = count.min(1 << 16);
            self.fill(step)?;
            self.position += step;
            count -= step;
        }
        Ok(())
    }

    pub fn apply(&mut self, data: &mut [u8]) -> Result<()> {
        for piece in data.chunks_mut(1 << 16) {
            self.fill(piece.len())?;
            for (d, k) in piece.iter_mut().zip(&self.buffer[self.position..]) {
                *d ^= *k;
            }
            self.position += piece.len();
        }
        Ok(())
    }
}

pub trait StreamSpec: Default {
    const NAME: &'static str;
    /// Whether the reference builds the cipher before it asks for the first key stream byte.
    const EAGER: bool = false;

    fn key_sizes(&self) -> Option<KeySizes> {
        None
    }

    fn keystream(&self, args: &Args) -> Result<Source>;
}

#[derive(Default)]
struct State {
    stateful: bool,
    stream: Option<KeyStream>,
    dead: bool,
}

#[derive(Default)]
pub struct StreamUnit<S: StreamSpec> {
    spec: S,
    state: Rc<RefCell<State>>,
}

impl<S: StreamSpec> StreamUnit<S> {
    fn run(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let discard = args.opt_int("discard")?.and_then(|d| d.to_usize()).unwrap_or(0);
        let mut state = self.state.borrow_mut();
        let mut fresh: Option<KeyStream> = None;
        let needed = S::EAGER || discard > 0 || !data.data.is_empty();
        if needed {
            let stream: &mut KeyStream = if state.stateful {
                if state.dead {
                    return Err(Error::Value("iterator too short".into()));
                }
                match state.stream.as_mut() {
                    Some(stream) => stream.reiterate(),
                    None => match self.spec.keystream(args) {
                        Ok(source) => state.stream = Some(KeyStream::new(source)),
                        Err(error) => {
                            state.dead = true;
                            return Err(error);
                        }
                    },
                }
                state.stream.as_mut().unwrap()
            } else {
                fresh.insert(KeyStream::new(self.spec.keystream(args)?))
            };
            stream.skip(discard)?;
            stream.apply(&mut data.data)?;
        }
        out.pass(data);
        Ok(())
    }
}

impl<S: StreamSpec + 'static> Unit for StreamUnit<S> {
    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let state = self.state.clone();
        let args = args.clone();
        let mut started = false;
        let mut done = false;
        Box::new(std::iter::from_fn(move || {
            if done {
                return None;
            }
            if !started {
                started = true;
                let mut state = state.borrow_mut();
                state.stateful = args.get().flag("stateful");
                state.stream = None;
                state.dead = false;
            }
            match chunks.next() {
                None => {
                    done = true;
                    *state.borrow_mut() = State::default();
                    None
                }
                item => item,
            }
        }))
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        if let Some(sizes) = self.spec.key_sizes() {
            check_key_size(S::NAME, args.bytes("key")?.len(), &sizes)?;
        }
        self.run(data, args, out)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        self.run(data, args, out)
    }
}
