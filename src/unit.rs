//! Units: the trait that every unit implements, and unit instances built from a command line.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::args::spec::Interface;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::generated::interfaces::INTERFACES;
use crate::value::Value;

/// Collects the outputs that a unit produces for one input chunk.
#[derive(Default)]
pub struct Out {
    pub chunks: Vec<Chunk>,
}

impl Out {
    pub fn emit(&mut self, data: impl Into<Vec<u8>>) {
        self.chunks.push(Chunk::new(data));
    }

    pub fn emit_chunk(&mut self, chunk: Chunk) {
        self.chunks.push(chunk);
    }

    /// Emits the input chunk itself, as a unit does that changes its input and passes it on.
    /// Unlike new data, such a chunk keeps its own place, visibility and meta variables.
    pub fn pass(&mut self, chunk: &Chunk) {
        let mut copy = chunk.clone();
        copy.passed = true;
        self.chunks.push(copy);
    }

    /// Emits data labelled with meta variables.
    pub fn emit_labelled(&mut self, data: impl Into<Vec<u8>>, meta: impl IntoIterator<Item = (&'static str, Value)>) {
        self.chunks.push(Chunk::labelled(data, meta));
    }
}

/// The arguments of a unit as they currently are: each time the unit turns to a new chunk, the
/// arguments that depend on the data are evaluated again. The filter of a unit holds on to this
/// handle to read the arguments that were evaluated for the first visible chunk of the frame.
#[derive(Clone)]
pub struct Shared(Rc<RefCell<Rc<Args>>>);

impl Shared {
    pub fn get(&self) -> Rc<Args> {
        self.0.borrow().clone()
    }
}

/// The behaviour of a unit. Its command line interface is not declared here: it comes from the
/// interface table that is generated from the Python reference implementation.
pub trait Unit {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()>;

    fn reverse(&mut self, _data: &mut Chunk, args: &Args, _out: &mut Out) -> Result<()> {
        Err(Error::Critical(format!("the unit {} has no reverse operation", args.interface.name)))
    }

    /// Whether the unit can process the given data; `None` if it cannot tell.
    fn handles(&self, _data: &[u8]) -> Option<bool> {
        None
    }

    /// Receives the chunks of a frame and returns the chunks to process. The returned iterator
    /// is advanced only when the unit is ready to process the next chunk, so a filter can share
    /// state with `process` through fields of the unit that both refer to.
    fn filter(&mut self, chunks: ChunkIter, _args: &Shared) -> ChunkIter {
        chunks
    }

    /// Chunks to add after the last frame of the input.
    fn finish(&mut self, _args: &Args) -> Result<Vec<Chunk>> {
        Ok(Vec::new())
    }

    /// Checks and prepares the arguments once, when the unit is built; this is what the
    /// constructor of a unit does in the reference implementation.
    fn setup(&mut self, _args: &mut Args) -> Result<()> {
        Ok(())
    }
}

/// An implemented unit: its name and a constructor.
pub struct Entry {
    pub name: &'static str,
    pub new: fn() -> Box<dyn Unit>,
}

fn key(name: &str) -> String {
    name.replace('-', "_")
}

/// The interface of the unit with the given name, whether it is implemented or not.
pub fn interface(name: &str) -> Option<&'static Interface> {
    let key = key(name);
    INTERFACES.binary_search_by(|i| i.name.cmp(key.as_str())).ok().map(|k| &INTERFACES[k])
}

/// Whether the reference implementation has a unit with the given name.
pub fn exists(name: &str) -> bool {
    interface(name).is_some()
}

pub fn entry(name: &str) -> Option<&'static Entry> {
    let key = key(name);
    crate::units::entries().find(|e| e.name == key)
}

pub fn implemented(name: &str) -> bool {
    entry(name).is_some()
}

/// The outputs that a unit produced for one input, and the error that ended it, if any.
pub struct Acted {
    pub outputs: Vec<Chunk>,
    pub error: Option<Error>,
}

pub struct Instance {
    pub interface: &'static Interface,
    /// A detached unit reports errors to its caller instead of logging them.
    pub detached: bool,
    /// The arguments as the command line gave them, with delayed arguments unevaluated.
    base: Args,
    current: Shared,
    /// The chunk that the current arguments were evaluated for.
    resolved_for: Rc<Cell<Option<u64>>>,
    imp: Box<dyn Unit>,
}

impl Instance {
    pub fn assemble<S: AsRef<str>>(name: &str, argv: &[S]) -> Result<Instance> {
        let interface = interface(name).ok_or_else(|| Error::Usage(format!("no unit is named {}", name)))?;
        let entry = entry(name).ok_or_else(|| Error::NotImplemented(format!("the unit {}", interface.name)))?;
        let argv: Vec<String> = argv.iter().map(|s| s.as_ref().to_string()).collect();
        let mut args = Args::from_command_line(interface, &argv)?;
        let mut imp = (entry.new)();
        if args.generic.help.is_none() {
            imp.setup(&mut args).map_err(|e| match e {
                Error::NotImplemented(m) => Error::NotImplemented(m),
                other => Error::Usage(other.to_string()),
            })?;
        }
        let current = Shared(Rc::new(RefCell::new(Rc::new(args.clone()))));
        Ok(Instance { interface, detached: true, base: args, current, resolved_for: Rc::new(Cell::new(None)), imp })
    }

    pub fn name(&self) -> &'static str {
        self.interface.name
    }

    /// The arguments as they currently are.
    pub fn args(&self) -> Rc<Args> {
        self.current.get()
    }

    /// Changes a generic option of the unit, such as its direction.
    pub fn configure(&mut self, change: impl Fn(&mut crate::args::parse::Generic)) {
        change(&mut self.base.generic);
        let mut current = (*self.current.get()).clone();
        change(&mut current.generic);
        *self.current.0.borrow_mut() = Rc::new(current);
    }

    pub fn handles(&self, data: &[u8]) -> Option<bool> {
        self.imp.handles(data)
    }

    /// Makes the unit a command: it logs what goes wrong and carries on, instead of reporting
    /// errors to the caller.
    pub fn attach(&mut self) {
        self.detached = false;
        self.configure(|generic| generic.attached = true);
    }

    /// Evaluates the delayed arguments for the given chunk, unless that was already done.
    fn resolve(&mut self, chunk: &mut Chunk) -> Result<Rc<Args>> {
        if self.base.is_pending() && self.resolved_for.get() != Some(chunk.id) {
            let resolved = self.base.resolve(chunk)?;
            *self.current.0.borrow_mut() = Rc::new(resolved);
            self.resolved_for.set(Some(chunk.id));
        }
        Ok(self.current.get())
    }

    /// Applies the filter of the unit to the chunks of a frame.
    pub fn filter(&mut self, chunks: ChunkIter) -> ChunkIter {
        if !self.interface.filter {
            return chunks;
        }
        let chunks: ChunkIter = if self.base.is_pending() {
            // The arguments are evaluated for the first visible chunk before the filter sees it.
            Box::new(HeadResolver {
                chunks,
                base: self.base.clone(),
                current: self.current.clone(),
                resolved_for: self.resolved_for.clone(),
                done: false,
            })
        } else {
            chunks
        };
        self.imp.filter(chunks, &self.current)
    }

    pub fn finish(&mut self) -> Result<Vec<Chunk>> {
        if !self.interface.finish {
            return Ok(Vec::new());
        }
        let args = self.current.get();
        self.imp.finish(&args)
    }

    /// Produces the outputs of the unit for one input chunk: a port of `Unit.act`.
    pub fn act(&mut self, data: Chunk) -> Result<Vec<Chunk>> {
        let mut data = data;
        let acted = self.act_on(&mut data);
        match acted.error {
            Some(e) => Err(e),
            None => Ok(acted.outputs),
        }
    }

    /// Like `act`, but keeps the outputs that were produced before an error. The input chunk is
    /// left as the unit left it: evaluating arguments and processing can both change it.
    pub fn act_on(&mut self, data: &mut Chunk) -> Acted {
        let generic = self.base.generic.clone();
        if generic.iff > 0 && !self.imp.handles(&data.data).unwrap_or(false) {
            let mut out = Out::default();
            if generic.iff < 2 {
                out.pass(data);
            }
            return Acted { outputs: out.chunks, error: None };
        }
        let args = match self.resolve(data) {
            Ok(args) => args,
            Err(e) => return self.failed(data, Vec::new(), e),
        };
        let mut out = Out::default();
        let result = if generic.reverse {
            self.imp.reverse(data, &args, &mut out)
        } else {
            self.imp.process(data, &args, &mut out)
        };
        match result {
            Ok(()) => Acted { outputs: out.chunks, error: None },
            Err(e) => self.failed(data, out.chunks, e),
        }
    }

    fn failed(&self, data: &Chunk, outputs: Vec<Chunk>, error: Error) -> Acted {
        if outputs.is_empty() && self.base.generic.trypass {
            let mut out = Out::default();
            out.pass(data);
            return Acted { outputs: out.chunks, error: None };
        }
        Acted { outputs, error: Some(error) }
    }
}

struct HeadResolver {
    chunks: ChunkIter,
    base: Args,
    current: Shared,
    resolved_for: Rc<Cell<Option<u64>>>,
    done: bool,
}

impl Iterator for HeadResolver {
    type Item = Result<Chunk>;

    fn next(&mut self) -> Option<Result<Chunk>> {
        let mut chunk = match self.chunks.next()? {
            Ok(chunk) => chunk,
            Err(error) => return Some(Err(error)),
        };
        if !self.done && chunk.visible() {
            self.done = true;
            match self.base.resolve(&mut chunk) {
                Ok(resolved) => {
                    *self.current.0.borrow_mut() = Rc::new(resolved);
                    self.resolved_for.set(Some(chunk.id));
                }
                Err(error) => return Some(Err(error)),
            }
        }
        Some(Ok(chunk))
    }
}

/// Gives an output chunk the place and the meta variables of the input that it was produced
/// from, as the frame handler of the reference implementation does.
pub fn inherit(chunk: &mut Chunk, parent: &Chunk) {
    if chunk.passed {
        chunk.passed = false;
        return;
    }
    if !parent.path.is_empty() {
        chunk.path = parent.path.clone();
    }
    if !parent.view.is_empty() && chunk.view.is_empty() {
        chunk.view = parent.view.clone();
    }
    chunk.meta.inherit(&parent.meta, &chunk.data);
    chunk.truncate(parent.scope());
}
