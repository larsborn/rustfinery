use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::args::multibin::{self, Delayed, HVal, Kind, NumSeq};
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::meta;
use crate::pyexpr;
use crate::unit::{Out, Shared, Unit};
use crate::value::Value;

const MERGE_META: &str = "@";

/// One instruction of `pop`: skip a number of chunks, merge the meta variables of a chunk, or
/// store a chunk in a variable.
#[derive(Clone, Debug)]
enum Field {
    Skip,
    Merge,
    Store { name: String, cherrypick: Option<String>, conversion: Option<String> },
}

#[derive(Clone, Debug)]
struct PopCount {
    count: i64,
    current: i64,
    field: Field,
}

impl PopCount {
    fn parse(name: &str) -> Result<PopCount> {
        if name == MERGE_META {
            return Ok(PopCount { count: 1, current: 0, field: Field::Merge });
        }
        let pop = match pyexpr::parse_int(name, 0) {
            Ok(count) => {
                use num_traits::ToPrimitive;
                PopCount { count: count.to_i64().unwrap_or(i64::MAX), current: 0, field: Field::Skip }
            }
            Err(_) => {
                let (head, conversion) = match name.split_once(':') {
                    Some((head, conversion)) => (head, Some(conversion.to_string())),
                    None => (name, None),
                };
                let (head, cherrypick) = match head.split_once('=') {
                    Some((head, cherrypick)) => (head, Some(cherrypick.to_string())),
                    None => (head, None),
                };
                if !meta::is_valid_variable_name(head) || meta::is_derived_name(head) {
                    return Err(Error::Value(format!("The variable name \"{}\" is invalid.", head)));
                }
                PopCount { count: 1, current: 0, field: Field::Store { name: head.to_string(), cherrypick, conversion } }
            }
        };
        if pop.count < 1 {
            return Err(Error::Value(format!(
                "Popcounts must be positive integer numbers, {} is invalid.",
                pop.count
            )));
        }
        Ok(pop)
    }

    fn done(&self) -> bool {
        self.current < 1
    }

    /// Takes the chunk for this instruction; returns false if the instruction is complete.
    fn take(&mut self, variables: &mut Vec<(String, Value)>, chunk: &Chunk) -> Result<bool> {
        if self.done() {
            return Ok(false);
        }
        let mut store = |name: &str, value: Value| match variables.iter_mut().find(|(k, _)| k == name) {
            Some(slot) => slot.1 = value,
            None => variables.push((name.to_string(), value)),
        };
        match &self.field {
            Field::Skip => {}
            Field::Merge => {
                for (key, value) in &chunk.meta.current {
                    store(key, value.clone());
                }
            }
            Field::Store { name, cherrypick, conversion } => {
                let mut value = match cherrypick {
                    Some(key) => chunk.var(key).ok_or_else(|| Error::Key(format!("The meta variable {} is unknown.", key)))?,
                    None => Value::Bytes(chunk.data.clone()),
                };
                if let Some(conversion) = conversion {
                    let seed = match &value {
                        Value::Bytes(b) => b.clone(),
                        Value::Str(s) => s.as_bytes().to_vec(),
                        other => {
                            return Err(Error::NotImplemented(format!(
                                "converting a {} in a pop instruction",
                                other.type_name()
                            )))
                        }
                    };
                    let chain = Delayed::parse(conversion, Kind::NumSeq { typecheck: false }, true, Some(seed.clone()))?;
                    let mut scratch = Chunk::new(seed);
                    scratch.meta.update_from(&chunk.meta);
                    let result = chain.evaluate(Some(&mut scratch))?;
                    value = match multibin::finish_numseq(result, conversion, false)? {
                        HVal::V(v) => v,
                        HVal::Seq(NumSeq::Repeat(i)) => Value::Int(i),
                        HVal::Seq(NumSeq::Bytes(b)) => Value::Bytes(b),
                        HVal::Seq(NumSeq::List(items)) => Value::List(items.into_iter().map(Value::Int).collect()),
                        HVal::Seq(NumSeq::Lazy(..)) => {
                            return Err(Error::Value("cannot store an unbounded sequence in a variable".into()))
                        }
                    };
                }
                store(name, value);
            }
        }
        self.current -= 1;
        Ok(true)
    }
}

/// Consumes one or more visible chunks in the frame and stores them as meta variables.
pub struct Pop {
    tos: Rc<RefCell<Option<Chunk>>>,
    eof: Rc<Cell<bool>>,
}

impl Default for Pop {
    fn default() -> Pop {
        Pop { tos: Rc::new(RefCell::new(None)), eof: Rc::new(Cell::new(true)) }
    }
}

fn instructions(args: &Args) -> Result<Vec<PopCount>> {
    let names: Vec<String> = args
        .list("names")
        .iter()
        .map(|a| match a {
            Arg::Str(s) => Ok(s.clone()),
            other => Err(Error::Critical(format!("invalid pop instruction: {:?}", other))),
        })
        .collect::<Result<_>>()?;
    if names.is_empty() {
        return Ok(vec![PopCount::parse(MERGE_META)?]);
    }
    names.iter().map(|n| PopCount::parse(n)).collect()
}

impl Unit for Pop {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        instructions(args).map(|_| ())
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }

    fn finish(&mut self, args: &Args) -> Result<Vec<Chunk>> {
        let eof = self.eof.replace(true);
        *self.tos.borrow_mut() = None;
        if !eof {
            let message = "Not all variables could be assigned.";
            if args.generic.lenient == 0 {
                return Err(Error::Value(format!(
                    "{} Increase leniency to downgrade this failure to a warning.",
                    message
                )));
            }
            args.log_warn(message);
        }
        Ok(Vec::new())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let shared = args.clone();
        let tos_slot = self.tos.clone();
        let eof = self.eof.clone();
        let mut variables: Vec<(String, Value)> = Vec::new();
        let mut started = false;
        let mut done = false;
        let mut backlog: std::collections::VecDeque<Chunk> = std::collections::VecDeque::new();
        let mut nesting = 0i32;
        Box::new(std::iter::from_fn(move || {
            macro_rules! fail {
                ($error:expr) => {{
                    done = true;
                    return Some(Err($error));
                }};
            }
            loop {
                if let Some(chunk) = backlog.pop_front() {
                    return Some(Ok(chunk));
                }
                if done {
                    return None;
                }
                if started {
                    // All variables are assigned: label the chunks that remain.
                    let mut chunk = match chunks.next()? {
                        Ok(chunk) => chunk,
                        Err(error) => fail!(error),
                    };
                    if let Err(error) = label(&mut chunk, &variables, nesting) {
                        fail!(error);
                    }
                    return Some(Ok(chunk));
                }
                started = true;
                let args = shared.get();
                nesting = args.generic.nesting;
                let mut remaining = match instructions(&args) {
                    Ok(list) => list.into_iter(),
                    Err(error) => fail!(error),
                };
                let mut pop = remaining.next().expect("pop has at least one instruction");
                pop.current = pop.count;
                // The chunk that an earlier frame left behind stays available to every later frame.
                let mut tos = tos_slot.borrow().clone();
                let mut all_invisible = true;
                let mut all_assigned = false;
                let mut path: Option<Vec<u32>> = None;
                let mut view: Option<Vec<bool>> = None;
                'chunks: while let Some(chunk) = chunks.next() {
                    let chunk = match chunk {
                        Ok(chunk) => chunk,
                        Err(error) => fail!(error),
                    };
                    if path.is_none() {
                        path = Some(chunk.path.clone());
                    }
                    if !chunk.visible() {
                        if let Some(previous) = tos.replace(chunk) {
                            backlog.push_back(previous);
                        }
                        continue;
                    }
                    all_invisible = false;
                    if view.is_none() {
                        view = Some(chunk.view.clone());
                    }
                    loop {
                        match pop.take(&mut variables, &chunk) {
                            Err(error) => fail!(error),
                            Ok(true) => break,
                            Ok(false) => match remaining.next() {
                                Some(mut next) => {
                                    next.current = next.count;
                                    pop = next;
                                }
                                None => {
                                    all_assigned = true;
                                    if let Some(previous) = tos.replace(chunk) {
                                        backlog.push_back(previous);
                                    }
                                    break 'chunks;
                                }
                            },
                        }
                    }
                }
                if !all_assigned && pop.done() && remaining.next().is_none() {
                    all_assigned = true;
                }
                if !all_assigned {
                    if all_invisible && path.as_ref().map_or(false, |p| !p.is_empty() && p.iter().all(|k| *k == 0)) {
                        *tos_slot.borrow_mut() = tos;
                    }
                    eof.set(false);
                    done = true;
                    continue;
                }
                eof.set(true);
                if let Some(mut top) = tos {
                    if let (Some(path), Some(view)) = (&path, &view) {
                        if !path.is_empty() && !view.is_empty() && &top.path != path {
                            top.path = path.clone();
                            top.view = view.clone();
                        }
                    }
                    if let Err(error) = label(&mut top, &variables, nesting) {
                        fail!(error);
                    }
                    backlog.push_back(top);
                }
            }
        }))
    }
}

fn label(chunk: &mut Chunk, variables: &[(String, Value)], nesting: i32) -> Result<()> {
    for (name, value) in variables {
        chunk.meta.set(name, value.clone());
    }
    if nesting < 0 {
        for (name, _) in variables {
            if chunk.meta.current.contains_key(name) {
                let scope = (chunk.scope() as i64 + nesting as i64).max(0) as usize;
                chunk.meta.set_scope(name, scope)?;
            }
        }
    }
    chunk.set_visible(true)
}
