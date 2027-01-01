//! The base of the deobfuscation units: a port of `IterativeDeobfuscator` from
//! `refinery.units.scripting`.
//!
//! A unit implements [`Language`] (parse, transform, synthesize) and calls [`process`] from its
//! `process` method. The helper decodes the input as the reference does (the encoding is
//! guessed, bytes that are no text survive as surrogates), runs the rounds of the
//! deobfuscation, and turns a limit into a partial result.
//!
//! Two things differ from a plain call:
//!
//! - The reference is bounded by the recursion limit of its interpreter and returns its input
//!   unchanged, with a warning, when a script is nested too deeply. The scripts count the
//!   frames of the reference (`Tree::enter`), starting from [`Frames`], so the same input takes
//!   the same way out here.
//! - The work runs on a thread of its own with a large stack: ten thousand frames of the
//!   reference are a few thousand native ones, more than the main thread of a process has.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::scripts::base::pystr::{self, Errors};
use crate::scripts::base::{Failure, Stop, TREE_RECURSION_DEPTH};
use crate::unit::Out;

/// The frame budget of one stage of the work: the limit and the frames that are in use when
/// the stage starts. Hand it to `Tree::set_frame_limit`.
#[derive(Clone, Copy, Debug)]
pub struct Frames {
    pub limit: usize,
    pub used: usize,
}

/// The frames of the interpreter that are in use when `IterativeDeobfuscator._process` runs,
/// including its own. The number depends on what called the unit; this is the depth below
/// `Unit.act`, which is how the conformance vectors were recorded. A script within a few
/// levels of the limit can therefore differ between two ways of running the reference itself.
pub const BASE_FRAMES: usize = 7;

/// The stack of the worker thread.
const STACK_SIZE: usize = 1 << 30;

/// What a deobfuscation unit does: the three abstract methods of `IterativeDeobfuscator`.
pub trait Language: Sync {
    /// The parsed script; it never leaves the worker thread.
    type Ast;

    /// `parse`: `frames` are in use when the method of the unit is called.
    fn parse(&self, text: &str, frames: Frames) -> std::result::Result<Self::Ast, Failure>;

    /// `transform`: runs the pipeline once. Returns the number of steps that changed the tree;
    /// zero means the tree is stable.
    fn transform(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<usize, Stop>;

    /// `synthesize`.
    fn synthesize(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<String, Failure>;

    /// A message that `parse` logs in the reference; it is logged right after a successful parse.
    fn parse_note(&self) -> Option<String> {
        None
    }
}

const LIMIT_LEAD: &str = "The deobfuscation ended before the data stabilized";
const TIMEOUT_LEAD: &str = "The deobfuscation timeout was reached before the data stabilized";

enum Outcome {
    Done(Vec<u8>),
    /// `RecursionError`: the input is passed on unchanged.
    Recursion,
    Failed(Error),
}

fn failure(failure: Failure) -> Outcome {
    match failure {
        Failure::Recursion => Outcome::Recursion,
        Failure::Error(error) => Outcome::Failed(error),
    }
}

fn partial(lead: &str, reason: Option<String>, partial: Vec<u8>) -> Outcome {
    let message = match reason {
        Some(reason) if !reason.is_empty() => format!("{}; {}.", lead, reason),
        _ => format!("{}.", lead),
    };
    Outcome::Failed(Error::Partial { message, partial })
}

fn run<L: Language>(language: &L, data: &[u8], timeout: i64, log: &mut Vec<String>) -> Outcome {
    log.push("parsing input data".into());
    let (codec, bom, errors) = match crate::id::guess_text_encoding(data) {
        Some(format) => (format.codec, format.bom, if format.step > 1 { Errors::SurrogatePass } else { Errors::SurrogateEscape }),
        None => ("utf8", 0, Errors::SurrogateEscape),
    };
    let text = match pystr::decode(&data[bom.min(data.len())..], codec, errors) {
        Ok(text) => text,
        Err(error) => return Outcome::Failed(error),
    };
    let frames = Frames { limit: TREE_RECURSION_DEPTH, used: BASE_FRAMES };
    let mut ast = match language.parse(&text, frames) {
        Ok(ast) => ast,
        Err(error) => return failure(error),
    };
    if let Some(note) = language.parse_note() {
        log.push(note);
    }
    // `_result`: one frame for the closure, below which the unit synthesizes.
    let result = |ast: &mut L::Ast| -> std::result::Result<Vec<u8>, Outcome> {
        let inner = Frames { limit: frames.limit, used: frames.used + 1 };
        let text = language.synthesize(ast, inner).map_err(failure)?;
        pystr::encode_utf8(&text, errors).map_err(Outcome::Failed)
    };
    for k in 0..timeout.max(0) {
        log.push(format!("starting round {}", k));
        match language.transform(&mut ast, frames) {
            Ok(0) => {
                return match result(&mut ast) {
                    Ok(data) => Outcome::Done(data),
                    Err(outcome) => outcome,
                }
            }
            Ok(_) => continue,
            Err(Stop::Failure(error)) => return failure(error),
            Err(stop) => {
                let lead = if matches!(stop, Stop::Timeout { .. }) { TIMEOUT_LEAD } else { LIMIT_LEAD };
                return match result(&mut ast) {
                    Ok(data) => partial(lead, Some(stop.message()), data),
                    Err(outcome) => outcome,
                };
            }
        }
    }
    match result(&mut ast) {
        Ok(data) => partial(TIMEOUT_LEAD, None, data),
        Err(outcome) => outcome,
    }
}

/// `IterativeDeobfuscator.process`.
pub fn process<L: Language>(language: &L, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
    let timeout = args.i64("timeout")?;
    let mut log = Vec::new();
    let input: &[u8] = &data.data;
    let outcome = std::thread::scope(|scope| {
        let log = &mut log;
        match std::thread::Builder::new().stack_size(STACK_SIZE).spawn_scoped(scope, move || run(language, input, timeout, log)) {
            Ok(handle) => match handle.join() {
                Ok(outcome) => outcome,
                Err(_) => Outcome::Failed(Error::Critical("the deobfuscation failed unexpectedly".into())),
            },
            Err(error) => Outcome::Failed(Error::Critical(format!("the deobfuscation could not start: {}", error))),
        }
    });
    for message in log {
        args.log_info(message);
    }
    match outcome {
        Outcome::Done(result) => {
            out.emit(result);
            Ok(())
        }
        Outcome::Recursion => {
            args.log_warn("input nesting exceeded the interpreter stack; leaving it unchanged");
            out.pass(data);
            Ok(())
        }
        Outcome::Failed(error) => Err(error),
    }
}
