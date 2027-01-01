//! The unit `ppjscript`: a port of `refinery.units.sinks.ppjscript`.
//!
//! The reference parses and prints with no fallback: a `JsParseError` that escapes the parser, a
//! `RecursionError` of the synthesizer (it runs under `sys.setrecursionlimit(10000)`), and a text
//! that is no UTF-8 all make the unit fail. The synthesizer counts the frames of the reference
//! from [`SYNTH_FRAMES`], so it gives up on the same inputs.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::scripts::base::pystr::{self, Errors};
use crate::scripts::base::{Failure, TREE_RECURSION_DEPTH};
use crate::scripts::js::parser::parse;
use crate::scripts::js::synth::{JsSynthesizer, SynthOptions};
use crate::unit::{Out, Unit};

/// The interpreter frames in use when `ppjscript.process` calls `JsSynthesizer.convert`, below
/// `Unit.act` as the conformance vectors were recorded. Calibrated with `temp/js/gen/calib.py`
/// against chains of operators, members, calls and nested statements.
pub const SYNTH_FRAMES: usize = 6;

/// The stack of the worker thread: ten thousand frames of the reference are a few thousand
/// native ones.
const STACK_SIZE: usize = 1 << 30;

/// Pretty-prints JavaScript without any reflection or evaluation.
#[derive(Default)]
pub struct PpJscript;

fn run(data: &[u8], options: SynthOptions) -> Result<Vec<u8>> {
    let code = pystr::decode(data, "utf8", Errors::Strict)?;
    let (mut tree, script) = parse(&code).map_err(|e| e.into_error())?;
    tree.set_frame_limit(TREE_RECURSION_DEPTH, SYNTH_FRAMES);
    let mut synth = JsSynthesizer::new(options);
    let text = match synth.synthesize(&mut tree, script) {
        Ok(text) => text,
        Err(Failure::Recursion) => return Err(Error::Value("maximum recursion depth exceeded".into())),
        Err(Failure::Error(error)) => return Err(error),
    };
    pystr::encode_utf8(&text, Errors::Strict)
}

impl Unit for PpJscript {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let indent = args.i64("indent")?;
        let options = SynthOptions {
            indent: " ".repeat(indent.max(0) as usize),
            line_length: 140,
            unescape_strings: !args.flag("keep_escapes"),
            strip_comments: args.flag("strip_comments"),
        };
        let input: &[u8] = &data.data;
        let result = std::thread::scope(|scope| {
            match std::thread::Builder::new().stack_size(STACK_SIZE).spawn_scoped(scope, move || run(input, options)) {
                Ok(handle) => match handle.join() {
                    Ok(result) => result,
                    Err(_) => Err(Error::Critical("the pretty printer failed unexpectedly".into())),
                },
                Err(error) => Err(Error::Critical(format!("the pretty printer could not start: {}", error))),
            }
        });
        out.emit(result?);
        Ok(())
    }
}
