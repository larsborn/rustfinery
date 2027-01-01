//! The unit `dps1`: a port of `refinery.units.scripting.dps1`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::scripts::base::{Failure, NodeId, Stop};
use crate::scripts::ps1::deobfuscation::deobfuscate;
use crate::scripts::ps1::model::Ps1Tree;
use crate::scripts::ps1::parser::Parser;
use crate::scripts::ps1::synth::Synthesizer;
use crate::unit::{Out, Unit};
use crate::units::scripting::common::{self, Frames, Language};

/// AST-based PowerShell deobfuscator.
#[derive(Default)]
pub struct Dps1;

struct Ps1Language {
    stdout: bool,
    env: bool,
    strict: bool,
}

/// The default `max_steps` of `deobfuscate`; `dps1` does not pass `--timeout` on.
const MAX_STEPS: usize = 5000;

impl Language for Ps1Language {
    type Ast = (Ps1Tree, NodeId);

    fn parse(&self, text: &str, frames: Frames) -> std::result::Result<Self::Ast, Failure> {
        let mut tree = Ps1Tree::new();
        // `dps1.parse` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        let script = Parser::new(text, &mut tree).parse();
        match (script, tree.take_failure()) {
            (Some(script), None) => Ok((tree, script)),
            (_, Some(failure)) => Err(failure),
            (None, None) => Err(Failure::Recursion),
        }
    }

    fn transform(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<usize, Stop> {
        let (tree, script) = ast;
        // `dps1.transform` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        let result = deobfuscate(tree, *script, MAX_STEPS, true, self.stdout, !self.strict, self.env);
        match (result, tree.take_failure()) {
            (_, Some(failure)) => Err(Stop::Failure(failure)),
            (result, None) => result,
        }
    }

    fn synthesize(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<String, Failure> {
        let (tree, script) = ast;
        // `dps1.synthesize` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        let text = Synthesizer::new().convert(tree, *script);
        match tree.take_failure() {
            Some(failure) => Err(failure),
            None => Ok(text),
        }
    }
}

impl Unit for Dps1 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let language = Ps1Language { stdout: args.flag("stdout"), env: args.flag("env"), strict: args.flag("strict") };
        common::process(&language, data, args, out)
    }
}
