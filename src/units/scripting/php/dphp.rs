//! The unit `dphp`: a port of `refinery.units.scripting.dphp`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::scripts::base::{Failure, NodeId, Stop};
use crate::scripts::php::deobfuscation::deobfuscate;
use crate::scripts::php::model::PhpTree;
use crate::scripts::php::synth::Synthesizer;
use crate::unit::{Out, Unit};
use crate::units::scripting::common::{self, Frames, Language};

/// AST-based PHP deobfuscator and pretty-printer.
#[derive(Default)]
pub struct Dphp;

struct PhpLanguage {
    /// `self.args.timeout`, which the unit also hands to the pipeline as its step budget.
    max_steps: usize,
}

impl Language for PhpLanguage {
    type Ast = (PhpTree, NodeId);

    fn parse(&self, text: &str, frames: Frames) -> std::result::Result<Self::Ast, Failure> {
        let mut tree = PhpTree::new();
        // `dphp.parse` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        let (mut tree, script) = crate::scripts::php::parse(text, tree);
        match (script, tree.take_failure()) {
            (Some(script), None) => Ok((tree, script)),
            (_, Some(failure)) => Err(failure),
            (None, None) => Err(Failure::Recursion),
        }
    }

    fn transform(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<usize, Stop> {
        let (tree, script) = ast;
        tree.set_frame_limit(frames.limit, frames.used);
        deobfuscate(tree, *script, self.max_steps)
    }

    fn synthesize(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<String, Failure> {
        let (tree, script) = ast;
        // `dphp.synthesize` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        let text = Synthesizer::new().convert(tree, *script);
        match tree.take_failure() {
            Some(failure) => Err(failure),
            None => Ok(text),
        }
    }
}

impl Unit for Dphp {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let max_steps = usize::try_from(args.i64("timeout")?).unwrap_or(0);
        common::process(&PhpLanguage { max_steps }, data, args, out)
    }
}
