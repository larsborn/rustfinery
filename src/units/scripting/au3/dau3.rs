//! The unit `dau3`: a port of `refinery.units.scripting.dau3`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::scripts::au3::deobfuscation::deobfuscate;
use crate::scripts::au3::model::Au3Tree;
use crate::scripts::au3::parser::Parser;
use crate::scripts::au3::synth::Synthesizer;
use crate::scripts::base::{Failure, NodeId, Stop};
use crate::unit::{Out, Unit};
use crate::units::scripting::common::{self, Frames, Language};

/// AST-based AutoIt3 deobfuscator and pretty-printer.
#[derive(Default)]
pub struct Dau3;

struct Au3Language {
    /// `--timeout`, which the reference also passes as the step budget of one round.
    max_steps: usize,
}

impl Language for Au3Language {
    type Ast = (Au3Tree, NodeId);

    fn parse(&self, text: &str, frames: Frames) -> std::result::Result<Self::Ast, Failure> {
        let mut tree = Au3Tree::new();
        // `dau3.parse` is one frame.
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
        // `dau3.transform` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        deobfuscate(tree, *script, self.max_steps)
    }

    fn synthesize(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<String, Failure> {
        let (tree, script) = ast;
        // `dau3.synthesize` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        let text = Synthesizer::new().convert(tree, *script);
        match tree.take_failure() {
            Some(failure) => Err(failure),
            None => Ok(text),
        }
    }
}

impl Unit for Dau3 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let max_steps = args.i64("timeout")?.max(0) as usize;
        common::process(&Au3Language { max_steps }, data, args, out)
    }
}
