//! The unit `dvba`: a port of `refinery.units.scripting.dvba`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::scripts::base::{Failure, NodeId, Stop};
use crate::scripts::vba::deobfuscation::deobfuscate;
use crate::scripts::vba::model::VbaTree;
use crate::scripts::vba::synth::Synthesizer;
use crate::unit::{Out, Unit};
use crate::units::scripting::common::{self, Frames, Language};

/// AST-based VBA deobfuscator and pretty-printer.
#[derive(Default)]
pub struct Dvba;

struct VbaLanguage;

impl Language for VbaLanguage {
    type Ast = (VbaTree, NodeId);

    fn parse(&self, text: &str, frames: Frames) -> std::result::Result<Self::Ast, Failure> {
        let mut tree = VbaTree::new();
        // `dvba.parse` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        let (mut tree, module) = crate::scripts::vba::parse(text, tree);
        match (module, tree.take_failure()) {
            (Some(module), None) => Ok((tree, module)),
            (_, Some(failure)) => Err(failure),
            (None, None) => Err(Failure::Recursion),
        }
    }

    fn transform(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<usize, Stop> {
        let (tree, module) = ast;
        tree.set_frame_limit(frames.limit, frames.used);
        deobfuscate(tree, *module, 0)
    }

    fn synthesize(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<String, Failure> {
        let (tree, module) = ast;
        // `dvba.synthesize` is one frame.
        tree.set_frame_limit(frames.limit, frames.used + 1);
        let text = Synthesizer::new().convert(tree, *module);
        match tree.take_failure() {
            Some(failure) => Err(failure),
            None => Ok(text),
        }
    }
}

impl Unit for Dvba {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        common::process(&VbaLanguage, data, args, out)
    }
}
