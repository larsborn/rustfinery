//! The language `php`: a port of `refinery.lib.scripts.php`.
//!
//! The lexer and the parser read a script into a [`model::PhpTree`], the pipeline in
//! [`deobfuscation`] (which holds no passes yet, like the one of the reference) would simplify
//! it, and the [`synth::Synthesizer`] prints it. See `src/scripts/base/README.md` for the
//! machinery below it.

pub mod deobfuscation;
pub mod lexer;
pub mod model;
pub mod parser;
pub mod precedence;
pub mod synth;
pub mod token;

use crate::scripts::base::NodeId;

/// `PhpParser(source).parse()`: the tree and its script, or `None` for the script when the
/// parse was abandoned; the tree then holds the failure.
pub fn parse(source: &str, tree: model::PhpTree) -> (model::PhpTree, Option<NodeId>) {
    parser::Parser::new(source, tree).parse()
}
