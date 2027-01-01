//! The language `vba`: a port of `refinery.lib.scripts.vba`.
//!
//! The lexer and the parser read a module into a [`model::VbaTree`], the transforms in
//! [`deobfuscation`] simplify it, and the [`synth::Synthesizer`] prints it. See
//! `src/scripts/base/README.md` for the machinery below it.

pub mod deobfuscation;
pub mod lexer;
pub mod model;
pub mod parser;
pub mod synth;

use crate::scripts::base::NodeId;

/// `VbaParser(source).parse()`: the tree and its module, or `None` for the module when the
/// parse was abandoned; the tree then holds the failure.
pub fn parse(source: &str, tree: model::VbaTree) -> (model::VbaTree, Option<NodeId>) {
    parser::Parser::new(source, tree).parse()
}
