//! The language `au3`: a port of `refinery.lib.scripts.au3`.
//!
//! The lexer and the parser read a script into a [`model::Au3Tree`], the analyses in
//! [`analysis`] compute what the transforms in [`deobfuscation`] rely on, and the
//! [`synth::Synthesizer`] prints it. See `src/scripts/base/README.md` for the machinery below it.

pub mod analysis;
pub mod deobfuscation;
pub mod ast;
pub mod functions;
pub mod lexer;
pub mod limits;
pub mod model;
pub mod parser;
pub mod precedence;
pub mod synth;
