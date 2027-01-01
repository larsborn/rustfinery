//! The language `js`: a port of `refinery.lib.scripts.js` (the front end: tokens, numbers,
//! UTF-16 helpers, lexer, model, precedence, strict-mode rules, parser and synthesizer).
//!
//! - [`parser::parse`] reads a source into a [`model::JsTree`] and its `JsScript`;
//!   [`parser::JsParser`] is the parser for a tree the caller owns.
//! - [`synth::JsSynthesizer`] prints a tree with [`synth::SynthOptions`] (`indent`,
//!   `line_length`, `unescape_strings`, `strip_comments`); [`synth::pretty_print`] does both.
//! - [`model`] holds the node enum [`model::Js`] and the helpers of the reference model.
//! - [`numbers`] is the Number domain (`js_number_to_string`, `js_parse_int`, ...), [`utf16`] the
//!   code unit helpers, [`lexer`] the scan and the literal decoders, [`strict`] the Directive
//!   Prologue and the early errors, [`precedence`] the bracketing rules.
//!
//! See `src/scripts/base/README.md` for the tree, and `temp/js/gen/` for the calibration of the
//! frame budget against the reference.
//!
//! The deobfuscator `djs` (`values`, `builtins`, `keys`, `options`, `analysis`, `deobfuscation`)
//! is being ported; `temp/djs/PLAN.md` records which modules are done.

pub mod analysis;
pub mod builtins;
pub mod deobfuscation;
pub mod frames;
pub mod keys;
pub mod lexer;
pub mod model;
pub mod numbers;
pub mod options;
pub mod parser;
pub mod precedence;
pub mod strict;
pub mod synth;
pub mod token;
mod unitables;
pub mod utf16;
pub mod values;

#[cfg(test)]
mod tests;
