//! A port of the Python decompilers that `refinery.lib.py.decompile_buffer` uses: decompyle3
//! (Python 3.7 and 3.8) and uncompyle6 (Python 1.0 to 3.8), with the parts of spark_parser and
//! xdis that they rely on.
//!
//! `decompile_buffer` runs decompyle3 first and uncompyle6 second; the first one that succeeds
//! produces the output, and the messages of the ones that fail are collected as comments. Each
//! engine here reproduces the Python one step by step: the version check, the scanner that
//! turns the bytecode into tokens, the Earley parser with the grammar of the version
//! ([`spark`]), and the semantic walker that writes the source. Where a part of an engine is
//! not ported yet, the engine returns `Error::NotImplemented` instead of guessing; the caller
//! then cannot know whether the Python engine would have succeeded and reports the whole
//! decompilation as not implemented.
//!
//! - [`engine`]: the outcome of one engine, the header that the engines write and that
//!   `decompile_buffer` strips again.
//! - [`scan`]: instructions as the scanners of both engines build them from xdis.
//! - [`spark`]: `spark_parser.GenericParser` and `GenericASTBuilder`.
//! - [`tree`]: tokens and syntax trees.
//! - [`grammars`]: the static grammars of the parsers, generated from the Python packages.
//! - [`decompyle3`], [`uncompyle6`]: the engines.

pub mod decompyle3;
pub mod engine;
pub mod grammars;
pub mod scan;
pub mod spark;
#[cfg(test)]
pub mod stage;
pub mod tree;
pub mod uncompyle6;
pub mod xdis;
pub mod xdis_tables;

use crate::error::Result;
use crate::pylib::decompile::PyCode;

pub use engine::{Attempt, Outcome};

/// The names of the engines in the order in which `decompile_buffer` tries them.
pub const ENGINES: [&str; 2] = ["decompyle3", "uncompyle6"];

/// Runs the engines on one code object like `decompile_buffer` does: the source of the first
/// engine that succeeds, or the error comments of all of them.
pub fn decompile(code: &PyCode) -> Result<Outcome> {
    let mut errors = String::new();
    for name in ENGINES {
        let attempt = match name {
            "decompyle3" => decompyle3::decompile(code)?,
            _ => uncompyle6::decompile(code)?,
        };
        match attempt {
            Attempt::Source(text) => return Ok(Outcome::Source(text)),
            Attempt::Failed(message) => errors.push_str(&engine::error_comment(name, &message)),
        }
    }
    Ok(Outcome::Errors(errors))
}
