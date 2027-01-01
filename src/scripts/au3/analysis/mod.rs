//! Static-analysis substrate for AutoIt3 deobfuscation: a port of
//! `refinery.lib.scripts.au3.analysis`. Transforms query a shared, computed model of the program
//! ([`cache::Au3ModelCache`]) instead of each re-deriving scope, binding and constant facts.
//!
//! `values` owns the value domain, `builtins` the emulation table of the pure builtins,
//! `constants` the one constant evaluator, `scopes` the scoping rules, `existence` the census of
//! the names a global may take, `aliases` the variables that provably name one function,
//! `propagation` the constant-binding walk with its may-write summaries, `usage` what the script
//! does with its names, `interpreter` runs script functions over the value domain, and
//! `unparsed` reads the text of error nodes.

pub mod aliases;
pub mod builtins;
pub mod cache;
pub mod constants;
pub mod existence;
pub mod interpreter;
pub mod propagation;
pub mod scopes;
pub mod unparsed;
pub mod usage;
pub mod values;
