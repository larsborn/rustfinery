//! The semantic walker of decompyle3: `semantics/*.py` (`pysource.py`, `n_actions.py`,
//! `customize*.py`, `consts.py`, `gencomp.py`, `make_function36.py`, `helper.py`,
//! `transform.py`, `check_ast.py`, `parser_error.py`), which turns the parse tree into source.
//!
//! The scanner and the parser are reached through [`Frontend`]; [`code_deparse`] makes the same
//! calls in the same order as `semantics.pysource.code_deparse` does in Python.
//!
//! Errors follow the conventions of the crate: a `ParserError` of the parser (`parse_heads`) or
//! of `semantics/parser_error.py` is `Error::Syntax(str(e))`; an `AssertionError` is
//! `Error::Value("AssertionError: <message>")`, a `RuntimeError` or `AttributeError` likewise
//! with their class name; `SourceWalkerError` is `Error::Value(<message>)`. Anything that is not
//! ported is `Error::NotImplemented`.

pub mod check_ast;
pub mod consts;
#[allow(unused_assignments)]
pub mod customize37;
#[allow(unused_assignments)]
pub mod gencomp;
pub mod helper;
#[allow(unused_assignments)]
pub mod make_function36;
#[allow(unused_assignments)]
pub mod n_actions;
pub mod pysource;
pub mod tables;
pub mod transform;

#[cfg(test)]
mod tests;

use std::rc::Rc;

use crate::error::Result;
use crate::pylib::code::Code;

use super::super::tree::Node;

/// The `customize` dictionary of the scanner: opcode name with argument count to the count.
pub use super::parser::Customize;

/// The scanner and the parser as the walker uses them.
pub trait Frontend {
    /// `scanner.ingest(co)` with the one scanner of the walker (`code_deparse` creates it with
    /// `get_scanner`, every `scanner.Code(co, ...)` of the walker ingests with it); the state of
    /// the scanner after the call (`insts`, `offset2inst_index`) is what the next `parse` uses.
    fn ingest(&mut self, co: &Rc<Code>) -> Result<(Vec<Node>, Customize)>;

    /// `parsers.main.parse(p, tokens, customize, is_lambda)`: with the exec parser of the walker
    /// (`self.p`) if `is_lambda` is false, else with the lambda parser (`self.p_lambda`,
    /// created by the first call). The parser may add entries to `customize`.
    fn parse(&mut self, tokens: &mut Vec<Node>, customize: &mut Customize, is_lambda: bool) -> Result<Node>;

    /// `self.p = get_python_parser(version, compile_mode="exec", is_pypy=...)`: the walker
    /// replaces its exec parser by a new one (gencomp.py, in lambda compile modes).
    fn push_fresh_exec_parser(&mut self) -> Result<()> {
        Ok(())
    }

    /// `self.p = p_save`: undoes `push_fresh_exec_parser`.
    fn pop_exec_parser(&mut self) {}

    /// The paths of the code objects below the root, for encoding trees in the tests.
    #[cfg(test)]
    fn code_paths(&self) -> Vec<(*const (), Vec<usize>)> {
        Vec::new()
    }
}

/// `semantics.pysource.code_deparse(co, out, version, is_pypy=...)` with the options that
/// `decompyle3.main.decompile` passes: everything that `code_deparse` writes to `out` (the
/// caller adds the header before and `"\n"` after it), or the exception that it raises.
pub fn code_deparse(co: &Rc<Code>, version: (u32, u32), is_pypy: bool, frontend: &mut dyn Frontend) -> Result<String> {
    pysource::code_deparse(co, version, is_pypy, frontend)
}
