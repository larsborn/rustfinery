//! The semantic walker of uncompyle6: `semantics/*.py` (`pysource.py`, `n_actions.py`,
//! `customize*.py`, `consts.py`, `gencomp.py`, `make_function1/2/3/36.py`, `helper.py`,
//! `transform.py`, `check_ast.py`, `parser_error.py`), which turns the parse tree into source.
//!
//! The scanner and the parser are reached through [`Frontend`]; [`code_deparse`] makes the same
//! calls in the same order as `semantics.pysource.code_deparse` does in Python.
//!
//! Errors follow the conventions of the crate: a `ParserError` of the parser or of
//! `semantics/parser_error.py` is `Error::Syntax(str(e))`; an `AssertionError` is
//! `Error::Value("AssertionError: <message>")`, a `RuntimeError` or `AttributeError` likewise
//! with their class name; `SourceWalkerError` and other exceptions whose class is not needed are
//! `Error::Value(<message>)`. Anything that is not ported is `Error::NotImplemented`.

pub mod check_ast;
pub mod consts;
#[allow(unused_assignments)]
pub mod customize;
#[allow(unused_assignments)]
pub mod gencomp;
pub mod helper;
#[allow(unused_assignments)]
pub mod make_function;
#[allow(unused_assignments)]
pub mod make_function2;
#[allow(unused_assignments)]
pub mod make_function3;
#[allow(unused_assignments)]
pub mod n_actions;
#[allow(unused_assignments)]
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
pub use crate::decompile::decompyle3::parser::Customize;

/// The scanner and the parser as the walker uses them.
pub trait Frontend {
    /// `scanner.ingest(co, classname)` with the one scanner of the walker (`code_deparse` calls
    /// it with the top-level code and no class name; every `scanner.Code(co, self.scanner,
    /// self.currentclass)` of the walker ingests with the current class name). The state of the
    /// scanner after the call (`insts`, `offset2inst_index`) is what the next `parse` uses.
    fn ingest(&mut self, co: &Rc<Code>, classname: Option<&str>) -> Result<(Vec<Node>, Customize)>;

    /// `uncompyle6.parser.parse(self.p, tokens, customize, code)` with the current parser of the
    /// walker (after `self.p.insts = self.scanner.insts` and friends); the parser may add
    /// entries to `customize`. `code` is the code object that the tokens come from.
    fn parse(&mut self, tokens: &mut Vec<Node>, customize: &mut Customize, code: &Rc<Code>) -> Result<Node>;

    /// `self.p = get_python_parser(version, compile_mode="exec", is_pypy=...)`: the walker
    /// replaces its parser by a new one for a while (gencomp.py, in lambda compile modes).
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
/// `uncompyle6.main.decompile` passes: everything that `code_deparse` writes to `out` (the
/// caller adds the header before and `"\n"` after it), or the exception that it raises.
/// `version` is the whole version tuple of the pyc file (`(3, 8, 0)`, `(2, 7)`, ...): the
/// walker compares it with tuples of two items in places.
pub fn code_deparse(co: &Rc<Code>, version: &[u32], is_pypy: bool, frontend: &mut dyn Frontend) -> Result<String> {
    pysource::code_deparse(co, version, is_pypy, frontend)
}
