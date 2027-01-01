//! decompyle3: the decompiler for the bytecode of Python 3.7 and 3.8.
//!
//! `decompyle3.main.decompile` asserts that it got a code object, writes its header and calls
//! `semantics.pysource.code_deparse`, which picks the scanner of the version
//! (`scanner.get_scanner`), turns the code object into tokens, parses them and writes the
//! source. The stages are [`scanner`], [`parser`] and [`semantics`]; `Pipeline` connects them
//! as `code_deparse` and the `SourceWalker` do.

pub mod parser;
pub mod scanner;
pub mod semantics;
pub mod tok;

use crate::error::{Error, Result};
use crate::pylib::decompile::PyCode;

use super::engine::{code_of, message, version_str, Attempt};
use super::tree;

/// `decompyle3.scanner.PYTHON_VERSIONS`
pub const PYTHON_VERSIONS: [(u32, u32); 2] = [(3, 7), (3, 8)];

/// `decompyle3.main.decompile` as `decompile_buffer` calls it.
pub fn decompile(code: &PyCode) -> Result<Attempt> {
    let co = match code_of(code) {
        Ok(co) => co,
        Err(m) => return Ok(Attempt::Failed(m)),
    };
    let v2 = (code.version[0], code.version.get(1).copied().unwrap_or(0));
    if !PYTHON_VERSIONS.contains(&v2) {
        return Ok(Attempt::Failed(format!(
            "Unsupported Python version, {}, for decompilation",
            version_str(&code.version)
        )));
    }
    let result = (|| -> Result<String> {
        let mut frontend = Pipeline::new(v2, code.is_pypy)?;
        let co = match &code.container {
            crate::pylib::obj::Obj::Code(c) => c.clone(),
            _ => unreachable!(),
        };
        semantics::code_deparse(&co, v2, code.is_pypy, &mut frontend)
    })();
    match result {
        Ok(body) => Ok(Attempt::Source(super::engine::output("decompyle3", code, co, &body))),
        Err(e @ Error::NotImplemented(_)) => Err(e),
        Err(e) => Ok(Attempt::Failed(message(&e))),
    }
}

/// The scanner and the parsers of one `code_deparse`: `get_scanner`, the exec parser of the
/// `SourceWalker` (replaced for a while in gencomp.py) and its lazily created lambda parser.
struct Pipeline {
    version: (u32, u32),
    is_pypy: bool,
    scanner: scanner::Scanner,
    exec: Vec<parser::PythonParser>,
    lambda: Option<parser::PythonParser>,
}

impl Pipeline {
    fn new(version: (u32, u32), is_pypy: bool) -> Result<Pipeline> {
        let scanner = scanner::Scanner::new(version, is_pypy)?;
        let exec = vec![parser::get_python_parser(version, parser::CompileMode::Exec, is_pypy)?];
        Ok(Pipeline { version, is_pypy, scanner, exec, lambda: None })
    }
}

impl semantics::Frontend for Pipeline {
    fn ingest(&mut self, co: &std::rc::Rc<crate::pylib::code::Code>) -> Result<(Vec<tree::Node>, scanner::Customize)> {
        self.scanner.ingest(co)
    }

    fn parse(&mut self, tokens: &mut Vec<tree::Node>, customize: &mut scanner::Customize, is_lambda: bool) -> Result<tree::Node> {
        if is_lambda {
            if self.lambda.is_none() {
                self.lambda = Some(parser::get_python_parser(self.version, parser::CompileMode::Lambda, self.is_pypy)?);
            }
            let p = self.lambda.as_mut().unwrap();
            p.insts = self.scanner.insts.clone();
            p.offset2inst_index = self.scanner.offset2inst_index.clone();
            parser::parse(p, tokens, customize, true)
        } else {
            let p = self.exec.last_mut().expect("an exec parser");
            let saved = std::mem::replace(&mut p.insts, self.scanner.insts.clone());
            p.offset2inst_index = self.scanner.offset2inst_index.clone();
            p.opc = Some(self.scanner.opc);
            let result = parser::parse(p, tokens, customize, false);
            if result.is_ok() {
                p.insts = saved;
            }
            result
        }
    }

    fn push_fresh_exec_parser(&mut self) -> Result<()> {
        self.exec.push(parser::get_python_parser(self.version, parser::CompileMode::Exec, self.is_pypy)?);
        Ok(())
    }

    fn pop_exec_parser(&mut self) {
        if self.exec.len() > 1 {
            self.exec.pop();
        }
    }
}
