//! uncompyle6: the decompiler for the bytecode of Python 1.0 to 3.8.
//!
//! `uncompyle6.main.decompile` asserts that it got a code object, writes its header and calls
//! `semantics.pysource.code_deparse`, which picks the scanner of the version
//! (`scanner.get_scanner`), turns the code object into tokens, parses them and writes the
//! source.

pub mod parser;
pub mod scanner;
pub mod semantics;
pub mod tok;

use crate::error::{Error, Result};
use crate::pylib::decompile::PyCode;
use crate::pylib::tables::UNCOMPYLE6_VERSIONS;

use super::engine::{code_of, message, version_str, Attempt};

/// `uncompyle6.main.decompile` as `decompile_buffer` calls it.
pub fn decompile(code: &PyCode) -> Result<Attempt> {
    let co = match code_of(code) {
        Ok(co) => co,
        Err(m) => return Ok(Attempt::Failed(m)),
    };
    let v2 = (code.version[0], code.version.get(1).copied().unwrap_or(0));
    if !UNCOMPYLE6_VERSIONS.contains(&v2) {
        return Ok(Attempt::Failed(format!(
            "Unsupported Python version, {}, for decompilation",
            version_str(&code.version)
        )));
    }
    let result = (|| -> Result<String> {
        let co = match &code.container {
            crate::pylib::obj::Obj::Code(c) => c.clone(),
            _ => unreachable!(),
        };
        let mut frontend = Pipeline::new(&code.version, code.is_pypy)?;
        semantics::code_deparse(&co, &code.version, code.is_pypy, &mut frontend)
    })();
    match result {
        Ok(body) => Ok(Attempt::Source(super::engine::output("uncompyle6", code, co, &body))),
        Err(e @ Error::NotImplemented(_)) => Err(e),
        Err(e) => Ok(Attempt::Failed(message(&e))),
    }
}

/// The scanner and the parser of one `code_deparse`: `get_scanner` and the parser of the
/// `SourceWalker` (replaced for a while in gencomp.py).
struct Pipeline {
    version: Vec<u32>,
    is_pypy: bool,
    scanner: scanner::Scanner,
    parsers: Vec<parser::PythonParser>,
}

impl Pipeline {
    fn new(version: &[u32], is_pypy: bool) -> Result<Pipeline> {
        let scanner = scanner::Scanner::new(version, is_pypy)?;
        let parsers = vec![parser::get_python_parser(version, "exec", is_pypy)?];
        Ok(Pipeline { version: version.to_vec(), is_pypy, scanner, parsers })
    }
}

impl semantics::Frontend for Pipeline {
    fn ingest(
        &mut self,
        co: &std::rc::Rc<crate::pylib::code::Code>,
        classname: Option<&str>,
    ) -> Result<(Vec<super::tree::Node>, parser::Customize)> {
        self.scanner.ingest(co, classname)
    }

    fn parse(
        &mut self,
        tokens: &mut Vec<super::tree::Node>,
        customize: &mut parser::Customize,
        code: &std::rc::Rc<crate::pylib::code::Code>,
    ) -> Result<super::tree::Node> {
        let p = self.parsers.last_mut().expect("a parser");
        p.insts = self.scanner.insts.clone();
        p.offset2inst_index = self.scanner.offset2inst_index.clone();
        p.opc = Some(self.scanner.opc);
        parser::parse(p, tokens, customize, code)
    }

    fn push_fresh_exec_parser(&mut self) -> Result<()> {
        self.parsers.push(parser::get_python_parser(&self.version, "exec", self.is_pypy)?);
        Ok(())
    }

    fn pop_exec_parser(&mut self) {
        if self.parsers.len() > 1 {
            self.parsers.pop();
        }
    }
}
