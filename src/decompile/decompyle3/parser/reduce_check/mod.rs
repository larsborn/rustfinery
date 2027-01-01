//! `parsers/reduce_check`: the checks that decide whether a reduction by a rule is invalid,
//! one module per Python module. Every check gets `(self, lhs, n, rule, tree, tokens, first,
//! last)` as a [`Ctx`]; `tree` is the list of the children of the reduction (`None` for the
//! checks registered as `"tokens"`).
//!
//! The checks run inside `try`/`except Exception` (see `base37::run_table_check`), so an
//! exception raised by Python code here (an index out of range, an attribute of the wrong kind
//! of node, a comparison of `None` with an integer) must be an error here too.

pub mod and_check;
pub mod and_cond_check;
pub mod and_not_check;
pub mod break38_check;
pub mod c_tryelsestmt;
pub mod for38_check;
pub mod forelse38_check;
pub mod if_and_elsestmt;
pub mod if_and_stmt;
pub mod if_not_stmtc;
pub mod ifelsestmt;
pub mod iflaststmt;
pub mod ifstmt;
pub mod ifstmts_jump;
pub mod lastc_stmt;
pub mod list_if_not;
pub mod not_or_check;
pub mod or_check;
pub mod or_cond_check;
pub mod pop_return;
pub mod testtrue;
pub mod tryexcept;
pub mod while1elsestmt;
pub mod while1stmt;
#[allow(non_snake_case)]
pub mod whileTruestmt38;
pub mod whilestmt;
pub mod whilestmt38;

use std::rc::Rc;

use crate::decompile::scan::Inst;
use crate::decompile::tree::Node;
use crate::error::{Error, Result};
use crate::pylib::dis::OpModule;
use crate::pylib::obj::Obj;

use super::py;
use super::PythonParser;

/// The check functions of `reduce_check_table`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chk {
    And,
    AndCond,
    AndNot,
    Break,
    CTryelsestmt,
    For38,
    Forelse38,
    IfAndElsestmt,
    IfAndStmt,
    IfNotStmtc,
    Ifelsestmt,
    Iflaststmt,
    Ifstmt,
    IfstmtsJump,
    LastcStmt,
    ListIfNot,
    NotOr,
    Or37,
    OrCond,
    PopReturn,
    Testtrue,
    Tryexcept,
    While1elsestmt,
    While1stmt,
    WhileTruestmt38,
    Whilestmt,
    Whilestmt38,
}

/// The arguments of a check.
pub struct Ctx<'a> {
    pub lhs: &'a str,
    pub n: i64,
    pub rhs: &'a [Rc<str>],
    pub ast: Option<&'a [Node]>,
    pub tokens: &'a [Node],
    pub first: i64,
    pub last: i64,
}

impl Ctx<'_> {
    /// `tokens[i]`
    pub fn t(&self, i: i64) -> Result<Node> {
        py::tok(self.tokens, i)
    }

    /// `tree[i]`
    pub fn tree(&self, i: i64) -> Result<Node> {
        match self.ast {
            Some(a) => py::at(a, i),
            None => Err(Error::Type("'NoneType' object is not subscriptable".into())),
        }
    }

    /// `len(tree)`
    pub fn tree_len(&self) -> Result<usize> {
        match self.ast {
            Some(a) => Ok(a.len()),
            None => Err(Error::Type("object of type 'NoneType' has no len()".into())),
        }
    }

    /// `bool(tree)`
    pub fn tree_truthy(&self) -> bool {
        self.ast.is_some_and(|a| !a.is_empty())
    }

    /// `rule[1] == rhs`
    pub fn rhs_is(&self, rhs: &[&str]) -> bool {
        self.rhs.len() == rhs.len() && self.rhs.iter().zip(rhs).all(|(a, b)| &**a == *b)
    }

    /// `rule == (lhs, rhs)`
    pub fn rule_is(&self, lhs: &str, rhs: &[&str]) -> bool {
        self.lhs == lhs && self.rhs_is(rhs)
    }

    /// `rule[1][i]`
    pub fn rhs_at(&self, i: i64) -> Result<Rc<str>> {
        py::at(self.rhs, i)
    }

    /// `rule[1][a:b]` (with `b` `None` for the end), compared with a tuple.
    pub fn rhs_slice_is(&self, a: i64, b: Option<i64>, rhs: &[&str]) -> bool {
        let n = self.rhs.len() as i64;
        let norm = |k: i64| if k < 0 { (n + k).max(0) } else { k.min(n) };
        let (a, b) = (norm(a), norm(b.unwrap_or(n)));
        let slice: &[Rc<str>] = if a < b { &self.rhs[a as usize..b as usize] } else { &[] };
        slice.len() == rhs.len() && slice.iter().zip(rhs).all(|(x, y)| &**x == *y)
    }
}

/// `self.offset2inst_index[offset]`
pub fn o2i(p: &PythonParser, offset: &Obj) -> Result<i64> {
    let k = py::key_of(offset)?;
    p.offset2inst_index.get(&k).map(|v| *v as i64).ok_or_else(|| Error::Key(k.to_string()))
}

/// `self.offset2inst_index[offset]` for an integer.
pub fn o2ii(p: &PythonParser, offset: i64) -> Result<i64> {
    p.offset2inst_index.get(&offset).map(|v| *v as i64).ok_or_else(|| Error::Key(offset.to_string()))
}

/// `self.insts[i]`
pub fn inst(p: &PythonParser, i: i64) -> Result<Inst> {
    py::inst(&p.insts, i)
}

/// `self.opc`, which only the exec parser has.
pub fn opc(p: &PythonParser) -> Result<&'static OpModule> {
    p.opc.ok_or_else(|| {
        Error::Value(format!("AttributeError: '{}' object has no attribute 'opc'", p.variant.class_name()))
    })
}

/// `opc.JUMP_OPS` and `opc.nofollow` of the opcode modules of xdis.
fn opc_sets(opc: &OpModule) -> Result<(&'static [u32], &'static [u32])> {
    match opc.name {
        "opcode_37" => Ok((&[93, 110, 111, 112, 113, 114, 115, 119, 120, 121, 122, 143, 154], &[80, 83, 110, 113, 119, 130])),
        "opcode_38" => Ok((&[93, 110, 111, 112, 113, 114, 115, 122, 143, 154, 162], &[83, 110, 113, 130])),
        "opcode_38pypy" => Ok((&[93, 110, 111, 112, 113, 114, 115, 121, 122, 143, 154, 162], &[83, 110, 113, 130])),
        other => Err(Error::NotImplemented(format!("the jump tables of xdis.opcodes.{}", other))),
    }
}

/// `opcode in opc.nofollow`
pub fn nofollow(opc: &OpModule, opcode: u32) -> Result<bool> {
    Ok(opc_sets(opc)?.1.contains(&opcode))
}

/// `op in opc.JUMP_OPS`
pub fn jump_op(opc: &OpModule, op: u32) -> Result<bool> {
    Ok(opc_sets(opc)?.0.contains(&op))
}

/// `opc.opmap.get(name)`
pub fn opmap(opc: &OpModule, name: &str) -> Option<u32> {
    opc.opname.iter().position(|n| *n == name).map(|i| i as u32)
}

/// The opcode module of a token (`token.opc`): the one it names, or the one of the parser
/// version for tokens that do not say.
pub fn token_opc(p: &PythonParser, t: &Node) -> Result<&'static OpModule> {
    let name = t.tok().and_then(|t| t.opc);
    let name = match name {
        Some(n) => n.to_string(),
        None => crate::decompile::scan::opcode_module_name(p.version, p.is_pypy),
    };
    crate::decompile::scan::opcode_module(&name)
}

/// Runs a check.
pub fn run(p: &PythonParser, chk: Chk, c: &Ctx) -> Result<bool> {
    match chk {
        Chk::And => and_check::and_invalid(p, c),
        Chk::AndCond => and_cond_check::and_cond_check(p, c),
        Chk::AndNot => and_not_check::and_not_check(p, c),
        Chk::Break => break38_check::break_invalid(p, c),
        Chk::CTryelsestmt => c_tryelsestmt::c_tryelsestmt(p, c),
        Chk::For38 => for38_check::for38_invalid(p, c),
        Chk::Forelse38 => forelse38_check::forelse38_invalid(p, c),
        Chk::IfAndElsestmt => if_and_elsestmt::if_and_elsestmt(p, c),
        Chk::IfAndStmt => if_and_stmt::if_and_stmt(p, c),
        Chk::IfNotStmtc => if_not_stmtc::if_not_stmtc_invalid(p, c),
        Chk::Ifelsestmt => ifelsestmt::ifelsestmt(p, c),
        Chk::Iflaststmt => iflaststmt::iflaststmt(p, c),
        Chk::Ifstmt => ifstmt::ifstmt(p, c),
        Chk::IfstmtsJump => ifstmts_jump::ifstmts_jump_invalid(p, c),
        Chk::LastcStmt => lastc_stmt::lastc_stmt(p, c),
        Chk::ListIfNot => list_if_not::list_if_not(p, c),
        Chk::NotOr => not_or_check::not_or_check(p, c),
        Chk::Or37 => or_check::or_check37_invalid(p, c),
        Chk::OrCond => or_cond_check::or_cond_check_invalid(p, c),
        Chk::PopReturn => pop_return::pop_return_check(p, c),
        Chk::Testtrue => testtrue::testtrue(p, c),
        Chk::Tryexcept => tryexcept::tryexcept(p, c),
        Chk::While1elsestmt => while1elsestmt::while1elsestmt(p, c),
        Chk::While1stmt => while1stmt::while1stmt(p, c),
        Chk::WhileTruestmt38 => whileTruestmt38::while_true_stmt38_check(p, c),
        Chk::Whilestmt => whilestmt::whilestmt(p, c),
        Chk::Whilestmt38 => whilestmt38::whilestmt38_check(p, c),
    }
}

/// An `AssertionError` inside a check.
pub fn assert_failed() -> Error {
    super::assertion("")
}

/// Shorthand for an integer value.
pub fn int(i: i64) -> Obj {
    Obj::int(i)
}
