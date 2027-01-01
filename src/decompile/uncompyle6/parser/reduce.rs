//! `parsers/reducecheck`: the checks that decide whether a reduction by a rule is invalid. Every
//! check gets `(self, lhs, n, rule, tree, tokens, first, last)` as a [`Ctx`]; `tree` is the
//! list of the children of the reduction (`None` for the checks registered as `"tokens"` or
//! `"noAST"`), `rule` is the rule of the parser tables (with `\e_` symbols for nullable
//! nonterminals that derived nothing).
//!
//! An exception raised by the Python code must be an error here too: the 3.7+ parsers turn it
//! into a `ParserError`, the others let it propagate.

use std::rc::Rc;

use crate::decompile::scan::Inst;
use crate::decompile::tree::Node;
use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::pyx::{self as py, attr, child, eq, ge, gt, is_in, le, lt, node_eq, off2int};
use super::PythonParser;

/// The check functions of `reduce_check_table`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chk {
    And,
    AndNot,
    AugAssign1,
    ExceptHandler,
    ExceptHandlerElse,
    ForBlock,
    Ifelsestmt,
    Ifelsestmt2,
    Iflaststmt,
    Ifstmt,
    Ifstmt2,
    IfstmtsJump,
    JoinedStr,
    Or,
    PopReturn,
    Testtrue,
    Tryelsestmt,
    Tryelsestmtl3,
    Tryexcept,
    While1elsestmt,
    While1stmt,
    Whilestmt,
    Whilestmt38,
}

impl Chk {
    /// `fn.__name__`
    pub fn name(self) -> &'static str {
        match self {
            Chk::And => "and_invalid",
            Chk::AndNot => "and_not_check",
            Chk::AugAssign1 => "aug_assign1_check",
            Chk::ExceptHandler => "except_handler",
            Chk::ExceptHandlerElse => "except_handler_else",
            Chk::ForBlock => "for_block_invalid",
            Chk::Ifelsestmt => "ifelsestmt",
            Chk::Ifelsestmt2 => "ifelsestmt2",
            Chk::Iflaststmt => "iflaststmt",
            Chk::Ifstmt => "ifstmt",
            Chk::Ifstmt2 => "ifstmt2",
            Chk::IfstmtsJump => "ifstmts_jump",
            Chk::JoinedStr => "joined_str_invalid",
            Chk::Or => "or_check",
            Chk::PopReturn => "pop_return_check",
            Chk::Testtrue => "testtrue",
            Chk::Tryelsestmt => "tryelsestmt",
            Chk::Tryelsestmtl3 => "tryelsestmtl3",
            Chk::Tryexcept => "tryexcept",
            Chk::While1elsestmt => "while1elsestmt",
            Chk::While1stmt => "while1stmt",
            Chk::Whilestmt => "whilestmt",
            Chk::Whilestmt38 => "whilestmt38_check",
        }
    }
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

    /// `rule[1][a:b]` (with `b` `None` for the end), compared with a tuple.
    pub fn rhs_slice_is(&self, a: i64, b: Option<i64>, rhs: &[&str]) -> bool {
        slice_is(self.rhs, a, b, rhs)
    }
}

/// `seq[a:b] == rhs` for a tuple of strings.
pub fn slice_is(seq: &[Rc<str>], a: i64, b: Option<i64>, rhs: &[&str]) -> bool {
    let n = seq.len() as i64;
    let norm = |k: i64| if k < 0 { (n + k).max(0) } else { k.min(n) };
    let (a, b) = (norm(a), norm(b.unwrap_or(n)));
    let slice: &[Rc<str>] = if a < b { &seq[a as usize..b as usize] } else { &[] };
    slice.len() == rhs.len() && slice.iter().zip(rhs).all(|(x, y)| &**x == *y)
}

/// `self.offset2inst_index[offset]`
pub fn o2i(p: &PythonParser, offset: &Obj) -> Result<i64> {
    let k = match py::index_int(offset) {
        Some(v) => {
            use num_traits::ToPrimitive;
            v.to_i64().ok_or_else(|| Error::Key(v.to_string()))?
        }
        None => {
            if let Obj::Float(f) = offset {
                if f.fract() == 0.0 && f.is_finite() {
                    *f as i64
                } else {
                    return Err(Error::Key(crate::pylib::obj::repr(offset)));
                }
            } else if matches!(offset, Obj::List(_) | Obj::Dict(_) | Obj::Set(_)) {
                return Err(Error::Type(format!("unhashable type: '{}'", offset.type_name())));
            } else {
                return Err(Error::Key(crate::pylib::obj::repr(offset)));
            }
        }
    };
    p.offset2inst_index.get(&k).map(|v| *v as i64).ok_or_else(|| Error::Key(k.to_string()))
}

/// `self.insts[i]`
pub fn inst(p: &PythonParser, i: i64) -> Result<Inst> {
    py::inst(&p.insts, i)
}

/// An `AssertionError` inside a check.
pub fn assert_failed() -> Error {
    super::assertion("")
}

/// Shorthand for an integer value.
pub fn int(i: i64) -> Obj {
    Obj::int(i)
}

fn no_attr(n: &Node, name: &str) -> Error {
    let class = if n.is_token() { "Token" } else { "SyntaxTree" };
    Error::Value(format!("AttributeError: '{}' object has no attribute '{}'", class, name))
}

/// `isinstance(o, int)`
fn is_int(o: &Obj) -> bool {
    matches!(o, Obj::Int(_) | Obj::Long(_) | Obj::Bool(_))
}

/// Runs a check.
pub fn run(p: &PythonParser, chk: Chk, c: &Ctx) -> Result<bool> {
    match chk {
        Chk::And => and_invalid(p, c),
        Chk::AndNot => and_not_check(p, c),
        Chk::AugAssign1 => aug_assign1_check(p, c),
        Chk::ExceptHandler => except_handler(p, c),
        Chk::ExceptHandlerElse => except_handler_else(p, c),
        Chk::ForBlock => for_block_invalid(p, c),
        Chk::Ifelsestmt => ifelsestmt(p, c),
        Chk::Ifelsestmt2 => ifelsestmt2(p, c),
        Chk::Iflaststmt => iflaststmt(p, c),
        Chk::Ifstmt => ifstmt(p, c),
        Chk::Ifstmt2 => ifstmt2(p, c),
        Chk::IfstmtsJump => ifstmts_jump(p, c),
        Chk::JoinedStr => joined_str_invalid(p, c),
        Chk::Or => or_check(p, c),
        Chk::PopReturn => pop_return_check(p, c),
        Chk::Testtrue => testtrue(p, c),
        Chk::Tryelsestmt => tryelsestmt(p, c),
        Chk::Tryelsestmtl3 => tryelsestmtl3(p, c),
        Chk::Tryexcept => tryexcept(p, c),
        Chk::While1elsestmt => while1elsestmt(p, c),
        Chk::While1stmt => while1stmt(p, c),
        Chk::Whilestmt => whilestmt(p, c),
        Chk::Whilestmt38 => whilestmt38_check(p, c),
    }
}

/// `and_check.and_invalid`
pub fn and_invalid(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let jmp = c.tree(1)?;
    if !jmp.kind().starts_with("jmp_") {
        return Ok(false);
    }
    if c.last == c.n {
        return Ok(true);
    }
    let j0 = child(&jmp, 0)?;
    let jmp_target = attr(&j0)?;
    let jmp_offset = py::offset(&j0)?;
    if le(&int(off2int(&c.t(c.first)?, true)?), &jmp_target)? && lt(&jmp_target, &int(off2int(&c.t(c.last)?, true)?))? {
        return Ok(true);
    }
    if c.rule_is("and", &["expr", "jmp_false", "expr", "jmp_false"]) {
        let jmp2_target = attr(&child(&c.tree(3)?, 0)?)?;
        return Ok(!eq(&jmp_target, &jmp2_target));
    } else if c.rule_is("and", &["expr", "jmp_false", "expr", "POP_JUMP_IF_TRUE"]) {
        let jmp2_target = attr(&c.tree(3)?)?;
        return Ok(eq(&jmp_target, &jmp2_target));
    } else if c.rule_is("and", &["expr", "jmp_false", "expr"]) {
        let tl = c.t(c.last)?;
        if tl.is("POP_JUMP_IF_FALSE") {
            return Ok(!eq(&jmp_target, &attr(&tl)?));
        } else if is_in(&tl, &["POP_JUMP_IF_TRUE", "JUMP_IF_TRUE_OR_POP"]) {
            if c.last + 1 < c.n && c.t(c.last + 1)?.is("COME_FROM") {
                return Ok(!eq(&jmp_target, &int(off2int(&c.t(c.last + 1)?, true)?)));
            }
            return Ok(!eq(&py::add(&jmp_target, 2, "+")?, &attr(&tl)?));
        }
    } else if c.rule_is("and", &["expr", "jmp_false", "expr", "COME_FROM"]) {
        return Ok(!eq(&attr(&c.tree(-1)?)?, &jmp_offset));
    }
    Ok(!eq(&jmp_target, &int(off2int(&c.t(c.last)?, true)?)))
}

/// `and_not_check.and_not_check`
pub fn and_not_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let jmp = c.tree(1)?;
    if !jmp.kind().starts_with("jmp_") {
        return Ok(false);
    }
    if c.last == c.n {
        return Ok(true);
    }
    let jmp_target = attr(&child(&jmp, 0)?)?;
    if le(&int(off2int(&c.t(c.first)?, true)?), &jmp_target)? && lt(&jmp_target, &int(off2int(&c.t(c.last)?, true)?))? {
        return Ok(true);
    }
    if c.rule_is("and_not", &["expr", "jmp_false", "expr", "POP_JUMP_IF_TRUE"]) {
        let jmp2_target = attr(&c.tree(3)?)?;
        return Ok(!eq(&jmp_target, &jmp2_target));
    }
    Ok(!eq(&jmp_target, &int(off2int(&c.t(c.last)?, true)?)))
}

/// `aug_assign.aug_assign1_check`
pub fn aug_assign1_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let expr = c.tree(0)?;
    Ok(expr.is("expr") && child(&expr, 0)?.is("or"))
}

/// `except_handler.except_handler`
pub fn except_handler(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let end_token = c.t(c.last - 1)?;
    if p.version == (1, 4) {
        return Ok(false);
    }
    if !end_token.is("COME_FROM") {
        return Ok(false);
    }
    let a = attr(&end_token)?;
    Ok(!matches!(a, Obj::None) && lt(&a, &py::offset(&c.t(c.first)?)?)?)
}

/// `except_handler_else.except_handler_else`
pub fn except_handler_else(p: &PythonParser, c: &Ctx) -> Result<bool> {
    if p.version != (2, 7) && p.version != (3, 5) {
        return Ok(false);
    }
    let tf = c.t(c.first)?;
    if is_in(&tf, &["JUMP_FORWARD", "JUMP_ABSOLUTE"]) {
        let first_jump_target = py::pattr(&tf)?;
        let last = c.last.min(c.tokens.len() as i64 - 1);
        let mut i = last;
        while i > c.first {
            if c.t(i)?.is("END_FINALLY") {
                let second_jump = c.t(i - 1)?;
                if is_in(&second_jump, &["JUMP_FORWARD", "JUMP_ABSOLUTE"]) {
                    let second_jump_target = py::pattr(&second_jump)?;
                    let equal_target = eq(&second_jump_target, &first_jump_target);
                    return Ok(if equal_target { c.lhs != "except_handler" } else { c.lhs != "except_handler_else" });
                }
                return Ok(false);
            }
            i -= 1;
        }
    }
    Ok(false)
}

/// `for_block_check.for_block_invalid`
pub fn for_block_invalid(p: &PythonParser, c: &Ctx) -> Result<bool> {
    if c.rule_is("for_block", &["l_stmts_opt", "JUMP_ABSOLUTE", "JUMP_BACK", "JUMP_BACK"]) {
        let jump_back1 = c.t(c.last - 2)?;
        let jump_back2 = c.t(c.last - 1)?;
        if !eq(&attr(&jump_back1)?, &attr(&jump_back2)?) {
            return Ok(true);
        }
        let jump_absolute = c.t(c.last - 3)?;
        if !eq(&attr(&jump_absolute)?, &py::offset(&jump_back2)?) {
            return Ok(true);
        }
        if p.version == (2, 7) {
            return Ok(false);
        }
    }
    if c.rhs.len() <= 1 || !c.tree_truthy() {
        return Ok(false);
    }
    come_froms_check(c)
}

/// The shared tail of `for_block_invalid` and `ifstmts_jump`.
fn come_froms_check(c: &Ctx) -> Result<bool> {
    let come_froms = c.tree(-1)?;
    let mut pop_jump_index = c.first - 1;
    while pop_jump_index > 0 && is_in(&c.t(pop_jump_index)?, &["ELSE", "POP_TOP", "JUMP_FORWARD", "COME_FROM"]) {
        pop_jump_index -= 1;
    }
    let pj = c.t(pop_jump_index)?;
    let pj_attr = attr(&pj)?;
    if gt(&pj_attr, &int(256))? {
        return Ok(false);
    }
    let pop_jump_offset = off2int(&pj, false)?;
    if come_froms.is_token() {
        if lt(&pj_attr, &int(pop_jump_offset))? && !c.tree(0)?.is("pass") {
            return Ok(false);
        }
        let cf = attr(&come_froms)?;
        return Ok(!matches!(cf, Obj::None) && gt(&int(pop_jump_offset), &cf)?);
    }
    if come_froms.is_empty() {
        return Ok(false);
    }
    let last = child(&come_froms, -1)?;
    if last.is_tree() {
        return Err(no_attr(&last, "attr"));
    }
    gt(&int(pop_jump_offset), &attr(&last)?)
}

/// `ifstmts_jump.ifstmts_jump`
pub fn ifstmts_jump(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    if c.rhs.len() <= 1 || !c.tree_truthy() {
        return Ok(false);
    }
    come_froms_check(c)
}

/// `rule in IFELSE_STMT_RULES` of `ifelsestmt.py`
fn ifelse_rule(c: &Ctx) -> bool {
    const RULES: &[(&str, &[&str])] = &[
        ("ifelsestmt", &["testexpr", "c_stmts_opt", "jump_forward_else", "else_suite", "_come_froms"]),
        ("ifelsestmt", &["testexpr", "c_stmts_opt", "jump_forward_else", "else_suite", "\\e__come_froms"]),
        ("ifelsestmtl", &["testexpr", "c_stmts_opt", "jump_forward_else", "else_suitec"]),
        ("ifelsestmtc", &["testexpr", "c_stmts_opt", "jump_forward_else", "else_suitec", "\\e__come_froms"]),
        ("ifelsestmtc", &["testexpr", "c_stmts_opt", "jump_absolute_else", "else_suitec"]),
        ("ifelsestmtc", &["testexpr", "c_stmts_opt", "JUMP_ABSOLUTE", "else_suitec"]),
        ("ifelsestmt", &["testexpr", "c_stmts_opt", "jf_cfs", "else_suite", "\\e_opt_come_from_except"]),
        ("ifelsestmt", &["testexpr", "c_stmts_opt", "JUMP_FORWARD", "else_suite", "come_froms"]),
        ("ifelsestmtc", &["testexpr", "c_stmts_opt", "JUMP_FORWARD", "else_suite", "come_froms"]),
        ("ifelsestmt", &["testexpr", "c_stmts", "come_froms", "else_suite", "come_froms"]),
        ("ifelsestmt", &["testexpr", "c_stmts_opt", "jf_cfs", "else_suite", "opt_come_from_except"]),
        ("ifelsestmt", &["testexpr", "c_stmts_opt", "jf_cf_pop", "else_suite"]),
        ("ifelsestmt", &["testexpr", "stmts", "jf_cfs", "else_suite_opt", "opt_come_from_except"]),
        ("ifelsestmt", &["testexpr", "stmts", "jf_cfs", "\\e_else_suite_opt", "\\e_opt_come_from_except"]),
        ("ifelsestmt", &["testexpr", "stmts", "jf_cfs", "\\e_else_suite_opt", "opt_come_from_except"]),
    ];
    RULES.iter().any(|(l, r)| c.rule_is(l, r))
}

/// The check of `raise_stmt1 LOAD_ASSERT` in `c_stmts` that both if/else checks start with.
fn assert_in_stmts(c: &Ctx) -> Result<bool> {
    let stmts = c.tree(1)?;
    if stmts.is("c_stmts") && py::len_of(&stmts)? == 1 {
        let raise_stmt1 = child(&stmts, 0)?;
        if raise_stmt1.is("raise_stmt1") && child(&raise_stmt1, 0)?.is("LOAD_ASSERT") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `ifelsestmt.ifelsestmt`
pub fn ifelsestmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let n = c.n;
    let mut last = c.last;
    if last + 1 < n && c.t(last + 1)?.is("COME_FROM_LOOP") && c.lhs != "ifelsestmtc" {
        return Ok(true);
    }
    let first_offset = int(off2int(&c.t(c.first)?, true)?);
    if !ifelse_rule(c) {
        return Ok(false);
    }
    if assert_in_stmts(c)? {
        return Ok(true);
    }
    if c.tree_len()? == 5 {
        let mut end_come_froms = c.tree(-1)?;
        if !end_come_froms.is("else_suite") && p.version >= (3, 0) {
            if end_come_froms.is("opt_come_from_except") && py::len_of(&end_come_froms)? > 0 {
                end_come_froms = child(&end_come_froms, 0)?;
            }
            if end_come_froms.is_tree() {
                if !end_come_froms.is_empty() {
                    return gt(&first_offset, &attr(&child(&end_come_froms, -1)?)?);
                }
            } else if gt(&first_offset, &attr(&end_come_froms)?)? {
                return Ok(true);
            }
        }
        let last_token = if p.version < (3, 0) { c.tree(-1)? } else { c.t(last)? };
        if last_token.is("COME_FROM") && gt(&first_offset, &attr(&last_token)?)? {
            if p.version < (3, 0) && inst(p, o2i(p, &attr(&last_token)?)?)?.opname != "SETUP_LOOP" {
                return Ok(true);
            }
        }
    }
    let testexpr = c.tree(0)?;
    let t0 = child(&testexpr, 0)?;
    if is_in(&t0, &["testtrue", "testfalse"]) {
        let if_condition = t0;
        let else_suite = c.tree(3)?;
        if !else_suite.kind().starts_with("else_suite") {
            return Err(assert_failed());
        }
        if py::len_of(&if_condition)? > 1 && child(&if_condition, 1)?.kind().starts_with("jmp_") {
            if last == n {
                last -= 1;
            }
            let jmp = child(&if_condition, 1)?;
            let jmp_target = if p.version >= (2, 7) {
                attr(&child(&jmp, 0)?)?
            } else {
                py::int_of(&py::pattr(&child(&jmp, 0)?)?)?
            };
            let mut jump_else_end = c.tree(2)?;
            if jump_else_end.is("jf_cf_pop") {
                jump_else_end = child(&jump_else_end, 0)?;
            }
            if jump_else_end.is("JUMP_FORWARD") {
                let endif_target = py::int_of(&py::pattr(&jump_else_end)?)?;
                let last_offset = int(off2int(&c.t(last)?, true)?);
                if !eq(&endif_target, &last_offset) {
                    return Ok(true);
                }
            }
            let last_offset = int(off2int(&c.t(last)?, false)?);
            if eq(&jmp_target, &last_offset) {
                return Ok(true);
            }
            if is_in(&jump_else_end, &["jf_cfs", "jump_forward_else"]) && child(&jump_else_end, 0)?.is("JUMP_FORWARD") {
                let jump_else_forward = child(&jump_else_end, 0)?;
                if lt(&attr(&jump_else_forward)?, &last_offset)? {
                    return Ok(true);
                }
            }
            if is_in(&jump_else_end, &["jb_elsec", "jb_elsel", "jf_cfs", "jb_cfs"]) && child(&jump_else_end, -1)?.is("COME_FROM") {
                if !eq(&int(off2int(&child(&jump_else_end, -1)?, true)?), &jmp_target) {
                    return Ok(true);
                }
            }
            if gt(&first_offset, &jmp_target)? {
                if c.lhs == "ifelsestmtl" || c.lhs == "ifelsestmtc" {
                    let jump_false = jmp.clone();
                    if is_in(&c.tree(2)?, &["JUMP_FORWARD", "JUMP_ABSOLUTE"])
                        && jump_false.is("jmp_false")
                        && py::len_of(&else_suite)? == 1
                    {
                        let suite_stmts = child(&else_suite, 0)?;
                        let continue_stmt = child(&suite_stmts, 0)?;
                        if is_in(&suite_stmts, &["suite_stmts", "c_stmts"])
                            && py::len_of(&suite_stmts)? == 1
                            && continue_stmt.is("continue")
                            && eq(&attr(&child(&jump_false, 0)?)?, &attr(&child(&continue_stmt, 0)?)?)
                        {
                            return Ok(false);
                        }
                    }
                }
                return Ok(true);
            }
            return Ok(gt(&jmp_target, &last_offset)? && !c.t(last)?.is("JUMP_FORWARD"));
        }
    }
    Ok(false)
}

/// `ifelsestmt2.ifelsestmt2`
pub fn ifelsestmt2(p: &PythonParser, c: &Ctx) -> Result<bool> {
    const RULES: &[(&str, &[&str])] = &[
        ("ifelsestmt", &["testexpr_then", "pass", "filler", "else_suitel", "COME_FROM", "POP_TOP"]),
        ("ifelsestmt", &["testexpr_then", "c_stmts_opt", "\\e_filler", "else_suitel", "come_froms", "POP_TOP"]),
        ("ifelsestmt", &["testexpr_then", "\\e_c_stmts_opt", "\\e_filler", "else_suitel", "come_froms", "POP_TOP"]),
    ];
    let n = c.n;
    let mut last = c.last;
    if last + 1 < n && c.t(last + 1)?.is("COME_FROM_LOOP") && c.lhs != "ifelsestmtc" {
        return Ok(true);
    }
    if !RULES.iter().any(|(l, r)| c.rule_is(l, r)) {
        return Ok(false);
    }
    if assert_in_stmts(c)? {
        return Ok(true);
    }
    if c.tree_len()? == 6 && c.tree(-1)?.is("POP_TOP") {
        let last_token = c.tree(-2)?;
        if last_token.is("COME_FROM") && gt(&py::offset(&c.t(c.first)?)?, &attr(&last_token)?)? {
            if inst(p, o2i(p, &attr(&last_token)?)?)?.opname != "SETUP_LOOP" {
                return Ok(true);
            }
        }
    }
    let testexpr = c.tree(0)?;
    let t0 = child(&testexpr, 0)?;
    if is_in(&t0, &["testtrue", "testfalse", "testfalse_then"]) {
        let if_condition = t0;
        let else_suite = c.tree(3)?;
        if !else_suite.kind().starts_with("else_suite") {
            return Err(assert_failed());
        }
        if py::len_of(&if_condition)? > 1 && child(&if_condition, 1)?.kind().starts_with("jmp_") {
            if last == n {
                last -= 1;
            }
            let jmp = child(&if_condition, 1)?;
            let jmp_target = py::int_of(&py::pattr(&child(&jmp, 0)?)?)?;
            let mut jump_else_end = if c.tree(2)?.is("filler") { c.tree(3)? } else { c.tree(2)? };
            if jump_else_end.is("jf_cfs") {
                jump_else_end = child(&jump_else_end, 0)?;
            }
            if jump_else_end.is("JUMP_FORWARD") {
                let endif_target = py::int_of(&py::pattr(&jump_else_end)?)?;
                let last_offset = int(off2int(&c.t(last)?, true)?);
                if !eq(&endif_target, &last_offset) {
                    return Ok(true);
                }
            }
            let last_offset = int(off2int(&c.t(last)?, false)?);
            if le(&jmp_target, &last_offset)? {
                return Ok(true);
            }
            if is_in(&jump_else_end, &["jf_cfs", "jump_forward_else"]) && child(&jump_else_end, 0)?.is("JUMP_FORWARD") {
                let jump_else_forward = child(&jump_else_end, 0)?;
                if lt(&attr(&jump_else_forward)?, &last_offset)? {
                    return Ok(true);
                }
            }
            if is_in(&jump_else_end, &["jb_elsec", "jb_elsel", "jf_cfs", "jb_cfs"]) && child(&jump_else_end, -1)?.is("COME_FROM") {
                if !eq(&int(off2int(&child(&jump_else_end, -1)?, true)?), &jmp_target) {
                    return Ok(true);
                }
            }
            if gt(&int(off2int(&c.t(c.first)?, true)?), &jmp_target)? {
                return Ok(true);
            }
            return Ok(gt(&jmp_target, &last_offset)? && !c.t(last)?.is("JUMP_FORWARD"));
        }
    }
    Ok(false)
}

/// `iflaststmt.iflaststmt`
pub fn iflaststmt(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let n = c.n;
    let mut last = c.last;
    let testexpr = c.tree(0)?;
    let test = child(&testexpr, 0)?;
    if is_in(&test, &["testtrue", "testfalse"]) && py::len_of(&test)? > 1 && child(&test, 1)?.kind().starts_with("jmp_") {
        if last == n {
            last -= 1;
        }
        let jmp_target = attr(&child(&child(&test, 1)?, 0)?)?;
        if le(&int(off2int(&c.t(c.first)?, true)?), &jmp_target)? && lt(&jmp_target, &int(off2int(&c.t(last)?, true)?))? {
            return Ok(true);
        }
        if last + 1 < n && !c.t(last - 1)?.is("JUMP_BACK") && c.t(last + 1)?.is("COME_FROM_LOOP") {
            return Ok(true);
        }
        if c.first > 0 && c.t(c.first - 1)?.is("POP_JUMP_IF_FALSE") {
            return Ok(eq(&attr(&c.t(c.first - 1)?)?, &jmp_target));
        }
        if gt(&jmp_target, &int(off2int(&c.t(last)?, true)?))? {
            if eq(&jmp_target, &attr(&c.t(last - 1)?)?) {
                return Ok(false);
            }
            if last < n && c.t(last)?.kind().starts_with("JUMP") {
                return Ok(false);
            }
            return Ok(true);
        }
    }
    Ok(false)
}

/// `int(tokens[l].offset.split("_")[0], 10)` or the integer offset.
fn last_offset_of(t: &Node) -> Result<Obj> {
    let tk = t.tok().ok_or_else(|| no_attr(t, "offset"))?;
    Ok(match &tk.offset {
        crate::decompile::tree::Offset::Int(i) => int(*i),
        crate::decompile::tree::Offset::Str(s) => int(py::int_of_str(s.split('_').next().unwrap_or(""))?),
    })
}

/// `ifstmt.ifstmt`
pub fn ifstmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let n = c.n;
    let mut last = c.last;
    let first_offset = int(off2int(&c.t(c.first)?, false)?);
    if c.lhs == "ifstmtl" {
        if last == n {
            last -= 1;
        }
        let a = attr(&c.t(last)?)?;
        if a.truthy() && is_int(&a) && ge(&first_offset, &a)? {
            return Ok(true);
        }
    }
    let mut l = last;
    if l == n {
        l -= 1;
    }
    let last_offset = last_offset_of(&c.t(l)?)?;
    for i in c.first..l {
        let t = c.t(i)?;
        if is_in(&t, &["POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE"]) {
            let mut pjif_target = attr(&t)?;
            let target_instr = inst(p, o2i(p, &pjif_target)?)?;
            if c.lhs == "iflaststmtl" && target_instr.opname == "JUMP_ABSOLUTE" {
                pjif_target = target_instr.arg.map(Obj::int).unwrap_or(Obj::None);
            }
            if gt(&pjif_target, &last_offset)? {
                let tl = c.t(l)?;
                if tl.is("JUMP_FORWARD") {
                    return Ok(!eq(&attr(&tl)?, &pjif_target));
                }
                return Ok(true);
            } else if c.lhs == "ifstmtl" && gt(&first_offset, &pjif_target)? {
                return Ok(false);
            }
        }
    }
    if c.tree_truthy() {
        let testexpr = c.tree(0)?;
        if last + 1 < n && c.t(last + 1)?.is("COME_FROM_LOOP") {
            return Ok(true);
        }
        let test = child(&testexpr, 0)?;
        if is_in(&test, &["testtrue", "testfalse"]) && py::len_of(&test)? > 1 && child(&test, 1)?.kind().starts_with("jmp_") {
            let jmp_target = attr(&child(&child(&test, 1)?, 0)?)?;
            if le(&first_offset, &jmp_target)? && lt(&jmp_target, &int(off2int(&c.t(last)?, false)?))? {
                return Ok(true);
            }
            if gt(&jmp_target, &int(off2int(&c.t(last)?, true)?))? {
                if eq(&jmp_target, &attr(&c.t(last - 1)?)?) {
                    return Ok(false);
                }
                if last < n && c.t(last)?.kind().starts_with("JUMP") {
                    return Ok(false);
                }
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// `ifstmt2.ifstmt2`
pub fn ifstmt2(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let n = c.n;
    let mut last = c.last;
    if c.lhs == "ifstmtl" {
        if last == n {
            last -= 1;
        }
        let a = attr(&c.t(last)?)?;
        if a.truthy() && is_int(&a) && ge(&py::offset(&c.t(c.first)?)?, &a)? {
            return Ok(true);
        }
    }
    let mut l = last;
    if l == n {
        l -= 1;
    }
    let last_offset = last_offset_of(&c.t(l)?)?;
    for i in c.first..l {
        let t = c.t(i)?;
        if is_in(&t, &["JUMP_IF_FALSE", "JUMP_IF_TRUE"]) {
            let mut jif_target = py::int_of(&py::pattr(&t)?)?;
            let target_instr = inst(p, o2i(p, &jif_target)?)?;
            if c.lhs == "iflaststmtl" && target_instr.opname == "JUMP_ABSOLUTE" {
                jif_target = target_instr.arg.map(Obj::int).unwrap_or(Obj::None);
            }
            if gt(&jif_target, &last_offset)? {
                let tl = c.t(l)?;
                if tl.is("JUMP_FORWARD") {
                    return Ok(!eq(&attr(&tl)?, &jif_target));
                }
                return Ok(true);
            } else if c.lhs == "ifstmtl" && gt(&int(off2int(&c.t(c.first)?, true)?), &jif_target)? {
                return Ok(false);
            }
        }
    }
    if c.tree_truthy() {
        let testexpr = c.tree(0)?;
        if last + 1 < n && c.t(last + 1)?.is("COME_FROM_LOOP") {
            return Ok(true);
        }
        let test = child(&testexpr, 0)?;
        if is_in(&test, &["testtrue", "testfalse"]) {
            let jmp = child(&test, 1)?;
            if py::len_of(&test)? > 1 && jmp.kind().starts_with("jmp_") {
                let jmp_target = py::int_of(&py::pattr(&child(&jmp, 0)?)?)?;
                if last == c.tokens.len() as i64 {
                    last -= 1;
                }
                let if_end_offset = int(off2int(&c.t(last)?, false)?);
                if le(&int(off2int(&c.t(c.first)?, true)?), &jmp_target)? && lt(&jmp_target, &if_end_offset)? {
                    let previous_inst_index = o2i(p, &jmp_target)? - 1;
                    let previous_inst = inst(p, previous_inst_index)?;
                    if previous_inst.opname != "JUMP_ABSOLUTE" && !eq(&previous_inst.argval, &if_end_offset) {
                        return Ok(true);
                    }
                }
                if gt(&jmp_target, &int(off2int(&c.t(last)?, true)?))? {
                    if eq(&jmp_target, &attr(&c.t(last - 1)?)?) {
                        return Ok(false);
                    }
                    if last < n && c.t(last)?.kind().starts_with("JUMP") {
                        return Ok(false);
                    }
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// `joined_str_check.joined_str_invalid`
pub fn joined_str_invalid(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let expr1 = c.tree(0)?;
    if !expr1.is("expr") {
        return Ok(false);
    }
    let load_str = child(&expr1, 0)?;
    if !load_str.is("LOAD_STR") {
        return Ok(false);
    }
    let format_value_equal = attr(&load_str)?;
    let Some(fve) = format_value_equal.str_data() else {
        return Err(Error::NotImplemented("joined_str_invalid on a LOAD_STR that is not a string".into()));
    };
    if !fve.ends_with('=') {
        if fve.is_empty() {
            return Err(Error::Index("string index out of range".into()));
        }
        return Ok(false);
    }
    let expr2 = c.tree(1)?;
    if !expr2.is("expr") {
        return Ok(false);
    }
    let formatted_value = child(&expr2, 0)?;
    if !formatted_value.kind().starts_with("formatted_value") {
        return Ok(false);
    }
    let expr2a = child(&formatted_value, 0)?;
    if !expr2a.is("expr") {
        return Ok(false);
    }
    let load_const = child(&expr2a, 0)?;
    if load_const.is("LOAD_CONST") {
        let format_value2 = attr(&load_const)?;
        return Ok(py::s(&format_value2) == fve[..fve.len() - 1]);
    }
    Ok(true)
}

/// `or_check.or_check`
pub fn or_check(p: &PythonParser, c: &Ctx) -> Result<bool> {
    const ASSERT_OPS: &[&str] = &["LOAD_ASSERT", "RAISE_VARARGS_1"];
    if !(c.rhs_slice_is(0, Some(2), &["expr_jt", "expr"])
        || c.rhs_slice_is(0, Some(2), &["expr_jitop", "expr"])
        || c.rhs_slice_is(0, Some(2), &["expr_jit", "expr"]))
    {
        return Ok(false);
    }
    let last = c.last;
    if is_in(&c.t(last)?, ASSERT_OPS) || is_in(&c.t(last - 1)?, ASSERT_OPS) {
        return Ok(true);
    }
    let load_global = c.t(last - 1)?;
    if load_global.is("LOAD_GLOBAL") && eq(&attr(&load_global)?, &Obj::str("AssertionError")) {
        return Ok(true);
    }
    let first_offset = int(off2int(&c.t(c.first)?, true)?);
    let expr_jt = c.tree(0)?;
    let jump_true = if expr_jt.is("expr_jitop") { child(&expr_jt, 1)? } else { child(&child(&expr_jt, 1)?, 0)? };
    let jmp_true_target = attr(&jump_true)?;
    let last_token = c.t(last)?;
    let last_token_offset = int(off2int(&last_token, true)?);
    if lt(&jmp_true_target, &first_offset)? {
        return Ok(false);
    } else if lt(&jmp_true_target, &last_token_offset)? {
        return Ok(true);
    }
    if last_token.is("POP_JUMP_IF_FALSE") && !matches!(p.version, (2, 7) | (3, 5) | (3, 6)) {
        if lt(&attr(&last_token)?, &last_token_offset)? {
            c.t(last + 1)?;
        }
        let within = le(&last_token_offset, &jmp_true_target)? && le(&jmp_true_target, &py::add(&last_token_offset, 3, "+")?)?;
        return Ok(!(within || lt(&jmp_true_target, &int(off2int(&c.t(c.first)?, true)?))?));
    } else if last_token.is("JUMP_FORWARD") && !expr_jt.is("expr_jitop") {
        return Ok(true);
    }
    Ok(false)
}

/// `pop_return.pop_return_check`: returns `tokens[first + 1].linestart`, which is true when it
/// is a nonzero line number.
pub fn pop_return_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    Ok(py::linestart(&c.t(c.first + 1)?)?.is_some_and(|l| l != 0))
}

/// `testtrue.testtrue`
pub fn testtrue(p: &PythonParser, c: &Ctx) -> Result<bool> {
    if p.version != (3, 7) {
        return Ok(false);
    }
    let n = c.n;
    let is_testtrue = c.rule_is("testtrue", &["expr", "jmp_true"]);
    if is_testtrue || c.rule_is("testfalsel", &["expr", "jmp_true"]) {
        let pjit = c.t((c.last - 1).min(n - 2))?;
        if pjit.is("POP_JUMP_IF_TRUE") && gt(&int(off2int(&c.t(c.first)?, true)?), &attr(&pjit)?)? {
            let assert_next = c.t((c.last + 1).min(n - 1))?;
            return Ok(assert_next.is("RAISE_VARARGS_1") != is_testtrue);
        }
    }
    Ok(false)
}

/// `tryelsestmt.tryelsestmt`
pub fn tryelsestmt(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut except_handler = c.tree(3)?;
    if except_handler.is("except_handler_else") {
        except_handler = child(&except_handler, 0)?;
    }
    if except_handler.is("except_handler") {
        let come_from = child(&except_handler, -1)?;
        let first_come_from = if come_from.is("COME_FROM") {
            child(&except_handler, -1)?
        } else if come_from.is("END_FINALLY") {
            return Ok(false);
        } else {
            if !come_from.is("come_froms") {
                return Err(assert_failed());
            }
            child(&come_from, 0)?
        };
        let leading_jump = child(&except_handler, 0)?;
        let except_handler_first_offset = if leading_jump.is_tree() {
            match py::first_child(&leading_jump)? {
                Some(fc) => off2int(&fc, true)?,
                None => {
                    return Err(Error::Value("AttributeError: 'NoneType' object has no attribute 'off2int'".into()))
                }
            }
        } else {
            off2int(&leading_jump, true)?
        };
        let fcf = attr(&first_come_from)?;
        if lt(&fcf, &py::offset(&c.t(c.first)?)?)? {
            return Ok(true);
        }
        return gt(&fcf, &int(except_handler_first_offset));
    }
    Ok(false)
}

/// `tryelsestmtl3.tryelsestmtl3`
pub fn tryelsestmtl3(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut except_handler = c.tree(3)?;
    if except_handler.is("except_handler_else") {
        except_handler = child(&except_handler, 0)?;
    }
    let come_from = child(&except_handler, -1)?;
    let first_come_from = if come_from.is("COME_FROM") {
        child(&except_handler, -1)?
    } else if come_from.is("END_FINALLY") || come_from.is("except_return") {
        return Ok(false);
    } else {
        if !is_in(&come_from, &["come_froms", "opt_come_from_except"]) {
            return Err(assert_failed());
        }
        let f = child(&come_from, 0)?;
        if f.is_tree() {
            return Ok(false);
        }
        f
    };
    let leading_jump = child(&except_handler, 0)?;
    if leading_jump.is_tree() {
        // `hasattr(leading_jump, "offset")`: trees have no offset
        return Ok(false);
    }
    let except_handler_first_offset = off2int(&leading_jump, true)?;
    gt(&attr(&first_come_from)?, &int(except_handler_first_offset))
}

/// `tryexcept.tryexcept`
pub fn tryexcept(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let come_from_except = c.tree(-1)?;
    if c.rule_is("try_except", &["SETUP_EXCEPT", "suite_stmts_opt", "POP_BLOCK", "except_handler", "opt_come_from_except"]) {
        if child(&come_from_except, 0)?.is("COME_FROM") {
            return Ok(true);
        }
    } else if c.rule_is("try_except", &["SETUP_EXCEPT", "suite_stmts_opt", "POP_BLOCK", "except_handler", "COME_FROM"]) {
        return lt(&attr(&come_from_except)?, &py::offset(&c.t(c.first)?)?);
    } else if c.rule_is("try_except", &["SETUP_EXCEPT", "suite_stmts_opt", "POP_BLOCK", "except_handler", "\\e_opt_come_from_except"]) {
        let mut i = c.last;
        while i > c.first {
            if c.t(i)?.is("END_FINALLY") {
                let jump_before_finally = c.t(i - 1)?;
                if jump_before_finally.kind().starts_with("JUMP") {
                    if jump_before_finally.is("JUMP_FORWARD") {
                        return gt(&attr(&c.t(i - 1)?)?, &int(off2int(&c.t(c.last)?, true)?));
                    } else if jump_before_finally.is("JUMP_BACK") {
                        let except_handler = c.tree(3)?;
                        if except_handler.is("except_handler") && child(&except_handler, 0)?.is("JUMP_FORWARD") {
                            return Ok(true);
                        }
                        return Ok(false);
                    }
                }
            }
            i -= 1;
        }
        return Ok(false);
    }
    // the function falls off its end
    Ok(false)
}

/// `while1elsestmt.while1elsestmt`
pub fn while1elsestmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut last = c.last;
    if last == c.n {
        last -= 1;
    }
    if c.t(last)?.is("COME_FROM_LOOP") {
        last -= 1;
    } else if c.t(last - 1)?.is("COME_FROM_LOOP") {
        last -= 2;
    }
    if is_in(&c.t(last)?, &["JUMP_BACK", "CONTINUE"]) {
        return Ok(true);
    }
    last += 1;
    Ok(p.version < (3, 8) && gt(&attr(&c.t(c.first)?)?, &int(off2int(&c.t(last)?, true)?))?)
}

/// `while1stmt.while1stmt`
pub fn while1stmt(p: &PythonParser, c: &Ctx) -> Result<bool> {
    let (first, n) = (c.first, c.n);
    let mut last = c.last;
    let cfl = if last == n || c.t(last - 1)?.is("COME_FROM_LOOP") { last - 1 } else { last };
    if !c.t(cfl)?.is("COME_FROM_LOOP") {
        return Err(assert_failed());
    }
    let mut loop_end = None;
    let mut k = cfl - 1;
    while k > first {
        loop_end = Some(k);
        if !c.t(k)?.is("POP_BLOCK") {
            break;
        }
        k -= 1;
    }
    let Some(mut loop_end) = loop_end else {
        return Err(Error::Value(
            "UnboundLocalError: cannot access local variable 'loop_end' where it is not associated with a value".into(),
        ));
    };
    let le_tok = c.t(loop_end)?;
    if !is_in(&le_tok, &["JUMP_BACK", "RETURN_VALUE", "RAISE_VARARGS_1"]) && !le_tok.kind().starts_with("COME_FROM") {
        return Ok(true);
    }
    if 0 <= last && is_in(&c.t(last)?, &["COME_FROM_LOOP", "JUMP_BACK"]) {
        last += 1;
    }
    if last == n {
        last -= 1;
    }
    let offset = off2int(&c.t(last)?, true)?;
    if !c.t(first)?.is("SETUP_LOOP") {
        return Err(assert_failed());
    }
    if c.t(loop_end)?.is("JUMP_BACK") {
        loop_end += 1;
    }
    let loop_end_offset = off2int(&c.t(loop_end)?, false)?;
    for t in first + 1..loop_end {
        let token = c.t(t)?;
        let opc = token_opc(p, &token)?;
        if let Some(op) = py::opmap(opc, &token.kind()) {
            if py::jump_op(opc, op) && ge(&attr(&token)?, &int(loop_end_offset))? {
                return Ok(true);
            }
        }
    }
    let a = attr(&c.t(first)?)?;
    Ok(!(eq(&a, &int(offset)) || eq(&a, &int(offset + 2))))
}

/// The opcode module of a token (`token.opc`): the one it names, or the one of the parser
/// version for tokens that do not say. Tokens made without an opcode module have the one of
/// the running interpreter, but their kinds (`COME_FROM`, `RETURN_LAST`, ...) are no opcode
/// names there either, so the version's module gives the same answers.
pub fn token_opc(p: &PythonParser, t: &Node) -> Result<&'static crate::pylib::dis::OpModule> {
    let name = t.tok().and_then(|t| t.opc);
    match name {
        Some(n) => crate::decompile::scan::opcode_module(n),
        None => match p.opc {
            Some(o) => Ok(o),
            None => crate::decompile::scan::opcode_module(&crate::decompile::scan::opcode_module_name(p.version, false)),
        },
    }
}

/// `whilestmt.whilestmt`
pub fn whilestmt(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    Ok(c.t(c.last - 1)?.is("POP_BLOCK") && !is_in(&c.t(c.last)?, &["JUMP_FORWARD", "COME_FROM_LOOP", "COME_FROM"]))
}

/// `whilestmt38.whilestmt38_check`
pub fn whilestmt38_check(_p: &PythonParser, c: &Ctx) -> Result<bool> {
    let mut last = c.last;
    if !c.t(last)?.is("COME_FROM") && c.t(last - 1)?.is("COME_FROM") {
        last -= 1;
    }
    if c.t(last - 1)?.kind().starts_with("RAISE_VARARGS") {
        return Ok(true);
    }
    while c.t(last)?.is("COME_FROM") {
        last -= 1;
    }
    let first_offset = int(off2int(&c.t(c.first)?, true)?);
    let tl = c.t(last)?;
    if tl.is("JUMP_LOOP") && (eq(&attr(&tl)?, &first_offset) || eq(&attr(&c.t(last - 1)?)?, &first_offset)) {
        return Ok(false);
    }
    Ok(true)
}

/// `a != b` of two nodes.
pub fn node_ne(a: &Node, b: &Node) -> bool {
    !node_eq(a, b)
}
