//! `parsers/parse2.py` (`Python2Parser`) and the parsers of 1.0 to 2.7 derived from it:
//! `parse27.py`, `parse26.py`, ..., `parse10.py`. Their reduce checks run outside of any
//! `try`, so the exceptions of the checks propagate.

use std::rc::Rc;

use indexmap::IndexMap;

use crate::decompile::tree::Node;
use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::pyx::{self as py, attr, child, eq, fmt, gt, is_in, lt, mul, muli, off2int};
use super::reduce::{self, int, Chk, Ctx};
use super::strings::*;
use super::{assertion, Class, Customize, PythonParser};

/// `Python2Parser.customize_grammar_rules`: `customize_instruction_basenames`
const BASENAMES: &[&str] = &[
    "BUILD", "CALL", "CONTINUE", "DELETE", "DUP", "EXEC", "GET", "JUMP", "LOAD", "LOOKUP", "MAKE", "SETUP", "RAISE", "UNPACK",
];

/// `customize_grammar_rules(tokens, customize)` of the 1.x and 2.x classes.
pub fn customize_grammar_rules(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    let class = p.class;
    customize_of(p, class, tokens, customize)
}

fn customize_of(p: &mut PythonParser, class: Class, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    use Class::*;
    match class {
        P2 => customize2(p, tokens, customize),
        P27 => customize27(p, tokens, customize),
        P26 => customize26(p, tokens, customize),
        P25 => {
            p.remove_rules(P25_75);
            customize_of(p, P26, tokens, customize)?;
            if p.version == (2, 5) {
                p.check("try_except", true);
            }
            p.check("aug_assign1", true);
            p.check("ifelsestmt", true);
            Ok(())
        }
        P24 => {
            p.remove_rules(P24_85);
            customize_of(p, P25, tokens, customize)?;
            p.remove_rules(P24_78);
            if p.version == (2, 4) {
                p.check("nop_stmt", false);
            }
            if p.version <= (2, 4) {
                del_table(p, "ifelsestmt")?;
            }
            Ok(())
        }
        P23 => customize_of(p, P24, tokens, customize),
        P22 | P21 => {
            customize_of(p, P23, tokens, customize)?;
            p.remove_rules(P22_29);
            if p.version <= (2, 2) {
                del_table(p, "ifstmt")?;
            }
            Ok(())
        }
        P16 | P15 => {
            customize_of(p, P21, tokens, customize)?;
            for token in tokens.iter() {
                if py::base(&token.kind()) == "UNPACK_LIST" {
                    p.add_rule(if class == P15 { P15_33 } else { P16_32 })?;
                }
            }
            Ok(())
        }
        P14 | P13 | P12 | P11 | P10 => {
            customize_of(p, P15, tokens, customize)?;
            p.remove_rules(P14_55);
            p.check("doc_junk", false);
            for token in tokens.iter() {
                let opname = token.kind().to_string();
                if py::base(&opname) == "UNPACK_VARARG" && gt(&attr(token)?, &int(1))? {
                    p.add_rule(&format!("star_args ::= RESERVE_FAST {} args_store", opname))?;
                }
            }
            Ok(())
        }
        other => Err(Error::NotImplemented(format!("the 2.x customization for {:?}", other))),
    }
}

/// `del self.reduce_check_table[key]`
fn del_table(p: &mut PythonParser, key: &str) -> Result<()> {
    match p.reduce_check_table.as_mut() {
        Some(t) => {
            if t.shift_remove(key).is_none() {
                return Err(Error::Key(format!("'{}'", key)));
            }
            Ok(())
        }
        None => Err(Error::Value(format!(
            "AttributeError: '{}' object has no attribute 'reduce_check_table'",
            p.class_name
        ))),
    }
}

fn set_table(p: &mut PythonParser, entries: &[(&'static str, Chk)]) {
    let mut t = IndexMap::new();
    for (k, v) in entries {
        t.insert(*k, *v);
    }
    p.reduce_check_table = Some(t);
}

/// `Python27Parser.customize_grammar_rules`
fn customize27(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    p.remove_rules(P27_232);
    if customize.contains_key("PyPy") {
        p.add_rule(P27_242)?;
    }
    customize2(p, tokens, customize)?;
    set_table(
        p,
        &[
            ("aug_assign1", Chk::AugAssign1),
            ("except_handler", Chk::ExceptHandler),
            ("for_block", Chk::ForBlock),
            ("ifelsestmt", Chk::Ifelsestmt),
            ("ifelsestmtc", Chk::Ifelsestmt),
            ("or", Chk::Or),
            ("tryelsestmt", Chk::Tryelsestmt),
            ("tryelsestmtl", Chk::Tryelsestmt),
        ],
    );
    for (k, ast) in [
        ("and", true),
        ("aug_assign1", true),
        ("if_exp", true),
        ("except_handler", false),
        ("except_handler_else", false),
        ("for_block", false),
        ("or", true),
        ("raise_stmt1", true),
        ("ifelsestmt", true),
        ("ifelsestmtc", true),
        ("iflaststmtl", true),
        ("list_if_not", true),
        ("list_if", true),
        ("comp_if", true),
        ("if_exp_true", false),
        ("whilestmt", false),
    ] {
        p.check(k, ast);
    }
    Ok(())
}

/// `Python26Parser.customize_grammar_rules`
fn customize26(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    p.remove_rules(P26_361);
    customize2(p, tokens, customize)?;
    set_table(
        p,
        &[
            ("except_handler", Chk::ExceptHandler),
            ("ifstmt", Chk::Ifstmt2),
            ("ifelsestmt", Chk::Ifelsestmt2),
            ("tryelsestmt", Chk::Tryelsestmt),
            ("try_except", Chk::Tryexcept),
            ("tryelsestmtl", Chk::Tryelsestmt),
        ],
    );
    for (k, ast) in [
        ("and", true),
        ("assert_expr_and", true),
        ("except_handler", false),
        ("ifstmt", true),
        ("ifelsestmt", true),
        ("forelselaststmtl", false),
        ("forelsestmt", false),
        ("list_for", true),
        ("try_except", true),
        ("tryelsestmt", true),
        ("tryelsestmtl", true),
    ] {
        p.check(k, ast);
    }
    Ok(())
}

/// `Python2Parser.customize_grammar_rules`
fn customize2(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    if customize.contains_key("PyPy") {
        p.add_rule(P2_263)?;
    }
    let mut custom_seen_ops: Vec<String> = Vec::new();
    for i in 0..tokens.len() {
        let token = tokens[i].clone();
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if !BASENAMES.contains(&py::head(opname)) || custom_seen_ops.iter().any(|o| o == opname) {
            continue;
        }
        let opname_base = py::base(opname);
        let tattr = || attr(&token);
        if opname == "BUILD_CONST_LIST" || opname == "BUILD_CONST_SET" {
            p.add_rule(&fmt(P2_318, &[opname]))?;
        }
        let rule: String;
        if ["BUILD_LIST", "BUILD_SET", "BUILD_TUPLE"].contains(&opname_base) {
            let build_count = tattr()?;
            let thousands = py::floordiv_mod(&build_count, 1024, "//")?;
            let thirty32s = py::floordiv_mod(&build_count, 32, "//")?.rem_euclid(32);
            if thirty32s > 0 || thousands > 0 {
                let r = fmt(P2_337, &[&" expr".repeat(32)]);
                p.add_unique_rule(&r, opname_base, build_count.clone(), customize)?;
            }
            if thousands > 0 {
                let r = fmt(P2_341, &[&" expr32".repeat(32)]);
                p.add_unique_rule(&r, opname_base, build_count.clone(), customize)?;
            }
            let collection = match opname_base.find('_') {
                Some(k) => opname_base[k + 1..].to_lowercase(),
                None => opname_base.to_lowercase(),
            };
            let r = format!(
                "{} ::= {}{}{}{}",
                collection,
                muli("expr1024 ", thousands),
                muli("expr32 ", thirty32s),
                muli("expr ", py::floordiv_mod(&build_count, 32, "%")?),
                opname
            );
            let first = format!("expr ::= {}", collection);
            p.add_unique_rules(&[&first, &r], customize)?;
            continue;
        } else if opname_base == "BUILD_MAP" {
            if opname == "BUILD_MAP_n" {
                p.add_unique_rules(&[P2_361, P2_362, P2_363], customize)?;
                if p.version >= (2, 7) {
                    p.add_unique_rule(P2_369, "dict_comp_func", Obj::int(0), customize)?;
                }
            } else {
                let kvlist_n = mul(" kv3", &tattr()?)?;
                p.add_rule(&fmt(P2_378, &[opname, &kvlist_n]))?;
            }
            continue;
        } else if opname_base == "BUILD_SLICE" {
            let slice_num = tattr()?;
            if eq(&slice_num, &int(2)) {
                p.add_unique_rules(&[P2_386, P2_387], customize)?;
            } else {
                if !eq(&slice_num, &int(3)) {
                    return Err(assertion(&py::pct_s("BUILD_SLICE value must be 2 or 3; is %s", &slice_num)?));
                }
                p.add_unique_rules(&[P2_397, P2_398], customize)?;
            }
            continue;
        } else if ["CALL_FUNCTION", "CALL_FUNCTION_VAR", "CALL_FUNCTION_VAR_KW", "CALL_FUNCTION_KW"].contains(&opname_base) {
            let (args_pos, args_kw) = p.get_pos_kw(&token)?;
            let nak = (opname_base.len() as i64 - "CALL_FUNCTION".len() as i64).div_euclid(3);
            rule = format!("{}{}{}{}{}", P2_414, muli("expr ", args_pos), muli("kwarg ", args_kw), muli("expr ", nak), opname);
        } else if opname_base == "CALL_METHOD" {
            let (args_pos, args_kw) = p.get_pos_kw(&token)?;
            let nak = (opname_base.len() as i64 - "CALL_METHOD".len() as i64).div_euclid(3);
            rule = format!("{}{}{}{}{}", P2_428, muli("expr ", args_pos), muli("kwarg ", args_kw), muli("expr ", nak), opname);
        } else if opname == "CONTINUE_LOOP" {
            p.add_rule(P2_435)?;
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname == "DELETE_ATTR" {
            p.add_rule(P2_439)?;
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname.starts_with("DELETE_SLICE") {
            p.add_rule(P2_444)?;
            custom_seen_ops.push(opname.to_string());
            p.check("del_expr", true);
            continue;
        } else if opname == "DELETE_DEREF" {
            p.add_rule(P2_458)?;
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname == "DELETE_SUBSCR" {
            p.add_rule(P2_468)?;
            p.check("delete_subscript", true);
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname == "GET_ITER" {
            p.add_rule(P2_479)?;
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname_base == "DUP_TOPX" || opname_base == "RAISE_VARARGS" {
            continue;
        } else if opname == "EXEC_STMT" {
            p.add_rule(P2_493)?;
            continue;
        } else if opname == "JUMP_IF_NOT_DEBUG" {
            p.add_rule(P2_504)?;
            continue;
        } else if opname == "LOAD_ATTR" {
            p.add_rule(P2_520)?;
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname == "LOAD_LISTCOMP" {
            p.add_rule(P2_529)?;
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname == "LOAD_SETCOMP" {
            p.add_unique_rules(&[P2_535, P2_536], customize)?;
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname == "LOOKUP_METHOD" {
            p.add_rule(P2_545)?;
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname_base == "MAKE_FUNCTION" {
            if i > 0 && tokens[i - 1].is("LOAD_LAMBDA") {
                p.add_rule(&fmt(P2_556, &[&mul("pos_arg ", &tattr()?)?, opname]))?;
            }
            rule = fmt(P2_560, &[&mul("expr ", &tattr()?)?, opname]);
        } else if opname_base == "MAKE_CLOSURE" {
            if i > 0 && tokens[i - 1].is("LOAD_LAMBDA") {
                p.add_rule(&fmt(P2_565, &[&mul("expr ", &tattr()?)?, opname]))?;
            }
            if i > 0 && tokens[i - 1].is("LOAD_GENEXPR") {
                let r = fmt(P2_575, &[&mul("expr ", &tattr()?)?, opname]);
                p.add_unique_rules(&[&r], customize)?;
            }
            let r = fmt(P2_586, &[&mul("expr ", &tattr()?)?, opname]);
            p.add_unique_rules(&[&r], customize)?;
            if p.version >= (2, 7) && i > 0 {
                let prev_tok = tokens[i - 1].clone();
                if prev_tok.is("LOAD_DICTCOMP") {
                    let r = fmt(P2_600, &[&mul("expr ", &tattr()?)?, opname]);
                    p.add_unique_rules(&[&r], customize)?;
                } else if prev_tok.is("LOAD_SETCOMP") {
                    let r = fmt(P2_612, &[&mul("expr ", &tattr()?)?, opname]);
                    p.add_unique_rules(&[P2_610, &r], customize)?;
                }
            }
            continue;
        } else if opname == "SETUP_EXCEPT" {
            if customize.contains_key("PyPy") {
                p.add_unique_rules(&[P2_626, P2_627, P2_628], customize)?;
            }
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname == "SETUP_FINALLY" {
            if customize.contains_key("PyPy") {
                p.add_rule(P2_637)?;
            }
            custom_seen_ops.push(opname.to_string());
            continue;
        } else if opname_base == "UNPACK_TUPLE" || opname_base == "UNPACK_SEQUENCE" {
            custom_seen_ops.push(opname.to_string());
            rule = format!("{}{}{}", P2_648, opname, mul(" store", &tattr()?)?);
        } else if opname_base == "UNPACK_LIST" {
            custom_seen_ops.push(opname.to_string());
            rule = format!("{}{}{}", P2_651, opname, mul(" store", &tattr()?)?);
        } else {
            continue;
        }
        p.add_rule(&rule)?;
    }
    set_table(
        p,
        &[
            ("except_handler_else", Chk::ExceptHandlerElse),
            ("ifelsestmt", Chk::Ifelsestmt),
            ("tryelsestmt", Chk::Tryelsestmt),
            ("tryelsestmtl", Chk::Tryelsestmt),
        ],
    );
    for (k, ast) in [
        ("and", true),
        ("assert_expr_and", true),
        ("aug_assign2", true),
        ("except_handler_else", false),
        ("ifelsestmt", true),
        ("ifstmt", false),
        ("or", true),
        ("raise_stmt1", false),
        ("tryelsestmt", true),
        ("tryelsestmtl", true),
    ] {
        p.check(k, ast);
    }
    Ok(())
}

/// The arguments of `reduce_is_invalid`.
struct Args<'a> {
    lhs: &'a Rc<str>,
    rhs: &'a [Rc<str>],
    ast: Option<&'a [Node]>,
    tokens: &'a [Node],
    first: i64,
    last: i64,
}

impl Args<'_> {
    fn t(&self, i: i64) -> Result<Node> {
        py::tok(self.tokens, i)
    }
    fn ast(&self, i: i64) -> Result<Node> {
        match self.ast {
            Some(a) => py::at(a, i),
            None => Err(Error::Type("'NoneType' object is not subscriptable".into())),
        }
    }
    fn rule_is(&self, lhs: &str, rhs: &[&str]) -> bool {
        &**self.lhs == lhs && self.rhs.len() == rhs.len() && self.rhs.iter().zip(rhs).all(|(a, b)| &**a == *b)
    }
    fn n(&self) -> i64 {
        self.tokens.len() as i64
    }
}

/// Runs the check of `reduce_check_table` for the left-hand side, if there is one.
fn table_check(p: &PythonParser, a: &Args, first: i64, last: i64) -> Result<Option<bool>> {
    let Some(table) = &p.reduce_check_table else {
        return Err(Error::Value(format!(
            "AttributeError: '{}' object has no attribute 'reduce_check_table'",
            p.class_name
        )));
    };
    let Some(chk) = table.get(&**a.lhs).copied() else { return Ok(None) };
    let ctx = Ctx { lhs: a.lhs, n: a.n(), rhs: a.rhs, ast: a.ast, tokens: a.tokens, first, last };
    reduce::run(p, chk, &ctx).map(Some)
}

/// `reduce_is_invalid(rule, ast, tokens, first, last)` of the 1.x and 2.x classes.
pub fn reduce_is_invalid(
    p: &mut PythonParser,
    lhs: &Rc<str>,
    rhs: &[Rc<str>],
    ast: Option<&[Node]>,
    tokens: &[Node],
    first: i64,
    last: i64,
) -> Result<bool> {
    let a = Args { lhs, rhs, ast, tokens, first, last };
    let class = p.class;
    reduce_of(p, class, &a)
}

fn reduce_of(p: &PythonParser, class: Class, a: &Args) -> Result<bool> {
    use Class::*;
    match class {
        P2 => reduce2(p, a),
        P27 => reduce27(p, a),
        P26 => reduce26(p, a),
        P25 => {
            if reduce_of(p, P26, a)? {
                return Ok(true);
            }
            if a.rule_is("aug_assign1", &["expr", "expr", "inplace_op", "store"]) {
                return Ok(child(&a.ast(0)?, 0)?.is("and"));
            }
            if &**a.lhs == "ifelsestmt" {
                let ctx = Ctx { lhs: a.lhs, n: a.n(), rhs: a.rhs, ast: a.ast, tokens: a.tokens, first: a.first, last: a.last };
                return reduce::ifelsestmt(p, &ctx);
            }
            Ok(false)
        }
        P24 => {
            // the check of `nop_stmt` tests `0 <= len(tokens) < len(tokens)`
            reduce_of(p, P25, a)
        }
        P23 | P22 | P21 | P16 | P15 => {
            // `super(Python24Parser, self)`: the method of `Python25Parser`
            if reduce_of(p, P25, a)? {
                return Ok(true);
            }
            if &**a.lhs == "nop_stmt" {
                let v = py::int_of(&py::pattr(&a.t(a.first)?)?)?;
                return Ok(!eq(&v, &py::offset(&a.t(a.last)?)?));
            }
            Ok(false)
        }
        P14 | P13 | P12 | P11 | P10 => {
            if reduce_of(p, P15, a)? {
                return Ok(true);
            }
            if &**a.lhs == "doc_junk" {
                let pattr = py::pattr(&a.t(a.first)?)?;
                return Ok(!matches!(pattr, Obj::Str(_) | Obj::Unicode2(_)));
            }
            Ok(false)
        }
        other => Err(Error::NotImplemented(format!("the 2.x reduce checks for {:?}", other))),
    }
}

/// `Python2Parser.reduce_is_invalid`
fn reduce2(p: &PythonParser, a: &Args) -> Result<bool> {
    let (first, mut last) = (a.first, a.last);
    if let Some(true) = table_check(p, a, first, last)? {
        return Ok(true);
    }
    let lhs: &str = a.lhs;
    if a.rule_is("and", &["expr", "jmp_false", "expr", "\\e_come_from_opt"]) {
        if a.t(last)?.is("YIELD_VALUE") {
            return Ok(true);
        }
        let jmp_false = a.ast(1)?;
        if child(&jmp_false, 0)?.is("POP_JUMP_IF_FALSE") {
            while first < last && py::offset_is_str(&a.t(last)?)? {
                last -= 1;
            }
            if lt(&attr(&child(&jmp_false, 0)?)?, &py::offset(&a.t(last)?)?)? {
                return Ok(true);
            }
        }
        let jmp_false = child(&a.ast(1)?, 0)?;
        let jmp_target = py::add(&reduce_plus(&py::offset(&jmp_false)?, &attr(&jmp_false)?)?, 3, "+")?;
        let tl = a.t(last)?;
        return Ok(!(eq(&jmp_target, &py::offset(&tl)?) || eq(&py::pattr(&tl)?, &py::pattr(&jmp_false)?)));
    } else if (lhs == "aug_assign1" || lhs == "aug_assign2")
        && py::truthy_node(&a.ast(0)?)
        && is_in(&child(&a.ast(0)?, 0)?, &["and", "or"])
    {
        return Ok(true);
    } else if lhs == "assert_expr_and" {
        let jmp_false = a.ast(1)?;
        let jump_target = attr(&child(&jmp_false, 0)?)?;
        return gt(&jump_target, &int(off2int(&a.t(last)?, true)?));
    } else if lhs == "raise_stmt1" {
        return Ok(a.t(first)?.is("LOAD_ASSERT") && last >= a.n());
    } else if a.rule_is("or", &["expr", "jmp_true", "expr", "\\e_come_from_opt"]) {
        let expr2 = a.ast(2)?;
        return Ok(expr2.is("expr") && child(&expr2, 0)?.is("LOAD_ASSERT"));
    } else if lhs == "delete_subscript" || lhs == "del_expr" {
        let op = child(&a.ast(0)?, 0)?;
        return Ok(is_in(&op, &["and", "or"]));
    }
    Ok(false)
}

/// `a + b` of an offset and an attribute.
fn reduce_plus(a: &Obj, b: &Obj) -> Result<Obj> {
    super::p37base::plus(a, b)
}

/// `Python27Parser.reduce_is_invalid`
fn reduce27(p: &PythonParser, a: &Args) -> Result<bool> {
    let mut invalid = reduce2(p, a)?;
    let n = a.n();
    let mut first = a.first;
    if let Some(v) = table_check(p, a, a.first, a.last)? {
        invalid = v;
    }
    let mut last = a.last.min(n - 1);
    if invalid {
        return Ok(true);
    }
    let lhs: &str = a.lhs;
    if a.rule_is("comp_if", &["expr", "jmp_false", "comp_iter"]) {
        let jmp_false = a.ast(1)?;
        let j0 = child(&jmp_false, 0)?;
        if j0.is("POP_JUMP_IF_FALSE") {
            let ja = attr(&j0)?;
            return Ok(lt(&py::offset(&a.t(first)?)?, &ja)? && lt(&ja, &py::offset(&a.t(last)?)?)?);
        }
    } else if lhs == "if_exp" && reduce::slice_is(a.rhs, 0, Some(5), &["expr", "jmp_false", "expr", "JUMP_ABSOLUTE", "expr"]) {
        let jmp_false = a.ast(1)?;
        let j0 = child(&jmp_false, 0)?;
        if j0.is("POP_JUMP_IF_FALSE") {
            let else_instr = first_child_u6(&a.ast(4)?)?;
            if !eq(&attr(&j0)?, &py::offset(&else_instr)?) {
                return Ok(true);
            }
            let end_offset = attr(&a.ast(3)?)?;
            return lt(&end_offset, &py::offset(&a.t(last)?)?);
        }
    } else if lhs == "raise_stmt1" {
        let a0 = a.ast(0)?;
        return Ok(a0.is("expr") && child(&a0, 0)?.is("or"));
    } else if lhs == "assert" || lhs == "assert2" {
        let jump_inst = child(&a.ast(1)?, 0)?;
        let jump_target = attr(&jump_inst)?;
        if last >= a.n() || eq(&jump_target, &py::offset(&a.t(last)?)?) {
            return Ok(false);
        }
        let end = a.ast(-1)?;
        let Some(tk) = end.tok().map(|t| (t.op, t.opc)) else {
            return Err(Error::Value("AttributeError: 'SyntaxTree' object has no attribute 'op'".into()));
        };
        let opc = match tk.1 {
            Some(name) => crate::decompile::scan::opcode_module(name)?,
            None => reduce::token_opc(p, &end)?,
        };
        let next = py::next_offset(tk.0, opc, &py::offset(&end)?)?;
        return Ok(!eq(&jump_target, &next));
    } else if a.rule_is("ifstmt", &["testexpr", "_ifstmts_jump"]) {
        let mut i = last - 1;
        while i > last - 4 {
            let t = a.t(i)?;
            if t.is("JUMP_FORWARD") {
                return gt(&attr(&t)?, &int(off2int(&a.t(last.min(n - 1))?, true)?));
            } else if !is_in(&t, &["POP_TOP", "COME_FROM"]) {
                break;
            }
            i -= 1;
        }
    } else if a.rule_is("iflaststmtl", &["testexpr", "c_stmts"]) {
        let testexpr = a.ast(0)?;
        let test = child(&testexpr, 0)?;
        if is_in(&test, &["testfalse", "testtrue"]) && py::len_of(&test)? > 1 && child(&test, 1)?.kind().starts_with("jmp_") {
            let jmp_target = attr(&child(&child(&test, 1)?, 0)?)?;
            if last == n {
                last -= 1;
            }
            while py::offset_is_str(&a.t(first)?)? && first < last {
                first += 1;
            }
            if first == last {
                return Ok(true);
            }
            while first < last && py::offset_is_str(&a.t(last)?)? {
                last -= 1;
            }
            return Ok(lt(&int(off2int(&a.t(first)?, true)?), &jmp_target)?
                && lt(&jmp_target, &int(off2int(&a.t(last)?, true)?))?);
        }
    } else if a.rule_is("list_if_not", &["expr", "jmp_true", "list_iter"]) || a.rule_is("list_if", &["expr", "jmp_false", "list_iter"]) {
        let jump_inst = child(&a.ast(1)?, 0)?;
        let jump_offset = attr(&jump_inst)?;
        return Ok(lt(&py::offset(&jump_inst)?, &jump_offset)? && lt(&jump_offset, &py::offset(&a.t(last)?)?)?);
    } else if a.rule_is("or", &["expr", "jmp_true", "expr", "\\e_come_from_opt"]) {
        let jmp_true = child(&a.ast(1)?, 0)?;
        let jmp_target = py::add(&reduce_plus(&py::offset(&jmp_true)?, &attr(&jmp_true)?)?, 3, "+")?;
        let tl = a.t(last)?;
        return Ok(!(eq(&jmp_target, &py::offset(&tl)?) || eq(&py::pattr(&tl)?, &py::pattr(&jmp_true)?)));
    } else if lhs == "whilestmt" && reduce::slice_is(a.rhs, 0, Some(-2), &["SETUP_LOOP", "testexpr", "l_stmts_opt", "JUMP_BACK", "JUMP_BACK"]) {
        let mut i = last - 1;
        while !a.t(i)?.is("JUMP_BACK") {
            i -= 1;
        }
        return Ok(!eq(&attr(&a.t(i)?)?, &attr(&a.t(i - 1)?)?));
    } else if lhs == "if_exp_true" {
        return Ok(first > 0 && a.t(first - 1)?.is("POP_JUMP_IF_FALSE"));
    }
    Ok(false)
}

/// `SyntaxTree.first_child()` of uncompyle6: the first token along the first children, or the
/// empty tree at the end; tokens have no such method.
pub(crate) fn first_child_u6(n: &Node) -> Result<Node> {
    if n.is_token() {
        return Err(Error::Value("AttributeError: 'Token' object has no attribute 'first_child'".into()));
    }
    let mut cur = n.clone();
    loop {
        match cur.get(0) {
            Some(c) => {
                if c.is_token() {
                    return Ok(c);
                }
                cur = c;
            }
            None => return Ok(cur),
        }
    }
}

/// `Python26Parser.reduce_is_invalid`
fn reduce26(p: &PythonParser, a: &Args) -> Result<bool> {
    if reduce2(p, a)? {
        return Ok(true);
    }
    let (first, mut last) = (a.first, a.last);
    let lhs: &str = a.lhs;
    if a.rule_is("and", &["expr", "jmp_false", "expr", "\\e_come_from_opt"])
        || a.rule_is("and", &["expr", "jmp_false", "expr", "come_from_opt"])
        || a.rule_is("assert_expr_and", &["assert_expr", "jmp_false", "expr"])
    {
        let _ = a.ast(1)?;
        if p.version >= (2, 6) && child(&a.ast(2)?, 0)?.is("if_exp_not") {
            return Ok(true);
        }
        let mut test_index = last;
        while a.t(test_index)?.is("COME_FROM") {
            test_index += 1;
        }
        if a.t(test_index)?.kind().starts_with("JUMP_IF") {
            return Ok(false);
        }
        let jmp_false = child(&a.ast(1)?, 0)?;
        let jmp_target = py::add(&reduce_plus(&py::offset(&jmp_false)?, &attr(&jmp_false)?)?, 3, "+")?;
        return Ok(!(eq(&jmp_target, &py::offset(&a.t(test_index)?)?)
            || eq(&py::pattr(&a.t(last)?)?, &py::pattr(&jmp_false)?)));
    } else if lhs == "forelselaststmtl" || lhs == "forelsestmt" {
        let setup_inst = reduce::inst(p, reduce::o2i(p, &py::offset(&a.t(first)?)?)?)?;
        last = (a.n() - 1).min(last);
        if p.version <= (2, 2) && a.t(last)?.is("COME_FROM") {
            last += 1;
        }
        return gt(&int(off2int(&a.t(last - 1)?, true)?), &setup_inst.argval);
    } else if a.rule_is("ifstmt", &["testexpr", "_ifstmts_jump"]) {
        let mut i = last - 1;
        while i > last - 4 {
            let t = a.t(i)?;
            if t.is("JUMP_FORWARD") {
                return gt(&attr(&t)?, &int(off2int(&a.t(last.min(a.n() - 1))?, true)?));
            } else if !is_in(&t, &["POP_TOP", "COME_FROM"]) {
                break;
            }
            i -= 1;
        }
    } else if a.rule_is(
        "list_for",
        &["expr", "for_iter", "store", "list_iter", "JUMP_ABSOLUTE", "come_froms", "POP_TOP", "jb_pop"],
    ) {
        let ja_attr = attr(&a.ast(4)?)?;
        return Ok(!eq(&py::offset(&a.t(last)?)?, &ja_attr));
    } else if lhs == "try_except" {
        if last == a.n() {
            last -= 1;
        }
        if !a.t(last)?.is("COME_FROM") && a.t(last - 1)?.is("COME_FROM") {
            last -= 1;
        }
        if a.t(last)?.is("COME_FROM") && a.t(last - 1)?.is("END_FINALLY") && a.t(last - 2)?.is("POP_TOP") {
            let t3 = a.t(last - 3)?;
            return Ok(!is_in(&t3, &["JUMP_FORWARD", "JUMP_BACK", "BREAK_LOOP", "RETURN_VALUE"])
                || (t3.is("JUMP_FORWARD") && !eq(&attr(&t3)?, &int(2))));
        }
    }
    Ok(false)
}
