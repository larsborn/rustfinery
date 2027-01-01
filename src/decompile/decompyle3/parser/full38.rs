//! `parsers/p38/full_custom.py` (`Python38FullCustom`) and `parsers/p38/full.py`
//! (`Python38Parser.reduce_is_invalid`): the grammar customization and the reduce checks of the
//! 3.8 exec parser.

use std::rc::Rc;

use crate::decompile::spark::Check;
use crate::decompile::tree::Node;
use crate::error::Result;
use crate::pylib::obj::Obj;

use super::base37::{ast_at, import_from37, run_table_check};
use super::lambda38::customize_grammar_rules_lambda38;
use super::py::{self, muli};
use super::reduce_check::Chk;
use super::strings::*;
use super::{ft, Customize, PythonParser};

/// The basenames of `customize_grammar_rules_full38`.
const BASENAMES_FULL38: &[&str] = &[
    "BEFORE", "BUILD", "CALL", "CONTINUE", "DELETE", "FORMAT", "GET", "JUMP", "LOAD", "LOOKUP", "MAKE", "RETURN", "RAISE",
    "SETUP", "UNPACK", "WITH",
];

/// `Python38FullCustom.remove_rules_38()`
pub fn remove_rules_38(p: &mut PythonParser) {
    p.grammar.remove_rules(ft(p.is_pypy, "53", P38_FULL_CUSTOM_53));
}

/// `Python38FullCustom.customize_reduce_checks_full38(tokens, customize)`
pub fn customize_reduce_checks_full38(p: &mut PythonParser) {
    remove_rules_38(p);
    for (k, v) in [
        ("and", Check::Ast),
        ("and_cond", Check::Ast),
        ("and_not", Check::Ast),
        ("annotate_tuple", Check::NoAst),
        ("aug_assign1", Check::Ast),
        ("aug_assign2", Check::Ast),
        ("c_forelsestmt38", Check::Ast),
        ("c_try_except", Check::Ast),
        ("c_tryelsestmt", Check::Ast),
        ("if_and_stmt", Check::Ast),
        ("if_and_elsestmtc", Check::Ast),
        ("if_not_stmtc", Check::Ast),
        ("ifelsestmt", Check::Ast),
        ("ifelsestmtc", Check::Ast),
        ("iflaststmt", Check::Ast),
        ("iflaststmtc", Check::Ast),
        ("ifstmt", Check::Ast),
        ("ifstmtc", Check::Ast),
        ("ifstmts_jump", Check::Ast),
        ("ifstmts_jumpc", Check::Ast),
        ("import_as37", Check::NoAst),
        ("import_from37", Check::Ast),
        ("import_from_as37", Check::NoAst),
        ("lastc_stmt", Check::NoAst),
        ("list_if_not", Check::Ast),
        ("while1elsestmt", Check::NoAst),
        ("while1stmt", Check::NoAst),
        ("whilestmt", Check::NoAst),
        ("not_or", Check::Ast),
        ("or", Check::Ast),
        ("or_cond", Check::NoAst),
        ("testtrue", Check::NoAst),
        ("testfalsec", Check::NoAst),
        ("break", Check::NoAst),
        ("forelselaststmt38", Check::Ast),
        ("forelselaststmtc38", Check::Ast),
        ("for38", Check::NoAst),
        ("ifstmt", Check::Ast),
        ("joined_str", Check::Ast),
        ("pop_return", Check::NoAst),
        ("whileTruestmt38", Check::Ast),
        ("whilestmt38", Check::NoAst),
        ("try_elsestmtl38", Check::Ast),
    ] {
        p.grammar.set_check(k, v);
    }
    let table = p.reduce_check_table.get_or_insert_with(Default::default);
    table.insert("break", Chk::Break);
    table.insert("if_not_stmtc", Chk::IfNotStmtc);
    table.insert("for38", Chk::For38);
    table.insert("c_forelsestmt38", Chk::Forelse38);
    table.insert("forelselaststmt38", Chk::Forelse38);
    table.insert("forelselaststmtc38", Chk::Forelse38);
    table.insert("or", Chk::OrCond);
    table.insert("pop_return", Chk::PopReturn);
    table.insert("whilestmt38", Chk::Whilestmt38);
    table.insert("whileTruestmt38", Chk::WhileTruestmt38);
    table.insert("ifstmt", Chk::Ifstmt);
    p.grammar.set_check("ifelsestmt", Check::Ast);
    p.grammar.set_check("ifelsestmtc", Check::Ast);
    p.grammar.set_check("ifstmt", Check::Ast);
}

/// `Python38FullCustom.customize_grammar_rules_full38(tokens, customize)`
pub fn customize_grammar_rules_full38(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    customize_grammar_rules_lambda38(p, tokens, customize)?;
    customize_reduce_checks_full38(p);
    remove_rules_38(p);

    let mut custom_ops_processed: Vec<String> = Vec::new();
    p.seen_ops = tokens.iter().map(|t| t.kind().to_string()).collect();
    p.seen_op_basenames = p.seen_ops.iter().map(|o| py::base(o).to_string()).collect();
    if customize.contains_key("PyPy") {
        p.add_rule(ft(p.is_pypy, "257", P38_FULL_CUSTOM_257))?;
    }
    let version = p.version;

    for token in tokens.iter() {
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if !BASENAMES_FULL38.contains(&py::head(opname)) || custom_ops_processed.iter().any(|o| o == opname) {
            continue;
        }
        let opname_base = py::base(opname);

        if opname == "LOAD_ASSERT" && customize.contains_key("PyPy") {
            p.add_unique_doc_rules(ft(p.is_pypy, "282", P38_FULL_CUSTOM_282), customize)?;
        } else if opname == "BEFORE_ASYNC_WITH" {
            let mut rules_str = ft(p.is_pypy, "288", P38_FULL_CUSTOM_288).to_string();
            rules_str.push_str(if version < (3, 8) { ft(p.is_pypy, "295", P38_FULL_CUSTOM_295) } else { ft(p.is_pypy, "344", P38_FULL_CUSTOM_344) });
            p.add_rule(&rules_str)?;
        } else if opname == "BUILD_STRING_2" {
            p.add_rule(ft(p.is_pypy, "402", P38_FULL_CUSTOM_402))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "BUILD_STRING_3" {
            p.add_rule(ft(p.is_pypy, "413", P38_FULL_CUSTOM_413))?;
            custom_ops_processed.push(opname.to_string());
        } else if ["CALL_FUNCTION", "CALL_FUNCTION_EX_KW", "CALL_FUNCTION_VAR_KW", "CALL_FUNCTION_VAR"].contains(&opname)
            || opname.starts_with("CALL_FUNCTION_KW")
        {
            if opname == "CALL_FUNCTION" && py::eq(&py::attr(token)?, &Obj::int(1)) {
                p.add_rule(ft(p.is_pypy, "433", P38_FULL_CUSTOM_433))?;
            }
        } else if opname_base == "CALL_METHOD" {
            let rule = if opname == "CALL_METHOD_KW" {
                let args_kw = py::attr(token)?;
                p.add_unique_doc_rules(ft(p.is_pypy, "447", P38_FULL_CUSTOM_447), customize)?;
                format!("{}{} pypy_kw_keys {}", ft(p.is_pypy, "453", P38_FULL_CUSTOM_453), py::mul("expr ", &args_kw)?, opname)
            } else {
                let (args_pos, args_kw) = p.get_pos_kw(token)?;
                let nak = (opname_base.len() as i64 - "CALL_METHOD".len() as i64).div_euclid(3);
                format!(
                    "{}{}{}{}{}",
                    ft(p.is_pypy, "463", P38_FULL_CUSTOM_463),
                    muli("expr ", args_pos),
                    muli("kwarg ", args_kw),
                    muli("expr ", nak),
                    opname
                )
            };
            p.add_unique_rule(&rule, opname, py::attr(token)?, customize)?;
        } else if opname == "CONTINUE" {
            p.add_rule(ft(p.is_pypy, "473", P38_FULL_CUSTOM_473))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "CONTINUE_LOOP" {
            p.add_rule(ft(p.is_pypy, "476", P38_FULL_CUSTOM_476))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_ATTR" {
            p.add_rule(ft(p.is_pypy, "479", P38_FULL_CUSTOM_479))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_DEREF" {
            p.add_rule(ft(p.is_pypy, "483", P38_FULL_CUSTOM_483))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_SUBSCR" {
            p.add_rule(ft(p.is_pypy, "492", P38_FULL_CUSTOM_492))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "FORMAT_VALUE_ATTR" {
            p.add_rule(ft(p.is_pypy, "502", P38_FULL_CUSTOM_502))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "GET_AITER" {
            p.add_rule(ft(p.is_pypy, "515", P38_FULL_CUSTOM_515))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "GET_ANEXT" {
            p.add_rule(ft(p.is_pypy, "548", P38_FULL_CUSTOM_548))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "JUMP_IF_NOT_DEBUG" {
            p.add_rule(ft(p.is_pypy, "559", P38_FULL_CUSTOM_559))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_CLASSDEREF" {
            p.add_rule(ft(p.is_pypy, "577", P38_FULL_CUSTOM_577))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_CLASSNAME" {
            p.add_rule(ft(p.is_pypy, "581", P38_FULL_CUSTOM_581))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_0" {
            p.add_rule(ft(p.is_pypy, "586", P38_FULL_CUSTOM_586))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_1" {
            p.add_rule(ft(p.is_pypy, "596", P38_FULL_CUSTOM_596))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_2" {
            p.add_rule(ft(p.is_pypy, "606", P38_FULL_CUSTOM_606))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RETURN_VALUE_LAMBDA" {
            p.add_rule(ft(p.is_pypy, "617", P38_FULL_CUSTOM_617))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "SETUP_EXCEPT" {
            p.add_rule(ft(p.is_pypy, "625", P38_FULL_CUSTOM_625))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "WITH_CLEANUP_START" {
            p.add_rule(ft(p.is_pypy, "652", P38_FULL_CUSTOM_652))?;
        } else if opname == "SETUP_WITH" {
            let mut rules_str = ft(p.is_pypy, "661", P38_FULL_CUSTOM_661).to_string();
            rules_str.push_str(if version < (3, 8) { ft(p.is_pypy, "711", P38_FULL_CUSTOM_711) } else { ft(p.is_pypy, "717", P38_FULL_CUSTOM_717) });
            p.add_rule(&rules_str)?;
        }
    }
    Ok(())
}

/// `Python38Parser.reduce_is_invalid(rule, ast, tokens, first, last)`
pub fn reduce_is_invalid(
    p: &mut PythonParser,
    lhs: &Rc<str>,
    rhs: &[Rc<str>],
    ast: Option<&[Node]>,
    tokens: &[Node],
    first: usize,
    last: usize,
) -> Result<bool> {
    if &**lhs == "call_kw" {
        let mut nt = ast_at(ast, 0)?;
        while !nt.is_token() {
            let c = py::child(&nt, 0)?;
            if c.is("call_kw") {
                return Ok(true);
            }
            nt = c;
        }
    }
    let n = tokens.len() as i64;
    let last = (last as i64).min(n - 1);
    let first = first as i64;
    if let Some(v) = run_table_check(p, lhs, rhs, ast, tokens, first, last)? {
        return Ok(v);
    }
    let lhs: &str = lhs;
    if (lhs == "aug_assign1" || lhs == "aug_assign2") && py::child(&ast_at(ast, 0)?, 0)?.is("and") {
        return Ok(true);
    }
    match lhs {
        "annotate_tuple" => Ok(!matches!(py::attr(&py::tok(tokens, first)?)?, Obj::Tuple(_))),
        "import_from37" => import_from37(ast),
        _ => Ok(false),
    }
}
