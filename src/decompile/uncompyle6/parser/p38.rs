//! `parsers/parse37.py` and `parsers/parse38.py`: `Python37Parser` and `Python38Parser` (the
//! 3.8 parser runs the customization of `Python37BaseParser`, not the one of
//! `Python37Parser`, but the `custom_classfunc_rule` and `reduce_is_invalid` of
//! `Python37Parser`).

use std::rc::Rc;

use crate::decompile::tree::Node;
use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::p37base::{build_collection, customize37base, reduce_is_invalid37base};
use super::pyx::{self as py, fmt, mul, muli};
use super::reduce::Chk;
use super::strings::*;
use super::{Customize, PythonParser};

/// `Python37Parser.custom_classfunc_rule(opname, token, customize, next_token)`
pub(crate) fn custom_classfunc_rule37(
    p: &mut PythonParser,
    opname: &str,
    token: &Node,
    customize: &mut Customize,
    next_token: &Node,
) -> Result<()> {
    let (args_pos, args_kw) = p.get_pos_kw(token)?;
    let nak = (opname.len() as i64 - "CALL_FUNCTION".len() as i64).div_euclid(3);
    let uniq_param = args_kw + args_pos;
    if p.seen_ops.contains("GET_AWAITABLE") && p.seen_ops.contains("YIELD_FROM") {
        let rule = format!(
            "{}{}{}{}{} GET_AWAITABLE LOAD_CONST YIELD_FROM",
            P37_1591,
            muli("pos_arg ", args_pos),
            muli("kwarg ", args_kw),
            muli("expr ", nak),
            token.kind()
        );
        p.add_unique_doc_rules(&rule, customize)?;
        let kind = token.kind().to_string();
        p.add_unique_rule(P37_1604, &kind, Obj::int(uniq_param), customize)?;
    }
    if opname.starts_with("CALL_FUNCTION_KW") {
        p.add_rule(P37_1608)?;
        let attr = py::attr(token)?;
        let values = mul("expr ", &attr)?;
        let rule = format!("call_kw36 ::= expr {} LOAD_CONST {}", values, opname);
        let kind = token.kind().to_string();
        p.add_unique_rule(&rule, &kind, attr, customize)?;
    } else if opname == "CALL_FUNCTION_EX_KW" {
        p.add_rule(P37_1615)?;
        if p.seen_op_basenames.contains("BUILD_MAP_UNPACK_WITH_CALL") {
            p.add_rule(P37_1625)?;
        }
        if p.seen_op_basenames.contains("BUILD_TUPLE_UNPACK_WITH_CALL") {
            p.add_rule(P37_1634)?;
            if p.seen_op_basenames.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                p.add_rule(P37_1645)?;
            }
        }
    } else if opname == "CALL_FUNCTION_EX" {
        p.add_rule(P37_1656)?;
        if p.seen_ops.contains("BUILD_MAP_UNPACK_WITH_CALL") {
            p.add_rule(P37_1665)?;
        }
        if p.seen_ops.contains("BUILD_TUPLE_UNPACK_WITH_CALL") {
            // sic: `"""...%s...""" % "expr " * token.attr` repeats the whole text
            let text = fmt(P37_1674, &["expr "]);
            let doc = mul(&text, &py::attr(token)?)?;
            p.add_rule(&doc)?;
        }
        p.add_rule(P37_1689)?;
    } else {
        p.custom_classfunc_rule37base(opname, token, customize, next_token)?;
    }
    Ok(())
}

/// `Python37Parser.customize_grammar_rules(tokens, customize)`
pub fn customize_grammar_rules37(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    customize37base(p, tokens, customize)?;
    p.check("call_kw", true);
    for token in tokens.iter() {
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if opname == "LOAD_ASSERT" {
            if customize.contains_key("PyPy") {
                p.add_unique_doc_rules(P37_1252, customize)?;
            }
        } else if opname == "FORMAT_VALUE" {
            p.add_unique_doc_rules(P37_1257, customize)?;
        } else if opname == "FORMAT_VALUE_ATTR" {
            p.add_unique_doc_rules(P37_1263, customize)?;
        } else if opname == "MAKE_FUNCTION_CLOSURE" {
            if p.seen_ops.contains("LOAD_DICTCOMP") {
                p.add_rule(P37_1271)?;
            } else if p.seen_ops.contains("LOAD_SETCOMP") {
                p.add_rule(P37_1278)?;
            }
        } else if opname == "BEFORE_ASYNC_WITH" {
            p.add_rule(P37_1286)?;
        } else if opname.starts_with("BUILD_STRING") {
            let v = py::attr(token)?;
            let rules_str = fmt(P37_1317, &[&mul("expr ", &v)?, &py::percent_d(&v)?]);
            p.add_unique_doc_rules(&rules_str, customize)?;
            if p.seen_ops.contains("FORMAT_VALUE_ATTR") {
                p.add_unique_doc_rules(P37_1326, customize)?;
            }
        } else if opname.starts_with("BUILD_MAP_UNPACK_WITH_CALL") {
            let v = py::attr(token)?;
            let rule = fmt(P37_1333, &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
        } else if opname.starts_with("BUILD_TUPLE_UNPACK_WITH_CALL") {
            let v = py::attr(token)?;
            let rule = format!(
                "{}{}{}{}{}",
                P37_1338,
                muli("expr1024 ", py::floordiv_mod(&v, 1024, "//")?),
                muli("expr32 ", py::floordiv_mod(&v, 32, "//")?.rem_euclid(32)),
                muli("expr ", py::floordiv_mod(&v, 32, "%")?),
                opname
            );
            p.add_rule(&rule)?;
            let rule = fmt(P37_1345, &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
        } else if opname == "GET_AITER" {
            p.add_unique_doc_rules(P37_1349, customize)?;
            // `not {...} in self.seen_ops` is always true: no set is an element
            p.add_rule(P37_1353)?;
            p.add_rule(P37_1419)?;
        } else if opname == "GET_ANEXT" {
            p.add_rule(P37_1456)?;
        } else if opname == "GET_AWAITABLE" {
            p.add_unique_doc_rules(P37_1519, customize)?;
        } else if opname == "GET_ITER" {
            p.add_rule(P37_1527)?;
        } else if opname == "LOAD_ATTR" {
            p.add_rule(P37_1544)?;
        } else if opname == "SETUP_WITH" {
            let mut rules_str = P37_1553.to_string();
            rules_str.push_str(if p.version < (3, 8) { P37_1562 } else { P37_1568 });
            p.add_rule(&rules_str)?;
        }
    }
    Ok(())
}

/// `Python38Parser.remove_rules_38()`
fn remove_rules_38(p: &mut PythonParser) {
    p.remove_rules(P38_301);
}

/// `Python38Parser.customize_grammar_rules(tokens, customize)`
pub fn customize_grammar_rules38(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    customize37base(p, tokens, customize)?;
    // customize_reduce_checks_full38
    remove_rules_38(p);
    p.check("pop_return", false);
    p.check("whileTruestmt38", false);
    p.check("whilestmt38", false);
    p.check("try_elsestmtl38", true);
    p.set_table("pop_return", Chk::PopReturn);

    const BASENAMES: &[&str] = &["BEFORE", "BUILD", "CALL", "DICT", "GET", "FORMAT", "LIST", "LOAD", "MAKE", "SETUP", "UNPACK"];
    let mut custom_ops_processed: Vec<String> = vec!["DICT_MERGE".to_string()];
    p.seen_ops = tokens.iter().map(|t| t.kind().to_string()).collect();
    p.seen_op_basenames = p.seen_ops.iter().map(|o| py::base(o).to_string()).collect();
    if customize.contains_key("PyPy") {
        p.add_rule(P38_427)?;
    }
    let n = tokens.len();
    for i in 0..n {
        let token = tokens[i].clone();
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if !BASENAMES.contains(&py::head(opname)) || custom_ops_processed.iter().any(|o| o == opname) {
            continue;
        }
        let opname_base = py::base(opname);
        if ["BUILD_LIST", "BUILD_SET", "BUILD_SET_UNPACK", "BUILD_TUPLE", "BUILD_TUPLE_UNPACK"].contains(&opname_base) {
            let v = py::attr(&token)?;
            let mut is_load_closure = false;
            if opname_base == "BUILD_TUPLE" {
                is_load_closure = true;
                let count = py::range_arg(&v)?;
                for j in 0..count.max(0) {
                    if !py::tok(tokens, i as i64 - j - 1)?.is("LOAD_CLOSURE") {
                        is_load_closure = false;
                        break;
                    }
                }
                if is_load_closure {
                    let rule = fmt(P38_482, &[&muli("LOAD_CLOSURE ", count), opname]);
                    p.add_unique_rule(&rule, opname, v.clone(), customize)?;
                }
            } else if opname_base == "BUILD_LIST" && py::eq(&v, &Obj::int(0)) {
                p.add_unique_doc_rules(P38_488, customize)?;
            }
            if !is_load_closure || py::eq(&v, &Obj::int(0)) {
                build_collection(p, opname, opname_base, &v, P38_514, P38_519, customize)?;
            }
            continue;
        } else if opname == "BUILD_STRING_2" {
            p.add_rule(P38_539)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "BUILD_STRING_3" {
            p.add_rule(P38_550)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_CLOSURE" {
            p.add_rule(P38_560)?;
        } else if opname == "LOOKUP_METHOD" {
            p.add_rule(P38_565)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "MAKE_FUNCTION_8" {
            if p.seen_ops.contains("LOAD_DICTCOMP") {
                p.add_rule(P38_576)?;
            } else if p.seen_ops.contains("LOAD_SETCOMP") {
                p.add_rule(P38_583)?;
            }
        } else if opname == "SETUP_WITH" {
            p.add_rule(P38_590)?;
        }
    }
    Ok(())
}

/// `Python37Parser.reduce_is_invalid(rule, ast, tokens, first, last)`
pub fn reduce_is_invalid37(
    p: &mut PythonParser,
    lhs: &Rc<str>,
    rhs: &[Rc<str>],
    ast: Option<&[Node]>,
    tokens: &[Node],
    first: i64,
    last: i64,
) -> Result<bool> {
    if reduce_is_invalid37base(p, lhs, rhs, ast, tokens, first, last)? {
        return Ok(true);
    }
    if &**lhs == "call_kw" {
        let mut nt = match ast {
            Some(a) => py::at(a, 0)?,
            None => return Err(Error::Type("'NoneType' object is not subscriptable".into())),
        };
        while !nt.is_token() {
            let c = py::child(&nt, 0)?;
            if c.is("call_kw") {
                return Ok(true);
            }
            nt = c;
        }
    }
    Ok(false)
}

/// `Python38Parser.reduce_is_invalid(rule, ast, tokens, first, last)`. It also calls
/// `remove_rules_38()`, which changes nothing here: the customization removed those rules and
/// added none of them again.
pub fn reduce_is_invalid38(
    p: &mut PythonParser,
    lhs: &Rc<str>,
    rhs: &[Rc<str>],
    ast: Option<&[Node]>,
    tokens: &[Node],
    first: i64,
    last: i64,
) -> Result<bool> {
    if reduce_is_invalid37(p, lhs, rhs, ast, tokens, first, last)? {
        return Ok(true);
    }
    if &**lhs == "whileTruestmt38" || &**lhs == "whilestmt38" {
        let mut jb_index = last - 1;
        while jb_index > 0 && py::tok(tokens, jb_index)?.kind().starts_with("COME_FROM") {
            jb_index -= 1;
        }
        let t = py::tok(tokens, jb_index)?;
        if !t.is("JUMP_BACK") {
            return Ok(true);
        }
        let first_off = super::pyx::off2int(&py::tok(tokens, first)?, true)?;
        return Ok(!py::eq(&py::attr(&t)?, &Obj::int(first_off)));
    }
    Ok(false)
}
