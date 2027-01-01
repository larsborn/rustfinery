//! `parsers/parse3.py` (`Python3Parser`) and the parsers of 3.0 to 3.6 derived from it:
//! `parse30.py` to `parse36.py`. Their reduce checks run outside of any `try`, so the
//! exceptions of the checks propagate.

use std::rc::Rc;

use indexmap::IndexMap;

use crate::decompile::tree::Node;
use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::p37base::{plus, unpack};
use super::pyx::{self as py, attr, child, eq, fmt, gt, is_in, le, lt, mul, muli, node_eq, off2int};
use super::reduce::{self, int, Chk, Ctx};
use super::strings::*;
use super::{assertion, Class, Customize, PythonParser};

/// `customize_instruction_basenames` of `Python3Parser.customize_grammar_rules`
const BASENAMES: &[&str] = &[
    "BUILD", "CALL", "CONTINUE", "DELETE", "GET", "JUMP", "LOAD", "LOOKUP", "MAKE", "RETURN", "RAISE", "SETUP", "UNPACK",
    "WITH",
];

/// `customize_grammar_rules(tokens, customize)` of the 3.0 to 3.6 classes.
pub fn customize_grammar_rules(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    let class = p.class;
    customize_of(p, class, tokens, customize)
}

fn customize_of(p: &mut PythonParser, class: Class, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    use Class::*;
    match class {
        P36 => customize36(p, tokens, customize),
        P35 => customize35(p, tokens, customize),
        P34 => {
            p.remove_rules(P34_64);
            customize_of(p, P33, tokens, customize)
        }
        P33 => {
            p.remove_rules(P33_21);
            customize_of(p, P32, tokens, customize)
        }
        P32 => {
            p.remove_rules(P32_73);
            customize3(p, tokens, customize)?;
            // sic: the loop returns after its first token
            if let Some(token) = tokens.first() {
                let opname = token.kind().to_string();
                if opname.starts_with("MAKE_FUNCTION_A") {
                    let a = attr(token)?;
                    let items = unpack(&a, 3)?;
                    let rule = fmt(P32_90, &[&mul("pos_arg ", &items[0])?, &mul("annotate_arg ", &items[2])?, &opname]);
                    p.add_unique_rule(&rule, &opname, a.clone(), customize)?;
                }
            }
            Ok(())
        }
        P31 => {
            customize_of(p, P32, tokens, customize)?;
            p.remove_rules(P31_38);
            Ok(())
        }
        P30 => {
            customize_of(p, P31, tokens, customize)?;
            p.remove_rules(P30_220);
            for k in ["iflaststmtl", "ifstmt", "ifelsestmtc", "ifelsestmt"] {
                p.check(k, true);
            }
            Ok(())
        }
        other => Err(Error::NotImplemented(format!("the 3.x customization for {:?}", other))),
    }
}

/// `Python35Parser.customize_grammar_rules`
fn customize35(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    p.remove_rules(P35_142);
    customize_of(p, Class::P34, tokens, customize)?;
    for i in 0..tokens.len() {
        let token = tokens[i].clone();
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if opname == "LOAD_ASSERT" {
            if customize.contains_key("PyPy") {
                p.add_unique_doc_rules(P35_158, customize)?;
            }
        } else if opname == "BUILD_MAP_UNPACK_WITH_CALL" {
            if p.version < (3, 7) {
                p.add_rule(P35_166)?;
                let nargs = py::floordiv_mod(&attr(&token)?, 256, "%")?;
                let map_unpack_n = format!("map_unpack_{}", nargs);
                p.add_rule(&format!("{}{}{}", map_unpack_n, P35_169, muli("expr ", nargs)))?;
                p.add_rule(&fmt(P35_171, &[&map_unpack_n, opname]))?;
                let call_token = py::tok(tokens, i as i64 + 1)?;
                p.add_rule(&format!("{}{}", P35_174, call_token.kind()))?;
            }
        } else if opname == "BEFORE_ASYNC_WITH" && p.version < (3, 8) {
            p.add_rule(P35_178)?;
        } else if opname == "BUILD_MAP_UNPACK" {
            p.add_rule(P35_209)?;
        } else if opname == "SETUP_WITH" {
            p.add_rule(P35_218)?;
        }
    }
    Ok(())
}

/// `Python36Parser.customize_grammar_rules`
fn customize36(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    customize_of(p, Class::P35, tokens, customize)?;
    p.remove_rules(P36_214);
    p.check("call_kw", true);
    for i in 0..tokens.len() {
        let token = tokens[i].clone();
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if opname == "FORMAT_VALUE" {
            p.add_unique_doc_rules(P36_259, customize)?;
        } else if opname == "FORMAT_VALUE_ATTR" {
            p.add_unique_doc_rules(P36_265, customize)?;
        } else if opname == "MAKE_FUNCTION_CLOSURE" {
            if p.seen_ops.contains("LOAD_DICTCOMP") {
                p.add_rule(P36_273)?;
            } else if p.seen_ops.contains("LOAD_SETCOMP") {
                p.add_rule(P36_280)?;
            }
        } else if opname == "BEFORE_ASYNC_WITH" {
            p.add_rule(P36_288)?;
        } else if opname.starts_with("BUILD_STRING") {
            let v = attr(&token)?;
            let rules_str = fmt(P36_315, &[&mul("expr ", &v)?, &py::percent_d(&v)?]);
            p.add_unique_doc_rules(&rules_str, customize)?;
            if p.seen_ops.contains("FORMAT_VALUE_ATTR") {
                p.add_unique_doc_rules(P36_324, customize)?;
            }
        } else if opname.starts_with("BUILD_MAP_UNPACK_WITH_CALL") {
            let v = attr(&token)?;
            p.add_rule(&fmt(P36_331, &[&mul("expr ", &v)?, opname]))?;
        } else if opname.starts_with("BUILD_TUPLE_UNPACK_WITH_CALL") {
            let v = attr(&token)?;
            let rule = format!(
                "{}{}{}{}{}",
                P36_336,
                muli("expr1024 ", py::floordiv_mod(&v, 1024, "//")?),
                muli("expr32 ", py::floordiv_mod(&v, 32, "//")?.rem_euclid(32)),
                muli("expr ", py::floordiv_mod(&v, 32, "%")?),
                opname
            );
            p.add_rule(&rule)?;
            p.add_rule(&fmt(P36_343, &[&mul("expr ", &v)?, opname]))?;
        } else if opname == "GET_AITER" {
            p.add_rule(P36_347)?;
        } else if opname == "GET_ANEXT" {
            p.add_rule(P36_491)?;
        } else if opname == "SETUP_ANNOTATIONS" {
            p.add_rule(P36_517)?;
            // `check_reduce["assign"] = "token"`: checked without a tree
            p.check("assign", false);
        } else if opname == "WITH_CLEANUP_START" {
            p.add_rule(P36_531)?;
        } else if opname == "SETUP_WITH" {
            p.add_rule(P36_538)?;
        }
    }
    Ok(())
}

impl PythonParser {
    /// `Python3Parser.add_make_function_rule(rule, opname, attr, customize)`
    fn add_make_function_rule3(&mut self, rule: &str, opname: &str, attr: Obj, customize: &mut Customize) -> Result<()> {
        let new_rule = fmt(rule, &[if self.version >= (3, 3) { "LOAD_STR " } else { "" }]);
        self.add_unique_rule(&new_rule, opname, attr, customize)
    }
}

/// `Python3Parser.custom_build_class_rule(opname, i, token, tokens, customize, is_pypy)`
fn custom_build_class_rule3(p: &mut PythonParser, opname: &str, i: usize, tokens: &[Node], is_pypy: bool) -> Result<()> {
    let n = tokens.len();
    let mut i = i;
    for k in i + 1..n {
        i = k;
        let kind = tokens[k].kind();
        if kind.starts_with("MAKE_FUNCTION") || kind.starts_with("MAKE_CLOSURE") {
            break;
        }
    }
    if !py::tok(tokens, i as i64 + 1)?.is("LOAD_STR") {
        return Err(assertion("build_class expecting CONST after MAKE_FUNCTION/MAKE_CLOSURE"));
    }
    let mut call_fn_tok = None;
    for k in i..n {
        if tokens[k].kind().starts_with("CALL_FUNCTION") {
            call_fn_tok = Some(tokens[k].clone());
            break;
        }
    }
    let Some(call_fn_tok) = call_fn_tok else {
        return Err(Error::Value(format!(
            "RuntimeError: build_class custom rule for {} needs to find CALL_FUNCTION",
            opname
        )));
    };
    let rule = if p.version < (3, 6) {
        let call_function = p.call_fn_name37(&call_fn_tok)?;
        let (pos, kw) = p.get_pos_kw(&call_fn_tok)?;
        fmt(P3_556, &[&format!("{}{}", muli("expr ", pos - 1), muli("kwarg ", kw)), &call_function])
    } else {
        let call_function = call_fn_tok.kind().to_string();
        if call_function.starts_with("CALL_FUNCTION_KW") {
            p.add_rule(P3_564)?;
            if is_pypy {
                let (pos, kw) = p.get_pos_kw(&call_fn_tok)?;
                fmt(P3_567, &[&muli("expr ", pos - 1), &muli("kwarg ", kw), &call_function])
            } else {
                let count = py::add(&attr(&call_fn_tok)?, 1, "-")?;
                fmt(P3_574, &[&mul("expr ", &count)?, &call_function])
            }
        } else {
            let call_function = p.call_fn_name37(&call_fn_tok)?;
            let count = py::add(&attr(&call_fn_tok)?, 1, "-")?;
            fmt(P3_579, &[&mul("expr ", &count)?, &call_function])
        }
    };
    p.add_rule(&rule)
}

/// `custom_classfunc_rule(opname, token, customize, next_token, is_pypy)` of the class.
fn custom_classfunc_rule(
    p: &mut PythonParser,
    class: Class,
    opname: &str,
    token: &Node,
    customize: &mut Customize,
    next_token: &Node,
    is_pypy: bool,
) -> Result<()> {
    match class {
        Class::P36 => custom_classfunc_rule36(p, opname, token, customize, next_token, is_pypy),
        Class::P35 => custom_classfunc_rule35(p, opname, token, customize, next_token, is_pypy),
        _ => custom_classfunc_rule3(p, opname, token, customize, next_token, is_pypy),
    }
}

/// The `async_call` rules that the 3.5+ `custom_classfunc_rule` add.
fn async_call_rules(p: &mut PythonParser, opname: &str, token: &Node, customize: &mut Customize, prefix: &str, expr_rule: &str) -> Result<()> {
    let (args_pos, args_kw) = p.get_pos_kw(token)?;
    let nak = (opname.len() as i64 - "CALL_FUNCTION".len() as i64).div_euclid(3);
    let uniq_param = args_kw + args_pos;
    if p.seen_ops.contains("GET_AWAITABLE") && p.seen_ops.contains("YIELD_FROM") {
        let rule = format!(
            "{}{}{}{}{} GET_AWAITABLE LOAD_CONST YIELD_FROM",
            prefix,
            muli("pos_arg ", args_pos),
            muli("kwarg ", args_kw),
            muli("expr ", nak),
            token.kind()
        );
        let kind = token.kind().to_string();
        p.add_unique_rule(&rule, &kind, Obj::int(uniq_param), customize)?;
        p.add_unique_rule(expr_rule, &kind, Obj::int(uniq_param), customize)?;
    }
    Ok(())
}

/// `Python36Parser.custom_classfunc_rule`
fn custom_classfunc_rule36(
    p: &mut PythonParser,
    opname: &str,
    token: &Node,
    customize: &mut Customize,
    next_token: &Node,
    is_pypy: bool,
) -> Result<()> {
    async_call_rules(p, opname, token, customize, P36_567, P36_576)?;
    if opname.starts_with("CALL_FUNCTION_KW") {
        if is_pypy {
            return custom_classfunc_rule35(p, opname, token, customize, next_token, is_pypy);
        }
        p.add_rule(P36_586)?;
        let a = attr(token)?;
        let values = mul("expr ", &a)?;
        let rule = format!("call_kw36 ::= expr {} LOAD_CONST {}", values, opname);
        let kind = token.kind().to_string();
        p.add_unique_rule(&rule, &kind, a, customize)?;
    } else if opname == "CALL_FUNCTION_EX_KW" {
        p.add_rule(P36_595)?;
        if p.seen_op_basenames.contains("BUILD_MAP_UNPACK_WITH_CALL") {
            p.add_rule(P36_605)?;
        }
        if p.seen_op_basenames.contains("BUILD_TUPLE_UNPACK_WITH_CALL") {
            p.add_rule(P36_614)?;
            if p.seen_op_basenames.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                p.add_rule(P36_625)?;
            }
        }
    } else if opname == "CALL_FUNCTION_EX" {
        p.add_rule(P36_636)?;
        if p.version >= (3, 6) {
            if p.seen_ops.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                p.add_rule(P36_646)?;
            }
            if p.seen_ops.contains("BUILD_TUPLE_UNPACK_WITH_CALL") {
                // sic: `"""...%s...""" % "expr " * token.attr` repeats the whole text
                let text = fmt(P36_655, &["expr "]);
                p.add_rule(&mul(&text, &attr(token)?)?)?;
            }
            p.add_rule(P36_670)?;
        }
    } else {
        custom_classfunc_rule35(p, opname, token, customize, next_token, is_pypy)?;
    }
    Ok(())
}

/// `Python35Parser.custom_classfunc_rule`
fn custom_classfunc_rule35(
    p: &mut PythonParser,
    opname: &str,
    token: &Node,
    customize: &mut Customize,
    next_token: &Node,
    is_pypy: bool,
) -> Result<()> {
    async_call_rules(p, opname, token, customize, P35_246, P35_255)?;
    if opname.starts_with("CALL_FUNCTION_VAR") {
        let (args_pos, args_kw) = p.get_pos_kw(token)?;
        let name = p.call_fn_name37(token)?;
        token.set_kind(&name);
        let kw = if opname.ends_with("KW") { "expr " } else { "" };
        let rule = format!("{}{}{}{}{}", P35_271, muli("pos_arg ", args_pos), muli("kwarg ", args_kw), kw, name);
        p.add_unique_rule(&rule, &name, Obj::int(args_pos), customize)
    } else {
        custom_classfunc_rule3(p, opname, token, customize, next_token, is_pypy)
    }
}

/// `Python3Parser.custom_classfunc_rule`
fn custom_classfunc_rule3(
    p: &mut PythonParser,
    opname: &str,
    token: &Node,
    customize: &mut Customize,
    next_token: &Node,
    is_pypy: bool,
) -> Result<()> {
    let (pos, kw) = p.get_pos_kw(token)?;
    let nak = (opname.len() as i64 - "CALL_FUNCTION".len() as i64).div_euclid(3);
    let uniq_param = kw + pos;
    let rule = if is_pypy && p.version >= (3, 6) {
        if token.is("CALL_FUNCTION") {
            let name = p.call_fn_name37(token)?;
            token.set_kind(&name);
        }
        format!("{}{}{}{}", P3_612, muli("pos_arg ", pos), muli("kwarg ", kw), token.kind())
    } else {
        let name = p.call_fn_name37(token)?;
        token.set_kind(&name);
        format!("{}{}{}{}{}", P3_620, muli("pos_arg ", pos), muli("kwarg ", kw), muli("expr ", nak), name)
    };
    let kind = token.kind().to_string();
    p.add_unique_rule(&rule, &kind, Obj::int(uniq_param), customize)?;
    if p.seen_ops.contains("LOAD_BUILD_CLASS") && next_token.is("CALL_FUNCTION") && eq(&attr(next_token)?, &int(1)) && pos > 1 {
        let rule = fmt(P3_635, &[&muli("expr ", pos - 1), opname, &pos.to_string()]);
        p.add_unique_rule(&rule, &kind, Obj::int(uniq_param), customize)?;
    }
    Ok(())
}

/// `Python3Parser.customize_grammar_rules`
fn customize3(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    let class = p.class;
    p.is_pypy = false;
    let mut custom_ops_processed: Vec<String> = vec!["BUILD_TUPLE_UNPACK_WITH_CALL".to_string()];
    p.seen_ops = tokens.iter().map(|t| t.kind().to_string()).collect();
    p.seen_op_basenames = p.seen_ops.iter().map(|o| py::base(o).to_string()).collect();
    if customize.contains_key("PyPy") {
        p.is_pypy = true;
        p.add_rule(P3_725)?;
    }
    let n = tokens.len();
    let mut has_get_iter_call_function1 = false;
    for i in 0..n {
        if tokens[i].is("GET_ITER") && (i as i64) < n as i64 - 2 && p.call_fn_name37(&tokens[i + 1])? == "CALL_FUNCTION_1" {
            has_get_iter_call_function1 = true;
        }
    }
    // the local `v` of Python, which some branches set and the assertion of BUILD_SLICE prints
    let mut v: Option<Obj> = None;
    for i in 0..n {
        let token = tokens[i].clone();
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if !BASENAMES.contains(&py::head(opname)) || custom_ops_processed.iter().any(|o| o == opname) {
            continue;
        }
        let opname_base = py::base(opname);
        let tattr = || attr(&token);
        let is_pypy = p.is_pypy;

        if opname_base == "BUILD_CONST_KEY_MAP" {
            let kvlist_n = mul("expr ", &tattr()?)?;
            p.add_rule(&fmt(P3_768, &[&kvlist_n, opname]))?;
        } else if ["BUILD_CONST_LIST", "BUILD_CONST_DICT", "BUILD_CONST_SET"].contains(&opname) {
            p.add_rule(&fmt(if opname == "BUILD_CONST_DICT" { P3_774 } else { P3_784 }, &[opname]))?;
        } else if opname.starts_with("BUILD_DICT_OLDER") {
            p.add_rule(P3_794)?;
        } else if opname.starts_with("BUILD_LIST_UNPACK") {
            let a = tattr()?;
            v = Some(a.clone());
            p.add_rule(&fmt(P3_802, &[&mul("expr ", &a)?, opname]))?;
            p.add_rule(P3_804)?;
        } else if opname_base == "BUILD_MAP" || opname_base == "BUILD_MAP_UNPACK" {
            let kvlist_n = py::pct_s("kvlist_%s", &tattr()?)?;
            let rule: String;
            if opname == "BUILD_MAP_n" {
                p.add_unique_rule(P3_812, "dict_comp_func", Obj::int(1), customize)?;
                // (`kvlist_n = "kvlist_n"` is not read afterwards)
                p.add_unique_rule(P3_818, "kvlist_n", Obj::int(0), customize)?;
                p.add_unique_rule(P3_820, "kvlist_n", Obj::int(1), customize)?;
                rule = P3_822.to_string();
            } else if p.version >= (3, 5) {
                if opname.starts_with("BUILD_MAP_WITH_CALL") {
                    return Err(Error::Value(
                        "UnboundLocalError: cannot access local variable 'rule' where it is not associated with a value".into(),
                    ));
                }
                if opname.starts_with("BUILD_MAP_UNPACK") {
                    if p.seen_ops.contains("LOAD_DICTCOMP") {
                        p.add_rule(&fmt(P3_833, &[&mul("dict_comp ", &tattr()?)?, opname]))?;
                    }
                    rule = fmt(P3_838, &[&mul("expr ", &tattr()?)?, opname]);
                } else {
                    let twice = py::times(&tattr()?, 2)?;
                    let r = fmt(P3_846, &[&kvlist_n, &mul("expr ", &twice)?, opname]);
                    p.add_unique_rule(&r, opname, tattr()?, customize)?;
                    rule = fmt(P3_852, &[&kvlist_n]);
                }
            } else {
                let r = format!("{}{}{}", kvlist_n, P3_854, mul("expr expr STORE_MAP ", &tattr()?)?);
                p.add_unique_rule(&r, opname, tattr()?, customize)?;
                rule = fmt(P3_856, &[opname, &kvlist_n]);
            }
            p.add_unique_rule(&rule, opname, tattr()?, customize)?;
        } else if opname.starts_with("BUILD_MAP_UNPACK_WITH_CALL") {
            let a = tattr()?;
            v = Some(a.clone());
            p.add_rule(&fmt(P3_860, &[&mul("expr ", &a)?, opname]))?;
        } else if opname.starts_with("BUILD_TUPLE_UNPACK_WITH_CALL") {
            let a = tattr()?;
            v = Some(a.clone());
            p.add_rule(&fmt(P3_864, &[&mul("expr ", &a)?, opname]))?;
        } else if ["BUILD_LIST", "BUILD_SET", "BUILD_TUPLE", "BUILD_TUPLE_UNPACK"].contains(&opname_base) {
            let a = tattr()?;
            v = Some(a.clone());
            let mut is_load_closure = false;
            if opname_base == "BUILD_TUPLE" {
                is_load_closure = true;
                let count = py::range_arg(&a)?;
                for j in 0..count.max(0) {
                    if !py::tok(tokens, i as i64 - j - 1)?.is("LOAD_CLOSURE") {
                        is_load_closure = false;
                        break;
                    }
                }
                if is_load_closure {
                    let rule = fmt(P3_907, &[&muli("LOAD_CLOSURE ", count), opname]);
                    p.add_unique_rule(&rule, opname, a.clone(), customize)?;
                }
            }
            if !is_load_closure || eq(&a, &int(0)) {
                let thousands = py::floordiv_mod(&a, 1024, "//")?;
                let thirty32s = py::floordiv_mod(&a, 32, "//")?.rem_euclid(32);
                if thirty32s > 0 || thousands > 0 {
                    let r = fmt(P3_916, &[&" expr".repeat(32)]);
                    p.add_unique_rule(&r, opname_base, a.clone(), customize)?;
                }
                if thousands > 0 {
                    let r = fmt(P3_921, &[&" expr32".repeat(32)]);
                    p.add_unique_rule(&r, opname_base, a.clone(), customize)?;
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
                    muli("expr ", py::floordiv_mod(&a, 32, "%")?),
                    opname
                );
                let first = format!("expr ::= {}", collection);
                p.add_unique_rules(&[&first, &r], customize)?;
            }
            continue;
        } else if opname_base == "BUILD_SLICE" {
            let a = tattr()?;
            if eq(&a, &int(2)) {
                p.add_unique_rules(&[P3_942, P3_943], customize)?;
            } else {
                if !eq(&a, &int(3)) {
                    let Some(v) = &v else {
                        return Err(Error::Value(
                            "UnboundLocalError: cannot access local variable 'v' where it is not associated with a value".into(),
                        ));
                    };
                    return Err(assertion(&py::pct_s("BUILD_SLICE value must be 2 or 3; is %s", v)?));
                }
                p.add_unique_rules(&[P3_953, P3_954], customize)?;
            }
        } else if ["CALL_FUNCTION", "CALL_FUNCTION_EX", "CALL_FUNCTION_EX_KW", "CALL_FUNCTION_VAR", "CALL_FUNCTION_VAR_KW"]
            .contains(&opname)
            || opname.starts_with("CALL_FUNCTION_KW")
        {
            if opname == "CALL_FUNCTION" && eq(&tattr()?, &int(1)) {
                p.add_rule(P3_968)?;
            }
            let next = py::tok(tokens, i as i64 + 1)?;
            custom_classfunc_rule(p, class, opname, &token, customize, &next, is_pypy)?;
        } else if opname_base == "CALL_METHOD" {
            let (pos, kw) = p.get_pos_kw(&token)?;
            let nak = (opname_base.len() as i64 - "CALL_METHOD".len() as i64).div_euclid(3);
            let rule = format!("{}{}{}{}{}", P3_989, muli("pos_arg ", pos), muli("kwarg ", kw), muli("expr ", nak), opname);
            p.add_unique_rule(&rule, opname, tattr()?, customize)?;
        } else if opname == "CONTINUE" {
            p.add_rule(P3_997)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "CONTINUE_LOOP" {
            p.add_rule(P3_1000)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_ATTR" {
            p.add_rule(P3_1003)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_DEREF" {
            p.add_rule(P3_1007)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_SUBSCR" {
            p.add_rule(P3_1016)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "GET_ITER" {
            p.add_rule(P3_1025)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "JUMP_IF_NOT_DEBUG" {
            v = Some(tattr()?);
            p.add_rule(P3_1035)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_BUILD_CLASS" {
            custom_build_class_rule3(p, opname, i, tokens, is_pypy)?;
        } else if opname == "LOAD_CLASSDEREF" {
            p.add_rule(P3_1064)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_CLASSNAME" {
            p.add_rule(P3_1067)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_DICTCOMP" {
            if has_get_iter_call_function1 {
                p.add_make_function_rule3(P3_1072, opname, tattr()?, customize)?;
            }
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_ATTR" {
            p.add_rule(P3_1080)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_LISTCOMP" {
            p.add_unique_rule(P3_1089, opname, tattr()?, customize)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_SETCOMP" {
            if has_get_iter_call_function1 {
                p.add_rule(P3_1095)?;
                p.add_make_function_rule3(P3_1097, opname, tattr()?, customize)?;
            }
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOOKUP_METHOD" {
            p.add_rule(P3_1106)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname.starts_with("MAKE_CLOSURE") {
            make_closure3(p, opname, i, &token, tokens, customize, has_get_iter_call_function1)?;
        } else if opname_base.starts_with("MAKE_FUNCTION") {
            if make_function3(p, opname, i, &token, tokens, customize, has_get_iter_call_function1)? {
                continue;
            }
        } else if opname == "RETURN_VALUE_LAMBDA" {
            p.add_rule(P3_1537)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_0" {
            p.add_rule(P3_1545)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_1" {
            p.add_rule(P3_1554)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_2" {
            p.add_rule(P3_1563)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "SETUP_EXCEPT" {
            p.add_rule(P3_1572)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname_base == "UNPACK_EX" {
            let items = unpack(&tattr()?, 2)?;
            let count = plus(&plus(&items[0], &items[1])?, &int(1))?;
            p.add_rule(&format!("{}{}{}", P3_1596, opname, mul(" store", &count)?))?;
        } else if opname_base == "UNPACK_TUPLE" || opname_base == "UNPACK_SEQUENCE" {
            p.add_rule(&format!("{}{}{}", P3_1600, opname, mul(" store", &tattr()?)?))?;
        } else if opname_base == "UNPACK_LIST" {
            p.add_rule(&format!("{}{}{}", P3_1603, opname, mul(" store", &tattr()?)?))?;
            custom_ops_processed.push(opname.to_string());
        }
    }

    let mut table: IndexMap<&'static str, Chk> = IndexMap::new();
    for (k, c) in [
        ("except_handler_else", Chk::ExceptHandlerElse),
        ("ifstmtl", Chk::Ifstmt),
        ("ifelsestmtc", Chk::Ifelsestmt),
        ("ifelsestmt", Chk::Ifelsestmt),
        ("or", Chk::Or),
        ("testtrue", Chk::Testtrue),
        ("tryelsestmtl3", Chk::Tryelsestmtl3),
        ("try_except", Chk::Tryexcept),
    ] {
        table.insert(k, c);
    }
    p.reduce_check_table = Some(table);
    if p.version == (3, 6) {
        p.set_table("and", Chk::And);
        p.check("and", true);
    }
    for (k, ast) in [
        ("annotate_tuple", false),
        ("aug_assign1", true),
        ("aug_assign2", true),
        ("except_handler_else", false),
        ("ifelsestmt", true),
        ("ifelsestmtc", true),
        ("ifstmt", true),
        ("ifstmtl", true),
    ] {
        p.check(k, ast);
    }
    if p.version == (3, 6) {
        p.set_table("iflaststmtl", Chk::Iflaststmt);
        p.check("iflaststmt", true);
        p.check("iflaststmtl", true);
    }
    p.check("or", true);
    p.check("testtrue", false);
    if p.version < (3, 6) && !p.is_pypy {
        p.check("try_except", true);
    }
    p.check("tryelsestmtl3", true);
    p.check("while1stmt", false);
    p.check("while1elsestmt", false);
    Ok(())
}

/// The `MAKE_CLOSURE` branch of `Python3Parser.customize_grammar_rules`.
fn make_closure3(
    p: &mut PythonParser,
    opname: &str,
    i: usize,
    token: &Node,
    tokens: &[Node],
    customize: &mut Customize,
    has_get_iter_call_function1: bool,
) -> Result<()> {
    if opname == "MAKE_CLOSURE_0" && p.seen_ops.contains("LOAD_DICTCOMP") {
        p.add_rule(P3_1120)?;
    }
    let a = attr(token)?;
    let items = unpack(&a, 3)?;
    let (pos, kw, annotate) = (&items[0], &items[1], &items[2]);
    let j = if p.version < (3, 3) { 1 } else { 2 };
    let is_pypy = p.is_pypy;
    let prev_is = |kind: &str| i >= j && tokens[i - j].is(kind);
    if is_pypy || prev_is("LOAD_LAMBDA") {
        let rule_pat = fmt(P3_1135, &[&mul("pos_arg ", pos)?, opname]);
        p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
    }
    if has_get_iter_call_function1 {
        let rule_pat = fmt(P3_1143, &[&mul("pos_arg ", pos)?, opname]);
        p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
        if is_pypy || prev_is("LOAD_LISTCOMP") {
            let rule_pat = fmt(P3_1159, &[&mul("pos_arg ", pos)?, opname]);
            p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
        }
        if is_pypy || prev_is("LOAD_SETCOMP") {
            let rule_pat = fmt(P3_1168, &[&mul("pos_arg ", pos)?, opname]);
            p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
        }
        if is_pypy || prev_is("LOAD_DICTCOMP") {
            let rule = fmt(P3_1179, &[&mul("pos_arg ", pos)?, opname]);
            p.add_unique_rule(&rule, opname, a.clone(), customize)?;
        }
    }
    let kwargs_str = if gt(kw, &int(0))? { "kwargs " } else { "" };
    if p.version <= (3, 2) {
        let rule = if gt(annotate, &int(0))? {
            fmt(P3_1196, &[kwargs_str, &mul("pos_arg ", pos)?, &mul("annotate_arg ", annotate)?, opname])
        } else {
            fmt(P3_1205, &[kwargs_str, &mul("pos_arg ", pos)?, opname])
        };
        p.add_unique_rule(&rule, opname, a.clone(), customize)?;
    } else if (3, 3) <= p.version && p.version < (3, 6) {
        let rule = if gt(annotate, &int(0))? {
            fmt(P3_1217, &[kwargs_str, &mul("pos_arg ", pos)?, &mul("annotate_arg ", annotate)?, opname])
        } else {
            let (x, y) = if p.version == (3, 3) {
                (mul("kwargs ", kw)?, mul("pos_arg ", pos)?)
            } else {
                (mul("pos_arg ", pos)?, mul("kwargs ", kw)?)
            };
            fmt(P3_1239, &[&x, &y, &mul("annotate_pair ", annotate)?, opname])
        };
        p.add_unique_rule(&rule, opname, a.clone(), customize)?;
    }
    if p.version >= (3, 4) {
        let load_op = if !is_pypy { "LOAD_STR" } else { "LOAD_CONST" };
        let rule = if gt(annotate, &int(0))? {
            fmt(P3_1256, &[&mul("pos_arg ", pos)?, kwargs_str, &mul("annotate_arg ", annotate)?, load_op, opname])
        } else {
            fmt(P3_1266, &[&mul("pos_arg ", pos)?, kwargs_str, load_op, opname])
        };
        p.add_unique_rule(&rule, opname, a.clone(), customize)?;
    }
    if eq(kw, &int(0)) {
        let rule = fmt(P3_1276, &[&mul("pos_arg ", pos)?, opname]);
        p.add_unique_rule(&rule, opname, a.clone(), customize)?;
    }
    if p.version < (3, 4) {
        let rule = fmt(P3_1283, &[&mul("expr ", pos)?, opname]);
        p.add_unique_rule(&rule, opname, a.clone(), customize)?;
    }
    Ok(())
}

/// The `MAKE_FUNCTION` branch of `Python3Parser.customize_grammar_rules`; `true` for its
/// `continue`.
fn make_function3(
    p: &mut PythonParser,
    opname: &str,
    i: usize,
    token: &Node,
    tokens: &[Node],
    customize: &mut Customize,
    has_get_iter_call_function1: bool,
) -> Result<bool> {
    let a = attr(token)?;
    let is_pypy = p.is_pypy;
    if p.version >= (3, 6) {
        let items = unpack(&a, 4)?;
        let (pos, kw, annotate, closure) = (&items[0], &items[1], &items[2], &items[3]);
        let stack_count = plus(&plus(pos, kw)?, annotate)?;
        if closure.truthy() {
            let rule = if pos.truthy() {
                fmt(P3_1299, &[&mul("expr ", &stack_count)?, &mul("load_closure ", closure)?, "BUILD_TUPLE_1 LOAD_LAMBDA LOAD_STR ", opname])
            } else {
                fmt(P3_1306, &[&mul("load_closure ", closure)?, "LOAD_LAMBDA LOAD_STR ", opname])
            };
            p.add_unique_rule(&rule, opname, a.clone(), customize)?;
        } else {
            let rule = fmt(P3_1314, &[&mul("expr ", &stack_count)?, opname]);
            p.add_unique_rule(&rule, opname, a.clone(), customize)?;
        }
        let rule = fmt(P3_1320, &[&mul("expr ", &stack_count)?, &mul("load_closure ", closure)?, "LOAD_CODE LOAD_STR ", opname]);
        p.add_unique_rule(&rule, opname, a.clone(), customize)?;
        if has_get_iter_call_function1 {
            let rule_pat = fmt(P3_1330, &[&mul("pos_arg ", pos)?, opname]);
            p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
            let rule_pat = fmt(P3_1338, &[&mul("pos_arg ", pos)?, opname]);
            p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
            if is_pypy || (i >= 2 && tokens[i - 2].is("LOAD_LISTCOMP")) {
                if p.version >= (3, 6) {
                    let rule_pat = fmt(P3_1353, &[opname]);
                    p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
                }
                let rule_pat = fmt(P3_1360, &[&mul("expr ", pos)?, opname]);
                p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
            }
        }
        if is_pypy || (i >= 2 && tokens[i - 2].is("LOAD_LAMBDA")) {
            let rule_pat = fmt(P3_1369, &[&mul("pos_arg ", pos)?, &mul("kwarg ", kw)?, opname]);
            p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
        }
        return Ok(true);
    }
    let items = unpack(&a, 3)?;
    let (pos, kw, annotate) = (&items[0], &items[1], &items[2]);
    let j = if p.version < (3, 3) { 1 } else { 2 };
    if has_get_iter_call_function1 {
        let rule_pat = fmt(P3_1391, &[&mul("pos_arg ", pos)?, opname]);
        p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
        if is_pypy || (i >= j && tokens[i - j].is("LOAD_LISTCOMP")) {
            let rule_pat = fmt(P3_1404, &[&mul("expr ", pos)?, opname]);
            p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
        }
    }
    if is_pypy || (i >= j && tokens[i - j].is("LOAD_LAMBDA")) {
        let rule_pat = fmt(P3_1414, &[&mul("pos_arg ", pos)?, &mul("kwarg ", kw)?, opname]);
        p.add_make_function_rule3(&rule_pat, opname, a.clone(), customize)?;
    }
    let kwargs = if eq(kw, &int(0)) {
        p.add_unique_rule(P3_1423, opname, a.clone(), customize)?;
        "no_kwargs"
    } else {
        "kwargs"
    };
    let rule = if p.version < (3, 3) {
        let r = fmt(P3_1429, &[kwargs, &mul("pos_arg ", pos)?, "LOAD_CODE ", opname]);
        p.add_unique_rule(&r, opname, a.clone(), customize)?;
        fmt(P3_1436, &[&mul("pos_arg ", pos)?, "LOAD_CODE ", opname])
    } else if p.version == (3, 3) {
        fmt(P3_1443, &[kwargs, &mul("pos_arg ", pos)?, "LOAD_CODE LOAD_STR ", opname])
    } else {
        fmt(P3_1459, &[&mul("pos_arg ", pos)?, kwargs, "LOAD_CODE LOAD_STR ", opname])
    };
    p.add_unique_rule(&rule, opname, a.clone(), customize)?;
    if opname.starts_with("MAKE_FUNCTION") && opname["MAKE_FUNCTION".len()..].contains("_A") {
        let rule = if p.version >= (3, 3) {
            let (x, y) = if p.version == (3, 3) {
                (mul("kwargs ", kw)?, mul("pos_arg ", pos)?)
            } else {
                (mul("pos_arg ", pos)?, mul("kwargs ", kw)?)
            };
            fmt(P3_1506, &[&x, &y, &mul("annotate_arg ", annotate)?, opname])
        } else {
            let r = fmt(P3_1516, &[&mul("kwargs ", kw)?, &mul("pos_arg ", pos)?, &mul("annotate_arg ", annotate)?, opname]);
            p.add_unique_rule(&r, opname, a.clone(), customize)?;
            fmt(P3_1526, &[&mul("kwargs ", kw)?, &mul("pos_arg ", pos)?, &mul("call ", annotate)?, opname])
        };
        p.add_rule(&rule)?;
    }
    Ok(false)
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
    fn ctx(&self, last: i64) -> Ctx<'_> {
        Ctx { lhs: self.lhs, n: self.n(), rhs: self.rhs, ast: self.ast, tokens: self.tokens, first: self.first, last }
    }
}

/// `reduce_is_invalid(rule, ast, tokens, first, last)` of the 3.0 to 3.6 classes.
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
    match p.class {
        Class::P36 => reduce36(p, &a),
        Class::P30 => reduce30(p, &a),
        _ => reduce3(p, &a),
    }
}

/// `SyntaxTree.last_child()` of uncompyle6.
fn last_child_u6(n: &Node) -> Result<Node> {
    if n.is_token() {
        return Err(Error::Value("AttributeError: 'Token' object has no attribute 'last_child'".into()));
    }
    let mut cur = n.clone();
    loop {
        match cur.get(-1) {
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

/// `Python3Parser.reduce_is_invalid`
fn reduce3(p: &PythonParser, a: &Args) -> Result<bool> {
    let n = a.n();
    let first = a.first;
    let mut last = a.last.min(n - 1);
    let Some(table) = &p.reduce_check_table else {
        return Err(Error::Value(format!(
            "AttributeError: '{}' object has no attribute 'reduce_check_table'",
            p.class_name
        )));
    };
    if let Some(chk) = table.get(&**a.lhs).copied() {
        if reduce::run(p, chk, &a.ctx(last))? {
            return Ok(true);
        }
    }
    let lhs: &str = a.lhs;
    if (lhs == "aug_assign1" || lhs == "aug_assign2") && child(&a.ast(0)?, 0)?.is("and") {
        return Ok(true);
    } else if lhs == "annotate_tuple" {
        return Ok(!matches!(attr(&a.t(first)?)?, Obj::Tuple(_)));
    } else if lhs == "kwarg" {
        let arg = attr(&a.t(first)?)?;
        if matches!(arg, Obj::Str(_)) {
            return Ok(false);
        }
        return Err(Error::Value("NameError: name 'unicode' is not defined".into()));
    } else if a.rule_is("ifstmt", &["testexpr", "_ifstmts_jump"]) {
        if p.version <= (3, 0) || a.t(last)?.is("RETURN_END_IF") {
            return Ok(false);
        }
        if reduce::ifstmt(p, &a.ctx(last))? {
            return Ok(true);
        }
        let condition_jump = last_child_u6(&a.ast(0)?)?;
        if condition_jump.kind().starts_with("POP_JUMP_IF") {
            let condition_jump2 = a.t((last - 1).min(n - 1))?;
            if condition_jump2.kind().starts_with("POP_JUMP_IF") && !node_eq(&condition_jump, &condition_jump2) {
                return Ok(eq(&attr(&condition_jump)?, &attr(&condition_jump2)?));
            }
            let tl = a.t(last)?;
            if tl.is("COME_FROM") && !eq(&int(off2int(&tl, true)?), &attr(&condition_jump)?) {
                return Ok(false);
            }
            return lt(&attr(&condition_jump)?, &int(off2int(&condition_jump2, true)?));
        }
        return Ok(false);
    } else if a.rule_is("ifstmt", &["testexpr", "\\e__ifstmts_jump"]) {
        return Ok(true);
    } else if lhs == "ifelsestmt" && &*py::at(a.rhs, 2)? == "jump_forward_else" {
        last = last.min(n - 1);
        if off2int(&a.t(last)?, true)? == -1 {
            last -= 1;
        }
        let jump_forward_else = a.ast(2)?;
        let target = attr(&child(&jump_forward_else, 0)?)?;
        return Ok(le(&int(off2int(&a.t(first)?, true)?), &target)? && lt(&target, &int(off2int(&a.t(last)?, true)?))?);
    } else if lhs == "while1stmt" {
        if reduce::while1stmt(p, &a.ctx(last))? {
            return Ok(true);
        }
        if p.version == (3, 0) {
            return Ok(false);
        }
        if 0 <= last && last < n && is_in(&a.t(last)?, &["COME_FROM_LOOP", "JUMP_BACK"]) {
            last += 1;
        }
        while last < n && py::offset_is_str(&a.t(last)?)? {
            last += 1;
        }
        if last < n {
            let offset = py::offset(&a.t(last)?)?;
            if !a.t(first)?.is("SETUP_LOOP") {
                return Err(assertion(""));
            }
            if !eq(&offset, &attr(&a.t(first)?)?) {
                return Ok(true);
            }
        }
        return Ok(false);
    } else if lhs == "while1elsestmt" {
        if last == n {
            last -= 1;
        }
        if a.t(last)?.is("COME_FROM_LOOP") {
            last -= 1;
        } else if a.t(last - 1)?.is("COME_FROM_LOOP") {
            last -= 2;
        }
        if is_in(&a.t(last)?, &["JUMP_BACK", "CONTINUE"]) {
            return Ok(true);
        }
        last += 1;
        while last < n && py::offset_is_str(&a.t(last)?)? {
            last += 1;
        }
        if last == n {
            return Ok(false);
        }
        return Ok(p.version < (3, 8) && gt(&attr(&a.t(first)?)?, &py::offset(&a.t(last)?)?)?);
    } else if a.rule_is("ifelsestmt", &["testexpr", "c_stmts_opt", "jump_forward_else", "else_suite", "_come_froms"]) {
        let come_froms = a.ast(-1)?;
        if come_froms.is_tree() {
            return gt(&py::offset(&a.t(first)?)?, &attr(&child(&come_froms, -1)?)?);
        }
        return Ok(false);
    }
    Ok(false)
}

/// `Python30Parser.reduce_is_invalid`
fn reduce30(p: &PythonParser, a: &Args) -> Result<bool> {
    if reduce3(p, a)? {
        return Ok(true);
    }
    let lhs: &str = a.lhs;
    let (mut first, mut last) = (a.first, a.last);
    if !(["iflaststmtl", "ifstmt", "ifelsestmt", "ifelsestmtc"].contains(&lhs) && a.ast(0)?.is("testexpr")) {
        return Ok(false);
    }
    let testexpr = a.ast(0)?;
    let testfalse = child(&testexpr, 0)?;
    if !testfalse.is("testfalse") {
        return Ok(false);
    }
    let first_offset = |f: i64| -> Result<Obj> { py::offset(&a.t(f)?) };
    if lhs == "ifelsestmtc" && a.ast(2)?.is("jump_absolute_else") {
        let jump_absolute_else = a.ast(2)?;
        let come_from = child(&jump_absolute_else, 2)?;
        return Ok(come_from.is("COME_FROM") && lt(&attr(&come_from)?, &first_offset(first)?)?);
    } else if (lhs == "ifelsestmt" || lhs == "ifelsestmtc") && a.ast(2)?.is("jump_cf_pop") {
        let jump_cf_pop = a.ast(2)?;
        let come_froms = child(&jump_cf_pop, 0)?;
        for come_from in iter_node(&come_froms)? {
            if lt(&attr(&come_from)?, &first_offset(first)?)? {
                return Ok(true);
            }
        }
        let come_froms = child(&jump_cf_pop, 2)?;
        if come_froms.is("COME_FROM") {
            if lt(&attr(&come_froms)?, &first_offset(first)?)? {
                return Ok(true);
            }
        } else if come_froms.is("_come_froms") {
            for come_from in iter_node(&come_froms)? {
                if lt(&attr(&come_from)?, &first_offset(first)?)? {
                    return Ok(true);
                }
            }
        }
        return Ok(false);
    } else if child(&testfalse, 1)?.is("jmp_false") {
        let jmp_false = child(&testfalse, 1)?;
        if last == a.n() {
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
        let target = attr(&child(&jmp_false, 0)?)?;
        if lhs == "iflaststmtl" {
            return Ok(!le(&target, &py::offset(&a.t(last)?)?)?);
        }
        if gt(&py::offset(&a.t(first)?)?, &target)? {
            return Ok(true);
        }
        return Ok(gt(&target, &py::offset(&a.t(last)?)?)? && !a.t(last)?.is("JUMP_FORWARD"));
    }
    Ok(false)
}

/// `for x in node`: the children of a tree; iterating a token calls `__getitem__(0)`, which
/// raises `IndexError`, which ends the iteration at once.
fn iter_node(n: &Node) -> Result<Vec<Node>> {
    Ok(n.children())
}

/// `Python36Parser.reduce_is_invalid`
fn reduce36(p: &PythonParser, a: &Args) -> Result<bool> {
    if reduce3(p, a)? {
        return Ok(true);
    }
    let last = a.last;
    if &**a.lhs == "assign"
        && a.n() >= last + 1
        && a.t(last)?.is("LOAD_NAME")
        && a.t(last + 1)?.is("STORE_ANNOTATION")
        && eq(&py::pattr(&a.t(last - 1)?)?, &py::pattr(&a.t(last + 1)?)?)
    {
        return Ok(true);
    }
    if &**a.lhs == "call_kw" {
        let mut nt = a.ast(0)?;
        while !nt.is_token() {
            let c = child(&nt, 0)?;
            if c.is("call_kw") {
                return Ok(true);
            }
            nt = c;
        }
    }
    Ok(false)
}
