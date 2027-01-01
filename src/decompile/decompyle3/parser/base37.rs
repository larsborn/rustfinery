//! `parsers/p37/base.py`: `Python37BaseParser`, the grammar customization that both 3.7 and
//! 3.8 parsers start with (`customize_grammar_rules37`), the custom rules for calls and class
//! definitions, and `reduce_is_invalid` of the lambda parsers.

use std::rc::Rc;

use indexmap::IndexMap;

use crate::decompile::spark::Check;
use crate::decompile::tree::Node;
use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::py::{self, fmt, mul, muli};
use super::reduce_check::{self, Chk, Ctx};
use super::strings::*;
use super::{assertion, Customize, PythonParser, Variant};

/// The basenames of `customize_grammar_rules37`.
const BASENAMES37: &[&str] = &[
    "BEFORE", "BUILD", "CALL", "CONTINUE", "DELETE", "FORMAT", "GET", "JUMP", "LOAD", "LOOKUP", "MAKE", "RETURN", "RAISE",
    "SETUP", "UNPACK", "WITH",
];

/// `token.kind == kind`
fn kind_is(t: &Node, kind: &str) -> bool {
    t.is(kind)
}

/// `a, b, ... = value` for a tuple of `n` integers.
pub(crate) fn unpack(o: &Obj, n: usize) -> Result<Vec<Obj>> {
    let items = match o {
        Obj::Tuple(t) => t.to_vec(),
        Obj::List(l) => l.borrow().clone(),
        other => {
            return Err(Error::Type(format!("cannot unpack non-iterable {} object", other.type_name())));
        }
    };
    if items.len() < n {
        return Err(Error::Value(format!("not enough values to unpack (expected {}, got {})", n, items.len())));
    }
    if items.len() > n {
        return Err(Error::Value(format!("too many values to unpack (expected {})", n)));
    }
    Ok(items)
}

/// `x + y` of two small integers.
fn plus(a: &Obj, b: &Obj) -> Result<Obj> {
    match (py::index_int(a), py::index_int(b)) {
        (Some(x), Some(y)) => Ok(Obj::Int(x + y)),
        _ => Err(Error::Type(format!(
            "unsupported operand type(s) for +: '{}' and '{}'",
            a.type_name(),
            b.type_name()
        ))),
    }
}

impl PythonParser {
    /// `call_fn_name(token)`: `Python38FullCustom.call_fn_name` (an f-string) for the exec
    /// parser, `Python37BaseParser.call_fn_name` (`"%s_%i"`) for the lambda parser.
    pub fn call_fn_name(&self, token: &Node) -> Result<String> {
        let attr = py::attr(token)?;
        let kind = token.kind();
        if matches!(attr, Obj::None) {
            return Ok(format!("{}_0", kind));
        }
        match self.variant {
            Variant::Exec38 | Variant::Exec38Pypy => Ok(format!("{}_{}", kind, py::s(&attr))),
            _ => Ok(format!("{}_{}", kind, py::percent_d(&attr)?)),
        }
    }

    /// `add_make_function_rule(rule, opname, attr, customize)`
    pub fn add_make_function_rule(&mut self, rule: &str, opname: &str, attr: Obj, customize: &mut Customize) -> Result<()> {
        let new_rule = fmt(rule, &["LOAD_STR "]);
        self.add_unique_rule(&new_rule, opname, attr, customize)
    }

    /// `Python37BaseParser.custom_build_class_rule(opname, i, token, tokens, customize)`
    fn custom_build_class_rule(&mut self, opname: &str, i: usize, tokens: &[Node]) -> Result<()> {
        let n = tokens.len();
        let mut i = i;
        for k in i + 1..n {
            i = k;
            let kind = tokens[k].kind();
            if kind.starts_with("MAKE_FUNCTION") || kind.starts_with("MAKE_CLOSURE") {
                break;
            }
        }
        // `assert i < len(tokens)` always holds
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
        let call_function = call_fn_tok.kind();
        let count = py::add(&py::attr(&call_fn_tok)?, 1, "-")?;
        let rule = if call_function.starts_with("CALL_FUNCTION_KW") {
            self.add_rule(P37_BASE_113)?;
            fmt(P37_BASE_114, &[&mul("expr ", &count)?, &call_function])
        } else {
            let call_function = self.call_fn_name(&call_fn_tok)?;
            fmt(P37_BASE_120, &[&mul("expr ", &count)?, &call_function])
        };
        self.add_rule(&rule)
    }

    /// `Python37BaseParser.custom_classfunc_rule(opname, token, customize, next_token)`
    pub(crate) fn custom_classfunc_rule37(
        &mut self,
        opname: &str,
        token: &Node,
        customize: &mut Customize,
        next_token: &Node,
    ) -> Result<()> {
        let (args_pos, args_kw) = self.get_pos_kw(token)?;
        let nak = (opname.len() as i64 - "CALL_FUNCTION".len() as i64).div_euclid(3);
        let uniq_param = args_kw + args_pos;
        if self.seen_ops.contains("GET_AWAITABLE") && self.seen_ops.contains("YIELD_FROM") {
            let rule = format!(
                "{}{}{}{}{} GET_AWAITABLE LOAD_CONST YIELD_FROM",
                P37_BASE_1211,
                muli("expr ", args_pos),
                muli("kwarg ", args_kw),
                muli("expr ", nak),
                token.kind()
            );
            let kind = token.kind().to_string();
            self.add_unique_rule(&rule, &kind, Obj::int(uniq_param), customize)?;
            self.add_unique_rule(P37_BASE_1220, &kind, Obj::int(uniq_param), customize)?;
        }
        if opname.starts_with("CALL_FUNCTION_VAR") {
            let name = self.call_fn_name(token)?;
            token.set_kind(&name);
            let kw = if opname.ends_with("KW") { "expr " } else { "" };
            let rule =
                format!("{}{}{}{}{}", P37_BASE_1230, muli("expr ", args_pos), muli("kwarg ", args_kw), kw, token.kind());
            self.add_unique_rule(&rule, &name, Obj::int(args_pos), customize)?;
        } else {
            let name = self.call_fn_name(token)?;
            token.set_kind(&name);
            let rule = format!(
                "{}{}{}{}{}",
                P37_BASE_1247,
                muli("expr ", args_pos),
                muli("kwarg ", args_kw),
                muli("expr ", nak),
                token.kind()
            );
            self.add_unique_rule(&rule, &name, Obj::int(uniq_param), customize)?;
            if self.seen_ops.contains("LOAD_BUILD_CLASS")
                && next_token.is("CALL_FUNCTION")
                && py::eq(&py::attr(next_token)?, &Obj::int(1))
                && args_pos > 1
            {
                let rule = fmt(P37_BASE_1262, &[&muli("expr ", args_pos - 1), opname, &args_pos.to_string()]);
                self.add_unique_rule(&rule, &name, Obj::int(uniq_param), customize)?;
            }
        }
        Ok(())
    }
}

/// `Python37BaseParser.customize_grammar_rules37(tokens, customize)`
pub fn customize_grammar_rules37(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    let mut is_pypy = false;
    let mut custom_ops_processed: Vec<String> = vec!["BUILD_TUPLE_UNPACK_WITH_CALL".to_string()];
    p.seen_ops = tokens.iter().map(|t| t.kind().to_string()).collect();
    p.seen_op_basenames = p.seen_ops.iter().map(|o| py::base(o).to_string()).collect();

    if customize.contains_key("PyPy") {
        is_pypy = true;
        p.add_rule(P37_BASE_181)?;
    }
    let n = tokens.len();
    let mut has_get_iter_call_function1 = false;
    for i in 0..n {
        if tokens[i].is("GET_ITER") && (i as i64) < n as i64 - 2 && p.call_fn_name(&tokens[i + 1])? == "CALL_FUNCTION_1" {
            has_get_iter_call_function1 = true;
        }
    }
    let version = p.version;

    for i in 0..n {
        let token = tokens[i].clone();
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if !BASENAMES37.contains(&py::head(opname)) || custom_ops_processed.iter().any(|o| o == opname) {
            continue;
        }
        let opname_base = py::base(opname);
        let attr = || py::attr(&token);

        if opname == "LOAD_ASSERT" && customize.contains_key("PyPy") {
            p.add_unique_doc_rules(P37_BASE_218, customize)?;
        } else if opname == "BEFORE_ASYNC_WITH" {
            let mut rules_str = P37_BASE_224.to_string();
            rules_str.push_str(if version < (3, 8) { P37_BASE_231 } else { P37_BASE_280 });
            p.add_rule(&rules_str)?;
        } else if opname_base == "BUILD_CONST_KEY_MAP" {
            let kvlist_n = mul("expr ", &attr()?)?;
            let rule = fmt(P37_BASE_332, &[&kvlist_n, opname]);
            p.add_rule(&rule)?;
        } else if opname.starts_with("BUILD_LIST_UNPACK") {
            let v = attr()?;
            let rule = fmt(P37_BASE_343, &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
            p.add_rule(P37_BASE_345)?;
        } else if opname_base == "BUILD_MAP" || opname_base == "BUILD_MAP_UNPACK" {
            if opname == "BUILD_MAP_UNPACK" {
                p.add_rule(P37_BASE_352)?;
            } else if opname.starts_with("BUILD_MAP_UNPACK_WITH_CALL") {
                let v = attr()?;
                let rule = fmt(P37_BASE_361, &[&mul("expr ", &v)?, opname]);
                p.add_rule(&rule)?;
            }
            let mut kvlist_n = format!("kvlist_{}", py::s(&attr()?));
            let mut rule: Option<String> = None;
            if opname == "BUILD_MAP_n" {
                p.add_unique_rule(P37_BASE_368, "dict_comp_func", Obj::int(1), customize)?;
                kvlist_n = "kvlist_n".to_string();
                p.add_unique_rule(P37_BASE_374, "kvlist_n", Obj::int(0), customize)?;
                p.add_unique_rule(P37_BASE_376, "kvlist_n", Obj::int(1), customize)?;
                rule = Some(P37_BASE_378.to_string());
            }
            if !opname.starts_with("BUILD_MAP_WITH_CALL") {
                if opname.starts_with("BUILD_MAP_UNPACK") {
                    if p.seen_ops.contains("LOAD_DICTCOMP") {
                        let r = fmt(P37_BASE_392, &[&mul("dict_comp ", &attr()?)?, opname]);
                        p.add_rule(&r)?;
                    }
                    rule = Some(fmt(P37_BASE_401, &[&mul("expr ", &attr()?)?, opname]));
                } else {
                    let twice = plus(&attr()?, &attr()?)?;
                    let r = fmt(P37_BASE_409, &[&kvlist_n, &mul("expr ", &twice)?, opname]);
                    p.add_unique_rule(&r, opname, attr()?, customize)?;
                    rule = Some(fmt(P37_BASE_416, &[&kvlist_n]));
                }
            }
            let Some(rule) = rule else {
                return Err(Error::Value(
                    "UnboundLocalError: cannot access local variable 'rule' where it is not associated with a value".into(),
                ));
            };
            p.add_unique_rule(&rule, opname, attr()?, customize)?;
        } else if opname.starts_with("BUILD_MAP_UNPACK_WITH_CALL") {
            let v = attr()?;
            let rule = fmt(P37_BASE_426, &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
        } else if opname.starts_with("BUILD_TUPLE_UNPACK_WITH_CALL") {
            let v = py::small(&attr()?, "//")?;
            let rule = format!(
                "{}{}{}{}{}",
                P37_BASE_432,
                muli("expr1024 ", v.div_euclid(1024)),
                muli("expr32 ", v.div_euclid(32).rem_euclid(32)),
                muli("expr ", v.rem_euclid(32)),
                opname
            );
            p.add_rule(&rule)?;
            let rule = fmt(P37_BASE_439, &[&muli("expr ", v), opname]);
            p.add_rule(&rule)?;
        } else if ["BUILD_LIST", "BUILD_SET", "BUILD_TUPLE", "BUILD_TUPLE_UNPACK"].contains(&opname_base) {
            let size_obj = attr()?;
            let mut is_load_closure = false;
            if opname_base == "BUILD_TUPLE" {
                is_load_closure = true;
                let count = py::small(&size_obj, "range")?;
                for j in 0..count.max(0) {
                    if !kind_is(&py::tok(tokens, i as i64 - j - 1)?, "LOAD_CLOSURE") {
                        is_load_closure = false;
                        break;
                    }
                }
                if is_load_closure {
                    let rule = fmt(P37_BASE_460, &[&muli("LOAD_CLOSURE ", count), opname]);
                    p.add_unique_rule(&rule, opname, size_obj.clone(), customize)?;
                }
            }
            let size = py::small(&size_obj, "//")?;
            if !is_load_closure || size == 0 {
                let thousands = size.div_euclid(1024);
                let thirty32s = size.div_euclid(32).rem_euclid(32);
                if thirty32s > 0 {
                    let rule = fmt(P37_BASE_471, &[&" expr".repeat(32)]);
                    p.add_unique_rule(&rule, opname_base, size_obj.clone(), customize)?;
                }
                if thousands > 0 {
                    let rule = fmt(P37_BASE_478, &[&" expr32".repeat(32)]);
                    p.add_unique_rule(&rule, opname_base, size_obj.clone(), customize)?;
                }
                let collection = match opname_base.find('_') {
                    Some(k) => opname_base[k + 1..].to_lowercase(),
                    None => opname_base.to_lowercase(),
                };
                let rule = format!(
                    "{}{}{}{}{}",
                    fmt(P37_BASE_486, &[&collection]),
                    muli("expr1024 ", thousands),
                    muli("expr32 ", thirty32s),
                    muli("expr ", size.rem_euclid(32)),
                    opname
                );
                let first = fmt(P37_BASE_492, &[&collection]);
                p.add_unique_rules(&[&first, &rule], customize)?;
                continue;
            }
            continue;
        } else if opname_base == "BUILD_SLICE" {
            let a = attr()?;
            if py::eq(&a, &Obj::int(2)) {
                p.add_unique_rules(&[P37_BASE_499, P37_BASE_500], customize)?;
            } else {
                if !py::eq(&a, &Obj::int(3)) {
                    return Err(assertion(&format!("BUILD_SLICE value must be 2 or 3; is {}", py::s(&a))));
                }
                p.add_unique_rules(&[P37_BASE_510, P37_BASE_511], customize)?;
            }
        } else if opname.starts_with("BUILD_STRING") {
            let v = attr()?;
            let rules_str = fmt(P37_BASE_518, &[&mul("expr ", &v)?, &py::percent_d(&v)?]);
            p.add_unique_doc_rules(&rules_str, customize)?;
            if p.seen_ops.contains("FORMAT_VALUE_ATTR") {
                p.add_unique_doc_rules(P37_BASE_527, customize)?;
            }
        } else if ["CALL_FUNCTION", "CALL_FUNCTION_EX", "CALL_FUNCTION_EX_KW", "CALL_FUNCTION_VAR", "CALL_FUNCTION_VAR_KW"]
            .contains(&opname)
            || opname.starts_with("CALL_FUNCTION_KW")
        {
            if opname == "CALL_FUNCTION" && py::eq(&attr()?, &Obj::int(1)) {
                p.add_rule(P37_BASE_544)?;
            }
            let next = py::tok(tokens, i as i64 + 1)?;
            p.custom_classfunc_rule(opname, &token, customize, &next)?;
        } else if opname_base == "CALL_METHOD" {
            let rule = if opname == "CALL_METHOD_KW" {
                let args_kw = attr()?;
                p.add_unique_doc_rules(P37_BASE_561, customize)?;
                format!("{}{} pypy_kw_keys {}", P37_BASE_567, mul("expr ", &args_kw)?, opname)
            } else {
                let (args_pos, args_kw) = p.get_pos_kw(&token)?;
                let nak = (opname_base.len() as i64 - "CALL_METHOD".len() as i64).div_euclid(3);
                format!(
                    "{}{}{}{}{}",
                    P37_BASE_577,
                    muli("expr ", args_pos),
                    muli("kwarg ", args_kw),
                    muli("expr ", nak),
                    opname
                )
            };
            p.add_unique_rule(&rule, opname, attr()?, customize)?;
        } else if opname == "CONTINUE" {
            p.add_rule(P37_BASE_587)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "CONTINUE_LOOP" {
            p.add_rule(P37_BASE_590)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_ATTR" {
            p.add_rule(P37_BASE_593)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_DEREF" {
            p.add_rule(P37_BASE_597)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_SUBSCR" {
            p.add_rule(P37_BASE_606)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "FORMAT_VALUE" {
            p.add_unique_doc_rules(P37_BASE_615, customize)?;
        } else if opname == "FORMAT_VALUE_ATTR" {
            p.add_unique_doc_rules(P37_BASE_622, customize)?;
        } else if opname == "GET_AITER" {
            p.add_rule(P37_BASE_630)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "JUMP_IF_NOT_DEBUG" {
            p.add_rule(P37_BASE_639)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_BUILD_CLASS" {
            p.custom_build_class_rule(opname, i, tokens)?;
        } else if opname == "LOAD_CLASSDEREF" {
            p.add_rule(P37_BASE_659)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_CLASSNAME" {
            p.add_rule(P37_BASE_662)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_DICTCOMP" {
            if has_get_iter_call_function1 {
                p.add_make_function_rule(P37_BASE_667, opname, attr()?, customize)?;
            }
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_LISTCOMP" {
            p.add_unique_rule(P37_BASE_675, opname, attr()?, customize)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_NAME" {
            if py::eq(&attr()?, &Obj::str("__annotations__")) && p.seen_ops.contains("SETUP_ANNOTATIONS") {
                token.set_kind("LOAD_ANNOTATION");
                p.add_rule(P37_BASE_685)?;
            }
        } else if opname == "LOAD_SETCOMP" {
            if has_get_iter_call_function1 {
                p.add_rule(P37_BASE_696)?;
                p.add_make_function_rule(P37_BASE_698, opname, attr()?, customize)?;
            }
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOOKUP_METHOD" {
            p.add_rule(P37_BASE_707)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname.starts_with("MAKE_CLOSURE") {
            make_closure37(p, opname, i, &token, tokens, customize, is_pypy, has_get_iter_call_function1)?;
        } else if opname_base.starts_with("MAKE_FUNCTION") {
            let a = attr()?;
            let items = unpack(&a, 4)?;
            let args_pos = py::small(&items[0], "+")?;
            let args_kw = py::small(&items[1], "+")?;
            let annotate_args = py::small(&items[2], "+")?;
            let closure = &items[3];
            let stack_count = args_pos + args_kw + annotate_args;
            if closure.truthy() {
                let rule = if args_pos != 0 {
                    fmt(
                        P37_BASE_811,
                        &[&muli("expr ", stack_count), &mul("load_closure ", closure)?, "BUILD_TUPLE_1 LOAD_LAMBDA LOAD_STR ", opname],
                    )
                } else {
                    fmt(P37_BASE_821, &[&mul("load_closure ", closure)?, "LOAD_LAMBDA LOAD_STR ", opname])
                };
                p.add_unique_rule(&rule, opname, a.clone(), customize)?;
            } else {
                let rule = fmt(P37_BASE_831, &[&muli("expr ", stack_count), opname]);
                p.add_unique_rule(&rule, opname, a.clone(), customize)?;
            }
            let rule = fmt(
                P37_BASE_839,
                &[&muli("expr ", stack_count), &mul("load_closure ", closure)?, "LOAD_CODE LOAD_STR ", opname],
            );
            p.add_unique_rule(&rule, opname, a.clone(), customize)?;
            if has_get_iter_call_function1 {
                let rule_pat = fmt(P37_BASE_849, &[&muli("expr ", args_pos), opname]);
                p.add_make_function_rule(&rule_pat, opname, a.clone(), customize)?;
                let rule_pat = fmt(P37_BASE_853, &[&muli("expr ", args_pos), opname]);
                p.add_make_function_rule(&rule_pat, opname, a.clone(), customize)?;
                if is_pypy || (i >= 2 && tokens[i - 2].is("LOAD_LISTCOMP")) {
                    let rule_pat = fmt(P37_BASE_866, &[opname]);
                    p.add_make_function_rule(&rule_pat, opname, a.clone(), customize)?;
                    let rule_pat = fmt(P37_BASE_873, &[&muli("expr ", args_pos), opname]);
                    p.add_make_function_rule(&rule_pat, opname, a.clone(), customize)?;
                }
            }
            if is_pypy || (i >= 2 && tokens[i - 2].is("LOAD_LAMBDA")) {
                let rule_pat = fmt(P37_BASE_881, &[&muli("expr ", args_pos), &muli("kwarg ", args_kw), opname]);
                p.add_make_function_rule(&rule_pat, opname, a.clone(), customize)?;
            }
            continue;
        } else if opname == "RETURN_VALUE_LAMBDA" {
            p.add_rule(P37_BASE_946)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_0" {
            p.add_rule(P37_BASE_954)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_1" {
            p.add_rule(P37_BASE_964)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_2" {
            p.add_rule(P37_BASE_974)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "SETUP_EXCEPT" {
            p.add_rule(P37_BASE_985)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "WITH_CLEANUP_START" {
            p.add_rule(P37_BASE_1012)?;
        } else if opname == "SETUP_WITH" {
            let mut rules_str = P37_BASE_1019.to_string();
            rules_str.push_str(if version < (3, 8) { P37_BASE_1062 } else { P37_BASE_1068 });
            p.add_rule(&rules_str)?;
        } else if opname_base == "UNPACK_EX" {
            let items = unpack(&attr()?, 2)?;
            let count = plus(&plus(&items[0], &items[1])?, &Obj::int(1))?;
            let rule = format!("{}{}{}", P37_BASE_1109, opname, mul(" store", &count)?);
            p.add_rule(&rule)?;
        } else if opname_base == "UNPACK_SEQUENCE" {
            let rule = format!("{}{}{}", P37_BASE_1119, opname, mul(" store", &attr()?)?);
            p.add_rule(&rule)?;
        }
    }

    let mut table: IndexMap<&'static str, Chk> = IndexMap::new();
    for (k, v) in [
        ("ifstmts_jump", Chk::IfstmtsJump),
        ("and", Chk::And),
        ("and_cond", Chk::AndCond),
        ("and_not", Chk::AndNot),
        ("if_and_stmt", Chk::IfAndStmt),
        ("if_and_elsestmtc", Chk::IfAndElsestmt),
        ("ifelsestmt", Chk::Ifelsestmt),
        ("ifelsestmtc", Chk::Ifelsestmt),
        ("iflaststmt", Chk::Iflaststmt),
        ("iflaststmtc", Chk::Iflaststmt),
        ("if_not_stmtc", Chk::Ifstmt),
        ("ifstmt", Chk::Ifstmt),
        ("ifstmtc", Chk::Ifstmt),
        ("lastc_stmt", Chk::LastcStmt),
        ("list_if_not", Chk::ListIfNot),
        ("not_or", Chk::NotOr),
        ("or", Chk::Or37),
        ("or_cond", Chk::OrCond),
        ("testtrue", Chk::Testtrue),
        ("testfalsec", Chk::Testtrue),
        ("while1elsestmt", Chk::While1elsestmt),
        ("while1stmt", Chk::While1stmt),
        ("whilestmt", Chk::Whilestmt),
        ("c_tryelsestmt", Chk::CTryelsestmt),
        ("c_try_except", Chk::Tryexcept),
    ] {
        table.insert(k, v);
    }
    p.reduce_check_table = Some(table);

    for (k, v) in [
        ("and", Check::Ast),
        ("and_cond", Check::Ast),
        ("and_not", Check::Ast),
        ("annotate_tuple", Check::NoAst),
        ("aug_assign1", Check::Ast),
        ("aug_assign2", Check::Ast),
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
    ] {
        p.grammar.set_check(k, v);
    }
    Ok(())
}

/// The `MAKE_CLOSURE` branch of `customize_grammar_rules37` (Python before 3.6 only).
#[allow(clippy::too_many_arguments)]
fn make_closure37(
    p: &mut PythonParser,
    opname: &str,
    i: usize,
    token: &Node,
    tokens: &[Node],
    customize: &mut Customize,
    is_pypy: bool,
    has_get_iter_call_function1: bool,
) -> Result<()> {
    let attr = py::attr(token)?;
    if opname == "MAKE_CLOSURE_0" && p.seen_ops.contains("LOAD_DICTCOMP") {
        p.add_rule(P37_BASE_722)?;
    }
    let items = unpack(&attr, 3)?;
    let args_pos = py::small(&items[0], "*")?;
    let args_kw = py::small(&items[1], ">")?;
    let annotate_args = &items[2];
    let j = 2;
    let prev_is = |kind: &str| i >= j && tokens[i - j].is(kind);
    if is_pypy || prev_is("LOAD_LAMBDA") {
        let rule_pat = fmt(P37_BASE_734, &[&muli("expr ", args_pos), opname]);
        p.add_make_function_rule(&rule_pat, opname, attr.clone(), customize)?;
    }
    if has_get_iter_call_function1 {
        let rule_pat = fmt(P37_BASE_745, &[&muli("expr ", args_pos), opname]);
        p.add_make_function_rule(&rule_pat, opname, attr.clone(), customize)?;
        if is_pypy || prev_is("LOAD_LISTCOMP") {
            let rule_pat = fmt(P37_BASE_758, &[&muli("expr ", args_pos), opname]);
            p.add_make_function_rule(&rule_pat, opname, attr.clone(), customize)?;
        }
        if is_pypy || prev_is("LOAD_SETCOMP") {
            let rule_pat = fmt(P37_BASE_767, &[&muli("expr ", args_pos), opname]);
            p.add_make_function_rule(&rule_pat, opname, attr.clone(), customize)?;
        }
        if is_pypy || prev_is("LOAD_DICTCOMP") {
            let rule = fmt(P37_BASE_776, &[&muli("expr ", args_pos), opname]);
            p.add_unique_rule(&rule, opname, attr.clone(), customize)?;
        }
    }
    let kwargs_str = if args_kw > 0 { "kwargs " } else { "" };
    let rule = fmt(P37_BASE_789, &[&muli("expr ", args_pos), kwargs_str, &mul("expr ", annotate_args)?, opname]);
    p.add_unique_rule(&rule, opname, attr.clone(), customize)?;
    if args_kw == 0 {
        let rule = fmt(P37_BASE_799, &[&muli("expr ", args_pos), opname]);
        p.add_unique_rule(&rule, opname, attr.clone(), customize)?;
    }
    Ok(())
}

/// `Python37BaseParser.reduce_is_invalid(rule, ast, tokens, first, last)`
pub fn reduce_is_invalid(
    p: &mut PythonParser,
    lhs: &Rc<str>,
    rhs: &[Rc<str>],
    ast: Option<&[Node]>,
    tokens: &[Node],
    first: usize,
    last: usize,
) -> Result<bool> {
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
        "import_as37" => Ok(!matches!(py::pattr(&py::tok(tokens, first + 1)?)?, Obj::None)),
        "import_from_as37" => Ok(matches!(py::pattr(&py::tok(tokens, first + 1)?)?, Obj::None)),
        _ => Ok(false),
    }
}

/// `ast[i]` of the list of children that `reduce_ast` built; `None` for checks without a tree.
pub(crate) fn ast_at(ast: Option<&[Node]>, i: i64) -> Result<Node> {
    match ast {
        Some(a) => py::at(a, i),
        None => Err(Error::Type("'NoneType' object is not subscriptable".into())),
    }
}

/// The `import_from37` case of `reduce_is_invalid`.
pub(crate) fn import_from37(ast: Option<&[Node]>) -> Result<bool> {
    let importlist37 = ast_at(ast, 3)?;
    let alias37 = py::child(&importlist37, 0)?;
    if importlist37.is("importlist37") && alias37.is("alias37") {
        let store = py::child(&alias37, 1)?;
        if !store.is("store") {
            return Err(assertion(""));
        }
        let a = py::attr(&py::child(&alias37, 0)?)?;
        let b = py::attr(&py::child(&store, 0)?)?;
        return Ok(!py::eq(&a, &b));
    }
    Ok(false)
}

/// `fn = self.reduce_check_table.get(lhs)` and its call in `try`/`except Exception`, which turns
/// every exception of the check into a `ParserError` at `tokens[last]`.
pub(crate) fn run_table_check(
    p: &mut PythonParser,
    lhs: &Rc<str>,
    rhs: &[Rc<str>],
    ast: Option<&[Node]>,
    tokens: &[Node],
    first: i64,
    last: i64,
) -> Result<Option<bool>> {
    let Some(table) = &p.reduce_check_table else {
        return Err(Error::Value(format!(
            "AttributeError: '{}' object has no attribute 'reduce_check_table'",
            p.variant.class_name()
        )));
    };
    let Some(chk) = table.get(&**lhs).copied() else {
        return Ok(None);
    };
    let ctx = Ctx { lhs, n: tokens.len() as i64, rhs, ast, tokens, first, last };
    match reduce_check::run(p, chk, &ctx) {
        Ok(v) => Ok(Some(v)),
        Err(Error::NotImplemented(m)) => Err(Error::NotImplemented(m)),
        Err(_) => Err(p.check_failed(tokens, last)),
    }
}
