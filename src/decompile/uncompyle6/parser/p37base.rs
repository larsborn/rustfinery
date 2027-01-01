//! `parsers/parse37base.py`: `Python37BaseParser`, the grammar customization that the 3.7 and
//! 3.8 parsers start with, the custom rules for calls and class definitions, and its
//! `reduce_is_invalid`.

use std::rc::Rc;

use indexmap::IndexMap;

use crate::decompile::tree::Node;
use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::pyx::{self as py, fmt, mul, muli};
use super::reduce::{self, Chk, Ctx};
use super::strings::*;
use super::{assertion, Customize, PythonParser};

/// `customize_instruction_basenames` of `Python37BaseParser.customize_grammar_rules`
const BASENAMES: &[&str] = &[
    "BEFORE", "BUILD", "CALL", "CONTINUE", "DELETE", "FORMAT", "GET", "JUMP", "LOAD", "LOOKUP", "MAKE", "RETURN", "RAISE",
    "SETUP", "UNPACK", "WITH",
];

/// `a, b, ... = value` for a sequence of `n` values.
pub(crate) fn unpack(o: &Obj, n: usize) -> Result<Vec<Obj>> {
    let items = match o {
        Obj::Tuple(t) => t.to_vec(),
        Obj::List(l) => l.borrow().clone(),
        Obj::Str(_) | Obj::Unicode2(_) => {
            o.str_data().unwrap_or_default().chars().map(|c| Obj::str(&c.to_string())).collect()
        }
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

/// `a + b` of two values (integers or booleans; other types raise).
pub(crate) fn plus(a: &Obj, b: &Obj) -> Result<Obj> {
    match (py::index_int(a), py::index_int(b)) {
        (Some(x), Some(y)) => Ok(Obj::Int(x + y)),
        _ => {
            if let (Some(x), Some(y)) = (a.str_data(), b.str_data()) {
                if matches!(a, Obj::Str(_)) && matches!(b, Obj::Str(_)) {
                    return Ok(Obj::str(&(x + &y)));
                }
            }
            Err(Error::Type(format!(
                "unsupported operand type(s) for +: '{}' and '{}'",
                a.type_name(),
                b.type_name()
            )))
        }
    }
}

impl PythonParser {
    /// `Python37BaseParser.call_fn_name(token)`: `"%s_%i" % (token.kind, token.attr)`.
    pub fn call_fn_name37(&self, token: &Node) -> Result<String> {
        let attr = py::attr(token)?;
        let kind = token.kind();
        if matches!(attr, Obj::None) {
            return Ok(format!("{}_0", kind));
        }
        Ok(format!("{}_{}", kind, py::percent_d(&attr)?))
    }

    /// `add_make_function_rule(rule, opname, attr, customize)`: `rule % "LOAD_STR "`.
    pub fn add_make_function_rule37(&mut self, rule: &str, opname: &str, attr: Obj, customize: &mut Customize) -> Result<()> {
        let new_rule = fmt(rule, &["LOAD_STR "]);
        self.add_unique_rule(&new_rule, opname, attr, customize)
    }

    /// `Python37BaseParser.custom_build_class_rule(opname, i, token, tokens, customize)`
    fn custom_build_class_rule37(&mut self, opname: &str, i: usize, tokens: &[Node]) -> Result<()> {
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
        let call_function = call_fn_tok.kind();
        let count = py::add(&py::attr(&call_fn_tok)?, 1, "-")?;
        let rule = if call_function.starts_with("CALL_FUNCTION_KW") {
            self.add_rule(P37BASE_89)?;
            fmt(P37BASE_90, &[&mul("expr ", &count)?, &call_function])
        } else {
            let call_function = self.call_fn_name37(&call_fn_tok)?;
            fmt(P37BASE_96, &[&mul("expr ", &count)?, &call_function])
        };
        self.add_rule(&rule)
    }

    /// `Python37BaseParser.custom_classfunc_rule(opname, token, customize, next_token)`
    pub(crate) fn custom_classfunc_rule37base(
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
                P37BASE_1195,
                muli("pos_arg ", args_pos),
                muli("kwarg ", args_kw),
                muli("expr ", nak),
                token.kind()
            );
            let kind = token.kind().to_string();
            self.add_unique_rule(&rule, &kind, Obj::int(uniq_param), customize)?;
            self.add_unique_rule(P37BASE_1204, &kind, Obj::int(uniq_param), customize)?;
        }
        if opname.starts_with("CALL_FUNCTION_VAR") {
            let name = self.call_fn_name37(token)?;
            token.set_kind(&name);
            let kw = if opname.ends_with("KW") { "expr " } else { "" };
            let rule = format!("{}{}{}{}{}", P37BASE_1214, muli("pos_arg ", args_pos), muli("kwarg ", args_kw), kw, name);
            self.add_unique_rule(&rule, &name, Obj::int(args_pos), customize)?;
        } else {
            let name = self.call_fn_name37(token)?;
            token.set_kind(&name);
            let rule = format!(
                "{}{}{}{}{}",
                P37BASE_1231,
                muli("pos_arg ", args_pos),
                muli("kwarg ", args_kw),
                muli("expr ", nak),
                name
            );
            self.add_unique_rule(&rule, &name, Obj::int(uniq_param), customize)?;
            if self.seen_ops.contains("LOAD_BUILD_CLASS")
                && next_token.is("CALL_FUNCTION")
                && py::eq(&py::attr(next_token)?, &Obj::int(1))
                && args_pos > 1
            {
                let rule = fmt(P37BASE_1246, &[&muli("expr ", args_pos - 1), opname, &args_pos.to_string()]);
                self.add_unique_rule(&rule, &name, Obj::int(uniq_param), customize)?;
            }
        }
        Ok(())
    }
}

/// `Python37BaseParser.customize_grammar_rules(tokens, customize)`
pub fn customize37base(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    let mut is_pypy = false;
    let mut custom_ops_processed: Vec<String> = vec!["BUILD_TUPLE_UNPACK_WITH_CALL".to_string()];
    p.seen_ops = tokens.iter().map(|t| t.kind().to_string()).collect();
    p.seen_op_basenames = p.seen_ops.iter().map(|o| py::base(o).to_string()).collect();

    if customize.contains_key("PyPy") {
        is_pypy = true;
        p.add_rule(P37BASE_157)?;
    }
    let n = tokens.len();
    let mut has_get_iter_call_function1 = false;
    for i in 0..n {
        if tokens[i].is("GET_ITER") && (i as i64) < n as i64 - 2 && p.call_fn_name37(&tokens[i + 1])? == "CALL_FUNCTION_1" {
            has_get_iter_call_function1 = true;
        }
    }
    let version = p.version;

    for i in 0..n {
        let token = tokens[i].clone();
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        if !BASENAMES.contains(&py::head(opname)) || custom_ops_processed.iter().any(|o| o == opname) {
            continue;
        }
        let opname_base = py::base(opname);
        let attr = || py::attr(&token);

        if opname == "LOAD_ASSERT" && customize.contains_key("PyPy") {
            p.add_unique_doc_rules(P37BASE_200, customize)?;
        } else if opname == "BEFORE_ASYNC_WITH" {
            let mut rules_str = P37BASE_206.to_string();
            rules_str.push_str(if version < (3, 8) { P37BASE_212 } else { P37BASE_261 });
            p.add_rule(&rules_str)?;
        } else if ["BUILD_CONST_LIST", "BUILD_CONST_DICT", "BUILD_CONST_SET"].contains(&opname) {
            // f-strings in Python
            let rule = if opname == "BUILD_CONST_DICT" {
                format!(
                    "\n                            add_consts          ::= ADD_VALUE*\n                            const_list          ::= COLLECTION_START add_consts {}\n                            dict                ::= const_list\n                            expr                ::= dict\n                        ",
                    opname
                )
            } else {
                format!(
                    "\n                            add_consts          ::= ADD_VALUE*\n                            const_list          ::= COLLECTION_START add_consts {}\n                            expr                ::= const_list\n                        ",
                    opname
                )
            };
            p.add_rule(&rule)?;
        } else if opname_base == "BUILD_CONST_KEY_MAP" {
            let kvlist_n = mul("expr ", &attr()?)?;
            let rule = fmt(P37BASE_339, &[&kvlist_n, opname]);
            p.add_rule(&rule)?;
        } else if opname.starts_with("BUILD_LIST_UNPACK") {
            let v = attr()?;
            let rule = fmt(P37BASE_344, &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
            p.add_rule(P37BASE_346)?;
        } else if opname_base == "BUILD_MAP" || opname_base == "BUILD_MAP_UNPACK" {
            if opname == "BUILD_MAP_UNPACK" {
                p.add_rule(P37BASE_352)?;
            } else if opname.starts_with("BUILD_MAP_UNPACK_WITH_CALL") {
                let v = attr()?;
                let rule = fmt(P37BASE_361, &[&mul("expr ", &v)?, opname]);
                p.add_rule(&rule)?;
            }
            let mut kvlist_n = py::pct_s("kvlist_%s", &attr()?)?;
            let mut rule: Option<String> = None;
            if opname == "BUILD_MAP_n" {
                p.add_unique_rule(P37BASE_368, "dict_comp_func", Obj::int(1), customize)?;
                kvlist_n = "kvlist_n".to_string();
                p.add_unique_rule(P37BASE_374, "kvlist_n", Obj::int(0), customize)?;
                p.add_unique_rule(P37BASE_376, "kvlist_n", Obj::int(1), customize)?;
                rule = Some(P37BASE_378.to_string());
            }
            if !opname.starts_with("BUILD_MAP_WITH_CALL") {
                if opname.starts_with("BUILD_MAP_UNPACK") {
                    if p.seen_ops.contains("LOAD_DICTCOMP") {
                        let r = fmt(P37BASE_389, &[&mul("dict_comp ", &attr()?)?, opname]);
                        p.add_rule(&r)?;
                    }
                    rule = Some(fmt(P37BASE_391, &[&mul("expr ", &attr()?)?, opname]));
                } else {
                    let twice = py::times(&attr()?, 2)?;
                    let r = fmt(P37BASE_399, &[&kvlist_n, &mul("expr ", &twice)?, opname]);
                    p.add_unique_rule(&r, opname, attr()?, customize)?;
                    rule = Some(fmt(P37BASE_405, &[&kvlist_n]));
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
            let rule = fmt(P37BASE_410, &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
        } else if opname.starts_with("BUILD_TUPLE_UNPACK_WITH_CALL") {
            let v = attr()?;
            let rule = format!(
                "{}{}{}{}{}",
                P37BASE_416,
                muli("expr1024 ", py::floordiv_mod(&v, 1024, "//")?),
                muli("expr32 ", py::floordiv_mod(&v, 32, "//")?.rem_euclid(32)),
                muli("expr ", py::floordiv_mod(&v, 32, "%")?),
                opname
            );
            p.add_rule(&rule)?;
            let rule = fmt(P37BASE_423, &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
        } else if ["BUILD_LIST", "BUILD_SET", "BUILD_TUPLE", "BUILD_TUPLE_UNPACK"].contains(&opname_base) {
            let collection_size = attr()?;
            let mut is_load_closure = false;
            if opname_base == "BUILD_TUPLE" {
                is_load_closure = true;
                let count = py::range_arg(&collection_size)?;
                for j in 0..count.max(0) {
                    if !py::tok(tokens, i as i64 - j - 1)?.is("LOAD_CLOSURE") {
                        is_load_closure = false;
                        break;
                    }
                }
                if is_load_closure {
                    let rule = fmt(P37BASE_444, &[&muli("LOAD_CLOSURE ", count), opname]);
                    p.add_unique_rule(&rule, opname, attr()?, customize)?;
                }
            }
            if !is_load_closure || py::eq(&collection_size, &Obj::int(0)) {
                build_collection(p, opname, opname_base, &collection_size, P37BASE_455, P37BASE_462, customize)?;
            }
            continue;
        } else if opname_base == "BUILD_SLICE" {
            let a = attr()?;
            if py::eq(&a, &Obj::int(2)) {
                p.add_unique_rules(&[P37BASE_483, P37BASE_484], customize)?;
            } else {
                if !py::eq(&a, &Obj::int(3)) {
                    return Err(assertion(&py::pct_s("BUILD_SLICE value must be 2 or 3; is %s", &a)?));
                }
                p.add_unique_rules(&[P37BASE_494, P37BASE_495], customize)?;
            }
        } else if opname.starts_with("BUILD_STRING") {
            let v = attr()?;
            let rules_str = fmt(P37BASE_502, &[&mul("expr ", &v)?, &py::percent_d(&v)?]);
            p.add_unique_doc_rules(&rules_str, customize)?;
            if p.seen_ops.contains("FORMAT_VALUE_ATTR") {
                p.add_unique_doc_rules(P37BASE_511, customize)?;
            }
        } else if ["CALL_FUNCTION", "CALL_FUNCTION_EX", "CALL_FUNCTION_EX_KW", "CALL_FUNCTION_VAR", "CALL_FUNCTION_VAR_KW"]
            .contains(&opname)
            || opname.starts_with("CALL_FUNCTION_KW")
        {
            if opname == "CALL_FUNCTION" && py::eq(&attr()?, &Obj::int(1)) {
                p.add_rule(P37BASE_527)?;
            }
            let next = py::tok(tokens, i as i64 + 1)?;
            super::p38::custom_classfunc_rule37(p, opname, &token, customize, &next)?;
        } else if opname_base == "CALL_METHOD" {
            let (args_pos, args_kw) = p.get_pos_kw(&token)?;
            let rule = if opname == "CALL_METHOD_KW" {
                let args_kw = attr()?;
                p.add_unique_doc_rules(P37BASE_546, customize)?;
                format!("{}{} pypy_kw_keys {}", P37BASE_552, mul("expr ", &args_kw)?, opname)
            } else {
                let _ = (args_pos, args_kw);
                let (args_pos, args_kw) = p.get_pos_kw(&token)?;
                let nak = (opname_base.len() as i64 - "CALL_METHOD".len() as i64).div_euclid(3);
                format!(
                    "{}{}{}{}{}",
                    P37BASE_562,
                    muli("pos_arg ", args_pos),
                    muli("kwarg ", args_kw),
                    muli("expr ", nak),
                    opname
                )
            };
            p.add_unique_rule(&rule, opname, attr()?, customize)?;
        } else if opname == "CONTINUE" {
            p.add_rule(P37BASE_572)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "CONTINUE_LOOP" {
            p.add_rule(P37BASE_575)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_ATTR" {
            p.add_rule(P37BASE_578)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_DEREF" {
            p.add_rule(P37BASE_582)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "DELETE_SUBSCR" {
            p.add_rule(P37BASE_591)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "FORMAT_VALUE" {
            p.add_unique_doc_rules(P37BASE_600, customize)?;
        } else if opname == "GET_ANEXT" {
            p.add_rule(P37BASE_608)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "FORMAT_VALUE_ATTR" {
            p.add_unique_doc_rules(P37BASE_622, customize)?;
        } else if opname == "GET_ITER" {
            p.add_rule(P37BASE_630)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "GET_AITER" {
            p.add_rule(P37BASE_639)?;
        } else if opname == "JUMP_IF_NOT_DEBUG" {
            p.add_rule(P37BASE_676)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_BUILD_CLASS" {
            p.custom_build_class_rule37(opname, i, tokens)?;
        } else if opname == "LOAD_CLASSDEREF" {
            p.add_rule(P37BASE_696)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_CLASSNAME" {
            p.add_rule(P37BASE_699)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_DICTCOMP" {
            if has_get_iter_call_function1 {
                p.add_make_function_rule37(P37BASE_704, opname, attr()?, customize)?;
            }
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_ATTR" {
            p.add_rule(P37BASE_712)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_LISTCOMP" {
            p.add_unique_rule(P37BASE_721, opname, attr()?, customize)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_NAME" {
            if py::eq(&attr()?, &Obj::str("__annotations__")) && p.seen_ops.contains("SETUP_ANNOTATIONS") {
                token.set_kind("LOAD_ANNOTATION");
                p.add_rule(P37BASE_731)?;
            }
        } else if opname == "LOAD_SETCOMP" {
            if has_get_iter_call_function1 {
                p.add_rule(P37BASE_742)?;
                p.add_make_function_rule37(P37BASE_744, opname, attr()?, customize)?;
            }
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOOKUP_METHOD" {
            p.add_rule(P37BASE_753)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname.starts_with("MAKE_CLOSURE") {
            make_closure37(p, opname, i, &token, tokens, customize, is_pypy, has_get_iter_call_function1)?;
        } else if opname_base.starts_with("MAKE_FUNCTION") {
            let a = attr()?;
            let items = unpack(&a, 4)?;
            let (args_pos, args_kw, annotate_args, closure) = (&items[0], &items[1], &items[2], &items[3]);
            let stack_count = plus(&plus(args_pos, args_kw)?, annotate_args)?;
            if closure.truthy() {
                let rule = if args_pos.truthy() {
                    fmt(
                        P37BASE_854,
                        &[&mul("expr ", &stack_count)?, &mul("load_closure ", closure)?, "BUILD_TUPLE_1 LOAD_LAMBDA LOAD_STR ", opname],
                    )
                } else {
                    fmt(P37BASE_861, &[&mul("load_closure ", closure)?, "LOAD_LAMBDA LOAD_STR ", opname])
                };
                p.add_unique_rule(&rule, opname, a.clone(), customize)?;
            } else {
                let rule = fmt(P37BASE_869, &[&mul("expr ", &stack_count)?, opname]);
                p.add_unique_rule(&rule, opname, a.clone(), customize)?;
            }
            let rule = fmt(
                P37BASE_875,
                &[&mul("expr ", &stack_count)?, &mul("load_closure ", closure)?, "LOAD_CODE LOAD_STR ", opname],
            );
            p.add_unique_rule(&rule, opname, a.clone(), customize)?;
            if has_get_iter_call_function1 {
                let rule_pat = fmt(P37BASE_885, &[&mul("pos_arg ", args_pos)?, opname]);
                p.add_make_function_rule37(&rule_pat, opname, a.clone(), customize)?;
                let rule_pat = fmt(P37BASE_890, &[&mul("pos_arg ", args_pos)?, opname]);
                p.add_make_function_rule37(&rule_pat, opname, a.clone(), customize)?;
                if is_pypy || (i >= 2 && tokens[i - 2].is("LOAD_LISTCOMP")) {
                    let rule_pat = fmt(P37BASE_899, &[opname]);
                    p.add_make_function_rule37(&rule_pat, opname, a.clone(), customize)?;
                    let rule_pat = fmt(P37BASE_906, &[&mul("expr ", args_pos)?, opname]);
                    p.add_make_function_rule37(&rule_pat, opname, a.clone(), customize)?;
                }
            }
            if is_pypy || (i >= 2 && tokens[i - 2].is("LOAD_LAMBDA")) {
                let rule_pat = fmt(P37BASE_914, &[&mul("pos_arg ", args_pos)?, &mul("kwarg ", args_kw)?, opname]);
                p.add_make_function_rule37(&rule_pat, opname, a.clone(), customize)?;
            }
            continue;
        } else if opname == "MAKE_FUNCTION_CLOSURE" {
            // unreachable: MAKE_FUNCTION_CLOSURE has the base MAKE_FUNCTION
            if p.seen_ops.contains("LOAD_DICTCOMP") {
                p.add_rule(P37BASE_974)?;
            } else if p.seen_ops.contains("LOAD_SETCOMP") {
                p.add_rule(P37BASE_981)?;
            }
        } else if opname == "RETURN_VALUE_LAMBDA" {
            p.add_rule(P37BASE_990)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_0" {
            p.add_rule(P37BASE_998)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_1" {
            p.add_rule(P37BASE_1007)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "RAISE_VARARGS_2" {
            p.add_rule(P37BASE_1016)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "SETUP_EXCEPT" {
            p.add_rule(P37BASE_1026)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "WITH_CLEANUP_START" {
            p.add_rule(P37BASE_1049)?;
        } else if opname == "SETUP_WITH" {
            let mut rules_str = P37BASE_1056.to_string();
            rules_str.push_str(if version < (3, 8) { P37BASE_1089 } else { P37BASE_1095 });
            p.add_rule(&rules_str)?;
        } else if opname_base == "UNPACK_EX" {
            let items = unpack(&attr()?, 2)?;
            let count = plus(&plus(&items[0], &items[1])?, &Obj::int(1))?;
            let rule = format!("{}{}{}", P37BASE_1119, opname, mul(" store", &count)?);
            p.add_rule(&rule)?;
        } else if opname_base == "UNPACK_TUPLE" || opname_base == "UNPACK_SEQUENCE" {
            let rule = format!("{}{}{}", P37BASE_1124, opname, mul(" store", &attr()?)?);
            p.add_rule(&rule)?;
        } else if opname_base == "UNPACK_LIST" {
            let rule = format!("{}{}{}", P37BASE_1128, opname, mul(" store", &attr()?)?);
            p.add_rule(&rule)?;
            custom_ops_processed.push(opname.to_string());
        }
    }

    let mut table: IndexMap<&'static str, Chk> = IndexMap::new();
    for (k, v) in [
        ("_ifstmts_jump", Chk::IfstmtsJump),
        ("and", Chk::And),
        ("ifelsestmt", Chk::Ifelsestmt),
        ("ifelsestmtl", Chk::Ifelsestmt),
        ("iflaststmt", Chk::Iflaststmt),
        ("iflaststmtl", Chk::Iflaststmt),
        ("ifstmt", Chk::Ifstmt),
        ("ifstmtl", Chk::Ifstmt),
        ("or", Chk::Or),
        ("testtrue", Chk::Testtrue),
        ("testfalsel", Chk::Testtrue),
        ("while1elsestmt", Chk::While1elsestmt),
        ("while1stmt", Chk::While1stmt),
        ("try_elsestmtl38", Chk::Tryelsestmtl3),
    ] {
        table.insert(k, v);
    }
    p.reduce_check_table = Some(table);

    for (k, ast) in [
        ("and", true),
        ("annotate_tuple", false),
        ("aug_assign1", true),
        ("aug_assign2", true),
        ("while1stmt", false),
        ("while1elsestmt", false),
        ("_ifstmts_jump", true),
        ("import_as37", false),
        ("import_from_as37", false),
        ("ifelsestmt", true),
        ("ifelsestmtl", true),
        ("iflaststmt", true),
        ("iflaststmtl", true),
        ("ifstmt", true),
        ("ifstmtl", true),
        ("import_from37", true),
        ("or", true),
        ("testtrue", false),
        ("testfalsel", false),
    ] {
        p.check(k, ast);
    }
    Ok(())
}

/// The rules of a collection (`BUILD_LIST`, ...) with `expr32` and `expr1024` for long ones,
/// shared by the 3.7 base and the 3.8 customization.
pub(crate) fn build_collection(
    p: &mut PythonParser,
    opname: &str,
    opname_base: &str,
    build_count: &Obj,
    expr32_tpl: &str,
    expr1024_tpl: &str,
    customize: &mut Customize,
) -> Result<()> {
    let thousands = py::floordiv_mod(build_count, 1024, "//")?;
    let thirty32s = py::floordiv_mod(build_count, 32, "//")?.rem_euclid(32);
    if thirty32s > 0 {
        let rule = fmt(expr32_tpl, &[&" expr".repeat(32)]);
        p.add_unique_rule(&rule, opname_base, build_count.clone(), customize)?;
    }
    if thousands > 0 {
        let rule = fmt(expr1024_tpl, &[&" expr32".repeat(32)]);
        p.add_unique_rule(&rule, opname_base, build_count.clone(), customize)?;
    }
    let collection = match opname_base.find('_') {
        Some(k) => opname_base[k + 1..].to_lowercase(),
        None => opname_base.to_lowercase(),
    };
    let rule = format!(
        "{} ::= {}{}{}{}",
        collection,
        muli("expr1024 ", thousands),
        muli("expr32 ", thirty32s),
        muli("expr ", py::floordiv_mod(build_count, 32, "%")?),
        opname
    );
    let first = format!("expr ::= {}", collection);
    p.add_unique_rules(&[&first, &rule], customize)
}

/// The `MAKE_CLOSURE` branch of `customize_grammar_rules` (Python before 3.6 only).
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
        p.add_rule(P37BASE_768)?;
    }
    let items = unpack(&attr, 3)?;
    let (args_pos, args_kw, annotate_args) = (&items[0], &items[1], &items[2]);
    let j = 2;
    let prev_is = |kind: &str| i >= j && tokens[i - j].is(kind);
    if is_pypy || prev_is("LOAD_LAMBDA") {
        let rule_pat = fmt(P37BASE_780, &[&mul("pos_arg ", args_pos)?, opname]);
        p.add_make_function_rule37(&rule_pat, opname, attr.clone(), customize)?;
    }
    if has_get_iter_call_function1 {
        let rule_pat = fmt(P37BASE_788, &[&mul("pos_arg ", args_pos)?, opname]);
        p.add_make_function_rule37(&rule_pat, opname, attr.clone(), customize)?;
        if is_pypy || prev_is("LOAD_LISTCOMP") {
            let rule_pat = fmt(P37BASE_801, &[&mul("pos_arg ", args_pos)?, opname]);
            p.add_make_function_rule37(&rule_pat, opname, attr.clone(), customize)?;
        }
        if is_pypy || prev_is("LOAD_SETCOMP") {
            let rule_pat = fmt(P37BASE_810, &[&mul("pos_arg ", args_pos)?, opname]);
            p.add_make_function_rule37(&rule_pat, opname, attr.clone(), customize)?;
        }
        if is_pypy || prev_is("LOAD_DICTCOMP") {
            let rule = fmt(P37BASE_819, &[&mul("pos_arg ", args_pos)?, opname]);
            p.add_unique_rule(&rule, opname, attr.clone(), customize)?;
        }
    }
    let kwargs_str = if py::gt(args_kw, &Obj::int(0))? { "kwargs " } else { "" };
    let rule = fmt(P37BASE_832, &[&mul("expr ", args_pos)?, kwargs_str, &mul("expr ", annotate_args)?, opname]);
    p.add_unique_rule(&rule, opname, attr.clone(), customize)?;
    if py::eq(args_kw, &Obj::int(0)) {
        let rule = fmt(P37BASE_842, &[&mul("pos_arg ", args_pos)?, opname]);
        p.add_unique_rule(&rule, opname, attr.clone(), customize)?;
    }
    Ok(())
}

/// `Python37BaseParser.reduce_is_invalid(rule, ast, tokens, first, last)`
pub fn reduce_is_invalid37base(
    p: &mut PythonParser,
    lhs: &Rc<str>,
    rhs: &[Rc<str>],
    ast: Option<&[Node]>,
    tokens: &[Node],
    first: i64,
    last: i64,
) -> Result<bool> {
    let n = tokens.len() as i64;
    let last = last.min(n - 1);
    let Some(table) = &p.reduce_check_table else {
        return Err(Error::Value(format!(
            "AttributeError: '{}' object has no attribute 'reduce_check_table'",
            p.class_name
        )));
    };
    if let Some(chk) = table.get(&**lhs).copied() {
        let ctx = Ctx { lhs, n, rhs, ast, tokens, first, last };
        return match reduce::run(p, chk, &ctx) {
            Ok(v) => Ok(v),
            Err(Error::NotImplemented(m)) => Err(Error::NotImplemented(m)),
            Err(_) => Err(p.check_failed(tokens, last)),
        };
    }
    let lhs: &str = lhs;
    let ast_at = |i: i64| -> Result<Node> {
        match ast {
            Some(a) => py::at(a, i),
            None => Err(Error::Type("'NoneType' object is not subscriptable".into())),
        }
    };
    if (lhs == "aug_assign1" || lhs == "aug_assign2") && py::child(&ast_at(0)?, 0)?.is("and") {
        return Ok(true);
    }
    match lhs {
        "annotate_tuple" => Ok(!matches!(py::attr(&py::tok(tokens, first)?)?, Obj::Tuple(_))),
        "import_from37" => {
            let importlist37 = ast_at(3)?;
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
        "import_as37" => Ok(!matches!(py::pattr(&py::tok(tokens, first + 1)?)?, Obj::None)),
        "import_from_as37" => Ok(matches!(py::pattr(&py::tok(tokens, first + 1)?)?, Obj::None)),
        _ => Ok(false),
    }
}
