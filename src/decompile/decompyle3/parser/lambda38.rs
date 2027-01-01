//! `parsers/p38/lambda_custom.py` (`Python38LambdaCustom`) and `parsers/p38/base.py`
//! (`Python38BaseParser.customize_grammar_rules38`): the grammar customization of the 3.8
//! lambda parser, which the exec parser runs first too.

use crate::decompile::spark::Check;
use crate::decompile::tree::Node;
use crate::error::Result;
use crate::pylib::obj::Obj;

use super::base37::{customize_grammar_rules37, unpack};
use super::py::{self, fmt, mul, muli};
use super::reduce_check::Chk;
use super::strings::*;
use super::{lt, Customize, PythonParser};

/// The basenames of `customize_grammar_rules_lambda38`.
const BASENAMES_LAMBDA38: &[&str] =
    &["BEFORE", "BUILD", "CALL", "DICT", "GET", "FORMAT", "LIST", "LOAD", "MAKE", "SETUP", "UNPACK"];

/// `Python38BaseParser.customize_grammar_rules38(tokens, customize)`
pub fn customize_grammar_rules38_base(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    customize_grammar_rules37(p, tokens, customize)?;
    for (k, v) in [
        ("break", Check::NoAst),
        ("for38", Check::NoAst),
        ("forelsestmt38", Check::Ast),
        ("pop_return", Check::NoAst),
        ("whileTruestmt38", Check::Ast),
        ("whilestmt38", Check::NoAst),
        ("try_elsestmtl38", Check::Ast),
    ] {
        p.grammar.set_check(k, v);
    }
    let table = p.reduce_check_table.get_or_insert_with(Default::default);
    table.insert("break", Chk::Break);
    table.insert("for38", Chk::For38);
    table.insert("forelsestmt38", Chk::Forelse38);
    table.insert("pop_return", Chk::PopReturn);
    table.insert("whilestmt38", Chk::Whilestmt38);
    table.insert("whileTruestmt38", Chk::WhileTruestmt38);
    Ok(())
}

impl PythonParser {
    /// `Python38LambdaCustom.custom_classfunc_rule(opname, token, customize, next_token)`
    pub(crate) fn custom_classfunc_rule_lambda38(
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
            self.add_unique_doc_rules(lt(self.is_pypy, "659", P38_LAMBDA_CUSTOM_659), customize)?;
            let rule = format!(
                "{}{}{}{}{} GET_AWAITABLE LOAD_CONST YIELD_FROM",
                lt(self.is_pypy, "666", P38_LAMBDA_CUSTOM_666),
                muli("expr ", args_pos),
                muli("kwarg ", args_kw),
                muli("expr ", nak),
                token.kind()
            );
            let kind = token.kind().to_string();
            self.add_unique_rule(&rule, &kind, Obj::int(uniq_param), customize)?;
            self.add_unique_rule(lt(self.is_pypy, "675", P38_LAMBDA_CUSTOM_675), &kind, Obj::int(uniq_param), customize)?;
        }
        if opname.starts_with("CALL_FUNCTION_KW") {
            self.add_rule(lt(self.is_pypy, "679", P38_LAMBDA_CUSTOM_679))?;
            let attr = py::attr(token)?;
            let values = mul("expr ", &attr)?;
            let rule = lt(self.is_pypy, "681", P38_LAMBDA_CUSTOM_681).replace("{values}", &values).replace("{opname}", opname);
            let kind = token.kind().to_string();
            self.add_unique_rule(&rule, &kind, attr, customize)?;
        } else if opname == "CALL_FUNCTION_EX_KW" {
            self.add_rule(lt(self.is_pypy, "688", P38_LAMBDA_CUSTOM_688))?;
            if self.seen_op_basenames.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                self.add_rule(lt(self.is_pypy, "698", P38_LAMBDA_CUSTOM_698))?;
            }
            if self.seen_op_basenames.contains("BUILD_TUPLE_UNPACK_WITH_CALL") {
                self.add_rule(lt(self.is_pypy, "707", P38_LAMBDA_CUSTOM_707))?;
                if self.seen_op_basenames.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                    self.add_rule(lt(self.is_pypy, "718", P38_LAMBDA_CUSTOM_718))?;
                }
            }
        } else if opname == "CALL_FUNCTION_EX" {
            self.add_rule(lt(self.is_pypy, "729", P38_LAMBDA_CUSTOM_729))?;
            if self.seen_ops.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                self.add_rule(lt(self.is_pypy, "738", P38_LAMBDA_CUSTOM_738))?;
            }
            if self.seen_ops.contains("BUILD_TUPLE_UNPACK_WITH_CALL") {
                // sic: `"""...%s...""" % "expr " * token.attr` repeats the whole text
                let text = fmt(lt(self.is_pypy, "747", P38_LAMBDA_CUSTOM_747), &["expr "]);
                self.add_rule(&mul(&text, &py::attr(token)?)?)?;
            }
            self.add_rule(lt(self.is_pypy, "762", P38_LAMBDA_CUSTOM_762))?;
        } else {
            self.custom_classfunc_rule37(opname, token, customize, next_token)?;
        }
        Ok(())
    }
}

/// `Python38LambdaCustom.customize_grammar_rules_lambda38(tokens, customize)`
pub fn customize_grammar_rules_lambda38(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    customize_grammar_rules38_base(p, tokens, customize)?;
    p.grammar.set_check("call_kw", Check::Ast);

    p.seen_ops = tokens.iter().map(|t| t.kind().to_string()).collect();
    p.seen_op_basenames = p.seen_ops.iter().map(|o| py::base(o).to_string()).collect();
    let mut custom_ops_processed: Vec<String> = vec!["DICT_MERGE".to_string()];

    if customize.contains_key("PyPy") {
        p.add_rule(lt(p.is_pypy, "82", P38_LAMBDA_CUSTOM_82))?;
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
        if !BASENAMES_LAMBDA38.contains(&py::head(opname)) || custom_ops_processed.iter().any(|o| o == opname) {
            continue;
        }
        let opname_base = py::base(opname);
        let attr = || py::attr(&token);

        if opname == "BEFORE_ASYNC_WITH" {
            p.add_rule(lt(p.is_pypy, "125", P38_LAMBDA_CUSTOM_125))?;
        } else if ["BUILD_CONST_LIST", "BUILD_CONST_DICT", "BUILD_CONST_SET"].contains(&opname) {
            let rule = if opname == "BUILD_CONST_DICT" {
                format!("{}{}{}", lt(p.is_pypy, "173", P38_LAMBDA_CUSTOM_173), opname, lt(p.is_pypy, "175", P38_LAMBDA_CUSTOM_175))
            } else {
                format!("{}{}{}", lt(p.is_pypy, "180", P38_LAMBDA_CUSTOM_180), opname, lt(p.is_pypy, "182", P38_LAMBDA_CUSTOM_182))
            };
            p.add_rule(&rule)?;
        } else if ["BUILD_LIST", "BUILD_SET", "BUILD_SET_UNPACK", "BUILD_TUPLE", "BUILD_TUPLE_UNPACK"].contains(&opname_base) {
            let mut v = attr()?;
            let mut is_load_closure = false;
            if opname_base == "BUILD_TUPLE" {
                is_load_closure = true;
                let count = py::small(&v, "range")?;
                for j in 0..count.max(0) {
                    if !py::tok(tokens, i as i64 - j - 1)?.is("LOAD_CLOSURE") {
                        is_load_closure = false;
                        break;
                    }
                }
                if is_load_closure {
                    let rule_str = fmt(lt(p.is_pypy, "205", P38_LAMBDA_CUSTOM_205), &[&muli("LOAD_CLOSURE ", count), opname]);
                    if p.is_pypy {
                        // p38pypy: `self.add_unique_rule(rule, opname, token.attr, customize)`
                        p.add_unique_rule(&rule_str, opname, attr()?, customize)?;
                    } else {
                        p.add_unique_doc_rules(&rule_str, customize)?;
                    }
                }
            } else if opname_base == "BUILD_LIST" {
                v = attr()?;
                if py::eq(&v, &Obj::int(0)) {
                    p.add_unique_doc_rules(lt(p.is_pypy, "214", P38_LAMBDA_CUSTOM_214), customize)?;
                }
            } else if opname == "BUILD_TUPLE_UNPACK_WITH_CALL" {
                p.add_rule(lt(p.is_pypy, "224", P38_LAMBDA_CUSTOM_224))?;
            }
            if !is_load_closure || py::eq(&v, &Obj::int(0)) {
                let build_count_obj = attr()?;
                let build_count = py::small(&build_count_obj, "//")?;
                let thousands = build_count.div_euclid(1024);
                let thirty32s = build_count.div_euclid(32).rem_euclid(32);
                if thirty32s > 0 {
                    let rule = fmt(lt(p.is_pypy, "240", P38_LAMBDA_CUSTOM_240), &[&" expr".repeat(32)]);
                    p.add_unique_rule(&rule, opname_base, build_count_obj.clone(), customize)?;
                }
                if thousands > 0 {
                    let rule = fmt(lt(p.is_pypy, "245", P38_LAMBDA_CUSTOM_245), &[&" expr32".repeat(32)]);
                    p.add_unique_rule(&rule, opname_base, build_count_obj.clone(), customize)?;
                }
                let collection = match opname_base.find('_') {
                    Some(k) => opname_base[k + 1..].to_lowercase(),
                    None => opname_base.to_lowercase(),
                };
                let rule = format!(
                    "{}{}{}{}{}",
                    fmt(lt(p.is_pypy, "253", P38_LAMBDA_CUSTOM_253), &[&collection]),
                    muli("expr1024 ", thousands),
                    muli("expr32 ", thirty32s),
                    muli("expr ", build_count.rem_euclid(32)),
                    opname
                );
                let first = fmt(lt(p.is_pypy, "259", P38_LAMBDA_CUSTOM_259), &[&collection]);
                p.add_unique_rules(&[&first, &rule], customize)?;
                continue;
            }
            continue;
        } else if opname.starts_with("BUILD_STRING") {
            let v = attr()?;
            let rules_str = fmt(lt(p.is_pypy, "265", P38_LAMBDA_CUSTOM_265), &[&mul("expr ", &v)?, &py::percent_d(&v)?]);
            p.add_unique_doc_rules(&rules_str, customize)?;
            if p.seen_ops.contains("FORMAT_VALUE_ATTR") {
                p.add_unique_doc_rules(lt(p.is_pypy, "274", P38_LAMBDA_CUSTOM_274), customize)?;
            }
        } else if opname.starts_with("BUILD_MAP_UNPACK_WITH_CALL") {
            let v = attr()?;
            let rule = fmt(lt(p.is_pypy, "281", P38_LAMBDA_CUSTOM_281), &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
        } else if opname.starts_with("BUILD_TUPLE_UNPACK_WITH_CALL") {
            let v = py::small(&attr()?, "//")?;
            let rule = format!(
                "{}{}{}{}{}",
                lt(p.is_pypy, "286", P38_LAMBDA_CUSTOM_286),
                muli("expr1024 ", v.div_euclid(1024)),
                muli("expr32 ", v.div_euclid(32).rem_euclid(32)),
                muli("expr ", v.rem_euclid(32)),
                opname
            );
            p.add_rule(&rule)?;
            let rule = fmt(lt(p.is_pypy, "293", P38_LAMBDA_CUSTOM_293), &[&muli("expr ", v), opname]);
            p.add_rule(&rule)?;
        } else if opname == "FORMAT_VALUE" {
            p.add_unique_doc_rules(lt(p.is_pypy, "297", P38_LAMBDA_CUSTOM_297), customize)?;
        } else if opname == "FORMAT_VALUE_ATTR" {
            p.add_unique_doc_rules(lt(p.is_pypy, "303", P38_LAMBDA_CUSTOM_303), customize)?;
        } else if opname == "GET_AITER" {
            p.add_unique_doc_rules(lt(p.is_pypy, "310", P38_LAMBDA_CUSTOM_310), customize)?;
            // sic: `{"MAKE_FUNCTION_0", "MAKE_FUNCTION_CLOSURE"} not in self.seen_ops` asks for a
            // set as an element, which is never there
            p.add_rule(lt(p.is_pypy, "314", P38_LAMBDA_CUSTOM_314))?;
            custom_ops_processed.push(opname.to_string());
            p.add_rule(lt(p.is_pypy, "360", P38_LAMBDA_CUSTOM_360))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "GET_ANEXT" {
            p.add_rule(lt(p.is_pypy, "398", P38_LAMBDA_CUSTOM_398))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "GET_AWAITABLE" {
            p.add_unique_doc_rules(lt(p.is_pypy, "464", P38_LAMBDA_CUSTOM_464), customize)?;
        } else if opname == "GET_ITER" {
            p.add_rule(lt(p.is_pypy, "473", P38_LAMBDA_CUSTOM_473))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_ASSERT" {
            if customize.contains_key("PyPy") {
                p.add_unique_doc_rules(lt(p.is_pypy, "483", P38_LAMBDA_CUSTOM_483), customize)?;
            }
        } else if opname == "LOAD_ATTR" {
            p.add_rule(lt(p.is_pypy, "490", P38_LAMBDA_CUSTOM_490))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_CLOSURE" {
            p.add_rule(lt(p.is_pypy, "499", P38_LAMBDA_CUSTOM_499))?;
        } else if opname == "LOAD_DICTCOMP" {
            if has_get_iter_call_function1 {
                p.add_make_function_rule(lt(p.is_pypy, "503", P38_LAMBDA_CUSTOM_503), opname, attr()?, customize)?;
            }
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_GENEXPR" {
            p.add_rule(lt(p.is_pypy, "509", P38_LAMBDA_CUSTOM_509))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_LISTCOMP" {
            p.add_unique_rule(lt(p.is_pypy, "514", P38_LAMBDA_CUSTOM_514), opname, attr()?, customize)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_NAME" {
            if py::eq(&attr()?, &Obj::str("__annotations__")) && p.seen_ops.contains("SETUP_ANNOTATIONS") {
                token.set_kind("LOAD_ANNOTATION");
                p.add_rule(lt(p.is_pypy, "525", P38_LAMBDA_CUSTOM_525))?;
            }
        } else if opname == "LOAD_SETCOMP" {
            if has_get_iter_call_function1 {
                p.add_rule(lt(p.is_pypy, "536", P38_LAMBDA_CUSTOM_536))?;
                p.add_make_function_rule(lt(p.is_pypy, "537", P38_LAMBDA_CUSTOM_537), opname, attr()?, customize)?;
            }
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOOKUP_METHOD" {
            p.add_rule(lt(p.is_pypy, "544", P38_LAMBDA_CUSTOM_544))?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "MAKE_FUNCTION_CLOSURE" {
            if p.seen_ops.contains("LOAD_DICTCOMP") {
                p.add_rule(lt(p.is_pypy, "555", P38_LAMBDA_CUSTOM_555))?;
            } else if p.seen_ops.contains("LOAD_SETCOMP") {
                p.add_rule(lt(p.is_pypy, "562", P38_LAMBDA_CUSTOM_562))?;
            }
        } else if opname == "MAKE_FUNCTION_CLOSURE_POS" {
            let a = attr()?;
            let items = unpack(&a, 4)?;
            let args_pos = py::small(&items[0], "+")?;
            let args_kw = py::small(&items[1], "+")?;
            let annotate_args = py::small(&items[2], "+")?;
            let closure = &items[3];
            let stack_count = args_pos + args_kw + annotate_args;
            if closure.truthy() {
                let rule = if args_pos != 0 {
                    let rule = fmt(
                        lt(p.is_pypy, "590", P38_LAMBDA_CUSTOM_590),
                        &[&muli("expr ", stack_count), &mul("load_closure ", closure)?, "BUILD_TUPLE_2 LOAD_LAMBDA LOAD_STR ", opname],
                    );
                    p.add_unique_rule(&rule, opname, a.clone(), customize)?;
                    fmt(
                        lt(p.is_pypy, "600", P38_LAMBDA_CUSTOM_600),
                        &[&muli("expr ", stack_count), &mul("load_closure ", closure)?, "LOAD_LAMBDA LOAD_STR ", opname],
                    )
                } else {
                    fmt(lt(p.is_pypy, "611", P38_LAMBDA_CUSTOM_611), &[&mul("load_closure ", closure)?, "LOAD_LAMBDA LOAD_STR ", opname])
                };
                p.add_unique_rule(&rule, opname, a.clone(), customize)?;
            }
        } else if opname == "SETUP_WITH" {
            let mut rules_str = lt(p.is_pypy, "621", P38_LAMBDA_CUSTOM_621).to_string();
            rules_str.push_str(if version < (3, 8) { lt(p.is_pypy, "630", P38_LAMBDA_CUSTOM_630) } else { lt(p.is_pypy, "636", P38_LAMBDA_CUSTOM_636) });
            p.add_rule(&rules_str)?;
        }
    }
    Ok(())
}
