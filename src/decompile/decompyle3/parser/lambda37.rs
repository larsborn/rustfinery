//! `parsers/p37/lambda_custom.py` (`Python37LambdaCustom`): the grammar customization of the
//! 3.7 lambda parser, which is also all that the 3.7 exec parser does
//! (`Python37LambdaParser.customize_grammar_rules`).

use crate::decompile::spark::Check;
use crate::decompile::tree::Node;
use crate::error::Result;
use crate::pylib::obj::Obj;

use super::base37::{customize_grammar_rules37, unpack};
use super::py::{self, fmt, mul, muli};
use super::strings::*;
use super::{Customize, PythonParser};

/// The basenames of `customize_grammar_rules_lambda37`.
const BASENAMES_LAMBDA37: &[&str] =
    &["BEFORE", "BUILD", "CALL", "DICT", "GET", "FORMAT", "LIST", "LOAD", "MAKE", "SETUP", "UNPACK"];

impl PythonParser {
    /// `Python37LambdaCustom.custom_classfunc_rule(opname, token, customize, next_token)`
    pub(crate) fn custom_classfunc_rule_lambda37(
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
            self.add_unique_doc_rules(P37_LAMBDA_CUSTOM_578, customize)?;
            let rule = format!(
                "{}{}{}{}{} GET_AWAITABLE LOAD_CONST YIELD_FROM",
                P37_LAMBDA_CUSTOM_585,
                muli("expr ", args_pos),
                muli("kwarg ", args_kw),
                muli("expr ", nak),
                token.kind()
            );
            let kind = token.kind().to_string();
            self.add_unique_rule(&rule, &kind, Obj::int(uniq_param), customize)?;
            self.add_unique_rule(P37_LAMBDA_CUSTOM_594, &kind, Obj::int(uniq_param), customize)?;
        }
        if opname.starts_with("CALL_FUNCTION_KW") {
            self.add_rule(P37_LAMBDA_CUSTOM_598)?;
            let attr = py::attr(token)?;
            let values = mul("expr ", &attr)?;
            let rule = P37_LAMBDA_CUSTOM_600.replace("{values}", &values).replace("{opname}", opname);
            let kind = token.kind().to_string();
            self.add_unique_rule(&rule, &kind, attr, customize)?;
        } else if opname == "CALL_FUNCTION_EX_KW" {
            self.add_rule(P37_LAMBDA_CUSTOM_606)?;
            if self.seen_op_basenames.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                self.add_rule(P37_LAMBDA_CUSTOM_616)?;
            }
            if self.seen_op_basenames.contains("BUILD_TUPLE_UNPACK_WITH_CALL") {
                self.add_rule(P37_LAMBDA_CUSTOM_625)?;
                if self.seen_op_basenames.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                    self.add_rule(P37_LAMBDA_CUSTOM_636)?;
                }
            }
        } else if opname == "CALL_FUNCTION_EX" {
            self.add_rule(P37_LAMBDA_CUSTOM_647)?;
            if self.seen_ops.contains("BUILD_MAP_UNPACK_WITH_CALL") {
                self.add_rule(P37_LAMBDA_CUSTOM_656)?;
            }
            if self.seen_ops.contains("BUILD_TUPLE_UNPACK_WITH_CALL") {
                // sic: `"""...%s...""" % "expr " * token.attr` repeats the whole text
                let text = fmt(P37_LAMBDA_CUSTOM_665, &["expr "]);
                self.add_rule(&mul(&text, &py::attr(token)?)?)?;
            }
            self.add_rule(P37_LAMBDA_CUSTOM_680)?;
        } else {
            self.custom_classfunc_rule37(opname, token, customize, next_token)?;
        }
        Ok(())
    }
}

/// `Python37LambdaCustom.customize_grammar_rules_lambda37(tokens, customize)`
pub fn customize_grammar_rules_lambda37(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
    customize_grammar_rules37(p, tokens, customize)?;
    p.grammar.set_check("call_kw", Check::Ast);
    let mut custom_ops_processed: Vec<String> = vec!["BUILD_TUPLE_UNPACK_WITH_CALL".to_string()];
    let version = p.version;

    for i in 0..tokens.len() {
        let token = tokens[i].clone();
        let opname = token.kind().to_string();
        let opname = opname.as_str();
        let opname_base = py::base(opname);
        if !BASENAMES_LAMBDA37.contains(&py::head(opname)) || custom_ops_processed.iter().any(|o| o == opname) {
            continue;
        }
        let attr = || py::attr(&token);

        if opname == "LOAD_ASSERT" {
            if customize.contains_key("PyPy") {
                p.add_unique_doc_rules(P37_LAMBDA_CUSTOM_76, customize)?;
            }
        } else if opname == "FORMAT_VALUE" {
            p.add_unique_doc_rules(P37_LAMBDA_CUSTOM_81, customize)?;
        } else if opname == "FORMAT_VALUE_ATTR" {
            p.add_unique_doc_rules(P37_LAMBDA_CUSTOM_87, customize)?;
        } else if opname == "MAKE_FUNCTION_CLOSURE" {
            if p.seen_ops.contains("LOAD_DICTCOMP") {
                p.add_rule(P37_LAMBDA_CUSTOM_95)?;
            } else if p.seen_ops.contains("LOAD_SETCOMP") {
                p.add_rule(P37_LAMBDA_CUSTOM_102)?;
            }
        } else if opname == "BEFORE_ASYNC_WITH" {
            p.add_rule(P37_LAMBDA_CUSTOM_110)?;
        } else if ["BUILD_CONST_LIST", "BUILD_CONST_DICT", "BUILD_CONST_SET"].contains(&opname) {
            let rule = if opname == "BUILD_CONST_DICT" {
                format!("{}{}{}", P37_LAMBDA_CUSTOM_160, opname, P37_LAMBDA_CUSTOM_162)
            } else {
                format!("{}{}{}", P37_LAMBDA_CUSTOM_167, opname, P37_LAMBDA_CUSTOM_169)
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
                    let rule = fmt(P37_LAMBDA_CUSTOM_192, &[&muli("LOAD_CLOSURE ", count), opname]);
                    p.add_unique_rule(&rule, opname, attr()?, customize)?;
                }
            } else if opname_base == "BUILD_LIST" {
                v = attr()?;
                if py::eq(&v, &Obj::int(0)) {
                    p.add_unique_doc_rules(P37_LAMBDA_CUSTOM_198, customize)?;
                }
            } else if opname == "BUILD_TUPLE_UNPACK_WITH_CALL" {
                p.add_rule(P37_LAMBDA_CUSTOM_208)?;
            }
            if !is_load_closure || py::eq(&v, &Obj::int(0)) {
                let build_count_obj = attr()?;
                let build_count = py::small(&build_count_obj, "//")?;
                let thousands = build_count.div_euclid(1024);
                let thirty32s = build_count.div_euclid(32).rem_euclid(32);
                if thirty32s > 0 {
                    let rule = fmt(P37_LAMBDA_CUSTOM_224, &[&" expr".repeat(32)]);
                    p.add_unique_rule(&rule, opname_base, build_count_obj.clone(), customize)?;
                }
                if thousands > 0 {
                    let rule = fmt(P37_LAMBDA_CUSTOM_229, &[&" expr32".repeat(32)]);
                    p.add_unique_rule(&rule, opname_base, build_count_obj.clone(), customize)?;
                }
                let collection = match opname_base.find('_') {
                    Some(k) => opname_base[k + 1..].to_lowercase(),
                    None => opname_base.to_lowercase(),
                };
                let rule = format!(
                    "{}{}{}{}{}",
                    fmt(P37_LAMBDA_CUSTOM_237, &[&collection]),
                    muli("expr1024 ", thousands),
                    muli("expr32 ", thirty32s),
                    muli("expr ", build_count.rem_euclid(32)),
                    opname
                );
                let first = fmt(P37_LAMBDA_CUSTOM_243, &[&collection]);
                p.add_unique_rules(&[&first, &rule], customize)?;
                continue;
            }
            continue;
        } else if opname.starts_with("BUILD_STRING") {
            let v = attr()?;
            let rules_str = fmt(P37_LAMBDA_CUSTOM_249, &[&mul("expr ", &v)?, &py::percent_d(&v)?]);
            p.add_unique_doc_rules(&rules_str, customize)?;
            if p.seen_ops.contains("FORMAT_VALUE_ATTR") {
                p.add_unique_doc_rules(P37_LAMBDA_CUSTOM_258, customize)?;
            }
        } else if opname.starts_with("BUILD_MAP_UNPACK_WITH_CALL") {
            let v = attr()?;
            let rule = fmt(P37_LAMBDA_CUSTOM_265, &[&mul("expr ", &v)?, opname]);
            p.add_rule(&rule)?;
        } else if opname.starts_with("BUILD_TUPLE_UNPACK_WITH_CALL") {
            let v = py::small(&attr()?, "//")?;
            let rule = format!(
                "{}{}{}{}{}",
                P37_LAMBDA_CUSTOM_270,
                muli("expr1024 ", v.div_euclid(1024)),
                muli("expr32 ", v.div_euclid(32).rem_euclid(32)),
                muli("expr ", v.rem_euclid(32)),
                opname
            );
            p.add_rule(&rule)?;
            let rule = fmt(P37_LAMBDA_CUSTOM_277, &[&muli("expr ", v), opname]);
            p.add_rule(&rule)?;
        } else if opname == "GET_AITER" {
            p.add_unique_doc_rules(P37_LAMBDA_CUSTOM_294, customize)?;
            p.add_rule(P37_LAMBDA_CUSTOM_296)?;
            custom_ops_processed.push(opname.to_string());
            p.add_rule(P37_LAMBDA_CUSTOM_355)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "GET_ANEXT" {
            p.add_rule(P37_LAMBDA_CUSTOM_391)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "GET_AWAITABLE" {
            p.add_unique_doc_rules(P37_LAMBDA_CUSTOM_461, customize)?;
        } else if opname == "GET_ITER" {
            p.add_rule(P37_LAMBDA_CUSTOM_469)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "LOAD_ATTR" {
            p.add_rule(P37_LAMBDA_CUSTOM_486)?;
            custom_ops_processed.push(opname.to_string());
        } else if opname == "MAKE_FUNCTION_CLOSURE_POS" {
            let a = attr()?;
            let items = unpack(&a, 4)?;
            let args_pos = py::small(&items[0], "+")?;
            let args_kw = py::small(&items[1], "+")?;
            let annotate_args = py::small(&items[2], "+")?;
            let closure = &items[3];
            let stack_count = args_pos + args_kw + annotate_args;
            if args_pos != 0 {
                let rule = fmt(
                    P37_LAMBDA_CUSTOM_528,
                    &[&muli("expr ", stack_count), &mul("load_closure ", closure)?, "LOAD_LAMBDA LOAD_STR ", opname],
                );
                p.add_unique_rule(&rule, opname, a.clone(), customize)?;
            }
        } else if opname == "SETUP_WITH" {
            let mut rules_str = P37_LAMBDA_CUSTOM_540.to_string();
            rules_str.push_str(if version < (3, 8) { P37_LAMBDA_CUSTOM_549 } else { P37_LAMBDA_CUSTOM_555 });
            p.add_rule(&rules_str)?;
        }
    }
    Ok(())
}
