//! `semantics/make_function1.py` and `make_function2.py`: the signature and body of a function
//! or lambda before Python 3.0.

use std::collections::BTreeSet;

use crate::error::Error;
use crate::pylib::obj::{py_eq, small_int, Obj};

use super::super::super::engine::message;
use super::super::super::tree::Node;
use super::helper::*;
use super::make_function::varname;
use super::pysource::{attr_of, is_parser_error, Walker, R};

/// Python truthiness of a node.
fn node_truthy(n: &Node) -> bool {
    n.is_token() || !n.is_empty()
}

impl<'a> Walker<'a> {
    /// `make_function1` (Python 1.0 to 1.2)
    pub fn make_function1(&mut self, _node: &Node, _is_lambda: bool, _code_node: Option<Node>) -> R {
        Err(Error::NotImplemented("make_function1 of uncompyle6 (Python 1.0 to 1.2)".into()).into())
    }

    /// `make_function2(self, node, is_lambda, nested=1, code_node=None)`
    pub fn make_function2(&mut self, node: &Node, is_lambda: bool, code_node: Option<Node>) -> R {
        ensure(node.at(-1)?.starts("MAKE_"))?;
        let args_node = node.at(-1)?;
        let args_attr = attr_of(&args_node)?;
        let mut defparams: Vec<Node>;
        let kw_args: i64;
        if let Obj::Tuple(t) = &args_attr {
            let first = t.first().ok_or_else(|| Error::Index("tuple index out of range".into()))?;
            let n0 = small_int(first).ok_or_else(|| Error::NotImplemented("MAKE_FUNCTION attr item that is not an int".into()))?;
            defparams = node.slice(Some(1), Some((n0 + 1) as isize))?;
            if t.len() != 3 {
                return Err(Error::Value(if t.len() < 3 {
                    format!("not enough values to unpack (expected 3, got {})", t.len())
                } else {
                    format!("too many values to unpack (expected 3, got {})", t.len())
                })
                .into());
            }
            kw_args = small_int(&t[1]).ok_or_else(|| Error::NotImplemented("kw_args that is not an int".into()))?;
        } else {
            let n = small_int(&args_attr)
                .ok_or_else(|| Error::Type("slice indices must be integers or None or have an __index__ method".into()))?;
            defparams = node.slice(None, Some(n as isize))?;
            kw_args = 0;
        }
        let cn = code_node.ok_or_else(|| attribute("'NoneType' object has no attribute 'attr'"))?;
        let co = match attr_of(&cn)? {
            Obj::Code(c) => c,
            _ => return Err(assertion("").into()),
        };
        let mut code = self.scan_code(&co)?;
        let mut argc = co.argcount.max(0) as usize;
        let varnames = co.varnames.seq_items().unwrap_or_default();
        let mut paramnames: Vec<String> = Vec::new();
        for k in 0..argc.min(varnames.len()) {
            paramnames.push(varname(&varnames, k)?);
        }
        paramnames.reverse();
        defparams.reverse();
        let none_in_names = co.names.seq_items().unwrap_or_default().iter().any(|n| py_eq(n, &Obj::str("None")));
        let ast = match self.build_ast(&mut code.tokens, &mut code.customize, &co, is_lambda, none_in_names, false) {
            Ok(t) => t,
            Err(e) if is_parser_error(&e) => {
                let text = message(&e);
                self.write(&text);
                if !self.tolerate_errors {
                    self.error = true;
                }
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        let kw_pairs = 0usize;
        let indent = self.indent();
        let mut params = Vec::new();
        let count = paramnames.len().max(defparams.len());
        for k in 0..count {
            let name = match paramnames.get(k) {
                Some(n) => n.clone(),
                None => return Err(attribute("'NoneType' object has no attribute 'startswith'").into()),
            };
            let name = if name.starts_with('.') { self.get_tuple_parameter(&ast, &name)? } else { name };
            match defparams.get(k) {
                Some(d) if node_truthy(d) => {
                    let value = self.traverse(d, Some(""), false)?;
                    let mut result = format!("{}={}", name, value);
                    if result.ends_with("= ") {
                        result.push_str("None");
                    }
                    params.push(result);
                }
                _ => params.push(name),
            }
        }
        params.reverse();
        if co.flags & 4 != 0 {
            params.push(format!("*{}", varname(&varnames, argc)?));
            argc += 1;
        }
        if is_lambda {
            let joined = params.join(", ");
            self.write_n(&["lambda ", &joined]);
            if ast.plen()? > 1 && self.trav(&ast.at(-1)?)? == "None" && {
                let s = self.trav(&ast.at(-2)?)?;
                s.trim().starts_with("yield")
            } {
                ast.del(-1)?;
                let mut ast_expr = ast.at(-1)?;
                while !ast_expr.is("expr") {
                    ast_expr = ast_expr.at(0)?;
                }
                ast.set(-1, ast_expr)?;
            }
        } else {
            let joined = params.join(", ");
            self.write_n(&["(", &joined]);
        }
        if kw_args > 0 {
            if co.flags & 4 == 0 {
                if argc > 0 {
                    self.write(", *, ");
                } else {
                    self.write("*, ");
                }
            } else {
                self.write(", ");
            }
            for n in node.children() {
                if n.is("pos_arg") {
                    continue;
                }
                self.preorder(&n)?;
                break;
            }
        }
        if co.flags & 8 != 0 {
            if argc > 0 {
                self.write(", ");
            }
            let s = format!("**{}", varname(&varnames, argc + kw_pairs)?);
            self.write(&s);
        }
        if is_lambda {
            self.write(": ");
        } else {
            self.println("):");
        }
        let consts = co.consts.seq_items().unwrap_or_default();
        if !consts.is_empty() && !matches!(consts[0], Obj::None) && !is_lambda {
            self.print_docstring(&indent, &consts[0])?;
        }
        if !is_lambda {
            ensure(ast.is("stmts"))?;
        }
        let mut all_globals = BTreeSet::new();
        find_all_globals(&ast, &mut all_globals)?;
        let mut globals = BTreeSet::new();
        let mut nonlocals = BTreeSet::new();
        find_globals_and_nonlocals(&ast, &mut globals, &mut nonlocals, &co, self.v_ge(&[3, 0]))?;
        ensure(self.v_ge(&[3, 0]) || nonlocals.is_empty())?;
        let mut decl: BTreeSet<String> = all_globals.intersection(&self.mod_globs).cloned().collect();
        decl.extend(globals.iter().cloned());
        for g in &decl {
            let indent = self.indent();
            self.println_n(&[&indent, "global ", g]);
        }
        for g in &all_globals {
            self.mod_globs.remove(g);
        }
        let rn = none_in_names && !find_none(&ast);
        let customize = code.customize.clone();
        self.gen_source(&ast, Some(py_str(&co.name)), &customize, is_lambda, rn)?;
        Ok(())
    }
}
