//! `semantics/make_function1.py`, `make_function2.py`, `make_function3.py` and
//! `make_function36.py`: the signature and body of a function or lambda.

use std::collections::{BTreeSet, HashMap};

use crate::error::{Error, Result};
use crate::pylib::obj::{py_eq, repr, small_int, Obj};

use super::super::super::engine::message;
use super::super::super::tree::Node;
use super::helper::*;
use super::pysource::{attr_of, is_parser_error, Walker, R};

/// `build_param`
pub(super) fn build_param(name: &str, default: &str, annotation: Option<&String>) -> String {
    let mut result = match annotation {
        Some(a) if !a.is_empty() => format!("{}: {}={}", name, a, default),
        _ => format!("{}={}", name, default),
    };
    if result.ends_with("= ") {
        result.push_str("None");
    }
    result
}

/// The name of a variable of a code object.
pub(super) fn varname(varnames: &[Obj], k: usize) -> Result<String> {
    match varnames.get(k) {
        Some(Obj::Str(s)) => Ok(s.to_string()),
        Some(other) => Err(Error::NotImplemented(format!("variable name of type {}", other.type_name()))),
        None => Err(Error::Index("tuple index out of range".into())),
    }
}

impl<'a> Walker<'a> {
    /// `make_function36(self, node, is_lambda, nested=1, code_node=None)`
    pub fn make_function36(&mut self, node: &Node, is_lambda: bool, code_node: Option<Node>) -> R {
        ensure(node.at(-1)?.starts("MAKE_"))?;
        let lambda_index: isize = -3;
        let args_node = node.at(-1)?;
        let mut annotate_dict: HashMap<String, String> = HashMap::new();
        let args_attr = attr_of(&args_node)?;
        let items = args_attr
            .seq_items()
            .ok_or_else(|| Error::NotImplemented(format!("MAKE_FUNCTION attr of type {}", args_attr.type_name())))?;
        let annotate_argc;
        let closure;
        match items.len() {
            3 => {
                annotate_argc = items[2].clone();
                // `closure` is never assigned: reading it raises UnboundLocalError
                closure = None;
            }
            4 => {
                annotate_argc = items[2].clone();
                closure = Some(items[3].clone());
            }
            n => {
                return Err(Error::Value(if n < 3 {
                    format!("not enough values to unpack (expected 3, got {})", n)
                } else {
                    format!("too many values to unpack (expected 4, got {})", n)
                })
                .into())
            }
        }
        let mut i: isize = if !node.at(-2)?.is("docstring") { -4 } else { -5 };
        if annotate_argc.truthy() {
            let mut annotate_node = node.at(i)?;
            if annotate_node.is("expr") {
                annotate_node = annotate_node.at(0)?;
                let annotate_name_node = annotate_node.at(-1)?;
                if annotate_node.is("dict") && annotate_name_node.starts("BUILD_CONST_KEY_MAP") {
                    let mut types = Vec::new();
                    for n in annotate_node.slice(None, Some(-2))? {
                        types.push(self.traverse(&n, Some(""), false)?);
                    }
                    let names = attr_of(&annotate_node.at(-2)?)?;
                    let names = names
                        .seq_items()
                        .ok_or_else(|| Error::NotImplemented("annotation names that are not a tuple".into()))?;
                    ensure(types.len() == names.len())?;
                    for (k, ty) in types.into_iter().enumerate() {
                        annotate_dict.insert(py_str(&names[k]), ty);
                    }
                }
            }
            i -= 1;
        }
        match &closure {
            None => {
                return Err(Error::Value(
                    "cannot access local variable 'closure' where it is not associated with a value".into(),
                )
                .into())
            }
            Some(c) if c.truthy() => {
                i -= 1;
            }
            _ => {}
        }
        let _ = i;

        let mut defparams: Vec<String> = Vec::new();
        let default = items[0].clone();
        if default.truthy() {
            let mut expr_node = node.at(0)?;
            if node.at(0)?.is("pos_arg") {
                expr_node = expr_node.at(0)?;
            }
            check(expr_node.is("expr"), || "expecting mkfunc default node to be an expr".into())?;
            let e0 = expr_node.at(0)?;
            if e0.is("LOAD_CONST") && matches!(attr_of(&e0)?, Obj::Tuple(_)) {
                if let Obj::Tuple(t) = attr_of(&e0)? {
                    defparams = t.iter().map(repr).collect();
                }
            } else if e0.is_in(&["list", "tuple", "dict", "set"]) {
                for n in e0.slice(None, Some(-1))? {
                    defparams.push(self.traverse(&n, Some(""), false)?);
                }
            }
        }

        let lambda_code = if is_lambda {
            let lambda_node = node.at(lambda_index)?;
            let a = attr_of(&lambda_node)?;
            if iscode(&a) {
                ensure(lambda_node.is("LOAD_LAMBDA"))?;
                Some(a)
            } else {
                None
            }
        } else {
            None
        };
        let code = if let Some(a) = lambda_code {
            a
        } else {
            let cn = code_node.clone().ok_or_else(|| attribute("'NoneType' object has no attribute 'attr'"))?;
            attr_of(&cn)?
        };
        let co = match &code {
            Obj::Code(c) => c.clone(),
            _ => return Err(assertion("").into()),
        };
        let mut scanner_code = self.scan_code(&co)?;

        let mut argc = co.argcount.max(0) as usize;
        let kwonlyargcount = co.kwonlyargcount;
        let varnames = co.varnames.seq_items().unwrap_or_default();
        let mut paramnames: Vec<String> = Vec::new();
        for k in 0..argc.min(varnames.len()) {
            paramnames.push(varname(&varnames, k)?);
        }
        let mut kwargs: Vec<String> = Vec::new();
        for k in argc..(argc + kwonlyargcount.max(0) as usize).min(varnames.len()) {
            kwargs.push(varname(&varnames, k)?);
        }
        paramnames.reverse();
        defparams.reverse();

        let none_in_names = co.names.seq_items().unwrap_or_default().iter().any(|n| py_eq(n, &Obj::str("None")));
        let tree = match self.build_ast(
            &mut scanner_code.tokens,
            &mut scanner_code.customize,
            &co,
            is_lambda,
            none_in_names,
            false,
        ) {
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

        let mut params: Vec<String> = Vec::new();
        if !defparams.is_empty() {
            let mut last = 0usize;
            for (k, defparam) in defparams.iter().enumerate() {
                let name = paramnames.get(k).ok_or_else(|| Error::Index("list index out of range".into()))?;
                params.push(build_param(name, defparam, annotate_dict.get(name)));
                last = k;
            }
            for param in paramnames.iter().skip(last + 1) {
                match annotate_dict.get(param) {
                    Some(a) => params.push(format!("{}: {}", param, a)),
                    None => params.push(param.clone()),
                }
            }
        } else {
            for param in &paramnames {
                match annotate_dict.get(param) {
                    Some(a) => params.push(format!("{}: {}", param, a)),
                    None => params.push(param.clone()),
                }
            }
        }
        params.reverse();

        if co.flags & 4 != 0 {
            let star_arg = varname(&varnames, argc + kwonlyargcount.max(0) as usize)?;
            match annotate_dict.get(&star_arg) {
                Some(a) => params.push(format!("*{}: {}", star_arg, a)),
                None => params.push(format!("*{}", star_arg)),
            }
            argc += 1;
        }

        if is_lambda {
            self.write("lambda");
            if !params.is_empty() {
                let joined = params.join(", ");
                self.write_n(&[" ", &joined]);
            } else if kwonlyargcount > 0 && co.flags & 4 == 0 {
                ensure(argc == 0)?;
                self.write(" ");
            }
            if tree.plen()? > 1 && self.trav(&tree.at(-1)?)? == "None" && {
                let s = self.trav(&tree.at(-2)?)?;
                s.trim().starts_with("yield")
            } {
                tree.del(-1)?;
                let mut tree_expr = tree.at(-1)?;
                while !tree_expr.is("expr") {
                    tree_expr = tree_expr.at(0)?;
                }
                tree.set(-1, tree_expr)?;
            }
        } else {
            let joined = params.join(", ");
            self.write_n(&["(", &joined]);
        }

        let mut ends_in_comma = false;
        if kwonlyargcount > 0 {
            if co.flags & 4 == 0 {
                if argc > 0 {
                    self.write(", *, ");
                } else {
                    self.write("*, ");
                }
            } else if argc > 0 {
                self.write(", ");
            }
            let mut kw_dict: Option<Node> = None;
            let fn_bits = attr_of(&node.at(-1)?)?;
            let bits = fn_bits.seq_items().unwrap_or_default();
            let bit = |k: usize| -> Result<bool> {
                if bits.len() < k {
                    return Err(Error::Index("list index out of range".into()));
                }
                Ok(bits[bits.len() - k].truthy())
            };
            let mut index: isize = if node.at(-2)?.is("docstring") { -5 } else { -4 };
            if bit(1)? {
                index -= 1;
            }
            if bit(2)? {
                index -= 1;
            }
            if bit(3)? {
                kw_dict = Some(node.at(index)?);
                index -= 1;
            }
            bit(4)?;
            if let Some(kd) = &kw_dict {
                if kd.is("expr") {
                    kw_dict = Some(kd.at(0)?);
                }
            }
            let mut kw_args: Vec<Option<String>> = vec![None; kwonlyargcount.max(0) as usize];
            if let Some(kd) = kw_dict.as_ref().filter(|k| k.is_token() || !k.is_empty()) {
                ensure(kd.is("dict"))?;
                let const_list = kd.at(0)?;
                let defaults: Vec<String>;
                let names: Vec<Obj>;
                if kd.at(0)?.is("const_list") {
                    let add_consts = const_list.at(1)?;
                    ensure(add_consts.is("add_consts"))?;
                    names = attr_of(&add_consts.at(-1)?)?
                        .seq_items()
                        .ok_or_else(|| Error::NotImplemented("keyword names that are not a tuple".into()))?;
                    defaults =
                        add_consts.slice(None, Some(-1))?.iter().map(|v| py_str(&v.pattr())).collect::<Vec<_>>();
                } else {
                    let mut d = Vec::new();
                    for n in kd.slice(None, Some(-2))? {
                        d.push(self.traverse(&n, Some(""), false)?);
                    }
                    defaults = d;
                    // names = eval(self.traverse(kw_dict[-2])): the constant tuple of names
                    let names_node = kd.at(-2)?;
                    self.trav(&names_node)?;
                    names = match (names_node.is("LOAD_CONST"), names_node.attr()) {
                        (true, Obj::Tuple(t)) if t.iter().all(|x| x.is_str()) => t.as_ref().clone(),
                        _ => return Err(Error::NotImplemented("eval of the names of keyword defaults".into()).into()),
                    };
                }
                ensure(defaults.len() == names.len())?;
                for (k, n) in names.iter().enumerate() {
                    let n = py_str(n);
                    let idx = kwargs
                        .iter()
                        .position(|x| *x == n)
                        .ok_or_else(|| Error::Value(format!("{} is not in list", repr(&Obj::str(&n)))))?;
                    let t = match annotate_dict.get(&n) {
                        Some(a) if !annotate_dict.is_empty() => format!("{}: {}={}", n, a, defaults[k]),
                        _ => format!("{}={}", n, defaults[k]),
                    };
                    kw_args[idx] = Some(t);
                }
            }
            let mut out = Vec::new();
            for (k, a) in kw_args.into_iter().enumerate() {
                match a {
                    Some(a) => out.push(a),
                    None => {
                        let n = kwargs.get(k).ok_or_else(|| Error::Index("list index out of range".into()))?;
                        match annotate_dict.get(n) {
                            Some(a) => out.push(format!("{}: {}", n, a)),
                            None => out.push(n.clone()),
                        }
                    }
                }
            }
            let joined = out.join(", ");
            self.write(&joined);
            ends_in_comma = false;
        } else if argc == 0 {
            ends_in_comma = true;
        }

        if co.flags & 8 != 0 {
            if !ends_in_comma {
                self.write(", ");
            }
            let star_star_arg = varname(&varnames, argc + kwonlyargcount.max(0) as usize)?;
            match annotate_dict.get(&star_star_arg) {
                Some(a) => {
                    let s = format!("**{}: {}", star_star_arg, a);
                    self.write(&s);
                }
                None => {
                    let s = format!("**{}", star_star_arg);
                    self.write(&s);
                }
            }
        }

        if is_lambda {
            self.write(": ");
        } else {
            self.write(")");
            if let Some(r) = annotate_dict.get("return") {
                let s = format!(" -> {}", r);
                self.write(&s);
            }
            self.println(":");
        }

        if node.at(-2)?.is("docstring") && !is_lambda {
            let s = self.trav(&node.at(-2)?)?;
            self.println(&s);
        }

        ensure(tree.is_in(&["stmts", "lambda_start"]))?;

        let mut all_globals = BTreeSet::new();
        find_all_globals(&tree, &mut all_globals)?;
        let mut globals = BTreeSet::new();
        let mut nonlocals = BTreeSet::new();
        find_globals_and_nonlocals(&tree, &mut globals, &mut nonlocals, &co, true)?;
        let mut decl: BTreeSet<String> = all_globals.intersection(&self.mod_globs).cloned().collect();
        decl.extend(globals.iter().cloned());
        for g in &decl {
            let indent = self.indent();
            self.println_n(&[&indent, "global ", g]);
        }
        for nl in &nonlocals {
            let indent = self.indent();
            self.println_n(&[&indent, "nonlocal ", nl]);
        }
        for g in &all_globals {
            self.mod_globs.remove(g);
        }
        let has_none = none_in_names;
        let rn = has_none && !find_none(&tree);
        let customize = scanner_code.customize.clone();
        self.gen_source(&tree, Some(py_str(&co.name)), &customize, is_lambda, rn)?;

        if !is_lambda && co.flags & (32 | 512) != 0 {
            let need_bogus_yield = !scanner_code.tokens.iter().any(|t| t.is("YIELD_VALUE"));
            if need_bogus_yield {
                self.template("%|if False:\n%+%|yield None%-", vec![], node)?;
            }
        }
        let _ = small_int;
        Ok(())
    }
}
