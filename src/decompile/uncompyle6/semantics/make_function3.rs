//! `semantics/make_function3.py`: the signature and body of a function or lambda in Python 3.0
//! to 3.5 (`make_function3` and `make_function3_annotate`).

use std::collections::{BTreeSet, HashMap};

use crate::error::{Error, Result};
use crate::pylib::obj::{py_eq, repr, small_int, Obj};

use super::super::super::engine::message;
use super::super::super::tree::Node;
use super::helper::*;
use super::make_function::varname;
use super::pysource::{attr_of, is_parser_error, pattr_of, Walker, R};

/// Python truthiness of a node.
fn node_truthy(n: &Node) -> bool {
    n.is_token() || !n.is_empty()
}

/// `eval(s)` of the `pattr` of a keyword name: the repr of a string.
fn eval_name(p: &Obj) -> Result<String> {
    match p {
        Obj::Str(s) => {
            let n = s.chars().count();
            let q = s.chars().next();
            if n >= 2 && (q == Some('\'') || q == Some('"')) && s.ends_with(q.unwrap()) {
                let inner: String = s.chars().skip(1).take(n - 2).collect();
                if !inner.contains('\\') && !inner.contains(q.unwrap()) {
                    return Ok(inner);
                }
            }
            Err(Error::NotImplemented(format!("eval of keyword name {}", repr(p))))
        }
        other => Err(Error::Type(format!("eval() arg 1 must be a string, bytes or code object, not {}", other.type_name()))),
    }
}

impl<'a> Walker<'a> {
    /// The end of both functions: docstring, globals, body and the bogus yield.
    #[allow(clippy::too_many_arguments)]
    fn make_function3_tail(
        &mut self,
        node: &Node,
        is_lambda: bool,
        co: &std::rc::Rc<crate::pylib::code::Code>,
        ast: &Node,
        tokens: &[Node],
        customize: &super::Customize,
        bogus_yield: bool,
    ) -> R {
        let consts = co.consts.seq_items().unwrap_or_default();
        if !consts.is_empty() && !matches!(consts[0], Obj::None) && !is_lambda {
            let indent = self.indent();
            self.print_docstring(&indent, &consts[0])?;
        }
        ensure(ast.is("stmts"))?;
        let mut all_globals = BTreeSet::new();
        find_all_globals(ast, &mut all_globals)?;
        let mut globals = BTreeSet::new();
        let mut nonlocals = BTreeSet::new();
        find_globals_and_nonlocals(ast, &mut globals, &mut nonlocals, co, self.v_ge(&[3, 0]))?;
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
        let has_none = co.names.seq_items().unwrap_or_default().iter().any(|n| py_eq(n, &Obj::str("None")));
        let rn = has_none && !find_none(ast);
        self.gen_source(ast, Some(py_str(&co.name)), customize, is_lambda, rn)?;
        if bogus_yield && !is_lambda && co.flags & 0x20 != 0 {
            let need = !tokens.iter().any(|t| t.is_in(&["YIELD_VALUE", "YIELD_FROM"]));
            if need {
                self.template("%|if False:\n%+%|yield None%-", vec![], node)?;
            }
        }
        Ok(())
    }

    /// `make_function3_annotate`
    pub fn make_function3_annotate(
        &mut self,
        node: &Node,
        is_lambda: bool,
        code_node: Option<Node>,
        _annotate_last: isize,
    ) -> R {
        ensure(node.at(-1)?.starts("MAKE_"))?;
        let mut annotate_tuple: Option<Node> = None;
        let n = node.plen()? as isize;
        let mut annotate_last: isize = -1;
        let mut k = n - 1;
        while k >= 0 {
            annotate_last = k;
            if node.at(k)?.is("annotate_tuple") {
                annotate_tuple = Some(node.at(k)?);
                break;
            }
            k -= 1;
        }
        let mut annotate_args: Vec<(Obj, Node)> = Vec::new();
        if let Some(at) = &annotate_tuple {
            let a0 = at.at(0)?;
            if a0.is_in(&["LOAD_CONST", "LOAD_NAME"]) {
                if let Obj::Tuple(tup) = attr_of(&a0)? {
                    let mut i: isize = -1;
                    let mut j = annotate_last - 1;
                    let l = -n;
                    while j >= l && node.at(j)?.is_in(&["annotate_arg", "annotate_tuple"]) {
                        let key_idx = tup.len() as isize + i;
                        if key_idx < 0 {
                            return Err(Error::Index("tuple index out of range".into()).into());
                        }
                        let key = tup[key_idx as usize].clone();
                        let value = node.at(j)?.at(0)?;
                        match annotate_args.iter_mut().find(|(k2, _)| py_eq(k2, &key)) {
                            Some(e) => e.1 = value,
                            None => annotate_args.push((key, value)),
                        }
                        i -= 1;
                        j -= 1;
                    }
                }
            }
        }
        let args_attr = attr_of(&node.at(-1)?)?;
        let defparams: Vec<Node>;
        let mut kw_args_count: i64 = 0;
        if let Obj::Tuple(t) = &args_attr {
            let n0 = small_int(t.first().ok_or_else(|| Error::Index("tuple index out of range".into()))?)
                .ok_or_else(|| Error::NotImplemented("MAKE_FUNCTION attr item that is not an int".into()))?;
            defparams = node.slice(None, Some(n0 as isize))?;
            if t.len() != 3 {
                return Err(Error::Value(format!("unpacking of {} values", t.len())).into());
            }
            kw_args_count = small_int(&t[1]).unwrap_or(0);
        } else {
            let a = small_int(&args_attr).ok_or_else(|| Error::NotImplemented("MAKE_FUNCTION attr".into()))?;
            defparams = node.slice(None, Some(a as isize))?;
        }
        let _ = kw_args_count;
        let mut annotate_dict: Vec<(String, String)> = Vec::new();
        for (name, value) in &annotate_args {
            let v = self.traverse(value, Some(""), false)?;
            annotate_dict.push((py_str(name), v));
        }
        let ann = |d: &Vec<(String, String)>, k: &str| d.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone());
        let lambda_index: Option<isize> = if self.v_ge(&[3, 0]) && self.v_lt(&[3, 3]) {
            Some(-2)
        } else if self.v_lt(&[3, 4]) {
            Some(-3)
        } else {
            None
        };
        let mut code = None;
        if let (Some(li), true) = (lambda_index, is_lambda) {
            let ln = node.at(li)?;
            if ln.is_token() && iscode(&ln.attr()) {
                ensure(ln.is("LOAD_LAMBDA"))?;
                code = Some(ln.attr());
            }
        }
        let code = match code {
            Some(c) => c,
            None => attr_of(&code_node.ok_or_else(|| attribute("'NoneType' object has no attribute 'attr'"))?)?,
        };
        let co = match &code {
            Obj::Code(c) => c.clone(),
            _ => return Err(assertion("").into()),
        };
        let mut scanned = self.scan_code(&co)?;
        let mut argc = co.argcount.max(0) as usize;
        let kwonlyargcount = co.kwonlyargcount.max(0) as usize;
        let varnames = co.varnames.seq_items().unwrap_or_default();
        let mut paramnames = Vec::new();
        for k in 0..argc.min(varnames.len()) {
            paramnames.push(varname(&varnames, k)?);
        }
        let mut kwargs = Vec::new();
        if kwonlyargcount > 0 {
            for k in argc..(argc + kwonlyargcount).min(varnames.len()) {
                kwargs.push(varname(&varnames, k)?);
            }
        }
        let none_in_names = co.names.seq_items().unwrap_or_default().iter().any(|n| py_eq(n, &Obj::str("None")));
        let ast = match self.build_ast(&mut scanned.tokens, &mut scanned.customize, &co, is_lambda, none_in_names, false) {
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
        if is_lambda {
            self.write("lambda ");
        } else {
            self.write("(");
        }
        let last_line = self.fvalue().split('\n').last().unwrap_or("").to_string();
        let indent = " ".repeat(last_line.chars().count());
        let mut line_number = self.line_number;
        let mut i = paramnames.len() as isize - defparams.len() as isize;
        let mut suffix = String::new();
        for param in paramnames.iter().take(i.max(0) as usize) {
            let s_ = suffix.clone();
            self.write_n(&[&s_, param]);
            suffix = ", ".into();
            if let Some(a) = ann(&annotate_dict, param) {
                let s = format!(": {}", a);
                self.write(&s);
                if line_number != self.line_number {
                    suffix = format!(",\n{}", indent);
                    line_number = self.line_number;
                }
            }
        }
        suffix = if i > 0 { ", ".into() } else { String::new() };
        for n in node.children() {
            if n.is("pos_arg") {
                let s_ = suffix.clone();
                self.write(&s_);
                let param = if i >= 0 {
                    paramnames.get(i as usize).cloned().ok_or_else(|| Error::Index("list index out of range".into()))?
                } else {
                    let k = paramnames.len() as isize + i;
                    if k < 0 {
                        return Err(Error::Index("list index out of range".into()).into());
                    }
                    paramnames[k as usize].clone()
                };
                self.write(&param);
                if let Some((_, aa)) = annotate_args.iter().find(|(k2, _)| py_str(k2) == param && k2.is_str()) {
                    if aa.is_tree() {
                        self.write(": ");
                        let aa = aa.clone();
                        self.preorder(&aa)?;
                    }
                }
                self.write("=");
                i += 1;
                self.preorder(&n)?;
                if line_number != self.line_number {
                    suffix = format!(",\n{}", indent);
                    line_number = self.line_number;
                } else {
                    suffix = ", ".into();
                }
            }
        }
        if co.flags & 4 != 0 {
            let star_arg = varname(&varnames, argc + kwonlyargcount)?;
            let s_ = suffix.clone();
            match ann(&annotate_dict, &star_arg).filter(|_| !annotate_dict.is_empty()) {
                Some(a) => self.write_n(&[&s_, &format!("*{}: {}", star_arg, a)]),
                None => self.write_n(&[&s_, &format!("*{}", star_arg)]),
            }
            argc += 1;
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
            let mut kw_args: Vec<Option<String>> = vec![None; kwonlyargcount];
            for n in node.children() {
                let n = if n.is("kwargs") { n.at(0)? } else { n };
                if n.is("kwarg") {
                    let name = eval_name(&pattr_of(&n.at(0)?)?)?;
                    let idx = kwargs
                        .iter()
                        .position(|x| *x == name)
                        .ok_or_else(|| Error::Value(format!("{} is not in list", repr(&Obj::str(&name)))))?;
                    let default = self.traverse(&n.at(1)?, Some(""), false)?;
                    kw_args[idx] = Some(match ann(&annotate_dict, &name).filter(|_| !annotate_dict.is_empty()) {
                        Some(a) => format!("{}: {}={}", name, a, default),
                        None => format!("{}={}", name, default),
                    });
                }
            }
            let mut out = Vec::new();
            for (k, a) in kw_args.into_iter().enumerate() {
                match a {
                    Some(a) => out.push(a),
                    None => {
                        let n = kwargs.get(k).ok_or_else(|| Error::Index("list index out of range".into()))?;
                        match ann(&annotate_dict, n) {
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
            let star_star_arg = varname(&varnames, argc + kwonlyargcount)?;
            match ann(&annotate_dict, &star_star_arg).filter(|_| !annotate_dict.is_empty()) {
                Some(a) => self.write(&format!("**{}: {}", star_star_arg, a)),
                None => self.write(&format!("**{}", star_star_arg)),
            }
        }
        if is_lambda {
            self.write(": ");
        } else {
            self.write(")");
            let at = annotate_tuple.ok_or_else(|| Error::Type("'NoneType' object is not subscriptable".into()))?;
            let names = attr_of(&at.at(0)?)?;
            let has_return = match &names {
                Obj::Tuple(t) => t.iter().any(|x| py_eq(x, &Obj::str("return"))),
                Obj::Str(s) => s.contains("return"),
                other => return Err(Error::Type(format!("argument of type '{}' is not iterable", other.type_name())).into()),
            };
            if has_return {
                if line_number != self.line_number {
                    // `no_paramnames` is not defined
                    return Err(Error::Value("name 'no_paramnames' is not defined".into()).into());
                }
                self.write(" -> ");
                match ann(&annotate_dict, "return") {
                    Some(a) => self.write(&a),
                    None => {
                        let x = node.at(annotate_last - 1)?;
                        self.preorder(&x)?;
                    }
                }
            }
            self.println(":");
        }
        let tokens = scanned.tokens.clone();
        self.make_function3_tail(node, is_lambda, &co, &ast, &tokens, &scanned.customize, false)
    }

    /// `make_function3(self, node, is_lambda, nested=1, code_node=None)`
    pub fn make_function3(&mut self, node: &Node, is_lambda: bool, code_node: Option<Node>) -> R {
        ensure(node.at(-1)?.starts("MAKE_"))?;
        let lambda_index: Option<isize> = if self.v_ge(&[3, 0]) && self.v_le(&[3, 2]) {
            Some(-2)
        } else if self.v_ge(&[3, 3]) {
            Some(-3)
        } else {
            None
        };
        let args_node = node.at(-1)?;
        let mut annotate_dict: HashMap<String, String> = HashMap::new();
        let args_attr = attr_of(&args_node)?;
        let mut defparams: Vec<Node>;
        if let Obj::Tuple(items) = &args_attr {
            let pos_args = small_int(items.first().ok_or_else(|| Error::Index("tuple index out of range".into()))?)
                .ok_or_else(|| Error::NotImplemented("MAKE_FUNCTION attr item that is not an int".into()))?;
            let (kw_args, annotate_argc) = match items.len() {
                3 => (items[1].clone(), items[2].clone()),
                4 => {
                    let (kw_args, annotate_argc, closure) = (items[1].clone(), items[2].clone(), items[3].clone());
                    let mut i: isize = -4;
                    if closure.truthy() {
                        i -= 1;
                    }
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
                                let names = attr_of(&annotate_node.at(-2)?)?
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
                    if kw_args.truthy() {
                        let mut kw_node = node.at(i)?;
                        if kw_node.is("expr") {
                            kw_node = kw_node.at(0)?;
                        }
                        let _ = kw_node;
                    }
                    (kw_args, annotate_argc)
                }
                n => return Err(Error::Value(format!("unpacking of {} values", n)).into()),
            };
            let _ = (kw_args, annotate_argc);
            let have_kwargs = node.at(0)?.starts("kwarg") || node.at(0)?.is("no_kwargs");
            let lc_index: isize = if node.plen()? >= 4 { -4 } else { -3 };
            if node.plen()? > 2 && (have_kwargs || !node.at(lc_index)?.is("load_closure")) {
                let mut default_values_start: isize = 0;
                if node.at(0)?.is("no_kwargs") {
                    default_values_start += 1;
                }
                if node.at(default_values_start)?.is("kwarg") {
                    let li = lambda_index.ok_or_else(|| Error::Type("list indices must be integers or slices, not NoneType".into()))?;
                    ensure(node.at(li)?.is("LOAD_LAMBDA"))?;
                    let mut i = default_values_start;
                    defparams = Vec::new();
                    while node.at(i)?.is("kwarg") {
                        defparams.push(node.at(i)?.at(1)?);
                        i += 1;
                    }
                } else {
                    if node.at(default_values_start)?.is("kwargs") {
                        default_values_start += 1;
                    }
                    defparams = node.slice(Some(default_values_start), Some(default_values_start + pos_args as isize))?;
                }
            } else {
                defparams = node.slice(None, Some(pos_args as isize))?;
            }
        } else {
            let a = small_int(&args_attr).ok_or_else(|| Error::NotImplemented("MAKE_FUNCTION attr".into()))?;
            defparams = node.slice(None, Some(a as isize))?;
        }
        let mut code = None;
        if let (Some(li), true) = (lambda_index, is_lambda) {
            let ln = node.at(li)?;
            if ln.is_token() && iscode(&ln.attr()) {
                ensure(ln.is("LOAD_LAMBDA"))?;
                code = Some(ln.attr());
            }
        }
        let code = match code {
            Some(c) => c,
            None => attr_of(&code_node.ok_or_else(|| attribute("'NoneType' object has no attribute 'attr'"))?)?,
        };
        let co = match &code {
            Obj::Code(c) => c.clone(),
            _ => return Err(assertion("").into()),
        };
        let mut scanned = self.scan_code(&co)?;
        let mut argc = co.argcount.max(0) as usize;
        let mut kwonlyargcount = co.kwonlyargcount.max(0) as usize;
        let varnames = co.varnames.seq_items().unwrap_or_default();
        let mut paramnames = Vec::new();
        for k in 0..argc.min(varnames.len()) {
            paramnames.push(varname(&varnames, k)?);
        }
        let mut kwargs: Vec<String> = Vec::new();
        if kwonlyargcount > 0 {
            if is_lambda {
                for k in 0..kwonlyargcount {
                    paramnames.push(varname(&varnames, argc + k)?);
                }
            } else {
                for k in argc..(argc + kwonlyargcount).min(varnames.len()) {
                    kwargs.push(varname(&varnames, k)?);
                }
            }
        }
        paramnames.reverse();
        defparams.reverse();
        let none_in_names = co.names.seq_items().unwrap_or_default().iter().any(|n| py_eq(n, &Obj::str("None")));
        let ast = match self.build_ast(&mut scanned.tokens, &mut scanned.customize, &co, is_lambda, none_in_names, false) {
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
                let name = paramnames.get(k).ok_or_else(|| Error::Index("list index out of range".into()))?.clone();
                let value = self.traverse(defparam, Some(""), false)?;
                let mut result = match annotate_dict.get(&name) {
                    Some(a) if !a.is_empty() => format!("{}: {}={}", name, a, value),
                    _ => format!("{}={}", name, value),
                };
                if result.ends_with("= ") {
                    result.push_str("None");
                }
                params.push(result);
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
            let star_arg = varname(&varnames, argc + kwonlyargcount)?;
            match annotate_dict.get(&star_arg) {
                Some(a) => params.push(format!("*{}: {}", star_arg, a)),
                None => params.push(format!("*{}", star_arg)),
            }
            if is_lambda {
                params.reverse();
            } else {
                argc += 1;
            }
        } else if is_lambda && kwonlyargcount > 0 {
            params.insert(0, "*".into());
            kwonlyargcount = 0;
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
        let mut ends_in_comma = false;
        if kwonlyargcount > 0 {
            if co.flags & 4 == 0 {
                if argc > 0 {
                    self.write(", *, ");
                } else {
                    self.write("*, ");
                }
                ends_in_comma = true;
            } else if argc > 0 && !node.at(0)?.is("kwarg") {
                self.write(", ");
                ends_in_comma = true;
            }
            let _ = ends_in_comma;
            let mut kw_args: Vec<Option<String>> = vec![None; kwonlyargcount];
            let kw_nodes = if self.v_le(&[3, 3]) {
                node.at(0)?
            } else {
                let a0 = match &args_attr {
                    Obj::Tuple(t) => small_int(&t[0]).unwrap_or(0),
                    other => small_int(other).unwrap_or(0),
                };
                node.at(a0 as isize)?
            };
            if kw_nodes.is("kwargs") {
                for n in kw_nodes.children() {
                    let name = eval_name(&pattr_of(&n.at(0)?)?)?;
                    let default = self.traverse(&n.at(1)?, Some(""), false)?;
                    let idx = kwargs
                        .iter()
                        .position(|x| *x == name)
                        .ok_or_else(|| Error::Value(format!("{} is not in list", repr(&Obj::str(&name)))))?;
                    kw_args[idx] = Some(format!("{}={}", name, default));
                }
            }
            if !kw_nodes.is("kwarg") {
                // `del kw_args[i]` while enumerating a precomputed list
                let flags: Vec<bool> = kw_args.iter().map(|c| c.is_none()).collect();
                for (k, flag) in flags.into_iter().enumerate() {
                    if flag {
                        if k < kwargs.len() {
                            if k < kw_args.len() {
                                kw_args[k] = Some(kwargs[k].clone());
                            }
                        } else if k < kw_args.len() {
                            kw_args.remove(k);
                        } else {
                            return Err(Error::Index("list assignment index out of range".into()).into());
                        }
                    }
                }
                let mut out: Vec<String> = Vec::new();
                for (k, c) in kw_args.into_iter().enumerate() {
                    match c {
                        Some(c) => out.push(c),
                        None => {
                            return Err(Error::Type(format!("sequence item {}: expected str instance, NoneType found", k))
                                .into())
                        }
                    }
                }
                let joined = out.join(", ");
                self.write(&joined);
                ends_in_comma = false;
            }
        } else if argc == 0 {
            ends_in_comma = true;
        }
        if co.flags & 8 != 0 {
            if !ends_in_comma {
                self.write(", ");
            }
            let star_star_arg = varname(&varnames, argc + kwonlyargcount)?;
            match annotate_dict.get(&star_star_arg) {
                Some(a) => self.write(&format!("**{}: {}", star_star_arg, a)),
                None => self.write(&format!("**{}", star_star_arg)),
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
        let tokens = scanned.tokens.clone();
        let _ = node_truthy;
        self.make_function3_tail(node, is_lambda, &co, &ast, &tokens, &scanned.customize, true)
    }
}
