//! The actions that `customize_for_version` sets on the walker: `semantics/customize.py`,
//! `customize25.py`, `customize26_27.py`, `customize3.py`, `customize35.py`, `customize36.py`,
//! `customize37.py` and `customize38.py`. The table updates of these functions are in the
//! generated [`super::tables`], which also lists the actions that each version has.

use crate::error::{Error, Result};
use crate::pylib::obj::{py_eq, small_int, Obj};

use super::super::super::tree::Node;
use super::consts::*;
use super::helper::*;
use super::pysource::{attr_of, pattr_of, prune, Flow, Walker, R};

impl<'a> Walker<'a> {
    /// The action `n_<kind>` that `customize_for_version` set on the instance.
    pub fn instance_action(&mut self, kind: &str, node: &Node) -> R {
        let v37 = self.v_ge(&[3, 7]);
        match kind {
            "call" => {
                if self.v_lt(&[1, 4]) {
                    self.n_call14(node)
                } else if self.v_lt(&[3, 0]) {
                    self.n_call26(node)
                } else if self.v_lt(&[3, 2]) {
                    self.n_call30(node)
                } else if self.v_lt(&[3, 5]) {
                    self.n_call32(node)
                } else if !v37 {
                    self.n_call35(node)
                } else {
                    self.n_call(node)
                }
            }
            "exec_smt" => self.n_exec_stmt(node),
            "iftrue_stmt24" => {
                self.template("%c", vec![i(0)], node)?;
                self.default(node)?;
                prune()
            }
            "import_from" => {
                let pattr = pattr_of(&node.at(0)?)?;
                if Self::gt_zero(&pattr)? {
                    self.prefix_relative(node, &pattr)?;
                }
                self.default(node)
            }
            "tryfinallystmt" => {
                if self.v_lt(&[3, 0]) {
                    self.n_tryfinallystmt25(node)
                } else {
                    self.n_tryfinallystmt(node)
                }
            }
            "classdef3" => self.n_classdef3(node),
            "mkfunc_annotate" => self.n_mkfunc_annotate(node),
            "async_call" => {
                if v37 {
                    self.n_async_call(node)
                } else {
                    self.fwrite("async ");
                    let p = self.prec;
                    self.prec = 80;
                    self.template("%c(%P)", vec![i(0), t(vec![i(1), i(-4), s(", "), i(100)])], node)?;
                    self.prec = p;
                    prune()
                }
            }
            "build_list_unpack" => self.n_build_list_unpack(node),
            "function_def" => self.n_function_def(node),
            "mkfuncdeco0" => self.n_mkfuncdeco0(node),
            "unmapexpr" => self.n_unmapexpr(node),
            "tuple_unpack" => self.n_list_unpack(node),
            "build_tuple_unpack_with_call" => self.n_build_unpack_tuple_with_call(node),
            "build_map_unpack_with_call" => self.n_build_unpack_map_with_call(node),
            "classdef36" => self.n_classdef36(node),
            "call_ex_kw" => self.n_call_ex_kw(node),
            "call_ex_kw2" => self.n_call_ex_kw2(node),
            "call_ex_kw3" => self.call_ex_kw3(node),
            "call_ex_kw4" => self.call_ex_kw4(node),
            "call_kw36" => self.n_call_kw36(node),
            "except_suite_finalize" => self.n_except_suite_finalize(node),
            "formatted_value" => self.n_formatted_value(node),
            "formatted_value_attr" => self.n_formatted_value_attr(node),
            "formatted_value1" => self.n_formatted_value1(node),
            "formatted_value2" => self.n_formatted_value2(node),
            "joined_str" => self.n_joined_str(node),
            "list_comp_async" => {
                self.write("[");
                if node.at(0)?.is("load_closure") {
                    self.listcomp_closure3(node)?;
                } else {
                    self.comprehension_walk_newer(node, Some(3), 0, None)?;
                }
                self.write("]");
                prune()
            }
            "return_closure" => prune(),
            "starred" => self.n_starred(node),
            "assert_invert" => self.n_assert_invert(node),
            "attribute37" => self.n_attribute37(node),
            "c_with" => self.n_c_with(node),
            "c_except_suite" => self.n_c_except_suite(node),
            "compare_chained" | "c_compare_chained" => self.n_compare_chained(node),
            "importlist37" => self.n_importlist37(node),
            "testtrue" => self.n_testtrue(node),
            "except_return_value" => self.except_return_value(node),
            "try_except38r3" => self.try_except38r3(node),
            "list_afor" => self.n_list_afor(node),
            "set_afor" => self.n_set_afor(node),
            "formatted_value_debug" => self.n_formatted_value_debug(node),
            "suite_stmts_return" => self.n_suite_stmts_return(node),
            "call_kw_pypy37" => self.n_call_kw_pypy37(node),
            other => Err(Error::NotImplemented(format!("uncompyle6 action n_{}", other)).into()),
        }
    }

    /// `n_call` of customize.py (Python < 1.4)
    fn n_call14(&mut self, node: &Node) -> R {
        let expr = node.at(0)?;
        ensure(expr.is("expr"))?;
        let params = node.at(1)?;
        if params.is("tuple") {
            self.template("%p(", vec![t(vec![i(0), i(NO_PARENTHESIS_EVER)])], &expr)?;
            let mut sep = "";
            for param in params.slice(None, Some(-1))? {
                self.write(sep);
                self.preorder(&param)?;
                sep = ", ";
            }
            self.write(")");
        } else {
            self.template(
                "%p(%P)",
                vec![t(vec![i(0), s("expr"), i(100)]), t(vec![i(1), i(-1), s(", "), i(NO_PARENTHESIS_EVER)])],
                node,
            )?;
        }
        prune()
    }

    /// `n_call` of customize26_27.py
    fn n_call26(&mut self, node: &Node) -> R {
        let key = self.mapping_key(node)?;
        if key.is("CALL_FUNCTION_1") {
            let args_node = node.at(-2)?;
            if args_node.is("expr") && args_node.at(0)?.is("generator_exp") {
                node.set_kind("call_generator");
            }
        }
        self.default(node)
    }

    /// `n_call` of customize3.py for Python < 3.2
    fn n_call30(&mut self, node: &Node) -> R {
        let key = self.mapping_key(node)?;
        gen_function_parens_adjust(&key, node)?;
        self.default(node)
    }

    /// `n_call` of customize3.py for Python 3.2 to 3.4
    fn n_call32(&mut self, node: &Node) -> R {
        let key = self.mapping_key(node)?;
        if key.starts("CALL_FUNCTION_VAR_KW") {
        } else if key.starts("CALL_FUNCTION_VAR") {
            let argc = int_attr(&attr_of(&node.at(-1)?)?)?;
            let nargs = argc & 0xFF;
            let kwargs = (argc >> 8) & 0xFF;
            if kwargs != 0 {
                if nargs == 0 {
                    self.template("%c(*%c, %C)", vec![i(0), i(-2), t(vec![i(1), i(kwargs + 1), s(", ")])], node)?;
                } else {
                    self.template(
                        "%c(%C, *%c, %C)",
                        vec![i(0), t(vec![i(1), i(nargs + 1), s(", ")]), i(-2), t(vec![i(-2 - kwargs), i(-2), s(", ")])],
                        node,
                    )?;
                }
                return prune();
            }
        } else {
            gen_function_parens_adjust(&key, node)?;
        }
        self.default(node)
    }

    /// The `CALL_FUNCTION_VAR_KW` and `CALL_FUNCTION_VAR` branches of `n_call` of customize35.py
    /// and customize37.py; `Some` when the node is done.
    fn call_var(&mut self, node: &Node, key: &Node, p: i64) -> R<bool> {
        let opname = key.k();
        if opname.starts_with("CALL_FUNCTION_VAR_KW") {
            let entry = self
                .tables
                .r
                .get(&opname)
                .cloned()
                .ok_or_else(|| Error::Key(crate::pylib::obj::str_repr(&opname)))?;
            let e2 = entry.arg(2).cloned().ok_or_else(|| Error::Index("tuple index out of range".into()))?;
            let kwarg_pos = match &e2 {
                Arg::T(items) => match items.get(1) {
                    Some(Arg::I(v)) => *v as isize,
                    Some(_) => return Err(Error::NotImplemented("kwarg position that is not an int".into()).into()),
                    None => return Err(Error::Index("tuple index out of range".into()).into()),
                },
                Arg::S(_) => return Err(Error::NotImplemented("kwarg position from a string".into()).into()),
                _ => return Err(Error::Type(format!("'{}' object is not subscriptable", e2.type_name())).into()),
            };
            let mut kwarg_pos = kwarg_pos;
            let mut args_pos = kwarg_pos - 1;
            while node.at(kwarg_pos)?.is("kwarg") && kwarg_pos < node.plen()? as isize {
                let a = node.at(args_pos)?;
                let b = node.at(kwarg_pos)?;
                node.set(kwarg_pos, a)?;
                node.set(args_pos, b)?;
                args_pos = kwarg_pos;
                kwarg_pos += 1;
            }
            return Ok(false);
        }
        if opname.starts_with("CALL_FUNCTION_VAR") {
            let argc = int_attr(&attr_of(&node.at(-1)?)?)?;
            let nargs = argc & 0xFF;
            let kwargs = (argc >> 8) & 0xFF;
            if nargs > 0 {
                self.template("%c(%P, ", vec![i(0), t(vec![i(1), i(nargs + 1), s(", "), i(100)])], node)?;
            } else {
                self.template("%c(", vec![i(0)], node)?;
            }
            let mut args_node = node.at(-2)?;
            if args_node.is_in(&["pos_arg", "expr"]) {
                args_node = args_node.at(0)?;
            }
            if args_node.is("build_list_unpack") {
                let l = args_node.plen()? as i64 - 1;
                self.template("*%P)", vec![t(vec![i(0), i(l), s(", *"), i(100)])], &args_node)?;
            } else if node.plen()? as i64 - nargs > 3 {
                self.template("*%c, %P)", vec![i(nargs + 1), t(vec![i(nargs + kwargs + 1), i(-1), s(", "), i(100)])], node)?;
            } else {
                self.template("*%c)", vec![i(nargs + 1)], node)?;
            }
            self.prec = p;
            return prune();
        }
        Ok(true)
    }

    /// `n_call` of customize35.py
    fn n_call35(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 100;
        let key = self.mapping_key(node)?;
        if self.call_var(node, &key, p)? && !key.starts("CALL_FUNCTION_VAR") {
            gen_function_parens_adjust(&key, node)?;
        }
        self.prec = 100;
        self.default(node)
    }

    /// `n_tryfinallystmt` of customize25.py
    fn n_tryfinallystmt25(&mut self, node: &Node) -> R {
        let n10 = node.at(1)?.at(0)?;
        if n10.plen()? == 1 && n10.at(0)?.is("stmt") {
            let x = n10.at(0)?.at(0)?;
            if x.is("try_except") {
                x.set_kind("tf_try_except");
            }
            if x.is("tryelsestmt") {
                x.set_kind("tf_tryelsestmt");
            }
        }
        self.default(node)
    }

    /// `n_classdef3` of customize3.py
    fn n_classdef3(&mut self, node: &Node) -> R {
        ensure(self.v_ge(&[3, 0]) && self.v_lt(&[3, 6]))?;
        let cclass = self.currentclass.clone();
        let mut subclass_info: Option<Node> = None;
        let mut subclass_code: Option<Obj> = None;
        let deco2 = node.is("classdefdeco2");
        let class_name;
        let build_class;
        if deco2 {
            class_name = if self.v_lt(&[3, 4]) { attr_of(&node.at(2)?.at(0)?)? } else { attr_of(&node.at(1)?.at(2)?)? };
            build_class = node.clone();
        } else {
            class_name = attr_of(&node.at(1)?.at(0)?)?;
            build_class = node.at(0)?;
        }
        ensure(build_class.at(1)?.is("mkfunc"))?;
        let mkfunc = build_class.at(1)?;
        if mkfunc.at(0)?.is_in(&["kwargs", "no_kwargs"]) {
            if self.v_lt(&[3, 3]) {
                for n in mkfunc.children() {
                    if n.is_token() && iscode(&n.attr()) {
                        subclass_code = Some(n.attr());
                        break;
                    } else if n.is("expr") {
                        subclass_code = Some(attr_of(&n.at(0)?)?);
                    }
                }
            } else {
                for n in mkfunc.children() {
                    if n.is_token() && iscode(&n.attr()) {
                        subclass_code = Some(n.attr());
                        break;
                    }
                }
            }
            subclass_info = Some(if deco2 { node.clone() } else { node.at(0)? });
        } else if build_class.at(1)?.at(0)?.is("load_closure") {
            let load_closure = build_class.at(1)?;
            if load_closure.at(-3)?.is_token() {
                subclass_code = Some(attr_of(&find_code_node(&load_closure, -3)?)?);
            } else if load_closure.at(-2)?.is_token() {
                subclass_code = Some(attr_of(&find_code_node(&load_closure, -2)?)?);
            } else {
                return Err(runtime("Internal Error n_classdef: cannot find class body").into());
            }
            subclass_info = Some(build_class.clone());
        } else {
            subclass_code = Some(if mkfunc.at(0)?.is_in(&["no_kwargs", "kwargs"]) {
                attr_of(&mkfunc.at(1)?)?
            } else {
                attr_of(&mkfunc.at(0)?)?
            });
            subclass_info = Some(if deco2 { node.clone() } else { node.at(0)? });
        }
        if deco2 {
            self.write("\n");
        } else {
            self.write("\n\n");
        }
        let cname = py_str(&class_name);
        self.currentclass = Some(cname.clone());
        let indent = self.indent();
        self.write_n(&[&indent, "class ", &cname]);
        let si = subclass_info.ok_or_else(|| attribute("'NoneType' object has no attribute 'kind'"))?;
        self.print_super_classes3(&si)?;
        self.println(":");
        self.indent_more(TAB);
        let code = subclass_code.ok_or_else(|| super::n_actions::unbound("subclass_code"))?;
        self.build_class(&code)?;
        self.indent_less(TAB);
        self.currentclass = cclass;
        if self.param_stack.len() > 1 {
            self.write("\n\n");
        } else {
            self.write("\n\n\n");
        }
        prune()
    }

    /// `n_mkfunc_annotate` of customize3.py
    fn n_mkfunc_annotate(&mut self, node: &Node) -> R {
        let ii: isize = if node.at(-2)?.is("EXTENDED_ARG") { -1 } else { 0 };
        let code_node = if self.v_lt(&[3, 3]) { node.at(-2 + ii)? } else { node.at(-3 + ii)? };
        self.indent_more(TAB);
        let mut annotate_last: isize = -1;
        let n = node.plen()? as isize;
        let mut k = n - 1;
        while k >= 0 {
            annotate_last = k;
            if node.at(k)?.is("annotate_tuple") {
                break;
            }
            k -= 1;
        }
        let f = self.fvalue();
        let tail: String = {
            let c: Vec<char> = f.chars().collect();
            c[c.len().saturating_sub(4)..].iter().collect()
        };
        if tail == "def " {
            let co = attr_of(&code_node)?;
            let Obj::Code(co) = &co else {
                return Err(attribute(format!("'{}' object has no attribute 'co_name'", co.type_name())).into());
            };
            let name = get_code_name(co)?;
            self.write(&name);
        }
        self.make_function3_annotate(node, false, Some(code_node), annotate_last)?;
        if self.param_stack.len() > 1 {
            self.write("\n\n");
        } else {
            self.write("\n\n\n");
        }
        self.indent_less(TAB);
        prune()
    }
}

/// `FSTRING_CONVERSION_MAP.get(key, "")`
fn fstring_conversion(key: &Obj) -> Result<&'static str> {
    match key {
        Obj::List(_) | Obj::Dict(_) | Obj::Set(_) => {
            return Err(Error::Type(format!("unhashable type: '{}'", key.type_name())))
        }
        _ => {}
    }
    Ok(if py_eq(key, &Obj::int(1)) {
        "!s"
    } else if py_eq(key, &Obj::int(2)) {
        "!r"
    } else if py_eq(key, &Obj::int(3)) {
        "!a"
    } else if py_eq(key, &Obj::str("X")) {
        ":X"
    } else {
        ""
    })
}

/// `escape_format`
fn escape_format(s: &str) -> String {
    s.replace('\r', "\\r").replace('\n', "\\n").replace("'''", "\"\"\"")
}

/// `len(obj)` of an attribute value.
fn obj_len(o: &Obj) -> Result<usize> {
    match o {
        Obj::Tuple(t) => Ok(t.len()),
        Obj::List(l) => Ok(l.borrow().len()),
        Obj::Str(s) => Ok(s.chars().count()),
        Obj::Bytes(b) => Ok(b.len()),
        Obj::Set(s) | Obj::FrozenSet(s) => Ok(s.len()),
        Obj::Dict(d) => Ok(d.borrow().len()),
        other => Err(Error::Type(format!("object of type '{}' has no len()", other.type_name()))),
    }
}

/// `obj[k]` of an attribute value that is a tuple.
fn obj_item(o: &Obj, k: usize) -> Result<Obj> {
    match o {
        Obj::Tuple(t) => t.get(k).cloned().ok_or_else(|| Error::Index("tuple index out of range".into())),
        Obj::List(l) => l.borrow().get(k).cloned().ok_or_else(|| Error::Index("list index out of range".into())),
        Obj::Str(s) => s
            .chars()
            .nth(k)
            .map(|c| Obj::str(&c.to_string()))
            .ok_or_else(|| Error::Index("string index out of range".into())),
        other => Err(Error::Type(format!("'{}' object is not subscriptable", other.type_name()))),
    }
}

/// An `int` attribute, for the bit operations on it.
fn int_attr(o: &Obj) -> Result<i64> {
    small_int(o).ok_or_else(|| Error::NotImplemented(format!("attribute {} where an int is expected", o.type_name())))
}

/// `s[1:-1]` of a Python string.
fn inner(s: &str) -> String {
    let n = s.chars().count();
    if n < 2 {
        return String::new();
    }
    s.chars().skip(1).take(n - 2).collect()
}

impl<'a> Walker<'a> {
    /// `n_tryfinallystmt` (customize3.py)
    pub fn n_tryfinallystmt(&mut self, node: &Node) -> R {
        let suite_stmts = node.at(1)?.at(0)?;
        if suite_stmts.plen()? == 1 && suite_stmts.at(0)?.is("stmt") {
            let stmt = suite_stmts.at(0)?;
            let try_something = stmt.at(0)?;
            if try_something.is("try_except") {
                try_something.set_kind("tf_try_except");
            }
            if try_something.starts("tryelsestmt") {
                if try_something.is("tryelsestmtl3") {
                    try_something.set_kind("tf_tryelsestmtl3");
                } else {
                    try_something.set_kind("tf_tryelsestmt");
                }
            }
        }
        self.default(node)
    }

    /// `call36_tuple`
    pub fn call36_tuple(&mut self, node: &Node) -> Result<usize> {
        ensure(node.is("tuple"))?;
        let flat_elems = flatten_list(&node.slice(None, Some(-1))?)?;
        self.indent_more(INDENT_PER_LEVEL);
        let mut sep = String::new();
        for elem in &flat_elems {
            if elem.is_in(&["ROT_THREE", "EXTENDED_ARG"]) {
                continue;
            }
            ensure(elem.is("expr"))?;
            let line_number = self.line_number;
            let value = self.trav(elem)?;
            if line_number != self.line_number {
                sep.push('\n');
                sep.push_str(&self.indent());
                sep.push_str(IPL1);
            }
            self.write_n(&[&sep, &value]);
            sep = ", ".into();
        }
        self.indent_less(INDENT_PER_LEVEL);
        Ok(flat_elems.len())
    }

    /// `call36_dict`
    pub fn call36_dict(&mut self, node: &Node) -> Result<()> {
        let p = self.prec;
        self.prec = 100;
        self.indent_more(INDENT_PER_LEVEL);
        let mut sep = IPL1.to_string();
        let mut line_number = self.line_number;
        if node.at(0)?.starts("kvlist") {
            let kv_node = node.at(0)?;
            let ll = kv_node.children();
            let mut i = 0usize;
            let mut length = ll.len();
            if kv_node.at(-1)?.starts("BUILD_MAP") {
                length -= 1;
            }
            while i < length {
                let s = sep.clone();
                self.write(&s);
                let name = self.traverse(&ll[i], Some(""), false)?;
                let name = inner(&name);
                if i > 0 {
                    let ind = format!("{}{}", self.indent(), IPL1);
                    line_number = self.indent_if_source_nl(line_number, &ind);
                }
                line_number = self.line_number;
                self.write_n(&[&name, "="]);
                let ind = format!("{}{}", self.indent(), " ".repeat(name.chars().count() + 2));
                let next = ll.get(i + 1).ok_or_else(|| Error::Index("list index out of range".into()))?;
                let value = self.traverse(next, Some(&ind), false)?;
                self.write(&value);
                sep = ", ".into();
                if line_number != self.line_number {
                    sep.push('\n');
                    sep.push_str(&self.indent());
                    sep.push_str(IPL1);
                    line_number = self.line_number;
                }
                i += 2;
            }
        } else if node.at(-1)?.starts("BUILD_CONST_KEY_MAP") {
            let keys_node = node.at(-2)?;
            let keys = attr_of(&keys_node)?;
            ensure(keys_node.is("LOAD_CONST") && matches!(keys, Obj::Tuple(_)))?;
            let count = int_attr(&attr_of(&node.at(-1)?)?)?;
            for i in 0..count.max(0) as usize {
                let s = sep.clone();
                self.write(&s);
                let k = py_str(&obj_item(&keys, i)?);
                self.write_n(&[&k, "="]);
                let value = self.traverse(&node.at(i as isize)?, Some(""), false)?;
                self.write(&value);
                sep = ", ".into();
                if line_number != self.line_number {
                    sep.push('\n');
                    sep.push_str(&self.indent());
                    sep.push_str(IPL1);
                    line_number = self.line_number;
                }
            }
        } else {
            self.write("**");
            match self.default(node) {
                Ok(()) | Err(Flow::Prune) => {}
                Err(Flow::Err(e)) => return Err(e),
            }
        }
        self.prec = p;
        self.indent_less(INDENT_PER_LEVEL);
        Ok(())
    }

    /// `n_assert_invert`
    pub fn n_assert_invert(&mut self, node: &Node) -> R {
        let testtrue = node.at(0)?;
        ensure(testtrue.is("testtrue"))?;
        testtrue.set_kind("assert");
        self.default(&testtrue)
    }

    /// `n_async_call`
    pub fn n_async_call(&mut self, node: &Node) -> R {
        self.fwrite("async ");
        node.set_kind("call");
        let p = self.prec;
        self.prec = 80;
        self.template("%c(%P)", vec![i(0), t(vec![i(1), i(-4), s(", "), i(100)])], node)?;
        self.prec = p;
        node.set_kind("async_call");
        prune()
    }

    /// `n_attribute37`
    pub fn n_attribute37(&mut self, node: &Node) -> R {
        let expr = node.at(0)?;
        ensure(expr.is("expr"))?;
        if expr.at(0)?.is("LOAD_CONST") {
            node.set_kind("attribute_w_parens");
        }
        self.default(node)
    }

    /// `n_build_list_unpack`
    pub fn n_build_list_unpack(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 100;
        let lastnode = node.pop()?;
        let lastnodetype = lastnode.k();
        let mut last_was_star = self.fvalue().ends_with('*');
        let endchar = if lastnodetype.starts_with("BUILD_LIST") {
            self.write("[");
            "]"
        } else {
            ""
        };
        let flat_elems = flatten_list(&node.children())?;
        self.indent_more(INDENT_PER_LEVEL);
        let mut sep = String::new();
        for elem in flat_elems {
            if elem.is_in(&["ROT_THREE", "EXTENDED_ARG"]) {
                continue;
            }
            ensure(elem.is("expr"))?;
            let line_number = self.line_number;
            let mut use_star = true;
            let mut value = self.trav(&elem)?;
            if value.starts_with('(') {
                ensure(value.ends_with(')'))?;
                use_star = false;
                value = inner(&value).trim_end_matches(' ').to_string();
                if !value.is_empty() && value.ends_with(',') {
                    value.pop();
                }
            }
            if line_number != self.line_number {
                sep.push('\n');
                sep.push_str(&self.indent());
                sep.push_str(IPL1);
            } else if !sep.is_empty() {
                sep.push(' ');
            }
            if !last_was_star && use_star {
                sep.push('*');
            } else {
                last_was_star = false;
            }
            self.write_n(&[&sep, &value]);
            sep = ",".into();
        }
        self.write(endchar);
        self.indent_less(INDENT_PER_LEVEL);
        self.prec = p;
        prune()
    }

    /// `n_c_with`
    pub fn n_c_with(&mut self, node: &Node) -> R {
        let target = if node.plen()? == 1 && node.at(0)?.is("with") {
            node.at(0)?
        } else {
            node.set_kind("with");
            node.clone()
        };
        self.default(&target)
    }

    /// `n_c_except_suite`
    pub fn n_c_except_suite(&mut self, node: &Node) -> R {
        let node_len = node.plen()?;
        if node_len == 1 && node.at(0)?.is_in(&["except_suite", "c_returns"]) {
            let n0 = node.at(0)?;
            self.default(&n0)?;
        } else if node.at(1)?.is_in(&["c_suite_stmts", "c_except_suite"]) {
            let n = node.at(1)?.at(0)?;
            self.template("%+%c%-", vec![i(0)], &n)?;
            return prune();
        }
        Ok(())
    }

    /// `n_call`
    pub fn n_call(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 100;
        let key = self.mapping_key(node)?;
        let opname = key.k();
        if opname.starts_with("CALL_FUNCTION_VAR") {
            self.call_var(node, &key, p)?;
            self.prec = p;
            return self.default(node);
        }
        let last_is_digit = opname.chars().last().is_some_and(|c| c.is_ascii_digit());
        if opname == "CALL_FUNCTION_1" || !last_is_digit {
            let template = if node.at(0)?.at(0)?.is("lambda_body") { "(%c)(%p)" } else { "%c(%p)" };
            let yp = self.tables.prec("yield") - 1;
            self.template(template, vec![t(vec![i(0), s("expr")]), t(vec![i(1), i(yp)])], node)?;
            self.prec = p;
            return prune();
        }
        // gen_function_parens_adjust returns at once: the key is not CALL_FUNCTION_1 here
        self.prec = p;
        self.default(node)
    }

    /// `n_classdef36` (also `n_classdef`, `n_classdefdeco2`)
    pub fn n_classdef36(&mut self, node: &Node) -> R {
        let cclass = self.currentclass.clone();
        let mut subclass_info: Option<Node> = None;
        let mut subclass_code: Option<Obj> = None;
        let class_name: Obj;
        let build_class;
        let deco2 = node.is("classdefdeco2");
        if deco2 {
            let a = attr_of(&node.at(1)?.at(1)?)?;
            if let Obj::Str(s) = &a {
                let mut name = s.to_string();
                if self.is_pypy && name.find("<locals>").is_some_and(|k| k > 0) {
                    name = name.split('.').last().unwrap_or("").to_string();
                }
                class_name = Obj::str(&name);
            } else {
                class_name = attr_of(&node.at(1)?.at(2)?)?;
            }
            build_class = node.clone();
        } else {
            build_class = node.at(0)?;
            if build_class.is("build_class_kw") {
                let mkfunc = build_class.at(1)?;
                ensure(mkfunc.is("mkfunc"))?;
                subclass_info = Some(build_class.clone());
                let m0 = mkfunc.at(0)?;
                if m0.is_token() && iscode(&m0.attr()) {
                    subclass_code = Some(m0.attr());
                } else {
                    ensure(m0.is("load_closure"))?;
                    let c = attr_of(&mkfunc.at(1)?)?;
                    ensure(iscode(&c))?;
                    subclass_code = Some(c);
                }
            }
            let code_node = if build_class.at(1)?.at(0)?.is("load_closure") {
                build_class.at(1)?.at(1)?
            } else {
                build_class.at(1)?.at(0)?
            };
            class_name = match attr_of(&code_node)? {
                Obj::Code(c) => c.name.clone(),
                other => return Err(attribute(format!("'{}' object has no attribute 'co_name'", other.type_name())).into()),
            };
        }
        ensure(build_class.at(1)?.is("mkfunc"))?;
        let mkfunc = build_class.at(1)?;
        if mkfunc.at(0)?.is_in(&["kwargs", "no_kwargs"]) {
            for n in mkfunc.children() {
                if n.is_token() && iscode(&n.attr()) {
                    subclass_code = Some(n.attr());
                    break;
                }
            }
            subclass_info = Some(if deco2 { node.clone() } else { node.at(0)? });
        } else if build_class.at(1)?.at(0)?.is("load_closure") {
            let load_closure = build_class.at(1)?;
            subclass_code = None;
            for i in -4..-1 {
                let c = load_closure.at(i)?;
                if c.is("LOAD_CODE") {
                    subclass_code = Some(attr_of(&c)?);
                    break;
                }
            }
            if subclass_code.is_none() {
                return Err(runtime("Internal Error n_classdef: cannot find class body").into());
            }
            if build_class.at(3)?.is_tree() {
                if subclass_info.is_none() {
                    subclass_info = Some(build_class.at(3)?);
                }
            } else if build_class.at(2)?.is_tree() {
                subclass_info = Some(build_class.at(2)?);
            } else {
                return Err(runtime("Internal Error n_classdef: cannot superclass name").into());
            }
        } else if deco2 {
            subclass_info = Some(node.clone());
            subclass_code = Some(attr_of(&build_class.at(1)?.at(0)?)?);
        } else if subclass_info.is_none() {
            if mkfunc.at(0)?.is_in(&["no_kwargs", "kwargs"]) {
                subclass_code = Some(attr_of(&mkfunc.at(1)?)?);
            } else {
                subclass_code = Some(attr_of(&mkfunc.at(0)?)?);
            }
            subclass_info = Some(if deco2 { node.clone() } else { node.at(0)? });
        }
        if deco2 {
            self.write("\n");
        } else {
            self.write("\n\n");
        }
        let cname = py_str(&class_name);
        self.currentclass = Some(cname.clone());
        let indent = self.indent();
        self.write_n(&[&indent, "class ", &cname]);
        match &subclass_info {
            Some(si) => self.print_super_classes3(si)?,
            None => return Err(Error::Type("object of type 'NoneType' has no len()".into()).into()),
        }
        self.println(":");
        self.indent_more(TAB);
        let Some(code) = subclass_code else {
            return Err(Error::Value(
                "cannot access local variable 'subclass_code' where it is not associated with a value".into(),
            )
            .into());
        };
        self.build_class(&code)?;
        self.indent_less(TAB);
        self.currentclass = cclass;
        if self.param_stack.len() > 1 {
            self.write("\n\n");
        } else {
            self.write("\n\n\n");
        }
        prune()
    }

    /// `n_compare_chained` (also `n_c_compare_chained`)
    pub fn n_compare_chained(&mut self, node: &Node) -> R {
        let n0 = node.at(0)?;
        if n0.is_in(&["c_compare_chained37", "c_compare_chained37_false", "compare_chained37", "compare_chained37_false"]) {
            self.default(&n0)
        } else {
            self.default(node)
        }
    }

    /// `n_importlist37`
    pub fn n_importlist37(&mut self, node: &Node) -> R {
        if node.plen()? == 1 {
            return self.default(node);
        }
        let n = node.plen()? as i64 - 1;
        let mut i_ = -1i64;
        let mut k = n;
        while k >= 0 {
            i_ = k;
            if !node.at(k as isize)?.is("ROT_TWO") {
                break;
            }
            k -= 1;
        }
        self.template("%C", vec![t(vec![i(0), i(i_ + 1), s(", ")])], node)?;
        prune()
    }

    /// `n_call_kw36`
    pub fn n_call_kw36(&mut self, node: &Node) -> R {
        self.template("%p(", vec![t(vec![i(0), i(100)])], node)?;
        let keys = attr_of(&node.at(-2)?)?;
        let num_kwargs = obj_len(&keys)? as isize;
        let n = node.plen()? as isize;
        let num_posargs = n - (num_kwargs + 2);
        check(n >= num_kwargs + 1, || "not enough parameters keyword-tuple values".into())?;
        let mut sep = String::new();
        let mut line_number = self.line_number;
        for k in 1..num_posargs.max(1) {
            let s_ = sep.clone();
            self.write(&s_);
            self.preorder(&node.at(k)?)?;
            if line_number != self.line_number {
                sep = format!(",\n{}  ", self.indent());
            } else {
                sep = ", ".into();
            }
            line_number = self.line_number;
        }
        let mut k = num_posargs;
        let mut j = 0usize;
        while k < n - 2 {
            let s_ = sep.clone();
            self.write(&s_);
            let key = obj_item(&keys, j)?;
            let Obj::Str(key) = key else {
                return Err(Error::Type(format!(
                    "unsupported operand type(s) for +: '{}' and 'str'",
                    key.type_name()
                ))
                .into());
            };
            let ks = format!("{}=", key);
            self.write(&ks);
            self.preorder(&node.at(k)?)?;
            if line_number != self.line_number {
                sep = format!(",\n{}  ", self.indent());
            } else {
                sep = ", ".into();
            }
            k += 1;
            j += 1;
        }
        self.write(")");
        prune()
    }

    /// `is_async_fn`
    fn is_async_fn(&self, node: &Node) -> Result<bool> {
        let n0 = node.at(0)?;
        let mut code_node = n0.at(0)?;
        for n in n0.children() {
            if n.is_token() && iscode(&n.attr()) {
                code_node = n;
                break;
            }
        }
        Ok(match code_node.code_attr() {
            Some(c) => c.flags & 0x380 != 0,
            None => false,
        })
    }

    /// `n_function_def`
    pub fn n_function_def(&mut self, node: &Node) -> R {
        if self.is_async_fn(node)? {
            self.template("\n\n%|async def %c\n", vec![i(-2)], node)?;
        } else {
            self.default(node)?;
        }
        prune()
    }

    /// `n_mkfuncdeco0`
    pub fn n_mkfuncdeco0(&mut self, node: &Node) -> R {
        if self.is_async_fn(node)? {
            self.template("%|async def %c\n", vec![i(0)], node)?;
        } else {
            self.default(node)?;
        }
        prune()
    }

    /// `n_unmapexpr`
    pub fn n_unmapexpr(&mut self, node: &Node) -> R {
        let n0 = node.at(0)?;
        let last_n = n0.at(-1)?;
        for n in n0.children() {
            self.preorder(&n)?;
            if !node_eq(&n, &last_n) {
                self.fwrite(", **");
            }
        }
        prune()
    }

    /// `n_list_unpack` (as `n_tuple_unpack`)
    pub fn n_list_unpack(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 100;
        let lastnode = node.pop()?;
        let lastnodetype = lastnode.k();
        let mut last_was_star = self.fvalue().ends_with('*');
        let endchar;
        if lastnodetype.starts_with("BUILD_LIST") {
            self.write("[");
            endchar = "]";
        } else if lastnodetype.starts_with("BUILD_TUPLE") {
            let mut no_parens = false;
            for n in node.children() {
                if n.is("expr") && n.at(0)?.starts("slice") {
                    no_parens = true;
                    break;
                }
            }
            if no_parens {
                endchar = "";
            } else {
                self.write("(");
                endchar = ")";
            }
        } else if lastnodetype.starts_with("BUILD_SET") {
            self.write("{");
            endchar = "}";
        } else if lastnodetype.starts_with("BUILD_MAP_UNPACK") {
            self.write("{*");
            endchar = "}";
        } else if lastnodetype.starts_with("ROT_TWO") {
            self.write("(");
            endchar = ")";
        } else {
            return Err(Error::Type("Internal Error: n_build_list expects list, tuple, set, or unpack".into()).into());
        }
        let flat_elems = flatten_list(&node.children())?;
        self.indent_more(INDENT_PER_LEVEL);
        let mut sep = String::new();
        for elem in flat_elems {
            if elem.is_in(&["ROT_THREE", "EXTENDED_ARG"]) {
                continue;
            }
            ensure(elem.is("expr"))?;
            let line_number = self.line_number;
            let mut value = self.trav(&elem)?;
            if elem.at(0)?.is("tuple") {
                let first = value.chars().next().ok_or_else(|| Error::Index("string index out of range".into()))?;
                ensure(first == '(')?;
                ensure(value.ends_with(')'))?;
                value = inner(&value);
                let last = value.chars().last().ok_or_else(|| Error::Index("string index out of range".into()))?;
                if last == ',' {
                    value.pop();
                }
            } else {
                value = format!("*{}", value);
            }
            if line_number != self.line_number {
                sep.push('\n');
                sep.push_str(&self.indent());
                sep.push_str(IPL1);
            } else if !sep.is_empty() {
                sep.push(' ');
            }
            if last_was_star {
                last_was_star = false;
            }
            self.write_n(&[&sep, &value]);
            sep = ",".into();
        }
        let _ = last_was_star;
        if py_eq(&attr_of(&lastnode)?, &Obj::int(1)) && lastnodetype.starts_with("BUILD_TUPLE") {
            self.write(",");
        }
        self.write(endchar);
        self.indent_less(INDENT_PER_LEVEL);
        self.prec = p;
        prune()
    }

    /// `n_build_unpack_tuple_with_call` (as `n_build_tuple_unpack_with_call`)
    pub fn n_build_unpack_tuple_with_call(&mut self, node: &Node) -> R {
        let mut n = node.at(0)?;
        if n.is("expr") {
            n = n.at(0)?;
        }
        let (first, mut sep);
        if n.is("tuple") {
            self.call36_tuple(&n)?;
            first = 1;
            sep = ", *";
        } else if n.is("LOAD_STR") {
            let value = self.format_pos_args(&n)?;
            self.fwrite(&value);
            first = 1;
            sep = ", *";
        } else {
            first = 0;
            sep = "*";
        }
        let buwc = node.at(-1)?;
        ensure(buwc.starts("BUILD_TUPLE_UNPACK_WITH_CALL"))?;
        for n in node.slice(Some(first), Some(-1))? {
            self.fwrite(sep);
            self.preorder(&n)?;
            sep = ", *";
        }
        prune()
    }

    /// `n_build_unpack_map_with_call` (as `n_build_map_unpack_with_call`)
    pub fn n_build_unpack_map_with_call(&mut self, node: &Node) -> R {
        let mut n = node.at(0)?;
        if n.is("expr") {
            n = n.at(0)?;
        }
        let (first, mut sep);
        if n.is("dict") {
            self.call36_dict(&n)?;
            first = 1;
            sep = ", **";
        } else {
            first = 0;
            sep = "**";
        }
        for n in node.slice(Some(first), Some(-1))? {
            self.fwrite(sep);
            self.preorder(&n)?;
            sep = ", **";
        }
        prune()
    }

    /// The format of `n_call_ex_kw` and `n_call_ex_kw2`.
    fn call_ex_fmt(value: &str) -> String {
        if value.is_empty() {
            "%c(%p)".into()
        } else {
            format!("%c{}%p)", format!("({}, ", value).replace('%', "%%"))
        }
    }

    /// `n_call_ex_kw`
    pub fn n_call_ex_kw(&mut self, node: &Node) -> R {
        let expr = node.at(1)?;
        ensure(expr.is("expr"))?;
        let value = self.format_pos_args(&expr)?;
        let fmt = Self::call_ex_fmt(&value);
        self.template(
            &fmt,
            vec![t(vec![i(0), s("expr")]), t(vec![i(2), s("build_map_unpack_with_call"), i(100)])],
            node,
        )?;
        prune()
    }

    /// `n_call_ex_kw2`
    pub fn n_call_ex_kw2(&mut self, node: &Node) -> R {
        ensure(node.at(1)?.is("build_tuple_unpack_with_call"))?;
        let value = self.format_pos_args(&node.at(1)?)?;
        let fmt = Self::call_ex_fmt(&value);
        self.template(
            &fmt,
            vec![t(vec![i(0), s("expr")]), t(vec![i(2), s("build_map_unpack_with_call"), i(100)])],
            node,
        )?;
        prune()
    }

    /// `call_ex_kw3` (as `n_call_ex_kw3`)
    pub fn call_ex_kw3(&mut self, node: &Node) -> R {
        self.preorder(&node.at(0)?)?;
        self.write("(");
        let value = self.format_pos_args(&node.at(1)?.at(0)?)?;
        if !value.is_empty() {
            self.write(&value);
            self.write(", ");
        }
        self.write("*");
        self.preorder(&node.at(1)?.at(1)?)?;
        self.write(", ");
        let mut kwargs = node.at(2)?;
        if kwargs.is("expr") && !kwargs.at(0)?.is("dict") {
            kwargs = kwargs.at(0)?;
        }
        if kwargs.is("dict") {
            self.call36_dict(&kwargs)?;
        } else {
            self.write("**");
            self.preorder(&kwargs)?;
        }
        self.write(")");
        prune()
    }

    /// `call_ex_kw4` (as `n_call_ex_kw4`)
    pub fn call_ex_kw4(&mut self, node: &Node) -> R {
        self.preorder(&node.at(0)?)?;
        self.write("(");
        let args = node.at(1)?.at(0)?;
        if args.is("tuple") {
            if self.call36_tuple(&args)? > 0 {
                self.write(", ");
            }
        } else {
            self.write("*");
            self.preorder(&args)?;
            self.write(", ");
        }
        let mut kwargs = node.at(2)?;
        if kwargs.is("expr") {
            kwargs = kwargs.at(0)?;
        }
        let call_function_ex = node.at(-1)?;
        ensure(call_function_ex.is("CALL_FUNCTION_EX_KW") || (self.v_ge(&[3, 6]) && call_function_ex.is("CALL_FUNCTION_EX")))?;
        let a = int_attr(&attr_of(&call_function_ex)?)?;
        let use_dict = a & 1 != 0
            && (kwargs.is_tree() && !kwargs.is("attribute"))
            && !kwargs.is("call_kw36")
            && !kwargs.at(0)?.starts("kvlist");
        if use_dict {
            self.call36_dict(&kwargs)?;
        } else {
            self.write("**");
            self.preorder(&kwargs)?;
        }
        self.write(")");
        prune()
    }

    /// `format_pos_args`
    pub fn format_pos_args(&mut self, node: &Node) -> Result<String> {
        let mut value = self.traverse(node, Some(""), false)?;
        if value.starts_with('(') {
            ensure(value.ends_with(')'))?;
            value = inner(&value).trim_end_matches(' ').to_string();
            if !value.is_empty() && value.ends_with(',') {
                value.pop();
            }
        }
        Ok(value)
    }

    /// `n_except_suite_finalize`
    pub fn n_except_suite_finalize(&mut self, node: &Node) -> R {
        if node.at(1)?.is("returns") && self.hide_internal {
            self.indent_more(TAB);
            self.preorder(&node.at(1)?)?;
            self.indent_less(TAB);
        } else {
            self.default(node)?;
        }
        prune()
    }

    /// `n_formatted_value`
    pub fn n_formatted_value(&mut self, node: &Node) -> R {
        let n0 = node.at(0)?;
        if n0.is_in(&["LOAD_STR", "LOAD_CONST"]) {
            let value = attr_of(&n0)?;
            if matches!(value, Obj::Tuple(_)) {
                self.write_obj(&value);
            } else {
                match &value {
                    Obj::Str(s) => {
                        let e = escape_string(s);
                        self.write(&e);
                    }
                    other => {
                        return Err(attribute(format!("'{}' object has no attribute 'find'", other.type_name())).into())
                    }
                }
            }
            prune()
        } else {
            self.default(node)
        }
    }

    /// `f_conversion`
    fn f_conversion(&self, node: &Node) -> Result<&'static str> {
        let fmt_node = node.at(1)?;
        let data = if fmt_node.is("expr") && fmt_node.at(0)?.is("LOAD_STR") {
            attr_of(&fmt_node.at(0)?)?
        } else {
            attr_of(&fmt_node)?
        };
        fstring_conversion(&data)
    }

    /// `n_formatted_value_attr`
    pub fn n_formatted_value_attr(&mut self, node: &Node) -> R {
        self.f_conversion(node)?;
        let fmt_node = node.at(3)?;
        if fmt_node.is("expr") && fmt_node.at(0)?.is("LOAD_STR") {
            match attr_of(&fmt_node.at(0)?)? {
                Obj::Str(s) => {
                    let _ = escape_format(&s);
                }
                other => {
                    return Err(attribute(format!("'{}' object has no attribute 'replace'", other.type_name())).into())
                }
            }
        }
        self.default(node)
    }

    /// `n_formatted_value1`
    pub fn n_formatted_value1(&mut self, node: &Node) -> R {
        let expr = node.at(0)?;
        ensure(expr.is("expr"))?;
        let conversion = self.f_conversion(node)?;
        let f_str;
        if self.in_format_string.as_deref().is_some_and(|s| !s.is_empty() && s != "formatted_value1") {
            let value = self.traverse(&expr, Some(""), false)?;
            let first = value.chars().next().ok_or_else(|| Error::Index("string index out of range".into()))?;
            let text =
                if first == '{' { format!("{{ {}{} }}", value, conversion) } else { format!("{{{}{}}}", value, conversion) };
            f_str = escape_string(&text);
        } else {
            let old = std::mem::replace(&mut self.in_format_string, Some("formatted_value1".into()));
            let value = self.traverse(&expr, Some(""), false)?;
            self.in_format_string = old;
            f_str = format!("f{}", escape_string(&format!("{{{}{}}}", value, conversion)));
        }
        self.write(&f_str);
        prune()
    }

    /// The conversion of a `FORMAT_VALUE_ATTR` with a format spec.
    fn format_spec_conversion(&mut self, attr: i64, spec: &Node) -> Result<String> {
        if attr & 4 != 0 {
            let fmt = strip_quotes(&self.traverse(spec, Some(""), false)?);
            let attr_flags = attr & 3;
            if attr_flags != 0 {
                Ok(format!("{}:{}", fstring_conversion(&Obj::int(attr_flags))?, fmt))
            } else {
                Ok(format!(":{}", fmt))
            }
        } else {
            Ok(fstring_conversion(&Obj::int(attr))?.to_string())
        }
    }

    /// `n_formatted_value2`
    pub fn n_formatted_value2(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 100;
        let expr = node.at(0)?;
        ensure(expr.is("expr"))?;
        let old = std::mem::replace(&mut self.in_format_string, Some("formatted_value2".into()));
        let value = self.traverse(&expr, Some(""), false)?;
        let format_value_attr = node.at(-1)?;
        ensure(format_value_attr.is("FORMAT_VALUE_ATTR"))?;
        let attr = int_attr(&attr_of(&format_value_attr)?)?;
        let conversion = if attr & 4 != 0 {
            ensure(node.at(1)?.is("expr"))?;
            self.format_spec_conversion(attr, &node.at(1)?)?
        } else {
            fstring_conversion(&Obj::int(attr))?.to_string()
        };
        self.in_format_string = old;
        let f_str = format!("f{}", escape_string(&format!("{{{}{}}}", value, conversion)));
        self.write(&f_str);
        self.prec = p;
        prune()
    }

    /// `n_joined_str`
    pub fn n_joined_str(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 100;
        let old = std::mem::replace(&mut self.in_format_string, Some("joined_str".into()));
        let mut result = String::new();
        for expr in node.slice(None, Some(-1))? {
            ensure(expr.is("expr"))?;
            let mut value = self.traverse(&expr, Some(""), false)?;
            if expr.at(0)?.starts("formatted_value") {
                if value.starts_with('f') {
                    value = value[1..].to_string();
                }
            } else {
                if !expr.at(0)?.is("LOAD_STR") {
                    if expr.at(0)?.is("LOAD_CONST") {
                        // `isinstance(expr[0].attr, unicode)`: see temp/bugs/uncompyle6_semantics.md
                        return Err(Error::Value("name 'unicode' is not defined".into()).into());
                    }
                    return Err(assertion("").into());
                }
                value = value.replace('{', "{{").replace('}', "}}");
            }
            result.push_str(&strip_quotes(&value));
        }
        self.in_format_string = old;
        if self.in_format_string.as_deref().is_some_and(|s| !s.is_empty()) {
            self.write(&result);
        } else {
            let s = format!("f{}", escape_string(&result));
            self.write(&s);
        }
        self.prec = p;
        prune()
    }

    /// `n_starred`
    pub fn n_starred(&mut self, node: &Node) -> R {
        let node_len = node.plen()?;
        ensure(node_len > 0)?;
        let mut pos_args = node.at(0)?;
        if pos_args.is("expr") {
            pos_args = pos_args.at(0)?;
        }
        let star_start;
        if pos_args.is("tuple") {
            let build_tuple = pos_args.at(0)?;
            let tuple_len = if build_tuple.starts("BUILD_TUPLE") { 0 } else { node_len - 1 };
            star_start = 1;
            self.template("%C", vec![t(vec![i(0), i(-1), s(", ")])], &pos_args)?;
            if tuple_len == 0 {
                self.write("*()");
                return prune();
            }
            self.write(", ");
        } else {
            star_start = 0;
        }
        if node_len > 1 {
            self.template("*%C", vec![t(vec![i(star_start), i(-1), s(", *")])], node)?;
        } else {
            self.template("*%c", vec![t(vec![i(star_start), s("expr")])], node)?;
        }
        prune()
    }

    /// `n_set_afor` (customize37.py and customize38.py)
    pub fn n_set_afor(&mut self, node: &Node) -> R {
        if node.plen()? == 2 {
            self.template(
                " async for %[1]{%c} in %c",
                vec![t(vec![i(1), s("store")]), t(vec![i(0), s("get_aiter")])],
                node,
            )?;
        } else {
            return Err(Error::Type("SourceWalker.template_engine() takes 3 positional arguments but 5 were given".into())
                .into());
        }
        prune()
    }

    /// `n_testtrue`
    pub fn n_testtrue(&mut self, node: &Node) -> R {
        let compare_chained37 = node.at(0)?;
        if compare_chained37.is("compare_chained37") && compare_chained37.at(1)?.is("compare_chained_middleb_37") {
            let middle = compare_chained37.at(1)?;
            if middle.plen()? > 2 && middle.at(-2)?.is("JUMP_FORWARD") {
                node.set_kind("testfalse");
            }
        }
        self.default(node)
    }

    /// `except_return_value` (customize38.py)
    pub fn except_return_value(&mut self, node: &Node) -> R {
        if node.at(0)?.is("POP_BLOCK") {
            let n1 = node.at(1)?;
            self.default(&n1)?;
        } else {
            self.template("%|return %c\n", vec![t(vec![i(0), s("expr")])], node)?;
        }
        prune()
    }

    /// `try_except38r3` (customize38.py)
    pub fn try_except38r3(&mut self, node: &Node) -> R {
        self.template("%|try:\n%+%c\n%-", vec![t(vec![i(1), s("suite_stmts_opt")])], node)?;
        let cond_except_stmts_opt = node.at(5)?;
        ensure(cond_except_stmts_opt.is("cond_except_stmts_opt"))?;
        for child in cond_except_stmts_opt.children() {
            if child.is("cond_except_stmt") && child.at(0)?.is("except_cond1") {
                self.template("%c\n", vec![t(vec![i(0), s("except_cond1")]), t(vec![i(1), s("expr")])], &child)?;
                self.template("%+%c%-\n", vec![t(vec![i(1), s("except_stmts")])], &child)?;
            }
        }
        self.template("%+%c%-\n", vec![t(vec![i(7), s("return")])], node)?;
        prune()
    }

    /// `n_list_afor` (customize38.py)
    pub fn n_list_afor(&mut self, node: &Node) -> R {
        if node.plen()? == 2 {
            self.comprehension_walk_newer(node, Some(0), -5, None)?;
        } else {
            let list_iter_index = if node.at(2)?.is("list_iter") { 2 } else { 3 };
            self.template(
                " async for %[1]{%c} in %c%[1]{%c}",
                vec![
                    t(vec![i(1), s("store")]),
                    t(vec![i(0), s("get_aiter")]),
                    t(vec![i(list_iter_index), s("list_iter")]),
                ],
                node,
            )?;
        }
        prune()
    }

    /// `n_formatted_value_debug` (customize38.py)
    pub fn n_formatted_value_debug(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 100;
        let formatted_value = node.at(1)?;
        let value_equal = py_str(&attr_of(&node.at(0)?)?);
        ensure(formatted_value.starts("formatted_value"))?;
        let old = std::mem::replace(&mut self.in_format_string, Some(formatted_value.k()));
        let format_value_attr = node.at(-1)?;
        let mut post_str = String::new();
        if node.at(-1)?.is("BUILD_STRING_3") {
            let post_load_str = node.at(-2)?;
            post_str = strip_quotes(&self.traverse(&post_load_str, Some(""), false)?);
        }
        let f_str;
        if format_value_attr.is("FORMAT_VALUE_ATTR") {
            let attr = int_attr(&attr_of(&format_value_attr)?)?;
            let conversion = if attr & 4 != 0 {
                self.format_spec_conversion(attr, &node.at(3)?)?
            } else {
                fstring_conversion(&Obj::int(attr))?.to_string()
            };
            f_str = format!("f{}", escape_string(&format!("{{{}{}}}{}", value_equal, conversion, post_str)));
        } else {
            let f_conversion = self.traverse(&formatted_value, Some(""), false)?;
            let rest: String = f_conversion.chars().skip(1).collect();
            let conversion = strip_quotes(&rest);
            f_str = format!("f{}", escape_string(&format!("{}{}{}", value_equal, conversion, post_str)));
        }
        self.write(&f_str);
        self.in_format_string = old;
        self.prec = p;
        prune()
    }

    /// `n_suite_stmts_return` (customize38.py)
    pub fn n_suite_stmts_return(&mut self, node: &Node) -> R {
        if node.plen()? > 1 {
            ensure(node.plen()? == 2)?;
            self.template(
                "%c\n%|return %c",
                vec![t(vec![i(0), t(vec![s("_stmts"), s("suite_stmts")])]), t(vec![i(1), s("expr")])],
                node,
            )?;
        } else {
            self.template("%|return %c", vec![t(vec![i(0), s("expr")])], node)?;
        }
        prune()
    }

    /// `n_call_kw_pypy37` (customize.py)
    pub fn n_call_kw_pypy37(&mut self, node: &Node) -> R {
        self.template("%p(", vec![t(vec![i(0), i(NO_PARENTHESIS_EVER)])], node)?;
        ensure(node.at(-1)?.is("CALL_METHOD_KW"))?;
        let arg_count = int_attr(&attr_of(&node.at(-1)?)?)?;
        let kw_names = node.at(-2)?;
        ensure(kw_names.is("pypy_kw_keys"))?;
        let kwargs_names = attr_of(&kw_names.at(0)?)?;
        let kwarg_count = obj_len(&kwargs_names)? as i64;
        let pos_argc = arg_count - kwarg_count;
        let flat_elems = flatten_list(&node.slice(Some(1), Some(-2))?)?;
        let n = flat_elems.len() as i64;
        if n != arg_count {
            return Err(Error::NotImplemented("assertion message with the text of a tree".into()).into());
        }
        let mut sep = String::new();
        for k in 0..pos_argc.max(0) {
            let elem = flat_elems.get(k as usize).ok_or_else(|| Error::Index("list index out of range".into()))?;
            let line_number = self.line_number;
            let value = self.trav(elem)?;
            if line_number != self.line_number {
                sep.push('\n');
                sep.push_str(&self.indent());
                sep.push_str(IPL1);
            }
            let s_ = format!("{}{}", sep, value);
            self.write(&s_);
            sep = ", ".into();
        }
        ensure(n >= kwarg_count)?;
        let mut j = pos_argc;
        for k in 0..kwarg_count {
            let elem = flat_elems.get(j as usize).ok_or_else(|| Error::Index("list index out of range".into()))?;
            j += 1;
            ensure(elem.is("expr"))?;
            let line_number = self.line_number;
            let value = self.trav(elem)?;
            if line_number != self.line_number {
                sep.push('\n');
                sep.push_str(&self.indent());
                sep.push_str(IPL1);
            }
            let name = py_str(&obj_item(&kwargs_names, k as usize)?);
            let s_ = format!("{}{}={}", sep, name, value);
            self.write(&s_);
            sep = ", ".into();
        }
        self.write(")");
        prune()
    }
}
