//! `semantics/n_actions.py`: the `n_*` actions of `NonterminalActions`, and the dispatch of
//! `GenericASTTraversal.preorder` to the actions that `customize_for_version` sets on the
//! instance (which take priority) and to the ones of the class.

use crate::error::{Error, Result};
use crate::pylib::obj::{py_eq, repr, small_int, Obj};

use super::super::super::tree::Node;
use super::consts::*;
use super::helper::*;
use super::pysource::{attr_of, pattr_of, prune, Walker, R};

impl<'a> Walker<'a> {
    /// `hasattr(self, "n_" + kind)` and the call, else `self.default(node)`.
    pub fn dispatch(&mut self, node: &Node) -> R {
        let kind = node.kind();
        if self.tables.has_action(&kind) {
            return self.instance_action(&kind, node);
        }
        match &*kind {
            "alias" | "alias37" => self.n_alias(node),
            "assign" => self.n_assign(node),
            "assign2" => self.n_assign_n(node, 2),
            "assign3" => self.n_assign_n(node, 3),
            "attribute" => self.n_attribute(node),
            "bin_op" => self.n_bin_op(node),
            "build_slice2" => self.n_build_slice2(node),
            "build_slice3" => self.n_build_slice3(node),
            "classdef" | "classdefdeco2" => self.n_classdef(node),
            "const_list" => self.n_const_list(node),
            "delete_subscript" | "store_subscript" | "subscript" => self.n_delete_subscript(node),
            "dict" => self.n_dict(node),
            "docstring" => self.n_docstring(node),
            "elifelsestmtr" => self.n_elifelsestmtr(node),
            "except_cond2" => self.n_except_cond2(node),
            "exec_stmt" => self.n_exec_stmt(node),
            "expr" | "return_expr_or_cond" => self.n_expr(node),
            "generator_exp" | "genexpr_func" | "generator_exp_async" => self.n_generator_exp(node),
            "ifelsestmtr" | "ifelsestmtr2" => self.n_ifelsestmtr(node),
            "import_from" | "import_from_star" => self.n_import_from_class(node),
            "lambda_body" => self.n_lambda_body(node),
            "list" | "set" | "build_set" | "tuple" => self.n_list(node),
            "list_comp" => self.n_list_comp(node),
            "list_comp_pypy27" => self.n_list_comp_pypy27(node),
            "mkfunc" => self.n_mkfunc(node),
            "return" => self.n_return(node),
            "return_expr" => self.n_return_expr(node),
            "return_expr_lambda" => self.n_return_expr_lambda(node),
            "return_if_stmt" => self.n_return_if_stmt(node),
            "set_comp" | "dict_comp" => self.n_set_comp(node),
            "set_comp_async" | "dict_comp_async" => self.n_set_comp_async(node),
            "str" => self.n_str(node),
            "store" => self.n_store(node),
            "unpack" | "unpack_w_parens" => self.n_unpack(node),
            "yield" => self.n_yield(node),
            "LOAD_CONST" => self.n_load_const(node),
            _ => self.default(node),
        }
    }

    /// `n_alias` (also `n_alias37`)
    fn n_alias(&mut self, node: &Node) -> R {
        if self.v_le(&[2, 1]) {
            if node.plen()? == 2 {
                let store = node.at(1)?;
                ensure(store.is("store"))?;
                let sp = pattr_of(&store.at(0)?)?;
                let np = pattr_of(&node.at(0)?)?;
                if py_eq(&sp, &np) {
                    let s = format!("import {}\n", py_str(&np));
                    self.write(&s);
                } else {
                    let s = format!("import {} as {}\n", py_str(&np), py_str(&sp));
                    self.write(&s);
                }
            }
            return prune();
        }
        let store_node = node.at(-1)?.at(-1)?;
        ensure(store_node.starts("STORE_"))?;
        let iname = pattr_of(&node.at(0)?)?;
        let sname = pattr_of(&store_node)?;
        let (Obj::Str(iname), Obj::Str(sname)) = (&iname, &sname) else {
            return Err(Error::NotImplemented("import alias with names that are not strings".into()).into());
        };
        if (!iname.is_empty() && iname == sname) || iname.starts_with(&format!("{}.", sname)) {
            self.write(iname);
        } else {
            self.write_n(&[iname, " as ", sname]);
        }
        prune()
    }

    /// `n_assign`
    fn n_assign(&mut self, node: &Node) -> R {
        if self.v_ge(&[3, 0]) && self.v_le(&[3, 2]) && node.plen()? == 2 {
            let n00 = node.at(0)?.at(0)?;
            if n00.is("LOAD_FAST")
                && py_eq(&pattr_of(&n00)?, &Obj::str("__locals__"))
                && node.at(1)?.at(0)?.is("STORE_LOCALS")
            {
                return prune();
            }
        }
        self.default(node)
    }

    /// `n_assign2`, `n_assign3`
    fn n_assign_n(&mut self, node: &Node, k: isize) -> R {
        for n in node.slice(Some(-k), None)? {
            if n.at(0)?.is("unpack") {
                n.at(0)?.set_kind("unpack_w_parens");
            }
        }
        self.default(node)
    }

    /// `n_attribute`
    fn n_attribute(&mut self, node: &Node) -> R {
        let n0 = node.at(0)?;
        if n0.is("LOAD_CONST") || (n0.is("expr") && n0.at(0)?.is("LOAD_CONST")) {
            node.set_kind("attribute_w_parens");
        }
        self.default(node)
    }

    /// `n_bin_op`
    fn n_bin_op(&mut self, node: &Node) -> R {
        self.preorder(&node.at(0)?)?;
        self.write(" ");
        self.preorder(&node.at(-1)?)?;
        self.write(" ");
        self.prec -= 1;
        self.preorder(&node.at(1)?)?;
        self.prec += 1;
        prune()
    }

    /// `n_build_slice2`
    fn n_build_slice2(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = NO_PARENTHESIS_EVER;
        if !node.at(0)?.is_none_tree()? {
            self.preorder(&node.at(0)?)?;
        }
        self.write(":");
        if !node.at(1)?.is_none_tree()? {
            self.preorder(&node.at(1)?)?;
        }
        self.prec = p;
        prune()
    }

    /// `n_build_slice3`
    fn n_build_slice3(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = NO_PARENTHESIS_EVER;
        if !node.at(0)?.is_none_tree()? {
            self.preorder(&node.at(0)?)?;
        }
        self.write(":");
        if !node.at(1)?.is_none_tree()? {
            self.preorder(&node.at(1)?)?;
        }
        self.write(":");
        if !node.at(2)?.is_none_tree()? {
            self.preorder(&node.at(2)?)?;
        }
        self.prec = p;
        prune()
    }

    /// `n_classdef` (also `n_classdefdeco2`)
    fn n_classdef(&mut self, node: &Node) -> R {
        if self.v_ge(&[3, 6]) {
            self.instance_action("classdef36", node)?;
        } else if self.v_ge(&[3, 0]) {
            self.instance_action("classdef3", node)?;
        }
        let cclass = self.currentclass.clone();
        let deco2 = node.is("classdefdeco2");
        let build_class = if deco2 { node.clone() } else { node.at(0)? };
        let build_list = build_class.at(1)?.at(0)?;
        let subclass_code;
        let class_name;
        let bm3 = build_class.at(-3)?;
        if bm3.at(0)?.is_token() {
            subclass_code = attr_of(&bm3.at(0)?)?;
            class_name = pattr_of(&build_class.at(0)?)?;
        } else if bm3.is("mkfunc") && deco2 && bm3.at(0)?.is("load_closure") {
            // (hasattr on a node whose first child is a tree is false)
            subclass_code = attr_of(&bm3.at(1)?)?;
            class_name = pattr_of(&bm3.at(0)?.at(0)?)?;
        } else if node.at(0)?.at(0)?.is_token() {
            subclass_code = attr_of(&bm3.at(1)?)?;
            class_name = pattr_of(&node.at(0)?.at(0)?)?;
        } else {
            return Err(runtime("Internal Error n_classdef: cannot find class name").into());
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
        self.print_super_classes(&build_list)?;
        self.println(":");
        self.indent_more(TAB);
        self.build_class(&subclass_code)?;
        self.indent_less(TAB);
        self.currentclass = cclass;
        if self.param_stack.len() > 1 {
            self.write("\n\n");
        } else {
            self.write("\n\n\n");
        }
        prune()
    }

    /// The value of an `ADD_VALUE` element in `n_const_list`.
    fn const_list_value(elem: &Node, dict: bool) -> Result<String> {
        let t = elem.tok().ok_or_else(|| attribute("'SyntaxTree' object has no attribute 'optype'"))?;
        let optype = t.optype.as_deref();
        Ok(if matches!(optype, Some("local") | Some("name")) {
            py_str(&t.attr)
        } else if optype == Some("const") && !t.attr.is_str() {
            py_str(&t.attr)
        } else if dict {
            repr(&t.pattr)
        } else {
            repr(&t.attr)
        })
    }

    /// `n_const_list`
    fn n_const_list(&mut self, node: &Node) -> R {
        let p = self.prec;
        let lastnodetype = node.at(2)?.k();
        let flat_elems = node.at(1)?;
        let is_dict = lastnodetype.ends_with("DICT");
        let endchar;
        if lastnodetype.ends_with("LIST") {
            self.write("[");
            endchar = "]";
        } else if lastnodetype.ends_with("SET") || is_dict {
            self.write("{");
            endchar = "}";
        } else {
            return Err(Error::Type(format!(
                "Internal Error: n_const_list expects dict, list set, or set; got {}",
                lastnodetype
            ))
            .into());
        }
        self.indent_more(INDENT_PER_LEVEL);
        let mut sep = String::new();
        let mut line_len = self.indent().chars().count();
        if is_dict {
            let keys = attr_of(&flat_elems.at(-1)?)?;
            let Obj::Tuple(keys) = keys else {
                return Err(assertion("").into());
            };
            ensure(keys.len() + 1 == flat_elems.plen()?)?;
            for (k, elem) in flat_elems.slice(None, Some(-1))?.iter().enumerate() {
                ensure(elem.is("ADD_VALUE"))?;
                let value = Self::const_list_value(elem, true)?;
                if let Some(ls) = elem.linestart() {
                    if ls != self.line_number {
                        let next_indent = format!("{}{}", self.indent(), IPL1);
                        line_len = next_indent.chars().count();
                        sep.push('\n');
                        sep.push_str(&next_indent);
                        self.line_number = ls;
                    } else if !sep.is_empty() {
                        sep.push_str(", ");
                    }
                } else if line_len > 80 {
                    let next_indent = format!("{}{}", self.indent(), IPL1);
                    line_len = next_indent.chars().count();
                    sep.push('\n');
                    sep.push_str(&next_indent);
                }
                let skv = format!("{}{}: {}", sep, repr(&keys[k]), value);
                line_len += skv.chars().count();
                self.write(&skv);
                sep = ", ".into();
            }
        } else {
            for elem in flat_elems.children() {
                let elem = if elem.is("add_value") { elem.at(0)? } else { elem };
                let value = if elem.is("ADD_VALUE") {
                    Self::const_list_value(&elem, false)?
                } else {
                    ensure(elem.is("ADD_VALUE_VAR"))?;
                    py_str(&pattr_of(&elem)?)
                };
                if let Some(ls) = elem.linestart() {
                    if ls != self.line_number {
                        let next_indent = format!("{}{}", self.indent(), IPL1);
                        line_len += next_indent.chars().count();
                        sep.push('\n');
                        sep.push_str(&next_indent);
                        self.line_number = ls;
                    } else {
                        if !sep.is_empty() {
                            sep.push(' ');
                        }
                        line_len += sep.chars().count();
                    }
                } else if line_len > 80 {
                    let next_indent = format!("{}{}", self.indent(), IPL1);
                    line_len = next_indent.chars().count();
                    sep.push('\n');
                    sep.push_str(&next_indent);
                }
                line_len += sep.chars().count() + value.chars().count() + 1;
                self.write_n(&[&sep, &value]);
                sep = ", ".into();
            }
        }
        self.write(endchar);
        self.indent_less(INDENT_PER_LEVEL);
        self.prec = p;
        prune()
    }

    /// `n_delete_subscript` (also `n_store_subscript`, `n_subscript`)
    fn n_delete_subscript(&mut self, node: &Node) -> R {
        let m2 = node.at(-2)?;
        if m2.at(0)?.is("build_list") && m2.at(0)?.at(-1)?.starts("BUILD_TUPLE") && !m2.at(0)?.at(-1)?.is("BUILD_TUPLE_0")
        {
            m2.at(0)?.set_kind("build_tuple2");
        }
        self.default(node)
    }

    /// `sep += "\n" + self.indent + INDENT_PER_LEVEL[:-1]`
    fn nl_sep(&self, sep: &mut String) {
        sep.push('\n');
        sep.push_str(&self.indent());
        sep.push_str(IPL1);
    }

    /// `n_dict`
    fn n_dict(&mut self, node: &Node) -> R {
        if node.plen()? == 1 && node.at(0)?.is("const_list") {
            self.preorder(&node.at(0)?)?;
            return prune();
        }
        let p = self.prec;
        self.prec = self.tables.prec("dict");
        self.indent_more(INDENT_PER_LEVEL);
        let mut sep = IPL1.to_string();
        if !node.at(0)?.is("dict_entry") {
            self.write("{");
        }
        let mut line_number = self.line_number;
        if self.v_ge(&[3, 0]) && !self.is_pypy {
            if node.at(0)?.starts("kvlist") {
                let kv_node = node.at(0)?;
                let ll = kv_node.children();
                let mut length = ll.len();
                if kv_node.at(-1)?.starts("BUILD_MAP") {
                    length -= 1;
                }
                let mut i = 0usize;
                while i < length {
                    let s = sep.clone();
                    self.write(&s);
                    let name = self.traverse(&ll[i], Some(""), false)?;
                    if i > 0 {
                        let ind = format!("{}{}", self.indent(), IPL1);
                        line_number = self.indent_if_source_nl(line_number, &ind);
                    }
                    line_number = self.line_number;
                    self.write_n(&[&name, ": "]);
                    let ind = format!("{}{}", self.indent(), " ".repeat(name.chars().count() + 2));
                    let next = ll.get(i + 1).ok_or_else(|| Error::Index("list index out of range".into()))?;
                    let value = self.traverse(next, Some(&ind), false)?;
                    self.write(&value);
                    sep = ", ".into();
                    if line_number != self.line_number {
                        self.nl_sep(&mut sep);
                        line_number = self.line_number;
                    }
                    i += 2;
                }
            } else if node.plen()? > 1 && node.at(1)?.starts("kvlist") {
                let mut kv_node = node.at(1)?;
                let mut ll = kv_node.children();
                if !ll.is_empty() && ll[0].is("kv3") {
                    kv_node = node.at(1)?.at(0)?;
                    ll = kv_node.children();
                }
                let mut i = 0usize;
                while i < ll.len() {
                    let s = sep.clone();
                    self.write(&s);
                    let next = ll.get(i + 1).ok_or_else(|| Error::Index("list index out of range".into()))?;
                    let name = self.traverse(next, Some(""), false)?;
                    if i > 0 {
                        let ind = format!("{}{}", self.indent(), IPL1);
                        line_number = self.indent_if_source_nl(line_number, &ind);
                    }
                    line_number = self.line_number;
                    self.write_n(&[&name, ": "]);
                    let ind = format!("{}{}", self.indent(), " ".repeat(name.chars().count() + 2));
                    let value = self.traverse(&ll[i], Some(&ind), false)?;
                    self.write(&value);
                    sep = ", ".into();
                    if line_number != self.line_number {
                        self.nl_sep(&mut sep);
                        line_number = self.line_number;
                    } else {
                        sep.push(' ');
                    }
                    i += 3;
                }
            } else if node.at(-1)?.starts("BUILD_CONST_KEY_MAP") {
                let keys = pattr_of(&node.at(-2)?)?;
                let values = node.slice(None, Some(-2))?;
                let keys = match &keys {
                    Obj::Tuple(t) => t.as_ref().clone(),
                    other => {
                        return Err(Error::NotImplemented(format!(
                            "BUILD_CONST_KEY_MAP keys of type {}",
                            other.type_name()
                        ))
                        .into())
                    }
                };
                for (key, value) in keys.iter().zip(values.iter()) {
                    let s = sep.clone();
                    self.write(&s);
                    self.write(&repr(key));
                    line_number = self.line_number;
                    self.write(":");
                    let v = self.trav(&value.at(0)?)?;
                    self.write(&v);
                    sep = ", ".into();
                    if line_number != self.line_number {
                        self.nl_sep(&mut sep);
                        line_number = self.line_number;
                    } else {
                        sep.push(' ');
                    }
                }
                if sep.starts_with(",\n") {
                    let s = sep[1..].to_string();
                    self.write(&s);
                }
            } else if node.at(0)?.starts("dict_entry") {
                ensure(self.v_ge(&[3, 5]))?;
                let n0 = node.at(0)?;
                let l = n0.plen()? as i64;
                self.template("%C", vec![t(vec![i(0), i(l), s(", **")])], &n0)?;
                sep = String::new();
            } else if node.at(-1)?.starts("BUILD_MAP_UNPACK") || node.at(-1)?.starts("dict_entry") {
                ensure(self.v_ge(&[3, 5]))?;
                let kwargs = attr_of(&node.at(-1)?)?;
                let kwargs = small_int(&kwargs)
                    .ok_or_else(|| Error::NotImplemented("BUILD_MAP_UNPACK with an attr that is not an int".into()))?;
                self.template("**%C", vec![t(vec![i(0), i(kwargs), s(", **")])], node)?;
                sep = String::new();
            }
            if node.at(0)?.is("COLLECTION_START") {
                let key_value_pairs = node.at(1)?;
                let linestart = |n: &Node| -> Result<Option<i64>> {
                    match n.tok() {
                        Some(t) => Ok(t.linestart),
                        None => Err(attribute("'SyntaxTree' object has no attribute 'linestart'")),
                    }
                };
                for pair in key_value_pairs.children() {
                    let kv = pair.children();
                    if kv.len() != 2 {
                        return Err(Error::Value(if kv.len() < 2 {
                            format!("not enough values to unpack (expected 2, got {})", kv.len())
                        } else {
                            "too many values to unpack (expected 2)".into()
                        })
                        .into());
                    }
                    let (key, value) = (&kv[0], &kv[1]);
                    if let Some(l) = linestart(key)? {
                        line_number = l;
                    }
                    if line_number != self.line_number {
                        self.nl_sep(&mut sep);
                        self.line_number = line_number;
                    }
                    let s_ = sep.clone();
                    self.write(&s_);
                    let kp = pattr_of(key)?;
                    self.write_obj(&kp);
                    self.write(": ");
                    if let Some(l) = linestart(value)? {
                        line_number = l;
                    }
                    if line_number != self.line_number {
                        self.nl_sep(&mut sep);
                        self.line_number = line_number;
                    } else {
                        sep.push(' ');
                    }
                    let vp = pattr_of(value)?;
                    self.write_obj(&vp);
                    sep = ", ".into();
                }
                if sep.starts_with(",\n") {
                    let s_ = sep[1..].to_string();
                    self.write(&s_);
                }
            }
        } else {
            let indent = format!("{}  ", self.indent());
            line_number = self.line_number;
            if node.at(0)?.starts("BUILD_MAP") {
                let kv_node = if node.plen()? > 1 && node.at(1)?.is_in(&["kvlist", "kvlist_n"]) {
                    node.at(1)?.children()
                } else {
                    node.slice(Some(1), None)?
                };
                self.kv_map(&kv_node, &sep, line_number, &indent)?;
            } else {
                sep = String::new();
                let opname = node.at(-1)?.k();
                if self.is_pypy && self.v_ge(&[3, 5]) {
                    if opname.starts_with("BUILD_CONST_KEY_MAP") {
                        let keys = attr_of(&node.at(-2)?)?;
                        let keys = keys
                            .seq_items()
                            .ok_or_else(|| Error::NotImplemented("BUILD_CONST_KEY_MAP keys that are not a tuple".into()))?;
                        for (k, key) in keys.iter().enumerate() {
                            let value = self.traverse(&node.at(k as isize)?, Some(""), false)?;
                            let ks = py_str(key);
                            let s_ = sep.clone();
                            self.write_n(&[&s_, &ks, ": ", &value]);
                            sep = ", ".into();
                            if line_number != self.line_number {
                                sep.push('\n');
                                sep.push_str(&self.indent());
                                sep.push_str("  ");
                                line_number = self.line_number;
                            }
                        }
                    } else {
                        let list_node = if opname.starts_with("kvlist") { node.at(0)? } else { node.clone() };
                        ensure(list_node.at(-1)?.starts("BUILD_MAP"))?;
                        let n = list_node.plen()? as isize - 1;
                        let mut k = 0isize;
                        while k < n {
                            let key = self.traverse(&list_node.at(k)?, Some(""), false)?;
                            let value = self.traverse(&list_node.at(k + 1)?, Some(""), false)?;
                            let s_ = sep.clone();
                            self.write_n(&[&s_, &key, ": ", &value]);
                            sep = ", ".into();
                            if line_number != self.line_number {
                                sep.push('\n');
                                sep.push_str(&self.indent());
                                sep.push_str("  ");
                                line_number = self.line_number;
                            }
                            k += 2;
                        }
                    }
                } else if opname.starts_with("kvlist") {
                    let kv = node.at(-1)?.children();
                    self.kv_map(&kv, &sep, line_number, &indent)?;
                }
            }
        }
        if sep.starts_with(",\n") {
            let s = sep[1..].to_string();
            self.write(&s);
        }
        if !node.at(0)?.is("dict_entry") {
            self.write("}");
        }
        self.indent_less(INDENT_PER_LEVEL);
        self.prec = p;
        prune()
    }

    /// `n_docstring`
    fn n_docstring(&mut self, node: &Node) -> R {
        let indent = self.indent();
        let doc_node = node.at(0)?;
        let attr = attr_of(&doc_node)?;
        let docstring = if attr.truthy() {
            if !attr.is_str() {
                return prune();
            }
            attr
        } else {
            pattr_of(&node.at(0)?)?
        };
        self.print_docstring(&indent, &docstring)?;
        prune()
    }

    /// `n_elifelsestmtr`
    fn n_elifelsestmtr(&mut self, node: &Node) -> R {
        let return_stmts_node;
        if node.at(2)?.is("COME_FROM") {
            return_stmts_node = node.at(3)?;
            node.set_kind("elifelsestmtr2");
        } else {
            return_stmts_node = node.at(2)?;
        }
        if return_stmts_node.plen()? != 2 {
            self.default(node)?;
        }
        for n in return_stmts_node.at(0)?.children() {
            if !(n.at(0)?.is("ifstmt") && n.at(0)?.at(1)?.at(0)?.is("return_if_stmts")) {
                return self.default(node);
            }
        }
        let indent = self.indent();
        self.write_n(&[&indent, "elif "]);
        self.preorder(&node.at(0)?)?;
        self.println(":");
        self.indent_more(TAB);
        self.preorder(&node.at(1)?)?;
        self.indent_less(TAB);
        for n in return_stmts_node.at(0)?.children() {
            n.at(0)?.set_kind("elifstmt");
            self.preorder(&n)?;
        }
        let indent = self.indent();
        self.println_n(&[&indent, "else:"]);
        self.indent_more(TAB);
        self.preorder(&return_stmts_node.at(1)?)?;
        self.indent_less(TAB);
        prune()
    }

    /// `n_except_cond2`
    fn n_except_cond2(&mut self, node: &Node) -> R {
        let unpack_node = if node.at(-1)?.is("come_from_opt") { -3 } else { -2 };
        if node.at(unpack_node)?.at(0)?.is("unpack") {
            node.at(unpack_node)?.at(0)?.set_kind("unpack_w_parens");
        }
        self.default(node)
    }

    /// `n_exec_stmt`
    pub fn n_exec_stmt(&mut self, node: &Node) -> R {
        let indent = self.indent();
        self.write_n(&[&indent, "exec "]);
        self.preorder(&node.at(0)?)?;
        if !node.at(1)?.at(0)?.is_none_tree()? {
            let mut sep = " in ";
            for sub in node.at(1)?.children() {
                self.write(sep);
                sep = ", ";
                self.preorder(&sub)?;
            }
        }
        self.println_n(&[]);
        prune()
    }

    /// `n_expr` (also `n_return_expr_or_cond`)
    pub fn n_expr(&mut self, node: &Node) -> R {
        let first_child = node.at(0)?;
        let in_fmt = self.in_format_string.as_deref().is_some_and(|s| !s.is_empty());
        let p = if first_child.is("_lambda_body") && in_fmt { -2 } else { self.prec };
        let n = if first_child.starts("bin_op") { node.at(0)?.at(-1)?.at(0)? } else { node.at(0)? };
        if !n.is("expr") {
            self.prec = *self.tables.precedence.get(&*n.kind()).unwrap_or(&PARENTHESIS_ALWAYS);
        }
        if n.is("LOAD_CONST") && repr(&pattr_of(&n)?).starts_with('-') {
            self.prec = 6;
        }
        if p < self.prec {
            self.write("(");
            self.preorder(&node.at(0)?)?;
            self.write(")");
        } else {
            self.preorder(&node.at(0)?)?;
        }
        self.prec = p;
        prune()
    }

    /// `n_generator_exp` (also `n_genexpr_func`, `n_generator_exp_async`)
    fn n_generator_exp(&mut self, node: &Node) -> R {
        self.write("(");
        let iter_index: isize = 3;
        if self.v_gt(&[3, 2]) {
            if self.v_ge(&[3, 3]) {
                if node.at(0)?.is_in(&["load_closure", "load_genexpr"]) && self.v_ge(&[3, 8]) {
                    let is_lambda = self.is_lambda()?;
                    if node.at(0)?.is("load_genexpr") {
                        self.params.is_lambda = Some(false);
                    }
                    self.closure_walk(node, 4)?;
                    self.params.is_lambda = Some(is_lambda);
                } else {
                    let code_index = if node.is("generator_exp_async") && self.v2_eq(&[3, 6]) { 0 } else { -6 };
                    let iter_index = if self.v_lt(&[3, 8]) && !node.at(4)?.is_token() { 4 } else { 3 };
                    self.comprehension_walk(node, Some(iter_index), code_index)?;
                }
            }
        } else {
            self.comprehension_walk(node, Some(iter_index), -5)?;
        }
        self.write(")");
        prune()
    }

    /// `n_ifelsestmtr` (also `n_ifelsestmtr2`)
    fn n_ifelsestmtr(&mut self, node: &Node) -> R {
        let return_stmts_node;
        if node.at(2)?.is("COME_FROM") {
            return_stmts_node = node.at(3)?;
            node.set_kind("ifelsestmtr2");
        } else {
            return_stmts_node = node.at(2)?;
        }
        if return_stmts_node.plen()? != 2 {
            self.default(node)?;
        }
        let r0 = return_stmts_node.at(0)?;
        let first_ok = r0.at(0)?.at(0)?.is("ifstmt") && r0.at(0)?.at(0)?.at(1)?.at(0)?.is("return_if_stmts");
        let last_ok = || -> Result<bool> {
            Ok(r0.at(-1)?.at(0)?.is("ifstmt") && r0.at(-1)?.at(0)?.at(1)?.at(0)?.is("return_if_stmts"))
        };
        if !first_ok && !last_ok()? {
            return self.default(node);
        }
        let indent = self.indent();
        self.write_n(&[&indent, "if "]);
        self.preorder(&node.at(0)?)?;
        self.println(":");
        self.indent_more(TAB);
        self.preorder(&node.at(1)?)?;
        self.indent_less(TAB);

        let mut if_ret_at_end = false;
        if r0.plen()? >= 3 && last_ok()? {
            if_ret_at_end = true;
        }
        let mut past_else = false;
        let mut prev_stmt_is_if_ret = true;
        for n in r0.children() {
            if n.at(0)?.is("ifstmt") && n.at(0)?.at(1)?.at(0)?.is("return_if_stmts") {
                if prev_stmt_is_if_ret {
                    n.at(0)?.set_kind("elifstmt");
                }
                prev_stmt_is_if_ret = true;
            } else {
                prev_stmt_is_if_ret = false;
                if !past_else && !if_ret_at_end {
                    let indent = self.indent();
                    self.println_n(&[&indent, "else:"]);
                    self.indent_more(TAB);
                    past_else = true;
                }
            }
            self.preorder(&n)?;
        }
        if !past_else || if_ret_at_end {
            let indent = self.indent();
            self.println_n(&[&indent, "else:"]);
            self.indent_more(TAB);
        }
        self.preorder(&return_stmts_node.at(1)?)?;
        self.indent_less(TAB);
        prune()
    }

    /// `node[2].pattr = "." * level + node[2].pattr`
    pub fn prefix_relative(&mut self, node: &Node, level: &Obj) -> Result<()> {
        let level = match level {
            Obj::Int(_) | Obj::Bool(_) => small_int(level).unwrap_or(0),
            other => {
                return Err(Error::Type(format!("can't multiply sequence by non-int of type '{}'", other.type_name())))
            }
        };
        let n2 = node.at(2)?;
        let p = pattr_of(&n2)?;
        let Obj::Str(p) = p else {
            return Err(Error::Type(format!("can only concatenate str (not \"{}\") to str", p.type_name())));
        };
        let new = format!("{}{}", ".".repeat(level.max(0) as usize), p);
        if let Some(mut t) = n2.tok_mut() {
            t.pattr = Obj::str(&new);
        }
        Ok(())
    }

    /// `pattr > 0`
    pub fn gt_zero(o: &Obj) -> Result<bool> {
        match o {
            Obj::Int(_) | Obj::Bool(_) | Obj::Long(_) => Ok(small_int(o).map(|v| v > 0).unwrap_or(true)),
            Obj::Float(f) => Ok(*f > 0.0),
            other => {
                Err(Error::Type(format!("'>' not supported between instances of '{}' and 'int'", other.type_name())))
            }
        }
    }

    /// `n_import_from` of the class (also `n_import_from_star`)
    fn n_import_from_class(&mut self, node: &Node) -> R {
        if self.v_ge(&[2, 5]) {
            let n0 = node.at(0)?;
            if Self::gt_zero(&pattr_of(&n0)?)? {
                let a = attr_of(&n0)?;
                self.prefix_relative(node, &a)?;
            }
            if self.v_gt(&[2, 7]) {
                let n1 = node.at(1)?;
                if let Obj::Tuple(imports) = pattr_of(&n1)? {
                    for pattr in imports.iter() {
                        if let Some(mut t) = n1.tok_mut() {
                            t.pattr = pattr.clone();
                        }
                        self.default(node)?;
                    }
                    return Ok(());
                }
            }
        }
        self.default(node)
    }

    /// `n_lambda_body`
    fn n_lambda_body(&mut self, node: &Node) -> R {
        let code_node = node.at(-2)?;
        self.make_function(node, true, Some(code_node))?;
        prune()
    }

    /// `n_list` (also `n_set`, `n_build_set`, `n_tuple`)
    fn n_list(&mut self, node: &Node) -> R {
        if node.plen()? == 1 && node.at(0)?.is("const_list") {
            self.preorder(&node.at(0)?)?;
            return prune();
        }
        let p = self.prec;
        self.prec = self.tables.prec("yield") - 1;
        let lastnode = node.at(-1)?;
        let elems = node.slice(None, Some(-1))?;
        let lastnodetype = lastnode.k();
        let mut last_was_star = self.fvalue().ends_with('*');
        let have_star = lastnodetype.ends_with("UNPACK");
        let endchar;
        if lastnodetype.starts_with("BUILD_LIST") {
            self.write("[");
            endchar = "]";
        } else if lastnodetype.starts_with("BUILD_MAP_UNPACK") {
            self.write("{*");
            endchar = "}";
        } else if lastnodetype.starts_with("BUILD_SET") {
            self.write("{");
            endchar = "}";
        } else if lastnodetype.starts_with("BUILD_TUPLE") {
            let mut no_parens = false;
            for n in &elems {
                if n.is("expr") && n.at(0)?.starts("build_slice") {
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
        } else if lastnodetype.starts_with("ROT_TWO") {
            self.write("(");
            endchar = ")";
        } else {
            return Err(Error::Type("Internal Error: n_build_list expects list, tuple, set, or unpack".into()).into());
        }
        let flat_elems = flatten_list(&elems)?;
        self.indent_more(INDENT_PER_LEVEL);
        let mut sep = String::new();
        for elem in flat_elems {
            if elem.is_in(&["ROT_THREE", "EXTENDED_ARG"]) {
                continue;
            }
            ensure(elem.is("expr"))?;
            let line_number = self.line_number;
            let value = self.trav(&elem)?;
            if line_number != self.line_number {
                self.nl_sep(&mut sep);
            } else if !sep.is_empty() {
                sep.push(' ');
            }
            if !last_was_star {
                if have_star {
                    sep.push('*');
                }
            } else {
                last_was_star = false;
            }
            self.write_n(&[&sep, &value]);
            sep = ",".into();
        }
        if py_eq(&attr_of(&lastnode)?, &Obj::int(1)) && lastnodetype.starts_with("BUILD_TUPLE") {
            self.write(",");
        }
        self.write(endchar);
        self.indent_less(INDENT_PER_LEVEL);
        self.prec = p;
        prune()
    }

    /// `n_list_comp`
    fn n_list_comp(&mut self, node: &Node) -> R {
        self.write("[");
        if node.at(0)?.is("load_closure") {
            ensure(self.v_ge(&[3, 0]))?;
            self.listcomp_closure3(node)?;
        } else {
            let list_iter_index = if node.is("listcomp_async") { 5 } else { 1 };
            self.comprehension_walk_newer(node, Some(list_iter_index), 0, None)?;
        }
        self.write("]");
        prune()
    }

    /// `n_list_comp_pypy27`
    fn n_list_comp_pypy27(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 27;
        let mut n: Option<Node> = None;
        if node.at(-1)?.is("list_iter") {
            n = Some(node.at(-1)?);
        } else if self.is_pypy && node.at(-1)?.is("JUMP_BACK") {
            n = Some(node.at(-2)?);
        }
        let list_expr = node.at(1)?;
        let store = if node.plen()? >= 3 {
            node.at(3)?
        } else if self.is_pypy {
            let nn = n.clone().ok_or_else(unbound_n)?;
            if nn.at(0)?.is("list_for") {
                nn.at(0)?.at(2)?
            } else {
                return Err(unbound("store").into());
            }
        } else {
            return Err(unbound("store").into());
        };
        let mut n = n.ok_or_else(unbound_n)?;
        check_node(n.is("list_iter"), &n)?;
        check_node(store.is("store"), &store)?;
        while n.is("list_iter") {
            n = n.at(0)?;
            if n.is("list_for") {
                n = n.at(3)?;
            } else if n.is("list_if") || n.is("list_if_not") {
                n = n.at(2)?;
            }
        }
        check_node(n.is("lc_body"), &n)?;
        self.write("[ ");
        let expr = n.at(0)?;
        let list_iter = if self.is_pypy && node.at(-1)?.is("JUMP_BACK") { node.at(-2)? } else { node.at(-1)? };
        check_node(expr.is("expr"), &expr)?;
        check_node(list_iter.is("list_iter"), &list_iter)?;
        self.preorder(&expr)?;
        self.preorder(&list_expr)?;
        self.write(" ]");
        self.prec = p;
        prune()
    }

    /// `n_mkfunc`
    fn n_mkfunc(&mut self, node: &Node) -> R {
        let code_node = find_code_node(node, -2)?;
        let code = attr_of(&code_node)?;
        let Obj::Code(co) = &code else {
            return Err(assertion("").into());
        };
        let name = get_code_name(co)?;
        self.write(&name);
        self.indent_more(TAB);
        self.make_function(node, false, Some(code_node))?;
        if self.param_stack.len() > 1 {
            self.write("\n\n");
        } else {
            self.write("\n\n\n");
        }
        self.indent_less(TAB);
        prune()
    }

    /// `n_return`
    fn n_return(&mut self, node: &Node) -> R {
        if self.is_lambda()? {
            self.preorder(&node.at(0)?)?;
            prune()
        } else {
            if self.return_none || !self.is_return_none(node)? {
                self.default(node)?;
            } else {
                self.template("%|return\n", vec![], node)?;
            }
            prune()
        }
    }

    /// `n_return_expr`
    fn n_return_expr(&mut self, node: &Node) -> R {
        if node.plen()? == 1 && node.at(0)?.is("expr") {
            self.prec = self.tables.prec("yield") - 1;
            self.n_expr(&node.at(0)?)
        } else {
            self.n_expr(node)
        }
    }

    /// `n_return_expr_lambda`
    fn n_return_expr_lambda(&mut self, node: &Node) -> R {
        let l = node.plen()?;
        if (1..=2).contains(&l) {
            self.preorder(&node.at(0)?)?;
            self.write(" # Avoid dead code: ");
            prune()
        } else {
            ensure(l == 3 && node.at(2)?.is_in(&["RETURN_VALUE_LAMBDA", "LAMBDA_MARKER"]))?;
            self.preorder(&node.at(0)?)?;
            prune()
        }
    }

    /// `n_return_if_stmt`
    fn n_return_if_stmt(&mut self, node: &Node) -> R {
        if self.is_lambda()? {
            self.write(" return ");
            self.preorder(&node.at(0)?)?;
            prune()
        } else {
            let indent = self.indent();
            self.write_n(&[&indent, "return"]);
            if self.return_none || !self.is_return_none(node)? {
                self.write(" ");
                self.preorder(&node.at(0)?)?;
            }
            self.println_n(&[]);
            prune()
        }
    }

    /// `n_set_comp` (also `n_dict_comp`)
    pub fn n_set_comp(&mut self, node: &Node) -> R {
        self.write("{");
        if node.at(0)?.is_in(&["LOAD_SETCOMP", "LOAD_DICTCOMP"]) {
            let iter_index = if self.v_eq(&[3, 0]) {
                if node.plen()? >= 6 {
                    6
                } else {
                    ensure(node.at(1)?.starts("MAKE_FUNCTION"))?;
                    2
                }
            } else {
                1
            };
            self.comprehension_walk_newer(node, Some(iter_index), 0, None)?;
        } else if node.at(0)?.is("load_closure") && self.v_ge(&[3, 0]) {
            self.closure_walk(node, 4)?;
        } else {
            self.comprehension_walk(node, Some(4), -5)?;
        }
        self.write("}");
        prune()
    }

    /// `n_set_comp_async` (also `n_dict_comp_async`)
    fn n_set_comp_async(&mut self, node: &Node) -> R {
        self.write("{");
        if node.at(0)?.is_in(&["BUILD_SET_0", "BUILD_MAP_0"]) {
            let n1 = node.at(1)?;
            self.comprehension_walk_newer(&n1, Some(3), 0, Some(n1.clone()))?;
        }
        if node.at(0)?.is_in(&["LOAD_SETCOMP", "LOAD_DICTCOMP"]) {
            let get_aiter = node.at(3)?;
            check(get_aiter.is("get_aiter"), || node.k())?;
            let c = get_aiter.at(0)?;
            self.comprehension_walk_newer(node, Some(1), 0, Some(c))?;
        }
        self.write("}");
        prune()
    }

    /// `n_str`
    fn n_str(&mut self, node: &Node) -> R {
        let p = pattr_of(&node.at(0)?)?;
        self.write_obj(&p);
        prune()
    }

    /// `n_store`
    fn n_store(&mut self, node: &Node) -> R {
        let expr = node.at(0)?;
        if expr.is("expr") && expr.at(0)?.is("LOAD_CONST") && node.at(1)?.is("STORE_ATTR") {
            node.set_kind("store_w_parens");
        }
        self.default(node)
    }

    /// `n_unpack` (also `n_unpack_w_parens`)
    fn n_unpack(&mut self, node: &Node) -> R {
        if node.at(0)?.starts("UNPACK_EX") {
            let a = attr_of(&node.at(0)?)?;
            let counts = match &a {
                Obj::Tuple(t) if t.len() == 2 => (small_int(&t[0]), small_int(&t[1])),
                _ => (None, None),
            };
            let (Some(before_count), Some(after_count)) = counts else {
                return Err(Error::NotImplemented("UNPACK_EX attr that is not a pair of ints".into()).into());
            };
            for i in 0..before_count + 1 {
                self.preorder(&node.at(i as isize)?)?;
                if i != 0 {
                    self.write(", ");
                }
            }
            self.write("*");
            for i in 1..after_count + 2 {
                self.preorder(&node.at((before_count + i) as isize)?)?;
                if i != after_count + 1 {
                    self.write(", ");
                }
            }
            return prune();
        }
        if node.at(0)?.is("UNPACK_SEQUENCE_0") {
            self.write("[]");
            return prune();
        }
        for n in node.slice(Some(1), None)? {
            if n.at(0)?.is("unpack") {
                n.at(0)?.set_kind("unpack_w_parens");
            }
        }
        if self.v_lt(&[2, 7]) {
            node.set_kind("unpack_w_parens");
        }
        self.default(node)
    }

    /// `n_yield`
    fn n_yield(&mut self, node: &Node) -> R {
        let plain = Node::tree("yield", vec![none_tree(), Node::token(token("YIELD_VALUE"))]);
        if !node_eq(node, &plain) {
            self.template("yield %c", vec![i(0)], node)?;
        } else if self.v_le(&[2, 4]) {
            self.write("yield None");
        } else {
            self.write("yield");
        }
        prune()
    }

    /// `n_LOAD_CONST`
    fn n_load_const(&mut self, node: &Node) -> R {
        let attr = attr_of(node)?;
        let data = pattr_of(node)?;
        match &data {
            Obj::Float(_) | Obj::Complex(..) => {
                let s = better_repr(&data)?;
                self.write(&s);
            }
            Obj::Ellipsis => self.write("..."),
            _ if matches!(attr, Obj::None) => self.write("None"),
            Obj::Tuple(t) => {
                let t = t.as_ref().clone();
                self.pp_tuple(&t)?;
            }
            _ if matches!(attr, Obj::Bool(_)) => {
                let s = repr(&attr);
                self.write(&s);
            }
            _ if self.future_unicode_literals => {
                let s = if data.is_str() { format!("b{}", repr(&data)) } else { repr(&data) };
                self.write(&s);
            }
            _ => {
                let s = repr(&data);
                self.write(&s);
            }
        }
        prune()
    }
}

/// A local variable that Python reads before any assignment.
pub fn unbound(name: &str) -> Error {
    Error::Value(format!("cannot access local variable '{}' where it is not associated with a value", name))
}

fn unbound_n() -> Error {
    unbound("n")
}
