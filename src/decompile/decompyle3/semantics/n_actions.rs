//! `semantics/n_actions.py`: the `n_*` actions of `NonterminalActions`, and the dispatch of
//! `GenericASTTraversal.preorder` to the actions of the class and the ones that
//! `customize_for_version` sets on the instance.

use crate::error::{Error, Result};
use crate::pylib::obj::{py_eq, repr, small_int, str_repr, Obj};

use super::super::super::tree::Node;
use super::consts::*;
use super::helper::*;
use super::pysource::{attr_of, pattr_of, prune, Walker, R};

/// `INDENT_PER_LEVEL[:-1]`
const IPL1: &str = "";

impl<'a> Walker<'a> {
    /// `hasattr(self, "n_" + kind)` and the call, else `self.default(node)`.
    pub fn dispatch(&mut self, node: &Node) -> R {
        let kind = node.kind();
        let v38 = self.version >= (3, 8);
        match &*kind {
            // NonterminalActions
            "alias" | "alias37" => self.n_alias(node),
            "assign" => self.default(node),
            "assign2" => self.n_assign_n(node, 2),
            "assign3" => self.n_assign_n(node, 3),
            "attribute" => self.n_attribute(node),
            "bin_op" => self.n_bin_op(node),
            "build_slice2" | "slice2" => self.n_slice2(node),
            "build_slice3" | "slice3" => self.n_slice3(node),
            "classdef" | "classdefdeco2" => self.n_classdef36(node),
            "const_list" => self.n_const_list(node),
            "delete_subscript" | "store_subscript" | "subscript" => self.n_delete_subscript(node),
            "dict" => self.n_dict(node),
            "dict_comp_func" | "set_comp_func" => self.n_dict_comp_func(node),
            "docstring" => self.n_docstring(node),
            "elifelsestmtr" => self.n_elifelsestmtr(node),
            "except_cond2" => self.n_except_cond2(node),
            "expr" | "return_expr_or_cond" => self.n_expr(node),
            "generator_exp" | "genexpr_func" | "generator_exp_async" => self.n_generator_exp(node),
            "ifelsestmtr" | "ifelsestmtr2" => self.n_ifelsestmtr(node),
            "import_as37" => self.n_import_as37(node),
            "lambda_body" => self.n_lambda_body(node),
            "list" | "set" | "build_set" | "tuple" => self.n_list(node),
            "list_comp" | "list_comp_async" => self.n_list_comp(node),
            "mkfunc" => self.n_mkfunc(node),
            "return" => self.n_return(node),
            "return_call_lambda" => self.n_return_call_lambda(node),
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
            // customize3.py
            "tryfinallystmt" => self.n_tryfinallystmt(node),
            // customize37.py
            "and_parts" => self.n_and_parts(node),
            "await_expr" => self.n_await_expr(node),
            "or_parts" => self.n_or_parts(node),
            "assert_invert" => self.n_assert_invert(node),
            "async_call" => self.n_async_call(node),
            "attribute37" => self.n_attribute37(node),
            "build_list_unpack" => self.n_build_list_unpack(node),
            "c_with" => self.n_c_with(node),
            "c_except_suite" => self.n_c_except_suite(node),
            "call" => self.n_call(node),
            "classdef36" => self.n_classdef36(node),
            "compare_chained" | "c_compare_chained" => self.n_compare_chained(node),
            "importlist37" => self.n_importlist37(node),
            "call_kw36" => self.n_call_kw36(node),
            "function_def" => self.n_function_def(node),
            "import_from" | "import_from_star" => self.n_import_from(node),
            "mkfuncdeco0" => self.n_mkfuncdeco0(node),
            "unmapexpr" => self.n_unmapexpr(node),
            "tuple_unpack" => self.n_list_unpack(node),
            "build_tuple_unpack_with_call" => self.n_build_unpack_tuple_with_call(node),
            "build_map_unpack_with_call" => self.n_build_unpack_map_with_call(node),
            "call_ex_kw" => self.n_call_ex_kw(node),
            "call_ex_kw2" => self.n_call_ex_kw2(node),
            "call_ex_kw3" => self.call_ex_kw3(node),
            "call_ex_kw4" => self.call_ex_kw4(node),
            "except_suite_finalize" => self.n_except_suite_finalize(node),
            "formatted_value" => self.n_formatted_value(node),
            "formatted_value_attr" => self.n_formatted_value_attr(node),
            "formatted_value1" => self.n_formatted_value1(node),
            "formatted_value2" => self.n_formatted_value2(node),
            "joined_str" => self.n_joined_str(node),
            "return_closure" => prune(),
            "starred" => self.n_starred(node),
            "set_afor" => self.n_set_afor(node),
            "testtrue" => self.n_testtrue(node),
            // customize38.py
            "except_return_value" if v38 => self.except_return_value(node),
            "try_except38r3" if v38 => self.try_except38r3(node),
            "list_afor" if v38 => self.n_list_afor(node),
            "formatted_value_debug" if v38 => self.n_formatted_value_debug(node),
            "suite_stmts_return" if v38 => self.n_suite_stmts_return(node),
            // customize.py, PyPy
            "call_kw_pypy37" if self.is_pypy => self.n_call_kw_pypy37(node),
            _ => self.default(node),
        }
    }

    /// `write(value)` of an object: `str(value)`, nothing for the empty string.
    pub fn write_obj(&mut self, value: &Obj) {
        if matches!(value, Obj::Str(s) if s.is_empty()) {
            return;
        }
        let s = py_str(value);
        self.write_n(&[&s]);
    }

    /// `n_alias` (also `n_alias37`)
    fn n_alias(&mut self, node: &Node) -> R {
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

    /// `n_slice2` (also `n_build_slice2`)
    fn n_slice2(&mut self, node: &Node) -> R {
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

    /// `n_slice3` (also `n_build_slice3`)
    fn n_slice3(&mut self, node: &Node) -> R {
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

    /// The value of an `ADD_VALUE` element in `n_const_list`.
    fn add_value(elem: &Node) -> Result<Obj> {
        ensure(elem.is("ADD_VALUE"))?;
        let t = elem.tok().ok_or_else(|| attribute("'SyntaxTree' object has no attribute 'optype'"))?;
        let optype = t.optype.as_deref();
        Ok(if matches!(optype, Some("local") | Some("name")) {
            t.attr.clone()
        } else if optype == Some("const") && !t.attr.is_str() {
            t.attr.clone()
        } else {
            t.pattr.clone()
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
        if is_dict {
            let keys = attr_of(&flat_elems.at(-1)?)?;
            let Obj::Tuple(keys) = keys else {
                return Err(assertion("").into());
            };
            ensure(keys.len() + 1 == flat_elems.plen()?)?;
            for (i, elem) in flat_elems.slice(None, Some(-1))?.iter().enumerate() {
                let value = Self::add_value(elem)?;
                if let Some(ls) = elem.linestart() {
                    if ls != self.line_number {
                        sep.push('\n');
                        sep.push_str(&self.indent());
                        sep.push_str(IPL1);
                        self.line_number = ls;
                    } else if !sep.is_empty() {
                        sep.push(' ');
                    }
                }
                let s = format!("{} {}: {}", sep, repr(&keys[i]), py_str(&value));
                self.write(&s);
                sep = ",".into();
            }
        } else {
            for elem in flat_elems.children() {
                let value = Self::add_value(&elem)?;
                if let Some(ls) = elem.linestart() {
                    if ls != self.line_number {
                        sep.push('\n');
                        sep.push_str(&self.indent());
                        sep.push_str(IPL1);
                        self.line_number = ls;
                    } else if !sep.is_empty() {
                        sep.push(' ');
                    }
                }
                let v = py_str(&value);
                self.write_n(&[&sep, &v]);
                sep = ",".into();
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

    /// The `BUILD_CONST_KEY_MAP` branch of `n_dict`.
    fn dict_const_key_map(&mut self, node: &Node, sep: &mut String, line_number: &mut i64) -> Result<()> {
        let keys = pattr_of(&node.at(-2)?)?;
        let values = node.slice(None, Some(-2))?;
        let keys = match &keys {
            Obj::Tuple(t) => t.as_ref().clone(),
            other => {
                return Err(Error::NotImplemented(format!(
                    "BUILD_CONST_KEY_MAP keys of type {}",
                    other.type_name()
                )))
            }
        };
        for (key, value) in keys.iter().zip(values.iter()) {
            let s = sep.clone();
            self.write(&s);
            self.write(&repr(key));
            *line_number = self.line_number;
            self.write(":");
            let v = self.trav(&value.at(0)?)?;
            self.write(&v);
            *sep = ", ".into();
            if *line_number != self.line_number {
                sep.push('\n');
                sep.push_str(&self.indent());
                sep.push_str(IPL1);
                *line_number = self.line_number;
            } else {
                sep.push(' ');
            }
        }
        if sep.starts_with(",\n") {
            let s = sep[1..].to_string();
            self.write(&s);
        }
        Ok(())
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
        if !self.is_pypy {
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
                        sep.push('\n');
                        sep.push_str(&self.indent());
                        sep.push_str(IPL1);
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
                        sep.push('\n');
                        sep.push_str(&self.indent());
                        sep.push_str(IPL1);
                        line_number = self.line_number;
                    } else {
                        sep.push(' ');
                    }
                    i += 3;
                }
            } else if node.at(-1)?.starts("BUILD_CONST_KEY_MAP") {
                self.dict_const_key_map(node, &mut sep, &mut line_number)?;
            } else if node.at(0)?.starts("dict_entry") {
                let n0 = node.at(0)?;
                let l = n0.plen()? as i64;
                self.template("%C", vec![t(vec![i(0), i(l), s(", **")])], &n0)?;
                sep = String::new();
            } else if node.at(-1)?.starts("BUILD_MAP_UNPACK") || node.at(-1)?.starts("dict_entry") {
                let kwargs = attr_of(&node.at(-1)?)?;
                let kwargs = small_int(&kwargs)
                    .ok_or_else(|| Error::NotImplemented("BUILD_MAP_UNPACK with an attr that is not an int".into()))?;
                self.template("**%C", vec![t(vec![i(0), i(kwargs), s(", **")])], node)?;
                sep = String::new();
            }
        } else if node.at(-1)?.starts("BUILD_CONST_KEY_MAP") {
            self.dict_const_key_map(node, &mut sep, &mut line_number)?;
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

    /// `n_dict_comp_func` (also `n_set_comp_func`)
    fn n_dict_comp_func(&mut self, node: &Node) -> R {
        self.write("{");
        let c = node.at(1)?;
        self.comprehension_walk_newer(node, Some(4), 0, Some(c))?;
        self.write("}");
        prune()
    }

    /// `n_docstring`
    fn n_docstring(&mut self, node: &Node) -> R {
        let indent = self.indent();
        let doc_node = node.at(0)?;
        let attr = attr_of(&doc_node)?;
        let docstring = if attr.truthy() {
            match &attr {
                Obj::Str(s) => s.to_string(),
                _ => return prune(),
            }
        } else {
            match pattr_of(&node.at(0)?)? {
                Obj::Str(s) => s.to_string(),
                other => {
                    return Err(Error::NotImplemented(format!("docstring of type {}", other.type_name())).into())
                }
            }
        };
        let mut quote = "\"\"\"";
        if docstring.contains(quote) && !docstring.contains("'''") {
            quote = "'''";
        }
        self.write(&indent);
        let r = str_repr(&expandtabs(&docstring));
        let mut docstring: String = {
            let n = r.chars().count();
            r.chars().skip(1).take(n - 2).collect()
        };
        for (orig, replace) in
            [("\\\\", "\t"), ("\\r\\n", "\n"), ("\\n", "\n"), ("\\r", "\n"), ("\\\"", "\""), ("\\'", "'")]
        {
            docstring = docstring.replace(orig, replace);
        }
        let chars: Vec<char> = docstring.chars().collect();
        if docstring.contains('\t')
            && !docstring.contains('\\')
            && chars.len() >= 2
            && chars[chars.len() - 1] != '\t'
            && (chars[chars.len() - 1] != '"' || chars[chars.len() - 2] == '\t')
        {
            self.write("r");
            docstring = docstring.replace('\t', "\\");
        } else {
            let quote1 = quote.chars().last().unwrap();
            if !chars.is_empty() && chars[chars.len() - 1] == quote1 {
                docstring = chars[..chars.len() - 1].iter().collect::<String>() + "\\" + &quote1.to_string();
            }
            let replace_str = if quote == "\"\"\"" { "\\\"\"\"" } else { "\\'''" };
            docstring = docstring.replace(quote, replace_str);
            docstring = docstring.replace('\t', "\\\\");
        }
        let lines: Vec<&str> = docstring.split('\n').collect();
        self.write(quote);
        if lines.len() == 1 {
            self.println_n(&[lines[0], quote]);
        } else {
            self.println(lines[0]);
            for line in &lines[1..lines.len() - 1] {
                if !line.is_empty() {
                    self.println(line);
                } else {
                    self.println("\n\n");
                }
            }
            self.println_n(&[lines[lines.len() - 1], quote]);
        }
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

    /// `n_expr` (also `n_return_expr_or_cond`)
    pub fn n_expr(&mut self, node: &Node) -> R {
        let first_child = node.at(0)?;
        let p = self.prec;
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
        if node.at(0)?.is_in(&["load_closure", "load_genexpr"]) && self.version >= (3, 8) {
            let is_lambda = self.is_lambda()?;
            let ci = if node.at(4)?.is_tree() { 4 } else { 3 };
            self.closure_walk(node, ci)?;
            self.params.is_lambda = Some(is_lambda);
        } else {
            let code_index = -6;
            if self.version < (3, 8) && !node.is("genexpr_func") {
                let iter_index = if node.at(4)?.is("expr") { 4 } else { 3 };
                self.comprehension_walk(node, iter_index)?;
            } else {
                self.comprehension_walk_newer(node, Some(4), code_index, None)?;
            }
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

    /// `n_import_as37`
    fn n_import_as37(&mut self, node: &Node) -> R {
        let kinds = t(vec![s("importlist37"), s("IMPORT_NAME_ATTR")]);
        if !matches!(attr_of(&node.at(1)?)?, Obj::None) {
            self.template(
                "%|from %c import %[1]{attr[0]} as %c\n",
                vec![t(vec![i(2), kinds]), t(vec![i(-2), s("store")])],
                node,
            )?;
        } else {
            self.template("%|import %c as %c\n", vec![t(vec![i(2), kinds]), t(vec![i(-2), s("store")])], node)?;
        }
        prune()
    }

    /// `n_lambda_body`
    fn n_lambda_body(&mut self, node: &Node) -> R {
        let code_node = node.at(-2)?;
        self.make_function36(node, true, Some(code_node))?;
        prune()
    }

    /// `n_list` (the second definition; also `n_set`, `n_build_set`, `n_tuple`)
    fn n_list(&mut self, node: &Node) -> R {
        let p = self.prec;
        let lastnode;
        let flat_elems;
        if node.plen()? == 1 {
            lastnode = node.at(0)?;
            flat_elems = Vec::new();
        } else {
            self.prec = self.tables.prec("yield") - 1;
            lastnode = node.pop()?;
            flat_elems = flatten_list(&node.children())?;
        }
        let lastnodetype = lastnode.k();
        let endchar;
        if lastnodetype.starts_with("BUILD_LIST") || lastnodetype == "expr" {
            self.write("[");
            endchar = "]";
        } else if lastnodetype.starts_with("BUILD_MAP_UNPACK") {
            self.write("{*");
            endchar = "}";
        } else if lastnodetype.starts_with("BUILD_SET") {
            self.write("{");
            endchar = "}";
        } else if lastnodetype.starts_with("BUILD_TUPLE") || node.is("tuple") {
            let mut no_parens = false;
            for n in node.children() {
                let n = if n.is("arg") { n.at(0)? } else { n };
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
        } else if lastnodetype.starts_with("ROT_TWO") {
            self.write("(");
            endchar = ")";
        } else {
            return Err(Error::Type("Internal Error: n_build_list expects list, tuple, set, or unpack".into()).into());
        }
        self.indent_more(INDENT_PER_LEVEL);
        let mut sep = String::new();
        for elem in flat_elems {
            if elem.is_in(&["ROT_THREE", "EXTENDED_ARG"]) {
                continue;
            }
            ensure(elem.is_in(&["expr", "list", "lists"]))?;
            let line_number = self.line_number;
            let value = self.trav(&elem)?;
            if line_number != self.line_number {
                sep.push('\n');
                sep.push_str(&self.indent());
                sep.push_str(IPL1);
            } else if !sep.is_empty() {
                sep.push(' ');
            }
            self.write_n(&[&sep, &value]);
            sep = ",".into();
        }
        if lastnode.is_token() && py_eq(&lastnode.attr(), &Obj::int(1)) && lastnodetype.starts_with("BUILD_TUPLE") {
            self.write(",");
        }
        self.write(endchar);
        self.indent_less(INDENT_PER_LEVEL);
        self.prec = p;
        prune()
    }

    /// `n_list_comp` (also `n_list_comp_async`)
    fn n_list_comp(&mut self, node: &Node) -> R {
        self.write("[");
        if node.at(0)?.is("load_closure") {
            self.listcomp_closure3(node)?;
        } else {
            let list_iter_index = if node.is("list_comp_async") {
                None
            } else if self.is_pypy {
                Some(5)
            } else {
                Some(1)
            };
            self.comprehension_walk_newer(node, list_iter_index, 0, None)?;
        }
        self.write("]");
        prune()
    }

    /// `n_mkfunc`
    fn n_mkfunc(&mut self, node: &Node) -> R {
        let mut code_node = node.at(-3)?;
        if !iscode(&attr_of(&code_node)?) {
            code_node = node.at(-4)?;
        }
        let code = attr_of(&code_node)?;
        let Obj::Code(co) = &code else {
            return Err(assertion("").into());
        };
        let func_name = py_str(&co.name);
        self.write(&func_name);
        self.indent_more(TAB);
        self.make_function36(node, false, Some(code_node))?;
        if self.param_stack.len() > 1 {
            self.write("\n\n");
        } else {
            self.write("\n\n\n");
        }
        self.indent_less(TAB);
        prune()
    }

    /// `self.params["is_lambda"]`
    fn params_is_lambda(&self) -> Result<bool> {
        self.is_lambda()
    }

    /// `n_return`
    fn n_return(&mut self, node: &Node) -> R {
        if self.params_is_lambda()? || node.at(0)?.is_in(&["pop_return", "popb_return", "pop_ex_return"]) {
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

    /// `n_return_call_lambda`
    fn n_return_call_lambda(&mut self, node: &Node) -> R {
        let opt_start = if node.at(0)?.is_in(&["come_from_", "COME_FROM"]) { 1 } else { 0 };
        let call_index = if node.at(-1)?.is("COME_FROM") { -3 } else { -2 };
        let call_fn = node.at(call_index)?;
        ensure(call_fn.starts("CALL_FUNCTION"))?;
        let a = small_int(&attr_of(&call_fn)?)
            .ok_or_else(|| Error::NotImplemented("CALL_FUNCTION attr that is not an int".into()))?;
        self.template("%P", vec![t(vec![i(opt_start), i(a + opt_start), s(", "), i(100)])], node)?;
        prune()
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
            prune()
        } else {
            ensure(l == 3 && node.at(2)?.is_in(&["RETURN_VALUE_LAMBDA", "LAMBDA_MARKER"]))?;
            self.preorder(&node.at(0)?)?;
            prune()
        }
    }

    /// `n_return_if_stmt`
    fn n_return_if_stmt(&mut self, node: &Node) -> R {
        if self.params_is_lambda()? {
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
            self.comprehension_walk_newer(node, Some(4), 0, None)?;
        } else if node.at(0)?.is("load_closure") {
            ensure(matches!(node.at(-2)?.k().to_lowercase().as_str(), "get_iter" | "get_aiter"))?;
            let mut collection_index = -2;
            if node.at(collection_index)?.is("GET_ITER") {
                collection_index -= 1;
            }
            self.closure_walk(node, collection_index)?;
        } else if node.at(1)?.is("set_iter") {
            self.comprehension_walk_newer(&node.at(1)?, Some(3), -5, None)?;
        } else {
            ensure(matches!(node.at(-2)?.k().to_lowercase().as_str(), "get_iter" | "get_aiter"))?;
            self.comprehension_walk(node, -2)?;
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
        let unpack_prec = self.tables.prec("unpack");
        let old_prec = self.prec;
        let need_parens = old_prec < unpack_prec;
        self.prec = unpack_prec;
        if need_parens {
            self.write("(");
        }
        match self.default(node) {
            Err(super::pysource::Flow::Prune) => {
                self.prec = old_prec;
                if need_parens {
                    self.write(")");
                }
                prune()
            }
            other => other,
        }
    }

    /// `n_yield`
    fn n_yield(&mut self, node: &Node) -> R {
        let plain = Node::tree("yield", vec![none_tree(), Node::token(token("YIELD_VALUE"))]);
        if !node_eq(node, &plain) {
            self.template("yield %c", vec![i(0)], node)?;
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
                let s = better_repr(&data);
                self.write(&s);
            }
            Obj::Ellipsis => self.write("..."),
            _ if matches!(attr, Obj::None) => self.write("None"),
            Obj::Tuple(t) => {
                let t = t.as_ref().clone();
                self.pp_tuple(&t);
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
