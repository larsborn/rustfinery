//! `semantics/gencomp.py`: `ComprehensionMixin`, the generators and comprehensions whose code
//! objects are decompiled inline.

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::Obj;

use super::super::super::tree::Node;
use super::helper::*;
use super::n_actions::unbound;
use super::pysource::{attr_of, prune, Walker, R};

/// Python truthiness of a node: a tree is a list (false when empty), a token is always true.
fn truthy(n: &Option<Node>) -> bool {
    match n {
        None => false,
        Some(n) => n.is_token() || !n.is_empty(),
    }
}

/// The code object of a node's `attr`, or the assertion `assert iscode(...)`.
fn code_of(n: &Node) -> Result<std::rc::Rc<Code>> {
    match attr_of(n)? {
        Obj::Code(c) => Ok(c),
        _ => Err(assertion("")),
    }
}

/// `hasattr(node, "attr")`: tokens have it, trees do not.
fn has_attr(n: &Node) -> bool {
    n.is_token()
}

impl<'a> Walker<'a> {
    /// `self.build_ast(code._tokens, code._customize, code, is_lambda=...)` of a code object,
    /// with the exec parser replaced by a fresh one when `fresh` is set.
    fn build_ast_of(&mut self, co: &std::rc::Rc<Code>, is_lambda: bool, fresh: bool) -> Result<(Node, super::Customize)> {
        let mut code = self.scan_code(co)?;
        if fresh {
            self.fe.push_fresh_exec_parser()?;
        }
        let tree = self.build_ast(&mut code.tokens, &mut code.customize, co, is_lambda, false, false);
        if fresh {
            self.fe.pop_exec_parser();
        }
        Ok((tree?, code.customize))
    }

    /// `closure_walk`
    pub fn closure_walk(&mut self, node: &Node, collection_index: isize) -> R {
        let p = self.prec;
        self.prec = self.tables.prec("lambda_body") - 1;
        let code_index = if node.at(0)?.is("load_genexpr") { 0 } else { 1 };
        let mut tree = self.get_comprehension_function(node, code_index)?;
        while tree.plen()? == 1 {
            tree = tree.at(0)?;
        }
        let mut store = tree.at(3)?;
        let collection = node.at(collection_index)?;
        let iter_index = if tree.is("genexpr_func_async") { 3 } else { 4 };
        let mut n = tree.at(iter_index)?;
        let mut list_if: Option<Node> = None;
        ensure(n.is("comp_iter"))?;
        while n.is("comp_iter") {
            n = n.at(0)?;
            if n.is("list_for") {
                store = n.at(2)?;
                n = n.at(3)?;
            } else if n.is_in(&["list_if", "list_if_not", "comp_if", "comp_if_not"]) {
                if n.at(0)?.is("expr") {
                    list_if = Some(n.clone());
                } else {
                    list_if = Some(n.at(1)?);
                }
                n = n.at(-1)?;
            } else if n.is("list_if37") {
                match &list_if {
                    Some(li) if li.is_tree() => li.push(n.clone()),
                    Some(_) => return Err(attribute("'Token' object has no attribute 'append'").into()),
                    None => return Err(attribute("'NoneType' object has no attribute 'append'").into()),
                }
                n = n.at(-1)?;
            }
        }
        check_node(n.is("comp_body"), &tree)?;
        self.preorder(&n.at(0)?)?;
        self.write(" for ");
        self.preorder(&store)?;
        self.write(" in ");
        self.preorder(&collection)?;
        if truthy(&list_if) {
            self.preorder(list_if.as_ref().unwrap())?;
        }
        self.prec = p;
        Ok(())
    }

    /// `comprehension_walk`
    pub fn comprehension_walk(&mut self, node: &Node, iter_index: Option<isize>, code_index: isize) -> R {
        let p = self.prec;
        self.prec = self.tables.prec("lambda_body") - 1;
        let mut iter_index = iter_index;
        let cn: Node;
        if self.v_ge(&[3, 0]) && node.is("dict_comp") {
            cn = node.at(1)?;
        } else if self.v_le(&[2, 7]) && node.is("generator_exp") {
            if node.at(0)?.is("LOAD_GENEXPR") {
                cn = node.at(0)?;
            } else if node.at(0)?.is("load_closure") {
                cn = node.at(1)?;
            } else {
                return Err(unbound("cn").into());
            }
        } else if self.v_ge(&[3, 0]) && node.is_in(&["generator_exp", "generator_exp_async"]) {
            let load_genexpr = if node.at(0)?.is("load_genexpr") {
                node.at(0)?
            } else if node.at(1)?.is("load_genexpr") {
                node.at(1)?
            } else {
                return Err(unbound("load_genexpr").into());
            };
            cn = load_genexpr.at(0)?;
        } else if has_attr(&node.at(code_index)?) {
            cn = node.at(code_index)?;
        } else if node.at(1)?.plen()? > 1 && has_attr(&node.at(1)?.at(1)?) {
            cn = node.at(1)?.at(1)?;
        } else if has_attr(&node.at(1)?.at(0)?) {
            cn = node.at(1)?.at(0)?;
        } else {
            return Err(assertion("Can't find code for comprehension").into());
        }
        let co = code_of(&cn)?;
        let fresh = is_lambda_mode(&self.compile_mode);
        let (mut tree, customize) = self.build_ast_of(&co, false, fresh)?;
        self.customize(&customize)?;
        while tree.plen()? == 1 {
            tree = tree.at(0)?;
        }
        if tree.is("stmts") {
            tree = tree.at(0)?;
        } else if tree.is("lambda_start") {
            ensure(tree.plen()? <= 3)?;
            tree = tree.at(-2)?;
            if tree.is("return_expr_lambda") {
                tree = tree.at(1)?;
            }
        }
        if tree.is_in(&["genexpr_func", "genexpr_func_async"]) {
            for k in 3..5 {
                if tree.at(k)?.is("comp_iter") {
                    iter_index = Some(k);
                    break;
                }
            }
        }
        let iter_index = iter_index.ok_or_else(|| Error::Type("list indices must be integers or slices, not NoneType".into()))?;
        let mut n = tree.at(iter_index)?;
        check(n.is("comp_iter"), || n.k())?;
        while n.is("comp_iter") {
            n = n.at(0)?;
            if n.is("comp_for") {
                if n.at(0)?.is("SETUP_LOOP") {
                    n = n.at(4)?;
                } else {
                    n = n.at(3)?;
                }
            } else if n.is("comp_if") || n.is("comp_if_not") {
                n = n.at(2)?;
            }
        }
        check_node(n.is("comp_body"), &n)?;
        self.preorder(&n.at(0)?)?;
        let iter_var_index = if node.is("generator_exp_async") {
            self.write(" async");
            iter_index - 2
        } else {
            iter_index - 1
        };
        self.write(" for ");
        self.preorder(&tree.at(iter_var_index)?)?;
        self.write(" in ");
        let iter_expr = if node.at(2)?.is("expr") {
            node.at(2)?
        } else if node.at(3)?.is_in(&["expr", "get_aiter"]) {
            node.at(3)?
        } else {
            node.at(-3)?
        };
        check_node(iter_expr.is_in(&["expr", "get_aiter"]), &iter_expr)?;
        self.preorder(&iter_expr)?;
        self.preorder(&tree.at(iter_index)?)?;
        self.prec = p;
        Ok(())
    }

    /// `comprehension_walk_newer`
    pub fn comprehension_walk_newer(
        &mut self,
        node: &Node,
        iter_index: Option<isize>,
        code_index: isize,
        collection_node: Option<Node>,
    ) -> R {
        let p = self.prec;
        self.prec = self.tables.prec("lambda_body") - 1;
        let mut comp_for: Option<Node> = None;
        let n0 = node.at(0)?;
        let mut tree;
        if n0.is_token() && n0.starts("LOAD") && iscode(&n0.attr()) {
            if node.at(3)?.is("get_aiter") {
                let compile_mode = std::mem::replace(&mut self.compile_mode, "genexpr".into());
                let is_lambda = self.is_lambda()?;
                self.params.is_lambda = Some(true);
                let r = self.get_comprehension_function(node, code_index);
                self.compile_mode = compile_mode;
                self.params.is_lambda = Some(is_lambda);
                tree = r?;
            } else {
                tree = self.get_comprehension_function(node, code_index)?;
            }
        } else if node.plen()? > 2 && {
            let n2 = node.at(2)?;
            n2.is_token() && n2.starts("LOAD") && iscode(&n2.attr())
        } {
            tree = self.get_comprehension_function(node, 2)?;
        } else {
            tree = node.clone();
        }

        let mut is_30_dict_comp = false;
        let mut store: Option<Node> = None;
        let mut n: Option<Node> = None;
        let idx = |iter_index: Option<isize>| -> Result<isize> {
            iter_index.ok_or_else(|| Error::Type("list indices must be integers or slices, not NoneType".into()))
        };

        if node.is("list_comp_async") {
            if tree.at(0)?.is("expr") && tree.at(0)?.at(0)?.is("list_comp_async") {
                tree = tree.at(0)?.at(0)?;
            }
            if tree.at(0)?.is("BUILD_LIST_0") {
                let list_afor2 = tree.at(2)?;
                ensure(list_afor2.is("list_afor2"))?;
                let st = list_afor2.at(1)?;
                ensure(st.is("store"))?;
                store = Some(st);
                n = Some(if list_afor2.at(3)?.is("list_iter") { list_afor2.at(3)? } else { list_afor2.at(2)? });
            }
        } else if node.is_in(&["dict_comp_async", "set_comp_async"]) {
            if tree.at(0)?.is("expr") {
                tree = tree.at(0)?;
            }
            if tree.at(0)?.is_in(&["BUILD_MAP_0", "BUILD_SET_0"]) {
                let genexpr_func_async = tree.at(1)?;
                if genexpr_func_async.is("genexpr_func_async") {
                    let st = genexpr_func_async.at(2)?;
                    ensure(st.starts("store"))?;
                    store = Some(st);
                    let nn = genexpr_func_async.at(4)?;
                    ensure(nn.is("comp_iter"))?;
                    n = Some(nn);
                    comp_for = collection_node.clone();
                } else {
                    let set_afor2 = genexpr_func_async;
                    ensure(set_afor2.is("set_afor2"))?;
                    let nn = set_afor2.at(1)?;
                    store = Some(nn.at(1)?);
                    n = Some(nn);
                    comp_for = Some(node.at(3)?);
                }
            }
        } else if node.is("list_afor") {
            comp_for = Some(node.at(0)?);
            let list_afor2 = node.at(1)?;
            ensure(list_afor2.is("list_afor2"))?;
            let st = list_afor2.at(1)?;
            ensure(st.is("store"))?;
            store = Some(st);
            n = Some(list_afor2.at(2)?);
        } else if node.is("set_afor2") {
            comp_for = Some(node.at(0)?);
            let set_iter_async = node.at(1)?;
            ensure(set_iter_async.is("set_iter_async"))?;
            let st = set_iter_async.at(1)?;
            ensure(st.is("store"))?;
            store = Some(st);
            n = Some(set_iter_async.at(2)?);
        } else if node.is("list_comp") && tree.at(0)?.is("expr") {
            let mut list_iter: Option<Node> = None;
            for list_iter_try in tree.children() {
                if list_iter_try.is("list_iter") {
                    list_iter = Some(list_iter_try);
                    break;
                }
                if !truthy(&Some(list_iter_try.clone())) {
                    tree = tree.at(0)?.at(0)?;
                    n = Some(tree.at(idx(iter_index)?)?);
                } else {
                    n = list_iter.clone();
                }
            }
        } else {
            n = Some(tree.at(idx(iter_index)?)?);
        }

        if tree.is_in(&[
            "dict_comp_func",
            "genexpr_func_async",
            "generator_exp",
            "list_comp",
            "set_comp",
            "set_comp_func",
            "set_comp_func_header",
        ]) {
            for k in tree.children() {
                if k.is_in(&["comp_iter", "list_iter", "set_iter", "await_expr"]) {
                    n = Some(k);
                } else if k.is("store") {
                    store = Some(k);
                }
            }
        } else if tree.is_in(&["list_comp_async", "dict_comp_async", "set_afor2"]) {
            if self.v_eq(&[3, 0]) {
                return Err(Error::NotImplemented("comprehension_walk_newer of Python 3.0".into()).into());
            }
        } else if tree.is("list_comp_async") {
            store = Some(tree.at(2)?.at(1)?);
        } else {
            let nn = n.clone().ok_or_else(|| unbound("n"))?;
            if nn.is_in(&["RETURN_VALUE_LAMBDA", "return_expr_lambda"]) {
                return prune();
            }
            check_node(nn.is_in(&["list_iter", "comp_iter"]), &nn)?;
        }

        let mut if_node: Option<Node> = None;
        let mut comp_store: Option<Node> = None;
        let mut n = n.ok_or_else(|| unbound("n"))?;
        if n.is("comp_iter") && store.is_none() {
            comp_for = Some(n.clone());
            comp_store = Some(tree.at(3)?);
        }
        let mut have_not = false;
        while n.is_in(&["list_iter", "list_afor", "list_afor2", "comp_iter"]) {
            if self.v_eq(&[3, 0]) && n.plen()? == 3 {
                return Err(Error::NotImplemented("comprehension_walk_newer of Python 3.0".into()).into());
            } else if n.is("list_afor") {
                n = n.at(1)?;
            } else if n.is("list_afor2") {
                if n.at(1)?.is("store") {
                    store = Some(n.at(1)?);
                }
                n = n.at(3)?;
            } else {
                n = n.at(0)?;
            }
            if n.is_in(&["list_for", "comp_for"]) {
                if n.is("list_for") && !truthy(&comp_for) && n.at(0)?.is("expr") {
                    comp_for = Some(n.at(0)?);
                }
                let mut n_index = 3;
                let cond = n.at(2)?.is("store") || (self.v_eq(&[3, 0]) && n.at(4)?.is("store") && store.is_none());
                if cond {
                    if self.v_eq(&[3, 0]) {
                        store = Some(n.at(4)?);
                        n_index = 5;
                    } else {
                        store = Some(n.at(2)?);
                    }
                    if !truthy(&comp_store) {
                        comp_store = store.clone();
                    }
                }
                n = n.at(n_index)?;
            } else if n.is_in(&["list_if", "list_if_not", "list_if37", "list_if37_not", "comp_if", "comp_if_not"]) {
                have_not = n.is_in(&["list_if_not", "comp_if_not", "list_if37_not"]);
                if n.is_in(&["list_if37", "list_if37_not"]) {
                    n = n.at(1)?;
                } else {
                    if_node = Some(n.at(0)?);
                    if n.at(1)?.is("store") {
                        store = Some(n.at(1)?);
                    }
                    n = n.at(2)?;
                }
            }
        }
        if !self.v_eq(&[3, 0]) && self.v_lt(&[3, 7]) {
            check_node(n.is_in(&["lc_body", "list_if37", "comp_body", "set_comp_func", "set_comp_body"]), &tree)?;
        }
        check(truthy(&store), || "Couldn't find store in list/set comprehension".into())?;
        let store = store.unwrap();
        let _ = is_30_dict_comp;
        is_30_dict_comp = false;
        if !is_30_dict_comp {
            let body = n.at(0)?;
            self.preorder(&body)?;
        }
        let in_node_index = if node.is("list_comp_async") {
            self.write(" async");
            3
        } else {
            -3
        };
        self.write(" for ");
        if truthy(&comp_store) {
            self.preorder(comp_store.as_ref().unwrap())?;
            comp_store = None;
        } else {
            self.preorder(&store)?;
        }
        self.write(" in ");
        if truthy(&comp_for) {
            self.preorder(comp_for.as_ref().unwrap())?;
        } else {
            let x = match node.at(in_node_index) {
                Ok(x) => x,
                Err(_) => return Err(Error::Value("No module named 'trepan'".into()).into()),
            };
            self.preorder(&x)?;
        }
        if tree.is("list_comp") && !self.v_eq(&[3, 0]) {
            let mut list_iter: Option<Node> = None;
            for list_iter_try in tree.children() {
                if list_iter_try.is("list_iter") {
                    list_iter = Some(list_iter_try);
                    break;
                }
            }
            let list_iter = match list_iter {
                Some(l) => l,
                None => return Err(assertion("").into()),
            };
            if list_iter.at(0)?.is("list_for") {
                self.preorder(&list_iter.at(0)?.at(3)?)?;
                self.prec = p;
                return Ok(());
            }
        }
        if truthy(&comp_store) {
            let cf = comp_for.clone().ok_or_else(|| attribute("'NoneType' object has no attribute 'kind'"))?;
            self.preorder(&cf)?;
        }
        if let Some(if_node) = if_node.filter(|x| x.is_token() || !x.is_empty()) {
            self.write(" if ");
            if have_not {
                self.write("not ");
            }
            self.prec = self.tables.prec("lambda_body") - 1;
            self.preorder(&if_node)?;
        }
        self.prec = p;
        Ok(())
    }

    /// `get_comprehension_function`
    pub fn get_comprehension_function(&mut self, node: &Node, code_index: isize) -> Result<Node> {
        self.prec = self.tables.prec("lambda_body") - 1;
        let mut code_node = node.at(code_index)?;
        if code_node.is("load_genexpr") {
            code_node = code_node.at(0)?;
        }
        let co = match attr_of(&code_node)? {
            Obj::Code(c) => c,
            _ => return Err(assertion(node_str(&code_node)?)),
        };
        let fresh = self.compile_mode == "listcomp";
        let is_lambda = self.is_lambda()?;
        let (mut tree, customize) = self.build_ast_of(&co, is_lambda, fresh)?;
        self.customize(&customize)?;
        if tree.is("lambda_start") && tree.at(0)?.is_in(&["dom_start", "dom_start_opt"]) {
            tree = tree.at(1)?;
        }
        while tree.plen()? == 1 || tree.is_in(&["stmt", "sstmt", "return", "return_expr"]) {
            self.prec = 100;
            tree = if tree.at(0)?.is_in(&["dom_start", "dom_start_opt"]) { tree.at(1)? } else { tree.at(0)? };
        }
        Ok(tree)
    }

    /// `listcomp_closure3`
    pub fn listcomp_closure3(&mut self, node: &Node) -> R {
        let p = self.prec;
        self.prec = 27;
        let n1 = node.at(1)?;
        let co = match attr_of(&n1)? {
            Obj::Code(c) => c,
            _ => return Err(assertion(node_str(&n1)?).into()),
        };
        let (mut tree, customize) = self.build_ast_of(&co, false, false)?;
        self.customize(&customize)?;
        while tree.plen()? == 1
            || (tree.is_in(&["sstmt", "return"]) && tree.at(-1)?.is_in(&["RETURN_LAST", "RETURN_VALUE"]))
        {
            self.prec = 100;
            tree = tree.at(0)?;
        }
        let mut n = tree.at(1)?;
        let mut collections = vec![node.at(-3)?];
        // None stands for the list [1] that Python appends
        let mut list_ifs: Vec<Option<Node>> = Vec::new();
        let mut stores = Vec::new();
        if self.v2_eq(&[3, 0]) && !n.is("list_iter") {
            return Err(Error::NotImplemented("listcomp_closure3 of Python 3.0".into()).into());
        }
        ensure(n.is("list_iter"))?;
        while n.is("list_iter") {
            n = n.at(0)?;
            if n.is("list_for") {
                stores.push(n.at(2)?);
                let body_index = if self.v2_eq(&[3, 0]) { 5 } else { 3 };
                n = n.at(body_index)?;
                if n.at(0)?.is("list_for") {
                    let mut c = n.at(0)?.at(0)?;
                    if c.is("expr") {
                        c = c.at(0)?;
                    }
                    if c.is("attribute") {
                        c = c.at(0)?;
                    }
                    collections.push(c);
                }
            } else if n.is_in(&["list_if", "list_if_not", "list_if_or_not"]) {
                if n.at(0)?.is("expr") {
                    list_ifs.push(Some(n.clone()));
                } else {
                    list_ifs.push(None);
                }
                if self.v2_eq(&[3, 0]) && n.at(2)?.is("list_iter") {
                    n = n.at(2)?;
                } else {
                    n = if n.at(-1)?.is("come_from_opt") { n.at(-2)? } else { n.at(-1)? };
                }
            } else if n.is("list_if37") {
                list_ifs.push(Some(n.clone()));
                n = n.at(-1)?;
            } else if n.is("list_afor") {
                collections.push(n.at(0)?.at(0)?);
                n = n.at(1)?;
                stores.push(n.at(1)?.at(0)?);
                n = if n.at(2)?.is("list_iter") { n.at(2)? } else { n.at(3)? };
            }
        }
        check_node(n.is("lc_body"), &tree)?;
        let body_index = if self.v2_eq(&[3, 0]) { 1 } else { 0 };
        self.preorder(&n.at(body_index)?)?;
        let n_colls = collections.len();
        for (k, store) in stores.iter().enumerate() {
            if k >= n_colls {
                break;
            }
            let mut token = collections[k].clone();
            if token.is_tree() {
                token = first_child(&token);
            }
            if token.is("LOAD_DEREF") && co.flags & 0x380 != 0 {
                self.write(" async");
            }
            self.write(" for ");
            let store = if self.v2_eq(&[3, 0]) { token.clone() } else { store.clone() };
            self.preorder(&store)?;
            self.write(" in ");
            self.preorder(&collections[k])?;
            if k < list_ifs.len() {
                match &list_ifs[k] {
                    Some(li) => self.preorder(li)?,
                    None => return Err(attribute("'list' object has no attribute 'kind'").into()),
                }
            }
        }
        self.prec = p;
        Ok(())
    }
}
