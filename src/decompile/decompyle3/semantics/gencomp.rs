//! `semantics/gencomp.py`: `ComprehensionMixin`, the generators and comprehensions whose code
//! objects are decompiled inline.

use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::super::super::tree::Node;
use super::helper::*;
use super::pysource::{attr_of, prune, Flow, Walker, R};

/// Python truthiness of a node: a tree is a list (false when empty), a token is always true.
fn truthy(n: &Option<Node>) -> bool {
    match n {
        None => false,
        Some(n) => n.is_token() || !n.is_empty(),
    }
}

/// `self.preorder(None)`
fn none_kind() -> Error {
    attribute("'NoneType' object has no attribute 'kind'")
}

/// A local variable that Python reads before any assignment.
fn unbound(name: &str) -> Error {
    Error::Value(format!("cannot access local variable '{}' where it is not associated with a value", name))
}

/// An assertion whose message is the text of a node (`str(node)` needs `Token.format`).
fn assert_with_text(cond: bool) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(Error::NotImplemented("assertion message with the text of a tree".into()))
    }
}

impl<'a> Walker<'a> {
    /// `closure_walk`
    pub fn closure_walk(&mut self, node: &Node, collection_index: isize) -> R {
        let p = self.prec;
        let mut collection_index = collection_index;
        let code_index = if node.at(0)?.is("load_genexpr") { 0 } else { 1 };
        let mut tree = self.get_comprehension_function(node, code_index)?;
        if tree.is_in(&["stmts", "lambda_start"]) {
            tree = tree.at(0)?;
        }
        while tree.plen()? == 1 || tree.is("return_expr_lambda") {
            tree = tree.at(0)?;
        }
        let mut store;
        let iter_index;
        if tree.is("genexpr_func_async") {
            store = tree.at(2)?;
            iter_index = 3;
            collection_index = 3;
        } else if tree.is_in(&["genexpr_func", "dict_comp_func", "set_comp_func"]) {
            store = tree.at(3)?;
            iter_index = 4;
        } else if tree.is("set_comp") {
            tree = tree.at(1)?.at(0)?;
            check(tree.is("set_for"), || tree.k())?;
            store = tree.at(2)?;
            iter_index = 3;
        } else {
            store = tree.at(4)?;
            iter_index = 5;
        }
        let collection = if node.at(collection_index)?.is("get_iter") {
            let expr = node.at(collection_index)?.at(0)?;
            check(expr.is("expr"), || expr.k())?;
            expr
        } else {
            node.at(collection_index)?
        };
        let mut n = tree.at(iter_index)?;
        let mut if_condition: Option<Node> = None;
        ensure(n.is_in(&["comp_iter", "set_iter"]))?;
        while n.is("comp_iter") {
            n = n.at(0)?;
            if n.is_in(&["list_for", "comp_for"]) {
                store = n.at(2)?;
                n = n.at(3)?;
            } else if n.at(0)?.is("c_compare") {
                if_condition = Some(n.clone());
                n = n.at(-1)?;
            } else if n.is_in(&["comp_if", "comp_if_not", "list_if", "list_if_and_or", "list_if_not", "list_if_or_not"]) {
                let n0 = n.at(0)?;
                if n0.is("expr") {
                    if_condition = Some(n.clone());
                    n = n.at(-1)?;
                } else if n0.is_in(&["expr_pjif", "expr_pjiff"]) {
                    if_condition = Some(n.clone());
                    n = n.at(-1)?;
                    ensure(n.is("comp_iter"))?;
                } else if n0.is_in(&["or_jump_if_false_cf", "or_jump_if_false_loop_cf"]) {
                    if_condition = Some(n.at(1)?);
                    n = n.at(1)?;
                } else if n.plen()? == 2 {
                    if_condition = Some(n.at(0)?);
                    n = n.at(1)?;
                } else {
                    if_condition = Some(n.at(1)?);
                    n = n.at(2)?;
                }
            }
        }
        check(n.is_in(&["comp_body", "set_iter"]), || n.k())?;
        self.preorder(&n.at(0)?)?;
        if node.is("generator_exp_async") {
            self.write(" async");
        }
        self.write(" for ");
        self.preorder(&store)?;
        self.write(" in ");
        self.preorder(&collection)?;
        if truthy(&if_condition) {
            self.preorder(if_condition.as_ref().unwrap())?;
        }
        self.prec = p;
        Ok(())
    }

    /// Decompiles the code object of a comprehension with `build_ast` (and a new exec parser
    /// in the lambda compile modes).
    fn build_comprehension(&mut self, code_obj: &Obj, is_lambda: bool) -> Result<(Node, super::pysource::ScannedCode)> {
        let co = match code_obj {
            Obj::Code(c) => c.clone(),
            _ => return Err(Error::NotImplemented("assertion message with the text of a token".into())),
        };
        let mut code = self.scan_code(&co)?;
        let tree = if is_lambda_mode(&self.compile_mode) {
            self.fe.push_fresh_exec_parser()?;
            let tree = self.build_ast(&mut code.tokens, &mut code.customize, &co, is_lambda, false, false)?;
            self.fe.pop_exec_parser();
            tree
        } else {
            self.build_ast(&mut code.tokens, &mut code.customize, &co, is_lambda, false, false)?
        };
        let customize = code.customize.clone();
        self.customize(&customize)?;
        Ok((tree, code))
    }

    /// `comprehension_walk`
    pub fn comprehension_walk(&mut self, node: &Node, iter_index: isize) -> R {
        let p = self.prec;
        self.prec = self.tables.prec("lambda_body") - 1;
        let cn;
        if node.is("dict_comp") {
            cn = node.at(1)?;
        } else if node.is_in(&["generator_exp", "generator_exp_async"]) {
            let load_genexpr = if node.at(0)?.is("load_genexpr") {
                node.at(0)?
            } else if node.at(1)?.is("load_genexpr") {
                node.at(1)?
            } else {
                return Err(unbound("load_genexpr").into());
            };
            cn = load_genexpr.at(0)?;
        } else if node.at(1)?.plen()? > 1 && node.at(1)?.at(1)?.is_token() {
            cn = node.at(1)?.at(1)?;
        } else {
            return Err(assertion("Can't find code for comprehension").into());
        }
        let cattr = attr_of(&cn)?;
        ensure(iscode(&cattr))?;
        let (mut tree, _code) = self.build_comprehension(&cattr, false)?;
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
        let mut n;
        if tree.is_in(&["genexpr_func_async", "genexpr_func"]) {
            let kids = tree.children();
            let mut found = None;
            for k in &kids {
                found = Some(k.clone());
                if k.is("comp_iter") {
                    break;
                }
            }
            n = found.ok_or_else(|| unbound("n"))?;
        } else {
            n = tree.at(iter_index)?;
        }
        assert_with_text(n.is("comp_iter"))?;
        let mut if_condition: Option<Node> = None;
        let mut write_if = false;
        while n.is("comp_iter") {
            n = n.at(0)?;
            if n.is("comp_for") {
                if n.at(0)?.is("SETUP_LOOP") {
                    n = n.at(4)?;
                } else {
                    n = n.at(3)?;
                }
            } else if n.is("comp_if") {
                n = n.at(1)?;
            } else if n.is_in(&["comp_if_not", "comp_if_not_and", "comp_if_not_or", "comp_if_or"]) {
                if_condition = Some(n.clone());
                write_if = true;
                n = n.at(-1)?;
                ensure(n.is("comp_iter"))?;
            }
        }
        check(n.is("comp_body"), || n.k())?;
        self.preorder(&n.at(0)?)?;
        let iter_var_index;
        if node.is("generator_exp_async") {
            self.write(" async");
            iter_var_index = 2;
        } else if !tree.at(iter_index)?.is("store") {
            iter_var_index = iter_index - 1;
        } else {
            iter_var_index = iter_index;
        }
        self.write(" for ");
        self.preorder(&tree.at(iter_var_index)?)?;
        self.write(" in ");
        let iter_expr = if node.at(2)?.is("expr") {
            node.at(2)?
        } else if node.at(3)?.is("get_aiter") {
            node.at(3)?
        } else {
            node.at(-3)?
        };
        assert_with_text(iter_expr.is_in(&["expr", "get_aiter"]))?;
        self.preorder(&iter_expr)?;
        if truthy(&if_condition) && !tree.at(iter_index)?.at(0)?.starts("comp_if") {
            if write_if {
                self.write(" if ");
            }
            self.preorder(if_condition.as_ref().unwrap())?;
        }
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
        let mut node = node.clone();
        let mut collection_node = collection_node;
        let idx = |t: &Node, k: Option<isize>| -> Result<Node> {
            match k {
                Some(k) => t.at(k),
                None => Err(Error::Type("list indices must be integers or slices, not NoneType".into())),
            }
        };

        let n0 = node.at(0)?;
        let mut tree;
        if n0.is_token() && n0.starts("LOAD") && iscode(&n0.attr()) {
            if node.at(3)?.is("get_aiter") {
                let compile_mode = std::mem::replace(&mut self.compile_mode, "genexpr".into());
                let is_lambda = self.is_lambda()?;
                self.params.is_lambda = Some(true);
                let r = self.get_comprehension_function(&node, code_index);
                self.compile_mode = compile_mode;
                self.params.is_lambda = Some(is_lambda);
                tree = match r {
                    Ok(t) => t,
                    Err(Flow::Prune) => return Err(unbound("tree").into()),
                    Err(e) => return Err(e),
                };
            } else {
                tree = self.get_comprehension_function(&node, code_index)?;
            }
        } else if node.plen()? > 2 && {
            let n2 = node.at(2)?;
            n2.is_token() && n2.starts("LOAD") && iscode(&n2.attr())
        } {
            tree = self.get_comprehension_function(&node, 2)?;
        } else {
            tree = node.clone();
        }

        let mut store: Option<Node> = None;
        if tree.is("genexpr_func_async") {
        } else if tree.is("set_iter") {
            tree = tree.at(0)?;
            node = tree.clone();
        } else if !tree.is("genexpr_func") {
            let _genexpr_func_async = tree.at(1)?;
        }

        let mut collection_node_index: Option<isize> = None;
        let mut n: Option<Node> = None;
        if node.is("list_comp_async") {
            if tree.at(0)?.is("expr") && tree.at(0)?.at(0)?.is("list_comp_async") {
                tree = tree.at(0)?.at(0)?;
            }
            if tree.at(0)?.is_in(&["BUILD_LIST_0", "LOAD_ARG"]) {
                let list_afor2 = tree.at(2)?;
                ensure(list_afor2.is("list_afor2"))?;
                let st = list_afor2.at(1)?;
                ensure(st.is("store"))?;
                store = Some(st);
                n = Some(if list_afor2.at(3)?.is("list_iter") { list_afor2.at(3)? } else { list_afor2.at(2)? });
                collection_node_index = Some(1);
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
                    n = Some(genexpr_func_async.at(3)?);
                } else {
                    let set_afor2 = genexpr_func_async;
                    ensure(set_afor2.is("set_afor2"))?;
                    let nn = set_afor2.at(1)?;
                    store = Some(nn.at(1)?);
                    n = Some(nn);
                    collection_node = Some(node.at(3)?);
                }
            }
        } else if node.is("list_afor") {
            collection_node = Some(node.at(0)?);
            let list_afor2 = node.at(1)?;
            ensure(list_afor2.is("list_afor2"))?;
            let st = list_afor2.at(1)?;
            ensure(st.is("store"))?;
            store = Some(st);
            n = Some(list_afor2.at(2)?);
        } else if node.is("set_afor2") {
            collection_node = Some(node.at(0)?);
            let set_iter_async = node.at(1)?;
            ensure(set_iter_async.is("set_iter_async"))?;
            let st = set_iter_async.at(1)?;
            ensure(st.is("store"))?;
            store = Some(st);
            n = Some(set_iter_async.at(2)?);
        } else if node.is("list_comp") && tree.at(0)?.is("expr") {
            tree = tree.at(0)?.at(0)?;
            n = Some(idx(&tree, iter_index)?);
        } else if node.is("set_comp") && tree.at(1)?.is("set_iter") {
            n = Some(tree.at(1)?);
        } else {
            let mut found = None;
            for k in tree.children() {
                if k.is_in(&["comp_iter", "list_iter", "set_iter", "lc_body"]) {
                    found = Some(k);
                    break;
                }
            }
            n = Some(match found {
                Some(k) => k,
                None => idx(&tree, iter_index)?,
            });
        }

        if tree.is_in(&[
            "dict_comp_func",
            "genexpr_func",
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
                    break;
                }
            }
        } else if tree.is_in(&["list_comp_async", "dict_comp_async", "set_afor2"]) {
        } else {
            let nn = n.clone().ok_or_else(|| unbound("n"))?;
            if nn.is_in(&["RETURN_VALUE_LAMBDA", "return_expr_lambda"]) {
                return prune();
            }
            assert_with_text(nn.is_in(&["list_iter", "comp_iter", "set_iter", "set_iter_async"]))?;
        }

        let mut n = n.ok_or_else(|| unbound("n"))?;
        let mut if_nodes: Vec<Node> = Vec::new();
        let mut if_node_parent: Option<Node> = None;
        let mut comp_store: Option<Node> = None;
        if n.is("comp_iter") && !truthy(&store) {
            comp_store = Some(tree.at(3)?);
        }

        while n.is_in(&[
            "comp_iter",
            "list_afor",
            "list_afor2",
            "list_iter",
            "set_afor",
            "set_afor2",
            "set_iter",
            "set_iter_async",
        ]) {
            if n.is_in(&["list_afor", "set_afor"]) {
                n = n.at(1)?;
            } else if n.is_in(&["list_afor2", "set_afor2", "set_iter_async"]) {
                if n.at(1)?.is("store") {
                    store = Some(n.at(1)?);
                }
                n = if n.at(3)?.is_in(&["list_iter", "set_iter"]) { n.at(3)? } else { n.at(2)? };
            } else {
                n = n.at(0)?;
            }

            if n.is_in(&["comp_for", "list_for", "set_for"]) {
                collection_node = Some(n.clone());
                if n.at(2)?.is("store") && !truthy(&store) {
                    store = Some(n.at(2)?);
                    if !truthy(&comp_store) {
                        comp_store = store.clone();
                    }
                }
                n = n.at(3)?;
                ensure(n.is_in(&["comp_iter", "list_iter", "set_iter"]))?;
            } else if n.is("list_if_chained") {
                if_nodes.push(n.at(0)?);
                ensure(n.at(0)?.is("list_if_compare"))?;
                n = n.at(-1)?;
                ensure(n.is("list_iter"))?;
            } else if n.is_in(&["comp_if_not_and", "comp_if_or", "comp_if_or2", "comp_if_or_not", "comp_if_not_or"]) {
                if_nodes.push(n.at(0)?);
                n = n.at(-1)?;
                ensure(n.is("comp_iter"))?;
            } else if n.is_in(&["list_if", "list_if_not", "list_if37", "list_if37_not", "comp_if", "comp_if_not"]) {
                if n.is_in(&["list_if37", "list_if37_not", "comp_if"]) {
                    if n.is_in(&["comp_if", "list_if37", "list_if"]) {
                        if_nodes.push(n.at(0)?);
                    }
                    n = n.at(1)?;
                } else {
                    if n.is("comp_if_not") {
                        if_nodes.push(n.clone());
                    } else {
                        if_node_parent = Some(n.clone());
                        if_nodes.push(n.at(0)?);
                    }
                    if n.at(1)?.is("store") {
                        store = Some(n.at(1)?);
                    }
                    n = if n.at(-1)?.is("come_from_opt") { n.at(-2)? } else { n.at(-1)? };
                }
            } else if n.is("list_if_and_or") {
                if_nodes.push(n.at(-1)?.at(0)?);
                n = n.at(-1)?;
                ensure(n.is("list_iter"))?;
            }
        }

        check(truthy(&store), || "Couldn't find store in list/set comprehension".into())?;
        let store = store.unwrap();

        if !node.is_in(&["list_afor", "set_afor"]) {
            let target = if n.is_in(&["await_expr", "LOAD_ARG"]) { n.clone() } else { n.at(0)? };
            self.preorder(&target)?;
        }

        if node.is_in(&["dict_comp_async", "genexpr_func_async", "list_afor", "list_comp_async", "set_afor2", "set_comp_async"]) {
            self.write(" async");
            if !self.compile_mode.ends_with("comp") {
                collection_node_index = None;
            }
            if collection_node_index.is_none() {
                for (k, child) in node.children().iter().enumerate() {
                    if child.is_in(&["expr", "expr_get_aiter", "get_aiter", "get_iter"]) {
                        collection_node_index = Some(k as isize);
                        break;
                    }
                }
                ensure(collection_node_index.is_some())?;
            }
        } else if node.plen()? >= 3 && node.at(3)?.is("expr") {
            collection_node_index = Some(3);
            collection_node = Some(node.at(3)?);
        } else if node.is("comp_body") {
            collection_node = Some(node.clone());
        } else if node.is("genexpr_func") {
            collection_node_index = Some(0);
        } else if collection_node.is_none() {
            collection_node_index = Some(-3);
        }

        self.write(" for ");
        if truthy(&comp_store) {
            self.preorder(comp_store.as_ref().unwrap())?;
            comp_store = None;
        } else {
            self.preorder(&store)?;
        }
        self.write(" in ");

        if node.is("list_afor") {
            let list_afor2 = node.at(1)?;
            ensure(list_afor2.is("list_afor2"))?;
            ensure(list_afor2.at(2)?.is("list_iter"))?;
            let c = collection_node.clone().ok_or_else(none_kind)?;
            self.preorder(&c)?;
        } else if node.is("set_comp_async") {
            let c = collection_node.clone().ok_or_else(none_kind)?;
            self.preorder(&c)?;
        } else if node.is("list_comp_async") {
            let c = idx(&node, collection_node_index)?;
            self.preorder(&c)?;
        } else if is_lambda_mode(&self.compile_mode) && collection_node_index.is_none() {
            if let Some(c) = collection_node.clone() {
                self.preorder(&c)?;
            } else {
                let n3 = node.at(3)?;
                check(n3.is_in(&["get_aiter", "get_iter"]), || n3.k())?;
                self.preorder(&n3)?;
            }
        } else {
            if !truthy(&collection_node) {
                if node.at(3)?.is("set_iter") {
                    self.preorder(&tree.at(0)?)?;
                }
                collection_node = Some(idx(&node, collection_node_index)?);
            }
            let c = collection_node.clone().unwrap();
            self.preorder(&c)?;
        }

        if tree.is_in(&["list_comp", "set_comp"]) && !self.is_pypy {
            let list_iter = tree.at(1)?;
            ensure(list_iter.is_in(&["list_iter", "set_iter"]))?;
            let list_for = list_iter.at(0)?;
            if list_for.is_in(&["list_for", "set_for"]) {
                let list_iter_inner = list_for.at(3)?;
                ensure(list_iter_inner.is_in(&["list_iter", "set_iter"]))?;
                if !(list_iter_inner.is("set_iter") && list_iter_inner.at(0)?.is("set_comp_body")) {
                    self.preorder(&list_iter_inner)?;
                    if let Some(parent) = &if_node_parent {
                        if node_eq(parent, &list_iter_inner.at(0)?) {
                            self.prec = p;
                            return Ok(());
                        }
                    }
                }
                comp_store = None;
            }
        } else if tree.is("set_comp_func") {
            let mut comp_iter = tree.at(4)?;
            ensure(comp_iter.is_in(&["comp_iter", "await_expr"]))?;
            while comp_iter.is("comp_iter") {
                let comp_for = comp_iter.at(0)?;
                if !comp_for.is("comp_for") {
                    break;
                }
                self.preorder(&comp_iter)?;
                if comp_for.plen()? < 4 {
                    break;
                }
                comp_iter = comp_for.at(3)?;
            }
            ensure(comp_store.is_none())?;
        }

        if truthy(&comp_store) {
            self.preorder(comp_store.as_ref().unwrap())?;
        }

        for if_node in if_nodes {
            if !if_node.is("comp_if_or") {
                self.write(" if ");
            }
            if if_node.is_in(&[
                "c_compare_chained37_false",
                "comp_if_not_and",
                "comp_if_not_or",
                "comp_if_or",
                "comp_if_or2",
                "comp_if_or_not",
            ]) {
                self.preorder(&if_node)?;
            } else {
                if if_node.is_in(&["comp_if_not", "list_if37_not", "list_if_not", "list_if_or_not"]) {
                    self.write("not ");
                }
                self.prec = self.tables.prec("lambda_body") - 1;
                self.preorder(&if_node.at(0)?)?;
            }
        }
        self.prec = p;
        Ok(())
    }

    /// `get_comprehension_function`
    pub fn get_comprehension_function(&mut self, node: &Node, code_index: isize) -> R<Node> {
        self.prec = self.tables.prec("lambda_body") - 1;
        let mut code_node = node.at(code_index)?;
        if code_node.is("load_genexpr") {
            code_node = code_node.at(0)?;
        }
        let code_obj = attr_of(&code_node)?;
        let is_lambda = self.is_lambda()?;
        let (mut tree, _code) = self.build_comprehension(&code_obj, is_lambda)?;
        if tree.is("lambda_start") {
            tree = tree.at(0)?;
        }
        while tree.plen()? == 1 || tree.is_in(&["stmt", "sstmt", "return", "return_expr", "return_expr_lambda"]) {
            self.prec = 100;
            tree = tree.at(0)?;
        }
        Ok(tree)
    }
}
