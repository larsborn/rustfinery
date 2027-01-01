//! `semantics/transform.py`: `TreeTransform`, which rewrites the parse tree before the walker
//! sees it (asserts, elif chains, docstrings, annotated assignments, ...).

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::{py_eq, Obj};

use super::super::super::tree::{Node, Token};
use super::consts::{assign_doc_string, none_token, return_none};
use super::helper::*;
use super::pysource::attr_of;

/// `is_docstring(node, version, co_consts)`
pub fn is_docstring(node: &Node, version: &[u32], co_consts: &[Obj]) -> Result<bool> {
    let node = if node.is("sstmt") { node.at(0)? } else { node.clone() };
    let doc_load = if version <= &[2, 7][..] { "LOAD_CONST" } else { "LOAD_STR" };
    let first = co_consts.first().ok_or_else(|| Error::Index("tuple index out of range".into()))?;
    Ok(node_eq(&node, &assign_doc_string(first, doc_load)))
}

/// `is_not_docstring`
fn is_not_docstring(call_stmt_node: &Node) -> bool {
    (|| -> Result<bool> {
        Ok(call_stmt_node.is("call_stmt")
            && call_stmt_node.at(0)?.at(0)?.is("LOAD_STR")
            && call_stmt_node.at(1)?.is("POP_TOP"))
    })()
    .unwrap_or(false)
}

/// `TreeTransform(version).transform(parse_tree, code)`
pub fn transform(parse_tree: &Node, code: &Code, version: &[u32]) -> Result<Node> {
    let tt = Transform { version: version.to_vec() };
    let ast = shallow_copy(parse_tree);
    let ast = tt.preorder(&ast, 0)?;
    let n = ast.plen()?;
    let _ = (|| -> Result<()> {
        let call_stmt = ast.at(0)?.at(0)?;
        if is_not_docstring(&call_stmt) {
            call_stmt.set_kind("string_at_beginning");
            set_transformed_by(&call_stmt, "transform");
        }
        Ok(())
    })();
    let consts = code.consts.seq_items().unwrap_or_default();
    let r = (|| -> Result<()> {
        for k in 0..n as isize {
            let sstmt = ast.at(k)?;
            if sstmt.plen()? == 1 && sstmt.is("sstmt") {
                ast.set(k, ast.at(k)?.at(0)?)?;
            }
            if is_docstring(&ast.at(k)?, version, &consts)? {
                let node = ast.at(k)?;
                let load_const = shallow_copy(&first_child(&node));
                let store_name = shallow_copy(&last_child(&node));
                let docstring_ast = tree_by("docstring", vec![load_const, store_name], "transform");
                ast.del(k)?;
                if let Some(mut t) = ast.tree_mut() {
                    t.children.insert(0, docstring_ast);
                }
                break;
            }
        }
        if node_eq(&ast.at(-1)?, &return_none()) {
            ast.pop()?;
        }
        Ok(())
    })();
    if let Err(e @ Error::NotImplemented(_)) = r {
        return Err(e);
    }
    Ok(ast)
}

struct Transform {
    version: Vec<u32>,
}

impl Transform {
    /// `TreeTransform.preorder`
    fn preorder(&self, node: &Node, depth: usize) -> Result<Node> {
        if depth >= super::pysource::MAX_DEPTH {
            return Err(super::pysource::too_deep());
        }
        let node = match &*node.kind() {
            "mkfunc" => self.n_mkfunc(node)?,
            "ifstmt" | "ifstmtl" | "iflaststmtl" => self.n_ifstmt(node)?,
            "ifelsestmt" | "ifelsestmtc" | "ifelsestmtl" => n_ifelsestmt(node, false)?,
            "import_from37" => n_import_from37(node)?,
            "list_for" => n_list_for(node)?,
            "negated_testtrue" => n_negated_testtrue(node)?,
            "stmts" => n_stmts(node)?,
            _ => node.clone(),
        };
        let mut i = 0;
        while let Some(kid) = node.get(i) {
            let new = self.preorder(&kid, depth + 1)?;
            node.set(i, new)?;
            i += 1;
        }
        Ok(node)
    }

    /// `n_mkfunc`
    fn n_mkfunc(&self, node: &Node) -> Result<Node> {
        let code_index = if self.version.as_slice() >= &[3, 7][..] { -3 } else { -2 };
        let code_node = find_code_node(node, code_index)?;
        let code = match code_node.attr() {
            Obj::Code(c) => c,
            _ => return Err(attribute("co_consts")),
        };
        let mkfunc_pattr = node.at(-1)?.pattr();
        if matches!(mkfunc_pattr, Obj::Tuple(_)) {
            // assert len(mkfunc_pattr) == 4 and isinstance(mkfunc_pattr, int)
            return Err(assertion(""));
        }
        let consts = code.consts.seq_items().unwrap_or_default();
        if !consts.is_empty() && consts[0].is_str() {
            let mut t = Token::new("LOAD_STR");
            t.has_arg = true;
            t.pattr = consts[0].clone();
            let docstring_node = tree_by("docstring", vec![Node::token(t)], "n_mkfunc");
            let mut children = node.slice(None, Some(-1))?;
            children.push(docstring_node);
            children.push(node.at(-1)?);
            return Ok(tree_by("mkfunc", children, "n_mkfunc"));
        }
        Ok(node.clone())
    }

    /// `n_ifstmt` (also `n_ifstmtl`, `n_iflaststmtl`)
    fn n_ifstmt(&self, node: &Node) -> Result<Node> {
        let testexpr = node.at(0)?;
        if !testexpr.is_in(&["testexpr", "testexprl"]) {
            return Ok(node.clone());
        }
        let stmts;
        if node.is_in(&["ifstmt", "ifstmtl"]) {
            let mut ifstmts_jump = node.at(1)?;
            if ifstmts_jump.is("_ifstmts_jumpl") && ifstmts_jump.at(0)?.is("_ifstmts_jump") {
                ifstmts_jump = ifstmts_jump.at(0)?;
            } else if !ifstmts_jump.is_in(&["_ifstmts_jump", "_ifstmts_jumpl", "ifstmts_jumpl"]) {
                return Ok(node.clone());
            }
            stmts = ifstmts_jump.at(0)?;
        } else {
            stmts = node.at(1)?;
        }
        if stmts.is_in(&["c_stmts", "stmts", "stmts_opt"]) && stmts.plen()? == 1 {
            let mut raise_stmt = stmts.at(0)?;
            if !raise_stmt.is("raise_stmt1") && raise_stmt.plen()? > 0 {
                raise_stmt = raise_stmt.at(0)?;
            }
            let testtrue_or_false = testexpr.at(0)?;
            if raise_stmt.is("raise_stmt1") && {
                let l = testtrue_or_false.plen()?;
                (1..=2).contains(&l)
            } && {
                let fc = first_child(&raise_stmt);
                let p = fc.tok().map(|t| t.pattr.clone());
                match p {
                    Some(p) => py_eq(&p, &Obj::str("AssertionError")),
                    None => return Err(attribute("'SyntaxTree' object has no attribute 'pattr'")),
                }
            } {
                let assert_expr;
                let jump_cond;
                if testtrue_or_false.is_in(&["testtrue", "testtruel"]) {
                    assert_expr = testtrue_or_false.at(0)?;
                    jump_cond = none_token();
                } else {
                    ensure(testtrue_or_false.is_in(&["testfalse", "testfalsel"]))?;
                    assert_expr = testtrue_or_false.at(0)?;
                    if assert_expr.is_in(&["testfalse_not_and", "and_not"]) {
                        return Ok(node.clone());
                    }
                    jump_cond = testtrue_or_false.at(1)?;
                    assert_expr.set_kind("assert_expr");
                }
                let expr = raise_stmt.at(0)?;
                let raise_varargs_1 = raise_stmt.at(1)?;
                let call = expr.at(0)?;
                let jump_true = jump_cond.is("jmp_true") || eq_none(&jump_cond);
                if call.is("call") {
                    let kind;
                    if jump_true {
                        kind = "assert2";
                    } else {
                        if jump_cond.is("jmp_false") {
                            return Ok(node.clone());
                        }
                        kind = "assert2not";
                    }
                    let c0 = call.at(0)?;
                    if c0.is_token() {
                        return Err(attribute("'Token' object has no attribute 'first_child'"));
                    }
                    let load_assert = first_child(&c0);
                    if !load_assert.is_in(&["LOAD_ASSERT", "LOAD_GLOBAL"]) {
                        return Ok(node.clone());
                    }
                    if call.at(1)?.is_tree() {
                        let expr = call.at(1)?.at(0)?;
                        set_transformed_by(&assert_expr, "n_ifstmt");
                        return Ok(tree_by(
                            kind,
                            vec![assert_expr, jump_cond, load_assert, expr, raise_varargs_1],
                            "n_ifstmt",
                        ));
                    }
                } else {
                    let kind;
                    if jump_true {
                        // TreeTransform is created without is_pypy: never "assert0_pypy"
                        kind = "assert";
                    } else {
                        ensure(jump_cond.is("jmp_false"))?;
                        kind = "assertnot";
                    }
                    let load_assert = expr.at(0)?;
                    return Ok(tree_by(kind, vec![assert_expr, jump_cond, load_assert, raise_varargs_1], "n_ifstmt"));
                }
            }
        }
        Ok(node.clone())
    }
}

/// `x == NoneToken` (and `x in (..., NoneToken)`)
fn eq_none(n: &Node) -> bool {
    node_eq(n, &none_token())
}

/// `n_ifelsestmt(node, preprocess)`
fn n_ifelsestmt(node: &Node, preprocess: bool) -> Result<Node> {
    let else_suite = node.at(3)?;
    let mut n = else_suite.at(0)?;
    let mut old_stmts: Option<Node> = None;
    let mut else_suite_index: isize = 1;
    let len_n = n.plen()?;
    if len_n == 1 && n.at(0)?.is_tree() && n.at(0)?.plen()? == 1 && n.at(0)?.is("stmt") {
        n = n.at(0)?.at(0)?;
    } else if len_n == 0 {
        return Ok(node.clone());
    }
    if n.at(0)?.is_in(&["lastc_stmt", "lastl_stmt"]) {
        n = n.at(0)?;
    }
    if n.at(0)?.is_in(&["ifstmt", "iflaststmt", "iflaststmtl", "ifelsestmtl", "ifelsestmtc", "ifpoplaststmtl"]) {
        n = n.at(0)?;
        if n.is("ifpoplaststmtl") {
            old_stmts = Some(n.at(2)?);
            else_suite_index = 2;
        }
    } else {
        let else_suite_stmts;
        if len_n > 1 && n.at(0)?.is_tree() && n.at(0)?.plen()? == 1 && n.at(0)?.is("stmt") && n.at(1)?.is("stmt") {
            else_suite_stmts = n.at(0)?;
        } else if len_n == 1 {
            else_suite_stmts = n.clone();
        } else {
            return Ok(node.clone());
        }
        if else_suite_stmts.at(0)?.is_in(&["ifstmt", "iflaststmt", "ifelsestmt", "ifelsestmtl"]) {
            old_stmts = Some(n.clone());
            n = else_suite_stmts.at(0)?;
        } else {
            return Ok(node.clone());
        }
    }

    if n.is_in(&["ifstmt", "iflaststmt", "iflaststmtl", "ifpoplaststmtl"]) {
        node.set_kind("ifelifstmt");
        n.set_kind("elifstmt");
    } else if n.is("ifelsestmtr") {
        node.set_kind("ifelifstmt");
        n.set_kind("elifelsestmtr");
    } else if n.is_in(&["ifelsestmt", "ifelsestmtc", "ifelsestmtl"]) {
        node.set_kind("ifelifstmt");
        n_ifelsestmt(&n, true)?;
        if n.is("ifelifstmt") {
            n.set_kind("elifelifstmt");
        } else if n.is_in(&["ifelsestmt", "ifelsestmtc", "ifelsestmtl"]) {
            n.set_kind("elifelsestmt");
        }
    }
    if !preprocess {
        if let Some(old_stmts) = old_stmts.filter(|o| o.is_token() || o.len() > 0) {
            if n.is("elifstmt") {
                let trailing_else = Node::tree("stmts", old_stmts.slice(Some(1), None)?);
                if trailing_else.plen()? > 0 {
                    let elifelse_stmt =
                        Node::tree("elifelsestmtr", vec![n.at(0)?, n.at(else_suite_index)?, trailing_else]);
                    node.set(3, elifelse_stmt)?;
                } else {
                    let elif_stmt = Node::tree("elifstmt", vec![n.at(0)?, n.at(else_suite_index)?]);
                    node.set(3, elif_stmt)?;
                }
                set_transformed_by(node, "n_ifelsestmt");
            }
        }
        return Ok(node.clone());
    }
    // preprocess=True returns None; the caller ignores it
    Ok(node.clone())
}

/// `n_import_from37`
fn n_import_from37(node: &Node) -> Result<Node> {
    let importlist37 = node.at(3)?;
    if !importlist37.is("importlist37") {
        return Ok(node.clone());
    }
    if importlist37.plen()? == 1 {
        let alias37 = importlist37.at(0)?;
        let store = alias37.at(1)?;
        ensure(store.is("store"))?;
        let alias_name = attr_of(&store.at(0)?)?;
        let import_name_attr = node.at(2)?;
        ensure(import_name_attr.is("IMPORT_NAME_ATTR"))?;
        let a = attr_of(&import_name_attr)?;
        let dotted = match &a {
            Obj::Str(s) => s.split('.').map(|x| x.to_string()).collect::<Vec<_>>(),
            other => return Err(attribute(format!("'{}' object has no attribute 'split'", other.type_name()))),
        };
        if dotted.len() > 1 && py_eq(&Obj::str(dotted.last().unwrap()), &alias_name) {
            return Ok(tree_by(
                "import_as37",
                vec![node.at(0)?, node.at(1)?, import_name_attr, store, node.at(-1)?],
                "n_import_from37",
            ));
        }
    }
    Ok(node.clone())
}

/// `n_list_for`
fn n_list_for(node: &Node) -> Result<Node> {
    let expr = node.at(0)?;
    if expr.is("expr") && expr.at(0)?.is("get_iter") {
        ensure(expr.at(0)?.at(0)?.is("expr"))?;
        node.set(0, expr.at(0)?.at(0)?)?;
        set_transformed_by(node, "('n_list_for',)");
    }
    Ok(node.clone())
}

/// `n_negated_testtrue`
fn n_negated_testtrue(node: &Node) -> Result<Node> {
    ensure(node.at(0)?.is("testtrue"))?;
    let test_node = node.at(0)?.at(0)?;
    set_transformed_by(&test_node, "n_negated_testtrue");
    Ok(test_node)
}

/// `n_stmts`
fn n_stmts(node: &Node) -> Result<Node> {
    if node.len() > 0 && first_child(node).is("SETUP_ANNOTATIONS") {
        let mut prev = node.at(0)?.at(0)?;
        let mut new_stmts = vec![node.at(0)?];
        for (k, sstmt) in node.slice(Some(1), None)?.into_iter().enumerate() {
            let ann_assign = sstmt.at(0)?;
            if ann_assign.is("ann_assign") && prev.is("assign") {
                let annotate_var = ann_assign.at(-2)?;
                if py_eq(&attr_of(&annotate_var)?, &attr_of(&prev.at(-1)?.at(0)?)?) {
                    let target = node.at(k as isize)?;
                    let kd = format!("deleted {}", target.kind());
                    target.set_kind(&kd);
                    new_stmts.pop();
                    let ann_assign_init =
                        Node::tree("ann_assign_init", vec![ann_assign.at(0)?, shallow_copy(&prev.at(0)?), annotate_var]);
                    if sstmt.at(0)?.is("ann_assign") {
                        sstmt.set(0, ann_assign_init)?;
                    } else {
                        sstmt.at(0)?.set(0, ann_assign_init)?;
                    }
                    set_transformed_by(&sstmt.at(0)?, "n_stmts");
                }
            }
            new_stmts.push(sstmt);
            prev = ann_assign;
        }
        node.set_children(new_stmts);
    }
    Ok(node.clone())
}
