//! `semantics/transform.py`: `TreeTransform`, which rewrites the parse tree before the walker
//! sees it (asserts, elif chains, docstrings, annotated assignments, ...).

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::{py_eq, Obj};

use super::super::super::tree::{Node, Token};
use super::consts::{assign_doc_string, none_token, return_none};
use super::helper::*;
use super::pysource::attr_of;

/// `STRIPPED_NODES`
const STRIPPED_NODES: &[&str] = &[
    "_come_froms",
    "bb_start_opt",
    "come_froms",
    "compare_chained_middle",
    "compare_chained_middle_return",
    "compare_chained_right",
    "compare_chained_right_return",
    "ending_return",
    "forelsestmt38",
    "genexpr_func_async",
    "if_exp_compare38",
    "tryfinallystmt",
    "with_as",
];

/// `TreeTransform.transform(parse_tree, code, print_fn)`
pub fn transform(parse_tree: &Node, code: &Code) -> Result<Node> {
    let ast = shallow_copy(parse_tree);
    let ast = preorder(&ast)?;
    let n = ast.plen()?;
    // string at the beginning of a function that is not a docstring
    let _ = (|| -> Result<()> {
        let call_stmt = ast.at(0)?.at(0)?;
        if is_not_docstring(&call_stmt) {
            call_stmt.set_kind("string_at_beginning");
            set_transformed_by(&call_stmt, "transform");
        }
        Ok(())
    })();
    let _ = (|| -> Result<()> {
        for i in 0..n as isize {
            let consts = code.consts.seq_items().unwrap_or_default();
            let first = consts.first().ok_or_else(|| Error::Index("tuple index out of range".into()))?;
            let node = ast.at(i)?;
            if node_eq(&node, &assign_doc_string(first, "LOAD_STR")) {
                let load_const = node.first_child().map(|c| shallow_copy(&c));
                let store_name = node.last_child().map(|c| shallow_copy(&c));
                let (Some(load_const), Some(store_name)) = (load_const, store_name) else {
                    return Err(Error::NotImplemented("docstring node without tokens".into()));
                };
                let docstring_ast = tree_by("docstring", vec![load_const, store_name], "transform");
                ast.del(i)?;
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
    Ok(ast)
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

/// `TreeTransform.preorder`
fn preorder(node: &Node) -> Result<Node> {
    preorder_at(node, 0)
}

fn preorder_at(node: &Node, depth: usize) -> Result<Node> {
    if depth >= super::pysource::MAX_DEPTH {
        return Err(super::pysource::too_deep());
    }
    let node = match &*node.kind() {
        "await_expr" => n_await_expr(node)?,
        "mkfunc" => n_mkfunc(node)?,
        "ifstmt" | "ifstmtc" | "iflaststmtc" | "iflaststmt" => n_ifstmt(node)?,
        "ifelsestmt" | "ifelsestmtc" => n_ifelsestmt(node, false)?,
        "import_from37" => n_import_from37(node)?,
        "list_for" => n_list_for(node)?,
        "negated_testtrue" => n_negated_testtrue(node)?,
        "stmts" => n_stmts(node)?,
        _ => node.clone(),
    };
    if node.is_in(STRIPPED_NODES) {
        return strip_pseudo_ops(&node, depth);
    }
    let mut i = 0;
    while let Some(kid) = node.get(i) {
        let new = preorder_at(&kid, depth + 1)?;
        node.set(i, new)?;
        i += 1;
    }
    Ok(node)
}

/// `strip_pseudo_ops`
fn strip_pseudo_ops(node: &Node, depth: usize) -> Result<Node> {
    let new_node = Node::tree_rc(node.kind(), Vec::new());
    for kid in node.children() {
        if kid.optype_is("pseudo") {
            continue;
        }
        let new_kid = preorder_at(&kid, depth + 1)?;
        new_node.push(new_kid);
    }
    Ok(new_node)
}

/// `n_await_expr`
fn n_await_expr(node: &Node) -> Result<Node> {
    let expr = node.at(0)?;
    ensure(expr.is("expr"))?;
    if expr.at(0)?.is("await_expr") {
        let e0 = expr.at(0)?;
        set_transformed_by(&e0, "n_await_expr");
        return Ok(e0);
    }
    Ok(node.clone())
}

/// `find_code_node(node, start)`
fn find_code_node(node: &Node, start: isize) -> Result<Node> {
    let n = node.plen()? as isize;
    let mut i = -start;
    while i < n + 1 {
        let c = node.at(-i)?;
        if c.is("LOAD_CODE") {
            ensure(iscode(&c.attr()))?;
            return Ok(c);
        }
        i += 1;
    }
    Err(Error::NotImplemented("find_code_node without a code node (message needs str(node))".into()))
}

/// `n_mkfunc`
fn n_mkfunc(node: &Node) -> Result<Node> {
    let code_node = find_code_node(node, -3)?;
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

/// `jump_cond in (..., NoneToken)`: the names compare with the kind, `NoneToken` with `==`.
fn jump_in(jump_cond: &Node, kinds: &[&str]) -> bool {
    jump_cond.is_in(kinds) || eq_none_token(jump_cond)
}

/// `n_ifstmt` (also `n_ifstmtc`, `n_iflaststmtc`, `n_iflaststmt`)
fn n_ifstmt(node: &Node) -> Result<Node> {
    let testexpr = node.at(0)?;
    if !testexpr.is_in(&["testexpr", "testexprc"]) {
        return Ok(node.clone());
    }
    let stmts;
    if node.is_in(&["ifstmt", "ifstmtc"]) {
        let mut stmts_opt: Option<Node> = None;
        let mut ifstmts_jump = node.at(1)?;
        if ifstmts_jump.is("ifstmts_jump") {
            let testtrue = shallow_copy(&testexpr.at(0)?);
            if testtrue.is("testtrue") && testtrue.at(0)?.is("or_in_ifexp") {
                let testfalse = shallow_copy(&testtrue);
                testfalse.set_kind("testfalse");
                testfalse.at(0)?.set_kind("or_not");
                return Ok(tree_by("if_or_not_stmt", vec![testfalse, ifstmts_jump], "n_ifstmt"));
            }
        }
        if ifstmts_jump.is("ifstmts_jumpc") && ifstmts_jump.at(0)?.is("ifstmts_jump") {
            ifstmts_jump = ifstmts_jump.at(0)?;
        } else if ifstmts_jump.is("stmts") {
            stmts_opt = Some(node.at(1)?);
        } else if !ifstmts_jump.is_in(&["ifstmts_jump", "ifstmts_jumpc"]) {
            return Ok(node.clone());
        }
        stmts = match stmts_opt {
            Some(s) => s,
            None => ifstmts_jump.at(0)?,
        };
    } else {
        stmts = node.at(1)?;
    }

    if stmts.is_in(&["c_stmts", "stmts", "stmts_opt"]) && stmts.plen()? == 1 {
        let mut raise_stmt = stmts.at(0)?;
        if !raise_stmt.is("raise_stmt1") && raise_stmt.plen()? > 0 {
            raise_stmt = raise_stmt.at(0)?;
        }
        let mut testtrue_or_false = testexpr.at(0)?;
        if testtrue_or_false.is("testexpr") {
            testtrue_or_false = testtrue_or_false.at(0)?;
        }
        if raise_stmt.is("raise_stmt1") && {
            let l = testtrue_or_false.plen()?;
            (1..=2).contains(&l)
        } && {
            let fc = raise_stmt.first_child();
            match fc {
                Some(fc) => py_eq(&fc.pattr(), &Obj::str("AssertionError")),
                None => return Err(attribute("'NoneType' object has no attribute 'pattr'")),
            }
        } {
            let assert_expr;
            let jump_cond;
            if testtrue_or_false.is_in(&["testtrue", "testtruec"]) {
                assert_expr = testtrue_or_false.at(0)?;
                jump_cond = none_token();
            } else {
                if !testtrue_or_false.is_in(&["testfalse", "testfalsec"]) {
                    // the message of the assertion is str(testtrue_or_false), which needs Token.format
                    return Err(Error::NotImplemented("assertion message with the text of a tree".into()));
                }
                assert_expr = testtrue_or_false.at(0)?;
                if assert_expr.is_in(&["and_not", "nand", "not_or", "and"]) {
                    return Ok(node.clone());
                }
                if testtrue_or_false.at(0)?.is("expr_pjif") {
                    jump_cond = testtrue_or_false.at(0)?.at(1)?;
                } else {
                    jump_cond = testtrue_or_false.at(1)?;
                }
                assert_expr.set_kind("assert_expr");
            }
            let expr = raise_stmt.at(0)?;
            let raise_varargs_1 = raise_stmt.at(1)?;
            let call = expr.at(0)?;
            if call.is("call") {
                let kind;
                if jump_in(&jump_cond, &["POP_JUMP_IF_TRUE"]) {
                    kind = "assert2";
                } else {
                    if jump_cond.is("POP_JUMP_IF_FALSE") {
                        return Ok(node.clone());
                    }
                    kind = "assert2not";
                }
                let load_assert = call.at(0)?.first_child();
                let Some(load_assert) = load_assert.filter(|n| n.is_in(&["LOAD_ASSERT", "LOAD_GLOBAL"])) else {
                    return Ok(node.clone());
                };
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
                set_transformed_by(&assert_expr, "n_ifstmt");
                let kind;
                if jump_in(&jump_cond, &["POP_JUMP_IF_TRUE", "POP_JUMP_IF_TRUE_LOOP"]) {
                    kind = "assert";
                } else {
                    ensure(jump_cond.starts("POP_JUMP_IF_"))?;
                    kind = "assertnot";
                }
                let load_assert = expr.at(0)?;
                return Ok(tree_by(kind, vec![assert_expr, jump_cond, load_assert, raise_varargs_1], "n_ifstmt"));
            }
        }
    }
    Ok(node.clone())
}

/// `n_ifelsestmt(node, preprocess)`
fn n_ifelsestmt(node: &Node, preprocess: bool) -> Result<Node> {
    let else_suite = node.at(3)?;
    let mut n = else_suite.at(0)?;
    let mut old_stmts: Option<Node> = None;
    let mut else_suite_index: isize = 1;
    if n.plen()? > 0 && n.at(0)?.is("suite_stmts") {
        n = n.at(0)?;
    }
    let len_n = n.plen()?;
    if len_n == 1 && n.at(0)?.plen()? == 1 && n.at(0)?.is_in(&["c_stmt", "stmt", "stmts"]) {
        n = n.at(0)?.at(0)?;
    } else if len_n == 0 {
        return Ok(node.clone());
    } else if n.at(0)?.is("lastc_stmt") {
        n = n.at(0)?;
        if n.at(0)?.is_in(&["ifstmt", "iflaststmt", "iflaststmtc", "ifelsestmtc", "ifpoplaststmtc"]) {
            n = n.at(0)?;
            if n.is("ifpoplaststmtc") {
                old_stmts = Some(n.at(2)?);
                else_suite_index = 2;
            }
        }
    } else {
        while n.at(0)?.is_in(&["_stmts", "c_stmts", "stmts"]) {
            n = n.at(0)?;
        }
        let len_n = n.plen()?;
        let else_suite_stmts;
        if len_n > 1
            && n.at(0)?.is_tree()
            && n.at(0)?.plen()? == 1
            && n.at(0)?.is_in(&["c_stmt", "stmt"])
            && n.at(1)?.is_in(&["c_stmt", "stmt"])
        {
            else_suite_stmts = n.at(0)?;
        } else if len_n == 1 {
            else_suite_stmts = n.clone();
        } else {
            return Ok(node.clone());
        }
        if else_suite_stmts.at(0)?.is_in(&["ifstmt", "iflaststmt", "ifelsestmt", "ifelsestmtl", "ifelsestmtc"]) {
            old_stmts = Some(n.clone());
            n = else_suite_stmts.at(0)?;
        } else {
            return Ok(node.clone());
        }
    }

    if n.is("last_stmt") {
        n = n.at(0)?;
    }
    if n.is_in(&["ifstmt", "iflaststmt", "iflaststmtc", "ifpoplaststmtc"]) {
        node.set_kind("ifelifstmt");
        n.set_kind("elifstmt");
    } else if n.is("ifelsestmtr") {
        node.set_kind("ifelifstmt");
        n.set_kind("elifelsestmtr");
    } else if n.is_in(&["ifelsestmt", "ifelsestmtc"]) {
        node.set_kind("ifelifstmt");
        n_ifelsestmt(&n, true)?;
        if n.is("ifelifstmt") {
            n.set_kind("elifelifstmt");
        } else if n.is_in(&["ifelsestmt", "ifelsestmtc"]) {
            n.set_kind("elifelsestmt");
        }
    }
    if !preprocess {
        if let Some(old_stmts) = old_stmts {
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
    if importlist37.plen()? == 1 && importlist37.is("importlist37") {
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
    if node.first_child().is_some_and(|c| c.is("SETUP_ANNOTATIONS")) {
        let mut prev = node.at(0)?;
        let mut new_stmts = vec![node.at(0)?];
        for (i, sstmt) in node.slice(Some(1), None)?.into_iter().enumerate() {
            let ann_assign = sstmt.clone();
            let mut sstmt = sstmt;
            if ann_assign.is("ann_assign") && prev.is("assign") {
                let annotate_var = ann_assign.at(-2)?;
                if py_eq(&attr_of(&annotate_var)?, &attr_of(&prev.at(-1)?.at(0)?)?) {
                    let target = node.at(i as isize)?;
                    let k = format!("deleted {}", target.kind());
                    target.set_kind(&k);
                    new_stmts.pop();
                    sstmt = tree_by("ann_assign_init", vec![ann_assign.at(0)?, prev.at(0)?, annotate_var], "n_stmts");
                }
            }
            new_stmts.push(sstmt);
            prev = ann_assign;
        }
        node.set_children(new_stmts);
    }
    Ok(node.clone())
}
