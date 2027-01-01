//! `semantics/helper.py` and `util.py`, plus the Python semantics of syntax trees that the walker
//! relies on: indexing (`node[i]`), `len(node)`, slicing, `==` between tokens and trees (see
//! `Token.__eq__` and `spark_parser.ast.AST.__eq__`) and `copy.copy`.

use std::collections::BTreeSet;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::{py_eq, repr, Obj};

use super::super::super::tree::{Node, NodeData, Tree};

/// An `AssertionError` with a message (`engine::message` strips the class name).
pub fn assertion(msg: impl AsRef<str>) -> Error {
    Error::Value(format!("AssertionError: {}", msg.as_ref()))
}

/// A `RuntimeError`.
pub fn runtime(msg: impl AsRef<str>) -> Error {
    Error::Value(format!("RuntimeError: {}", msg.as_ref()))
}

/// An `AttributeError`.
pub fn attribute(msg: impl AsRef<str>) -> Error {
    Error::Value(format!("AttributeError: {}", msg.as_ref()))
}

/// `assert cond, msg`
pub fn check(cond: bool, msg: impl FnOnce() -> String) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(assertion(msg()))
    }
}

/// `assert cond`
pub fn ensure(cond: bool) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(assertion(""))
    }
}

/// Python behaviour of syntax tree nodes.
pub trait NodeExt {
    /// `node[i]`
    fn at(&self, i: isize) -> Result<Node>;
    /// `len(node)`
    fn plen(&self) -> Result<usize>;
    /// `node in ("a", "b", ...)`
    fn is_in(&self, kinds: &[&str]) -> bool;
    /// `node.kind.startswith(prefix)`
    fn starts(&self, prefix: &str) -> bool;
    /// `node[lo:hi]` with Python's slice semantics.
    fn slice(&self, lo: Option<isize>, hi: Option<isize>) -> Result<Vec<Node>>;
    /// `node.kind` as a `String`.
    fn k(&self) -> String;
    /// `SyntaxTree.isNone()`
    fn is_none_tree(&self) -> Result<bool>;
    /// `node.pop()`
    fn pop(&self) -> Result<Node>;
    /// `del node[i]`
    fn del(&self, i: isize) -> Result<()>;
    /// `node[i] = value`
    fn set(&self, i: isize, value: Node) -> Result<()>;
    /// `isinstance(node, SyntaxTree)` and it has the attribute `optype == "pseudo"`.
    fn optype_is(&self, optype: &str) -> bool;
    /// `node.attr` if it is a code object.
    fn code_attr(&self) -> Option<std::rc::Rc<Code>>;
}

fn norm(i: isize, n: usize) -> Option<usize> {
    let n = n as isize;
    let k = if i < 0 { n + i } else { i };
    if k < 0 || k >= n {
        None
    } else {
        Some(k as usize)
    }
}

/// Python slice bounds for a sequence of length `n`.
pub fn slice_bounds(lo: Option<isize>, hi: Option<isize>, n: usize) -> (usize, usize) {
    let n = n as isize;
    let fix = |v: isize| -> isize {
        if v < 0 {
            (v + n).max(0)
        } else {
            v.min(n)
        }
    };
    let a = lo.map(fix).unwrap_or(0);
    let b = hi.map(fix).unwrap_or(n);
    if b < a {
        (a as usize, a as usize)
    } else {
        (a as usize, b as usize)
    }
}

impl NodeExt for Node {
    fn at(&self, i: isize) -> Result<Node> {
        match &*self.0.borrow() {
            NodeData::Token(_) => Err(Error::Index(String::new())),
            NodeData::Tree(t) => match norm(i, t.children.len()) {
                Some(k) => Ok(t.children[k].clone()),
                None => Err(Error::Index("list index out of range".into())),
            },
        }
    }

    fn plen(&self) -> Result<usize> {
        match &*self.0.borrow() {
            NodeData::Token(_) => Err(Error::Type("object of type 'Token' has no len()".into())),
            NodeData::Tree(t) => Ok(t.children.len()),
        }
    }

    fn is_in(&self, kinds: &[&str]) -> bool {
        let k = self.kind();
        kinds.iter().any(|x| *x == &*k)
    }

    fn starts(&self, prefix: &str) -> bool {
        self.kind().starts_with(prefix)
    }

    fn slice(&self, lo: Option<isize>, hi: Option<isize>) -> Result<Vec<Node>> {
        match &*self.0.borrow() {
            NodeData::Token(_) => Err(Error::Index(String::new())),
            NodeData::Tree(t) => {
                let (a, b) = slice_bounds(lo, hi, t.children.len());
                Ok(t.children[a..b].to_vec())
            }
        }
    }

    fn k(&self) -> String {
        self.kind().to_string()
    }

    fn is_none_tree(&self) -> Result<bool> {
        match &*self.0.borrow() {
            NodeData::Token(_) => Err(attribute("'Token' object has no attribute 'isNone'")),
            NodeData::Tree(t) => Ok(t.children.len() == 1 && eq_none_token(&t.children[0])),
        }
    }

    fn pop(&self) -> Result<Node> {
        match &mut *self.0.borrow_mut() {
            NodeData::Token(_) => Err(attribute("'Token' object has no attribute 'pop'")),
            NodeData::Tree(t) => t.children.pop().ok_or_else(|| Error::Index("pop from empty list".into())),
        }
    }

    fn del(&self, i: isize) -> Result<()> {
        match &mut *self.0.borrow_mut() {
            NodeData::Token(_) => Err(attribute("__delitem__")),
            NodeData::Tree(t) => match norm(i, t.children.len()) {
                Some(k) => {
                    t.children.remove(k);
                    Ok(())
                }
                None => Err(Error::Index("list assignment index out of range".into())),
            },
        }
    }

    fn set(&self, i: isize, value: Node) -> Result<()> {
        match &mut *self.0.borrow_mut() {
            NodeData::Token(_) => Err(Error::Type("'Token' object does not support item assignment".into())),
            NodeData::Tree(t) => match norm(i, t.children.len()) {
                Some(k) => {
                    t.children[k] = value;
                    Ok(())
                }
                None => Err(Error::Index("list assignment index out of range".into())),
            },
        }
    }

    fn optype_is(&self, optype: &str) -> bool {
        self.tok().map(|t| t.optype.as_deref() == Some(optype)).unwrap_or(false)
    }

    fn code_attr(&self) -> Option<std::rc::Rc<Code>> {
        match self.tok().map(|t| t.attr.clone()) {
            Some(Obj::Code(c)) => Some(c),
            _ => None,
        }
    }
}

/// `NoneToken == node`
pub fn eq_none_token(node: &Node) -> bool {
    match &*node.0.borrow() {
        NodeData::Token(t) => &*t.kind == "LOAD_CONST" && (matches!(t.pattr, Obj::None) || matches!(t.attr, Obj::None)),
        NodeData::Tree(t) => &*t.kind == "LOAD_CONST",
    }
}

/// `a == b` for tokens and trees.
pub fn node_eq(a: &Node, b: &Node) -> bool {
    if a.same(b) {
        return true;
    }
    let (da, db) = (a.0.borrow(), b.0.borrow());
    match (&*da, &*db) {
        (NodeData::Token(x), NodeData::Token(y)) => {
            x.kind == y.kind && (py_eq(&x.pattr, &y.pattr) || py_eq(&x.attr, &y.attr))
        }
        (NodeData::Tree(x), NodeData::Tree(y)) => {
            x.kind == y.kind
                && x.children.len() == y.children.len()
                && x.children.iter().zip(y.children.iter()).all(|(p, q)| node_eq(p, q))
        }
        (NodeData::Token(x), NodeData::Tree(y)) => x.kind == y.kind,
        (NodeData::Tree(x), NodeData::Token(y)) => x.kind == y.kind,
    }
}

/// `copy.copy(node)`: a new token with the same attributes, or a new tree with the same kind
/// and a new list of the same children.
pub fn shallow_copy(node: &Node) -> Node {
    match &*node.0.borrow() {
        NodeData::Token(t) => Node::token(t.clone()),
        NodeData::Tree(t) => Node(std::rc::Rc::new(std::cell::RefCell::new(NodeData::Tree(Tree {
            kind: t.kind.clone(),
            children: t.children.clone(),
            transformed_by: t.transformed_by.clone(),
        })))),
    }
}

/// `SyntaxTree(kind, children, transformed_by=...)`
pub fn tree_by(kind: &str, children: Vec<Node>, transformed_by: &str) -> Node {
    let n = Node::tree(kind, children);
    set_transformed_by(&n, transformed_by);
    n
}

/// `node.transformed_by = value` (trees only; tokens get a new attribute that nothing reads)
pub fn set_transformed_by(node: &Node, value: &str) {
    if let Some(mut t) = node.tree_mut() {
        t.transformed_by = Some(value.to_string());
    }
}

/// `escape_string`
pub fn escape_string(s: &str) -> String {
    let mut s = s.to_string();
    let mut quote = None;
    for q in ["\"", "'", "\"\"\"", "'''"] {
        if !s.contains(q) {
            quote = Some(q);
            break;
        }
    }
    let quote = match quote {
        Some(q) => q,
        None => {
            s = s.replace("\"\"\"", "\\\"\"\"");
            "\"\"\""
        }
    };
    let s = s.replace('\t', "\\t").replace('\n', "\\n").replace('\r', "\\r");
    format!("{}{}{}", quote, s, quote)
}

/// `strip_quotes`
pub fn strip_quotes(s: &str) -> String {
    let n = s.chars().count();
    let cut = |a: usize, b: usize| -> String { s.chars().skip(a).take(n.saturating_sub(a + b)).collect() };
    if s.starts_with("'''") && s.ends_with("'''") {
        if n < 6 {
            return String::new();
        }
        cut(3, 3)
    } else if s.starts_with("\"\"\"") && s.ends_with("\"\"\"") {
        if n < 6 {
            return String::new();
        }
        cut(3, 3)
    } else if s.starts_with('\'') && s.ends_with('\'') {
        if n < 2 {
            return String::new();
        }
        cut(1, 1)
    } else if s.starts_with('"') && s.ends_with('"') {
        if n < 2 {
            return String::new();
        }
        cut(1, 1)
    } else {
        s.to_string()
    }
}

/// `is_lambda_mode`
pub fn is_lambda_mode(compile_mode: &str) -> bool {
    matches!(compile_mode, "dictcomp" | "genexpr" | "lambda" | "listcomp" | "setcomp")
}

/// `flatten_list`
pub fn flatten_list(nodes: &[Node]) -> Result<Vec<Node>> {
    let mut flat = Vec::new();
    for elem in nodes {
        if elem.is("expr1024") {
            for sub in elem.children() {
                ensure(sub.is("expr32"))?;
                flat.extend(sub.children());
            }
        } else if elem.is("expr32") {
            for sub in elem.children() {
                ensure(sub.is("expr"))?;
                flat.push(sub);
            }
        } else {
            flat.push(elem.clone());
        }
    }
    Ok(flat)
}

/// The `str` value of a name-like attribute that goes into a set of names.
fn name_of(o: &Obj) -> Result<String> {
    match o {
        Obj::Str(s) => Ok(s.to_string()),
        other => Err(Error::NotImplemented(format!("global or nonlocal name that is not a str: {}", repr(other)))),
    }
}

/// `find_all_globals`
pub fn find_all_globals(node: &Node, globs: &mut BTreeSet<String>) -> Result<()> {
    for n in node.children() {
        if n.is_tree() {
            find_all_globals(&n, globs)?;
        } else if n.is_in(&["STORE_GLOBAL", "DELETE_GLOBAL", "LOAD_GLOBAL"]) {
            globs.insert(name_of(&n.pattr())?);
        }
    }
    Ok(())
}

/// `find_globals_and_nonlocals`
pub fn find_globals_and_nonlocals(
    node: &Node,
    globs: &mut BTreeSet<String>,
    nonlocals: &mut BTreeSet<String>,
    code: &Code,
) -> Result<()> {
    for n in node.children() {
        if n.is_tree() {
            find_globals_and_nonlocals(&n, globs, nonlocals, code)?;
        } else if n.is_in(&["STORE_GLOBAL", "DELETE_GLOBAL"]) {
            globs.insert(name_of(&n.pattr())?);
        } else if n.is_in(&["STORE_DEREF", "DELETE_DEREF"]) {
            let pattr = n.pattr();
            let in_free = code.freevars.seq_items().unwrap_or_default().iter().any(|f| py_eq(f, &pattr));
            if in_free && !py_eq(&pattr, &code.name) && !py_eq(&code.name, &Obj::str("<lambda>")) {
                nonlocals.insert(name_of(&pattr)?);
            }
        }
    }
    Ok(())
}

/// `find_none`
pub fn find_none(node: &Node) -> bool {
    for n in node.children() {
        if n.is_tree() {
            if !n.is_in(&["return_stmt", "return_if_stmt"]) && find_none(&n) {
                return true;
            }
        } else if n.is("LOAD_CONST") && matches!(n.pattr(), Obj::None) {
            return true;
        }
    }
    false
}

/// `is_negative_zero`
fn is_negative_zero(f: f64) -> bool {
    f == 0.0 && f.is_sign_negative()
}

/// `better_repr`
pub fn better_repr(v: &Obj) -> String {
    match v {
        Obj::Float(f) => {
            if f.is_nan() || f.is_infinite() {
                format!("float('{}')", crate::pylib::obj::to_str(v))
            } else if is_negative_zero(*f) {
                "-0.0".into()
            } else {
                repr(v)
            }
        }
        Obj::Complex(re, im) => {
            format!("complex({}, {})", better_repr(&Obj::Float(*re)), better_repr(&Obj::Float(*im)))
        }
        Obj::Tuple(t) => {
            if t.len() == 1 {
                format!("({},)", better_repr(&t[0]))
            } else {
                format!("({})", t.iter().map(better_repr).collect::<Vec<_>>().join(", "))
            }
        }
        Obj::List(l) => {
            let l = l.borrow();
            if l.len() == 1 {
                format!("[{},]", better_repr(&l[0]))
            } else {
                format!("[{}]", l.iter().map(better_repr).collect::<Vec<_>>().join(", "))
            }
        }
        _ => repr(v),
    }
}

/// `str(obj)` for the values that the templates write.
pub fn py_str(o: &Obj) -> String {
    crate::pylib::obj::to_str(o)
}

/// `iscode(obj)`
pub fn iscode(o: &Obj) -> bool {
    matches!(o, Obj::Code(_))
}

/// `str.expandtabs()` with the default tab size 8.
pub fn expandtabs(s: &str) -> String {
    let mut out = String::new();
    let mut col = 0usize;
    for c in s.chars() {
        match c {
            '\t' => {
                let n = 8 - (col % 8);
                out.extend(std::iter::repeat(' ').take(n));
                col += n;
            }
            '\n' | '\r' => {
                out.push(c);
                col = 0;
            }
            _ => {
                out.push(c);
                col += 1;
            }
        }
    }
    out
}
