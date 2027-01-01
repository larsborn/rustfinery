//! `semantics/helper.py` and `util.py`, plus the Python semantics of syntax trees that the walker
//! relies on. The parts that are the same in decompyle3 are re-exported from its walker.

use std::collections::BTreeSet;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::{py_eq, repr, str_repr, Obj};

use super::super::super::tree::{Node, NodeData};

pub use crate::decompile::decompyle3::semantics::helper::{
    assertion, attribute, check, ensure, escape_string, expandtabs, find_all_globals, find_none, flatten_list,
    is_lambda_mode, iscode, node_eq, py_str, runtime, set_transformed_by, shallow_copy, slice_bounds, strip_quotes,
    tree_by, NodeExt,
};

/// `SyntaxTree.first_child` of uncompyle6 (`parsers/treenode.py`): the first token going down
/// the first children, or the innermost empty tree.
pub fn first_child(node: &Node) -> Node {
    let mut n = node.clone();
    loop {
        match n.get(0) {
            Some(c) if c.is_tree() => n = c,
            Some(c) => return c,
            None => return n,
        }
    }
}

/// `SyntaxTree.last_child` of uncompyle6.
pub fn last_child(node: &Node) -> Node {
    let mut n = node.clone();
    loop {
        match n.get(-1) {
            Some(c) if c.is_tree() => n = c,
            Some(c) => return c,
            None => return n,
        }
    }
}

/// `find_code_node(node, start)`
pub fn find_code_node(node: &Node, start: isize) -> Result<Node> {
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
    let text = node_str(node)?;
    Err(assertion(format!("did not find code node starting at {} in {}", start, text)))
}

/// The `str` value of a name-like attribute that goes into a set of names.
fn name_of(o: &Obj) -> Result<String> {
    match o {
        Obj::Str(s) => Ok(s.to_string()),
        other => Err(Error::NotImplemented(format!("global or nonlocal name that is not a str: {}", repr(other)))),
    }
}

/// `find_globals_and_nonlocals(node, globs, nonlocals, code, version)`
pub fn find_globals_and_nonlocals(
    node: &Node,
    globs: &mut BTreeSet<String>,
    nonlocals: &mut BTreeSet<String>,
    code: &Code,
    version3: bool,
) -> Result<()> {
    for n in node.children() {
        if n.is_tree() {
            find_globals_and_nonlocals(&n, globs, nonlocals, code, version3)?;
        } else if n.is_in(&["STORE_GLOBAL", "DELETE_GLOBAL"]) {
            globs.insert(name_of(&n.pattr())?);
        } else if version3 && n.is_in(&["STORE_DEREF", "DELETE_DEREF"]) {
            let pattr = n.pattr();
            let in_free = code.freevars.seq_items().unwrap_or_default().iter().any(|f| py_eq(f, &pattr));
            if in_free && !py_eq(&pattr, &code.name) && !py_eq(&code.name, &Obj::str("<lambda>")) {
                nonlocals.insert(name_of(&pattr)?);
            }
        }
    }
    Ok(())
}

/// `get_code_name(code)`
pub fn get_code_name(code: &Code) -> Result<String> {
    match &code.name {
        Obj::Str(s) => Ok(s.to_string()),
        Obj::Unicode2(b) => match std::str::from_utf8(b) {
            Ok(s) => Ok(s.to_string()),
            Err(_) => Err(Error::NotImplemented("co_name that is not UTF-8".into())),
        },
        other => Err(Error::NotImplemented(format!("co_name of type {}", other.type_name()))),
    }
}

/// `float.__str__` for the test of `better_repr`.
fn is_nan_or_inf(f: f64) -> bool {
    f.is_nan() || f.is_infinite()
}

/// `better_repr(v, version)`
pub fn better_repr(v: &Obj) -> Result<String> {
    Ok(match v {
        Obj::Float(f) => {
            if is_nan_or_inf(*f) {
                format!("float('{}')", crate::pylib::obj::to_str(v))
            } else if *f == 0.0 && f.is_sign_negative() {
                "-0.0".into()
            } else {
                repr(v)
            }
        }
        Obj::Complex(re, im) => {
            format!("complex({}, {})", better_repr(&Obj::Float(*re))?, better_repr(&Obj::Float(*im))?)
        }
        Obj::Tuple(t) => {
            if t.len() == 1 {
                format!("({},)", better_repr(&t[0])?)
            } else {
                let mut parts = Vec::new();
                for x in t.iter() {
                    parts.push(better_repr(x)?);
                }
                format!("({})", parts.join(", "))
            }
        }
        Obj::List(l) => {
            let l = l.borrow();
            if l.len() == 1 {
                format!("[{},]", better_repr(&l[0])?)
            } else if l.is_empty() {
                "[]".into()
            } else {
                // `better_repr(i)` without the version: see temp/bugs/uncompyle6_semantics.md
                return Err(Error::Type("better_repr() missing 1 required positional argument: 'version'".into()));
            }
        }
        _ => repr(v),
    })
}

/// `gen_function_parens_adjust(mapping_key, node)` of helper.py
pub fn gen_function_parens_adjust(mapping_key: &Node, node: &Node) -> Result<()> {
    if !mapping_key.is("CALL_FUNCTION_1") {
        return Ok(());
    }
    let args_node = node.at(-2)?;
    if args_node.is("pos_arg") {
        ensure(args_node.at(0)?.is("expr"))?;
        let n = args_node.at(0)?.at(0)?;
        if n.is("generator_exp") {
            node.set_kind("call_generator");
        }
    }
    Ok(())
}

/// `Token.format(line_prefix, token_num)` of uncompyle6's scanner (`scanners/tok.py`).
pub fn token_format(t: &Node, line_prefix: &str, token_num: Option<usize>) -> Result<String> {
    let s = {
        let tok = t.tok().ok_or_else(|| Error::NotImplemented("Token.format of a tree".into()))?;
        crate::decompile::uncompyle6::tok::try_format(&tok, line_prefix, token_num)?
    };
    if let Some(mut tok) = t.tok_mut() {
        crate::decompile::uncompyle6::tok::apply_format_side_effect(&mut tok)?;
    }
    Ok(s)
}

/// `SyntaxTree.__repr1__(indent, sibNum)`
fn repr1(node: &Node, indent: &str, sib_num: Option<usize>) -> Result<String> {
    let mut rv = node.k();
    if let Some(k) = sib_num {
        rv = format!("{:2}. {}", k, rv);
    }
    let n = node.len();
    let enumerate_children = n > 1;
    if enumerate_children {
        rv.push_str(&format!(" ({})", n));
    }
    if let Some(tb) = node.tree_ref().and_then(|t| t.transformed_by.clone()) {
        rv.push_str(&format!(" (transformed by {})", tb));
    }
    let mut out = format!("{}{}", indent, rv);
    let indent = format!("{}    ", indent);
    for (k, child) in node.children().iter().enumerate() {
        let c = if child.is_tree() {
            repr1(child, &indent, if enumerate_children { Some(k) } else { None })?
        } else {
            let mut inst = token_format(child, "", None)?;
            if inst.starts_with('\n') {
                inst.remove(0);
            }
            if enumerate_children {
                format!("{}{:2}. {}", indent, k, inst)
            } else {
                format!("{}{}", indent, inst)
            }
        };
        out.push('\n');
        out.push_str(&c);
    }
    Ok(out)
}

/// `str(node)`: `Token.format()` for a token, `SyntaxTree.__repr__` for a tree.
pub fn node_str(node: &Node) -> Result<String> {
    if node.is_token() {
        token_format(node, "", None)
    } else {
        repr1(node, "", None)
    }
}

/// `assert cond, node` (the message is `str(node)`).
pub fn check_node(cond: bool, node: &Node) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(assertion(node_str(node)?))
    }
}

/// `print_docstring(self, indent, docstring)` without the writes: the text to write after the
/// indentation, as (prefix like `r`, quote, lines).
pub fn docstring_parts(docstring: &Obj) -> Result<(String, &'static str, Vec<String>)> {
    let docstring: String = match docstring {
        Obj::Bytes(b) => decode_backslashreplace(b),
        Obj::Str(s) => s.to_string(),
        Obj::Unicode2(_) => docstring.str_data().unwrap_or_default(),
        other => return Err(attribute(format!("'{}' object has no attribute 'find'", other.type_name()))),
    };
    let mut quote = "\"\"\"";
    if docstring.contains(quote) && !docstring.contains("'''") {
        quote = "'''";
    }
    let r = str_repr(&expandtabs(&docstring));
    let mut docstring: String = {
        let n = r.chars().count();
        r.chars().skip(1).take(n - 2).collect()
    };
    for (orig, replace) in [("\\\\", "\t"), ("\\r\\n", "\n"), ("\\n", "\n"), ("\\r", "\n"), ("\\\"", "\""), ("\\'", "'")] {
        docstring = docstring.replace(orig, replace);
    }
    let chars: Vec<char> = docstring.chars().collect();
    let mut prefix = String::new();
    if docstring.contains('\t')
        && !docstring.contains('\\')
        && chars.len() >= 2
        && chars[chars.len() - 1] != '\t'
        && (chars[chars.len() - 1] != '"' || chars[chars.len() - 2] == '\t')
    {
        prefix.push('r');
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
    let lines = docstring.split('\n').map(|s| s.to_string()).collect();
    Ok((prefix, quote, lines))
}

/// `bytes.decode("utf8", errors="backslashreplace")`
pub fn decode_backslashreplace(b: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = b;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(s);
                return out;
            }
            Err(e) => {
                let good = e.valid_up_to();
                out.push_str(std::str::from_utf8(&rest[..good]).unwrap());
                let bad = e.error_len().unwrap_or(rest.len() - good);
                for x in &rest[good..good + bad] {
                    out.push_str(&format!("\\x{:02x}", x));
                }
                rest = &rest[good + bad..];
            }
        }
    }
}

/// `node.kind in (...)` where a `NodeData` is at hand.
pub fn kind_of(data: &NodeData) -> &str {
    match data {
        NodeData::Token(t) => &t.kind,
        NodeData::Tree(t) => &t.kind,
    }
}

/// Python tuple comparison of versions.
pub fn vcmp(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    a.cmp(b)
}
