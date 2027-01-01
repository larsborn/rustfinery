//! `semantics/pysource.py`: the `SourceWalker` (output, traversal, the template engine,
//! `build_ast`, `build_class`, `gen_source`) and `code_deparse`.

use std::collections::BTreeSet;
use std::rc::Rc;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::{py_eq, Obj};

use super::super::super::engine::message;
use super::super::super::tree::{Node, Token};
use super::check_ast::checker;
use super::consts::*;
use super::helper::*;
use super::transform::transform;
use super::{Customize, Frontend};

/// `GenericASTTraversalPruningException` or a real exception.
#[derive(Debug)]
pub enum Flow {
    Prune,
    Err(Error),
}

impl From<Error> for Flow {
    fn from(e: Error) -> Flow {
        Flow::Err(e)
    }
}

/// The result of an `n_*` action: `Err(Flow::Prune)` is `self.prune()`.
pub type R<T = ()> = std::result::Result<T, Flow>;

/// `self.prune()`
pub fn prune<T>() -> R<T> {
    Err(Flow::Prune)
}

/// Turns a `Flow` that is not caught anywhere in Python into the exception that escapes.
pub fn escape(f: Flow) -> Error {
    match f {
        Flow::Err(e) => e,
        // GenericASTTraversalPruningException is a BaseException without a message.
        Flow::Prune => Error::Value(String::new()),
    }
}

/// The deepest nesting of `preorder` calls that the port follows. Python needs at least one
/// frame per level (usually three), so with the default recursion limit it raises
/// `RecursionError` long before; deeper trees are not ported rather than risking the stack.
pub const MAX_DEPTH: usize = 400;

/// The error for a tree that is nested deeper than [`MAX_DEPTH`].
pub fn too_deep() -> Error {
    Error::NotImplemented(format!("syntax tree nested deeper than {} levels", MAX_DEPTH))
}

/// The parameters that `traverse` stacks: `f`, `indent` and `is_lambda`.
#[derive(Debug, Clone)]
pub struct Params {
    pub f: String,
    pub indent: String,
    /// Missing in the parameters of the walker itself: `KeyError: 'is_lambda'`.
    pub is_lambda: Option<bool>,
}

/// `scanner.Code`: the attributes of a code object and its tokens.
pub struct ScannedCode {
    pub co: Rc<Code>,
    pub tokens: Vec<Node>,
    pub customize: Customize,
}

/// `SourceWalker`
pub struct Walker<'a> {
    pub fe: &'a mut dyn Frontend,
    pub version: (u32, u32),
    pub is_pypy: bool,
    pub tables: Tables,
    pub error: bool,
    pub ast_errors: Vec<String>,
    pub classes: Vec<Option<String>>,
    pub compile_mode: String,
    pub currentclass: Option<String>,
    pub is_module: bool,
    pub line_number: i64,
    pub mod_globs: BTreeSet<String>,
    pub name: Option<String>,
    pub param_stack: Vec<Params>,
    pub params: Params,
    pub pending_newlines: usize,
    pub prec: i64,
    pub return_none: bool,
    pub future_unicode_literals: bool,
    pub tolerate_errors: bool,
    pub in_format_string: Option<String>,
    pub hide_internal: bool,
    /// The current nesting of `preorder`.
    pub depth: usize,
    /// The trees that `build_ast` returned, for the tests: (is_lambda, tree as the dump writes it).
    #[cfg(test)]
    pub build_log: Vec<(bool, serde_json::Value)>,
    #[cfg(test)]
    pub code_paths: Vec<(*const (), Vec<usize>)>,
}

/// The first `escape` match of a template from a position.
struct Escape {
    prefix: (usize, usize),
    child: Option<isize>,
    typ: Option<char>,
    expr: Option<String>,
    end: usize,
}

/// `escape.search(fmt, pos)` with the regular expression of consts.py.
fn escape_search(fmt: &str, pos: usize) -> Option<Escape> {
    let b = fmt.as_bytes();
    let mut s = pos;
    loop {
        let p = s + fmt.get(s..)?.find('%')?;
        let q = p + 1;
        // type or {expr} at a position
        let tail = |at: usize| -> Option<(Option<char>, Option<String>, usize)> {
            let c = fmt.get(at..)?.chars().next()?;
            if c != '{' {
                return Some((Some(c), None, at + c.len_utf8()));
            }
            let r = at + 1 + fmt[at + 1..].find('}')?;
            Some((None, Some(fmt[at + 1..r].to_string()), r + 1))
        };
        if q < b.len() && b[q] == b'[' {
            let mut k = q + 1;
            if k < b.len() && b[k] == b'-' {
                k += 1;
            }
            let d0 = k;
            while k < b.len() && b[k].is_ascii_digit() {
                k += 1;
            }
            if k > d0 && k < b.len() && b[k] == b']' {
                let child: isize = fmt[q + 1..k].parse().unwrap_or(0);
                if let Some((typ, expr, end)) = tail(k + 1) {
                    return Some(Escape { prefix: (s, p), child: Some(child), typ, expr, end });
                }
            }
        }
        if let Some((typ, expr, end)) = tail(q) {
            return Some(Escape { prefix: (s, p), child: None, typ, expr, end });
        }
        s = p + 1;
    }
}

/// `tuple.__getitem__` on a template argument.
fn targ(entry: &Entry, k: usize) -> Result<Arg> {
    entry.arg(k).cloned().ok_or_else(|| Error::Index("tuple index out of range".into()))
}

fn tup_items(a: &Arg) -> Option<&Vec<Arg>> {
    match a {
        Arg::T(t) => Some(t),
        _ => None,
    }
}

fn arg_int(a: &Arg) -> Result<i64> {
    match a {
        Arg::I(i) => Ok(*i),
        other => Err(Error::NotImplemented(format!("template argument {} where an int is expected", other.repr()))),
    }
}

/// `str(value)` of a template argument that is written.
fn arg_str(a: &Arg) -> String {
    match a {
        Arg::S(s) => s.clone(),
        Arg::I(i) => i.to_string(),
        Arg::N => "None".into(),
        Arg::T(_) => a.repr(),
    }
}

/// `node in value` where `value` is the second item of a template argument.
fn kind_in_arg(node: &Node, a: &Arg) -> Result<bool> {
    match a {
        Arg::T(items) => Ok(items.iter().any(|x| match x {
            Arg::S(s) => node.is(s),
            _ => false,
        })),
        Arg::S(s) => Ok(s.contains(&*node.kind())),
        other => Err(Error::Type(format!("argument of type '{}' is not iterable", other.type_name()))),
    }
}

/// `node.attr`: an `AttributeError` for a tree.
pub fn attr_of(node: &Node) -> Result<Obj> {
    match node.tok() {
        Some(t) => Ok(t.attr.clone()),
        None => Err(attribute("'SyntaxTree' object has no attribute 'attr'")),
    }
}

/// `node.pattr`: an `AttributeError` for a tree.
pub fn pattr_of(node: &Node) -> Result<Obj> {
    match node.tok() {
        Some(t) => Ok(t.pattr.clone()),
        None => Err(attribute("'SyntaxTree' object has no attribute 'pattr'")),
    }
}

/// `node.linestart` of a token; trees have none.
fn linestart_of(node: &Node) -> Option<i64> {
    node.tok().and_then(|t| t.linestart)
}

/// Whether an error is an `AssertionError`.
pub fn is_assertion(e: &Error) -> bool {
    matches!(e, Error::Value(m) if m.starts_with("AssertionError: "))
}

/// Whether an error is a `ParserError` (of `parse_heads` or of `semantics/parser_error.py`).
pub fn is_parser_error(e: &Error) -> bool {
    matches!(e, Error::Syntax(_))
}

/// `Token.format()` of the scanner; used for the text of a `ParserError`.
fn token_format(t: &Node) -> Result<String> {
    let tok = t.tok().ok_or_else(|| Error::NotImplemented("Token.format of a tree".into()))?;
    super::super::tok::try_format(&tok, "", None)
        .map_err(|e| Error::NotImplemented(format!("exception in Token.format of a ParserError: {}", message(&e))))
}

/// `semantics.parser_error.ParserError(error, tokens, debug=False)` and its `str()`.
fn parser_error(e: Error, tokens: &[Node]) -> Error {
    if matches!(e, Error::NotImplemented(_)) {
        return e;
    }
    let mut lines = vec!["--- This code section failed: ---".to_string()];
    for t in tokens {
        match token_format(t) {
            Ok(s) => lines.push(s),
            Err(err) => return err,
        }
    }
    lines.push(String::new());
    lines.push(message(&e));
    Error::Syntax(lines.join("\n"))
}

impl<'a> Walker<'a> {
    /// `SourceWalker.__init__` with `customize_for_version`.
    pub fn new(version: (u32, u32), is_pypy: bool, fe: &'a mut dyn Frontend) -> Walker<'a> {
        Walker {
            fe,
            version,
            is_pypy,
            tables: Tables::new(version, is_pypy),
            error: false,
            ast_errors: Vec::new(),
            classes: Vec::new(),
            compile_mode: "exec".into(),
            currentclass: None,
            is_module: false,
            line_number: 1,
            mod_globs: BTreeSet::new(),
            name: None,
            param_stack: Vec::new(),
            params: Params { f: String::new(), indent: String::new(), is_lambda: None },
            pending_newlines: 0,
            prec: NO_PARENTHESIS_EVER,
            return_none: false,
            future_unicode_literals: false,
            tolerate_errors: false,
            in_format_string: None,
            hide_internal: true,
            depth: 0,
            #[cfg(test)]
            build_log: Vec::new(),
            #[cfg(test)]
            code_paths: Vec::new(),
        }
    }

    /// `self.indent`
    pub fn indent(&self) -> String {
        self.params.indent.clone()
    }

    /// `self.is_lambda`
    pub fn is_lambda(&self) -> Result<bool> {
        self.params.is_lambda.ok_or_else(|| Error::Key("'is_lambda'".into()))
    }

    /// `self.f.write(s)`: directly into the stream, without the handling of line breaks.
    pub fn fwrite(&mut self, s: &str) {
        self.params.f.push_str(s);
    }

    /// `self.f.getvalue()`
    pub fn fvalue(&self) -> &str {
        &self.params.f
    }

    /// `indent_more`
    pub fn indent_more(&mut self, indent: &str) {
        self.params.indent.push_str(indent);
    }

    /// `indent_less`
    pub fn indent_less(&mut self, indent: &str) {
        let n = self.params.indent.chars().count();
        let k = indent.chars().count();
        self.params.indent = self.params.indent.chars().take(n.saturating_sub(k)).collect();
    }

    /// `write(*data)`
    pub fn write_n(&mut self, data: &[&str]) {
        if data.is_empty() || (data.len() == 1 && data[0].is_empty()) {
            return;
        }
        let mut out: String = data.concat();
        let mut n = 0usize;
        let total = out.chars().count();
        for c in out.clone().chars() {
            if c == '\n' {
                n += 1;
                if n == total {
                    self.pending_newlines = self.pending_newlines.max(n);
                    return;
                }
            } else if n > 0 {
                self.pending_newlines = self.pending_newlines.max(n);
                out = out[n..].to_string();
                break;
            } else {
                break;
            }
        }
        if self.pending_newlines > 0 {
            let nl = "\n".repeat(self.pending_newlines);
            self.params.f.push_str(&nl);
            self.pending_newlines = 0;
        }
        for c in out.chars().rev() {
            if c == '\n' {
                self.pending_newlines += 1;
            } else {
                break;
            }
        }
        if self.pending_newlines > 0 {
            let cut = out.len() - self.pending_newlines;
            out.truncate(cut);
        }
        self.params.f.push_str(&out);
    }

    /// `write(data)`
    pub fn write(&mut self, s: &str) {
        self.write_n(&[s]);
    }

    /// `println(*data)`
    pub fn println_n(&mut self, data: &[&str]) {
        if !data.is_empty() && !(data.len() == 1 && data[0].is_empty()) {
            self.write_n(data);
        }
        self.pending_newlines = self.pending_newlines.max(1);
    }

    pub fn println(&mut self, s: &str) {
        self.println_n(&[s]);
    }

    /// `indent_if_source_nl`
    pub fn indent_if_source_nl(&mut self, line_number: i64, indent_spaces: &str) -> i64 {
        if line_number != self.line_number {
            let s = format!("\n{}", indent_spaces);
            self.write(&s);
        }
        self.line_number
    }

    /// `set_pos_info`
    fn set_pos_info(&mut self, node: &Node) {
        if let Some(l) = linestart_of(node) {
            if l != 0 {
                self.line_number = l;
            }
        }
    }

    /// `SourceWalker.preorder` (`GenericASTTraversal.preorder` and `set_pos_info`)
    pub fn preorder(&mut self, node: &Node) -> Result<()> {
        if self.depth >= MAX_DEPTH {
            return Err(too_deep());
        }
        self.depth += 1;
        let r = self.preorder_inner(node);
        self.depth -= 1;
        r
    }

    fn preorder_inner(&mut self, node: &Node) -> Result<()> {
        match self.dispatch(node) {
            Ok(()) => {
                let mut i = 0;
                while let Some(kid) = node.get(i) {
                    self.preorder(&kid)?;
                    i += 1;
                }
            }
            Err(Flow::Prune) => {}
            Err(Flow::Err(e)) => return Err(e),
        }
        self.set_pos_info(node);
        Ok(())
    }

    /// `traverse`
    pub fn traverse(&mut self, node: &Node, indent: Option<&str>, is_lambda: bool) -> Result<String> {
        let indent = match indent {
            Some(s) => s.to_string(),
            None => self.params.indent.clone(),
        };
        let p = self.pending_newlines;
        self.pending_newlines = 0;
        let new = Params { f: String::new(), indent, is_lambda: Some(is_lambda) };
        let old = std::mem::replace(&mut self.params, new);
        self.param_stack.push(old);
        self.preorder(node)?;
        let nl = "\n".repeat(self.pending_newlines);
        self.params.f.push_str(&nl);
        let old = self.param_stack.pop().expect("param stack");
        let result = std::mem::replace(&mut self.params, old).f;
        self.pending_newlines = p;
        Ok(result)
    }

    /// `traverse(node)` with the defaults.
    pub fn trav(&mut self, node: &Node) -> Result<String> {
        self.traverse(node, None, false)
    }

    /// `_get_mapping` and the key lookup of `default`: the entry for a node, if any.
    fn mapping_entry(&self, node: &Node) -> Result<Option<Rc<Entry>>> {
        if node.is_in(&["stmt", "c_stmt", "call", "delete", "store"]) {
            let key = node.at(-1)?;
            Ok(self.tables.r.get(&*key.kind()).cloned())
        } else {
            Ok(self.tables.direct.get(&*node.kind()).cloned())
        }
    }

    /// `default`
    pub fn default(&mut self, node: &Node) -> R {
        if let Some(entry) = self.mapping_entry(node)? {
            self.template_engine(&entry, node)?;
            return prune();
        }
        Ok(())
    }

    /// `template_engine(entry, startnode)`
    pub fn template_engine(&mut self, entry: &Entry, startnode: &Node) -> Result<()> {
        let fmt = match &entry.fmt {
            Fmt::S(s) => s.clone(),
            Fmt::NotStr(name, _) => {
                return Err(Error::Type(format!("expected string or bytes-like object, got '{}'", name)))
            }
        };
        let mut arg = 1usize;
        let mut i = 0usize;
        let mut m = escape_search(&fmt, 0);
        while let Some(e) = m {
            i = e.end;
            self.write(&fmt[e.prefix.0..e.prefix.1]);
            let typ = e.typ.unwrap_or('{');
            let mut node = startnode.clone();
            if let Some(c) = e.child {
                node = node.at(c)?;
            }
            match typ {
                '%' => self.write("%"),
                '+' => {
                    self.line_number += 1;
                    self.indent_more(TAB);
                }
                '-' => {
                    self.line_number += 1;
                    self.indent_less(TAB);
                }
                '|' => {
                    self.line_number += 1;
                    let indent = self.indent();
                    self.write(&indent);
                }
                ',' => {
                    if node.is_in(&["unpack", "unpack_w_parens"]) && py_eq(&attr_of(&node.at(0)?)?, &Obj::int(1)) {
                        self.write(",");
                    }
                }
                'c' => {
                    let mut index = targ(entry, arg)?;
                    if let Arg::T(items) = index.clone() {
                        let i0 = arg_int(items.first().ok_or_else(|| Error::Index("tuple index out of range".into()))?)?;
                        let i1 = items.get(1).ok_or_else(|| Error::Index("tuple index out of range".into()))?;
                        let sub = node.at(i0 as isize)?;
                        if let Arg::S(name) = i1 {
                            if !sub.is(name) {
                                return Err(assertion(format!(
                                    "at {}[{}], expected '{}' node; got '{}'",
                                    node.kind(),
                                    arg,
                                    name,
                                    sub.kind()
                                )));
                            }
                        } else if !kind_in_arg(&sub, i1)? {
                            return Err(assertion(format!(
                                "at {}[{}], expected to be in '{}' node; got '{}'",
                                node.kind(),
                                arg,
                                arg_str(i1),
                                sub.kind()
                            )));
                        }
                        index = items[0].clone();
                    }
                    let index = match index {
                        Arg::I(k) => k,
                        other => {
                            return Err(assertion(format!(
                                "at {}[{}], <class '{}'> should be int or tuple",
                                node.kind(),
                                arg,
                                other.type_name()
                            )))
                        }
                    };
                    let sub = match node.at(index as isize) {
                        Ok(s) => s,
                        Err(_) => {
                            let n = node.plen()?;
                            return Err(runtime(format!(
                                "\n                        Expanding '{}' in template '{}[{}]':\n                        {} is invalid; has only {} entries\n                        ",
                                node.kind(),
                                entry.repr(),
                                arg,
                                index,
                                n
                            )));
                        }
                    };
                    self.preorder(&sub)?;
                    arg += 1;
                }
                'p' => {
                    let p = self.prec;
                    let tup = targ(entry, arg)?;
                    let items = tup_items(&tup).ok_or_else(|| assertion(""))?.clone();
                    let index;
                    if items.len() == 3 {
                        index = arg_int(&items[0])?;
                        self.prec = arg_int(&items[2])?;
                        let sub = node.at(index as isize)?;
                        if let Arg::S(name) = &items[1] {
                            if !sub.is(name) {
                                return Err(assertion(format!(
                                    "at {}[{}], expected '{}' node; got '{}'",
                                    node.kind(),
                                    arg,
                                    name,
                                    sub.kind()
                                )));
                            }
                        } else if !kind_in_arg(&sub, &items[1])? {
                            return Err(assertion(format!(
                                "at {}[{}], expected to be in '{}' node; got '{}'",
                                node.kind(),
                                index,
                                arg_str(&items[1]),
                                sub.kind()
                            )));
                        }
                    } else {
                        ensure(items.len() == 2)?;
                        index = arg_int(&items[0])?;
                        self.prec = arg_int(&items[1])?;
                    }
                    let sub = node.at(index as isize)?;
                    self.preorder(&sub)?;
                    self.prec = p;
                    arg += 1;
                }
                'C' | 'D' | 'P' => {
                    let tup = targ(entry, arg)?;
                    let items = match tup_items(&tup) {
                        Some(t) if t.len() == if typ == 'P' { 4 } else { 3 } => t.clone(),
                        _ => {
                            return Err(Error::NotImplemented(format!(
                                "unpacking of template argument {} for %{}",
                                tup.repr(),
                                typ
                            )))
                        }
                    };
                    let p = self.prec;
                    if typ == 'P' {
                        self.prec = arg_int(&items[3])?;
                    }
                    let low = arg_int(&items[0])?;
                    let high = arg_int(&items[1])?;
                    let sep = arg_str(&items[2]);
                    let clamp = |v: i64| v.clamp(isize::MIN as i64, isize::MAX as i64) as isize;
                    let subs = node.slice(Some(clamp(low)), Some(clamp(high)))?;
                    let mut remaining = subs.len();
                    for sub in subs {
                        if typ == 'D' {
                            remaining -= 1;
                            if sub.plen()? > 0 {
                                self.preorder(&sub)?;
                                if remaining > 0 {
                                    self.write(&sep);
                                }
                            }
                        } else {
                            self.preorder(&sub)?;
                            remaining -= 1;
                            if remaining > 0 {
                                self.write(&sep);
                            }
                        }
                    }
                    if typ == 'P' {
                        self.prec = p;
                    }
                    arg += 1;
                }
                'x' => {
                    let a = targ(entry, arg)?;
                    ensure(matches!(a, Arg::T(_)))?;
                    arg += 1;
                }
                '{' => {
                    let expr = e.expr.clone().unwrap_or_default();
                    if expr.is_empty() {
                        return Err(Error::Index("string index out of range".into()));
                    }
                    if expr.starts_with('%') {
                        let index = targ(entry, arg)?;
                        let sub = Entry { fmt: Fmt::S(expr.clone()), args: vec![index] };
                        self.template_engine(&sub, &node)?;
                        arg += 1;
                    } else {
                        let value = self.eval_expr(&expr, &node)?;
                        if !matches!(&value, Obj::Str(s) if s.is_empty()) {
                            let s = py_str(&value);
                            self.write_n(&[&s]);
                        }
                    }
                }
                _ => {}
            }
            m = escape_search(&fmt, i);
        }
        let rest = fmt[i..].to_string();
        self.write(&rest);
        Ok(())
    }

    /// `eval(expr, node.__dict__)` for the expressions that the templates use.
    fn eval_expr(&self, expr: &str, node: &Node) -> Result<Obj> {
        let name = match expr {
            "pattr" | "pattr.replace(\"-\", \" \")" => "pattr",
            "attr" | "attr[0]" => "attr",
            other => return Err(Error::NotImplemented(format!("template expression {}", other))),
        };
        let value = match node.tok() {
            Some(t) => {
                if name == "pattr" {
                    t.pattr.clone()
                } else {
                    t.attr.clone()
                }
            }
            None => return Err(Error::Value(format!("name '{}' is not defined", name))),
        };
        match expr {
            "pattr.replace(\"-\", \" \")" => match &value {
                Obj::Str(s) => Ok(Obj::str(&s.replace('-', " "))),
                other => Err(attribute(format!("'{}' object has no attribute 'replace'", other.type_name()))),
            },
            "attr[0]" => match &value {
                Obj::Tuple(t) => t.first().cloned().ok_or_else(|| Error::Index("tuple index out of range".into())),
                Obj::List(l) => l.borrow().first().cloned().ok_or_else(|| Error::Index("list index out of range".into())),
                Obj::Str(s) => s
                    .chars()
                    .next()
                    .map(|c| Obj::str(&c.to_string()))
                    .ok_or_else(|| Error::Index("string index out of range".into())),
                other => Err(Error::Type(format!("'{}' object is not subscriptable", other.type_name()))),
            },
            _ => Ok(value),
        }
    }

    /// `template_engine` with an entry built in the code.
    pub fn template(&mut self, fmt: &str, args: Vec<Arg>, node: &Node) -> Result<()> {
        self.template_engine(&Entry::new(fmt, args), node)
    }

    /// `customize`: entries of `TABLE_R` for the opcodes with a variable number of arguments.
    pub fn customize(&mut self, customize: &Customize) -> Result<()> {
        for (k, v) in customize.iter() {
            if self.tables.r.contains_key(k) {
                continue;
            }
            let op = match k.rfind('_') {
                Some(p) => &k[..p],
                None => &k[..k.len().saturating_sub(k.chars().last().map(|c| c.len_utf8()).unwrap_or(0))],
            };
            let entry = if k.starts_with("CALL_METHOD") || k.starts_with("CALL_FUNCTION_KW") {
                Entry::new("%c(%P)", vec![i(0), t(vec![i(1), i(-1), s(", "), i(100)])])
            } else if op == "CALL_FUNCTION" {
                Entry::new(
                    "%c(%P)",
                    vec![t(vec![i(0), s("expr")]), t(vec![i(1), i(-1), s(", "), i(self.tables.prec("yield") - 1)])],
                )
            } else if matches!(op, "CALL_FUNCTION_VAR" | "CALL_FUNCTION_VAR_KW" | "CALL_FUNCTION_KW") {
                let (mut template_str, mut p2) = if crate::pylib::obj::py_eq(v, &Obj::int(0)) {
                    ("%c(%C".to_string(), t(vec![i(0), i(0), Arg::N]))
                } else {
                    ("%c(%C, ".to_string(), t(vec![i(1), i(-2), s(", ")]))
                };
                let has_sep = |p: &Arg| matches!(p, Arg::T(x) if matches!(x.get(2), Some(Arg::S(s)) if !s.is_empty()));
                if op == "CALL_FUNCTION_VAR" {
                    template_str.push_str("*%c)");
                    Entry::new(&template_str, vec![i(0), p2, i(-2)])
                } else if op == "CALL_FUNCTION_KW" {
                    template_str.push_str("**%c)");
                    Entry::new(&template_str, vec![i(0), p2, i(-2)])
                } else {
                    template_str.push_str("*%c, **%c)");
                    if has_sep(&p2) {
                        p2 = t(vec![i(1), i(-3), s(", ")]);
                    }
                    Entry::new(&template_str, vec![i(0), p2, i(-3), i(-2)])
                }
            } else {
                continue;
            };
            self.tables.r.insert(k.clone(), Rc::new(entry));
        }
        Ok(())
    }

    /// `scanner.Code(co, self.scanner, ...)`
    pub fn scan_code(&mut self, co: &Rc<Code>) -> Result<ScannedCode> {
        let (tokens, customize) = self.fe.ingest(co)?;
        Ok(ScannedCode { co: co.clone(), tokens, customize })
    }

    /// `build_ast`
    pub fn build_ast(
        &mut self,
        tokens: &mut Vec<Node>,
        customize: &mut Customize,
        code: &Rc<Code>,
        is_lambda: bool,
        none_in_names: bool,
        is_top_level_module: bool,
    ) -> Result<Node> {
        let tree = self.build_ast_inner(tokens, customize, code, is_lambda, none_in_names, is_top_level_module)?;
        #[cfg(test)]
        {
            let j = super::super::super::stage::encode_node(&tree, &self.code_paths);
            self.build_log.push((is_lambda, j));
        }
        Ok(tree)
    }

    fn build_ast_inner(
        &mut self,
        tokens: &mut Vec<Node>,
        customize: &mut Customize,
        code: &Rc<Code>,
        is_lambda: bool,
        none_in_names: bool,
        is_top_level_module: bool,
    ) -> Result<Node> {
        if is_lambda {
            for t in tokens.iter() {
                if t.is("RETURN_END_IF") {
                    t.set_kind("RETURN_END_IF_LAMBDA");
                } else if t.is("RETURN_VALUE") {
                    t.set_kind("RETURN_VALUE_LAMBDA");
                }
            }
            let mut marker = Token::new("LAMBDA_MARKER");
            marker.optype = Some(Rc::from("pseudo"));
            tokens.push(Node::token(marker));
            let parse_tree = match self.fe.parse(tokens, customize, true) {
                Ok(t) => t,
                Err(e) if is_parser_error(&e) || is_assertion(&e) => return Err(parser_error(e, tokens)),
                Err(e) => return Err(e),
            };
            self.customize(customize)?;
            return transform(&parse_tree, code);
        }
        if self.hide_internal {
            if tokens.len() >= 2 && !none_in_names {
                let last = tokens[tokens.len() - 1].clone();
                if last.is_in(&["RETURN_VALUE", "RETURN_VALUE_LAMBDA"]) {
                    let load_const = tokens[tokens.len() - 2].clone();
                    if load_const.is("LOAD_CONST") {
                        if is_top_level_module || matches!(load_const.pattr(), Obj::None) {
                            let n = tokens.len();
                            tokens.truncate(n - 2);
                        } else {
                            tokens.push(Node::token(token("RETURN_LAST")));
                        }
                    } else {
                        tokens.push(Node::token(token("RETURN_LAST")));
                    }
                }
            }
            if tokens.is_empty() {
                return Ok(pass_tree());
            }
        }
        let parse_tree = match self.fe.parse(tokens, customize, false) {
            Ok(t) => t,
            Err(e) if is_assertion(&e) => return Err(parser_error(e, tokens)),
            Err(e) => return Err(e),
        };
        checker(&parse_tree, false, &mut self.ast_errors)?;
        self.customize(customize)?;
        transform(&parse_tree, code)
    }

    /// `gen_source`
    pub fn gen_source(
        &mut self,
        tree: &Node,
        name: Option<String>,
        customize: &Customize,
        is_lambda: bool,
        return_none: bool,
    ) -> Result<()> {
        let rn = self.return_none;
        self.return_none = return_none;
        let old_name = std::mem::replace(&mut self.name, name);
        if tree.plen()? == 0 {
            let indent = self.indent();
            self.println_n(&[&indent, "pass"]);
        } else {
            self.customize(customize)?;
            let text = self.traverse(tree, None, is_lambda)?;
            if self.in_format_string.is_some() || is_lambda {
                self.write(&text);
            } else {
                self.println(&text);
            }
        }
        self.name = old_name;
        self.return_none = rn;
        Ok(())
    }

    /// `build_class`
    pub fn build_class(&mut self, code: &Obj) -> Result<()> {
        let co = match code {
            Obj::Code(c) => c.clone(),
            _ => return Err(assertion("")),
        };
        self.classes.push(self.currentclass.clone());
        let mut code = self.scan_code(&co)?;
        let indent = self.indent();
        let tree = self.build_ast(&mut code.tokens, &mut code.customize, &co, false, false, false)?;
        ensure(tree.is("stmts"))?;
        if tree.at(0)?.is("docstring") {
            let s = self.trav(&tree.at(0)?)?;
            self.println(&s);
            tree.del(0)?;
        }
        let mut first_stmt = tree.at(0)?;
        if node_eq(&first_stmt, &name_module()) && self.hide_internal {
            let _ = tree.del(0);
            if let Ok(f) = tree.at(0) {
                first_stmt = f;
            }
        }
        let have_qualname = (|| -> Result<bool> {
            Ok(first_stmt.is("assign")
                && first_stmt.at(0)?.at(0)?.is("LOAD_STR")
                && first_stmt.at(1)?.is("store")
                && node_eq(&first_stmt.at(1)?.at(0)?, &store_qualname()))
        })()
        .unwrap_or(false);
        if have_qualname && self.hide_internal {
            tree.del(0)?;
        }
        let mut globals = BTreeSet::new();
        let mut nonlocals = BTreeSet::new();
        find_globals_and_nonlocals(&tree, &mut globals, &mut nonlocals, &co)?;
        for g in &globals {
            self.println_n(&[&indent, "global ", g]);
        }
        for nl in &nonlocals {
            self.println_n(&[&indent, "nonlocal ", nl]);
        }
        let old_name = self.name.clone();
        self.gen_source(&tree, Some(py_str(&co.name)), &code.customize, false, false)?;
        self.name = old_name;
        self.classes.pop();
        Ok(())
    }

    /// `is_return_none`
    pub fn is_return_none(&self, node: &Node) -> Result<bool> {
        let n0 = node.at(0)?;
        let ret = n0.is("return_expr") && n0.at(0)?.is("expr") && n0.at(0)?.at(0)?.is("LOAD_CONST") && {
            matches!(pattr_of(&n0.at(0)?.at(0)?)?, Obj::None)
        };
        if ret {
            return Ok(true);
        }
        let other = Node::tree(
            "return",
            vec![Node::tree("return_expr", vec![none_tree()]), Node::token(token("RETURN_VALUE"))],
        );
        Ok(node_eq(node, &other))
    }

    /// `pp_tuple`
    pub fn pp_tuple(&mut self, tup: &[Obj]) {
        let last_line = self.fvalue().split('\n').last().unwrap_or("").to_string();
        let mut ll = last_line.chars().count() + 1;
        let indent = " ".repeat(ll);
        self.write("(");
        let mut sep = String::new();
        for item in tup {
            let sep_now = sep.clone();
            self.write(&sep_now);
            ll += sep.chars().count();
            let s = better_repr(item);
            ll += s.chars().count();
            self.write(&s);
            sep = ",".into();
            if ll > LINE_LENGTH {
                ll = 0;
                sep.push('\n');
                sep.push_str(&indent);
            } else {
                sep.push(' ');
            }
        }
        if tup.len() == 1 {
            self.write(", ");
        }
        self.write(")");
    }

    /// `print_super_classes3`
    pub fn print_super_classes3(&mut self, node: &Node) -> Result<()> {
        let n = node.plen()? as isize - 1;
        let mut j: isize = 0;
        if !node.is("expr") {
            if node.is("kwarg") {
                self.template("(%[0]{attr}=%c)", vec![i(1)], node)?;
                return Ok(());
            }
            let mut kwargs: Option<Vec<Obj>> = None;
            let opname = node.at(n)?.k();
            ensure(opname.starts_with("CALL_FUNCTION") || opname.starts_with("CALL_METHOD"))?;
            let mut i_: isize;
            if opname.starts_with("CALL_FUNCTION_KW") {
                let a = attr_of(&node.at(n - 1)?)?;
                let items = match &a {
                    Obj::Tuple(t) => t.as_ref().clone(),
                    _ => return Err(assertion("")),
                };
                i_ = n - (items.len() as isize + 1);
                let nattr = attr_of(&node.at(n)?)?;
                let nattr = crate::pylib::obj::small_int(&nattr)
                    .ok_or_else(|| Error::NotImplemented("CALL_FUNCTION_KW attr that is not an int".into()))?;
                j = 1 + n - nattr as isize;
                kwargs = Some(items);
            } else {
                let start = n - 2;
                i_ = start;
                let mut k = start;
                while k > 0 {
                    i_ = k;
                    if !node.at(k)?.is_in(&["expr", "call", "LOAD_CLASSNAME"]) {
                        break;
                    }
                    k -= 1;
                }
                if i_ == start {
                    return Ok(());
                }
                i_ += 2;
            }
            let line_separator = ", ";
            let mut sep = "";
            self.write("(");
            let m = if kwargs.as_ref().is_some_and(|k| !k.is_empty()) { n - 1 } else { n };
            if let Some(kw) = kwargs.as_ref().filter(|k| !k.is_empty()) {
                while j < i_ {
                    self.write(sep);
                    let value = self.trav(&node.at(j)?)?;
                    self.write(&value);
                    sep = line_separator;
                    j += 1;
                }
                j = 0;
                while i_ < m {
                    self.write(sep);
                    let value = self.trav(&node.at(i_)?)?;
                    let name = kw.get(j as usize).ok_or_else(|| Error::Index("tuple index out of range".into()))?;
                    let s = format!("{}={}", py_str(name), value);
                    self.write(&s);
                    sep = line_separator;
                    j += 1;
                    i_ += 1;
                }
            } else {
                while i_ < m {
                    let value = self.trav(&node.at(i_)?)?;
                    i_ += 1;
                    self.write_n(&[sep, &value]);
                    sep = line_separator;
                }
            }
        } else {
            if node.at(0)?.is("LOAD_STR") {
                return Ok(());
            }
            let value = self.trav(&node.at(0)?)?;
            self.write("(");
            self.write(&value);
        }
        self.write(")");
        Ok(())
    }
}

/// `semantics.pysource.code_deparse` with `compile_mode="exec"`: what it writes to `out`.
pub fn code_deparse(co: &Rc<Code>, version: (u32, u32), is_pypy: bool, fe: &mut dyn Frontend) -> Result<String> {
    #[cfg(test)]
    let paths = fe.code_paths();
    let (mut tokens, mut customize) = fe.ingest(co)?;
    let mut w = Walker::new(version, is_pypy, fe);
    #[cfg(test)]
    {
        w.code_paths = paths;
    }
    let r = deparse(&mut w, co, &mut tokens, &mut customize);
    #[cfg(test)]
    {
        LAST_BUILD_LOG.with(|l| *l.borrow_mut() = std::mem::take(&mut w.build_log));
    }
    r
}

#[cfg(test)]
thread_local! {
    pub static LAST_BUILD_LOG: std::cell::RefCell<Vec<(bool, serde_json::Value)>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn deparse(w: &mut Walker, co: &Rc<Code>, tokens: &mut Vec<Node>, customize: &mut Customize) -> Result<String> {
    let is_top_level_module = py_eq(&co.name, &Obj::str("<module>"));
    let ast = w.build_ast(tokens, customize, co, false, false, is_top_level_module)?;
    check(ast.is("stmts"), || format!("Should have parsed grammar start to 'stmts'; got: {}", ast.kind()))?;
    let mut globs = BTreeSet::new();
    let mut nonlocals = BTreeSet::new();
    find_globals_and_nonlocals(&ast, &mut globs, &mut nonlocals, co)?;
    w.mod_globs = globs;
    w.is_module = true;
    ensure(nonlocals.is_empty())?;
    w.future_unicode_literals = co.flags & 0x20000 != 0;
    w.gen_source(&ast, Some(py_str(&co.name)), customize, false, false)?;
    for g in w.mod_globs.clone() {
        let s = format!("# global {} ## Warning: Unused global\n", g);
        w.write(&s);
    }
    if !w.ast_errors.is_empty() {
        return Err(Error::Value("Deparsing hit an internal grammar-rule bug".into()));
    }
    if w.error {
        return Err(Error::Value("Deparsing stopped due to parse error".into()));
    }
    Ok(std::mem::take(&mut w.params.f))
}
