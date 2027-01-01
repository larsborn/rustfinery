//! `semantics/consts.py`: the template entries of the tables, the precedence constants and the
//! fixed syntax trees that the walker compares with. The tables themselves are in
//! [`super::tables`], generated from the Python package.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::pylib::obj::{str_repr, Obj};

use super::super::super::tree::{Node, Offset, Token};
use super::tables;

/// `NO_PARENTHESIS_EVER`
pub const NO_PARENTHESIS_EVER: i64 = 100;
/// `PARENTHESIS_ALWAYS`
pub const PARENTHESIS_ALWAYS: i64 = -2;
/// `LINE_LENGTH`
pub const LINE_LENGTH: usize = 80;
/// `TAB`
pub const TAB: &str = "    ";
/// `INDENT_PER_LEVEL`
pub const INDENT_PER_LEVEL: &str = " ";
/// `INDENT_PER_LEVEL[:-1]`
pub const IPL1: &str = "";
/// `maxint` (`sys.maxsize`)
pub const MAXINT: i64 = i64::MAX;
/// `minint`
pub const MININT: i64 = i64::MIN;

/// An argument of a template entry as the generated tables write it.
#[derive(Debug)]
pub enum StaticArg {
    I(i64),
    S(&'static str),
    N,
    T(&'static [StaticArg]),
}

/// The format string of a generated entry: a string, or (for a broken entry) another value.
#[derive(Debug)]
pub enum StaticFmt {
    S(&'static str),
    NotStr(&'static str, StaticArg),
}

/// A template entry as the generated tables write it.
#[derive(Debug)]
pub struct StaticEntry {
    pub fmt: StaticFmt,
    pub args: &'static [StaticArg],
}

/// An argument of a template entry: an `int`, a `str`, `None` or a tuple.
#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    I(i64),
    S(String),
    N,
    T(Vec<Arg>),
}

impl Arg {
    fn from_static(a: &StaticArg) -> Arg {
        match a {
            StaticArg::I(i) => Arg::I(*i),
            StaticArg::S(s) => Arg::S(s.to_string()),
            StaticArg::N => Arg::N,
            StaticArg::T(t) => Arg::T(t.iter().map(Arg::from_static).collect()),
        }
    }

    /// `repr(arg)`
    pub fn repr(&self) -> String {
        match self {
            Arg::I(i) => i.to_string(),
            Arg::S(s) => str_repr(s),
            Arg::N => "None".into(),
            Arg::T(t) => tuple_repr(t.iter().map(|a| a.repr()).collect()),
        }
    }

    /// `type(arg).__name__`
    pub fn type_name(&self) -> &'static str {
        match self {
            Arg::I(_) => "int",
            Arg::S(_) => "str",
            Arg::N => "NoneType",
            Arg::T(_) => "tuple",
        }
    }
}

fn tuple_repr(items: Vec<String>) -> String {
    match items.len() {
        1 => format!("({},)", items[0]),
        _ => format!("({})", items.join(", ")),
    }
}

/// Shorthands for building entries in the code.
pub fn i(v: i64) -> Arg {
    Arg::I(v)
}

pub fn s(v: &str) -> Arg {
    Arg::S(v.to_string())
}

pub fn t(v: Vec<Arg>) -> Arg {
    Arg::T(v)
}

/// The format of an entry: `entry[0]`.
#[derive(Debug, Clone)]
pub enum Fmt {
    S(String),
    /// Not a string (type name, value): `escape.search` raises a `TypeError`.
    NotStr(&'static str, Arg),
}

/// A template entry: `(fmt, arg1, arg2, ...)`.
#[derive(Debug, Clone)]
pub struct Entry {
    pub fmt: Fmt,
    pub args: Vec<Arg>,
}

impl Entry {
    pub fn new(fmt: &str, args: Vec<Arg>) -> Entry {
        Entry { fmt: Fmt::S(fmt.to_string()), args }
    }

    pub fn from_static(e: &StaticEntry) -> Entry {
        Entry {
            fmt: match &e.fmt {
                StaticFmt::S(s) => Fmt::S(s.to_string()),
                StaticFmt::NotStr(name, a) => Fmt::NotStr(name, Arg::from_static(a)),
            },
            args: e.args.iter().map(Arg::from_static).collect(),
        }
    }

    /// `entry[k]` for `k >= 1`.
    pub fn arg(&self, k: usize) -> Option<&Arg> {
        self.args.get(k - 1)
    }

    /// `str(entry)` of the tuple.
    pub fn repr(&self) -> String {
        let mut items = vec![match &self.fmt {
            Fmt::S(s) => str_repr(s),
            Fmt::NotStr(_, a) => a.repr(),
        }];
        items.extend(self.args.iter().map(|a| a.repr()));
        tuple_repr(items)
    }
}

/// The tables of one walker: `TABLE_DIRECT`, `TABLE_R` and `PRECEDENCE` after
/// `customize_for_version`, and the `n_*` actions that it set on the instance.
pub struct Tables {
    pub direct: HashMap<String, Rc<Entry>>,
    pub r: HashMap<String, Rc<Entry>>,
    pub precedence: HashMap<String, i64>,
    pub actions: HashSet<&'static str>,
}

impl Tables {
    /// The tables for a version (only its first two parts matter to `customize_for_version`);
    /// `None` for a version that uncompyle6 does not know.
    pub fn new(version: &[u32], is_pypy: bool) -> Option<Tables> {
        let v2 = (version.first().copied().unwrap_or(0), version.get(1).copied().unwrap_or(0));
        let v = tables::VARIANTS.iter().find(|v| v.version == v2 && v.is_pypy == is_pypy)?;
        let entry = |k: u16| Rc::new(Entry::from_static(&tables::ENTRIES[k as usize]));
        Some(Tables {
            direct: v.direct.iter().map(|(k, e)| (k.to_string(), entry(*e))).collect(),
            r: v.r.iter().map(|(k, e)| (k.to_string(), entry(*e))).collect(),
            precedence: v.precedence.iter().map(|(k, p)| (k.to_string(), *p)).collect(),
            actions: v.actions.iter().copied().collect(),
        })
    }

    /// `PRECEDENCE[key]`
    pub fn prec(&self, key: &str) -> i64 {
        self.precedence[key]
    }

    /// Whether `customize_for_version` set the action `n_<kind>` on the walker.
    pub fn has_action(&self, kind: &str) -> bool {
        self.actions.iter().any(|a| &a[2..] == kind)
    }
}

/// A token as `Token(kind, ...)` creates it without a code object: no argument.
pub fn token(kind: &str) -> Token {
    Token::new(kind)
}

/// `NoneToken = Token("LOAD_CONST", offset=-1, attr=None, pattr=None)`
pub fn none_token() -> Node {
    // `op` comes from the opcodes of the interpreter that ran the reference (3.13): LOAD_CONST is 83
    let mut t = Token::new("LOAD_CONST");
    t.op = Some(83);
    Node::token(t)
}

/// `NONE = SyntaxTree("expr", [NoneToken])`
pub fn none_tree() -> Node {
    Node::tree("expr", vec![none_token()])
}

/// `PASS`
pub fn pass_tree() -> Node {
    Node::tree(
        "stmts",
        vec![Node::tree("sstmt", vec![Node::tree("stmt", vec![Node::tree("pass", vec![])])])],
    )
}

pub fn token_with(kind: &str, pattr: Obj, attr: Obj, optype: Option<&str>) -> Node {
    let mut t = Token::new(kind);
    t.pattr = pattr;
    t.attr = attr;
    t.optype = optype.map(Rc::from);
    Node::token(t)
}

/// `NAME_MODULE`
pub fn name_module() -> Node {
    let tok = |kind: &str, pattr: &str, offset: i64| {
        let mut t = Token::new(kind);
        t.pattr = Obj::str(pattr);
        t.offset = Offset::Int(offset);
        t.has_arg = true;
        t.optype = Some(Rc::from("name"));
        Node::token(t)
    };
    Node::tree(
        "assign",
        vec![
            Node::tree("expr", vec![tok("LOAD_NAME", "__name__", 0)]),
            Node::tree("store", vec![tok("STORE_NAME", "__module__", 3)]),
        ],
    )
}

/// `ASSIGN_DOC_STRING(doc_string, doc_load)`
pub fn assign_doc_string(doc_string: &Obj, doc_load: &str) -> Node {
    Node::tree(
        "assign",
        vec![
            Node::tree("expr", vec![token_with(doc_load, doc_string.clone(), doc_string.clone(), None)]),
            Node::tree("store", vec![token_with("STORE_NAME", Obj::str("__doc__"), Obj::None, Some("name"))]),
        ],
    )
}

/// `RETURN_NONE`
pub fn return_none() -> Node {
    Node::tree(
        "stmt",
        vec![Node::tree("return", vec![none_tree(), Node::token(token("RETURN_VALUE"))])],
    )
}

/// `RETURN_LOCALS`
pub fn return_locals() -> Node {
    Node::tree(
        "return",
        vec![
            Node::tree("return_expr", vec![Node::tree("expr", vec![Node::token(token("LOAD_LOCALS"))])]),
            Node::token(token("RETURN_VALUE")),
        ],
    )
}

/// `ASSIGN_TUPLE_PARAM(param_name)`
pub fn assign_tuple_param(param_name: &Obj) -> Node {
    Node::tree("expr", vec![token_with("LOAD_FAST", param_name.clone(), Obj::None, None)])
}

/// `Token("STORE_NAME", pattr="__qualname__")`
pub fn store_qualname() -> Node {
    token_with("STORE_NAME", Obj::str("__qualname__"), Obj::None, None)
}
