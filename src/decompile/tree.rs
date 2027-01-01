//! Tokens (`scanners.tok.Token`) and syntax trees (`parsers.treenode.SyntaxTree`, a
//! `spark_parser.ast.AST`) of both decompilers.
//!
//! A node of a parse tree is either a token or a tree with a kind and children. Both are shared
//! and mutable: the parser puts the tokens of the scanner into trees, and the tree transformer
//! and the semantic walker change kinds and children in place, as the Python code does.

use std::cell::{Ref, RefCell, RefMut};
use std::fmt;
use std::rc::Rc;

use crate::pylib::obj::Obj;

/// The offset of a token: an integer, or a string such as `"10_12"` for an instruction with an
/// extended argument or `"10_0"` for a `COME_FROM` pseudo instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Offset {
    Int(i64),
    Str(String),
}

impl Offset {
    /// `off2int(offset, prefer_last)`
    pub fn off2int(&self, prefer_last: bool) -> i64 {
        match self {
            Offset::Int(i) => *i,
            Offset::Str(s) => {
                let parts: Vec<i64> = s.split('_').map(|p| p.parse().unwrap_or(0)).collect();
                if parts.len() == 1 {
                    return parts[0];
                }
                let (a, b) = (parts[0], parts[1]);
                if a + 2 == b {
                    if prefer_last {
                        b
                    } else {
                        a
                    }
                } else {
                    a
                }
            }
        }
    }
}

impl fmt::Display for Offset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Offset::Int(i) => write!(f, "{}", i),
            Offset::Str(s) => f.write_str(s),
        }
    }
}

/// The attribute `attr` of a token: the argument value of the instruction.
pub type Attr = Obj;

/// A token.
#[derive(Clone, Debug)]
pub struct Token {
    pub kind: Rc<str>,
    pub attr: Attr,
    /// `pattr`: the argument representation; usually a string, `None` if there is none.
    pub pattr: Attr,
    pub offset: Offset,
    /// `linestart`: the line number if the instruction starts a line.
    pub linestart: Option<i64>,
    pub op: Option<u32>,
    pub has_arg: bool,
    pub optype: Option<Rc<str>>,
    pub tos_str: Option<String>,
    pub start_offset: Option<i64>,
    pub has_extended_arg: bool,
    /// The name of the opcode module of xdis that the token came from (`Token.opc`).
    pub opc: Option<&'static str>,
}

impl Token {
    pub fn new(kind: &str) -> Token {
        Token {
            kind: Rc::from(kind),
            attr: Obj::None,
            pattr: Obj::None,
            offset: Offset::Int(-1),
            linestart: None,
            op: None,
            has_arg: false,
            optype: None,
            tos_str: None,
            start_offset: None,
            has_extended_arg: false,
            opc: None,
        }
    }

    pub fn off2int(&self, prefer_last: bool) -> i64 {
        self.offset.off2int(prefer_last)
    }
}

/// The data of a node.
#[derive(Debug)]
pub enum NodeData {
    Token(Token),
    Tree(Tree),
}

/// A tree: a kind and children.
#[derive(Debug, Clone)]
pub struct Tree {
    pub kind: Rc<str>,
    pub children: Vec<Node>,
    pub transformed_by: Option<String>,
}

/// A shared node.
#[derive(Clone, Debug)]
pub struct Node(pub Rc<RefCell<NodeData>>);

impl Node {
    pub fn token(t: Token) -> Node {
        Node(Rc::new(RefCell::new(NodeData::Token(t))))
    }

    pub fn tree(kind: &str, children: Vec<Node>) -> Node {
        Node(Rc::new(RefCell::new(NodeData::Tree(Tree { kind: Rc::from(kind), children, transformed_by: None }))))
    }

    pub fn tree_rc(kind: Rc<str>, children: Vec<Node>) -> Node {
        Node(Rc::new(RefCell::new(NodeData::Tree(Tree { kind, children, transformed_by: None }))))
    }

    pub fn is_token(&self) -> bool {
        matches!(&*self.0.borrow(), NodeData::Token(_))
    }

    pub fn is_tree(&self) -> bool {
        !self.is_token()
    }

    pub fn kind(&self) -> Rc<str> {
        match &*self.0.borrow() {
            NodeData::Token(t) => t.kind.clone(),
            NodeData::Tree(t) => t.kind.clone(),
        }
    }

    /// `node == "kind"`
    pub fn is(&self, kind: &str) -> bool {
        match &*self.0.borrow() {
            NodeData::Token(t) => &*t.kind == kind,
            NodeData::Tree(t) => &*t.kind == kind,
        }
    }

    pub fn set_kind(&self, kind: &str) {
        match &mut *self.0.borrow_mut() {
            NodeData::Token(t) => t.kind = Rc::from(kind),
            NodeData::Tree(t) => t.kind = Rc::from(kind),
        }
    }

    pub fn same(&self, other: &Node) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }

    /// The token of a token node.
    pub fn tok(&self) -> Option<Ref<'_, Token>> {
        Ref::filter_map(self.0.borrow(), |d| match d {
            NodeData::Token(t) => Some(t),
            _ => None,
        })
        .ok()
    }

    pub fn tok_mut(&self) -> Option<RefMut<'_, Token>> {
        RefMut::filter_map(self.0.borrow_mut(), |d| match d {
            NodeData::Token(t) => Some(t),
            _ => None,
        })
        .ok()
    }

    pub fn tree_ref(&self) -> Option<Ref<'_, Tree>> {
        Ref::filter_map(self.0.borrow(), |d| match d {
            NodeData::Tree(t) => Some(t),
            _ => None,
        })
        .ok()
    }

    pub fn tree_mut(&self) -> Option<RefMut<'_, Tree>> {
        RefMut::filter_map(self.0.borrow_mut(), |d| match d {
            NodeData::Tree(t) => Some(t),
            _ => None,
        })
        .ok()
    }

    /// `len(node)`; a token has no children.
    pub fn len(&self) -> usize {
        match &*self.0.borrow() {
            NodeData::Token(_) => 0,
            NodeData::Tree(t) => t.children.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `node[i]` with Python's negative indices; `None` where Python raises `IndexError`.
    pub fn get(&self, i: isize) -> Option<Node> {
        match &*self.0.borrow() {
            NodeData::Token(_) => None,
            NodeData::Tree(t) => {
                let n = t.children.len() as isize;
                let k = if i < 0 { n + i } else { i };
                if k < 0 || k >= n {
                    None
                } else {
                    Some(t.children[k as usize].clone())
                }
            }
        }
    }

    /// The children of a tree; empty for a token.
    pub fn children(&self) -> Vec<Node> {
        match &*self.0.borrow() {
            NodeData::Token(_) => Vec::new(),
            NodeData::Tree(t) => t.children.clone(),
        }
    }

    pub fn push(&self, child: Node) {
        if let Some(mut t) = self.tree_mut() {
            t.children.push(child);
        }
    }

    pub fn set_children(&self, children: Vec<Node>) {
        if let Some(mut t) = self.tree_mut() {
            t.children = children;
        }
    }

    pub fn set_child(&self, i: usize, child: Node) {
        if let Some(mut t) = self.tree_mut() {
            t.children[i] = child;
        }
    }

    /// `token.attr`
    pub fn attr(&self) -> Obj {
        self.tok().map(|t| t.attr.clone()).unwrap_or(Obj::None)
    }

    /// `token.pattr`
    pub fn pattr(&self) -> Obj {
        self.tok().map(|t| t.pattr.clone()).unwrap_or(Obj::None)
    }

    /// `token.offset`
    pub fn offset(&self) -> Option<Offset> {
        self.tok().map(|t| t.offset.clone())
    }

    /// `token.linestart`
    pub fn linestart(&self) -> Option<i64> {
        self.tok().and_then(|t| t.linestart)
    }

    /// `SyntaxTree.first_child`
    pub fn first_child(&self) -> Option<Node> {
        for child in self.children() {
            if child.is_token() {
                return Some(child);
            }
            let c = child.first_child();
            if let Some(c) = c {
                if c.is_token() {
                    return Some(c);
                }
            }
        }
        None
    }

    /// `SyntaxTree.last_child`
    pub fn last_child(&self) -> Option<Node> {
        let n = self.len();
        if n > 0 {
            let mut index: isize = -1;
            let mut child = self.get(-1)?;
            while child.is_tree() && child.is_empty() {
                index -= 1;
                child = self.get(index)?;
            }
            if child.is_token() {
                return Some(child);
            }
            return child.last_child();
        }
        Some(self.clone())
    }
}
