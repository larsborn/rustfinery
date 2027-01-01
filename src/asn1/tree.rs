//! A port of `refinery.lib.asn1.tree`: reads BER and DER encoded bytes into a tree of [`Node`]
//! records that say where each element sits in the input. Reading never fails: an element whose
//! bytes are damaged is kept and carries a [`Problem`], and reading continues wherever the bytes
//! allow. Nodes live in the arena of a [`Tree`] and are referred to by their index, which plays
//! the part of the identity of a Python object.

use std::collections::HashMap;
use std::rc::Rc;

/// The most continuation bytes that a tag number may have after its first byte.
pub const MAX_TAG_BYTES: usize = 4;
/// The most bytes that a length in long form may have.
pub const MAX_LENGTH_BYTES: usize = 8;
/// The depth below which no constructed element is read.
pub const MAX_DEPTH: u32 = 100;
/// The most elements that are read from one input, including declared contents.
pub const MAX_NODES: i64 = 1_000_000;

pub const TAG_CLASS_NAMES: [&str; 4] = ["universal", "application", "context", "private"];

/// A buffer that the offsets of nodes refer to; its address is its identity.
pub type Buf = Rc<[u8]>;

/// What can be wrong with an element.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Problem {
    TruncatedTag,
    TagTooLong,
    TruncatedLength,
    LengthTooLong,
    Cut,
    EocInDefinite,
    IndefinitePrimitive,
    MissingEoc,
    TooDeep,
    Budget,
    LengthConflict,
    BooleanSize,
    EmptyInteger,
    NullContents,
    BadOid,
    BadBitString,
    Undecodable,
    MalformedTime,
    BadPiece,
    ConstructedPrimitive,
    PrimitiveConstructed,
    FieldMissing,
    UnexpectedElement,
    ElementOfAnotherType,
    NoAlternative,
    ExplicitCount,
    NotOneElement,
}

impl Problem {
    pub fn value(self) -> &'static str {
        match self {
            Problem::TruncatedTag => "truncated tag",
            Problem::TagTooLong => "tag number too long",
            Problem::TruncatedLength => "truncated length",
            Problem::LengthTooLong => "length too long",
            Problem::Cut => "contents cut at the end of the parent",
            Problem::EocInDefinite => "end of contents inside definite contents",
            Problem::IndefinitePrimitive => "indefinite length on a primitive",
            Problem::MissingEoc => "missing end of contents",
            Problem::TooDeep => "too deep",
            Problem::Budget => "node budget exhausted",
            Problem::LengthConflict => "length disagrees with contents",
            Problem::BooleanSize => "BOOLEAN not one byte",
            Problem::EmptyInteger => "empty INTEGER",
            Problem::NullContents => "NULL with contents",
            Problem::BadOid => "malformed OBJECT IDENTIFIER",
            Problem::BadBitString => "malformed BIT STRING",
            Problem::Undecodable => "string its encoding cannot decode",
            Problem::MalformedTime => "malformed time",
            Problem::BadPiece => "piece of a constructed string of another type",
            Problem::ConstructedPrimitive => "constructed encoding of a primitive type",
            Problem::PrimitiveConstructed => "primitive encoding of a constructed type",
            Problem::FieldMissing => "field missing",
            Problem::UnexpectedElement => "element that fits no field",
            Problem::ElementOfAnotherType => "element of another type",
            Problem::NoAlternative => "element that fits no alternative",
            Problem::ExplicitCount => "explicit tag around other than one element",
            Problem::NotOneElement => "declared contents that are not one element",
        }
    }

    /// `CUT_PROBLEMS`: the problems of an element that runs past the end of its parent.
    pub fn is_cut(self) -> bool {
        matches!(self, Problem::TruncatedTag | Problem::TruncatedLength | Problem::Cut)
    }
}

/// The tag of an element as `Node.tag` stores it.
pub fn packed_tag(tag_class: u8, constructed: bool, number: u64) -> u64 {
    number << 3 | (tag_class as u64) << 1 | constructed as u64
}

/// An index into the arena of a [`Tree`].
pub type NodeId = u32;

/// What the contents of a string element hold, see `Contents` of the reference.
#[derive(Clone, Debug)]
pub struct Contents {
    pub skip: usize,
    pub buffer: Buf,
    pub element: Option<NodeId>,
    pub pieces: Option<Rc<(Vec<usize>, Vec<usize>)>>,
}

/// One element of the input.
#[derive(Clone, Debug)]
pub struct Node {
    pub tag: u64,
    pub start: usize,
    pub head: usize,
    pub size: usize,
    pub tail: usize,
    pub children: Option<Rc<[NodeId]>>,
    pub problem: Option<Problem>,
    pub depth: u32,
    pub conflict: bool,
    pub declared: Option<Contents>,
}

impl Node {
    #[allow(clippy::too_many_arguments)]
    fn new(tag: u64, start: usize, head: usize, size: usize, tail: usize, children: Option<Vec<NodeId>>, problem: Option<Problem>, depth: u32) -> Node {
        Node { tag, start, head, size, tail, children: children.map(Rc::from), problem, depth, conflict: false, declared: None }
    }
    pub fn tag_class(&self) -> u8 {
        (self.tag >> 1 & 3) as u8
    }
    pub fn constructed(&self) -> bool {
        self.tag & 1 != 0
    }
    pub fn number(&self) -> u64 {
        self.tag >> 3
    }
    /// The offset where the contents start.
    pub fn body(&self) -> usize {
        self.start + self.head
    }
    /// The offset where the contents end.
    pub fn stop(&self) -> usize {
        self.start + self.head + self.size
    }
    /// The offset where the element ends.
    pub fn end(&self) -> usize {
        self.start + self.head + self.size + self.tail
    }
}

/// The arena of nodes read from one input, and the budget of elements that may still be read.
#[derive(Debug)]
pub struct Tree {
    pub nodes: Vec<Node>,
    pub budget: i64,
}

impl Default for Tree {
    fn default() -> Self {
        Tree::new()
    }
}

impl Tree {
    pub fn new() -> Tree {
        Tree { nodes: Vec::new(), budget: MAX_NODES }
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id as usize]
    }

    pub fn node_mut(&mut self, id: NodeId) -> &mut Node {
        &mut self.nodes[id as usize]
    }

    fn push(&mut self, node: Node) -> NodeId {
        self.nodes.push(node);
        (self.nodes.len() - 1) as NodeId
    }

    /// Adds a node that was made outside of reading, such as an element ended elsewhere.
    pub fn push_node(&mut self, node: Node) -> NodeId {
        self.push(node)
    }

    /// `parse`: reads the element at `start` within the input up to `end`.
    pub fn parse(&mut self, view: &[u8], start: usize, end: Option<usize>, depth: u32) -> Option<NodeId> {
        let end = end.unwrap_or(view.len());
        if start >= end {
            return None;
        }
        let mut out = Vec::new();
        read(self, view, start, end, depth, &mut out, false, true, None);
        Some(out[0])
    }

    /// The problem of the element, or else of the first element inside it that has one.
    pub fn first_problem(&self, node: NodeId) -> Option<Problem> {
        let mut stack = vec![node];
        while let Some(id) = stack.pop() {
            let node = self.node(id);
            if let Some(problem) = node.problem {
                return Some(problem);
            }
            if let Some(children) = &node.children {
                stack.extend(children.iter().rev());
            }
        }
        None
    }

    /// Whether the element or any element inside it has a problem.
    pub fn damaged(&self, node: NodeId) -> bool {
        self.first_problem(node).is_some()
    }
}

/// A header: the tag, the length of the header, the length of the contents (-1 for an
/// indefinite length), whether it is an end-of-contents marker, and its problem.
pub type Header = (u64, usize, i128, bool, Option<Problem>);

/// `_header`
pub fn header(view: &[u8], mut pos: usize, end: usize) -> Header {
    let start = pos;
    let first = view[pos];
    pos += 1;
    let mut number = (first & 0x1F) as u64;
    if number == 0x1F {
        number = 0;
        let mut done = false;
        for _ in 0..=MAX_TAG_BYTES {
            if pos >= end {
                return (0, pos - start, 0, false, Some(Problem::TruncatedTag));
            }
            let byte = view[pos];
            pos += 1;
            number = number << 7 | (byte & 0x7F) as u64;
            if byte & 0x80 == 0 {
                done = true;
                break;
            }
        }
        if !done {
            return (0, pos - start, 0, false, Some(Problem::TagTooLong));
        }
    }
    let tag = number << 3 | (first >> 5) as u64;
    if pos >= end {
        return (tag, pos - start, 0, false, Some(Problem::TruncatedLength));
    }
    let mut size = view[pos] as i128;
    pos += 1;
    if size & 0x80 != 0 {
        let count = (size & 0x7F) as usize;
        if count == 0 {
            if first & 0x20 == 0 {
                return (tag, pos - start, -1, false, Some(Problem::IndefinitePrimitive));
            }
            size = -1;
        } else if count > MAX_LENGTH_BYTES {
            return (tag, pos - start, 0, false, Some(Problem::LengthTooLong));
        } else if pos + count > end {
            return (tag, pos - start, 0, false, Some(Problem::TruncatedLength));
        } else {
            size = view[pos..pos + count].iter().fold(0i128, |a, b| a << 8 | *b as i128);
            pos += count;
        }
    }
    let head = pos - start;
    (tag, head, size, head == 2 && first == 0 && size == 0, None)
}

/// `_read`: reads elements from `pos` up to `end` into `out`, one if `once` is set. Returns
/// where reading stopped, whether it stopped at an end-of-contents marker, and whether one of
/// the elements read has a last child that runs past its end.
#[allow(clippy::too_many_arguments)]
pub fn read(
    tree: &mut Tree,
    view: &[u8],
    mut pos: usize,
    end: usize,
    depth: u32,
    out: &mut Vec<NodeId>,
    indefinite: bool,
    once: bool,
    mut headers: Option<&mut Headers>,
) -> (usize, bool, bool) {
    let mut conflict = false;
    while pos < end {
        let start = pos;
        if tree.budget <= 0 {
            let id = tree.push(Node::new(0, start, 0, end - start, 0, None, Some(Problem::Budget), depth));
            out.push(id);
            return (end, false, conflict);
        }
        tree.budget -= 1;
        let first = view[pos];
        let (tag, head, size, marker);
        if first & 0x1F != 0x1F && pos + 1 < end && view[pos + 1] < 0x80 {
            let s = view[pos + 1];
            tag = ((first & 0x1F) as u64) << 3 | (first >> 5) as u64;
            head = 2;
            size = s as i128;
            marker = first == 0 && s == 0;
        } else {
            let (t, h, s, m, problem) = header(view, pos, end);
            if let Some(problem) = problem {
                let rest = if s < 0 { end - pos - h } else { 0 };
                let id = tree.push(Node::new(t, start, h, rest, 0, None, Some(problem), depth));
                out.push(id);
                return (end, false, conflict);
            }
            tag = t;
            head = h;
            size = s;
            marker = m;
        }
        pos += head;
        if marker {
            if indefinite {
                return (pos, true, conflict);
            }
            let id = tree.push(Node::new(tag, start, head, 0, 0, None, Some(Problem::EocInDefinite), depth));
            out.push(id);
            if once {
                return (pos, false, conflict);
            }
            continue;
        }
        let constructed = first & 0x20 != 0;
        if size < 0 {
            if depth >= MAX_DEPTH {
                let id = tree.push(Node::new(tag, start, head, end - pos, 0, None, Some(Problem::TooDeep), depth));
                out.push(id);
                return (end, false, conflict);
            }
            let (children, stop, closed, inner);
            match headers.as_deref_mut() {
                None => {
                    let mut kids = Vec::new();
                    let r = read(tree, view, pos, end, depth + 1, &mut kids, true, false, None);
                    children = Some(kids);
                    stop = r.0;
                    closed = r.1;
                    inner = r.2;
                }
                Some(h) => {
                    let r = h.run(tree, pos, depth + 1);
                    children = None;
                    stop = r.0;
                    closed = r.1;
                    inner = false;
                }
            }
            let mut node = if closed {
                Node::new(tag, start, head, stop - 2 - pos, 2, children, None, depth)
            } else {
                Node::new(tag, start, head, stop - pos, 0, children, Some(Problem::MissingEoc), depth)
            };
            node.conflict = inner;
            let id = tree.push(node);
            out.push(id);
            if !closed {
                return (end, false, conflict);
            }
            pos = stop;
            if once {
                return (pos, false, conflict);
            }
            continue;
        }
        let mut problem = None;
        let stop = if size > (end - pos) as i128 {
            problem = Some(Problem::Cut);
            end
        } else {
            pos + size as usize
        };
        if constructed {
            if depth >= MAX_DEPTH {
                let id = tree.push(Node::new(tag, start, head, stop - pos, 0, None, Some(Problem::TooDeep), depth));
                out.push(id);
                return (end, false, conflict);
            }
            if headers.is_some() {
                let id = tree.push(Node::new(tag, start, head, stop - pos, 0, None, problem, depth));
                out.push(id);
                return (stop, false, conflict);
            }
            let mut kids = Vec::new();
            let inner = read(tree, view, pos, stop, depth + 1, &mut kids, false, false, None).2;
            if problem.is_none() {
                if let Some(&last) = kids.last() {
                    if tree.node(last).problem.is_some_and(Problem::is_cut) {
                        conflict = true;
                    }
                }
            }
            let mut node = Node::new(tag, start, head, stop - pos, 0, Some(kids), problem, depth);
            node.conflict = inner;
            let id = tree.push(node);
            out.push(id);
        } else {
            let id = tree.push(Node::new(tag, start, head, stop - pos, 0, None, problem, depth));
            out.push(id);
        }
        if problem.is_some() {
            return (end, false, conflict);
        }
        pos = stop;
        if once {
            return (pos, false, conflict);
        }
    }
    (pos, false, conflict)
}

/// `Headers`: elements of an input read from their headers within its first `end` bytes.
pub struct Headers {
    pub view: Buf,
    pub end: usize,
    nodes: HashMap<(usize, u32), NodeId>,
    runs: HashMap<(usize, u32), (usize, bool)>,
}

impl Headers {
    pub fn new(view: Buf, end: usize) -> Headers {
        Headers { view, end, nodes: HashMap::new(), runs: HashMap::new() }
    }

    /// The element at `start` of the given depth.
    pub fn at(&mut self, tree: &mut Tree, start: usize, depth: u32) -> NodeId {
        if let Some(&node) = self.nodes.get(&(start, depth)) {
            return node;
        }
        let mut out = Vec::new();
        let view = self.view.clone();
        let end = self.end;
        read(tree, &view, start, end, depth, &mut out, false, true, Some(self));
        let node = out[0];
        self.nodes.insert((start, depth), node);
        node
    }

    /// Where the contents of an element of indefinite length that start at `start` stop, and
    /// whether an end-of-contents marker closes them.
    pub fn run(&mut self, tree: &mut Tree, start: usize, depth: u32) -> (usize, bool) {
        let mut path = Vec::new();
        let mut position = start;
        let view = self.view.clone();
        let end = self.end;
        let result;
        loop {
            if let Some(&r) = self.runs.get(&(position, depth)) {
                result = r;
                break;
            }
            if position >= end {
                result = (position, false);
                break;
            }
            path.push(position);
            let mut out = Vec::new();
            let (stop, closed, _) = read(tree, &view, position, end, depth, &mut out, true, true, Some(self));
            if closed {
                result = (stop, true);
                break;
            }
            self.nodes.insert((position, depth), out[0]);
            position = stop;
        }
        for p in path {
            self.runs.insert((p, depth), result);
        }
        result
    }
}
