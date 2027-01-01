//! The tree: an arena of nodes with typed ids, parent links, edit marks and an edit journal.
//!
//! A port of the node model of `refinery.lib.scripts` (`Node`, `tree_version`, `edited_since`,
//! `EditJournal`, `set_child`, `set_child_list`, `set_value`, `_replace_in_parent`,
//! `_remove_from_parent`, `reattach`, `_clone_node`, `restore`). The reference keeps a mutable
//! web of objects with parent pointers and finds the children of a node by reflection over its
//! dataclass fields. Here a [`Tree`] owns every node of one run, a node is named by a [`NodeId`],
//! and a language describes its nodes with one enum that implements [`Kind`]: the enum tells
//! which of its fields hold children, by name and in declaration order, which is all the
//! reflection the reference needs.
//!
//! What the reference keeps in module globals is kept per tree: the mutation epoch and the open
//! journal. One `Tree` may hold several roots (a program, snippets parsed apart, clones, nodes
//! that were detached), so "any tree" of the reference is "this arena" here.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;
use std::rc::Rc;

use crate::error::Error;

/// The interpreter recursion limit under which the reference reads, transforms and prints a
/// tree (`TREE_RECURSION_DEPTH`).
pub const TREE_RECURSION_DEPTH: usize = 10000;

/// The name of a node in its [`Tree`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(NonZeroU32);

impl NodeId {
    fn new(index: usize) -> NodeId {
        NodeId(NonZeroU32::new(index as u32 + 1).expect("node index"))
    }

    pub fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

impl std::fmt::Debug for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "#{}", self.index())
    }
}

/// One item of a tuple list: a field like `list[tuple[Expression | None, Block]]` of the
/// reference becomes a `Vec` of a small struct that implements this.
pub trait TupleItem: Clone + 'static {
    /// The node slots of the item, in the order of the tuple.
    fn slots(&self, out: &mut Vec<Option<NodeId>>);
    /// Calls `f` for every node slot of the item, in the order of the tuple.
    fn slots_mut(&mut self, f: &mut dyn FnMut(&mut Option<NodeId>));
}

/// A tuple list seen without its item type.
pub trait Tuples {
    fn count(&self) -> usize;
    fn slots(&self, index: usize, out: &mut Vec<Option<NodeId>>);
    fn slots_mut(&mut self, index: usize, f: &mut dyn FnMut(&mut Option<NodeId>));
}

impl<T: TupleItem> Tuples for Vec<T> {
    fn count(&self) -> usize {
        self.len()
    }

    fn slots(&self, index: usize, out: &mut Vec<Option<NodeId>>) {
        self[index].slots(out)
    }

    fn slots_mut(&mut self, index: usize, f: &mut dyn FnMut(&mut Option<NodeId>)) {
        self[index].slots_mut(f)
    }
}

/// A field of a node that holds children (`Kind.ChildNode`, `Kind.ChildList`, `Kind.TupleList`
/// of the reference). A list that can have holes, like the arguments of a call with an omitted
/// argument, is `Sparse`.
pub enum Slot<'a> {
    Node(Option<NodeId>),
    List(&'a [NodeId]),
    Sparse(&'a [Option<NodeId>]),
    Tuples(&'a dyn Tuples),
}

pub enum SlotMut<'a> {
    Node(&'a mut Option<NodeId>),
    List(&'a mut Vec<NodeId>),
    Sparse(&'a mut Vec<Option<NodeId>>),
    Tuples(&'a mut dyn Tuples),
}

/// The shape of a child field, without its contents.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlotKind {
    Node,
    List,
    Sparse,
    Tuples,
}

impl Slot<'_> {
    pub fn kind(&self) -> SlotKind {
        match self {
            Slot::Node(_) => SlotKind::Node,
            Slot::List(_) => SlotKind::List,
            Slot::Sparse(_) => SlotKind::Sparse,
            Slot::Tuples(_) => SlotKind::Tuples,
        }
    }

    /// The nodes the field holds, in order.
    pub fn nodes(&self, out: &mut Vec<NodeId>) {
        match self {
            Slot::Node(node) => out.extend(*node),
            Slot::List(items) => out.extend_from_slice(items),
            Slot::Sparse(items) => out.extend(items.iter().flatten()),
            Slot::Tuples(tuples) => {
                let mut slots = Vec::new();
                for index in 0..tuples.count() {
                    slots.clear();
                    tuples.slots(index, &mut slots);
                    out.extend(slots.iter().flatten());
                }
            }
        }
    }
}

/// The field types that hold children. The macro [`script_nodes`](crate::script_nodes) calls
/// this for every field marked `#[child]`.
pub trait ChildField {
    fn slot(&self) -> Slot<'_>;
    fn slot_mut(&mut self) -> SlotMut<'_>;
}

impl ChildField for Option<NodeId> {
    fn slot(&self) -> Slot<'_> {
        Slot::Node(*self)
    }

    fn slot_mut(&mut self) -> SlotMut<'_> {
        SlotMut::Node(self)
    }
}

impl ChildField for Vec<NodeId> {
    fn slot(&self) -> Slot<'_> {
        Slot::List(self)
    }

    fn slot_mut(&mut self) -> SlotMut<'_> {
        SlotMut::List(self)
    }
}

impl ChildField for Vec<Option<NodeId>> {
    fn slot(&self) -> Slot<'_> {
        Slot::Sparse(self)
    }

    fn slot_mut(&mut self) -> SlotMut<'_> {
        SlotMut::Sparse(self)
    }
}

impl<T: TupleItem> ChildField for Vec<T> {
    fn slot(&self) -> Slot<'_> {
        Slot::Tuples(self)
    }

    fn slot_mut(&mut self) -> SlotMut<'_> {
        SlotMut::Tuples(self)
    }
}

/// What a language tells about its nodes: the enum of all node classes implements this,
/// usually through [`script_nodes`](crate::script_nodes).
pub trait Kind: Clone + 'static {
    /// The name of the node class in the reference (`VbaBinaryExpression`).
    fn name(&self) -> &'static str;

    /// Whether the node is the root of a whole program (`Node.is_program`).
    fn is_program(&self) -> bool {
        false
    }

    /// Calls `f` for every field that holds children, in declaration order.
    fn fields(&self, f: &mut dyn FnMut(&'static str, Slot<'_>));

    /// Calls `f` for every field that holds children, in declaration order.
    fn fields_mut(&mut self, f: &mut dyn FnMut(&'static str, SlotMut<'_>));

    /// Whether the node can be written as source at all (`Node.has_spelling`).
    fn has_spelling(&self) -> bool {
        true
    }
}

/// A node: what the language says it is, and the bookkeeping of the base class `Node`.
#[derive(Clone)]
pub struct Node<K> {
    pub kind: K,
    pub offset: i64,
    pub parent: Option<NodeId>,
    pub leading_comments: Vec<String>,
    pub trailing_comments: Vec<String>,
    edited_here: u64,
    edited_below: u64,
    unadopted: bool,
}

/// Why work on a tree ended early. The reference raises an exception; here the first failure
/// is noted on the tree ([`Tree::fail`]), everything that recurses stops descending, and whoever
/// started the work reads it ([`Tree::take_failure`]).
#[derive(Clone, Debug)]
pub enum Failure {
    /// `RecursionError`: the work needed more interpreter frames than the reference has.
    Recursion,
    /// Any other exception of the reference.
    Error(Error),
}

enum Entry<K> {
    Kind(NodeId, K),
    Parent(NodeId, Option<NodeId>),
    Waiting(NodeId, bool),
    Stash(NodeId, &'static str, Option<Rc<dyn Any>>),
}

/// The record of what the edits made while it was open overwrote (`EditJournal`).
pub struct EditJournal<K> {
    entries: Vec<Entry<K>>,
}

/// How to take back the edits of a block run under [`Tree::journaled`].
pub enum Undo<K> {
    /// Back to where the record of the journal that was already open stood.
    To(usize),
    /// Through the journal the block opened.
    Own(EditJournal<K>),
}

/// Where a child sits in its parent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    pub field: &'static str,
    /// The position in the list of the field, or `None` for a single field.
    pub position: Option<usize>,
    /// The position inside the tuple at that list position, or `None`.
    pub slot: Option<usize>,
}

pub struct Tree<K: Kind> {
    nodes: Vec<Node<K>>,
    epoch: u64,
    journal: Option<EditJournal<K>>,
    stashes: HashMap<(NodeId, &'static str), Rc<dyn Any>>,
    kept: HashMap<NodeId, HashMap<String, Rc<dyn Any>>>,
    depth: usize,
    limit: usize,
    failure: Option<Failure>,
}

impl<K: Kind> Default for Tree<K> {
    fn default() -> Self {
        Tree::new()
    }
}

impl<K: Kind> Tree<K> {
    pub fn new() -> Tree<K> {
        Tree {
            nodes: Vec::new(),
            epoch: 0,
            journal: None,
            stashes: HashMap::new(),
            kept: HashMap::new(),
            depth: 0,
            limit: usize::MAX,
            failure: None,
        }
    }

    // ------------------------------------------------------------------------------------------
    // Frames and failures
    // ------------------------------------------------------------------------------------------

    /// Bounds the work on this tree like the recursion limit of the interpreter bounds the
    /// reference: `limit` frames, of which `used` are taken by the caller already.
    pub fn set_frame_limit(&mut self, limit: usize, used: usize) {
        self.limit = limit;
        self.depth = used;
    }

    /// Enters `frames` interpreter frames of the reference. Returns `false`, and notes
    /// [`Failure::Recursion`], when the reference would raise `RecursionError`; also `false`
    /// when the work has failed already. Every `true` is answered by one [`Tree::leave`].
    #[must_use]
    pub fn enter(&mut self, frames: usize) -> bool {
        if self.failure.is_some() {
            return false;
        }
        if self.depth + frames > self.limit {
            self.failure = Some(Failure::Recursion);
            return false;
        }
        self.depth += frames;
        true
    }

    pub fn leave(&mut self, frames: usize) {
        self.depth -= frames;
    }

    /// Whether a call that is `frames` frames deep and returns fits below the limit; notes
    /// the failure where it does not.
    pub fn probe(&mut self, frames: usize) -> bool {
        if self.enter(frames) {
            self.leave(frames);
            true
        } else {
            false
        }
    }

    pub fn frame_depth(&self) -> usize {
        self.depth
    }

    /// Notes that the reference raises here. The first failure is kept.
    pub fn fail(&mut self, failure: Failure) {
        if self.failure.is_none() {
            self.failure = Some(failure);
        }
    }

    pub fn fail_with(&mut self, error: Error) {
        self.fail(Failure::Error(error));
    }

    pub fn failed(&self) -> bool {
        self.failure.is_some()
    }

    pub fn take_failure(&mut self) -> Option<Failure> {
        self.failure.take()
    }

    // ------------------------------------------------------------------------------------------
    // Nodes
    // ------------------------------------------------------------------------------------------

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Builds a node and adopts the children it was built with, as `Node.__post_init__` does: a
    /// child a program holds stays where it is until the node is installed in a tree.
    pub fn add(&mut self, kind: K) -> NodeId {
        self.add_at(kind, -1)
    }

    pub fn add_at(&mut self, kind: K, offset: i64) -> NodeId {
        let id = NodeId::new(self.nodes.len());
        let mut children = Vec::new();
        kind.fields(&mut |_, slot| slot.nodes(&mut children));
        self.nodes.push(Node {
            kind,
            offset,
            parent: None,
            leading_comments: Vec::new(),
            trailing_comments: Vec::new(),
            edited_here: 0,
            edited_below: 0,
            unadopted: false,
        });
        for child in children {
            let holder = self.nodes[child.index()].parent;
            if holder == Some(id) {
                continue;
            }
            if let Some(holder) = holder {
                if self.held_by_a_program(holder) {
                    self.nodes[id.index()].unadopted = true;
                    continue;
                }
            }
            self.adopt(id, child);
            if self.nodes[child.index()].unadopted {
                self.nodes[id.index()].unadopted = true;
            }
        }
        id
    }

    pub fn node(&self, id: NodeId) -> &Node<K> {
        &self.nodes[id.index()]
    }

    pub fn kind(&self, id: NodeId) -> &K {
        &self.nodes[id.index()].kind
    }

    /// The node for a write that is no edit: a parser filling a node it is still building, or
    /// the comments and the offset. A write to a field through this moves no version, which is
    /// the opt-out a direct attribute assignment makes in the reference.
    pub fn node_mut(&mut self, id: NodeId) -> &mut Node<K> {
        &mut self.nodes[id.index()]
    }

    pub fn kind_mut(&mut self, id: NodeId) -> &mut K {
        &mut self.nodes[id.index()].kind
    }

    pub fn name(&self, id: NodeId) -> &'static str {
        self.nodes[id.index()].kind.name()
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.nodes[id.index()].parent
    }

    pub fn offset(&self, id: NodeId) -> i64 {
        self.nodes[id.index()].offset
    }

    /// `Node._adopt`: makes `parent` the parent of `child`.
    pub fn adopt(&mut self, parent: NodeId, child: NodeId) {
        self.journal_adoption(child, parent);
        self.nodes[child.index()].parent = Some(parent);
    }

    /// The nodes a node holds, in declaration order (`Node.children`, `held_children`).
    pub fn children(&self, id: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        self.children_into(id, &mut out);
        out
    }

    pub fn children_into(&self, id: NodeId, out: &mut Vec<NodeId>) {
        self.nodes[id.index()].kind.fields(&mut |_, slot| slot.nodes(out));
    }

    /// The names and shapes of the child fields of a node (`child_fields`).
    pub fn child_fields(&self, id: NodeId) -> Vec<(&'static str, SlotKind)> {
        let mut out = Vec::new();
        self.nodes[id.index()].kind.fields(&mut |name, slot| out.push((name, slot.kind())));
        out
    }

    /// The single child in the field `field`.
    pub fn child(&self, id: NodeId, field: &str) -> Option<NodeId> {
        let mut found = None;
        self.nodes[id.index()].kind.fields(&mut |name, slot| {
            if name == field {
                if let Slot::Node(node) = slot {
                    found = node;
                }
            }
        });
        found
    }

    /// The contents of the child list in the field `field`, or `None` when the node has no such
    /// list. A list without holes reads as one whose every entry is `Some`.
    pub fn list(&self, id: NodeId, field: &str) -> Option<Vec<Option<NodeId>>> {
        let mut found = None;
        self.nodes[id.index()].kind.fields(&mut |name, slot| {
            if name == field {
                match slot {
                    Slot::List(items) => found = Some(items.iter().map(|n| Some(*n)).collect()),
                    Slot::Sparse(items) => found = Some(items.to_vec()),
                    _ => {}
                }
            }
        });
        found
    }

    /// The length of the child list in the field `field`; zero when there is none.
    pub fn list_len(&self, id: NodeId, field: &str) -> usize {
        let mut found = 0;
        self.nodes[id.index()].kind.fields(&mut |name, slot| {
            if name == field {
                match slot {
                    Slot::List(items) => found = items.len(),
                    Slot::Sparse(items) => found = items.len(),
                    Slot::Tuples(items) => found = items.count(),
                    Slot::Node(_) => {}
                }
            }
        });
        found
    }

    /// The entry at `index` of the child list in the field `field`.
    pub fn list_item(&self, id: NodeId, field: &str, index: usize) -> Option<NodeId> {
        let mut found = None;
        self.nodes[id.index()].kind.fields(&mut |name, slot| {
            if name == field {
                match slot {
                    Slot::List(items) => found = items.get(index).copied(),
                    Slot::Sparse(items) => found = items.get(index).copied().flatten(),
                    _ => {}
                }
            }
        });
        found
    }

    // ------------------------------------------------------------------------------------------
    // Walks
    // ------------------------------------------------------------------------------------------

    /// `Node.walk`: every node at and below `id`. The order is the one of the reference, a
    /// stack that pops the *last* child first, which callers that collect things in walk order
    /// depend on.
    pub fn walk(&self, id: NodeId) -> Vec<NodeId> {
        let mut walk = Walk::new(id);
        let mut out = Vec::new();
        while let Some(node) = walk.next(self) {
            out.push(node);
        }
        out
    }

    /// `Node.walk_in_order`: pre-order, left to right, the order of the source.
    pub fn walk_in_order(&self, id: NodeId) -> Vec<NodeId> {
        let mut walk = Walk::in_order(id);
        let mut out = Vec::new();
        while let Some(node) = walk.next(self) {
            out.push(node);
        }
        out
    }

    /// `Node.walk_short_of`: the nodes of `walk` but for every node below `id` that `stops`
    /// accepts, and every node below such a node.
    pub fn walk_short_of(&self, id: NodeId, stops: &mut dyn FnMut(&Tree<K>, NodeId) -> bool) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack = vec![id];
        let mut children = Vec::new();
        while let Some(node) = stack.pop() {
            out.push(node);
            children.clear();
            self.children_into(node, &mut children);
            for child in &children {
                if !stops(self, *child) {
                    stack.push(*child);
                }
            }
        }
        out
    }

    /// `Node.walk_in_order_short_of`.
    pub fn walk_in_order_short_of(&self, id: NodeId, stops: &mut dyn FnMut(&Tree<K>, NodeId) -> bool) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack = vec![id];
        let mut children = Vec::new();
        while let Some(node) = stack.pop() {
            out.push(node);
            children.clear();
            self.children_into(node, &mut children);
            for child in children.iter().rev() {
                if !stops(self, *child) {
                    stack.push(*child);
                }
            }
        }
        out
    }

    /// `Node.walk_in_order_up_to`: like `walk_in_order_short_of`, with the root of each part the
    /// walk passes over, but no node below it.
    pub fn walk_in_order_up_to(&self, id: NodeId, stops: &mut dyn FnMut(&Tree<K>, NodeId) -> bool) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack = vec![id];
        let mut children = Vec::new();
        while let Some(node) = stack.pop() {
            out.push(node);
            if node != id && stops(self, node) {
                continue;
            }
            children.clear();
            self.children_into(node, &mut children);
            stack.extend(children.iter().rev());
        }
        out
    }

    pub fn is_descendant_of(&self, id: NodeId, ancestor: NodeId) -> bool {
        let mut cursor = self.parent(id);
        while let Some(node) = cursor {
            if node == ancestor {
                return true;
            }
            cursor = self.parent(node);
        }
        false
    }

    /// `tree_root`: the topmost ancestor.
    pub fn tree_root(&self, mut id: NodeId) -> NodeId {
        while let Some(parent) = self.parent(id) {
            id = parent;
        }
        id
    }

    fn held_by_a_program(&self, id: NodeId) -> bool {
        self.kind(self.tree_root(id)).is_program()
    }

    // ------------------------------------------------------------------------------------------
    // Versions
    // ------------------------------------------------------------------------------------------

    /// `mutation_epoch`: how many mutations have been made to any tree of this arena.
    pub fn mutation_epoch(&self) -> u64 {
        self.epoch
    }

    /// `bump_mutation_epoch`.
    pub fn bump_mutation_epoch(&mut self) {
        self.epoch += 1;
    }

    /// `tree_version`: the epoch of the latest edit made at or below the node.
    pub fn tree_version(&self, id: NodeId) -> u64 {
        self.nodes[id.index()].edited_below
    }

    /// `written_since`: whether an edit after `epoch` wrote a field of the node itself.
    pub fn written_since(&self, id: NodeId, epoch: u64) -> bool {
        self.nodes[id.index()].edited_here > epoch
    }

    /// `edited_since`: the nodes at or below `id` whose fields an edit wrote after `epoch`, in
    /// source order, each before the nodes below it.
    pub fn edited_since(&self, id: NodeId, epoch: u64) -> Vec<NodeId> {
        let mut found = Vec::new();
        if self.nodes[id.index()].edited_below <= epoch {
            return found;
        }
        let mut seen = HashSet::new();
        let mut stack = vec![id];
        let mut children = Vec::new();
        while let Some(current) = stack.pop() {
            if !seen.insert(current) {
                continue;
            }
            if self.nodes[current.index()].edited_here > epoch {
                found.push(current);
            }
            children.clear();
            self.children_into(current, &mut children);
            for child in children.iter().rev() {
                if self.nodes[child.index()].edited_below > epoch {
                    stack.push(*child);
                }
            }
        }
        found
    }

    /// `_mark_edited`: marks `site` as edited here and every node above it as edited below;
    /// returns the root of its tree.
    pub fn mark_edited(&mut self, site: NodeId) -> NodeId {
        self.epoch += 1;
        let epoch = self.epoch;
        self.nodes[site.index()].edited_here = epoch;
        let mut node = site;
        loop {
            self.nodes[node.index()].edited_below = epoch;
            match self.nodes[node.index()].parent {
                None => return node,
                Some(parent) => node = parent,
            }
        }
    }

    fn carry_marks(&mut self, holder: NodeId, epoch: u64) {
        let mut cursor = Some(holder);
        while let Some(node) = cursor {
            let entry = &mut self.nodes[node.index()];
            if entry.edited_below < epoch {
                entry.edited_below = epoch;
            }
            cursor = entry.parent;
        }
    }

    // ------------------------------------------------------------------------------------------
    // The journal
    // ------------------------------------------------------------------------------------------

    fn journal_adoption(&mut self, node: NodeId, parent: NodeId) {
        let previous = self.nodes[node.index()].parent;
        if let Some(journal) = &mut self.journal {
            if previous.is_some() && previous != Some(parent) {
                journal.entries.push(Entry::Parent(node, previous));
            }
        }
    }

    fn journal_kind(&mut self, node: NodeId) {
        if self.journal.is_some() {
            let kind = self.nodes[node.index()].kind.clone();
            self.journal.as_mut().unwrap().entries.push(Entry::Kind(node, kind));
        }
    }

    fn journal_waiting(&mut self, node: NodeId) {
        let waiting = self.nodes[node.index()].unadopted;
        if let Some(journal) = &mut self.journal {
            journal.entries.push(Entry::Waiting(node, waiting));
        }
    }

    /// Whether a journal is open.
    pub fn journal_open(&self) -> bool {
        self.journal.is_some()
    }

    /// Opens a journal (`EditJournal.__enter__`). Only one is open at a time.
    pub fn open_journal(&mut self) -> Result<(), Error> {
        if self.journal.is_some() {
            return Err(Error::Value("an edit journal is already open".into()));
        }
        self.journal = Some(EditJournal { entries: Vec::new() });
        Ok(())
    }

    /// Closes the open journal (`EditJournal.__exit__`) and hands it out for [`Tree::undo`].
    pub fn close_journal(&mut self) -> Option<EditJournal<K>> {
        self.journal.take()
    }

    /// `EditJournal.mark`: where the record of the open journal stands.
    pub fn journal_mark(&self) -> Option<usize> {
        self.journal.as_ref().map(|j| j.entries.len())
    }

    /// `EditJournal.undo` of a journal that was closed: puts back everything the edits made
    /// while it was open overwrote, the latest first.
    pub fn undo(&mut self, journal: EditJournal<K>) {
        self.play_back(journal.entries);
    }

    /// `EditJournal.undo_to` of the open journal.
    pub fn undo_to(&mut self, mark: usize) {
        let entries = match &mut self.journal {
            Some(journal) if mark <= journal.entries.len() => journal.entries.split_off(mark),
            _ => return,
        };
        self.play_back(entries);
    }

    fn play_back(&mut self, entries: Vec<Entry<K>>) {
        // The marks are made once the whole record is played back, along the parents the tree
        // has again. Playing back records nothing.
        let journal = self.journal.take();
        let mut written: Vec<NodeId> = Vec::new();
        let mut seen = HashSet::new();
        for entry in entries.into_iter().rev() {
            match entry {
                Entry::Kind(node, kind) => {
                    self.nodes[node.index()].kind = kind;
                    if seen.insert(node) {
                        written.push(node);
                    }
                }
                Entry::Parent(node, parent) => self.nodes[node.index()].parent = parent,
                Entry::Waiting(node, waiting) => self.nodes[node.index()].unadopted = waiting,
                Entry::Stash(node, name, value) => match value {
                    Some(value) => {
                        self.stashes.insert((node, name), value);
                    }
                    None => {
                        self.stashes.remove(&(node, name));
                    }
                },
            }
        }
        for site in written {
            self.mark_edited(site);
        }
        self.journal = journal;
    }

    /// `journaled`: runs `block` with every edit recorded and returns how to take the edits
    /// back ([`Tree::apply_undo`]): to where the open journal stood, or through a journal of
    /// the block's own where none is open.
    pub fn journaled<R>(&mut self, block: impl FnOnce(&mut Tree<K>) -> R) -> (R, Undo<K>) {
        if let Some(mark) = self.journal_mark() {
            let result = block(self);
            return (result, Undo::To(mark));
        }
        self.journal = Some(EditJournal { entries: Vec::new() });
        let result = block(self);
        let own = self.journal.take().unwrap_or(EditJournal { entries: Vec::new() });
        (result, Undo::Own(own))
    }

    pub fn apply_undo(&mut self, undo: Undo<K>) {
        match undo {
            Undo::To(mark) => self.undo_to(mark),
            Undo::Own(journal) => self.undo(journal),
        }
    }

    /// `undoing`: runs `block` and undoes every edit it made.
    pub fn undoing<R>(&mut self, block: impl FnOnce(&mut Tree<K>) -> R) -> R {
        let (result, undo) = self.journaled(block);
        self.apply_undo(undo);
        result
    }

    /// `set_stash`: keeps `value` on `node` under `name`. No edit of the program; an open
    /// journal records what it replaced.
    pub fn set_stash(&mut self, node: NodeId, name: &'static str, value: Rc<dyn Any>) {
        let previous = self.stashes.insert((node, name), value);
        if let Some(journal) = &mut self.journal {
            journal.entries.push(Entry::Stash(node, name, previous));
        }
    }

    pub fn stash(&self, node: NodeId, name: &'static str) -> Option<Rc<dyn Any>> {
        self.stashes.get(&(node, name)).cloned()
    }

    /// `kept_results`: what is kept for the tree at `root` across its edits, by name.
    pub fn kept_results(&mut self, root: NodeId) -> &mut HashMap<String, Rc<dyn Any>> {
        self.kept.entry(root).or_default()
    }

    // ------------------------------------------------------------------------------------------
    // Edits
    // ------------------------------------------------------------------------------------------

    fn settle_adoptions(&mut self, holder: NodeId, node: NodeId, root: NodeId) {
        if !self.nodes[node.index()].unadopted {
            return;
        }
        if !self.kind(root).is_program() {
            let mut cursor = Some(holder);
            while let Some(current) = cursor {
                if self.nodes[current.index()].unadopted {
                    break;
                }
                self.journal_waiting(current);
                self.nodes[current.index()].unadopted = true;
                cursor = self.nodes[current.index()].parent;
            }
            return;
        }
        let mut pending = vec![node];
        while let Some(waiting) = pending.pop() {
            if !self.nodes[waiting.index()].unadopted {
                continue;
            }
            self.journal_waiting(waiting);
            self.nodes[waiting.index()].unadopted = false;
            for child in self.children(waiting) {
                if self.nodes[child.index()].parent != Some(waiting) {
                    self.adopt(waiting, child);
                }
                if self.nodes[child.index()].unadopted {
                    pending.push(child);
                }
            }
        }
    }

    /// `set_child`: replaces the single child in the field `field`, adopts it and advances the
    /// version of the tree. `None` clears the field.
    pub fn set_child(&mut self, parent: NodeId, field: &str, child: Option<NodeId>) {
        if let Some(child) = child {
            self.journal_adoption(child, parent);
        }
        self.journal_kind(parent);
        if let Some(child) = child {
            self.nodes[child.index()].parent = Some(parent);
        }
        let mut found = false;
        self.nodes[parent.index()].kind.fields_mut(&mut |name, slot| {
            if name == field {
                if let SlotMut::Node(place) = slot {
                    *place = child;
                    found = true;
                }
            }
        });
        debug_assert!(found, "{} has no child field {}", self.name(parent), field);
        let root = self.mark_edited(parent);
        if let Some(child) = child {
            self.settle_adoptions(parent, child, root);
        }
    }

    /// `set_child_list`: replaces the contents of the child list in the field `field`, adopts
    /// every node among them and advances the version of the tree.
    pub fn set_child_list(&mut self, parent: NodeId, field: &str, items: Vec<NodeId>) {
        self.set_sparse_list(parent, field, items.into_iter().map(Some).collect());
    }

    /// `set_child_list` for a list that can have holes.
    pub fn set_sparse_list(&mut self, parent: NodeId, field: &str, items: Vec<Option<NodeId>>) {
        let installed: Vec<NodeId> = items.iter().flatten().copied().collect();
        for node in &installed {
            self.journal_adoption(*node, parent);
            self.nodes[node.index()].parent = Some(parent);
        }
        self.journal_kind(parent);
        let mut found = false;
        self.nodes[parent.index()].kind.fields_mut(&mut |name, slot| {
            if name == field {
                match slot {
                    SlotMut::List(list) => {
                        *list = items.iter().flatten().copied().collect();
                        found = true;
                    }
                    SlotMut::Sparse(list) => {
                        *list = items.clone();
                        found = true;
                    }
                    _ => {}
                }
            }
        });
        debug_assert!(found, "{} has no child list {}", self.name(parent), field);
        let root = self.mark_edited(parent);
        for node in installed {
            self.settle_adoptions(parent, node, root);
        }
    }

    /// `set_body`.
    pub fn set_body(&mut self, parent: NodeId, statements: Vec<NodeId>) {
        self.set_child_list(parent, "body", statements);
    }

    /// Any other edit of one node: `set_value` for the fields that hold no children, and the
    /// edit of a tuple list. The closure changes the node; children it installs are adopted,
    /// and the version of the tree advances.
    pub fn edit<R>(&mut self, node: NodeId, change: impl FnOnce(&mut K) -> R) -> R {
        let before = self.children(node);
        self.journal_kind(node);
        let result = change(&mut self.nodes[node.index()].kind);
        let after = self.children(node);
        let known: HashSet<NodeId> = before.into_iter().collect();
        let installed: Vec<NodeId> = after.into_iter().filter(|child| !known.contains(child)).collect();
        for child in &installed {
            self.journal_adoption(*child, node);
            self.nodes[child.index()].parent = Some(node);
        }
        let root = self.mark_edited(node);
        for child in installed {
            self.settle_adoptions(node, child, root);
        }
        result
    }

    /// Where the children of `parent` sit, in the order the reference meets them.
    fn places(&self, parent: NodeId) -> Vec<(NodeId, Place)> {
        let mut out = Vec::new();
        self.nodes[parent.index()].kind.fields(&mut |field, slot| match slot {
            Slot::Node(node) => {
                if let Some(node) = node {
                    out.push((node, Place { field, position: None, slot: None }));
                }
            }
            Slot::List(items) => {
                for (position, item) in items.iter().enumerate() {
                    out.push((*item, Place { field, position: Some(position), slot: None }));
                }
            }
            Slot::Sparse(items) => {
                for (position, item) in items.iter().enumerate() {
                    if let Some(item) = item {
                        out.push((*item, Place { field, position: Some(position), slot: None }));
                    }
                }
            }
            Slot::Tuples(tuples) => {
                let mut slots = Vec::new();
                for position in 0..tuples.count() {
                    slots.clear();
                    tuples.slots(position, &mut slots);
                    for (index, item) in slots.iter().enumerate() {
                        if let Some(item) = item {
                            out.push((*item, Place { field, position: Some(position), slot: Some(index) }));
                        }
                    }
                }
            }
        });
        out
    }

    fn write_place(&mut self, parent: NodeId, place: Place, new: NodeId) {
        self.nodes[parent.index()].kind.fields_mut(&mut |field, slot| {
            if field != place.field {
                return;
            }
            match (slot, place.position, place.slot) {
                (SlotMut::Node(target), None, _) => *target = Some(new),
                (SlotMut::List(items), Some(position), _) => items[position] = new,
                (SlotMut::Sparse(items), Some(position), _) => items[position] = Some(new),
                (SlotMut::Tuples(tuples), Some(position), Some(index)) => {
                    let mut current = 0;
                    tuples.slots_mut(position, &mut |target| {
                        if current == index {
                            *target = Some(new);
                        }
                        current += 1;
                    });
                }
                _ => {}
            }
        });
    }

    /// `_replace_in_parent`: replaces `old` with `new` in the parent of `old`. Returns whether
    /// `old` was found and replaced. A node two fields of its parent hold at once is refused.
    pub fn replace_in_parent(&mut self, old: NodeId, new: NodeId) -> bool {
        self.replace_each_in_parent(&[(old, new)]) == 1
    }

    /// `_replace_each_in_parent`: returns how many were replaced.
    pub fn replace_each_in_parent(&mut self, replacements: &[(NodeId, NodeId)]) -> usize {
        let mut parents: Vec<(NodeId, Vec<(NodeId, NodeId)>)> = Vec::new();
        for (old, new) in replacements {
            let Some(parent) = self.parent(*old) else { continue };
            let entry = match parents.iter().position(|(p, _)| *p == parent) {
                Some(index) => &mut parents[index].1,
                None => {
                    parents.push((parent, Vec::new()));
                    &mut parents.last_mut().unwrap().1
                }
            };
            match entry.iter().position(|(o, _)| o == old) {
                Some(index) => entry[index].1 = *new,
                None => entry.push((*old, *new)),
            }
        }
        let mut count = 0;
        for (parent, replaced) in parents {
            count += self.replace_children(parent, &replaced);
        }
        count
    }

    fn replace_children(&mut self, parent: NodeId, replaced: &[(NodeId, NodeId)]) -> usize {
        let lookup: HashMap<NodeId, NodeId> = replaced.iter().copied().collect();
        let mut slots: Vec<(NodeId, Vec<Place>)> = Vec::new();
        for (node, place) in self.places(parent) {
            if !lookup.contains_key(&node) {
                continue;
            }
            match slots.iter().position(|(n, _)| *n == node) {
                Some(index) => slots[index].1.push(place),
                None => slots.push((node, vec![place])),
            }
        }
        let mut count = 0;
        for (old, held) in slots {
            if held.len() > 1 {
                continue;
            }
            let new = lookup[&old];
            self.journal_adoption(new, parent);
            self.journal_kind(parent);
            self.nodes[new.index()].parent = Some(parent);
            self.write_place(parent, held[0], new);
            let root = self.mark_edited(parent);
            self.settle_adoptions(parent, new, root);
            count += 1;
        }
        count
    }

    /// `_remove_from_parent`: removes the node from the child list of its parent that holds it.
    pub fn remove_from_parent(&mut self, node: NodeId) -> bool {
        let Some(parent) = self.parent(node) else { return false };
        let Some(place) = self.list_place(parent, node) else { return false };
        self.journal_kind(parent);
        let position = place.position.unwrap();
        self.nodes[parent.index()].kind.fields_mut(&mut |field, slot| {
            if field == place.field {
                match slot {
                    SlotMut::List(items) => {
                        items.remove(position);
                    }
                    SlotMut::Sparse(items) => {
                        items.remove(position);
                    }
                    _ => {}
                }
            }
        });
        self.mark_edited(parent);
        true
    }

    fn list_place(&self, parent: NodeId, node: NodeId) -> Option<Place> {
        self.places(parent).into_iter().find(|(n, place)| *n == node && place.position.is_some() && place.slot.is_none()).map(|(_, p)| p)
    }

    /// `owning_list`: the parent and the field of the child list the node sits in.
    pub fn owning_list(&self, node: NodeId) -> Option<(NodeId, &'static str)> {
        let parent = self.parent(node)?;
        self.list_place(parent, node).map(|place| (parent, place.field))
    }

    /// `owning_field`: the parent and the field of the single-node field the node sits in.
    pub fn owning_field(&self, node: NodeId) -> Option<(NodeId, &'static str)> {
        let parent = self.parent(node)?;
        self.places(parent).into_iter().find(|(n, place)| *n == node && place.position.is_none()).map(|(_, place)| (parent, place.field))
    }

    /// Where the children of `parent` sit (`ListIndex._index`).
    pub fn child_places(&self, parent: NodeId) -> Vec<(NodeId, Place)> {
        self.places(parent)
    }

    /// `reattach`: restores every parent pointer inside the subtree at `node` to name its
    /// actual holder.
    pub fn reattach(&mut self, node: NodeId) {
        for parent in self.walk(node) {
            let mut carried = 0;
            for child in self.children(parent) {
                if self.nodes[child.index()].parent != Some(parent) {
                    self.adopt(parent, child);
                    carried = carried.max(self.nodes[child.index()].edited_below);
                }
            }
            if carried > 0 {
                self.carry_marks(parent, carried);
            }
        }
    }

    /// `is_attached`: whether the node is still held by the tree its parent pointers name.
    pub fn is_attached(&self, mut node: NodeId) -> bool {
        while let Some(parent) = self.parent(node) {
            if !self.children(parent).contains(&node) {
                return false;
            }
            node = parent;
        }
        true
    }

    /// `attached_since`.
    pub fn attached_since(&self, mut node: NodeId, epoch: u64, mut placed: Option<&mut HashMap<NodeId, bool>>) -> bool {
        let mut passed = Vec::new();
        let mut attached = true;
        while let Some(parent) = self.parent(node) {
            if let Some(known) = placed.as_ref().and_then(|p| p.get(&node)) {
                attached = *known;
                break;
            }
            passed.push(node);
            if self.written_since(parent, epoch) && !self.children(parent).contains(&node) {
                attached = false;
                break;
            }
            node = parent;
        }
        if let Some(placed) = placed.as_mut() {
            for item in passed {
                placed.insert(item, attached);
            }
        }
        attached
    }

    /// `_clone_node`: a deep copy of the subtree, with no parent, no edit marks and nothing
    /// kept beside it. The reference recurses with one frame per level.
    pub fn clone_node(&mut self, node: NodeId) -> NodeId {
        if !self.enter(1) {
            return node;
        }
        let source = &self.nodes[node.index()];
        let mut kind = source.kind.clone();
        let offset = source.offset;
        let leading = source.leading_comments.clone();
        let trailing = source.trailing_comments.clone();
        let id = NodeId::new(self.nodes.len());
        self.nodes.push(Node {
            kind: kind.clone(),
            offset,
            parent: None,
            leading_comments: leading,
            trailing_comments: trailing,
            edited_here: 0,
            edited_below: 0,
            unadopted: false,
        });
        let mut clones: HashMap<NodeId, NodeId> = HashMap::new();
        for child in self.children(node) {
            if !clones.contains_key(&child) {
                let copy = self.clone_node(child);
                self.nodes[copy.index()].parent = Some(id);
                clones.insert(child, copy);
            }
        }
        kind.fields_mut(&mut |_, slot| match slot {
            SlotMut::Node(target) => {
                if let Some(old) = target {
                    *old = clones[old];
                }
            }
            SlotMut::List(items) => {
                for item in items.iter_mut() {
                    *item = clones[item];
                }
            }
            SlotMut::Sparse(items) => {
                for item in items.iter_mut().flatten() {
                    *item = clones[item];
                }
            }
            SlotMut::Tuples(tuples) => {
                for index in 0..tuples.count() {
                    tuples.slots_mut(index, &mut |target| {
                        if let Some(old) = target {
                            *old = clones[old];
                        }
                    });
                }
            }
        });
        self.nodes[id.index()].kind = kind;
        self.leave(1);
        id
    }

    /// `restore`: gives `node` every field and comment of `snapshot`, a clone of it taken
    /// earlier, and adopts the children of the snapshot.
    pub fn restore(&mut self, node: NodeId, snapshot: NodeId) -> Result<(), Error> {
        if self.name(node) != self.name(snapshot) {
            return Err(Error::Type(format!("a {} cannot be restored from a {}", self.name(node), self.name(snapshot))));
        }
        let source = self.nodes[snapshot.index()].clone();
        let target = &mut self.nodes[node.index()];
        target.offset = source.offset;
        target.leading_comments = source.leading_comments;
        target.trailing_comments = source.trailing_comments;
        self.journal_kind(node);
        self.nodes[node.index()].kind = source.kind;
        let children = self.children(node);
        for child in &children {
            self.journal_adoption(*child, node);
            self.nodes[child.index()].parent = Some(node);
        }
        let root = self.mark_edited(node);
        for child in children {
            self.settle_adoptions(node, child, root);
        }
        Ok(())
    }
}

/// A walk that reads the children of a node when it reaches the node, like the generators of
/// the reference: the tree may be edited between two steps.
pub struct Walk {
    stack: Vec<NodeId>,
    in_order: bool,
    children: Vec<NodeId>,
    /// The node the last step gave out, whose children the next step reads: the generator of
    /// the reference reads them when it is resumed.
    last: Option<NodeId>,
}

impl Walk {
    /// `Node.walk`.
    pub fn new(root: NodeId) -> Walk {
        Walk { stack: vec![root], in_order: false, children: Vec::new(), last: None }
    }

    /// `Node.walk_in_order`.
    pub fn in_order(root: NodeId) -> Walk {
        Walk { stack: vec![root], in_order: true, children: Vec::new(), last: None }
    }

    pub fn next<K: Kind>(&mut self, tree: &Tree<K>) -> Option<NodeId> {
        if let Some(node) = self.last.take() {
            self.children.clear();
            tree.children_into(node, &mut self.children);
            if self.in_order {
                self.stack.extend(self.children.iter().rev());
            } else {
                self.stack.extend(self.children.iter());
            }
        }
        let node = self.stack.pop()?;
        self.last = Some(node);
        Some(node)
    }
}

/// `BodyEdit`: a batch of splices against one child list, applied as a single mutation.
pub struct BodyEdit {
    pub parent: NodeId,
    pub field: &'static str,
    splices: Vec<(NodeId, Vec<NodeId>)>,
}

impl BodyEdit {
    pub fn new(parent: NodeId, field: &'static str) -> BodyEdit {
        BodyEdit { parent, field, splices: Vec::new() }
    }

    /// Registers that `node` is to be replaced by `items` in the list. An empty `items`
    /// deletes it. Registering the same node twice replaces the earlier splice.
    pub fn splice(&mut self, node: NodeId, items: Vec<NodeId>) {
        match self.splices.iter().position(|(n, _)| *n == node) {
            Some(index) => self.splices[index].1 = items,
            None => self.splices.push((node, items)),
        }
    }

    /// The list `apply` would install.
    pub fn result<K: Kind>(&self, tree: &Tree<K>) -> Vec<Option<NodeId>> {
        let current = tree.list(self.parent, self.field).unwrap_or_default();
        if self.splices.is_empty() {
            return current;
        }
        let mut result = Vec::with_capacity(current.len());
        for item in current {
            match item.and_then(|node| self.splices.iter().find(|(n, _)| *n == node)) {
                Some((_, items)) => result.extend(items.iter().map(|n| Some(*n))),
                None => result.push(item),
            }
        }
        result
    }

    /// Installs the spliced list and advances the version; returns whether anything moved.
    pub fn apply<K: Kind>(&self, tree: &mut Tree<K>) -> bool {
        if self.splices.is_empty() {
            return false;
        }
        let current = tree.list(self.parent, self.field).unwrap_or_default();
        let result = self.result(tree);
        if result == current {
            return false;
        }
        tree.set_sparse_list(self.parent, self.field, result);
        true
    }
}

/// `ListIndex`: which child list of its parent a node sits in, without scanning the lists of
/// the parent once per question.
#[derive(Default)]
pub struct ListIndex {
    indexes: HashMap<NodeId, HashMap<NodeId, Place>>,
}

impl ListIndex {
    pub fn new() -> ListIndex {
        ListIndex::default()
    }

    fn index<K: Kind>(&mut self, tree: &Tree<K>, parent: NodeId) -> &HashMap<NodeId, Place> {
        let mut index: HashMap<NodeId, Place> = HashMap::new();
        let mut nested = Vec::new();
        for (node, place) in tree.child_places(parent) {
            if place.position.is_some() && place.slot.is_none() {
                index.entry(node).or_insert(place);
            } else {
                nested.push((node, place));
            }
        }
        for (node, place) in nested {
            index.entry(node).or_insert(place);
        }
        self.indexes.insert(parent, index);
        &self.indexes[&parent]
    }

    fn holds<K: Kind>(tree: &Tree<K>, parent: NodeId, place: Place, node: NodeId) -> bool {
        tree.child_places(parent).iter().any(|(n, p)| *n == node && *p == place)
    }

    /// Whether the children of `parent` have been indexed since the last `clear`.
    pub fn knows(&self, parent: NodeId) -> bool {
        self.indexes.contains_key(&parent)
    }

    fn place_in_a_list<K: Kind>(&mut self, tree: &Tree<K>, node: NodeId) -> Option<(NodeId, Place, usize)> {
        let parent = tree.parent(node)?;
        let mut place = self.indexes.get(&parent).and_then(|index| index.get(&node)).copied();
        if !place.is_some_and(|p| Self::holds(tree, parent, p, node)) {
            place = self.index(tree, parent).get(&node).copied();
        }
        let place = place?;
        match (place.position, place.slot) {
            (Some(position), None) => Some((parent, place, position)),
            _ => None,
        }
    }

    pub fn owning_list<K: Kind>(&mut self, tree: &Tree<K>, node: NodeId) -> Option<(NodeId, &'static str)> {
        self.place_in_a_list(tree, node).map(|(parent, place, _)| (parent, place.field))
    }

    /// The node right before `node` in the child list it sits in.
    pub fn preceding<K: Kind>(&mut self, tree: &Tree<K>, node: NodeId) -> Option<NodeId> {
        let (parent, place, position) = self.place_in_a_list(tree, node)?;
        if position == 0 {
            return None;
        }
        tree.list_item(parent, place.field, position - 1)
    }

    pub fn clear(&mut self) {
        self.indexes.clear();
    }
}

/// `ListRemoval`: a batch of removals from whichever child lists hold the removed nodes, each
/// list that loses an entry installed once.
#[derive(Default)]
pub struct ListRemoval {
    root: Option<NodeId>,
    version: u64,
    lists: ListIndex,
    edits: Vec<BodyEdit>,
}

impl ListRemoval {
    pub fn new() -> ListRemoval {
        ListRemoval::default()
    }

    fn check_unmoved<K: Kind>(&self, tree: &Tree<K>) -> Result<(), Error> {
        match self.root {
            Some(root) if tree.tree_version(root) != self.version => {
                Err(Error::Value("the tree was edited while a list removal batch was pending".into()))
            }
            _ => Ok(()),
        }
    }

    pub fn owning_list<K: Kind>(&mut self, tree: &Tree<K>, node: NodeId) -> Result<Option<(NodeId, &'static str)>, Error> {
        let Some(parent) = tree.parent(node) else { return Ok(None) };
        self.check_unmoved(tree)?;
        if !self.lists.knows(parent) {
            let root = tree.tree_root(parent);
            match self.root {
                None => {
                    self.root = Some(root);
                    self.version = tree.tree_version(root);
                }
                Some(known) if known != root => {
                    return Err(Error::Value("a list removal batch was asked about a second tree".into()));
                }
                _ => {}
            }
        }
        Ok(self.lists.owning_list(tree, node))
    }

    /// Registers `node` for removal from the child list that holds it.
    pub fn remove<K: Kind>(&mut self, tree: &Tree<K>, node: NodeId) -> Result<bool, Error> {
        let Some((parent, field)) = self.owning_list(tree, node)? else { return Ok(false) };
        let edit = match self.edits.iter().position(|e| e.parent == parent && e.field == field) {
            Some(index) => &mut self.edits[index],
            None => {
                self.edits.push(BodyEdit::new(parent, field));
                self.edits.last_mut().unwrap()
            }
        };
        edit.splice(node, Vec::new());
        Ok(true)
    }

    /// Installs every list that lost an entry and returns whether any did. The batch is empty
    /// afterwards, also when it refuses to apply.
    pub fn apply<K: Kind>(&mut self, tree: &mut Tree<K>) -> Result<bool, Error> {
        let checked = self.check_unmoved(tree);
        let mut changed = false;
        if checked.is_ok() {
            for edit in &self.edits {
                changed = edit.apply(tree) || changed;
            }
        }
        self.root = None;
        self.lists.clear();
        self.edits.clear();
        checked.map(|_| changed)
    }
}

/// Defines the node enum of a language and implements [`Kind`] for it.
///
/// ```ignore
/// crate::script_nodes! {
///     pub enum Vba {
///         Module = "VbaModule" (program) { #[child] body: Vec<NodeId> },
///         BinaryExpression = "VbaBinaryExpression" {
///             #[child] left: Option<NodeId>,
///             operator: String,
///             #[child] right: Option<NodeId>,
///         },
///     }
/// }
/// ```
///
/// A field marked `#[child]` holds children and has one of the types `Option<NodeId>`,
/// `Vec<NodeId>`, `Vec<Option<NodeId>>` or `Vec<T>` with `T: TupleItem`; the fields must stand
/// in the order of the dataclass of the reference, because that is the order of `children()`.
#[macro_export]
macro_rules! script_nodes {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $(
                $(#[$vmeta:meta])*
                $variant:ident = $pyname:literal $(($flag:ident))? {
                    $( $(#[$attr:ident])? $field:ident : $ty:ty ),* $(,)?
                }
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug)]
        $vis enum $name {
            $( $(#[$vmeta])* $variant { $( $field: $ty ),* } ),*
        }

        impl $crate::scripts::base::Kind for $name {
            fn name(&self) -> &'static str {
                match self {
                    $( Self::$variant { .. } => $pyname ),*
                }
            }

            fn is_program(&self) -> bool {
                match self {
                    $( $( Self::$variant { .. } => { let _ = stringify!($flag); true } )? )*
                    #[allow(unreachable_patterns)]
                    _ => false,
                }
            }

            #[allow(unused_variables)]
            fn fields(&self, f: &mut dyn FnMut(&'static str, $crate::scripts::base::Slot<'_>)) {
                match self {
                    $( Self::$variant { $( $field ),* } => {
                        $( $(
                            let _ = stringify!($attr);
                            f(stringify!($field), $crate::scripts::base::ChildField::slot($field));
                        )? )*
                    } ),*
                }
            }

            #[allow(unused_variables)]
            fn fields_mut(&mut self, f: &mut dyn FnMut(&'static str, $crate::scripts::base::SlotMut<'_>)) {
                match self {
                    $( Self::$variant { $( $field ),* } => {
                        $( $(
                            let _ = stringify!($attr);
                            f(stringify!($field), $crate::scripts::base::ChildField::slot_mut($field));
                        )? )*
                    } ),*
                }
            }
        }
    };
}
