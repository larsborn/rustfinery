//! A port of `refinery.lib.scripts.js.analysis.intrinsics`: what a JavaScript program writes on
//! the intrinsics, computed once per semantic model (`build_intrinsic_writes`), the answer
//! (`IntrinsicWrites`) and the speculation over it (`WriteSpeculation`).
//!
//! Port notes:
//! - The reference keeps the model inside `_IntrinsicAliases`; here the model is not held: every
//!   function and method that reads it takes `tree: &JsTree, model: &SemanticModel` (the model is
//!   shared by the cache, W3e). The records of the bindings (`BindingRecords`) are held, as an
//!   `Rc` over their state.
//! - Sets of names are `Names` (`BTreeSet<String>`); the keys of a name are an `IndexSet` (the
//!   equality of `IndexSet` and `IndexMap` ignores order, as that of `frozenset`/`dict` does);
//!   `str | Node` keys are `KeySpelling`, `None` (any key) is an `Option` around them.
//! - The recursions here are bounded by `CALLEE_DEPTH_LIMIT` (`_value_escapes`, `_hands_over`,
//!   `_callee_is_write_free`, `_returned_value_escapes`) or by the nesting of an object pattern
//!   (`_names_receiving`); they count no frames (they take `&JsTree`, as the model queries do).
//! - `SpeculationRefuted` is an error value: `WriteSpeculation::observe` returns `Result`.

use std::any::Any;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::units::covering_unit;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::model::{
    call_of, enclosing_member_access, enclosing_operator, forwarded_operands, governing_target, is_global_object_base,
    is_invocation_target, is_member_write_target, receiver_owner, reference_role, tested_form_test, BindingId, JsModel,
    Role, SemanticModel,
};
use crate::scripts::js::analysis::pieces::Piece;
use crate::scripts::js::analysis::reads::{self, computing, new_notes, noting, KindSet, NotedAnswers, Notes, ReadKind, Subject};
use crate::scripts::js::analysis::records::{build_records, BindingRecords};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::analysis::writescan::ScanState;
use crate::scripts::js::builtins::{BUILTIN_MEMBER_NAMES, PROTOTYPE_CHAIN_PROPERTIES, PURE_INTRINSIC_ROOTS, RECEIVER_WRITING_METHODS};
use crate::scripts::js::keys::{
    accessor_installs, key_is, key_may_be, key_text, key_text_or_node, keys_spelled_by, names, stores_spelled_by, KeyAssumptions,
    KeySpelling, Names,
};
use crate::scripts::js::model::{is_logical_assignment_operator, strip_parens, Js, JsTree, ACCESSOR_INSTALL_METHODS};

// ------------------------------------------------------------------------------------------------
// The registry of watched names
// ------------------------------------------------------------------------------------------------

fn of_set(set: &HashSet<&'static str>) -> Names {
    set.iter().map(|s| s.to_string()).collect()
}

fn union(a: &Names, b: &Names) -> Names {
    a.union(b).cloned().collect()
}

fn meet(a: &Names, b: &Names) -> Names {
    a.intersection(b).cloned().collect()
}

fn single(name: &str) -> Names {
    names(&[name])
}

/// `SPECIES_KEYS`: `PROTOTYPE_CHAIN_PROPERTIES`.
pub static SPECIES_KEYS: LazyLock<Names> = LazyLock::new(|| of_set(&PROTOTYPE_CHAIN_PROPERTIES));

/// `_SURFACE_KEYS`.
static SURFACE_KEYS: LazyLock<Names> = LazyLock::new(|| union(&SPECIES_KEYS, &single("prototype")));

/// `_CALLEE_DEPTH_LIMIT`.
pub const CALLEE_DEPTH_LIMIT: usize = 4;

/// `PROTOTYPE_OWNERS`: the intrinsic whose prototype supplies the methods of each interpreter
/// value type, keyed by the Python type name.
pub const PROTOTYPE_OWNERS: &[(&str, &str)] = &[
    ("str", "String"),
    ("list", "Array"),
    ("JsBuffer", "Buffer"),
    ("dict", "Object"),
    ("bool", "Boolean"),
    ("int", "Number"),
    ("float", "Number"),
    ("JsFunctionDeclaration", "Function"),
    ("JsFunctionExpression", "Function"),
    ("JsArrowFunctionExpression", "Function"),
    ("RegExpObject", "RegExp"),
];

/// `PROTOTYPE_OWNERS.get(type_name)`.
pub fn prototype_owner(type_name: &str) -> Option<&'static str> {
    PROTOTYPE_OWNERS.iter().find(|(t, _)| *t == type_name).map(|(_, o)| *o)
}

/// `INHERITED_CHAIN_ROOTS`.
pub static INHERITED_CHAIN_ROOTS: LazyLock<Names> = LazyLock::new(|| single("Object"));

/// `PURE_INTRINSIC_ROOTS` as [`Names`].
static PURE_ROOTS: LazyLock<Names> = LazyLock::new(|| of_set(&PURE_INTRINSIC_ROOTS));

/// `KEYED_WRITE_ROOTS`.
pub static KEYED_WRITE_ROOTS: LazyLock<Names> = LazyLock::new(|| {
    let mut out = union(&PURE_ROOTS, &INHERITED_CHAIN_ROOTS);
    out.extend(PROTOTYPE_OWNERS.iter().map(|(_, o)| o.to_string()));
    out
});

/// `STORED_ROOTS`.
pub static STORED_ROOTS: LazyLock<Names> = LazyLock::new(|| union(&KEYED_WRITE_ROOTS, &single("decodeURIComponent")));

/// `ANY_OWNER`.
pub const ANY_OWNER: &str = "*";

/// `ESCAPE_RECORDED_ROOTS`.
pub static ESCAPE_RECORDED_ROOTS: LazyLock<Names> = LazyLock::new(|| union(&PURE_ROOTS, &names(&["RegExp", "Date", "Iterator"])));

/// `ESCAPE_WATCHED_ROOTS`.
pub static ESCAPE_WATCHED_ROOTS: LazyLock<Names> = LazyLock::new(|| union(&KEYED_WRITE_ROOTS, &ESCAPE_RECORDED_ROOTS));

/// `_KEY_RECORDED_ROOTS`.
static KEY_RECORDED_ROOTS: LazyLock<Names> =
    LazyLock::new(|| ESCAPE_WATCHED_ROOTS.difference(&ESCAPE_RECORDED_ROOTS).cloned().collect());

/// `_WRITING_METHODS`.
static WRITING_METHODS: LazyLock<Names> = LazyLock::new(|| union(&of_set(&RECEIVER_WRITING_METHODS), &names(ACCESSOR_INSTALL_METHODS)));

/// `RECEIVER_WRITING_METHODS` as [`Names`].
static RECEIVER_WRITING: LazyLock<Names> = LazyLock::new(|| of_set(&RECEIVER_WRITING_METHODS));

/// `BUILTIN_MEMBER_NAMES` as [`Names`].
static BUILTIN_MEMBERS: LazyLock<Names> = LazyLock::new(|| of_set(&BUILTIN_MEMBER_NAMES));

/// `_PROTOTYPE_READERS`.
const PROTOTYPE_READERS: &[&str] = &["getPrototypeOf"];

/// `_PROTOTYPE_KEY`.
const PROTOTYPE_KEY: &[&str] = &["prototype"];

/// `_CONSTRUCTOR_KEY`.
const CONSTRUCTOR_KEY: &[&str] = &["constructor"];

/// `INDEXED_KINDS`: the kinds of read of a binding the code of a unit references that a part of
/// the write scan leaves out of its notes.
pub const INDEXED_KINDS: KindSet = KindSet((1 << (ReadKind::Names as u32)) | (1 << (ReadKind::Unattributed as u32)));

/// The keys a part stores or writes on a name: `None` where any.
pub type KeySet<K> = Option<IndexSet<K>>;

/// `StoredKeys`: the keys the text of a program stores on a built-in object.
pub type StoredKeys = KeySet<KeySpelling>;

/// The assumptions of an answer on keys it could not read (`KeyAssumptions.items`).
pub type Assumed = Vec<(NodeId, Option<Names>)>;

// ------------------------------------------------------------------------------------------------
// Small readers of the tree
// ------------------------------------------------------------------------------------------------

fn member_object(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    match tree.kind(node) {
        Js::MemberExpression { object, .. } => *object,
        _ => None,
    }
}

fn is_member(tree: &JsTree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| matches!(tree.kind(n), Js::MemberExpression { .. }))
}

fn is_identifier(tree: &JsTree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| matches!(tree.kind(n), Js::Identifier { .. }))
}

fn identifier_name(tree: &JsTree, node: NodeId) -> Option<&str> {
    tree.kind(node).identifier_name()
}

fn is_function_node(tree: &JsTree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| tree.kind(n).is_function())
}

/// `_VALUE_FORWARDING_NODES`.
fn is_value_forwarding(kind: &Js) -> bool {
    matches!(
        kind,
        Js::ParenthesizedExpression { .. }
            | Js::LogicalExpression { .. }
            | Js::ConditionalExpression { .. }
            | Js::SequenceExpression { .. }
            | Js::SpreadElement { .. }
    )
}

fn conditional_test(tree: &JsTree, node: NodeId) -> Option<Option<NodeId>> {
    match tree.kind(node) {
        Js::ConditionalExpression { test, .. } => Some(*test),
        _ => None,
    }
}

fn call_parts(tree: &JsTree, node: NodeId) -> Option<(Option<NodeId>, &[NodeId], bool)> {
    match tree.kind(node) {
        Js::CallExpression { callee, arguments, .. } => Some((*callee, arguments, true)),
        Js::NewExpression { callee, arguments, .. } => Some((*callee, arguments, false)),
        _ => None,
    }
}

fn read_path_noted(kind: ReadKind, subject: Option<Subject<JsModel>>) {
    let _ = reads::enter_read_path::<JsModel>(kind, subject, &[]);
}

/// `NotedAnswers.answer` over a memo behind a `RefCell`, borrowed only for the lookup and the
/// insert (the computation may ask the same memo again).
fn answered<K: Hash + Eq + Clone, A: Clone>(
    memo: &RefCell<NotedAnswers<K, A, JsModel>>,
    key: K,
    compute: impl FnOnce(&Notes<JsModel>) -> A,
) -> A {
    let kept = memo.borrow().kept(&key);
    if let Some((answer, notes)) = kept {
        reads::take(&notes);
        return answer;
    }
    let notes = new_notes::<JsModel>();
    let answer = {
        let _frame = noting(&notes);
        compute(&notes)
    };
    memo.borrow_mut().keep(key, answer.clone(), notes.clone());
    reads::take(&notes);
    answer
}

// ------------------------------------------------------------------------------------------------
// _BuiltinReach
// ------------------------------------------------------------------------------------------------

/// A value or a binding a search of values passes (`Node | Binding`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    Node(NodeId),
    Binding(BindingId),
}

/// `_BuiltinReach`: which values of a program may be a built-in object the scan cannot
/// attribute a write through to the root owning it.
pub struct BuiltinReach<'a> {
    tree: &'a JsTree,
    model: &'a SemanticModel,
    aliases: &'a IntrinsicAliases,
    assumed: &'a KeyAssumptions,
    answers: RefCell<HashMap<NodeId, bool>>,
}

impl<'a> BuiltinReach<'a> {
    pub fn new(tree: &'a JsTree, model: &'a SemanticModel, aliases: &'a IntrinsicAliases, assumed: &'a KeyAssumptions) -> Self {
        BuiltinReach { tree, model, aliases, assumed, answers: RefCell::new(HashMap::new()) }
    }

    /// `unattributed`.
    pub fn unattributed(&self, node: NodeId) -> bool {
        if let Some(known) = self.answers.borrow().get(&node).copied() {
            return known;
        }
        let records = &self.aliases.records;
        let mut searched: Vec<NodeId> = Vec::new();
        let mut seen: HashSet<NodeId> = HashSet::new();
        let mut reached_from: HashMap<NodeId, NodeId> = HashMap::new();
        let mut pending: Vec<(Source, Option<NodeId>)> = vec![(Source::Node(node), None)];
        let mut found: Option<NodeId> = None;
        while found.is_none() {
            let Some((item, origin)) = pending.pop() else { break };
            let item = match item {
                Source::Binding(binding) => {
                    if records.may_hold_unattributed(binding) {
                        found = origin;
                    }
                    continue;
                }
                Source::Node(n) => n,
            };
            if !seen.insert(item) {
                continue;
            }
            if let Some(origin) = origin {
                reached_from.insert(item, origin);
            }
            let known = self.answers.borrow().get(&item).copied();
            match known {
                Some(false) => continue,
                Some(true) => {
                    found = Some(item);
                    continue;
                }
                None => {}
            }
            searched.push(item);
            let (leaf, sources) = unattributed_sources(self.tree, self.model, item);
            if leaf {
                found = Some(item);
                continue;
            }
            pending.extend(sources.into_iter().map(|s| (s, Some(item))));
        }
        let mut answers = self.answers.borrow_mut();
        match found {
            None => {
                for item in searched {
                    answers.insert(item, false);
                }
                false
            }
            Some(found) => {
                let mut cursor = Some(found);
                while let Some(c) = cursor {
                    answers.insert(c, true);
                    cursor = reached_from.get(&c).copied();
                }
                true
            }
        }
    }

    /// `trips_at`.
    pub fn trips_at(&self, node: NodeId) -> bool {
        let tree = self.tree;
        for member in written_members(tree, write_target(tree, node)) {
            if let Some(object) = member_object(tree, member) {
                if self.unattributed(object) {
                    return true;
                }
            }
        }
        if let Js::CallExpression { callee, .. } = tree.kind(node) {
            if let Some(callee) = strip_parens(tree, *callee) {
                if let Some(object) = member_object(tree, callee) {
                    if key_may_be(tree, callee, &*RECEIVER_WRITING) && self.may_be_a_builtin(object) {
                        return true;
                    }
                }
            }
        }
        if matches!(tree.kind(node), Js::Identifier { .. }) && reference_role(tree, node) != Role::Read {
            return false;
        }
        self.unattributed(node) && self.handed_off(node)
    }

    /// `_may_be_a_builtin`.
    fn may_be_a_builtin(&self, node: NodeId) -> bool {
        if self.unattributed(node) {
            return true;
        }
        let found = self.aliases.names_at(self.tree, self.model, Some(node), self.assumed);
        !found.is_disjoint(&ESCAPE_WATCHED_ROOTS)
    }

    /// `_handed_off`.
    fn handed_off(&self, node: NodeId) -> bool {
        let tree = self.tree;
        let mut cursor = node;
        loop {
            let Some(parent) = tree.parent(cursor) else { return false };
            let kind = tree.kind(parent);
            if matches!(kind, Js::ExpressionStatement { .. }) {
                return false;
            }
            if matches!(kind, Js::MemberExpression { object, .. } if *object == Some(cursor)) {
                return false;
            }
            if conditional_test(tree, parent) == Some(Some(cursor)) {
                return false;
            }
            if !is_value_forwarding(kind) {
                break;
            }
            cursor = parent;
        }
        if let Some(target) = rebinding_target(tree, cursor) {
            return !is_identifier(tree, strip_parens(tree, Some(target)));
        }
        hands_over(tree, self.model, self.aliases, cursor, 0)
    }
}

/// `_destructured_under_a_builtin_key`.
fn destructured_under_a_builtin_key(tree: &JsTree, target: NodeId) -> bool {
    let (_, outermost) = governing_target(tree, target);
    let mut cursor = target;
    while cursor != outermost {
        let Some(parent) = tree.parent(cursor) else { break };
        cursor = parent;
        if matches!(tree.kind(cursor), Js::Property { .. }) && key_may_be(tree, cursor, &*BUILTIN_MEMBERS) {
            return true;
        }
    }
    false
}

/// `_constructs_through_an_unread_key`.
fn constructs_through_an_unread_key(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    if model.trust_eval() {
        return false;
    }
    let Some((callee, _, _)) = call_parts(tree, node) else { return false };
    let callee = strip_parens(tree, callee);
    is_member(tree, callee) && key_may_be(tree, callee.unwrap(), CONSTRUCTOR_KEY)
}

// ------------------------------------------------------------------------------------------------
// IntrinsicWrites
// ------------------------------------------------------------------------------------------------

/// `IntrinsicWrites`: what one scan of a program says about the globals it writes.
#[derive(Clone)]
pub struct IntrinsicWrites {
    pub names: Names,
    pub keys: IndexMap<String, KeySet<String>>,
    pub aliases: Rc<IntrinsicAliases>,
    pub followable: bool,
    pub ownerless: Names,
    pub stored: IndexMap<String, StoredKeys>,
    pub placed: Names,
    pub state: Option<Rc<RefCell<ScanState>>>,
}

impl IntrinsicWrites {
    /// `key_written`.
    pub fn key_written(&self, name: &str, key: &str) -> bool {
        read_path_noted(ReadKind::Written, Some(Subject::Name(name.to_string())));
        if !KEYED_WRITE_ROOTS.contains(name) || self.ownerless.contains(key) {
            return true;
        }
        match self.keys.get(name) {
            None => false,
            Some(None) => true,
            Some(Some(keys)) => keys.contains(key),
        }
    }

    /// `key_stored`: `read` gives the text of a key without one, or `None`.
    pub fn key_stored(&self, name: &str, key: &str, read: Option<&dyn Fn(NodeId) -> Option<String>>) -> bool {
        read_path_noted(ReadKind::Written, Some(Subject::Name(name.to_string())));
        if !STORED_ROOTS.contains(name) {
            return true;
        }
        for owner in [name, ANY_OWNER] {
            let keys = match self.stored.get(owner) {
                None => continue,
                Some(None) => return true,
                Some(Some(keys)) => keys,
            };
            for stored in keys {
                let text = match stored {
                    KeySpelling::Text(t) => Some(t.clone()),
                    KeySpelling::Node(n) => read.and_then(|r| r(*n)),
                };
                match text {
                    None => return true,
                    Some(t) if t == key => return true,
                    _ => {}
                }
            }
        }
        false
    }

    /// `name_stored`.
    pub fn name_stored(&self, name: &str) -> bool {
        read_path_noted(ReadKind::Written, Some(Subject::Name(name.to_string())));
        !STORED_ROOTS.contains(name) || self.placed.contains(name) || matches!(self.stored.get(name), Some(None))
    }

    /// `name_placed`.
    pub fn name_placed(&self, name: &str) -> bool {
        read_path_noted(ReadKind::Written, Some(Subject::Name(name.to_string())));
        self.placed.contains(name)
    }

    /// `binding_records`.
    pub fn binding_records(&self) -> &BindingRecords {
        &self.aliases.records
    }

    /// `follows_only_through_bindings`.
    pub fn follows_only_through_bindings(&self, tree: &JsTree, model: &SemanticModel, value: NodeId) -> bool {
        let found = self.aliases.names_at(tree, model, Some(value), &model.assumed_keys);
        if !found.is_disjoint(&ESCAPE_WATCHED_ROOTS) {
            return true;
        }
        for leaf in denoting_leaves(tree, Some(value), None) {
            if !model.knows(leaf) {
                return true;
            }
            if enclosing_member_access(tree, leaf).is_none() && model.may_be_the_global_object(tree, Some(leaf)) {
                return true;
            }
        }
        false
    }

    /// `records_a_read`.
    pub fn records_a_read(&self, tree: &JsTree, model: &SemanticModel, node: NodeId, names: &Names) -> bool {
        records_a_watched_read(tree, model, &self.aliases, node, names)
    }

    /// `denotes_a_watched_root`.
    pub fn denotes_a_watched_root(&self, binding: BindingId) -> bool {
        !self.aliases.names_of(binding).is_disjoint(&ESCAPE_WATCHED_ROOTS)
    }

    /// `roots_unwritten`.
    pub fn roots_unwritten(&self, owner: &str, roots: &Names) -> bool {
        if self.name_written(owner) {
            return false;
        }
        !roots.iter().any(|name| self.name_written(name))
    }

    /// `name_written`.
    pub fn name_written(&self, name: &str) -> bool {
        read_path_noted(ReadKind::Written, Some(Subject::Name(name.to_string())));
        self.names.contains(name)
    }

    /// `chain_roots_unwritten`, with the Python name of the value type (`value_type.__name__`).
    pub fn chain_roots_unwritten(&self, value_type: &str) -> bool {
        match prototype_owner(value_type) {
            None => false,
            Some(owner) => self.roots_unwritten(owner, &INHERITED_CHAIN_ROOTS),
        }
    }

    /// `records_more_than`.
    pub fn records_more_than(&self, other: &WrittenRecord) -> bool {
        if self.names.iter().any(|n| !other.names.contains(n)) {
            return true;
        }
        for (name, keys) in &self.keys {
            let known = match other.keys.get(name) {
                None => None,
                Some(None) => continue,
                Some(Some(known)) => Some(known),
            };
            match keys {
                None => return true,
                Some(keys) => {
                    if keys.iter().any(|k| !known.is_some_and(|known| known.contains(k))) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// `WrittenRecord`: what `records_more_than` compares of a scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrittenRecord {
    pub names: Names,
    pub keys: IndexMap<String, KeySet<String>>,
}

/// `SpeculationState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpeculationState {
    Assuming,
    Discharged,
    Refuted,
}

impl SpeculationState {
    pub fn value(self) -> &'static str {
        match self {
            SpeculationState::Assuming => "assuming",
            SpeculationState::Discharged => "discharged",
            SpeculationState::Refuted => "refuted",
        }
    }
}

/// `SpeculationRefuted`: raised by `WriteSpeculation.observe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpeculationRefuted;

impl std::fmt::Display for SpeculationRefuted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SpeculationRefuted")
    }
}

impl std::error::Error for SpeculationRefuted {}

/// What `WriteSpeculation::saved` answers and `restore` takes.
pub type SpeculationSaved = (SpeculationState, Option<WrittenRecord>);

/// `WriteSpeculation`.
#[derive(Clone, Debug)]
pub struct WriteSpeculation {
    pub state: SpeculationState,
    record: Option<WrittenRecord>,
}

impl Default for WriteSpeculation {
    fn default() -> Self {
        WriteSpeculation::new()
    }
}

impl WriteSpeculation {
    pub fn new() -> WriteSpeculation {
        WriteSpeculation { state: SpeculationState::Assuming, record: None }
    }

    pub fn assuming(&self) -> bool {
        self.state == SpeculationState::Assuming
    }

    pub fn discharged(&self) -> bool {
        self.state == SpeculationState::Discharged
    }

    /// `saved`.
    pub fn saved(&self) -> SpeculationSaved {
        (self.state, self.record.clone())
    }

    /// `restore`.
    pub fn restore(&mut self, saved: SpeculationSaved) {
        self.state = saved.0;
        self.record = saved.1;
    }

    /// `observe`.
    pub fn observe(&mut self, writes: IntrinsicWrites) -> Result<IntrinsicWrites, SpeculationRefuted> {
        if self.state == SpeculationState::Discharged {
            return Ok(writes);
        }
        if self.state == SpeculationState::Refuted || self.record.as_ref().is_some_and(|r| writes.records_more_than(r)) {
            self.state = SpeculationState::Refuted;
            return Err(SpeculationRefuted);
        }
        self.record = Some(WrittenRecord { names: writes.names.clone(), keys: writes.keys.clone() });
        if writes.followable {
            self.state = SpeculationState::Discharged;
            return Ok(writes);
        }
        Ok(IntrinsicWrites { followable: true, ..writes })
    }
}

/// `UnfollowedWriteRefusals`.
#[derive(Clone, Debug, Default)]
pub struct UnfollowedWriteRefusals {
    pub refused: bool,
}

impl UnfollowedWriteRefusals {
    pub fn new() -> Self {
        Self::default()
    }

    /// `note`.
    pub fn note(&mut self) {
        self.refused = true;
    }
}

// ------------------------------------------------------------------------------------------------
// The scan
// ------------------------------------------------------------------------------------------------

/// `build_intrinsic_writes`: the records are built on the spot where `records` is `None`.
pub fn build_intrinsic_writes(tree: &mut JsTree, model: &SemanticModel, records: Option<BindingRecords>) -> IntrinsicWrites {
    let tree: &JsTree = tree;
    let aliases = Rc::new(IntrinsicAliases::new(records_of(tree, model, records)));
    let parts = parts_of(tree, model, &aliases);
    record_assumptions(model, parts.values());
    composed_writes(model, parts.values(), aliases)
}

/// `written_parts`.
pub fn written_parts(tree: &JsTree, model: &SemanticModel, records: Option<BindingRecords>) -> IndexMap<NodeId, WrittenPart> {
    let aliases = IntrinsicAliases::new(records_of(tree, model, records));
    parts_of(tree, model, &aliases)
}

/// `record_assumptions`.
pub fn record_assumptions<'a>(model: &SemanticModel, parts: impl IntoIterator<Item = &'a WrittenPart>) {
    let record = &model.assumed_keys;
    for part in parts {
        record.take(part.assumed.iter().map(|(k, v)| (*k, v.as_ref())));
    }
}

fn records_of(tree: &JsTree, model: &SemanticModel, records: Option<BindingRecords>) -> BindingRecords {
    match records {
        Some(records) => records,
        None => BindingRecords::new(Rc::new(RefCell::new(build_records(tree, model)))),
    }
}

fn parts_of(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases) -> IndexMap<NodeId, WrittenPart> {
    model.pieces.iter().map(|(unit, piece)| (*unit, written_part(tree, model, aliases, piece))).collect()
}

/// `bound_names`: the name of every binding, once for each binding.
pub fn bound_names(model: &SemanticModel) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = vec![model.root_scope];
    while let Some(scope) = pending.pop() {
        let scope = &model.arena[scope];
        out.extend(scope.bindings.keys().cloned());
        pending.extend(scope.children.iter().copied());
    }
    out
}

/// `_note_key`.
fn note_key<K: Hash + Eq + Clone>(keys: &mut IndexMap<String, KeySet<K>>, names: impl IntoIterator<Item = String>, key: Option<&K>) {
    for name in names {
        match key {
            None => {
                keys.insert(name, None);
            }
            Some(key) => {
                if let Some(known) = keys.entry(name).or_insert_with(|| Some(IndexSet::new())) {
                    known.insert(key.clone());
                }
            }
        }
    }
}

/// `_take_keys`.
fn take_keys<K: Hash + Eq + Clone>(keys: &mut IndexMap<String, KeySet<K>>, part: &IndexMap<String, KeySet<K>>) {
    for (name, written) in part {
        match written {
            None => {
                keys.insert(name.clone(), None);
            }
            Some(written) => {
                if let Some(known) = keys.entry(name.clone()).or_insert_with(|| Some(IndexSet::new())) {
                    known.extend(written.iter().cloned());
                }
            }
        }
    }
}

/// `composed_writes`.
pub fn composed_writes<'a>(
    model: &SemanticModel,
    parts: impl IntoIterator<Item = &'a WrittenPart>,
    aliases: Rc<IntrinsicAliases>,
) -> IntrinsicWrites {
    let mut all: Names = bound_names(model).into_iter().collect();
    let mut keys: IndexMap<String, KeySet<String>> =
        all.iter().filter(|n| KEYED_WRITE_ROOTS.contains(*n)).map(|n| (n.clone(), None)).collect();
    let mut stored: IndexMap<String, StoredKeys> = model.arena[model.root_scope]
        .bindings
        .keys()
        .filter(|n| STORED_ROOTS.contains(*n))
        .map(|n| (n.clone(), None))
        .collect();
    let mut followable = true;
    let mut ownerless = Names::new();
    let mut placed = Names::new();
    for part in parts {
        all.extend(part.names.iter().cloned());
        placed.extend(part.placed.iter().cloned());
        followable = followable && part.followable;
        ownerless.extend(part.ownerless.iter().cloned());
        take_keys(&mut keys, &part.keys);
        take_keys(&mut stored, &part.stored);
    }
    IntrinsicWrites { names: all, keys, aliases, followable, ownerless, stored, placed, state: None }
}

/// `WrittenPart`: what the code of one unit contributes to the write scan of its program.
#[derive(Clone, Default)]
pub struct WrittenPart {
    pub names: Names,
    pub keys: IndexMap<String, KeySet<String>>,
    pub stored: IndexMap<String, StoredKeys>,
    pub placed: Names,
    pub followable: bool,
    pub ownerless: Names,
    pub notes: Option<Notes<JsModel>>,
    pub assumed: Assumed,
}

impl WrittenPart {
    /// `_UNWRITTEN`.
    pub fn unwritten() -> WrittenPart {
        WrittenPart { followable: true, ..Default::default() }
    }

    /// `part._replace(notes=None, assumed=()) == other._replace(notes=None, assumed=())`.
    pub fn writes_alike(&self, other: &WrittenPart) -> bool {
        self.names == other.names
            && self.keys == other.keys
            && self.stored == other.stored
            && self.placed == other.placed
            && self.followable == other.followable
            && self.ownerless == other.ownerless
    }
}

/// `written_part`.
pub fn written_part(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, piece: &Piece) -> WrittenPart {
    let notes = new_notes::<JsModel>();
    let assumed = KeyAssumptions::default();
    let unit = piece.unit;
    let mut part = {
        let _frame = computing::<JsModel>(model as &dyn Any, Some(unit), &notes, INDEXED_KINDS);
        let reach = BuiltinReach::new(tree, model, aliases, &assumed);
        let part = written_part_inner(tree, model, aliases, &reach, piece, &assumed);
        if !notes.borrow().bindings.is_empty() {
            let referenced = model.bindings_referenced_in_inner(tree, unit);
            notes.borrow_mut().leave_out(referenced.iter(), INDEXED_KINDS);
        }
        part
    };
    if notes.borrow().is_nonempty() {
        part.notes = Some(notes);
    }
    part
}

struct PartFound {
    names: Names,
    keys: IndexMap<String, KeySet<String>>,
    stored: IndexMap<String, StoredKeys>,
    followable: bool,
    ownerless: Names,
    placed: Names,
}

impl PartFound {
    fn record(&mut self, found: &Names, key: Option<&String>) {
        self.names.extend(found.iter().cloned());
        note_key(&mut self.keys, meet(found, &KEYED_WRITE_ROOTS), key);
    }
}

#[allow(clippy::too_many_arguments)]
fn record_stored(
    tree: &JsTree,
    model: &SemanticModel,
    reach: &BuiltinReach,
    assumed: &KeyAssumptions,
    found: &mut PartFound,
    target: Option<NodeId>,
    owners: &Names,
    key: Option<&KeySpelling>,
) {
    let roots = meet(owners, &STORED_ROOTS);
    if !roots.is_empty() && leads_to_the_surface(tree, target, assumed) {
        note_key(&mut found.stored, roots, key);
    }
    let (Some(KeySpelling::Text(_)), Some(target)) = (key, target) else { return };
    if reach.unattributed(target) && spells_the_way_to_a_builtin(tree, model, target, assumed) {
        note_key(&mut found.stored, [ANY_OWNER.to_string()], key);
    }
}

fn record_escape(
    tree: &JsTree,
    model: &SemanticModel,
    aliases: &IntrinsicAliases,
    assumed: &KeyAssumptions,
    found: &mut PartFound,
    node: NodeId,
    watched: &Names,
) {
    note_key(&mut found.keys, meet(watched, &KEYED_WRITE_ROOTS), None);
    found.names.extend(meet(watched, &ESCAPE_RECORDED_ROOTS));
    if !watched.is_disjoint(&KEY_RECORDED_ROOTS) {
        found.followable = false;
    }
    let roots = meet(watched, &STORED_ROOTS);
    if !roots.is_empty() {
        for key in keys_stored_on(tree, model, aliases, node, assumed) {
            note_key(&mut found.stored, roots.iter().cloned(), key.as_ref());
        }
    }
}

fn written_part_inner(
    tree: &JsTree,
    model: &SemanticModel,
    aliases: &IntrinsicAliases,
    reach: &BuiltinReach,
    piece: &Piece,
    assumed: &KeyAssumptions,
) -> WrittenPart {
    let nodes: Vec<NodeId> = piece.walk_nodes().collect();
    let mut found = PartFound {
        names: Names::new(),
        keys: IndexMap::new(),
        stored: IndexMap::new(),
        followable: true,
        ownerless: Names::new(),
        placed: Names::new(),
    };
    for node in nodes {
        if found.followable && (reach.trips_at(node) || constructs_through_an_unread_key(tree, model, node)) {
            found.followable = false;
        }
        match tree.kind(node) {
            Js::ThisExpression {} => {
                if is_the_this_of_the_global_object(tree, model, node) {
                    found.placed.extend(names_placed(tree, model, aliases, node, assumed));
                }
                continue;
            }
            Js::Identifier { name, .. } => {
                if names_a_member_property(tree, node) {
                    continue;
                }
                if reference_role(tree, node) == Role::Read {
                    if spells_the_global_object(tree, model, node) {
                        found.placed.extend(names_placed(tree, model, aliases, node, assumed));
                    }
                    let watched = meet(&aliases.names_denoted_by(tree, model, node), &ESCAPE_WATCHED_ROOTS);
                    if !watched.is_empty() && value_escapes(tree, model, aliases, node, &watched, 0) {
                        record_escape(tree, model, aliases, assumed, &mut found, node, &watched);
                    }
                } else if STORED_ROOTS.contains(name.as_str())
                    && model.resolve(tree, node).is_none()
                    && model.stands_in_a_with_body(tree, node)
                {
                    note_key(&mut found.stored, [name.clone()], None);
                }
                continue;
            }
            Js::MemberExpression { .. } | Js::CallExpression { .. } => {}
            _ => {
                for member in written_members(tree, write_target(tree, node)) {
                    let key = key_text(tree, member);
                    let spelled = spelled_owners(tree, innermost_member(tree, member), assumed);
                    let owners = union(&aliases.names_at(tree, model, member_chain_foot(tree, member), assumed), &spelled);
                    found.record(&owners, key.as_ref());
                    let object = member_object(tree, member);
                    let spelling = key_text_or_node(tree, member);
                    record_stored(tree, model, reach, assumed, &mut found, object, &owners, spelling.as_ref());
                    if let (Some(key), Some(object)) = (&key, object) {
                        if reach.unattributed(object) {
                            found.ownerless.insert(key.clone());
                        }
                    }
                    if let Some(written_global) = model.may_name_a_global(tree, member, assumed) {
                        found.record(&single(&written_global), None);
                        let roots = meet(&STORED_ROOTS, &single(&written_global));
                        note_key(&mut found.stored, roots, None);
                    }
                }
                continue;
            }
        }
        let watched = meet(&spelled_owners(tree, node, assumed), &ESCAPE_WATCHED_ROOTS);
        if !watched.is_empty() && value_escapes(tree, model, aliases, node, &watched, 0) {
            record_escape(tree, model, aliases, assumed, &mut found, node, &watched);
        }
        if matches!(tree.kind(node), Js::MemberExpression { .. }) {
            if !key_may_be(tree, node, &*ESCAPE_WATCHED_ROOTS) {
                continue;
            }
            let watched = match key_text(tree, node) {
                None => ESCAPE_WATCHED_ROOTS.clone(),
                Some(key) => single(&key),
            };
            if records_a_watched_read(tree, model, aliases, node, &watched) && key_is(tree, node, &*ESCAPE_WATCHED_ROOTS, assumed) {
                record_escape(tree, model, aliases, assumed, &mut found, node, &watched);
            }
            continue;
        }
        // a call
        for install in accessor_installs(tree, node) {
            let Some(target) = install.target else {
                found.followable = false;
                continue;
            };
            found.record(&aliases.names_at(tree, model, Some(target), assumed), install.key.as_ref());
            if let Some(key) = &install.key {
                if reach.unattributed(target) {
                    found.ownerless.insert(key.clone());
                }
            }
            if let Some(key) = &install.key {
                if model.may_be_the_global_object(tree, Some(target)) {
                    found.record(&single(key), None);
                }
            }
        }
        for store in stores_spelled_by(tree, node, assumed) {
            let owners = aliases.names_at(tree, model, Some(store.target), assumed);
            for key in &store.keys {
                record_stored(tree, model, reach, assumed, &mut found, Some(store.target), &owners, key.as_ref());
            }
            let roots: Names = store
                .keys
                .iter()
                .filter_map(|k| match k {
                    Some(KeySpelling::Text(t)) if STORED_ROOTS.contains(t) => Some(t.clone()),
                    _ => None,
                })
                .collect();
            if !roots.is_empty() && model.may_be_the_global_object(tree, Some(store.target)) {
                note_key(&mut found.stored, roots, None);
            }
        }
    }
    let held = assumed.items();
    let PartFound { names, keys, stored, followable, ownerless, placed } = found;
    if names.is_empty() && keys.is_empty() && stored.is_empty() && placed.is_empty() && ownerless.is_empty() && held.is_empty() && followable {
        return WrittenPart::unwritten();
    }
    WrittenPart { names, keys, stored, placed, followable, ownerless, notes: None, assumed: held }
}

/// `_records_a_watched_read`.
fn records_a_watched_read(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, node: NodeId, names: &Names) -> bool {
    written_through(tree, node) || value_escapes(tree, model, aliases, node, names, 0)
}

/// `_written_members`: every member access a write to `target` may store through.
pub fn written_members(tree: &JsTree, target: Option<NodeId>) -> Vec<NodeId> {
    let mut out = Vec::new();
    let Some(cursor) = strip_parens(tree, target) else { return out };
    match tree.kind(cursor) {
        Js::MemberExpression { .. } => out.push(cursor),
        Js::Identifier { .. } => {}
        _ => {
            let mut pending = vec![cursor];
            while let Some(node) = pending.pop() {
                if matches!(tree.kind(node), Js::MemberExpression { .. }) {
                    out.push(node);
                }
                pending.extend(tree.children(node).into_iter().filter(|c| !(MODEL_UNITS.is_unit)(tree, *c)));
            }
        }
    }
    out
}

/// `_value_escapes`.
pub fn value_escapes(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, node: NodeId, names: &Names, depth: usize) -> bool {
    let Some(value) = forwarded_value(tree, node) else { return false };
    if let Some(target) = rebinding_target(tree, value) {
        return !(!names.is_empty() && names.is_subset(&names_bound_to(tree, model, aliases, Some(target))));
    }
    if let Some(parent) = tree.parent(value) {
        let returned = match tree.kind(parent) {
            Js::ReturnStatement { .. } => true,
            Js::ArrowFunctionExpression { body, .. } => *body == Some(value),
            _ => false,
        };
        if returned {
            return returned_value_escapes(tree, model, aliases, value, names, depth);
        }
    }
    hands_over(tree, model, aliases, value, depth)
}

/// `_rebinding_target`.
pub fn rebinding_target(tree: &JsTree, value: NodeId) -> Option<NodeId> {
    let parent = tree.parent(value)?;
    match tree.kind(parent) {
        Js::VariableDeclarator { id, init } if *init == Some(value) => *id,
        Js::AssignmentExpression { left, right, .. } if *right == Some(value) => *left,
        _ => None,
    }
}

/// `_hands_over`.
fn hands_over(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, value: NodeId, depth: usize) -> bool {
    let Some(parent) = tree.parent(value) else { return true };
    let kind = tree.kind(parent);
    if tested_form_test(kind) == Some(Some(value)) {
        return false;
    }
    match kind {
        Js::NewExpression { callee, .. } if *callee == Some(value) => false,
        Js::NewExpression { .. } => true,
        Js::CallExpression { callee, .. } => {
            if *callee == Some(value) {
                return false;
            }
            let callee = unambiguous_callee(tree, model, parent);
            !callee_is_write_free(tree, model, aliases, callee, depth + 1)
        }
        Js::BinaryExpression { operator, left, .. } if operator == "instanceof" => *left == Some(value),
        Js::TemplateLiteral { .. } => tree.parent(parent).is_some_and(|p| matches!(tree.kind(p), Js::TaggedTemplateExpression { .. })),
        Js::UnaryExpression { .. } | Js::BinaryExpression { .. } => false,
        _ => true,
    }
}

/// `_returned_value_escapes` (a read path of `ReadKind.CALLS`).
fn returned_value_escapes(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, value: NodeId, names: &Names, depth: usize) -> bool {
    read_path_noted(ReadKind::Calls, None);
    let function = covering_unit(tree, &MODEL_UNITS, value, None);
    let kind = tree.kind(function);
    if !kind.is_function() || depth > CALLEE_DEPTH_LIMIT || kind.function_is_async() {
        return true;
    }
    if kind.function_is_generator() {
        return true;
    }
    let Some(calls) = model.shown_calls(tree, function) else { return true };
    calls.into_iter().any(|call| written_through(tree, call) || value_escapes(tree, model, aliases, call, names, depth + 1))
}

/// `_written_through`.
pub fn written_through(tree: &JsTree, value: NodeId) -> bool {
    let mut cursor = value;
    while let Some(parent) = tree.parent(cursor) {
        match tree.kind(parent) {
            Js::MemberExpression { object, .. } => {
                if *object != Some(cursor) {
                    return false;
                }
                if is_member_write_target(tree, parent) || invokes_a_write(tree, parent) {
                    return true;
                }
            }
            kind if !is_value_forwarding(kind) => return false,
            _ => {}
        }
        cursor = parent;
    }
    false
}

/// `_leads_to_the_surface`.
pub fn leads_to_the_surface(tree: &JsTree, node: Option<NodeId>, assumed: &KeyAssumptions) -> bool {
    let mut cursor = strip_parens(tree, node);
    while let Some(c) = cursor {
        let Js::MemberExpression { object, .. } = tree.kind(c) else { break };
        if !key_is(tree, c, &*SURFACE_KEYS, assumed) {
            return false;
        }
        cursor = strip_parens(tree, *object);
    }
    cursor.is_some()
}

/// `_spells_the_way_to_a_builtin`.
fn spells_the_way_to_a_builtin(tree: &JsTree, model: &SemanticModel, value: NodeId, assumed: &KeyAssumptions) -> bool {
    let (mut spelled, mut pending) = way_spelled_by(tree, model, &[value], assumed);
    let mut seen: HashSet<BindingId> = HashSet::new();
    while !spelled {
        let Some(binding) = pending.pop() else { break };
        if seen.insert(binding) {
            let (s, names) = model.reading_the_values_of(tree, binding, || way_spelled_to(tree, model, binding, assumed));
            spelled = s;
            pending.extend(names);
        }
    }
    spelled
}

/// `_way_spelled_to`.
fn way_spelled_to(tree: &JsTree, model: &SemanticModel, binding: BindingId, assumed: &KeyAssumptions) -> (bool, Vec<BindingId>) {
    let (_, values) = binding_unattributed_sources(tree, model, binding);
    way_spelled_by(tree, model, &values, assumed)
}

/// `_way_spelled_by`.
fn way_spelled_by(tree: &JsTree, model: &SemanticModel, values: &[NodeId], assumed: &KeyAssumptions) -> (bool, Vec<BindingId>) {
    let mut pending: Vec<Option<NodeId>> = values.iter().map(|v| Some(*v)).collect();
    let mut found: Vec<BindingId> = Vec::new();
    while let Some(item) = pending.pop() {
        let Some(node) = strip_parens(tree, item) else { continue };
        match tree.kind(node) {
            Js::MemberExpression { object, .. } => {
                if key_is(tree, node, &*SPECIES_KEYS, assumed) {
                    return (true, Vec::new());
                }
                if key_is(tree, node, PROTOTYPE_KEY, assumed) {
                    pending.push(*object);
                }
            }
            Js::CallExpression { callee, .. } => {
                if let Some(callee) = strip_parens(tree, *callee) {
                    if matches!(tree.kind(callee), Js::MemberExpression { .. }) && key_is(tree, callee, PROTOTYPE_READERS, assumed) {
                        return (true, Vec::new());
                    }
                }
            }
            Js::Identifier { .. } => {
                if let Some(binding) = model.resolve(tree, node) {
                    found.push(binding);
                }
            }
            _ => pending.extend(forwarded_operands(tree, node).unwrap_or_default()),
        }
    }
    (false, found)
}

/// `_Stores`: what the text does with a value where it reads it.
#[derive(Clone, Debug, Default)]
pub struct Stores {
    pub keys: IndexSet<Option<KeySpelling>>,
    pub beside: Names,
    pub names: Vec<BindingId>,
    pub parameters: Vec<BindingId>,
    pub assumed: Assumed,
}

/// `_keys_stored_on`.
fn keys_stored_on(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, node: NodeId, assumed: &KeyAssumptions) -> IndexSet<Option<KeySpelling>> {
    let mut out = IndexSet::new();
    for (stores, handed) in stores_reached_from(tree, model, aliases, node, assumed) {
        for key in stores.keys {
            if !handed || matches!(key, Some(KeySpelling::Text(_))) {
                out.insert(key);
            }
        }
    }
    out
}

/// `_spells_the_global_object`.
fn spells_the_global_object(tree: &JsTree, model: &SemanticModel, name: NodeId) -> bool {
    if !is_global_object_base(tree, Some(name)) {
        return false;
    }
    match model.resolve(tree, name) {
        None => true,
        Some(binding) => model.arena[binding].is_implicit_global(),
    }
}

/// `is_the_this_of_the_global_object` (a read path of `ReadKind.STANDING`).
pub fn is_the_this_of_the_global_object(tree: &JsTree, model: &SemanticModel, receiver: NodeId) -> bool {
    read_path_noted(ReadKind::Standing, None);
    let Some(function) = receiver_owner(tree, receiver) else { return true };
    let Some(parent) = tree.parent(function) else { return true };
    model.read_around(tree, parent);
    call_of(tree, function).is_some_and(|c| matches!(tree.kind(c), Js::CallExpression { .. }))
}

/// `_names_placed`.
fn names_placed(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, node: NodeId, assumed: &KeyAssumptions) -> Names {
    let mut out = Names::new();
    for (stores, _) in stores_reached_from(tree, model, aliases, node, assumed) {
        for key in stores.keys.iter().flatten() {
            if let KeySpelling::Text(t) = key {
                out.insert(t.clone());
            }
        }
        out.extend(stores.beside.iter().cloned());
    }
    out
}

/// `_stores_reached_from`.
fn stores_reached_from(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, node: NodeId, assumed: &KeyAssumptions) -> Vec<(Stores, bool)> {
    let mut out = Vec::new();
    let stores = stores_at(tree, model, node, assumed);
    let mut pending: Vec<(BindingId, bool)> =
        stores.names.iter().map(|n| (*n, false)).chain(stores.parameters.iter().map(|n| (*n, true))).collect();
    out.push((stores, false));
    let mut seen: HashSet<(BindingId, bool)> = HashSet::new();
    while let Some(item) = pending.pop() {
        if !seen.insert(item) {
            continue;
        }
        let (binding, handed) = item;
        let stores = answered(&aliases.stores_through, binding, |_| stores_through(tree, model, binding));
        assumed.take(stores.assumed.iter().map(|(k, v)| (*k, v.as_ref())));
        pending.extend(stores.names.iter().map(|n| (*n, handed)));
        pending.extend(stores.parameters.iter().map(|n| (*n, true)));
        out.push((stores, handed));
    }
    out
}

/// `_stores_through`.
fn stores_through(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Stores {
    let mut found: Vec<Stores> = Vec::new();
    let assumed = KeyAssumptions::default();
    model.reading_around_the_reads_of(tree, binding, &mut |read| found.push(stores_at(tree, model, read, &assumed)));
    let mut out = Stores::default();
    for stores in &found {
        out.keys.extend(stores.keys.iter().cloned());
    }
    for stores in &found {
        out.beside.extend(stores.beside.iter().cloned());
    }
    let mut names: IndexSet<BindingId> = IndexSet::new();
    let mut parameters: IndexSet<BindingId> = IndexSet::new();
    for stores in &found {
        names.extend(stores.names.iter().copied());
    }
    for stores in &found {
        parameters.extend(stores.parameters.iter().copied());
    }
    out.names = names.into_iter().collect();
    out.parameters = parameters.into_iter().collect();
    out.assumed = assumed.items();
    out
}

/// `_stores_at`.
fn stores_at(tree: &JsTree, model: &SemanticModel, node: NodeId, assumed: &KeyAssumptions) -> Stores {
    if let Some(written) = member_written_through(tree, node, assumed) {
        let mut keys = IndexSet::new();
        keys.insert(key_text_or_node(tree, written));
        return Stores { keys, ..Default::default() };
    }
    let Some(value) = forwarded_value(tree, node) else { return Stores::default() };
    if let Some(target) = rebinding_target(tree, value) {
        return Stores { names: names_receiving(tree, model, Some(target), assumed), ..Default::default() };
    }
    let Some(holder) = tree.parent(value) else { return Stores::default() };
    if matches!(tree.kind(holder), Js::WithStatement { .. }) {
        let mut keys = IndexSet::new();
        keys.insert(None);
        return Stores { keys, ..Default::default() };
    }
    let Some((callee, _, is_call)) = call_parts(tree, holder) else { return Stores::default() };
    if callee == Some(value) {
        return Stores::default();
    }
    let mut keys: IndexSet<Option<KeySpelling>> = IndexSet::new();
    if is_call {
        for store in stores_spelled_by(tree, holder, assumed) {
            if store.target == value {
                keys.extend(store.keys.iter().cloned());
            }
        }
    }
    let parameter = parameter_receiving(tree, model, holder, value);
    Stores { keys, beside: keys_beside(tree, model, holder, value), parameters: parameter.into_iter().collect(), ..Default::default() }
}

/// `_keys_beside`.
fn keys_beside(tree: &JsTree, model: &SemanticModel, call: NodeId, value: NodeId) -> Names {
    let mut out = Names::new();
    let Some((_, arguments, _)) = call_parts(tree, call) else { return out };
    for &argument in arguments {
        if argument == value {
            continue;
        }
        out.extend(keys_spelled_by(tree, Some(argument)));
        if let Some(named) = strip_parens(tree, Some(argument)) {
            if matches!(tree.kind(named), Js::Identifier { .. }) {
                if let Some(binding) = model.resolve(tree, named) {
                    out.extend(model.reading_the_values_of(tree, binding, || keys_of_its_value(tree, model, binding)));
                }
            }
        }
    }
    out
}

fn keys_of_its_value(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Vec<String> {
    keys_spelled_by(tree, model.declared_value(tree, Some(binding)))
}

/// `_member_written_through`.
fn member_written_through(tree: &JsTree, value: NodeId, assumed: &KeyAssumptions) -> Option<NodeId> {
    let mut cursor = value;
    while let Some(parent) = tree.parent(cursor) {
        match tree.kind(parent) {
            Js::MemberExpression { object, .. } => {
                if *object != Some(cursor) {
                    return None;
                }
                if is_member_write_target(tree, parent) {
                    return Some(parent);
                }
                if !key_is(tree, parent, &*SURFACE_KEYS, assumed) {
                    return None;
                }
            }
            kind if !is_value_forwarding(kind) => return None,
            _ => {}
        }
        cursor = parent;
    }
    None
}

/// `_names_receiving`.
fn names_receiving(tree: &JsTree, model: &SemanticModel, target: Option<NodeId>, assumed: &KeyAssumptions) -> Vec<BindingId> {
    let mut out = Vec::new();
    let mut target = strip_parens(tree, target);
    if let Some(Js::AssignmentPattern { left, .. }) = target.map(|t| tree.kind(t)) {
        target = *left;
    }
    let Some(target) = target else { return out };
    match tree.kind(target) {
        Js::ObjectPattern { properties, .. } => {
            for &prop in properties {
                if let Js::Property { value, .. } = tree.kind(prop) {
                    if key_is(tree, prop, &*SURFACE_KEYS, assumed) {
                        out.extend(names_receiving(tree, model, *value, assumed));
                    }
                }
            }
        }
        Js::Identifier { .. } => {
            if let Some(name) = model.declarator_store_binding(tree, target).or_else(|| model.resolve(tree, target)) {
                out.push(name);
            }
        }
        _ => {}
    }
    out
}

/// `_parameter_receiving`.
fn parameter_receiving(tree: &JsTree, model: &SemanticModel, call: NodeId, value: NodeId) -> Option<BindingId> {
    let (callee, arguments, is_call) = call_parts(tree, call)?;
    let mut function = strip_parens(tree, callee);
    if !is_function_node(tree, function) {
        function = if is_call { unambiguous_callee(tree, model, call) } else { None };
    }
    let function = function?;
    let mut position = 0;
    for &argument in arguments {
        if matches!(tree.kind(argument), Js::SpreadElement { .. }) {
            return None;
        }
        if argument == value {
            break;
        }
        position += 1;
    }
    model.reading_the_code_below(tree, function, || parameter_at(tree, model, function, position))
}

/// `_parameter_at`.
fn parameter_at(tree: &JsTree, model: &SemanticModel, function: NodeId, position: usize) -> Option<BindingId> {
    let params = tree.kind(function).function_params().unwrap_or(&[]);
    let parameter = params.get(position).copied()?;
    if matches!(tree.kind(parameter), Js::Identifier { .. }) {
        model.binding_of(tree, parameter)
    } else {
        None
    }
}

/// `_invokes_a_write`.
pub fn invokes_a_write(tree: &JsTree, member: NodeId) -> bool {
    is_invocation_target(tree, member) && key_may_be(tree, member, &*WRITING_METHODS)
}

/// `_names_a_member_property`.
pub fn names_a_member_property(tree: &JsTree, node: NodeId) -> bool {
    let Some(parent) = tree.parent(node) else { return false };
    match tree.kind(parent) {
        Js::MemberExpression { property, computed, .. } => *property == Some(node) && !*computed,
        _ => false,
    }
}

/// `_write_target`.
pub fn write_target(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    match tree.kind(node) {
        Js::AssignmentExpression { left, .. } => *left,
        Js::UpdateExpression { argument, .. } => *argument,
        Js::UnaryExpression { operator, operand, .. } if operator == "delete" => *operand,
        Js::ForInStatement { left, .. } | Js::ForOfStatement { left, .. } => *left,
        _ => None,
    }
}

/// `_forwarded_value`.
pub fn forwarded_value(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let mut cursor = node;
    loop {
        let parent = tree.parent(cursor)?;
        let kind = tree.kind(parent);
        if matches!(kind, Js::MemberExpression { object, .. } if *object == Some(cursor)) {
            if !reaches_intrinsic_surface(tree, parent) {
                return None;
            }
            cursor = parent;
            continue;
        }
        if conditional_test(tree, parent) == Some(Some(cursor)) {
            return Some(cursor);
        }
        if is_value_forwarding(kind) {
            cursor = parent;
            continue;
        }
        return Some(cursor);
    }
}

/// `_reaches_intrinsic_surface`.
pub fn reaches_intrinsic_surface(tree: &JsTree, member: NodeId) -> bool {
    key_may_be(tree, member, &*SURFACE_KEYS)
}

/// `_names_bound_to`.
fn names_bound_to(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, target: Option<NodeId>) -> Names {
    let Some(target) = target else { return Names::new() };
    let Some(name) = identifier_name(tree, target) else { return Names::new() };
    match model.declarator_store_binding(tree, target).or_else(|| model.resolve(tree, target)) {
        None => single(name),
        Some(binding) => aliases.names_of(binding),
    }
}

/// `_callee_is_write_free` (a read path of `ReadKind.CALLEE` on `func`).
fn callee_is_write_free(tree: &JsTree, model: &SemanticModel, aliases: &IntrinsicAliases, func: Option<NodeId>, depth: usize) -> bool {
    read_path_noted(ReadKind::Callee, func.map(Subject::Node));
    let Some(func) = func else { return false };
    if depth > CALLEE_DEPTH_LIMIT {
        return false;
    }
    answered(&aliases.write_free, (func, depth), |notes| parameters_stay_unwritten(tree, model, aliases, func, depth, notes))
}

/// `_parameters_stay_unwritten`.
fn parameters_stay_unwritten(
    tree: &JsTree,
    model: &SemanticModel,
    aliases: &IntrinsicAliases,
    func: NodeId,
    depth: usize,
    notes: &Notes<JsModel>,
) -> bool {
    notes.borrow_mut().read(Subject::Node(func), ReadKind::Callee);
    let Some(scope) = model.parameter_scope(tree, func) else { return false };
    if !matches!(tree.kind(func), Js::ArrowFunctionExpression { .. }) {
        if let Some(&binding) = model.arena[scope].bindings.get("arguments") {
            if !model.references(tree, binding, None).is_empty() || model.reflection_can_reach(tree, binding) {
                return false;
            }
        }
    }
    let params = tree.kind(func).function_params().unwrap_or(&[]);
    let param_names: Vec<String> = params.iter().filter_map(|p| identifier_name(tree, *p).map(str::to_string)).collect();
    if param_names.len() != params.len() {
        return false;
    }
    let params: HashSet<String> = param_names.into_iter().collect();
    if params.is_empty() {
        return true;
    }
    let Some(body) = tree.kind(func).function_body() else { return false };
    for node in tree.walk(body) {
        for member in written_members(tree, write_target(tree, node)) {
            for base in member_chain_roots(tree, Some(member)) {
                if identifier_name(tree, base).is_some_and(|n| params.contains(n)) {
                    return false;
                }
            }
        }
        if let Some(name) = identifier_name(tree, node) {
            if params.contains(name) && !names_a_member_property(tree, node) && reference_role(tree, node) == Role::Read {
                let found = aliases.names_denoted_by(tree, model, node);
                if value_escapes(tree, model, aliases, node, &found, depth) {
                    return false;
                }
            }
        }
    }
    true
}

/// `unambiguous_callee`.
pub fn unambiguous_callee(tree: &JsTree, model: &SemanticModel, call: NodeId) -> Option<NodeId> {
    let Js::CallExpression { callee, .. } = tree.kind(call) else { return None };
    let callee = (*callee)?;
    match tree.kind(callee) {
        Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => Some(callee),
        Js::Identifier { .. } => unambiguous_function(tree, model, model.resolve(tree, callee)),
        _ => None,
    }
}

/// `unambiguous_function` (a read path of `ReadKind.VALUES` on `binding`).
pub fn unambiguous_function(tree: &JsTree, model: &SemanticModel, binding: Option<BindingId>) -> Option<NodeId> {
    read_path_noted(ReadKind::Values, binding.map(Subject::Binding));
    let value = model.singular_value(tree, binding);
    value.filter(|v| tree.kind(*v).is_function())
}

// ------------------------------------------------------------------------------------------------
// _IntrinsicAliases
// ------------------------------------------------------------------------------------------------

/// `_IntrinsicAliases`: resolves the identifier at the root of a write target to every name it
/// may denote. The model is not held (see the module notes).
pub struct IntrinsicAliases {
    pub records: BindingRecords,
    /// `write_free`.
    pub write_free: RefCell<NotedAnswers<(NodeId, usize), bool, JsModel>>,
    /// `stores_through`.
    pub stores_through: RefCell<NotedAnswers<BindingId, Stores, JsModel>>,
}

impl IntrinsicAliases {
    pub fn new(records: BindingRecords) -> IntrinsicAliases {
        IntrinsicAliases { records, write_free: RefCell::new(NotedAnswers::new()), stores_through: RefCell::new(NotedAnswers::new()) }
    }

    /// `names_denoted_by`.
    pub fn names_denoted_by(&self, tree: &JsTree, model: &SemanticModel, node: NodeId) -> Names {
        let name = identifier_name(tree, node).unwrap_or_default();
        if PURE_ROOTS.contains(name) {
            return single(name);
        }
        match model.resolve(tree, node) {
            None => single(name),
            Some(binding) => self.names_of(binding),
        }
    }

    /// `names_of`.
    pub fn names_of(&self, binding: BindingId) -> Names {
        self.records.names_of(binding)
    }

    /// `names_at`.
    pub fn names_at(&self, tree: &JsTree, model: &SemanticModel, node: Option<NodeId>, assumptions: &KeyAssumptions) -> Names {
        let mut out = Names::new();
        for leaf in denoting_leaves(tree, node, None) {
            if matches!(tree.kind(leaf), Js::Identifier { .. }) {
                out.extend(self.names_denoted_by(tree, model, leaf));
            } else {
                out.extend(owners_spelled_at(tree, leaf, assumptions));
            }
        }
        out
    }
}

// ------------------------------------------------------------------------------------------------
// Values and their sources
// ------------------------------------------------------------------------------------------------

/// `unattributed_sources`.
pub fn unattributed_sources(tree: &JsTree, model: &SemanticModel, value: NodeId) -> (bool, Vec<Source>) {
    let Some(node) = strip_parens(tree, Some(value)) else { return (false, Vec::new()) };
    let sources: Vec<Option<NodeId>> = match tree.kind(node) {
        Js::Identifier { .. } => {
            return (false, model.resolve(tree, node).map(Source::Binding).into_iter().collect());
        }
        Js::MemberExpression { object, .. } => {
            if key_may_be(tree, node, &*BUILTIN_MEMBERS) {
                return (true, Vec::new());
            }
            if key_may_be(tree, node, PROTOTYPE_KEY) {
                if let Some(object) = object {
                    return (false, vec![Source::Node(*object)]);
                }
            }
            return (false, Vec::new());
        }
        Js::CallExpression { callee, .. } => {
            let callee = strip_parens(tree, *callee);
            let reads_a_prototype = is_member(tree, callee) && key_may_be(tree, callee.unwrap(), PROTOTYPE_READERS);
            return (reads_a_prototype, Vec::new());
        }
        Js::LogicalExpression { left, right, .. } => vec![*left, *right],
        Js::ConditionalExpression { consequent, alternate, .. } => vec![*consequent, *alternate],
        Js::SequenceExpression { expressions } => expressions.last().map(|e| vec![Some(*e)]).unwrap_or_default(),
        Js::AssignmentExpression { left, operator, right } => {
            if operator == "=" {
                vec![*right]
            } else if is_logical_assignment_operator(operator) {
                vec![*left, *right]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    };
    (false, sources.into_iter().flatten().map(Source::Node).collect())
}

enum Pending {
    Item(Source),
    Below(NodeId, usize),
}

/// `value_sources`: the bindings `values` may take a value from, or `None` where one of them is
/// unattributed by itself.
pub fn value_sources(
    tree: &JsTree,
    model: &SemanticModel,
    values: &[NodeId],
    mut known: Option<&mut HashMap<NodeId, Option<Vec<BindingId>>>>,
) -> Option<Vec<BindingId>> {
    let mut found: Vec<BindingId> = Vec::new();
    let mut pending: Vec<Pending> = values.iter().map(|v| Pending::Item(Source::Node(*v))).collect();
    while let Some(item) = pending.pop() {
        let item = match item {
            Pending::Below(assignment, start) => {
                if let Some(known) = known.as_deref_mut() {
                    known.insert(assignment, Some(found[start..].to_vec()));
                }
                continue;
            }
            Pending::Item(Source::Binding(binding)) => {
                found.push(binding);
                continue;
            }
            Pending::Item(Source::Node(n)) => n,
        };
        let node = strip_parens(tree, Some(item));
        if let (Some(known), Some(node)) = (known.as_deref_mut(), node) {
            if matches!(tree.kind(node), Js::AssignmentExpression { .. }) {
                if let Some(below) = known.get(&node) {
                    match below {
                        None => {
                            unattributed_below(&pending, known);
                            return None;
                        }
                        Some(below) => {
                            found.extend(below.iter().copied());
                            continue;
                        }
                    }
                }
                pending.push(Pending::Below(node, found.len()));
            }
        }
        let (leaf, sources) = unattributed_sources(tree, model, item);
        if leaf {
            if let Some(known) = known.as_deref_mut() {
                unattributed_below(&pending, known);
            }
            return None;
        }
        pending.extend(sources.into_iter().map(Pending::Item));
    }
    let unique: IndexSet<BindingId> = found.into_iter().collect();
    Some(unique.into_iter().collect())
}

/// `_unattributed_below`.
fn unattributed_below(pending: &[Pending], known: &mut HashMap<NodeId, Option<Vec<BindingId>>>) {
    for item in pending {
        if let Pending::Below(assignment, _) = item {
            known.insert(*assignment, None);
        }
    }
}

/// `binding_unattributed_sources`.
pub fn binding_unattributed_sources(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> (bool, Vec<NodeId>) {
    let held = &model.arena[binding];
    let mut sources = Vec::new();
    for &declaration in &held.declarations {
        let parent = tree.parent(declaration);
        match parent.map(|p| tree.kind(p)) {
            Some(Js::VariableDeclarator { id, init }) if *id == Some(declaration) => {
                if let Some(init) = init {
                    if !model.stores_elsewhere(tree, declaration) {
                        sources.push(*init);
                    }
                }
            }
            _ => {
                if destructured_under_a_builtin_key(tree, declaration) {
                    return (true, Vec::new());
                }
            }
        }
    }
    for &reference in held.writes.iter().chain(held.indefinite_writes.iter()) {
        let parent = enclosing_operator(tree, reference);
        match parent.map(|p| tree.kind(p)) {
            Some(Js::AssignmentExpression { left, right, .. }) if strip_parens(tree, *left) == Some(reference) => {
                if let Some(right) = right {
                    sources.push(*right);
                }
            }
            Some(Js::VariableDeclarator { id, init }) if *id == Some(reference) => {
                if let Some(init) = init {
                    sources.push(*init);
                }
            }
            _ => {
                if destructured_under_a_builtin_key(tree, reference) {
                    return (true, Vec::new());
                }
            }
        }
    }
    (false, sources)
}

/// `binding_value_leaves`.
pub fn binding_value_leaves(
    tree: &JsTree,
    model: &SemanticModel,
    binding: BindingId,
    mut known: Option<&mut HashMap<NodeId, Vec<NodeId>>>,
) -> Vec<NodeId> {
    let held = &model.arena[binding];
    let mut out = Vec::new();
    for &declaration in &held.declarations {
        let initializer = match tree.parent(declaration).map(|p| tree.kind(p)) {
            Some(Js::VariableDeclarator { init, .. }) | Some(Js::ForStatement { init, .. }) => *init,
            _ => None,
        };
        if initializer.is_some() && !model.stores_elsewhere(tree, declaration) {
            out.extend(denoting_leaves(tree, initializer, known.as_deref_mut()));
        }
    }
    for &reference in held.writes.iter().chain(held.indefinite_writes.iter()) {
        let parent = enclosing_operator(tree, reference);
        match parent.map(|p| tree.kind(p)) {
            Some(Js::AssignmentExpression { left, right, .. }) if strip_parens(tree, *left) == Some(reference) => {
                out.extend(denoting_leaves(tree, *right, known.as_deref_mut()));
            }
            Some(Js::VariableDeclarator { id, init }) if *id == Some(reference) => {
                if init.is_some() {
                    out.extend(denoting_leaves(tree, *init, known.as_deref_mut()));
                }
            }
            _ => {}
        }
    }
    out
}

enum Walk {
    Node(Option<NodeId>),
    Below(NodeId, usize),
}

/// `denoting_leaves`: every node whose value `node` may evaluate to.
pub fn denoting_leaves(tree: &JsTree, node: Option<NodeId>, mut known: Option<&mut HashMap<NodeId, Vec<NodeId>>>) -> Vec<NodeId> {
    let mut leaves: Vec<NodeId> = Vec::new();
    let mut pending = vec![Walk::Node(node)];
    while let Some(item) = pending.pop() {
        let item = match item {
            Walk::Below(assignment, start) => {
                if let Some(known) = known.as_deref_mut() {
                    known.insert(assignment, leaves[start..].to_vec());
                }
                continue;
            }
            Walk::Node(n) => n,
        };
        let Some(cursor) = strip_parens(tree, item) else { continue };
        match tree.kind(cursor) {
            Js::MemberExpression { .. } => {
                if let Some(foot) = member_chain_foot(tree, cursor) {
                    leaves.push(foot);
                }
                continue;
            }
            Js::AssignmentExpression { right, .. } if known.is_some() => {
                let found = known.as_deref().and_then(|k| k.get(&cursor)).cloned();
                match found {
                    Some(found) => leaves.extend(found),
                    None => {
                        pending.push(Walk::Below(cursor, leaves.len()));
                        pending.push(Walk::Node(*right));
                    }
                }
                continue;
            }
            _ => {}
        }
        match forwarded_operands(tree, cursor) {
            Some(operands) => pending.extend(operands.into_iter().rev().map(Walk::Node)),
            None => leaves.push(cursor),
        }
    }
    leaves
}

/// `literal_owner`.
pub fn literal_owner(tree: &JsTree, node: Option<NodeId>) -> Option<&'static str> {
    let node = strip_parens(tree, node)?;
    match tree.kind(node) {
        Js::ArrayExpression { .. } => Some("Array"),
        Js::ObjectExpression { properties, .. } => {
            let plain = properties
                .iter()
                .all(|p| matches!(tree.kind(*p), Js::Property { .. }) && !key_may_be(tree, *p, &*SPECIES_KEYS));
            if plain {
                Some("Object")
            } else {
                None
            }
        }
        Js::FunctionExpression { is_async, generator, .. } => {
            if *is_async || *generator {
                None
            } else {
                Some("Function")
            }
        }
        Js::ArrowFunctionExpression { is_async, .. } => {
            if *is_async {
                None
            } else {
                Some("Function")
            }
        }
        Js::StringLiteral { .. } | Js::TemplateLiteral { .. } => Some("String"),
        Js::NumericLiteral { .. } => Some("Number"),
        Js::BigIntLiteral { .. } => Some("BigInt"),
        Js::BooleanLiteral { .. } => Some("Boolean"),
        Js::RegExpLiteral { .. } => Some("RegExp"),
        _ => None,
    }
}

/// `_literal_owners`.
pub fn literal_owners(tree: &JsTree, node: Option<NodeId>) -> Names {
    let mut owners = Names::new();
    let mut pending = vec![node];
    while let Some(item) = pending.pop() {
        let Some(cursor) = strip_parens(tree, item) else { continue };
        if computes_its_value(tree, cursor) {
            continue;
        }
        if let Some(operands) = forwarded_operands(tree, cursor) {
            pending.extend(operands);
        } else if let Some(owner) = literal_owner(tree, Some(cursor)) {
            owners.insert(owner.to_string());
        }
    }
    owners
}

/// `_computes_its_value`.
fn computes_its_value(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::AssignmentExpression { operator, .. } => operator != "=" && !is_logical_assignment_operator(operator),
        _ => false,
    }
}

/// `spelled_owners`.
pub fn spelled_owners(tree: &JsTree, node: NodeId, assumptions: &KeyAssumptions) -> Names {
    match tree.kind(node) {
        Js::MemberExpression { object, .. } => {
            if !key_may_be(tree, node, &*SPECIES_KEYS) {
                return Names::new();
            }
            let owners = literal_owners(tree, *object);
            if owners.is_empty() || reference_role(tree, node) != Role::Read {
                return Names::new();
            }
            if key_is(tree, node, &*SPECIES_KEYS, assumptions) {
                owners
            } else {
                Names::new()
            }
        }
        Js::CallExpression { callee, arguments, .. } => {
            if arguments.len() != 1 || matches!(tree.kind(arguments[0]), Js::SpreadElement { .. }) {
                return Names::new();
            }
            let Some(callee) = strip_parens(tree, *callee) else { return Names::new() };
            if !matches!(tree.kind(callee), Js::MemberExpression { .. }) || !key_may_be(tree, callee, PROTOTYPE_READERS) {
                return Names::new();
            }
            let owners = literal_owners(tree, Some(arguments[0]));
            if owners.is_empty() {
                return Names::new();
            }
            if key_is(tree, callee, PROTOTYPE_READERS, assumptions) {
                owners
            } else {
                Names::new()
            }
        }
        _ => Names::new(),
    }
}

/// `owners_spelled_at`.
pub fn owners_spelled_at(tree: &JsTree, leaf: NodeId, assumptions: &KeyAssumptions) -> Names {
    if matches!(tree.kind(leaf), Js::CallExpression { .. }) {
        return spelled_owners(tree, leaf, assumptions);
    }
    match enclosing_member_access(tree, leaf) {
        Some(access) => spelled_owners(tree, access, assumptions),
        None => Names::new(),
    }
}

/// `_denoted_roots`.
pub fn denoted_roots(tree: &JsTree, node: Option<NodeId>, known: Option<&mut HashMap<NodeId, Vec<NodeId>>>) -> Vec<NodeId> {
    denoting_leaves(tree, node, known).into_iter().filter(|l| matches!(tree.kind(*l), Js::Identifier { .. })).collect()
}

/// `_member_chain_foot`.
pub fn member_chain_foot(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        let Js::MemberExpression { object, .. } = tree.kind(c) else { break };
        cursor = strip_parens(tree, *object);
    }
    cursor
}

/// `_innermost_member`.
pub fn innermost_member(tree: &JsTree, node: NodeId) -> NodeId {
    let mut cursor = node;
    loop {
        let inner = strip_parens(tree, member_object(tree, cursor));
        match inner {
            Some(inner) if matches!(tree.kind(inner), Js::MemberExpression { .. }) => cursor = inner,
            _ => return cursor,
        }
    }
}

/// `_member_chain_roots`.
pub fn member_chain_roots(tree: &JsTree, node: Option<NodeId>) -> Vec<NodeId> {
    match strip_parens(tree, node) {
        Some(cursor) if matches!(tree.kind(cursor), Js::MemberExpression { .. }) => denoted_roots(tree, member_chain_foot(tree, cursor), None),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests;
