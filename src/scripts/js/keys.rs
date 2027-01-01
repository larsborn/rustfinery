//! A port of `refinery.lib.scripts.js.keys`: how the analyses read a property key, and what a
//! call that may install an accessor installs.
//!
//! A key is read as [`static_string`] reads an expression, and a number, boolean or `null` key as
//! the text it converts to. A reader asks its text ([`key_text`]), whether it may be one of a set
//! of names ([`key_may_be`]), or whether it certainly is one of them ([`key_is`]), where a key
//! without a text is none of them and is recorded as such in the [`KeyAssumptions`] of the model
//! asking. [`code_key`] asks which of the names a key is for a reader of code that may be built or
//! run; such an assumption is checked, and a key that later reads one of the names is revealed
//! ([`KeyReveals`]).
//!
//! Port notes:
//! - A node is a [`NodeId`]; every function that reads nodes takes the tree first.
//! - `frozenset[str]` of names is [`Names`] (a `BTreeSet`); where the reference takes `min` or
//!   `sorted` of names, the order is the code point order of Python ([`pystr::compare`]).
//! - [`KeyAssumptions`] keeps its records behind `RefCell`s, so that a model can hand out its
//!   record by shared reference to every reader, as the reference does. The three unrecorded
//!   records `SETTLED_TREE`, `NO_IS_STRICTER` and `UNHELD` are per-thread singletons
//!   ([`settled_tree`], [`no_is_stricter`], [`unheld`]).
//! - The callbacks the reference stores (`TextMatters`, `CalleeNames`) are `Rc<dyn Fn>` that are
//!   handed the tree.
//! - `code_texts` and `_spelled_whole` recurse through conditionals and logical operators like the
//!   reference but count no frames (they read the tree through `&JsTree`, as `static_string` of the
//!   front end does); the frame calibration of the deobfuscator has to take them into account.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::{IndexMap, IndexSet};

use super::model::{
    primitive_literal_text, static_concatenation, static_string, strip_parens, Js, JsTree, ACCESSOR_INSTALL_METHODS,
    RECEIVER_INSTALL_METHODS,
};
use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;

/// `frozenset[str]`: a set of names or texts.
pub type Names = BTreeSet<String>;

/// A [`Names`] holding `items`.
pub fn names(items: &[&str]) -> Names {
    items.iter().map(|s| s.to_string()).collect()
}

/// A set of names a reader looks for: `frozenset[str]` in whatever form the caller holds it.
pub trait NameSet {
    fn has(&self, name: &str) -> bool;
    fn to_names(&self) -> Names;
}

impl NameSet for BTreeSet<String> {
    fn has(&self, name: &str) -> bool {
        self.contains(name)
    }
    fn to_names(&self) -> Names {
        self.clone()
    }
}

impl<S: std::hash::BuildHasher> NameSet for std::collections::HashSet<String, S> {
    fn has(&self, name: &str) -> bool {
        self.contains(name)
    }
    fn to_names(&self) -> Names {
        self.iter().cloned().collect()
    }
}

impl NameSet for [&str] {
    fn has(&self, name: &str) -> bool {
        self.contains(&name)
    }
    fn to_names(&self) -> Names {
        names(self)
    }
}

impl<const N: usize> NameSet for [&str; N] {
    fn has(&self, name: &str) -> bool {
        self.contains(&name)
    }
    fn to_names(&self) -> Names {
        names(self)
    }
}

impl<T: NameSet> NameSet for LazyLock<T> {
    fn has(&self, name: &str) -> bool {
        (**self).has(name)
    }
    fn to_names(&self) -> Names {
        (**self).to_names()
    }
}

/// The least of `names` in the order of Python strings (`min`).
pub fn least_name(names: &Names) -> Option<String> {
    names.iter().min_by(|a, b| pystr::compare(a, b)).cloned()
}

/// `names` sorted as Python sorts strings (`sorted`).
pub fn sorted_names<'a>(names: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = names.into_iter().cloned().collect();
    out.sort_by(|a, b| pystr::compare(a, b));
    out
}

/// `STRINGS_READ_ANYWHERE`: the names whose readers look at every string a program spells.
pub const STRINGS_READ_ANYWHERE: &[&str] = &["caller", "constructor"];

/// `ACCESSOR_INSTALL_METHODS` of the model as [`Names`].
pub static ACCESSOR_INSTALL_NAMES: LazyLock<Names> = LazyLock::new(|| names(ACCESSOR_INSTALL_METHODS));

/// `_STORING_METHODS`.
pub static STORING_METHODS: LazyLock<Names> = LazyLock::new(|| {
    let mut out = names(ACCESSOR_INSTALL_METHODS);
    out.insert("assign".into());
    out.insert("set".into());
    out
});

fn is_receiver_install(method: &str) -> bool {
    RECEIVER_INSTALL_METHODS.contains(&method)
}

/// `_PRIMITIVE_FORMS`: the expressions that evaluate to a primitive whatever their operands are.
pub fn is_primitive_form(kind: &Js) -> bool {
    matches!(
        kind,
        Js::BigIntLiteral { .. }
            | Js::BinaryExpression { .. }
            | Js::BooleanLiteral { .. }
            | Js::NullLiteral {}
            | Js::NumericLiteral { .. }
            | Js::StringLiteral { .. }
            | Js::TemplateLiteral { .. }
            | Js::UnaryExpression { .. }
            | Js::UpdateExpression { .. }
    )
}

/// `_UNCALLABLE_FORMS`: the expressions that evaluate to a value no call can run.
pub fn is_uncallable_form(kind: &Js) -> bool {
    is_primitive_form(kind) || matches!(kind, Js::ArrayExpression { .. } | Js::ObjectExpression { .. } | Js::RegExpLiteral { .. })
}

/// `evaluates_to_a_primitive`.
pub fn evaluates_to_a_primitive(tree: &JsTree, node: Option<NodeId>) -> bool {
    strip_parens(tree, node).is_some_and(|n| is_primitive_form(tree.kind(n)))
}

/// `expression_key`: the property key the expression certainly converts to.
pub fn expression_key(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    static_string(tree, node).or_else(|| primitive_literal_text(tree, node))
}

/// `_key_of`: the key expression of a keyed node (`Keyed`): the property of a member access, the
/// key of a property, method or field. `None` for any other node.
pub fn key_of(tree: &JsTree, owner: NodeId) -> Option<NodeId> {
    match tree.kind(owner) {
        Js::MemberExpression { property, .. } => *property,
        Js::Property { key, .. } | Js::MethodDefinition { key, .. } | Js::PropertyDefinition { key, .. } => *key,
        _ => None,
    }
}

/// Whether `owner` is one of the nodes that name a property by a key (`Keyed`).
pub fn is_keyed(kind: &Js) -> bool {
    matches!(
        kind,
        Js::MemberExpression { .. } | Js::Property { .. } | Js::MethodDefinition { .. } | Js::PropertyDefinition { .. }
    )
}

fn computed(tree: &JsTree, owner: NodeId) -> bool {
    match tree.kind(owner) {
        Js::MemberExpression { computed, .. }
        | Js::Property { computed, .. }
        | Js::MethodDefinition { computed, .. }
        | Js::PropertyDefinition { computed, .. } => *computed,
        _ => false,
    }
}

/// `key_text`: the key `owner` certainly names.
pub fn key_text(tree: &JsTree, owner: NodeId) -> Option<String> {
    let key = key_of(tree, owner);
    if !computed(tree, owner) {
        if let Some(Js::Identifier { name, .. }) = key.map(|k| tree.kind(k)) {
            return Some(name.clone());
        }
    }
    expression_key(tree, key)
}

/// A key as its text, or as the expression computing it (`str | Node`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KeySpelling {
    Text(String),
    Node(NodeId),
}

/// `key_text_or_node`: the key as its text, or as the expression computing it where it has none;
/// `None` where `owner` has no key expression.
pub fn key_text_or_node(tree: &JsTree, owner: NodeId) -> Option<KeySpelling> {
    match key_text(tree, owner) {
        Some(text) => Some(KeySpelling::Text(text)),
        None => key_of(tree, owner).map(KeySpelling::Node),
    }
}

/// `keys_spelled_by`.
pub fn keys_spelled_by(tree: &JsTree, value: Option<NodeId>) -> Vec<String> {
    let value = strip_parens(tree, value);
    if let Some(Js::ObjectExpression { properties, .. }) = value.map(|v| tree.kind(v)) {
        return properties
            .iter()
            .filter(|p| matches!(tree.kind(**p), Js::Property { .. }))
            .filter_map(|p| key_text(tree, *p))
            .collect();
    }
    static_string(tree, value).into_iter().collect()
}

/// `key_may_be`: a key without a text may be any.
pub fn key_may_be(tree: &JsTree, owner: NodeId, names: &(impl NameSet + ?Sized)) -> bool {
    match key_text(tree, owner) {
        None => true,
        Some(text) => names.has(&text),
    }
}

/// `KeyPlace`: the offset of a key expression with the class name of that expression.
pub type KeyPlace = (i64, String);

/// `key_place`.
pub fn key_place(tree: &JsTree, key: NodeId) -> Option<KeyPlace> {
    let offset = tree.offset(key);
    if offset < 0 {
        return None;
    }
    Some((offset, tree.name(key).to_string()))
}

/// `text_place`.
pub fn text_place(tree: &JsTree, argument: NodeId) -> Option<KeyPlace> {
    let offset = tree.offset(argument);
    if offset < 0 {
        return None;
    }
    Some((offset, format!("text {}", tree.name(argument))))
}

/// `KnownKeys`: what the rounds of a deobfuscation call before the one in progress revealed.
/// Compared by identity: hold it as `Rc<KnownKeys>` and compare with `Rc::ptr_eq`.
#[derive(Debug, Default)]
pub struct KnownKeys {
    pub places: IndexMap<KeyPlace, Names>,
}

impl KnownKeys {
    pub fn new(places: IndexMap<KeyPlace, Names>) -> KnownKeys {
        KnownKeys { places }
    }

    /// `names_at`.
    pub fn names_at(&self, tree: &JsTree, key: NodeId) -> Names {
        match key_place(tree, key) {
            None => Names::new(),
            Some(place) => self.places.get(&place).cloned().unwrap_or_default(),
        }
    }

    /// `texts_at`.
    pub fn texts_at(&self, tree: &JsTree, argument: NodeId) -> Names {
        match text_place(tree, argument) {
            None => Names::new(),
            Some(place) => self.places.get(&place).cloned().unwrap_or_default(),
        }
    }
}

thread_local! {
    static NO_KNOWN_KEYS: Rc<KnownKeys> = Rc::new(KnownKeys::default());
    static SETTLED_TREE: Rc<KeyAssumptions> = Rc::new(KeyAssumptions::unrecorded(no_known_keys()));
    static NO_IS_STRICTER: Rc<KeyAssumptions> = Rc::new(KeyAssumptions::unrecorded(no_known_keys()));
    static UNHELD: Rc<KeyAssumptions> = Rc::new(KeyAssumptions::unrecorded(no_known_keys()));
}

/// `NO_KNOWN_KEYS`: the one record of the first round of a call, and of every model built outside
/// one.
pub fn no_known_keys() -> Rc<KnownKeys> {
    NO_KNOWN_KEYS.with(Rc::clone)
}

/// Whether `known` is `NO_KNOWN_KEYS` (identity).
pub fn is_no_known_keys(known: &Rc<KnownKeys>) -> bool {
    NO_KNOWN_KEYS.with(|none| Rc::ptr_eq(none, known))
}

/// `ArgumentTexts`: the texts the argument of a call that runs code may give.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArgumentTexts {
    pub spelled: Vec<String>,
    pub held: Vec<String>,
}

impl ArgumentTexts {
    pub fn new(spelled: Vec<String>) -> ArgumentTexts {
        ArgumentTexts { spelled, held: Vec::new() }
    }
}

/// `TextMatters`.
pub type TextMatters = Rc<dyn Fn(&JsTree, usize, &ArgumentTexts) -> Names>;

/// `CalleeNames`.
pub type CalleeNames = Rc<dyn Fn(&JsTree, NodeId) -> Names>;

/// `spelled_texts`.
pub fn spelled_texts(tree: &JsTree, argument: NodeId) -> ArgumentTexts {
    ArgumentTexts::new(code_texts(tree, Some(argument), &unheld()))
}

/// The record of the names declared where arguments were read as no text, shared by identity.
pub type Declared = Rc<RefCell<BTreeSet<String>>>;

/// `KeyReveals`.
pub struct KeyReveals {
    pub known: Rc<KnownKeys>,
    pub declared: Declared,
    revealed: IndexMap<KeyPlace, Names>,
}

impl KeyReveals {
    pub fn new(known: Rc<KnownKeys>) -> KeyReveals {
        KeyReveals { known, declared: Rc::new(RefCell::new(BTreeSet::new())), revealed: IndexMap::new() }
    }

    /// `take`.
    pub fn take(&mut self, revealed: &IndexMap<KeyPlace, Names>) {
        for (place, names) in revealed {
            self.revealed.entry(place.clone()).or_default().extend(names.iter().cloned());
        }
    }

    /// `saved`.
    pub fn saved(&self) -> IndexMap<KeyPlace, Names> {
        self.revealed.clone()
    }

    /// `restore`.
    pub fn restore(&mut self, saved: &IndexMap<KeyPlace, Names>) {
        self.revealed = saved.clone();
    }

    /// The property `revealed`.
    pub fn revealed(&self) -> bool {
        let known = &self.known.places;
        self.revealed.iter().any(|(place, names)| match known.get(place) {
            None => !names.is_empty(),
            Some(held) => !names.is_subset(held),
        })
    }

    /// `learned`.
    pub fn learned(&self) -> Option<Rc<KnownKeys>> {
        if !self.revealed() {
            return None;
        }
        let mut places = self.known.places.clone();
        for (place, names) in &self.revealed {
            places.entry(place.clone()).or_default().extend(names.iter().cloned());
        }
        Some(Rc::new(KnownKeys::new(places)))
    }
}

impl Default for KeyReveals {
    fn default() -> Self {
        KeyReveals::new(no_known_keys())
    }
}

type Checks = IndexMap<Option<NodeId>, (NodeId, Names)>;
type TextChecks = IndexMap<(NodeId, usize), TextMatters>;
type CalleeChecks = IndexMap<(NodeId, bool), (Names, CalleeNames)>;

/// `KeyAssumptions`: the keys the answers of one model assumed are none of the names their
/// readers looked for. The subclass `_Unrecorded` is the flag `recorded == false`.
pub struct KeyAssumptions {
    names: RefCell<IndexMap<NodeId, Option<Names>>>,
    checked: RefCell<IndexMap<NodeId, Checks>>,
    texts: RefCell<IndexMap<NodeId, TextChecks>>,
    callees: RefCell<IndexMap<NodeId, CalleeChecks>>,
    waiting: RefCell<IndexSet<NodeId>>,
    revealed: RefCell<IndexMap<KeyPlace, Names>>,
    /// The attribute `declared`, in a slot of its own that `beside` shares: a reader holding the
    /// record (`SemanticModel._text_matters` holds the model's) sees what a later `share` puts there.
    declared: Rc<RefCell<Declared>>,
    pub known: Rc<KnownKeys>,
    recorded: bool,
}

impl Default for KeyAssumptions {
    fn default() -> Self {
        KeyAssumptions::new(no_known_keys())
    }
}

impl KeyAssumptions {
    fn make(known: Rc<KnownKeys>, recorded: bool) -> KeyAssumptions {
        KeyAssumptions {
            names: RefCell::new(IndexMap::new()),
            checked: RefCell::new(IndexMap::new()),
            texts: RefCell::new(IndexMap::new()),
            callees: RefCell::new(IndexMap::new()),
            waiting: RefCell::new(IndexSet::new()),
            revealed: RefCell::new(IndexMap::new()),
            declared: Rc::new(RefCell::new(Rc::new(RefCell::new(BTreeSet::new())))),
            known,
            recorded,
        }
    }

    pub fn new(known: Rc<KnownKeys>) -> KeyAssumptions {
        KeyAssumptions::make(known, true)
    }

    /// `_Unrecorded(known)`: the assumptions of an answer no fold can make stale.
    pub fn unrecorded(known: Rc<KnownKeys>) -> KeyAssumptions {
        KeyAssumptions::make(known, false)
    }

    /// An unrecorded record with the known keys of this one whose `declared` is always the one
    /// this record holds, also after a `share`: stands for this record where a closure reads its
    /// `declared` later (an addition; the reference holds the record itself).
    pub fn beside(&self) -> KeyAssumptions {
        KeyAssumptions { declared: self.declared.clone(), ..KeyAssumptions::make(self.known.clone(), false) }
    }

    /// Whether this is a recording record (not an `_Unrecorded`).
    pub fn is_recorded(&self) -> bool {
        self.recorded
    }

    /// The attribute `declared`.
    pub fn declared(&self) -> Declared {
        self.declared.borrow().clone()
    }

    /// `share`.
    pub fn share(&self, declared: &Declared) {
        let mine = self.declared.borrow().clone();
        if !Rc::ptr_eq(&mine, declared) {
            let held: Vec<String> = mine.borrow().iter().cloned().collect();
            declared.borrow_mut().extend(held);
            *self.declared.borrow_mut() = declared.clone();
        }
    }

    /// `assume`: `names == None` stands for any name.
    pub fn assume(&self, key: NodeId, names: Option<&Names>) {
        if !self.recorded {
            return;
        }
        let mut held = self.names.borrow_mut();
        match held.get_mut(&key) {
            None => {
                held.insert(key, names.cloned());
            }
            Some(known) => {
                if let Some(set) = known {
                    match names {
                        None => *known = None,
                        Some(names) => set.extend(names.iter().cloned()),
                    }
                }
            }
        }
    }

    /// `check`.
    pub fn check(&self, key: NodeId, owner: NodeId, names: &Names, handed_text: Option<NodeId>) {
        if !self.recorded {
            return;
        }
        self.assume(key, Some(names));
        let mut checked = self.checked.borrow_mut();
        let checks = checked.entry(key).or_default();
        let mut names = names.clone();
        if let Some(held) = checks.get(&handed_text) {
            names.extend(held.1.iter().cloned());
        }
        checks.insert(handed_text, (owner, names));
    }

    /// `check_text`.
    pub fn check_text(&self, argument: NodeId, call: NodeId, index: usize, matters: TextMatters) {
        if !self.recorded {
            return;
        }
        self.texts.borrow_mut().entry(argument).or_default().insert((call, index), matters);
    }

    /// `check_callee`.
    pub fn check_callee(&self, callee: NodeId, call: NodeId, names: &Names, spelled: CalleeNames, only_with_text: bool) {
        if !self.recorded {
            return;
        }
        self.assume(callee, Some(names));
        self.callees.borrow_mut().entry(callee).or_default().insert((call, only_with_text), (names.clone(), spelled));
    }

    /// `take`.
    pub fn take<'a>(&self, assumptions: impl IntoIterator<Item = (NodeId, Option<&'a Names>)>) {
        for (key, names) in assumptions {
            self.assume(key, names);
        }
    }

    /// `items`.
    pub fn items(&self) -> Vec<(NodeId, Option<Names>)> {
        self.names.borrow().iter().map(|(k, v)| (*k, v.clone())).collect()
    }

    /// `revealed_by`.
    pub fn revealed_by(&self, key: NodeId, text: &str) -> bool {
        match self.names.borrow().get(&key) {
            None => false,
            Some(None) => true,
            Some(Some(names)) => names.contains(text),
        }
    }

    /// `forget`: `keys` are the nodes among the keys of the reference (it skips what is no node).
    pub fn forget(&self, tree: &JsTree, keys: impl IntoIterator<Item = NodeId>, root: Option<NodeId>) {
        for key in keys {
            self.names.borrow_mut().shift_remove(&key);
            if let Some(root) = root {
                self.look_at(tree, key, root, &mut |tree, argument| spelled_texts(tree, argument), None);
            }
        }
    }

    /// `sweep`.
    pub fn sweep(
        &self,
        tree: &JsTree,
        root: NodeId,
        texts_of: &mut dyn FnMut(&JsTree, NodeId) -> ArgumentTexts,
        names_of: &mut dyn FnMut(&JsTree, NodeId) -> Names,
    ) {
        let mut nodes: IndexSet<NodeId> = IndexSet::new();
        nodes.extend(self.checked.borrow().keys().copied());
        nodes.extend(self.texts.borrow().keys().copied());
        nodes.extend(self.callees.borrow().keys().copied());
        for node in nodes {
            self.look_at(tree, node, root, texts_of, Some(names_of));
        }
    }

    /// `look_at_what_waits`.
    pub fn look_at_what_waits(
        &self,
        tree: &JsTree,
        root: NodeId,
        texts_of: &mut dyn FnMut(&JsTree, NodeId) -> ArgumentTexts,
        names_of: &mut dyn FnMut(&JsTree, NodeId) -> Names,
    ) {
        let waiting: Vec<NodeId> = self.waiting.borrow().iter().copied().collect();
        for node in waiting {
            self.look_at(tree, node, root, texts_of, Some(names_of));
        }
    }

    /// `_look_at`.
    pub fn look_at(
        &self,
        tree: &JsTree,
        node: NodeId,
        root: NodeId,
        texts_of: &mut dyn FnMut(&JsTree, NodeId) -> ArgumentTexts,
        mut names_of: Option<&mut dyn FnMut(&JsTree, NodeId) -> Names>,
    ) {
        let checked = self.checked.borrow().get(&node).cloned();
        if let Some(checked) = checked {
            for (handed_text, (owner, names)) in checked {
                self.reveal_where_read(tree, node, owner, &names, root, handed_text, texts_of);
            }
        }
        let texts = self.texts.borrow().get(&node).cloned();
        if let Some(texts) = texts {
            for ((call, index), matters) in texts {
                self.reveal_text_where_read(tree, node, call, index, &matters, root, texts_of);
            }
        }
        let callees = self.callees.borrow().get(&node).cloned();
        if let Some(callees) = callees {
            for ((call, only_with_text), (names, spelled)) in callees {
                match names_of.as_mut() {
                    Some(names_of) => {
                        self.reveal_callee_where_read(tree, node, call, &names, root, &mut **names_of, texts_of, only_with_text)
                    }
                    None => self.reveal_callee_where_read(
                        tree,
                        node,
                        call,
                        &names,
                        root,
                        &mut |t, n| spelled(t, n),
                        texts_of,
                        only_with_text,
                    ),
                }
            }
        }
    }

    /// `_is_handed_text`.
    pub fn is_handed_text(&self, tree: &JsTree, call: NodeId, texts_of: &mut dyn FnMut(&JsTree, NodeId) -> ArgumentTexts) -> bool {
        let arguments = call_arguments(tree, call);
        let Some(&first) = arguments.first() else { return false };
        let texts = texts_of(tree, first);
        !texts.spelled.is_empty() || !texts.held.is_empty() || !self.known.texts_at(tree, first).is_empty()
    }

    /// `drained`.
    pub fn drained(&self) -> IndexMap<KeyPlace, Names> {
        std::mem::take(&mut *self.revealed.borrow_mut())
    }

    fn reveal(&self, place: KeyPlace, names: impl IntoIterator<Item = String>) {
        self.revealed.borrow_mut().entry(place).or_default().extend(names);
    }

    #[allow(clippy::too_many_arguments)]
    fn reveal_where_read(
        &self,
        tree: &JsTree,
        key: NodeId,
        owner: NodeId,
        names: &Names,
        root: NodeId,
        handed_text: Option<NodeId>,
        texts_of: &mut dyn FnMut(&JsTree, NodeId) -> ArgumentTexts,
    ) {
        let Some(text) = key_text(tree, owner) else { return };
        if !names.contains(&text) {
            return;
        }
        let Some(place) = key_place(tree, key) else { return };
        if tree.tree_root(owner) != root {
            return;
        }
        if let Some(call) = handed_text {
            self.waiting.borrow_mut().insert(key);
            if !self.is_handed_text(tree, call, texts_of) {
                return;
            }
        }
        self.reveal(place, [text]);
    }

    #[allow(clippy::too_many_arguments)]
    fn reveal_text_where_read(
        &self,
        tree: &JsTree,
        argument: NodeId,
        call: NodeId,
        index: usize,
        matters: &TextMatters,
        root: NodeId,
        texts_of: &mut dyn FnMut(&JsTree, NodeId) -> ArgumentTexts,
    ) {
        let Some(place) = text_place(tree, argument) else { return };
        if tree.tree_root(call) != root {
            return;
        }
        let arguments = call_arguments(tree, call);
        if index >= arguments.len() {
            return;
        }
        let texts = texts_of(tree, arguments[index]);
        if texts.spelled.is_empty() && texts.held.is_empty() {
            return;
        }
        let revealed = matters(tree, index, &texts);
        if !revealed.is_empty() {
            self.reveal(place, revealed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reveal_callee_where_read(
        &self,
        tree: &JsTree,
        callee: NodeId,
        call: NodeId,
        names: &Names,
        root: NodeId,
        names_of: &mut dyn FnMut(&JsTree, NodeId) -> Names,
        texts_of: &mut dyn FnMut(&JsTree, NodeId) -> ArgumentTexts,
        only_with_text: bool,
    ) {
        let Some(place) = key_place(tree, callee) else { return };
        let Some(now) = call_callee(tree, call) else { return };
        let found: Names = names_of(tree, now).intersection(names).cloned().collect();
        if found.is_empty() || tree.tree_root(call) != root {
            return;
        }
        if only_with_text {
            self.waiting.borrow_mut().insert(callee);
            if !self.is_handed_text(tree, call, texts_of) {
                return;
            }
        }
        self.reveal(place, found);
    }

    /// `covers`.
    pub fn covers(&self, other: &KeyAssumptions) -> bool {
        let theirs = other.items();
        self.holds(theirs.iter().map(|(k, v)| (*k, v.as_ref())))
    }

    /// `holds`.
    pub fn holds<'a>(&self, assumptions: impl IntoIterator<Item = (NodeId, Option<&'a Names>)>) -> bool {
        let mine = self.names.borrow();
        for (key, names) in assumptions {
            let Some(known) = mine.get(&key) else { return false };
            if let Some(known) = known {
                match names {
                    None => return false,
                    Some(names) => {
                        if !names.is_subset(known) {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }
}

/// `SETTLED_TREE`.
pub fn settled_tree() -> Rc<KeyAssumptions> {
    SETTLED_TREE.with(Rc::clone)
}

/// `NO_IS_STRICTER`.
pub fn no_is_stricter() -> Rc<KeyAssumptions> {
    NO_IS_STRICTER.with(Rc::clone)
}

/// `UNHELD`.
pub fn unheld() -> Rc<KeyAssumptions> {
    UNHELD.with(Rc::clone)
}

/// `unheld_knowing`.
pub fn unheld_knowing(known: &Rc<KnownKeys>) -> Rc<KeyAssumptions> {
    if is_no_known_keys(known) {
        unheld()
    } else {
        Rc::new(KeyAssumptions::unrecorded(known.clone()))
    }
}

/// `getattr(call, 'arguments', ())`.
pub fn call_arguments(tree: &JsTree, call: NodeId) -> &[NodeId] {
    match tree.kind(call) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments,
        _ => &[],
    }
}

/// `getattr(call, 'callee', None)`.
pub fn call_callee(tree: &JsTree, call: NodeId) -> Option<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => *callee,
        _ => None,
    }
}

/// `key_is`.
pub fn key_is(tree: &JsTree, owner: NodeId, names: &(impl NameSet + ?Sized), assumptions: &KeyAssumptions) -> bool {
    match key_text(tree, owner) {
        None => {
            if let Some(key) = key_of(tree, owner) {
                if assumptions.is_recorded() {
                    assumptions.assume(key, Some(&names.to_names()));
                }
            }
            false
        }
        Some(text) => names.has(&text),
    }
}

/// `code_key`.
pub fn code_key(
    tree: &JsTree,
    owner: NodeId,
    names: &(impl NameSet + ?Sized),
    assumptions: &KeyAssumptions,
    handed_text: Option<NodeId>,
) -> Option<String> {
    if let Some(text) = key_text(tree, owner) {
        return if names.has(&text) { Some(text) } else { None };
    }
    let key = key_of(tree, owner)?;
    let known: Names = assumptions.known.names_at(tree, key).into_iter().filter(|n| names.has(n)).collect();
    if !known.is_empty() {
        return least_name(&known);
    }
    if assumptions.is_recorded() {
        assumptions.check(key, owner, &names.to_names(), handed_text);
    }
    None
}

/// `key_named`.
pub fn key_named(tree: &JsTree, owner: NodeId, assumptions: &KeyAssumptions) -> Option<String> {
    let text = key_text(tree, owner);
    if text.is_none() {
        if let Some(key) = key_of(tree, owner) {
            assumptions.assume(key, None);
        }
    }
    text
}

/// `accessor_install_method`.
pub fn accessor_install_method(tree: &JsTree, member: NodeId, assumptions: &KeyAssumptions) -> Option<String> {
    if !key_is(tree, member, &ACCESSOR_INSTALL_NAMES, assumptions) {
        return None;
    }
    key_text(tree, member)
}

/// `code_texts`.
pub fn code_texts(tree: &JsTree, argument: Option<NodeId>, assumptions: &KeyAssumptions) -> Vec<String> {
    let choice = strip_parens(tree, argument);
    if let Some(c) = choice {
        match tree.kind(c) {
            Js::ConditionalExpression { consequent, alternate, .. } => {
                let (consequent, alternate) = (*consequent, *alternate);
                let mut out = code_texts(tree, consequent, assumptions);
                out.extend(code_texts(tree, alternate, assumptions));
                return out;
            }
            Js::LogicalExpression { left, right, .. } => {
                let (left, right) = (*left, *right);
                let mut out = code_texts(tree, left, assumptions);
                out.extend(code_texts(tree, right, assumptions));
                return out;
            }
            _ => {}
        }
    }
    if let Some(text) = static_string(tree, choice) {
        return vec![text];
    }
    if let Some(c) = choice {
        assumptions.assume(c, None);
    }
    Vec::new()
}

/// `_spelled_whole`.
pub fn spelled_whole(tree: &JsTree, argument: Option<NodeId>) -> bool {
    let choice = strip_parens(tree, argument);
    if let Some(c) = choice {
        match tree.kind(c) {
            Js::ConditionalExpression { consequent, alternate, .. } => {
                return spelled_whole(tree, *consequent) && spelled_whole(tree, *alternate);
            }
            Js::LogicalExpression { left, right, .. } => {
                return spelled_whole(tree, *left) && spelled_whole(tree, *right);
            }
            _ => {}
        }
    }
    static_string(tree, choice).is_some()
}

/// `spelled_code_texts`.
pub fn spelled_code_texts(tree: &JsTree, argument: Option<NodeId>) -> Option<Vec<String>> {
    if !spelled_whole(tree, argument) {
        return None;
    }
    Some(code_texts(tree, argument, &unheld()))
}

/// `call_code_texts`.
pub fn call_code_texts(
    tree: &JsTree,
    call: NodeId,
    index: usize,
    assumptions: &KeyAssumptions,
    matters: TextMatters,
) -> Vec<String> {
    let arguments = call_arguments(tree, call);
    if index >= arguments.len() {
        return Vec::new();
    }
    let argument = arguments[index];
    let mut texts = code_texts(tree, Some(argument), assumptions);
    if !spelled_whole(tree, Some(argument)) {
        assumptions.check_text(argument, call, index, matters);
    }
    let known = assumptions.known.texts_at(tree, argument);
    let extra = sorted_names(known.iter().filter(|k| !texts.contains(k)));
    texts.extend(extra);
    texts
}

/// `string_spells`.
pub fn string_spells(tree: &JsTree, node: Option<NodeId>, name: &str) -> bool {
    assert!(STRINGS_READ_ANYWHERE.contains(&name));
    static_string(tree, node).as_deref() == Some(name)
}

/// `key_spells`.
pub fn key_spells(tree: &JsTree, owner: NodeId, name: &str) -> bool {
    assert!(STRINGS_READ_ANYWHERE.contains(&name));
    key_text(tree, owner).as_deref() == Some(name)
}

/// `concatenation_spells`.
pub fn concatenation_spells(tree: &JsTree, concatenations: &[NodeId], name: &str) -> bool {
    assert!(STRINGS_READ_ANYWHERE.contains(&name));
    let limit = pystr::len(name) + 1;
    let mut spelled: HashMap<NodeId, Option<String>> = HashMap::new();
    let part = |spelled: &HashMap<NodeId, Option<String>>, node: Option<NodeId>| -> Option<String> {
        let node = strip_parens(tree, node);
        if let Some(n) = node {
            if let Js::BinaryExpression { operator, .. } = tree.kind(n) {
                if operator == "+" {
                    return spelled.get(&n).cloned().flatten();
                }
            }
        }
        static_string(tree, node)
    };
    for &concatenation in concatenations.iter().rev() {
        let (left, right) = match tree.kind(concatenation) {
            Js::BinaryExpression { left, right, .. } => (*left, *right),
            _ => (None, None),
        };
        let l = part(&spelled, left);
        let r = part(&spelled, right);
        let Some(value) = static_concatenation(tree, concatenation, l, r) else {
            spelled.insert(concatenation, None);
            continue;
        };
        let value = pystr::slice(&value, 0, limit).to_string();
        let hit = value == name;
        spelled.insert(concatenation, Some(value));
        if hit {
            return true;
        }
    }
    false
}

/// `spelled_upward`: a lazy iterator, as the generator of the reference.
pub struct SpelledUpward<'a> {
    tree: &'a JsTree,
    cursor: NodeId,
    text: String,
    string: bool,
    started: bool,
    done: bool,
}

/// `spelled_upward`.
pub fn spelled_upward(tree: &JsTree, node: NodeId, text: String, string: bool) -> SpelledUpward<'_> {
    SpelledUpward { tree, cursor: node, text, string, started: false, done: false }
}

impl Iterator for SpelledUpward<'_> {
    type Item = (NodeId, String);

    fn next(&mut self) -> Option<(NodeId, String)> {
        if !self.started {
            self.started = true;
            return Some((self.cursor, self.text.clone()));
        }
        if self.done {
            return None;
        }
        let tree = self.tree;
        let parent = tree.parent(self.cursor);
        let Some(parent) = parent else {
            self.done = true;
            return None;
        };
        let (left, right) = match tree.kind(parent) {
            Js::ParenthesizedExpression { .. } => {
                self.cursor = parent;
                return Some((self.cursor, self.text.clone()));
            }
            Js::BinaryExpression { left, operator, right } if operator == "+" => (*left, *right),
            _ => {
                self.done = true;
                return None;
            }
        };
        let is_left = left == Some(self.cursor);
        if !self.string && static_string(tree, if is_left { right } else { left }).is_none() {
            self.done = true;
            return None;
        }
        self.string = true;
        let spelled = if is_left {
            static_concatenation(tree, parent, Some(self.text.clone()), static_string(tree, right))
        } else {
            static_concatenation(tree, parent, static_string(tree, left), Some(self.text.clone()))
        };
        let Some(spelled) = spelled else {
            self.done = true;
            return None;
        };
        self.cursor = parent;
        self.text = spelled;
        Some((self.cursor, self.text.clone()))
    }
}

/// `AccessorInstall`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessorInstall {
    pub target: Option<NodeId>,
    pub key: Option<String>,
}

/// `installers_read`.
pub fn installers_read(tree: &JsTree, call: NodeId) -> Vec<(NodeId, bool)> {
    let mut found = Vec::new();
    let mut pending: Vec<(Option<NodeId>, bool)> = vec![(call_callee(tree, call), true)];
    while let Some((node, receiver)) = pending.pop() {
        let Some(node) = strip_parens(tree, node) else { continue };
        match tree.kind(node) {
            Js::MemberExpression { .. } => found.push((node, receiver)),
            Js::SequenceExpression { expressions } => {
                if let Some(last) = expressions.last() {
                    pending.push((Some(*last), false));
                }
            }
            Js::LogicalExpression { left, right, .. } => {
                pending.push((*left, false));
                pending.push((*right, false));
            }
            Js::ConditionalExpression { consequent, alternate, .. } => {
                pending.push((*consequent, false));
                pending.push((*alternate, false));
            }
            _ => {}
        }
    }
    found
}

/// `call_reading_an_installer`.
pub fn call_reading_an_installer(tree: &JsTree, member: NodeId) -> Option<NodeId> {
    let mut cursor = member;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        match tree.kind(p) {
            Js::SequenceExpression { expressions } => {
                if expressions.last() != Some(&cursor) {
                    return None;
                }
            }
            Js::ConditionalExpression { test, .. } => {
                if *test == Some(cursor) {
                    return None;
                }
            }
            Js::ParenthesizedExpression { .. } | Js::LogicalExpression { .. } => {}
            _ => break,
        }
        cursor = p;
        parent = tree.parent(cursor);
    }
    let p = parent?;
    match tree.kind(p) {
        Js::CallExpression { callee, .. } if *callee == Some(cursor) => Some(p),
        _ => None,
    }
}

/// `accessor_installs`.
pub fn accessor_installs(tree: &JsTree, call: NodeId) -> Vec<AccessorInstall> {
    let mut out = Vec::new();
    for (callee, receiver) in installers_read(tree, call) {
        out.extend(installs_read_off(tree, call, callee, receiver));
    }
    out
}

fn member_object(tree: &JsTree, member: NodeId) -> Option<NodeId> {
    match tree.kind(member) {
        Js::MemberExpression { object, .. } => *object,
        _ => None,
    }
}

fn is_spread(tree: &JsTree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| matches!(tree.kind(n), Js::SpreadElement { .. }))
}

/// `installs_read_off`.
pub fn installs_read_off(tree: &JsTree, call: NodeId, callee: NodeId, receiver: bool) -> Vec<AccessorInstall> {
    let mut out = Vec::new();
    let Some(object) = member_object(tree, callee) else { return out };
    let method = key_text(tree, callee);
    if receiver && method.as_deref().is_none_or(is_receiver_install) && may_be_callable(tree, call_argument(tree, call, 1)) {
        let key = if method.is_none() { None } else { argument_key(tree, call, 0) };
        out.push(AccessorInstall { target: Some(object), key });
    }
    let (descriptors, key) = match method.as_deref() {
        None => (vec![call_argument(tree, call, 1), call_argument(tree, call, 2)], None),
        Some("defineProperty") => (vec![call_argument(tree, call, 2)], argument_key(tree, call, 1)),
        Some("defineProperties") => (vec![call_argument(tree, call, 1)], None),
        Some(_) => return out,
    };
    let Some(target) = call_argument(tree, call, 0) else { return out };
    if descriptors.iter().any(|d| may_be_object(tree, *d)) {
        if is_spread(tree, Some(target)) {
            out.push(AccessorInstall { target: None, key: None });
        } else {
            out.push(AccessorInstall { target: Some(target), key });
        }
    }
    out
}

/// `SpelledStore`: `keys` hold `None` where the call may store any key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpelledStore {
    pub target: NodeId,
    pub keys: Vec<Option<KeySpelling>>,
}

/// `stores_spelled_by`.
pub fn stores_spelled_by(tree: &JsTree, call: NodeId, assumptions: &KeyAssumptions) -> Vec<SpelledStore> {
    let mut out = Vec::new();
    for (callee, receiver) in installers_read(tree, call) {
        let Some(object) = member_object(tree, callee) else { continue };
        if !key_is(tree, callee, &STORING_METHODS, assumptions) {
            continue;
        }
        let method = key_text(tree, callee).unwrap_or_default();
        if is_receiver_install(&method) {
            if receiver {
                out.push(SpelledStore { target: object, keys: vec![argument_spelled(tree, call, 0)] });
            }
            continue;
        }
        let target = call_argument(tree, call, 0);
        let Some(target) = target else { continue };
        if is_spread(tree, Some(target)) {
            continue;
        }
        if method == "defineProperty" {
            out.push(SpelledStore { target, keys: vec![argument_spelled(tree, call, 1)] });
        } else if method == "defineProperties" {
            out.push(SpelledStore { target, keys: properties_spelled(tree, call_argument(tree, call, 1)) });
        } else if let Some(owner) = strip_parens(tree, Some(object)) {
            if let Js::Identifier { name, .. } = tree.kind(owner) {
                if name == "Object" && method == "assign" {
                    let keys =
                        call_arguments(tree, call).iter().skip(1).flat_map(|source| properties_spelled(tree, Some(*source))).collect();
                    out.push(SpelledStore { target, keys });
                } else if name == "Reflect" && method == "set" {
                    out.push(SpelledStore { target, keys: vec![argument_spelled(tree, call, 1)] });
                }
            }
        }
    }
    out
}

/// `call_argument`: the first spread at or before `index`, or the argument written there.
pub fn call_argument(tree: &JsTree, call: NodeId, index: usize) -> Option<NodeId> {
    for (position, &argument) in call_arguments(tree, call).iter().enumerate() {
        if matches!(tree.kind(argument), Js::SpreadElement { .. }) || position == index {
            return Some(argument);
        }
    }
    None
}

/// `_argument_key`.
pub fn argument_key(tree: &JsTree, call: NodeId, index: usize) -> Option<String> {
    let argument = call_argument(tree, call, index);
    if is_spread(tree, argument) {
        return None;
    }
    expression_key(tree, argument)
}

/// `_argument_spelled`. The reference returns the argument itself where it has no key text,
/// which is `None` where there is no argument; both are `None` here only for a spread or a
/// missing argument.
pub fn argument_spelled(tree: &JsTree, call: NodeId, index: usize) -> Option<KeySpelling> {
    let argument = call_argument(tree, call, index);
    if is_spread(tree, argument) {
        return None;
    }
    match expression_key(tree, argument) {
        Some(key) => Some(KeySpelling::Text(key)),
        None => argument.map(KeySpelling::Node),
    }
}

/// `_properties_spelled`.
pub fn properties_spelled(tree: &JsTree, source: Option<NodeId>) -> Vec<Option<KeySpelling>> {
    let source = strip_parens(tree, source);
    let Some(Js::ObjectExpression { properties, .. }) = source.map(|s| tree.kind(s)) else { return vec![None] };
    properties
        .iter()
        .map(|p| if matches!(tree.kind(*p), Js::Property { .. }) { key_text_or_node(tree, *p) } else { None })
        .collect()
}

/// `_may_be_callable`.
pub fn may_be_callable(tree: &JsTree, argument: Option<NodeId>) -> bool {
    let Some(a) = argument else { return false };
    if matches!(tree.kind(a), Js::SpreadElement { .. }) {
        return true;
    }
    !strip_parens(tree, Some(a)).is_some_and(|n| is_uncallable_form(tree.kind(n)))
}

/// `_may_be_object`.
pub fn may_be_object(tree: &JsTree, argument: Option<NodeId>) -> bool {
    let Some(a) = argument else { return false };
    matches!(tree.kind(a), Js::SpreadElement { .. }) || !evaluates_to_a_primitive(tree, Some(a))
}

/// Helpers of the differential tests of the W1-keys modules (`temp/djs/gen/keys_vectors.py`).
#[cfg(test)]
pub(crate) mod testkit {
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde_json::{json, Value as Json};

    use crate::scripts::base::pystr::{self, Errors};
    use crate::scripts::base::NodeId;
    use crate::scripts::js::model::JsTree;
    use crate::scripts::js::parser::parse as parse_js;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// A string of the vectors: plain, or `{"h": hex}` of UTF-8 with `surrogatepass`.
    pub fn dec(value: &Json) -> String {
        match value {
            Json::String(s) => s.clone(),
            Json::Object(map) => {
                let bytes = unhex(map["h"].as_str().expect("a hex string"));
                pystr::decode(&bytes, "utf8", Errors::SurrogatePass).expect("surrogatepass UTF-8")
            }
            other => panic!("not an encoded string: {}", other),
        }
    }

    pub fn enc(text: &str) -> Json {
        if text.chars().any(pystr::is_surrogate) {
            json!({ "h": hex(&pystr::encode_utf8(text, Errors::SurrogatePass).unwrap()) })
        } else {
            Json::String(text.to_string())
        }
    }

    /// FNV-1a, 64 bits, as hex.
    pub fn fnv(data: &[u8]) -> String {
        let mut h: u64 = 0xCBF29CE484222325;
        for b in data {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001B3);
        }
        format!("{:016x}", h)
    }

    fn utf8(text: &str) -> Vec<u8> {
        pystr::encode_utf8(text, Errors::SurrogatePass).unwrap()
    }

    /// `H`: an output string, or its length and hash where it is longer than 64 characters.
    pub fn hs(text: &str) -> Json {
        let n = pystr::len(text);
        if n <= 64 {
            enc(text)
        } else {
            json!({ "len": n, "fnv": fnv(&utf8(text)) })
        }
    }

    pub fn ohs(text: &Option<String>) -> Json {
        text.as_deref().map_or(Json::Null, hs)
    }

    /// `L`: a list of node indices, or its length and hash beyond 32 items.
    pub fn hl(items: Vec<Json>) -> Json {
        if items.len() <= 32 {
            return Json::Array(items);
        }
        let joined: Vec<String> = items.iter().map(|i| i.to_string()).collect();
        json!({ "len": items.len(), "fnv": fnv(joined.join(",").as_bytes()) })
    }

    /// `climb_out`: the steps of `spelled_upward`, or their number and hash beyond 8 steps.
    pub fn climb_out(climb: &[(Json, String)]) -> Json {
        if climb.len() <= 8 {
            return Json::Array(climb.iter().map(|(i, t)| json!([i, hs(t)])).collect());
        }
        let mut data = Vec::new();
        for (k, (i, t)) in climb.iter().enumerate() {
            if k > 0 {
                data.push(0);
            }
            data.extend(format!("{}:{}:", i, pystr::len(t)).as_bytes());
            data.extend(utf8(t));
        }
        json!({ "len": climb.len(), "fnv": fnv(&data) })
    }

    /// `names_out`: sorted as Python sorts strings.
    pub fn names_out<'a>(names: impl IntoIterator<Item = &'a String>) -> Json {
        Json::Array(super::sorted_names(names).iter().map(|s| hs(s)).collect())
    }

    /// The vector files `conformance/core/<name>.jsonl` or `<name>_<k>.jsonl`.
    pub fn files(name: &str) -> Vec<PathBuf> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core");
        let mut files: Vec<PathBuf> = fs::read_dir(&dir)
            .expect("conformance/core exists")
            .map(|e| e.unwrap().path())
            .filter(|p| {
                let file = p.file_name().unwrap().to_string_lossy().to_string();
                let Some(stem) = file.strip_suffix(".jsonl") else { return false };
                stem == name
                    || stem
                        .strip_prefix(name)
                        .and_then(|r| r.strip_prefix('_'))
                        .is_some_and(|k| !k.is_empty() && k.chars().all(|c| c.is_ascii_digit()))
            })
            .collect();
        files.sort();
        assert!(!files.is_empty(), "no vector files for {}", name);
        files
    }

    pub fn rows(name: &str) -> Vec<Json> {
        let mut out = Vec::new();
        for path in files(name) {
            let text = fs::read_to_string(&path).expect("the vectors are readable");
            out.extend(text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str::<Json>(l).unwrap()));
        }
        out
    }

    pub fn parse(source: &str) -> Option<(JsTree, NodeId)> {
        let (mut tree, script) = parse_js(source).ok()?;
        if tree.take_failure().is_some() {
            return None;
        }
        Some((tree, script))
    }

    /// Nodes named by their index in `walk_in_order`.
    pub struct Index {
        pub nodes: Vec<NodeId>,
        of: HashMap<NodeId, usize>,
    }

    impl Index {
        pub fn new(tree: &JsTree, root: NodeId) -> Index {
            let nodes = tree.walk_in_order(root);
            let of = nodes.iter().enumerate().map(|(k, &n)| (n, k)).collect();
            Index { nodes, of }
        }

        pub fn at(&self, node: NodeId) -> Json {
            match self.of.get(&node) {
                Some(&k) => json!(k),
                None => json!(-1),
            }
        }

        pub fn opt(&self, node: Option<NodeId>) -> Json {
            node.map_or(Json::Null, |n| self.at(n))
        }

        pub fn get(&self, node: NodeId) -> Option<usize> {
            self.of.get(&node).copied()
        }
    }

    /// Counts and prints differences; `RF_VERBOSE` prints every one.
    pub struct Tally {
        topic: &'static str,
        verbose: bool,
        pub total: usize,
        pub failures: usize,
        by_part: std::collections::BTreeMap<String, usize>,
    }

    impl Tally {
        pub fn new(topic: &'static str) -> Tally {
            Tally { topic, verbose: std::env::var("RF_VERBOSE").is_ok(), total: 0, failures: 0, by_part: Default::default() }
        }

        pub fn check(&mut self, part: &str, input: &Json, expected: &Json, got: &Json) {
            if expected != got {
                self.fail(part, input, expected, got);
            }
        }

        pub fn fail(&mut self, part: &str, input: &Json, expected: &Json, got: &Json) {
            self.failures += 1;
            *self.by_part.entry(part.to_string()).or_insert(0) += 1;
            if self.verbose || self.failures <= 5 {
                let line = json!({ "topic": self.topic, "part": part, "input": input, "expected": expected, "got": got });
                let mut text = line.to_string();
                if !self.verbose && text.len() > 4000 {
                    let mut cut = 4000;
                    while !text.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    text.truncate(cut);
                }
                eprintln!("FAIL\t{}", text);
            }
        }

        pub fn finish(self) {
            eprintln!("{}: {} failures in {} vectors {:?}", self.topic, self.failures, self.total, self.by_part);
            assert_eq!(self.failures, 0, "{}: {} of {} vectors differ", self.topic, self.failures, self.total);
        }
    }

    pub fn on_big_stack(job: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new().stack_size(1 << 30).spawn(job).unwrap().join().unwrap()
    }
}

#[cfg(test)]
mod tests;

