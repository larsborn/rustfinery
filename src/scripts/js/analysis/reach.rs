//! A port of `refinery.lib.scripts.js.analysis.reach`: which results of a JavaScript analysis kept
//! across edits an update has to compute again, from the notes of what each result read outside
//! its unit (`reads::ReadNotes`), taken by what they name ([`NoteIndex`]), and the results reached
//! through them by what changed ([`reached`]).
//!
//! Port notes:
//! - The models are those of `JsModel`; a binding is a `BindingId`.
//! - A holder of the index (`_Key = Node | Owner | int`) is [`Key`]; an entry with one holder or a
//!   set of them is always an `IndexSet<Key>` (the reference's choice of form is not observable).
//! - A subject of a read is a [`SubjectKey`] (a hashable `reads::Subject`).
//! - `KeptAnswers` shares its index: `Rc<RefCell<NoteIndex>>`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::error::Result;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{Changed, Fact, ModelChange, RecordChange, ReportKind};
use crate::scripts::js::analysis::model::{Arena, BindingId, JsModel, SemanticModel};
use crate::scripts::js::analysis::reads::{
    facts_reported, new_notes, notes_id, noting, settle_every_standing, take, KindSet, NotedAnswers, Notes, ReadKind, Subject, NOTED,
};
use crate::scripts::js::model::JsTree;

/// `Holder`: what holds notes beside its node.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Holder {
    Part,
    LastStep,
    Flow,
    Store,
    Places,
    Answer,
}

impl Holder {
    pub fn value(self) -> &'static str {
        match self {
            Holder::Part => "part",
            Holder::LastStep => "last_step",
            Holder::Flow => "flow",
            Holder::Store => "store",
            Holder::Places => "places",
            Holder::Answer => "answer",
        }
    }
}

/// `Owner`: a result that holds notes: what it is, and the node of its unit or of its run.
pub type Owner = (Holder, NodeId);

/// `_Key`: what holds notes in the index: the part of a unit, as its node; another result, as
/// its `Owner`; or the identity of the notes of an answer kept for many.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Key {
    Part(NodeId),
    Owner(Holder, NodeId),
    Notes(usize),
}

impl Key {
    /// A result as the index holds it (`_stored`): the part of a unit by its node.
    pub fn of(owner: Owner) -> Key {
        match owner {
            (Holder::Part, node) => Key::Part(node),
            (holder, node) => Key::Owner(holder, node),
        }
    }

    fn is_result(self) -> bool {
        !matches!(self, Key::Notes(_))
    }
}

impl From<Owner> for Key {
    fn from(owner: Owner) -> Key {
        Key::of(owner)
    }
}

impl From<usize> for Key {
    fn from(noted: usize) -> Key {
        Key::Notes(noted)
    }
}

/// A hashable `reads::Subject`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum SubjectKey {
    Binding(BindingId),
    Node(NodeId),
    Name(String),
    Fact(Fact),
}

impl SubjectKey {
    pub fn of(subject: &Subject<JsModel>) -> SubjectKey {
        match subject {
            Subject::Binding(b) => SubjectKey::Binding(*b),
            Subject::Node(n) => SubjectKey::Node(*n),
            Subject::Name(s) => SubjectKey::Name(s.clone()),
            Subject::Fact(f) => SubjectKey::Fact(*f),
        }
    }
}

/// The holders of one entry of the index.
pub type Held = IndexSet<Key>;

fn put<K: std::hash::Hash + Eq>(index: &mut HashMap<K, Held>, key: K, holder: Key) {
    index.entry(key).or_default().insert(holder);
}

fn pull<K: std::hash::Hash + Eq>(index: &mut HashMap<K, Held>, key: &K, holder: Key) {
    if let Some(held) = index.get_mut(key) {
        held.shift_remove(&holder);
        if held.is_empty() {
            index.remove(key);
        }
    }
}

/// `holders`.
pub fn holders(held: Option<&Held>) -> Vec<Key> {
    held.map(|h| h.iter().copied().collect()).unwrap_or_default()
}

/// `REFERENCED_KINDS`: the kinds of read whose change the report of an update of the records of
/// the bindings names.
pub fn referenced_kinds() -> KindSet {
    let kinds: Vec<ReadKind> =
        ReadKind::ALL.iter().copied().filter(|k| NOTED[*k as usize].reported.iter().any(|r| r.state == ReportKind::RecordChange)).collect();
    KindSet::of(&kinds)
}

/// `_BODIES`.
fn bodies() -> Vec<ReadKind> {
    ReadKind::ALL.iter().copied().filter(|k| NOTED[*k as usize].body).collect()
}

/// Where the index holds a holder (`NoteIndex.holdings`).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Where {
    Subject(SubjectKey),
    Unit(NodeId),
    Fact(Fact),
    Whole,
}

/// `NoteIndex`: the notes of every result taken by what they name.
pub struct NoteIndex {
    pub taken: HashMap<usize, Notes<JsModel>>,
    pub takers: HashMap<usize, IndexSet<Key>>,
    pub results: HashMap<usize, i64>,
    pub subjects: IndexMap<ReadKind, HashMap<SubjectKey, Held>>,
    pub units: HashMap<NodeId, Held>,
    pub facts: HashMap<Fact, Held>,
    pub whole: IndexSet<Key>,
}

impl Default for NoteIndex {
    fn default() -> Self {
        NoteIndex {
            taken: HashMap::new(),
            takers: HashMap::new(),
            results: HashMap::new(),
            subjects: ReadKind::ALL.iter().copied().filter(|k| NOTED[*k as usize].kept.is_some()).map(|k| (k, HashMap::new())).collect(),
            units: HashMap::new(),
            facts: HashMap::new(),
            whole: IndexSet::new(),
        }
    }
}

impl NoteIndex {
    pub fn new() -> NoteIndex {
        NoteIndex::default()
    }

    /// `take`: index `notes`, held by `holder`, and the notes of every answer they take.
    pub fn take(&mut self, holder: impl Into<Key>, notes: Option<&Notes<JsModel>>) {
        let Some(notes) = notes else { return };
        let mut pending: Vec<(Key, Notes<JsModel>)> = vec![(normalized(holder.into()), notes.clone())];
        while let Some((key, held)) = pending.pop() {
            let held = held.borrow();
            for (subject, kind) in held.reads() {
                if let Some(entries) = self.subjects.get_mut(&kind) {
                    put(entries, SubjectKey::of(&subject), key);
                }
            }
            for looked in &held.units {
                put(&mut self.units, *looked, key);
            }
            for fact in &held.facts {
                put(&mut self.facts, *fact, key);
            }
            if held.whole {
                self.whole.insert(key);
            }
            let result = key.is_result() as i64;
            for taken in held.taken.values() {
                let noted = notes_id(taken);
                match self.takers.get_mut(&noted) {
                    None => {
                        self.takers.insert(noted, IndexSet::from([key]));
                        self.results.insert(noted, result);
                        self.taken.insert(noted, taken.clone());
                        pending.push((Key::Notes(noted), taken.clone()));
                    }
                    Some(takers) => {
                        if takers.insert(key) {
                            *self.results.get_mut(&noted).expect("results") += result;
                        }
                    }
                }
            }
        }
    }

    /// `drop`: forget the notes `holder` holds, and those of every answer no result takes any
    /// more.
    #[allow(clippy::should_implement_trait)]
    pub fn drop(&mut self, holder: impl Into<Key>, notes: Option<&Notes<JsModel>>) {
        let Some(notes) = notes else { return };
        let mut released = self.pull_every_read(normalized(holder.into()), notes);
        while let Some(noted) = released.pop() {
            if self.takers.contains_key(&noted) && !self.taken_by_a_result(noted) {
                self.takers.remove(&noted);
                self.results.remove(&noted);
                let taken = self.taken.remove(&noted).expect("taken notes");
                released.extend(self.pull_every_read(Key::Notes(noted), &taken));
            }
        }
    }

    /// `_taken_by_a_result`.
    fn taken_by_a_result(&self, noted: usize) -> bool {
        if self.results[&noted] != 0 {
            return true;
        }
        let mut taken = false;
        let mut seen: HashSet<usize> = HashSet::from([noted]);
        let mut pending = vec![noted];
        while let Some(current) = pending.pop() {
            for holder in &self.takers[&current] {
                let Key::Notes(holder) = *holder else { continue };
                if seen.contains(&holder) {
                    continue;
                }
                seen.insert(holder);
                if self.results[&holder] != 0 {
                    taken = true;
                } else {
                    pending.push(holder);
                }
            }
        }
        taken
    }

    /// `_pull_every_read`.
    fn pull_every_read(&mut self, key: Key, notes: &Notes<JsModel>) -> Vec<usize> {
        let notes = notes.borrow();
        for (subject, kind) in notes.reads() {
            if let Some(entries) = self.subjects.get_mut(&kind) {
                pull(entries, &SubjectKey::of(&subject), key);
            }
        }
        for looked in &notes.units {
            pull(&mut self.units, looked, key);
        }
        for fact in &notes.facts {
            pull(&mut self.facts, fact, key);
        }
        self.whole.shift_remove(&key);
        let result = key.is_result() as i64;
        let mut released = Vec::new();
        for taken in notes.taken.values() {
            let noted = notes_id(taken);
            if let Some(takers) = self.takers.get_mut(&noted) {
                if takers.shift_remove(&key) {
                    *self.results.get_mut(&noted).expect("results") -= result;
                    released.push(noted);
                }
            }
        }
        released
    }

    /// `states_named`.
    pub fn states_named(&self) -> HashSet<ReportKind> {
        let mut named = HashSet::new();
        for (kind, entries) in &self.subjects {
            if !entries.is_empty() {
                named.extend(NOTED[*kind as usize].reported.iter().map(|r| r.state));
            }
        }
        for fact in self.facts.keys() {
            if let Some(reported) = facts_reported(*fact) {
                named.insert(reported.state);
            }
        }
        named
    }

    /// `held`.
    pub fn held(&self, subject: &Subject<JsModel>, kind: ReadKind) -> Option<&Held> {
        self.subjects.get(&kind).and_then(|entries| entries.get(&SubjectKey::of(subject)))
    }

    /// `owners_of`: the results `holders` are, or that took notes from them.
    pub fn owners_of<I: std::borrow::Borrow<Key>>(&self, holders: impl IntoIterator<Item = I>) -> HashSet<Owner> {
        let mut found = HashSet::new();
        let mut seen: HashSet<usize> = HashSet::new();
        let mut pending: Vec<Key> = holders.into_iter().map(|k| *k.borrow()).collect();
        while let Some(holder) = pending.pop() {
            match holder {
                Key::Notes(noted) => {
                    if seen.insert(noted) {
                        if let Some(takers) = self.takers.get(&noted) {
                            pending.extend(takers.iter().copied());
                        }
                    }
                }
                Key::Owner(h, node) => {
                    found.insert((h, node));
                }
                Key::Part(node) => {
                    found.insert((Holder::Part, node));
                }
            }
        }
        found
    }

    /// `holdings`.
    pub fn holdings(&self) -> HashMap<Where, HashMap<Owner, KindSet>> {
        let mut owned: HashMap<Where, HashMap<Owner, KindSet>> = HashMap::new();
        let add = |owned: &mut HashMap<Where, HashMap<Owner, KindSet>>, place: Where, holder: Key, kinds: KindSet| {
            let entry = owned.entry(place).or_default();
            for owner in self.owners_of([holder]) {
                let had = entry.get(&owner).copied().unwrap_or_default();
                entry.insert(owner, had.union(kinds));
            }
        };
        for (kind, held_of) in &self.subjects {
            for (subject, held) in held_of {
                for holder in held {
                    add(&mut owned, Where::Subject(subject.clone()), *holder, KindSet::of(&[*kind]));
                }
            }
        }
        for (unit, held) in &self.units {
            for holder in held {
                add(&mut owned, Where::Unit(*unit), *holder, KindSet::EMPTY);
            }
        }
        for (fact, held) in &self.facts {
            for holder in held {
                add(&mut owned, Where::Fact(*fact), *holder, KindSet::EMPTY);
            }
        }
        for holder in &self.whole {
            add(&mut owned, Where::Whole, *holder, KindSet::EMPTY);
        }
        owned
    }
}

fn normalized(key: Key) -> Key {
    match key {
        Key::Owner(Holder::Part, node) => Key::Part(node),
        other => other,
    }
}

/// `KeptAnswers`: the answers a state kept across edits keeps for one question about nodes, each
/// with the notes of what working it out read, indexed under `(holder, node)`. The methods take
/// `&self` (the answers live behind `RefCell`s and no borrow is held while an answer is worked
/// out); the tree is handed through to the computation.
pub struct KeptAnswers<A: Clone> {
    answers: RefCell<NotedAnswers<NodeId, A, JsModel>>,
    index: Rc<RefCell<NoteIndex>>,
    holder: Holder,
    unsettled: RefCell<Vec<NodeId>>,
}

impl<A: Clone> KeptAnswers<A> {
    pub fn new(index: Rc<RefCell<NoteIndex>>, holder: Holder) -> KeptAnswers<A> {
        KeptAnswers { answers: RefCell::new(NotedAnswers::new()), index, holder, unsettled: RefCell::new(Vec::new()) }
    }

    /// The index the notes are held in.
    pub fn index(&self) -> &Rc<RefCell<NoteIndex>> {
        &self.index
    }

    fn key(&self, node: NodeId) -> Key {
        Key::of((self.holder, node))
    }

    /// `NotedAnswers.answer`, without a borrow held across the computation; whether it was new.
    fn work_out(&self, tree: &mut JsTree, node: NodeId, compute: &mut dyn FnMut(&mut JsTree, &Notes<JsModel>) -> A) -> (A, bool) {
        let kept = self.answers.borrow().kept(&node);
        let (answer, notes, new) = match kept {
            Some((answer, notes)) => (answer, notes, false),
            None => {
                let notes = new_notes::<JsModel>();
                let answer = {
                    let _frame = noting(&notes);
                    compute(tree, &notes)
                };
                self.answers.borrow_mut().keep(node, answer.clone(), notes.clone());
                (answer, notes, true)
            }
        };
        take(&notes);
        (answer, new)
    }

    /// `answer`.
    pub fn answer(
        &self,
        tree: &mut JsTree,
        node: NodeId,
        compute: &mut dyn FnMut(&mut JsTree, &Notes<JsModel>) -> A,
        unit_of: &dyn Fn(&JsTree, NodeId) -> Option<NodeId>,
        taken: Option<&mut dyn FnMut(&A)>,
    ) -> A {
        let (answer, new) = self.work_out(tree, node, compute);
        if new {
            let kept = self.answers.borrow().kept(&node);
            if let Some((_, notes)) = kept {
                let tree = &*tree;
                settle_every_standing(Some(&notes), &mut |n| unit_of(tree, n));
                self.index.borrow_mut().take(self.key(node), Some(&notes));
                if let Some(taken) = taken {
                    taken(&answer);
                }
            }
        }
        answer
    }

    /// `answer_unsettled`.
    pub fn answer_unsettled(&self, tree: &mut JsTree, node: NodeId, compute: &mut dyn FnMut(&mut JsTree, &Notes<JsModel>) -> A) -> A {
        if !self.answers.borrow().contains(&node) {
            self.unsettled.borrow_mut().push(node);
        }
        self.work_out(tree, node, compute).0
    }

    /// `unsettled`.
    pub fn unsettled(&self) -> Vec<(NodeId, Notes<JsModel>)> {
        let answers = self.answers.borrow();
        self.unsettled.borrow().iter().filter_map(|n| answers.kept(n).map(|(_, notes)| (*n, notes))).collect()
    }

    /// `settle`.
    pub fn settle(&self, tree: &JsTree, unit_of: &dyn Fn(&JsTree, NodeId) -> Option<NodeId>) {
        let unsettled = std::mem::take(&mut *self.unsettled.borrow_mut());
        for node in unsettled {
            let kept = self.answers.borrow().kept(&node);
            if let Some((_, notes)) = kept {
                settle_every_standing(Some(&notes), &mut |n| unit_of(tree, n));
                self.index.borrow_mut().take(self.key(node), Some(&notes));
            }
        }
    }

    /// `kept`.
    pub fn kept(&self, node: NodeId) -> Option<(A, Notes<JsModel>)> {
        self.answers.borrow().kept(&node)
    }

    /// `keep`.
    pub fn keep(&self, tree: &JsTree, node: NodeId, answer: A, notes: Notes<JsModel>, unit_of: &dyn Fn(&JsTree, NodeId) -> Option<NodeId>) {
        self.forget(node);
        settle_every_standing(Some(&notes), &mut |n| unit_of(tree, n));
        self.answers.borrow_mut().keep(node, answer, notes.clone());
        self.index.borrow_mut().take(self.key(node), Some(&notes));
    }

    /// `forget`.
    pub fn forget(&self, node: NodeId) -> Option<(A, Notes<JsModel>)> {
        let held = self.answers.borrow().kept(&node);
        if let Some((_, notes)) = &held {
            self.answers.borrow_mut().forget(&node);
            self.index.borrow_mut().drop(self.key(node), Some(notes));
        }
        held
    }

    /// `index_into`.
    pub fn index_into(&self, index: &mut NoteIndex) {
        let answers = self.answers.borrow();
        for node in answers.keys() {
            if let Some((_, notes)) = answers.kept(node) {
                index.take(self.key(*node), Some(&notes));
            }
        }
    }

    /// `__contains__`.
    pub fn contains(&self, node: NodeId) -> bool {
        self.answers.borrow().contains(&node)
    }

    /// `__iter__`.
    pub fn nodes(&self) -> Vec<NodeId> {
        self.answers.borrow().keys().copied().collect()
    }

    /// `__len__`.
    pub fn len(&self) -> usize {
        self.answers.borrow().len()
    }

    pub fn is_empty(&self) -> bool {
        self.answers.borrow().is_empty()
    }
}

fn first_failing(tree: &mut JsTree, reads: impl IntoIterator<Item = NodeId>, passes: &mut dyn FnMut(&mut JsTree, NodeId) -> bool) -> Option<NodeId> {
    reads.into_iter().find(|read| !passes(tree, *read))
}

/// `KeptReadTest`: a test over the reads of the bindings a state kept across edits asks it of.
/// The methods take `&self` (the parts live behind `RefCell`s, none borrowed while a read is
/// asked).
pub struct KeptReadTest {
    pub reads: KeptAnswers<bool>,
    pub failing: RefCell<IndexMap<BindingId, Option<NodeId>>>,
    asked: RefCell<IndexMap<NodeId, BindingId>>,
    asked_of: RefCell<IndexMap<BindingId, IndexSet<NodeId>>>,
}

impl KeptReadTest {
    pub fn new(index: Rc<RefCell<NoteIndex>>, holder: Holder) -> KeptReadTest {
        KeptReadTest {
            reads: KeptAnswers::new(index, holder),
            failing: RefCell::new(IndexMap::new()),
            asked: RefCell::new(IndexMap::new()),
            asked_of: RefCell::new(IndexMap::new()),
        }
    }

    /// `binding in test.failing`: whether the binding was asked.
    pub fn is_failing(&self, binding: BindingId) -> bool {
        self.failing.borrow().contains_key(&binding)
    }

    /// `passes`.
    pub fn passes(
        &self,
        tree: &mut JsTree,
        binding: BindingId,
        read: NodeId,
        compute: &mut dyn FnMut(&mut JsTree, &Notes<JsModel>) -> bool,
        unit_of: &dyn Fn(&JsTree, NodeId) -> Option<NodeId>,
    ) -> bool {
        let other = self.asked.borrow().get(&read).is_some_and(|b| *b != binding);
        if other {
            self.forget_read(read);
        }
        self.asked.borrow_mut().insert(read, binding);
        self.asked_of.borrow_mut().entry(binding).or_default().insert(read);
        self.reads.answer(tree, read, compute, unit_of, None)
    }

    /// `forget`.
    pub fn forget(&self, binding: BindingId) {
        self.failing.borrow_mut().shift_remove(&binding);
        let reads = self.asked_of.borrow_mut().shift_remove(&binding).unwrap_or_default();
        for read in reads {
            self.asked.borrow_mut().shift_remove(&read);
            self.reads.forget(read);
        }
    }

    /// `_forget_read`.
    fn forget_read(&self, read: NodeId) -> Option<BindingId> {
        self.reads.forget(read);
        let binding = self.asked.borrow_mut().shift_remove(&read);
        if let Some(b) = binding {
            if let Some(reads) = self.asked_of.borrow_mut().get_mut(&b) {
                reads.shift_remove(&read);
            }
        }
        binding
    }

    /// `holds`: whether every read of `binding` (`arena[binding].reads`) passes the test.
    pub fn holds(&self, tree: &mut JsTree, arena: &Arena, binding: BindingId, passes: &mut dyn FnMut(&mut JsTree, NodeId) -> bool) -> bool {
        let known = self.failing.borrow().contains_key(&binding);
        if !known {
            let reads = arena[binding].reads.clone();
            let failing = first_failing(tree, reads, passes);
            self.failing.borrow_mut().insert(binding, failing);
        }
        self.failing.borrow()[&binding].is_none()
    }

    /// `update`: bring the test up to the update `report` reports; the bindings whose answer
    /// changed.
    pub fn update(
        &self,
        tree: &mut JsTree,
        model: &SemanticModel,
        report: &ModelChange<JsModel>,
        reached: impl IntoIterator<Item = NodeId>,
        anew: &IndexMap<BindingId, IndexSet<NodeId>>,
        passes: &mut dyn FnMut(&mut JsTree, BindingId, NodeId) -> bool,
    ) -> Vec<BindingId> {
        for binding in &report.dropped_bindings {
            self.forget(*binding);
        }
        let mut forgotten: IndexMap<BindingId, Vec<NodeId>> = IndexMap::new();
        for read in reached {
            if let Some(asker) = self.forget_read(read) {
                if self.failing.borrow().contains_key(&asker) {
                    forgotten.entry(asker).or_default().push(read);
                }
            }
        }
        let mut recorded: IndexMap<BindingId, Vec<NodeId>> = IndexMap::new();
        for (binding, units) in anew {
            if self.failing.borrow().contains_key(binding) {
                recorded.insert(*binding, units.iter().flat_map(|u| model.reads_in(tree, *u, *binding)).collect());
            }
        }
        let judged: IndexSet<BindingId> =
            report.rejudged_bindings.iter().copied().filter(|b| self.failing.borrow().contains_key(b)).collect();
        let mut changed = Vec::new();
        let asked_all: IndexSet<BindingId> = forgotten.keys().chain(recorded.keys()).chain(judged.iter()).copied().collect();
        for asked in asked_all {
            let reads = model.arena[asked].reads.clone();
            let mut asks = |tree: &mut JsTree, read: NodeId| passes(tree, asked, read);
            let before = self.failing.borrow()[&asked];
            if let Some(b) = before {
                if reads.contains(&b) && !asks(tree, b) {
                    continue;
                }
            }
            let now = if before.is_some() || judged.contains(&asked) {
                first_failing(tree, reads.iter().copied(), &mut asks)
            } else {
                let mut candidates = recorded.get(&asked).cloned().unwrap_or_default();
                if let Some(again) = forgotten.get(&asked) {
                    if !again.is_empty() {
                        let current: HashSet<NodeId> = reads.iter().copied().collect();
                        candidates.extend(again.iter().copied().filter(|r| current.contains(r)));
                    }
                }
                first_failing(tree, candidates, &mut asks)
            };
            self.failing.borrow_mut().insert(asked, now);
            if now.is_none() != before.is_none() {
                changed.push(asked);
            }
        }
        changed
    }

    /// `agrees_with`.
    pub fn agrees_with(&self, fresh: &KeptReadTest) -> bool {
        let mine = self.failing.borrow();
        for (binding, failing) in fresh.failing.borrow().iter() {
            match mine.get(binding) {
                Some(m) if m.is_none() == failing.is_none() => {}
                _ => return false,
            }
        }
        let asked = self.asked.borrow();
        for (read, binding) in fresh.asked.borrow().iter() {
            if asked.get(read) != Some(binding) {
                continue;
            }
            if let (Some((kept, _)), Some((theirs, _))) = (self.reads.kept(*read), fresh.reads.kept(*read)) {
                if kept != theirs {
                    return false;
                }
            }
        }
        true
    }
}

/// `readers_of_the_code_of`: the holders whose notes read the code of one of `units`.
pub fn readers_of_the_code_of(tree: &JsTree, index: &NoteIndex, units: impl IntoIterator<Item = NodeId>) -> IndexSet<Key> {
    let mut found = IndexSet::new();
    let bodies: Vec<&HashMap<SubjectKey, Held>> = bodies().into_iter().filter_map(|k| index.subjects.get(&k)).collect();
    let mut climbed: HashSet<NodeId> = HashSet::new();
    for unit in units {
        found.extend(holders(index.units.get(&unit)));
        let mut cursor = Some(unit);
        while let Some(c) = cursor {
            if !climbed.insert(c) {
                break;
            }
            for walked in &bodies {
                found.extend(holders(walked.get(&SubjectKey::Node(c))));
            }
            cursor = tree.parent(c);
        }
    }
    found
}

/// `reached`: the results an update computes again, from what changed since they were computed.
/// `LookupError` (an `Err`) where what changed in the model or the records is not known, or the
/// notes name something only a report of a state the reader does not read names.
pub fn reached(index: &NoteIndex, tree: &JsTree, model: &SemanticModel, changed: &Changed<JsModel>, referenced: KindSet) -> Result<HashSet<Owner>> {
    let report = changed.known::<ModelChange<JsModel>>()?;
    let layer = changed.known::<RecordChange<JsModel>>()?;
    let layer_any = crate::scripts::js::analysis::changes::AnyReport::Record(layer.clone());
    let rebuilt: Vec<NodeId> = report.rebuilt_units.iter().chain(report.new_units.iter()).chain(report.relooked_units.iter()).copied().collect();
    let mut due: IndexSet<Key> = rebuilt.iter().map(|u| Key::Part(*u)).collect();
    let mut referencing: IndexSet<BindingId> = IndexSet::new();
    for kind in referenced.kinds() {
        for reported in &NOTED[kind as usize].reported {
            if reported.state == ReportKind::RecordChange {
                for subject in reported.subjects(&layer_any) {
                    if let Subject::Binding(b) = subject {
                        referencing.insert(b);
                    }
                }
            }
        }
    }
    for binding in referencing {
        due.extend(model.units_referencing(tree, binding).into_iter().map(Key::Part));
    }
    for kind in ReadKind::ALL {
        let Some(entries) = index.subjects.get(kind) else { continue };
        if entries.is_empty() {
            continue;
        }
        for reported in &NOTED[*kind as usize].reported {
            match changed.of_kind(reported.state)? {
                None => {
                    for held in entries.values() {
                        due.extend(held.iter().copied());
                    }
                }
                Some(of_state) => {
                    for subject in reported.subjects(&of_state) {
                        due.extend(holders(entries.get(&SubjectKey::of(&subject))));
                    }
                }
            }
        }
    }
    let code: Vec<NodeId> = rebuilt.iter().chain(report.dropped_units.iter()).chain(report.reheld_units.iter()).copied().collect();
    due.extend(readers_of_the_code_of(tree, index, code));
    // `FACTS_REPORTED`, in the order of its keys: the facts of the program, of the effect model,
    // of the built-ins check.
    let classes: [fn(&Fact) -> bool; 3] =
        [|f| matches!(f, Fact::Program(_)), |f| matches!(f, Fact::Effect(_)), |f| matches!(f, Fact::Tampering(_))];
    for is_of_class in classes {
        let facts: Vec<Fact> = index.facts.keys().copied().filter(|f| is_of_class(f)).collect();
        let Some(first) = facts.first() else { continue };
        let reported = facts_reported(*first).expect("a fact a report names");
        let facts: Vec<Fact> = match changed.of_kind(reported.state)? {
            None => facts,
            Some(of_state) => reported
                .subjects(&of_state)
                .into_iter()
                .filter_map(|s| if let Subject::Fact(f) = s { Some(f) } else { None })
                .collect(),
        };
        for fact in facts {
            due.extend(holders(index.facts.get(&fact)));
        }
    }
    due.extend(index.whole.iter().copied());
    Ok(index.owners_of(due))
}
