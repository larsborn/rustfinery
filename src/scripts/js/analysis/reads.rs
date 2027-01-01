//! A port of `refinery.lib.scripts.js.analysis.reads`: the ways in which the computation of one unit
//! of a JavaScript analysis reads what lies outside the unit.
//!
//! Port notes:
//! - Notes are shared and compared by identity in the reference, so they are held as
//!   [`Notes<M>`] = `Rc<RefCell<ReadNotes<M>>>`; `id(notes)` is the address of the `RefCell`.
//!   `ReadNotes.took` keeps the notes it took alive (an `Rc`); [`share`] makes a cycle, as in the
//!   reference, which the garbage collector of Python frees and `Rc` does not (the notes live as
//!   long as the thread).
//! - The subjects of reads (`Hashable`) are [`Subject`]: a binding, a node, a global name, or a
//!   fact (the subjects a report of facts names).
//! - `frozenset[ReadKind]` is [`KindSet`] (a bit set; the reference interns the sets to save
//!   memory, which a bit set does not need). Kinds of a set are listed in declaration order (the
//!   reference lists them in hash order, which varies per process).
//! - The stack of computations in progress (`_frames`, `_noted`) is per thread; the context managers
//!   `noting`, `noting_the_run`, `noting_outside_the_looks`, `apart` and `computing` return a
//!   [`Frame`] guard that pops the frame when dropped.
//! - The decorator `read_path` is [`read_path`] / [`read_path_answered`]: a read path function
//!   wraps its body in one of them, naming the kind of the read (for a `KindOf` read path the
//!   kind the call names, which the caller works out), its subject and its facts. The registry
//!   `_READ_PATHS` / `read_paths()` and the declaration checks of the decorator serve the read
//!   check of the test suite of the reference and are not ported.
//! - `NOTED`, `FACTS_REPORTED`, `PARTS_READ` and `KINDS_OF_GROUPS` are functions over the kinds;
//!   the subjects a report names are read by [`Reported::subjects`].

use std::any::Any;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::hash::Hash;
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::{IndexMap, IndexSet};

use super::super::model::JsTree;
use super::changes::{AnyReport, Fact, ModelTypes, Published, RecordGroup, ReportKind};
use crate::scripts::base::NodeId;

/// `ReadKind`: the kinds of fact a unit reads outside itself.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum ReadKind {
    Resolution,
    Values,
    Names,
    Unattributed,
    References,
    Owned,
    Callee,
    Calls,
    Program,
    Standing,
    Written,
    Run,
    Summary,
    Writers,
    OneFunction,
    Graph,
    Whole,
    Admitted,
}

impl ReadKind {
    pub const ALL: &'static [ReadKind] = &[
        ReadKind::Resolution,
        ReadKind::Values,
        ReadKind::Names,
        ReadKind::Unattributed,
        ReadKind::References,
        ReadKind::Owned,
        ReadKind::Callee,
        ReadKind::Calls,
        ReadKind::Program,
        ReadKind::Standing,
        ReadKind::Written,
        ReadKind::Run,
        ReadKind::Summary,
        ReadKind::Writers,
        ReadKind::OneFunction,
        ReadKind::Graph,
        ReadKind::Whole,
        ReadKind::Admitted,
    ];

    pub fn value(self) -> &'static str {
        match self {
            ReadKind::Resolution => "resolution",
            ReadKind::Values => "values",
            ReadKind::Names => "names",
            ReadKind::Unattributed => "unattributed",
            ReadKind::References => "references",
            ReadKind::Owned => "owned",
            ReadKind::Callee => "callee",
            ReadKind::Calls => "calls",
            ReadKind::Program => "program",
            ReadKind::Standing => "standing",
            ReadKind::Written => "written",
            ReadKind::Run => "run",
            ReadKind::Summary => "summary",
            ReadKind::Writers => "writers",
            ReadKind::OneFunction => "one_function",
            ReadKind::Graph => "graph",
            ReadKind::Whole => "whole",
            ReadKind::Admitted => "admitted",
        }
    }

    pub fn from_value(value: &str) -> Option<ReadKind> {
        Self::ALL.iter().copied().find(|k| k.value() == value)
    }

    fn bit(self) -> u32 {
        1 << (self as u32)
    }
}

/// `frozenset[ReadKind]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct KindSet(pub u32);

impl KindSet {
    pub const EMPTY: KindSet = KindSet(0);

    pub fn of(kinds: &[ReadKind]) -> KindSet {
        KindSet(kinds.iter().fold(0, |acc, k| acc | k.bit()))
    }

    /// `_EVERY_KIND`.
    pub fn every() -> KindSet {
        KindSet::of(ReadKind::ALL)
    }

    pub fn contains(self, kind: ReadKind) -> bool {
        self.0 & kind.bit() != 0
    }

    pub fn with(self, kind: ReadKind) -> KindSet {
        KindSet(self.0 | kind.bit())
    }

    pub fn union(self, other: KindSet) -> KindSet {
        KindSet(self.0 | other.0)
    }

    pub fn minus(self, other: KindSet) -> KindSet {
        KindSet(self.0 & !other.0)
    }

    pub fn is_disjoint(self, other: KindSet) -> bool {
        self.0 & other.0 == 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The kinds held, in declaration order.
    pub fn kinds(self) -> Vec<ReadKind> {
        ReadKind::ALL.iter().copied().filter(|k| self.contains(*k)).collect()
    }
}

/// `_THE_RUN`.
pub const THE_RUN: KindSet = KindSet(1 << (ReadKind::Run as u32));

/// `_A_NAME_WHOLE`.
pub const A_NAME_WHOLE: &[ReadKind] = &[ReadKind::Resolution, ReadKind::Values, ReadKind::References];

/// What a read is of (`Hashable` in the reference).
pub enum Subject<M: ModelTypes> {
    Binding(M::Binding),
    Node(NodeId),
    Name(String),
    Fact(Fact),
}

impl<M: ModelTypes> Clone for Subject<M> {
    fn clone(&self) -> Self {
        match self {
            Subject::Binding(b) => Subject::Binding(b.clone()),
            Subject::Node(n) => Subject::Node(*n),
            Subject::Name(s) => Subject::Name(s.clone()),
            Subject::Fact(f) => Subject::Fact(*f),
        }
    }
}

impl<M: ModelTypes> PartialEq for Subject<M> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Subject::Binding(a), Subject::Binding(b)) => a == b,
            (Subject::Node(a), Subject::Node(b)) => a == b,
            (Subject::Name(a), Subject::Name(b)) => a == b,
            (Subject::Fact(a), Subject::Fact(b)) => a == b,
            _ => false,
        }
    }
}

impl<M: ModelTypes> Eq for Subject<M> {}

impl<M: ModelTypes> std::fmt::Debug for Subject<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Subject::Binding(b) => write!(f, "Binding({b:?})"),
            Subject::Node(n) => write!(f, "Node({n:?})"),
            Subject::Name(s) => write!(f, "Name({s:?})"),
            Subject::Fact(x) => write!(f, "Fact({x:?})"),
        }
    }
}

/// The fields of `ReadNotes` that keep reads (`_PLACES`): two maps (`_MAPS`) and four sets
/// (`_SETS`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Place {
    Bindings,
    Functions,
    Bodies,
    Units,
    Standing,
    Names,
}

impl Place {
    pub fn is_map(self) -> bool {
        matches!(self, Place::Bindings | Place::Functions)
    }

    pub fn name(self) -> &'static str {
        match self {
            Place::Bindings => "bindings",
            Place::Functions => "functions",
            Place::Bodies => "bodies",
            Place::Units => "units",
            Place::Standing => "standing",
            Place::Names => "names",
        }
    }
}

/// Notes shared by identity.
pub type Notes<M> = Rc<RefCell<ReadNotes<M>>>;

/// A new, empty [`Notes`].
pub fn new_notes<M: ModelTypes>() -> Notes<M> {
    Rc::new(RefCell::new(ReadNotes::default()))
}

/// `id(notes)`.
pub fn notes_id<M: ModelTypes>(notes: &Notes<M>) -> usize {
    notes.as_ptr() as usize
}

/// `ReadNotes`.
pub struct ReadNotes<M: ModelTypes> {
    pub bindings: IndexMap<M::Binding, KindSet>,
    pub functions: IndexMap<NodeId, KindSet>,
    pub bodies: IndexSet<NodeId>,
    pub units: IndexSet<NodeId>,
    pub standing: IndexSet<NodeId>,
    pub names: IndexSet<String>,
    pub facts: BTreeSet<Fact>,
    pub whole: bool,
    pub taken: IndexMap<usize, Notes<M>>,
}

impl<M: ModelTypes> Default for ReadNotes<M> {
    fn default() -> Self {
        ReadNotes {
            bindings: IndexMap::new(),
            functions: IndexMap::new(),
            bodies: IndexSet::new(),
            units: IndexSet::new(),
            standing: IndexSet::new(),
            names: IndexSet::new(),
            facts: BTreeSet::new(),
            whole: false,
            taken: IndexMap::new(),
        }
    }
}

fn kept_place(kind: ReadKind) -> Place {
    match NOTED[kind as usize].kept {
        Some(place) => place,
        None => panic!("TypeError: a read of the {} is noted as the facts it names, not of a subject", kind.value()),
    }
}

impl<M: ModelTypes> ReadNotes<M> {
    pub fn new() -> Self {
        Self::default()
    }

    fn set_mut(&mut self, place: Place) -> &mut IndexSet<NodeId> {
        match place {
            Place::Bodies => &mut self.bodies,
            Place::Units => &mut self.units,
            Place::Standing => &mut self.standing,
            _ => unreachable!(),
        }
    }

    fn set_ref(&self, place: Place) -> &IndexSet<NodeId> {
        match place {
            Place::Bodies => &self.bodies,
            Place::Units => &self.units,
            Place::Standing => &self.standing,
            _ => unreachable!(),
        }
    }

    /// `read`: note a read of the fact of kind `kind` about `subject` where the table keeps it.
    pub fn read(&mut self, subject: Subject<M>, kind: ReadKind) {
        let place = kept_place(kind);
        match (place, subject) {
            (Place::Bindings, Subject::Binding(b)) => {
                let kinds = self.bindings.entry(b).or_default();
                *kinds = kinds.with(kind);
            }
            (Place::Functions, Subject::Node(n)) => {
                let kinds = self.functions.entry(n).or_default();
                *kinds = kinds.with(kind);
            }
            (Place::Names, Subject::Name(s)) => {
                self.names.insert(s);
            }
            (Place::Bodies | Place::Units | Place::Standing, Subject::Node(n)) => {
                self.set_mut(place).insert(n);
            }
            (place, subject) => panic!("a read of the {} keeps no {subject:?} in {}", kind.value(), place.name()),
        }
    }

    /// `read_name`.
    pub fn read_name(&mut self, binding: &M::Binding) {
        for kind in A_NAME_WHOLE {
            self.read(Subject::Binding(binding.clone()), *kind);
        }
    }

    /// `reads`: every read of a subject these notes note themselves.
    pub fn reads(&self) -> Vec<(Subject<M>, ReadKind)> {
        let mut out = Vec::new();
        for (place, kind) in KEPT_ALONE {
            match place {
                Place::Names => out.extend(self.names.iter().map(|s| (Subject::Name(s.clone()), *kind))),
                _ => out.extend(self.set_ref(*place).iter().map(|n| (Subject::Node(*n), *kind))),
            }
        }
        for (binding, kinds) in &self.bindings {
            for kind in kinds.kinds() {
                out.push((Subject::Binding(binding.clone()), kind));
            }
        }
        for (function, kinds) in &self.functions {
            for kind in kinds.kinds() {
                out.push((Subject::Node(*function), kind));
            }
        }
        out
    }

    /// `noted`.
    pub fn noted(&self, subject: &Subject<M>, kind: ReadKind) -> bool {
        let place = kept_place(kind);
        match (place, subject) {
            (Place::Bindings, Subject::Binding(b)) => self.bindings.get(b).is_some_and(|k| k.contains(kind)),
            (Place::Functions, Subject::Node(n)) => self.functions.get(n).is_some_and(|k| k.contains(kind)),
            (Place::Names, Subject::Name(s)) => self.names.contains(s),
            (Place::Bodies | Place::Units | Place::Standing, Subject::Node(n)) => self.set_ref(place).contains(n),
            _ => false,
        }
    }

    fn any_place(&self) -> bool {
        !self.bindings.is_empty()
            || !self.functions.is_empty()
            || !self.bodies.is_empty()
            || !self.units.is_empty()
            || !self.standing.is_empty()
            || !self.names.is_empty()
    }

    /// The property `only_facts`.
    pub fn only_facts(&self) -> bool {
        !self.facts.is_empty() && !(self.whole || !self.taken.is_empty() || self.any_place())
    }

    /// `looked_at`.
    pub fn looked_at(&mut self, unit: NodeId) {
        self.units.insert(unit);
    }

    /// `read_facts`.
    pub fn read_facts(&mut self, facts: impl IntoIterator<Item = Fact>) {
        self.facts.extend(facts);
    }

    /// `took`: `other` is held by identity; taking the notes themselves does nothing.
    pub fn took(&mut self, other: &Notes<M>) {
        let id = notes_id(other);
        if id == self as *const ReadNotes<M> as usize || self.taken.contains_key(&id) {
            return;
        }
        self.taken.insert(id, other.clone());
    }

    /// `leave_out`.
    pub fn leave_out<'a>(&mut self, bindings: impl IntoIterator<Item = &'a M::Binding>, kinds: KindSet)
    where
        M::Binding: 'a,
    {
        if self.bindings.is_empty() {
            return;
        }
        for binding in bindings {
            let Some(held) = self.bindings.get(binding).copied() else { continue };
            if held.is_disjoint(kinds) {
                continue;
            }
            let rest = held.minus(kinds);
            if rest.is_empty() {
                self.bindings.shift_remove(binding);
            } else {
                self.bindings.insert(binding.clone(), rest);
            }
        }
    }

    /// `settle_standing`.
    pub fn settle_standing(&mut self, unit_of: &mut dyn FnMut(NodeId) -> Option<NodeId>) {
        let standing = std::mem::take(&mut self.standing);
        for node in standing {
            if let Some(unit) = unit_of(node) {
                self.looked_at(unit);
            }
        }
    }

    /// `__bool__`.
    pub fn is_nonempty(&self) -> bool {
        !self.facts.is_empty() || self.whole || !self.taken.is_empty() || self.any_place()
    }

    /// `_own` compared as the reference compares the tuple (dicts and sets by content).
    fn own_equal(&self, other: &ReadNotes<M>) -> bool {
        fn map_eq<K: Hash + Eq>(a: &IndexMap<K, KindSet>, b: &IndexMap<K, KindSet>) -> bool {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k) == Some(v))
        }
        fn set_eq<K: Hash + Eq>(a: &IndexSet<K>, b: &IndexSet<K>) -> bool {
            a.len() == b.len() && a.iter().all(|k| b.contains(k))
        }
        map_eq(&self.bindings, &other.bindings)
            && map_eq(&self.functions, &other.functions)
            && set_eq(&self.bodies, &other.bodies)
            && set_eq(&self.units, &other.units)
            && set_eq(&self.standing, &other.standing)
            && set_eq(&self.names, &other.names)
            && self.facts == other.facts
            && self.whole == other.whole
    }
}

/// `ReadNotes.closure`: the notes and every note they took, each once, the notes taken last first.
pub fn closure<M: ModelTypes>(notes: &Notes<M>) -> Vec<Notes<M>> {
    let mut seen: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut pending = vec![notes.clone()];
    let mut out = Vec::new();
    while let Some(item) = pending.pop() {
        if !seen.insert(notes_id(&item)) {
            continue;
        }
        pending.extend(item.borrow().taken.values().cloned());
        out.push(item);
    }
    out
}

/// `ReadNotes.every_fact`.
pub fn every_fact<M: ModelTypes>(notes: &Notes<M>) -> BTreeSet<Fact> {
    let mut facts = BTreeSet::new();
    for item in closure(notes) {
        facts.extend(item.borrow().facts.iter().copied());
    }
    facts
}

/// `ReadNotes.flattened`.
pub fn flattened<M: ModelTypes>(notes: &Notes<M>) -> ReadNotes<M> {
    let mut flat = ReadNotes::default();
    for item in closure(notes) {
        let item = item.borrow();
        for (subject, kinds) in &item.bindings {
            let joined = flat.bindings.entry(subject.clone()).or_default();
            *joined = joined.union(*kinds);
        }
        for (subject, kinds) in &item.functions {
            let joined = flat.functions.entry(*subject).or_default();
            *joined = joined.union(*kinds);
        }
        flat.bodies.extend(item.bodies.iter().copied());
        flat.units.extend(item.units.iter().copied());
        flat.standing.extend(item.standing.iter().copied());
        flat.names.extend(item.names.iter().cloned());
        flat.facts.extend(item.facts.iter().copied());
        flat.whole = flat.whole || item.whole;
    }
    flat
}

/// `ReadNotes.uncovered`. `scope_node` answers `binding.scope.node` (see [`covers`]).
pub fn uncovered<M: ModelTypes>(tree: &JsTree, notes: &Notes<M>, scope_node: &dyn Fn(&M::Binding) -> NodeId) -> ReadNotes<M> {
    let flat = flattened(notes);
    let reads = flat.reads();
    let walked: IndexSet<NodeId> = reads
        .iter()
        .filter(|(_, kind)| NOTED[*kind as usize].body)
        .filter_map(|(subject, _)| match subject {
            Subject::Node(n) => Some(*n),
            _ => None,
        })
        .collect();
    if walked.is_empty() {
        return flat;
    }
    let mut left = ReadNotes { facts: flat.facts.clone(), whole: flat.whole, ..ReadNotes::default() };
    for (subject, kind) in reads {
        if !covers(tree, &walked, &subject, kind, scope_node) {
            left.read(subject, kind);
        }
    }
    for unit in &flat.units {
        if !at_or_below(tree, Some(*unit), &walked) {
            left.looked_at(*unit);
        }
    }
    left
}

/// `ReadNotes.__eq__`: equal where they note the same reads, the notes taken counted as their own.
pub fn notes_equal<M: ModelTypes>(a: &Notes<M>, b: &Notes<M>) -> bool {
    flattened(a).own_equal(&flattened(b))
}

/// `_at_or_below`.
pub fn at_or_below(tree: &JsTree, node: Option<NodeId>, bodies: &IndexSet<NodeId>) -> bool {
    let mut node = node;
    while let Some(n) = node {
        if bodies.contains(&n) {
            return true;
        }
        node = tree.parent(n);
    }
    false
}

/// `covers`. `scope_node` answers `binding.scope.node` (W3a: the model's arena knows it, e.g.
/// `&|b| model.arena[model.arena[*b].scope].node`).
pub fn covers<M: ModelTypes>(
    tree: &JsTree,
    walked: &IndexSet<NodeId>,
    subject: &Subject<M>,
    kind: ReadKind,
    scope_node: &dyn Fn(&M::Binding) -> NodeId,
) -> bool {
    let noted = &NOTED[kind as usize];
    let Some(stands) = noted.stands else { return false };
    let node = match (stands, subject) {
        (Stands::ScopeOf, Subject::Binding(b)) => scope_node(b),
        (Stands::Itself, Subject::Node(n)) => *n,
        _ => return false,
    };
    let node = if noted.body { tree.parent(node) } else { Some(node) };
    at_or_below(tree, node, walked)
}

/// `settle_every_standing`.
pub fn settle_every_standing<M: ModelTypes>(notes: Option<&Notes<M>>, unit_of: &mut dyn FnMut(NodeId) -> Option<NodeId>) {
    let Some(notes) = notes else { return };
    for item in closure(notes) {
        item.borrow_mut().settle_standing(unit_of);
    }
}

/// `PARTS_READ`.
pub fn parts_read(kind: ReadKind) -> Option<Published> {
    Some(match kind {
        ReadKind::Resolution => Published::DECLARED | Published::DYNAMIC_REFS | Published::REACHED | Published::READ_AT_ALL,
        ReadKind::Values => {
            Published::DECLARED | Published::WRITES | Published::INDEFINITE_WRITES | Published::DYNAMIC_REFS | Published::STORED
        }
        ReadKind::References => Published::READS | Published::WRITES | Published::INDEFINITE_WRITES | Published::DYNAMIC_REFS,
        ReadKind::Owned => Published::DECLARED | Published::READS | Published::WRITES | Published::STORED,
        _ => return None,
    })
}

/// `KINDS_OF_GROUPS`.
pub const KINDS_OF_GROUPS: &[(RecordGroup, ReadKind)] = &[
    (RecordGroup::RESOLUTION, ReadKind::Resolution),
    (RecordGroup::VALUES, ReadKind::Values),
    (RecordGroup::OWNED, ReadKind::Owned),
    (RecordGroup::NAMES, ReadKind::Names),
    (RecordGroup::UNATTRIBUTED, ReadKind::Unattributed),
    (RecordGroup::ONE_FUNCTION, ReadKind::OneFunction),
];

/// What gives, for one report, the subjects whose reads it changed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReportedSubjects {
    /// `_published(kind)`: the bindings whose published parts meet these.
    Published(Published),
    /// `_grouped(kind)`: the bindings whose changed groups meet this one.
    Grouped(RecordGroup),
    /// `_MOVED`: the bindings of `moved_units`, then the rejudged bindings.
    Moved,
    /// `_DROPPED`: the dropped bindings.
    Dropped,
    /// `ScanChange.names`.
    ScanNames,
    /// `EffectChange.runs`.
    EffectRuns,
    /// `EffectChange.writers`.
    EffectWriters,
    /// `FlowChange.graphs`.
    FlowGraphs,
    /// `ModelChange.facts`.
    ModelFacts,
    /// `EffectChange.facts`.
    EffectFacts,
    /// `TamperingChange.facts`.
    TamperingFacts,
}

/// `Reported`: where the reports of one state name a change of what reads of one kind read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reported {
    pub state: ReportKind,
    pub subjects: ReportedSubjects,
}

impl Reported {
    /// `reported.subjects(report)`; nothing for a report of another state.
    pub fn subjects<M: ModelTypes>(&self, report: &AnyReport<M>) -> Vec<Subject<M>> {
        use ReportedSubjects as R;
        match (self.subjects, report) {
            (R::Published(parts), AnyReport::Model(r)) => r
                .published_bindings
                .iter()
                .filter(|(_, p)| p.intersects(parts))
                .map(|(b, _)| Subject::Binding(b.clone()))
                .collect(),
            (R::Grouped(group), AnyReport::Record(r)) => {
                r.groups.iter().filter(|(_, g)| g.intersects(group)).map(|(b, _)| Subject::Binding(b.clone())).collect()
            }
            (R::Moved, AnyReport::Model(r)) => r
                .moved_units
                .keys()
                .chain(r.rejudged_bindings.iter())
                .map(|b| Subject::Binding(b.clone()))
                .collect(),
            (R::Dropped, AnyReport::Model(r)) => r.dropped_bindings.iter().map(|b| Subject::Binding(b.clone())).collect(),
            (R::ScanNames, AnyReport::Scan(r)) => r.names.iter().map(|s| Subject::Name(s.clone())).collect(),
            (R::EffectRuns, AnyReport::Effect(r)) => r.runs.iter().map(|n| Subject::Node(*n)).collect(),
            (R::EffectWriters, AnyReport::Effect(r)) => r.writers.iter().map(|b| Subject::Binding(b.clone())).collect(),
            (R::FlowGraphs, AnyReport::Flow(r)) => r.graphs.iter().map(|n| Subject::Node(*n)).collect(),
            (R::ModelFacts, AnyReport::Model(r)) => r.facts.iter().map(|f| Subject::Fact(Fact::Program(*f))).collect(),
            (R::EffectFacts, AnyReport::Effect(r)) => r.facts.iter().map(|f| Subject::Fact(Fact::Effect(*f))).collect(),
            (R::TamperingFacts, AnyReport::Tampering(r)) => r.facts.iter().map(|f| Subject::Fact(Fact::Tampering(*f))).collect(),
            _ => Vec::new(),
        }
    }
}

/// `Noted.stands`: where the subject of a read stands in the tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stands {
    /// `_scope_of`: the node of the scope of the binding.
    ScopeOf,
    /// `_itself`: the node itself.
    Itself,
}

/// `Noted`: how the notes keep the reads of one kind, and what reaches them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Noted {
    pub kept: Option<Place>,
    pub reported: Vec<Reported>,
    pub body: bool,
    pub stands: Option<Stands>,
    pub around: bool,
}

fn published(kind: ReadKind) -> Reported {
    Reported { state: ReportKind::ModelChange, subjects: ReportedSubjects::Published(parts_read(kind).unwrap()) }
}

fn grouped(kind: ReadKind) -> Reported {
    let group = KINDS_OF_GROUPS.iter().find(|(_, k)| *k == kind).unwrap().0;
    Reported { state: ReportKind::RecordChange, subjects: ReportedSubjects::Grouped(group) }
}

const MOVED: Reported = Reported { state: ReportKind::ModelChange, subjects: ReportedSubjects::Moved };
const DROPPED: Reported = Reported { state: ReportKind::ModelChange, subjects: ReportedSubjects::Dropped };

fn binding(reported: Vec<Reported>) -> Noted {
    let mut reported = reported;
    reported.push(DROPPED);
    Noted { kept: Some(Place::Bindings), reported, body: false, stands: Some(Stands::ScopeOf), around: false }
}

fn plain(kept: Option<Place>) -> Noted {
    Noted { kept, reported: Vec::new(), body: false, stands: None, around: false }
}

/// `NOTED`, indexed by `ReadKind as usize`.
pub static NOTED: LazyLock<Vec<Noted>> = LazyLock::new(|| {
    use ReadKind as K;
    ReadKind::ALL
        .iter()
        .map(|kind| match kind {
            K::Resolution => binding(vec![published(K::Resolution), grouped(K::Resolution)]),
            K::Values => binding(vec![published(K::Values), grouped(K::Values)]),
            K::Names => binding(vec![grouped(K::Names)]),
            K::Unattributed => binding(vec![grouped(K::Unattributed)]),
            K::References => binding(vec![published(K::References), MOVED]),
            K::Owned => binding(vec![published(K::Owned), MOVED, grouped(K::Owned)]),
            K::Callee => Noted { kept: Some(Place::Bodies), reported: Vec::new(), body: true, stands: Some(Stands::Itself), around: false },
            K::Calls => plain(None),
            K::Program => plain(None),
            K::Standing => Noted { kept: Some(Place::Standing), reported: Vec::new(), body: false, stands: Some(Stands::Itself), around: true },
            K::Written => Noted {
                reported: vec![Reported { state: ReportKind::ScanChange, subjects: ReportedSubjects::ScanNames }],
                ..plain(Some(Place::Names))
            },
            K::Run => plain(None),
            K::Summary => Noted {
                reported: vec![Reported { state: ReportKind::EffectChange, subjects: ReportedSubjects::EffectRuns }],
                ..plain(Some(Place::Functions))
            },
            K::Writers => Noted {
                reported: vec![Reported { state: ReportKind::EffectChange, subjects: ReportedSubjects::EffectWriters }, DROPPED],
                ..plain(Some(Place::Bindings))
            },
            K::OneFunction => binding(vec![grouped(K::OneFunction)]),
            K::Graph => Noted {
                reported: vec![Reported { state: ReportKind::FlowChange, subjects: ReportedSubjects::FlowGraphs }],
                stands: Some(Stands::Itself),
                ..plain(Some(Place::Functions))
            },
            K::Whole => plain(None),
            K::Admitted => plain(Some(Place::Functions)),
        })
        .collect()
});

/// The entry of `NOTED` for `kind`.
pub fn noted(kind: ReadKind) -> &'static Noted {
    &NOTED[kind as usize]
}

/// `FACTS_REPORTED`: which reports name a change of a fact of the kind of `fact`; `None` for the
/// facts of the run.
pub fn facts_reported(fact: Fact) -> Option<Reported> {
    match fact {
        Fact::Program(_) => Some(Reported { state: ReportKind::ModelChange, subjects: ReportedSubjects::ModelFacts }),
        Fact::Effect(_) => Some(Reported { state: ReportKind::EffectChange, subjects: ReportedSubjects::EffectFacts }),
        Fact::Tampering(_) => Some(Reported { state: ReportKind::TamperingChange, subjects: ReportedSubjects::TamperingFacts }),
        Fact::Run(_) => None,
    }
}

/// `_KEPT_ALONE`: for each set of `ReadNotes` that keeps the subjects of the reads of a kind, that
/// kind, in the order of `NOTED`.
pub const KEPT_ALONE: &[(Place, ReadKind)] = &[(Place::Bodies, ReadKind::Callee), (Place::Standing, ReadKind::Standing), (Place::Names, ReadKind::Written)];

// ------------------------------------------------------------------------------------------------
// The computations in progress
// ------------------------------------------------------------------------------------------------

type Watcher = Rc<dyn Fn(&dyn Any, Option<NodeId>, &dyn Any, KindSet) -> Box<dyn Any>>;

thread_local! {
    static FRAMES: RefCell<Vec<(Rc<dyn Any>, KindSet)>> = const { RefCell::new(Vec::new()) };
    static WATCHERS: RefCell<Vec<(usize, Watcher)>> = const { RefCell::new(Vec::new()) };
    static WATCHER_SERIAL: RefCell<usize> = const { RefCell::new(0) };
}

/// A frame of the stack of computations in progress; dropping it pops the frame (the end of the
/// `with` block of the reference). Watchers entered around a computation exit after it.
pub struct Frame {
    watched: Vec<Box<dyn Any>>,
}

impl Drop for Frame {
    fn drop(&mut self) {
        FRAMES.with(|frames| {
            frames.borrow_mut().pop();
        });
        while let Some(watched) = self.watched.pop() {
            drop(watched);
        }
    }
}

fn push_frame<M: ModelTypes>(notes: &Notes<M>, noted: KindSet) -> Frame {
    let erased: Rc<dyn Any> = notes.clone();
    FRAMES.with(|frames| frames.borrow_mut().push((erased, noted)));
    Frame { watched: Vec::new() }
}

/// The notes of the computation in progress and the kinds it notes, if any.
pub fn top<M: ModelTypes>() -> Option<(Notes<M>, KindSet)> {
    FRAMES.with(|frames| {
        let frames = frames.borrow();
        let (notes, kinds) = frames.last()?;
        let notes = notes.clone().downcast::<RefCell<ReadNotes<M>>>().expect("the notes of one model type");
        Some((notes, *kinds))
    })
}

/// The number of computations in progress.
pub fn depth() -> usize {
    FRAMES.with(|frames| frames.borrow().len())
}

/// `noting`.
pub fn noting<M: ModelTypes>(notes: &Notes<M>) -> Frame {
    push_frame(notes, KindSet::every())
}

/// `noting_the_run`.
pub fn noting_the_run<M: ModelTypes>(notes: &Notes<M>) -> Frame {
    push_frame(notes, THE_RUN)
}

/// `noting_outside_the_looks`.
pub fn noting_outside_the_looks<M: ModelTypes>(notes: &Notes<M>) -> Frame {
    push_frame(notes, KindSet::every())
}

/// `computing`: `model` is handed to the watchers only.
pub fn computing<M: ModelTypes>(model: &dyn Any, unit: Option<NodeId>, notes: &Notes<M>, left_out: KindSet) -> Frame {
    let watchers: Vec<Watcher> = WATCHERS.with(|w| w.borrow().iter().map(|(_, w)| w.clone()).collect());
    let mut watched = Vec::new();
    for watcher in watchers {
        watched.push(watcher(model, unit, notes as &dyn Any, left_out));
    }
    let mut frame = push_frame(notes, KindSet::every());
    frame.watched = watched;
    frame
}

/// `apart`.
pub fn apart<M: ModelTypes>() -> Frame {
    push_frame(&new_notes::<M>(), KindSet::EMPTY)
}

/// `watching`: enter `watcher` around every computation of a unit from now on; the answer stops
/// it (`stop_watching`).
pub fn watching(watcher: Watcher) -> usize {
    let serial = WATCHER_SERIAL.with(|s| {
        let mut s = s.borrow_mut();
        *s += 1;
        *s
    });
    WATCHERS.with(|w| w.borrow_mut().push((serial, watcher)));
    serial
}

/// What `watching` returns: stop the watcher.
pub fn stop_watching(serial: usize) {
    WATCHERS.with(|w| w.borrow_mut().retain(|(s, _)| *s != serial));
}

/// `take`.
pub fn take<M: ModelTypes>(notes: &Notes<M>) {
    if let Some((top, _)) = top::<M>() {
        top.borrow_mut().took(notes);
    }
}

/// `notes_the_run`.
pub fn notes_the_run() -> bool {
    FRAMES.with(|frames| frames.borrow().last().is_some_and(|(_, kinds)| kinds.contains(ReadKind::Run)))
}

/// `notes_the_code_around`.
pub fn notes_the_code_around() -> bool {
    FRAMES.with(|frames| frames.borrow().last().is_some_and(|(_, kinds)| kinds.contains(ReadKind::Standing)))
}

/// `read_the_code_of`.
pub fn read_the_code_of<M: ModelTypes>(unit: Option<NodeId>) {
    if let Some(unit) = unit {
        if notes_the_code_around() {
            if let Some((top, _)) = top::<M>() {
                top.borrow_mut().looked_at(unit);
            }
        }
    }
}

/// `read_the_name`.
pub fn read_the_name<M: ModelTypes>(binding: &M::Binding) {
    if let Some((top, _)) = top::<M>() {
        top.borrow_mut().read_name(binding);
    }
}

/// `read_the_code_in`.
pub fn read_the_code_in<M: ModelTypes>(notes: Option<&Notes<M>>) {
    if let Some(notes) = notes {
        if notes_the_code_around() {
            if let Some((top, _)) = top::<M>() {
                top.borrow_mut().took(notes);
            }
        }
    }
}

/// `share`.
pub fn share<M: ModelTypes>(notes: &Notes<M>) {
    if let Some((taker, _)) = top::<M>() {
        taker.borrow_mut().took(notes);
        if !Rc::ptr_eq(&taker, notes) {
            notes.borrow_mut().took(&taker);
        }
    }
}

/// The wrapper of a read path (`read_path(kind, subject, facts)`): note, in the computation in
/// progress where it notes reads of `kind`, the read of `subject` (none where `None`), the facts
/// `facts`, and that the whole program was read for `ReadKind::Whole`; then run `body`.
pub fn read_path<M: ModelTypes, R>(kind: ReadKind, subject: Option<Subject<M>>, facts: &[Fact], body: impl FnOnce() -> R) -> R {
    let _ = enter_read_path::<M>(kind, subject, facts);
    body()
}

/// A read path whose answer is a fact of its own (`read_path(..., yes=..., no=...)`): the facts
/// `yes` are noted where it answers true and `no` where it answers false, in the notes that were
/// in progress when it was called.
pub fn read_path_answered<M: ModelTypes>(
    kind: ReadKind,
    subject: Option<Subject<M>>,
    facts: &[Fact],
    yes: &[Fact],
    no: &[Fact],
    body: impl FnOnce() -> bool,
) -> bool {
    let notes = enter_read_path::<M>(kind, subject, facts);
    let answer = body();
    if let Some(notes) = notes {
        notes.borrow_mut().read_facts(if answer { yes } else { no }.iter().copied());
    }
    answer
}

/// What the wrapper of a read path notes before the call: the notes it noted in, if any.
pub fn enter_read_path<M: ModelTypes>(kind: ReadKind, subject: Option<Subject<M>>, facts: &[Fact]) -> Option<Notes<M>> {
    let (notes, kinds) = top::<M>()?;
    if !kinds.contains(kind) {
        return None;
    }
    {
        let mut n = notes.borrow_mut();
        if let Some(subject) = subject {
            n.read(subject, kind);
        }
        if !facts.is_empty() {
            n.read_facts(facts.iter().copied());
        }
        if kind == ReadKind::Whole {
            n.whole = true;
        }
    }
    Some(notes)
}

/// `NotedAnswers`: the answers a model keeps for one question, each with the notes of what
/// computing it read.
pub struct NotedAnswers<K: Hash + Eq + Clone, A: Clone, M: ModelTypes> {
    held: IndexMap<K, (A, Notes<M>)>,
}

impl<K: Hash + Eq + Clone, A: Clone, M: ModelTypes> Default for NotedAnswers<K, A, M> {
    fn default() -> Self {
        NotedAnswers { held: IndexMap::new() }
    }
}

impl<K: Hash + Eq + Clone, A: Clone, M: ModelTypes> NotedAnswers<K, A, M> {
    pub fn new() -> Self {
        Self::default()
    }

    /// `answer`.
    pub fn answer(&mut self, key: K, compute: impl FnOnce(&Notes<M>) -> A) -> A {
        if !self.held.contains_key(&key) {
            let notes = new_notes::<M>();
            let answer = {
                let _frame = noting(&notes);
                compute(&notes)
            };
            self.held.insert(key.clone(), (answer, notes));
        }
        let (answer, notes) = &self.held[&key];
        take(notes);
        answer.clone()
    }

    /// `kept`.
    pub fn kept(&self, key: &K) -> Option<(A, Notes<M>)> {
        self.held.get(key).cloned()
    }

    /// `keep`.
    pub fn keep(&mut self, key: K, answer: A, notes: Notes<M>) {
        self.held.insert(key, (answer, notes));
    }

    /// `forget`.
    pub fn forget(&mut self, key: &K) {
        self.held.shift_remove(key);
    }

    /// `__contains__`.
    pub fn contains(&self, key: &K) -> bool {
        self.held.contains_key(key)
    }

    /// `__iter__`.
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.held.keys()
    }

    /// `__len__`.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// `clear`.
    pub fn clear(&mut self) {
        self.held.clear();
    }
}

#[cfg(test)]
mod tests;
