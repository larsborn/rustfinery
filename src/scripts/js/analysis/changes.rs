//! A port of `refinery.lib.scripts.js.analysis.changes`: what an update of a JavaScript state kept
//! across edits changed, and where a reader of such states stands in the reports of their updates.
//!
//! Port notes:
//! - The reference names `Binding` and `Scope` of the semantic model only for typing. The types
//!   here are generic over [`ModelTypes`], which names the handles of the model. The semantic model
//!   implements it once (`analysis::model::JsModel`).
//! - A report of a chain is held as `Rc<Report>`; `later` is a `RefCell<Option<Rc<..>>>` that the
//!   state sets when it links the report of its next update ([`ReportChain::set_later`]). Report
//!   identity (`is`) is `Rc::ptr_eq`.
//! - `type[ReportChain]` (the state named by the type of its reports) is [`ReportKind`]; a report of
//!   any kind is [`AnyReport`]; `Unknown.UNKNOWN` is `None` in [`Changed`].
//! - Sets of nodes and bindings are `IndexSet`s (the reference's order is that of memory addresses,
//!   no caller depends on it); sets of facts are `BTreeSet`s.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::hash::Hash;
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::error::{Error, Result};
use crate::scripts::base::NodeId;

/// The handles of a semantic model that the reports name: a binding and a scope, each compared
/// by identity. (`binding.scope.node`, which `reads::covers` reads, needs the model's arena and
/// is passed to `covers`/`uncovered` as a closure; W3a.)
pub trait ModelTypes: 'static {
    type Binding: Clone + Eq + Hash + Debug;
    type Scope: Clone + Eq + Hash + Debug;
}

/// `ReportChain`: the report of one update of a state kept across edits, which refers to the
/// report of the update after it.
pub trait ReportChain: Sized + 'static {
    fn later(&self) -> Option<Rc<Self>>;
    fn set_later(&self, later: Option<Rc<Self>>);

    /// `folded`: what the updates `reports` describe, one after the other, changed.
    fn folded(reports: &[Rc<Self>]) -> Self;

    /// `since`: what every update after the one this report describes changed.
    fn since(&self) -> Self {
        let mut reports = Vec::new();
        let mut report = self.later();
        while let Some(r) = report {
            report = r.later();
            reports.push(r);
        }
        Self::folded(&reports)
    }

    /// `until`: what every update after `this` changed up to `report`; `None` where `report` is
    /// neither `this` nor a later report of the same chain.
    fn until(this: &Rc<Self>, report: &Rc<Self>) -> Option<Self> {
        let mut reports = Vec::new();
        let mut cursor = this.clone();
        while !Rc::ptr_eq(&cursor, report) {
            let later = cursor.later()?;
            reports.push(later.clone());
            cursor = later;
        }
        Some(Self::folded(&reports))
    }
}

macro_rules! flags {
    ($(#[$meta:meta])* $name:ident { $($flag:ident = $bit:expr),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, PartialOrd, Ord)]
        pub struct $name(pub u16);

        impl $name {
            $(pub const $flag: $name = $name(1 << $bit);)*
            /// Every member, in the order of the reference.
            pub const MEMBERS: &'static [($name, &'static str)] = &[$(($name::$flag, stringify!($flag))),*];

            pub fn empty() -> $name {
                $name(0)
            }

            pub fn is_empty(self) -> bool {
                self.0 == 0
            }

            pub fn contains(self, other: $name) -> bool {
                self.0 & other.0 == other.0
            }

            pub fn intersects(self, other: $name) -> bool {
                self.0 & other.0 != 0
            }

            /// The value of the flag (`int(flag)`).
            pub fn value(self) -> u16 {
                self.0
            }

            /// The names of the members held, in the order of the reference.
            pub fn names(self) -> Vec<&'static str> {
                Self::MEMBERS.iter().filter(|(f, _)| self.contains(*f)).map(|(_, n)| *n).collect()
            }
        }

        impl BitOr for $name {
            type Output = $name;
            fn bitor(self, other: $name) -> $name {
                $name(self.0 | other.0)
            }
        }

        impl BitOrAssign for $name {
            fn bitor_assign(&mut self, other: $name) {
                self.0 |= other.0;
            }
        }

        impl BitAnd for $name {
            type Output = $name;
            fn bitand(self, other: $name) -> $name {
                $name(self.0 & other.0)
            }
        }
    };
}

flags! {
    /// `Published`: a part of what a semantic model publishes of a binding.
    Published {
        DECLARED = 0,
        READS = 1,
        WRITES = 2,
        INDEFINITE_WRITES = 3,
        DYNAMIC_REFS = 4,
        READ_AT_ALL = 5,
        REACHED = 6,
        STORED = 7,
    }
}

flags! {
    /// `RecordGroup`: a group of what a reader reads of a binding in the records of the bindings.
    RecordGroup {
        RESOLUTION = 0,
        VALUES = 1,
        OWNED = 2,
        NAMES = 3,
        UNATTRIBUTED = 4,
        ONE_FUNCTION = 5,
    }
}

macro_rules! value_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $py:ident : $value:expr),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
        pub enum $name {
            $($variant),*
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),*];

            pub fn value(self) -> &'static str {
                match self {
                    $($name::$variant => $value),*
                }
            }

            pub fn name(self) -> &'static str {
                match self {
                    $($name::$variant => stringify!($py)),*
                }
            }

            pub fn from_value(value: &str) -> Option<$name> {
                Self::ALL.iter().copied().find(|v| v.value() == value)
            }
        }
    };
}

value_enum! {
    /// `ProgramFact`: a fact of a semantic model that reads the whole program.
    ProgramFact {
        AnnexBCopies = ANNEX_B_COPIES: "annex_b_copies",
        GlobalObjectHolders = GLOBAL_OBJECT_HOLDERS: "global_object_holders",
        GlobalObjectWideHolders = GLOBAL_OBJECT_WIDE_HOLDERS: "global_object_wide_holders",
        ObservedHandOver = OBSERVED_HAND_OVER: "observed_hand_over",
        DeletedHostGlobals = DELETED_HOST_GLOBALS: "deleted_host_globals",
        DirectEvalSites = DIRECT_EVAL_SITES: "direct_eval_sites",
        UnreadSourceSites = UNREAD_SOURCE_SITES: "unread_source_sites",
        ModuleMayBeReentered = MODULE_MAY_BE_REENTERED: "module_may_be_reentered",
        ReflectionSurfaces = REFLECTION_SURFACES: "reflection_surfaces",
        ReadAsGlobalCode = READ_AS_GLOBAL_CODE: "read_as_global_code",
        WithStatement = WITH_STATEMENT: "with_statement",
        ImportDeclaration = IMPORT_DECLARATION: "import_declaration",
        ImportsCode = IMPORTS_CODE: "imports_code",
        OpaqueGlobalWrites = OPAQUE_GLOBAL_WRITES: "opaque_global_writes",
        DispatchSurface = DISPATCH_SURFACE: "dispatch_surface",
        SpellsCaller = SPELLS_CALLER: "spells_caller",
        ConstructorsEscape = CONSTRUCTORS_ESCAPE: "constructors_escape",
        ConstructsUnseen = CONSTRUCTS_UNSEEN: "constructs_unseen",
        CodeLoads = CODE_LOADS: "code_loads",
        DeclaresOnlyFunctions = DECLARES_ONLY_FUNCTIONS: "declares_only_functions",
        TrustedRootsWritten = TRUSTED_ROOTS_WRITTEN: "trusted_roots_written",
        Installs = INSTALLS: "installs",
        GlobalKeysRead = GLOBAL_KEYS_READ: "global_keys_read",
        TrustedTextSites = TRUSTED_TEXT_SITES: "trusted_text_sites",
    }
}

value_enum! {
    /// `EffectFact`.
    EffectFact {
        IntrinsicsPristine = INTRINSICS_PRISTINE: "intrinsics_pristine",
        GlobalPristine = GLOBAL_PRISTINE: "global_pristine",
        InstallKeys = INSTALL_KEYS: "install_keys",
    }
}

value_enum! {
    /// `RunFact`.
    RunFact {
        Followed = FOLLOWED: "followed",
        Unfollowed = UNFOLLOWED: "unfollowed",
        Settled = SETTLED: "settled",
        Unsettled = UNSETTLED: "unsettled",
        Refused = REFUSED: "refused",
        Deferred = DEFERRED: "deferred",
    }
}

value_enum! {
    /// `TamperingFact`.
    TamperingFact {
        Unplaced = UNPLACED: "unplaced",
        ManySites = MANY_SITES: "many_sites",
        Sites = SITES: "sites",
    }
}

/// `ASKED_OF_THE_RUN`.
pub const ASKED_OF_THE_RUN: &[(RunFact, RunFact)] = &[(RunFact::Followed, RunFact::Unfollowed), (RunFact::Settled, RunFact::Unsettled)];

/// `TOLD_THE_RUN`.
pub const TOLD_THE_RUN: &[RunFact] = &[RunFact::Refused, RunFact::Deferred];

/// `Fact`: a fact of the semantic model, of the effect model, of the run, or of the built-ins
/// check.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Fact {
    Program(ProgramFact),
    Effect(EffectFact),
    Run(RunFact),
    Tampering(TamperingFact),
}

impl Fact {
    /// The class name of the fact's enum in the reference.
    pub fn class_name(self) -> &'static str {
        match self {
            Fact::Program(_) => "ProgramFact",
            Fact::Effect(_) => "EffectFact",
            Fact::Run(_) => "RunFact",
            Fact::Tampering(_) => "TamperingFact",
        }
    }

    pub fn value(self) -> &'static str {
        match self {
            Fact::Program(f) => f.value(),
            Fact::Effect(f) => f.value(),
            Fact::Run(f) => f.value(),
            Fact::Tampering(f) => f.value(),
        }
    }
}

impl From<ProgramFact> for Fact {
    fn from(f: ProgramFact) -> Fact {
        Fact::Program(f)
    }
}

impl From<EffectFact> for Fact {
    fn from(f: EffectFact) -> Fact {
        Fact::Effect(f)
    }
}

impl From<RunFact> for Fact {
    fn from(f: RunFact) -> Fact {
        Fact::Run(f)
    }
}

impl From<TamperingFact> for Fact {
    fn from(f: TamperingFact) -> Fact {
        Fact::Tampering(f)
    }
}

/// `ModelChange`: what one update of a semantic model changed.
pub struct ModelChange<M: ModelTypes> {
    pub rebuilt_units: IndexSet<NodeId>,
    pub new_units: IndexSet<NodeId>,
    pub dropped_units: IndexSet<NodeId>,
    pub relooked_units: IndexSet<NodeId>,
    pub relisted_units: IndexSet<NodeId>,
    pub reheld_units: IndexSet<NodeId>,
    pub published_bindings: IndexMap<M::Binding, Published>,
    pub new_bindings: IndexSet<M::Binding>,
    pub dropped_bindings: IndexSet<M::Binding>,
    pub moved_units: IndexMap<M::Binding, IndexSet<NodeId>>,
    pub rejudged_bindings: IndexSet<M::Binding>,
    pub renamed_scopes: IndexSet<M::Scope>,
    pub facts: BTreeSet<ProgramFact>,
    pub later: RefCell<Option<Rc<ModelChange<M>>>>,
}

impl<M: ModelTypes> Default for ModelChange<M> {
    fn default() -> Self {
        ModelChange {
            rebuilt_units: IndexSet::new(),
            new_units: IndexSet::new(),
            dropped_units: IndexSet::new(),
            relooked_units: IndexSet::new(),
            relisted_units: IndexSet::new(),
            reheld_units: IndexSet::new(),
            published_bindings: IndexMap::new(),
            new_bindings: IndexSet::new(),
            dropped_bindings: IndexSet::new(),
            moved_units: IndexMap::new(),
            rejudged_bindings: IndexSet::new(),
            renamed_scopes: IndexSet::new(),
            facts: BTreeSet::new(),
            later: RefCell::new(None),
        }
    }
}

impl<M: ModelTypes> ReportChain for ModelChange<M> {
    fn later(&self) -> Option<Rc<Self>> {
        self.later.borrow().clone()
    }

    fn set_later(&self, later: Option<Rc<Self>>) {
        *self.later.borrow_mut() = later;
    }

    fn folded(reports: &[Rc<Self>]) -> Self {
        let mut combined = Combined::<M>::new();
        for report in reports {
            combined.follow(report);
        }
        combined.report()
    }
}

/// `_Sequence`: what a sequence of updates made, dropped and changed of some kind of item.
pub struct Sequence<T: Clone + Eq + Hash> {
    pub made: IndexSet<T>,
    pub dropped: IndexSet<T>,
    pub changed: IndexSet<T>,
}

impl<T: Clone + Eq + Hash> Default for Sequence<T> {
    fn default() -> Self {
        Sequence { made: IndexSet::new(), dropped: IndexSet::new(), changed: IndexSet::new() }
    }
}

impl<T: Clone + Eq + Hash> Sequence<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// `follow`.
    pub fn follow<'a>(
        &mut self,
        made: impl IntoIterator<Item = &'a T>,
        dropped: impl IntoIterator<Item = &'a T>,
        changed: impl IntoIterator<Item = &'a T>,
    ) where
        T: 'a,
    {
        for item in dropped {
            self.changed.shift_remove(item);
            if self.made.contains(item) {
                self.made.shift_remove(item);
            } else {
                self.dropped.insert(item.clone());
            }
        }
        for item in made {
            if self.dropped.contains(item) {
                self.dropped.shift_remove(item);
                self.changed.insert(item.clone());
            } else {
                self.made.insert(item.clone());
            }
        }
        for item in changed {
            if !self.made.contains(item) {
                self.changed.insert(item.clone());
            }
        }
    }
}

/// `_Combined`: what the updates of a sequence of reports changed.
pub struct Combined<M: ModelTypes> {
    pub units: Sequence<NodeId>,
    pub bindings: Sequence<M::Binding>,
    pub parts: IndexMap<M::Binding, Published>,
    pub relooked: IndexSet<NodeId>,
    pub relisted: IndexSet<NodeId>,
    pub reheld: IndexSet<NodeId>,
    pub moved: IndexMap<M::Binding, IndexSet<NodeId>>,
    pub rejudged: IndexSet<M::Binding>,
    pub renamed: IndexSet<M::Scope>,
    pub facts: BTreeSet<ProgramFact>,
}

impl<M: ModelTypes> Default for Combined<M> {
    fn default() -> Self {
        Combined {
            units: Sequence::new(),
            bindings: Sequence::new(),
            parts: IndexMap::new(),
            relooked: IndexSet::new(),
            relisted: IndexSet::new(),
            reheld: IndexSet::new(),
            moved: IndexMap::new(),
            rejudged: IndexSet::new(),
            renamed: IndexSet::new(),
            facts: BTreeSet::new(),
        }
    }
}

impl<M: ModelTypes> Combined<M> {
    pub fn new() -> Self {
        Self::default()
    }

    /// `follow`.
    pub fn follow(&mut self, report: &ModelChange<M>) {
        self.units.follow(&report.new_units, &report.dropped_units, &report.rebuilt_units);
        self.bindings.follow(&report.new_bindings, &report.dropped_bindings, report.published_bindings.keys());
        for (binding, changed) in &report.published_bindings {
            *self.parts.entry(binding.clone()).or_default() |= *changed;
        }
        for (binding, units) in &report.moved_units {
            self.moved.entry(binding.clone()).or_default().extend(units.iter().copied());
        }
        self.relooked.extend(report.relooked_units.iter().copied());
        self.relisted.extend(report.relisted_units.iter().copied());
        self.reheld.extend(report.reheld_units.iter().copied());
        self.rejudged.extend(report.rejudged_bindings.iter().cloned());
        self.renamed.extend(report.renamed_scopes.iter().cloned());
        self.facts.extend(report.facts.iter().copied());
    }

    /// `report`.
    pub fn report(&self) -> ModelChange<M> {
        let units = &self.units;
        let bindings = &self.bindings;
        let gone = |b: &M::Binding| bindings.made.contains(b) || bindings.dropped.contains(b);
        let touched = |n: &NodeId| units.made.contains(n) || units.dropped.contains(n) || units.changed.contains(n);
        ModelChange {
            rebuilt_units: units.changed.clone(),
            new_units: units.made.clone(),
            dropped_units: units.dropped.clone(),
            relooked_units: self.relooked.iter().filter(|n| !touched(n)).copied().collect(),
            relisted_units: self.relisted.iter().filter(|n| !units.dropped.contains(*n)).copied().collect(),
            reheld_units: self.reheld.iter().filter(|n| !touched(n)).copied().collect(),
            // The reference raises `KeyError` for a binding dropped and made again with no published
            // parts (temp/bugs/scripting-djs.md); no model update makes such a sequence.
            published_bindings: bindings.changed.iter().map(|b| (b.clone(), self.parts.get(b).copied().unwrap_or_default())).collect(),
            new_bindings: bindings.made.clone(),
            dropped_bindings: bindings.dropped.clone(),
            moved_units: self.moved.iter().filter(|(b, _)| !gone(b)).map(|(b, u)| (b.clone(), u.clone())).collect(),
            rejudged_bindings: self.rejudged.iter().filter(|b| !gone(b)).cloned().collect(),
            renamed_scopes: self.renamed.clone(),
            facts: self.facts.clone(),
            later: RefCell::new(None),
        }
    }
}

/// `EffectChange`.
pub struct EffectChange<M: ModelTypes> {
    pub runs: IndexSet<NodeId>,
    pub facts: BTreeSet<EffectFact>,
    pub writers: IndexSet<M::Binding>,
    pub later: RefCell<Option<Rc<EffectChange<M>>>>,
}

impl<M: ModelTypes> Default for EffectChange<M> {
    fn default() -> Self {
        EffectChange { runs: IndexSet::new(), facts: BTreeSet::new(), writers: IndexSet::new(), later: RefCell::new(None) }
    }
}

impl<M: ModelTypes> ReportChain for EffectChange<M> {
    fn later(&self) -> Option<Rc<Self>> {
        self.later.borrow().clone()
    }

    fn set_later(&self, later: Option<Rc<Self>>) {
        *self.later.borrow_mut() = later;
    }

    fn folded(reports: &[Rc<Self>]) -> Self {
        let mut out = Self::default();
        for report in reports {
            out.runs.extend(report.runs.iter().copied());
            out.facts.extend(report.facts.iter().copied());
            out.writers.extend(report.writers.iter().cloned());
        }
        out
    }
}

/// `ScanChange`.
#[derive(Default)]
pub struct ScanChange {
    pub names: BTreeSet<String>,
    pub followable: bool,
    pub later: RefCell<Option<Rc<ScanChange>>>,
}

impl ReportChain for ScanChange {
    fn later(&self) -> Option<Rc<Self>> {
        self.later.borrow().clone()
    }

    fn set_later(&self, later: Option<Rc<Self>>) {
        *self.later.borrow_mut() = later;
    }

    fn folded(reports: &[Rc<Self>]) -> Self {
        let mut out = Self::default();
        for report in reports {
            out.names.extend(report.names.iter().cloned());
            out.followable = out.followable || report.followable;
        }
        out
    }
}

/// `RecordChange`.
pub struct RecordChange<M: ModelTypes> {
    pub groups: IndexMap<M::Binding, RecordGroup>,
    pub facts: BTreeSet<ProgramFact>,
    pub later: RefCell<Option<Rc<RecordChange<M>>>>,
}

impl<M: ModelTypes> Default for RecordChange<M> {
    fn default() -> Self {
        RecordChange { groups: IndexMap::new(), facts: BTreeSet::new(), later: RefCell::new(None) }
    }
}

impl<M: ModelTypes> ReportChain for RecordChange<M> {
    fn later(&self) -> Option<Rc<Self>> {
        self.later.borrow().clone()
    }

    fn set_later(&self, later: Option<Rc<Self>>) {
        *self.later.borrow_mut() = later;
    }

    fn folded(reports: &[Rc<Self>]) -> Self {
        let mut out = Self::default();
        for report in reports {
            for (binding, changed) in &report.groups {
                *out.groups.entry(binding.clone()).or_default() |= *changed;
            }
            out.facts.extend(report.facts.iter().copied());
        }
        out
    }
}

/// `FlowChange`.
#[derive(Default)]
pub struct FlowChange {
    pub graphs: IndexSet<NodeId>,
    pub later: RefCell<Option<Rc<FlowChange>>>,
}

impl ReportChain for FlowChange {
    fn later(&self) -> Option<Rc<Self>> {
        self.later.borrow().clone()
    }

    fn set_later(&self, later: Option<Rc<Self>>) {
        *self.later.borrow_mut() = later;
    }

    fn folded(reports: &[Rc<Self>]) -> Self {
        let mut out = Self::default();
        for report in reports {
            out.graphs.extend(report.graphs.iter().copied());
        }
        out
    }
}

/// `TamperingChange`.
#[derive(Default)]
pub struct TamperingChange {
    pub facts: BTreeSet<TamperingFact>,
    pub later: RefCell<Option<Rc<TamperingChange>>>,
}

impl ReportChain for TamperingChange {
    fn later(&self) -> Option<Rc<Self>> {
        self.later.borrow().clone()
    }

    fn set_later(&self, later: Option<Rc<Self>>) {
        *self.later.borrow_mut() = later;
    }

    fn folded(reports: &[Rc<Self>]) -> Self {
        let mut out = Self::default();
        for report in reports {
            out.facts.extend(report.facts.iter().copied());
        }
        out
    }
}

/// `type[ReportChain]`: a state kept across edits, named by the type of its reports.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum ReportKind {
    ModelChange,
    RecordChange,
    ScanChange,
    EffectChange,
    FlowChange,
    TamperingChange,
}

impl ReportKind {
    /// `__name__` of the report class.
    pub fn name(self) -> &'static str {
        match self {
            ReportKind::ModelChange => "ModelChange",
            ReportKind::RecordChange => "RecordChange",
            ReportKind::ScanChange => "ScanChange",
            ReportKind::EffectChange => "EffectChange",
            ReportKind::FlowChange => "FlowChange",
            ReportKind::TamperingChange => "TamperingChange",
        }
    }

    pub fn from_name(name: &str) -> Option<ReportKind> {
        EVERY_REPORT_CHAIN.iter().copied().find(|k| k.name() == name)
    }
}

/// `EVERY_REPORT_CHAIN`.
pub const EVERY_REPORT_CHAIN: &[ReportKind] = &[
    ReportKind::ModelChange,
    ReportKind::RecordChange,
    ReportKind::ScanChange,
    ReportKind::EffectChange,
    ReportKind::FlowChange,
    ReportKind::TamperingChange,
];

/// A report of any kind.
pub enum AnyReport<M: ModelTypes> {
    Model(Rc<ModelChange<M>>),
    Record(Rc<RecordChange<M>>),
    Scan(Rc<ScanChange>),
    Effect(Rc<EffectChange<M>>),
    Flow(Rc<FlowChange>),
    Tampering(Rc<TamperingChange>),
}

impl<M: ModelTypes> Clone for AnyReport<M> {
    fn clone(&self) -> Self {
        match self {
            AnyReport::Model(r) => AnyReport::Model(r.clone()),
            AnyReport::Record(r) => AnyReport::Record(r.clone()),
            AnyReport::Scan(r) => AnyReport::Scan(r.clone()),
            AnyReport::Effect(r) => AnyReport::Effect(r.clone()),
            AnyReport::Flow(r) => AnyReport::Flow(r.clone()),
            AnyReport::Tampering(r) => AnyReport::Tampering(r.clone()),
        }
    }
}

impl<M: ModelTypes> AnyReport<M> {
    /// `type(report)`.
    pub fn kind(&self) -> ReportKind {
        match self {
            AnyReport::Model(_) => ReportKind::ModelChange,
            AnyReport::Record(_) => ReportKind::RecordChange,
            AnyReport::Scan(_) => ReportKind::ScanChange,
            AnyReport::Effect(_) => ReportKind::EffectChange,
            AnyReport::Flow(_) => ReportKind::FlowChange,
            AnyReport::Tampering(_) => ReportKind::TamperingChange,
        }
    }

    /// `ReportChain.until` between two reports of any kind; `None` where they are of different
    /// kinds or `later` does not follow `self`.
    pub fn until(&self, later: &AnyReport<M>) -> Option<AnyReport<M>> {
        Some(match (self, later) {
            (AnyReport::Model(a), AnyReport::Model(b)) => AnyReport::Model(Rc::new(ReportChain::until(a, b)?)),
            (AnyReport::Record(a), AnyReport::Record(b)) => AnyReport::Record(Rc::new(ReportChain::until(a, b)?)),
            (AnyReport::Scan(a), AnyReport::Scan(b)) => AnyReport::Scan(Rc::new(ReportChain::until(a, b)?)),
            (AnyReport::Effect(a), AnyReport::Effect(b)) => AnyReport::Effect(Rc::new(ReportChain::until(a, b)?)),
            (AnyReport::Flow(a), AnyReport::Flow(b)) => AnyReport::Flow(Rc::new(ReportChain::until(a, b)?)),
            (AnyReport::Tampering(a), AnyReport::Tampering(b)) => AnyReport::Tampering(Rc::new(ReportChain::until(a, b)?)),
            _ => return None,
        })
    }
}

/// A report type with its [`ReportKind`], to read it out of an [`AnyReport`].
pub trait Report<M: ModelTypes>: ReportChain {
    const KIND: ReportKind;
    fn wrap(report: Rc<Self>) -> AnyReport<M>;
    fn unwrap(report: &AnyReport<M>) -> Option<Rc<Self>>;
}

macro_rules! report_kind {
    ($ty:ty, $variant:ident, $kind:ident) => {
        impl<M: ModelTypes> Report<M> for $ty {
            const KIND: ReportKind = ReportKind::$kind;
            fn wrap(report: Rc<Self>) -> AnyReport<M> {
                AnyReport::$variant(report)
            }
            fn unwrap(report: &AnyReport<M>) -> Option<Rc<Self>> {
                match report {
                    AnyReport::$variant(r) => Some(r.clone()),
                    _ => None,
                }
            }
        }
    };
}

report_kind!(ModelChange<M>, Model, ModelChange);
report_kind!(RecordChange<M>, Record, RecordChange);
report_kind!(ScanChange, Scan, ScanChange);
report_kind!(EffectChange<M>, Effect, EffectChange);
report_kind!(FlowChange, Flow, FlowChange);
report_kind!(TamperingChange, Tampering, TamperingChange);

/// `Position`: `At(report, current)` or `Nowhere.NOTHING_TO_STAND_AT`.
pub enum Position<M: ModelTypes> {
    At { report: AnyReport<M>, current: bool },
    Nowhere,
}

impl<M: ModelTypes> Clone for Position<M> {
    fn clone(&self) -> Self {
        match self {
            Position::At { report, current } => Position::At { report: report.clone(), current: *current },
            Position::Nowhere => Position::Nowhere,
        }
    }
}

impl<M: ModelTypes> Position<M> {
    /// `At(report)`.
    pub fn at(report: AnyReport<M>) -> Position<M> {
        Position::At { report, current: true }
    }
}

/// `_named`.
pub fn named<'a>(states: impl IntoIterator<Item = &'a ReportKind>) -> String {
    let mut names: Vec<&str> = states.into_iter().map(|s| s.name()).collect();
    names.sort();
    if names.is_empty() {
        "nothing".into()
    } else {
        names.join(", ")
    }
}

fn same_keys<A, B>(a: impl IntoIterator<Item = A>, b: impl IntoIterator<Item = B>) -> bool
where
    A: std::borrow::Borrow<ReportKind>,
    B: std::borrow::Borrow<ReportKind>,
{
    let a: BTreeSet<ReportKind> = a.into_iter().map(|k| *k.borrow()).collect();
    let b: BTreeSet<ReportKind> = b.into_iter().map(|k| *k.borrow()).collect();
    a == b
}

/// `Standing`: where a reader of states kept across edits stands in the reports of their updates.
pub struct Standing<M: ModelTypes> {
    pub positions: IndexMap<ReportKind, Position<M>>,
}

impl<M: ModelTypes> Clone for Standing<M> {
    fn clone(&self) -> Self {
        Standing { positions: self.positions.clone() }
    }
}

impl<M: ModelTypes> Standing<M> {
    /// `Standing(reads, positions)`: `ValueError` where the positions are not those of `reads`.
    pub fn new(reads: &[ReportKind], positions: IndexMap<ReportKind, Position<M>>) -> Result<Standing<M>> {
        if !same_keys(positions.keys(), reads) {
            return Err(Error::value(format!(
                "a reader of {} cannot stand at positions in {}",
                named(reads),
                named(positions.keys())
            )));
        }
        Ok(Standing { positions })
    }

    /// `Standing.at`.
    pub fn at(reads: &[ReportKind], reports: impl IntoIterator<Item = AnyReport<M>>) -> Result<Standing<M>> {
        let mut positions = IndexMap::new();
        for report in reports {
            positions.insert(report.kind(), Position::at(report));
        }
        Standing::new(reads, positions)
    }

    /// `until`.
    pub fn until(&self, later: &Standing<M>) -> Result<Changed<M>> {
        if !same_keys(later.positions.keys(), self.positions.keys()) {
            return Err(Error::value(format!(
                "a reader of {} reads no standing in {}",
                named(self.positions.keys()),
                named(later.positions.keys())
            )));
        }
        let mut reports = IndexMap::new();
        for (state, position) in &self.positions {
            let after = &later.positions[state];
            let mut between = None;
            if let (Position::At { report: before, .. }, Position::At { report: after, current: true }) = (position, after) {
                between = before.until(after);
            }
            reports.insert(*state, between);
        }
        Ok(Changed { reports })
    }
}

/// `Changed`: what changed in the states a reader reads from one standing of it to a later one;
/// `None` stands for `Unknown.UNKNOWN`.
pub struct Changed<M: ModelTypes> {
    reports: IndexMap<ReportKind, Option<AnyReport<M>>>,
}

impl<M: ModelTypes> Clone for Changed<M> {
    fn clone(&self) -> Self {
        Changed { reports: self.reports.clone() }
    }
}

impl<M: ModelTypes> Changed<M> {
    pub fn new(reports: IndexMap<ReportKind, Option<AnyReport<M>>>) -> Changed<M> {
        Changed { reports }
    }

    /// `of`, by kind: `LookupError` where the reader does not read the state; `None` for unknown.
    pub fn of_kind(&self, state: ReportKind) -> Result<Option<AnyReport<M>>> {
        match self.reports.get(&state) {
            None => Err(Error::Key(format!("a reader of {} reads no reports of {}", named(self.reports.keys()), state.name()))),
            Some(None) => Ok(None),
            Some(Some(report)) => Ok(if report.kind() == state { Some(report.clone()) } else { None }),
        }
    }

    /// `of`.
    pub fn of<R: Report<M>>(&self) -> Result<Option<Rc<R>>> {
        Ok(self.of_kind(R::KIND)?.and_then(|r| R::unwrap(&r)))
    }

    /// `knows`.
    pub fn knows(&self, states: &[ReportKind]) -> Result<bool> {
        for state in states {
            if self.of_kind(*state)?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `known`.
    pub fn known<R: Report<M>>(&self) -> Result<Rc<R>> {
        match self.of::<R>()? {
            Some(report) => Ok(report),
            None => Err(Error::Key(format!("what changed in the state reporting {} is not known", R::KIND.name()))),
        }
    }

    /// `including`.
    pub fn including(&self, report: AnyReport<M>) -> Result<Changed<M>> {
        let state = report.kind();
        if self.reports.contains_key(&state) {
            return Err(Error::value(format!("what changed already holds a report of {}", state.name())));
        }
        let mut reports = self.reports.clone();
        reports.insert(state, Some(report));
        Ok(Changed { reports })
    }
}

/// Model types of the differential tests: bindings and scopes are numbers.
#[cfg(test)]
pub(crate) mod testtypes {
    use super::ModelTypes;

    #[derive(Debug)]
    pub struct T;

    impl ModelTypes for T {
        type Binding = u32;
        type Scope = u32;
    }
}

#[cfg(test)]
mod tests;
