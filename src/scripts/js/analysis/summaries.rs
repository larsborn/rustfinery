//! A port of `refinery.lib.scripts.js.analysis.summaries`: the effect summaries of the runs of a
//! JavaScript program, put together from what the code of each unit gives them (`EffectPart`,
//! `part_of`) and from the summaries of the functions their calls reach, per cycle of calls,
//! callees first (`build_summaries`), and kept across edits (`KeptEffects`).
//!
//! Port notes:
//! - The `frozenset[Binding]` fields are `Rc<BTreeSet<BindingId>>` (`BindingSet`): every reader
//!   tests membership or compares them, so the order of the ids stands for the hash order of the
//!   reference. The sets of nodes the reference keeps in `set`s (`callers`, the runs marked in an
//!   update) are `IndexSet`s in insertion order; the reference iterates them in the order of the
//!   addresses of the nodes, which no output depends on.
//! - The reference shares one value for every summary (and part, and facts-only note) of the same
//!   flags; here values compare by content, and the facts-only notes are shared per thread as the
//!   module dict of the reference shares them per process.
//! - `EffectState` holds `runs` and `summaries` as copies of those of the `Summaries` it was read
//!   off; the reference holds the very dicts, and an update brings the copies along
//!   (`update_kept_effects`).

use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::error::{Error, Result};
use crate::scripts::base::analysis::components::strongly_connected_components;
use crate::scripts::base::modelcache::ChangeSet;
use crate::scripts::base::units::covering_unit;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::cache::{ModelCache, SharedModel};
use crate::scripts::js::analysis::cfg::report_of;
use crate::scripts::js::analysis::changes::{AnyReport, Changed, EffectChange, EffectFact, Fact, ModelChange, Position, ReportKind, Standing};
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::evaluation::{evaluated_later, owns_a_run};
use crate::scripts::js::analysis::intrinsics::IntrinsicWrites;
use crate::scripts::js::analysis::judgments::{EffectJudgments, ResolvedCallee, RunRecords, WriteClass};
use crate::scripts::js::analysis::model::{
    is_member_write_target, reference_role, BindingId, BindingKind, GlobalInstalls, JsModel, Role, SemanticModel, ANY_INSTALL,
};
use crate::scripts::js::analysis::model::PartItem;
use crate::scripts::js::analysis::pieces::Piece;
use crate::scripts::js::analysis::reach::{holders, reached, Holder, KeptReadTest, NoteIndex};
use crate::scripts::js::analysis::reads::{self, computing, new_notes, settle_every_standing, KindSet, Notes, ReadKind, Subject};
use crate::scripts::js::analysis::records::model_change_report;
use crate::scripts::js::analysis::units::RUN_UNITS;
use crate::scripts::js::analysis::writescan::{counted, Counter, ScanState};
use crate::scripts::js::builtins::PURE_INTRINSIC_ROOTS;
use crate::scripts::js::keys::{no_known_keys, KeyAssumptions, Names};
use crate::scripts::js::model::{wraps_return, Js, JsTree};

/// `INDEXED_KINDS`: what a binding the code of a unit references is and the values it may hold,
/// which the part of the unit leaves out of its notes.
pub const INDEXED_KINDS: KindSet = KindSet((1 << ReadKind::Resolution as u32) | (1 << ReadKind::Values as u32));

/// A `frozenset[Binding]`.
pub type BindingSet = Rc<BTreeSet<BindingId>>;

thread_local! {
    static NONE: BindingSet = Rc::new(BTreeSet::new());
    /// `_FACTS_ONLY`.
    static FACTS_ONLY: RefCell<HashMap<BTreeSet<Fact>, Notes<JsModel>>> = RefCell::new(HashMap::new());
}

/// `_NONE`.
pub fn no_bindings() -> BindingSet {
    NONE.with(Rc::clone)
}

/// `_frozen`.
fn frozen(bindings: &BTreeSet<BindingId>) -> BindingSet {
    if bindings.is_empty() {
        no_bindings()
    } else {
        Rc::new(bindings.clone())
    }
}

/// `EffectSummary`: the observable effects one call of a function may have.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EffectSummary {
    pub writes_global: bool,
    pub throws: bool,
    pub calls_unknown: bool,
    pub mutates_returned_local: bool,
    pub wraps_return: bool,
    pub captured_writes: BindingSet,
    pub written_bindings: BindingSet,
    pub dead_zone_reads: BindingSet,
    pub calls_through_a_global_name: bool,
}

impl Default for EffectSummary {
    fn default() -> Self {
        EffectSummary {
            writes_global: false,
            throws: false,
            calls_unknown: false,
            mutates_returned_local: false,
            wraps_return: false,
            captured_writes: no_bindings(),
            written_bindings: no_bindings(),
            dead_zone_reads: no_bindings(),
            calls_through_a_global_name: false,
        }
    }
}

impl EffectSummary {
    /// `EffectSummary(calls_unknown=True)`, the summary of an unknown node (`_UNKNOWN`).
    pub fn unknown() -> EffectSummary {
        EffectSummary { calls_unknown: true, ..EffectSummary::default() }
    }

    /// `writes_captured`.
    pub fn writes_captured(&self) -> bool {
        !self.captured_writes.is_empty()
    }

    /// `is_pure`.
    pub fn is_pure(&self) -> bool {
        !(self.writes_global || self.writes_captured() || self.throws || self.calls_unknown || self.mutates_returned_local)
    }

    /// `is_effect_free_when_discarded`.
    pub fn is_effect_free_when_discarded(&self) -> bool {
        !(self.writes_global || self.writes_captured() || self.throws || self.calls_unknown)
    }

    /// `is_literal_replaceable`.
    pub fn is_literal_replaceable(&self) -> bool {
        !(self.writes_global || self.writes_captured() || self.wraps_return)
    }

    /// `is_expression_replaceable`.
    pub fn is_expression_replaceable(&self) -> bool {
        self.is_literal_replaceable() && !self.mutates_returned_local
    }
}

/// `EffectState`: what an effect model works out of its program.
#[derive(Clone)]
pub struct EffectState {
    pub intrinsics_pristine: bool,
    pub installs: GlobalInstalls,
    pub functions: Vec<NodeId>,
    pub summaries: IndexMap<NodeId, EffectSummary>,
    pub writers: IndexMap<BindingId, IndexSet<NodeId>>,
    pub change: Rc<EffectChange<JsModel>>,
}

impl EffectState {
    /// `EffectState(pristine, installs)`.
    pub fn new(intrinsics_pristine: bool, installs: GlobalInstalls) -> EffectState {
        EffectState {
            intrinsics_pristine,
            installs,
            functions: Vec::new(),
            summaries: IndexMap::new(),
            writers: IndexMap::new(),
            change: Rc::new(EffectChange::default()),
        }
    }
}

/// `Effects`: what the nodes of one unit a run evaluates may do, before the last step of the run.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Effects {
    pub writes_global: bool,
    pub throws: bool,
    pub calls_unknown: bool,
    pub mutates_returned_local: bool,
    pub captured_writes: BindingSet,
    pub written_bindings: BindingSet,
    pub dead_zone_reads: BindingSet,
    pub calls_through_a_global_name: bool,
}

impl Default for Effects {
    fn default() -> Self {
        Effects {
            writes_global: false,
            throws: false,
            calls_unknown: false,
            mutates_returned_local: false,
            captured_writes: no_bindings(),
            written_bindings: no_bindings(),
            dead_zone_reads: no_bindings(),
            calls_through_a_global_name: false,
        }
    }
}

impl Effects {
    /// `is _NO_EFFECTS`.
    fn is_nothing(&self) -> bool {
        *self == Effects::default()
    }
}

/// What both an `EffectSummary` and `Effects` give `together`.
pub trait GivenEffects {
    fn flags(&self) -> (bool, bool, bool, bool, bool);
    fn sets(&self) -> [&BindingSet; 3];
}

impl GivenEffects for EffectSummary {
    fn flags(&self) -> (bool, bool, bool, bool, bool) {
        (self.writes_global, self.throws, self.calls_unknown, self.mutates_returned_local, self.calls_through_a_global_name)
    }

    fn sets(&self) -> [&BindingSet; 3] {
        [&self.captured_writes, &self.written_bindings, &self.dead_zone_reads]
    }
}

impl GivenEffects for Effects {
    fn flags(&self) -> (bool, bool, bool, bool, bool) {
        (self.writes_global, self.throws, self.calls_unknown, self.mutates_returned_local, self.calls_through_a_global_name)
    }

    fn sets(&self) -> [&BindingSet; 3] {
        [&self.captured_writes, &self.written_bindings, &self.dead_zone_reads]
    }
}

/// `Contribution`: what the code of one unit gives the summary of one run.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Contribution {
    pub run: NodeId,
    pub effects: Effects,
    pub callees: Vec<NodeId>,
}

/// `_Gathered`.
#[derive(Default)]
struct Gathered {
    writes_global: bool,
    throws: bool,
    calls_unknown: bool,
    mutates_returned_local: bool,
    captured_writes: BTreeSet<BindingId>,
    written_bindings: BTreeSet<BindingId>,
    dead_zone_reads: BTreeSet<BindingId>,
    calls_through_a_global_name: bool,
    callees: IndexSet<NodeId>,
}

impl Gathered {
    /// `contribution`.
    fn contribution(&self, run: NodeId) -> Option<Contribution> {
        let effects = frozen_effects(
            self.writes_global,
            self.throws,
            self.calls_unknown,
            self.mutates_returned_local,
            &self.captured_writes,
            &self.written_bindings,
            &self.dead_zone_reads,
            self.calls_through_a_global_name,
        );
        if effects.is_nothing() && self.callees.is_empty() {
            return None;
        }
        Some(Contribution { run, effects, callees: self.callees.iter().copied().collect() })
    }
}

/// `_frozen_effects`.
#[allow(clippy::too_many_arguments)]
fn frozen_effects(
    writes_global: bool,
    throws: bool,
    calls_unknown: bool,
    mutates_returned_local: bool,
    captured_writes: &BTreeSet<BindingId>,
    written_bindings: &BTreeSet<BindingId>,
    dead_zone_reads: &BTreeSet<BindingId>,
    calls_through_a_global_name: bool,
) -> Effects {
    Effects {
        writes_global,
        throws,
        calls_unknown,
        mutates_returned_local,
        captured_writes: frozen(captured_writes),
        written_bindings: frozen(written_bindings),
        dead_zone_reads: frozen(dead_zone_reads),
        calls_through_a_global_name,
    }
}

/// `_kept_summary`.
#[allow(clippy::too_many_arguments)]
fn kept_summary(
    writes_global: bool,
    throws: bool,
    calls_unknown: bool,
    mutates_returned_local: bool,
    wraps_return: bool,
    captured_writes: &BTreeSet<BindingId>,
    written_bindings: &BTreeSet<BindingId>,
    dead_zone_reads: &BTreeSet<BindingId>,
    calls_through_a_global_name: bool,
) -> EffectSummary {
    EffectSummary {
        writes_global,
        throws,
        calls_unknown,
        mutates_returned_local,
        wraps_return,
        captured_writes: frozen(captured_writes),
        written_bindings: frozen(written_bindings),
        dead_zone_reads: frozen(dead_zone_reads),
        calls_through_a_global_name,
    }
}

/// `_Assumed`.
pub type Assumed = Vec<(NodeId, Option<Names>)>;

/// `RunKind`: an `enum.Flag` of `WRAPS_RETURN` and `GENERATOR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct RunKind(pub u8);

impl RunKind {
    pub const PLAIN: RunKind = RunKind(0);
    pub const WRAPS_RETURN: RunKind = RunKind(1);
    pub const GENERATOR: RunKind = RunKind(2);

    pub fn is_plain(self) -> bool {
        self.0 == 0
    }
}

/// `_kind_of`.
pub fn kind_of(tree: &JsTree, unit: NodeId) -> RunKind {
    let mut kind = RunKind::PLAIN;
    if tree.kind(unit).is_function() {
        if wraps_return(tree, unit) {
            kind.0 |= RunKind::WRAPS_RETURN.0;
        }
        if tree.kind(unit).function_is_generator() {
            kind.0 |= RunKind::GENERATOR.0;
        }
    }
    kind
}

/// `EffectPart`: what the code of one unit gives the summaries of the runs.
#[derive(Clone, Default)]
pub struct EffectPart {
    pub given: Vec<Contribution>,
    pub notes: Option<Notes<JsModel>>,
    pub assumed: Assumed,
    pub kind: RunKind,
}

const FLAGS: [&str; 5] = ["writes_global", "throws", "calls_unknown", "mutates_returned_local", "calls_through_a_global_name"];

const SETS: [&str; 3] = ["captured_writes", "written_bindings", "dead_zone_reads"];

/// A key of `_Input`: a flag by its name, a binding of a set by the name of the set, or a callee.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum InputKey {
    Flag(&'static str),
    Set(&'static str, BindingId),
    Callee(NodeId),
}

/// `_Input`: what the units give one run, counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CountedInput {
    pub counts: Counter<InputKey>,
}

impl CountedInput {
    /// `add`: count `contribution` in (`sign` one) or out (minus one); the functions that
    /// started or stopped being called.
    pub fn add(&mut self, contribution: &Contribution, sign: i64) -> Vec<NodeId> {
        let effects = &contribution.effects;
        let (a, b, c, d, e) = effects.flags();
        for (name, set) in FLAGS.iter().zip([a, b, c, d, e]) {
            if set {
                counted(&mut self.counts, &InputKey::Flag(name), sign);
            }
        }
        for (name, bindings) in SETS.iter().zip(effects.sets()) {
            for binding in bindings.iter() {
                counted(&mut self.counts, &InputKey::Set(name, *binding), sign);
            }
        }
        contribution.callees.iter().copied().filter(|callee| counted(&mut self.counts, &InputKey::Callee(*callee), sign)).collect()
    }

    /// `callees`.
    pub fn callees(&self) -> Vec<NodeId> {
        self.counts.keys().filter_map(|key| if let InputKey::Callee(node) = key { Some(*node) } else { None }).collect()
    }

    fn has(&self, flag: &'static str) -> bool {
        self.counts.contains_key(&InputKey::Flag(flag))
    }

    /// `merged`.
    pub fn merged(&self) -> EffectSummary {
        let mut sets: [BTreeSet<BindingId>; 3] = Default::default();
        for key in self.counts.keys() {
            if let InputKey::Set(name, binding) = key {
                let at = SETS.iter().position(|n| n == name).expect("a set of a summary");
                sets[at].insert(*binding);
            }
        }
        let [captured, written, dead] = sets;
        EffectSummary {
            writes_global: self.has("writes_global"),
            throws: self.has("throws"),
            calls_unknown: self.has("calls_unknown"),
            mutates_returned_local: self.has("mutates_returned_local"),
            wraps_return: false,
            captured_writes: Rc::new(captured),
            written_bindings: Rc::new(written),
            dead_zone_reads: Rc::new(dead),
            calls_through_a_global_name: self.has("calls_through_a_global_name"),
        }
    }

    /// `bool(counted)`.
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }
}

/// The input of a run: `_Input | Contribution`.
#[derive(Clone, Debug)]
pub enum Input {
    One(Contribution),
    Counted(CountedInput),
}

/// `Summaries`: the summaries of the runs of a program and what they are put together from.
pub struct Summaries {
    pub runs: IndexSet<NodeId>,
    pub parts: IndexMap<NodeId, EffectPart>,
    pub inputs: IndexMap<NodeId, Input>,
    pub callers: IndexMap<NodeId, IndexSet<NodeId>>,
    pub summaries: IndexMap<NodeId, EffectSummary>,
    pub steps: IndexMap<NodeId, Notes<JsModel>>,
    pub index: Rc<RefCell<NoteIndex>>,
    pub around: IndexMap<NodeId, Rc<Vec<NodeId>>>,
    pub zones: KeptReadTest,
    pub chains: IndexMap<Rc<Vec<NodeId>>, usize>,
}

impl Default for Summaries {
    fn default() -> Self {
        let index = Rc::new(RefCell::new(NoteIndex::default()));
        Summaries {
            runs: IndexSet::new(),
            parts: IndexMap::new(),
            inputs: IndexMap::new(),
            callers: IndexMap::new(),
            summaries: IndexMap::new(),
            steps: IndexMap::new(),
            zones: KeptReadTest::new(index.clone(), Holder::Answer),
            index,
            around: IndexMap::new(),
            chains: IndexMap::new(),
        }
    }
}

/// `UnitRuns`: the run of most of the nodes of a unit, and where the unit owns a run, the run
/// around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitRuns {
    pub own: NodeId,
    pub around: Option<NodeId>,
}

/// `runs_of_unit`.
pub fn runs_of_unit(tree: &JsTree, unit: NodeId, seen: Option<&mut HashMap<NodeId, NodeId>>) -> UnitRuns {
    let around = covering_unit(tree, &RUN_UNITS, unit, seen);
    if owns_a_run(tree, Some(unit)) {
        return UnitRuns { own: unit, around: Some(around) };
    }
    UnitRuns { own: around, around: None }
}

/// `part_of`.
pub fn part_of(tree: &mut JsTree, judgments: &EffectJudgments, piece: &Piece, runs: UnitRuns) -> EffectPart {
    let unit = piece.unit;
    let UnitRuns { own, around } = runs;
    let mut outside: std::collections::HashSet<NodeId> = std::collections::HashSet::new();
    if around.is_some() {
        outside.insert(unit);
        for child in tree.children(unit) {
            if !evaluated_later(tree, unit, child) {
                outside.extend(tree.walk(child));
            }
        }
    }
    let mut gathered = Gathered::default();
    let mut around_gathered = Gathered::default();
    let mut fresh: HashMap<BindingId, bool> = HashMap::new();
    let mut around_fresh: HashMap<BindingId, bool> = HashMap::new();
    let notes = new_notes::<JsModel>();
    let record = Rc::new(KeyAssumptions::new(no_known_keys()));
    judgments.assuming(record.clone(), |_| {
        let _frame = computing::<JsModel>(judgments as &dyn Any, Some(unit), &notes, INDEXED_KINDS);
        for item in &piece.walk {
            let PartItem::Node(node) = *item else { continue };
            match around {
                Some(around) if outside.contains(&node) => account_node(tree, judgments, &mut around_gathered, node, around, &mut around_fresh),
                _ => account_node(tree, judgments, &mut gathered, node, own, &mut fresh),
            }
        }
        if !notes.borrow().bindings.is_empty() {
            let referenced = judgments.model().bindings_referenced_in(tree, unit);
            notes.borrow_mut().leave_out(referenced.iter(), INDEXED_KINDS);
        }
    });
    let mut given = vec![gathered.contribution(own)];
    let mut kind = RunKind::PLAIN;
    if let Some(around) = around {
        given.insert(0, around_gathered.contribution(around));
        kind = kind_of(tree, unit);
    }
    let contributions: Vec<Contribution> = given.into_iter().flatten().collect();
    let assumed = record.items();
    let nonempty = notes.borrow().is_nonempty();
    if contributions.is_empty() && !nonempty && assumed.is_empty() && kind.is_plain() {
        return EffectPart::default();
    }
    EffectPart { given: contributions, notes: shared(&notes), assumed, kind }
}

/// `_shared`.
fn shared(notes: &Notes<JsModel>) -> Option<Notes<JsModel>> {
    let held = notes.borrow();
    if !held.is_nonempty() {
        return None;
    }
    if held.only_facts() {
        let facts = held.facts.clone();
        drop(held);
        return Some(FACTS_ONLY.with(|kept| kept.borrow_mut().entry(facts).or_insert_with(|| notes.clone()).clone()));
    }
    Some(notes.clone())
}

/// `_account_node`.
fn account_node(tree: &mut JsTree, judgments: &EffectJudgments, summary: &mut Gathered, node: NodeId, func: NodeId, fresh: &mut HashMap<BindingId, bool>) {
    match tree.kind(node).clone() {
        Js::ThrowStatement { .. } => summary.throws = true,
        Js::Identifier { .. } => {
            let (throws, lexical) = {
                let model = judgments.model();
                (!summary.throws && model.read_may_throw(tree, node), model.lexical_binding_read(tree, node))
            };
            if throws {
                summary.throws = true;
            }
            if let Some(lexical) = lexical {
                summary.dead_zone_reads.insert(lexical);
            }
            if reference_role(tree, node) != Role::Read {
                let binding = judgments.model().resolve(tree, node);
                match binding {
                    None => summary.writes_global = true,
                    Some(binding) => account_binding_write(tree, judgments, summary, binding, func),
                }
            } else if judgments.model().stores_elsewhere(tree, node) {
                let binding = judgments.model().declarator_store_binding(tree, node);
                match binding {
                    None => summary.writes_global = true,
                    Some(binding) => account_binding_write(tree, judgments, summary, binding, func),
                }
            }
        }
        Js::MemberExpression { object, .. } => {
            if let Some(base) = object {
                if !judgments.base_is_safe(tree, base) {
                    summary.throws = true;
                }
            }
            if is_member_write_target(tree, node) {
                match judgments.member_write_class(tree, node, func, fresh) {
                    WriteClass::Observable => summary.writes_global = true,
                    WriteClass::ViaResult => summary.mutates_returned_local = true,
                    WriteClass::Unobservable => {}
                }
            } else if object.is_some() && !judgments.getter_free_read(tree, node, None) {
                summary.calls_unknown = true;
            }
        }
        Js::CallExpression { .. } | Js::NewExpression { .. } | Js::TaggedTemplateExpression { .. } => match judgments.resolve_callee(tree, node) {
            Some(ResolvedCallee::Pure) => {}
            Some(ResolvedCallee::Function(callee)) => {
                summary.callees.insert(callee);
                if !summary.calls_through_a_global_name && judgments.calls_through_a_global_name(tree, node) {
                    summary.calls_through_a_global_name = true;
                }
            }
            None => summary.calls_unknown = true,
        },
        Js::ImportExpression { .. } => summary.calls_unknown = true,
        _ => {}
    }
}

/// `_account_binding_write`.
fn account_binding_write(tree: &JsTree, judgments: &EffectJudgments, summary: &mut Gathered, binding: BindingId, func: NodeId) {
    if judgments.owns_binding(binding, func, tree) {
        return;
    }
    let (is_read, implicit, at_the_top) = {
        let model = judgments.model();
        let held = &model.arena[binding];
        (held.is_read(), held.kind == BindingKind::ImplicitGlobal, held.scope == model.root_scope)
    };
    if is_read {
        summary.written_bindings.insert(binding);
    }
    if judgments.write_unobservable(tree, binding) {
        return;
    }
    if implicit || at_the_top {
        summary.writes_global = true;
    } else {
        summary.captured_writes.insert(binding);
    }
}

/// `last_step`: the summary of the run of `func` from `merged`, and the notes of what the step
/// read outside the run.
pub fn last_step(tree: &mut JsTree, judgments: &EffectJudgments, func: NodeId, merged: &EffectSummary, zones: Option<&KeptReadTest>) -> (EffectSummary, Option<Notes<JsModel>>) {
    let root = judgments.model().root;
    let mut throws = merged.throws;
    let mut wraps = false;
    let mut captured_writes: BTreeSet<BindingId> = (*merged.captured_writes).clone();
    let mut written_bindings: BTreeSet<BindingId> = (*merged.written_bindings).clone();
    let mut dead_zone_reads: BTreeSet<BindingId> = (*merged.dead_zone_reads).clone();
    let notes = new_notes::<JsModel>();
    let resumes_into_a_global_name;
    {
        let _frame = computing::<JsModel>(judgments as &dyn Any, if func == root { None } else { Some(func) }, &notes, KindSet::EMPTY);
        let is_function = tree.kind(func).is_function();
        if is_function && wraps_return(tree, func) {
            wraps = true;
        }
        if func != root && !(is_function && tree.kind(func).function_is_generator()) {
            for binding in dead_zone_reads.iter().copied().collect::<Vec<_>>() {
                if judgments.owns_binding(binding, func, tree) && !judgments.binding_reads_past_dead_zone(tree, binding, zones) {
                    throws = true;
                }
            }
            dead_zone_reads.retain(|binding| !judgments.owns_binding(*binding, func, tree));
        } else {
            dead_zone_reads.clear();
        }
        if func != root {
            let owned: BTreeSet<BindingId> = captured_writes.union(&written_bindings).copied().filter(|binding| judgments.owns_binding(*binding, func, tree)).collect();
            if !owned.is_empty() && judgments.keeps_its_closures(tree, func) {
                captured_writes = captured_writes.difference(&owned).copied().collect();
                written_bindings = written_bindings.difference(&owned).copied().collect();
            }
        }
        resumes_into_a_global_name = wraps && merged.calls_through_a_global_name && judgments.code_may_rebind_a_global_name(tree);
    }
    let summary = kept_summary(
        merged.writes_global,
        throws,
        merged.calls_unknown || resumes_into_a_global_name,
        merged.mutates_returned_local,
        wraps,
        &captured_writes,
        &written_bindings,
        &dead_zone_reads,
        merged.calls_through_a_global_name,
    );
    let nonempty = notes.borrow().is_nonempty();
    (summary, if nonempty { Some(notes) } else { None })
}

/// `intrinsics_pristine`.
pub fn intrinsics_pristine(tree: &JsTree, model: &SemanticModel) -> bool {
    if model.has_reflection_surface(tree) || model.has_opaque_global_write(tree) {
        return false;
    }
    let bindings = &model.arena[model.root_scope].bindings;
    if PURE_INTRINSIC_ROOTS.iter().any(|name| bindings.contains_key(*name)) {
        return false;
    }
    !model.writes_a_trusted_root(tree)
}

/// `global_installs`. Takes the model mutably: `installs_in_code` hands the install assumptions
/// of the units to its record of key assumptions.
pub fn global_installs(tree: &JsTree, model: &mut SemanticModel) -> GlobalInstalls {
    if model.has_reflection_surface(tree) || model.has_opaque_global_write(tree) {
        return ANY_INSTALL;
    }
    if let Some(&proto) = model.arena[model.root_scope].bindings.get("__proto__") {
        let proto = &model.arena[proto];
        if proto.kind == BindingKind::ImplicitGlobal && !proto.writes.is_empty() {
            return ANY_INSTALL;
        }
    }
    model.installs_in_code(tree)
}

/// `_runs_around`.
fn runs_around(tree: &JsTree, unit: NodeId, runs: &IndexSet<NodeId>, held: &mut HashMap<NodeId, Rc<Vec<NodeId>>>) -> Rc<Vec<NodeId>> {
    let mut passed: Vec<NodeId> = Vec::new();
    let mut cursor = unit;
    let mut chain = held.get(&cursor).cloned();
    while chain.is_none() {
        let Some(parent) = tree.parent(cursor) else {
            chain = Some(Rc::new(Vec::new()));
            break;
        };
        passed.push(cursor);
        cursor = parent;
        chain = held.get(&cursor).cloned();
    }
    let mut chain = chain.expect("a chain");
    for node in passed.into_iter().rev() {
        if let Some(parent) = tree.parent(node) {
            if runs.contains(&parent) {
                let mut longer = Vec::with_capacity(chain.len() + 1);
                longer.push(parent);
                longer.extend(chain.iter().copied());
                chain = Rc::new(longer);
            }
        }
        held.insert(node, chain.clone());
    }
    chain
}

/// `_stand`.
fn stand(composed: &mut Summaries, unit: NodeId, chain: Rc<Vec<NodeId>>) {
    leave(composed, unit);
    let units = composed.chains.get(&chain).copied().unwrap_or(0);
    let shared = composed.chains.get_key_value(&chain).map(|(k, _)| k.clone()).unwrap_or(chain);
    composed.chains.insert(shared.clone(), units + 1);
    composed.around.insert(unit, shared);
}

/// `_leave`.
fn leave(composed: &mut Summaries, unit: NodeId) -> Vec<NodeId> {
    let Some(chain) = composed.around.shift_remove(&unit) else { return Vec::new() };
    let units = composed.chains[&chain];
    if units > 1 {
        composed.chains.insert(chain.clone(), units - 1);
    } else {
        composed.chains.shift_remove(&chain);
    }
    (*chain).clone()
}

/// `_give`.
fn give(composed: &mut Summaries, contributions: &[Contribution], sign: i64) -> Result<IndexSet<NodeId>> {
    let mut touched = IndexSet::new();
    for contribution in contributions {
        let run = contribution.run;
        match composed.inputs.get_mut(&run) {
            None => {
                if !composed.runs.contains(&run) {
                    if sign > 0 {
                        return Err(Error::Value("a contribution is given to a function that is no run".into()));
                    }
                    continue;
                }
                if sign < 0 {
                    return Err(Error::Value("a contribution is taken out of a run that holds none".into()));
                }
                composed.inputs.insert(run, Input::One(contribution.clone()));
                call(composed, run, &contribution.callees, sign);
            }
            Some(Input::One(held)) => {
                if sign < 0 {
                    if held != contribution {
                        return Err(Error::Value("a contribution is taken out of a run that holds another".into()));
                    }
                    composed.inputs.shift_remove(&run);
                    call(composed, run, &contribution.callees, sign);
                } else {
                    let held = held.clone();
                    let mut counts = CountedInput::default();
                    counts.add(&held, 1);
                    let started = counts.add(contribution, 1);
                    composed.inputs.insert(run, Input::Counted(counts));
                    call(composed, run, &started, sign);
                }
            }
            Some(Input::Counted(counts)) => {
                let moved = counts.add(contribution, sign);
                call(composed, run, &moved, sign);
            }
        }
        touched.insert(run);
    }
    Ok(touched)
}

/// `_call`.
fn call(composed: &mut Summaries, run: NodeId, callees: &[NodeId], sign: i64) {
    for callee in callees {
        if sign > 0 {
            composed.callers.entry(*callee).or_default().insert(run);
        } else if let Some(callers) = composed.callers.get_mut(callee) {
            callers.shift_remove(&run);
            if callers.is_empty() {
                composed.callers.shift_remove(callee);
            }
        }
    }
}

fn unit_of_in<'a>(tree: &'a JsTree, model: &'a SemanticModel) -> impl FnMut(NodeId) -> Option<NodeId> + 'a {
    move |node| model.unit_of(tree, node)
}

/// `_take_part`.
fn take_part(tree: &JsTree, composed: &mut Summaries, model: &SemanticModel, unit: NodeId, part: EffectPart) -> Result<IndexSet<NodeId>> {
    settle_every_standing(part.notes.as_ref(), &mut unit_of_in(tree, model));
    let mut touched = IndexSet::new();
    let old = composed.parts.get(&unit).cloned();
    if let Some(old) = &old {
        composed.index.borrow_mut().drop((Holder::Part, unit), old.notes.as_ref());
        if old.kind != part.kind {
            touched.insert(unit);
        }
    }
    if old.as_ref().is_none_or(|old| old.given != part.given) {
        if let Some(old) = &old {
            touched.extend(give(composed, &old.given, -1)?);
        }
        touched.extend(give(composed, &part.given, 1)?);
    }
    let notes = part.notes.clone();
    composed.parts.insert(unit, part);
    composed.index.borrow_mut().take((Holder::Part, unit), notes.as_ref());
    Ok(touched)
}

/// `_drop_part`.
fn drop_part(composed: &mut Summaries, unit: NodeId) -> Result<IndexSet<NodeId>> {
    let Some(part) = composed.parts.shift_remove(&unit) else { return Ok(IndexSet::new()) };
    composed.index.borrow_mut().drop((Holder::Part, unit), part.notes.as_ref());
    give(composed, &part.given, -1)
}

/// `_drop_run`.
fn drop_run(composed: &mut Summaries, run: NodeId) -> IndexSet<NodeId> {
    composed.runs.shift_remove(&run);
    composed.summaries.shift_remove(&run);
    let step = composed.steps.shift_remove(&run);
    composed.index.borrow_mut().drop((Holder::LastStep, run), step.as_ref());
    let held = composed.inputs.shift_remove(&run);
    call(composed, run, &callees_of(held.as_ref()), -1);
    composed.callers.get(&run).cloned().unwrap_or_default()
}

/// `_callees_of`.
fn callees_of(held: Option<&Input>) -> Vec<NodeId> {
    match held {
        None => Vec::new(),
        Some(Input::One(contribution)) => contribution.callees.clone(),
        Some(Input::Counted(counts)) => counts.callees(),
    }
}

/// `_callees`.
fn callees(composed: &Summaries, run: NodeId) -> Vec<NodeId> {
    callees_of(composed.inputs.get(&run))
}

/// `_merged`, as the summary `together` reads.
fn merged_input(held: Option<&Input>) -> EffectSummary {
    match held {
        None => EffectSummary::default(),
        Some(Input::Counted(counts)) => counts.merged(),
        Some(Input::One(contribution)) => {
            let e = &contribution.effects;
            EffectSummary {
                writes_global: e.writes_global,
                throws: e.throws,
                calls_unknown: e.calls_unknown,
                mutates_returned_local: e.mutates_returned_local,
                wraps_return: false,
                captured_writes: e.captured_writes.clone(),
                written_bindings: e.written_bindings.clone(),
                dead_zone_reads: e.dead_zone_reads.clone(),
                calls_through_a_global_name: e.calls_through_a_global_name,
            }
        }
    }
}

/// `together`: what all of `effects` may do together, before the last step.
pub fn together<'a, E: GivenEffects + 'a>(effects: impl IntoIterator<Item = &'a E>) -> EffectSummary {
    let (mut writes_global, mut throws, mut calls_unknown, mut mutates_returned_local, mut calls_through_a_global_name) = (false, false, false, false, false);
    let mut sets: [BTreeSet<BindingId>; 3] = Default::default();
    for given in effects {
        let (a, b, c, d, e) = given.flags();
        writes_global = writes_global || a;
        throws = throws || b;
        calls_unknown = calls_unknown || c;
        mutates_returned_local = mutates_returned_local || d;
        calls_through_a_global_name = calls_through_a_global_name || e;
        for (into, from) in sets.iter_mut().zip(given.sets()) {
            into.extend(from.iter().copied());
        }
    }
    let [captured, written, dead] = sets;
    EffectSummary {
        writes_global,
        throws,
        calls_unknown,
        mutates_returned_local,
        wraps_return: false,
        captured_writes: Rc::new(captured),
        written_bindings: Rc::new(written),
        dead_zone_reads: Rc::new(dead),
        calls_through_a_global_name,
    }
}

/// `_counted`.
fn counted_input(held: &Input) -> CountedInput {
    match held {
        Input::Counted(counts) => counts.clone(),
        Input::One(contribution) => {
            let mut counts = CountedInput::default();
            counts.add(contribution, 1);
            counts
        }
    }
}

/// `_step`.
fn step(tree: &mut JsTree, judgments: &EffectJudgments, composed: &mut Summaries, run: NodeId) -> EffectSummary {
    let held = composed.inputs.get(&run);
    let mut given = vec![merged_input(held)];
    for callee in callees_of(held) {
        given.push(if composed.runs.contains(&callee) { composed.summaries.get(&callee).cloned().unwrap_or_else(EffectSummary::unknown) } else { EffectSummary::unknown() });
    }
    let merged = together(given.iter());
    let (summary, notes) = last_step(tree, judgments, run, &merged, Some(&composed.zones));
    let before = composed.steps.shift_remove(&run);
    composed.index.borrow_mut().drop((Holder::LastStep, run), before.as_ref());
    if let Some(notes) = notes {
        {
            let model = judgments.model();
            settle_every_standing(Some(&notes), &mut unit_of_in(tree, &model));
        }
        composed.index.borrow_mut().take((Holder::LastStep, run), Some(&notes));
        composed.steps.insert(run, notes);
    }
    if let Some(before) = before {
        forget_zones_no_step_reads(composed, &before);
    }
    summary
}

/// `_forget_zones_no_step_reads`.
fn forget_zones_no_step_reads(composed: &Summaries, before: &Notes<JsModel>) {
    let flat = reads::flattened(before);
    for (binding, kinds) in &flat.bindings {
        if !kinds.contains(ReadKind::References) || !composed.zones.is_failing(*binding) {
            continue;
        }
        let index = composed.index.borrow();
        let held = index.held(&Subject::Binding(*binding), ReadKind::References);
        let read_by_a_step = match held {
            None => false,
            Some(held) => index.owners_of(&holders(Some(held))).iter().any(|(holder, _)| *holder == Holder::LastStep),
        };
        drop(index);
        if !read_by_a_step {
            composed.zones.forget(*binding);
        }
    }
}

/// `_compute`: visit the runs `visit` by cycles of calls, callees first; the runs whose summary
/// changed, each with the summary it had before.
fn compute(tree: &mut JsTree, judgments: &EffectJudgments, composed: &mut Summaries, visit: Vec<NodeId>, marked: &IndexSet<NodeId>) -> IndexMap<NodeId, Option<EffectSummary>> {
    let visiting: IndexSet<NodeId> = visit.iter().copied().collect();
    let mut changed: IndexMap<NodeId, Option<EffectSummary>> = IndexMap::new();
    let components = {
        let composed: &Summaries = composed;
        strongly_connected_components(visit, |run: &NodeId| callees(composed, *run).into_iter().filter(|c| visiting.contains(c)).collect::<Vec<_>>())
    };
    for component in components {
        if !component.iter().any(|run| marked.contains(run)) && !component.iter().any(|run| callees(composed, *run).iter().any(|callee| changed.contains_key(callee))) {
            continue;
        }
        let before: IndexMap<NodeId, Option<EffectSummary>> = component.iter().map(|run| (*run, composed.summaries.get(run).cloned())).collect();
        let lone = component.len() == 1 && !callees(composed, component[0]).iter().any(|c| visiting.contains(c) && *c == component[0]);
        if lone {
            let summary = step(tree, judgments, composed, component[0]);
            composed.summaries.insert(component[0], summary);
        } else {
            for run in &component {
                composed.summaries.insert(*run, EffectSummary::default());
            }
            let mut moving = true;
            while moving {
                moving = false;
                for run in &component {
                    let summary = step(tree, judgments, composed, *run);
                    if composed.summaries.get(run) != Some(&summary) {
                        composed.summaries.insert(*run, summary);
                        moving = true;
                    }
                }
                if tree.failed() {
                    break;
                }
            }
        }
        for run in &component {
            if composed.summaries.get(run) != before[run].as_ref() {
                changed.insert(*run, before[run].clone());
            }
        }
    }
    changed
}

/// `build_summaries`: the summaries of the runs of the model of `judgments`, from scratch.
pub fn build_summaries(tree: &mut JsTree, judgments: &EffectJudgments) -> Result<Summaries> {
    let model_rc = judgments.model_rc().clone();
    let (root, units): (NodeId, Vec<NodeId>) = {
        let model = model_rc.borrow();
        (model.root, model.pieces.keys().copied().collect())
    };
    let mut composed = Summaries::default();
    composed.runs.insert(root);
    for unit in &units {
        if *unit != root && owns_a_run(tree, Some(*unit)) {
            composed.runs.insert(*unit);
        }
    }
    let mut evaluating: HashMap<NodeId, NodeId> = HashMap::new();
    let mut holding: HashMap<NodeId, Rc<Vec<NodeId>>> = HashMap::new();
    for unit in units {
        let runs = runs_of_unit(tree, unit, Some(&mut evaluating));
        let part = {
            let model = model_rc.borrow();
            let piece = &model.pieces[&unit];
            // `part_of` reads the piece while the judgments read the model: both borrow it.
            let piece = piece.clone();
            drop(model);
            part_of(tree, judgments, &piece, runs)
        };
        {
            let model = model_rc.borrow();
            take_part(tree, &mut composed, &model, unit, part)?;
        }
        let chain = runs_around(tree, unit, &composed.runs, &mut holding);
        stand(&mut composed, unit, chain);
        if tree.failed() {
            return Ok(composed);
        }
    }
    let runs: Vec<NodeId> = composed.runs.iter().copied().collect();
    let marked: IndexSet<NodeId> = composed.runs.clone();
    compute(tree, judgments, &mut composed, runs, &marked);
    Ok(composed)
}

/// `SummaryChange`: what one update of the summaries changed.
pub struct SummaryChange {
    pub runs: IndexMap<NodeId, Option<EffectSummary>>,
    pub dropped: IndexMap<NodeId, Option<EffectSummary>>,
    pub parts: Vec<NodeId>,
}

/// `_steps_whose_zones_changed`.
fn steps_whose_zones_changed(tree: &mut JsTree, judgments: &EffectJudgments, composed: &Summaries, report: &ModelChange<JsModel>, reads: &[NodeId]) -> IndexSet<NodeId> {
    let (anew, model_rc) = {
        let model = judgments.model();
        (model.units_recording_anew(tree, report), judgments.model_rc().clone())
    };
    let mut due = IndexSet::new();
    let zones = &composed.zones;
    let changed = {
        let model = model_rc.borrow();
        zones.update(tree, &model, report, reads.iter().copied(), &anew, &mut |tree: &mut JsTree, binding: BindingId, read: NodeId| {
            judgments.kept_read_runs_past_dead_zone(tree, zones, binding, read)
        })
    };
    for binding in changed {
        let index = composed.index.borrow();
        if let Some(held) = index.held(&Subject::Binding(binding), ReadKind::References) {
            for (holder, node) in index.owners_of(&holders(Some(held))) {
                if holder == Holder::LastStep {
                    due.insert(node);
                }
            }
        }
    }
    due
}

/// `update_summaries`: make `composed` the summaries of the model of `judgments` as it now
/// stands, from what changed since they were put together.
pub fn update_summaries(tree: &mut JsTree, judgments: &EffectJudgments, composed: &mut Summaries, changed: &Changed<JsModel>) -> Result<SummaryChange> {
    let model_rc = judgments.model_rc().clone();
    let root = model_rc.borrow().root;
    let report = changed.known::<ModelChange<JsModel>>()?;
    let mut marked: IndexSet<NodeId> = IndexSet::new();
    let mut moved: IndexSet<NodeId> = IndexSet::new();
    let mut dropped: IndexMap<NodeId, Option<EffectSummary>> = IndexMap::new();
    for unit in &report.dropped_units {
        marked.extend(drop_part(composed, *unit)?);
        moved.extend(leave(composed, *unit));
    }
    for unit in &report.dropped_units {
        if composed.runs.contains(unit) {
            dropped.insert(*unit, composed.summaries.get(unit).cloned());
            marked.extend(drop_run(composed, *unit));
        }
    }
    for unit in &report.new_units {
        if *unit != root && owns_a_run(tree, Some(*unit)) && model_rc.borrow().pieces.contains_key(unit) {
            composed.runs.insert(*unit);
            marked.insert(*unit);
        }
    }
    let mut due: Vec<NodeId> = Vec::new();
    let mut zones: Vec<NodeId> = Vec::new();
    let owners = {
        let model = model_rc.borrow();
        let index = composed.index.borrow();
        reached(&index, tree, &model, changed, INDEXED_KINDS)?
    };
    for (holder, node) in owners {
        match holder {
            Holder::Part => {
                if model_rc.borrow().pieces.contains_key(&node) {
                    due.push(node);
                }
            }
            Holder::Answer => zones.push(node),
            _ => {
                if composed.runs.contains(&node) {
                    marked.insert(node);
                }
            }
        }
    }
    marked.extend(steps_whose_zones_changed(tree, judgments, composed, &report, &zones));
    let mut evaluating: HashMap<NodeId, NodeId> = HashMap::new();
    for unit in &due {
        let piece = model_rc.borrow().pieces[unit].clone();
        let runs = runs_of_unit(tree, *unit, Some(&mut evaluating));
        let part = part_of(tree, judgments, &piece, runs);
        let model = model_rc.borrow();
        marked.extend(take_part(tree, composed, &model, *unit, part)?);
    }
    let mut holding: HashMap<NodeId, Rc<Vec<NodeId>>> = HashMap::new();
    let placed: Vec<NodeId> = report.rebuilt_units.iter().chain(report.relooked_units.iter()).chain(report.new_units.iter()).copied().collect();
    for unit in placed {
        if !model_rc.borrow().pieces.contains_key(&unit) {
            continue;
        }
        let now = runs_around(tree, unit, &composed.runs, &mut holding);
        let before = composed.around.get(&unit).cloned();
        if before.as_deref() != Some(&*now) {
            if let Some(before) = &before {
                moved.extend(before.iter().copied());
            }
            moved.extend(now.iter().copied());
            stand(composed, unit, now);
        }
    }
    moved.shift_remove(&root);
    marked.extend(moved);
    marked.retain(|run| composed.runs.contains(run));
    let mut visit: IndexSet<NodeId> = IndexSet::new();
    let mut pending: Vec<NodeId> = marked.iter().copied().collect();
    while let Some(run) = pending.pop() {
        if visit.contains(&run) || !composed.runs.contains(&run) {
            continue;
        }
        visit.insert(run);
        if let Some(callers) = composed.callers.get(&run) {
            pending.extend(callers.iter().copied());
        }
    }
    let runs = compute(tree, judgments, composed, visit.into_iter().collect(), &marked);
    Ok(SummaryChange { runs, dropped, parts: due })
}

/// `_writers`.
fn writers_of(composed: &Summaries) -> IndexMap<BindingId, IndexSet<NodeId>> {
    let mut writers: IndexMap<BindingId, IndexSet<NodeId>> = IndexMap::new();
    let root = composed.runs.first().copied();
    for (run, summary) in &composed.summaries {
        if Some(*run) == root {
            continue;
        }
        for binding in summary.written_bindings.iter() {
            writers.entry(*binding).or_default().insert(*run);
        }
    }
    writers
}

/// `effect_state`.
pub fn effect_state(pristine: bool, installs: GlobalInstalls, composed: &Summaries) -> EffectState {
    EffectState {
        intrinsics_pristine: pristine,
        installs,
        functions: composed.runs.iter().copied().collect(),
        summaries: composed.summaries.clone(),
        writers: writers_of(composed),
        change: Rc::new(EffectChange::default()),
    }
}

/// `_publish`: carry the runs `change` dropped and the summaries it changed over to the writers
/// of each binding; the bindings whose writers changed.
fn publish(state: &mut EffectState, composed: &Summaries, change: &SummaryChange) -> IndexSet<BindingId> {
    let root = composed.runs.first().copied();
    let mut before: IndexMap<BindingId, IndexSet<NodeId>> = IndexMap::new();
    for (run, old) in &change.dropped {
        if let Some(old) = old {
            unwrite(state, *run, old, &mut before);
        }
    }
    for (run, old) in &change.runs {
        if Some(*run) == root {
            continue;
        }
        if let Some(old) = old {
            unwrite(state, *run, old, &mut before);
        }
        for binding in composed.summaries[run].written_bindings.iter() {
            let writers = state.writers.entry(*binding).or_default();
            before.entry(*binding).or_insert_with(|| writers.clone());
            writers.insert(*run);
        }
    }
    before
        .into_iter()
        .filter(|(binding, was)| {
            let now = state.writers.get(binding);
            let same = match now {
                None => was.is_empty(),
                Some(now) => now.len() == was.len() && now.iter().all(|r| was.contains(r)),
            };
            !same
        })
        .map(|(binding, _)| binding)
        .collect()
}

/// `_unwrite`.
fn unwrite(state: &mut EffectState, run: NodeId, summary: &EffectSummary, before: &mut IndexMap<BindingId, IndexSet<NodeId>>) {
    for binding in summary.written_bindings.iter() {
        if let Some(writers) = state.writers.get_mut(binding) {
            before.entry(*binding).or_insert_with(|| writers.clone());
            writers.shift_remove(&run);
            if writers.is_empty() {
                state.writers.shift_remove(binding);
            }
        }
    }
}

/// `KeptEffects`: the effect model kept across edits for the write scan `scan`.
pub struct KeptEffects {
    pub scan: Rc<RefCell<ScanState>>,
    pub model: SharedModel,
    pub standing: Standing<JsModel>,
    pub composed: Summaries,
    pub state: Rc<RefCell<EffectState>>,
    pub recorded: bool,
}

/// `_READS`.
const READS: &[ReportKind] = &[ReportKind::ModelChange, ReportKind::RecordChange, ReportKind::ScanChange, ReportKind::FlowChange];

/// `_kept_standing`.
fn kept_standing(model: &SemanticModel, scan: &ScanState, dominance: Option<&DominanceModel>) -> Result<Standing<JsModel>> {
    let flow = match dominance {
        None => Position::Nowhere,
        Some(dominance) => Position::at(AnyReport::Flow(report_of(dominance.control_flow()))),
    };
    let mut positions = IndexMap::new();
    positions.insert(ReportKind::ModelChange, Position::at(AnyReport::Model(model_change_report(model))));
    positions.insert(ReportKind::RecordChange, Position::at(AnyReport::Record(scan.records.change())));
    positions.insert(ReportKind::ScanChange, Position::at(AnyReport::Scan(scan.change.clone())));
    positions.insert(ReportKind::FlowChange, flow);
    Standing::new(READS, positions)
}

/// `_judgments`.
fn judgments_over(tree: &JsTree, model: &SharedModel, writes: Rc<IntrinsicWrites>, dominance: Option<Rc<DominanceModel>>, state: &EffectState) -> EffectJudgments {
    EffectJudgments::new(tree, model.clone(), dominance, writes, Rc::new(RunRecords::default()), state.intrinsics_pristine, state.installs.clone())
}

/// `build_kept_effects`: the effect model of the program of the write scan `scan`, served as
/// `writes`, built from scratch with the ordering model `dominance`.
pub fn build_kept_effects(tree: &mut JsTree, model: SharedModel, scan: Rc<RefCell<ScanState>>, writes: Rc<IntrinsicWrites>, dominance: Option<Rc<DominanceModel>>) -> Result<KeptEffects> {
    let pristine = intrinsics_pristine(tree, &model.borrow());
    let installs = global_installs(tree, &mut model.borrow_mut());
    let state = EffectState::new(pristine, installs);
    let judgments = judgments_over(tree, &model, writes, dominance.clone(), &state);
    let composed = build_summaries(tree, &judgments)?;
    drop(judgments);
    let state = effect_state(state.intrinsics_pristine, state.installs, &composed);
    let standing = kept_standing(&model.borrow(), &scan.borrow(), dominance.as_deref())?;
    Ok(KeptEffects { scan, model, standing, composed, state: Rc::new(RefCell::new(state)), recorded: false })
}

/// `update_kept_effects`: make `kept` the effect model of its program as it now stands.
pub fn update_kept_effects(tree: &mut JsTree, kept: &Rc<RefCell<KeptEffects>>, changes: ChangeSet<'_, ModelCache>) -> Result<()> {
    let models = changes.models;
    let model = kept.borrow().model.clone();
    let pristine = intrinsics_pristine(tree, &model.borrow());
    let installs = global_installs(tree, &mut model.borrow_mut());
    let mut facts: BTreeSet<EffectFact> = BTreeSet::new();
    {
        let held = kept.borrow();
        let state = held.state.borrow();
        if pristine != state.intrinsics_pristine {
            facts.insert(EffectFact::IntrinsicsPristine);
        }
        if installs.pristine != state.installs.pristine {
            facts.insert(EffectFact::GlobalPristine);
        }
        if installs != state.installs {
            facts.insert(EffectFact::InstallKeys);
        }
    }
    let state_rc = kept.borrow().state.clone();
    {
        let mut state = state_rc.borrow_mut();
        state.intrinsics_pristine = pristine;
        state.installs = installs;
    }
    let writes = models.intrinsic_writes(tree)?;
    let dominance = models.dominance(tree)?;
    let judgments = judgments_over(tree, &model, writes, Some(dominance.clone()), &state_rc.borrow());
    let now = {
        let held = kept.borrow();
        let scan = held.scan.borrow();
        kept_standing(&model.borrow(), &scan, Some(&dominance))?
    };
    let report = EffectChange::<JsModel> { facts: facts.clone(), ..EffectChange::default() };
    let changed = kept.borrow().standing.until(&now)?.including(AnyReport::Effect(Rc::new(report)))?;
    let mut held = kept.borrow_mut();
    let change = update_summaries(tree, &judgments, &mut held.composed, &changed)?;
    let mut state = state_rc.borrow_mut();
    let writers = publish(&mut state, &held.composed, &change);
    let runs: IndexSet<NodeId> = change.runs.keys().chain(change.dropped.keys()).copied().collect();
    let report = Rc::new(EffectChange::<JsModel> { runs, facts, writers, ..EffectChange::default() });
    crate::scripts::js::analysis::changes::ReportChain::set_later(&*state.change, Some(report.clone()));
    state.change = report;
    state.functions = held.composed.runs.iter().copied().collect();
    state.summaries = held.composed.summaries.clone();
    if held.recorded {
        let model = model.borrow();
        for unit in &change.parts {
            let part = &held.composed.parts[unit];
            model.assumed_keys.take(part.assumed.iter().map(|(node, names)| (*node, names.as_ref())));
        }
    }
    held.standing = now;
    Ok(())
}

/// `record_assumed_keys`.
pub fn record_assumed_keys(kept: &Rc<RefCell<KeptEffects>>) {
    let mut held = kept.borrow_mut();
    if held.recorded {
        return;
    }
    {
        let model = held.model.borrow();
        for part in held.composed.parts.values() {
            model.assumed_keys.take(part.assumed.iter().map(|(node, names)| (*node, names.as_ref())));
        }
    }
    held.recorded = true;
}

/// `_standing`.
fn standing_counts(composed: &Summaries) -> IndexMap<Vec<NodeId>, usize> {
    composed.chains.iter().map(|(chain, units)| ((**chain).clone(), *units)).collect()
}

/// `_index_of`.
fn index_of(composed: &Summaries) -> NoteIndex {
    let mut index = NoteIndex::default();
    for (unit, part) in &composed.parts {
        index.take((Holder::Part, *unit), part.notes.as_ref());
    }
    for (run, notes) in &composed.steps {
        index.take((Holder::LastStep, *run), Some(notes));
    }
    composed.zones.reads.index_into(&mut index);
    index
}

/// `ReadNotes.__eq__` of two notes held by value.
fn notes_alike(a: reads::ReadNotes<JsModel>, b: reads::ReadNotes<JsModel>) -> bool {
    reads::notes_equal(&Rc::new(RefCell::new(a)), &Rc::new(RefCell::new(b)))
}

fn same_map<K: std::hash::Hash + Eq, V: PartialEq>(a: &IndexMap<K, V>, b: &IndexMap<K, V>) -> bool {
    a.len() == b.len() && a.iter().all(|(k, v)| b.get(k) == Some(v))
}

/// `kept_effects_agree`: whether `kept`, updated in place, holds what `fresh`, built from
/// scratch over the same scan, holds. `_covered` reads where each binding's scope stands.
pub fn kept_effects_agree(tree: &JsTree, kept: &KeptEffects, fresh: &KeptEffects) -> bool {
    let (mine, other) = (&kept.composed, &fresh.composed);
    if mine.runs.len() != other.runs.len() || !mine.runs.iter().all(|r| other.runs.contains(r)) {
        return false;
    }
    if mine.parts.len() != other.parts.len() || !mine.parts.keys().all(|u| other.parts.contains_key(u)) {
        return false;
    }
    let model = kept.model.borrow();
    let scope_node = |binding: &BindingId| model.arena[model.arena[*binding].scope].node;
    let covered = |notes: &Option<Notes<JsModel>>| -> reads::ReadNotes<JsModel> {
        let notes = notes.clone().unwrap_or_else(new_notes::<JsModel>);
        reads::uncovered(tree, &notes, &scope_node)
    };
    for (unit, part) in &mine.parts {
        let theirs = &other.parts[unit];
        if part.given != theirs.given || part.kind != theirs.kind || !notes_alike(covered(&part.notes), covered(&theirs.notes)) {
            return false;
        }
        if kept.recorded && !model.assumed_keys.holds(theirs.assumed.iter().map(|(node, names)| (*node, names.as_ref()))) {
            return false;
        }
    }
    let mine_counted: IndexMap<NodeId, CountedInput> = mine.inputs.iter().map(|(r, h)| (*r, counted_input(h))).filter(|(_, c)| !c.is_empty()).collect();
    let other_counted: IndexMap<NodeId, CountedInput> = other.inputs.iter().map(|(r, h)| (*r, counted_input(h))).filter(|(_, c)| !c.is_empty()).collect();
    let counts_equal = mine_counted.len() == other_counted.len()
        && mine_counted.iter().all(|(run, counts)| other_counted.get(run).is_some_and(|theirs| same_map(&counts.counts, &theirs.counts)));
    if !counts_equal {
        return false;
    }
    let callers_equal = mine.callers.len() == other.callers.len()
        && mine.callers.iter().all(|(callee, runs)| other.callers.get(callee).is_some_and(|theirs| runs.len() == theirs.len() && runs.iter().all(|r| theirs.contains(r))));
    if !callers_equal || !same_map(&mine.summaries, &other.summaries) || !same_map(&mine.around, &other.around) {
        return false;
    }
    if !same_map(&standing_counts(mine), &standing_counts(other)) {
        return false;
    }
    if mine.steps.len() != other.steps.len() || !mine.steps.keys().all(|r| other.steps.contains_key(r)) {
        return false;
    }
    if mine.steps.iter().any(|(run, notes)| !notes_alike(covered(&Some(notes.clone())), covered(&Some(other.steps[run].clone())))) {
        return false;
    }
    if !mine.zones.agrees_with(&other.zones) {
        return false;
    }
    if mine.index.borrow().holdings() != index_of(mine).holdings() {
        return false;
    }
    let (a, b) = (kept.state.borrow(), fresh.state.borrow());
    a.intrinsics_pristine == b.intrinsics_pristine
        && a.installs == b.installs
        && same_map(&a.summaries, &b.summaries)
        && a.writers.len() == b.writers.len()
        && a.writers.iter().all(|(binding, runs)| b.writers.get(binding).is_some_and(|theirs| runs.len() == theirs.len() && runs.iter().all(|r| theirs.contains(r))))
}

#[cfg(test)]
mod tests;
