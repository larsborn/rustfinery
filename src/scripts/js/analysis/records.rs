//! A port of `refinery.lib.scripts.js.analysis.records`: the records a JavaScript semantic model
//! keeps of its bindings beside the model (the built-in names a binding may hold, whether it may
//! hold a built-in object no name leads to, the reference tests a reader asked, the Annex B copy
//! answers and the one function holding the references of a binding), kept across edits.
//!
//! Port notes:
//! - The state does not hold the model (`RecordState.model` of the reference): `build_records`,
//!   `update_records`, `records_agree` and the readers of `BindingRecords` that read the model
//!   take `tree, model`. `BindingRecords` is a handle on the state (`Rc<RefCell<RecordState>>`),
//!   cloned freely; the memos `tests` and `homes` grow through it.
//! - `SemanticModel.change` must be an `Rc<ModelChange>` to stand at it: see
//!   [`model_change_report`].
//! - `update_records` returns the `LookupError`/`ValueError` of the reports as an error.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::error::Result;
use crate::scripts::base::analysis::components::strongly_connected_components;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{AnyReport, ModelChange, Published, RecordChange, RecordGroup, ReportChain, ReportKind, Standing};
use crate::scripts::js::analysis::evaluation::enclosing_run;
use crate::scripts::js::analysis::intrinsics::{
    binding_unattributed_sources, binding_value_leaves, owners_spelled_at, value_sources, SPECIES_KEYS,
};
use crate::scripts::js::analysis::model::{
    container_reference_role, is_delete_operand, is_member_write_target, BindingId, ContainerRole, JsModel, ScopeKind,
    SemanticModel, UseList,
};
use crate::scripts::js::analysis::reads::{self, apart, parts_read, ReadKind, Subject, KINDS_OF_GROUPS};
use crate::scripts::js::builtins::PURE_INTRINSIC_ROOTS;
use crate::scripts::js::keys::{key_may_be, Names};
use crate::scripts::js::model::{Js, JsTree};

/// `_READS`.
const READS: &[ReportKind] = &[ReportKind::ModelChange];

/// `_RESOLUTION_PARTS`.
fn resolution_parts() -> Published {
    parts_read(ReadKind::Resolution).expect("PARTS_READ[RESOLUTION]")
}

/// `_VALUE_PARTS`.
fn value_parts() -> Published {
    parts_read(ReadKind::Values).expect("PARTS_READ[VALUES]")
}

/// `model.change` as the report a reader stands at (`SemanticModel.change` is an `Rc`; W3a
/// replaced the STUB of W3b here).
pub fn model_change_report(model: &SemanticModel) -> Rc<ModelChange<JsModel>> {
    model.change.clone()
}

/// `ReferenceTest`: a test over the references of a binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReferenceTest {
    OnlyDeleted,
    Contained,
    SpeciesUnwritten,
}

impl ReferenceTest {
    pub const ALL: [ReferenceTest; 3] = [ReferenceTest::OnlyDeleted, ReferenceTest::Contained, ReferenceTest::SpeciesUnwritten];

    pub fn value(self) -> &'static str {
        match self {
            ReferenceTest::OnlyDeleted => "only_deleted",
            ReferenceTest::Contained => "contained",
            ReferenceTest::SpeciesUnwritten => "species_unwritten",
        }
    }

    /// `group`.
    pub fn group(self) -> RecordGroup {
        if self == ReferenceTest::OnlyDeleted {
            RecordGroup::RESOLUTION
        } else {
            RecordGroup::OWNED
        }
    }

    /// `ranges_over`.
    pub fn ranges_over(self, kind: UseList) -> bool {
        if self == ReferenceTest::OnlyDeleted {
            return kind == UseList::Reads;
        }
        kind == UseList::Reads || kind == UseList::Writes
    }

    /// `fails`.
    pub fn fails(self, tree: &JsTree, reference: NodeId) -> bool {
        match self {
            ReferenceTest::OnlyDeleted => !is_delete_operand(tree, reference),
            ReferenceTest::Contained => !matches!(
                container_reference_role(tree, reference),
                ContainerRole::MemberRead | ContainerRole::MemberWrite | ContainerRole::VerdictRead
            ),
            ReferenceTest::SpeciesUnwritten => {
                let Some(parent) = tree.parent(reference) else { return false };
                matches!(tree.kind(parent), Js::MemberExpression { object, .. } if *object == Some(reference))
                    && is_member_write_target(tree, parent)
                    && key_may_be(tree, parent, &*SPECIES_KEYS)
            }
        }
    }
}

/// `_Failing`: a reference failing a test, with the unit whose code records it (`None`: judged
/// as a whole).
pub type Failing = (NodeId, Option<NodeId>);

/// `CarriedFact`.
#[derive(Clone, Debug, Default)]
pub struct CarriedFact<F> {
    pub answers: IndexMap<BindingId, F>,
    pub sources: IndexMap<BindingId, Vec<BindingId>>,
    pub holders: IndexMap<BindingId, Vec<BindingId>>,
}

impl<F> CarriedFact<F> {
    fn new() -> Self {
        CarriedFact { answers: IndexMap::new(), sources: IndexMap::new(), holders: IndexMap::new() }
    }
}

/// `_Searched`.
#[derive(Default)]
struct Searched {
    leaves: HashMap<NodeId, Vec<NodeId>>,
    sources: HashMap<NodeId, Option<Vec<BindingId>>>,
}

/// `_Carrier`: how a fact is carried from binding to binding.
trait Carrier {
    type Fact: Clone + PartialEq;
    const GROUP: RecordGroup;
    fn nothing() -> Self::Fact;
    fn direct(tree: &JsTree, model: &SemanticModel, binding: BindingId, searched: &mut Searched) -> (Self::Fact, Vec<BindingId>);
    fn join(found: Vec<Self::Fact>) -> Self::Fact;
}

/// `_NAMES`.
struct NamesCarrier;

impl Carrier for NamesCarrier {
    type Fact = Names;
    const GROUP: RecordGroup = RecordGroup::NAMES;

    fn nothing() -> Names {
        Names::new()
    }

    /// `_names_given`.
    fn direct(tree: &JsTree, model: &SemanticModel, binding: BindingId, searched: &mut Searched) -> (Names, Vec<BindingId>) {
        let mut names = Names::new();
        let mut sources: IndexSet<BindingId> = IndexSet::new();
        for leaf in binding_value_leaves(tree, model, binding, Some(&mut searched.leaves)) {
            let Js::Identifier { name, .. } = tree.kind(leaf) else {
                names.extend(owners_spelled_at(tree, leaf, &model.assumed_keys));
                continue;
            };
            if PURE_INTRINSIC_ROOTS.contains(name.as_str()) {
                names.insert(name.clone());
            } else {
                match model.resolve(tree, leaf) {
                    None => {
                        names.insert(name.clone());
                    }
                    Some(source) => {
                        sources.insert(source);
                    }
                }
            }
        }
        (names, sources.into_iter().collect())
    }

    /// `_united`.
    fn join(found: Vec<Names>) -> Names {
        found.into_iter().flatten().collect()
    }
}

/// `_UNATTRIBUTED`.
struct UnattributedCarrier;

impl Carrier for UnattributedCarrier {
    type Fact = bool;
    const GROUP: RecordGroup = RecordGroup::UNATTRIBUTED;

    fn nothing() -> bool {
        false
    }

    /// `_unattributed_given`.
    fn direct(tree: &JsTree, model: &SemanticModel, binding: BindingId, searched: &mut Searched) -> (bool, Vec<BindingId>) {
        let (leaf, values) = binding_unattributed_sources(tree, model, binding);
        if leaf {
            return (true, Vec::new());
        }
        match value_sources(tree, model, &values, Some(&mut searched.sources)) {
            None => (true, Vec::new()),
            Some(sources) => (false, sources),
        }
    }

    fn join(found: Vec<bool>) -> bool {
        found.into_iter().any(|f| f)
    }
}

/// The key of an Annex B copy (`_copy_key`): declaration, block, var, conditional.
pub type CopyKey = (NodeId, BindingId, BindingId, bool);

/// `RecordState`: the records of the bindings of a model, kept across its updates.
pub struct RecordState {
    pub standing: Standing<JsModel>,
    pub names: CarriedFact<Names>,
    pub unattributed: CarriedFact<bool>,
    pub tests: IndexMap<(BindingId, ReferenceTest), Option<Failing>>,
    pub copies: IndexMap<CopyKey, bool>,
    pub homes: IndexMap<BindingId, Option<NodeId>>,
    pub change: Rc<RecordChange<JsModel>>,
}

/// `BindingRecords`: the records a cache serves, read off their kept state.
#[derive(Clone)]
pub struct BindingRecords {
    pub state: Rc<RefCell<RecordState>>,
}

impl BindingRecords {
    /// `BindingRecords(state)`: records read off the state, shared with whoever holds it.
    pub fn new(state: Rc<RefCell<RecordState>>) -> BindingRecords {
        BindingRecords { state }
    }

    /// The same as [`BindingRecords::new`] (records over a state shared with others).
    pub fn over(state: Rc<RefCell<RecordState>>) -> BindingRecords {
        BindingRecords { state }
    }

    /// `change`.
    pub fn change(&self) -> Rc<RecordChange<JsModel>> {
        self.state.borrow().change.clone()
    }

    /// `names_of` (a read path of `ReadKind.NAMES` on the binding).
    pub fn names_of(&self, binding: BindingId) -> Names {
        let _ = reads::enter_read_path::<JsModel>(ReadKind::Names, Some(Subject::Binding(binding)), &[]);
        self.state.borrow().names.answers.get(&binding).cloned().unwrap_or_default()
    }

    /// `may_hold_unattributed` (a read path of `ReadKind.UNATTRIBUTED` on the binding).
    pub fn may_hold_unattributed(&self, binding: BindingId) -> bool {
        let _ = reads::enter_read_path::<JsModel>(ReadKind::Unattributed, Some(Subject::Binding(binding)), &[]);
        self.state.borrow().unattributed.answers.get(&binding).copied().unwrap_or(false)
    }

    /// `holds` (a read path of the kind of the group of the test on the binding).
    pub fn holds(&self, tree: &JsTree, model: &SemanticModel, binding: BindingId, test: ReferenceTest) -> bool {
        let group = test.group();
        let kind = KINDS_OF_GROUPS.iter().find(|(g, _)| *g == group).map(|(_, k)| *k).expect("a kind for the group");
        let _ = reads::enter_read_path::<JsModel>(kind, Some(Subject::Binding(binding)), &[]);
        let key = (binding, test);
        let known = self.state.borrow().tests.get(&key).copied();
        let failing = match known {
            Some(failing) => failing,
            None => {
                let failing = {
                    let _apart = apart::<JsModel>();
                    failing_reference(tree, model, binding, test, None, true)
                };
                self.state.borrow_mut().tests.insert(key, failing);
                failing
            }
        };
        failing.is_none()
    }

    /// `one_function_holding` (a read path of `ReadKind.ONE_FUNCTION` on the binding).
    pub fn one_function_holding(&self, tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<NodeId> {
        let _ = reads::enter_read_path::<JsModel>(ReadKind::OneFunction, Some(Subject::Binding(binding)), &[]);
        let known = self.state.borrow().homes.get(&binding).copied();
        match known {
            Some(home) => home,
            None => {
                let home = {
                    let _apart = apart::<JsModel>();
                    one_function_holding(tree, model, binding)
                };
                self.state.borrow_mut().homes.insert(binding, home);
                home
            }
        }
    }
}

/// `_every_binding`: every binding of the model, scope by scope from a stack.
pub fn every_binding(model: &SemanticModel) -> Vec<BindingId> {
    let mut out = Vec::new();
    let mut pending = vec![model.root_scope];
    while let Some(scope) = pending.pop() {
        let scope = &model.arena[scope];
        out.extend(scope.bindings.values().copied());
        pending.extend(scope.children.iter().copied());
    }
    out
}

/// Whether the binding is made by the top of the script (`binding.scope.kind is ScopeKind.SCRIPT`).
pub fn bound_at_the_top(model: &SemanticModel, binding: BindingId) -> bool {
    model.arena[model.arena[binding].scope].kind == ScopeKind::Script
}

/// `_rehold`.
fn rehold(
    holders: &mut IndexMap<BindingId, Vec<BindingId>>,
    released: &IndexMap<BindingId, HashSet<BindingId>>,
    held: &IndexMap<BindingId, Vec<BindingId>>,
) {
    let mut sources: IndexSet<BindingId> = released.keys().copied().collect();
    sources.extend(held.keys().copied());
    let none = HashSet::new();
    for source in sources {
        let gone = released.get(&source).unwrap_or(&none);
        let mut kept: Vec<BindingId> = holders.get(&source).map(|h| h.iter().copied().filter(|b| !gone.contains(b)).collect()).unwrap_or_default();
        kept.extend(held.get(&source).map(|h| h.as_slice()).unwrap_or(&[]));
        if kept.is_empty() {
            holders.shift_remove(&source);
        } else {
            holders.insert(source, kept);
        }
    }
}

/// `_answered`.
fn answered<C: Carrier>(fact: &CarriedFact<C::Fact>, bindings: &IndexSet<BindingId>, direct: &HashMap<BindingId, C::Fact>) -> IndexMap<BindingId, C::Fact> {
    let sources = &fact.sources;
    let mut answers: IndexMap<BindingId, C::Fact> = IndexMap::new();
    let inside = |binding: &BindingId| -> Vec<BindingId> {
        sources.get(binding).map(|s| s.iter().copied().filter(|b| bindings.contains(b)).collect()).unwrap_or_default()
    };
    for component in strongly_connected_components(bindings.iter().copied(), inside) {
        let members: HashSet<BindingId> = component.iter().copied().collect();
        let mut found: Vec<C::Fact> = Vec::new();
        for member in &component {
            found.push(direct[member].clone());
            for source in sources.get(member).map(|s| s.as_slice()).unwrap_or(&[]) {
                if members.contains(source) {
                    continue;
                }
                found.push(if bindings.contains(source) {
                    answers[source].clone()
                } else {
                    fact.answers.get(source).cloned().unwrap_or_else(C::nothing)
                });
            }
        }
        let answer = C::join(found);
        for member in component {
            answers.insert(member, answer.clone());
        }
    }
    answers
}

/// `_carried`.
fn carried<C: Carrier>(tree: &JsTree, model: &SemanticModel, searched: &mut Searched) -> CarriedFact<C::Fact> {
    let mut fact = CarriedFact::new();
    let bindings: IndexSet<BindingId> = every_binding(model).into_iter().collect();
    let mut direct: HashMap<BindingId, C::Fact> = HashMap::new();
    let mut held: IndexMap<BindingId, Vec<BindingId>> = IndexMap::new();
    for &binding in &bindings {
        let (value, sources) = C::direct(tree, model, binding, searched);
        direct.insert(binding, value);
        if !sources.is_empty() {
            for &source in &sources {
                held.entry(source).or_default().push(binding);
            }
            fact.sources.insert(binding, sources);
        }
    }
    rehold(&mut fact.holders, &IndexMap::new(), &held);
    for (binding, answer) in answered::<C>(&fact, &bindings, &direct) {
        if answer != C::nothing() {
            fact.answers.insert(binding, answer);
        }
    }
    fact
}

/// `_carry`.
fn carry<C: Carrier>(
    tree: &JsTree,
    model: &SemanticModel,
    fact: &mut CarriedFact<C::Fact>,
    report: &ModelChange<JsModel>,
    note: &mut dyn FnMut(BindingId, RecordGroup),
    searched: &mut Searched,
) {
    let mut released: IndexMap<BindingId, HashSet<BindingId>> = IndexMap::new();
    for &binding in &report.dropped_bindings {
        fact.answers.shift_remove(&binding);
        fact.holders.shift_remove(&binding);
        for source in fact.sources.shift_remove(&binding).unwrap_or_default() {
            released.entry(source).or_default().insert(binding);
        }
    }
    let value = value_parts();
    let mut changed: Vec<BindingId> =
        report.published_bindings.iter().filter(|(_, parts)| parts.intersects(value)).map(|(b, _)| *b).collect();
    changed.extend(report.new_bindings.iter().copied());
    let mut direct: HashMap<BindingId, C::Fact> = HashMap::new();
    let mut held: IndexMap<BindingId, Vec<BindingId>> = IndexMap::new();
    for &binding in &changed {
        let (value, sources) = C::direct(tree, model, binding, searched);
        direct.insert(binding, value);
        for source in fact.sources.shift_remove(&binding).unwrap_or_default() {
            released.entry(source).or_default().insert(binding);
        }
        if !sources.is_empty() {
            for &source in &sources {
                held.entry(source).or_default().push(binding);
            }
            fact.sources.insert(binding, sources);
        }
    }
    rehold(&mut fact.holders, &released, &held);
    let mut asked: IndexSet<BindingId> = changed.iter().copied().collect();
    let mut pending = changed.clone();
    while let Some(next) = pending.pop() {
        let holders = fact.holders.get(&next).cloned().unwrap_or_default();
        for holder in holders {
            if asked.insert(holder) {
                pending.push(holder);
                direct.insert(holder, C::direct(tree, model, holder, searched).0);
            }
        }
    }
    for (binding, answer) in answered::<C>(fact, &asked, &direct) {
        let before = fact.answers.get(&binding).cloned().unwrap_or_else(C::nothing);
        if answer != before {
            note(binding, C::GROUP);
        }
        if answer != C::nothing() {
            fact.answers.insert(binding, answer);
        } else {
            fact.answers.shift_remove(&binding);
        }
    }
}

/// `_carried_alike`.
fn carried_alike<F: PartialEq>(kept: &CarriedFact<F>, fresh: &CarriedFact<F>) -> bool {
    if kept.answers != fresh.answers || kept.sources != fresh.sources {
        return false;
    }
    let sets = |holders: &IndexMap<BindingId, Vec<BindingId>>| -> HashMap<BindingId, HashSet<BindingId>> {
        holders.iter().map(|(s, h)| (*s, h.iter().copied().collect())).collect()
    };
    sets(&kept.holders) == sets(&fresh.holders)
}

/// `_failing`.
fn failing_reference(
    tree: &JsTree,
    model: &SemanticModel,
    binding: BindingId,
    test: ReferenceTest,
    units: Option<&IndexSet<NodeId>>,
    judged: bool,
) -> Option<Failing> {
    let units: Vec<NodeId> = match units {
        None => model.units_referencing(tree, binding).into_iter().collect(),
        Some(units) => units.iter().copied().collect(),
    };
    for unit in units {
        for (kind, reference) in model.references_in(tree, unit, binding) {
            if test.ranges_over(kind) && test.fails(tree, reference) {
                return Some((reference, Some(unit)));
            }
        }
    }
    if judged {
        for (kind, reference) in model.judged_references(tree, binding) {
            if test.ranges_over(kind) && test.fails(tree, reference) {
                return Some((reference, None));
            }
        }
    }
    None
}

/// `_one_function_holding`.
fn one_function_holding(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<NodeId> {
    let held = &model.arena[binding];
    let mut owner: Option<NodeId> = None;
    let mut body: Option<NodeId> = None;
    let sites: Vec<NodeId> = held.reads.iter().copied().chain(held.store_sites(tree, &model.arena)).collect();
    for site in sites {
        let function = enclosing_run(tree, site);
        let Some(function) = function.filter(|f| tree.kind(*f).is_function()) else { return None };
        match owner {
            None => {
                owner = Some(function);
                body = tree.kind(function).function_body();
            }
            Some(o) if o != function => return None,
            _ => {}
        }
        match body {
            Some(b) if tree.is_descendant_of(site, b) => {}
            _ => return None,
        }
    }
    owner
}

fn copy_answers(tree: &JsTree, model: &SemanticModel) -> IndexMap<CopyKey, bool> {
    model
        .layers
        .annex_b_copies
        .iter()
        .map(|&copy| {
            let c = &model.arena[copy];
            ((c.declaration, c.block, c.var, c.conditional), model.copy_stores_the_function(tree, copy))
        })
        .collect()
}

/// `build_records`: the records of the bindings of `model`, built from scratch.
pub fn build_records(tree: &JsTree, model: &SemanticModel) -> RecordState {
    let mut searched = Searched::default();
    let standing = Standing::at(READS, [AnyReport::Model(model_change_report(model))]).expect("the records read the model");
    let names = carried::<NamesCarrier>(tree, model, &mut searched);
    let unattributed = carried::<UnattributedCarrier>(tree, model, &mut searched);
    RecordState {
        standing,
        names,
        unattributed,
        tests: IndexMap::new(),
        copies: copy_answers(tree, model),
        homes: IndexMap::new(),
        change: Rc::new(RecordChange::default()),
    }
}

/// `update_records`: make `state` the records of `model` as it now stands.
pub fn update_records(tree: &JsTree, model: &SemanticModel, state: &mut RecordState) -> Result<()> {
    let now = Standing::at(READS, [AnyReport::Model(model_change_report(model))])?;
    let report = state.standing.until(&now)?.known::<ModelChange<JsModel>>()?;
    let mut groups: IndexMap<BindingId, RecordGroup> = IndexMap::new();
    let mut note = |binding: BindingId, group: RecordGroup| {
        *groups.entry(binding).or_insert(RecordGroup::empty()) |= group;
    };
    let (resolution, value) = (resolution_parts(), value_parts());
    for (&binding, &parts) in &report.published_bindings {
        let mut group = RecordGroup::empty();
        if parts.intersects(resolution) {
            group |= RecordGroup::RESOLUTION;
        }
        if parts.intersects(value) {
            group |= RecordGroup::VALUES;
        }
        if !group.is_empty() {
            note(binding, group);
        }
    }
    let mut searched = Searched::default();
    carry::<NamesCarrier>(tree, model, &mut state.names, &report, &mut note, &mut searched);
    carry::<UnattributedCarrier>(tree, model, &mut state.unattributed, &report, &mut note, &mut searched);
    let copies = copy_answers(tree, model);
    for (key, &stores) in &copies {
        if state.copies.get(key).copied().unwrap_or(stores) != stores {
            note(key.2, RecordGroup::VALUES);
        }
    }
    state.copies = copies;
    let anew = model.units_recording_anew(tree, &report);
    update_tests(tree, model, state, &report, &anew, &mut note);
    update_homes(tree, model, state, &report, &anew, &mut note);
    let change = Rc::new(RecordChange { groups, facts: report.facts.clone(), later: RefCell::new(None) });
    state.change.set_later(Some(change.clone()));
    state.change = change;
    state.standing = now;
    Ok(())
}

/// `_update_homes`.
fn update_homes(
    tree: &JsTree,
    model: &SemanticModel,
    state: &mut RecordState,
    report: &ModelChange<JsModel>,
    anew: &IndexMap<BindingId, IndexSet<NodeId>>,
    note: &mut dyn FnMut(BindingId, RecordGroup),
) {
    let homes = &mut state.homes;
    for binding in &report.dropped_bindings {
        homes.shift_remove(binding);
    }
    let mut reached: IndexSet<BindingId> = report.published_bindings.keys().copied().collect();
    reached.extend(anew.keys().copied());
    reached.extend(report.rejudged_bindings.iter().copied());
    for binding in reached {
        let Some(&before) = homes.get(&binding) else { continue };
        let home = one_function_holding(tree, model, binding);
        if home != before {
            homes.insert(binding, home);
            note(binding, RecordGroup::ONE_FUNCTION);
        }
    }
}

/// `_update_tests`.
fn update_tests(
    tree: &JsTree,
    model: &SemanticModel,
    state: &mut RecordState,
    report: &ModelChange<JsModel>,
    anew: &IndexMap<BindingId, IndexSet<NodeId>>,
    note: &mut dyn FnMut(BindingId, RecordGroup),
) {
    let dropped = &report.dropped_bindings;
    let tests = &mut state.tests;
    let mut reached: IndexSet<BindingId> = dropped.iter().copied().collect();
    reached.extend(anew.keys().copied());
    reached.extend(report.rejudged_bindings.iter().copied());
    let none = IndexSet::new();
    for binding in reached {
        for test in ReferenceTest::ALL {
            let key = (binding, test);
            let Some(&failing) = tests.get(&key) else { continue };
            if dropped.contains(&binding) {
                tests.shift_remove(&key);
                continue;
            }
            let units = anew.get(&binding).unwrap_or(&none);
            let judged = report.rejudged_bindings.contains(&binding);
            if units.is_empty() && !judged {
                continue;
            }
            if let Some((_, unit)) = failing {
                let reached = match unit {
                    None => judged,
                    Some(unit) => units.contains(&unit),
                };
                if !reached {
                    continue;
                }
            }
            let mut found = failing_reference(tree, model, binding, test, Some(units), judged);
            if found.is_none() && failing.is_some() {
                found = failing_reference(tree, model, binding, test, None, true);
            }
            tests.insert(key, found);
            if found.is_none() != failing.is_none() {
                note(binding, test.group());
            }
        }
    }
}

/// `records_agree`.
pub fn records_agree(tree: &JsTree, model: &SemanticModel, kept: &RecordState, fresh: RecordState) -> bool {
    if kept.copies != fresh.copies {
        return false;
    }
    if !carried_alike(&kept.names, &fresh.names) || !carried_alike(&kept.unattributed, &fresh.unattributed) {
        return false;
    }
    let records = BindingRecords::new(Rc::new(RefCell::new(fresh)));
    if !kept.homes.iter().all(|(&binding, &home)| records.one_function_holding(tree, model, binding) == home) {
        return false;
    }
    kept.tests.iter().all(|(&(binding, test), failing)| failing.is_none() == records.holds(tree, model, binding, test))
}

#[cfg(test)]
mod tests {
    // The records read a built semantic model (`build_semantic_model`, W3a, and the queries of
    // wave 2: `resolve`, `units_referencing`, `references_in`, `judged_references`,
    // `copy_stores_the_function`, `units_recording_anew`); their replay waits on those. The
    // generator `temp/djs/gen/intrinsics_vectors.py` records them (`records` rows).
    use super::*;

    #[test]
    fn reference_tests_are_listed_in_the_order_of_the_reference() {
        let values: Vec<&str> = ReferenceTest::ALL.iter().map(|t| t.value()).collect();
        assert_eq!(values, ["only_deleted", "contained", "species_unwritten"]);
        assert_eq!(ReferenceTest::OnlyDeleted.group(), RecordGroup::RESOLUTION);
        assert_eq!(ReferenceTest::Contained.group(), RecordGroup::OWNED);
        assert!(ReferenceTest::OnlyDeleted.ranges_over(UseList::Reads));
        assert!(!ReferenceTest::OnlyDeleted.ranges_over(UseList::Writes));
        assert!(ReferenceTest::SpeciesUnwritten.ranges_over(UseList::Writes));
        assert!(!ReferenceTest::Contained.ranges_over(UseList::DynamicRefs));
    }
}
