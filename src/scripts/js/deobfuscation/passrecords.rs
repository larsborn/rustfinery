//! The records the JavaScript deobfuscator keeps of the runs of its passes: a port of
//! `refinery.lib.scripts.js.deobfuscation.passrecords`.
//!
//! A run of a pass that changed nothing leaves a record: at this version of the tree, under these
//! answers about the state of the run, the pass has nothing to do. While the record stands, the
//! pass is not run. A pass that looks at one unit at a time is given its looks before it runs
//! ([`PassLooks`], `_Looks` of the reference), which spare the units nothing changed for.
//!
//! # Port notes
//!
//! - `JsPassRecords.check` (a class attribute only the test suite of the reference sets, with
//!   `_EveryLook`, `_Outcome`, `_Layout`, `_check`, `_compare`, `_run_sparing_none` and
//!   `stand_after_the_trial`) is not ported: it compares a run with one that spares nothing and
//!   needs `canonical`, which the base does not port. The records behave as with `check` cleared.
//! - `keeping_looks` is [`KEEPING_LOOKS`] (per thread).
//! - `PassRecords.idle` of the base takes no tree: the records follow the version of the tree
//!   ([`JsPassRecords::sync`]); see the module docs of `pipeline`.
//! - The records are kept with the tree under `kept_results` key [`KEPT_PASS_RECORDS`], and in it
//!   under a key made of the options (by value), the kind of file and the identity of the known
//!   keys, as the reference keys its dict; the known keys are held beside, so that their identity is
//!   not given to another record while the records live.
//! - `RuntimeError` and `UnitPassRefused` are `Error::Value` with the messages of the reference.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use super::admission::{KeptPurity, SharedPurity};
use super::pipeline::{hand_looks, UnitDeclaration};
use crate::error::{Error, Result};
use crate::scripts::base::unitpass::{Due, Looks, Reach, SharedLooks};
use crate::scripts::base::units::{UnitTree, UnitWalk};
use crate::scripts::base::{Failure, ModelCache as ModelCacheTrait, NodeId, PassRecords, Shared, Stop, Transformer, TransformerSpec};
use crate::scripts::js::analysis::cache::{ModelCache, SharedModel};
use crate::scripts::js::analysis::changes::{Fact, ModelChange, ReportKind, RunFact, Standing, ASKED_OF_THE_RUN, EVERY_REPORT_CHAIN};
use crate::scripts::js::analysis::judgments::RunRecords;
use crate::scripts::js::analysis::model::JsModel;
use crate::scripts::js::analysis::reach::{holders, readers_of_the_code_of, reached, Holder, NoteIndex};
use crate::scripts::js::analysis::reads::{self, every_fact, flattened, new_notes, settle_every_standing, Notes, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::unitpass::Look;
use crate::scripts::js::frames;
use crate::scripts::js::keys::KnownKeys;
use crate::scripts::js::model::{Js, JsTree};

/// The key of the records in `kept_results`.
pub const KEPT_PASS_RECORDS: &str = "js.deobfuscation.JsPassRecords";

thread_local! {
    /// `JsPassRecords.keeping_looks`: when cleared, a call keeps nothing of what the runs of a pass
    /// that looks at one unit at a time left in earlier calls.
    pub static KEEPING_LOOKS: Cell<bool> = const { Cell::new(true) };
}

/// What the call reads of the tree as it found it, before the first pass it runs.
pub type ReadInput = Box<dyn FnOnce(&mut JsTree)>;

/// `_State`: what a record is read against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct State {
    pub version: u64,
    pub assuming: bool,
    pub settled: bool,
}

/// `_Entry`: what one run of a pass left at `version` of the tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub version: u64,
    pub assuming: Option<bool>,
    pub settled: Option<bool>,
    pub refused: bool,
    pub deferred: bool,
}

impl Entry {
    /// `of`: the entry of a run that ended in `state` and noted the facts `facts`.
    pub fn of(state: State, facts: &BTreeSet<Fact>) -> Entry {
        let has = |fact: RunFact| facts.contains(&Fact::Run(fact));
        Entry {
            version: state.version,
            assuming: if has(RunFact::Followed) || has(RunFact::Unfollowed) { Some(state.assuming) } else { None },
            settled: if has(RunFact::Settled) || has(RunFact::Unsettled) { Some(state.settled) } else { None },
            refused: has(RunFact::Refused),
            deferred: has(RunFact::Deferred),
        }
    }

    /// `silent`: whether the run asked and told the state of the run nothing.
    pub fn silent(&self) -> bool {
        self.assuming.is_none() && self.settled.is_none() && !self.refused && !self.deferred
    }

    /// `stands`: whether a run of the pass in `state` would repeat the run that left this entry.
    pub fn stands(&self, state: State) -> bool {
        self.version == state.version
            && self.assuming.is_none_or(|a| a == state.assuming)
            && self.settled.is_none_or(|s| s == state.settled)
    }
}

/// `_LOOKING`.
const LOOKING: &[ReportKind] = &[ReportKind::ModelChange];

/// `_asks_an_analysis`: whether `notes` note a read of anything but the state of the run.
pub fn asks_an_analysis(notes: &Notes<JsModel>) -> bool {
    let flat = flattened(notes);
    flat.whole || !flat.units.is_empty() || !flat.reads().is_empty() || flat.facts.iter().any(|fact| !matches!(fact, Fact::Run(_)))
}

fn refused(message: String) -> Error {
    Error::Value(message)
}

fn stop_of(tree: &mut JsTree, error: Option<Error>) -> Stop {
    frames::settle(tree);
    match tree.take_failure() {
        Some(failure) => Stop::Failure(failure),
        None => Stop::Failure(match error {
            Some(error) => Failure::Error(error),
            None => Failure::Recursion,
        }),
    }
}

/// `_Looked`: what the looks of one unit pass left with the tree, under the semantic model
/// `model`.
pub struct Looked {
    pub model: SharedModel,
    pub root: NodeId,
    pub standing: Standing<JsModel>,
    pub index: NoteIndex,
    pub notes: HashMap<NodeId, Notes<JsModel>>,
    pub outside: Option<Notes<JsModel>>,
    pub purity: Option<(SharedPurity, usize)>,
}

impl Looked {
    pub fn new(model: SharedModel, root: NodeId, standing: Standing<JsModel>) -> Looked {
        Looked { model, root, standing, index: NoteIndex::new(), notes: HashMap::new(), outside: None, purity: None }
    }

    /// `keep`.
    pub fn keep(&mut self, unit: NodeId, notes: Notes<JsModel>) {
        self.forget(unit);
        self.index.take((Holder::Part, unit), Some(&notes));
        self.notes.insert(unit, notes);
    }

    /// `forget`.
    pub fn forget(&mut self, unit: NodeId) {
        let notes = self.notes.remove(&unit);
        self.index.drop((Holder::Part, unit), notes.as_ref());
    }

    /// `keep_outside`.
    pub fn keep_outside(&mut self, notes: Option<Notes<JsModel>>) {
        let owner = (Holder::LastStep, self.root);
        let outside = self.outside.take();
        self.index.drop(owner, outside.as_ref());
        self.outside = notes;
        self.index.take(owner, self.outside.as_ref());
    }

    /// `told`: the units whose last look told the run the fact `fact`.
    pub fn told(&self, fact: RunFact) -> HashSet<NodeId> {
        let held = holders(self.index.facts.get(&Fact::Run(fact)));
        self.index.owners_of(held).into_iter().filter(|(holder, _)| *holder == Holder::Part).map(|(_, unit)| unit).collect()
    }
}

/// `_Kept`: what the records keep with the tree under one options and kind of file.
#[derive(Default)]
pub struct Kept {
    pub entries: IndexMap<&'static str, Vec<Entry>>,
    pub looked: IndexMap<&'static str, Rc<RefCell<Looked>>>,
}

impl Kept {
    /// `forget_the_looks`: keep nothing of the runs of the passes that look at one unit at a
    /// time.
    pub fn forget_the_looks(&mut self, units: &HashMap<&'static str, UnitDeclaration>) {
        self.looked.clear();
        self.entries.retain(|name, _| !units.contains_key(name));
    }
}

/// What the tree keeps under [`KEPT_PASS_RECORDS`]: for each options, kind of file and known
/// keys, the known keys and the records.
pub type PassRecordStore = RefCell<IndexMap<String, (Rc<KnownKeys>, Rc<RefCell<Kept>>)>>;

/// `_Looks`: the looks of one run of a unit pass under the records it keeps with the tree.
pub struct PassLooks {
    models: Shared<ModelCache>,
    root: NodeId,
    name: &'static str,
    declaration: UnitDeclaration,
    kept: Rc<RefCell<Kept>>,
    model: Option<SharedModel>,
    fresh: IndexMap<NodeId, Notes<JsModel>>,
    looked_at: HashSet<NodeId>,
    due_now: HashSet<NodeId>,
    looked: Option<Rc<RefCell<Looked>>>,
    first: Option<Due>,
    first_reading: HashSet<NodeId>,
    first_at: u64,
    swept_at: u64,
    spared: bool,
    reading: HashSet<NodeId>,
    through: HashSet<NodeId>,
    epoch: u64,
    changed: HashMap<NodeId, bool>,
    placed: HashMap<NodeId, bool>,
    changed_at: Option<u64>,
    /// `spares`: whether any unit is spared in the first sweep.
    pub spares: bool,
    frames: Vec<Option<reads::Frame>>,
}

impl PassLooks {
    pub fn new(models: Shared<ModelCache>, kept: Rc<RefCell<Kept>>, name: &'static str, declaration: UnitDeclaration) -> PassLooks {
        let root = models.with(|cache| ModelCacheTrait::root(cache));
        PassLooks {
            models,
            root,
            name,
            declaration,
            kept,
            model: None,
            fresh: IndexMap::new(),
            looked_at: HashSet::new(),
            due_now: HashSet::new(),
            looked: None,
            first: None,
            first_reading: HashSet::new(),
            first_at: 0,
            swept_at: 0,
            spared: false,
            reading: HashSet::new(),
            through: HashSet::new(),
            epoch: 0,
            changed: HashMap::new(),
            placed: HashMap::new(),
            changed_at: None,
            spares: false,
            frames: Vec::new(),
        }
    }

    fn model(&self, tree: &mut JsTree) -> Result<SharedModel> {
        self.models.with(|cache| cache.model_without_the_scan(tree))
    }

    fn order(&self, units: &UnitTree<Js>, due: Option<&[NodeId]>) -> Due {
        (self.declaration.in_its_order)(units, due)
    }

    /// `_sweeping`.
    fn sweeping(&mut self, due: Due) -> Due {
        self.due_now = due.order.iter().copied().collect();
        if let Some(walk) = &due.walk {
            self.due_now.extend(walk.through.iter().copied());
        }
        due
    }

    /// `_units_of_another_program`.
    fn units_of_another_program(&self, tree: &JsTree, program: NodeId) -> Option<Due> {
        if program == self.root {
            return None;
        }
        Some(self.order(&UnitTree::of(tree, program, MODEL_UNITS), None))
    }

    /// `prepare`: work out the units due in the first sweep of the run.
    pub fn prepare(&mut self, tree: &mut JsTree) -> Result<()> {
        let (first, reading) = self.due_inner(tree)?;
        self.first = Some(first);
        self.first_reading = reading;
        self.first_at = tree.tree_version(self.root);
        self.spares = self.looked.is_some() && self.spared;
        Ok(())
    }

    /// `_sweeping_with`.
    fn sweeping_with(&mut self, tree: &JsTree, due: Due, reading: HashSet<NodeId>) -> Due {
        self.epoch = tree.tree_version(self.root);
        self.changed_at = None;
        self.reading = reading;
        self.through = match &due.walk {
            Some(walk) => walk.through.clone(),
            None => HashSet::new(),
        };
        self.sweeping(due)
    }

    /// `still_due` of `_Looks`.
    fn still_due_inner(&mut self, tree: &mut JsTree, unit: NodeId, renewing: bool) -> bool {
        let reading = self.reading.contains(&unit);
        if !reading && !self.through.contains(&unit) {
            return true;
        }
        if renewing {
            return true;
        }
        let _apart = reads::apart::<JsModel>();
        self.renewed(tree) || self.changed_since_the_sweep_began(tree, unit) || reading && self.read_changed(tree, unit)
    }

    /// `_renewed`.
    fn renewed(&self, tree: &JsTree) -> bool {
        let (pinning, holding, described) = self.models.with(|cache| (cache.pinning(), cache.base().holding, cache.described()));
        if pinning && holding {
            return described != self.epoch;
        }
        tree.tree_version(self.root) != self.epoch
    }

    /// `_read_changed`.
    fn read_changed(&mut self, tree: &JsTree, unit: NodeId) -> bool {
        let notes = self.looked.as_ref().and_then(|looked| looked.borrow().notes.get(&unit).cloned());
        let Some(notes) = notes else { return true };
        let flat = flattened(&notes);
        if flat.whole {
            return true;
        }
        if flat.units.iter().any(|read| self.changed_since_the_sweep_began(tree, *read)) {
            return true;
        }
        let epoch = self.epoch;
        let placed = &mut self.placed;
        flat.bodies.iter().any(|body| tree.tree_version(*body) > epoch || !tree.attached_since(*body, epoch, Some(&mut *placed)))
    }

    /// `_changed_since_the_sweep_began`.
    fn changed_since_the_sweep_began(&mut self, tree: &JsTree, unit: NodeId) -> bool {
        let version = tree.tree_version(self.root);
        if Some(version) != self.changed_at {
            self.changed_at = Some(version);
            self.changed.clear();
            self.placed.clear();
        }
        if let Some(known) = self.changed.get(&unit) {
            return *known;
        }
        let epoch = self.epoch;
        let changed = if self.declaration.reach.contains(Reach::NESTED) && tree.tree_version(unit) > epoch {
            true
        } else {
            let model = self.model.clone();
            let held = model.as_ref().map(|m| m.borrow());
            match held.as_ref().and_then(|m| m.units.as_ref()) {
                Some(units) if units.knows(unit) => units.changed_since(tree, unit, epoch, Some(&mut self.placed)),
                _ => tree.tree_version(unit) > epoch || !tree.attached_since(unit, epoch, Some(&mut self.placed)),
            }
        };
        self.changed.insert(unit, changed);
        changed
    }

    /// `due` of `_Looks`.
    fn due_of(&mut self, tree: &mut JsTree, program: NodeId) -> Result<Due> {
        if let Some(units) = self.units_of_another_program(tree, program) {
            return Ok(units);
        }
        let first = self.first.take();
        if let Some(first) = &first {
            if tree.tree_version(self.root) == self.first_at {
                let reading = self.first_reading.clone();
                return Ok(self.sweeping_with(tree, first.clone(), reading));
            }
        }
        if self.models.with(|cache| cache.pinning()) {
            return Err(refused(format!("{} asks which units are due while it holds its models", self.name)));
        }
        let (later, reading) = self.due_inner(tree)?;
        let Some(first) = first else {
            return Ok(self.sweeping_with(tree, later, reading));
        };
        let model = self.model.clone().expect("the model of the sweep");
        let due = {
            let held = model.borrow();
            let units = held.units.as_ref().expect("the units of the model");
            let known: HashSet<NodeId> = first.order.iter().chain(later.order.iter()).copied().filter(|u| units.knows(*u)).collect();
            let mut definite: HashSet<NodeId> = first.order.iter().copied().filter(|u| !self.first_reading.contains(u)).collect();
            definite.extend(later.order.iter().copied().filter(|u| !reading.contains(u)));
            let known_list: Vec<NodeId> = known.iter().copied().collect();
            let due = self.order(units, Some(&known_list));
            let left: HashSet<NodeId> = known.difference(&definite).copied().collect();
            (due, left)
        };
        let (due, left) = due;
        let readers = self.readers_left(left, &due);
        Ok(self.sweeping_with(tree, due, readers))
    }

    /// `finish`: keep the notes of the looks of the last sweep, and `outside`, what the run read
    /// outside every look, and tell the run again what the last look at each unit the run did not
    /// look at told it.
    pub fn finish(&mut self, tree: &mut JsTree, outside: &Notes<JsModel>) -> Result<()> {
        let Some(looked) = self.looked.clone() else { return Ok(()) };
        let model = self.model(tree)?;
        self.fold(tree, &looked, &model)?;
        let nonempty = outside.borrow().is_nonempty();
        if nonempty && !self.declaration.asks && asks_an_analysis(outside) {
            return Err(refused(format!("{} declares that it asks no analysis, and its run did", self.name)));
        }
        {
            let held = model.borrow();
            let view: &JsTree = tree;
            settle_every_standing(Some(outside), &mut |node| held.unit_as_read(view, node));
        }
        looked.borrow_mut().keep_outside(if nonempty { Some(outside.clone()) } else { None });
        if tree.tree_version(self.root) == self.swept_at {
            let named = Some(states_named(&looked.borrow().index));
            let now = self.now(tree, named)?;
            looked.borrow_mut().standing = now;
        }
        if looked.borrow().purity.is_none() {
            if let Some(purity) = KeptPurity::kept(tree, &self.models) {
                looked.borrow_mut().purity = Some((purity, 1));
            }
        }
        self.tell_again(tree);
        Ok(())
    }

    /// `tell_again`: tell the run what the last look at a unit the run did not look at told it.
    pub fn tell_again(&mut self, tree: &JsTree) {
        let Some(looked) = self.looked.clone() else { return };
        let records: Rc<RunRecords> = self.models.with(|cache| cache.records.clone());
        let looked = looked.borrow();
        if let Some(refusals) = &records.refusals {
            if looked.told(RunFact::Refused).iter().any(|u| !self.looked_at.contains(u)) {
                refusals.borrow_mut().note();
            }
        }
        if let Some(settlement) = &records.settlement {
            if looked.told(RunFact::Deferred).iter().any(|u| !self.looked_at.contains(u)) {
                settlement.borrow_mut().defer(tree.tree_version(self.root));
            }
        }
    }

    /// `stand_at_the_tree_left`: stand at the reports of the tree as the run left it, and hold no
    /// notes of the units the run removed.
    pub fn stand_at_the_tree_left(&mut self, tree: &mut JsTree) -> Result<()> {
        let Some(looked) = self.looked.clone() else { return Ok(()) };
        let named = Some(states_named(&looked.borrow().index));
        let now = self.now(tree, named)?;
        let report = looked.borrow().standing.until(&now)?.of::<ModelChange<JsModel>>()?;
        if let Some(report) = report {
            let mut looked = looked.borrow_mut();
            for unit in report.dropped_units.iter() {
                looked.forget(*unit);
            }
        }
        looked.borrow_mut().standing = now;
        Ok(())
    }

    /// `run_facts`: the facts of the state of the run that the notes kept name.
    pub fn run_facts(&self) -> BTreeSet<Fact> {
        match &self.looked {
            None => BTreeSet::new(),
            Some(looked) => looked.borrow().index.facts.keys().copied().filter(|fact| matches!(fact, Fact::Run(_))).collect(),
        }
    }

    /// `_now`: where the pass stands in the reports of the states it reads as the tree now stands,
    /// for looks whose notes name the states `named`.
    fn now(&self, tree: &mut JsTree, named: Option<Vec<ReportKind>>) -> Result<Standing<JsModel>> {
        if !self.declaration.asks {
            return self.models.with(|cache| cache.standing(tree, LOOKING, &[]));
        }
        let named = named.unwrap_or_default();
        self.models.with(|cache| cache.standing(tree, EVERY_REPORT_CHAIN, &named))
    }

    /// `_due`: the units due now, in the order of looks, with those of them due only because their
    /// last looks read the code of a unit due.
    fn due_inner(&mut self, tree: &mut JsTree) -> Result<(Due, HashSet<NodeId>)> {
        let model = self.model(tree)?;
        self.model = Some(model.clone());
        let held = self.kept.borrow().looked.get(self.name).cloned();
        let held = match held {
            Some(held) if Rc::ptr_eq(&held.borrow().model, &model) => {
                self.fold(tree, &held, &model)?;
                Some(held)
            }
            _ => None,
        };
        let named = held.as_ref().map(|held| states_named(&held.borrow().index));
        let now = self.now(tree, named)?;
        let mut due: Option<HashSet<NodeId>> = None;
        if let Some(held) = &held {
            let changed = held.borrow().standing.until(&now)?;
            let known: &[ReportKind] =
                if self.declaration.asks { &[ReportKind::ModelChange, ReportKind::RecordChange] } else { &[ReportKind::ModelChange] };
            if changed.knows(known)? {
                due = self.reached(tree, held, &model, &changed)?;
            }
        }
        let looked = match (held, &due) {
            (Some(held), Some(_)) => held,
            _ => {
                self.fresh.clear();
                let looked = Rc::new(RefCell::new(Looked::new(model.clone(), self.root, now.clone())));
                self.kept.borrow_mut().looked.insert(self.name, looked.clone());
                looked
            }
        };
        looked.borrow_mut().standing = now;
        self.stand_in_the_answers(tree, &looked);
        self.looked = Some(looked.clone());
        self.swept_at = tree.tree_version(self.root);
        self.spared = due.is_some();
        let held = model.borrow();
        let units = held.units.as_ref().expect("the units of the model");
        let Some(due) = due else {
            return Ok((self.order(units, None), HashSet::new()));
        };
        let (closed, reading) = {
            let looked = looked.borrow();
            self.closed(tree, &due, units, &looked.index)
        };
        let closed: Vec<NodeId> = closed.into_iter().collect();
        let order = self.order(units, Some(&closed));
        let readers = self.readers_left(reading, &order);
        Ok((order, readers))
    }

    /// `_readers_left`.
    fn readers_left(&self, reading: HashSet<NodeId>, due: &Due) -> HashSet<NodeId> {
        let (Some(looked), Some(walk)) = (&self.looked, &due.walk) else { return reading };
        if reading.is_empty() {
            return reading;
        }
        let listed: HashSet<NodeId> = due.order.iter().copied().collect();
        let looked = looked.borrow();
        reading.into_iter().filter(|unit| !reads_a_unit_due_nested_in_it(*unit, looked.notes.get(unit), walk, &listed)).collect()
    }

    /// `_fold`: keep in `looked` the notes of the looks of the sweep before, each unit's once.
    fn fold(&mut self, tree: &JsTree, looked: &Rc<RefCell<Looked>>, model: &SharedModel) -> Result<()> {
        let fresh = std::mem::take(&mut self.fresh);
        let kinds = self.declaration.kinds;
        let held = model.borrow();
        for (unit, notes) in fresh {
            if !kinds.is_empty() && !notes.borrow().bindings.is_empty() {
                let referenced = held.bindings_referenced_in_inner(tree, unit);
                notes.borrow_mut().leave_out(referenced.iter(), kinds);
            }
            if !notes.borrow().is_nonempty() {
                looked.borrow_mut().forget(unit);
                continue;
            }
            if !self.declaration.asks && asks_an_analysis(&notes) {
                return Err(refused(format!("{} declares that it asks no analysis, and a look of it did", self.name)));
            }
            settle_every_standing(Some(&notes), &mut |node| held.unit_as_read(tree, node));
            looked.borrow_mut().keep(unit, notes);
        }
        Ok(())
    }

    /// `_reached`.
    fn reached(
        &mut self,
        tree: &mut JsTree,
        looked: &Rc<RefCell<Looked>>,
        model: &SharedModel,
        changed: &crate::scripts::js::analysis::changes::Changed<JsModel>,
    ) -> Result<Option<HashSet<NodeId>>> {
        let since = changed.known::<ModelChange<JsModel>>()?;
        {
            let mut looked = looked.borrow_mut();
            for unit in since.dropped_units.iter() {
                looked.forget(*unit);
            }
        }
        let mut due: HashSet<NodeId> = HashSet::new();
        due.extend(since.rebuilt_units.iter().copied());
        due.extend(since.new_units.iter().copied());
        due.extend(since.relisted_units.iter().copied());
        due.extend(since.reheld_units.iter().copied());
        if self.declaration.asks {
            let owners = {
                let looked = looked.borrow();
                let held = model.borrow();
                reached(&looked.index, tree, &held, changed, self.declaration.kinds)?
            };
            for (holder, unit) in owners {
                if holder != Holder::Part {
                    return Ok(None);
                }
                due.insert(unit);
            }
        }
        let Some(answered) = self.answered_otherwise(tree, looked)? else { return Ok(None) };
        let Some(admitted) = self.admitted_otherwise(tree, looked)? else { return Ok(None) };
        due.extend(answered);
        due.extend(admitted);
        Ok(Some(due))
    }

    /// `_answered_otherwise`.
    fn answered_otherwise(&self, tree: &mut JsTree, looked: &Rc<RefCell<Looked>>) -> Result<Option<HashSet<NodeId>>> {
        let mut found = HashSet::new();
        for &(yes, no) in ASKED_OF_THE_RUN {
            let (has_yes, has_no) = {
                let looked = looked.borrow();
                (looked.index.facts.contains_key(&Fact::Run(yes)), looked.index.facts.contains_key(&Fact::Run(no)))
            };
            if !has_yes && !has_no {
                continue;
            }
            let other = if self.models.with(|cache| cache.answers_yes(tree, yes))? { no } else { yes };
            let looked = looked.borrow();
            for (holder, unit) in looked.index.owners_of(holders(looked.index.facts.get(&Fact::Run(other)))) {
                if holder != Holder::Part {
                    return Ok(None);
                }
                found.insert(unit);
            }
        }
        Ok(Some(found))
    }

    /// `_admitted_otherwise`.
    fn admitted_otherwise(&self, tree: &mut JsTree, looked: &Rc<RefCell<Looked>>) -> Result<Option<HashSet<NodeId>>> {
        let empty = looked.borrow().index.subjects.get(&ReadKind::Admitted).is_none_or(|admitted| admitted.is_empty());
        if empty {
            return Ok(Some(HashSet::new()));
        }
        let purity = KeptPurity::brought_up_to_date(tree, &self.models)?;
        let looked = looked.borrow();
        let admitted = &looked.index.subjects[&ReadKind::Admitted];
        let keys: Vec<crate::scripts::js::analysis::reach::SubjectKey> = match &looked.purity {
            Some((stood, position)) if Rc::ptr_eq(stood, &purity) => {
                purity.changed_since(*position).into_iter().map(crate::scripts::js::analysis::reach::SubjectKey::Node).collect()
            }
            _ => admitted.keys().cloned().collect(),
        };
        let mut found = HashSet::new();
        for key in keys {
            for (holder, unit) in looked.index.owners_of(holders(admitted.get(&key))) {
                if holder != Holder::Part {
                    return Ok(None);
                }
                found.insert(unit);
            }
        }
        Ok(Some(found))
    }

    /// `_stand_in_the_answers`.
    fn stand_in_the_answers(&self, tree: &mut JsTree, looked: &Rc<RefCell<Looked>>) {
        let purity = KeptPurity::kept(tree, &self.models);
        looked.borrow_mut().purity = purity.map(|purity| {
            let position = purity.position();
            (purity, position)
        });
    }

    /// `_closed`.
    fn closed(&self, tree: &JsTree, due: &HashSet<NodeId>, units: &UnitTree<Js>, index: &NoteIndex) -> (HashSet<NodeId>, HashSet<NodeId>) {
        let known: HashSet<NodeId> = due.iter().copied().filter(|u| units.knows(*u)).collect();
        let mut closed = known.clone();
        let around = self.units_around_reading(tree, &known, units, &closed);
        closed.extend(around);
        if self.declaration.reach.contains(Reach::AROUND) {
            let mut pending: Vec<NodeId> = known.iter().copied().collect();
            while let Some(unit) = pending.pop() {
                for &inner in units.nested_in(unit) {
                    if closed.insert(inner) {
                        pending.push(inner);
                    }
                }
            }
        }
        let mut reading: HashSet<NodeId> = HashSet::new();
        let mut fresh = closed.clone();
        while !fresh.is_empty() {
            let readers = readers_of_the_code_of(tree, index, fresh.iter().copied());
            fresh = index
                .owners_of(readers)
                .into_iter()
                .filter(|(holder, unit)| *holder == Holder::Part && !closed.contains(unit) && units.knows(*unit))
                .map(|(_, unit)| unit)
                .collect();
            closed.extend(fresh.iter().copied());
            let around = self.units_around_reading(tree, &fresh, units, &closed);
            fresh.extend(around);
            closed.extend(fresh.iter().copied());
            reading.extend(fresh.iter().copied());
        }
        (closed, reading)
    }

    /// `_units_around_reading`.
    fn units_around_reading(&self, nodes: &JsTree, units: &HashSet<NodeId>, tree: &UnitTree<Js>, closed: &HashSet<NodeId>) -> HashSet<NodeId> {
        let mut found = HashSet::new();
        if !self.declaration.reach.contains(Reach::NESTED) {
            return found;
        }
        let stops = self.declaration.nested_stops;
        for &unit in units {
            let mut cursor = unit;
            loop {
                if stops.is_some_and(|stops| stops(nodes.kind(cursor))) {
                    break;
                }
                let Some(holder) = tree.holding(cursor) else { break };
                if closed.contains(&holder) || found.contains(&holder) {
                    break;
                }
                found.insert(holder);
                cursor = holder;
            }
        }
        found
    }
}

/// `_reads_a_unit_due_nested_in_it`.
fn reads_a_unit_due_nested_in_it(reader: NodeId, notes: Option<&Notes<JsModel>>, walk: &UnitWalk, due: &HashSet<NodeId>) -> bool {
    if walk.leading_to(reader).is_empty() {
        return false;
    }
    let Some(notes) = notes else { return true };
    let flat = flattened(notes);
    let through = &walk.through;
    if flat.units.iter().any(|unit| (due.contains(unit) || through.contains(unit)) && walk.holds(reader, *unit)) {
        return true;
    }
    for &body in &flat.bodies {
        if body == reader || walk.holds(body, reader) {
            return true;
        }
        if walk.holds(reader, body) && (due.contains(&body) || !walk.leading_to(body).is_empty()) {
            return true;
        }
    }
    false
}

/// The names of the states the notes held in `index` name, in a fixed order.
fn states_named(index: &NoteIndex) -> Vec<ReportKind> {
    let mut named: Vec<ReportKind> = index.states_named().into_iter().collect();
    named.sort_by_key(|kind| EVERY_REPORT_CHAIN.iter().position(|k| k == kind));
    named
}

impl Looks<Js> for PassLooks {
    fn due(&mut self, tree: &mut JsTree, program: NodeId) -> Due {
        match self.due_of(tree, program) {
            Ok(due) => due,
            Err(error) => {
                tree.fail_with(error);
                Due::default()
            }
        }
    }

    /// `_LookBlocks.looking`, the half before the block.
    fn enter(&mut self, tree: &mut JsTree, unit: NodeId) {
        let Some(model) = self.model.clone() else {
            if tree.tree_root(unit) != self.root {
                self.frames.push(None);
                return;
            }
            tree.fail_with(Error::Value(format!("{} looks at a unit before it asked which are due", self.name)));
            self.frames.push(None);
            return;
        };
        let knows = model.borrow().units.as_ref().is_some_and(|units| units.knows(unit));
        if !knows {
            self.frames.push(None);
            return;
        }
        if !self.due_now.contains(&unit) {
            tree.fail_with(refused(format!("{} looks at a {} that is not due", self.name, tree.name(unit))));
            self.frames.push(None);
            return;
        }
        let notes = self.fresh.entry(unit).or_insert_with(new_notes::<JsModel>).clone();
        self.looked_at.insert(unit);
        let look = Look { model, reach: self.declaration.reach, stops: self.declaration.nested_stops };
        let frame = reads::computing(&look as &dyn Any, Some(unit), &notes, self.declaration.kinds);
        self.frames.push(Some(frame));
    }

    fn leave(&mut self, _tree: &mut JsTree, _unit: NodeId) {
        drop(self.frames.pop());
    }

    fn still_due(&mut self, tree: &mut JsTree, unit: NodeId, renewing: bool) -> bool {
        self.still_due_inner(tree, unit, renewing)
    }
}

/// `JsPassRecords`: the records of the passes of one call of `deobfuscate` over the tree the
/// cache `models` serves, under its options, kind of file and the keys earlier rounds of the call
/// revealed. The call reads what its passes need of the tree as the call found it through
/// `read_input`, before the first pass it runs.
pub struct JsPassRecords {
    models: Shared<ModelCache>,
    root: NodeId,
    read_input: Option<ReadInput>,
    kept: Rc<RefCell<Kept>>,
    units: Rc<HashMap<&'static str, UnitDeclaration>>,
    records: Rc<RunRecords>,
    version: u64,
}

impl JsPassRecords {
    /// `JsPassRecords(models, read_input)`; `units` are the declarations of the unit passes of the
    /// pipeline (`issubclass(transformer, UnitTransformer)`).
    pub fn new(
        tree: &mut JsTree,
        models: Shared<ModelCache>,
        read_input: Option<ReadInput>,
        units: Rc<HashMap<&'static str, UnitDeclaration>>,
    ) -> JsPassRecords {
        let (root, options, file_kind, known, records) = models.with(|cache| {
            let options = cache.deobfuscation_options();
            (ModelCacheTrait::root(cache), options, cache.file_kind, cache.model_options().known_keys, cache.records.clone())
        });
        let store = {
            let kept = tree.kept_results(root);
            match JsPassRecords::store_of(kept) {
                Some(store) => store,
                None => {
                    let store: Rc<PassRecordStore> = Rc::new(RefCell::new(IndexMap::new()));
                    kept.insert(KEPT_PASS_RECORDS.to_string(), store.clone() as Rc<dyn Any>);
                    store
                }
            }
        };
        let key = format!("{:?}\0{:?}\0{:p}", options.as_deref(), file_kind, Rc::as_ptr(&known));
        let held = store.borrow().get(&key).map(|(_, kept)| kept.clone());
        let kept = match held {
            None => {
                let kept = Rc::new(RefCell::new(Kept::default()));
                store.borrow_mut().insert(key, (known, kept.clone()));
                kept
            }
            Some(kept) => {
                if !KEEPING_LOOKS.with(|k| k.get()) {
                    kept.borrow_mut().forget_the_looks(&units);
                }
                kept
            }
        };
        let version = tree.tree_version(root);
        JsPassRecords { models, root, read_input, kept, units, records, version }
    }

    /// The records the kept results of a tree hold, if any.
    pub fn store_of(kept: &HashMap<String, Rc<dyn Any>>) -> Option<Rc<PassRecordStore>> {
        kept.get(KEPT_PASS_RECORDS).and_then(|held| held.clone().downcast::<PassRecordStore>().ok())
    }

    /// Follow the version of the tree, which `idle` reads (port: the base asks `idle` without the
    /// tree).
    pub fn sync(&mut self, tree: &JsTree) {
        self.version = tree.tree_version(self.root);
    }

    /// `_state`.
    fn state(&self) -> State {
        let version = self.version;
        let assuming = self.models.with(|cache| cache.assuming());
        let settled = self.records.settlement.as_ref().is_some_and(|s| s.borrow().settled(version));
        State { version, assuming, settled }
    }

    /// `_standing`.
    fn standing(&self, name: &str) -> Option<Entry> {
        let state = self.state();
        self.kept.borrow().entries.get(name).and_then(|entries| entries.iter().find(|entry| entry.stands(state)).copied())
    }

    fn run_inner(
        &mut self,
        tree: &mut JsTree,
        transformer: &TransformerSpec<Js>,
        make: &mut dyn FnMut() -> Box<dyn Transformer<Js>>,
        visit: &mut dyn FnMut(&mut JsTree, Box<dyn Transformer<Js>>) -> std::result::Result<bool, Stop>,
    ) -> std::result::Result<bool, Stop> {
        if let Some(read_input) = self.read_input.take() {
            read_input(tree);
            if frames::settle(tree) {
                return Err(stop_of(tree, None));
            }
        }
        let name = transformer.name;
        let root = self.root;
        let kept = self.kept.clone();
        let looks: Option<Rc<RefCell<PassLooks>>> = match self.units.get(name) {
            None => None,
            Some(declaration) => {
                let looks = Rc::new(RefCell::new(PassLooks::new(self.models.clone(), kept.clone(), name, *declaration)));
                let prepared = looks.borrow_mut().prepare(tree);
                if prepared.is_err() || frames::settle(tree) {
                    kept.borrow_mut().looked.shift_remove(name);
                    return Err(stop_of(tree, prepared.err()));
                }
                Some(looks)
            }
        };
        hand_looks(looks.clone().map(|looks| looks as SharedLooks<Js>));
        let subject = make();
        hand_looks(None);
        let version = tree.tree_version(root);
        let notes = new_notes::<JsModel>();
        let outcome = {
            let _frame = if looks.is_none() { reads::noting_the_run(&notes) } else { reads::noting_outside_the_looks(&notes) };
            visit(tree, subject)
        };
        let outcome = match outcome {
            // A recursion failure a query left pending fails the pass (the pass boundary).
            Ok(_) if frames::settle(tree) => Err(stop_of(tree, None)),
            outcome => outcome,
        };
        let changed = match outcome {
            Ok(changed) => changed,
            Err(stop) => {
                kept.borrow_mut().looked.shift_remove(name);
                return Err(stop);
            }
        };
        if let Some(looks) = &looks {
            let finished = looks.borrow_mut().finish(tree, &notes);
            if finished.is_err() || frames::settle(tree) {
                kept.borrow_mut().looked.shift_remove(name);
                return Err(stop_of(tree, finished.err()));
            }
        }
        self.version = tree.tree_version(root);
        let state = self.state();
        let mut facts: BTreeSet<Fact> = every_fact(&notes);
        if let Some(looks) = &looks {
            facts.extend(looks.borrow().run_facts());
        }
        let entry = Entry::of(state, &facts);
        if changed {
            if transformer.self_converging && entry.silent() {
                kept.borrow_mut().entries.insert(name, vec![entry]);
                if let Some(looks) = &looks {
                    let stood = looks.borrow_mut().stand_at_the_tree_left(tree);
                    if let Err(error) = stood {
                        return Err(stop_of(tree, Some(error)));
                    }
                    if frames::settle(tree) {
                        return Err(stop_of(tree, None));
                    }
                }
            } else {
                kept.borrow_mut().entries.shift_remove(name);
            }
            return Ok(true);
        }
        if state.version != version {
            kept.borrow_mut().entries.shift_remove(name);
            return Ok(false);
        }
        let mut kept = kept.borrow_mut();
        let mut held: Vec<Entry> = kept.entries.get(name).map(|entries| entries.iter().filter(|e| e.version == version).copied().collect()).unwrap_or_default();
        if !held.contains(&entry) {
            held.push(entry);
        }
        kept.entries.insert(name, held);
        Ok(false)
    }
}

impl PassRecords<Js> for JsPassRecords {
    fn idle(&self, transformer: &TransformerSpec<Js>) -> bool {
        let Some(entry) = self.standing(transformer.name) else { return false };
        if entry.refused {
            if let Some(refusals) = &self.records.refusals {
                refusals.borrow_mut().note();
            }
        }
        if entry.deferred {
            if let Some(settlement) = &self.records.settlement {
                settlement.borrow_mut().defer(entry.version);
            }
        }
        true
    }

    fn run(
        &mut self,
        tree: &mut JsTree,
        transformer: &TransformerSpec<Js>,
        make: &mut dyn FnMut() -> Box<dyn Transformer<Js>>,
        visit: &mut dyn FnMut(&mut JsTree, Box<dyn Transformer<Js>>) -> std::result::Result<bool, Stop>,
    ) -> std::result::Result<bool, Stop> {
        // `JsPassRecords.run` is a frame below the group run.
        if !tree.enter(1) {
            return Err(stop_of(tree, None));
        }
        let result = self.run_inner(tree, transformer, make, visit);
        tree.leave(1);
        self.version = tree.tree_version(self.root);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(version: u64, assuming: bool, settled: bool) -> State {
        State { version, assuming, settled }
    }

    #[test]
    fn entries_stand_where_the_run_would_repeat() {
        let facts: BTreeSet<Fact> = [Fact::Run(RunFact::Followed), Fact::Run(RunFact::Refused)].into_iter().collect();
        let entry = Entry::of(state(4, true, false), &facts);
        assert_eq!(entry, Entry { version: 4, assuming: Some(true), settled: None, refused: true, deferred: false });
        assert!(!entry.silent());
        assert!(entry.stands(state(4, true, true)));
        assert!(!entry.stands(state(4, false, true)));
        assert!(!entry.stands(state(5, true, true)));
        let quiet = Entry::of(state(2, false, true), &BTreeSet::new());
        assert!(quiet.silent());
        assert!(quiet.stands(state(2, true, false)));
    }
}
