//! A port of `refinery.lib.scripts.js.analysis.cache`: the per-run cache of the JavaScript
//! analysis models, built on [`ModelCache`](crate::scripts::base::modelcache::ModelCache) of the
//! base (`src/scripts/base/modelcache.rs`, README "Model caches").
//!
//! # How the models are shared
//!
//! - The semantic model is a [`SharedModel`] = `Rc<RefCell<SemanticModel>>`. It is the state the
//!   tree keeps for the kept slot `model`, and the incremental update
//!   (`assembly::update_semantic_model`) changes it in place through `borrow_mut()` while no
//!   query runs. Every reader holds the `Rc` and queries through `borrow()` (queries take `&self`,
//!   their memos live in `SemanticModel::answers`). The identity of the `Rc` is the identity of
//!   the model object of the reference (the bases of the derived kept slots compare it).
//! - The kept states of the derived slots (records, scan, effects, liveness, tampering) are held
//!   by the tree as `Rc<RefCell<State>>`; their update functions take that `Rc` and change the
//!   state in place, as the reference does, and answer it (or a new one).
//! - Every other model is served as `Rc<Model>`; a model that remembers answers keeps them behind
//!   its own `RefCell`s.
//! - An accessor takes `tree: &mut JsTree` and answers `Result<Rc<_>>`: a kept slot can raise
//!   (`ForeignPin`, `KeptResultDisagrees`, a build that raises). A failure noted on the tree
//!   (`tree.fail_with`, a recursion failure) is answered `Ok` with whatever the build made; the
//!   caller reads `tree.failed()` as everywhere else.
//! - The context managers `trial` and `speculating` have two halves each (`enter_trial` /
//!   `leave_trial`, `enter_speculation` / `leave_speculation`), so that a block run with the cache
//!   shared ([`Shared`]) does not hold the cache borrowed; [`trial`] and [`speculating`] are the
//!   blocks for a shared cache.
//!
//! # What the cache keeps beside the base
//!
//! The reference reads the entry the tree keeps for a kept slot (`_kept_as_it_stands`,
//! `_sites_as_last_found`: its state, epoch, bases and the caches whose pins took it) and empties
//! what passes keep beside the models without emptying the models (`forget_beside`). The base
//! keeps both private, so this cache keeps them itself, without reading the base:
//!
//! - Beside every entry the base writes into [`JsTree::kept_results`] for a slot of this cache, the
//!   cache writes a [`KeptMirror`] under a key of its own: the identity of the entry (held weakly,
//!   which keeps the address from being reused), its state, the epoch, the bases and the pin
//!   records of the caches that served it. An entry is noticed in the serve step of the slot
//!   ([`ModelCache::kept_slot`]), the one step the base runs right after it wrote one; the bases
//!   and the epoch are noted by the bases functions of the declarations, which the base calls
//!   right after it read the epoch. A mirror counts only while the entry it names is the one the
//!   tree keeps, so an entry the base dropped (an update that failed, `_drop` of an input) leaves
//!   a mirror that is never read.
//! - What the pin of the cache took (`_took`) is kept as the base keeps it: the states the cache
//!   served since its slots were last emptied, copied at the entry of the outermost pin and
//!   cleared at its exit. The two halves of the pin are those of the base, run on the cache
//!   through a wrapper type that does not override them ([`Raw`]).
//! - What passes keep beside the models ([`ModelCache::beside`]) is kept here and not in the base,
//!   emptied with the slots (`clear_slots`) and by `forget_beside`; a value made while either
//!   emptied it is not kept, as the reference stores it into the dictionary it replaced.
//!
//! What the port still lacks of the base: a cloneable `UnitTree` for the update of a control-flow
//! model held by many (see `update_flow`), and the tree in `KeptSlot::agree` (`check_reuse`).

use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use crate::error::{Error, Result};
use crate::scripts::base::analysis::cycles::CycleModel;
use crate::scripts::base::modelcache::{ChangeSet, Input, KeptSlot, ModelCache as ModelCacheTrait, ModelCacheBase, Shared, State};
use crate::scripts::base::{AnalysisCache, NodeId, TransformerState};
use crate::scripts::js::analysis::assembly::{semantic_models_agree, update_semantic_model, ModelAssembler};
use crate::scripts::js::analysis::assignment::{build_definite_assignment, DefiniteAssignmentModel};
use crate::scripts::js::analysis::cfg::{build_control_flow_model, control_flow_models_agree, report_of, update_control_flow_model, JsControlFlowModel};
use crate::scripts::js::analysis::changes::{AnyReport, Position, ReportKind, RunFact, Standing};
use crate::scripts::js::analysis::conversions::ConversionSettlement;
use crate::scripts::js::analysis::dominance::{build_dominance_with, DominanceModel};
use crate::scripts::js::analysis::effects::{AnchoredTrust, EffectModel};
use crate::scripts::js::analysis::environment::FileKind;
use crate::scripts::js::analysis::intrinsics::{IntrinsicWrites, SpeculationState, UnfollowedWriteRefusals, WriteSpeculation, WrittenRecord};
use crate::scripts::js::analysis::judgments::RunRecords;
use crate::scripts::js::analysis::liveness::{build_liveness_state, liveness_states_agree, update_liveness, LivenessModel, LivenessState};
use crate::scripts::js::analysis::model::{JsModel, ModelOptions, SemanticModel};
use crate::scripts::js::analysis::reaching::{build_reaching, ReachingModel};
use crate::scripts::js::analysis::reads::{self, new_notes, NotedAnswers, Notes};
use crate::scripts::js::analysis::records::{build_records, model_change_report, update_records, BindingRecords, RecordState};
use crate::scripts::js::analysis::summaries::{build_kept_effects, record_assumed_keys, update_kept_effects, KeptEffects};
use crate::scripts::js::analysis::tampering::{build_tampering_state, tampering_states_agree, update_tampering, TamperingModel, TamperingState};
use crate::scripts::js::analysis::writescan::{build_scan, served_scan, update_scan, ScanState};
use crate::scripts::js::keys::{no_known_keys, KeyPlace, KeyReveals, Names};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::options::{eval_is_trusted, exports_are_read_outside, file_kind, host_environment, DeobfuscationOptions};

/// The semantic model as the cache serves it: shared, updated in place between passes.
pub type SharedModel = Rc<RefCell<SemanticModel>>;

/// The cycle model over the graphs of the control-flow model.
pub type JsCycleModel = CycleModel<Js, JsControlFlowModel>;

/// `_BESIDE_THE_MODEL`.
const BESIDE_THE_MODEL: &[ReportKind] = &[ReportKind::RecordChange, ReportKind::ScanChange, ReportKind::EffectChange, ReportKind::TamperingChange];

/// The keys of the kept declarations (the identity of the `KeptSlot` objects of the reference).
const KEPT_MODEL: &str = "js.cache.model";
const KEPT_RECORDS: &str = "js.cache.binding_records";
const KEPT_WRITES: &str = "js.cache.intrinsic_writes";
const KEPT_FLOW: &str = "js.cache.control_flow";
const KEPT_EFFECTS: &str = "js.cache.effects";
const KEPT_LIVENESS: &str = "js.cache.liveness";
const KEPT_TAMPERING: &str = "js.cache.tampering";

const TREE_AND_OPTIONS: &[Input] = &[Input::Tree, Input::Options];
const TREE: &[Input] = &[Input::Tree];

/// `_SLOTS`, without the underscores.
const SLOTS: &[&str] =
    &["model", "binding_records", "intrinsic_writes", "control_flow", "cycles", "effects", "liveness", "dominance", "reaching", "assignment", "tampering"];

/// `_ROOT_SLOTS`.
const ROOT_SLOTS: &[&str] = &["model", "binding_records", "intrinsic_writes", "control_flow", "effects", "assignment", "liveness"];

/// `_WARM_SLOTS`: the root slots but `liveness`.
const WARM_SLOTS: &[&str] = &["model", "binding_records", "intrinsic_writes", "control_flow", "effects", "assignment"];

/// The frames of an accessor that fills a slot: the property, `_lazy`/`_derived`, `_fill` and
/// the lambda. To be calibrated with the djs vectors.
const BUILD_FRAMES: usize = 4;

fn downcast<T: 'static>(state: State, slot: &str) -> Rc<T> {
    state.downcast::<T>().unwrap_or_else(|_| panic!("the state kept for the slot {} is of another type", slot))
}

fn as_ref<'a, T: 'static>(state: &'a dyn Any, slot: &str) -> &'a T {
    state.downcast_ref::<T>().unwrap_or_else(|| panic!("the state kept for the slot {} is of another type", slot))
}

/// A build under the frames of the reference; after a recursion failure the build is not made
/// and the error answered stands for the `RecursionError`.
fn framed<T>(tree: &mut JsTree, build: impl FnOnce(&mut JsTree) -> Result<T>) -> Result<T> {
    if !tree.enter(BUILD_FRAMES) {
        return Err(Error::Value("maximum recursion depth exceeded".into()));
    }
    let result = build(tree);
    tree.leave(BUILD_FRAMES);
    result
}

/// What the reference reads off `ModelCache._kept_as_it_stands`: the state the tree keeps for a
/// kept slot, the epoch it describes, the bases it is bound to, and whether the pin of another
/// live cache took it.
pub struct KeptView {
    pub state: State,
    pub epoch: u64,
    pub bases: Vec<State>,
    pub foreign: bool,
}

/// What the pin of a cache took, by slot (`taken` of the base).
type PinRecord = RefCell<HashMap<&'static str, State>>;

/// Whether two pointers name the same object, whatever their metadata.
fn same_object<A: ?Sized, B: ?Sized>(a: *const A, b: *const B) -> bool {
    std::ptr::eq(a as *const (), b as *const ())
}

/// What the cache knows of the entry (`_KeptEntry`) the base wrote for a kept slot; see the module
/// documentation. Every pointer is weak: the entry holds the state and the bases, and a weak
/// pointer keeps the address of what it names from being reused.
struct KeptMirror {
    entry: Weak<dyn Any>,
    state: Weak<dyn Any>,
    epoch: u64,
    bases: Vec<Weak<dyn Any>>,
    servers: Vec<Weak<PinRecord>>,
}

/// What the cache keeps to mirror the kept entries: what its pin took, the states it served since
/// its slots were last emptied (`states` of the base), and the bases and epoch the bases function
/// of a slot noted for the entry the base is about to write.
struct Mirrors {
    taken: Rc<PinRecord>,
    states: HashMap<&'static str, State>,
    pending: HashMap<&'static str, (Vec<State>, u64)>,
}

impl Mirrors {
    fn new() -> Mirrors {
        Mirrors { taken: Rc::new(RefCell::new(HashMap::new())), states: HashMap::new(), pending: HashMap::new() }
    }
}

/// The key the cache keeps the mirror of the entry under `key` with.
fn mirror_key(key: &str) -> String {
    format!("js.cache.mirror\0{}", key)
}

/// `kept_results(self.root).get(self._kept_key(self._KEPT[slot]))`: the entry the tree keeps for
/// the kept `slot`, as the mirror of the cache tells it, with `foreign` the test
/// `any(server is not self and server._took(slot, held.state) for server in held.servers)`.
fn kept_entry(cache: &ModelCache, tree: &mut JsTree, slot: &'static str) -> Option<KeptView> {
    let key = cache.kept_key(slot);
    let root = cache.root();
    let kept = tree.kept_results(root);
    let current = kept.get(&key)?.clone();
    let mirror = kept.get(&mirror_key(&key))?.clone().downcast::<KeptMirror>().ok()?;
    if !same_object(mirror.entry.as_ptr(), Rc::as_ptr(&current)) {
        debug_assert!(false, "the tree keeps an entry for the slot {} that the cache did not see written", slot);
        return None;
    }
    // The entry holds its state and its bases.
    let state = mirror.state.upgrade()?;
    let bases = mirror.bases.iter().map(Weak::upgrade).collect::<Option<Vec<State>>>()?;
    let own = Rc::as_ptr(&cache.mirrors.taken);
    let foreign = mirror
        .servers
        .iter()
        .filter_map(Weak::upgrade)
        .any(|server| !same_object(Rc::as_ptr(&server), own) && server.borrow().get(slot).is_some_and(|held| same_object(Rc::as_ptr(held), Rc::as_ptr(&state))));
    Some(KeptView { state, epoch: mirror.epoch, bases, foreign })
}

/// The cache seen through a type that overrides none of the methods of the base, so that the
/// halves of a pin of the base run on it.
struct Raw(ModelCache);

impl ModelCacheTrait<Js> for Raw {
    fn base(&self) -> &ModelCacheBase {
        &self.0.base
    }

    fn base_mut(&mut self) -> &mut ModelCacheBase {
        &mut self.0.base
    }

    fn create(tree: &JsTree, root: NodeId, options: Option<Rc<dyn Any>>) -> Raw {
        Raw(<ModelCache as ModelCacheTrait<Js>>::create(tree, root, options))
    }

    fn slots(&self) -> &'static [&'static str] {
        ModelCacheTrait::slots(&self.0)
    }

    fn clear_slots(&mut self) {
        ModelCacheTrait::clear_slots(&mut self.0)
    }

    fn slot_filled(&self, slot: &str) -> bool {
        ModelCacheTrait::slot_filled(&self.0, slot)
    }

    fn build_slot(&mut self, tree: &mut JsTree, slot: &str) -> Result<()> {
        ModelCacheTrait::build_slot(&mut self.0, tree, slot)
    }

    fn declared_root_slots(&self) -> Option<&'static [&'static str]> {
        ModelCacheTrait::declared_root_slots(&self.0)
    }

    fn declared_warm_slots(&self) -> Option<&'static [&'static str]> {
        ModelCacheTrait::declared_warm_slots(&self.0)
    }

    fn read_whole(&mut self, tree: &mut JsTree, slot: &'static str) -> Result<()> {
        ModelCacheTrait::read_whole(&mut self.0, tree, slot)
    }

    fn served(&mut self, tree: &mut JsTree, slot: &'static str) {
        ModelCacheTrait::served(&mut self.0, tree, slot)
    }

    fn building<R>(&mut self, tree: &mut JsTree, work: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        let _frame = reads::apart::<JsModel>();
        work(self, tree)
    }
}

/// `_position`.
fn position(kept: Option<(State, bool)>, report: impl FnOnce(State) -> AnyReport<JsModel>) -> Position<JsModel> {
    match kept {
        None => Position::Nowhere,
        Some((state, current)) => Position::At { report: report(state), current },
    }
}

/// The error `SpeculationRefuted` (`refinery.lib.scripts.js.analysis.intrinsics`).
pub fn speculation_refuted() -> Error {
    Error::Value("SpeculationRefuted".into())
}

/// Whether `error` is `SpeculationRefuted`.
pub fn is_speculation_refuted(error: &Error) -> bool {
    matches!(error, Error::Value(message) if message == "SpeculationRefuted")
}

/// What `trial` saves on entry and puts back on exit.
pub struct TrialSaved {
    start: u64,
    settled: Option<(Option<u64>, Option<u64>)>,
    refused: Option<bool>,
    revealed: Option<indexmap::IndexMap<KeyPlace, Names>>,
    speculated: Option<(SpeculationState, Option<WrittenRecord>)>,
}

/// `ModelCache`.
pub struct ModelCache {
    base: ModelCacheBase,
    /// `records`: the records of the run the cache serves.
    pub records: Rc<RunRecords>,
    speculation: Option<Rc<RefCell<WriteSpeculation>>>,
    /// Set by the serve step of the scan where the speculation refuted it (`SpeculationRefuted`).
    refuted: bool,
    beside_settled: Option<Option<u64>>,
    /// `_beside`: what passes keep beside the models, by slot and key.
    beside_kept: HashMap<&'static str, HashMap<String, Rc<dyn Any>>>,
    /// Counts how often `_beside` was replaced: a value made meanwhile is not kept.
    beside_replaced: u64,
    mirrors: Mirrors,
    /// `file_kind`: decided once, on the tree the cache is created over.
    pub file_kind: FileKind,
    model: Option<SharedModel>,
    binding_records: Option<Rc<BindingRecords>>,
    intrinsic_writes: Option<Rc<IntrinsicWrites>>,
    control_flow: Option<Rc<JsControlFlowModel>>,
    cycles: Option<Rc<JsCycleModel>>,
    effects: Option<Rc<EffectModel>>,
    liveness: Option<Rc<LivenessModel>>,
    dominance: Option<Rc<DominanceModel>>,
    reaching: Option<Rc<ReachingModel>>,
    assignment: Option<Rc<DefiniteAssignmentModel>>,
    tampering: Option<Rc<TamperingModel>>,
}

impl ModelCache {
    /// `ModelCache(root, options, settlement, refusals, keys)`.
    pub fn new(
        tree: &JsTree,
        root: NodeId,
        options: Option<Rc<dyn Any>>,
        settlement: Option<Rc<RefCell<ConversionSettlement>>>,
        refusals: Option<Rc<RefCell<UnfollowedWriteRefusals>>>,
        keys: Option<Rc<RefCell<KeyReveals>>>,
    ) -> ModelCache {
        let base = ModelCacheBase::new(tree, root, options);
        let root = base.root();
        let deob = base.options_as::<DeobfuscationOptions>();
        let file_kind = file_kind(deob.as_deref(), tree, root);
        ModelCache::over(base, file_kind, Rc::new(RunRecords { settlement, refusals, keys }))
    }

    /// A cache that stands in for another while the base runs a half of a pin on it ([`Raw`]).
    fn placeholder(tree: &JsTree, root: NodeId) -> ModelCache {
        let base = ModelCacheBase::new(tree, root, None);
        ModelCache::over(base, FileKind::Script, Rc::new(RunRecords { settlement: None, refusals: None, keys: None }))
    }

    fn over(base: ModelCacheBase, file_kind: FileKind, records: Rc<RunRecords>) -> ModelCache {
        ModelCache {
            base,
            records,
            refuted: false,
            speculation: None,
            beside_settled: Some(None),
            beside_kept: HashMap::new(),
            beside_replaced: 0,
            mirrors: Mirrors::new(),
            file_kind,
            model: None,
            binding_records: None,
            intrinsic_writes: None,
            control_flow: None,
            cycles: None,
            effects: None,
            liveness: None,
            dominance: None,
            reaching: None,
            assignment: None,
            tampering: None,
        }
    }

    /// The options as `DeobfuscationOptions`, where they are.
    pub fn deobfuscation_options(&self) -> Option<Rc<DeobfuscationOptions>> {
        self.base.options_as::<DeobfuscationOptions>()
    }

    /// `assuming`: whether the run assumes that every write the scan does not follow writes
    /// nothing. Reading it builds nothing.
    pub fn assuming(&self) -> bool {
        self.speculation.as_ref().is_some_and(|s| s.borrow().assuming())
    }

    /// `answers_yes`.
    pub fn answers_yes(&mut self, tree: &mut JsTree, fact: RunFact) -> Result<bool> {
        if fact == RunFact::Followed {
            if self.assuming() {
                return Ok(true);
            }
            return Ok(self.intrinsic_writes(tree)?.followable);
        }
        let root = self.root();
        Ok(match &self.records.settlement {
            Some(settlement) => settlement.borrow().settled(tree.tree_version(root)),
            None => false,
        })
    }

    /// `beside`: the value a pass keeps beside the model in `slot` under `key`, made by `make`
    /// where none is kept, kept with notes that every computation taking it shares.
    pub fn beside<T: 'static>(&mut self, tree: &mut JsTree, slot: &'static str, key: &str, make: impl FnOnce(&mut Self, &mut JsTree) -> T) -> Rc<T> {
        self.forget_beside_past_the_settled_tree();
        let kept = self.kept_beside(tree, slot, key, |cache, tree| (Rc::new(make(cache, tree)), new_notes::<JsModel>()));
        reads::share::<JsModel>(&kept.1);
        kept.0.clone()
    }

    /// `ModelCacheBase.beside`, over the values this cache keeps (`_beside`): the base keeps them
    /// out of reach of `forget_beside`. A key is read back at the type it was made with.
    fn kept_beside<T: 'static>(&mut self, tree: &mut JsTree, slot: &'static str, key: &str, make: impl FnOnce(&mut Self, &mut JsTree) -> T) -> Rc<T> {
        self.ensure_fresh(tree);
        if let Some(value) = self.beside_kept.get(slot).and_then(|kept| kept.get(key)) {
            return value.clone().downcast::<T>().unwrap_or_else(|_| panic!("the value beside {} under {:?} is of another type", slot, key));
        }
        let replaced = self.beside_replaced;
        let value = Rc::new(make(self, tree));
        if self.beside_replaced == replaced {
            self.beside_kept.entry(slot).or_default().insert(key.to_string(), value.clone());
        }
        value
    }

    /// `self._beside = {}`.
    fn replace_beside(&mut self) {
        self.beside_kept.clear();
        self.beside_replaced += 1;
    }

    /// `answers_beside`: the answers a pass keeps beside the model in `slot` under `key`, each
    /// with the notes of what computing it read.
    pub fn answers_beside<K, A>(&mut self, tree: &mut JsTree, slot: &'static str, key: &str) -> Rc<RefCell<NotedAnswers<K, A, JsModel>>>
    where
        K: std::hash::Hash + Eq + Clone + 'static,
        A: Clone + 'static,
    {
        self.forget_beside_past_the_settled_tree();
        let key = format!("NotedAnswers\0{}", key);
        let kept = self.kept_beside(tree, slot, &key, |_, _| RefCell::new(NotedAnswers::<K, A, JsModel>::new()));
        // The `Rc<RefCell<_>>` the base keeps is handed out as it is.
        kept
    }

    fn forget_beside_past_the_settled_tree(&mut self) {
        let settled = self.records.settlement.as_ref().and_then(|s| s.borrow().version);
        if self.beside_settled != Some(settled) {
            self.replace_beside();
            self.beside_settled = Some(settled);
        }
    }

    /// `forget_beside`.
    pub fn forget_beside(&mut self) {
        self.replace_beside();
    }

    /// `_kept_key(self._KEPT[slot])`: the key the base keeps the entry of the kept `slot` under.
    fn kept_key(&self, slot: &str) -> String {
        let kept = self.kept_slots().into_iter().find(|(name, _)| *name == slot).map(|(_, kept)| kept);
        let kept = kept.unwrap_or_else(|| panic!("the slot {} is not kept", slot));
        let mut key = format!("kept:{}\0", kept.key);
        if kept.inputs.contains(&Input::Options) {
            if let Some(options) = ModelCacheTrait::model_options(self) {
                key.push('\0');
                key.push_str(&options);
            }
        }
        key
    }

    /// The entry the tree keeps now for the kept `slot`, held weakly.
    fn entry_now(&self, tree: &mut JsTree, slot: &str) -> Option<Weak<dyn Any>> {
        let key = self.kept_key(slot);
        tree.kept_results(self.root()).get(&key).map(Rc::downgrade)
    }

    /// The fill of a kept slot through the base (`_lazy` of a kept slot, `_derived`), where the
    /// serve step first notes the entry the base wrote, if it wrote one: a new entry under the key
    /// of the slot since `before`. Kept with it the state the base served, the bases and epoch
    /// the bases function noted (none, and the epoch of the tree, for a slot without bases), and
    /// the caches serving it: those that served the entry before, where the base updated or took
    /// over that entry (it stands over the same bases), and this one.
    fn kept_slot<T: Clone>(
        &mut self,
        tree: &mut JsTree,
        slot: &'static str,
        field: fn(&mut Self) -> &mut Option<T>,
        build: impl FnOnce(&mut Self, &mut JsTree) -> Result<State>,
        serve: impl FnOnce(&mut Self, &mut JsTree, State) -> T,
    ) -> Result<T> {
        self.ensure_fresh(tree);
        if let Some(value) = field(self) {
            return Ok(value.clone());
        }
        let before = self.entry_now(tree, slot);
        self.derived(tree, slot, field, build, move |cache, tree, state| {
            cache.note_kept(tree, slot, before, &state);
            serve(cache, tree, state)
        })
    }

    fn note_kept(&mut self, tree: &mut JsTree, slot: &'static str, before: Option<Weak<dyn Any>>, state: &State) {
        let pending = self.mirrors.pending.remove(slot);
        let key = self.kept_key(slot);
        let root = self.root();
        let Some(current) = tree.kept_results(root).get(&key).cloned() else { return };
        if before.as_ref().is_some_and(|before| same_object(before.as_ptr(), Rc::as_ptr(&current))) {
            // Built from scratch and kept by nobody: the entry is the one there was.
            return;
        }
        let (bases, epoch) = pending.unwrap_or_else(|| (Vec::new(), tree.mutation_epoch()));
        let previous = before.and_then(|before| {
            let mirror = tree.kept_results(root).get(&mirror_key(&key))?.clone().downcast::<KeptMirror>().ok()?;
            same_object(mirror.entry.as_ptr(), before.as_ptr()).then_some(mirror)
        });
        let own = &self.mirrors.taken;
        let mut servers: Vec<Weak<PinRecord>> = match previous {
            Some(previous)
                if previous.bases.len() == bases.len() && previous.bases.iter().zip(&bases).all(|(a, b)| same_object(a.as_ptr(), Rc::as_ptr(b))) =>
            {
                previous.servers.iter().filter(|server| server.strong_count() > 0).cloned().collect()
            }
            _ => Vec::new(),
        };
        if !servers.iter().any(|server| same_object(server.as_ptr(), Rc::as_ptr(own))) {
            servers.push(Rc::downgrade(own));
        }
        let mirror = KeptMirror {
            entry: Rc::downgrade(&current),
            state: Rc::downgrade(state),
            epoch,
            bases: bases.iter().map(Rc::downgrade).collect(),
            servers,
        };
        tree.kept_results(root).insert(mirror_key(&key), Rc::new(mirror));
        self.mirrors.states.insert(slot, state.clone());
        if self.pinning() {
            self.mirrors.taken.borrow_mut().insert(slot, state.clone());
        }
    }

    /// Runs `work` on the cache seen as [`Raw`], with a placeholder in its place meanwhile.
    fn as_raw<R>(&mut self, tree: &mut JsTree, work: impl FnOnce(&mut Raw, &mut JsTree) -> R) -> R {
        let placeholder = ModelCache::placeholder(tree, self.root());
        let mut raw = Raw(std::mem::replace(self, placeholder));
        let result = work(&mut raw, tree);
        *self = raw.0;
        result
    }

    /// The first half of `trial`: saves what the run was told and assumes. The block runs under
    /// `tree.undoing`; [`ModelCache::leave_trial`] is the second half.
    pub fn enter_trial(&mut self, tree: &mut JsTree) -> Result<TrialSaved> {
        if self.records.keys.is_some() {
            self.look_at_the_assumed_keys(tree)?;
        }
        let root = self.root();
        let saved = TrialSaved {
            start: tree.tree_version(root),
            settled: self.records.settlement.as_ref().map(|s| {
                let s = s.borrow();
                (s.version, s.waiting)
            }),
            refused: self.records.refusals.as_ref().map(|r| r.borrow().refused),
            revealed: self.records.keys.as_ref().map(|k| k.borrow().saved()),
            speculated: self.speculation.as_ref().map(|s| s.borrow().saved()),
        };
        self.forget_beside();
        Ok(saved)
    }

    /// The second half of `trial`.
    pub fn leave_trial(&mut self, tree: &mut JsTree, saved: TrialSaved) {
        self.forget_beside();
        let root = self.root();
        let now = tree.tree_version(root);
        if let (Some(settlement), Some((version, waiting))) = (&self.records.settlement, saved.settled) {
            let mut settlement = settlement.borrow_mut();
            settlement.version = if version == Some(saved.start) { Some(now) } else { version };
            settlement.waiting = if waiting == Some(saved.start) { Some(now) } else { waiting };
        }
        if let (Some(refusals), Some(refused)) = (&self.records.refusals, saved.refused) {
            refusals.borrow_mut().refused = refused;
        }
        if let (Some(keys), Some(revealed)) = (&self.records.keys, &saved.revealed) {
            keys.borrow_mut().restore(revealed);
        }
        if let (Some(speculation), Some(speculated)) = (&self.speculation, saved.speculated) {
            speculation.borrow_mut().restore(speculated);
        }
        self.drop_models(tree, &[]);
    }

    /// `trial` for a cache held mutably: the block's edits are undone when it ends.
    pub fn trial<R>(&mut self, tree: &mut JsTree, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> Result<R> {
        let saved = self.enter_trial(tree)?;
        let result = tree.undoing(|tree| block(self, tree));
        self.leave_trial(tree, saved);
        Ok(result)
    }

    /// `_building`: a model is built apart from the computation in progress.
    fn building_apart<R>(&mut self, tree: &mut JsTree, work: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        let _frame = reads::apart::<JsModel>();
        work(self, tree)
    }

    /// `model_options`: the options the semantic model is built under.
    pub fn model_options(&self) -> ModelOptions {
        let options = self.deobfuscation_options();
        let options = options.as_deref();
        let keys = &self.records.keys;
        ModelOptions {
            environment: host_environment(options),
            trust_eval: eval_is_trusted(options),
            file_kind: self.file_kind,
            exports_read_outside: exports_are_read_outside(options),
            entrypoints: options.map(|o| o.entrypoints.clone()).unwrap_or_default(),
            known_keys: match keys {
                None => no_known_keys(),
                Some(keys) => keys.borrow().known.clone(),
            },
        }
    }

    /// The first half of `speculating`: serve the models under a new speculation.
    pub fn enter_speculation(&mut self, tree: &mut JsTree) -> Rc<RefCell<WriteSpeculation>> {
        let speculation = Rc::new(RefCell::new(WriteSpeculation::new()));
        self.speculation = Some(speculation.clone());
        self.drop_models(tree, &[Input::Speculation]);
        speculation
    }

    /// The second half of `speculating`; `raised` tells that the block failed, which skips the
    /// build of the scan the block leaves.
    pub fn leave_speculation(&mut self, tree: &mut JsTree, speculation: &Rc<RefCell<WriteSpeculation>>, raised: bool) -> Result<()> {
        let held = if raised { Ok(()) } else { self.held_intrinsic_writes(tree).map(|_| ()) };
        self.speculation = None;
        if !speculation.borrow().discharged() {
            self.drop_models(tree, &[Input::Speculation]);
        }
        held
    }

    /// `speculating` for a cache held mutably.
    pub fn speculating<R>(&mut self, tree: &mut JsTree, block: impl FnOnce(&mut Self, &mut JsTree, &Rc<RefCell<WriteSpeculation>>) -> Result<R>) -> Result<R> {
        let speculation = self.enter_speculation(tree);
        let result = block(self, tree, &speculation);
        let raised = result.is_err() || tree.failed();
        let left = self.leave_speculation(tree, &speculation, raised);
        let value = result?;
        left?;
        Ok(value)
    }

    /// `model`: the semantic model; while the run assumes, the scan is built beside it.
    pub fn model(&mut self, tree: &mut JsTree) -> Result<SharedModel> {
        let model = self.semantic_model(tree)?;
        if self.assuming() {
            self.held_intrinsic_writes(tree)?;
        }
        Ok(model)
    }

    /// `model_without_the_scan`.
    pub fn model_without_the_scan(&mut self, tree: &mut JsTree) -> Result<SharedModel> {
        self.semantic_model(tree)
    }

    /// `_semantic_model`.
    pub fn semantic_model(&mut self, tree: &mut JsTree) -> Result<SharedModel> {
        let model = self.kept_slot(
            tree,
            "model",
            |c| &mut c.model,
            |cache, tree| {
                framed(tree, |tree| {
                    let options = cache.model_options();
                    let root = cache.root();
                    Ok(Rc::new(RefCell::new(ModelAssembler::new(root, options).build(tree))) as State)
                })
            },
            |_, _, state| downcast::<RefCell<SemanticModel>>(state, "model"),
        )?;
        self.take_reveals(&model);
        Ok(model)
    }

    /// `look_at_the_assumed_keys`.
    pub fn look_at_the_assumed_keys(&mut self, tree: &mut JsTree) -> Result<()> {
        let model = self.semantic_model(tree)?;
        {
            let held = model.borrow();
            let root = self.root();
            held.refresh_declared_now();
            held.assumed_keys.sweep(
                tree,
                root,
                &mut |tree, argument| held.texts_an_argument_may_give(tree, argument),
                &mut |tree, callee| held.timers_a_callee_may_be(tree, callee),
            );
        }
        self.take_reveals(&model);
        Ok(())
    }

    /// `_take_reveals`.
    fn take_reveals(&mut self, model: &SharedModel) {
        let model = model.borrow();
        let assumed = &model.assumed_keys;
        let revealed = assumed.drained();
        let Some(keys) = &self.records.keys else { return };
        let declared = keys.borrow().declared.clone();
        assumed.share(&declared);
        if !revealed.is_empty() {
            keys.borrow_mut().take(&revealed);
        }
    }

    /// `binding_records`.
    pub fn binding_records(&mut self, tree: &mut JsTree) -> Result<Rc<BindingRecords>> {
        self.kept_slot(
            tree,
            "binding_records",
            |c| &mut c.binding_records,
            |cache, tree| {
                framed(tree, |tree| {
                    let model = cache.semantic_model(tree)?;
                    let state = build_records(tree, &model.borrow());
                    Ok(Rc::new(RefCell::new(state)) as State)
                })
            },
            |_, _, state| Rc::new(BindingRecords::over(downcast::<RefCell<RecordState>>(state, "binding_records"))),
        )
    }

    /// `intrinsic_writes`.
    pub fn intrinsic_writes(&mut self, tree: &mut JsTree) -> Result<Rc<IntrinsicWrites>> {
        self.held_intrinsic_writes(tree)
    }

    /// `_held_intrinsic_writes`. A speculation that refutes the scan in the serve step raises
    /// `SpeculationRefuted` there; the slot is left empty, as the reference leaves it.
    fn held_intrinsic_writes(&mut self, tree: &mut JsTree) -> Result<Rc<IntrinsicWrites>> {
        self.refuted = false;
        let writes = self.kept_slot(
            tree,
            "intrinsic_writes",
            |c| &mut c.intrinsic_writes,
            |cache, tree| {
                framed(tree, |tree| {
                    let records = cache.binding_records(tree)?;
                    let model = cache.semantic_model(tree)?;
                    let state = build_scan(tree, &model.borrow(), &records);
                    Ok(Rc::new(RefCell::new(state)) as State)
                })
            },
            |cache, _tree, state| {
                // `_served_writes`; the model and the records were served by the bases or the
                // build of the slot.
                let records = cache.binding_records.clone().expect("the records are served before the scan");
                let model = cache.model.clone().expect("the model is served before the scan");
                let state = downcast::<RefCell<ScanState>>(state, "intrinsic_writes");
                let writes = served_scan(&state, &model.borrow(), &records);
                match &cache.speculation {
                    None => Rc::new(writes),
                    Some(speculation) => {
                        let observed = speculation.borrow_mut().observe(writes.clone());
                        match observed {
                            Ok(observed) => Rc::new(observed),
                            Err(_) => {
                                cache.refuted = true;
                                Rc::new(writes)
                            }
                        }
                    }
                }
            },
        )?;
        if self.refuted {
            self.refuted = false;
            self.intrinsic_writes = None;
            return Err(speculation_refuted());
        }
        Ok(writes)
    }

    /// `standing`: where a reader of the states `reads` stands as the tree now stands, for a
    /// reader whose notes name something of the states `asked`.
    pub fn standing(&mut self, tree: &mut JsTree, reads: &[ReportKind], asked: &[ReportKind]) -> Result<Standing<JsModel>> {
        let mut positions = indexmap::IndexMap::new();
        if reads.contains(&ReportKind::ModelChange) {
            let model = self.semantic_model(tree)?;
            let change = model_change_report(&model.borrow());
            positions.insert(ReportKind::ModelChange, Position::at(AnyReport::Model(change)));
        }
        if reads.contains(&ReportKind::FlowChange) {
            if asked.contains(&ReportKind::FlowChange) {
                self.control_flow(tree)?;
            }
            let flow = self.kept_as_it_stands(tree, "control_flow", &[]);
            positions.insert(
                ReportKind::FlowChange,
                position(flow, |state| AnyReport::Flow(report_of(&downcast::<JsControlFlowModel>(state, "control_flow")))),
            );
        }
        if !reads.iter().any(|kind| BESIDE_THE_MODEL.contains(kind)) {
            return Standing::new(reads, positions);
        }
        let records = self.binding_records(tree)?;
        if reads.contains(&ReportKind::RecordChange) {
            positions.insert(ReportKind::RecordChange, Position::at(AnyReport::Record(records.change())));
        }
        let asking: Vec<ReportKind> = if self.assuming() { Vec::new() } else { reads.iter().copied().filter(|kind| asked.contains(kind)).collect() };
        let sites = if asking.contains(&ReportKind::TamperingChange) { Some(self.tampering(tree)?.change()) } else { None };
        if asking.contains(&ReportKind::EffectChange) {
            self.effects(tree)?;
        } else if asking.contains(&ReportKind::ScanChange) {
            self.held_intrinsic_writes(tree)?;
        }
        let record_state: State = records.state.clone();
        let scan = self.kept_as_it_stands(tree, "intrinsic_writes", &[record_state]);
        if reads.contains(&ReportKind::ScanChange) {
            positions.insert(
                ReportKind::ScanChange,
                position(scan.clone(), |state| {
                    let scan = downcast::<RefCell<ScanState>>(state, "intrinsic_writes");
                    let change = scan.borrow().change.clone();
                    AnyReport::Scan(change)
                }),
            );
        }
        if reads.contains(&ReportKind::EffectChange) {
            let effects = match &scan {
                None => None,
                Some((state, _)) => self.kept_as_it_stands(tree, "effects", &[state.clone()]),
            };
            positions.insert(
                ReportKind::EffectChange,
                position(effects, |state| {
                    let kept = downcast::<RefCell<KeptEffects>>(state, "effects");
                    let change = kept.borrow().state.borrow().change.clone();
                    AnyReport::Effect(change)
                }),
            );
        }
        if reads.contains(&ReportKind::TamperingChange) {
            let at = match sites.flatten() {
                None => self.sites_as_last_found(tree),
                Some(sites) => Position::at(AnyReport::Tampering(sites)),
            };
            positions.insert(ReportKind::TamperingChange, at);
        }
        Standing::new(reads, positions)
    }

    /// `_sites_as_last_found`.
    fn sites_as_last_found(&mut self, tree: &mut JsTree) -> Position<JsModel> {
        if self.assuming() {
            return Position::Nowhere;
        }
        match kept_entry(self, tree, "tampering") {
            None => Position::Nowhere,
            Some(view) => {
                let state = downcast::<RefCell<TamperingState>>(view.state, "tampering");
                let change = state.borrow().change.clone();
                Position::At { report: AnyReport::Tampering(change), current: false }
            }
        }
    }

    /// `_kept_as_it_stands`.
    fn kept_as_it_stands(&mut self, tree: &mut JsTree, slot: &'static str, bases: &[State]) -> Option<(State, bool)> {
        let view = kept_entry(self, tree, slot)?;
        let stands_over = view.bases.len() == bases.len()
            && view.bases.iter().zip(bases).all(|(a, b)| std::ptr::eq(Rc::as_ptr(a) as *const (), Rc::as_ptr(b) as *const ()));
        if !stands_over || view.foreign {
            return None;
        }
        let root = self.root();
        Some((view.state, tree.tree_version(root) <= view.epoch))
    }

    /// `effects`.
    pub fn effects(&mut self, tree: &mut JsTree) -> Result<Rc<EffectModel>> {
        self.kept_slot(
            tree,
            "effects",
            |c| &mut c.effects,
            |cache, tree| {
                framed(tree, |tree| {
                    let scan = cache.served_scan_state(tree)?;
                    let writes = cache.intrinsic_writes(tree)?;
                    let dominance = cache.dominance(tree)?;
                    let model = cache.semantic_model(tree)?;
                    let kept = build_kept_effects(tree, model, scan, writes, Some(dominance))?;
                    Ok(Rc::new(RefCell::new(kept)) as State)
                })
            },
            |cache, tree, state| {
                // `_served_effects`.
                let kept = downcast::<RefCell<KeptEffects>>(state, "effects");
                record_assumed_keys(&kept);
                let model = cache.model.clone().expect("the model is served before the effects");
                let writes = cache.intrinsic_writes.clone().expect("the scan is served before the effects");
                let dominance = match cache.dominance(tree) {
                    Ok(dominance) => Some(dominance),
                    Err(error) => {
                        tree.fail_with(error);
                        None
                    }
                };
                let effect_state = kept.borrow().state.clone();
                Rc::new(EffectModel::new(tree, model, dominance, Some(writes), Some(cache.records.clone()), Some(effect_state)))
            },
        )
    }

    /// `_served_scan_state`.
    fn served_scan_state(&mut self, tree: &mut JsTree) -> Result<Rc<RefCell<ScanState>>> {
        match self.held_intrinsic_writes(tree)?.state.clone() {
            Some(state) => Ok(state),
            None => Err(Error::Value("the write scan a cache serves carries no state".into())),
        }
    }

    /// `control_flow`.
    pub fn control_flow(&mut self, tree: &mut JsTree) -> Result<Rc<JsControlFlowModel>> {
        self.kept_slot(
            tree,
            "control_flow",
            |c| &mut c.control_flow,
            |cache, tree| {
                let root = cache.root();
                framed(tree, |tree| Ok(Rc::new(build_control_flow_model(tree, root)) as State))
            },
            |_, _, state| downcast::<JsControlFlowModel>(state, "control_flow"),
        )
    }

    /// `cycles`.
    pub fn cycles(&mut self, tree: &mut JsTree) -> Result<Rc<JsCycleModel>> {
        self.try_lazy(tree, "cycles", |c| &mut c.cycles, |cache, tree| {
            framed(tree, |tree| {
                let flow = cache.control_flow(tree)?;
                Ok(Rc::new(CycleModel::new(flow, None)))
            })
        })
    }

    /// `liveness`.
    pub fn liveness(&mut self, tree: &mut JsTree) -> Result<Rc<LivenessModel>> {
        self.kept_slot(
            tree,
            "liveness",
            |c| &mut c.liveness,
            |cache, tree| framed(tree, |tree| Ok(Rc::new(RefCell::new(build_liveness_state(tree, cache)?)) as State)),
            |cache, tree, state| {
                // `_served_liveness`.
                let model = cache.model.clone().expect("the model is served before liveness");
                let flow = cache.control_flow.clone().expect("the graphs are served before liveness");
                let records = cache.binding_records.clone().expect("the records are served before liveness");
                let described = cache.described();
                let liveness = Rc::new(LivenessModel::new(model, flow, records, described, downcast::<RefCell<LivenessState>>(state, "liveness")));
                if cache.pinning() && cache.base.holding {
                    liveness.solve_every_graph(tree);
                }
                liveness
            },
        )
    }

    /// `dominance`.
    pub fn dominance(&mut self, tree: &mut JsTree) -> Result<Rc<DominanceModel>> {
        self.try_lazy(tree, "dominance", |c| &mut c.dominance, |cache, tree| {
            framed(tree, |tree| {
                let model = cache.model(tree)?;
                let flow = cache.control_flow(tree)?;
                let writes = cache.intrinsic_writes(tree)?;
                Ok(Rc::new(build_dominance_with(tree, &model, Some(flow), Some(writes))))
            })
        })
    }

    /// `reaching`.
    pub fn reaching(&mut self, tree: &mut JsTree) -> Result<Rc<ReachingModel>> {
        self.try_lazy(tree, "reaching", |c| &mut c.reaching, |cache, tree| {
            framed(tree, |tree| {
                let dominance = cache.dominance(tree)?;
                let effects = cache.effects(tree)?;
                Ok(Rc::new(build_reaching(tree, dominance, effects)))
            })
        })
    }

    /// `assignment`.
    pub fn assignment(&mut self, tree: &mut JsTree) -> Result<Rc<DefiniteAssignmentModel>> {
        self.try_lazy(tree, "assignment", |c| &mut c.assignment, |cache, tree| {
            framed(tree, |tree| {
                let model = cache.model(tree)?;
                let flow = cache.control_flow(tree)?;
                Ok(Rc::new(build_definite_assignment(tree, model, flow)))
            })
        })
    }

    /// `tampering`. The models the serve step reads (effects, dominance, cycles) are brought up
    /// before the slot is filled, because the serve step of the base cannot fail; the reference
    /// reads them in the serve step (`_served_tampering`), after the update of the kept state.
    pub fn tampering(&mut self, tree: &mut JsTree) -> Result<Rc<TamperingModel>> {
        self.ensure_fresh(tree);
        if self.tampering.is_none() {
            self.effects(tree)?;
            self.dominance(tree)?;
            self.cycles(tree)?;
        }
        self.kept_slot(
            tree,
            "tampering",
            |c| &mut c.tampering,
            |cache, tree| framed(tree, |tree| Ok(Rc::new(RefCell::new(build_tampering_state(tree, cache)?)) as State)),
            |cache, tree, state| {
                // `_served_tampering`.
                let model = cache.model.clone().expect("the model is served before the built-ins check");
                let effects = cache.effects.clone().expect("the effects are served before the built-ins check");
                let dominance = cache.dominance.clone().expect("the ordering is served before the built-ins check");
                let cycles = cache.cycles.clone().expect("the cycles are served before the built-ins check");
                let described = cache.described();
                Rc::new(TamperingModel::new(tree, model, effects, dominance, cycles, described, downcast::<RefCell<TamperingState>>(state, "tampering")))
            },
        )
    }

    /// `builtins_intact_at`.
    pub fn builtins_intact_at(&mut self, tree: &mut JsTree, anchor: NodeId) -> Result<bool> {
        let tampering = self.tampering(tree)?;
        Ok(tampering.builtins_intact_at(tree, anchor))
    }

    /// `trust_at`.
    pub fn trust_at(&mut self, tree: &mut JsTree, anchor: NodeId) -> Result<AnchoredTrust> {
        let tampering = self.tampering(tree)?;
        Ok(tampering.trust_at(tree, anchor))
    }

    /// `call_established`: the effect model's `call_clearable` with the ordering judgments of the
    /// dominance model and the trust at the call, each read through the cache when the effect
    /// model asks for it, as the lambdas of the reference do.
    pub fn call_established(&mut self, tree: &mut JsTree, call: NodeId) -> Result<bool> {
        let effects = self.effects(tree)?;
        let cache = RefCell::new(self);
        let failure: RefCell<Option<Error>> = RefCell::new(None);
        let dominance = |tree: &mut JsTree| -> Option<Rc<DominanceModel>> {
            match cache.borrow_mut().dominance(tree) {
                Ok(dominance) => Some(dominance),
                Err(error) => {
                    failure.borrow_mut().get_or_insert(error);
                    None
                }
            }
        };
        let answer = effects.call_clearable(
            tree,
            call,
            &mut |tree: &mut JsTree, name| dominance(tree).is_some_and(|d| d.binding_established_before(tree, Some(name), call)),
            &mut |tree: &mut JsTree, binding| dominance(tree).is_some_and(|d| d.past_dead_zone(tree, binding, call)),
            Some(&mut |tree: &mut JsTree| match cache.borrow_mut().trust_at(tree, call) {
                Ok(trust) => Some(trust),
                Err(error) => {
                    failure.borrow_mut().get_or_insert(error);
                    None
                }
            }),
        );
        match failure.into_inner() {
            Some(error) => Err(error),
            None => Ok(answer),
        }
    }

    /// `read_established`.
    pub fn read_established(&mut self, tree: &mut JsTree, node: NodeId) -> Result<bool> {
        let model = self.model(tree)?;
        let binding = model.borrow().resolve(tree, node);
        let assignment = self.assignment(tree)?;
        if assignment.definitely_assigned_at(tree, binding, node) {
            return Ok(true);
        }
        let Some(binding) = binding else { return Ok(false) };
        if !model.borrow().arena[binding].is_lexical() {
            return Ok(false);
        }
        let dominance = self.dominance(tree)?;
        Ok(dominance.past_dead_zone(tree, binding, node))
    }
}

// --------------------------------------------------------------------------------------------
// The kept declarations (`_KEPT`)
// --------------------------------------------------------------------------------------------

fn update_model(tree: &mut JsTree, state: State, changes: ChangeSet<'_, ModelCache>) -> Result<State> {
    let model = downcast::<RefCell<SemanticModel>>(state, "model");
    Ok(update_semantic_model(tree, model, changes)? as State)
}

fn agree_models(a: &dyn Any, b: &dyn Any) -> bool {
    semantic_models_agree(&as_ref::<RefCell<SemanticModel>>(a, "model").borrow(), &as_ref::<RefCell<SemanticModel>>(b, "model").borrow())
}

fn update_record_state(tree: &mut JsTree, state: State, changes: ChangeSet<'_, ModelCache>) -> Result<State> {
    let records = downcast::<RefCell<RecordState>>(state, "binding_records");
    let model = changes.models.semantic_model(tree)?;
    update_records(tree, &model.borrow(), &mut records.borrow_mut())?;
    Ok(records as State)
}

/// `records_agree` reads the tree and the model, which the `agree` of the base is not handed;
/// the reuse check (`check_reuse`, a setting of the test suite of the reference) is not
/// supported for this slot (NEEDS base: the tree for `agree`).
fn agree_records(_a: &dyn Any, _b: &dyn Any) -> bool {
    true
}

fn update_scan_state(tree: &mut JsTree, state: State, changes: ChangeSet<'_, ModelCache>) -> Result<State> {
    let scan = downcast::<RefCell<ScanState>>(state, "intrinsic_writes");
    let model = changes.models.semantic_model(tree)?;
    update_scan(tree, &model.borrow(), &mut scan.borrow_mut())?;
    Ok(scan as State)
}

/// `scans_agree` reads the model; see `agree_records`.
fn agree_scans(_a: &dyn Any, _b: &dyn Any) -> bool {
    true
}

fn update_flow(tree: &mut JsTree, state: State, changes: ChangeSet<'_, ModelCache>) -> Result<State> {
    let model = downcast::<JsControlFlowModel>(state, "control_flow");
    // The model before the update is not read again, but the tree keeps it while it is updated
    // (and a pin may hold it). NEEDS(base): `UnitTree: Clone`, to take its units over without
    // owning it; until then a model held elsewhere is built again from scratch, which gives the
    // same graphs, a new locator and a report no earlier reader stands at (they read anew).
    match Rc::try_unwrap(model) {
        Ok(owned) => Ok(Rc::new(update_control_flow_model(tree, owned, changes.since)) as State),
        Err(_) => {
            let root = changes.root;
            Ok(Rc::new(build_control_flow_model(tree, root)) as State)
        }
    }
}

fn agree_flows(a: &dyn Any, b: &dyn Any) -> bool {
    control_flow_models_agree(as_ref::<JsControlFlowModel>(a, "control_flow"), as_ref::<JsControlFlowModel>(b, "control_flow"))
}

fn update_effects(tree: &mut JsTree, state: State, changes: ChangeSet<'_, ModelCache>) -> Result<State> {
    let kept = downcast::<RefCell<KeptEffects>>(state, "effects");
    update_kept_effects(tree, &kept, changes)?;
    Ok(kept as State)
}

/// `kept_effects_agree` reads the tree; see `agree_records` (the function itself is public in
/// `summaries`).
fn agree_effects(_a: &dyn Any, _b: &dyn Any) -> bool {
    true
}

fn update_liveness_state(tree: &mut JsTree, state: State, changes: ChangeSet<'_, ModelCache>) -> Result<State> {
    Ok(update_liveness(tree, downcast::<RefCell<LivenessState>>(state, "liveness"), changes)? as State)
}

fn agree_liveness(a: &dyn Any, b: &dyn Any) -> bool {
    liveness_states_agree(&as_ref::<RefCell<LivenessState>>(a, "liveness").borrow(), &as_ref::<RefCell<LivenessState>>(b, "liveness").borrow())
}

fn update_tampering_state(tree: &mut JsTree, state: State, changes: ChangeSet<'_, ModelCache>) -> Result<State> {
    let kept = downcast::<RefCell<TamperingState>>(state, "tampering");
    update_tampering(tree, &kept, changes)?;
    Ok(kept as State)
}

fn agree_tampering(a: &dyn Any, b: &dyn Any) -> bool {
    tampering_states_agree(&as_ref::<RefCell<TamperingState>>(a, "tampering").borrow(), &as_ref::<RefCell<TamperingState>>(b, "tampering").borrow())
}

/// The bases function of the kept `slot`: the bases `over` reads, noted for the entry the base is
/// about to write, with the epoch it keeps the entry at. The base read the epoch of the tree right
/// before; inside a pin the tree moved past, it keeps the entry at the version of the pin, which
/// is the version the models of a holding cache describe there.
fn noted_bases(tree: &mut JsTree, cache: &mut ModelCache, slot: &'static str, over: fn(&mut JsTree, &mut ModelCache) -> Result<Vec<State>>) -> Result<Vec<State>> {
    let mut epoch = tree.mutation_epoch();
    let bases = over(tree, cache)?;
    let root = cache.root();
    if !bases.is_empty() && cache.pinning() && cache.base.holding && tree.tree_version(root) != cache.described() {
        epoch = cache.described();
    }
    cache.mirrors.pending.insert(slot, (bases.clone(), epoch));
    Ok(bases)
}

/// `_over_the_semantic_model`.
fn over_the_semantic_model(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    Ok(vec![cache.semantic_model(tree)? as State])
}

fn bases_of_the_records(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    noted_bases(tree, cache, "binding_records", over_the_semantic_model)
}

fn bases_of_the_scan(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    noted_bases(tree, cache, "intrinsic_writes", over_the_records)
}

fn bases_of_the_effects(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    noted_bases(tree, cache, "effects", over_the_scan)
}

fn bases_of_liveness(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    noted_bases(tree, cache, "liveness", over_the_records_and_the_graphs)
}

fn bases_of_the_check(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    noted_bases(tree, cache, "tampering", over_the_records_the_graphs_and_the_scan)
}

/// `_served_record_state`.
fn served_record_state(tree: &mut JsTree, cache: &mut ModelCache) -> Result<State> {
    let state: State = cache.binding_records(tree)?.state.clone();
    Ok(state)
}

/// `_over_the_records`.
fn over_the_records(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    Ok(vec![served_record_state(tree, cache)?])
}

/// `_over_the_records_and_the_graphs`.
fn over_the_records_and_the_graphs(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    let records = served_record_state(tree, cache)?;
    let locator = cache.control_flow(tree)?.locator().clone() as State;
    Ok(vec![records, locator])
}

/// `_over_the_scan`.
fn over_the_scan(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    Ok(vec![cache.served_scan_state(tree)? as State])
}

/// `_over_the_records_the_graphs_and_the_scan`.
fn over_the_records_the_graphs_and_the_scan(tree: &mut JsTree, cache: &mut ModelCache) -> Result<Vec<State>> {
    let records = served_record_state(tree, cache)?;
    let locator = cache.control_flow(tree)?.locator().clone() as State;
    let scan = cache.served_scan_state(tree)? as State;
    Ok(vec![records, locator, scan])
}

impl ModelCacheTrait<Js> for ModelCache {
    fn slots(&self) -> &'static [&'static str] {
        SLOTS
    }

    /// `_clear_slots`: the base empties its own records after this; the cache empties the values
    /// beside the models and the states it served with them.
    fn clear_slots(&mut self) {
        self.model = None;
        self.binding_records = None;
        self.intrinsic_writes = None;
        self.control_flow = None;
        self.cycles = None;
        self.effects = None;
        self.liveness = None;
        self.dominance = None;
        self.reaching = None;
        self.assignment = None;
        self.tampering = None;
        self.mirrors.states.clear();
        self.replace_beside();
    }

    fn slot_filled(&self, slot: &str) -> bool {
        match slot {
            "model" => self.model.is_some(),
            "binding_records" => self.binding_records.is_some(),
            "intrinsic_writes" => self.intrinsic_writes.is_some(),
            "control_flow" => self.control_flow.is_some(),
            "cycles" => self.cycles.is_some(),
            "effects" => self.effects.is_some(),
            "liveness" => self.liveness.is_some(),
            "dominance" => self.dominance.is_some(),
            "reaching" => self.reaching.is_some(),
            "assignment" => self.assignment.is_some(),
            "tampering" => self.tampering.is_some(),
            _ => false,
        }
    }

    fn build_slot(&mut self, tree: &mut JsTree, slot: &str) -> Result<()> {
        match slot {
            "model" => self.model(tree).map(|_| ()),
            "binding_records" => self.binding_records(tree).map(|_| ()),
            "intrinsic_writes" => self.intrinsic_writes(tree).map(|_| ()),
            "control_flow" => self.control_flow(tree).map(|_| ()),
            "cycles" => self.cycles(tree).map(|_| ()),
            "effects" => self.effects(tree).map(|_| ()),
            "liveness" => self.liveness(tree).map(|_| ()),
            "dominance" => self.dominance(tree).map(|_| ()),
            "reaching" => self.reaching(tree).map(|_| ()),
            "assignment" => self.assignment(tree).map(|_| ()),
            "tampering" => self.tampering(tree).map(|_| ()),
            _ => Err(crate::scripts::base::modelcache::no_such_slot(slot)),
        }
    }

    /// The first half of `pinned`, as the base runs it; at the entry of the outermost pin the pin
    /// takes the states the cache served (`taken` of the base, for `_kept_as_it_stands`).
    fn enter_pin(&mut self, tree: &mut JsTree) -> Result<()> {
        let outermost = !self.pinning();
        let entered = self.as_raw(tree, |raw, tree| raw.enter_pin(tree));
        if entered.is_ok() && outermost {
            *self.mirrors.taken.borrow_mut() = self.mirrors.states.clone();
        }
        entered
    }

    /// The second half of `pinned`, as the base runs it; the outermost exit releases what the pin
    /// took.
    fn leave_pin(&mut self, tree: &mut JsTree, block_raised: bool) -> Result<()> {
        let left = self.as_raw(tree, |raw, tree| raw.leave_pin(tree, block_raised));
        if !self.pinning() {
            self.mirrors.taken.borrow_mut().clear();
        }
        left
    }

    fn base(&self) -> &ModelCacheBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelCacheBase {
        &mut self.base
    }

    fn create(tree: &JsTree, root: NodeId, options: Option<Rc<dyn Any>>) -> ModelCache {
        ModelCache::new(tree, root, options, None, None, None)
    }

    fn declared_root_slots(&self) -> Option<&'static [&'static str]> {
        Some(ROOT_SLOTS)
    }

    fn declared_warm_slots(&self) -> Option<&'static [&'static str]> {
        Some(WARM_SLOTS)
    }

    fn kept_slots(&self) -> Vec<(&'static str, KeptSlot<Js, Self>)> {
        vec![
            ("model", KeptSlot { key: KEPT_MODEL, inputs: TREE_AND_OPTIONS, update: update_model, agree: agree_models, bases: None }),
            (
                "binding_records",
                KeptSlot { key: KEPT_RECORDS, inputs: TREE_AND_OPTIONS, update: update_record_state, agree: agree_records, bases: Some(bases_of_the_records) },
            ),
            ("intrinsic_writes", KeptSlot { key: KEPT_WRITES, inputs: TREE_AND_OPTIONS, update: update_scan_state, agree: agree_scans, bases: Some(bases_of_the_scan) }),
            ("control_flow", KeptSlot { key: KEPT_FLOW, inputs: TREE, update: update_flow, agree: agree_flows, bases: None }),
            ("effects", KeptSlot { key: KEPT_EFFECTS, inputs: TREE_AND_OPTIONS, update: update_effects, agree: agree_effects, bases: Some(bases_of_the_effects) }),
            (
                "liveness",
                KeptSlot {
                    key: KEPT_LIVENESS,
                    inputs: TREE_AND_OPTIONS,
                    update: update_liveness_state,
                    agree: agree_liveness,
                    bases: Some(bases_of_liveness),
                },
            ),
            (
                "tampering",
                KeptSlot {
                    key: KEPT_TAMPERING,
                    inputs: TREE_AND_OPTIONS,
                    update: update_tampering_state,
                    agree: agree_tampering,
                    bases: Some(bases_of_the_check),
                },
            ),
        ]
    }

    /// The `ModelOptions` value as the key the tree keeps a model under; the known keys compare
    /// by identity in the reference.
    fn model_options(&self) -> Option<String> {
        let options = ModelCache::model_options(self);
        Some(format!(
            "{}\0{}\0{:?}\0{}\0{}\0{:p}",
            options.environment.value(),
            options.trust_eval,
            options.file_kind,
            options.exports_read_outside,
            options.entrypoints.join("\u{1}"),
            Rc::as_ptr(&options.known_keys)
        ))
    }

    /// `_read_whole`.
    fn read_whole(&mut self, tree: &mut JsTree, slot: &'static str) -> Result<()> {
        if slot == "liveness" {
            if let Some(liveness) = self.liveness.clone() {
                let _frame = reads::apart::<JsModel>();
                liveness.solve_every_graph(tree);
            }
        }
        Ok(())
    }

    fn building<R>(&mut self, tree: &mut JsTree, work: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        self.building_apart(tree, work)
    }
}

impl AnalysisCache for ModelCache {
    fn invalidate(&mut self) {
        self.invalidate_models()
    }

    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

/// `SLOTS` is the list `model_slots!` writes; kept for the readers of the reference's names.
pub fn slot_names() -> &'static [&'static str] {
    SLOTS
}

/// `model_cache`: the shared cache of the pipeline for `root` when one is attached to the
/// transformer and built over that root, otherwise a fresh cache stored back on it.
pub fn model_cache(state: &mut TransformerState, tree: &JsTree, root: NodeId) -> Shared<ModelCache> {
    ModelCache::for_transformer(state, tree, root)
}

/// `trial` for a shared cache: the block does not hold the cache.
pub fn trial<R>(shared: &Shared<ModelCache>, tree: &mut JsTree, block: impl FnOnce(&mut JsTree) -> R) -> Result<R> {
    let saved = shared.with(|cache| cache.enter_trial(tree))?;
    let result = tree.undoing(block);
    shared.with(|cache| cache.leave_trial(tree, saved));
    Ok(result)
}

/// `speculating` for a shared cache.
pub fn speculating<R>(shared: &Shared<ModelCache>, tree: &mut JsTree, block: impl FnOnce(&mut JsTree, &Rc<RefCell<WriteSpeculation>>) -> Result<R>) -> Result<R> {
    let speculation = shared.with(|cache| cache.enter_speculation(tree));
    let result = block(tree, &speculation);
    let raised = result.is_err() || tree.failed();
    let left = shared.with(|cache| cache.leave_speculation(tree, &speculation, raised));
    let value = result?;
    left?;
    Ok(value)
}

/// The notes a pass keeps with a value beside a model, as [`ModelCache::beside`] makes them.
pub type BesideNotes = Notes<JsModel>;
