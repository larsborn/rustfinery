//! A port of `refinery.lib.scripts.js.analysis.tampering`: the anchored tampering oracle, whether
//! the built-ins a fold or an interpreted execution is about to trust still mean what the language
//! says at one point of the program (`TamperingModel.builtins_intact_at`), and the recognizer of
//! the spellings of the `Function` intrinsic (`denotes_function_intrinsic`).
//!
//! Port notes:
//! - `TamperingState` is the kept state of the slot `tampering` (`Rc<RefCell<_>>` on the tree);
//!   its `KeptAnswers` are held behind `Rc`s so that an answer is worked out with the state not
//!   borrowed (the `taken` callbacks change the state).
//! - The reference keeps a weak reference to the cache that last brought the state up to date, for
//!   its reuse check (`tampering_states_agree`), which builds a checking model over that cache.
//!   The port keeps no such reference; the reuse check of this slot is not supported (see the
//!   report of W3e).
//! - `trust_at` takes the model by `Rc` (`self: &Rc<Self>`): the trust it makes keeps the model.

use std::any::Any;
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::error::Result;
use crate::scripts::base::modelcache::ChangeSet;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::cache::{JsCycleModel, ModelCache, SharedModel};
use crate::scripts::js::analysis::changes::{Fact, ModelChange, ReportChain, ReportKind, Standing, TamperingChange, TamperingFact};
use crate::scripts::js::analysis::dominance::{DominanceModel, SiteReach};
use crate::scripts::js::analysis::effects::{side_effect_free_reading, AnchoredTrust, EffectModel, NodePredicate};
use crate::scripts::js::analysis::judgments::answer_in;
use crate::scripts::js::analysis::model::{pattern_reflective_exposure, BindingId, JsModel, PartItem, PatternExposure, ScopeKind, SemanticModel};
use crate::scripts::js::analysis::reach::{reached, Holder, KeptAnswers, NoteIndex, Owner};
use crate::scripts::js::analysis::reads::{self, computing, enter_read_path, notes_the_code_around, read_the_code_of, NotedAnswers, Notes, ReadKind, Subject};
use crate::scripts::js::keys::{key_is, key_spells, key_text, names, no_is_stricter, KeyAssumptions};
use crate::scripts::js::model::{file_ended_inside, strip_parens, wraps_return, Js, JsTree};

/// `_CONSTRUCTOR_ALIAS_LIMIT`.
pub const CONSTRUCTOR_ALIAS_LIMIT: usize = 8;

/// `_key_is_known`.
pub fn key_is_known(tree: &JsTree, member: NodeId) -> bool {
    let Js::MemberExpression { property, .. } = tree.kind(member) else { return false };
    property.is_some_and(|key| !file_ended_inside(tree, key)) && key_text(tree, member).is_some()
}

/// `_spells_constructor`.
pub fn spells_constructor(tree: &JsTree, member: NodeId) -> bool {
    key_is_known(tree, member) && key_spells(tree, member, "constructor")
}

/// The keyword arguments of `denotes_function_intrinsic` and `function_intrinsic_aliases`.
#[derive(Default)]
pub struct IntrinsicQuestion<'a> {
    pub eval_string: Option<&'a mut dyn FnMut(&mut JsTree, Option<NodeId>) -> Option<String>>,
    pub read_effect: Option<NodePredicate<'a>>,
    pub positioned_value: Option<&'a mut dyn FnMut(&mut JsTree, BindingId, NodeId) -> Option<NodeId>>,
    pub spliced_names: Option<&'a HashSet<String>>,
    pub builtin_function: Option<NodePredicate<'a>>,
}

impl IntrinsicQuestion<'_> {
    fn spliced(&self, name: &str) -> bool {
        self.spliced_names.is_some_and(|names| names.contains(name))
    }
}

/// `denotes_function_intrinsic`: whether `callee` denotes the `Function` intrinsic, `None` where
/// that cannot be decided.
pub fn denotes_function_intrinsic(
    tree: &mut JsTree,
    callee: Option<NodeId>,
    model: &SemanticModel,
    effects: &EffectModel,
    dominance: &DominanceModel,
    question: &mut IntrinsicQuestion<'_>,
    depth: usize,
) -> Option<bool> {
    denotes_function_intrinsic_inner(tree, callee, model, effects, dominance, question, depth, None)
}

/// `function_intrinsic_aliases`.
pub fn function_intrinsic_aliases(
    tree: &mut JsTree,
    callee: Option<NodeId>,
    model: &SemanticModel,
    effects: &EffectModel,
    dominance: &DominanceModel,
    question: &mut IntrinsicQuestion<'_>,
) -> Option<Vec<BindingId>> {
    let mut aliases = Vec::new();
    let verdict = denotes_function_intrinsic_inner(tree, callee, model, effects, dominance, question, 0, Some(&mut aliases));
    if verdict == Some(true) {
        Some(aliases)
    } else {
        None
    }
}

/// `_denotes_function_intrinsic`: one frame per level of the alias chain.
#[allow(clippy::too_many_arguments)]
fn denotes_function_intrinsic_inner(
    tree: &mut JsTree,
    callee: Option<NodeId>,
    model: &SemanticModel,
    effects: &EffectModel,
    dominance: &DominanceModel,
    question: &mut IntrinsicQuestion<'_>,
    depth: usize,
    aliases: Option<&mut Vec<BindingId>>,
) -> Option<bool> {
    if !tree.enter(1) {
        return None;
    }
    let verdict = denotes_step(tree, callee, model, effects, dominance, question, depth, aliases);
    tree.leave(1);
    verdict
}

#[allow(clippy::too_many_arguments)]
fn denotes_step(
    tree: &mut JsTree,
    callee: Option<NodeId>,
    model: &SemanticModel,
    effects: &EffectModel,
    dominance: &DominanceModel,
    question: &mut IntrinsicQuestion<'_>,
    depth: usize,
    mut aliases: Option<&mut Vec<BindingId>>,
) -> Option<bool> {
    let expr = strip_parens(tree, callee)?;
    if depth > CONSTRUCTOR_ALIAS_LIMIT {
        return None;
    }
    if let Js::Identifier { name, .. } = tree.kind(expr).clone() {
        if question.spliced(&name) {
            return Some(false);
        }
        model.scope_of(expr)?;
        let Some(binding) = model.resolve(tree, expr) else {
            return Some(name == "Function" && !model.read_has_dynamic_effect(tree, expr));
        };
        if effects.global_key_written("Function", "constructor") {
            return Some(false);
        }
        if let Some(aliases) = aliases.as_deref_mut() {
            aliases.push(binding);
        }
        let mut value = model.singular_value(tree, Some(binding));
        let stock = value.is_some();
        if !stock {
            if let Some(positioned) = question.positioned_value.as_mut() {
                value = positioned(tree, binding, expr);
            }
        }
        let Some(value) = value else { return Some(false) };
        if matches!(tree.kind(value), Js::Identifier { .. } | Js::MemberExpression { .. } | Js::ParenthesizedExpression { .. }) {
            read_the_code_holding(tree, value, model);
        }
        let verdict = denotes_function_intrinsic_inner(tree, Some(value), model, effects, dominance, question, depth + 1, aliases);
        if verdict == Some(false) {
            return Some(false);
        }
        if stock && !dominance.binding_established_before(tree, Some(binding), expr) {
            return Some(false);
        }
        return verdict;
    }
    if effects.global_key_written("Function", "constructor") {
        return Some(false);
    }
    if matches!(tree.kind(expr), Js::MemberExpression { .. }) {
        let mut resolved = |tree: &mut JsTree, member: NodeId, question: &mut IntrinsicQuestion<'_>| resolved_member(tree, member, model, dominance, question);
        return denotes_function_constructor(tree, expr, question, Some(&mut resolved), &model.assumed_keys);
    }
    Some(false)
}

/// `resolved_member` of `_denotes_function_intrinsic`.
fn resolved_member(tree: &mut JsTree, member: NodeId, model: &SemanticModel, dominance: &DominanceModel, question: &mut IntrinsicQuestion<'_>) -> Option<bool> {
    model.scope_of(member)?;
    let Js::MemberExpression { object, property, computed, .. } = tree.kind(member).clone() else { return Some(false) };
    if !key_is_known(tree, member) {
        if computed {
            let key = match question.eval_string.as_mut() {
                Some(eval) => eval(tree, property),
                None => None,
            };
            if key.as_deref() != Some("constructor") {
                return None;
            }
        } else {
            return Some(false);
        }
    }
    let base = strip_parens(tree, object);
    let Some(base) = base else { return Some(false) };
    let Js::Identifier { name, .. } = tree.kind(base).clone() else { return Some(false) };
    if question.spliced(&name) {
        return Some(false);
    }
    model.scope_of(base)?;
    let Some(binding) = model.resolve(tree, base) else { return Some(false) };
    let mut value = model.singular_value(tree, Some(binding));
    if value.is_none() {
        if let Some(positioned) = question.positioned_value.as_mut() {
            value = positioned(tree, binding, base);
            if let Some(value) = value {
                return Some(tree.kind(value).is_function() && !wraps_return_where(tree, value, model));
            }
        }
    }
    let Some(value) = value else { return Some(false) };
    if !tree.kind(value).is_function() || wraps_return_where(tree, value, model) {
        return Some(false);
    }
    Some(dominance.binding_established_before(tree, Some(binding), member))
}

/// `_wraps_return_where`.
fn wraps_return_where(tree: &JsTree, function: NodeId, model: &SemanticModel) -> bool {
    read_the_code_holding(tree, function, model);
    wraps_return(tree, function)
}

/// `_read_the_code_holding`.
fn read_the_code_holding(tree: &JsTree, node: NodeId, model: &SemanticModel) {
    if notes_the_code_around() {
        read_the_code_of::<JsModel>(model.unit_of(tree, node));
    }
}

/// `_denotes_function_constructor`: whether `expr` evaluates to the `Function` intrinsic,
/// reached by `.constructor` navigation from a side-effect-free base.
pub fn denotes_function_constructor(
    tree: &mut JsTree,
    expr: NodeId,
    question: &mut IntrinsicQuestion<'_>,
    mut resolved_member: Option<&mut dyn FnMut(&mut JsTree, NodeId, &mut IntrinsicQuestion<'_>) -> Option<bool>>,
    assumptions: &KeyAssumptions,
) -> Option<bool> {
    if !spells_constructor(tree, expr) {
        if key_is_known(tree, expr) {
            return Some(false);
        }
        return match resolved_member.as_mut() {
            None => Some(false),
            Some(resolved) => resolved(tree, expr, question),
        };
    }
    let Js::MemberExpression { object, .. } = tree.kind(expr).clone() else { return Some(false) };
    let Some(base) = strip_parens(tree, object) else { return Some(false) };
    if tree.kind(base).is_function() {
        return Some(!wraps_return(tree, base));
    }
    if matches!(tree.kind(base), Js::MemberExpression { .. }) && spells_constructor(tree, base) {
        let Js::MemberExpression { object: inner, .. } = tree.kind(base).clone() else { return Some(false) };
        let Some(inner) = inner else { return Some(false) };
        let read_effect = question.read_effect.as_deref_mut().map(|f| f as &mut dyn FnMut(&mut JsTree, NodeId) -> bool);
        return Some(side_effect_free_reading(tree, inner, read_effect, assumptions));
    }
    if let Some(builtin) = question.builtin_function.as_mut() {
        if builtin(tree, base) {
            return Some(true);
        }
    }
    match resolved_member.as_mut() {
        None => Some(false),
        Some(resolved) => resolved(tree, expr, question),
    }
}

/// `_Flow`: the positions a value reaches.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flow {
    pub invocations: Vec<NodeId>,
    pub escapes: Vec<NodeId>,
}

/// `_READS`.
const READS: &[ReportKind] = &[ReportKind::ModelChange, ReportKind::RecordChange, ReportKind::FlowChange, ReportKind::ScanChange, ReportKind::EffectChange];

/// `_Site`: a site of the built-ins check with the activation evaluating it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Site {
    pub node: NodeId,
    pub activation: NodeId,
}

/// The sites of a part or a place, shared.
pub type Sites = Rc<Vec<Site>>;

/// `_Places`.
pub type Places = Rc<Vec<Owner>>;

fn counter_add<K: std::hash::Hash + Eq + Clone>(counts: &mut IndexMap<K, i64>, key: K, times: i64) {
    *counts.entry(key).or_insert(0) += times;
}

/// `_Gathered`: sites gathered from the parts and places that give them.
#[derive(Default)]
pub struct Gathered {
    pub listed: IndexMap<NodeId, i64>,
    pub count: i64,
    pub distinct: i64,
    pub grouped: IndexMap<NodeId, IndexSet<NodeId>>,
    pub held: IndexMap<(NodeId, NodeId), i64>,
    pub moved: IndexMap<Site, i64>,
    pub reaches: IndexMap<NodeId, SiteReach>,
}

impl Gathered {
    /// `add`.
    pub fn add(&mut self, sites: &[Site], times: i64) {
        if times == 0 {
            return;
        }
        for site in sites {
            if self.listed.get(&site.node).copied().unwrap_or(0) == 0 {
                self.distinct += 1;
            }
            counter_add(&mut self.listed, site.node, times);
            self.count += times;
            counter_add(&mut self.held, (site.activation, site.node), times);
            self.grouped.entry(site.activation).or_default().insert(site.node);
            self.reaches.shift_remove(&site.activation);
            self.moved_by(*site, times);
        }
    }

    /// `remove`.
    pub fn remove(&mut self, sites: &[Site], times: i64) {
        if times == 0 {
            return;
        }
        for site in sites {
            self.moved_by(*site, -times);
            let left = self.listed.get(&site.node).copied().unwrap_or(0) - times;
            if left > 0 {
                self.listed.insert(site.node, left);
            } else {
                self.listed.shift_remove(&site.node);
                self.distinct -= 1;
            }
            self.count -= times;
            let pair = (site.activation, site.node);
            let left = self.held.get(&pair).copied().unwrap_or(0) - times;
            if left > 0 {
                self.held.insert(pair, left);
                continue;
            }
            self.held.shift_remove(&pair);
            if let Some(group) = self.grouped.get_mut(&site.activation) {
                group.shift_remove(&site.node);
                let empty = group.is_empty();
                self.reaches.shift_remove(&site.activation);
                if empty {
                    self.grouped.shift_remove(&site.activation);
                }
            }
        }
    }

    /// `_move`.
    fn moved_by(&mut self, site: Site, times: i64) {
        let left = self.moved.get(&site).copied().unwrap_or(0) + times;
        if left != 0 {
            self.moved.insert(site, left);
        } else {
            self.moved.shift_remove(&site);
        }
    }

    /// `came_or_went`.
    pub fn came_or_went(&self, moved: &IndexMap<Site, i64>) -> bool {
        moved.iter().any(|(site, times)| {
            let now = self.held.get(&(site.activation, site.node)).copied().unwrap_or(0);
            (now > 0) != (now - times > 0)
        })
    }

    /// `many`.
    pub fn many(&self) -> bool {
        self.distinct >= 2
    }

    /// `two_or_more` (read path `PROGRAM`, fact `MANY_SITES`).
    pub fn two_or_more(&self) -> bool {
        let _ = enter_read_path::<JsModel>(ReadKind::Program, None, &[Fact::Tampering(TamperingFact::ManySites)]);
        self.many()
    }

    /// `all_at` (read path `PROGRAM`, fact `SITES`).
    pub fn all_at(&self, anchor: NodeId) -> bool {
        let _ = enter_read_path::<JsModel>(ReadKind::Program, None, &[Fact::Tampering(TamperingFact::Sites)]);
        self.listed.keys().all(|node| *node == anchor)
    }

    /// `reach_of` (read path `PROGRAM`, fact `SITES`).
    pub fn reach_of(&mut self, tree: &JsTree, owner: NodeId, dominance: &DominanceModel) -> Option<SiteReach> {
        let _ = enter_read_path::<JsModel>(ReadKind::Program, None, &[Fact::Tampering(TamperingFact::Sites)]);
        let group = self.grouped.get(&owner)?;
        if group.is_empty() {
            return None;
        }
        let first = *group.first().expect("a site");
        let nodes: Vec<NodeId> = group.iter().copied().collect();
        if let Some(kept) = self.reaches.shift_remove(&owner) {
            if dominance.graph_holding(tree, first).is_some_and(|graph| Rc::ptr_eq(&graph, &kept.graph)) {
                self.reaches.insert(owner, kept.clone());
                return Some(kept);
            }
        }
        let found = dominance.reached_from(tree, nodes);
        if let Some(found) = &found {
            self.reaches.insert(owner, found.clone());
        }
        found
    }

    fn grouped_lists(&self) -> IndexMap<NodeId, Vec<NodeId>> {
        self.grouped.iter().map(|(activation, nodes)| (*activation, nodes.iter().copied().collect())).collect()
    }
}

/// `TamperingState`: what the built-ins check keeps across edits.
pub struct TamperingState {
    pub due: IndexSet<NodeId>,
    pub standing: Option<Standing<JsModel>>,
    pub change: Rc<TamperingChange>,
    pub unreported: bool,
    pub reported: Option<(bool, bool)>,
    pub index: Rc<RefCell<NoteIndex>>,
    pub listed: IndexMap<Owner, i64>,
    pub position: IndexMap<Owner, usize>,
    pub waiting: IndexSet<Owner>,
    pub gathered: Gathered,
    pub parts: Rc<KeptAnswers<Sites>>,
    pub places: Rc<KeptAnswers<Option<Places>>>,
    pub stores: Rc<KeptAnswers<Sites>>,
    pub flows: Rc<KeptAnswers<Sites>>,
}

impl TamperingState {
    /// `TamperingState(due, standing)`.
    pub fn new(due: IndexSet<NodeId>, standing: Option<Standing<JsModel>>) -> TamperingState {
        let index = Rc::new(RefCell::new(NoteIndex::default()));
        TamperingState {
            due,
            standing,
            change: Rc::new(TamperingChange::default()),
            unreported: false,
            reported: None,
            parts: Rc::new(KeptAnswers::new(index.clone(), Holder::Part)),
            places: Rc::new(KeptAnswers::new(index.clone(), Holder::Places)),
            stores: Rc::new(KeptAnswers::new(index.clone(), Holder::Store)),
            flows: Rc::new(KeptAnswers::new(index.clone(), Holder::Flow)),
            index,
            listed: IndexMap::new(),
            position: IndexMap::new(),
            waiting: IndexSet::new(),
            gathered: Gathered::default(),
        }
    }

    /// `sites_of`.
    pub fn sites_of(&self, place: Owner) -> Rc<KeptAnswers<Sites>> {
        if place.0 == Holder::Store {
            self.stores.clone()
        } else {
            self.flows.clone()
        }
    }

    /// `forget_part`.
    pub fn forget_part(&mut self, unit: NodeId) {
        if let Some((sites, _)) = self.parts.forget(unit) {
            self.gathered.remove(&sites, 1);
            self.due.insert(unit);
        }
    }

    /// `forget_place`.
    pub fn forget_place(&mut self, place: Owner) {
        let Some((sites, _)) = self.sites_of(place).forget(place.1) else { return };
        let times = self.listed.get(&place).copied().unwrap_or(0);
        if times != 0 {
            self.gathered.remove(&sites, times);
            self.waiting.insert(place);
        }
    }

    /// `forget_places`.
    pub fn forget_places(&mut self, root: NodeId) {
        self.places.forget(root);
    }

    /// `relist`.
    pub fn relist(&mut self, places: Option<&Places>) {
        let mut now: IndexMap<Owner, i64> = IndexMap::new();
        if let Some(places) = places {
            for place in places.iter() {
                counter_add(&mut now, *place, 1);
            }
        }
        let before = std::mem::take(&mut self.listed);
        for (place, times) in &before {
            if now.contains_key(place) {
                continue;
            }
            if let Some((sites, _)) = self.sites_of(*place).forget(place.1) {
                self.gathered.remove(&sites, *times);
            }
            self.waiting.shift_remove(place);
        }
        for (place, times) in &now {
            match self.sites_of(*place).kept(place.1) {
                None => {
                    self.waiting.insert(*place);
                }
                Some((sites, _)) => {
                    let change = times - before.get(place).copied().unwrap_or(0);
                    if change > 0 {
                        self.gathered.add(&sites, change);
                    } else if change < 0 {
                        self.gathered.remove(&sites, -change);
                    }
                }
            }
        }
        self.listed = now;
        self.position = IndexMap::new();
        if let Some(places) = places {
            for (at, place) in places.iter().enumerate() {
                self.position.entry(*place).or_insert(at);
            }
        }
    }

    /// `updated`.
    pub fn updated(&mut self) {
        self.unreported = true;
    }

    /// `report`.
    pub fn report(&mut self, unplaced: bool) {
        let many = self.gathered.many();
        let moved = std::mem::take(&mut self.gathered.moved);
        let before = self.reported.replace((unplaced, many));
        if !self.unreported {
            return;
        }
        self.unreported = false;
        let mut facts = std::collections::BTreeSet::new();
        match before {
            None => {
                facts.insert(TamperingFact::Unplaced);
                facts.insert(TamperingFact::ManySites);
                facts.insert(TamperingFact::Sites);
            }
            Some((was_unplaced, was_many)) => {
                if was_unplaced != unplaced {
                    facts.insert(TamperingFact::Unplaced);
                } else if !unplaced {
                    if self.gathered.came_or_went(&moved) {
                        facts.insert(TamperingFact::Sites);
                    }
                    if was_many != many {
                        facts.insert(TamperingFact::ManySites);
                    }
                }
            }
        }
        let report = Rc::new(TamperingChange { facts, ..TamperingChange::default() });
        self.change.set_later(Some(report.clone()));
        self.change = report;
    }
}

/// `_TamperingAnswers`.
#[derive(Default)]
pub struct TamperingAnswers {
    pub once: RefCell<NotedAnswers<Option<NodeId>, bool, JsModel>>,
    pub flows: RefCell<NotedAnswers<NodeId, Flow, JsModel>>,
    pub complete: RefCell<NotedAnswers<NodeId, bool, JsModel>>,
    pub positioned: RefCell<NotedAnswers<(BindingId, NodeId), Option<NodeId>, JsModel>>,
}

thread_local! {
    /// `TamperingModel.check_sites_found_in_time`.
    static CHECK_SITES_FOUND_IN_TIME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `TamperingModel`: the anchored trust oracle for one script.
pub struct TamperingModel {
    pub model: SharedModel,
    pub effects: Rc<EffectModel>,
    pub dominance: Rc<DominanceModel>,
    cycles: Rc<JsCycleModel>,
    #[allow(dead_code)]
    version: u64,
    state: Rc<RefCell<TamperingState>>,
    answers: TamperingAnswers,
    late: bool,
    placed: bool,
}

fn unit_of_fn(model: &SharedModel) -> impl Fn(&JsTree, NodeId) -> Option<NodeId> + '_ {
    move |tree: &JsTree, node: NodeId| model.borrow().unit_of(tree, node)
}

impl TamperingModel {
    /// `TamperingModel(model, effects, dominance, cycles, version, state)`. Finds the sites; a
    /// model made after the tree moved finds none (and fails the tree where
    /// `check_sites_found_in_time` is set, `SitesFoundLate`).
    pub fn new(
        tree: &mut JsTree,
        model: SharedModel,
        effects: Rc<EffectModel>,
        dominance: Rc<DominanceModel>,
        cycles: Rc<JsCycleModel>,
        version: u64,
        state: Rc<RefCell<TamperingState>>,
    ) -> TamperingModel {
        let late = tree.tree_version(model.borrow().root) != version;
        let mut made = TamperingModel { model, effects, dominance, cycles, version, state, answers: TamperingAnswers::default(), late, placed: false };
        made.placed = made.found_sites(tree);
        made
    }

    /// A model over a state with none found (`state=None`).
    pub fn without_state(tree: &mut JsTree, model: SharedModel, effects: Rc<EffectModel>, dominance: Rc<DominanceModel>, cycles: Rc<JsCycleModel>, version: u64) -> TamperingModel {
        let due: IndexSet<NodeId> = model.borrow().pieces.keys().copied().collect();
        let state = Rc::new(RefCell::new(TamperingState::new(due, None)));
        TamperingModel::new(tree, model, effects, dominance, cycles, version, state)
    }

    /// Sets `TamperingModel.check_sites_found_in_time` for this thread.
    pub fn set_check_sites_found_in_time(check: bool) {
        CHECK_SITES_FOUND_IN_TIME.with(|c| c.set(check));
    }

    /// `change`.
    pub fn change(&self) -> Option<Rc<TamperingChange>> {
        if self.late {
            None
        } else {
            Some(self.state.borrow().change.clone())
        }
    }

    /// `builtins_intact_at`.
    pub fn builtins_intact_at(&self, tree: &mut JsTree, anchor: NodeId) -> bool {
        if !self.placed_sites() {
            return false;
        }
        {
            let state = self.state.borrow();
            if !state.gathered.two_or_more() && state.gathered.all_at(anchor) {
                return true;
            }
        }
        let mut activations = self.dominance.lifted_activations(tree, anchor);
        let Some(outermost) = activations.pop() else { return false };
        let root = self.model.borrow().root;
        if outermost != root && !self.invoked_at_most_once(tree, Some(outermost)) {
            return false;
        }
        if !activations.iter().all(|function| self.run_only_where_written(tree, *function)) {
            return false;
        }
        let _ = enter_read_path::<JsModel>(ReadKind::Program, None, &[Fact::Tampering(TamperingFact::Sites)]);
        let grouped = self.state.borrow().gathered.grouped_lists();
        // NEEDS(dominance): `none_can_precede` reads the tree shared and calls its callbacks
        // without it, while `at_most_once` and `_invoked_at_most_once` count frames on it. Until
        // it hands the tree to its callbacks, their answers are worked out before the call, for
        // the anchor and for every activation holding sites (the reference asks them lazily, so
        // the notes of the asking computation may name more here).
        let once = self.at_most_once(tree, anchor);
        let mut invoked: IndexMap<NodeId, bool> = IndexMap::new();
        for owner in grouped.keys() {
            if *owner != root {
                let answer = self.invoked_at_most_once(tree, Some(*owner));
                invoked.insert(*owner, answer);
            }
        }
        let tree: &JsTree = tree;
        let model = self.model.borrow();
        let state = &self.state;
        let dominance = &self.dominance;
        drop(model);
        self.dominance.none_can_precede(
            tree,
            &grouped,
            anchor,
            &mut || once,
            &mut |owner: NodeId| invoked.get(&owner).copied().unwrap_or(true),
            &mut |owner: NodeId| state.borrow_mut().gathered.reach_of(tree, owner, dominance),
        )
    }

    /// `trust_at`.
    pub fn trust_at(self: &Rc<Self>, _tree: &mut JsTree, anchor: NodeId) -> AnchoredTrust {
        let oracle = self.clone();
        let loads = self.clone();
        AnchoredTrust::new(
            self.effects.clone(),
            Rc::new(move |tree: &mut JsTree| oracle.builtins_intact_at(tree, anchor)),
            Rc::new(move |tree: &mut JsTree| loads.code_load_may_precede(tree, anchor)),
        )
    }

    /// `code_load_may_precede`.
    pub fn code_load_may_precede(&self, tree: &mut JsTree, anchor: NodeId) -> bool {
        let (imports, sites) = {
            let model = self.model.borrow();
            (model.imports_code(tree), model.code_load_sites(tree))
        };
        if imports {
            return true;
        }
        if sites.is_empty() {
            return false;
        }
        if !self.at_most_once(tree, anchor) {
            return true;
        }
        !sites.iter().all(|site| self.dominance.cannot_precede(tree, *site, anchor))
    }

    /// `_found_sites`.
    fn found_sites(&self, tree: &mut JsTree) -> bool {
        if self.late {
            if CHECK_SITES_FOUND_IN_TIME.with(|c| c.get()) {
                tree.fail_with(crate::error::Error::Value(
                    "a model of the built-ins check was made after the tree moved past the version its models describe".into(),
                ));
            }
            return false;
        }
        self.sites(tree)
    }

    /// `_placed_sites` (read path `PROGRAM`, fact `UNPLACED`): whether the sites are found.
    fn placed_sites(&self) -> bool {
        let _ = enter_read_path::<JsModel>(ReadKind::Program, None, &[Fact::Tampering(TamperingFact::Unplaced)]);
        if self.late {
            // `_made_late` (read path `WHOLE`).
            let _ = enter_read_path::<JsModel>(ReadKind::Whole, None, &[]);
        }
        self.placed
    }

    /// `singular_value_at`.
    pub fn singular_value_at(&self, tree: &mut JsTree, binding: Option<BindingId>, at: NodeId) -> Option<NodeId> {
        let binding = binding?;
        answer_in(&self.answers.positioned, (binding, at), |_| self.compute_singular_value_at(tree, binding, at))
    }

    fn compute_singular_value_at(&self, tree: &mut JsTree, binding: BindingId, at: NodeId) -> Option<NodeId> {
        let (values, complete, establishment, hazards) = {
            let model = self.model.borrow();
            let owner = model.arena.var_scope(model.arena[binding].scope);
            match owner {
                None => return None,
                Some(owner) if model.arena[owner].kind == ScopeKind::Script => return None,
                _ => {}
            }
            let (values, complete) = model.binding_values(tree, Some(binding), true);
            let establishment = model.binding_establishment_sites(tree, Some(binding), true);
            if !complete || establishment.is_none() || values.len() != 1 {
                return None;
            }
            (values, complete, establishment, model.binding_dynamic_rebind_sites(tree, binding))
        };
        let _ = complete;
        let hazards = hazards?;
        if !self.at_most_once(tree, at) {
            return None;
        }
        if !establishment.unwrap_or_default().iter().all(|site| self.dominance.runs_before(tree, *site, at)) {
            return None;
        }
        if !hazards.iter().all(|hazard| self.dominance.cannot_precede(tree, *hazard, at)) {
            return None;
        }
        Some(values[0])
    }

    /// `at_most_once`.
    pub fn at_most_once(&self, tree: &mut JsTree, anchor: NodeId) -> bool {
        let Some((graph, node)) = self.dominance.base.locate(tree, anchor) else { return false };
        if self.cycles.on_a_cycle(&graph, node) {
            return false;
        }
        let owner = graph.owner;
        let root = self.model.borrow().root;
        self.invoked_at_most_once(tree, if owner == root { None } else { Some(owner) })
    }

    /// `_activation`.
    fn activation(&self, tree: &JsTree, point: NodeId) -> Option<NodeId> {
        let activation = self.dominance.activation_of(tree, point);
        if activation == self.model.borrow().root {
            None
        } else {
            Some(activation)
        }
    }

    /// `_run_only_where_written`.
    fn run_only_where_written(&self, tree: &mut JsTree, function: NodeId) -> bool {
        if self.model.borrow().reached_without_its_name(tree, function) {
            return false;
        }
        let flow = self.invocations_of(tree, function);
        if !flow.escapes.is_empty() || flow.invocations.len() != 1 {
            return false;
        }
        self.invocation_enumeration_is_complete(tree, function)
    }

    /// `_invoked_at_most_once`.
    fn invoked_at_most_once(&self, tree: &mut JsTree, function: Option<NodeId>) -> bool {
        answer_in(&self.answers.once, function, |_| self.compute_invoked_at_most_once(tree, function))
    }

    fn compute_invoked_at_most_once(&self, tree: &mut JsTree, mut function: Option<NodeId>) -> bool {
        let mut seen: HashSet<NodeId> = HashSet::new();
        while let Some(current) = function {
            if !tree.kind(current).is_function() || !seen.insert(current) {
                return false;
            }
            if self.model.borrow().reached_without_its_name(tree, current) {
                return false;
            }
            let flow = self.invocations_of(tree, current);
            if !flow.escapes.is_empty() || flow.invocations.len() != 1 {
                return false;
            }
            let point = flow.invocations[0];
            let caller = self.activation(tree, point);
            if caller == Some(current) {
                return false;
            }
            if !self.invocation_is_singly_executed(tree, current, point) {
                return false;
            }
            function = caller;
        }
        true
    }

    /// `_invocation_is_singly_executed`.
    fn invocation_is_singly_executed(&self, tree: &mut JsTree, function: NodeId, point: NodeId) -> bool {
        if !self.invocation_enumeration_is_complete(tree, function) {
            return false;
        }
        match self.dominance.base.locate(tree, point) {
            None => false,
            Some((graph, node)) => !self.cycles.on_a_cycle(&graph, node),
        }
    }

    /// `_invocation_enumeration_is_complete` (read path `CALLS`).
    fn invocation_enumeration_is_complete(&self, tree: &mut JsTree, function: NodeId) -> bool {
        let _ = enter_read_path::<JsModel>(ReadKind::Calls, None, &[]);
        answer_in(&self.answers.complete, function, |notes| self.compute_enumeration_is_complete(tree, function, notes))
    }

    fn compute_enumeration_is_complete(&self, tree: &mut JsTree, function: NodeId, notes: &Notes<JsModel>) -> bool {
        let names = self.dominance.names_of(tree, function, notes);
        let model = self.model.borrow();
        if model.callable_from_outside(tree, function) {
            return false;
        }
        let bindings = names.map(|names| names.bindings(&model.arena)).unwrap_or_default();
        for binding in bindings {
            let owner = model.arena.var_scope(model.arena[binding].scope);
            let at_the_top = match owner {
                None => true,
                Some(owner) => model.arena[owner].kind == ScopeKind::Script,
            };
            if at_the_top {
                if model.has_reflection_surface(tree) || model.reachable_by_opaque_reflection(tree, binding) {
                    return false;
                }
            } else if model.reflection_can_reach(tree, binding) {
                return false;
            }
        }
        true
    }

    /// `every_invocation_discards_the_value` (read path `CALLS`).
    pub fn every_invocation_discards_the_value(&self, tree: &mut JsTree, function: NodeId, value_discarded: &mut dyn FnMut(&mut JsTree, NodeId) -> bool) -> bool {
        let _ = enter_read_path::<JsModel>(ReadKind::Calls, None, &[]);
        let flow = self.invocations_of(tree, function);
        if !flow.escapes.is_empty() || flow.invocations.is_empty() {
            return false;
        }
        if !self.invocation_enumeration_is_complete(tree, function) {
            return false;
        }
        flow.invocations.iter().all(|point| value_discarded(tree, *point))
    }

    /// `_invocations_of` (read path `CALLS`).
    fn invocations_of(&self, tree: &mut JsTree, function: NodeId) -> Flow {
        let _ = enter_read_path::<JsModel>(ReadKind::Calls, None, &[]);
        answer_in(&self.answers.flows, function, |notes| self.compute_invocations_of(tree, function, notes))
    }

    fn compute_invocations_of(&self, tree: &mut JsTree, function: NodeId, notes: &Notes<JsModel>) -> Flow {
        let names = self.dominance.names_of(tree, function, notes);
        let mut frontier: Vec<NodeId> = {
            let model = self.model.borrow();
            match names {
                Some(names) => names.reads(&model.arena),
                None => vec![function],
            }
        };
        if let Js::FunctionExpression { id: Some(id), .. } = tree.kind(function).clone() {
            if matches!(tree.kind(id), Js::Identifier { .. }) {
                let model = self.model.borrow();
                if let Some(own) = model.binding_of(tree, id) {
                    notes.borrow_mut().read_name(&own);
                    frontier.extend(model.arena[own].reads.iter().copied());
                }
            }
        }
        self.flow(tree, frontier, false, Some(notes), true)
    }

    /// `_flow` (read path `STANDING`): the one forward value-flow walk.
    fn flow(&self, tree: &mut JsTree, frontier: Vec<NodeId>, through_constructions: bool, notes: Option<&Notes<JsModel>>, reflection_escapes: bool) -> Flow {
        let _ = enter_read_path::<JsModel>(ReadKind::Standing, None, &[]);
        let mut invocations = Vec::new();
        let mut escapes = Vec::new();
        let mut pending = frontier;
        let mut visited: HashSet<NodeId> = HashSet::new();
        while let Some(node) = pending.pop() {
            if !visited.insert(node) {
                continue;
            }
            let mut cursor = node;
            let mut parent = tree.parent(cursor);
            if notes.is_some() {
                if let Some(parent) = parent {
                    self.model.borrow().read_around(tree, parent);
                }
            }
            while let Some(p) = parent {
                if !matches!(tree.kind(p), Js::ParenthesizedExpression { .. }) {
                    break;
                }
                cursor = p;
                parent = tree.parent(cursor);
            }
            let Some(parent) = parent else {
                escapes.push(node);
                continue;
            };
            let callee = match tree.kind(parent) {
                Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => Some(*callee),
                _ => None,
            };
            if let Some(callee) = callee {
                if callee == Some(cursor) {
                    if through_constructions && self.constructs_with(tree, callee) == Some(true) {
                        pending.push(parent);
                        continue;
                    }
                    invocations.push(parent);
                    continue;
                }
            }
            match self.stored_reads(tree, parent, cursor, notes, reflection_escapes) {
                None => escapes.push(node),
                Some(reads) => pending.extend(reads),
            }
        }
        Flow { invocations, escapes }
    }

    /// `_stored_reads`.
    fn stored_reads(&self, tree: &JsTree, parent: NodeId, node: NodeId, notes: Option<&Notes<JsModel>>, reflection_escapes: bool) -> Option<Vec<NodeId>> {
        let model = self.model.borrow();
        let binding = match tree.kind(parent) {
            Js::VariableDeclarator { id, init, .. } if *init == Some(node) => {
                let id = (*id)?;
                if !matches!(tree.kind(id), Js::Identifier { .. }) {
                    return None;
                }
                model.declarator_store_binding(tree, id)
            }
            Js::AssignmentExpression { operator, left, right } if operator == "=" && *right == Some(node) => {
                let stripped = strip_parens(tree, *left)?;
                let Js::Identifier { name, .. } = tree.kind(stripped) else { return None };
                model.lookup(tree, name, model.scope_of(stripped), false, &[])
            }
            Js::ExpressionStatement { .. } => return Some(Vec::new()),
            _ => return None,
        };
        if let (Some(binding), Some(notes)) = (binding, notes) {
            notes.borrow_mut().read_name(&binding);
        }
        let binding = binding?;
        if !model.dynamic_references(tree, binding, None).is_empty() || model.arena[binding].has_indefinite_write() {
            return None;
        }
        if reflection_escapes && model.reflection_can_reach(tree, binding) {
            return None;
        }
        Some(model.reads_of(binding))
    }

    /// `_may_be_global_object`.
    fn may_be_global_object(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        let Some(node) = node else { return false };
        let model = self.model.borrow();
        if model.scope_of(node).is_none() {
            return true;
        }
        model.may_be_the_global_object(tree, Some(node))
    }

    /// `_sites`: whether the sites can be enumerated; they are gathered in the state.
    fn sites(&self, tree: &mut JsTree) -> bool {
        if self.places(tree).is_none() {
            self.state.borrow_mut().report(true);
            return false;
        }
        let due: Vec<NodeId> = self.state.borrow().due.iter().copied().collect();
        let order = self.model.borrow().units().in_look_order(Some(&due));
        for unit in order {
            self.part(tree, unit);
        }
        let mut waiting: Vec<Owner> = self.state.borrow().waiting.iter().copied().collect();
        {
            let state = self.state.borrow();
            waiting.sort_by_key(|place| state.position[place]);
        }
        for place in waiting {
            self.place(tree, place);
        }
        self.state.borrow_mut().report(false);
        true
    }

    /// `_places`.
    fn places(&self, tree: &mut JsTree) -> Option<Places> {
        let (answers, root) = (self.state.borrow().places.clone(), self.model.borrow().root);
        let unit_of = unit_of_fn(&self.model);
        let state = self.state.clone();
        answers.answer(
            tree,
            root,
            &mut |tree: &mut JsTree, notes: &Notes<JsModel>| self.listed_places(tree, notes),
            &unit_of,
            Some(&mut |places: &Option<Places>| state.borrow_mut().relist(places.as_ref())),
        )
    }

    fn listed_places(&self, tree: &mut JsTree, notes: &Notes<JsModel>) -> Option<Places> {
        let _frame = computing::<JsModel>(&self.model as &dyn Any, None, notes, reads::KindSet::EMPTY);
        let model = self.model.borrow();
        if model.has_unorderable_construct(tree) {
            return None;
        }
        let stores = model.opaque_global_write_sites(tree)?;
        let mut places: Vec<Owner> = stores.into_iter().map(|store| (Holder::Store, store)).collect();
        places.extend(model.opaque_reflection_sites(tree).into_iter().map(|place| (Holder::Flow, place)));
        places.extend(model.code_load_sites(tree).into_iter().map(|place| (Holder::Flow, place)));
        Some(Rc::new(places))
    }

    /// `_part`.
    fn part(&self, tree: &mut JsTree, unit: NodeId) -> Sites {
        let answers = self.state.borrow().parts.clone();
        let unit_of = unit_of_fn(&self.model);
        let state = self.state.clone();
        answers.answer(
            tree,
            unit,
            &mut |tree: &mut JsTree, notes: &Notes<JsModel>| self.computed_part(tree, unit, notes),
            &unit_of,
            Some(&mut |sites: &Sites| {
                let mut state = state.borrow_mut();
                state.due.shift_remove(&unit);
                state.gathered.add(sites, 1);
            }),
        )
    }

    fn computed_part(&self, tree: &mut JsTree, unit: NodeId, notes: &Notes<JsModel>) -> Sites {
        let mut found: Vec<NodeId> = Vec::new();
        let _frame = computing::<JsModel>(&self.model as &dyn Any, Some(unit), notes, reads::KindSet::EMPTY);
        let walk: Vec<PartItem> = self.model.borrow().pieces[&unit].walk.clone();
        for item in walk {
            let PartItem::Node(node) = item else { continue };
            let (callee, arguments) = match tree.kind(node) {
                Js::CallExpression { callee, arguments, .. } | Js::NewExpression { callee, arguments, .. } => (*callee, arguments.clone()),
                _ => continue,
            };
            if arguments.iter().any(|argument| self.may_be_global_object(tree, Some(*argument))) {
                found.push(node);
            }
            match self.constructs_with(tree, callee) {
                Some(true) => {
                    let flow = self.flow(tree, vec![node], true, Some(notes), false);
                    found.extend(flow.invocations);
                    found.extend(flow.escapes);
                }
                None => found.push(node),
                Some(false) => {}
            }
        }
        self.with_activations(tree, &found)
    }

    /// `_constructs_with` (read path `VALUES`).
    fn constructs_with(&self, tree: &mut JsTree, callee: Option<NodeId>) -> Option<bool> {
        let _ = enter_read_path::<JsModel>(ReadKind::Values, None, &[]);
        let mut positioned = |tree: &mut JsTree, binding: BindingId, at: NodeId| self.singular_value_at(tree, Some(binding), at);
        let mut question = IntrinsicQuestion { positioned_value: Some(&mut positioned), ..IntrinsicQuestion::default() };
        let model = self.model.borrow();
        denotes_function_intrinsic(tree, callee, &model, &self.effects, &self.dominance, &mut question, 0)
    }

    /// `_place`.
    fn place(&self, tree: &mut JsTree, place: Owner) -> Sites {
        let answers = self.state.borrow().sites_of(place);
        let unit_of = unit_of_fn(&self.model);
        let state = self.state.clone();
        answers.answer(
            tree,
            place.1,
            &mut |tree: &mut JsTree, notes: &Notes<JsModel>| self.sites_of_a_place(tree, place, notes),
            &unit_of,
            Some(&mut |sites: &Sites| {
                let mut state = state.borrow_mut();
                state.waiting.shift_remove(&place);
                let times = state.listed.get(&place).copied().unwrap_or(0);
                state.gathered.add(sites, times);
            }),
        )
    }

    fn sites_of_a_place(&self, tree: &mut JsTree, place: Owner, notes: &Notes<JsModel>) -> Sites {
        let (holder, node) = place;
        let _frame = computing::<JsModel>(&self.model as &dyn Any, None, notes, reads::KindSet::EMPTY);
        if holder == Holder::Store {
            return self.with_activations(tree, &[node]);
        }
        let sites = self.surface_sites(tree, node, Some(notes));
        self.with_activations(tree, &sites)
    }

    /// `_with_activations`.
    fn with_activations(&self, tree: &JsTree, nodes: &[NodeId]) -> Sites {
        Rc::new(nodes.iter().map(|node| Site { node: *node, activation: self.dominance.activation_where_it_stands(tree, *node) }).collect())
    }

    /// `_surface_sites` (read path `STANDING`, subject `site`).
    fn surface_sites(&self, tree: &mut JsTree, site: NodeId, notes: Option<&Notes<JsModel>>) -> Vec<NodeId> {
        let _ = enter_read_path::<JsModel>(ReadKind::Standing, Some(Subject::Node(site)), &[]);
        let through_constructions = match tree.kind(site).clone() {
            Js::ImportExpression { .. } | Js::CallExpression { .. } => return vec![site],
            Js::MemberExpression { .. } => !key_is(tree, site, &names(&["eval"]), &no_is_stricter()),
            Js::Identifier { name, .. } => name != "eval",
            Js::VariableDeclarator { .. } | Js::AssignmentExpression { .. } => {
                if self.destructuring_reads_a_reflective_intrinsic_imprecisely(tree, site) {
                    return vec![site];
                }
                let mut flows: Vec<Flow> = Vec::new();
                for (name, follows_construction) in self.destructured_reflective_names(tree, site) {
                    let Some(binding) = self.destructured_binding(tree, site, &name) else { return vec![site] };
                    let reads = self.model.borrow().reads_of(binding);
                    flows.push(self.flow(tree, reads, follows_construction, notes, false));
                }
                return flows.into_iter().flat_map(|flow| flow.invocations.into_iter().chain(flow.escapes)).collect();
            }
            _ => return vec![site],
        };
        let flow = self.flow(tree, vec![site], through_constructions, notes, false);
        flow.invocations.into_iter().chain(flow.escapes).collect()
    }

    /// `_destructured_reflective_names`.
    fn destructured_reflective_names(&self, tree: &JsTree, site: NodeId) -> Vec<(String, bool)> {
        match self.global_pattern_exposure(tree, site) {
            None => Vec::new(),
            Some(exposure) => exposure.named.into_iter().map(|name| {
                let builds = name != "eval";
                (name, builds)
            }).collect(),
        }
    }

    /// `_destructuring_reads_a_reflective_intrinsic_imprecisely`.
    fn destructuring_reads_a_reflective_intrinsic_imprecisely(&self, tree: &JsTree, site: NodeId) -> bool {
        match self.global_pattern_exposure(tree, site) {
            None => false,
            Some(exposure) => exposure.dynamic_key || exposure.rest,
        }
    }

    /// `_global_pattern_exposure`.
    fn global_pattern_exposure(&self, tree: &JsTree, site: NodeId) -> Option<PatternExposure> {
        let (pattern, source) = match tree.kind(site) {
            Js::VariableDeclarator { id, init, .. } => (*id, *init),
            Js::AssignmentExpression { left, right, .. } => (*left, *right),
            _ => return None,
        };
        let pattern = pattern?;
        if !matches!(tree.kind(pattern), Js::ObjectPattern { .. }) || !self.may_be_global_object(tree, source) {
            return None;
        }
        Some(pattern_reflective_exposure(tree, pattern))
    }

    /// `_destructured_binding`.
    fn destructured_binding(&self, tree: &JsTree, site: NodeId, name: &str) -> Option<BindingId> {
        let (pattern, declares) = match tree.kind(site) {
            Js::VariableDeclarator { id, .. } => (*id, true),
            Js::AssignmentExpression { left, .. } => (*left, false),
            _ => return None,
        };
        let model = self.model.borrow();
        for prop in pattern_properties(tree, pattern) {
            let Js::Property { value: Some(value), .. } = tree.kind(prop) else { continue };
            if let Js::Identifier { name: spelled, .. } = tree.kind(*value) {
                if spelled == name {
                    return if declares { model.declarator_store_binding(tree, *value) } else { model.resolve(tree, *value) };
                }
            }
        }
        None
    }
}

/// `_pattern_properties`.
fn pattern_properties(tree: &JsTree, pattern: Option<NodeId>) -> Vec<NodeId> {
    let Some(pattern) = pattern else { return Vec::new() };
    let Js::ObjectPattern { properties, .. } = tree.kind(pattern) else { return Vec::new() };
    properties.iter().copied().filter(|prop| matches!(tree.kind(*prop), Js::Property { .. })).collect()
}

/// `_standing`.
fn standing_of(tree: &mut JsTree, models: &mut ModelCache) -> Result<Standing<JsModel>> {
    models.standing(tree, READS, READS)
}

/// `build_tampering_state`: the sites of the program of the cache `models` kept across edits,
/// none found yet, standing at the reports of the models the cache serves.
pub fn build_tampering_state(tree: &mut JsTree, models: &mut ModelCache) -> Result<TamperingState> {
    let due: IndexSet<NodeId> = models.model_without_the_scan(tree)?.borrow().pieces.keys().copied().collect();
    let standing = standing_of(tree, models)?;
    Ok(TamperingState::new(due, Some(standing)))
}

/// `update_tampering`: make the state the sites of its program as it now stands. Where what
/// changed in any of the states is not known, the sites are found from scratch: the state is
/// replaced in place by a new one.
pub fn update_tampering(tree: &mut JsTree, state: &Rc<RefCell<TamperingState>>, changes: ChangeSet<'_, ModelCache>) -> Result<()> {
    let models = changes.models;
    let now = standing_of(tree, models)?;
    let changed = match &state.borrow().standing {
        None => None,
        Some(standing) => Some(standing.until(&now)?),
    };
    let changed = match changed {
        Some(changed) if changed.knows(READS)? => changed,
        _ => {
            let fresh = build_tampering_state(tree, models)?;
            *state.borrow_mut() = fresh;
            return Ok(());
        }
    };
    let model = models.model_without_the_scan(tree)?;
    let owners = {
        let model = model.borrow();
        let held = state.borrow();
        let index = held.index.borrow();
        let mut owners: Vec<Owner> = reached(&index, tree, &model, &changed, reads::KindSet::EMPTY)?.into_iter().collect();
        owners.sort_by_key(|(holder, node)| (holder.value(), *node));
        owners
    };
    let mut held = state.borrow_mut();
    for (holder, node) in owners {
        match holder {
            Holder::Part => held.forget_part(node),
            Holder::Places => held.forget_places(node),
            _ => held.forget_place((holder, node)),
        }
    }
    let report = changed.known::<ModelChange<JsModel>>()?;
    for unit in &report.dropped_units {
        held.forget_part(*unit);
        held.due.shift_remove(unit);
    }
    {
        let model = model.borrow();
        for unit in &report.new_units {
            if model.pieces.contains_key(unit) {
                held.due.insert(*unit);
            }
        }
    }
    held.standing = Some(now);
    held.updated();
    Ok(())
}

/// `tampering_states_agree`: the reuse check of the reference needs the cache that built the
/// fresh state (a weak reference the port does not keep); compared here is what needs no model:
/// the units due and the gathered counts against the parts and places kept.
pub fn tampering_states_agree(kept: &TamperingState, fresh: &TamperingState) -> bool {
    let units: IndexSet<NodeId> = fresh.due.clone();
    let held: IndexSet<NodeId> = kept.parts.nodes().into_iter().collect();
    let due_expected: IndexSet<NodeId> = units.iter().copied().filter(|unit| !held.contains(unit)).collect();
    if kept.due.len() != due_expected.len() || !kept.due.iter().all(|unit| due_expected.contains(unit)) {
        return false;
    }
    held.iter().all(|unit| units.contains(unit))
}

#[cfg(test)]
mod tests;
