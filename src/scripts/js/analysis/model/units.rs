//! The private helper classes of `refinery.lib.scripts.js.analysis.model` that the model keeps
//! across updates (lines 2290-3545): `_Units`, `_Placement`, the reference groups, `_Index`,
//! `_Written`, the holder layer, the parts of the units, `_KeptParts`, `_UpdateState`.
//!
//! Python's dicts iterate in insertion order and some of these are iterated, so maps and sets
//! that are iterated are `IndexMap`/`IndexSet`. A `frozenset` that callers only test is a
//! `HashSet`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use indexmap::{IndexMap, IndexSet};

use super::binding::{Arena, BindingId, CopyId, ScopeId};
use super::facts::{GlobalInstalls, ANY_INSTALL};
use super::free_b::TextSites;
use super::free_b::TextSite;
use crate::scripts::base::units::covering_unit;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{ProgramFact, Published};
use crate::scripts::js::analysis::pieces::{Piece, Uses};
use crate::scripts::js::analysis::units::{stands_at_the_top, MODEL_UNITS};
use crate::scripts::js::keys::{KeyAssumptions, Names};
use crate::scripts::js::model::{strip_parens, Js, JsTree};

/// `_Unresolved`: how a lookup among the declared bindings ended where it found none.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Unresolved {
    Free,
    Dynamic,
}

/// What `SemanticModel._found` maps an identifier to: `Binding | _Unresolved`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Found {
    Binding(BindingId),
    Unresolved(Unresolved),
}

/// `_UseList`: the list of a binding a use of it lands in.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum UseList {
    Reads,
    Writes,
    DynamicRefs,
    IndefiniteWrites,
}

impl UseList {
    pub const ALL: [UseList; 4] = [UseList::Reads, UseList::Writes, UseList::DynamicRefs, UseList::IndefiniteWrites];

    pub fn value(self) -> &'static str {
        match self {
            UseList::Reads => "reads",
            UseList::Writes => "writes",
            UseList::DynamicRefs => "dynamic_refs",
            UseList::IndefiniteWrites => "indefinite_writes",
        }
    }
}

/// One entry of `_UnitUses`: the flat tuple of the reference (`captures, index, list, node,
/// index, list, node, ...`) as a struct. `_uses_of` is `uses`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Listed {
    /// Whether a reference of the unit reaches the binding from another closure home.
    pub captures: bool,
    /// Every use: its index among the items of the list the group reads, its list, its node.
    pub uses: Vec<(usize, UseList, NodeId)>,
}

/// `_UnitUses`: what one unit records against each binding.
pub type UnitUses = IndexMap<BindingId, Listed>;

/// `_frozen`.
pub fn frozen<T: Hash + Eq + Clone>(items: &[T]) -> HashSet<T> {
    items.iter().cloned().collect()
}

/// `_Units`: for every key, the units filed under it. The reference keeps one unit, a tuple or a
/// set; a `Vec` in insertion order stands for all three (where the reference holds a set, its
/// order is that of memory addresses, and every caller sorts or counts).
#[derive(Clone, Debug)]
pub struct Units<K: Hash + Eq> {
    of: IndexMap<K, Vec<NodeId>>,
}

impl<K: Hash + Eq> Default for Units<K> {
    fn default() -> Self {
        Units { of: IndexMap::new() }
    }
}

impl<K: Hash + Eq + Clone> Units<K> {
    pub fn new() -> Self {
        Self::default()
    }

    /// `add`.
    pub fn add(&mut self, key: K, unit: NodeId) {
        let held = self.of.entry(key).or_default();
        if !held.contains(&unit) {
            held.push(unit);
        }
    }

    /// `discard`.
    pub fn discard(&mut self, key: &K, unit: NodeId) {
        if let Some(held) = self.of.get_mut(key) {
            held.retain(|u| *u != unit);
            if held.is_empty() {
                self.of.shift_remove(key);
            }
        }
    }

    /// `get`.
    pub fn get(&self, key: &K) -> &[NodeId] {
        self.of.get(key).map(Vec::as_slice).unwrap_or(&[])
    }

    /// `__contains__`.
    pub fn contains(&self, key: &K) -> bool {
        self.of.contains_key(key)
    }

    /// `__iter__`.
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.of.keys()
    }

    /// `__len__`.
    pub fn len(&self) -> usize {
        self.of.len()
    }

    pub fn is_empty(&self) -> bool {
        self.of.is_empty()
    }
}

/// An item of one list of a piece, as `_Placement` reads it: a node, the region where the code
/// of a nested unit lies (named by that unit, `Region.unit`), or a copy Annex B makes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum PartItem {
    Node(NodeId),
    Region(NodeId),
    Copy(CopyId),
}

/// A place: a tuple of indices that orders as the code does.
pub type Place = Vec<usize>;

/// `_Placement` (and `_ArgumentsPlacement` where `arguments` is set): where the units of a model
/// stand in its program. It borrows what the reference reads off the model (`_top_index`,
/// `_pieces`) and keeps its memos behind `RefCell`s, so `place` takes `&self`.
pub struct Placement<'m> {
    pub tree: &'m JsTree,
    pub top_index: &'m HashMap<NodeId, usize>,
    pub pieces: &'m IndexMap<NodeId, Piece>,
    pub part: fn(&Piece) -> Vec<PartItem>,
    /// `_ArgumentsPlacement`: an element access is placed at the name `arguments` it is made
    /// through.
    pub arguments: bool,
    order: RefCell<HashMap<NodeId, Place>>,
    regions: RefCell<HashMap<NodeId, HashMap<NodeId, usize>>>,
    items: RefCell<HashMap<NodeId, HashMap<PartItem, usize>>>,
}

impl<'m> Placement<'m> {
    pub fn new(
        tree: &'m JsTree,
        top_index: &'m HashMap<NodeId, usize>,
        pieces: &'m IndexMap<NodeId, Piece>,
        part: fn(&Piece) -> Vec<PartItem>,
        arguments: bool,
    ) -> Placement<'m> {
        Placement {
            tree,
            top_index,
            pieces,
            part,
            arguments,
            order: RefCell::new(HashMap::new()),
            regions: RefCell::new(HashMap::new()),
            items: RefCell::new(HashMap::new()),
        }
    }

    /// `__call__`: the place of a unit.
    pub fn place(&self, unit: NodeId) -> Place {
        if let Some(known) = self.order.borrow().get(&unit) {
            return known.clone();
        }
        let known = if stands_at_the_top(self.tree, unit) {
            vec![self.top_index[&unit]]
        } else {
            let holder = covering_unit(self.tree, &MODEL_UNITS, unit, None);
            let index = {
                let mut regions = self.regions.borrow_mut();
                let places = regions.entry(holder).or_insert_with(|| {
                    (self.part)(&self.pieces[&holder])
                        .into_iter()
                        .enumerate()
                        .filter_map(|(index, item)| match item {
                            PartItem::Region(u) => Some((u, index)),
                            _ => None,
                        })
                        .collect()
                });
                places[&unit]
            };
            let mut place = self.place(holder);
            place.push(index);
            place
        };
        self.order.borrow_mut().insert(unit, known.clone());
        known
    }

    /// `of_item`: the place of an item of the list of the unit covering it.
    pub fn of_item(&self, node: NodeId) -> Place {
        let mut node = node;
        if self.arguments {
            if let Js::MemberExpression { object, .. } = self.tree.kind(node) {
                node = strip_parens(self.tree, *object).expect("an access on `arguments` has an object");
            }
        }
        let unit = if stands_at_the_top(self.tree, node) { node } else { covering_unit(self.tree, &MODEL_UNITS, node, None) };
        let index = {
            let mut items = self.items.borrow_mut();
            let indices = items.entry(unit).or_insert_with(|| {
                (self.part)(&self.pieces[&unit]).into_iter().enumerate().map(|(index, item)| (item, index)).collect()
            });
            indices[&PartItem::Node(node)]
        };
        let mut place = self.place(unit);
        place.push(index);
        place
    }
}

/// `_as_uses`.
pub fn as_uses(tree: &JsTree, placed: impl IntoIterator<Item = (UseList, NodeId)>) -> Uses {
    let mut uses = Uses::default();
    for (kind, node) in placed {
        match kind {
            UseList::Reads => uses.reads.push(node),
            UseList::Writes => uses.writes.push(node),
            UseList::DynamicRefs => {
                if matches!(tree.kind(node), Js::Identifier { .. }) {
                    uses.dynamic_refs.push(node)
                }
            }
            UseList::IndefiniteWrites => uses.indefinite_writes.push(node),
        }
    }
    uses
}

/// `_placed_into`: the items of `kept` but those `leaving`, with the items of `placed` put where
/// their places fall (by `bisect_left` from the last insertion on).
pub fn placed_into<T: Clone + Hash + Eq>(kept: &[T], leaving: &HashSet<T>, placed: Vec<(Place, T)>, place_of: &dyn Fn(&T) -> Place) -> Vec<T> {
    let mut items: Vec<T> = kept.iter().filter(|i| !leaving.contains(*i)).cloned().collect();
    let mut at = 0;
    for (place, item) in placed {
        let (mut lo, mut hi) = (at, items.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            if place_of(&items[mid]) < place {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        at = lo;
        items.insert(at, item);
        at += 1;
    }
    items
}

fn uses_list(uses: &Uses, kind: UseList) -> &Vec<NodeId> {
    match kind {
        UseList::Reads => &uses.reads,
        UseList::Writes => &uses.writes,
        UseList::DynamicRefs => &uses.dynamic_refs,
        UseList::IndefiniteWrites => &uses.indefinite_writes,
    }
}

/// `_placed_among`.
pub fn placed_among(kept: &Uses, leaving: &HashSet<NodeId>, placed: &[(Place, UseList, NodeId)], placement: &Placement) -> Uses {
    let tree = placement.tree;
    let mut out = Uses::default();
    for kind in UseList::ALL {
        let items: Vec<(Place, NodeId)> = placed
            .iter()
            .filter(|(_, listed, node)| *listed == kind && (kind != UseList::DynamicRefs || matches!(tree.kind(*node), Js::Identifier { .. })))
            .map(|(place, _, node)| (place.clone(), *node))
            .collect();
        let merged = placed_into(uses_list(kept, kind), leaving, items, &|n: &NodeId| placement.of_item(*n));
        match kind {
            UseList::Reads => out.reads = merged,
            UseList::Writes => out.writes = merged,
            UseList::DynamicRefs => out.dynamic_refs = merged,
            UseList::IndefiniteWrites => out.indefinite_writes = merged,
        }
    }
    out
}

/// `_ReferenceGroup`: one group of the references a model records against bindings, per unit.
#[derive(Clone, Debug, Default)]
pub struct ReferenceGroup {
    pub of: IndexMap<NodeId, UnitUses>,
    pub users: Units<BindingId>,
    pub captures: IndexMap<BindingId, usize>,
    pub merged: IndexMap<BindingId, Uses>,
    pub moving: IndexMap<BindingId, IndexMap<NodeId, Option<Listed>>>,
}

impl ReferenceGroup {
    /// `forget`.
    pub fn forget(&mut self, unit: NodeId) {
        self.record(unit, IndexMap::new());
    }

    /// `record`.
    pub fn record(&mut self, unit: NodeId, uses: UnitUses) {
        let before = self.of.shift_remove(&unit).unwrap_or_default();
        for (binding, listed) in &before {
            self.users.discard(binding, unit);
            if listed.captures {
                let count = self.captures[binding] - 1;
                if count > 0 {
                    self.captures.insert(*binding, count);
                } else {
                    self.captures.shift_remove(binding);
                }
            }
            if uses.get(binding) != Some(listed) {
                self.moving.entry(*binding).or_default().entry(unit).or_insert_with(|| Some(listed.clone()));
            }
        }
        if uses.is_empty() {
            return;
        }
        for (binding, listed) in &uses {
            self.users.add(*binding, unit);
            if listed.captures {
                *self.captures.entry(*binding).or_insert(0) += 1;
            }
            if !before.contains_key(binding) {
                self.moving.entry(*binding).or_default().entry(unit).or_insert(None);
            }
        }
        self.of.insert(unit, uses);
    }

    /// `touch`.
    pub fn touch(&mut self, unit: NodeId) {
        let Some(uses) = self.of.get(&unit) else { return };
        for (binding, listed) in uses {
            if self.users.get(binding).len() > 1 {
                self.moving.entry(*binding).or_default().entry(unit).or_insert_with(|| Some(listed.clone()));
            }
        }
    }

    /// `uses_of`.
    pub fn uses_of(&self, tree: &JsTree, binding: BindingId) -> Option<Uses> {
        let users = self.users.get(&binding);
        if users.is_empty() {
            return None;
        }
        if users.len() > 1 {
            return Some(self.merged[&binding].clone());
        }
        let listed = &self.of[&users[0]][&binding];
        Some(as_uses(tree, listed.uses.iter().map(|(_, kind, node)| (*kind, *node))))
    }

    /// `has`.
    pub fn has(&self, binding: BindingId) -> bool {
        self.users.contains(&binding)
    }

    /// `captured`.
    pub fn captured(&self, binding: BindingId) -> bool {
        self.captures.contains_key(&binding)
    }

    /// `merge`.
    pub fn merge(&mut self, placement: &Placement, hold: &mut dyn FnMut(BindingId)) -> IndexMap<BindingId, IndexMap<NodeId, Option<Listed>>> {
        let moving = std::mem::take(&mut self.moving);
        for (binding, units) in &moving {
            hold(*binding);
            let users = self.users.get(binding).to_vec();
            if users.len() < 2 {
                self.merged.shift_remove(binding);
                continue;
            }
            let kept = self.merged.get(binding).cloned();
            let moved: Vec<NodeId> = if kept.is_none() { users } else { units.keys().copied().collect() };
            let mut placed: Vec<(Place, UseList, NodeId)> = Vec::new();
            for unit in moved {
                let Some(listed) = self.of.get(&unit).and_then(|u| u.get(binding)) else { continue };
                let base = placement.place(unit);
                for (index, kind, node) in &listed.uses {
                    let mut place = base.clone();
                    place.push(*index);
                    placed.push((place, *kind, *node));
                }
            }
            placed.sort_by(|a, b| a.0.cmp(&b.0));
            let Some(kept) = kept else {
                let uses = as_uses(placement.tree, placed.into_iter().map(|(_, kind, node)| (kind, node)));
                self.merged.insert(*binding, uses);
                continue;
            };
            let leaving: HashSet<NodeId> = units.values().flatten().flat_map(|l| l.uses.iter().map(|(_, _, n)| *n)).collect();
            let uses = placed_among(&kept, &leaving, &placed, placement);
            self.merged.insert(*binding, uses);
        }
        moving
    }
}

/// `_HandedReferences`: the references recorded against the bindings of the script through the
/// global object, judged again as a whole at every update.
#[derive(Clone, Debug, Default)]
pub struct HandedReferences {
    pub script: Option<ScopeId>,
    pub observed: Vec<NodeId>,
    pub seeing: Vec<NodeId>,
    pub carried: IndexSet<BindingId>,
    pub spelled: IndexMap<BindingId, Vec<NodeId>>,
    observed_captures: bool,
    seeing_captures: bool,
    spelled_captures: IndexSet<BindingId>,
}

impl HandedReferences {
    /// `judged`: make what an update judged the references of the group, and answer the bindings
    /// whose references, captures or reach changed.
    #[allow(clippy::too_many_arguments)]
    pub fn judged(
        &mut self,
        arena: &Arena,
        script: ScopeId,
        observed: Vec<NodeId>,
        seeing: Vec<NodeId>,
        carried: IndexSet<BindingId>,
        spelled: IndexMap<BindingId, Vec<NodeId>>,
        scope_of: &dyn Fn(NodeId) -> Option<ScopeId>,
    ) -> IndexSet<BindingId> {
        let home = arena.closure_home(script);
        let captures = |nodes: &[NodeId]| nodes.iter().any(|n| scope_of(*n).map_or(true, |s| arena.closure_home(s) != home));
        let observed_captures = captures(&observed);
        let seeing_captures = captures(&seeing);
        let spelled_captures: IndexSet<BindingId> = spelled.iter().filter(|(_, nodes)| captures(nodes)).map(|(b, _)| *b).collect();
        let mut changed: IndexSet<BindingId> = IndexSet::new();
        if observed != self.observed || observed_captures != self.observed_captures {
            changed.extend(arena[script].bindings.values().copied());
        }
        if seeing != self.seeing || seeing_captures != self.seeing_captures {
            changed.extend(self.carried.iter().copied());
            changed.extend(carried.iter().copied());
        } else {
            changed.extend(self.carried.symmetric_difference(&carried).copied());
        }
        let keys: IndexSet<BindingId> = self.spelled.keys().chain(spelled.keys()).copied().collect();
        for binding in keys {
            if self.spelled.get(&binding) != spelled.get(&binding) {
                changed.insert(binding);
            }
        }
        changed.extend(self.spelled_captures.symmetric_difference(&spelled_captures).copied());
        self.script = Some(script);
        self.observed = observed;
        self.seeing = seeing;
        self.carried = carried;
        self.spelled = spelled;
        self.observed_captures = observed_captures;
        self.seeing_captures = seeing_captures;
        self.spelled_captures = spelled_captures;
        changed
    }

    /// `uses_of`.
    pub fn uses_of(&self, arena: &Arena, binding: BindingId) -> Option<Uses> {
        if Some(arena[binding].scope) != self.script {
            return None;
        }
        let mut reads = self.observed.clone();
        if !self.seeing.is_empty() && self.carried.contains(&binding) {
            reads.extend(self.seeing.iter().copied());
        }
        if let Some(tests) = self.spelled.get(&binding) {
            reads.extend(tests.iter().copied());
        }
        if reads.is_empty() {
            return None;
        }
        Some(Uses { reads, writes: Vec::new(), dynamic_refs: Vec::new(), indefinite_writes: self.observed.clone() })
    }

    /// `has`.
    pub fn has(&self, arena: &Arena, binding: BindingId) -> bool {
        Some(arena[binding].scope) == self.script
            && (!self.observed.is_empty() || (!self.seeing.is_empty() && self.carried.contains(&binding)) || self.spelled.contains_key(&binding))
    }

    /// `captured`.
    pub fn captured(&self, arena: &Arena, binding: BindingId) -> bool {
        Some(arena[binding].scope) == self.script
            && ((!self.observed.is_empty() && self.observed_captures)
                || (!self.seeing.is_empty() && self.seeing_captures && self.carried.contains(&binding))
                || self.spelled_captures.contains(&binding))
    }

    /// `reaches`.
    pub fn reaches(&self, arena: &Arena, binding: BindingId) -> bool {
        !self.observed.is_empty() && Some(arena[binding].scope) == self.script
    }

    /// `holding`.
    pub fn holding(&self, arena: &Arena) -> Vec<BindingId> {
        let Some(script) = self.script else { return Vec::new() };
        if !self.observed.is_empty() {
            return arena[script].bindings.values().copied().collect();
        }
        let mut out: Vec<BindingId> = if self.seeing.is_empty() { Vec::new() } else { self.carried.iter().copied().collect() };
        out.extend(self.spelled.keys().copied());
        out
    }
}

/// `_CopyReads`: the reads the copies Annex B makes take of block bindings.
#[derive(Clone, Debug, Default)]
pub struct CopyReads {
    pub merged: IndexMap<BindingId, Uses>,
    pub captures: HashSet<BindingId>,
}

impl CopyReads {
    /// `uses_of`.
    pub fn uses_of(&self, binding: BindingId) -> Option<Uses> {
        self.merged.get(&binding).cloned()
    }

    /// `has`.
    pub fn has(&self, binding: BindingId) -> bool {
        self.merged.contains_key(&binding)
    }

    /// `captured`.
    pub fn captured(&self, binding: BindingId) -> bool {
        self.captures.contains(&binding)
    }

    /// `holding`.
    pub fn holding(&self) -> Vec<BindingId> {
        self.merged.keys().copied().collect()
    }

    /// `give`: whether that changed the references.
    pub fn give(&mut self, binding: BindingId, reads: Vec<NodeId>, captured: bool) -> bool {
        let before = self.merged.get(&binding).cloned();
        let was = self.captures.contains(&binding);
        let uses = if reads.is_empty() { None } else { Some(Uses { reads, ..Uses::default() }) };
        match &uses {
            None => {
                self.merged.shift_remove(&binding);
            }
            Some(u) => {
                self.merged.insert(binding, u.clone());
            }
        }
        if captured {
            self.captures.insert(binding);
        } else {
            self.captures.remove(&binding);
        }
        uses != before || captured != was
    }
}

/// `_Index`: for every key, the units whose part names it.
#[derive(Clone, Debug)]
pub struct UnitIndex<K: Hash + Eq> {
    pub of: IndexMap<NodeId, IndexSet<K>>,
    pub units: Units<K>,
}

impl<K: Hash + Eq> Default for UnitIndex<K> {
    fn default() -> Self {
        UnitIndex { of: IndexMap::new(), units: Units::default() }
    }
}

impl<K: Hash + Eq + Clone> UnitIndex<K> {
    /// `forget`.
    pub fn forget(&mut self, unit: NodeId) {
        let Some(keys) = self.of.shift_remove(&unit) else { return };
        for key in &keys {
            self.units.discard(key, unit);
        }
    }

    /// `record`.
    pub fn record(&mut self, unit: NodeId, keys: impl IntoIterator<Item = K>) {
        self.forget(unit);
        let named: IndexSet<K> = keys.into_iter().collect();
        if named.is_empty() {
            return;
        }
        for key in &named {
            self.units.add(key.clone(), unit);
        }
        self.of.insert(unit, named);
    }

    /// `naming`.
    pub fn naming<'k>(&self, keys: impl IntoIterator<Item = &'k K>) -> IndexSet<NodeId>
    where
        K: 'k,
    {
        let mut units = IndexSet::new();
        for key in keys {
            units.extend(self.units.get(key).iter().copied());
        }
        units
    }
}

/// `_Written`: the names the units write in one way that makes them globals.
#[derive(Clone, Debug, Default)]
pub struct Written {
    pub of: IndexMap<NodeId, IndexMap<String, usize>>,
    pub writers: IndexMap<String, IndexMap<NodeId, usize>>,
    pub first: IndexMap<String, (NodeId, usize)>,
    before: IndexMap<String, bool>,
}

impl Written {
    /// `forget`.
    pub fn forget(&mut self, unit: NodeId) {
        let Some(written) = self.of.shift_remove(&unit) else { return };
        for name in written.keys() {
            self.note(name);
            let writers = self.writers.get_mut(name).expect("a written name has writers");
            writers.shift_remove(&unit);
            if writers.is_empty() {
                self.writers.shift_remove(name);
            }
        }
    }

    /// `record`.
    pub fn record(&mut self, unit: NodeId, written: IndexMap<String, usize>) {
        self.forget(unit);
        if written.is_empty() {
            return;
        }
        for (name, index) in &written {
            self.note(name);
            self.writers.entry(name.clone()).or_default().insert(unit, *index);
        }
        self.of.insert(unit, written);
    }

    fn note(&mut self, name: &str) {
        if !self.before.contains_key(name) {
            let was = self.writers.contains_key(name);
            self.before.insert(name.to_string(), was);
        }
    }

    /// `settle`: the names flipped, and the other names whose first write moved.
    pub fn settle(&mut self, placement: &Placement, moved: impl IntoIterator<Item = NodeId>) -> (IndexSet<String>, IndexSet<String>) {
        let mut touched: IndexSet<String> = self.before.keys().cloned().collect();
        let placed: IndexSet<NodeId> = moved.into_iter().collect();
        for unit in &placed {
            if let Some(written) = self.of.get(unit) {
                touched.extend(written.keys().cloned());
            }
        }
        let flipped: IndexSet<String> =
            self.before.iter().filter(|(name, before)| **before != self.writers.contains_key(*name)).map(|(n, _)| n.clone()).collect();
        let mut moved_first = IndexSet::new();
        for name in touched {
            let Some(units) = self.writers.get(&name) else {
                self.first.shift_remove(&name);
                continue;
            };
            let first = units
                .iter()
                .map(|(u, i)| (*u, *i))
                .min_by_key(|(unit, index)| {
                    let mut key = placement.place(*unit);
                    key.push(*index);
                    key
                })
                .expect("a name with writers has a first one");
            if self.first.get(&name) != Some(&first) || placed.contains(&first.0) {
                self.first.insert(name.clone(), first);
                if !flipped.contains(&name) {
                    moved_first.insert(name);
                }
            }
        }
        self.before.clear();
        (flipped, moved_first)
    }
}

/// `_Holding`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Holding {
    Always,
}

/// `_Level`: how a holder of the global object may hold it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Level {
    Wide = 1,
    Held = 2,
}

/// `_HolderKey`: a name (`Binding`), the value a call of a name gives (`_Called`), or the value a
/// call of a function written in place gives (`_Returned`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum HolderKey {
    Binding(BindingId),
    Called(BindingId),
    Returned(NodeId),
}

/// `GlobalObjectHolders`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlobalObjectHolders {
    pub held: HashSet<BindingId>,
    pub wide: HashSet<HolderKey>,
}

/// `_HolderJudgment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderJudgment {
    pub level: Option<Level>,
    pub sources: Vec<HolderKey>,
    pub units: HashSet<NodeId>,
    pub bindings: HashSet<BindingId>,
}

/// `_HolderWatch`.
#[derive(Clone, Debug, Default)]
pub struct HolderWatch {
    pub of: HashMap<HolderKey, (HashSet<NodeId>, HashSet<BindingId>)>,
    pub by_unit: HashMap<NodeId, HashSet<HolderKey>>,
    pub by_binding: HashMap<BindingId, HashSet<HolderKey>>,
}

impl HolderWatch {
    /// `forget`.
    pub fn forget(&mut self, key: &HolderKey) {
        let Some((units, bindings)) = self.of.remove(key) else { return };
        for unit in units {
            if let Some(keys) = self.by_unit.get_mut(&unit) {
                keys.remove(key);
                if keys.is_empty() {
                    self.by_unit.remove(&unit);
                }
            }
        }
        for binding in bindings {
            if let Some(keys) = self.by_binding.get_mut(&binding) {
                keys.remove(key);
                if keys.is_empty() {
                    self.by_binding.remove(&binding);
                }
            }
        }
    }

    /// `record`.
    pub fn record(&mut self, key: HolderKey, units: HashSet<NodeId>, bindings: HashSet<BindingId>) {
        self.forget(&key);
        if units.is_empty() && bindings.is_empty() {
            return;
        }
        for unit in &units {
            self.by_unit.entry(*unit).or_default().insert(key);
        }
        for binding in &bindings {
            self.by_binding.entry(*binding).or_default().insert(key);
        }
        self.of.insert(key, (units, bindings));
    }

    /// `due`.
    pub fn due(&self, units: impl IntoIterator<Item = NodeId>, bindings: impl IntoIterator<Item = BindingId>) -> HashSet<HolderKey> {
        let mut keys = HashSet::new();
        for unit in units {
            if let Some(k) = self.by_unit.get(&unit) {
                keys.extend(k.iter().copied());
            }
        }
        for binding in bindings {
            if let Some(k) = self.by_binding.get(&binding) {
                keys.extend(k.iter().copied());
            }
        }
        keys
    }
}

/// `_names_only`.
pub fn names_only(key: &HolderKey) -> bool {
    matches!(key, HolderKey::Binding(_))
}

/// `_reclose`.
pub fn reclose(
    closure: &mut HashSet<HolderKey>,
    changed: impl IntoIterator<Item = HolderKey>,
    dependents: &HashMap<HolderKey, HashSet<HolderKey>>,
    results: &HashMap<HolderKey, (Option<Level>, Vec<HolderKey>)>,
    level: Level,
    admits: &dyn Fn(&HolderKey) -> bool,
) {
    let changed: HashSet<HolderKey> = changed.into_iter().collect();
    let mut down: HashSet<HolderKey> = changed.iter().filter(|k| closure.contains(*k)).copied().collect();
    let mut lost: Vec<HolderKey> = down.iter().copied().collect();
    while let Some(key) = lost.pop() {
        if let Some(deps) = dependents.get(&key) {
            for dependent in deps {
                if down.insert(*dependent) {
                    lost.push(*dependent);
                }
            }
        }
    }
    for key in &down {
        closure.remove(key);
    }
    let holds = |closure: &HashSet<HolderKey>, key: &HolderKey| -> bool {
        if !admits(key) {
            return false;
        }
        let Some((direct, sources)) = results.get(key) else { return false };
        direct.map_or(false, |d| d >= level) || sources.iter().any(|s| closure.contains(s))
    };
    let mut queued: HashSet<HolderKey> = down.union(&changed).filter(|k| holds(closure, k)).copied().collect();
    let mut pending: Vec<HolderKey> = queued.iter().copied().collect();
    while let Some(key) = pending.pop() {
        closure.insert(key);
        if let Some(deps) = dependents.get(&key) {
            for dependent in deps {
                if !queued.contains(dependent) && !closure.contains(dependent) && admits(dependent) {
                    queued.insert(*dependent);
                    pending.push(*dependent);
                }
            }
        }
    }
}

/// `_UnitLayers`: what the code of one unit gives the facts of the whole program besides the
/// references its identifiers make.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitLayers {
    pub reflective: Vec<(usize, NodeId)>,
    pub exports: HashSet<BindingId>,
    pub reenters: bool,
    pub deletes: Vec<(NodeId, Option<String>)>,
    pub holders: HashSet<BindingId>,
    pub held_names: HashSet<String>,
    pub held: HashSet<BindingId>,
    pub held_always: bool,
    pub asked: HashSet<HolderKey>,
    pub arguments: Vec<(usize, NodeId)>,
    pub text_sites: Vec<(usize, TextSite, Option<Vec<String>>)>,
}

/// `_NO_LAYERS`.
pub fn no_layers() -> UnitLayers {
    UnitLayers::default()
}

/// `_Fact`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Fact {
    WithStatement,
    ImportDeclaration,
    ImportsCode,
    DispatchSurface,
    SpellsCaller,
    ConstructorEscapes,
    ConstructsUnseen,
    NotAFunction,
    WritesATrustedRoot,
    Installs,
    InstallsUnbounded,
}

impl Fact {
    pub const ALL: [Fact; 11] = [
        Fact::WithStatement,
        Fact::ImportDeclaration,
        Fact::ImportsCode,
        Fact::DispatchSurface,
        Fact::SpellsCaller,
        Fact::ConstructorEscapes,
        Fact::ConstructsUnseen,
        Fact::NotAFunction,
        Fact::WritesATrustedRoot,
        Fact::Installs,
        Fact::InstallsUnbounded,
    ];

    pub fn value(self) -> &'static str {
        match self {
            Fact::WithStatement => "with_statement",
            Fact::ImportDeclaration => "import_declaration",
            Fact::ImportsCode => "imports_code",
            Fact::DispatchSurface => "dispatch_surface",
            Fact::SpellsCaller => "spells_caller",
            Fact::ConstructorEscapes => "constructor_escapes",
            Fact::ConstructsUnseen => "constructs_unseen",
            Fact::NotAFunction => "not_a_function",
            Fact::WritesATrustedRoot => "writes_a_trusted_root",
            Fact::Installs => "installs",
            Fact::InstallsUnbounded => "installs_unbounded",
        }
    }
}

/// `_UnitFacts`: what the code of one unit gives the facts of the program.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitFacts {
    pub facts: HashSet<Fact>,
    pub surfaces: Vec<(usize, NodeId)>,
    pub read_as_global_code: Vec<(usize, NodeId, String)>,
    pub opaque_writes: Vec<(usize, NodeId)>,
    pub code_loads: Vec<(usize, NodeId)>,
    pub host_names: HashSet<BindingId>,
    pub install_keys: HashSet<String>,
    pub install_assumed: Vec<(NodeId, Option<Names>)>,
    pub holders: Vec<NodeId>,
    pub global_keys: HashSet<String>,
}

/// `_NO_FACTS`.
pub fn no_facts() -> UnitFacts {
    UnitFacts::default()
}

/// `_HOST_PARTS`: `Published.DECLARED | Published.WRITES`.
pub fn host_parts() -> Published {
    Published::DECLARED | Published::WRITES
}

/// `_FactParts`: the parts the units give the facts of the program, kept across updates.
#[derive(Debug, Default)]
pub struct FactParts {
    pub of: IndexMap<NodeId, UnitFacts>,
    pub given: HashMap<Fact, usize>,
    pub keys: IndexMap<String, usize>,
    pub global_keys: IndexMap<String, usize>,
    pub assuming: IndexSet<NodeId>,
    pub untaken: IndexSet<NodeId>,
    /// The record that took the install assumptions last, by identity (`record is self.taker`).
    pub taker: Option<*const KeyAssumptions>,
    pub host_readers: UnitIndex<BindingId>,
    pub surfaces: Vec<NodeId>,
    pub read_as_global_code: Vec<(NodeId, String)>,
    pub opaque_writes: Vec<NodeId>,
    pub code_loads: Vec<NodeId>,
    pub holding: IndexMap<NodeId, Vec<NodeId>>,
    listing: HashSet<NodeId>,
    pub moving: IndexMap<NodeId, Option<UnitFacts>>,
}

fn count_down(counted: &mut IndexMap<String, usize>, key: &str) {
    match counted.get_mut(key) {
        Some(c) if *c > 1 => *c -= 1,
        _ => {
            counted.shift_remove(key);
        }
    }
}

impl FactParts {
    /// `forget`.
    pub fn forget(&mut self, unit: NodeId) {
        let Some(part) = self.of.shift_remove(&unit) else { return };
        for fact in &part.facts {
            *self.given.entry(*fact).or_insert(0) -= 1;
        }
        for key in &part.install_keys {
            count_down(&mut self.keys, key);
        }
        for key in &part.global_keys {
            count_down(&mut self.global_keys, key);
        }
        self.assuming.shift_remove(&unit);
        self.untaken.shift_remove(&unit);
        if self.listing.remove(&unit) {
            self.moving.entry(unit).or_insert(Some(part));
        }
        self.host_readers.forget(unit);
        self.holding.shift_remove(&unit);
    }

    /// `record`.
    pub fn record(&mut self, unit: NodeId, part: UnitFacts) {
        self.forget(unit);
        if part == no_facts() {
            return;
        }
        for fact in &part.facts {
            *self.given.entry(*fact).or_insert(0) += 1;
        }
        for key in &part.install_keys {
            *self.keys.entry(key.clone()).or_insert(0) += 1;
        }
        for key in &part.global_keys {
            *self.global_keys.entry(key.clone()).or_insert(0) += 1;
        }
        if !part.install_assumed.is_empty() {
            self.assuming.insert(unit);
            self.untaken.insert(unit);
        }
        if !part.surfaces.is_empty() || !part.opaque_writes.is_empty() || !part.code_loads.is_empty() {
            self.listing.insert(unit);
            self.moving.entry(unit).or_insert(None);
        }
        self.host_readers.record(unit, part.host_names.iter().copied());
        if !part.holders.is_empty() {
            self.holding.insert(unit, part.holders.clone());
        }
        self.of.insert(unit, part);
    }

    /// `touch`.
    pub fn touch(&mut self, unit: NodeId) {
        if self.listing.contains(&unit) {
            let part = self.of[&unit].clone();
            self.moving.entry(unit).or_insert(Some(part));
        }
    }

    /// `holds`.
    pub fn holds(&self, fact: Fact) -> bool {
        self.given.get(&fact).copied().unwrap_or(0) > 0
    }

    /// `installs`.
    pub fn installs(&self) -> GlobalInstalls {
        if self.holds(Fact::InstallsUnbounded) {
            return ANY_INSTALL;
        }
        GlobalInstalls { pristine: !self.holds(Fact::Installs), keys: Some(self.keys.keys().cloned().collect()) }
    }

    /// `take_install_assumptions`.
    pub fn take_install_assumptions(&mut self, record: &KeyAssumptions) {
        let units: Vec<NodeId> = if self.taker == Some(record as *const _) {
            self.untaken.iter().copied().collect()
        } else {
            self.assuming.iter().copied().collect()
        };
        for unit in units {
            record.take(self.of[&unit].install_assumed.iter().map(|(n, names)| (*n, names.as_ref())));
        }
        self.taker = Some(record as *const _);
        self.untaken.clear();
    }

    /// `install_assumptions_held`.
    pub fn install_assumptions_held(&self, record: &KeyAssumptions) -> bool {
        if self.taker != Some(record as *const _) {
            return true;
        }
        self.assuming.iter().filter(|u| !self.untaken.contains(*u)).all(|u| record.holds(self.of[u].install_assumed.iter().map(|(n, names)| (*n, names.as_ref()))))
    }

    /// `merge`.
    pub fn merge(&mut self, placement: &Placement) {
        if self.moving.is_empty() {
            return;
        }
        let moving = std::mem::take(&mut self.moving);
        let of = &self.of;
        fn merged<T: Clone + Hash + Eq>(
            kept: &[T],
            moving: &IndexMap<NodeId, Option<UnitFacts>>,
            of: &IndexMap<NodeId, UnitFacts>,
            items: &dyn Fn(&UnitFacts) -> Vec<(usize, T)>,
            placement: &Placement,
            place_of: &dyn Fn(&T) -> Place,
        ) -> Vec<T> {
            let leaving: HashSet<T> = moving.values().flatten().flat_map(|before| items(before).into_iter().map(|(_, item)| item)).collect();
            let mut placed: Vec<(Place, T)> = Vec::new();
            for unit in moving.keys() {
                let Some(part) = of.get(unit) else { continue };
                let base = placement.place(*unit);
                for (index, item) in items(part) {
                    let mut place = base.clone();
                    place.push(index);
                    placed.push((place, item));
                }
            }
            placed.sort_by(|a, b| a.0.cmp(&b.0));
            placed_into(kept, &leaving, placed, place_of)
        }
        let tree = placement.tree;
        self.surfaces = merged(&self.surfaces, &moving, of, &|p| p.surfaces.clone(), placement, &|n| placement.of_item(*n));
        self.read_as_global_code = merged(
            &self.read_as_global_code,
            &moving,
            of,
            &|p| p.read_as_global_code.iter().map(|(i, site, name)| (*i, (*site, name.clone()))).collect(),
            placement,
            &|read| placement.of_item(read.0),
        );
        self.opaque_writes = merged(&self.opaque_writes, &moving, of, &|p| p.opaque_writes.clone(), placement, &|n| placement.of_item(*n));
        self.code_loads = merged(&self.code_loads, &moving, of, &|p| p.code_loads.clone(), placement, &|load| {
            let callee = match tree.kind(*load) {
                Js::CallExpression { callee, .. } => strip_parens(tree, *callee),
                _ => None,
            };
            placement.of_item(callee.expect("a load of code has a callee"))
        });
    }
}

/// `_KeptParts`: what the units give the references and the facts of the whole program, kept
/// across updates.
#[derive(Debug, Default)]
pub struct KeptParts {
    pub identifier_refs: ReferenceGroup,
    pub member_refs: ReferenceGroup,
    pub arguments_refs: ReferenceGroup,
    pub free_writes: Written,
    pub created_globals: Written,
    pub creation_spellings: UnitIndex<String>,
    pub parts: IndexMap<NodeId, UnitLayers>,
    pub reflecting: IndexSet<NodeId>,
    pub eval_filed: IndexMap<NodeId, Vec<NodeId>>,
    pub unread_filed: IndexMap<NodeId, Vec<NodeId>>,
    pub filed_sites: IndexSet<NodeId>,
    pub unread_root: bool,
    pub exported: UnitIndex<BindingId>,
    pub reentering: IndexSet<NodeId>,
    pub deleting: IndexSet<NodeId>,
    pub deleted: HashSet<String>,
    pub holder_targets: UnitIndex<BindingId>,
    pub holder_names: UnitIndex<String>,
    pub holder_results: HashMap<HolderKey, (Option<Level>, Vec<HolderKey>)>,
    pub holder_dependents: HashMap<HolderKey, HashSet<HolderKey>>,
    pub holder_watch: HolderWatch,
    pub holder_asked: UnitIndex<HolderKey>,
    pub holders: GlobalObjectHolders,
    pub member_names: UnitIndex<String>,
    pub hand_over_held: UnitIndex<BindingId>,
    pub held_always: IndexSet<NodeId>,
    pub storing: IndexSet<NodeId>,
    pub copying: IndexSet<NodeId>,
    pub copies: Vec<CopyId>,
    pub arguments_units: IndexSet<NodeId>,
    pub texting: IndexSet<NodeId>,
    pub text_sites: TextSites,
    pub arguments_users: UnitIndex<NodeId>,
    pub receivers: IndexMap<NodeId, (Option<BindingId>, Option<Vec<Option<BindingId>>>)>,
    pub owning: IndexMap<BindingId, IndexSet<NodeId>>,
    pub facts: FactParts,
    pub handed: HandedReferences,
    pub copied: CopyReads,
}

/// `_UpdateState`: what one update of a semantic model found changed.
#[derive(Debug)]
pub struct UpdateState {
    pub gone: Vec<NodeId>,
    pub pieces_gone: Vec<Piece>,
    pub built: Vec<NodeId>,
    pub reordered: Vec<NodeId>,
    pub due: IndexSet<NodeId>,
    pub dropped: Vec<NodeId>,
    pub since: Option<u64>,
    pub touched: IndexSet<BindingId>,
    pub resolved_again: HashSet<NodeId>,
    pub refiled: IndexSet<ProgramFact>,
    pub moved: IndexMap<BindingId, IndexSet<NodeId>>,
    pub rejudged: IndexSet<BindingId>,
    pub root_names: HashSet<String>,
    pub named_again: IndexSet<NodeId>,
    pub holders_due: HashSet<HolderKey>,
    pub holders_unasked: HashSet<HolderKey>,
    pub holders_flipped: HashSet<HolderKey>,
    pub deletes_changed: bool,
    pub published: usize,
    pub stage: i64,
    pub declared_noted: bool,
}

impl Default for UpdateState {
    fn default() -> Self {
        UpdateState {
            gone: Vec::new(),
            pieces_gone: Vec::new(),
            built: Vec::new(),
            reordered: Vec::new(),
            due: IndexSet::new(),
            dropped: Vec::new(),
            since: None,
            touched: IndexSet::new(),
            resolved_again: HashSet::new(),
            refiled: IndexSet::new(),
            moved: IndexMap::new(),
            rejudged: IndexSet::new(),
            root_names: HashSet::new(),
            named_again: IndexSet::new(),
            holders_due: HashSet::new(),
            holders_unasked: HashSet::new(),
            holders_flipped: HashSet::new(),
            deletes_changed: false,
            published: 0,
            stage: -1,
            declared_noted: false,
        }
    }
}

impl UpdateState {
    /// `note_moved`.
    pub fn note_moved<'a>(&mut self, moving: impl IntoIterator<Item = (&'a BindingId, &'a IndexMap<NodeId, Option<Listed>>)>) {
        if self.since.is_none() {
            return;
        }
        for (binding, units) in moving {
            self.moved.entry(*binding).or_default().extend(units.keys().copied());
        }
    }
}

/// `_UpdateSettled`.
#[derive(Clone, Debug, Default)]
pub struct UpdateSettled {
    pub relooked: HashSet<NodeId>,
    pub refiled: HashSet<ProgramFact>,
    pub moved: IndexMap<BindingId, HashSet<NodeId>>,
    pub rejudged: HashSet<BindingId>,
}

/// `_HandOver`: what a site where the global object may be handed on does with it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HandOver {
    pub observed: Option<NodeId>,
    pub listing: Option<(NodeId, NodeId, String)>,
    pub seen: Option<NodeId>,
    pub spelled: Option<(BindingId, NodeId)>,
}
