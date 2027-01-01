//! A port of `refinery.lib.scripts.js.analysis.writescan`: the write scan of a JavaScript program
//! kept across edits (the part of every unit with the notes of what it read outside the unit, and
//! the counts the served scan is composed from).
//!
//! Port notes: the state holds the records it is bound to as a `BindingRecords` handle (the
//! reference holds their `RecordState`); the model is passed to every function, as in
//! `records.rs`. `update_scan` returns the errors of the reports.

use std::cell::RefCell;
use std::collections::HashSet;
use std::hash::Hash;
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::error::Result;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{AnyReport, ModelChange, ReportChain, ReportKind, ScanChange, Standing};
use crate::scripts::js::analysis::intrinsics::{
    record_assumptions, written_part, IntrinsicAliases, IntrinsicWrites, KeySet, StoredKeys, WrittenPart, ANY_OWNER, INDEXED_KINDS,
    KEYED_WRITE_ROOTS, STORED_ROOTS,
};
use crate::scripts::js::analysis::model::{BindingId, JsModel, SemanticModel};
use crate::scripts::js::analysis::reach::{reached, Key, NoteIndex};
use crate::scripts::js::analysis::reads::{notes_equal, new_notes, settle_every_standing};
use crate::scripts::js::analysis::records::{bound_at_the_top, every_binding, model_change_report, BindingRecords};
use crate::scripts::js::keys::{KeySpelling, Names};
use crate::scripts::js::model::JsTree;

/// `_READS`.
const READS: &[ReportKind] = &[ReportKind::ModelChange, ReportKind::RecordChange];

/// `collections.Counter`: counts that drop an item at zero.
pub type Counter<K> = IndexMap<K, i64>;

/// `counted`: count `item` once more or once less; whether the count left or reached zero.
pub fn counted<K: Hash + Eq + Clone>(counts: &mut Counter<K>, item: &K, sign: i64) -> bool {
    let value = counts.get(item).copied().unwrap_or(0) + sign;
    if value != 0 {
        counts.insert(item.clone(), value);
    } else {
        counts.shift_remove(item);
    }
    value == 0 || value == sign
}

fn move_count(counts: &mut Counter<String>, item: &str, sign: i64, touched: &mut HashSet<String>) {
    if counted(counts, &item.to_string(), sign) {
        touched.insert(item.to_string());
    }
}

/// `_KeyCounts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyCounts<K: Hash + Eq + Clone> {
    pub held: IndexMap<String, Counter<K>>,
    pub unbounded: Counter<String>,
}

impl<K: Hash + Eq + Clone> Default for KeyCounts<K> {
    fn default() -> Self {
        KeyCounts { held: IndexMap::new(), unbounded: IndexMap::new() }
    }
}

impl<K: Hash + Eq + Clone> KeyCounts<K> {
    /// `add`.
    pub fn add(&mut self, keys: &IndexMap<String, KeySet<K>>, sign: i64, touched: &mut HashSet<String>) {
        for (name, written) in keys {
            let Some(written) = written else {
                move_count(&mut self.unbounded, name, sign, touched);
                continue;
            };
            let counts = self.held.entry(name.clone()).or_default();
            for key in written {
                if counted(counts, key, sign) {
                    touched.insert(name.clone());
                }
            }
            if counts.is_empty() {
                self.held.shift_remove(name);
            }
        }
    }

    /// `composed`.
    pub fn composed<'a>(&self, unbounded: impl IntoIterator<Item = &'a String>) -> IndexMap<String, KeySet<K>> {
        let mut out: IndexMap<String, KeySet<K>> =
            self.held.iter().map(|(name, counts)| (name.clone(), Some(counts.keys().cloned().collect()))).collect();
        for name in self.unbounded.keys() {
            out.insert(name.clone(), None);
        }
        for name in unbounded {
            out.insert(name.clone(), None);
        }
        out
    }
}

/// `_Counts`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub bound: Counter<String>,
    pub top: Counter<String>,
    pub written: Counter<String>,
    pub keys: KeyCounts<String>,
    pub stored: KeyCounts<KeySpelling>,
    pub ownerless: Counter<String>,
    pub placed: Counter<String>,
    pub unfollowed: i64,
}

impl Counts {
    /// `add`.
    pub fn add(&mut self, part: &WrittenPart, sign: i64, touched: &mut HashSet<String>) {
        for name in &part.names {
            move_count(&mut self.written, name, sign, touched);
        }
        for name in &part.placed {
            move_count(&mut self.placed, name, sign, touched);
        }
        self.keys.add(&part.keys, sign, touched);
        let mut stored: HashSet<String> = HashSet::new();
        self.stored.add(&part.stored, sign, &mut stored);
        if stored.contains(ANY_OWNER) {
            touched.extend(STORED_ROOTS.iter().cloned());
        } else {
            touched.extend(stored);
        }
        let mut crossed: HashSet<String> = HashSet::new();
        for key in &part.ownerless {
            move_count(&mut self.ownerless, key, sign, &mut crossed);
        }
        if !crossed.is_empty() {
            touched.extend(KEYED_WRITE_ROOTS.iter().cloned());
        }
        if !part.followable {
            self.unfollowed += sign;
        }
    }

    /// `bind`.
    pub fn bind(&mut self, model: &SemanticModel, binding: BindingId, sign: i64, touched: &mut HashSet<String>) {
        let name = model.arena[binding].name.clone();
        move_count(&mut self.bound, &name, sign, touched);
        if bound_at_the_top(model, binding) {
            move_count(&mut self.top, &name, sign, touched);
        }
    }

    /// `names`.
    pub fn names(&self) -> Names {
        self.bound.keys().chain(self.written.keys()).cloned().collect()
    }
}

/// `_Composed`: what the counts of a scan come to.
#[derive(Clone, Debug, Default)]
pub struct Composed {
    pub names: Names,
    pub keys: IndexMap<String, KeySet<String>>,
    pub followable: bool,
    pub ownerless: Names,
    pub stored: IndexMap<String, StoredKeys>,
    pub placed: Names,
}

/// `ScanState`: the write scan kept for the records it is bound to.
pub struct ScanState {
    pub records: BindingRecords,
    pub standing: Standing<JsModel>,
    pub parts: IndexMap<NodeId, WrittenPart>,
    pub index: NoteIndex,
    pub counts: Counts,
    pub composed: Composed,
    pub change: Rc<ScanChange>,
    pub recorded: bool,
}

fn composed(counts: &Counts) -> Composed {
    let bound_keyed: Vec<String> = counts.bound.keys().filter(|n| KEYED_WRITE_ROOTS.contains(*n)).cloned().collect();
    let top_stored: Vec<String> = counts.top.keys().filter(|n| STORED_ROOTS.contains(*n)).cloned().collect();
    Composed {
        names: counts.names(),
        keys: counts.keys.composed(bound_keyed.iter()),
        followable: counts.unfollowed == 0,
        ownerless: counts.ownerless.keys().cloned().collect(),
        stored: counts.stored.composed(top_stored.iter()),
        placed: counts.placed.keys().cloned().collect(),
    }
}

fn standing_of(model: &SemanticModel, records: &BindingRecords) -> Result<Standing<JsModel>> {
    Standing::at(READS, [AnyReport::Model(model_change_report(model)), AnyReport::Record(records.change())])
}

/// `build_scan`: the write scan of `model`, built from scratch over `records`.
pub fn build_scan(tree: &JsTree, model: &SemanticModel, records: &BindingRecords) -> ScanState {
    let aliases = IntrinsicAliases::new(records.clone());
    let mut parts: IndexMap<NodeId, WrittenPart> = IndexMap::new();
    let mut index = NoteIndex::default();
    let mut counts = Counts::default();
    let mut touched: HashSet<String> = HashSet::new();
    for binding in every_binding(model) {
        counts.bind(model, binding, 1, &mut touched);
    }
    for (&unit, piece) in &model.pieces {
        let part = written_part(tree, model, &aliases, piece);
        settle_every_standing(part.notes.as_ref(), &mut |n| model.unit_of(tree, n));
        index.take(Key::Part(unit), part.notes.as_ref());
        counts.add(&part, 1, &mut touched);
        parts.insert(unit, part);
    }
    let standing = standing_of(model, records).expect("the write scan reads the model and the records");
    let composed = composed(&counts);
    ScanState {
        records: records.clone(),
        standing,
        parts,
        index,
        counts,
        composed,
        change: Rc::new(ScanChange::default()),
        recorded: false,
    }
}

/// `update_scan`: make `state` the write scan of its model as the model now stands.
pub fn update_scan(tree: &JsTree, model: &SemanticModel, state: &mut ScanState) -> Result<()> {
    let records = state.records.clone();
    let now = standing_of(model, &records)?;
    let changed = state.standing.until(&now)?;
    let report = changed.known::<ModelChange<JsModel>>()?;
    let mut touched: HashSet<String> = HashSet::new();
    for unit in &report.dropped_units {
        if let Some(part) = state.parts.shift_remove(unit) {
            state.counts.add(&part, -1, &mut touched);
            state.index.drop(Key::Part(*unit), part.notes.as_ref());
        }
    }
    for &binding in &report.new_bindings {
        state.counts.bind(model, binding, 1, &mut touched);
    }
    for &binding in &report.dropped_bindings {
        state.counts.bind(model, binding, -1, &mut touched);
    }
    // The reference iterates a set of owners (address order); the parts are computed apart from
    // one another, so the order is not observable. Sorted for a deterministic run.
    let mut due: Vec<NodeId> = reached(&state.index, tree, model, &changed, INDEXED_KINDS)?
        .into_iter()
        .map(|(_, unit)| unit)
        .filter(|unit| model.pieces.contains_key(unit))
        .collect();
    due.sort();
    if !due.is_empty() {
        let aliases = IntrinsicAliases::new(records.clone());
        for &unit in &due {
            let part = written_part(tree, model, &aliases, &model.pieces[&unit]);
            settle_every_standing(part.notes.as_ref(), &mut |n| model.unit_of(tree, n));
            if let Some(before) = state.parts.get(&unit) {
                state.counts.add(before, -1, &mut touched);
                state.index.drop(Key::Part(unit), before.notes.as_ref());
            }
            state.index.take(Key::Part(unit), part.notes.as_ref());
            state.counts.add(&part, 1, &mut touched);
            state.parts.insert(unit, part);
        }
        if state.recorded {
            record_assumptions(model, due.iter().map(|unit| &state.parts[unit]));
        }
    }
    let old = state.composed.clone();
    if !touched.is_empty() || old.followable != (state.counts.unfollowed == 0) {
        state.composed = composed(&state.counts);
    }
    let new = &state.composed;
    let any_owner = ANY_OWNER.to_string();
    let names: Names = touched
        .iter()
        .filter(|name| {
            (old.names.contains(*name) != new.names.contains(*name))
                || (old.placed.contains(*name) != new.placed.contains(*name))
                || old.keys.get(*name) != new.keys.get(*name)
                || old.stored.get(*name) != new.stored.get(*name)
                || (old.ownerless != new.ownerless && KEYED_WRITE_ROOTS.contains(*name))
                || (old.stored.get(&any_owner) != new.stored.get(&any_owner) && STORED_ROOTS.contains(*name))
        })
        .cloned()
        .collect();
    let change = Rc::new(ScanChange { names, followable: old.followable != new.followable, later: RefCell::new(None) });
    state.change.set_later(Some(change.clone()));
    state.change = change;
    state.standing = now;
    Ok(())
}

/// `scans_agree`: whether `kept`, updated in place, holds what `fresh`, built from scratch over
/// the same records, holds.
pub fn scans_agree(model: &SemanticModel, kept: &ScanState, fresh: &ScanState) -> bool {
    let kept_units: IndexSet<NodeId> = kept.parts.keys().copied().collect();
    let fresh_units: IndexSet<NodeId> = fresh.parts.keys().copied().collect();
    if kept_units != fresh_units || kept.counts != fresh.counts {
        return false;
    }
    let record = &model.assumed_keys;
    for (unit, part) in &kept.parts {
        let other = &fresh.parts[unit];
        if !part.writes_alike(other) {
            return false;
        }
        let a = part.notes.clone().unwrap_or_else(new_notes::<JsModel>);
        let b = other.notes.clone().unwrap_or_else(new_notes::<JsModel>);
        if !notes_equal(&a, &b) {
            return false;
        }
        if kept.recorded && !record.holds(other.assumed.iter().map(|(k, v)| (*k, v.as_ref()))) {
            return false;
        }
    }
    let (a, b) = (&kept.composed, &fresh.composed);
    a.names == b.names && a.keys == b.keys && a.ownerless == b.ownerless && a.stored == b.stored && a.placed == b.placed
}

/// `served_scan`: the scan a cache serving `records` is served from `state`.
pub fn served_scan(state: &Rc<RefCell<ScanState>>, model: &SemanticModel, records: &BindingRecords) -> IntrinsicWrites {
    {
        let mut held = state.borrow_mut();
        if !held.recorded {
            record_assumptions(model, held.parts.values());
            held.recorded = true;
        }
    }
    let composed = state.borrow().composed.clone();
    IntrinsicWrites {
        names: composed.names,
        keys: composed.keys,
        aliases: Rc::new(IntrinsicAliases::new(records.clone())),
        followable: composed.followable,
        ownerless: composed.ownerless,
        stored: composed.stored,
        placed: composed.placed,
        state: Some(state.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_cross_zero_as_the_reference_counts() {
        let mut counts: Counter<String> = IndexMap::new();
        let x = "x".to_string();
        assert!(counted(&mut counts, &x, 1));
        assert!(!counted(&mut counts, &x, 1));
        assert!(!counted(&mut counts, &x, -1));
        assert!(counted(&mut counts, &x, -1));
        assert!(counts.is_empty());
        // a count that goes below zero reaches the sign: it crosses zero as well
        assert!(counted(&mut counts, &x, -1));
        assert_eq!(counts.get(&x), Some(&-1));
    }

    #[test]
    fn key_counts_compose_unbounded_names_last() {
        let mut keys: KeyCounts<String> = KeyCounts::default();
        let mut touched = HashSet::new();
        let mut part: IndexMap<String, KeySet<String>> = IndexMap::new();
        part.insert("Array".into(), Some(["push".to_string()].into_iter().collect()));
        part.insert("Math".into(), None);
        keys.add(&part, 1, &mut touched);
        assert!(touched.contains("Array") && touched.contains("Math"));
        let unbounded = vec!["Array".to_string()];
        let composed = keys.composed(unbounded.iter());
        assert_eq!(composed.get("Array"), Some(&None));
        assert_eq!(composed.get("Math"), Some(&None));
        let mut touched = HashSet::new();
        keys.add(&part, -1, &mut touched);
        assert!(keys.held.is_empty() && keys.unbounded.is_empty());
    }
}
