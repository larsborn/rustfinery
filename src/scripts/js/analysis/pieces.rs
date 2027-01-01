//! A port of `refinery.lib.scripts.js.analysis.pieces`: the pieces of a JavaScript semantic model.
//!
//! The model is read off the units of the program (`MODEL_UNITS`), and a [`Piece`] holds what one
//! unit's own code gives it. [`PieceWalk`] builds the scope of the script from the declarations of
//! the top-level statements, and then the pieces of the units it is asked to build, keeping the
//! piece of every other unit.
//!
//! Port notes:
//! - A list of `Node | Region` (or `AnnexBCopy | Region`) is a `Vec<PartItem>`
//!   (`PartItem::{Node, Region(unit), Copy}`), the form `model::Placement` reads.
//! - The bindings of a scope are a view of the map the build declares them in; here the scope's
//!   own `arena[scope].bindings` *is* that map, so [`Growth`] and [`ScriptState`] write into it.
//! - The visits of the reference are generators; here each visit runs its code up to its first
//!   `yield` at once and leaves the rest as a queue of [`Op`]s (the children to visit, the
//!   entering and leaving of a unit's code, and the steps that run after a child was visited),
//!   which `run` drains from one stack in the order the generators would.
//! - A `RuntimeError`/`TypeError`/`KeyError` of the reference is an `Err` here; the assembler
//!   notes it with `tree.fail_with`.
//! - Sets of names the reference iterates in hash order are iterated in insertion order; nothing
//!   observable depends on that order (the scope of the script is put in order afterwards).

use std::collections::{HashMap, HashSet, VecDeque};

use indexmap::{IndexMap, IndexSet};

use crate::error::{Error, Result};
use crate::scripts::base::units::UnitUpdate;
use crate::scripts::base::{Kind, NodeId};
use crate::scripts::js::analysis::changes::Published;
use crate::scripts::js::analysis::environment::{FileKind, COMMONJS_WRAPPER_PARAMETERS};
use crate::scripts::js::analysis::evaluation::evaluated_later;
use crate::scripts::js::analysis::model::{
    annex_b_target, call_whose_argument_may_be, declaration_under_export, function_bound_by, hoists_its_functions,
    is_direct_eval_call, is_global_object_base, is_unread_source, lets_another_module_run, lexically_declared_names,
    loop_head_assigns, object_leaf_kind, object_leaves, pattern_binds_unread_names, pattern_identifiers, presence_test,
    statement_list_holding, walk_skipping_functions, AnnexBTarget, Arena, BindingId, BindingKind, CopyId,
    LexicalNameCache, Scope, ScopeId, ScopeKind, SemanticModel,
};
pub use crate::scripts::js::analysis::model::PartItem;
use crate::scripts::js::analysis::units::{stands_at_the_top, MODEL_UNITS};
use crate::scripts::js::model::{strip_parens, Js, JsTree, VarKind};
use crate::scripts::js::strict::{has_parameter_expressions, prologue_end, strict_mode_at};

/// `Uses`: the references one group of the references of a binding makes, in source order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    pub reads: Vec<NodeId>,
    pub writes: Vec<NodeId>,
    pub dynamic_refs: Vec<NodeId>,
    pub indefinite_writes: Vec<NodeId>,
}

/// `GrowingBinding`: what a build declares of one binding it made or declared again.
#[derive(Clone, Debug, Default)]
pub struct GrowingBinding {
    pub declarations: Vec<NodeId>,
    pub copies_made: Vec<CopyId>,
    pub copies_received: Vec<CopyId>,
    pub stored_elsewhere: HashSet<NodeId>,
}

/// A copy Annex B makes, taken by what it copies (`copied`).
pub type CopiedState = (NodeId, BindingId, BindingId, bool);

/// `copied`: the copies, each taken by what it copies.
pub fn copied(arena: &Arena, copies: &[CopyId]) -> Vec<CopiedState> {
    copies
        .iter()
        .map(|c| {
            let copy = &arena[*c];
            (copy.declaration, copy.block, copy.var, copy.conditional)
        })
        .collect()
}

/// `published_state`: what a model publishes for a binding (every field but its name and scope).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedState {
    pub kind: BindingKind,
    pub declarations: Vec<NodeId>,
    pub reads: Vec<NodeId>,
    pub writes: Vec<NodeId>,
    pub dynamic_refs: Vec<NodeId>,
    pub indefinite_writes: Vec<NodeId>,
    pub captured: bool,
    pub written_at_entry: bool,
    pub reachable_through_a_handed_object: bool,
    pub referenced_through_an_alias: bool,
    pub exported: bool,
    pub copies_made: Vec<CopiedState>,
    pub copies_received: Vec<CopiedState>,
    pub supplied_by_host: bool,
    pub may_be_absent: bool,
    pub stored_elsewhere: HashSet<NodeId>,
}

/// `published_state`.
pub fn published_state(arena: &Arena, binding: BindingId) -> PublishedState {
    let b = &arena[binding];
    PublishedState {
        kind: b.kind,
        declarations: b.declarations.clone(),
        reads: b.reads.clone(),
        writes: b.writes.clone(),
        dynamic_refs: b.dynamic_refs.clone(),
        indefinite_writes: b.indefinite_writes.clone(),
        captured: b.captured,
        written_at_entry: b.written_at_entry,
        reachable_through_a_handed_object: b.reachable_through_a_handed_object,
        referenced_through_an_alias: b.referenced_through_an_alias,
        exported: b.exported,
        copies_made: copied(arena, &b.copies_made),
        copies_received: copied(arena, &b.copies_received),
        supplied_by_host: b.supplied_by_host,
        may_be_absent: b.may_be_absent,
        stored_elsewhere: b.stored_elsewhere.clone(),
    }
}

/// `~Published(0)`: every part.
pub fn every_part() -> Published {
    Published::MEMBERS.iter().fold(Published::empty(), |all, (flag, _)| all | *flag)
}

/// `parts_changed`: the parts in which two published states of a binding differ.
pub fn parts_changed(before: &PublishedState, after: &PublishedState) -> Published {
    let mut parts = Published::empty();
    let mut note = |differs: bool, part: Published| {
        if differs {
            parts |= part;
        }
    };
    note(before.kind != after.kind, Published::DECLARED);
    note(before.declarations != after.declarations, Published::DECLARED);
    note(before.reads != after.reads, Published::READS);
    note(before.writes != after.writes, Published::WRITES);
    note(before.dynamic_refs != after.dynamic_refs, Published::DYNAMIC_REFS);
    note(before.indefinite_writes != after.indefinite_writes, Published::INDEFINITE_WRITES);
    note(before.captured != after.captured, Published::REACHED);
    note(before.written_at_entry != after.written_at_entry, Published::DECLARED);
    note(before.reachable_through_a_handed_object != after.reachable_through_a_handed_object, Published::REACHED);
    note(before.referenced_through_an_alias != after.referenced_through_an_alias, Published::REACHED);
    note(before.exported != after.exported, Published::REACHED);
    note(before.copies_made != after.copies_made, Published::DECLARED);
    note(before.copies_received != after.copies_received, Published::DECLARED);
    note(before.supplied_by_host != after.supplied_by_host, Published::DECLARED);
    note(before.may_be_absent != after.may_be_absent, Published::DECLARED);
    note(before.stored_elsewhere != after.stored_elsewhere, Published::DECLARED);
    if before.reads.is_empty() != after.reads.is_empty() {
        parts |= Published::READ_AT_ALL;
    }
    parts
}

/// `_declared_names`: the names a declaration or the host binds (no implicit globals).
fn declared_names(arena: &Arena, bindings: &IndexMap<String, BindingId>) -> IndexSet<String> {
    bindings.iter().filter(|(_, b)| arena[**b].kind != BindingKind::ImplicitGlobal).map(|(n, _)| n.clone()).collect()
}

/// `_reset` of a scope: every field anew.
fn reset_scope(arena: &mut Arena, scope: ScopeId, kind: ScopeKind, node: NodeId, parent: Option<ScopeId>) {
    arena[scope] = Scope::new(scope, kind, node, parent);
}

/// `_reset` of a binding: every field anew.
fn reset_binding(arena: &mut Arena, binding: BindingId, name: &str, kind: BindingKind, scope: ScopeId) {
    arena[binding] = crate::scripts::js::analysis::model::Binding::new(binding, name, kind, scope);
}

/// `ScopeChanges`.
#[derive(Clone, Debug, Default)]
pub struct ScopeChanges {
    pub gained: Vec<(ScopeId, String)>,
    pub lost: Vec<(ScopeId, String)>,
    pub moved: IndexSet<ScopeId>,
}

/// `Growth`: what a build of a model declares, which only the build holds, and the bindings it
/// publishes. The scope's view of the bindings is `arena[scope].bindings` itself.
#[derive(Debug, Default)]
pub struct Growth {
    bindings: IndexMap<BindingId, GrowingBinding>,
    before: IndexMap<BindingId, Option<PublishedState>>,
    pub held: Vec<BindingId>,
    taken: HashSet<ScopeId>,
    dropped_scopes: Vec<ScopeId>,
    reusable_bindings: IndexMap<ScopeId, IndexMap<String, BindingId>>,
    names_before: IndexMap<ScopeId, IndexSet<String>>,
    declared_before: IndexMap<ScopeId, IndexSet<String>>,
    placed_before: HashMap<ScopeId, (Option<ScopeId>, bool)>,
    new_scopes: Vec<ScopeId>,
    absent_before: IndexMap<BindingId, bool>,
    made: Vec<BindingId>,
    declared_again: Vec<BindingId>,
    dropped: Option<HashSet<BindingId>>,
    reopened: IndexMap<ScopeId, IndexMap<String, bool>>,
    appended: HashSet<ScopeId>,
    stored: IndexSet<BindingId>,
    pub copies: Vec<CopyId>,
}

impl Growth {
    pub fn new() -> Growth {
        Growth::default()
    }

    /// `scope`: a scope of `kind` for `node` inside `parent`: `before` where there is one.
    pub fn scope(&mut self, arena: &mut Arena, kind: ScopeKind, node: NodeId, parent: Option<ScopeId>, before: Option<ScopeId>) -> ScopeId {
        match before {
            Some(scope) if !self.taken.contains(&scope) => {
                self.taken.insert(scope);
                let held = arena[scope].bindings.clone();
                self.names_before.insert(scope, held.keys().cloned().collect());
                self.declared_before.insert(scope, declared_names(arena, &held));
                self.reusable_bindings.insert(scope, held);
                self.placed_before.insert(scope, (arena[scope].parent, arena[scope].is_dynamic));
                reset_scope(arena, scope, kind, node, parent);
                scope
            }
            _ => {
                let scope = arena.new_scope(kind, node, parent);
                self.new_scopes.push(scope);
                scope
            }
        }
    }

    /// `reopen`: take over `scope` as it is, to declare its names one by one.
    pub fn reopen(&mut self, arena: &Arena, scope: ScopeId) {
        self.names_before.insert(scope, arena[scope].bindings.keys().cloned().collect());
        self.reusable_bindings.insert(scope, IndexMap::new());
        self.reopened.insert(scope, IndexMap::new());
    }

    /// `_note`.
    fn note(&mut self, arena: &Arena, scope: ScopeId, name: &str) {
        if let Some(status) = self.reopened.get_mut(&scope) {
            if !status.contains_key(name) {
                let declared = arena[scope].bindings.get(name).is_some_and(|b| arena[*b].kind != BindingKind::ImplicitGlobal);
                status.insert(name.to_string(), declared);
            }
        }
    }

    /// `declare_again`.
    pub fn declare_again(&mut self, arena: &mut Arena, scope: ScopeId, name: &str, kind: BindingKind) -> BindingId {
        let Some(binding) = arena[scope].bindings.get(name).copied() else {
            return self.binding(arena, scope, name, kind);
        };
        if !self.bindings.contains_key(&binding) {
            self.note(arena, scope, name);
            self.hold(arena, binding);
            self.absent_before.insert(binding, arena[binding].may_be_absent);
            reset_binding(arena, binding, name, kind, scope);
            self.declared_again.push(binding);
            self.bindings.insert(binding, GrowingBinding::default());
        }
        binding
    }

    /// `withdraw`.
    pub fn withdraw(&mut self, arena: &mut Arena, scope: ScopeId, name: &str) {
        self.note(arena, scope, name);
        if let Some(binding) = arena[scope].bindings.shift_remove(name) {
            self.reusable_bindings.entry(scope).or_default().insert(name.to_string(), binding);
        }
    }

    /// `appended`.
    pub fn appended(&self, scope: ScopeId) -> bool {
        self.appended.contains(&scope)
    }

    /// `undeclared`.
    pub fn undeclared(&self, arena: &Arena, scope: ScopeId) -> Vec<String> {
        let declared = &arena[scope].bindings;
        match self.reopened.get(&scope) {
            None => Vec::new(),
            Some(status) => status.iter().filter(|(n, before)| **before && !declared.contains_key(*n)).map(|(n, _)| n.clone()).collect(),
        }
    }

    /// `drop`.
    pub fn drop_scopes(&mut self, scopes: impl IntoIterator<Item = ScopeId>) {
        for scope in scopes {
            if !self.taken.contains(&scope) {
                self.dropped_scopes.push(scope);
            }
        }
    }

    /// `binding`.
    pub fn binding(&mut self, arena: &mut Arena, scope: ScopeId, name: &str, kind: BindingKind) -> BindingId {
        if let Some(binding) = arena[scope].bindings.get(name).copied() {
            return binding;
        }
        self.note(arena, scope, name);
        if self.reopened.contains_key(&scope) {
            self.appended.insert(scope);
        }
        let reused = self.reusable_bindings.get_mut(&scope).and_then(|r| r.shift_remove(name));
        let binding = match reused {
            None => {
                let binding = arena.new_binding(name, kind, scope);
                self.made.push(binding);
                self.before.insert(binding, None);
                self.held.push(binding);
                binding
            }
            Some(binding) => {
                self.hold(arena, binding);
                self.absent_before.insert(binding, arena[binding].may_be_absent);
                reset_binding(arena, binding, name, kind, scope);
                binding
            }
        };
        self.declared_again.push(binding);
        arena[scope].bindings.insert(name.to_string(), binding);
        self.bindings.insert(binding, GrowingBinding::default());
        binding
    }

    /// `of`: what the build declares of a binding it made or declared again (`KeyError`
    /// otherwise, a panic here).
    pub fn of(&mut self, binding: BindingId) -> &mut GrowingBinding {
        self.bindings.get_mut(&binding).expect("Growth.of: a binding the build did not declare")
    }

    /// `declared`.
    pub fn declared(&self, binding: BindingId) -> Option<&GrowingBinding> {
        self.bindings.get(&binding)
    }

    /// `declared` for writing.
    pub fn declared_mut(&mut self, binding: BindingId) -> Option<&mut GrowingBinding> {
        self.bindings.get_mut(&binding)
    }

    /// `hold`.
    pub fn hold(&mut self, arena: &Arena, binding: BindingId) {
        if !self.before.contains_key(&binding) {
            self.before.insert(binding, Some(published_state(arena, binding)));
            self.held.push(binding);
        }
    }

    /// `parts_changed`.
    pub fn parts_changed(&self, arena: &Arena, binding: BindingId) -> Published {
        match &self.before[&binding] {
            None => every_part(),
            Some(before) => parts_changed(before, &published_state(arena, binding)),
        }
    }

    /// `store_again`.
    pub fn store_again(&mut self, bindings: impl IntoIterator<Item = BindingId>) {
        self.stored.extend(bindings);
    }

    /// `scope_changes`.
    pub fn scope_changes(&self, arena: &Arena) -> ScopeChanges {
        let mut changes = ScopeChanges::default();
        for (scope, before) in &self.declared_before {
            let after = declared_names(arena, &arena[*scope].bindings);
            changes.gained.extend(after.iter().filter(|n| !before.contains(*n)).map(|n| (*scope, n.clone())));
            changes.lost.extend(before.iter().filter(|n| !after.contains(*n)).map(|n| (*scope, n.clone())));
            if self.placed_before[scope] != (arena[*scope].parent, arena[*scope].is_dynamic) {
                changes.moved.insert(*scope);
            }
        }
        for scope in &self.new_scopes {
            changes.gained.extend(arena[*scope].bindings.keys().map(|n| (*scope, n.clone())));
        }
        for scope in &self.dropped_scopes {
            changes.lost.extend(declared_names(arena, &arena[*scope].bindings).into_iter().map(|n| (*scope, n)));
        }
        for (scope, status) in &self.reopened {
            let declared = &arena[*scope].bindings;
            for (name, before) in status {
                let now = declared.get(name).is_some_and(|b| arena[*b].kind != BindingKind::ImplicitGlobal);
                if *before != now {
                    if *before {
                        changes.lost.push((*scope, name.clone()));
                    } else {
                        changes.gained.push((*scope, name.clone()));
                    }
                }
            }
        }
        changes
    }

    /// `names_changed`.
    pub fn names_changed(&self, arena: &Arena, scope: ScopeId) -> HashSet<String> {
        let empty = IndexSet::new();
        let before = self.names_before.get(&scope).unwrap_or(&empty);
        let now = &arena[scope].bindings;
        let mut changed: HashSet<String> = before.iter().filter(|n| !now.contains_key(*n)).cloned().collect();
        changed.extend(now.keys().filter(|n| !before.contains(*n)).cloned());
        changed
    }

    /// `absence_changes`.
    pub fn absence_changes(&self, arena: &Arena) -> IndexSet<BindingId> {
        self.absent_before.iter().filter(|(b, before)| arena[**b].may_be_absent != **before).map(|(b, _)| *b).collect()
    }

    /// `bindings_declared`.
    pub fn bindings_declared(&self) -> &[BindingId] {
        &self.declared_again
    }

    /// `settle`.
    pub fn settle(&mut self, arena: &Arena) {
        let mut dropped: HashSet<BindingId> = self.reusable_bindings.values().flat_map(|held| held.values().copied()).collect();
        for scope in &self.dropped_scopes {
            dropped.extend(arena[*scope].bindings.values().copied());
        }
        self.dropped = Some(dropped);
    }

    /// `bindings_dropped` (the reference raises `RuntimeError` before `settle`; a panic here).
    pub fn bindings_dropped(&self) -> &HashSet<BindingId> {
        self.dropped.as_ref().expect("the bindings a build dropped were asked before every piece was in place")
    }

    /// `bindings_published`.
    pub fn bindings_published(&self, arena: &Arena) -> IndexMap<BindingId, Published> {
        let dropped = self.bindings_dropped();
        let mut published: IndexMap<BindingId, Published> = IndexMap::new();
        for (binding, before) in &self.before {
            let Some(before) = before else { continue };
            if dropped.contains(binding) {
                continue;
            }
            let after = published_state(arena, *binding);
            if *before != after {
                published.insert(*binding, parts_changed(before, &after));
            }
        }
        let made = self.bindings_made();
        for binding in &self.stored {
            if dropped.contains(binding) || made.contains(binding) {
                continue;
            }
            *published.entry(*binding).or_default() |= Published::STORED;
        }
        published
    }

    /// `bindings_made`.
    pub fn bindings_made(&self) -> IndexSet<BindingId> {
        self.made.iter().copied().collect()
    }

    /// `scopes_renamed`.
    pub fn scopes_renamed(&self, arena: &Arena) -> IndexSet<ScopeId> {
        self.names_before
            .iter()
            .filter(|(scope, before)| {
                let now = &arena[**scope].bindings;
                before.len() != now.len() || before.iter().any(|n| !now.contains_key(n))
            })
            .map(|(s, _)| *s)
            .collect()
    }
}

const HOST: u8 = 0;
const HOISTED: u8 = 1;
const INTO_ARGUMENTS: u8 = 2;
const IMPORTED: u8 = 3;
const LEXICAL: u8 = 4;

/// `_HOST_NAMES`.
const HOST_NAMES: [&str; 6] = ["exports", "require", "module", "__filename", "__dirname", "arguments"];

/// `_Entry`: one declaration of a name of the script by a statement at the top.
#[derive(Clone, Debug)]
struct Entry {
    category: u8,
    position: usize,
    kind: BindingKind,
    identifier: NodeId,
    names: bool,
}

/// `ScriptState`: what the scope of a script is made from, which its model keeps across updates.
/// The map of its bindings is `arena[scope].bindings`.
#[derive(Clone, Debug, Default)]
pub struct ScriptState {
    pub scope: Option<ScopeId>,
    pub strict: bool,
    pub prologue_end: Option<NodeId>,
    pub lexical: IndexMap<String, usize>,
    pub declaring: IndexMap<String, IndexSet<NodeId>>,
    /// `(category, statement, index)`; the statement is `None` for what the host binds.
    pub firsts: HashMap<String, (u8, Option<NodeId>, usize)>,
    pub block_functions: IndexMap<String, IndexSet<NodeId>>,
    pub children: HashMap<NodeId, Vec<ScopeId>>,
    pub unsorted: bool,
}

impl ScriptState {
    /// `put_in_order`: what the host binds and the statements at the top declare, by the first
    /// declaration of each, then the globals the code makes by writing their names, in the order
    /// `implicit` places those.
    pub fn put_in_order(&self, arena: &mut Arena, top: &HashMap<NodeId, usize>, implicit: &mut dyn FnMut(&str) -> Vec<i64>) {
        let Some(scope) = self.scope else { return };
        let mut keyed: Vec<(Vec<i64>, String, BindingId)> = Vec::new();
        for (name, binding) in &arena[scope].bindings {
            let key = if arena[*binding].kind == BindingKind::ImplicitGlobal {
                let mut key = vec![1];
                key.extend(implicit(name));
                key
            } else {
                let (category, statement, index) = self.firsts[name];
                vec![0, category as i64, statement.map_or(-1, |s| top[&s] as i64), index as i64]
            };
            keyed.push((key, name.clone(), *binding));
        }
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        arena[scope].bindings = keyed.into_iter().map(|(_, n, b)| (n, b)).collect();
    }
}

fn entries_of(top: &TopDeclarations) -> IndexMap<String, Vec<Entry>> {
    let mut entries: IndexMap<String, Vec<Entry>> = IndexMap::new();
    for (index, item) in top.hoisted.iter().enumerate() {
        entries.entry(item.name.clone()).or_default().push(Entry {
            category: HOISTED,
            position: index,
            kind: item.kind,
            identifier: item.identifier,
            names: !item.copied,
        });
    }
    for (index, identifier) in top.into_arguments.iter().enumerate() {
        entries.entry("arguments".into()).or_default().push(Entry {
            category: INTO_ARGUMENTS,
            position: index,
            kind: BindingKind::Arguments,
            identifier: *identifier,
            names: false,
        });
    }
    for (index, item) in top.imported.iter().enumerate() {
        entries.entry(item.name.clone()).or_default().push(Entry { category: IMPORTED, position: index, kind: item.kind, identifier: item.identifier, names: true });
    }
    for (index, item) in top.lexical.iter().enumerate() {
        entries.entry(item.name.clone()).or_default().push(Entry { category: LEXICAL, position: index, kind: item.kind, identifier: item.identifier, names: true });
    }
    entries
}

/// `TopDeclaration`.
#[derive(Clone, Debug)]
pub struct TopDeclaration {
    pub name: String,
    pub kind: BindingKind,
    pub identifier: NodeId,
    pub declaration: Option<NodeId>,
    pub target: Option<AnnexBTarget>,
    pub copied: bool,
}

impl TopDeclaration {
    fn new(name: String, kind: BindingKind, identifier: NodeId) -> TopDeclaration {
        TopDeclaration { name, kind, identifier, declaration: None, target: None, copied: false }
    }
}

/// `TopDeclarations`.
#[derive(Clone, Debug, Default)]
pub struct TopDeclarations {
    pub hoisted: Vec<TopDeclaration>,
    pub into_arguments: Vec<NodeId>,
    pub imported: Vec<TopDeclaration>,
    pub lexical: Vec<TopDeclaration>,
}

/// An item of `Piece.entries`: a scope opened, or the `Region` of a nested unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScopeEntry {
    Scope(ScopeId),
    Region(NodeId),
}

/// `Piece`: what the semantic model reads off the code of one unit.
#[derive(Clone, Debug)]
pub struct Piece {
    pub unit: NodeId,
    pub standing: ScopeId,
    pub scopes: Vec<ScopeId>,
    pub entries: IndexMap<ScopeId, Vec<ScopeEntry>>,
    pub walk: Vec<PartItem>,
    pub members: Vec<PartItem>,
    pub holder_stores: Vec<NodeId>,
    pub global_holder_stores: Vec<NodeId>,
    pub hand_overs: Vec<PartItem>,
    pub deletes: Vec<NodeId>,
    pub identifiers: Vec<PartItem>,
    pub reflective: Vec<PartItem>,
    pub exports: Vec<NodeId>,
    pub runs_another_module: bool,
    pub declarations: Vec<(BindingId, NodeId)>,
    pub misdirected: Vec<(BindingId, NodeId)>,
    pub copies: Vec<PartItem>,
    pub top: Option<TopDeclarations>,
    pub strict: bool,
    pub block_functions: HashSet<String>,
    pub script_names: HashSet<String>,
    pub ends_the_prologue: bool,
}

impl Piece {
    /// The nodes of `walk` (the regions left out).
    pub fn walk_nodes(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.walk.iter().filter_map(|i| if let PartItem::Node(n) = i { Some(*n) } else { None })
    }

    /// The copies Annex B makes in the piece itself (the regions left out).
    pub fn own_copies(&self) -> impl Iterator<Item = CopyId> + '_ {
        self.copies.iter().filter_map(|i| if let PartItem::Copy(c) = i { Some(*c) } else { None })
    }
}

/// `_OpenPiece`.
#[derive(Debug)]
struct OpenPiece {
    unit: NodeId,
    standing: ScopeId,
    top: Option<TopDeclarations>,
    scopes: Vec<ScopeId>,
    entries: IndexMap<ScopeId, Vec<ScopeEntry>>,
    declarations: Vec<(BindingId, NodeId)>,
    misdirected: Vec<(BindingId, NodeId)>,
    copies: Vec<PartItem>,
}

impl OpenPiece {
    fn new(unit: NodeId, standing: ScopeId, top: Option<TopDeclarations>) -> OpenPiece {
        OpenPiece {
            unit,
            standing,
            top,
            scopes: Vec::new(),
            entries: IndexMap::new(),
            declarations: Vec::new(),
            misdirected: Vec::new(),
            copies: Vec::new(),
        }
    }

    fn finished(self, tree: &JsTree, script_names: &IndexMap<String, usize>, prologue_end: Option<NodeId>) -> Piece {
        let walk = source_order(tree, self.unit);
        let mut block_functions = HashSet::new();
        if self.top.is_some() {
            for item in &walk {
                if let PartItem::Node(n) = item {
                    if *n != self.unit {
                        if let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(*n) {
                            block_functions.insert(name_of(tree, *id));
                        }
                    }
                }
            }
        }
        let mut stored: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
        let nodes = || walk.iter().filter_map(|i| if let PartItem::Node(n) = i { Some(*n) } else { None });
        let members = walk.iter().copied().filter(|i| match i {
            PartItem::Node(n) => member_site(tree, *n),
            _ => true,
        });
        let members: Vec<PartItem> = members.collect();
        let holder_stores: Vec<NodeId> = nodes().filter_map(|n| holder_store(tree, n, &mut stored)).collect();
        let global_holder_stores: Vec<NodeId> = nodes().filter_map(|n| global_holder_store(tree, n, &mut stored)).collect();
        let hand_overs = walk
            .iter()
            .copied()
            .filter(|i| match i {
                PartItem::Node(n) => hand_over_site(tree, *n),
                _ => true,
            })
            .collect();
        let deletes = nodes().filter(|n| delete_site(tree, *n)).collect();
        let identifiers = walk
            .iter()
            .copied()
            .filter(|i| match i {
                PartItem::Node(n) => matches!(tree.kind(*n), Js::Identifier { .. }),
                _ => true,
            })
            .collect();
        let reflective = walk
            .iter()
            .copied()
            .filter(|i| match i {
                PartItem::Node(n) => is_direct_eval_call(tree, *n) || is_unread_source(tree, *n),
                _ => true,
            })
            .collect();
        let exports = nodes().filter(|n| matches!(tree.kind(*n), Js::ExportNamedDeclaration { .. } | Js::ExportDefaultDeclaration { .. })).collect();
        let runs_another_module = nodes().any(|n| lets_another_module_run(tree, n));
        let script_names: HashSet<String> = block_functions.iter().filter(|n| script_names.contains_key(*n)).cloned().collect();
        Piece {
            unit: self.unit,
            standing: self.standing,
            scopes: self.scopes,
            entries: self.entries,
            members,
            holder_stores,
            global_holder_stores,
            hand_overs,
            deletes,
            identifiers,
            reflective,
            exports,
            runs_another_module,
            declarations: self.declarations,
            misdirected: self.misdirected,
            copies: self.copies,
            top: self.top,
            strict: strict_mode_at(tree, self.unit),
            block_functions,
            script_names,
            ends_the_prologue: Some(self.unit) == prologue_end,
            walk,
        }
    }
}

fn name_of(tree: &JsTree, identifier: NodeId) -> String {
    match tree.kind(identifier) {
        Js::Identifier { name, .. } => name.clone(),
        _ => String::new(),
    }
}

/// `member_site`.
pub fn member_site(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::MemberExpression { object, .. } => may_be_the_object(tree, *object),
        _ => false,
    }
}

/// `_may_be_the_object`.
fn may_be_the_object(tree: &JsTree, node: Option<NodeId>) -> bool {
    object_leaves(tree, node, None).into_iter().any(|leaf| object_leaf_kind(tree, leaf).is_some())
}

/// `holder_store`.
pub fn holder_store(tree: &JsTree, node: NodeId, known: &mut HashMap<NodeId, Vec<NodeId>>) -> Option<NodeId> {
    let (target, value) = match tree.kind(node) {
        Js::VariableDeclarator { id: Some(id), init } if matches!(tree.kind(*id), Js::Identifier { .. }) => (Some(*id), *init),
        Js::AssignmentExpression { left, operator, right } if operator == "=" => (strip_parens(tree, *left), *right),
        _ => return None,
    };
    let target = target?;
    if !matches!(tree.kind(target), Js::Identifier { .. }) || !may_pass_on_the_object(tree, value, known) {
        return None;
    }
    Some(target)
}

/// `global_holder_store`.
pub fn global_holder_store(tree: &JsTree, node: NodeId, known: &mut HashMap<NodeId, Vec<NodeId>>) -> Option<NodeId> {
    let Js::AssignmentExpression { left, operator, right } = tree.kind(node) else { return None };
    if operator != "=" {
        return None;
    }
    let target = strip_parens(tree, *left)?;
    let Js::MemberExpression { object, .. } = tree.kind(target) else { return None };
    if !is_global_object_base(tree, *object) {
        return None;
    }
    if !may_pass_on_the_object(tree, *right, known)
        && !object_leaves(tree, *right, Some(known))
            .into_iter()
            .any(|leaf| tree.kind(leaf).is_function() || function_bound_by(tree, Some(leaf)).is_some())
    {
        return None;
    }
    Some(node)
}

/// `_may_pass_on_the_object`.
fn may_pass_on_the_object(tree: &JsTree, value: Option<NodeId>, known: &mut HashMap<NodeId, Vec<NodeId>>) -> bool {
    if value.is_none() {
        return false;
    }
    object_leaves(tree, value, Some(known)).into_iter().any(|leaf| object_leaf_kind(tree, leaf).is_some())
}

/// `hand_over_site`.
pub fn hand_over_site(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::Identifier { .. } | Js::ThisExpression {} => call_whose_argument_may_be(tree, node).is_some(),
        Js::SpreadElement { .. } => tree.parent(node).is_some_and(|p| matches!(tree.kind(p), Js::ObjectExpression { .. })),
        Js::ForInStatement { .. } => true,
        _ => presence_test(tree, node).is_some(),
    }
}

/// `delete_site`.
pub fn delete_site(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::UnaryExpression { operator, operand, .. } => {
            operator == "delete" && strip_parens(tree, *operand).is_some_and(|o| matches!(tree.kind(o), Js::MemberExpression { .. }))
        }
        _ => false,
    }
}

/// `_source_order`: the nodes `unit` covers in source order, with a `Region` at the first part of
/// a unit nested in it that the nested unit covers.
pub fn source_order(tree: &JsTree, unit: NodeId) -> Vec<PartItem> {
    let rule = MODEL_UNITS;
    let start: Vec<NodeId> =
        if stands_at_the_top(tree, unit) { vec![unit] } else { tree.children(unit).into_iter().filter(|c| (rule.covers)(tree, unit, *c)).collect() };
    let mut found = Vec::new();
    let mut stack: Vec<PartItem> = start.into_iter().rev().map(PartItem::Node).collect();
    while let Some(item) = stack.pop() {
        found.push(item);
        let PartItem::Node(node) = item else { continue };
        let children = tree.children(node);
        if node == unit || !(rule.is_unit)(tree, node) {
            stack.extend(children.into_iter().rev().map(PartItem::Node));
            continue;
        }
        let mut around: Vec<PartItem> = Vec::new();
        let region = PartItem::Region(node);
        for child in children {
            if !(rule.covers)(tree, node, child) {
                around.push(PartItem::Node(child));
            } else if !around.contains(&region) {
                around.push(region);
            }
        }
        stack.extend(around.into_iter().rev());
    }
    found
}

/// `settle_children`: give each scope of `settled` its children from the entries listed with it.
pub fn settle_children<'p>(arena: &mut Arena, pieces: &dyn Fn(NodeId) -> Option<&'p Piece>, settled: Vec<(ScopeId, Vec<ScopeEntry>)>) -> Result<()> {
    for (scope, entries) in settled {
        let children = opened_in(pieces, scope, &entries)?;
        arena[scope].children = children;
    }
    Ok(())
}

/// `_opened_in`.
fn opened_in<'p>(pieces: &dyn Fn(NodeId) -> Option<&'p Piece>, scope: ScopeId, entries: &[ScopeEntry]) -> Result<Vec<ScopeId>> {
    let mut found = Vec::new();
    let mut stack: Vec<(Vec<ScopeEntry>, usize)> = vec![(entries.to_vec(), 0)];
    while let Some((items, index)) = stack.last_mut() {
        let Some(item) = items.get(*index).copied() else {
            stack.pop();
            continue;
        };
        *index += 1;
        match item {
            ScopeEntry::Scope(s) => found.push(s),
            ScopeEntry::Region(unit) => {
                let piece = pieces(unit).ok_or_else(|| Error::Key("a unit without a piece".into()))?;
                stack.push((piece.entries.get(&scope).cloned().unwrap_or_default(), 0));
            }
        }
    }
    Ok(found)
}

/// `_opens_as_before`.
fn opens_as_before(unit: NodeId, standing: ScopeId, pieces: &IndexMap<NodeId, Piece>, gone: &IndexMap<NodeId, Piece>) -> Result<bool> {
    let Some(old) = gone.get(&unit) else { return Ok(false) };
    if old.standing != standing {
        return Ok(false);
    }
    let region = [ScopeEntry::Region(unit)];
    let chained = |u: NodeId| gone.get(&u).or_else(|| pieces.get(&u));
    let plain = |u: NodeId| pieces.get(&u);
    Ok(opened_in(&chained, standing, &region)? == opened_in(&plain, standing, &region)?)
}

/// `_depth`.
fn depth(units: &crate::scripts::base::units::UnitTree<Js>, unit: NodeId) -> usize {
    let mut depth = 0;
    let mut holder = units.holding(unit);
    while let Some(h) = holder {
        depth += 1;
        holder = units.holding(h);
    }
    depth
}

/// What a visit leaves to do after its first `yield` (see the module docs).
#[derive(Clone, Copy, Debug)]
enum Op {
    /// `yield child, scope`.
    Child(NodeId, ScopeId),
    /// `yield _Enter(unit, standing)`.
    Enter(NodeId, ScopeId),
    /// `yield _LEAVE`.
    Leave,
    /// The code of a visit between two of its yields.
    Then(Step),
}

#[derive(Clone, Copy, Debug)]
enum Step {
    FunctionBody { node: NodeId, enclosing: ScopeId },
    SwitchBody { node: NodeId, enclosing: ScopeId },
    WithBody { node: NodeId, enclosing: ScopeId },
    ClassBody { node: NodeId, enclosing: ScopeId },
    FieldFrom { node: NodeId, enclosing: ScopeId, index: usize },
    Initializer { node: NodeId, value: NodeId, enclosing: ScopeId },
    StaticBody { node: NodeId, enclosing: ScopeId },
}

/// How `run` starts.
enum Start {
    Visit(NodeId, ScopeId),
    Alone(NodeId, ScopeId),
}

type Ops = VecDeque<Op>;

/// What `PieceWalk::walk` answers: the pieces built, the pieces the model had of the units built
/// again or dropped, and the units that stand elsewhere among the others than they did.
pub struct Walked {
    pub built: IndexMap<NodeId, Piece>,
    pub gone: IndexMap<NodeId, Piece>,
    pub moved: Vec<NodeId>,
}

/// `PieceWalk`: builds the scopes and declarations of a semantic model.
pub struct PieceWalk<'m> {
    pub model: &'m mut SemanticModel,
    pub growth: Growth,
    renew: IndexSet<NodeId>,
    script: Option<ScopeId>,
    pub state: ScriptState,
    scopes_before: HashMap<NodeId, HashMap<(NodeId, ScopeKind), ScopeId>>,
    lexical_names: LexicalNameCache,
    lexical_flipped: HashSet<String>,
    entries: HashMap<NodeId, IndexMap<String, Vec<Entry>>>,
    script_declared: HashSet<String>,
    piece: Option<usize>,
    pieces: Vec<Option<OpenPiece>>,
    prologue_end: Option<NodeId>,
}

impl<'m> PieceWalk<'m> {
    pub fn new(tree: &JsTree, model: &'m mut SemanticModel, growth: Growth, renew: IndexSet<NodeId>, state: ScriptState) -> PieceWalk<'m> {
        let prologue_end = prologue_end(tree, model.root);
        PieceWalk {
            script: state.scope,
            model,
            growth,
            renew,
            state,
            scopes_before: HashMap::new(),
            lexical_names: LexicalNameCache::new(),
            lexical_flipped: HashSet::new(),
            entries: HashMap::new(),
            script_declared: HashSet::new(),
            piece: None,
            pieces: Vec::new(),
            prologue_end,
        }
    }

    /// Ends the walk: the growth and the state of the script, given back to the assembler.
    pub fn finish(self) -> (Growth, ScriptState) {
        (self.growth, self.state)
    }

    fn units(&self) -> &crate::scripts::base::units::UnitTree<Js> {
        self.model.units.as_ref().expect("the model holds its units")
    }

    fn open(&mut self, index: usize) -> &mut OpenPiece {
        self.pieces[index].as_mut().expect("an open piece")
    }

    /// `keeps_at_the_top`.
    pub fn keeps_at_the_top(&self, tree: &JsTree, statement: NodeId) -> bool {
        let Some(piece) = self.model.pieces.get(&statement) else { return false };
        piece.top.is_some()
            && !self.renew.contains(&statement)
            && piece.strict == strict_mode_at(tree, statement)
            && piece.block_functions.iter().filter(|n| self.state.lexical.contains_key(*n)).cloned().collect::<HashSet<_>>() == piece.script_names
            && piece.ends_the_prologue == (Some(statement) == self.prologue_end)
    }

    /// `_keeps`.
    fn keeps(&self, tree: &JsTree, unit: NodeId, standing: ScopeId) -> bool {
        let Some(piece) = self.model.pieces.get(&unit) else { return false };
        piece.top.is_none()
            && !stands_at_the_top(tree, unit)
            && !self.renew.contains(&unit)
            && piece.standing == standing
            && piece.strict == strict_mode_at(tree, unit)
    }

    /// `_nest`.
    fn nest(&mut self, tree: &JsTree, unit: NodeId, standing: ScopeId) -> Result<()> {
        let Some(index) = self.piece else { return Ok(()) };
        let piece = self.open(index);
        if piece.unit == unit {
            return Err(Error::Value(format!("the piece of a {} would list its own code as nested in it", tree.kind(unit).name())));
        }
        piece.entries.entry(standing).or_default().push(ScopeEntry::Region(unit));
        piece.copies.push(PartItem::Region(unit));
        Ok(())
    }

    /// `top_declarations`.
    pub fn top_declarations(&mut self, tree: &JsTree, statement: NodeId) -> Result<TopDeclarations> {
        let root = self.model.root;
        let (hoisted, into_arguments) = self.hoisted(tree, &[statement], root);
        let lexical = self.lexical(tree, &[statement], true);
        if lexical.iter().any(|item| item.declaration.is_some()) {
            return Err(Error::Value("a function at the top of the file is declared lexically".into()));
        }
        Ok(TopDeclarations { hoisted, into_arguments, imported: imported(tree, &[statement]), lexical })
    }

    /// `top_statements`.
    pub fn top_statements(&mut self, tree: &JsTree, update: &UnitUpdate) -> Result<(IndexMap<NodeId, TopDeclarations>, Vec<NodeId>)> {
        let root = self.model.root;
        let statements: Vec<NodeId> = self.units().nested_in(root).to_vec();
        let listed: Option<Vec<NodeId>> = update.relisted.iter().find(|(u, _)| *u == root).map(|(_, l)| l.clone());
        let mut removed: Vec<NodeId> = Vec::new();
        if let Some(listed) = &listed {
            let after: HashSet<NodeId> = statements.iter().copied().collect();
            removed = listed.iter().copied().filter(|s| !after.contains(s)).collect();
        }
        let strict = strict_mode_at(tree, root);
        let mut candidates: IndexSet<NodeId>;
        if self.model.pieces.is_empty() || strict != self.state.strict {
            candidates = statements.iter().copied().collect();
        } else {
            let units = self.units();
            candidates = self.renew.iter().copied().filter(|u| units.holding(*u) == Some(root)).collect();
            if let Some(listed) = &listed {
                let before: HashSet<NodeId> = listed.iter().copied().collect();
                candidates.extend(statements.iter().copied().filter(|s| !before.contains(s)));
            }
        }
        self.state.strict = strict;
        let ending = self.prologue_end;
        if ending != self.state.prologue_end {
            let units = self.units();
            let add: Vec<NodeId> =
                [self.state.prologue_end, ending].into_iter().flatten().filter(|s| units.holding(*s) == Some(root)).collect();
            candidates.extend(add);
            self.state.prologue_end = ending;
        }
        let mut present: IndexMap<String, bool> = IndexMap::new();
        let lexical = &mut self.state.lexical;
        let mut count = |name: &str, delta: i64| {
            if !present.contains_key(name) {
                present.insert(name.to_string(), lexical.contains_key(name));
            }
            let total = lexical.get(name).copied().unwrap_or(0) as i64 + delta;
            if total != 0 {
                lexical.insert(name.to_string(), total as usize);
            } else {
                lexical.shift_remove(name);
            }
        };
        for statement in candidates.iter().chain(removed.iter()) {
            if let Some(piece) = self.model.pieces.get(statement) {
                if let Some(top) = &piece.top {
                    let names: IndexSet<&String> = top.lexical.iter().map(|i| &i.name).collect();
                    for name in names {
                        count(name, -1);
                    }
                }
            }
        }
        for statement in &candidates {
            if tree.kind(*statement).is_statement() {
                let mut names: Vec<String> = lexically_declared_names(tree, &[*statement]).into_iter().collect();
                names.sort();
                for name in names {
                    count(&name, 1);
                }
            }
        }
        let flipped: HashSet<String> = present.iter().filter(|(n, before)| **before != self.state.lexical.contains_key(*n)).map(|(n, _)| n.clone()).collect();
        self.lexical_flipped = flipped.clone();
        self.lexical_names.note(root, self.state.lexical.keys().cloned().collect());
        for name in &flipped {
            if let Some(holders) = self.state.block_functions.get(name) {
                let units = self.model.units.as_ref().expect("units");
                let add: Vec<NodeId> = holders.iter().copied().filter(|s| units.holding(*s) == Some(root)).collect();
                candidates.extend(add);
            }
        }
        let mut rebuilt: Vec<NodeId> = candidates.iter().copied().filter(|s| !self.keeps_at_the_top(tree, *s)).collect();
        let mut keyed = Vec::new();
        for statement in rebuilt.drain(..) {
            let index = *self.model.top_index.get(&statement).ok_or_else(|| Error::Key("a statement not at the top".into()))?;
            keyed.push((index, statement));
        }
        keyed.sort_by_key(|(index, _)| *index);
        let mut tops = IndexMap::new();
        for (_, statement) in keyed {
            let top = self.top_declarations(tree, statement)?;
            tops.insert(statement, top);
        }
        Ok((tops, removed))
    }

    /// `script_scope`.
    pub fn script_scope(&mut self, tree: &JsTree, update: &UnitUpdate, tops: &IndexMap<NodeId, TopDeclarations>, removed: &[NodeId]) -> Result<ScopeId> {
        let root = self.model.root;
        let made = self.state.scope.is_none();
        let scope = match self.state.scope {
            Some(scope) => scope,
            None => {
                let scope = self.model.arena.new_scope(ScopeKind::Script, root, None);
                self.state.scope = Some(scope);
                scope
            }
        };
        self.script = Some(scope);
        self.growth.reopen(&self.model.arena, scope);
        self.model.node_scope.insert(root, scope);
        let mut names: IndexSet<String> = IndexSet::new();
        if self.model.file_kind().may_be_commonjs() {
            if made {
                names.extend(HOST_NAMES.iter().map(|s| s.to_string()));
            } else if self.lexical_flipped.contains("arguments") {
                names.insert("arguments".into());
            }
        }
        for statement in tops.keys().chain(removed.iter()) {
            let Some(top) = self.model.pieces.get(statement).and_then(|p| p.top.as_ref()) else { continue };
            for name in entries_of(top).into_keys() {
                let declarers = self.state.declaring.get_mut(&name).ok_or_else(|| Error::Key(name.clone()))?;
                declarers.shift_remove(statement);
                if declarers.is_empty() {
                    self.state.declaring.shift_remove(&name);
                }
                names.insert(name);
            }
        }
        for (statement, top) in tops {
            let entries = entries_of(top);
            for name in entries.keys() {
                names.insert(name.clone());
                self.state.declaring.entry(name.clone()).or_default().insert(*statement);
            }
            self.entries.insert(*statement, entries);
        }
        let listed = update.relisted.iter().find(|(u, _)| *u == root).map(|(_, l)| l.clone());
        if let Some(listed) = listed {
            if !self.model.pieces.is_empty() {
                let statements: Vec<NodeId> = self.units().nested_in(root).to_vec();
                let after: HashSet<NodeId> = statements.iter().copied().collect();
                let before: HashSet<NodeId> = listed.iter().copied().collect();
                let first: Vec<NodeId> = listed.iter().copied().filter(|s| after.contains(s)).collect();
                let second: Vec<NodeId> = statements.iter().copied().filter(|s| before.contains(s)).collect();
                if first.iter().zip(second.iter()).any(|(a, b)| a != b) {
                    self.state.unsorted = true;
                    for statement in &second {
                        let declared: Vec<String> = self.entries_at(*statement)?.keys().cloned().collect();
                        for name in declared {
                            if self.state.declaring.get(&name).map_or(0, |d| d.len()) > 1 {
                                names.insert(name);
                            }
                        }
                    }
                }
            }
        }
        for name in names {
            self.declare_script_name(tree, &name, false);
        }
        Ok(scope)
    }

    /// `_entries_at`.
    fn entries_at(&mut self, statement: NodeId) -> Result<&IndexMap<String, Vec<Entry>>> {
        if !self.entries.contains_key(&statement) {
            let top = self.model.pieces.get(&statement).and_then(|p| p.top.as_ref()).ok_or_else(|| Error::Key("a statement without declarations".into()))?;
            let entries = entries_of(top);
            self.entries.insert(statement, entries);
        }
        Ok(&self.entries[&statement])
    }

    /// `_declare_script_name`.
    fn declare_script_name(&mut self, tree: &JsTree, name: &str, stored: bool) {
        let _ = tree;
        if self.script_declared.contains(name) {
            return;
        }
        let scope = self.script.expect("the scope of the script");
        let file_kind = self.model.file_kind();
        let mut host: Option<(usize, BindingKind)> = None;
        if file_kind.may_be_commonjs() {
            if let Some(index) = COMMONJS_WRAPPER_PARAMETERS.iter().position(|p| *p == name) {
                host = Some((index, BindingKind::Param));
            } else if name == "arguments" && !self.state.lexical.contains_key(name) {
                host = Some((COMMONJS_WRAPPER_PARAMETERS.len(), BindingKind::Arguments));
            }
        }
        let mut placed: Vec<((u8, usize, usize), NodeId, Entry)> = Vec::new();
        let declaring: Vec<NodeId> = self.state.declaring.get(name).map(|d| d.iter().copied().collect()).unwrap_or_default();
        for statement in declaring {
            let index = self.model.top_index[&statement];
            let entries = match self.entries_at(statement) {
                Ok(entries) => entries.get(name).cloned().unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            for entry in entries {
                placed.push(((entry.category, index, entry.position), statement, entry));
            }
        }
        placed.sort_by_key(|item| item.0);
        if host.is_none() && !placed.iter().any(|(_, _, e)| e.category == HOISTED) {
            placed.retain(|(_, _, e)| e.category != INTO_ARGUMENTS);
        }
        let binding = self.model.arena[scope].bindings.get(name).copied();
        if host.is_none() && placed.is_empty() {
            self.script_declared.insert(name.to_string());
            if let Some(b) = binding {
                if self.model.arena[b].kind != BindingKind::ImplicitGlobal {
                    self.growth.withdraw(&mut self.model.arena, scope, name);
                }
            }
            self.state.firsts.remove(name);
            return;
        }
        let (first, kind) = match host {
            Some((index, kind)) => ((HOST, None, index), kind),
            None => {
                let (_, statement, entry) = &placed[0];
                ((entry.category, Some(*statement), entry.position), entry.kind)
            }
        };
        let declarations: Vec<NodeId> = placed.iter().map(|(_, _, e)| e.identifier).collect();
        if !stored {
            if let Some(b) = binding {
                let held = &self.model.arena[b];
                if held.kind == kind && held.declarations == declarations && self.state.firsts.get(name) == Some(&first) {
                    return;
                }
            }
        }
        self.script_declared.insert(name.to_string());
        if self.state.firsts.get(name) != Some(&first) {
            self.state.unsorted = true;
        }
        self.state.firsts.insert(name.to_string(), first);
        let binding = self.growth.declare_again(&mut self.model.arena, scope, name, kind);
        for (_, _, entry) in &placed {
            self.declare(scope, name, entry.kind, Some(entry.identifier), entry.names);
        }
        if host.is_some() {
            let b = &mut self.model.arena[binding];
            b.supplied_by_host = true;
            b.may_be_absent = file_kind != FileKind::Commonjs && declarations.is_empty();
        }
    }

    /// `walk`.
    pub fn walk(&mut self, tree: &JsTree, update: &UnitUpdate, script: ScopeId, tops: &IndexMap<NodeId, TopDeclarations>) -> Result<Walked> {
        for (statement, top) in tops {
            self.pieces.push(Some(OpenPiece::new(*statement, script, Some(top.clone()))));
            let index = self.pieces.len() - 1;
            self.run(tree, Start::Visit(*statement, script), Some(index))?;
        }
        let mut built: HashSet<NodeId> = self.pieces.iter().flatten().map(|p| p.unit).collect();
        let root = self.model.root;
        let mut renew: Vec<NodeId> = self.renew.iter().copied().collect();
        {
            let units = self.units();
            renew.sort_by_cached_key(|u| depth(units, *u));
        }
        for unit in renew {
            if built.contains(&unit) || unit == root {
                continue;
            }
            let Some(old) = self.model.pieces.get(&unit) else {
                return Err(Error::Value(format!("{} is new and stands in code kept as it was", tree.kind(unit).name())));
            };
            let standing = old.standing;
            let start = self.pieces.len();
            self.run(tree, Start::Alone(unit, standing), None)?;
            built.extend(self.pieces[start..].iter().flatten().map(|p| p.unit));
        }
        let script_names = self.state.lexical.clone();
        let prologue_end = self.prologue_end;
        let mut finished: IndexMap<NodeId, Piece> = IndexMap::new();
        for open in std::mem::take(&mut self.pieces).into_iter().flatten() {
            let piece = open.finished(tree, &script_names, prologue_end);
            finished.insert(piece.unit, piece);
        }
        let mut gone: IndexMap<NodeId, Piece> = IndexMap::new();
        for unit in finished.keys() {
            if let Some(old) = self.model.pieces.get(unit) {
                gone.insert(*unit, old.clone());
            }
        }
        for unit in &update.dropped {
            let old = self.model.pieces.shift_remove(unit).ok_or_else(|| Error::Key("a dropped unit without a piece".into()))?;
            gone.insert(*unit, old);
        }
        for (unit, piece) in &finished {
            self.model.pieces.insert(*unit, piece.clone());
        }
        self.growth.drop_scopes(gone.values().flat_map(|p| p.scopes.iter().copied()).collect::<Vec<_>>());
        self.forget(&finished, &gone, tops);
        self.settle_the_top(tree, update, script, &finished, &gone)?;
        for piece in finished.values() {
            for (binding, declaration) in &piece.declarations {
                self.growth.of(*binding).declarations.push(*declaration);
            }
        }
        for (binding, store) in self.model.misdirected_stores(&finished, &gone) {
            if let Some(grown) = self.growth.declared_mut(binding) {
                grown.stored_elsewhere.insert(store);
            }
        }
        let moved = self.model.reordered(tree, update, &finished, &gone);
        self.growth.copies = self.model.copies_in_order(tree, &finished, &gone, &moved);
        let mut received: Vec<CopyId> = Vec::new();
        for piece in finished.values() {
            for copy in piece.own_copies() {
                let (block, var) = (self.model.arena[copy].block, self.model.arena[copy].var);
                if let Some(grown) = self.growth.declared_mut(block) {
                    grown.copies_made.push(copy);
                }
                if self.model.arena[var].scope != script {
                    if let Some(grown) = self.growth.declared_mut(var) {
                        grown.copies_received.push(copy);
                        received.push(copy);
                    }
                }
            }
        }
        if !self.script_declared.is_empty() {
            for copy in self.model.copies_at_the_top() {
                let var = self.model.arena[copy].var;
                if let Some(grown) = self.growth.declared_mut(var) {
                    grown.copies_received.push(copy);
                    received.push(copy);
                }
            }
        }
        self.settle_conditional_copies(tree, &received);
        let mut settled: IndexMap<ScopeId, Vec<ScopeEntry>> = IndexMap::new();
        for (unit, piece) in &finished {
            for scope in &piece.scopes {
                settled.insert(*scope, piece.entries.get(scope).cloned().unwrap_or_default());
            }
            let standing = piece.standing;
            if settled.contains_key(&standing) || standing == script || opens_as_before(*unit, standing, &self.model.pieces, &gone)? {
                continue;
            }
            let units = self.units();
            let mut opener = units.holding(*unit);
            while let Some(o) = opener {
                if self.model.pieces.get(&o).is_some_and(|p| p.scopes.contains(&standing)) {
                    break;
                }
                opener = units.holding(o);
            }
            if let Some(o) = opener {
                let entries = self.model.pieces[&o].entries.get(&standing).cloned().unwrap_or_default();
                settled.insert(standing, entries);
            }
        }
        let pieces = &self.model.pieces;
        settle_children(&mut self.model.arena, &|u| pieces.get(&u), settled.into_iter().collect())?;
        Ok(Walked { built: finished, gone, moved })
    }

    /// `_settle_the_top`.
    fn settle_the_top(
        &mut self,
        tree: &JsTree,
        update: &UnitUpdate,
        script: ScopeId,
        built: &IndexMap<NodeId, Piece>,
        gone: &IndexMap<NodeId, Piece>,
    ) -> Result<()> {
        let root = self.model.root;
        let mut joined = update.relisted.iter().any(|(u, _)| *u == root) || self.state.children.is_empty();
        for (unit, piece) in gone {
            if piece.top.is_none() {
                continue;
            }
            if built.get(unit).is_none_or(|b| b.top.is_none()) {
                self.state.children.remove(unit);
            }
            for name in &piece.block_functions {
                let holders = self.state.block_functions.get_mut(name).ok_or_else(|| Error::Key(name.clone()))?;
                holders.shift_remove(unit);
                if holders.is_empty() {
                    self.state.block_functions.shift_remove(name);
                }
            }
        }
        let mut statements: IndexSet<NodeId> = IndexSet::new();
        for (unit, piece) in built {
            if piece.top.is_some() {
                let mut names: Vec<&String> = piece.block_functions.iter().collect();
                names.sort();
                for name in names {
                    self.state.block_functions.entry(name.clone()).or_default().insert(*unit);
                }
            }
            if piece.standing != script {
                continue;
            }
            let units = self.units();
            let mut statement = *unit;
            while let Some(holder) = units.holding(statement) {
                if holder == root {
                    break;
                }
                statement = holder;
            }
            if self.state.children.contains_key(&statement) && opens_as_before(*unit, script, &self.model.pieces, gone)? {
                continue;
            }
            statements.insert(statement);
        }
        for statement in statements {
            let pieces = &self.model.pieces;
            let opened = opened_in(&|u| pieces.get(&u), script, &[ScopeEntry::Region(statement)])?;
            if self.state.children.get(&statement) != Some(&opened) {
                self.state.children.insert(statement, opened);
                joined = true;
            }
        }
        if joined {
            let mut children = Vec::new();
            for statement in self.units().nested_in(root) {
                let opened = self.state.children.get(statement).ok_or_else(|| Error::Key("a statement whose scopes are not known".into()))?;
                children.extend(opened.iter().copied());
            }
            self.model.arena[script].children = children;
        }
        let mut names: Vec<String> = Vec::new();
        for piece in gone.values().chain(built.values()) {
            if piece.top.is_none() {
                continue;
            }
            for (binding, _) in &piece.misdirected {
                if self.model.arena[*binding].scope == script {
                    names.push(self.model.arena[*binding].name.clone());
                }
            }
            for copy in piece.own_copies() {
                let var = self.model.arena[copy].var;
                if self.model.arena[var].scope == script {
                    names.push(self.model.arena[var].name.clone());
                }
            }
        }
        for name in names {
            self.declare_script_name(tree, &name, true);
        }
        Ok(())
    }

    /// `_run`.
    fn run(&mut self, tree: &JsTree, start: Start, piece: Option<usize>) -> Result<()> {
        self.piece = piece;
        let first = match start {
            Start::Visit(node, scope) => self.visit(tree, node, scope)?,
            Start::Alone(unit, standing) => self.visit_alone(tree, unit, standing)?,
        };
        let mut stack: Vec<(Ops, Vec<Option<usize>>)> = vec![(first, vec![piece])];
        while let Some((ops, pieces)) = stack.last_mut() {
            self.piece = *pieces.last().expect("a piece slot");
            let Some(op) = ops.pop_front() else {
                stack.pop();
                continue;
            };
            match op {
                Op::Enter(unit, standing) => {
                    let current = *pieces.last().expect("a piece slot");
                    if current.is_some_and(|c| self.pieces[c].as_ref().is_some_and(|p| p.unit == unit)) {
                        pieces.push(current);
                    } else {
                        self.nest(tree, unit, standing)?;
                        self.pieces.push(Some(OpenPiece::new(unit, standing, None)));
                        pieces.push(Some(self.pieces.len() - 1));
                    }
                }
                Op::Leave => {
                    pieces.pop();
                }
                Op::Child(child, scope) => {
                    let current = self.piece;
                    let ops = self.visit(tree, child, scope)?;
                    stack.push((ops, vec![current]));
                }
                Op::Then(step) => {
                    let more = self.step(tree, step)?;
                    let (ops, _) = stack.last_mut().expect("the frame of the step");
                    for op in more.into_iter().rev() {
                        ops.push_front(op);
                    }
                }
            }
        }
        self.piece = None;
        Ok(())
    }

    /// `_forget`.
    fn forget(&mut self, built: &IndexMap<NodeId, Piece>, gone: &IndexMap<NodeId, Piece>, tops: &IndexMap<NodeId, TopDeclarations>) {
        let mut nodes: HashSet<NodeId> = HashSet::new();
        let mut declarations: HashSet<NodeId> = HashSet::new();
        let mut stores: HashSet<NodeId> = HashSet::new();
        for piece in built.values() {
            nodes.extend(piece.walk_nodes());
            declarations.extend(piece.declarations.iter().map(|(_, d)| *d));
            stores.extend(piece.misdirected.iter().map(|(_, s)| *s));
        }
        for top in tops.values() {
            for item in top.hoisted.iter().chain(top.imported.iter()).chain(top.lexical.iter()) {
                declarations.insert(item.identifier);
            }
            declarations.extend(top.into_arguments.iter().copied());
        }
        let model = &mut *self.model;
        for old in gone.values() {
            for node in old.walk_nodes() {
                if !nodes.contains(&node) {
                    model.node_scope.remove(&node);
                }
            }
            let mut dropped: Vec<NodeId> = old.declarations.iter().map(|(_, d)| *d).collect();
            if let Some(top) = &old.top {
                dropped.extend(top.hoisted.iter().chain(top.imported.iter()).chain(top.lexical.iter()).map(|i| i.identifier));
                dropped.extend(top.into_arguments.iter().copied());
            }
            for declaration in dropped {
                if !declarations.contains(&declaration) {
                    model.binding_of.remove(&declaration);
                }
            }
            for (_, store) in &old.misdirected {
                if !stores.contains(store) {
                    model.misdirected.remove(store);
                }
            }
        }
    }

    /// `_settle_conditional_copies`.
    fn settle_conditional_copies(&mut self, tree: &JsTree, copies: &[CopyId]) {
        for copy in copies {
            let (var, conditional) = (self.model.arena[*copy].var, self.model.arena[*copy].conditional);
            if !conditional || self.model.arena[var].may_be_absent {
                continue;
            }
            let Some(grown) = self.growth.declared(var) else { continue };
            let copied: HashSet<Option<NodeId>> = grown
                .copies_received
                .iter()
                .map(|r| match tree.kind(self.model.arena[*r].declaration) {
                    Js::FunctionDeclaration { id, .. } => *id,
                    _ => None,
                })
                .collect();
            if grown.declarations.iter().all(|site| copied.contains(&Some(*site))) {
                self.model.arena[var].may_be_absent = true;
            }
        }
    }

    fn map(&mut self, node: NodeId, scope: ScopeId) {
        self.model.node_scope.insert(node, scope);
    }

    /// `_new_scope`.
    fn new_scope(&mut self, kind: ScopeKind, node: NodeId, parent: ScopeId) -> ScopeId {
        let mut before = None;
        if let Some(index) = self.piece {
            let unit = self.pieces[index].as_ref().expect("an open piece").unit;
            if let Some(old) = self.model.pieces.get(&unit) {
                let arena = &self.model.arena;
                let opened = self
                    .scopes_before
                    .entry(unit)
                    .or_insert_with(|| old.scopes.iter().map(|s| ((arena[*s].node, arena[*s].kind), *s)).collect());
                before = opened.get(&(node, kind)).copied();
            }
        }
        let scope = self.growth.scope(&mut self.model.arena, kind, node, Some(parent), before);
        if let Some(index) = self.piece {
            let piece = self.open(index);
            piece.scopes.push(scope);
            piece.entries.entry(parent).or_default().push(ScopeEntry::Scope(scope));
        }
        scope
    }

    /// `_declare`.
    fn declare(&mut self, scope: ScopeId, name: &str, kind: BindingKind, decl_id: Option<NodeId>, names: bool) -> BindingId {
        let binding = self.growth.binding(&mut self.model.arena, scope, name, kind);
        if let Some(decl_id) = decl_id {
            if names {
                self.model.binding_of.insert(decl_id, binding);
            }
            match self.piece {
                Some(index) => self.open(index).declarations.push((binding, decl_id)),
                None => self.growth.of(binding).declarations.push(decl_id),
            }
        }
        binding
    }

    /// `_hoisted`.
    fn hoisted(&mut self, tree: &JsTree, stmts: &[NodeId], home: NodeId) -> (Vec<TopDeclaration>, Vec<NodeId>) {
        let mut hoisted = Vec::new();
        let mut into_arguments = Vec::new();
        let file_kind = self.model.file_kind();
        for node in walk_skipping_functions(tree, stmts) {
            match tree.kind(node) {
                Js::VariableDeclaration { declarations, kind: VarKind::Var } => {
                    for decl in declarations {
                        if let Js::VariableDeclarator { id, .. } = tree.kind(*decl) {
                            for ident in pattern_identifiers(tree, *id) {
                                hoisted.push(TopDeclaration::new(name_of(tree, ident), BindingKind::Var, ident));
                            }
                        }
                    }
                }
                Js::FunctionDeclaration { id: Some(id), .. } => {
                    let id = *id;
                    let Some(target) = annex_b_target(tree, node, file_kind, Some(&mut self.lexical_names)) else { continue };
                    if target.home != home {
                        continue;
                    }
                    if target.own_arguments {
                        into_arguments.push(id);
                    } else {
                        let held = statement_list_holding(tree, node);
                        let copied = held.is_none_or(|h| !hoists_its_functions(tree, h));
                        let mut item = TopDeclaration::new(name_of(tree, id), BindingKind::Function, id);
                        item.copied = copied;
                        hoisted.push(item);
                    }
                }
                _ => {}
            }
        }
        (hoisted, into_arguments)
    }

    /// `_hoist`.
    fn hoist(&mut self, tree: &JsTree, stmts: &[NodeId], func_scope: ScopeId) {
        let home = self.model.arena[func_scope].node;
        let (hoisted, into_arguments) = self.hoisted(tree, stmts, home);
        for item in hoisted {
            self.declare(func_scope, &item.name, item.kind, Some(item.identifier), !item.copied);
        }
        if into_arguments.is_empty() {
            return;
        }
        if let Some(own) = own_arguments(&self.model.arena, func_scope, home) {
            let own_scope = self.model.arena[own].scope;
            for name in into_arguments {
                self.declare(own_scope, "arguments", BindingKind::Arguments, Some(name), false);
            }
        }
    }

    /// `_lexical`.
    fn lexical(&mut self, tree: &JsTree, stmts: &[NodeId], in_var_scope: bool) -> Vec<TopDeclaration> {
        let mut lexical = Vec::new();
        let file_kind = self.model.file_kind();
        for stmt in stmts {
            let mut stmt = declaration_under_export(tree, Some(*stmt));
            while let Some(Js::LabeledStatement { body, .. }) = stmt.map(|s| tree.kind(s)) {
                stmt = declaration_under_export(tree, *body);
            }
            let Some(stmt) = stmt else { continue };
            match tree.kind(stmt) {
                Js::VariableDeclaration { declarations, kind } if matches!(kind, VarKind::Let | VarKind::Const) => {
                    let kind = if *kind == VarKind::Let { BindingKind::Let } else { BindingKind::Const };
                    for decl in declarations {
                        if let Js::VariableDeclarator { id, .. } = tree.kind(*decl) {
                            for ident in pattern_identifiers(tree, *id) {
                                lexical.push(TopDeclaration::new(name_of(tree, ident), kind, ident));
                            }
                        }
                    }
                }
                Js::ClassDeclaration { id: Some(id), .. } => {
                    lexical.push(TopDeclaration::new(name_of(tree, *id), BindingKind::Class, *id));
                }
                Js::FunctionDeclaration { id: Some(id), .. } => {
                    let id = *id;
                    let target = annex_b_target(tree, stmt, file_kind, Some(&mut self.lexical_names));
                    if let Some(t) = &target {
                        if !t.own_arguments && in_var_scope {
                            continue;
                        }
                    }
                    let mut item = TopDeclaration::new(name_of(tree, id), BindingKind::Function, id);
                    item.declaration = Some(stmt);
                    item.target = target;
                    lexical.push(item);
                }
                _ => {}
            }
        }
        lexical
    }

    /// `_declare_lexical`.
    fn declare_lexical(&mut self, lexical: Vec<TopDeclaration>, scope: ScopeId) -> Result<()> {
        for item in lexical {
            let binding = self.declare(scope, &item.name, item.kind, Some(item.identifier), true);
            let (Some(declaration), Some(target)) = (item.declaration, item.target) else { continue };
            let var = if target.own_arguments {
                own_arguments(&self.model.arena, scope, target.home)
            } else {
                copy_target(&self.model.arena, scope, target.home, &item.name)
            };
            let Some(var) = var else { continue };
            let conditional = self.model.file_kind() == FileKind::CommonjsOrEsModule;
            let Some(index) = self.piece else {
                return Err(Error::Value("a copy Annex B makes is made outside the code of a unit".into()));
            };
            let copy = self.model.arena.new_copy(declaration, binding, var, conditional);
            self.open(index).copies.push(PartItem::Copy(copy));
        }
        Ok(())
    }

    /// `_collect_lexical`.
    fn collect_lexical(&mut self, tree: &JsTree, stmts: &[NodeId], scope: ScopeId) -> Result<()> {
        let in_var_scope = self.model.arena[scope].is_var_scope();
        let lexical = self.lexical(tree, stmts, in_var_scope);
        self.declare_lexical(lexical, scope)
    }

    /// `_file_misdirected_stores`.
    fn file_misdirected_stores(&mut self, tree: &JsTree, declaration: NodeId, scope: ScopeId) {
        let arena = &self.model.arena;
        let mut cursor = Some(scope);
        let mut between = false;
        while let Some(c) = cursor {
            if arena[c].is_var_scope() {
                break;
            }
            if matches!(arena[c].kind, ScopeKind::Catch | ScopeKind::With) {
                between = true;
                break;
            }
            cursor = arena[c].parent;
        }
        if !between {
            return;
        }
        let Js::VariableDeclaration { declarations, .. } = tree.kind(declaration) else { return };
        for declarator in declarations.clone() {
            let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { continue };
            if init.is_none() && !loop_head_assigns(tree, declarator) {
                continue;
            }
            for ident in pattern_identifiers(tree, *id) {
                let Some(declared) = self.model.binding_of.get(&ident).copied() else { continue };
                let reached = self.model.lookup(tree, &name_of(tree, ident), Some(scope), false, &[]);
                if reached == Some(declared) {
                    continue;
                }
                self.model.misdirected.insert(ident, reached);
                if let Some(index) = self.piece {
                    self.open(index).misdirected.push((declared, ident));
                }
            }
        }
    }

    /// `_visit`: the code of the visit up to its first `yield`, and what is left.
    fn visit(&mut self, tree: &JsTree, node: NodeId, scope: ScopeId) -> Result<Ops> {
        self.map(node, scope);
        let kind = tree.kind(node);
        if let Js::VariableDeclaration { kind: VarKind::Var, .. } = kind {
            self.file_misdirected_stores(tree, node, scope);
        }
        let mut ops = Ops::new();
        match kind {
            Js::FunctionDeclaration { .. } if tree.parent(node).is_some_and(|p| matches!(tree.kind(p), Js::IfStatement { .. })) => {
                let bscope = self.new_scope(ScopeKind::Block, node, scope);
                self.map(node, bscope);
                self.collect_lexical(tree, &[node], bscope)?;
                return self.visit_function(tree, node, bscope);
            }
            Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => {
                return self.visit_function(tree, node, scope);
            }
            Js::BlockStatement { body, .. } => {
                let body = body.clone();
                let bscope = self.new_scope(ScopeKind::Block, node, scope);
                self.collect_lexical(tree, &body, bscope)?;
                ops.extend(body.into_iter().map(|s| Op::Child(s, bscope)));
            }
            Js::ForStatement { init, test, update, body } => {
                let parts = [*init, *test, *update, *body];
                let mut inner = scope;
                if let Some(init) = *init {
                    if matches!(tree.kind(init), Js::VariableDeclaration { kind: VarKind::Let | VarKind::Const, .. }) {
                        inner = self.new_scope(ScopeKind::Block, node, scope);
                        self.collect_lexical(tree, &[init], inner)?;
                    }
                }
                ops.extend(parts.into_iter().flatten().map(|p| Op::Child(p, inner)));
            }
            Js::ForInStatement { left, right, body } | Js::ForOfStatement { left, right, body, .. } => {
                let (left, right, body) = (*left, *right, *body);
                let mut inner = scope;
                if let Some(l) = left {
                    if matches!(tree.kind(l), Js::VariableDeclaration { kind: VarKind::Let | VarKind::Const, .. }) {
                        inner = self.new_scope(ScopeKind::Block, node, scope);
                        self.collect_lexical(tree, &[l], inner)?;
                    }
                }
                ops.extend([right, left, body].into_iter().flatten().map(|p| Op::Child(p, inner)));
            }
            Js::SwitchStatement { discriminant, .. } => {
                if let Some(d) = *discriminant {
                    ops.push_back(Op::Child(d, scope));
                }
                ops.push_back(Op::Then(Step::SwitchBody { node, enclosing: scope }));
            }
            Js::CatchClause { param, body } => {
                let (param, body) = (*param, *body);
                let cscope = self.new_scope(ScopeKind::Catch, node, scope);
                if let Some(p) = param {
                    for ident in pattern_identifiers(tree, Some(p)) {
                        self.declare(cscope, &name_of(tree, ident), BindingKind::Catch, Some(ident), true);
                    }
                    if pattern_binds_unread_names(tree, Some(p)) {
                        self.model.arena[cscope].is_dynamic = true;
                    }
                    ops.push_back(Op::Child(p, cscope));
                }
                if let Some(b) = body {
                    ops.push_back(Op::Child(b, cscope));
                }
            }
            Js::WithStatement { object, .. } => {
                if let Some(o) = *object {
                    ops.push_back(Op::Child(o, scope));
                }
                ops.push_back(Op::Then(Step::WithBody { node, enclosing: scope }));
            }
            Js::ClassDeclaration { decorators, .. } | Js::ClassExpression { decorators, .. } => {
                ops.extend(decorators.iter().map(|d| Op::Child(*d, scope)));
                ops.push_back(Op::Then(Step::ClassBody { node, enclosing: scope }));
            }
            Js::StaticBlock { .. } => return self.visit_static_block(tree, node, scope),
            Js::PropertyDefinition { .. } => {
                ops.push_back(Op::Then(Step::FieldFrom { node, enclosing: scope, index: 0 }));
            }
            _ => {
                ops.extend(tree.children(node).into_iter().map(|c| Op::Child(c, scope)));
            }
        }
        Ok(ops)
    }

    /// `_visit_function` up to its `_Enter`.
    fn visit_function(&mut self, tree: &JsTree, node: NodeId, enclosing: ScopeId) -> Result<Ops> {
        if let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(node) {
            let id = *id;
            self.map(id, enclosing);
        }
        if self.keeps(tree, node, enclosing) {
            self.nest(tree, node, enclosing)?;
            return Ok(Ops::new());
        }
        Ok(Ops::from([Op::Enter(node, enclosing), Op::Then(Step::FunctionBody { node, enclosing })]))
    }

    /// `_visit_static_block` up to its `_Enter`.
    fn visit_static_block(&mut self, tree: &JsTree, node: NodeId, enclosing: ScopeId) -> Result<Ops> {
        if self.keeps(tree, node, enclosing) {
            self.nest(tree, node, enclosing)?;
            return Ok(Ops::new());
        }
        Ok(Ops::from([Op::Enter(node, enclosing), Op::Then(Step::StaticBody { node, enclosing })]))
    }

    /// `_visit_alone`.
    fn visit_alone(&mut self, tree: &JsTree, unit: NodeId, standing: ScopeId) -> Result<Ops> {
        match tree.kind(unit) {
            Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => {
                self.visit_function(tree, unit, standing)
            }
            Js::StaticBlock { .. } => self.visit_static_block(tree, unit, standing),
            Js::PropertyDefinition { value: Some(value), .. } => Ok(Ops::from([
                Op::Enter(unit, standing),
                Op::Then(Step::Initializer { node: unit, value: *value, enclosing: standing }),
                Op::Leave,
            ])),
            kind => Err(Error::Type(format!("{} is no unit nested in code", kind.name()))),
        }
    }

    /// The code of a visit between two of its yields.
    fn step(&mut self, tree: &JsTree, step: Step) -> Result<Ops> {
        let mut ops = Ops::new();
        match step {
            Step::FunctionBody { node, enclosing } => {
                let kind = tree.kind(node);
                let (fid, params, body) = match kind {
                    Js::FunctionExpression { id, params, body, .. } => (*id, params.clone(), *body),
                    Js::FunctionDeclaration { params, body, .. } | Js::ArrowFunctionExpression { params, body, .. } => (None, params.clone(), *body),
                    _ => (None, Vec::new(), None),
                };
                let is_expression = matches!(kind, Js::FunctionExpression { .. });
                let is_arrow = matches!(kind, Js::ArrowFunctionExpression { .. });
                let split = has_parameter_expressions(tree, node);
                let mut outer = enclosing;
                if split && is_expression {
                    if let Some(id) = fid {
                        outer = self.new_scope(ScopeKind::Name, node, outer);
                        self.declare(outer, &name_of(tree, id), BindingKind::FuncName, Some(id), true);
                        self.map(id, outer);
                    }
                }
                let pscope = if split { Some(self.new_scope(ScopeKind::Params, node, outer)) } else { None };
                let fscope = self.new_scope(ScopeKind::Function, node, pscope.unwrap_or(outer));
                let pscope_or_f = pscope.unwrap_or(fscope);
                if let Some(p) = pscope {
                    self.model.arena[p].function_body = Some(fscope);
                    if outer != enclosing {
                        self.model.arena[outer].function_body = Some(fscope);
                    }
                }
                if !split && is_expression {
                    if let Some(id) = fid {
                        self.declare(fscope, &name_of(tree, id), BindingKind::FuncName, Some(id), true);
                        self.map(id, fscope);
                    }
                }
                for param in &params {
                    for ident in pattern_identifiers(tree, Some(*param)) {
                        self.declare(pscope_or_f, &name_of(tree, ident), BindingKind::Param, Some(ident), true);
                    }
                    if pattern_binds_unread_names(tree, Some(*param)) {
                        self.model.arena[pscope_or_f].is_dynamic = true;
                    }
                }
                if !is_arrow {
                    self.declare(pscope_or_f, "arguments", BindingKind::Arguments, None, true);
                }
                let block = body.and_then(|b| if let Js::BlockStatement { body, .. } = tree.kind(b) { Some(body.clone()) } else { None });
                if let Some(stmts) = &block {
                    self.hoist(tree, stmts, fscope);
                    self.collect_lexical(tree, stmts, fscope)?;
                    note_entry_copies(&mut self.model.arena, fscope, pscope_or_f);
                }
                ops.extend(params.iter().map(|p| Op::Child(*p, pscope_or_f)));
                match block {
                    Some(stmts) => {
                        self.map(body.expect("a body"), fscope);
                        ops.extend(stmts.into_iter().map(|s| Op::Child(s, fscope)));
                    }
                    None => {
                        if let Some(b) = body {
                            ops.push_back(Op::Child(b, fscope));
                        }
                    }
                }
            }
            Step::SwitchBody { node, enclosing } => {
                let sscope = self.new_scope(ScopeKind::Block, node, enclosing);
                let Js::SwitchStatement { cases, .. } = tree.kind(node) else { return Ok(ops) };
                let cases: Vec<NodeId> = cases.iter().copied().filter(|c| matches!(tree.kind(*c), Js::SwitchCase { .. })).collect();
                for case in &cases {
                    if let Js::SwitchCase { body, .. } = tree.kind(*case) {
                        let body = body.clone();
                        self.collect_lexical(tree, &body, sscope)?;
                    }
                }
                for case in cases {
                    self.map(case, sscope);
                    if let Js::SwitchCase { test, body } = tree.kind(case) {
                        if let Some(t) = test {
                            ops.push_back(Op::Child(*t, sscope));
                        }
                        ops.extend(body.iter().map(|s| Op::Child(*s, sscope)));
                    }
                }
            }
            Step::WithBody { node, enclosing } => {
                let wscope = self.new_scope(ScopeKind::With, node, enclosing);
                self.model.arena[wscope].is_dynamic = true;
                if let Js::WithStatement { body: Some(b), .. } = tree.kind(node) {
                    ops.push_back(Op::Child(*b, wscope));
                }
            }
            Step::ClassBody { node, enclosing } => {
                let cscope = self.new_scope(ScopeKind::Class, node, enclosing);
                let (id, super_class, body, is_expression) = match tree.kind(node) {
                    Js::ClassExpression { id, super_class, body, .. } => (*id, *super_class, *body, true),
                    Js::ClassDeclaration { id, super_class, body, .. } => (*id, *super_class, *body, false),
                    _ => (None, None, None, false),
                };
                if is_expression {
                    if let Some(id) = id {
                        self.declare(cscope, &name_of(tree, id), BindingKind::Class, Some(id), true);
                        self.map(id, cscope);
                    }
                }
                if let Some(s) = super_class {
                    ops.push_back(Op::Child(s, cscope));
                }
                if !is_expression {
                    if let Some(id) = id {
                        self.map(id, enclosing);
                    }
                }
                if let Some(b) = body {
                    self.map(b, cscope);
                    if let Js::ClassBody { body: members, .. } = tree.kind(b) {
                        ops.extend(members.iter().map(|m| Op::Child(*m, cscope)));
                    }
                }
            }
            Step::FieldFrom { node, enclosing, index } => {
                let children = tree.children(node);
                let Some(child) = children.get(index).copied() else { return Ok(ops) };
                let next = Op::Then(Step::FieldFrom { node, enclosing, index: index + 1 });
                if !evaluated_later(tree, node, child) {
                    ops.push_back(Op::Child(child, enclosing));
                } else if self.keeps(tree, node, enclosing) {
                    self.nest(tree, node, enclosing)?;
                } else {
                    ops.push_back(Op::Enter(node, enclosing));
                    ops.push_back(Op::Then(Step::Initializer { node, value: child, enclosing }));
                    ops.push_back(Op::Leave);
                }
                ops.push_back(next);
            }
            Step::Initializer { node, value, enclosing } => {
                let scope = self.new_scope(ScopeKind::Field, node, enclosing);
                ops.push_back(Op::Child(value, scope));
            }
            Step::StaticBody { node, enclosing } => {
                let sscope = self.new_scope(ScopeKind::StaticBlock, node, enclosing);
                let body = match tree.kind(node) {
                    Js::StaticBlock { body, .. } => body.clone(),
                    _ => Vec::new(),
                };
                self.hoist(tree, &body, sscope);
                self.collect_lexical(tree, &body, sscope)?;
                ops.extend(body.into_iter().map(|s| Op::Child(s, sscope)));
            }
        }
        Ok(ops)
    }
}

/// `_imported`.
fn imported(tree: &JsTree, stmts: &[NodeId]) -> Vec<TopDeclaration> {
    let mut imported = Vec::new();
    for stmt in stmts {
        let Js::ImportDeclaration { specifiers, .. } = tree.kind(*stmt) else { continue };
        for spec in specifiers {
            let local = match tree.kind(*spec) {
                Js::ErrorNode { .. } => continue,
                Js::ImportSpecifier { local, .. } | Js::ImportDefaultSpecifier { local } | Js::ImportNamespaceSpecifier { local } => *local,
                _ => None,
            };
            if let Some(local) = local {
                if matches!(tree.kind(local), Js::Identifier { .. }) {
                    imported.push(TopDeclaration::new(name_of(tree, local), BindingKind::Import, local));
                }
            }
        }
    }
    imported
}

/// `_note_entry_copies`.
fn note_entry_copies(arena: &mut Arena, fscope: ScopeId, params: ScopeId) {
    if params == fscope {
        return;
    }
    let marked: Vec<BindingId> = arena[fscope]
        .bindings
        .iter()
        .filter(|(name, b)| arena[**b].kind == BindingKind::Var && arena[params].bindings.contains_key(*name))
        .map(|(_, b)| *b)
        .collect();
    for b in marked {
        arena[b].written_at_entry = true;
    }
}

/// `_own_arguments`.
fn own_arguments(arena: &Arena, scope: ScopeId, home: NodeId) -> Option<BindingId> {
    if let Some(var) = copy_target(arena, scope, home, "arguments") {
        return Some(var);
    }
    let mut cursor = Some(scope);
    while let Some(c) = cursor {
        if arena[c].node == home {
            if let Some(own) = arena[c].bindings.get("arguments") {
                if arena[*own].kind == BindingKind::Arguments {
                    return Some(*own);
                }
            }
        }
        cursor = arena[c].parent;
    }
    None
}

/// `_copy_target`.
fn copy_target(arena: &Arena, scope: ScopeId, home: NodeId, name: &str) -> Option<BindingId> {
    let mut cursor = Some(scope);
    while let Some(c) = cursor {
        let s = &arena[c];
        if s.node == home && s.is_var_scope() && s.kind != ScopeKind::Params {
            return s.bindings.get(name).copied();
        }
        cursor = s.parent;
    }
    None
}

#[cfg(test)]
#[path = "pieces_tests.rs"]
mod tests;
