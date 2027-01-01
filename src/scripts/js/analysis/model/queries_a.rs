//! `SemanticModel` methods, lines 5334-7302 of `refinery.lib.scripts.js.analysis.model`
//! (wave 2, W2-queries-a): resolution, references, the read paths that note the code around
//! names, the questions whether evaluating something may throw, function names, the values a
//! binding holds, the calls the text shows, and the unit bookkeeping (`unit_of`, `_outside`).
//!
//! Port notes:
//! - Every method takes the tree explicitly (`&JsTree`), also where the reference reads none,
//!   so that call sites look alike. `evaluation_cannot_throw` recurses in the reference over
//!   parentheses, comma operands and assignment chains; its frames are not counted (see there).
//! - `@read_path` decorators are the calls of `binding::noted` / `binding::noted_node` /
//!   `reads::enter_read_path` at the top of the method; a read path naming no subject, no facts
//!   and not `WHOLE` notes nothing (the reference returns the function undecorated), so it has no
//!   call here.
//! - Generators of the reference are collected into `Vec`s: every caller consumes them whole and
//!   nothing they read changes while they run.
//! - Python sets of bindings or units whose order the reference takes from memory addresses are
//!   `IndexSet`s in the order the groups are read; every caller tests membership or builds notes
//!   that compare as sets.

use std::collections::{HashMap, HashSet};

use indexmap::{IndexMap, IndexSet};

use super::binding::{
    crosses_dynamic_scope, noted, noted_node, where_it_stores, BindingId, BindingKind, CopyId, DeclarationStore, FunctionNames, JsModel, Role,
    ScopeId, ScopeKind,
};
use super::facts::FOLLOWED;
use super::free::{
    constructed_class, copy_made_by, copy_received_by, declaration_named_by, declared_parameter, enclosing_member_access, enclosing_operator,
    is_constructed_or_invoked, is_use_position, loop_head_assigns, names_read_in, read_is_only_tested, reached, reference_role, stored_value,
    strict_at, tolerates_unresolvable, written_in_a_literal,
};
use super::free_b::{
    a_store_cannot_refuse, constructed_without_its_name, extended_by, forwarded_operands, invocation, passed_at, stored_values, stores_whole,
    super_calls, timer_callee_name, ShownCall, Way,
};
use super::semantic::SemanticModel;
use super::units::{ReferenceGroup, UseList};
use crate::scripts::base::units::{covering_unit, UnitTree};
use crate::scripts::js::frames;
use crate::scripts::base::{Kind, NodeId, SlotKind};
use crate::scripts::js::analysis::changes::{Fact, ModelChange, ProgramFact};
use crate::scripts::js::analysis::evaluation::evaluated_later;
use crate::scripts::js::analysis::reads::{self, new_notes, Notes, ReadKind, Subject};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::builtins::OBJECT_PROTOTYPE_MEMBERS;
use crate::scripts::js::keys::{code_texts, expression_key, key_text, unheld, ArgumentTexts, Names};
use crate::scripts::js::model::{stands_in_a_with_body, strip_parens, value_is_discarded, Js, JsTree, PropertyKind};
use crate::scripts::js::strict::joins_directive_prologue;

/// The callback `store_cannot_throw` of `statement_cannot_throw` / `evaluation_cannot_throw`: it
/// vouches for a store (`JsAssignmentExpression`) its caller holds a proof for.
pub type StoreVouch<'a, 'b> = Option<&'a mut (dyn FnMut(&JsTree, NodeId) -> bool + 'b)>;

/// A call's parameter-to-argument map (`values_at_call`): `dict[Binding | None, Node | None]`.
pub type ArgumentMap = HashMap<Option<BindingId>, Option<NodeId>>;

fn is_identifier(tree: &JsTree, node: Option<NodeId>) -> bool {
    matches!(node.map(|n| tree.kind(n)), Some(Js::Identifier { .. }))
}

fn identifier_name(tree: &JsTree, node: NodeId) -> &str {
    tree.kind(node).identifier_name().unwrap_or("")
}

fn note_facts(kind: ReadKind, facts: &[ProgramFact]) {
    let facts: Vec<Fact> = facts.iter().map(|f| Fact::Program(*f)).collect();
    let _ = reads::enter_read_path::<JsModel>(kind, None, &facts);
}

fn note_whole() {
    let _ = reads::enter_read_path::<JsModel>(ReadKind::Whole, None, &[]);
}

fn call_arguments(tree: &JsTree, call: NodeId) -> Vec<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    }
}

fn way(binding: BindingId, nodes: Vec<NodeId>, alone: Option<NodeId>) -> Way {
    Way { binding, nodes, alone, unkeyed: HashSet::new() }
}

impl SemanticModel {
    /// `knows`: whether the model was built over `node`.
    pub fn knows(&self, node: NodeId) -> bool {
        self.node_scope.contains_key(&node)
    }

    /// `function_scope`: the scope a function (or the script) introduces for its body.
    pub fn function_scope(&self, tree: &JsTree, func: NodeId) -> Option<ScopeId> {
        if matches!(tree.kind(func), Js::Script { .. }) {
            return Some(self.root_scope);
        }
        // `getattr(func, 'body', None)`: a node whose `body` is a list (a block, a static block,
        // a class body) makes the reference look a list up in a dict, which raises `TypeError`;
        // no caller hands one, and the port answers `None` there.
        for (name, slot) in tree.child_fields(func) {
            if name != "body" {
                continue;
            }
            match slot {
                SlotKind::Node => {
                    if let Some(body) = tree.child(func, "body") {
                        return self.scope_of(body);
                    }
                }
                _ => return None,
            }
        }
        for part in tree.children(func) {
            if evaluated_later(tree, func, part) {
                return self.scope_of(part);
            }
        }
        None
    }

    /// `arguments_declared_by` (a read path of `CALLEE`, subject `function`).
    pub fn arguments_declared_by(&self, tree: &JsTree, function: NodeId) -> Option<BindingId> {
        noted_node(ReadKind::Callee, function);
        let scope = self.parameter_scope(tree, function)?;
        self.arena[scope].bindings.get("arguments").copied()
    }

    /// `parameter_scope`: the scope holding the parameters of `func` and its `arguments`.
    pub fn parameter_scope(&self, tree: &JsTree, func: NodeId) -> Option<ScopeId> {
        let scope = self.function_scope(tree, func)?;
        if let Some(parent) = self.arena[scope].parent {
            let p = &self.arena[parent];
            if p.kind == ScopeKind::Params && p.node == self.arena[scope].node {
                return Some(parent);
            }
        }
        Some(scope)
    }

    /// `binding_of`: the binding a binding-site identifier introduces.
    pub fn binding_of(&self, _tree: &JsTree, decl_id: NodeId) -> Option<BindingId> {
        self.binding_of.get(&decl_id).copied()
    }

    /// `declarator_store_binding`.
    pub fn declarator_store_binding(&self, _tree: &JsTree, decl_id: NodeId) -> Option<BindingId> {
        if let Some(found) = self.misdirected.get(&decl_id) {
            return *found;
        }
        self.binding_of.get(&decl_id).copied()
    }

    /// `stores_elsewhere`.
    pub fn stores_elsewhere(&self, _tree: &JsTree, decl_id: NodeId) -> bool {
        self.misdirected.contains_key(&decl_id)
    }

    /// `declared_value`: the value of the one `var` declarator of `binding` that stores into it.
    pub fn declared_value(&self, tree: &JsTree, binding: Option<BindingId>) -> Option<NodeId> {
        let b = &self.arena[binding?];
        if b.declarations.len() != 1 {
            return None;
        }
        let declaration = b.declarations[0];
        let parent = tree.parent(declaration)?;
        let Js::VariableDeclarator { id, init } = tree.kind(parent) else { return None };
        if *id != Some(declaration) || b.stored_elsewhere.contains(&declaration) || loop_head_assigns(tree, parent) {
            return None;
        }
        *init
    }

    /// `lookup`: resolve `name` from `scope` outward (`cross_dynamic`, `exclude` as in the
    /// reference).
    pub fn lookup(&self, _tree: &JsTree, name: &str, scope: Option<ScopeId>, cross_dynamic: bool, exclude: &[BindingId]) -> Option<BindingId> {
        let mut scope = scope;
        while let Some(s) = scope {
            let s = &self.arena[s];
            if let Some(binding) = s.bindings.get(name) {
                if !exclude.contains(binding) {
                    return Some(*binding);
                }
            }
            if s.is_dynamic && !cross_dynamic {
                return None;
            }
            scope = s.parent;
        }
        None
    }

    /// `looked_up_from`: `lookup` asked as a question about the code around a node.
    pub fn looked_up_from(&self, tree: &JsTree, name: &str, scope: Option<ScopeId>) -> Option<BindingId> {
        if reads::notes_the_code_around() {
            let mut cursor = scope;
            while let Some(c) = cursor {
                let s = &self.arena[c];
                reads::read_the_code_of::<JsModel>(self.unit_of(tree, s.node));
                if s.bindings.contains_key(name) || s.is_dynamic {
                    break;
                }
                cursor = s.parent;
            }
        }
        self.lookup(tree, name, scope, false, &[])
    }

    /// `is_reference`: a referencing occurrence of a name.
    pub fn is_reference(&self, tree: &JsTree, node: NodeId) -> bool {
        is_use_position(tree, node) && !self.binding_of.contains_key(&node)
    }

    /// `resolve`: the binding a referencing identifier reads or writes.
    pub fn resolve(&self, tree: &JsTree, reference: NodeId) -> Option<BindingId> {
        if !self.is_reference(tree, reference) {
            return None;
        }
        self.lookup(tree, identifier_name(tree, reference), self.node_scope.get(&reference).copied(), false, &[])
    }

    /// `references` (a read path of `REFERENCES`): every read and write of `binding`, those in
    /// the subtree of `exclude` left out.
    pub fn references(&self, tree: &JsTree, binding: BindingId, exclude: Option<NodeId>) -> Vec<NodeId> {
        noted(ReadKind::References, binding);
        let b = &self.arena[binding];
        let nodes: Vec<NodeId> = b.reads.iter().chain(b.writes.iter()).copied().collect();
        match exclude {
            None => nodes,
            Some(exclude) => self.outside(tree, &nodes, exclude),
        }
    }

    /// `reads_of`.
    pub fn reads_of(&self, binding: BindingId) -> Vec<NodeId> {
        noted(ReadKind::References, binding);
        self.arena[binding].reads.clone()
    }

    /// `writes_of`.
    pub fn writes_of(&self, binding: BindingId) -> Vec<NodeId> {
        noted(ReadKind::References, binding);
        self.arena[binding].writes.clone()
    }

    /// `indefinite_writes_of`.
    pub fn indefinite_writes_of(&self, binding: BindingId) -> Vec<NodeId> {
        noted(ReadKind::Values, binding);
        self.arena[binding].indefinite_writes.clone()
    }

    /// `declarations_of`.
    pub fn declarations_of(&self, binding: BindingId) -> Vec<NodeId> {
        noted(ReadKind::Resolution, binding);
        self.arena[binding].declarations.clone()
    }

    /// `declarators_of`: the declarators whose names declare `binding`, `None` where one is none.
    pub fn declarators_of(&self, tree: &JsTree, binding: BindingId) -> Option<Vec<NodeId>> {
        noted(ReadKind::Resolution, binding);
        let mut declarators = Vec::new();
        for &site in &self.arena[binding].declarations {
            self.read_around(tree, site);
            match tree.parent(site) {
                Some(d) if matches!(tree.kind(d), Js::VariableDeclarator { .. }) => declarators.push(d),
                _ => return None,
            }
        }
        Some(declarators)
    }

    /// `_per_unit_groups`.
    pub fn per_unit_groups(&self) -> [&ReferenceGroup; 3] {
        [&self.kept.identifier_refs, &self.kept.member_refs, &self.kept.arguments_refs]
    }

    /// `_references_in`.
    pub fn references_in(&self, _tree: &JsTree, unit: NodeId, binding: BindingId) -> Vec<(UseList, NodeId)> {
        let mut out = Vec::new();
        for group in self.per_unit_groups() {
            if let Some(listed) = group.of.get(&unit).and_then(|uses| uses.get(&binding)) {
                out.extend(listed.uses.iter().map(|(_, kind, node)| (*kind, *node)));
            }
        }
        out
    }

    /// `units_of_the_references_of` (a read path of `REFERENCES`): for every reference a unit
    /// records, that unit.
    pub fn units_of_the_references_of(&self, tree: &JsTree, binding: BindingId) -> IndexMap<NodeId, NodeId> {
        noted(ReadKind::References, binding);
        let mut found = IndexMap::new();
        for unit in self.units_referencing(tree, binding) {
            for (_, node) in self.references_in(tree, unit, binding) {
                found.insert(node, unit);
            }
        }
        found
    }

    /// `units_referencing`.
    pub fn units_referencing(&self, _tree: &JsTree, binding: BindingId) -> IndexSet<NodeId> {
        let mut units = IndexSet::new();
        for group in self.per_unit_groups() {
            units.extend(group.users.get(&binding).iter().copied());
        }
        units
    }

    /// `reads_in`.
    pub fn reads_in(&self, tree: &JsTree, unit: NodeId, binding: BindingId) -> Vec<NodeId> {
        self.references_in(tree, unit, binding).into_iter().filter(|(kind, _)| *kind == UseList::Reads).map(|(_, node)| node).collect()
    }

    /// `units_recording_anew`.
    pub fn units_recording_anew(&self, tree: &JsTree, report: &ModelChange<JsModel>) -> IndexMap<BindingId, IndexSet<NodeId>> {
        let mut units: IndexMap<BindingId, IndexSet<NodeId>> =
            report.moved_units.iter().map(|(binding, moved)| (*binding, moved.iter().copied().collect())).collect();
        for unit in report.rebuilt_units.iter().chain(report.new_units.iter()) {
            if self.pieces.contains_key(unit) {
                for binding in self.bindings_referenced_in_inner(tree, *unit) {
                    units.entry(binding).or_default().insert(*unit);
                }
            }
        }
        units
    }

    /// `bindings_referenced_in`: the code of `unit` is read.
    pub fn bindings_referenced_in(&self, tree: &JsTree, unit: NodeId) -> IndexSet<BindingId> {
        reads::read_the_code_of::<JsModel>(Some(unit));
        self.bindings_referenced_in_inner(tree, unit)
    }

    /// `_bindings_referenced_in`.
    pub fn bindings_referenced_in_inner(&self, _tree: &JsTree, unit: NodeId) -> IndexSet<BindingId> {
        let mut bindings = IndexSet::new();
        for group in self.per_unit_groups() {
            if let Some(uses) = group.of.get(&unit) {
                bindings.extend(uses.keys().copied());
            }
        }
        bindings
    }

    /// `_judged_references`: the references of `binding` judged as a whole.
    pub fn judged_references(&self, _tree: &JsTree, binding: BindingId) -> Vec<(UseList, NodeId)> {
        let mut out = Vec::new();
        let groups = [self.kept.handed.uses_of(&self.arena, binding), self.kept.copied.uses_of(binding)];
        for uses in groups.into_iter().flatten() {
            for kind in UseList::ALL {
                let list = match kind {
                    UseList::Reads => &uses.reads,
                    UseList::Writes => &uses.writes,
                    UseList::DynamicRefs => &uses.dynamic_refs,
                    UseList::IndefiniteWrites => &uses.indefinite_writes,
                };
                out.extend(list.iter().map(|n| (kind, *n)));
            }
        }
        out
    }

    /// `dynamic_reference_may_store`.
    pub fn dynamic_reference_may_store(&self, tree: &JsTree, reference: NodeId) -> bool {
        self.misdirected.contains_key(&reference) || reference_role(tree, reference) != Role::Read
    }

    /// `a_dynamic_reference_may_store` (a read path of `RESOLUTION`).
    pub fn a_dynamic_reference_may_store(&self, tree: &JsTree, binding: BindingId) -> bool {
        noted(ReadKind::Resolution, binding);
        self.read_around_the_dynamic_references_of(tree, binding);
        self.arena[binding].dynamic_refs.iter().any(|r| self.dynamic_reference_may_store(tree, *r))
    }

    /// `names_read_in_the_program` (a read path of `WHOLE`), kept while the model is.
    pub fn names_read_in_the_program(&self, tree: &JsTree) -> HashSet<String> {
        note_whole();
        if let Some(names) = self.answers.names_read.borrow().as_ref() {
            return names.clone();
        }
        let names = names_read_in(tree, self.root);
        *self.answers.names_read.borrow_mut() = Some(names.clone());
        names
    }

    /// `names_a_dynamic_scope_may_create`.
    pub fn names_a_dynamic_scope_may_create(&self, tree: &JsTree) -> HashSet<String> {
        if !self.holds_a_with_statement() && self.unread_source_sites(tree, self.root).is_empty() {
            return HashSet::new();
        }
        self.names_dynamic_scopes_create(tree)
    }

    /// `_names_dynamic_scopes_create` (a read path of `WHOLE`).
    pub fn names_dynamic_scopes_create(&self, tree: &JsTree) -> HashSet<String> {
        note_whole();
        if let Some(names) = self.answers.names_dynamic_scopes_create.borrow().as_ref() {
            return names.clone();
        }
        let mut names = HashSet::new();
        for node in tree.walk(self.root) {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !self.is_reference(tree, node) || reference_role(tree, node) == Role::Read {
                continue;
            }
            let scope = self.node_scope.get(&node).copied();
            if crosses_dynamic_scope(&self.arena, scope) && self.lookup(tree, name, scope, true, &[]).is_none() {
                names.insert(name.clone());
            }
        }
        *self.answers.names_dynamic_scopes_create.borrow_mut() = Some(names.clone());
        names
    }

    /// `receives_a_copy`.
    pub fn receives_a_copy(&self, binding: BindingId) -> bool {
        noted(ReadKind::Resolution, binding);
        !self.arena[binding].copies_received.is_empty()
    }

    /// `written_through_the_global_object` (a read path of `VALUES`): `read_around` notes the
    /// code around each write spelled as a member access, by default `self.read_around`.
    pub fn written_through_the_global_object(&self, tree: &JsTree, binding: BindingId, read_around: Option<&mut dyn FnMut(NodeId)>) -> bool {
        noted(ReadKind::Values, binding);
        let b = &self.arena[binding];
        let mut read_around = read_around;
        for &write in &b.writes {
            if matches!(tree.kind(write), Js::MemberExpression { .. }) {
                match read_around.as_deref_mut() {
                    Some(note) => note(write),
                    None => self.read_around(tree, write),
                }
            }
        }
        b.has_global_member_write(tree)
    }

    /// `read_around`: note that the code of the unit holding `node` was looked at.
    pub fn read_around(&self, tree: &JsTree, node: NodeId) {
        if reads::notes_the_code_around() {
            reads::read_the_code_of::<JsModel>(self.unit_of(tree, node));
        }
    }

    /// `joins_the_directive_prologue` (a read path of `STANDING`, subject `statement`).
    pub fn joins_the_directive_prologue(&self, tree: &JsTree, statement: NodeId) -> bool {
        noted_node(ReadKind::Standing, statement);
        joins_directive_prologue(tree, statement)
    }

    /// `holds_a_with_statement` (a read path of `PROGRAM`, fact `WITH_STATEMENT`).
    pub fn holds_a_with_statement(&self) -> bool {
        note_facts(ReadKind::Program, &[ProgramFact::WithStatement]);
        self.facts().with_statement
    }

    /// `stands_in_a_with_body`.
    pub fn stands_in_a_with_body(&self, tree: &JsTree, node: NodeId) -> bool {
        if !self.holds_a_with_statement() {
            return false;
        }
        if reads::notes_the_code_around() {
            let mut cursor = Some(node);
            while let Some(c) = cursor {
                let unit = self.unit_of(tree, c);
                reads::read_the_code_of::<JsModel>(unit);
                cursor = unit.and_then(|u| tree.parent(u));
            }
        }
        stands_in_a_with_body(tree, node)
    }

    /// `read_around_the_references_of`.
    pub fn read_around_the_references_of(&self, tree: &JsTree, binding: BindingId) {
        if !reads::notes_the_code_around() {
            return;
        }
        let known = self.answers.code_around_references.borrow().get(&binding).cloned();
        let notes = match known {
            Some(notes) => notes,
            None => {
                let notes = new_notes::<JsModel>();
                let recorded = self.units_of_the_references_of(tree, binding);
                for unit in recorded.values() {
                    notes.borrow_mut().looked_at(*unit);
                }
                let b = &self.arena[binding];
                for &reference in b.reads.iter().chain(b.writes.iter()) {
                    if !recorded.contains_key(&reference) {
                        if let Some(unit) = self.unit_of(tree, reference) {
                            notes.borrow_mut().looked_at(unit);
                        }
                    }
                }
                if self.built {
                    self.answers.code_around_references.borrow_mut().insert(binding, notes.clone());
                }
                notes
            }
        };
        reads::read_the_code_in(Some(&notes));
    }

    /// `read_around_the_reads_of`.
    pub fn read_around_the_reads_of(&self, tree: &JsTree, binding: BindingId) {
        if !reads::notes_the_code_around() {
            return;
        }
        let known = self.answers.code_around_reads.borrow().get(&binding).cloned();
        let notes = match known {
            Some(notes) => notes,
            None => {
                let notes = new_notes::<JsModel>();
                let recorded = self.units_of_the_references_of(tree, binding);
                for &read in &self.arena[binding].reads {
                    let unit = match recorded.get(&read) {
                        Some(unit) => Some(*unit),
                        None => self.unit_of(tree, read),
                    };
                    if let Some(unit) = unit {
                        notes.borrow_mut().looked_at(unit);
                    }
                }
                if self.built {
                    self.answers.code_around_reads.borrow_mut().insert(binding, notes.clone());
                }
                notes
            }
        };
        reads::read_the_code_in(Some(&notes));
    }

    /// `reading_around_the_reads_of` (a read path of `REFERENCES`): hand `read` every read.
    pub fn reading_around_the_reads_of(&self, tree: &JsTree, binding: BindingId, read: &mut dyn FnMut(NodeId)) {
        noted(ReadKind::References, binding);
        self.read_around_the_reads_of(tree, binding);
        for &node in &self.arena[binding].reads {
            read(node);
        }
    }

    /// `reading_the_code_below` (a read path of `CALLEE`, subject `unit`).
    pub fn reading_the_code_below<R>(&self, _tree: &JsTree, unit: NodeId, read: impl FnOnce() -> R) -> R {
        noted_node(ReadKind::Callee, unit);
        read()
    }

    /// `noting_the_code_below` (a read path of `CALLEE`, subject `unit`).
    pub fn noting_the_code_below(&self, _tree: &JsTree, unit: NodeId) {
        noted_node(ReadKind::Callee, unit);
    }

    /// `noting_the_whole_program` (a read path of `WHOLE`).
    pub fn noting_the_whole_program(&self) {
        note_whole();
    }

    /// `reading_the_whole_program` (a read path of `WHOLE`).
    pub fn reading_the_whole_program<R>(&self, read: impl FnOnce() -> R) -> R {
        note_whole();
        read()
    }

    /// `reading_the_code_of` (a read path of `STANDING`, subject `unit`).
    pub fn reading_the_code_of<R>(&self, _tree: &JsTree, unit: NodeId, read: impl FnOnce() -> R) -> R {
        noted_node(ReadKind::Standing, unit);
        read()
    }

    /// `reading_the_values_of` (a read path of `VALUES`, subject `binding`).
    pub fn reading_the_values_of<R>(&self, _tree: &JsTree, binding: BindingId, read: impl FnOnce() -> R) -> R {
        noted(ReadKind::Values, binding);
        read()
    }

    /// `reading_the_code_around` (a read path of `STANDING`, subject `node`).
    pub fn reading_the_code_around<R>(&self, _tree: &JsTree, node: NodeId, read: impl FnOnce() -> R) -> R {
        noted_node(ReadKind::Standing, node);
        read()
    }

    /// `reading_whether_admitted` (a read path of `ADMITTED`, subject `function`).
    pub fn reading_whether_admitted<R>(&self, _tree: &JsTree, function: NodeId, read: impl FnOnce() -> R) -> R {
        noted_node(ReadKind::Admitted, function);
        read()
    }

    /// `reading_the_references_of` (a read path of `REFERENCES`, subject `binding`).
    pub fn reading_the_references_of<R>(&self, tree: &JsTree, binding: BindingId, read: impl FnOnce() -> R) -> R {
        noted(ReadKind::References, binding);
        self.read_around_the_references_of(tree, binding);
        read()
    }

    /// `read_around_the_dynamic_references_of`.
    pub fn read_around_the_dynamic_references_of(&self, tree: &JsTree, binding: BindingId) {
        if !reads::notes_the_code_around() {
            return;
        }
        let known = self.answers.code_around_dynamic_references.borrow().get(&binding).cloned();
        let notes: Option<Notes<JsModel>> = match known {
            Some(notes) => notes,
            None => {
                let mut notes: Option<Notes<JsModel>> = None;
                for &reference in &self.arena[binding].dynamic_refs {
                    if let Some(unit) = self.unit_of(tree, reference) {
                        notes.get_or_insert_with(new_notes::<JsModel>).borrow_mut().looked_at(unit);
                    }
                }
                if self.built {
                    self.answers.code_around_dynamic_references.borrow_mut().insert(binding, notes.clone());
                }
                notes
            }
        };
        reads::read_the_code_in(notes.as_ref());
    }

    /// `annex_b_copies_of` (a read path of `RESOLUTION`).
    pub fn annex_b_copies_of(&self, binding: BindingId) -> Vec<CopyId> {
        noted(ReadKind::Resolution, binding);
        self.arena[binding].copies_made.clone()
    }

    /// `reached_without_a_reference`.
    pub fn reached_without_a_reference(&self, _tree: &JsTree, binding: BindingId) -> bool {
        reached(&self.arena[binding])
    }

    /// `dynamic_references` (a read path of `RESOLUTION`).
    pub fn dynamic_references(&self, tree: &JsTree, binding: BindingId, exclude: Option<NodeId>) -> Vec<NodeId> {
        noted(ReadKind::Resolution, binding);
        let nodes = &self.arena[binding].dynamic_refs;
        match exclude {
            None => nodes.clone(),
            Some(exclude) => self.outside(tree, nodes, exclude),
        }
    }

    /// `read_has_dynamic_effect`: a bare identifier read through a dynamic scope.
    pub fn read_has_dynamic_effect(&self, tree: &JsTree, node: NodeId) -> bool {
        if !matches!(tree.kind(node), Js::Identifier { .. }) || !self.is_reference(tree, node) {
            return false;
        }
        crosses_dynamic_scope(&self.arena, self.node_scope.get(&node).copied())
    }

    /// `read_may_throw`: whether a read of `node` may raise a `ReferenceError` for want of a
    /// binding.
    pub fn read_may_throw(&self, tree: &JsTree, node: NodeId) -> bool {
        if !self.is_reference(tree, node) || reference_role(tree, node) == Role::Write {
            return false;
        }
        let name = identifier_name(tree, node);
        if self.certainly_resolves(name) {
            return false;
        }
        if tolerates_unresolvable(tree, node) {
            return false;
        }
        let scope = self.node_scope.get(&node).copied();
        match self.lookup(tree, name, scope, true, &[]) {
            None => true,
            Some(binding) => {
                let b = &self.arena[binding];
                b.kind == BindingKind::ImplicitGlobal || b.may_be_absent
            }
        }
    }

    /// `_certainly_resolves` (a read path of `PROGRAM`, fact `DELETED_HOST_GLOBALS`).
    pub fn certainly_resolves(&self, name: &str) -> bool {
        note_facts(ReadKind::Program, &[ProgramFact::DeletedHostGlobals]);
        let environment = *self.environment();
        if !environment.provides(name) {
            return false;
        }
        !(self.layers.deleted_host_globals.contains(name) && environment.withholds_on_delete(name))
    }

    /// `lexical_binding_read`: the `let`/`const`/`class` binding `node` reads.
    pub fn lexical_binding_read(&self, tree: &JsTree, node: NodeId) -> Option<BindingId> {
        if !self.is_reference(tree, node) || reference_role(tree, node) == Role::Write {
            return None;
        }
        let binding = self.resolve(tree, node)?;
        if self.is_lexical(binding) {
            Some(binding)
        } else {
            None
        }
    }

    /// `_is_lexical` (a read path of `RESOLUTION`).
    pub fn is_lexical(&self, binding: BindingId) -> bool {
        noted(ReadKind::Resolution, binding);
        self.arena[binding].is_lexical()
    }

    /// `read_may_raise_reference_error`.
    pub fn read_may_raise_reference_error(&self, tree: &JsTree, node: NodeId) -> bool {
        self.read_may_throw(tree, node) || self.lexical_binding_read(tree, node).is_some()
    }

    /// `statement_cannot_throw`: whether evaluating `statement` throws on no run at all.
    pub fn statement_cannot_throw(&self, tree: &JsTree, statement: Option<NodeId>, store_cannot_throw: StoreVouch<'_, '_>) -> bool {
        let Some(statement) = statement else { return false };
        let mut store_cannot_throw = store_cannot_throw;
        match tree.kind(statement) {
            Js::VariableDeclarator { .. } => self.declarator_cannot_throw(tree, statement, store_cannot_throw),
            Js::VariableDeclaration { declarations, .. } => {
                let declarations = declarations.clone();
                for declarator in declarations {
                    if !matches!(tree.kind(declarator), Js::VariableDeclarator { .. }) {
                        return false;
                    }
                    if !self.declarator_cannot_throw(tree, declarator, store_cannot_throw.as_deref_mut()) {
                        return false;
                    }
                }
                true
            }
            Js::FunctionDeclaration { id, .. } => {
                let binding = id.and_then(|id| self.binding_of(tree, id));
                let Some(binding) = binding else { return false };
                match copy_made_by(&self.arena, &self.arena[binding], Some(statement)) {
                    None => true,
                    Some(copy) => self.stores_into_without_throwing(tree, self.arena[copy].var, statement),
                }
            }
            Js::ExpressionStatement { expression, .. } => {
                let expression = *expression;
                self.evaluation_cannot_throw(tree, expression, store_cannot_throw)
            }
            _ => false,
        }
    }

    /// `_declarator_cannot_throw`.
    pub fn declarator_cannot_throw(&self, tree: &JsTree, declarator: NodeId, store_cannot_throw: StoreVouch<'_, '_>) -> bool {
        let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return false };
        let (target, init) = (*id, *init);
        let Some(target) = target.filter(|t| matches!(tree.kind(*t), Js::Identifier { .. })) else { return false };
        let Some(binding) = self.binding_of(tree, target) else { return false };
        if crosses_dynamic_scope(&self.arena, self.node_scope.get(&target).copied()) {
            return false;
        }
        let each_iteration = loop_head_assigns(tree, declarator);
        if init.is_some() && each_iteration {
            return false;
        }
        if (init.is_some() || each_iteration) && !self.declarator_stores_without_throwing(tree, binding, declarator) {
            return false;
        }
        init.is_none() || self.evaluation_cannot_throw(tree, init, store_cannot_throw)
    }

    /// `_declarator_stores_without_throwing` (a read path of `RESOLUTION`).
    pub fn declarator_stores_without_throwing(&self, tree: &JsTree, binding: BindingId, declarator: NodeId) -> bool {
        noted(ReadKind::Resolution, binding);
        self.arena[binding].is_lexical() || self.stores_into_without_throwing(tree, binding, declarator)
    }

    /// `evaluation_cannot_throw`: whether evaluating the expression `node` throws on no run.
    ///
    /// Recursive in the reference: one frame per level (parenthesis, assignment, comma operand),
    /// one more for the generator of `all` (counted with `js::frames`).
    pub fn evaluation_cannot_throw(&self, tree: &JsTree, node: Option<NodeId>, store_cannot_throw: StoreVouch<'_, '_>) -> bool {
        if !frames::enter(tree, 1) {
            return false;
        }
        let holds = self.evaluation_cannot_throw_level(tree, node, store_cannot_throw);
        frames::leave(1);
        holds
    }

    fn evaluation_cannot_throw_level(&self, tree: &JsTree, node: Option<NodeId>, store_cannot_throw: StoreVouch<'_, '_>) -> bool {
        let Some(node) = node else { return false };
        let mut store_cannot_throw = store_cannot_throw;
        let kind = tree.kind(node);
        if matches!(kind, Js::StringLiteral { .. } | Js::NumericLiteral { .. } | Js::BooleanLiteral { .. } | Js::NullLiteral {}) {
            return true;
        }
        if kind.is_function() {
            return true;
        }
        match kind {
            Js::ParenthesizedExpression { expression, .. } => {
                let expression = *expression;
                self.evaluation_cannot_throw(tree, expression, store_cannot_throw)
            }
            Js::SequenceExpression { expressions } => {
                if !frames::enter(tree, 1) {
                    return false;
                }
                let mut all = true;
                for &part in expressions {
                    if !self.evaluation_cannot_throw(tree, Some(part), store_cannot_throw.as_deref_mut()) {
                        all = false;
                        break;
                    }
                }
                frames::leave(1);
                all
            }
            Js::Identifier { .. } => {
                self.is_reference(tree, node) && !self.read_has_dynamic_effect(tree, node) && !self.read_may_raise_reference_error(tree, node)
            }
            Js::AssignmentExpression { left, operator, right } => {
                if operator != "=" {
                    return false;
                }
                let (left, right) = (*left, *right);
                let Some(target) = strip_parens(tree, left).filter(|t| matches!(tree.kind(*t), Js::Identifier { .. })) else { return false };
                let binding = self.resolve(tree, target);
                let vouched = binding.is_some_and(|b| self.stores_into_without_throwing(tree, b, node));
                if !vouched {
                    let accepted = match store_cannot_throw.as_deref_mut() {
                        None => false,
                        Some(vouch) => vouch(tree, node),
                    };
                    if !accepted {
                        return false;
                    }
                }
                self.evaluation_cannot_throw(tree, right, store_cannot_throw)
            }
            _ => false,
        }
    }

    /// `_stores_into_without_throwing` (a read path of `RESOLUTION`).
    pub fn stores_into_without_throwing(&self, tree: &JsTree, binding: BindingId, store: NodeId) -> bool {
        noted(ReadKind::Resolution, binding);
        let b = &self.arena[binding];
        if !a_store_cannot_refuse(b.kind) || b.may_be_absent {
            return false;
        }
        b.scope != self.root_scope || !strict_at(tree, store)
    }

    /// `_naming_binding`.
    pub fn naming_binding(&self, tree: &JsTree, function: NodeId) -> Option<BindingId> {
        if let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(function) {
            return self.binding_of(tree, *id);
        }
        let parent = tree.parent(function)?;
        if let Js::VariableDeclarator { id, init } = tree.kind(parent) {
            if *init == Some(function) && is_identifier(tree, *id) {
                return self.declarator_store_binding(tree, id.unwrap());
            }
        }
        None
    }

    /// `function_names`: the names `function` is called and observed through.
    pub fn function_names(&self, tree: &JsTree, function: NodeId) -> Option<FunctionNames> {
        let own = self.invocation_binding(tree, function)?;
        Some(self.names_given(tree, own, function))
    }

    /// `_names_given` (a read path of `RESOLUTION`, subject `own`).
    pub fn names_given(&self, tree: &JsTree, own: BindingId, function: NodeId) -> FunctionNames {
        noted(ReadKind::Resolution, own);
        let mut copy = None;
        if matches!(tree.kind(function), Js::FunctionDeclaration { .. }) {
            copy = copy_made_by(&self.arena, &self.arena[own], Some(function));
        }
        if let Some(c) = copy {
            if !self.arena[c].observed(&self.arena) {
                copy = None;
            }
        }
        FunctionNames { own, copy }
    }

    /// `_invocation_binding`.
    pub fn invocation_binding(&self, tree: &JsTree, function: NodeId) -> Option<BindingId> {
        if matches!(tree.kind(function), Js::FunctionDeclaration { .. }) {
            return self.name_declared(tree, function);
        }
        self.name_given_around(tree, function)
    }

    /// `_name_declared` (a read path of `STANDING`, subject `function`).
    pub fn name_declared(&self, tree: &JsTree, function: NodeId) -> Option<BindingId> {
        noted_node(ReadKind::Standing, function);
        let Js::FunctionDeclaration { id, .. } = tree.kind(function) else { return None };
        id.and_then(|id| self.binding_of(tree, id))
    }

    /// `_name_given_around` (a read path of `STANDING`, subject `function.parent`).
    pub fn name_given_around(&self, tree: &JsTree, function: NodeId) -> Option<BindingId> {
        if let Some(parent) = tree.parent(function) {
            noted_node(ReadKind::Standing, parent);
        }
        if let Some(binding) = self.naming_binding(tree, function) {
            return Some(binding);
        }
        let parent = tree.parent(function)?;
        if let Js::AssignmentExpression { left, operator, right } = tree.kind(parent) {
            if operator == "=" && *right == Some(function) {
                let target = strip_parens(tree, *left);
                if is_identifier(tree, target) {
                    return self.resolve(tree, target.unwrap());
                }
            }
        }
        None
    }

    /// `name_holding`: the one name the value read at `read` is stored into.
    pub fn name_holding(&self, tree: &JsTree, read: NodeId) -> Option<BindingId> {
        let store = enclosing_operator(tree, read)?;
        match tree.kind(store) {
            Js::VariableDeclarator { id, init } => {
                if strip_parens(tree, *init) != Some(read) || !is_identifier(tree, *id) {
                    return None;
                }
                self.declarator_store_binding(tree, id.unwrap())
            }
            Js::AssignmentExpression { left, operator, right } => {
                if operator != "=" || strip_parens(tree, *right) != Some(read) {
                    return None;
                }
                if !value_is_discarded(tree, store) {
                    return None;
                }
                let target = strip_parens(tree, *left);
                if !is_identifier(tree, target) {
                    return None;
                }
                self.resolve(tree, target.unwrap())
            }
            _ => None,
        }
    }

    /// `binding_pinned_to`: whether `binding` holds `function` as its one assigned value.
    pub fn binding_pinned_to(&self, tree: &JsTree, binding: BindingId, function: NodeId) -> bool {
        let mut establishing = None;
        if let Some(parent) = tree.parent(function) {
            if let Js::AssignmentExpression { left, operator, right } = tree.kind(parent) {
                if operator == "=" && *right == Some(function) {
                    establishing = strip_parens(tree, *left);
                }
            }
        }
        let b = &self.arena[binding];
        if b.has_indefinite_write() {
            return false;
        }
        if !b.copies_received.iter().all(|copy| self.copy_stores_the_function(tree, *copy)) {
            return false;
        }
        b.writes.iter().all(|write| Some(*write) == establishing)
    }

    /// `copy_stores_the_function` (a read path of `VALUES`, subject `copy.var`), found apart.
    pub fn copy_stores_the_function(&self, tree: &JsTree, copy: CopyId) -> bool {
        let copy = &self.arena[copy];
        noted(ReadKind::Values, copy.var);
        let block = copy.block;
        let _apart = reads::apart::<JsModel>();
        self.holds_its_declared_function(tree, block) && self.only_invoked(tree, block)
    }

    /// `_holds_its_declared_function`.
    pub fn holds_its_declared_function(&self, tree: &JsTree, block: BindingId) -> bool {
        let b = &self.arena[block];
        !(b.declarations.len() != 1
            || !b.writes.is_empty()
            || b.has_indefinite_write()
            || !b.dynamic_refs.is_empty()
            || self.binding_maybe_reassigned_dynamically(tree, block))
    }

    /// `_only_invoked`.
    pub fn only_invoked(&self, tree: &JsTree, block: BindingId) -> bool {
        self.arena[block]
            .reads
            .iter()
            .all(|read| matches!(tree.kind(*read), Js::FunctionDeclaration { .. }) || is_constructed_or_invoked(tree, *read))
    }

    /// `binding_values` (a read path of `VALUES`): every value the text stores under `binding`
    /// through a channel that spells it, and whether that list is complete.
    pub fn binding_values(&self, tree: &JsTree, binding: Option<BindingId>, ignore_dynamic_rebinds: bool) -> (Vec<NodeId>, bool) {
        if let Some(b) = binding {
            noted(ReadKind::Values, b);
        }
        let (channels, complete) = self.binding_value_channels(tree, binding, None, ignore_dynamic_rebinds);
        (channels.into_iter().map(|(_, value)| value).collect(), complete)
    }

    /// `values_at_call`: `binding_values` read at one call site.
    pub fn values_at_call(&self, tree: &JsTree, binding: Option<BindingId>, arguments: &ArgumentMap) -> (Vec<NodeId>, bool) {
        let (channels, complete) = self.binding_value_channels(tree, binding, Some(arguments), false);
        (channels.into_iter().map(|(_, value)| value).collect(), complete)
    }

    /// `values_through_calls`: `binding_values`, with a parameter read through the calls of its
    /// function the text shows. Memoized per binding.
    pub fn values_through_calls(&self, tree: &JsTree, binding: Option<BindingId>) -> (Vec<NodeId>, bool) {
        let Some(b) = binding.filter(|b| !self.arena[*b].declarations.is_empty()) else {
            return self.binding_values(tree, binding, false);
        };
        let Some((function, position, default)) = declared_parameter(tree, self.arena[b].declarations[0]) else {
            return self.binding_values(tree, binding, false);
        };
        if let Some(cached) = self.answers.values_through_calls.borrow().get(&b) {
            return cached.clone();
        }
        let (mut values, _) = self.binding_values(tree, Some(b), false);
        let mut listed: HashSet<NodeId> = values.iter().copied().collect();
        let (calls, mut complete) = self.calls_shown(tree, function, false);
        for call in &calls {
            let (argument, hidden) = passed_at(tree, call, position);
            if hidden {
                complete = false;
                continue;
            }
            let arguments: ArgumentMap = [(Some(b), argument)].into_iter().collect();
            let (received, received_all) = self.values_at_call(tree, Some(b), &arguments);
            complete = complete && received_all;
            for value in received {
                if listed.insert(value) {
                    values.push(value);
                }
            }
        }
        if let Some(default) = default {
            if listed.insert(default) {
                values.push(default);
            }
        }
        let cached = (values, complete);
        self.answers.values_through_calls.borrow_mut().insert(b, cached.clone());
        cached
    }

    /// `arguments_through_calls`: what an element of the `arguments` of `function` holds.
    pub fn arguments_through_calls(&self, tree: &JsTree, function: NodeId, position: Option<usize>) -> (Vec<NodeId>, bool) {
        let (calls, mut complete) = self.calls_shown(tree, function, false);
        let mut passed = Vec::new();
        for call in &calls {
            let Some(position) = position else {
                let Some(arguments) = &call.arguments else {
                    complete = false;
                    continue;
                };
                for argument in arguments {
                    match strip_parens(tree, Some(*argument)) {
                        Some(a) if matches!(tree.kind(a), Js::SpreadElement { .. }) => complete = false,
                        Some(a) => passed.push(a),
                        None => {}
                    }
                }
                continue;
            };
            match passed_at(tree, call, position).0 {
                None => complete = false,
                Some(argument) => passed.push(argument),
            }
        }
        (passed, complete)
    }

    /// `texts_an_argument_may_give`: the texts the argument of a call that runs code may give.
    pub fn texts_an_argument_may_give(&self, tree: &JsTree, argument: NodeId) -> ArgumentTexts {
        let name = strip_parens(tree, Some(argument));
        let binding = if is_identifier(tree, name) { self.resolve(tree, name.unwrap()) } else { None };
        if let Some(b) = binding {
            if let Some(known) = self.answers.texts_held.borrow().get(&b) {
                return known.clone();
            }
        }
        let mut spelled: IndexSet<String> = IndexSet::new();
        let mut held: IndexSet<String> = IndexSet::new();
        let assumptions = unheld();
        for (value, through_a_name) in self.values_through_names(tree, Some(argument)) {
            let target = if through_a_name { &mut held } else { &mut spelled };
            target.extend(code_texts(tree, Some(value), &assumptions));
        }
        let texts = ArgumentTexts { spelled: spelled.into_iter().collect(), held: held.into_iter().collect() };
        if let Some(b) = binding {
            self.answers.texts_held.borrow_mut().insert(b, texts.clone());
        }
        texts
    }

    /// `timers_a_callee_may_be`: the functions running a string of code `callee` may be.
    pub fn timers_a_callee_may_be(&self, tree: &JsTree, callee: NodeId) -> Names {
        let name = strip_parens(tree, Some(callee));
        let binding = if is_identifier(tree, name) { self.resolve(tree, name.unwrap()) } else { None };
        if let Some(b) = binding {
            if let Some(held) = self.answers.timers_held.borrow().get(&b) {
                return held.clone();
            }
        }
        let assumptions = unheld();
        let mut found = Names::new();
        for (value, _) in self.values_through_names(tree, Some(callee)) {
            if let Some(timer) = timer_callee_name(tree, Some(value), &assumptions, None) {
                found.insert(timer);
            }
        }
        if let Some(b) = binding {
            self.answers.timers_held.borrow_mut().insert(b, found.clone());
        }
        found
    }

    /// `_values_through_names`: every expression `value` may evaluate to, with whether it is
    /// reached through a name.
    pub fn values_through_names(&self, tree: &JsTree, value: Option<NodeId>) -> Vec<(NodeId, bool)> {
        let mut out = Vec::new();
        let mut seen: HashSet<BindingId> = HashSet::new();
        let mut work: Vec<(Option<NodeId>, bool)> = vec![(value, false)];
        while let Some((node, through_a_name)) = work.pop() {
            let Some(node) = node else { continue };
            if matches!(tree.kind(node), Js::AssignmentExpression { .. }) {
                work.extend(stored_values(tree, node).into_iter().map(|stored| (stored, through_a_name)));
                continue;
            }
            if let Some(operands) = forwarded_operands(tree, node) {
                work.extend(operands.into_iter().map(|operand| (operand, through_a_name)));
                continue;
            }
            out.push((node, through_a_name));
            if !matches!(tree.kind(node), Js::Identifier { .. }) {
                continue;
            }
            let Some(binding) = self.resolve(tree, node) else { continue };
            if !seen.insert(binding) {
                continue;
            }
            work.extend(self.values_a_name_may_hold(tree, binding).into_iter().map(|held| (held, true)));
        }
        out
    }

    /// `_values_a_name_may_hold`: every value expression the program may store under `binding`
    /// whole.
    pub fn values_a_name_may_hold(&self, tree: &JsTree, binding: BindingId) -> Vec<Option<NodeId>> {
        let mut out = Vec::new();
        let b = &self.arena[binding];
        for &declaration in &b.declarations {
            let declares = match tree.parent(declaration).map(|d| tree.kind(d)) {
                Some(Js::VariableDeclarator { id, init }) if *id == Some(declaration) => Some(*init),
                _ => None,
            };
            if let Some(init) = declares {
                if !self.stores_elsewhere(tree, declaration) {
                    out.push(init);
                }
            } else if let Some((function, position, default)) = declared_parameter(tree, declaration) {
                out.push(default);
                out.extend(self.arguments_passed_at(tree, function, position).into_iter().map(Some));
            }
        }
        let mut targets: Vec<NodeId> = b.writes.iter().chain(b.indefinite_writes.iter()).copied().collect();
        if !self.facts().opaque_global_writes.is_empty() {
            targets.extend(self.opaque_global_write_replacement_sites(tree, binding).unwrap_or_default());
        }
        for target in targets {
            let Some(assignment) = enclosing_operator(tree, target) else { continue };
            if let Js::AssignmentExpression { left, operator, right } = tree.kind(assignment) {
                if stores_whole(operator) && strip_parens(tree, *left) == Some(target) {
                    out.push(*right);
                }
            }
        }
        out
    }

    /// `_arguments_passed_at`: what each invocation of `function` passes at `position`.
    pub fn arguments_passed_at(&self, tree: &JsTree, function: NodeId, position: usize) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut seen: HashSet<BindingId> = HashSet::new();
        let mut work: Vec<NodeId> = vec![constructed_class(tree, function).unwrap_or(function)];
        while let Some(value) = work.pop() {
            if let Some((call, _)) = invocation(tree, value) {
                if let (Some(argument), _) = passed_at(tree, &call, position) {
                    out.push(argument);
                }
            } else if let Some(extending) = extended_by(tree, value) {
                let calls = super_calls(tree, extending);
                if calls.is_none() {
                    work.push(extending);
                }
                for call in calls.unwrap_or_default() {
                    let shown = ShownCall { node: call, arguments: Some(call_arguments(tree, call)) };
                    if let (Some(argument), _) = passed_at(tree, &shown, position) {
                        out.push(argument);
                    }
                }
                continue;
            }
            for binding in self.names_holding(tree, value) {
                if seen.insert(binding) {
                    work.extend(self.arena[binding].reads.iter().copied());
                }
            }
            work.extend(self.entries_selecting(tree, value, &mut seen));
        }
        out
    }

    /// `_names_holding`: the bindings the value `value` is held under.
    pub fn names_holding(&self, tree: &JsTree, value: NodeId) -> Vec<BindingId> {
        let mut out = Vec::new();
        match tree.kind(value) {
            Js::FunctionDeclaration { id, .. } | Js::ClassDeclaration { id, .. } => {
                if let Some(binding) = id.and_then(|id| self.binding_of(tree, id)) {
                    out.push(binding);
                }
                return out;
            }
            Js::FunctionExpression { id: Some(id), .. } | Js::ClassExpression { id: Some(id), .. } => {
                if let Some(binding) = self.binding_of(tree, *id) {
                    out.push(binding);
                }
            }
            _ => {}
        }
        let Some(parent) = enclosing_operator(tree, value) else { return out };
        match tree.kind(parent) {
            Js::VariableDeclarator { id, init } if strip_parens(tree, *init) == Some(value) => {
                if is_identifier(tree, *id) && !self.stores_elsewhere(tree, id.unwrap()) {
                    if let Some(binding) = self.binding_of(tree, id.unwrap()) {
                        out.push(binding);
                    }
                }
            }
            Js::AssignmentExpression { left, operator, right }
                if operator == "=" && strip_parens(tree, *right) == Some(value) && is_identifier(tree, *left) =>
            {
                if let Some(binding) = self.resolve(tree, left.unwrap()) {
                    out.push(binding);
                }
            }
            _ => {}
        }
        out
    }

    /// `_entries_selecting`: every member access reading `value` off an object literal holding it
    /// under a key the text spells; the names followed are added to `seen`.
    pub fn entries_selecting(&self, tree: &JsTree, value: NodeId, seen: &mut HashSet<BindingId>) -> Vec<NodeId> {
        let mut out = Vec::new();
        let Some(entry) = enclosing_operator(tree, value) else { return out };
        let Js::Property { value: held, .. } = tree.kind(entry) else { return out };
        if strip_parens(tree, *held) != Some(value) {
            return out;
        }
        let Some(key) = key_text(tree, entry) else { return out };
        let Some(table) = tree.parent(entry).filter(|t| matches!(tree.kind(*t), Js::ObjectExpression { .. })) else { return out };
        for binding in self.names_holding(tree, table) {
            if !seen.insert(binding) {
                continue;
            }
            for &read in &self.arena[binding].reads {
                if let Some(access) = enclosing_member_access(tree, read) {
                    if key_text(tree, access).as_deref() == Some(key.as_str()) {
                        out.push(access);
                    }
                }
            }
        }
        out
    }

    /// `parameter_never_passed`: whether the function of the parameter `binding` is called and
    /// no call can pass an argument to it.
    pub fn parameter_never_passed(&self, tree: &JsTree, binding: BindingId, own_keys: bool) -> bool {
        let b = &self.arena[binding];
        if b.declarations.len() != 1 {
            return false;
        }
        let Some((function, position, _)) = declared_parameter(tree, b.declarations[0]) else { return false };
        let (calls, complete) = self.calls_shown(tree, function, own_keys);
        if !complete || calls.is_empty() {
            return false;
        }
        for call in &calls {
            let (argument, hidden) = passed_at(tree, call, position);
            if argument.is_some() || hidden {
                return false;
            }
        }
        true
    }

    /// `_names_calling`: the names the function or class `held` is called or constructed
    /// through; `None` stands for a holder that is no name.
    pub fn names_calling(&self, tree: &JsTree, held: NodeId) -> Vec<Option<Way>> {
        let mut names = Vec::new();
        match tree.kind(held) {
            Js::FunctionDeclaration { .. } => match self.function_names(tree, held) {
                None => names.push(None),
                Some(declared) => {
                    for name in declared.bindings(&self.arena) {
                        names.push(Some(way(name, declared.reads_of(&self.arena, name), Some(held))));
                    }
                }
            },
            Js::ClassDeclaration { id, .. } => {
                let own = if is_identifier(tree, *id) { self.binding_of(tree, id.unwrap()) } else { None };
                names.push(own.map(|own| way(own, self.arena[own].reads.clone(), Some(held))));
            }
            _ => {
                if self.invocation_of(tree, held).is_none() {
                    match self.name_holding(tree, held) {
                        None => names.push(self.table_holding(tree, held)),
                        Some(holder) => names.push(Some(way(holder, self.arena[holder].reads.clone(), Some(held)))),
                    }
                }
            }
        }
        if let Js::FunctionExpression { id, .. } | Js::ClassExpression { id, .. } = tree.kind(held) {
            if is_identifier(tree, *id) {
                let own = self.binding_of(tree, id.unwrap());
                names.push(own.map(|own| way(own, self.arena[own].reads.clone(), None)));
            }
        }
        names
    }

    /// `_table_holding`: the way to a function written as the value of a property of an object
    /// literal, memoized per literal.
    pub fn table_holding(&self, tree: &JsTree, held: NodeId) -> Option<Way> {
        let entry = enclosing_operator(tree, held)?;
        let Js::Property { value, .. } = tree.kind(entry) else { return None };
        if strip_parens(tree, *value) != Some(held) {
            return None;
        }
        let table = tree.parent(entry).filter(|t| matches!(tree.kind(*t), Js::ObjectExpression { .. }))?;
        let known = self.answers.table_ways.borrow().contains_key(&table);
        if !known {
            self.answers.table_ways.borrow_mut().insert(table, None);
            let found = self.table_way(tree, table);
            self.answers.table_ways.borrow_mut().insert(table, found);
        }
        self.answers.table_ways.borrow()[&table].clone()
    }

    /// `_table_way`: the way to a function written as the value of a property of `table`.
    pub fn table_way(&self, tree: &JsTree, table: NodeId) -> Option<Way> {
        let holder = self.name_holding(tree, table)?;
        let mut keys: HashSet<String> = HashSet::new();
        let mut every_key_spelled = true;
        let properties = match tree.kind(table) {
            Js::ObjectExpression { properties, .. } => properties.clone(),
            _ => Vec::new(),
        };
        for prop in properties {
            let Js::Property { value, method, kind, .. } = tree.kind(prop) else { return None };
            if *kind != PropertyKind::Init || *method {
                return None;
            }
            let value = strip_parens(tree, *value)?;
            if !matches!(tree.kind(value), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
                return None;
            }
            if self.function_observes_its_this(tree, value, &mut HashSet::new(), 0) {
                return None;
            }
            match key_text(tree, prop) {
                Some(key) => {
                    keys.insert(key);
                }
                None => every_key_spelled = false,
            }
        }
        let mut nodes = Vec::new();
        let mut unkeyed: HashSet<NodeId> = HashSet::new();
        for &read in &self.arena[holder].reads {
            let Some(access) = enclosing_member_access(tree, read) else {
                nodes.push(read);
                continue;
            };
            let (spelled, known) = match key_text(tree, access) {
                Some(key) => ([key].into_iter().collect::<HashSet<String>>(), true),
                None => self.keys_a_call_spells(tree, access),
            };
            let foreign: Vec<&String> = spelled.iter().filter(|s| !keys.contains(*s)).collect();
            if !foreign.is_empty() && (every_key_spelled || foreign.iter().any(|f| OBJECT_PROTOTYPE_MEMBERS.contains(f.as_str()))) {
                return None;
            }
            if !known {
                unkeyed.insert(access);
            }
            nodes.push(access);
        }
        Some(Way { binding: holder, nodes, alone: None, unkeyed })
    }

    /// `_keys_a_call_spells`: the strings the computed key of `access` may be by what the text
    /// spells, and whether those are all it may be.
    pub fn keys_a_call_spells(&self, tree: &JsTree, access: NodeId) -> (HashSet<String>, bool) {
        let Js::MemberExpression { property, computed, .. } = tree.kind(access) else { return (HashSet::new(), false) };
        let key = strip_parens(tree, *property);
        if !*computed || !is_identifier(tree, key) {
            return (HashSet::new(), false);
        }
        let (values, complete) = self.values_through_calls(tree, self.resolve(tree, key.unwrap()));
        let spelled: Vec<Option<String>> = values.iter().map(|v| expression_key(tree, Some(*v))).collect();
        let known = complete && !spelled.is_empty() && spelled.iter().all(Option::is_some);
        (spelled.into_iter().flatten().collect(), known)
    }

    /// `shown_calls`: every call and construction that runs `function`, `None` where one may come
    /// another way.
    pub fn shown_calls(&self, tree: &JsTree, function: NodeId) -> Option<Vec<NodeId>> {
        let (calls, complete) = self.calls_shown(tree, function, false);
        if complete {
            Some(calls.into_iter().map(|c| c.node).collect())
        } else {
            None
        }
    }

    /// `reached_only_by_shown_calls`.
    pub fn reached_only_by_shown_calls(&self, tree: &JsTree, function: NodeId, own_keys: bool) -> bool {
        if !self.calls_shown(tree, function, own_keys).1 {
            return false;
        }
        !self.shown_names(tree, function).iter().any(|(_, reads)| reads.iter().any(|read| extended_by(tree, *read).is_some()))
    }

    /// `_shown_names`.
    pub fn shown_names(&self, tree: &JsTree, function: NodeId) -> Vec<(BindingId, Vec<NodeId>)> {
        let held = constructed_class(tree, function).unwrap_or(function);
        self.names_calling(tree, held).into_iter().flatten().map(|way| (way.binding, way.nodes)).collect()
    }

    /// `_calls_shown`: the calls of `function` the text shows and whether no call can come
    /// another way; memoized per function and assumption with the notes of what it read.
    pub fn calls_shown(&self, tree: &JsTree, function: NodeId, own_keys: bool) -> (Vec<ShownCall>, bool) {
        let key = (function, own_keys);
        let kept = self.answers.shown_calls.borrow().kept(&key);
        let (answer, notes) = match kept {
            Some(held) => held,
            None => {
                let notes = new_notes::<JsModel>();
                let answer = {
                    let _frame = reads::noting(&notes);
                    self.find_calls_shown(tree, function, own_keys, &notes)
                };
                self.answers.shown_calls.borrow_mut().keep(key, answer.clone(), notes.clone());
                (answer, notes)
            }
        };
        reads::take(&notes);
        answer
    }

    /// `_find_calls_shown`: the answer of `_calls_shown`, found anew, noting in `notes` what the
    /// search followed.
    pub fn find_calls_shown(&self, tree: &JsTree, function: NodeId, own_keys: bool, notes: &Notes<JsModel>) -> (Vec<ShownCall>, bool) {
        let mut calls: Vec<ShownCall> = Vec::new();
        let mut complete = !self.reached_without_its_name(tree, function);
        let root = constructed_class(tree, function).unwrap_or(function);
        let mut pending = vec![root];
        let mut seen: HashSet<NodeId> = [root].into_iter().collect();
        while let Some(held) = pending.pop() {
            let cls = if matches!(tree.kind(held), Js::ClassDeclaration { .. } | Js::ClassExpression { .. }) { Some(held) } else { None };
            if cls.is_some() || written_in_a_literal(tree, held) {
                notes.borrow_mut().whole = true;
            }
            let forwards = held == root || cls.is_some_and(|c| super_calls(tree, c).is_none());
            if let Some(c) = cls {
                if constructed_without_its_name(tree, c) || self.extends_beyond_the_program(tree, c) {
                    complete = false;
                }
            }
            if let Some(direct) = self.invocation_of(tree, held) {
                if forwards {
                    calls.push(direct);
                }
            }
            for way in self.names_calling(tree, held) {
                let Some(way) = way else {
                    complete = false;
                    continue;
                };
                self.note_followed(tree, &way, notes);
                if self.reached_without_a_read(tree, way.binding) {
                    complete = false;
                }
                if let Some(alone) = way.alone {
                    if strip_parens(tree, self.singular_value(tree, Some(way.binding))) != Some(alone) {
                        complete = false;
                    }
                }
                for &read in &way.nodes {
                    if way.unkeyed.contains(&read) && !own_keys {
                        complete = false;
                        continue;
                    }
                    let call = self.invocation_of(tree, read);
                    let subclass = extended_by(tree, read);
                    if let Some(call) = call {
                        if forwards {
                            calls.push(call);
                        }
                    } else if let Some(subclass) = subclass {
                        for call in super_calls(tree, subclass).unwrap_or_default() {
                            calls.push(ShownCall { node: call, arguments: Some(call_arguments(tree, call)) });
                        }
                        if seen.insert(subclass) {
                            pending.push(subclass);
                        }
                    } else if !read_is_only_tested(tree, read, true) {
                        complete = false;
                    }
                }
            }
        }
        if complete && calls.iter().any(|c| matches!(tree.kind(c.node), Js::NewExpression { .. })) && self.constructions_may_be_hidden(tree) {
            complete = false;
        }
        for node in [Some(function), tree.parent(function)].into_iter().flatten() {
            if let Some(unit) = self.unit_of(tree, node) {
                notes.borrow_mut().looked_at(unit);
            }
        }
        notes.borrow_mut().read(Subject::Node(function), ReadKind::Callee);
        (calls, complete)
    }

    /// `_note_followed`: note in `notes` that the name of `way` was followed.
    pub fn note_followed(&self, tree: &JsTree, way: &Way, notes: &Notes<JsModel>) {
        let binding = &self.arena[way.binding];
        let mut named = vec![way.binding];
        for copy in binding.copies_made.iter().chain(binding.copies_received.iter()) {
            let copy = &self.arena[*copy];
            named.push(copy.block);
            named.push(copy.var);
        }
        {
            let mut n = notes.borrow_mut();
            for name in named {
                for kind in FOLLOWED {
                    n.read(Subject::Binding(name), kind);
                }
            }
        }
        for &node in way.nodes.iter().chain(binding.declarations.iter()) {
            if let Some(unit) = self.unit_of(tree, node) {
                notes.borrow_mut().looked_at(unit);
            }
        }
    }

    /// `units`: the units of the program as the model lists them.
    pub fn units(&self) -> &UnitTree<Js> {
        self.units.as_ref().expect("the units of the model are set by the assembler")
    }

    /// `unit_of`: the unit whose code holds `node`, `None` where it stands outside every unit.
    pub fn unit_of(&self, tree: &JsTree, node: NodeId) -> Option<NodeId> {
        let unit = if self.pieces.contains_key(&node) { node } else { covering_unit(tree, &MODEL_UNITS, node, None) };
        if self.pieces.contains_key(&unit) {
            Some(unit)
        } else {
            None
        }
    }

    /// `_root_listed_above`.
    pub fn root_listed_above(&self, tree: &JsTree, node: NodeId) -> Option<NodeId> {
        let mut cursor = node;
        while !self.pieces.contains_key(&cursor) {
            if (MODEL_UNITS.is_unit)(tree, cursor) {
                return None;
            }
            match tree.parent(cursor) {
                None => return if cursor == self.root { Some(self.units().root) } else { None },
                Some(parent) => cursor = parent,
            }
        }
        Some(cursor)
    }

    /// `_outside`: the nodes of `nodes` that do not lie in the subtree of `exclude`.
    pub fn outside(&self, tree: &JsTree, nodes: &[NodeId], exclude: NodeId) -> Vec<NodeId> {
        if matches!(tree.kind(exclude), Js::Identifier { .. }) {
            return nodes.iter().copied().filter(|n| *n != exclude).collect();
        }
        let around = self.root_listed_above(tree, exclude);
        nodes.iter().copied().filter(|n| !self.stands_in(tree, *n, exclude, around)).collect()
    }

    /// `_stands_in`: whether `node` is `code` or lies below it.
    pub fn stands_in(&self, tree: &JsTree, node: NodeId, code: NodeId, around: Option<NodeId>) -> bool {
        let unit = if around.is_none() { None } else { self.root_listed_above(tree, node) };
        let (Some(around), Some(mut unit)) = (around, unit) else {
            return node == code || tree.is_descendant_of(node, code);
        };
        let units = self.units();
        let mut start = node;
        while unit != around {
            match units.holding(unit) {
                None => return false,
                Some(holder) => {
                    start = unit;
                    unit = holder;
                }
            }
        }
        if code == around {
            return true;
        }
        let mut cursor = Some(start);
        while let Some(c) = cursor {
            if c == around {
                break;
            }
            if c == code {
                return true;
            }
            cursor = tree.parent(c);
        }
        false
    }

    /// `unit_as_read`: the unit whose code held `node` when a computation read it.
    pub fn unit_as_read(&self, tree: &JsTree, node: NodeId) -> Option<NodeId> {
        let unit = self.unit_of(tree, node);
        if unit.is_some() || tree.is_attached(node) {
            return unit;
        }
        let found = if (MODEL_UNITS.is_unit)(tree, node) { node } else { covering_unit(tree, &MODEL_UNITS, node, None) };
        if tree.kind(found).is_program() {
            None
        } else {
            Some(found)
        }
    }

    /// `_binding_value_channels`: the readable value channels of `binding` as `(site, value)`
    /// pairs and the completeness verdict.
    pub fn binding_value_channels(
        &self,
        tree: &JsTree,
        binding: Option<BindingId>,
        arguments: Option<&ArgumentMap>,
        ignore_dynamic_rebinds: bool,
    ) -> (Vec<(NodeId, NodeId)>, bool) {
        let Some(id) = binding.filter(|b| !self.arena[*b].declarations.is_empty()) else { return (Vec::new(), false) };
        let b = &self.arena[id];
        let mut channels: Vec<(NodeId, NodeId)> = Vec::new();
        let mut complete = (ignore_dynamic_rebinds || !self.binding_maybe_reassigned_dynamically(tree, id)) && !self.kept_by_the_host(tree, id);
        if b.supplied_by_host
            && !b
                .declarations
                .iter()
                .any(|d| declaration_named_by(tree, *d).is_some_and(|n| matches!(tree.kind(n), Js::FunctionDeclaration { .. })))
        {
            complete = false;
        }
        for &declaration in &b.declarations {
            if let Some(named) = declaration_named_by(tree, declaration) {
                let stores = match copy_received_by(&self.arena, b, Some(named)) {
                    None => true,
                    Some(c) => !self.arena[c].conditional && self.copy_stores_the_function(tree, c),
                };
                if stores {
                    channels.push((named, named));
                } else {
                    complete = false;
                }
                continue;
            }
            if let Some(p) = tree.parent(declaration) {
                if let Js::VariableDeclarator { id: Some(did), init } = tree.kind(p) {
                    if *did == declaration {
                        if b.stored_elsewhere.contains(&declaration) {
                            continue;
                        }
                        if loop_head_assigns(tree, p) {
                            complete = false;
                        }
                        if let Some(init) = init {
                            channels.push((p, *init));
                        }
                        continue;
                    }
                }
            }
            let parameter = match arguments {
                Some(map) if map.contains_key(&Some(id)) => declared_parameter(tree, declaration),
                _ => None,
            };
            if let (Some(map), Some((_, _, default))) = (arguments, parameter) {
                let argument = map[&Some(id)];
                if let Some(argument) = argument {
                    channels.push((declaration, argument));
                }
                if let Some(default) = default {
                    channels.push((declaration, default));
                } else if argument.is_none() {
                    complete = false;
                }
            } else {
                complete = false;
            }
        }
        for &write in &b.writes {
            if tree.parent(write).is_some_and(|p| matches!(tree.kind(p), Js::VariableDeclarator { .. })) {
                self.read_around(tree, write);
            }
            match stored_value(tree, write) {
                None => complete = false,
                Some(stored) => channels.push((write, stored)),
            }
        }
        (channels, complete)
    }

    /// `binding_value_sites` (a read path of `VALUES`): every node whose execution stores into
    /// `binding`, `None` where a value may arrive at no such node.
    pub fn binding_value_sites(&self, tree: &JsTree, binding: Option<BindingId>) -> Option<Vec<NodeId>> {
        let id = binding?;
        noted(ReadKind::Values, id);
        let b = &self.arena[id];
        if b.declarations.is_empty()
            || b.written_at_entry
            || b.has_indefinite_write()
            || b.supplied_by_host
            || self.binding_maybe_reassigned_dynamically(tree, id)
            || b.declarations.iter().any(|d| where_it_stores(tree, &self.arena, b, *d) == DeclarationStore::OnEntry)
        {
            return None;
        }
        Some(b.store_sites(tree, &self.arena))
    }

    /// `singular_value` (a read path of `VALUES`): the single value node `binding` provably
    /// holds.
    pub fn singular_value(&self, tree: &JsTree, binding: Option<BindingId>) -> Option<NodeId> {
        if let Some(b) = binding {
            noted(ReadKind::Values, b);
        }
        let (channels, complete) = self.binding_value_channels(tree, binding, None, false);
        if !complete || channels.len() != 1 {
            return None;
        }
        Some(channels[0].1)
    }

    /// `binding_establishment_sites` (a read path of `VALUES`): the nodes that must all have run
    /// before the `singular_value` of `binding` is installed.
    pub fn binding_establishment_sites(&self, tree: &JsTree, binding: Option<BindingId>, ignore_dynamic_rebinds: bool) -> Option<Vec<NodeId>> {
        let id = binding?;
        noted(ReadKind::Values, id);
        let (channels, complete) = self.binding_value_channels(tree, Some(id), None, ignore_dynamic_rebinds);
        if !complete || channels.len() != 1 {
            return None;
        }
        let site = channels[0].0;
        if matches!(tree.kind(site), Js::FunctionDeclaration { .. }) {
            return Some(if copy_received_by(&self.arena, &self.arena[id], Some(site)).is_some() { vec![site] } else { Vec::new() });
        }
        Some(vec![site])
    }

    /// `is_shadowed`: whether `name`, referenced at `at`, resolves to a binding declared strictly
    /// inside `outer`.
    pub fn is_shadowed(&self, tree: &JsTree, name: &str, at: NodeId, outer: ScopeId) -> bool {
        let mut binding = None;
        if let Js::Identifier { name: spelled, .. } = tree.kind(at) {
            if spelled == name {
                binding = self.copy_written_at(tree, at);
            }
        }
        if binding.is_none() {
            binding = self.lookup(tree, name, self.node_scope.get(&at).copied(), false, &[]);
        }
        match binding {
            None => false,
            Some(b) => self.arena.contains(outer, self.arena[b].scope, true),
        }
    }

    /// `_copy_written_at`: the `var` Annex B copies the function into where `node` is the name of
    /// a function declared in a block.
    pub fn copy_written_at(&self, tree: &JsTree, node: NodeId) -> Option<BindingId> {
        if !matches!(tree.kind(node), Js::Identifier { .. }) {
            return None;
        }
        let own = *self.binding_of.get(&node)?;
        let copy = copy_made_by(&self.arena, &self.arena[own], tree.parent(node))?;
        Some(self.arena[copy].var)
    }

    /// `may_run_as_strict`: the file may be an ES module, or the text makes the code strict.
    pub fn may_run_as_strict(&self, tree: &JsTree, node: NodeId) -> bool {
        self.file_kind().may_be_an_es_module() || strict_at(tree, node)
    }
}

#[cfg(test)]
#[path = "queries_a_tests.rs"]
mod tests;
