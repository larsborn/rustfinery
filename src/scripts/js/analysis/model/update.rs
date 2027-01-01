//! `SemanticModel` methods, lines 9115-12155 of `refinery.lib.scripts.js.analysis.model`
//! (wave 2, W2-update): the def-use build (`build_def_use`) and the end of an update
//! (`settle_update`), publishing, the facts of the program, the layers the units give, the filing
//! of lookups, the implicit globals, the holders of the global object, the references made
//! through member accesses, `arguments` objects and hand-overs of the global object, and the
//! queries that sit among them in the reference (`may_name_a_global`, `may_be_the_global_object`,
//! `target_function_of_call`, `function_reads_its_receiver`, ...).
//!
//! Port notes:
//! - The build and the update take `&mut self`; the steps that read only the model take `&self`.
//!   Every method takes the tree: `&mut JsTree` only where it hands it to code that needs it
//!   (`build_intrinsic_writes`), `&JsTree` everywhere else. Nothing here counts frames: the
//!   recursions of this part of the reference are bounded (`_source_of` recurses once, the
//!   receiver judgments by `_HANDED_OBJECT_OBSERVATION_DEPTH`), except
//!   `_may_be_the_object_read_off_itself`, which follows a chain of member accesses; it is left
//!   to the calibration of the frame budget.
//! - `_published_groups` is the index of a group (0 identifiers, 1 member accesses, 2 `arguments`
//!   objects, 3 hand-overs, 4 Annex B copies).
//! - `_text_matters` hands the check of a text the cell `declared_now` of the model, which the
//!   model refreshes (`refresh_declared_now`) before each place a check may run (forget, waits,
//!   sweep), as the reference reads `_names_declared_now` again whenever a kept check runs. The
//!   record of the declared names is read through `KeyAssumptions::beside`, which shares the
//!   record's `declared` slot and so follows a later `share`, since the check outlives the borrow
//!   of the model.
//! - Sets of nodes and bindings the reference iterates in hash order are iterated in insertion
//!   order; the results do not depend on that order (lists are put in source order by place).

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use super::binding::{crosses_dynamic_scope, noted_node, BindingId, BindingKind, ContainerRole, CopyId, JsModel, Role, ScopeId};
use super::facts::{GlobalInstalls, ProgramFacts, StoredAnswers, ANY_INSTALL};
use super::free::{
    call_of, constructs_unseen, container_reference_role, destructures_an_installer,
    enclosing_member_access, enclosing_operator, function_reaches_its_prototype, is_member_write_target, is_simple_assignment_target,
    is_the_this_of_a_script, is_unread_source, key_a_store_spells, lets_a_constructor_escape, may_store_another_value,
    member_reaches_dispatch_surface, pattern_identifiers, receiver_owner, reference_role,
    references_own_arguments, strict_at, walk_receiver_scope, writes_a_trusted_root, aliased_parameter_positions, stored_value,
    DISPLACING_CHAIN_KEYS, CALL_OR_APPLY, FUNCTION, FUNCTION_KEY, PROTO_KEY,
};
use super::free_b::{
    call_through_a_comma, call_whose_argument_may_be, displaces_arguments, enclosing_call, function_a_call_runs, function_bound_by,
    function_given_by, has_mapped_arguments, invocation, is_direct_eval_call, is_global_object_base, is_reflective_member, is_string_timer,
    last_positions, may_be_global_object_base, names_an_object_may_be, never, object_leaf_kind, object_leaves, observes_identity_alone,
    presence_test, read_built_function, read_program, reads_every_element_alone, texts_read_differently, GivenTexts, LeafKind, ShownCall,
    TextSite, TextSites, KEY_LISTINGS, STRING_KEY_LISTINGS, HANDED_OBJECT_OBSERVATION_DEPTH,
};
use super::semantic::SemanticModel;
use super::units::{
    host_parts, names_only, no_layers, reclose, Fact, Found, GlobalObjectHolders, HandOver, HolderJudgment, HolderKey, Level, Listed,
    PartItem, Place, Placement, UnitFacts, UnitLayers, UnitUses, Unresolved, UpdateSettled, UpdateState, UseList,
};
use crate::scripts::base::units::{covering_unit, UnitUpdate};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{Fact as ReadFact, ProgramFact};
use crate::scripts::js::analysis::environment::{HostEnvironment, COMMONJS_WRAPPER_PARAMETERS, GLOBAL_OBJECT_ALIASES, STRING_EVAL_NAMES};
use crate::scripts::js::analysis::intrinsics::{build_intrinsic_writes, denoting_leaves};
use crate::scripts::js::analysis::pieces::{Piece, ScopeChanges, Uses};
use crate::scripts::js::analysis::reads::{self, ReadKind};
use crate::scripts::js::analysis::texts::{CodeReading, FUNCTION_KINDS};
use crate::scripts::js::analysis::units::{stands_at_the_top, MODEL_UNITS};
use crate::scripts::js::keys::{
    accessor_install_method, call_argument, call_arguments, call_reading_an_installer, concatenation_spells, expression_key,
    installers_read, installs_read_off, key_is, key_may_be, key_named, key_text, no_is_stricter, unheld, ArgumentTexts, KeyAssumptions,
    Names, TextMatters,
};
use crate::scripts::js::model::{strip_parens, Js, JsTree};

/// A reading of a site made again under given texts (the `again` of `_text_matters`).
type Again = Rc<dyn Fn(&JsTree, &GivenTexts) -> Option<CodeReading>>;

/// What decides whether a hand-over site holds the global object (`_Holding | frozenset[Binding]`).
enum Needs {
    Always,
    Bindings(IndexSet<BindingId>),
}

/// What decides whether one name or `this` holds the global object (`_Holding | Binding | None`).
enum Need {
    Always,
    Binding(BindingId),
}

/// What the `arguments` of a code is and aliases (`_arguments_of`).
pub type Aliased = (Option<BindingId>, Option<Vec<Option<BindingId>>>);

/// The parameters of a function mapped to the arguments a call supplies (`_argument_parameter_map`).
pub type ParameterMap = IndexMap<Option<BindingId>, Option<NodeId>>;

fn nodes_of(items: &[PartItem]) -> impl Iterator<Item = (usize, NodeId)> + '_ {
    items.iter().enumerate().filter_map(|(index, item)| match item {
        PartItem::Node(node) => Some((index, *node)),
        _ => None,
    })
}

fn regions_of(items: &[PartItem]) -> Vec<NodeId> {
    items
        .iter()
        .filter_map(|item| match item {
            PartItem::Region(unit) => Some(*unit),
            _ => None,
        })
        .collect()
}

fn identifier(tree: &JsTree, node: NodeId) -> Option<&str> {
    match tree.kind(node) {
        Js::Identifier { name, .. } => Some(name.as_str()),
        _ => None,
    }
}

fn is_identifier(tree: &JsTree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| matches!(tree.kind(n), Js::Identifier { .. }))
}

fn member_object(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    match tree.kind(node) {
        Js::MemberExpression { object, .. } => *object,
        _ => None,
    }
}

fn callee_of(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    match tree.kind(node) {
        Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => *callee,
        _ => None,
    }
}

fn is_alias(name: &str) -> bool {
    GLOBAL_OBJECT_ALIASES.contains(name)
}

fn placed(place: &Place, index: usize) -> Place {
    let mut place = place.clone();
    place.push(index);
    place
}

fn listed(of: IndexMap<BindingId, Vec<(usize, UseList, NodeId)>>, captured: &HashSet<BindingId>) -> UnitUses {
    of.into_iter().map(|(binding, uses)| (binding, Listed { captures: captured.contains(&binding), uses })).collect()
}

fn walk_part(piece: &Piece) -> Vec<PartItem> {
    piece.walk.clone()
}

fn identifiers_part(piece: &Piece) -> Vec<PartItem> {
    piece.identifiers.clone()
}

fn members_part(piece: &Piece) -> Vec<PartItem> {
    piece.members.clone()
}

fn reflective_part(piece: &Piece) -> Vec<PartItem> {
    piece.reflective.clone()
}

fn copies_part(piece: &Piece) -> Vec<PartItem> {
    piece.copies.clone()
}

fn hand_overs_part(piece: &Piece) -> Vec<PartItem> {
    piece.hand_overs.clone()
}

impl SemanticModel {
    // --------------------------------------------------------------------------------------------
    // The build and the end of an update
    // --------------------------------------------------------------------------------------------

    /// `_build_def_use`: record every reference of the program against the binding it reaches,
    /// and find the facts that read the whole program, step by step, each published before the
    /// next reads it.
    pub fn build_def_use(&mut self, tree: &mut JsTree) {
        {
            let growth = self.growth.as_ref().expect("a build holds its growth");
            let mut touched: IndexSet<BindingId> = growth.bindings_declared().iter().copied().collect();
            touched.extend(growth.absence_changes(&self.arena));
            self.update.touched = touched;
        }
        self.recording_def_use = true;
        self.create_implicit_globals(tree);
        self.growth.as_mut().expect("a build holds its growth").settle(&self.arena);
        self.record_def_use_references(tree);
        self.publish(tree, 1);
        let holders = self.holders_of_the_global_object(tree);
        self.layers.global_object_holders = holders.held;
        self.layers.global_object_wide_holders = holders.wide;
        self.record_member_references(tree);
        self.recording_def_use = false;
        self.publish(tree, 2);
        self.record_program_facts(tree);
        self.record_arguments_alias_references(tree);
        let sites = self.gated_hand_overs(tree);
        if !sites.is_empty() {
            let mut holding = self.kept.handed.holding(&self.arena);
            holding.extend(self.kept.copied.holding());
            let growth = self.growth.as_mut().expect("a build holds its growth");
            for binding in holding {
                growth.hold(&self.arena, binding);
            }
        }
        self.publish(tree, 3);
        self.record_global_object_alias_references(tree, &sites);
        self.publish(tree, 4);
        self.record_copy_reads();
        self.publish(tree, 5);
        self.kept.deleted = self.scan_deleted_host_globals(tree);
    }

    /// `_settle_update`: end the update `build_def_use` made and answer what its report names.
    pub fn settle_update(&mut self, tree: &JsTree) -> UpdateSettled {
        let built: HashSet<NodeId> = self.update.built.iter().copied().collect();
        if let Some(since) = self.update.since {
            let stored = self.stores_again(tree, &built, since);
            self.growth.as_mut().expect("a build holds its growth").store_again(stored);
        }
        let update = std::mem::take(&mut self.update);
        UpdateSettled {
            relooked: update.due.iter().chain(update.named_again.iter()).filter(|u| !built.contains(*u)).copied().collect(),
            refiled: update.refiled.iter().copied().collect(),
            moved: update.moved.iter().map(|(binding, units)| (*binding, units.iter().copied().collect())).collect(),
            rejudged: update.rejudged.iter().copied().collect(),
        }
    }

    /// `_stores_again`.
    pub fn stores_again(&self, tree: &JsTree, built: &HashSet<NodeId>, since: u64) -> IndexSet<BindingId> {
        let update = &self.update;
        let before: HashMap<NodeId, &Piece> = update.gone.iter().copied().zip(update.pieces_gone.iter()).collect();
        let mut stored: IndexSet<BindingId> = IndexSet::new();
        let units: Vec<NodeId> = update.built.iter().copied().chain(update.due.iter().copied().filter(|u| !built.contains(u))).collect();
        for unit in units {
            let mut known: Option<HashSet<NodeId>> = None;
            if built.contains(&unit) {
                match before.get(&unit) {
                    None => {
                        stored.extend(self.sites_in(unit).into_iter().map(|(binding, _)| binding));
                        continue;
                    }
                    Some(old) => {
                        let mut nodes: HashSet<NodeId> = old
                            .walk
                            .iter()
                            .filter_map(|item| match item {
                                PartItem::Node(n) | PartItem::Region(n) => Some(*n),
                                PartItem::Copy(_) => None,
                            })
                            .collect();
                        nodes.insert(unit);
                        known = Some(nodes);
                    }
                }
            }
            for (binding, site) in self.sites_in(unit) {
                if !stored.contains(&binding) && may_store_another_value(tree, site, unit, known.as_ref(), &update.resolved_again, since) {
                    stored.insert(binding);
                }
            }
        }
        stored
    }

    /// `_sites_in`: the declarations and writes of the code of `unit`, each with its binding.
    pub fn sites_in(&self, unit: NodeId) -> Vec<(BindingId, NodeId)> {
        let piece = &self.pieces[&unit];
        let mut out: Vec<(BindingId, NodeId)> = piece.declarations.clone();
        out.extend(piece.misdirected.iter().copied());
        if let Some(top) = &piece.top {
            let script = &self.arena[self.root_scope].bindings;
            for declared in top.hoisted.iter().chain(&top.imported).chain(&top.lexical) {
                if let Some(binding) = script.get(&declared.name) {
                    out.push((*binding, declared.identifier));
                }
            }
        }
        let kept = &self.kept;
        for group in [&kept.identifier_refs, &kept.member_refs, &kept.arguments_refs] {
            if let Some(uses) = group.of.get(&unit) {
                for (binding, listed) in uses {
                    for (_, kind, node) in &listed.uses {
                        if *kind != UseList::Reads {
                            out.push((*binding, *node));
                        }
                    }
                }
            }
        }
        out
    }

    fn group_uses(&self, tree: &JsTree, group: usize, binding: BindingId) -> Option<Uses> {
        match group {
            0 => self.kept.identifier_refs.uses_of(tree, binding),
            1 => self.kept.member_refs.uses_of(tree, binding),
            2 => self.kept.arguments_refs.uses_of(tree, binding),
            3 => self.kept.handed.uses_of(&self.arena, binding),
            _ => self.kept.copied.uses_of(binding),
        }
    }

    fn group_has(&self, group: usize, binding: BindingId) -> bool {
        match group {
            0 => self.kept.identifier_refs.has(binding),
            1 => self.kept.member_refs.has(binding),
            2 => self.kept.arguments_refs.has(binding),
            3 => self.kept.handed.has(&self.arena, binding),
            _ => self.kept.copied.has(binding),
        }
    }

    fn group_captured(&self, group: usize, binding: BindingId) -> bool {
        match group {
            0 => self.kept.identifier_refs.captured(binding),
            1 => self.kept.member_refs.captured(binding),
            2 => self.kept.arguments_refs.captured(binding),
            3 => self.kept.handed.captured(&self.arena, binding),
            _ => self.kept.copied.captured(binding),
        }
    }

    /// `_publish`: publish the bindings the build holds with what it found of them up to `stage`.
    pub fn publish(&mut self, tree: &JsTree, stage: usize) {
        let growth = self.growth.as_ref().expect("a build holds its growth");
        let held = growth.held.clone();
        let published = self.update.published.min(held.len());
        let mut bindings: Vec<BindingId> = if stage == 1 { held.clone() } else { held[published..].to_vec() };
        if stage != 1 && stage > 0 && self.update.stage < stage as i64 {
            let later = stage - 1;
            bindings.extend(held[..published].iter().copied().filter(|b| self.group_has(later, *b)));
        }
        let dropped: HashSet<BindingId> = if stage > 0 { growth.bindings_dropped().clone() } else { HashSet::new() };
        for binding in bindings {
            if dropped.contains(&binding) {
                continue;
            }
            let grown = self.growth.as_ref().expect("a build holds its growth").declared(binding).cloned();
            let mut parts: Vec<Uses> = (0..stage).filter_map(|g| self.group_uses(tree, g, binding)).collect();
            let captured = (0..stage).any(|g| self.group_captured(g, binding));
            let through = (1..stage).any(|g| self.group_has(g, binding));
            let exported = stage > 0 && self.kept.exported.units.contains(&binding);
            let reachable = stage > 3 && self.kept.handed.reaches(&self.arena, binding);
            let record = &mut self.arena[binding];
            if let Some(grown) = grown {
                record.declarations = grown.declarations;
                record.copies_made = grown.copies_made;
                record.copies_received = grown.copies_received;
                record.stored_elsewhere = grown.stored_elsewhere;
            }
            if parts.len() == 1 {
                let uses = parts.pop().expect("one part");
                record.reads = uses.reads;
                record.writes = uses.writes;
                record.dynamic_refs = uses.dynamic_refs;
                record.indefinite_writes = uses.indefinite_writes;
            } else {
                record.reads = parts.iter().flat_map(|u| u.reads.iter().copied()).collect();
                record.writes = parts.iter().flat_map(|u| u.writes.iter().copied()).collect();
                record.dynamic_refs = parts.iter().flat_map(|u| u.dynamic_refs.iter().copied()).collect();
                record.indefinite_writes = parts.iter().flat_map(|u| u.indefinite_writes.iter().copied()).collect();
            }
            record.captured = captured;
            record.referenced_through_an_alias = through;
            record.exported = exported;
            record.reachable_through_a_handed_object = reachable;
        }
        self.update.published = held.len();
        self.update.stage = self.update.stage.max(stage as i64);
    }

    // --------------------------------------------------------------------------------------------
    // The facts of the program
    // --------------------------------------------------------------------------------------------

    /// `_record_program_facts`.
    pub fn record_program_facts(&mut self, tree: &JsTree) {
        for unit in self.update.gone.clone() {
            self.kept.facts.forget(unit);
        }
        let changed: Vec<BindingId> = {
            let growth = self.growth.as_ref().expect("a build holds its growth");
            let readers = &self.kept.facts.host_readers;
            self.update
                .touched
                .iter()
                .copied()
                .filter(|b| readers.units.contains(b) && growth.parts_changed(&self.arena, *b).intersects(host_parts()))
                .collect()
        };
        let mut due: IndexSet<NodeId> = self.update.due.clone();
        due.extend(self.kept.facts.host_readers.naming(changed.iter()));
        let flipped: Vec<HolderKey> = self.update.holders_flipped.iter().copied().collect();
        due.extend(self.units_asking_about(tree, &flipped));
        for unit in due {
            let part = self.facts_in(tree, unit);
            self.kept.facts.record(unit, part);
        }
        for unit in self.update.reordered.clone() {
            self.kept.facts.touch(unit);
        }
        let placement = Placement::new(tree, &self.top_index, &self.pieces, walk_part, false);
        self.kept.facts.merge(&placement);
        let parts = &self.kept.facts;
        let root = self.root;
        let mut surfaces = parts.surfaces.clone();
        if is_unread_source(tree, root) {
            surfaces.insert(0, root);
        }
        let mut code_loads = parts.code_loads.clone();
        if !parts.holding.is_empty() {
            let declarators: Vec<NodeId> = parts.holding.values().flatten().copied().collect();
            let through = self.loads_through_names_holding_require(tree, &declarators);
            code_loads.extend(through);
            let mut keyed: Vec<(Place, NodeId)> = code_loads
                .into_iter()
                .map(|load| (placement.of_item(strip_parens(tree, callee_of(tree, load)).expect("a load of code has a callee")), load))
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            code_loads = keyed.into_iter().map(|(_, load)| load).collect();
        }
        let body_nonempty = match tree.kind(root) {
            Js::Script { body, .. } => !body.is_empty(),
            _ => false,
        };
        let facts = ProgramFacts {
            reflection_surfaces: surfaces,
            read_as_global_code: parts.read_as_global_code.clone(),
            with_statement: parts.holds(Fact::WithStatement),
            import_declaration: parts.holds(Fact::ImportDeclaration),
            imports_code: parts.holds(Fact::ImportsCode),
            opaque_global_writes: parts.opaque_writes.clone(),
            dispatch_surface: parts.holds(Fact::DispatchSurface),
            spells_caller: parts.holds(Fact::SpellsCaller),
            constructors_escape: parts.holds(Fact::ConstructorEscapes),
            constructs_unseen: parts.holds(Fact::ConstructsUnseen),
            code_loads,
            declares_only_functions: body_nonempty && !parts.holds(Fact::NotAFunction),
            trusted_roots_written: parts.holds(Fact::WritesATrustedRoot),
            installs: parts.installs(),
            global_keys_read: parts.global_keys.keys().cloned().collect(),
        };
        drop(placement);
        self.layers.facts = Some(facts);
    }

    /// `_facts_in`: what the code of the piece of `unit` gives the facts of the program.
    pub fn facts_in(&mut self, tree: &JsTree, unit: NodeId) -> UnitFacts {
        let piece = self.pieces[&unit].clone();
        let mut facts: HashSet<Fact> = HashSet::new();
        let mut surfaces: Vec<(usize, NodeId)> = Vec::new();
        let mut read_as_global_code: Vec<(usize, NodeId, String)> = Vec::new();
        let mut writes: Vec<(usize, NodeId)> = Vec::new();
        let mut loads: Vec<(usize, NodeId)> = Vec::new();
        let mut hosts: HashSet<BindingId> = HashSet::new();
        let mut holders: Vec<NodeId> = Vec::new();
        let mut global_keys: HashSet<String> = HashSet::new();
        let mut concatenations: Vec<NodeId> = Vec::new();
        let mut keys: HashSet<String> = HashSet::new();
        let assumed = KeyAssumptions::default();
        if piece.top.is_some() && !matches!(tree.kind(unit), Js::FunctionDeclaration { .. } | Js::EmptyStatement {}) {
            facts.insert(Fact::NotAFunction);
        }
        if piece.runs_another_module
            && matches!(tree.kind(unit), Js::ImportDeclaration { .. } | Js::ExportAllDeclaration { .. } | Js::ExportNamedDeclaration { .. })
            && self.declaration_loads_code(tree, unit)
        {
            facts.insert(Fact::ImportsCode);
        }
        for (index, node) in nodes_of(&piece.walk) {
            let kind = tree.kind(node);
            if self.is_opaque_surface(tree, node) {
                surfaces.push((index, node));
                if matches!(kind, Js::Identifier { .. }) {
                    if let Some(name) = SemanticModel::name_read_as_global_code(tree, node) {
                        read_as_global_code.push((index, node, name));
                    }
                }
            } else if matches!(kind, Js::WithStatement { .. }) {
                facts.insert(Fact::WithStatement);
            }
            if matches!(kind, Js::ImportDeclaration { .. }) {
                facts.insert(Fact::ImportDeclaration);
            }
            if matches!(kind, Js::MemberExpression { .. })
                && super::free::opaque_global_write(tree, node, &mut |base| self.may_be_the_global_object(tree, base))
            {
                writes.push((index, node));
            }
            if self.reaches_dispatch_surface(tree, node) {
                facts.insert(Fact::DispatchSurface);
            }
            if self.may_read_caller_at(tree, node) {
                facts.insert(Fact::SpellsCaller);
            }
            if let Js::BinaryExpression { operator, .. } = kind {
                if operator == "+" {
                    concatenations.push(node);
                }
            } else if lets_a_constructor_escape(tree, node) {
                facts.insert(Fact::ConstructorEscapes);
            }
            if constructs_unseen(tree, node, &self.assumed_keys) {
                facts.insert(Fact::ConstructsUnseen);
            }
            if writes_a_trusted_root(tree, node) {
                facts.insert(Fact::WritesATrustedRoot);
            }
            if let Some(install) = self.install_at(tree, node, &assumed) {
                match install.keys {
                    None => {
                        facts.insert(Fact::InstallsUnbounded);
                    }
                    Some(installed) => {
                        facts.insert(Fact::Installs);
                        keys.extend(installed);
                    }
                }
            }
            if matches!(kind, Js::Identifier { .. } | Js::MemberExpression { .. }) {
                if let Some(name) = self.host_require_name(tree, node) {
                    if let Some(binding) = self.resolve(tree, name) {
                        hosts.insert(binding);
                    }
                    if let Some(load) = self.loads_code_from_outside(tree, node, name) {
                        loads.push((index, load));
                    }
                    if let Some(declarator) = tree.parent(node) {
                        if matches!(tree.kind(declarator), Js::VariableDeclarator { init, .. } if *init == Some(node)) {
                            holders.push(declarator);
                        }
                    }
                }
            }
            global_keys.extend(self.global_keys_read_at(tree, node));
            if let Some((_, None)) = self.trusted_code_at(tree, node) {
                surfaces.push((index, node));
            }
        }
        if !facts.contains(&Fact::ConstructorEscapes) && concatenation_spells(tree, &concatenations, "constructor") {
            facts.insert(Fact::ConstructorEscapes);
        }
        UnitFacts {
            facts,
            surfaces,
            read_as_global_code,
            opaque_writes: writes,
            code_loads: loads,
            host_names: hosts,
            install_keys: keys,
            install_assumed: assumed.items(),
            holders,
            global_keys,
        }
    }

    /// `_trusted_code_at`: the site `node` is, with the names the code it runs spells, where it
    /// is a surface the trusting model takes for inert and the code is handed to it as texts.
    pub fn trusted_code_at(&mut self, tree: &JsTree, node: NodeId) -> Option<(TextSite, Option<Vec<String>>)> {
        if !self.trust_eval() {
            return None;
        }
        let mut direct: Option<NodeId> = None;
        let reading: Option<CodeReading>;
        let immediate: bool;
        match tree.kind(node) {
            Js::Identifier { name, .. } => {
                if !self.reads_reflective_intrinsic(tree, node) || !self.surface_is_trusted(tree, node) {
                    return None;
                }
                let is_function = name == "Function";
                let call = if is_function { call_through_a_comma(tree, node) } else { call_of(tree, node) }?;
                if call_arguments(tree, call).is_empty() {
                    return None;
                }
                if is_function {
                    reading = self.read_construction(tree, call, &["function"]);
                    immediate = call_of(tree, call).is_some();
                } else if matches!(tree.kind(call), Js::CallExpression { .. }) {
                    reading = self.read_evaluation(tree, call);
                    immediate = true;
                    direct = Some(call);
                } else {
                    return None;
                }
            }
            Js::MemberExpression { .. } => {
                if !self.surface_is_trusted(tree, node) || !is_reflective_member(tree, node, &self.assumed_keys, &[]) {
                    return None;
                }
                let call = call_of(tree, node)?;
                if call_arguments(tree, call).is_empty() {
                    return None;
                }
                if key_is(tree, node, FUNCTION_KEY, &no_is_stricter()) {
                    reading = self.read_construction(tree, call, &["function"]);
                } else {
                    reading = self.read_construction(tree, call, FUNCTION_KINDS);
                    reading.as_ref()?;
                }
                immediate = call_of(tree, call).is_some();
            }
            Js::CallExpression { .. } if is_string_timer(tree, node, &self.assumed_keys, true) => {
                reading = self.read_evaluation(tree, node);
                immediate = false;
            }
            _ => return None,
        }
        let reading = match reading {
            Some(reading) if !reading.escapes => reading,
            _ => return Some((TextSite { node, runs_here: false, direct }, None)),
        };
        if reading.names.is_empty() {
            return None;
        }
        let runs_here = immediate && !reading.leaves_code && reading.names.iter().all(|n| !STRING_EVAL_NAMES.contains(n.as_str()));
        Some((TextSite { node, runs_here, direct }, Some(reading.names.into_iter().collect())))
    }

    /// `_read_construction`.
    pub fn read_construction(&mut self, tree: &JsTree, call: NodeId, kinds: &'static [&'static str]) -> Option<CodeReading> {
        let environment = self.environment().clone();
        let again_environment = environment.clone();
        let again: Again = Rc::new(move |tree: &JsTree, given: &GivenTexts| {
            let matters: TextMatters = Rc::new(never);
            read_built_function(tree, call, kinds, &unheld(), again_environment.clone(), &matters, Some(given))
        });
        let matters = self.text_matters(again);
        read_built_function(tree, call, kinds, &self.assumed_keys, environment, &matters, None)
    }

    /// `_read_evaluation`.
    pub fn read_evaluation(&mut self, tree: &JsTree, call: NodeId) -> Option<CodeReading> {
        let environment = self.environment().clone();
        let again_environment = environment.clone();
        let again: Again = Rc::new(move |tree: &JsTree, given: &GivenTexts| {
            let matters: TextMatters = Rc::new(never);
            read_program(tree, call, &unheld(), again_environment.clone(), &matters, Some(given))
        });
        let matters = self.text_matters(again);
        read_program(tree, call, &self.assumed_keys, environment, &matters, None)
    }

    /// `_text_matters`.
    pub fn text_matters(&mut self, again: Again) -> TextMatters {
        self.note_the_declared_names();
        // The reference binds the record and `self._names_declared_now`: both are read when the
        // reader is asked, so `beside` follows a later `share` and the cell a later update.
        let proxy = self.assumed_keys.beside();
        self.refresh_declared_now();
        let now = self.declared_now.clone();
        Rc::new(move |tree: &JsTree, index: usize, texts: &ArgumentTexts| {
            texts_read_differently(&proxy, &mut || now.borrow().clone(), &mut |given| again(tree, given), index, texts)
        })
    }

    /// Brings `declared_now` to the scopes as they stand (`_names_declared_now`): called before
    /// every place a reader `_text_matters` handed out may be asked (`KeyAssumptions.forget`,
    /// `look_at_what_waits`, `sweep`).
    pub fn refresh_declared_now(&self) {
        let names = self.names_declared_now();
        *self.declared_now.borrow_mut() = names;
    }

    /// `_note_the_declared_names`.
    pub fn note_the_declared_names(&mut self) {
        if !self.update.declared_noted {
            let names = self.names_declared_now();
            self.assumed_keys.declared().borrow_mut().extend(names);
            self.update.declared_noted = true;
        }
    }

    /// `_names_declared_now`.
    pub fn names_declared_now(&self) -> Names {
        let mut names = Names::new();
        let mut scopes = vec![self.root_scope];
        while let Some(scope) = scopes.pop() {
            let scope = &self.arena[scope];
            names.extend(scope.bindings.keys().cloned());
            scopes.extend(scope.children.iter().copied());
        }
        names
    }

    /// `_global_keys_read_at`.
    pub fn global_keys_read_at(&self, tree: &JsTree, node: NodeId) -> Vec<String> {
        let mut out = Vec::new();
        match tree.kind(node) {
            Js::MemberExpression { object, .. } => {
                if !self.may_be_the_global_object(tree, *object) {
                    return out;
                }
                if is_simple_assignment_target(tree, node) {
                    return out;
                }
                if let Some(key) = key_text(tree, node) {
                    out.push(key);
                }
                return out;
            }
            _ => {}
        }
        if let Some((subject, asked)) = presence_test(tree, node) {
            if !self.may_be_the_global_object(tree, Some(subject)) {
                return out;
            }
            if let Some(key) = expression_key(tree, strip_parens(tree, Some(asked))) {
                out.push(key);
            }
            return out;
        }
        let (pattern, source) = match tree.kind(node) {
            Js::VariableDeclarator { id, init } => (*id, *init),
            Js::AssignmentExpression { left, right, .. } => (*left, *right),
            _ => return out,
        };
        let Some(pattern) = pattern else { return out };
        let Js::ObjectPattern { properties, .. } = tree.kind(pattern) else { return out };
        if !self.may_be_the_global_object(tree, source) {
            return out;
        }
        for prop in properties {
            if matches!(tree.kind(*prop), Js::Property { .. }) {
                if let Some(key) = key_text(tree, *prop) {
                    out.push(key);
                }
            }
        }
        out
    }

    /// `_install_at`.
    pub fn install_at(&self, tree: &JsTree, node: NodeId, assumed: &KeyAssumptions) -> Option<GlobalInstalls> {
        if destructures_an_installer(tree, node, assumed) {
            return Some(ANY_INSTALL);
        }
        let Js::MemberExpression { object, .. } = tree.kind(node) else { return None };
        if accessor_install_method(tree, node, assumed).is_some() {
            let Some(call) = call_reading_an_installer(tree, node) else { return Some(ANY_INSTALL) };
            if call_argument(tree, call, 0).is_some_and(|a| matches!(tree.kind(a), Js::SpreadElement { .. })) {
                return Some(ANY_INSTALL);
            }
            let mut keys = Names::new();
            for (callee, receiver) in installers_read(tree, call) {
                if callee != node {
                    continue;
                }
                for install in installs_read_off(tree, call, callee, receiver) {
                    match install.key {
                        None => return Some(ANY_INSTALL),
                        Some(key) => {
                            keys.insert(key);
                        }
                    }
                }
            }
            return Some(GlobalInstalls { pristine: false, keys: Some(keys) });
        }
        if is_member_write_target(tree, node) && self.may_be_the_global_object(tree, *object) && key_is(tree, node, PROTO_KEY, assumed) {
            return Some(ANY_INSTALL);
        }
        None
    }

    /// `_record_copy_reads`.
    pub fn record_copy_reads(&mut self) {
        let growth = self.growth.as_mut().expect("a build holds its growth");
        let arena = &self.arena;
        let copied = &mut self.kept.copied;
        let dropped = growth.bindings_dropped().clone();
        let mut blocks: IndexSet<BindingId> = dropped.iter().copied().filter(|b| copied.merged.contains_key(b)).collect();
        for binding in growth.held.clone() {
            if !arena[binding].copies_made.is_empty() || copied.merged.contains_key(&binding) {
                blocks.insert(binding);
            }
            blocks.extend(arena[binding].copies_received.iter().map(|c| arena[*c].block));
        }
        for block in blocks {
            let reads: Vec<NodeId> = if dropped.contains(&block) {
                Vec::new()
            } else {
                arena[block].copies_made.iter().filter(|c| arena[**c].observed(arena)).map(|c| arena[*c].declaration).collect()
            };
            let captured = reads.iter().any(|n| arena[block].captured_from(arena, self.node_scope.get(n).copied()));
            if copied.give(block, reads, captured) {
                growth.hold(arena, block);
                self.update.rejudged.insert(block);
            }
        }
    }

    /// `_exported_by`.
    pub fn exported_by(&self, tree: &JsTree, declaration: NodeId) -> Vec<BindingId> {
        match tree.kind(declaration) {
            Js::ExportDefaultDeclaration { declaration } => self.declared_under_export(tree, *declaration),
            Js::ExportNamedDeclaration { declaration: Some(inner), .. } => self.declared_under_export(tree, Some(*inner)),
            Js::ExportNamedDeclaration { source: None, specifiers, .. } => {
                let mut out = Vec::new();
                for specifier in specifiers {
                    if let Js::ExportSpecifier { local: Some(local), .. } = tree.kind(*specifier) {
                        if is_identifier(tree, Some(*local)) {
                            if let Some(binding) = self.resolve(tree, *local) {
                                out.push(binding);
                            }
                        }
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }

    /// `_declared_under_export`.
    pub fn declared_under_export(&self, tree: &JsTree, declaration: Option<NodeId>) -> Vec<BindingId> {
        let mut out = Vec::new();
        let Some(declaration) = declaration else { return out };
        match tree.kind(declaration) {
            Js::VariableDeclaration { declarations, .. } => {
                for declarator in declarations {
                    if let Js::VariableDeclarator { id, .. } = tree.kind(*declarator) {
                        for ident in pattern_identifiers(tree, *id) {
                            if let Some(binding) = self.binding_of(tree, ident) {
                                out.push(binding);
                            }
                        }
                    }
                }
            }
            Js::FunctionDeclaration { id, .. } | Js::ClassDeclaration { id, .. } => {
                if let Some(id) = id {
                    if is_identifier(tree, Some(*id)) {
                        if let Some(binding) = self.binding_of(tree, *id) {
                            out.push(binding);
                        }
                    }
                }
            }
            _ => {}
        }
        out
    }

    // --------------------------------------------------------------------------------------------
    // The layers the units give
    // --------------------------------------------------------------------------------------------

    /// `_record_def_use_references`.
    pub fn record_def_use_references(&mut self, tree: &JsTree) {
        let root = self.root_scope;
        let names = self.growth.as_ref().expect("a build holds its growth").names_changed(&self.arena, root);
        self.update.root_names = names.clone();
        for name in &names {
            let mut units: Vec<NodeId> = self.leaving.get(&(Some(root), name.clone())).to_vec();
            units.extend(self.leaving.get(&(None, name.clone())).iter().copied());
            self.update.due.extend(units);
        }
        self.record_uses(tree);
        let mut refile = self.update.reordered.iter().any(|u| self.kept.reflecting.contains(u));
        let mut refile_texts = self.update.reordered.iter().any(|u| self.kept.texting.contains(u));
        self.update.deletes_changed = names.iter().any(|n| is_alias(n));
        self.update.holders_due = HashSet::new();
        self.update.holders_unasked = HashSet::new();
        let due: Vec<NodeId> = self.update.due.iter().copied().collect();
        let gone: Vec<NodeId> = self.update.gone.clone();
        for unit in gone.iter().chain(due.iter()).copied() {
            let Some(before) = self.kept.parts.shift_remove(&unit) else { continue };
            refile = refile || !before.reflective.is_empty();
            refile_texts = refile_texts || !before.text_sites.is_empty();
            self.update.deletes_changed = self.update.deletes_changed || !before.deletes.is_empty();
            let named = self.holders_named(before.held_names.iter());
            self.update.holders_due.extend(before.holders.iter().map(|b| HolderKey::Binding(*b)));
            self.update.holders_due.extend(named);
            let growth = self.growth.as_mut().expect("a build holds its growth");
            for binding in &before.exports {
                growth.hold(&self.arena, *binding);
            }
            self.forget_layers(unit);
        }
        for unit in due {
            let part = self.layers_in(tree, unit);
            if part != no_layers() {
                self.kept.parts.insert(unit, part.clone());
            }
            let asked: Vec<HolderKey> = part.asked.iter().copied().filter(|k| !self.kept.holder_results.contains_key(k)).collect();
            self.update.holders_due.extend(asked);
            refile = refile || !part.reflective.is_empty();
            refile_texts = refile_texts || !part.text_sites.is_empty();
            self.update.deletes_changed = self.update.deletes_changed || !part.deletes.is_empty();
            let named = self.holders_named(part.held_names.iter());
            self.update.holders_due.extend(part.holders.iter().map(|b| HolderKey::Binding(*b)));
            self.update.holders_due.extend(named);
            let growth = self.growth.as_mut().expect("a build holds its growth");
            for binding in &part.exports {
                growth.hold(&self.arena, *binding);
            }
            self.record_layers(unit, &part);
        }
        self.file_reflective_sites(tree, refile);
        self.file_text_sites(tree, refile_texts);
        self.layers.direct_eval_sites = self.kept.eval_filed.clone();
        self.layers.unread_source_sites = self.kept.unread_filed.clone();
        self.layers.module_may_be_reentered = !self.kept.reentering.is_empty();
    }

    /// `_layers_in`: what the code of the piece of `unit` gives the facts of the whole program.
    pub fn layers_in(&mut self, tree: &JsTree, unit: NodeId) -> UnitLayers {
        let piece = self.pieces[&unit].clone();
        let mut deletes: Vec<(NodeId, Option<String>)> = Vec::new();
        for node in &piece.deletes {
            let operand = match tree.kind(*node) {
                Js::UnaryExpression { operand, .. } => *operand,
                _ => None,
            };
            let Some(target) = strip_parens(tree, operand) else { continue };
            let Js::MemberExpression { object, .. } = tree.kind(target) else { continue };
            for base in object_leaves(tree, *object, None) {
                let Some(name) = identifier(tree, base) else { continue };
                if !is_alias(name) {
                    continue;
                }
                match self.found.get(&base) {
                    Some(Found::Unresolved(Unresolved::Free)) => deletes.push((target, Some(name.to_string()))),
                    Some(Found::Unresolved(Unresolved::Dynamic)) => deletes.push((target, None)),
                    _ => {}
                }
            }
        }
        let mut holders: HashSet<BindingId> = HashSet::new();
        for target in &piece.holder_stores {
            for binding in [self.declarator_store_binding(tree, *target), self.resolve(tree, *target)].into_iter().flatten() {
                holders.insert(binding);
            }
        }
        let mut held: HashSet<BindingId> = HashSet::new();
        let mut held_always = false;
        for (_, site) in nodes_of(&piece.hand_overs) {
            match self.holding_needs(tree, site) {
                Needs::Always => held_always = true,
                Needs::Bindings(needs) => held.extend(needs),
            }
        }
        let reflective: Vec<(usize, NodeId)> = nodes_of(&piece.reflective).collect();
        let exports: HashSet<BindingId> = piece.exports.iter().flat_map(|d| self.exported_by(tree, *d)).collect();
        let held_names: HashSet<String> = piece.global_holder_stores.iter().filter_map(|s| key_a_store_spells(tree, *s)).collect();
        let asked: HashSet<HolderKey> = self.holders_asked_in(tree, &piece).into_iter().collect();
        let arguments: Vec<(usize, NodeId)> =
            nodes_of(&piece.identifiers).filter(|(_, n)| identifier(tree, *n) == Some("arguments") && self.is_reference(tree, *n)).collect();
        let mut text_sites: Vec<(usize, TextSite, Option<Vec<String>>)> = Vec::new();
        for (index, node) in nodes_of(&piece.walk) {
            if let Some((site, names)) = self.trusted_code_at(tree, node) {
                text_sites.push((index, site, names));
            }
        }
        UnitLayers {
            reflective,
            exports,
            reenters: piece.runs_another_module,
            deletes,
            holders,
            held_names,
            held,
            held_always,
            asked,
            arguments,
            text_sites,
        }
    }

    /// `_holders_named`.
    pub fn holders_named<'a>(&self, names: impl IntoIterator<Item = &'a String>) -> Vec<HolderKey> {
        let mut out = Vec::new();
        for binding in self.globals_named(names) {
            out.push(HolderKey::Binding(binding));
            let called = HolderKey::Called(binding);
            if self.kept.holder_results.contains_key(&called) {
                out.push(called);
            }
        }
        out
    }

    /// `_globals_named`.
    pub fn globals_named<'a>(&self, names: impl IntoIterator<Item = &'a String>) -> Vec<BindingId> {
        let root = &self.arena[self.root_scope].bindings;
        names.into_iter().filter_map(|name| root.get(name).copied()).collect()
    }

    /// `_record_layers`.
    pub fn record_layers(&mut self, unit: NodeId, part: &UnitLayers) {
        let kept = &mut self.kept;
        if !part.reflective.is_empty() {
            kept.reflecting.insert(unit);
        }
        kept.exported.record(unit, part.exports.iter().copied());
        if part.reenters {
            kept.reentering.insert(unit);
        }
        if !part.deletes.is_empty() {
            kept.deleting.insert(unit);
        }
        kept.holder_targets.record(unit, part.holders.iter().copied());
        kept.holder_names.record(unit, part.held_names.iter().cloned());
        kept.hand_over_held.record(unit, part.held.iter().copied());
        kept.holder_asked.record(unit, part.asked.iter().copied());
        if part.held_always {
            kept.held_always.insert(unit);
        }
        if !part.arguments.is_empty() {
            kept.arguments_units.insert(unit);
        }
        if !part.text_sites.is_empty() {
            kept.texting.insert(unit);
        }
    }

    /// `_forget_layers`.
    pub fn forget_layers(&mut self, unit: NodeId) {
        let kept = &mut self.kept;
        kept.reflecting.shift_remove(&unit);
        kept.exported.forget(unit);
        kept.reentering.shift_remove(&unit);
        kept.deleting.shift_remove(&unit);
        kept.holder_targets.forget(unit);
        kept.holder_names.forget(unit);
        if let Some(asked) = kept.holder_asked.of.get(&unit) {
            self.update.holders_unasked.extend(asked.iter().copied());
        }
        kept.hand_over_held.forget(unit);
        kept.holder_asked.forget(unit);
        kept.held_always.shift_remove(&unit);
        kept.arguments_units.shift_remove(&unit);
        kept.texting.shift_remove(&unit);
    }

    /// `_file_text_sites`.
    pub fn file_text_sites(&mut self, tree: &JsTree, refile: bool) {
        if refile {
            let placement = Placement::new(tree, &self.top_index, &self.pieces, walk_part, false);
            let parts = &self.kept.parts;
            let mut sites: Vec<(Place, (TextSite, Option<Vec<String>>))> = Vec::new();
            for unit in &self.kept.texting {
                let base = placement.place(*unit);
                for (index, site, names) in &parts[unit].text_sites {
                    sites.push((placed(&base, *index), (*site, names.clone())));
                }
            }
            sites.sort_by(|a, b| a.0.cmp(&b.0));
            let record = TextSites::of(sites.into_iter().map(|(_, item)| item));
            if record != self.kept.text_sites {
                self.update.refiled.insert(ProgramFact::TrustedTextSites);
                self.kept.text_sites = record;
            }
        }
        self.layers.trusted_text_sites = self.kept.text_sites.clone();
    }

    /// `_file_reflective_sites`.
    pub fn file_reflective_sites(&mut self, tree: &JsTree, refile: bool) {
        let mut refile = refile;
        let kept = &mut self.kept;
        let evals_before: HashMap<NodeId, Vec<NodeId>> =
            kept.filed_sites.iter().filter(|n| !kept.eval_filed[*n].is_empty()).map(|n| (*n, kept.eval_filed[n].clone())).collect();
        let unread_before: HashMap<NodeId, Vec<NodeId>> =
            kept.filed_sites.iter().filter(|n| !kept.unread_filed[*n].is_empty()).map(|n| (*n, kept.unread_filed[n].clone())).collect();
        let arena = &self.arena;
        let closed: IndexSet<NodeId> = self
            .update
            .pieces_gone
            .iter()
            .flat_map(|p| p.scopes.iter())
            .filter(|s| arena[**s].is_var_scope())
            .map(|s| arena[*s].node)
            .collect();
        let mut opened: IndexSet<NodeId> = IndexSet::new();
        opened.insert(self.root);
        for unit in &self.update.built {
            opened.extend(self.pieces[unit].scopes.iter().filter(|s| arena[**s].is_var_scope()).map(|s| arena[*s].node));
        }
        for node in closed.iter().filter(|n| !opened.contains(*n)) {
            kept.eval_filed.shift_remove(node);
            kept.unread_filed.shift_remove(node);
            refile = true;
        }
        for node in &opened {
            if !kept.eval_filed.contains_key(node) {
                kept.eval_filed.insert(*node, Vec::new());
                kept.unread_filed.insert(*node, Vec::new());
                refile = true;
            }
        }
        let unread_root = is_unread_source(tree, self.root);
        if unread_root != kept.unread_root {
            kept.unread_root = unread_root;
            refile = true;
        }
        if !refile {
            return;
        }
        for node in kept.filed_sites.clone() {
            if kept.eval_filed.contains_key(&node) {
                kept.eval_filed.insert(node, Vec::new());
                kept.unread_filed.insert(node, Vec::new());
            }
        }
        let placement = Placement::new(tree, &self.top_index, &self.pieces, reflective_part, false);
        let mut sites: Vec<(Place, NodeId)> = Vec::new();
        for unit in &kept.reflecting {
            let base = placement.place(*unit);
            for (index, site) in &kept.parts[unit].reflective {
                sites.push((placed(&base, *index), *site));
            }
        }
        sites.sort_by(|a, b| a.0.cmp(&b.0));
        let mut eval_sites: IndexMap<NodeId, Vec<NodeId>> = IndexMap::new();
        let mut unread_sites: IndexMap<NodeId, Vec<NodeId>> = IndexMap::new();
        if unread_root {
            unread_sites.insert(self.root, vec![self.root]);
        }
        for (_, site) in sites {
            let filed = if is_direct_eval_call(tree, site) { &mut eval_sites } else { &mut unread_sites };
            let mut cursor = Some(site);
            while let Some(c) = cursor {
                if kept.eval_filed.contains_key(&c) {
                    filed.entry(c).or_default().push(site);
                }
                cursor = tree.parent(c);
            }
        }
        for (node, found) in &eval_sites {
            kept.eval_filed.insert(*node, found.clone());
        }
        for (node, found) in &unread_sites {
            kept.unread_filed.insert(*node, found.clone());
        }
        kept.filed_sites = eval_sites.keys().chain(unread_sites.keys()).copied().collect();
        let evals_now: HashMap<NodeId, Vec<NodeId>> = eval_sites.keys().map(|n| (*n, kept.eval_filed[n].clone())).collect();
        let unread_now: HashMap<NodeId, Vec<NodeId>> = unread_sites.keys().map(|n| (*n, kept.unread_filed[n].clone())).collect();
        if evals_before != evals_now {
            self.update.refiled.insert(ProgramFact::DirectEvalSites);
        }
        if unread_before != unread_now {
            self.update.refiled.insert(ProgramFact::UnreadSourceSites);
        }
    }

    /// `_scan_deleted_host_globals`.
    pub fn scan_deleted_host_globals(&self, tree: &JsTree) -> HashSet<String> {
        if *self.environment() == HostEnvironment::Universal {
            return HashSet::new();
        }
        if !self.update.deletes_changed {
            return self.kept.deleted.clone();
        }
        let root = &self.arena[self.root_scope].bindings;
        let mut deleted = HashSet::new();
        for unit in &self.kept.deleting {
            for (target, spelling) in &self.kept.parts[unit].deletes {
                if spelling.as_ref().is_some_and(|s| root.contains_key(s)) {
                    continue;
                }
                if let Some(name) = key_named(tree, *target, &self.assumed_keys) {
                    deleted.insert(name);
                }
            }
        }
        deleted
    }

    // --------------------------------------------------------------------------------------------
    // Lookups and their filing
    // --------------------------------------------------------------------------------------------

    /// `_reached_outside`.
    pub fn reached_outside(&self, tree: &JsTree, node: NodeId, binding: BindingId) -> Option<BindingId> {
        let parent = self.arena[self.arena[binding].scope].parent?;
        self.lookup(tree, identifier(tree, node)?, Some(parent), true, &[])
    }

    /// `_dynamically_reached`.
    pub fn dynamically_reached(&self, tree: &JsTree, node: NodeId, scope: Option<ScopeId>) -> Option<BindingId> {
        if !crosses_dynamic_scope(&self.arena, scope) {
            return None;
        }
        self.lookup(tree, identifier(tree, node)?, scope, true, &[])
    }

    /// `_declared_lookup`.
    pub fn declared_lookup(&self, tree: &JsTree, node: NodeId) -> (Found, Option<ScopeId>) {
        let name = identifier(tree, node).unwrap_or_default();
        let mut scope = self.node_scope.get(&node).copied();
        while let Some(s) = scope {
            let record = &self.arena[s];
            if let Some(binding) = record.bindings.get(name) {
                if self.arena[*binding].kind != BindingKind::ImplicitGlobal {
                    return (Found::Binding(*binding), Some(s));
                }
            }
            if record.is_dynamic {
                return (Found::Unresolved(Unresolved::Dynamic), Some(s));
            }
            scope = record.parent;
        }
        (Found::Unresolved(Unresolved::Free), None)
    }

    /// `_reached`.
    pub fn reached(&self, tree: &JsTree, node: NodeId) -> Option<BindingId> {
        match self.found[&node] {
            Found::Unresolved(Unresolved::Free) => self.arena[self.root_scope].bindings.get(identifier(tree, node)?).copied(),
            Found::Unresolved(Unresolved::Dynamic) => None,
            Found::Binding(binding) => Some(binding),
        }
    }

    /// `_look_up_references`.
    #[allow(clippy::too_many_arguments)]
    pub fn look_up_references(
        &mut self,
        tree: &JsTree,
        update: &UnitUpdate,
        built: &IndexMap<NodeId, Piece>,
        gone: &IndexMap<NodeId, Piece>,
        reordered: Vec<NodeId>,
        changes: ScopeChanges,
        absent: IndexSet<BindingId>,
        since: Option<u64>,
    ) {
        let _ = update; // `update.units` is the model's own unit tree (`self.units`)
        let mut due: IndexSet<NodeId> = IndexSet::new();
        for (unit, piece) in gone {
            self.forget_lookups(*unit, &piece.identifiers);
        }
        let moved = self.units_below(&changes.moved, built);
        for unit in built.keys() {
            self.look_up_unit(tree, *unit);
            due.insert(*unit);
        }
        for unit in &moved {
            let identifiers = self.pieces[unit].identifiers.clone();
            self.forget_lookups(*unit, &identifiers);
            self.look_up_unit(tree, *unit);
            due.insert(*unit);
        }
        let mut again: IndexMap<NodeId, IndexSet<String>> = IndexMap::new();
        for (scope, name) in &changes.gained {
            for unit in self.passing_through(*scope, name) {
                again.entry(unit).or_default().insert(name.clone());
            }
        }
        for (scope, name) in &changes.lost {
            for unit in self.leaving.get(&(Some(*scope), name.clone())) {
                again.entry(*unit).or_default().insert(name.clone());
            }
        }
        for binding in &absent {
            for unit in self.kept.identifier_refs.users.get(binding) {
                if self.pieces.contains_key(unit) {
                    again.entry(*unit).or_default().insert(self.arena[*binding].name.clone());
                }
            }
        }
        for (unit, names) in again {
            if !built.contains_key(&unit) && !moved.contains(&unit) {
                due.insert(unit);
                self.look_up_again(tree, unit, &names);
            }
        }
        let dropped: Vec<NodeId> = gone.keys().copied().filter(|u| !built.contains_key(u)).collect();
        let (units, pieces): (Vec<NodeId>, Vec<Piece>) = gone.iter().map(|(u, p)| (*u, p.clone())).unzip();
        self.update = UpdateState {
            gone: units,
            pieces_gone: pieces,
            built: built.keys().copied().collect(),
            reordered,
            due,
            dropped,
            since,
            ..UpdateState::default()
        };
    }

    /// `_reordered`: the units that stand elsewhere among the others than they did, with the
    /// units nested in them.
    pub fn reordered(&self, tree: &JsTree, update: &UnitUpdate, built: &IndexMap<NodeId, Piece>, gone: &IndexMap<NodeId, Piece>) -> Vec<NodeId> {
        let _ = tree;
        if gone.is_empty() && update.relisted.is_empty() {
            return Vec::new();
        }
        let new: HashSet<NodeId> = update.new.iter().copied().collect();
        let mut moved: Vec<NodeId> = Vec::new();
        let compare = |before: &[NodeId], after: &[NodeId], moved: &mut Vec<NodeId>| {
            let listed: HashSet<NodeId> = before.iter().copied().collect();
            let after_set: HashSet<NodeId> = after.iter().copied().collect();
            let first: Vec<NodeId> = before.iter().copied().filter(|u| after_set.contains(u)).collect();
            let second: Vec<NodeId> = after.iter().copied().filter(|u| listed.contains(u)).collect();
            if first.iter().zip(second.iter()).any(|(a, b)| a != b) {
                moved.extend(second.iter().copied());
            }
            moved.extend(after.iter().copied().filter(|u| !listed.contains(u) && !new.contains(u)));
        };
        let root = self.root;
        if let Some((_, statements)) = update.relisted.iter().find(|(unit, _)| *unit == root) {
            let nested: Vec<NodeId> = self.units.as_ref().map(|u| u.nested_in(root).to_vec()).unwrap_or_default();
            compare(statements, &nested, &mut moved);
        }
        for (unit, piece) in built {
            let before = gone.get(unit).map(|old| regions_of(&old.identifiers)).unwrap_or_default();
            compare(&before, &regions_of(&piece.identifiers), &mut moved);
        }
        let mut reordered: Vec<NodeId> = Vec::new();
        let mut seen: HashSet<NodeId> = HashSet::new();
        while let Some(unit) = moved.pop() {
            if !seen.insert(unit) {
                continue;
            }
            reordered.push(unit);
            if let Some(piece) = self.pieces.get(&unit) {
                moved.extend(regions_of(&piece.identifiers));
            }
        }
        reordered
    }

    /// `_units_below`.
    pub fn units_below(&self, scopes: &IndexSet<ScopeId>, built: &IndexMap<NodeId, Piece>) -> IndexSet<NodeId> {
        let mut below = IndexSet::new();
        if scopes.is_empty() {
            return below;
        }
        let Some(units) = self.units.as_ref() else { return below };
        for (unit, piece) in built {
            if !piece.scopes.iter().any(|s| scopes.contains(s)) {
                continue;
            }
            let mut pending: Vec<NodeId> = units.nested_in(*unit).to_vec();
            while let Some(inner) = pending.pop() {
                pending.extend(units.nested_in(inner).iter().copied());
                if built.contains_key(&inner) {
                    continue;
                }
                let mut cursor = Some(self.pieces[&inner].standing);
                while let Some(c) = cursor {
                    if scopes.contains(&c) {
                        below.insert(inner);
                        break;
                    }
                    cursor = self.arena[c].parent;
                }
            }
        }
        below
    }

    /// `_misdirected_stores`.
    pub fn misdirected_stores(&mut self, built: &IndexMap<NodeId, Piece>, gone: &IndexMap<NodeId, Piece>) -> Vec<(BindingId, NodeId)> {
        let storing = &mut self.kept.storing;
        storing.retain(|u| !gone.contains_key(u));
        storing.extend(built.iter().filter(|(_, p)| !p.misdirected.is_empty()).map(|(u, _)| *u));
        storing.iter().flat_map(|u| self.pieces[u].misdirected.iter().copied()).collect()
    }

    /// `_copies_in_order`.
    pub fn copies_in_order(&mut self, tree: &JsTree, built: &IndexMap<NodeId, Piece>, gone: &IndexMap<NodeId, Piece>, moved: &[NodeId]) -> Vec<CopyId> {
        let copying = &mut self.kept.copying;
        let mut merge = copying.iter().any(|u| gone.contains_key(u));
        copying.retain(|u| !gone.contains_key(u));
        for (unit, piece) in built {
            if piece.copies.iter().any(|item| matches!(item, PartItem::Copy(_))) {
                copying.insert(*unit);
                merge = true;
            }
        }
        if !merge && !copying.is_empty() {
            merge = copying.iter().any(|u| moved.contains(u));
        }
        if !merge {
            return self.kept.copies.clone();
        }
        let placement = Placement::new(tree, &self.top_index, &self.pieces, copies_part, false);
        let mut placed_copies: Vec<(Place, CopyId)> = Vec::new();
        for unit in &self.kept.copying {
            let base = placement.place(*unit);
            for (index, item) in self.pieces[unit].copies.iter().enumerate() {
                if let PartItem::Copy(copy) = item {
                    placed_copies.push((placed(&base, index), *copy));
                }
            }
        }
        placed_copies.sort_by(|a, b| a.0.cmp(&b.0));
        let copies: Vec<CopyId> = placed_copies.into_iter().map(|(_, c)| c).collect();
        drop(placement);
        self.kept.copies = copies.clone();
        copies
    }

    /// `_copies_at_the_top`.
    pub fn copies_at_the_top(&self) -> Vec<CopyId> {
        let index = &self.top_index;
        let script = self.root_scope;
        let mut statements: Vec<NodeId> = self.kept.copying.iter().copied().filter(|u| index.contains_key(u)).collect();
        statements.sort_by_key(|u| index[u]);
        let mut out = Vec::new();
        for statement in statements {
            for item in &self.pieces[&statement].copies {
                if let PartItem::Copy(copy) = item {
                    if self.arena[self.arena[*copy].var].scope == script {
                        out.push(*copy);
                    }
                }
            }
        }
        out
    }

    /// `_look_up_unit`: look up every reference of the piece of `unit` and file the unit.
    pub fn look_up_unit(&mut self, tree: &JsTree, unit: NodeId) {
        let piece = &self.pieces[&unit];
        let opened: HashSet<ScopeId> = piece.scopes.iter().copied().collect();
        let identifiers = piece.identifiers.clone();
        let mut filing: IndexSet<(Option<ScopeId>, String)> = IndexSet::new();
        for (_, node) in nodes_of(&identifiers) {
            let Some(name) = identifier(tree, node) else { continue };
            if self.found.contains_key(&node) || !self.is_reference(tree, node) {
                continue;
            }
            let (reached, end) = self.declared_lookup(tree, node);
            self.found.insert(node, reached);
            filing.extend(self.filing(name, reached, end, &opened));
        }
        self.file(unit, filing);
    }

    /// `_look_up_again`.
    pub fn look_up_again(&mut self, tree: &JsTree, unit: NodeId, names: &IndexSet<String>) {
        let piece = &self.pieces[&unit];
        let opened: HashSet<ScopeId> = piece.scopes.iter().copied().collect();
        let identifiers = piece.identifiers.clone();
        let mut filing: IndexSet<(Option<ScopeId>, String)> = IndexSet::new();
        for (_, node) in nodes_of(&identifiers) {
            let Some(name) = identifier(tree, node) else { continue };
            if names.contains(name) && self.found.contains_key(&node) {
                let (reached, end) = self.declared_lookup(tree, node);
                self.found.insert(node, reached);
                filing.extend(self.filing(name, reached, end, &opened));
            }
        }
        for (end, name) in self.unfile(unit) {
            if !names.contains(&name) {
                filing.insert((end, name));
            }
        }
        self.file(unit, filing);
    }

    /// `_filing`.
    pub fn filing(&self, name: &str, reached: Found, end: Option<ScopeId>, opened: &HashSet<ScopeId>) -> Vec<(Option<ScopeId>, String)> {
        let mut out = Vec::new();
        let dynamic = match reached {
            Found::Unresolved(Unresolved::Dynamic) => true,
            Found::Binding(binding) => self.arena[binding].may_be_absent,
            Found::Unresolved(Unresolved::Free) => false,
        };
        if let (Some(e), true) = (end, dynamic) {
            out.push((Some(e), name.to_string()));
            let mut beyond = self.arena[e].parent;
            while let Some(b) = beyond {
                if let Some(binding) = self.arena[b].bindings.get(name) {
                    if self.arena[*binding].kind != BindingKind::ImplicitGlobal {
                        break;
                    }
                }
                beyond = self.arena[b].parent;
            }
            out.push((beyond, name.to_string()));
        } else if end.is_none_or(|e| !opened.contains(&e)) {
            out.push((end, name.to_string()));
        }
        out
    }

    /// `_file`.
    pub fn file(&mut self, unit: NodeId, filing: IndexSet<(Option<ScopeId>, String)>) {
        for key in &filing {
            self.leaving.add(key.clone(), unit);
        }
        if !filing.is_empty() {
            self.filed.insert(unit, filing.into_iter().collect());
        }
    }

    /// `_unfile`.
    pub fn unfile(&mut self, unit: NodeId) -> Vec<(Option<ScopeId>, String)> {
        let filed = self.filed.remove(&unit).unwrap_or_default();
        for key in &filed {
            self.leaving.discard(key, unit);
        }
        filed
    }

    /// `_passing_through`.
    pub fn passing_through(&self, scope: ScopeId, name: &str) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut above = self.arena[scope].parent;
        loop {
            for unit in self.leaving.get(&(above, name.to_string())) {
                let mut cursor = Some(self.pieces[unit].standing);
                while let Some(c) = cursor {
                    if Some(c) == above {
                        break;
                    }
                    if c == scope {
                        out.push(*unit);
                        break;
                    }
                    cursor = self.arena[c].parent;
                }
            }
            let Some(a) = above else { return out };
            above = self.arena[a].parent;
        }
    }

    /// `_forget_lookups`.
    pub fn forget_lookups(&mut self, unit: NodeId, identifiers: &[PartItem]) {
        for item in identifiers {
            if let PartItem::Node(node) = item {
                self.found.remove(node);
            }
        }
        self.unfile(unit);
    }

    // --------------------------------------------------------------------------------------------
    // The identifier references
    // --------------------------------------------------------------------------------------------

    /// `_uses_in`: what the identifiers of the piece of `unit` record against bindings.
    pub fn uses_in(&self, tree: &JsTree, unit: NodeId) -> UnitUses {
        let piece = &self.pieces[&unit];
        let arena = &self.arena;
        let mut of: IndexMap<BindingId, Vec<(usize, UseList, NodeId)>> = IndexMap::new();
        let mut captured: HashSet<BindingId> = HashSet::new();
        let mut seen: HashSet<NodeId> = HashSet::new();
        let used = |of: &mut IndexMap<BindingId, Vec<(usize, UseList, NodeId)>>, binding: Option<BindingId>, index: usize, kind: UseList, node: NodeId| {
            if let Some(binding) = binding {
                of.entry(binding).or_default().push((index, kind, node));
            }
        };
        for (index, node) in nodes_of(&piece.identifiers) {
            if !matches!(tree.kind(node), Js::Identifier { .. }) || !seen.insert(node) {
                continue;
            }
            let scope = self.node_scope.get(&node).copied();
            if let Some(reached) = self.misdirected.get(&node) {
                match reached {
                    None => used(&mut of, self.dynamically_reached(tree, node, scope), index, UseList::DynamicRefs, node),
                    Some(binding) => {
                        used(&mut of, Some(*binding), index, UseList::Writes, node);
                        if arena[*binding].captured_from(arena, scope) {
                            captured.insert(*binding);
                        }
                    }
                }
                continue;
            }
            if !self.is_reference(tree, node) {
                continue;
            }
            let Some(binding) = self.reached(tree, node) else {
                used(&mut of, self.dynamically_reached(tree, node, scope), index, UseList::DynamicRefs, node);
                continue;
            };
            let role = reference_role(tree, node);
            if role != Role::Write {
                used(&mut of, Some(binding), index, UseList::Reads, node);
            }
            if role != Role::Read {
                used(&mut of, Some(binding), index, UseList::Writes, node);
            }
            if arena[binding].captured_from(arena, scope) {
                captured.insert(binding);
            }
            if arena[binding].may_be_absent {
                used(&mut of, self.reached_outside(tree, node, binding), index, UseList::DynamicRefs, node);
            }
        }
        listed(of, &captured)
    }

    /// `_record_uses`.
    pub fn record_uses(&mut self, tree: &JsTree) {
        for unit in self.update.dropped.clone() {
            self.kept.identifier_refs.forget(unit);
        }
        let following = self.update.since.is_some();
        for unit in self.update.due.clone() {
            let uses = self.uses_in(tree, unit);
            if following {
                let before = self.kept.identifier_refs.of.get(&unit).cloned();
                self.note_resolved_again(tree, unit, before.as_ref(), &uses);
            }
            self.kept.identifier_refs.record(unit, uses);
        }
        for unit in self.update.reordered.clone() {
            self.kept.identifier_refs.touch(unit);
        }
        let placement = Placement::new(tree, &self.top_index, &self.pieces, identifiers_part, false);
        let growth = self.growth.as_mut().expect("a build holds its growth");
        let arena = &self.arena;
        let moving = self.kept.identifier_refs.merge(&placement, &mut |b| growth.hold(arena, b));
        self.update.touched.extend(moving.keys().copied());
        self.update.note_moved(moving.iter());
    }

    /// `_note_resolved_again`.
    pub fn note_resolved_again(&mut self, tree: &JsTree, unit: NodeId, before: Option<&UnitUses>, after: &UnitUses) {
        fn reaching(uses: Option<&UnitUses>) -> HashSet<(NodeId, BindingId, UseList)> {
            let mut out = HashSet::new();
            if let Some(uses) = uses {
                for (binding, listed) in uses {
                    for (_, kind, node) in &listed.uses {
                        out.insert((*node, *binding, *kind));
                    }
                }
            }
            out
        }
        let was = reaching(before);
        let now = reaching(Some(after));
        let noted = &mut self.update.resolved_again;
        for (node, _, _) in was.symmetric_difference(&now) {
            let mut cursor = Some(*node);
            while let Some(c) = cursor {
                if c == unit || noted.contains(&c) {
                    break;
                }
                noted.insert(c);
                cursor = tree.parent(c);
            }
        }
    }

    /// `_free_writes_in`.
    pub fn free_writes_in(&self, tree: &JsTree, unit: NodeId) -> IndexMap<String, usize> {
        let mut free: IndexMap<String, usize> = IndexMap::new();
        for (index, node) in nodes_of(&self.pieces[&unit].identifiers) {
            let Some(name) = identifier(tree, node) else { continue };
            if !free.contains_key(name)
                && self.found.get(&node) == Some(&Found::Unresolved(Unresolved::Free))
                && reference_role(tree, node) != Role::Read
            {
                free.insert(name.to_string(), index);
            }
        }
        free
    }

    /// `_creations_in`.
    pub fn creations_in(&self, tree: &JsTree, unit: NodeId) -> (IndexMap<String, usize>, IndexSet<String>) {
        let mut created: IndexMap<String, usize> = IndexMap::new();
        let mut spellings: IndexSet<String> = IndexSet::new();
        for (index, member) in nodes_of(&self.pieces[&unit].members) {
            if !matches!(tree.kind(member), Js::MemberExpression { .. }) || !is_member_write_target(tree, member) {
                continue;
            }
            if let Some(base) = strip_parens(tree, member_object(tree, member)) {
                if let Some(name) = identifier(tree, base) {
                    if is_alias(name) && self.found.get(&base) == Some(&Found::Unresolved(Unresolved::Free)) {
                        spellings.insert(name.to_string());
                    }
                }
            }
            if let Some(name) = self.global_an_alias_write_creates(tree, member) {
                if !created.contains_key(&name) {
                    created.insert(name, index);
                }
            }
        }
        (created, spellings)
    }

    /// `_create_implicit_globals`.
    pub fn create_implicit_globals(&mut self, tree: &JsTree) {
        let root = self.root_scope;
        for unit in self.update.gone.clone() {
            self.kept.free_writes.forget(unit);
        }
        for unit in self.update.due.clone() {
            let written = self.free_writes_in(tree, unit);
            self.kept.free_writes.record(unit, written);
        }
        let (freed, free_moved) = {
            let placement = Placement::new(tree, &self.top_index, &self.pieces, identifiers_part, false);
            self.kept.free_writes.settle(&placement, self.update.reordered.iter().copied())
        };
        for name in &freed {
            if self.kept.free_writes.writers.contains_key(name) {
                self.growth.as_mut().expect("a build holds its growth").binding(&mut self.arena, root, name, BindingKind::ImplicitGlobal);
            }
        }
        for unit in self.update.gone.clone() {
            self.kept.created_globals.forget(unit);
            self.kept.creation_spellings.forget(unit);
        }
        let mut units: IndexSet<NodeId> = self.update.due.clone();
        units.extend(self.kept.creation_spellings.naming(freed.iter()));
        for unit in units {
            let (written, through) = self.creations_in(tree, unit);
            self.kept.created_globals.record(unit, written);
            self.kept.creation_spellings.record(unit, through);
        }
        let (made, made_moved) = {
            let placement = Placement::new(tree, &self.top_index, &self.pieces, members_part, false);
            self.kept.created_globals.settle(&placement, self.update.reordered.iter().copied())
        };
        for name in &made {
            if self.kept.created_globals.writers.contains_key(name) {
                self.growth.as_mut().expect("a build holds its growth").binding(&mut self.arena, root, name, BindingKind::ImplicitGlobal);
            }
        }
        let undeclared = self.growth.as_ref().expect("a build holds its growth").undeclared(&self.arena, root);
        for name in undeclared {
            if self.kept.free_writes.writers.contains_key(&name) || self.kept.created_globals.writers.contains_key(&name) {
                self.growth.as_mut().expect("a build holds its growth").binding(&mut self.arena, root, &name, BindingKind::ImplicitGlobal);
            }
        }
        let mut regrouped = false;
        let mut either: IndexSet<String> = freed.clone();
        either.extend(made.iter().cloned());
        for name in either {
            let implicit = self.arena[root].bindings.get(&name).is_some_and(|b| self.arena[*b].kind == BindingKind::ImplicitGlobal);
            if self.kept.free_writes.writers.contains_key(&name) || self.kept.created_globals.writers.contains_key(&name) {
                regrouped = regrouped || implicit;
            } else if implicit {
                self.growth.as_mut().expect("a build holds its growth").withdraw(&mut self.arena, root, &name);
            }
        }
        let unsorted = self.script.as_ref().is_some_and(|s| s.unsorted);
        let appended = self.growth.as_ref().expect("a build holds its growth").appended(root);
        if unsorted || !free_moved.is_empty() || !made_moved.is_empty() || regrouped || appended {
            self.order_the_script(tree);
            if let Some(script) = self.script.as_mut() {
                script.unsorted = false;
            }
        }
    }

    /// `_order_the_script`.
    pub fn order_the_script(&mut self, tree: &JsTree) {
        let free = &self.kept.free_writes.first;
        let created = &self.kept.created_globals.first;
        let identifiers = Placement::new(tree, &self.top_index, &self.pieces, identifiers_part, false);
        let members = Placement::new(tree, &self.top_index, &self.pieces, members_part, false);
        let mut implicit = |name: &str| -> Vec<i64> {
            let mut key: Vec<i64> = Vec::new();
            if let Some((unit, index)) = free.get(name) {
                key.push(0);
                key.extend(identifiers.place(*unit).into_iter().map(|i| i as i64));
                key.push(*index as i64);
            } else {
                let (unit, index) = created[name];
                key.push(1);
                key.extend(members.place(unit).into_iter().map(|i| i as i64));
                key.push(index as i64);
            }
            key
        };
        if let Some(script) = self.script.as_ref() {
            script.put_in_order(&mut self.arena, &self.top_index, &mut implicit);
        }
    }

    // --------------------------------------------------------------------------------------------
    // Globals named through the global object
    // --------------------------------------------------------------------------------------------

    /// `global_alias_member_name`: the name of the global a member access on a global-object alias
    /// references, or `None`.
    pub fn global_alias_member_name(&self, tree: &JsTree, member: NodeId) -> Option<String> {
        self.global_alias_member_name_inner(tree, member, &|base| self.base_is_the_global_object(tree, base))
    }

    /// `_global_alias_member_name`.
    pub fn global_alias_member_name_inner(&self, tree: &JsTree, member: NodeId, base_is: &dyn Fn(Option<NodeId>) -> bool) -> Option<String> {
        if self.file_kind().scopes_declarations_to_the_file()
            && strip_parens(tree, member_object(tree, member)).is_some_and(|b| matches!(tree.kind(b), Js::ThisExpression {}))
        {
            return None;
        }
        self.global_member_name(tree, member, base_is, &self.assumed_keys)
    }

    /// `may_name_a_global`: the name of the global a member access may reference once the
    /// program runs, or `None`.
    pub fn may_name_a_global(&self, tree: &JsTree, member: NodeId, assumptions: &KeyAssumptions) -> Option<String> {
        self.global_member_name(tree, member, &|base| self.may_be_the_object_read_off_itself(tree, base, assumptions), assumptions)
    }

    /// `_global_member_name`.
    pub fn global_member_name(
        &self,
        tree: &JsTree,
        member: NodeId,
        base_is: &dyn Fn(Option<NodeId>) -> bool,
        assumptions: &KeyAssumptions,
    ) -> Option<String> {
        let base = strip_parens(tree, member_object(tree, member));
        if !base_is(base) {
            return None;
        }
        if crosses_dynamic_scope(&self.arena, self.node_scope.get(&member).copied()) {
            return None;
        }
        key_named(tree, member, assumptions)
    }

    /// `_base_is_the_global_object`.
    pub fn base_is_the_global_object(&self, tree: &JsTree, base: Option<NodeId>) -> bool {
        is_global_object_base(tree, base) && !self.is_bound_here(tree, base)
    }

    /// `_holds_the_global_object`.
    pub fn holds_the_global_object(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        self.base_is_the_global_object(tree, node) || self.spelled_and_only_stored(tree, node) || self.names_the_global_object(tree, node)
    }

    /// `_spelled_and_only_stored`.
    pub fn spelled_and_only_stored(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        let Some(node) = strip_parens(tree, node) else { return false };
        let Some(name) = identifier(tree, node) else { return false };
        if !is_alias(name) {
            return false;
        }
        self.lookup(tree, name, self.node_scope.get(&node).copied(), false, &[]).is_some_and(|b| self.arena[b].is_implicit_global())
    }

    /// `may_be_the_global_object`: whether `node` may be the global object once the program runs.
    pub fn may_be_the_global_object(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        object_leaves(tree, node, None).into_iter().any(|leaf| {
            (may_be_global_object_base(tree, Some(leaf)) && !self.is_bound_here(tree, Some(leaf)))
                || self.spelled_and_only_stored(tree, Some(leaf))
                || self.may_hold_the_global_object(tree, Some(leaf))
        })
    }

    /// `_may_be_the_object_read_off_itself`: one frame per level and one for the generator `any`
    /// reads (counted with `js::frames`).
    pub fn may_be_the_object_read_off_itself(&self, tree: &JsTree, node: Option<NodeId>, assumptions: &KeyAssumptions) -> bool {
        use crate::scripts::js::frames;
        if !frames::enter(tree, 1) {
            return false;
        }
        let may = self.may_be_the_global_object(tree, node) || {
            let leaves = object_leaves(tree, node, None);
            if frames::enter(tree, 1) {
                let any = leaves.into_iter().any(|leaf| {
                    matches!(tree.kind(leaf), Js::MemberExpression { .. })
                        && key_may_be(tree, leaf, &GLOBAL_OBJECT_ALIASES)
                        && self.may_be_the_object_read_off_itself(tree, member_object(tree, leaf), assumptions)
                        && key_is(tree, leaf, &GLOBAL_OBJECT_ALIASES, assumptions)
                });
                frames::leave(1);
                any
            } else {
                false
            }
        };
        frames::leave(1);
        may
    }

    /// `_is_bound_here`.
    pub fn is_bound_here(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        let Some(node) = node else { return false };
        let Some(name) = identifier(tree, node) else { return false };
        self.lookup(tree, name, self.node_scope.get(&node).copied(), false, &[]).is_some()
    }

    /// `names_the_global_object`: whether `node` is a name the file gives the global object under
    /// the held reading.
    pub fn names_the_global_object(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        let _ = reads::enter_read_path::<JsModel>(ReadKind::Program, None, &[ReadFact::Program(ProgramFact::GlobalObjectHolders)]);
        let held = &self.layers.global_object_holders;
        !held.is_empty() && matches!(self.holder_key_of(tree, node), Some(HolderKey::Binding(b)) if held.contains(&b))
    }

    /// `may_hold_the_global_object`: whether `node` is a name or a call the file may give the
    /// global object under the wide reading.
    pub fn may_hold_the_global_object(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        let _ = reads::enter_read_path::<JsModel>(ReadKind::Program, None, &[ReadFact::Program(ProgramFact::GlobalObjectWideHolders)]);
        let wide = &self.layers.global_object_wide_holders;
        !wide.is_empty() && self.holder_key_of(tree, node).is_some_and(|k| wide.contains(&k))
    }

    /// `_holder_key_of`.
    pub fn holder_key_of(&self, tree: &JsTree, node: Option<NodeId>) -> Option<HolderKey> {
        let node = strip_parens(tree, node)?;
        let kind = object_leaf_kind(tree, node);
        if kind == Some(LeafKind::Name) && matches!(tree.kind(node), Js::Identifier { .. }) {
            return self.resolve(tree, node).map(HolderKey::Binding);
        }
        if kind != Some(LeafKind::Call) || !matches!(tree.kind(node), Js::CallExpression { .. }) {
            return None;
        }
        let function = function_a_call_runs(tree, node)?;
        if matches!(tree.kind(function), Js::Identifier { .. }) {
            return self.resolve(tree, function).map(HolderKey::Called);
        }
        Some(HolderKey::Returned(function))
    }

    /// `_holders_asked_in`.
    pub fn holders_asked_in(&self, tree: &JsTree, piece: &Piece) -> Vec<HolderKey> {
        let mut out = Vec::new();
        for (_, item) in nodes_of(&piece.walk) {
            if matches!(tree.kind(item), Js::CallExpression { .. }) {
                if let Some(key) = self.holder_key_of(tree, Some(item)) {
                    if !matches!(key, HolderKey::Binding(_)) {
                        out.push(key);
                    }
                }
            }
        }
        out
    }

    /// `_units_asking_about`.
    pub fn units_asking_about(&self, _tree: &JsTree, holders: &[HolderKey]) -> IndexSet<NodeId> {
        let users = &self.kept.identifier_refs.users;
        let asked = &self.kept.holder_asked;
        let mut units = IndexSet::new();
        for key in holders {
            match key {
                HolderKey::Binding(binding) => units.extend(users.get(binding).iter().copied()),
                _ => units.extend(asked.units.get(key).iter().copied()),
            }
        }
        units
    }

    // --------------------------------------------------------------------------------------------
    // The holders of the global object
    // --------------------------------------------------------------------------------------------

    /// `_holders_of_the_global_object`.
    pub fn holders_of_the_global_object(&mut self, tree: &JsTree) -> GlobalObjectHolders {
        let mut judge: HashSet<HolderKey> = std::mem::take(&mut self.update.holders_due);
        {
            let kept = &self.kept;
            let candidates = &kept.holder_targets.units;
            let named = &kept.holder_names.units;
            let results = &kept.holder_results;
            judge.extend(self.update.touched.iter().filter(|b| candidates.contains(b)).map(|b| HolderKey::Binding(*b)));
            let root_names = &self.update.root_names;
            let names: Vec<String> = if root_names.iter().any(|n| is_alias(n)) {
                judge.extend(candidates.keys().map(|b| HolderKey::Binding(*b)));
                judge.extend(results.keys().filter(|k| matches!(k, HolderKey::Binding(_))).copied());
                named.keys().cloned().collect()
            } else {
                root_names.iter().cloned().collect()
            };
            let globals = self.globals_named(names.iter().filter(|n| named.contains(*n)));
            judge.extend(globals.into_iter().map(HolderKey::Binding));
            let dropped = self.growth.as_ref().expect("a build holds its growth").bindings_dropped();
            judge.extend(dropped.iter().map(|b| HolderKey::Binding(*b)).filter(|k| results.contains_key(k)));
            let units: Vec<NodeId> = self.update.gone.iter().chain(self.update.due.iter()).copied().collect();
            let bindings: Vec<BindingId> = self.update.touched.iter().chain(dropped.iter()).copied().collect();
            judge.extend(kept.holder_watch.due(units, bindings));
        }
        self.update.holders_due = judge.clone();
        let mut stored: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
        let mut changed: IndexMap<HolderKey, Option<(Option<Level>, Vec<HolderKey>)>> = IndexMap::new();
        let mut queued: HashSet<HolderKey> = judge.clone();
        let mut pending: Vec<HolderKey> = queued.iter().copied().collect();
        while let Some(key) = pending.pop() {
            let judgment = self.holder_judgment(tree, key, &mut stored);
            if !matches!(key, HolderKey::Binding(_)) {
                match &judgment {
                    None => self.kept.holder_watch.forget(&key),
                    Some(j) => self.kept.holder_watch.record(key, j.units.clone(), j.bindings.clone()),
                }
            }
            let result = judgment.map(|j| (j.level, j.sources));
            let before = self.kept.holder_results.get(&key).cloned();
            if result == before {
                continue;
            }
            changed.insert(key, before);
            let Some(result) = result else {
                self.kept.holder_results.remove(&key);
                continue;
            };
            let sources = result.1.clone();
            self.kept.holder_results.insert(key, result);
            for source in sources {
                if !matches!(source, HolderKey::Binding(_)) && !self.kept.holder_results.contains_key(&source) && !queued.contains(&source) {
                    queued.insert(source);
                    pending.push(source);
                }
            }
        }
        let previous = self.kept.holders.clone();
        let mut unheld: HashSet<HolderKey> = self.update.holders_unasked.clone();
        {
            let kept = &mut self.kept;
            for (key, before) in &changed {
                if let Some((_, sources)) = before {
                    for source in sources {
                        if let Some(keys) = kept.holder_dependents.get_mut(source) {
                            keys.remove(key);
                            unheld.insert(*source);
                            if keys.is_empty() {
                                kept.holder_dependents.remove(source);
                            }
                        }
                    }
                }
                if let Some(after) = kept.holder_results.get(key) {
                    for source in after.1.clone() {
                        kept.holder_dependents.entry(source).or_default().insert(*key);
                    }
                }
            }
        }
        let swept = self.sweep_holders(unheld);
        if changed.is_empty() && swept.is_empty() {
            self.update.holders_flipped = HashSet::new();
            return previous;
        }
        let mut held: HashSet<HolderKey> = previous.held.iter().map(|b| HolderKey::Binding(*b)).collect();
        let mut wide: HashSet<HolderKey> = previous.wide.clone();
        let kept = &self.kept;
        reclose(&mut held, changed.keys().copied(), &kept.holder_dependents, &kept.holder_results, Level::Held, &names_only);
        reclose(&mut wide, changed.keys().copied(), &kept.holder_dependents, &kept.holder_results, Level::Wide, &|_| true);
        for key in &swept {
            wide.remove(key);
        }
        let found = GlobalObjectHolders {
            held: held.iter().filter_map(|k| if let HolderKey::Binding(b) = k { Some(*b) } else { None }).collect(),
            wide,
        };
        let mut flipped: HashSet<HolderKey> = found.held.symmetric_difference(&previous.held).map(|b| HolderKey::Binding(*b)).collect();
        flipped.extend(found.wide.symmetric_difference(&previous.wide).copied());
        self.update.holders_flipped = flipped;
        self.kept.holders = found.clone();
        found
    }

    /// `_sweep_holders`.
    pub fn sweep_holders(&mut self, candidates: HashSet<HolderKey>) -> HashSet<HolderKey> {
        let kept = &mut self.kept;
        let mut swept: HashSet<HolderKey> = HashSet::new();
        let mut pending: Vec<HolderKey> = candidates.into_iter().filter(|k| !matches!(k, HolderKey::Binding(_))).collect();
        while let Some(start) = pending.pop() {
            if swept.contains(&start) || !kept.holder_results.contains_key(&start) {
                continue;
            }
            let mut reached: HashSet<HolderKey> = HashSet::from([start]);
            let mut climb: Vec<HolderKey> = vec![start];
            while let Some(key) = climb.pop() {
                if let Some(dependents) = kept.holder_dependents.get(&key) {
                    for dependent in dependents {
                        if reached.insert(*dependent) {
                            climb.push(*dependent);
                        }
                    }
                }
            }
            if reached.iter().any(|k| matches!(k, HolderKey::Binding(_)) || kept.holder_asked.units.contains(k)) {
                continue;
            }
            for key in &reached {
                let sources = kept.holder_results.remove(key).map(|(_, s)| s).unwrap_or_default();
                kept.holder_watch.forget(key);
                kept.holder_dependents.remove(key);
                for source in sources {
                    if let Some(keys) = kept.holder_dependents.get_mut(&source) {
                        keys.remove(key);
                        if keys.is_empty() {
                            kept.holder_dependents.remove(&source);
                        }
                    }
                    pending.push(source);
                }
            }
            swept.extend(reached);
        }
        swept
    }

    /// `_holder_judgment`.
    pub fn holder_judgment(&self, tree: &JsTree, key: HolderKey, stored: &mut HashMap<NodeId, Vec<NodeId>>) -> Option<HolderJudgment> {
        match key {
            HolderKey::Binding(binding) => {
                let values = self.values_a_holder_is_judged_by(tree, binding)?;
                Some(self.holding_of(tree, &values, stored))
            }
            HolderKey::Called(binding) => self.judged_call_of_a_name(tree, binding),
            HolderKey::Returned(function) => {
                if !self.pieces.contains_key(&function) {
                    return None;
                }
                Some(self.judged_return(tree, function, stored))
            }
        }
    }

    /// `_judged_call_of_a_name`.
    pub fn judged_call_of_a_name(&self, tree: &JsTree, binding: BindingId) -> Option<HolderJudgment> {
        let record = &self.arena[binding];
        if self.arena[record.scope].bindings.get(&record.name) != Some(&binding) {
            return None;
        }
        let mut values: Vec<NodeId> = Vec::new();
        if !record.declarations.is_empty() {
            let (found, _) = self.binding_values(tree, Some(binding), true);
            values.extend(found);
        } else if record.kind == BindingKind::ImplicitGlobal {
            values.extend(record.writes.iter().filter_map(|w| stored_value(tree, *w)));
        }
        values.extend(self.values_stored_through_the_object(tree, binding).unwrap_or_default());
        let mut sources: Vec<HolderKey> = Vec::new();
        for value in values {
            for leaf in object_leaves(tree, Some(value), None) {
                let leaf = function_bound_by(tree, Some(leaf)).unwrap_or(leaf);
                if tree.kind(leaf).is_function() {
                    sources.push(HolderKey::Returned(leaf));
                } else if matches!(tree.kind(leaf), Js::Identifier { .. }) {
                    if let Some(called) = self.resolve(tree, leaf) {
                        sources.push(HolderKey::Called(called));
                    }
                }
            }
        }
        let mut units: HashSet<NodeId> =
            record.declarations.iter().chain(record.writes.iter()).filter_map(|n| self.unit_of(tree, *n)).collect();
        units.extend(self.kept.holder_names.units.get(&record.name).iter().copied());
        Some(HolderJudgment { level: None, sources, units, bindings: HashSet::from([binding]) })
    }

    /// `_judged_return`.
    pub fn judged_return(&self, tree: &JsTree, function: NodeId, stored: &mut HashMap<NodeId, Vec<NodeId>>) -> HolderJudgment {
        let units = HashSet::from([function]);
        let kind = tree.kind(function);
        let special = match kind {
            Js::FunctionDeclaration { generator, is_async, .. } | Js::FunctionExpression { generator, is_async, .. } => *generator || *is_async,
            Js::ArrowFunctionExpression { is_async, .. } => *is_async,
            _ => false,
        };
        if special {
            return HolderJudgment { level: None, sources: Vec::new(), units, bindings: HashSet::new() };
        }
        let values: Vec<NodeId> = match kind {
            Js::ArrowFunctionExpression { body, .. } if !body.is_some_and(|b| matches!(tree.kind(b), Js::BlockStatement { .. })) => {
                body.iter().copied().collect()
            }
            _ => nodes_of(&self.pieces[&function].walk)
                .filter_map(|(_, item)| match tree.kind(item) {
                    Js::ReturnStatement { argument } => *argument,
                    _ => None,
                })
                .collect(),
        };
        HolderJudgment { units, ..self.holding_of(tree, &values, stored) }
    }

    /// `_values_a_holder_is_judged_by`.
    pub fn values_a_holder_is_judged_by(&self, tree: &JsTree, binding: BindingId) -> Option<Vec<NodeId>> {
        let mut values: Option<Vec<NodeId>> = None;
        if self.kept.holder_targets.units.contains(&binding) {
            let record = &self.arena[binding];
            if !record.declarations.is_empty() {
                values = Some(self.binding_values(tree, Some(binding), true).0);
            } else if record.kind == BindingKind::ImplicitGlobal {
                values = Some(record.writes.iter().filter_map(|w| stored_value(tree, *w)).collect());
            }
        }
        if let Some(through) = self.values_stored_through_the_object(tree, binding) {
            let mut all = values.unwrap_or_default();
            all.extend(through);
            values = Some(all);
        }
        values
    }

    /// `_values_stored_through_the_object`.
    pub fn values_stored_through_the_object(&self, tree: &JsTree, binding: BindingId) -> Option<Vec<NodeId>> {
        let name = &self.arena[binding].name;
        let units = self.kept.holder_names.units.get(name);
        if units.is_empty() || self.arena[self.root_scope].bindings.get(name) != Some(&binding) || !self.reaches_global_object(tree, binding) {
            return None;
        }
        let mut out = Vec::new();
        for unit in units {
            for store in &self.pieces[unit].global_holder_stores {
                let Js::AssignmentExpression { right: Some(right), .. } = tree.kind(*store) else { continue };
                if self.global_a_holder_store_names(tree, *store).as_deref() == Some(name.as_str()) {
                    out.push(*right);
                }
            }
        }
        Some(out)
    }

    /// `_global_a_holder_store_names`.
    pub fn global_a_holder_store_names(&self, tree: &JsTree, store: NodeId) -> Option<String> {
        let Js::AssignmentExpression { left, .. } = tree.kind(store) else { return None };
        let target = strip_parens(tree, *left)?;
        if !matches!(tree.kind(target), Js::MemberExpression { .. }) {
            return None;
        }
        self.global_alias_member_name(tree, target)
    }

    /// `_holding_of`.
    pub fn holding_of(&self, tree: &JsTree, values: &[NodeId], known: &mut HashMap<NodeId, Vec<NodeId>>) -> HolderJudgment {
        let mut level: Option<Level> = None;
        let mut sources: Vec<HolderKey> = Vec::new();
        for value in values {
            for leaf in object_leaves(tree, Some(*value), Some(known)) {
                let (found, source) = self.source_of(tree, leaf);
                if let Some(found) = found {
                    if level.is_none_or(|l| found > l) {
                        level = Some(found);
                    }
                }
                if let Some(source) = source {
                    sources.push(source);
                }
            }
        }
        HolderJudgment { level, sources, units: HashSet::new(), bindings: HashSet::new() }
    }

    /// `_source_of`.
    pub fn source_of(&self, tree: &JsTree, leaf: NodeId) -> (Option<Level>, Option<HolderKey>) {
        let Some(kind) = object_leaf_kind(tree, leaf) else { return (None, None) };
        if self.base_is_the_global_object(tree, Some(leaf)) {
            return (Some(Level::Held), None);
        }
        match kind {
            LeafKind::ReadOff => match self.base_read_off_itself(tree, Some(leaf)) {
                None => (None, None),
                Some(base) => self.source_of(tree, base),
            },
            LeafKind::This => (Some(Level::Wide), None),
            _ => (None, self.holder_key_of(tree, Some(leaf))),
        }
    }

    /// `_base_read_off_itself`.
    pub fn base_read_off_itself(&self, tree: &JsTree, node: Option<NodeId>) -> Option<NodeId> {
        let mut node = strip_parens(tree, node);
        while let Some(n) = node {
            let Js::MemberExpression { object, .. } = tree.kind(n) else { break };
            if !key_is(tree, n, &GLOBAL_OBJECT_ALIASES, &self.assumed_keys) {
                return None;
            }
            node = strip_parens(tree, *object);
        }
        node
    }

    /// `_global_an_alias_write_creates`.
    pub fn global_an_alias_write_creates(&self, tree: &JsTree, member: NodeId) -> Option<String> {
        if !is_member_write_target(tree, member) {
            return None;
        }
        self.global_alias_member_name_inner(tree, member, &|base| self.spelled_and_unbound(tree, base))
    }

    /// `_spelled_and_unbound`.
    pub fn spelled_and_unbound(&self, tree: &JsTree, base: Option<NodeId>) -> bool {
        if !is_global_object_base(tree, base) {
            return false;
        }
        let Some(name) = strip_parens(tree, base) else { return true };
        let Some(spelled) = identifier(tree, name) else { return true };
        self.found.get(&name) == Some(&Found::Unresolved(Unresolved::Free)) && !self.kept.free_writes.writers.contains_key(spelled)
    }

    // --------------------------------------------------------------------------------------------
    // The member references through the global object
    // --------------------------------------------------------------------------------------------

    /// `_record_member_references`.
    pub fn record_member_references(&mut self, tree: &JsTree) {
        for unit in self.update.gone.clone() {
            self.kept.member_names.forget(unit);
        }
        for unit in self.update.dropped.clone() {
            self.kept.member_refs.forget(unit);
        }
        let again = self.kept.member_names.naming(self.update.root_names.iter());
        self.update.named_again.extend(again);
        let mut due: IndexSet<NodeId> = self.update.due.clone();
        due.extend(self.update.named_again.iter().copied());
        let flipped: Vec<HolderKey> = self.update.holders_flipped.iter().copied().collect();
        due.extend(self.units_asking_about(tree, &flipped));
        for unit in due {
            let (uses, names) = self.member_uses_in(tree, unit);
            self.kept.member_refs.record(unit, uses);
            self.kept.member_names.record(unit, names);
        }
        for unit in self.update.reordered.clone() {
            self.kept.member_refs.touch(unit);
        }
        let placement = Placement::new(tree, &self.top_index, &self.pieces, members_part, false);
        let growth = self.growth.as_mut().expect("a build holds its growth");
        let arena = &self.arena;
        let moving = self.kept.member_refs.merge(&placement, &mut |b| growth.hold(arena, b));
        self.update.touched.extend(moving.keys().copied());
        self.update.note_moved(moving.iter());
    }

    /// `_member_uses_in`.
    pub fn member_uses_in(&self, tree: &JsTree, unit: NodeId) -> (UnitUses, IndexSet<String>) {
        let root = &self.arena[self.root_scope].bindings;
        let mut of: IndexMap<BindingId, Vec<(usize, UseList, NodeId)>> = IndexMap::new();
        let mut captured: HashSet<BindingId> = HashSet::new();
        let mut names: IndexSet<String> = IndexSet::new();
        for (index, member) in nodes_of(&self.pieces[&unit].members) {
            if !matches!(tree.kind(member), Js::MemberExpression { .. }) {
                continue;
            }
            let Some(name) = self.may_name_a_global(tree, member, &self.assumed_keys) else { continue };
            let binding = root.get(&name).copied();
            names.insert(name);
            let Some(binding) = binding else { continue };
            let role = reference_role(tree, member);
            let uses = of.entry(binding).or_default();
            if role != Role::Write {
                uses.push((index, UseList::Reads, member));
            }
            if role != Role::Read {
                uses.push((index, UseList::Writes, member));
            }
            if self.arena[binding].captured_from(&self.arena, self.node_scope.get(&member).copied()) {
                captured.insert(binding);
            }
        }
        (listed(of, &captured), names)
    }

    // --------------------------------------------------------------------------------------------
    // The references through `arguments` objects
    // --------------------------------------------------------------------------------------------

    /// `_record_arguments_alias_references`.
    pub fn record_arguments_alias_references(&mut self, tree: &JsTree) {
        let mut left: IndexSet<NodeId> = IndexSet::new();
        for unit in self.update.gone.clone() {
            if let Some(receivers) = self.kept.arguments_users.of.get(&unit) {
                left.extend(receivers.iter().copied());
            }
            self.kept.arguments_users.forget(unit);
        }
        for unit in self.update.dropped.clone() {
            self.kept.arguments_refs.forget(unit);
        }
        let due: IndexSet<NodeId> = self.update.due.clone();
        let mut judged: IndexSet<NodeId> = left.clone();
        judged.extend(due.iter().copied().filter(|u| self.kept.receivers.contains_key(u)));
        if self.kept.receivers.contains_key(&self.root) {
            judged.insert(self.root);
        }
        for binding in &self.update.touched {
            if let Some(owners) = self.kept.owning.get(binding) {
                judged.extend(owners.iter().copied());
            }
        }
        let mut redo: IndexSet<NodeId> = due;
        for receiver in judged {
            let Some(aliased) = self.kept.receivers.get(&receiver).cloned() else { continue };
            if !self.kept.arguments_users.units.contains(&receiver) {
                self.forget_receiver(receiver);
                continue;
            }
            let now = self.arguments_of(tree, receiver);
            if now != aliased {
                self.note_receiver(receiver, now);
                redo.extend(self.kept.arguments_users.units.get(&receiver).iter().copied());
            }
        }
        for unit in redo {
            if let Some(receivers) = self.kept.arguments_users.of.get(&unit) {
                left.extend(receivers.iter().copied());
            }
            let receiver = if self.kept.arguments_units.contains(&unit) { self.receiver_of_code(tree, unit) } else { None };
            let Some(receiver) = receiver else {
                self.kept.arguments_refs.forget(unit);
                self.kept.arguments_users.forget(unit);
                continue;
            };
            self.kept.arguments_users.record(unit, [receiver]);
            let aliased = match self.kept.receivers.get(&receiver).cloned() {
                Some(aliased) => aliased,
                None => {
                    let aliased = self.arguments_of(tree, receiver);
                    self.note_receiver(receiver, aliased)
                }
            };
            match aliased {
                (Some(own), Some(params)) => {
                    let arguments = self.kept.parts[&unit].arguments.clone();
                    let uses = self.arguments_uses_in(tree, &arguments, own, &params);
                    self.kept.arguments_refs.record(unit, uses);
                }
                _ => self.kept.arguments_refs.forget(unit),
            }
        }
        for unit in self.update.reordered.clone() {
            self.kept.arguments_refs.touch(unit);
        }
        for receiver in left {
            if self.kept.receivers.contains_key(&receiver) && !self.kept.arguments_users.units.contains(&receiver) {
                self.forget_receiver(receiver);
            }
        }
        let placement = Placement::new(tree, &self.top_index, &self.pieces, identifiers_part, true);
        let growth = self.growth.as_mut().expect("a build holds its growth");
        let arena = &self.arena;
        let moving = self.kept.arguments_refs.merge(&placement, &mut |b| growth.hold(arena, b));
        self.update.note_moved(moving.iter());
    }

    /// `_note_receiver`.
    pub fn note_receiver(&mut self, receiver: NodeId, aliased: Aliased) -> Aliased {
        self.forget_receiver(receiver);
        if let Some(own) = aliased.0 {
            self.kept.owning.entry(own).or_default().insert(receiver);
        }
        self.kept.receivers.insert(receiver, aliased.clone());
        aliased
    }

    /// `_forget_receiver`.
    pub fn forget_receiver(&mut self, receiver: NodeId) {
        let Some(aliased) = self.kept.receivers.shift_remove(&receiver) else { return };
        let Some(own) = aliased.0 else { return };
        if let Some(owners) = self.kept.owning.get_mut(&own) {
            owners.shift_remove(&receiver);
            if owners.is_empty() {
                self.kept.owning.shift_remove(&own);
            }
        }
    }

    /// `_receiver_of_code`.
    pub fn receiver_of_code(&self, tree: &JsTree, unit: NodeId) -> Option<NodeId> {
        let mut unit = unit;
        while matches!(tree.kind(unit), Js::ArrowFunctionExpression { .. }) {
            unit = covering_unit(tree, &MODEL_UNITS, unit, None);
        }
        if matches!(tree.kind(unit), Js::FunctionExpression { .. } | Js::FunctionDeclaration { .. }) {
            return Some(unit);
        }
        if unit == self.root || stands_at_the_top(tree, unit) {
            return Some(self.root);
        }
        None
    }

    /// `_arguments_of`.
    pub fn arguments_of(&self, tree: &JsTree, receiver: NodeId) -> Aliased {
        let root = &self.arena[self.root_scope].bindings;
        match tree.kind(receiver) {
            Js::Script { .. } => {
                if !self.file_kind().may_be_commonjs() || strict_at(tree, receiver) {
                    return (None, None);
                }
                let own = root.get("arguments").copied();
                match own {
                    Some(o) if self.arena[o].supplied_by_host && !displaces_arguments(tree, &self.arena[o], receiver) => {
                        (own, Some(COMMONJS_WRAPPER_PARAMETERS.iter().map(|n| root.get(*n).copied()).collect()))
                    }
                    _ => (own, None),
                }
            }
            Js::FunctionExpression { params, .. } | Js::FunctionDeclaration { params, .. } => {
                if !has_mapped_arguments(tree, receiver, false) || strict_at(tree, receiver) {
                    return (None, None);
                }
                let Some(own) = self.lookup(tree, "arguments", self.function_scope(tree, receiver), false, &[]) else { return (None, None) };
                if !matches!(self.arena[own].kind, BindingKind::Arguments | BindingKind::FuncName) {
                    return (Some(own), None);
                }
                if displaces_arguments(tree, &self.arena[own], receiver) {
                    return (Some(own), None);
                }
                let params: Vec<Option<BindingId>> =
                    params.iter().map(|p| if is_identifier(tree, Some(*p)) { self.binding_of(tree, *p) } else { None }).collect();
                (Some(own), Some(last_positions(&params)))
            }
            _ => (None, None),
        }
    }

    /// `_arguments_uses_in`.
    pub fn arguments_uses_in(&self, tree: &JsTree, arguments: &[(usize, NodeId)], own: BindingId, params: &[Option<BindingId>]) -> UnitUses {
        let mut of: IndexMap<BindingId, Vec<(usize, UseList, NodeId)>> = IndexMap::new();
        let mut captured: HashSet<BindingId> = HashSet::new();
        let arena = &self.arena;
        let record = |of: &mut IndexMap<BindingId, Vec<(usize, UseList, NodeId)>>,
                          captured: &mut HashSet<BindingId>,
                          binding: Option<BindingId>,
                          index: usize,
                          node: NodeId,
                          role: Role| {
            let Some(binding) = binding else { return };
            let uses = of.entry(binding).or_default();
            if role != Role::Write {
                uses.push((index, UseList::Reads, node));
            }
            if role != Role::Read {
                uses.push((index, UseList::IndefiniteWrites, node));
            }
            if arena[binding].captured_from(arena, self.node_scope.get(&node).copied()) {
                captured.insert(binding);
            }
        };
        for (index, node) in arguments.iter().copied() {
            let denotes = self.resolve(tree, node);
            if denotes.is_some_and(|d| d != own) {
                continue;
            }
            let access = enclosing_member_access(tree, node);
            if let (Some(access), Some(_)) = (access, denotes) {
                if let Some(named) = aliased_parameter_positions(tree, access, params.len() as u64) {
                    let role = reference_role(tree, access);
                    for position in named {
                        record(&mut of, &mut captured, params[position as usize], index, access, role);
                    }
                    continue;
                }
            }
            if access.is_none() {
                let governor = enclosing_operator(tree, node);
                if observes_identity_alone(tree, governor, node) {
                    continue;
                }
                if reads_every_element_alone(tree, governor, node) {
                    for binding in params {
                        record(&mut of, &mut captured, *binding, index, node, Role::Read);
                    }
                    continue;
                }
            }
            let site = access.unwrap_or(node);
            let may_write = access.is_none_or(|a| reference_role(tree, a) != Role::Read);
            for binding in params {
                record(&mut of, &mut captured, *binding, index, node, Role::Read);
                if may_write {
                    record(&mut of, &mut captured, *binding, index, site, Role::Write);
                }
            }
        }
        listed(of, &captured)
    }

    // --------------------------------------------------------------------------------------------
    // The hand-overs of the global object
    // --------------------------------------------------------------------------------------------

    /// `_record_global_object_alias_references`.
    pub fn record_global_object_alias_references(&mut self, tree: &mut JsTree, sites: &[NodeId]) {
        let mut observed: Vec<NodeId> = Vec::new();
        let mut listings: Vec<(NodeId, NodeId, String)> = Vec::new();
        let mut seen: Vec<NodeId> = Vec::new();
        let mut spelled: Vec<(BindingId, NodeId)> = Vec::new();
        for node in sites {
            let judgment = self.hand_over_at(tree, *node);
            if let Some(n) = judgment.observed {
                observed.push(n);
            }
            if let Some(listing) = judgment.listing {
                listings.push(listing);
            }
            if let Some(n) = judgment.seen {
                seen.push(n);
            }
            if let Some(s) = judgment.spelled {
                spelled.push(s);
            }
        }
        let (trusted, declined) = self.trusted_listings(tree, &listings, &observed);
        observed.extend(declined);
        if !observed.is_empty() {
            self.layers.observed_hand_over = true;
        }
        let (seeing, carried) = self.names_seen(tree, &trusted, &seen);
        let mut tests: IndexMap<BindingId, Vec<NodeId>> = IndexMap::new();
        for (binding, node) in spelled {
            tests.entry(binding).or_default().push(node);
        }
        let node_scope = &self.node_scope;
        let changed = self.kept.handed.judged(&self.arena, self.root_scope, observed, seeing, carried, tests, &|n| node_scope.get(&n).copied());
        let growth = self.growth.as_mut().expect("a build holds its growth");
        for binding in changed {
            self.update.rejudged.insert(binding);
            growth.hold(&self.arena, binding);
        }
    }

    /// `_gated_hand_overs`.
    pub fn gated_hand_overs(&self, tree: &JsTree) -> Vec<NodeId> {
        let holders = &self.layers.global_object_holders;
        let mut units: IndexSet<NodeId> = self.kept.held_always.clone();
        units.extend(self.kept.hand_over_held.naming(holders.iter()));
        let placement = Placement::new(tree, &self.top_index, &self.pieces, hand_overs_part, false);
        let mut sites: Vec<(Place, NodeId)> = Vec::new();
        for unit in units {
            let base = placement.place(unit);
            for (index, site) in nodes_of(&self.pieces[&unit].hand_overs) {
                let admitted = match self.holding_needs(tree, site) {
                    Needs::Always => true,
                    Needs::Bindings(needs) => needs.iter().any(|b| holders.contains(b)),
                };
                if admitted {
                    sites.push((placed(&base, index), site));
                }
            }
        }
        sites.sort_by(|a, b| a.0.cmp(&b.0));
        sites.into_iter().map(|(_, site)| site).collect()
    }

    fn holding_needs(&self, tree: &JsTree, site: NodeId) -> Needs {
        let leaves: Vec<NodeId> = match tree.kind(site) {
            Js::Identifier { .. } | Js::ThisExpression {} => {
                if call_whose_argument_may_be(tree, site).is_none() {
                    return Needs::Bindings(IndexSet::new());
                }
                vec![site]
            }
            Js::ForInStatement { right, .. } => names_an_object_may_be(tree, *right),
            Js::SpreadElement { argument } => names_an_object_may_be(tree, *argument),
            _ => match presence_test(tree, site) {
                Some((subject, _)) => names_an_object_may_be(tree, Some(subject)),
                None => return Needs::Bindings(IndexSet::new()),
            },
        };
        let mut needs: IndexSet<BindingId> = IndexSet::new();
        for leaf in leaves {
            match self.holding_need(tree, leaf) {
                Some(Need::Always) => return Needs::Always,
                Some(Need::Binding(binding)) => {
                    needs.insert(binding);
                }
                None => {}
            }
        }
        Needs::Bindings(needs)
    }

    fn holding_need(&self, tree: &JsTree, node: NodeId) -> Option<Need> {
        match tree.kind(node) {
            Js::ThisExpression {} => is_the_this_of_a_script(tree, node).then_some(Need::Always),
            Js::Identifier { name, .. } => match self.found.get(&node) {
                Some(Found::Binding(binding)) => Some(Need::Binding(*binding)),
                _ if is_alias(name) => Some(Need::Always),
                _ => None,
            },
            _ => None,
        }
    }

    /// `_hand_over_at`.
    pub fn hand_over_at(&self, tree: &JsTree, node: NodeId) -> HandOver {
        match tree.kind(node) {
            Js::Identifier { .. } | Js::ThisExpression {} => {
                let Some(call) = call_whose_argument_may_be(tree, node) else { return HandOver::default() };
                if !self.holds_the_global_object(tree, Some(node)) {
                    return HandOver::default();
                }
                if let Some((builtin, key)) = self.listing_of_keys(tree, node, call) {
                    return HandOver { listing: Some((node, builtin, key)), ..HandOver::default() };
                }
                if enclosing_call(tree, node).is_none() || self.global_object_argument_is_observed(tree, node) {
                    return HandOver { observed: Some(node), ..HandOver::default() };
                }
                HandOver::default()
            }
            Js::ForInStatement { right, .. } => HandOver { seen: self.global_object_subject(tree, *right), ..HandOver::default() },
            Js::SpreadElement { argument } => HandOver { seen: self.global_object_subject(tree, *argument), ..HandOver::default() },
            _ => {
                let Some((tested, asked)) = presence_test(tree, node) else { return HandOver::default() };
                let Some(subject) = self.global_object_subject(tree, Some(tested)) else { return HandOver::default() };
                let Some(key) = expression_key(tree, strip_parens(tree, Some(asked))) else {
                    return HandOver { seen: Some(subject), ..HandOver::default() };
                };
                if let Some(binding) = self.arena[self.root_scope].bindings.get(&key).copied() {
                    if self.reaches_global_object(tree, binding) {
                        return HandOver { spelled: Some((binding, subject)), ..HandOver::default() };
                    }
                }
                HandOver::default()
            }
        }
    }

    /// `_listing_of_keys`.
    pub fn listing_of_keys(&self, tree: &JsTree, node: NodeId, call: NodeId) -> Option<(NodeId, String)> {
        let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return None };
        let first = *arguments.first()?;
        if !denoting_leaves(tree, Some(first), None).contains(&node) {
            return None;
        }
        let callee = strip_parens(tree, *callee)?;
        let builtin = strip_parens(tree, member_object(tree, callee)).filter(|_| matches!(tree.kind(callee), Js::MemberExpression { .. }))?;
        if identifier(tree, builtin) != Some("Object") {
            return None;
        }
        if !key_is(tree, callee, KEY_LISTINGS, &self.assumed_keys) {
            return None;
        }
        let key = key_text(tree, callee).expect("a listing key spelled");
        Some((builtin, key))
    }

    /// `_global_object_subject`.
    pub fn global_object_subject(&self, tree: &JsTree, node: Option<NodeId>) -> Option<NodeId> {
        names_an_object_may_be(tree, node).into_iter().find(|leaf| self.holds_the_global_object(tree, Some(*leaf)))
    }

    /// `_trusted_listings`.
    pub fn trusted_listings(
        &mut self,
        tree: &mut JsTree,
        listings: &[(NodeId, NodeId, String)],
        observed: &[NodeId],
    ) -> (Vec<(NodeId, NodeId, String)>, Vec<NodeId>) {
        if listings.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let view: &JsTree = tree;
        let reachable = observed.is_empty() && !self.has_reflection_surface(view) && !self.has_opaque_global_write(view);
        let candidates: Vec<(NodeId, NodeId, String)> = listings
            .iter()
            .filter(|(_, builtin, _)| reachable && self.bare_name_reaches_the_host(view, identifier(view, *builtin).unwrap_or_default(), *builtin))
            .cloned()
            .collect();
        let mut trusted: Vec<(NodeId, NodeId, String)> = Vec::new();
        if !candidates.is_empty() {
            let writes = build_intrinsic_writes(tree, self, None);
            let view: &JsTree = tree;
            trusted = candidates
                .into_iter()
                .filter(|(_, builtin, key)| !writes.key_written(identifier(view, *builtin).unwrap_or_default(), key))
                .collect();
        }
        self.drop_stored_answers();
        let held: HashSet<NodeId> = trusted.iter().map(|(node, _, _)| *node).collect();
        let declined = listings.iter().map(|(node, _, _)| *node).filter(|n| !held.contains(n)).collect();
        (trusted, declined)
    }

    /// `_drop_stored_answers`.
    pub fn drop_stored_answers(&mut self) {
        self.answers = StoredAnswers::default();
    }

    /// `_names_seen`.
    pub fn names_seen(&self, tree: &JsTree, listings: &[(NodeId, NodeId, String)], seen: &[NodeId]) -> (Vec<NodeId>, IndexSet<BindingId>) {
        let mut seeing: Vec<NodeId> =
            listings.iter().filter(|(_, _, key)| STRING_KEY_LISTINGS.contains(&key.as_str())).map(|(node, _, _)| *node).collect();
        seeing.extend(seen.iter().copied());
        if seeing.is_empty() {
            return (Vec::new(), IndexSet::new());
        }
        let carried =
            self.arena[self.root_scope].bindings.values().copied().filter(|b| self.reaches_global_object(tree, *b)).collect();
        (seeing, carried)
    }

    /// `global_object_argument_is_observed`: whether the call `node` is handed to could read a
    /// property of the global object `node` stands for.
    pub fn global_object_argument_is_observed(&self, tree: &JsTree, node: NodeId) -> bool {
        let Some(call) = enclosing_call(tree, node) else { return true };
        let Some(function) = self.target_function_of_call(tree, call) else { return true };
        if references_own_arguments(tree, function) {
            return true;
        }
        let Some(mapping) = self.argument_parameter_map(tree, call, function) else { return true };
        let parameter = mapping.iter().find(|(_, argument)| **argument == Some(node)).and_then(|(b, _)| *b);
        let Some(parameter) = parameter else { return false };
        if self.reflection_can_reach(tree, parameter) {
            return true;
        }
        let mut visiting: HashSet<NodeId> = HashSet::from([function]);
        self.parameter_is_observed(tree, function, parameter, &mapping, &mut visiting, 0)
    }

    /// `target_function_of_call`: the function `call` runs, as far as it resolves in the text.
    pub fn target_function_of_call(&self, tree: &JsTree, call: NodeId) -> Option<NodeId> {
        let callee = strip_parens(tree, callee_of(tree, call))?;
        if tree.kind(callee).is_function() {
            return Some(callee);
        }
        if !matches!(tree.kind(callee), Js::Identifier { .. }) {
            return None;
        }
        function_given_by(tree, self.singular_value(tree, self.resolve(tree, callee)))
    }

    /// `_argument_parameter_map`.
    pub fn argument_parameter_map(&self, tree: &JsTree, call: NodeId, function: NodeId) -> Option<ParameterMap> {
        let params = tree.kind(function).function_params().unwrap_or(&[]);
        if params.iter().any(|p| !is_identifier(tree, Some(*p))) {
            return None;
        }
        let arguments = call_arguments(tree, call);
        if arguments.iter().any(|a| strip_parens(tree, Some(*a)).is_some_and(|s| matches!(tree.kind(s), Js::SpreadElement { .. }))) {
            return None;
        }
        let mut mapping: ParameterMap = IndexMap::new();
        for (index, parameter) in params.iter().enumerate() {
            let argument = if index < arguments.len() { strip_parens(tree, Some(arguments[index])) } else { None };
            mapping.insert(self.binding_of(tree, *parameter), argument);
        }
        Some(mapping)
    }

    /// `_parameter_is_observed`.
    pub fn parameter_is_observed(
        &self,
        tree: &JsTree,
        function: NodeId,
        parameter: BindingId,
        mapping: &ParameterMap,
        visiting: &mut HashSet<NodeId>,
        depth: usize,
    ) -> bool {
        if depth > HANDED_OBJECT_OBSERVATION_DEPTH {
            return true;
        }
        for reference in tree.walk(function) {
            if !matches!(tree.kind(reference), Js::Identifier { .. }) || !self.is_reference(tree, reference) {
                continue;
            }
            if self.resolve(tree, reference) != Some(parameter) {
                continue;
            }
            if enclosing_member_access(tree, reference).is_some() {
                return true;
            }
            if self.apply_receiver_is_safe(tree, reference, mapping, visiting, depth) != Some(true) {
                return true;
            }
        }
        false
    }

    /// `_apply_receiver_is_safe`.
    pub fn apply_receiver_is_safe(
        &self,
        tree: &JsTree,
        node: NodeId,
        mapping: &ParameterMap,
        visiting: &mut HashSet<NodeId>,
        depth: usize,
    ) -> Option<bool> {
        let parent = enclosing_operator(tree, node)?;
        let Js::CallExpression { callee, arguments, .. } = tree.kind(parent) else { return None };
        let callee = strip_parens(tree, *callee)?;
        if !matches!(tree.kind(callee), Js::MemberExpression { .. }) {
            return None;
        }
        if !key_is(tree, callee, CALL_OR_APPLY, &self.assumed_keys) {
            return None;
        }
        if arguments.is_empty() || strip_parens(tree, Some(arguments[0])) != Some(node) {
            return None;
        }
        if !self.intrinsic_dispatch_trusted(tree) {
            return Some(false);
        }
        let Some(target) = strip_parens(tree, member_object(tree, callee)) else { return Some(false) };
        if tree.kind(target).is_function() {
            return Some(!self.function_observes_its_this(tree, target, visiting, depth + 1));
        }
        if !matches!(tree.kind(target), Js::Identifier { .. }) {
            return Some(false);
        }
        let Some(binding) = self.resolve(tree, target) else { return Some(false) };
        if self.properties_installed_through(tree, binding) {
            return Some(false);
        }
        let arguments: super::queries_a::ArgumentMap = mapping.iter().map(|(b, a)| (*b, *a)).collect();
        let (values, complete) = self.values_at_call(tree, Some(binding), &arguments);
        if !complete || values.is_empty() {
            return Some(false);
        }
        Some(!values.iter().any(|value| self.apply_target_value_observes_the_receiver(tree, *value, visiting, depth)))
    }

    /// `_apply_target_value_observes_the_receiver`.
    pub fn apply_target_value_observes_the_receiver(&self, tree: &JsTree, value: NodeId, visiting: &mut HashSet<NodeId>, depth: usize) -> bool {
        let value = strip_parens(tree, Some(value)).unwrap_or(value);
        let kind = tree.kind(value);
        if kind.is_function() {
            return self.function_observes_its_this(tree, value, visiting, depth + 1);
        }
        if matches!(kind, Js::NullLiteral {}) {
            return false;
        }
        if identifier(tree, value) == Some("undefined") && self.resolve(tree, value).is_none() {
            return false;
        }
        true
    }

    /// `_properties_installed_through`.
    pub fn properties_installed_through(&self, tree: &JsTree, binding: BindingId) -> bool {
        for reference in &self.arena[binding].reads {
            match container_reference_role(tree, *reference) {
                ContainerRole::MemberWrite => return true,
                ContainerRole::Rebind => continue,
                ContainerRole::Escape => return true,
                _ => {}
            }
            let mut access = enclosing_member_access(tree, *reference);
            while let Some(a) = access {
                if key_may_be(tree, a, DISPLACING_CHAIN_KEYS) {
                    return true;
                }
                access = enclosing_member_access(tree, a);
            }
        }
        false
    }

    /// `intrinsic_dispatch_trusted`: whether a call of `call` or `apply` on a function finds the
    /// built-in.
    pub fn intrinsic_dispatch_trusted(&self, tree: &JsTree) -> bool {
        !(self.has_reflection_surface(tree) || self.has_opaque_global_write(tree) || self.dispatch_surface_reachable(tree))
    }

    /// `_invocation_of`.
    pub fn invocation_of(&self, tree: &JsTree, read: NodeId) -> Option<ShownCall> {
        let (call, through_a_method) = invocation(tree, read)?;
        if through_a_method && !self.intrinsic_dispatch_trusted(tree) {
            return None;
        }
        Some(call)
    }

    /// `_dispatch_surface_reachable`.
    pub fn dispatch_surface_reachable(&self, _tree: &JsTree) -> bool {
        let _ = reads::enter_read_path::<JsModel>(ReadKind::Program, None, &[ReadFact::Program(ProgramFact::DispatchSurface)]);
        self.facts().dispatch_surface
    }

    /// `_reaches_dispatch_surface`.
    pub fn reaches_dispatch_surface(&self, tree: &JsTree, node: NodeId) -> bool {
        match tree.kind(node) {
            Js::MemberExpression { .. } => {
                if member_reaches_dispatch_surface(tree, node, &self.assumed_keys) {
                    return true;
                }
                !is_member_write_target(tree, node) && function_reaches_its_prototype(tree, node) && key_is(tree, node, FUNCTION, &self.assumed_keys)
            }
            Js::Identifier { name, .. } => {
                name == "Function" && self.reads_reflective_intrinsic(tree, node) && function_reaches_its_prototype(tree, node)
            }
            Js::VariableDeclarator { .. } | Js::AssignmentExpression { .. } => self.destructures_a_reflective_intrinsic(tree, node),
            _ => false,
        }
    }

    /// `function_reads_its_receiver`: whether `function` reads the `this` a call of it supplies.
    pub fn function_reads_its_receiver(&self, tree: &JsTree, function: NodeId) -> bool {
        noted_node(ReadKind::Callee, function);
        self.function_observes_its_this(tree, function, &mut HashSet::new(), 0)
    }

    /// `_function_observes_its_this` (`visiting` is never grown, only asked).
    pub fn function_observes_its_this(&self, tree: &JsTree, function: NodeId, visiting: &mut HashSet<NodeId>, depth: usize) -> bool {
        if depth > HANDED_OBJECT_OBSERVATION_DEPTH || visiting.contains(&function) {
            return true;
        }
        if matches!(tree.kind(function), Js::ArrowFunctionExpression { .. }) {
            return false;
        }
        let mut sites = self.direct_eval_sites(tree, function);
        sites.extend(self.unread_source_sites(tree, function));
        if sites.iter().any(|site| receiver_owner(tree, *site) == Some(function)) {
            return true;
        }
        walk_receiver_scope(tree, function).into_iter().any(|node| matches!(tree.kind(node), Js::ThisExpression {}))
    }
}

#[cfg(test)]
mod tests {
    //! Replays `conformance/core/scripts_djs_update*.jsonl` (`temp/djs/gen/update_vectors.py`):
    //! the resolved references and published bindings after a build and after renaming edits.

    use serde_json::{json, Map, Value as Json};

    use super::*;
    use crate::scripts::js::analysis::assembly::{build_semantic_model, update_model_in_place};
    use crate::scripts::js::analysis::environment::FileKind;
    use crate::scripts::js::keys::testkit::{dec, on_big_stack, parse, rows, Index, Tally};

    fn variant_of(variant: &Json) -> (HostEnvironment, bool, FileKind) {
        let environment =
            variant.get("environment").and_then(Json::as_str).and_then(HostEnvironment::from_value).unwrap_or(HostEnvironment::Universal);
        let trust_eval = variant.get("trust_eval").and_then(Json::as_bool).unwrap_or(false);
        let file_kind = match variant.get("file_kind").and_then(Json::as_str) {
            Some("commonjs") => FileKind::Commonjs,
            _ => FileKind::Script,
        };
        (environment, trust_eval, file_kind)
    }

    fn dump(tree: &JsTree, root: NodeId, model: &SemanticModel) -> Json {
        let index = Index::new(tree, root);
        let at = |node: NodeId| index.get(node).map_or(-1, |k| k as i64);
        let key = |binding: Option<BindingId>| -> Json {
            match binding {
                None => Json::Null,
                Some(b) => {
                    let record = &model.arena[b];
                    json!(format!("{}:{}", at(model.arena[record.scope].node), record.name))
                }
            }
        };
        let mut ids = Vec::new();
        for (k, node) in index.nodes.iter().enumerate() {
            if !matches!(tree.kind(*node), Js::Identifier { .. }) || !model.is_reference(tree, *node) {
                continue;
            }
            let tag = match model.found.get(node) {
                None => Json::Null,
                Some(Found::Unresolved(Unresolved::Free)) => json!("free"),
                Some(Found::Unresolved(Unresolved::Dynamic)) => json!("dynamic"),
                Some(Found::Binding(b)) => key(Some(*b)),
            };
            ids.push(json!([k, key(model.resolve(tree, *node)), tag]));
        }
        let mut bindings = Map::new();
        let mut scopes = std::collections::VecDeque::from([model.root_scope]);
        while let Some(scope) = scopes.pop_front() {
            let record = &model.arena[scope];
            for (name, binding) in &record.bindings {
                let b = &model.arena[*binding];
                let list = |nodes: &[NodeId]| Json::Array(nodes.iter().map(|n| json!(at(*n))).collect());
                let mut stored: Vec<i64> = b.stored_elsewhere.iter().map(|n| at(*n)).collect();
                stored.sort();
                bindings.insert(
                    format!("{}:{}", at(record.node), name),
                    json!({
                        "kind": b.kind.name(),
                        "reads": list(&b.reads),
                        "writes": list(&b.writes),
                        "dyn": list(&b.dynamic_refs),
                        "indef": list(&b.indefinite_writes),
                        "decls": list(&b.declarations),
                        "flags": [b.captured, b.referenced_through_an_alias, b.exported, b.reachable_through_a_handed_object, b.may_be_absent, b.supplied_by_host],
                        "stored": stored,
                    }),
                );
            }
            scopes.extend(record.children.iter().copied());
        }
        let layers = &model.layers;
        let mut holders: Vec<String> =
            layers.global_object_holders.iter().map(|b| key(Some(*b)).as_str().unwrap_or("None").to_string()).collect();
        holders.sort();
        let sites = |filed: &IndexMap<NodeId, Vec<NodeId>>| -> Json {
            let mut out = Map::new();
            for (node, found) in filed {
                if !found.is_empty() {
                    out.insert(at(*node).to_string(), Json::Array(found.iter().map(|n| json!(at(*n))).collect()));
                }
            }
            Json::Object(out)
        };
        let mut deleted: Vec<&String> = layers.deleted_host_globals.iter().collect();
        deleted.sort();
        let mut out_layers = json!({
            "holders": holders,
            "observed": layers.observed_hand_over,
            "evals": sites(&layers.direct_eval_sites),
            "unread": sites(&layers.unread_source_sites),
            "deleted": deleted,
            "reentered": layers.module_may_be_reentered,
        });
        if let Some(facts) = &layers.facts {
            let mut keys: Vec<&String> = facts.global_keys_read.iter().collect();
            keys.sort();
            out_layers["facts"] = json!({
                "surfaces": facts.reflection_surfaces.iter().map(|n| at(*n)).collect::<Vec<_>>(),
                "with": facts.with_statement,
                "opaque": facts.opaque_global_writes.iter().map(|n| at(*n)).collect::<Vec<_>>(),
                "dispatch": facts.dispatch_surface,
                "caller": facts.spells_caller,
                "loads": facts.code_loads.iter().map(|n| at(*n)).collect::<Vec<_>>(),
                "only_functions": facts.declares_only_functions,
                "global_keys": keys,
            });
        }
        json!({ "ids": ids, "bindings": bindings, "layers": out_layers })
    }

    fn build(tree: &mut JsTree, root: NodeId, variant: &Json) -> SemanticModel {
        let (environment, trust_eval, file_kind) = variant_of(variant);
        build_semantic_model(tree, root, environment, trust_eval, file_kind, true, &[])
    }

    #[test]
    fn update_vectors() {
        on_big_stack(|| {
            let mut tally = Tally::new("update");
            for row in rows("scripts_djs_update") {
                let source = dec(&row["src"]);
                let variant = row["variant"].clone();
                if row.get("err").is_some() {
                    continue;
                }
                let Some((mut tree, root)) = parse(&source) else { continue };
                tally.total += 1;
                let model = build(&mut tree, root, &variant);
                if tree.take_failure().is_some() {
                    tally.fail("build", &row["src"], &row["build"], &json!({"err": "failure"}));
                    continue;
                }
                tally.check("build", &row["src"], &row["build"], &dump(&tree, root, &model));
                for edit in row["edits"].as_array().cloned().unwrap_or_default() {
                    if edit.get("err").is_some() {
                        continue;
                    }
                    tally.total += 1;
                    let Some((mut tree, root)) = parse(&source) else { continue };
                    let mut model = build(&mut tree, root, &variant);
                    let k = edit["edit"][1].as_u64().unwrap() as usize;
                    let name = edit["edit"][2].as_str().unwrap().to_string();
                    let node = Index::new(&tree, root).nodes[k];
                    let since = tree.tree_version(root);
                    tree.edit(node, |kind| {
                        if let Js::Identifier { name: held, .. } = kind {
                            *held = name.clone();
                        }
                    });
                    update_model_in_place(&mut tree, &mut model, since);
                    let input = json!([row["src"], edit["edit"]]);
                    tally.check("edit", &input, &edit["model"], &dump(&tree, root, &model));
                }
            }
            tally.finish();
        });
    }
}
