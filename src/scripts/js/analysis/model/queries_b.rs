//! `SemanticModel` methods, lines 7304-9114 of `refinery.lib.scripts.js.analysis.model`
//! (wave 2, W2-queries-b): Annex B homes, capture, the reflection surfaces, what a host or code
//! outside the file reaches, the dynamic rebind and kill sites, `module.exports`, code loads and
//! the opaque reflective surfaces.
//!
//! Every query takes `&self` and `tree: &JsTree` (also where it does not read the tree, so that
//! every caller writes them the same way), except [`SemanticModel::installs_in_code`], which takes
//! `&mut self`: the reference hands the install assumptions of the units to `assumed_keys` there
//! (`_kept.facts.take_install_assumptions`), which mutates the kept parts of the model. The static
//! methods of the reference are associated functions; `facts` takes no tree.
//!
//! A `@read_path` of the reference is the call of `rp` (or `rp_binding` / `rp_node`) on entry;
//! a read path naming neither a subject nor facts nor `ReadKind.WHOLE` notes nothing and has no
//! call here. None of the methods of this range recurses, so none counts frames.

#![allow(unused_variables)]

use std::cell::RefCell;
use std::collections::HashSet;

use super::binding::{Binding, BindingId, BindingKind, JsModel, Role, ScopeId};
use super::facts::{GlobalInstalls, ProgramFacts, OPAQUE_SURFACE_FACTS};
use super::free::{
    annex_b_var_home, arguments_name_their_function, call_of, copy_made_by, copy_received_by, declaration_named_by,
    enclosing_operator, hoists_its_functions, is_simple_assignment_target, is_unread_source, itself_or_its_annex_b_copy,
    name_uses_in_scope, reference_role, references_new_target, scope_node_of, statement_list_holding,
    tests_or_replaces_the_exports, writes_own_arguments, FUNCTION_KEY, REFLECTIVE_INTRINSICS, REQUIRE,
    TRUSTED_SURFACE_KEYS,
};
use super::free_b::{
    call_through_a_comma, filed_sites, is_direct_eval_call, is_reflective_member, is_string_timer, names_an_entrypoint,
    object_leaves, pattern_reflective_exposure, suspected_code_reaches_past_its_names, TextSite, TextSites,
    MOST_BUILT_FUNCTIONS,
};
use super::semantic::SemanticModel;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{Fact, ProgramFact};
use crate::scripts::js::analysis::environment::node_require_runs_no_code;
use crate::scripts::js::analysis::reads::{self, new_notes, NotedAnswers, Notes, ReadKind, Subject};
use crate::scripts::js::analysis::texts::{built_function_source, read_code};
use crate::scripts::js::keys::{key_is, key_spells, key_text, no_is_stricter, spelled_code_texts, spelled_upward, string_spells, unheld};
use crate::scripts::js::lexer::is_identifier_name;
use crate::scripts::js::model::{names_a_property, strip_parens, Js, JsTree};
use crate::scripts::js::token::is_reserved_word_name;

/// The wrapper of a `@read_path(kind, facts=...)` without a subject.
fn rp(kind: ReadKind, facts: &[ProgramFact]) {
    let facts: Vec<Fact> = facts.iter().map(|f| Fact::Program(*f)).collect();
    let _ = reads::enter_read_path::<JsModel>(kind, None, &facts);
}

/// The wrapper of a `@read_path(kind, subject='binding', facts=...)`.
fn rp_binding(kind: ReadKind, binding: BindingId, facts: &[ProgramFact]) {
    let facts: Vec<Fact> = facts.iter().map(|f| Fact::Program(*f)).collect();
    let _ = reads::enter_read_path::<JsModel>(kind, Some(Subject::Binding(binding)), &facts);
}

/// The wrapper of a `@read_path(kind, subject=<a node>, facts=...)`.
fn rp_node(kind: ReadKind, node: NodeId, facts: &[ProgramFact]) {
    let facts: Vec<Fact> = facts.iter().map(|f| Fact::Program(*f)).collect();
    let _ = reads::enter_read_path::<JsModel>(kind, Some(Subject::Node(node)), &facts);
}

/// `NotedAnswers.answer` for a record kept under the key `None`, without holding the borrow of
/// the record while the computation runs (it asks the model again).
fn noted_answer<A: Clone>(cell: &RefCell<NotedAnswers<(), A, JsModel>>, compute: impl FnOnce(&Notes<JsModel>) -> A) -> A {
    let kept = cell.borrow().kept(&());
    let (answer, notes) = match kept {
        Some(kept) => kept,
        None => {
            let notes = new_notes::<JsModel>();
            let answer = {
                let _frame = reads::noting(&notes);
                compute(&notes)
            };
            cell.borrow_mut().keep((), answer.clone(), notes.clone());
            (answer, notes)
        }
    };
    reads::take(&notes);
    answer
}

fn arguments_of(tree: &JsTree, node: NodeId) -> &[NodeId] {
    match tree.kind(node) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments,
        _ => &[],
    }
}

fn is_identifier(tree: &JsTree, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::Identifier { .. })
}

fn identifier_name(tree: &JsTree, node: NodeId) -> Option<&str> {
    match tree.kind(node) {
        Js::Identifier { name, .. } => Some(name.as_str()),
        _ => None,
    }
}

impl SemanticModel {
    fn b(&self, binding: BindingId) -> &Binding {
        &self.arena[binding]
    }

    /// `annex_b_var_home_of`.
    pub fn annex_b_var_home_of(&self, tree: &JsTree, declaration: NodeId) -> Option<NodeId> {
        let id = match tree.kind(declaration) {
            Js::FunctionDeclaration { id, .. } => (*id)?,
            _ => return None,
        };
        let held = statement_list_holding(tree, declaration);
        if let Some(held) = held {
            if hoists_its_functions(tree, held) {
                return annex_b_var_home(tree, declaration, self.file_kind(), None);
            }
        }
        let block = self.binding_of(tree, id)?;
        let copy = copy_made_by(&self.arena, self.b(block), Some(declaration))?;
        let var = self.arena[copy].var;
        let home = scope_node_of(&self.arena, self.b(var));
        if writes_own_arguments(tree, declaration, home, self.file_kind()) {
            None
        } else {
            Some(home)
        }
    }

    /// `annex_b_copy_observed`.
    pub fn annex_b_copy_observed(&self, tree: &JsTree, declaration: NodeId) -> bool {
        let id = match tree.kind(declaration) {
            Js::FunctionDeclaration { id: Some(id), .. } => *id,
            _ => return false,
        };
        let Some(block) = self.binding_of(tree, id) else { return true };
        let Some(copy) = copy_made_by(&self.arena, self.b(block), Some(declaration)) else { return false };
        let copy = &self.arena[copy];
        let var = copy.var;
        copy.observed(&self.arena)
            || !self.writes_of(var).is_empty()
            || self.b(var).has_indefinite_write()
            || self.reflection_can_reach(tree, var)
            || self.reached_from_outside(tree, var)
    }

    /// `declaration_may_land`.
    pub fn declaration_may_land(&self, tree: &JsTree, names: &HashSet<String>, scope: ScopeId, exclude: &[BindingId]) -> bool {
        if names
            .iter()
            .any(|name| self.lands_on_the_host(tree, name, scope) || self.lands_where_the_program_reads(tree, name, scope))
        {
            return false;
        }
        for name in names {
            if let Some(&binding) = self.arena[scope].bindings.get(name) {
                if self.b(binding).supplied_by_host {
                    return false;
                }
            }
        }
        !self.would_capture(tree, names, scope, exclude)
    }

    /// `would_capture`.
    pub fn would_capture(&self, tree: &JsTree, names: &HashSet<String>, scope: ScopeId, exclude: &[BindingId]) -> bool {
        let mut found = false;
        self.capturing_uses(tree, names, scope, exclude, &mut |_| {
            found = true;
            false
        });
        found
    }

    /// `captured_names`.
    pub fn captured_names(&self, tree: &JsTree, names: &HashSet<String>, scope: ScopeId, exclude: &[BindingId]) -> HashSet<String> {
        let mut out = HashSet::new();
        self.capturing_uses(tree, names, scope, exclude, &mut |node| {
            if let Some(name) = identifier_name(tree, node) {
                out.insert(name.to_string());
            }
            true
        });
        out
    }

    /// `_capturing_uses`: calls `yielded` with each capturing use, as long as it answers `true`
    /// (the generator of the reference, consumed lazily).
    pub fn capturing_uses(
        &self,
        tree: &JsTree,
        names: &HashSet<String>,
        scope: ScopeId,
        exclude: &[BindingId],
        yielded: &mut dyn FnMut(NodeId) -> bool,
    ) {
        for node in name_uses_in_scope(tree, names, &self.arena[scope]) {
            let binding = match self.copy_written_at(tree, node) {
                Some(binding) => Some(binding),
                None => {
                    let name = identifier_name(tree, node).unwrap_or_default();
                    self.lookup(tree, name, self.node_scope.get(&node).copied(), false, &[])
                }
            };
            if let Some(binding) = binding {
                if exclude.contains(&binding) {
                    continue;
                }
            }
            let captures = match binding {
                None => true,
                Some(binding) => !self.arena.contains(scope, self.b(binding).scope, true),
            };
            if captures && !yielded(node) {
                return;
            }
        }
    }

    /// `has_reflection_surface`.
    pub fn has_reflection_surface(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::WithStatement]);
        self.facts().with_statement || !self.opaque_reflection_sites(tree).is_empty()
    }

    /// `has_unorderable_construct`.
    pub fn has_unorderable_construct(&self, tree: &JsTree) -> bool {
        rp(
            ReadKind::Program,
            &[ProgramFact::ImportDeclaration, ProgramFact::WithStatement, ProgramFact::UnreadSourceSites],
        );
        let facts = self.facts();
        if facts.import_declaration || facts.with_statement {
            return true;
        }
        !self.unread_source_sites(tree, self.root).is_empty()
    }

    /// `_facts`: the facts of the program; reading them before the build found them is an error
    /// of the caller (a `RuntimeError` of the reference, a panic here).
    pub fn facts(&self) -> &ProgramFacts {
        match &self.layers.facts {
            Some(facts) => facts,
            None => panic!("the facts of the program are read before the build found them"),
        }
    }

    /// `reached_without_its_name`.
    pub fn reached_without_its_name(&self, tree: &JsTree, function: NodeId) -> bool {
        rp_node(ReadKind::Standing, function, &[ProgramFact::SpellsCaller]);
        self.read_the_receiver_scope_of(tree, function);
        let cached = self.answers.reached_unnamed.borrow().get(&function).copied();
        match cached {
            Some(cached) => cached,
            None => {
                let answer = self.spells_caller(tree)
                    || arguments_name_their_function(tree, function)
                    || references_new_target(tree, function);
                self.answers.reached_unnamed.borrow_mut().insert(function, answer);
                answer
            }
        }
    }

    /// `_read_the_receiver_scope_of`.
    pub fn read_the_receiver_scope_of(&self, tree: &JsTree, function: NodeId) {
        if !reads::notes_the_code_around() {
            return;
        }
        let units = self.units.as_ref().expect("the units of the model");
        let mut pending = vec![function];
        while let Some(unit) = pending.pop() {
            if !units.knows(unit) {
                continue;
            }
            for &inner in units.nested_in(unit) {
                if matches!(tree.kind(inner), Js::ArrowFunctionExpression { .. }) {
                    reads::read_the_code_of::<JsModel>(Some(inner));
                    pending.push(inner);
                }
            }
        }
    }

    /// `spells_caller`.
    pub fn spells_caller(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::SpellsCaller]);
        self.facts().spells_caller
    }

    /// `_may_read_caller_at`.
    pub fn may_read_caller_at(&self, tree: &JsTree, node: NodeId) -> bool {
        match tree.kind(node) {
            Js::StringLiteral { .. } | Js::TemplateLiteral { .. } => return string_spells(tree, Some(node), "caller"),
            Js::MemberExpression { computed: true, .. } => return key_spells(tree, node, "caller"),
            Js::Identifier { name, .. } if name == "caller" => {}
            _ => return false,
        }
        let parent = tree.parent(node);
        if let Some(parent) = parent {
            if matches!(tree.kind(parent), Js::Property { .. })
                && tree.parent(parent).is_some_and(|pp| matches!(tree.kind(pp), Js::ObjectPattern { .. }))
            {
                return true;
            }
        }
        if names_a_property(tree, node) {
            return parent.is_some_and(|p| matches!(tree.kind(p), Js::MemberExpression { .. }));
        }
        !self.binding_of.contains_key(&node) && self.resolve(tree, node).is_none()
    }

    /// `host_reaches_global`.
    pub fn host_reaches_global(&self, tree: &JsTree, name: &str) -> bool {
        self.environment().reads_stored_value(name) || self.names_an_entrypoint(tree, name)
    }

    /// `_names_an_entrypoint`.
    pub fn names_an_entrypoint(&self, tree: &JsTree, name: &str) -> bool {
        names_an_entrypoint(&self.options.entrypoints, name)
    }

    /// `lands_on_the_host`.
    pub fn lands_on_the_host(&self, tree: &JsTree, name: &str, scope: ScopeId) -> bool {
        scope == self.root_scope
            && !self.file_kind().scopes_declarations_to_the_file()
            && (self.host_reaches_global(tree, name) || self.environment().holds(name))
    }

    /// `lands_where_the_program_reads`.
    pub fn lands_where_the_program_reads(&self, tree: &JsTree, name: &str, scope: ScopeId) -> bool {
        scope == self.root_scope
            && !self.file_kind().scopes_declarations_to_the_file()
            && self.global_keys_read(tree).contains(name)
    }

    /// `global_keys_read`.
    pub fn global_keys_read(&self, tree: &JsTree) -> &HashSet<String> {
        rp(ReadKind::Program, &[ProgramFact::GlobalKeysRead]);
        &self.facts().global_keys_read
    }

    /// `named_by_the_host`.
    pub fn named_by_the_host(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        if self.environment().reads_stored_value(&self.b(binding).name) && self.is_the_global_property(tree, binding) {
            return true;
        }
        self.called_by_name(tree, binding)
    }

    /// `kept_by_the_host`.
    pub fn kept_by_the_host(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        let environment = *self.environment();
        let b = self.b(binding);
        matches!(b.kind, BindingKind::Var | BindingKind::Function | BindingKind::ImplicitGlobal)
            && (environment.keeps_its_own_value(&b.name)
                || b.kind == BindingKind::ImplicitGlobal && environment.inherits_a_property_keeping_its_own_value(&b.name))
            && self.reaches_global_object(tree, binding)
            && !b.declarations.iter().any(|&declaration| {
                match declaration_named_by(tree, declaration) {
                    Some(function) if matches!(tree.kind(function), Js::FunctionDeclaration { .. }) => {
                        copy_received_by(&self.arena, b, Some(function)).is_none()
                    }
                    _ => false,
                }
            })
    }

    /// `called_by_the_host`.
    pub fn called_by_the_host(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        if self.environment().calls_handler(&self.b(binding).name) && self.is_the_global_property(tree, binding) {
            return true;
        }
        self.called_by_name(tree, binding)
    }

    /// `called_by_name`.
    pub fn called_by_name(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        self.names_an_entrypoint(tree, &self.b(binding).name)
            && itself_or_its_annex_b_copy(&self.arena, binding, &mut |b| self.global_code_finds(tree, b))
    }

    /// `_is_the_global_property`.
    pub fn is_the_global_property(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        itself_or_its_annex_b_copy(&self.arena, binding, &mut |b| self.reaches_global_object(tree, b))
    }

    /// `reached_from_outside`.
    pub fn reached_from_outside(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        self.named_by_the_host(tree, binding)
            || self.kept_by_the_host(tree, binding)
            || self.called_from_outside(tree, binding)
    }

    /// `called_from_outside`.
    pub fn called_from_outside(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        if self.called_by_the_host(tree, binding) {
            return true;
        }
        self.declares_only_functions(tree)
            && self.reaches_global_object(tree, binding)
            && self.b(binding).declarations.iter().any(|&declaration| match tree.parent(declaration) {
                Some(function) if matches!(tree.kind(function), Js::FunctionDeclaration { .. }) => {
                    tree.parent(function) == Some(self.root)
                }
                _ => false,
            })
    }

    /// `reached_without_a_read`.
    pub fn reached_without_a_read(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        let b = self.b(binding);
        b.exported
            || b.written_at_entry
            || b.reachable_through_a_handed_object
            || self.reflection_can_reach(tree, binding)
            || self.reached_from_outside(tree, binding)
    }

    /// `seen_without_its_name`.
    pub fn seen_without_its_name(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        self.b(binding).seen_without_a_spelling() || self.reflection_can_reach(tree, binding)
    }

    /// `importer_may_run_first`.
    pub fn importer_may_run_first(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        self.b(binding).exported && self.module_may_be_reentered(tree)
    }

    /// `callable_from_outside`.
    pub fn callable_from_outside(&self, tree: &JsTree, function: NodeId) -> bool {
        if let Some(names) = self.function_names(tree, function) {
            for binding in names.bindings(&self.arena) {
                if self.importer_may_run_first(tree, binding) || self.called_by_the_host(tree, binding) {
                    return true;
                }
            }
        }
        tree.parent(function).is_some_and(|p| matches!(tree.kind(p), Js::ExportDefaultDeclaration { .. }))
            && self.module_may_be_reentered(tree)
    }

    /// `writes_a_trusted_root`.
    pub fn writes_a_trusted_root(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::TrustedRootsWritten]);
        self.facts().trusted_roots_written
    }

    /// `installs_in_code`. Takes `&mut self`: it hands the install assumptions of the units to
    /// `assumed_keys` (`_kept.facts.take_install_assumptions`).
    pub fn installs_in_code(&mut self, tree: &JsTree) -> GlobalInstalls {
        rp(ReadKind::Program, &[ProgramFact::Installs]);
        let installs = self.facts().installs.clone();
        self.kept.facts.take_install_assumptions(&self.assumed_keys);
        installs
    }

    /// `declares_only_functions`.
    pub fn declares_only_functions(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::DeclaresOnlyFunctions]);
        self.facts().declares_only_functions
    }

    /// `constructions_may_be_hidden`.
    pub fn constructions_may_be_hidden(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::ConstructorsEscape, ProgramFact::ConstructsUnseen]);
        let facts = self.facts();
        facts.constructors_escape || facts.constructs_unseen
    }

    /// `_extends_beyond_the_program`.
    pub fn extends_beyond_the_program(&self, tree: &JsTree, cls: NodeId) -> bool {
        let mut cls = cls;
        let mut seen: HashSet<NodeId> = HashSet::new();
        while seen.insert(cls) {
            let super_class = match tree.kind(cls) {
                Js::ClassDeclaration { super_class, .. } | Js::ClassExpression { super_class, .. } => *super_class,
                _ => None,
            };
            let Some(heritage) = strip_parens(tree, super_class) else { return false };
            if !is_identifier(tree, heritage) {
                return true;
            }
            let Some(binding) = self.resolve(tree, heritage) else { return true };
            let value = strip_parens(tree, self.singular_value(tree, Some(binding)));
            match value.map(|v| tree.kind(v)) {
                Some(Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. }) => return false,
                Some(Js::ClassDeclaration { .. } | Js::ClassExpression { .. }) => cls = value.unwrap_or(cls),
                _ => return true,
            }
        }
        true
    }

    /// `constructors_may_escape`.
    pub fn constructors_may_escape(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::ConstructorsEscape]);
        self.facts().constructors_escape
    }

    /// `strings_still_unseen`.
    pub fn strings_still_unseen(&self, tree: &JsTree) -> HashSet<String> {
        let mut unseen = HashSet::new();
        if !self.constructors_may_escape(tree) {
            unseen.insert("constructor".to_string());
        }
        if !self.spells_caller(tree) {
            unseen.insert("caller".to_string());
        }
        unseen
    }

    /// `literal_shows_a_name`.
    pub fn literal_shows_a_name(&self, tree: &JsTree, replaced: NodeId, text: &str, string: bool) -> bool {
        let assumed = &self.assumed_keys;
        let unseen = self.strings_still_unseen(tree);
        spelled_upward(tree, replaced, text.to_string(), string)
            .any(|(node, spelled)| unseen.contains(&spelled) || assumed.revealed_by(node, &spelled))
    }

    /// `has_opaque_global_write`.
    pub fn has_opaque_global_write(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::ObservedHandOver, ProgramFact::OpaqueGlobalWrites]);
        if self.recording_def_use {
            return true;
        }
        self.layers.observed_hand_over || !self.facts().opaque_global_writes.is_empty()
    }

    /// `_located_opaque_global_writes`.
    pub fn located_opaque_global_writes(&self, tree: &JsTree) -> Vec<NodeId> {
        rp(ReadKind::Program, &[ProgramFact::OpaqueGlobalWrites]);
        let stored = self.answers.opaque_global_write_sites.borrow().clone();
        match stored {
            Some(sites) => sites,
            None => {
                let sites = self.facts().opaque_global_writes.clone();
                *self.answers.opaque_global_write_sites.borrow_mut() = Some(sites.clone());
                sites
            }
        }
    }

    /// `opaque_global_write_sites`.
    pub fn opaque_global_write_sites(&self, tree: &JsTree) -> Option<Vec<NodeId>> {
        rp(ReadKind::Program, &[ProgramFact::ObservedHandOver, ProgramFact::OpaqueGlobalWrites]);
        if self.recording_def_use {
            return None;
        }
        let sites = self.located_opaque_global_writes(tree);
        if !sites.is_empty() || !self.layers.observed_hand_over {
            return Some(sites);
        }
        None
    }

    /// `opaque_global_write_replacement_sites`.
    pub fn opaque_global_write_replacement_sites(&self, tree: &JsTree, binding: BindingId) -> Option<Vec<NodeId>> {
        if !self.global_object_may_hold(tree, binding) || self.has_reflection_surface(tree) {
            return None;
        }
        self.opaque_global_write_sites(tree)
    }

    /// `_global_code_may_name`.
    pub fn global_code_may_name(&self, tree: &JsTree, binding: BindingId) -> bool {
        self.finds_in_global_code(tree, binding) || self.leaves_its_name_to_a_global(tree, binding)
    }

    /// `_global_object_may_hold`.
    pub fn global_object_may_hold(&self, tree: &JsTree, binding: BindingId) -> bool {
        self.reaches_global_object(tree, binding) || self.leaves_its_name_to_a_global(tree, binding)
    }

    /// `replaceable_by_an_opaque_global_write`.
    pub fn replaceable_by_an_opaque_global_write(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        self.global_object_may_hold(tree, binding) && self.has_opaque_global_write(tree)
    }

    /// `_leaves_its_name_to_a_global`.
    pub fn leaves_its_name_to_a_global(&self, tree: &JsTree, binding: BindingId) -> bool {
        let b = self.b(binding);
        b.may_be_absent && b.scope == self.root_scope
    }

    /// `_named_by_code_of_its_function`.
    pub fn named_by_code_of_its_function(&self, tree: &JsTree, binding: BindingId) -> bool {
        self.b(binding).may_be_absent || !self.global_code_may_name(tree, binding)
    }

    /// `reflection_can_reach`.
    pub fn reflection_can_reach(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        itself_or_its_annex_b_copy(&self.arena, binding, &mut |b| self.reflection_can_name(tree, b))
    }

    /// `_reflection_can_name`.
    pub fn reflection_can_name(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        if self.global_code_may_name(tree, binding) {
            if self.has_reflection_surface(tree) || self.trusted_text_sites(tree).named.contains_key(&self.b(binding).name) {
                return true;
            }
            return self.replaceable_by_an_opaque_global_write(tree, binding);
        }
        self.reflection_can_reach_from_its_scope(tree, binding)
    }

    /// `trusted_text_sites`.
    pub fn trusted_text_sites(&self, tree: &JsTree) -> &TextSites {
        rp(ReadKind::Program, &[ProgramFact::TrustedTextSites]);
        &self.layers.trusted_text_sites
    }

    /// `_trusted_text_sites_naming`.
    pub fn trusted_text_sites_naming(&self, tree: &JsTree, binding: BindingId) -> Vec<TextSite> {
        let sites = self.trusted_text_sites(tree);
        let b = self.b(binding);
        let named: &[TextSite] = sites.named.get(&b.name).map(|v| v.as_slice()).unwrap_or(&[]);
        let owner = self.arena.var_scope(b.scope);
        let mut naming: Vec<TextSite> = Vec::new();
        if owner.is_none() || b.kind == BindingKind::ImplicitGlobal || self.global_code_may_name(tree, binding) {
            naming.extend_from_slice(named);
        }
        if let Some(owner) = owner {
            if self.named_by_code_of_its_function(tree, binding) {
                let inside: HashSet<NodeId> =
                    self.filed_direct_eval_sites(tree, self.arena[owner].node).into_iter().collect();
                naming.extend(
                    named
                        .iter()
                        .chain(sites.unread.iter())
                        .filter(|site| site.direct.is_some_and(|d| inside.contains(&d)))
                        .copied(),
                );
            }
        }
        let mut seen = HashSet::new();
        naming.retain(|site| seen.insert(*site));
        naming
    }

    /// `reflection_can_reach_from_its_scope`.
    pub fn reflection_can_reach_from_its_scope(&self, tree: &JsTree, binding: BindingId) -> bool {
        let b = self.b(binding);
        let owner = self.arena.var_scope(b.scope);
        match owner {
            Some(owner) if b.kind != BindingKind::ImplicitGlobal => {
                let node = self.arena[owner].node;
                !b.dynamic_refs.is_empty()
                    || self.function_has_direct_eval(tree, node)
                    || !self.unread_source_sites(tree, node).is_empty()
                    || !self.trusted_text_sites_naming(tree, binding).is_empty()
            }
            _ => {
                self.has_reflection_surface(tree)
                    || self.has_opaque_global_write(tree)
                    || self.trusted_text_sites(tree).named.contains_key(&b.name)
            }
        }
    }

    /// `reachable_by_opaque_reflection`.
    pub fn reachable_by_opaque_reflection(&self, tree: &JsTree, binding: BindingId) -> bool {
        !self.reflection_surface_sites(tree, binding).is_empty()
    }

    /// `rewritable_by_code_it_cannot_read`.
    pub fn rewritable_by_code_it_cannot_read(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        itself_or_its_annex_b_copy(&self.arena, binding, &mut |b| self.rewritable_under_its_name(tree, b))
    }

    /// `_rewritable_under_its_name`.
    pub fn rewritable_under_its_name(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        if self.reachable_by_opaque_reflection(tree, binding) {
            return true;
        }
        self.replaceable_by_an_opaque_global_write(tree, binding)
    }

    /// `reflection_surface_sites`.
    pub fn reflection_surface_sites(&self, tree: &JsTree, binding: BindingId) -> Vec<NodeId> {
        let owner = self.arena.var_scope(self.b(binding).scope);
        let texts: Vec<NodeId> = self.trusted_text_sites_naming(tree, binding).iter().map(|site| site.node).collect();
        match owner {
            Some(owner) if !self.global_code_may_name(tree, binding) => {
                let node = self.arena[owner].node;
                let mut sites = self.direct_eval_sites(tree, node);
                sites.extend(self.unread_source_sites(tree, node));
                sites.extend(texts);
                sites
            }
            _ => {
                let mut sites = self.opaque_reflection_sites(tree);
                sites.extend(texts);
                sites
            }
        }
    }

    /// `runs_code_naming_nothing_of_the_file`.
    pub fn runs_code_naming_nothing_of_the_file(&self, tree: &JsTree, site: NodeId) -> bool {
        self.read_around(tree, site);
        let Some((call, scope, function, sources)) = self.code_run_at(tree, site) else { return false };
        let Some(scope) = scope else { return false };
        if !self.knows(call) {
            return false;
        }
        let mut cursor = Some(scope);
        while let Some(current) = cursor {
            if self.arena[current].is_dynamic {
                return false;
            }
            cursor = self.arena[current].parent;
        }
        let environment = *self.environment();
        for source in &sources {
            let Some(reading) = read_code(source, function, true) else { return false };
            if reading.escapes {
                return false;
            }
            if reading.names.iter().any(|name| self.looked_up_from(tree, name, Some(scope)).is_some()) {
                return false;
            }
            if suspected_code_reaches_past_its_names(source, function, environment) {
                return false;
            }
        }
        true
    }

    /// `_code_run_at`: the call, the scope the code runs in, whether a constructor builds it, and
    /// the sources.
    pub fn code_run_at(&self, tree: &JsTree, site: NodeId) -> Option<(NodeId, Option<ScopeId>, bool, Vec<String>)> {
        let mut builds = false;
        let call: Option<NodeId> = match tree.kind(site) {
            Js::CallExpression { .. } => {
                if is_direct_eval_call(tree, site) || is_string_timer(tree, site, &unheld(), false) {
                    Some(site)
                } else {
                    return None;
                }
            }
            Js::Identifier { name, .. } if REFLECTIVE_INTRINSICS.contains(&name.as_str()) => {
                builds = name == "Function";
                call_through_a_comma(tree, site)
            }
            Js::MemberExpression { .. } if key_is(tree, site, REFLECTIVE_INTRINSICS, &no_is_stricter()) => {
                builds = key_is(tree, site, FUNCTION_KEY, &no_is_stricter());
                call_of(tree, site)
            }
            _ => return None,
        };
        let call = call?;
        let is_call = matches!(tree.kind(call), Js::CallExpression { .. });
        if !(is_call || matches!(tree.kind(call), Js::NewExpression { .. })) {
            return None;
        }
        let arguments = arguments_of(tree, call);
        if arguments.is_empty() {
            return None;
        }
        let sources: Vec<String> = if builds {
            let mut choices: Vec<Vec<String>> = Vec::new();
            for &argument in arguments {
                choices.push(spelled_code_texts(tree, Some(argument))?);
            }
            let mut product: u64 = 1;
            for texts in &choices {
                product = product.saturating_mul(texts.len() as u64);
            }
            if product > MOST_BUILT_FUNCTIONS {
                return None;
            }
            let mut sources = Vec::new();
            if choices.iter().all(|texts| !texts.is_empty()) {
                let mut index = vec![0usize; choices.len()];
                loop {
                    let picked: Vec<String> = index.iter().zip(&choices).map(|(&i, texts)| texts[i].clone()).collect();
                    let (body, parameters) = picked.split_last().expect("a call with arguments");
                    sources.push(built_function_source(parameters, body, "function"));
                    let mut k = choices.len();
                    loop {
                        if k == 0 {
                            break;
                        }
                        k -= 1;
                        index[k] += 1;
                        if index[k] < choices[k].len() {
                            break;
                        }
                        index[k] = 0;
                        if k == 0 {
                            k = usize::MAX;
                            break;
                        }
                    }
                    if k == usize::MAX {
                        break;
                    }
                }
            }
            sources
        } else if !is_call {
            return None;
        } else {
            spelled_code_texts(tree, Some(arguments[0]))?
        };
        let direct = is_direct_eval_call(tree, call) && !builds;
        Some((call, if direct { self.scope_of(call) } else { Some(self.root_scope) }, builds, sources))
    }

    /// `local_reachable_by_direct_eval`.
    pub fn local_reachable_by_direct_eval(&self, tree: &JsTree, binding: BindingId) -> bool {
        let Some(owner) = self.arena.var_scope(self.b(binding).scope) else { return false };
        if !self.named_by_code_of_its_function(tree, binding) {
            return false;
        }
        self.function_has_direct_eval(tree, self.arena[owner].node)
    }

    /// `unread_source_can_reach`.
    pub fn unread_source_can_reach(&self, tree: &JsTree, binding: BindingId) -> bool {
        match self.arena.var_scope(self.b(binding).scope) {
            Some(owner) if !self.global_code_may_name(tree, binding) => {
                !self.unread_source_sites(tree, self.arena[owner].node).is_empty()
            }
            _ => !self.unread_source_sites(tree, self.root).is_empty(),
        }
    }

    /// `free_name_reachable_by_direct_eval`.
    pub fn free_name_reachable_by_direct_eval(&self, tree: &JsTree, node: NodeId) -> bool {
        let Some(scope) = self.scope_of(node) else { return true };
        self.an_eval_before_declares(tree, node, &|owner| match owner {
            None => true,
            Some(owner) => self.arena.contains(owner, scope, false),
        })
    }

    /// `direct_eval_declares_below`.
    pub fn direct_eval_declares_below(&self, tree: &JsTree, node: NodeId, outer: ScopeId) -> bool {
        let Some(scope) = self.scope_of(node) else { return true };
        self.an_eval_before_declares(tree, node, &|owner| match owner {
            None => true,
            Some(owner) => self.arena.contains(owner, scope, false) && self.arena.contains(outer, owner, true),
        })
    }

    /// `_an_eval_before_declares`.
    pub fn an_eval_before_declares(&self, tree: &JsTree, node: NodeId, place: &dyn Fn(Option<ScopeId>) -> bool) -> bool {
        let sites = self.direct_eval_sites(tree, self.root);
        !sites.is_empty() && self.one_of_these_evals_before_declares(tree, node, &sites, place)
    }

    /// `_one_of_these_evals_before_declares`.
    pub fn one_of_these_evals_before_declares(
        &self,
        tree: &JsTree,
        node: NodeId,
        sites: &[NodeId],
        place: &dyn Fn(Option<ScopeId>) -> bool,
    ) -> bool {
        rp(ReadKind::Whole, &[]);
        let mut enclosing: HashSet<NodeId> = HashSet::new();
        enclosing.insert(node);
        let mut cursor = tree.parent(node);
        while let Some(current) = cursor {
            enclosing.insert(current);
            cursor = tree.parent(current);
        }
        for &site in sites {
            if arguments_of(tree, site).iter().any(|argument| enclosing.contains(argument)) {
                continue;
            }
            let site_scope = self.scope_of(site);
            if place(site_scope.and_then(|s| self.arena.var_scope(s))) {
                return true;
            }
        }
        false
    }

    /// `bare_name_reaches_the_host`.
    pub fn bare_name_reaches_the_host(&self, tree: &JsTree, name: &str, at: NodeId) -> bool {
        let Some(scope) = self.scope_of(at) else { return false };
        self.lookup(tree, name, Some(scope), false, &[]).is_none()
            && !self.arena.crosses_dynamic_scope(Some(scope))
            && !self.free_name_reachable_by_direct_eval(tree, at)
    }

    /// `binding_dynamic_rebind_sites`.
    pub fn binding_dynamic_rebind_sites(&self, tree: &JsTree, binding: BindingId) -> Option<Vec<NodeId>> {
        rp_binding(
            ReadKind::Values,
            binding,
            &[ProgramFact::DirectEvalSites, ProgramFact::UnreadSourceSites, ProgramFact::TrustedTextSites],
        );
        self.read_around_the_dynamic_references_of(tree, binding);
        if let Some(stored) = self.answers.dynamic_rebind_sites.borrow().get(&binding) {
            return stored.clone();
        }
        let sites = self.dynamic_rebind_sites_of(tree, binding);
        if self.built {
            self.answers.dynamic_rebind_sites.borrow_mut().insert(binding, sites.clone());
        }
        sites
    }

    /// `_dynamic_rebind_sites_of`.
    pub fn dynamic_rebind_sites_of(&self, tree: &JsTree, binding: BindingId) -> Option<Vec<NodeId>> {
        let b = self.b(binding);
        if b.written_at_entry {
            return None;
        }
        let texts = self.text_kill_sites(tree, binding)?;
        let owner = self.arena.var_scope(b.scope);
        let mut sites: Vec<NodeId> = b.indefinite_writes.clone();
        sites.extend(texts);
        if let Some(owner) = owner {
            if self.named_by_code_of_its_function(tree, binding) {
                sites.extend(self.direct_eval_sites(tree, self.arena[owner].node));
            }
        }
        match owner {
            Some(owner) if !self.global_code_may_name(tree, binding) => {
                sites.extend(self.unread_source_sites(tree, self.arena[owner].node));
            }
            _ => sites.extend(self.unread_source_sites(tree, self.root)),
        }
        for &reference in &b.dynamic_refs {
            if self.dynamic_reference_may_store(tree, reference) {
                sites.push(reference);
            }
        }
        Some(sites)
    }

    /// `binding_maybe_reassigned_dynamically`.
    pub fn binding_maybe_reassigned_dynamically(&self, tree: &JsTree, binding: BindingId) -> bool {
        match self.binding_dynamic_rebind_sites(tree, binding) {
            None => true,
            Some(sites) => !sites.is_empty(),
        }
    }

    /// `binding_reflection_kill_sites`.
    pub fn binding_reflection_kill_sites(&self, tree: &JsTree, binding: BindingId) -> Option<Vec<NodeId>> {
        let texts = self.text_kill_sites(tree, binding)?;
        let owner = self.arena.var_scope(self.b(binding).scope);
        if owner.is_none() || self.global_object_may_hold(tree, binding) {
            let mut sites = self.opaque_global_write_replacement_sites(tree, binding)?;
            sites.extend(texts);
            return Some(sites);
        }
        if self.global_code_may_name(tree, binding) {
            return if self.has_reflection_surface(tree) { None } else { Some(texts) };
        }
        let mut sites = self.reflection_surface_sites(tree, binding);
        sites.extend(self.dynamic_references(tree, binding, None));
        Some(sites)
    }

    /// `_text_kill_sites`.
    pub fn text_kill_sites(&self, tree: &JsTree, binding: BindingId) -> Option<Vec<NodeId>> {
        let sites = self.trusted_text_sites_naming(tree, binding);
        if !sites.iter().all(|site| site.runs_here) {
            return None;
        }
        Some(sites.iter().map(|site| site.node).collect())
    }

    /// `holds_what_the_host_passed`.
    pub fn holds_what_the_host_passed(&self, tree: &JsTree, binding: BindingId) -> bool {
        let b = self.b(binding);
        b.supplied_by_host
            && b.declarations.is_empty()
            && b.writes.is_empty()
            && matches!(self.binding_dynamic_rebind_sites(tree, binding), Some(sites) if sites.is_empty())
            && !(b.may_be_absent && self.reflection_can_reach(tree, binding))
    }

    /// `module_exports_unread`.
    pub fn module_exports_unread(&self, tree: &JsTree) -> bool {
        noted_answer(&self.answers.module_exports_unread, |notes| self.compute_module_exports_unread(tree, notes))
    }

    /// `_compute_module_exports_unread`.
    pub fn compute_module_exports_unread(&self, tree: &JsTree, notes: &Notes<JsModel>) -> bool {
        if self.exports_read_outside() || !self.file_kind().may_be_commonjs() {
            return false;
        }
        let bindings = &self.arena[self.root_scope].bindings;
        let Some(&module) = bindings.get("module") else { return false };
        for kind in [ReadKind::Resolution, ReadKind::Values, ReadKind::References] {
            notes.borrow_mut().read(Subject::Binding(module), kind);
        }
        if !self.holds_what_the_host_passed(tree, module) {
            return false;
        }
        if self.reflection_can_reach(tree, module) || self.local_reachable_by_direct_eval(tree, module) {
            return false;
        }
        if !self.dynamic_references(tree, module, None).is_empty() {
            return false;
        }
        let references = self.references(tree, module, None);
        for &reference in &references {
            if let Some(unit) = self.unit_of(tree, reference) {
                notes.borrow_mut().looked_at(unit);
            }
        }
        if !references.iter().all(|&reference| tests_or_replaces_the_exports(tree, reference)) {
            return false;
        }
        if let Some(&arguments) = bindings.get("arguments") {
            notes.borrow_mut().read(Subject::Binding(arguments), ReadKind::Resolution);
            notes.borrow_mut().read(Subject::Binding(arguments), ReadKind::References);
            if self.b(arguments).supplied_by_host && !self.references(tree, arguments, None).is_empty() {
                return false;
            }
        }
        !self.spells_caller(tree)
    }

    /// `supplied_from_outside`.
    pub fn supplied_from_outside(&self, tree: &JsTree, binding: Option<BindingId>) -> bool {
        match binding {
            None => true,
            Some(binding) => self.holds_what_the_host_passed(tree, binding),
        }
    }

    /// `binding_never_reassigned`.
    pub fn binding_never_reassigned(&self, tree: &JsTree, binding: BindingId) -> bool {
        self.writes_of(binding).is_empty() && !self.binding_maybe_reassigned_dynamically(tree, binding)
    }

    /// `reaches_global_object`.
    pub fn reaches_global_object(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        let b = self.b(binding);
        self.global_code_finds(tree, binding) && (b.kind == BindingKind::ImplicitGlobal || b.is_hoisted())
    }

    /// `global_code_finds`.
    pub fn global_code_finds(&self, tree: &JsTree, binding: BindingId) -> bool {
        rp_binding(ReadKind::Resolution, binding, &[]);
        self.finds_in_global_code(tree, binding)
    }

    /// `_finds_in_global_code`.
    pub fn finds_in_global_code(&self, tree: &JsTree, binding: BindingId) -> bool {
        let b = self.b(binding);
        if b.scope != self.root_scope {
            return false;
        }
        if b.kind == BindingKind::ImplicitGlobal {
            return true;
        }
        !self.file_kind().scopes_declarations_to_the_file()
    }

    /// `module_may_be_reentered`.
    pub fn module_may_be_reentered(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::ModuleMayBeReentered]);
        self.layers.module_may_be_reentered
    }

    /// `_direct_eval_sites`.
    pub fn direct_eval_sites(&self, tree: &JsTree, function: NodeId) -> Vec<NodeId> {
        rp(ReadKind::Program, &[ProgramFact::DirectEvalSites]);
        if self.trust_eval() {
            return Vec::new();
        }
        self.filed_direct_eval_sites(tree, function)
    }

    /// `holds_a_direct_eval`.
    pub fn holds_a_direct_eval(&self, tree: &JsTree, function: NodeId) -> bool {
        rp(ReadKind::Program, &[ProgramFact::DirectEvalSites]);
        !self.filed_direct_eval_sites(tree, function).is_empty()
    }

    /// `_filed_direct_eval_sites`.
    pub fn filed_direct_eval_sites(&self, tree: &JsTree, function: NodeId) -> Vec<NodeId> {
        rp(ReadKind::Program, &[ProgramFact::DirectEvalSites]);
        let mut stored = self.answers.direct_eval_sites.borrow_mut();
        filed_sites(tree, &self.layers.direct_eval_sites, &mut stored, function, &mut |t, n| is_direct_eval_call(t, n))
    }

    /// `_function_has_direct_eval`.
    pub fn function_has_direct_eval(&self, tree: &JsTree, function: NodeId) -> bool {
        !self.direct_eval_sites(tree, function).is_empty()
    }

    /// `_unread_source_sites`.
    pub fn unread_source_sites(&self, tree: &JsTree, function: NodeId) -> Vec<NodeId> {
        rp(ReadKind::Program, &[ProgramFact::UnreadSourceSites]);
        let mut stored = self.answers.unread_source_sites.borrow_mut();
        filed_sites(tree, &self.layers.unread_source_sites, &mut stored, function, &mut |t, n| is_unread_source(t, n))
    }

    /// `_reads_reflective_intrinsic`.
    pub fn reads_reflective_intrinsic(&self, tree: &JsTree, node: NodeId) -> bool {
        let Some(name) = identifier_name(tree, node) else { return false };
        if !REFLECTIVE_INTRINSICS.contains(&name) {
            return false;
        }
        if !self.is_reference(tree, node) {
            return false;
        }
        if reference_role(tree, node) != Role::Read {
            return false;
        }
        self.lookup(tree, name, self.node_scope.get(&node).copied(), false, &[]).is_none()
    }

    /// `_name_read_as_global_code` (a static method).
    pub fn name_read_as_global_code(tree: &JsTree, node: NodeId) -> Option<String> {
        if identifier_name(tree, node) != Some("eval") {
            return None;
        }
        let sequence = tree.parent(node)?;
        let Js::SequenceExpression { expressions } = tree.kind(sequence) else { return None };
        if expressions.last() != Some(&node) {
            return None;
        }
        if !expressions[..expressions.len() - 1]
            .iter()
            .all(|&e| matches!(tree.kind(e), Js::NumericLiteral { .. } | Js::StringLiteral { .. }))
        {
            return None;
        }
        let call = call_of(tree, sequence)?;
        let Js::CallExpression { arguments, .. } = tree.kind(call) else { return None };
        if arguments.len() != 1 {
            return None;
        }
        let Js::StringLiteral { value: Some(value), .. } = tree.kind(arguments[0]) else { return None };
        let name = value.strip_prefix("typeof ").unwrap_or(value);
        if !is_identifier_name(name) || is_reserved_word_name(name) {
            return None;
        }
        Some(name.to_string())
    }

    /// `_reads_a_wrapper_name_as_global_code`.
    pub fn reads_a_wrapper_name_as_global_code(&self, tree: &JsTree, name: &str, notes: &Notes<JsModel>) -> bool {
        let Some(&binding) = self.arena[self.root_scope].bindings.get(name) else { return false };
        for kind in [ReadKind::Resolution, ReadKind::Values, ReadKind::References] {
            notes.borrow_mut().read(Subject::Binding(binding), kind);
        }
        let b = self.b(binding);
        b.supplied_by_host
            && !self.reaches_global_object(tree, binding)
            && b.indefinite_writes.is_empty()
            && !b.reachable_through_a_handed_object
            && self.references(tree, binding, None).iter().all(|&reference| is_identifier(tree, reference))
    }

    /// `code_load_sites`.
    pub fn code_load_sites(&self, tree: &JsTree) -> Vec<NodeId> {
        rp(ReadKind::Program, &[ProgramFact::CodeLoads]);
        let stored = self.answers.code_load_sites.borrow().clone();
        match stored {
            Some(sites) => sites,
            None => {
                let sites = self.facts().code_loads.clone();
                *self.answers.code_load_sites.borrow_mut() = Some(sites.clone());
                sites
            }
        }
    }

    /// `imports_code`.
    pub fn imports_code(&self, tree: &JsTree) -> bool {
        rp(ReadKind::Program, &[ProgramFact::ImportsCode]);
        self.facts().imports_code
    }

    /// `_declaration_loads_code`.
    pub fn declaration_loads_code(&self, tree: &JsTree, declaration: NodeId) -> bool {
        if !super::free::lets_another_module_run(tree, declaration) {
            return false;
        }
        let source = match tree.kind(declaration) {
            Js::ImportDeclaration { source, .. }
            | Js::ExportAllDeclaration { source, .. }
            | Js::ExportNamedDeclaration { source, .. } => *source,
            _ => None,
        };
        let specifier = source.and_then(|s| match tree.kind(s) {
            Js::StringLiteral { value, .. } => value.clone(),
            _ => None,
        });
        self.specifier_loads_code(tree, specifier.as_deref())
    }

    /// `_host_require_name`.
    pub fn host_require_name(&self, tree: &JsTree, node: NodeId) -> Option<NodeId> {
        if let Js::MemberExpression { object, .. } = tree.kind(node) {
            let base = strip_parens(tree, *object)?;
            if identifier_name(tree, base) == Some("module") && key_is(tree, node, REQUIRE, &self.assumed_keys) {
                return Some(base);
            }
            return None;
        }
        if identifier_name(tree, node) == Some("require") && self.is_reference(tree, node) {
            return Some(node);
        }
        None
    }

    /// `_loads_through_names_holding_require`.
    pub fn loads_through_names_holding_require(&self, tree: &JsTree, holders: &[NodeId]) -> Vec<NodeId> {
        let mut held: Vec<(BindingId, NodeId)> = Vec::new();
        let mut seen: HashSet<BindingId> = HashSet::new();
        for &declarator in holders {
            let (id, init) = match tree.kind(declarator) {
                Js::VariableDeclarator { id, init } => (*id, *init),
                _ => (None, None),
            };
            let Some(value) = strip_parens(tree, init) else { continue };
            if !matches!(tree.kind(value), Js::Identifier { .. } | Js::MemberExpression { .. }) {
                continue;
            }
            let Some(name) = self.host_require_name(tree, value) else { continue };
            let Some(id) = id.filter(|&id| is_identifier(tree, id)) else { continue };
            let Some(binding) = self.binding_of(tree, id) else { continue };
            if !seen.contains(&binding) && Self::holds_nothing_but(tree, self.b(binding), declarator) {
                seen.insert(binding);
                held.push((binding, name));
            }
        }
        let mut loads = Vec::new();
        while let Some((binding, name)) = held.pop() {
            for &read in &self.b(binding).reads {
                if !is_identifier(tree, read) {
                    continue;
                }
                if let Some(load) = self.loads_code_from_outside(tree, read, name) {
                    loads.push(load);
                    continue;
                }
                let Some(declarator) = tree.parent(read) else { continue };
                let Js::VariableDeclarator { id: Some(id), init } = tree.kind(declarator) else { continue };
                if *init != Some(read) || !is_identifier(tree, *id) {
                    continue;
                }
                let Some(alias) = self.binding_of(tree, *id) else { continue };
                if !seen.contains(&alias) && Self::holds_nothing_but(tree, self.b(alias), declarator) {
                    seen.insert(alias);
                    held.push((alias, name));
                }
            }
        }
        loads
    }

    /// `_holds_nothing_but` (a static method).
    pub fn holds_nothing_but(tree: &JsTree, binding: &Binding, declarator: NodeId) -> bool {
        let id = match tree.kind(declarator) {
            Js::VariableDeclarator { id, .. } => *id,
            _ => None,
        };
        id.is_some_and(|id| binding.declarations == [id])
            && binding.writes.is_empty()
            && binding.indefinite_writes.is_empty()
            && binding.dynamic_refs.is_empty()
            && binding.stored_elsewhere.is_empty()
            && binding.copies_received.is_empty()
            && !binding.written_at_entry
            && !binding.reachable_through_a_handed_object
    }

    /// `_loads_code_from_outside`.
    pub fn loads_code_from_outside(&self, tree: &JsTree, node: NodeId, name: NodeId) -> Option<NodeId> {
        if !self.may_hold_what_the_host_passed(tree, name) {
            return None;
        }
        let call = enclosing_operator(tree, node)?;
        let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return None };
        if strip_parens(tree, *callee) != Some(node) {
            return None;
        }
        if arguments.len() == 1 {
            if let Some(module) = strip_parens(tree, Some(arguments[0])) {
                if let Js::StringLiteral { value, .. } = tree.kind(module) {
                    if !self.specifier_loads_code(tree, value.as_deref()) {
                        return None;
                    }
                }
            }
        }
        Some(call)
    }

    /// `may_hold_what_the_host_passed`.
    pub fn may_hold_what_the_host_passed(&self, tree: &JsTree, name: NodeId) -> bool {
        match self.resolve(tree, name) {
            None => true,
            Some(binding) => {
                let b = self.b(binding);
                b.supplied_by_host && b.declarations.is_empty() && b.writes.is_empty()
            }
        }
    }

    /// `specifier_loads_code`.
    pub fn specifier_loads_code(&self, tree: &JsTree, specifier: Option<&str>) -> bool {
        let Some(specifier) = specifier else { return true };
        if node_require_runs_no_code(specifier) {
            return false;
        }
        !(self.trust_eval() && (specifier == "vm" || specifier == "node:vm"))
    }

    /// `_computed_read_aliases_a_global`.
    pub fn computed_read_aliases_a_global(&self, tree: &JsTree, member: NodeId) -> bool {
        if key_text(tree, member).is_some() || is_simple_assignment_target(tree, member) {
            return false;
        }
        let object = match tree.kind(member) {
            Js::MemberExpression { object, .. } => *object,
            _ => None,
        };
        object_leaves(tree, object, None).into_iter().any(|leaf| self.names_the_global_object(tree, Some(leaf)))
    }

    /// `_is_opaque_surface`.
    pub fn is_opaque_surface(&self, tree: &JsTree, node: NodeId) -> bool {
        if is_unread_source(tree, node) {
            return true;
        }
        match tree.kind(node) {
            Js::ImportExpression { .. } => true,
            Js::Identifier { .. } => self.reads_reflective_intrinsic(tree, node) && !self.surface_is_trusted(tree, node),
            Js::MemberExpression { .. } => {
                let surface = self.computed_read_aliases_a_global(tree, node)
                    || is_reflective_member(tree, node, &self.assumed_keys, self.trusted_surface_keys(tree));
                surface && !self.surface_is_trusted(tree, node)
            }
            Js::CallExpression { .. } => {
                !self.surface_is_trusted(tree, node) && is_string_timer(tree, node, &self.assumed_keys, false)
            }
            Js::VariableDeclarator { .. } | Js::AssignmentExpression { .. } => {
                self.destructures_a_reflective_intrinsic(tree, node) && !self.surface_is_trusted(tree, node)
            }
            _ => false,
        }
    }

    /// `_trusted_surface_keys`.
    pub fn trusted_surface_keys(&self, tree: &JsTree) -> &'static [&'static str] {
        if self.trust_eval() {
            TRUSTED_SURFACE_KEYS
        } else {
            &[]
        }
    }

    /// `_surface_is_trusted`.
    pub fn surface_is_trusted(&self, tree: &JsTree, node: NodeId) -> bool {
        if !self.trust_eval() {
            return false;
        }
        match tree.kind(node) {
            Js::CallExpression { .. } => true,
            Js::Identifier { name, .. } => {
                if name == "Function" {
                    return true;
                }
                name == "eval" && Self::is_the_callee_of_a_direct_eval_call(tree, node)
            }
            Js::MemberExpression { .. } => key_is(tree, node, TRUSTED_SURFACE_KEYS, &no_is_stricter()),
            Js::VariableDeclarator { id: pattern, .. } | Js::AssignmentExpression { left: pattern, .. } => {
                let Some(pattern) = *pattern else { return false };
                if !matches!(tree.kind(pattern), Js::ObjectPattern { .. }) {
                    return false;
                }
                let exposure = pattern_reflective_exposure(tree, pattern);
                !exposure.named.iter().any(|n| n == "eval") && !exposure.dynamic_key
            }
            _ => false,
        }
    }

    /// `_is_the_callee_of_a_direct_eval_call` (a static method).
    pub fn is_the_callee_of_a_direct_eval_call(tree: &JsTree, node: NodeId) -> bool {
        call_of(tree, node).is_some_and(|call| is_direct_eval_call(tree, call))
    }

    /// `_destructures_a_reflective_intrinsic`.
    pub fn destructures_a_reflective_intrinsic(&self, tree: &JsTree, node: NodeId) -> bool {
        let (pattern, source) = match tree.kind(node) {
            Js::VariableDeclarator { id, init } => (*id, *init),
            Js::AssignmentExpression { left, right, .. } => (*left, *right),
            _ => return false,
        };
        let Some(pattern) = pattern else { return false };
        if !matches!(tree.kind(pattern), Js::ObjectPattern { .. }) || !self.may_be_the_global_object(tree, source) {
            return false;
        }
        let exposure = pattern_reflective_exposure(tree, pattern);
        !exposure.named.is_empty() || exposure.dynamic_key
    }

    /// `opaque_reflection_sites`.
    pub fn opaque_reflection_sites(&self, tree: &JsTree) -> Vec<NodeId> {
        rp(ReadKind::Program, &OPAQUE_SURFACE_FACTS);
        noted_answer(&self.answers.opaque_surface_sites, |notes| self.find_opaque_reflection_sites(tree, notes))
    }

    /// `_find_opaque_reflection_sites`.
    pub fn find_opaque_reflection_sites(&self, tree: &JsTree, notes: &Notes<JsModel>) -> Vec<NodeId> {
        notes.borrow_mut().read_facts(OPAQUE_SURFACE_FACTS.iter().map(|f| Fact::Program(*f)));
        let facts = self.facts();
        let exempt: HashSet<NodeId> = facts
            .read_as_global_code
            .iter()
            .filter(|(_, name)| self.reads_a_wrapper_name_as_global_code(tree, name, notes))
            .map(|(site, _)| *site)
            .collect();
        facts.reflection_surfaces.iter().copied().filter(|site| !exempt.contains(site)).collect()
    }
}

/// Replays `conformance/core/scripts_djs_queries_b*.jsonl` (`temp/djs/gen/queries_b_vectors.py`):
/// the queries of this range over models built for many snippets, in the order the generator
/// asks them (the install question hands assumptions to `assumed_keys`, the memos fill as they
/// are asked).
#[cfg(test)]
mod tests;
