//! A port of `refinery.lib.scripts.js.analysis.assembly`: the assembly of a JavaScript semantic
//! model from the pieces of the units of its program (`pieces`) and the facts that read the whole
//! program. [`build_semantic_model`] is the one way a model is built.
//!
//! Port notes:
//! - The model holds no tree; the build takes `tree: &mut JsTree`. An exception of the reference
//!   is noted with `tree.fail_with`; the caller reads `tree.failed()` and drops the model then.
//! - `UnitUpdate` holds no unit tree here; the model's `units` is the tree the update describes.
//! - `dump_semantic_model` / `semantic_models_agree` (the reflective dump the reuse check of a
//!   model cache compares, `ModelCacheBase.check_reuse`, a debugging switch) are not ported.

use std::collections::{BTreeSet, HashMap};

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::units::{reached_units, UnitTree, UnitUpdate};
use crate::error::Result;
use crate::scripts::base::modelcache::ChangeSet;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{ModelChange, ProgramFact, ReportChain};
use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment};
use crate::scripts::js::analysis::model::{Arena, JsModel, ModelOptions, ProgramLayers, SemanticModel, StoredAnswers};
use crate::scripts::js::analysis::pieces::{copied, Growth, PieceWalk, ScriptState, Walked};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::model::JsTree;

/// `ModelAssembler`: builds the semantic model of the script at `root` under `options`.
pub struct ModelAssembler {
    pub root: NodeId,
    pub options: ModelOptions,
}

impl ModelAssembler {
    pub fn new(root: NodeId, options: ModelOptions) -> ModelAssembler {
        ModelAssembler { root, options }
    }

    /// `build`: the model of the script, built from scratch.
    pub fn build(&self, tree: &mut JsTree) -> SemanticModel {
        let mut model = SemanticModel::new(self.root, self.options.clone());
        let units = UnitTree::of(tree, self.root, MODEL_UNITS);
        let new: Vec<NodeId> = units.units().into_iter().skip(1).collect();
        model.units = Some(units);
        model.script = Some(ScriptState::default());
        let update = UnitUpdate { reached: Vec::new(), new, dropped: Vec::new(), relisted: Vec::new(), reheld: Vec::new() };
        self.assemble(tree, &mut model, &update, None);
        model
    }

    /// `assemble`: make `model` the model of the script whose units are those of `update`, from
    /// the pieces it holds; answers what changed. On a failure (noted on the tree) the report is
    /// empty and the model is not to be used.
    pub fn assemble(&self, tree: &mut JsTree, model: &mut SemanticModel, update: &UnitUpdate, since: Option<u64>) -> ModelChange<JsModel> {
        let layers = std::mem::take(&mut model.layers);
        model.built = false;
        model.answers = StoredAnswers::default();
        model.layers = ProgramLayers::default();
        let root = self.root;
        if model.pieces.is_empty() || update.relisted.iter().any(|(u, _)| *u == root) {
            let units = model.units.as_ref().expect("the model holds its units");
            model.top_index = units.nested_in(root).iter().enumerate().map(|(index, s)| (*s, index)).collect::<HashMap<_, _>>();
        }
        let growth = Growth::new();
        let mut renew: IndexSet<NodeId> = update.reached.iter().copied().collect();
        renew.extend(update.new.iter().copied());
        let state = model.script.take().unwrap_or_default();
        let walked = {
            let mut walk = PieceWalk::new(tree, model, growth, renew, state);
            let result = (|| {
                let (tops, removed) = walk.top_statements(tree, update)?;
                let scope = walk.script_scope(tree, update, &tops, &removed)?;
                walk.model.root_scope = scope;
                walk.walk(tree, update, scope, &tops)
            })();
            let (growth, state) = walk.finish();
            model.script = Some(state);
            match result {
                Ok(walked) => (walked, growth),
                Err(error) => {
                    tree.fail_with(error);
                    return ModelChange::default();
                }
            }
        };
        let (Walked { built, gone, moved }, growth) = walked;
        if !gone.is_empty() {
            model.refresh_declared_now();
        }
        for piece in gone.values() {
            model.assumed_keys.forget(tree, piece.walk_nodes(), Some(root));
        }
        model.layers.annex_b_copies = growth.copies.clone();
        let changes = growth.scope_changes(&model.arena);
        let absent = growth.absence_changes(&model.arena);
        model.look_up_references(tree, update, &built, &gone, moved, changes, absent, since);
        model.growth = Some(growth);
        if tree.failed() {
            return ModelChange::default();
        }
        model.publish(tree, 0);
        if tree.failed() {
            return ModelChange::default();
        }
        model.build_def_use(tree);
        if tree.failed() {
            return ModelChange::default();
        }
        let settled = model.settle_update(tree);
        if tree.failed() {
            return ModelChange::default();
        }
        model.layers.deleted_host_globals = model.kept.deleted.clone();
        let growth = model.growth.take().expect("the growth of the build");
        model.drop_stored_answers();
        model.built = true;
        {
            let model = &*model;
            model.refresh_declared_now();
            model.assumed_keys.look_at_what_waits(
                tree,
                root,
                &mut |tree, argument| model.texts_an_argument_may_give(tree, argument),
                &mut |tree, callee| model.timers_a_callee_may_be(tree, callee),
            );
        }
        let built_units: Vec<NodeId> = built.keys().copied().collect();
        let mut facts = facts_changed(&model.arena, &layers, &model.layers);
        facts.extend(settled.refiled.iter().copied());
        ModelChange {
            rebuilt_units: built_units.iter().copied().filter(|u| gone.contains_key(u)).collect(),
            new_units: built_units.iter().copied().filter(|u| !gone.contains_key(u)).collect(),
            dropped_units: update.dropped.iter().copied().collect(),
            relooked_units: settled.relooked.iter().copied().collect(),
            relisted_units: update.relisted.iter().map(|(u, _)| *u).collect(),
            reheld_units: update.reheld.iter().copied().filter(|u| !built.contains_key(u)).collect(),
            published_bindings: growth.bindings_published(&model.arena),
            new_bindings: growth.bindings_made(),
            dropped_bindings: growth.bindings_dropped().iter().copied().collect(),
            moved_units: settled.moved.iter().map(|(b, units)| (*b, units.iter().copied().collect())).collect(),
            rejudged_bindings: settled.rejudged.iter().copied().collect(),
            renamed_scopes: growth.scopes_renamed(&model.arena),
            facts,
            ..ModelChange::default()
        }
    }
}

/// One fact of the program as `_program_facts` compares it.
#[derive(PartialEq, Debug)]
enum FactValue<'a> {
    Copies(Vec<crate::scripts::js::analysis::pieces::CopiedState>),
    Bindings(&'a std::collections::HashSet<crate::scripts::js::analysis::model::BindingId>),
    Holders(&'a std::collections::HashSet<crate::scripts::js::analysis::model::HolderKey>),
    Flag(bool),
    Names(&'a std::collections::HashSet<String>),
    Texts(&'a crate::scripts::js::analysis::model::TextSites),
    Nodes(&'a Vec<NodeId>),
    Spelled(&'a Vec<(NodeId, String)>),
    Installs(&'a crate::scripts::js::analysis::model::GlobalInstalls),
}

/// `_program_facts`: every fact the layers hold but those filed in place (`_FILED_IN_PLACE`:
/// the direct `eval` sites and the unread source sites), with its value.
fn program_facts<'a>(arena: &Arena, layers: &'a ProgramLayers) -> IndexMap<ProgramFact, FactValue<'a>> {
    let mut values = IndexMap::new();
    values.insert(ProgramFact::AnnexBCopies, FactValue::Copies(copied(arena, &layers.annex_b_copies)));
    values.insert(ProgramFact::GlobalObjectHolders, FactValue::Bindings(&layers.global_object_holders));
    values.insert(ProgramFact::GlobalObjectWideHolders, FactValue::Holders(&layers.global_object_wide_holders));
    values.insert(ProgramFact::ObservedHandOver, FactValue::Flag(layers.observed_hand_over));
    values.insert(ProgramFact::DeletedHostGlobals, FactValue::Names(&layers.deleted_host_globals));
    values.insert(ProgramFact::ModuleMayBeReentered, FactValue::Flag(layers.module_may_be_reentered));
    values.insert(ProgramFact::TrustedTextSites, FactValue::Texts(&layers.trusted_text_sites));
    if let Some(facts) = &layers.facts {
        values.insert(ProgramFact::ReflectionSurfaces, FactValue::Nodes(&facts.reflection_surfaces));
        values.insert(ProgramFact::ReadAsGlobalCode, FactValue::Spelled(&facts.read_as_global_code));
        values.insert(ProgramFact::WithStatement, FactValue::Flag(facts.with_statement));
        values.insert(ProgramFact::ImportDeclaration, FactValue::Flag(facts.import_declaration));
        values.insert(ProgramFact::ImportsCode, FactValue::Flag(facts.imports_code));
        values.insert(ProgramFact::OpaqueGlobalWrites, FactValue::Nodes(&facts.opaque_global_writes));
        values.insert(ProgramFact::DispatchSurface, FactValue::Flag(facts.dispatch_surface));
        values.insert(ProgramFact::SpellsCaller, FactValue::Flag(facts.spells_caller));
        values.insert(ProgramFact::ConstructorsEscape, FactValue::Flag(facts.constructors_escape));
        values.insert(ProgramFact::ConstructsUnseen, FactValue::Flag(facts.constructs_unseen));
        values.insert(ProgramFact::CodeLoads, FactValue::Nodes(&facts.code_loads));
        values.insert(ProgramFact::DeclaresOnlyFunctions, FactValue::Flag(facts.declares_only_functions));
        values.insert(ProgramFact::TrustedRootsWritten, FactValue::Flag(facts.trusted_roots_written));
        values.insert(ProgramFact::Installs, FactValue::Installs(&facts.installs));
        values.insert(ProgramFact::GlobalKeysRead, FactValue::Names(&facts.global_keys_read));
    }
    values
}

/// `_facts_changed`: the facts, but those filed in place, whose values the layers `before` and
/// `after` hold differ in, or that one of them holds and the other does not.
fn facts_changed(arena: &Arena, before: &ProgramLayers, after: &ProgramLayers) -> BTreeSet<ProgramFact> {
    let old = program_facts(arena, before);
    let new = program_facts(arena, after);
    let mut changed = BTreeSet::new();
    for fact in old.keys().chain(new.keys()) {
        match (old.get(fact), new.get(fact)) {
            (Some(a), Some(b)) if a == b => {}
            _ => {
                changed.insert(*fact);
            }
        }
    }
    changed
}

/// `build_semantic_model`: the semantic model of a parsed script. A failure of the build is
/// noted on the tree (check `tree.failed()`).
pub fn build_semantic_model(
    tree: &mut JsTree,
    root: NodeId,
    environment: HostEnvironment,
    trust_eval: bool,
    file_kind: FileKind,
    exports_read_outside: bool,
    entrypoints: &[String],
) -> SemanticModel {
    let options = ModelOptions {
        environment,
        trust_eval,
        file_kind,
        exports_read_outside,
        entrypoints: entrypoints.to_vec(),
        ..ModelOptions::default()
    };
    ModelAssembler::new(root, options).build(tree)
}

/// `build_semantic_model(root)` with every default of the reference.
pub fn build_default(tree: &mut JsTree, root: NodeId) -> SemanticModel {
    ModelAssembler::new(root, ModelOptions::default()).build(tree)
}

/// `update_semantic_model`: the model of the tree as it stands, made from `model`, the one built
/// at the epoch `changes.since`, which is updated in place (`update_model_in_place`). A failure
/// of the update is noted on the tree.
pub fn update_semantic_model<C>(
    tree: &mut JsTree,
    model: std::rc::Rc<std::cell::RefCell<SemanticModel>>,
    changes: ChangeSet<'_, C>,
) -> Result<std::rc::Rc<std::cell::RefCell<SemanticModel>>> {
    update_model_in_place(tree, &mut model.borrow_mut(), changes.since);
    Ok(model)
}

/// The body of `update_semantic_model` on a model held directly.
pub fn update_model_in_place(tree: &mut JsTree, model: &mut SemanticModel, since: u64) {
    let update = {
        let units = model.units.as_mut().expect("the model holds its units");
        reached_units(tree, units, since)
    };
    let assembler = ModelAssembler::new(model.root, model.options.clone());
    let report = std::rc::Rc::new(assembler.assemble(tree, model, &update, Some(since)));
    model.change.set_later(Some(report.clone()));
    model.change = report;
}

/// `_Dumper`, reduced to what two models of one tree are compared by in this port: the scopes in a
/// pre-order walk of the scope tree with their bindings, and the maps the build files nodes in,
/// in which a scope is named by its position in that walk and a binding by its scope and name
/// (node ids are shared, the models stand over one tree).
struct Dumper<'m> {
    model: &'m SemanticModel,
    scopes: HashMap<crate::scripts::js::analysis::model::ScopeId, usize>,
    order: Vec<crate::scripts::js::analysis::model::ScopeId>,
}

impl<'m> Dumper<'m> {
    fn new(model: &'m SemanticModel) -> Dumper<'m> {
        let mut scopes = HashMap::new();
        let mut order = Vec::new();
        let mut pending = vec![model.root_scope];
        while let Some(scope) = pending.pop() {
            scopes.insert(scope, order.len());
            order.push(scope);
            pending.extend(model.arena[scope].children.iter().rev().copied());
        }
        Dumper { model, scopes, order }
    }

    fn scope(&self, scope: Option<crate::scripts::js::analysis::model::ScopeId>) -> String {
        match scope {
            None => "None".into(),
            Some(s) => match self.scopes.get(&s) {
                Some(index) => format!("S{index}"),
                None => format!("?S{}", self.model.arena[s].kind.value()),
            },
        }
    }

    fn binding(&self, binding: Option<crate::scripts::js::analysis::model::BindingId>) -> String {
        match binding {
            None => "None".into(),
            Some(b) => format!("B({},{:?})", self.scope(Some(self.model.arena[b].scope)), self.model.arena[b].name),
        }
    }

    fn copies(&self, copies: &[crate::scripts::js::analysis::model::CopyId]) -> String {
        let arena = &self.model.arena;
        let items: Vec<String> = copies
            .iter()
            .map(|c| {
                let copy = &arena[*c];
                format!("({:?},{},{},{})", copy.declaration, self.binding(Some(copy.block)), self.binding(Some(copy.var)), copy.conditional)
            })
            .collect();
        items.join(",")
    }

    fn lines(&self) -> Vec<String> {
        let model = self.model;
        let arena = &model.arena;
        let mut lines = Vec::new();
        for (index, scope) in self.order.iter().enumerate() {
            let s = &arena[*scope];
            lines.push(format!("S{index} {:?} {:?} {} {} {}", s.kind, s.node, self.scope(s.parent), s.is_dynamic, self.scope(s.function_body)));
            for (name, b) in &s.bindings {
                let b = &arena[*b];
                let mut stored: Vec<NodeId> = b.stored_elsewhere.iter().copied().collect();
                stored.sort();
                lines.push(format!(
                    "  {name:?} {:?} {:?} {:?} {:?} {:?} {:?} {} {} {} {} {} [{}] [{}] {} {} {:?}",
                    b.kind,
                    b.declarations,
                    b.reads,
                    b.writes,
                    b.dynamic_refs,
                    b.indefinite_writes,
                    b.captured,
                    b.written_at_entry,
                    b.reachable_through_a_handed_object,
                    b.referenced_through_an_alias,
                    b.exported,
                    self.copies(&b.copies_made),
                    self.copies(&b.copies_received),
                    b.supplied_by_host,
                    b.may_be_absent,
                    stored,
                ));
            }
        }
        let mut sorted = |items: Vec<String>| {
            let mut items = items;
            items.sort();
            lines.extend(items);
        };
        sorted(model.node_scope.iter().map(|(n, s)| format!("scope {n:?} {}", self.scope(Some(*s)))).collect());
        sorted(model.binding_of.iter().map(|(n, b)| format!("binding_of {n:?} {}", self.binding(Some(*b)))).collect());
        sorted(model.misdirected.iter().map(|(n, b)| format!("misdirected {n:?} {}", self.binding(*b))).collect());
        sorted(
            model
                .found
                .iter()
                .map(|(n, f)| match f {
                    crate::scripts::js::analysis::model::Found::Binding(b) => format!("found {n:?} {}", self.binding(Some(*b))),
                    crate::scripts::js::analysis::model::Found::Unresolved(u) => format!("found {n:?} {u:?}"),
                })
                .collect(),
        );
        sorted(
            model
                .pieces
                .iter()
                .map(|(unit, p)| {
                    let scopes: Vec<String> = p.scopes.iter().map(|s| self.scope(Some(*s))).collect();
                    let declarations: Vec<String> = p.declarations.iter().map(|(b, n)| format!("{}:{n:?}", self.binding(Some(*b)))).collect();
                    let misdirected: Vec<String> = p.misdirected.iter().map(|(b, n)| format!("{}:{n:?}", self.binding(Some(*b)))).collect();
                    format!(
                        "piece {unit:?} {} {scopes:?} {:?} {:?} {:?} {:?} {:?} {declarations:?} {misdirected:?} {} {}",
                        self.scope(Some(p.standing)),
                        p.walk,
                        p.members,
                        p.holder_stores,
                        p.global_holder_stores,
                        p.deletes,
                        p.strict,
                        p.ends_the_prologue
                    )
                })
                .collect(),
        );
        let layers = &model.layers;
        lines.push(format!("annex_b_copies [{}]", self.copies(&layers.annex_b_copies)));
        let mut holders: Vec<String> = layers.global_object_holders.iter().map(|b| self.binding(Some(*b))).collect();
        holders.sort();
        lines.push(format!("global_object_holders {holders:?}"));
        let mut deleted: Vec<&String> = layers.deleted_host_globals.iter().collect();
        deleted.sort();
        lines.push(format!(
            "layers {} {} {deleted:?} {:?} {:?} {}",
            layers.observed_hand_over,
            layers.module_may_be_reentered,
            layers.direct_eval_sites,
            layers.unread_source_sites,
            layers.facts.is_some()
        ));
        lines.push(format!("built {} {}", model.recording_def_use, model.built));
        lines
    }
}

/// `semantic_models_agree`: whether `kept`, a model updated in place, holds what `fresh`, one
/// built from scratch over the same tree, holds. Port note: the comparison covers the scopes and
/// bindings, the maps the build files nodes in, the pieces and the layers (`Dumper`), and the key
/// assumptions; the private parts the model keeps across updates (`_kept`) are not dumped.
pub fn semantic_models_agree(kept: &SemanticModel, fresh: &SemanticModel) -> bool {
    Dumper::new(kept).lines() == Dumper::new(fresh).lines()
        && kept.assumed_keys.covers(&fresh.assumed_keys)
        && kept.kept.facts.install_assumptions_held(&kept.assumed_keys)
}
