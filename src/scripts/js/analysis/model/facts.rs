//! `ModelOptions`, `GlobalInstalls`, `ProgramFacts`, `ProgramLayers` and `StoredAnswers` of
//! `refinery.lib.scripts.js.analysis.model` (lines 5038-5231).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use super::binding::{BindingId, CopyId, JsModel};
use super::free_b::{ShownCall, TextSites, Way};
use super::units::HolderKey;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::ProgramFact;
use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment};
use crate::scripts::js::analysis::reads::{NotedAnswers, Notes, ReadKind};
use crate::scripts::js::keys::{no_known_keys, ArgumentTexts, KnownKeys, Names};

/// `ModelOptions`: what a semantic model is built under besides its tree. A model cache keeps
/// one model per value; `known_keys` compares by identity in the reference (its owner decides
/// how `KnownKeys` compares here).
#[derive(Clone, Debug)]
pub struct ModelOptions {
    pub environment: HostEnvironment,
    pub trust_eval: bool,
    pub file_kind: FileKind,
    pub exports_read_outside: bool,
    pub entrypoints: Vec<String>,
    pub known_keys: Rc<KnownKeys>,
}

impl Default for ModelOptions {
    fn default() -> Self {
        ModelOptions {
            environment: HostEnvironment::Universal,
            trust_eval: false,
            file_kind: FileKind::Script,
            exports_read_outside: true,
            entrypoints: Vec::new(),
            known_keys: no_known_keys(),
        }
    }
}

/// `GlobalInstalls`: whether a program installs nothing (`pristine`), and the names it installs
/// under, `None` where they cannot be bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalInstalls {
    pub pristine: bool,
    pub keys: Option<Names>,
}

/// `ANY_INSTALL`.
pub const ANY_INSTALL: GlobalInstalls = GlobalInstalls { pristine: false, keys: None };

/// `ProgramFacts`: the facts of the program combined from what the units give, the lists in
/// source order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramFacts {
    pub reflection_surfaces: Vec<NodeId>,
    pub read_as_global_code: Vec<(NodeId, String)>,
    pub with_statement: bool,
    pub import_declaration: bool,
    pub imports_code: bool,
    pub opaque_global_writes: Vec<NodeId>,
    pub dispatch_surface: bool,
    pub spells_caller: bool,
    pub constructors_escape: bool,
    pub constructs_unseen: bool,
    pub code_loads: Vec<NodeId>,
    pub declares_only_functions: bool,
    pub trusted_roots_written: bool,
    pub installs: GlobalInstalls,
    pub global_keys_read: HashSet<String>,
}

/// `ProgramLayers`: the facts of a model that read the whole program. Python replaces the frozen
/// record (`dataclasses.replace`); here it is `Clone` and replaced with a struct update.
#[derive(Clone, Debug, Default)]
pub struct ProgramLayers {
    pub annex_b_copies: Vec<CopyId>,
    pub global_object_holders: HashSet<BindingId>,
    pub global_object_wide_holders: HashSet<HolderKey>,
    pub observed_hand_over: bool,
    pub deleted_host_globals: HashSet<String>,
    pub direct_eval_sites: IndexMap<NodeId, Vec<NodeId>>,
    pub unread_source_sites: IndexMap<NodeId, Vec<NodeId>>,
    pub module_may_be_reentered: bool,
    pub trusted_text_sites: TextSites,
    pub facts: Option<ProgramFacts>,
}

/// `_FOLLOWED`.
pub const FOLLOWED: [ReadKind; 3] = [ReadKind::Values, ReadKind::Resolution, ReadKind::References];

/// `_OPAQUE_SURFACE_FACTS`.
pub const OPAQUE_SURFACE_FACTS: [ProgramFact; 2] = [ProgramFact::ReflectionSurfaces, ProgramFact::ReadAsGlobalCode];

/// `StoredAnswers`: every answer `SemanticModel` keeps for a question once it was asked. The
/// queries of the model take `&self`, so every field is behind its own `RefCell`: borrow it for a
/// lookup or an insert only, never across a call that may ask the model again. For a
/// `NotedAnswers` (whose `answer` takes `&mut self` and runs the computation inside) that means:
/// where the computation may ask the same record again, use `kept` / compute under
/// `reads::noting` / `keep` instead of `answer`. A field
/// at `None`, or a key missing from a map, is a question not asked yet. The model replaces the
/// whole record (`&mut self`) where the reference does.
#[derive(Default)]
pub struct StoredAnswers {
    pub opaque_surface_sites: RefCell<NotedAnswers<(), Vec<NodeId>, JsModel>>,
    pub opaque_global_write_sites: RefCell<Option<Vec<NodeId>>>,
    pub reached_unnamed: RefCell<HashMap<NodeId, bool>>,
    pub module_exports_unread: RefCell<NotedAnswers<(), bool, JsModel>>,
    pub code_load_sites: RefCell<Option<Vec<NodeId>>>,
    pub dynamic_rebind_sites: RefCell<HashMap<BindingId, Option<Vec<NodeId>>>>,
    pub code_around_references: RefCell<HashMap<BindingId, Notes<JsModel>>>,
    pub code_around_reads: RefCell<HashMap<BindingId, Notes<JsModel>>>,
    pub code_around_dynamic_references: RefCell<HashMap<BindingId, Option<Notes<JsModel>>>>,
    pub names_read: RefCell<Option<HashSet<String>>>,
    pub names_dynamic_scopes_create: RefCell<Option<HashSet<String>>>,
    pub values_through_calls: RefCell<HashMap<BindingId, (Vec<NodeId>, bool)>>,
    pub shown_calls: RefCell<NotedAnswers<(NodeId, bool), (Vec<ShownCall>, bool), JsModel>>,
    pub table_ways: RefCell<HashMap<NodeId, Option<Way>>>,
    pub direct_eval_sites: RefCell<HashMap<NodeId, Vec<NodeId>>>,
    pub unread_source_sites: RefCell<HashMap<NodeId, Vec<NodeId>>>,
    pub timers_held: RefCell<HashMap<BindingId, Names>>,
    pub texts_held: RefCell<HashMap<BindingId, ArgumentTexts>>,
}
