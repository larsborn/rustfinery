//! The struct `SemanticModel` of `refinery.lib.scripts.js.analysis.model` (line 5233), its
//! `__init__` and the small properties after it (to `scope_of`, line 5332). Every other method is
//! an `impl SemanticModel` block of its own part file (`queries_a.rs`, `queries_b.rs`,
//! `update.rs`); see `temp/djs/API.md`, section "analysis.model core", for the design.

use std::collections::HashMap;

use indexmap::IndexMap;

use super::binding::{Arena, BindingId, JsModel, ScopeId};
use super::facts::{ModelOptions, ProgramLayers, StoredAnswers};
use super::units::{Found, KeptParts, Units, UpdateState};
use crate::scripts::base::units::UnitTree;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::ModelChange;
use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment};
use crate::scripts::js::analysis::pieces::{Growth, Piece, ScriptState};
use crate::scripts::js::keys::KeyAssumptions;
use crate::scripts::js::model::Js;

/// `SemanticModel`: the resolved scope/binding/def-use model for one script.
///
/// The model does not hold its tree: every method takes `tree: &JsTree` (`&mut JsTree` where it
/// counts frames or notes a failure). Queries take `&self` and keep their memos in `answers`
/// (interior mutability); the build and the incremental update take `&mut self`. Scopes,
/// bindings and Annex B copies live in `arena` and are named by `ScopeId`, `BindingId`, `CopyId`.
///
/// The fields are the annotations of the reference without the leading underscore. The fields
/// the assembler sets after `__init__` (`root_scope`, `_units`, `_script`, `_growth`) are
/// `root_scope` (`ScopeId(0)` until then; the assembler makes the script scope first),
/// `Option`s for the other three (`_growth` is deleted again at the end of a build: `None`).
pub struct SemanticModel {
    pub root: NodeId,
    pub options: ModelOptions,
    pub assumed_keys: KeyAssumptions,
    /// The report of the update that made the model, shared with the readers standing at it
    /// (`Rc` identity is report identity; W3a).
    pub change: std::rc::Rc<ModelChange<JsModel>>,
    pub root_scope: ScopeId,
    /// The scopes, bindings and Annex B copies (an addition: the objects of the reference).
    pub arena: Arena,
    /// `_pieces`.
    pub pieces: IndexMap<NodeId, Piece>,
    /// `_units`.
    pub units: Option<UnitTree<Js>>,
    /// `_top_index`: `id(statement)` to its index among the statements of the script.
    pub top_index: HashMap<NodeId, usize>,
    /// `_script`.
    pub script: Option<ScriptState>,
    /// `_layers`.
    pub layers: ProgramLayers,
    /// `_answers`.
    pub answers: StoredAnswers,
    /// `_node_scope`.
    pub node_scope: HashMap<NodeId, ScopeId>,
    /// `_binding_of`: a declaring identifier to its binding.
    pub binding_of: HashMap<NodeId, BindingId>,
    /// `_misdirected`.
    pub misdirected: HashMap<NodeId, Option<BindingId>>,
    /// `_found`.
    pub found: HashMap<NodeId, Found>,
    /// `_leaving`: units filed under the end scope and the name of a lookup.
    pub leaving: Units<(Option<ScopeId>, String)>,
    /// `_filed`: for every unit, the `(end scope, name)` pairs it is filed under (the reference
    /// keeps them flattened into one tuple).
    pub filed: HashMap<NodeId, Vec<(Option<ScopeId>, String)>>,
    /// `_kept`.
    pub kept: KeptParts,
    /// `_update`.
    pub update: UpdateState,
    /// `_growth`.
    pub growth: Option<Growth>,
    /// `_recording_def_use`.
    pub recording_def_use: bool,
    /// `_built`.
    pub built: bool,
    /// What `_names_declared_now` answers as the model stands, for the readers
    /// `_text_matters` hands out, which call the bound method later: refreshed
    /// (`refresh_declared_now`) wherever one of them may be asked (an addition).
    pub declared_now: std::rc::Rc<std::cell::RefCell<crate::scripts::js::keys::Names>>,
}

impl SemanticModel {
    /// `SemanticModel.__init__`: a model that holds nothing yet; the assembler fills it.
    pub fn new(root: NodeId, options: ModelOptions) -> SemanticModel {
        let assumed_keys = KeyAssumptions::new(options.known_keys.clone());
        SemanticModel {
            root,
            options,
            assumed_keys,
            change: std::rc::Rc::new(ModelChange::default()),
            declared_now: Default::default(),
            root_scope: ScopeId(0),
            arena: Arena::default(),
            pieces: IndexMap::new(),
            units: None,
            top_index: HashMap::new(),
            script: None,
            layers: ProgramLayers::default(),
            answers: StoredAnswers::default(),
            node_scope: HashMap::new(),
            binding_of: HashMap::new(),
            misdirected: HashMap::new(),
            found: HashMap::new(),
            leaving: Units::new(),
            filed: HashMap::new(),
            kept: KeptParts::default(),
            update: UpdateState::default(),
            growth: None,
            recording_def_use: false,
            built: false,
        }
    }

    /// `environment`.
    pub fn environment(&self) -> &HostEnvironment {
        &self.options.environment
    }

    /// `pieces` (the property; the field is the map itself).
    pub fn pieces(&self) -> &IndexMap<NodeId, Piece> {
        &self.pieces
    }

    /// `trust_eval`.
    pub fn trust_eval(&self) -> bool {
        self.options.trust_eval
    }

    /// `file_kind`.
    pub fn file_kind(&self) -> FileKind {
        self.options.file_kind
    }

    /// `exports_read_outside`.
    pub fn exports_read_outside(&self) -> bool {
        self.options.exports_read_outside
    }

    /// `scope_of`: the innermost scope that lexically contains `node`, or `None`.
    pub fn scope_of(&self, node: NodeId) -> Option<ScopeId> {
        self.node_scope.get(&node).copied()
    }
}
