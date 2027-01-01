//! A port of `refinery.lib.scripts.js.analysis.judgments`: the judgments the effect model of a
//! JavaScript program makes without the summaries of its runs (`EffectJudgments`), and the
//! records of the run a cache serves (`RunRecords`).
//!
//! Sharing: `EffectJudgments` holds the semantic model as `Rc<RefCell<SemanticModel>>` (queries
//! borrow it immutably for the length of one call; the model must not be borrowed mutably while a
//! judgment runs), the write scan as `Rc<IntrinsicWrites>`, the run records as `Rc<RunRecords>`
//! and the ordering model as `Rc<DominanceModel>` (built lazily where none is handed in). Every
//! query takes the tree; queries that count frames of the reference or may build the conversion
//! scan take `&mut JsTree`. The answers kept for the judgments' lifetime are `NotedAnswers` behind
//! `RefCell`s and are asked through [`answer_in`], which never holds the borrow across the
//! computation (several of them are re-entered while they compute).
//!
//! Python `type` arguments (`trusted_prototype(list)`) are the type *names* the reference keys
//! `PROTOTYPE_OWNERS` with (`"list"`, `"str"`, `"float"`, `"bool"`, `"dict"`, `"RegExpObject"`,
//! `"JsFunctionExpression"`, ...).

use std::cell::{OnceCell, Ref, RefCell};
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::rc::Rc;

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{EffectFact, Fact, RunFact};
use crate::scripts::js::analysis::conversions::{
    call_arguments, call_callee, ConversionInstalls, ConversionSettlement, CONVERSIONS, CONVERSION_KEYS, NAMES,
};
use crate::scripts::js::analysis::dominance::{build_dominance, DominanceModel};
use crate::scripts::js::analysis::environment::GLOBAL_OBJECT_ALIASES;
use crate::scripts::js::analysis::evaluation::{owns_a_run, walk_run};
use crate::scripts::js::analysis::foreign::may_run_code_it_does_not_hold;
use crate::scripts::js::analysis::intrinsics::{
    prototype_owner, unambiguous_callee, unambiguous_function, IntrinsicWrites, UnfollowedWriteRefusals, INHERITED_CHAIN_ROOTS,
    SPECIES_KEYS,
};
use crate::scripts::js::analysis::model::binding::{noted, noted_node};
use crate::scripts::js::analysis::model::{
    arguments_reads_only_elements, container_reference_role, element_positions, enclosing_member_access, enclosing_operator,
    is_invocation_target, is_member_write_target, is_plain_store_target, own_arguments_binding, tested_form_test, BindingId,
    BindingKind, ContainerRole, GlobalInstalls, JsModel, SemanticModel,
};
use crate::scripts::js::analysis::reach::KeptReadTest;
use crate::scripts::js::analysis::reads::{self, apart, new_notes, noting, read_path, read_path_answered, NotedAnswers, Notes, ReadKind, Subject};
use crate::scripts::js::analysis::records::ReferenceTest;
use crate::scripts::js::builtins::{PURE_GLOBAL_FUNCTIONS, PURE_INTRINSIC_METHODS, PURE_INTRINSIC_ROOTS};
use crate::scripts::js::keys::{installers_read, key_is, key_may_be, key_text, no_is_stricter, KeyAssumptions, KeyReveals, NameSet, Names};
use crate::scripts::js::model::{object_member_access_runs_accessor, strip_parens, value_is_discarded, Js, JsTree, PropertyKind, RECEIVER_INSTALL_METHODS};
use crate::scripts::js::values::{BuiltinFunction, RegExpObject};

/// The value type name of a Python `type` argument.
pub type ValueType = &'static str;

/// `_REGEXP_TEXT_KEYS`.
pub const REGEXP_TEXT_KEYS: &[&str] = &[
    "toString",
    "valueOf",
    "__proto__",
    "source",
    "flags",
    "hasIndices",
    "global",
    "ignoreCase",
    "multiline",
    "dotAll",
    "unicode",
    "unicodeSets",
    "sticky",
];

/// `_FRESH_ARRAY_RESULT_METHODS`.
pub const FRESH_ARRAY_RESULT_METHODS: &[&str] = &["slice", "concat", "map", "filter", "flat", "flatMap"];

/// `_ARRAY_READING_METHODS`.
pub const ARRAY_READING_METHODS: &[&str] = &["at", "includes", "indexOf", "join", "lastIndexOf", "slice"];

/// `_PURE_CONSTRUCTOR_ROOTS`.
pub const PURE_CONSTRUCTOR_ROOTS: &[&str] = &["Array"];

/// `_SPEC_GLOBAL_INTRINSICS`.
pub const SPEC_GLOBAL_INTRINSICS: &[&str] = &[
    "Object",
    "Boolean",
    "Symbol",
    "BigInt",
    "Number",
    "Math",
    "Date",
    "String",
    "RegExp",
    "Array",
    "JSON",
    "Promise",
    "Reflect",
    "Proxy",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "ArrayBuffer",
    "SharedArrayBuffer",
    "DataView",
    "Int8Array",
    "Uint8Array",
    "Uint8ClampedArray",
    "Int16Array",
    "Uint16Array",
    "Int32Array",
    "Uint32Array",
    "Float32Array",
    "Float64Array",
    "BigInt64Array",
    "BigUint64Array",
    "Error",
    "EvalError",
    "RangeError",
    "ReferenceError",
    "SyntaxError",
    "TypeError",
    "URIError",
];

/// `_HOST_GLOBAL_INTRINSICS`.
pub const HOST_GLOBAL_INTRINSICS: &[&str] = &["TextDecoder", "TextEncoder", "Buffer"];

/// `_GLOBAL_DATA_PROPERTIES` (`_SPEC_GLOBAL_INTRINSICS | _HOST_GLOBAL_INTRINSICS`).
pub fn is_global_data_property(name: &str) -> bool {
    SPEC_GLOBAL_INTRINSICS.contains(&name) || HOST_GLOBAL_INTRINSICS.contains(&name)
}

struct GlobalDataProperties;

impl NameSet for GlobalDataProperties {
    fn has(&self, name: &str) -> bool {
        is_global_data_property(name)
    }

    fn to_names(&self) -> Names {
        SPEC_GLOBAL_INTRINSICS.iter().chain(HOST_GLOBAL_INTRINSICS).map(|s| s.to_string()).collect()
    }
}

/// `_POISON_PILL_PROPERTIES`.
pub const POISON_PILL_PROPERTIES: &[&str] = &["caller", "arguments", "__proto__"];

const EXPORTS: &[&str] = &["exports"];

/// `_PURE_METHODS_OF[root]`: the methods of `PURE_INTRINSIC_METHODS` held by `root` (empty for a
/// name that is no root).
pub fn pure_methods_of(root: &str) -> Vec<&'static str> {
    if !PURE_INTRINSIC_ROOTS.contains(root) {
        return Vec::new();
    }
    let mut methods: Vec<&'static str> = PURE_INTRINSIC_METHODS
        .iter()
        .filter_map(|name| {
            let (head, tail) = name.split_once('.').unwrap_or((name, ""));
            (head == root).then_some(tail)
        })
        .collect();
    methods.sort();
    methods.dedup();
    methods
}

/// `_is_poison_pill_property`.
pub fn is_poison_pill_property(tree: &JsTree, member: NodeId, assumptions: &KeyAssumptions) -> bool {
    key_is(tree, member, POISON_PILL_PROPERTIES, assumptions)
}

/// `_FUNCTION_KEYS_READ_IN_PLACE`.
pub const FUNCTION_KEYS_READ_IN_PLACE: &[&str] = &["call", "apply", "toString", "name", "length"];

/// `_FUNCTION_FOLLOW_LIMIT`.
pub const FUNCTION_FOLLOW_LIMIT: usize = 4;

const UNARY_OPERATORS_READING_A_FUNCTION: &[&str] = &["typeof", "!", "void", "+", "-", "~"];

/// `FunctionUse`, ordered from least to most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FunctionUse {
    InPlace = 0,
    Touched = 1,
    Conversion = 2,
}

impl FunctionUse {
    pub fn value(self) -> i64 {
        self as i64
    }

    pub fn name(self) -> &'static str {
        match self {
            FunctionUse::InPlace => "IN_PLACE",
            FunctionUse::Touched => "TOUCHED",
            FunctionUse::Conversion => "CONVERSION",
        }
    }
}

/// `_INTRINSIC_CHAIN_ROOTS`.
pub static INTRINSIC_CHAIN_ROOTS: std::sync::LazyLock<Names> = std::sync::LazyLock::new(|| ["Object", "Function"].iter().map(|s| s.to_string()).collect());

/// `_LITERAL_RECEIVER_TYPES.get(type(node))`.
pub fn literal_receiver_type(kind: &Js) -> Option<ValueType> {
    match kind {
        Js::ArrayExpression { .. } => Some("list"),
        Js::StringLiteral { .. } => Some("str"),
        Js::NumericLiteral { .. } => Some("float"),
        Js::BooleanLiteral { .. } => Some("bool"),
        Js::ObjectExpression { .. } => Some("dict"),
        _ => None,
    }
}

/// `_LITERAL_READ_TYPES.get(type(node))`.
pub fn literal_read_type(kind: &Js) -> Option<ValueType> {
    match kind {
        Js::FunctionExpression { .. } => Some("JsFunctionExpression"),
        Js::ArrowFunctionExpression { .. } => Some("JsArrowFunctionExpression"),
        _ => literal_receiver_type(kind),
    }
}

/// The type name of a function node (`type(value).__name__`).
pub fn function_type_name(kind: &Js) -> Option<ValueType> {
    match kind {
        Js::FunctionDeclaration { .. } => Some("JsFunctionDeclaration"),
        Js::FunctionExpression { .. } => Some("JsFunctionExpression"),
        Js::ArrowFunctionExpression { .. } => Some("JsArrowFunctionExpression"),
        _ => None,
    }
}

/// The pristine intrinsic value an expression denotes (`str | _GlobalObject`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Intrinsic {
    /// `GLOBAL_OBJECT`.
    GlobalObject,
    /// An intrinsic root name.
    Named(String),
}

impl Intrinsic {
    /// The name, where this is a named root (`isinstance(x, str)`).
    pub fn name(&self) -> Option<&str> {
        match self {
            Intrinsic::Named(name) => Some(name),
            Intrinsic::GlobalObject => None,
        }
    }
}

/// What `_resolve_callee` answers: the `_PURE` sentinel or a function node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedCallee {
    Pure,
    Function(NodeId),
}

/// `_literal_number`.
pub fn literal_number(tree: &JsTree, node: NodeId) -> Option<f64> {
    match tree.kind(node) {
        Js::NumericLiteral { value, .. } => Some(*value),
        Js::UnaryExpression { operator, operand, .. } if operator == "-" || operator == "+" => match operand.map(|o| tree.kind(o)) {
            Some(Js::NumericLiteral { value, .. }) => Some(if operator == "-" { -*value } else { *value }),
            _ => None,
        },
        _ => None,
    }
}

/// `_array_construct_is_pure`.
pub fn array_construct_is_pure(tree: &JsTree, arguments: &[NodeId]) -> bool {
    if arguments.iter().any(|a| matches!(tree.kind(*a), Js::SpreadElement { .. })) {
        return false;
    }
    if arguments.len() != 1 {
        return true;
    }
    let arg = arguments[0];
    if let Some(number) = literal_number(tree, arg) {
        return number >= 0.0 && number < 4294967296.0 && number == number.trunc();
    }
    matches!(
        tree.kind(arg),
        Js::StringLiteral { .. }
            | Js::BooleanLiteral { .. }
            | Js::NullLiteral { .. }
            | Js::ArrayExpression { .. }
            | Js::ObjectExpression { .. }
            | Js::FunctionExpression { .. }
            | Js::ArrowFunctionExpression { .. }
    )
}

/// `container_literal_access_is_plain`.
pub fn container_literal_access_is_plain(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(node) = strip_parens(tree, node) else { return false };
    match tree.kind(node) {
        Js::ObjectExpression { .. } => !object_member_access_runs_accessor(tree, node),
        Js::ArrayExpression { .. } | Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => true,
        _ => false,
    }
}

/// `_method_call_is_inert`.
pub fn method_call_is_inert(tree: &JsTree, reference: NodeId, methods: Option<&Names>) -> bool {
    let Some(methods) = methods else { return false };
    let Some(member) = enclosing_member_access(tree, reference) else { return false };
    if !is_invocation_target(tree, member) {
        return true;
    }
    key_is(tree, member, methods, &no_is_stricter())
}

/// `_method_call_reads_an_array`.
pub fn method_call_reads_an_array(tree: &JsTree, reference: NodeId) -> bool {
    let Some(member) = enclosing_member_access(tree, reference) else { return false };
    if !is_invocation_target(tree, member) {
        return false;
    }
    key_is(tree, member, ARRAY_READING_METHODS, &no_is_stricter())
}

/// `_owns_every_position`.
pub fn owns_every_position(tree: &JsTree, value: Option<NodeId>) -> bool {
    match value.map(|v| tree.kind(v)) {
        Some(Js::ArrayExpression { elements, .. }) => elements.iter().all(|e| e.is_some()),
        _ => false,
    }
}

/// `_result_goes_nowhere`.
pub fn result_goes_nowhere(tree: &JsTree, node: NodeId) -> bool {
    let mut node = node;
    loop {
        let parent = enclosing_operator(tree, node);
        match parent.map(|p| (p, tree.kind(p))) {
            Some((p, Js::ConditionalExpression { test, .. })) if Some(node) != strip_parens(tree, *test) => node = p,
            Some((p, Js::LogicalExpression { .. })) => node = p,
            Some((p, Js::SequenceExpression { expressions }))
                if !expressions.is_empty() && strip_parens(tree, expressions.last().copied()) == Some(node) =>
            {
                node = p
            }
            _ => return value_is_discarded(tree, node),
        }
    }
}

/// `_is_called_by_name`.
pub fn is_called_by_name(tree: &JsTree, reference: NodeId) -> bool {
    matches!(tree.kind(reference), Js::Identifier { .. })
        && matches!(tree.parent(reference).map(|p| tree.kind(p)), Some(Js::CallExpression { callee, .. }) if *callee == Some(reference))
}

/// `_WriteClass`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WriteClass {
    Unobservable = 0,
    ViaResult = 1,
    Observable = 2,
}

/// `_FreshKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FreshKind {
    NotFresh = 0,
    Container = 1,
    Array = 2,
}

impl FreshKind {
    pub fn is_fresh(self) -> bool {
        self != FreshKind::NotFresh
    }
}

/// `_weakest`.
pub fn weakest(left: FreshKind, right: FreshKind) -> FreshKind {
    if left <= right {
        left
    } else {
        right
    }
}

/// An entry of the `visiting` sets of `_binding_fresh_kind` (the reference mixes `id(binding)`
/// and `id(function)` in one set).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Visit {
    Binding(BindingId),
    Function(NodeId),
}

/// `_returns_on_every_path`.
pub fn returns_on_every_path(tree: &JsTree, func: NodeId) -> bool {
    let body = tree.kind(func).function_body();
    let Some(body) = body else { return false };
    match tree.kind(body) {
        Js::ReturnStatement { .. } | Js::ThrowStatement { .. } => true,
        Js::BlockStatement { body: statements, .. } | Js::ClassBody { body: statements, .. } | Js::StaticBlock { body: statements, .. }
            if !statements.is_empty() =>
        {
            matches!(tree.kind(*statements.last().unwrap()), Js::ReturnStatement { .. } | Js::ThrowStatement { .. })
        }
        kind => kind.is_expression(),
    }
}

/// `_tell_refusal`.
fn tell_refusal(refusals: &RefCell<UnfollowedWriteRefusals>) {
    read_path::<JsModel, _>(ReadKind::Run, None, &[Fact::from(RunFact::Refused)], || refusals.borrow_mut().note())
}

/// `_tell_deferral`.
fn tell_deferral(settlement: &RefCell<ConversionSettlement>, version: u64) {
    read_path::<JsModel, _>(ReadKind::Run, None, &[Fact::from(RunFact::Deferred)], || settlement.borrow_mut().defer(version))
}

/// `RunRecords`: the records of the deobfuscation run a cache serves.
#[derive(Default)]
pub struct RunRecords {
    pub settlement: Option<Rc<RefCell<ConversionSettlement>>>,
    pub refusals: Option<Rc<RefCell<UnfollowedWriteRefusals>>>,
    pub keys: Option<Rc<RefCell<KeyReveals>>>,
}

impl RunRecords {
    /// `RunRecords(settlement, refusals, keys)`.
    pub fn new(
        settlement: Option<Rc<RefCell<ConversionSettlement>>>,
        refusals: Option<Rc<RefCell<UnfollowedWriteRefusals>>>,
        keys: Option<Rc<RefCell<KeyReveals>>>,
    ) -> RunRecords {
        RunRecords { settlement, refusals, keys }
    }

    /// `followed`.
    pub fn followed(&self, writes: &IntrinsicWrites) -> bool {
        read_path_answered::<JsModel>(
            ReadKind::Run,
            None,
            &[],
            &[Fact::from(RunFact::Followed)],
            &[Fact::from(RunFact::Unfollowed)],
            || {
                if writes.followable {
                    return true;
                }
                self.refuse();
                false
            },
        )
    }

    /// `refuse`.
    pub fn refuse(&self) {
        if let Some(refusals) = &self.refusals {
            tell_refusal(refusals);
        }
    }

    /// `settled`.
    pub fn settled(&self, version: u64) -> bool {
        read_path_answered::<JsModel>(
            ReadKind::Run,
            None,
            &[],
            &[Fact::from(RunFact::Settled)],
            &[Fact::from(RunFact::Unsettled)],
            || self.settlement.as_ref().is_some_and(|s| s.borrow().settled(version)),
        )
    }

    /// `defer`.
    pub fn defer(&self, version: u64) {
        if let Some(settlement) = &self.settlement {
            self.settled(version);
            tell_deferral(settlement, version);
        }
    }
}

/// `_EffectAnswers`.
#[derive(Default)]
pub struct EffectAnswers {
    pub dead_zone_safe: RefCell<NotedAnswers<NodeId, bool, JsModel>>,
    pub immutable: RefCell<NotedAnswers<(BindingId, Option<Names>, bool), bool, JsModel>>,
    pub uses_arguments: RefCell<NotedAnswers<NodeId, bool, JsModel>>,
    pub mutators_escape: RefCell<NotedAnswers<BindingId, bool, JsModel>>,
    pub escapes: RefCell<NotedAnswers<NodeId, bool, JsModel>>,
    pub function_uses: RefCell<NotedAnswers<(NodeId, Vec<NodeId>), FunctionUse, JsModel>>,
    pub name_uses: RefCell<NotedAnswers<(BindingId, usize, Vec<NodeId>), FunctionUse, JsModel>>,
    pub runs_code_it_does_not_hold: RefCell<NotedAnswers<(), bool, JsModel>>,
    pub held_intrinsics: RefCell<NotedAnswers<BindingId, Option<Intrinsic>, JsModel>>,
    pub holds_no_object: RefCell<NotedAnswers<BindingId, bool, JsModel>>,
}

/// `NotedAnswers.answer` over a `RefCell`, without holding the borrow across `compute` (which may
/// ask the same record again).
pub fn answer_in<K: Hash + Eq + Clone, A: Clone>(
    cell: &RefCell<NotedAnswers<K, A, JsModel>>,
    key: K,
    compute: impl FnOnce(&Notes<JsModel>) -> A,
) -> A {
    let kept = cell.borrow().kept(&key);
    if let Some((answer, notes)) = kept {
        reads::take(&notes);
        return answer;
    }
    let notes = new_notes::<JsModel>();
    let answer = {
        let _frame = noting(&notes);
        compute(&notes)
    };
    cell.borrow_mut().keep(key, answer.clone(), notes.clone());
    reads::take(&notes);
    answer
}

/// A frozenset of nodes as a key: sorted and deduplicated.
fn node_set(nodes: &[NodeId]) -> Vec<NodeId> {
    let mut set = nodes.to_vec();
    set.sort();
    set.dedup();
    set
}

fn framed<R>(tree: &mut JsTree, frames: usize, fallback: R, body: impl FnOnce(&mut JsTree) -> R) -> R {
    if !tree.enter(frames) {
        return fallback;
    }
    let answer = body(tree);
    tree.leave(frames);
    answer
}

/// `EffectJudgments`.
pub struct EffectJudgments {
    model: Rc<RefCell<SemanticModel>>,
    assumed: RefCell<Option<Rc<KeyAssumptions>>>,
    dominance: RefCell<Option<Rc<DominanceModel>>>,
    pub intrinsic_writes: Rc<IntrinsicWrites>,
    records: Rc<RunRecords>,
    pristine: bool,
    installs: GlobalInstalls,
    version: u64,
    pub answers: EffectAnswers,
    conversion_scan: OnceCell<Option<Rc<ConversionInstalls>>>,
    name_scan: OnceCell<Option<Rc<ConversionInstalls>>>,
}

impl EffectJudgments {
    /// `EffectJudgments.__init__`.
    pub fn new(
        tree: &JsTree,
        model: Rc<RefCell<SemanticModel>>,
        dominance: Option<Rc<DominanceModel>>,
        intrinsic_writes: Rc<IntrinsicWrites>,
        records: Rc<RunRecords>,
        pristine: bool,
        installs: GlobalInstalls,
    ) -> EffectJudgments {
        let version = tree.tree_version(model.borrow().root);
        EffectJudgments {
            model,
            assumed: RefCell::new(None),
            dominance: RefCell::new(dominance),
            intrinsic_writes,
            records,
            pristine,
            installs,
            version,
            answers: EffectAnswers::default(),
            conversion_scan: OnceCell::new(),
            name_scan: OnceCell::new(),
        }
    }

    /// `self.model`, borrowed for one query.
    pub fn model(&self) -> Ref<'_, SemanticModel> {
        self.model.borrow()
    }

    /// The shared model.
    pub fn model_rc(&self) -> &Rc<RefCell<SemanticModel>> {
        &self.model
    }

    /// The run records.
    pub fn records(&self) -> &Rc<RunRecords> {
        &self.records
    }

    /// `self.assumed_keys`, handed to `f`.
    pub fn with_assumed_keys<R>(&self, f: impl FnOnce(&KeyAssumptions) -> R) -> R {
        let held = self.assumed.borrow().clone();
        match held {
            Some(record) => f(&record),
            None => f(&self.model().assumed_keys),
        }
    }

    /// `assuming(record)`: record the assumptions of the judgments in `record` for the length of
    /// `body`.
    pub fn assuming<R>(&self, record: Rc<KeyAssumptions>, body: impl FnOnce(&Rc<KeyAssumptions>) -> R) -> R {
        let held = self.assumed.replace(Some(record.clone()));
        let answer = body(&record);
        *self.assumed.borrow_mut() = held;
        answer
    }

    /// `conversion_installs`: the conversion scan, built when first asked for; `None` once the
    /// tree has moved past the version the judgments were made for.
    pub fn conversion_installs(&self, tree: &mut JsTree) -> Option<Rc<ConversionInstalls>> {
        if let Some(scan) = self.conversion_scan.get() {
            return scan.clone();
        }
        let scan = self.scan_installs(tree, CONVERSIONS);
        let _ = self.conversion_scan.set(scan);
        self.conversion_scan.get().unwrap().clone()
    }

    /// `name_installs`.
    pub fn name_installs(&self, tree: &mut JsTree) -> Option<Rc<ConversionInstalls>> {
        if let Some(scan) = self.name_scan.get() {
            return scan.clone();
        }
        let scan = self.scan_installs(tree, NAMES);
        let _ = self.name_scan.set(scan);
        self.name_scan.get().unwrap().clone()
    }

    fn scan_installs(&self, tree: &mut JsTree, family: crate::scripts::js::analysis::conversions::InstallFamily) -> Option<Rc<ConversionInstalls>> {
        let root = self.model().root;
        if tree.tree_version(root) != self.version {
            return None;
        }
        let _frame = apart::<JsModel>();
        Some(Rc::new(ConversionInstalls::new(tree, self, family)))
    }

    /// `intrinsics_pristine`.
    pub fn intrinsics_pristine(&self) -> bool {
        read_path::<JsModel, _>(ReadKind::Program, None, &[Fact::from(EffectFact::IntrinsicsPristine)], || self.pristine)
    }

    /// `global_pristine`.
    pub fn global_pristine(&self) -> bool {
        read_path::<JsModel, _>(ReadKind::Program, None, &[Fact::from(EffectFact::GlobalPristine)], || self.installs.pristine)
    }

    /// `function_escapes`.
    pub fn function_escapes(&self, tree: &JsTree, func: NodeId) -> bool {
        answer_in(&self.answers.escapes, func, |notes| self.compute_function_escapes(tree, func, notes))
    }

    fn compute_function_escapes(&self, tree: &JsTree, func: NodeId, notes: &Notes<JsModel>) -> bool {
        notes.borrow_mut().read(Subject::Node(func), ReadKind::Callee);
        if !tree.kind(func).is_function() {
            return true;
        }
        let model = self.model();
        if let Some(parent) = tree.parent(func) {
            if let Some(around) = model.unit_of(tree, parent) {
                notes.borrow_mut().looked_at(around);
            }
        }
        let Some(names) = model.function_names(tree, func) else { return true };
        let mut named = vec![names.own];
        named.extend(model.arena[names.own].copies_made.iter().map(|c| model.arena[*c].var));
        for binding in named {
            let mut n = notes.borrow_mut();
            n.read(Subject::Binding(binding), ReadKind::Resolution);
            n.read(Subject::Binding(binding), ReadKind::References);
        }
        if tree.kind(func).function_is_generator() || model.reached_without_its_name(tree, func) {
            return true;
        }
        for binding in names.bindings(&model.arena) {
            let b = &model.arena[binding];
            if b.exported || model.called_from_outside(tree, binding) || !b.writes.is_empty() || !b.dynamic_refs.is_empty() || b.declarations.len() != 1
            {
                return true;
            }
            if !model.binding_pinned_to(tree, binding, func) {
                return true;
            }
            let references = names.references_of(&model.arena, binding);
            for reference in &references {
                if let Some(unit) = model.unit_of(tree, *reference) {
                    notes.borrow_mut().looked_at(unit);
                }
            }
            if !references.iter().all(|r| is_called_by_name(tree, *r)) {
                return true;
            }
        }
        false
    }

    /// `throwing_read_effect(read_established)(node)`: the read leaf for a caller that keeps the
    /// throw half of the contract (the reference returns the predicate; here it is applied).
    pub fn throwing_read_effect(&self, tree: &mut JsTree, node: NodeId, read_established: Option<&mut dyn FnMut(&mut JsTree, NodeId) -> bool>) -> bool {
        match read_established {
            None => self.read_effectful_or_throwing(tree, node),
            Some(established) => self.read_throws(tree, node, established),
        }
    }

    /// `read_throws`.
    pub fn read_throws(&self, tree: &mut JsTree, node: NodeId, read_established: &mut dyn FnMut(&mut JsTree, NodeId) -> bool) -> bool {
        {
            let model = self.model();
            if model.read_has_dynamic_effect(tree, node) {
                return true;
            }
            if !matches!(tree.kind(node), Js::Identifier { .. }) {
                return false;
            }
            if !model.read_may_raise_reference_error(tree, node) {
                return false;
            }
        }
        !read_established(tree, node)
    }

    /// `_read_effectful_or_throwing`.
    pub fn read_effectful_or_throwing(&self, tree: &JsTree, node: NodeId) -> bool {
        let model = self.model();
        model.read_has_dynamic_effect(tree, node)
            || (matches!(tree.kind(node), Js::Identifier { .. }) && model.read_may_raise_reference_error(tree, node))
    }

    /// `binding_is_immutable_container`.
    pub fn binding_is_immutable_container(
        &self,
        tree: &mut JsTree,
        binding: BindingId,
        inert_methods: Option<&Names>,
        exclude: Option<NodeId>,
        direct_eval_ordered: bool,
    ) -> bool {
        if exclude.is_some() {
            return self.immutable_container(tree, binding, &HashSet::new(), inert_methods, exclude, direct_eval_ordered);
        }
        framed(tree, 2, false, |tree| {
            answer_in(&self.answers.immutable, (binding, inert_methods.cloned(), direct_eval_ordered), |_| {
                self.immutable_container(tree, binding, &HashSet::new(), inert_methods, None, direct_eval_ordered)
            })
        })
    }

    /// `_immutable_container`.
    pub fn immutable_container(
        &self,
        tree: &mut JsTree,
        binding: BindingId,
        visiting: &HashSet<BindingId>,
        inert_methods: Option<&Names>,
        exclude: Option<NodeId>,
        direct_eval_ordered: bool,
    ) -> bool {
        noted(ReadKind::Resolution, binding);
        framed(tree, 2, false, |tree| {
            if visiting.contains(&binding) {
                return true;
            }
            if self.model().arena[binding].exported {
                return false;
            }
            let mut visiting = visiting.clone();
            visiting.insert(binding);
            if self.dynamic_scope_mutates(tree, binding, inert_methods, exclude, direct_eval_ordered) {
                return false;
            }
            self.references_keep_container(tree, binding, &visiting, inert_methods, exclude)
        })
    }

    /// `_references_keep_container`.
    fn references_keep_container(
        &self,
        tree: &mut JsTree,
        binding: BindingId,
        visiting: &HashSet<BindingId>,
        inert_methods: Option<&Names>,
        exclude: Option<NodeId>,
    ) -> bool {
        noted(ReadKind::References, binding);
        framed(tree, 2, false, |tree| {
            let references = {
                let model = self.model();
                model.read_around_the_references_of(tree, binding);
                model.references(tree, binding, exclude)
            };
            for reference in references {
                let role = container_reference_role(tree, reference);
                if role == ContainerRole::MemberWrite {
                    return false;
                }
                if role == ContainerRole::MemberCall && !self.call_keeps_container(tree, binding, reference, inert_methods) {
                    return false;
                }
                if role == ContainerRole::Escape {
                    if !matches!(tree.kind(reference), Js::Identifier { .. }) {
                        return false;
                    }
                    if !self.escape_keeps_container(tree, reference, visiting, inert_methods) {
                        return false;
                    }
                }
            }
            true
        })
    }

    /// `_call_keeps_container`.
    fn call_keeps_container(&self, tree: &mut JsTree, binding: BindingId, reference: NodeId, inert_methods: Option<&Names>) -> bool {
        if method_call_is_inert(tree, reference, inert_methods) {
            return true;
        }
        if !method_call_reads_an_array(tree, reference) {
            return false;
        }
        {
            let model = self.model();
            let value = model.singular_value(tree, Some(binding));
            if !model.reading_the_values_of(tree, binding, || owns_every_position(tree, value)) {
                return false;
            }
        }
        self.trusted_prototype(tree, "list")
    }

    /// `_dynamic_scope_mutates`.
    fn dynamic_scope_mutates(
        &self,
        tree: &mut JsTree,
        binding: BindingId,
        inert_methods: Option<&Names>,
        exclude: Option<NodeId>,
        direct_eval_ordered: bool,
    ) -> bool {
        let model = self.model();
        if !direct_eval_ordered && model.local_reachable_by_direct_eval(tree, binding) {
            return true;
        }
        model.read_around_the_dynamic_references_of(tree, binding);
        for reference in model.dynamic_references(tree, binding, exclude) {
            let role = container_reference_role(tree, reference);
            if role == ContainerRole::MemberRead {
                continue;
            }
            if role == ContainerRole::MemberCall && method_call_is_inert(tree, reference, inert_methods) {
                continue;
            }
            return true;
        }
        false
    }

    /// `_escape_keeps_container`.
    fn escape_keeps_container(&self, tree: &mut JsTree, reference: NodeId, visiting: &HashSet<BindingId>, inert_methods: Option<&Names>) -> bool {
        framed(tree, 1, false, |tree| {
            let alias = self.model().name_holding(tree, reference);
            if let Some(alias) = alias {
                return self.immutable_container(tree, alias, visiting, inert_methods, None, false);
            }
            let store = enclosing_operator(tree, reference);
            if let Some(store) = store {
                if let Js::AssignmentExpression { left, right, .. } = tree.kind(store) {
                    if strip_parens(tree, *right) == Some(reference) {
                        if let Some(target) = strip_parens(tree, *left) {
                            if matches!(tree.kind(target), Js::MemberExpression { .. }) && self.store_unobserved(tree, target) {
                                return result_goes_nowhere(tree, store);
                            }
                        }
                    }
                }
            }
            self.argument_keeps_container(tree, reference, visiting)
        })
    }

    /// `_argument_keeps_container`.
    fn argument_keeps_container(&self, tree: &mut JsTree, reference: NodeId, visiting: &HashSet<BindingId>) -> bool {
        framed(tree, 1, false, |tree| {
            let Some(parent) = tree.parent(reference) else { return false };
            let Js::CallExpression { arguments, .. } = tree.kind(parent) else { return false };
            let arguments = arguments.clone();
            let Some(index) = arguments.iter().position(|a| *a == reference) else { return false };
            let Some(func) = self.unambiguous_callee(tree, parent) else { return false };
            if self.callee_uses_arguments(tree, func) {
                return false;
            }
            let params = tree.kind(func).function_params().unwrap_or(&[]).to_vec();
            if params.iter().any(|p| matches!(tree.kind(*p), Js::RestElement { .. })) {
                return false;
            }
            if arguments[..index].iter().any(|a| matches!(tree.kind(*a), Js::SpreadElement { .. })) {
                return false;
            }
            if index >= params.len() {
                return true;
            }
            let param = params[index];
            if !matches!(tree.kind(param), Js::Identifier { .. }) {
                return false;
            }
            let binding = {
                let model = self.model();
                let Some(binding) = model.binding_of(tree, param) else { return false };
                if model.reflection_can_reach(tree, binding) {
                    return false;
                }
                binding
            };
            self.immutable_container(tree, binding, visiting, None, None, false)
        })
    }

    /// `_callee_uses_arguments`.
    pub fn callee_uses_arguments(&self, tree: &JsTree, func: NodeId) -> bool {
        answer_in(&self.answers.uses_arguments, func, |notes| {
            notes.borrow_mut().read(Subject::Node(func), ReadKind::Callee);
            if matches!(tree.kind(func), Js::ArrowFunctionExpression { .. }) {
                return false;
            }
            let model = self.model();
            let Some(binding) = model.arguments_declared_by(tree, func) else { return false };
            if !model.references(tree, binding, None).is_empty() {
                return true;
            }
            model.reflection_can_reach(tree, binding)
        })
    }

    /// `static_callee`.
    pub fn static_callee(&self, tree: &JsTree, call: NodeId) -> Option<NodeId> {
        let callee = call_callee(tree, call)?;
        match tree.kind(callee) {
            Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => Some(callee),
            Js::Identifier { .. } => {
                let binding = self.model().resolve(tree, callee);
                self.function_of(tree, binding)
            }
            _ => None,
        }
    }

    /// `a_name_this_file_binds_holds_the_callee`.
    pub fn a_name_this_file_binds_holds_the_callee(&self, tree: &JsTree, call: NodeId) -> bool {
        let Some(callee) = strip_parens(tree, call_callee(tree, call)) else { return false };
        if !matches!(tree.kind(callee), Js::Identifier { .. }) {
            return false;
        }
        {
            let model = self.model();
            if model.supplied_from_outside(tree, model.resolve(tree, callee)) {
                return false;
            }
        }
        self.static_callee(tree, call).is_none()
    }

    /// `unambiguous_callee`.
    pub fn unambiguous_callee(&self, tree: &JsTree, call: NodeId) -> Option<NodeId> {
        unambiguous_callee(tree, &self.model(), call)
    }

    /// `_keeps_its_closures`.
    pub fn keeps_its_closures(&self, tree: &JsTree, func: NodeId) -> bool {
        noted_node(ReadKind::Callee, func);
        tree.walk(func)
            .into_iter()
            .filter(|nested| *nested != func && owns_a_run(tree, Some(*nested)))
            .all(|nested| self.runs_where_it_stands(tree, nested) || !self.function_escapes(tree, nested))
    }

    /// `_runs_where_it_stands`.
    pub fn runs_where_it_stands(&self, tree: &JsTree, func: NodeId) -> bool {
        let call = enclosing_operator(tree, func);
        let model = self.model();
        let ok = match call.map(|c| tree.kind(c)) {
            Some(Js::CallExpression { callee, .. }) => strip_parens(tree, *callee) == Some(func),
            _ => false,
        };
        if !ok || !tree.kind(func).is_function() || tree.kind(func).function_is_generator() || model.reached_without_its_name(tree, func) {
            return false;
        }
        let Js::FunctionExpression { id: Some(id), .. } = tree.kind(func) else { return true };
        let Some(own) = model.binding_of(tree, *id) else { return false };
        let own = &model.arena[own];
        own.dynamic_refs.is_empty() && own.reads.iter().all(|r| is_called_by_name(tree, *r))
    }

    /// `_binding_reads_past_dead_zone`.
    pub fn binding_reads_past_dead_zone(&self, tree: &mut JsTree, binding: BindingId, zones: Option<&KeptReadTest>) -> bool {
        noted(ReadKind::References, binding);
        if let Some(zones) = zones {
            let model = self.model_rc().clone();
            let model = model.borrow();
            return zones.holds(tree, &model.arena, binding, &mut |tree, read| self.kept_read_runs_past_dead_zone(tree, zones, binding, read));
        }
        let reads = self.model().arena[binding].reads.clone();
        reads.into_iter().all(|read| self.read_runs_past_dead_zone(tree, binding, read))
    }

    /// `_read_runs_past_dead_zone`.
    pub fn read_runs_past_dead_zone(&self, tree: &mut JsTree, binding: BindingId, read: NodeId) -> bool {
        answer_in(&self.answers.dead_zone_safe, read, |_| {
            let dominance = self.dominance_model(tree);
            dominance.past_dead_zone(tree, binding, read)
        })
    }

    /// `_kept_read_runs_past_dead_zone`.
    pub fn kept_read_runs_past_dead_zone(&self, tree: &mut JsTree, zones: &KeptReadTest, binding: BindingId, read: NodeId) -> bool {
        let _frame = apart::<JsModel>();
        zones.passes(
            tree,
            binding,
            read,
            &mut |tree, _notes| {
                let dominance = self.dominance_model(tree);
                dominance.past_dead_zone(tree, binding, read)
            },
            &|tree, node| self.model().unit_of(tree, node),
        )
    }

    /// `_dominance_model`.
    pub fn dominance_model(&self, tree: &mut JsTree) -> Rc<DominanceModel> {
        if let Some(dominance) = self.dominance.borrow().as_ref() {
            return dominance.clone();
        }
        let built = {
            let _frame = apart::<JsModel>();
            Rc::new(build_dominance(tree, &self.model, Some(self.intrinsic_writes.clone())))
        };
        *self.dominance.borrow_mut() = Some(built.clone());
        built
    }

    /// `_write_unobservable`.
    pub fn write_unobservable(&self, tree: &JsTree, binding: BindingId) -> bool {
        noted(ReadKind::Resolution, binding);
        if !self.global_pristine() {
            return false;
        }
        if !self.intrinsic_writes.binding_records().holds(tree, &self.model(), binding, ReferenceTest::OnlyDeleted) {
            return false;
        }
        !self.model().reached_without_a_read(tree, binding)
    }

    /// `_member_write_class`.
    pub fn member_write_class(&self, tree: &mut JsTree, member: NodeId, func: NodeId, fresh: &mut HashMap<BindingId, bool>) -> WriteClass {
        if self.store_unobserved(tree, member) {
            return WriteClass::Unobservable;
        }
        let Js::MemberExpression { object: Some(base), .. } = tree.kind(member) else { return WriteClass::Observable };
        let base = *base;
        match tree.kind(base) {
            Js::ArrayExpression { .. } | Js::FunctionExpression { .. } => return WriteClass::Unobservable,
            Js::ObjectExpression { .. } => {
                return if object_member_access_runs_accessor(tree, base) { WriteClass::Observable } else { WriteClass::Unobservable };
            }
            Js::Identifier { .. } => {}
            _ => return WriteClass::Observable,
        }
        let binding = self.model().resolve(tree, base);
        let Some(binding) = binding else { return WriteClass::Observable };
        if !self.owns_binding(binding, func, tree) {
            return WriteClass::Observable;
        }
        let origin = match fresh.get(&binding) {
            Some(o) => *o,
            None => {
                let o = self.fresh_container_origin(tree, binding, func);
                fresh.insert(binding, o);
                o
            }
        };
        if !origin {
            return WriteClass::Observable;
        }
        if !self.model().arena[binding].captured && self.container_non_escaping(tree, binding) {
            return WriteClass::Unobservable;
        }
        WriteClass::ViaResult
    }

    /// `store_unobserved`.
    pub fn store_unobserved(&self, tree: &JsTree, member: NodeId) -> bool {
        if !is_plain_store_target(tree, member) {
            return false;
        }
        let Js::MemberExpression { object, .. } = tree.kind(member) else { return false };
        let Some(base) = strip_parens(tree, *object) else { return false };
        if !matches!(tree.kind(base), Js::Identifier { name, .. } if name == "module") {
            return false;
        }
        if !key_is(tree, member, EXPORTS, &no_is_stricter()) {
            return false;
        }
        let model = self.model();
        let Some(binding) = model.resolve(tree, base) else { return false };
        if model.arena[binding].scope != model.root_scope {
            return false;
        }
        model.module_exports_unread(tree)
    }

    /// `_owns_binding`.
    pub fn owns_binding(&self, binding: BindingId, func: NodeId, tree: &JsTree) -> bool {
        {
            let model = self.model();
            if model.arena[binding].scope == model.root_scope {
                return false;
            }
        }
        self.owns_a_local(tree, binding, func)
    }

    /// `_owns_a_local`.
    pub fn owns_a_local(&self, tree: &JsTree, binding: BindingId, func: NodeId) -> bool {
        noted(ReadKind::Resolution, binding);
        let model = self.model();
        let Some(func_scope) = model.function_scope(tree, func) else { return false };
        let scope = model.arena[binding].scope;
        model.arena.contains(func_scope, scope, false) || model.arena.closure_home(scope) == Some(func_scope)
    }

    /// `_fresh_container_origin`.
    pub fn fresh_container_origin(&self, tree: &mut JsTree, binding: BindingId, func: NodeId) -> bool {
        self.binding_fresh_kind(tree, binding, func, &[]).is_fresh()
    }

    /// `_binding_fresh_kind`.
    pub fn binding_fresh_kind(&self, tree: &mut JsTree, binding: BindingId, func: NodeId, visiting: &[Visit]) -> FreshKind {
        noted(ReadKind::Owned, binding);
        framed(tree, 2, FreshKind::NotFresh, |tree| {
            if self.is_rest_param(tree, binding) {
                return FreshKind::Array;
            }
            let (kind, declarations, writes) = {
                let model = self.model();
                let b = &model.arena[binding];
                (b.kind, b.declarations.clone(), b.writes.clone())
            };
            if !matches!(kind, BindingKind::Var | BindingKind::Let | BindingKind::Const) {
                return FreshKind::NotFresh;
            }
            if !self.owns_binding(binding, func, tree) {
                return FreshKind::NotFresh;
            }
            if declarations.is_empty() || visiting.contains(&Visit::Binding(binding)) {
                return FreshKind::NotFresh;
            }
            let mut visiting = visiting.to_vec();
            visiting.push(Visit::Binding(binding));
            let mut kind = FreshKind::Array;
            if self.species_written(tree, binding) {
                kind = FreshKind::Container;
            }
            for decl in declarations {
                let Some(declarator) = tree.parent(decl) else { return FreshKind::NotFresh };
                let Js::VariableDeclarator { init, .. } = tree.kind(declarator) else { return FreshKind::NotFresh };
                let init = *init;
                if self.model().stores_elsewhere(tree, decl) {
                    return FreshKind::NotFresh;
                }
                kind = weakest(kind, self.fresh_kind(tree, init, func, &visiting));
                if !kind.is_fresh() {
                    return FreshKind::NotFresh;
                }
            }
            for reference in writes {
                let Some(parent) = tree.parent(reference) else { return FreshKind::NotFresh };
                let Js::AssignmentExpression { left, operator, right } = tree.kind(parent) else { return FreshKind::NotFresh };
                if *left != Some(reference) {
                    return FreshKind::NotFresh;
                }
                if operator != "=" {
                    return FreshKind::NotFresh;
                }
                let right = *right;
                kind = weakest(kind, self.fresh_kind(tree, right, func, &visiting));
                if !kind.is_fresh() {
                    return FreshKind::NotFresh;
                }
            }
            kind
        })
    }

    /// `_species_written`.
    pub fn species_written(&self, tree: &JsTree, binding: BindingId) -> bool {
        !self.intrinsic_writes.binding_records().holds(tree, &self.model(), binding, ReferenceTest::SpeciesUnwritten)
    }

    /// `_fresh_kind`.
    pub fn fresh_kind(&self, tree: &mut JsTree, node: Option<NodeId>, func: NodeId, visiting: &[Visit]) -> FreshKind {
        framed(tree, 1, FreshKind::NotFresh, |tree| {
            let Some(node) = strip_parens(tree, node) else { return FreshKind::NotFresh };
            match tree.kind(node) {
                Js::ArrayExpression { .. } => FreshKind::Array,
                Js::ObjectExpression { .. } | Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => {
                    if container_literal_access_is_plain(tree, Some(node)) {
                        FreshKind::Container
                    } else {
                        FreshKind::NotFresh
                    }
                }
                Js::Identifier { .. } => {
                    let binding = self.model().resolve(tree, node);
                    match binding {
                        None => FreshKind::NotFresh,
                        Some(b) => self.binding_fresh_kind(tree, b, func, visiting),
                    }
                }
                Js::NewExpression { .. } => {
                    if self.pure_construct(tree, node) {
                        FreshKind::Array
                    } else {
                        FreshKind::NotFresh
                    }
                }
                Js::CallExpression { .. } => self.call_fresh_kind(tree, node, func, visiting),
                _ => FreshKind::NotFresh,
            }
        })
    }

    fn call_fresh_kind(&self, tree: &mut JsTree, call: NodeId, func: NodeId, visiting: &[Visit]) -> FreshKind {
        framed(tree, 1, FreshKind::NotFresh, |tree| {
            let Some(callee) = strip_parens(tree, call_callee(tree, call)) else { return FreshKind::NotFresh };
            match tree.kind(callee) {
                Js::MemberExpression { computed: false, object, .. } => {
                    let object = *object;
                    if !key_is(tree, callee, FRESH_ARRAY_RESULT_METHODS, &no_is_stricter()) {
                        return FreshKind::NotFresh;
                    }
                    if !self.trusted_prototype(tree, "list") {
                        return FreshKind::NotFresh;
                    }
                    if self.fresh_kind(tree, object, func, visiting) != FreshKind::Array {
                        return FreshKind::NotFresh;
                    }
                    FreshKind::Array
                }
                Js::Identifier { .. } => {
                    let binding = self.model().resolve(tree, callee);
                    let callee_func = self.unambiguous_function(tree, binding);
                    let Some(callee_func) = callee_func else { return FreshKind::NotFresh };
                    if visiting.contains(&Visit::Function(callee_func)) {
                        return FreshKind::NotFresh;
                    }
                    let mut visiting = visiting.to_vec();
                    visiting.push(Visit::Function(callee_func));
                    self.returned_fresh_kind(tree, callee_func, &visiting)
                }
                _ => FreshKind::NotFresh,
            }
        })
    }

    /// `_returned_fresh_kind`.
    fn returned_fresh_kind(&self, tree: &mut JsTree, callee: NodeId, visiting: &[Visit]) -> FreshKind {
        noted_node(ReadKind::Callee, callee);
        framed(tree, 2, FreshKind::NotFresh, |tree| {
            let returns: Vec<NodeId> = walk_run(tree, callee).into_iter().filter(|n| matches!(tree.kind(*n), Js::ReturnStatement { .. })).collect();
            if returns.is_empty() || !returns_on_every_path(tree, callee) {
                return FreshKind::NotFresh;
            }
            let mut kind = FreshKind::Array;
            for statement in returns {
                let Js::ReturnStatement { argument } = tree.kind(statement) else { continue };
                let argument = *argument;
                kind = weakest(kind, self.fresh_kind(tree, argument, callee, visiting));
                if !kind.is_fresh() {
                    return FreshKind::NotFresh;
                }
            }
            kind
        })
    }

    /// `_is_rest_param`.
    pub fn is_rest_param(&self, tree: &JsTree, binding: BindingId) -> bool {
        noted(ReadKind::Resolution, binding);
        let model = self.model();
        let b = &model.arena[binding];
        b.kind == BindingKind::Param
            && b.declarations.iter().any(|d| matches!(tree.parent(*d).map(|p| tree.kind(p)), Some(Js::RestElement { .. })))
    }

    /// `_container_non_escaping`.
    pub fn container_non_escaping(&self, tree: &JsTree, binding: BindingId) -> bool {
        noted(ReadKind::Owned, binding);
        self.intrinsic_writes.binding_records().holds(tree, &self.model(), binding, ReferenceTest::Contained)
    }

    /// `_resolve_callee`.
    pub fn resolve_callee(&self, tree: &JsTree, call: NodeId) -> Option<ResolvedCallee> {
        let callee = match tree.kind(call) {
            Js::TaggedTemplateExpression { tag, .. } => *tag,
            _ => call_callee(tree, call),
        };
        if matches!(tree.kind(call), Js::NewExpression { .. }) && self.pure_construct(tree, call) {
            return Some(ResolvedCallee::Pure);
        }
        if let Some(c) = callee {
            if matches!(tree.kind(c), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
                return Some(ResolvedCallee::Function(c));
            }
        }
        if self.calls_a_pure_intrinsic(tree, call) {
            return Some(ResolvedCallee::Pure);
        }
        if let Some(c) = callee {
            if matches!(tree.kind(c), Js::Identifier { .. }) {
                let binding = self.model().resolve(tree, c);
                return self.unambiguous_function(tree, binding).map(ResolvedCallee::Function);
            }
        }
        None
    }

    /// `calls_through_a_global_name`.
    pub fn calls_through_a_global_name(&self, tree: &JsTree, call: NodeId) -> bool {
        let callee = match tree.kind(call) {
            Js::TaggedTemplateExpression { tag, .. } => *tag,
            _ => call_callee(tree, call),
        };
        let Some(callee) = callee else { return false };
        if !matches!(tree.kind(callee), Js::Identifier { .. }) {
            return false;
        }
        let model = self.model();
        match model.resolve(tree, callee) {
            Some(binding) => model.global_code_finds(tree, binding),
            None => false,
        }
    }

    /// `code_may_rebind_a_global_name`.
    pub fn code_may_rebind_a_global_name(&self, tree: &JsTree) -> bool {
        let model = self.model();
        model.has_reflection_surface(tree) || model.has_opaque_global_write(tree) || !model.trusted_text_sites(tree).named.is_empty()
    }

    /// `calls_a_pure_intrinsic`.
    pub fn calls_a_pure_intrinsic(&self, tree: &JsTree, call: NodeId) -> bool {
        let callee = match tree.kind(call) {
            Js::TaggedTemplateExpression { tag, .. } => *tag,
            _ => call_callee(tree, call),
        };
        let Some(callee) = callee else { return false };
        match tree.kind(callee) {
            Js::MemberExpression { computed: false, object, .. } => {
                let Some(base) = *object else { return false };
                let Js::Identifier { name, .. } = tree.kind(base) else { return false };
                let methods = pure_methods_of(name);
                key_is(tree, callee, methods.as_slice(), &no_is_stricter()) && self.is_global_intrinsic(tree, base)
            }
            Js::Identifier { name, .. } => PURE_GLOBAL_FUNCTIONS.contains(name.as_str()) && self.is_global_intrinsic(tree, callee),
            _ => false,
        }
    }

    /// `_pure_construct`.
    pub fn pure_construct(&self, tree: &JsTree, call: NodeId) -> bool {
        let root = self.intrinsic_of_flat(tree, call_callee(tree, call));
        if !matches!(&root, Some(Intrinsic::Named(name)) if PURE_CONSTRUCTOR_ROOTS.contains(&name.as_str())) {
            return false;
        }
        array_construct_is_pure(tree, call_arguments(tree, call))
    }

    /// `function_of`.
    pub fn function_of(&self, tree: &JsTree, binding: Option<BindingId>) -> Option<NodeId> {
        let value = self.model().singular_value(tree, binding)?;
        tree.kind(value).is_function().then_some(value)
    }

    /// `unambiguous_function`.
    pub fn unambiguous_function(&self, tree: &JsTree, binding: Option<BindingId>) -> Option<NodeId> {
        if let Some(b) = binding {
            noted(ReadKind::Values, b);
        }
        unambiguous_function(tree, &self.model(), binding)
    }

    /// `_is_global_intrinsic`.
    pub fn is_global_intrinsic(&self, tree: &JsTree, name: NodeId) -> bool {
        if !self.intrinsics_pristine() {
            return false;
        }
        let Js::Identifier { name: text, .. } = tree.kind(name) else { return false };
        let model = self.model();
        model.lookup(tree, text, model.scope_of(name), false, &[]).is_none()
    }

    /// `intrinsic_of`.
    pub fn intrinsic_of(&self, tree: &mut JsTree, node: Option<NodeId>) -> Option<Intrinsic> {
        framed(tree, 1, None, |tree| {
            let node = strip_parens(tree, node)?;
            match tree.kind(node) {
                Js::Identifier { name, .. } => {
                    let name = name.clone();
                    {
                        let model = self.model();
                        if name == "globalThis" && model.lookup(tree, &name, model.scope_of(node), false, &[]).is_none() {
                            return Some(Intrinsic::GlobalObject);
                        }
                    }
                    if PURE_INTRINSIC_ROOTS.contains(name.as_str()) && self.is_global_intrinsic(tree, node) {
                        return Some(Intrinsic::Named(name));
                    }
                    None
                }
                Js::LogicalExpression { left, operator, .. } if operator == "||" => {
                    let left = *left;
                    self.intrinsic_of(tree, left)
                }
                _ => None,
            }
        })
    }

    /// `intrinsic_of` for a caller holding a shared tree (counts no frames).
    pub fn intrinsic_of_flat(&self, tree: &JsTree, node: Option<NodeId>) -> Option<Intrinsic> {
        let mut node = strip_parens(tree, node)?;
        loop {
            match tree.kind(node) {
                Js::Identifier { name, .. } => {
                    let model = self.model();
                    if name == "globalThis" && model.lookup(tree, name, model.scope_of(node), false, &[]).is_none() {
                        return Some(Intrinsic::GlobalObject);
                    }
                    drop(model);
                    if PURE_INTRINSIC_ROOTS.contains(name.as_str()) && self.is_global_intrinsic(tree, node) {
                        return Some(Intrinsic::Named(name.clone()));
                    }
                    return None;
                }
                Js::LogicalExpression { left, operator, .. } if operator == "||" => {
                    node = strip_parens(tree, *left)?;
                }
                _ => return None,
            }
        }
    }

    /// `intrinsic_held_by`.
    pub fn intrinsic_held_by(&self, tree: &mut JsTree, binding: BindingId) -> Option<Intrinsic> {
        noted(ReadKind::Values, binding);
        answer_in(&self.answers.held_intrinsics, binding, |_| self.held_intrinsic(tree, binding))
    }

    fn held_intrinsic(&self, tree: &mut JsTree, binding: BindingId) -> Option<Intrinsic> {
        noted(ReadKind::Values, binding);
        let (values, complete) = self.model().binding_values(tree, Some(binding), false);
        if !complete {
            return None;
        }
        let mut held: Vec<Option<Intrinsic>> = Vec::new();
        for value in values {
            let denoted = self.intrinsic_of(tree, Some(value));
            if !held.contains(&denoted) {
                held.push(denoted);
            }
        }
        if held.len() != 1 {
            return None;
        }
        held.pop().unwrap()
    }

    /// `trusted_intrinsic`.
    pub fn trusted_intrinsic(&self, tree: &JsTree, node: Option<NodeId>) -> Option<String> {
        let node = strip_parens(tree, node)?;
        let Js::Identifier { name, .. } = tree.kind(node) else { return None };
        if !self.trusted_intrinsic_name(tree, name) {
            return None;
        }
        Some(name.clone())
    }

    /// `trusted_intrinsic_name`.
    pub fn trusted_intrinsic_name(&self, tree: &JsTree, name: &str) -> bool {
        {
            let model = self.model();
            if model.has_reflection_surface(tree) || model.has_opaque_global_write(tree) {
                return false;
            }
        }
        !self.name_written(name)
    }

    /// `intrinsic_name_unwritten`.
    pub fn intrinsic_name_unwritten(&self, tree: &JsTree, node: Option<NodeId>) -> Option<String> {
        let node = strip_parens(tree, node)?;
        let Js::Identifier { name, .. } = tree.kind(node) else { return None };
        if self.name_written(name) {
            return None;
        }
        Some(name.clone())
    }

    /// `prototype_name_unwritten`.
    pub fn prototype_name_unwritten(&self, value_type: &str) -> bool {
        match prototype_owner(value_type) {
            Some(owner) => !self.name_written(owner),
            None => false,
        }
    }

    /// `trusted_prototype`.
    pub fn trusted_prototype(&self, tree: &JsTree, value_type: &str) -> bool {
        if prototype_owner(value_type).is_none() {
            return false;
        }
        if self.model().has_reflection_surface(tree) {
            return false;
        }
        self.prototype_name_unwritten(value_type)
    }

    /// `installed_under`.
    pub fn installed_under(&self, name: &str) -> bool {
        read_path::<JsModel, _>(ReadKind::Program, None, &[Fact::from(EffectFact::InstallKeys)], || match &self.installs.keys {
            None => true,
            Some(keys) => keys.contains(name),
        })
    }

    /// `may_run_code_it_does_not_hold`.
    pub fn may_run_code_it_does_not_hold(&self, tree: &mut JsTree) -> bool {
        answer_in(&self.answers.runs_code_it_does_not_hold, (), |_| {
            let dominance = self.dominance_model(tree);
            may_run_code_it_does_not_hold(tree, &self.model(), Some(&dominance))
        })
    }

    /// `_name_written`.
    pub fn name_written(&self, name: &str) -> bool {
        read_path::<JsModel, _>(ReadKind::Written, Some(Subject::Name(name.to_string())), &[], || self.intrinsic_writes.names.contains(name))
    }

    /// `global_key_written`.
    pub fn global_key_written(&self, name: &str, key: &str) -> bool {
        read_path::<JsModel, _>(ReadKind::Written, Some(Subject::Name(name.to_string())), &[], || self.intrinsic_writes.key_written(name, key))
    }

    /// `builtin_writes_followed`.
    pub fn builtin_writes_followed(&self) -> bool {
        self.records.followed(&self.intrinsic_writes)
    }

    /// `builtin_function_text`.
    pub fn builtin_function_text(&self, tree: &JsTree, function: &BuiltinFunction) -> Option<String> {
        if !self.builtin_writes_followed() || self.model().has_reflection_surface(tree) {
            return None;
        }
        let mut owners: Vec<&str> = vec!["Function", "Object"];
        if function.is_constructor {
            owners.push(&function.name);
        }
        if owners.iter().any(|owner| CONVERSION_KEYS.iter().any(|key| self.global_key_written(owner, key))) {
            return None;
        }
        let engine = self.model().environment().engine();
        engine.map(|e| e.function_text(&function.name))
    }

    /// `array_iterator_conversion_untouched`.
    pub fn array_iterator_conversion_untouched(&self, tree: &JsTree) -> bool {
        if !self.builtin_writes_followed() || self.model().has_reflection_surface(tree) {
            return false;
        }
        if self.name_written("Iterator") {
            return false;
        }
        !CONVERSION_KEYS.iter().any(|key| self.global_key_written("Object", key))
    }

    /// `regexp_text`.
    pub fn regexp_text(&self, tree: &JsTree, value: &RegExpObject) -> Option<String> {
        let engine = self.model().environment().engine()?;
        if !self.builtin_writes_followed() || self.model().has_reflection_surface(tree) {
            return None;
        }
        if REGEXP_TEXT_KEYS.iter().any(|key| self.global_key_written("RegExp", key)) {
            return None;
        }
        if CONVERSION_KEYS.iter().any(|key| self.global_key_written("Object", key)) {
            return None;
        }
        Some(engine.regexp_text(&value.source))
    }

    /// `builtin_function_named`.
    pub fn builtin_function_named(&self, function: &BuiltinFunction) -> bool {
        if !self.builtin_writes_followed() {
            return false;
        }
        !function.is_constructor || !self.global_key_written(&function.name, "name")
    }

    /// `builtin_function_constructor_untouched`.
    pub fn builtin_function_constructor_untouched(&self, function: &BuiltinFunction) -> bool {
        if !self.builtin_writes_followed() || self.global_key_written("Function", "constructor") {
            return false;
        }
        if !function.is_constructor {
            return true;
        }
        !SPECIES_KEYS.iter().any(|key| self.global_key_written(&function.name, key))
    }

    /// `_prototypes_intact`.
    pub fn prototypes_intact(&self, tree: &JsTree, owner: &str, roots: &Names, region: Option<&[NodeId]>) -> bool {
        let model = self.model();
        match region {
            None => {
                if model.has_reflection_surface(tree) {
                    return false;
                }
            }
            Some(region) => {
                let sites = model.opaque_reflection_sites(tree);
                if sites.iter().any(|site| !region.iter().any(|root| site == root || tree.is_descendant_of(*site, *root))) {
                    return false;
                }
            }
        }
        drop(model);
        self.intrinsic_writes.roots_unwritten(owner, roots)
    }

    /// `read_chain_intact`.
    pub fn read_chain_intact(&self, tree: &JsTree, value_type: &str, region: Option<&[NodeId]>) -> bool {
        let Some(owner) = prototype_owner(value_type) else { return false };
        self.prototypes_intact(tree, owner, &INHERITED_CHAIN_ROOTS, region)
    }

    /// `chain_roots_unwritten`.
    pub fn chain_roots_unwritten(&self, value_type: &str) -> bool {
        self.intrinsic_writes.chain_roots_unwritten(value_type)
    }

    /// `function_object_untouched`.
    pub fn function_object_untouched(&self, tree: &mut JsTree, function: NodeId, exempt: &[NodeId]) -> bool {
        self.function_use(tree, function, &node_set(exempt)) == FunctionUse::InPlace
    }

    /// `function_conversion_untouched`.
    pub fn function_conversion_untouched(&self, tree: &mut JsTree, function: NodeId, exempt: &[NodeId]) -> bool {
        let used = self.function_use(tree, function, &node_set(exempt));
        if used == FunctionUse::InPlace {
            return true;
        }
        let root = self.model().root;
        if tree.tree_root(function) != root {
            return false;
        }
        let installs = self.conversion_installs(tree);
        if installs.is_none() {
            self.asked_on_a_moved_tree();
        }
        if installs.is_some() && used == FunctionUse::Conversion {
            return false;
        }
        if let Some(installs) = &installs {
            if installs.may_reach(self, function) {
                return false;
            }
        }
        let version = tree.tree_version(root);
        if installs.is_some() && self.records.settled(version) {
            return true;
        }
        self.records.defer(version);
        false
    }

    /// `function_keeps_its_name`.
    pub fn function_keeps_its_name(&self, tree: &mut JsTree, function: NodeId) -> bool {
        let root = self.model().root;
        if tree.tree_root(function) != root {
            return false;
        }
        let installs = self.name_installs(tree);
        match &installs {
            None => self.asked_on_a_moved_tree(),
            Some(installs) => {
                if installs.may_reach(self, function) {
                    return false;
                }
            }
        }
        let version = tree.tree_version(root);
        if installs.is_some() && self.records.settled(version) {
            return true;
        }
        self.records.defer(version);
        false
    }

    /// `_asked_on_a_moved_tree`.
    fn asked_on_a_moved_tree(&self) {
        read_path::<JsModel, _>(ReadKind::Whole, None, &[], || ())
    }

    /// `_function_use`: `spared` is a sorted, deduplicated set of nodes.
    pub fn function_use(&self, tree: &mut JsTree, function: NodeId, spared: &[NodeId]) -> FunctionUse {
        let spared = spared.to_vec();
        framed(tree, 2, FunctionUse::Touched, |tree| {
            answer_in(&self.answers.function_uses, (function, spared.clone()), |_| self.compute_function_use(tree, function, &spared))
        })
    }

    fn compute_function_use(&self, tree: &mut JsTree, function: NodeId, spared: &[NodeId]) -> FunctionUse {
        noted_node(ReadKind::Callee, function);
        framed(tree, 2, FunctionUse::Touched, |tree| {
            if let Some(parent) = tree.parent(function) {
                self.model().read_around(tree, parent);
            }
            let mut used = FunctionUse::InPlace;
            if self.model().reached_without_its_name(tree, function) {
                used = FunctionUse::Touched;
            }
            if let Js::FunctionExpression { id: Some(id), .. } = tree.kind(function) {
                let id = *id;
                if matches!(tree.kind(id), Js::Identifier { .. }) {
                    let own = self.model().binding_of(tree, id);
                    match own {
                        None => used = used.max(FunctionUse::Touched),
                        Some(own) => used = used.max(self.name_use(tree, own, spared, 0)),
                    }
                }
            }
            if matches!(tree.kind(function), Js::FunctionDeclaration { .. }) {
                let names = self.model().function_names(tree, function);
                let Some(names) = names else { return used.max(FunctionUse::Touched) };
                let mut spared_too = spared.to_vec();
                spared_too.push(function);
                let spared_too = node_set(&spared_too);
                let bindings = names.bindings(&self.model().arena);
                for binding in bindings {
                    used = used.max(self.name_use(tree, binding, &spared_too, 0));
                }
                return used;
            }
            if let Some(method) = self.method_use(tree, function) {
                return used.max(method);
            }
            let name = self.model().name_holding(tree, function);
            if let Some(name) = name {
                return used.max(self.name_use(tree, name, spared, 0));
            }
            used.max(self.function_read_use(tree, function, 0))
        })
    }

    /// `_name_use`.
    pub fn name_use(&self, tree: &mut JsTree, name: BindingId, spared: &[NodeId], depth: usize) -> FunctionUse {
        framed(tree, 3, FunctionUse::Touched, |tree| {
            answer_in(&self.answers.name_uses, (name, depth, spared.to_vec()), |_| self.compute_name_use(tree, name, spared, depth))
        })
    }

    fn compute_name_use(&self, tree: &mut JsTree, name: BindingId, spared: &[NodeId], depth: usize) -> FunctionUse {
        noted(ReadKind::References, name);
        framed(tree, 2, FunctionUse::Touched, |tree| {
            let mut used = FunctionUse::InPlace;
            let reads = {
                let model = self.model();
                if model.reached_without_a_read(tree, name) {
                    used = FunctionUse::Touched;
                }
                model.read_around_the_reads_of(tree, name);
                model.reads_of(name)
            };
            for read in reads {
                if spared.contains(&read) {
                    continue;
                }
                used = used.max(self.function_read_use(tree, read, depth));
                if used == FunctionUse::Conversion {
                    break;
                }
            }
            used
        })
    }

    /// `_method_use`.
    fn method_use(&self, tree: &mut JsTree, function: NodeId) -> Option<FunctionUse> {
        let parent = enclosing_operator(tree, function)?;
        let Js::Property { value, kind, .. } = tree.kind(parent) else { return None };
        if strip_parens(tree, *value) != Some(function) {
            return None;
        }
        let kind = *kind;
        let key = key_text(tree, parent);
        let holder = tree.parent(parent);
        let holder = match (kind, &key, holder) {
            (PropertyKind::Init, Some(_), Some(h)) if matches!(tree.kind(h), Js::ObjectExpression { .. }) => h,
            _ => return Some(FunctionUse::Touched),
        };
        let key = key.unwrap();
        let Some(declarator) = enclosing_operator(tree, holder) else { return Some(FunctionUse::Touched) };
        let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return Some(FunctionUse::Touched) };
        let (id, init) = (*id, *init);
        if strip_parens(tree, init) != Some(holder) || !id.is_some_and(|i| matches!(tree.kind(i), Js::Identifier { .. })) {
            return Some(FunctionUse::Touched);
        }
        let binding = {
            let model = self.model();
            let Some(binding) = model.binding_of(tree, id.unwrap()) else { return Some(FunctionUse::Touched) };
            if strip_parens(tree, model.singular_value(tree, Some(binding))) != Some(holder) {
                return Some(FunctionUse::Touched);
            }
            binding
        };
        if !self.binding_is_immutable_container(tree, binding, None, None, false) || self.model().reflection_can_reach(tree, binding) {
            return Some(FunctionUse::Touched);
        }
        let mut used = FunctionUse::InPlace;
        let names: &[&str] = &[key.as_str()];
        let reads = {
            let model = self.model();
            let reads = model.reads_of(binding);
            model.read_around_the_reads_of(tree, binding);
            reads
        };
        for read in reads {
            let Some(member) = enclosing_member_access(tree, read) else {
                used = used.max(FunctionUse::Touched);
                continue;
            };
            if key_may_be(tree, member, names) {
                used = used.max(self.function_read_use(tree, member, 0));
            }
        }
        Some(used)
    }

    /// `_function_read_use`.
    fn function_read_use(&self, tree: &mut JsTree, read: NodeId, depth: usize) -> FunctionUse {
        framed(tree, 1, FunctionUse::Touched, |tree| {
            let Some(parent) = enclosing_operator(tree, read) else { return FunctionUse::Touched };
            let kind = tree.kind(parent).clone();
            let in_place = match &kind {
                Js::CallExpression { .. } => return self.call_use(tree, parent, read, depth),
                Js::VariableDeclarator { .. } | Js::AssignmentExpression { .. } => {
                    if depth >= FUNCTION_FOLLOW_LIMIT {
                        return FunctionUse::Touched;
                    }
                    let alias = self.model().name_holding(tree, read);
                    let Some(alias) = alias else { return FunctionUse::Touched };
                    return self.name_use(tree, alias, &[], depth + 1);
                }
                Js::MemberExpression { .. } => return self.member_use(tree, parent, read),
                Js::TaggedTemplateExpression { tag, .. } => strip_parens(tree, *tag) == Some(read),
                Js::BinaryExpression { operator, right, .. } => operator != "instanceof" || strip_parens(tree, *right) == Some(read),
                Js::UnaryExpression { operator, .. } => UNARY_OPERATORS_READING_A_FUNCTION.contains(&operator.as_str()),
                Js::TemplateLiteral { .. } => {
                    !matches!(tree.parent(parent).map(|p| tree.kind(p)), Some(Js::TaggedTemplateExpression { .. }))
                }
                other => match tested_form_test(other) {
                    Some(test) => strip_parens(tree, test) == Some(read),
                    None => false,
                },
            };
            if in_place {
                FunctionUse::InPlace
            } else {
                FunctionUse::Touched
            }
        })
    }

    /// `_call_use`.
    fn call_use(&self, tree: &mut JsTree, call: NodeId, read: NodeId, depth: usize) -> FunctionUse {
        framed(tree, 1, FunctionUse::Touched, |tree| {
            let callee = strip_parens(tree, call_callee(tree, call));
            if callee == Some(read) {
                return FunctionUse::InPlace;
            }
            if installers_read(tree, call).iter().any(|(member, _)| key_text(tree, *member).is_none()) {
                return FunctionUse::Conversion;
            }
            let Some(installs) = self.conversion_installs(tree) else { return FunctionUse::Conversion };
            let installers = installs.installers_of_call(tree, self, call);
            if !installers.is_empty() {
                let arguments = call_arguments(tree, call).to_vec();
                for (target, argument) in arguments.into_iter().enumerate() {
                    let argument = strip_parens(tree, Some(argument));
                    if argument.is_some_and(|a| matches!(tree.kind(a), Js::SpreadElement { .. })) {
                        break;
                    }
                    if argument == Some(read) {
                        let mut uses: Vec<FunctionUse> = Vec::new();
                        for installer in &installers {
                            let u = self.install_use(tree, &installs, call, installer, target as i64);
                            if !uses.contains(&u) {
                                uses.push(u);
                            }
                        }
                        if uses.contains(&FunctionUse::Conversion) || uses.len() > 1 {
                            return FunctionUse::Conversion;
                        }
                        return uses.pop().unwrap();
                    }
                }
                return FunctionUse::Conversion;
            }
            if self.trusted_intrinsic(tree, call_callee(tree, call)).as_deref() == Some("String") {
                return FunctionUse::InPlace;
            }
            self.parameter_use(tree, call, read, depth)
        })
    }

    /// `_member_use`.
    fn member_use(&self, tree: &mut JsTree, member: NodeId, read: NodeId) -> FunctionUse {
        let Js::MemberExpression { object, property, computed, .. } = tree.kind(member).clone() else { return FunctionUse::Touched };
        if strip_parens(tree, object) != Some(read) {
            return FunctionUse::Touched;
        }
        if is_member_write_target(tree, member) {
            let governor = enclosing_operator(tree, member);
            if matches!(governor.map(|g| tree.kind(g)), Some(Js::UnaryExpression { operator, .. }) if operator == "delete") {
                return FunctionUse::Touched;
            }
            if let Some(installs) = self.conversion_installs(tree) {
                if installs.spells_member_key(tree, self, property, computed) == Some(false) {
                    return FunctionUse::Touched;
                }
            }
            return FunctionUse::Conversion;
        }
        let key = key_text(tree, member);
        let call = enclosing_operator(tree, member);
        if let Some(call) = call {
            if let Js::CallExpression { callee, .. } = tree.kind(call) {
                if strip_parens(tree, *callee) == Some(member) {
                    let Some(key) = &key else { return FunctionUse::Conversion };
                    if key_is(tree, member, RECEIVER_INSTALL_METHODS, &no_is_stricter()) {
                        let installs = self.conversion_installs(tree);
                        return self.install_use_of(tree, installs.as_deref(), call, key, -1);
                    }
                }
            }
        }
        if key_is(tree, member, FUNCTION_KEYS_READ_IN_PLACE, &no_is_stricter()) {
            return FunctionUse::InPlace;
        }
        FunctionUse::Touched
    }

    /// `_install_use`.
    fn install_use(&self, tree: &mut JsTree, installs: &ConversionInstalls, call: NodeId, installer: &str, target: i64) -> FunctionUse {
        self.install_use_of(tree, Some(installs), call, installer, target)
    }

    fn install_use_of(&self, tree: &mut JsTree, installs: Option<&ConversionInstalls>, call: NodeId, installer: &str, target: i64) -> FunctionUse {
        if let Some(installs) = installs {
            if installs.install_spelled(tree, self, call, installer, target) == Some(false) {
                return FunctionUse::Touched;
            }
        }
        FunctionUse::Conversion
    }

    /// `_parameter_use`.
    fn parameter_use(&self, tree: &mut JsTree, call: NodeId, read: NodeId, depth: usize) -> FunctionUse {
        framed(tree, 1, FunctionUse::Touched, |tree| {
            if depth >= FUNCTION_FOLLOW_LIMIT {
                return FunctionUse::Touched;
            }
            let Some(callee) = self.unambiguous_callee(tree, call) else { return FunctionUse::Touched };
            let params = tree.kind(callee).function_params().unwrap_or(&[]).to_vec();
            if !params.iter().all(|p| matches!(tree.kind(*p), Js::Identifier { .. })) {
                return FunctionUse::Touched;
            }
            let mut position = None;
            for (index, argument) in call_arguments(tree, call).iter().enumerate() {
                if matches!(tree.kind(*argument), Js::SpreadElement { .. }) {
                    return FunctionUse::Touched;
                }
                if strip_parens(tree, Some(*argument)) == Some(read) {
                    position = Some(index);
                    break;
                }
            }
            let Some(position) = position else { return FunctionUse::Touched };
            let mut used = FunctionUse::InPlace;
            if self.callee_uses_arguments(tree, callee) {
                used = self.element_use(tree, callee, position, depth);
            }
            if position >= params.len() || used == FunctionUse::Conversion {
                return used;
            }
            let param = params[position];
            let binding = if matches!(tree.kind(param), Js::Identifier { .. }) { self.model().binding_of(tree, param) } else { None };
            let Some(binding) = binding else { return FunctionUse::Touched };
            used.max(self.name_use(tree, binding, &[], depth + 1))
        })
    }

    /// `_element_use`.
    fn element_use(&self, tree: &mut JsTree, callee: NodeId, position: usize, depth: usize) -> FunctionUse {
        framed(tree, 1, FunctionUse::Touched, |tree| {
            let reads = {
                let model = self.model();
                let own = own_arguments_binding(tree, &model, callee);
                let Some(own) = own else { return FunctionUse::Touched };
                if model.reflection_can_reach(tree, own) || !arguments_reads_only_elements(tree, &model.arena[own]) {
                    return FunctionUse::Touched;
                }
                model.arena[own].reads.clone()
            };
            let mut used = FunctionUse::Touched;
            for reference in reads {
                let Some(element) = enclosing_operator(tree, reference) else { continue };
                if !matches!(tree.kind(element), Js::MemberExpression { .. }) {
                    continue;
                }
                let positions = element_positions(tree, element);
                if positions.is_none_or(|p| p.contains(&(position as u64))) {
                    used = used.max(self.function_read_use(tree, element, depth + 1));
                }
                if used == FunctionUse::Conversion {
                    break;
                }
            }
            used
        })
    }

    /// `call_names_an_unwritten_builtin`.
    pub fn call_names_an_unwritten_builtin(&self, tree: &mut JsTree, node: NodeId, receiver_type: Option<&str>) -> bool {
        framed(tree, 1, false, |tree| {
            let Some(callee) = strip_parens(tree, call_callee(tree, node)) else { return false };
            match tree.kind(callee) {
                Js::Identifier { .. } => return self.intrinsic_name_unwritten(tree, Some(callee)).is_some(),
                Js::MemberExpression { .. } => {}
                _ => return false,
            }
            let Js::MemberExpression { object, .. } = tree.kind(callee) else { return false };
            let Some(base) = strip_parens(tree, *object) else { return receiver_type.is_some_and(|t| self.prototype_name_unwritten(t)) };
            match tree.kind(base) {
                Js::Identifier { .. } => return self.intrinsic_name_unwritten(tree, Some(base)).is_some(),
                Js::CallExpression { .. } => return self.call_names_an_unwritten_builtin(tree, base, None),
                _ => {}
            }
            if let Some(literal_type) = literal_receiver_type(tree.kind(base)) {
                return self.prototype_name_unwritten(literal_type);
            }
            match receiver_type {
                None => false,
                Some(t) => self.prototype_name_unwritten(t),
            }
        })
    }

    /// `_is_trusted_global_read`.
    pub fn is_trusted_global_read(&self, tree: &JsTree, member: NodeId) -> bool {
        let Js::MemberExpression { object, computed, .. } = tree.kind(member) else { return false };
        if !self.global_pristine() || *computed || object.is_none() {
            return false;
        }
        if !key_is(tree, member, &GlobalDataProperties, &no_is_stricter()) {
            return false;
        }
        self.base_is_global_object(tree, object.unwrap())
    }

    /// `_base_is_global_object`.
    pub fn base_is_global_object(&self, tree: &JsTree, node: NodeId) -> bool {
        if let Js::Identifier { name, .. } = tree.kind(node) {
            if name == "globalThis" {
                let model = self.model();
                return model.lookup(tree, name, model.scope_of(node), false, &[]).is_none();
            }
        }
        false
    }

    /// `member_read_getter_free`.
    pub fn member_read_getter_free(
        &self,
        tree: &mut JsTree,
        member: NodeId,
        established: Option<&mut dyn FnMut(&mut JsTree, BindingId, NodeId) -> bool>,
    ) -> bool {
        if self.getter_free_read(tree, member, None) {
            return true;
        }
        let Some(established) = established else { return false };
        if let Some(binding) = self.trusted_global_alias_read(tree, member) {
            if established(tree, binding, member) {
                return true;
            }
        }
        self.typed_local_function_read(tree, member, established)
    }

    /// `_typed_local_function_read`.
    fn typed_local_function_read(&self, tree: &mut JsTree, member: NodeId, established: &mut dyn FnMut(&mut JsTree, BindingId, NodeId) -> bool) -> bool {
        let Js::MemberExpression { object, computed, .. } = tree.kind(member) else { return false };
        let (object, computed) = (*object, *computed);
        if computed || key_text(tree, member).is_none() || self.with_assumed_keys(|keys| is_poison_pill_property(tree, member, keys)) {
            return false;
        }
        let Some(base) = object else { return false };
        if !matches!(tree.kind(base), Js::Identifier { .. }) {
            return false;
        }
        let (binding, value_type) = {
            let model = self.model();
            let Some(binding) = model.resolve(tree, base) else { return false };
            if model.reflection_can_reach(tree, binding) {
                return false;
            }
            let value = model.singular_value(tree, Some(binding));
            let Some(value_type) = value.and_then(|v| function_type_name(tree.kind(v))) else { return false };
            (binding, value_type)
        };
        if !self.read_chain_intact(tree, value_type, None) {
            return false;
        }
        if !self.binding_is_immutable_container(tree, binding, None, None, false) {
            return false;
        }
        established(tree, binding, member)
    }

    /// `_trusted_global_alias_read`.
    pub fn trusted_global_alias_read(&self, tree: &mut JsTree, member: NodeId) -> Option<BindingId> {
        let Js::MemberExpression { object, computed, .. } = tree.kind(member) else { return None };
        let (object, computed) = (*object, *computed);
        if !self.global_pristine() || computed {
            return None;
        }
        if !key_is(tree, member, &GlobalDataProperties, &no_is_stricter()) {
            return None;
        }
        let base = object?;
        let Js::Identifier { name, .. } = tree.kind(base) else { return None };
        if GLOBAL_OBJECT_ALIASES.contains(name.as_str()) {
            return None;
        }
        let binding = {
            let model = self.model();
            let binding = model.resolve(tree, base)?;
            if model.reflection_can_reach(tree, binding) {
                return None;
            }
            binding
        };
        if self.intrinsic_held_by(tree, binding) == Some(Intrinsic::GlobalObject) {
            Some(binding)
        } else {
            None
        }
    }

    /// `_base_is_safe`.
    pub fn base_is_safe(&self, tree: &JsTree, node: NodeId) -> bool {
        if container_literal_access_is_plain(tree, Some(node)) {
            return true;
        }
        match tree.kind(node) {
            Js::StringLiteral { .. } | Js::NumericLiteral { .. } | Js::BooleanLiteral { .. } => true,
            Js::Identifier { .. } => {
                if self.base_is_global_object(tree, node) {
                    return true;
                }
                if matches!(self.intrinsic_of_flat(tree, Some(node)), Some(Intrinsic::Named(_))) {
                    return true;
                }
                let model = self.model();
                let Some(binding) = model.resolve(tree, node) else { return false };
                let b = &model.arena[binding];
                if b.supplied_by_host && !b.may_be_absent {
                    return model.holds_what_the_host_passed(tree, binding);
                }
                drop(model);
                self.holds_its_rest_array(tree, binding)
            }
            _ => false,
        }
    }

    /// `_holds_its_rest_array`.
    pub fn holds_its_rest_array(&self, tree: &JsTree, binding: BindingId) -> bool {
        noted(ReadKind::Values, binding);
        self.is_rest_param(tree, binding) && self.model().arena[binding].writes.is_empty()
    }

    /// `_base_getter_safe`.
    pub fn base_getter_safe(&self, tree: &JsTree, node: NodeId, region: Option<&[NodeId]>) -> bool {
        let Some(inner) = strip_parens(tree, Some(node)) else { return false };
        if let Some(value_type) = literal_read_type(tree.kind(inner)) {
            if self.literal_declares_accessor(tree, inner) {
                return false;
            }
            return self.read_chain_intact(tree, value_type, region);
        }
        if matches!(tree.kind(inner), Js::Identifier { .. }) && matches!(self.intrinsic_of_flat(tree, Some(inner)), Some(Intrinsic::Named(_))) {
            return self.prototypes_intact(tree, "Object", &INTRINSIC_CHAIN_ROOTS, region);
        }
        false
    }

    /// `_literal_declares_accessor`.
    pub fn literal_declares_accessor(&self, tree: &JsTree, node: NodeId) -> bool {
        if !matches!(tree.kind(node), Js::ObjectExpression { .. } | Js::ArrayExpression { .. }) {
            return false;
        }
        !container_literal_access_is_plain(tree, Some(node))
    }

    /// `_getter_free_read`.
    pub fn getter_free_read(&self, tree: &JsTree, member: NodeId, region: Option<&[NodeId]>) -> bool {
        if self.with_assumed_keys(|keys| is_poison_pill_property(tree, member, keys)) {
            return false;
        }
        if let Js::MemberExpression { object: Some(object), .. } = tree.kind(member) {
            if self.base_getter_safe(tree, *object, region) {
                return true;
            }
        }
        self.is_trusted_global_read(tree, member)
    }

    /// `getter_free_read_dropped_with`.
    pub fn getter_free_read_dropped_with(&self, tree: &mut JsTree, member: NodeId, region: &[NodeId]) -> bool {
        if !region.iter().any(|root| member == *root || tree.is_descendant_of(member, *root)) {
            return self.member_read_getter_free(tree, member, None);
        }
        self.getter_free_read(tree, member, Some(region))
    }
}

#[cfg(test)]
mod tests;
