//! A port of `refinery.lib.scripts.js.deobfuscation.cff.statemachine`: recover original code from
//! functions flattened into a state machine. The body of a function is replaced by a call of a
//! machine function, a `while`/`switch` loop whose discriminant is the sum of its state, and each
//! case changes the state by relative stores. The machine is a generator function whose state is
//! several variables, or a plain function whose state is one array of numbers.
//!
//! The Python module is split into part files in the order of the reference:
//!
//! | part | Python lines | content |
//! |---|---|---|
//! | `mod.rs` | 155-480, 5602-6048 | values, flags, the match, `_Env`, `_Calls`, designs, the pass |
//! | `matching.rs` | 484-1745 | evaluation, matchers, call sites, wrappers |
//! | `blocks.rs` | 1748-2541 | the switch as blocks and transitions |
//! | `structure.rs` | 2543-3268, 4048-4176 | the graph of a run and its structuring |
//! | `scope.rs` | 3271-4046 | scope keys, scoping, substitution, qualification, returns |
//! | `wrappers.rs` | 4178-5205 | activations, wrappers, argument stores, declarations |
//! | `checks.rs` | 5208-5600 | the checks that the scaffolding is private |
//!
//! Node identity (`id(node)`) is `NodeId`; the identity of a block (`id(block)`, the key of a
//! node of the graph of a run) is its index in the block arena of the machine. Sets of those keys
//! are only tested for membership by the reference, so their iteration order (that of memory
//! addresses in Python) never shows. Frames are counted for the recursive functions that take the
//! tree mutably; the read-only recursive helpers (`_collect_sum_idents`, `_is_inert`,
//! `_collect_assignment_targets`) count none.

mod blocks;
mod checks;
mod matching;
mod scope;
mod structure;
mod wrappers;

use std::cell::RefCell;
use std::rc::Rc;

use indexmap::IndexMap;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::js::analysis::cache::ModelCache;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::model::JsModel;
use crate::scripts::js::analysis::reads::{apart, NotedAnswers};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::admission::CallAdmission;
use crate::scripts::js::deobfuscation::helpers::{
    pinned_renewal_pending, pinned_unit_run, property_absent_from_written_chain, PinnedState, PinnedTransformer, PinnedUnitTransformer,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::numbers::is_negative_zero;
use crate::scripts::js::strict::keeping_directives;
use crate::scripts::js::values::{binary_op, js_strict_equal, to_boolean, Value};

use self::blocks::*;
use self::checks::*;
use self::matching::*;
use self::scope::*;
use self::structure::*;
use self::wrappers::*;

// ------------------------------------------------------------------------------------------------
// Values (Python lines 155-480)
// ------------------------------------------------------------------------------------------------

/// `_Value`: what a run of the machine computes: a number, a boolean, a string, an array of
/// numbers (`tuple[float, ...]`, the state of the design whose state is one array), or
/// `undefined` (`_UNDEFINED`), which a case test reads from a routing slot no store has filled.
/// A state variable (`_StateValue`) holds a number or an array.
#[derive(Clone, Debug)]
pub(crate) enum SmValue {
    Number(f64),
    Bool(bool),
    Str(String),
    Array(Rc<Vec<f64>>),
    Undefined,
}

impl SmValue {
    pub(crate) fn is_array(&self) -> bool {
        matches!(self, SmValue::Array(_))
    }
}

/// `_StateEnv`: the value of every state variable by name.
pub(crate) type StateEnv = IndexMap<String, SmValue>;

/// `_SlotPath`: the names along a chain of property accesses under static keys.
pub(crate) type SlotPath = Vec<String>;

/// `_Slots`: the value of each routing slot whose value is known.
pub(crate) type Slots = IndexMap<SlotPath, SmValue>;

/// The test of `absent` that the checks hand around: whether a plain object that does not own a
/// key reads `undefined` under it (`JsStateMachineUnflattening._provably_absent`).
pub(crate) type Absent<'a> = &'a mut dyn FnMut(&mut JsTree, &str) -> bool;

/// `_MAX_BLOCKS`: the most blocks the recovery reads for one run of a machine.
pub(crate) const MAX_BLOCKS: usize = 2000;

/// `_FlagVariable` / `_FlagProperty`: the flag the call of a machine resets and its guard reads,
/// held by a variable of the function that holds the call, or by the property `key` of the
/// object a variable `holder` of that function holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Flag {
    Variable(String),
    Property { holder: String, key: String },
}

impl Flag {
    pub(crate) fn base(&self) -> &str {
        match self {
            Flag::Variable(name) => name,
            Flag::Property { holder, .. } => holder,
        }
    }

    pub(crate) fn spelled_by(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        let Some(node) = node else { return false };
        match self {
            Flag::Variable(name) => matches!(tree.kind(node), Js::Identifier { name: spelled, .. } if spelled == name),
            Flag::Property { holder, key } => {
                matches!(tree.kind(node), Js::MemberExpression { .. })
                    && slot_path(tree, node).is_some_and(|path| path.len() == 2 && path[0] == *holder && path[1] == *key)
            }
        }
    }
}

/// `_CallSiteInfo`.
pub(crate) struct CallSiteInfo {
    pub initial_state: Vec<SmValue>,
    pub flag: Option<Flag>,
    pub result_var: Option<String>,
    pub scaffolding_end: usize,
    pub returns_value: bool,
    pub guarded: bool,
    pub undefined_reads: Vec<NodeId>,
    pub initial_args: Vec<NodeId>,
    pub call_index: usize,
    pub reset: bool,
}

/// `_WrapperFunctionInfo`.
pub(crate) struct WrapperFunctionInfo {
    pub initial_state: Vec<SmValue>,
    pub rest_param_name: Option<String>,
    pub scope_arg: NodeId,
    /// The names the call of the wrapper reads the machine through: its callee, and the `runtime`
    /// it hands on where the design has one.
    pub machine_reads: Vec<NodeId>,
}

/// `_SMRawAssignment`: a single unevaluated state variable assignment `name op= rhs`.
#[derive(Clone, Debug)]
pub(crate) struct RawAssignment {
    pub name: String,
    pub operator: String,
    pub rhs: NodeId,
    pub node: NodeId,
    pub index: Option<NodeId>,
}

/// The transitions (`_SMLinearTransition`, `_SMConditionalTransition`, `_SMGuardedTransition`,
/// `_SMExitTransition`).
#[derive(Clone, Debug)]
pub(crate) enum Transition {
    Linear(Vec<RawAssignment>),
    Conditional {
        condition: NodeId,
        true_assignments: Vec<RawAssignment>,
        false_assignments: Vec<RawAssignment>,
        true_prefix: Vec<NodeId>,
        false_prefix: Vec<NodeId>,
    },
    Guarded {
        guards: Vec<(NodeId, Vec<RawAssignment>)>,
        assignments: Vec<RawAssignment>,
    },
    Exit,
}

/// `_SMBlock`: a single state in the machine.
#[derive(Clone, Debug)]
pub(crate) struct SmBlock {
    pub payload: Vec<NodeId>,
    pub transition: Transition,
    pub routing_stores: Vec<(SlotPath, SmValue)>,
}

/// The designs (`_Design`, `_GeneratorDesign`, `_ArrayDesign`; `_DESIGNS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Design {
    Generator,
    Array,
}

pub(crate) const DESIGNS: [Design; 2] = [Design::Generator, Design::Array];

impl Design {
    /// `runs_helpers`.
    pub(crate) fn runs_helpers(self) -> bool {
        self == Design::Array
    }

    /// `match`.
    pub(crate) fn matches(self, tree: &mut JsTree, body: &[NodeId], idx: usize) -> Option<MachineMatch> {
        match self {
            Design::Generator => match_generator_cff(tree, body, idx, self),
            Design::Array => match_array_machine(tree, body, idx, self),
        }
    }

    /// `read_start`.
    pub(crate) fn read_start(self, tree: &mut JsTree, matched: &mut MachineMatch) -> bool {
        match self {
            Design::Generator => true,
            Design::Array => {
                let env = Env { states: StateEnv::new(), slots: Slots::new(), calls: matched.calls.clone() };
                let Some(SmValue::Array(entry)) = eval_expr(tree, Some(matched.initial_args[0]), &env) else {
                    return false;
                };
                matched.initial_state = vec![SmValue::Array(entry)];
                true
            }
        }
    }

    /// `wrapper`.
    pub(crate) fn wrapper(self, tree: &mut JsTree, node: NodeId, matched: &MachineMatch) -> Option<WrapperFunctionInfo> {
        match self {
            Design::Generator => detect_wrapper_function(tree, node, &matched.machine_names, matched.state_var_names.len()),
            Design::Array => detect_plain_wrapper(tree, node, matched),
        }
    }
}

/// `_MachineMatch`.
#[derive(Clone)]
pub(crate) struct MachineMatch {
    pub machine: NodeId,
    pub machine_names: Vec<String>,
    pub design: Design,
    pub state_var_names: Vec<String>,
    pub initial_state: Vec<SmValue>,
    pub end_state: f64,
    pub loop_sum: NodeId,
    pub switch_stmt: NodeId,
    pub switch_label: Option<String>,
    pub scope_param_name: Option<String>,
    pub arg_var_name: Option<String>,
    pub flag: Option<Flag>,
    pub result_var: Option<String>,
    pub machine_index: usize,
    pub scaffolding_end: usize,
    pub with_redirect_var: Option<String>,
    pub routed: bool,
    pub returns_value: bool,
    pub guarded: bool,
    pub scope_default_props: Vec<String>,
    pub scope_default_inits: IndexMap<String, NodeId>,
    pub scope_prop_names: indexmap::IndexSet<String>,
    pub namespaces: indexmap::IndexSet<String>,
    pub namespace_homes: IndexMap<String, Vec<String>>,
    pub undefined_reads: Vec<NodeId>,
    pub runtime_name: Option<String>,
    pub initial_args: Vec<NodeId>,
    pub calls: Option<Rc<RefCell<Calls>>>,
    /// `-1` in the reference where the call stands right behind the machine.
    pub call_index: Option<usize>,
    pub reset: bool,
}

impl MachineMatch {
    /// The fields `_MachineMatch` defaults.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        machine: NodeId,
        machine_names: Vec<String>,
        design: Design,
        state_var_names: Vec<String>,
        initial_state: Vec<SmValue>,
        end_state: f64,
        loop_sum: NodeId,
        switch_stmt: NodeId,
        switch_label: Option<String>,
        scope_param_name: Option<String>,
        arg_var_name: Option<String>,
        flag: Option<Flag>,
        result_var: Option<String>,
        machine_index: usize,
        scaffolding_end: usize,
    ) -> MachineMatch {
        MachineMatch {
            machine,
            machine_names,
            design,
            state_var_names,
            initial_state,
            end_state,
            loop_sum,
            switch_stmt,
            switch_label,
            scope_param_name,
            arg_var_name,
            flag,
            result_var,
            machine_index,
            scaffolding_end,
            with_redirect_var: None,
            routed: false,
            returns_value: false,
            guarded: false,
            scope_default_props: Vec::new(),
            scope_default_inits: IndexMap::new(),
            scope_prop_names: indexmap::IndexSet::new(),
            namespaces: indexmap::IndexSet::new(),
            namespace_homes: IndexMap::new(),
            undefined_reads: Vec::new(),
            runtime_name: None,
            initial_args: Vec::new(),
            calls: None,
            call_index: None,
            reset: false,
        }
    }

    pub(crate) fn names_machine(&self, name: &str) -> bool {
        self.machine_names.iter().any(|n| n == name)
    }

    /// `call_start`: the index of the first statement of the call site.
    pub(crate) fn call_start(&self) -> usize {
        self.call_index.unwrap_or(self.machine_index + 1)
    }

    /// `removed`: the statements of `body` the recovery removes: the machine and its call site.
    pub(crate) fn removed(&self, body: &[NodeId]) -> Vec<NodeId> {
        let mut removed = vec![body[self.machine_index]];
        let start = self.call_start();
        let end = (self.scaffolding_end + 1).min(body.len());
        if start < end {
            removed.extend_from_slice(&body[start..end]);
        }
        removed
    }

    /// `qualifies_namespaces`.
    pub(crate) fn qualifies_namespaces(&self) -> bool {
        self.with_redirect_var.is_some() && self.scope_default_props.len() == 1
    }
}

/// `_Env`: what a run of the machine reads when it picks the next case.
#[derive(Clone)]
pub(crate) struct Env {
    pub states: StateEnv,
    pub slots: Slots,
    pub calls: Option<Rc<RefCell<Calls>>>,
}

impl Env {
    pub(crate) fn of_states(states: StateEnv) -> Env {
        Env { states, slots: Slots::new(), calls: None }
    }

    pub(crate) fn empty() -> Env {
        Env::of_states(StateEnv::new())
    }

    /// `same_as`.
    pub(crate) fn same_as(&self, other: &Env) -> bool {
        self.states.len() == other.states.len()
            && self.states.keys().all(|k| other.states.contains_key(k))
            && self.slots.len() == other.slots.len()
            && self.slots.keys().all(|k| other.slots.contains_key(k))
            && self.states.iter().all(|(name, value)| same_value(value, &other.states[name]))
            && self.slots.iter().all(|(path, value)| same_value(value, &other.slots[path]))
    }
}

/// `_as_value`.
pub(crate) fn as_value(value: &SmValue) -> Value {
    match value {
        SmValue::Number(n) => Value::Number(*n),
        SmValue::Bool(b) => Value::Bool(*b),
        SmValue::Str(s) => Value::Str(s.clone()),
        SmValue::Undefined => Value::Undefined,
        SmValue::Array(_) => unreachable!("an array is never handed to the value domain"),
    }
}

/// `_is_truthy`.
pub(crate) fn is_truthy(value: &SmValue) -> bool {
    if value.is_array() {
        return true;
    }
    to_boolean(&as_value(value))
}

/// `_strictly_equal`.
pub(crate) fn strictly_equal(a: &SmValue, b: &SmValue) -> Option<bool> {
    if a.is_array() || b.is_array() {
        return if a.is_array() && b.is_array() { None } else { Some(false) };
    }
    Some(js_strict_equal(&as_value(a), &as_value(b)))
}

/// `_operated`.
pub(crate) fn operated(tree: &mut JsTree, operator: &str, left: &SmValue, right: &SmValue) -> Option<SmValue> {
    if left.is_array() || right.is_array() {
        if operator != "===" && operator != "!==" {
            return None;
        }
        let equal = strictly_equal(left, right)?;
        return Some(SmValue::Bool(equal == (operator == "===")));
    }
    let apply = binary_op(operator)?;
    match apply(tree, &as_value(left), &as_value(right)) {
        Ok(Value::Number(n)) => Some(SmValue::Number(n)),
        Ok(Value::Bool(b)) => Some(SmValue::Bool(b)),
        Ok(Value::Str(s)) => Some(SmValue::Str(s)),
        _ => None,
    }
}

/// `_value_key`: a key under which two values are one exactly where SameValue holds of them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ValueKey {
    Array(Vec<ValueKey>),
    Undefined,
    Boolean(bool),
    Str(String),
    NaN,
    Number(u64),
}

pub(crate) fn value_key(value: &SmValue) -> ValueKey {
    match value {
        SmValue::Array(items) => ValueKey::Array(items.iter().map(|x| value_key(&SmValue::Number(*x))).collect()),
        SmValue::Undefined => ValueKey::Undefined,
        SmValue::Bool(b) => ValueKey::Boolean(*b),
        SmValue::Str(s) => ValueKey::Str(s.clone()),
        SmValue::Number(n) if n.is_nan() => ValueKey::NaN,
        // `('number', value, is_negative_zero(value))`: the bits tell -0 from 0 and nothing else.
        SmValue::Number(n) => ValueKey::Number(if is_negative_zero(*n) { n.to_bits() } else { (*n + 0.0).to_bits() }),
    }
}

/// `_same_value`.
pub(crate) fn same_value(a: &SmValue, b: &SmValue) -> bool {
    value_key(a) == value_key(b)
}

/// `_finite_number`.
pub(crate) fn finite_number(value: Option<&SmValue>) -> Option<f64> {
    match value {
        Some(SmValue::Number(n)) if n.is_finite() => Some(*n),
        _ => None,
    }
}

/// `_element`.
pub(crate) fn element(array: &[f64], key: Option<&SmValue>) -> Option<SmValue> {
    let index = finite_number(key)?;
    if index.fract() != 0.0 {
        return None;
    }
    if !(0.0 <= index && index < array.len() as f64) {
        return None;
    }
    Some(SmValue::Number(array[index as usize]))
}

// ------------------------------------------------------------------------------------------------
// The calls of a run (Python lines 5602-5712)
// ------------------------------------------------------------------------------------------------

/// `_Admitted`: the admission of `_Calls` over one effect model, with the callee it found for each
/// call and the value it answered for each call and arguments, each with the notes of what
/// working it out read.
pub(crate) struct Admitted {
    admission: Rc<CallAdmission>,
    effects: Rc<EffectModel>,
    callees: NotedAnswers<NodeId, Option<NodeId>, JsModel>,
    values: NotedAnswers<(NodeId, Vec<ValueKey>), Option<SmValue>, JsModel>,
}

/// `_Calls`: the calls of the program's own functions a run of the machine makes, run by the
/// shared admission on the values the run computes. The admission is held for the effect model
/// it reads, and built again with the effect model that replaces it.
pub(crate) struct Calls {
    models: Shared<ModelCache>,
    script: NodeId,
    admitted: Option<Admitted>,
}

impl Calls {
    pub(crate) fn new(models: Shared<ModelCache>, script: NodeId) -> Calls {
        Calls { models, script, admitted: None }
    }

    /// `_current`.
    fn current(&mut self, tree: &mut JsTree) -> Option<&mut Admitted> {
        let effects = match self.models.with(|c| c.effects(tree)) {
            Ok(effects) => effects,
            Err(error) => {
                tree.fail_with(error);
                return None;
            }
        };
        if tree.failed() {
            return None;
        }
        let stale = self.admitted.as_ref().is_none_or(|admitted| !Rc::ptr_eq(&admitted.effects, &effects));
        if stale {
            let admission = match CallAdmission::new(tree, self.models.clone(), self.script) {
                Ok(admission) => admission,
                Err(error) => {
                    tree.fail_with(error);
                    return None;
                }
            };
            if tree.failed() {
                return None;
            }
            self.admitted = Some(Admitted { admission: Rc::new(admission), effects, callees: NotedAnswers::new(), values: NotedAnswers::new() });
        }
        self.admitted.as_mut()
    }

    /// `iterates_arrays`: whether a spread of an array at `node` yields its elements.
    pub(crate) fn iterates_arrays(&mut self, tree: &mut JsTree, node: NodeId) -> bool {
        let Some(admitted) = self.current(tree) else { return false };
        let admission = admitted.admission.clone();
        match admission.trust_at(tree, node) {
            Some(trust) => trust.chain(tree, "list"),
            None => false,
        }
    }

    /// `__call__`: the value the call `node` gives with `arguments`, or `None`.
    pub(crate) fn call(&mut self, tree: &mut JsTree, node: NodeId, arguments: &[SmValue]) -> Option<SmValue> {
        let admitted = self.current(tree)?;
        let admission = admitted.admission.clone();
        if !admission.holds(tree, node) {
            return None;
        }
        if arguments.iter().filter(|a| a.is_array()).count() > 1 {
            return None;
        }
        let mut values = Vec::new();
        for argument in arguments {
            match argument {
                SmValue::Undefined => return None,
                SmValue::Array(items) => values.push(Value::new_array(items.iter().map(|x| Value::Number(*x)).collect())),
                other => values.push(as_value(other)),
            }
        }
        let function = admitted.callees.answer(node, |_| admission.callee(tree, node))?;
        let key = (node, arguments.iter().map(value_key).collect::<Vec<_>>());
        admitted.values.answer(key, |_| run(tree, &admission, node, function, values, arguments))
    }
}

/// `_run`: the value the admitted call `node` of `function` gives with `values`.
fn run(tree: &mut JsTree, admission: &CallAdmission, node: NodeId, function: NodeId, values: Vec<Value>, arguments: &[SmValue]) -> Option<SmValue> {
    let result = admission.with_interpreter_at(tree, node, |tree, interpreter| interpreter.execute(tree, function, &values))?;
    if tree.failed() {
        return None;
    }
    // InterpreterError, IrreducibleExpression and _ThrowSignal answer `None`; any other exception
    // of the reference is a failure noted on the tree.
    let result = result.ok()?;
    let handed = values;
    if !handed.iter().zip(arguments).all(|(h, a)| left_as_handed(h, a)) {
        return None;
    }
    match result {
        Value::Bool(b) => Some(SmValue::Bool(b)),
        Value::Str(s) => Some(SmValue::Str(s)),
        Value::Number(n) => Some(SmValue::Number(n)),
        Value::Array(items) => {
            let items = items.borrow();
            let mut numbers = Vec::with_capacity(items.len());
            for item in items.iter() {
                match item {
                    Value::Number(n) => numbers.push(*n),
                    _ => return None,
                }
            }
            Some(SmValue::Array(Rc::new(numbers)))
        }
        _ => None,
    }
}

/// `_left_as_handed`.
fn left_as_handed(handed: &Value, argument: &SmValue) -> bool {
    let SmValue::Array(expected) = argument else { return true };
    let Value::Array(items) = handed else { return false };
    let items = items.borrow();
    items.len() == expected.len()
        && items.iter().zip(expected.iter()).all(|(x, y)| match x {
            Value::Number(n) => same_value(&SmValue::Number(*n), &SmValue::Number(*y)),
            _ => false,
        })
}

// ------------------------------------------------------------------------------------------------
// The pass (Python lines 5789-6048)
// ------------------------------------------------------------------------------------------------

/// `_may_be_a_machine`.
fn may_be_a_machine(tree: &JsTree, function: NodeId) -> bool {
    let (params, body) = match tree.kind(function) {
        Js::FunctionDeclaration { params, body, .. } | Js::FunctionExpression { params, body, .. } => (params, body),
        _ => return false,
    };
    let Some(block) = *body else { return false };
    if params.len() < 3 {
        return false;
    }
    let Js::BlockStatement { body: code, .. } = tree.kind(block) else { return false };
    (1..=2).contains(&code.len()) && matches!(tree.kind(code[0]), Js::WhileStatement { .. })
}

/// `_machine_of`: the machine `function` is, with its call site, the statements declaring it and
/// the node holding them.
fn machine_of(tree: &mut JsTree, function: NodeId) -> Option<(NodeId, Vec<NodeId>, MachineMatch)> {
    let mut statement = function;
    if matches!(tree.kind(function), Js::FunctionExpression { .. }) {
        let store = tree.parent(function)?;
        let outer = tree.parent(store)?;
        if !matches!(tree.kind(outer), Js::ExpressionStatement { .. }) {
            return None;
        }
        match held_generator(tree, outer) {
            Some((held, _)) if held == function => {}
            _ => return None,
        }
        statement = outer;
    }
    let parent = tree.parent(statement)?;
    if !matches!(tree.kind(parent), Js::Script { .. } | Js::BlockStatement { .. }) || !is_a_function_body(tree, parent) {
        return None;
    }
    let body: Vec<NodeId> = tree.list(parent, "body").unwrap_or_default().into_iter().flatten().collect();
    let index = body.iter().position(|item| *item == statement)?;
    for design in DESIGNS {
        if let Some(matched) = design.matches(tree, &body, index) {
            return Some((parent, body, matched));
        }
        if tree.failed() {
            return None;
        }
    }
    None
}

/// `JsStateMachineUnflattening`: recover original code from functions flattened into a state
/// machine, one unit of the semantic model at a time, holding the models it reads for a run.
#[derive(Default)]
pub struct JsStateMachineUnflattening {
    state: TransformerState,
    units: UnitState<Js>,
    pinned: PinnedState,
    edited: IndexMap<NodeId, Vec<NodeId>>,
    calls: Option<Rc<RefCell<Calls>>>,
}

impl JsStateMachineUnflattening {
    pub fn new() -> JsStateMachineUnflattening {
        JsStateMachineUnflattening::default()
    }

    /// The transformer class, for the pipeline.
    pub fn spec() -> TransformerSpec<Js> {
        TransformerSpec::new("JsStateMachineUnflattening", || Box::new(JsStateMachineUnflattening::new()))
    }

    /// `_note_edit`: record that the invocation edited `body`, under the script and every function
    /// that holds it, apart from the decision in progress.
    fn note_edit(&mut self, tree: &JsTree, body: NodeId) {
        let _apart = apart::<JsModel>();
        let mut cursor = Some(body);
        while let Some(node) = cursor {
            if matches!(tree.kind(node), Js::Script { .. }) || tree.kind(node).is_function() {
                self.edited.entry(node).or_default().push(body);
            }
            cursor = tree.parent(node);
        }
    }

    /// `_edited_around`.
    fn edited_around(&self, tree: &JsTree, parent: NodeId, removed: &[NodeId]) -> bool {
        let function = if matches!(tree.kind(parent), Js::Script { .. }) { Some(parent) } else { tree.parent(parent) };
        let Some(function) = function else { return false };
        let Some(bodies) = self.edited.get(&function) else { return false };
        bodies.iter().any(|&body| body == parent || !removed.iter().any(|&statement| tree.is_descendant_of(body, statement)))
    }

    /// `_provably_absent`, over the held cache.
    fn provably_absent(models: &Shared<ModelCache>, tree: &mut JsTree, key: &str) -> bool {
        let scan = match models.with(|c| c.intrinsic_writes(tree)) {
            Ok(scan) => scan,
            Err(error) => {
                tree.fail_with(error);
                return false;
            }
        };
        property_absent_from_written_chain(tree, None, "dict", key) && (scan.chain_roots_unwritten("dict") || !scan.key_written("Object", key))
    }

    /// `_recover`.
    fn recover(&mut self, tree: &mut JsTree, function: NodeId) {
        let Some((parent, body, mut matched)) = machine_of(tree, function) else { return };
        let design = matched.design;
        let Some(models) = self.held_models(tree) else { return };
        let removed = matched.removed(&body);
        if self.edited_around(tree, parent, &removed) || design.runs_helpers() && self.calls.is_none() && !self.edited.is_empty() {
            self.renew_models(tree);
            if tree.failed() {
                return;
            }
        }
        if design.runs_helpers() {
            if self.calls.is_none() {
                let root = tree.tree_root(parent);
                let Some(held) = self.held_models(tree) else { return };
                self.calls = Some(Rc::new(RefCell::new(Calls::new(held, root))));
            }
            matched.calls = self.calls.clone();
        }
        if !design.read_start(tree, &mut matched) || tree.failed() {
            return;
        }
        let model = match models.with(|c| c.model(tree)) {
            Ok(model) => model,
            Err(error) => {
                tree.fail_with(error);
                return;
            }
        };
        let absent_models = models.clone();
        let mut absent = move |tree: &mut JsTree, key: &str| Self::provably_absent(&absent_models, tree, key);
        {
            let model = model.borrow();
            if an_observed_copy_may_not_be_made(tree, &model, matched.machine) {
                return;
            }
            if !scaffolding_is_private(tree, &model, &body, &matched, &mut absent) || tree.failed() {
                return;
            }
        }
        if matched.routed && spells_an_inherited_name_bare(tree, matched.switch_stmt, &mut absent) {
            return;
        }
        let Some(machine) = extract_state_blocks(tree, &matched, &mut absent) else { return };
        if tree.failed() {
            return;
        }
        let slots = initial_slots(tree, &machine.routing, matched.scope_param_name.as_deref(), &matched.scope_default_inits, &Default::default(), &Slots::new(), &mut absent);
        let Some(result) = execute_machine(tree, &machine, &mut matched, slots, true) else { return };
        if tree.failed() {
            return;
        }
        let mut recovered = result.statements;
        let mut activations = Activations::new(Activation {
            function: None,
            namespaces: matched.scope_default_inits.clone(),
            inherited: Default::default(),
            props: matched.scope_prop_names.clone(),
            routing: result.settled,
        });
        let main_order = result.order;
        let wrappers = resolve_shared_wrappers(tree, &recovered, &machine, &matched, &mut activations, &main_order, &mut absent);
        let Some(wrappers) = wrappers else { return };
        if tree.failed()
            || !bind_main_arguments(tree, &recovered, &matched)
            || !slots_may_become_variables(tree, &matched, &activations, &wrappers, &mut absent)
        {
            return;
        }
        for &activation in &wrappers {
            if activations[activation].function.is_some() {
                declare_wrapper_scope_vars(tree, &activations[activation]);
            }
        }
        recovered = declare_recovered_scope_vars(tree, recovered, &activations[MAIN_ACTIVATION]);
        {
            let model = model.borrow();
            if leaves_the_generator(tree, &recovered, &matched) || !declares_only_its_own_names(tree, &model, &body, &matched, &recovered) {
                return;
            }
        }
        let trailing = &body[(matched.scaffolding_end + 1).min(body.len())..];
        let Some(settled) = settle_returns(tree, recovered, &matched, trailing, !wrappers.is_empty(), &result.returns) else { return };
        let recovered = settled;
        for &statement in &recovered {
            tree.node_mut(statement).parent = Some(parent);
        }
        let start = matched.machine_index;
        let end = matched.scaffolding_end;
        let scan = match models.with(|c| c.intrinsic_writes(tree)) {
            Ok(scan) => scan,
            Err(error) => {
                tree.fail_with(error);
                return;
            }
        };
        let reveals = recovery_reveals(tree, &model.borrow(), &scan, &removed, &recovered, &matched);
        let between = &body[start + 1..matched.call_start()];
        let mut replacement = body[..start].to_vec();
        replacement.extend_from_slice(between);
        replacement.extend(recovered);
        replacement.extend_from_slice(&body[(end + 1).min(body.len())..]);
        let replacement = keeping_directives(tree, parent, replacement);
        tree.set_body(parent, replacement);
        self.mark_changed(tree);
        self.note_edit(tree, parent);
        if reveals {
            self.renew_models(tree);
        }
    }
}

impl Transformer<Js> for JsStateMachineUnflattening {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        crate::scripts::base::unitpass::unit_visit(self, tree, node)
    }
}

impl PinnedTransformer for JsStateMachineUnflattening {
    fn pinned_state(&self) -> &PinnedState {
        &self.pinned
    }

    fn pinned_state_mut(&mut self) -> &mut PinnedState {
        &mut self.pinned
    }

    fn reads(&self) -> &'static [&'static str] {
        &["model", "intrinsic_writes", "effects", "dominance", "tampering"]
    }

    fn forget_edits(&mut self) {
        self.edited = IndexMap::new();
        self.calls = None;
    }
}

impl UnitTransformer<Js> for JsStateMachineUnflattening {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn walks(&self) -> bool {
        false
    }

    fn pass_name(&self) -> &'static str {
        "JsStateMachineUnflattening"
    }

    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        pinned_unit_run(self, tree, program);
    }

    fn renewal_pending(&mut self, tree: &mut JsTree) -> bool {
        pinned_renewal_pending(self, tree)
    }

    /// `look`: recover the machine `unit` is, where its own code lets it be one. Whether it is
    /// one, and its recovery, read the code of the unit holding it and of every unit below that
    /// one, and the code of the unit holding that one.
    fn look(&mut self, tree: &mut JsTree, _program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if may_be_a_machine(tree, unit) {
            self.look_at_machine(tree, unit);
        }
        tree.leave(1);
    }
}

impl JsStateMachineUnflattening {
    fn look_at_machine(&mut self, tree: &mut JsTree, unit: NodeId) {
        let Some(models) = self.held_models(tree) else { return };
        let model = match models.with(|c| c.model(tree)) {
            Ok(model) => model,
            Err(error) => {
                tree.fail_with(error);
                return;
            }
        };
        let (around, outside) = {
            let model = model.borrow();
            let Some(units) = model.units.as_ref() else {
                drop(model);
                self.recover(tree, unit);
                return;
            };
            let around = units.holding(unit);
            (around, around.and_then(|around| units.holding(around)))
        };
        let Some(around) = around else {
            self.recover(tree, unit);
            return;
        };
        // The read paths `reading_the_code_of` and `reading_the_code_below` note what the
        // decision reads and run it; the notes are made in the order the reference makes them.
        {
            let model = model.borrow();
            if let Some(outside) = outside {
                model.reading_the_code_of(tree, outside, || ());
            }
            model.reading_the_code_below(tree, around, || ());
        }
        if !tree.enter(2) {
            return;
        }
        self.recover(tree, unit);
        tree.leave(2);
    }
}

impl PinnedUnitTransformer for JsStateMachineUnflattening {}

impl JsUnitTransformer for JsStateMachineUnflattening {
    fn asks(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
