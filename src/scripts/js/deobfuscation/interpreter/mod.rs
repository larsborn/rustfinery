//! A port of `refinery.lib.scripts.js.deobfuscation.interpreter`: the mini-interpreter that runs
//! pure JavaScript functions with concrete arguments ([`JsInterpreter`]), and the registry of the
//! host functions it computes ([`registry`]).
//!
//! Port notes:
//! - The exceptions of the reference are [`Stop`] at the public boundary (`InterpreterError`,
//!   `IrreducibleExpression`, `_ThrowSignal`, and `Failed` for a failure the tree holds: a
//!   `RecursionError` or another exception of the reference, see `INTERPRETATION_FAILURES`), and
//!   the private `Sig` inside, which adds the signals of a statement (`_ReturnSignal`,
//!   `_BreakSignal`, `_ContinueSignal`, `_ReturnIrreducible`) and `HostApproximated`.
//!   A caller that catches `INTERPRETATION_FAILURES` takes the tree's failure
//!   (`tree.take_failure()`) on `Stop::Failed`; one that catches only
//!   `(InterpreterError, IrreducibleExpression, _ThrowSignal)` leaves it standing.
//! - `JsArguments` lives only in the environment ([`Held::Arguments`]); a body admitted to hold
//!   one reads it element-wise only (`call_supplies_an_arguments_object`), so the reads that may
//!   see it (a member access and a method call on it) take it from there.
//! - A Python `type` of a value is its `__name__` ([`value_type`]); a number is `float` (the
//!   reference registers `int` and `float` alike).
//! - Every Python function counts its frames as the reference does (`tree.enter/leave/probe`),
//!   including the leaf calls of other modules that take no tree (`to_boolean`, `js_strict_equal`,
//!   `converts_uninterceptably`, `has_function`, ...), probed at their Python depth.

pub mod registry;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::effects::{AnchoredTrust, EffectModel};
use crate::scripts::js::analysis::environment::{typeof_of_global, universal_typeof, HostEnvironment};
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::binding::noted_node;
use crate::scripts::js::analysis::model::{call_supplies_an_arguments_object, statement_list_holding, Arena, BindingId, BindingKind, SemanticModel};
use crate::scripts::js::analysis::reads::ReadKind;
use crate::scripts::js::analysis::tampering::TamperingModel;
use crate::scripts::js::deobfuscation::helpers::{
    code_points, coerces_uninterceptably, coerces_uninterceptably_from_written_chain, name_is_unbound, names_global_value, value_type_name,
    property_absent_from_written_chain, property_is_inherited_from_an_intact_chain, property_is_inherited_from_an_unwritten_chain, property_provably_absent,
    read_data_property, MemberRead, PROTO_KEY, SEQUENCE_DATA_PROPERTIES,
};
use crate::scripts::js::frames;
use crate::scripts::js::model::{is_logical_assignment_operator, object_sets_prototype, wraps_return, Js, JsTree, PropertyKind, VarKind};
use crate::scripts::js::numbers::canonical_array_index;
use crate::scripts::js::values::{
    binary_op, converts_uninterceptably, global_value_name, is_coercing_binary_operator, is_coercing_unary_operator, js_strict_equal, js_typeof, to_boolean,
    to_number, to_string, unary_op, Value, ValueError,
};

pub use registry::{forgiving_base64_decode, is_runtime_name, is_static_object, registered_builtin, Owner, RegisteredBuiltin, BUILTIN_REGISTRY, STATIC_OBJECTS};
use registry::{
    buffer_byte, keys_of, registered_builtin_framed, to_array_length, ARRAY_HOF_METHODS, BUFFER_BORROWED_ARRAY_METHODS, BUFFER_PRESERVING_HOFS,
};

/// `MAX_ITERATIONS`.
pub const MAX_ITERATIONS: usize = 100_000;
/// `MAX_ARRAY_LEN`.
pub const MAX_ARRAY_LEN: usize = 1_000_000;
/// `_MAX_RECURSION`.
const MAX_RECURSION: usize = 10;
/// The nesting at which the C scanner of `json` raises `RecursionError` (through
/// `Py_EnterRecursiveCall`, which counts the C recursion budget of CPython 3.13), measured with
/// the reference interpreter.
pub(crate) const JSON_C_RECURSION_LIMIT: usize = 2998;

// ------------------------------------------------------------------------------------------------
// Signals
// ------------------------------------------------------------------------------------------------

/// How a run ends without a value (the exceptions of the reference a caller sees).
#[derive(Clone, Debug)]
pub enum Stop {
    /// `InterpreterError`.
    Interpreter,
    /// `IrreducibleExpression(node)`.
    Irreducible(NodeId),
    /// `_ThrowSignal(value)`: a JavaScript throw.
    Throw(Value),
    /// The tree holds a failure (`RecursionError`, or another exception of the reference).
    Failed,
}

/// The signals inside a run.
#[derive(Clone, Debug)]
pub(crate) enum Sig {
    Interp,
    Irreducible(NodeId),
    Throw(Value),
    Failed,
    /// `HostApproximated` (and `TextTooLong`).
    Host,
    Return(Value),
    Break,
    Continue,
    ReturnIrreducible(NodeId),
}

impl From<ValueError> for Sig {
    fn from(e: ValueError) -> Sig {
        if e.is_host_approximated() {
            Sig::Host
        } else {
            Sig::Failed
        }
    }
}

impl Sig {
    pub(crate) fn into_stop(self) -> Stop {
        match self {
            Sig::Irreducible(n) => Stop::Irreducible(n),
            Sig::Throw(v) => Stop::Throw(v),
            Sig::Failed => Stop::Failed,
            _ => Stop::Interpreter,
        }
    }

    /// One of `_UNWINDING`.
    fn is_unwinding(&self) -> bool {
        matches!(self, Sig::Irreducible(_) | Sig::Interp | Sig::Return(_) | Sig::Break | Sig::Continue | Sig::ReturnIrreducible(_))
    }

    /// One of `_LEFT_UNRUN`.
    fn left_unrun(&self) -> bool {
        matches!(self, Sig::Irreducible(_) | Sig::Interp)
    }
}

pub(crate) type R<T> = Result<T, Sig>;

/// Enters `frames` frames of the reference or answers `Failed`.
pub(crate) fn enter(tree: &mut JsTree, frames: usize) -> R<()> {
    if tree.enter(frames) {
        Ok(())
    } else {
        Err(Sig::Failed)
    }
}

/// A leaf call `frames` deep.
pub(crate) fn probe(tree: &mut JsTree, frames: usize) -> R<()> {
    if tree.probe(frames) {
        Ok(())
    } else {
        Err(Sig::Failed)
    }
}

/// `_js_throw(name, message)`: the signal it raises (or the recursion failure of its frame).
pub(crate) fn js_throw(tree: &mut JsTree, name: &str, message: &str) -> Sig {
    // `_js_throw` and `_ThrowSignal.__init__`
    if !tree.probe(2) {
        return Sig::Failed;
    }
    let mut object = IndexMap::new();
    object.insert("name".to_string(), Value::str(name));
    object.insert("message".to_string(), Value::str(message));
    Sig::Throw(Value::new_object(object))
}

/// Moves a recursion failure a `&JsTree` query left pending (`js::frames`) onto the tree.
fn settled(tree: &mut JsTree) -> R<()> {
    if frames::settle(tree) {
        Err(Sig::Failed)
    } else {
        Ok(())
    }
}

/// A signal raised anew: the exceptions with an `__init__` of their own (`IrreducibleExpression`,
/// `_ReturnSignal`, `_ReturnIrreducible`, `_ThrowSignal`) take one frame to make.
fn raised(tree: &mut JsTree, sig: Sig) -> Sig {
    if tree.probe(1) {
        sig
    } else {
        Sig::Failed
    }
}

/// The frames of `canonical_array_index(key)`: the generator expression of the digit test runs
/// for a key of one to ten characters.
pub(crate) fn canonical_depth(key: &str) -> usize {
    let n = key.chars().count();
    if n > 0 && n <= 10 {
        2
    } else {
        1
    }
}

/// The Python `type(value).__name__` of a value of the domain.
pub fn value_type(tree: &JsTree, value: &Value) -> &'static str {
    value_type_name(tree, value)
}

/// `key in SEQUENCE_DATA_PROPERTIES`.
fn is_sequence_data_property(key: &str) -> bool {
    SEQUENCE_DATA_PROPERTIES.contains(&key)
}

/// What a name of the environment holds: a value, or the `JsArguments` of the call.
#[derive(Clone, Debug)]
pub enum Held {
    Value(Value),
    Arguments(Rc<Vec<Value>>),
}

impl Held {
    fn into_value(self) -> R<Value> {
        match self {
            Held::Value(v) => Ok(v),
            // A body that holds an arguments object reads it element-wise only
            // (`call_supplies_an_arguments_object`), so no other read reaches it.
            Held::Arguments(_) => Err(Sig::Interp),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Parameters
// ------------------------------------------------------------------------------------------------

/// `NamedParameters`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedParameters {
    pub named: Vec<(String, Option<NodeId>)>,
    pub rest: Option<String>,
}

impl NamedParameters {
    /// `names`.
    pub fn names(&self) -> HashSet<String> {
        let mut names: HashSet<String> = self.named.iter().map(|(name, _)| name.clone()).collect();
        if let Some(rest) = &self.rest {
            names.insert(rest.clone());
        }
        names
    }
}

/// `named_parameters`.
pub fn named_parameters(tree: &JsTree, func: NodeId) -> Option<NamedParameters> {
    let mut named = Vec::new();
    let mut rest: Option<String> = None;
    for &param in tree.kind(func).function_params().unwrap_or(&[]) {
        if rest.is_some() {
            return None;
        }
        match tree.kind(param) {
            Js::Identifier { name, .. } => named.push((name.clone(), None)),
            Js::AssignmentPattern { left: Some(left), right: Some(right) } => match tree.kind(*left) {
                Js::Identifier { name, .. } => named.push((name.clone(), Some(*right))),
                _ => return None,
            },
            Js::RestElement { argument: Some(argument) } => match tree.kind(*argument) {
                Js::Identifier { name, .. } => rest = Some(name.clone()),
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(NamedParameters { named, rest })
}

fn identifier_name(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    node.and_then(|n| tree.kind(n).identifier_name().map(str::to_string))
}

/// The frames of `named_parameters`: the function, and the `NamedTuple` it makes.
fn named_parameters_depth(parameters: &Option<NamedParameters>) -> usize {
    if parameters.is_some() {
        2
    } else {
        1
    }
}

/// `names_runtime_builtin`.
pub fn names_runtime_builtin(tree: &JsTree, node: NodeId, model: &SemanticModel) -> bool {
    let Some(name) = tree.kind(node).identifier_name() else { return false };
    is_runtime_name(name) && name_is_unbound(tree, node, model)
}

/// `_declares_a_function_inside_a_block`, counting its frames.
fn declares_a_function_inside_a_block(tree: &mut JsTree, func: NodeId) -> R<bool> {
    let Some(body) = tree.kind(func).function_body() else { return Ok(false) };
    if !matches!(tree.kind(body), Js::BlockStatement { .. }) {
        return Ok(false);
    }
    // `any` over a generator expression over `walk_scope` (with `Node.children`), and
    // `statement_list_holding` below the generator expression
    probe(tree, 3)?;
    Ok(walk_scope(tree, body, false)
        .into_iter()
        .any(|node| matches!(tree.kind(node), Js::FunctionDeclaration { .. }) && statement_list_holding(tree, node) != Some(body)))
}

/// `_shadows_a_name_in_a_block`, counting its frames.
fn shadows_a_name_in_a_block(tree: &mut JsTree, func: NodeId, model: &SemanticModel) -> R<bool> {
    let body = tree.kind(func).function_body();
    probe(tree, 2)?;
    let scope = model.function_scope(tree, func);
    let (Some(body), Some(scope)) = (body, scope) else { return Ok(false) };
    if !matches!(tree.kind(body), Js::BlockStatement { .. }) {
        return Ok(false);
    }
    let mut in_a_block: HashSet<String> = HashSet::new();
    let mut elsewhere: HashSet<String> = HashSet::new();
    // the loop over `walk_scope` (with `Node.children`), and the model's questions
    probe(tree, 3)?;
    for node in walk_scope(tree, body, false) {
        let Js::Identifier { name, .. } = tree.kind(node) else { continue };
        let name = name.clone();
        let mut binding = model.binding_of(tree, node);
        if binding.is_none() {
            if !model.is_reference(tree, node) {
                continue;
            }
            binding = model.resolve(tree, node);
        }
        if let Some(b) = binding {
            if model.arena[b].declared_kind() == BindingKind::Catch {
                continue;
            }
            if model.arena.contains(scope, model.arena[b].scope, true) {
                in_a_block.insert(name);
                continue;
            }
        }
        elsewhere.insert(name);
    }
    settled(tree)?;
    Ok(!in_a_block.is_disjoint(&elsewhere))
}

/// `_arguments_applied`.
fn arguments_applied(tree: &mut JsTree, array: &Value) -> R<Vec<Value>> {
    probe(tree, 1)?;
    if array.is_nullish() {
        return Ok(Vec::new());
    }
    let Some(list) = array.as_list() else { return Err(Sig::Interp) };
    Ok(list.borrow().iter().map(|item| if matches!(item, Value::Hole) { Value::Undefined } else { item.clone() }).collect())
}

/// `_element_at`.
fn element_at(tree: &mut JsTree, arr: &Value, index: usize) -> R<Value> {
    probe(tree, 1)?;
    let list = arr.as_list().expect("an array");
    Ok(list.borrow().get(index).cloned().unwrap_or(Value::Hole))
}

/// `_element_read` (one frame).
fn element_read(tree: &mut JsTree, value: Value) -> R<Value> {
    probe(tree, 1)?;
    Ok(if matches!(value, Value::Hole) { Value::Undefined } else { value })
}

fn truthy(tree: &mut JsTree, value: &Value) -> R<bool> {
    // `to_boolean`
    probe(tree, 1)?;
    Ok(to_boolean(value))
}

// ------------------------------------------------------------------------------------------------
// The interpreter
// ------------------------------------------------------------------------------------------------

/// The callback `established(binding, point)`.
pub type Established<'a> = &'a dyn Fn(&mut JsTree, BindingId, NodeId) -> bool;
/// The callback `constant(binding)`.
pub type Constant<'a> = &'a dyn Fn(&mut JsTree, BindingId) -> (bool, Value);
/// The set of functions a fold has entered, shared by the interpreters of one fold.
pub type Entered = Rc<RefCell<IndexSet<NodeId>>>;
/// The constants a fold copied, shared by the interpreters of one fold.
pub type Constants = Rc<RefCell<HashMap<BindingId, (bool, Value)>>>;

/// The keyword arguments of `JsInterpreter.__init__`. Where `effects` is given, `model` must be
/// given too (the reference falls back to `effects.model`, which is a `RefCell` borrow here: the
/// caller holds it, `&effects.model()`).
#[derive(Clone)]
pub struct Setup<'a> {
    pub max_iterations: usize,
    pub effects: Option<&'a Rc<EffectModel>>,
    pub model: Option<&'a SemanticModel>,
    pub anchor: Option<NodeId>,
    pub tampering: Option<&'a Rc<TamperingModel>>,
    pub established: Option<Established<'a>>,
    pub constant: Option<Constant<'a>>,
    pub entered: Option<Entered>,
    pub constants: Option<Constants>,
    pub depth: usize,
    pub summaries: Option<&'a Rc<EffectModel>>,
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Setup {
            max_iterations: MAX_ITERATIONS,
            effects: None,
            model: None,
            anchor: None,
            tampering: None,
            established: None,
            constant: None,
            entered: None,
            constants: None,
            depth: 0,
            summaries: None,
        }
    }
}

/// `JsInterpreter`.
pub struct JsInterpreter<'a> {
    pub max_iterations: usize,
    effects: Option<&'a Rc<EffectModel>>,
    summaries: Option<&'a Rc<EffectModel>>,
    model: Option<&'a SemanticModel>,
    anchor: Option<NodeId>,
    tampering: Option<&'a Rc<TamperingModel>>,
    established: Option<Established<'a>>,
    constant: Option<Constant<'a>>,
    entered: Entered,
    constants: Constants,
    trust: Option<AnchoredTrust>,
    intact_callees: HashMap<NodeId, bool>,
    host_object_names: HashMap<NodeId, bool>,
    intact_prototypes: HashMap<&'static str, bool>,
    env: HashMap<String, Held>,
    /// `_iterations`.
    pub iterations: usize,
    depth: usize,
}

impl<'a> JsInterpreter<'a> {
    /// `JsInterpreter(...)`: `__init__` is one frame, which asks the tampering oracle for the
    /// trust at the anchor. A failure there is noted on the tree.
    pub fn new(tree: &mut JsTree, setup: Setup<'a>) -> JsInterpreter<'a> {
        assert!(setup.model.is_some() || setup.effects.is_none(), "an interpreter given effects is given their model");
        let model = setup.model;
        let mut trust = None;
        if tree.enter(1) {
            if let (Some(tampering), Some(anchor)) = (setup.tampering, setup.anchor) {
                trust = Some(tampering.trust_at(tree, anchor));
            } else if let Some(effects) = setup.effects {
                trust = Some(effects.program_trust());
            }
            tree.leave(1);
        }
        JsInterpreter {
            max_iterations: setup.max_iterations,
            effects: setup.effects,
            summaries: setup.summaries,
            model,
            anchor: setup.anchor,
            tampering: setup.tampering,
            established: setup.established,
            constant: setup.constant,
            entered: setup.entered.unwrap_or_default(),
            constants: setup.constants.unwrap_or_default(),
            trust,
            intact_callees: HashMap::new(),
            host_object_names: HashMap::new(),
            intact_prototypes: HashMap::new(),
            env: HashMap::new(),
            iterations: 0,
            depth: setup.depth,
        }
    }

    /// The set of functions the fold has entered (`_entered`).
    pub fn entered(&self) -> Entered {
        self.entered.clone()
    }

    /// The constants the fold copied (`_constants`).
    pub fn constants(&self) -> Constants {
        self.constants.clone()
    }

    // --------------------------------------------------------------------------------------------
    // Entry points
    // --------------------------------------------------------------------------------------------

    /// `execute`.
    pub fn execute(&mut self, tree: &mut JsTree, func: NodeId, arguments: &[Value]) -> Result<Value, Stop> {
        self.execute_sig(tree, func, arguments).map_err(Sig::into_stop)
    }

    fn execute_sig(&mut self, tree: &mut JsTree, func: NodeId, arguments: &[Value]) -> R<Value> {
        enter(tree, 1)?;
        let result = match self.model {
            None => self.execute_inner(tree, func, arguments),
            Some(_) => {
                // `reading_the_code_below` (its read-path wrapper and itself) and the lambda
                noted_node(ReadKind::Callee, func);
                match enter(tree, 3) {
                    Err(e) => Err(e),
                    Ok(()) => {
                        let r = self.execute_inner(tree, func, arguments);
                        tree.leave(3);
                        r
                    }
                }
            }
        };
        tree.leave(1);
        match result {
            Err(Sig::Host) => Err(Sig::Interp),
            other => other,
        }
    }

    /// `eval_expression`.
    pub fn eval_expression(&mut self, tree: &mut JsTree, expr: Option<NodeId>) -> Result<Value, Stop> {
        let result = (|| -> R<_> {
            enter(tree, 1)?;
            let r = self.eval(tree, expr);
            tree.leave(1);
            r
        })();
        match result {
            Err(Sig::Host) => Err(Stop::Interpreter),
            other => other.map_err(Sig::into_stop),
        }
    }

    /// `constant_of`.
    pub fn constant_of(&mut self, tree: &mut JsTree, node: NodeId) -> Result<(bool, Value), Stop> {
        let result = (|| -> R<_> {
            enter(tree, 1)?;
            let r = self.resolve_constant(tree, node);
            tree.leave(1);
            r
        })();
        result.map_err(Sig::into_stop)
    }

    // --------------------------------------------------------------------------------------------
    // A call
    // --------------------------------------------------------------------------------------------

    /// `_execute`.
    fn execute_inner(&mut self, tree: &mut JsTree, func: NodeId, arguments: &[Value]) -> R<Value> {
        enter(tree, 1)?;
        let r = self.execute_body(tree, func, arguments);
        tree.leave(1);
        r
    }

    fn execute_body(&mut self, tree: &mut JsTree, func: NodeId, arguments: &[Value]) -> R<Value> {
        // `wraps_return` with `is_async_function` and `is_generator_function`
        probe(tree, 2)?;
        if wraps_return(tree, func) {
            return Err(Sig::Interp);
        }
        if self.framed_bool(tree, |tree| declares_a_function_inside_a_block(tree, func))? {
            return Err(Sig::Interp);
        }
        if let Some(model) = self.model {
            if self.framed_bool(tree, |tree| shadows_a_name_in_a_block(tree, func, model))? {
                return Err(Sig::Interp);
            }
        }
        self.entered.borrow_mut().insert(func);
        let parameters = named_parameters(tree, func);
        probe(tree, named_parameters_depth(&parameters))?;
        let Some(parameters) = parameters else { return Err(Sig::Interp) };
        self.env = HashMap::new();
        for (i, (name, default)) in parameters.named.iter().enumerate() {
            let mut value = arguments.get(i).cloned().unwrap_or(Value::Undefined);
            if value.is_undefined() {
                if let Some(default) = default {
                    value = self.eval_default(tree, *default)?;
                }
            }
            self.env.insert(name.clone(), Held::Value(value));
        }
        if let Some(rest) = &parameters.rest {
            let gathered = arguments.get(parameters.named.len()..).map(|a| a.to_vec()).unwrap_or_default();
            self.env.insert(rest.clone(), Held::Value(Value::new_array(gathered)));
        }
        let body = tree.kind(func).function_body();
        let is_arrow = matches!(tree.kind(func), Js::ArrowFunctionExpression { .. });
        for name in self.collect_hoisted_var_names(tree, body)? {
            if name == "arguments" && !is_arrow {
                continue;
            }
            self.env.entry(name).or_insert(Held::Value(Value::Undefined));
        }
        if let Some(arguments_object) = self.arguments_object(tree, func, arguments)? {
            self.env.insert("arguments".to_string(), arguments_object);
        }
        self.iterations = 0;
        let Some(body) = body else { return Ok(Value::Undefined) };
        if let Js::BlockStatement { body: statements, .. } = tree.kind(body) {
            let statements = statements.clone();
            return match self.exec_statements(tree, &statements) {
                Ok(()) => Ok(Value::Undefined),
                Err(Sig::Return(value)) => Ok(value),
                Err(Sig::ReturnIrreducible(node)) => Err(raised(tree, Sig::Irreducible(node))),
                Err(Sig::Irreducible(_)) => Err(Sig::Interp),
                Err(Sig::Throw(value)) => {
                    if self.depth == 0 {
                        Err(Sig::Interp)
                    } else {
                        Err(Sig::Throw(value))
                    }
                }
                Err(Sig::Break) | Err(Sig::Continue) => Err(Sig::Interp),
                Err(other) => Err(other),
            };
        }
        match self.eval(tree, Some(body)) {
            Ok(value) => Ok(value),
            Err(Sig::Irreducible(_)) => Err(raised(tree, Sig::Irreducible(body))),
            Err(Sig::Throw(value)) => {
                if self.depth == 0 {
                    Err(Sig::Interp)
                } else {
                    Err(Sig::Throw(value))
                }
            }
            Err(other) => Err(other),
        }
    }

    /// Runs a module-level function of one frame.
    fn framed_bool(&mut self, tree: &mut JsTree, f: impl FnOnce(&mut JsTree) -> R<bool>) -> R<bool> {
        enter(tree, 1)?;
        let r = f(tree);
        tree.leave(1);
        r
    }

    /// `_eval_default`.
    fn eval_default(&mut self, tree: &mut JsTree, default: NodeId) -> R<Value> {
        enter(tree, 1)?;
        let r = match self.eval(tree, Some(default)) {
            Err(Sig::Irreducible(_)) => Err(Sig::Interp),
            Err(Sig::Throw(value)) => {
                if self.depth == 0 {
                    Err(Sig::Interp)
                } else {
                    Err(Sig::Throw(value))
                }
            }
            other => other,
        };
        tree.leave(1);
        r
    }

    /// `_collect_hoisted_var_names`.
    fn collect_hoisted_var_names(&mut self, tree: &mut JsTree, body: Option<NodeId>) -> R<Vec<String>> {
        let Some(body) = body.filter(|b| matches!(tree.kind(*b), Js::BlockStatement { .. })) else {
            probe(tree, 1)?;
            return Ok(Vec::new());
        };
        // the method, the generator `walk_scope` and `Node.children`
        probe(tree, 3)?;
        let mut names = Vec::new();
        for node in walk_scope(tree, body, true) {
            if let Js::VariableDeclaration { declarations, kind: VarKind::Var } = tree.kind(node) {
                for &decl in declarations {
                    if let Js::VariableDeclarator { id, .. } = tree.kind(decl) {
                        if let Some(name) = identifier_name(tree, *id) {
                            names.push(name);
                        }
                    }
                }
            }
        }
        Ok(names)
    }

    /// `_arguments_object`.
    fn arguments_object(&mut self, tree: &mut JsTree, func: NodeId, values: &[Value]) -> R<Option<Held>> {
        let Some(model) = self.model else {
            probe(tree, 1)?;
            return Ok(None);
        };
        probe(tree, 2)?;
        let supplies = call_supplies_an_arguments_object(tree, model, func);
        settled(tree)?;
        if !supplies {
            return Ok(None);
        }
        Ok(Some(Held::Arguments(Rc::new(values.to_vec()))))
    }

    // --------------------------------------------------------------------------------------------
    // Statements
    // --------------------------------------------------------------------------------------------

    /// `_exec_statements`.
    fn exec_statements(&mut self, tree: &mut JsTree, stmts: &[NodeId]) -> R<()> {
        enter(tree, 1)?;
        let mut r = Ok(());
        for &stmt in stmts {
            r = self.exec_statement(tree, stmt);
            if r.is_err() {
                break;
            }
        }
        tree.leave(1);
        r
    }

    /// `_exec_statement`.
    fn exec_statement(&mut self, tree: &mut JsTree, stmt: NodeId) -> R<()> {
        enter(tree, 1)?;
        let r = self.exec_statement_inner(tree, stmt);
        tree.leave(1);
        r
    }

    fn exec_statement_inner(&mut self, tree: &mut JsTree, stmt: NodeId) -> R<()> {
        match tree.kind(stmt).clone() {
            Js::VariableDeclaration { .. } => self.exec_var_decl(tree, stmt),
            Js::ExpressionStatement { expression, .. } => self.eval(tree, expression).map(|_| ()),
            Js::IfStatement { test, consequent, alternate } => self.exec_if(tree, test, consequent, alternate),
            Js::SwitchStatement { .. } => self.exec_switch(tree, stmt),
            Js::ForStatement { init, test, update, body } => self.exec_for(tree, init, test, update, body),
            Js::WhileStatement { test, body } => self.exec_while(tree, test, body),
            Js::DoWhileStatement { test, body } => self.exec_do_while(tree, test, body),
            Js::ForInStatement { left, right, body } => self.exec_for_in(tree, left, right, body),
            Js::ForOfStatement { left, right, body, .. } => self.exec_for_of(tree, left, right, body),
            Js::ReturnStatement { argument } => {
                let Some(argument) = argument else { return Err(raised(tree, Sig::Return(Value::Undefined))) };
                match self.eval(tree, Some(argument)) {
                    Ok(value) => Err(raised(tree, Sig::Return(value))),
                    Err(Sig::Irreducible(_)) => Err(raised(tree, Sig::ReturnIrreducible(argument))),
                    Err(other) => Err(other),
                }
            }
            Js::BreakStatement { .. } => Err(Sig::Break),
            Js::ContinueStatement { .. } => Err(Sig::Continue),
            Js::BlockStatement { body, .. } => self.exec_statements(tree, &body),
            Js::TryStatement { block, handler, finalizer } => self.exec_try(tree, block, handler, finalizer),
            Js::ThrowStatement { argument } => {
                let value = if argument.is_some() { self.eval(tree, argument)? } else { Value::Undefined };
                Err(raised(tree, Sig::Throw(value)))
            }
            Js::FunctionDeclaration { id, .. } => {
                if let Some(name) = identifier_name(tree, id) {
                    self.env.insert(name, Held::Value(Value::Function(stmt)));
                }
                Ok(())
            }
            Js::EmptyStatement {} => Ok(()),
            _ => Err(Sig::Interp),
        }
    }

    /// `_exec_var_decl`.
    fn exec_var_decl(&mut self, tree: &mut JsTree, node: NodeId) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Js::VariableDeclaration { declarations, kind } = tree.kind(node).clone() else { return Err(Sig::Interp) };
            for decl in declarations {
                let Js::VariableDeclarator { id, init } = tree.kind(decl).clone() else { return Err(Sig::Interp) };
                let Some(name) = identifier_name(tree, id) else { return Err(Sig::Interp) };
                if init.is_some() {
                    let value = self.eval(tree, init)?;
                    self.env.insert(name, Held::Value(value));
                } else if kind == VarKind::Var {
                    self.env.entry(name).or_insert(Held::Value(Value::Undefined));
                } else {
                    self.env.insert(name, Held::Value(Value::Undefined));
                }
            }
            Ok(())
        })();
        tree.leave(1);
        r
    }

    /// `_exec_if`.
    fn exec_if(&mut self, tree: &mut JsTree, test: Option<NodeId>, consequent: Option<NodeId>, alternate: Option<NodeId>) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let value = self.eval(tree, test)?;
            if truthy(tree, &value)? {
                if let Some(consequent) = consequent {
                    self.exec_statement(tree, consequent)?;
                }
            } else if let Some(alternate) = alternate {
                self.exec_statement(tree, alternate)?;
            }
            Ok(())
        })();
        tree.leave(1);
        r
    }

    /// `_exec_switch`.
    fn exec_switch(&mut self, tree: &mut JsTree, node: NodeId) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Js::SwitchStatement { discriminant, cases: all, .. } = tree.kind(node).clone() else { return Err(Sig::Interp) };
            let cases: Vec<NodeId> = all.iter().copied().filter(|c| matches!(tree.kind(*c), Js::SwitchCase { .. })).collect();
            if cases.len() != all.len() {
                return Err(Sig::Interp);
            }
            let test_of = |tree: &JsTree, case: NodeId| match tree.kind(case) {
                Js::SwitchCase { test, .. } => *test,
                _ => None,
            };
            let defaults: Vec<usize> = cases.iter().enumerate().filter(|(_, c)| test_of(tree, **c).is_none()).map(|(i, _)| i).collect();
            if defaults.len() > 1 {
                return Err(Sig::Interp);
            }
            let discriminant = self.eval(tree, discriminant)?;
            let mut chosen = None;
            for (index, &case) in cases.iter().enumerate() {
                let Some(test) = test_of(tree, case) else { continue };
                let value = self.eval(tree, Some(test))?;
                probe(tree, 1)?;
                if js_strict_equal(&discriminant, &value) {
                    chosen = Some(index);
                    break;
                }
            }
            let chosen = match chosen {
                Some(c) => c,
                None => match defaults.first() {
                    None => return Ok(()),
                    Some(d) => *d,
                },
            };
            for &case in &cases[chosen..] {
                let body = match tree.kind(case) {
                    Js::SwitchCase { body, .. } => body.clone(),
                    _ => Vec::new(),
                };
                match self.exec_statements(tree, &body) {
                    Err(Sig::Break) => return Ok(()),
                    other => other?,
                }
            }
            Ok(())
        })();
        tree.leave(1);
        r
    }

    /// `_exec_loop_body`: whether the loop breaks.
    fn exec_loop_body(&mut self, tree: &mut JsTree, body: Option<NodeId>) -> R<bool> {
        enter(tree, 1)?;
        let r = match body {
            None => Ok(false),
            Some(body) => match self.exec_statement(tree, body) {
                Ok(()) | Err(Sig::Continue) => Ok(false),
                Err(Sig::Break) => Ok(true),
                Err(other) => Err(other),
            },
        };
        tree.leave(1);
        r
    }

    /// `_exec_for`.
    fn exec_for(&mut self, tree: &mut JsTree, init: Option<NodeId>, test: Option<NodeId>, update: Option<NodeId>, body: Option<NodeId>) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if let Some(init) = init {
                if matches!(tree.kind(init), Js::VariableDeclaration { .. }) {
                    self.exec_var_decl(tree, init)?;
                } else {
                    self.eval(tree, Some(init))?;
                }
            }
            loop {
                self.tick(tree)?;
                if let Some(test) = test {
                    let value = self.eval(tree, Some(test))?;
                    if !truthy(tree, &value)? {
                        break;
                    }
                }
                if self.exec_loop_body(tree, body)? {
                    break;
                }
                if let Some(update) = update {
                    self.eval(tree, Some(update))?;
                }
            }
            Ok(())
        })();
        tree.leave(1);
        r
    }

    /// `_exec_while`.
    fn exec_while(&mut self, tree: &mut JsTree, test: Option<NodeId>, body: Option<NodeId>) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            loop {
                self.tick(tree)?;
                let value = self.eval(tree, test)?;
                if !truthy(tree, &value)? {
                    break;
                }
                if self.exec_loop_body(tree, body)? {
                    break;
                }
            }
            Ok(())
        })();
        tree.leave(1);
        r
    }

    /// `_exec_do_while`.
    fn exec_do_while(&mut self, tree: &mut JsTree, test: Option<NodeId>, body: Option<NodeId>) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            loop {
                self.tick(tree)?;
                if self.exec_loop_body(tree, body)? {
                    break;
                }
                let value = self.eval(tree, test)?;
                if !truthy(tree, &value)? {
                    break;
                }
            }
            Ok(())
        })();
        tree.leave(1);
        r
    }

    /// `_exec_for_in`.
    fn exec_for_in(&mut self, tree: &mut JsTree, left: Option<NodeId>, right: Option<NodeId>, body: Option<NodeId>) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let right = self.eval(tree, right)?;
            if right.is_nullish() {
                return Ok(());
            }
            if !matches!(right, Value::Object(_) | Value::Array(_) | Value::Buffer(_)) {
                return Err(Sig::Interp);
            }
            let right_type = value_type(tree, &right);
            if !self.chain_is_intact(tree, right_type)? {
                return Err(Sig::Interp);
            }
            let keys: Vec<String> = match &right {
                Value::Object(o) => keys_of(tree, o)?,
                other => {
                    let list = other.as_list().unwrap().borrow();
                    list.iter().enumerate().filter(|(_, v)| !matches!(v, Value::Hole)).map(|(i, _)| i.to_string()).collect()
                }
            };
            let var_name = self.get_loop_var(tree, left)?;
            for key in keys {
                self.tick(tree)?;
                self.env.insert(var_name.clone(), Held::Value(Value::Str(key)));
                if self.exec_loop_body(tree, body)? {
                    break;
                }
            }
            Ok(())
        })();
        tree.leave(1);
        r
    }

    /// `_exec_for_of`.
    fn exec_for_of(&mut self, tree: &mut JsTree, left: Option<NodeId>, right: Option<NodeId>, body: Option<NodeId>) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let right = self.eval(tree, right)?;
            if right.is_nullish() {
                let text = to_string(tree, &right)?;
                return Err(js_throw(tree, "TypeError", &format!("{} is not iterable", text)));
            }
            if !matches!(right, Value::Str(_) | Value::Array(_) | Value::Buffer(_)) {
                return Err(Sig::Interp);
            }
            let right_type = value_type(tree, &right);
            if !self.chain_is_intact(tree, right_type)? {
                return Err(Sig::Interp);
            }
            let items: Vec<Value> = match &right {
                Value::Str(s) => {
                    probe(tree, 1)?;
                    code_points(s).into_iter().map(Value::Str).collect()
                }
                other => other.as_list().unwrap().borrow().iter().map(|v| if matches!(v, Value::Hole) { Value::Undefined } else { v.clone() }).collect(),
            };
            let var_name = self.get_loop_var(tree, left)?;
            for item in items {
                self.tick(tree)?;
                self.env.insert(var_name.clone(), Held::Value(item));
                if self.exec_loop_body(tree, body)? {
                    break;
                }
            }
            Ok(())
        })();
        tree.leave(1);
        r
    }

    /// `_exec_try`.
    fn exec_try(&mut self, tree: &mut JsTree, block: Option<NodeId>, handler: Option<NodeId>, finalizer: Option<NodeId>) -> R<()> {
        enter(tree, 1)?;
        let r = self.exec_try_inner(tree, block, handler, finalizer);
        tree.leave(1);
        r
    }

    fn exec_try_inner(&mut self, tree: &mut JsTree, block: Option<NodeId>, handler: Option<NodeId>, finalizer: Option<NodeId>) -> R<()> {
        let outcome = match block.map(|b| tree.kind(b).clone()) {
            Some(Js::BlockStatement { body, .. }) => self.exec_statements(tree, &body),
            Some(_) => Err(Sig::Interp),
            None => Ok(()),
        };
        let thrown = match outcome {
            Ok(()) => {
                return self.exec_finalizer(tree, finalizer, None);
            }
            Err(Sig::Throw(value)) => value,
            Err(propagate) if propagate.is_unwinding() => {
                self.exec_finalizer(tree, finalizer, Some(&propagate))?;
                return Err(propagate);
            }
            Err(other) => return Err(other),
        };
        let handler_parts = handler.and_then(|h| match tree.kind(h) {
            Js::CatchClause { param, body: Some(body) } => Some((*param, *body)),
            _ => None,
        });
        if let Some((param, body)) = handler_parts {
            let mut saved: Option<(String, Option<Held>)> = None;
            if let Some(param) = param {
                match tree.kind(param) {
                    Js::Identifier { name, .. } => {
                        let name = name.clone();
                        let previous = self.env.get(&name).cloned();
                        self.env.insert(name.clone(), Held::Value(thrown));
                        saved = Some((name, previous));
                    }
                    _ => return Err(Sig::Interp),
                }
            }
            let statements = match tree.kind(body) {
                Js::BlockStatement { body, .. } => body.clone(),
                _ => Vec::new(),
            };
            let result = self.exec_statements(tree, &statements);
            if let Some((name, previous)) = saved {
                match previous {
                    Some(previous) => {
                        self.env.insert(name, previous);
                    }
                    None => {
                        self.env.remove(&name);
                    }
                }
            }
            let handler_outcome = match result {
                Ok(()) => None,
                Err(e @ Sig::Throw(_)) => Some(e),
                Err(e) if e.is_unwinding() => Some(e),
                Err(other) => return Err(other),
            };
            self.exec_finalizer(tree, finalizer, handler_outcome.as_ref())?;
            return match handler_outcome {
                Some(e) => Err(e),
                None => Ok(()),
            };
        }
        let thrown = Sig::Throw(thrown);
        self.exec_finalizer(tree, finalizer, Some(&thrown))?;
        Err(thrown)
    }

    /// `_exec_finalizer`.
    fn exec_finalizer(&mut self, tree: &mut JsTree, finalizer: Option<NodeId>, pending: Option<&Sig>) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Some(finalizer) = finalizer else { return Ok(()) };
            let statements = match tree.kind(finalizer) {
                Js::BlockStatement { body, .. } => body.clone(),
                _ => Vec::new(),
            };
            if !pending.is_some_and(|p| p.left_unrun()) {
                return self.exec_statements(tree, &statements);
            }
            match self.exec_statements(tree, &statements) {
                Ok(()) => Ok(()),
                Err(e) if matches!(e, Sig::Throw(_)) || e.is_unwinding() => Err(Sig::Interp),
                Err(other) => Err(other),
            }
        })();
        tree.leave(1);
        r
    }

    /// `_get_loop_var`.
    fn get_loop_var(&mut self, tree: &mut JsTree, left: Option<NodeId>) -> R<String> {
        probe(tree, 1)?;
        let Some(left) = left else { return Err(Sig::Interp) };
        match tree.kind(left) {
            Js::VariableDeclaration { declarations, .. } => {
                if declarations.len() == 1 {
                    if let Js::VariableDeclarator { id, .. } = tree.kind(declarations[0]) {
                        if let Some(name) = identifier_name(tree, *id) {
                            return Ok(name);
                        }
                    }
                }
                Err(Sig::Interp)
            }
            Js::Identifier { name, .. } => Ok(name.clone()),
            _ => Err(Sig::Interp),
        }
    }

    /// `_tick`.
    fn tick(&mut self, tree: &mut JsTree) -> R<()> {
        probe(tree, 1)?;
        self.iterations += 1;
        if self.iterations > self.max_iterations {
            return Err(Sig::Interp);
        }
        Ok(())
    }

    // --------------------------------------------------------------------------------------------
    // Expressions
    // --------------------------------------------------------------------------------------------

    /// `_eval` for a value.
    fn eval(&mut self, tree: &mut JsTree, expr: Option<NodeId>) -> R<Value> {
        self.eval_held(tree, expr)?.into_value()
    }

    /// `_eval`, where what a name holds may be the arguments object.
    fn eval_held(&mut self, tree: &mut JsTree, expr: Option<NodeId>) -> R<Held> {
        enter(tree, 1)?;
        let r = self.eval_inner(tree, expr);
        tree.leave(1);
        r
    }

    fn eval_inner(&mut self, tree: &mut JsTree, expr: Option<NodeId>) -> R<Held> {
        let Some(expr) = expr else { return Ok(Held::Value(Value::Undefined)) };
        let value = match tree.kind(expr).clone() {
            Js::StringLiteral { value, terminated, .. } => match value {
                Some(value) if terminated => Value::Str(value),
                _ => return Err(raised(tree, Sig::Irreducible(expr))),
            },
            Js::NumericLiteral { value, .. } => Value::Number(value),
            Js::BooleanLiteral { value } => Value::Bool(value),
            Js::NullLiteral {} => Value::Null,
            Js::Identifier { .. } => return self.eval_identifier(tree, expr),
            Js::BinaryExpression { left, operator, right } => self.eval_binary(tree, left, &operator, right)?,
            Js::UnaryExpression { operator, operand, .. } => self.eval_unary(tree, expr, &operator, operand)?,
            Js::UpdateExpression { operator, argument, prefix } => self.eval_update(tree, &operator, argument, prefix)?,
            Js::LogicalExpression { left, operator, right } => self.eval_logical(tree, left, &operator, right)?,
            Js::AssignmentExpression { .. } => self.eval_assignment(tree, expr)?,
            Js::CallExpression { .. } => self.eval_call(tree, expr)?,
            Js::MemberExpression { .. } => self.eval_member(tree, expr)?,
            Js::ConditionalExpression { test, consequent, alternate } => {
                let test = self.eval(tree, test)?;
                if truthy(tree, &test)? {
                    return self.eval_held(tree, consequent);
                }
                return self.eval_held(tree, alternate);
            }
            Js::ArrayExpression { elements, .. } => self.eval_array(tree, &elements)?,
            Js::SequenceExpression { expressions } => {
                let mut result = Held::Value(Value::Undefined);
                for e in expressions {
                    result = self.eval_held(tree, Some(e))?;
                }
                return Ok(result);
            }
            Js::TemplateLiteral { .. } => self.eval_template(tree, expr)?,
            Js::ObjectExpression { .. } => self.eval_object(tree, expr)?,
            Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => Value::Function(expr),
            Js::ParenthesizedExpression { expression, .. } => return self.eval_held(tree, expression),
            _ => return Err(Sig::Interp),
        };
        Ok(Held::Value(value))
    }

    /// `_resolve_function_node`.
    fn resolve_function_node(&mut self, tree: &mut JsTree, node: NodeId) -> R<Option<NodeId>> {
        enter(tree, 1)?;
        let r = self.resolve_function_node_inner(tree, node);
        tree.leave(1);
        r
    }

    fn resolve_function_node_inner(&mut self, tree: &mut JsTree, node: NodeId) -> R<Option<NodeId>> {
        let Some(effects) = self.effects else { return Ok(None) };
        probe(tree, 2)?;
        let binding = effects.model().resolve(tree, node);
        let func = match &self.trust {
            None => effects.unambiguous_function(tree, binding),
            Some(trust) => trust.function(tree, binding),
        };
        settled(tree)?;
        let (Some(func), Some(binding)) = (func, binding) else { return Ok(None) };
        // the binding is one of the effect model's (the model of the program the run reads may
        // be another one, the program a `Function` construction builds)
        let entered = {
            let model = effects.model();
            self.bound_in_an_entered_function(tree, &model.arena, binding)?
        };
        if let Some(established) = self.established {
            let point = if entered || self.anchor.is_none() { node } else { self.anchor.unwrap() };
            let held = established(tree, binding, point);
            if tree.failed() {
                return Err(Sig::Failed);
            }
            if !held {
                return Ok(None);
            }
        } else if entered {
            probe(tree, 2)?;
            let sites = effects.model().binding_establishment_sites(tree, Some(binding), false);
            settled(tree)?;
            if sites != Some(Vec::new()) {
                return Ok(None);
            }
        }
        noted_node(ReadKind::Callee, func);
        probe(tree, 3)?;
        Ok(Some(func))
    }

    /// `_bound_in_an_entered_function`.
    /// `binding` is an id of `arena`, the arena of the model that resolved it.
    fn bound_in_an_entered_function(&mut self, tree: &mut JsTree, arena: &Arena, binding: BindingId) -> R<bool> {
        // the method, `any` over a generator expression, and `introduced_within`
        probe(tree, 3)?;
        let scope = arena[binding].scope;
        Ok(self.entered.borrow().iter().any(|function| arena.introduced_within(scope, *function)))
    }

    /// `_resolve_constant`.
    fn resolve_constant(&mut self, tree: &mut JsTree, node: NodeId) -> R<(bool, Value)> {
        enter(tree, 1)?;
        let r = self.resolve_constant_inner(tree, node);
        tree.leave(1);
        r
    }

    fn resolve_constant_inner(&mut self, tree: &mut JsTree, node: NodeId) -> R<(bool, Value)> {
        let (Some(constant), Some(model)) = (self.constant, self.model) else { return Ok((false, Value::Undefined)) };
        probe(tree, 2)?;
        let dynamic = model.read_has_dynamic_effect(tree, node);
        settled(tree)?;
        if dynamic {
            return Ok((false, Value::Undefined));
        }
        let binding = model.resolve(tree, node);
        settled(tree)?;
        let Some(binding) = binding else { return Ok((false, Value::Undefined)) };
        if self.bound_in_an_entered_function(tree, &model.arena, binding)? {
            return Ok((false, Value::Undefined));
        }
        let cached = self.constants.borrow().get(&binding).cloned();
        if let Some(cached) = cached {
            return Ok(cached);
        }
        let (known, value) = constant(tree, binding);
        if tree.failed() {
            return Err(Sig::Failed);
        }
        let value = match value.as_list() {
            Some(list) => Value::new_array(list.borrow().clone()),
            None => value,
        };
        self.constants.borrow_mut().insert(binding, (known, value.clone()));
        Ok((known, value))
    }

    /// `_unknown_to_the_model` (one frame, and `scope_of`).
    fn unknown_to_the_model(&self, tree: &mut JsTree, node: NodeId) -> R<bool> {
        probe(tree, 2)?;
        Ok(self.model.is_some_and(|m| m.scope_of(node).is_none()))
    }

    /// The frames of `_environment` (a property, and the model's `environment` property).
    fn environment(&self, tree: &mut JsTree) -> R<HostEnvironment> {
        probe(tree, if self.model.is_some() { 2 } else { 1 })?;
        Ok(match self.model {
            None => HostEnvironment::Universal,
            Some(model) => *model.environment(),
        })
    }

    /// `names_runtime_builtin` counting its frames.
    fn names_runtime_builtin_framed(&self, tree: &mut JsTree, node: NodeId, model: &SemanticModel) -> R<bool> {
        // `names_runtime_builtin` with `is_runtime_name`, and for a runtime name `name_is_unbound`
        // (the model's queries below it count their own frames, where they do)
        probe(tree, 2)?;
        let answer = names_runtime_builtin(tree, node, model);
        settled(tree)?;
        Ok(answer)
    }

    /// `_names_a_runtime_builtin`.
    fn names_a_runtime_builtin(&mut self, tree: &mut JsTree, node: NodeId) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Some(model) = self.model else { return Ok(false) };
            if self.unknown_to_the_model(tree, node)? {
                return Ok(false);
            }
            self.names_runtime_builtin_framed(tree, node, model)
        })();
        tree.leave(1);
        r
    }

    /// `_names_a_static_object`.
    fn names_a_static_object(&mut self, tree: &mut JsTree, node: NodeId) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let name = tree.kind(node).identifier_name().unwrap_or("").to_string();
            if self.env.contains_key(&name) {
                return Ok(false);
            }
            if let Some(answer) = self.host_object_names.get(&node) {
                return Ok(*answer);
            }
            let answer = match self.model {
                None => true,
                Some(model) => !self.unknown_to_the_model(tree, node)? && self.names_runtime_builtin_framed(tree, node, model)?,
            };
            self.host_object_names.insert(node, answer);
            Ok(answer)
        })();
        tree.leave(1);
        r
    }

    /// `_names_a_global_value`.
    fn names_a_global_value(&mut self, tree: &mut JsTree, node: NodeId) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Some(model) = self.model else { return Ok(false) };
            if self.unknown_to_the_model(tree, node)? {
                return Ok(false);
            }
            // `names_global_value`, and `name_is_unbound` for one of `GLOBAL_VALUE_NAMES` (the
            // model's queries below it count their own frames, where they do)
            let name = tree.kind(node).identifier_name().unwrap_or("");
            probe(tree, if global_value_name(name).is_some() { 2 } else { 1 })?;
            let answer = names_global_value(tree, node, model);
            settled(tree)?;
            Ok(answer)
        })();
        tree.leave(1);
        r
    }

    /// `_resolves_to_a_binding`.
    fn resolves_to_a_binding(&mut self, tree: &mut JsTree, node: NodeId) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Some(model) = self.model else { return Ok(false) };
            if self.unknown_to_the_model(tree, node)? {
                return Ok(true);
            }
            probe(tree, 2)?;
            let answer = model.resolve(tree, node).is_some();
            settled(tree)?;
            Ok(answer)
        })();
        tree.leave(1);
        r
    }

    /// `_eval_identifier`.
    fn eval_identifier(&mut self, tree: &mut JsTree, node: NodeId) -> R<Held> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let name = tree.kind(node).identifier_name().unwrap_or("").to_string();
            if let Some(held) = self.env.get(&name) {
                return Ok(held.clone());
            }
            if let Some(func) = self.resolve_function_node(tree, node)? {
                return Ok(Held::Value(Value::Function(func)));
            }
            let (known, value) = self.resolve_constant(tree, node)?;
            if known {
                return Ok(Held::Value(value));
            }
            if self.names_a_global_value(tree, node)? {
                return Ok(Held::Value(global_value_name(&name).unwrap_or(Value::Undefined)));
            }
            Err(raised(tree, Sig::Irreducible(node)))
        })();
        tree.leave(1);
        r
    }

    /// `_eval_binary`.
    fn eval_binary(&mut self, tree: &mut JsTree, left: Option<NodeId>, op: &str, right: Option<NodeId>) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let l = self.eval(tree, left)?;
            let r = self.eval(tree, right)?;
            self.apply_binary(tree, op, l, r)
        })();
        tree.leave(1);
        r
    }

    /// `_apply_binary`.
    fn apply_binary(&mut self, tree: &mut JsTree, op: &str, left: Value, right: Value) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if op == "in" {
                self.require_uninterceptable(tree, &left)?;
                return self.eval_in(tree, &left, &right).map(Value::Bool);
            }
            let Some(apply) = binary_op(op) else { return Err(Sig::Interp) };
            if is_coercing_binary_operator(op) {
                self.require_uninterceptable(tree, &left)?;
                self.require_uninterceptable(tree, &right)?;
            }
            match apply(tree, &left, &right) {
                Ok(v) => Ok(v),
                Err(e) if e.is_host_approximated() => Err(Sig::Interp),
                Err(e) => Err(Sig::from(e)),
            }
        })();
        tree.leave(1);
        r
    }

    /// `_eval_in`.
    fn eval_in(&mut self, tree: &mut JsTree, left: &Value, right: &Value) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if !matches!(right, Value::Object(_) | Value::Array(_) | Value::Buffer(_)) {
                return Err(Sig::Interp);
            }
            let key = to_string(tree, left)?;
            probe(tree, read_data_property_depth(right, &key))?;
            if read_data_property(right, &key).0 == MemberRead::Found {
                return Ok(true);
            }
            let right_type = value_type(tree, right);
            let effects = self.effects.map(|e| &**e);
            let mut chain_intact = leaf_helper(tree, |tree| property_is_inherited_from_an_intact_chain(tree, effects, right_type, &key))?;
            if !chain_intact && self.builtins_intact(tree)? {
                chain_intact = leaf_helper(tree, |tree| property_is_inherited_from_an_unwritten_chain(tree, effects, right_type, &key))?;
            }
            if chain_intact {
                return Ok(true);
            }
            if self.property_is_absent(tree, right, &key)? {
                return Ok(false);
            }
            Err(Sig::Interp)
        })();
        tree.leave(1);
        r
    }

    /// `_eval_array`.
    fn eval_array(&mut self, tree: &mut JsTree, elements: &[Option<NodeId>]) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            // `any` over a generator expression
            probe(tree, 1)?;
            if elements.iter().any(|e| e.is_none()) {
                return Err(Sig::Interp);
            }
            let mut items = Vec::with_capacity(elements.len());
            for element in elements {
                items.push(self.eval(tree, *element)?);
            }
            Ok(Value::new_array(items))
        })();
        tree.leave(1);
        r
    }

    /// `_eval_unary`.
    fn eval_unary(&mut self, tree: &mut JsTree, node: NodeId, op: &str, operand: Option<NodeId>) -> R<Value> {
        enter(tree, 1)?;
        let r = self.eval_unary_inner(tree, node, op, operand);
        tree.leave(1);
        r
    }

    fn eval_unary_inner(&mut self, tree: &mut JsTree, node: NodeId, op: &str, operand: Option<NodeId>) -> R<Value> {
        if op == "typeof" {
            if let Some(operand) = operand.filter(|o| matches!(tree.kind(*o), Js::Identifier { .. })) {
                let name = tree.kind(operand).identifier_name().unwrap_or("").to_string();
                if let Some(held) = self.env.get(&name).cloned() {
                    probe(tree, 1)?;
                    return Ok(Value::str(match held {
                        Held::Value(v) => js_typeof(&v),
                        Held::Arguments(_) => "object",
                    }));
                }
                if self.resolve_function_node(tree, operand)?.is_some() {
                    return Ok(Value::str("function"));
                }
                let (known, value) = self.resolve_constant(tree, operand)?;
                if known {
                    probe(tree, 1)?;
                    return Ok(Value::str(js_typeof(&value)));
                }
                if self.resolves_to_a_binding(tree, operand)? {
                    return Err(raised(tree, Sig::Irreducible(node)));
                }
                let result = match &self.trust {
                    Some(trust) => {
                        let result = trust.global_typeof(tree, &name);
                        if tree.failed() {
                            return Err(Sig::Failed);
                        }
                        result
                    }
                    None => {
                        let environment = self.environment(tree)?;
                        // `typeof_of_global`, and `presence` with `Enum.__hash__` past the
                        // universal names
                        probe(tree, if universal_typeof(&name).is_some() { 1 } else { 3 })?;
                        typeof_of_global(&name, environment)
                    }
                };
                return match result {
                    None => Err(raised(tree, Sig::Irreducible(node))),
                    Some(result) => Ok(Value::str(result)),
                };
            }
        }
        let Some(apply) = unary_op(op) else { return Err(Sig::Interp) };
        let value = self.eval(tree, operand)?;
        if is_coercing_unary_operator(op) {
            self.require_uninterceptable(tree, &value)?;
        }
        apply(tree, &value).map_err(Sig::from)
    }

    /// `_eval_update`.
    fn eval_update(&mut self, tree: &mut JsTree, op: &str, target: Option<NodeId>, prefix: bool) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let delta = match op {
                "++" => 1.0,
                "--" => -1.0,
                _ => return Err(Sig::Interp),
            };
            let Some(target) = target else { return Err(Sig::Interp) };
            let current = match tree.kind(target).clone() {
                Js::Identifier { name, .. } => {
                    let Some(held) = self.env.get(&name).cloned() else { return Err(Sig::Interp) };
                    let value = held.into_value()?;
                    self.require_uninterceptable(tree, &value)?;
                    let current = to_number(tree, &value)?;
                    self.env.insert(name, Held::Value(Value::Number(current + delta)));
                    current
                }
                Js::MemberExpression { object, .. } => {
                    let obj = self.eval(tree, object)?;
                    let key = self.member_key(tree, target)?;
                    let current = self.get_property(tree, &obj, &key)?;
                    self.require_uninterceptable(tree, &current)?;
                    let current = to_number(tree, &current)?;
                    self.set_property(tree, &obj, &key, Value::Number(current + delta))?;
                    current
                }
                _ => return Err(Sig::Interp),
            };
            Ok(Value::Number(if prefix { current + delta } else { current }))
        })();
        tree.leave(1);
        r
    }

    /// `_short_circuits`.
    fn short_circuits(&mut self, tree: &mut JsTree, operator: &str, current: &Value) -> R<bool> {
        enter(tree, 1)?;
        let r = match operator {
            "&&=" => truthy(tree, current).map(|t| !t),
            "||=" => truthy(tree, current),
            "??=" => Ok(!current.is_nullish()),
            _ => Err(Sig::Interp),
        };
        tree.leave(1);
        r
    }

    /// `_compound_value`.
    fn compound_value(&mut self, tree: &mut JsTree, operator: &str, current: Value, right: Option<NodeId>) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let op = &operator[..operator.len() - 1];
            let right = self.eval(tree, right)?;
            self.apply_binary(tree, op, current, right)
        })();
        tree.leave(1);
        r
    }

    /// `_eval_logical`.
    fn eval_logical(&mut self, tree: &mut JsTree, left: Option<NodeId>, op: &str, right: Option<NodeId>) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let l = self.eval(tree, left)?;
            match op {
                "&&" => {
                    if truthy(tree, &l)? {
                        self.eval(tree, right)
                    } else {
                        Ok(l)
                    }
                }
                "||" => {
                    if truthy(tree, &l)? {
                        Ok(l)
                    } else {
                        self.eval(tree, right)
                    }
                }
                "??" => {
                    if l.is_nullish() {
                        self.eval(tree, right)
                    } else {
                        Ok(l)
                    }
                }
                _ => Err(Sig::Interp),
            }
        })();
        tree.leave(1);
        r
    }

    /// `_eval_assignment`.
    fn eval_assignment(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Js::AssignmentExpression { left, operator, right } = tree.kind(node).clone() else { return Err(Sig::Interp) };
            let Some(left_node) = left else { return Err(Sig::Interp) };
            if matches!(tree.kind(left_node), Js::MemberExpression { .. }) {
                return self.eval_member_assignment(tree, left_node, &operator, right);
            }
            let Some(name) = identifier_name(tree, left) else { return Err(Sig::Interp) };
            if operator == "=" {
                let value = self.eval(tree, right)?;
                self.env.insert(name, Held::Value(value.clone()));
                return Ok(value);
            }
            let current = self.eval(tree, left)?;
            if is_logical_assignment_operator(&operator) {
                if self.short_circuits(tree, &operator, &current)? {
                    return Ok(current);
                }
                let value = self.eval(tree, right)?;
                self.env.insert(name, Held::Value(value.clone()));
                return Ok(value);
            }
            let value = self.compound_value(tree, &operator, current, right)?;
            self.env.insert(name, Held::Value(value.clone()));
            Ok(value)
        })();
        tree.leave(1);
        r
    }

    /// `_eval_member_assignment`.
    fn eval_member_assignment(&mut self, tree: &mut JsTree, member: NodeId, operator: &str, right: Option<NodeId>) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Js::MemberExpression { object, .. } = tree.kind(member).clone() else { return Err(Sig::Interp) };
            let obj = self.eval(tree, object)?;
            let key = self.member_key(tree, member)?;
            let value = if operator == "=" {
                self.eval(tree, right)?
            } else if is_logical_assignment_operator(operator) {
                let old = self.get_property(tree, &obj, &key)?;
                if self.short_circuits(tree, operator, &old)? {
                    return Ok(old);
                }
                self.eval(tree, right)?
            } else {
                let current = self.get_property(tree, &obj, &key)?;
                self.compound_value(tree, operator, current, right)?
            };
            self.set_property(tree, &obj, &key, value.clone())?;
            Ok(value)
        })();
        tree.leave(1);
        r
    }

    /// `_eval_call`.
    fn eval_call(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Js::CallExpression { callee, arguments, .. } = tree.kind(node).clone() else { return Err(Sig::Interp) };
            let Some(callee) = callee else { return Err(Sig::Interp) };
            match tree.kind(callee) {
                Js::MemberExpression { .. } => self.eval_method_call(tree, node),
                Js::Identifier { .. } => self.eval_function_call(tree, node),
                Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => self.eval_inline_call(tree, callee, &arguments),
                _ => Err(Sig::Interp),
            }
        })();
        tree.leave(1);
        r
    }

    fn eval_arguments(&mut self, tree: &mut JsTree, arguments: &[NodeId]) -> R<Vec<Value>> {
        let mut args = Vec::with_capacity(arguments.len());
        for a in arguments {
            args.push(self.eval(tree, Some(*a))?);
        }
        Ok(args)
    }

    /// `_eval_function_call`.
    fn eval_function_call(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Js::CallExpression { callee: Some(callee), arguments, optional, .. } = tree.kind(node).clone() else { return Err(Sig::Interp) };
            let Some(name) = identifier_name(tree, Some(callee)) else { return Err(Sig::Interp) };
            let args = self.eval_arguments(tree, &arguments)?;
            if let Some(target) = self.env.get(&name).cloned() {
                match target {
                    Held::Value(Value::Function(func)) => return self.call_function(tree, func, args),
                    Held::Value(v) if optional && v.is_nullish() => return Ok(Value::Undefined),
                    _ => return Err(js_throw(tree, "TypeError", &format!("{} is not a function", name))),
                }
            }
            if let Some(func) = self.resolve_function_node(tree, callee)? {
                return self.call_function(tree, func, args);
            }
            let environment = self.environment(tree)?;
            let builtin = registered_builtin_framed(tree, Owner::Global, &name, environment)?;
            if let Some(builtin) = builtin {
                if self.names_a_runtime_builtin(tree, callee)? {
                    self.require_convertible_arguments(tree, &args)?;
                    return builtin.call_inner(tree, None, &args);
                }
            }
            Err(Sig::Interp)
        })();
        tree.leave(1);
        r
    }

    /// `_eval_method_call`.
    fn eval_method_call(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        enter(tree, 1)?;
        let r = self.eval_method_call_inner(tree, node);
        tree.leave(1);
        r
    }

    fn eval_method_call_inner(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        let Js::CallExpression { callee: Some(member), arguments, .. } = tree.kind(node).clone() else { return Err(Sig::Interp) };
        let Js::MemberExpression { object, optional, .. } = tree.kind(member).clone() else { return Err(Sig::Interp) };
        if let Some(object) = object {
            if let Js::Identifier { name, .. } = tree.kind(object) {
                if is_static_object(name) {
                    let static_name: &'static str = STATIC_OBJECTS.iter().copied().find(|s| s == name).unwrap();
                    let method_name = self.member_key(tree, member)?;
                    let args = self.eval_arguments(tree, &arguments)?;
                    let environment = self.environment(tree)?;
                    let builtin = registered_builtin_framed(tree, Owner::Static(static_name), &method_name, environment)?;
                    if let Some(builtin) = builtin {
                        if !self.names_a_static_object(tree, object)? {
                            return Err(Sig::Interp);
                        }
                        if !self.callee_is_intact(tree, node)? {
                            return Err(Sig::Interp);
                        }
                        self.require_convertible_arguments(tree, &args)?;
                        return builtin.call_inner(tree, None, &args);
                    }
                    return Err(Sig::Interp);
                }
            }
        }
        let held = self.eval_held(tree, object)?;
        if let Held::Value(v) = &held {
            if v.is_nullish() {
                if optional {
                    return Ok(Value::Undefined);
                }
                let text = to_string(tree, v)?;
                return Err(js_throw(tree, "TypeError", &format!("Cannot read properties of {} (reading a method)", text)));
            }
        }
        let method_name = self.member_key(tree, member)?;
        let args = self.eval_arguments(tree, &arguments)?;
        let obj = match held {
            Held::Value(v) => v,
            // the arguments object has no method this computes
            Held::Arguments(_) => {
                let environment = self.environment(tree)?;
                registered_builtin_framed(tree, Owner::Type("JsArguments"), &method_name, environment)?;
                return Err(Sig::Interp);
            }
        };
        if matches!(obj, Value::Str(_) | Value::Array(_) | Value::Buffer(_)) && is_sequence_data_property(&method_name) {
            let text = to_string(tree, &obj)?;
            return Err(js_throw(tree, "TypeError", &format!("{}.{} is not a function", text, method_name)));
        }
        let obj_type = value_type(tree, &obj);
        let environment = self.environment(tree)?;
        let mut builtin = registered_builtin_framed(tree, Owner::Type(obj_type), &method_name, environment)?;
        if builtin.is_none() && obj_type == "JsBuffer" && BUFFER_BORROWED_ARRAY_METHODS.contains(&method_name.as_str()) {
            let environment = self.environment(tree)?;
            builtin = registered_builtin_framed(tree, Owner::Type("list"), &method_name, environment)?;
        }
        if let Some(builtin) = builtin {
            if !self.prototype_is_intact(tree, obj_type)? {
                return Err(Sig::Interp);
            }
            self.require_convertible_arguments(tree, &args)?;
            let result = builtin.call_inner(tree, Some(&obj), &args)?;
            if let (Value::Buffer(_), Value::Array(items)) = (&obj, &result) {
                let items = items.borrow().clone();
                return Ok(Value::new_buffer(items));
            }
            return Ok(result);
        }
        if obj.as_list().is_some() && ARRAY_HOF_METHODS.contains(&method_name.as_str()) {
            if !self.prototype_is_intact(tree, obj_type)? {
                return Err(Sig::Interp);
            }
            let result = self.eval_array_hof(tree, &obj, &method_name, &args)?;
            if matches!(obj, Value::Buffer(_)) && BUFFER_PRESERVING_HOFS.contains(&method_name.as_str()) {
                if let Some(list) = result.as_list() {
                    let items = list.borrow().clone();
                    let mut bytes = Vec::with_capacity(items.len());
                    for item in &items {
                        bytes.push(Value::Number(buffer_byte(tree, item)? as f64));
                    }
                    return Ok(Value::new_buffer(bytes));
                }
            }
            return Ok(result);
        }
        if let Value::Function(func) = obj {
            if matches!(tree.kind(func), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
                if (method_name == "call" || method_name == "apply") && !self.prototype_is_intact(tree, obj_type)? {
                    return Err(Sig::Interp);
                }
                if method_name == "call" {
                    let rest = if args.len() > 1 { args[1..].to_vec() } else { Vec::new() };
                    return self.call_function(tree, func, rest);
                }
                if method_name == "apply" {
                    let array = args.get(1).cloned().unwrap_or(Value::Undefined);
                    let applied = arguments_applied(tree, &array)?;
                    return self.call_function(tree, func, applied);
                }
            }
        }
        Err(Sig::Interp)
    }

    /// `_builtins_intact` asked two frames below where it is asked from (a failure is noted).
    fn builtins_intact_inner(&mut self, tree: &mut JsTree) -> bool {
        tree.leave(2);
        let answer = self.builtins_intact(tree).unwrap_or(false);
        let _ = tree.enter(2);
        answer
    }

    /// `_builtins_intact`.
    fn builtins_intact(&mut self, tree: &mut JsTree) -> R<bool> {
        enter(tree, 1)?;
        let answer = match &self.trust {
            None => false,
            Some(trust) => trust.cleared(tree),
        };
        tree.leave(1);
        if tree.failed() {
            return Err(Sig::Failed);
        }
        Ok(answer)
    }

    /// `_callee_is_intact`.
    fn callee_is_intact(&mut self, tree: &mut JsTree, node: NodeId) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if let Some(answer) = self.intact_callees.get(&node) {
                return Ok(*answer);
            }
            let answer = match self.effects {
                None => true,
                Some(effects) => {
                    if self.builtins_intact(tree)? {
                        effects.call_names_an_unwritten_builtin(tree, node, None)
                    } else {
                        effects.call_is_foldable(tree, node, None, None)
                    }
                }
            };
            if tree.failed() {
                return Err(Sig::Failed);
            }
            self.intact_callees.insert(node, answer);
            Ok(answer)
        })();
        tree.leave(1);
        r
    }

    /// `_require_uninterceptable`.
    fn require_uninterceptable(&mut self, tree: &mut JsTree, value: &Value) -> R<()> {
        enter(tree, 1)?;
        let r = self.coerces_uninterceptably(tree, value);
        tree.leave(1);
        if r? {
            Ok(())
        } else {
            Err(Sig::Interp)
        }
    }

    /// `_require_convertible_arguments`.
    fn require_convertible_arguments(&mut self, tree: &mut JsTree, args: &[Value]) -> R<()> {
        enter(tree, 1)?;
        let mut r = Ok(());
        for arg in args {
            r = self.require_uninterceptable(tree, arg);
            if r.is_err() {
                break;
            }
        }
        tree.leave(1);
        r
    }

    /// `_coerces_uninterceptably`.
    fn coerces_uninterceptably(&mut self, tree: &mut JsTree, value: &Value) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            probe(tree, 1)?;
            if converts_uninterceptably(value) {
                return Ok(true);
            }
            #[cfg(test)]
            tests::ASKED_HELPER_COERCION.with(|asked| asked.set(true));
            let answer = if self.builtins_intact(tree)? {
                coerces_uninterceptably_from_written_chain(tree, self.effects.map(|e| &**e), value)
            } else {
                coerces_uninterceptably(tree, self.effects.map(|e| &**e), value)
            };
            if tree.failed() {
                return Err(Sig::Failed);
            }
            Ok(answer)
        })();
        tree.leave(1);
        r
    }

    /// `_prototype_is_intact`.
    fn prototype_is_intact(&mut self, tree: &mut JsTree, value_type: &'static str) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if let Some(answer) = self.intact_prototypes.get(value_type) {
                return Ok(*answer);
            }
            let answer = match &self.trust {
                None => true,
                Some(trust) => trust.prototype(tree, value_type),
            };
            if tree.failed() {
                return Err(Sig::Failed);
            }
            self.intact_prototypes.insert(value_type, answer);
            Ok(answer)
        })();
        tree.leave(1);
        r
    }

    /// `_chain_is_intact`.
    fn chain_is_intact(&mut self, tree: &mut JsTree, value_type: &'static str) -> R<bool> {
        enter(tree, 1)?;
        let answer = match &self.trust {
            None => true,
            Some(trust) => trust.chain(tree, value_type),
        };
        tree.leave(1);
        if tree.failed() {
            return Err(Sig::Failed);
        }
        Ok(answer)
    }

    /// `_callback_is_contained`.
    fn callback_is_contained(&mut self, tree: &mut JsTree, callback: NodeId) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let model = match self.summary_model(tree, callback)? {
                Some(m) => Some(m),
                None => self.effects.or(self.summaries),
            };
            let Some(model) = model else { return Ok(true) };
            Ok(model.summary_of(callback).is_literal_replaceable())
        })();
        tree.leave(1);
        r
    }

    /// `_eval_array_hof`.
    fn eval_array_hof(&mut self, tree: &mut JsTree, arr: &Value, method: &str, args: &[Value]) -> R<Value> {
        enter(tree, 1)?;
        let r = self.eval_array_hof_inner(tree, arr, method, args);
        tree.leave(1);
        r
    }

    fn eval_array_hof_inner(&mut self, tree: &mut JsTree, arr: &Value, method: &str, args: &[Value]) -> R<Value> {
        let Some(callback) = args.first() else { return Err(Sig::Interp) };
        let Value::Function(callback) = *callback else { return Err(Sig::Interp) };
        if !self.callback_is_contained(tree, callback)? {
            return Err(Sig::Interp);
        }
        let length = arr.as_list().unwrap().borrow().len();
        let index = |i: usize| Value::Number(i as f64);
        match method {
            "every" | "some" | "filter" | "forEach" | "map" => {
                let mut kept: Vec<Value> = Vec::new();
                for i in 0..length {
                    let item = element_at(tree, arr, i)?;
                    if matches!(item, Value::Hole) {
                        if method == "map" {
                            kept.push(Value::Hole);
                        }
                        continue;
                    }
                    self.tick(tree)?;
                    let result = self.call_function(tree, callback, vec![item.clone(), index(i), arr.clone()])?;
                    match method {
                        "every" => {
                            if !truthy(tree, &result)? {
                                return Ok(Value::Bool(false));
                            }
                        }
                        "some" => {
                            if truthy(tree, &result)? {
                                return Ok(Value::Bool(true));
                            }
                        }
                        "filter" => {
                            if truthy(tree, &result)? {
                                kept.push(item);
                            }
                        }
                        "map" => kept.push(result),
                        _ => {}
                    }
                }
                Ok(match method {
                    "every" => Value::Bool(true),
                    "some" => Value::Bool(false),
                    "forEach" => Value::Undefined,
                    _ => Value::new_array(kept),
                })
            }
            "find" | "findIndex" => {
                for i in 0..length {
                    self.tick(tree)?;
                    let at = element_at(tree, arr, i)?;
                    let element = element_read(tree, at)?;
                    let result = self.call_function(tree, callback, vec![element.clone(), index(i), arr.clone()])?;
                    if truthy(tree, &result)? {
                        return Ok(if method == "find" { element } else { index(i) });
                    }
                }
                Ok(if method == "find" { Value::Undefined } else { Value::Number(-1.0) })
            }
            "reduce" => {
                let mut start;
                let mut acc;
                if args.len() >= 2 {
                    acc = args[1].clone();
                    start = 0;
                } else {
                    start = 0;
                    let list = arr.as_list().unwrap().clone();
                    while start < list.borrow().len() && matches!(list.borrow()[start], Value::Hole) {
                        start += 1;
                    }
                    if start == list.borrow().len() {
                        return Err(js_throw(tree, "TypeError", "Reduce of empty array with no initial value"));
                    }
                    acc = list.borrow()[start].clone();
                    start += 1;
                }
                for i in start..length {
                    let item = element_at(tree, arr, i)?;
                    if matches!(item, Value::Hole) {
                        continue;
                    }
                    self.tick(tree)?;
                    acc = self.call_function(tree, callback, vec![acc, item, index(i), arr.clone()])?;
                }
                Ok(acc)
            }
            _ => Err(Sig::Interp),
        }
    }

    /// `_eval_inline_call`.
    fn eval_inline_call(&mut self, tree: &mut JsTree, func: NodeId, arguments: &[NodeId]) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let args = self.eval_arguments(tree, arguments)?;
            self.call_function(tree, func, args)
        })();
        tree.leave(1);
        r
    }

    /// `_mutates_captured_binding`.
    fn mutates_captured_binding(&mut self, tree: &mut JsTree, func: NodeId) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let parameters = named_parameters(tree, func);
            probe(tree, named_parameters_depth(&parameters))?;
            let mut local_names: HashSet<String> = match &parameters {
                None => HashSet::new(),
                Some(p) => {
                    // `NamedParameters.names`
                    probe(tree, 1)?;
                    p.names()
                }
            };
            if let Some(parameters) = &parameters {
                for (_, default) in &parameters.named {
                    if let Some(default) = default {
                        if self.writes_a_name_of_the_caller(tree, *default, &local_names)? {
                            return Ok(true);
                        }
                    }
                }
            }
            let Some(body) = tree.kind(func).function_body().filter(|b| matches!(tree.kind(*b), Js::BlockStatement { .. })) else { return Ok(false) };
            if let Js::FunctionDeclaration { id, .. } = tree.kind(func) {
                if let Some(name) = identifier_name(tree, *id) {
                    local_names.insert(name);
                }
            }
            // the loop over `walk_scope` and `Node.children`
            probe(tree, 2)?;
            for node in walk_scope(tree, body, false) {
                match tree.kind(node) {
                    Js::VariableDeclaration { declarations, .. } => {
                        for &decl in declarations {
                            if let Js::VariableDeclarator { id, .. } = tree.kind(decl) {
                                if let Some(name) = identifier_name(tree, *id) {
                                    local_names.insert(name);
                                }
                            }
                        }
                    }
                    Js::FunctionDeclaration { id, .. } => {
                        if let Some(name) = identifier_name(tree, *id) {
                            local_names.insert(name);
                        }
                    }
                    _ => {}
                }
            }
            self.writes_a_name_of_the_caller(tree, body, &local_names)
        })();
        tree.leave(1);
        r
    }

    /// `_writes_a_name_of_the_caller`.
    fn writes_a_name_of_the_caller(&mut self, tree: &mut JsTree, code: NodeId, local_names: &HashSet<String>) -> R<bool> {
        // the method and the generator `walk_scope`; `Node.children` below the generator once it
        // is resumed past the first node
        probe(tree, 2)?;
        for (k, node) in walk_scope(tree, code, false).into_iter().enumerate() {
            if k == 1 {
                probe(tree, 3)?;
            }
            let name = match tree.kind(node) {
                Js::AssignmentExpression { left, .. } => identifier_name(tree, *left),
                Js::UpdateExpression { argument, .. } => identifier_name(tree, *argument),
                _ => None,
            };
            let Some(name) = name else { continue };
            if !local_names.contains(&name) && self.env.contains_key(&name) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `_callee_writes`.
    fn callee_writes(&mut self, tree: &mut JsTree, func: NodeId) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if self.effects.is_none() && self.summaries.is_none() {
                return Ok(false);
            }
            let Some(model) = self.summary_model(tree, func)? else { return Ok(true) };
            let summary = model.summary_of(func);
            // the property `writes_captured`
            if summary.writes_global {
                return Ok(true);
            }
            probe(tree, 1)?;
            Ok(summary.writes_captured())
        })();
        tree.leave(1);
        r
    }

    /// `_summary_model`.
    fn summary_model(&mut self, tree: &mut JsTree, func: NodeId) -> R<Option<&'a Rc<EffectModel>>> {
        enter(tree, 1)?;
        let mut found = None;
        for model in [self.summaries, self.effects].into_iter().flatten() {
            if model.summarizes(func) {
                found = Some(model);
                break;
            }
        }
        tree.leave(1);
        if tree.failed() {
            return Err(Sig::Failed);
        }
        Ok(found)
    }

    /// `_call_function`.
    fn call_function(&mut self, tree: &mut JsTree, func: NodeId, args: Vec<Value>) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if self.depth >= MAX_RECURSION {
                return Err(Sig::Interp);
            }
            if self.model.is_none() {
                return self.call_child(tree, func, args);
            }
            noted_node(ReadKind::Callee, func);
            enter(tree, 3)?;
            let r = self.call_child(tree, func, args);
            tree.leave(3);
            r
        })();
        tree.leave(1);
        r
    }

    /// `_call_child`.
    fn call_child(&mut self, tree: &mut JsTree, func: NodeId, args: Vec<Value>) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if self.mutates_captured_binding(tree, func)? {
                return Err(Sig::Interp);
            }
            if self.callee_writes(tree, func)? {
                return Err(Sig::Interp);
            }
            let setup = Setup {
                max_iterations: 1.max(self.max_iterations.saturating_sub(self.iterations)),
                effects: self.effects,
                model: self.model,
                anchor: self.anchor,
                tampering: self.tampering,
                established: self.established,
                constant: self.constant,
                entered: Some(self.entered.clone()),
                constants: Some(self.constants.clone()),
                depth: self.depth + 1,
                summaries: self.summaries,
            };
            let mut child = JsInterpreter::new(tree, setup);
            if tree.failed() {
                return Err(Sig::Failed);
            }
            let result = child.execute_sig(tree, func, &args);
            self.iterations += child.iterations;
            result
        })();
        tree.leave(1);
        r
    }

    /// `_eval_member`.
    fn eval_member(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Js::MemberExpression { object, optional, .. } = tree.kind(node).clone() else { return Err(Sig::Interp) };
            if let Some(object) = object {
                if matches!(tree.kind(object), Js::Identifier { name, .. } if is_static_object(name)) {
                    return Err(Sig::Interp);
                }
            }
            let held = self.eval_held(tree, object)?;
            if optional {
                if let Held::Value(v) = &held {
                    if v.is_nullish() {
                        return Ok(Value::Undefined);
                    }
                }
            }
            let key = self.member_key(tree, node)?;
            match held {
                Held::Arguments(values) => self.read_arguments_element(tree, node, &values, &key),
                Held::Value(obj) => self.get_property(tree, &obj, &key),
            }
        })();
        tree.leave(1);
        r
    }

    /// `_read_arguments_element`.
    fn read_arguments_element(&mut self, tree: &mut JsTree, node: NodeId, values: &[Value], key: &str) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if key == "length" {
                return Ok(Value::Number(values.len() as f64));
            }
            probe(tree, canonical_depth(key))?;
            if let Some(index) = canonical_array_index(key) {
                if (index as usize) < values.len() {
                    return Ok(values[index as usize].clone());
                }
            }
            Err(raised(tree, Sig::Irreducible(node)))
        })();
        tree.leave(1);
        r
    }

    /// `_eval_template`.
    fn eval_template(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        enter(tree, 1)?;
        let r = self.eval_template_inner(tree, node);
        tree.leave(1);
        r
    }

    fn eval_template_inner(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        let Js::TemplateLiteral { quasis, expressions } = tree.kind(node).clone() else { return Err(Sig::Interp) };
        let runs: Vec<Option<String>> = quasis
            .iter()
            .map(|q| match tree.kind(*q) {
                Js::TemplateElement { value, .. } => value.clone(),
                _ => None,
            })
            .collect();
        // `any` over a generator expression
        probe(tree, 1)?;
        if runs.iter().any(|r| r.is_none()) {
            return Err(raised(tree, Sig::Irreducible(node)));
        }
        // `joined_text` (one frame) over the generator `parts` (one frame below it)
        let result = (|| -> R<_> {
            enter(tree, 1)?;
            let r = (|| -> R<_> {
                let mut joiner = crate::scripts::js::values::TextJoiner::new("");
                enter(tree, 1)?;
                let parts = (|| -> R<_> {
                    let mut collected: Vec<String> = Vec::new();
                    for (i, run) in runs.iter().enumerate() {
                        collected.push(run.clone().unwrap());
                        // the run is handed to `joined_text`, which asks its length
                        tree.leave(1);
                        let pushed = probe(tree, 1).and_then(|_| joiner.push(tree, collected.pop().unwrap()).map_err(Sig::from));
                        enter(tree, 1)?;
                        pushed?;
                        if i < expressions.len() {
                            let value = self.eval(tree, Some(expressions[i]))?;
                            self.require_uninterceptable(tree, &value)?;
                            let text = to_string(tree, &value)?;
                            tree.leave(1);
                            let pushed = probe(tree, 1).and_then(|_| joiner.push(tree, text).map_err(Sig::from));
                            enter(tree, 1)?;
                            pushed?;
                        }
                    }
                    Ok(())
                })();
                tree.leave(1);
                parts?;
                Ok(Value::Str(joiner.finish()))
            })();
            tree.leave(1);
            r
        })();
        match result {
            Err(Sig::Host) => Err(Sig::Interp),
            other => other,
        }
    }

    /// `_eval_object`.
    fn eval_object(&mut self, tree: &mut JsTree, node: NodeId) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            probe(tree, 1)?;
            if object_sets_prototype(tree, node) {
                return Err(Sig::Interp);
            }
            let Js::ObjectExpression { properties, .. } = tree.kind(node).clone() else { return Err(Sig::Interp) };
            let mut result: IndexMap<String, Value> = IndexMap::new();
            for prop in properties {
                let Js::Property { key, value, computed, kind, .. } = tree.kind(prop).clone() else { return Err(Sig::Interp) };
                if kind != PropertyKind::Init {
                    return Err(Sig::Interp);
                }
                let key_text = if computed {
                    let k = self.eval(tree, key)?;
                    to_string(tree, &k)?
                } else {
                    match key.map(|k| tree.kind(k).clone()) {
                        Some(Js::Identifier { name, .. }) => name,
                        Some(Js::StringLiteral { value: Some(v), .. }) => v,
                        Some(Js::StringLiteral { value: None, .. }) => return Err(Sig::Interp),
                        Some(Js::NumericLiteral { value, .. }) => to_string(tree, &Value::Number(value))?,
                        _ => return Err(Sig::Interp),
                    }
                };
                let v = self.eval(tree, value)?;
                result.insert(key_text, v);
            }
            Ok(Value::new_object(result))
        })();
        tree.leave(1);
        r
    }

    /// `_member_key`.
    fn member_key(&mut self, tree: &mut JsTree, node: NodeId) -> R<String> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let Js::MemberExpression { property, computed, .. } = tree.kind(node).clone() else { return Err(Sig::Interp) };
            if computed {
                let val = self.eval(tree, property)?;
                self.require_uninterceptable(tree, &val)?;
                return Ok(to_string(tree, &val)?);
            }
            identifier_name(tree, property).ok_or(Sig::Interp)
        })();
        tree.leave(1);
        r
    }

    /// `_get_property`.
    fn get_property(&mut self, tree: &mut JsTree, obj: &Value, key: &str) -> R<Value> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            if obj.is_nullish() {
                let text = to_string(tree, obj)?;
                return Err(js_throw(tree, "TypeError", &format!("Cannot read properties of {} (reading '{}')", text, key)));
            }
            probe(tree, read_data_property_depth(obj, key))?;
            let (outcome, value) = read_data_property(obj, key);
            if outcome == MemberRead::Found {
                return Ok(value);
            }
            if self.property_is_absent(tree, obj, key)? {
                return Ok(Value::Undefined);
            }
            Err(Sig::Interp)
        })();
        tree.leave(1);
        r
    }

    /// `_property_is_absent`.
    fn property_is_absent(&mut self, tree: &mut JsTree, obj: &Value, key: &str) -> R<bool> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let obj_type = value_type(tree, obj);
            let effects = self.effects.map(|e| &**e);
            // the function and `_absent` (the helper counts neither)
            enter(tree, 2)?;
            let answer = if self.builtins_intact_inner(tree) {
                property_absent_from_written_chain(tree, effects, obj_type, key)
            } else {
                property_provably_absent(tree, effects, obj_type, key)
            };
            tree.leave(2);
            if tree.failed() {
                return Err(Sig::Failed);
            }
            Ok(answer)
        })();
        tree.leave(1);
        r
    }

    /// `_set_property`.
    fn set_property(&mut self, tree: &mut JsTree, obj: &Value, key: &str, value: Value) -> R<()> {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            match obj {
                Value::Object(o) => {
                    if key == PROTO_KEY && !o.borrow().contains_key(key) {
                        return Err(Sig::Interp);
                    }
                    o.borrow_mut().insert(key.to_string(), value);
                    Ok(())
                }
                Value::Buffer(b) => {
                    probe(tree, canonical_depth(key))?;
                    let Some(index) = canonical_array_index(key) else { return Err(Sig::Interp) };
                    let byte = buffer_byte(tree, &value)?;
                    let mut list = b.borrow_mut();
                    if (index as usize) < list.len() {
                        list[index as usize] = Value::Number(byte as f64);
                    }
                    Ok(())
                }
                Value::Array(a) => {
                    if is_sequence_data_property(key) {
                        let new_len = to_array_length(tree, &value)? as usize;
                        let mut list = a.borrow_mut();
                        if new_len > list.len() {
                            if new_len > MAX_ARRAY_LEN {
                                return Err(Sig::Interp);
                            }
                            list.resize(new_len, Value::Hole);
                            return Ok(());
                        }
                        list.truncate(new_len);
                        return Ok(());
                    }
                    probe(tree, canonical_depth(key))?;
                    if let Some(index) = canonical_array_index(key) {
                        let index = index as usize;
                        if index >= MAX_ARRAY_LEN {
                            return Err(Sig::Interp);
                        }
                        let mut list = a.borrow_mut();
                        if index > list.len() {
                            list.resize(index, Value::Hole);
                        }
                        if index == list.len() {
                            list.push(value);
                        } else {
                            list[index] = value;
                        }
                        return Ok(());
                    }
                    Err(Sig::Interp)
                }
                _ => Err(Sig::Interp),
            }
        })();
        tree.leave(1);
        r
    }
}

/// A helper of `deobfuscation.helpers` that counts no frame of its own: the function, and the
/// leaf `property_is_inherited` below it.
fn leaf_helper(tree: &mut JsTree, f: impl FnOnce(&mut JsTree) -> bool) -> R<bool> {
    enter(tree, 1)?;
    let answer = probe(tree, 1).map(|_| f(tree));
    tree.leave(1);
    let answer = answer?;
    if tree.failed() {
        return Err(Sig::Failed);
    }
    Ok(answer)
}

/// The frames of `read_data_property(obj, key)`: the function, and `canonical_array_index` where
/// a string or an array is asked a key other than `length`.
fn read_data_property_depth(obj: &Value, key: &str) -> usize {
    match obj {
        Value::Str(_) | Value::Array(_) | Value::Buffer(_) if !is_sequence_data_property(key) => 1 + canonical_depth(key),
        _ => 1,
    }
}
