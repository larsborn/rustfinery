//! The interpreter that runs a script function over the value domain: a port of
//! `refinery.lib.scripts.au3.analysis.interpreter`.
//!
//! The reference signals through exceptions: `_Refusal` (the run proves nothing), `_Return`,
//! `_ExitLoop`, `_ContinueLoop`, `_ContinueCase`. Here they are the variants of [`Signal`];
//! [`Signal::Fail`] stands for every other exception and for `RecursionError`, which no handler
//! of the interpreter catches: the failure is on the tree.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::builtins::evaluate_builtin;
use super::constants::{constant_value, within_limit_in, Policy};
use super::scopes::Au3ScopeModel;
use super::values::*;
use crate::error::Error;
use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::base::NodeId;

const MAX_INTERPRETER_ITERATIONS: usize = 100_000;
const MAX_INTERPRETER_PAYLOAD_LEN: usize = 1_000_000;
const MAX_INTERPRETER_ARRAY_LEN: i128 = 1_000_000;
const MAX_INTERPRETER_DEPTH: usize = 64;

/// The may-write summary of every script function: the names a call may write, or `None` for
/// a call that may write anything.
pub type Summaries = HashMap<String, Option<Rc<HashSet<String>>>>;

/// The exceptions of the reference interpreter.
#[derive(Debug)]
enum Signal {
    Refusal,
    Return(Au3Value),
    ExitLoop(i64),
    ContinueLoop(i64),
    ContinueCase,
    /// Any other exception; the failure is noted on the tree.
    Fail,
}

type Run<T> = Result<T, Signal>;

/// `_nested_array`.
fn nested_array(value: &Au3Value) -> bool {
    match value {
        Au3Value::Array(elements) => elements.iter().any(|e| e.kind() == Kind::Array),
        _ => false,
    }
}

/// `_Budget`.
#[derive(Default)]
struct Budget {
    steps: Cell<usize>,
    depth: Cell<usize>,
}

impl Budget {
    fn spend(&self, tree: &mut Au3Tree) -> Run<()> {
        if !tree.probe(1) {
            return Err(Signal::Fail);
        }
        self.steps.set(self.steps.get() + 1);
        if self.steps.get() > MAX_INTERPRETER_ITERATIONS {
            return Err(Signal::Refusal);
        }
        Ok(())
    }
}

/// A local of a frame: a value or an array the frame owns.
enum Local {
    Value(Au3Value),
    Array(Rc<RefCell<Vec<Au3Value>>>),
}

/// `_Frame`.
struct Frame<'a> {
    globals: &'a HashMap<String, Au3Value>,
    budget: &'a Budget,
    probing: bool,
    locals: HashMap<String, Local>,
    literals: Literals,
}

impl<'a> Frame<'a> {
    fn read(&self, name: &str) -> Run<Au3Value> {
        match self.locals.get(name) {
            Some(Local::Value(value)) => Ok(value.clone()),
            Some(Local::Array(elements)) => Ok(of_array(elements.borrow().clone())),
            None => self.globals.get(name).cloned().ok_or(Signal::Refusal),
        }
    }

    fn write(&mut self, name: &str, value: Au3Value) {
        let stored = match value {
            Au3Value::Array(elements) => Local::Array(Rc::new(RefCell::new(elements.as_ref().clone()))),
            value => Local::Value(value),
        };
        self.locals.insert(name.to_string(), stored);
    }

    fn array(&self, name: &str) -> Run<Rc<RefCell<Vec<Au3Value>>>> {
        match self.locals.get(name) {
            Some(Local::Array(elements)) => Ok(elements.clone()),
            _ => Err(Signal::Refusal),
        }
    }
}

/// `Au3Probe`.
#[derive(Clone, Debug)]
pub struct Au3Probe {
    pub value: Option<Au3Value>,
    pub steps: usize,
}

/// `Au3Interpreter`.
pub struct Au3Interpreter<'m> {
    functions: &'m HashMap<String, NodeId>,
    function_names: Rc<Functions>,
    summaries: &'m Summaries,
}

/// The policy of one frame: the lookup reads the frame, the call hook runs script functions,
/// the fallback evaluates assignments, array accesses and array literals.
struct FramePolicy<'p, 'a, 'm> {
    interpreter: &'p Au3Interpreter<'m>,
    frame: &'p mut Frame<'a>,
}

impl Policy for FramePolicy<'_, '_, '_> {
    fn functions(&self) -> Rc<Functions> {
        self.interpreter.function_names.clone()
    }

    fn limit(&self) -> Option<usize> {
        Some(MAX_INTERPRETER_PAYLOAD_LEN)
    }

    fn literals(&mut self) -> &mut Literals {
        &mut self.frame.literals
    }

    fn has_lookup(&self) -> bool {
        true
    }

    fn lookup(&mut self, tree: &mut Au3Tree, name: &str) -> Option<Au3Value> {
        // The lambda and `_frame_value`.
        if !tree.probe(2) {
            return None;
        }
        self.frame.read(name).ok()
    }

    fn has_call(&self) -> bool {
        true
    }

    fn call(&mut self, tree: &mut Au3Tree, name: &str, arguments: &[Au3Value]) -> Option<Au3Value> {
        // The lambda.
        if !tree.enter(1) {
            return None;
        }
        let result = self.interpreter.run_call(tree, name, arguments, self.frame);
        tree.leave(1);
        result
    }

    fn has_fallback(&self) -> bool {
        true
    }

    fn fallback(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<Au3Value> {
        // The lambda.
        if !tree.enter(1) {
            return None;
        }
        let result = self.interpreter.eval_special(tree, node, self.frame);
        tree.leave(1);
        result
    }
}

/// `int(number)` of the reference for a subscript.
fn integer(tree: &mut Au3Tree, number: Number) -> Run<i128> {
    match number {
        Number::Int(v) => Ok(v as i128),
        Number::Float(v) => {
            if v.is_nan() {
                tree.fail_with(Error::Value("cannot convert float NaN to integer".into()));
                Err(Signal::Fail)
            } else if v.is_infinite() {
                tree.fail_with(Error::Overflow("cannot convert float infinity to integer".into()));
                Err(Signal::Fail)
            } else {
                Ok(v.trunc().clamp(-1e30, 1e30) as i128)
            }
        }
    }
}

impl<'m> Au3Interpreter<'m> {
    pub fn new(scope_model: &'m Au3ScopeModel, summaries: &'m Summaries) -> Au3Interpreter<'m> {
        Au3Interpreter { functions: &scope_model.functions, function_names: scope_model.function_names(), summaries }
    }

    /// `call`: the value the call returns, or `None` when the run proves nothing. A failure of
    /// the reference is noted on the tree.
    pub fn call(&self, tree: &mut Au3Tree, function: NodeId, arguments: &[Au3Value], globals: &HashMap<String, Au3Value>) -> Option<Au3Value> {
        if !tree.enter(1) {
            return None;
        }
        let budget = Budget::default();
        let result = self.call_function(tree, function, arguments.to_vec(), globals, &budget, false).ok();
        tree.leave(1);
        result
    }

    /// `probe`: the value and the steps of a run without globals, in which no script function
    /// is called.
    pub fn probe(&self, tree: &mut Au3Tree, function: NodeId, arguments: &[Au3Value]) -> Au3Probe {
        if !tree.enter(1) {
            return Au3Probe { value: None, steps: 0 };
        }
        let budget = Budget::default();
        let globals = HashMap::new();
        let value = self.call_function(tree, function, arguments.to_vec(), &globals, &budget, true).ok();
        tree.leave(1);
        Au3Probe { value, steps: budget.steps.get() }
    }

    /// `_call`.
    fn call_function(
        &self,
        tree: &mut Au3Tree,
        function: NodeId,
        arguments: Vec<Au3Value>,
        globals: &HashMap<String, Au3Value>,
        budget: &Budget,
        probing: bool,
    ) -> Run<Au3Value> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = self.call_inner(tree, function, arguments, globals, budget, probing);
        tree.leave(1);
        match result {
            Ok(()) => Ok(of_int(0)),
            Err(Signal::Return(value)) => Ok(value),
            Err(Signal::ExitLoop(_) | Signal::ContinueLoop(_) | Signal::ContinueCase) => Err(Signal::Refusal),
            Err(other) => Err(other),
        }
    }

    fn call_inner(
        &self,
        tree: &mut Au3Tree,
        function: NodeId,
        arguments: Vec<Au3Value>,
        globals: &HashMap<String, Au3Value>,
        budget: &Budget,
        probing: bool,
    ) -> Run<()> {
        let Some(name) = tree.function_name(function).map(str::to_string) else { return Err(Signal::Refusal) };
        if !probing {
            match self.summaries.get(&name) {
                Some(Some(summary)) if summary.is_empty() => {}
                _ => return Err(Signal::Refusal),
            }
        }
        let params = tree.params(function).to_vec();
        if arguments.len() > params.len() {
            return Err(Signal::Refusal);
        }
        budget.spend(tree)?;
        budget.depth.set(budget.depth.get() + 1);
        let mut frame = Frame { globals, budget, probing, locals: HashMap::new(), literals: Literals::new() };
        let result = (|| {
            if budget.depth.get() > MAX_INTERPRETER_DEPTH {
                return Err(Signal::Refusal);
            }
            for (index, parameter) in params.iter().enumerate() {
                let Au3::Parameter { variable, by_ref, default, .. } = tree.kind(*parameter).clone() else { return Err(Signal::Refusal) };
                let Some(variable) = variable else { return Err(Signal::Refusal) };
                if by_ref {
                    return Err(Signal::Refusal);
                }
                let value = if index < arguments.len() {
                    arguments[index].clone()
                } else {
                    let Some(default) = default else { return Err(Signal::Refusal) };
                    let functions = self.function_names.clone();
                    match literal_value(tree, Some(default), &functions, None) {
                        Some(value) => value,
                        None => return Err(if tree.failed() { Signal::Fail } else { Signal::Refusal }),
                    }
                };
                let name = tree.variable_name(variable).unwrap_or("").to_string();
                frame.write(&name, value);
            }
            let body = tree.body(function).to_vec();
            self.run_body(tree, &body, &mut frame)
        })();
        budget.depth.set(budget.depth.get() - 1);
        result
    }

    /// `_run_body`.
    fn run_body(&self, tree: &mut Au3Tree, body: &[NodeId], frame: &mut Frame) -> Run<()> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let mut result = Ok(());
        for statement in body {
            result = self.run_statement(tree, *statement, frame);
            if result.is_err() {
                break;
            }
        }
        tree.leave(1);
        result
    }

    /// `_run_statement`.
    fn run_statement(&self, tree: &mut Au3Tree, statement: NodeId, frame: &mut Frame) -> Run<()> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = self.run_statement_inner(tree, statement, frame);
        tree.leave(1);
        result
    }

    fn run_statement_inner(&self, tree: &mut Au3Tree, statement: NodeId, frame: &mut Frame) -> Run<()> {
        let kind = tree.kind(statement).clone();
        // The handlers of the statement kinds are methods of their own.
        let framed = |tree: &mut Au3Tree, work: &mut dyn FnMut(&mut Au3Tree) -> Run<()>| -> Run<()> {
            if !tree.enter(1) {
                return Err(Signal::Fail);
            }
            let result = work(tree);
            tree.leave(1);
            result
        };
        match kind {
            Au3::VariableDeclaration { declarations, scope, is_const, is_static } => framed(tree, &mut |tree| {
                if !declares_into_local(is_static, scope, is_const) {
                    return Err(Signal::Refusal);
                }
                for declarator in &declarations {
                    self.run_declarator(tree, *declarator, frame)?;
                }
                Ok(())
            }),
            Au3::EnumDeclaration { declarations, scope, step_operator, step_value, .. } => framed(tree, &mut |tree| {
                if scope == Some(ScopeKind::Global) {
                    return Err(Signal::Refusal);
                }
                use num_traits::ToPrimitive;
                // A step outside the int64 range is a value the domain does not hold.
                let Some(step) = step_value.to_i64() else { return Err(Signal::Refusal) };
                let step = of_int(step);
                let mut counter = Some(of_int(0));
                for declarator in &declarations {
                    let Au3::EnumDeclarator { variable, initializer } = tree.kind(*declarator).clone() else { return Err(Signal::Refusal) };
                    let Some(variable) = variable else { return Err(Signal::Refusal) };
                    let name = tree.variable_name(variable).unwrap_or("").to_string();
                    if initializer.is_some() {
                        let value = self.eval(tree, initializer, frame)?;
                        frame.write(&name, value.clone());
                        counter = apply_binary(step_operator, &value, &step);
                        continue;
                    }
                    let Some(current) = counter.clone() else { return Err(Signal::Refusal) };
                    frame.write(&name, current.clone());
                    counter = apply_binary(step_operator, &current, &step);
                }
                Ok(())
            }),
            Au3::ReDimStatement { targets } => framed(tree, &mut |tree| {
                for target in &targets {
                    let Au3::ReDimTarget { variable, dimensions } = tree.kind(*target).clone() else { return Err(Signal::Refusal) };
                    let Some(variable) = variable else { return Err(Signal::Refusal) };
                    if dimensions.len() != 1 {
                        return Err(Signal::Refusal);
                    }
                    let name = tree.variable_name(variable).unwrap_or("").to_string();
                    let array = frame.array(&name)?;
                    let value = self.eval(tree, Some(dimensions[0]), frame)?;
                    let size = self.subscript(tree, &value)?;
                    if !(1..=MAX_INTERPRETER_ARRAY_LEN).contains(&size) {
                        return Err(Signal::Refusal);
                    }
                    array.borrow_mut().resize(size as usize, of_string(""));
                }
                Ok(())
            }),
            Au3::IfStatement { test, body, elseifs, else_body, has_else } => framed(tree, &mut |tree| {
                if self.decides(tree, test, frame)? {
                    return self.run_body(tree, &body, frame);
                }
                for elseif in &elseifs {
                    let Au3::ElseIf { test, body } = tree.kind(*elseif).clone() else { continue };
                    if self.decides(tree, test, frame)? {
                        return self.run_body(tree, &body, frame);
                    }
                }
                if has_else {
                    return self.run_body(tree, &else_body, frame);
                }
                Ok(())
            }),
            Au3::WhileStatement { test, body } => framed(tree, &mut |tree| {
                while self.decides(tree, test, frame)? {
                    frame.budget.spend(tree)?;
                    if !self.run_loop_body(tree, &body, frame)? {
                        return Ok(());
                    }
                }
                Ok(())
            }),
            Au3::DoUntilStatement { body, test } => framed(tree, &mut |tree| loop {
                frame.budget.spend(tree)?;
                if !self.run_loop_body(tree, &body, frame)? {
                    return Ok(());
                }
                if self.decides(tree, test, frame)? {
                    return Ok(());
                }
            }),
            Au3::ForStatement { variable, start, limit, step, body } => framed(tree, &mut |tree| {
                let Some(variable) = variable else { return Err(Signal::Refusal) };
                let name = tree.variable_name(variable).unwrap_or("").to_string();
                let start = self.number(tree, start, frame)?;
                let limit = self.number(tree, limit, frame)?;
                let step = match step {
                    None => of_int(1),
                    Some(step) => of_number(self.number(tree, Some(step), frame)?),
                };
                let number = match to_number(&step) {
                    Some(number) if !number.is_zero() => number,
                    _ => return Err(Signal::Refusal),
                };
                frame.write(&name, of_number(start));
                let relation = if number.compare(Number::Int(0)) == std::cmp::Ordering::Greater { "<=" } else { ">=" };
                loop {
                    let current = frame.read(&name)?;
                    match compare(relation, &current, &of_number(limit)).and_then(|w| truthy(&w)) {
                        Some(true) => {}
                        _ => return Ok(()),
                    }
                    frame.budget.spend(tree)?;
                    if !self.run_loop_body(tree, &body, frame)? {
                        return Ok(());
                    }
                    let current = frame.read(&name)?;
                    let Some(advanced) = apply_binary("+", &current, &step) else { return Err(Signal::Refusal) };
                    frame.write(&name, advanced);
                }
            }),
            Au3::ForInStatement { variable, iterable, body } => framed(tree, &mut |tree| {
                let Some(variable) = variable else { return Err(Signal::Refusal) };
                let name = tree.variable_name(variable).unwrap_or("").to_string();
                let iterable = self.eval(tree, iterable, frame)?;
                let Au3Value::Array(elements) = iterable else { return Err(Signal::Refusal) };
                for element in elements.iter() {
                    frame.budget.spend(tree)?;
                    frame.write(&name, element.clone());
                    if !self.run_loop_body(tree, &body, frame)? {
                        return Ok(());
                    }
                }
                Ok(())
            }),
            Au3::SwitchStatement { discriminant, cases } => framed(tree, &mut |tree| {
                let discriminant = self.eval(tree, discriminant, frame)?;
                let Some(mut index) = self.matching_case(tree, &cases, &discriminant, frame)? else { return Ok(()) };
                while index < cases.len() {
                    let body = tree.body(cases[index]).to_vec();
                    match self.run_body(tree, &body, frame) {
                        Err(Signal::ContinueCase) => {
                            index += 1;
                            if index >= cases.len() {
                                return Err(Signal::Refusal);
                            }
                        }
                        other => return other,
                    }
                }
                Ok(())
            }),
            Au3::SelectStatement { cases } => framed(tree, &mut |tree| {
                for case in &cases {
                    let Au3::SelectCase { test, body } = tree.kind(*case).clone() else { continue };
                    if test.is_none() || self.decides(tree, test, frame)? {
                        return self.run_body(tree, &body, frame);
                    }
                }
                Ok(())
            }),
            Au3::ReturnStatement { value } => match value {
                None => Err(Signal::Return(of_int(0))),
                Some(value) => Err(Signal::Return(self.eval(tree, Some(value), frame)?)),
            },
            Au3::ExitLoopStatement { level } => Err(Signal::ExitLoop(self.loop_level(tree, level, frame)?)),
            Au3::ContinueLoopStatement { level } => Err(Signal::ContinueLoop(self.loop_level(tree, level, frame)?)),
            Au3::ContinueCaseStatement {} => Err(Signal::ContinueCase),
            Au3::ExitStatement { .. } | Au3::WithStatement { .. } | Au3::ErrorNode { .. } => Err(Signal::Refusal),
            _ => {
                for child in tree.children(statement) {
                    if tree.kind(child).is_expression() {
                        self.eval(tree, Some(child), frame)?;
                    }
                }
                Ok(())
            }
        }
    }

    /// `_run_declarator`.
    fn run_declarator(&self, tree: &mut Au3Tree, declarator: NodeId, frame: &mut Frame) -> Run<()> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = (|| {
            let Au3::VariableDeclarator { variable, dimensions, initializer } = tree.kind(declarator).clone() else { return Err(Signal::Refusal) };
            let Some(variable) = variable else { return Err(Signal::Refusal) };
            let name = tree.variable_name(variable).unwrap_or("").to_string();
            if dimensions.is_empty() {
                let mut value = of_string("");
                if initializer.is_some() {
                    value = self.eval(tree, initializer, frame)?;
                }
                frame.write(&name, value);
                return Ok(());
            }
            if dimensions.len() != 1 {
                return Err(Signal::Refusal);
            }
            let Some(dimension) = dimensions[0] else {
                let value = self.eval(tree, initializer, frame)?;
                if value.kind() != Kind::Array {
                    return Err(Signal::Refusal);
                }
                frame.write(&name, value);
                return Ok(());
            };
            let value = self.eval(tree, Some(dimension), frame)?;
            let size = self.subscript(tree, &value)?;
            if !(1..=MAX_INTERPRETER_ARRAY_LEN).contains(&size) {
                return Err(Signal::Refusal);
            }
            let mut elements = vec![of_string(""); size as usize];
            if initializer.is_some() {
                let value = self.eval(tree, initializer, frame)?;
                let Au3Value::Array(items) = value else { return Err(Signal::Refusal) };
                for (index, element) in items.iter().enumerate() {
                    if index >= elements.len() {
                        break;
                    }
                    elements[index] = element.clone();
                }
            }
            frame.write(&name, of_array(elements));
            Ok(())
        })();
        tree.leave(1);
        result
    }

    /// `_matching_case`.
    fn matching_case(&self, tree: &mut Au3Tree, cases: &[NodeId], discriminant: &Au3Value, frame: &mut Frame) -> Run<Option<usize>> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = (|| {
            for (index, case) in cases.iter().enumerate() {
                let Au3::SwitchCase { values, has_values, .. } = tree.kind(*case).clone() else { continue };
                if !has_values {
                    return Ok(Some(index));
                }
                for value in values {
                    if self.matches(tree, discriminant, value, frame)? {
                        return Ok(Some(index));
                    }
                }
            }
            Ok(None)
        })();
        tree.leave(1);
        result
    }

    /// `_matches`.
    fn matches(&self, tree: &mut Au3Tree, discriminant: &Au3Value, value: NodeId, frame: &mut Frame) -> Run<bool> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = (|| {
            if let Au3::CaseRange { start, end } = tree.kind(value).clone() {
                let low = self.eval(tree, start, frame)?;
                let high = self.eval(tree, end, frame)?;
                let within = compare("<=", &low, discriminant);
                let ending = compare("<=", discriminant, &high);
                let (Some(within), Some(ending)) = (within, ending) else { return Err(Signal::Refusal) };
                return Ok(truthy(&within) == Some(true) && truthy(&ending) == Some(true));
            }
            let other = self.eval(tree, Some(value), frame)?;
            let Some(equal) = compare("=", discriminant, &other) else { return Err(Signal::Refusal) };
            Ok(truthy(&equal) == Some(true))
        })();
        tree.leave(1);
        result
    }

    /// `_run_loop_body`: whether the loop goes on.
    fn run_loop_body(&self, tree: &mut Au3Tree, body: &[NodeId], frame: &mut Frame) -> Run<bool> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = match self.run_body(tree, body, frame) {
            Ok(()) => Ok(true),
            Err(Signal::ExitLoop(level)) => {
                if level > 1 {
                    Err(Signal::ExitLoop(level - 1))
                } else {
                    Ok(false)
                }
            }
            Err(Signal::ContinueLoop(level)) => {
                if level > 1 {
                    Err(Signal::ContinueLoop(level - 1))
                } else {
                    Ok(true)
                }
            }
            Err(other) => Err(other),
        };
        tree.leave(1);
        result
    }

    /// `_eval`.
    fn eval(&self, tree: &mut Au3Tree, node: Option<NodeId>, frame: &mut Frame) -> Run<Au3Value> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = self.eval_expression(tree, node, frame);
        tree.leave(1);
        let value = result?;
        if !within_limit_in(tree, &value, Some(MAX_INTERPRETER_PAYLOAD_LEN)) || nested_array(&value) {
            return Err(Signal::Refusal);
        }
        Ok(value)
    }

    /// `_eval_expression`.
    fn eval_expression(&self, tree: &mut Au3Tree, node: Option<NodeId>, frame: &mut Frame) -> Run<Au3Value> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = (|| {
            let Some(node) = node else { return Err(Signal::Refusal) };
            if matches!(tree.kind(node), Au3::Assignment { .. } | Au3::ArrayAccess { .. } | Au3::ArrayLiteral { .. }) {
                return match self.eval_special(tree, node, frame) {
                    Some(value) => Ok(value),
                    None => Err(if tree.failed() { Signal::Fail } else { Signal::Refusal }),
                };
            }
            let value = {
                let mut policy = FramePolicy { interpreter: self, frame };
                constant_value(tree, Some(node), &mut policy)
            };
            match value {
                Some(value) if !tree.failed() => Ok(value),
                _ => Err(if tree.failed() { Signal::Fail } else { Signal::Refusal }),
            }
        })();
        tree.leave(1);
        result
    }

    /// `_eval_special`: the value of an assignment, an array access or an array literal, or
    /// `None` for a refusal.
    fn eval_special(&self, tree: &mut Au3Tree, node: NodeId, frame: &mut Frame) -> Option<Au3Value> {
        if !tree.enter(1) {
            return None;
        }
        let result = (|| -> Run<Option<Au3Value>> {
            match tree.kind(node).clone() {
                Au3::Assignment { .. } => Ok(Some(self.eval_assignment(tree, node, frame)?)),
                Au3::ArrayAccess { array, index } => {
                    let array = self.eval(tree, array, frame)?;
                    let index = self.eval(tree, index, frame)?;
                    Ok(Some(self.element(tree, &array, &index)?))
                }
                Au3::ArrayLiteral { elements } => {
                    let mut values = Vec::new();
                    for element in elements {
                        values.push(self.eval(tree, Some(element), frame)?);
                    }
                    if values.iter().any(|v| v.kind() == Kind::Array) {
                        return Ok(None);
                    }
                    Ok(Some(of_array(values)))
                }
                _ => Ok(None),
            }
        })();
        tree.leave(1);
        result.unwrap_or(None)
    }

    /// `_run_call`.
    fn run_call(&self, tree: &mut Au3Tree, name: &str, arguments: &[Au3Value], frame: &mut Frame) -> Option<Au3Value> {
        if !tree.enter(1) {
            return None;
        }
        let result = (|| {
            if arguments.iter().any(|a| !within_limit_in(tree, a, Some(MAX_INTERPRETER_PAYLOAD_LEN)) || nested_array(a)) {
                return None;
            }
            if let Some(function) = self.functions.get(name) {
                if frame.probing {
                    return None;
                }
                return self.call_function(tree, *function, arguments.to_vec(), frame.globals, frame.budget, false).ok();
            }
            // `evaluate_builtin` is a function of its own.
            if !tree.probe(1) {
                return None;
            }
            evaluate_builtin(name, arguments)
        })();
        tree.leave(1);
        result
    }

    /// `_eval_assignment`.
    fn eval_assignment(&self, tree: &mut Au3Tree, node: NodeId, frame: &mut Frame) -> Run<Au3Value> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = (|| {
            let Au3::Assignment { target, operator, value } = tree.kind(node).clone() else { return Err(Signal::Refusal) };
            let Some(variable) = ast::store_target_variable(tree, target) else { return Err(Signal::Refusal) };
            let name = tree.variable_name(variable).unwrap_or("").to_string();
            let unwrapped = ast::unwrap_parens(tree, target);
            if let Some(access) = unwrapped.filter(|t| matches!(tree.kind(*t), Au3::ArrayAccess { .. })) {
                return self.eval_element_assignment(tree, operator, value, access, &name, frame);
            }
            if !unwrapped.is_some_and(|t| tree.is_variable(t)) {
                return Err(Signal::Refusal);
            }
            let result = if operator == "=" {
                self.eval(tree, value, frame)?
            } else {
                let current = frame.read(&name)?;
                let operand = self.eval(tree, value, frame)?;
                apply_binary(operator.trim_end_matches('='), &current, &operand).ok_or(Signal::Refusal)?
            };
            frame.write(&name, result.clone());
            Ok(result)
        })();
        tree.leave(1);
        result
    }

    /// `_eval_element_assignment`.
    fn eval_element_assignment(
        &self,
        tree: &mut Au3Tree,
        operator: &str,
        value: Option<NodeId>,
        target: NodeId,
        name: &str,
        frame: &mut Frame,
    ) -> Run<Au3Value> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = (|| {
            let Au3::ArrayAccess { array, index } = tree.kind(target).clone() else { return Err(Signal::Refusal) };
            if !ast::unwrap_parens(tree, array).is_some_and(|a| tree.is_variable(a)) {
                return Err(Signal::Refusal);
            }
            let array = frame.array(name)?;
            let index = self.eval(tree, index, frame)?;
            let subscript = self.subscript(tree, &index)?;
            let length = array.borrow().len() as i128;
            if !(0..length).contains(&subscript) {
                return Err(Signal::Refusal);
            }
            let result = if operator == "=" {
                self.eval(tree, value, frame)?
            } else {
                let operand = self.eval(tree, value, frame)?;
                let current = array.borrow()[subscript as usize].clone();
                apply_binary(operator.trim_end_matches('='), &current, &operand).ok_or(Signal::Refusal)?
            };
            if result.kind() == Kind::Array {
                return Err(Signal::Refusal);
            }
            // The list fetched before the value was evaluated, as in the reference: when the
            // value replaced the array, the write goes to the list no frame holds any more.
            array.borrow_mut()[subscript as usize] = result.clone();
            Ok(result)
        })();
        tree.leave(1);
        result
    }

    /// `_element`.
    fn element(&self, tree: &mut Au3Tree, array: &Au3Value, index: &Au3Value) -> Run<Au3Value> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = (|| {
            let Au3Value::Array(elements) = array else { return Err(Signal::Refusal) };
            let subscript = self.subscript(tree, index)?;
            if !(0..elements.len() as i128).contains(&subscript) {
                return Err(Signal::Refusal);
            }
            Ok(elements[subscript as usize].clone())
        })();
        tree.leave(1);
        result
    }

    /// `_subscript`.
    fn subscript(&self, tree: &mut Au3Tree, index: &Au3Value) -> Run<i128> {
        if !tree.probe(1) {
            return Err(Signal::Fail);
        }
        let Some(number) = to_number(index) else { return Err(Signal::Refusal) };
        integer(tree, number)
    }

    /// `_number`.
    fn number(&self, tree: &mut Au3Tree, node: Option<NodeId>, frame: &mut Frame) -> Run<Number> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = self.eval(tree, node, frame).and_then(|value| to_number(&value).ok_or(Signal::Refusal));
        tree.leave(1);
        result
    }

    /// `_decides`.
    fn decides(&self, tree: &mut Au3Tree, node: Option<NodeId>, frame: &mut Frame) -> Run<bool> {
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = self.eval(tree, node, frame).and_then(|value| truthy(&value).ok_or(Signal::Refusal));
        tree.leave(1);
        result
    }

    /// `_loop_level`.
    fn loop_level(&self, tree: &mut Au3Tree, node: Option<NodeId>, frame: &mut Frame) -> Run<i64> {
        let Some(node) = node else { return Ok(1) };
        if !tree.enter(1) {
            return Err(Signal::Fail);
        }
        let result = self.eval(tree, Some(node), frame).and_then(|value| match to_number(&value) {
            Some(Number::Int(level)) => Ok(level.max(1)),
            _ => Err(Signal::Refusal),
        });
        tree.leave(1);
        result
    }
}

/// `_declares_into_local`.
fn declares_into_local(is_static: bool, scope: Option<ScopeKind>, is_const: bool) -> bool {
    if is_static || scope == Some(ScopeKind::Global) {
        return false;
    }
    scope == Some(ScopeKind::Local) || is_const
}
