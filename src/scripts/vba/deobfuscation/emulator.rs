//! Evaluation of user-defined VBA functions that are called with constant arguments: a port of
//! `refinery.lib.scripts.vba.deobfuscation.emulator`.
//!
//! The interpreter evaluates expressions in this process. It reads the tree and nothing else:
//! no process is started and no file or network is touched.

use std::cmp::Ordering;

use indexmap::IndexMap;
use num_bigint::BigInt;

use super::helpers::*;
use super::names::{dispatch_builtin, py_str, text_compare_safe, CompareMode, Raised, Value};
use crate::error::Error;
use crate::scripts::base::pynum::{self, Num};
use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerState};
use crate::scripts::vba::model::*;

/// How a run of the interpreter ends early.
enum Halt {
    /// `_VbaInterpreterError`: suppressed by `On Error Resume Next`.
    Interpreter,
    /// `_UnevaluableError`: a statement the interpreter cannot model.
    Unevaluable,
    /// `_ExitFunctionSignal`.
    ExitFunction,
    /// Any other exception of the reference, which nothing catches.
    Crash(Error),
    /// The frames of the reference ran out; the tree has noted it.
    Recursion,
}

type Run<T> = Result<T, Halt>;

fn raised(error: Raised) -> Halt {
    match error {
        Raised::Caught => Halt::Interpreter,
        Raised::Crash(error) => Halt::Crash(error),
    }
}

/// An error of an arithmetic operation, which the interpreter turns into its own error; the
/// one error that stands for a result the reference would go on to compute is passed on.
fn arithmetic(error: Error) -> Halt {
    match error {
        Error::Critical(_) => Halt::Crash(error),
        _ => Halt::Interpreter,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Comparison {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
}

impl Comparison {
    fn of(operator: &str) -> Option<Comparison> {
        Some(match operator {
            "=" => Comparison::Eq,
            "<>" => Comparison::Ne,
            "<" => Comparison::Lt,
            ">" => Comparison::Gt,
            "<=" => Comparison::Le,
            ">=" => Comparison::Ge,
            _ => return None,
        })
    }

    /// The answer for two values in the given order; `None` for values that have no order
    /// (a NaN), which are unequal and nothing else.
    fn holds(self, ordering: Option<Ordering>) -> bool {
        match (self, ordering) {
            (Comparison::Ne, None) => true,
            (_, None) => false,
            (Comparison::Eq, Some(o)) => o == Ordering::Equal,
            (Comparison::Ne, Some(o)) => o != Ordering::Equal,
            (Comparison::Lt, Some(o)) => o == Ordering::Less,
            (Comparison::Gt, Some(o)) => o == Ordering::Greater,
            (Comparison::Le, Some(o)) => o != Ordering::Greater,
            (Comparison::Ge, Some(o)) => o != Ordering::Less,
        }
    }
}

/// A value as a real number of Python, where it is one: `bool` is an `int` there.
fn real(value: &Value) -> Option<Num> {
    match value {
        Value::Bool(b) => Some(Num::int(*b as i32)),
        Value::Int(i) => Some(Num::Int(i.clone())),
        Value::Float(f) => Some(Num::Float(*f)),
        _ => None,
    }
}

/// `_VbaInterpreter`.
struct Interpreter {
    function_name: String,
    max_iterations: usize,
    max_string_len: usize,
    compare_mode: CompareMode,
    env: IndexMap<String, Value>,
    iterations: usize,
    on_error_resume_next: bool,
}

impl Interpreter {
    fn execute(&mut self, tree: &mut VbaTree, body: &[NodeId], bindings: IndexMap<String, Value>) -> Run<Value> {
        self.env = bindings;
        self.iterations = 0;
        self.on_error_resume_next = false;
        if !tree.enter(1) {
            return Err(Halt::Recursion);
        }
        let result = self.exec_statements(tree, body);
        tree.leave(1);
        match result {
            Ok(()) | Err(Halt::ExitFunction) => {}
            Err(other) => return Err(other),
        }
        Ok(self.env.get(&self.function_name).cloned().unwrap_or(Value::Empty))
    }

    fn exec_statements(&mut self, tree: &mut VbaTree, statements: &[NodeId]) -> Run<()> {
        if !tree.enter(1) {
            return Err(Halt::Recursion);
        }
        let mut result = Ok(());
        for statement in statements {
            // Whether an error is suppressed is decided before the statement runs.
            let suppressed = self.on_error_resume_next;
            match self.exec_statement(tree, *statement) {
                Ok(()) => {}
                Err(Halt::Interpreter) if suppressed => continue,
                Err(other) => {
                    result = Err(other);
                    break;
                }
            }
        }
        tree.leave(1);
        result
    }

    fn exec_statement(&mut self, tree: &mut VbaTree, statement: NodeId) -> Run<()> {
        if !tree.enter(2) {
            return Err(Halt::Recursion);
        }
        let result = self.exec_statement_inner(tree, statement);
        tree.leave(2);
        result
    }

    fn exec_statement_inner(&mut self, tree: &mut VbaTree, statement: NodeId) -> Run<()> {
        match tree.kind(statement).clone() {
            Vba::OnErrorStatement { action, .. } => {
                self.on_error_resume_next = action == OnErrorAction::ResumeNext;
                Ok(())
            }
            Vba::LetStatement { target, value, .. } => {
                let Some(name) = target.and_then(|t| tree.kind(t).identifier()) else { return Err(Halt::Interpreter) };
                let key = pystr::lower(name);
                let value = self.eval(tree, value)?;
                self.env.insert(key, value);
                Ok(())
            }
            Vba::ConstDeclaration { declarators, .. } => {
                for d in declarators {
                    let Vba::ConstDeclarator { name, value, .. } = tree.kind(d).clone() else { continue };
                    let value = self.eval(tree, value)?;
                    self.env.insert(pystr::lower(&name), value);
                }
                Ok(())
            }
            Vba::IfStatement { condition, body, elseif_clauses, else_body, .. } => {
                if self.eval(tree, condition)?.truthy() {
                    return self.exec_statements(tree, &body);
                }
                for clause in elseif_clauses {
                    let Vba::ElseIfClause { condition, body } = tree.kind(clause).clone() else { continue };
                    if self.eval(tree, condition)?.truthy() {
                        return self.exec_statements(tree, &body);
                    }
                }
                if !else_body.is_empty() {
                    return self.exec_statements(tree, &else_body);
                }
                Ok(())
            }
            Vba::ForStatement { variable, start, end, step, body } => {
                let Some(name) = variable.and_then(|v| tree.kind(v).identifier()) else { return Err(Halt::Interpreter) };
                let key = pystr::lower(name);
                let start = self.eval(tree, start)?;
                let start = Self::to_number(&start)?;
                let end = self.eval(tree, end)?;
                let end = Self::to_number(&end)?;
                let step = match step {
                    Some(step) => {
                        let value = self.eval(tree, Some(step))?;
                        Self::to_number(&value)?
                    }
                    None => Num::int(1),
                };
                let zero = Num::int(0);
                let sign = pynum::compare(&step, &zero);
                if sign == Some(Ordering::Equal) {
                    return Err(Halt::Interpreter);
                }
                let mut counter = start;
                loop {
                    self.tick()?;
                    if sign == Some(Ordering::Greater) && pynum::compare(&counter, &end) == Some(Ordering::Greater) {
                        break;
                    }
                    if sign == Some(Ordering::Less) && pynum::compare(&counter, &end) == Some(Ordering::Less) {
                        break;
                    }
                    self.env.insert(key.clone(), Value::from_num(counter.clone()));
                    self.exec_statements(tree, &body)?;
                    counter = pynum::add(&counter, &step).map_err(Halt::Crash)?;
                }
                Ok(())
            }
            Vba::DoLoopStatement { condition, condition_type, condition_position, body } => {
                let check_before = condition_position == Some(LoopConditionPosition::Pre);
                let is_until = condition_type == Some(LoopConditionType::Until);
                loop {
                    self.tick()?;
                    if check_before && self.should_exit_loop(tree, condition, is_until)? {
                        break;
                    }
                    self.exec_statements(tree, &body)?;
                    if !check_before && self.should_exit_loop(tree, condition, is_until)? {
                        break;
                    }
                }
                Ok(())
            }
            Vba::ExitStatement { kind } => {
                if kind == ExitKind::Function {
                    return Err(Halt::ExitFunction);
                }
                Err(Halt::Interpreter)
            }
            Vba::ExpressionStatement { .. } => Err(Halt::Unevaluable),
            Vba::DebugPrintStatement { .. } | Vba::VariableDeclaration { .. } => Ok(()),
            _ => Err(Halt::Unevaluable),
        }
    }

    fn should_exit_loop(&mut self, tree: &mut VbaTree, condition: Option<NodeId>, is_until: bool) -> Run<bool> {
        if condition.is_none() {
            return Ok(false);
        }
        Ok(is_until == self.eval(tree, condition)?.truthy())
    }

    fn tick(&mut self) -> Run<()> {
        self.iterations += 1;
        if self.iterations > self.max_iterations {
            return Err(Halt::Interpreter);
        }
        Ok(())
    }

    fn eval(&mut self, tree: &mut VbaTree, expr: Option<NodeId>) -> Run<Value> {
        let Some(expr) = expr else { return Ok(Value::Empty) };
        if !tree.enter(1) {
            return Err(Halt::Recursion);
        }
        // `is_literal` is a frame below this one.
        if !tree.probe(1) {
            tree.leave(1);
            return Err(Halt::Recursion);
        }
        let result = self.eval_inner(tree, expr);
        tree.leave(1);
        result
    }

    fn eval_inner(&mut self, tree: &mut VbaTree, expr: NodeId) -> Run<Value> {
        if is_literal(tree, expr) {
            return Ok(literal_value(tree, expr));
        }
        match tree.kind(expr).clone() {
            Vba::Identifier { name } => Ok(self.env.get(&pystr::lower(&name)).cloned().unwrap_or(Value::Empty)),
            Vba::BinaryExpression { left, operator, right } => {
                if !tree.enter(1) {
                    return Err(Halt::Recursion);
                }
                let result = self.eval_binary(tree, left, &operator, right);
                tree.leave(1);
                result
            }
            Vba::UnaryExpression { operator, operand } => {
                if !tree.enter(1) {
                    return Err(Halt::Recursion);
                }
                let result = self.eval_unary(tree, &operator, operand);
                tree.leave(1);
                result
            }
            Vba::ParenExpression { expression } => self.eval(tree, expression),
            Vba::CallExpression { callee, arguments } => {
                if !tree.enter(1) {
                    return Err(Halt::Recursion);
                }
                let result = self.eval_call(tree, callee, &arguments);
                tree.leave(1);
                result
            }
            _ => Err(Halt::Interpreter),
        }
    }

    fn eval_binary(&mut self, tree: &mut VbaTree, left: Option<NodeId>, operator: &str, right: Option<NodeId>) -> Run<Value> {
        let left = self.eval(tree, left)?;
        let right = self.eval(tree, right)?;
        let op = pystr::lower(operator);
        match op.as_str() {
            "&" => self.concat(&left, &right),
            "+" => {
                if matches!((&left, &right), (Value::Str(_), Value::Str(_))) {
                    return self.concat(&left, &right);
                }
                Self::numeric_op(&left, &right, pynum::add)
            }
            "\\" => Self::divmod_op(&left, &right, vba_int_div),
            "mod" => Self::divmod_op(&left, &right, vba_mod),
            "-" => Self::numeric_op(&left, &right, pynum::sub),
            "*" => Self::numeric_op(&left, &right, pynum::mul),
            "/" => Self::numeric_op(&left, &right, pynum::truediv),
            "^" => Self::numeric_op(&left, &right, pynum::pow),
            "xor" | "and" | "or" => {
                let (a, b) = (Self::to_int(&left)?, Self::to_int(&right)?);
                Ok(Value::Int(match op.as_str() {
                    "xor" => a ^ b,
                    "and" => a & b,
                    _ => a | b,
                }))
            }
            other => match Comparison::of(other) {
                Some(comparison) => self.compare(&left, &right, comparison),
                None => Err(Halt::Interpreter),
            },
        }
    }

    fn eval_unary(&mut self, tree: &mut VbaTree, operator: &str, operand: Option<NodeId>) -> Run<Value> {
        let value = self.eval(tree, operand)?;
        if operator == "-" {
            return Ok(Value::from_num(pynum::neg(&Self::to_number(&value)?)));
        }
        if pystr::lower(operator) == "not" {
            if let Value::Bool(b) = value {
                return Ok(Value::Bool(!b));
            }
            return Ok(Value::Int(-Self::to_int(&value)? - 1));
        }
        Err(Halt::Interpreter)
    }

    fn eval_call(&mut self, tree: &mut VbaTree, callee: Option<NodeId>, arguments: &[Option<NodeId>]) -> Run<Value> {
        let Some(name) = callee.and_then(|c| tree.kind(c).identifier()) else { return Err(Halt::Interpreter) };
        let name = pystr::lower(name);
        let mut args = Vec::with_capacity(arguments.len());
        for argument in arguments {
            args.push(self.eval(tree, *argument)?);
        }
        match dispatch_builtin(&name, &args, self.compare_mode) {
            Ok(Some(result)) => Ok(result),
            Ok(None) => Err(Halt::Interpreter),
            Err(error) => Err(raised(error)),
        }
    }

    fn concat(&self, lhs: &Value, rhs: &Value) -> Run<Value> {
        // `str` of an integer of more than 4300 digits raises, and nothing catches that.
        let text = |value: &Value| match value {
            Value::Empty => Ok(String::new()),
            other => py_str(other).map_err(Halt::Crash),
        };
        let mut result = text(lhs)?;
        result.push_str(&text(rhs)?);
        if pystr::len(&result) > self.max_string_len {
            return Err(Halt::Interpreter);
        }
        Ok(Value::Str(result))
    }

    fn to_number(value: &Value) -> Run<Num> {
        match value {
            Value::Empty => Ok(Num::int(0)),
            Value::Bool(b) => Ok(Num::int(if *b { -1 } else { 0 })),
            Value::Int(i) => Ok(Num::Int(i.clone())),
            Value::Float(f) => Ok(Num::Float(*f)),
            Value::Str(s) => {
                let digits = pynum::decimal_digits(s).ok_or(Halt::Interpreter)?;
                let short = digits.trim().trim_start_matches(['+', '-']).len() <= pynum::MAX_STR_DIGITS;
                if let (true, Ok(i)) = (short, pystr::int(&digits)) {
                    return Ok(Num::Int(i));
                }
                pystr::float(&digits).map(Num::Float).map_err(|_| Halt::Interpreter)
            }
            Value::Complex(..) => Err(Halt::Interpreter),
        }
    }

    fn to_int(value: &Value) -> Run<BigInt> {
        match Self::to_number(value)? {
            Num::Int(i) => Ok(i),
            // `int` of a NaN or an infinity raises, and nothing catches that.
            Num::Float(f) => pystr::trunc(f).map_err(Halt::Crash),
            Num::Complex(..) => Err(Halt::Interpreter),
        }
    }

    fn numeric_op(left: &Value, right: &Value, op: fn(&Num, &Num) -> Result<Num, Error>) -> Run<Value> {
        let a = Self::to_number(left)?;
        let b = Self::to_number(right)?;
        let result = op(&a, &b).map_err(arithmetic)?;
        if let Num::Float(f) = result {
            if f.is_nan() || f.is_infinite() {
                return Err(Halt::Interpreter);
            }
        }
        Ok(Value::from_num(result))
    }

    fn divmod_op(left: &Value, right: &Value, op: fn(&Num, &Num) -> Result<BigInt, Error>) -> Run<Value> {
        let a = Self::to_number(left)?;
        let b = Self::to_number(right)?;
        op(&a, &b).map(Value::Int).map_err(arithmetic)
    }

    fn compare(&self, left: &Value, right: &Value, comparison: Comparison) -> Run<Value> {
        if let (Value::Str(a), Value::Str(b)) = (left, right) {
            if self.compare_mode == CompareMode::Binary {
                return Ok(Value::Bool(comparison.holds(Some(pystr::compare(a, b)))));
            }
            if self.compare_mode == CompareMode::Text && matches!(comparison, Comparison::Eq | Comparison::Ne) {
                if !(text_compare_safe(a) && text_compare_safe(b)) {
                    return Err(Halt::Interpreter);
                }
                let equal = pystr::lower(a) == pystr::lower(b);
                return Ok(Value::Bool(equal == (comparison == Comparison::Eq)));
            }
            return Err(Halt::Interpreter);
        }
        if let (Some(a), Some(b)) = (real(left), real(right)) {
            return Ok(Value::Bool(comparison.holds(pynum::compare(&a, &b))));
        }
        Err(Halt::Interpreter)
    }
}

/// `VbaFunctionEvaluator`: evaluates calls to user-defined VBA functions when all arguments are
/// constants, replaces the call with the computed literal, and removes the definition of a
/// function once all of its calls have been resolved.
pub struct VbaFunctionEvaluator {
    state: TransformerState,
    pub max_iterations: usize,
    pub max_string_len: usize,
    functions: IndexMap<String, NodeId>,
    call_counts: IndexMap<String, usize>,
    replaced_counts: IndexMap<String, usize>,
    visiting: bool,
    inside_function: Option<String>,
    compare_mode: CompareMode,
}

impl Default for VbaFunctionEvaluator {
    fn default() -> Self {
        VbaFunctionEvaluator {
            state: TransformerState::new(),
            max_iterations: 100_000,
            max_string_len: 1_000_000,
            functions: IndexMap::new(),
            call_counts: IndexMap::new(),
            replaced_counts: IndexMap::new(),
            visiting: false,
            inside_function: None,
            compare_mode: CompareMode::Binary,
        }
    }
}

impl VbaFunctionEvaluator {
    pub fn new() -> VbaFunctionEvaluator {
        VbaFunctionEvaluator::default()
    }

    fn evaluate_module(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        self.visiting = true;
        self.functions.clear();
        self.call_counts.clear();
        self.replaced_counts.clear();
        self.compare_mode = module_compare_mode(tree, node);
        for n in tree.walk(node) {
            if let Vba::FunctionDeclaration { name, .. } = tree.kind(n) {
                if !name.is_empty() {
                    self.functions.insert(pystr::lower(name), n);
                }
            }
        }
        if !self.functions.is_empty() {
            self.dispatch(tree, node);
            if !tree.failed() {
                self.remove_resolved_definitions(tree);
            }
        }
        self.visiting = false;
        tree.leave(1);
        None
    }

    fn visit_function(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        let key = match tree.kind(node) {
            Vba::FunctionDeclaration { name, .. } if !name.is_empty() => Some(pystr::lower(name)),
            _ => None,
        };
        let old = std::mem::replace(&mut self.inside_function, key);
        generic_visit(self, tree, node);
        self.inside_function = old;
        None
    }

    fn visit_call(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let Vba::CallExpression { callee, arguments } = tree.kind(node).clone() else { return None };
        let key = pystr::lower(callee.and_then(|c| tree.kind(c).identifier())?);
        let funcdef = *self.functions.get(&key)?;
        *self.call_counts.entry(key.clone()).or_default() += 1;
        let args = constant_args(tree, &arguments)?;
        self.try_replace(tree, &key, funcdef, args)
    }

    fn visit_identifier(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        let key = pystr::lower(tree.kind(node).identifier()?);
        if Some(&key) == self.inside_function.as_ref() {
            return None;
        }
        let funcdef = *self.functions.get(&key)?;
        let params = tree.kind(funcdef).procedure_params().unwrap_or(&[]);
        let required = params.iter().any(|p| matches!(tree.kind(*p), Vba::Parameter { is_optional: false, default: None, .. }));
        if required {
            return None;
        }
        if !is_identifier_read(tree, node) {
            return None;
        }
        *self.call_counts.entry(key.clone()).or_default() += 1;
        self.try_replace(tree, &key, funcdef, Vec::new())
    }

    fn try_replace(&mut self, tree: &mut VbaTree, key: &str, funcdef: NodeId, args: Vec<Value>) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let result = self.try_replace_inner(tree, key, funcdef, args);
        tree.leave(1);
        result
    }

    fn try_replace_inner(&mut self, tree: &mut VbaTree, key: &str, funcdef: NodeId, args: Vec<Value>) -> Option<NodeId> {
        let bindings = Self::bind_parameters(tree, funcdef, args)?;
        let Vba::FunctionDeclaration { name, body, .. } = tree.kind(funcdef).clone() else { return None };
        let mut interpreter = Interpreter {
            function_name: pystr::lower(&name),
            max_iterations: self.max_iterations,
            max_string_len: self.max_string_len,
            compare_mode: self.compare_mode,
            env: IndexMap::new(),
            iterations: 0,
            on_error_resume_next: false,
        };
        let result = match interpreter.execute(tree, &body, bindings) {
            Ok(result) => result,
            Err(Halt::Crash(error)) => {
                tree.fail_with(error);
                return None;
            }
            Err(_) => return None,
        };
        *self.replaced_counts.entry(key.to_string()).or_default() += 1;
        match value_to_node(tree, &result) {
            Ok(node) => Some(node),
            Err(error) => {
                tree.fail_with(error);
                None
            }
        }
    }

    fn bind_parameters(tree: &VbaTree, funcdef: NodeId, args: Vec<Value>) -> Option<IndexMap<String, Value>> {
        let mut bindings = IndexMap::new();
        let params = tree.kind(funcdef).procedure_params().unwrap_or(&[]);
        for (index, param) in params.iter().enumerate() {
            let Vba::Parameter { name, is_optional, default, .. } = tree.kind(*param) else { continue };
            let key = pystr::lower(name);
            if index < args.len() {
                bindings.insert(key, args[index].clone());
            } else if *is_optional && default.is_some() {
                let default = default.unwrap();
                if !is_literal(tree, default) {
                    return None;
                }
                bindings.insert(key, literal_value(tree, default));
            } else if *is_optional {
                bindings.insert(key, Value::Empty);
            } else {
                return None;
            }
        }
        Some(bindings)
    }

    fn remove_resolved_definitions(&mut self, tree: &mut VbaTree) {
        let mut removals = Vec::new();
        for (key, funcdef) in &self.functions {
            let call_count = self.call_counts.get(key).copied().unwrap_or(0);
            let replaced_count = self.replaced_counts.get(key).copied().unwrap_or(0);
            if call_count == 0 || replaced_count < call_count {
                continue;
            }
            let Some(parent) = tree.parent(*funcdef) else { continue };
            let Vba::Module { body } = tree.kind(parent) else { continue };
            if let Some(position) = body.iter().position(|s| s == funcdef) {
                removals.push((position, (parent, "body")));
            }
        }
        match apply_removals(tree, removals) {
            Ok(true) => self.mark_changed(tree),
            Ok(false) => {}
            Err(error) => tree.fail_with(error),
        }
    }

    /// `Visitor.visit` and the handler it finds.
    fn dispatch(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let handler: Option<fn(&mut Self, &mut VbaTree, NodeId) -> Option<NodeId>> = match tree.kind(node) {
            Vba::FunctionDeclaration { .. } => Some(Self::visit_function),
            Vba::CallExpression { .. } => Some(Self::visit_call),
            Vba::Identifier { .. } => Some(Self::visit_identifier),
            _ => None,
        };
        let result = match handler {
            Some(handler) => {
                if tree.enter(1) {
                    let result = handler(self, tree, node);
                    tree.leave(1);
                    result
                } else {
                    None
                }
            }
            None => generic_visit(self, tree, node),
        };
        tree.leave(1);
        result
    }
}

impl Transformer<Vba> for VbaFunctionEvaluator {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let result = if self.visiting { self.dispatch(tree, node) } else { self.evaluate_module(tree, node) };
        tree.leave(1);
        result
    }
}
