//! The census of the names a global may take: a port of
//! `refinery.lib.scripts.au3.analysis.existence`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::builtins::is_option_setter;
use super::interpreter::{Au3Interpreter, Au3Probe, Summaries};
use super::scopes::{Au3ScopeModel, Binding};
use super::unparsed::{read_unparsed, spelled_name};
use super::values::*;
use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::au3::parser::Parser;
use crate::scripts::au3::synth::Synthesizer;
use crate::scripts::base::{pystr, Failure, NodeId};

const PREDEFINED_GLOBALS: &[&str] = &["cmdline", "cmdlineraw"];

/// `_REGISTRATION_NAME_POSITIONS`.
pub fn registration_name_positions(name: &str) -> Option<&'static [usize]> {
    match name {
        "guiregistermsg" => Some(&[1]),
        "guictrlregisterlistviewsort" => Some(&[1]),
        "dllcallbackregister" => Some(&[0]),
        "objevent" => Some(&[1]),
        _ => None,
    }
}

const EXPANDING_OPTIONS: &[&str] = &["expandvarstrings", "expandenvstrings"];

/// `_CHANNEL_BUILTINS`.
pub fn is_channel_builtin(name: &str) -> bool {
    matches!(name, "assign" | "call" | "execute") || registration_name_positions(name).is_some() || is_option_setter(name)
}

const MAX_CENSUS_PROBE_STEPS: usize = 1_000_000;

type PayloadMemo = RefCell<HashMap<String, Option<NodeId>>>;

/// `parse_payload`: the expression a payload text spells, or `None`. The reference memoizes the
/// parse for the process; here the parsed expressions are kept per tree, on the root of the
/// node the payload belongs to, and parsed into the same tree.
pub fn parse_payload(tree: &mut Au3Tree, owner: NodeId, text: &str) -> Option<NodeId> {
    let root = tree.tree_root(owner);
    let memo = match tree.stash(root, "au3.payloads").and_then(|m| m.downcast::<PayloadMemo>().ok()) {
        Some(memo) => memo,
        None => {
            let memo: Rc<PayloadMemo> = Rc::new(RefCell::new(HashMap::new()));
            tree.set_stash(root, "au3.payloads", memo.clone());
            memo
        }
    };
    if let Some(known) = memo.borrow().get(text) {
        return *known;
    }
    // `parse_payload` and the cache wrapper are frames of their own.
    if !tree.enter(2) {
        return None;
    }
    let expression = Parser::new(text, tree).parse_expression();
    tree.leave(2);
    if !tree.failed() {
        memo.borrow_mut().insert(text.to_string(), expression);
    }
    expression
}

/// `execute_kills`: the names an `Execute` call may write, or `None` for any.
pub fn execute_kills(tree: &mut Au3Tree, call: NodeId) -> Option<HashSet<String>> {
    let arguments = tree.arguments(call).to_vec();
    if arguments.len() != 1 {
        return None;
    }
    let literal = ast::unwrap_parens(tree, Some(arguments[0]))?;
    let value = tree.string_value(literal)?.to_string();
    let Some(expression) = parse_payload(tree, call, &value) else {
        return if pystr::strip(&value).is_empty() { Some(HashSet::new()) } else { None };
    };
    if ast::contains_a_call(tree, expression) {
        return None;
    }
    Some(HashSet::new())
}

/// `assign_kills`: the names an `Assign` call may write, or `None` for any.
pub fn assign_kills(tree: &Au3Tree, call: NodeId) -> Option<HashSet<String>> {
    let arguments = tree.arguments(call);
    if arguments.is_empty() {
        return Some(HashSet::new());
    }
    let literal = ast::unwrap_parens(tree, Some(arguments[0]))?;
    let value = tree.string_value(literal)?;
    Some(HashSet::from([spelled_name(value)]))
}

/// `call_target`: the function a `Call` over the name and the passed arguments runs, or `None`
/// when it is not one name.
pub fn call_target(tree: &mut Au3Tree, name: &str, passed: &[NodeId], function_names: &Functions) -> Option<String> {
    let target = spelled_name(name);
    if target == "call" {
        return None;
    }
    if passed.len() == 1
        && (registration_name_positions(&target).is_some() || is_option_setter(&target))
        && may_expand(tree, passed[0], function_names)
    {
        return None;
    }
    Some(target)
}

/// `_may_expand`.
fn may_expand(tree: &mut Au3Tree, argument: NodeId, function_names: &Functions) -> bool {
    match literal_value(tree, Some(argument), function_names, None) {
        None => true,
        Some(value) => value.kind() == Kind::Array,
    }
}

/// `Au3ExistenceModel`.
#[derive(Clone, Debug, Default)]
pub struct Au3ExistenceModel {
    pub possible_globals: Option<HashSet<String>>,
    pub implicit_writes_are_fatal: bool,
}

impl Au3ExistenceModel {
    pub fn global_may_exist(&self, name: &str) -> bool {
        match &self.possible_globals {
            None => true,
            Some(names) => names.contains(name),
        }
    }

    pub fn write_may_target_global(&self, binding: Binding, name: &str, creates_storage: bool) -> bool {
        if binding == Binding::Local {
            return false;
        }
        if binding == Binding::Global || !creates_storage {
            return true;
        }
        self.implicit_writes_are_fatal || self.global_may_exist(name)
    }

    pub fn write_is_fatal(&self, name: &str) -> bool {
        PREDEFINED_GLOBALS.contains(&name)
    }
}

/// `Au3ProbeMemo`: the probes of the census, remembered for the whole run.
#[derive(Default)]
pub struct Au3ProbeMemo {
    held: HashMap<String, Au3Probe>,
    asked: HashMap<String, Au3Probe>,
    spellings: HashMap<NodeId, Option<String>>,
}

impl Au3ProbeMemo {
    pub fn new() -> Au3ProbeMemo {
        Au3ProbeMemo::default()
    }

    pub fn renew(&mut self) {
        self.held = std::mem::take(&mut self.asked);
        self.spellings.clear();
    }

    pub fn probe(&mut self, tree: &mut Au3Tree, interpreter: &Au3Interpreter, function_names: &Functions, function: NodeId, arguments: &[Au3Value]) -> Au3Probe {
        if !tree.enter(1) {
            return Au3Probe { value: None, steps: 0 };
        }
        let result = (|| {
            let Some(spelling) = self.spelling(tree, function) else {
                return interpreter.probe(tree, function, arguments);
            };
            let mut names: Vec<&String> = function_names.iter().collect();
            names.sort();
            let mut key = spelling;
            key.push('\0');
            for name in names {
                key.push_str(name);
                key.push('\0');
            }
            for argument in arguments {
                argument.repr_key(&mut key);
            }
            let probe = match self.asked.get(&key).or_else(|| self.held.get(&key)) {
                Some(probe) => probe.clone(),
                None => interpreter.probe(tree, function, arguments),
            };
            if !tree.failed() {
                self.asked.insert(key, probe.clone());
            }
            probe
        })();
        tree.leave(1);
        result
    }

    /// `_spelling`: the text of the function, or `None` when it has none or is too deep to
    /// print.
    fn spelling(&mut self, tree: &mut Au3Tree, function: NodeId) -> Option<String> {
        if !tree.enter(1) {
            return None;
        }
        if !self.spellings.contains_key(&function) {
            let text = Synthesizer::new().convert(tree, function);
            let spelling = match tree.take_failure() {
                None => Some(text),
                // `UnspellableNode` and `RecursionError` are caught; nothing else can fail.
                Some(_) => None,
            };
            self.spellings.insert(function, spelling);
        }
        tree.leave(1);
        self.spellings[&function].clone()
    }
}

/// `_Poison`, or a failure that is noted on the tree.
struct Poison;

type Census<T> = Result<T, Poison>;

/// `_Census`.
struct CensusRun<'m> {
    functions: &'m HashMap<String, NodeId>,
    function_names: Rc<Functions>,
    interpreter: Au3Interpreter<'m>,
    memo: &'m mut Au3ProbeMemo,
    probe_steps: usize,
    names: HashSet<String>,
    implicit_writes_are_fatal: bool,
}

/// Enters `n` frames of the reference or answers the poison of a `RecursionError`.
fn frames(tree: &mut Au3Tree, n: usize) -> Census<()> {
    if tree.enter(n) {
        Ok(())
    } else {
        Err(Poison)
    }
}

impl<'m> CensusRun<'m> {
    fn collect(&mut self, tree: &mut Au3Tree, root: NodeId, holds_an_include: bool) -> Census<()> {
        if holds_an_include {
            return Err(Poison);
        }
        for node in tree.walk_in_order(root) {
            match tree.kind(node) {
                Au3::VariableDeclaration { scope, declarations, .. } | Au3::EnumDeclaration { scope, declarations, .. } => {
                    if *scope == Some(ScopeKind::Global) {
                        for declarator in declarations.clone() {
                            if let Some(name) = tree.declared_name(declarator) {
                                self.names.insert(name.to_string());
                            }
                        }
                    }
                    continue;
                }
                Au3::ErrorNode { text, .. } => {
                    let text = text.clone();
                    self.examine_unparsed(tree, &text)?;
                }
                Au3::Call { .. } => self.examine_call(tree, node)?,
                _ => {}
            }
        }
        let body = tree.body(root).to_vec();
        for node in ast::scope_nodes(tree, &body) {
            if tree.is_variable(node) && ast::is_write_occurrence(tree, node) {
                self.names.insert(tree.variable_name(node).unwrap_or("").to_string());
            }
        }
        Ok(())
    }

    fn examine_call(&mut self, tree: &mut Au3Tree, call: NodeId) -> Census<()> {
        frames(tree, 1)?;
        let result = (|| {
            let Au3::Call { callee, arguments } = tree.kind(call).clone() else { return Ok(()) };
            let callee = ast::unwrap_parens(tree, callee);
            match callee.map(|c| tree.kind(c)) {
                Some(Au3::MemberAccess { .. }) => Ok(()),
                Some(Au3::Identifier { name, .. }) => {
                    let name = name.clone();
                    self.examine_target(tree, &name, &arguments)
                }
                _ => Err(Poison),
            }
        })();
        tree.leave(1);
        result
    }

    fn examine_target(&mut self, tree: &mut Au3Tree, name: &str, arguments: &[NodeId]) -> Census<()> {
        frames(tree, 1)?;
        let result = (|| {
            if let Some(function) = self.functions.get(name) {
                for variable in ast::byref_arguments(tree, *function, arguments) {
                    self.names.insert(tree.variable_name(variable).unwrap_or("").to_string());
                }
                return Ok(());
            }
            match name {
                "assign" => self.examine_assign(tree, arguments),
                "execute" => self.examine_execute(tree, arguments),
                "call" => self.examine_computed_call(tree, arguments),
                _ => {
                    if let Some(positions) = registration_name_positions(name) {
                        for index in positions {
                            if *index < arguments.len() {
                                self.examine_registered_name(tree, arguments[*index])?;
                            }
                        }
                        Ok(())
                    } else if is_option_setter(name) {
                        self.examine_option(tree, arguments)
                    } else {
                        Ok(())
                    }
                }
            }
        })();
        tree.leave(1);
        result
    }

    fn examine_assign(&mut self, tree: &mut Au3Tree, arguments: &[NodeId]) -> Census<()> {
        if arguments.is_empty() {
            return Ok(());
        }
        let literal = ast::unwrap_parens(tree, Some(arguments[0]));
        let Some(value) = literal.and_then(|l| tree.string_value(l)) else { return Err(Poison) };
        self.names.insert(spelled_name(value));
        Ok(())
    }

    fn examine_execute(&mut self, tree: &mut Au3Tree, arguments: &[NodeId]) -> Census<()> {
        if arguments.is_empty() {
            return Ok(());
        }
        frames(tree, 1)?;
        let result = (|| {
            let Some(payload) = self.resolve_string(tree, Some(arguments[0]))? else { return Err(Poison) };
            self.examine_payload(tree, arguments[0], &payload)
        })();
        tree.leave(1);
        result
    }

    fn examine_payload(&mut self, tree: &mut Au3Tree, owner: NodeId, payload: &str) -> Census<()> {
        frames(tree, 1)?;
        let result = (|| {
            let expression = parse_payload(tree, owner, payload);
            if tree.failed() {
                return Err(Poison);
            }
            let Some(expression) = expression else { return self.examine_unparsed(tree, payload) };
            for node in tree.walk_in_order(expression) {
                if tree.is_call(node) {
                    self.examine_call(tree, node)?;
                }
            }
            Ok(())
        })();
        tree.leave(1);
        result
    }

    fn examine_computed_call(&mut self, tree: &mut Au3Tree, arguments: &[NodeId]) -> Census<()> {
        if arguments.is_empty() {
            return Ok(());
        }
        frames(tree, 1)?;
        let result = (|| {
            let Some(name) = self.resolve_string(tree, Some(arguments[0]))? else { return Err(Poison) };
            let functions = self.function_names.clone();
            let Some(target) = call_target(tree, &name, &arguments[1..], &functions) else { return Err(Poison) };
            self.examine_target(tree, &target, &arguments[1..])
        })();
        tree.leave(1);
        result
    }

    fn examine_registered_name(&mut self, tree: &mut Au3Tree, argument: NodeId) -> Census<()> {
        let literal = ast::unwrap_parens(tree, Some(argument));
        match literal.and_then(|l| tree.string_value(l)) {
            Some(value) if self.functions.contains_key(&spelled_name(value)) => Ok(()),
            _ => Err(Poison),
        }
    }

    fn examine_option(&mut self, tree: &mut Au3Tree, arguments: &[NodeId]) -> Census<()> {
        if arguments.len() < 2 {
            return Ok(());
        }
        frames(tree, 1)?;
        let result = (|| {
            let option = self.resolve_string(tree, Some(arguments[0]))?;
            let name = option.map(|o| spelled_name(&o));
            if let Some(name) = &name {
                if !EXPANDING_OPTIONS.contains(&name.as_str()) && name != "mustdeclarevars" {
                    return Ok(());
                }
            }
            let functions = self.function_names.clone();
            let value = literal_value(tree, Some(arguments[1]), &functions, None);
            if let Some(value) = &value {
                if to_number(value).is_some_and(|n| n.is_zero()) && truthy(value) == Some(false) {
                    return Ok(());
                }
            }
            if name.as_deref() != Some("mustdeclarevars") {
                return Err(Poison);
            }
            self.implicit_writes_are_fatal = true;
            Ok(())
        })();
        tree.leave(1);
        result
    }

    fn examine_unparsed(&mut self, tree: &mut Au3Tree, text: &str) -> Census<()> {
        if !tree.probe(2) {
            return Err(Poison);
        }
        let unparsed = read_unparsed(text);
        if unparsed.computed_callee || unparsed.declares_function || unparsed.identifiers.iter().any(|i| is_channel_builtin(i)) {
            return Err(Poison);
        }
        self.names.extend(unparsed.variables);
        Ok(())
    }

    /// `_resolve_string`.
    fn resolve_string(&mut self, tree: &mut Au3Tree, expression: Option<NodeId>) -> Census<Option<String>> {
        frames(tree, 1)?;
        let result = (|| {
            let node = ast::unwrap_parens(tree, expression);
            let functions = self.function_names.clone();
            let mut value: Option<Au3Value> = None;
            if let Some(call) = node.filter(|n| tree.is_call(*n)) {
                let callee = ast::direct_callee_name(tree, call).map(str::to_string);
                if let Some(function) = callee.and_then(|c| self.functions.get(&c).copied()) {
                    let mut arguments = Vec::new();
                    for argument in tree.arguments(call).to_vec() {
                        match literal_value(tree, Some(argument), &functions, None) {
                            Some(value) => arguments.push(value),
                            None => return Ok(None),
                        }
                    }
                    let probe = self.memo.probe(tree, &self.interpreter, &functions, function, &arguments);
                    if tree.failed() {
                        return Err(Poison);
                    }
                    self.probe_steps += probe.steps;
                    if self.probe_steps > MAX_CENSUS_PROBE_STEPS {
                        return Err(Poison);
                    }
                    value = probe.value;
                }
            }
            if value.is_none() {
                value = literal_value(tree, node, &functions, None);
            }
            match value {
                Some(Au3Value::Str(text)) => Ok(Some(string_of(&text))),
                _ => Ok(None),
            }
        })();
        tree.leave(1);
        result
    }
}

/// `build_existence_model`. A `RecursionError` of the census is its poison, as in the
/// reference; any other failure stays on the tree.
pub fn build_existence_model(tree: &mut Au3Tree, root: NodeId, scope_model: &Au3ScopeModel, memo: &mut Au3ProbeMemo) -> Au3ExistenceModel {
    memo.renew();
    let summaries = Summaries::new();
    let mut census = CensusRun {
        functions: &scope_model.functions,
        function_names: scope_model.function_names(),
        interpreter: Au3Interpreter::new(scope_model, &summaries),
        memo,
        probe_steps: 0,
        names: PREDEFINED_GLOBALS.iter().map(|n| n.to_string()).collect(),
        implicit_writes_are_fatal: false,
    };
    // `build_existence_model` and `_Census.collect`.
    let entered = tree.enter(2);
    let outcome = if entered { census.collect(tree, root, scope_model.holds_an_include) } else { Err(Poison) };
    if entered {
        tree.leave(2);
    }
    let poisoned = AutoPoison::from(outcome.is_err(), tree);
    if poisoned {
        return Au3ExistenceModel { possible_globals: None, implicit_writes_are_fatal: true };
    }
    Au3ExistenceModel { possible_globals: Some(census.names), implicit_writes_are_fatal: census.implicit_writes_are_fatal }
}

/// Whether the census ended in its poison: a `_Poison`, or a `RecursionError`, which the census
/// catches (taken off the tree here). Another failure is not caught.
struct AutoPoison;

impl AutoPoison {
    fn from(failed: bool, tree: &mut Au3Tree) -> bool {
        if !failed {
            return false;
        }
        match tree.take_failure() {
            None => true,
            Some(Failure::Recursion) => true,
            Some(other) => {
                tree.fail(other);
                true
            }
        }
    }
}
