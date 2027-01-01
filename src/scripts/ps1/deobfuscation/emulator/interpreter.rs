//! `_Ps1Interpreter` of `refinery.lib.scripts.ps1.deobfuscation.emulator`: runs a script block over
//! values of the value domain, computed in this process. No process, file, registry, network or
//! environment variable is touched; every operation is the value module's or `textops`'s answer.
//!
//! Exceptions of the reference become [`Sig`]: `_Ps1InterpreterError` is [`Sig::Error`],
//! `_BudgetExhausted` [`Sig::Budget`] (also an error), `_ReturnSignal`, `_BreakSignal`,
//! `_ContinueSignal` and `InvokeExpression` their own variants, and a `RecursionError` (the frame
//! budget of the tree ran out; the tree has noted it) [`Sig::Recursion`].
//!
//! The scope chain of the reference (an interpreter per call, each with a `ChainMap` onto its
//! caller's scopes) is one interpreter holding a stack of frames; the step budget, which a child
//! takes as what its parent has left and hands back what it spent, is one counter.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::analysis::binding::{bind_arguments, Binding as CallBinding};
use crate::scripts::ps1::analysis::blocks::{reads_one_of, runs_alike_in_the_scope_around_it};
use crate::scripts::ps1::analysis::effects::{opens_a_redirection_target, takes_output_away};
use crate::scripts::ps1::analysis::identity::object_sources;
use crate::scripts::ps1::analysis::model::{is_write_occurrence, NameSet};
use crate::scripts::ps1::analysis::separator::{OFS_FALLBACK, OFS_NAME};
use crate::scripts::ps1::analysis::textops;
use crate::scripts::ps1::analysis::values::{
    self, apply_unary, apply_with, array_element, convert, convert_as, convert_with, elements_of, integer_of,
    invariant_text, is_value, read, read_operand, switch_matches, text_of, truth_of, type_of, ArrayRef, Fact,
    Payload, ValueSettings,
};
use crate::scripts::ps1::ast::{
    get_command_name, get_member_name, is_builtin_variable, normalize_command_name, unwrap_parens,
    writes_nothing_as_a_statement,
};
use crate::scripts::ps1::data::{is_type, resolve_type};
use crate::scripts::ps1::deobfuscation::helpers::{detect_encoding_chain, read_code, runs_as_nothing, Code};
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree, ScopeModifier};

use super::{
    collapse, deeper_than_the_nesting_bound, engine_supplied_variable, read_by_the_engine, thawed, types, Commands,
    MAX_INTERPRETER_DEPTH,
};

/// `_ELEMENTS_PER_STEP`.
pub const ELEMENTS_PER_STEP: usize = 512;
/// `_CHARACTERS_PER_STEP`.
pub const CHARACTERS_PER_STEP: usize = 0x80000;

/// `_MATCHES_NAME`.
pub const MATCHES_NAME: &str = "matches";

/// `_MatchTable`: the `$Matches` table a successful `-match` leaves, group number to text.
#[derive(Debug)]
pub struct MatchTable {
    pub entries: HashMap<BigInt, String>,
}

/// A value the interpreter holds: a fact of the value domain, `_NOTHING` (what a statement that
/// wrote nothing evaluates to) or a `_MatchTable`. Both of the latter are facts the value module
/// names nothing for; handed to it, they are `UNKNOWN` (and `_NOTHING` is first read as `$null`
/// wherever the reference reads it through `_read`). An array cell holds a `_MatchTable` as a
/// `Ps1Typed` of a type name no spelling produces ([`cell`]), which [`uncell`] reads back as the
/// table wherever the interpreter takes an element out of an array.
#[derive(Clone, Debug)]
pub enum Val {
    F(Fact),
    Nothing,
    Matches(Rc<MatchTable>),
}

impl Val {
    pub fn is_null(&self) -> bool {
        matches!(self, Val::F(Fact::Null))
    }

    pub fn is_nothing(&self) -> bool {
        matches!(self, Val::Nothing)
    }

    /// The fact the value module is handed for this value.
    pub fn fact(&self) -> Fact {
        match self {
            Val::F(f) => f.clone(),
            Val::Nothing => Fact::Unknown,
            Val::Matches(_) => Fact::Unknown,
        }
    }

    /// `value is other` for two values the interpreter holds.
    pub fn same(&self, other: &Val) -> bool {
        match (self, other) {
            (Val::F(a), Val::F(b)) => a.same(b),
            (Val::Nothing, Val::Nothing) => true,
            (Val::Matches(a), Val::Matches(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// `_read`: nothing written is `$null`.
pub fn read_val(value: Val) -> Val {
    if value.is_nothing() {
        Val::F(Fact::Null)
    } else {
        value
    }
}

/// The prefix of the type names that stand for a `_MatchTable` in an array cell.
const MATCH_TABLE_CELL: &str = "\u{0}Matches#";

thread_local! {
    /// The tables an array cell stands for, by the type name of the cell; emptied whenever an
    /// interpreter is made, since no value outlives the interpreter that built it.
    static MATCH_TABLES: std::cell::RefCell<HashMap<String, Rc<MatchTable>>> = std::cell::RefCell::new(HashMap::new());
}

/// The fact a value becomes in an array cell or a collapsed stream.
pub fn cell(value: &Val) -> Fact {
    match value {
        Val::F(f) => f.clone(),
        Val::Nothing => Fact::Null,
        Val::Matches(table) => {
            let name = format!("{}{:x}", MATCH_TABLE_CELL, Rc::as_ptr(table) as usize);
            MATCH_TABLES.with(|tables| tables.borrow_mut().insert(name.clone(), table.clone()));
            Fact::Typed(TypeName::new(name))
        }
    }
}

/// The value the interpreter holds for an element it takes out of an array.
pub fn uncell(fact: Fact) -> Val {
    if let Fact::Typed(ty) = &fact {
        if ty.name.starts_with(MATCH_TABLE_CELL) {
            if let Some(table) = MATCH_TABLES.with(|tables| tables.borrow().get(&ty.name).cloned()) {
                return Val::Matches(table);
            }
        }
    }
    Val::F(fact)
}

/// `InvokeExpression`.
#[derive(Debug)]
pub struct InvokeExpression {
    pub code: String,
    pub site: NodeId,
    parsed: Option<Option<Code>>,
}

impl InvokeExpression {
    pub fn new(code: String, site: NodeId, parsed: Option<Code>) -> InvokeExpression {
        let parsed = parsed.map(Some);
        InvokeExpression { code, site, parsed }
    }

    /// `parsed`: what the code reads as, parsed once into the tree.
    pub fn parsed(&mut self, tree: &mut Ps1Tree) -> Option<Code> {
        if self.parsed.is_none() {
            // The property is a frame of its own; a failure stays noted for the caller.
            if !tree.enter(1) {
                return None;
            }
            let parsed = read_code(tree, &self.code);
            tree.leave(1);
            self.parsed = Some(parsed);
        }
        self.parsed.unwrap()
    }
}

/// How a run ends early: the exceptions of the reference.
#[derive(Debug)]
pub enum Sig {
    /// `_Ps1InterpreterError`.
    Error,
    /// `_BudgetExhausted`.
    Budget,
    /// `_ReturnSignal`.
    Return(Vec<Val>),
    /// `_BreakSignal`.
    Break(Option<String>),
    /// `_ContinueSignal`.
    Continue(Option<String>),
    /// `InvokeExpression`.
    Iex(Box<InvokeExpression>),
    /// `RecursionError` (noted on the tree) or another exception the tree has noted.
    Recursion,
}

impl Sig {
    /// `isinstance(signal, _Ps1InterpreterError)`.
    pub fn is_error(&self) -> bool {
        matches!(self, Sig::Error | Sig::Budget)
    }
}

pub type R<T> = Result<T, Sig>;

/// The frames a leaf call takes below the current frame: `tree.probe` as a result.
#[inline]
fn leaf(tree: &mut Ps1Tree, frames: usize) -> R<()> {
    if tree.probe(frames) {
        Ok(())
    } else {
        Err(Sig::Recursion)
    }
}

/// The frames the value module spends in `apply(operator, left, right)`, as measured on the
/// reference with its caches warm (the value module counts none of its own frames): the Int32
/// shortcut, the short-circuit operators, and the grid for the rest.
fn apply_depth(operator: &str, left: &Fact, right: &Fact) -> usize {
    let int32 = |f: &Fact| matches!(f, Fact::Constant(c) if c.ty == *types::INT32);
    let text = |f: &Fact| matches!(f, Fact::Constant(c) if c.ty == *types::STRING);
    let array = |f: &Fact| values::element_count(f).is_some();
    match operator {
        "-and" | "-or" | "-xor" => {
            if array(left) || array(right) {
                14
            } else {
                9
            }
        }
        _ if int32(left) && int32(right) => 3,
        "+" if text(left) => 5,
        "-eq" | "-ne" | "-ceq" | "-cne" | "-ieq" | "-ine" if text(left) && text(right) => 6,
        "-eq" | "-ne" | "-ceq" | "-cne" | "-ieq" | "-ine" | "-lt" | "-gt" | "-le" | "-ge" => 7,
        _ => 6,
    }
}

/// The frames `convert(value, target)` spends, measured as `apply_depth` is.
fn convert_depth(value: &Fact, target: &TypeName) -> usize {
    let integral = |ty: &TypeName| values::is_integer_type(ty);
    match value {
        Fact::Constant(c) if integral(&c.ty) && integral(target) => 3,
        Fact::Constant(c) if c.ty == *types::STRING && integral(target) => 7,
        _ if values::element_count(value).is_some() => 7,
        _ => 5,
    }
}

/// The frames of `_answer` with `_built` and `elements_of` below it.
const ANSWER_FRAMES: usize = 4;

#[inline]
fn framed<T>(tree: &mut Ps1Tree, frames: usize, f: impl FnOnce(&mut Ps1Tree) -> R<T>) -> R<T> {
    if !tree.enter(frames) {
        return Err(Sig::Recursion);
    }
    let result = f(tree);
    tree.leave(frames);
    result
}

/// `_jump_label`.
fn jump_label(tree: &Ps1Tree, jump: NodeId) -> R<Option<String>> {
    let Some(Some(label)) = tree.kind(jump).jump_label() else {
        return Ok(None);
    };
    let kind = tree.kind(label);
    if let Ps1::StringLiteral { value, .. } = kind {
        if kind.is_bare_word() {
            if value.starts_with(':') {
                return Ok(None);
            }
            return Ok(Some(pystr::lower(value)));
        }
    }
    Err(Sig::Error)
}

/// `_takes_the_jump`.
fn takes_the_jump(label: &Option<String>, loop_label: Option<&str>) -> bool {
    let Some(label) = label else {
        return true;
    };
    match loop_label {
        Some(own) => {
            let rest: String = own.chars().skip(1).collect();
            pystr::lower(&rest) == *label
        }
        None => false,
    }
}

/// `_FunctionTable`.
#[derive(Clone)]
pub struct FunctionTable {
    pub live: IndexMap<String, NodeId>,
    pub defined: HashSet<String>,
    /// The command model and the script it was built for (`_denotations`), or `None`.
    pub commands: Option<(Rc<Commands>, NodeId)>,
    pub aliases: Rc<IndexMap<String, Option<String>>>,
}

impl FunctionTable {
    /// `_NO_FUNCTIONS`.
    pub fn none() -> FunctionTable {
        FunctionTable { live: IndexMap::new(), defined: HashSet::new(), commands: None, aliases: Rc::new(IndexMap::new()) }
    }

    /// `denotes(call)`.
    pub fn denotes(&self, tree: &Ps1Tree, call: NodeId) -> Option<crate::scripts::ps1::analysis::commands::Denotation> {
        let (commands, script) = self.commands.as_ref()?;
        if tree.tree_root(call) != *script {
            return None;
        }
        Some(commands.denotation(tree, call))
    }

    /// `runs_a_function`.
    pub fn runs_a_function(&self, tree: &Ps1Tree, call: NodeId) -> bool {
        use crate::scripts::ps1::analysis::commands::CommandKind;
        self.denotes(tree, call).is_some_and(|d| d.kind == CommandKind::Function)
    }

    /// `runs_the_cmdlet`.
    pub fn runs_the_cmdlet(&self, tree: &Ps1Tree, call: NodeId) -> Option<String> {
        use crate::scripts::ps1::analysis::commands::CommandKind;
        let denotation = self.denotes(tree, call)?;
        let target = denotation.target.as_ref()?;
        if !matches!(denotation.kind, CommandKind::Alias | CommandKind::Cmdlet) {
            return None;
        }
        let cmdlet = pystr::lower(target);
        if self.defined.contains(&normalize_command_name(&cmdlet)) {
            None
        } else {
            Some(cmdlet)
        }
    }
}

/// `_runs_alike_where_the_call_stands`.
pub fn runs_alike_where_the_call_stands(
    tree: &mut Ps1Tree,
    parsed: NodeId,
    function: NodeId,
    bound: &mut dyn Iterator<Item = String>,
    functions: &FunctionTable,
    own_scope: bool,
) -> bool {
    if !runs_alike_in_the_scope_around_it(tree, parsed, &functions.aliases, own_scope) {
        return false;
    }
    let mut written: HashSet<String> = HashSet::new();
    if let Ps1::FunctionDefinition { body: Some(body), .. } = tree.kind(function) {
        for node in tree.walk(*body) {
            if let Ps1::Variable { name, .. } = tree.kind(node) {
                if is_write_occurrence(tree, node) && !is_builtin_variable(tree, Some(node)) {
                    written.insert(pystr::lower(name));
                }
            }
        }
    }
    if written.iter().any(|name| read_by_the_engine(name)) {
        return false;
    }
    let mut names = written;
    for name in bound {
        names.insert(pystr::lower(&name));
    }
    if names.is_empty() {
        return true;
    }
    let mut sorted: Vec<&String> = names.iter().collect();
    sorted.sort();
    let names: Vec<&str> = sorted.into_iter().map(String::as_str).collect();
    let mut pending: Vec<NodeId> = vec![parsed];
    let mut reached: HashSet<NodeId> = HashSet::new();
    while let Some(next) = pending.pop() {
        for node in tree.walk(next) {
            if reads_one_of(tree, node, &names) {
                return false;
            }
            if !matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
                continue;
            }
            let Some(name) = get_command_name(tree, node) else {
                continue;
            };
            let Some(&callee) = functions.live.get(&normalize_command_name(&name)) else {
                continue;
            };
            let Ps1::FunctionDefinition { body: Some(body), .. } = tree.kind(callee) else {
                continue;
            };
            if !reached.insert(callee) {
                continue;
            }
            pending.push(*body);
        }
    }
    true
}

/// `_StoreJournal`: what the stores of a run overwrote since it was last cleared.
#[derive(Default)]
pub struct StoreJournal {
    entries: Vec<Entry>,
}

enum Entry {
    Binding { frame: usize, key: String, held: Option<Val> },
    Element { array: ArrayRef, index: usize, held: Fact },
}

impl StoreJournal {
    pub fn new() -> StoreJournal {
        StoreJournal::default()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// One scope of the chain: the variables of one call.
struct Frame {
    env: IndexMap<String, Val>,
    settings: Option<ValueSettings>,
}

impl Frame {
    fn new(env: IndexMap<String, Val>) -> Frame {
        Frame { env, settings: None }
    }
}

/// `_Ps1Interpreter`.
pub struct Interpreter {
    pub max_iterations: usize,
    pub max_string_len: usize,
    functions: FunctionTable,
    journal: Option<StoreJournal>,
    frames: Vec<Frame>,
    iterations: usize,
    strict_v2: bool,
    unset_reads_refused: NameSet,
    numerals: HashMap<NodeId, Fact>,
    operands: HashMap<NodeId, Fact>,
}

impl Interpreter {
    pub fn new(
        max_iterations: usize,
        max_string_len: usize,
        functions: FunctionTable,
        strict_v2_may_be_in_force: bool,
        unset_reads_refused: NameSet,
        journal: bool,
    ) -> Interpreter {
        MATCH_TABLES.with(|tables| tables.borrow_mut().clear());
        Interpreter {
            max_iterations,
            max_string_len,
            functions,
            journal: journal.then(StoreJournal::new),
            frames: vec![Frame::new(IndexMap::new())],
            iterations: 0,
            strict_v2: strict_v2_may_be_in_force,
            unset_reads_refused,
            numerals: HashMap::new(),
            operands: HashMap::new(),
        }
    }

    /// The variables of the outermost scope (`interpreter._env` of the reference's driver).
    pub fn env(&self) -> &IndexMap<String, Val> {
        &self.frames[0].env
    }

    /// Replace the variables of the outermost scope.
    pub fn set_env(&mut self, env: IndexMap<String, Val>) {
        self.frames.truncate(1);
        self.frames[0] = Frame::new(env);
    }

    /// `journal.clear()`.
    pub fn clear_journal(&mut self) {
        if let Some(journal) = &mut self.journal {
            journal.clear();
        }
    }

    fn top(&mut self) -> &mut Frame {
        self.frames.last_mut().unwrap()
    }

    /// `_lookup`.
    fn lookup(&self, key: &str) -> Val {
        for frame in self.frames.iter().rev() {
            if let Some(value) = frame.env.get(key) {
                return value.clone();
            }
        }
        Val::F(Fact::Null)
    }

    /// `_written`.
    fn written(&self, key: &str) -> bool {
        self.frames.iter().any(|frame| frame.env.contains_key(key))
    }

    /// `_store`.
    fn store(&mut self, key: &str, value: Val) {
        let depth = self.frames.len() - 1;
        if let Some(journal) = &mut self.journal {
            let held = self.frames[depth].env.get(key).cloned();
            journal.entries.push(Entry::Binding { frame: depth, key: key.to_string(), held });
        }
        let frame = self.top();
        frame.env.insert(key.to_string(), value);
        if key == OFS_NAME {
            frame.settings = None;
        }
    }

    /// `_unbind`.
    fn unbind(&mut self, key: &str) {
        let depth = self.frames.len() - 1;
        if let Some(journal) = &mut self.journal {
            let held = self.frames[depth].env.get(key).cloned();
            journal.entries.push(Entry::Binding { frame: depth, key: key.to_string(), held });
        }
        self.top().env.shift_remove(key);
    }

    /// `_roll_back`.
    pub fn roll_back(&mut self) {
        if let Some(journal) = &mut self.journal {
            let entries = std::mem::take(&mut journal.entries);
            for entry in entries.into_iter().rev() {
                match entry {
                    Entry::Binding { frame, key, held } => {
                        let Some(frame) = self.frames.get_mut(frame) else {
                            continue;
                        };
                        match held {
                            Some(value) => {
                                frame.env.insert(key, value);
                            }
                            None => {
                                frame.env.shift_remove(&key);
                            }
                        }
                    }
                    Entry::Element { array, index, held } => {
                        array.0.borrow_mut().elements[index] = held;
                    }
                }
            }
        }
        self.top().settings = None;
    }

    /// `_value_settings`.
    fn value_settings(&mut self) -> ValueSettings {
        if let Some(settings) = &self.top().settings {
            return settings.clone();
        }
        let settings = ValueSettings { max_size: self.max_string_len, separator: self.separator() };
        self.top().settings = Some(settings.clone());
        settings
    }

    /// `_separator`.
    fn separator(&self) -> Option<String> {
        if !self.written(OFS_NAME) {
            return None;
        }
        let written = read_val(self.lookup(OFS_NAME));
        if written.is_null() {
            return Some(OFS_FALLBACK.to_string());
        }
        invariant_text(&written.fact())
    }

    /// `emit`: the success stream a script block writes.
    pub fn emit(&mut self, tree: &mut Ps1Tree, script_block: NodeId, bindings: IndexMap<String, Val>) -> R<Vec<Val>> {
        self.frames.truncate(1);
        self.iterations = 0;
        self.frames[0] = Frame::new(IndexMap::new());
        framed(tree, 1, |tree| self.emit_body(tree, script_block, bindings))
    }

    /// The body of `emit` after the counter is set: the frame's variables are *bindings*.
    fn emit_body(&mut self, tree: &mut Ps1Tree, script_block: NodeId, bindings: IndexMap<String, Val>) -> R<Vec<Val>> {
        let Some(code) = tree.kind(script_block).code() else {
            return Err(Sig::Error);
        };
        if code.begin_block.is_some() || code.process_block.is_some() {
            return Err(Sig::Error);
        }
        if code.end_block.is_some() || code.dynamicparam_block.is_some() {
            return Err(Sig::Error);
        }
        let body = code.body.to_vec();
        *self.top() = Frame::new(bindings);
        let mut stream: Vec<Val> = Vec::new();
        let mut outcome = Ok(());
        for statement in body {
            outcome = self.emit_stmt(tree, statement, &mut stream);
            if outcome.is_err() {
                break;
            }
        }
        match outcome {
            Ok(()) => Ok(stream),
            Err(Sig::Return(written)) => Ok(written),
            Err(Sig::Break(_)) | Err(Sig::Continue(_)) => Err(Sig::Error),
            Err(Sig::Iex(handed_out)) => {
                if !stream.is_empty() || !is_the_last_statement(tree, script_block, handed_out.site) {
                    return Err(Sig::Error);
                }
                Err(Sig::Iex(handed_out))
            }
            Err(other) => Err(other),
        }
    }

    /// `execute`.
    pub fn execute(&mut self, tree: &mut Ps1Tree, script_block: NodeId, bindings: IndexMap<String, Val>) -> R<Val> {
        let stream = framed(tree, 1, |tree| self.emit(tree, script_block, bindings))?;
        Ok(collapse(stream))
    }

    /// `_exec_statements`.
    pub fn exec_statements(&mut self, tree: &mut Ps1Tree, stmts: &[NodeId]) -> R<Val> {
        framed(tree, 1, |tree| Ok(collapse(self.captured(tree, stmts)?)))
    }

    /// `_captured`.
    fn captured(&mut self, tree: &mut Ps1Tree, stmts: &[NodeId]) -> R<Vec<Val>> {
        framed(tree, 1, |tree| {
            let mut stream = Vec::new();
            for &stmt in stmts {
                match self.emit_stmt(tree, stmt, &mut stream) {
                    Ok(()) => {}
                    Err(Sig::Return(_)) => return Err(Sig::Error),
                    Err(other) => return Err(other),
                }
            }
            Ok(stream)
        })
    }

    /// `_append`.
    fn append(stream: &mut Vec<Val>, value: Val) {
        if value.is_nothing() {
            return;
        }
        match elements_of(&value.fact()) {
            None => stream.push(value),
            Some(elements) => stream.extend(elements.into_iter().map(uncell)),
        }
    }

    /// `_write`.
    fn write(&mut self, tree: &mut Ps1Tree, stream: &mut Vec<Val>, expression: Option<NodeId>) -> R<()> {
        framed(tree, 1, |tree| {
            let kind = expression.map(|e| tree.kind(e));
            match kind {
                Some(Ps1::Pipeline { .. }) => {
                    let element = self.only_element(tree, expression.unwrap())?;
                    let inner = match tree.kind(element) {
                        Ps1::PipelineElement { expression, .. } => *expression,
                        _ => None,
                    };
                    let mut written = Vec::new();
                    self.write(tree, &mut written, inner)?;
                    if !takes_output_away(tree, element) {
                        stream.extend(written);
                    }
                    Ok(())
                }
                Some(Ps1::CommandInvocation { .. }) => {
                    let written = self.command_stream(tree, expression.unwrap())?;
                    stream.extend(written);
                    Ok(())
                }
                _ => {
                    let value = self.eval(tree, expression)?;
                    Self::append(stream, value);
                    Ok(())
                }
            }
        })
    }

    /// `_emit_stmt`.
    pub fn emit_stmt(&mut self, tree: &mut Ps1Tree, stmt: NodeId, stream: &mut Vec<Val>) -> R<()> {
        framed(tree, 1, |tree| match tree.kind(stmt) {
            Ps1::ExpressionStatement { expression } => {
                let expression = *expression;
                if writes_nothing_as_a_statement(tree, expression) {
                    self.eval(tree, expression)?;
                    Ok(())
                } else {
                    self.write(tree, stream, expression)
                }
            }
            Ps1::Pipeline { .. } => self.write(tree, stream, Some(stmt)),
            Ps1::ForLoop { .. } => self.exec_for(tree, stmt, stream),
            Ps1::ForEachLoop { .. } => self.exec_foreach(tree, stmt, stream),
            Ps1::WhileLoop { .. } => self.exec_while(tree, stmt, stream),
            Ps1::DoLoop { .. } => self.exec_do_loop(tree, stmt, stream),
            Ps1::IfStatement { .. } => self.exec_if(tree, stmt, stream),
            Ps1::SwitchStatement { .. } => self.exec_switch(tree, stmt, stream),
            Ps1::ReturnStatement { pipeline } => {
                let pipeline = *pipeline;
                if pipeline.is_some() {
                    self.write(tree, stream, pipeline)?;
                }
                Err(Sig::Return(stream.clone()))
            }
            Ps1::BreakStatement { .. } => Err(Sig::Break(jump_label(tree, stmt)?)),
            Ps1::ContinueStatement { .. } => Err(Sig::Continue(jump_label(tree, stmt)?)),
            _ => Err(Sig::Error),
        })
    }

    /// `_exec_pipeline`.
    fn exec_pipeline(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let element = self.only_element(tree, node)?;
        let Ps1::PipelineElement { expression, .. } = tree.kind(element) else {
            return Err(Sig::Error);
        };
        let expression = *expression;
        let result = self.eval(tree, expression)?;
        Ok(if takes_output_away(tree, element) { Val::Nothing } else { result })
    }

    /// `_only_element`.
    fn only_element(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<NodeId> {
        let Ps1::Pipeline { elements } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        if elements.len() != 1 {
            return Err(Sig::Error);
        }
        let element = elements[0];
        if !matches!(tree.kind(element), Ps1::PipelineElement { .. }) {
            return Err(Sig::Error);
        }
        // `_only_element`, and `opens_a_redirection_target` below it.
        leaf(tree, 1 + 4)?;
        if opens_a_redirection_target(tree, element) {
            return Err(Sig::Error);
        }
        Ok(element)
    }

    /// Runs a loop body and answers whether the loop goes on (`Ok(true)`), ends (`Ok(false)`), or
    /// passes a signal on: the `try` around `_exec_block` of every loop.
    fn loop_body(&mut self, tree: &mut Ps1Tree, body: Option<NodeId>, label: Option<&str>, stream: &mut Vec<Val>) -> R<bool> {
        match self.exec_block(tree, body, stream) {
            Ok(()) => Ok(true),
            Err(Sig::Break(signal)) => {
                if !takes_the_jump(&signal, label) {
                    return Err(Sig::Break(signal));
                }
                Ok(false)
            }
            Err(Sig::Continue(signal)) => {
                if !takes_the_jump(&signal, label) {
                    return Err(Sig::Continue(signal));
                }
                Ok(true)
            }
            Err(other) => Err(other),
        }
    }

    /// `_exec_for`.
    fn exec_for(&mut self, tree: &mut Ps1Tree, node: NodeId, stream: &mut Vec<Val>) -> R<()> {
        framed(tree, 1, |tree| {
            let Ps1::ForLoop { label, initializer, condition, iterator, body } = tree.kind(node).clone() else {
                return Err(Sig::Error);
            };
            if initializer.is_some() {
                self.eval(tree, initializer)?;
            }
            loop {
                self.tick(1)?;
                if condition.is_some() {
                    let value = self.eval(tree, condition)?;
                    if !self.truthy(tree, &value)? {
                        break;
                    }
                }
                if !self.loop_body(tree, body, label.as_deref(), stream)? {
                    break;
                }
                if iterator.is_some() {
                    self.eval(tree, iterator)?;
                }
            }
            Ok(())
        })
    }

    /// `_exec_foreach`.
    fn exec_foreach(&mut self, tree: &mut Ps1Tree, node: NodeId, stream: &mut Vec<Val>) -> R<()> {
        framed(tree, 1, |tree| {
            let Ps1::ForEachLoop { label, variable, iterable, body, .. } = tree.kind(node).clone() else {
                return Err(Sig::Error);
            };
            let Some(Ps1::Variable { name, scope, .. }) = variable.map(|v| tree.kind(v)) else {
                return Err(Sig::Error);
            };
            if !matches!(scope, ScopeModifier::None | ScopeModifier::Local) {
                return Err(Sig::Error);
            }
            let key = variable_key(name);
            let iterable = self.eval(tree, iterable)?;
            if iterable.is_null() {
                return Err(Sig::Error);
            }
            let items: Vec<Val> = if iterable.is_nothing() {
                Vec::new()
            } else {
                match elements_of(&iterable.fact()) {
                    None => vec![iterable],
                    Some(elements) => elements.into_iter().map(uncell).collect(),
                }
            };
            for item in items {
                self.tick(1)?;
                self.store(&key, item);
                if !self.loop_body(tree, body, label.as_deref(), stream)? {
                    break;
                }
            }
            Ok(())
        })
    }

    /// `_exec_while`.
    fn exec_while(&mut self, tree: &mut Ps1Tree, node: NodeId, stream: &mut Vec<Val>) -> R<()> {
        framed(tree, 1, |tree| {
            let Ps1::WhileLoop { label, condition, body } = tree.kind(node).clone() else {
                return Err(Sig::Error);
            };
            loop {
                self.tick(1)?;
                let value = self.eval(tree, condition)?;
                if !self.truthy(tree, &value)? {
                    break;
                }
                if !self.loop_body(tree, body, label.as_deref(), stream)? {
                    break;
                }
            }
            Ok(())
        })
    }

    /// `_exec_do_loop`.
    fn exec_do_loop(&mut self, tree: &mut Ps1Tree, node: NodeId, stream: &mut Vec<Val>) -> R<()> {
        framed(tree, 1, |tree| {
            let Ps1::DoLoop { label, body, condition, is_until } = tree.kind(node).clone() else {
                return Err(Sig::Error);
            };
            loop {
                self.tick(1)?;
                if !self.loop_body(tree, body, label.as_deref(), stream)? {
                    break;
                }
                let value = self.eval(tree, condition)?;
                let truth = self.truthy(tree, &value)?;
                if is_until == truth {
                    break;
                }
            }
            Ok(())
        })
    }

    /// `_exec_if`.
    fn exec_if(&mut self, tree: &mut Ps1Tree, node: NodeId, stream: &mut Vec<Val>) -> R<()> {
        framed(tree, 1, |tree| {
            let Ps1::IfStatement { clauses, else_block } = tree.kind(node).clone() else {
                return Err(Sig::Error);
            };
            for clause in clauses {
                let value = self.eval(tree, clause.condition)?;
                if self.truthy(tree, &value)? {
                    return self.exec_block(tree, clause.body, stream);
                }
            }
            if else_block.is_some() {
                self.exec_block(tree, else_block, stream)?;
            }
            Ok(())
        })
    }

    /// `_exec_switch`.
    fn exec_switch(&mut self, tree: &mut Ps1Tree, node: NodeId, stream: &mut Vec<Val>) -> R<()> {
        framed(tree, 1, |tree| {
            let Ps1::SwitchStatement { value, regex, wildcard, file, .. } = tree.kind(node) else {
                return Err(Sig::Error);
            };
            if *regex || *wildcard || *file {
                return Err(Sig::Error);
            }
            let value = *value;
            let value = self.eval(tree, value)?;
            if value.is_nothing() {
                return Ok(());
            }
            if elements_of(&value.fact()).is_some() {
                return Err(Sig::Error);
            }
            let held = self.top().env.get("_").cloned();
            self.store("_", value.clone());
            let result = self.scan_switch_clauses(tree, node, stream, &value);
            match held {
                Some(held) => self.store("_", held),
                None => self.unbind("_"),
            }
            result
        })
    }

    /// `_scan_switch_clauses`.
    fn scan_switch_clauses(&mut self, tree: &mut Ps1Tree, node: NodeId, stream: &mut Vec<Val>, value: &Val) -> R<()> {
        framed(tree, 1, |tree| {
            let Ps1::SwitchStatement { clauses, case_sensitive, label, .. } = tree.kind(node).clone() else {
                return Err(Sig::Error);
            };
            let mut default_block = None;
            let mut matched = false;
            for clause in clauses {
                let Some(condition) = clause.condition else {
                    default_block = Some(clause.body);
                    continue;
                };
                let condition = self.value(tree, Some(condition))?;
                leaf(tree, 3)?;
                let Some(matches) = switch_matches(&value.fact(), &condition.fact(), case_sensitive) else {
                    return Err(Sig::Error);
                };
                if matches {
                    matched = true;
                    match self.exec_block(tree, clause.body, stream) {
                        Ok(()) => {}
                        Err(Sig::Break(signal)) => {
                            if !takes_the_jump(&signal, label.as_deref()) {
                                return Err(Sig::Break(signal));
                            }
                            return Ok(());
                        }
                        Err(Sig::Continue(signal)) => {
                            if !takes_the_jump(&signal, label.as_deref()) {
                                return Err(Sig::Continue(signal));
                            }
                            return Ok(());
                        }
                        Err(other) => return Err(other),
                    }
                }
            }
            if let (false, Some(default_block)) = (matched, default_block) {
                match self.exec_block(tree, default_block, stream) {
                    Ok(()) => {}
                    Err(Sig::Break(signal)) => {
                        if !takes_the_jump(&signal, label.as_deref()) {
                            return Err(Sig::Break(signal));
                        }
                    }
                    Err(Sig::Continue(signal)) => {
                        if !takes_the_jump(&signal, label.as_deref()) {
                            return Err(Sig::Continue(signal));
                        }
                    }
                    Err(other) => return Err(other),
                }
            }
            Ok(())
        })
    }

    /// `_exec_block`.
    fn exec_block(&mut self, tree: &mut Ps1Tree, block: Option<NodeId>, stream: &mut Vec<Val>) -> R<()> {
        let Some(block) = block else {
            return Ok(());
        };
        framed(tree, 1, |tree| {
            let Ps1::Block { body } = tree.kind(block) else {
                return Err(Sig::Error);
            };
            let body = body.clone();
            for stmt in body {
                self.emit_stmt(tree, stmt, stream)?;
            }
            Ok(())
        })
    }

    /// `_tick`.
    fn tick(&mut self, steps: usize) -> R<()> {
        self.iterations += steps;
        if self.iterations > self.max_iterations {
            return Err(Sig::Budget);
        }
        Ok(())
    }

    /// `_built`.
    fn built(&mut self, value: Fact) -> R<Fact> {
        let steps = if let Some(count) = values::element_count(&value) {
            count / ELEMENTS_PER_STEP
        } else if let Some(Payload::Str(text)) = value.as_constant().map(|c| &c.payload) {
            text.chars().count() / CHARACTERS_PER_STEP
        } else {
            return Ok(value);
        };
        if steps > 0 {
            self.tick(steps)?;
        }
        Ok(value)
    }

    /// `_numeral`.
    fn numeral(&mut self, tree: &mut Ps1Tree, literal: NodeId) -> R<Val> {
        let found = match self.numerals.get(&literal) {
            Some(found) => found.clone(),
            None => {
                leaf(tree, 5)?;
                let found = read(tree, Some(literal));
                self.numerals.insert(literal, found.clone());
                found
            }
        };
        if !matches!(found, Fact::Constant(_)) {
            return Err(Sig::Error);
        }
        Ok(Val::F(found))
    }

    /// `_operand`.
    fn operand(&mut self, tree: &mut Ps1Tree, expression: Option<NodeId>) -> R<Val> {
        framed(tree, 1, |tree| {
            let inner = match expression {
                Some(e) if tree.kind(e).is_expression() => {
                    leaf(tree, 1)?;
                    Some(unwrap_parens(tree, e))
                }
                other => other,
            };
            let Some(inner) = inner.filter(|&i| tree.kind(i).is_numeral()) else {
                return self.value(tree, expression);
            };
            let found = match self.operands.get(&inner) {
                Some(found) => found.clone(),
                None => {
                    leaf(tree, 7)?;
                    let found = read_operand(tree, Some(inner));
                    self.operands.insert(inner, found.clone());
                    found
                }
            };
            if !matches!(found, Fact::Constant(_)) {
                return Err(Sig::Error);
            }
            Ok(Val::F(found))
        })
    }

    /// `_value`.
    fn value(&mut self, tree: &mut Ps1Tree, expression: Option<NodeId>) -> R<Val> {
        framed(tree, 1, |tree| Ok(read_val(self.eval(tree, expression)?)))
    }

    /// `_answer`.
    fn answer(&mut self, fact: Fact) -> R<Val> {
        if !is_value(&fact) {
            return Err(Sig::Error);
        }
        Ok(Val::F(self.built(thawed(&fact))?))
    }

    /// `_applied`.
    fn applied(&mut self, tree: &mut Ps1Tree, operator: &str, left: &Val, right: &Val) -> R<Val> {
        let (left, right) = (left.fact(), right.fact());
        leaf(tree, 1 + apply_depth(operator, &left, &right).max(ANSWER_FRAMES))?;
        let settings = self.value_settings();
        let outcome = apply_with(operator, &left, &right, &settings);
        if outcome.may_throw() {
            return Err(Sig::Error);
        }
        self.answer(outcome.value)
    }

    /// `_converted`.
    fn converted(&mut self, tree: &mut Ps1Tree, value: &Val, target: &TypeName) -> R<Val> {
        let value = value.fact();
        leaf(tree, 1 + convert_depth(&value, target).max(ANSWER_FRAMES))?;
        let settings = self.value_settings();
        let outcome = convert_with(&value, target, &settings);
        if outcome.may_throw() {
            return Err(Sig::Error);
        }
        self.answer(outcome.value)
    }

    /// `_truthy`.
    pub fn truthy(&mut self, tree: &mut Ps1Tree, value: &Val) -> R<bool> {
        // `_truthy` and `truth_of` below it.
        leaf(tree, 8)?;
        let value = read_val(value.clone());
        truth_of(&value.fact()).ok_or(Sig::Error)
    }

    /// `_eval`: the evaluator `_EVALUATORS` names for the class of *expr* (two frames: `_eval`
    /// and the evaluator).
    pub fn eval(&mut self, tree: &mut Ps1Tree, expr: Option<NodeId>) -> R<Val> {
        let Some(expr) = expr else {
            return framed(tree, 2, |_| Err(Sig::Error));
        };
        framed(tree, 2, |tree| match tree.kind(expr) {
            Ps1::StringLiteral { value, .. } | Ps1::HereString { value, .. } => {
                let value = value.clone();
                // `Ps1Constant.__init__`.
                leaf(tree, 1)?;
                Ok(Val::F(Fact::string(value)))
            }
            Ps1::ExpandableString { parts, .. } | Ps1::ExpandableHereString { parts, .. } => {
                let parts = parts.clone();
                self.eval_string_parts(tree, &parts)
            }
            Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. } => self.numeral(tree, expr),
            Ps1::Variable { .. } => self.eval_variable_body(tree, expr),
            Ps1::AssignmentExpression { .. } => self.eval_assignment(tree, expr),
            Ps1::BinaryExpression { .. } => self.eval_binary(tree, expr),
            Ps1::UnaryExpression { .. } => self.eval_unary(tree, expr),
            Ps1::ParenExpression { expression } => {
                let expression = *expression;
                if expression.is_none() {
                    return Err(Sig::Error);
                }
                self.eval(tree, expression)
            }
            Ps1::MemberAccess { .. } => self.eval_member_access(tree, expr),
            Ps1::InvokeMember { .. } => self.eval_invoke_member(tree, expr),
            Ps1::IndexExpression { .. } => self.eval_index(tree, expr),
            Ps1::ArrayLiteral { elements } => {
                let elements = elements.clone();
                let mut cells = Vec::with_capacity(elements.len());
                for element in elements {
                    cells.push(cell(&self.value(tree, Some(element))?));
                }
                let array = Fact::Array(ArrayRef::new(types::OBJECT_ARRAY.clone(), cells));
                if deeper_than_the_nesting_bound(tree, &array)? {
                    return Err(Sig::Error);
                }
                Ok(Val::F(self.built(array)?))
            }
            Ps1::ArrayExpression { .. } => self.eval_array_expression(tree, expr),
            Ps1::CastExpression { type_name, operand } => {
                let operand = *operand;
                let Some(target) = resolve_type(type_name.as_str()) else {
                    return Err(Sig::Error);
                };
                let value = self.value(tree, operand)?;
                self.converted(tree, &value, &target)
            }
            Ps1::SubExpression { body } => {
                if body.is_empty() {
                    return Ok(Val::F(Fact::Null));
                }
                let body = body.clone();
                self.exec_statements(tree, &body)
            }
            Ps1::Pipeline { .. } => self.exec_pipeline(tree, expr),
            Ps1::PipelineElement { expression, redirections } => {
                if !redirections.is_empty() {
                    return Err(Sig::Error);
                }
                let expression = *expression;
                self.eval(tree, expression)
            }
            Ps1::CommandInvocation { .. } => self.eval_command(tree, expr),
            _ => Err(Sig::Error),
        })
    }

    /// `_eval_command`.
    fn eval_command(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        Ok(collapse(self.command_stream(tree, node)?))
    }

    /// `_command_stream`.
    fn command_stream(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Vec<Val>> {
        framed(tree, 1, |tree| {
            leaf(tree, 4)?;
            if opens_a_redirection_target(tree, node) {
                return Err(Sig::Error);
            }
            let stream = self.command_output(tree, node)?;
            Ok(if takes_output_away(tree, node) { Vec::new() } else { stream })
        })
    }

    /// `_command_output`.
    fn command_output(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Vec<Val>> {
        framed(tree, 1, |tree| {
            let Some(name) = get_command_name(tree, node) else {
                return Err(Sig::Error);
            };
            let key = normalize_command_name(&name);
            if self.functions.defined.contains(&key) {
                return self.eval_user_function_call(tree, node, &key);
            }
            let cmdlet = self.functions.runs_the_cmdlet(tree, node);
            match cmdlet.as_deref() {
                Some("invoke-expression") => self.eval_iex(tree, node),
                Some("new-object") => self.eval_new_object(tree, node),
                _ => Err(Sig::Error),
            }
        })
    }

    /// `_eval_iex`.
    fn eval_iex(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Vec<Val>> {
        framed(tree, 1, |tree| {
            let positional = self.collect_positional_args(tree, node)?;
            if positional.len() != 1 {
                return Err(Sig::Error);
            }
            let Some(code) = text_of(&positional[0].fact()) else {
                return Err(Sig::Error);
            };
            let nothing = runs_as_nothing(tree, &code);
            if tree.failed() {
                return Err(Sig::Recursion);
            }
            if nothing {
                return Ok(Vec::new());
            }
            Err(Sig::Iex(Box::new(InvokeExpression::new(code, node, None))))
        })
    }

    /// `_eval_user_function_call`.
    fn eval_user_function_call(&mut self, tree: &mut Ps1Tree, node: NodeId, key: &str) -> R<Vec<Val>> {
        framed(tree, 1, |tree| {
            let Some(&funcdef) = self.functions.live.get(key) else {
                return Err(Sig::Error);
            };
            if !self.functions.runs_a_function(tree, node) {
                return Err(Sig::Error);
            }
            self.tick(1)?;
            let Ps1::CommandInvocation { invocation_operator, arguments, .. } = tree.kind(node) else {
                return Err(Sig::Error);
            };
            if invocation_operator == "." {
                return Err(Sig::Error);
            }
            let arguments = arguments.clone();
            if self.frames.len() - 1 >= MAX_INTERPRETER_DEPTH {
                return Err(Sig::Error);
            }
            let Ps1::FunctionDefinition { body: Some(body), .. } = tree.kind(funcdef) else {
                return Err(Sig::Error);
            };
            let body = *body;
            {
                let Some(code) = tree.kind(body).code() else {
                    return Err(Sig::Error);
                };
                if code.begin_block.is_some() || code.process_block.is_some() {
                    return Err(Sig::Error);
                }
                if code.end_block.is_some() || code.dynamicparam_block.is_some() {
                    return Err(Sig::Error);
                }
            }
            let values = self.evaluated_arguments(tree, node)?;
            let Some(binding) = bind_arguments(tree, body, &arguments, &values) else {
                return Err(Sig::Error);
            };
            let bindings = bound_names(&binding);
            // `child.emit(body, bindings)`, in a scope of its own.
            self.frames.push(Frame::new(IndexMap::new()));
            let result = framed(tree, 1, |tree| self.emit_body(tree, body, bindings));
            let child = self.frames.pop().unwrap();
            match result {
                Err(Sig::Iex(mut iex)) => {
                    let parsed = iex.parsed(tree);
                    if tree.failed() {
                        return Err(Sig::Recursion);
                    }
                    let Some(parsed) = parsed else {
                        return Err(Sig::Error);
                    };
                    let functions = self.functions.clone();
                    let alike = runs_alike_where_the_call_stands(
                        tree,
                        parsed.script,
                        funcdef,
                        &mut child.env.keys().cloned(),
                        &functions,
                        true,
                    );
                    if tree.failed() {
                        return Err(Sig::Recursion);
                    }
                    if !alike {
                        return Err(Sig::Error);
                    }
                    let mut written = Vec::new();
                    let resolved = self.resolve_iex_code(tree, iex.code.clone(), parsed, node)?;
                    Self::append(&mut written, resolved);
                    Ok(written)
                }
                other => other,
            }
        })
    }

    /// `_resolve_iex_code`.
    fn resolve_iex_code(&mut self, tree: &mut Ps1Tree, code: String, parsed: Code, site: NodeId) -> R<Val> {
        framed(tree, 1, |tree| {
            let body: Vec<NodeId> = tree.kind(parsed.script).body_list().map(|b| b.to_vec()).unwrap_or_default();
            if parsed.parses && body.len() == 1 {
                if let Ps1::ExpressionStatement { expression: Some(expr) } = tree.kind(body[0]) {
                    let expr = *expr;
                    if matches!(tree.kind(expr), Ps1::Variable { .. }) {
                        let resolved = self.eval_variable(tree, expr)?;
                        if text_of(&resolved.fact()).is_some() {
                            return Ok(resolved);
                        }
                        return Err(Sig::Error);
                    }
                }
            }
            Err(Sig::Iex(Box::new(InvokeExpression::new(code, site, Some(parsed)))))
        })
    }

    /// `_evaluated_arguments`.
    fn evaluated_arguments(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Vec<Option<Fact>>> {
        framed(tree, 1, |tree| {
            let Ps1::CommandInvocation { arguments, .. } = tree.kind(node) else {
                return Err(Sig::Error);
            };
            let arguments = arguments.clone();
            let mut values = Vec::with_capacity(arguments.len());
            for argument in arguments {
                let mut argument = Some(argument);
                if let Ps1::CommandArgument { kind, value, .. } = tree.kind(argument.unwrap()) {
                    if *kind == ArgumentKind::Switch {
                        values.push(None);
                        continue;
                    }
                    argument = *value;
                }
                match argument {
                    None => values.push(None),
                    Some(argument) => values.push(Some(cell(&self.value(tree, Some(argument))?))),
                }
            }
            Ok(values)
        })
    }

    /// `_collect_positional_args`.
    fn collect_positional_args(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Vec<Val>> {
        framed(tree, 1, |tree| {
            let Ps1::CommandInvocation { arguments, .. } = tree.kind(node) else {
                return Err(Sig::Error);
            };
            let arguments = arguments.clone();
            let mut positional = Vec::new();
            for arg in arguments {
                let expr = match tree.kind(arg) {
                    Ps1::CommandArgument { kind, value, .. } => {
                        if *kind != ArgumentKind::Positional {
                            continue;
                        }
                        *value
                    }
                    other if other.is_expression() => Some(arg),
                    _ => continue,
                };
                match expr {
                    None => positional.push(Val::F(Fact::Null)),
                    Some(expr) => positional.push(self.value(tree, Some(expr))?),
                }
            }
            Ok(positional)
        })
    }

    /// `_eval_new_object`.
    fn eval_new_object(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Vec<Val>> {
        framed(tree, 1, |tree| {
            let positional = self.collect_positional_args(tree, node)?;
            if positional.len() != 2 {
                return Err(Sig::Error);
            }
            let spelling = positional[0].fact();
            let size = positional[1].fact();
            let array = text_of(&spelling).and_then(|name| resolve_type(name.as_str()));
            let element = array.as_ref().and_then(array_element);
            let (Some(array), Some(element)) = (array, element) else {
                return Err(Sig::Error);
            };
            let fill = if types::ZEROED_ELEMENTS.contains(&element) {
                self.converted(tree, &Val::F(Fact::Null), &element)?.fact()
            } else if types::NULLED_ELEMENTS.contains(&element) {
                Fact::Null
            } else {
                return Err(Sig::Error);
            };
            let counted = convert(&size, &types::INT32);
            if counted.certainly_throws() && text_of(&size).is_some() {
                return Ok(Vec::new());
            }
            let cells = if counted.may_throw() { None } else { integer_of(&counted.value) };
            let Some(cells) = cells else {
                return Err(Sig::Error);
            };
            if cells < BigInt::from(0) || cells > BigInt::from(self.max_string_len) {
                return Err(Sig::Error);
            }
            let cells = cells.to_usize().unwrap();
            let array = Fact::Array(ArrayRef::new(array, vec![fill; cells]));
            Ok(vec![Val::F(self.built(array)?)])
        })
    }

    /// `_interpolated`.
    fn interpolated(&mut self, tree: &mut Ps1Tree, value: Val) -> R<String> {
        framed(tree, 1, |tree| {
            let value = read_val(value);
            if value.is_null() {
                return Ok(String::new());
            }
            let fact = value.fact();
            let Some(elements) = elements_of(&fact) else {
                leaf(tree, 7)?;
                return invariant_text(&fact).ok_or(Sig::Error);
            };
            let mut texts = Vec::new();
            for one in &elements {
                if elements_of(one).is_none() {
                    texts.push(self.interpolated(tree, uncell(one.clone()))?);
                }
            }
            if texts.len() != elements.len() {
                return Err(Sig::Error);
            }
            if texts.len() < 2 {
                return Ok(texts.concat());
            }
            let Some(separator) = self.value_settings().separator else {
                return Err(Sig::Error);
            };
            Ok(texts.join(&separator))
        })
    }

    /// `_eval_string_parts`.
    fn eval_string_parts(&mut self, tree: &mut Ps1Tree, parts: &[NodeId]) -> R<Val> {
        framed(tree, 1, |tree| {
            let mut out = String::new();
            for &part in parts {
                match tree.kind(part) {
                    Ps1::StringLiteral { value, .. } => out.push_str(value),
                    Ps1::SubExpression { body } => {
                        let body = body.clone();
                        let value = self.exec_statements(tree, &body)?;
                        out.push_str(&self.interpolated(tree, value)?);
                    }
                    _ => {
                        let value = self.eval(tree, Some(part))?;
                        out.push_str(&self.interpolated(tree, value)?);
                    }
                }
            }
            if out.chars().count() > self.max_string_len {
                return Err(Sig::Error);
            }
            Ok(Val::F(self.built(Fact::string(out))?))
        })
    }

    /// `_eval_array_expression`.
    fn eval_array_expression(&mut self, tree: &mut Ps1Tree, expr: NodeId) -> R<Val> {
        let sources = object_sources(tree, expr);
        if let Some(operand) = sources.operand {
            if !sources.certain() {
                return Err(Sig::Error);
            }
            let handed = self.eval(tree, Some(operand))?;
            if elements_of(&handed.fact()).is_none() {
                return Err(Sig::Error);
            }
            return Ok(handed);
        }
        let Ps1::ArrayExpression { body } = tree.kind(expr) else {
            return Err(Sig::Error);
        };
        let body = body.clone();
        let captured = self.captured(tree, &body)?;
        let array = Fact::Array(ArrayRef::new(types::OBJECT_ARRAY.clone(), captured.iter().map(cell).collect()));
        Ok(Val::F(self.built(array)?))
    }

    /// `_eval_variable`, called directly (one frame).
    fn eval_variable(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        framed(tree, 1, |tree| self.eval_variable_body(tree, node))
    }

    fn eval_variable_body(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::Variable { name, scope, .. } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        if !matches!(scope, ScopeModifier::None | ScopeModifier::Local) {
            return Err(Sig::Error);
        }
        let name = variable_key(name);
        // `_variable_key`.
        leaf(tree, 1)?;
        match name.as_str() {
            "true" => return Ok(Val::F(types::true_())),
            "false" => return Ok(Val::F(types::false_())),
            "null" => return Ok(Val::F(Fact::Null)),
            _ => {}
        }
        let levels = self.chain_levels(&name);
        // `_written`: the `ChainMap.__contains__` of each nested caller scope and its generator.
        leaf(tree, 1 + 2 * levels)?;
        if self.written(&name) {
            // `_lookup`: `ChainMap.get`, which asks `__contains__` before `__getitem__`.
            leaf(tree, if levels > 0 { 2 + 2 * levels } else { 1 })?;
            return Ok(self.lookup(&name));
        }
        leaf(tree, 1)?;
        self.unwritten(&name)
    }

    /// How many nested `ChainMap`s of the reference a search for *key* in the caller scopes
    /// enters: none where the local scope holds it or the caller scope is one plain dict, else one
    /// per scope down to the one that holds it, and all of them where none does.
    fn chain_levels(&self, key: &str) -> usize {
        let depth = self.frames.len() - 1;
        if depth < 2 || self.frames[depth].env.contains_key(key) {
            return 0;
        }
        // The caller scopes are `frames[depth - 1]` down to `frames[0]`; the `ChainMap`s nest
        // `depth - 1` deep, the innermost holding `frames[1]` and `frames[0]`.
        for j in (0..depth).rev() {
            if self.frames[j].env.contains_key(key) {
                return (depth - j).min(depth - 1);
            }
        }
        depth - 1
    }

    /// `_unwritten`.
    fn unwritten(&self, name: &str) -> R<Val> {
        if engine_supplied_variable(name) {
            return Err(Sig::Error);
        }
        let refused = &self.unset_reads_refused;
        if refused.every_name || refused.names.contains(name) {
            return Err(Sig::Error);
        }
        Ok(Val::F(Fact::Null))
    }

    /// `_eval_assignment`.
    fn eval_assignment(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::AssignmentExpression { target, operator, value } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let (target, operator, value) = (*target, operator.clone(), *value);
        let target_kind = target.map(|t| tree.kind(t));
        if let Some(Ps1::IndexExpression { .. }) = target_kind {
            return framed(tree, 1, |tree| self.eval_index_assignment(tree, node));
        }
        let Some(Ps1::Variable { name, scope, .. }) = target_kind else {
            return Err(Sig::Error);
        };
        if !matches!(scope, ScopeModifier::None | ScopeModifier::Local) {
            return Err(Sig::Error);
        }
        let key = variable_key(name);
        let value = self.eval(tree, value)?;
        if operator == "=" {
            self.store(&key, value.clone());
            return Ok(value);
        }
        let Some(binary) = compound_operator(&operator) else {
            return Err(Sig::Error);
        };
        let current = match self.top().env.get(&key) {
            Some(held) => held.clone(),
            None => self.unwritten(&key)?,
        };
        let current = read_val(current);
        let updated = self.applied(tree, binary, &current, &read_val(value))?;
        self.store(&key, updated.clone());
        Ok(updated)
    }

    /// `_eval_index_assignment`.
    fn eval_index_assignment(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::AssignmentExpression { target: Some(target), operator, value } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let (target, operator, value) = (*target, operator.clone(), *value);
        let Ps1::IndexExpression { object, index } = tree.kind(target) else {
            return Err(Sig::Error);
        };
        let (object, index) = (*object, *index);
        let Some(Ps1::Variable { name, scope, .. }) = object.map(|o| tree.kind(o)) else {
            return Err(Sig::Error);
        };
        if !matches!(scope, ScopeModifier::None | ScopeModifier::Local) {
            return Err(Sig::Error);
        }
        let key = variable_key(name);
        if operator != "=" {
            return Err(Sig::Error);
        }
        let value = self.value(tree, value)?;
        let Val::F(Fact::Array(array)) = self.lookup(&key) else {
            return Err(Sig::Error);
        };
        let position = self.value(tree, index)?;
        let position = self.index(tree, &position)?;
        let stored = if array.ty() == *types::OBJECT_ARRAY {
            value.clone()
        } else {
            let Some(element) = array_element(&array.ty()) else {
                return Err(Sig::Error);
            };
            self.converted(tree, &value, &element)?
        };
        let length = array.len() as i64;
        let Some(position) = position.to_i64().filter(|&p| -length <= p && p < length) else {
            return Err(Sig::Error);
        };
        let slot = if position < 0 { (position + length) as usize } else { position as usize };
        if let Some(journal) = &mut self.journal {
            let held = array.0.borrow().elements[slot].clone();
            journal.entries.push(Entry::Element { array: array.clone(), index: slot, held });
        }
        array.0.borrow_mut().elements[slot] = cell(&stored);
        Ok(value)
    }

    /// `_eval_binary`.
    fn eval_binary(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::BinaryExpression { left, operator, right } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let (left, right) = (*left, *right);
        let op = pystr::lower(operator);
        if op == "-as" {
            let Some(Ps1::TypeExpression { name }) = right.map(|r| tree.kind(r)) else {
                return Err(Sig::Error);
            };
            let Some(target) = resolve_type(name.as_str()) else {
                return Err(Sig::Error);
            };
            let value = self.value(tree, left)?;
            let settings = self.value_settings();
            let outcome = convert_as(&value.fact(), &target, &settings);
            if outcome.may_throw() {
                return Err(Sig::Error);
            }
            return self.answer(outcome.value);
        }
        if op == "-and" || op == "-or" {
            let left = self.operand(tree, left)?;
            if self.truthy(tree, &left)? == (op == "-or") {
                return Ok(Val::F(if op == "-or" { types::true_() } else { types::false_() }));
            }
            let right = self.operand(tree, right)?;
            return self.applied(tree, &op, &left, &right);
        }
        if op == "-join" {
            let items = self.value(tree, left)?;
            let separator = self.value(tree, right)?;
            let settings = self.value_settings();
            leaf(tree, 7)?;
            return self.answer(textops::join_operator(&items.fact(), &separator.fact(), &settings));
        }
        if let Some(spelled) = string_operator(&op) {
            let left = self.value(tree, left)?;
            let right = self.value(tree, right)?;
            return framed(tree, 1, |tree| self.eval_string_operator(tree, spelled, left, right));
        }
        let left = self.operand(tree, left)?;
        let right = self.operand(tree, right)?;
        self.applied(tree, &op, &left, &right)
    }

    /// `_eval_string_operator`.
    fn eval_string_operator(&mut self, tree: &mut Ps1Tree, spelled: (&'static str, bool, bool), left: Val, right: Val) -> R<Val> {
        let (operation, cased, negated) = spelled;
        let depth = match operation {
            "split" => 7,
            "replace" | "match" | "like" => 8,
            _ => 0,
        };
        if depth > 0 {
            leaf(tree, depth.max(ANSWER_FRAMES))?;
        }
        match operation {
            "split" => return self.answer(textops::split_operator(&left.fact(), &right.fact(), cased)),
            "replace" => {
                let settings = self.value_settings();
                return self.answer(textops::replace_operator(&left.fact(), &right.fact(), cased, &settings));
            }
            "match" => {
                let Some((occurs, table)) = textops::match_operator(&left.fact(), &right.fact(), cased) else {
                    return Err(Sig::Error);
                };
                if occurs {
                    let entries = table.into_iter().map(|(k, v)| (BigInt::from(k), v)).collect();
                    self.store(MATCHES_NAME, Val::Matches(Rc::new(MatchTable { entries })));
                }
                return Ok(Val::F(types::boolean(occurs != negated)));
            }
            "like" => {
                let liked = textops::like_operator(&left.fact(), &right.fact(), cased);
                let Some(constant) = liked.as_constant() else {
                    return Err(Sig::Error);
                };
                let truth = matches!(constant.payload, Payload::Bool(true));
                return Ok(Val::F(types::boolean(truth != negated)));
            }
            _ => {}
        }
        let (collection, item) = if operation == "in" { (right, left) } else { (left, right) };
        let held = self.contains(tree, &collection, &item, if cased { "-ceq" } else { "-eq" })?;
        Ok(Val::F(types::boolean(held != negated)))
    }

    /// `_contains`.
    fn contains(&mut self, tree: &mut Ps1Tree, collection: &Val, item: &Val, equality: &str) -> R<bool> {
        let Some(elements) = elements_of(&collection.fact()) else {
            return Err(Sig::Error);
        };
        // `_contains`, and `apply` below it for the first element.
        if let Some(first) = elements.first() {
            leaf(tree, 1 + apply_depth(equality, first, &item.fact()))?;
        }
        let settings = self.value_settings();
        let fact = item.fact();
        let mut undecided = false;
        for element in elements {
            if uncell(element.clone()).same(item) {
                return Ok(true);
            }
            let outcome = apply_with(equality, &element, &fact, &settings);
            if outcome.may_throw() || type_of(&outcome.value).as_ref() != Some(&*types::BOOLEAN) {
                undecided = true;
            } else if outcome.value == types::true_() {
                return Ok(true);
            }
        }
        if undecided {
            return Err(Sig::Error);
        }
        Ok(false)
    }

    /// `_eval_unary`.
    fn eval_unary(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::UnaryExpression { operator, operand, .. } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let operand = *operand;
        let op = pystr::lower(operator);
        if op == "++" || op == "--" {
            return framed(tree, 1, |tree| self.eval_increment(tree, node));
        }
        if op == "-split" {
            let value = self.value(tree, operand)?;
            leaf(tree, 7)?;
            return self.answer(textops::split_unary(&value.fact()));
        }
        if op == "-join" {
            let items = self.value(tree, operand)?;
            let settings = self.value_settings();
            leaf(tree, 7)?;
            return self.answer(textops::join_operator(&items.fact(), &types::empty(), &settings));
        }
        let value = self.operand(tree, operand)?;
        leaf(tree, 6)?;
        let outcome = apply_unary(&op, &value.fact());
        if outcome.may_throw() {
            return Err(Sig::Error);
        }
        self.answer(outcome.value)
    }

    /// `_eval_increment`.
    fn eval_increment(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::UnaryExpression { operator, operand, prefix } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let (operator, operand, prefix) = (operator.clone(), *operand, *prefix);
        let Some(Ps1::Variable { name, scope, .. }) = operand.map(|o| tree.kind(o)) else {
            return Err(Sig::Error);
        };
        if !matches!(scope, ScopeModifier::None | ScopeModifier::Local) {
            return Err(Sig::Error);
        }
        let key = variable_key(name);
        let mut current = read_val(self.eval_variable(tree, operand.unwrap())?);
        if current.is_null() {
            current = Val::F(Fact::int(&types::INT32, 0));
        } else {
            let fact = current.fact();
            let ty = type_of(&fact);
            if integer_of(&fact).is_none() && ty.as_ref() != Some(&*types::DOUBLE) && ty.as_ref() != Some(&*types::DECIMAL) {
                return Err(Sig::Error);
            }
        }
        let one = Val::F(Fact::int(&types::INT32, 1));
        let updated = self.applied(tree, if operator == "++" { "+" } else { "-" }, &current, &one)?;
        self.store(&key, updated.clone());
        Ok(if prefix { updated } else { current })
    }

    /// `_eval_member_access`.
    fn eval_member_access(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::MemberAccess { object, .. } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let object = *object;
        let obj = self.value(tree, object)?;
        let Some(member) = get_member_name(tree, node) else {
            return Err(Sig::Error);
        };
        self.property(&obj, &pystr::lower(&member)).ok_or(Sig::Error)
    }

    /// `_property`.
    fn property(&self, obj: &Val, name: &str) -> Option<Val> {
        if obj.is_null() {
            if name == "count" && !self.strict_v2 {
                return Some(Val::F(Fact::int(&types::INT32, 0)));
            }
            return None;
        }
        if name != "length" && name != "count" {
            return None;
        }
        let fact = obj.fact();
        if let Some(count) = values::element_count(&fact) {
            return Some(Val::F(Fact::int(&types::INT32, count)));
        }
        if let Some(text) = text_of(&fact) {
            if name == "length" {
                return Some(Val::F(Fact::int(&types::INT32, text.chars().count())));
            }
        }
        None
    }

    /// `_eval_invoke_member`.
    fn eval_invoke_member(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::InvokeMember { object, arguments, access, .. } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let (object, arguments, access) = (*object, arguments.clone(), *access);
        if access == AccessKind::Static {
            return framed(tree, 1, |tree| self.eval_static_invoke(tree, node));
        }
        leaf(tree, 2)?;
        if let Some(encoding) = detect_encoding_chain(tree, node) {
            if arguments.len() != 1 {
                return Err(Sig::Error);
            }
            let value = self.value(tree, Some(arguments[0]))?;
            leaf(tree, 9)?;
            return self.answer(textops::decoded_text(&value.fact(), &encoding));
        }
        let obj = self.value(tree, object)?;
        let Some(member) = get_member_name(tree, node) else {
            return Err(Sig::Error);
        };
        let name = pystr::lower(&member);
        let mut args = Vec::with_capacity(arguments.len());
        for argument in arguments {
            args.push(self.value(tree, Some(argument))?);
        }
        let fact = obj.fact();
        let Some(elements) = elements_of(&fact) else {
            let settings = self.value_settings();
            let args: Vec<Fact> = args.iter().map(Val::fact).collect();
            leaf(tree, ANSWER_FRAMES)?;
            return self.answer(textops::string_method(&fact, &name, &args, &settings));
        };
        if name == "contains" && args.len() == 1 {
            return list_contains(&elements, &args[0]);
        }
        Err(Sig::Error)
    }

    /// `_eval_static_invoke`.
    fn eval_static_invoke(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::InvokeMember { object, arguments, .. } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let arguments = arguments.clone();
        let Some(Ps1::TypeExpression { name }) = object.map(|o| tree.kind(o)) else {
            return Err(Sig::Error);
        };
        let type_name = name.clone();
        let Some(member) = get_member_name(tree, node) else {
            return Err(Sig::Error);
        };
        let mut args = Vec::with_capacity(arguments.len());
        for argument in arguments {
            args.push(self.value(tree, Some(argument))?.fact());
        }
        leaf(tree, 2)?;
        if is_type(type_name.as_str(), "System.Convert") {
            leaf(tree, ANSWER_FRAMES)?;
            return self.answer(textops::convert_method(&member, &args));
        }
        if is_type(type_name.as_str(), "System.String") {
            leaf(tree, 10)?;
            let settings = self.value_settings();
            return self.answer(textops::string_static(&member, &args, &settings));
        }
        if is_type(type_name.as_str(), "System.Math") {
            leaf(tree, 6)?;
            return self.answer(textops::math_method(&member, &args));
        }
        Err(Sig::Error)
    }

    /// `_eval_index`.
    fn eval_index(&mut self, tree: &mut Ps1Tree, node: NodeId) -> R<Val> {
        let Ps1::IndexExpression { object, index } = tree.kind(node) else {
            return Err(Sig::Error);
        };
        let (object, index) = (*object, *index);
        let obj = self.value(tree, object)?;
        if let Val::Matches(table) = &obj {
            let index = self.value(tree, index)?;
            return match_group(table, &index);
        }
        let position = self.value(tree, index)?;
        let position = self.index(tree, &position)?;
        let fact = obj.fact();
        let Some(position) = position.to_i64() else {
            return Err(Sig::Error);
        };
        if let Some(elements) = elements_of(&fact) {
            return py_index(elements.len(), position).map(|i| uncell(elements[i].clone())).ok_or(Sig::Error);
        }
        if let Some(text) = text_of(&fact) {
            let chars: Vec<char> = text.chars().collect();
            return py_index(chars.len(), position).map(|i| Val::F(Fact::char(chars[i].to_string()))).ok_or(Sig::Error);
        }
        Err(Sig::Error)
    }

    /// `_index`.
    fn index(&mut self, tree: &mut Ps1Tree, value: &Val) -> R<BigInt> {
        if value.is_null() {
            return Err(Sig::Error);
        }
        framed(tree, 1, |tree| {
            let converted = self.converted(tree, value, &types::INT32)?;
            integer_of(&converted.fact()).ok_or(Sig::Error)
        })
    }
}

/// A Python subscript `seq[position]` into a sequence of *length*: the slot, or `None` where
/// Python raises `IndexError`.
fn py_index(length: usize, position: i64) -> Option<usize> {
    let length = length as i64;
    if position < -length || position >= length {
        return None;
    }
    Some(if position < 0 { (position + length) as usize } else { position as usize })
}

/// `_match_group`.
fn match_group(table: &MatchTable, index: &Val) -> R<Val> {
    let fact = index.fact();
    if let Some(number) = integer_of(&fact) {
        return Ok(Val::F(match table.entries.get(&number) {
            None => Fact::Null,
            Some(captured) => Fact::string(captured.clone()),
        }));
    }
    if text_of(&fact).is_some() {
        return Ok(Val::F(Fact::Null));
    }
    Err(Sig::Error)
}

/// `_list_contains`.
fn list_contains(elements: &[Fact], item: &Val) -> R<Val> {
    let decimal = |f: &Fact| type_of(f).as_ref() == Some(&*types::DECIMAL);
    if elements.iter().any(decimal) || decimal(&item.fact()) {
        return Err(Sig::Error);
    }
    Ok(Val::F(types::boolean(elements.iter().any(|one| equals(&uncell(one.clone()), item)))))
}

/// `_equals`.
pub fn equals(left: &Val, right: &Val) -> bool {
    if left.same(right) {
        return true;
    }
    let (Val::F(Fact::Constant(l)), Val::F(Fact::Constant(r))) = (left, right) else {
        return false;
    };
    if l.ty != r.ty {
        return false;
    }
    if let (Payload::Float(here), Payload::Float(there)) = (&l.payload, &r.payload) {
        return here == there || here.is_nan() && there.is_nan();
    }
    left.fact() == right.fact()
}

/// `_variable_key`.
pub fn variable_key(name: &str) -> String {
    let key = pystr::lower(name);
    if key == "psitem" {
        "_".to_string()
    } else {
        key
    }
}

/// `_COMPOUND_OPERATORS`.
fn compound_operator(operator: &str) -> Option<&'static str> {
    Some(match operator {
        "+=" => "+",
        "-=" => "-",
        "*=" => "*",
        "/=" => "/",
        "%=" => "%",
        _ => return None,
    })
}

/// `_STRING_OPERATORS`.
static STRING_OPERATORS: LazyLock<HashMap<String, (&'static str, bool, bool)>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    let bases: [(&str, &[&str]); 6] = [
        ("split", &[""]),
        ("replace", &[""]),
        ("match", &["", "not"]),
        ("like", &["", "not"]),
        ("contains", &["", "not"]),
        ("in", &["", "not"]),
    ];
    for (base, negations) in bases {
        for negation in negations {
            for prefix in ["", "i", "c"] {
                map.insert(format!("-{}{}{}", prefix, negation, base), (base, prefix == "c", *negation == "not"));
            }
        }
    }
    map
});

fn string_operator(op: &str) -> Option<(&'static str, bool, bool)> {
    STRING_OPERATORS.get(op).copied()
}

/// `_bound_names`.
pub fn bound_names(binding: &CallBinding) -> IndexMap<String, Val> {
    let mut names: IndexMap<String, Val> =
        binding.parameters.iter().map(|(key, value)| (key.clone(), uncell(thawed(value)))).collect();
    let remaining: Vec<Fact> = binding.remaining.iter().map(thawed).collect();
    names.insert("args".to_string(), Val::F(Fact::Array(ArrayRef::new(types::OBJECT_ARRAY.clone(), remaining))));
    names
}

/// `_is_the_last_statement`.
pub fn is_the_last_statement(tree: &Ps1Tree, script_block: NodeId, site: NodeId) -> bool {
    let mut body: Vec<NodeId> = tree.kind(script_block).body_list().map(|b| b.to_vec()).unwrap_or_default();
    while let Some(&last) = body.last() {
        if matches!(tree.kind(last), Ps1::ReturnStatement { pipeline: None }) {
            body.pop();
        } else {
            break;
        }
    }
    let Some(&last) = body.last() else {
        return false;
    };
    match tree.kind(last) {
        Ps1::ExpressionStatement { expression } => *expression == Some(site),
        Ps1::ReturnStatement { pipeline: Some(pipeline) } => unwrap_parens(tree, *pipeline) == site,
        _ => false,
    }
}
