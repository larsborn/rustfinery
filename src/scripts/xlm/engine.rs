//! Port of `engine.py`: the mutable state of a run, the run itself, and the dispatch of calls.
//!
//! The run of the reference is a generator; here [`XlmEngine::run`] hands every step to a sink
//! that answers whether it wants the next one, which is what breaking out of the generator does.
//! Exceptions of the reference are [`Raise`] values.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::excel::common::CellKind;
use crate::excel::formula::{Xl, XlBinaryOperator};
use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;

use super::blocks::{marker_of, pair_blocks, XlmBlock};
use super::commands::{severity, XlmSeverity};
use super::environment::XlmEnvironment;
use super::handlers;
use super::memory::{XlmFiles, XlmMemory};
use super::model::{CellId, XlmCell, ROW_FALL_THROUGH_LIMIT};
use super::names::XlmNameEntry;
use super::pyops::{PyRandom, Raise, R};
use super::references::{
    is_reference, resolve_reference, CallEntry, XlmArrival, XlmCursor, XlmFrame, XlmLoop, XlmReturnSlot, XlmSnapshot,
};
use super::trace::{XlmStatus, XlmStep};
use super::values::{blank_value, is_blank, XlmData, XlmOutcome, XlmReference, XlmValue};
use super::view::XlmView;

const LOOP_COMMANDS: &[&str] = &["FOR.CELL", "NEXT", "WHILE"];
const SUBROUTINE_DEPTH_LIMIT: usize = 64;
const READ_BUDGET: u64 = 100_000;
const DIGEST_STEPS: u64 = 1000;
const WINDOW_WARMUP: usize = 20;

/// The interpreter frames the reference may use (`TREE_RECURSION_DEPTH`).
pub const FRAME_LIMIT: usize = 10000;
/// The C recursion limit of the reference interpreter (Python 3.13 on Windows) and the C
/// calls that are open below the first step of a run of the unit.
pub const C_FRAME_LIMIT: usize = 1000;
pub const C_BASE_FRAMES: usize = 3;

/// The frames between a caller of `synthesize_formula` and the frames the synthesizer counts.
pub const SPELL_OFFSET: usize = 1;
/// The deepest helper `read_reference` calls before it evaluates (`_find_cell`, `find`).
pub const PROBE_READ: usize = 2;
/// The deepest helper `call` calls first (`check_deadline`, `_expired`).
pub const PROBE_CALL: usize = 2;

/// The frames below the first step of a run in the reference (the unit, the generators).
/// The reference evaluates under an absolute recursion limit, so how deep a chain of cell
/// references evaluates depends on the depth of its caller (bugs/office-xlm.md, 4); these
/// numbers are calibrated against units run by `conformance/tools/ask.py` (with
/// `conformance/tools/pyunit.py` the base is 18 and the C base 9).
pub const BASE_FRAMES: usize = 12;

/// `_CellIndex`.
#[derive(Clone, Debug, Default)]
pub struct CellIndex {
    pub cells: HashMap<String, HashMap<(i64, i64), CellId>>,
    pub formula_rows: HashMap<String, HashMap<i64, Vec<i64>>>,
    pub sheet_of: HashMap<CellId, String>,
    pub held: HashMap<CellId, XlmValue>,
}

impl CellIndex {
    pub fn build(view: &XlmView) -> CellIndex {
        let mut index = CellIndex::default();
        for macrosheet in view.macrosheets.values() {
            let sheet = pystr::lower(&macrosheet.name);
            for id in &macrosheet.body {
                index.insert(&sheet, *id, &view.cells[*id]);
            }
        }
        index
    }

    pub fn insert(&mut self, sheet: &str, id: CellId, cell: &XlmCell) {
        self.sheet_of.insert(id, sheet.to_string());
        self.cells.entry(sheet.to_string()).or_default().insert((cell.row, cell.col), id);
        if cell.formula.is_some() {
            let rows = self.formula_rows.entry(sheet.to_string()).or_default().entry(cell.col).or_default();
            insort(rows, cell.row);
        }
    }

    pub fn remove(&mut self, sheet: &str, id: CellId, cell: &XlmCell) {
        if let Some(cells) = self.cells.get_mut(sheet) {
            cells.remove(&(cell.row, cell.col));
        }
        self.sheet_of.remove(&id);
        self.held.remove(&id);
    }

    pub fn find(&self, sheet: &str, row: i64, col: i64) -> Option<CellId> {
        self.cells.get(&pystr::lower(sheet))?.get(&(row, col)).copied()
    }

    pub fn hold(&mut self, id: CellId, value: Option<XlmValue>) {
        match value {
            None => {
                self.held.remove(&id);
            }
            Some(v) => {
                self.held.insert(id, v);
            }
        }
    }

    pub fn update_formula_rows(&mut self, sheet: &str, cell: &XlmCell, had: bool, has: bool) {
        if had == has {
            return;
        }
        let rows = self.formula_rows.entry(sheet.to_string()).or_default().entry(cell.col).or_default();
        if has {
            insort(rows, cell.row);
        } else if let Some(k) = rows.iter().position(|r| *r == cell.row) {
            rows.remove(k);
        }
    }

    pub fn fall_through(&self, sheet: &str, col: i64, row: i64) -> Option<i64> {
        let rows = self.formula_rows.get(&pystr::lower(sheet))?.get(&col)?;
        if rows.is_empty() {
            return None;
        }
        let position = rows.partition_point(|r| *r < row);
        let found = *rows.get(position)?;
        if found - row > ROW_FALL_THROUGH_LIMIT {
            return None;
        }
        Some(found)
    }
}

fn insort(rows: &mut Vec<i64>, row: i64) {
    let position = rows.partition_point(|r| *r <= row);
    rows.insert(position, row);
}

/// One change the journal undoes.
#[derive(Clone, Debug)]
enum Undo {
    Write { sheet: String, cell: CellId, old_value: XlmData, old_formula: Option<NodeId>, old_held: Option<XlmValue>, created: bool },
    NameDefine(Vec<XlmNameEntry>),
    Alias { name: String, before: Option<String> },
    FileOpen(String),
    FileWrite(String, usize),
    RegionAlloc,
    MemoryWrite(i128, Vec<u8>),
    FailedMark(XlmReference, bool),
}

/// `callee_name`.
pub fn callee_name(view: &XlmView, call: NodeId) -> String {
    match view.tree.kind(call) {
        Xl::FunctionCall { name, callee: None, .. } => name.trim_matches('"').to_string(),
        Xl::FunctionCall { callee: Some(c), .. } => match view.tree.kind(*c) {
            Xl::DefinedName { name, .. } => name.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// `_step_severity`.
pub fn step_severity(view: &XlmView, node: NodeId) -> XlmSeverity {
    let mut worst = XlmSeverity::Jump;
    let mut pending: Vec<Option<NodeId>> = vec![Some(node)];
    while let Some(item) = pending.pop() {
        let Some(n) = item else { continue };
        match view.tree.kind(n) {
            Xl::FunctionCall { name, callee, arguments } => {
                if callee.is_none() {
                    let own = severity(name.trim_matches('"'));
                    if own.value() > worst.value() {
                        worst = own;
                    }
                }
                pending.extend(arguments.iter().map(|a| Some(*a)));
            }
            Xl::BinaryExpression { left, right, .. } => {
                pending.push(*left);
                pending.push(*right);
            }
            Xl::UnaryExpression { operand, .. } | Xl::ParenExpression { operand } => pending.push(*operand),
            _ => {}
        }
    }
    worst
}

/// `_held`.
pub fn held(value: &XlmValue) -> XlmValue {
    if value.partial {
        return XlmValue::make(
            value.value.clone(),
            Some(value.text.clone()),
            true,
            value.date,
            None,
            value.cells.clone(),
            false,
        );
    }
    if value.value == XlmData::None || is_blank(value) {
        return blank_value(None);
    }
    XlmValue::make(value.value.clone(), None, false, value.date, None, value.cells.clone(), value.error)
}

/// The sink a run hands its steps to; `false` stops the run.
pub type Sink<'s> = dyn FnMut(XlmStep, i64) -> bool + 's;

/// `XlmEngine`.
pub struct XlmEngine<'a> {
    pub view: &'a mut XlmView,
    pub day: i64,
    pub timeout: u64,
    pub max_steps: u64,
    pub start_point: String,
    pub deadline: Option<Instant>,
    pub aliases: HashMap<String, String>,
    pub indent_level: i64,
    pub indent_current_line: bool,
    pub arrival: XlmArrival,
    pub now_count: i64,
    pub char_errors: i64,
    pub random: PyRandom,
    pub iserror_at: Option<XlmCursor>,
    pub iserror_flag: bool,
    pub iserror_repeats: i64,
    pub files: XlmFiles,
    pub memory: XlmMemory,
    pub environment: XlmEnvironment,
    pub active_cell: Option<XlmReference>,
    pub failed_writes: HashSet<XlmReference>,
    pub call_stack: Vec<CallEntry>,
    pub branch_stack: Vec<XlmFrame>,
    pub while_stack: Vec<XlmLoop>,
    journal: Vec<Undo>,
    evaluating: HashSet<CellId>,
    resolving: HashSet<(String, Option<i64>)>,
    buffers: Vec<Vec<XlmStep>>,
    depth: usize,
    steps: u64,
    reads: u64,
    halted: bool,
    /// The interpreter frames the reference would use at this point of the evaluation.
    pub(crate) frames: usize,
    /// The calls from C code back into Python that are open (`''.join(generator)`, ...), which
    /// the reference bounds by its C recursion limit.
    pub(crate) c_frames: usize,
    spellings: HashMap<NodeId, Result<String, Raise>>,
    /// The state of the static engine of the constant folding (`_StaticEngine`), when this is one.
    pub(crate) fold: Option<Box<super::deobfuscation::fold::StaticState>>,
}

impl<'a> XlmEngine<'a> {
    /// `XlmEngine(view, day, timeout, max_steps)`: builds a fresh index over the view.
    pub fn new(view: &'a mut XlmView, day: i64, timeout: u64, max_steps: u64) -> XlmEngine<'a> {
        view.index = Some(CellIndex::build(view));
        XlmEngine::with_view(view, day, timeout, max_steps)
    }

    fn with_view(view: &'a mut XlmView, day: i64, timeout: u64, max_steps: u64) -> XlmEngine<'a> {
        XlmEngine {
            view,
            day,
            timeout,
            max_steps,
            start_point: String::new(),
            deadline: None,
            aliases: HashMap::new(),
            indent_level: 0,
            indent_current_line: false,
            arrival: XlmArrival::Jump,
            now_count: 0,
            char_errors: 0,
            random: PyRandom::new(0),
            iserror_at: None,
            iserror_flag: false,
            iserror_repeats: 0,
            files: XlmFiles::default(),
            memory: XlmMemory::default(),
            environment: XlmEnvironment,
            active_cell: None,
            failed_writes: HashSet::new(),
            call_stack: Vec::new(),
            branch_stack: Vec::new(),
            while_stack: Vec::new(),
            journal: Vec::new(),
            evaluating: HashSet::new(),
            resolving: HashSet::new(),
            buffers: Vec::new(),
            depth: 0,
            steps: 0,
            reads: 0,
            halted: false,
            frames: BASE_FRAMES,
            c_frames: C_BASE_FRAMES,
            spellings: HashMap::new(),
            fold: None,
        }
    }

    pub(crate) fn index(&self) -> &CellIndex {
        self.view.index.as_ref().expect("index")
    }

    pub(crate) fn index_mut(&mut self) -> &mut CellIndex {
        self.view.index.as_mut().expect("index")
    }

    /// `ignore_processing`.
    pub fn ignore_processing(&self) -> bool {
        self.while_stack.iter().any(|l| !l.holds)
    }

    /// `run`: hands every step to the sink until the run ends or the sink answers `false`.
    pub fn run(&mut self, start_point: &str, sink: &mut Sink<'_>) {
        self.start_point = start_point.to_string();
        if self.timeout > 0 {
            self.deadline = Some(Instant::now() + Duration::from_secs(self.timeout));
        }
        let entries = self.view.entry_points(start_point);
        for reference in entries {
            if self.expired() {
                return;
            }
            let Some(anchor) = self.anchor(&reference) else { continue };
            self.steps = 0;
            self.halted = false;
            self.while_stack.clear();
            self.call_stack.clear();
            match self.run_entry(anchor, None, sink) {
                Ok(true) => {}
                _ => return,
            }
        }
    }

    /// `run` collected into a list.
    pub fn run_all(&mut self, start_point: &str) -> Vec<XlmStep> {
        let mut steps = Vec::new();
        self.run(start_point, &mut |s, _| {
            steps.push(s);
            true
        });
        steps
    }

    /// `trial`: a fresh engine over the same view and index for one run of the day guess.
    pub fn trial(&mut self, day: i64) -> XlmEngine<'_> {
        let deadline = self.deadline;
        let max_steps = self.max_steps;
        let (frames, c_frames) = (self.frames, self.c_frames);
        let mut trial = XlmEngine::with_view(&mut *self.view, day, 0, max_steps);
        trial.deadline = deadline;
        // guess_day, the generator of the run and the generator of the entry, inside enumerate()
        trial.frames = frames + 3;
        trial.c_frames = c_frames + 1;
        trial
    }

    /// `synthesize_formula` of a node.
    pub fn spell(&self, node: NodeId) -> R<String> {
        crate::excel::formula::FormulaSynthesizer::new(None)
            .convert_framed(&self.view.tree, node, self.frames + SPELL_OFFSET)
            .map_err(Raise::from)
    }

    /// A call of `n` frames that the reference makes and returns from (`check_deadline`, ...).
    pub(crate) fn c_framed<T>(&mut self, f: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        if self.c_frames + 1 > C_FRAME_LIMIT {
            return Err(Raise::Recursion);
        }
        self.c_frames += 1;
        let result = f(self);
        self.c_frames -= 1;
        result
    }

    /// `parse_formula(text)` called from a function `extra` frames below the current one: the
    /// parser of the reference fails (into the unparsed carrier) where it runs out of frames.
    pub(crate) fn parse(&mut self, text: &str, extra: usize) -> NodeId {
        let used = self.frames + extra + 1;
        if used + 64 + 16 * text.chars().count() < FRAME_LIMIT {
            return self.view.parse(text);
        }
        crate::excel::formula::parse_formula_framed(&mut self.view.tree, text, None, used)
    }

    pub(crate) fn probe(&self, n: usize) -> R<()> {
        if self.frames + n > FRAME_LIMIT {
            return Err(Raise::Recursion);
        }
        Ok(())
    }

    /// The spelling of a node that the run never edits, computed once.
    fn spell_cached(&mut self, node: NodeId) -> R<String> {
        if let Some(s) = self.spellings.get(&node) {
            return s.clone();
        }
        let s = self.spell(node);
        self.spellings.insert(node, s.clone());
        s
    }

    pub(crate) fn kind(&self, node: NodeId) -> &Xl {
        self.view.tree.kind(node)
    }

    /// The arguments of a call node.
    pub fn args(&self, call: NodeId) -> Vec<NodeId> {
        match self.view.tree.kind(call) {
            Xl::FunctionCall { arguments, .. } => arguments.clone(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn add_node(&mut self, node: Xl) -> NodeId {
        self.view.tree.add(node)
    }

    /// `read_reference`.
    pub fn read_reference(&mut self, reference: &XlmReference, cursor: &XlmCursor) -> R<XlmValue> {
        self.framed(1, |e| {
            e.probe(PROBE_READ)?;
            if e.fold.is_some() {
                return e.static_read_reference(reference, cursor);
            }
            e.read_reference_base(reference, cursor)
        })
    }

    /// `XlmEngine.read_reference` itself, which the static engine calls as `super()`.
    pub(crate) fn read_reference_base(&mut self, reference: &XlmReference, cursor: &XlmCursor) -> R<XlmValue> {
        let sheet = match &reference.sheet {
            Some(s) if !s.is_empty() => s.clone(),
            _ => cursor.sheet.clone(),
        };
        let reference = XlmReference::new(Some(sheet.clone()), reference.row, reference.col);
        let Some(cell) = self.find_cell(&sheet, reference.row, reference.col) else {
            if self.failed_writes.contains(&reference) {
                let address = format!("{}{}", crate::excel::common::column_letters(reference.col), reference.row);
                return Ok(XlmValue::partial_of(XlmData::Str(address)));
            }
            return Ok(blank_value(Some(reference)));
        };
        if let Some(h) = self.index().held.get(&cell) {
            return Ok(h.replace_reference(Some(reference)));
        }
        if self.evaluating.is_empty() {
            self.reads = 0;
        }
        let formula = self.view.cells[cell].formula;
        if let Some(formula) = formula {
            if !self.evaluating.contains(&cell) && self.reads < READ_BUDGET {
                self.check_deadline()?;
                self.reads += 1;
                self.evaluating.insert(cell);
                let (row, col) = (self.view.cells[cell].row, self.view.cells[cell].col);
                let result = self.evaluate(formula, &XlmCursor::new(sheet.clone(), row, col));
                self.evaluating.remove(&cell);
                return match result {
                    Ok(mut value) => {
                        value.reference = Some(reference);
                        Ok(value)
                    }
                    Err(Raise::Recursion) => Ok(self.stored(cell, reference)),
                    Err(e) => Err(e),
                };
            }
        }
        Ok(self.stored(cell, reference))
    }

    /// `resolve_name`.
    pub fn resolve_name(&mut self, name: &str, sheet: Option<&str>, cursor: &XlmCursor) -> R<XlmValue> {
        if self.fold.is_some() {
            return Err(Raise::Unknown);
        }
        self.framed(1, |e| e.resolve_name_inner(name, sheet, cursor))
    }

    fn resolve_name_inner(&mut self, name: &str, sheet: Option<&str>, cursor: &XlmCursor) -> R<XlmValue> {
        let entry = self.resolve_entry(name, sheet, cursor);
        let Some(entry) = entry else {
            return Ok(XlmValue::texted(XlmData::Str(name.to_string()), name));
        };
        let Some(formula) = entry.formula else {
            return Ok(XlmValue::texted(XlmData::Str(name.to_string()), name));
        };
        let key = (pystr::lower(&entry.name), entry.sheet);
        if self.resolving.contains(&key) {
            return Ok(XlmValue::new(XlmData::Str(self.spell(formula)?)));
        }
        self.resolving.insert(key.clone());
        let result = self.evaluate(formula, cursor);
        self.resolving.remove(&key);
        match result {
            Err(Raise::Recursion) => Ok(XlmValue::new(XlmData::Str(self.spell(formula)?))),
            other => other,
        }
    }

    /// `call`.
    pub fn call(&mut self, call: NodeId, cursor: &XlmCursor, nested: bool) -> R<XlmOutcome> {
        self.framed(1, |e| {
            e.probe(PROBE_CALL)?;
            if e.fold.is_some() {
                return e.static_call(call, cursor, nested);
            }
            e.call_inner(call, cursor, nested)
        })
    }

    fn call_inner(&mut self, call: NodeId, cursor: &XlmCursor, nested: bool) -> R<XlmOutcome> {
        self.check_deadline()?;
        let name = callee_name(self.view, call);
        if self.ignore_processing() && !LOOP_COMMANDS.contains(&name.as_str()) {
            return Ok(XlmOutcome::with_status(
                XlmValue::partial_texted(XlmData::int(0), ""),
                XlmStatus::Ignored,
            ));
        }
        let callee = match self.kind(call) {
            Xl::FunctionCall { callee, .. } => *callee,
            _ => None,
        };
        if let Some(c) = callee {
            if matches!(self.kind(c), Xl::FunctionCall { .. }) {
                let mut inner = self.call(c, cursor, nested)?;
                let spelled = self.spell(call)?;
                if inner.value.partial {
                    return Ok(XlmOutcome::of(XlmValue::partial_of(XlmData::Str(spelled))));
                }
                inner.value.text = spelled;
                return Ok(inner);
            }
        }
        if let Some(target) = self.aliases.get(&name).cloned() {
            return self.dispatch(&target, call, cursor, nested);
        }
        if let Some(c) = callee {
            if is_reference(&self.view.tree, c) {
                let reference = resolve_reference(&self.view.tree, c, cursor).unwrap();
                return self.call_cell(reference, cursor, call, nested);
            }
            if let Xl::DefinedName { name: n, sheet } = self.kind(c).clone() {
                if let Some(reference) = self.name_reference(&n, sheet.as_deref(), cursor) {
                    return self.call_cell(reference, cursor, call, nested);
                }
                return self.dispatch(&name, call, cursor, nested);
            }
        }
        let entry = self.resolve_entry(&name, None, cursor);
        let reference = self.reference_of(entry.and_then(|e| e.formula), cursor);
        if let Some(reference) = reference {
            return self.call_cell(reference, cursor, call, nested);
        }
        self.dispatch(&name, call, cursor, nested)
    }

    /// Runs `f` with `n` more frames counted.
    pub(crate) fn framed<T>(&mut self, n: usize, f: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        if self.frames + n > FRAME_LIMIT {
            return Err(Raise::Recursion);
        }
        self.frames += n;
        let result = f(self);
        self.frames -= n;
        result
    }

    /// `dispatch`.
    pub fn dispatch(&mut self, name: &str, call: NodeId, cursor: &XlmCursor, nested: bool) -> R<XlmOutcome> {
        let mut handler = if nested { handlers::expression_handler(name) } else { None };
        if handler.is_none() {
            handler = handlers::handler(name);
        }
        match handler {
            Some(h) => self.framed(2, |e| h(e, call, cursor)),
            None => self.framed(2, |e| e.unknown_command(name, call, cursor)),
        }
    }

    /// `return_value`.
    pub fn return_value(&mut self, value: XlmValue) -> (Option<XlmCursor>, bool) {
        let Some(caller) = self.call_stack.pop() else {
            return (None, false);
        };
        match caller {
            CallEntry::Slot(slot) => {
                *slot.borrow_mut() = Some(value);
                (None, true)
            }
            CallEntry::Cursor(caller) => {
                if let Some(cell) = self.find_cell(&caller.sheet, caller.row, caller.col) {
                    self.write_value(cell, &value);
                }
                (self.next_formula_cell(&caller), false)
            }
        }
    }

    /// `anchor`.
    pub fn anchor(&self, reference: &XlmReference) -> Option<XlmCursor> {
        let sheet = reference.sheet.as_ref()?;
        if !self.view.is_macrosheet(sheet) {
            return None;
        }
        let row = self.index().fall_through(sheet, reference.col, reference.row)?;
        Some(XlmCursor::new(sheet.clone(), row, reference.col))
    }

    /// `next_formula_cell`.
    pub fn next_formula_cell(&self, cursor: &XlmCursor) -> Option<XlmCursor> {
        let row = self.index().fall_through(&cursor.sheet, cursor.col, cursor.row + 1)?;
        Some(XlmCursor::new(cursor.sheet.clone(), row, cursor.col))
    }

    /// `column_blocks`.
    pub fn column_blocks(&self, cursor: &XlmCursor) -> HashMap<i64, Rc<XlmBlock>> {
        let sheet = pystr::lower(&cursor.sheet);
        let mut markers = Vec::new();
        let index = self.index();
        if let Some(rows) = index.formula_rows.get(&sheet).and_then(|m| m.get(&cursor.col)) {
            for row in rows {
                let Some(cell) = index.find(&sheet, *row, cursor.col) else { continue };
                let Some(formula) = self.view.cells[cell].formula else { continue };
                if let Some(marker) = marker_of(&self.view.tree, formula) {
                    markers.push((*row, marker));
                }
            }
        }
        pair_blocks(&markers)
    }

    /// `argument_reference`.
    pub fn argument_reference(&mut self, call: NodeId, index: usize, cursor: &XlmCursor) -> R<Option<XlmReference>> {
        self.framed(1, |e| e.argument_reference_inner(call, index, cursor))
    }

    fn argument_reference_inner(&mut self, call: NodeId, index: usize, cursor: &XlmCursor) -> R<Option<XlmReference>> {
        let args = self.args(call);
        match args.get(index) {
            None => Ok(None),
            Some(node) => self.node_reference(*node, cursor),
        }
    }

    /// `node_reference`.
    pub fn node_reference(&mut self, node: NodeId, cursor: &XlmCursor) -> R<Option<XlmReference>> {
        if self.fold.is_some() && matches!(self.kind(node), Xl::DefinedName { .. }) {
            return Err(Raise::Unknown);
        }
        self.framed(1, |e| e.node_reference_inner(node, cursor))
    }

    fn node_reference_inner(&mut self, node: NodeId, cursor: &XlmCursor) -> R<Option<XlmReference>> {
        if is_reference(&self.view.tree, node) {
            let r = resolve_reference(&self.view.tree, node, cursor);
            return Ok(self.local(r, cursor));
        }
        match self.kind(node).clone() {
            Xl::DefinedName { name, sheet } => {
                if let Some(reference) = self.name_reference(&name, sheet.as_deref(), cursor) {
                    return Ok(self.local(Some(reference), cursor));
                }
            }
            Xl::String { value } => return Ok(self.spelled_reference(&value, cursor)),
            _ => {}
        }
        let value = self.evaluate(node, cursor)?;
        if let Some(r) = value.reference {
            return Ok(self.local(Some(r), cursor));
        }
        match &value.value {
            XlmData::Str(s) if !value.partial => Ok(self.spelled_reference(s, cursor)),
            _ => Ok(None),
        }
    }

    /// `range_corners`.
    pub fn range_corners(&mut self, node: NodeId, cursor: &XlmCursor) -> R<Option<(XlmReference, XlmReference)>> {
        self.framed(1, |e| e.range_corners_inner(node, cursor))
    }

    fn range_corners_inner(&mut self, node: NodeId, cursor: &XlmCursor) -> R<Option<(XlmReference, XlmReference)>> {
        let Xl::BinaryExpression { left, operator: XlBinaryOperator::Range, right } = self.kind(node).clone() else {
            return Ok(None);
        };
        let mut corners = Vec::new();
        for side in [left, right] {
            let reference = match side {
                Some(s) => self.node_reference(s, cursor)?,
                None => None,
            };
            match reference {
                None => return Ok(None),
                Some(r) => corners.push(r),
            }
        }
        let second = corners.pop().unwrap();
        let first = corners.pop().unwrap();
        Ok(Some((first, second)))
    }

    /// `range_cells`.
    pub fn range_cells(&self, corners: &(XlmReference, XlmReference)) -> Vec<XlmReference> {
        let (first, last) = corners;
        let Some(sheet) = &first.sheet else {
            return Vec::new();
        };
        let key = pystr::lower(sheet);
        let row_min = first.row.min(last.row);
        let row_max = first.row.max(last.row);
        let col_min = first.col.min(last.col);
        let col_max = first.col.max(last.col);
        let mut coordinates: HashSet<(i64, i64)> = HashSet::new();
        if let Some(held) = self.index().cells.get(&key) {
            coordinates.extend(held.keys().copied());
        }
        if let Some(w) = self.view.worksheet(sheet) {
            coordinates.extend(w.keys().copied());
        }
        for r in &self.failed_writes {
            if pystr::lower(r.sheet.as_deref().unwrap_or("")) == key {
                coordinates.insert((r.row, r.col));
            }
        }
        let mut inside: Vec<(i64, i64)> = coordinates
            .into_iter()
            .filter(|(r, c)| row_min <= *r && *r <= row_max && col_min <= *c && *c <= col_max)
            .collect();
        inside.sort();
        inside.into_iter().map(|(r, c)| XlmReference::new(Some(sheet.clone()), r, c)).collect()
    }

    /// `snapshot`.
    pub fn snapshot(&self) -> XlmSnapshot {
        XlmSnapshot {
            journal: self.journal.len(),
            call_stack: self.call_stack.clone(),
            loops: self.while_stack.clone(),
            active_cell: self.active_cell.clone(),
            random_state: self.random.clone(),
        }
    }

    /// `state_digest`: the digest of the whole state a run can observe.
    pub fn state_digest(&mut self) -> R<Vec<u8>> {
        let mut parts: Vec<String> = Vec::new();
        let mut sheets: Vec<String> = self.index().cells.keys().cloned().collect();
        sheets.sort_by(|a, b| pystr::compare(a, b));
        for sheet in sheets {
            let mut coords: Vec<((i64, i64), CellId)> =
                self.index().cells[&sheet].iter().map(|(k, v)| (*k, *v)).collect();
            coords.sort();
            for ((row, col), cell) in coords {
                let value = match self.index().held.get(&cell) {
                    Some(h) => format!("h{}", h.text),
                    None => format!("r{}", self.view.cells[cell].value.py_repr()),
                };
                let spelling = match self.view.cells[cell].formula {
                    Some(f) => self.spell_cached(f)?,
                    None => String::new(),
                };
                parts.push(format!("{}!{}!{}={}|{}", sheet, row, col, value, spelling));
            }
        }
        for entry in self.view.names.entries() {
            let spelling = match entry.formula {
                Some(f) => self.spell_cached(f)?,
                None => String::new(),
            };
            parts.push(format!("name:{}@{:?}={}", pystr::lower(&entry.name), entry.sheet, spelling));
        }
        let mut aliases: Vec<(&String, &String)> = self.aliases.iter().collect();
        aliases.sort_by(|a, b| pystr::compare(a.0, b.0));
        for (name, target) in aliases {
            parts.push(format!("alias:{}={}", name, target));
        }
        let mut failed: Vec<&XlmReference> = self.failed_writes.iter().collect();
        failed.sort();
        for r in failed {
            parts.push(format!("failed:{}", r.a1()));
        }
        for (name, content) in self.files.snapshot() {
            parts.push(format!("file:{}={}", name, content));
        }
        for region in self.memory.regions_sorted() {
            let hex: String = region.significant().iter().map(|b| format!("{:02x}", b)).collect();
            parts.push(format!("memory:{}={}:{}", region.base, region.size, hex));
        }
        parts.push(format!("active:{:?}", self.active_cell));
        parts.push(format!("chance:{}", self.random.state_key()));
        Ok(crate::digest::sha256(parts.join("\n").as_bytes()))
    }

    /// `rollback`.
    pub fn rollback(&mut self, snapshot: &XlmSnapshot) {
        while self.journal.len() > snapshot.journal {
            let undo = self.journal.pop().unwrap();
            self.undo(undo);
        }
        self.call_stack = snapshot.call_stack.clone();
        self.while_stack = snapshot.loops.clone();
        self.active_cell = snapshot.active_cell.clone();
        self.random = snapshot.random_state.clone();
    }

    fn undo(&mut self, undo: Undo) {
        match undo {
            Undo::Write { sheet, cell, old_value, old_formula, old_held, created } => {
                let had = self.view.cells[cell].formula.is_some();
                let c = self.view.cells[cell].clone();
                self.index_mut().update_formula_rows(&sheet, &c, had, old_formula.is_some());
                self.view.cells[cell].value = old_value;
                self.view.cells[cell].formula = old_formula;
                self.index_mut().hold(cell, old_held);
                if created {
                    let c = self.view.cells[cell].clone();
                    self.index_mut().remove(&sheet, cell, &c);
                    if let Some(m) = self.view.macrosheet_mut(&sheet) {
                        if let Some(k) = m.body.iter().position(|x| *x == cell) {
                            m.body.remove(k);
                        }
                    }
                }
            }
            Undo::NameDefine(before) => self.view.names.restore(before),
            Undo::Alias { name, before } => match before {
                None => {
                    self.aliases.remove(&name);
                }
                Some(b) => {
                    self.aliases.insert(name, b);
                }
            },
            Undo::FileOpen(name) => self.files.close(&name),
            Undo::FileWrite(name, length) => self.files.truncate(&name, length),
            Undo::RegionAlloc => self.memory.release(),
            Undo::MemoryWrite(base, before) => self.memory.restore(base, &before),
            Undo::FailedMark(r, added) => {
                if added {
                    self.failed_writes.remove(&r);
                } else {
                    self.failed_writes.insert(r);
                }
            }
        }
    }

    /// `write_value`.
    pub fn write_value(&mut self, cell: CellId, value: &XlmValue) {
        let sheet = self.index().sheet_of.get(&cell).cloned().unwrap_or_default();
        let old_held = self.index().held.get(&cell).cloned();
        self.journal.push(Undo::Write {
            sheet,
            cell,
            old_value: self.view.cells[cell].value.clone(),
            old_formula: self.view.cells[cell].formula,
            old_held,
            created: false,
        });
        let h = held(value);
        self.view.cells[cell].value = h.value.clone();
        self.index_mut().hold(cell, Some(h));
    }

    /// `write_cell`.
    pub fn write_cell(&mut self, reference: &XlmReference, value: &XlmValue, cursor: &XlmCursor, value_only: bool) {
        let sheet = reference.sheet.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| cursor.sheet.clone());
        let Some(macrosheet) = self.view.macrosheet(&sheet) else {
            return;
        };
        let key = pystr::lower(&macrosheet.name);
        let found = self.index().find(&key, reference.row, reference.col);
        let created = found.is_none();
        let cell = match found {
            Some(c) => c,
            None => {
                let c = XlmCell::new(reference.row, reference.col);
                let id = self.view.cells.len();
                self.view.cells.push(c.clone());
                self.index_mut().insert(&key, id, &c);
                self.view.macrosheet_mut(&sheet).unwrap().body.push(id);
                id
            }
        };
        let old_held = self.index().held.get(&cell).cloned();
        self.journal.push(Undo::Write {
            sheet: key.clone(),
            cell,
            old_value: self.view.cells[cell].value.clone(),
            old_formula: self.view.cells[cell].formula,
            old_held,
            created,
        });
        let mut h = Some(held(value));
        let mut formula = self.view.cells[cell].formula;
        if !value_only {
            formula = None;
            if let XlmData::Str(s) = &value.value {
                if s.starts_with('=') {
                    let s = s.clone();
                    formula = Some(self.parse(&s, 1));
                    h = None;
                }
            }
        }
        let had = self.view.cells[cell].formula.is_some();
        let c = self.view.cells[cell].clone();
        self.index_mut().update_formula_rows(&key, &c, had, formula.is_some());
        self.view.cells[cell].value = match &h {
            None => value.value.clone(),
            Some(h) => h.value.clone(),
        };
        self.view.cells[cell].formula = formula;
        self.index_mut().hold(cell, h);
    }

    /// `define_name`.
    pub fn define_name(&mut self, entry: XlmNameEntry) {
        self.journal.push(Undo::NameDefine(self.view.names.entries()));
        self.view.names.define(entry);
    }

    /// `assign_name`.
    pub fn assign_name(&mut self, name: &str, formula: Option<NodeId>, cursor: &XlmCursor) {
        let index = self.view.sheet_index(&cursor.sheet);
        let entry = self.view.names.resolve(name, index);
        let sheet = entry.and_then(|e| e.sheet);
        self.define_name(XlmNameEntry { name: name.to_string(), sheet, formula });
    }

    /// `register_alias`.
    pub fn register_alias(&mut self, name: &str, target: &str) {
        self.journal.push(Undo::Alias { name: name.to_string(), before: self.aliases.get(name).cloned() });
        self.aliases.insert(name.to_string(), target.to_string());
    }

    /// `open_file`.
    pub fn open_file(&mut self, name: &str, access: &str) {
        if self.files.opened(name) {
            return;
        }
        self.journal.push(Undo::FileOpen(name.to_string()));
        self.files.open(name, access);
    }

    /// `write_file`.
    pub fn write_file(&mut self, name: &str, text: &str) -> bool {
        let Some(length) = self.files.size(name) else {
            return false;
        };
        self.journal.push(Undo::FileWrite(name.to_string(), length));
        self.files.write(name, text);
        true
    }

    /// `allocate_memory`.
    pub fn allocate_memory(&mut self, base: i128, size: i128) -> R<i128> {
        self.journal.push(Undo::RegionAlloc);
        self.memory.allocate(base, size)
    }

    /// `write_memory`.
    pub fn write_memory(&mut self, base: i128, data: &[u8], size: i128) -> bool {
        let Some(before) = self.memory.peek(base, size) else {
            return false;
        };
        self.memory.write(base, data, size);
        self.journal.push(Undo::MemoryWrite(base, before));
        true
    }

    /// `mark_failed`.
    pub fn mark_failed(&mut self, reference: XlmReference) {
        if self.failed_writes.contains(&reference) {
            return;
        }
        self.journal.push(Undo::FailedMark(reference.clone(), true));
        self.failed_writes.insert(reference);
    }

    /// `unmark_failed`.
    pub fn unmark_failed(&mut self, reference: &XlmReference) {
        if !self.failed_writes.contains(reference) {
            return;
        }
        self.journal.push(Undo::FailedMark(reference.clone(), false));
        self.failed_writes.remove(reference);
    }

    fn emit(&mut self, sink: &mut Sink<'_>, step: XlmStep) -> bool {
        let c = self.char_errors;
        sink(step, c)
    }

    fn flush_buffer(&mut self, sink: &mut Sink<'_>) -> bool {
        let steps = match self.buffers.last_mut() {
            Some(b) => std::mem::take(b),
            None => Vec::new(),
        };
        let mut iter = steps.into_iter();
        while let Some(step) = iter.next() {
            if !sink(step, self.char_errors) {
                // the steps the consumer never took stay in the buffer
                if let Some(b) = self.buffers.last_mut() {
                    let rest: Vec<XlmStep> = iter.collect();
                    let mut restored = rest;
                    restored.append(b);
                    *b = restored;
                }
                return false;
            }
        }
        true
    }

    /// `_run_entry`: `Ok(false)` when the sink stopped the run; an error only for the
    /// exhaustion a subroutine passes on to the run that called it.
    fn run_entry(&mut self, anchor: XlmCursor, caller: Option<XlmReturnSlot>, sink: &mut Sink<'_>) -> R<bool> {
        let branches = std::mem::take(&mut self.branch_stack);
        let indent = if caller.is_none() { 0 } else { self.indent_level };
        self.branch_stack = vec![XlmFrame { cursor: anchor.clone(), branch: None, snapshot: None, indent, desc: "" }];
        self.buffers.push(Vec::new());
        let mut cursor: Option<XlmCursor> = Some(anchor.clone());
        let result = self.run_entry_body(&mut cursor, caller.as_ref(), sink);
        let outcome = match result {
            Ok(go) => Ok(go),
            Err(Raise::Exhausted(message)) => {
                if caller.is_some() {
                    if self.flush_buffer(sink) {
                        Err(Raise::Exhausted(message))
                    } else {
                        Ok(false)
                    }
                } else {
                    let at = cursor.clone().unwrap_or(anchor.clone());
                    let step = self.error_step(&at, message);
                    if self.emit(sink, step) {
                        Ok(self.flush_buffer(sink))
                    } else {
                        Ok(false)
                    }
                }
            }
            Err(error) => {
                let at = cursor.clone().unwrap_or(anchor.clone());
                let step = self.error_step(&at, error.step_text());
                if self.emit(sink, step) {
                    Ok(self.flush_buffer(sink))
                } else {
                    Ok(false)
                }
            }
        };
        self.buffers.pop();
        self.branch_stack = branches;
        outcome
    }

    fn run_entry_body(
        &mut self,
        cursor_out: &mut Option<XlmCursor>,
        caller: Option<&XlmReturnSlot>,
        sink: &mut Sink<'_>,
    ) -> R<bool> {
        let mut observed: Vec<(String, i64, i64)> = Vec::new();
        let mut anchors: HashMap<Vec<(String, i64, i64)>, Vec<u8>> = HashMap::new();
        let mut digest_step: u64 = 0;
        while let Some(frame) = self.branch_stack.pop() {
            if let Some(snapshot) = &frame.snapshot {
                self.rollback(snapshot);
                anchors.clear();
            }
            *cursor_out = Some(frame.cursor.clone());
            let mut node = frame.branch;
            self.indent_level = frame.indent;
            self.arrival = if frame.replays() { XlmArrival::Replay } else { XlmArrival::Resume };
            let mut stack_record = true;
            while let Some(cursor) = cursor_out.clone() {
                self.steps += 1;
                if self.steps > self.max_steps {
                    return Err(Raise::Exhausted(format!("step budget of {} exhausted", self.max_steps)));
                }
                let Some(cell) = self.find_cell(&cursor.sheet, cursor.row, cursor.col) else { break };
                let current = match node {
                    Some(n) => n,
                    None => match self.view.cells[cell].formula {
                        Some(f) => f,
                        None => break,
                    },
                };
                let mut previous_indent = if stack_record {
                    if self.indent_level > 0 {
                        self.indent_level - 1
                    } else {
                        0
                    }
                } else {
                    self.indent_level
                };
                if caller.is_none() {
                    self.reads = 0;
                }
                self.evaluating.insert(cell);
                let saved = self.frames;
                let outcome = self.execute(current, &cursor);
                self.frames = saved;
                self.evaluating.remove(&cell);
                let outcome = outcome?;
                let status = match outcome.status {
                    Some(s) => s,
                    None => {
                        if outcome.value.partial {
                            XlmStatus::PartialEvaluation
                        } else {
                            XlmStatus::FullEvaluation
                        }
                    }
                };
                let mut text = outcome.value.text.clone();
                if self.while_stack.is_empty() && text != "NEXT" {
                    observed.push((pystr::lower(&cursor.sheet), cursor.row, cursor.col));
                    if observed.len() >= WINDOW_WARMUP {
                        let window: Vec<(String, i64, i64)> = observed[observed.len() - 10..].to_vec();
                        if let Some(anchored) = anchors.get(&window) {
                            if self.steps - digest_step >= DIGEST_STEPS {
                                digest_step = self.steps;
                                let anchored = anchored.clone();
                                if self.state_digest()? == anchored {
                                    break;
                                }
                            }
                        } else {
                            let digest = self.state_digest()?;
                            anchors.insert(window, digest);
                            digest_step = self.steps;
                        }
                    }
                }
                if status != XlmStatus::Ignored {
                    self.write_value(cell, &outcome.value);
                }
                if stack_record {
                    text = pystr::strip(&format!("{} {}", frame.desc, text)).to_string();
                }
                if self.indent_current_line {
                    previous_indent = self.indent_level;
                    self.indent_current_line = false;
                }
                let is_call = matches!(self.kind(current), Xl::FunctionCall { .. });
                if status != XlmStatus::Ignored
                    && (outcome.value.partial || is_call || (stack_record && !frame.desc.is_empty()))
                {
                    let step = XlmStep {
                        sheet: cursor.sheet.clone(),
                        row: cursor.row,
                        col: cursor.col,
                        status,
                        text,
                        indent: previous_indent,
                        severity: step_severity(self.view, current),
                    };
                    if !self.emit(sink, step) {
                        return Ok(false);
                    }
                }
                if !self.flush_buffer(sink) {
                    return Ok(false);
                }
                if let Some(slot) = caller {
                    if outcome.halts {
                        self.halted = true;
                    }
                    if slot.borrow().is_some() || self.halted {
                        return Ok(true);
                    }
                } else if self.halted {
                    self.halted = false;
                    break;
                }
                self.check_deadline()?;
                if let Some(jump) = outcome.jump {
                    *cursor_out = Some(jump);
                    self.arrival = outcome.arrival.unwrap_or(XlmArrival::Jump);
                } else if matches!(
                    status,
                    XlmStatus::FullEvaluation | XlmStatus::PartialEvaluation | XlmStatus::NotImplemented | XlmStatus::Ignored
                ) {
                    *cursor_out = self.next_formula_cell(&cursor);
                    self.arrival = XlmArrival::Fall;
                } else {
                    break;
                }
                node = None;
                stack_record = false;
            }
        }
        Ok(true)
    }

    /// `_subroutine`.
    pub fn subroutine(&mut self, reference: &XlmReference, spelled: String) -> R<XlmValue> {
        let anchor = self.anchor(reference);
        let Some(anchor) = anchor.filter(|_| self.depth < SUBROUTINE_DEPTH_LIMIT) else {
            return Ok(XlmValue::partial_of(XlmData::Str(spelled)));
        };
        let caller: XlmReturnSlot = Rc::new(RefCell::new(None));
        let indent = self.indent_level;
        let calls = self.call_stack.len();
        let loops = self.while_stack.len();
        let mut steps: Vec<XlmStep> = Vec::new();
        self.call_stack.push(CallEntry::Slot(caller.clone()));
        self.depth += 1;
        let result = if self.frames + 2 > FRAME_LIMIT {
            Err(Raise::Recursion)
        } else {
            self.frames += 2;
            // steps.extend(generator): the run happens inside a C call
            let r = self.c_framed(|e| {
                e.run_entry(anchor, Some(caller.clone()), &mut |s, _| {
                    steps.push(s);
                    true
                })
            });
            self.frames -= 2;
            r
        };
        self.depth -= 1;
        self.indent_level = indent;
        self.call_stack.truncate(calls);
        self.while_stack.truncate(loops);
        if let Some(buffer) = self.buffers.last_mut() {
            buffer.extend(steps.into_iter().map(|mut s| {
                s.indent += 1;
                s
            }));
        }
        result?;
        let value = caller.borrow().clone();
        match value {
            None => Ok(XlmValue::partial_of(XlmData::Str(spelled))),
            Some(v) => Ok(held(&v)),
        }
    }

    fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() > d)
    }

    /// `check_deadline`.
    pub fn check_deadline(&self) -> R<()> {
        if self.expired() {
            return Err(Raise::Exhausted("the run exceeded its timeout".into()));
        }
        Ok(())
    }

    /// `_execute`.
    fn execute(&mut self, node: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
        self.framed(1, |e| e.execute_inner(node, cursor))
    }

    fn execute_inner(&mut self, node: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
        if matches!(self.kind(node), Xl::FunctionCall { .. }) {
            return self.call(node, cursor, false);
        }
        let skipping = self.ignore_processing();
        let value = self.evaluate(node, cursor)?;
        if skipping {
            return Ok(XlmOutcome::with_status(value, XlmStatus::Ignored));
        }
        Ok(XlmOutcome::of(value))
    }

    fn stored(&self, cell: CellId, reference: XlmReference) -> XlmValue {
        let c = &self.view.cells[cell];
        if c.value == XlmData::None {
            return blank_value(Some(reference));
        }
        XlmValue::make(c.value.clone(), None, false, c.kind == CellKind::Date, Some(reference), None, false)
    }

    fn error_step(&self, cursor: &XlmCursor, message: String) -> XlmStep {
        XlmStep {
            sheet: cursor.sheet.clone(),
            row: cursor.row,
            col: cursor.col,
            status: XlmStatus::Error,
            text: message,
            indent: self.indent_level,
            severity: XlmSeverity::Jump,
        }
    }

    /// `_unknown_command`.
    fn unknown_command(&mut self, name: &str, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
        let mut texts = Vec::new();
        for argument in self.args(call) {
            texts.push(self.evaluate(argument, cursor)?.text);
        }
        let text = format!("={}({})", name, texts.join(","));
        Ok(XlmOutcome::of(XlmValue::partial_of(XlmData::Str(text))))
    }

    /// `_call_cell`.
    fn call_cell(&mut self, reference: XlmReference, cursor: &XlmCursor, call: NodeId, nested: bool) -> R<XlmOutcome> {
        let spelled = self.spell(call)?;
        let reference = match &reference.sheet {
            None => XlmReference::new(Some(cursor.sheet.clone()), reference.row, reference.col),
            Some(_) => reference,
        };
        if !self.view.is_macrosheet(reference.sheet.as_deref().unwrap()) {
            return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::int(0), spelled), XlmStatus::Error));
        }
        if nested {
            let value = self.framed(1, |e| e.subroutine(&reference, spelled))?;
            return Ok(XlmOutcome::of(value));
        }
        self.call_stack.push(CallEntry::Cursor(cursor.clone()));
        Ok(XlmOutcome {
            value: XlmValue::texted(XlmData::int(0), spelled),
            jump: self.anchor(&reference),
            arrival: Some(XlmArrival::Resume),
            ..XlmOutcome::default()
        })
    }

    pub(crate) fn resolve_entry(&self, name: &str, sheet: Option<&str>, cursor: &XlmCursor) -> Option<XlmNameEntry> {
        let index = match sheet {
            Some(s) => self.view.sheet_index(s),
            None => self.view.sheet_index(&cursor.sheet),
        };
        self.view.names.resolve(name, index)
    }

    pub(crate) fn name_reference(&self, name: &str, sheet: Option<&str>, cursor: &XlmCursor) -> Option<XlmReference> {
        let entry = self.resolve_entry(name, sheet, cursor)?;
        self.reference_of(entry.formula, cursor)
    }

    pub(crate) fn reference_of(&self, formula: Option<NodeId>, cursor: &XlmCursor) -> Option<XlmReference> {
        let f = formula?;
        if is_reference(&self.view.tree, f) {
            return resolve_reference(&self.view.tree, f, cursor);
        }
        None
    }

    pub(crate) fn spelled_reference(&mut self, text: &str, cursor: &XlmCursor) -> Option<XlmReference> {
        let parsed = self.parse(text, 1);
        let r = self.reference_of(Some(parsed), cursor);
        self.local(r, cursor)
    }

    pub(crate) fn local(&self, reference: Option<XlmReference>, cursor: &XlmCursor) -> Option<XlmReference> {
        let r = reference?;
        if r.sheet.is_some() {
            return Some(r);
        }
        Some(XlmReference::new(Some(cursor.sheet.clone()), r.row, r.col))
    }

    /// `_find_cell`.
    pub fn find_cell(&self, sheet: &str, row: i64, col: i64) -> Option<CellId> {
        if let Some(c) = self.index().find(sheet, row, col) {
            return Some(c);
        }
        self.view.worksheet(sheet).and_then(|w| w.get(&(row, col)).copied())
    }
}
