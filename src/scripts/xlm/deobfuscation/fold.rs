//! Port of `deobfuscation/fold.py`: the constant folding of the macrosheet model. The static
//! engine of the reference is a subclass of the engine; here it is the engine with a
//! [`StaticState`], which `read_reference`, `resolve_name`, `node_reference` and `call` consult.

use std::collections::{HashMap, HashSet};

use num_bigint::BigInt;
use num_traits::{FromPrimitive, Zero};

use crate::excel::formula::{Xl, XlBinaryOperator, XlRow};
use crate::scripts::base::pynum::Num;
use crate::scripts::base::pystr;
use crate::scripts::base::{NodeId, Tree};

use super::super::commands::{cell_writer, XlmCellWrite, PURE_COMMANDS};
use super::super::engine::{callee_name, XlmEngine};
use super::super::model::CellId;
use super::super::pyops::{self, Raise, R};
use super::super::references::{is_reference, resolve_reference, XlmCursor};
use super::super::trace::XlmStatus;
use super::super::values::{XlmData, XlmOutcome, XlmReference, XlmValue};
use super::super::view::XlmView;
use super::program::program_nodes;

type Key = (String, i64, i64);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Area {
    sheet: String,
    top: i64,
    left: i64,
    bottom: i64,
    right: i64,
}

/// `_Reach`.
#[derive(Clone, Debug, Default)]
pub struct Reach {
    cells: HashSet<Key>,
    areas: HashSet<Area>,
    anywhere: bool,
}

impl Reach {
    fn add(&mut self, sheet: &str, first: &XlmReference, last: &XlmReference) {
        let sheet = pystr::lower(sheet);
        let (top, bottom) = (first.row.min(last.row), first.row.max(last.row));
        let (left, right) = (first.col.min(last.col), first.col.max(last.col));
        if top == bottom && left == right {
            self.cells.insert((sheet, top, left));
        } else {
            self.areas.insert(Area { sheet, top, left, bottom, right });
        }
    }

    fn covers(&self, sheet: &str, row: i64, col: i64) -> bool {
        if self.anywhere || self.cells.contains(&(sheet.to_string(), row, col)) {
            return true;
        }
        self.areas
            .iter()
            .any(|a| a.sheet == sheet && a.top <= row && row <= a.bottom && a.left <= col && col <= a.right)
    }

    fn merge(&mut self, other: &Reach) -> bool {
        let grown = (other.anywhere && !self.anywhere)
            || !other.cells.is_subset(&self.cells)
            || !other.areas.is_subset(&self.areas);
        self.anywhere |= other.anywhere;
        self.cells.extend(other.cells.iter().cloned());
        self.areas.extend(other.areas.iter().cloned());
        grown
    }
}

/// The state of `_StaticEngine`.
#[derive(Debug, Default)]
pub struct StaticState {
    reach: Reach,
    cells: HashMap<Key, CellId>,
    macrosheets: HashSet<String>,
    values: HashMap<Key, Option<XlmValue>>,
    outcomes: HashMap<(NodeId, XlmCursor, bool), Option<XlmOutcome>>,
    open: HashSet<Key>,
}

fn is_pure(view: &XlmView, call: NodeId) -> bool {
    matches!(view.tree.kind(call), Xl::FunctionCall { callee: None, .. })
        && PURE_COMMANDS.contains(&callee_name(view, call).as_str())
}

impl XlmEngine<'_> {
    fn state(&mut self) -> &mut StaticState {
        self.fold.as_mut().expect("static engine")
    }

    /// `widen`.
    fn widen(&mut self, reach: &Reach) -> bool {
        let state = self.state();
        if !state.reach.merge(reach) {
            return false;
        }
        state.values.clear();
        state.outcomes.clear();
        true
    }

    /// `keeps`.
    fn keeps(&mut self, reference: &XlmReference, cursor: &XlmCursor) -> bool {
        let sheet = match &reference.sheet {
            Some(s) if !s.is_empty() => pystr::lower(s),
            _ => pystr::lower(&cursor.sheet),
        };
        let state = self.state();
        if !state.macrosheets.contains(&sheet) {
            return true;
        }
        !state.reach.covers(&sheet, reference.row, reference.col)
    }

    /// `_StaticEngine.read_reference`.
    pub(crate) fn static_read_reference(&mut self, reference: &XlmReference, cursor: &XlmCursor) -> R<XlmValue> {
        let sheet = match &reference.sheet {
            Some(s) if !s.is_empty() => s.clone(),
            _ => cursor.sheet.clone(),
        };
        let cell = XlmCursor::new(sheet.clone(), reference.row, reference.col);
        let key = (pystr::lower(&sheet), cell.row, cell.col);
        let value = match self.state().values.get(&key) {
            Some(v) => v.clone(),
            None => {
                let v = self.compute(&cell, &key)?;
                self.state().values.insert(key, v.clone());
                v
            }
        };
        match value {
            None => Err(Raise::Unknown),
            Some(v) => Ok(v.replace_reference(Some(XlmReference::new(Some(cell.sheet), cell.row, cell.col)))),
        }
    }

    /// `_StaticEngine.call`.
    pub(crate) fn static_call(&mut self, call: NodeId, cursor: &XlmCursor, nested: bool) -> R<XlmOutcome> {
        if !is_pure(self.view, call) {
            return Err(Raise::Unknown);
        }
        let key = (call, cursor.clone(), nested);
        let outcome = match self.state().outcomes.get(&key) {
            Some(o) => o.clone(),
            None => {
                let name = callee_name(self.view, call);
                let mut outcome = match self.dispatch(&name, call, cursor, nested) {
                    Ok(o) => Some(o),
                    Err(Raise::Unknown) => None,
                    Err(e) => return Err(e),
                };
                if outcome.as_ref().is_some_and(|o| o.status == Some(XlmStatus::Error)) {
                    outcome = None;
                }
                self.state().outcomes.insert(key, outcome.clone());
                outcome
            }
        };
        outcome.ok_or(Raise::Unknown)
    }

    /// `_compute`.
    fn compute(&mut self, cursor: &XlmCursor, key: &Key) -> R<Option<XlmValue>> {
        let cell = if self.state().macrosheets.contains(&key.0) {
            if self.state().reach.covers(&key.0, key.1, key.2) {
                return Ok(None);
            }
            self.state().cells.get(key).copied()
        } else {
            self.view.worksheet(&cursor.sheet).and_then(|w| w.get(&(cursor.row, cursor.col)).copied())
        };
        let formula = cell.and_then(|c| self.view.cells[c].formula);
        let Some(formula) = formula else {
            let reference = XlmReference::new(Some(cursor.sheet.clone()), cursor.row, cursor.col);
            return self.read_reference_base(&reference, cursor).map(Some);
        };
        if self.state().open.contains(key) {
            return Err(Raise::Unknown);
        }
        self.state().open.insert(key.clone());
        let result = self.evaluate(formula, cursor);
        self.state().open.remove(key);
        match result {
            Ok(v) => Ok(Some(v)),
            Err(Raise::Unknown) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// A deep copy of a formula, so that folding one cell never edits the formula of another.
fn clone_formula(tree: &mut Tree<Xl>, node: NodeId) -> NodeId {
    let kind = tree.kind(node).clone();
    let copy = match kind {
        Xl::BinaryExpression { left, operator, right } => Xl::BinaryExpression {
            left: left.map(|n| clone_formula(tree, n)),
            operator,
            right: right.map(|n| clone_formula(tree, n)),
        },
        Xl::UnaryExpression { operator, operand } => {
            Xl::UnaryExpression { operator, operand: operand.map(|n| clone_formula(tree, n)) }
        }
        Xl::ParenExpression { operand } => Xl::ParenExpression { operand: operand.map(|n| clone_formula(tree, n)) },
        Xl::FunctionCall { name, callee, arguments } => Xl::FunctionCall {
            name,
            callee: callee.map(|n| clone_formula(tree, n)),
            arguments: arguments.into_iter().map(|n| clone_formula(tree, n)).collect(),
        },
        Xl::ArrayConstant { rows } => Xl::ArrayConstant {
            rows: rows.into_iter().map(|r| XlRow(r.0.into_iter().map(|n| clone_formula(tree, n)).collect())).collect(),
        },
        other => other,
    };
    tree.add(copy)
}

struct Writer {
    call: NodeId,
    cursor: XlmCursor,
    spelled: bool,
}

fn writes(view: &XlmView, node: NodeId) -> bool {
    matches!(view.tree.kind(node), Xl::FunctionCall { .. }) && cell_writer(&callee_name(view, node)).is_some()
}

fn is_literal(view: &XlmView, node: NodeId) -> bool {
    matches!(
        view.tree.kind(node),
        Xl::Number { .. } | Xl::String { .. } | Xl::Boolean { .. } | Xl::Error { .. } | Xl::MissingArgument {}
    )
}

fn is_leaf(view: &XlmView, node: NodeId) -> bool {
    is_literal(view, node)
        || is_reference(&view.tree, node)
        || matches!(view.tree.kind(node), Xl::ArrayConstant { .. } | Xl::UnparsedFormula { .. })
}

fn nowhere() -> XlmCursor {
    XlmCursor::new("", 0, 0)
}

/// `fold`.
pub fn fold(view: &mut XlmView) {
    // the reference edits every cell formula in place; copies keep shared nodes apart
    let ids: Vec<CellId> = view.macrosheets().iter().flat_map(|m| m.body.clone()).collect();
    for id in &ids {
        if let Some(f) = view.cells[*id].formula {
            let copy = clone_formula(&mut view.tree, f);
            view.cells[*id].formula = Some(copy);
        }
    }
    let mut engine = XlmEngine::new(view, -1, 0, 1_000_000);
    let mut state = StaticState::default();
    let mut formulas: Vec<(XlmCursor, CellId, NodeId)> = Vec::new();
    for m in engine.view.macrosheets() {
        let sheet = pystr::lower(&m.name);
        state.macrosheets.insert(sheet.clone());
        for id in &m.body {
            let c = &engine.view.cells[*id];
            state.cells.insert((sheet.clone(), c.row, c.col), *id);
            if let Some(f) = c.formula {
                formulas.push((XlmCursor::new(m.name.clone(), c.row, c.col), *id, f));
            }
        }
    }
    engine.fold = Some(Box::new(state));
    let mut parsed: HashMap<String, NodeId> = HashMap::new();
    let writers = census(&mut engine, &formulas, &mut parsed);
    loop {
        let reach = reach(&mut engine, &writers, &mut parsed);
        if !engine.widen(&reach) {
            break;
        }
    }
    for (cursor, cell, formula) in formulas {
        let candidates = candidates(&mut engine, formula, &cursor);
        let folded = fold_node(&mut engine, formula, &cursor, &candidates);
        if let Ok(folded) = folded {
            if folded != formula {
                engine.view.cells[cell].formula = Some(folded);
            }
        }
    }
}

fn census(engine: &mut XlmEngine<'_>, formulas: &[(XlmCursor, CellId, NodeId)], parsed: &mut HashMap<String, NodeId>) -> Vec<Writer> {
    let mut out = Vec::new();
    for (cursor, _, formula) in formulas {
        for (node, spelled) in program_nodes(&mut engine.view.tree, Some(*formula), parsed) {
            if writes(engine.view, node) {
                out.push(Writer { call: node, cursor: cursor.clone(), spelled });
            }
        }
    }
    for entry in engine.view.names.entries() {
        for (node, _) in program_nodes(&mut engine.view.tree, entry.formula, parsed) {
            if writes(engine.view, node) {
                out.push(Writer { call: node, cursor: nowhere(), spelled: true });
            }
        }
    }
    out
}

fn parsed_formula(engine: &mut XlmEngine<'_>, text: &str, parsed: &mut HashMap<String, NodeId>) -> NodeId {
    if let Some(n) = parsed.get(text) {
        return *n;
    }
    let n = crate::excel::formula::parse_formula(&mut engine.view.tree, text, None);
    parsed.insert(text.to_string(), n);
    n
}

fn reach(engine: &mut XlmEngine<'_>, writers: &[Writer], parsed: &mut HashMap<String, NodeId>) -> Reach {
    let mut reach = Reach::default();
    let mut pending: Vec<Writer> =
        writers.iter().map(|w| Writer { call: w.call, cursor: w.cursor.clone(), spelled: w.spelled }).collect();
    while let Some(writer) = pending.pop() {
        let write = cell_writer(&callee_name(engine.view, writer.call)).unwrap();
        let corners = destination(engine, &writer, write, parsed);
        let installed = if write.installs { installed(engine, &writer, write, parsed) } else { Some(Vec::new()) };
        let (Some((first, last)), Some(installed)) = (corners, installed) else {
            reach.anywhere = true;
            return reach;
        };
        match &first.sheet {
            Some(s) => reach.add(s, &first, &last),
            None => {
                let names: Vec<String> = engine.view.macrosheets().iter().map(|m| m.name.clone()).collect();
                for name in names {
                    reach.add(&name, &first, &last);
                }
            }
        }
        pending.extend(installed);
    }
    reach
}

fn destination(
    engine: &mut XlmEngine<'_>,
    writer: &Writer,
    write: XlmCellWrite,
    parsed: &mut HashMap<String, NodeId>,
) -> Option<(XlmReference, XlmReference)> {
    let arguments = engine.args(writer.call);
    let node = *arguments.get(write.destination)?;
    if matches!(engine.view.tree.kind(node), Xl::MissingArgument {}) {
        return None;
    }
    if writer.spelled {
        return spelled_corners(engine, node, parsed);
    }
    match engine.range_corners(node, &writer.cursor) {
        Ok(Some(c)) => return Some(c),
        Ok(None) => {}
        Err(_) => return None,
    }
    match engine.node_reference(node, &writer.cursor) {
        Ok(Some(r)) => Some((r.clone(), r)),
        _ => None,
    }
}

fn spelled_corners(engine: &mut XlmEngine<'_>, node: NodeId, parsed: &mut HashMap<String, NodeId>) -> Option<(XlmReference, XlmReference)> {
    let mut node = node;
    while let Xl::ParenExpression { operand: Some(o) } = engine.view.tree.kind(node) {
        node = *o;
    }
    if let Xl::String { value } = engine.view.tree.kind(node).clone() {
        node = parsed_formula(engine, &value, parsed);
    }
    if is_reference(&engine.view.tree, node) {
        let r = absolute(engine, node)?;
        return Some((r.clone(), r));
    }
    if let Xl::BinaryExpression { left: Some(l), operator: XlBinaryOperator::Range, right: Some(r) } = engine.view.tree.kind(node).clone() {
        if is_reference(&engine.view.tree, l) && is_reference(&engine.view.tree, r) {
            let first = absolute(engine, l)?;
            let last = absolute(engine, r)?;
            return Some((first, last));
        }
    }
    None
}

fn absolute(engine: &XlmEngine<'_>, node: NodeId) -> Option<XlmReference> {
    if let Xl::R1C1Reference { relative_row, relative_col, .. } = engine.view.tree.kind(node) {
        if *relative_row || *relative_col {
            return None;
        }
    }
    resolve_reference(&engine.view.tree, node, &nowhere())
}

fn installed(engine: &mut XlmEngine<'_>, writer: &Writer, write: XlmCellWrite, parsed: &mut HashMap<String, NodeId>) -> Option<Vec<Writer>> {
    let arguments = engine.args(writer.call);
    let Some(source) = arguments.get(write.source).copied() else {
        return Some(Vec::new());
    };
    if is_literal(engine.view, source) || matches!(engine.view.tree.kind(source), Xl::ArrayConstant { .. }) {
        return Some(Vec::new());
    }
    if writer.spelled {
        return None;
    }
    let value = value_of(engine, source, &writer.cursor)?;
    if value.partial {
        return None;
    }
    let XlmData::Str(text) = &value.value else {
        return Some(Vec::new());
    };
    if !text.starts_with('=') {
        return Some(Vec::new());
    }
    let tree = parsed_formula(engine, text, parsed);
    let mut out = Vec::new();
    for (node, _) in program_nodes(&mut engine.view.tree, Some(tree), parsed) {
        if writes(engine.view, node) {
            out.push(Writer { call: node, cursor: writer.cursor.clone(), spelled: true });
        }
    }
    Some(out)
}

fn candidates(engine: &mut XlmEngine<'_>, formula: NodeId, cursor: &XlmCursor) -> HashSet<NodeId> {
    let mut candidates: HashSet<NodeId> = HashSet::new();
    let mut order = engine.view.tree.walk(formula);
    order.reverse();
    for node in order {
        let kind = engine.view.tree.kind(node).clone();
        let computes = |engine: &mut XlmEngine<'_>, candidates: &HashSet<NodeId>, operand: Option<NodeId>| -> bool {
            let Some(operand) = operand else { return false };
            if !candidates.contains(&operand) {
                return false;
            }
            if is_reference(&engine.view.tree, operand) {
                return value_of(engine, operand, cursor).is_some();
            }
            true
        };
        let candidate = match &kind {
            Xl::Number { .. } | Xl::String { .. } | Xl::Boolean { .. } | Xl::Error { .. } | Xl::MissingArgument {} | Xl::ArrayConstant { .. } => true,
            Xl::ParenExpression { operand } | Xl::UnaryExpression { operand, .. } => computes(engine, &candidates, *operand),
            Xl::BinaryExpression { left, operator: XlBinaryOperator::Range, right } => [left, right].iter().all(|side| match side {
                Some(s) => is_reference(&engine.view.tree, *s) || candidates.contains(s),
                None => false,
            }),
            Xl::BinaryExpression { left, right, .. } => {
                computes(engine, &candidates, *left) && computes(engine, &candidates, *right)
            }
            Xl::A1Reference { .. } | Xl::R1C1Reference { .. } => {
                let r = resolve_reference(&engine.view.tree, node, cursor).unwrap();
                engine.keeps(&r, cursor)
            }
            Xl::FunctionCall { arguments, .. } => {
                is_pure(engine.view, node)
                    && arguments.iter().all(|a| candidates.contains(a))
                    && value_of(engine, node, cursor).is_some()
            }
            _ => false,
        };
        if candidate {
            candidates.insert(node);
        }
    }
    candidates
}

fn fold_node(engine: &mut XlmEngine<'_>, node: NodeId, cursor: &XlmCursor, candidates: &HashSet<NodeId>) -> Result<NodeId, Raise> {
    if is_leaf(engine.view, node) {
        return Ok(node);
    }
    if candidates.contains(&node) {
        if let Some(value) = value_of(engine, node, cursor) {
            if let Some(literal) = literal(&value) {
                return Ok(engine.view.tree.add(literal));
            }
        }
    }
    match engine.view.tree.kind(node).clone() {
        Xl::ParenExpression { operand: Some(o) } => {
            let f = fold_node(engine, o, cursor, candidates)?;
            if f != o {
                engine.view.tree.kind_mut(node).clone_from(&Xl::ParenExpression { operand: Some(f) });
            }
        }
        Xl::UnaryExpression { operator, operand: Some(o) } => {
            let f = fold_node(engine, o, cursor, candidates)?;
            if f != o {
                *engine.view.tree.kind_mut(node) = Xl::UnaryExpression { operator, operand: Some(f) };
            }
        }
        Xl::BinaryExpression { left, operator, right } => {
            let l = match left {
                Some(l) => Some(fold_node(engine, l, cursor, candidates)?),
                None => None,
            };
            if l != left {
                if let Xl::BinaryExpression { left: slot, .. } = engine.view.tree.kind_mut(node) {
                    *slot = l;
                }
            }
            let r = match right {
                Some(r) => Some(fold_node(engine, r, cursor, candidates)?),
                None => None,
            };
            if r != right {
                if let Xl::BinaryExpression { right: slot, .. } = engine.view.tree.kind_mut(node) {
                    *slot = r;
                }
            }
            let _ = operator;
        }
        Xl::FunctionCall { arguments, .. } => {
            let mut folded = Vec::with_capacity(arguments.len());
            for a in &arguments {
                folded.push(fold_node(engine, *a, cursor, candidates)?);
            }
            if folded != arguments {
                if let Xl::FunctionCall { arguments: slot, .. } = engine.view.tree.kind_mut(node) {
                    *slot = folded;
                }
            }
        }
        _ => {}
    }
    Ok(node)
}

/// `_value_of`.
fn value_of(engine: &mut XlmEngine<'_>, node: NodeId, cursor: &XlmCursor) -> Option<XlmValue> {
    engine.evaluate(node, cursor).ok()
}

/// `_literal`.
fn literal(value: &XlmValue) -> Option<Xl> {
    if value.partial || value.reference.is_some() || value.cells.is_some() {
        return None;
    }
    if value.error {
        return Some(Xl::Error { value: value.value.py_str() });
    }
    match &value.value {
        XlmData::Bool(b) => Some(Xl::Boolean { value: *b }),
        XlmData::Int(i) => Some(Xl::number(Num::Int(i.clone()))),
        XlmData::Float(f) => {
            if !f.is_finite() {
                return None;
            }
            if pyops::is_integer(*f) {
                Some(Xl::number(Num::Int(BigInt::from_f64(*f).unwrap_or_else(BigInt::zero))))
            } else {
                Some(Xl::number(Num::Float(*f)))
            }
        }
        XlmData::Str(s) => Some(Xl::String { value: s.clone() }),
        _ => None,
    }
}
