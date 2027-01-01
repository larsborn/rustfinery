//! Port of `deobfuscation/deadcode.py`: the removal of the cells no formula leads to.

use std::collections::{BTreeSet, HashMap};

use crate::excel::formula::{Xl, XlBinaryOperator};
use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;

use super::super::references::{is_reference, resolve_reference, XlmCursor, XlmReference};
use super::super::view::XlmView;
use super::program::program_nodes;

fn spans(
    view: &mut XlmView,
    formula: Option<NodeId>,
    cursor: &XlmCursor,
    parsed: &mut HashMap<String, NodeId>,
) -> Vec<(XlmReference, XlmReference)> {
    let mut out = Vec::new();
    for (node, _) in program_nodes(&mut view.tree, formula, parsed) {
        if is_reference(&view.tree, node) {
            let r = resolve_reference(&view.tree, node, cursor).unwrap();
            out.push((r.clone(), r));
        } else if let Xl::BinaryExpression { left: Some(l), operator: XlBinaryOperator::Range, right: Some(r) } = view.tree.kind(node) {
            if is_reference(&view.tree, *l) && is_reference(&view.tree, *r) {
                let a = resolve_reference(&view.tree, *l, cursor).unwrap();
                let b = resolve_reference(&view.tree, *r, cursor).unwrap();
                out.push((a, b));
            }
        }
    }
    out
}

/// `_lowest_rows`.
fn lowest_rows(spans: &[(i64, i64, i64)], columns: &[i64]) -> HashMap<i64, i64> {
    let mut lowest = HashMap::new();
    let mut following: Vec<usize> = (0..=columns.len()).collect();
    fn unpainted(following: &mut [usize], mut index: usize) -> usize {
        while following[index] != index {
            following[index] = following[following[index]];
            index = following[index];
        }
        index
    }
    let mut sorted = spans.to_vec();
    sorted.sort();
    for (top, first, last) in sorted {
        let start = columns.partition_point(|c| *c < first);
        let mut index = unpainted(&mut following, start);
        while index < columns.len() && columns[index] <= last {
            lowest.insert(columns[index], top);
            following[index] = index + 1;
            index = unpainted(&mut following, index + 1);
        }
    }
    lowest
}

/// `sweep`.
pub fn sweep(view: &mut XlmView, start_point: &str) {
    let mut marks: HashMap<String, Vec<(i64, i64, i64)>> = HashMap::new();
    let mut parsed: HashMap<String, NodeId> = HashMap::new();
    let mut mark = |first: &XlmReference, last: &XlmReference, sheet: Option<&str>| {
        let name = match (&first.sheet, sheet) {
            (Some(s), _) if !s.is_empty() => s.clone(),
            (_, Some(s)) => s.to_string(),
            _ => return,
        };
        marks.entry(pystr::lower(&name)).or_default().push((
            first.row.min(last.row),
            first.col.min(last.col),
            first.col.max(last.col),
        ));
    };
    let sheets: Vec<(String, Vec<usize>)> =
        view.macrosheets().iter().map(|m| (pystr::lower(&m.name), m.body.clone())).collect();
    for (sheet, body) in &sheets {
        for id in body {
            let (row, col, formula) = {
                let c = &view.cells[*id];
                (c.row, c.col, c.formula)
            };
            let cursor = XlmCursor::new(sheet.clone(), row, col);
            for (first, last) in spans(view, formula, &cursor, &mut parsed) {
                mark(&first, &last, Some(sheet));
            }
        }
    }
    for entry in view.names.entries() {
        for (first, last) in spans(view, entry.formula, &XlmCursor::new("", 0, 0), &mut parsed) {
            mark(&first, &last, None);
        }
    }
    for reference in view.entry_points(start_point) {
        mark(&reference, &reference, None);
    }
    for (sheet, body) in &sheets {
        let columns: Vec<i64> = body.iter().map(|id| view.cells[*id].col).collect::<BTreeSet<_>>().into_iter().collect();
        let lowest = lowest_rows(marks.get(sheet).map(|v| v.as_slice()).unwrap_or(&[]), &columns);
        let kept: Vec<usize> = body
            .iter()
            .copied()
            .filter(|id| {
                let c = &view.cells[*id];
                lowest.get(&c.col).is_some_and(|low| c.row >= *low)
            })
            .collect();
        if let Some(m) = view.macrosheet_mut(sheet) {
            m.body = kept;
        }
    }
}
