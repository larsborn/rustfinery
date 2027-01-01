//! Port of `handlers/mutate.py`: cell writes, name definitions, the selection.

use crate::excel::formula::{Xl, XlBinaryOperator, XlRow};
use crate::scripts::base::pynum::Num;
use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;

use num_bigint::BigInt;
use num_traits::{FromPrimitive, Zero};

use super::super::engine::XlmEngine;
use super::super::names::XlmNameEntry;
use super::super::pyops::{self, R};
use super::super::references::{expand_range, is_reference, XlmCursor};
use super::super::values::{condition, error_outcome, is_number, unwrap_literal, XlmData, XlmOutcome, XlmReference, XlmValue};
use super::{arg, eval_arg, is_missing, partial, Handler};

pub fn handler(name: &str) -> Option<Handler> {
    Some(match name {
        "ACTIVE.CELL" => active_cell,
        "DEFINE.NAME" => define_name,
        "FORMULA" | "FORMULA.ARRAY" | "FORMULA.FILL" => write_formula,
        "SELECT" => select,
        "SET.NAME" => set_name,
        "SET.VALUE" => set_value,
        _ => return None,
    })
}

fn absolute_reference(e: &mut XlmEngine<'_>, reference: &XlmReference) -> NodeId {
    e.add_node(Xl::A1Reference {
        sheets: reference.sheet.clone().map(|s| vec![s]),
        row: reference.row,
        col: reference.col,
        relative_row: false,
        relative_col: false,
    })
}

/// `_name_formula`.
pub(crate) fn name_formula(e: &mut XlmEngine<'_>, node: NodeId, value: &XlmValue) -> NodeId {
    if is_reference(&e.view.tree, node) || matches!(e.view.tree.kind(node), Xl::ArrayConstant { .. }) {
        return node;
    }
    if let XlmData::Ref(r) = &value.value {
        let r = r.clone();
        return absolute_reference(e, &r);
    }
    if let Some(r) = &value.reference {
        let r = r.clone();
        return absolute_reference(e, &r);
    }
    if let Some(cells) = value.cells.clone() {
        if cells.len() == 2 {
            if let (Some(a), Some(b)) = (&cells[0].reference, &cells[1].reference) {
                let left = absolute_reference(e, a);
                let right = absolute_reference(e, b);
                return e.add_node(Xl::BinaryExpression { left: Some(left), operator: XlBinaryOperator::Range, right: Some(right) });
            }
        }
        let mut row = Vec::new();
        for cell in cells.iter() {
            row.push(e.add_node(Xl::String { value: cell.unwrap() }));
        }
        return e.add_node(Xl::ArrayConstant { rows: vec![XlRow(row)] });
    }
    if let XlmData::Bool(b) = value.value {
        return e.add_node(Xl::Boolean { value: b });
    }
    if is_number(&value.value) {
        let number = value.value.to_float().unwrap_or(0.0);
        let num = if pyops::is_integer(number) {
            Num::Int(BigInt::from_f64(number).unwrap_or_else(BigInt::zero))
        } else {
            Num::Float(number)
        };
        return e.add_node(Xl::number(num));
    }
    e.add_node(Xl::String { value: value.unwrap() })
}

fn write_formula_impl(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, value_only: bool, swapped: bool) -> R<XlmOutcome> {
    let name = match e.view.tree.kind(call) {
        Xl::FunctionCall { name, callee: None, .. } => name.clone(),
        _ => "FORMULA".to_string(),
    };
    let args = e.args(call);
    if args.is_empty() || is_missing(e, args[0]) {
        return Ok(XlmOutcome::of(XlmValue::texted(XlmData::Bool(false), format!("{}()", name))));
    }
    let mut destination: Option<NodeId> = None;
    let source_node;
    if swapped {
        if args.len() < 2 {
            return Ok(partial(e.spell(call)?));
        }
        destination = Some(args[0]);
        source_node = args[1];
    } else {
        source_node = args[0];
        if args.len() > 1 && !is_missing(e, args[1]) {
            destination = Some(args[1]);
        }
    }
    let source = e.evaluate(source_node, cursor)?;
    let corners;
    let text;
    match destination {
        None => {
            let Some(active) = e.active_cell.clone() else {
                return Ok(partial(e.spell(call)?));
            };
            corners = (active.clone(), active);
            text = format!("{}({})", name, source.text);
        }
        Some(dest) => {
            corners = match e.range_corners(dest, cursor)? {
                Some(c) => c,
                None => match e.node_reference(dest, cursor)? {
                    None => return Ok(partial(e.spell(call)?)),
                    Some(r) => (r.clone(), r),
                },
            };
            let spelled = e.spell(dest)?;
            text = if swapped {
                format!("{}({},{})", name, spelled, source.text)
            } else {
                format!("{}({},{})", name, source.text, spelled)
            };
        }
    }
    let deadline = e.deadline;
    let mut guard = || -> R<()> {
        if deadline.is_some_and(|d| std::time::Instant::now() > d) {
            return Err(super::super::pyops::Raise::Exhausted("the run exceeded its timeout".into()));
        }
        Ok(())
    };
    if source.partial {
        expand_range(&corners.0, &corners.1, &mut guard, &mut |r| {
            e.mark_failed(r);
            Ok(())
        })?;
        return Ok(XlmOutcome::of(XlmValue::partial_texted(XlmData::int(0), text)));
    }
    expand_range(&corners.0, &corners.1, &mut guard, &mut |r| {
        e.unmark_failed(&r);
        e.write_cell(&r, &source, cursor, value_only);
        Ok(())
    })?;
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::int(0), text)))
}

fn write_formula(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    write_formula_impl(e, call, cursor, false, false)
}

fn set_value(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    e.framed(1, |e| write_formula_impl(e, call, cursor, true, true))
}

fn set_name(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let first = arg(e, call, 0)?;
    let label = pystr::lower(&unwrap_literal(&e.spell(first)?));
    let args = e.args(call);
    if args.len() < 2 || is_missing(e, args[1]) {
        e.assign_name(&label, None, cursor);
        return Ok(XlmOutcome::of(XlmValue::texted(XlmData::int(0), format!("SET.NAME({})", label))));
    }
    let node = args[1];
    if is_reference(&e.view.tree, node) {
        e.assign_name(&label, Some(node), cursor);
        let s = e.spell(node)?;
        return Ok(XlmOutcome::of(XlmValue::texted(XlmData::int(0), format!("SET.NAME({},{})", label, s))));
    }
    let value = e.evaluate(node, cursor)?;
    if value.partial {
        return Ok(partial(spelled));
    }
    let formula = name_formula(e, node, &value);
    e.assign_name(&label, Some(formula), cursor);
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::int(0), format!("SET.NAME({},{})", label, value.unwrap()))))
}

fn define_name(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let label = eval_arg(e, call, 0, cursor)?;
    if label.partial {
        return Ok(partial(spelled));
    }
    let value = eval_arg(e, call, 1, cursor)?;
    if value.partial {
        return Ok(partial(spelled));
    }
    let mut sheet = None;
    let args = e.args(call);
    if args.len() > 6 && !is_missing(e, args[6]) {
        let local = e.evaluate(args[6], cursor)?;
        if local.partial {
            return Ok(partial(spelled));
        }
        match condition(&local) {
            Err(t) => return Ok(error_outcome(t, None, false)),
            Ok(true) => sheet = e.view.sheet_index(&cursor.sheet),
            Ok(false) => {}
        }
    }
    let name = pystr::lower(&label.unwrap());
    let formula = name_formula(e, args[1], &value);
    e.define_name(XlmNameEntry { name: name.clone(), sheet, formula: Some(formula) });
    Ok(XlmOutcome::of(XlmValue::texted(
        value.value.clone(),
        format!("DEFINE.NAME(\"{}\",{})", name, value.value.py_str()),
    )))
}

fn select(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    eval_arg(e, call, 0, cursor)?;
    let base = match &e.active_cell {
        None => cursor.clone(),
        Some(a) => XlmCursor::new(a.sheet.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| cursor.sheet.clone()), a.row, a.col),
    };
    let args = e.args(call);
    let node = if args.len() == 2 {
        args[1]
    } else {
        let node = args[0];
        match e.view.tree.kind(node).clone() {
            Xl::BinaryExpression { left, operator: XlBinaryOperator::Range, right } => {
                let left_is_binary = left.is_some_and(|l| matches!(e.view.tree.kind(l), Xl::BinaryExpression { .. }));
                if !left_is_binary {
                    return Ok(partial(spelled));
                }
                match right {
                    Some(r) => r,
                    None => return Ok(partial(spelled)),
                }
            }
            _ if is_reference(&e.view.tree, node) => node,
            _ => return Ok(partial(spelled)),
        }
    };
    let Some(reference) = e.node_reference(node, &base)? else {
        return Ok(partial(spelled));
    };
    e.active_cell = Some(reference);
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::int(0), spelled)))
}

fn active_cell(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let Some(active) = e.active_cell.clone() else {
        return Ok(partial(spelled));
    };
    Ok(XlmOutcome::of(e.read_reference(&active, cursor)?))
}
