//! Port of `handlers/lookups.py`: addresses, cells, ranges.

use crate::excel::common::column_letters;
use crate::excel::formula::Xl;
use crate::scripts::base::NodeId;

use super::super::engine::XlmEngine;
use super::super::pyops::R;
use super::super::references::{is_reference, resolve_reference, XlmCursor};
use super::super::values::{condition, error_outcome, is_number, XlmData, XlmOutcome, XlmReference, XlmValue};
use super::{arg, eval_arg, partial, Handler};

pub fn handler(name: &str) -> Option<Handler> {
    Some(match name {
        "ABSREF" => absref,
        "ADDRESS" => address,
        "COUNTA" => counta,
        "HLOOKUP" => hlookup,
        "INDEX" => index,
        "INDIRECT" => indirect,
        "ROWS" => rows,
        _ => return None,
    })
}

fn is_array(e: &XlmEngine<'_>, node: NodeId) -> bool {
    matches!(e.view.tree.kind(node), Xl::ArrayConstant { .. })
}

/// `_corners`.
fn corners(e: &mut XlmEngine<'_>, node: NodeId, cursor: &XlmCursor) -> R<Option<(XlmReference, XlmReference)>> {
    e.framed(1, |e| corners_inner(e, node, cursor))
}

fn corners_inner(e: &mut XlmEngine<'_>, node: NodeId, cursor: &XlmCursor) -> R<Option<(XlmReference, XlmReference)>> {
    if let Some(c) = e.range_corners(node, cursor)? {
        return Ok(Some(c));
    }
    if is_array(e, node) {
        return Ok(None);
    }
    let value = e.evaluate(node, cursor)?;
    if let Some(cells) = &value.cells {
        if cells.len() == 2 {
            if let (Some(a), Some(b)) = (&cells[0].reference, &cells[1].reference) {
                return Ok(Some((a.clone(), b.clone())));
            }
        }
    }
    Ok(None)
}

fn absref(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let offset = eval_arg(e, call, 0, cursor)?;
    let base = arg(e, call, 1)?;
    if offset.partial || !is_reference(&e.view.tree, base) {
        return Ok(partial(spelled));
    }
    let (brow, bcol) = match e.view.tree.kind(base) {
        Xl::R1C1Reference { row, col, relative_row, relative_col, .. } => {
            if *relative_row || *relative_col {
                return Ok(partial(spelled));
            }
            (*row, *col)
        }
        Xl::A1Reference { row, col, .. } => (*row, *col),
        _ => return Ok(partial(spelled)),
    };
    let node = e.parse(&offset.unwrap(), 0);
    let Xl::R1C1Reference { row, col, .. } = e.view.tree.kind(node) else {
        return Ok(partial(spelled));
    };
    let address = format!("{}{}", column_letters(bcol + col), brow + row);
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(address.clone()), address)))
}

fn address(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let row = eval_arg(e, call, 0, cursor)?;
    let column = eval_arg(e, call, 1, cursor)?;
    if row.partial || column.partial || !is_number(&row.value) || !is_number(&column.value) {
        return Ok(partial(spelled));
    }
    let mut abs_num: i64 = 1;
    let mut a1 = true;
    let mut sheet = cursor.sheet.clone();
    let args = e.args(call);
    if args.len() >= 3 {
        let argument = e.evaluate(args[2], cursor)?;
        if argument.partial || !is_number(&argument.value) {
            return Ok(partial(spelled));
        }
        abs_num = argument.value.int_float_i64()?;
    }
    if args.len() >= 4 {
        let argument = e.evaluate(args[3], cursor)?;
        if argument.partial {
            return Ok(partial(spelled));
        }
        match condition(&argument) {
            Err(t) => return Ok(error_outcome(t, None, false)),
            Ok(t) => a1 = t,
        }
    }
    if args.len() >= 5 {
        let argument = e.evaluate(args[4], cursor)?;
        if argument.partial {
            return Ok(partial(spelled));
        }
        sheet = argument.unwrap();
    }
    let cell = if a1 {
        let c = column_letters(column.value.int_float_i64()?);
        let r = &row.text;
        match abs_num {
            2 => format!("{}${}", c, r),
            3 => format!("${}{}", c, r),
            4 => format!("{}{}", c, r),
            _ => format!("${}${}", c, r),
        }
    } else {
        let (r, c) = (&row.text, &column.text);
        match abs_num {
            2 => format!("R{}C[{}]", r, c),
            3 => format!("R[{}]C{}", r, c),
            4 => format!("R[{}]C[{}]", r, c),
            _ => format!("R{}C{}", r, c),
        }
    };
    let address = format!("{}!{}", sheet, cell);
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(address.clone()), address)))
}

fn hlookup(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let needle = eval_arg(e, call, 0, cursor)?;
    let idx = eval_arg(e, call, 2, cursor)?;
    let exact = eval_arg(e, call, 3, cursor)?;
    let table = arg(e, call, 1)?;
    let corners = corners(e, table, cursor)?;
    let exact_ok = exact.value == XlmData::Bool(false) || crate::scripts::base::pystr::upper(&exact.value.py_str()) == "FALSE";
    let Some(corners) = corners else {
        return Ok(partial(spelled));
    };
    if needle.partial || idx.partial || exact.partial || !is_number(&idx.value) || !exact_ok {
        return Ok(partial(spelled));
    }
    let mut pattern = needle.unwrap();
    if pattern == "*" {
        pattern = ".*".into();
    }
    let (first, last) = &corners;
    let answer_row = first.row + idx.value.int_float_i64()? - 1;
    if answer_row < first.row || answer_row > last.row {
        return Ok(partial(spelled));
    }
    let mut regex: Option<crate::pyre::Regex> = None;
    for reference in e.range_cells(&corners) {
        if reference.row != first.row {
            break;
        }
        let value = e.read_reference(&reference, cursor)?.value;
        if value == XlmData::None || value == XlmData::Str(String::new()) {
            continue;
        }
        let subject = value.py_str();
        if regex.is_none() {
            match crate::pyre::Regex::new(pattern.as_bytes(), crate::pyre::Flags::NONE) {
                Ok(r) => regex = Some(r),
                Err(_) => return Ok(partial(spelled)),
            }
        }
        if regex.as_ref().unwrap().match_at(subject.as_bytes(), 0, usize::MAX).is_some() {
            let answer = XlmReference::new(first.sheet.clone(), answer_row, reference.col);
            return Ok(XlmOutcome::of(e.read_reference(&answer, cursor)?));
        }
    }
    Ok(partial(spelled))
}

fn index(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let idx = eval_arg(e, call, 1, cursor)?;
    if idx.partial || !is_number(&idx.value) {
        return Ok(partial(spelled));
    }
    let position = idx.value.int_float_i64()? - 1;
    let node = arg(e, call, 0)?;
    if is_array(e, node) {
        let cells = e.evaluate(node, cursor)?.cells;
        if let Some(cells) = cells {
            if position >= 0 && (position as usize) < cells.len() {
                return Ok(XlmOutcome::of(cells[position as usize].clone()));
            }
        }
        return Ok(partial(spelled));
    }
    if let Some((first, _)) = corners(e, node, cursor)? {
        let reference = XlmReference::new(first.sheet.clone(), first.row + position, first.col);
        return Ok(XlmOutcome::of(e.read_reference(&reference, cursor)?));
    }
    Ok(partial(spelled))
}

fn indirect(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let argument = eval_arg(e, call, 0, cursor)?;
    let XlmData::Str(text) = &argument.value else {
        return Ok(partial(spelled));
    };
    if argument.partial {
        return Ok(partial(spelled));
    }
    let parsed = e.parse(text, 0);
    if !is_reference(&e.view.tree, parsed) {
        return Ok(partial(spelled));
    }
    let reference = resolve_reference(&e.view.tree, parsed, cursor).unwrap();
    Ok(XlmOutcome::of(e.read_reference(&reference, cursor)?))
}

fn rows(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let node = arg(e, call, 0)?;
    if is_array(e, node) {
        let cells = e.evaluate(node, cursor)?.cells;
        return Ok(match cells {
            Some(c) => XlmOutcome::of(XlmValue::of_int(c.len() as i64)),
            None => partial(spelled),
        });
    }
    if let Some((first, last)) = corners(e, node, cursor)? {
        return Ok(XlmOutcome::of(XlmValue::of_int(last.row - first.row + 1)));
    }
    Ok(partial(spelled))
}

fn counta(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let node = arg(e, call, 0)?;
    let Some(c) = corners(e, node, cursor)? else {
        return Ok(partial(spelled));
    };
    Ok(XlmOutcome::of(XlmValue::of_int(e.range_cells(&c).len() as i64)))
}
