//! Port of `handlers/control.py`: jumps, branches, blocks, loops, returns.

use std::rc::Rc;

use crate::excel::formula::Xl;
use crate::scripts::base::NodeId;

use super::super::blocks::XlmBlock;
use super::super::engine::XlmEngine;
use super::super::pyops::R;
use super::super::references::{XlmArrival, XlmCursor, XlmFrame, XlmLoop};
use super::super::trace::XlmStatus;
use super::super::values::{condition, error_outcome, XlmData, XlmOutcome, XlmReference, XlmValue};
use super::{arg, eval_arg, is_missing, Handler};

pub fn handler(name: &str) -> Option<Handler> {
    Some(match name {
        "CLOSE" => halt,
        "ELSE" => else_,
        "ELSE.IF" => else_if,
        "END.IF" => end_if,
        "FOR.CELL" => for_cell,
        "GOTO" => goto,
        "HALT" => halt,
        "IF" => if_,
        "NEXT" => next,
        "OFFSET" => offset,
        "ON.TIME" => on_time,
        "RETURN" => return_,
        "RUN" => run,
        "WHILE" => while_,
        _ => return None,
    })
}

fn zero(text: String) -> XlmValue {
    XlmValue::texted(XlmData::int(0), text)
}

fn on_macrosheet(e: &XlmEngine<'_>, r: &Option<XlmReference>) -> Option<XlmReference> {
    let r = r.as_ref()?;
    let sheet = r.sheet.as_deref()?;
    if e.view.is_macrosheet(sheet) {
        Some(r.clone())
    } else {
        None
    }
}

fn goto(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let reference = e.argument_reference(call, 0, cursor)?;
    let Some(reference) = on_macrosheet(e, &reference) else {
        return Ok(XlmOutcome::with_status(zero(spelled), XlmStatus::Error));
    };
    Ok(XlmOutcome::jumping(zero(spelled), e.anchor(&reference)))
}

fn run(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let args = e.args(call);
    if !(1..=2).contains(&args.len()) {
        return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::int(1), spelled), XlmStatus::Error));
    }
    let reference = e.argument_reference(call, 0, cursor)?;
    let Some(reference) = on_macrosheet(e, &reference) else {
        return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::int(1), spelled), XlmStatus::Error));
    };
    let mut text = format!("RUN({})", reference.a1());
    if args.len() == 2 {
        text = format!("RUN({}, {})", reference.a1(), e.spell(args[1])?);
    }
    Ok(XlmOutcome::jumping(zero(text), e.anchor(&reference)))
}

fn first_marker(block: &Option<Rc<XlmBlock>>) -> Option<i64> {
    let block = block.as_ref()?;
    match block.markers.first() {
        Some(m) => Some(*m),
        None => block.end_row,
    }
}

fn next_marker(block: &Option<Rc<XlmBlock>>, row: i64) -> Option<i64> {
    let block = block.as_ref()?;
    for marker in &block.markers {
        if *marker > row {
            return Some(*marker);
        }
    }
    block.end_row
}

fn marker_jump(e: &mut XlmEngine<'_>, cursor: &XlmCursor, block: &Option<Rc<XlmBlock>>, row: Option<i64>) -> Option<XlmCursor> {
    let row = row?;
    if let Some(b) = block {
        if Some(row) == b.end_row {
            e.indent_level += 1;
        }
    }
    e.anchor(&XlmReference::new(Some(cursor.sheet.clone()), row, cursor.col))
}

fn run_block_head(
    e: &mut XlmEngine<'_>,
    call: NodeId,
    spelled: String,
    cursor: &XlmCursor,
    block: Option<Rc<XlmBlock>>,
    marker: Option<i64>,
) -> R<XlmOutcome> {
    let test = e.framed(1, |e| eval_arg(e, call, 0, cursor))?;
    if test.partial {
        if let Some(marker) = marker {
            let mut false_indent = e.indent_level;
            if let Some(b) = &block {
                if Some(marker) == b.end_row {
                    false_indent += 1;
                }
            }
            let snapshot = Rc::new(e.snapshot());
            e.branch_stack.push(XlmFrame {
                cursor: XlmCursor::new(cursor.sheet.clone(), marker, cursor.col),
                branch: None,
                snapshot: Some(snapshot),
                indent: false_indent,
                desc: "[FALSE]",
            });
        }
        if let Some(body) = e.next_formula_cell(cursor) {
            let indent = e.indent_level + 1;
            e.branch_stack.push(XlmFrame { cursor: body, branch: None, snapshot: None, indent, desc: "[TRUE]" });
        }
        return Ok(XlmOutcome::with_status(zero(spelled), XlmStatus::FullBranching));
    }
    match condition(&test) {
        Err(truth) => Ok(error_outcome(truth, Some(spelled), true)),
        Ok(true) => {
            e.indent_level += 1;
            Ok(XlmOutcome::of(zero(spelled)))
        }
        Ok(false) => {
            let jump = marker_jump(e, cursor, &block, marker);
            Ok(XlmOutcome::jumping(zero(spelled), jump))
        }
    }
}

fn skip_to_block_end(e: &mut XlmEngine<'_>, cursor: &XlmCursor, block: &Option<Rc<XlmBlock>>, text: &str) -> XlmOutcome {
    e.indent_level = (e.indent_level - 1).max(0);
    e.indent_current_line = true;
    let end = block.as_ref().and_then(|b| b.end_row);
    let Some(end) = end else {
        return XlmOutcome::of(zero(text.to_string()));
    };
    e.indent_level += 1;
    let jump = e.anchor(&XlmReference::new(Some(cursor.sheet.clone()), end, cursor.col));
    XlmOutcome::jumping(zero(text.to_string()), jump)
}

fn if_(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    if e.branch_stack.iter().any(|f| f.cursor == *cursor) {
        return Ok(XlmOutcome::with_status(zero(format!("[[LOOP]]: {}", spelled)), XlmStatus::End));
    }
    let args = e.args(call);
    let count = args.len();
    if count == 1 {
        let block = e.column_blocks(cursor).get(&cursor.row).cloned();
        let marker = first_marker(&block);
        return run_block_head(e, call, spelled, cursor, block, marker);
    }
    if count != 2 && count != 3 {
        return Ok(XlmOutcome::of(zero(spelled)));
    }
    let test = e.evaluate(args[0], cursor)?;
    if test.partial {
        let false_branch = if count == 3 { args[2] } else { e.add_node(Xl::Boolean { value: false }) };
        let snapshot = Rc::new(e.snapshot());
        let indent = e.indent_level;
        e.branch_stack.push(XlmFrame {
            cursor: cursor.clone(),
            branch: Some(false_branch),
            snapshot: Some(snapshot),
            indent,
            desc: "[FALSE]",
        });
        e.branch_stack.push(XlmFrame { cursor: cursor.clone(), branch: Some(args[1]), snapshot: None, indent, desc: "[TRUE]" });
        return Ok(XlmOutcome::with_status(zero(spelled), XlmStatus::FullBranching));
    }
    let (branch, desc) = match condition(&test) {
        Err(truth) => return Ok(error_outcome(truth, None, false)),
        Ok(true) => (args[1], "[TRUE]"),
        Ok(false) if count == 3 => (args[2], "[FALSE]"),
        Ok(false) => return Ok(XlmOutcome::of(XlmValue::texted(XlmData::Bool(false), spelled))),
    };
    if is_missing(e, branch) {
        return Ok(XlmOutcome::of(zero(spelled)));
    }
    let indent = e.indent_level;
    e.branch_stack.push(XlmFrame { cursor: cursor.clone(), branch: Some(branch), snapshot: None, indent, desc });
    Ok(XlmOutcome::with_status(zero(spelled), XlmStatus::Branching))
}

/// `_if_value`: the `IF` an expression reads.
pub fn if_value(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let args = e.args(call);
    if args.is_empty() {
        return Ok(super::partial(spelled));
    }
    let test = e.evaluate(args[0], cursor)?;
    if test.partial {
        return Ok(super::partial(spelled));
    }
    let truth = match condition(&test) {
        Err(t) => return Ok(error_outcome(t, None, false)),
        Ok(t) => t,
    };
    let index = if truth { 1 } else { 2 };
    if index >= args.len() {
        return Ok(XlmOutcome::of(XlmValue::of_bool(false)));
    }
    let branch = args[index];
    if is_missing(e, branch) {
        return Ok(XlmOutcome::of(XlmValue::of_int(0)));
    }
    Ok(XlmOutcome::of(e.evaluate(branch, cursor)?))
}

fn end_if(e: &mut XlmEngine<'_>, _call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    e.indent_level = (e.indent_level - 1).max(0);
    e.indent_current_line = true;
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::str("END.IF"), "END.IF")))
}

fn arm_arrival(a: XlmArrival) -> bool {
    matches!(a, XlmArrival::Jump | XlmArrival::Replay)
}

fn else_(e: &mut XlmEngine<'_>, _call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    if arm_arrival(e.arrival) {
        e.indent_level += 1;
        return Ok(XlmOutcome::of(zero("ELSE".into())));
    }
    let block = e.column_blocks(cursor).get(&cursor.row).cloned();
    Ok(skip_to_block_end(e, cursor, &block, "ELSE"))
}

fn else_if(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let block = e.column_blocks(cursor).get(&cursor.row).cloned();
    if !arm_arrival(e.arrival) || e.args(call).is_empty() {
        return Ok(skip_to_block_end(e, cursor, &block, "ELSE.IF"));
    }
    let marker = next_marker(&block, cursor.row);
    run_block_head(e, call, "ELSE.IF".into(), cursor, block, marker)
}

fn skipped_loop(e: &mut XlmEngine<'_>, cursor: &XlmCursor) -> XlmOutcome {
    let base = e.indent_level;
    e.while_stack.push(XlmLoop::new(cursor.clone(), false, None, base));
    e.indent_level += 1;
    XlmOutcome::with_status(XlmValue::partial_texted(XlmData::int(0), ""), XlmStatus::Ignored)
}

fn while_(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    if e.ignore_processing() {
        return Ok(skipped_loop(e, cursor));
    }
    let spelled = e.spell(call)?;
    let test = eval_arg(e, call, 0, cursor)?;
    let mut lp = XlmLoop::new(cursor.clone(), false, None, e.indent_level);
    let mut text = spelled.clone();
    if !test.partial {
        match condition(&test) {
            Err(truth) => return Ok(error_outcome(truth, Some(spelled), true)),
            Ok(true) => {
                lp.holds = true;
                text = format!("{} -> [TRUE]", spelled);
            }
            Ok(false) => {}
        }
    }
    e.while_stack.push(lp);
    e.indent_level += 1;
    Ok(XlmOutcome::of(zero(text)))
}

fn for_cell(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    if e.ignore_processing() {
        return Ok(skipped_loop(e, cursor));
    }
    let spelled = e.spell(call)?;
    let variable = eval_arg(e, call, 0, cursor)?;
    let range = arg(e, call, 1)?;
    let corners = e.range_corners(range, cursor)?;
    let args = e.args(call);
    if args.len() >= 3 {
        e.evaluate(args[2], cursor)?;
    }
    let top_matches = e.while_stack.last().is_some_and(|l| l.cursor == *cursor);
    if !top_matches {
        let cells = match &corners {
            Some(c) => e.range_cells(c),
            None => Vec::new(),
        };
        let base = e.indent_level;
        e.while_stack.push(XlmLoop::new(cursor.clone(), true, Some(Rc::new(cells)), base));
    }
    let reference = e.while_stack.last_mut().unwrap().advance();
    match reference {
        None => e.while_stack.last_mut().unwrap().holds = false,
        Some(reference) => {
            let sheet = reference.sheet.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| cursor.sheet.clone());
            let node = e.add_node(Xl::A1Reference {
                sheets: Some(vec![sheet]),
                row: reference.row,
                col: reference.col,
                relative_row: false,
                relative_col: false,
            });
            let name = crate::scripts::base::pystr::lower(&variable.unwrap());
            e.assign_name(&name, Some(node), cursor);
        }
    }
    e.indent_level += 1;
    Ok(XlmOutcome::of(zero(spelled)))
}

fn next(e: &mut XlmEngine<'_>, _call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    let Some(top) = e.while_stack.pop() else {
        return Ok(XlmOutcome::with_status(zero("NEXT".into()), XlmStatus::Ignored));
    };
    e.indent_level = top.base;
    e.indent_current_line = true;
    if !top.holds {
        return Ok(XlmOutcome::with_status(zero("NEXT".into()), XlmStatus::Ignored));
    }
    let jump = top.cursor.clone();
    if top.cells.is_some() {
        e.while_stack.push(top);
    }
    Ok(XlmOutcome::jumping(zero("NEXT".into()), Some(jump)))
}

fn return_(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let args = e.args(call);
    let value = if let Some(first) = args.first() { e.evaluate(*first, cursor)? } else { XlmValue::default() };
    let (jump, ended) = e.return_value(value.clone());
    let text = if value.text.is_empty() { "RETURN()".to_string() } else { value.text.clone() };
    let arrival = if jump.is_some() { Some(XlmArrival::Fall) } else { None };
    Ok(XlmOutcome {
        value: XlmValue::texted(value.value.clone(), text),
        jump,
        status: if ended { Some(XlmStatus::End) } else { None },
        halts: false,
        arrival,
    })
}

fn halt(e: &mut XlmEngine<'_>, call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    e.indent_level = (e.indent_level - 1).max(0);
    let spelled = e.spell(call)?;
    Ok(XlmOutcome {
        value: XlmValue::texted(XlmData::Str(spelled.clone()), spelled),
        status: Some(XlmStatus::End),
        halts: true,
        ..XlmOutcome::default()
    })
}

fn offset(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let base = e.argument_reference(call, 0, cursor)?;
    let args = e.args(call);
    if let Some(base) = base {
        if args.len() >= 3 {
            let rows = e.evaluate(args[1], cursor)?;
            let cols = e.evaluate(args[2], cursor)?;
            if !rows.partial && !cols.partial {
                let dr = XlmData::Str(rows.value.py_str()).int_float_i64()?;
                let dc = XlmData::Str(cols.value.py_str()).int_float_i64()?;
                let reference = XlmReference::new(base.sheet.clone(), base.row + dr, base.col + dc);
                let value = XlmValue::make(
                    XlmData::Ref(reference.clone()),
                    Some(spelled),
                    false,
                    false,
                    Some(reference.clone()),
                    None,
                    false,
                );
                return Ok(XlmOutcome::jumping(value, e.anchor(&reference)));
            }
        }
    }
    Ok(super::partial(spelled))
}

fn on_time(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let args = e.args(call);
    if args.len() != 2 {
        return Ok(XlmOutcome::with_status(zero(spelled), XlmStatus::Error));
    }
    e.evaluate(args[0], cursor)?;
    let reference = e.argument_reference(call, 1, cursor)?;
    let Some(reference) = on_macrosheet(e, &reference) else {
        return Ok(XlmOutcome::with_status(zero(spelled), XlmStatus::Error));
    };
    Ok(XlmOutcome::jumping(zero(spelled), e.anchor(&reference)))
}
