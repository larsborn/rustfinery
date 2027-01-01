//! Port of `evaluate.py`: the expression evaluator.

use std::rc::Rc;

use crate::excel::common::column_letters;
use crate::excel::formula::{Xl, XlBinaryOperator, XlUnaryOperator};
use crate::scripts::base::NodeId;

use super::engine::{XlmEngine, FRAME_LIMIT};
use super::pyops::{Raise, R};
use super::references::{resolve_reference, XlmCursor};
use super::values::{apply_binary, error_value, XlmData, XlmReference, XlmValue};

impl XlmEngine<'_> {
    /// `evaluate_expression` of an optional node.
    pub fn evaluate_opt(&mut self, node: Option<NodeId>, cursor: &XlmCursor) -> R<XlmValue> {
        match node {
            None => Ok(XlmValue::default()),
            Some(n) => self.evaluate(n, cursor),
        }
    }

    /// `evaluate_expression`.
    pub fn evaluate(&mut self, node: NodeId, cursor: &XlmCursor) -> R<XlmValue> {
        if self.frames + 1 > FRAME_LIMIT {
            return Err(Raise::Recursion);
        }
        self.frames += 1;
        let result = self.evaluate_inner(node, cursor);
        self.frames -= 1;
        result
    }

    fn evaluate_inner(&mut self, node: NodeId, cursor: &XlmCursor) -> R<XlmValue> {
        match self.kind(node).clone() {
            Xl::Number { value, .. } => Ok(XlmValue::new(XlmData::from_num(&value))),
            Xl::String { value } => Ok(XlmValue::new(XlmData::Str(value))),
            Xl::Boolean { value } => Ok(XlmValue::new(XlmData::Bool(value))),
            Xl::Error { value } => Ok(error_value(&value)),
            Xl::ParenExpression { operand } => self.evaluate_opt(operand, cursor),
            Xl::UnaryExpression { operator, operand } => self.evaluate_unary(operator, operand, cursor),
            Xl::BinaryExpression { left, operator, right } => {
                if operator == XlBinaryOperator::Range {
                    return self.framed(1, |e| e.evaluate_range(left, right, cursor));
                }
                let l = self.evaluate_opt(left, cursor)?;
                let l = self.scalar(l, cursor)?;
                let r = self.evaluate_opt(right, cursor)?;
                let r = self.scalar(r, cursor)?;
                // apply_binary, concat/_arithmetic, the XlmValue it builds (__init__,
                // __post_init__, _default_text, wrap_literal, is_number)
                self.probe(binary_peak(operator, &l, &r))?;
                Ok(apply_binary(operator, &l, &r))
            }
            Xl::A1Reference { .. } | Xl::R1C1Reference { .. } => {
                let reference = resolve_reference(&self.view.tree, node, cursor).unwrap();
                self.probe(2)?;
                self.read_reference(&reference, cursor)
            }
            Xl::DefinedName { name, sheet } => self.resolve_name(&name, sheet.as_deref(), cursor),
            Xl::FunctionCall { .. } => Ok(self.call(node, cursor, true)?.value),
            Xl::ArrayConstant { rows } => {
                // tuple(generator)
                let cells = self.c_framed(|e| {
                    e.framed(1, |e| {
                        let mut cells = Vec::new();
                        for row in rows {
                            for literal in row.0 {
                                cells.push(e.evaluate(literal, cursor)?);
                            }
                        }
                        Ok(cells)
                    })
                })?;
                Ok(XlmValue::make(XlmData::None, None, false, false, None, Some(Rc::new(cells)), false))
            }
            Xl::MissingArgument {} => Ok(XlmValue::default()),
            Xl::UnparsedFormula { text } => Ok(XlmValue::partial_of(XlmData::Str(text))),
        }
    }

    /// `_scalar`.
    pub fn scalar(&mut self, value: XlmValue, cursor: &XlmCursor) -> R<XlmValue> {
        if let Some(cells) = &value.cells {
            if cells.len() == 2 {
                let (first, second) = (&cells[0], &cells[1]);
                if first.reference.is_some() && first.reference == second.reference {
                    let reference = first.reference.clone().unwrap();
                    return self.framed(1, |e| e.read_reference(&reference, cursor));
                }
            }
        }
        Ok(value)
    }

    fn evaluate_unary(&mut self, operator: XlUnaryOperator, operand: Option<NodeId>, cursor: &XlmCursor) -> R<XlmValue> {
        let value = self.framed(1, |e| e.evaluate_opt(operand, cursor))?;
        let operand = self.scalar(value, cursor)?;
        match operator {
            XlUnaryOperator::Pos => Ok(operand),
            XlUnaryOperator::Percent => Ok(apply_binary(XlBinaryOperator::Div, &operand, &XlmValue::of_int(100))),
            XlUnaryOperator::Neg => {
                if operand.partial {
                    return Ok(XlmValue::partial_of(XlmData::Str(format!("-{}", operand.unwrap()))));
                }
                Ok(apply_binary(XlBinaryOperator::Sub, &XlmValue::of_int(0), &operand))
            }
        }
    }

    fn evaluate_range(&mut self, left: Option<NodeId>, right: Option<NodeId>, cursor: &XlmCursor) -> R<XlmValue> {
        let l = match left {
            Some(n) => self.node_reference(n, cursor)?,
            None => None,
        };
        let r = match right {
            Some(n) => self.node_reference(n, cursor)?,
            None => None,
        };
        match (l, r) {
            (Some(l), Some(r)) => Ok(XlmValue::make(
                XlmData::Str(format!("{}:{}", l.a1(), r.a1())),
                None,
                false,
                false,
                None,
                Some(Rc::new(vec![
                    XlmValue::make(XlmData::Str(cell_spelling(&l)), None, false, false, Some(l.clone()), None, false),
                    XlmValue::make(XlmData::Str(cell_spelling(&r)), None, false, false, Some(r.clone()), None, false),
                ])),
                false,
            )),
            _ => {
                let a = self.evaluate_opt(left, cursor)?;
                let b = self.evaluate_opt(right, cursor)?;
                Ok(apply_binary(XlBinaryOperator::Range, &a, &b))
            }
        }
    }
}

/// The deepest call `apply_binary` makes for complete operands of these types.
fn binary_peak(operator: XlBinaryOperator, left: &XlmValue, right: &XlmValue) -> usize {
    if left.partial || right.partial || left.error || right.error {
        return 0;
    }
    match operator {
        XlBinaryOperator::Concat => PEAK_CONCAT,
        XlBinaryOperator::Add | XlBinaryOperator::Sub | XlBinaryOperator::Mul | XlBinaryOperator::Div | XlBinaryOperator::Pow => PEAK_ARITH,
        _ => 0,
    }
}

const PEAK_CONCAT: usize = 7;
const PEAK_ARITH: usize = 0;

fn cell_spelling(reference: &XlmReference) -> String {
    format!("{}{}", column_letters(reference.col), reference.row)
}
