//! A port of `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic`: the arithmetic the
//! machinery of a string array spells its numbers with: offsets, positions, rotation targets and
//! checksums.

use crate::scripts::base::NodeId;
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::values::{binary_op, Value, ValueError};

/// `EvaluationError`: raised where the text alone does not say what an expression, a call or a
/// string comes to. A failure noted on the tree (a `RecursionError` of the reference) is also
/// answered with it; the caller reads `tree.failed()` where that matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvaluationError;

/// The result of an evaluation.
pub type Evaluated<T> = Result<T, EvaluationError>;

/// A callback evaluating a call inside an arithmetic expression (`call` of `eval_arithmetic`).
pub type CallEvaluator<'a, 'c> = &'a mut (dyn FnMut(&mut JsTree, NodeId) -> Evaluated<f64> + 'c);

/// `arithmetic`: the number `operator` computes from two numbers, refusing an operator whose
/// result is no number, a power the engine approximates, and a division by zero.
pub fn arithmetic(tree: &mut JsTree, operator: &str, left: f64, right: f64) -> Evaluated<f64> {
    let Some(apply) = binary_op(operator) else { return Err(EvaluationError) };
    if operator == "/" && right == 0.0 {
        return Err(EvaluationError);
    }
    if !tree.enter(1) {
        return Err(EvaluationError);
    }
    let result = apply(tree, &Value::Number(left), &Value::Number(right));
    tree.leave(1);
    match result {
        Ok(Value::Number(value)) => Ok(value),
        Ok(_) => Err(EvaluationError),
        Err(ValueError::HostApproximated) => Err(EvaluationError),
        Err(_) => Err(EvaluationError),
    }
}

/// `eval_arithmetic`: evaluate a pure arithmetic expression to a float. Handles numeric literals,
/// unary `+`/`-`, binary operators, parenthesized expressions, and a call where `call` evaluates
/// one. Raises [`EvaluationError`] on any node that is not statically computable.
pub fn eval_arithmetic<'c>(tree: &mut JsTree, node: NodeId, call: Option<CallEvaluator<'_, 'c>>) -> Evaluated<f64> {
    if !tree.enter(1) {
        return Err(EvaluationError);
    }
    let result = eval_inner(tree, node, call);
    tree.leave(1);
    result
}

fn eval_inner<'c>(tree: &mut JsTree, node: NodeId, mut call: Option<CallEvaluator<'_, 'c>>) -> Evaluated<f64> {
    match tree.kind(node) {
        Js::NumericLiteral { value, .. } => return Ok(*value),
        Js::ParenthesizedExpression { expression: Some(inner), .. } => {
            let inner = *inner;
            return eval_arithmetic(tree, inner, call);
        }
        Js::UnaryExpression { operator, operand: Some(operand), .. } if operator == "-" || operator == "+" => {
            let negate = operator == "-";
            let operand = *operand;
            let value = eval_arithmetic(tree, operand, call)?;
            return Ok(if negate { -value } else { value });
        }
        Js::BinaryExpression { left: Some(left), operator, right: Some(right) } => {
            let (left, operator, right) = (*left, operator.clone(), *right);
            let left = eval_arithmetic(tree, left, call.as_mut().map(|c| &mut **c))?;
            let right = eval_arithmetic(tree, right, call)?;
            return arithmetic(tree, &operator, left, right);
        }
        Js::CallExpression { .. } => {
            if let Some(call) = call {
                return call(tree, node);
            }
        }
        _ => {}
    }
    Err(EvaluationError)
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::{json, Value as Json};

    use super::*;
    use crate::scripts::js::keys::testkit::{dec, on_big_stack, parse, rows, Index, Tally};

    /// A float of the vectors: its Python `repr` (read with `str::parse`, which reads every
    /// double back exactly; serde_json does not).
    pub(crate) fn float_in(value: &Json) -> f64 {
        let text = value.as_str().expect("a float as its repr");
        text.parse().unwrap_or_else(|_| panic!("not a float: {}", text))
    }

    /// The same float: equal values, or both NaN; the sign of a zero counts.
    pub(crate) fn same_float(a: f64, b: f64) -> bool {
        (a.is_nan() && b.is_nan()) || (a == b && a.is_sign_negative() == b.is_sign_negative())
    }

    fn number_out(expected: &Json, value: Evaluated<f64>) -> Json {
        match value {
            Err(_) => json!("error"),
            Ok(v) if expected != "error" && same_float(float_in(expected), v) => expected.clone(),
            Ok(v) => json!(format!("{:?}", v)),
        }
    }

    #[test]
    fn arithmetic_vectors() {
        on_big_stack(|| {
            let mut tally = Tally::new("stringarray arithmetic");
            for row in rows("scripts_djs_stringarray_arith") {
                let source = dec(&row["src"]);
                let Some((mut tree, root)) = parse(&source) else { continue };
                let index = Index::new(&tree, root);
                for item in row["nodes"].as_array().unwrap() {
                    let node = index.nodes[item[0].as_u64().unwrap() as usize];
                    tally.total += 1;
                    let got = number_out(&item[1], eval_arithmetic(&mut tree, node, None));
                    tally.check("eval", &json!([source, item[0]]), &item[1], &got);
                }
            }
            tally.finish();
        });
    }
}
