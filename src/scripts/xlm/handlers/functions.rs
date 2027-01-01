//! Port of `handlers/functions.py`: numeric and logic commands.

use num_bigint::BigInt;
use num_traits::{FromPrimitive, Zero};

use crate::scripts::base::NodeId;

use super::super::engine::XlmEngine;
use super::super::pyops::{self, Rounding, R};
use super::super::references::XlmCursor;
use super::super::trace::XlmStatus;
use super::super::values::{condition, error_outcome, is_number, wrap_str, XlmData, XlmOutcome, XlmValue};
use super::{eval_arg, is_missing, partial, Handler};

const NOW_STEP: i64 = 2;
const ISERROR_REPEAT_LIMIT: i64 = 10;

const ROMAN: &[(&str, i64)] = &[
    ("M", 1000),
    ("CM", 900),
    ("D", 500),
    ("CD", 400),
    ("C", 100),
    ("XC", 90),
    ("L", 50),
    ("XL", 40),
    ("X", 10),
    ("IX", 9),
    ("V", 5),
    ("IV", 4),
    ("I", 1),
];

pub fn handler(name: &str) -> Option<Handler> {
    Some(match name {
        "ABS" => abs,
        "AND" => and,
        "COUNT" => count,
        "DAY" => day,
        "FACT" => fact,
        "INT" => int,
        "ISERROR" => iserror,
        "ISNUMBER" => isnumber,
        "MAX" => max,
        "MIN" => min,
        "MOD" => mod_,
        "NOT" => not,
        "NOW" => now,
        "OR" => or,
        "PRODUCT" => product,
        "QUOTIENT" => quotient,
        "RAND" => rand,
        "RANDBETWEEN" => randbetween,
        "ROUND" => round,
        "ROUNDUP" => roundup,
        "SQRT" => sqrt,
        "SUM" => sum,
        "SUMPRODUCT" => product,
        "SUMXMY2" => sumxmy2,
        "TRUNC" => trunc,
        "VALUE" => value,
        "_xlfn.ARABIC" => arabic,
        _ => return None,
    })
}

fn from_roman(spelled: &[char]) -> Option<i64> {
    let mut result: i64 = 0;
    let mut position = 0usize;
    for (numeral, value) in ROMAN {
        let n: Vec<char> = numeral.chars().collect();
        while position + n.len() <= spelled.len() && spelled[position..position + n.len()] == n[..] {
            result += value;
            position += n.len();
        }
    }
    if position != spelled.len() {
        return None;
    }
    Some(result)
}

fn numeric(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, index: usize) -> R<Option<XlmValue>> {
    e.framed(1, |e| numeric_inner(e, call, cursor, index))
}

fn numeric_inner(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, index: usize) -> R<Option<XlmValue>> {
    let args = e.args(call);
    if args.len() <= index {
        return Ok(None);
    }
    let argument = e.evaluate(args[index], cursor)?;
    if argument.partial || !is_number(&argument.value) {
        return Ok(None);
    }
    Ok(Some(argument))
}

fn round_to_digits(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, rounding: Rounding) -> R<XlmOutcome> {
    e.framed(1, |e| round_to_digits_inner(e, call, cursor, rounding))
}

fn round_to_digits_inner(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, rounding: Rounding) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let Some(number) = numeric(e, call, cursor, 0)? else {
        return Ok(partial(spelled));
    };
    let mut digits: i64 = 0;
    let args = e.args(call);
    if args.len() > 1 && !is_missing(e, args[1]) {
        let Some(count) = numeric(e, call, cursor, 1)? else {
            return Ok(partial(spelled));
        };
        digits = count.value.int_float_i64()?;
    }
    match pyops::rounded(number.value.to_float()?, digits, rounding) {
        None => Ok(partial(spelled)),
        Some(result) => Ok(XlmOutcome::of(XlmValue::of_float(result))),
    }
}

fn abs(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let Some(argument) = numeric(e, call, cursor, 0)? else {
        return Ok(partial(e.spell(call)?));
    };
    if let XlmData::Bool(b) = argument.value {
        return Ok(XlmOutcome::of(XlmValue::of_int(b as i64)));
    }
    Ok(XlmOutcome::of(XlmValue::of_float(argument.value.to_float()?.abs())))
}

fn int(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let Some(argument) = numeric(e, call, cursor, 0)? else {
        return Ok(partial(e.spell(call)?));
    };
    Ok(XlmOutcome::of(XlmValue::new(XlmData::Int(pyops::floor_int(argument.value.to_float()?)?))))
}

fn sqrt(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let Some(argument) = numeric(e, call, cursor, 0)? else {
        return Ok(partial(e.spell(call)?));
    };
    let f = argument.value.to_float()?;
    if f < 0.0 {
        return Ok(partial(e.spell(call)?));
    }
    Ok(XlmOutcome::of(XlmValue::of_float(f.sqrt())))
}

fn trunc(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    round_to_digits(e, call, cursor, Rounding::Down)
}

fn round(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    round_to_digits(e, call, cursor, Rounding::HalfUp)
}

fn roundup(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    round_to_digits(e, call, cursor, Rounding::Up)
}

fn value(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let argument = eval_arg(e, call, 0, cursor)?;
    if !argument.partial && is_number(&argument.value) {
        let number = argument.value.to_float()?;
        if pyops::is_integer(number) {
            return Ok(XlmOutcome::of(XlmValue::of_int(BigInt::from_f64(number).unwrap_or_else(BigInt::zero))));
        }
        return Ok(XlmOutcome::of(XlmValue::of_float(number)));
    }
    if argument.partial {
        return Ok(partial(spelled));
    }
    Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::int(0), spelled), XlmStatus::Error))
}

fn pair(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<Option<(XlmValue, XlmValue)>> {
    e.framed(1, |e| pair_inner(e, call, cursor))
}

fn pair_inner(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<Option<(XlmValue, XlmValue)>> {
    let args = e.args(call);
    if args.len() < 2 {
        return Ok(None);
    }
    let left = e.evaluate(args[0], cursor)?;
    let right = e.evaluate(args[1], cursor)?;
    if left.partial || right.partial || !is_number(&left.value) || !is_number(&right.value) {
        return Ok(None);
    }
    Ok(Some((left, right)))
}

fn mod_(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let Some((l, r)) = pair(e, call, cursor)? else {
        return Ok(partial(spelled));
    };
    match pyops::float_mod(l.value.to_float()?, r.value.to_float()?) {
        None => Ok(partial(spelled)),
        Some(m) => Ok(XlmOutcome::of(XlmValue::of_float(m))),
    }
}

fn fact(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let Some(argument) = numeric(e, call, cursor, 0)? else {
        return Ok(partial(spelled));
    };
    let number = argument.value.to_float()?;
    if number < 0.0 {
        return Ok(partial(spelled));
    }
    let whole = number.trunc();
    if whole > 170.0 {
        return Ok(partial(spelled));
    }
    let mut f = BigInt::from(1);
    for k in 2..=(whole as u64) {
        f *= k;
    }
    Ok(XlmOutcome::of(XlmValue::of_float(pyops::int_to_float(&f)?)))
}

fn rand(e: &mut XlmEngine<'_>, _call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    let r = e.random.random();
    Ok(XlmOutcome::of(XlmValue::of_float(r)))
}

fn fold_numbers(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, start: f64, multiply: bool) -> R<XlmOutcome> {
    e.framed(1, |e| fold_numbers_inner(e, call, cursor, start, multiply))
}

fn fold_numbers_inner(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, start: f64, multiply: bool) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let mut total = start;
    let args = e.args(call);
    for node in &args {
        let argument = e.evaluate(*node, cursor)?;
        if argument.partial || !is_number(&argument.value) {
            return Ok(partial(spelled));
        }
        let x = argument.value.to_float()?;
        total = if multiply { total * x } else { total + x };
    }
    if args.is_empty() || !total.is_finite() {
        return Ok(partial(spelled));
    }
    Ok(XlmOutcome::of(XlmValue::of_float(total)))
}

fn product(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    fold_numbers(e, call, cursor, 1.0, true)
}

fn sum(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    fold_numbers(e, call, cursor, 0.0, false)
}

fn sumxmy2(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let Some((l, r)) = pair(e, call, cursor)? else {
        return Ok(partial(spelled));
    };
    let d = l.value.to_float()? - r.value.to_float()?;
    let result = d * d;
    if !result.is_finite() {
        return Ok(partial(spelled));
    }
    Ok(XlmOutcome::of(XlmValue::of_float(result)))
}

fn randbetween(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let Some((l, r)) = pair(e, call, cursor)? else {
        return Ok(partial(spelled));
    };
    let a = l.value.int_float()?;
    let b = r.value.int_float()?;
    match e.random.randint(&a, &b) {
        None => Ok(partial(spelled)),
        Some(v) => Ok(XlmOutcome::of(XlmValue::new(XlmData::Int(v)))),
    }
}

fn quotient(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let Some((l, r)) = pair(e, call, cursor)? else {
        return Ok(partial(spelled));
    };
    let b = r.value.to_float()?;
    if b == 0.0 {
        return Ok(partial(spelled));
    }
    let q = l.value.to_float()? / b;
    if !q.is_finite() {
        return Ok(partial(spelled));
    }
    Ok(XlmOutcome::of(XlmValue::new(XlmData::Int(pyops::float_to_int(q)?))))
}

fn extreme(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, maximum: bool) -> R<XlmOutcome> {
    e.framed(1, |e| extreme_inner(e, call, cursor, maximum))
}

fn extreme_inner(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, maximum: bool) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let mut numbers: Vec<f64> = Vec::new();
    for node in e.args(call) {
        let argument = e.evaluate(node, cursor)?;
        if argument.partial || !is_number(&argument.value) {
            return Ok(partial(spelled));
        }
        numbers.push(argument.value.to_float()?);
    }
    if numbers.is_empty() {
        return Ok(partial(spelled));
    }
    let mut best = numbers[0];
    for x in &numbers[1..] {
        if (maximum && *x > best) || (!maximum && *x < best) {
            best = *x;
        }
    }
    Ok(XlmOutcome::of(XlmValue::of_float(best)))
}

fn max(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    extreme(e, call, cursor, true)
}

fn min(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    extreme(e, call, cursor, false)
}

fn logic(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, conjunction: bool) -> R<XlmOutcome> {
    let mut value = conjunction;
    let mut failure: Option<XlmValue> = None;
    for node in e.args(call) {
        let argument = e.evaluate(node, cursor)?;
        if argument.partial {
            return Ok(XlmOutcome::of(XlmValue::with_partial(XlmData::Bool(false), true)));
        }
        match condition(&argument) {
            Err(t) => {
                if failure.is_none() {
                    failure = Some(t);
                }
            }
            Ok(t) => {
                if conjunction && !t {
                    value = false;
                } else if !conjunction && t {
                    value = true;
                }
            }
        }
    }
    if let Some(f) = failure {
        return Ok(XlmOutcome::of(f));
    }
    Ok(XlmOutcome::of(XlmValue::of_bool(value)))
}

fn and(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    logic(e, call, cursor, true)
}

fn or(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    logic(e, call, cursor, false)
}

fn not(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let argument = eval_arg(e, call, 0, cursor)?;
    if argument.partial {
        return Ok(XlmOutcome::of(XlmValue::with_partial(XlmData::Bool(true), true)));
    }
    match condition(&argument) {
        Err(t) => Ok(error_outcome(t, None, false)),
        Ok(t) => Ok(XlmOutcome::of(XlmValue::of_bool(!t))),
    }
}

fn isnumber(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let argument = eval_arg(e, call, 0, cursor)?;
    if argument.partial {
        return Ok(XlmOutcome::of(XlmValue::partial_texted(
            XlmData::Bool(true),
            format!("ISNUMBER({})", argument.text),
        )));
    }
    let b = matches!(argument.value, XlmData::Int(_) | XlmData::Float(_));
    Ok(XlmOutcome::of(XlmValue::of_bool(b)))
}

fn iserror(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let argument = eval_arg(e, call, 0, cursor)?;
    let mut result = argument.value == XlmData::None || argument.error;
    match &e.iserror_at {
        None => {
            e.iserror_flag = result;
            e.iserror_at = Some(cursor.clone());
            e.iserror_repeats = 1;
        }
        Some(at) if at == cursor => {
            if e.iserror_flag != result {
                e.iserror_flag = result;
                e.iserror_repeats = 1;
            } else if e.iserror_repeats < ISERROR_REPEAT_LIMIT {
                e.iserror_repeats += 1;
            } else {
                result = !result;
                e.iserror_at = None;
            }
        }
        Some(_) => {}
    }
    Ok(XlmOutcome::of(XlmValue::texted(
        XlmData::Bool(result),
        format!("ISERROR({})", wrap_str(&argument.unwrap(), false)),
    )))
}

fn count(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let mut total: i64 = 0;
    for node in e.args(call) {
        let mut corners = e.range_corners(node, cursor)?;
        if corners.is_none() && super::super::references::is_reference(&e.view.tree, node) {
            if let Some(reference) = e.node_reference(node, cursor)? {
                corners = Some((reference.clone(), reference));
            }
        }
        if let Some(corners) = corners {
            for reference in e.range_cells(&corners) {
                let value = e.read_reference(&reference, cursor)?;
                if value.partial {
                    return Ok(partial(spelled));
                }
                if !value.error && !matches!(value.value, XlmData::Str(_) | XlmData::Bool(_)) && is_number(&value.value) {
                    total += 1;
                }
            }
            continue;
        }
        if is_missing(e, node) {
            continue;
        }
        let argument = e.evaluate(node, cursor)?;
        if argument.partial {
            return Ok(partial(spelled));
        }
        if !argument.error && is_number(&argument.value) {
            total += 1;
        }
    }
    Ok(XlmOutcome::of(XlmValue::of_int(total)))
}

fn day(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    if e.day >= 0 {
        let text = e.day.to_string();
        return Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(text.clone()), text)));
    }
    let argument = eval_arg(e, call, 0, cursor)?;
    if argument.partial {
        return Ok(partial(spelled));
    }
    if argument.date {
        let d = super::super::guess::guess_day(e);
        e.day = d;
        let text = d.to_string();
        return Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(text.clone()), text)));
    }
    if is_number(&argument.value) {
        return Ok(XlmOutcome::with_status(
            XlmValue::texted(XlmData::int(0), "DAY(Serial Date)"),
            XlmStatus::NotImplemented,
        ));
    }
    Ok(partial(spelled))
}

fn now(e: &mut XlmEngine<'_>, _call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    use crate::excel::common::{datetime_to_serial, Serial, SerialDate};
    let moment = chrono::Local::now().naive_local() + chrono::Duration::seconds(e.now_count * NOW_STEP);
    e.now_count += 1;
    let value = match datetime_to_serial(SerialDate::DateTime(moment), false) {
        Serial::Int(i) => XlmData::int(i),
        Serial::Float(f) => XlmData::Float(f),
    };
    Ok(XlmOutcome::of(XlmValue::new(value)))
}

fn arabic(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let argument = eval_arg(e, call, 0, cursor)?;
    if argument.partial {
        return Ok(partial(spelled));
    }
    let upper: Vec<char> = crate::scripts::base::pystr::upper(&argument.unwrap()).chars().collect();
    match from_roman(&upper) {
        None => Ok(partial(spelled)),
        Some(v) => Ok(XlmOutcome::of(XlmValue::of_int(v))),
    }
}
