//! Port of `handlers/strings.py`: characters, lengths, slices and searches.

use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;

use super::super::engine::XlmEngine;
use super::super::pyops::R;
use super::super::references::XlmCursor;
use super::super::values::{ansi_bytes, error_value, is_number, is_number_str, wrap_str, XlmData, XlmOutcome, XlmValue};
use super::{eval_arg, is_missing, partial, Handler};

pub fn handler(name: &str) -> Option<Handler> {
    Some(match name {
        "CHAR" => char_,
        "CODE" => code,
        "CONCATENATE" => concatenate,
        "LEN" => len,
        "MID" => mid,
        "SEARCH" => search,
        "T" => t,
        "TEXT" => text,
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Tok {
    Lit(char),
    Any,
    Star,
}

/// `_wildcard_pattern` as tokens.
fn wildcard_tokens(pattern: &str) -> Vec<Tok> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::new();
    let mut k = 0;
    while k < chars.len() {
        let c = chars[k];
        if c == '~' && k + 1 < chars.len() && matches!(chars[k + 1], '?' | '*' | '~') {
            out.push(Tok::Lit(chars[k + 1]));
            k += 2;
            continue;
        }
        out.push(match c {
            '?' => Tok::Any,
            '*' => Tok::Star,
            other => Tok::Lit(other),
        });
        k += 1;
    }
    out
}

fn fold(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(l), None) => l,
        _ => c,
    }
}

fn same(a: char, b: char) -> bool {
    a == b || fold(a) == fold(b)
}

fn segment_at(segment: &[Tok], text: &[char], at: usize) -> bool {
    if at + segment.len() > text.len() {
        return false;
    }
    segment.iter().zip(&text[at..]).all(|(t, c)| match t {
        Tok::Any => true,
        Tok::Lit(l) => same(*l, *c),
        Tok::Star => true,
    })
}

/// Whether the pattern matches a prefix of `text[at..]`.
fn prefix_match(tokens: &[Tok], text: &[char], at: usize) -> bool {
    let segments: Vec<&[Tok]> = tokens.split(|t| *t == Tok::Star).collect();
    if !segment_at(segments[0], text, at) {
        return false;
    }
    let mut position = at + segments[0].len();
    for segment in &segments[1..] {
        let mut found = None;
        let mut p = position;
        while p + segment.len() <= text.len() {
            if segment_at(segment, text, p) {
                found = Some(p);
                break;
            }
            p += 1;
        }
        match found {
            Some(p) => position = p + segment.len(),
            None => return false,
        }
    }
    true
}

fn char_(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let argument = eval_arg(e, call, 0, cursor)?;
    if argument.partial {
        return Ok(XlmOutcome::of(XlmValue::partial_of(XlmData::Str(format!("CHAR({})", argument.text)))));
    }
    if !is_number(&argument.value) {
        return Ok(partial(spelled));
    }
    let number = argument.value.to_float()?;
    if !(1.0..=255.0).contains(&number) {
        e.char_errors += 1;
        return Ok(XlmOutcome::of(error_value("#VALUE!")));
    }
    let character = char::from_u32(number as u32).unwrap().to_string();
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(character.clone()), character)))
}

fn code(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let argument = eval_arg(e, call, 0, cursor)?;
    if argument.partial {
        return Ok(partial(spelled));
    }
    let unwrapped = argument.unwrap();
    let Some(first) = unwrapped.chars().next() else {
        return Ok(XlmOutcome::of(XlmValue::of_int(0)));
    };
    Ok(XlmOutcome::of(XlmValue::of_int(ansi_bytes(&first.to_string())[0] as i64)))
}

fn concatenate(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    // ''.join(generator): the generator runs inside a C call, one frame deeper
    let args = e.args(call);
    let joined = e.c_framed(|e| {
        e.framed(1, |e| {
            let mut joined = String::new();
            for node in args {
                joined.push_str(&e.evaluate(node, cursor)?.unwrap());
            }
            Ok(joined)
        })
    })?;
    Ok(XlmOutcome::of(XlmValue::of_str(joined)))
}

fn len(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let argument = eval_arg(e, call, 0, cursor)?;
    if argument.partial {
        return Ok(partial(spelled));
    }
    Ok(XlmOutcome::of(XlmValue::of_int(pystr::len(&argument.unwrap()) as i64)))
}

fn mid(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let text = eval_arg(e, call, 0, cursor)?;
    let base = eval_arg(e, call, 1, cursor)?;
    let length = eval_arg(e, call, 2, cursor)?;
    if !text.partial && !base.partial && !length.partial && is_number(&base.value) && is_number(&length.value) {
        let start = base.value.int_float_i64()? - 1;
        let count = length.value.int_float_i64()?;
        if start < 0 || count < 0 {
            return Ok(XlmOutcome::of(error_value("#VALUE!")));
        }
        let unwrapped = text.unwrap();
        let n = pystr::len(&unwrapped) as i64;
        let a = start.min(n) as usize;
        let b = start.saturating_add(count).min(n) as usize;
        let result = if a < b { pystr::slice(&unwrapped, a, b).to_string() } else { String::new() };
        return Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(result.clone()), result)));
    }
    let mut fragments = Vec::new();
    for node in e.args(call) {
        fragments.push(e.spell(node)?);
    }
    Ok(XlmOutcome::of(XlmValue::partial_of(XlmData::Str(format!("MID({})", fragments.join(","))))))
}

fn search(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let needle = eval_arg(e, call, 0, cursor)?;
    let haystack = eval_arg(e, call, 1, cursor)?;
    let mut start = XlmValue::of_int(1);
    let args = e.args(call);
    if args.len() > 2 && !is_missing(e, args[2]) {
        start = e.evaluate(args[2], cursor)?;
    }
    if needle.partial || haystack.partial || start.partial {
        return Ok(XlmOutcome::of(XlmValue::partial_texted(
            XlmData::int(0),
            format!("SEARCH({},{})", needle.text, haystack.text),
        )));
    }
    for argument in [&needle, &haystack, &start] {
        if argument.error {
            return Ok(XlmOutcome::of(argument.clone()));
        }
    }
    let within: Vec<char> = haystack.unwrap().chars().collect();
    if !is_number(&start.value) {
        return Ok(XlmOutcome::of(error_value("#VALUE!")));
    }
    let s = start.value.to_float()?;
    if !(1.0 <= s && s <= within.len() as f64) {
        return Ok(XlmOutcome::of(error_value("#VALUE!")));
    }
    let tokens = wildcard_tokens(&needle.unwrap());
    let from = (start.value.int_float_i64()? - 1).max(0) as usize;
    for p in from..=within.len() {
        if prefix_match(&tokens, &within, p) {
            return Ok(XlmOutcome::of(XlmValue::of_int(p as i64 + 1)));
        }
    }
    Ok(XlmOutcome::of(error_value("#VALUE!")))
}

fn t(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let argument = eval_arg(e, call, 0, cursor)?;
    if argument.partial {
        return Ok(partial(spelled));
    }
    let value = match &argument.value {
        XlmData::Bool(_) | XlmData::None => String::new(),
        other => other.py_str(),
    };
    let text = wrap_str(&value, true);
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(value), text)))
}

fn text(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let value = eval_arg(e, call, 0, cursor)?;
    let form = eval_arg(e, call, 1, cursor)?;
    if !value.partial && !form.partial && is_number(&value.value) {
        let unwrapped = form.unwrap();
        if is_number_str(&unwrapped) && XlmData::Str(unwrapped).int_float()? == 0.into() {
            return Ok(XlmOutcome::of(XlmValue::new(XlmData::Int(value.value.int_float()?))));
        }
    }
    Ok(partial(spelled))
}
