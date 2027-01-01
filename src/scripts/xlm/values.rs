//! Port of `values.py`: the value algebra of the macro language, the quoting the trace spells
//! values with, and the operations the evaluator applies to them.

use std::cmp::Ordering;
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::{FromPrimitive, Zero};

use crate::excel::common::column_letters;
use crate::excel::formula::XlBinaryOperator;
use crate::scripts::base::pynum::{self, Num};

use super::pyops::{self, Raise, R};
use super::references::XlmCursor;
use super::trace::XlmStatus;

/// `XlmReference`: the address of one cell; `sheet` `None` names the sheet of the reading formula.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct XlmReference {
    pub sheet: Option<String>,
    pub row: i64,
    pub col: i64,
}

impl XlmReference {
    pub fn new(sheet: Option<String>, row: i64, col: i64) -> XlmReference {
        XlmReference { sheet, row, col }
    }

    /// The A1 spelling, qualified by the sheet when it names one.
    pub fn a1(&self) -> String {
        let cell = format!("{}{}", column_letters(self.col), self.row);
        match &self.sheet {
            None => cell,
            Some(s) => format!("{}!{}", s, cell),
        }
    }

    /// `repr()` of the named tuple.
    pub fn repr(&self) -> String {
        format!(
            "XlmReference(sheet={}, row={}, col={})",
            match &self.sheet {
                None => "None".to_string(),
                Some(s) => crate::value::str_repr(s),
            },
            self.row,
            self.col
        )
    }
}

/// The Python object behind a value.
#[derive(Clone, Debug, PartialEq)]
pub enum XlmData {
    None,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    Ref(XlmReference),
}

impl XlmData {
    pub fn int(i: impl Into<BigInt>) -> XlmData {
        XlmData::Int(i.into())
    }

    pub fn str(s: impl Into<String>) -> XlmData {
        XlmData::Str(s.into())
    }

    pub fn from_num(n: &Num) -> XlmData {
        match n {
            Num::Int(i) => XlmData::Int(i.clone()),
            Num::Float(f) => XlmData::Float(*f),
            Num::Complex(re, _) => XlmData::Float(*re),
        }
    }

    pub fn is_str(&self) -> bool {
        matches!(self, XlmData::Str(_))
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            XlmData::Str(s) => Some(s),
            _ => None,
        }
    }

    /// `isinstance(v, (int, float))`, which includes `bool`.
    pub fn is_numeric_type(&self) -> bool {
        matches!(self, XlmData::Int(_) | XlmData::Float(_) | XlmData::Bool(_))
    }

    /// `str(value)`.
    pub fn py_str(&self) -> String {
        match self {
            XlmData::None => "None".into(),
            XlmData::Bool(b) => if *b { "True" } else { "False" }.into(),
            XlmData::Int(i) => pyops::int_str(i),
            XlmData::Float(f) => pyops::float_str(*f),
            XlmData::Str(s) => s.clone(),
            XlmData::Ref(r) => r.repr(),
        }
    }

    /// `repr(value)`.
    pub fn py_repr(&self) -> String {
        match self {
            XlmData::Str(s) => crate::value::str_repr(s),
            other => other.py_str(),
        }
    }

    /// `float(value)`.
    pub fn to_float(&self) -> R<f64> {
        match self {
            XlmData::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
            XlmData::Int(i) => pyops::int_to_float(i),
            XlmData::Float(f) => Ok(*f),
            XlmData::Str(s) => pyops::str_to_float(s),
            XlmData::None => Err(Raise::new(
                "TypeError",
                "float() argument must be a string or a real number, not 'NoneType'",
            )),
            XlmData::Ref(_) => Err(Raise::new(
                "TypeError",
                "float() argument must be a string or a real number, not 'XlmReference'",
            )),
        }
    }

    /// `int(float(value))`.
    pub fn int_float(&self) -> R<BigInt> {
        pyops::float_to_int(self.to_float()?)
    }

    /// `int(float(value))` as a saturated `i64`.
    pub fn int_float_i64(&self) -> R<i64> {
        Ok(pyops::saturate(&self.int_float()?))
    }

    fn as_num(&self) -> Option<Num> {
        match self {
            XlmData::Bool(b) => Some(Num::Int(BigInt::from(*b as u8))),
            XlmData::Int(i) => Some(Num::Int(i.clone())),
            XlmData::Float(f) => Some(Num::Float(*f)),
            _ => None,
        }
    }
}

/// `is_number`: a finite number, or the text of one; digit separators spell none.
pub fn is_number(value: &XlmData) -> bool {
    if let XlmData::Str(s) = value {
        if s.contains('_') {
            return false;
        }
    }
    match value.to_float() {
        Ok(f) => f.is_finite(),
        Err(_) => false,
    }
}

pub fn is_number_str(text: &str) -> bool {
    if text.contains('_') {
        return false;
    }
    matches!(pyops::str_to_float(text), Ok(f) if f.is_finite())
}

/// `str(int(n) if n.is_integer() else n)`.
fn normalized_number(number: f64) -> String {
    if pyops::is_integer(number) {
        pyops::int_str(&BigInt::from_f64(number).unwrap_or_else(BigInt::zero))
    } else {
        pyops::float_str(number)
    }
}

/// `unwrap_literal`.
pub fn unwrap_literal(text: &str) -> String {
    let n = text.chars().count();
    if n > 1 && text.starts_with('"') && text.ends_with('"') {
        let inner = &text[1..text.len() - 1];
        return inner.replace("\"\"", "\"");
    }
    text.to_string()
}

/// `ansi_bytes`.
pub fn ansi_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for c in text.chars() {
        let code = crate::scripts::base::pystr::ord(c);
        if code > 0xFF {
            out.push(cp1252_byte(code).unwrap_or(0x3F));
        } else {
            out.push(code as u8);
        }
    }
    out
}

/// The byte of code page 1252 that encodes a character above U+00FF.
fn cp1252_byte(code: u32) -> Option<u8> {
    Some(match code {
        0x20AC => 0x80,
        0x201A => 0x82,
        0x0192 => 0x83,
        0x201E => 0x84,
        0x2026 => 0x85,
        0x2020 => 0x86,
        0x2021 => 0x87,
        0x02C6 => 0x88,
        0x2030 => 0x89,
        0x0160 => 0x8A,
        0x2039 => 0x8B,
        0x0152 => 0x8C,
        0x017D => 0x8E,
        0x2018 => 0x91,
        0x2019 => 0x92,
        0x201C => 0x93,
        0x201D => 0x94,
        0x2022 => 0x95,
        0x2013 => 0x96,
        0x2014 => 0x97,
        0x02DC => 0x98,
        0x2122 => 0x99,
        0x0161 => 0x9A,
        0x203A => 0x9B,
        0x0153 => 0x9C,
        0x017E => 0x9E,
        0x0178 => 0x9F,
        _ => return None,
    })
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}

/// `wrap_literal`.
pub fn wrap_literal(data: &XlmData, must_wrap: bool) -> String {
    if let XlmData::Bool(b) = data {
        return if *b { "TRUE" } else { "FALSE" }.into();
    }
    let quoted_text = match data {
        XlmData::Str(s) => s.chars().count() > 1 && s.starts_with('"') && s.ends_with('"') && !must_wrap,
        _ => false,
    };
    if is_number(data) || quoted_text {
        return data.py_str();
    }
    if let XlmData::Float(f) = data {
        if pyops::is_integer(*f) {
            return normalized_number(*f);
        }
    }
    if let XlmData::Int(i) = data {
        return pyops::int_str(i);
    }
    quoted(&data.py_str())
}

pub fn wrap_str(text: &str, must_wrap: bool) -> String {
    wrap_literal(&XlmData::Str(text.to_string()), must_wrap)
}

fn default_text(value: &XlmData) -> String {
    match value {
        XlmData::None => String::new(),
        XlmData::Ref(r) => r.a1(),
        XlmData::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
        XlmData::Str(_) => wrap_literal(value, true),
        XlmData::Float(f) if pyops::is_integer(*f) => normalized_number(*f),
        other => other.py_str(),
    }
}

/// `XlmValue`.
#[derive(Clone, Debug)]
pub struct XlmValue {
    pub value: XlmData,
    pub text: String,
    pub partial: bool,
    pub date: bool,
    pub reference: Option<XlmReference>,
    pub cells: Option<Rc<Vec<XlmValue>>>,
    pub error: bool,
}

impl Default for XlmValue {
    fn default() -> Self {
        XlmValue::new(XlmData::None)
    }
}

impl XlmValue {
    /// The dataclass constructor including `__post_init__`.
    pub fn make(
        value: XlmData,
        text: Option<String>,
        partial: bool,
        date: bool,
        reference: Option<XlmReference>,
        cells: Option<Rc<Vec<XlmValue>>>,
        error: bool,
    ) -> XlmValue {
        let text = match text {
            None => match &value {
                XlmData::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
                v if partial => v.py_str(),
                v => default_text(v),
            },
            Some(t) => normalize_text(&value, t),
        };
        XlmValue { value, text, partial, date, reference, cells, error }
    }

    /// `XlmValue(value=v)`.
    pub fn new(value: XlmData) -> XlmValue {
        XlmValue::make(value, None, false, false, None, None, false)
    }

    /// `XlmValue(value=v, text=t)`.
    pub fn texted(value: XlmData, text: impl Into<String>) -> XlmValue {
        XlmValue::make(value, Some(text.into()), false, false, None, None, false)
    }

    /// `XlmValue(value=v, partial=True)`.
    pub fn partial_of(value: XlmData) -> XlmValue {
        XlmValue::make(value, None, true, false, None, None, false)
    }

    /// `XlmValue(value=v, text=t, partial=True)`.
    pub fn partial_texted(value: XlmData, text: impl Into<String>) -> XlmValue {
        XlmValue::make(value, Some(text.into()), true, false, None, None, false)
    }

    /// `XlmValue(value=v, partial=p)`.
    pub fn with_partial(value: XlmData, partial: bool) -> XlmValue {
        XlmValue::make(value, None, partial, false, None, None, false)
    }

    pub fn of_str(s: impl Into<String>) -> XlmValue {
        XlmValue::new(XlmData::Str(s.into()))
    }

    pub fn of_int(i: impl Into<BigInt>) -> XlmValue {
        XlmValue::new(XlmData::Int(i.into()))
    }

    pub fn of_bool(b: bool) -> XlmValue {
        XlmValue::new(XlmData::Bool(b))
    }

    pub fn of_float(f: f64) -> XlmValue {
        XlmValue::new(XlmData::Float(f))
    }

    /// `dataclasses.replace(value, text=t)`.
    pub fn replace_text(&self, text: String) -> XlmValue {
        let mut v = self.clone();
        v.text = normalize_text(&v.value, text);
        v
    }

    /// `dataclasses.replace(value, reference=r)`.
    pub fn replace_reference(&self, reference: Option<XlmReference>) -> XlmValue {
        let mut v = self.clone();
        v.text = normalize_text(&v.value, std::mem::take(&mut v.text));
        v.reference = reference;
        v
    }

    /// `unwrap`.
    pub fn unwrap(&self) -> String {
        if self.partial {
            return unwrap_literal(&self.text);
        }
        if let XlmData::Str(s) = &self.value {
            return s.clone();
        }
        default_text(&self.value)
    }

    /// `unwrap_date`.
    pub fn unwrap_date(&self) -> Option<pyops::Moment> {
        pyops::unwrap_date(&self.unwrap())
    }
}

fn normalize_text(value: &XlmData, text: String) -> String {
    if !value.is_str() && is_number_str(&text) {
        if let Ok(number) = pyops::str_to_float(&text) {
            return normalized_number(number);
        }
    }
    text
}

/// `condition`: `Ok(truth)` or `Err(error value)`.
pub fn condition(value: &XlmValue) -> Result<bool, XlmValue> {
    if value.error {
        return Err(value.clone());
    }
    match &value.value {
        XlmData::None => Ok(false),
        XlmData::Str(s) if s.is_empty() => Ok(false),
        XlmData::Bool(b) => Ok(*b),
        XlmData::Int(i) => Ok(!i.is_zero()),
        XlmData::Float(f) => Ok(*f != 0.0),
        XlmData::Str(s) => {
            let lowered = crate::scripts::base::pystr::lower(s);
            if lowered == "true" {
                Ok(true)
            } else if lowered == "false" {
                Ok(false)
            } else {
                Err(error_value("#VALUE!"))
            }
        }
        XlmData::Ref(_) => Err(error_value("#VALUE!")),
    }
}

/// `error_outcome`.
pub fn error_outcome(truth: XlmValue, spelled: Option<String>, halts: bool) -> XlmOutcome {
    let truth = match spelled {
        Some(s) => truth.replace_text(s),
        None => truth,
    };
    XlmOutcome {
        value: truth,
        status: if halts { Some(XlmStatus::Error) } else { None },
        ..XlmOutcome::default()
    }
}

/// `error_value`.
pub fn error_value(text: &str) -> XlmValue {
    XlmValue::make(XlmData::Str(text.into()), Some(text.into()), false, false, None, None, true)
}

/// `is_blank`.
pub fn is_blank(value: &XlmValue) -> bool {
    value.text.is_empty()
}

/// `blank_value`.
pub fn blank_value(reference: Option<XlmReference>) -> XlmValue {
    XlmValue::make(XlmData::Str(String::new()), Some(String::new()), false, false, reference, None, false)
}

fn symbol(op: XlBinaryOperator) -> &'static str {
    op.value()
}

fn comparison_rank(value: &XlmValue) -> i64 {
    match value.value {
        XlmData::Bool(_) => 2,
        XlmData::Str(_) => 1,
        _ => 0,
    }
}

fn zero_like(value: &XlmValue) -> XlmValue {
    match value.value {
        XlmData::Bool(_) => XlmValue::of_bool(false),
        XlmData::Str(_) => XlmValue::of_str(""),
        _ => XlmValue::of_int(0),
    }
}

fn arithmetic_operand(value: &XlmValue) -> Option<f64> {
    if is_blank(value) {
        return Some(0.0);
    }
    match &value.value {
        XlmData::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        XlmData::Int(i) => pyops::int_to_float(i).ok(),
        XlmData::Float(f) => Some(*f),
        XlmData::Str(s) if is_number_str(s) => pyops::str_to_float(s).ok(),
        _ => None,
    }
}

fn numeric_result(result: f64) -> XlmValue {
    if !result.is_finite() {
        return error_value("#NUM!");
    }
    if pyops::is_integer(result) {
        return XlmValue::of_int(BigInt::from_f64(result).unwrap_or_else(BigInt::zero));
    }
    XlmValue::of_float(result)
}

fn bool_result(b: bool) -> XlmValue {
    XlmValue::of_bool(b)
}

/// `concat`.
pub fn concat(left: &XlmValue, right: &XlmValue) -> XlmValue {
    if left.partial || right.partial {
        let fragment = format!("{}&{}", left.unwrap(), right.unwrap());
        return XlmValue::partial_of(XlmData::Str(fragment));
    }
    if left.error {
        return left.clone();
    }
    if right.error {
        return right.clone();
    }
    XlmValue::of_str(left.unwrap() + &right.unwrap())
}

fn arithmetic(op: XlBinaryOperator, left: &XlmValue, right: &XlmValue) -> XlmValue {
    let (Some(l), Some(r)) = (arithmetic_operand(left), arithmetic_operand(right)) else {
        return error_value("#VALUE!");
    };
    match op {
        XlBinaryOperator::Pow => {
            if l == 0.0 && r == 0.0 {
                return error_value("#NUM!");
            }
            if l > 0.0 {
                return numeric_result((r * l.ln()).exp());
            }
            if l == 0.0 && r < 0.0 {
                return error_value("#DIV/0!");
            }
            numeric_result(l.powf(r))
        }
        XlBinaryOperator::Add => numeric_result(l + r),
        XlBinaryOperator::Sub => numeric_result(l - r),
        XlBinaryOperator::Mul => numeric_result(l * r),
        XlBinaryOperator::Div => {
            if r == 0.0 {
                return error_value("#DIV/0!");
            }
            numeric_result(l / r)
        }
        _ => error_value("#VALUE!"),
    }
}

fn apply_ordering(op: XlBinaryOperator, ord: Ordering) -> bool {
    match op {
        XlBinaryOperator::Eq => ord == Ordering::Equal,
        XlBinaryOperator::Ne => ord != Ordering::Equal,
        XlBinaryOperator::Lt => ord == Ordering::Less,
        XlBinaryOperator::Le => ord != Ordering::Greater,
        XlBinaryOperator::Gt => ord == Ordering::Greater,
        XlBinaryOperator::Ge => ord != Ordering::Less,
        _ => false,
    }
}

/// The comparison of two Python objects of rank zero (numbers, `None`, references);
/// `None` stands for the `TypeError` of an ordering between types that have none.
fn py_compare(op: XlBinaryOperator, a: &XlmData, b: &XlmData) -> Option<bool> {
    let equality = matches!(op, XlBinaryOperator::Eq | XlBinaryOperator::Ne);
    if let (Some(x), Some(y)) = (a.as_num(), b.as_num()) {
        let ord = pynum::compare(&x, &y);
        return Some(match ord {
            Some(o) => apply_ordering(op, o),
            None => op == XlBinaryOperator::Ne,
        });
    }
    match (a, b) {
        (XlmData::Ref(x), XlmData::Ref(y)) => {
            // tuple comparison: the first element that differs decides
            if x.sheet != y.sheet {
                return match (&x.sheet, &y.sheet) {
                    (Some(s), Some(t)) => {
                        if equality {
                            Some(op == XlBinaryOperator::Ne)
                        } else {
                            Some(apply_ordering(op, pyops::str_cmp(s, t)))
                        }
                    }
                    _ => {
                        if equality {
                            Some(op == XlBinaryOperator::Ne)
                        } else {
                            None
                        }
                    }
                };
            }
            Some(apply_ordering(op, (x.row, x.col).cmp(&(y.row, y.col))))
        }
        (XlmData::None, XlmData::None) => {
            if equality {
                Some(op == XlBinaryOperator::Eq)
            } else {
                None
            }
        }
        _ => {
            if equality {
                Some(op == XlBinaryOperator::Ne)
            } else {
                None
            }
        }
    }
}

fn compare(op: XlBinaryOperator, left: &XlmValue, right: &XlmValue) -> XlmValue {
    if left.value.is_str() && right.value.is_str() {
        if let (Some(a), Some(b)) = (left.unwrap_date(), right.unwrap_date()) {
            return bool_result(apply_ordering(op, a.cmp(&b)));
        }
    }
    let (left, right) = if is_blank(left) && is_blank(right) {
        (XlmValue::of_int(0), XlmValue::of_int(0))
    } else if is_blank(left) {
        (zero_like(right), right.clone())
    } else if is_blank(right) {
        (left.clone(), zero_like(left))
    } else {
        (left.clone(), right.clone())
    };
    let rank_left = comparison_rank(&left);
    let rank_right = comparison_rank(&right);
    if rank_left != rank_right {
        return bool_result(apply_ordering(op, rank_left.cmp(&rank_right)));
    }
    if let (XlmData::Str(a), XlmData::Str(b)) = (&left.value, &right.value) {
        let a = crate::scripts::base::pystr::lower(a);
        let b = crate::scripts::base::pystr::lower(b);
        return bool_result(apply_ordering(op, pyops::str_cmp(&a, &b)));
    }
    match py_compare(op, &left.value, &right.value) {
        Some(b) => bool_result(b),
        None => error_value("#VALUE!"),
    }
}

/// `apply_binary`.
pub fn apply_binary(op: XlBinaryOperator, left: &XlmValue, right: &XlmValue) -> XlmValue {
    match op {
        XlBinaryOperator::Concat => return concat(left, right),
        XlBinaryOperator::Range => {
            return XlmValue::make(
                XlmData::Str(format!("{}:{}", left.unwrap(), right.unwrap())),
                None,
                left.partial || right.partial,
                false,
                None,
                Some(Rc::new(vec![left.clone(), right.clone()])),
                false,
            );
        }
        XlBinaryOperator::Isect | XlBinaryOperator::Union => {
            let separator = if op == XlBinaryOperator::Isect { " " } else { "," };
            return XlmValue::partial_of(XlmData::Str(format!("{}{}{}", left.unwrap(), separator, right.unwrap())));
        }
        _ => {}
    }
    if left.partial || right.partial {
        let parts: Vec<String> = [left, right].iter().filter(|s| s.partial).map(|s| s.unwrap()).collect();
        return XlmValue::partial_of(XlmData::Str(parts.join(symbol(op))));
    }
    if left.error {
        return left.clone();
    }
    if right.error {
        return right.clone();
    }
    match op {
        XlBinaryOperator::Add
        | XlBinaryOperator::Sub
        | XlBinaryOperator::Mul
        | XlBinaryOperator::Div
        | XlBinaryOperator::Pow => arithmetic(op, left, right),
        _ => compare(op, left, right),
    }
}

/// `XlmOutcome`.
#[derive(Clone, Debug, Default)]
pub struct XlmOutcome {
    pub value: XlmValue,
    pub jump: Option<XlmCursor>,
    pub status: Option<XlmStatus>,
    pub halts: bool,
    pub arrival: Option<super::references::XlmArrival>,
}

impl XlmOutcome {
    pub fn of(value: XlmValue) -> XlmOutcome {
        XlmOutcome { value, ..XlmOutcome::default() }
    }

    pub fn with_status(value: XlmValue, status: XlmStatus) -> XlmOutcome {
        XlmOutcome { value, status: Some(status), ..XlmOutcome::default() }
    }

    pub fn jumping(value: XlmValue, jump: Option<XlmCursor>) -> XlmOutcome {
        XlmOutcome { value, jump, ..XlmOutcome::default() }
    }
}
