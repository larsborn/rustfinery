//! Library tests of excel::common and excel::formula: compares with
//! `conformance/core/office_formula_{common,parse,rpn}.jsonl`, which
//! `conformance/tools/office_vectors_formula.py` writes.
#![cfg(any(not(office_only), office_formula))]

use rustfinery::excel::common::{self, CellValue, Serial, SerialDate};
use rustfinery::excel::formula::model::{dump, json_ascii};
use rustfinery::excel::formula::ptg::{RpnContext, RpnError, RpnResult};
use rustfinery::excel::formula::{
    parse_formula, synthesize_formula, BiffRpnDecoder, International, Xl, XlTree, XlsbRpnDecoder,
};
use rustfinery::scripts::base::{pystr, Failure, NodeId};
use serde_json::Value as Json;

/// Reads the text of a `json.dumps` literal, lone surrogates included.
fn decode_py(literal: &str) -> String {
    let chars: Vec<char> = literal.chars().collect();
    assert_eq!(chars.first(), Some(&'"'));
    let mut out = String::new();
    let mut k = 1;
    let mut units: Vec<u32> = Vec::new();
    let flush = |units: &mut Vec<u32>, out: &mut String| {
        let mut i = 0;
        while i < units.len() {
            let u = units[i];
            if (0xD800..0xDC00).contains(&u) && i + 1 < units.len() && (0xDC00..0xE000).contains(&units[i + 1]) {
                let c = 0x10000 + ((u - 0xD800) << 10) + (units[i + 1] - 0xDC00);
                out.push(char::from_u32(c).unwrap());
                i += 2;
            } else {
                out.push(pystr::chr(u).unwrap());
                i += 1;
            }
        }
        units.clear();
    };
    while k < chars.len() - 1 {
        let c = chars[k];
        if c == '\\' {
            let e = chars[k + 1];
            if e == 'u' {
                let hex: String = chars[k + 2..k + 6].iter().collect();
                units.push(u32::from_str_radix(&hex, 16).unwrap());
                k += 6;
                continue;
            }
            flush(&mut units, &mut out);
            out.push(match e {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'b' => '\u{8}',
                'f' => '\u{c}',
                other => other,
            });
            k += 2;
            continue;
        }
        flush(&mut units, &mut out);
        out.push(c);
        k += 1;
    }
    flush(&mut units, &mut out);
    out
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn float_repr(f: f64) -> String {
    rustfinery::value::float_repr(f)
}

fn py_float(text: &str) -> f64 {
    text.parse::<f64>().unwrap()
}

fn serial_of(input: &Json) -> Serial {
    if let Some(i) = input.get("int") {
        Serial::Int(i.as_i64().unwrap())
    } else {
        Serial::Float(py_float(input["float"].as_str().unwrap()))
    }
}

fn serial_repr(s: Serial) -> String {
    match s {
        Serial::Int(i) => i.to_string(),
        Serial::Float(f) => float_repr(f),
    }
}

fn parse_datetime(text: &str, time: bool) -> SerialDate {
    let fmt_time = |t: &str| {
        let (hms, frac) = match t.split_once('.') {
            Some((a, b)) => (a, b.parse::<u32>().unwrap()),
            None => (t, 0),
        };
        let p: Vec<u32> = hms.split(':').map(|x| x.parse().unwrap()).collect();
        chrono::NaiveTime::from_hms_micro_opt(p[0], p[1], p[2], frac).unwrap()
    };
    if time {
        return SerialDate::Time(fmt_time(text));
    }
    let (date, t) = text.split_once(' ').unwrap();
    let d: Vec<i32> = date.split('-').map(|x| x.parse().unwrap()).collect();
    let day = chrono::NaiveDate::from_ymd_opt(d[0], d[1] as u32, d[2] as u32).unwrap();
    SerialDate::DateTime(day.and_time(fmt_time(t)))
}

fn error_name(e: &rustfinery::error::Error) -> &'static str {
    e.python_name()
}

fn check_common(r: &Json) -> Result<(), String> {
    let f = r["fn"].as_str().unwrap();
    let got: Json = match f {
        "ref2rc" => match common::ref2rc(&decode_py(r["in"].as_str().unwrap())) {
            Ok((a, b)) => serde_json::json!({ "out": [a, b] }),
            Err(e) => serde_json::json!({ "error": error_name(&e) }),
        },
        "column_letters" => serde_json::json!({ "out": common::column_letters(r["in"].as_i64().unwrap()) }),
        "rc2ref" => {
            let a = r["in"][0].as_i64().unwrap();
            let b = r["in"][1].as_i64().unwrap();
            match common::rc2ref(a, b) {
                Ok(s) => serde_json::json!({ "out": s }),
                Err(e) => serde_json::json!({ "error": error_name(&e) }),
            }
        }
        "serial_to_datetime" => match common::serial_to_datetime(serial_of(&r["in"]), r["mode"].as_bool().unwrap()) {
            Ok(v) => serde_json::json!({ "out": v.python_str() }),
            Err(e) => serde_json::json!({ "error": error_name(&e) }),
        },
        "date_cell" => {
            let cell = common::date_cell(3, 4, serial_of(&r["in"]), r["mode"].as_bool().unwrap(), common::FormulaSource::None, false);
            let value = match &cell.value {
                CellValue::Int(i) => i.to_string(),
                CellValue::Float(x) => float_repr(*x),
                CellValue::Text(t) => rustfinery::value::str_repr(t),
                other => format!("{:?}", other),
            };
            serde_json::json!({ "kind": cell.kind.name(), "value": value })
        }
        "datetime_to_serial" => {
            let v = parse_datetime(r["in"].as_str().unwrap(), r["time"].as_bool().unwrap());
            serde_json::json!({ "out": serial_repr(common::datetime_to_serial(v, r["mode"].as_bool().unwrap())) })
        }
        "decode_rk" => serde_json::json!({ "out": float_repr(common::decode_rk(&unhex(r["in"].as_str().unwrap()))) }),
        "is_date_format_string" => serde_json::json!({ "out": common::is_date_format_string(&decode_py(r["in"].as_str().unwrap())) }),
        "is_builtin_date_format" => serde_json::json!({ "out": common::is_builtin_date_format(r["in"].as_i64().unwrap()) }),
        "decode_xstring" => serde_json::json!({ "out": json_ascii(&common::decode_xstring(&decode_py(r["in"].as_str().unwrap()))) }),
        "local_name" => serde_json::json!({ "out": json_ascii(common::local_name(&decode_py(r["in"].as_str().unwrap()))) }),
        other => return Err(format!("unknown fn {}", other)),
    };
    for (key, value) in got.as_object().unwrap() {
        if r.get(key) != Some(value) {
            return Err(format!("{}: expected {:?}, got {}", key, r.get(key), value));
        }
    }
    for key in ["out", "error"] {
        if r.get(key).is_some() && got.get(key).is_none() {
            return Err(format!("expected {} {:?}, got {}", key, r.get(key), got));
        }
    }
    Ok(())
}

fn international(v: &Json) -> Option<International> {
    let list = v.as_array()?;
    Some(International {
        list_separator: list[0].as_str().unwrap().to_string(),
        left_bracket: list[1].as_str().unwrap().to_string(),
        right_bracket: list[2].as_str().unwrap().to_string(),
    })
}

fn synth_record(tree: &XlTree, node: NodeId, intl: Option<&International>) -> (Option<String>, Option<String>) {
    match synthesize_formula(tree, node, intl) {
        Ok(text) => (Some(json_ascii(&text)), None),
        Err(Failure::Recursion) => (None, Some("RecursionError".to_string())),
        Err(Failure::Error(e)) => (None, Some(e.python_name().to_string())),
    }
}

fn compare_synth(r: &Json, tree: &XlTree, node: NodeId, intl: Option<&International>) -> Result<Option<String>, String> {
    let (text, error) = synth_record(tree, node, intl);
    let expected_text = r.get("synth").and_then(|v| v.as_str()).map(str::to_string);
    let expected_error = r.get("synth_error").and_then(|v| v.as_str()).map(str::to_string);
    if text != expected_text || error != expected_error {
        return Err(format!("synth: expected {:?} / {:?}, got {:?} / {:?}", expected_text, expected_error, text, error));
    }
    Ok(text)
}

fn check_parse(r: &Json) -> Result<(), String> {
    let text = decode_py(r["text"].as_str().unwrap());
    let intl = international(&r["intl"]);
    let mut tree = XlTree::new();
    let node = parse_formula(&mut tree, &text, intl.as_ref());
    let got = dump(&tree, node);
    if got != r["dump"].as_str().unwrap() {
        return Err(format!("dump: expected {}, got {}", r["dump"].as_str().unwrap(), got));
    }
    let synth = compare_synth(r, &tree, node, intl.as_ref())?;
    if let Some(again) = r.get("again").and_then(|v| v.as_str()) {
        let printed = decode_py(&synth.unwrap());
        let node = parse_formula(&mut tree, &printed, intl.as_ref());
        let got = dump(&tree, node);
        if got != again {
            return Err(format!("again: expected {}, got {}", again, got));
        }
    }
    Ok(())
}

/// The workbook stand-in of the generator (`Context`).
struct Context {
    names: Vec<(String, Option<String>)>,
    extern_: Vec<Vec<String>>,
    sheets: Vec<String>,
}

impl RpnContext for Context {
    fn defined_name(&self, index: u32) -> RpnResult<(String, Option<String>)> {
        if !(1..=self.names.len() as u32).contains(&index) {
            return Err(RpnError(format!("the name index {} does not exist", index)));
        }
        Ok(self.names[index as usize - 1].clone())
    }

    fn extern_sheets(&self, ixti: u32) -> RpnResult<Vec<String>> {
        if ixti as usize >= self.extern_.len() {
            return Err(RpnError(format!("the extern-sheet index {} does not exist", ixti)));
        }
        Ok(self.extern_[ixti as usize].clone())
    }

    fn sheet_span(&self, first: u32, last: u32) -> RpnResult<Vec<String>> {
        if !(first <= last && (last as usize) < self.sheets.len()) {
            return Err(RpnError(format!("the sheet span {}..{} does not exist", first, last)));
        }
        if first == last {
            return Ok(vec![self.sheets[first as usize].clone()]);
        }
        Ok(vec![self.sheets[first as usize].clone(), self.sheets[last as usize].clone()])
    }
}

fn context() -> Context {
    let s = |x: &str| x.to_string();
    Context {
        names: vec![
            (s("Auto_Open"), None),
            (s("local"), Some(s("Sheet2"))),
            (s("_xlfn.F"), None),
            (s("x y"), Some(s("My Sheet"))),
        ],
        extern_: vec![vec![s("Sheet1")], vec![s("Sheet1"), s("Sheet3")], vec![s("it's")], vec![s("My Sheet")]],
        sheets: vec![s("Sheet1"), s("Sheet2"), s("My Sheet")],
    }
}

fn check_rpn(r: &Json, ctx: &Context) -> Result<(), String> {
    let data = unhex(r["hex"].as_str().unwrap());
    let context: Option<&dyn RpnContext> = if r["context"].as_bool().unwrap() { Some(ctx) } else { None };
    let mut tree = XlTree::new();
    let result = if r["family"] == "biff" {
        let version = common::BiffVersion::from_value(r["version"].as_u64().unwrap() as u32).unwrap();
        BiffRpnDecoder::new(&data, version, context, r["codepage"].as_str().unwrap()).decode(&mut tree)
    } else {
        XlsbRpnDecoder::new(&data, context).decode(&mut tree)
    };
    match result {
        Err(RpnError(message)) => {
            if r.get("error").and_then(|v| v.as_str()) != Some(message.as_str()) {
                return Err(format!("expected {:?} / {:?}, got error {:?}", r.get("error"), r.get("dump"), message));
            }
            Ok(())
        }
        Ok(node) => {
            let got = dump(&tree, node);
            if r.get("dump").and_then(|v| v.as_str()) != Some(got.as_str()) {
                return Err(format!("expected {:?} / {:?}, got {}", r.get("error"), r.get("dump"), got));
            }
            compare_synth(r, &tree, node, None)?;
            Ok(())
        }
    }
}

/// The one documented divergence: the model keeps rows, columns and offsets as `i64`, while
/// Python keeps any integer, so formula text that spells a coordinate of 19 digits or more reads
/// as unparsed here.
fn known_divergence(r: &Json, message: &str) -> bool {
    if !message.starts_with("dump: ") || !message.contains(", got Unparsed(") {
        return false;
    }
    let Some(text) = r.get("text").and_then(|t| t.as_str()) else {
        return false;
    };
    let mut run = 0;
    for c in text.chars() {
        run = if c.is_ascii_digit() { run + 1 } else { 0 };
        if run >= 19 {
            return r["dump"].as_str().is_some_and(|d| !d.starts_with("Unparsed"));
        }
    }
    false
}

fn run(name: &str, check: &mut dyn FnMut(&Json) -> Result<(), String>) -> (usize, usize) {
    let path = format!("{}/conformance/core/office_formula_{}.jsonl", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).expect("run conformance/tools/office_vectors_formula.py");
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let (mut pass, mut fail, mut diverging) = (0, 0, 0);
    for (n, line) in text.lines().enumerate() {
        let r: Json = serde_json::from_str(line).unwrap();
        match check(&r) {
            Ok(()) => pass += 1,
            Err(message) => {
                if known_divergence(&r, &message) {
                    diverging += 1;
                    if verbose {
                        eprintln!("{}:{}: known divergence: {}", name, n + 1, message.chars().take(200).collect::<String>());
                    }
                    continue;
                }
                fail += 1;
                if verbose || fail <= 15 {
                    let message: String = message.chars().take(400).collect();
                    eprintln!("{}:{}: {}\n    {}", name, n + 1, message, line.chars().take(300).collect::<String>());
                }
            }
        }
    }
    eprintln!("office_formula_{}: {} passed, {} failed, {} known divergences", name, pass, fail, diverging);
    (pass, fail)
}

#[test]
fn office_formula_common() {
    let (_, fail) = run("common", &mut check_common);
    assert_eq!(fail, 0);
}

#[test]
fn office_formula_parse() {
    let (_, fail) = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(|| run("parse", &mut check_parse))
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(fail, 0);
}

#[test]
fn office_formula_rpn() {
    let (_, fail) = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(|| {
            let ctx = context();
            run("rpn", &mut |r| check_rpn(r, &ctx))
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(fail, 0);
}

#[test]
fn office_formula_model_api() {
    // a tree built by hand prints like the reference prints it
    let mut tree = XlTree::new();
    let a = tree.add(Xl::A1Reference { sheets: Some(vec!["My Sheet".into()]), row: 3, col: 28, relative_row: false, relative_col: true });
    let b = tree.add(Xl::string("x\"y"));
    let union = tree.add(Xl::binary(a, rustfinery::excel::formula::XlBinaryOperator::Union, b));
    assert_eq!(synthesize_formula(&tree, union, None).unwrap(), "('My Sheet'!AB$3,\"x\"\"y\")");
    assert_eq!(tree.parent(a), Some(union));
}
