//! Library tests of the excel workbook readers: compares with `conformance/core/office_xls.jsonl`,
//! which `conformance/tools/office_vectors_xls.py` writes from the corpus of
//! `temp/office/xls/make_corpus.py`.
#![cfg(any(not(office_only), office_xls))]

use rustfinery::excel::common::{CellValue, FormulaSource};
use rustfinery::excel::formula::model::XlTree;
use rustfinery::excel::formula::synthesize_formula;
use rustfinery::excel::workbook::{detect_format, open_workbook, ExcelWorkbook, XlError};
use serde_json::{json, Value as Json};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn text(s: &str) -> Json {
    json!(["s", s])
}

fn value(v: &CellValue) -> Json {
    match v {
        CellValue::None => Json::Null,
        CellValue::Bool(b) => json!(["b", b]),
        CellValue::Int(i) => json!(["i", i.to_string()]),
        CellValue::Float(f) => json!(["f", rustfinery::value::float_repr(*f)]),
        CellValue::Text(t) => text(t),
    }
}

fn source(f: &FormulaSource) -> Json {
    match f {
        FormulaSource::None => Json::Null,
        FormulaSource::Text(t) => text(t),
        FormulaSource::Bytes(b) => json!(["h", hex(b)]),
    }
}

fn error(e: &XlError) -> Json {
    match e {
        XlError::Format(m) => json!({"type": "ExcelFormatError", "message": m}),
        XlError::Other(e) => json!({"type": "Other", "message": e.to_string()}),
    }
}

/// Error records are equal when the classes agree (ExcelFormatError or not) and, for an
/// ExcelFormatError, the message agrees; a message that embeds the text of a Python exception
/// (`... is malformed: <struct.error>`) is compared up to that text.
fn same_error(want: &Json, got: &Json) -> bool {
    let wt = want["type"].as_str().unwrap_or("");
    let gt = got["type"].as_str().unwrap_or("");
    if (wt == "ExcelFormatError") != (gt == "ExcelFormatError") {
        return false;
    }
    if wt != "ExcelFormatError" {
        return true;
    }
    let wm = want["message"].as_str().unwrap_or("");
    let gm = got["message"].as_str().unwrap_or("");
    match wm.find("is malformed: ") {
        Some(k) => gm.starts_with(&wm[..k + 14]),
        None => wm == gm,
    }
}

fn has_surrogate(j: &Json) -> bool {
    match j {
        Json::Array(items) => items.first() == Some(&json!("sur")) || items.iter().any(has_surrogate),
        Json::Object(map) => map.values().any(has_surrogate),
        _ => false,
    }
}

fn formula_text(workbook: &ExcelWorkbook, f: &FormulaSource) -> Json {
    let mut tree = XlTree::new();
    match workbook.formula(&mut tree, f) {
        None => Json::Null,
        Some(node) => match synthesize_formula(&tree, node, None) {
            Ok(t) => json!(["ok", t]),
            Err(_) => json!(["error", "Failure"]),
        },
    }
}

struct Dump {
    open: Json,
    formulas: Vec<Json>,
}

fn dump(data: &[u8], record: &Json) -> (Json, Dump) {
    let detect = match detect_format(data) {
        Ok(None) => Json::Null,
        Ok(Some(f)) => json!(f.name()),
        Err(e) => json!({ "error": error(&e) }),
    };
    let workbook = match open_workbook(data) {
        Ok(w) => w,
        Err(e) => return (detect, Dump { open: error(&e), formulas: Vec::new() }),
    };
    let mut out = serde_json::Map::new();
    out.insert("format".into(), json!(workbook.format().name()));
    out.insert("date1904".into(), json!(workbook.date_mode_1904()));
    let mut sheets = Vec::new();
    let mut formulas = Vec::new();
    for sheet in workbook.sheets() {
        let (cells, defect) = sheet.cells();
        let mut sheet_formulas = Vec::new();
        let cells: Vec<Json> = cells
            .iter()
            .map(|c| {
                if !c.formula.is_none() {
                    sheet_formulas.push(formula_text(&workbook, &c.formula));
                }
                json!([c.row, c.col, c.kind.name(), value(&c.value), source(&c.formula), c.assignment])
            })
            .collect();
        formulas.push(json!(sheet_formulas));
        sheets.push(json!({
            "name": text(sheet.name),
            "kind": sheet.kind.name(),
            "cells": cells,
            "defect": defect.as_ref().map(error),
        }));
    }
    out.insert("sheets".into(), json!(sheets));
    out.insert("date1904_after".into(), json!(workbook.date_mode_1904()));
    let names = workbook.defined_names();
    out.insert(
        "names".into(),
        json!(names.iter().map(|n| json!([text(&n.name), source(&n.formula), n.sheet])).collect::<Vec<_>>()),
    );
    formulas.push(json!(names.iter().map(|n| formula_text(&workbook, &n.formula)).collect::<Vec<_>>()));
    let mut index = serde_json::Map::new();
    if let Some(probes) = record["open"]["sheet_index"].as_object() {
        for probe in probes.keys() {
            index.insert(probe.clone(), json!(workbook.sheet_index(probe)));
        }
    }
    out.insert("sheet_index".into(), Json::Object(index));
    (detect, Dump { open: Json::Object(out), formulas })
}

fn compare(record: &Json, detect: &Json, got: &Json) -> Result<(), String> {
    let want_detect = &record["detect"];
    if want_detect.is_object() != detect.is_object() || (!want_detect.is_object() && want_detect != detect) {
        return Err(format!("detect: want {} got {}", want_detect, detect));
    }
    let want = &record["open"];
    if want.get("type").is_some() || got.get("type").is_some() {
        if want.get("type").is_none() || got.get("type").is_none() || !same_error(want, got) {
            return Err(format!("open: want {} got {}", want, got));
        }
        return Ok(());
    }
    for key in ["format", "date1904", "date1904_after", "names", "sheet_index"] {
        if has_surrogate(&want[key]) {
            continue;
        }
        if want[key] != got[key] {
            return Err(format!("{}: want {} got {}", key, want[key], got[key]));
        }
    }
    let ws = want["sheets"].as_array().unwrap();
    let gs = got["sheets"].as_array().unwrap();
    if ws.len() != gs.len() {
        return Err(format!("sheet count: want {} got {}", ws.len(), gs.len()));
    }
    for (w, g) in ws.iter().zip(gs) {
        for key in ["name", "kind"] {
            if w[key] != g[key] {
                return Err(format!("sheet {}: want {} got {}", key, w[key], g[key]));
            }
        }
        let wc = w["cells"].as_array().unwrap();
        let gc = g["cells"].as_array().unwrap();
        if wc.len() != gc.len() {
            return Err(format!("sheet {}: want {} cells, got {}; defect want {} got {}", w["name"], wc.len(), gc.len(), w["defect"], g["defect"]));
        }
        for (a, b) in wc.iter().zip(gc) {
            if has_surrogate(a) {
                continue;
            }
            if a != b {
                return Err(format!("sheet {}: cell want {} got {}", w["name"], a, b));
            }
        }
        match (&w["defect"], &g["defect"]) {
            (Json::Null, Json::Null) => {}
            (a, b) if a.is_object() && b.is_object() && same_error(a, b) => {}
            (a, b) => return Err(format!("sheet {}: defect want {} got {}", w["name"], a, b)),
        }
    }
    Ok(())
}

fn records() -> Vec<Json> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core/office_xls.jsonl");
    let text = std::fs::read_to_string(path).expect("run conformance/tools/office_vectors_xls.py");
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Records that cannot pass, with the reason.
const KNOWN: &[(&str, &str)] = &[
    ("biff5_cp1361.bin", "the codec johab (code page 1361) is not available in the port"),
    ("ooxml_basic.xlsx", "a negative localSheetId: DefinedName.sheet of excel::common is an Option<usize>"),
    ("ooxml_bigrow.xlsx", "a row number beyond 64 bits"),
];

#[test]
fn office_xls_vectors() {
    let mut failures = Vec::new();
    let mut known = 0;
    let records = records();
    for record in &records {
        let data = unhex(record["input"].as_str().unwrap());
        let (detect, got) = dump(&data, record);
        if let Err(message) = compare(record, &detect, &got.open) {
            let file = record["file"].as_str().unwrap_or("");
            if let Some((_, reason)) = KNOWN.iter().find(|(f, _)| *f == file) {
                eprintln!("KNOWN {}: {}", file, reason);
                known += 1;
                continue;
            }
            failures.push(format!("{}: {}", record["file"], message));
        }
    }
    eprintln!("office_xls: {} known deviations", known);
    for f in failures.iter().take(40) {
        eprintln!("FAIL {}", f);
    }
    eprintln!("office_xls: {} records, {} failed", records.len(), failures.len());
    assert!(failures.is_empty());
}

/// The formulas of the cells and defined names, decoded and synthesized; this depends on the
/// formula area (`excel::formula`).
#[test]
fn office_xls_formulas() {
    let mut failures = Vec::new();
    let mut checked = 0usize;
    let records = records();
    for record in &records {
        let want = &record["open"];
        if want.get("type").is_some() {
            continue;
        }
        let data = unhex(record["input"].as_str().unwrap());
        let (_, got) = dump(&data, record);
        let mut expected: Vec<Json> = want["sheets"].as_array().unwrap().iter().map(|s| s["formulas"].clone()).collect();
        expected.push(want["name_formulas"].clone());
        for (k, (w, g)) in expected.iter().zip(&got.formulas).enumerate() {
            let (Some(w), Some(g)) = (w.as_array(), g.as_array()) else { continue };
            for (a, b) in w.iter().zip(g) {
                checked += 1;
                if has_surrogate(a) {
                    continue;
                }
                let same = a == b || (a[0] == json!("error") && b[0] == json!("error"));
                if !same {
                    failures.push(format!("{} [{}]: want {} got {}", record["file"], k, a, b));
                }
            }
        }
    }
    for f in failures.iter().take(40) {
        eprintln!("FAIL {}", f);
    }
    eprintln!("office_xls formulas: {} checked, {} failed", checked, failures.len());
    assert!(failures.is_empty());
}
