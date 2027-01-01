//! Library tests of scripts::xlm: compares with `conformance/core/office_xlm_{run,call,values}.jsonl`,
//! which `conformance/tools/office_vectors_xlm.py` writes.
#![cfg(any(not(office_only), office_xlm))]

use num_bigint::BigInt;
use rustfinery::excel::common::{CellKind, SheetKind};
use rustfinery::excel::formula::XlBinaryOperator;
use rustfinery::scripts::xlm::names::{XlmNameEntry, XlmNameTable};
use rustfinery::scripts::xlm::values::{apply_binary, condition, is_number, unwrap_literal, wrap_literal};
use rustfinery::scripts::xlm::{XlmCell, XlmCursor, XlmData, XlmEngine, XlmReference, XlmValue, XlmView};
use serde_json::{json, Value as Json};

fn root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core")
}

fn lines(name: &str) -> Vec<Json> {
    let text = std::fs::read_to_string(root().join(name)).expect("vector file");
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn float_repr(f: f64) -> String {
    rustfinery::value::float_repr(f)
}

fn tag(value: &XlmData) -> String {
    match value {
        XlmData::None => "n:".into(),
        XlmData::Bool(b) => format!("b:{}", if *b { "True" } else { "False" }),
        XlmData::Int(i) => format!("i:{}", i),
        XlmData::Float(f) => format!("f:{}", float_repr(*f)),
        XlmData::Str(s) => format!("s:{}", s),
        XlmData::Ref(r) => tag_ref(r),
    }
}

fn tag_ref(r: &XlmReference) -> String {
    format!("r:{}|{}|{}", r.sheet.clone().unwrap_or_else(|| "None".into()), r.row, r.col)
}

fn untag(text: &str) -> XlmData {
    let (t, v) = text.split_at(2);
    match t {
        "n:" => XlmData::None,
        "b:" => XlmData::Bool(v == "True"),
        "i:" => XlmData::Int(v.parse::<BigInt>().unwrap()),
        "f:" => XlmData::Float(match v {
            "inf" => f64::INFINITY,
            "-inf" => f64::NEG_INFINITY,
            "nan" => f64::NAN,
            _ => v.parse().unwrap(),
        }),
        "s:" => XlmData::Str(v.to_string()),
        "r:" => {
            let parts: Vec<&str> = v.split('|').collect();
            XlmData::Ref(XlmReference::new(
                if parts[0] == "None" { None } else { Some(parts[0].to_string()) },
                parts[1].parse().unwrap(),
                parts[2].parse().unwrap(),
            ))
        }
        _ => panic!("tag {}", text),
    }
}

fn record(v: &XlmValue) -> Json {
    json!({
        "value": tag(&v.value),
        "text": v.text,
        "partial": v.partial,
        "date": v.date,
        "error": v.error,
        "reference": v.reference.as_ref().map(tag_ref),
        "cells": v.cells.as_ref().map(|c| c.iter().map(record).collect::<Vec<_>>()),
    })
}

fn json_value(v: &Json) -> XlmData {
    match v {
        Json::Null => XlmData::None,
        Json::Bool(b) => XlmData::Bool(*b),
        Json::Number(n) => {
            if let Some(i) = n.as_i64() {
                XlmData::Int(BigInt::from(i))
            } else {
                XlmData::Float(n.as_f64().unwrap())
            }
        }
        Json::String(s) => XlmData::Str(s.clone()),
        _ => panic!("value"),
    }
}

fn cell_kind(name: &str) -> CellKind {
    match name {
        "TEXT" => CellKind::Text,
        "NUMBER" => CellKind::Number,
        "DATE" => CellKind::Date,
        "BOOLEAN" => CellKind::Boolean,
        "ERROR" => CellKind::Error,
        "BLANK" => CellKind::Blank,
        _ => CellKind::Formula,
    }
}

fn build_view(spec: &Json) -> XlmView {
    let mut view = XlmView::new(spec["workbook"].as_str().unwrap_or("workbook.xls"));
    for sheet in spec["sheets"].as_array().unwrap() {
        let name = sheet[0].as_str().unwrap();
        let kind = match sheet[1].as_str().unwrap() {
            "M" => SheetKind::Macrosheet,
            "W" => SheetKind::Worksheet,
            _ => SheetKind::Chart,
        };
        let mut cells = Vec::new();
        for c in sheet[2].as_array().unwrap() {
            let mut cell = XlmCell::new(c[0].as_i64().unwrap(), c[1].as_i64().unwrap());
            cell.formula = c[2].as_str().map(|f| view.parse(f));
            cell.value = json_value(&c[3]);
            cell.kind = cell_kind(c[4].as_str().unwrap());
            cells.push(cell);
        }
        view.add_sheet(name, kind, cells);
    }
    let mut entries = Vec::new();
    for n in spec["names"].as_array().unwrap() {
        entries.push(XlmNameEntry {
            name: n[0].as_str().unwrap().to_string(),
            sheet: n[1].as_i64(),
            formula: n[2].as_str().map(|f| view.parse(f)),
        });
    }
    view.names = XlmNameTable::new(entries);
    view
}

fn spell(view: &XlmView, node: rustfinery::scripts::base::NodeId) -> Json {
    match rustfinery::excel::formula::synthesize_formula(&view.tree, node, None) {
        Ok(s) => Json::String(s),
        Err(_) => Json::String("!synth".into()),
    }
}

fn final_state(engine: &XlmEngine<'_>) -> Json {
    let view = &*engine.view;
    let mut cells = Vec::new();
    for m in view.macrosheets() {
        for id in &m.body {
            let c = &view.cells[*id];
            cells.push(json!([
                m.name,
                c.row,
                c.col,
                tag(&c.value),
                c.formula.map(|f| spell(view, f)),
                view.held_value(*id).map(record),
            ]));
        }
    }
    let names: Vec<Json> = view
        .names
        .entries()
        .iter()
        .map(|e| json!([e.name, e.sheet, e.formula.map(|f| spell(view, f))]))
        .collect();
    let files: Vec<Json> = engine.files.snapshot().into_iter().map(|(n, c)| json!([n, c])).collect();
    let memory: Vec<Json> = engine
        .memory
        .snapshot_hex()
        .into_iter()
        .map(|(b, s, h)| json!([b as i64, s as i64, h]))
        .collect();
    let mut aliases: Vec<(String, String)> = engine.aliases.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    aliases.sort();
    let mut failed: Vec<String> = engine.failed_writes.iter().map(|r| r.a1()).collect();
    failed.sort();
    json!({
        "cells": cells,
        "names": names,
        "files": files,
        "memory": memory,
        "aliases": aliases.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        "failed": failed,
        "active": engine.active_cell.as_ref().map(tag_ref),
        "char_errors": engine.char_errors,
        "day": engine.day,
    })
}

struct Tally {
    name: &'static str,
    pass: usize,
    fail: usize,
    shown: usize,
}

impl Tally {
    fn new(name: &'static str) -> Tally {
        Tally { name, pass: 0, fail: 0, shown: 0 }
    }

    fn check(&mut self, ok: bool, what: impl FnOnce() -> String) {
        if ok {
            self.pass += 1;
        } else {
            self.fail += 1;
            if self.shown < 12 {
                self.shown += 1;
                eprintln!("[{}] {}", self.name, what());
            }
        }
    }

    fn finish(&self) {
        eprintln!("{}: {} passed, {} failed", self.name, self.pass, self.fail);
        assert_eq!(self.fail, 0, "{} vectors failed", self.name);
    }
}

fn first_difference(a: &Json, b: &Json) -> String {
    match (a, b) {
        (Json::Array(x), Json::Array(y)) => {
            for (k, (p, q)) in x.iter().zip(y.iter()).enumerate() {
                if p != q {
                    return format!("[{}] {}", k, first_difference(p, q));
                }
            }
            format!("length {} vs {}", x.len(), y.len())
        }
        (Json::Object(x), Json::Object(y)) => {
            for (k, p) in x {
                if y.get(k) != Some(p) {
                    return format!(".{} {}", k, first_difference(p, y.get(k).unwrap_or(&Json::Null)));
                }
            }
            "keys differ".into()
        }
        _ => format!("expected {} got {}", a, b),
    }
}

fn big_stack(f: impl FnOnce() + Send) {
    std::thread::scope(|scope| {
        std::thread::Builder::new().stack_size(512 << 20).spawn_scoped(scope, f).unwrap().join().unwrap();
    });
}

#[test]
fn xlm_runs() {
    big_stack(runs);
}

fn runs() {
    let mut tally = Tally::new("xlm run");
    for (k, spec) in lines("office_xlm_run.jsonl").iter().enumerate() {
        let mut view = build_view(spec);
        let mut engine = XlmEngine::new(&mut view, spec["day"].as_i64().unwrap(), 0, spec["max_steps"].as_u64().unwrap());
        let steps: Vec<Json> = engine
            .run_all(spec["start"].as_str().unwrap())
            .into_iter()
            .map(|s| json!([s.sheet, s.row, s.col, s.status.name(), s.text, s.indent, s.severity.value()]))
            .collect();
        let steps = Json::Array(steps);
        tally.check(steps == spec["steps"], || {
            format!("#{} {} steps: {}", k, spec["sheets"][0][2], first_difference(&spec["steps"], &steps))
        });
        let state = final_state(&engine);
        tally.check(state == spec["state"], || {
            format!("#{} {} state: {}", k, spec["sheets"][0][2], first_difference(&spec["state"], &state))
        });
    }
    tally.finish();
}

#[test]
fn xlm_calls() {
    let mut tally = Tally::new("xlm call");
    for (k, spec) in lines("office_xlm_call.jsonl").iter().enumerate() {
        let mut view = build_view(spec);
        let node = view.parse(spec["formula"].as_str().unwrap());
        let c = &spec["cursor"];
        let cursor = XlmCursor::new(c[0].as_str().unwrap(), c[1].as_i64().unwrap(), c[2].as_i64().unwrap());
        let mut engine = XlmEngine::new(&mut view, spec["day"].as_i64().unwrap(), 0, spec["max_steps"].as_u64().unwrap());
        let mode = spec["mode"].as_str().unwrap();
        let mut got = serde_json::Map::new();
        if mode == "call" {
            match engine.call(node, &cursor, false) {
                Ok(o) => {
                    got.insert(
                        "outcome".into(),
                        json!({
                            "value": record(&o.value),
                            "jump": o.jump.as_ref().map(|j| json!([j.sheet, j.row, j.col])),
                            "status": o.status.map(|s| s.name()),
                            "halts": o.halts,
                            "arrival": o.arrival.map(|a| format!("{:?}", a).to_uppercase()),
                        }),
                    );
                }
                Err(e) => {
                    got.insert("raise".into(), Json::String(e.step_text()));
                }
            }
        } else {
            match engine.evaluate(node, &cursor) {
                Ok(v) => {
                    got.insert("outcome".into(), json!({ "value": record(&v) }));
                }
                Err(e) => {
                    got.insert("raise".into(), Json::String(e.step_text()));
                }
            }
        }
        got.insert("state".into(), final_state(&engine));
        let mut expected = serde_json::Map::new();
        for key in ["outcome", "raise", "state"] {
            if let Some(v) = spec.get(key) {
                expected.insert(key.into(), v.clone());
            }
        }
        let (a, b) = (Json::Object(expected), Json::Object(got));
        tally.check(a == b, || format!("#{} {} {}: {}", k, mode, spec["formula"], first_difference(&a, &b)));
    }
    tally.finish();
}

fn op(text: &str) -> XlBinaryOperator {
    XlBinaryOperator::from_value(text).unwrap()
}

#[test]
fn xlm_values() {
    let mut tally = Tally::new("xlm values");
    for (k, v) in lines("office_xlm_values.jsonl").iter().enumerate() {
        match v["kind"].as_str().unwrap() {
            "single" => {
                let data = untag(v["value"].as_str().unwrap());
                let value = XlmValue::new(data.clone());
                let truth = match condition(&value) {
                    Ok(b) => Json::Bool(b),
                    Err(e) => record(&e),
                };
                let got = json!({
                    "kind": "single",
                    "value": v["value"],
                    "value_record": record(&value),
                    "wrap": wrap_literal(&data, false),
                    "wrap_must": wrap_literal(&data, true),
                    "is_number": is_number(&data),
                    "unwrap": value.unwrap(),
                    "condition": truth,
                    "unwrap_literal": data.as_str().map(unwrap_literal),
                    "texted": record(&XlmValue::texted(data.clone(), "1.50")),
                    "partial": record(&XlmValue::partial_of(data.clone())),
                });
                tally.check(&got == v, || format!("#{} {}", k, first_difference(v, &got)));
            }
            _ => {
                let a = XlmValue::new(untag(v["a"].as_str().unwrap()));
                let b = XlmValue::new(untag(v["b"].as_str().unwrap()));
                let result = record(&apply_binary(op(v["op"].as_str().unwrap()), &a, &b));
                tally.check(result == v["result"], || {
                    format!("#{} {} {} {}: {}", k, v["a"], v["op"], v["b"], first_difference(&v["result"], &result))
                });
            }
        }
    }
    tally.finish();
}

#[test]
fn xlm_deobfuscation() {
    let mut tally = Tally::new("xlm deob");
    for (k, spec) in lines("office_xlm_deob.jsonl").iter().enumerate() {
        let mut view = build_view(spec);
        rustfinery::scripts::xlm::deobfuscation::deobfuscate(&mut view, spec["start"].as_str().unwrap());
        let mut sheets = Vec::new();
        for m in view.macrosheets() {
            let cells: Vec<Json> = m
                .body
                .iter()
                .map(|id| {
                    let c = &view.cells[*id];
                    json!([c.row, c.col, c.formula.map(|f| spell(&view, f))])
                })
                .collect();
            sheets.push(json!([m.name, cells]));
        }
        let got = Json::Array(sheets);
        tally.check(got == spec["deob"], || format!("#{} {}: {}", k, spec["sheets"][0][2], first_difference(&spec["deob"], &got)));
    }
    tally.finish();
}

