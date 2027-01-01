//! The IFPS emulator of `rustfinery::inno` (pascal, emulator) against the reference
//! (conformance/core/inno_emulator_*.jsonl, written by conformance/tools/inno_emulator_vectors.py):
//! the value rules of `pascal.py` on matrices of values, `expand_constant` with code constants on
//! the corpus scripts, and the event traces of `emulate_installation`.
#![cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]

use std::path::Path;
use std::rc::Rc;

use num_bigint::BigInt;
use rustfinery::inno::archive::{InnoArchive, Logger};
use rustfinery::inno::config::{archive_config, IFPSEmulatorConfig};
use rustfinery::inno::delphi::fraction::Fraction;
use rustfinery::inno::delphi::numbers::FormatSettings;
use rustfinery::inno::delphi::runtime::Runtime;
use rustfinery::inno::delphi::variants::{Variant, VariantValue};
use rustfinery::inno::delphi::x87::{self, Real};
use rustfinery::inno::emulation::{Event, InnoError, InnoResult};
use rustfinery::inno::emulator::IFPSEmulator;
use rustfinery::inno::ifps::{AOp, COp, Dialect, IFPSFile, IFPSType, TypeKind, TC};
use rustfinery::inno::pascal::{self, Machine, Val};
use serde_json::Value;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn lines(name: &str) -> Vec<Value> {
    let path = root().join("conformance/core").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn type_of(name: &str) -> IFPSType {
    if name == "Boolean" {
        return IFPSType::with_symbol(TC::U08, TypeKind::TPrimitive, "BOOLEAN");
    }
    let code = TC::ALL.iter().copied().find(|c| c.name() == name).unwrap_or_else(|| panic!("type {name}"));
    IFPSType::new(code, TypeKind::TPrimitive)
}

fn big(v: &Value) -> BigInt {
    v.as_str().unwrap().parse().unwrap()
}

fn float(v: &Value) -> f64 {
    let t = v.as_str().unwrap();
    match t {
        "inf" => f64::INFINITY,
        "-inf" => f64::NEG_INFINITY,
        "nan" => f64::NAN,
        _ => t.parse().unwrap(),
    }
}

fn variant_value(v: &Value) -> VariantValue {
    let (k, x) = v.as_object().unwrap().iter().next().unwrap();
    match k.as_str() {
        "i" => VariantValue::Int(x.as_str().unwrap().parse().unwrap()),
        "f" => VariantValue::Float(float(x)),
        "s" => VariantValue::Str(x.as_str().unwrap().to_string()),
        "b" => VariantValue::Bool(x.as_bool().unwrap()),
        "c" => VariantValue::Currency(Fraction::new(big(&x[0]), big(&x[1]))),
        _ => VariantValue::None,
    }
}

fn decode(v: &Value) -> Val {
    let (k, x) = v.as_object().unwrap().iter().next().unwrap();
    match k.as_str() {
        "b" => Val::Bool(x.as_bool().unwrap()),
        "i" => Val::Int(x.as_str().unwrap().parse().unwrap()),
        "f" => Val::Real(Real::Float(float(x))),
        "x" => Val::Real(x87::real(big(&x[0]), x[1].as_i64().unwrap())),
        "c" => Val::Currency(Fraction::new(big(&x[0]), big(&x[1]))),
        "s" => Val::Str(x.as_str().unwrap().to_string()),
        "v" => {
            let vtype = x[0].as_u64().unwrap() as u32;
            let value = if x[1].is_null() { VariantValue::None } else { variant_value(&x[1]) };
            Val::Variant(Variant::new(vtype, value))
        }
        _ => Val::Nil,
    }
}

fn canon(r: InnoResult<Val>) -> String {
    match r {
        Ok(Val::Bool(b)) => if b { "True" } else { "False" }.into(),
        Ok(v) => v.repr(),
        Err(e) => error(&e),
    }
}

fn error(e: &InnoError) -> String {
    match e {
        InnoError::Ifps(x) => format!("E:{}:{}", x.kind.name(), x.message),
        other => format!("X:{}", other.class_name()),
    }
}

fn aop(name: &str) -> AOp {
    (0..11).filter_map(AOp::from_int).find(|a| format!("{a:?}") == name).unwrap()
}

fn cop(name: &str) -> COp {
    (0..8).filter_map(COp::from_int).find(|c| format!("{c:?}") == name).unwrap()
}

#[test]
fn pascal_matrices() {
    let machines = [
        Machine { dialect: Dialect::Inno6, runtime: Runtime::win32(FormatSettings::default(), x87::DEFAULT_CONTROL_WORD) },
        Machine { dialect: Dialect::Inno7, runtime: Runtime::win32(FormatSettings::default(), x87::DEFAULT_CONTROL_WORD) },
    ];
    let rows = lines("inno_emulator_pascal.jsonl");
    let mut failed = 0;
    let mut shown = 0;
    for row in &rows {
        let m = &machines[if row["d"].as_u64() == Some(6) { 0 } else { 1 }];
        let t = type_of(row["t"].as_str().unwrap());
        let a = row.get("a").map(decode).unwrap_or(Val::Nil);
        let s = row.get("s").and_then(|x| x.as_str()).map(type_of);
        let b = row.get("b").map(decode).unwrap_or(Val::Nil);
        let got = match row["op"].as_str().unwrap() {
            "negate" => canon(pascal::negate(&t, &a, &m.runtime)),
            "invert" => canon(pascal::invert(&t, &a, &m.runtime)),
            "not" => canon(pascal::logical_not(&t, &a, &m.runtime)),
            "step" => canon(pascal::step(&t, &a, true, m)),
            "truth" => canon(pascal::truth(&t, &a).map(Val::Bool)),
            "to_variant" => canon(pascal::to_variant(&t, &a, m).map(Val::Variant)),
            "representation" => canon(pascal::representation(&t, &a)),
            "store" => canon(pascal::store(&t, s.as_ref().unwrap(), &b, m)),
            "calc" => canon(pascal::calculate(aop(row["aop"].as_str().unwrap()), &t, &a, s.as_ref().unwrap(), &b, m)),
            "cmp" => canon(pascal::compare(cop(row["cop"].as_str().unwrap()), &t, &a, s.as_ref().unwrap(), &b, m).map(Val::Bool)),
            op => panic!("unknown op {op}"),
        };
        let want = row["out"].as_str().unwrap();
        if got != want {
            failed += 1;
            if shown < 40 {
                shown += 1;
                eprintln!("MISMATCH {row}\n   got: {got}");
            }
        }
    }
    eprintln!("pascal: {} rows, {} failed", rows.len(), failed);
    assert_eq!(failed, 0);
}

fn config() -> IFPSEmulatorConfig {
    IFPSEmulatorConfig { log_calls: true, max_seconds: 0, max_opcodes: 300_000, ..archive_config() }
}

enum Subject {
    Archive(InnoArchive),
    Script,
}

fn emulator(file: &str) -> Option<(IFPSEmulator, Subject)> {
    let (kind, name) = file.split_once('/').unwrap();
    let dir = if kind == "real" { "temp/inno/corpus/real" } else { "temp/inno/corpus/ifps" };
    let data = std::fs::read(root().join(dir).join(name)).ok()?;
    if kind == "real" {
        let archive = InnoArchive::new(data, Logger::default()).expect("archive");
        let emu = IFPSEmulator::of_archive(&archive, config()).expect("emulator");
        Some((emu, Subject::Archive(archive)))
    } else {
        let ifps = IFPSFile::parse(&data, "latin1", None, None).ok()?;
        let emu = IFPSEmulator::of_script(Rc::new(ifps), config()).ok()?;
        Some((emu, Subject::Script))
    }
}

fn outcome(r: InnoResult<String>) -> Value {
    match r {
        Ok(s) => serde_json::json!({ "ok": s }),
        Err(e) => serde_json::json!({ "error": [e.class_name(), e.message()] }),
    }
}

#[test]
fn expand_code_constants() {
    let rows = lines("inno_emulator_expand.jsonl");
    let (mut failed, mut skipped) = (0, 0);
    let mut cache: Option<(String, IFPSEmulator)> = None;
    for row in &rows {
        let file = row["file"].as_str().unwrap();
        if cache.as_ref().map(|(f, _)| f != file).unwrap_or(true) {
            cache = emulator(file).map(|(e, _)| (file.to_string(), e));
        }
        let Some((_, emu)) = cache.as_mut() else {
            skipped += 1;
            continue;
        };
        let text = row["text"].as_str().unwrap();
        let got = outcome(emu.reset(false).and_then(|e| e.expand_constant(text, None)));
        let mut want = row.clone();
        let want = want.as_object_mut().unwrap();
        want.remove("file");
        want.remove("text");
        if got != Value::Object(want.clone()) {
            failed += 1;
            eprintln!("MISMATCH {file} {text}\n  want {want:?}\n   got {got}");
        }
    }
    eprintln!("expand: {} rows, {} failed, {} skipped (corpus file missing)", rows.len(), failed, skipped);
    assert_eq!(failed, 0);
}

#[test]
fn installation_traces() {
    let rows = lines("inno_emulator_trace.jsonl");
    let (mut failed, mut skipped) = (0, 0);
    for row in &rows {
        let file = row["file"].as_str().unwrap();
        let Some((mut emu, subject)) = emulator(file) else {
            skipped += 1;
            continue;
        };
        let info = match &subject {
            Subject::Archive(a) => Some(&a.setup_info),
            Subject::Script => None,
        };
        let mut events: Vec<String> = Vec::new();
        let mut sink = |e: &Event| {
            events.push(e.to_string());
            true
        };
        let result = emu.emulate_installation(info, "", None, None, &mut sink);
        let error = match result {
            Ok(()) => Value::Null,
            Err(e) => serde_json::json!([e.class_name(), e.message()]),
        };
        let want: Vec<String> = row["events"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
        if want != events || error != row["error"] {
            failed += 1;
            let k = want.iter().zip(&events).position(|(a, b)| a != b).unwrap_or(want.len().min(events.len()));
            eprintln!(
                "MISMATCH {file}: {} vs {} events, first difference at {k}\n  want {:?}\n   got {:?}\n  error want {} got {}",
                want.len(),
                events.len(),
                want.get(k),
                events.get(k),
                row["error"],
                error
            );
        }
    }
    eprintln!("trace: {} rows, {} failed, {} skipped", rows.len(), failed, skipped);
    assert_eq!(failed, 0);
}
