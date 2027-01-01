//! `rustfinery::inno::delphi` against `refinery.lib.inno.delphi` (conformance/core/inno_delphi_*.jsonl,
//! written by conformance/tools/inno_delphi_vectors.py).
#![cfg(any(feature = "formats", feature = "formats-archive"))]

use std::rc::Rc;

use num_bigint::BigInt;
use rustfinery::inno::delphi::errors::DelphiError;
use rustfinery::inno::delphi::formatting::{self, VType, VarRec, VarRecValue};
use rustfinery::inno::delphi::fraction::Fraction;
use rustfinery::inno::delphi::numbers::{self, FloatDecimal, FloatFormat, FormatSettings};
use rustfinery::inno::delphi::runtime::{self, CurrencyOperand, Operation, Runtime};
use rustfinery::inno::delphi::strings;
use rustfinery::inno::delphi::variants::{self, Operator, Variant, VariantValue};
use rustfinery::inno::delphi::x87::{self, Format, Real, Rounding, FPU};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------------------------
// decoding

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn big(v: &Value) -> BigInt {
    s(v).parse().unwrap()
}

fn i128v(v: &Value) -> i128 {
    s(v).parse().unwrap()
}

fn parse_float(text: &str) -> f64 {
    match text {
        "nan" => f64::NAN,
        "inf" => f64::INFINITY,
        "-inf" => f64::NEG_INFINITY,
        t => t.parse().unwrap_or_else(|_| panic!("float {t}")),
    }
}

fn real(v: &Value) -> Real {
    if let Some(f) = v.get("float") {
        return Real::Float(parse_float(s(f)));
    }
    let e = &v["ext"];
    Real::Extended(x87::Extended { mantissa: big(&e[0]), exponent: e[1].as_i64().unwrap() })
}

fn frac(v: &Value) -> Fraction {
    Fraction::new(big(&v[0]), big(&v[1]))
}

fn value(v: &Value) -> VariantValue {
    if v.is_null() {
        return VariantValue::None;
    }
    if let Some(i) = v.get("int") {
        return VariantValue::Int(i128v(i));
    }
    if let Some(f) = v.get("float") {
        return VariantValue::Float(parse_float(s(f)));
    }
    if let Some(c) = v.get("cur") {
        return VariantValue::Currency(frac(c));
    }
    if let Some(t) = v.get("str") {
        return VariantValue::Str(s(t).to_string());
    }
    if let Some(b) = v.get("bool") {
        return VariantValue::Bool(b.as_bool().unwrap());
    }
    if let Some(a) = v.get("arr") {
        return VariantValue::Array(a.as_array().unwrap().iter().map(variant).collect());
    }
    if v.get("obj").is_some() {
        return VariantValue::Object(Rc::new(()));
    }
    panic!("value {v}")
}

fn variant(v: &Value) -> Variant {
    Variant { vtype: v["t"].as_u64().unwrap() as u32, value: value(&v["v"]) }
}

fn settings(v: &Value) -> FormatSettings {
    match v.as_u64() {
        None => FormatSettings::default(),
        Some(lcid) => FormatSettings::of_locale(lcid as u32).unwrap(),
    }
}

fn make_runtime(v: &Value) -> Runtime {
    let st = settings(&v["locale"]);
    if v["platform"].as_u64().unwrap() == 32 {
        Runtime::win32(st, v["cw"].as_u64().unwrap() as u32)
    } else {
        Runtime::win64(st)
    }
}

fn unit(v: &Value) -> FPU {
    if v.get("sse").is_some() {
        FPU::sse()
    } else {
        FPU::new(v["cw"].as_u64().unwrap() as u32)
    }
}

fn format_of(v: &Value) -> Option<Format> {
    v.as_str().map(|n| match n {
        "Single" => Format::Single,
        "Double" => Format::Double,
        _ => Format::Extended,
    })
}

fn rounding(v: &Value) -> Option<Rounding> {
    v.as_u64().map(|r| Rounding::from_bits(r as u32))
}

fn operation(v: &Value) -> Operation {
    match s(v) {
        "+" => Operation::Add,
        "-" => Operation::Subtract,
        "*" => Operation::Multiply,
        _ => Operation::Divide,
    }
}

fn varrec(v: &Value) -> VarRec {
    let kind = VType::from_code(v["kind"].as_u64().unwrap() as u8).unwrap();
    let x = &v["value"];
    let value = if x.is_null() {
        VarRecValue::None
    } else if let Some(i) = x.get("int") {
        VarRecValue::Int(i128v(i))
    } else if x.get("float").is_some() || x.get("ext").is_some() {
        VarRecValue::Real(real(x))
    } else if let Some(t) = x.get("str") {
        VarRecValue::Str(s(t).to_string())
    } else if let Some(var) = x.get("variant") {
        VarRecValue::Variant(variant(var))
    } else if let Some(b) = x.get("bool") {
        VarRecValue::Int(b.as_bool().unwrap() as i128)
    } else {
        VarRecValue::Object(formatting::VarRecObject(Rc::new(())))
    };
    VarRec::new(kind, value)
}

// ---------------------------------------------------------------------------------------------
// encoding

fn e_real(r: &Real) -> Value {
    match r {
        Real::Float(f) => json!({"float": rustfinery::value::float_repr(*f)}),
        Real::Extended(e) => json!({"ext": [e.mantissa.to_string(), e.exponent]}),
    }
}

fn e_int(i: impl ToString) -> Value {
    json!({"int": i.to_string()})
}

fn e_frac(f: &Fraction) -> Value {
    json!({"frac": [f.numerator().to_string(), f.denominator().to_string()]})
}

fn e_str(t: &str) -> Value {
    json!({"str": t})
}

fn e_bool(b: bool) -> Value {
    json!({"bool": b})
}

fn e_tuple(items: Vec<Value>) -> Value {
    json!({"tuple": items})
}

fn e_value(v: &VariantValue) -> Value {
    match v {
        VariantValue::None => Value::Null,
        VariantValue::Int(i) => e_int(i),
        VariantValue::Float(f) => json!({"float": rustfinery::value::float_repr(*f)}),
        VariantValue::Currency(c) => json!({"cur": [c.numerator().to_string(), c.denominator().to_string()]}),
        VariantValue::Str(t) => e_str(t),
        VariantValue::Bool(b) => e_bool(*b),
        VariantValue::Array(items) => json!({"arr": items.iter().map(e_variant_inner).collect::<Vec<_>>()}),
        VariantValue::Object(_) => json!({"obj": 1}),
    }
}

fn e_variant_inner(v: &Variant) -> Value {
    json!({"t": v.vtype, "v": e_value(&v.value)})
}

fn e_variant(v: &Variant) -> Value {
    json!({"variant": e_variant_inner(v)})
}

fn e_err(e: &DelphiError) -> Value {
    json!({"error": [e.class_name(), e.message()]})
}

fn res<T>(r: Result<T, DelphiError>, f: impl FnOnce(T) -> Value) -> Value {
    match r {
        Ok(v) => f(v),
        Err(e) => e_err(&e),
    }
}

fn e_decimal(d: &FloatDecimal) -> Value {
    match d {
        FloatDecimal::Decimal(d) => json!({"decimal": [d.negative, d.digits, d.exponent]}),
        FloatDecimal::Special(sp) => json!({"special": sp.value()}),
    }
}

fn e_settings(st: &FormatSettings) -> Value {
    json!({"settings": [st.decimal_separator, st.thousand_separator, st.currency_string, st.currency_format,
                        st.negative_currency_format, st.currency_decimals]})
}

// ---------------------------------------------------------------------------------------------
// dispatch

fn run(name: &str, a: &Value) -> Option<Value> {
    let r = |k: &str| real(&a[k]);
    Some(match name {
        // x87
        "add" | "subtract" | "multiply" | "divide" | "compare" => {
            let u = unit(&a["unit"]);
            let (x, y) = (r("a"), r("b"));
            match name {
                "add" => res(u.add(&x, &y), |v| e_real(&v)),
                "subtract" => res(u.subtract(&x, &y), |v| e_real(&v)),
                "multiply" => res(u.multiply(&x, &y), |v| e_real(&v)),
                "divide" => res(u.divide(&x, &y), |v| e_real(&v)),
                _ => res(u.compare(&x, &y), |v| v.map(e_int).unwrap_or(Value::Null)),
            }
        }
        "square_root" => res(unit(&a["unit"]).square_root(&r("a")), |v| e_real(&v)),
        "result" => res(unit(&a["unit"]).result(&r("a")), |v| e_real(&v)),
        "negate" if a.get("unit").is_some() => e_real(&unit(&a["unit"]).negate(&r("a"))),
        "absolute" => e_real(&unit(&a["unit"]).absolute(&r("a"))),
        "sine" => res(unit(&a["unit"]).sine(&r("a")), |v| e_real(&v)),
        "cosine" => res(unit(&a["unit"]).cosine(&r("a")), |v| e_real(&v)),
        "integer" => res(unit(&a["unit"]).integer(&r("a"), rounding(&a["rounding"])), e_int),
        "round_integral" => res(unit(&a["unit"]).round_integral(&r("a"), rounding(&a["rounding"])), |v| e_real(&v)),
        "round" => res(
            unit(&a["unit"]).round(&r("a"), format_of(&a["fmt"]).unwrap(), rounding(&a["rounding"])),
            |v| e_real(&v),
        ),
        "store" => res(unit(&a["unit"]).store(&r("a"), format_of(&a["fmt"]).unwrap()), |v| e_real(&v)),
        "pi" => res(unit(&a["unit"]).pi(), |v| e_real(&v)),
        "rational" => res(unit(&a["unit"]).rational(&big(&a["n"]), &big(&a["d"]), format_of(&a["fmt"])), |v| e_real(&v)),
        "load" => e_real(&unit(&a["unit"]).load(big(&a["n"]))),
        "is_special" => e_bool(x87::is_special(&r("a"))),
        "is_negative" => e_bool(x87::is_negative(&r("a"))),
        "exact" => e_frac(&x87::exact(&r("a"))),
        "parts" => {
            let (m, e) = x87::parts(&r("a"));
            e_tuple(vec![e_int(m), e_int(e)])
        }
        "real" => e_real(&x87::real(big(&a["m"]), a["e"].as_i64().unwrap())),
        // numbers
        "val_integer" => {
            let (v, e) = numbers::val_integer(s(&a["text"]), a["bits"].as_u64().unwrap() as u32);
            e_tuple(vec![e_int(v), e_int(e)])
        }
        "val_unsigned" => {
            let (v, e) = numbers::val_unsigned(s(&a["text"]));
            e_tuple(vec![e_int(v), e_int(e)])
        }
        "str_to_int64" => res(numbers::str_to_int64(s(&a["text"])), e_int),
        "str_to_int64_default" => e_int(numbers::str_to_int64_default(s(&a["text"]), -7)),
        "str_to_uint64" => res(numbers::str_to_uint64(s(&a["text"])), e_int),
        "str_to_uint64_default" => e_int(numbers::str_to_uint64_default(s(&a["text"]), 7)),
        "val_float" => {
            let rt = make_runtime(&a["runtime"]);
            res(numbers::val_float(s(&a["text"]), &rt.library), |(v, e)| {
                e_tuple(vec![v.map(|v| e_real(&v)).unwrap_or(Value::Null), e_int(e)])
            })
        }
        "float_to_str" => res(numbers::float_to_str(&r("a"), &make_runtime(&a["runtime"])), |t| e_str(&t)),
        "float_to_text" => res(
            numbers::float_to_text(
                &r("a"),
                FloatFormat::from_value(s(&a["style"])).unwrap(),
                a["precision"].as_i64().unwrap(),
                a["digits"].as_i64().unwrap(),
                &make_runtime(&a["runtime"]),
            ),
            |t| e_str(&t),
        ),
        "str_fixed" => res(
            numbers::str_fixed(&r("a"), a["decimals"].as_i64().unwrap(), &make_runtime(&a["runtime"]).library),
            |t| e_str(&t),
        ),
        "decimal" => res(
            numbers::decimal(
                &r("a"),
                a["precision"].as_i64().unwrap(),
                a["decimals"].as_i64(),
                &make_runtime(&a["runtime"]).library,
                a["denormal_is_zero"].as_bool().unwrap(),
            ),
            |d| e_decimal(&d),
        ),
        "ole_number" => match numbers::ole_number(s(&a["text"]), &settings(&a["locale"])) {
            None => Value::Null,
            Some(n) => json!({"ole": [[n.value.numerator().to_string(), n.value.denominator().to_string()], n.exponent]}),
        },
        "shortest" => e_str(&numbers::shortest(&r("a"))),
        "of_locale" => match FormatSettings::of_locale(a["lcid"].as_u64().unwrap() as u32) {
            Ok(st) => e_settings(&st),
            Err(m) => json!({"error": ["Python:ValueError", m]}),
        },
        "trim" => e_str(strings::trim(s(&a["text"]))),
        "trim_left" => e_str(strings::trim_left(s(&a["text"]))),
        "trim_right" => e_str(strings::trim_right(s(&a["text"]))),
        // runtime
        "control_word" => e_int(make_runtime(&a["runtime"]).control_word()),
        "currency_arithmetic" => {
            let rt = make_runtime(&a["runtime"]);
            let b = &a["b"];
            let operand = if let Some(c) = b.get("cur") {
                CurrencyOperand::Currency(frac(c))
            } else if let Some(i) = b.get("int") {
                CurrencyOperand::Integer(big(i))
            } else {
                CurrencyOperand::Real(real(b))
            };
            res(rt.currency_arithmetic(operation(&a["op"]), &frac(&a["a"]), &operand), |f| e_frac(&f))
        }
        "currency_to_real" => res(make_runtime(&a["runtime"]).currency_to_real(&frac(&a["a"])), |v| e_real(&v)),
        "check_currency_divisor" => res(make_runtime(&a["runtime"]).check_currency_divisor(&frac(&a["a"])), |_| Value::Null),
        "real_divided_by_currency" => res(
            make_runtime(&a["runtime"]).real_divided_by_currency(&r("a"), &frac(&a["b"]), format_of(&a["fmt"]).unwrap()),
            |v| e_real(&v),
        ),
        "currency" => res(make_runtime(&a["runtime"]).currency(&r("a")), |f| e_frac(&f)),
        "variant_currency" => res(make_runtime(&a["runtime"]).variant_currency(&r("a")), |f| e_frac(&f)),
        "currency_of_integer" => res(make_runtime(&a["runtime"]).currency_of_integer(&big(&a["n"])), |f| e_frac(&f)),
        "int64_division" => res(make_runtime(&a["runtime"]).int64_division(i128v(&a["a"]), i128v(&a["b"])), |(q, m)| {
            e_tuple(vec![e_int(q), e_int(m)])
        }),
        "real_arithmetic" => res(
            make_runtime(&a["runtime"]).real_arithmetic(operation(&a["op"]), &r("a"), &r("b"), format_of(&a["fmt"]).unwrap()),
            |v| e_real(&v),
        ),
        "set_control_word" => {
            let platform = a["platform"].as_u64().unwrap();
            let mut rt = if platform == 32 {
                Runtime::win32(FormatSettings::default(), 0x1332)
            } else {
                Runtime::win64(FormatSettings::default())
            };
            rt.set_control_word(a["cw"].as_u64().unwrap() as u32);
            e_tuple(vec![
                e_int(rt.control_word()),
                e_int(rt.fpu.control()),
                e_int(rt.library.unit.control()),
                e_int(rt.fpu.rounding as u32),
                e_str(rt.fpu.precision.name()),
            ])
        }
        "units" => e_int(runtime::units(&frac(&a["a"]))),
        "truncated_division" => res(runtime::truncated_division(i128v(&a["a"]), i128v(&a["b"])), |(q, m)| {
            e_tuple(vec![e_int(q), e_int(m)])
        }),
        // variants
        "to_integer" | "to_int64" | "to_uint64" | "to_cardinal" | "to_real" | "to_currency" | "to_string" | "to_text"
        | "to_boolean" | "negate" | "invert" | "to_dispatch" | "to_string_target" => {
            let rt = make_runtime(&a["runtime"]);
            let v = variant(&a["v"]);
            match name {
                "to_integer" => res(variants::to_integer(&v, &rt), e_int),
                "to_int64" => res(variants::to_int64(&v, &rt), e_int),
                "to_uint64" => res(variants::to_uint64(&v, &rt), e_int),
                "to_cardinal" => res(variants::to_cardinal(&v, &rt), e_int),
                "to_real" => res(variants::to_real(&v, &rt), |x| e_real(&x)),
                "to_currency" => res(variants::to_currency(&v, &rt), |f| e_frac(&f)),
                "to_string" => res(variants::to_string(&v, &rt, "OleStr"), |t| e_str(&t)),
                "to_string_target" => res(variants::to_string(&v, &rt, "AnsiString"), |t| e_str(&t)),
                "to_text" => res(variants::to_text(&v, &rt), |t| e_str(&t)),
                "to_boolean" => res(variants::to_boolean(&v, &rt), e_bool),
                "negate" => res(variants::negate(&v, &rt), |x| e_variant(&x)),
                "invert" => res(variants::invert(&v, &rt), |x| e_variant(&x)),
                _ => res(variants::to_dispatch(&v, &rt), |x| e_bool(x.is_none())),
            }
        }
        "type_text" => e_str(&variants::type_text(&variant(&a["v"]))),
        "is_float" => e_bool(variants::is_float(&variant(&a["v"]))),
        "operate" => {
            let rt = make_runtime(&a["runtime"]);
            let op = Operator::from_value(s(&a["op"])).unwrap();
            res(variants::operate(op, &variant(&a["a"]), &variant(&a["b"]), &rt), |x| e_variant(&x))
        }
        "compare" if a.get("runtime").is_some() => unreachable!(),
        "currency_text" => e_str(&variants::currency_text(&frac(&a["a"]), &settings(&a["locale"]))),
        "from_python" => {
            let x = &a["x"];
            let v = if x.is_null() {
                variants::from_none()
            } else if let Some(b) = x.get("bool") {
                variants::from_bool(b.as_bool().unwrap())
            } else if let Some(i) = x.get("int") {
                variants::from_bigint(&big(i))
            } else if x.get("float").is_some() || x.get("ext").is_some() {
                variants::from_real(&real(x))
            } else if let Some(c) = x.get("cur") {
                variants::from_currency(frac(c))
            } else if let Some(t) = x.get("str") {
                variants::from_str(s(t))
            } else if let Some(items) = x.get("list") {
                variants::from_list(
                    items
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|i| match value(i) {
                            VariantValue::Int(n) => variants::from_int(n),
                            VariantValue::Str(t) => variants::from_str(t),
                            other => panic!("{other:?}"),
                        })
                        .collect(),
                )
            } else {
                return None;
            };
            e_variant(&v)
        }
        // formatting
        "format" | "format_reserve" => {
            let rt = make_runtime(&a["runtime"]);
            let args: Vec<VarRec> = a["args"].as_array().unwrap().iter().map(varrec).collect();
            let fmt = s(&a["fmt"]);
            if name == "format" {
                res(formatting::format::<DelphiError>(fmt, &args, &rt, None), |t| e_str(&t))
            } else {
                let mut reserved: Vec<i64> = Vec::new();
                let mut reserve = |n: i64| -> Result<(), DelphiError> {
                    reserved.push(n);
                    if n > 100000 {
                        Err(DelphiError::Undefined("reserve limit".into()))
                    } else {
                        Ok(())
                    }
                };
                let text = res(formatting::format::<DelphiError>(fmt, &args, &rt, Some(&mut reserve)), |t| e_str(&t));
                json!({"text": text, "reserved": reserved})
            }
        }
        _ => return None,
    })
}

fn run_compare(a: &Value) -> Value {
    let rt = make_runtime(&a["runtime"]);
    res(variants::compare(&variant(&a["a"]), &variant(&a["b"]), &rt), e_int)
}

fn check(file: &str) {
    let path = format!("{}/conformance/core/inno_delphi_{file}.jsonl", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut failures = Vec::new();
    let mut total = 0usize;
    let mut skipped = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).unwrap();
        let name = s(&row["fn"]);
        let args = &row["args"];
        let want = &row["result"];
        let python_crash = want
            .get("error")
            .and_then(|e| e[0].as_str())
            .is_some_and(|c| c.starts_with("Python:") && name != "of_locale");
        if python_crash {
            skipped += 1;
            continue;
        }
        total += 1;
        let got = if name == "compare" && args.get("runtime").is_some() {
            Some(run_compare(args))
        } else {
            let a = args.clone();
            let n = name.to_string();
            match std::panic::catch_unwind(move || run(&n, &a)) {
                Ok(v) => v,
                Err(_) => Some(json!({"panic": true})),
            }
        };
        match got {
            None => failures.push(format!("unsupported function {name}")),
            Some(got) if &got != want => failures.push(format!("{name} {args}\n   want {want}\n    got {got}")),
            _ => {}
        }
    }
    for f in failures.iter().take(40) {
        println!("{f}");
    }
    println!("{file}: {} of {total} vectors differ, {skipped} skipped (Python raised a non-Delphi exception)", failures.len());
    assert!(failures.is_empty(), "{file}: {} of {total} vectors differ", failures.len());
}

#[test]
fn x87() {
    check("x87");
}

#[test]
fn numbers() {
    check("numbers");
}

#[test]
fn float_text() {
    check("float_text");
}

#[test]
fn parse() {
    check("parse");
}

#[test]
fn runtime() {
    check("runtime");
}

#[test]
fn variants() {
    check("variants");
}

#[test]
fn variants_other() {
    check("variants_other");
}

#[test]
fn format() {
    check("format");
}
