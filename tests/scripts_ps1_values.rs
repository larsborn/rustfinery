//! A differential test of the PowerShell value domain (`src/scripts/ps1/analysis/values/`)
//! against what `refinery.lib.scripts.ps1.analysis.values` computes, recorded by
//! `conformance/tools/scripts_ps1_values_vectors.py` into `conformance/core/scripts_ps1_values*.jsonl`.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::cmp::Ordering;
use std::fs;
use std::path::Path;

use num_bigint::BigInt;
use rustfinery::scripts::base::pystr;
use rustfinery::scripts::ps1::analysis::values as V;
use rustfinery::scripts::ps1::analysis::values::decimal::{int_truediv, Context, Decimal, Number, Rounding};
use rustfinery::scripts::ps1::analysis::values::{ArrayRef, Fact, Outcome, Payload, ValueSettings};
use rustfinery::scripts::ps1::dotnet::TypeName;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::base::NodeId;
use serde_json::{json, Value as Json};

/// The type table and the operand pool of a fact vector file, and the encoding of facts.
struct Codec {
    types: Vec<TypeName>,
    pool: Vec<Fact>,
}

impl Codec {
    fn new(header: &Json) -> Codec {
        let table = header["types"].as_array().unwrap();
        let mut types: Vec<TypeName> = Vec::new();
        fn build(table: &[Json], k: usize) -> TypeName {
            let e = table[k].as_array().unwrap();
            TypeName {
                name: e[0].as_str().unwrap().to_string(),
                arity: e[1].as_u64().unwrap() as usize,
                arguments: e[2].as_array().unwrap().iter().map(|a| build(table, a.as_u64().unwrap() as usize)).collect(),
                ranks: e[3].as_array().unwrap().iter().map(|r| r.as_u64().unwrap() as usize).collect(),
                pointers: e[4].as_u64().unwrap() as usize,
                byref: e[5].as_bool().unwrap(),
                assembly: e[6].as_str().map(str::to_string),
            }
        }
        for k in 0..table.len() {
            types.push(build(table, k));
        }
        Codec { types, pool: Vec::new() }
    }

    fn set_pool(&mut self, row: &Json) {
        self.pool = row["pool"].as_array().unwrap().iter().map(|f| self.fact(f)).collect();
    }

    fn ty(&self, j: &Json) -> TypeName {
        self.types[j.as_u64().unwrap() as usize].clone()
    }

    fn type_index(&self, t: &TypeName) -> Json {
        match self.types.iter().position(|x| x == t) {
            Some(k) => json!(k),
            None => json!(format!("missing {}", t)),
        }
    }

    fn text_in(j: &Json) -> String {
        if let Some(s) = j.get("s") {
            return s.as_str().unwrap().to_string();
        }
        j["u"].as_array().unwrap().iter().map(|c| pystr::chr(c.as_u64().unwrap() as u32).unwrap()).collect()
    }

    fn text_out(s: &str) -> Json {
        let n = pystr::len(s);
        if n > 256 {
            return json!({"L": [n, Codec::text_out(pystr::slice(s, 0, 64)), Codec::text_out(pystr::slice(s, n - 64, n))]});
        }
        if s.chars().any(pystr::is_surrogate) {
            return json!({"u": s.chars().map(pystr::ord).collect::<Vec<u32>>()});
        }
        json!({"s": s})
    }

    fn payload(&self, j: &Json) -> Payload {
        if let Some(b) = j.get("b") {
            return Payload::Bool(b.as_bool().unwrap());
        }
        if let Some(i) = j.get("i") {
            return Payload::Int(i.as_str().unwrap().parse().unwrap());
        }
        if let Some(f) = j.get("f") {
            return Payload::Float(pystr::float(f.as_str().unwrap()).unwrap());
        }
        if let Some(d) = j.get("d") {
            return Payload::Decimal(dec(d));
        }
        if let Some(a) = j.get("a") {
            return Payload::Tuple(a.as_array().unwrap().iter().map(|f| self.fact(f)).collect());
        }
        Payload::Str(Codec::text_in(j))
    }

    fn fact(&self, j: &Json) -> Fact {
        match j {
            Json::String(s) if s == "U" => Fact::Unknown,
            Json::String(s) if s == "N" => Fact::Null,
            _ => {
                if let Some(t) = j.get("t") {
                    return Fact::Typed(self.ty(t));
                }
                if let Some(t) = j.get("A") {
                    return Fact::Array(ArrayRef::new(self.ty(t), j["e"].as_array().unwrap().iter().map(|f| self.fact(f)).collect()));
                }
                Fact::constant(self.ty(&j["c"]), self.payload(&j["p"]))
            }
        }
    }

    fn payload_out(&self, p: &Payload) -> Json {
        match p {
            Payload::Bool(b) => json!({"b": b}),
            Payload::Int(i) => json!({"i": i.to_string()}),
            Payload::Float(f) => json!({"f": rustfinery::value::float_repr(*f)}),
            Payload::Decimal(d) => json!({"d": dec_json(d)["d"]}),
            Payload::Str(s) => Codec::text_out(s),
            Payload::Tuple(items) => {
                if items.len() > 64 {
                    let head: Vec<Json> = items[..8].iter().map(|f| self.fact_out(f, None, None)).collect();
                    let tail: Vec<Json> = items[items.len() - 8..].iter().map(|f| self.fact_out(f, None, None)).collect();
                    return json!({"aL": [items.len(), head, tail]});
                }
                json!({"a": items.iter().map(|f| self.fact_out(f, None, None)).collect::<Vec<Json>>()})
            }
        }
    }

    fn fact_out(&self, f: &Fact, left: Option<&Fact>, right: Option<&Fact>) -> Json {
        match f {
            Fact::Unknown => json!("U"),
            Fact::Null => json!("N"),
            Fact::Typed(t) => json!({"t": self.type_index(t)}),
            Fact::Constant(c) => json!({"c": self.type_index(&c.ty), "p": self.payload_out(&c.payload)}),
            Fact::Array(a) => {
                let same = if left.is_some_and(|l| l == f) {
                    json!("l")
                } else if right.is_some_and(|r| r == f) {
                    json!("r")
                } else {
                    Json::Null
                };
                let elements: Vec<Json> = a.elements().iter().map(|e| self.fact_out(e, None, None)).collect();
                json!({"A": self.type_index(&a.ty()), "e": elements, "is": same})
            }
        }
    }

    fn outcome_out(&self, o: &Outcome, left: Option<&Fact>, right: Option<&Fact>) -> Json {
        json!([o.throws.value(), self.fact_out(&o.value, left, right)])
    }

    fn opt_text(s: Option<String>) -> Json {
        s.map_or(Json::Null, |s| Codec::text_out(&s))
    }
}

/// A result, or the raise the reference records in its place.
fn raised_or(value: Json) -> Json {
    match V::take_raised() {
        Some(_) => json!({"raise": "*"}),
        None => value,
    }
}

/// Equality, where a `{"raise": ..}` of the reference (at any depth) matches any noted raise.
fn same_or_raise(expected: &Json, got: &Json) -> bool {
    if expected.get("raise").is_some() {
        return got.get("raise").is_some();
    }
    match (expected, got) {
        (Json::Array(a), Json::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_or_raise(x, y)),
        _ => expected == got,
    }
}

fn number_out(codec: &Codec, n: &Number) -> Json {
    match n {
        Number::Int(i) => codec.payload_out(&Payload::Int(i.clone())),
        Number::Float(f) => codec.payload_out(&Payload::Float(*f)),
        Number::Decimal(d) => codec.payload_out(&Payload::Decimal(d.clone())),
    }
}

fn run_big<F: FnOnce() + Send + 'static>(f: F) {
    std::thread::Builder::new().stack_size(1 << 30).spawn(f).unwrap().join().unwrap();
}

#[test]
fn per_fact_readers() {
    run_big(|| {
        let rows = rows("scripts_ps1_values_facts.jsonl");
        let mut codec = Codec::new(&rows[0]);
        codec.set_pool(&rows[1]);
        let targets: Vec<TypeName> = rows[0]["targets"].as_array().unwrap().iter().map(|t| codec.ty(t)).collect();
        let tests: Vec<String> = rows[0]["tests"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().to_string()).collect();
        let mut report = Report::new();
        for row in &rows[2..] {
            if let Some(k) = row.get("f") {
                let f = &codec.pool[k.as_u64().unwrap() as usize];
                let label = f.repr();
                let mut check = |key: &str, got: Json| {
                    let got = raised_or(got);
                    let expected = &row[key];
                    report.check(same_or_raise(expected, &got), || format!("{} of {}: expected {} got {}", key, label, expected, got));
                };
                check("truth", json!(V::truth_of(f)));
                check("coerced", Codec::opt_text(V::coerced_text(f)));
                check("invariant", Codec::opt_text(V::invariant_text(f)));
                check("sort", V::sort_key(f).map_or(Json::Null, |n| number_out(&codec, &n)));
                check("frozen", codec.fact_out(&V::frozen(f), None, None));
                check("survives", json!(V::survives_being_written(f)));
                check("integer", json!(V::integer_of(f).map(|i| i.to_string())));
                check("ordinal", json!(V::ordinal_of(f).map(|i| i.to_string())));
                check("text", Codec::opt_text(V::text_of(f)));
                check("value", json!(V::is_value(f)));
                check("type", V::type_of(f).map_or(Json::Null, |t| codec.type_index(&t)));
                check(
                    "elements",
                    V::elements_of(f).map_or(Json::Null, |es| json!(es.iter().map(|e| codec.fact_out(e, None, None)).collect::<Vec<_>>())),
                );
                let type_tests: Vec<Json> = tests.iter().map(|t| json!(V::type_test(f, t.as_str()))).collect();
                check("tests", json!(type_tests));
                let mut tree = Ps1Tree::new();
                let rendered = V::render(&mut tree, f).map(|n| node_out(&tree, Some(n)));
                check("render", rendered.unwrap_or(Json::Null));
                let converted: Vec<Json> = targets.iter().map(|t| raised_or(codec.outcome_out(&V::convert(f, t), Some(f), None))).collect();
                check("convert", json!(converted));
                let settings = ValueSettings::default();
                let as_: Vec<Json> = targets.iter().map(|t| raised_or(codec.outcome_out(&V::convert_as(f, t, &settings), Some(f), None))).collect();
                check("as", json!(as_));
                let unary: Vec<Json> =
                    ["-", "+", "-not", "!", "-bnot", "-NOT", "-x"].iter().map(|op| raised_or(codec.outcome_out(&V::apply_unary(op, f), None, None))).collect();
                check("unary", json!(unary));
                let grid: Vec<Json> = targets[..16]
                    .iter()
                    .map(|t| raised_or(codec.outcome_out(&V::convert_by_the_grid(f, t, &settings), Some(f), None)))
                    .collect();
                check("grid", json!(grid));
            } else if let Some(raw) = row.get("num") {
                let raw = raw.as_str().unwrap();
                let got = raised_or(codec.fact_out(&V::numeral(raw), None, None));
                report.check(same_or_raise(&row["x"], &got), || format!("numeral {:?}: expected {} got {}", raw, row["x"], got));
            } else if let Some(sw) = row.get("sw") {
                let l = &codec.pool[sw[0].as_u64().unwrap() as usize];
                let r = &codec.pool[sw[1].as_u64().unwrap() as usize];
                let cs = row["cs"].as_bool().unwrap();
                let got = json!(V::switch_matches(l, r, cs));
                report.check(got == row["x"], || format!("switch {} {} {}: expected {} got {}", l, r, cs, row["x"], got));
            } else if let Some(p) = row.get("fact_of") {
                fn py(j: &Json) -> V::PyValue {
                    if j.get("n").is_some() {
                        V::PyValue::None
                    } else if let Some(b) = j.get("b") {
                        V::PyValue::Bool(b.as_bool().unwrap())
                    } else if let Some(i) = j.get("i") {
                        V::PyValue::Int(i.as_str().unwrap().parse().unwrap())
                    } else if let Some(f) = j.get("f") {
                        V::PyValue::Float(pystr::float(f.as_str().unwrap()).unwrap())
                    } else if let Some(s) = j.get("s") {
                        V::PyValue::Str(s.as_str().unwrap().to_string())
                    } else if let Some(q) = j.get("q") {
                        V::PyValue::Seq(q.as_array().unwrap().iter().map(py).collect())
                    } else {
                        V::PyValue::Other
                    }
                }
                let got = codec.fact_out(&V::fact_of(&py(p)), None, None);
                report.check(got == row["x"], || format!("fact_of {}: expected {} got {}", p, row["x"], got));
            } else if let Some(at) = row.get("at") {
                let t = codec.ty(&at[0]);
                let n: BigInt = at[1].as_str().unwrap().parse().unwrap();
                let got = codec.fact_out(&V::integer_at(&t, &n), None, None);
                report.check(got == row["x"], || format!("integer_at {} {}: expected {} got {}", t, n, row["x"], got));
                if let Some(expected) = row.get("pat") {
                    let got = codec.fact_out(&V::pattern_at(&t, &n), None, None);
                    report.check(&got == expected, || format!("pattern_at {} {}: expected {} got {}", t, n, expected, got));
                }
            } else if let Some(text) = row.get("cs") {
                let text = text.as_str().unwrap();
                report.check(json!(V::convert_signed(text)) == row["x"], || format!("CONVERT_SIGNED {:?}", text));
                let patterns: Vec<bool> = [2, 8, 16].iter().map(|&b| V::convert_pattern(b, text).unwrap()).collect();
                report.check(json!(patterns) == row["cp"], || format!("CONVERT_PATTERN {:?}", text));
            } else if let Some(text) = row.get("char") {
                let got = codec.fact_out(&V::char_fact(text.as_str().unwrap()), None, None);
                report.check(got == row["x"], || format!("char_fact {}: expected {} got {}", text, row["x"], got));
            } else if let Some(facts) = row.get("coll") {
                let facts: Vec<Fact> = facts.as_array().unwrap().iter().map(|f| codec.fact(f)).collect();
                let got = codec.fact_out(&V::collection_fact(facts), None, None);
                report.check(got == row["x"], || format!("collection_fact: expected {} got {}", row["x"], got));
            }
        }
        report.finish("facts");
    });
}

fn apply_file(name: &'static str) {
    run_big(move || {
        let rows = rows(name);
        let mut codec = Codec::new(&rows[0]);
        codec.set_pool(&rows[1]);
        let mut report = Report::new();
        for row in &rows[2..] {
            let op = row["a"].as_str().unwrap();
            let l = &codec.pool[row["l"].as_u64().unwrap() as usize];
            let r = &codec.pool[row["r"].as_u64().unwrap() as usize];
            let settings = match row.get("s") {
                Some(s) => ValueSettings { max_size: s[0].as_u64().unwrap() as usize, separator: s[1].as_str().map(str::to_string) },
                None => ValueSettings::default(),
            };
            let got = raised_or(codec.outcome_out(&V::apply_with(op, l, r, &settings), Some(l), Some(r)));
            report.check(same_or_raise(&row["x"], &got), || format!("{} {} {}: expected {} got {}", l, op, r, row["x"], got));
        }
        report.finish(name);
    });
}

#[test]
fn apply_arithmetic() {
    apply_file("scripts_ps1_values_apply.jsonl");
}

#[test]
fn apply_bitwise_logical_comparison() {
    apply_file("scripts_ps1_values_apply2.jsonl");
}

#[test]
fn apply_other_operators() {
    apply_file("scripts_ps1_values_apply3.jsonl");
}

/// The structure of a rendered expression, as the generator writes it.
fn node_out(tree: &Ps1Tree, node: Option<NodeId>) -> Json {
    let Some(node) = node else {
        return Json::Null;
    };
    match tree.kind(node) {
        Ps1::Variable { name, .. } => json!(["Variable", name]),
        Ps1::StringLiteral { value, .. } => json!(["String", Codec::text_out(value)]),
        Ps1::IntegerLiteral { raw, .. } => json!(["Int", raw]),
        Ps1::RealLiteral { raw, .. } => json!(["Real", raw]),
        Ps1::CastExpression { type_name, operand } => json!(["Cast", type_name, node_out(tree, *operand)]),
        Ps1::ArrayExpression { body } => json!(["ArrayExpr", body.iter().map(|&n| node_out(tree, Some(n))).collect::<Vec<_>>()]),
        Ps1::ArrayLiteral { elements } => json!(["ArrayLit", elements.iter().map(|&n| node_out(tree, Some(n))).collect::<Vec<_>>()]),
        Ps1::ParenExpression { expression } => json!(["Paren", node_out(tree, *expression)]),
        other => json!(["Other", other.class_name()]),
    }
}

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} exists", name));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

struct Report {
    failures: usize,
    total: usize,
    verbose: bool,
}

impl Report {
    fn new() -> Report {
        Report { failures: 0, total: 0, verbose: std::env::var("RF_VERBOSE").is_ok() }
    }

    fn check(&mut self, ok: bool, what: impl FnOnce() -> String) {
        self.total += 1;
        if !ok {
            self.failures += 1;
            if self.verbose || self.failures <= 10 {
                eprintln!("MISMATCH {}", what());
            }
        }
    }

    fn finish(self, name: &str) {
        eprintln!("{}: {} of {} checks fail", name, self.failures, self.total);
        assert_eq!(self.failures, 0);
    }
}

fn dec(value: &Json) -> Decimal {
    let sign = value[0].as_i64().unwrap() != 0;
    let digits: Vec<u8> = value[1].as_str().unwrap().bytes().map(|b| b - b'0').collect();
    Decimal::from_tuple(sign, &digits, value[2].as_i64().unwrap())
}

fn dec_json(d: &Decimal) -> Json {
    let (sign, digits, exp) = d.as_tuple();
    let digits: String = digits.iter().map(|d| (b'0' + d) as char).collect();
    serde_json::json!({"d": [sign, digits, exp]})
}

fn opt_dec_json(d: Option<Decimal>) -> Json {
    match d {
        Some(d) => dec_json(&d),
        None => serde_json::json!({"raise": "*"}),
    }
}

fn same(expected: &Json, got: &Json) -> bool {
    if expected.get("raise").is_some() {
        return got.get("raise").is_some();
    }
    expected == got
}

fn cmp_int(o: Ordering) -> i64 {
    match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

#[test]
fn python_decimal() {
    let mut report = Report::new();
    let p120 = Context::with_prec(120);
    let contexts = [("p120", Context::with_prec(120)), ("p28", Context::with_prec(28)), ("p5", Context::with_prec(5))];
    let step = Decimal::from_i64(1).scaleb(-28, &Context::default_context()).unwrap();
    for row in rows("scripts_ps1_values_decimal.jsonl") {
        match row["op"].as_str().unwrap() {
            "unary" => {
                let d = dec(&row["a"]);
                report.check(d.to_sci_string() == row["str"].as_str().unwrap(), || format!("str {:?} {}", row["a"], d.to_sci_string()));
                report.check(d.format_f() == row["f"].as_str().unwrap(), || format!("f {:?} {}", row["a"], d.format_f()));
                report.check(rustfinery::value::float_repr(d.to_f64()) == row["float"].as_str().unwrap(), || format!("float {:?}", row["a"]));
                report.check(serde_json::json!({"i": d.round().to_string()}) == row["round"], || format!("round {:?}", row["a"]));
                let integral = dec_json(&d.to_integral_value(Rounding::HalfEven));
                report.check(integral == row["integral"] && integral == row["integral120"], || format!("integral {:?}", row["a"]));
                report.check(d.adjusted() == row["adjusted"].as_i64().unwrap(), || format!("adjusted {:?}", row["a"]));
                report.check(dec_json(&d.copy_negate())["d"] == row["neg"], || format!("neg {:?}", row["a"]));
                let qdown = opt_dec_json(d.quantize(&step, Rounding::HalfDown, &p120));
                report.check(same(&row["qdown"], &qdown), || format!("qdown {:?} {}", row["a"], qdown));
                let qup = opt_dec_json(d.quantize(&step, Rounding::HalfUp, &p120));
                report.check(same(&row["qup"], &qup), || format!("qup {:?} {}", row["a"], qup));
                report.check(d.is_negative() == row["lt0"].as_bool().unwrap(), || format!("lt0 {:?}", row["a"]));
            }
            "binary" => {
                let (a, b) = (dec(&row["a"]), dec(&row["b"]));
                report.check(cmp_int(a.cmp_value(&b)) == row["cmp"].as_i64().unwrap(), || format!("cmp {:?} {:?}", row["a"], row["b"]));
                for (name, context) in &contexts {
                    let results = [
                        ("+", a.add(&b, context)),
                        ("-", a.sub(&b, context)),
                        ("*", a.mul(&b, context)),
                        ("/", a.div(&b, context)),
                        ("%", a.rem(&b, context)),
                    ];
                    for (op, got) in results {
                        let got = opt_dec_json(got);
                        let expected = &row[*name][op];
                        report.check(same(expected, &got), || format!("{} {:?} {} {:?}: expected {} got {}", name, row["a"], op, row["b"], expected, got));
                    }
                }
            }
            "cmpf" => {
                let d = dec(&row["a"]);
                let f: f64 = row["f"].as_str().unwrap().parse().unwrap();
                let got = d.cmp_f64(f).map(cmp_int);
                report.check(got == row["cmp"].as_i64(), || format!("cmpf {:?} {}", row["a"], f));
            }
            "intdiv" => {
                let a: BigInt = row["a"].as_str().unwrap().parse().unwrap();
                let b: BigInt = row["b"].as_str().unwrap().parse().unwrap();
                let got = int_truediv(&a, &b).map(rustfinery::value::float_repr);
                report.check(got.as_deref() == row["q"].as_str(), || format!("intdiv {} / {}: {:?} vs {}", a, b, got, row["q"]));
            }
            other => panic!("unknown row {}", other),
        }
    }
    report.finish("decimal");
}

fn parse(source: &str) -> Option<(Ps1Tree, NodeId)> {
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(1 << 20, 0);
    let script = rustfinery::scripts::ps1::parser::Parser::new(source, &mut tree).parse();
    if tree.take_failure().is_some() {
        return None;
    }
    script.map(|script| (tree, script))
}

fn tree_defaults(key: &str) -> Json {
    match key {
        "read" | "ro" => json!("U"),
        "ev" | "evt" => json!(["maybe", "U"]),
        "ff" | "ct" | "sct" | "pff" | "pv" => json!(false),
        "cand" => json!([[], [], []]),
        "candt" => json!([]),
        "fi" => json!([null, null]),
        _ => Json::Null,
    }
}

/// The three worlds of the generator: closed, unmeasured, and closed with two cmdlets taken over.
fn worlds() -> Vec<rustfinery::scripts::ps1::analysis::worldflow::WorldReach> {
    use rustfinery::scripts::ps1::analysis::world::TypeWorld;
    use rustfinery::scripts::ps1::analysis::worldflow::WorldReach;
    let shadowed: std::collections::HashSet<String> = ["measure-object", "get-date"].iter().map(|s| s.to_string()).collect();
    vec![
        WorldReach::new(TypeWorld::new(true, Default::default(), None, None)),
        WorldReach::new(TypeWorld::new(false, Default::default(), None, None)),
        WorldReach::new(TypeWorld::new(true, shadowed, None, None)),
    ]
}

fn tree_file(name: &'static str) {
    run_big(move || {
        let rows = rows(name);
        let codec = Codec::new(&rows[0]);
        let mut report = Report::new();
        let mut unparsed = 0;
        let mut shapes = 0;
        for row in &rows[1..] {
            let source = row["src"].as_str().unwrap();
            let Some(entries) = row.get("nodes").and_then(Json::as_array) else {
                continue;
            };
            let Some((mut tree, script)) = parse(source) else {
                unparsed += 1;
                report.check(false, || format!("does not parse: {:?}", source));
                continue;
            };
            let nodes = tree.walk_in_order(script);
            if nodes.len() != entries.len() {
                shapes += 1;
                report.check(false, || format!("{:?}: {} nodes, the reference has {}", source, nodes.len(), entries.len()));
                continue;
            }
            let ty = |t: Option<TypeName>| t.map_or(Json::Null, |t| codec.type_index(&t));
            for entry in entries {
                let index = entry["n"].as_u64().unwrap() as usize;
                let node = nodes[index];
                let t = &tree;
                let mut got: Vec<(&str, Json)> = vec![
                    ("read", raised_or(codec.fact_out(&V::read(t, Some(node)), None, None))),
                    ("ro", raised_or(codec.fact_out(&V::read_operand(t, Some(node)), None, None))),
                    ("ev", raised_or(codec.outcome_out(&V::evaluate(t, Some(node)), None, None))),
                    ("ff", raised_or(json!(V::is_fault_free(t, Some(node))))),
                    ("tr", raised_or(json!(V::is_truthy(t, Some(node))))),
                    ("ct", raised_or(json!(V::certainly_throws(t, node)))),
                    ("sct", raised_or(json!(V::statement_certainly_throws(t, node)))),
                    ("pff", raised_or(json!(V::point_is_fault_free(t, node)))),
                    ("ret", raised_or(ty(V::resolve_expression_type(t, node, None)))),
                    ("floor", raised_or(ty(V::resolve_type_floor(t, node, None)))),
                    ("nn", raised_or(ty(V::non_null_type(t, node, None, None, None)))),
                    (
                        "cf",
                        raised_or(V::collect_facts(t, Some(node)).map_or(Json::Null, |fs| {
                            json!(fs.iter().map(|f| codec.fact_out(f, None, None)).collect::<Vec<_>>())
                        })),
                    ),
                    (
                        "cb",
                        raised_or(V::collect_byte_array(t, Some(node)).map_or(Json::Null, |b| {
                            json!(b.iter().map(|x| format!("{:02x}", x)).collect::<String>())
                        })),
                    ),
                    (
                        "ci",
                        raised_or(V::collect_integers(t, Some(node)).map_or(Json::Null, |v| json!(v.iter().map(|x| x.to_string()).collect::<Vec<_>>()))),
                    ),
                    (
                        "ct2",
                        raised_or(V::collect_texts(t, Some(node)).map_or(Json::Null, |v| json!(v.iter().map(|x| Codec::text_out(x)).collect::<Vec<_>>()))),
                    ),
                    ("pv", raised_or(json!(V::is_pipeline_variable(t, node)))),
                    (
                        "ual",
                        raised_or(V::unwrap_to_array_literal(t, node).map_or(Json::Null, |u| {
                            json!(nodes.iter().position(|&n| n == u).map_or(-1, |k| k as i64))
                        })),
                    ),
                ];
                let typing = |tree: &Ps1Tree, var: NodeId| -> Option<TypeName> {
                    let Ps1::Variable { name, .. } = tree.kind(var) else { return None };
                    match pystr::lower(name).as_str() {
                        "x" => Some(TypeName::new("System.Int32")),
                        "s" => Some(TypeName::new("System.String")),
                        "client" => Some(TypeName::new("System.Net.WebClient")),
                        _ => None,
                    }
                };
                let sorted = |types: indexmap::IndexSet<TypeName>| {
                    let mut types: Vec<TypeName> = types.into_iter().collect();
                    types.sort_by_key(|t| t.to_string());
                    json!(types.iter().map(|t| codec.type_index(t)).collect::<Vec<_>>())
                };
                let cand: Vec<Json> = worlds().iter().map(|w| raised_or(sorted(V::candidate_types(t, node, w, None)))).collect();
                got.push(("cand", json!(cand)));
                let worlds = worlds();
                got.push(("candt", raised_or(sorted(V::candidate_types(t, node, &worlds[0], Some(&typing))))));
                got.push(("evt", raised_or(codec.outcome_out(&V::evaluate_with(t, Some(node), Some(&typing), None), None, None))));
                got.push(("rett", raised_or(ty(V::resolve_expression_type(t, node, Some(&typing))))));
                got.push(("floort", raised_or(ty(V::resolve_type_floor(t, node, Some(&typing))))));
                got.push(("nnj", raised_or(ty(V::non_null_type(t, node, Some(&typing), Some(&typing), None)))));
                let fact = V::read(&tree, Some(node));
                let read_raised = V::take_raised();
                let rendered = V::render(&mut tree, &fact);
                let rendered = raised_or(rendered.map_or(Json::Null, |n| node_out(&tree, Some(n))));
                got.push(("render", if read_raised.is_some() { json!({"raise": "*"}) } else { rendered }));
                if let Ps1::BinaryExpression { left: Some(l), operator, right: Some(r) } = tree.kind(node).clone() {
                    let folded = V::folded_binary(&mut tree, l, &operator, r);
                    got.push(("fb", raised_or(folded.map_or(Json::Null, |n| node_out(&tree, Some(n))))));
                }
                if tree.kind(node).is_expression() {
                    let mut fi = Vec::new();
                    for delta in [1, -1] {
                        let folded = V::folded_increment(&mut tree, node, delta);
                        fi.push(raised_or(folded.map_or(Json::Null, |n| node_out(&tree, Some(n)))));
                    }
                    got.push(("fi", json!(fi)));
                }
                for (key, value) in got {
                    let expected = entry.get(key).cloned().unwrap_or_else(|| tree_defaults(key));
                    report.check(same_or_raise(&expected, &value), || {
                        format!("{:?} node {} ({}) {}: expected {} got {}", source, index, tree.kind(node).class_name(), key, expected, value)
                    });
                }
            }
        }
        eprintln!("{}: {} snippets do not parse, {} parse to another shape", name, unparsed, shapes);
        report.finish(name);
    });
}

#[test]
fn tree_queries() {
    tree_file("scripts_ps1_values_tree.jsonl");
}

#[test]
fn tree_queries_2() {
    tree_file("scripts_ps1_values_tree2.jsonl");
}
