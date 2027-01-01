//! A differential test of the JavaScript front end (`rustfinery::scripts::js`: numbers, UTF-16
//! helpers, lexer and literal decoders, parser, syntax tree, early errors, synthesizer) against
//! what the Python reference computes for the same inputs (`conformance/core/scripts_js_*.jsonl`,
//! written by `conformance/tools/scripts_js_vectors.py`; see its module docs for the encoding).
//!
//! Environment variables: `RF_VERBOSE` prints every difference (one JSON line per failure,
//! prefixed `FAIL\t`) instead of the first few.
#![cfg(feature = "scripting-js")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use num_bigint::BigInt;
use rustfinery::scripts::base::pystr::{self, Errors};
use rustfinery::scripts::js::lexer::{self, JsLexer};
use rustfinery::scripts::js::model::{Js, JsTree};
use rustfinery::scripts::js::synth::{JsSynthesizer, SynthOptions};
use rustfinery::scripts::js::{numbers, parser, strict, utf16};
use rustfinery::scripts::base::NodeId;
use serde_json::{json, Value as Json};

// ------------------------------------------------------------------------------------------------
// Encoding
// ------------------------------------------------------------------------------------------------

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// A string of the vectors: plain, or `{"h": hex}` of UTF-8 with `surrogatepass`.
fn dec(value: &Json) -> String {
    match value {
        Json::String(s) => s.clone(),
        Json::Object(map) => {
            let bytes = unhex(map["h"].as_str().expect("a hex string"));
            pystr::decode(&bytes, "utf8", Errors::SurrogatePass).expect("surrogatepass UTF-8")
        }
        other => panic!("not an encoded string: {}", other),
    }
}

fn enc(text: &str) -> Json {
    if text.chars().any(pystr::is_surrogate) {
        json!({ "h": hex(&pystr::encode_utf8(text, Errors::SurrogatePass).unwrap()) })
    } else {
        Json::String(text.to_string())
    }
}

fn fenc(x: f64) -> Json {
    json!({ "f": format!("{:016x}", x.to_bits()) })
}

fn fdec(value: &Json) -> f64 {
    f64::from_bits(u64::from_str_radix(value["f"].as_str().unwrap(), 16).unwrap())
}

fn ienc(x: &BigInt) -> Json {
    json!({ "i": x.to_string() })
}

fn idec(value: &Json) -> BigInt {
    value["i"].as_str().unwrap().parse().unwrap()
}

fn error() -> Json {
    json!({ "x": "error" })
}

/// Equality of two results: floats compare by bits except that every NaN equals every NaN, and
/// an expected Python exception `{"x": "error", "t": ...}` is matched by any failure.
fn same(expected: &Json, got: &Json) -> bool {
    match (expected, got) {
        (Json::Object(e), Json::Object(g)) => {
            if e.get("x").and_then(Json::as_str) == Some("error") {
                return g.get("x").and_then(Json::as_str) == Some("error");
            }
            if e.contains_key("f") && g.contains_key("f") {
                let (a, b) = (fdec(expected), fdec(got));
                return (a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits();
            }
            e.len() == g.len() && e.iter().all(|(k, v)| g.get(k).map_or(false, |w| same(v, w)))
        }
        (Json::Array(e), Json::Array(g)) => e.len() == g.len() && e.iter().zip(g).all(|(a, b)| same(a, b)),
        _ => expected == got,
    }
}

// ------------------------------------------------------------------------------------------------
// Harness
// ------------------------------------------------------------------------------------------------

fn core_files(prefix: &str) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("conformance/core exists")
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            name.ends_with(".jsonl") && (name == format!("{}.jsonl", prefix) || name.starts_with(&format!("{}_", prefix)))
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no vector files for {}", prefix);
    files
}

fn rows(prefix: &str) -> Vec<Json> {
    let mut out = Vec::new();
    for path in core_files(prefix) {
        let text = fs::read_to_string(&path).expect("the vectors are readable");
        out.extend(text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str::<Json>(l).unwrap()));
    }
    out
}

struct Tally {
    topic: &'static str,
    verbose: bool,
    total: usize,
    failures: usize,
    divergent: usize,
    by_part: BTreeMap<String, usize>,
}

impl Tally {
    fn new(topic: &'static str) -> Tally {
        Tally { topic, verbose: std::env::var("RF_VERBOSE").is_ok(), total: 0, failures: 0, divergent: 0, by_part: BTreeMap::new() }
    }

    fn fail(&mut self, part: &str, input: &Json, expected: &Json, got: &Json) {
        if holds_plane_16_tail(input) || holds_plane_16_tail(expected) {
            // Known divergence: `pystr` stores a surrogate U+D800+k as U+10F800+k, so a real
            // character U+10F800..U+10FFFF cannot be told from a lone surrogate (see the module
            // docs of `rustfinery::scripts::base::pystr`).
            self.divergent += 1;
            return;
        }
        self.failures += 1;
        *self.by_part.entry(part.to_string()).or_insert(0) += 1;
        if self.verbose || self.failures <= 5 {
            let line = json!({ "topic": self.topic, "part": part, "input": input, "expected": expected, "got": got });
            eprintln!("FAIL\t{}", line);
        }
    }

    fn finish(self) -> usize {
        eprintln!(
            "{}: {} failures in {} vectors {:?}; {} known divergences (characters U+10F800..U+10FFFF)",
            self.topic, self.failures, self.total, self.by_part, self.divergent
        );
        self.failures
    }
}

/// Whether a vector value holds a real character of U+10F800..U+10FFFF: in a plain string, or in
/// the `surrogatepass` hex of an encoded one (`F4 8F A0..BF ..`; a surrogate is `ED ..`).
fn holds_plane_16_tail(value: &Json) -> bool {
    match value {
        Json::String(s) => s.chars().any(|c| ('\u{10F800}'..='\u{10FFFF}').contains(&c)),
        Json::Array(items) => items.iter().any(holds_plane_16_tail),
        Json::Object(map) => {
            if let Some(Json::String(h)) = map.get("h") {
                let bytes = unhex(h);
                if bytes.windows(3).any(|w| w[0] == 0xF4 && w[1] == 0x8F && (0xA0..=0xBF).contains(&w[2])) {
                    return true;
                }
            }
            map.values().any(holds_plane_16_tail)
        }
        _ => false,
    }
}

fn on_big_stack(job: impl FnOnce() -> usize + Send + 'static) -> usize {
    std::thread::Builder::new().stack_size(1 << 30).spawn(job).unwrap().join().unwrap()
}

// ------------------------------------------------------------------------------------------------
// Numbers
// ------------------------------------------------------------------------------------------------

fn number_call(name: &str, args: &[Json]) -> Json {
    let opt_int = |v: Option<BigInt>| v.map_or(Json::Null, |i| ienc(&i));
    match name {
        "to_js_number" => fenc(numbers::to_js_number(&idec(&args[0]))),
        "js_number_to_string" => enc(&numbers::js_number_to_string(fdec(&args[0]))),
        "exact_integer" => opt_int(numbers::exact_integer(fdec(&args[0]))),
        "is_negative_zero" => Json::Bool(numbers::is_negative_zero(fdec(&args[0]))),
        "js_string_to_number" => fenc(numbers::js_string_to_number(&dec(&args[0]))),
        "js_parse_float" => fenc(numbers::js_parse_float(&dec(&args[0]))),
        "canonical_array_index" => opt_int(numbers::canonical_array_index(&dec(&args[0])).map(BigInt::from)),
        "js_parse_int" => match numbers::js_parse_int(&dec(&args[0]), args[1].as_i64().unwrap()) {
            Ok(None) => Json::Null,
            Ok(Some(x)) => fenc(x),
            Err(_) => json!({ "x": "approx" }),
        },
        "integer_of_numeral" => numbers::integer_of_numeral(&dec(&args[0])).map_or_else(|_| error(), |i| ienc(&i)),
        "number_of_numeral" => numbers::number_of_numeral(&dec(&args[0])).map_or_else(|_| error(), fenc),
        other => panic!("unknown number function {}", other),
    }
}

#[test]
fn numbers() {
    let rows = rows("scripts_js_numbers");
    let failures = on_big_stack(move || {
        let mut tally = Tally::new("numbers");
        for row in &rows {
            tally.total += 1;
            let name = row["fn"].as_str().unwrap();
            let args = row["a"].as_array().unwrap();
            let got = number_call(name, args);
            if !same(&row["out"], &got) {
                tally.fail(name, &row["a"], &row["out"], &got);
            }
        }
        tally.finish()
    });
    assert_eq!(failures, 0);
}

// ------------------------------------------------------------------------------------------------
// UTF-16
// ------------------------------------------------------------------------------------------------

#[test]
fn utf16() {
    let rows = rows("scripts_js_utf16");
    let failures = on_big_stack(move || {
        let mut tally = Tally::new("utf16");
        for row in &rows {
            tally.total += 1;
            let name = row["fn"].as_str().unwrap();
            let got = match name {
                "code_units" => enc(&utf16::code_units(row["a"].as_u64().unwrap() as u32)),
                "is_well_formed" => Json::Bool(utf16::is_well_formed(&dec(&row["a"]))),
                "to_code_units" => enc(&utf16::to_code_units(&dec(&row["a"]))),
                "from_code_units" => enc(&utf16::from_code_units(&dec(&row["a"]))),
                other => panic!("unknown utf16 function {}", other),
            };
            if !same(&row["out"], &got) {
                tally.fail(name, &row["a"], &row["out"], &got);
            }
        }
        tally.finish()
    });
    assert_eq!(failures, 0);
}

// ------------------------------------------------------------------------------------------------
// Lexer and literal decoders
// ------------------------------------------------------------------------------------------------

#[test]
fn lexer_functions() {
    let rows = rows("scripts_js_lexfn");
    let failures = on_big_stack(move || {
        let mut tally = Tally::new("lexfn");
        let opt = |v: Option<String>| v.map_or(Json::Null, |s| enc(&s));
        for row in &rows {
            tally.total += 1;
            let name = row["fn"].as_str().unwrap();
            let arg = dec(&row["a"]);
            let got = match name {
                "identifier_string_value" => opt(lexer::identifier_string_value(&arg)),
                "decode_js_string_body" => opt(lexer::decode_js_string_body(&arg)),
                "decode_js_template_body" => opt(lexer::decode_js_template_body(&arg)),
                "has_legacy_numeric_escape" => Json::Bool(lexer::has_legacy_numeric_escape(&arg)),
                "is_identifier_name" => Json::Bool(lexer::is_identifier_name(&arg)),
                other => panic!("unknown lexer function {}", other),
            };
            if !same(&row["out"], &got) {
                tally.fail(name, &row["a"], &row["out"], &got);
            }
        }
        tally.finish()
    });
    assert_eq!(failures, 0);
}

fn tokens(source: &str) -> Json {
    let tokens = JsLexer::new(source).tokenize();
    Json::Array(
        tokens.iter().map(|t| json!([t.kind.name(), enc(&t.value), t.offset, t.terminated as u8])).collect(),
    )
}

#[test]
fn lexer() {
    let rows = rows("scripts_js_lexer");
    let failures = on_big_stack(move || {
        let mut tally = Tally::new("lexer");
        for row in &rows {
            tally.total += 1;
            let source = dec(&row["src"]);
            let got = tokens(&source);
            let expected = row.get("tok").cloned().unwrap_or(Json::Null);
            if !same(&expected, &got) {
                let (e, g) = first_difference(&expected, &got);
                tally.fail("tokens", &row["src"], &e, &g);
            }
        }
        tally.finish()
    });
    assert_eq!(failures, 0);
}

/// The first differing item of two arrays, with its index, to keep a report short.
fn first_difference(expected: &Json, got: &Json) -> (Json, Json) {
    match (expected, got) {
        (Json::Array(e), Json::Array(g)) => {
            for i in 0..e.len().max(g.len()) {
                let a = e.get(i).cloned().unwrap_or(Json::Null);
                let b = g.get(i).cloned().unwrap_or(Json::Null);
                if !same(&a, &b) {
                    return (json!([i, a, e.len()]), json!([i, b, g.len()]));
                }
            }
            (expected.clone(), got.clone())
        }
        _ => (expected.clone(), got.clone()),
    }
}

// ------------------------------------------------------------------------------------------------
// Parse, syntax tree, early errors, synthesis
// ------------------------------------------------------------------------------------------------

fn s(text: &str) -> Json {
    enc(text)
}

fn os(text: &Option<String>) -> Json {
    text.as_deref().map_or(Json::Null, enc)
}

fn e(value: &str) -> Json {
    json!({ "e": value })
}

/// The value fields of a node in the order of the reference dataclass.
fn values(kind: &Js) -> Vec<Json> {
    use Js::*;
    match kind {
        ErrorNode { text, message } => vec![s(text), s(message)],
        Identifier { name, raw } | PrivateIdentifier { name, raw } => vec![s(name), s(raw)],
        NumericLiteral { value, raw } => vec![fenc(*value), s(raw)],
        BigIntLiteral { raw } => vec![s(raw)],
        StringLiteral { value, raw, terminated } => vec![os(value), s(raw), json!(terminated)],
        RegExpLiteral { pattern, flags, raw, terminated } => vec![s(pattern), s(flags), s(raw), json!(terminated)],
        TemplateElement { value, raw, tail, terminated, opened } => {
            vec![os(value), s(raw), json!(tail), json!(terminated), json!(opened)]
        }
        BooleanLiteral { value } => vec![json!(value)],
        ArrayExpression { terminated, .. }
        | ObjectExpression { terminated, .. }
        | NewExpression { terminated, .. }
        | ParenthesizedExpression { terminated, .. }
        | ArrayPattern { terminated, .. }
        | ObjectPattern { terminated, .. }
        | ClassBody { terminated, .. }
        | StaticBlock { terminated, .. }
        | BlockStatement { terminated, .. }
        | SwitchStatement { terminated, .. } => vec![json!(terminated)],
        Property { computed, shorthand, method, kind, .. } => {
            vec![json!(computed), json!(shorthand), json!(method), e(kind.value())]
        }
        FunctionExpression { generator, is_async, source_text, source_name, .. }
        | FunctionDeclaration { generator, is_async, source_text, source_name, .. } => {
            vec![json!(generator), json!(is_async), os(source_text), os(source_name)]
        }
        ArrowFunctionExpression { is_async, source_text, source_name, .. } => {
            vec![json!(is_async), os(source_text), os(source_name)]
        }
        UnaryExpression { operator, prefix, .. } | UpdateExpression { operator, prefix, .. } => {
            vec![s(operator), json!(prefix)]
        }
        BinaryExpression { operator, .. } | LogicalExpression { operator, .. } | AssignmentExpression { operator, .. } => {
            vec![s(operator)]
        }
        MemberExpression { computed, optional, .. } => vec![json!(computed), json!(optional)],
        CallExpression { optional, terminated, .. } => vec![json!(optional), json!(terminated)],
        YieldExpression { delegate, .. } => vec![json!(delegate)],
        MethodDefinition { kind, computed, is_static, .. } => vec![e(kind.value()), json!(computed), json!(is_static)],
        PropertyDefinition { computed, is_static, .. } => vec![json!(computed), json!(is_static)],
        ExpressionStatement { directive, .. } => vec![json!(directive)],
        VariableDeclaration { kind, .. } => vec![e(kind.value())],
        ForOfStatement { is_await, .. } => vec![json!(is_await)],
        ImportDeclaration { attributes_keyword, .. }
        | ExportNamedDeclaration { attributes_keyword, .. }
        | ExportAllDeclaration { attributes_keyword, .. } => vec![s(attributes_keyword)],
        MetaProperty { meta, property } => vec![s(meta), s(property)],
        Script { module, recovered, html_comment, terminated, .. } => {
            vec![json!(module), json!(recovered), html_comment.map_or(Json::Null, |o| json!(o)), json!(terminated)]
        }
        _ => vec![],
    }
}

fn ast_dump(tree: &JsTree, root: NodeId) -> Json {
    let mut rows = Vec::new();
    for id in tree.walk(root) {
        let node = tree.node(id);
        let mut row = vec![json!(tree.name(id)), json!(tree.offset(id)), Json::Array(values(tree.kind(id)))];
        if !node.leading_comments.is_empty() || !node.trailing_comments.is_empty() {
            row.push(Json::Array(node.leading_comments.iter().map(|c| enc(c)).collect()));
            row.push(Json::Array(node.trailing_comments.iter().map(|c| enc(c)).collect()));
        }
        rows.push(Json::Array(row));
    }
    Json::Array(rows)
}

fn options(key: &str) -> SynthOptions {
    let (indent, unescape_strings, strip_comments) = match key {
        "d" => ("  ", false, false),
        "i4" => ("    ", false, false),
        "u" => ("  ", true, false),
        "c" => ("  ", false, true),
        "pp" => ("    ", true, false),
        "ppc" => ("    ", true, true),
        "i4c" => ("    ", false, true),
        other => panic!("unknown option set {}", other),
    };
    SynthOptions { indent: indent.to_string(), line_length: 140, unescape_strings, strip_comments }
}

fn synthesize(source: &str, key: &str) -> Json {
    match parser::parse(source) {
        Err(error) => json!({ "x": "error", "parse": format!("{:?}", error) }),
        Ok((mut tree, root)) => match JsSynthesizer::new(options(key)).synthesize(&mut tree, root) {
            Ok(text) => enc(&text),
            Err(failure) => json!({ "x": "error", "synth": format!("{:?}", failure) }),
        },
    }
}

fn check_parse_row(row: &Json, tally: &mut Tally) {
    tally.total += 1;
    let source = dec(&row["src"]);
    let parsed = parser::parse(&source);
    if row.get("err").is_some() {
        if parsed.is_ok() {
            tally.fail("parse-error", &row["src"], &row["err"], &json!("parsed"));
        }
        return;
    }
    let (tree, root) = match parsed {
        Ok(result) => result,
        Err(error) => {
            tally.fail("parse-error", &row["src"], &json!("parsed"), &json!(format!("{:?}", error)));
            return;
        }
    };
    if let Some(expected) = row.get("ast") {
        let got = ast_dump(&tree, root);
        if !same(expected, &got) {
            let (e, g) = first_difference(expected, &got);
            tally.fail("ast", &row["src"], &e, &g);
        }
    }
    if let Some(expected) = row.get("ee") {
        let got = Json::Array(
            strict::early_errors(&tree, root).iter().map(|v| json!([v.offset, v.rule, enc(&v.name)])).collect(),
        );
        if !same(expected, &got) {
            tally.fail("early-errors", &row["src"], expected, &got);
        }
    }
    drop(tree);
    if let Some(Json::Object(outs)) = row.get("out") {
        // `0` stands for "the same text as the default option set".
        let default = outs.get("d").cloned().unwrap_or(Json::Null);
        for (key, expected) in outs {
            let expected = if expected == &json!(0) { &default } else { expected };
            let got = synthesize(&source, key);
            if !same(expected, &got) {
                tally.fail(&format!("synth-{}", key), &row["src"], expected, &got);
            }
        }
    }
}

#[test]
fn parse_and_synthesize() {
    let files = core_files("scripts_js_parse");
    let failures = on_big_stack(move || {
        let mut tally = Tally::new("parse");
        for path in files {
            let text = fs::read_to_string(&path).expect("the vectors are readable");
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let row: Json = serde_json::from_str(line).unwrap();
                check_parse_row(&row, &mut tally);
            }
        }
        tally.finish()
    });
    assert_eq!(failures, 0);
}
