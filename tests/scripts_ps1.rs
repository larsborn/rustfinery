//! A differential test of the PowerShell synthesizer and canonical form against what the Python
//! reference computes (`conformance/core/scripts_ps1*.jsonl`, written by
//! `conformance/tools/scripts_ps1_vectors.py`).
//!
//! A `src` row is parsed and printed; a `tree` row is a tree built by hand, rebuilt here from its
//! flat description and printed. Compared are the output (or the failure), the number of frames
//! the conversion needs (`need`), and a hash of the canonical form of the tree and of the tree
//! read back from the output.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::fs;
use std::path::Path;

use rustfinery::scripts::base::{Failure, NodeId};
use rustfinery::scripts::ps1::canonical::{Canon, Canonicalizer};
use rustfinery::scripts::ps1::model::*;
use rustfinery::scripts::ps1::parser::Parser;
use rustfinery::scripts::ps1::synth::Synthesizer;
use serde_json::Value as Json;

const UNLIMITED: usize = 1 << 24;

fn failure_text(failure: Failure) -> String {
    match failure {
        Failure::Recursion => "RecursionError".to_string(),
        Failure::Error(error) => format!("{}", error),
    }
}

/// The message the reference would print for the failure of a row.
fn expected_failure(err: &Json) -> String {
    let class = err[0].as_str().unwrap();
    let message = err[1].as_str().unwrap();
    match class {
        "RecursionError" => "RecursionError".to_string(),
        _ => message.to_string(),
    }
}

fn failure_matches(got: &str, expected: &str) -> bool {
    got == expected || got.ends_with(expected)
}

// ----------------------------------------------------------------------------------------------
// Canonical hash
// ----------------------------------------------------------------------------------------------

fn canon_text(value: &Canon, out: &mut String) {
    match value {
        Canon::None => out.push('n'),
        Canon::Bool(b) => out.push(if *b { 'T' } else { 'F' }),
        Canon::Str(text) => {
            out.push_str(&format!("s{}:", text.len()));
            out.push_str(text);
        }
        Canon::Enum(name, v) => {
            let value = match *name {
                "Ps1ScopeModifier" => ScopeModifier::ALL[*v as usize].value().to_string(),
                "Ps1AccessKind" => [".", "::"][*v as usize].to_string(),
                "Ps1CommandArgumentKind" => ["positional", "named", "switch"][*v as usize].to_string(),
                _ => v.to_string(),
            };
            out.push_str(&format!("E{}:{};", name, value));
        }
        Canon::Seq(items) => {
            out.push_str("S(");
            for (k, item) in items.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                canon_text(item, out);
            }
            out.push(')');
        }
        Canon::Node(name, items) => {
            out.push_str(&format!("N{}(", name));
            for (k, item) in items.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                canon_text(item, out);
            }
            out.push(')');
        }
    }
}

fn fnv(text: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

fn canon_hash(tree: &mut Ps1Tree, node: NodeId) -> Option<String> {
    tree.set_frame_limit(UNLIMITED, 0);
    let value = Canonicalizer::unbounded().canonical(tree, node);
    tree.take_failure();
    let value = value?;
    let mut text = String::new();
    canon_text(&value, &mut text);
    Some(fnv(&text))
}

// ----------------------------------------------------------------------------------------------
// Trees built by hand
// ----------------------------------------------------------------------------------------------

struct Builder<'a> {
    ids: Vec<NodeId>,
    record: &'a serde_json::Map<String, Json>,
}

impl<'a> Builder<'a> {
    fn get(&self, field: &str) -> &'a Json {
        self.record.get(field).unwrap_or_else(|| panic!("field {} of {:?}", field, self.record.get("t")))
    }
    fn s(&self, field: &str) -> String {
        self.get(field).as_str().unwrap().to_string()
    }
    fn os(&self, field: &str) -> Option<String> {
        self.get(field).as_str().map(str::to_string)
    }
    fn b(&self, field: &str) -> bool {
        self.get(field).as_bool().unwrap()
    }
    fn node_of(&self, value: &Json) -> Option<NodeId> {
        value.as_u64().map(|i| self.ids[i as usize])
    }
    fn c(&self, field: &str) -> Option<NodeId> {
        self.node_of(self.get(field))
    }
    fn cs(&self, field: &str) -> Vec<NodeId> {
        self.get(field).as_array().unwrap().iter().map(|v| self.node_of(v).unwrap()).collect()
    }
    fn strings(&self, field: &str) -> Vec<String> {
        self.get(field).as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()
    }
    fn e(&self, field: &str) -> &'a Json {
        &self.get(field)["e"]
    }
    fn clauses(&self, field: &str) -> Vec<Clause> {
        self.get(field)
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| Clause { condition: self.node_of(&pair[0]), body: self.node_of(&pair[1]) })
            .collect()
    }
    fn member(&self) -> (Option<NodeId>, String) {
        match self.get("member") {
            Json::String(name) => (None, name.clone()),
            other => (self.node_of(other), String::new()),
        }
    }
    fn access(&self) -> AccessKind {
        if self.e("access").as_str() == Some("::") {
            AccessKind::Static
        } else {
            AccessKind::Instance
        }
    }
    fn stream(&self, field: &str) -> RedirectionStream {
        RedirectionStream::from_value(self.e(field).as_i64().unwrap()).unwrap()
    }
}

fn build(tree: &mut Ps1Tree, nodes: &[Json]) -> NodeId {
    let mut ids: Vec<NodeId> = Vec::with_capacity(nodes.len());
    for record in nodes {
        let record = record.as_object().unwrap();
        let f = Builder { ids: ids.clone(), record };
        let t = record["t"].as_str().unwrap();
        let kind = match t {
            "Block" => Ps1::Block { body: f.cs("body") },
            "Ps1Variable" => Ps1::Variable {
                name: f.s("name"),
                scope: ScopeModifier::from_value(f.e("scope").as_str().unwrap()).unwrap(),
                braced: f.b("braced"),
                splatted: f.b("splatted"),
                drive: f.s("drive"),
            },
            "Ps1IntegerLiteral" => Ps1::IntegerLiteral { raw: f.s("raw"), as_argument: f.b("as_argument") },
            "Ps1RealLiteral" => Ps1::RealLiteral { raw: f.s("raw"), as_argument: f.b("as_argument") },
            "Ps1StringLiteral" => Ps1::StringLiteral { value: f.s("value"), raw: f.os("raw") },
            "Ps1ExpandableString" => Ps1::ExpandableString { parts: f.cs("parts"), raw: f.s("raw") },
            "Ps1HereString" => Ps1::HereString { value: f.s("value"), raw: f.s("raw") },
            "Ps1ExpandableHereString" => Ps1::ExpandableHereString { parts: f.cs("parts"), raw: f.s("raw") },
            "Ps1BinaryExpression" => Ps1::BinaryExpression { left: f.c("left"), operator: f.s("operator"), right: f.c("right") },
            "Ps1UnaryExpression" => Ps1::UnaryExpression { operator: f.s("operator"), operand: f.c("operand"), prefix: f.b("prefix") },
            "Ps1TypeExpression" => Ps1::TypeExpression { name: f.s("name") },
            "Ps1CastExpression" => Ps1::CastExpression { type_name: f.s("type_name"), operand: f.c("operand") },
            "Ps1MemberAccess" => {
                let (member, member_name) = f.member();
                Ps1::MemberAccess { object: f.c("object"), member, member_name, access: f.access() }
            }
            "Ps1IndexExpression" => Ps1::IndexExpression { object: f.c("object"), index: f.c("index") },
            "Ps1InvokeMember" => {
                let (member, member_name) = f.member();
                Ps1::InvokeMember { object: f.c("object"), member, member_name, arguments: f.cs("arguments"), access: f.access() }
            }
            "Ps1CommandArgument" => Ps1::CommandArgument {
                kind: match f.e("kind").as_str().unwrap() {
                    "named" => ArgumentKind::Named,
                    "switch" => ArgumentKind::Switch,
                    _ => ArgumentKind::Positional,
                },
                name: f.s("name"),
                value: f.c("value"),
            },
            "Ps1VerbatimArgument" => Ps1::VerbatimArgument { text: f.s("text") },
            "Ps1CommandInvocation" => Ps1::CommandInvocation {
                name: f.c("name"),
                arguments: f.cs("arguments"),
                invocation_operator: f.s("invocation_operator"),
                redirections: f.cs("redirections"),
            },
            "Ps1AssignmentExpression" => Ps1::AssignmentExpression { target: f.c("target"), operator: f.s("operator"), value: f.c("value") },
            "Ps1ArrayLiteral" => Ps1::ArrayLiteral { elements: f.cs("elements") },
            "Ps1ArrayExpression" => Ps1::ArrayExpression { body: f.cs("body") },
            "Ps1HashLiteral" => Ps1::HashLiteral {
                pairs: f
                    .get("pairs")
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| Pair { key: f.node_of(&p[0]), value: f.node_of(&p[1]) })
                    .collect(),
            },
            "Ps1SubExpression" => Ps1::SubExpression { body: f.cs("body") },
            "Ps1ParenExpression" => Ps1::ParenExpression { expression: f.c("expression") },
            "Ps1ScriptBlock" | "Ps1Script" => {
                let (param_block, begin_block, process_block, end_block, dynamicparam_block, body) = (
                    f.c("param_block"),
                    f.c("begin_block"),
                    f.c("process_block"),
                    f.c("end_block"),
                    f.c("dynamicparam_block"),
                    f.cs("body"),
                );
                if t == "Ps1Script" {
                    Ps1::Script { param_block, begin_block, process_block, end_block, dynamicparam_block, body }
                } else {
                    Ps1::ScriptBlock { param_block, begin_block, process_block, end_block, dynamicparam_block, body }
                }
            }
            "Ps1RangeExpression" => Ps1::RangeExpression { start: f.c("start"), end: f.c("end") },
            "Ps1Attribute" => Ps1::Attribute {
                name: f.s("name"),
                positional_args: f.cs("positional_args"),
                named_args: f
                    .get("named_args")
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| NamedArg { name: p[0].as_str().unwrap().to_string(), value: f.node_of(&p[1]) })
                    .collect(),
            },
            "Ps1ParameterDeclaration" => Ps1::ParameterDeclaration {
                attributes: f.cs("attributes"),
                variable: f.c("variable"),
                default_value: f.c("default_value"),
            },
            "Ps1ParamBlock" => Ps1::ParamBlock { attributes: f.cs("attributes"), parameters: f.cs("parameters") },
            "Ps1FileRedirection" => Ps1::FileRedirection { stream: f.stream("stream"), target: f.c("target"), append: f.b("append") },
            "Ps1MergingRedirection" => Ps1::MergingRedirection { from_stream: f.stream("from_stream"), to_stream: f.stream("to_stream") },
            "Ps1InputRedirection" => Ps1::InputRedirection { source: f.c("source") },
            "Ps1PipelineElement" => Ps1::PipelineElement { expression: f.c("expression"), redirections: f.cs("redirections") },
            "Ps1Pipeline" => Ps1::Pipeline { elements: f.cs("elements") },
            "Ps1ExpressionStatement" => Ps1::ExpressionStatement { expression: f.c("expression") },
            "Ps1IfStatement" => Ps1::IfStatement { clauses: f.clauses("clauses"), else_block: f.c("else_block") },
            "Ps1WhileLoop" => Ps1::WhileLoop { label: f.os("label"), condition: f.c("condition"), body: f.c("body") },
            "Ps1DoLoop" => Ps1::DoLoop { label: f.os("label"), body: f.c("body"), condition: f.c("condition"), is_until: f.b("is_until") },
            "Ps1ForLoop" => Ps1::ForLoop {
                label: f.os("label"),
                initializer: f.c("initializer"),
                condition: f.c("condition"),
                iterator: f.c("iterator"),
                body: f.c("body"),
            },
            "Ps1ForEachLoop" => Ps1::ForEachLoop {
                label: f.os("label"),
                variable: f.c("variable"),
                iterable: f.c("iterable"),
                body: f.c("body"),
                parallel: f.b("parallel"),
            },
            "Ps1SwitchStatement" => Ps1::SwitchStatement {
                value: f.c("value"),
                clauses: f.clauses("clauses"),
                regex: f.b("regex"),
                wildcard: f.b("wildcard"),
                exact: f.b("exact"),
                case_sensitive: f.b("case_sensitive"),
                file: f.b("file"),
                label: f.os("label"),
            },
            "Ps1CatchClause" => Ps1::CatchClause { types: f.strings("types"), body: f.c("body"), filtered: f.b("filtered") },
            "Ps1TryCatchFinally" => Ps1::TryCatchFinally {
                try_block: f.c("try_block"),
                catch_clauses: f.cs("catch_clauses"),
                finally_block: f.c("finally_block"),
            },
            "Ps1TrapStatement" => Ps1::TrapStatement { type_name: f.s("type_name"), body: f.c("body") },
            "Ps1FunctionDefinition" => Ps1::FunctionDefinition { name: f.s("name"), is_filter: f.b("is_filter"), body: f.c("body") },
            "Ps1PropertyMember" => Ps1::PropertyMember {
                attributes: f.cs("attributes"),
                modifiers: MemberModifier(f.e("modifiers").as_u64().unwrap() as u8),
                type_constraint: f.c("type_constraint"),
                variable: f.c("variable"),
                initial_value: f.c("initial_value"),
            },
            "Ps1MethodMember" => Ps1::MethodMember {
                attributes: f.cs("attributes"),
                modifiers: MemberModifier(f.e("modifiers").as_u64().unwrap() as u8),
                return_type: f.c("return_type"),
                definition: f.c("definition"),
            },
            "Ps1ClassDefinition" => Ps1::ClassDefinition { name: f.s("name"), base_types: f.strings("base_types"), members: f.cs("members") },
            "Ps1EnumMember" => Ps1::EnumMember { name: f.s("name"), value: f.c("value") },
            "Ps1EnumDefinition" => Ps1::EnumDefinition { name: f.s("name"), base_type: f.s("base_type"), members: f.cs("members") },
            "Ps1ReturnStatement" => Ps1::ReturnStatement { pipeline: f.c("pipeline") },
            "Ps1ThrowStatement" => Ps1::ThrowStatement { pipeline: f.c("pipeline") },
            "Ps1ExitStatement" => Ps1::ExitStatement { pipeline: f.c("pipeline") },
            "Ps1BreakStatement" => Ps1::BreakStatement { label: f.c("label") },
            "Ps1ContinueStatement" => Ps1::ContinueStatement { label: f.c("label") },
            "Ps1DataSection" => Ps1::DataSection { name: f.s("name"), commands: f.cs("commands"), body: f.c("body") },
            "Ps1ErrorNode" => Ps1::ErrorNode { text: f.s("text"), message: f.s("message") },
            other => panic!("unknown node class {}", other),
        };
        drop(f);
        ids.push(tree.add(kind));
    }
    *ids.last().unwrap()
}

// ----------------------------------------------------------------------------------------------
// The comparison
// ----------------------------------------------------------------------------------------------

/// What a row expects to be printed: the text, or the hash of a long text.
enum Expected {
    Text(String),
    Hash(String),
}

impl Expected {
    fn matches(&self, text: &str) -> bool {
        match self {
            Expected::Text(expected) => text == expected,
            Expected::Hash(hash) => &fnv(text) == hash,
        }
    }
}

/// Prints `root` with a budget of `limit` frames; the text, or the failure.
fn convert(tree: &mut Ps1Tree, root: NodeId, limit: usize) -> Result<String, String> {
    tree.set_frame_limit(limit, 0);
    let text = Synthesizer::new().convert(tree, root);
    match tree.take_failure() {
        Some(failure) => Err(failure_text(failure)),
        None => Ok(text),
    }
}

/// The smallest budget with which `root` prints `expected`.
fn need(tree: &mut Ps1Tree, root: NodeId, expected: &Expected, hint: usize) -> usize {
    let mut fits = |limit: usize| convert(tree, root, limit).is_ok_and(|text| expected.matches(&text));
    if fits(hint) && (hint == 0 || !fits(hint - 1)) {
        return hint;
    }
    let (mut low, mut high) = (0usize, 1usize);
    while !fits(high) {
        low = high;
        high *= 2;
        if high > UNLIMITED {
            return usize::MAX;
        }
    }
    if fits(0) {
        return 0;
    }
    while high - low > 1 {
        let mid = (low + high) / 2;
        if fits(mid) {
            high = mid;
        } else {
            low = mid;
        }
    }
    high
}

fn parse(tree: &mut Ps1Tree, source: &str) -> Result<NodeId, String> {
    tree.set_frame_limit(UNLIMITED, 0);
    let script = Parser::new(source, tree).parse();
    if let Some(failure) = tree.take_failure() {
        return Err(failure_text(failure));
    }
    script.ok_or_else(|| "no script".to_string())
}

/// Compares one row; the differences found.
fn check(row: &Json) -> Vec<String> {
    let mut problems = Vec::new();
    let mut tree = Ps1Tree::new();
    let root = if let Some(source) = row.get("src").and_then(Json::as_str) {
        match parse(&mut tree, source) {
            Ok(root) => root,
            Err(error) => {
                problems.push(format!("parse failed: {}", error));
                return problems;
            }
        }
    } else {
        build(&mut tree, row["tree"].as_array().unwrap())
    };
    let got = convert(&mut tree, root, UNLIMITED);
    let expected = match (row.get("out"), row.get("outh")) {
        (Some(Json::String(text)), _) => Some(Expected::Text(text.clone())),
        (_, Some(Json::String(hash))) => Some(Expected::Hash(hash.clone())),
        _ => None,
    };
    match (&got, &expected, row.get("err")) {
        (Ok(out), Some(expected), _) => {
            if !expected.matches(out) {
                let shown = match expected {
                    Expected::Text(text) => text.clone(),
                    Expected::Hash(hash) => format!("<text of hash {}>", hash),
                };
                problems.push(format!("output\n--- expected:\n{}\n--- got:\n{}", shown, out));
                return problems;
            }
        }
        (Err(error), None, Some(expected)) => {
            let expected = expected_failure(expected);
            if !failure_matches(error, &expected) {
                problems.push(format!("failure: expected {:?}, got {:?}", expected, error));
            }
            return problems;
        }
        _ => {
            problems.push(format!("expected {:?} {:?}, got {:?}", row.get("out"), row.get("err"), got));
            return problems;
        }
    }
    let output = got.unwrap();
    let expected = expected.unwrap();
    if let Some(hint) = row.get("need").and_then(Json::as_u64) {
        let found = need(&mut tree, root, &expected, hint as usize);
        if found != hint as usize {
            problems.push(format!("need: expected {}, got {}", hint, found));
        }
    }
    let canon = canon_hash(&mut tree, root);
    if let Some(expected) = row.get("canon").and_then(Json::as_str) {
        if canon.as_deref() != Some(expected) {
            problems.push(format!("canonical form differs: {:?}", canon));
        }
    }
    if let Some(expected_back) = row.get("rcanon").and_then(Json::as_str) {
        let mut back = Ps1Tree::new();
        match parse(&mut back, &output) {
            Ok(script) => {
                let hash = canon_hash(&mut back, script);
                if hash.as_deref() != Some(expected_back) {
                    problems.push(format!("canonical form of the output read back differs: {:?}", hash));
                }
            }
            Err(error) => problems.push(format!("output read back fails: {}", error)),
        }
    }
    problems
}

fn rows() -> Vec<Json> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            name == "scripts_ps1.jsonl" || (name.starts_with("scripts_ps1-") && name.ends_with(".jsonl"))
        })
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "the vectors exist");
    let mut rows = Vec::new();
    for path in paths {
        let text = fs::read_to_string(&path).unwrap();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            rows.push(serde_json::from_str(line).unwrap());
        }
    }
    rows
}

#[test]
fn synthesize_and_canonicalize() {
    let rows = rows();
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let failures = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let mut failures = 0;
            for (index, row) in rows.iter().enumerate() {
                let problems = check(row);
                if !problems.is_empty() {
                    failures += 1;
                    if verbose || failures <= 8 {
                        let what = row
                            .get("src")
                            .and_then(Json::as_str)
                            .map(|s| s.chars().take(300).collect::<String>())
                            .unwrap_or_else(|| format!("tree ({})", row.get("note").and_then(Json::as_str).unwrap_or("")));
                        eprintln!("=== row {}: {}", index, what);
                        for problem in problems {
                            eprintln!("{}", problem);
                        }
                    }
                }
            }
            eprintln!("{} of {} PowerShell synthesizer vectors fail", failures, rows.len());
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(failures, 0);
}
