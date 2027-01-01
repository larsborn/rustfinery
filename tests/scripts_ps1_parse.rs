//! A differential test of the PowerShell lexer and parser against what the Python reference
//! produces for the same source (`conformance/core/scripts_ps1_parse*.jsonl`, written by
//! `temp/ps1/lexparse/gen_ast.py`): the token streams in both lexer modes, a structural dump of
//! the tree, `incomplete`, and the number of interpreter frames the parse needs at its deepest.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::fs;
use std::path::Path;

use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::lexer::{Lexer, LexerMode};
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::parser::Parser;
use serde_json::{json, Value as Json};

/// The tree being dumped and the flat list of nodes the dump builds: a node in pre-order, a child
/// as `{"#": index}` (the format of `gen_ast.py`).
struct D<'a> {
    t: &'a Ps1Tree,
    nodes: std::cell::RefCell<Vec<Json>>,
}

impl D<'_> {
    fn kind(&self, id: NodeId) -> &Ps1 {
        self.t.kind(id)
    }
}

fn flat(tree: &Ps1Tree, root: NodeId) -> Json {
    let d = D { t: tree, nodes: std::cell::RefCell::new(Vec::new()) };
    dump(&d, root);
    Json::Array(d.nodes.into_inner())
}

fn opt(tree: &D<'_>, id: Option<NodeId>) -> Json {
    match id {
        None => Json::Null,
        Some(id) => dump(tree, id),
    }
}

fn list(tree: &D<'_>, ids: &[NodeId]) -> Json {
    Json::Array(ids.iter().map(|&id| dump(tree, id)).collect())
}

fn ostr(s: &Option<String>) -> Json {
    match s {
        None => Json::Null,
        Some(s) => json!(s),
    }
}

fn member(tree: &D<'_>, member: Option<NodeId>, name: &str) -> Json {
    match member {
        Some(id) => dump(tree, id),
        None => json!(name),
    }
}

fn code(tree: &D<'_>, kind: &Ps1) -> Vec<Json> {
    let c = kind.code().unwrap();
    vec![
        opt(tree, c.param_block),
        opt(tree, c.begin_block),
        opt(tree, c.process_block),
        opt(tree, c.end_block),
        opt(tree, c.dynamicparam_block),
        list(tree, c.body),
    ]
}

fn dump(tree: &D<'_>, id: NodeId) -> Json {
    let index = tree.nodes.borrow().len();
    tree.nodes.borrow_mut().push(Json::Null);
    let kind = tree.kind(id);
    let fields: Vec<Json> = match kind {
        Ps1::Block { body } => vec![list(tree, body)],
        Ps1::Variable { name, scope, braced, splatted, drive } => {
            vec![json!(name), json!(scope.value()), json!(braced), json!(splatted), json!(drive)]
        }
        Ps1::IntegerLiteral { raw, as_argument } | Ps1::RealLiteral { raw, as_argument } => vec![json!(raw), json!(as_argument)],
        Ps1::StringLiteral { value, raw } => vec![json!(value), ostr(raw)],
        Ps1::ExpandableString { parts, raw } | Ps1::ExpandableHereString { parts, raw } => vec![list(tree, parts), json!(raw)],
        Ps1::HereString { value, raw } => vec![json!(value), json!(raw)],
        Ps1::BinaryExpression { left, operator, right } => vec![opt(tree, *left), json!(operator), opt(tree, *right)],
        Ps1::UnaryExpression { operator, operand, prefix } => vec![json!(operator), opt(tree, *operand), json!(prefix)],
        Ps1::TypeExpression { name } => vec![json!(name)],
        Ps1::CastExpression { type_name, operand } => vec![json!(type_name), opt(tree, *operand)],
        Ps1::MemberAccess { object, member: m, member_name, access } => {
            vec![opt(tree, *object), member(tree, *m, member_name), json!(access.value())]
        }
        Ps1::IndexExpression { object, index } => vec![opt(tree, *object), opt(tree, *index)],
        Ps1::InvokeMember { object, member: m, member_name, arguments, access } => vec![
            opt(tree, *object),
            member(tree, *m, member_name),
            list(tree, arguments),
            json!(access.value()),
        ],
        Ps1::CommandArgument { kind, name, value } => vec![json!(kind.value()), json!(name), opt(tree, *value)],
        Ps1::VerbatimArgument { text } => vec![json!(text)],
        Ps1::CommandInvocation { name, arguments, invocation_operator, redirections } => vec![
            opt(tree, *name),
            list(tree, arguments),
            json!(invocation_operator),
            list(tree, redirections),
        ],
        Ps1::AssignmentExpression { target, operator, value } => vec![opt(tree, *target), json!(operator), opt(tree, *value)],
        Ps1::ArrayLiteral { elements } => vec![list(tree, elements)],
        Ps1::ArrayExpression { body } | Ps1::SubExpression { body } => vec![list(tree, body)],
        Ps1::HashLiteral { pairs } => {
            vec![Json::Array(pairs.iter().map(|p| json!([opt(tree, p.key), opt(tree, p.value)])).collect())]
        }
        Ps1::ParenExpression { expression } => vec![opt(tree, *expression)],
        Ps1::ScriptBlock { .. } | Ps1::Script { .. } => code(tree, kind),
        Ps1::RangeExpression { start, end } => vec![opt(tree, *start), opt(tree, *end)],
        Ps1::Attribute { name, positional_args, named_args } => vec![
            json!(name),
            list(tree, positional_args),
            Json::Array(named_args.iter().map(|a| json!([a.name, opt(tree, a.value)])).collect()),
        ],
        Ps1::ParameterDeclaration { attributes, variable, default_value } => {
            vec![list(tree, attributes), opt(tree, *variable), opt(tree, *default_value)]
        }
        Ps1::ParamBlock { attributes, parameters } => vec![list(tree, attributes), list(tree, parameters)],
        Ps1::FileRedirection { stream, target, append } => vec![json!(stream.value()), opt(tree, *target), json!(append)],
        Ps1::MergingRedirection { from_stream, to_stream } => vec![json!(from_stream.value()), json!(to_stream.value())],
        Ps1::InputRedirection { source } => vec![opt(tree, *source)],
        Ps1::PipelineElement { expression, redirections } => vec![opt(tree, *expression), list(tree, redirections)],
        Ps1::Pipeline { elements } => vec![list(tree, elements)],
        Ps1::ExpressionStatement { expression } => vec![opt(tree, *expression)],
        Ps1::IfStatement { clauses, else_block } => vec![
            Json::Array(clauses.iter().map(|c| json!([opt(tree, c.condition), opt(tree, c.body)])).collect()),
            opt(tree, *else_block),
        ],
        Ps1::WhileLoop { label, condition, body } => vec![ostr(label), opt(tree, *condition), opt(tree, *body)],
        Ps1::DoLoop { label, body, condition, is_until } => {
            vec![ostr(label), opt(tree, *body), opt(tree, *condition), json!(is_until)]
        }
        Ps1::ForLoop { label, initializer, condition, iterator, body } => vec![
            ostr(label),
            opt(tree, *initializer),
            opt(tree, *condition),
            opt(tree, *iterator),
            opt(tree, *body),
        ],
        Ps1::ForEachLoop { label, variable, iterable, body, parallel } => vec![
            ostr(label),
            opt(tree, *variable),
            opt(tree, *iterable),
            opt(tree, *body),
            json!(parallel),
        ],
        Ps1::SwitchStatement { value, clauses, regex, wildcard, exact, case_sensitive, file, label } => vec![
            opt(tree, *value),
            Json::Array(clauses.iter().map(|c| json!([opt(tree, c.condition), opt(tree, c.body)])).collect()),
            json!(regex),
            json!(wildcard),
            json!(exact),
            json!(case_sensitive),
            json!(file),
            ostr(label),
        ],
        Ps1::CatchClause { types, body, filtered } => vec![json!(types), opt(tree, *body), json!(filtered)],
        Ps1::TryCatchFinally { try_block, catch_clauses, finally_block } => {
            vec![opt(tree, *try_block), list(tree, catch_clauses), opt(tree, *finally_block)]
        }
        Ps1::TrapStatement { type_name, body } => vec![json!(type_name), opt(tree, *body)],
        Ps1::FunctionDefinition { name, is_filter, body } => vec![json!(name), json!(is_filter), opt(tree, *body)],
        Ps1::PropertyMember { attributes, modifiers, type_constraint, variable, initial_value } => vec![
            list(tree, attributes),
            json!(modifiers.0),
            opt(tree, *type_constraint),
            opt(tree, *variable),
            opt(tree, *initial_value),
        ],
        Ps1::MethodMember { attributes, modifiers, return_type, definition } => vec![
            list(tree, attributes),
            json!(modifiers.0),
            opt(tree, *return_type),
            opt(tree, *definition),
        ],
        Ps1::ClassDefinition { name, base_types, members } => vec![json!(name), json!(base_types), list(tree, members)],
        Ps1::EnumMember { name, value } => vec![json!(name), opt(tree, *value)],
        Ps1::EnumDefinition { name, base_type, members } => vec![json!(name), json!(base_type), list(tree, members)],
        Ps1::ReturnStatement { pipeline } | Ps1::ThrowStatement { pipeline } | Ps1::ExitStatement { pipeline } => {
            vec![opt(tree, *pipeline)]
        }
        Ps1::BreakStatement { label } | Ps1::ContinueStatement { label } => vec![opt(tree, *label)],
        Ps1::DataSection { name, commands, body } => vec![json!(name), list(tree, commands), opt(tree, *body)],
        Ps1::ErrorNode { text, message } => vec![json!(text), json!(message)],
    };
    let node = tree.t.node(id);
    let mut object = serde_json::Map::new();
    object.insert("t".into(), json!(tree.t.name(id)));
    object.insert("o".into(), json!(node.offset));
    if !node.leading_comments.is_empty() {
        object.insert("lc".into(), json!(node.leading_comments));
    }
    if !node.trailing_comments.is_empty() {
        object.insert("tc".into(), json!(node.trailing_comments));
    }
    object.insert("f".into(), Json::Array(fields));
    tree.nodes.borrow_mut()[index] = Json::Object(object);
    json!({ "#": index })
}

fn tokens(source: &str, mode: LexerMode) -> (Json, bool) {
    let mut lexer = Lexer::from_chars(source.chars().collect(), mode);
    let tokens = lexer.tokenize();
    let out = tokens.iter().map(|t| json!([t.kind.value(), t.value, t.offset])).collect();
    (Json::Array(out), lexer.ran_out)
}

/// The recursion limit of the unit, and the frames in use when `dps1.parse` calls the parser.
const CALIBRATION_LIMIT: usize = 10000;
const CALIBRATION_DEPTH: usize = 8;

/// Whether the parse fits below `limit` frames.
fn fits(source: &str, limit: usize) -> bool {
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(limit, 0);
    let script = Parser::new(source, &mut tree).parse();
    script.is_some() && tree.take_failure().is_none()
}

fn frames_needed(source: &str) -> usize {
    let (mut low, mut high) = (0usize, 1usize << 22);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if fits(source, middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

fn check(row: &Json) -> Vec<String> {
    let mut problems = Vec::new();
    let source = row["src"].as_str().unwrap();
    if let Some(expected) = row.get("limit_ok") {
        // A calibration row (`temp/ps1/lexparse/calib.py`): whether the reference parses the source
        // under the recursion limit of the unit, called with the frames of `dps1.parse` in use.
        let got = fits(source, CALIBRATION_LIMIT - CALIBRATION_DEPTH);
        if json!(got) != *expected {
            problems.push(format!(
                "calibration: shape {} n {} expected {} got {} (frames needed {})",
                row["shape"],
                row["n"],
                expected,
                got,
                frames_needed(source)
            ));
        }
        return problems;
    }
    if let Some(expected) = row.get("tok_a") {
        let (got, ran_out) = tokens(source, LexerMode::Argument);
        if &got != expected {
            problems.push(format!("tokens (argument): expected {}\n     got {}", expected, got));
        }
        if json!(ran_out) != row["ran_out_a"] {
            problems.push(format!("ran_out (argument): got {}", ran_out));
        }
        let (got, ran_out) = tokens(source, LexerMode::Expression);
        if &got != &row["tok_e"] {
            problems.push(format!("tokens (expression): expected {}\n     got {}", row["tok_e"], got));
        }
        if json!(ran_out) != row["ran_out_e"] {
            problems.push(format!("ran_out (expression): got {}", ran_out));
        }
    }
    if let Some(err) = row.get("err") {
        problems.push(format!("the reference raises {}; not modelled", err));
        return problems;
    }
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(1 << 22, 0);
    let mut parser = Parser::new(source, &mut tree);
    let script = parser.parse();
    let incomplete = parser.incomplete();
    drop(parser);
    if let Some(failure) = tree.take_failure() {
        problems.push(format!("failure: {:?}", failure));
        return problems;
    }
    let got = flat(&tree, script.unwrap());
    if got != row["tree"] {
        problems.push(format!("tree: expected {}\n     got {}", row["tree"], got));
    }
    if json!(incomplete) != row["incomplete"] {
        problems.push(format!("incomplete: got {}", incomplete));
    }
    let expected = row["frames"].as_u64().unwrap() as usize;
    if !(fits(source, expected) && (expected == 0 || !fits(source, expected - 1))) {
        problems.push(format!("frames: expected {} got {}", expected, frames_needed(source)));
    }
    problems
}

#[test]
fn lexer_and_parser() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core");
    let mut rows: Vec<Json> = Vec::new();
    let mut names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("scripts_ps1_parse") && n.ends_with(".jsonl"))
        .collect();
    names.sort();
    for name in names {
        let text = fs::read_to_string(dir.join(name)).unwrap();
        rows.extend(text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str::<Json>(l).unwrap()));
    }
    assert!(!rows.is_empty(), "the vectors exist");
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let failures = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let mut failures = 0;
            let mut kinds = std::collections::BTreeMap::new();
            for row in &rows {
                let problems = check(row);
                if !problems.is_empty() {
                    failures += 1;
                    for p in &problems {
                        *kinds.entry(p.split(':').next().unwrap().to_string()).or_insert(0) += 1;
                    }
                    if verbose || failures <= 8 {
                        eprintln!("--- source: {:?}", row["src"].as_str().unwrap());
                        for p in &problems {
                            eprintln!("  {}", p);
                        }
                    }
                }
            }
            eprintln!("{} of {} parse vectors fail {:?}", failures, rows.len(), kinds);
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(failures, 0);
}

/// Prints the frames the parse of each line of the file `RF_SOURCES` needs (a debugging aid).
#[test]
#[ignore]
fn frames_of_sources() {
    let path = std::env::var("RF_SOURCES").expect("RF_SOURCES names a file");
    let text = fs::read_to_string(path).unwrap();
    let lines: Vec<String> = text.lines().map(|l| serde_json::from_str::<String>(l).unwrap()).collect();
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            for source in &lines {
                println!("{:6} {:?}", frames_needed(source), source);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
