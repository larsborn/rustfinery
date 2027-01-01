//! Replays `conformance/core/scripts_djs_reflection.jsonl` (`temp/djs/gen/reflection_vectors.py`):
//! the pass `JsReflectionInlining` run alone on a parsed snippet under five option sets, compared
//! by the printed result, and what `NameProxy::read` reads of every object literal.

use std::rc::Rc;

use serde_json::{json, Value as Json};

use super::*;
use crate::scripts::js::analysis::environment::HostEnvironment;
use crate::scripts::js::keys::testkit::{self, dec, Index, Tally};
use crate::scripts::js::options::ExecutionModel;
use crate::scripts::js::synth::JsSynthesizer;

fn options_named(name: &str) -> Option<Rc<dyn std::any::Any>> {
    let options = match name {
        "none" => return None,
        "module" => DeobfuscationOptions { execution: ExecutionModel::Module, ..Default::default() },
        "commonjs" => DeobfuscationOptions { execution: ExecutionModel::Commonjs, ..Default::default() },
        "browser" => DeobfuscationOptions { environment: HostEnvironment::Browser, ..Default::default() },
        "preserve" => DeobfuscationOptions { preserve_script_return: true, ..Default::default() },
        other => panic!("unknown option set {}", other),
    };
    Some(Rc::new(options))
}

/// What the reference prints, or the error it raises (`{"x": "error", "t": type}`).
fn run_alone(source: &str, option: &str) -> (Json, bool) {
    let Some((mut tree, root)) = testkit::parse(source) else {
        return (json!({"x": "error", "t": "parse"}), false);
    };
    tree.set_frame_limit(10000, 40);
    let mut pass = JsReflectionInlining::default();
    pass.state_mut().options = options_named(option);
    pass.visit(&mut tree, root);
    if let Some(failure) = tree.take_failure() {
        let name = match failure {
            crate::scripts::base::Failure::Recursion => "RecursionError".to_string(),
            other => format!("{:?}", other),
        };
        return (json!({"x": "error", "t": name}), false);
    }
    let changed = pass.changed();
    let out = JsSynthesizer::default().convert(&mut tree, root);
    (json!(out), changed)
}

fn expected_output(row: &Json) -> Json {
    match &row["out"] {
        Json::Object(o) if o.contains_key("x") => row["out"].clone(),
        other => json!(dec(other)),
    }
}

#[test]
fn pass_alone() {
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("reflection/pass");
        for row in testkit::rows("scripts_djs_reflection") {
            if row["k"] != "pass" {
                continue;
            }
            let src = dec(&row["src"]);
            let option = row["opt"].as_str().unwrap().to_string();
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_alone(&src, &option)));
            let Ok((out, changed)) = caught else {
                tally.total += 1;
                tally.fail("panic", &json!([row["src"], option]), &json!("ran"), &json!("panicked (a STUB of a dependency)"));
                continue;
            };
            tally.total += 1;
            let input = json!([row["src"], option]);
            tally.check("out", &input, &expected_output(&row), &out);
            tally.check("changed", &input, &row["changed"], &json!(changed));
        }
        tally.finish();
    });
}

#[test]
fn name_proxy_read() {
    use crate::scripts::js::deobfuscation::nameproxy::NameProxy;
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("reflection/nameproxy");
        for row in testkit::rows("scripts_djs_reflection") {
            if row["k"] != "proxy" {
                continue;
            }
            let src = dec(&row["src"]);
            let Some((mut tree, root)) = testkit::parse(&src) else { continue };
            tree.set_frame_limit(10000, 40);
            let index = Index::new(&tree, root);
            let model = build_default(&mut tree, root);
            let mut objects = Vec::new();
            for &node in &index.nodes {
                if !matches!(tree.kind(node), Js::ObjectExpression { .. }) {
                    continue;
                }
                let read = match NameProxy::read(&tree, node, &model) {
                    None => Json::Null,
                    Some(proxy) => Json::Array(
                        proxy
                            .members
                            .iter()
                            .map(|(key, m)| {
                                json!([key, m.reading.map(|r| r.value()), index.opt(m.read), index.opt(m.stored), index.opt(m.called), m.paired])
                            })
                            .collect(),
                    ),
                };
                objects.push(json!([index.at(node), read]));
            }
            tally.total += 1;
            tally.check("objects", &row["src"], &row["objects"], &Json::Array(objects));
        }
        tally.finish();
    });
}

/// The pass helpers that read no model.
#[test]
fn model_free_helpers() {
    testkit::on_big_stack(|| {
        let cases: &[(&str, bool, bool)] = &[
            // source, jump leaves its target, redeclares a lexical name
            ("for (;;) { break; }", false, false),
            ("break;", true, false),
            ("continue;", true, false),
            ("switch (x) { case 1: continue; }", true, false),
            ("a: for (;;) { continue a; }", false, false),
            ("a: { continue a; }", true, false),
            ("a: { break a; }", false, false),
            ("function f() { break; } for (;;) {}", true, false),
            ("let a; let a;", false, true),
            ("var a; let a;", false, true),
            ("let a; { let a; }", false, false),
            ("function f(a) { let a; }", false, false), // the reference does not look into a declared function (bug file)
            ("try {} catch (e) { let e; }", false, true),
            ("class C {} var C;", false, true),
        ];
        for &(source, jumps, redeclares) in cases {
            let (mut tree, root) = testkit::parse(source).expect("parses");
            tree.set_frame_limit(10000, 0);
            assert_eq!(jump_leaves_its_target(&tree, root), jumps, "jump: {}", source);
            assert_eq!(redeclares_a_lexical_name(&mut tree, root), redeclares, "redeclare: {}", source);
        }
    });
}
