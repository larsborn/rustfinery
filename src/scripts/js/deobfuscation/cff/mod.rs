//! A port of `refinery.lib.scripts.js.deobfuscation.cff`: control-flow flattening recovery
//! transforms.

pub mod sequential;
pub mod statemachine;

pub use sequential::JsControlFlowUnflattening;
pub use statemachine::JsStateMachineUnflattening;

/// The replay of `conformance/core/scripts_djs_cff.jsonl` (`temp/djs/gen/cff_vectors.py`): a pass
/// run alone on a parsed snippet under an option set, compared by the printed result.
#[cfg(test)]
pub(crate) mod tests_support {
    use std::rc::Rc;

    use serde_json::{json, Value as Json};

    use crate::scripts::base::Transformer;
    use crate::scripts::js::keys::testkit::{self, dec, Tally};
    use crate::scripts::js::model::Js;
    use crate::scripts::js::options::{DeobfuscationOptions, ExecutionModel};
    use crate::scripts::js::synth::JsSynthesizer;

    fn options_named(name: &str) -> Option<Rc<dyn std::any::Any>> {
        let options = match name {
            "none" => return None,
            "module" => DeobfuscationOptions { execution: ExecutionModel::Module, ..Default::default() },
            "preserve" => DeobfuscationOptions { preserve_script_return: true, ..Default::default() },
            other => panic!("unknown option set {}", other),
        };
        Some(Rc::new(options))
    }

    fn make(kind: &str) -> Box<dyn Transformer<Js>> {
        match kind {
            "sm" => Box::new(super::JsStateMachineUnflattening::default()),
            "seq" => Box::new(super::JsControlFlowUnflattening::default()),
            other => panic!("unknown pass {}", other),
        }
    }

    fn run_alone(kind: &str, source: &str, option: &str) -> (Json, bool) {
        let Some((mut tree, root)) = testkit::parse(source) else {
            return (json!({"x": "error", "t": "parse"}), false);
        };
        tree.set_frame_limit(10000, 40);
        let mut pass = make(kind);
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

    /// Replays the rows of the pass `kind` (`"sm"` or `"seq"`).
    pub(crate) fn replay(kind: &'static str) {
        testkit::on_big_stack(move || {
            let mut tally = Tally::new(if kind == "sm" { "cff/statemachine" } else { "cff/sequential" });
            for row in testkit::rows("scripts_djs_cff") {
                if row["k"] != kind {
                    continue;
                }
                let src = dec(&row["src"]);
                let option = row["opt"].as_str().unwrap().to_string();
                let (out, changed) = run_alone(kind, &src, &option);
                let expected = match &row["out"] {
                    Json::Object(o) if o.contains_key("x") => row["out"].clone(),
                    other => json!(dec(other)),
                };
                tally.total += 1;
                let input = json!([row["src"], option]);
                tally.check("out", &input, &expected, &out);
                tally.check("changed", &input, &row["changed"], &json!(changed));
            }
            tally.finish();
        });
    }
}
