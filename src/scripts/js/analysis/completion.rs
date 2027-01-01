//! A port of `refinery.lib.scripts.js.analysis.completion`: where a statement stands towards the
//! completion value of a script.
//!
//! Port note: `definitely_answers_the_completion` recurses into blocks and labels in the
//! reference; it takes `&JsTree` (its callers hold the tree shared) and counts no frames.

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::dominance::noted_kind;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::reads::ReadKind;
use crate::scripts::js::model::{Js, JsTree};

/// `definitely_answers_the_completion`: whether evaluating `stmt` certainly supplies a value.
pub fn definitely_answers_the_completion(tree: &JsTree, stmt: NodeId) -> bool {
    match tree.kind(stmt) {
        Js::ExpressionStatement { .. } | Js::ReturnStatement { .. } | Js::ThrowStatement { .. } => true,
        Js::BlockStatement { body, .. } => {
            if walk_scope(tree, stmt, false).into_iter().any(|node| matches!(tree.kind(node), Js::BreakStatement { .. } | Js::ContinueStatement { .. })) {
                return false;
            }
            body.iter().any(|&inner| definitely_answers_the_completion(tree, inner))
        }
        Js::LabeledStatement { body, .. } => body.is_some_and(|body| definitely_answers_the_completion(tree, body)),
        _ => false,
    }
}

/// `reaches_script_completion` (read path `WHOLE`): whether `stmt` can supply the top-level
/// completion value of `root`.
pub fn reaches_script_completion(tree: &JsTree, stmt: NodeId, root: NodeId) -> bool {
    noted_kind(ReadKind::Whole);
    let mut node = stmt;
    while node != root {
        let Some(parent) = tree.parent(node) else { return false };
        if tree.kind(parent).is_function() {
            return false;
        }
        let body = match tree.kind(parent) {
            Js::Script { body, .. } | Js::BlockStatement { body, .. } => Some(body),
            _ => None,
        };
        if let Some(body) = body {
            if let Some(index) = body.iter().position(|&s| s == node) {
                for &later in &body[index + 1..] {
                    if definitely_answers_the_completion(tree, later) {
                        return false;
                    }
                    if matches!(tree.kind(later), Js::BreakStatement { .. } | Js::ContinueStatement { .. }) {
                        break;
                    }
                }
            }
        }
        node = parent;
    }
    true
}

#[cfg(test)]
mod tests {
    //! Replays `conformance/core/scripts_djs_flow_completion.jsonl` (`temp/djs/gen/flow_vectors.py
    //! completion`).

    use serde_json::{json, Value as Json};

    use super::*;
    use crate::scripts::js::keys::testkit::{dec, on_big_stack, parse, rows, Index, Tally};

    #[test]
    fn completion_vectors() {
        on_big_stack(|| {
            let mut tally = Tally::new("scripts_djs_flow_completion");
            for row in rows("scripts_djs_flow_completion") {
                let src = dec(&row["src"]);
                let Some((tree, script)) = parse(&src) else {
                    tally.total += 1;
                    tally.fail("parse", &row["src"], &json!("parsed"), &json!(null));
                    continue;
                };
                let index = Index::new(&tree, script);
                let statements: Vec<usize> = index.nodes.iter().enumerate().filter(|(_, &n)| tree.kind(n).is_statement()).map(|(i, _)| i).collect();
                let answers: Vec<usize> = statements
                    .iter()
                    .copied()
                    .filter(|&i| !matches!(tree.kind(index.nodes[i]), Js::Script { .. }) && definitely_answers_the_completion(&tree, index.nodes[i]))
                    .collect();
                let reaches: Vec<usize> = statements.iter().copied().filter(|&i| reaches_script_completion(&tree, index.nodes[i], script)).collect();
                tally.total += 2;
                tally.check("answers", &row["src"], &row["answers"], &json!(answers));
                tally.check("reaches", &row["src"], &row["reaches"], &json!(reaches));
                let _: &Json = &row["src"];
            }
            tally.finish();
        });
    }
}
