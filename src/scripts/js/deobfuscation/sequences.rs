//! A port of `refinery.lib.scripts.js.deobfuscation.sequences`: write each statement that
//! evaluates a comma sequence as one statement per part.
//!
//! The statement `a = x, b = y;` runs `a = x` and then `b = y`, and its completion value is that of
//! its last part, which is also what `a = x; b = y;` leaves behind. A `return` or a `throw` of a
//! sequence joins statements the same way: `return a, b;` is `a; return b;`.

use crate::scripts::base::unitpass::{unit_visit, Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{generic_visit, NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{evaluated_expression, strip_parens, Js, JsTree};

/// `_STATEMENT_LISTS`.
fn is_statement_list(kind: &Js) -> bool {
    matches!(kind, Js::Script { .. } | Js::BlockStatement { .. } | Js::StaticBlock { .. } | Js::SwitchCase { .. })
}

fn sequence_expressions(tree: &JsTree, node: Option<NodeId>) -> Option<Vec<NodeId>> {
    match strip_parens(tree, node).map(|n| tree.kind(n)) {
        Some(Js::SequenceExpression { expressions }) => Some(expressions.clone()),
        _ => None,
    }
}

/// `statement_parts`: the statements the parts of `statement` make, or `None` where the
/// expression it evaluates is not a comma sequence. Each part becomes an expression statement but
/// the last part of a `return` or a `throw`, which that statement returns or throws. A part that
/// is itself a sequence in parentheses gives its own parts, in the order they run. The comments
/// around the statement go with its first and its last part.
pub fn statement_parts(tree: &mut JsTree, statement: NodeId) -> Option<Vec<NodeId>> {
    let head = evaluated_expression(tree, statement);
    sequence_expressions(tree, head)?;
    let mut expressions: Vec<NodeId> = Vec::new();
    let mut pending: Vec<Option<NodeId>> = vec![head];
    while let Some(expression) = pending.pop() {
        if let Some(parts) = sequence_expressions(tree, expression) {
            pending.extend(parts.into_iter().rev().map(Some));
        } else if let Some(expression) = expression {
            expressions.push(expression);
        }
    }
    let last = expressions.pop()?;
    let mut parts: Vec<NodeId> = Vec::new();
    for expression in expressions {
        let offset = tree.offset(expression);
        parts.push(tree.add_at(Js::ExpressionStatement { expression: Some(expression), directive: false }, offset));
    }
    let offset = tree.offset(statement);
    let tail = match tree.kind(statement) {
        Js::ReturnStatement { .. } => tree.add_at(Js::ReturnStatement { argument: Some(last) }, offset),
        Js::ThrowStatement { .. } => tree.add_at(Js::ThrowStatement { argument: Some(last) }, offset),
        _ => {
            let offset = tree.offset(last);
            tree.add_at(Js::ExpressionStatement { expression: Some(last), directive: false }, offset)
        }
    };
    parts.push(tail);
    let leading = tree.node(statement).leading_comments.clone();
    let trailing = tree.node(statement).trailing_comments.clone();
    tree.node_mut(parts[0]).leading_comments = leading;
    tree.node_mut(*parts.last().unwrap()).trailing_comments = trailing;
    Some(parts)
}

/// `JsSequenceStatementSplitting`: replace each statement that evaluates a comma sequence by the
/// statements its parts make ([`statement_parts`]). Where the statement stands in a list, its parts
/// take its place in that list; where it is the whole body of a branch, a loop or a label, they
/// make a block.
#[derive(Default)]
pub struct JsSequenceStatementSplitting {
    state: TransformerState,
    units: UnitState<Js>,
}

impl JsSequenceStatementSplitting {
    pub fn new() -> Self {
        Self::default()
    }

    /// The overriding `generic_visit`: the visit of the base, then the split of the list the node
    /// holds.
    fn generic_visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        generic_visit(self, tree, node);
        if !tree.failed() && is_statement_list(tree.kind(node)) {
            self.split_in_place(tree, node);
        }
        tree.leave(1);
        None
    }

    /// `_split_outside_a_list`.
    fn split_outside_a_list(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        self.generic_visit(tree, node);
        let result = if tree.failed() || tree.parent(node).is_some_and(|p| is_statement_list(tree.kind(p))) {
            None
        } else if let Some(parts) = statement_parts(tree, node) {
            let offset = tree.offset(node);
            Some(tree.add_at(Js::BlockStatement { body: parts, terminated: true }, offset))
        } else {
            None
        };
        tree.leave(1);
        result
    }

    /// `_split_in_place`.
    fn split_in_place(&mut self, tree: &mut JsTree, holder: NodeId) {
        let body = tree.list(holder, "body").unwrap_or_default();
        let mut statements: Vec<NodeId> = Vec::new();
        let mut split = false;
        for statement in body.into_iter().flatten() {
            match statement_parts(tree, statement) {
                None => statements.push(statement),
                Some(parts) => {
                    statements.extend(parts);
                    split = true;
                }
            }
        }
        if split {
            tree.set_child_list(holder, "body", statements);
            self.mark_changed(tree);
        }
    }
}

impl Transformer<Js> for JsSequenceStatementSplitting {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsSequenceStatementSplitting {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn reach(&self) -> Reach {
        Reach::NESTED
    }

    fn pass_name(&self) -> &'static str {
        "JsSequenceStatementSplitting"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        match tree.kind(node) {
            Js::Script { .. } => visit_script(self, tree, node),
            Js::ExpressionStatement { .. } | Js::ReturnStatement { .. } | Js::ThrowStatement { .. } => self.split_outside_a_list(tree, node),
            _ => self.generic_visit(tree, node),
        }
    }

    fn look_at_program(&mut self, tree: &mut JsTree, program: NodeId) {
        if matches!(tree.kind(program), Js::Script { .. }) {
            self.split_in_place(tree, program);
        }
    }
}

impl JsUnitTransformer for JsSequenceStatementSplitting {}


/// The replay of `conformance/core/scripts_djs_simplify_<n>.jsonl`
/// (`temp/djs/gen/simplify_vectors.py`) for the passes of the group `simplify`: a pass run alone
/// on a parsed snippet under an option set, compared by the printed result and `changed`.
#[cfg(test)]
pub(crate) mod replay {
    use std::rc::Rc;

    use serde_json::{json, Value as Json};

    use crate::scripts::base::{Failure, Transformer};
    use crate::scripts::js::analysis::environment::HostEnvironment;
    use crate::scripts::js::frames;
    use crate::scripts::js::keys::testkit::{self, dec, Tally};
    use crate::scripts::js::model::Js;
    use crate::scripts::js::options::{DeobfuscationOptions, ExecutionModel};
    use crate::scripts::js::synth::JsSynthesizer;

    fn options_named(name: &str) -> Option<Rc<dyn std::any::Any>> {
        let options = match name {
            "none" => return None,
            "module" => DeobfuscationOptions { execution: ExecutionModel::Module, ..Default::default() },
            "preserve" => DeobfuscationOptions { preserve_script_return: true, ..Default::default() },
            "node" => DeobfuscationOptions { environment: HostEnvironment::Node, ..Default::default() },
            other => panic!("unknown option set {}", other),
        };
        Some(Rc::new(options))
    }

    fn make(kind: &str) -> Box<dyn Transformer<Js>> {
        use crate::scripts::js::deobfuscation::{argwrap, bodies, constants, protospelling, simplify};
        match kind {
            "seq" => Box::new(super::JsSequenceStatementSplitting::default()),
            "bodies" => Box::new(bodies::JsBareBodyBlocking::default()),
            "argwrap" => Box::new(argwrap::JsAssignmentsAsFunctionArgs::default()),
            "proto" => Box::new(protospelling::JsPrototypeSpellingNormalization::default()),
            "simplify" => Box::new(simplify::JsSimplifications::default()),
            "constants" => Box::new(constants::JsConstantInlining::default()),
            other => panic!("unknown pass {}", other),
        }
    }

    fn failure_name(failure: Failure) -> String {
        match failure {
            Failure::Recursion => "RecursionError".to_string(),
            Failure::Error(error) => format!("{:?}", error),
        }
    }

    /// The pass made in the frame `depth` of the reference's worker (`run_pass` stands below
    /// it), then the printer called from the same frame.
    fn run_alone(kind: &str, source: &str, option: &str, depth: usize) -> (Json, bool) {
        let Some((mut tree, root)) = testkit::parse(source) else {
            return (json!({"x": "error", "t": "parse"}), false);
        };
        frames::set_limit(&mut tree, 10000, depth - 1);
        let mut pass = make(kind);
        pass.state_mut().options = options_named(option);
        pass.visit(&mut tree, root);
        frames::settle(&mut tree);
        if let Some(failure) = tree.take_failure() {
            return (json!({"x": "error", "t": failure_name(failure)}), false);
        }
        let changed = pass.changed();
        frames::set_limit(&mut tree, 10000, depth - 1);
        match JsSynthesizer::default().synthesize(&mut tree, root) {
            Ok(out) => (json!(out), changed),
            Err(failure) => (json!({"x": "error", "t": failure_name(failure)}), false),
        }
    }

    /// Replays the rows of the pass `kind`.
    pub(crate) fn replay(kind: &'static str) {
        testkit::on_big_stack(move || {
            let mut tally = Tally::new(kind);
            for row in testkit::rows("scripts_djs_simplify") {
                if row["k"] != kind {
                    continue;
                }
                let src = dec(&row["src"]);
                let option = row["opt"].as_str().unwrap().to_string();
                let depth = row["depth"].as_u64().unwrap_or(9) as usize;
                let (out, changed) = run_alone(kind, &src, &option, depth);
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

#[cfg(test)]
mod tests {
    #[test]
    fn replays_the_reference() {
        super::replay::replay("seq");
    }
}
