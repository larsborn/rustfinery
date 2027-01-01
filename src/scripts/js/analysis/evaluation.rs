//! A port of `refinery.lib.scripts.js.analysis.evaluation`: when each part of a JavaScript node is
//! evaluated, relative to the node holding it.
//!
//! `PART_EVALUATION` is the function [`part_evaluation`], which answers for a node kind and a child
//! field name; a pair the table does not list gives `None` (read as `Evaluation::Sometimes`).
//! `RUN_HOLDERS` is [`is_run_holder`]. The walks return vectors in the order of the generators.

use super::super::model::{is_logical_assignment_operator, Js, JsTree};
use crate::scripts::base::{Kind, NodeId, Slot};

/// `Evaluation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Evaluation {
    Always,
    Sometimes,
    Later,
}

impl Evaluation {
    pub fn value(self) -> &'static str {
        match self {
            Evaluation::Always => "always",
            Evaluation::Sometimes => "sometimes",
            Evaluation::Later => "later",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Evaluation::Always => "ALWAYS",
            Evaluation::Sometimes => "SOMETIMES",
            Evaluation::Later => "LATER",
        }
    }
}

/// `_Choice`: the evaluation of a part that its holder decides.
#[derive(Clone, Copy)]
pub struct Choice {
    pub test: fn(&JsTree, NodeId) -> bool,
    pub when: Evaluation,
    pub otherwise: Evaluation,
}

impl Choice {
    pub fn of(&self, tree: &JsTree, holder: NodeId) -> Evaluation {
        if (self.test)(tree, holder) {
            self.when
        } else {
            self.otherwise
        }
    }
}

/// A rule of `PART_EVALUATION`: an `Evaluation` or a `_Choice`.
#[derive(Clone, Copy)]
pub enum Rule {
    Fixed(Evaluation),
    Choice(Choice),
}

impl Rule {
    /// Equality as in the reference (`NamedTuple` equality of choices).
    fn same(&self, other: &Rule) -> bool {
        match (self, other) {
            (Rule::Fixed(a), Rule::Fixed(b)) => a == b,
            (Rule::Choice(a), Rule::Choice(b)) => a.test as usize == b.test as usize && a.when == b.when && a.otherwise == b.otherwise,
            _ => false,
        }
    }
}

/// `optional_link_below`.
pub fn optional_link_below(tree: &JsTree, node: NodeId) -> bool {
    let mut node = Some(node);
    while let Some(n) = node {
        match tree.kind(n) {
            Js::MemberExpression { object, optional, .. } => {
                if *optional {
                    return true;
                }
                node = *object;
            }
            Js::CallExpression { callee, optional, .. } => {
                if *optional {
                    return true;
                }
                node = *callee;
            }
            _ => break,
        }
    }
    false
}

fn assigns_logically(tree: &JsTree, holder: NodeId) -> bool {
    matches!(tree.kind(holder), Js::AssignmentExpression { operator, .. } if is_logical_assignment_operator(operator))
}

fn is_static(tree: &JsTree, holder: NodeId) -> bool {
    matches!(tree.kind(holder), Js::PropertyDefinition { is_static: true, .. })
}

const A: Rule = Rule::Fixed(Evaluation::Always);
const S: Rule = Rule::Fixed(Evaluation::Sometimes);
const L: Rule = Rule::Fixed(Evaluation::Later);
const PAST_A_LINK: Rule = Rule::Choice(Choice { test: optional_link_below, when: Evaluation::Sometimes, otherwise: Evaluation::Always });

/// `PART_EVALUATION`: the rule for the child field `field` of a node of the class `class` (the
/// class name of the reference), `None` where the table lists none.
pub fn part_evaluation(class: &str, field: &str) -> Option<Rule> {
    Some(match (class, field) {
        ("JsArrayExpression", "elements") => A,
        ("JsArrayPattern", "elements") => A,
        ("JsArrowFunctionExpression", "params") => L,
        ("JsArrowFunctionExpression", "body") => L,
        ("JsAssignmentExpression", "left") => A,
        ("JsAssignmentExpression", "right") => {
            Rule::Choice(Choice { test: assigns_logically, when: Evaluation::Sometimes, otherwise: Evaluation::Always })
        }
        ("JsAssignmentPattern", "left") => A,
        ("JsAssignmentPattern", "right") => S,
        ("JsAwaitExpression", "argument") => A,
        ("JsBinaryExpression", "left") => A,
        ("JsBinaryExpression", "right") => A,
        ("JsBlockStatement", "body") => S,
        ("JsBreakStatement", "label") => A,
        ("JsCallExpression", "callee") => A,
        ("JsCallExpression", "arguments") => PAST_A_LINK,
        ("JsCatchClause", "param") => A,
        ("JsCatchClause", "body") => S,
        ("JsClassBody", "body") => S,
        ("JsClassDeclaration", "id" | "super_class" | "body" | "decorators") => A,
        ("JsClassExpression", "id" | "super_class" | "body" | "decorators") => A,
        ("JsConditionalExpression", "test") => A,
        ("JsConditionalExpression", "consequent") => S,
        ("JsConditionalExpression", "alternate") => S,
        ("JsContinueStatement", "label") => A,
        ("JsDecorator", "expression") => A,
        ("JsDoWhileStatement", "test") => A,
        ("JsDoWhileStatement", "body") => S,
        ("JsExportAllDeclaration", "source" | "exported" | "attributes") => A,
        ("JsExportDefaultDeclaration", "declaration") => A,
        ("JsExportNamedDeclaration", "declaration" | "specifiers" | "source" | "attributes") => A,
        ("JsExportSpecifier", "local" | "exported") => A,
        ("JsExpressionStatement", "expression") => A,
        ("JsForInStatement", "left") => S,
        ("JsForInStatement", "right") => A,
        ("JsForInStatement", "body") => S,
        ("JsForOfStatement", "left") => S,
        ("JsForOfStatement", "right") => A,
        ("JsForOfStatement", "body") => S,
        ("JsForStatement", "init") => A,
        ("JsForStatement", "test" | "update" | "body") => S,
        ("JsFunctionDeclaration", "id") => A,
        ("JsFunctionDeclaration", "params" | "body") => L,
        ("JsFunctionExpression", "id") => A,
        ("JsFunctionExpression", "params" | "body") => L,
        ("JsIfStatement", "test") => A,
        ("JsIfStatement", "consequent" | "alternate") => S,
        ("JsImportAttribute", "key" | "value") => A,
        ("JsImportDeclaration", "specifiers" | "source" | "attributes") => A,
        ("JsImportDefaultSpecifier", "local") => A,
        ("JsImportExpression", "source" | "options") => A,
        ("JsImportNamespaceSpecifier", "local") => A,
        ("JsImportSpecifier", "imported" | "local") => A,
        ("JsLabeledStatement", "label") => A,
        ("JsLabeledStatement", "body") => S,
        ("JsLogicalExpression", "left") => A,
        ("JsLogicalExpression", "right") => S,
        ("JsMemberExpression", "object") => A,
        ("JsMemberExpression", "property") => PAST_A_LINK,
        ("JsMethodDefinition", "key" | "value" | "decorators") => A,
        ("JsNewExpression", "callee" | "arguments") => A,
        ("JsObjectExpression", "properties") => A,
        ("JsObjectPattern", "properties") => A,
        ("JsParenthesizedExpression", "expression") => A,
        ("JsProperty", "key" | "value") => A,
        ("JsPropertyDefinition", "key") => A,
        ("JsPropertyDefinition", "value") => {
            Rule::Choice(Choice { test: is_static, when: Evaluation::Always, otherwise: Evaluation::Later })
        }
        ("JsPropertyDefinition", "decorators") => A,
        ("JsRestElement", "argument") => A,
        ("JsReturnStatement", "argument") => A,
        ("JsScript", "body") => S,
        ("JsSequenceExpression", "expressions") => A,
        ("JsSpreadElement", "argument") => A,
        ("JsStaticBlock", "body") => S,
        ("JsSwitchCase", "test" | "body") => S,
        ("JsSwitchStatement", "discriminant") => A,
        ("JsSwitchStatement", "cases") => S,
        ("JsTaggedTemplateExpression", "tag" | "quasi") => A,
        ("JsTemplateLiteral", "quasis" | "expressions") => A,
        ("JsThrowStatement", "argument") => A,
        ("JsTryStatement", "block" | "handler" | "finalizer") => S,
        ("JsUnaryExpression", "operand") => A,
        ("JsUpdateExpression", "argument") => A,
        ("JsVariableDeclaration", "declarations") => A,
        ("JsVariableDeclarator", "id" | "init") => A,
        ("JsWhileStatement", "test") => A,
        ("JsWhileStatement", "body") => S,
        ("JsWithStatement", "object") => A,
        ("JsWithStatement", "body") => S,
        ("JsYieldExpression", "argument") => A,
        _ => return None,
    })
}

fn field_names(kind: &Js) -> Vec<&'static str> {
    let mut out = Vec::new();
    kind.fields(&mut |name, _| out.push(name));
    out
}

/// `_uniform_evaluation`: the evaluation every child field of the class of `kind` has, where they
/// all have the same one.
pub fn uniform_evaluation(kind: &Js) -> Option<Evaluation> {
    let class = kind.name();
    let mut rules: Vec<Rule> = Vec::new();
    for name in field_names(kind) {
        let rule = part_evaluation(class, name).unwrap_or(S);
        if !rules.iter().any(|r| r.same(&rule)) {
            rules.push(rule);
        }
    }
    if rules.len() == 1 {
        if let Rule::Fixed(e) = rules[0] {
            return Some(e);
        }
    }
    None
}

/// `_field_holding`: the child field of `holder` that holds `part`.
pub fn field_holding(tree: &JsTree, holder: NodeId, part: NodeId) -> Option<&'static str> {
    let mut lists: Vec<&'static str> = Vec::new();
    let mut found: Option<&'static str> = None;
    tree.kind(holder).fields(&mut |name, slot| {
        if found.is_some() {
            return;
        }
        match slot {
            Slot::Node(node) => {
                if node == Some(part) {
                    found = Some(name);
                }
            }
            _ => lists.push(name),
        }
    });
    if found.is_some() {
        return found;
    }
    if lists.len() == 1 {
        return Some(lists[0]);
    }
    let mut hit = None;
    tree.kind(holder).fields(&mut |name, slot| {
        if hit.is_some() || !lists.contains(&name) {
            return;
        }
        let mut nodes = Vec::new();
        slot.nodes(&mut nodes);
        if nodes.contains(&part) {
            hit = Some(name);
        }
    });
    hit
}

/// `evaluation_of`.
pub fn evaluation_of(tree: &JsTree, holder: NodeId, part: NodeId) -> Evaluation {
    let kind = tree.kind(holder);
    if let Some(uniform) = uniform_evaluation(kind) {
        return uniform;
    }
    let Some(name) = field_holding(tree, holder, part) else { return Evaluation::Sometimes };
    match part_evaluation(kind.name(), name) {
        None => Evaluation::Sometimes,
        Some(Rule::Fixed(e)) => e,
        Some(Rule::Choice(c)) => c.of(tree, holder),
    }
}

/// `evaluated_whenever_completed`.
pub fn evaluated_whenever_completed(tree: &JsTree, node: NodeId, element: NodeId) -> bool {
    let mut cursor = node;
    while cursor != element {
        let Some(holder) = tree.parent(cursor) else { return false };
        if evaluation_of(tree, holder, cursor) != Evaluation::Always {
            return false;
        }
        cursor = holder;
    }
    true
}

/// `RUN_HOLDERS`: the node kinds with a part that may be evaluated `Evaluation::Later`.
pub fn is_run_holder(kind: &Js) -> bool {
    matches!(
        kind,
        Js::ArrowFunctionExpression { .. } | Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. } | Js::PropertyDefinition { .. }
    )
}

/// `evaluated_later`.
pub fn evaluated_later(tree: &JsTree, holder: NodeId, part: NodeId) -> bool {
    is_run_holder(tree.kind(holder)) && evaluation_of(tree, holder, part) == Evaluation::Later
}

/// `owns_a_run`.
pub fn owns_a_run(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(node) = node else { return false };
    is_run_holder(tree.kind(node)) && tree.children(node).into_iter().any(|child| evaluated_later(tree, node, child))
}

/// `walk_run`.
pub fn walk_run(tree: &JsTree, owner: NodeId) -> Vec<NodeId> {
    let mut stack: Vec<NodeId> = match tree.kind(owner) {
        Js::Script { body, .. } => body.iter().rev().copied().collect(),
        _ => tree.children(owner).into_iter().rev().filter(|c| evaluated_later(tree, owner, *c)).collect(),
    };
    let mut out = Vec::new();
    while let Some(node) = stack.pop() {
        out.push(node);
        stack.extend(tree.children(node).into_iter().rev().filter(|c| !evaluated_later(tree, node, *c)));
    }
    out
}

/// `walk_scope`.
pub fn walk_scope(tree: &JsTree, root: NodeId, include_root_body: bool) -> Vec<NodeId> {
    let mut stack = vec![root];
    let mut out = Vec::new();
    while let Some(node) = stack.pop() {
        out.push(node);
        if tree.kind(node).is_function() && !(include_root_body && node == root) {
            continue;
        }
        stack.extend(tree.children(node).into_iter().rev());
    }
    out
}

/// `enclosing_run`.
pub fn enclosing_run(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let mut cursor = node;
    while let Some(holder) = tree.parent(cursor) {
        if evaluated_later(tree, holder, cursor) {
            return Some(holder);
        }
        cursor = holder;
    }
    None
}

/// Replays `conformance/core/scripts_djs_keys_eval*.jsonl` (`temp/djs/gen/keys_vectors.py`):
/// `evaluation` and `units` of every node of many snippets.
#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::{json, Value as Json};

    use super::super::units::{covers_in_the_model, is_model_unit, stands_at_the_top, MODEL_UNITS, RUN_UNITS};
    use super::*;
    use crate::scripts::base::units::{covering_unit, UnitTree};
    use crate::scripts::js::keys::testkit::{dec, hl, on_big_stack, parse, rows, Index, Tally};

    fn bit(b: bool) -> char {
        if b {
            '1'
        } else {
            '0'
        }
    }

    fn eval_row(tree: &JsTree, script: NodeId) -> serde_json::Map<String, Json> {
        let index = Index::new(tree, script);
        let nodes = &index.nodes;
        let mut row = serde_json::Map::new();
        row.insert("n".into(), json!(nodes.len()));
        let mut ev = String::new();
        let mut ewc = vec![];
        let mut unit = vec![];
        for &n in nodes {
            let p = tree.parent(n);
            ev.push(match p.map(|p| evaluation_of(tree, p, n)) {
                None => '-',
                Some(Evaluation::Always) => 'a',
                Some(Evaluation::Sometimes) => 's',
                Some(Evaluation::Later) => 'l',
            });
            let g = p.and_then(|p| tree.parent(p));
            let e: String =
                [p, g, Some(script)].iter().map(|e| bit(e.is_some_and(|e| evaluated_whenever_completed(tree, n, e)))).collect();
            ewc.push(json!(e));
            let u: String = [
                owns_a_run(tree, Some(n)),
                is_model_unit(tree, n),
                stands_at_the_top(tree, n),
                p.is_some_and(|p| covers_in_the_model(tree, p, n)),
                p.is_some_and(|p| evaluated_later(tree, p, n)),
                optional_link_below(tree, n),
            ]
            .iter()
            .map(|b| bit(*b))
            .collect();
            unit.push(json!(u));
        }
        row.insert("ev".into(), json!(ev));
        row.insert("ewc".into(), Json::Array(ewc));
        row.insert("unit".into(), Json::Array(unit));
        row.insert("enc".into(), Json::Array(nodes.iter().map(|&n| index.opt(enclosing_run(tree, n))).collect()));
        let wr: Vec<Json> = nodes
            .iter()
            .filter(|&&o| o == script || owns_a_run(tree, Some(o)))
            .map(|&o| json!([index.at(o), hl(walk_run(tree, o).into_iter().map(|m| index.at(m)).collect())]))
            .collect();
        row.insert("wr".into(), Json::Array(wr));
        row.insert("ws".into(), hl(walk_scope(tree, script, false).into_iter().map(|m| index.at(m)).collect()));
        let wsf: Vec<Json> = nodes
            .iter()
            .filter(|&&f| tree.kind(f).is_function())
            .map(|&f| {
                json!([
                    index.at(f),
                    hl(walk_scope(tree, f, true).into_iter().map(|m| index.at(m)).collect()),
                    walk_scope(tree, f, false).len()
                ])
            })
            .collect();
        row.insert("wsf".into(), Json::Array(wsf));
        for (key, rule) in [("run", RUN_UNITS), ("model", MODEL_UNITS)] {
            let units = UnitTree::of(tree, script, rule);
            let mut seen = HashMap::new();
            let covering: Vec<Json> = nodes.iter().map(|&n| index.at(covering_unit(tree, &rule, n, Some(&mut seen)))).collect();
            row.insert(
                key.into(),
                json!([
                    units.units().into_iter().map(|u| index.at(u)).collect::<Vec<_>>(),
                    covering,
                    units.in_look_order(None).into_iter().map(|u| index.at(u)).collect::<Vec<_>>(),
                ]),
            );
        }
        row
    }

    #[test]
    fn evaluation_vectors() {
        on_big_stack(|| {
            let mut tally = Tally::new("evaluation");
            for row in rows("scripts_djs_keys_eval") {
                tally.total += 1;
                let src = dec(&row["src"]);
                let Some((tree, script)) = parse(&src) else {
                    tally.fail("parse", &row["src"], &json!("parses"), &json!("refused"));
                    continue;
                };
                for (key, value) in &eval_row(&tree, script) {
                    let expected = row.get(key).cloned().unwrap_or(Json::Null);
                    tally.check(key, &row["src"], &expected, value);
                }
            }
            tally.finish();
        });
    }
}
