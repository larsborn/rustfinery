//! A port of `refinery.lib.scripts.js.analysis.texts`: the code a call that runs code builds from
//! the texts it is handed (`built_function_source`), and what that code spells (`read_code`).
//!
//! Port notes:
//! - The record `_held_readings` is per thread. A reading is shared as `Rc<CodeReading>`.
//! - `read_code` parses into a tree of its own; a parse that fails (an exception of the reference)
//!   reads as `None`. The parse and the walk count no frames of the caller (the reference catches a
//!   `RecursionError` of the parse as any other exception and reads `None`); calibrating that
//!   against the frame budget of a run is left to the deobfuscator's calibration.
//! - `refinery.lib.scripts.spells_its_source` is [`spells_its_source`] here (the base port leaves
//!   it to the languages).

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::hash::Hash;
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::IndexMap;

use super::super::keys::{expression_key, key_is, key_may_be, unheld, Names};
use super::super::model::{names_a_property, strip_parens, Js, JsTree};
use super::super::parser::parse;
use super::super::utf16::from_code_units;
use super::environment::GLOBAL_OBJECT_ALIASES;
use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;

/// `FUNCTION_KINDS`.
pub const FUNCTION_KINDS: &[&str] = &["function", "function*", "async function", "async function*"];

/// `HELD_SOURCE_UNITS`.
pub const HELD_SOURCE_UNITS: usize = 1 << 24;

/// `built_function_source`.
pub fn built_function_source(parameters: &[String], body: &str, kind: &str) -> String {
    format!("({kind} ({}\n) {{\n{body}\n}})", parameters.join(","))
}

/// `HeldBySource`: what was found last for each of some sources, held while the sources together
/// hold at most `HELD_SOURCE_UNITS` code units, the one asked about longest ago dropped first.
pub struct HeldBySource<D: Hash + Eq + Clone, H: Clone> {
    held: IndexMap<(String, D), H>,
    units: usize,
}

impl<D: Hash + Eq + Clone, H: Clone> Default for HeldBySource<D, H> {
    fn default() -> Self {
        HeldBySource { held: IndexMap::new(), units: 0 }
    }
}

impl<D: Hash + Eq + Clone, H: Clone> HeldBySource<D, H> {
    pub fn new() -> Self {
        Self::default()
    }

    /// `get`: whether something is held for `source` decided by `decided_by`, and what.
    pub fn get(&mut self, source: &str, decided_by: &D) -> Option<H> {
        let key = (source.to_string(), decided_by.clone());
        let index = self.held.get_index_of(&key)?;
        let last = self.held.len() - 1;
        self.held.move_index(index, last);
        Some(self.held[last].clone())
    }

    /// `put`.
    pub fn put(&mut self, source: &str, decided_by: &D, found: H) {
        let key = (source.to_string(), decided_by.clone());
        if self.held.contains_key(&key) {
            return;
        }
        self.held.insert(key, found);
        self.units += pystr::len(source);
        while self.units > HELD_SOURCE_UNITS && self.held.len() > 1 {
            let Some(((dropped, _), _)) = self.held.shift_remove_index(0) else { break };
            self.units -= pystr::len(&dropped);
        }
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// The code units the held sources hold.
    pub fn units(&self) -> usize {
        self.units
    }
}

/// `CodeReading`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeReading {
    pub names: BTreeSet<String>,
    pub leaves_code: bool,
    pub escapes: bool,
}

thread_local! {
    static HELD_READINGS: RefCell<HeldBySource<(bool, bool), Option<Rc<CodeReading>>>> = RefCell::new(HeldBySource::new());
}

/// `_LEAVING_CODE`.
fn leaves_code_kind(kind: &Js) -> bool {
    kind.is_function() || matches!(kind, Js::ClassExpression { .. } | Js::ClassDeclaration { .. } | Js::MethodDefinition { .. })
}

/// `refinery.lib.scripts.spells_its_source`.
pub fn spells_its_source(tree: &JsTree, root: NodeId) -> bool {
    tree.walk(root).into_iter().all(|node| {
        let kind = tree.kind(node);
        kind.has_spelling() && !kind.unparsed() && !kind.is_recovered()
    })
}

/// `read_code`: what the program the source `source` (a string in code units) is spells.
pub fn read_code(source: &str, function: bool, nested: bool) -> Option<Rc<CodeReading>> {
    let decided_by = (function, nested);
    if let Some(reading) = HELD_READINGS.with(|held| held.borrow_mut().get(source, &decided_by)) {
        return reading;
    }
    let reading = match parse(&from_code_units(source)) {
        Err(_) => None,
        Ok((mut tree, parsed)) => {
            if tree.take_failure().is_some() {
                None
            } else if spells_its_source(&tree, parsed) {
                Some(Rc::new(read_parsed(&tree, parsed, function, nested)))
            } else {
                None
            }
        }
    };
    HELD_READINGS.with(|held| held.borrow_mut().put(source, &decided_by, reading.clone()));
    reading
}

/// `_body_of`.
pub fn body_of(tree: &JsTree, parsed: NodeId, function: bool) -> Option<NodeId> {
    if !function {
        return Some(parsed);
    }
    let statements: &[NodeId] = match tree.kind(parsed) {
        Js::Script { body, .. } => body,
        _ => &[],
    };
    if statements.len() != 1 {
        return None;
    }
    let Js::ExpressionStatement { expression, .. } = tree.kind(statements[0]) else { return None };
    let built = strip_parens(tree, *expression)?;
    let Js::FunctionExpression { body, .. } = tree.kind(built) else { return None };
    let body = (*body)?;
    matches!(tree.kind(body), Js::BlockStatement { .. }).then_some(body)
}

/// `_handed_back`.
pub fn handed_back(tree: &JsTree, node: NodeId, body: Option<NodeId>) -> bool {
    let mut child = node;
    let mut parent = tree.parent(node);
    while let Some(p) = parent {
        match tree.kind(p) {
            Js::ConditionalExpression { test, .. } => {
                if *test == Some(child) {
                    return false;
                }
            }
            Js::SequenceExpression { expressions } => {
                if expressions.last() != Some(&child) {
                    return false;
                }
            }
            Js::ReturnStatement { .. } | Js::ExpressionStatement { .. } => return tree.parent(p) == body,
            Js::ParenthesizedExpression { .. } | Js::LogicalExpression { .. } => {}
            _ => return false,
        }
        child = p;
        parent = tree.parent(p);
    }
    false
}

/// `_KEYS_OF_THE_GLOBAL_OBJECT`.
pub static KEYS_OF_THE_GLOBAL_OBJECT: LazyLock<Names> = LazyLock::new(|| {
    let mut keys: Names = GLOBAL_OBJECT_ALIASES.iter().cloned().collect();
    keys.insert("defaultView".into());
    keys
});

/// `_outermost`.
pub fn outermost(tree: &JsTree, node: NodeId) -> NodeId {
    let mut node = node;
    while let Some(parent) = tree.parent(node) {
        if !matches!(tree.kind(parent), Js::ParenthesizedExpression { .. }) {
            break;
        }
        node = parent;
    }
    node
}

/// `_written`.
pub fn written(tree: &JsTree, member: NodeId) -> bool {
    let node = outermost(tree, member);
    match tree.parent(node).map(|p| tree.kind(p)) {
        Some(Js::AssignmentExpression { left, .. }) => *left == Some(node),
        Some(Js::UpdateExpression { .. }) => true,
        Some(Js::UnaryExpression { operator, .. }) => operator == "delete",
        _ => false,
    }
}

/// `_reaches_the_global_object`.
pub fn reaches_the_global_object(tree: &JsTree, node: NodeId, body: Option<NodeId>, root: NodeId) -> bool {
    let node = outermost(tree, node);
    let parent = tree.parent(node);
    if let Some(p) = parent {
        match tree.kind(p) {
            Js::MemberExpression { object, .. } if *object == Some(node) => {
                if key_may_be(tree, p, &*KEYS_OF_THE_GLOBAL_OBJECT) || written(tree, p) {
                    return true;
                }
                let called = outermost(tree, p);
                if let Some(call) = tree.parent(called) {
                    if let Js::CallExpression { callee, .. } = tree.kind(call) {
                        if *callee == Some(called) {
                            return reaches_the_global_object(tree, call, body, root);
                        }
                    }
                }
                return false;
            }
            Js::UnaryExpression { operator, .. } if operator == "typeof" => return false,
            Js::ExpressionStatement { .. } if tree.parent(p) != Some(root) => return false,
            _ => {}
        }
    }
    match body {
        None => true,
        Some(_) => !handed_back(tree, node, body),
    }
}

/// `_read_parsed`.
pub fn read_parsed(tree: &JsTree, parsed: NodeId, function: bool, nested: bool) -> CodeReading {
    let mut names = BTreeSet::new();
    let mut leaves_code = false;
    let body = if nested { None } else { body_of(tree, parsed, function) };
    let mut escapes = function && !nested && body.is_none();
    let unheld = unheld();
    for node in tree.walk(parsed) {
        let kind = tree.kind(node);
        match kind {
            Js::Identifier { name, .. } => {
                names.insert(name.clone());
                if !escapes
                    && GLOBAL_OBJECT_ALIASES.contains(name.as_str())
                    && !names_a_property(tree, node)
                    && reaches_the_global_object(tree, node, body, parsed)
                {
                    escapes = true;
                }
            }
            Js::ThisExpression {} => {
                escapes = escapes || reaches_the_global_object(tree, node, body, parsed);
            }
            Js::MemberExpression { .. } => {
                escapes = escapes
                    || (key_is(tree, node, &*KEYS_OF_THE_GLOBAL_OBJECT, &unheld) && reaches_the_global_object(tree, node, body, parsed));
            }
            _ if leaves_code_kind(kind) => leaves_code = true,
            Js::StringLiteral { .. } | Js::TemplateLiteral { .. } => {
                if let Some(text) = expression_key(tree, Some(node)) {
                    if !text.is_empty() {
                        if let Some(inner) = read_code(&text, false, true) {
                            names.extend(inner.names.iter().cloned());
                            leaves_code = leaves_code || inner.leaves_code;
                            escapes = escapes || inner.escapes;
                        }
                    }
                    names.insert(text);
                }
            }
            _ => {}
        }
    }
    CodeReading { names, leaves_code, escapes }
}

/// Replays `conformance/core/scripts_djs_keys_texts*.jsonl` (`temp/djs/gen/keys_vectors.py`).
#[cfg(test)]
mod tests {
    use serde_json::{json, Value as Json};

    use super::*;
    use crate::scripts::js::keys::testkit::{dec, hs, names_out, on_big_stack, rows, Tally};

    fn reading_out(reading: Option<Rc<CodeReading>>) -> Json {
        match reading {
            None => Json::Null,
            Some(r) => json!([names_out(&r.names), r.leaves_code, r.escapes]),
        }
    }

    #[test]
    fn texts_vectors() {
        on_big_stack(|| {
            let mut tally = Tally::new("texts");
            for row in rows("scripts_djs_keys_texts") {
                tally.total += 1;
                if let Some(src) = row.get("src") {
                    let src = dec(src);
                    let got: Vec<Json> = [(false, false), (true, false), (false, true), (true, true)]
                        .iter()
                        .map(|(f, n)| reading_out(read_code(&src, *f, *n)))
                        .collect();
                    tally.check("read_code", &row["src"], &row["r"], &Json::Array(got));
                } else {
                    let spec = &row["fn"];
                    let params: Vec<String> = spec[0].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
                    let body = dec(&spec[1]);
                    let kind = spec[2].as_str().unwrap();
                    let built = built_function_source(&params, &body, kind);
                    tally.check("built", spec, &row["b"], &hs(&built));
                    tally.check("read_built", spec, &row["r"], &json!([reading_out(read_code(&built, true, false))]));
                }
            }
            tally.finish();
        });
    }
}
