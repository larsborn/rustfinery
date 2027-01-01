//! A port of `refinery.lib.scripts.js.deobfuscation.bodies`: hold the one statement standing as
//! the whole body of a branch or loop in the block the printer writes for it.
//!
//! The synthesizer writes every such body as a block, so a body the tree holds as one bare
//! statement reads back from the printed file as a block around it. Wrapping each bare body where
//! it stands keeps the tree in the shape its own output reads back in. The body of a label stays
//! bare, and so does a body the parser could not read, whose unread text a block around it could
//! cut.

use crate::scripts::base::unitpass::{unit_visit, Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{generic_visit, NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{Js, JsTree};

/// `_WHOLE_BODY_SLOTS`: the fields of `node` that hold a whole body, in the order of the
/// reference's table.
fn whole_body_slots(kind: &Js) -> &'static [&'static str] {
    match kind {
        Js::IfStatement { .. } => &["consequent", "alternate"],
        Js::ForStatement { .. }
        | Js::ForInStatement { .. }
        | Js::ForOfStatement { .. }
        | Js::WhileStatement { .. }
        | Js::DoWhileStatement { .. }
        | Js::WithStatement { .. } => &["body"],
        _ => &[],
    }
}

/// `_holds_unparsed_text`: whether `node` is, or holds, text the parser could not read. Two frames
/// per level: the function and the generator expression `any` runs.
fn holds_unparsed_text(tree: &mut JsTree, node: NodeId) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let mut answer = tree.kind(node).unparsed();
    if !answer {
        let children = tree.children(node);
        if tree.enter(1) {
            for child in children {
                if holds_unparsed_text(tree, child) {
                    answer = true;
                    break;
                }
                if tree.failed() {
                    break;
                }
            }
            tree.leave(1);
        }
    }
    tree.leave(1);
    answer
}

/// `JsBareBodyBlocking`: wrap each statement standing as the whole body of a branch, a loop or a
/// `with` statement in the block the printer writes for it.
#[derive(Default)]
pub struct JsBareBodyBlocking {
    state: TransformerState,
    units: UnitState<Js>,
}

impl JsBareBodyBlocking {
    pub fn new() -> Self {
        Self::default()
    }

    /// The overriding `generic_visit`.
    fn generic_visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        generic_visit(self, tree, node);
        for &slot in whole_body_slots(tree.kind(node)) {
            if tree.failed() {
                break;
            }
            let Some(body) = tree.child(node, slot) else { continue };
            if matches!(tree.kind(body), Js::BlockStatement { .. }) || holds_unparsed_text(tree, body) {
                continue;
            }
            if tree.failed() {
                break;
            }
            let offset = tree.offset(body);
            let block = tree.add_at(Js::BlockStatement { body: Vec::new(), terminated: true }, offset);
            tree.set_child_list(block, "body", vec![body]);
            tree.set_child(node, slot, Some(block));
            self.mark_changed(tree);
        }
        tree.leave(1);
        None
    }
}

impl Transformer<Js> for JsBareBodyBlocking {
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

impl UnitTransformer<Js> for JsBareBodyBlocking {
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
        "JsBareBodyBlocking"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        match tree.kind(node) {
            Js::Script { .. } => visit_script(self, tree, node),
            _ => self.generic_visit(tree, node),
        }
    }
}

impl JsUnitTransformer for JsBareBodyBlocking {}


#[cfg(test)]
mod tests {
    #[test]
    fn replays_the_reference() {
        crate::scripts::js::deobfuscation::sequences::replay::replay("bodies");
    }
}
