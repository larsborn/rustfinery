//! Transformers: in-place tree rewriters (`Visitor`, `Transformer` of `refinery.lib.scripts`).
//!
//! The reference dispatches on the class name of a node (`visit_VbaBinaryExpression`) and falls
//! back to `generic_visit`. Here a transformer implements [`Transformer::visit`] with a `match`
//! on the node enum of its language and calls [`generic_visit`] for the kinds it has no handler
//! for, and inside a handler where the reference calls `self.generic_visit(node)`.
//!
//! The reference is bounded by the recursion limit of the interpreter, and what it does when the
//! limit is reached is observable (the unit returns its input unchanged). So the frames of the
//! reference are counted: `visit` enters one frame for `Visitor.visit`, a handler one for
//! itself, and [`generic_visit`] one for itself. See [`Tree::enter`].

use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;

use super::tree::{Kind, NodeId, SlotKind, SlotMut, Tree};

/// `AnalysisCache`: what the transformer base needs from a per-run analysis cache.
pub trait AnalysisCache {
    /// Drops the memoized analyses; called when the tree changes.
    fn invalidate(&mut self);

    fn as_any(&mut self) -> &mut dyn Any;
}

pub type SharedCache = Rc<RefCell<dyn AnalysisCache>>;

/// The state every transformer has (`Transformer.__init__`).
#[derive(Default)]
pub struct TransformerState {
    changed: bool,
    /// The analysis cache the pipeline attached, shared by every transformer of the run.
    pub models: Option<SharedCache>,
    /// The options the caller of the pipeline supplied.
    pub options: Option<Rc<dyn Any>>,
    /// Set by a pass that reached a bound on its work (`DeobfuscationLimit`); the pipeline
    /// reads it when the pass returns.
    pub limit: Option<String>,
}

impl TransformerState {
    pub fn new() -> TransformerState {
        TransformerState::default()
    }

    pub fn changed(&self) -> bool {
        self.changed
    }
}

pub trait Transformer<K: Kind> {
    fn state(&self) -> &TransformerState;

    fn state_mut(&mut self) -> &mut TransformerState;

    /// Visits a node; returns the node to put in its place, or `None` to keep it.
    fn visit(&mut self, tree: &mut Tree<K>, node: NodeId) -> Option<NodeId>;

    fn changed(&self) -> bool {
        self.state().changed
    }

    /// `Transformer.changed = True`: announces that the tree changed. Advances the mutation
    /// epoch and invalidates the attached cache.
    fn mark_changed(&mut self, tree: &mut Tree<K>) {
        self.state_mut().changed = true;
        tree.bump_mutation_epoch();
        if let Some(models) = self.state().models.clone() {
            models.borrow_mut().invalidate();
        }
    }
}

/// `Transformer.generic_visit`: visits every child and installs the replacements the visits
/// return, through `set_child` and `set_child_list`.
pub fn generic_visit<K: Kind, T: Transformer<K> + ?Sized>(transformer: &mut T, tree: &mut Tree<K>, node: NodeId) -> Option<NodeId> {
    if !tree.enter(1) {
        return None;
    }
    // `_classify_fields` is a frame below this one.
    if !tree.probe(1) {
        tree.leave(1);
        return None;
    }
    for (field, kind) in tree.child_fields(node) {
        match kind {
            SlotKind::Node => {
                if let Some(value) = tree.child(node, field) {
                    if let Some(replacement) = transformer.visit(tree, value) {
                        tree.set_child(node, field, Some(replacement));
                        transformer.mark_changed(tree);
                    }
                }
            }
            SlotKind::List | SlotKind::Sparse => {
                // The list is read anew at every step: a visit may edit it, and the reference
                // iterates the list object the node holds.
                let mut new_list: Option<Vec<Option<NodeId>>> = None;
                let mut index = 0;
                while index < tree.list_len(node, field) {
                    let item = tree.list_item(node, field, index);
                    if let Some(child) = item {
                        if let Some(replacement) = transformer.visit(tree, child) {
                            let list = new_list.get_or_insert_with(|| {
                                let mut head = tree.list(node, field).unwrap_or_default();
                                head.truncate(index);
                                head
                            });
                            list.push(Some(replacement));
                            index += 1;
                            continue;
                        }
                    }
                    if let Some(list) = &mut new_list {
                        list.push(item);
                    }
                    index += 1;
                }
                if let Some(list) = new_list {
                    tree.set_sparse_list(node, field, list);
                    transformer.mark_changed(tree);
                }
            }
            SlotKind::Tuples => {
                let mut replacements: Vec<(usize, usize, NodeId)> = Vec::new();
                let mut position = 0;
                while position < tree.list_len(node, field) {
                    let mut slots = Vec::new();
                    tree.kind(node).fields(&mut |name, slot| {
                        if name == field {
                            if let super::tree::Slot::Tuples(tuples) = slot {
                                tuples.slots(position, &mut slots);
                            }
                        }
                    });
                    for (index, child) in slots.into_iter().enumerate() {
                        if let Some(child) = child {
                            if let Some(replacement) = transformer.visit(tree, child) {
                                replacements.push((position, index, replacement));
                            }
                        }
                    }
                    position += 1;
                }
                if !replacements.is_empty() {
                    tree.edit(node, |kind| {
                        kind.fields_mut(&mut |name, slot| {
                            if name != field {
                                return;
                            }
                            if let SlotMut::Tuples(tuples) = slot {
                                for (position, index, replacement) in &replacements {
                                    if *position >= tuples.count() {
                                        continue;
                                    }
                                    let mut current = 0;
                                    tuples.slots_mut(*position, &mut |target| {
                                        if current == *index {
                                            *target = Some(*replacement);
                                        }
                                        current += 1;
                                    });
                                }
                            }
                        })
                    });
                    transformer.mark_changed(tree);
                }
            }
        }
    }
    tree.leave(1);
    None
}

/// Runs `body` inside `frames` interpreter frames of the reference; `None` where the reference
/// would raise `RecursionError`, or where the work has failed already.
pub fn framed<K: Kind, R>(tree: &mut Tree<K>, frames: usize, body: impl FnOnce(&mut Tree<K>) -> R) -> Option<R> {
    if !tree.enter(frames) {
        return None;
    }
    let result = body(tree);
    tree.leave(frames);
    Some(result)
}
