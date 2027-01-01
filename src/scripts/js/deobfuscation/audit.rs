//! Attribute a change of strict mode to the pass that made it: a port of
//! `refinery.lib.scripts.js.deobfuscation.audit`.
//!
//! [`StrictModeAudit`] reads the mode of every body around every transformer invocation and
//! reports the bodies that survived the pass and came out running in the other mode. A body is
//! followed by identity (its `NodeId`).

use std::any::Any;
use std::fmt;

use indexmap::IndexMap;

use crate::scripts::base::{NodeId, PipelineObserver, TransformerSpec};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::strict::{is_prologue_host, strict_mode_at};

/// `ModeMovement`: one transformer invocation after which some body that was already there runs
/// in the other mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeMovement {
    pub group: String,
    pub transformer: String,
    pub became_strict: Vec<NodeId>,
    pub became_sloppy: Vec<NodeId>,
}

impl fmt::Display for ModeMovement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}: {} bodies became strict, {} became sloppy",
            self.group,
            self.transformer,
            self.became_strict.len(),
            self.became_sloppy.len()
        )
    }
}

/// `mode_of_every_body`: the mode every body in the tree at `root` runs in, by the node that holds
/// it, in the order of a walk.
pub fn mode_of_every_body(tree: &JsTree, root: NodeId) -> IndexMap<NodeId, bool> {
    tree.walk(root).into_iter().filter(|node| is_prologue_host(tree, Some(*node))).map(|node| (node, strict_mode_at(tree, node))).collect()
}

/// `StrictModeAudit`: records every transformer invocation after which a body that was already in
/// the tree runs in a different mode than it did before.
#[derive(Default)]
pub struct StrictModeAudit {
    pub movements: Vec<ModeMovement>,
    before: IndexMap<NodeId, bool>,
}

impl StrictModeAudit {
    pub fn new() -> StrictModeAudit {
        StrictModeAudit::default()
    }

    /// `report`: the recorded movements, one per line, in the order they happened.
    pub fn report(&self) -> String {
        self.movements.iter().map(|m| m.to_string()).collect::<Vec<_>>().join("\n")
    }
}

impl PipelineObserver<Js> for StrictModeAudit {
    fn before(&mut self, _group: &str, _transformer: &TransformerSpec<Js>, tree: &mut JsTree, ast: NodeId) {
        self.before = mode_of_every_body(tree, ast);
    }

    fn after(&mut self, group: &str, transformer: &TransformerSpec<Js>, tree: &mut JsTree, ast: NodeId, _changed: bool) {
        let before = std::mem::take(&mut self.before);
        let mut became_strict = Vec::new();
        let mut became_sloppy = Vec::new();
        for (node, strict) in mode_of_every_body(tree, ast) {
            match before.get(&node) {
                Some(was) if *was != strict => {
                    if strict {
                        became_strict.push(node);
                    } else {
                        became_sloppy.push(node);
                    }
                }
                _ => {}
            }
        }
        if !became_strict.is_empty() || !became_sloppy.is_empty() {
            self.movements.push(ModeMovement { group: group.to_string(), transformer: transformer.name.to_string(), became_strict, became_sloppy });
        }
    }

    fn failed(&mut self, _group: &str, _transformer: &TransformerSpec<Js>) {
        self.before.clear();
    }

    fn fork(&mut self) -> Box<dyn PipelineObserver<Js>> {
        Box::new(StrictModeAudit::new())
    }

    /// `merge`: a `StrictModeAudit` merges only a fork of its own type (`TypeError` in the
    /// reference, a panic here: the trait has no error channel).
    fn merge(&mut self, mut fork: Box<dyn PipelineObserver<Js>>) {
        match fork.as_any_mut().and_then(|any| any.downcast_mut::<StrictModeAudit>()) {
            Some(fork) => self.movements.append(&mut fork.movements),
            None => panic!("a StrictModeAudit merges only a fork of its own type"),
        }
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}
