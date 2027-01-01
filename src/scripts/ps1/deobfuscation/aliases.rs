//! The one pass that rewrites a command name to the command it denotes, and then deletes the
//! alias definitions nothing needs any more: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.aliases` (`Ps1AliasInlining`).
//!
//! Command identity is answered by the command model; this pass reads it and does the rewrite.
//! The definitions go as one batch, or none of them does (see the reference for the five gates).

use std::collections::HashSet;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::{NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::aliasdef::AliasDefinition;
use crate::scripts::ps1::analysis::cache::{model_cache, Ps1ModelCache};
use crate::scripts::ps1::analysis::commands::CommandKind;
use crate::scripts::ps1::analysis::world::WorldRole;
use crate::scripts::ps1::ast::standalone_command_statement;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::helpers::set_command_name;
use super::removal::RemovalPlans;
use super::substitution::carried_redirections;

/// The class `Ps1AliasInlining`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1AliasInlining", || Box::new(AliasInlining::new()))
}

/// `Ps1AliasInlining`.
#[derive(Default)]
pub struct AliasInlining {
    state: TransformerState,
}

fn invocations(tree: &Ps1Tree, root: NodeId) -> Vec<NodeId> {
    tree.walk(root).into_iter().filter(|&n| matches!(tree.kind(n), Ps1::CommandInvocation { .. })).collect()
}

impl AliasInlining {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_rewrite_names`.
    fn rewrite_names(&mut self, tree: &mut Ps1Tree, root: NodeId) -> bool {
        let models = model_cache(&mut self.state, tree, root);
        let commands = models.with(|cache| cache.commands(tree));
        if tree.failed() {
            return false;
        }
        let mut rewritten = false;
        for invocation in invocations(tree, root) {
            if !matches!(tree.kind(invocation), Ps1::CommandInvocation { name: Some(_), .. }) {
                continue;
            }
            let denotation = commands.denotation(tree, invocation);
            let Some(target) = denotation.target else { continue };
            if !matches!(denotation.kind, CommandKind::Alias | CommandKind::Cmdlet) {
                continue;
            }
            rewritten = set_command_name(tree, invocation, &target) || rewritten;
            if tree.failed() {
                return rewritten;
            }
        }
        rewritten
    }

    /// `_remove_definitions`: deletes every alias definition, or none.
    fn remove_definitions(&mut self, tree: &mut Ps1Tree, root: NodeId) -> bool {
        let models = model_cache(&mut self.state, tree, root);
        let commands = models.with(|cache| cache.commands(tree));
        if tree.failed() {
            return false;
        }
        let definitions = commands.every_alias_definition();
        if definitions.is_empty() || !Self::nothing_watches_the_table(tree, root, &models, &definitions) {
            return false;
        }
        let Some(introspected) = commands.introspected_names(tree) else {
            return false;
        };
        let needed = Self::implicated_anywhere(tree, root, &models);
        for definition in &definitions {
            if needed.contains(&definition.node) || introspected.contains(&definition.name) {
                return false;
            }
            if !commands.binding_only_definition(tree, definition) {
                return false;
            }
        }
        let (handlers, error_state) = models.with(|cache| (cache.handlers(tree), cache.error_state(tree)));
        if tree.failed() {
            return false;
        }
        let mut plans = RemovalPlans::new(handlers, false, error_state, true);
        for definition in &definitions {
            let statement = standalone_command_statement(tree, definition.node);
            let Some(statement) = statement else {
                plans.abandon();
                return false;
            };
            if !carried_redirections(tree, &[statement]).is_empty() || !plans.propose(tree, statement, Vec::new(), false) {
                plans.abandon();
                return false;
            }
        }
        if plans.accepted(tree).len() != definitions.len() {
            plans.abandon();
            return false;
        }
        plans.commit(tree)
    }

    /// `_implicated_anywhere`.
    fn implicated_anywhere(tree: &mut Ps1Tree, root: NodeId, models: &Shared<Ps1ModelCache>) -> HashSet<NodeId> {
        let commands = models.with(|cache| cache.commands(tree));
        let mut needed = HashSet::new();
        for invocation in invocations(tree, root) {
            for definition in commands.implicated_definitions(tree, invocation) {
                needed.insert(definition.node);
            }
        }
        needed
    }

    /// `_nothing_watches_the_table`: gates 4 and 5.
    fn nothing_watches_the_table(
        tree: &mut Ps1Tree,
        root: NodeId,
        models: &Shared<Ps1ModelCache>,
        definitions: &[AliasDefinition],
    ) -> bool {
        let world = models.with(|cache| cache.closed_world(tree));
        if !world.closed_but_for_alias_bindings() {
            return false;
        }
        let calls = models.with(|cache| cache.call_graph(tree));
        if calls.exports_a_name() {
            return false;
        }
        let commands = models.with(|cache| cache.commands(tree));
        if commands.reads_command_success(tree) {
            return false;
        }
        let taken: HashSet<NodeId> = definitions.iter().map(|d| d.node).collect();
        for invocation in invocations(tree, root) {
            let role = commands.world_role(tree, invocation);
            if role == WorldRole::None {
                continue;
            }
            if role == WorldRole::Identity && taken.contains(&invocation) {
                continue;
            }
            return false;
        }
        true
    }
}

impl Transformer<Ps1> for AliasInlining {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !matches!(tree.kind(node), Ps1::Script { .. }) {
            return None;
        }
        if !tree.enter(1) {
            return None;
        }
        if self.rewrite_names(tree, node) {
            self.mark_changed(tree);
        } else if !tree.failed() && self.remove_definitions(tree, node) {
            self.mark_changed(tree);
        }
        tree.leave(1);
        None
    }
}
