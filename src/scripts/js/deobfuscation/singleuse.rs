//! A port of `refinery.lib.scripts.js.deobfuscation.singleuse`: unwrap a function the whole
//! script exists to call once.
//!
//! A one-shot wrapper is a function declaration at the script's top level whose only reference
//! is a bare statement, at that same top level, invoking it. The body is the payload; the
//! declaration and the invocation are the machinery. This pass moves the body to the invocation
//! and deletes both in one edit.

use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Shared, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::completion::reaches_script_completion;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::{is_direct_eval_call, own_arguments_binding, references_new_target, BindingId, ScopeId, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::argwrap::options_of;
use crate::scripts::js::deobfuscation::deadcode::{call_established, read_established};
use crate::scripts::js::deobfuscation::helpers::{
    body_returns_undefined, cached, host_landing_names, inlined_declarations_safe, nothing_still_names, preserve_script_end_value,
    references_receiver_this, rename_bindings, sanitize_inlined_body,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::options::preserves_script_return;
use crate::scripts::js::strict::declares_use_strict;

/// The parts of a function declaration the pass reads: `id`, `params`, `body`, `generator`,
/// `is_async`.
fn declaration_parts(tree: &JsTree, node: NodeId) -> Option<(Option<NodeId>, Vec<NodeId>, Option<NodeId>, bool, bool)> {
    match tree.kind(node) {
        Js::FunctionDeclaration { id, params, body, generator, is_async, .. } => Some((*id, params.clone(), *body, *generator, *is_async)),
        _ => None,
    }
}

/// `JsSingleUseFunctionInliner`: move the body of a top-level function the script invokes
/// exactly once to that invocation.
#[derive(Default)]
pub struct JsSingleUseFunctionInliner {
    state: TransformerState,
    units: UnitState<Js>,
}

impl JsSingleUseFunctionInliner {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_unwrap`: whether `declaration` is a one-shot wrapper this pass unwrapped, performing the
    /// edit and reporting it. The model is borrowed only between the asks of the cache, which may
    /// bring it up to date.
    fn unwrap(&mut self, tree: &mut JsTree, declaration: NodeId, root: NodeId, cache: &Shared<ModelCache>, shared: &SharedModel) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let answer = self.unwrap_inner(tree, declaration, root, cache, shared);
        tree.leave(1);
        answer
    }

    fn unwrap_inner(&mut self, tree: &mut JsTree, declaration: NodeId, root: NodeId, cache: &Shared<ModelCache>, shared: &SharedModel) -> bool {
        let Some((id, params, body, generator, is_async)) = declaration_parts(tree, declaration) else { return false };
        let (Some(id), Some(body)) = (id, body) else { return false };
        if !params.is_empty() || generator || is_async {
            return false;
        }
        let (binding, call, statement) = {
            let model = shared.borrow();
            let Some(binding) = model.binding_of(tree, id) else { return false };
            {
                let b = &model.arena[binding];
                if b.exported || b.declarations != [id] || b.scope != model.root_scope {
                    return false;
                }
            }
            let Some((call, statement)) = Self::single_top_level_invocation(tree, &model, binding, root) else { return false };
            if !nothing_still_names(tree, &model, &[declaration, statement]) {
                return false;
            }
            if model.called_from_outside(tree, binding) {
                return false;
            }
            if !model.reflection_surface_sites(tree, binding).is_empty() {
                return false;
            }
            (binding, call, statement)
        };
        let Some(tampering) = cached(tree, cache, |c, tree| c.tampering(tree)) else { return false };
        if !tampering.at_most_once(tree, call) {
            return false;
        }
        let Some(trust) = cached(tree, cache, |c, tree| c.trust_at(tree, call)) else { return false };
        if trust.function(tree, Some(binding)) != Some(declaration) {
            return false;
        }
        let arguments = match tree.kind(call) {
            Js::CallExpression { arguments, .. } => arguments.clone(),
            _ => Vec::new(),
        };
        for argument in arguments {
            let Some(effects) = cached(tree, cache, |c, tree| c.effects(tree)) else { return false };
            let mut established_call = |tree: &mut JsTree, call: NodeId| call_established(tree, cache, call);
            let mut established_read = |tree: &mut JsTree, node: NodeId| read_established(tree, cache, node);
            if !effects.is_side_effect_free(tree, argument, None, None, Some(&mut established_call), true, true, Some(&mut established_read), true) {
                return false;
            }
            if tree.failed() {
                return false;
            }
        }
        if declares_use_strict(tree, Some(body)) {
            return false;
        }
        if references_receiver_this(tree, body) || references_new_target(tree, body) {
            return false;
        }
        let model = shared.borrow();
        let model: &SemanticModel = &model;
        if let Some(arguments_binding) = own_arguments_binding(tree, model, declaration) {
            let a = &model.arena[arguments_binding];
            if !a.reads.is_empty() || !a.writes.is_empty() || !a.dynamic_refs.is_empty() || !a.indefinite_writes.is_empty() {
                return false;
            }
        }
        if walk_scope(tree, declaration, true)
            .into_iter()
            .any(|node| matches!(tree.kind(node), Js::CallExpression { .. }) && is_direct_eval_call(tree, node))
        {
            return false;
        }
        let Some(wrapper_scope) = model.function_scope(tree, declaration) else { return false };
        let bindings: Vec<BindingId> = model.arena[wrapper_scope].bindings.values().copied().collect();
        let root_scope = model.root_scope;
        let mut landing = |b: BindingId| -> Option<ScopeId> {
            let binding = &model.arena[b];
            (binding.is_hoisted() || binding.is_lexical()).then_some(root_scope)
        };
        let Some(renamed) = host_landing_names(tree, &bindings, &mut landing, model, &[root], model) else { return false };
        if !inlined_declarations_safe(tree, model, wrapper_scope, model, root_scope, &[], &renamed) {
            return false;
        }
        let original: Vec<NodeId> = match tree.kind(body) {
            Js::BlockStatement { body, .. } => body.clone(),
            _ => Vec::new(),
        };
        let Some(mut statements) = sanitize_inlined_body(tree, original.clone()) else { return false };
        if preserves_script_return(options_of(&self.state)) {
            let returns_undefined = body_returns_undefined(tree, &original);
            let reaches_completion = reaches_script_completion(tree, statement, root);
            statements = preserve_script_end_value(tree, statements, returns_undefined, reaches_completion);
        }
        rename_bindings(tree, model, &renamed);
        Self::replace_invocation_with_body(tree, root, declaration, statement, statements);
        self.mark_changed(tree);
        true
    }

    /// `_single_top_level_invocation`: the one call that invokes the function of `binding`, and
    /// the bare expression statement of the script's own body it stands in, or `None`.
    fn single_top_level_invocation(tree: &JsTree, model: &SemanticModel, binding: BindingId, root: NodeId) -> Option<(NodeId, NodeId)> {
        let b = &model.arena[binding];
        if b.reads.len() != 1 || !b.writes.is_empty() {
            return None;
        }
        let read = b.reads[0];
        if !matches!(tree.kind(read), Js::Identifier { .. }) {
            return None;
        }
        let call = tree.parent(read)?;
        match tree.kind(call) {
            Js::CallExpression { callee, .. } if *callee == Some(read) => {}
            _ => return None,
        }
        let statement = tree.parent(call)?;
        match tree.kind(statement) {
            Js::ExpressionStatement { expression, .. } if *expression == Some(call) && tree.parent(statement) == Some(root) => {}
            _ => return None,
        }
        Some((call, statement))
    }

    /// `_replace_invocation_with_body`: splice `statements` where the wrapper's invocation
    /// `statement` stands and drop the declaration, in one body assignment.
    fn replace_invocation_with_body(tree: &mut JsTree, root: NodeId, declaration: NodeId, statement: NodeId, statements: Vec<NodeId>) {
        let body: Vec<NodeId> = match tree.kind(root) {
            Js::Script { body, .. } => body.clone(),
            _ => return,
        };
        let invoked_at = body.iter().position(|&s| s == statement).expect("the invocation stands in the script");
        let declared_at = body.iter().position(|&s| s == declaration).expect("the declaration stands in the script");
        let kept: Vec<NodeId> = body.iter().copied().filter(|&other| other != declaration && other != statement).collect();
        let body_lands_at = invoked_at - usize::from(declared_at < invoked_at);
        let count = statements.len();
        let mut new_body: Vec<NodeId> = kept[..body_lands_at].to_vec();
        new_body.extend(statements);
        new_body.extend_from_slice(&kept[body_lands_at..]);
        tree.set_body(root, new_body);
        let trailing: Vec<String> = match tree.kind(declaration) {
            Js::FunctionDeclaration { body: Some(body), .. } => tree.node(*body).trailing_comments.clone(),
            _ => Vec::new(),
        };
        if trailing.is_empty() {
            return;
        }
        let follower = body_lands_at + count;
        let now: Vec<NodeId> = match tree.kind(root) {
            Js::Script { body, .. } => body.clone(),
            _ => Vec::new(),
        };
        // `set_value(node, 'leading_comments' / 'trailing_comments', ...)`: journaled beside the
        // edit journal and marked as edited (`pipeline::set_comments`).
        let target = if follower < now.len() { now[follower] } else { root };
        let node = tree.node(target);
        let (mut leading, mut kept_trailing) = (node.leading_comments.clone(), node.trailing_comments.clone());
        let mut comments = trailing;
        if follower < now.len() {
            comments.append(&mut leading);
            leading = comments;
        } else {
            comments.append(&mut kept_trailing);
            kept_trailing = comments;
        }
        crate::scripts::js::deobfuscation::pipeline::set_comments(tree, target, leading, kept_trailing);
    }
}

impl Transformer<Js> for JsSingleUseFunctionInliner {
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

impl UnitTransformer<Js> for JsSingleUseFunctionInliner {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn looks_at(&self) -> Option<fn(&Js) -> bool> {
        fn function_declaration(kind: &Js) -> bool {
            matches!(kind, Js::FunctionDeclaration { .. })
        }
        Some(function_declaration)
    }

    fn pass_name(&self) -> &'static str {
        "JsSingleUseFunctionInliner"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.look_inner(tree, program, unit);
        tree.leave(1);
    }
}

impl JsSingleUseFunctionInliner {
    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) || tree.parent(unit) != Some(program) {
            return;
        }
        let Some((id, params, body, generator, is_async)) = declaration_parts(tree, unit) else { return };
        let Some(id) = id else { return };
        if body.is_none() || !params.is_empty() || generator || is_async {
            return;
        }
        let cache = model_cache(&mut self.state, tree, program);
        let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { return };
        {
            let model = shared.borrow();
            let Some(binding) = model.binding_of(tree, id) else { return };
            if model.reads_of(binding).len() != 1 || !model.writes_of(binding).is_empty() {
                return;
            }
            // `reading_the_whole_program(partial(self._unwrap, ...))`: the read path notes the
            // whole program and runs the block, which borrows the model where it reads it.
            model.noting_the_whole_program();
        }
        self.unwrap(tree, unit, program, &cache, &shared);
    }
}

impl JsUnitTransformer for JsSingleUseFunctionInliner {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn singleuse_vectors() {
        crate::scripts::js::deobfuscation::unused::tests::replay("singleuse");
    }
}
