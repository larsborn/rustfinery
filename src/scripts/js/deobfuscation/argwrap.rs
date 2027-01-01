//! A port of `refinery.lib.scripts.js.deobfuscation.argwrap`.
//!
//! The obfuscator converts statement sequences into calls to a self-disabling no-op function whose
//! arguments carry all side effects. This transformer detects the pattern structurally, expands the
//! calls that reach such a function back into individual statements, and removes the declaration
//! where the expansion left nothing that reads it. Which calls reach it is a question about the
//! binding the wrapper declares (`helpers::self_disabling_wrapper_calls`).

use indexmap::IndexMap;

use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::completion::reaches_script_completion;
use crate::scripts::js::analysis::model::SemanticModel;
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, declares_a_self_disabling_wrapper, fail_on,
    has_the_code_of_a_self_disabling_wrapper, outermost_first, self_disabling_wrapper_calls, BatchedTransformer, BatchedUnitTransformer,
    PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::frames;
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::options::{preserves_script_return, DeobfuscationOptions};

/// The options the caller of the pipeline supplied, where they are `DeobfuscationOptions`.
pub(crate) fn options_of(state: &TransformerState) -> Option<&DeobfuscationOptions> {
    state.options.as_ref().and_then(|options| options.downcast_ref::<DeobfuscationOptions>())
}

/// `_Wrapper`: a self-disabling wrapper declaration of `program` and every call that reaches it.
#[derive(Clone, Debug)]
pub struct Wrapper {
    pub program: NodeId,
    pub declaration: NodeId,
    pub calls: Vec<NodeId>,
}

/// `_admitted_wrapper`: the self-disabling wrapper `node` declares, with the calls that reach it,
/// where the pass may expand them, and `None` otherwise.
fn admitted_wrapper(tree: &JsTree, model: &SemanticModel, program: NodeId, node: NodeId) -> Option<Wrapper> {
    if !declares_a_self_disabling_wrapper(tree, node) {
        return None;
    }
    let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(node) else { return None };
    let binding = model.binding_of(tree, *id)?;
    let calls = self_disabling_wrapper_calls(tree, model, binding)?;
    if calls.is_empty() {
        return None;
    }
    Some(Wrapper { program, declaration: node, calls })
}

/// `JsAssignmentsAsFunctionArgs`: detect self-disabling wrapper functions and expand the call
/// sites that reach one: a call in statement position becomes the individual argument statements,
/// and a call embedded in a larger expression becomes the equivalent comma sequence in place.
#[derive(Default)]
pub struct JsAssignmentsAsFunctionArgs {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Wrapper>,
}

impl JsAssignmentsAsFunctionArgs {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_sequence_lowering`: `(a, b, void 0)`, or a bare `void 0` when there are no arguments.
    fn sequence_lowering(tree: &mut JsTree, arguments: Vec<NodeId>) -> NodeId {
        let zero = tree.add(Js::NumericLiteral { value: 0.0, raw: "0".to_string() });
        let void_0 = tree.add(Js::UnaryExpression { operator: "void".to_string(), operand: Some(zero), prefix: true });
        if arguments.is_empty() {
            return void_0;
        }
        let mut expressions = arguments;
        expressions.push(void_0);
        tree.add(Js::SequenceExpression { expressions })
    }

    /// `_expand`: expand one call to the statements or the sequence it is worth, and report
    /// whether it was.
    fn expand(&mut self, tree: &mut JsTree, call: NodeId, root: NodeId) -> bool {
        let arguments: Vec<NodeId> = match tree.kind(call) {
            Js::CallExpression { arguments, .. } => arguments.clone(),
            _ => return false,
        };
        if arguments.iter().any(|&a| matches!(tree.kind(a), Js::SpreadElement { .. })) {
            return false;
        }
        if let Some(parent) = tree.parent(call) {
            if matches!(tree.kind(parent), Js::ExpressionStatement { .. }) {
                if let Some((block, attribute)) = tree.owning_list(parent) {
                    let keeps = preserves_script_return(options_of(&self.state)) && reaches_script_completion(tree, parent, root);
                    if !keeps {
                        let body: Vec<NodeId> = tree.list(block, attribute).unwrap_or_default().into_iter().flatten().collect();
                        let index = body.iter().position(|&item| item == parent).expect("the owning list holds the statement");
                        let mut items: Vec<NodeId> = body[..index].to_vec();
                        for argument in arguments {
                            items.push(tree.add(Js::ExpressionStatement { expression: Some(argument), directive: false }));
                        }
                        items.extend_from_slice(&body[index + 1..]);
                        tree.set_child_list(block, attribute, items);
                        return true;
                    }
                }
            }
        }
        let lowered = Self::sequence_lowering(tree, arguments);
        tree.replace_in_parent(call, lowered)
    }
}

impl Transformer<Js> for JsAssignmentsAsFunctionArgs {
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

impl BatchedTransformer for JsAssignmentsAsFunctionArgs {}

impl PlanBatch<Wrapper> for JsAssignmentsAsFunctionArgs {
    fn plan_state(&mut self) -> &mut PlanState<Wrapper> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Wrapper) {
        batched_submit(self, plan);
    }

    /// `_apply_plans`: expand the calls of every wrapper the batch holds, the outermost call
    /// first whichever wrapper it reaches, remove each declaration whose calls were all expanded,
    /// and hold none.
    fn apply_plans(&mut self, tree: &mut JsTree) {
        let plans = std::mem::take(&mut self.plans.plans);
        let mut wrapper_of: IndexMap<NodeId, usize> = IndexMap::new();
        for (index, wrapper) in plans.iter().enumerate() {
            for &call in &wrapper.calls {
                wrapper_of.insert(call, index);
            }
        }
        let mut expanded: IndexMap<NodeId, Vec<bool>> = plans.iter().map(|w| (w.declaration, Vec::new())).collect();
        let calls: Vec<NodeId> = wrapper_of.keys().copied().collect();
        for call in outermost_first(tree, calls) {
            let wrapper = &plans[wrapper_of[&call]];
            let done = self.expand(tree, call, wrapper.program);
            expanded.get_mut(&wrapper.declaration).unwrap().push(done);
        }
        for wrapper in &plans {
            let done = &expanded[&wrapper.declaration];
            if !done.iter().any(|&d| d) {
                continue;
            }
            self.mark_changed(tree);
            if done.iter().all(|&d| d) {
                tree.remove_from_parent(wrapper.declaration);
            }
        }
    }

    fn apply_plan(&mut self, _tree: &mut JsTree, _plan: Wrapper) {
        unreachable!("JsAssignmentsAsFunctionArgs applies its plans together")
    }
}

impl UnitTransformer<Js> for JsAssignmentsAsFunctionArgs {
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
        "JsAssignmentsAsFunctionArgs"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        batched_look_at_each(self, tree, program, due);
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if !matches!(tree.kind(program), Js::Script { .. }) || !matches!(tree.kind(unit), Js::FunctionDeclaration { .. }) {
            tree.leave(1);
            return;
        }
        let cache = model_cache(&mut self.state, tree, program);
        if let Some(shared) = { let answer = cache.with(|c| c.model(tree)); fail_on(tree, answer) } {
            let wrapper = {
                let model = shared.borrow();
                let tree_ref: &JsTree = tree;
                if model.reading_the_code_below(tree_ref, unit, || has_the_code_of_a_self_disabling_wrapper(tree_ref, unit)) {
                    model.reading_the_whole_program(|| admitted_wrapper(tree_ref, &model, program, unit))
                } else {
                    None
                }
            };
            if let Some(wrapper) = wrapper {
                self.submit(wrapper);
            }
        }
        frames::settle(tree);
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Wrapper> for JsAssignmentsAsFunctionArgs {}

impl JsUnitTransformer for JsAssignmentsAsFunctionArgs {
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
    fn replays_the_reference() {
        crate::scripts::js::deobfuscation::sequences::replay::replay("argwrap");
    }
}
