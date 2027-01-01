//! A port of `refinery.lib.scripts.js.deobfuscation.parameters`: an unpacking of a function's
//! arguments, written as its parameter list.
//!
//! A pass that moves the unpacking of the arguments into the parameter list, or gives a function
//! the parameters it reads out of a rest array, asks [`parameter_list`] for the list. The list
//! binds what the unpacking binds and has the `length` the pass asks for.
//! [`JsRestPatternParameters`] writes `(a, b)` for `(...[a, b])` wherever nothing reads the
//! `length`.

use std::collections::{HashMap, HashSet};

use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::{
    aliases_arguments, is_direct_eval_call, observes_arguments_aliasing, pattern_binds_unread_names, pattern_identifiers, strict_at,
    BindingId, SemanticModel,
};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, fail_on, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::strict::declares_use_strict;

/// `ParameterList`: the elements of the unpacking that are parameters of their own (`head`), and
/// those after them (`tail`), which are the elements of one rest pattern where any are left. The
/// elements stay where they are in the tree until [`ParameterList::build`] is called.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterList {
    pub head: Vec<NodeId>,
    pub tail: Vec<Option<NodeId>>,
}

impl ParameterList {
    /// `build`: the parameters, made of the elements themselves (new nodes are added to the tree
    /// unattached).
    pub fn build(&self, tree: &mut JsTree) -> Vec<NodeId> {
        if self.tail.is_empty() {
            return self.head.clone();
        }
        let pattern = tree.add(Js::ArrayPattern { elements: self.tail.clone(), terminated: true });
        let rest = tree.add(Js::RestElement { argument: Some(pattern) });
        let mut out = self.head.clone();
        out.push(rest);
        out
    }

    /// `aliases_arguments`: a list that ends in a rest pattern never does.
    pub fn aliases_arguments(&self, tree: &JsTree, strict: bool) -> bool {
        if !self.tail.is_empty() {
            return false;
        }
        let head: Vec<Option<NodeId>> = self.head.iter().map(|&n| Some(n)).collect();
        aliases_arguments(tree, &head, strict)
    }
}

/// `_counted_length`: the number of elements before the first one with a default, the rest
/// element, or a hole.
pub fn counted_length(tree: &JsTree, elements: &[Option<NodeId>]) -> usize {
    let mut count = 0;
    for element in elements {
        match element {
            None => break,
            Some(e) if matches!(tree.kind(*e), Js::AssignmentPattern { .. } | Js::RestElement { .. }) => break,
            _ => count += 1,
        }
    }
    count
}

/// `parameter_list`: the parameter list of `function` that binds what an unpacking of its
/// arguments into an array pattern with `elements` binds, and gives it the `length` `length`
/// (`None`: any). `None` where no list does.
pub fn parameter_list(tree: &JsTree, elements: &[Option<NodeId>], function: NodeId, length: Option<i64>) -> Option<ParameterList> {
    let names: Vec<NodeId> = elements.iter().flat_map(|&e| pattern_identifiers(tree, e)).collect();
    let spelled: HashSet<&str> = names.iter().filter_map(|&n| tree.kind(n).identifier_name()).collect();
    if elements.iter().any(|&e| pattern_binds_unread_names(tree, e))
        || spelled.len() != names.len()
        || spelled.contains("arguments")
        || spelled.contains("eval")
    {
        return None;
    }
    let counted = counted_length(tree, elements) as i64;
    let plain = elements.iter().all(|e| matches!(e, Some(n) if matches!(tree.kind(*n), Js::Identifier { .. })));
    let keeps_rest = (length.is_none() || length == Some(counted))
        && aliases_arguments(tree, elements, strict_at(tree, function))
        && observes_arguments_aliasing(tree, function);
    let length = match length {
        Some(length) => length,
        None => {
            if keeps_rest {
                0
            } else {
                counted
            }
        }
    };
    if !(0 <= length && length <= counted) {
        return None;
    }
    if keeps_rest && length == counted {
        return None;
    }
    let mut named = length as usize;
    if length == counted && !elements.contains(&None) && !keeps_rest {
        named = elements.len();
    }
    let mut head = Vec::new();
    for element in &elements[..named] {
        head.push((*element)?);
    }
    let tail = elements[named..].to_vec();
    if !tail.is_empty() || !plain {
        if let Some(body) = tree.kind(function).function_body() {
            if matches!(tree.kind(body), Js::BlockStatement { .. }) && declares_use_strict(tree, Some(body)) {
                return None;
            }
        }
    }
    Some(ParameterList { head, tail })
}

/// `_parameter_expressions`: the defaults and computed keys `pattern` evaluates, each with the
/// index of the element holding it.
fn parameter_expressions(tree: &mut JsTree, pattern: NodeId) -> Vec<(usize, NodeId)> {
    fn within(tree: &mut JsTree, node: Option<NodeId>, out: &mut Vec<NodeId>) {
        let Some(node) = node else { return };
        if !tree.enter(1) {
            return;
        }
        match tree.kind(node).clone() {
            Js::ArrayPattern { elements, .. } => {
                for element in elements {
                    within(tree, element, out);
                }
            }
            Js::ObjectPattern { properties, .. } => {
                for prop in properties {
                    match tree.kind(prop).clone() {
                        Js::RestElement { argument } => within(tree, argument, out),
                        Js::Property { key, value, computed, .. } => {
                            if computed {
                                if let Some(key) = key {
                                    out.push(key);
                                }
                            }
                            within(tree, value, out);
                        }
                        _ => {}
                    }
                }
            }
            Js::AssignmentPattern { left, right } => {
                within(tree, left, out);
                if let Some(right) = right {
                    out.push(right);
                }
            }
            Js::RestElement { argument } => within(tree, argument, out),
            _ => {}
        }
        tree.leave(1);
    }
    let elements = match tree.kind(pattern) {
        Js::ArrayPattern { elements, .. } => elements.clone(),
        _ => Vec::new(),
    };
    let mut result = Vec::new();
    for (index, element) in elements.into_iter().enumerate() {
        let mut found = Vec::new();
        within(tree, element, &mut found);
        result.extend(found.into_iter().map(|e| (index, e)));
    }
    result
}

/// `unpacking_moves_into_parameters`: whether the `var` unpacking `pattern` at the start of the
/// body of `function` means what it means as the parameter list of `function`. Reads of a binding
/// in `exempt` are the caller's.
pub fn unpacking_moves_into_parameters(tree: &mut JsTree, model: &SemanticModel, pattern: NodeId, function: NodeId, exempt: &[BindingId]) -> bool {
    if tree.kind(function).function_is_generator() {
        return false;
    }
    let expressions = parameter_expressions(tree, pattern);
    if tree.failed() {
        return false;
    }
    let tree: &JsTree = tree;
    let mut order: HashMap<BindingId, usize> = HashMap::new();
    let mut spelled: HashSet<String> = HashSet::new();
    let elements = match tree.kind(pattern) {
        Js::ArrayPattern { elements, .. } => elements.clone(),
        _ => Vec::new(),
    };
    for (index, element) in elements.into_iter().enumerate() {
        for name in pattern_identifiers(tree, element) {
            let Some(binding) = model.binding_of(tree, name) else { return false };
            order.insert(binding, index);
            spelled.insert(tree.kind(name).identifier_name().unwrap_or_default().to_string());
            if !expressions.is_empty() && model.arena[binding].declarations.iter().any(|&site| site != name) {
                return false;
            }
        }
    }
    for node in walk_scope(tree, function, true) {
        if let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(node) {
            if let Js::Identifier { name, .. } = tree.kind(*id) {
                if spelled.contains(name) {
                    return false;
                }
            }
        }
    }
    for (index, expression) in expressions {
        for node in tree.walk(expression) {
            if is_direct_eval_call(tree, node) || matches!(tree.kind(node), Js::AwaitExpression { .. } | Js::YieldExpression { .. }) {
                return false;
            }
            if !matches!(tree.kind(node), Js::Identifier { .. }) || !model.is_reference(tree, node) {
                continue;
            }
            let Some(binding) = model.resolve(tree, node) else { continue };
            if exempt.contains(&binding) {
                continue;
            }
            if let Some(&at) = order.get(&binding) {
                if at >= index {
                    return false;
                }
                continue;
            }
            let b = &model.arena[binding];
            if b.declared_within(tree, &model.arena, function) && !b.declared_within(tree, &model.arena, expression) {
                return false;
            }
        }
    }
    true
}

/// `_Rewritten`: a function a look decided to give the parameter list `parameters`.
#[derive(Clone, Debug)]
pub struct Rewritten {
    pub function: NodeId,
    pub parameters: ParameterList,
}

/// `JsRestPatternParameters`: write `function f(...[a, b])` as `function f(a, b)` wherever nothing
/// can read its `length`.
#[derive(Default)]
pub struct JsRestPatternParameters {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Rewritten>,
}

impl Transformer<Js> for JsRestPatternParameters {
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

impl BatchedTransformer for JsRestPatternParameters {}

impl PlanBatch<Rewritten> for JsRestPatternParameters {
    fn plan_state(&mut self) -> &mut PlanState<Rewritten> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Rewritten) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`: give the function of `plan` its list, where the tree still holds it.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: Rewritten) {
        if tree.is_attached(plan.function) {
            let params = plan.parameters.build(tree);
            tree.set_child_list(plan.function, "params", params);
            self.mark_changed(tree);
        }
    }
}

/// `FUNCTION_NODES` as a `looks_at` predicate.
pub(crate) fn is_function_kind(kind: &Js) -> bool {
    kind.is_function()
}

impl UnitTransformer<Js> for JsRestPatternParameters {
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
        Some(is_function_kind)
    }

    fn pass_name(&self) -> &'static str {
        "JsRestPatternParameters"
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
        let shape = (|| {
            if !matches!(tree.kind(program), Js::Script { .. }) || !tree.kind(unit).is_function() {
                return None;
            }
            let params: Vec<NodeId> = tree.kind(unit).function_params().unwrap_or(&[]).to_vec();
            let &rest = params.last()?;
            let Js::RestElement { argument: Some(inner) } = *tree.kind(rest) else { return None };
            let Js::ArrayPattern { elements, .. } = tree.kind(inner).clone() else { return None };
            Some((params, elements))
        })();
        let Some((params, inner_elements)) = shape else {
            tree.leave(1);
            return;
        };
        let cache = model_cache(&mut self.state, tree, program);
        let model = cache.with(|c| c.model(tree));
        let decided = match fail_on(tree, model) {
            None => None,
            Some(shared) => {
                let model = shared.borrow();
                let tree: &JsTree = tree;
                if !model.reached_only_by_shown_calls(tree, unit, false) {
                    None
                } else {
                    let leading = params.len() - 1;
                    let mut elements: Vec<Option<NodeId>> = params[..leading].iter().map(|&p| Some(p)).collect();
                    elements.extend(inner_elements);
                    let decided = model.reading_the_code_below(tree, unit, || parameter_list(tree, &elements, unit, None));
                    decided.filter(|d| d.head.len() > leading)
                }
            }
        };
        if let Some(parameters) = decided {
            self.submit(Rewritten { function: unit, parameters });
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Rewritten> for JsRestPatternParameters {}

impl JsUnitTransformer for JsRestPatternParameters {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! The replay of `conformance/core/scripts_djs_fold.jsonl` (`temp/djs/gen/fold_vectors.py`):
    //! each transformer of the group `fold` run alone on a parsed snippet, as the reference runs it
    //! alone (a fresh instance, `visit` on the script), its output printed by the synthesizer.

    use crate::scripts::base::{NodeId, Transformer};
    use crate::scripts::js::model::{Js, JsTree};

    fn make(name: &str) -> Box<dyn Transformer<Js>> {
        use crate::scripts::js::deobfuscation::*;
        match name {
            "JsRestPatternParameters" => Box::new(parameters::JsRestPatternParameters::default()),
            "JsFunctionUnflattening" => Box::new(flatfunctions::JsFunctionUnflattening::default()),
            "JsIIFEAccessorPromoter" => Box::new(iifeaccessor::JsIIFEAccessorPromoter::default()),
            "JsFunctionEvaluator" => Box::new(evaluator::JsFunctionEvaluator::default()),
            "JsRestArrayUnpacking" => Box::new(restunpack::JsRestArrayUnpacking::default()),
            "JsParameterCopyCoalescing" => Box::new(paramcopy::JsParameterCopyCoalescing::default()),
            "JsUnpassedParameters" => Box::new(unpassed::JsUnpassedParameters::default()),
            "JsArrayUnshuffle" => Box::new(unshuffle::JsArrayUnshuffle::default()),
            "JsGlobalFinderInlining" => Box::new(globalfinder::JsGlobalFinderInlining::default()),
            _ => panic!("unknown pass {}", name),
        }
    }

    fn run(source: &str, pass: &str) -> (String, bool, Option<String>) {
        let (mut tree, root): (JsTree, NodeId) = match crate::scripts::js::parser::parse(source) {
            Ok(parsed) => parsed,
            Err(_) => return (String::new(), false, Some("parse".into())),
        };
        tree.set_frame_limit(10000, 40);
        let mut transformer = make(pass);
        transformer.visit(&mut tree, root);
        if let Some(failure) = tree.take_failure() {
            return (String::new(), false, Some(format!("{:?}", failure)));
        }
        let mut synth = crate::scripts::js::synth::JsSynthesizer::new(Default::default());
        let text = synth.convert(&mut tree, root);
        (text, transformer.changed(), None)
    }

    /// Replays the rows of `pass`; each runs on a thread with a large stack, as the unit does.
    pub(crate) fn replay_pass(pass: &'static str) {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core/scripts_djs_fold.jsonl");
        let text = std::fs::read_to_string(path).expect("the vectors of the group");
        let (mut passed, mut failed) = (0usize, 0usize);
        for line in text.lines() {
            let row: serde_json::Value = serde_json::from_str(line).expect("a JSON row");
            if row["pass"].as_str() != Some(pass) {
                continue;
            }
            let source = row["source"].as_str().unwrap().to_string();
            let worker = std::thread::Builder::new().stack_size(1 << 30);
            let probe = source.clone();
            let result = worker.spawn(move || run(&probe, pass)).unwrap().join();
            let (output, changed, error) = match result {
                Ok(result) => result,
                Err(_) => (String::new(), false, Some("panic".to_string())),
            };
            let expected_error = row["error"].as_str();
            let ok = match expected_error {
                Some(_) => error.is_some() && error.as_deref() != Some("panic"),
                None => error.is_none() && row["output"].as_str() == Some(output.as_str()) && row["changed"].as_bool() == Some(changed),
            };
            if ok {
                passed += 1;
            } else {
                failed += 1;
                if failed <= 10 {
                    eprintln!(
                        "{} differs on {:?}: expected {:?} (changed {:?}, error {:?}), got {:?} (changed {}, error {:?})",
                        pass, source, row["output"], row["changed"], row["error"], output, changed, error
                    );
                }
            }
        }
        eprintln!("{}: {} passed, {} failed", pass, passed, failed);
        assert_eq!(failed, 0);
        assert!(passed > 0);
    }

    #[test]
    fn rest_pattern_parameters_vectors() {
        replay_pass("JsRestPatternParameters");
    }

    #[test]
    fn function_unflattening_vectors() {
        replay_pass("JsFunctionUnflattening");
    }

    #[test]
    fn iife_accessor_promoter_vectors() {
        replay_pass("JsIIFEAccessorPromoter");
    }

    #[test]
    fn function_evaluator_vectors() {
        replay_pass("JsFunctionEvaluator");
    }

    #[test]
    fn rest_array_unpacking_vectors() {
        replay_pass("JsRestArrayUnpacking");
    }

    #[test]
    fn parameter_copy_coalescing_vectors() {
        replay_pass("JsParameterCopyCoalescing");
    }

    #[test]
    fn unpassed_parameters_vectors() {
        replay_pass("JsUnpassedParameters");
    }

    #[test]
    fn array_unshuffle_vectors() {
        replay_pass("JsArrayUnshuffle");
    }

    #[test]
    fn global_finder_inlining_vectors() {
        replay_pass("JsGlobalFinderInlining");
    }
}
