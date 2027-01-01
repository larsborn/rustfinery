//! A port of `refinery.lib.scripts.js.analysis.effects`: per-function effect summaries over the
//! semantic model (`EffectModel`), the model-free side-effect check (`side_effect_free`) and the
//! trust questions asked at one point of the program (`AnchoredTrust`).
//!
//! Port notes:
//! - `EffectModel` derives from `EffectJudgments` in the reference; here it holds one and
//!   dereferences to it, so every judgment is called on the effect model as in the reference.
//! - Python callables handed in are `&mut dyn FnMut(&mut JsTree, ..)`; an `AnchoredTrust` keeps its
//!   two callables as `Rc<dyn Fn(&mut JsTree) -> bool>` and is cheap to clone.
//! - A Python `type` argument is its name (`"JsFunctionExpression"`, `"str"`, ...), as in
//!   `judgments` (`ValueType`).
//! - `_SideEffectScan.free` is recursive and counts one frame per call.

use std::cell::{Cell, Ref, RefCell};
use std::collections::HashSet;
use std::ops::Deref;
use std::rc::Rc;

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::cache::SharedModel;
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::environment::typeof_of_global;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::intrinsics::{build_intrinsic_writes, IntrinsicWrites};
use crate::scripts::js::analysis::judgments::{answer_in, is_poison_pill_property, literal_receiver_type, EffectJudgments, ResolvedCallee, RunRecords};
use crate::scripts::js::analysis::model::binding::{noted, noted_node};
use crate::scripts::js::analysis::model::{forwarded_operands, BindingId, JsModel};
use crate::scripts::js::analysis::reads::{self, Notes, ReadKind};
use crate::scripts::js::analysis::summaries::{build_summaries, effect_state, global_installs, intrinsics_pristine, BindingSet, EffectState, EffectSummary};
use crate::scripts::js::keys::{key_is, names, no_is_stricter, KeyAssumptions};
use crate::scripts::js::model::{is_logical_assignment_operator, strip_parens, Js, JsTree};
use crate::scripts::js::values::{is_coercing_binary_operator, is_coercing_unary_operator};

/// A predicate over a call or a construction (`_CallPredicate`).
pub type CallPredicate<'a> = &'a mut dyn FnMut(&mut JsTree, NodeId) -> bool;

/// A predicate over a node (`Callable[[Node], bool]`).
pub type NodePredicate<'a> = &'a mut dyn FnMut(&mut JsTree, NodeId) -> bool;

/// `_is_safe_property_base`.
fn is_safe_property_base(tree: &JsTree, node: NodeId, defunct: Option<&HashSet<String>>) -> bool {
    match (tree.kind(node), defunct) {
        (Js::Identifier { name, .. }, Some(defunct)) => !defunct.is_empty() && defunct.contains(name),
        _ => false,
    }
}

/// `_OBJECT_TESTING_BINARY_OPERATORS`.
const OBJECT_TESTING_BINARY_OPERATORS: &[&str] = &["in", "instanceof"];

/// `_comparison_with_null`.
pub fn comparison_with_null(tree: &JsTree, node: NodeId) -> bool {
    let Js::BinaryExpression { operator, left, right } = tree.kind(node) else { return false };
    if operator != "==" && operator != "!=" {
        return false;
    }
    let is_null = |n: &Option<NodeId>| n.is_some_and(|n| matches!(tree.kind(n), Js::NullLiteral {}));
    is_null(left) || is_null(right)
}

/// `_value_leaves`: every node that may give `node` its value.
pub fn value_leaves(tree: &JsTree, node: Option<NodeId>) -> Vec<Option<NodeId>> {
    let mut out = Vec::new();
    let mut pending = vec![node];
    while let Some(cursor) = pending.pop() {
        if let Some(c) = cursor {
            if let Js::AssignmentExpression { operator, .. } = tree.kind(c) {
                if is_logical_assignment_operator(operator) {
                    out.push(cursor);
                    continue;
                }
            }
            if let Some(operands) = forwarded_operands(tree, c) {
                pending.extend(operands);
                continue;
            }
        }
        out.push(cursor);
    }
    out
}

/// `_is_a_primitive_by_its_form`.
pub fn is_a_primitive_by_its_form(tree: &JsTree, node: Option<NodeId>) -> bool {
    node.is_some_and(|n| {
        matches!(
            tree.kind(n),
            Js::StringLiteral { .. }
                | Js::NumericLiteral { .. }
                | Js::BooleanLiteral { .. }
                | Js::NullLiteral {}
                | Js::UnaryExpression { .. }
                | Js::BinaryExpression { .. }
                | Js::UpdateExpression { .. }
                | Js::TemplateLiteral { .. }
        )
    })
}

/// `_NameHoldsNoObject`.
pub type HoldsNoObject<'a> = Option<&'a mut dyn FnMut(&mut JsTree, NodeId) -> bool>;

/// `_value_cannot_be_an_object`.
pub fn value_cannot_be_an_object(tree: &mut JsTree, node: Option<NodeId>, holds_no_object: &mut HoldsNoObject<'_>) -> bool {
    for leaf in value_leaves(tree, node) {
        if is_a_primitive_by_its_form(tree, leaf) {
            continue;
        }
        let Some(leaf) = leaf else { return false };
        if !matches!(tree.kind(leaf), Js::Identifier { .. }) {
            return false;
        }
        let holds = match holds_no_object {
            Some(holds) => holds(tree, leaf),
            None => false,
        };
        if !holds {
            return false;
        }
    }
    true
}

/// `_may_convert_an_object`: whether the operation of `node` itself may convert an operand that
/// is an object.
pub fn may_convert_an_object(tree: &mut JsTree, node: NodeId, holds_no_object: &mut HoldsNoObject<'_>) -> bool {
    match tree.kind(node).clone() {
        Js::UnaryExpression { operator, operand, .. } => is_coercing_unary_operator(&operator) && !value_cannot_be_an_object(tree, operand, holds_no_object),
        Js::UpdateExpression { argument, .. } => !value_cannot_be_an_object(tree, argument, holds_no_object),
        Js::AssignmentExpression { operator, left, right } if operator != "=" && !is_logical_assignment_operator(&operator) => {
            !(value_cannot_be_an_object(tree, left, holds_no_object) && value_cannot_be_an_object(tree, right, holds_no_object))
        }
        Js::MemberExpression { computed: true, property, .. } => !value_cannot_be_an_object(tree, property, holds_no_object),
        Js::BinaryExpression { operator, left, right } => {
            if OBJECT_TESTING_BINARY_OPERATORS.contains(&operator.as_str()) {
                return true;
            }
            is_coercing_binary_operator(&operator)
                && !comparison_with_null(tree, node)
                && !(value_cannot_be_an_object(tree, left, holds_no_object) && value_cannot_be_an_object(tree, right, holds_no_object))
        }
        Js::TemplateLiteral { expressions, .. } => !expressions.iter().all(|value| value_cannot_be_an_object(tree, Some(*value), holds_no_object)),
        _ => false,
    }
}

/// `_SideEffectScan`: the recursive engine behind `side_effect_free`.
pub struct SideEffectScan<'a> {
    pub assumptions: &'a KeyAssumptions,
    pub defunct: Option<&'a HashSet<String>>,
    pub call_pure: Option<CallPredicate<'a>>,
    pub read_effect: Option<NodePredicate<'a>>,
    pub member_safe: Option<NodePredicate<'a>>,
    pub call_established: Option<CallPredicate<'a>>,
    pub call_pure_discarded: Option<CallPredicate<'a>>,
    pub coercions_may_write: bool,
    pub store_unobserved: Option<NodePredicate<'a>>,
    pub call_converts: Option<CallPredicate<'a>>,
    pub holds_no_object: HoldsNoObject<'a>,
}

impl<'a> SideEffectScan<'a> {
    /// A scan with no callable and no defunct name.
    pub fn new(assumptions: &'a KeyAssumptions) -> SideEffectScan<'a> {
        SideEffectScan {
            assumptions,
            defunct: None,
            call_pure: None,
            read_effect: None,
            member_safe: None,
            call_established: None,
            call_pure_discarded: None,
            coercions_may_write: false,
            store_unobserved: None,
            call_converts: None,
            holds_no_object: None,
        }
    }

    fn member_safe(&mut self, tree: &mut JsTree, node: NodeId) -> bool {
        match &mut self.member_safe {
            Some(safe) => safe(tree, node),
            None => false,
        }
    }

    /// `free`.
    pub fn free(&mut self, tree: &mut JsTree, node: NodeId, discarded: bool) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let answer = self.free_inner(tree, node, discarded);
        tree.leave(1);
        answer
    }

    fn free_opt(&mut self, tree: &mut JsTree, node: Option<NodeId>) -> bool {
        node.is_some_and(|n| self.free(tree, n, false))
    }

    fn free_inner(&mut self, tree: &mut JsTree, node: NodeId, discarded: bool) -> bool {
        let kind = tree.kind(node).clone();
        match &kind {
            Js::StringLiteral { .. } | Js::NumericLiteral { .. } | Js::BooleanLiteral { .. } | Js::NullLiteral {} => return true,
            Js::Identifier { .. } => {
                return match &mut self.read_effect {
                    None => true,
                    Some(effect) => !effect(tree, node),
                }
            }
            Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. } => return true,
            Js::ParenthesizedExpression { expression, .. } => return expression.is_some_and(|e| self.free(tree, e, discarded)),
            Js::UnaryExpression { operator, operand, .. } => {
                if operator == "delete" {
                    return false;
                }
                if self.coercions_may_write && may_convert_an_object(tree, node, &mut self.holds_no_object) {
                    return false;
                }
                return self.free_opt(tree, *operand);
            }
            Js::MemberExpression { object, property, .. } => {
                let Some(object) = *object else { return false };
                if !self.free(tree, object, false) {
                    return false;
                }
                if let Some(property) = *property {
                    if !self.free(tree, property, false) {
                        return false;
                    }
                }
                if is_poison_pill_property(tree, node, self.assumptions) {
                    return self.member_safe(tree, node);
                }
                if is_safe_property_base(tree, object, self.defunct) {
                    return true;
                }
                return self.member_safe(tree, node);
            }
            Js::BinaryExpression { left, right, .. } | Js::LogicalExpression { left, right, .. } => {
                if self.coercions_may_write && may_convert_an_object(tree, node, &mut self.holds_no_object) {
                    return false;
                }
                return self.free_opt(tree, *left) && self.free_opt(tree, *right);
            }
            Js::ConditionalExpression { test, consequent, alternate } => {
                return self.free_opt(tree, *test) && self.free_opt(tree, *consequent) && self.free_opt(tree, *alternate);
            }
            Js::ObjectExpression { properties, .. } => {
                for prop in properties {
                    let Js::Property { key, value, computed, .. } = tree.kind(*prop).clone() else { return false };
                    if computed && !self.free_opt(tree, key) {
                        return false;
                    }
                    if let Some(value) = value {
                        if !self.free(tree, value, false) {
                            return false;
                        }
                    }
                }
                return true;
            }
            Js::ArrayExpression { elements, .. } => {
                return elements.iter().all(|element| element.is_none_or(|e| self.free(tree, e, false)));
            }
            Js::SequenceExpression { expressions } => return expressions.iter().all(|e| self.free(tree, *e, discarded)),
            Js::AssignmentExpression { left, right, .. } => {
                let target = strip_parens(tree, *left);
                let Some(target) = target else { return false };
                let Js::MemberExpression { object, .. } = tree.kind(target).clone() else { return false };
                let unobserved = match &mut self.store_unobserved {
                    Some(unobserved) => unobserved(tree, target),
                    None => false,
                };
                return unobserved && self.free_opt(tree, object) && self.free_opt(tree, *right);
            }
            _ => {}
        }
        if let Js::CallExpression { callee, arguments, .. } = &kind {
            if let (Some(defunct), Some(callee)) = (self.defunct, *callee) {
                if !defunct.is_empty() {
                    if let Js::Identifier { name, .. } = tree.kind(callee) {
                        if defunct.contains(name) {
                            // The callee is read before it is called, and a name being removed is one
                            // a read of may not resolve, so the read leaf decides it exactly as any
                            // other operand's does.
                            return self.free(tree, callee, false) && arguments.iter().all(|a| self.free(tree, *a, false));
                        }
                    }
                }
            }
        }
        let arguments = match &kind {
            Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments.clone(),
            _ => return false,
        };
        if self.call_is_pure(tree, node, discarded) && self.call_established.as_mut().is_some_and(|established| established(tree, node)) {
            if self.coercions_may_write && self.call_converts.as_mut().is_some_and(|converts| converts(tree, node)) {
                let all = arguments.iter().all(|a| value_cannot_be_an_object(tree, Some(*a), &mut self.holds_no_object));
                if !all {
                    return false;
                }
            }
            return arguments.iter().all(|a| self.free(tree, *a, false));
        }
        false
    }

    /// `_call_is_pure`.
    fn call_is_pure(&mut self, tree: &mut JsTree, node: NodeId, discarded: bool) -> bool {
        if discarded {
            if let Some(pure) = &mut self.call_pure_discarded {
                return pure(tree, node);
            }
        }
        match &mut self.call_pure {
            Some(pure) => pure(tree, node),
            None => false,
        }
    }
}

/// `side_effect_free`: conservative check for whether evaluating an expression can be dropped or
/// reordered with no observable side effect. The callables are the fields of `scan`.
pub fn side_effect_free(tree: &mut JsTree, node: NodeId, scan: &mut SideEffectScan<'_>, discarded: bool) -> bool {
    scan.free(tree, node, discarded)
}

/// `side_effect_free(node, read_effect=read_effect, assumptions=assumptions)`.
pub fn side_effect_free_reading<'a>(tree: &mut JsTree, node: NodeId, read_effect: Option<NodePredicate<'a>>, assumptions: &'a KeyAssumptions) -> bool {
    let mut scan = SideEffectScan::new(assumptions);
    scan.read_effect = read_effect;
    scan.free(tree, node, false)
}

/// `EffectModel`: per-function effect summaries for one script.
pub struct EffectModel {
    judgments: EffectJudgments,
    state: Rc<RefCell<EffectState>>,
}

impl Deref for EffectModel {
    type Target = EffectJudgments;

    fn deref(&self) -> &EffectJudgments {
        &self.judgments
    }
}

impl EffectModel {
    /// `EffectModel(model, dominance, intrinsic_writes, records, state)`.
    pub fn new(
        tree: &mut JsTree,
        model: SharedModel,
        dominance: Option<Rc<DominanceModel>>,
        intrinsic_writes: Option<Rc<IntrinsicWrites>>,
        records: Option<Rc<RunRecords>>,
        state: Option<Rc<RefCell<EffectState>>>,
    ) -> EffectModel {
        let intrinsic_writes = match intrinsic_writes {
            Some(writes) => writes,
            None => {
                let writes = build_intrinsic_writes(tree, &model.borrow(), None);
                Rc::new(writes)
            }
        };
        let records = records.unwrap_or_default();
        let built = state.is_none();
        let state = match state {
            Some(state) => state,
            None => {
                let pristine = intrinsics_pristine(tree, &model.borrow());
                let installs = global_installs(tree, &mut model.borrow_mut());
                Rc::new(RefCell::new(EffectState::new(pristine, installs)))
            }
        };
        let (pristine, installs) = {
            let held = state.borrow();
            (held.intrinsics_pristine, held.installs.clone())
        };
        let judgments = EffectJudgments::new(tree, model.clone(), dominance, intrinsic_writes, records, pristine, installs.clone());
        if built {
            match build_summaries(tree, &judgments) {
                Ok(composed) => {
                    {
                        let model = model.borrow();
                        for part in composed.parts.values() {
                            model.assumed_keys.take(part.assumed.iter().map(|(node, names)| (*node, names.as_ref())));
                        }
                    }
                    *state.borrow_mut() = effect_state(pristine, installs, &composed);
                }
                Err(error) => tree.fail_with(error),
            }
        }
        EffectModel { judgments, state }
    }

    /// `build_effects(model, dominance, intrinsic_writes, settlement, refusals)`.
    pub fn judgments(&self) -> &EffectJudgments {
        &self.judgments
    }

    /// `state`.
    pub fn state(&self) -> Ref<'_, EffectState> {
        self.state.borrow()
    }

    /// The state as shared with the kept effect model.
    pub fn state_rc(&self) -> &Rc<RefCell<EffectState>> {
        &self.state
    }

    /// `summary_of` (read path `SUMMARY`, subject `func`).
    pub fn summary_of(&self, func: NodeId) -> EffectSummary {
        noted_node(ReadKind::Summary, func);
        self.state.borrow().summaries.get(&func).cloned().unwrap_or_else(EffectSummary::unknown)
    }

    /// `summarizes` (read path `SUMMARY`, subject `func`).
    pub fn summarizes(&self, func: NodeId) -> bool {
        noted_node(ReadKind::Summary, func);
        self.state.borrow().summaries.contains_key(&func)
    }

    /// `mutated_bindings`.
    pub fn mutated_bindings(&self, func: NodeId) -> BindingSet {
        self.summary_of(func).written_bindings
    }

    /// `function_can_mutate`.
    pub fn function_can_mutate(&self, func: NodeId, binding: BindingId) -> bool {
        self.summary_of(func).written_bindings.contains(&binding)
    }

    /// `mutators_escape` (read path `WRITERS`, subject `binding`).
    pub fn mutators_escape(&self, tree: &JsTree, binding: BindingId) -> bool {
        noted(ReadKind::Writers, binding);
        let writers: Vec<NodeId> = self.state.borrow().writers.get(&binding).map(|w| w.iter().copied().collect()).unwrap_or_default();
        answer_in(&self.answers.mutators_escape, binding, |_| {
            let order = self.model().units().in_look_order(Some(&writers));
            order.into_iter().any(|function| self.function_escapes(tree, function))
        })
    }

    /// `some_function_can_mutate` (read path `WRITERS`, subject `binding`).
    pub fn some_function_can_mutate(&self, binding: BindingId) -> bool {
        noted(ReadKind::Writers, binding);
        self.state.borrow().writers.contains_key(&binding)
    }

    /// `is_pure_call`.
    pub fn is_pure_call(&self, tree: &JsTree, call: NodeId) -> bool {
        match self.resolve_callee(tree, call) {
            Some(ResolvedCallee::Pure) => true,
            Some(ResolvedCallee::Function(callee)) => self.summary_of(callee).is_pure(),
            None => false,
        }
    }

    /// `is_pure_call_discarded`.
    pub fn is_pure_call_discarded(&self, tree: &JsTree, call: NodeId) -> bool {
        match self.resolve_callee(tree, call) {
            Some(ResolvedCallee::Pure) => true,
            Some(ResolvedCallee::Function(callee)) => self.summary_of(callee).is_effect_free_when_discarded(),
            None => false,
        }
    }

    /// `call_clearable`: whether `call` may be cleared with respect to ordering. `trust` answers
    /// `None` where making the trust raised (the tree or the caller holds the failure).
    pub fn call_clearable(
        &self,
        tree: &mut JsTree,
        call: NodeId,
        callee_established: &mut dyn FnMut(&mut JsTree, BindingId) -> bool,
        binding_established: &mut dyn FnMut(&mut JsTree, BindingId) -> bool,
        trust: Option<&mut dyn FnMut(&mut JsTree) -> Option<AnchoredTrust>>,
    ) -> bool {
        let resolved = self.resolve_callee(tree, call);
        let Some(ResolvedCallee::Function(resolved)) = resolved else { return resolved == Some(ResolvedCallee::Pure) };
        let summary = self.summary_of(resolved);
        let deferred: Vec<BindingId> = summary.dead_zone_reads.iter().copied().collect();
        if !deferred.is_empty() && !deferred.iter().all(|binding| binding_established(tree, *binding)) {
            return false;
        }
        let callee = match tree.kind(call) {
            Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => *callee,
            _ => None,
        };
        let stripped = strip_parens(tree, callee);
        if stripped.is_some_and(|c| matches!(tree.kind(c), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. })) {
            return self.names_hold_their_functions(tree, None, resolved, &summary, trust);
        }
        let name = match callee {
            Some(c) if matches!(tree.kind(c), Js::Identifier { .. }) => self.model().resolve(tree, c),
            _ => None,
        };
        let Some(name) = name else { return false };
        callee_established(tree, name) && self.names_hold_their_functions(tree, Some(name), resolved, &summary, trust)
    }

    /// `_names_hold_their_functions`.
    fn names_hold_their_functions(
        &self,
        tree: &mut JsTree,
        name: Option<BindingId>,
        function: NodeId,
        summary: &EffectSummary,
        mut trust: Option<&mut dyn FnMut(&mut JsTree) -> Option<AnchoredTrust>>,
    ) -> bool {
        let mut anchored: Option<AnchoredTrust> = None;
        if let Some(name) = name {
            if self.model().rewritable_by_code_it_cannot_read(tree, name) {
                let Some(make) = trust.as_mut() else { return false };
                let Some(made) = make(tree) else { return false };
                if made.function(tree, Some(name)) != Some(function) {
                    return false;
                }
                anchored = Some(made);
            }
        }
        if summary.calls_through_a_global_name && self.code_may_rebind_a_global_name(tree) {
            let Some(make) = trust.as_mut() else { return false };
            let made = match anchored {
                Some(made) => made,
                None => match make(tree) {
                    Some(made) => made,
                    None => return false,
                },
            };
            return made.cleared(tree);
        }
        true
    }

    /// `_established_call_default`.
    pub fn established_call_default(&self, tree: &mut JsTree, call: NodeId) -> bool {
        self.call_clearable(
            tree,
            call,
            &mut |tree: &mut JsTree, binding| self.model().binding_establishment_sites(tree, Some(binding), false).is_some_and(|sites| sites.is_empty()),
            &mut |_: &mut JsTree, _| false,
            None,
        )
    }

    /// `is_side_effect_free`.
    #[allow(clippy::too_many_arguments)]
    pub fn is_side_effect_free(
        &self,
        tree: &mut JsTree,
        node: NodeId,
        defunct: Option<&HashSet<String>>,
        member_safe: Option<NodePredicate<'_>>,
        call_established: Option<CallPredicate<'_>>,
        discarded: bool,
        reads_may_throw: bool,
        mut read_established: Option<&mut dyn FnMut(&mut JsTree, NodeId) -> bool>,
        coercions_may_write: bool,
    ) -> bool {
        let throwing = reads_may_throw || read_established.is_some();
        let mut read_effect = |tree: &mut JsTree, node: NodeId| -> bool {
            if throwing {
                match read_established.as_mut() {
                    Some(established) => self.throwing_read_effect(tree, node, Some(&mut **established)),
                    None => self.throwing_read_effect(tree, node, None),
                }
            } else {
                self.model().read_has_dynamic_effect(tree, node)
            }
        };
        let mut call_pure = |tree: &mut JsTree, call: NodeId| self.is_pure_call(tree, call);
        let mut call_pure_discarded = |tree: &mut JsTree, call: NodeId| self.is_pure_call_discarded(tree, call);
        let mut getter_free = |tree: &mut JsTree, member: NodeId| self.getter_free_read(tree, member, None);
        let mut established_default = |tree: &mut JsTree, call: NodeId| self.established_call_default(tree, call);
        let mut store_unobserved = |tree: &mut JsTree, member: NodeId| self.store_unobserved(tree, member);
        let mut call_converts = |tree: &mut JsTree, call: NodeId| self.calls_a_pure_intrinsic(tree, call);
        let mut holds_no_object = |tree: &mut JsTree, name: NodeId| self.holds_no_object(tree, name);
        let member_safe: NodePredicate<'_> = match member_safe {
            Some(safe) => safe,
            None => &mut getter_free,
        };
        let call_established: CallPredicate<'_> = match call_established {
            Some(established) => established,
            None => &mut established_default,
        };
        self.with_assumed_keys(|assumptions| {
            let mut scan = SideEffectScan {
                assumptions,
                defunct,
                call_pure: Some(&mut call_pure),
                read_effect: Some(&mut read_effect),
                member_safe: Some(member_safe),
                call_established: Some(call_established),
                call_pure_discarded: Some(&mut call_pure_discarded),
                coercions_may_write,
                store_unobserved: Some(&mut store_unobserved),
                call_converts: Some(&mut call_converts),
                holds_no_object: Some(&mut holds_no_object),
            };
            scan.free(tree, node, discarded)
        })
    }

    /// `holds_no_object`: whether the name `node` reads holds no object.
    pub fn holds_no_object(&self, tree: &JsTree, node: NodeId) -> bool {
        let Some(start) = self.model().resolve(tree, node) else { return false };
        answer_in(&self.answers.holds_no_object, start, |notes| self.binding_holds_no_object(tree, start, notes))
    }

    /// `_binding_holds_no_object`.
    fn binding_holds_no_object(&self, tree: &JsTree, start: BindingId, notes: &Notes<JsModel>) -> bool {
        let model = self.model();
        let answers = &self.answers.holds_no_object;
        let mut met: Vec<BindingId> = vec![start];
        let mut pending = vec![start];
        while let Some(binding) = pending.pop() {
            let (values, complete) = model.binding_values(tree, Some(binding), false);
            if !complete {
                return false;
            }
            for value in values {
                for leaf in value_leaves(tree, Some(value)) {
                    if is_a_primitive_by_its_form(tree, leaf) {
                        continue;
                    }
                    let source = match leaf {
                        Some(leaf) if matches!(tree.kind(leaf), Js::Identifier { .. }) => model.resolve(tree, leaf),
                        _ => None,
                    };
                    let Some(source) = source else { return false };
                    if met.contains(&source) {
                        continue;
                    }
                    let kept = answers.borrow().kept(&source);
                    if let Some((answer, kept_notes)) = kept {
                        reads::take(&kept_notes);
                        if !answer {
                            return false;
                        }
                        continue;
                    }
                    met.push(source);
                    pending.push(source);
                }
            }
        }
        for binding in met {
            if binding != start {
                answers.borrow_mut().keep(binding, true, notes.clone());
            }
        }
        true
    }

    /// `converts_no_object`.
    pub fn converts_no_object(&self, tree: &mut JsTree, node: NodeId) -> bool {
        let mut holds = |tree: &mut JsTree, name: NodeId| self.holds_no_object(tree, name);
        let mut holds: HoldsNoObject<'_> = Some(&mut holds);
        for part in walk_scope(tree, node, false) {
            if matches!(tree.kind(part), Js::CallExpression { .. } | Js::NewExpression { .. } | Js::TaggedTemplateExpression { .. }) {
                return false;
            }
            if may_convert_an_object(tree, part, &mut holds) {
                return false;
            }
        }
        true
    }

    /// `program_trust`: the trust questions of a fold no point is given for.
    pub fn program_trust(self: &Rc<Self>) -> AnchoredTrust {
        let effects = self.clone();
        AnchoredTrust::new(
            self.clone(),
            Rc::new(|_: &mut JsTree| false),
            Rc::new(move |tree: &mut JsTree| {
                let model = effects.model();
                model.imports_code(tree) || !model.code_load_sites(tree).is_empty()
            }),
        )
    }

    /// `call_is_foldable`: whether the call `node` may be evaluated to a constant and have its
    /// result replace it.
    pub fn call_is_foldable(&self, tree: &mut JsTree, node: NodeId, receiver_type: Option<&str>, trust: Option<&AnchoredTrust>) -> bool {
        match trust {
            None => {
                if !self.callee_is_trusted(tree, node, receiver_type) {
                    return false;
                }
            }
            Some(trust) => {
                if !trust.callee(tree, node, receiver_type) {
                    return false;
                }
            }
        }
        if !self.call_stores_nothing(tree, node) {
            return false;
        }
        let arguments = match tree.kind(node) {
            Js::CallExpression { arguments, .. } => arguments.clone(),
            _ => Vec::new(),
        };
        arguments.into_iter().all(|argument| self.argument_is_admissible(tree, Some(argument), trust))
    }

    /// `_call_stores_nothing`.
    fn call_stores_nothing(&self, tree: &JsTree, node: NodeId) -> bool {
        let callee = match tree.kind(node) {
            Js::CallExpression { callee, .. } => strip_parens(tree, *callee),
            _ => None,
        };
        let Some(callee) = callee else { return true };
        let Js::MemberExpression { object, property, computed, .. } = tree.kind(callee).clone() else { return true };
        let base = strip_parens(tree, object);
        let base_is_call = base.is_some_and(|b| matches!(tree.kind(b), Js::CallExpression { .. }));
        if !base_is_call && !self.stores_nothing(tree, base) {
            return false;
        }
        !computed || self.stores_nothing(tree, property)
    }

    /// `_callee_is_trusted`.
    pub fn callee_is_trusted(&self, tree: &mut JsTree, node: NodeId, receiver_type: Option<&str>) -> bool {
        let callee = match tree.kind(node) {
            Js::CallExpression { callee, .. } => strip_parens(tree, *callee),
            _ => None,
        };
        let Some(callee) = callee else { return false };
        match tree.kind(callee).clone() {
            Js::Identifier { .. } => self.trusted_intrinsic(tree, Some(callee)).is_some(),
            Js::MemberExpression { object, .. } => {
                let Some(base) = strip_parens(tree, object) else { return receiver_type.is_some_and(|t| self.trusted_prototype(tree, t)) };
                match tree.kind(base) {
                    Js::Identifier { .. } => self.trusted_intrinsic(tree, Some(base)).is_some(),
                    // A chained call has no name at this link; its receiver is whatever the inner
                    // call returned, so it is trustworthy exactly when that inner call is
                    // admissible in full.
                    Js::CallExpression { .. } => self.call_is_foldable(tree, base, None, None),
                    kind => match literal_receiver_type(kind) {
                        Some(literal) => self.trusted_prototype(tree, literal),
                        None => receiver_type.is_some_and(|t| self.trusted_prototype(tree, t)),
                    },
                }
            }
            _ => false,
        }
    }

    /// `_argument_is_admissible`.
    fn argument_is_admissible(&self, tree: &mut JsTree, argument: Option<NodeId>, trust: Option<&AnchoredTrust>) -> bool {
        let node = strip_parens(tree, argument);
        if let Some(n) = node {
            if tree.kind(n).is_function() {
                return self.summary_of(n).is_literal_replaceable();
            }
            if matches!(tree.kind(n), Js::CallExpression { .. }) {
                return self.call_is_foldable(tree, n, None, trust);
            }
        }
        self.stores_nothing(tree, node)
    }

    /// `_stores_nothing`.
    fn stores_nothing(&self, tree: &JsTree, node: Option<NodeId>) -> bool {
        let Some(node) = node else { return true };
        let mut pending = vec![node];
        while let Some(current) = pending.pop() {
            let kind = tree.kind(current);
            if kind.is_function() {
                continue;
            }
            match kind {
                Js::AssignmentExpression { .. } | Js::UpdateExpression { .. } => return false,
                Js::UnaryExpression { operator, .. } if operator == "delete" => return false,
                Js::YieldExpression { .. } | Js::AwaitExpression { .. } => return false,
                Js::CallExpression { .. } => {
                    if let Some(callee) = self.unambiguous_callee(tree, current) {
                        if !self.summary_of(callee).written_bindings.is_empty() {
                            return false;
                        }
                    }
                }
                _ => {}
            }
            pending.extend(tree.children(current));
        }
        true
    }
}

/// An oracle or a loads question of an `AnchoredTrust`.
pub type TrustQuestion = Rc<dyn Fn(&mut JsTree) -> bool>;

/// `AnchoredTrust`: the questions whether the built-ins are still the language's, asked at one
/// point of the program.
#[derive(Clone)]
pub struct AnchoredTrust {
    effects: Rc<EffectModel>,
    oracle: TrustQuestion,
    loads: TrustQuestion,
    cleared: Rc<Cell<Option<bool>>>,
}

impl AnchoredTrust {
    pub fn new(effects: Rc<EffectModel>, oracle: TrustQuestion, loads: TrustQuestion) -> AnchoredTrust {
        AnchoredTrust { effects, oracle, loads, cleared: Rc::new(Cell::new(None)) }
    }

    /// The effect model the trust asks.
    pub fn effects(&self) -> &Rc<EffectModel> {
        &self.effects
    }

    /// `cleared`: whether the oracle vouches for the anchor; asked once.
    pub fn cleared(&self, tree: &mut JsTree) -> bool {
        if let Some(cleared) = self.cleared.get() {
            return cleared;
        }
        let cleared = (self.oracle)(tree);
        self.cleared.set(Some(cleared));
        cleared
    }

    /// `intrinsic`.
    pub fn intrinsic(&self, tree: &mut JsTree, node: Option<NodeId>) -> Option<String> {
        if let Some(name) = self.effects.trusted_intrinsic(tree, node) {
            return Some(name);
        }
        if self.cleared(tree) {
            self.effects.intrinsic_name_unwritten(tree, node)
        } else {
            None
        }
    }

    /// `intrinsic_name`.
    pub fn intrinsic_name(&self, tree: &mut JsTree, name: &str) -> bool {
        if self.effects.trusted_intrinsic_name(tree, name) {
            return true;
        }
        self.cleared(tree) && !self.effects.name_written(name)
    }

    /// `global_typeof`.
    pub fn global_typeof(&self, tree: &mut JsTree, name: &str) -> Option<&'static str> {
        let environment = *self.effects.model().environment();
        let folded = typeof_of_global(name, environment)?;
        if !self.intrinsic_name(tree, name) || (self.loads)(tree) {
            return None;
        }
        Some(folded)
    }

    /// `reads_the_clock`.
    pub fn reads_the_clock(&self, tree: &mut JsTree, node: Option<NodeId>) -> bool {
        let Some(call) = strip_parens(tree, node) else { return false };
        let Js::CallExpression { callee, arguments, optional, .. } = tree.kind(call).clone() else { return false };
        if optional {
            return false;
        }
        let Some(method) = strip_parens(tree, callee) else { return false };
        let Js::MemberExpression { object, optional: method_optional, .. } = tree.kind(method).clone() else { return false };
        if method_optional {
            return false;
        }
        let receiver = strip_parens(tree, object);
        let stricter = no_is_stricter();
        if key_is(tree, method, &names(&["call"]), &stricter) {
            if arguments.len() != 1 {
                return false;
            }
            let Some(receiver) = receiver else { return false };
            if !matches!(tree.kind(receiver), Js::MemberExpression { .. }) || !key_is(tree, receiver, &names(&["getTime"]), &stricter) {
                return false;
            }
            let Js::MemberExpression { object: inner, .. } = tree.kind(receiver).clone() else { return false };
            let Some(owner) = strip_parens(tree, inner) else { return false };
            if !matches!(tree.kind(owner), Js::MemberExpression { .. }) || !key_is(tree, owner, &names(&["prototype"]), &stricter) {
                return false;
            }
            let Js::MemberExpression { object: date, .. } = tree.kind(owner).clone() else { return false };
            return self.constructs_the_date(tree, Some(arguments[0]))
                && self.intrinsic(tree, date).as_deref() == Some("Date")
                && self.prototype(tree, "JsFunctionExpression");
        }
        if !arguments.is_empty() {
            return false;
        }
        if key_is(tree, method, &names(&["now"]), &stricter) {
            return self.intrinsic(tree, receiver).as_deref() == Some("Date");
        }
        key_is(tree, method, &names(&["getTime"]), &stricter) && self.constructs_the_date(tree, receiver)
    }

    /// `_constructs_the_date`.
    fn constructs_the_date(&self, tree: &mut JsTree, node: Option<NodeId>) -> bool {
        let Some(node) = strip_parens(tree, node) else { return false };
        let Js::NewExpression { callee, arguments, .. } = tree.kind(node).clone() else { return false };
        arguments.is_empty() && self.intrinsic(tree, callee).as_deref() == Some("Date")
    }

    /// `prototype`.
    pub fn prototype(&self, tree: &mut JsTree, value_type: &str) -> bool {
        if self.effects.trusted_prototype(tree, value_type) {
            return true;
        }
        self.cleared(tree) && self.effects.prototype_name_unwritten(value_type)
    }

    /// `chain`.
    pub fn chain(&self, tree: &mut JsTree, value_type: &str) -> bool {
        if self.effects.read_chain_intact(tree, value_type, None) {
            return true;
        }
        self.cleared(tree) && self.effects.chain_roots_unwritten(value_type)
    }

    /// `function`.
    pub fn function(&self, tree: &mut JsTree, binding: Option<BindingId>) -> Option<NodeId> {
        let binding = binding?;
        let function = self.effects.unambiguous_function(tree, Some(binding))?;
        if self.effects.model().rewritable_by_code_it_cannot_read(tree, binding) && !self.cleared(tree) {
            return None;
        }
        Some(function)
    }

    /// `callee`: the trust leg of `EffectModel.call_is_foldable` at the anchor.
    pub fn callee(&self, tree: &mut JsTree, node: NodeId, receiver_type: Option<&str>) -> bool {
        if self.effects.callee_is_trusted(tree, node, receiver_type) {
            return true;
        }
        self.cleared(tree) && self.effects.call_names_an_unwritten_builtin(tree, node, receiver_type)
    }

    /// `call_is_foldable`.
    pub fn call_is_foldable(&self, tree: &mut JsTree, node: NodeId, receiver_type: Option<&str>) -> bool {
        self.effects.call_is_foldable(tree, node, receiver_type, Some(self))
    }
}

/// `build_effects`.
pub fn build_effects(
    tree: &mut JsTree,
    model: SharedModel,
    dominance: Option<Rc<DominanceModel>>,
    intrinsic_writes: Option<Rc<IntrinsicWrites>>,
    settlement: Option<Rc<RefCell<crate::scripts::js::analysis::conversions::ConversionSettlement>>>,
    refusals: Option<Rc<RefCell<crate::scripts::js::analysis::intrinsics::UnfollowedWriteRefusals>>>,
) -> EffectModel {
    let records = Rc::new(RunRecords { settlement, refusals, keys: None });
    EffectModel::new(tree, model, dominance, intrinsic_writes, Some(records), None)
}

#[cfg(test)]
mod tests;
