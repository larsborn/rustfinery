//! A port of `refinery.lib.scripts.js.deobfuscation.cff.sequential`: recover sequential code from
//! control-flow-flattened dispatchers.
//!
//! Handles the sequential reordering pattern: a `while(true)` loop with `switch(t[i++])` where a
//! pre-defined array holds the execution sequence.

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::scripts::base::unitpass::{Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::completion::reaches_script_completion;
use crate::scripts::js::analysis::model::SemanticModel;
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{access_key, binding_has_references, is_while_true, preserve_script_end_value, string_value};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::numbers::js_number_to_string;
use crate::scripts::js::options::{preserves_script_return, DeobfuscationOptions};
use crate::scripts::js::strict::keeping_directives;

/// The options the caller of the pipeline supplied, where they are `DeobfuscationOptions`
/// (`self.options`).
pub(crate) fn deobfuscation_options(state: &TransformerState) -> Option<&DeobfuscationOptions> {
    state.options.as_ref().and_then(|options| options.downcast_ref::<DeobfuscationOptions>())
}

/// `_strip_trailing_flow`.
fn strip_trailing_flow(tree: &JsTree, stmts: &[NodeId]) -> Vec<NodeId> {
    let Some(&last) = stmts.last() else { return Vec::new() };
    match tree.kind(last) {
        Js::ContinueStatement { label: None } | Js::BreakStatement { label: None } => stmts[..stmts.len() - 1].to_vec(),
        _ => stmts.to_vec(),
    }
}

/// `_case_loops_back`.
fn case_loops_back(tree: &JsTree, stmts: &[NodeId]) -> bool {
    matches!(stmts.last().map(|s| tree.kind(*s)), Some(Js::ContinueStatement { label: None }))
}

/// `_DispatcherMatch`.
struct DispatcherMatch {
    order_var: String,
    counter_var: String,
    case_map: IndexMap<String, Vec<NodeId>>,
    loops_back: IndexMap<String, bool>,
    dispatch: NodeId,
}

/// The label a case test spells: its string, or the text of its number.
fn case_label(tree: &JsTree, test: NodeId) -> Option<String> {
    if let Some(label) = string_value(tree, Some(test)) {
        return Some(label);
    }
    match tree.kind(test) {
        Js::NumericLiteral { value, .. } => Some(js_number_to_string(*value)),
        _ => None,
    }
}

/// `_match_dispatcher`.
fn match_dispatcher(tree: &JsTree, while_node: NodeId) -> Option<DispatcherMatch> {
    if !is_while_true(tree, while_node) {
        return None;
    }
    let Js::WhileStatement { body: Some(body), .. } = tree.kind(while_node) else { return None };
    let Js::BlockStatement { body: stmts, .. } = tree.kind(*body) else { return None };
    if stmts.len() != 2 {
        return None;
    }
    let Js::SwitchStatement { discriminant: Some(disc), cases, .. } = tree.kind(stmts[0]) else { return None };
    if !matches!(tree.kind(stmts[1]), Js::BreakStatement { .. }) {
        return None;
    }
    let disc = *disc;
    let Js::MemberExpression { object: Some(object), property: Some(prop), computed: true, .. } = tree.kind(disc) else { return None };
    let Js::Identifier { name: order_var, .. } = tree.kind(*object) else { return None };
    let Js::UpdateExpression { operator, argument: Some(argument), prefix } = tree.kind(*prop) else { return None };
    if operator != "++" || *prefix {
        return None;
    }
    let Js::Identifier { name: counter_var, .. } = tree.kind(*argument) else { return None };
    let mut case_map = IndexMap::new();
    let mut loops_back = IndexMap::new();
    for &case in cases {
        let Js::SwitchCase { test: Some(test), body } = tree.kind(case) else { return None };
        let label = case_label(tree, *test)?;
        loops_back.insert(label.clone(), case_loops_back(tree, body));
        case_map.insert(label, strip_trailing_flow(tree, body));
    }
    Some(DispatcherMatch { order_var: order_var.clone(), counter_var: counter_var.clone(), case_map, loops_back, dispatch: disc })
}

/// `_extract_order_sequence`.
fn extract_order_sequence(tree: &JsTree, node: Option<NodeId>) -> Option<Vec<String>> {
    let node = node?;
    match tree.kind(node) {
        Js::ArrayExpression { elements, .. } => {
            let mut result = Vec::new();
            for &el in elements {
                if let Some(s) = string_value(tree, el) {
                    result.push(s);
                } else if let Some(Js::NumericLiteral { value, .. }) = el.map(|e| tree.kind(e)) {
                    result.push(js_number_to_string(*value));
                } else {
                    return None;
                }
            }
            Some(result)
        }
        Js::CallExpression { callee, arguments, .. } => {
            if arguments.len() != 1 {
                return None;
            }
            if string_value(tree, Some(arguments[0])).as_deref() != Some("|") {
                return None;
            }
            let callee = (*callee)?;
            let Js::MemberExpression { object, .. } = tree.kind(callee) else { return None };
            if access_key(tree, callee).as_deref() != Some("split") {
                return None;
            }
            let obj = string_value(tree, *object)?;
            Some(obj.split('|').map(str::to_string).collect())
        }
        _ => None,
    }
}

/// `_OrderSequenceInfo`.
struct OrderSequenceInfo {
    order_sequence: Vec<String>,
    first_init_idx: usize,
    strip_declarators: [NodeId; 2],
}

/// `_find_order_sequence`.
fn find_order_sequence(tree: &JsTree, body: &[NodeId], end_idx: usize, order_var: &str, counter_var: &str) -> Option<OrderSequenceInfo> {
    let mut order_init_idx = None;
    let mut counter_init_idx = None;
    let mut order_sequence = None;
    let mut order_decl = None;
    let mut counter_decl = None;
    for i in (0..end_idx).rev() {
        let Js::VariableDeclaration { declarations, .. } = tree.kind(body[i]) else { continue };
        for &decl in declarations {
            let Js::VariableDeclarator { id: Some(id), init } = tree.kind(decl) else { continue };
            let Js::Identifier { name, .. } = tree.kind(*id) else { continue };
            if name == counter_var && counter_decl.is_none() {
                if let Some(Js::NumericLiteral { value, .. }) = init.map(|n| tree.kind(n)) {
                    if *value == 0.0 {
                        counter_decl = Some(decl);
                        counter_init_idx = Some(i);
                    }
                }
            } else if name == order_var && order_decl.is_none() {
                if let Some(seq) = extract_order_sequence(tree, *init) {
                    order_sequence = Some(seq);
                    order_decl = Some(decl);
                    order_init_idx = Some(i);
                }
            }
        }
        if order_decl.is_some() && counter_decl.is_some() {
            break;
        }
    }
    let (Some(order_sequence), Some(order_init_idx), Some(counter_init_idx), Some(order_decl), Some(counter_decl)) =
        (order_sequence, order_init_idx, counter_init_idx, order_decl, counter_decl)
    else {
        return None;
    };
    Some(OrderSequenceInfo { order_sequence, first_init_idx: order_init_idx.min(counter_init_idx), strip_declarators: [order_decl, counter_decl] })
}

/// `_consumed_only_by_dispatcher`.
fn consumed_only_by_dispatcher(tree: &JsTree, model: &SemanticModel, matched: &DispatcherMatch, info: &OrderSequenceInfo) -> bool {
    let mut exclude_ids = HashSet::new();
    for &node in info.strip_declarators.iter().chain(std::iter::once(&matched.dispatch)) {
        exclude_ids.extend(tree.walk(node));
    }
    for &declarator in &info.strip_declarators {
        let binding = match tree.kind(declarator) {
            Js::VariableDeclarator { id: Some(id), .. } if matches!(tree.kind(*id), Js::Identifier { .. }) => model.declarator_store_binding(tree, *id),
            _ => None,
        };
        if binding_has_references(tree, model, binding, None, Some(&exclude_ids)) {
            return false;
        }
    }
    true
}

/// `JsControlFlowUnflattening`: detect and recover CFF dispatchers in function bodies and
/// script-level code, one unit of the semantic model at a time.
#[derive(Default)]
pub struct JsControlFlowUnflattening {
    state: TransformerState,
    units: UnitState<Js>,
    root: Option<NodeId>,
}

impl JsControlFlowUnflattening {
    pub fn new() -> JsControlFlowUnflattening {
        JsControlFlowUnflattening::default()
    }

    /// The transformer class, for the pipeline.
    pub fn spec() -> TransformerSpec<Js> {
        TransformerSpec::new("JsControlFlowUnflattening", || Box::new(JsControlFlowUnflattening::new()))
    }

    /// `_process_body`.
    fn process_body(&mut self, tree: &mut JsTree, parent: NodeId) {
        let mut i = 0;
        loop {
            let body = tree.list(parent, "body").unwrap_or_default().into_iter().flatten().collect::<Vec<_>>();
            if i >= body.len() || tree.failed() {
                return;
            }
            let stmt = body[i];
            if !matches!(tree.kind(stmt), Js::WhileStatement { .. }) {
                i += 1;
                continue;
            }
            let Some(matched) = match_dispatcher(tree, stmt) else {
                i += 1;
                continue;
            };
            let Some(info) = find_order_sequence(tree, &body, i, &matched.order_var, &matched.counter_var) else {
                i += 1;
                continue;
            };
            if !info.order_sequence.iter().all(|label| matched.case_map.contains_key(label)) {
                i += 1;
                continue;
            }
            let root = self.root.expect("the look set the root");
            let models = model_cache(&mut self.state, tree, root);
            let model = match models.with(|cache| cache.model(tree)) {
                Ok(model) => model,
                Err(error) => {
                    tree.fail_with(error);
                    return;
                }
            };
            if tree.failed() {
                return;
            }
            let consumed = consumed_only_by_dispatcher(tree, &model.borrow(), &matched, &info);
            if !consumed {
                i += 1;
                continue;
            }
            let mut recovered = Vec::new();
            for &decl_stmt in &body[info.first_init_idx..i] {
                if let Js::VariableDeclaration { declarations, .. } = tree.kind(decl_stmt) {
                    let declarations = declarations.clone();
                    let remaining: Vec<NodeId> = declarations.iter().copied().filter(|d| !info.strip_declarators.contains(d)).collect();
                    if remaining.is_empty() {
                        continue;
                    }
                    if remaining.len() != declarations.len() {
                        tree.set_child_list(decl_stmt, "declarations", remaining);
                    }
                }
                recovered.push(decl_stmt);
            }
            for label in &info.order_sequence {
                recovered.extend(matched.case_map[label].iter().copied());
            }
            if preserves_script_return(deobfuscation_options(&self.state)) {
                let last_label = info.order_sequence.last();
                let returns_undefined = last_label.is_none_or(|label| matched.loops_back[label]);
                let reaches_completion = reaches_script_completion(tree, stmt, root);
                recovered = preserve_script_end_value(tree, recovered, returns_undefined, reaches_completion);
            }
            let mut replacement = body[..info.first_init_idx].to_vec();
            let recovered_len = recovered.len();
            replacement.extend(recovered);
            replacement.extend_from_slice(&body[i + 1..]);
            let replacement = keeping_directives(tree, parent, replacement);
            tree.set_body(parent, replacement);
            self.mark_changed(tree);
            i = info.first_init_idx + recovered_len;
        }
    }
}

impl Transformer<Js> for JsControlFlowUnflattening {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        crate::scripts::base::unitpass::unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsControlFlowUnflattening {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn reach(&self) -> Reach {
        Reach::NESTED
    }

    fn nested_stops(&self) -> Option<fn(&Js) -> bool> {
        Some(MODEL_UNITS.nested_kind)
    }

    fn pass_name(&self) -> &'static str {
        "JsControlFlowUnflattening"
    }

    /// `look`: recover the dispatchers in the program's list of top-level statements where
    /// `unit` is the program, and in every block of the code of `unit` otherwise, the lists
    /// inside another first.
    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) || !tree.enter(1) {
            return;
        }
        self.root = Some(program);
        let holders: Vec<NodeId> =
            self.code_of(tree, unit).into_iter().filter(|n| matches!(tree.kind(*n), Js::Script { .. } | Js::BlockStatement { .. })).collect();
        for &holder in holders.iter().rev() {
            if tree.failed() {
                break;
            }
            self.process_body(tree, holder);
        }
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsControlFlowUnflattening {
    fn asks(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use crate::scripts::js::deobfuscation::cff::tests_support::replay;

    #[test]
    fn sequential_alone_agrees_with_the_reference() {
        replay("seq");
    }
}
