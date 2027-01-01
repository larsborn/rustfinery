//! The switch of a machine as blocks and transitions, and what a run reads when it dispatches
//! (Python lines 1748-2541).

use std::collections::{HashMap, HashSet};

use indexmap::{IndexMap, IndexSet};

use super::*;
use crate::scripts::base::analysis::cfg::ControlFlowModel;
use crate::scripts::base::analysis::dominance::DominatorModel;
use crate::scripts::js::analysis::cfg::build_cfg;
use crate::scripts::js::analysis::evaluation::evaluated_later;
use crate::scripts::js::analysis::model::{is_member_write_target, is_use_position, pattern_identifiers};
use crate::scripts::js::deobfuscation::helpers::access_key;

/// Index of a block in the arena of a machine; `id(block)` of the reference.
pub(crate) type BlockId = usize;

/// `_SMCase`: a label of the switch, its test (`None` for `default`), and the block a match runs.
#[derive(Clone, Debug)]
pub(crate) struct SmCase {
    pub test: Option<NodeId>,
    pub block: Option<BlockId>,
}

/// `_StateMachine`.
pub(crate) struct StateMachine {
    pub cases: Vec<SmCase>,
    pub blocks: Vec<SmBlock>,
    pub routing: IndexSet<SlotPath>,
    pub discriminant: NodeId,
    pub loop_sum: NodeId,
    pub end_state: f64,
    pub declaring: Vec<Option<BlockId>>,
    pub constants: HashMap<u64, usize>,
    pub variables: Vec<usize>,
}

/// The key of a finite number in `_StateMachine.constants`, a dict keyed by floats: `-0.0` and
/// `0.0` are one key.
fn number_key(value: f64) -> u64 {
    (value + 0.0).to_bits()
}

impl StateMachine {
    /// `__post_init__`.
    #[allow(clippy::too_many_arguments)]
    fn new(
        tree: &mut JsTree,
        cases: Vec<SmCase>,
        blocks: Vec<SmBlock>,
        routing: IndexSet<SlotPath>,
        discriminant: NodeId,
        loop_sum: NodeId,
        end_state: f64,
        declaring: Vec<Option<BlockId>>,
    ) -> StateMachine {
        let mut constants = HashMap::new();
        let mut variables = Vec::new();
        for (index, case) in cases.iter().enumerate() {
            let Some(test) = case.test else { continue };
            match eval_expr(tree, Some(test), &Env::empty()) {
                None => variables.push(index),
                Some(value) => {
                    if let Some(number) = finite_number(Some(&value)) {
                        constants.entry(number_key(number)).or_insert(index);
                    }
                }
            }
        }
        StateMachine { cases, blocks, routing, discriminant, loop_sum, end_state, declaring, constants, variables }
    }

    /// `default`.
    pub(crate) fn default_block(&self) -> Option<BlockId> {
        self.cases.iter().find(|case| case.test.is_none()).and_then(|case| case.block)
    }
}

/// `_extract_state_blocks`: the labels of the switch in source order, each with the block it runs.
pub(crate) fn extract_state_blocks(tree: &mut JsTree, matched: &MachineMatch, absent: Absent) -> Option<StateMachine> {
    let Js::SwitchStatement { cases: switch_cases, discriminant, .. } = tree.kind(matched.switch_stmt) else { return None };
    let (switch_cases, discriminant) = (switch_cases.clone(), *discriminant);
    let mut cases = Vec::new();
    for case in switch_cases {
        if !matches!(tree.kind(case), Js::SwitchCase { .. }) {
            return None;
        }
        cases.push(case);
    }
    let case_parts: Vec<(Option<NodeId>, Vec<NodeId>)> = cases
        .iter()
        .map(|&case| match tree.kind(case) {
            Js::SwitchCase { test, body } => (*test, body.clone()),
            _ => unreachable!(),
        })
        .collect();
    let all: Vec<NodeId> = case_parts.iter().flat_map(|(_, body)| body.iter().copied()).collect();
    let declared = block_bound_names(tree, &all);
    if matched.state_var_names.iter().any(|name| declared.contains(name)) {
        return None;
    }
    let states: HashSet<String> = matched.state_var_names.iter().cloned().collect();
    let routing = routing_paths(tree, &case_parts, &states);
    let graph = build_cfg(tree, matched.machine);
    if tree.failed() {
        return None;
    }
    let mut graphs = crate::scripts::base::analysis::cfg::Graphs::new();
    graphs.insert(matched.machine, Rc::new(graph));
    let apart: crate::scripts::base::analysis::cfg::Apart<Js> = Rc::new(|tree: &JsTree, holder, part| evaluated_later(tree, holder, part));
    let flow = DominatorModel::new(Rc::new(ControlFlowModel::new(graphs, apart, None)));
    let last_body = case_parts.iter().enumerate().filter(|(_, (_, body))| !body.is_empty()).map(|(i, _)| i as i64).max().unwrap_or(-1);
    let mut labels = Vec::new();
    let mut blocks = Vec::new();
    let mut pending: Vec<Option<NodeId>> = Vec::new();
    let mut declaring = Vec::new();
    for (index, (test, body)) in case_parts.iter().enumerate() {
        pending.push(*test);
        if body.is_empty() {
            continue;
        }
        let block = read_block(tree, body, &flow, matched, &routing, index as i64 == last_body, absent);
        if tree.failed() {
            return None;
        }
        let block = block.map(|block| {
            blocks.push(block);
            blocks.len() - 1
        });
        labels.extend(pending.drain(..).map(|test| SmCase { test, block }));
        if !declared_names_in_stmts(tree, body).is_empty() {
            declaring.push(block);
        }
    }
    labels.extend(pending.drain(..).map(|test| SmCase { test, block: None }));
    let discriminant = discriminant?;
    Some(StateMachine::new(tree, labels, blocks, routing, discriminant, matched.loop_sum, matched.end_state, declaring))
}

/// `_routing_paths`: every property a case test reads along a chain of static keys.
pub(crate) fn routing_paths(tree: &JsTree, cases: &[(Option<NodeId>, Vec<NodeId>)], states: &HashSet<String>) -> IndexSet<SlotPath> {
    let mut paths = IndexSet::new();
    for (test, _) in cases {
        let Some(test) = *test else { continue };
        for node in tree.walk(test) {
            if !matches!(tree.kind(node), Js::MemberExpression { .. }) {
                continue;
            }
            if let Some(parent) = tree.parent(node) {
                if let Js::MemberExpression { object: Some(object), .. } = tree.kind(parent) {
                    if *object == node {
                        continue;
                    }
                }
            }
            if let Some(path) = slot_path(tree, node) {
                if !states.contains(&path[0]) {
                    paths.insert(path);
                }
            }
        }
    }
    paths
}

/// `_RunningBody`.
struct RunningBody {
    statements: Vec<NodeId>,
    closed: bool,
}

/// `_running_statements`.
fn running_statements(tree: &JsTree, stmts: &[NodeId], flow: &DominatorModel<Js, ControlFlowModel<Js>>) -> Option<RunningBody> {
    let mut runs = Vec::new();
    let mut dead = Vec::new();
    for &stmt in stmts {
        if flow.never_runs(tree, stmt) {
            dead.push(stmt);
        } else {
            runs.push(stmt);
        }
    }
    if !dead.is_empty() && !declared_names_in_stmts(tree, &dead).is_empty() {
        return None;
    }
    let closed = runs.last().is_some_and(|&last| !flow.completes(tree, last));
    Some(RunningBody { statements: runs, closed })
}

/// `_read_block`.
fn read_block(
    tree: &mut JsTree,
    stmts: &[NodeId],
    flow: &DominatorModel<Js, ControlFlowModel<Js>>,
    matched: &MachineMatch,
    routing: &IndexSet<SlotPath>,
    last: bool,
    absent: Absent,
) -> Option<SmBlock> {
    let body = running_statements(tree, stmts, flow)?;
    let runs = body.statements;
    let (payload, transition) = parse_case_body(tree, &runs, &matched.state_var_names, matched.switch_label.as_deref(), last, body.closed)?;
    let stores = routing_stores(tree, &runs, matched.scope_param_name.as_deref(), routing, absent)?;
    Some(SmBlock { payload, transition, routing_stores: stores })
}

/// `_store_pairs`: the pairs of target and value the plain assignment `expr` stores.
pub(crate) fn store_pairs(tree: &JsTree, expr: NodeId) -> Option<Vec<(NodeId, NodeId)>> {
    let Js::AssignmentExpression { left: Some(left), operator, right: Some(right) } = tree.kind(expr) else { return None };
    if operator != "=" {
        return None;
    }
    let (left, right) = (*left, *right);
    let Js::ArrayPattern { elements: targets, .. } = tree.kind(left) else { return Some(vec![(left, right)]) };
    let Js::ArrayExpression { elements: values, .. } = tree.kind(right) else { return None };
    if targets.len() != values.len() {
        return None;
    }
    let mut pairs = Vec::new();
    for (target, value) in targets.iter().zip(values.iter()) {
        let (Some(target), Some(value)) = (*target, *value) else { return None };
        if !matches!(tree.kind(target), Js::Identifier { .. } | Js::MemberExpression { .. }) || matches!(tree.kind(value), Js::SpreadElement { .. }) {
            return None;
        }
        pairs.push((target, value));
    }
    Some(pairs)
}

/// `_data_stores`.
fn data_stores(tree: &JsTree, stmt: NodeId, scope_param_name: Option<&str>) -> Option<Vec<(NodeId, SlotPath, NodeId)>> {
    let Js::ExpressionStatement { expression: Some(expr), .. } = tree.kind(stmt) else { return None };
    let parts = match tree.kind(*expr) {
        Js::SequenceExpression { expressions } => expressions.clone(),
        _ => vec![*expr],
    };
    let mut stores = Vec::new();
    for part in parts {
        for (target, value) in store_pairs(tree, part)? {
            if !matches!(tree.kind(target), Js::MemberExpression { .. }) {
                return None;
            }
            let path = slot_path(tree, target)?;
            if Some(path[0].as_str()) != scope_param_name || !is_inert(tree, Some(value)) {
                return None;
            }
            stores.push((target, path, value));
        }
    }
    Some(stores)
}

/// `_routing_stores`: the constants a case body stores in routing slots.
fn routing_stores(tree: &mut JsTree, stmts: &[NodeId], scope_param_name: Option<&str>, routing: &IndexSet<SlotPath>, absent: Absent) -> Option<Vec<(SlotPath, SmValue)>> {
    if routing.is_empty() {
        return Some(Vec::new());
    }
    let mut stores = Vec::new();
    let mut handled: HashSet<NodeId> = HashSet::new();
    let mut replaced: IndexSet<SlotPath> = IndexSet::new();
    for &stmt in stmts {
        let Some(pairs) = data_stores(tree, stmt, scope_param_name) else { break };
        for (target, path, value) in pairs {
            if routing.contains(&path) {
                let number = eval_number(tree, Some(value));
                let Some(number) = number else { return None };
                if !absent(tree, path.last().expect("a path has a key")) {
                    return None;
                }
                replaced.shift_remove(&path);
                stores.push((path, SmValue::Number(number)));
            } else {
                let held: Vec<SlotPath> = routing.iter().filter(|slot| slot.len() >= path.len() && slot[..path.len()] == path[..]).cloned().collect();
                if held.is_empty() {
                    continue;
                }
                replaced.extend(held);
            }
            handled.insert(target);
        }
    }
    if !replaced.is_empty() || writes_a_routing_slot(tree, stmts, routing, &handled) {
        return None;
    }
    Some(stores)
}

/// `_writes_a_routing_slot`.
fn writes_a_routing_slot(tree: &JsTree, stmts: &[NodeId], routing: &IndexSet<SlotPath>, handled: &HashSet<NodeId>) -> bool {
    let names: Names = routing.iter().flat_map(|path| path[1..].iter().cloned()).collect();
    let holders: Names = routing.iter().flat_map(|path| path[..path.len() - 1].iter().cloned()).collect();
    let watched: Rc<Names> = Rc::new(names.union(&holders).cloned().collect());
    for &stmt in stmts {
        for (node, shadowed) in walk_scoped(tree, stmt, &watched, None) {
            match tree.kind(node) {
                Js::MemberExpression { object, .. } => {
                    if handled.contains(&node) || !is_member_write_target(tree, node) {
                        continue;
                    }
                    let key = access_key(tree, node);
                    if key.as_ref().is_some_and(|key| names.contains(key)) {
                        return true;
                    }
                    if key.is_none() || key.as_deref() == Some("__proto__") {
                        if let Some(holder) = holder_name(tree, *object) {
                            if holders.contains(&holder) {
                                let object_is_name = matches!(object.map(|o| tree.kind(o)), Some(Js::Identifier { .. }));
                                if !(object_is_name && shadowed.contains(&holder)) {
                                    return true;
                                }
                            }
                        }
                    }
                }
                Js::VariableDeclarator { id, .. } => {
                    let declared: Names = pattern_identifiers(tree, *id).into_iter().filter_map(|n| identifier_text(tree, n)).collect();
                    if declared.iter().any(|name| !shadowed.contains(name) && names.contains(name)) {
                        return true;
                    }
                }
                Js::Identifier { name, .. } if names.contains(name) && !shadowed.contains(name) && is_use_position(tree, node) => {
                    if is_member_write_target(tree, node) {
                        return true;
                    }
                    if let Some(parent) = tree.parent(node) {
                        if let Js::FunctionDeclaration { id: Some(id), .. } | Js::ClassDeclaration { id: Some(id), .. } = tree.kind(parent) {
                            if *id == node {
                                return true;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// The name of an identifier node.
pub(crate) fn identifier_text(tree: &JsTree, node: NodeId) -> Option<String> {
    match tree.kind(node) {
        Js::Identifier { name, .. } => Some(name.clone()),
        _ => None,
    }
}

/// `_holder_name`.
fn holder_name(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    let node = node?;
    match tree.kind(node) {
        Js::MemberExpression { .. } => access_key(tree, node),
        Js::Identifier { name, .. } => Some(name.clone()),
        _ => None,
    }
}

/// `_parse_case_body`.
fn parse_case_body(tree: &mut JsTree, stmts: &[NodeId], var_names: &[String], switch_label: Option<&str>, last: bool, closed: bool) -> Option<(Vec<NodeId>, Transition)> {
    let (payload, transition) = split_case_body(tree, stmts, var_names, switch_label, last, closed)?;
    if writes_a_state_variable(tree, stmts, var_names, &transition_assignments(&transition)) {
        return None;
    }
    let mut checked = payload.clone();
    if let Transition::Conditional { true_prefix, false_prefix, .. } = &transition {
        checked.extend(true_prefix.iter().copied());
        checked.extend(false_prefix.iter().copied());
    }
    if leaves_the_block(tree, &checked) {
        return None;
    }
    Some((payload, transition))
}

/// `_split_case_body`.
fn split_case_body(tree: &mut JsTree, stmts: &[NodeId], var_names: &[String], switch_label: Option<&str>, last: bool, closed: bool) -> Option<(Vec<NodeId>, Transition)> {
    if let Some(&final_stmt) = stmts.last() {
        if matches!(tree.kind(final_stmt), Js::ReturnStatement { .. } | Js::ThrowStatement { .. }) {
            return Some((stmts.to_vec(), Transition::Exit));
        }
    }
    if let Some(split) = split_transition_at_the_end(tree, stmts, var_names, switch_label, last) {
        return Some(split);
    }
    closed.then(|| (stmts.to_vec(), Transition::Exit))
}

/// `_split_transition_at_the_end`.
fn split_transition_at_the_end(tree: &mut JsTree, stmts: &[NodeId], var_names: &[String], switch_label: Option<&str>, last: bool) -> Option<(Vec<NodeId>, Transition)> {
    let (stmts, mut terminated) = strip_trailing_break(tree, stmts, switch_label);
    let transition;
    let payload;
    let final_if = stmts.last().copied().filter(|&f| matches!(tree.kind(f), Js::IfStatement { alternate: Some(_), .. }));
    if let Some(final_if) = final_if {
        let (conditional, branches_terminated) = parse_conditional_transition(tree, final_if, var_names, switch_label)?;
        transition = conditional;
        terminated = terminated || branches_terminated;
        payload = stmts[..stmts.len() - 1].to_vec();
    } else if let Some((mut rest, assignments)) = split_transition(tree, &stmts, var_names) {
        let mut guards = Vec::new();
        while let Some(&last_stmt) = rest.last() {
            let Some(guard) = state_guard(tree, last_stmt, var_names, switch_label) else { break };
            guards.insert(0, guard);
            rest.pop();
        }
        transition = if guards.is_empty() { Transition::Linear(assignments) } else { Transition::Guarded { guards, assignments } };
        payload = rest;
    } else {
        return None;
    }
    if !terminated && !last {
        return None;
    }
    Some((payload, transition))
}

/// `_state_guard`.
fn state_guard(tree: &mut JsTree, stmt: NodeId, var_names: &[String], switch_label: Option<&str>) -> Option<(NodeId, Vec<RawAssignment>)> {
    let Js::IfStatement { test: Some(test), consequent: Some(consequent), alternate: None } = tree.kind(stmt) else { return None };
    let (test, consequent) = (*test, *consequent);
    let (inner, terminated) = strip_trailing_break(tree, &block_stmts(tree, consequent), switch_label);
    if !terminated {
        return None;
    }
    if inner.is_empty() {
        return Some((test, Vec::new()));
    }
    let (rest, assignments) = split_transition(tree, &inner, var_names)?;
    if !rest.is_empty() {
        return None;
    }
    Some((test, assignments))
}

/// `_strip_trailing_break`.
pub(crate) fn strip_trailing_break(tree: &JsTree, stmts: &[NodeId], label: Option<&str>) -> (Vec<NodeId>, bool) {
    if let Some(&last) = stmts.last() {
        if let Js::BreakStatement { label: break_label } = tree.kind(last) {
            let matches_label = match break_label {
                None => true,
                Some(l) => label.is_some() && identifier_text(tree, *l).as_deref() == label,
            };
            if matches_label {
                return (stmts[..stmts.len() - 1].to_vec(), true);
            }
        }
    }
    (stmts.to_vec(), false)
}

/// `_state_assignment`.
fn state_assignment(tree: &JsTree, expr: NodeId, var_names: &[String]) -> Option<RawAssignment> {
    let Js::AssignmentExpression { left, operator, right: Some(right) } = tree.kind(expr) else { return None };
    if operator != "=" && operator != "+=" {
        return None;
    }
    let target = (*left)?;
    match tree.kind(target) {
        Js::Identifier { name, .. } if var_names.contains(name) => {
            Some(RawAssignment { name: name.clone(), operator: operator.clone(), rhs: *right, node: expr, index: None })
        }
        Js::MemberExpression { object: Some(object), property: Some(property), computed: true, .. } => match tree.kind(*object) {
            Js::Identifier { name, .. } if var_names.contains(name) => {
                Some(RawAssignment { name: name.clone(), operator: operator.clone(), rhs: *right, node: expr, index: Some(*property) })
            }
            _ => None,
        },
        _ => None,
    }
}

/// `_split_transition`: split statements that end in the assignments of a transition.
fn split_transition(tree: &mut JsTree, stmts: &[NodeId], var_names: &[String]) -> Option<(Vec<NodeId>, Vec<RawAssignment>)> {
    let mut assignments: Vec<RawAssignment> = Vec::new();
    let mut index = stmts.len();
    while index > 0 {
        let stmt = stmts[index - 1];
        let Js::ExpressionStatement { expression: Some(expr), .. } = tree.kind(stmt) else { break };
        let expr = *expr;
        let parts = match tree.kind(expr) {
            Js::SequenceExpression { expressions } => expressions.clone(),
            _ => vec![expr],
        };
        let mut split = parts.len();
        let mut run = Vec::new();
        while split > 0 {
            let Some(assignment) = state_assignment(tree, parts[split - 1], var_names) else { break };
            run.push(assignment);
            split -= 1;
        }
        if run.is_empty() {
            break;
        }
        run.reverse();
        run.extend(assignments);
        assignments = run;
        index -= 1;
        if split > 0 {
            let head: Vec<NodeId> = parts[..split].iter().map(|&part| tree.clone_node(part)).collect();
            let leading = if split == 1 { head[0] } else { tree.add(Js::SequenceExpression { expressions: head }) };
            let statement = tree.add(Js::ExpressionStatement { expression: Some(leading), directive: false });
            let mut rest = stmts[..index].to_vec();
            rest.push(statement);
            return Some((rest, assignments));
        }
    }
    if assignments.is_empty() {
        return None;
    }
    Some((stmts[..index].to_vec(), assignments))
}

/// `_transition_assignments`.
pub(crate) fn transition_assignments(transition: &Transition) -> Vec<RawAssignment> {
    match transition {
        Transition::Linear(assignments) => assignments.clone(),
        Transition::Conditional { true_assignments, false_assignments, .. } => true_assignments.iter().chain(false_assignments).cloned().collect(),
        Transition::Guarded { guards, assignments } => guards.iter().flat_map(|(_, guard)| guard.iter().cloned()).chain(assignments.iter().cloned()).collect(),
        Transition::Exit => Vec::new(),
    }
}

/// `_writes_a_state_variable`.
fn writes_a_state_variable(tree: &JsTree, stmts: &[NodeId], var_names: &[String], transition: &[RawAssignment]) -> bool {
    let watched: Rc<Names> = Rc::new(var_names.iter().cloned().collect());
    let allowed: HashSet<NodeId> = transition.iter().map(|assignment| assignment.node).collect();
    for &stmt in stmts {
        for (node, shadowed) in walk_scoped(tree, stmt, &watched, None) {
            let live = |name: &str| watched.contains(name) && !shadowed.contains(name);
            let parent_allowed = tree.parent(node).is_some_and(|p| allowed.contains(&p));
            match tree.kind(node) {
                Js::VariableDeclarator { id, .. } => {
                    if pattern_identifiers(tree, *id).into_iter().filter_map(|n| identifier_text(tree, n)).any(|name| live(&name)) {
                        return true;
                    }
                }
                Js::FunctionDeclaration { id, .. } | Js::ClassDeclaration { id, .. } => {
                    if id.and_then(|id| identifier_text(tree, id)).is_some_and(|name| live(&name)) {
                        return true;
                    }
                }
                Js::Identifier { name, .. } => {
                    if live(name) && is_member_write_target(tree, node) && !parent_allowed {
                        return true;
                    }
                }
                Js::MemberExpression { object: Some(object), .. } => {
                    if let Js::Identifier { name, .. } = tree.kind(*object) {
                        if live(name) && is_member_write_target(tree, node) && !parent_allowed {
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// `_leaves_the_block`: whether `stmts` hold a `break` or `continue` that leaves them.
pub(crate) fn leaves_the_block(tree: &JsTree, stmts: &[NodeId]) -> bool {
    let empty: Rc<Names> = Rc::new(Names::new());
    let mut stack: Vec<(NodeId, Rc<Names>, bool, bool)> = stmts.iter().map(|&stmt| (stmt, empty.clone(), false, false)).collect();
    while let Some((node, mut labels, mut breaks, mut continues)) = stack.pop() {
        match tree.kind(node) {
            Js::BreakStatement { label } | Js::ContinueStatement { label } => {
                let is_break = matches!(tree.kind(node), Js::BreakStatement { .. });
                match label {
                    Some(label) => {
                        if !identifier_text(tree, *label).is_some_and(|name| labels.contains(&name)) {
                            return true;
                        }
                    }
                    None => {
                        if !(if is_break { breaks } else { continues }) {
                            return true;
                        }
                    }
                }
                continue;
            }
            Js::LabeledStatement { label: Some(label), .. } => {
                if let Some(name) = identifier_text(tree, *label) {
                    let mut extended = (*labels).clone();
                    extended.insert(name);
                    labels = Rc::new(extended);
                }
            }
            _ => {}
        }
        let kind = tree.kind(node);
        if kind.is_loop() {
            breaks = true;
            continues = true;
        } else if matches!(kind, Js::SwitchStatement { .. }) {
            breaks = true;
        }
        for child in tree.children(node) {
            let child_kind = tree.kind(child);
            if (child_kind.is_statement() || matches!(child_kind, Js::SwitchCase { .. } | Js::CatchClause { .. }))
                && !child_kind.is_function()
                && !matches!(child_kind, Js::ClassDeclaration { .. })
            {
                stack.push((child, labels.clone(), breaks, continues));
            }
        }
    }
    false
}

/// `_apply_raw_transition`: evaluate the assignments of a transition in order.
pub(crate) fn apply_raw_transition(tree: &mut JsTree, assignments: &[RawAssignment], current: &Env) -> Option<Env> {
    let mut states = current.states.clone();
    for assign in assignments {
        let env = Env { states: states.clone(), slots: current.slots.clone(), calls: current.calls.clone() };
        let held = states.get(&assign.name).cloned();
        let mut index = None;
        let old;
        if let Some(position) = assign.index {
            let Some(SmValue::Array(array)) = &held else { return None };
            let key = finite_number(eval_expr(tree, Some(position), &env).as_ref())?;
            if key.fract() != 0.0 || !(0.0 <= key && key < array.len() as f64) {
                return None;
            }
            index = Some(key as usize);
            old = SmValue::Number(array[key as usize]);
        } else {
            match &held {
                None | Some(SmValue::Array(_)) => return None,
                Some(value) => old = value.clone(),
            }
        }
        let mut value = eval_expr(tree, Some(assign.rhs), &env);
        if let Some(rhs) = &value {
            if assign.operator == "+=" {
                value = operated(tree, "+", &old, rhs);
            }
        }
        let number = finite_number(value.as_ref())?;
        match index {
            None => {
                states.insert(assign.name.clone(), SmValue::Number(number));
            }
            Some(index) => {
                let Some(SmValue::Array(array)) = &held else { unreachable!() };
                let mut updated = (**array).clone();
                updated[index] = number;
                states.insert(assign.name.clone(), SmValue::Array(Rc::new(updated)));
            }
        }
    }
    Some(Env { states, slots: current.slots.clone(), calls: current.calls.clone() })
}

/// `_block_stmts`.
pub(crate) fn block_stmts(tree: &JsTree, node: NodeId) -> Vec<NodeId> {
    match tree.kind(node) {
        Js::BlockStatement { body, .. } => body.clone(),
        _ => vec![node],
    }
}

/// `_parse_conditional_transition`.
fn parse_conditional_transition(tree: &mut JsTree, if_stmt: NodeId, var_names: &[String], switch_label: Option<&str>) -> Option<(Transition, bool)> {
    let Js::IfStatement { test: Some(test), consequent: Some(consequent), alternate: Some(alternate) } = tree.kind(if_stmt) else { return None };
    let (test, consequent, alternate) = (*test, *consequent, *alternate);
    let (true_stmts, true_terminated) = strip_trailing_break(tree, &block_stmts(tree, consequent), switch_label);
    let (false_stmts, false_terminated) = strip_trailing_break(tree, &block_stmts(tree, alternate), switch_label);
    let true_split = split_transition(tree, &true_stmts, var_names);
    let false_split = split_transition(tree, &false_stmts, var_names);
    let ((true_prefix, true_assignments), (false_prefix, false_assignments)) = (true_split?, false_split?);
    Some((Transition::Conditional { condition: test, true_assignments, false_assignments, true_prefix, false_prefix }, true_terminated && false_terminated))
}

/// `_dispatch`: the block the switch runs for what the machine reads.
pub(crate) fn dispatch(tree: &mut JsTree, machine: &StateMachine, env: &Env) -> Option<BlockId> {
    let discriminant = finite_number(eval_expr(tree, Some(machine.discriminant), env).as_ref())?;
    let first = machine.constants.get(&number_key(discriminant)).copied();
    for &index in &machine.variables {
        if first.is_some_and(|first| index > first) {
            break;
        }
        let test = machine.cases[index].test.expect("a variable label has a test");
        let value = eval_expr(tree, Some(test), env)?;
        let equal = strictly_equal(&value, &SmValue::Number(discriminant))?;
        if equal {
            return machine.cases[index].block;
        }
    }
    if let Some(first) = first {
        return machine.cases[first].block;
    }
    machine.default_block()
}

/// `_ends`: whether the loop of the machine stops for what the run reads.
pub(crate) fn ends(tree: &mut JsTree, machine: &StateMachine, env: &Env) -> Option<bool> {
    let total = finite_number(eval_expr(tree, Some(machine.loop_sum), env).as_ref())?;
    Some(total == machine.end_state)
}

/// `_initial_slots`: the values the routing slots hold when a run starts on a scope object that
/// an object literal makes.
pub(crate) fn initial_slots(
    tree: &mut JsTree,
    routing: &IndexSet<SlotPath>,
    scope_param_name: Option<&str>,
    created: &IndexMap<String, NodeId>,
    handed_on: &IndexSet<String>,
    creator: &Slots,
    absent: Absent,
) -> Slots {
    let mut slots = Slots::new();
    for path in routing {
        let mut value = None;
        if Some(path[0].as_str()) != scope_param_name {
            continue;
        }
        if path.len() == 2 && !handed_on.contains(&path[1]) {
            let key = &path[1];
            if let Some(&init) = created.get(key) {
                value = eval_number(tree, Some(init)).map(SmValue::Number);
            } else if absent(tree, key) {
                value = Some(SmValue::Undefined);
            }
        } else if path.len() == 3 {
            let (home, key) = (&path[1], &path[2]);
            if handed_on.contains(home) {
                value = creator.get(path).cloned();
            } else if let Some(&namespace) = created.get(home) {
                if matches!(tree.kind(namespace), Js::ObjectExpression { .. }) {
                    if let Some(properties) = scope_object_properties(tree, namespace) {
                        if let Some(&property) = properties.get(key) {
                            value = eval_number(tree, Some(property)).map(SmValue::Number);
                        } else if absent(tree, key) {
                            value = Some(SmValue::Undefined);
                        }
                    }
                }
            }
        }
        if let Some(value) = value {
            slots.insert(path.clone(), value);
        }
    }
    slots
}

/// `_process_payload`: process the statements a block runs through the standard pipeline.
pub(crate) fn process_payload(tree: &mut JsTree, stmts: &[NodeId], state: &StateEnv, matched: &mut MachineMatch) -> Option<Vec<NodeId>> {
    if stmts.is_empty() {
        return Some(Vec::new());
    }
    let mut result: Vec<NodeId> = stmts.iter().map(|&stmt| tree.clone_node(stmt)).collect();
    if !fold_scope_keys(tree, stmts, &result, state, matched) {
        return None;
    }
    for &clone in &result {
        substitute_in_scope(tree, clone, state);
    }
    collect_scope_props(tree, &result, matched);
    result = strip_scope_param_prefix(tree, result, matched.scope_param_name.as_deref());
    result = qualify_with_identifiers(tree, result, matched);
    Some(filter_redirect_var_assignments(tree, result, matched))
}
