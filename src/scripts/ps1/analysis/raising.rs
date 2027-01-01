//! What a point of a PowerShell script may raise: a port of
//! `refinery.lib.scripts.ps1.analysis.raising`.
//!
//! [`RaiseModel`] is `Ps1RaiseModel`, built by [`RaiseModel::new`] (which returns an `Rc`, since
//! the definite-assignment solver it builds on demand calls back into it). Every model it reads
//! is handed in, the ones a question may not need as the function the cache answers it with:
//! `calls`, `commands`, `defined`, `removed`, `constrained`. It implements
//! [`RaiseVerdicts`] for the fault model. The kept answers are `RefCell` maps keyed by
//! [`NodeId`]; like the reference, a summary read while another is computed finds the table in
//! place and partly filled.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::{Rc, Weak};

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::analysis::cfg::ControlFlowGraph;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::model::{Ps1, Ps1Tree, ScopeModifier};

use super::assignment::DefiniteAssignment;
use super::callgraph::CallGraph;
use super::calls::call_reader;
use super::cfg::ControlFlowModel;
use super::commands::{CommandKind, CommandModel};
use super::dispatch::{ErrorKind, EVERY_KIND, HANDED_BACK};
use super::faults::{CallsFn, FaultReach, RaiseVerdicts};
use super::model::NameSet;
use super::values::{convert, evaluate, evaluate_with, is_fault_free, point_is_fault_free};
use super::worldflow::WorldReach;

/// The command model of a script, handed over on first need.
pub type CommandsFn = Rc<dyn Fn() -> Rc<CommandModel<ControlFlowModel>>>;
/// The calls a definition of the name they call certainly ran before, handed over on first need.
pub type DefinedFn = Rc<dyn Fn() -> Rc<HashSet<NodeId>>>;
/// A set of variable names of the script, handed over on first need.
pub type NamesFn = Rc<dyn Fn() -> Rc<NameSet>>;

/// `TreeStamp`: the tree version a set of verdicts was decided for.
#[derive(Clone, Copy, Debug)]
pub struct TreeStamp {
    root: NodeId,
    version: u64,
}

impl TreeStamp {
    pub fn new(tree: &Ps1Tree, root: NodeId) -> TreeStamp {
        TreeStamp { root, version: tree.tree_version(root) }
    }

    pub fn moved(&self, tree: &Ps1Tree) -> bool {
        tree.tree_version(self.root) != self.version
    }
}

/// `_is_bare_variable_read`.
fn is_bare_variable_read(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(tree.kind(node), Ps1::Variable { splatted: false, scope: ScopeModifier::None, .. })
}

/// `expression_cannot_fault`: whether evaluating *operand* cannot raise where *position* stands,
/// read without the name sets and the stores `RaiseModel::cannot_fault` reads besides.
pub fn expression_cannot_fault(tree: &Ps1Tree, operand: NodeId, position: NodeId, faults: &FaultReach, world: Option<&Rc<WorldReach>>) -> bool {
    if is_fault_free(tree, Some(operand)) {
        return true;
    }
    let Some(world) = world else { return false };
    let reader = call_reader(world);
    if !evaluate_with(tree, Some(operand), None, Some(&*reader)).may_throw() {
        return true;
    }
    is_bare_variable_read(tree, operand) && world.closed_at(tree, position) && !faults.strict_mode_may_be_in_force(tree)
}

/// `_stores_without_fault`.
fn stores_without_fault(tree: &Ps1Tree, target: Option<NodeId>, constrained: &NameSet) -> bool {
    let Some(target) = target else { return false };
    let Ps1::Variable { name, scope, splatted, drive, .. } = tree.kind(target) else { return false };
    if *splatted || !drive.is_empty() {
        return false;
    }
    if !matches!(scope, ScopeModifier::None | ScopeModifier::Local) {
        return false;
    }
    let name = pystr::lower(name);
    !(data::PS1_AUTOMATIC_VARIABLES.contains(&name.as_str()) || data::PS1_KNOWN_VARIABLES.contains_key(&name) || constrained.contains(&name))
}

/// `point_raise_kinds`: the kinds of error a `try` catches that what the graphs evaluate at
/// *point* may raise, judged at *position*.
pub fn point_raise_kinds(tree: &Ps1Tree, point: NodeId, position: NodeId, model: &RaiseModel) -> ErrorKind {
    let kind = tree.kind(point);
    if matches!(kind, Ps1::FunctionDefinition { .. } | Ps1::Block { .. }) {
        return ErrorKind::NONE;
    }
    let mut kinds = if matches!(kind, Ps1::ThrowStatement { .. }) { ErrorKind::THROWN } else { ErrorKind::NONE };
    let Some(operands) = ast::point_operands(tree, point) else { return kinds | EVERY_KIND };
    if model.moved(tree) {
        return EVERY_KIND;
    }
    if let Ps1::ForEachLoop { variable, .. } = kind {
        if !stores_without_fault(tree, *variable, &(model.constrained)()) {
            kinds = kinds | ErrorKind::STATEMENT;
        }
    }
    let mut cleared_by_the_model = |tree: &Ps1Tree, operand: NodeId| model.cannot_fault(tree, operand, position);
    let handed_back = |tree: &Ps1Tree, operand: NodeId| model.handed_back(tree, operand);
    for operand in operands {
        if cleared_by_the_model(tree, operand) {
            continue;
        }
        kinds = kinds | model.faults.kinds_the_try_catches(tree, operand, &mut cleared_by_the_model, &handed_back);
        if !model.raises_only_what_its_bodies_hand_back(tree, operand) {
            kinds = kinds | ErrorKind::STATEMENT;
        }
    }
    kinds
}

/// Whether *statement* is an expression statement, an exit, a jump or a function definition.
fn is_simple_line(tree: &Ps1Tree, statement: NodeId) -> bool {
    let kind = tree.kind(statement);
    matches!(kind, Ps1::ExpressionStatement { .. } | Ps1::FunctionDefinition { .. }) || kind.is_exit() || kind.is_jump()
}

/// `may_raise_where_spliced`: whether *statement*, a line about to be spliced into a statement
/// list, may raise there, read off the line alone.
pub fn may_raise_where_spliced(tree: &Ps1Tree, statement: NodeId) -> bool {
    if matches!(tree.kind(statement), Ps1::ThrowStatement { .. }) {
        return true;
    }
    if !is_simple_line(tree, statement) {
        return true;
    }
    !point_is_fault_free(tree, statement)
}

/// `lies_in_a_block_within`: whether *site* stands inside a script block written inside *stmt*.
pub fn lies_in_a_block_within(tree: &Ps1Tree, site: NodeId, stmt: NodeId) -> bool {
    if site == stmt {
        return false;
    }
    let mut cursor = tree.parent(site);
    let mut crossed = false;
    while let Some(c) = cursor {
        if c == stmt {
            break;
        }
        crossed = crossed || matches!(tree.kind(c), Ps1::ScriptBlock { .. });
        cursor = tree.parent(c);
    }
    crossed && cursor == Some(stmt)
}

/// `statement_raise_kinds`: every kind of error a point of *stmt* may raise, judged at
/// *position*.
pub fn statement_raise_kinds(tree: &Ps1Tree, stmt: NodeId, position: NodeId, model: &RaiseModel) -> ErrorKind {
    let faults = &model.faults;
    if !faults.control_flow().built_from(stmt) {
        if !is_simple_line(tree, stmt) {
            return EVERY_KIND;
        }
        return point_raise_kinds(tree, stmt, position, model);
    }
    let mut kinds = ErrorKind::NONE;
    let mut judged = false;
    for point in faults.points_in(tree, stmt) {
        if lies_in_a_block_within(tree, point, stmt) {
            continue;
        }
        judged = true;
        kinds = kinds | point_raise_kinds(tree, point, position, model);
    }
    if !judged {
        return point_raise_kinds(tree, stmt, position, model);
    }
    kinds
}

/// `bound_default_may_throw`: whether the conversion a type constraint runs over this
/// parameter's default value can raise.
pub fn bound_default_may_throw(tree: &Ps1Tree, parameter: NodeId) -> bool {
    let Ps1::ParameterDeclaration { attributes, default_value, .. } = tree.kind(parameter) else { return false };
    let constraint = attributes.iter().copied().find(|&a| matches!(tree.kind(a), Ps1::TypeExpression { .. }));
    let (Some(default), Some(constraint)) = (*default_value, constraint) else { return false };
    let Ps1::TypeExpression { name } = tree.kind(constraint) else { return false };
    let Some(target) = data::resolve_type(name.as_str()) else { return true };
    let outcome = evaluate(tree, Some(default));
    if outcome.may_throw() || outcome.value.is_unknown() {
        return true;
    }
    convert(&outcome.value, &target).may_throw()
}

/// `_strongly_connected`: the strongly connected components of the graph *edges* draws over
/// *nodes*, each component after every component it reaches.
fn strongly_connected(nodes: &[NodeId], edges: &HashMap<NodeId, Vec<NodeId>>) -> Vec<Vec<NodeId>> {
    let mut index: HashMap<NodeId, usize> = HashMap::new();
    let mut low: HashMap<NodeId, usize> = HashMap::new();
    let mut on_stack: HashSet<NodeId> = HashSet::new();
    let mut stack: Vec<NodeId> = Vec::new();
    let mut components: Vec<Vec<NodeId>> = Vec::new();
    let empty: Vec<NodeId> = Vec::new();
    for &root in nodes {
        if index.contains_key(&root) {
            continue;
        }
        let n = index.len();
        index.insert(root, n);
        low.insert(root, n);
        stack.push(root);
        on_stack.insert(root);
        let mut work: Vec<(NodeId, usize)> = vec![(root, 0)];
        while let Some(&(node, position)) = work.last() {
            let successors = edges.get(&node).unwrap_or(&empty);
            if position < successors.len() {
                work.last_mut().unwrap().1 = position + 1;
                let successor = successors[position];
                if !index.contains_key(&successor) {
                    let n = index.len();
                    index.insert(successor, n);
                    low.insert(successor, n);
                    stack.push(successor);
                    on_stack.insert(successor);
                    work.push((successor, 0));
                } else if on_stack.contains(&successor) {
                    let value = low[&node].min(index[&successor]);
                    low.insert(node, value);
                }
                continue;
            }
            work.pop();
            if let Some(&(caller, _)) = work.last() {
                let value = low[&caller].min(low[&node]);
                low.insert(caller, value);
            }
            if low[&node] == index[&node] {
                let mut component = Vec::new();
                loop {
                    let member = stack.pop().expect("the node is on the stack");
                    on_stack.remove(&member);
                    component.push(member);
                    if member == node {
                        break;
                    }
                }
                components.push(component);
            }
        }
    }
    components
}

/// `Ps1RaiseModel`: what each point of one tree may raise under one reading of the world.
pub struct RaiseModel {
    pub faults: Rc<FaultReach>,
    pub world: Option<Rc<WorldReach>>,
    pub constrained: NamesFn,
    calls: CallsFn,
    commands: CommandsFn,
    defined: DefinedFn,
    removed: NamesFn,
    control_flow: Rc<ControlFlowModel>,
    stamp: TreeStamp,
    assignment: RefCell<Option<Rc<DefiniteAssignment<ControlFlowModel>>>>,
    kinds: RefCell<HashMap<NodeId, ErrorKind>>,
    summaries: RefCell<Option<HashMap<NodeId, ErrorKind>>>,
    cyclic: RefCell<HashSet<NodeId>>,
    consulted: RefCell<HashMap<NodeId, (Rc<Vec<NodeId>>, bool)>>,
    me: Weak<RaiseModel>,
}

impl RaiseModel {
    /// `Ps1RaiseModel(faults, world, calls, commands, defined, removed, constrained, control_flow,
    /// root)`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tree: &Ps1Tree,
        faults: Rc<FaultReach>,
        world: Option<Rc<WorldReach>>,
        calls: CallsFn,
        commands: CommandsFn,
        defined: DefinedFn,
        removed: NamesFn,
        constrained: NamesFn,
        control_flow: Rc<ControlFlowModel>,
        root: NodeId,
    ) -> Rc<RaiseModel> {
        let stamp = TreeStamp::new(tree, root);
        Rc::new_cyclic(|me| RaiseModel {
            faults,
            world,
            constrained,
            calls,
            commands,
            defined,
            removed,
            control_flow,
            stamp,
            assignment: RefCell::new(None),
            kinds: RefCell::new(HashMap::new()),
            summaries: RefCell::new(None),
            cyclic: RefCell::new(HashSet::new()),
            consulted: RefCell::new(HashMap::new()),
            me: me.clone(),
        })
    }

    /// `kinds`: what *point* may raise, judged where it stands; every kind once the tree has moved.
    pub fn kinds(&self, tree: &Ps1Tree, point: NodeId) -> ErrorKind {
        if self.moved(tree) {
            return EVERY_KIND;
        }
        if let Some(&found) = self.kinds.borrow().get(&point) {
            return found;
        }
        let found = point_raise_kinds(tree, point, point, self);
        self.kinds.borrow_mut().insert(point, found);
        found
    }

    /// `moved`.
    pub fn moved(&self, tree: &Ps1Tree) -> bool {
        self.stamp.moved(tree)
    }

    /// `cannot_fault`: whether evaluating *operand* cannot raise where *position* stands.
    pub fn cannot_fault(&self, tree: &Ps1Tree, operand: NodeId, position: NodeId) -> bool {
        self.cleared(tree, operand, position, &|tree, read| self.certainly_stored_before(tree, read))
    }

    /// `_cleared`.
    fn cleared(&self, tree: &Ps1Tree, operand: NodeId, position: NodeId, stored: &dyn Fn(&Ps1Tree, NodeId) -> bool) -> bool {
        if expression_cannot_fault(tree, operand, position, &self.faults, self.world.as_ref()) {
            return true;
        }
        let Some(world) = &self.world else { return false };
        if !world.closed_at(tree, position) {
            return false;
        }
        if self.stores_a_cleared_value(tree, operand, position, stored) {
            return true;
        }
        is_bare_variable_read(tree, operand) && stored(tree, operand)
    }

    /// `_stores_a_cleared_value`.
    fn stores_a_cleared_value(&self, tree: &Ps1Tree, operand: NodeId, position: NodeId, stored: &dyn Fn(&Ps1Tree, NodeId) -> bool) -> bool {
        let Ps1::AssignmentExpression { target, operator, value } = tree.kind(operand) else { return false };
        if operator != "=" {
            return false;
        }
        if !stores_without_fault(tree, *target, &(self.constrained)()) {
            return false;
        }
        match value {
            Some(value) => self.cleared(tree, *value, position, stored),
            None => false,
        }
    }

    /// `_certainly_stored_before`.
    fn certainly_stored_before(&self, tree: &Ps1Tree, read: NodeId) -> bool {
        let Ps1::Variable { name, .. } = tree.kind(read) else { return false };
        let removed = (self.removed)();
        if removed.contains(&pystr::lower(name)) {
            return false;
        }
        let known = self.assignment.borrow().clone();
        let assignment = match known {
            Some(assignment) => assignment,
            None => {
                let me = self.me.clone();
                let assignment = Rc::new(DefiniteAssignment::new(
                    self.control_flow.clone(),
                    Box::new(move |name: &str| removed.contains(name)),
                    Box::new(move |tree: &Ps1Tree, store: NodeId, stored: &dyn Fn(&Ps1Tree, NodeId) -> bool| {
                        me.upgrade().is_some_and(|model| model.completes(tree, store, stored))
                    }),
                ));
                *self.assignment.borrow_mut() = Some(assignment.clone());
                assignment
            }
        };
        assignment.assigned_before(tree, read)
    }

    /// `_completes`.
    fn completes(&self, tree: &Ps1Tree, store: NodeId, stored: &dyn Fn(&Ps1Tree, NodeId) -> bool) -> bool {
        self.cleared(tree, store, store, stored)
    }

    /// `handed_back`: what the bodies evaluating *operand* may run hand back to it.
    pub fn handed_back(&self, tree: &Ps1Tree, operand: NodeId) -> ErrorKind {
        let (bodies, unknown) = self.bodies_consulted(tree, operand);
        if unknown {
            return HANDED_BACK;
        }
        if bodies.is_empty() {
            return ErrorKind::NONE;
        }
        self.ensure_summaries(tree);
        let mut kinds = ErrorKind::NONE;
        for body in bodies.iter() {
            let found = self.summaries.borrow().as_ref().and_then(|table| table.get(body).copied()).unwrap_or(HANDED_BACK);
            kinds = kinds | found;
        }
        kinds
    }

    /// `is_recursive`.
    pub fn is_recursive(&self, tree: &Ps1Tree, body: NodeId) -> bool {
        self.ensure_summaries(tree);
        self.cyclic.borrow().contains(&body)
    }

    /// `bodies_run_by`: the bodies of the script *call* may run, or `None` where it may run one
    /// this cannot name.
    pub fn bodies_run_by(&self, tree: &Ps1Tree, call: NodeId) -> Option<Vec<NodeId>> {
        let Ps1::CommandInvocation { name, invocation_operator, .. } = tree.kind(call) else { return None };
        if let Some(block) = name.filter(|&n| matches!(tree.kind(n), Ps1::ScriptBlock { .. })) {
            return if invocation_operator == "&" || invocation_operator == "." { Some(vec![block]) } else { None };
        }
        if !(invocation_operator.is_empty() || invocation_operator == "&" || invocation_operator == ".") {
            return None;
        }
        let name = ast::get_command_name(tree, call)?;
        let calls: Rc<CallGraph> = (self.calls)();
        if !calls.is_readable() || !calls.keyword_definitions(&name).is_empty() {
            return None;
        }
        if (self.commands)().denotation(tree, call).kind != CommandKind::Function {
            return None;
        }
        let definitions = calls.definitions(&name);
        let bodies: Vec<NodeId> = definitions
            .iter()
            .filter_map(|&definition| match tree.kind(definition) {
                Ps1::FunctionDefinition { body, .. } => *body,
                _ => None,
            })
            .collect();
        if bodies.is_empty() || bodies.len() != definitions.len() {
            return None;
        }
        Some(bodies)
    }

    /// `raises_only_what_its_bodies_hand_back`.
    pub fn raises_only_what_its_bodies_hand_back(&self, tree: &Ps1Tree, operand: NodeId) -> bool {
        let Ps1::CommandInvocation { name, arguments, redirections, .. } = tree.kind(operand) else { return false };
        if !redirections.is_empty() || !arguments.is_empty() {
            return false;
        }
        let Some(bodies) = self.bodies_run_by(tree, operand).filter(|b| !b.is_empty()) else { return false };
        let named_block = name.is_some_and(|n| matches!(tree.kind(n), Ps1::ScriptBlock { .. }));
        if !named_block && !(self.defined)().contains(&operand) {
            return false;
        }
        bodies.iter().all(|&body| self.binds_without_fault(tree, body))
    }

    /// `binds_without_fault`: whether a call handing *body* no argument binds its parameters
    /// without fault.
    pub fn binds_without_fault(&self, tree: &Ps1Tree, body: NodeId) -> bool {
        let (param_block, dynamicparam_block) = match tree.kind(body) {
            Ps1::ScriptBlock { param_block, dynamicparam_block, .. } => (*param_block, *dynamicparam_block),
            _ => return false,
        };
        if dynamicparam_block.is_some() {
            return false;
        }
        let Some(block) = param_block else { return true };
        let Ps1::ParamBlock { attributes, parameters } = tree.kind(block) else { return true };
        if !attributes.is_empty() {
            return false;
        }
        for &parameter in parameters {
            let Ps1::ParameterDeclaration { attributes, default_value, .. } = tree.kind(parameter) else { continue };
            if attributes.iter().any(|&a| matches!(tree.kind(a), Ps1::Attribute { .. })) {
                return false;
            }
            match default_value {
                None => {
                    if !attributes.is_empty() {
                        return false;
                    }
                }
                Some(default) => {
                    if !is_fault_free(tree, Some(*default)) || bound_default_may_throw(tree, parameter) {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// `bodies_consulted`: the bodies evaluating *node* may run, and whether it may run one this
    /// cannot name.
    pub fn bodies_consulted(&self, tree: &Ps1Tree, node: NodeId) -> (Rc<Vec<NodeId>>, bool) {
        if let Some(found) = self.consulted.borrow().get(&node) {
            return found.clone();
        }
        let calls = (self.calls)();
        let mut stack: Vec<(NodeId, bool)> = vec![(node, false)];
        while let Some((current, expanded)) = stack.pop() {
            if self.consulted.borrow().contains_key(&current) {
                continue;
            }
            let children = tree.children(current);
            if !expanded {
                stack.push((current, true));
                let memo = self.consulted.borrow();
                stack.extend(
                    children
                        .iter()
                        .copied()
                        .filter(|&child| !matches!(tree.kind(child), Ps1::ScriptBlock { .. }) && !memo.contains_key(&child))
                        .map(|child| (child, false)),
                );
                continue;
            }
            let mut bodies: IndexSet<NodeId> = IndexSet::new();
            let mut unknown = false;
            let kind = tree.kind(current);
            if matches!(kind, Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. }) && calls.may_run_a_body(tree, current) {
                match self.bodies_run_by(tree, current) {
                    None => unknown = true,
                    Some(run) => bodies.extend(run),
                }
            }
            let handed = matches!(kind, Ps1::CommandInvocation { .. } | Ps1::CommandArgument { .. });
            for &child in &children {
                if matches!(tree.kind(child), Ps1::ScriptBlock { .. }) {
                    if handed {
                        bodies.insert(child);
                    }
                    continue;
                }
                let (below, below_unknown) = self.consulted.borrow()[&child].clone();
                bodies.extend(below.iter().copied());
                unknown = unknown || below_unknown;
            }
            self.consulted.borrow_mut().insert(current, (Rc::new(bodies.into_iter().collect()), unknown));
        }
        self.consulted.borrow()[&node].clone()
    }

    /// `_summary_table`: what every body hands back, computed once for the tree. The table is in
    /// place before it is filled.
    fn ensure_summaries(&self, tree: &Ps1Tree) {
        if self.summaries.borrow().is_some() {
            return;
        }
        *self.summaries.borrow_mut() = Some(HashMap::new());
        let mut graphs: IndexMap<NodeId, Rc<ControlFlowGraph>> = IndexMap::new();
        for graph in self.faults.control_flow().graphs().values() {
            graphs.insert(graph.owner, graph.clone());
        }
        let bodies: Vec<NodeId> = graphs.keys().copied().filter(|&owner| matches!(tree.kind(owner), Ps1::ScriptBlock { .. })).collect();
        let mut edges: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
        for &body in &bodies {
            let mut runs: IndexSet<NodeId> = IndexSet::new();
            let graph = &graphs[&body];
            for &cfg_node in graph.nodes() {
                let Some(point) = graph.element(cfg_node) else { continue };
                if matches!(tree.kind(point), Ps1::CatchClause { .. } | Ps1::TrapStatement { .. }) {
                    continue;
                }
                for operand in ast::point_operands(tree, point).unwrap_or_default() {
                    let (run, _) = self.bodies_consulted(tree, operand);
                    runs.extend(run.iter().copied());
                }
            }
            edges.insert(body, runs.into_iter().collect());
        }
        for component in strongly_connected(&bodies, &edges) {
            let first = component[0];
            let looped = edges.get(&first).is_some_and(|callees| callees.contains(&first));
            if component.len() > 1 || looped {
                for &body in &component {
                    if let Some(table) = self.summaries.borrow_mut().as_mut() {
                        table.insert(body, HANDED_BACK);
                    }
                    self.cyclic.borrow_mut().insert(body);
                }
                continue;
            }
            let found = match graphs.get(&first) {
                None => HANDED_BACK,
                Some(graph) => self.summarize(tree, first, &graph.clone()),
            };
            if let Some(table) = self.summaries.borrow_mut().as_mut() {
                table.insert(first, found);
            }
        }
    }

    /// `_summarize`: what *body*, whose graph is *graph*, hands back to whatever runs it.
    fn summarize(&self, tree: &Ps1Tree, body: NodeId, graph: &ControlFlowGraph) -> ErrorKind {
        let mut kinds = ErrorKind::NONE;
        if !matches!(tree.kind(body), Ps1::ScriptBlock { .. }) || !self.binds_without_fault(tree, body) {
            kinds = kinds | HANDED_BACK;
        }
        let evaluation = self.faults.dispatch().evaluation();
        for &cfg_node in graph.nodes() {
            let Some(point) = graph.element(cfg_node) else { continue };
            if matches!(tree.kind(point), Ps1::CatchClause { .. } | Ps1::TrapStatement { .. }) {
                continue;
            }
            let raised = self.kinds(tree, point);
            if !raised.any() {
                continue;
            }
            let unguarded = evaluation.fate(tree, point, raised, Some(false));
            let guarded = evaluation.fate(tree, point, raised, Some(true));
            let (Some(unguarded), Some(guarded)) = (unguarded, guarded) else {
                kinds = kinds | HANDED_BACK;
                continue;
            };
            let leaving = unguarded.to_caller | guarded.to_caller;
            if (leaving & ErrorKind::STATEMENT).any() || unguarded != guarded {
                kinds = kinds | ErrorKind::CALLED;
            }
            kinds = kinds | (leaving & (ErrorKind::THROWN | ErrorKind::MARKED));
        }
        kinds
    }
}

impl RaiseVerdicts for RaiseModel {
    fn kinds(&self, tree: &Ps1Tree, point: NodeId) -> ErrorKind {
        RaiseModel::kinds(self, tree, point)
    }

    fn bodies_run_by(&self, tree: &Ps1Tree, call: NodeId) -> Option<Vec<NodeId>> {
        RaiseModel::bodies_run_by(self, tree, call)
    }

    fn bodies_consulted(&self, tree: &Ps1Tree, node: NodeId) -> (Rc<Vec<NodeId>>, bool) {
        RaiseModel::bodies_consulted(self, tree, node)
    }

    fn is_recursive(&self, tree: &Ps1Tree, body: NodeId) -> bool {
        RaiseModel::is_recursive(self, tree, body)
    }
}
