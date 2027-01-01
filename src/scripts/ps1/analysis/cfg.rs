//! PowerShell's contribution to the shared control-flow substrate: a port of
//! `refinery.lib.scripts.ps1.analysis.cfg`.
//!
//! The builder of the reference (`_Builder`, and `_RoutingBuilder` that asks the dispatch
//! evaluator where an error goes) is one struct, [`Builder`], whose `routing` field holds the
//! dispatch where the reference builds a `_RoutingBuilder`. It implements
//! [`CfgBuilder`](crate::scripts::base::analysis::cfg::CfgBuilder) and calls the `base_*` method
//! where the reference calls `super()`.
//!
//! - `Ps1ReportNode` is a plain graph node that joins `nodes` only once something reaches it; the
//!   statement it carries on after is kept beside the graphs ([`ControlFlowModel::report_of`]).
//! - `Ps1TrapSet` is [`TrapSet`]; while the graphs are built the sets live in a shared arena and
//!   the model hands out `Rc`s of them. `TrapSet::graph` is the serial of the graph
//!   ([`ControlFlowGraph::serial`]).
//! - `trap_dispositions(node)` of the reference is a memo that reads the disposition of a `trap`
//!   on first use. The dispatch evaluator reads it through a callable that only sees `&Ps1Tree`,
//!   while building a `trap` body needs the frame budget of `&mut Ps1Tree`; so
//!   [`trap_dispositions`] reads every `trap` of the tree at once, into the memo the callable
//!   reads. The answers are the same; only when they are computed differs.
//! - [`dispatch_for`] and [`trap_dispositions`] keep their memo as a stash on the root, as
//!   [`super::session`] does.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::scripts::base::analysis::cfg::{
    build_control_flow, Apart, ArmFlow, BuilderState, CfgBuilder, CfgNode, ControlFlowGraph, ControlFlowModel as BaseModel, Flow, Graphs,
};
use crate::scripts::base::NodeId;
use crate::scripts::ps1::ast;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::dataflow::FlowGraphs;
use super::dispatch::{preferences_of, CallSites, Dispatch, Dispositions, ErrorKind, EVERY_KIND};
use super::handlers::{carries_on, declared_traps, handler_acts, swallows_every_error, TrapDisposition, TrapSelection};
use super::session::session_of_mut;
use super::values::point_is_fault_free;

/// `FUNCTION_NODES`: whether `kind` owns a control-flow graph of its own (a script block).
pub fn is_function_node(kind: &Ps1) -> bool {
    matches!(kind, Ps1::ScriptBlock { .. })
}

/// `DEFERRED_NODES`: whether the content of `kind` runs at a time of its own and outside every
/// body a graph is drawn for (a class property).
pub fn is_deferred_node(kind: &Ps1) -> bool {
    matches!(kind, Ps1::PropertyMember { .. })
}

/// `_runs_apart`: whether `part` of `holder` runs at a time of its own.
pub fn runs_apart(tree: &Ps1Tree, holder: NodeId, _part: NodeId) -> bool {
    let kind = tree.kind(holder);
    is_function_node(kind) || is_deferred_node(kind)
}

/// `_owns_a_graph`: whether a graph is drawn for `node`.
pub fn owns_a_graph(tree: &Ps1Tree, node: NodeId) -> bool {
    is_function_node(tree.kind(node))
}

/// `_jump_label`: the label a `break` or `continue` names, where it is a static string.
fn jump_label(tree: &mut Ps1Tree, statement: NodeId) -> Option<String> {
    let label = tree.kind(statement).jump_label().flatten()?;
    ast::string_value(tree, Some(label))
}

/// `_construct_label`: the label a loop or `switch` declares, without the `:` the lexer keeps.
fn construct_label(label: Option<&str>) -> Option<String> {
    label.map(|label| label.strip_prefix(':').unwrap_or(label).to_string())
}

/// `Ps1TrapSet`: the `trap` statements one block declares, as the builder wired them.
#[derive(Clone, Debug)]
pub struct TrapSet {
    /// The `Ps1TrapSelection` the set is.
    pub selection: TrapSelection,
    /// The node holding the block.
    pub owner: NodeId,
    /// The serial of the graph the set was wired into.
    pub graph: u32,
    pub statements: Vec<NodeId>,
    pub entries: IndexMap<NodeId, CfgNode>,
    pub chain: Vec<CfgNode>,
    pub dispositions: IndexMap<NodeId, TrapDisposition>,
    pub slots: IndexMap<NodeId, CfgNode>,
    pub completions: IndexMap<NodeId, Vec<CfgNode>>,
    pub outward: Option<CfgNode>,
}

impl TrapSet {
    /// `entry(trap)`.
    pub fn entry(&self, trap: NodeId) -> CfgNode {
        self.entries[&trap]
    }

    /// `disposition(trap)`.
    pub fn disposition(&self, trap: NodeId) -> TrapDisposition {
        self.dispositions[&trap]
    }

    /// `members` of the selection.
    pub fn members(&self) -> &[NodeId] {
        &self.selection.members
    }

    /// `selectable` of the selection.
    pub fn selectable(&self) -> &[NodeId] {
        &self.selection.selectable
    }
}

/// What the builders of one script share: the `trap` sets by `trap` (`trap_sets`), and the
/// statement each report node carries on after.
#[derive(Default)]
struct Shared {
    sets: Vec<TrapSet>,
    by_trap: IndexMap<NodeId, usize>,
    reports: HashMap<CfgNode, NodeId>,
}

/// `_ReportFrame`.
struct ReportFrame {
    statement: NodeId,
    node: Option<CfgNode>,
    named: bool,
}

/// `_TrapBody`.
#[derive(Default)]
struct TrapBody {
    resumes: Vec<CfgNode>,
    rethrows: bool,
}

/// `_runs_per_input`: the statements `owner` runs once per pipeline object, named by the block
/// holding them (`Some(block)`), or `None` for the body of a `filter` (`owner.body`).
fn runs_per_input(tree: &Ps1Tree, owner: NodeId) -> Option<Option<NodeId>> {
    let code = tree.kind(owner).code()?;
    if let Some(process) = code.process_block {
        return Some(Some(process));
    }
    let definition = tree.parent(owner)?;
    match tree.kind(definition) {
        Ps1::FunctionDefinition { is_filter: true, body: Some(body), .. } if *body == owner => Some(None),
        _ => None,
    }
}

/// `_TrapHolders`: which nodes hold a `trap` outside a script block.
#[derive(Default)]
struct TrapHolders {
    scanned: HashSet<NodeId>,
    holders: HashSet<NodeId>,
}

impl TrapHolders {
    fn holds_a_trap(&mut self, tree: &Ps1Tree, statement: NodeId) -> bool {
        let mut stack = vec![statement];
        while let Some(node) = stack.pop() {
            if !self.scanned.insert(node) {
                continue;
            }
            if matches!(tree.kind(node), Ps1::TrapStatement { .. }) {
                let mut cursor = Some(node);
                while let Some(current) = cursor {
                    if matches!(tree.kind(current), Ps1::ScriptBlock { .. }) || self.holders.contains(&current) {
                        break;
                    }
                    self.holders.insert(current);
                    cursor = tree.parent(current);
                }
            }
            stack.extend(tree.children(node).into_iter().filter(|&child| !matches!(tree.kind(child), Ps1::ScriptBlock { .. })));
        }
        self.holders.contains(&statement)
    }
}

/// `_descended_bodies`: the statement lists of the outermost `$( )` and `@( )` in the expression
/// tree of `statement`, in source order.
fn descended_bodies(tree: &mut Ps1Tree, statement: NodeId) -> Vec<Vec<NodeId>> {
    fn collect(tree: &mut Ps1Tree, node: NodeId, bodies: &mut Vec<Vec<NodeId>>) {
        if !tree.enter(1) {
            return;
        }
        for child in tree.children(node) {
            let kind = tree.kind(child);
            if matches!(kind, Ps1::ScriptBlock { .. }) {
                continue;
            }
            if ast::is_statement_list_expression(kind) {
                bodies.push(kind.body_list().unwrap_or(&[]).to_vec());
                continue;
            }
            collect(tree, child, bodies);
        }
        tree.leave(1);
    }
    let mut bodies = Vec::new();
    if tree.enter(1) {
        collect(tree, statement, &mut bodies);
        tree.leave(1);
    }
    bodies
}

/// Where the builder reads how the body of a `trap` ends: the memo of [`trap_disposition`] for a
/// builder of a `trap` body, and the dispatch evaluator for a builder of a graph.
#[derive(Clone)]
enum DispositionSource {
    Memo(Rc<RefCell<HashMap<NodeId, TrapDisposition>>>),
    Dispatch(Rc<Dispatch>),
}

/// `_Builder` and `_RoutingBuilder`: the structure of one body.
pub struct Builder {
    state: BuilderState,
    trap_body: Option<usize>,
    trap_bodies: Vec<TrapBody>,
    descend: bool,
    shared: Rc<RefCell<Shared>>,
    dispositions: DispositionSource,
    /// The dispatch of a `_RoutingBuilder`.
    routing: Option<Rc<Dispatch>>,
    open_sets: Vec<usize>,
    frames: Vec<ReportFrame>,
    trap_holders: TrapHolders,
}

impl Builder {
    fn new(owner: NodeId, dispositions: DispositionSource, routing: Option<Rc<Dispatch>>, descend: bool, shared: Rc<RefCell<Shared>>) -> Builder {
        Builder {
            state: BuilderState::new(owner),
            trap_body: None,
            trap_bodies: Vec::new(),
            descend,
            shared,
            dispositions,
            routing,
            open_sets: Vec::new(),
            frames: Vec::new(),
            trap_holders: TrapHolders::default(),
        }
    }

    /// `_RoutingBuilder(owner, dispatch, descend, trap_sets)`.
    fn routing(owner: NodeId, dispatch: Rc<Dispatch>, descend: bool, shared: Rc<RefCell<Shared>>) -> Builder {
        Builder::new(owner, DispositionSource::Dispatch(dispatch.clone()), Some(dispatch), descend, shared)
    }

    fn new_trap_body(&mut self) -> usize {
        self.trap_bodies.push(TrapBody::default());
        self.trap_bodies.len() - 1
    }

    fn is_report(&self, node: CfgNode) -> bool {
        self.shared.borrow().reports.contains_key(&node)
    }

    /// `self._dispositions(trap)`.
    fn disposition(&mut self, tree: &mut Ps1Tree, trap: NodeId) -> TrapDisposition {
        match self.dispositions.clone() {
            DispositionSource::Memo(memo) => trap_disposition(tree, trap, &memo),
            DispositionSource::Dispatch(dispatch) => dispatch.disposition(tree, trap),
        }
    }

    /// `disposition_of`: build the body of `trap` as the whole of this graph and read how it ends.
    fn disposition_of(&mut self, tree: &mut Ps1Tree, trap: NodeId) -> TrapDisposition {
        if !tree.enter(1) {
            return TrapDisposition::NONE;
        }
        let exit = self.state.cfg.exit;
        let entry = self.state.cfg.entry;
        self.state.handlers.push(exit);
        let built = self.new_trap_body();
        self.trap_body = Some(built);
        let mut disposition = TrapDisposition::NONE;
        let body = match tree.kind(trap) {
            Ps1::TrapStatement { body, .. } => *body,
            _ => None,
        };
        if !self.body(tree, body, vec![entry]).is_empty() {
            disposition |= TrapDisposition::FALLS_THROUGH;
        }
        if !self.trap_bodies[built].resumes.is_empty() {
            disposition |= TrapDisposition::RESUMES;
        }
        if self.trap_bodies[built].rethrows {
            disposition |= TrapDisposition::RETHROWS;
        }
        tree.leave(1);
        disposition
    }

    /// `may_fail`: whether the point `element` stands for may raise an error.
    ///
    /// Counts its own frame and that of `point_is_fault_free`; the value layer below it counts
    /// none (its recursion is bounded by the expression, and its depth depends on the memo of
    /// `evaluate` in the reference).
    fn may_fail(tree: &mut Ps1Tree, element: NodeId) -> bool {
        if matches!(tree.kind(element), Ps1::ForEachLoop { .. }) {
            let _ = tree.probe(1);
            return true;
        }
        let _ = tree.probe(2);
        !point_is_fault_free(tree, element)
    }

    /// `lets_past`: whether the set may hand an error it is offered on.
    fn lets_past(&mut self, tree: &mut Ps1Tree, set: usize) -> bool {
        let _ = tree.probe(1);
        match &self.routing {
            None => true,
            Some(dispatch) => {
                let owner = self.shared.borrow().sets[set].owner;
                dispatch.lets_past(tree, owner)
            }
        }
    }

    /// `throw`.
    fn throw(&mut self, tree: &mut Ps1Tree, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let result = match self.routing.clone() {
            None => self.terminate(tree, statement, frontier, true),
            Some(dispatch) => {
                let handler = self.state.handlers.last().copied();
                if handler.is_some_and(|handler| !self.is_report(handler)) {
                    // `super().throw(...)`
                    let result = if tree.enter(1) {
                        let result = self.terminate(tree, statement, frontier, true);
                        tree.leave(1);
                        result
                    } else {
                        Vec::new()
                    };
                    tree.leave(1);
                    return result;
                }
                let node = self.node(tree, statement);
                self.link(tree, &frontier, node);
                let exit = self.state.cfg.exit;
                match dispatch.fate_under_any_caller(tree, statement, ErrorKind::THROWN) {
                    None => {
                        self.exceptional_edge(tree, node, exit);
                        Vec::new()
                    }
                    Some(fate) => {
                        if let Some(handler) = handler {
                            let carries = self.shared.borrow().reports.get(&handler).copied();
                            if carries.is_some_and(|after| fate.carried.contains(&after)) {
                                self.exceptional_edge(tree, node, handler);
                            }
                        }
                        if fate.leaves() {
                            self.exceptional_edge(tree, node, exit);
                        }
                        if fate.carried.contains(&statement) {
                            vec![node]
                        } else {
                            Vec::new()
                        }
                    }
                }
            }
        };
        tree.leave(1);
        result
    }

    /// `reenter`: join the points of the bodies of a set to the set where an error raised in a
    /// `trap` body may be offered to it again.
    fn reenter(&mut self, tree: &mut Ps1Tree, set: usize, bodies: &[CfgNode]) {
        let entered = tree.enter(1);
        if let Some(dispatch) = self.routing.clone() {
            let (owner, entry, members) = {
                let shared = self.shared.borrow();
                let trap_set = &shared.sets[set];
                (trap_set.owner, trap_set.chain[0], trap_set.selection.members.clone())
            };
            if dispatch.traps_run_inside_a_try(tree, owner) {
                for &node in bodies {
                    let Some(element) = self.state.cfg.element(node) else {
                        continue;
                    };
                    if !matches!(tree.kind(element), Ps1::ThrowStatement { .. }) && !Builder::may_fail(tree, element) {
                        continue;
                    }
                    let fate = dispatch.fate_under_any_caller(tree, element, EVERY_KIND);
                    let offered = match &fate {
                        None => true,
                        Some(fate) => members.iter().any(|member| fate.trapped.contains(member)),
                    };
                    if offered {
                        self.exceptional_edge(tree, node, entry);
                    }
                }
            }
        }
        if entered {
            tree.leave(1);
        }
    }

    /// `_outward`: what guards a `trap` set being closed.
    fn outward(&mut self, tree: &mut Ps1Tree) -> CfgNode {
        let entered = tree.enter(1);
        let outward = self.unwinding(tree);
        for frame in &mut self.frames {
            if frame.node == Some(outward) {
                frame.named = true;
            }
        }
        if entered {
            tree.leave(1);
        }
        outward
    }

    /// `_resumable_sequence`.
    fn resumable_sequence(&mut self, tree: &mut Ps1Tree, statements: &[NodeId], frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let set = *self.open_sets.last().expect("an open trap set");
        let mut frontier = frontier;
        for &statement in statements {
            let built = self.member(tree, statement, frontier);
            let slot = self.state.resumptions.last().and_then(|frame| frame.slot);
            {
                let mut shared = self.shared.borrow_mut();
                let trap_set = &mut shared.sets[set];
                trap_set.completions.insert(statement, built.clone());
                if let Some(slot) = slot {
                    trap_set.slots.insert(statement, slot);
                }
            }
            frontier = self.resume_past(tree, built);
            if tree.failed() {
                break;
            }
        }
        tree.leave(1);
        frontier
    }

    /// The statement blocks `owner` runs, in the order it runs them, each with the block node
    /// holding it (`None` for `owner.body`).
    fn body_block_sources(tree: &Ps1Tree, owner: NodeId) -> Vec<(Option<NodeId>, Vec<NodeId>)> {
        let Some(code) = tree.kind(owner).code() else {
            return Vec::new();
        };
        let dynamic = code.dynamicparam_block;
        let mut blocks = ast::get_named_blocks(tree, owner);
        // `sorted(..., key=lambda block: block is not owner.dynamicparam_block)` is stable.
        blocks.sort_by_key(|&block| Some(block) != dynamic);
        let mut out: Vec<(Option<NodeId>, Vec<NodeId>)> =
            blocks.into_iter().map(|block| (Some(block), tree.kind(block).body_list().unwrap_or(&[]).to_vec())).collect();
        out.push((None, code.body.to_vec()));
        out
    }

    /// `_descend_statement`.
    fn descend_statement(&mut self, tree: &mut Ps1Tree, statement: NodeId, frontier: Vec<CfgNode>) -> Option<Vec<CfgNode>> {
        if !tree.enter(1) {
            return Some(Vec::new());
        }
        let bodies = descended_bodies(tree, statement);
        if bodies.is_empty() {
            tree.leave(1);
            return None;
        }
        let mut frontier = frontier;
        for body in bodies {
            frontier = self.block(tree, &body, frontier);
        }
        let node = self.node(tree, statement);
        self.link(tree, &frontier, node);
        tree.leave(1);
        Some(vec![node])
    }

    /// `_resume`: a `continue` inside a `trap` body.
    fn resume(&mut self, tree: &mut Ps1Tree, body: usize, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        let entered = tree.enter(1);
        let node = self.node(tree, statement);
        self.link(tree, &frontier, node);
        self.trap_bodies[body].resumes.push(node);
        if entered {
            tree.leave(1);
        }
        Vec::new()
    }

    /// `_if`.
    fn if_statement(&mut self, tree: &mut Ps1Tree, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let (clauses, otherwise) = match tree.kind(statement) {
            Ps1::IfStatement { clauses, else_block } => (clauses.clone(), *else_block),
            _ => (Vec::new(), None),
        };
        let result = if clauses.is_empty() {
            self.opaque(tree, statement, frontier)
        } else {
            let chain: Vec<(NodeId, Option<NodeId>)> = clauses
                .iter()
                .enumerate()
                .map(|(index, clause)| (if index == 0 { statement } else { clause.condition.unwrap_or(statement) }, clause.body))
                .collect();
            self.branch_chain(tree, &chain, otherwise, frontier)
        };
        tree.leave(1);
        result
    }

    /// `_switch`.
    fn switch(&mut self, tree: &mut Ps1Tree, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let (arms, label) = match tree.kind(statement) {
            Ps1::SwitchStatement { clauses, label, .. } => {
                (clauses.iter().map(|clause| clause.body.into_iter().collect::<Vec<_>>()).collect::<Vec<_>>(), construct_label(label.as_deref()))
            }
            _ => (Vec::new(), None),
        };
        self.park_label(tree, &[label.as_deref()]);
        let result = self.dispatch(tree, statement, &arms, frontier, ArmFlow::Cumulative, false, true);
        tree.leave(1);
        result
    }

    /// `_try`.
    fn try_statement(&mut self, tree: &mut Ps1Tree, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let (block, clauses, finalizer) = match tree.kind(statement) {
            Ps1::TryCatchFinally { try_block, catch_clauses, finally_block } => (*try_block, catch_clauses.clone(), *finally_block),
            _ => (None, Vec::new(), None),
        };
        let handlers: Vec<(NodeId, Option<NodeId>)> = clauses
            .iter()
            .map(|&clause| {
                let body = match tree.kind(clause) {
                    Ps1::CatchClause { body, .. } => *body,
                    _ => None,
                };
                (clause, body)
            })
            .collect();
        let finalizer_body: Vec<NodeId> = finalizer.into_iter().collect();
        let escapes = !swallows_every_error(tree, statement);
        let result = self.guarded(tree, block, &handlers, finalizer, &finalizer_body, frontier, escapes);
        tree.leave(1);
        result
    }

    /// `draw`, with the block that runs once per pipeline object looped.
    fn draw_blocks(&mut self, tree: &mut Ps1Tree) {
        if !tree.enter(1) {
            return;
        }
        let owner = self.state.cfg.owner;
        let repeated = runs_per_input(tree, owner);
        let mut frontier = vec![self.state.cfg.entry];
        for (source, statements) in Builder::body_block_sources(tree, owner) {
            if repeated.is_some_and(|repeated| repeated == source) {
                let head = self.synthetic_node(tree);
                self.link(tree, &frontier, head);
                let exits = self.block(tree, &statements, vec![head]);
                self.link(tree, &exits, head);
                frontier = vec![head];
            } else {
                frontier = self.block(tree, &statements, frontier);
            }
        }
        let exit = self.state.cfg.exit;
        self.link(tree, &frontier, exit);
        tree.leave(1);
    }

    /// `block`: one statement block, with every `trap` it declares installed over the whole of it.
    fn trap_block(&mut self, tree: &mut Ps1Tree, statements: &[NodeId], frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let traps = declared_traps(tree, statements);
        if traps.is_empty() {
            let exits = self.sequence(tree, statements, frontier);
            tree.leave(1);
            return exits;
        }
        let mut entries: IndexMap<NodeId, CfgNode> = IndexMap::new();
        for &trap in &traps {
            let node = self.detached_node(tree, trap);
            entries.insert(trap, node);
        }
        let _ = tree.probe(2); // `Ps1TrapSet.__init__` and the selection
        let selection = TrapSelection::new(tree, &traps);
        let Some(owner) = tree.parent(traps[0]) else {
            tree.fail_with(crate::error::Error::Value("a trap set stands in no statement list".into()));
            tree.leave(1);
            return Vec::new();
        };
        let chain: Vec<CfgNode> = selection.selectable.iter().map(|trap| entries[trap]).collect();
        let set = {
            let mut shared = self.shared.borrow_mut();
            shared.sets.push(TrapSet {
                selection: selection.clone(),
                owner,
                graph: self.state.cfg.serial(),
                statements: statements.to_vec(),
                entries: entries.clone(),
                chain: chain.clone(),
                dispositions: IndexMap::new(),
                slots: IndexMap::new(),
                completions: IndexMap::new(),
                outward: None,
            });
            let set = shared.sets.len() - 1;
            for &trap in &traps {
                shared.by_trap.insert(trap, set);
            }
            set
        };
        for pair in chain.windows(2) {
            self.exceptional_edge(tree, pair[0], pair[1]);
        }
        let mut handling: Vec<CfgNode> = entries.values().copied().collect();
        let mut resumes: Vec<CfgNode> = Vec::new();
        let enclosing = self.trap_body;
        let outer_targets = std::mem::take(&mut self.state.targets);
        let outer_labels = std::mem::take(&mut self.state.pending_labels);
        let escape = self.escape(tree);
        self.state.handlers.push(escape);
        for &trap in &traps {
            let built = self.new_trap_body();
            self.trap_body = Some(built);
            let body_from = self.state.cfg.nodes().len();
            let body = match tree.kind(trap) {
                Ps1::TrapStatement { body, .. } => *body,
                _ => None,
            };
            let falls_through = self.body(tree, body, vec![entries[&trap]]);
            handling.extend_from_slice(&self.state.cfg.nodes()[body_from..]);
            let disposition = self.disposition(tree, trap);
            self.shared.borrow_mut().sets[set].dispositions.insert(trap, disposition);
            if selection.is_selectable(trap) {
                resumes.extend(falls_through);
                resumes.extend(self.trap_bodies[built].resumes.iter().copied());
            }
        }
        self.reenter(tree, set, &handling[entries.len()..]);
        self.state.handlers.pop();
        self.trap_body = enclosing;
        self.state.targets = outer_targets;
        self.state.pending_labels = outer_labels;
        let outward = self.outward(tree);
        self.shared.borrow_mut().sets[set].outward = Some(outward);
        let escapes = self.lets_past(tree, set);
        self.close_handler_set(tree, &chain, escapes, None);
        self.state.handlers.push(chain[0]);
        let exits = if resumes.is_empty() {
            self.sequence(tree, statements, frontier)
        } else {
            self.mark_hub_bound(tree, &handling);
            self.open_sets.push(set);
            let mut inert = !selection.selectable.iter().any(|&trap| handler_acts(tree, trap));
            if inert {
                for &statement in statements {
                    if matches!(tree.kind(statement), Ps1::TrapStatement { .. }) {
                        continue;
                    }
                    if self.trap_holders.holds_a_trap(tree, statement) {
                        inert = false;
                        break;
                    }
                }
            }
            let resumes = if inert { Vec::new() } else { resumes };
            let exits = self.with_resumption(tree, &resumes, |builder, tree| builder.resumable_sequence(tree, statements, frontier));
            self.open_sets.pop();
            exits
        };
        self.state.handlers.pop();
        tree.leave(1);
        exits
    }
}

impl CfgBuilder<Ps1> for Builder {
    fn state(&mut self) -> &mut BuilderState {
        &mut self.state
    }

    fn state_ref(&self) -> &BuilderState {
        &self.state
    }

    fn body_blocks(&mut self, tree: &mut Ps1Tree, owner: NodeId) -> Vec<Vec<NodeId>> {
        let _ = tree.probe(1);
        Builder::body_block_sources(tree, owner).into_iter().map(|(_, statements)| statements).collect()
    }

    fn draw(&mut self, tree: &mut Ps1Tree) {
        self.draw_blocks(tree)
    }

    fn block(&mut self, tree: &mut Ps1Tree, statements: &[NodeId], frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        self.trap_block(tree, statements, frontier)
    }

    /// `escape`: where nothing is in force, the report node of the statement being built.
    fn escape(&mut self, tree: &mut Ps1Tree) -> CfgNode {
        let entered = tree.enter(1);
        let result = if !self.state.handlers.is_empty() || self.frames.is_empty() {
            self.unwinding(tree)
        } else {
            let frame = self.frames.last().expect("a frame");
            match frame.node {
                Some(node) => node,
                None => {
                    let _ = tree.probe(1); // `Ps1ReportNode.__init__`
                    let statement = frame.statement;
                    let node = self.state.cfg.create_node(None);
                    self.shared.borrow_mut().reports.insert(node, statement);
                    self.frames.last_mut().expect("a frame").node = Some(node);
                    node
                }
            }
        };
        if entered {
            tree.leave(1);
        }
        result
    }

    /// `handler_body_guard`: a `catch` body is guarded where its `try` stands.
    fn handler_body_guard(&mut self, tree: &mut Ps1Tree) -> Option<CfgNode> {
        let entered = tree.enter(1);
        let guard = self.escape(tree);
        if entered {
            tree.leave(1);
        }
        Some(guard)
    }

    /// `member`: a statement of a block, with its report frame open where nothing is in force.
    fn member(&mut self, tree: &mut Ps1Tree, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        if !self.state.handlers.is_empty() {
            let exits = self.base_member(tree, statement, frontier);
            tree.leave(1);
            return exits;
        }
        self.frames.push(ReportFrame { statement, node: None, named: false });
        let mut exits = self.base_member(tree, statement, frontier);
        let frame = self.frames.pop().expect("the frame pushed");
        if let Some(report) = frame.node {
            if !self.state.cfg.predecessors(report).is_empty() || frame.named {
                self.state.cfg.append_node(report);
                let exit = self.state.cfg.exit;
                self.exceptional_edge(tree, report, exit);
                exits.push(report);
            }
        }
        tree.leave(1);
        exits
    }

    /// `offers`: only a point that may fail is joined to a report node.
    fn offers(&mut self, tree: &mut Ps1Tree, element: NodeId, target: CfgNode) -> bool {
        let _ = tree.probe(1);
        !self.is_report(target) || Builder::may_fail(tree, element)
    }

    fn statement(&mut self, tree: &mut Ps1Tree, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let kind = tree.kind(statement);
        if let Ps1::Block { body } = kind {
            let body = body.clone();
            let exits = self.block(tree, &body, frontier);
            tree.leave(1);
            return exits;
        }
        if kind.is_loop() {
            let label = construct_label(kind.loop_label());
            self.park_label(tree, &[label.as_deref()]);
        }
        let exits = match tree.kind(statement).clone() {
            Ps1::IfStatement { .. } => self.if_statement(tree, statement, frontier),
            Ps1::WhileLoop { body, .. } => self.loop_head_tested(tree, statement, body, frontier),
            Ps1::DoLoop { body, .. } => self.loop_tail_tested(tree, statement, body, frontier),
            Ps1::ForLoop { initializer, condition, iterator, body, .. } => self.loop_counted(tree, initializer, condition, iterator, body, frontier),
            Ps1::ForEachLoop { body, .. } => self.loop_head_tested(tree, statement, body, frontier),
            Ps1::SwitchStatement { .. } => self.switch(tree, statement, frontier),
            Ps1::TryCatchFinally { .. } => self.try_statement(tree, statement, frontier),
            Ps1::TrapStatement { .. } => frontier,
            Ps1::ExitStatement { .. } => self.terminate(tree, statement, frontier, false),
            Ps1::ThrowStatement { .. } => self.throw(tree, statement, frontier),
            Ps1::ReturnStatement { .. } => self.terminate(tree, statement, frontier, false),
            Ps1::BreakStatement { .. } => {
                let label = jump_label(tree, statement);
                if let Some(body) = self.trap_body {
                    if !self.has_break_target(tree, label.as_deref()) {
                        self.trap_bodies[body].rethrows = true;
                    }
                }
                self.jump_out(tree, statement, label.as_deref(), frontier)
            }
            Ps1::ContinueStatement { .. } => {
                let label = jump_label(tree, statement);
                let trap_body = self.trap_body;
                let resuming = match trap_body {
                    Some(_) => !self.has_continue_target(tree, label.as_deref()),
                    None => false,
                };
                match trap_body {
                    Some(body) if resuming => self.resume(tree, body, statement, frontier),
                    _ => self.jump_back(tree, statement, label.as_deref(), frontier),
                }
            }
            _ => {
                let descended = if self.descend { self.descend_statement(tree, statement, frontier.clone()) } else { None };
                match descended {
                    Some(exits) => exits,
                    None => self.opaque(tree, statement, frontier),
                }
            }
        };
        tree.leave(1);
        exits
    }
}

/// The `trap` sets of a tree computed by [`trap_dispositions`], kept on its root.
struct KeptDispositions {
    version: u64,
    memo: Rc<RefCell<HashMap<NodeId, TrapDisposition>>>,
}

const DISPOSITIONS_STASH: &str = "ps1.analysis.cfg.dispositions";

/// `trap_disposition`: what running the body of `trap` may do with the error it took, read off the
/// body built on its own; `memo` holds the answers given so far for the tree.
pub fn trap_disposition(tree: &mut Ps1Tree, trap: NodeId, memo: &Rc<RefCell<HashMap<NodeId, TrapDisposition>>>) -> TrapDisposition {
    if let Some(&found) = memo.borrow().get(&trap) {
        return found;
    }
    if !tree.enter(1) {
        return TrapDisposition::NONE;
    }
    let mut builder = Builder::new(trap, DispositionSource::Memo(memo.clone()), None, true, Rc::new(RefCell::new(Shared::default())));
    let found = builder.disposition_of(tree, trap);
    memo.borrow_mut().insert(trap, found);
    tree.leave(1);
    found
}

/// The memo of `trap_dispositions` for the tree `node` stands in, with every `trap` of it read.
fn disposition_memo(tree: &mut Ps1Tree, node: NodeId) -> Rc<RefCell<HashMap<NodeId, TrapDisposition>>> {
    let root = tree.tree_root(node);
    let version = tree.tree_version(root);
    if let Some(kept) = tree.stash(root, DISPOSITIONS_STASH) {
        if let Ok(kept) = kept.downcast::<KeptDispositions>() {
            if kept.version == version {
                return kept.memo.clone();
            }
        }
    }
    let memo = Rc::new(RefCell::new(HashMap::new()));
    for candidate in tree.walk(root) {
        if tree.failed() {
            break;
        }
        if matches!(tree.kind(candidate), Ps1::TrapStatement { .. }) {
            trap_disposition(tree, candidate, &memo);
        }
    }
    tree.set_stash(root, DISPOSITIONS_STASH, Rc::new(KeptDispositions { version, memo: memo.clone() }));
    memo
}

/// `trap_dispositions`: how the body of each `trap` of the tree `node` stands in ends, each read
/// once for as long as the tree stays as it is. A `trap` the tree did not hold when it was read
/// is answered [`TrapDisposition::NONE`].
pub fn trap_dispositions(tree: &mut Ps1Tree, node: NodeId) -> Dispositions {
    let memo = disposition_memo(tree, node);
    Rc::new(move |_tree: &Ps1Tree, trap: NodeId| memo.borrow().get(&trap).copied().unwrap_or(TrapDisposition::NONE))
}

/// `list_may_carry_on`: whether `statements` declares a `trap` set that may carry the run on after
/// one of its statements.
pub fn list_may_carry_on(tree: &mut Ps1Tree, statements: &[NodeId]) -> bool {
    let traps = declared_traps(tree, statements);
    if traps.is_empty() {
        return false;
    }
    let memo = disposition_memo(tree, traps[0]);
    let selection = TrapSelection::new(tree, &traps);
    selection.selectable.iter().any(|&trap| carries_on(trap_disposition(tree, trap, &memo)))
}

/// `dispatch_for`: the dispatch of the script `root` stands in, under the error preferences its
/// session may hold.
pub fn dispatch_for(tree: &mut Ps1Tree, root: NodeId, sites: Option<Rc<dyn CallSites>>) -> Dispatch {
    let session = session_of_mut(tree, root);
    let called = session.silenced || session.silenced_by_a_call;
    let dispositions = trap_dispositions(tree, root);
    Dispatch::new(preferences_of(session.stops, session.silenced), preferences_of(session.stops, called), dispositions, sites)
}

/// `_build`, under the frame of the public function that called it (`entry`).
fn build(tree: &mut Ps1Tree, root: NodeId, descend: bool, shared: &Rc<RefCell<Shared>>, dispatch: Option<Rc<Dispatch>>) -> Graphs {
    if !tree.enter(2) {
        return Graphs::new();
    }
    let dispatch = match dispatch {
        Some(dispatch) => dispatch,
        None => Rc::new(dispatch_for(tree, root, None)),
    };
    let graphs = build_control_flow(
        tree,
        root,
        |tree, owner| {
            let mut builder = Builder::routing(owner, dispatch.clone(), descend, shared.clone());
            builder.build(tree)
        },
        owns_a_graph,
    );
    tree.leave(2);
    graphs
}

/// `build_ps1_control_flow`: one graph per script block and one for the script, drawn from
/// `dispatch`, or from the [`dispatch_for`] `root` where none is given.
pub fn build_ps1_control_flow(tree: &mut Ps1Tree, root: NodeId, descend: bool, dispatch: Option<Rc<Dispatch>>) -> Graphs {
    let shared = Rc::new(RefCell::new(Shared::default()));
    build(tree, root, descend, &shared, dispatch)
}

/// `Ps1ControlFlowModel`: the graphs of one script, with the `trap` sets the builder wired into
/// them.
pub struct ControlFlowModel {
    pub base: Rc<BaseModel<Ps1>>,
    trap_sets: IndexMap<NodeId, Rc<TrapSet>>,
    by_graph: HashMap<u32, Vec<Rc<TrapSet>>>,
    reports: HashMap<CfgNode, NodeId>,
}

impl ControlFlowModel {
    /// `trap_set_of`: the set of `trap` statements `trap` belongs to.
    pub fn trap_set_of(&self, trap: NodeId) -> Option<Rc<TrapSet>> {
        self.trap_sets.get(&trap).cloned()
    }

    /// `trap_sets_in`: the `trap` sets the builder wired into `graph`.
    pub fn trap_sets_in(&self, graph: &ControlFlowGraph) -> Vec<Rc<TrapSet>> {
        self.by_graph.get(&graph.serial()).cloned().unwrap_or_default()
    }

    /// Every `trap` set of the graphs once, in the order its first `trap` was registered (the
    /// order of `_trap_sets` of the reference).
    pub fn trap_sets(&self) -> Vec<Rc<TrapSet>> {
        let mut out: Vec<Rc<TrapSet>> = Vec::new();
        for set in self.trap_sets.values() {
            if !out.iter().any(|known| Rc::ptr_eq(known, set)) {
                out.push(set.clone());
            }
        }
        out
    }

    /// `isinstance(node, Ps1ReportNode)` and its `carries_on_after`.
    pub fn report_of(&self, node: CfgNode) -> Option<NodeId> {
        self.reports.get(&node).copied()
    }

    /// The graphs (`graphs`).
    pub fn graphs(&self) -> &Graphs {
        &self.base.graphs
    }
}

impl std::ops::Deref for ControlFlowModel {
    type Target = BaseModel<Ps1>;
    fn deref(&self) -> &BaseModel<Ps1> {
        &self.base
    }
}

impl Flow<Ps1> for ControlFlowModel {
    fn graph_of(&self, owner: NodeId) -> Option<Rc<ControlFlowGraph>> {
        self.base.graph_of(owner)
    }

    fn graph_around(&self, tree: &Ps1Tree, statement: NodeId) -> Option<Rc<ControlFlowGraph>> {
        self.base.graph_around(tree, statement)
    }

    fn locate(&self, tree: &Ps1Tree, element: NodeId) -> Option<(Rc<ControlFlowGraph>, CfgNode)> {
        Flow::locate(&*self.base, tree, element)
    }
}

impl FlowGraphs for ControlFlowModel {
    fn flow_graphs(&self) -> &Graphs {
        &self.base.graphs
    }
}

/// `build_control_flow_model(root)`.
pub fn build_control_flow_model(tree: &mut Ps1Tree, root: NodeId) -> ControlFlowModel {
    build_control_flow_model_with(tree, root, false, None)
}

/// `build_control_flow_model(root, descend, dispatch)`: the graphs of [`build_ps1_control_flow`]
/// with the `trap` sets the builder wired into them.
pub fn build_control_flow_model_with(tree: &mut Ps1Tree, root: NodeId, descend: bool, dispatch: Option<Rc<Dispatch>>) -> ControlFlowModel {
    let shared = Rc::new(RefCell::new(Shared::default()));
    let graphs = build(tree, root, descend, &shared, dispatch);
    let shared = std::mem::take(&mut *shared.borrow_mut());
    let sets: Vec<Rc<TrapSet>> = shared.sets.into_iter().map(Rc::new).collect();
    let trap_sets: IndexMap<NodeId, Rc<TrapSet>> = shared.by_trap.iter().map(|(&trap, &set)| (trap, sets[set].clone())).collect();
    let mut by_graph: HashMap<u32, Vec<Rc<TrapSet>>> = HashMap::new();
    let mut seen: HashSet<usize> = HashSet::new();
    for &set in shared.by_trap.values() {
        if seen.insert(set) {
            by_graph.entry(sets[set].graph).or_default().push(sets[set].clone());
        }
    }
    let apart: Apart<Ps1> = Rc::new(runs_apart);
    ControlFlowModel { base: Rc::new(BaseModel::new(graphs, apart, None)), trap_sets, by_graph, reports: shared.reports }
}
