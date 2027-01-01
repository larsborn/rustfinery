//! A port of `refinery.lib.scripts.js.analysis.cfg`: JavaScript's contribution to the shared
//! control-flow substrate (`crate::scripts::base::analysis::cfg`), which node types are which
//! control-flow shape and where the parts of each are stored.
//!
//! Port notes:
//! - `_Builder` is [`Builder`], an implementation of
//!   [`CfgBuilder`](crate::scripts::base::analysis::cfg::CfgBuilder); `super().evaluated` is
//!   `base_evaluated`. Every method counts the frames of the Python method it mirrors.
//! - `JsControlFlowModel` is [`JsControlFlowModel`]: the language-independent
//!   `ControlFlowModel` ([`BaseModel`]) with the run units and the report of the update that made
//!   it. Its finders are read paths of `ReadKind::Graph`; `graph_around`, `node_of` and `locate`
//!   are re-implemented here so that the graph they read is noted through [`JsControlFlowModel::graph_of`],
//!   as the overrides of the reference are reached through `self`.
//! - `update_control_flow_model` consumes the model it updates (the reference never reads it
//!   again), takes the epoch `changes.since` instead of the `ChangeSet`, and keeps the units the
//!   update brought up to date.
//! - The report of a model (`_change`) is an `Rc<FlowChange>`, [`report_of`].

use std::cell::RefCell;
use std::rc::Rc;

use indexmap::IndexSet;

use crate::scripts::base::analysis::cfg::{
    Apart, ArmFlow, BuilderState, CfgBuilder, CfgNode, ControlFlowGraph, ControlFlowModel as BaseModel, Draws, ElementLocator, Flow, Graphs,
};
use crate::scripts::base::units::{reached_units, UnitTree};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::{FlowChange, ReportChain};
use crate::scripts::js::analysis::evaluation::{enclosing_run, evaluated_later};
use crate::scripts::js::analysis::model::{noted_node, JsModel};
use crate::scripts::js::analysis::reads::{enter_read_path, ReadKind};
use crate::scripts::js::analysis::units::RUN_UNITS;
use crate::scripts::js::model::{Js, JsTree};

/// `_catch_may_rethrow`: whether a throw offered to `handler` may still reach whatever guards the
/// construct: binding the caught value destructures where the parameter is a pattern.
pub fn catch_may_rethrow(tree: &JsTree, handler: Option<NodeId>) -> bool {
    let Some(handler) = handler else { return false };
    match tree.kind(handler) {
        Js::CatchClause { param: Some(param), .. } => matches!(tree.kind(*param), Js::ObjectPattern { .. } | Js::ArrayPattern { .. }),
        _ => false,
    }
}

/// `_label_name`: the name of the `label` field of a statement that has one.
fn label_name(tree: &JsTree, statement: NodeId) -> Option<String> {
    let label = match tree.kind(statement) {
        Js::LabeledStatement { label, .. } | Js::BreakStatement { label } | Js::ContinueStatement { label } => (*label)?,
        _ => return None,
    };
    match tree.kind(label) {
        Js::Identifier { name, .. } | Js::PrivateIdentifier { name, .. } => Some(name.clone()),
        _ => None,
    }
}

/// `_label_chain`: the labels written in front of a statement, outermost first, and the statement
/// they label.
fn label_chain(tree: &JsTree, statement: NodeId) -> (Vec<String>, Option<NodeId>) {
    let mut labels = Vec::new();
    let mut body = Some(statement);
    while let Some(current) = body {
        let Js::LabeledStatement { body: inner, .. } = tree.kind(current) else { break };
        if let Some(name) = label_name(tree, current) {
            labels.push(name);
        }
        body = *inner;
    }
    (labels, body)
}

/// `_declaration_of`: the declaration `statement` evaluates where it is one, standing alone or
/// under `export`.
pub fn declaration_of(tree: &JsTree, statement: NodeId) -> Option<NodeId> {
    let declared = match tree.kind(statement) {
        Js::ExportNamedDeclaration { declaration, .. } => (*declaration)?,
        _ => statement,
    };
    matches!(tree.kind(declared), Js::VariableDeclaration { .. }).then_some(declared)
}

/// `_Builder`: the JavaScript dispatch over the shared `CfgBuilder`.
pub struct Builder {
    state: BuilderState,
}

impl Builder {
    /// `_Builder(owner)`.
    pub fn new(owner: NodeId) -> Builder {
        Builder { state: BuilderState::new(owner) }
    }

    /// `_in_steps`: the declarators of `declaration` but the last are nodes of their own, and the
    /// node of `element` evaluates the last one.
    fn in_steps(&mut self, tree: &mut JsTree, element: NodeId, declaration: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let declarations = match tree.kind(declaration) {
            Js::VariableDeclaration { declarations, .. } => declarations.clone(),
            _ => Vec::new(),
        };
        let mut frontier = frontier;
        if let Some((_, init)) = declarations.split_last() {
            for &declarator in init {
                frontier = self.opaque(tree, declarator, frontier);
            }
        }
        let exits = self.opaque(tree, element, frontier);
        tree.leave(1);
        exits
    }

    /// `_switch`.
    fn switch(&mut self, tree: &mut JsTree, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let all = match tree.kind(statement) {
            Js::SwitchStatement { cases, .. } => cases.clone(),
            _ => Vec::new(),
        };
        let mut arms: Vec<Vec<NodeId>> = Vec::new();
        let mut exhaustive = false;
        for &case in &all {
            if let Js::SwitchCase { test, body } = tree.kind(case) {
                arms.push(body.clone());
                exhaustive |= test.is_none();
            }
        }
        let exits = if arms.len() != all.len() {
            self.opaque(tree, statement, frontier)
        } else {
            self.dispatch(tree, statement, &arms, frontier, ArmFlow::Sequential, exhaustive, false)
        };
        tree.leave(1);
        exits
    }
}

impl CfgBuilder<Js> for Builder {
    fn state(&mut self) -> &mut BuilderState {
        &mut self.state
    }

    fn state_ref(&self) -> &BuilderState {
        &self.state
    }

    fn body_blocks(&mut self, tree: &mut JsTree, owner: NodeId) -> Vec<Vec<NodeId>> {
        let _ = tree.probe(1);
        match tree.kind(owner) {
            Js::Script { body, .. } => return vec![body.clone()],
            Js::FunctionDeclaration { body: Some(body), .. }
            | Js::FunctionExpression { body: Some(body), .. }
            | Js::ArrowFunctionExpression { body: Some(body), .. }
            | Js::ClassExpression { body: Some(body), .. }
            | Js::ClassDeclaration { body: Some(body), .. }
            | Js::CatchClause { body: Some(body), .. }
            | Js::WhileStatement { body: Some(body), .. }
            | Js::DoWhileStatement { body: Some(body), .. }
            | Js::ForStatement { body: Some(body), .. }
            | Js::ForInStatement { body: Some(body), .. }
            | Js::ForOfStatement { body: Some(body), .. }
            | Js::LabeledStatement { body: Some(body), .. }
            | Js::WithStatement { body: Some(body), .. } => {
                let body = *body;
                return match tree.kind(body) {
                    Js::BlockStatement { body: statements, .. } => vec![statements.clone()],
                    _ => vec![vec![body]],
                };
            }
            Js::BlockStatement { body, .. } | Js::StaticBlock { body, .. } | Js::ClassBody { body, .. } => {
                // `getattr(owner, 'body')` is a list, which is no node.
                let _ = body;
            }
            _ => {}
        }
        let _ = tree.probe(5); // `evaluated_later` and what it calls
        let t: &JsTree = tree;
        vec![t.children(owner).into_iter().filter(|&part| evaluated_later(t, owner, part)).collect()]
    }

    fn evaluated(&mut self, tree: &mut JsTree, element: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let exits = if matches!(tree.kind(element), Js::VariableDeclaration { .. }) {
            self.in_steps(tree, element, element, frontier)
        } else {
            self.base_evaluated(tree, element, frontier)
        };
        tree.leave(1);
        exits
    }

    fn statement(&mut self, tree: &mut JsTree, statement: NodeId, frontier: Vec<CfgNode>) -> Vec<CfgNode> {
        if !tree.enter(1) {
            return Vec::new();
        }
        let exits = match tree.kind(statement).clone() {
            Js::BlockStatement { body, .. } => self.sequence(tree, &body, frontier),
            Js::IfStatement { consequent, alternate, .. } => {
                let mut arms = vec![consequent];
                if alternate.is_some() {
                    arms.push(alternate);
                }
                self.branch_on(tree, statement, &arms, frontier, alternate.is_some())
            }
            Js::WhileStatement { body, .. } => self.loop_head_tested(tree, statement, body, frontier),
            Js::DoWhileStatement { body, .. } => self.loop_tail_tested(tree, statement, body, frontier),
            Js::ForStatement { init, test, update, body } => self.loop_counted(tree, init, test, update, body, frontier),
            Js::ForInStatement { left, right, body } | Js::ForOfStatement { left, right, body, .. } => {
                self.loop_over(tree, statement, right, left, body, frontier)
            }
            Js::SwitchStatement { .. } => self.switch(tree, statement, frontier),
            Js::TryStatement { block, handler, finalizer } => {
                let handlers: Vec<(NodeId, Option<NodeId>)> = match handler {
                    Some(handler) => {
                        let body = match tree.kind(handler) {
                            Js::CatchClause { body, .. } => *body,
                            _ => None,
                        };
                        vec![(handler, body)]
                    }
                    None => Vec::new(),
                };
                let finalizer_body: Vec<NodeId> = match finalizer.map(|f| tree.kind(f)) {
                    Some(Js::BlockStatement { body, .. }) => body.clone(),
                    _ => Vec::new(),
                };
                let _ = tree.probe(1); // `_catch_may_rethrow`
                let escapes = catch_may_rethrow(tree, handler);
                self.guarded(tree, block, &handlers, finalizer, &finalizer_body, frontier, escapes)
            }
            Js::LabeledStatement { .. } => {
                let _ = tree.probe(2); // `_label_chain`, `_label_name`
                let (labels, body) = label_chain(tree, statement);
                let binds_to_body = body.is_some_and(|b| {
                    let kind = tree.kind(b);
                    kind.is_loop() || matches!(kind, Js::SwitchStatement { .. })
                });
                let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
                self.labelled(tree, &labels, body, frontier, binds_to_body)
            }
            Js::ReturnStatement { .. } => self.terminate(tree, statement, frontier, false),
            Js::ThrowStatement { .. } => self.terminate(tree, statement, frontier, true),
            Js::BreakStatement { .. } => {
                let _ = tree.probe(1);
                let label = label_name(tree, statement);
                self.jump_out(tree, statement, label.as_deref(), frontier)
            }
            Js::ContinueStatement { .. } => {
                let _ = tree.probe(1);
                let label = label_name(tree, statement);
                self.jump_back(tree, statement, label.as_deref(), frontier)
            }
            Js::WithStatement { body, .. } => {
                let node = self.node(tree, statement);
                self.link(tree, &frontier, node);
                match body {
                    Some(body) => self.statement(tree, body, vec![node]),
                    None => vec![node],
                }
            }
            _ => {
                let _ = tree.probe(1); // `_declaration_of`
                match declaration_of(tree, statement) {
                    Some(declaration) => self.in_steps(tree, statement, declaration, frontier),
                    None => self.opaque(tree, statement, frontier),
                }
            }
        };
        tree.leave(1);
        exits
    }
}

/// `evaluated_part`: what the node of `element` evaluates itself: the last declarator of a
/// declaration whose other declarators are nodes of their own, and `element` otherwise.
pub fn evaluated_part(tree: &JsTree, graph: &ControlFlowGraph, element: NodeId) -> NodeId {
    let declaration = declaration_of(tree, element).unwrap_or(element);
    if let Js::VariableDeclaration { declarations, .. } = tree.kind(declaration) {
        if declarations.len() > 1 && graph.node_of(declarations[0]).is_some() {
            return *declarations.last().expect("more than one declarator");
        }
    }
    element
}

/// `build_cfg`: the control-flow graph of `owner`, a script or a run owner, over its own body.
/// A caller reads `tree.failed()` before it uses the graph.
pub fn build_cfg(tree: &mut JsTree, owner: NodeId) -> ControlFlowGraph {
    if !tree.enter(1) {
        return ControlFlowGraph::new(owner);
    }
    let graph = Builder::new(owner).build(tree);
    tree.leave(1);
    graph
}

/// `evaluated_later` as the `apart` of a model.
fn apart() -> Apart<Js> {
    Rc::new(evaluated_later)
}

/// `JsControlFlowModel.draws`: every node but a static block.
fn draws() -> Draws<Js> {
    Rc::new(|tree: &JsTree, holder: NodeId| !matches!(tree.kind(holder), Js::StaticBlock { .. }))
}

/// Notes a read path of `ReadKind::Graph` without a subject.
fn noted_graph_read() {
    let _ = enter_read_path::<JsModel>(ReadKind::Graph, None, &[]);
}

/// `JsControlFlowModel`: the graphs of a script with `units`, the `UnitTree` of its runs
/// (`RUN_UNITS`), and the report of the update that made it.
pub struct JsControlFlowModel {
    pub base: BaseModel<Js>,
    pub units: UnitTree<Js>,
    change: Rc<FlowChange>,
}

impl JsControlFlowModel {
    /// `JsControlFlowModel(graphs, units, locator, change)`.
    pub fn new(graphs: Graphs, units: UnitTree<Js>, locator: Option<Rc<RefCell<ElementLocator>>>, change: Option<Rc<FlowChange>>) -> JsControlFlowModel {
        JsControlFlowModel {
            base: BaseModel::new(graphs, apart(), locator).with_draws(draws()),
            units,
            change: change.unwrap_or_default(),
        }
    }

    /// `graphs`.
    pub fn graphs(&self) -> &Graphs {
        &self.base.graphs
    }

    /// `locator`.
    pub fn locator(&self) -> &Rc<RefCell<ElementLocator>> {
        self.base.locator()
    }

    /// `graph_of` (read path `GRAPH`, subject `owner`).
    pub fn graph_of(&self, owner: NodeId) -> Option<Rc<ControlFlowGraph>> {
        noted_node(ReadKind::Graph, owner);
        self.base.graphs.get(&owner).cloned()
    }

    /// `graph_around` (read path `GRAPH`).
    pub fn graph_around(&self, tree: &JsTree, statement: NodeId) -> Option<Rc<ControlFlowGraph>> {
        noted_graph_read();
        let mut cursor = statement;
        while let Some(holder) = tree.parent(cursor) {
            if !self.draws(tree, holder) {
                return None;
            }
            if evaluated_later(tree, holder, cursor) {
                return self.graph_of(holder);
            }
            cursor = holder;
        }
        self.graph_of(cursor)
    }

    /// `draws`: whether the graphs draw the code `holder` holds.
    pub fn draws(&self, tree: &JsTree, holder: NodeId) -> bool {
        !matches!(tree.kind(holder), Js::StaticBlock { .. })
    }

    /// `built_from`.
    pub fn built_from(&self, statement: NodeId) -> bool {
        self.base.built_from(statement)
    }

    /// `node_of` (read path `GRAPH`): the node standing for `element`; the graph read is that of
    /// the node, or that of the run evaluating `element` where there is none.
    pub fn node_of(&self, tree: &JsTree, element: NodeId) -> Option<CfgNode> {
        noted_graph_read();
        let (node, owner) = {
            let locator = self.base.locator().borrow();
            match locator.graph_of_element(element) {
                Some(graph) => match graph.node_of(element) {
                    Some(node) => (Some(node), graph.owner),
                    None => (None, self.run_evaluating(tree, element)),
                },
                None => (None, self.run_evaluating(tree, element)),
            }
        };
        self.graph_of(owner);
        node
    }

    /// `node_of` without the notes: the plain lookup of the locator, for the tests and for
    /// callers that already noted the read.
    pub fn node_of_unnoted(&self, element: NodeId) -> Option<CfgNode> {
        self.base.node_of(element)
    }

    /// `locate` (read path `GRAPH`).
    pub fn locate(&self, tree: &JsTree, element: NodeId) -> Option<(Rc<ControlFlowGraph>, CfgNode)> {
        noted_graph_read();
        let located = Flow::locate(&self.base, tree, element);
        let owner = match &located {
            Some((graph, _)) => graph.owner,
            None => self.run_evaluating(tree, element),
        };
        self.graph_of(owner);
        located
    }

    /// `run_of` (read path `GRAPH`): the owner of the run that evaluates `element`.
    pub fn run_of(&self, tree: &JsTree, element: NodeId) -> NodeId {
        noted_graph_read();
        let run = self.run_evaluating(tree, element);
        self.graph_of(run);
        run
    }

    /// `_run_evaluating`.
    fn run_evaluating(&self, tree: &JsTree, element: NodeId) -> NodeId {
        enclosing_run(tree, element).unwrap_or(self.units.root)
    }

    /// `owners`: the owner of every graph, in the order of the graphs.
    pub fn owners(&self) -> Vec<NodeId> {
        self.base.graphs.values().map(|graph| graph.owner).collect()
    }

    /// The graph a node of this model belongs to (`node.graph`).
    pub fn graph_of_node(&self, node: CfgNode) -> Option<Rc<ControlFlowGraph>> {
        self.base.graph_of_node(node)
    }
}

impl Flow<Js> for JsControlFlowModel {
    fn graph_of(&self, owner: NodeId) -> Option<Rc<ControlFlowGraph>> {
        JsControlFlowModel::graph_of(self, owner)
    }

    fn graph_around(&self, tree: &JsTree, statement: NodeId) -> Option<Rc<ControlFlowGraph>> {
        JsControlFlowModel::graph_around(self, tree, statement)
    }

    fn locate(&self, tree: &JsTree, element: NodeId) -> Option<(Rc<ControlFlowGraph>, CfgNode)> {
        JsControlFlowModel::locate(self, tree, element)
    }
}

/// `build_control_flow`: one graph for the script and one for each run owner, keyed by owner.
pub fn build_control_flow(tree: &mut JsTree, root: NodeId) -> Graphs {
    if !tree.enter(1) {
        return Graphs::new();
    }
    let graphs = build_control_flow_model(tree, root).base.graphs;
    tree.leave(1);
    graphs
}

/// `build_control_flow_model`: the `JsControlFlowModel` of a script root. A caller reads
/// `tree.failed()` before it uses the model.
pub fn build_control_flow_model(tree: &mut JsTree, root: NodeId) -> JsControlFlowModel {
    let units = UnitTree::of(tree, root, RUN_UNITS);
    let mut graphs = Graphs::new();
    if tree.enter(1) {
        for owner in units.units() {
            if tree.failed() {
                break;
            }
            let graph = build_cfg(tree, owner);
            graphs.insert(owner, Rc::new(graph));
        }
        tree.leave(1);
    }
    JsControlFlowModel::new(graphs, units, None, None)
}

/// `update_control_flow_model`: the model of the script as it stands, made from `model`, the one
/// built at the epoch `since`, whose locator it takes over. A graph is built again only for an
/// owner an edit since then reached and for an owner `model` does not have.
pub fn update_control_flow_model(tree: &mut JsTree, model: JsControlFlowModel, since: u64) -> JsControlFlowModel {
    let entered = tree.enter(1);
    let JsControlFlowModel { base, mut units, change: old_change } = model;
    let update = reached_units(tree, &mut units, since);
    let rebuilt: IndexSet<NodeId> = update.reached.iter().chain(update.new.iter()).copied().collect();
    let old_graphs = base.graphs.clone();
    let mut graphs = Graphs::new();
    let mut added: Vec<Rc<ControlFlowGraph>> = Vec::new();
    for owner in units.units() {
        let graph = if rebuilt.contains(&owner) {
            let graph = Rc::new(build_cfg(tree, owner));
            added.push(graph.clone());
            graph
        } else {
            match old_graphs.get(&owner) {
                Some(graph) => graph.clone(),
                // `old_graphs[id(owner)]` raises a `KeyError` here.
                None => {
                    tree.fail_with(crate::error::Error::Key(format!("no graph kept for the owner {:?}", owner)));
                    Rc::new(ControlFlowGraph::new(owner))
                }
            }
        };
        graphs.insert(owner, graph);
    }
    let dropped: Vec<Rc<ControlFlowGraph>> =
        old_graphs.iter().filter(|(key, graph)| !graphs.get(*key).is_some_and(|kept| Rc::ptr_eq(kept, graph))).map(|(_, graph)| graph.clone()).collect();
    let locator = base.locator().clone();
    locator.borrow_mut().update(dropped.iter(), added.iter());
    let owners: IndexSet<NodeId> = dropped.iter().chain(added.iter()).map(|graph| graph.owner).collect();
    let change = Rc::new(FlowChange { graphs: owners, later: RefCell::new(None) });
    old_change.set_later(Some(change.clone()));
    if entered {
        tree.leave(1);
    }
    JsControlFlowModel::new(graphs, units, Some(locator), Some(change))
}

/// `report_of`: the report of the update that made `model`.
pub fn report_of(model: &JsControlFlowModel) -> Rc<FlowChange> {
    model.change.clone()
}

/// `control_flow_models_agree`: the same owners in the same order and nested alike, every graph
/// the same, and every element placed in the graph of the same owner.
pub fn control_flow_models_agree(a: &JsControlFlowModel, b: &JsControlFlowModel) -> bool {
    let (ga, gb) = (&a.base.graphs, &b.base.graphs);
    if !ga.keys().eq(gb.keys()) || !a.units.same_as(&b.units) {
        return false;
    }
    if !ga.values().zip(gb.values()).all(|(x, y)| x.same_as(y)) {
        return false;
    }
    a.base.locator().borrow().same_as(&b.base.locator().borrow())
}

#[cfg(test)]
mod tests;
