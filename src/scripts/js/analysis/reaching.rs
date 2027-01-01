//! A port of `refinery.lib.scripts.js.analysis.reaching`: reaching-value queries for JavaScript
//! inlining over the per-function control-flow graphs.
//!
//! Port notes:
//! - [`ReachingModel`] holds the `DominanceModel` and the `EffectModel` as `Rc`s; the semantic
//!   model is the one the dominance holds (`effects.model` in the reference, the same model).
//! - A graph in a key is its serial (`ControlFlowGraph::serial`), standing for its identity.
//! - The `ReachabilityQuery` keeps memos and is asked mutably, so it is behind a `RefCell`; no
//!   borrow of it is held across a call that may ask it again.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::scripts::base::analysis::cfg::{CfgNode, ControlFlowGraph, Projection};
use crate::scripts::base::analysis::reaching::{DefinitionOrder, ReachabilityQuery};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::cfg::JsControlFlowModel;
use crate::scripts::js::analysis::dominance::{noted_answer, DominanceModel};
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::evaluation::walk_run;
use crate::scripts::js::analysis::judgments::Intrinsic;
use crate::scripts::js::analysis::model::{noted, BindingId, JsModel, SemanticModel};
use crate::scripts::js::analysis::reads::{NotedAnswers, Notes, ReadKind, Subject};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::model::{strip_parens, Js, JsTree};

/// `_Kills`.
#[derive(Clone, Debug)]
struct Kills {
    nodes: HashSet<CfgNode>,
    opaque: Vec<(NodeId, CfgNode)>,
    alone: HashMap<CfgNode, NodeId>,
}

/// `_BodyEvents`.
#[derive(Clone, Debug, Default)]
struct BodyEvents {
    calls: Vec<(NodeId, Option<CfgNode>)>,
    suspensions: Vec<(NodeId, Option<CfgNode>)>,
}

/// `_CallWriters`.
#[derive(Clone, Debug, Default)]
struct CallWriters {
    stated: IndexMap<NodeId, Vec<(NodeId, Option<CfgNode>)>>,
    unstated: Vec<(NodeId, Option<CfgNode>)>,
}

/// `_Changes`.
#[derive(Clone, Debug)]
struct Changes {
    stores: Vec<(NodeId, CfgNode)>,
    foreign: Vec<(NodeId, CfgNode)>,
    opaque: Vec<(NodeId, CfgNode)>,
}

type GraphKey = (BindingId, u32);

/// `_ReachingAnswers`.
#[derive(Default)]
struct ReachingAnswers {
    kills: RefCell<NotedAnswers<GraphKey, Option<Kills>, JsModel>>,
    changes: RefCell<NotedAnswers<GraphKey, Option<Changes>, JsModel>>,
    events: RefCell<NotedAnswers<u32, BodyEvents, JsModel>>,
    writers: RefCell<NotedAnswers<u32, CallWriters, JsModel>>,
    cycles: RefCell<HashMap<CfgNode, bool>>,
    orders: RefCell<NotedAnswers<GraphKey, Option<Rc<RefCell<DefinitionOrder<NodeId>>>>, JsModel>>,
}

/// `ReachingModel`.
pub struct ReachingModel {
    pub dominance: Rc<DominanceModel>,
    pub effects: Rc<EffectModel>,
    answers: ReachingAnswers,
    between: RefCell<ReachabilityQuery<Js, JsControlFlowModel>>,
}

impl ReachingModel {
    /// `ReachingModel(dominance, effects)`.
    pub fn new(dominance: Rc<DominanceModel>, effects: Rc<EffectModel>) -> ReachingModel {
        let between = ReachabilityQuery::new(dominance.base.clone(), Projection::May);
        ReachingModel { dominance, effects, answers: ReachingAnswers::default(), between: RefCell::new(between) }
    }

    /// The semantic model (`self.model`).
    pub fn model(&self) -> std::cell::Ref<'_, SemanticModel> {
        self.dominance.model.borrow()
    }

    /// `value_preserved` (read path `VALUES`, subject `binding`).
    pub fn value_preserved(&self, tree: &JsTree, binding: BindingId, definition: NodeId, use_: NodeId) -> bool {
        noted(ReadKind::Values, binding);
        let Some((graph_d, node_d)) = self.dominance.locate(tree, definition) else { return false };
        let Some((graph_u, node_u)) = self.dominance.locate(tree, use_) else { return false };
        if !Rc::ptr_eq(&graph_d, &graph_u) {
            return false;
        }
        if !self.dominance.completes_before(tree, definition, use_) {
            return false;
        }
        let Some(kills) = self.kill_nodes(tree, binding, &graph_d) else { return false };
        let def_write = definition_write(tree, definition);
        let mut left_out = None;
        if def_write.is_some() && kills.alone.get(&node_d).copied() == def_write {
            left_out = Some(node_d);
        }
        if self.between.borrow_mut().any_between(&graph_d, node_d, node_u, kills.nodes.iter().copied(), left_out) {
            return false;
        }
        let mut opaque: HashSet<CfgNode> = HashSet::new();
        for &(site, node) in &kills.opaque {
            if self.store_kills_the_use(tree, &graph_d, site, node, use_, node_u) {
                opaque.insert(node);
            }
        }
        opaque.is_empty() || !self.between.borrow_mut().any_between(&graph_d, node_d, node_u, opaque.iter().copied(), None)
    }

    /// `holds_the_global_object_at`.
    pub fn holds_the_global_object_at(&self, tree: &mut JsTree, binding: BindingId, read: NodeId) -> bool {
        self.effects.intrinsic_held_by(tree, binding) == Some(Intrinsic::GlobalObject) && self.holds_its_value_at(tree, binding, read)
    }

    /// `holds_its_value_at` (read path `VALUES`, subject `binding`).
    pub fn holds_its_value_at(&self, tree: &JsTree, binding: BindingId, read: NodeId) -> bool {
        noted(ReadKind::Values, binding);
        let no_kills = self.model().binding_reflection_kill_sites(tree, binding).is_some_and(|sites| sites.is_empty());
        no_kills && self.dominance.binding_established_before(tree, Some(binding), read)
    }

    /// `reaching_store` (read path `VALUES`, subject `binding`).
    pub fn reaching_store(&self, tree: &JsTree, binding: BindingId, use_: NodeId) -> Option<NodeId> {
        noted(ReadKind::Values, binding);
        let (graph, node) = self.dominance.locate(tree, use_)?;
        let order = self.store_order(tree, binding, &graph)?;
        let mut between = self.between.borrow_mut();
        let found = order.borrow_mut().reaching(&mut *between, &graph, node, std::iter::empty(), false);
        found
    }

    /// `_store_order`, kept per binding and graph.
    fn store_order(&self, tree: &JsTree, binding: BindingId, graph: &Rc<ControlFlowGraph>) -> Option<Rc<RefCell<DefinitionOrder<NodeId>>>> {
        noted_answer(&self.answers.orders, (binding, graph.serial()), |_| {
            let changes = self.changes(tree, binding, graph)?;
            let count = {
                let model = self.model();
                model.arena[binding].store_sites(tree, &model.arena).len()
            };
            if changes.stores.len() != count {
                return None;
            }
            Some(self.between.borrow_mut().order(graph, &changes.stores))
        })
    }

    /// `foreign_kills` (read path `VALUES`, subject `binding`).
    pub fn foreign_kills(&self, tree: &JsTree, binding: BindingId, owner: NodeId) -> Option<Vec<NodeId>> {
        noted(ReadKind::Values, binding);
        let graph = self.dominance.graph_of(owner)?;
        let changes = self.changes(tree, binding, &graph)?;
        Some(changes.foreign.iter().chain(changes.opaque.iter()).map(|&(site, _)| site).collect())
    }

    /// `_kill_nodes`, kept per binding and graph.
    fn kill_nodes(&self, tree: &JsTree, binding: BindingId, graph: &Rc<ControlFlowGraph>) -> Option<Kills> {
        noted_answer(&self.answers.kills, (binding, graph.serial()), |_| {
            let changes = self.changes(tree, binding, graph)?;
            let mut kills: HashSet<CfgNode> = changes.foreign.iter().map(|&(_, node)| node).collect();
            let mut alone: HashMap<CfgNode, NodeId> = HashMap::new();
            for &(site, node) in &changes.stores {
                if kills.contains(&node) {
                    alone.remove(&node);
                } else {
                    alone.insert(node, site);
                }
                kills.insert(node);
            }
            Some(Kills { nodes: kills, opaque: changes.opaque.clone(), alone })
        })
    }

    /// `_changes`, kept per binding and graph.
    fn changes(&self, tree: &JsTree, binding: BindingId, graph: &Rc<ControlFlowGraph>) -> Option<Changes> {
        noted_answer(&self.answers.changes, (binding, graph.serial()), |notes| self.compute_changes(tree, binding, graph, notes))
    }

    fn compute_changes(&self, tree: &JsTree, binding: BindingId, graph: &Rc<ControlFlowGraph>, notes: &Notes<JsModel>) -> Option<Changes> {
        notes.borrow_mut().read_name(&binding);
        let (hazards, store_sites) = {
            let model = self.model();
            if model.arena[binding].has_indefinite_write() {
                return None;
            }
            let dominance = &self.dominance;
            let mut read_around = |node: NodeId| dominance.read_around(tree, node);
            if model.written_through_the_global_object(tree, binding, Some(&mut read_around)) {
                return None;
            }
            drop(model);
            if self.effects.mutators_escape(tree, binding) {
                return None;
            }
            let model = self.model();
            let hazards = model.binding_reflection_kill_sites(tree, binding)?;
            (hazards, model.arena[binding].store_sites(tree, &model.arena))
        };
        let (mut foreign, opaque) = self.located_hazards(tree, &hazards, graph)?;
        let mut stores: Vec<(NodeId, CfgNode)> = Vec::new();
        let mut written_elsewhere = false;
        for site in store_sites {
            let (site_graph, site_node) = self.dominance.locate(tree, site)?;
            if Rc::ptr_eq(&site_graph, graph) {
                stores.push((site, site_node));
            } else {
                written_elsewhere = true;
            }
        }
        let events = self.body_events(tree, graph);
        if written_elsewhere || (!stores.is_empty() && self.shared_by_every_run(tree, binding, graph)) {
            for &(suspension, node) in &events.suspensions {
                foreign.push((suspension, node?));
            }
        }
        let writers = self.call_writers(tree, graph);
        let mut mutating: Vec<Vec<(NodeId, Option<CfgNode>)>> = Vec::new();
        for (&target, calls) in &writers.stated {
            if self.effects.function_can_mutate(target, binding) {
                mutating.push(calls.clone());
            }
        }
        if !writers.unstated.is_empty() && self.effects.some_function_can_mutate(binding) {
            mutating.push(writers.unstated.clone());
        }
        for calls in mutating {
            for (call, node) in calls {
                foreign.push((call, node?));
            }
        }
        Some(Changes { stores, foreign, opaque })
    }

    /// `_located_hazards`.
    #[allow(clippy::type_complexity)]
    fn located_hazards(&self, tree: &JsTree, sites: &[NodeId], graph: &Rc<ControlFlowGraph>) -> Option<(Vec<(NodeId, CfgNode)>, Vec<(NodeId, CfgNode)>)> {
        let mut plain = Vec::new();
        let mut opaque = Vec::new();
        for &site in sites {
            let (home, node) = self.dominance.locate(tree, site)?;
            if !Rc::ptr_eq(&home, graph) {
                return None;
            }
            if matches!(tree.kind(site), Js::MemberExpression { .. }) {
                opaque.push((site, node));
            } else {
                plain.push((site, node));
            }
        }
        Some((plain, opaque))
    }

    /// `_store_kills_the_use`.
    fn store_kills_the_use(&self, tree: &JsTree, graph: &ControlFlowGraph, site: NodeId, node: CfgNode, use_: NodeId, used: CfgNode) -> bool {
        if used != node || !precedes_the_store(tree, graph, site, use_, node) {
            return true;
        }
        self.on_a_cycle(graph, node)
    }

    /// `_on_a_cycle`.
    fn on_a_cycle(&self, graph: &ControlFlowGraph, node: CfgNode) -> bool {
        if let Some(&cached) = self.answers.cycles.borrow().get(&node) {
            return cached;
        }
        let mut cached = false;
        for &successor in graph.successors(node) {
            if self.between.borrow_mut().reachable(graph, successor, true).contains(&node) {
                cached = true;
                break;
            }
        }
        self.answers.cycles.borrow_mut().insert(node, cached);
        cached
    }

    /// `_body_events`, kept per graph.
    fn body_events(&self, tree: &JsTree, graph: &Rc<ControlFlowGraph>) -> BodyEvents {
        noted_answer(&self.answers.events, graph.serial(), |notes| self.compute_body_events(tree, graph, notes))
    }

    fn compute_body_events(&self, tree: &JsTree, graph: &Rc<ControlFlowGraph>, notes: &Notes<JsModel>) -> BodyEvents {
        let mut events = BodyEvents::default();
        let owner = graph.owner;
        notes.borrow_mut().read(Subject::Node(owner), ReadKind::Graph);
        let kind = tree.kind(owner);
        let awaits_what_it_returns = kind.is_function() && kind.function_is_async() && kind.function_is_generator();
        for node in walk_run(tree, owner) {
            match tree.kind(node) {
                Js::CallExpression { .. } => match self.dominance.locate(tree, node) {
                    None => events.calls.push((node, None)),
                    Some((home, at)) if Rc::ptr_eq(&home, graph) => events.calls.push((node, Some(at))),
                    _ => {}
                },
                kind => {
                    let suspends = matches!(kind, Js::AwaitExpression { .. } | Js::YieldExpression { .. })
                        || matches!(kind, Js::ForOfStatement { is_await: true, .. })
                        || (awaits_what_it_returns && matches!(kind, Js::ReturnStatement { argument: Some(_) }));
                    if !suspends {
                        continue;
                    }
                    match self.dominance.locate(tree, node) {
                        None => events.suspensions.push((node, None)),
                        Some((home, at)) if Rc::ptr_eq(&home, graph) => {
                            events.suspensions.push((node, Some(at)));
                            if matches!(tree.kind(node), Js::ForOfStatement { .. }) {
                                events.suspensions.extend(exits_that_close(tree, graph, node));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        events
    }

    /// `_call_writers`, kept per graph.
    fn call_writers(&self, tree: &JsTree, graph: &Rc<ControlFlowGraph>) -> CallWriters {
        noted_answer(&self.answers.writers, graph.serial(), |_| {
            let mut writers = CallWriters::default();
            for (call, node) in self.body_events(tree, graph).calls {
                if let Some(target) = self.effects.static_callee(tree, call) {
                    writers.stated.entry(target).or_default().push((call, node));
                } else if self.effects.a_name_this_file_binds_holds_the_callee(tree, call) {
                    writers.unstated.push((call, node));
                }
            }
            writers
        })
    }

    /// `_shared_by_every_run`.
    fn shared_by_every_run(&self, tree: &JsTree, binding: BindingId, graph: &ControlFlowGraph) -> bool {
        if matches!(tree.kind(graph.owner), Js::Script { .. }) {
            return false;
        }
        let model = self.model();
        let home = model.arena.closure_home(model.arena[binding].scope);
        home != model.function_scope(tree, graph.owner)
    }
}

/// `_definition_write`: the identifier a value expression is assigned to.
fn definition_write(tree: &JsTree, definition: NodeId) -> Option<NodeId> {
    let mut cursor = definition;
    while let Some(parent) = tree.parent(cursor) {
        match tree.kind(parent) {
            Js::VariableDeclarator { id, init } if *init == Some(cursor) => {
                return id.filter(|&id| matches!(tree.kind(id), Js::Identifier { .. }));
            }
            Js::AssignmentExpression { left, right, .. } if *right == Some(cursor) => {
                return strip_parens(tree, *left).filter(|&left| matches!(tree.kind(left), Js::Identifier { .. }));
            }
            kind => {
                if kind.is_statement() || (MODEL_UNITS.is_unit)(tree, parent) {
                    return None;
                }
            }
        }
        cursor = parent;
    }
    None
}

/// `build_reaching`.
pub fn build_reaching(_tree: &mut JsTree, dominance: Rc<DominanceModel>, effects: Rc<EffectModel>) -> ReachingModel {
    ReachingModel::new(dominance, effects)
}

/// `_exits_that_close`: the nodes at which a run leaves the body of the `for await` loop `loop_`
/// other than through its head.
fn exits_that_close(tree: &JsTree, graph: &ControlFlowGraph, loop_: NodeId) -> Vec<(NodeId, Option<CfgNode>)> {
    let mut member = loop_;
    while let Some(parent) = tree.parent(member).filter(|&p| matches!(tree.kind(p), Js::LabeledStatement { .. })) {
        member = parent;
    }
    let Some(inside) = graph.builder_of([member]) else { return vec![(loop_, None)] };
    let head = graph.node_of(loop_);
    let right = match tree.kind(loop_) {
        Js::ForOfStatement { right, .. } | Js::ForInStatement { right, .. } => *right,
        _ => None,
    };
    let subject = right.and_then(|right| graph.node_of(right));
    let mut exits = Vec::new();
    for &node in graph.nodes() {
        if Some(node) == head || Some(node) == subject || !inside.holds(node) {
            continue;
        }
        if graph.successors(node).iter().all(|&successor| inside.holds(successor)) {
            continue;
        }
        let Some(element) = graph.element(node) else { return vec![(loop_, None)] };
        exits.push((element, Some(node)));
    }
    exits
}

/// `_precedes_the_store`.
fn precedes_the_store(tree: &JsTree, graph: &ControlFlowGraph, site: NodeId, use_: NodeId, node: CfgNode) -> bool {
    let (object, property) = match tree.kind(site) {
        Js::MemberExpression { object, property, .. } => (*object, *property),
        _ => (None, None),
    };
    let mut regions: Vec<Option<NodeId>> = vec![object, property];
    if let Some(assigned) = assigned_value(tree, graph, site, node) {
        regions.push(Some(assigned));
    }
    let element = graph.element(node);
    let mut cursor = Some(use_);
    while let Some(current) = cursor {
        if regions.iter().any(|&region| region == Some(current)) {
            return true;
        }
        if Some(current) == element {
            return false;
        }
        cursor = tree.parent(current);
    }
    false
}

/// `_assigned_value`.
fn assigned_value(tree: &JsTree, graph: &ControlFlowGraph, site: NodeId, node: CfgNode) -> Option<NodeId> {
    let element = graph.element(node);
    let mut cursor = site;
    while Some(cursor) != element {
        let parent = tree.parent(cursor)?;
        if stores_through_its_operand(tree, parent) {
            return None;
        }
        if let Js::AssignmentExpression { right, .. } = tree.kind(parent) {
            return if *right == Some(cursor) { None } else { *right };
        }
        cursor = parent;
    }
    None
}

/// `_stores_through_its_operand`.
fn stores_through_its_operand(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::UpdateExpression { .. } => true,
        Js::UnaryExpression { operator, .. } => operator == "delete",
        _ => false,
    }
}
