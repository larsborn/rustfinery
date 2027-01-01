//! Whether a raise's error record is read back where the raise is observed: a port of
//! `refinery.lib.scripts.ps1.analysis.errorstate`.
//!
//! [`ErrorStateReach`] is `Ps1ErrorStateReach`. It is generic over the control-flow model (any
//! [`Flow`] over [`Ps1`], in practice the script's `Ps1ControlFlowModel`), and reads the graph a
//! node belongs to through [`Flow::locate`]. The maps the reference keys by `id(graph)` are keyed
//! by [`ControlFlowGraph::serial`]. [`build_error_state_reach_from`] takes the two channels of
//! `Ps1ErrorReadSites` (`persistent`, `success`) as slices of node ids.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::scripts::base::analysis::cfg::{plain_predecessors, plain_successors, CfgNode, ControlFlowGraph, Flow, Projection};
use crate::scripts::base::analysis::dominance::DominatorModel;
use crate::scripts::base::analysis::reaching::ReachabilityQuery;
use crate::scripts::base::NodeId;
use crate::scripts::ps1::analysis::commands::ErrorReadSites;
use crate::scripts::ps1::analysis::values::statement_certainly_throws;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

/// `Ps1ErrorStateReach`: where each read of the error record stands, and whether one is reachable
/// after a raise.
pub struct ErrorStateReach<F: Flow<Ps1>> {
    persistent_by_graph: HashMap<u32, Vec<CfgNode>>,
    success_sites: Vec<NodeId>,
    control_flow: Rc<F>,
    reach: RefCell<ReachabilityQuery<Ps1, F>>,
    success_site_nodes_by_graph: OnceCell<HashMap<u32, HashSet<CfgNode>>>,
}

impl<F: Flow<Ps1>> ErrorStateReach<F> {
    /// `Ps1ErrorStateReach(persistent_by_graph, success_sites, control_flow, reach)`.
    pub fn new(
        persistent_by_graph: HashMap<u32, Vec<CfgNode>>,
        success_sites: Vec<NodeId>,
        control_flow: Rc<F>,
        reach: ReachabilityQuery<Ps1, F>,
    ) -> ErrorStateReach<F> {
        ErrorStateReach {
            persistent_by_graph,
            success_sites,
            control_flow,
            reach: RefCell::new(reach),
            success_site_nodes_by_graph: OnceCell::new(),
        }
    }

    /// `persistent_read_observed_after`: whether a placed `$Error`/`$StackTrace` read other than
    /// *node*'s own is forward-reachable from *node* in its graph.
    pub fn persistent_read_observed_after(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        let Some((graph, start)) = self.control_flow.locate(tree, node) else { return false };
        let Some(sites) = self.persistent_by_graph.get(&graph.serial()) else { return false };
        if sites.is_empty() {
            return false;
        }
        let forward = self.reach.borrow_mut().reachable(&graph, start, true);
        sites.iter().any(|&site| site != start && forward.contains(&site))
    }

    /// `success_flag_at`: the value of `$?` where *node* reads it, or `None` when it cannot be
    /// decided.
    pub fn success_flag_at(&self, tree: &Ps1Tree, node: NodeId) -> Option<bool> {
        let (graph, placed) = self.control_flow.locate(tree, node)?;
        let (elements, reaches_entry) = nearest_normal_element_predecessors(&graph, placed);
        let owner = graph.owner;
        if elements.is_empty()
            && reaches_entry
            && matches!(tree.kind(owner), Ps1::Script { .. })
            && !root_may_fail_before_body(tree, owner)
            && !reads_at_the_top_of_a_rerunning_block(tree, node, owner)
        {
            return Some(true);
        }
        if !elements.is_empty() && !reaches_entry && elements.iter().all(|&element| statement_certainly_throws(tree, element)) {
            return Some(false);
        }
        None
    }

    /// `writes_success_flag`: whether *statement* is certain to reset `$?`.
    pub fn writes_success_flag(tree: &Ps1Tree, statement: Option<NodeId>) -> bool {
        statement.is_some_and(|s| matches!(tree.kind(s), Ps1::ExpressionStatement { .. }))
    }

    /// `success_flag_write_observed`: whether removing *statement* would change the value a live
    /// `$?` read sees.
    pub fn success_flag_write_observed(&self, tree: &Ps1Tree, statement: NodeId) -> bool {
        if !Self::writes_success_flag(tree, Some(statement)) {
            return false;
        }
        let sites_by_graph = self.success_site_nodes(tree);
        if sites_by_graph.is_empty() {
            return false;
        }
        let Some((graph, start)) = self.control_flow.locate(tree, statement) else { return false };
        let Some(sites) = sites_by_graph.get(&graph.serial()) else { return false };
        if sites.is_empty() {
            return false;
        }
        let mut seen: HashSet<CfgNode> = HashSet::new();
        seen.insert(start);
        let mut stack = vec![start];
        while let Some(current) = stack.pop() {
            for successor in plain_successors(&graph, current) {
                if !seen.insert(successor) {
                    continue;
                }
                if sites.contains(&successor) {
                    return true;
                }
                if Self::writes_success_flag(tree, graph.element(successor)) {
                    continue;
                }
                stack.push(successor);
            }
        }
        false
    }

    /// `_success_site_nodes`.
    fn success_site_nodes(&self, tree: &Ps1Tree) -> &HashMap<u32, HashSet<CfgNode>> {
        self.success_site_nodes_by_graph.get_or_init(|| {
            let mut by_graph: HashMap<u32, HashSet<CfgNode>> = HashMap::new();
            for &site in &self.success_sites {
                if let Some((graph, node)) = self.control_flow.locate(tree, site) {
                    by_graph.entry(graph.serial()).or_default().insert(node);
                }
            }
            by_graph
        })
    }
}

/// `_nearest_normal_element_predecessors`.
fn nearest_normal_element_predecessors(graph: &ControlFlowGraph, node: CfgNode) -> (Vec<NodeId>, bool) {
    let entry = graph.entry;
    let mut elements: Vec<NodeId> = Vec::new();
    let mut seen_elements: HashSet<NodeId> = HashSet::new();
    let mut reaches_entry = false;
    let mut seen: HashSet<CfgNode> = HashSet::new();
    seen.insert(node);
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        for pred in plain_predecessors(graph, current) {
            if !seen.insert(pred) {
                continue;
            }
            if pred == entry {
                reaches_entry = true;
            } else {
                match graph.element(pred) {
                    None => stack.push(pred),
                    Some(element) => {
                        if seen_elements.insert(element) {
                            elements.push(element);
                        }
                    }
                }
            }
        }
    }
    (elements, reaches_entry)
}

/// `_root_may_fail_before_body`.
fn root_may_fail_before_body(tree: &Ps1Tree, script: NodeId) -> bool {
    let Ps1::Script { param_block, dynamicparam_block, .. } = tree.kind(script) else { return false };
    if let Some(param_block) = param_block {
        if let Ps1::ParamBlock { attributes, parameters } = tree.kind(*param_block) {
            if !attributes.is_empty() {
                return true;
            }
            for &parameter in parameters {
                if let Ps1::ParameterDeclaration { attributes, default_value, .. } = tree.kind(parameter) {
                    if default_value.is_some() || !attributes.is_empty() {
                        return true;
                    }
                }
            }
        }
    }
    match dynamicparam_block {
        Some(block) => tree.kind(*block).body_list().is_some_and(|body| !body.is_empty()),
        None => false,
    }
}

/// `_reads_at_the_top_of_a_rerunning_block`.
fn reads_at_the_top_of_a_rerunning_block(tree: &Ps1Tree, node: NodeId, script: NodeId) -> bool {
    let Ps1::Script { process_block: Some(process), .. } = tree.kind(script) else { return false };
    let process = *process;
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        if c == script {
            break;
        }
        if c == process {
            return true;
        }
        cursor = tree.parent(c);
    }
    false
}

/// `build_error_state_reach(read_sites, control_flow, dominance)`.
pub fn build_error_state_reach<F: Flow<Ps1>>(
    tree: &Ps1Tree,
    read_sites: &ErrorReadSites,
    control_flow: Rc<F>,
    dominance: Rc<DominatorModel<Ps1, F>>,
) -> ErrorStateReach<F> {
    let persistent: Vec<NodeId> = read_sites.persistent.iter().copied().collect();
    let success: Vec<NodeId> = read_sites.success.iter().copied().collect();
    build_error_state_reach_from(tree, &persistent, &success, control_flow, dominance)
}

/// `build_error_state_reach`, with the two channels of `read_sites` (`persistent`, `success`)
/// passed apart.
pub fn build_error_state_reach_from<F: Flow<Ps1>>(
    tree: &Ps1Tree,
    persistent: &[NodeId],
    success: &[NodeId],
    control_flow: Rc<F>,
    dominance: Rc<DominatorModel<Ps1, F>>,
) -> ErrorStateReach<F> {
    let mut by_graph: HashMap<u32, Vec<CfgNode>> = HashMap::new();
    for &site in persistent {
        if let Some((graph, node)) = control_flow.locate(tree, site) {
            by_graph.entry(graph.serial()).or_default().push(node);
        }
    }
    ErrorStateReach::new(by_graph, success.to_vec(), control_flow, ReachabilityQuery::new(dominance, Projection::May))
}
