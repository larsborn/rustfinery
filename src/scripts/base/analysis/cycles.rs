//! Whether a point in a script can be reached more than once: a port of
//! `refinery.lib.scripts.analysis.cycles`.

use std::marker::PhantomData;
use std::rc::Rc;

use super::cfg::{CfgNode, CfgSet, ControlFlowGraph, Flow, Projection};
use crate::scripts::base::tree::{Kind, NodeId, Tree};

/// `BodySite`: the element whose evaluation runs the body `owner` owns, and whether that site
/// runs it more than once; `None` where the language has nothing to say.
pub type BodySite<K> = Rc<dyn Fn(&Tree<K>, NodeId) -> Option<(NodeId, bool)>>;

/// `nodes_on_a_cycle`: the nodes of `graph` that control can return to, under `Projection::May`.
pub fn nodes_on_a_cycle(graph: &ControlFlowGraph) -> CfgSet {
    let condensation = graph.condensation(Projection::May);
    let mut found = CfgSet::new();
    for (number, component) in condensation.components.iter().enumerate() {
        if condensation.looped(number) {
            found.extend(component.iter().copied());
        }
    }
    found
}

/// `CycleModel`: which points of one script can be reached more than once.
pub struct CycleModel<K: Kind, F: Flow<K>> {
    flow: Rc<F>,
    body_site: Option<BodySite<K>>,
    kind: PhantomData<K>,
}

impl<K: Kind, F: Flow<K>> CycleModel<K, F> {
    pub fn new(flow: Rc<F>, body_site: Option<BodySite<K>>) -> CycleModel<K, F> {
        CycleModel { flow, body_site, kind: PhantomData }
    }

    /// `on_a_cycle`: whether control can return to `node` within one invocation of its body; the
    /// cycle set is computed once per graph and kept with it.
    pub fn on_a_cycle(&self, graph: &ControlFlowGraph, node: CfgNode) -> bool {
        graph.derived("CycleModel", || nodes_on_a_cycle(graph)).contains(&node)
    }

    /// `repeats`: whether `element` may be evaluated more than once by one run of the script.
    pub fn repeats(&self, tree: &Tree<K>, element: NodeId) -> bool {
        let mut located = self.flow.locate(tree, element);
        if located.is_none() {
            return true;
        }
        while let Some((graph, node)) = located {
            if self.on_a_cycle(&graph, node) {
                return true;
            }
            let owner = graph.owner;
            let site = match &self.body_site {
                Some(body_site) => body_site(tree, owner),
                None => None,
            };
            match site {
                None => located = self.flow.locate(tree, owner),
                Some((_, true)) => return true,
                Some((invoked_at, false)) => located = self.flow.locate(tree, invoked_at),
            }
        }
        false
    }
}
