//! The language-agnostic half of the script analysis substrate: a port of
//! `refinery.lib.scripts.analysis` (`components`, `cycles`, `cfg`, `dominance`, `liveness`,
//! `reaching`). A language contributes the shape of its statements, by implementing
//! [`cfg::CfgBuilder`], and the oracles the solvers ask about bindings and effects. See the
//! README of `base` for how the reference maps onto this.

pub mod cfg;
pub mod components;
pub mod cycles;
pub mod dominance;
pub mod liveness;
pub mod reaching;

pub use cfg::{
    build_control_flow, distinct, flood, flood_labels, normal_reach, plain_predecessors, plain_successors, reachable_forward_from_any,
    reachable_forward_labels, reachable_from_any, require_sources_in, walk_reading, Apart, ArmFlow, BuilderState, BuiltFor, CfgBuilder, CfgEdge,
    CfgNode, CfgSet, ControlFlowGraph, ControlFlowModel, Draws, ElementLocator, Finalizer, Flow, Graphs, Jump, LabelBits, LabelledReach, Projection,
    Resumption, Target, TargetId, RAISE_TAKEN,
};
pub use components::{strongly_connected_components, Condensation};
pub use cycles::{nodes_on_a_cycle, BodySite, CycleModel};
pub use dominance::{immediate_dominators, DominanceTree, DominatorModel};
pub use liveness::{solve_liveness, Liveness};
pub use reaching::{DefinitionOrder, ReachabilityQuery};
