//! Which write a PowerShell variable read observes: a port of
//! `refinery.lib.scripts.ps1.analysis.dataflow`.
//!
//! The join of the semantic model (`super::model::SemanticModel`), the control-flow model (any
//! [`Flow`] that also lists its graphs, [`FlowGraphs`]) and the block model
//! (`super::blocks::BlockModel`). The memo maps of the reference keyed by `id(...)` are `RefCell`
//! maps keyed by [`NodeId`], `BindingId` and the serial number of a graph; a graph is compared by
//! its serial where the reference compares with `is`. Nothing here recurses but the climb over
//! the scope tree, which is bounded by the nesting of script blocks.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::scripts::base::analysis::cfg::{distinct, CfgNode, ControlFlowGraph, ControlFlowModel, Flow, Graphs, Projection};
use crate::scripts::base::analysis::cycles::CycleModel;
use crate::scripts::base::analysis::dominance::DominatorModel;
use crate::scripts::base::analysis::reaching::{DefinitionOrder, ReachabilityQuery};
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::PS1_AUTOMATIC_VARIABLES;
use crate::scripts::ps1::model::{Ps1, Ps1Tree, ScopeModifier};

use super::blocks::{BlockModel, BlockReach};
use super::model::{is_narrower_qualifier, scope_local_nodes, stands_in_a_trap_body, BindingId, Occurrence, ScopeId, SemanticModel};
use super::opaque::writes_nobody_can_attribute;

/// A control-flow model whose graphs can be listed (`flow.graphs`).
pub trait FlowGraphs {
    fn flow_graphs(&self) -> &Graphs;
}

impl FlowGraphs for ControlFlowModel<Ps1> {
    fn flow_graphs(&self) -> &Graphs {
        &self.graphs
    }
}

/// `Ps1FlowUnknown` (an `enum.Flag`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct FlowUnknown(pub u16);

impl FlowUnknown {
    pub const NONE: FlowUnknown = FlowUnknown(0);
    pub const UNPLACED_WRITE: FlowUnknown = FlowUnknown(1);
    pub const WRITES_IN_SEVERAL_BODIES: FlowUnknown = FlowUnknown(2);
    pub const READ_THROUGH_USING: FlowUnknown = FlowUnknown(4);
    pub const WRITTEN_BY_DEFERRED_BODY: FlowUnknown = FlowUnknown(8);
    pub const WRITTEN_BY_UNREADABLE_NAME: FlowUnknown = FlowUnknown(16);
    pub const SHADOWS_A_WIDER_SCOPE: FlowUnknown = FlowUnknown(32);
    pub const HIDDEN_FROM_A_READER: FlowUnknown = FlowUnknown(64);
    pub const WRITTEN_THROUGH_ITS_VARIABLE: FlowUnknown = FlowUnknown(128);

    pub fn value(self) -> u16 {
        self.0
    }

    pub fn is_none(self) -> bool {
        self.0 == 0
    }

    pub fn intersects(self, other: FlowUnknown) -> bool {
        self.0 & other.0 != 0
    }
}

impl std::ops::BitOr for FlowUnknown {
    type Output = FlowUnknown;
    fn bitor(self, rhs: FlowUnknown) -> FlowUnknown {
        FlowUnknown(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for FlowUnknown {
    fn bitor_assign(&mut self, rhs: FlowUnknown) {
        self.0 |= rhs.0;
    }
}

/// The two `defines` callables of the reference: `_defines_the_value` (every write) and
/// `_gives_the_object` (the writes that rebind the name).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Defines {
    Value,
    Object,
}

impl Defines {
    fn keeps(self, write: &Occurrence) -> bool {
        match self {
            Defines::Value => true,
            Defines::Object => !write.role.through() && !write.may_define(),
        }
    }
}

/// `_BindingWrites`: the writes of one binding placed in the graph that holds them.
struct BindingWrites {
    graph: Rc<ControlFlowGraph>,
    placed: HashMap<NodeId, CfgNode>,
    at: HashMap<CfgNode, Vec<Occurrence>>,
    writes: Vec<Occurrence>,
    definitions: RefCell<HashMap<Defines, Rc<Vec<(NodeId, CfgNode)>>>>,
    orders: RefCell<HashMap<Defines, Rc<RefCell<DefinitionOrder<NodeId>>>>>,
}

impl BindingWrites {
    /// `placed_by`.
    fn placed_by<F: Flow<Ps1>>(tree: &Ps1Tree, flow: &F, writes: &[Occurrence]) -> Option<BindingWrites> {
        let mut graph: Option<Rc<ControlFlowGraph>> = None;
        let mut placed: HashMap<NodeId, CfgNode> = HashMap::new();
        for write in writes {
            let (g, node) = flow.locate(tree, write.node)?;
            if let Some(known) = &graph {
                if known.serial() != g.serial() {
                    return None;
                }
            }
            graph = Some(g);
            placed.insert(write.node, node);
        }
        let graph = graph?;
        let mut at: HashMap<CfgNode, Vec<Occurrence>> = HashMap::new();
        for write in writes {
            at.entry(placed[&write.node]).or_default().push(write.clone());
        }
        Some(BindingWrites {
            graph,
            placed,
            at,
            writes: writes.to_vec(),
            definitions: RefCell::new(HashMap::new()),
            orders: RefCell::new(HashMap::new()),
        })
    }

    fn definitions(&self, defines: Defines) -> Rc<Vec<(NodeId, CfgNode)>> {
        if let Some(found) = self.definitions.borrow().get(&defines) {
            return found.clone();
        }
        let found: Rc<Vec<(NodeId, CfgNode)>> =
            Rc::new(self.writes.iter().filter(|w| defines.keeps(w)).map(|w| (w.node, self.placed[&w.node])).collect());
        self.definitions.borrow_mut().insert(defines, found.clone());
        found
    }

    fn order<F: Flow<Ps1>>(&self, query: &mut ReachabilityQuery<Ps1, F>, defines: Defines) -> Rc<RefCell<DefinitionOrder<NodeId>>> {
        if let Some(found) = self.orders.borrow().get(&defines) {
            return found.clone();
        }
        let found = query.order(&self.graph, &self.definitions(defines));
        self.orders.borrow_mut().insert(defines, found.clone());
        found
    }

    fn at(&self, node: CfgNode) -> &[Occurrence] {
        self.at.get(&node).map(|v| v.as_slice()).unwrap_or(&[])
    }
}

/// `_Selection`.
struct Selection {
    binding: BindingId,
    writes: Rc<BindingWrites>,
    use_: CfgNode,
    on_entry: bool,
    kills: HashSet<CfgNode>,
}

/// `Ps1ObservedWrite`, with the write occurrence `write_observed_at` may name instead.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ObservedWrite {
    Write(NodeId),
    Nothing,
    Unknown,
}

/// Whether a statement may fail where it stands (`can_fail`).
pub type CanFail = Rc<dyn Fn(&Ps1Tree, NodeId) -> bool>;

/// `Ps1VariableFlow`: which write each variable read of one script observes.
pub struct VariableFlow<F: Flow<Ps1> + FlowGraphs> {
    pub semantic: Rc<SemanticModel>,
    pub flow: Rc<F>,
    pub dominators: Rc<DominatorModel<Ps1, F>>,
    pub blocks: Rc<BlockModel>,
    pub cycles: Rc<CycleModel<Ps1, F>>,
    between: RefCell<ReachabilityQuery<Ps1, F>>,
    unknowns: RefCell<HashMap<BindingId, FlowUnknown>>,
    kills: RefCell<HashMap<(u32, String), Rc<HashSet<CfgNode>>>>,
    unattributable: RefCell<HashMap<u32, Rc<Vec<(CfgNode, NodeId)>>>>,
    deferred_unattributable: RefCell<Option<bool>>,
    any_unattributable: RefCell<Option<bool>>,
    any_placed: RefCell<Option<bool>>,
    blocks_by_owner: RefCell<HashMap<NodeId, Rc<Vec<NodeId>>>>,
    deferred_writes: RefCell<HashMap<(String, NodeId), bool>>,
    writes: RefCell<HashMap<BindingId, Option<Rc<BindingWrites>>>>,
    can_fail: Option<CanFail>,
}

impl<F: Flow<Ps1> + FlowGraphs> VariableFlow<F> {
    pub fn new(
        semantic: Rc<SemanticModel>,
        flow: Rc<F>,
        dominators: Rc<DominatorModel<Ps1, F>>,
        blocks: Rc<BlockModel>,
        cycles: Rc<CycleModel<Ps1, F>>,
        can_fail: Option<CanFail>,
    ) -> VariableFlow<F> {
        let between = RefCell::new(ReachabilityQuery::new(dominators.clone(), Projection::May));
        VariableFlow {
            semantic,
            flow,
            dominators,
            blocks,
            cycles,
            between,
            unknowns: RefCell::new(HashMap::new()),
            kills: RefCell::new(HashMap::new()),
            unattributable: RefCell::new(HashMap::new()),
            deferred_unattributable: RefCell::new(None),
            any_unattributable: RefCell::new(None),
            any_placed: RefCell::new(None),
            blocks_by_owner: RefCell::new(HashMap::new()),
            deferred_writes: RefCell::new(HashMap::new()),
            writes: RefCell::new(HashMap::new()),
            can_fail,
        }
    }

    fn any_between(&self, graph: &ControlFlowGraph, source: CfgNode, target: CfgNode, candidates: &HashSet<CfgNode>) -> bool {
        self.between.borrow_mut().any_between(graph, source, target, candidates.iter().copied(), None)
    }

    /// `reaching_definition`: the write occurrence whose value *read* observes.
    pub fn reaching_definition(&self, tree: &Ps1Tree, read: NodeId) -> Option<NodeId> {
        let selection = self.selection(tree, read, Defines::Value)?;
        let writes = &selection.writes;
        let found = {
            let mut between = self.between.borrow_mut();
            let order = writes.order(&mut between, Defines::Value);
            let mut order = order.borrow_mut();
            order.reaching(&mut between, &writes.graph, selection.use_, selection.kills.iter().copied(), selection.on_entry)
        }?;
        if ast::may_be_skipped_by_a_short_circuit(tree, found) {
            return None;
        }
        let definition = writes.placed[&found];
        if !self.observes_completed_store(tree, &writes.graph, definition, selection.use_, true) {
            return None;
        }
        if self.store_may_be_refused(selection.binding, &writes.graph, definition) {
            return None;
        }
        if !self.shared_write_names_a_value(tree, writes, found) {
            return None;
        }
        Some(found)
    }

    /// `_store_may_be_refused`.
    fn store_may_be_refused(&self, binding: BindingId, graph: &ControlFlowGraph, definition: CfgNode) -> bool {
        let name = &self.semantic.binding(binding).name;
        if !self.semantic.variables_given_options().contains(name) {
            return false;
        }
        graph.reached_after_a_throw(definition).is_empty()
    }

    /// `writes_reaching`: every write that may have given *read* the object it holds.
    pub fn writes_reaching(&self, tree: &Ps1Tree, read: NodeId) -> Option<Vec<NodeId>> {
        let selection = self.selection(tree, read, Defines::Object)?;
        let writes = &selection.writes;
        let use_ = selection.use_;
        let mut definitions: Vec<(NodeId, CfgNode)> = writes.definitions(Defines::Object).as_ref().clone();
        if selection.on_entry {
            definitions.retain(|entry| entry.1 != use_);
        }
        let found =
            self.between.borrow().reaching_definitions(&writes.graph, use_, &definitions, selection.kills.iter().copied())?;
        for &write in &found {
            if ast::may_be_skipped_by_a_short_circuit(tree, write) {
                return None;
            }
            if !self.observes_completed_store(tree, &writes.graph, writes.placed[&write], use_, true) {
                return None;
            }
        }
        Some(found)
    }

    /// `_selection`.
    fn selection(&self, tree: &Ps1Tree, read: NodeId, defines: Defines) -> Option<Selection> {
        let binding = self.semantic.binding_of(read)?;
        let record = self.semantic.binding(binding);
        if record.writes.is_empty() || PS1_AUTOMATIC_VARIABLES.contains(&record.name.as_str()) {
            return None;
        }
        if !self.unknowns(tree, binding).is_none() {
            return None;
        }
        if !self.reaches_its_binding(tree, read, binding) {
            return None;
        }
        let writes = self.writes_of(tree, binding)?;
        let graph = writes.graph.clone();
        let use_ = self.position_of(tree, read, &graph)?;
        let here: Vec<&Occurrence> = writes.at(use_).iter().filter(|w| defines.keeps(w)).collect();
        let on_entry = !here.is_empty() && here.iter().all(|w| self.stores_after(tree, use_, &graph, read, w.node));
        let mut kills: HashSet<CfgNode> = self.block_kills(tree, &graph, &record.name).as_ref().clone();
        kills.extend(self.unattributable_kills(tree, &graph, read, use_));
        Some(Selection { binding, writes, use_, on_entry, kills })
    }

    /// `_writes_of`.
    fn writes_of(&self, tree: &Ps1Tree, binding: BindingId) -> Option<Rc<BindingWrites>> {
        if let Some(found) = self.writes.borrow().get(&binding) {
            return found.clone();
        }
        let found = BindingWrites::placed_by(tree, self.flow.as_ref(), &self.semantic.binding(binding).writes).map(Rc::new);
        self.writes.borrow_mut().insert(binding, found.clone());
        found
    }

    /// `_reaches_its_binding`.
    fn reaches_its_binding(&self, tree: &Ps1Tree, read: NodeId, binding: BindingId) -> bool {
        if let Ps1::Variable { scope, .. } = tree.kind(read) {
            if *scope != ScopeModifier::None && *scope != ScopeModifier::Variable {
                return true;
            }
        }
        let target = self.semantic.binding(binding).scope;
        let mut scope = self.semantic.scope_of(read);
        while let Some(s) = scope {
            if s == target {
                break;
            }
            let node = self.semantic.scope(s).node;
            if !matches!(tree.kind(node), Ps1::ScriptBlock { .. }) {
                return false;
            }
            if self.blocks.facts(tree, node).reach != BlockReach::Immediate {
                return false;
            }
            scope = self.semantic.scope(s).parent;
        }
        scope == Some(target)
    }

    /// `_shared_write_names_a_value`.
    fn shared_write_names_a_value(&self, tree: &Ps1Tree, writes: &BindingWrites, found: NodeId) -> bool {
        writes
            .at(writes.placed[&found])
            .iter()
            .filter(|w| w.may_define() && w.node == found)
            .all(|w| self.alias_holds_at(tree, w, &writes.graph))
    }

    /// `_alias_holds_at` (not kept: the answer is pure and cheap to repeat).
    fn alias_holds_at(&self, tree: &Ps1Tree, shared: &Occurrence, graph: &Rc<ControlFlowGraph>) -> bool {
        let Some(store) = self.flow.locate(tree, shared.node) else { return false };
        if store.0.serial() != graph.serial() {
            return false;
        }
        for link in &shared.shared_through {
            if !link.certain {
                return false;
            }
            let Some(placed) = self.flow.locate(tree, link.definition) else { return false };
            if placed.0.serial() != graph.serial() || placed.1 == store.1 {
                return false;
            }
            if !self.dominators.dominates_node(graph, placed.1, store.1, Projection::May) {
                return false;
            }
            let mut rebinds: HashSet<CfgNode> = HashSet::new();
            for side in [link.first, link.second] {
                if !self.unknowns(tree, side).is_none() {
                    return false;
                }
                let record = self.semantic.binding(side);
                rebinds.extend(self.block_kills(tree, graph, &record.name).iter().copied());
                for write in &record.writes {
                    if write.role.through() || write.node == link.definition {
                        continue;
                    }
                    let Some(where_) = self.flow.locate(tree, write.node) else { return false };
                    if where_.0.serial() != graph.serial() {
                        return false;
                    }
                    if where_.1 == store.1 {
                        return false;
                    }
                    rebinds.insert(where_.1);
                }
            }
            if self.any_between(graph, placed.1, store.1, &rebinds) {
                return false;
            }
        }
        true
    }

    /// `write_observed_at`: the write of the script's own binding of *key* whose value stands
    /// where *site* is evaluated, or why none can be named.
    pub fn write_observed_at(&self, tree: &Ps1Tree, key: &str, site: NodeId) -> ObservedWrite {
        let Some(graph) = self.flow.graph_of(self.semantic.root) else { return ObservedWrite::Unknown };
        if self.doubt_without_a_point(tree) {
            return ObservedWrite::Unknown;
        }
        if self.semantic.variables_handed_out().contains(key) {
            return ObservedWrite::Unknown;
        }
        if self.deferred_body_writes(tree, key, self.semantic.root) {
            return ObservedWrite::Unknown;
        }
        let Some((located, use_)) = self.flow.locate(tree, site) else { return ObservedWrite::Unknown };
        if located.serial() != graph.serial() {
            return ObservedWrite::Unknown;
        }
        let mut kills: HashSet<CfgNode> = self.block_kills(tree, &graph, key).as_ref().clone();
        kills.extend(self.unattributable_kills(tree, &graph, site, use_));
        let binding = self.semantic.binding_in(self.semantic.root_scope, key);
        let binding = match binding {
            Some(b) if !self.semantic.binding(b).writes.is_empty() => b,
            _ => {
                if self.any_between(&graph, graph.entry, use_, &kills) {
                    return ObservedWrite::Unknown;
                }
                return ObservedWrite::Nothing;
            }
        };
        let hidden = FlowUnknown::READ_THROUGH_USING | FlowUnknown::SHADOWS_A_WIDER_SCOPE | FlowUnknown::HIDDEN_FROM_A_READER;
        if self.unknowns(tree, binding).intersects(hidden) {
            return ObservedWrite::Unknown;
        }
        let Some(writes) = self.writes_of(tree, binding) else { return ObservedWrite::Unknown };
        if writes.graph.serial() != graph.serial() {
            return ObservedWrite::Unknown;
        }
        let here = writes.at(use_);
        let on_entry = !here.is_empty() && here.iter().all(|w| self.stores_after(tree, use_, &graph, site, w.node));
        let found = {
            let mut between = self.between.borrow_mut();
            let order = writes.order(&mut between, Defines::Value);
            let mut order = order.borrow_mut();
            order.reaching(&mut between, &graph, use_, kills.iter().copied(), on_entry)
        };
        if let Some(found) = found {
            if !self.observes_completed_store(tree, &graph, writes.placed[&found], use_, true) {
                return ObservedWrite::Unknown;
            }
            if !self.shared_write_names_a_value(tree, &writes, found) {
                return ObservedWrite::Unknown;
            }
            return ObservedWrite::Write(found);
        }
        let mut blocking = kills;
        for &node in writes.at.keys() {
            if !(on_entry && node == use_) {
                blocking.insert(node);
            }
        }
        if self.any_between(&graph, graph.entry, use_, &blocking) {
            return ObservedWrite::Unknown;
        }
        ObservedWrite::Nothing
    }

    /// `written_before`: whether a write of the binding *read* names has certainly run by the
    /// time *read* is evaluated.
    pub fn written_before(&self, tree: &Ps1Tree, read: NodeId) -> bool {
        let Some(binding) = self.semantic.binding_of(read) else { return false };
        let record = self.semantic.binding(binding);
        if record.writes.is_empty() {
            return false;
        }
        let mut positions: HashMap<u32, Option<CfgNode>> = HashMap::new();
        for write in &record.writes {
            let Some((graph, at)) = self.flow.locate(tree, write.node) else { continue };
            let use_ = *positions.entry(graph.serial()).or_insert_with(|| self.position_of(tree, read, &graph));
            let Some(use_) = use_ else { continue };
            if at != use_ {
                if self.dominators.dominates_node(&graph, at, use_, Projection::May)
                    && self.observes_completed_store(tree, &graph, at, use_, false)
                {
                    return true;
                }
            } else if self.runs_before(tree, &graph, use_, read, write.node) {
                return true;
            }
        }
        false
    }

    /// `_runs_before`.
    fn runs_before(&self, tree: &Ps1Tree, graph: &ControlFlowGraph, use_: CfgNode, read: NodeId, write: NodeId) -> bool {
        if read == write {
            return false;
        }
        let Some(element) = graph.element(use_) else { return false };
        if self.cycles.repeats(tree, element) {
            return false;
        }
        match self.flow.locate(tree, read) {
            Some((g, n)) if g.serial() == graph.serial() && n == use_ => {}
            _ => return false,
        }
        for node in ast::in_evaluation_order(tree, element) {
            if node == write {
                return true;
            }
            if node == read {
                return false;
            }
        }
        false
    }

    /// `foreign_write_before`.
    pub fn foreign_write_before(&self, tree: &Ps1Tree, read: NodeId) -> bool {
        if !self.ambient_value_survives(tree, read) {
            return true;
        }
        let Some(binding) = self.semantic.binding_of(read) else { return true };
        let record = self.semantic.binding(binding);
        let mut positions: HashMap<u32, Option<CfgNode>> = HashMap::new();
        for write in &record.writes {
            let Some((graph, _)) = self.flow.locate(tree, write.node) else { return true };
            let use_ = *positions.entry(graph.serial()).or_insert_with(|| self.position_of(tree, read, &graph));
            let Some(use_) = use_ else { return true };
            let kills = self.block_kills(tree, &graph, &record.name);
            if self.any_between(&graph, graph.entry, use_, &kills) {
                return true;
            }
        }
        false
    }

    /// `unknowns`: every reason *binding*'s values cannot be tracked.
    pub fn unknowns(&self, tree: &Ps1Tree, binding: BindingId) -> FlowUnknown {
        if let Some(&found) = self.unknowns.borrow().get(&binding) {
            return found;
        }
        let found = self.compute_unknowns(tree, binding);
        self.unknowns.borrow_mut().insert(binding, found);
        found
    }

    fn compute_unknowns(&self, tree: &Ps1Tree, binding: BindingId) -> FlowUnknown {
        let record = self.semantic.binding(binding);
        let mut found = FlowUnknown::NONE;
        if record.read_through_using {
            found |= FlowUnknown::READ_THROUGH_USING;
        }
        if shadows_a_wider_scope(tree, &self.semantic, binding) {
            found |= FlowUnknown::SHADOWS_A_WIDER_SCOPE;
        }
        if self.hidden_from_a_reader(tree, binding) {
            found |= FlowUnknown::HIDDEN_FROM_A_READER;
        }
        if self.semantic.variables_handed_out().contains(&record.name) {
            found |= FlowUnknown::WRITTEN_THROUGH_ITS_VARIABLE;
        }
        let mut graphs: HashSet<u32> = HashSet::new();
        for write in &record.writes {
            match self.flow.locate(tree, write.node) {
                None => found |= FlowUnknown::UNPLACED_WRITE,
                Some((graph, _)) => {
                    graphs.insert(graph.serial());
                }
            }
        }
        if graphs.len() > 1 {
            found |= FlowUnknown::WRITES_IN_SEVERAL_BODIES;
        }
        let scope = self.semantic.scope(record.scope);
        if self.deferred_body_writes(tree, &record.name, scope.node) {
            found |= FlowUnknown::WRITTEN_BY_DEFERRED_BODY;
        }
        if scope.writes_unreadable_names || self.deferred_unattributable_writes(tree) {
            found |= FlowUnknown::WRITTEN_BY_UNREADABLE_NAME;
        }
        found
    }

    /// `_hidden_from_a_reader`.
    fn hidden_from_a_reader(&self, tree: &Ps1Tree, binding: BindingId) -> bool {
        let record = self.semantic.binding(binding);
        if !record.writes.iter().any(|w| makes_private(tree, w)) {
            return false;
        }
        let scope = self.semantic.scope(record.scope);
        record
            .reads
            .iter()
            .any(|read| self.semantic.scope_of(read.node) != Some(record.scope) || stands_in_a_trap_body(tree, read.node, scope))
    }

    /// `position_of`: the node of *graph* at which *read* is evaluated.
    pub fn position_of(&self, tree: &Ps1Tree, read: NodeId, graph: &ControlFlowGraph) -> Option<CfgNode> {
        self.positions_on_the_way_out(tree, read).into_iter().find(|(g, _)| g.serial() == graph.serial()).map(|(_, n)| n)
    }

    /// `positions_on_the_way_out`.
    pub fn positions_on_the_way_out(&self, tree: &Ps1Tree, node: NodeId) -> Vec<(Rc<ControlFlowGraph>, CfgNode)> {
        let mut out = Vec::new();
        let mut located = self.flow.locate(tree, node);
        while let Some((graph, at)) = located {
            let owner = graph.owner;
            out.push((graph, at));
            if !matches!(tree.kind(owner), Ps1::ScriptBlock { .. }) {
                break;
            }
            let facts = self.blocks.facts(tree, owner);
            let Some(site) = facts.site else { break };
            if facts.reach != BlockReach::Immediate {
                break;
            }
            located = self.flow.locate(tree, site);
        }
        out
    }

    /// `_stores_after`.
    fn stores_after(&self, tree: &Ps1Tree, use_: CfgNode, graph: &ControlFlowGraph, read: NodeId, write: NodeId) -> bool {
        let placed = self.flow.locate(tree, write);
        let element = match (graph.element(use_), placed) {
            (Some(e), Some((_, n))) if n == use_ => e,
            _ => return false,
        };
        if self.cycles.repeats(tree, element) {
            return false;
        }
        for node in ast::in_evaluation_order(tree, element) {
            if node == read {
                return true;
            }
            if node == write {
                return false;
            }
        }
        false
    }

    /// `_deferred_body_writes`.
    fn deferred_body_writes(&self, tree: &Ps1Tree, key: &str, own: NodeId) -> bool {
        let cached = (key.to_string(), own);
        if let Some(&found) = self.deferred_writes.borrow().get(&cached) {
            return found;
        }
        let found = self.find_deferred_body_writes(tree, key, own);
        self.deferred_writes.borrow_mut().insert(cached, found);
        found
    }

    /// `_find_deferred_body_writes`.
    fn find_deferred_body_writes(&self, tree: &Ps1Tree, key: &str, own: NodeId) -> bool {
        for &block in self.blocks_of(tree, self.semantic.root).iter() {
            if block == own {
                continue;
            }
            let facts = self.blocks.facts(tree, block);
            if !matches!(facts.reach, BlockReach::Stored | BlockReach::Unknown) {
                continue;
            }
            if self.blocks.writes_reaching_caller(tree, block).iter().any(|w| w.key == key) {
                return true;
            }
        }
        false
    }

    /// `_blocks_of`.
    fn blocks_of(&self, tree: &Ps1Tree, owner: NodeId) -> Rc<Vec<NodeId>> {
        if let Some(found) = self.blocks_by_owner.borrow().get(&owner) {
            return found.clone();
        }
        let found: Rc<Vec<NodeId>> =
            Rc::new(tree.walk(owner).into_iter().filter(|&n| matches!(tree.kind(n), Ps1::ScriptBlock { .. })).collect());
        self.blocks_by_owner.borrow_mut().insert(owner, found.clone());
        found
    }

    /// `_block_kills`.
    fn block_kills(&self, tree: &Ps1Tree, graph: &ControlFlowGraph, name: &str) -> Rc<HashSet<CfgNode>> {
        let key = (graph.serial(), name.to_string());
        if let Some(found) = self.kills.borrow().get(&key) {
            return found.clone();
        }
        let mut kills: HashSet<CfgNode> = HashSet::new();
        for &block in self.blocks_of(tree, graph.owner).iter() {
            if !self.blocks.writes_reaching_caller(tree, block).iter().any(|w| w.key == name) {
                continue;
            }
            if let Some((g, node)) = self.flow.locate(tree, block) {
                if g.serial() == graph.serial() {
                    kills.insert(node);
                }
            }
        }
        let found = Rc::new(kills);
        self.kills.borrow_mut().insert(key, found.clone());
        found
    }

    /// `unattributable_writes`.
    pub fn unattributable_writes(&self, tree: &Ps1Tree, graph: &ControlFlowGraph) -> Vec<CfgNode> {
        distinct(self.unattributable_pairs(tree, graph).iter().map(|(node, _)| *node))
    }

    /// `_unattributable_pairs`.
    fn unattributable_pairs(&self, tree: &Ps1Tree, graph: &ControlFlowGraph) -> Rc<Vec<(CfgNode, NodeId)>> {
        if let Some(found) = self.unattributable.borrow().get(&graph.serial()) {
            return found.clone();
        }
        let found = Rc::new(self.find_unattributable(tree, graph));
        self.unattributable.borrow_mut().insert(graph.serial(), found.clone());
        found
    }

    /// `_find_unattributable`.
    fn find_unattributable(&self, tree: &Ps1Tree, graph: &ControlFlowGraph) -> Vec<(CfgNode, NodeId)> {
        let mut out = Vec::new();
        for node in scope_local_nodes(tree, graph.owner) {
            if matches!(tree.kind(node), Ps1::ScriptBlock { .. }) {
                if !self.blocks.unattributable_writes_reaching_caller(tree, node) {
                    continue;
                }
            } else if !writes_nobody_can_attribute(tree, node) {
                continue;
            }
            if let Some((g, at)) = self.flow.locate(tree, node) {
                if g.serial() == graph.serial() {
                    out.push((at, node));
                }
            }
        }
        out
    }

    /// `_unattributable_kills`.
    fn unattributable_kills(&self, tree: &Ps1Tree, graph: &ControlFlowGraph, read: NodeId, use_: CfgNode) -> HashSet<CfgNode> {
        let pairs = self.unattributable_pairs(tree, graph);
        let mut kills: HashSet<CfgNode> = pairs.iter().map(|(n, _)| *n).collect();
        if !kills.contains(&use_) {
            return kills;
        }
        if pairs.iter().any(|&(node, effect)| node == use_ && !self.runs_after(tree, graph, use_, read, effect)) {
            return kills;
        }
        kills.remove(&use_);
        kills
    }

    /// `runs_after`: whether *effect* runs its unreadable code only once *read* has been
    /// evaluated, both parts of the one statement *use_* stands for.
    pub fn runs_after(&self, tree: &Ps1Tree, graph: &ControlFlowGraph, use_: CfgNode, read: NodeId, effect: NodeId) -> bool {
        let Some(element) = graph.element(use_) else { return false };
        if self.cycles.repeats(tree, element) {
            return false;
        }
        if !matches!(tree.kind(effect), Ps1::ScriptBlock { .. }) && tree.is_descendant_of(read, effect) {
            return true;
        }
        match self.flow.locate(tree, read) {
            Some((g, _)) if g.serial() == graph.serial() => {}
            _ => return false,
        }
        for node in ast::in_evaluation_order(tree, element) {
            if node == read {
                return true;
            }
            if node == effect {
                return false;
            }
        }
        false
    }

    /// `ambient_value_survives`.
    pub fn ambient_value_survives(&self, tree: &Ps1Tree, read: NodeId) -> bool {
        if self.doubt_without_a_point(tree) {
            return false;
        }
        if self.semantic.variables_handed_out().contains(&ast::binding_key(tree, read)) {
            return false;
        }
        let Some(graph) = self.flow.graph_of(self.semantic.root) else { return false };
        let Some(use_) = self.position_of(tree, read, &graph) else {
            return !self.any_placed_unattributable_write(tree);
        };
        let kills = self.unattributable_kills(tree, &graph, read, use_);
        !self.any_between(&graph, graph.entry, use_, &kills)
    }

    /// `_any_placed_unattributable_write`.
    fn any_placed_unattributable_write(&self, tree: &Ps1Tree) -> bool {
        if let Some(found) = *self.any_placed.borrow() {
            return found;
        }
        let graphs: Vec<Rc<ControlFlowGraph>> = self.flow.flow_graphs().values().cloned().collect();
        let found = graphs.iter().any(|g| !self.unattributable_pairs(tree, g).is_empty());
        *self.any_placed.borrow_mut() = Some(found);
        found
    }

    /// `has_unattributable_writes`.
    pub fn has_unattributable_writes(&self, tree: &Ps1Tree) -> bool {
        self.doubt_without_a_point(tree) || self.any_placed_unattributable_write(tree)
    }

    /// `unattributable_write_may_precede`.
    pub fn unattributable_write_may_precede(&self, tree: &Ps1Tree, site: NodeId) -> bool {
        if !self.has_unattributable_writes(tree) {
            return false;
        }
        if self.deferred_unattributable_writes(tree) {
            return true;
        }
        let Some(graph) = self.flow.graph_of(self.semantic.root) else { return true };
        let Some(use_) = self.position_of(tree, site, &graph) else { return true };
        let mut blocking = self.unattributable_kills(tree, &graph, site, use_);
        for &source in self.semantic.doubt_sources() {
            let source = where_it_is_handed_on(tree, source);
            let Some(position) = self.position_of(tree, source, &graph) else { return true };
            if position == use_ {
                if !self.runs_after(tree, &graph, use_, site, source) {
                    return true;
                }
                continue;
            }
            blocking.insert(position);
        }
        self.any_between(&graph, graph.entry, use_, &blocking)
    }

    /// `_doubt_without_a_point`.
    fn doubt_without_a_point(&self, tree: &Ps1Tree) -> bool {
        if let Some(found) = *self.any_unattributable.borrow() {
            return found;
        }
        let found = self.deferred_unattributable_writes(tree)
            || scopes_of(&self.semantic, self.semantic.root_scope).into_iter().any(|s| self.semantic.scope(s).writes_unreadable_names);
        *self.any_unattributable.borrow_mut() = Some(found);
        found
    }

    /// `deferred_unattributable_writes`.
    pub fn deferred_unattributable_writes(&self, tree: &Ps1Tree) -> bool {
        if let Some(found) = *self.deferred_unattributable.borrow() {
            return found;
        }
        let found = self.blocks_of(tree, self.semantic.root).iter().any(|&block| {
            matches!(self.blocks.facts(tree, block).reach, BlockReach::Stored | BlockReach::Unknown)
                && self.blocks.unattributable_writes_reaching_caller(tree, block)
        });
        *self.deferred_unattributable.borrow_mut() = Some(found);
        found
    }

    /// `_observes_completed_store`.
    fn observes_completed_store(&self, tree: &Ps1Tree, graph: &ControlFlowGraph, definition: CfgNode, use_: CfgNode, grant: bool) -> bool {
        if grant {
            if let (Some(can_fail), Some(element)) = (&self.can_fail, graph.element(definition)) {
                if !can_fail(tree, element) {
                    return true;
                }
            }
        }
        !graph.reached_after_a_throw(definition).contains(&use_)
    }
}

/// `_WIDER_SCOPES`.
fn is_wider_scope(scope: ScopeModifier) -> bool {
    matches!(scope, ScopeModifier::Global | ScopeModifier::Using)
}

/// `_shadows_a_wider_scope`.
fn shadows_a_wider_scope(tree: &Ps1Tree, semantic: &SemanticModel, binding: BindingId) -> bool {
    let record = semantic.binding(binding);
    let spelled: Vec<&Occurrence> = record.writes.iter().filter(|w| !w.may_define()).collect();
    let mut wider =
        spelled.iter().filter(|w| matches!(tree.kind(w.node), Ps1::Variable { scope, .. } if is_wider_scope(*scope))).count();
    let mut narrower = spelled.len() - wider;
    for read in &record.reads {
        let Ps1::Variable { scope, .. } = tree.kind(read.node) else { continue };
        if is_wider_scope(*scope) {
            wider += 1;
        } else if is_narrower_qualifier(*scope) {
            narrower += 1;
        }
    }
    wider > 0 && narrower > 0
}

/// `_makes_private`.
fn makes_private(tree: &Ps1Tree, write: &Occurrence) -> bool {
    if write.may_define() {
        return false;
    }
    match tree.kind(write.node) {
        Ps1::Variable { scope, .. } => *scope == ScopeModifier::Private,
        Ps1::CommandInvocation { .. } => {
            let Some(option) = ast::bound_argument_value(tree, write.node, "option") else { return false };
            match ast::string_value_ref(tree, Some(option)) {
                None => true,
                Some(written) => pystr::lower(&written).contains("private"),
            }
        }
        _ => false,
    }
}

/// `_scopes_of`: *scope* and every scope nested inside it, in pre-order.
fn scopes_of(semantic: &SemanticModel, scope: ScopeId) -> Vec<ScopeId> {
    let mut out = Vec::new();
    let mut stack = vec![scope];
    while let Some(s) = stack.pop() {
        out.push(s);
        stack.extend(semantic.scope(s).children.iter().rev().copied());
    }
    out
}

/// `_where_it_is_handed_on`.
fn where_it_is_handed_on(tree: &Ps1Tree, source: NodeId) -> NodeId {
    let mut node = source;
    loop {
        let Some(parent) = tree.parent(node) else { return node };
        match tree.kind(parent) {
            Ps1::MemberAccess { object, .. } if *object == Some(node) => node = parent,
            Ps1::InvokeMember { object, .. } if *object == Some(node) => return parent,
            _ => return node,
        }
    }
}

/// `build_variable_flow`.
pub fn build_variable_flow<F: Flow<Ps1> + FlowGraphs>(
    semantic: Rc<SemanticModel>,
    flow: Rc<F>,
    dominators: Rc<DominatorModel<Ps1, F>>,
    blocks: Rc<BlockModel>,
    cycles: Rc<CycleModel<Ps1, F>>,
    can_fail: Option<CanFail>,
) -> VariableFlow<F> {
    VariableFlow::new(semantic, flow, dominators, blocks, cycles, can_fail)
}
