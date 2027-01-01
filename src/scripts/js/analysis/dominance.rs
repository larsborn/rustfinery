//! A port of `refinery.lib.scripts.js.analysis.dominance`: dominance over the per-function
//! control-flow graphs, and the ordering of a definition before the invocations of a function.
//!
//! Port notes:
//! - [`DominanceModel`] holds the language-independent `DominatorModel` (`base`, an `Rc` so that a
//!   `ReachabilityQuery` can share it; `Deref` reaches its methods), the control-flow model and the
//!   intrinsic writes. It does not hold the semantic model: every query takes `tree: &JsTree,
//!   model: &SemanticModel` (the model the dominance was built over), as the model queries do.
//! - `Node | _HandOver` is [`Point`]; a hand-over is compared by identity (`Rc::ptr_eq`).
//!   `Node | CfgNode`, the key of the invocation orders, is [`OrderKey`].
//! - Every `NotedAnswers` is behind a `RefCell` and asked through [`noted_answer`], which holds no
//!   borrow while the answer is computed (a computation asks the same record again).
//! - `none_can_precede` takes the grouped nodes as `IndexMap<NodeId, Vec<NodeId>>` (the inner
//!   mapping of the reference is keyed by the identity of its values) and the three callables
//!   as `&mut dyn FnMut`.
//! - Nothing here recurses in the reference (the searches keep explicit stacks), so nothing
//!   counts frames.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::analysis::cfg::{CfgNode, ControlFlowGraph, Projection};
use crate::scripts::base::analysis::dominance::DominatorModel;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::cfg::{build_control_flow_model, evaluated_part, JsControlFlowModel};
use crate::scripts::js::analysis::evaluation::{enclosing_run, evaluated_whenever_completed};
use crate::scripts::js::analysis::intrinsics::{build_intrinsic_writes, IntrinsicWrites, SPECIES_KEYS};
use crate::scripts::js::analysis::model::{
    enclosing_member_access, enclosing_operator, is_invocation_target, is_member_write_target, is_simple_assignment_target, noted, BindingId,
    FunctionNames, JsModel, SemanticModel,
};
use crate::scripts::js::analysis::reads::{
    self, enter_read_path, new_notes, notes_the_code_around, noting, read_the_code_of, NotedAnswers, Notes, ReadKind,
};
use crate::scripts::js::analysis::units::stands_at_the_top;
use crate::scripts::js::keys::{key_may_be, key_text};
use crate::scripts::js::model::{object_member_access_runs_accessor, strip_parens, value_is_discarded, Js, JsTree};

/// `NotedAnswers.answer` over a record behind a `RefCell`: no borrow is held while `compute`
/// runs, so that it may ask the same record (`kept`, `keep`) again.
pub(crate) fn noted_answer<K: Hash + Eq + Clone, A: Clone>(
    memo: &RefCell<NotedAnswers<K, A, JsModel>>,
    key: K,
    compute: impl FnOnce(&Notes<JsModel>) -> A,
) -> A {
    let kept = memo.borrow().kept(&key);
    if let Some((answer, notes)) = kept {
        reads::take(&notes);
        return answer;
    }
    let notes = new_notes::<JsModel>();
    let answer = {
        let _frame = noting(&notes);
        compute(&notes)
    };
    memo.borrow_mut().keep(key, answer.clone(), notes.clone());
    reads::take(&notes);
    answer
}

/// Notes a read path of `kind` without a subject.
pub(crate) fn noted_kind(kind: ReadKind) {
    let _ = enter_read_path::<JsModel>(kind, None, &[]);
}

/// `_HandOver`: the moment one local object reaches code that can call a function installed on
/// it without reading the key the function is stored at.
#[derive(Debug)]
pub struct HandOver {
    pub points: Vec<NodeId>,
    pub reads: IndexMap<String, Vec<NodeId>>,
    pub unnamed: Vec<NodeId>,
    pub surfaces: Vec<NodeId>,
    pub exported: bool,
}

/// `Node | _HandOver`: a node of the ordering graph.
#[derive(Clone, Debug)]
pub enum Point {
    Node(NodeId),
    HandOver(Rc<HandOver>),
}

impl PartialEq for Point {
    fn eq(&self, other: &Point) -> bool {
        match (self, other) {
            (Point::Node(a), Point::Node(b)) => a == b,
            (Point::HandOver(a), Point::HandOver(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for Point {}

impl Hash for Point {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Point::Node(n) => {
                0u8.hash(state);
                n.hash(state);
            }
            Point::HandOver(h) => {
                1u8.hash(state);
                (Rc::as_ptr(h) as usize).hash(state);
            }
        }
    }
}

/// `Node | CfgNode`: what the invocation orders of a definition are kept by.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum OrderKey {
    Node(NodeId),
    Cfg(CfgNode),
}

/// `SiteReach`: what some nodes of one body reach in its graph.
#[derive(Clone, Debug)]
pub struct SiteReach {
    pub graph: Rc<ControlFlowGraph>,
    pub ids: HashSet<CfgNode>,
}

type Orders = Rc<RefCell<NotedAnswers<Point, bool, JsModel>>>;
type Entered = Rc<RefCell<NotedAnswers<NodeId, bool, JsModel>>>;

/// `_DominanceAnswers`.
#[derive(Default)]
struct DominanceAnswers {
    reference_points: RefCell<NotedAnswers<NodeId, Option<Vec<Point>>, JsModel>>,
    invocation_orders: RefCell<HashMap<OrderKey, Orders>>,
    entered_from: RefCell<HashMap<NodeId, Entered>>,
    hand_overs: RefCell<NotedAnswers<BindingId, Option<Rc<HandOver>>, JsModel>>,
    runs_with_its_node: RefCell<NotedAnswers<NodeId, bool, JsModel>>,
    lifts: RefCell<NotedAnswers<NodeId, Vec<(NodeId, NodeId)>, JsModel>>,
}

/// `_may_name_the_prototype`.
fn may_name_the_prototype(tree: &JsTree, access: NodeId) -> bool {
    key_may_be(tree, access, &*SPECIES_KEYS)
}

/// `_may_hand_out_the_prototype`.
fn may_hand_out_the_prototype(tree: &JsTree, access: NodeId) -> bool {
    may_name_the_prototype(tree, access) && !is_invocation_target(tree, access) && !is_member_write_target(tree, access)
}

/// `DominanceModel`: dominator relations for the per-function graphs of one script, built over a
/// `SemanticModel`.
pub struct DominanceModel {
    pub base: Rc<DominatorModel<Js, JsControlFlowModel>>,
    runs: Rc<JsControlFlowModel>,
    /// `model.root`.
    pub root: NodeId,
    /// The semantic model the dominance was built over (`model`), shared with the cache.
    pub model: Rc<RefCell<SemanticModel>>,
    pub intrinsic_writes: Rc<IntrinsicWrites>,
    answers: DominanceAnswers,
}

impl Deref for DominanceModel {
    type Target = DominatorModel<Js, JsControlFlowModel>;
    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl DominanceModel {
    /// `DominanceModel(model, control_flow, intrinsic_writes=...)`. A caller reads
    /// `tree.failed()` before it uses the model.
    pub fn new(
        tree: &mut JsTree,
        shared: &Rc<RefCell<SemanticModel>>,
        control_flow: Option<Rc<JsControlFlowModel>>,
        intrinsic_writes: Option<Rc<IntrinsicWrites>>,
    ) -> DominanceModel {
        let guard = shared.borrow();
        let model: &SemanticModel = &guard;
        let flow = match control_flow {
            Some(flow) => flow,
            None => Rc::new(build_control_flow_model(tree, model.root)),
        };
        let intrinsic_writes = match intrinsic_writes {
            Some(writes) => writes,
            None => Rc::new(build_intrinsic_writes(tree, model, None)),
        };
        DominanceModel {
            base: Rc::new(DominatorModel::new(flow.clone())),
            runs: flow,
            root: model.root,
            model: shared.clone(),
            intrinsic_writes,
            answers: DominanceAnswers::default(),
        }
    }

    /// `control_flow`.
    pub fn control_flow(&self) -> &Rc<JsControlFlowModel> {
        &self.runs
    }

    /// `completes_before` (read path `GRAPH`).
    pub fn completes_before(&self, tree: &JsTree, definition: NodeId, point: NodeId) -> bool {
        noted_kind(ReadKind::Graph);
        self.runs_with_its_node(tree, definition) && self.statement_completes_before(tree, definition, point)
    }

    /// `_statement_completes_before`.
    fn statement_completes_before(&self, tree: &JsTree, definition: NodeId, point: NodeId) -> bool {
        if point == self.root {
            return self.completes_before_the_end(tree, definition);
        }
        match self.base.locate_pair(tree, definition, point) {
            Some((graph, a, b)) => self.completes_before_node(tree, &graph, a, b),
            None => false,
        }
    }

    /// `_completes_before_the_end`.
    fn completes_before_the_end(&self, tree: &JsTree, definition: NodeId) -> bool {
        self.completes_before_exit(tree, self.root, definition)
    }

    /// `_completes_before_exit`.
    fn completes_before_exit(&self, tree: &JsTree, activation: NodeId, definition: NodeId) -> bool {
        let graph = self.runs.graph_of(activation);
        let located = self.base.locate(tree, definition);
        let (Some(graph), Some((home, node))) = (graph, located) else { return false };
        if !Rc::ptr_eq(&home, &graph) {
            return false;
        }
        let exit = graph.exit;
        graph
            .predecessors(exit)
            .iter()
            .filter(|&&source| graph.completes_into(source, exit))
            .all(|&source| source == node || self.completes_before_node(tree, &graph, node, source))
    }

    /// `completes_before_node`.
    pub fn completes_before_node(&self, tree: &JsTree, graph: &ControlFlowGraph, a: CfgNode, b: CfgNode) -> bool {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        if a == b || !self.base.dominates_node(graph, a, b, Projection::May) {
            return false;
        }
        let thrown = graph.reached_after_a_throw(a);
        if !thrown.contains(&b) {
            return true;
        }
        let Some(element) = graph.element(a) else { return false };
        let part = evaluated_part(tree, graph, element);
        model.reading_the_code_around(tree, part, || model.statement_cannot_throw(tree, Some(part), None))
    }

    /// `runs_before_function` (read path `GRAPH`).
    pub fn runs_before_function(&self, tree: &JsTree, definition: NodeId, function: NodeId) -> bool {
        noted_kind(ReadKind::Graph);
        self.runs_with_its_node(tree, definition) && self.ordered(tree, definition, function)
    }

    /// `runs_before_every_invocation` (read path `GRAPH`).
    pub fn runs_before_every_invocation(&self, tree: &JsTree, definition: NodeId, function: NodeId) -> bool {
        noted_kind(ReadKind::Graph);
        if !self.runs_before_function(tree, definition, function) {
            return false;
        }
        self.lifts(tree, definition).iter().any(|&(_, owner)| self.entered(tree, owner, function))
    }

    /// `runs_before` (read path `GRAPH`).
    pub fn runs_before(&self, tree: &JsTree, definition: NodeId, reference: NodeId) -> bool {
        noted_kind(ReadKind::Graph);
        self.runs_with_its_node(tree, definition) && self.runs_after(tree, definition, reference)
    }

    /// `runs_before_all` (read path `GRAPH`).
    pub fn runs_before_all(&self, tree: &JsTree, definition: NodeId, references: impl IntoIterator<Item = NodeId>) -> bool {
        noted_kind(ReadKind::Graph);
        if !self.runs_with_its_node(tree, definition) {
            return false;
        }
        references.into_iter().all(|reference| self.runs_after(tree, definition, reference))
    }

    /// `cannot_precede` (read path `GRAPH`).
    pub fn cannot_precede(&self, tree: &JsTree, reference: NodeId, anchor: NodeId) -> bool {
        noted_kind(ReadKind::Graph);
        match self.base.locate(tree, anchor) {
            Some((graph, node)) if graph.element(node).is_some() => self.runs_after(tree, anchor, reference),
            _ => false,
        }
    }

    /// `none_can_precede` (read path `GRAPH`).
    pub fn none_can_precede(
        &self,
        tree: &JsTree,
        grouped: &IndexMap<NodeId, Vec<NodeId>>,
        anchor: NodeId,
        once: &mut dyn FnMut() -> bool,
        invoked_once: &mut dyn FnMut(NodeId) -> bool,
        reach_of: &mut dyn FnMut(NodeId) -> Option<SiteReach>,
    ) -> bool {
        noted_kind(ReadKind::Graph);
        let orderable = matches!(self.base.locate(tree, anchor), Some((graph, node)) if graph.element(node).is_some());
        let mut lifted: IndexMap<NodeId, NodeId> = IndexMap::new();
        if orderable {
            for (site, owner) in self.lifts(tree, anchor) {
                lifted.entry(owner).or_insert(site);
            }
        }
        let root = self.root;
        for (&owner, nodes) in grouped {
            let among = nodes.contains(&anchor);
            if nodes.len() <= among as usize {
                continue;
            }
            if !orderable {
                return false;
            }
            if let Some(&site) = lifted.get(&owner) {
                if owner != root && !invoked_once(owner) {
                    return false;
                }
                if among {
                    if self.may_run_again(tree, site) {
                        return false;
                    }
                    let others: Vec<NodeId> = nodes.iter().copied().filter(|&node| node != anchor).collect();
                    if !others.iter().all(|&node| self.cannot_run_before(tree, node, site)) {
                        return false;
                    }
                } else if !self.reached_by_none(tree, site, reach_of(owner).as_ref()) {
                    return false;
                }
            } else if owner == root || !once() || !self.ordered(tree, anchor, owner) {
                return false;
            }
        }
        true
    }

    /// `lifted_activations` (read path `GRAPH`).
    pub fn lifted_activations(&self, tree: &JsTree, anchor: NodeId) -> Vec<NodeId> {
        noted_kind(ReadKind::Graph);
        self.lifts(tree, anchor).into_iter().map(|(_, owner)| owner).collect()
    }

    /// `graph_holding`.
    pub fn graph_holding(&self, tree: &JsTree, node: NodeId) -> Option<Rc<ControlFlowGraph>> {
        self.base.locate(tree, node).map(|(graph, _)| graph)
    }

    /// `reached_from`: what `nodes` reach in the graph they stand in, in one walk.
    pub fn reached_from(&self, tree: &JsTree, nodes: impl IntoIterator<Item = NodeId>) -> Option<SiteReach> {
        let mut graph: Option<Rc<ControlFlowGraph>> = None;
        let mut seen: HashSet<CfgNode> = HashSet::new();
        let mut stack: Vec<CfgNode> = Vec::new();
        for node in nodes {
            let (home, start) = self.base.locate(tree, node)?;
            match &graph {
                None => graph = Some(home),
                Some(known) if !Rc::ptr_eq(known, &home) => return None,
                _ => {}
            }
            if seen.insert(start) {
                stack.push(start);
            }
        }
        let graph = graph?;
        while let Some(node) = stack.pop() {
            for &successor in graph.successors(node) {
                if seen.insert(successor) {
                    stack.push(successor);
                }
            }
        }
        Some(SiteReach { graph, ids: seen })
    }

    /// `_reached_by_none`.
    fn reached_by_none(&self, tree: &JsTree, site: NodeId, reach: Option<&SiteReach>) -> bool {
        let Some(reach) = reach else { return false };
        let Some((graph, node)) = self.base.locate(tree, site) else { return false };
        Rc::ptr_eq(&graph, &reach.graph) && !reach.ids.contains(&node)
    }

    /// `_may_run_again`.
    fn may_run_again(&self, tree: &JsTree, node: NodeId) -> bool {
        let Some((graph, at)) = self.base.locate(tree, node) else { return true };
        let (normal, raising) = graph.exit_reach(at);
        normal.contains(&at) || raising.contains(&at)
    }

    /// `_cannot_run_before`.
    fn cannot_run_before(&self, tree: &JsTree, node: NodeId, site: NodeId) -> bool {
        let Some((graph, at, before)) = self.base.locate_pair(tree, site, node) else { return false };
        if at == before {
            return false;
        }
        let (normal, raising) = graph.exit_reach(before);
        !normal.contains(&at) && !raising.contains(&at)
    }

    /// `callee_established_before` (read path `GRAPH`).
    pub fn callee_established_before(&self, tree: &JsTree, call: NodeId) -> bool {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        noted_kind(ReadKind::Graph);
        let callee = match tree.kind(call) {
            Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => strip_parens(tree, *callee),
            _ => None,
        };
        let Some(callee) = callee.filter(|&c| matches!(tree.kind(c), Js::Identifier { .. })) else { return false };
        self.binding_established_before(tree, model.resolve(tree, callee), call)
    }

    /// `binding_established_before` (read path `VALUES`, subject `binding`).
    pub fn binding_established_before(&self, tree: &JsTree, binding: Option<BindingId>, reference: NodeId) -> bool {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        match binding {
            Some(binding) => noted(ReadKind::Values, binding),
            None => noted_kind(ReadKind::Values),
        }
        let Some(sites) = model.binding_establishment_sites(tree, binding, false) else { return false };
        sites.iter().all(|&site| self.runs_before(tree, site, reference))
    }

    /// `_runs_with_its_node`, kept per site.
    fn runs_with_its_node(&self, tree: &JsTree, site: NodeId) -> bool {
        noted_answer(&self.answers.runs_with_its_node, site, |_| {
            match self.base.locate(tree, site).and_then(|(graph, node)| graph.element(node)) {
                Some(element) => evaluated_whenever_completed(tree, site, element),
                None => false,
            }
        })
    }

    /// `past_dead_zone` (read path `RESOLUTION`, subject `binding`).
    pub fn past_dead_zone(&self, tree: &JsTree, binding: BindingId, reference: NodeId) -> bool {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        noted(ReadKind::Resolution, binding);
        let declarations = model.arena[binding].declarations.clone();
        !declarations.is_empty() && declarations.iter().all(|&site| self.runs_before(tree, site, reference))
    }

    /// `_ordered`: whether `definition` runs before every invocation of `function`.
    fn ordered(&self, tree: &JsTree, definition: NodeId, function: NodeId) -> bool {
        let key = match self.base.locate(tree, definition) {
            Some((_, node)) => OrderKey::Cfg(node),
            None => OrderKey::Node(definition),
        };
        let orders = self.answers.invocation_orders.borrow_mut().entry(key).or_default().clone();
        noted_answer(&orders, Point::Node(function), |notes| self.solve_invocation_orders(tree, definition, function, &orders, notes))
    }

    /// `_solve_invocation_orders`: Tarjan's algorithm over the reference points, on an explicit
    /// stack.
    fn solve_invocation_orders(
        &self,
        tree: &JsTree,
        definition: NodeId,
        function: NodeId,
        orders: &Orders,
        notes: &Notes<JsModel>,
    ) -> bool {
        let mut index: HashMap<Point, usize> = HashMap::new();
        let mut lowlink: HashMap<Point, usize> = HashMap::new();
        let mut ordered: HashMap<Point, bool> = HashMap::new();
        let mut read: HashMap<Point, Notes<JsModel>> = HashMap::new();
        let mut stack: Vec<Point> = Vec::new();
        let mut frames: Vec<(Point, Vec<Point>, usize)> = Vec::new();

        let open_frame = |opened: Point,
                              index: &mut HashMap<Point, usize>,
                              lowlink: &mut HashMap<Point, usize>,
                              ordered: &mut HashMap<Point, bool>,
                              read: &mut HashMap<Point, Notes<JsModel>>,
                              stack: &mut Vec<Point>,
                              frames: &mut Vec<(Point, Vec<Point>, usize)>| {
            let position = index.len();
            index.insert(opened.clone(), position);
            lowlink.insert(opened.clone(), position);
            stack.push(opened.clone());
            let opened_notes = read.entry(opened.clone()).or_insert_with(new_notes::<JsModel>).clone();
            let points = {
                let _frame = noting(&opened_notes);
                if self.created_after(tree, definition, &opened) {
                    Some(Vec::new())
                } else {
                    self.reference_points(tree, &opened)
                }
            };
            ordered.insert(opened.clone(), points.is_some());
            frames.push((opened, points.unwrap_or_default(), 0));
        };

        open_frame(Point::Node(function), &mut index, &mut lowlink, &mut ordered, &mut read, &mut stack, &mut frames);
        while let Some(top) = frames.last() {
            let current = top.0.clone();
            let mut opened_child = false;
            {
                let current_notes = read[&current].clone();
                let _frame = noting(&current_notes);
                loop {
                    let (_, points, cursor) = frames.last_mut().expect("a frame");
                    if *cursor >= points.len() {
                        break;
                    }
                    let point = points[*cursor].clone();
                    *cursor += 1;
                    if !ordered[&current] {
                        break;
                    }
                    let activation = match &point {
                        Point::HandOver(_) => point.clone(),
                        Point::Node(node) => {
                            let activation = self.activation_of(tree, *node);
                            if let Some(site) = self.site_in(tree, definition, activation) {
                                if !self.statement_completes_before(tree, site, *node) {
                                    ordered.insert(current.clone(), false);
                                }
                                continue;
                            }
                            if activation == self.root {
                                ordered.insert(current.clone(), false);
                                continue;
                            }
                            Point::Node(activation)
                        }
                    };
                    let known = orders.borrow().kept(&activation);
                    if let Some((answer, kept_notes)) = known {
                        current_notes.borrow_mut().took(&kept_notes);
                        if !answer {
                            ordered.insert(current.clone(), false);
                        }
                    } else if !index.contains_key(&activation) {
                        open_frame(activation, &mut index, &mut lowlink, &mut ordered, &mut read, &mut stack, &mut frames);
                        opened_child = true;
                        break;
                    } else {
                        let low = lowlink[&current].min(index[&activation]);
                        lowlink.insert(current.clone(), low);
                    }
                }
            }
            if opened_child {
                continue;
            }
            frames.pop();
            if lowlink[&current] == index[&current] {
                let mut members: Vec<Point> = Vec::new();
                while members.last().is_none_or(|last| *last != current) {
                    members.push(stack.pop().expect("the member on the stack"));
                }
                let answer = members.iter().all(|member| ordered[member]);
                let found = new_notes::<JsModel>();
                for member in &members {
                    found.borrow_mut().took(&read[member]);
                }
                for member in &members {
                    orders.borrow_mut().keep(member.clone(), answer, found.clone());
                }
            }
            if let Some(parent) = frames.last().map(|frame| frame.0.clone()) {
                let kept = orders.borrow().kept(&current);
                if let Some((answer, kept_notes)) = kept {
                    read[&parent].borrow_mut().took(&kept_notes);
                    let value = ordered[&parent] && answer;
                    ordered.insert(parent, value);
                } else {
                    let low = lowlink[&parent].min(lowlink[&current]);
                    lowlink.insert(parent, low);
                }
            }
        }
        let solved = orders.borrow().kept(&Point::Node(function)).expect("the answer for the function is kept");
        notes.borrow_mut().took(&solved.1);
        solved.0
    }

    /// `_created_after`.
    fn created_after(&self, tree: &JsTree, definition: NodeId, activation: &Point) -> bool {
        let Point::Node(activation) = activation else { return false };
        if !matches!(tree.kind(*activation), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
            return false;
        }
        let around = self.activation_of(tree, *activation);
        match self.site_in(tree, definition, around) {
            Some(site) => self.statement_completes_before(tree, site, *activation),
            None => false,
        }
    }

    /// `_entered`.
    fn entered(&self, tree: &JsTree, owner: NodeId, function: NodeId) -> bool {
        let known = self.answers.entered_from.borrow_mut().entry(owner).or_default().clone();
        noted_answer(&known, function, |notes| self.search_entered(tree, owner, function, &known, notes))
    }

    /// `_search_entered`.
    fn search_entered(&self, tree: &JsTree, owner: NodeId, function: NodeId, known: &Entered, notes: &Notes<JsModel>) -> bool {
        let mut seen: IndexSet<NodeId> = IndexSet::from([function]);
        let mut pending: Vec<NodeId> = vec![function];
        while let Some(current) = pending.pop() {
            for point in self.reference_points(tree, &Point::Node(current)).unwrap_or_default() {
                let Point::Node(point) = point else { continue };
                let activation = self.activation_of(tree, point);
                if activation == owner {
                    return true;
                }
                let kept = known.borrow().kept(&activation);
                if let Some((answer, kept_notes)) = kept {
                    notes.borrow_mut().took(&kept_notes);
                    if answer {
                        return true;
                    }
                    continue;
                }
                if activation != self.root && seen.insert(activation) {
                    pending.push(activation);
                }
            }
        }
        for &node in &seen {
            if node != function {
                known.borrow_mut().keep(node, false, notes.clone());
            }
        }
        false
    }

    /// `_reference_points`: the points no invocation of `activation` can precede, or `None`.
    fn reference_points(&self, tree: &JsTree, activation: &Point) -> Option<Vec<Point>> {
        match activation {
            Point::HandOver(hand_over) => Some(hand_over.points.iter().map(|&p| Point::Node(p)).collect()),
            Point::Node(function) => {
                let function = *function;
                noted_answer(&self.answers.reference_points, function, |notes| self.compute_reference_points(tree, function, notes))
            }
        }
    }

    fn compute_reference_points(&self, tree: &JsTree, function: NodeId, notes: &Notes<JsModel>) -> Option<Vec<Point>> {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        if !tree.kind(function).is_function() {
            return Some(vec![Point::Node(function)]);
        }
        let names = self.names_of(tree, function, notes);
        if model.callable_from_outside(tree, function) {
            return None;
        }
        if installed_value_escapes(tree, function) {
            return Some(vec![Point::Node(function)]);
        }
        if names.is_none() && tree.parent(function).is_some_and(|p| matches!(tree.kind(p), Js::ExportDefaultDeclaration { .. })) {
            return Some(vec![Point::Node(self.root)]);
        }
        if let Some(points) = self.member_reference_points(tree, function) {
            return Some(points);
        }
        let Some(names) = names else { return Some(vec![Point::Node(function)]) };
        let mut points: Vec<Point> = Vec::new();
        for name in names.bindings(&model.arena) {
            let binding = &model.arena[name];
            if !binding.dynamic_refs.is_empty() || binding.declarations.len() != 1 || !model.binding_pinned_to(tree, name, function) {
                return None;
            }
            points.extend(names.reads_of(&model.arena, name).into_iter().map(Point::Node));
            for site in model.reflection_surface_sites(tree, name) {
                if !self.runs_inside(tree, site, function) {
                    points.push(Point::Node(site));
                }
            }
            if model.arena[name].exported || model.called_from_outside(tree, name) {
                points.push(Point::Node(self.root));
            }
        }
        Some(points)
    }

    /// `names_of`: the names of `function`, with what finding them reads noted in `notes`.
    pub fn names_of(&self, tree: &JsTree, function: NodeId, notes: &Notes<JsModel>) -> Option<FunctionNames> {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        self.read_around(tree, function);
        let names = model.function_names(tree, function);
        if let Some(names) = &names {
            for name in names.bindings(&model.arena) {
                notes.borrow_mut().read_name(&name);
            }
        }
        names
    }

    /// `read_around`: note the graph of the run evaluating `element`.
    pub fn read_around(&self, tree: &JsTree, element: NodeId) {
        self.activation_of(tree, element);
    }

    /// `activation_where_it_stands` (read path `STANDING`).
    pub fn activation_where_it_stands(&self, tree: &JsTree, element: NodeId) -> NodeId {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        noted_kind(ReadKind::Standing);
        let run = enclosing_run(tree, element).unwrap_or(self.root);
        if notes_the_code_around() {
            let mut unit = model.unit_of(tree, element);
            read_the_code_of::<JsModel>(unit);
            while let Some(current) = unit {
                if current == run || stands_at_the_top(tree, current) {
                    break;
                }
                let Some(holder) = tree.parent(current) else { break };
                unit = model.unit_of(tree, holder);
                read_the_code_of::<JsModel>(unit);
            }
        }
        run
    }

    /// `_runs_inside`.
    fn runs_inside(&self, tree: &JsTree, element: NodeId, function: NodeId) -> bool {
        let mut run = self.activation_of(tree, element);
        while run != self.root {
            if run == function {
                return true;
            }
            run = self.activation_of(tree, run);
        }
        false
    }

    /// `_member_reference_points`.
    fn member_reference_points(&self, tree: &JsTree, function: NodeId) -> Option<Vec<Point>> {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        let parent = tree.parent(function)?;
        let Js::AssignmentExpression { left, operator, right } = tree.kind(parent) else { return None };
        if operator != "=" || *right != Some(function) {
            return None;
        }
        let target = strip_parens(tree, *left)?;
        let Js::MemberExpression { object: Some(object), .. } = tree.kind(target) else { return None };
        let object = *object;
        if !matches!(tree.kind(object), Js::Identifier { .. }) {
            return None;
        }
        let key = key_text(tree, target)?;
        if key_may_be(tree, target, &["__proto__"]) {
            return None;
        }
        let binding = model.resolve(tree, object)?;
        let hand_over = self.hand_over(tree, binding)?;
        let mut points: Vec<Point> = vec![Point::HandOver(hand_over.clone())];
        points.extend(hand_over.reads.get(&key).into_iter().flatten().map(|&p| Point::Node(p)));
        points.extend(hand_over.unnamed.iter().map(|&p| Point::Node(p)));
        for &site in &hand_over.surfaces {
            if !self.runs_inside(tree, site, function) {
                points.push(Point::Node(site));
            }
        }
        if hand_over.exported {
            points.push(Point::Node(self.root));
        }
        Some(points)
    }

    /// `_hand_over`, kept per binding.
    fn hand_over(&self, tree: &JsTree, binding: BindingId) -> Option<Rc<HandOver>> {
        noted_answer(&self.answers.hand_overs, binding, |notes| self.compute_hand_over(tree, binding, notes))
    }

    fn compute_hand_over(&self, tree: &JsTree, binding: BindingId, notes: &Notes<JsModel>) -> Option<Rc<HandOver>> {
        let guard = self.model.borrow();
        let model: &SemanticModel = &guard;
        notes.borrow_mut().read_name(&binding);
        let literal = model.singular_value(tree, Some(binding))?;
        if !matches!(tree.kind(literal), Js::ObjectExpression { .. }) {
            return None;
        }
        self.read_around(tree, literal);
        let record = &model.arena[binding];
        if !record.dynamic_refs.is_empty() || model.importer_may_run_first(tree, binding) || model.named_by_the_host(tree, binding) {
            return None;
        }
        let mut accesses: Vec<NodeId> = Vec::new();
        for &read in &model.arena[binding].reads.clone() {
            self.read_around(tree, read);
            accesses.push(enclosing_member_access(tree, read)?);
        }
        let every_access_runs_code = object_member_access_runs_accessor(tree, literal)
            || !self.intrinsic_writes.chain_roots_unwritten("dict")
            || model.has_reflection_surface(tree)
            || accesses.iter().any(|&access| may_hand_out_the_prototype(tree, access));
        let mut points: Vec<NodeId> = Vec::new();
        let mut reads: IndexMap<String, Vec<NodeId>> = IndexMap::new();
        let mut unnamed: Vec<NodeId> = Vec::new();
        for &access in &accesses {
            if every_access_runs_code || is_invocation_target(tree, access) || may_name_the_prototype(tree, access) {
                points.push(access);
            }
            if is_simple_assignment_target(tree, access) {
                continue;
            }
            match key_text(tree, access) {
                None => unnamed.push(access),
                Some(key) => reads.entry(key).or_default().push(access),
            }
        }
        Some(Rc::new(HandOver {
            points,
            reads,
            unnamed,
            surfaces: model.reflection_surface_sites(tree, binding),
            exported: model.arena[binding].exported,
        }))
    }

    /// `_runs_after`.
    fn runs_after(&self, tree: &JsTree, definition: NodeId, point: NodeId) -> bool {
        let owner = self.activation_of(tree, point);
        if let Some(site) = self.site_in(tree, definition, owner) {
            return self.statement_completes_before(tree, site, point);
        }
        if owner != self.root {
            return self.ordered(tree, definition, owner);
        }
        false
    }

    /// `_site_in`.
    fn site_in(&self, tree: &JsTree, definition: NodeId, activation: NodeId) -> Option<NodeId> {
        self.lifts(tree, definition).into_iter().find(|&(_, owner)| owner == activation).map(|(site, _)| site)
    }

    /// `_lifts`, kept per definition.
    fn lifts(&self, tree: &JsTree, definition: NodeId) -> Vec<(NodeId, NodeId)> {
        noted_answer(&self.answers.lifts, definition, |_| {
            let mut site = definition;
            let mut owner = self.activation_of(tree, definition);
            let mut lifts = vec![(site, owner)];
            while let Some(call) = self.call_returning_after(tree, owner, site) {
                site = call;
                owner = self.activation_of(tree, call);
                lifts.push((site, owner));
            }
            lifts
        })
    }

    /// `_call_returning_after`.
    fn call_returning_after(&self, tree: &JsTree, owner: NodeId, site: NodeId) -> Option<NodeId> {
        let kind = tree.kind(owner);
        if !matches!(kind, Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) || kind.function_is_generator() || kind.function_is_async() {
            return None;
        }
        self.read_around(tree, owner);
        let call = enclosing_operator(tree, owner)?;
        let Js::CallExpression { callee, .. } = tree.kind(call) else { return None };
        if strip_parens(tree, *callee) != Some(owner)
            || !self.completes_before_exit(tree, owner, site)
            || !self.runs_with_its_node(tree, call)
        {
            return None;
        }
        Some(call)
    }

    /// `activation_of`: the run owner whose invocation evaluates `element`, or the script root.
    pub fn activation_of(&self, tree: &JsTree, element: NodeId) -> NodeId {
        self.runs.run_of(tree, element)
    }
}

/// `_installed_value_escapes`.
fn installed_value_escapes(tree: &JsTree, function: NodeId) -> bool {
    let Some(parent) = tree.parent(function) else { return false };
    matches!(tree.kind(parent), Js::AssignmentExpression { right, .. } if *right == Some(function)) && !value_is_discarded(tree, parent)
}

/// `build_dominance(model, intrinsic_writes=...)`.
pub fn build_dominance(tree: &mut JsTree, model: &Rc<RefCell<SemanticModel>>, intrinsic_writes: Option<Rc<IntrinsicWrites>>) -> DominanceModel {
    DominanceModel::new(tree, model, None, intrinsic_writes)
}

/// `build_dominance(model, control_flow, intrinsic_writes=...)`.
pub fn build_dominance_with(
    tree: &mut JsTree,
    model: &Rc<RefCell<SemanticModel>>,
    control_flow: Option<Rc<JsControlFlowModel>>,
    intrinsic_writes: Option<Rc<IntrinsicWrites>>,
) -> DominanceModel {
    DominanceModel::new(tree, model, control_flow, intrinsic_writes)
}

#[cfg(test)]
mod tests;
