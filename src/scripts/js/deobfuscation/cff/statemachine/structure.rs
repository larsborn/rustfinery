//! The graph of a run of the machine, its loops and dominators, the structuring of its blocks into
//! statements, and when the recovered statements run (Python lines 2543-3268 and 4048-4176).

use std::collections::{HashMap, HashSet, VecDeque};

use indexmap::IndexMap;

use super::*;
use crate::scripts::base::analysis::dominance::immediate_dominators;
use crate::scripts::js::deobfuscation::helpers::is_reference;

/// `_VIRTUAL_EXIT`.
pub(crate) const VIRTUAL_EXIT: i64 = -1;

/// The key of a node of the graph of a run: the block index, or [`VIRTUAL_EXIT`].
pub(crate) type Disc = i64;

/// A set of positions in the order the graph runs: the Python `int` bit sets of `_Region` and
/// `_Structuring`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Bits(Vec<u64>);

impl Bits {
    pub(crate) fn single(position: usize) -> Bits {
        let mut words = vec![0; position / 64 + 1];
        words[position / 64] = 1 << (position % 64);
        Bits(words)
    }

    pub(crate) fn or(&mut self, other: &Bits) {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        for (word, more) in self.0.iter_mut().zip(other.0.iter()) {
            *word |= more;
        }
    }

    pub(crate) fn and(&self, other: &Bits) -> Bits {
        Bits(self.0.iter().zip(other.0.iter()).map(|(a, b)| a & b).collect())
    }

    pub(crate) fn and_not(&self, other: &Bits) -> Bits {
        Bits(self.0.iter().enumerate().map(|(i, a)| a & !other.0.get(i).copied().unwrap_or(0)).collect())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }

    /// `(bits & -bits).bit_length() - 1`.
    pub(crate) fn lowest(&self) -> Option<usize> {
        self.0.iter().enumerate().find(|(_, w)| **w != 0).map(|(i, w)| i * 64 + w.trailing_zeros() as usize)
    }

    fn same(&self, other: &Bits) -> bool {
        let n = self.0.len().max(other.0.len());
        (0..n).all(|i| self.0.get(i).copied().unwrap_or(0) == other.0.get(i).copied().unwrap_or(0))
    }
}

/// `_CFGNode`.
#[derive(Clone, Debug)]
pub(crate) struct CfgNode {
    pub node_id: Disc,
    pub payload: Vec<NodeId>,
    pub condition: Option<NodeId>,
    pub successors: Vec<Disc>,
    pub leaves: bool,
    pub predecessors: Vec<Disc>,
    pub true_prefix_payload: Vec<NodeId>,
    pub false_prefix_payload: Vec<NodeId>,
}

impl CfgNode {
    fn exit() -> CfgNode {
        CfgNode {
            node_id: VIRTUAL_EXIT,
            payload: Vec::new(),
            condition: None,
            successors: Vec::new(),
            leaves: false,
            predecessors: Vec::new(),
            true_prefix_payload: Vec::new(),
            false_prefix_payload: Vec::new(),
        }
    }
}

/// `_CFG`.
pub(crate) struct Cfg {
    pub nodes: IndexMap<Disc, CfgNode>,
    pub entry: Disc,
    pub exit: Disc,
}

/// `_NaturalLoop`.
pub(crate) struct NaturalLoop {
    pub header: Disc,
    pub body: HashSet<Disc>,
}

/// The state of `_build_cfg` its closure `arrive` reads and writes.
struct Arrivals {
    arrivals: IndexMap<Disc, Env>,
    queue: VecDeque<BlockId>,
}

/// `arrive` of `_build_cfg`.
fn arrive(tree: &mut JsTree, machine: &StateMachine, state: &mut Arrivals, env: Option<Env>) -> Option<Disc> {
    let env = env?;
    let ended = ends(tree, machine, &env)?;
    if ended {
        return Some(VIRTUAL_EXIT);
    }
    let block = dispatch(tree, machine, &env)?;
    let node_id = block as Disc;
    match state.arrivals.get(&node_id) {
        None => {
            if state.arrivals.len() >= MAX_BLOCKS {
                return None;
            }
            state.arrivals.insert(node_id, env);
            state.queue.push_back(block);
        }
        Some(known) => {
            if !known.same_as(&env) {
                return None;
            }
        }
    }
    Some(node_id)
}

/// `_build_cfg`: build the graph of a run by a breadth-first search from the block it enters.
pub(crate) fn build_cfg(tree: &mut JsTree, machine: &StateMachine, entry: Env, matched: &mut MachineMatch, main: bool) -> Option<(Cfg, Slots)> {
    if ends(tree, machine, &entry)? {
        return None;
    }
    let entry_block = dispatch(tree, machine, &entry)?;
    let entry_id = entry_block as Disc;
    let mut nodes: IndexMap<Disc, CfgNode> = IndexMap::new();
    let mut settled = entry.slots.clone();
    let mut state = Arrivals { arrivals: IndexMap::new(), queue: VecDeque::new() };
    state.arrivals.insert(entry_id, entry);
    state.queue.push_back(entry_block);
    while let Some(block_id) = state.queue.pop_front() {
        if tree.failed() {
            return None;
        }
        let block = &machine.blocks[block_id];
        let node_id = block_id as Disc;
        let mut env = state.arrivals[&node_id].clone();
        if !block.routing_stores.is_empty() {
            if !main || node_id != entry_id {
                return None;
            }
            settled = env.slots.clone();
            for (path, value) in &block.routing_stores {
                settled.insert(path.clone(), value.clone());
            }
            env = Env { states: env.states, slots: settled.clone(), calls: env.calls };
        }
        let payload = process_payload(tree, &block.payload, &env.states, matched)?;
        let mut condition = None;
        let successors;
        let mut true_prefix_payload = Vec::new();
        let mut false_prefix_payload = Vec::new();
        match &block.transition {
            Transition::Exit => successors = vec![VIRTUAL_EXIT],
            Transition::Linear(assignments) => {
                let next = apply_raw_transition(tree, assignments, &env);
                successors = vec![arrive(tree, machine, &mut state, next)?];
            }
            Transition::Guarded { guards, assignments } => {
                let mut chosen = assignments;
                for (condition_of_jump, guarded) in guards {
                    let holds = eval_expr(tree, Some(*condition_of_jump), &env)?;
                    if is_truthy(&holds) {
                        chosen = guarded;
                        break;
                    }
                }
                let next = apply_raw_transition(tree, chosen, &env);
                successors = vec![arrive(tree, machine, &mut state, next)?];
            }
            Transition::Conditional { condition: test, true_assignments, false_assignments, true_prefix, false_prefix } => {
                let next = apply_raw_transition(tree, true_assignments, &env);
                let true_id = arrive(tree, machine, &mut state, next);
                let next = apply_raw_transition(tree, false_assignments, &env);
                let false_id = arrive(tree, machine, &mut state, next);
                let (Some(true_id), Some(false_id)) = (true_id, false_id) else { return None };
                successors = vec![true_id, false_id];
                let true_processed = process_payload(tree, true_prefix, &env.states, matched);
                let false_processed = process_payload(tree, false_prefix, &env.states, matched);
                let (Some(true_processed), Some(false_processed)) = (true_processed, false_processed) else { return None };
                true_prefix_payload = true_processed;
                false_prefix_payload = false_processed;
                condition = Some(qualify_condition(tree, *test, &env.states, matched));
            }
        }
        nodes.insert(
            node_id,
            CfgNode {
                node_id,
                payload,
                condition,
                successors,
                leaves: matches!(block.transition, Transition::Exit),
                predecessors: Vec::new(),
                true_prefix_payload,
                false_prefix_payload,
            },
        );
    }
    if tree.failed() {
        return None;
    }
    if main && machine.declaring.iter().any(|block| block.is_none_or(|b| !state.arrivals.contains_key(&(b as Disc)))) {
        return None;
    }
    nodes.insert(VIRTUAL_EXIT, CfgNode::exit());
    let edges: Vec<(Disc, Disc)> = nodes.values().flat_map(|n| n.successors.iter().map(move |s| (n.node_id, *s))).collect();
    for (from, to) in edges {
        nodes.get_mut(&to).expect("a successor is a node of the graph").predecessors.push(from);
    }
    Some((Cfg { nodes, entry: entry_id, exit: VIRTUAL_EXIT }, settled))
}

/// `_compute_idom`: the immediate dominator of every block the entry reaches, the entry's `None`.
pub(crate) fn compute_idom(cfg: &Cfg) -> HashMap<Disc, Option<Disc>> {
    let nodes = &cfg.nodes;
    let (idom, _) = immediate_dominators(cfg.entry, |disc| nodes[disc].successors.clone(), |disc| nodes[disc].predecessors.clone());
    let mut result: HashMap<Disc, Option<Disc>> = idom.into_iter().map(|(k, v)| (k, Some(v))).collect();
    result.insert(cfg.entry, None);
    result
}

/// `_reverse_postorder`.
pub(crate) fn reverse_postorder(cfg: &Cfg) -> Vec<Disc> {
    let mut visited = HashSet::new();
    let mut order = Vec::new();
    let mut stack: Vec<(Disc, usize)> = vec![(cfg.entry, 0)];
    while let Some((current, idx)) = stack.pop() {
        if idx == 0 {
            if visited.contains(&current) {
                continue;
            }
            visited.insert(current);
        }
        let succs = &cfg.nodes[&current].successors;
        if idx < succs.len() {
            stack.push((current, idx + 1));
            let s = succs[idx];
            if !visited.contains(&s) {
                stack.push((s, 0));
            }
        } else {
            order.push(current);
        }
    }
    order.reverse();
    order
}

/// `_dominates`.
pub(crate) fn dominates(idom: &HashMap<Disc, Option<Disc>>, a: Disc, b: Disc) -> bool {
    let mut current = Some(b);
    while let Some(c) = current {
        if c == a {
            return true;
        }
        current = idom.get(&c).copied().flatten();
    }
    false
}

/// `_post_dominators`.
fn post_dominators(successors: &IndexMap<Disc, Vec<Disc>>, exit_id: Disc) -> HashMap<Disc, Disc> {
    let mut predecessors: IndexMap<Disc, Vec<Disc>> = IndexMap::new();
    for (disc, succs) in successors {
        for succ in succs {
            predecessors.entry(*succ).or_default().push(*disc);
        }
    }
    let (ipdom, _) = immediate_dominators(
        exit_id,
        |disc| predecessors.get(disc).cloned().unwrap_or_default(),
        |disc| successors.get(disc).cloned().unwrap_or_default(),
    );
    let mut result: HashMap<Disc, Disc> = ipdom.into_iter().collect();
    result.remove(&exit_id);
    result
}

/// `_find_loops`: natural loops from back-edges.
pub(crate) fn find_loops(cfg: &Cfg, idom: &HashMap<Disc, Option<Disc>>) -> Vec<NaturalLoop> {
    let mut back_edges = Vec::new();
    for (disc, node) in &cfg.nodes {
        for succ in &node.successors {
            if dominates(idom, *succ, *disc) {
                back_edges.push((*disc, *succ));
            }
        }
    }
    let mut loops_by_header: IndexMap<Disc, NaturalLoop> = IndexMap::new();
    for (tail, header) in back_edges {
        let body = compute_loop_body(cfg, header, tail);
        match loops_by_header.get_mut(&header) {
            None => {
                loops_by_header.insert(header, NaturalLoop { header, body });
            }
            Some(found) => found.body.extend(body),
        }
    }
    loops_by_header.into_values().collect()
}

/// `_compute_loop_body`.
fn compute_loop_body(cfg: &Cfg, header: Disc, tail: Disc) -> HashSet<Disc> {
    let mut body = HashSet::from([header]);
    if tail == header {
        return body;
    }
    body.insert(tail);
    let mut worklist = vec![tail];
    while let Some(current) = worklist.pop() {
        for pred in &cfg.nodes[&current].predecessors {
            if body.insert(*pred) {
                worklist.push(*pred);
            }
        }
    }
    body
}

/// `_block_code`.
fn block_code(node: &CfgNode) -> Vec<NodeId> {
    let mut code: Vec<NodeId> = node.payload.iter().chain(&node.true_prefix_payload).chain(&node.false_prefix_payload).copied().collect();
    if let Some(condition) = node.condition {
        code.push(condition);
    }
    code
}

/// `_NodeParts`.
#[derive(Clone)]
struct NodeParts {
    payload: Vec<NodeId>,
    condition: Option<NodeId>,
    true_prefix: Vec<NodeId>,
    false_prefix: Vec<NodeId>,
}

/// `_Region`.
struct Region {
    exit: Disc,
    members: Option<HashSet<Disc>>,
    ipdom: HashMap<Disc, Disc>,
    tails: HashSet<Disc>,
    leaving_ipdom: HashMap<Disc, Disc>,
    at_position: HashMap<usize, Disc>,
    reach: HashMap<Disc, Bits>,
}

impl Region {
    fn new(cfg: &Cfg, order: &HashMap<Disc, usize>, exit_disc: Disc, members: Option<&HashSet<Disc>>) -> Region {
        let nodes: Vec<Disc> = match members {
            None => cfg.nodes.keys().copied().filter(|d| *d != exit_disc).collect(),
            Some(members) => {
                let mut listed: Vec<Disc> = members.iter().copied().filter(|d| *d != exit_disc).collect();
                listed.sort();
                listed
            }
        };
        let node_set: HashSet<Disc> = nodes.iter().copied().collect();
        let steady: Vec<Disc> = nodes.iter().copied().filter(|d| !cfg.nodes[d].leaves).collect();
        let steady_set: HashSet<Disc> = steady.iter().copied().collect();
        let steady_ways: IndexMap<Disc, Vec<Disc>> = steady
            .iter()
            .map(|d| (*d, cfg.nodes[d].successors.iter().copied().filter(|s| steady_set.contains(s) || *s == exit_disc).collect()))
            .collect();
        let every_way: IndexMap<Disc, Vec<Disc>> = nodes
            .iter()
            .map(|d| (*d, cfg.nodes[d].successors.iter().map(|s| if node_set.contains(s) { *s } else { exit_disc }).collect()))
            .collect();
        let ipdom = post_dominators(&steady_ways, exit_disc);
        let tails = nodes.iter().copied().filter(|d| !ipdom.contains_key(d)).collect();
        let leaving_ipdom = post_dominators(&every_way, exit_disc);
        let at_position = nodes.iter().map(|d| (order[d], *d)).collect();
        let mut reach: HashMap<Disc, Bits> = nodes.iter().map(|d| (*d, Bits::single(order[d]))).collect();
        let mut ordered = nodes.clone();
        ordered.sort_by(|a, b| order[b].cmp(&order[a]));
        let mut changed = true;
        while changed {
            changed = false;
            for disc in &ordered {
                let mut reached = reach[disc].clone();
                for succ in &cfg.nodes[disc].successors {
                    if let Some(more) = reach.get(succ) {
                        reached.or(more);
                    }
                }
                if !reached.same(&reach[disc]) {
                    reach.insert(*disc, reached);
                    changed = true;
                }
            }
        }
        Region { exit: exit_disc, members: members.cloned(), ipdom, tails, leaving_ipdom, at_position, reach }
    }

    /// `holds`.
    fn holds(&self, disc: Disc) -> bool {
        self.members.as_ref().is_none_or(|members| members.contains(&disc))
    }

    /// `join`: where the branches of the conditional `disc` meet again.
    fn join(&self, cfg: &Cfg, dominated: &HashMap<Disc, Bits>, disc: Disc) -> Disc {
        if disc == self.exit {
            return self.exit;
        }
        if let Some(found) = self.ipdom.get(&disc) {
            return *found;
        }
        let successors = &cfg.nodes[&disc].successors;
        let (true_succ, false_succ) = (successors[0], successors[1]);
        let empty = Bits::default();
        let common = self.reach.get(&true_succ).unwrap_or(&empty).and(self.reach.get(&false_succ).unwrap_or(&empty));
        if let Some(lowest) = common.lowest() {
            let first = self.at_position[&lowest];
            if common.and_not(&dominated[&first]).is_empty() {
                return first;
            }
        }
        if let Some(found) = self.leaving_ipdom.get(&disc) {
            if *found != self.exit {
                return *found;
            }
        }
        false_succ
    }
}

/// `_CopiesOutgrowTheRun`.
struct CopiesOutgrowTheRun;

/// `_code_size`.
fn code_size(tree: &JsTree, code: &[NodeId]) -> i64 {
    code.iter().map(|part| tree.walk(*part).len() as i64).sum()
}

/// `_refers_to_one_of`.
fn refers_to_one_of(tree: &JsTree, code: &[NodeId], names: &[String]) -> bool {
    code.iter().any(|part| {
        tree.walk(*part).into_iter().any(|node| matches!(tree.kind(node), Js::Identifier { name, .. } if names.contains(name)) && is_reference(tree, node))
    })
}

/// `_build_js_if`.
pub(crate) fn build_js_if(tree: &mut JsTree, condition: NodeId, true_body: Vec<NodeId>, false_body: Vec<NodeId>) -> NodeId {
    if true_body.is_empty() && false_body.is_empty() {
        return tree.add(Js::ExpressionStatement { expression: Some(condition), directive: false });
    }
    if true_body.is_empty() {
        let neg = negation(tree, condition);
        let consequent = block(tree, false_body);
        return tree.add(Js::IfStatement { test: Some(neg), consequent: Some(consequent), alternate: None });
    }
    if false_body.is_empty() {
        let consequent = block(tree, true_body);
        return tree.add(Js::IfStatement { test: Some(condition), consequent: Some(consequent), alternate: None });
    }
    let consequent = block(tree, true_body);
    let alternate = block(tree, false_body);
    tree.add(Js::IfStatement { test: Some(condition), consequent: Some(consequent), alternate: Some(alternate) })
}

/// `JsUnaryExpression(operator='!', operand=condition, prefix=True)`.
pub(crate) fn negation(tree: &mut JsTree, condition: NodeId) -> NodeId {
    tree.add(Js::UnaryExpression { operator: "!".to_string(), operand: Some(condition), prefix: true })
}

/// `JsBlockStatement(body=statements)`.
pub(crate) fn block(tree: &mut JsTree, statements: Vec<NodeId>) -> NodeId {
    tree.add(Js::BlockStatement { body: statements, terminated: true })
}

fn break_statement(tree: &mut JsTree) -> NodeId {
    tree.add(Js::BreakStatement { label: None })
}

fn with_break(tree: &mut JsTree, mut statements: Vec<NodeId>) -> Vec<NodeId> {
    let jump = break_statement(tree);
    statements.push(jump);
    statements
}

/// `_Structuring`: the recovery of structured code from the graph of one run.
pub(crate) struct Structuring<'c> {
    cfg: &'c Cfg,
    machine_names: Vec<String>,
    collapsed: HashMap<Disc, Vec<NodeId>>,
    placed: HashSet<Disc>,
    placed_loops: HashSet<Disc>,
    pub homes: HashMap<NodeId, (Disc, usize)>,
    allowance: i64,
    order: HashMap<Disc, usize>,
    dominated: HashMap<Disc, Bits>,
}

type Copied<T> = Result<T, CopiesOutgrowTheRun>;

impl<'c> Structuring<'c> {
    pub(crate) fn new(tree: &JsTree, cfg: &'c Cfg, idom: &HashMap<Disc, Option<Disc>>, machine_names: &[String]) -> Structuring<'c> {
        let allowance = cfg.nodes.values().map(|node| code_size(tree, &block_code(node))).sum();
        let order: HashMap<Disc, usize> = reverse_postorder(cfg).into_iter().enumerate().map(|(index, disc)| (disc, index)).collect();
        let mut dominated: HashMap<Disc, Bits> = order.iter().map(|(disc, index)| (*disc, Bits::single(*index))).collect();
        let mut by_order: Vec<Disc> = order.keys().copied().collect();
        by_order.sort_by(|a, b| order[b].cmp(&order[a]));
        for disc in by_order {
            if let Some(Some(parent)) = idom.get(&disc) {
                let own = dominated[&disc].clone();
                dominated.get_mut(parent).expect("a dominator is reached").or(&own);
            }
        }
        Structuring {
            cfg,
            machine_names: machine_names.to_vec(),
            collapsed: HashMap::new(),
            placed: HashSet::new(),
            placed_loops: HashSet::new(),
            homes: HashMap::new(),
            allowance,
            order,
            dominated,
        }
    }

    /// `run`.
    pub(crate) fn run(&mut self, tree: &mut JsTree, loops: Vec<NaturalLoop>) -> Option<Vec<NodeId>> {
        match self.run_inner(tree, loops) {
            Ok(result) => result,
            Err(CopiesOutgrowTheRun) => None,
        }
    }

    fn run_inner(&mut self, tree: &mut JsTree, mut loops: Vec<NaturalLoop>) -> Copied<Option<Vec<NodeId>>> {
        loops.sort_by_key(|lp| lp.body.len());
        for natural in &loops {
            let Some(body) = self.loop_statement(tree, natural)? else { return Ok(None) };
            self.collapsed.insert(natural.header, body);
            for &body_node in &natural.body {
                if body_node != natural.header {
                    self.collapsed.insert(body_node, Vec::new());
                }
            }
        }
        let region = Region::new(self.cfg, &self.order, self.cfg.exit, None);
        let mut visited = HashSet::new();
        Ok(Some(self.acyclic(tree, &region, self.cfg.entry, self.cfg.exit, &mut visited)?))
    }

    /// `_copy`.
    fn copy(&mut self, tree: &mut JsTree, code: &[NodeId]) -> Copied<Vec<NodeId>> {
        self.allowance -= code_size(tree, code);
        if self.allowance < 0 || refers_to_one_of(tree, code, &self.machine_names) {
            return Err(CopiesOutgrowTheRun);
        }
        Ok(code.iter().map(|&part| tree.clone_node(part)).collect())
    }

    /// `_parts`.
    fn parts(&mut self, tree: &mut JsTree, disc: Disc) -> Copied<NodeParts> {
        let node = &self.cfg.nodes[&disc];
        let parts = if self.placed.insert(disc) {
            NodeParts {
                payload: node.payload.clone(),
                condition: node.condition,
                true_prefix: node.true_prefix_payload.clone(),
                false_prefix: node.false_prefix_payload.clone(),
            }
        } else {
            let (payload, condition, true_prefix, false_prefix) =
                (node.payload.clone(), node.condition, node.true_prefix_payload.clone(), node.false_prefix_payload.clone());
            let payload = self.copy(tree, &payload)?;
            let condition = match condition {
                Some(condition) => Some(self.copy(tree, &[condition])?[0]),
                None => None,
            };
            let true_prefix = self.copy(tree, &true_prefix)?;
            let false_prefix = self.copy(tree, &false_prefix)?;
            NodeParts { payload, condition, true_prefix, false_prefix }
        };
        for (index, &stmt) in parts.payload.iter().enumerate() {
            self.homes.insert(stmt, (disc, index));
        }
        Ok(parts)
    }

    /// `_collapsed`.
    fn collapsed_code(&mut self, tree: &mut JsTree, disc: Disc) -> Copied<Vec<NodeId>> {
        let code = self.collapsed[&disc].clone();
        if self.placed_loops.contains(&disc) {
            return self.copy(tree, &code);
        }
        self.placed_loops.insert(disc);
        Ok(code)
    }

    /// `_loop`.
    fn loop_statement(&mut self, tree: &mut JsTree, natural: &NaturalLoop) -> Copied<Option<Vec<NodeId>>> {
        let nodes = &self.cfg.nodes;
        let targets: HashSet<Disc> =
            natural.body.iter().flat_map(|disc| nodes[disc].successors.iter().copied()).filter(|succ| !natural.body.contains(succ)).collect();
        if targets.len() > 1 {
            return Ok(None);
        }
        let region = Region::new(self.cfg, &self.order, natural.header, Some(&natural.body));
        let header = &nodes[&natural.header];
        let simple = header.condition.is_some()
            && header.successors.len() == 2
            && header.payload.is_empty()
            && !natural.body.iter().filter(|d| **d != natural.header).any(|d| nodes[d].successors.iter().any(|s| !natural.body.contains(s)));
        if !simple {
            return Ok(Some(self.infinite_loop(tree, natural, &region)?));
        }
        let (true_succ, false_succ) = (header.successors[0], header.successors[1]);
        let (condition, body_entry, body_prefix, exit_prefix);
        if !natural.body.contains(&true_succ) {
            let parts = self.parts(tree, natural.header)?;
            body_entry = false_succ;
            condition = negation(tree, parts.condition.expect("a conditional block has a condition"));
            body_prefix = parts.false_prefix;
            exit_prefix = parts.true_prefix;
        } else if !natural.body.contains(&false_succ) {
            let parts = self.parts(tree, natural.header)?;
            body_entry = true_succ;
            condition = parts.condition.expect("a conditional block has a condition");
            body_prefix = parts.true_prefix;
            exit_prefix = parts.false_prefix;
        } else {
            return Ok(Some(self.infinite_loop(tree, natural, &region)?));
        }
        let mut visited = HashSet::new();
        let body = self.acyclic(tree, &region, body_entry, natural.header, &mut visited)?;
        let mut statements = body_prefix;
        statements.extend(body);
        let body = block(tree, statements);
        let mut result = vec![tree.add(Js::WhileStatement { test: Some(condition), body: Some(body) })];
        result.extend(exit_prefix);
        Ok(Some(result))
    }

    /// `_infinite_loop`.
    fn infinite_loop(&mut self, tree: &mut JsTree, natural: &NaturalLoop, region: &Region) -> Copied<Vec<NodeId>> {
        let test = tree.add(Js::BooleanLiteral { value: true });
        let statements = self.loop_body(tree, natural.header, region)?;
        let body = block(tree, statements);
        Ok(vec![tree.add(Js::WhileStatement { test: Some(test), body: Some(body) })])
    }

    /// `_branches`.
    fn branches(&mut self, tree: &mut JsTree, region: &Region, disc: Disc, parts: &NodeParts, join: Disc, visited: &mut HashSet<Disc>) -> Copied<NodeId> {
        let successors = &self.cfg.nodes[&disc].successors;
        let (true_succ, false_succ) = (successors[0], successors[1]);
        let mut true_visited = visited.clone();
        let mut true_stmts = parts.true_prefix.clone();
        if true_succ != join {
            true_stmts.extend(self.acyclic(tree, region, true_succ, join, &mut true_visited)?);
        }
        let mut false_visited = visited.clone();
        let mut false_stmts = parts.false_prefix.clone();
        if false_succ != join {
            false_stmts.extend(self.acyclic(tree, region, false_succ, join, &mut false_visited)?);
        }
        visited.extend(true_visited);
        visited.extend(false_visited);
        let condition = parts.condition.expect("a conditional block has a condition");
        Ok(build_js_if(tree, condition, true_stmts, false_stmts))
    }

    /// `_acyclic`.
    fn acyclic(&mut self, tree: &mut JsTree, region: &Region, entry: Disc, exit_disc: Disc, visited: &mut HashSet<Disc>) -> Copied<Vec<NodeId>> {
        let mut result = Vec::new();
        if !tree.enter(2) {
            return Ok(result);
        }
        let mut here = HashSet::new();
        let mut worklist = VecDeque::from([entry]);
        while let Some(disc) = worklist.pop_front() {
            if disc == exit_disc || here.contains(&disc) {
                continue;
            }
            here.insert(disc);
            if !region.holds(disc) {
                result.push(break_statement(tree));
                continue;
            }
            if visited.contains(&disc) && !region.tails.contains(&disc) {
                continue;
            }
            visited.insert(disc);
            let successors = self.cfg.nodes[&disc].successors.clone();
            if self.collapsed.contains_key(&disc) {
                match self.collapsed_code(tree, disc) {
                    Ok(code) => result.extend(code),
                    Err(error) => {
                        tree.leave(2);
                        return Err(error);
                    }
                }
                worklist.extend(successors);
                continue;
            }
            let parts = match self.parts(tree, disc) {
                Ok(parts) => parts,
                Err(error) => {
                    tree.leave(2);
                    return Err(error);
                }
            };
            result.extend(parts.payload.iter().copied());
            if self.cfg.nodes[&disc].condition.is_some() && successors.len() == 2 {
                let join = region.join(self.cfg, &self.dominated, disc);
                match self.branches(tree, region, disc, &parts, join, visited) {
                    Ok(statement) => result.push(statement),
                    Err(error) => {
                        tree.leave(2);
                        return Err(error);
                    }
                }
                worklist.push_front(join);
            } else {
                worklist.extend(successors);
            }
        }
        tree.leave(2);
        Ok(result)
    }

    /// `_loop_body`: the body of the loop whose header is `header`, for `while (true)`.
    fn loop_body(&mut self, tree: &mut JsTree, header: Disc, region: &Region) -> Copied<Vec<NodeId>> {
        let mut result = Vec::new();
        let mut visited = HashSet::new();
        let mut here = HashSet::new();
        let mut worklist = VecDeque::from([header]);
        while let Some(disc) = worklist.pop_front() {
            if !here.insert(disc) {
                continue;
            }
            if !region.holds(disc) {
                result.push(break_statement(tree));
                continue;
            }
            if visited.contains(&disc) && !region.tails.contains(&disc) {
                continue;
            }
            visited.insert(disc);
            let successors = self.cfg.nodes[&disc].successors.clone();
            if self.collapsed.contains_key(&disc) {
                result.extend(self.collapsed_code(tree, disc)?);
                worklist.extend(successors.iter().copied().filter(|s| *s != header));
                continue;
            }
            let parts = self.parts(tree, disc)?;
            result.extend(parts.payload.iter().copied());
            if self.cfg.nodes[&disc].condition.is_none() || successors.len() != 2 {
                worklist.extend(successors.iter().copied().filter(|s| *s != header));
                continue;
            }
            let condition = parts.condition.expect("a conditional block has a condition");
            let (true_succ, false_succ) = (successors[0], successors[1]);
            let true_in_loop = region.holds(true_succ);
            let false_in_loop = region.holds(false_succ);
            if true_succ == header || false_succ == header {
                let back_on_true = true_succ == header;
                let other = if back_on_true { false_succ } else { true_succ };
                let back_prefix = if back_on_true { parts.true_prefix.clone() } else { parts.false_prefix.clone() };
                let other_prefix = if back_on_true { parts.false_prefix.clone() } else { parts.true_prefix.clone() };
                if !region.holds(other) {
                    let test = if back_on_true { negation(tree, condition) } else { condition };
                    let body = with_break(tree, other_prefix);
                    let consequent = block(tree, body);
                    result.push(tree.add(Js::IfStatement { test: Some(test), consequent: Some(consequent), alternate: None }));
                    result.extend(back_prefix);
                } else {
                    let test = if back_on_true { condition } else { negation(tree, condition) };
                    let mut body = back_prefix;
                    body.push(tree.add(Js::ContinueStatement { label: None }));
                    let consequent = block(tree, body);
                    result.push(tree.add(Js::IfStatement { test: Some(test), consequent: Some(consequent), alternate: None }));
                    result.extend(other_prefix);
                    worklist.push_back(other);
                }
                continue;
            }
            if !true_in_loop && !false_in_loop {
                if !parts.true_prefix.is_empty() || !parts.false_prefix.is_empty() {
                    let true_body = with_break(tree, parts.true_prefix.clone());
                    let false_body = with_break(tree, parts.false_prefix.clone());
                    result.push(build_js_if(tree, condition, true_body, false_body));
                } else {
                    result.push(build_js_if(tree, condition, Vec::new(), Vec::new()));
                    result.push(break_statement(tree));
                }
                continue;
            }
            if !true_in_loop {
                let body = with_break(tree, parts.true_prefix.clone());
                let consequent = block(tree, body);
                result.push(tree.add(Js::IfStatement { test: Some(condition), consequent: Some(consequent), alternate: None }));
                result.extend(parts.false_prefix.iter().copied());
                worklist.push_back(false_succ);
                continue;
            }
            if !false_in_loop {
                let test = negation(tree, condition);
                let body = with_break(tree, parts.false_prefix.clone());
                let consequent = block(tree, body);
                result.push(tree.add(Js::IfStatement { test: Some(test), consequent: Some(consequent), alternate: None }));
                result.extend(parts.true_prefix.iter().copied());
                worklist.push_back(true_succ);
                continue;
            }
            let join = region.join(self.cfg, &self.dominated, disc);
            result.push(self.branches(tree, region, disc, &parts, join, &mut visited)?);
            if join != header {
                worklist.push_front(join);
            }
        }
        Ok(result)
    }
}

/// `_RunOrder`: when the statements of the code recovered for one run run.
pub(crate) struct RunOrder {
    nodes: HashMap<Disc, Vec<Disc>>,
    idom: HashMap<Disc, Option<Disc>>,
    homes: HashMap<NodeId, (Disc, usize)>,
    reached: RefCell<HashMap<Disc, Rc<HashSet<Disc>>>>,
}

impl RunOrder {
    fn new(cfg: &Cfg, idom: HashMap<Disc, Option<Disc>>, homes: HashMap<NodeId, (Disc, usize)>) -> RunOrder {
        let nodes = cfg.nodes.iter().map(|(disc, node)| (*disc, node.successors.clone())).collect();
        RunOrder { nodes, idom, homes, reached: RefCell::new(HashMap::new()) }
    }

    /// `_reaches`.
    fn reaches(&self, disc: Disc) -> Rc<HashSet<Disc>> {
        if let Some(found) = self.reached.borrow().get(&disc) {
            return found.clone();
        }
        let mut found = HashSet::new();
        let mut stack = self.nodes[&disc].clone();
        while let Some(succ) = stack.pop() {
            if !found.insert(succ) {
                continue;
            }
            stack.extend(self.nodes[&succ].iter().copied());
        }
        let found = Rc::new(found);
        self.reached.borrow_mut().insert(disc, found.clone());
        found
    }

    fn home(&self, tree: &JsTree, node: NodeId) -> Option<(Disc, usize)> {
        let mut cursor = Some(node);
        while let Some(current) = cursor {
            if let Some(home) = self.homes.get(&current) {
                return Some(*home);
            }
            cursor = tree.parent(current);
        }
        None
    }

    /// `replace`.
    pub(crate) fn replace(&mut self, statement: NodeId, replacement: &[NodeId]) {
        if let Some(home) = self.homes.remove(&statement) {
            for &stmt in replacement {
                self.homes.insert(stmt, home);
            }
        }
    }

    /// `runs_only_before`.
    pub(crate) fn runs_only_before(&self, tree: &JsTree, first: NodeId, then: NodeId) -> bool {
        let (Some(early), Some(late)) = (self.home(tree, first), self.home(tree, then)) else { return false };
        if early.0 == late.0 {
            return early.1 < late.1 && !self.reaches(early.0).contains(&early.0);
        }
        dominates(&self.idom, early.0, late.0) && !self.reaches(late.0).contains(&early.0)
    }
}

/// `_Run`.
pub(crate) struct Run {
    pub statements: Vec<NodeId>,
    pub settled: Slots,
    pub returns: RunReturns,
    pub order: RunOrder,
}

/// `_execute_machine`: recover structured code for a run of the machine whose routing slots start
/// out holding `slots`.
pub(crate) fn execute_machine(tree: &mut JsTree, machine: &StateMachine, matched: &mut MachineMatch, slots: Slots, main: bool) -> Option<Run> {
    let states: StateEnv = matched.state_var_names.iter().cloned().zip(matched.initial_state.iter().cloned()).collect();
    let entry = Env { states, slots, calls: matched.calls.clone() };
    let (cfg, settled) = build_cfg(tree, machine, entry, matched, main)?;
    if tree.failed() {
        return None;
    }
    let idom = compute_idom(&cfg);
    let mut structuring = Structuring::new(tree, &cfg, &idom, &matched.machine_names);
    let mut stmts = structuring.run(tree, find_loops(&cfg, &idom))?;
    let homes = std::mem::take(&mut structuring.homes);
    let returns = recover_returns(tree, &mut stmts, matched);
    Some(Run { statements: stmts, settled, returns, order: RunOrder::new(&cfg, idom, homes) })
}
