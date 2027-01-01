//! A port of `refinery.lib.scripts.js.analysis.assignment`: definite assignment for implicit
//! globals, a forward must-analysis over the per-function control-flow graphs.
//!
//! Port notes:
//! - The model is held as `SharedModel` and borrowed per question; the graphs are the
//!   `JsControlFlowModel` handed in (or built).
//! - `frozenset[Binding]` is `BTreeSet<BindingId>`; the maps keyed by `id(node)` are keyed by the
//!   handle of the graph node, the maps keyed by `id(owner)` by the owner node.
//! - `_gens`, `_target_gen`, `_update_gen` and `_pattern_target_gen` recurse in the reference and
//!   count its frames where the tree is at hand mutably ([`Frames`] over `&mut JsTree`). The one
//!   place the reference calls them through a callable of `statement_cannot_throw`
//!   (`_creates_the_property`), which is handed `&JsTree` only, does not count them.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::scripts::base::analysis::cfg::{reachable_from_any, CfgNode, ControlFlowGraph};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::cache::SharedModel;
use crate::scripts::js::analysis::cfg::{build_control_flow_model, evaluated_part, JsControlFlowModel};
use crate::scripts::js::analysis::dominance::noted_answer;
use crate::scripts::js::analysis::environment::{GLOBAL_OBJECT_ALIASES, SAME_REALM_GLOBAL_OBJECT_ALIASES};
use crate::scripts::js::analysis::model::{enclosing_operator, is_invocation_target, noted, BindingId, BindingKind, JsModel, SemanticModel};
use crate::scripts::js::analysis::reads::{NotedAnswers, Notes, ReadKind, Subject};
use crate::scripts::js::keys::key_text;
use crate::scripts::js::model::{is_logical_assignment_operator, strip_parens, wraps_return, Js, JsTree};

type Facts = BTreeSet<BindingId>;

/// The frame budget of the recursive walks: counted on a tree held mutably, not counted on one
/// held shared.
trait Frames {
    fn tree(&self) -> &JsTree;
    fn enter(&mut self) -> bool;
    fn leave(&mut self);
}

impl Frames for &mut JsTree {
    fn tree(&self) -> &JsTree {
        self
    }
    fn enter(&mut self) -> bool {
        JsTree::enter(self, 1)
    }
    fn leave(&mut self) {
        JsTree::leave(self, 1)
    }
}

struct Uncounted<'a>(&'a JsTree);

impl Frames for Uncounted<'_> {
    fn tree(&self) -> &JsTree {
        self.0
    }
    fn enter(&mut self) -> bool {
        true
    }
    fn leave(&mut self) {}
}

/// `_OTHER_REALM_ALIASES`: the global object aliases naming another realm's global.
fn other_realm_alias(name: &str) -> bool {
    GLOBAL_OBJECT_ALIASES.contains(name) && !SAME_REALM_GLOBAL_OBJECT_ALIASES.contains(name)
}

/// `DefiniteAssignmentModel`.
pub struct DefiniteAssignmentModel {
    pub model: SharedModel,
    flow: Rc<JsControlFlowModel>,
    tracked: IndexMap<BindingId, ()>,
    by_name: IndexMap<String, BindingId>,
    answers: RefCell<NotedAnswers<BindingId, bool, JsModel>>,
    in_facts: HashMap<CfgNode, Facts>,
    parts: HashMap<CfgNode, Vec<NodeId>>,
    effects: HashMap<CfgNode, (Facts, bool)>,
    summaries: HashMap<NodeId, Facts>,
}

impl DefiniteAssignmentModel {
    /// `DefiniteAssignmentModel(model, control_flow)`. A caller reads `tree.failed()` before it
    /// uses the model.
    pub fn new(tree: &mut JsTree, model: SharedModel, control_flow: Option<Rc<JsControlFlowModel>>) -> DefiniteAssignmentModel {
        let flow = match control_flow {
            Some(flow) => flow,
            None => {
                let root = model.borrow().root;
                Rc::new(build_control_flow_model(tree, root))
            }
        };
        let mut this = DefiniteAssignmentModel {
            model: model.clone(),
            flow,
            tracked: IndexMap::new(),
            by_name: IndexMap::new(),
            answers: RefCell::new(NotedAnswers::new()),
            in_facts: HashMap::new(),
            parts: HashMap::new(),
            effects: HashMap::new(),
            summaries: HashMap::new(),
        };
        {
            let guard = model.borrow();
            let m: &SemanticModel = &guard;
            let bindings: Vec<BindingId> = m.arena[m.root_scope].bindings.values().copied().collect();
            for binding in bindings {
                if this.untracked_for_the_name_alone(tree, m, binding) {
                    continue;
                }
                this.tracked.insert(binding, ());
                this.by_name.insert(m.arena[binding].name.clone(), binding);
            }
            if !this.tracked.is_empty() {
                this.untrack_deleted(tree, m);
            }
            if !this.tracked.is_empty() {
                this.solve(tree, m);
            }
        }
        this
    }

    /// `definitely_assigned_at` (read path `RESOLUTION`, subject `binding`).
    pub fn definitely_assigned_at(&self, tree: &mut JsTree, binding: Option<BindingId>, reference: NodeId) -> bool {
        let Some(binding) = binding else {
            let _ = crate::scripts::js::analysis::reads::enter_read_path::<JsModel>(ReadKind::Resolution, None, &[]);
            return false;
        };
        noted(ReadKind::Resolution, binding);
        let tracks = {
            let guard = self.model.borrow();
            let m: &SemanticModel = &guard;
            let t: &JsTree = tree;
            noted_answer(&self.answers, binding, |notes| self.tracks(t, m, binding, notes))
        };
        if !tracks {
            return false;
        }
        let Some((_, node)) = self.flow.locate(tree, reference) else { return false };
        self.in_facts.get(&node).is_some_and(|facts| facts.contains(&binding))
    }

    /// `_tracks`.
    fn tracks(&self, tree: &JsTree, model: &SemanticModel, binding: BindingId, notes: &Notes<JsModel>) -> bool {
        for kind in [ReadKind::Resolution, ReadKind::Values] {
            notes.borrow_mut().read(Subject::Binding(binding), kind);
        }
        if self.untracked_for_the_name_alone(tree, model, binding) {
            return false;
        }
        notes.borrow_mut().whole = true;
        self.tracked.contains_key(&binding)
    }

    /// `_untracked_for_the_name_alone`.
    fn untracked_for_the_name_alone(&self, tree: &JsTree, model: &SemanticModel, binding: BindingId) -> bool {
        let record = &model.arena[binding];
        record.kind != BindingKind::ImplicitGlobal
            || record.scope != model.root_scope
            || record.writes.is_empty()
            || record.reachable_through_a_handed_object
            || model.reflection_can_reach(tree, binding)
    }

    /// `_untrack_deleted`.
    fn untrack_deleted(&mut self, tree: &JsTree, model: &SemanticModel) {
        let mut deleted: Vec<BindingId> = Vec::new();
        for node in tree.walk(model.root) {
            let Js::UnaryExpression { operator, operand, .. } = tree.kind(node) else { continue };
            if operator != "delete" {
                continue;
            }
            let target = strip_parens(tree, *operand);
            match target.map(|t| (t, tree.kind(t))) {
                Some((target, Js::Identifier { .. })) => {
                    if let Some(resolved) = model.resolve(tree, target) {
                        deleted.push(resolved);
                        continue;
                    }
                    self.tracked.clear();
                    return;
                }
                Some((target, Js::MemberExpression { object, .. })) => {
                    if self.cannot_be_the_global_object(tree, model, *object) {
                        continue;
                    }
                    let name = model.global_alias_member_name(tree, target).or_else(|| key_text(tree, target));
                    if let Some(name) = name {
                        if let Some(&named) = self.by_name.get(&name) {
                            deleted.push(named);
                        }
                        continue;
                    }
                    self.tracked.clear();
                    return;
                }
                _ => {
                    self.tracked.clear();
                    return;
                }
            }
        }
        if !deleted.is_empty() {
            self.tracked.retain(|key, _| !deleted.contains(key));
            self.by_name = self.tracked.keys().map(|&binding| (model.arena[binding].name.clone(), binding)).collect();
        }
    }

    /// `_cannot_be_the_global_object`.
    fn cannot_be_the_global_object(&self, tree: &JsTree, model: &SemanticModel, base: Option<NodeId>) -> bool {
        let mut value = strip_parens(tree, base);
        if let Some(name) = value.filter(|&v| matches!(tree.kind(v), Js::Identifier { .. })) {
            let Some(binding) = model.resolve(tree, name) else { return false };
            if !model.arena[binding].dynamic_refs.is_empty() {
                return false;
            }
            value = strip_parens(tree, model.singular_value(tree, Some(binding)));
        }
        let Some(value) = value else { return false };
        let kind = tree.kind(value);
        kind.is_function()
            || matches!(
                kind,
                Js::ArrayExpression { .. }
                    | Js::ObjectExpression { .. }
                    | Js::StringLiteral { .. }
                    | Js::NumericLiteral { .. }
                    | Js::BooleanLiteral { .. }
                    | Js::NullLiteral { .. }
                    | Js::TemplateLiteral { .. }
            )
    }

    /// `_solve`: grow the call summaries and entry facts to a least fixpoint.
    fn solve(&mut self, tree: &mut JsTree, model: &SemanticModel) {
        let graphs: Vec<Rc<ControlFlowGraph>> = self.flow.graphs().values().cloned().collect();
        let mut elements: Vec<(Rc<ControlFlowGraph>, CfgNode)> = Vec::new();
        for graph in &graphs {
            for &node in graph.nodes() {
                if graph.element(node).is_some() {
                    elements.push((graph.clone(), node));
                }
            }
        }
        let mut evaluated: HashMap<CfgNode, NodeId> = HashMap::new();
        for (graph, node) in &elements {
            let element = graph.element(*node).expect("an element");
            let part = evaluated_part(tree, graph, element);
            evaluated.insert(*node, part);
            let parts = self.evaluated_parts(tree, graph, part);
            self.parts.insert(*node, parts);
        }
        let mut cannot_throw: HashMap<CfgNode, bool> = HashMap::new();
        for (_, node) in &elements {
            let t: &JsTree = tree;
            let mut creates = |tree: &JsTree, assignment: NodeId| !self.target_gen(&mut Uncounted(tree), model, assignment).is_empty();
            let answer = model.statement_cannot_throw(t, Some(evaluated[node]), Some(&mut creates));
            cannot_throw.insert(*node, answer);
        }
        let mut summaries: HashMap<NodeId, Facts> = HashMap::new();
        let mut entries: HashMap<NodeId, Facts> = HashMap::new();
        loop {
            if tree.failed() {
                return;
            }
            self.summaries = summaries.clone();
            let mut effects: HashMap<CfgNode, (Facts, bool)> = HashMap::new();
            for (_, node) in &elements {
                let parts = self.parts[node].clone();
                let gen = self.parts_gen(&mut &mut *tree, model, &parts);
                effects.insert(*node, (gen, cannot_throw[node]));
            }
            self.effects = effects;
            let mut facts: HashMap<CfgNode, Facts> = HashMap::new();
            for graph in &graphs {
                let entry = entries.get(&graph.owner).cloned().unwrap_or_default();
                self.solve_graph(graph, entry, &mut facts);
            }
            let new_summaries: HashMap<NodeId, Facts> = graphs.iter().map(|g| (g.owner, self.exit_summary(tree, g, &facts))).collect();
            let new_entries: HashMap<NodeId, Facts> = graphs.iter().map(|g| (g.owner, self.entry_fact(tree, model, g, &facts))).collect();
            if new_summaries == summaries && new_entries == entries {
                self.in_facts = facts;
                return;
            }
            summaries = new_summaries;
            entries = new_entries;
        }
    }

    /// `_edge_out`.
    fn edge_out(&self, graph: &ControlFlowGraph, pred: CfgNode, target: CfgNode, state: &HashMap<CfgNode, Facts>) -> Facts {
        let empty = (Facts::new(), false);
        let (gen, cannot_throw) = self.effects.get(&pred).unwrap_or(&empty);
        let mut out = state[&pred].clone();
        if *cannot_throw || !graph.raise_taken(pred, target) {
            out.extend(gen.iter().copied());
        }
        out
    }

    /// `_solve_graph`.
    fn solve_graph(&self, graph: &ControlFlowGraph, entry: Facts, facts: &mut HashMap<CfgNode, Facts>) {
        let top: Facts = self.tracked.keys().copied().collect();
        let mut state: HashMap<CfgNode, Facts> = graph.nodes().iter().map(|&node| (node, top.clone())).collect();
        state.insert(graph.entry, entry);
        let reachable = reachable_from_any(graph, [graph.entry]);
        let mut changed = true;
        while changed {
            changed = false;
            for &node in graph.nodes() {
                if node == graph.entry {
                    continue;
                }
                let mut met: Option<Facts> = None;
                for &pred in graph.predecessors(node) {
                    let out = self.edge_out(graph, pred, node, &state);
                    met = Some(match met {
                        None => out,
                        Some(met) => met.intersection(&out).copied().collect(),
                    });
                }
                let met = met.unwrap_or_default();
                if met != state[&node] {
                    state.insert(node, met);
                    changed = true;
                }
            }
        }
        for &node in graph.nodes() {
            let fact = if reachable.contains(&node) { state[&node].clone() } else { Facts::new() };
            facts.insert(node, fact);
        }
    }

    /// `_exit_summary`.
    fn exit_summary(&self, tree: &JsTree, graph: &ControlFlowGraph, facts: &HashMap<CfgNode, Facts>) -> Facts {
        let mut met: Option<Facts> = None;
        let exit = graph.exit;
        for &pred in graph.predecessors(exit) {
            if !completes_normally(tree, graph, pred) && graph.raise_taken(pred, exit) {
                continue;
            }
            let out = self.edge_out(graph, pred, exit, facts);
            met = Some(match met {
                None => out,
                Some(met) => met.intersection(&out).copied().collect(),
            });
        }
        let empty = Facts::new();
        let entry = facts.get(&graph.entry).unwrap_or(&empty);
        match met {
            None => Facts::new(),
            Some(met) => met.difference(entry).copied().collect(),
        }
    }

    /// `_entry_fact`.
    fn entry_fact(&self, tree: &JsTree, model: &SemanticModel, graph: &ControlFlowGraph, facts: &HashMap<CfgNode, Facts>) -> Facts {
        let owner = graph.owner;
        let kind = tree.kind(owner);
        if matches!(kind, Js::PropertyDefinition { .. }) {
            return self.fact_at(tree, owner, facts);
        }
        if !kind.is_function() || kind.function_is_generator() {
            return Facts::new();
        }
        let Some(names) = model.function_names(tree, owner) else {
            return match immediate_call_of(tree, owner) {
                Some(call) => self.fact_at(tree, call, facts),
                None => Facts::new(),
            };
        };
        let mut met: Option<Facts> = None;
        for binding in names.bindings(&model.arena) {
            if !model.arena[binding].dynamic_refs.is_empty() || !model.binding_pinned_to(tree, binding, owner) {
                return Facts::new();
            }
            if model.called_from_outside(tree, binding) {
                return Facts::new();
            }
            for read in names.reads_of(&model.arena, binding) {
                if !is_invocation_target(tree, read) {
                    return Facts::new();
                }
                let here = self.fact_at(tree, read, facts);
                met = Some(match met {
                    None => here,
                    Some(met) => met.intersection(&here).copied().collect(),
                });
            }
        }
        met.unwrap_or_default()
    }

    /// `_fact_at`.
    fn fact_at(&self, tree: &JsTree, site: NodeId, facts: &HashMap<CfgNode, Facts>) -> Facts {
        match self.flow.locate(tree, site) {
            Some((_, node)) => facts.get(&node).cloned().unwrap_or_default(),
            None => Facts::new(),
        }
    }

    /// `_evaluated_parts`.
    fn evaluated_parts(&self, tree: &JsTree, graph: &ControlFlowGraph, element: NodeId) -> Vec<NodeId> {
        let kind = tree.kind(element);
        if let Js::VariableDeclarator { init, .. } = kind {
            return init.iter().copied().collect();
        }
        let own_head = matches!(kind, Js::VariableDeclaration { .. } | Js::ForInStatement { .. } | Js::ForOfStatement { .. });
        if !own_head && !kind.is_statement() {
            return vec![element];
        }
        if let Js::VariableDeclaration { declarations, .. } = kind {
            let mut inits = Vec::new();
            for &declarator in declarations {
                if let Js::VariableDeclarator { init: Some(init), .. } = tree.kind(declarator) {
                    inits.push(*init);
                }
            }
            return inits;
        }
        if matches!(kind, Js::ForInStatement { .. } | Js::ForOfStatement { .. }) {
            return Vec::new();
        }
        tree.children(element)
            .into_iter()
            .filter(|&child| !tree.kind(child).is_function() && graph.node_of(child).is_none())
            .collect()
    }

    /// `_parts_gen`.
    fn parts_gen<F: Frames>(&self, f: &mut F, model: &SemanticModel, parts: &[NodeId]) -> Facts {
        let mut gens = Facts::new();
        for &part in parts {
            gens.extend(self.gens(f, model, Some(part)));
        }
        gens
    }

    /// `_gens`: the bindings written on every normal completion of `node`.
    fn gens<F: Frames>(&self, f: &mut F, model: &SemanticModel, node: Option<NodeId>) -> Facts {
        let Some(node) = node else { return Facts::new() };
        if !f.enter() {
            return Facts::new();
        }
        let result = self.gens_inner(f, model, node);
        f.leave();
        result
    }

    fn gens_inner<F: Frames>(&self, f: &mut F, model: &SemanticModel, node: NodeId) -> Facts {
        let kind = f.tree().kind(node).clone();
        match kind {
            Js::ParenthesizedExpression { expression, .. } => self.gens(f, model, expression),
            Js::AssignmentExpression { operator, right, .. } => {
                if is_logical_assignment_operator(&operator) {
                    return self.target_gen(f, model, node);
                }
                let mut result = self.gens(f, model, right);
                result.extend(self.target_gen(f, model, node));
                result
            }
            Js::UpdateExpression { argument, .. } => {
                let mut result = self.gens(f, model, argument);
                result.extend(self.update_gen(f, model, node));
                result
            }
            Js::LogicalExpression { left, .. } => self.gens(f, model, left),
            Js::ConditionalExpression { test, consequent, alternate } => {
                let mut result = self.gens(f, model, test);
                let a = self.gens(f, model, consequent);
                let b = self.gens(f, model, alternate);
                result.extend(a.intersection(&b).copied());
                result
            }
            Js::BinaryExpression { left, right, .. } => {
                let mut result = self.gens(f, model, left);
                result.extend(self.gens(f, model, right));
                result
            }
            Js::SequenceExpression { expressions } => {
                let mut result = Facts::new();
                for expression in expressions {
                    result.extend(self.gens(f, model, Some(expression)));
                }
                result
            }
            Js::UnaryExpression { operator, operand, .. } => {
                if operator == "delete" {
                    return Facts::new();
                }
                self.gens(f, model, operand)
            }
            Js::MemberExpression { object, property, computed, optional } => {
                let mut result = self.gens(f, model, object);
                if optional || chain_short_circuits(f.tree(), object) {
                    return result;
                }
                if computed {
                    result.extend(self.gens(f, model, property));
                }
                result
            }
            Js::CallExpression { callee, ref arguments, .. } | Js::NewExpression { callee, ref arguments, .. } => {
                let optional = matches!(kind, Js::CallExpression { optional: true, .. });
                let mut result = self.gens(f, model, callee);
                if optional || chain_short_circuits(f.tree(), callee) {
                    return result;
                }
                for &argument in arguments {
                    result.extend(self.gens(f, model, Some(argument)));
                }
                if matches!(kind, Js::CallExpression { .. }) {
                    result.extend(self.callee_summary(f.tree(), model, node));
                }
                result
            }
            Js::SpreadElement { argument } => self.gens(f, model, argument),
            Js::ArrayExpression { elements, .. } => {
                let mut result = Facts::new();
                for element in elements.into_iter().flatten() {
                    result.extend(self.gens(f, model, Some(element)));
                }
                result
            }
            Js::ObjectExpression { properties, .. } => {
                let mut result = Facts::new();
                for prop in properties {
                    match f.tree().kind(prop).clone() {
                        Js::Property { key, value, computed, .. } => {
                            if computed && key.is_some() {
                                result.extend(self.gens(f, model, key));
                            }
                            if let Some(value) = value {
                                if !f.tree().kind(value).is_function() {
                                    result.extend(self.gens(f, model, Some(value)));
                                }
                            }
                        }
                        Js::SpreadElement { argument } => result.extend(self.gens(f, model, argument)),
                        _ => {}
                    }
                }
                result
            }
            Js::TemplateLiteral { expressions, .. } => {
                let mut result = Facts::new();
                for expression in expressions {
                    result.extend(self.gens(f, model, Some(expression)));
                }
                result
            }
            Js::TaggedTemplateExpression { tag, quasi } => {
                let mut result = self.gens(f, model, tag);
                result.extend(self.gens(f, model, quasi));
                result
            }
            _ => Facts::new(),
        }
    }

    /// `_update_gen`.
    fn update_gen<F: Frames>(&self, f: &mut F, model: &SemanticModel, update: NodeId) -> Facts {
        if !f.enter() {
            return Facts::new();
        }
        let tree = f.tree();
        let argument = match tree.kind(update) {
            Js::UpdateExpression { argument, .. } => *argument,
            _ => None,
        };
        let target = strip_parens(tree, argument);
        let result = match target.map(|t| (t, tree.kind(t))) {
            Some((target, Js::Identifier { .. })) => match model.resolve(tree, target) {
                Some(binding) if self.tracked.contains_key(&binding) => Facts::from([binding]),
                _ => Facts::new(),
            },
            Some((target, Js::MemberExpression { .. })) => self.member_target_gen(tree, model, target),
            _ => Facts::new(),
        };
        f.leave();
        result
    }

    /// `_target_gen`.
    fn target_gen<F: Frames>(&self, f: &mut F, model: &SemanticModel, assignment: NodeId) -> Facts {
        if !f.enter() {
            return Facts::new();
        }
        let result = self.target_gen_inner(f, model, assignment);
        f.leave();
        result
    }

    fn target_gen_inner<F: Frames>(&self, f: &mut F, model: &SemanticModel, assignment: NodeId) -> Facts {
        let tree = f.tree();
        let Js::AssignmentExpression { left, operator, .. } = tree.kind(assignment) else { return Facts::new() };
        let operator = operator.clone();
        let Some(target) = strip_parens(tree, *left) else { return Facts::new() };
        match tree.kind(target) {
            Js::Identifier { .. } => {
                let Some(binding) = model.resolve(tree, target) else { return Facts::new() };
                if !self.tracked.contains_key(&binding) {
                    return Facts::new();
                }
                if operator != "=" {
                    return Facts::from([binding]);
                }
                self.bare_target_gen(tree, model, target, binding)
            }
            Js::MemberExpression { .. } => {
                if is_logical_assignment_operator(&operator) {
                    return Facts::new();
                }
                self.member_target_gen(tree, model, target)
            }
            Js::ArrayPattern { .. } | Js::ObjectPattern { .. } => self.pattern_target_gen(f, model, Some(target)),
            _ => Facts::new(),
        }
    }

    /// `_bare_target_gen`.
    fn bare_target_gen(&self, tree: &JsTree, model: &SemanticModel, target: NodeId, binding: BindingId) -> Facts {
        if model.may_run_as_strict(tree, target) {
            return Facts::new();
        }
        Facts::from([binding])
    }

    /// `_pattern_target_gen`.
    fn pattern_target_gen<F: Frames>(&self, f: &mut F, model: &SemanticModel, pattern: Option<NodeId>) -> Facts {
        if !f.enter() {
            return Facts::new();
        }
        let result = self.pattern_target_gen_inner(f, model, pattern);
        f.leave();
        result
    }

    fn pattern_target_gen_inner<F: Frames>(&self, f: &mut F, model: &SemanticModel, pattern: Option<NodeId>) -> Facts {
        let tree = f.tree();
        let Some(target) = strip_parens(tree, pattern) else { return Facts::new() };
        match tree.kind(target).clone() {
            Js::Identifier { .. } => {
                let Some(binding) = model.resolve(tree, target) else { return Facts::new() };
                if !self.tracked.contains_key(&binding) {
                    return Facts::new();
                }
                self.bare_target_gen(tree, model, target, binding)
            }
            Js::MemberExpression { .. } => self.member_target_gen(tree, model, target),
            Js::AssignmentPattern { left, .. } => self.pattern_target_gen(f, model, left),
            Js::RestElement { argument } | Js::SpreadElement { argument } => self.pattern_target_gen(f, model, argument),
            Js::ArrayPattern { elements, .. } | Js::ArrayExpression { elements, .. } => {
                let mut result = Facts::new();
                for element in elements.into_iter().flatten() {
                    result.extend(self.pattern_target_gen(f, model, Some(element)));
                }
                result
            }
            Js::ObjectPattern { properties, .. } | Js::ObjectExpression { properties, .. } => {
                let mut result = Facts::new();
                for prop in properties {
                    match f.tree().kind(prop).clone() {
                        Js::Property { value, .. } => result.extend(self.pattern_target_gen(f, model, value)),
                        Js::RestElement { argument } | Js::SpreadElement { argument } => {
                            result.extend(self.pattern_target_gen(f, model, argument))
                        }
                        _ => {}
                    }
                }
                result
            }
            _ => Facts::new(),
        }
    }

    /// `_member_target_gen`.
    fn member_target_gen(&self, tree: &JsTree, model: &SemanticModel, target: NodeId) -> Facts {
        let object = match tree.kind(target) {
            Js::MemberExpression { object, .. } => *object,
            _ => None,
        };
        if let Some(base) = strip_parens(tree, object) {
            if let Js::Identifier { name, .. } = tree.kind(base) {
                if other_realm_alias(name) {
                    return Facts::new();
                }
            }
        }
        let Some(name) = model.global_alias_member_name(tree, target) else { return Facts::new() };
        match self.by_name.get(&name) {
            Some(&binding) => Facts::from([binding]),
            None => Facts::new(),
        }
    }

    /// `_callee_summary`.
    fn callee_summary(&self, tree: &JsTree, model: &SemanticModel, call: NodeId) -> Facts {
        let callee = match tree.kind(call) {
            Js::CallExpression { callee, .. } => strip_parens(tree, *callee),
            _ => None,
        };
        let mut function: Option<NodeId> = None;
        if let Some(callee) = callee {
            if tree.kind(callee).is_function() {
                function = Some(callee);
            } else if matches!(tree.kind(callee), Js::Identifier { .. }) {
                let Some(binding) = model.resolve(tree, callee) else { return Facts::new() };
                if !model.arena[binding].dynamic_refs.is_empty() {
                    return Facts::new();
                }
                function = model.singular_value(tree, Some(binding));
            }
        }
        let Some(function) = function.filter(|&f| tree.kind(f).is_function()) else { return Facts::new() };
        if wraps_return(tree, function) {
            return Facts::new();
        }
        self.summaries.get(&function).cloned().unwrap_or_default()
    }
}

/// `_completes_normally`: whether the statement `node` stands for may complete normally at all;
/// a `throw` never does.
fn completes_normally(tree: &JsTree, graph: &ControlFlowGraph, node: CfgNode) -> bool {
    !graph.element(node).is_some_and(|element| matches!(tree.kind(element), Js::ThrowStatement { .. }))
}

/// `_immediate_call_of`.
fn immediate_call_of(tree: &JsTree, function: NodeId) -> Option<NodeId> {
    let governor = enclosing_operator(tree, function)?;
    (matches!(tree.kind(governor), Js::CallExpression { .. }) && is_invocation_target(tree, function)).then_some(governor)
}

/// `_chain_short_circuits`.
fn chain_short_circuits(tree: &JsTree, callee: Option<NodeId>) -> bool {
    let mut cursor = callee;
    while let Some(node) = cursor {
        match tree.kind(node) {
            Js::ParenthesizedExpression { expression, .. } => cursor = *expression,
            Js::MemberExpression { object, optional, .. } => {
                if *optional {
                    return true;
                }
                cursor = *object;
            }
            Js::CallExpression { callee, optional, .. } => {
                if *optional {
                    return true;
                }
                cursor = *callee;
            }
            _ => return false,
        }
    }
    false
}

/// `build_definite_assignment`.
pub fn build_definite_assignment(tree: &mut JsTree, model: SharedModel, control_flow: Rc<JsControlFlowModel>) -> DefiniteAssignmentModel {
    DefiniteAssignmentModel::new(tree, model, Some(control_flow))
}
