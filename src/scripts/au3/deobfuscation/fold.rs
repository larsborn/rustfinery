//! The group `fold`: ports of `refinery.lib.scripts.au3.deobfuscation.fold`, `propagate` and
//! `unflatten`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::helpers::{rebuild_nested, rebuild_statements, Replace};
use crate::scripts::au3::analysis::cache::model_cache;
use crate::scripts::au3::analysis::constants::{constant_value, PlainPolicy};
use crate::scripts::au3::analysis::propagation::Au3PropagationModel;
use crate::scripts::au3::analysis::scopes::{Au3ScopeModel, Binding};
use crate::scripts::au3::analysis::usage::Au3UsageModel;
use crate::scripts::au3::analysis::values::*;
use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::au3::synth::Synthesizer;
use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerState};

/// The text the synthesizer prints for a node, as `Au3Synthesizer().convert(node)`.
pub fn spell(tree: &mut Au3Tree, node: NodeId) -> String {
    Synthesizer::new().convert(tree, node)
}

/// `Au3ConstantFolding`: an expression whose operands pin its value becomes the literal of that
/// value; a ternary over a literal condition becomes its branch.
pub struct Au3ConstantFolding {
    state: TransformerState,
    policy: PlainPolicy,
}

impl Default for Au3ConstantFolding {
    fn default() -> Self {
        Au3ConstantFolding { state: TransformerState::default(), policy: PlainPolicy::new(Rc::new(Functions::new())) }
    }
}

impl Au3ConstantFolding {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_folded`.
    fn folded(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let result = (|| match tree.kind(node).clone() {
            Au3::Ternary { condition, consequent, alternate } => {
                // `_ternary_branch`.
                if !tree.enter(1) {
                    return None;
                }
                let result = (|| {
                    let functions = self.policy.functions.clone();
                    let condition = literal_value(tree, condition, &functions, None)?;
                    let verdict = truthy(&condition)?;
                    let branch = if verdict { consequent } else { alternate }?;
                    if ast::contains_an_array_literal(tree, branch) && !ast::in_declaration_initializer(tree, node) {
                        return None;
                    }
                    Some(branch)
                })();
                tree.leave(1);
                result
            }
            Au3::Macro { .. } | Au3::UnaryExpression { .. } | Au3::BinaryExpression { .. } | Au3::Call { .. } => {
                let value = constant_value(tree, Some(node), &mut self.policy)?;
                let functions = self.policy.functions.clone();
                render_at(tree, node, &value, &functions)
            }
            _ => None,
        })();
        tree.leave(1);
        result
    }
}

impl Transformer<Au3> for Au3ConstantFolding {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, node);
            let functions = cache.with(|c| c.scopes(tree).function_names());
            self.policy = PlainPolicy::new(functions);
        }
        let mut result = None;
        if !tree.failed() {
            generic_visit(self, tree, node);
        }
        if !tree.failed() {
            if let Some(replacement) = self.folded(tree, node) {
                if !tree.failed() {
                    let one = spell(tree, replacement);
                    let two = if tree.failed() { String::new() } else { spell(tree, node) };
                    if !tree.failed() && one != two {
                        result = Some(replacement);
                    }
                }
            }
        }
        tree.leave(1);
        if tree.failed() {
            return None;
        }
        result
    }
}

const GROWTH_RATIO: f64 = 0.2;
const MIN_GROWTH_BUDGET: usize = 256;

/// `Au3ConstantPropagation`: a variable read the propagation walk proves a value for becomes the
/// literal of that value, unless the substitutions of the name would grow the script past the
/// budget.
#[derive(Default)]
pub struct Au3ConstantPropagation {
    state: TransformerState,
    model: Rc<Au3PropagationModel>,
    functions: Rc<Functions>,
    blocked: HashSet<(Option<NodeId>, String)>,
}

impl Au3ConstantPropagation {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_names_past_budget`.
    fn names_past_budget(&self, tree: &mut Au3Tree, root: NodeId) -> HashSet<(Option<NodeId>, String)> {
        if !tree.enter(1) {
            return HashSet::new();
        }
        let length = pystr::len(&spell(tree, root));
        let budget = MIN_GROWTH_BUDGET.max((length as f64 * GROWTH_RATIO) as usize);
        let mut charges: HashMap<(Option<NodeId>, String), usize> = HashMap::new();
        let mut sizes: HashMap<Au3Value, Option<usize>> = HashMap::new();
        let model = self.model.clone();
        for (occurrence, value) in model.values.iter() {
            if tree.failed() {
                break;
            }
            if value.kind() == Kind::Array && !ast::in_declaration_initializer(tree, *occurrence) {
                continue;
            }
            if !sizes.contains_key(value) {
                let size = render_literal(tree, value, &self.functions).map(|rendered| pystr::len(&spell(tree, rendered)));
                sizes.insert(value.clone(), size);
            }
            let Some(length) = sizes[value] else { continue };
            let (name, raw) = match tree.kind(*occurrence) {
                Au3::Variable { name, raw } => (name.clone(), raw.clone()),
                _ => continue,
            };
            let key = (ast::enclosing_function(tree, *occurrence), name);
            *charges.entry(key).or_default() += length.saturating_sub(pystr::len(&raw));
        }
        tree.leave(1);
        charges.into_iter().filter(|(_, total)| *total > budget).map(|(key, _)| key).collect()
    }
}

impl Transformer<Au3> for Au3ConstantPropagation {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, node);
            let (model, functions) = cache.with(|c| (c.propagation(tree), c.scopes(tree).function_names()));
            self.model = model;
            self.functions = functions;
            if !tree.failed() {
                self.blocked = self.names_past_budget(tree, node);
            }
        }
        if !tree.failed() {
            generic_visit(self, tree, node);
        }
        let mut result = None;
        if !tree.failed() {
            if let Some(name) = tree.variable_name(node).map(str::to_string) {
                let key = (ast::enclosing_function(tree, node), name);
                if !self.blocked.contains(&key) {
                    if let Some(value) = self.model.value_at(node).cloned() {
                        result = render_at(tree, node, &value, &self.functions);
                    }
                }
            }
        }
        tree.leave(1);
        if tree.failed() {
            return None;
        }
        result
    }
}

const fn is_loop(kind: &Au3) -> bool {
    matches!(kind, Au3::WhileStatement { .. } | Au3::DoUntilStatement { .. } | Au3::ForStatement { .. } | Au3::ForInStatement { .. })
}

const fn is_switch(kind: &Au3) -> bool {
    matches!(kind, Au3::SwitchStatement { .. } | Au3::SelectStatement { .. })
}

/// `Au3ControlFlowDeflattening`: a dispatcher loop whose state a provable constant pins becomes
/// the one case body it ever runs.
pub struct Au3ControlFlowDeflattening {
    state: TransformerState,
    scopes: Rc<Au3ScopeModel>,
    usage: Rc<Au3UsageModel>,
    policy: PlainPolicy,
    occurrences: HashMap<String, Vec<NodeId>>,
    channel_scopes: HashSet<NodeId>,
}

impl Default for Au3ControlFlowDeflattening {
    fn default() -> Self {
        Au3ControlFlowDeflattening {
            state: TransformerState::default(),
            scopes: Rc::default(),
            usage: Rc::default(),
            policy: PlainPolicy::new(Rc::new(Functions::new())),
            occurrences: HashMap::new(),
            channel_scopes: HashSet::new(),
        }
    }
}

impl Replace for Au3ControlFlowDeflattening {
    /// `_take`.
    fn replace(&mut self, tree: &mut Au3Tree, statement: NodeId, scope: Option<NodeId>) -> Option<Vec<NodeId>> {
        if !tree.enter(1) {
            return None;
        }
        let result = (|| {
            let replacement = self.splice(tree, statement)?;
            let mut flattened = Vec::new();
            for item in replacement {
                match self.replace(tree, item, scope) {
                    None => {
                        rebuild_nested(tree, item, scope, self);
                        flattened.push(item);
                    }
                    Some(nested) => flattened.extend(nested),
                }
            }
            Some(flattened)
        })();
        tree.leave(1);
        result
    }
}

impl Au3ControlFlowDeflattening {
    pub fn new() -> Self {
        Self::default()
    }

    fn holds_a_dispatcher(tree: &Au3Tree, script: NodeId) -> bool {
        tree.walk(script).into_iter().any(|node| match tree.kind(node) {
            Au3::WhileStatement { body, .. } => body.len() == 2 && matches!(tree.kind(body[1]), Au3::SwitchStatement { .. }),
            _ => false,
        })
    }

    fn read_snapshot(&mut self, tree: &mut Au3Tree, script: NodeId) {
        let cache = model_cache(&mut self.state, tree, script);
        let (scopes, usage) = cache.with(|c| (c.scopes(tree), c.usage(tree)));
        self.policy = PlainPolicy::new(scopes.function_names());
        let mut occurrences: HashMap<String, Vec<NodeId>> = HashMap::new();
        for node in tree.walk(script) {
            if let Some(name) = tree.variable_name(node) {
                occurrences.entry(name.to_string()).or_default().push(node);
            }
        }
        self.occurrences = occurrences;
        self.channel_scopes = usage.channels.iter().filter_map(|c| ast::enclosing_function(tree, *c)).collect();
        self.scopes = scopes;
        self.usage = usage;
    }

    fn value(&mut self, tree: &mut Au3Tree, node: Option<NodeId>) -> Option<Au3Value> {
        constant_value(tree, node, &mut self.policy)
    }

    /// `_splice`.
    fn splice(&mut self, tree: &mut Au3Tree, statement: NodeId) -> Option<Vec<NodeId>> {
        if !tree.enter(1) {
            return None;
        }
        let result = self.splice_inner(tree, statement);
        tree.leave(1);
        result
    }

    fn splice_inner(&mut self, tree: &mut Au3Tree, statement: NodeId) -> Option<Vec<NodeId>> {
        let Au3::WhileStatement { test, body } = tree.kind(statement).clone() else { return None };
        let verdict = self.value(tree, test)?;
        if truthy(&verdict) != Some(true) {
            return None;
        }
        if body.len() != 2 {
            return None;
        }
        let (init_statement, switch) = (body[0], body[1]);
        let Au3::ExpressionStatement { expression } = tree.kind(init_statement).clone() else { return None };
        let Au3::SwitchStatement { discriminant: switch_discriminant, cases } = tree.kind(switch).clone() else { return None };
        let assignment = ast::unwrap_parens(tree, expression)?;
        let Au3::Assignment { target, operator: "=", value } = tree.kind(assignment).clone() else { return None };
        let target = ast::unwrap_parens(tree, target)?;
        let name = tree.variable_name(target)?.to_string();
        let state = self.value(tree, value)?;
        let discriminant = ast::unwrap_parens(tree, switch_discriminant);
        let dispatched = match discriminant.and_then(|d| tree.variable_name(d)) {
            Some(spelled) => {
                if spelled != name {
                    return None;
                }
                state
            }
            None => {
                let spelled = self.value(tree, switch_discriminant)?;
                if self.equal_state(&state, &spelled) != Some(true) {
                    return None;
                }
                spelled
            }
        };
        let live = self.live_case(tree, &cases, &dispatched)?;
        let live_body = tree.body(live).to_vec();
        let terminator = *live_body.last()?;
        let exits_loop = match tree.kind(terminator).clone() {
            Au3::ExitLoopStatement { level } => {
                if self.loop_level(tree, level) != Some(1) {
                    return None;
                }
                true
            }
            Au3::ReturnStatement { .. } | Au3::ExitStatement { .. } => false,
            _ => return None,
        };
        let tail: Vec<NodeId> = if exits_loop { live_body[..live_body.len() - 1].to_vec() } else { live_body.clone() };
        if !self.controls_walk(tree, &tail, 0, 0) {
            return None;
        }
        let keeps_init = self.init_is_kept(tree, statement, init_statement, &live_body, &name);
        let mut deleted: Vec<Option<NodeId>> = vec![test, switch_discriminant];
        for case in &cases {
            if *case == live {
                if let Au3::SwitchCase { values, has_values: true, .. } = tree.kind(*case) {
                    deleted.extend(values.iter().map(|v| Some(*v)));
                }
            } else {
                deleted.push(Some(*case));
            }
        }
        if exits_loop {
            deleted.push(Some(terminator));
        }
        if !keeps_init {
            deleted.push(Some(init_statement));
        }
        if !self.parts_leave(tree, &deleted) {
            return None;
        }
        let mut replacement = if keeps_init { vec![init_statement] } else { Vec::new() };
        replacement.extend(tail);
        Some(replacement)
    }

    /// `_live_case`.
    fn live_case(&mut self, tree: &mut Au3Tree, cases: &[NodeId], dispatched: &Au3Value) -> Option<NodeId> {
        for case in cases {
            let Au3::SwitchCase { values, has_values, .. } = tree.kind(*case).clone() else { continue };
            if !has_values {
                return Some(*case);
            }
            for label in values {
                if self.label_matches(tree, dispatched, label)? {
                    return Some(*case);
                }
            }
        }
        None
    }

    /// `_label_matches`.
    fn label_matches(&mut self, tree: &mut Au3Tree, dispatched: &Au3Value, label: NodeId) -> Option<bool> {
        if let Au3::CaseRange { start, end } = tree.kind(label).clone() {
            let low = self.value(tree, start);
            let high = self.value(tree, end);
            let (low, high) = (low?, high?);
            let within = compare("<=", &low, dispatched)?;
            let ending = compare("<=", dispatched, &high)?;
            return Some(truthy(&within) == Some(true) && truthy(&ending) == Some(true));
        }
        let value = self.value(tree, Some(label))?;
        self.equal_state(dispatched, &value)
    }

    /// `_equal_state`.
    fn equal_state(&self, one: &Au3Value, two: &Au3Value) -> Option<bool> {
        let equal = compare("=", one, two)?;
        Some(truthy(&equal) == Some(true))
    }

    /// `_loop_level`.
    fn loop_level(&mut self, tree: &mut Au3Tree, level: Option<NodeId>) -> Option<i64> {
        let Some(level) = level else { return Some(1) };
        let value = self.value(tree, Some(level))?;
        match to_number(&value)? {
            Number::Int(number) => Some(number.max(1)),
            Number::Float(_) => None,
        }
    }

    /// `_controls_walk`.
    fn controls_walk(&mut self, tree: &mut Au3Tree, body: &[NodeId], loops: i64, switches: i64) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let result = (|| {
            for statement in body {
                match tree.kind(*statement).clone() {
                    Au3::ExitLoopStatement { level } | Au3::ContinueLoopStatement { level } => {
                        match self.loop_level(tree, level) {
                            Some(level) if level <= loops => continue,
                            _ => return false,
                        }
                    }
                    Au3::ContinueCaseStatement {} => {
                        if switches == 0 {
                            return false;
                        }
                        continue;
                    }
                    _ => {}
                }
                let kind = tree.kind(*statement);
                let inner_loops = loops + is_loop(kind) as i64;
                let inner_switches = switches + is_switch(kind) as i64;
                for (owner, nested) in ast::statement_lists(tree, *statement) {
                    let list = ast::statement_list(tree, owner, nested);
                    if !self.controls_walk(tree, &list, inner_loops, inner_switches) {
                        return false;
                    }
                }
            }
            true
        })();
        tree.leave(1);
        result
    }

    /// `_init_is_kept`.
    fn init_is_kept(&mut self, tree: &mut Au3Tree, the_loop: NodeId, init_statement: NodeId, live_body: &[NodeId], name: &str) -> bool {
        if self.scopes.holds_an_include || self.usage.holds_unread_include() {
            return true;
        }
        for statement in live_body {
            if tree.walk(*statement).into_iter().any(|node| tree.variable_name(node) == Some(name)) {
                return true;
            }
        }
        if let Some(occurrences) = self.occurrences.get(name) {
            if occurrences.iter().any(|o| !tree.is_descendant_of(*o, the_loop)) {
                return true;
            }
        }
        if self.usage.unparsed_variables.contains(name) || self.usage.spells(name) || self.scopes.constant_names.contains(name) {
            return true;
        }
        let scope = ast::enclosing_function(tree, the_loop);
        if self.scopes.binding(tree, scope, init_statement, name) == Binding::Local {
            return scope.is_some_and(|s| self.channel_scopes.contains(&s));
        }
        !self.usage.channels.is_empty()
    }

    /// `_parts_leave`.
    fn parts_leave(&self, tree: &Au3Tree, roots: &[Option<NodeId>]) -> bool {
        for root in roots.iter().flatten() {
            if self.usage.holds_block_keyword_text(tree, *root) {
                return false;
            }
            for node in tree.walk(*root) {
                if matches!(tree.kind(node), Au3::FunctionDeclaration { .. } | Au3::Directive { .. } | Au3::Include { .. } | Au3::IncludeOnce {}) {
                    return false;
                }
            }
        }
        true
    }
}

impl Transformer<Au3> for Au3ControlFlowDeflattening {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) && Self::holds_a_dispatcher(tree, node) {
            self.read_snapshot(tree, node);
            if !tree.failed() && rebuild_statements(tree, node, "body", None, self) && !tree.failed() {
                self.mark_changed(tree);
            }
        }
        tree.leave(1);
        None
    }
}
