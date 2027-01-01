//! The passes of `refinery.lib.scripts.ps1.deobfuscation.emulator` and the drivers' helpers.

use std::any::Any;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use super::interpreter::{
    bound_names, runs_alike_where_the_call_stands, variable_key, FunctionTable, Interpreter, Sig, Val, MATCHES_NAME,
};
use super::{
    engine_variable, no_functions, spelled, spells_a_shared_container, thawed, written_in_place_of, Commands,
    MAX_INTERPRETER_ITERATIONS, MAX_INTERPRETER_STRING_LEN,
};
use crate::scripts::base::{generic_visit, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::binding::bind_arguments;
use crate::scripts::ps1::analysis::cache::model_cache;
use crate::scripts::ps1::analysis::callgraph::CallSite;
use crate::scripts::ps1::analysis::commands::CommandKind;
use crate::scripts::ps1::analysis::effects::is_a_library;
use crate::scripts::ps1::analysis::model::{occurrence_role, BindingId, NameSet, SemanticModel};
use crate::scripts::ps1::analysis::values::{
    array_element, convert, elements_of, is_value, null_expression, read, text_of, Fact,
};
use crate::scripts::ps1::analysis::world::{measure_world, runs_code_supplied_as_data, WorldRole};
use crate::scripts::ps1::ast::{
    get_body, get_command_name, is_piped_into, normalize_command_name, stands_in_a_stream, MATCH_OPERATORS,
};
use crate::scripts::ps1::canonical::{Canon, Canonicalizer};
use crate::scripts::ps1::data::{is_simple_identifier, resolve_type};
use crate::scripts::ps1::deobfuscation::helpers::extract_foreach_scriptblock;
use crate::scripts::ps1::deobfuscation::removal::{RemovalPlan, RemovalPlans};
use crate::scripts::ps1::deobfuscation::substitution::{
    carried_redirections, substitute_list, substitute_statement, substituted,
};
use crate::scripts::ps1::model::{ArgumentKind, Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::options::eval_is_trusted;

/// `_NOTHING_UNSEEN`.
pub fn nothing_unseen() -> NameSet {
    NameSet { every_name: false, names: HashSet::new() }
}

/// `_EVERY_NAME_UNSEEN`.
pub fn every_name_unseen() -> NameSet {
    NameSet { every_name: true, names: HashSet::new() }
}

fn unscoped(scope: ScopeModifier) -> bool {
    matches!(scope, ScopeModifier::None | ScopeModifier::Local)
}

fn options_of(state: &TransformerState) -> Option<&dyn Any> {
    state.options.as_deref()
}

// ------------------------------------------------------------------------------------------------
// What a driver asks of the script
// ------------------------------------------------------------------------------------------------

/// `_unset_reads_refused`.
pub fn unset_reads_refused(
    tree: &mut Ps1Tree,
    state: &mut TransformerState,
    script: NodeId,
    bound_elsewhere: &HashSet<String>,
) -> NameSet {
    let trusted = eval_is_trusted(options_of(state));
    let runs_code = if trusted {
        runs_a_payload_it_can_read(tree, state, script)
    } else {
        runs_code_the_tree_cannot_see(tree, state, script)
    };
    let cache = model_cache(state, tree, script);
    let every_name = runs_code
        || cache.with(|c| c.faults(tree).strict_mode_may_be_in_force(tree))
        || cache.with(|c| c.model(tree).writes_unreadable_names());
    if every_name {
        return every_name_unseen();
    }
    let mut names = bound_elsewhere.clone();
    if let Some(code) = tree.kind(script).code() {
        if let Some(param_block) = code.param_block {
            if let Ps1::ParamBlock { parameters, .. } = tree.kind(param_block) {
                for &parameter in parameters {
                    if let Ps1::ParameterDeclaration { variable: Some(variable), .. } = tree.kind(parameter) {
                        if let Ps1::Variable { name, .. } = tree.kind(*variable) {
                            names.insert(crate::scripts::base::pystr::lower(name));
                        }
                    }
                }
            }
        }
    }
    NameSet { every_name: false, names }
}

/// `_runs_a_payload_it_can_read`.
fn runs_a_payload_it_can_read(tree: &mut Ps1Tree, state: &mut TransformerState, script: NodeId) -> bool {
    let cache = model_cache(state, tree, script);
    let commands = cache.with(|c| c.commands(tree));
    for invocation in tree.walk(script) {
        let Ps1::CommandInvocation { arguments, .. } = tree.kind(invocation) else {
            continue;
        };
        if commands.world_role(tree, invocation) != WorldRole::Leak {
            continue;
        }
        let mut handed: Vec<Option<NodeId>> = arguments
            .iter()
            .map(|&argument| match tree.kind(argument) {
                Ps1::CommandArgument { value, .. } => *value,
                _ => Some(argument),
            })
            .collect();
        if let Some(element) = tree.parent(invocation) {
            if let Some(pipeline) = tree.parent(element) {
                if let (Ps1::PipelineElement { .. }, Ps1::Pipeline { elements }) = (tree.kind(element), tree.kind(pipeline)) {
                    let position = elements.iter().position(|&one| one == element).unwrap();
                    if position > 0 {
                        if let Ps1::PipelineElement { expression, .. } = tree.kind(elements[position - 1]) {
                            handed.push(*expression);
                        }
                    }
                }
            }
        }
        if handed.iter().any(|&one| text_of(&read(tree, one)).is_some()) {
            return true;
        }
    }
    false
}

/// `_runs_code_the_tree_cannot_see`.
pub fn runs_code_the_tree_cannot_see(tree: &mut Ps1Tree, state: &mut TransformerState, script: NodeId) -> bool {
    let cache = model_cache(state, tree, script);
    let runs = if eval_is_trusted(options_of(state)) {
        let measurement = measure_world(tree, script, None);
        runs_code_supplied_as_data(tree, &measurement)
    } else {
        let measurement = cache.with(|c| c.world_measurement(tree));
        runs_code_supplied_as_data(tree, &measurement)
    };
    if runs {
        return true;
    }
    let commands = cache.with(|c| c.commands(tree));
    tree.walk(script).into_iter().any(|invocation| {
        matches!(tree.kind(invocation), Ps1::CommandInvocation { .. })
            && matches!(commands.world_role(tree, invocation), WorldRole::Leak | WorldRole::Unknown)
    })
}

/// `_strict_v2_may_be_in_force`.
fn strict_v2_may_be_in_force(tree: &mut Ps1Tree, state: &mut TransformerState, node: NodeId) -> bool {
    let cache = model_cache(state, tree, node);
    cache.with(|c| c.faults(tree).strict_mode_v2_may_be_in_force(tree))
}

/// `_names_read_and_written`.
pub fn names_read_and_written(tree: &Ps1Tree, root: NodeId) -> (HashSet<String>, HashSet<String>) {
    let mut reads = HashSet::new();
    let mut written = HashSet::new();
    for descendant in tree.walk(root) {
        match tree.kind(descendant) {
            Ps1::Variable { name, scope, .. } => {
                if !unscoped(*scope) {
                    continue;
                }
                let role = occurrence_role(tree, descendant);
                let name = variable_key(name);
                if role.observes() {
                    reads.insert(name.clone());
                }
                if role.stores() {
                    written.insert(name);
                }
            }
            Ps1::BinaryExpression { operator, .. } => {
                if MATCH_OPERATORS.contains(&crate::scripts::base::pystr::lower(operator).as_str()) {
                    written.insert(MATCHES_NAME.to_string());
                }
            }
            _ => {}
        }
    }
    (reads, written)
}

/// `_is_inside`.
fn is_inside(tree: &Ps1Tree, inner: NodeId, region: &HashSet<NodeId>) -> bool {
    let mut cursor = Some(inner);
    while let Some(node) = cursor {
        if region.contains(&node) {
            return true;
        }
        cursor = tree.parent(node);
    }
    false
}

/// `_names_a_reader_may_observe`.
pub fn names_a_reader_may_observe(
    tree: &Ps1Tree,
    model: Option<&SemanticModel>,
    unseen: &NameSet,
    read_at_the_end: bool,
    region: &[NodeId],
    written: &HashSet<String>,
) -> Option<HashSet<String>> {
    if written.is_empty() {
        return Some(HashSet::new());
    }
    if written.iter().any(|name| engine_variable(name)) {
        return None;
    }
    if unseen.every_name {
        return Some(written.clone());
    }
    let Some(model) = model else {
        return Some(written.clone());
    };
    let region_ids: HashSet<NodeId> = region.iter().copied().collect();
    let mut bindings_of: HashMap<String, IndexSet<BindingId>> = HashMap::new();
    for &root in region {
        for descendant in tree.walk(root) {
            if let Ps1::Variable { name, .. } = tree.kind(descendant) {
                let name = crate::scripts::base::pystr::lower(name);
                if !written.contains(&name) {
                    continue;
                }
                if let Some(binding) = model.binding_of(descendant) {
                    bindings_of.entry(name).or_default().insert(binding);
                }
            }
        }
    }
    let script_scope = model.script_scope();
    let mut retained: HashSet<String> = written.intersection(&unseen.names).cloned().collect();
    for name in written {
        let keep = match bindings_of.get(name) {
            None => true,
            Some(bindings) => {
                binding_reads_outside(tree, model, bindings, &region_ids)
                    || read_at_the_end && bindings.iter().any(|&b| model.binding(b).scope == script_scope)
            }
        };
        if keep {
            retained.insert(name.clone());
        }
    }
    Some(retained)
}

/// `_binding_reads_outside`.
fn binding_reads_outside(
    tree: &Ps1Tree,
    model: &SemanticModel,
    bindings: &IndexSet<BindingId>,
    region: &HashSet<NodeId>,
) -> bool {
    for &binding in bindings {
        let binding = model.binding(binding);
        if binding.read_through_using {
            return true;
        }
        for occurrence in binding.reads.iter().chain(binding.writes.iter()) {
            if !is_inside(tree, occurrence.node, region) {
                return true;
            }
        }
    }
    false
}

/// `_retained_stores`. `Err` where the frame budget ran out.
pub fn retained_stores(
    tree: &mut Ps1Tree,
    retained: &HashSet<String>,
    env: &IndexMap<String, Val>,
) -> Result<Option<Vec<NodeId>>, Sig> {
    let mut stores = Vec::new();
    let mut collections: HashSet<usize> = HashSet::new();
    let mut names: Vec<&String> = retained.iter().collect();
    names.sort();
    for name in names {
        let Some(value) = env.get(name) else {
            continue;
        };
        if let Val::F(Fact::Array(array)) = value {
            if !collections.insert(array.id()) {
                return Ok(None);
            }
        }
        let expression = if value.is_null() { Some(null_expression(tree)) } else { spelled(tree, value)? };
        let Some(expression) = expression else {
            return Ok(None);
        };
        let target = tree.add(Ps1::Variable {
            name: name.clone(),
            scope: ScopeModifier::None,
            braced: !is_simple_identifier(name),
            splatted: false,
            drive: String::new(),
        });
        let assignment = tree.add(Ps1::AssignmentExpression {
            target: Some(target),
            operator: "=".to_string(),
            value: Some(expression),
        });
        stores.push(tree.add(Ps1::ExpressionStatement { expression: Some(assignment) }));
    }
    Ok(Some(stores))
}

/// `_plain_store_target`.
fn plain_store_target(tree: &Ps1Tree, expression: Option<NodeId>) -> Option<(String, Option<NodeId>)> {
    let Ps1::AssignmentExpression { target, operator, value } = tree.kind(expression?) else {
        return None;
    };
    if operator != "=" {
        return None;
    }
    let Ps1::Variable { name, scope, .. } = tree.kind((*target)?) else {
        return None;
    };
    if !unscoped(*scope) {
        return None;
    }
    Some((crate::scripts::base::pystr::lower(name), *value))
}

/// `_plain_statement_store_target`.
fn plain_statement_store_target(tree: &Ps1Tree, statement: NodeId) -> Option<(String, Option<NodeId>)> {
    let Ps1::ExpressionStatement { expression } = tree.kind(statement) else {
        return None;
    };
    plain_store_target(tree, *expression)
}

/// `_already_spells`.
fn already_spells(tree: &Ps1Tree, folded: &[NodeId], stores: &[NodeId]) -> bool {
    if folded.len() != stores.len() {
        return false;
    }
    let mut spelled: HashMap<String, Option<NodeId>> = HashMap::new();
    for &statement in folded {
        let Some((name, value)) = plain_statement_store_target(tree, statement) else {
            return false;
        };
        if spelled.contains_key(&name) {
            return false;
        }
        spelled.insert(name, value);
    }
    for &store in stores {
        let Some((name, value)) = plain_statement_store_target(tree, store) else {
            return false;
        };
        let Some(&original) = spelled.get(&name) else {
            return false;
        };
        let written = read(tree, value);
        if written.is_unknown() || written != read(tree, original) {
            return false;
        }
    }
    true
}

// ------------------------------------------------------------------------------------------------
// Ps1FunctionEvaluator
// ------------------------------------------------------------------------------------------------

/// What a call is filed under in `_CallMemory`.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CallKey {
    key: String,
    parameters: Vec<(String, Fact)>,
    remaining: Vec<Fact>,
    in_a_stream: bool,
    live: Vec<(String, usize)>,
}

/// What the answers of `_CallMemory` are filed under: the definitions and settings of a run.
#[derive(Clone, PartialEq)]
struct FiledUnder {
    definitions: Vec<(String, Vec<Canon>, bool)>,
    max_iterations: usize,
    max_string_len: usize,
    strict_v2: bool,
    every_name: bool,
    names: Vec<String>,
}

/// `_CallMemory`.
#[derive(Default)]
struct CallMemory {
    filed_under: Option<FiledUnder>,
    answers: HashMap<CallKey, Option<NodeId>>,
}

impl CallMemory {
    /// `_CallMemory.of(node)`.
    fn of(tree: &mut Ps1Tree, node: NodeId) -> Rc<RefCell<CallMemory>> {
        let root = tree.tree_root(node);
        if let Some(found) = tree.stash(root, "_ps1_call_memory") {
            if let Ok(memory) = found.downcast::<RefCell<CallMemory>>() {
                return memory;
            }
        }
        let memory = Rc::new(RefCell::new(CallMemory::default()));
        tree.set_stash(root, "_ps1_call_memory", memory.clone());
        memory
    }

    /// `answers(filed_under)`: drops the answers filed under anything else.
    fn select(&mut self, filed_under: FiledUnder) {
        if self.filed_under.as_ref() != Some(&filed_under) {
            self.filed_under = Some(filed_under);
            self.answers = HashMap::new();
        }
    }
}

/// `Ps1FunctionEvaluator`.
pub struct FunctionEvaluator {
    state: TransformerState,
    pub max_iterations: usize,
    pub max_string_len: usize,
    functions: IndexMap<String, NodeId>,
    definitions: IndexMap<String, Vec<NodeId>>,
    script: Option<NodeId>,
    statement_order: HashMap<NodeId, usize>,
    resolved: HashSet<String>,
    ambiguous: HashSet<String>,
    rebound: HashSet<String>,
    unreached: HashSet<String>,
    commands: Option<Rc<Commands>>,
    strict_v2: bool,
    unset_reads_refused: NameSet,
    memory: Rc<RefCell<CallMemory>>,
    remembered: bool,
    entry: bool,
}

impl Default for FunctionEvaluator {
    fn default() -> Self {
        FunctionEvaluator::new(MAX_INTERPRETER_ITERATIONS, MAX_INTERPRETER_STRING_LEN)
    }
}

impl FunctionEvaluator {
    pub fn new(max_iterations: usize, max_string_len: usize) -> FunctionEvaluator {
        FunctionEvaluator {
            state: TransformerState::default(),
            max_iterations,
            max_string_len,
            functions: IndexMap::new(),
            definitions: IndexMap::new(),
            script: None,
            statement_order: HashMap::new(),
            resolved: HashSet::new(),
            ambiguous: HashSet::new(),
            rebound: HashSet::new(),
            unreached: HashSet::new(),
            commands: None,
            strict_v2: true,
            unset_reads_refused: nothing_unseen(),
            memory: Rc::new(RefCell::new(CallMemory::default())),
            remembered: false,
            entry: false,
        }
    }

    /// The body of `visit` at the entry.
    fn enter_root(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        self.functions.clear();
        self.definitions.clear();
        self.resolved.clear();
        self.ambiguous.clear();
        self.collect_functions(tree, node);
        if self.functions.is_empty() {
            return;
        }
        let is_script = matches!(tree.kind(node), Ps1::Script { .. });
        self.script = is_script.then_some(node);
        self.statement_order = match tree.kind(node) {
            Ps1::Script { body, .. } => body.iter().enumerate().map(|(index, &s)| (s, index)).collect(),
            _ => HashMap::new(),
        };
        let cache = model_cache(&mut self.state, tree, node);
        let graph = cache.with(|c| c.call_graph(tree));
        if tree.failed() {
            return;
        }
        let exports = graph.exports_a_name();
        self.rebound = self.functions.keys().filter(|key| graph.rebinds(key)).cloned().collect();
        self.ambiguous.extend(self.rebound.iter().cloned());
        self.commands = Some(cache.with(|c| c.commands(tree)));
        if tree.failed() {
            return;
        }
        self.strict_v2 = strict_v2_may_be_in_force(tree, &mut self.state, node);
        self.unset_reads_refused = if is_script {
            let bound = cache.with(|c| c.model(tree).script_scope_write_names());
            unset_reads_refused(tree, &mut self.state, node, &bound)
        } else {
            every_name_unseen()
        };
        self.unreached = cache.with(|c| c.used_before_defined(tree)).iter().cloned().collect();
        if tree.failed() {
            return;
        }
        self.memory = CallMemory::of(tree, node);
        self.remembered = false;
        // `super().visit(node)`.
        self.dispatch(tree, node);
        if tree.failed() {
            return;
        }
        if !exports {
            self.remove_resolved_definitions(tree, node);
        }
    }

    /// `Visitor.visit`: the handler for the class of *node*.
    fn dispatch(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let result = match tree.kind(node) {
            Ps1::FunctionDefinition { .. } | Ps1::ClassDefinition { .. } | Ps1::EnumDefinition { .. } => {
                // `visit_Ps1FunctionDefinition` and its kin: a frame that returns `None`.
                let _ = tree.probe(1);
                None
            }
            Ps1::CommandInvocation { .. } => {
                if tree.enter(1) {
                    let result = self.visit_command_invocation(tree, node);
                    tree.leave(1);
                    result
                } else {
                    None
                }
            }
            _ => generic_visit(self, tree, node),
        };
        tree.leave(1);
        if tree.failed() {
            return None;
        }
        result
    }

    /// `_collect_functions`.
    fn collect_functions(&mut self, tree: &Ps1Tree, root: NodeId) {
        for node in tree.walk_in_order(root) {
            let Ps1::FunctionDefinition { name, is_filter, body } = tree.kind(node) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let key = normalize_command_name(name);
            self.definitions.entry(key.clone()).or_default().push(node);
            if *is_filter || body.is_none() {
                self.ambiguous.insert(key);
                continue;
            }
            if self.functions.contains_key(&key) {
                self.ambiguous.insert(key.clone());
            }
            self.functions.insert(key, node);
        }
    }

    /// `_functions_at`.
    fn functions_at(&self, tree: &Ps1Tree, site: NodeId) -> FunctionTable {
        let statement = self.statement_running(tree, site);
        let mut live = IndexMap::new();
        for (key, definitions) in &self.definitions {
            if self.rebound.contains(key)
                || definitions.iter().any(|&d| match tree.kind(d) {
                    Ps1::FunctionDefinition { is_filter, body, .. } => *is_filter || body.is_none(),
                    _ => false,
                })
            {
                continue;
            }
            if definitions.len() == 1 {
                if !self.unreached.contains(key) {
                    live.insert(key.clone(), definitions[0]);
                }
                continue;
            }
            let Some(statement) = statement else {
                continue;
            };
            let order = &self.statement_order;
            if !definitions.iter().all(|d| order.contains_key(d)) {
                continue;
            }
            let before: Vec<NodeId> = definitions.iter().copied().filter(|d| order[d] < order[&statement]).collect();
            if let Some(&last) = before.last() {
                live.insert(key.clone(), last);
            }
        }
        let commands = match (&self.commands, self.script) {
            (Some(commands), Some(script)) => Some((commands.clone(), script)),
            _ => None,
        };
        let aliases = match &self.commands {
            Some(commands) => commands.alias_targets(),
            None => Rc::new(IndexMap::new()),
        };
        FunctionTable { live, defined: self.definitions.keys().cloned().collect(), commands, aliases }
    }

    /// `_statement_running`.
    fn statement_running(&self, tree: &Ps1Tree, site: NodeId) -> Option<NodeId> {
        let script = self.script?;
        let mut cursor = site;
        loop {
            if matches!(tree.kind(cursor), Ps1::ScriptBlock { .. } | Ps1::TrapStatement { .. }) {
                return None;
            }
            let parent = tree.parent(cursor)?;
            if parent == script {
                return self.statement_order.contains_key(&cursor).then_some(cursor);
            }
            cursor = parent;
        }
    }

    /// `visit_Ps1CommandInvocation`.
    fn visit_command_invocation(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() || is_piped_into(tree, node) {
            return None;
        }
        let name = get_command_name(tree, node)?;
        let key = normalize_command_name(&name);
        let functions = self.functions_at(tree, node);
        let funcdef = *functions.live.get(&key)?;
        let Ps1::CommandInvocation { invocation_operator, arguments, .. } = tree.kind(node) else {
            return None;
        };
        if !carried_redirections(tree, &[node]).is_empty() || invocation_operator == "." {
            return None;
        }
        let arguments = arguments.clone();
        if let Some(commands) = &self.commands {
            if commands.denotation(tree, node).kind != CommandKind::Function {
                return None;
            }
        }
        let Ps1::FunctionDefinition { body: Some(body), .. } = tree.kind(funcdef) else {
            return None;
        };
        let body = *body;
        let values = Self::argument_values(tree, node)?;
        let binding = bind_arguments(tree, body, &arguments, &values)?;
        if !self.answers(tree) {
            return None;
        }
        let mut parameters: Vec<(String, Fact)> =
            binding.parameters.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        parameters.sort_by(|a, b| a.0.cmp(&b.0));
        let mut live: Vec<(String, usize)> = functions
            .live
            .iter()
            .map(|(name, definition)| {
                (name.clone(), self.definitions[name].iter().position(|d| d == definition).unwrap())
            })
            .collect();
        live.sort();
        let call = CallKey {
            key: key.clone(),
            parameters,
            remaining: binding.remaining.clone(),
            in_a_stream: stands_in_a_stream(tree, node),
            live,
        };
        let remembered = self.memory.borrow().answers.get(&call).copied();
        if let Some(remembered) = remembered {
            let remembered = remembered?;
            self.resolved.insert(key);
            return Some(tree.clone_node(remembered));
        }
        let mut interpreter = Interpreter::new(
            self.max_iterations,
            self.max_string_len,
            functions.clone(),
            self.strict_v2,
            self.unset_reads_refused.clone(),
            false,
        );
        let stream = match interpreter.emit(tree, body, bound_names(&binding)) {
            Ok(stream) => stream,
            Err(Sig::Iex(mut iex)) => {
                let parsed = iex.parsed(tree);
                if tree.failed() {
                    return None;
                }
                let parsed = parsed?;
                let names: Vec<String> = interpreter.env().keys().cloned().collect();
                let own_scope = if helpers_runs_nothing(tree, parsed) {
                    false
                } else {
                    let mut found = None;
                    for own_scope in [true, false] {
                        let alike = runs_alike_where_the_call_stands(
                            tree,
                            parsed.script,
                            funcdef,
                            &mut names.iter().cloned(),
                            &functions,
                            own_scope,
                        );
                        if tree.failed() {
                            return None;
                        }
                        if alike {
                            found = Some(own_scope);
                            break;
                        }
                    }
                    found?
                };
                self.resolved.insert(key);
                return Some(make_iex_node(tree, &iex.code, !own_scope));
            }
            Err(Sig::Budget) => {
                self.memory.borrow_mut().answers.insert(call, None);
                return None;
            }
            Err(Sig::Recursion) => return None,
            Err(_) => return None,
        };
        let value = written_in_place_of(tree, node, stream);
        let replacement = match spelled(tree, &value) {
            Ok(replacement) => replacement,
            Err(_) => return None,
        };
        let filed = replacement.map(|r| tree.clone_node(r));
        self.memory.borrow_mut().answers.insert(call, filed);
        if replacement.is_some() {
            self.resolved.insert(key);
        }
        replacement
    }

    /// `_answers`: selects the answers filed under the definitions and settings of this walk;
    /// `false` where the frame budget ran out computing them.
    fn answers(&mut self, tree: &mut Ps1Tree) -> bool {
        if self.remembered {
            return true;
        }
        if !tree.enter(1) {
            return false;
        }
        let mut definitions = Vec::new();
        let mut names: Vec<&String> = self.definitions.keys().collect();
        names.sort();
        let names: Vec<String> = names.into_iter().cloned().collect();
        for name in names {
            let mut forms = Vec::new();
            for &definition in &self.definitions[&name] {
                // Two units of the C budget are taken by the generator expressions of the
                // reference's `tuple(... tuple(canonical(d) for d in written) ...)`.
                match Canonicalizer::with_c_used(2).canonical(tree, definition) {
                    Some(form) => forms.push(form),
                    None => {
                        tree.leave(1);
                        return false;
                    }
                }
            }
            let aliased = self.commands.as_ref().is_some_and(|c| !c.alias_definitions(&name).is_empty());
            definitions.push((name, forms, aliased));
        }
        tree.leave(1);
        let mut refused: Vec<String> = self.unset_reads_refused.names.iter().cloned().collect();
        refused.sort();
        self.memory.borrow_mut().select(FiledUnder {
            definitions,
            max_iterations: self.max_iterations,
            max_string_len: self.max_string_len,
            strict_v2: self.strict_v2,
            every_name: self.unset_reads_refused.every_name,
            names: refused,
        });
        self.remembered = true;
        true
    }

    /// `_argument_values`.
    fn argument_values(tree: &Ps1Tree, node: NodeId) -> Option<Vec<Option<Fact>>> {
        let Ps1::CommandInvocation { arguments, .. } = tree.kind(node) else {
            return None;
        };
        let mut values = Vec::with_capacity(arguments.len());
        for &argument in arguments {
            let mut argument = Some(argument);
            if let Ps1::CommandArgument { kind, value, .. } = tree.kind(argument.unwrap()) {
                if *kind == ArgumentKind::Switch {
                    values.push(None);
                    continue;
                }
                argument = *value;
            }
            let fact = read(tree, argument);
            if !is_value(&fact) {
                return None;
            }
            values.push(Some(fact));
        }
        Some(values)
    }

    /// `_remove_resolved_definitions`.
    fn remove_resolved_definitions(&mut self, tree: &mut Ps1Tree, root: NodeId) {
        let cache = model_cache(&mut self.state, tree, root);
        let graph = cache.with(|c| c.call_graph(tree));
        if tree.failed() {
            return;
        }
        let mut candidates: IndexMap<String, NodeId> = IndexMap::new();
        for (key, &funcdef) in &self.functions {
            if self.ambiguous.contains(key) || graph.hands_out(key) {
                continue;
            }
            let parent = tree.parent(funcdef);
            if !matches!(parent.map(|p| tree.kind(p)), Some(Ps1::Script { .. } | Ps1::Block { .. })) {
                continue;
            }
            candidates.insert(key.clone(), funcdef);
        }
        let sites: HashMap<String, Vec<CallSite>> =
            candidates.keys().map(|key| (key.clone(), graph.call_sites(key).to_vec())).collect();
        let mut going: IndexMap<String, NodeId> = IndexMap::new();
        let mut growing = true;
        while growing {
            growing = false;
            for (key, &funcdef) in &candidates {
                if !going.contains_key(key) && self.goes_beside(key, &sites[key], &going) {
                    going.insert(key.clone(), funcdef);
                    growing = true;
                }
            }
        }
        if going.is_empty() {
            return;
        }
        let (handlers, error_state) = cache.with(|c| (c.handlers(tree), c.error_state(tree)));
        if tree.failed() {
            return;
        }
        let mut plans = RemovalPlans::new(handlers, false, error_state, true);
        for &funcdef in going.values() {
            if let Some(parent) = tree.parent(funcdef) {
                if matches!(tree.kind(parent), Ps1::Script { .. } | Ps1::Block { .. }) {
                    plans.propose_in(parent, funcdef, Vec::new(), "body", false);
                }
            }
        }
        loop {
            if tree.failed() {
                return;
            }
            let accepted: HashSet<NodeId> = plans.accepted(tree).into_iter().collect();
            let broken: Vec<String> = going
                .iter()
                .filter(|(key, funcdef)| !accepted.contains(funcdef) || !self.goes_beside(key, &sites[*key], &going))
                .map(|(key, _)| key.clone())
                .collect();
            if broken.is_empty() {
                break;
            }
            for key in broken {
                if let Some(funcdef) = going.shift_remove(&key) {
                    plans.withdraw(funcdef);
                }
            }
        }
        if plans.commit(tree) {
            self.mark_changed(tree);
        }
    }

    /// `_goes_beside`.
    fn goes_beside(&self, key: &str, standing: &[CallSite], going: &IndexMap<String, NodeId>) -> bool {
        let mut called_by_a_body_that_goes = false;
        for site in standing {
            if site.caller.as_deref() == Some(key) {
                continue;
            }
            match &site.caller {
                Some(caller) if going.contains_key(caller) => called_by_a_body_that_goes = true,
                _ => return false,
            }
        }
        called_by_a_body_that_goes || self.resolved.contains(key)
    }
}

/// `_runs_nothing`.
fn helpers_runs_nothing(tree: &Ps1Tree, code: crate::scripts::ps1::deobfuscation::helpers::Code) -> bool {
    !code.parses || crate::scripts::ps1::deobfuscation::helpers::holds_no_statement(tree, code.script)
}

/// `_make_iex_node`.
fn make_iex_node(tree: &mut Ps1Tree, code: &str, in_a_block: bool) -> NodeId {
    let name = tree.add(Ps1::StringLiteral { value: "Invoke-Expression".into(), raw: Some("Invoke-Expression".into()) });
    let literal = crate::scripts::ps1::analysis::values::make_string_literal(tree, code);
    let argument = tree.add(Ps1::CommandArgument { kind: ArgumentKind::Positional, name: String::new(), value: Some(literal) });
    let call = tree.add(Ps1::CommandInvocation {
        name: Some(name),
        arguments: vec![argument],
        invocation_operator: String::new(),
        redirections: Vec::new(),
    });
    if !in_a_block {
        return call;
    }
    let statement = tree.add(Ps1::ExpressionStatement { expression: Some(call) });
    let block = tree.add(Ps1::script_block(vec![statement]));
    tree.add(Ps1::CommandInvocation {
        name: Some(block),
        arguments: Vec::new(),
        invocation_operator: "&".into(),
        redirections: Vec::new(),
    })
}

impl Transformer<Ps1> for FunctionEvaluator {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let result = if self.entry {
            self.dispatch(tree, node)
        } else {
            self.entry = true;
            self.enter_root(tree, node);
            self.entry = false;
            None
        };
        tree.leave(1);
        result
    }
}

// ------------------------------------------------------------------------------------------------
// Ps1SubExpressionEvaluator
// ------------------------------------------------------------------------------------------------

/// `Ps1SubExpressionEvaluator`.
pub struct SubExpressionEvaluator {
    state: TransformerState,
    pub max_iterations: usize,
    pub max_string_len: usize,
    entry: bool,
    model: Option<Rc<SemanticModel>>,
    unseen: NameSet,
    read_at_the_end: bool,
    strict_v2: bool,
    unset_reads_refused: NameSet,
    write_sites: IndexMap<String, Vec<NodeId>>,
    commands: FunctionTable,
}

impl Default for SubExpressionEvaluator {
    fn default() -> Self {
        SubExpressionEvaluator::new(MAX_INTERPRETER_ITERATIONS, MAX_INTERPRETER_STRING_LEN)
    }
}

impl SubExpressionEvaluator {
    pub fn new(max_iterations: usize, max_string_len: usize) -> SubExpressionEvaluator {
        SubExpressionEvaluator {
            state: TransformerState::default(),
            max_iterations,
            max_string_len,
            entry: false,
            model: None,
            unseen: nothing_unseen(),
            read_at_the_end: false,
            strict_v2: true,
            unset_reads_refused: nothing_unseen(),
            write_sites: IndexMap::new(),
            commands: FunctionTable::none(),
        }
    }

    fn reset(&mut self) {
        self.entry = false;
        self.model = None;
        self.unseen = nothing_unseen();
        self.read_at_the_end = false;
        self.strict_v2 = true;
        self.unset_reads_refused = nothing_unseen();
        self.write_sites = IndexMap::new();
        self.commands = FunctionTable::none();
    }

    fn enter_root(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let cache = model_cache(&mut self.state, tree, node);
        let model = cache.with(|c| c.model(tree));
        let commands = cache.with(|c| c.commands(tree));
        if tree.failed() {
            return None;
        }
        self.model = Some(model.clone());
        self.commands = no_functions(commands, node);
        self.unseen = if runs_code_the_tree_cannot_see(tree, &mut self.state, node) {
            every_name_unseen()
        } else {
            (*cache.with(|c| c.names_may_be_read_unseen(tree))).clone()
        };
        self.read_at_the_end = cache.with(|c| c.caller_reads_the_script_scope(tree));
        self.strict_v2 = strict_v2_may_be_in_force(tree, &mut self.state, node);
        self.unset_reads_refused = unset_reads_refused(tree, &mut self.state, node, &HashSet::new());
        self.write_sites = model.write_sites();
        if tree.failed() {
            return None;
        }
        self.dispatch(tree, node)
    }

    /// `Visitor.visit`.
    fn dispatch(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let result = match tree.kind(node) {
            Ps1::SubExpression { .. } => {
                if tree.enter(1) {
                    let result = self.visit_subexpression(tree, node);
                    tree.leave(1);
                    result
                } else {
                    None
                }
            }
            _ => generic_visit(self, tree, node),
        };
        tree.leave(1);
        if tree.failed() {
            return None;
        }
        result
    }

    /// `visit_Ps1SubExpression`.
    fn visit_subexpression(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let model = self.model.clone()?;
        if !read(tree, Some(node)).is_unknown() {
            return None;
        }
        let (reads, written) = names_read_and_written(tree, node);
        if !self.may_evaluate(tree, node, &written) {
            return None;
        }
        let retained =
            names_a_reader_may_observe(tree, Some(&model), &self.unseen, self.read_at_the_end, &[node], &written)?;
        let mut hoist = None;
        if !retained.is_empty() {
            hoist = Some(self.hoist_position(tree, node)?);
        }
        let (value, env) = self.evaluate(tree, node, &reads)?;
        let mut spelled_values = vec![value.clone()];
        for name in &retained {
            if let Some(held) = env.get(name) {
                spelled_values.push(held.clone());
            }
        }
        if spells_a_shared_container(tree, &spelled_values).unwrap_or(true) {
            return None;
        }
        let literal = spelled(tree, &value).ok()??;
        let stores = retained_stores(tree, &retained, &env).ok()??;
        if !stores.is_empty() {
            let (container, statement) = hoist?;
            let mut replacement = stores;
            replacement.push(statement);
            if !substitute_statement(tree, container, statement, &replacement, &[]) {
                return None;
            }
        }
        let statement = tree.add(Ps1::ExpressionStatement { expression: Some(literal) });
        if !substitute_list(tree, node, "body", vec![statement]) {
            return None;
        }
        self.mark_changed(tree);
        None
    }

    /// `_may_evaluate`.
    fn may_evaluate(&self, tree: &Ps1Tree, node: NodeId, written: &HashSet<String>) -> bool {
        if !carried_redirections(tree, &[node]).is_empty() {
            return false;
        }
        for descendant in tree.walk(node) {
            if matches!(
                tree.kind(descendant),
                Ps1::ReturnStatement { .. } | Ps1::BreakStatement { .. } | Ps1::ContinueStatement { .. }
            ) {
                return false;
            }
        }
        self.reads_follow_certain_writes(tree, node, written)
    }

    /// `_reads_follow_certain_writes`.
    fn reads_follow_certain_writes(&self, tree: &Ps1Tree, node: NodeId, written: &HashSet<String>) -> bool {
        let mut certain: HashSet<String> = HashSet::new();
        let Ps1::SubExpression { body } = tree.kind(node) else {
            return true;
        };
        for &statement in body {
            if let Some((name, value)) = plain_statement_store_target(tree, statement) {
                if !self.reads_certified(tree, value, written, &certain) {
                    return false;
                }
                certain.insert(name);
                continue;
            }
            if matches!(tree.kind(statement), Ps1::ForLoop { .. }) {
                if !self.for_reads_follow(tree, statement, written, &mut certain) {
                    return false;
                }
                continue;
            }
            if !self.reads_certified(tree, Some(statement), written, &certain) {
                return false;
            }
        }
        true
    }

    /// `_for_reads_follow`.
    fn for_reads_follow(&self, tree: &Ps1Tree, loop_: NodeId, written: &HashSet<String>, certain: &mut HashSet<String>) -> bool {
        let Ps1::ForLoop { initializer, condition, iterator, body, .. } = tree.kind(loop_) else {
            return true;
        };
        let mut parts: Vec<NodeId> = Vec::new();
        if let Some(initializer) = *initializer {
            if let Some((name, value)) = plain_store_target(tree, Some(initializer)) {
                if !self.reads_certified(tree, value, written, certain) {
                    return false;
                }
                certain.insert(name);
            } else {
                parts.push(initializer);
            }
        }
        parts.extend([*condition, *iterator, *body].into_iter().flatten());
        parts.into_iter().all(|part| self.reads_certified(tree, Some(part), written, certain))
    }

    /// `_reads_certified`.
    fn reads_certified(&self, tree: &Ps1Tree, root: Option<NodeId>, written: &HashSet<String>, certain: &HashSet<String>) -> bool {
        let Some(root) = root else {
            return true;
        };
        for descendant in tree.walk(root) {
            let Ps1::Variable { name, scope, .. } = tree.kind(descendant) else {
                continue;
            };
            if !unscoped(*scope) {
                continue;
            }
            if !occurrence_role(tree, descendant).observes() {
                continue;
            }
            let name = variable_key(name);
            if !written.contains(&name) || certain.contains(&name) {
                continue;
            }
            if Self::bound_by_a_foreach_body(tree, descendant, &name) {
                continue;
            }
            return false;
        }
        true
    }

    /// `_bound_by_a_foreach_body`.
    fn bound_by_a_foreach_body(tree: &Ps1Tree, var: NodeId, name: &str) -> bool {
        let mut cursor = var;
        let mut inside_a_body = false;
        while let Some(parent) = tree.parent(cursor) {
            if let Ps1::ForEachLoop { variable, .. } = tree.kind(parent) {
                if inside_a_body {
                    if let Some(Ps1::Variable { name: bound, .. }) = variable.map(|v| tree.kind(v)) {
                        if crate::scripts::base::pystr::lower(bound) == name {
                            return true;
                        }
                    }
                }
                inside_a_body = false;
            } else if matches!(tree.kind(parent), Ps1::Block { .. }) {
                if let Some(grand) = tree.parent(parent) {
                    if let Ps1::ForEachLoop { body, .. } = tree.kind(grand) {
                        if *body == Some(parent) {
                            inside_a_body = true;
                        }
                    }
                }
            }
            cursor = parent;
        }
        false
    }

    /// `_hoist_position`.
    fn hoist_position(&self, tree: &Ps1Tree, node: NodeId) -> Option<(NodeId, NodeId)> {
        let parent = tree.parent(node)?;
        let statement = match tree.kind(parent) {
            Ps1::ExpressionStatement { expression } if *expression == Some(node) => parent,
            Ps1::AssignmentExpression { target, operator, value } => {
                if *value != Some(node) || operator != "=" {
                    return None;
                }
                let Some(Ps1::Variable { scope, .. }) = target.map(|t| tree.kind(t)) else {
                    return None;
                };
                if !unscoped(*scope) {
                    return None;
                }
                let grand = tree.parent(parent)?;
                match tree.kind(grand) {
                    Ps1::ExpressionStatement { expression } if *expression == Some(parent) => grand,
                    _ => return None,
                }
            }
            _ => return None,
        };
        let container = tree.parent(statement)?;
        let body = get_body(tree, container)?;
        if !body.contains(&statement) {
            return None;
        }
        Some((container, statement))
    }

    /// `_evaluate`.
    fn evaluate(&mut self, tree: &mut Ps1Tree, node: NodeId, reads: &HashSet<String>) -> Option<(Val, IndexMap<String, Val>)> {
        if !tree.enter(1) {
            return None;
        }
        let result = (|| {
            let bound_elsewhere: HashSet<String> =
                reads.iter().filter(|name| self.written_outside(tree, node, name)).cloned().collect();
            let refused = &self.unset_reads_refused;
            let names: HashSet<String> = refused.names.union(&bound_elsewhere).cloned().collect();
            let mut interpreter = Interpreter::new(
                self.max_iterations,
                self.max_string_len,
                self.commands.clone(),
                self.strict_v2,
                NameSet { every_name: refused.every_name, names },
                false,
            );
            let Ps1::SubExpression { body } = tree.kind(node) else {
                return None;
            };
            let body = body.clone();
            match interpreter.exec_statements(tree, &body) {
                Ok(value) => Some((value, interpreter.env().clone())),
                Err(_) => None,
            }
        })();
        tree.leave(1);
        result
    }

    /// `_written_outside`.
    fn written_outside(&self, tree: &Ps1Tree, node: NodeId, name: &str) -> bool {
        let region: HashSet<NodeId> = [node].into_iter().collect();
        self.write_sites.get(name).is_some_and(|sites| sites.iter().any(|&site| !is_inside(tree, site, &region)))
    }
}

impl Transformer<Ps1> for SubExpressionEvaluator {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let result = if self.entry || !matches!(tree.kind(node), Ps1::Script { .. }) {
            self.dispatch(tree, node)
        } else {
            self.entry = true;
            let result = self.enter_root(tree, node);
            self.reset();
            result
        };
        tree.leave(1);
        result
    }
}

// ------------------------------------------------------------------------------------------------
// Ps1PrefixEvaluator
// ------------------------------------------------------------------------------------------------

/// `Ps1PrefixEvaluator`.
pub struct PrefixEvaluator {
    state: TransformerState,
    pub max_iterations: usize,
    pub max_string_len: usize,
}

impl Default for PrefixEvaluator {
    fn default() -> Self {
        PrefixEvaluator::new(MAX_INTERPRETER_ITERATIONS, MAX_INTERPRETER_STRING_LEN)
    }
}

impl PrefixEvaluator {
    pub fn new(max_iterations: usize, max_string_len: usize) -> PrefixEvaluator {
        PrefixEvaluator { state: TransformerState::default(), max_iterations, max_string_len }
    }

    /// `_fold_prefix`.
    fn fold_prefix(&mut self, tree: &mut Ps1Tree, script: NodeId) {
        let Ps1::Script { body, .. } = tree.kind(script) else {
            return;
        };
        let body = body.clone();
        if body.is_empty() {
            return;
        }
        let cache = model_cache(&mut self.state, tree, script);
        let world = cache.with(|c| c.world_reach(tree));
        if tree.failed() || is_a_library(tree, script, &world) {
            return;
        }
        let commands = cache.with(|c| c.commands(tree));
        if tree.failed() {
            return;
        }
        let functions = no_functions(commands, script);
        let strict_v2 = strict_v2_may_be_in_force(tree, &mut self.state, script);
        let refused = unset_reads_refused(tree, &mut self.state, script, &HashSet::new());
        if tree.failed() {
            return;
        }
        let mut interpreter =
            Interpreter::new(self.max_iterations, self.max_string_len, functions, strict_v2, refused, true);
        let mut folded: Vec<NodeId> = Vec::new();
        for statement in body {
            if !self.may_fold(tree, statement) {
                break;
            }
            let mut stream = Vec::new();
            if interpreter.emit_stmt(tree, statement, &mut stream).is_err() {
                // `except Exception`: a `RecursionError` is caught with everything else.
                if tree.failed() {
                    tree.take_failure();
                }
                interpreter.roll_back();
                break;
            }
            if !stream.is_empty() {
                interpreter.roll_back();
                break;
            }
            folded.push(statement);
            interpreter.clear_journal();
        }
        if folded.is_empty() {
            return;
        }
        let env = interpreter.env().clone();
        let values: Vec<Val> = env.values().cloned().collect();
        match spells_a_shared_container(tree, &values) {
            Ok(false) => {}
            _ => return,
        }
        let mut written: HashSet<String> = HashSet::new();
        for &statement in &folded {
            written.extend(names_read_and_written(tree, statement).1);
        }
        let unseen = if runs_code_the_tree_cannot_see(tree, &mut self.state, script) {
            every_name_unseen()
        } else {
            (*cache.with(|c| c.names_may_be_read_unseen(tree))).clone()
        };
        let (model, read_at_the_end) = cache.with(|c| (c.model(tree), c.caller_reads_the_script_scope(tree)));
        if tree.failed() {
            return;
        }
        let Some(retained) = names_a_reader_may_observe(tree, Some(&model), &unseen, read_at_the_end, &folded, &written)
        else {
            return;
        };
        let stores = match retained_stores(tree, &retained, &env) {
            Ok(Some(stores)) => stores,
            _ => return,
        };
        if already_spells(tree, &folded, &stores) {
            return;
        }
        let (handlers, error_state) = cache.with(|c| (c.handlers(tree), c.error_state(tree)));
        if tree.failed() {
            return;
        }
        let mut plan = RemovalPlan::new(script, "body", false, handlers, false, error_state);
        let replacements: Vec<(NodeId, Vec<NodeId>)> = folded
            .iter()
            .enumerate()
            .map(|(index, &statement)| (statement, if index == 0 { stores.clone() } else { Vec::new() }))
            .collect();
        if !plan.propose_together(replacements) {
            return;
        }
        if plan.commit(tree) {
            self.mark_changed(tree);
        }
    }

    /// `_may_fold`.
    fn may_fold(&self, tree: &Ps1Tree, statement: NodeId) -> bool {
        if !carried_redirections(tree, &[statement]).is_empty() {
            return false;
        }
        !tree
            .walk(statement)
            .into_iter()
            .any(|d| matches!(tree.kind(d), Ps1::ClassDefinition { .. } | Ps1::EnumDefinition { .. }))
    }
}

impl Transformer<Ps1> for PrefixEvaluator {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if matches!(tree.kind(node), Ps1::Script { .. }) {
            if !tree.enter(2) {
                return None;
            }
            self.fold_prefix(tree, node);
            tree.leave(2);
        }
        None
    }
}

// ------------------------------------------------------------------------------------------------
// Ps1ForEachPipeline
// ------------------------------------------------------------------------------------------------

/// `Ps1ForEachPipeline`.
#[derive(Default)]
pub struct ForEachPipeline {
    state: TransformerState,
}

/// `Ps1ForEachPipeline._BUILTIN_VARS`.
const BUILTIN_VARS: [&str; 5] = ["_", "psitem", "true", "false", "null"];

impl ForEachPipeline {
    pub fn new() -> ForEachPipeline {
        ForEachPipeline::default()
    }

    /// `visit_Ps1Pipeline`.
    fn visit_pipeline(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let Ps1::Pipeline { elements } = tree.kind(node) else {
            return None;
        };
        if elements.len() != 2 {
            return None;
        }
        let (source, command) = (elements[0], elements[1]);
        let Ps1::PipelineElement { expression: source_expression, .. } = tree.kind(source) else {
            return None;
        };
        let Ps1::PipelineElement { expression: command_expression, .. } = tree.kind(command) else {
            return None;
        };
        let (source_expression, command_expression) = (*source_expression, *command_expression);
        let items = Self::get_constant_array(tree, source_expression)?;
        let command_expression = command_expression?;
        let cache = model_cache(&mut self.state, tree, node);
        let shadowed = cache.with(|c| c.closed_world(tree).shadowed_names().clone());
        if tree.failed() {
            return None;
        }
        let script_block = extract_foreach_scriptblock(tree, command_expression, &shadowed)?;
        if Self::has_free_variables(tree, script_block) {
            return None;
        }
        let root = tree.tree_root(node);
        let commands = cache.with(|c| c.commands(tree));
        if tree.failed() {
            return None;
        }
        let mut interpreter = Interpreter::new(
            MAX_INTERPRETER_ITERATIONS,
            MAX_INTERPRETER_STRING_LEN,
            no_functions(commands, root),
            true,
            nothing_unseen(),
            false,
        );
        let mut results = Vec::new();
        for item in items {
            let mut bindings = IndexMap::new();
            bindings.insert("_".to_string(), Val::F(thawed(&item)));
            match interpreter.emit(tree, script_block, bindings) {
                Ok(stream) => results.extend(stream),
                Err(_) => return None,
            }
        }
        let replacement = Self::results_to_node(tree, node, results)?;
        substituted::<crate::scripts::ps1::analysis::cfg::ControlFlowModel>(tree, node, Some(replacement), &[], None, None)
    }

    /// `_has_free_variables`.
    fn has_free_variables(tree: &Ps1Tree, script_block: NodeId) -> bool {
        tree.walk(script_block).into_iter().any(|node| match tree.kind(node) {
            Ps1::Variable { name, scope, .. } => {
                !unscoped(*scope) || !BUILTIN_VARS.contains(&crate::scripts::base::pystr::lower(name).as_str())
            }
            _ => false,
        })
    }

    /// `_get_constant_array`.
    fn get_constant_array(tree: &Ps1Tree, expr: Option<NodeId>) -> Option<Vec<Fact>> {
        let mut casts = Vec::new();
        let mut expr = expr;
        while let Some(Ps1::CastExpression { type_name, operand }) = expr.map(|e| tree.kind(e)) {
            let target = resolve_type(type_name.as_str())?;
            if array_element(&target).is_none() {
                break;
            }
            casts.push(target);
            expr = *operand;
        }
        let mut fact = read(tree, expr);
        for target in casts.iter().rev() {
            let outcome = convert(&fact, target);
            if outcome.may_throw() {
                return None;
            }
            fact = outcome.value;
        }
        if !is_value(&fact) {
            return None;
        }
        Some(match elements_of(&fact) {
            None => vec![fact],
            Some(elements) => elements,
        })
    }

    /// `_results_to_node`.
    fn results_to_node(tree: &mut Ps1Tree, pipeline: NodeId, results: Vec<Val>) -> Option<NodeId> {
        if results.is_empty() {
            return None;
        }
        let value = written_in_place_of(tree, pipeline, results);
        spelled(tree, &value).ok()?
    }
}

impl Transformer<Ps1> for ForEachPipeline {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        let result = match tree.kind(node) {
            Ps1::Pipeline { .. } => {
                if tree.enter(1) {
                    let result = self.visit_pipeline(tree, node);
                    tree.leave(1);
                    result
                } else {
                    None
                }
            }
            _ => generic_visit(self, tree, node),
        };
        tree.leave(1);
        if tree.failed() {
            return None;
        }
        result
    }
}

// ------------------------------------------------------------------------------------------------
// evaluate_truthy and the transformer classes
// ------------------------------------------------------------------------------------------------

/// `evaluate_truthy`: the truth a condition has where each name of *bindings* holds its value, or
/// `None`. A `RecursionError` of the reference stays noted on the tree.
pub fn evaluate_truthy(tree: &mut Ps1Tree, condition: NodeId, bindings: &IndexMap<String, Fact>) -> Option<bool> {
    if !tree.enter(1) {
        return None;
    }
    let result = (|| {
        let written = names_read_and_written(tree, condition).1;
        if written.iter().any(|name| name != MATCHES_NAME) {
            return None;
        }
        let mut interpreter =
            Interpreter::new(100, MAX_INTERPRETER_STRING_LEN, FunctionTable::none(), true, nothing_unseen(), false);
        interpreter.set_env(bindings.iter().map(|(name, value)| (name.clone(), Val::F(thawed(value)))).collect());
        let value = interpreter.eval(tree, Some(condition)).ok()?;
        interpreter.truthy(tree, &value).ok()
    })();
    tree.leave(1);
    result
}

/// The transformer class `Ps1ForEachPipeline`.
pub fn spec_foreach_pipeline() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1ForEachPipeline", || Box::new(ForEachPipeline::new()))
}

/// The transformer class `Ps1FunctionEvaluator`.
pub fn spec_function_evaluator() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1FunctionEvaluator", || Box::new(FunctionEvaluator::default()))
}

/// The transformer class `Ps1SubExpressionEvaluator`.
pub fn spec_subexpression_evaluator() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1SubExpressionEvaluator", || Box::new(SubExpressionEvaluator::default()))
}

/// The transformer class `Ps1PrefixEvaluator`.
pub fn spec_prefix_evaluator() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1PrefixEvaluator", || Box::new(PrefixEvaluator::default()))
}
