//! A port of `refinery.lib.scripts.js.deobfuscation.debugtrap`: remove the debugger trap a common
//! JavaScript obfuscator adds to a program.
//!
//! The trap is a function that calls itself until the stack overflows and stops an attached
//! debugger on the way, and a timer that starts it over and over. Newer versions read the timer off
//! the global object, which they take from the first host that has it. The guard that starts the
//! trap as well is the concern of [`antidbg`](crate::scripts::js::deobfuscation::antidbg).
//!
//! Port note: the model is borrowed only for the length of one question, never across an ask of
//! the cache (which may bring it up to date); `reading_the_whole_program(block)` is its note
//! followed by the block.

use std::collections::{BTreeSet, HashSet};

use indexmap::IndexSet;

use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Shared, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::completion::reaches_script_completion;
use crate::scripts::js::analysis::intrinsics::is_the_this_of_the_global_object;
use crate::scripts::js::analysis::model::{enclosing_function, is_the_this_of_a_script, strict_at, BindingId, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::argwrap::options_of;
use crate::scripts::js::deobfuscation::chosennames::{is_written_only_by_itself, spelled_outside, used_where_no_node_shows};
use crate::scripts::js::deobfuscation::helpers::{cached, names_this_realms_global_object, never_leaves_for_a_handler, never_throws, remove_statement, string_value};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::keys::key_text;
use crate::scripts::js::model::{strip_parens, Js, JsTree};
use crate::scripts::js::options::preserves_script_return;

/// `_TRAP_TEXTS`.
const TRAP_TEXTS: [&str; 3] = ["debugger", "debugger;", "while (true) {}"];

/// `_KEYS_OF_A_TRAP`.
const KEYS_OF_A_TRAP: [&str; 3] = ["apply", "call", "length"];

/// `_TIMERS`.
const TIMERS: [&str; 2] = ["setInterval", "setTimeout"];

/// `_FORMS_OF_A_TRAP`.
fn is_form_of_a_trap(kind: &Js) -> bool {
    matches!(
        kind,
        Js::BinaryExpression { .. }
            | Js::BlockStatement { .. }
            | Js::BooleanLiteral { .. }
            | Js::CallExpression { .. }
            | Js::CatchClause { .. }
            | Js::ConditionalExpression { .. }
            | Js::DebuggerStatement { .. }
            | Js::EmptyStatement { .. }
            | Js::ExpressionStatement { .. }
            | Js::FunctionDeclaration { .. }
            | Js::FunctionExpression { .. }
            | Js::Identifier { .. }
            | Js::IfStatement { .. }
            | Js::LogicalExpression { .. }
            | Js::MemberExpression { .. }
            | Js::NumericLiteral { .. }
            | Js::ParenthesizedExpression { .. }
            | Js::ReturnStatement { .. }
            | Js::StringLiteral { .. }
            | Js::TryStatement { .. }
            | Js::UnaryExpression { .. }
            | Js::UpdateExpression { .. }
            | Js::VariableDeclaration { .. }
            | Js::VariableDeclarator { .. }
            | Js::WhileStatement { .. }
    )
}

/// The statements of the block a function holds.
fn function_statements(tree: &JsTree, function: NodeId) -> Option<Vec<NodeId>> {
    let body = tree.kind(function).function_body()?;
    match tree.kind(body) {
        Js::BlockStatement { body, .. } => Some(body.clone()),
        _ => None,
    }
}

/// `_has_the_code_of_a_trap`: whether `function` is written the way a trap is.
pub fn has_the_code_of_a_trap(tree: &JsTree, function: NodeId) -> bool {
    let Js::FunctionDeclaration { params, is_async, generator, body, .. } = tree.kind(function) else { return false };
    if params.len() != 1 || *is_async || *generator || body.is_none() {
        return false;
    }
    let statements = function_statements(tree, function).unwrap_or_default();
    let spins: Vec<NodeId> = statements.iter().copied().filter(|&s| matches!(tree.kind(s), Js::FunctionDeclaration { .. })).collect();
    let others: Vec<NodeId> = statements.iter().copied().filter(|&s| !matches!(tree.kind(s), Js::FunctionDeclaration { .. })).collect();
    if spins.len() != 1 || others.len() != 1 || !calls_itself_at_its_end(tree, spins[0]) {
        return false;
    }
    let Js::TryStatement { handler, finalizer, .. } = tree.kind(others[0]) else { return false };
    if finalizer.is_some() {
        return false;
    }
    let Some(handler) = handler else { return false };
    let Js::CatchClause { body: Some(handler_body), .. } = tree.kind(*handler) else { return false };
    if !matches!(tree.kind(*handler_body), Js::BlockStatement { body, .. } if body.is_empty()) {
        return false;
    }
    tree.walk(function).into_iter().all(|node| is_form_of_a_trap(tree.kind(node)) && has_no_effect_of_its_own(tree, node))
        && tree.walk(spins[0]).into_iter().any(|node| holds_up_a_debugger(tree, node))
}

/// `_calls_itself_at_its_end`.
fn calls_itself_at_its_end(tree: &JsTree, function: NodeId) -> bool {
    let Js::FunctionDeclaration { id: Some(id), params, body: Some(_), .. } = tree.kind(function) else { return false };
    let statements = function_statements(tree, function).unwrap_or_default();
    if statements.is_empty() || params.len() != 1 {
        return false;
    }
    let last = *statements.last().unwrap();
    let call = match tree.kind(last) {
        Js::ExpressionStatement { expression, .. } => strip_parens(tree, *expression),
        _ => None,
    };
    let Some(call) = call else { return false };
    let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return false };
    if arguments.len() != 1 {
        return false;
    }
    let callee = strip_parens(tree, *callee);
    let raised = strip_parens(tree, Some(arguments[0]));
    let counter = params[0];
    let Js::Identifier { name: function_name, .. } = tree.kind(*id) else { return false };
    let Some(Js::Identifier { name: callee_name, .. }) = callee.map(|c| tree.kind(c)) else { return false };
    if callee_name != function_name {
        return false;
    }
    let Some(Js::UpdateExpression { operator, argument, .. }) = raised.map(|r| tree.kind(r)) else { return false };
    if operator != "++" {
        return false;
    }
    let Some(Js::Identifier { name: counted, .. }) = strip_parens(tree, *argument).map(|c| tree.kind(c)) else { return false };
    let Js::Identifier { name: counter_name, .. } = tree.kind(counter) else { return false };
    counted == counter_name
}

/// `_has_no_effect_of_its_own`.
fn has_no_effect_of_its_own(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::FunctionDeclaration { is_async, generator, .. } | Js::FunctionExpression { is_async, generator, .. } => !*is_async && !*generator,
        Js::MemberExpression { .. } => {
            let key = key_text(tree, node);
            if key.as_deref() != Some("constructor") {
                return key.is_some_and(|k| KEYS_OF_A_TRAP.contains(&k.as_str()));
            }
            let Some(made) = tree.parent(node) else { return false };
            match tree.kind(made) {
                Js::CallExpression { callee, arguments, .. } if *callee == Some(node) && arguments.len() == 1 => {
                    string_value(tree, Some(arguments[0])).is_some_and(|text| TRAP_TEXTS.contains(&text.as_str()))
                }
                _ => false,
            }
        }
        _ => true,
    }
}

/// `_holds_up_a_debugger`.
fn holds_up_a_debugger(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::StringLiteral { value, .. } => value.as_deref().is_some_and(|v| TRAP_TEXTS.contains(&v)),
        Js::WhileStatement { test, body } => {
            let test = strip_parens(tree, *test);
            test.is_some_and(|t| matches!(tree.kind(t), Js::BooleanLiteral { value: true }))
                && body.is_some_and(|b| matches!(tree.kind(b), Js::BlockStatement { body, .. } if body.is_empty()))
        }
        Js::DebuggerStatement { .. } => true,
        _ => false,
    }
}

/// `_uses_only_its_own_names`.
fn uses_only_its_own_names(tree: &JsTree, model: &SemanticModel, function: NodeId) -> bool {
    let Some(scope) = model.function_scope(tree, function) else { return false };
    for node in tree.walk(function) {
        let Js::Identifier { name, .. } = tree.kind(node) else { continue };
        if !model.is_reference(tree, node) {
            continue;
        }
        match model.resolve(tree, node) {
            None => {
                if name != "undefined" {
                    return false;
                }
            }
            Some(binding) => {
                if !model.arena.contains(scope, model.arena[binding].scope, false) {
                    return false;
                }
            }
        }
    }
    true
}

/// The cache and the model a removal reads.
struct Models<'a> {
    cache: &'a Shared<ModelCache>,
    model: SharedModel,
}

/// `_statement_starting`: the outermost statement around `use_`, a use of `trap`, that `may_go`
/// and does nothing but start it, or `None`.
fn statement_starting(tree: &mut JsTree, models: &Models<'_>, use_: NodeId, trap: BindingId, may_go: &dyn Fn(&JsTree, NodeId) -> bool) -> Option<NodeId> {
    let mut found: Option<NodeId> = None;
    let mut node = use_;
    while let Some(parent) = tree.parent(node) {
        node = parent;
        if matches!(tree.kind(node), Js::ExpressionStatement { .. }) {
            if !may_go(tree, node) || !only_starts(tree, models, node, trap, found) {
                break;
            }
            found = Some(node);
        }
    }
    found
}

/// `_only_starts`.
fn only_starts(tree: &mut JsTree, models: &Models<'_>, statement: NodeId, trap: BindingId, known: Option<NodeId>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let answer = only_starts_inner(tree, models, statement, trap, known);
    tree.leave(1);
    answer
}

fn only_starts_inner(tree: &mut JsTree, models: &Models<'_>, statement: NodeId, trap: BindingId, known: Option<NodeId>) -> bool {
    if Some(statement) == known {
        return true;
    }
    let Js::ExpressionStatement { expression, .. } = tree.kind(statement) else { return false };
    let Some(call) = strip_parens(tree, *expression) else { return false };
    let Js::CallExpression { callee, arguments, optional, .. } = tree.kind(call).clone() else { return false };
    if optional {
        return false;
    }
    let callee = strip_parens(tree, callee);
    if let Some(c) = callee {
        match tree.kind(c) {
            Js::Identifier { .. } if models.model.borrow().resolve(tree, c) == Some(trap) => return arguments.is_empty(),
            Js::FunctionExpression { .. } => return arguments.is_empty() && the_code_only_starts(tree, models, c, trap, known),
            _ => {}
        }
    }
    if !is_a_timer(tree, models, callee) || !(1..=2).contains(&arguments.len()) {
        return false;
    }
    if arguments.len() == 2 && !strip_parens(tree, Some(arguments[1])).is_some_and(|d| matches!(tree.kind(d), Js::NumericLiteral { .. })) {
        return false;
    }
    let Some(handler) = strip_parens(tree, Some(arguments[0])) else { return false };
    match tree.kind(handler) {
        Js::Identifier { .. } => models.model.borrow().resolve(tree, handler) == Some(trap),
        Js::FunctionExpression { .. } => the_code_only_starts(tree, models, handler, trap, known),
        _ => false,
    }
}

/// `_the_code_only_starts`.
fn the_code_only_starts(tree: &mut JsTree, models: &Models<'_>, function: NodeId, trap: BindingId, known: Option<NodeId>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let answer = (|| {
        let Js::FunctionExpression { params, body: Some(_), .. } = tree.kind(function) else { return false };
        if !params.is_empty() {
            return false;
        }
        for statement in function_statements(tree, function).unwrap_or_default() {
            if !(only_starts(tree, models, statement, trap, known) || nothing_outside_sees(tree, models, statement, function)) {
                return false;
            }
        }
        true
    })();
    tree.leave(1);
    answer
}

/// `_nothing_outside_sees`.
fn nothing_outside_sees(tree: &mut JsTree, models: &Models<'_>, statement: NodeId, function: NodeId) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let answer = nothing_outside_sees_inner(tree, models, statement, function);
    tree.leave(1);
    answer
}

fn nothing_outside_sees_inner(tree: &mut JsTree, models: &Models<'_>, statement: NodeId, function: NodeId) -> bool {
    match tree.kind(statement).clone() {
        Js::FunctionDeclaration { .. } => return true,
        Js::VariableDeclaration { declarations, .. } => {
            for declarator in declarations {
                let Js::VariableDeclarator { id, init } = tree.kind(declarator).clone() else { return false };
                if !id.is_some_and(|i| matches!(tree.kind(i), Js::Identifier { .. })) {
                    return false;
                }
                if init.is_some() && !costs_nothing_to_compute(tree, models, init) {
                    return false;
                }
            }
            return true;
        }
        Js::TryStatement { block, finalizer, .. } => {
            if finalizer.is_some() {
                return false;
            }
            let Some(block) = block else { return false };
            let Some(dominance) = cached(tree, models.cache, |c, tree| c.dominance(tree)) else { return false };
            if !never_leaves_for_a_handler(tree, &dominance, &models.model.borrow(), Some(block)) {
                return false;
            }
            let parts = match tree.kind(block) {
                Js::BlockStatement { body, .. } => body.clone(),
                _ => Vec::new(),
            };
            return parts.into_iter().all(|part| nothing_outside_sees(tree, models, part, function));
        }
        _ => {}
    }
    let store = match tree.kind(statement) {
        Js::ExpressionStatement { expression, .. } => strip_parens(tree, *expression),
        _ => None,
    };
    let Some(store) = store else { return false };
    let Js::AssignmentExpression { left, right, .. } = tree.kind(store).clone() else { return false };
    let Some(name) = strip_parens(tree, left).filter(|&n| matches!(tree.kind(n), Js::Identifier { .. })) else { return false };
    let (binding, scope) = {
        let model = models.model.borrow();
        (model.resolve(tree, name), model.function_scope(tree, function))
    };
    let (Some(binding), Some(scope)) = (binding, scope) else { return false };
    if !models.model.borrow().arena.contains(scope, models.model.borrow().arena[binding].scope, false) {
        return false;
    }
    let Some(dominance) = cached(tree, models.cache, |c, tree| c.dominance(tree)) else { return false };
    if !never_throws(tree, &dominance, &models.model.borrow(), statement) {
        return false;
    }
    costs_nothing_to_compute(tree, models, right)
}

/// `_costs_nothing_to_compute`.
fn costs_nothing_to_compute(tree: &mut JsTree, models: &Models<'_>, value: Option<NodeId>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let answer = match value {
        None => false,
        Some(value) => {
            only_reads_the_global_object(tree, models, Some(value), &BTreeSet::new()) || {
                match cached(tree, models.cache, |c, tree| c.effects(tree)) {
                    Some(effects) => {
                        let cache = models.cache;
                        let mut established = |tree: &mut JsTree, node: NodeId| crate::scripts::js::deobfuscation::deadcode::read_established(tree, cache, node);
                        effects.is_side_effect_free(tree, value, None, None, None, false, true, Some(&mut established), true)
                    }
                    None => false,
                }
            }
        }
    };
    tree.leave(1);
    answer
}

/// `_is_a_timer`.
fn is_a_timer(tree: &mut JsTree, models: &Models<'_>, callee: Option<NodeId>) -> bool {
    let Some(callee) = callee else { return false };
    let name = match tree.kind(callee).clone() {
        Js::MemberExpression { object, .. } => {
            if !only_reads_the_global_object(tree, models, object, &BTreeSet::new()) {
                return false;
            }
            key_text(tree, callee)
        }
        Js::Identifier { name, .. } => {
            if !models.model.borrow().bare_name_reaches_the_host(tree, &name, callee) {
                return false;
            }
            Some(name)
        }
        _ => return false,
    };
    let Some(name) = name.filter(|n| TIMERS.contains(&n.as_str())) else { return false };
    {
        let model = models.model.borrow();
        if model.arena[model.root_scope].bindings.get(&name).is_some() {
            return false;
        }
    }
    let Some(writes) = cached(tree, models.cache, |c, tree| c.intrinsic_writes(tree)) else { return false };
    !writes.name_placed(&name) && !writes.name_written(&name)
}

/// `_only_reads_the_global_object`: whether `node` answers the global object and does nothing
/// else.
fn only_reads_the_global_object(tree: &mut JsTree, models: &Models<'_>, node: Option<NodeId>, tested: &BTreeSet<String>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let answer = only_reads_the_global_object_inner(tree, models, node, tested);
    tree.leave(1);
    answer
}

fn only_reads_the_global_object_inner(tree: &mut JsTree, models: &Models<'_>, node: Option<NodeId>, tested: &BTreeSet<String>) -> bool {
    let Some(node) = strip_parens(tree, node) else { return false };
    match tree.kind(node).clone() {
        Js::ConditionalExpression { test, consequent, alternate } => {
            let Some(test) = test else { return false };
            let Some(effects) = cached(tree, models.cache, |c, tree| c.effects(tree)) else { return false };
            if !effects.is_side_effect_free(tree, test, None, None, None, false, false, None, false) {
                return false;
            }
            let mut tested = tested.clone();
            tested.extend(names_tested_for(tree, test));
            return [consequent, alternate].into_iter().all(|value| only_reads_the_global_object(tree, models, value, &tested));
        }
        Js::ThisExpression { .. } => {
            let model = models.model.borrow();
            if is_the_this_of_a_script(tree, node) {
                return !model.file_kind().scopes_declarations_to_the_file();
            }
            return !strict_at(tree, node) && is_the_this_of_the_global_object(tree, &model, node);
        }
        Js::Identifier { name, .. } => {
            let binding = {
                let model = models.model.borrow();
                if names_this_realms_global_object(tree, &model, Some(node)) {
                    return tested.contains(&name) || !model.read_may_throw(tree, node);
                }
                let binding = model.resolve(tree, node);
                let (values, complete) = model.binding_values(tree, binding, false);
                let Some(binding) = binding else { return false };
                if !complete || values.is_empty() || !values.iter().all(|&value| names_this_realms_global_object(tree, &model, Some(value))) {
                    return false;
                }
                binding
            };
            was_given_a_value(tree, models, binding, node)
        }
        _ => false,
    }
}

/// `_was_given_a_value`.
fn was_given_a_value(tree: &mut JsTree, models: &Models<'_>, binding: BindingId, read: NodeId) -> bool {
    let Some(reaching) = cached(tree, models.cache, |c, tree| c.reaching(tree)) else { return false };
    if reaching.holds_its_value_at(tree, binding, read) {
        return true;
    }
    let Some(function) = enclosing_function(tree, read) else { return false };
    let Some(liveness) = cached(tree, models.cache, |c, tree| c.liveness(tree)) else { return false };
    liveness.is_dead_on_entry(tree, binding, function)
}

/// `_names_tested_for`: the names `test` asks the `typeof` of.
fn names_tested_for(tree: &JsTree, test: NodeId) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for node in tree.walk(test) {
        let Js::UnaryExpression { operator, operand, .. } = tree.kind(node) else { continue };
        if operator != "typeof" {
            continue;
        }
        if let Some(Js::Identifier { name, .. }) = strip_parens(tree, *operand).map(|o| tree.kind(o)) {
            names.insert(name.clone());
        }
    }
    names
}

/// `JsRemoveDebuggerTrap`: remove each debugger trap with the statements that only start it.
#[derive(Default)]
pub struct JsRemoveDebuggerTrap {
    state: TransformerState,
    units: UnitState<Js>,
}

impl JsRemoveDebuggerTrap {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_remove`: remove the statements that only start `trap`, and `trap` where nothing else
    /// uses it.
    fn remove(&mut self, tree: &mut JsTree, trap: NodeId, root: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.remove_inner(tree, trap, root);
        tree.leave(1);
    }

    fn remove_inner(&mut self, tree: &mut JsTree, trap: NodeId, root: NodeId) {
        let cache = model_cache(&mut self.state, tree, root);
        let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { return };
        let id = match tree.kind(trap) {
            Js::FunctionDeclaration { id, .. } => *id,
            _ => None,
        };
        let binding = id.and_then(|id| shared.borrow().binding_of(tree, id));
        let Some(binding) = binding else { return };
        if !uses_only_its_own_names(tree, &shared.borrow(), trap) {
            return;
        }
        if used_where_no_node_shows(tree, &shared.borrow(), binding, true) {
            return;
        }
        let Some(writes) = cached(tree, &cache, |c, tree| c.intrinsic_writes(tree)) else { return };
        if !is_written_only_by_itself(tree, &shared.borrow(), &writes, binding, trap, true) {
            return;
        }
        let keeps_the_end_value = preserves_script_return(options_of(&self.state));
        let may_go = move |tree: &JsTree, statement: NodeId| !keeps_the_end_value || !reaches_script_completion(tree, statement, root);
        let mut starts: IndexSet<NodeId> = IndexSet::new();
        let mut used = false;
        let inside: HashSet<NodeId> = [trap].into_iter().collect();
        let uses = spelled_outside(tree, &shared.borrow(), binding, &inside);
        let models = Models { cache: &cache, model: shared.clone() };
        for use_ in uses {
            match statement_starting(tree, &models, use_, binding, &may_go) {
                None => used = true,
                Some(start) => {
                    starts.insert(start);
                }
            }
            if tree.failed() {
                return;
            }
        }
        let mut parts: Vec<NodeId> = starts.into_iter().collect();
        if !used {
            parts.push(trap);
        }
        for part in parts {
            if tree.is_attached(part) {
                remove_statement(tree, part);
                self.mark_changed(tree);
            }
        }
    }

    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) || !matches!(tree.kind(unit), Js::FunctionDeclaration { .. }) {
            return;
        }
        let cache = model_cache(&mut self.state, tree, program);
        let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { return };
        let is_trap = {
            let model = shared.borrow();
            let t: &JsTree = tree;
            model.reading_the_code_below(t, unit, || has_the_code_of_a_trap(t, unit))
        };
        if is_trap {
            shared.borrow().noting_the_whole_program();
            self.remove(tree, unit, program);
        }
    }
}

impl Transformer<Js> for JsRemoveDebuggerTrap {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsRemoveDebuggerTrap {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn looks_at(&self) -> Option<fn(&Js) -> bool> {
        fn function_declaration(kind: &Js) -> bool {
            matches!(kind, Js::FunctionDeclaration { .. })
        }
        Some(function_declaration)
    }

    fn pass_name(&self) -> &'static str {
        "JsRemoveDebuggerTrap"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.look_inner(tree, program, unit);
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsRemoveDebuggerTrap {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn debugtrap_vectors() {
        crate::scripts::js::deobfuscation::unused::tests::replay("debugtrap");
    }
}
