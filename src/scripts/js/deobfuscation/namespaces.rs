//! A port of `refinery.lib.scripts.js.deobfuscation.namespaces`: flatten empty namespace objects
//! into bare variable declarations.
//!
//! Port notes: the read paths whose block needs the tree mutably (`reading_the_references_of`,
//! `reading_the_code_below`, `reading_the_code_of` around a computation that builds models) are
//! written as the note followed by the computation, which is what the read path does.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::pystr;
use crate::scripts::base::unitpass::{unit_visit, Due, Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{BodyEdit, NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::model::{
    enclosing_operator, is_invocation_target, is_member_write_target, statement_list_of, BindingId, BindingKind, ScopeId,
    SemanticModel,
};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    access_key, batched_look_at_each, batched_looking, batched_submit, cached, collect_identifier_names, get_body,
    insert_after_prologue, is_valid_identifier, name_off_the_host, property_absent_from_written_chain,
    references_receiver_this, scope_nested_stops, scope_unit_look, var_declaration, BatchedTransformer,
    BatchedUnitTransformer, PlanBatch, PlanState, ScopeEmissions, PROTO_KEY, SCOPE_REACH,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{strip_parens, Js, JsTree, VarKind};
use crate::scripts::js::values::{function_source, name_where_nothing_names};

/// The member accesses of a namespace by key, in the order first met.
pub type Accesses = IndexMap<String, Vec<NodeId>>;

/// `namespace_accesses`: the member accesses through which `references`, every reference to the
/// object a namespace variable holds, reach that object, by the key each names; `None` where one
/// of them does anything else with the object.
pub fn namespace_accesses(tree: &JsTree, references: &[NodeId], model: &SemanticModel) -> Option<Accesses> {
    let mut accesses: Accesses = IndexMap::new();
    for &node in references {
        if !matches!(tree.kind(node), Js::Identifier { .. }) {
            return None;
        }
        let access = tree.parent(node)?;
        let Js::MemberExpression { object, .. } = tree.kind(access) else { return None };
        if *object != Some(node) {
            return None;
        }
        let key = access_key(tree, access)?;
        if let Some(grandparent) = tree.parent(access) {
            if matches!(tree.kind(grandparent), Js::UnaryExpression { operator, .. } if operator == "delete") {
                return None;
            }
        }
        if key == PROTO_KEY && is_member_write_target(tree, access) {
            return None;
        }
        accesses.entry(key).or_default().push(access);
    }
    if a_method_may_observe_the_namespace(tree, &accesses, model) {
        return None;
    }
    Some(accesses)
}

/// `_a_method_may_observe_the_namespace`: whether some call binds `this` to the namespace object
/// and invokes a value that may observe it.
fn a_method_may_observe_the_namespace(tree: &JsTree, accesses: &Accesses, model: &SemanticModel) -> bool {
    for nodes in accesses.values() {
        if !nodes.iter().any(|&node| is_invocation_target(tree, node)) {
            continue;
        }
        let mut values: Vec<Option<NodeId>> = Vec::new();
        for &node in nodes {
            if !is_member_write_target(tree, node) {
                continue;
            }
            let governor = enclosing_operator(tree, node);
            match governor.map(|g| tree.kind(g)) {
                Some(Js::AssignmentExpression { operator, left, right }) if operator == "=" && strip_parens(tree, *left) == Some(node) => {
                    values.push(*right);
                }
                _ => values.push(None),
            }
        }
        if values.is_empty() {
            return true;
        }
        let all_free = values.iter().all(|rhs| match rhs {
            Some(rhs) if matches!(tree.kind(*rhs), Js::FunctionExpression { .. }) => {
                !model.reading_the_code_below(tree, *rhs, || references_receiver_this(tree, *rhs))
            }
            _ => false,
        });
        if !all_free {
            return true;
        }
    }
    false
}

/// `_named_otherwise`: whether `function` has a name of its own other than `name`.
fn named_otherwise(tree: &JsTree, function: NodeId, name: &str) -> bool {
    match tree.kind(function) {
        Js::FunctionExpression { id: Some(own), .. } => tree.kind(*own).identifier_name() != Some(name),
        _ => false,
    }
}

/// `_PropertyAssignment`.
#[derive(Clone, Copy, Debug)]
pub struct PropertyAssignment {
    pub rhs: NodeId,
    pub statement: NodeId,
    pub write: NodeId,
}

/// `_NamespacePlan`.
#[derive(Clone, Debug)]
pub struct NamespacePlan {
    pub epoch: u64,
    pub scope: NodeId,
    pub name: String,
    pub declarator: NodeId,
    pub declaration: NodeId,
    pub creation: Option<NodeId>,
    pub accesses: Accesses,
    pub names: IndexMap<String, String>,
    pub hoisted: IndexMap<String, PropertyAssignment>,
    pub declarations: HashSet<String>,
    pub remove_declarator: bool,
}

/// `JsNamespaceFlattening`: replace `NS.prop` member accesses with bare identifiers when `NS` is
/// declared as an empty object literal and is only ever used via property access.
#[derive(Default)]
pub struct JsNamespaceFlattening {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<NamespacePlan>,
    emitted: ScopeEmissions,
    root: Option<NodeId>,
    spelled: Option<Rc<HashSet<String>>>,
}

fn identifier_name(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    node.and_then(|n| match tree.kind(n) {
        Js::Identifier { name, .. } => Some(name.clone()),
        _ => None,
    })
}

impl JsNamespaceFlattening {
    pub fn new() -> Self {
        Self::default()
    }

    fn emits(&mut self, scope: NodeId, name: &str) {
        self.emitted.emits(scope, name);
    }

    fn name_emitted_in(&self, scope: NodeId, name: &str) -> bool {
        self.emitted.name_emitted_in(scope, name)
    }

    /// `_process_scope`.
    fn process_scope(&mut self, tree: &mut JsTree, unit: NodeId, scope: NodeId) {
        let Some(body) = get_body(tree, scope) else { return };
        for (name, declarator, statement) in Self::find_candidates(tree, &body) {
            if tree.failed() {
                return;
            }
            if let Some(plan) = self.decide(tree, unit, scope, &body, name, declarator, statement) {
                self.submit(plan);
            }
        }
    }

    /// `_decide`.
    #[allow(clippy::too_many_arguments)]
    fn decide(
        &mut self,
        tree: &mut JsTree,
        unit: NodeId,
        scope: NodeId,
        body: &[NodeId],
        name: String,
        declarator: NodeId,
        statement: NodeId,
    ) -> Option<NamespacePlan> {
        let root = self.root?;
        let cache = model_cache(&mut self.state, tree, root);
        let shared = cached(tree, &cache, |c, tree| c.model(tree))?;
        let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return None };
        let (namespace_id, init) = (*id, *init);
        let namespace_id = namespace_id.filter(|n| matches!(tree.kind(*n), Js::Identifier { .. }))?;
        let binding = {
            let model = shared.borrow();
            let binding = model.binding_of(tree, namespace_id)?;
            if model.declarations_of(binding).len() != 1 {
                return None;
            }
            binding
        };
        let mut creation = None;
        if init.is_none() {
            shared.borrow().reading_the_references_of(tree, binding, || ());
            creation = Some(Self::creation(tree, scope, binding, &cache, &shared)?);
        }
        let accesses = {
            let model = shared.borrow();
            model.reading_the_references_of(tree, binding, || {
                let references = Self::references(tree, &model, binding, declarator, creation);
                namespace_accesses(tree, &references, &model)
            })
        };
        let accesses = accesses.filter(|a| !a.is_empty())?;
        if let Some(creation) = creation {
            let dominance = cached(tree, &cache, |c, tree| c.dominance(tree))?;
            let all: Vec<NodeId> = accesses.values().flatten().copied().collect();
            if !dominance.runs_before_all(tree, creation, all) {
                return None;
            }
        }
        let props: Vec<String> = accesses.keys().cloned().collect();
        let scope_obj = {
            let model = shared.borrow();
            if model.reached_from_outside(tree, binding) || model.rewritable_by_code_it_cannot_read(tree, binding) {
                return None;
            }
            model.scope_of(scope)?
        };
        let names = self.variable_names(tree, &shared, scope, scope_obj, &props);
        let (conflicts, captured) = {
            let model = shared.borrow();
            model.reading_the_code_below(tree, unit, || {
                (
                    Self::find_conflicting_names(tree, &model, scope_obj, &names),
                    self.captured_keys(tree, &model, scope, scope_obj, binding, &accesses, &names),
                )
            })
        };
        let effects = cached(tree, &cache, |c, tree| c.effects(tree))?;
        let inherited: HashSet<String> =
            props.iter().filter(|key| !property_absent_from_written_chain(tree, Some(&effects), "dict", key)).cloned().collect();
        let mut flattenable: IndexSet<String> = IndexSet::new();
        {
            let model = shared.borrow();
            for (key, variable) in &names {
                if conflicts.contains(key) || captured.contains(key) || inherited.contains(key) {
                    continue;
                }
                if is_valid_identifier(variable)
                    && !self.name_emitted_in(scope, variable)
                    && !model.lands_where_the_program_reads(tree, variable, scope_obj)
                {
                    flattenable.insert(key.clone());
                }
            }
        }
        if flattenable.is_empty() {
            return None;
        }
        let func_assigns = Self::detect_function_assignments(tree, body, &name, &flattenable);
        let hoisted_keys: HashSet<String> = if func_assigns.is_empty() {
            HashSet::new()
        } else {
            let dominance = cached(tree, &cache, |c, tree| c.dominance(tree))?;
            Self::hoistable_functions(tree, &func_assigns, &accesses, &shared.borrow(), &dominance, &names)
        };
        let hoisted: IndexMap<String, PropertyAssignment> =
            func_assigns.into_iter().filter(|(k, _)| hoisted_keys.contains(k)).collect();
        let mut declarations: HashSet<String> =
            flattenable.iter().filter(|key| !hoisted.contains_key(*key)).map(|key| names[key].clone()).collect();
        for existing in Self::declared_var_names(tree, body) {
            declarations.remove(&existing);
        }
        for variable in declarations.iter() {
            self.emitted.emits(scope, variable);
        }
        for key in hoisted.keys() {
            let variable = names[key].clone();
            self.emits(scope, &variable);
        }
        let remove_declarator = props.iter().all(|p| flattenable.contains(p));
        Some(NamespacePlan {
            epoch: tree.tree_version(root),
            scope,
            name,
            declarator,
            declaration: statement,
            creation,
            accesses,
            names: flattenable.iter().map(|key| (key.clone(), names[key].clone())).collect(),
            hoisted,
            declarations,
            remove_declarator,
        })
    }

    /// `_find_candidates`: the `var` declarators of `body` that may declare a namespace.
    fn find_candidates(tree: &JsTree, body: &[NodeId]) -> Vec<(String, NodeId, NodeId)> {
        let mut found = Vec::new();
        for &statement in body {
            let Js::VariableDeclaration { declarations, kind } = tree.kind(statement) else { continue };
            if *kind != VarKind::Var {
                continue;
            }
            for &declarator in declarations {
                let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { continue };
                let Some(name) = identifier_name(tree, *id) else { continue };
                if let Some(init) = init {
                    match tree.kind(*init) {
                        Js::ObjectExpression { properties, .. } if properties.is_empty() => {}
                        _ => continue,
                    }
                }
                found.push((name, declarator, statement));
            }
        }
        found
    }

    /// `_creation`: the statement `NS = {};` creating the object of a namespace declared without
    /// a value.
    fn creation(tree: &mut JsTree, scope: NodeId, binding: BindingId, cache: &Shared<ModelCache>, shared: &SharedModel) -> Option<NodeId> {
        let statement = {
            let model = shared.borrow();
            let writes = model.writes_of(binding);
            if model.declarations_of(binding).len() != 1 || model.arena[binding].has_indefinite_write() || writes.len() != 1 {
                return None;
            }
            let target = writes[0];
            let store = tree.parent(target)?;
            let Js::AssignmentExpression { operator, left, right } = tree.kind(store) else { return None };
            if operator != "=" || *left != Some(target) {
                return None;
            }
            let created = (*right)?;
            if !matches!(tree.kind(created), Js::ObjectExpression { properties, .. } if properties.is_empty()) {
                return None;
            }
            let statement = tree.parent(store)?;
            if !matches!(tree.kind(statement), Js::ExpressionStatement { .. }) {
                return None;
            }
            let holder = tree.parent(statement)?;
            statement_list_of(tree, holder)?;
            statement
        };
        let owner = if matches!(tree.kind(scope), Js::Script { .. }) { Some(scope) } else { tree.parent(scope) };
        let flow = cached(tree, cache, |c, tree| c.control_flow(tree))?;
        let located = flow.locate(tree, statement);
        let owner = owner?;
        let (graph, node) = located?;
        let same = flow.graph_of(owner).is_some_and(|g| Rc::ptr_eq(&g, &graph));
        if !same {
            return None;
        }
        let cycles = cached(tree, cache, |c, tree| c.cycles(tree))?;
        if cycles.on_a_cycle(&graph, node) {
            return None;
        }
        Some(statement)
    }

    /// `_references`: every reference to the namespace variable, the model's and those a `with`
    /// body may resolve to it, but its declaration and the target of the creating statement.
    fn references(tree: &JsTree, model: &SemanticModel, binding: BindingId, declarator: NodeId, creation: Option<NodeId>) -> Vec<NodeId> {
        let mut created = None;
        if let Some(creation) = creation {
            if let Js::ExpressionStatement { expression: Some(expression), .. } = tree.kind(creation) {
                if let Js::AssignmentExpression { left, .. } = tree.kind(*expression) {
                    created = *left;
                }
            }
        }
        let declared = match tree.kind(declarator) {
            Js::VariableDeclarator { id, .. } => *id,
            _ => None,
        };
        let mut all = model.references(tree, binding, None);
        all.extend(model.dynamic_references(tree, binding, None));
        all.into_iter().filter(|&node| Some(node) != declared && Some(node) != created).collect()
    }

    /// `_variable_names`: the name of the variable each key of `props` becomes in `scope`.
    fn variable_names(&mut self, tree: &mut JsTree, shared: &SharedModel, scope: NodeId, scope_obj: ScopeId, props: &[String]) -> IndexMap<String, String> {
        let mut names: IndexMap<String, String> = props.iter().map(|k| (k.clone(), k.clone())).collect();
        let mut sorted: Vec<&String> = props.iter().collect();
        sorted.sort_by(|a, b| pystr::compare(a, b));
        for key in sorted {
            if !is_valid_identifier(key) || !shared.borrow().lands_on_the_host(tree, key, scope_obj) {
                continue;
            }
            // The names the script spells, collected where `taken` may ask for them; the note of
            // the whole program is made where it asks.
            let spelled = self.names_the_script_spells(tree);
            let model = shared.borrow();
            let emitted = &self.emitted;
            let current: HashSet<String> = names.values().cloned().collect();
            let mut taken = |name: &str| {
                current.contains(name) || {
                    model.noting_the_whole_program();
                    spelled.contains(name)
                } || emitted.name_emitted_in(scope, name)
            };
            let variable = name_off_the_host(tree, key, scope_obj, &model, &mut taken);
            match variable {
                None => {
                    names.shift_remove(key);
                }
                Some(variable) => {
                    names.insert(key.clone(), variable);
                }
            }
        }
        names
    }

    /// `_names_the_script_spells`: the names an identifier of the script spells, collected once
    /// per invocation.
    fn names_the_script_spells(&mut self, tree: &mut JsTree) -> Rc<HashSet<String>> {
        if self.spelled.is_none() {
            let root = self.root.expect("a run sets the root");
            self.spelled = Some(collect_identifier_names(tree, root));
        }
        self.spelled.clone().unwrap()
    }

    /// `_find_conflicting_names`.
    fn find_conflicting_names(tree: &JsTree, model: &SemanticModel, scope_obj: ScopeId, names: &IndexMap<String, String>) -> HashSet<String> {
        let wanted: HashSet<String> = names.values().cloned().collect();
        let captured = model.captured_names(tree, &wanted, scope_obj, &[]);
        names
            .iter()
            .filter(|(_, variable)| captured.contains(*variable) || Self::declared_again(model, scope_obj, variable))
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// `_declared_again`.
    fn declared_again(model: &SemanticModel, scope_obj: ScopeId, variable: &str) -> bool {
        let Some(&binding) = model.arena[scope_obj].bindings.get(variable) else { return false };
        let kind = model.arena[binding].kind;
        if kind == BindingKind::FuncName {
            return false;
        }
        if kind == BindingKind::ImplicitGlobal {
            return !model.file_kind().scopes_declarations_to_the_file();
        }
        true
    }

    /// `_captured_keys`.
    #[allow(clippy::too_many_arguments)]
    fn captured_keys(
        &self,
        tree: &JsTree,
        model: &SemanticModel,
        scope: NodeId,
        scope_obj: ScopeId,
        binding: BindingId,
        references_by_key: &Accesses,
        names: &IndexMap<String, String>,
    ) -> HashSet<String> {
        let dynamic: HashSet<NodeId> = model.dynamic_references(tree, binding, None).into_iter().collect();
        let mut captured = HashSet::new();
        for (key, variable) in names {
            for &reference in &references_by_key[key] {
                let Js::MemberExpression { object: Some(object), .. } = tree.kind(reference) else {
                    panic!("AssertionError: a namespace access is a member expression");
                };
                let object = *object;
                if dynamic.contains(&object)
                    || model.is_shadowed(tree, variable, object, scope_obj)
                    || Self::crosses_a_with_body(model, reference, scope_obj)
                    || model.direct_eval_declares_below(tree, reference, scope_obj)
                    || Self::scopes_between(tree, reference, scope).into_iter().any(|enclosing| self.name_emitted_in(enclosing, variable))
                {
                    captured.insert(key.clone());
                    break;
                }
            }
        }
        captured
    }

    /// `_crosses_a_with_body`.
    fn crosses_a_with_body(model: &SemanticModel, node: NodeId, outer: ScopeId) -> bool {
        let mut cursor = model.scope_of(node);
        while let Some(scope) = cursor {
            if scope == outer {
                break;
            }
            if model.arena[scope].is_dynamic {
                return true;
            }
            cursor = model.arena[scope].parent;
        }
        false
    }

    /// `_scopes_between`: the nodes strictly between `node` and its ancestor `scope`, innermost
    /// first.
    fn scopes_between(tree: &JsTree, node: NodeId, scope: NodeId) -> Vec<NodeId> {
        let mut between = Vec::new();
        let mut cursor = tree.parent(node);
        while let Some(c) = cursor {
            if c == scope {
                break;
            }
            between.push(c);
            cursor = tree.parent(c);
        }
        between
    }

    /// `_rewrite`.
    fn rewrite(tree: &mut JsTree, name: &str, accesses: &Accesses, names: &IndexMap<String, String>, epoch: u64, placed: &mut HashMap<NodeId, bool>) -> bool {
        let mut moved = false;
        for (key, variable) in names {
            let Some(nodes) = accesses.get(key) else { continue };
            for &access in nodes {
                if !tree.attached_since(access, epoch, Some(placed)) {
                    continue;
                }
                let Js::MemberExpression { object, .. } = tree.kind(access) else { continue };
                if identifier_name(tree, *object).as_deref() != Some(name) {
                    continue;
                }
                let offset = tree.offset(access);
                let replacement = tree.add_at(Js::identifier(variable.clone()), offset);
                if tree.replace_in_parent(access, replacement) {
                    moved = true;
                }
            }
        }
        moved
    }

    /// `_detect_function_assignments`.
    fn detect_function_assignments(tree: &JsTree, body: &[NodeId], name: &str, flattenable: &IndexSet<String>) -> IndexMap<String, PropertyAssignment> {
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut found: IndexMap<String, PropertyAssignment> = IndexMap::new();
        for &statement in body {
            let Js::ExpressionStatement { expression: Some(expression), .. } = tree.kind(statement) else { continue };
            let Js::AssignmentExpression { operator, left: Some(lhs), right } = tree.kind(*expression) else { continue };
            if operator != "=" {
                continue;
            }
            let Js::MemberExpression { object, computed, .. } = tree.kind(*lhs) else { continue };
            if *computed || identifier_name(tree, *object).as_deref() != Some(name) {
                continue;
            }
            let Some(key) = access_key(tree, *lhs) else { continue };
            if !flattenable.contains(&key) {
                continue;
            }
            *counts.entry(key.clone()).or_default() += 1;
            if let Some(rhs) = right {
                if matches!(tree.kind(*rhs), Js::FunctionExpression { .. }) {
                    found.insert(key, PropertyAssignment { rhs: *rhs, statement, write: *lhs });
                }
            }
        }
        found.into_iter().filter(|(k, _)| counts.get(k) == Some(&1)).collect()
    }

    /// `_remove_hoisted_statements`.
    fn remove_hoisted_statements(tree: &mut JsTree, scope: NodeId, hoisted: &IndexMap<String, PropertyAssignment>) {
        let mut edit = BodyEdit::new(scope, "body");
        for entry in hoisted.values() {
            edit.splice(entry.statement, Vec::new());
        }
        edit.apply(tree);
    }

    /// `_hoistable_functions`.
    fn hoistable_functions(
        tree: &JsTree,
        func_assigns: &IndexMap<String, PropertyAssignment>,
        references_by_key: &Accesses,
        model: &SemanticModel,
        dominance: &DominanceModel,
        names: &IndexMap<String, String>,
    ) -> HashSet<String> {
        let mut hoistable = HashSet::new();
        for (key, entry) in func_assigns {
            let func_expr = entry.rhs;
            if !matches!(tree.kind(func_expr), Js::FunctionExpression { .. }) {
                continue;
            }
            if model.reading_the_code_of(tree, func_expr, || named_otherwise(tree, func_expr, &names[key])) {
                continue;
            }
            let references: Vec<NodeId> =
                references_by_key.get(key).map(|r| r.iter().copied().filter(|&r| r != entry.write).collect()).unwrap_or_default();
            if dominance.runs_before_all(tree, entry.statement, references) {
                hoistable.insert(key.clone());
            }
        }
        hoistable
    }

    /// `_emit_function_declarations`.
    fn emit_function_declarations(tree: &mut JsTree, scope: NodeId, func_assigns: &IndexMap<String, PropertyAssignment>, names: &IndexMap<String, String>) {
        let mut keys: Vec<&String> = func_assigns.keys().collect();
        keys.sort_by(|a, b| pystr::compare(b, a));
        let mut declarations = Vec::new();
        for key in keys {
            let func_expr = func_assigns[key].rhs;
            let Js::FunctionExpression { params, body, generator, is_async, .. } = tree.kind(func_expr).clone() else {
                panic!("AssertionError: a hoisted property holds a function expression");
            };
            let id = tree.add(Js::identifier(names[key].clone()));
            let source_text = match function_source(tree, func_expr) {
                Ok(text) => text,
                Err(_) => return,
            };
            let source_name = name_where_nothing_names(tree, func_expr);
            declarations.push(tree.add(Js::FunctionDeclaration {
                id: Some(id),
                params,
                body,
                generator,
                is_async,
                source_text: Some(source_text),
                source_name: Some(source_name),
            }));
        }
        if !declarations.is_empty() {
            insert_after_prologue(tree, scope, declarations);
        }
    }

    /// `_declared_var_names`.
    fn declared_var_names(tree: &JsTree, body: &[NodeId]) -> HashSet<String> {
        let mut existing = HashSet::new();
        for &statement in body {
            let Js::VariableDeclaration { declarations, kind } = tree.kind(statement) else { continue };
            if *kind != VarKind::Var {
                continue;
            }
            for &declarator in declarations {
                if let Js::VariableDeclarator { id, .. } = tree.kind(declarator) {
                    if let Some(name) = identifier_name(tree, *id) {
                        existing.insert(name);
                    }
                }
            }
        }
        existing
    }

    /// `_emit_declarations`.
    fn emit_declarations(tree: &mut JsTree, scope: NodeId, names: &HashSet<String>) {
        if names.is_empty() {
            return;
        }
        let mut sorted: Vec<String> = names.iter().cloned().collect();
        sorted.sort_by(|a, b| pystr::compare(a, b));
        let declaration = var_declaration(tree, &sorted);
        insert_after_prologue(tree, scope, vec![declaration]);
    }

    /// `_remove_declarator`.
    fn remove_declarator(tree: &mut JsTree, scope: NodeId, declarator: NodeId, statement: NodeId) {
        let Js::VariableDeclaration { declarations, .. } = tree.kind(statement) else { return };
        if declarations.len() == 1 {
            let mut edit = BodyEdit::new(scope, "body");
            edit.splice(statement, Vec::new());
            edit.apply(tree);
        } else {
            let kept: Vec<NodeId> = declarations.iter().copied().filter(|&d| d != declarator).collect();
            tree.set_child_list(statement, "declarations", kept);
        }
    }
}

impl Transformer<Js> for JsNamespaceFlattening {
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

impl BatchedTransformer for JsNamespaceFlattening {}

impl PlanBatch<NamespacePlan> for JsNamespaceFlattening {
    fn plan_state(&mut self) -> &mut PlanState<NamespacePlan> {
        &mut self.plans
    }

    fn open_batch(&mut self) {
        self.plans.plans.clear();
        self.emitted.clear();
    }

    fn submit(&mut self, plan: NamespacePlan) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`: apply one decided plan to the live tree, standing down when the rewrite
    /// finds every target already replaced.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: NamespacePlan) {
        let mut placed: HashMap<NodeId, bool> = HashMap::new();
        let mut anchors: Vec<NodeId> = plan.hoisted.values().map(|entry| entry.statement).collect();
        if plan.remove_declarator {
            anchors.push(plan.declaration);
            if let Some(creation) = plan.creation {
                anchors.push(creation);
            }
        }
        for anchor in anchors {
            if !tree.attached_since(anchor, plan.epoch, Some(&mut placed)) {
                return;
            }
        }
        if !Self::rewrite(tree, &plan.name, &plan.accesses, &plan.names, plan.epoch, &mut placed) {
            return;
        }
        Self::remove_hoisted_statements(tree, plan.scope, &plan.hoisted);
        Self::emit_declarations(tree, plan.scope, &plan.declarations);
        Self::emit_function_declarations(tree, plan.scope, &plan.hoisted, &plan.names);
        if plan.remove_declarator {
            Self::remove_declarator(tree, plan.scope, plan.declarator, plan.declaration);
            if let Some(creation) = plan.creation {
                tree.remove_from_parent(creation);
            }
        }
        self.mark_changed(tree);
    }
}

impl UnitTransformer<Js> for JsNamespaceFlattening {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn reach(&self) -> Reach {
        SCOPE_REACH
    }

    fn nested_stops(&self) -> Option<fn(&Js) -> bool> {
        Some(scope_nested_stops)
    }

    fn pass_name(&self) -> &'static str {
        "JsNamespaceFlattening"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        self.root = Some(program);
        self.spelled = None;
        if !tree.enter(1) {
            return;
        }
        self.sweep(tree, program);
        tree.leave(1);
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        batched_look_at_each(self, tree, program, due);
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    fn look(&mut self, tree: &mut JsTree, _program: NodeId, unit: NodeId) {
        scope_unit_look(self, tree, unit, |pass, tree, unit, scope| pass.process_scope(tree, unit, scope));
    }
}

impl BatchedUnitTransformer<NamespacePlan> for JsNamespaceFlattening {}

impl JsUnitTransformer for JsNamespaceFlattening {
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
    fn namespaces_vectors() {
        crate::scripts::js::deobfuscation::objectfold::tests::replay_pass("JsNamespaceFlattening");
    }
}
