//! The call graph of one PowerShell script: a port of
//! `refinery.lib.scripts.ps1.analysis.callgraph`.
//!
//! `Ps1CallGraph` is [`CallGraph`], `Ps1CallSite` is [`CallSite`], `Ps1BodyCallers` is
//! [`BodyCallers`] (an implementation of [`CallSites`]). Maps keyed by command name keep the
//! insertion order of the reference dicts (`IndexMap`). `names_used_before_defined` returns a
//! set of keys and `calls_after_a_definition` a set of invocation ids; both are only ever asked
//! for membership. Nothing here recurses, so no frames are counted.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::analysis::cfg::Flow;
use crate::scripts::base::analysis::dominance::DominatorModel;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::KNOWN_CMDLETS;
use crate::scripts::ps1::model::{AccessKind, Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::options::eval_is_trusted;

use super::dispatch::CallSites;
use super::listing::{functions_listed, get_command_selection, lookup_may_raise, lookup_selection, name_narrowing, Listed, NameNarrowing};
use super::world::{command_definition_keyword_binding, runs_code_it_cannot_read, TypeWorld};

/// `_EXPORTING_COMMANDS`.
const EXPORTING_COMMANDS: [&str; 1] = ["export-modulemember"];

/// `binds_command_identity`.
pub fn binds_command_identity(tree: &Ps1Tree, node: NodeId) -> bool {
    !command_names_bound(tree, node).is_empty()
}

/// `command_names_bound`.
pub fn command_names_bound(tree: &Ps1Tree, node: NodeId) -> Vec<String> {
    let Ps1::AssignmentExpression { target, .. } = tree.kind(node) else {
        return Vec::new();
    };
    ast::assignment_target_variables(tree, *target)
        .into_iter()
        .filter_map(|variable| match tree.kind(variable) {
            Ps1::Variable { name, scope: ScopeModifier::Alias | ScopeModifier::Function, .. } => {
                Some(ast::normalize_command_name(name))
            }
            _ => None,
        })
        .collect()
}

/// `_is_class_method`.
fn is_class_method(tree: &Ps1Tree, definition: NodeId) -> bool {
    tree.parent(definition).is_some_and(|p| matches!(tree.kind(p), Ps1::MethodMember { .. }))
}

/// `_enclosing_function`: the key of the outermost function definition whose body holds `node`.
fn enclosing_function(tree: &Ps1Tree, node: NodeId) -> Option<String> {
    let mut found = None;
    let mut cursor = tree.parent(node);
    while let Some(c) = cursor {
        if let Ps1::FunctionDefinition { name, .. } = tree.kind(c) {
            if is_class_method(tree, c) {
                return None;
            }
            found = Some(ast::normalize_command_name(name));
        }
        cursor = tree.parent(c);
    }
    found
}

/// `Ps1CallSite`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallSite {
    pub invocation: NodeId,
    pub caller: Option<String>,
}

/// `Ps1CallGraph`.
#[derive(Clone, Debug, Default)]
pub struct CallGraph {
    definitions: IndexMap<String, Vec<NodeId>>,
    keyword_definitions: IndexMap<String, Vec<NodeId>>,
    call_sites: IndexMap<String, Vec<CallSite>>,
    unattributed_sites: Vec<NodeId>,
    readable: bool,
    exports: bool,
    handed_out: Listed,
    rebound: IndexSet<String>,
}

impl CallGraph {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        definitions: IndexMap<String, Vec<NodeId>>,
        keyword_definitions: IndexMap<String, Vec<NodeId>>,
        call_sites: IndexMap<String, Vec<CallSite>>,
        unattributed_sites: Vec<NodeId>,
        readable: bool,
        exports: bool,
        handed_out: Listed,
        rebound: IndexSet<String>,
    ) -> CallGraph {
        CallGraph { definitions, keyword_definitions, call_sites, unattributed_sites, readable, exports, handed_out, rebound }
    }

    /// `rebinds`.
    pub fn rebinds(&self, name: &str) -> bool {
        self.rebound.contains(&ast::normalize_command_name(name))
    }

    /// `hands_out`.
    pub fn hands_out(&self, name: &str) -> bool {
        self.handed_out.holds(&ast::normalize_command_name(name))
    }

    /// `named_callers`.
    pub fn named_callers(&self, tree: &Ps1Tree, body: NodeId) -> Option<Vec<NodeId>> {
        let parent = tree.parent(body)?;
        let Ps1::FunctionDefinition { name, .. } = tree.kind(parent) else {
            return None;
        };
        if !self.readable || is_class_method(tree, parent) || name.is_empty() || self.hands_out(name) {
            return None;
        }
        Some(self.call_sites(name).iter().map(|site| site.invocation).collect())
    }

    /// `sites_running`.
    pub fn sites_running(&self, tree: &Ps1Tree, block: NodeId, attributed_only: bool) -> Option<Vec<NodeId>> {
        let parent = tree.parent(block)?;
        if matches!(tree.kind(parent), Ps1::FunctionDefinition { .. }) {
            let named = self.named_callers(tree, block);
            if named.is_none() || attributed_only {
                return named;
            }
            let mut named = named.unwrap();
            named.extend(self.unattributed_sites.iter().copied());
            return Some(named);
        }
        let invocation = if matches!(tree.kind(parent), Ps1::CommandArgument { .. }) { tree.parent(parent)? } else { parent };
        let Ps1::CommandInvocation { name, invocation_operator, .. } = tree.kind(invocation) else {
            return None;
        };
        if *name == Some(block) {
            return if invocation_operator == "&" || invocation_operator == "." { Some(vec![invocation]) } else { None };
        }
        match ast::resolve_command_name(tree, invocation).as_deref() {
            Some("foreach-object") | Some("where-object") => Some(vec![invocation]),
            _ => None,
        }
    }

    /// `is_readable`.
    pub fn is_readable(&self) -> bool {
        self.readable
    }

    /// `exports_a_name`.
    pub fn exports_a_name(&self) -> bool {
        self.exports
    }

    /// `may_run_a_body`.
    pub fn may_run_a_body(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        match tree.kind(node) {
            Ps1::ScriptBlock { .. } => true,
            Ps1::InvokeMember { .. } => {
                ast::is_scriptblock_invoke(tree, node)
                    || ast::may_create_a_scriptblock(tree, node)
                    || ast::is_execution_context_invoke(tree, node)
            }
            Ps1::CommandInvocation { .. } => {
                if ast::is_opaque_dispatch(tree, node) || runs_code_it_cannot_read(tree, node) {
                    return true;
                }
                match ast::get_command_name(tree, node) {
                    None => return true,
                    Some(name) => {
                        if !self.definitions(&name).is_empty() || !self.keyword_definitions(&name).is_empty() {
                            return true;
                        }
                    }
                }
                if self.readable {
                    return false;
                }
                match ast::resolve_command_name(tree, node) {
                    None => true,
                    Some(resolved) => !KNOWN_CMDLETS.contains_key(&resolved),
                }
            }
            _ => false,
        }
    }

    /// `definitions`.
    pub fn definitions(&self, name: &str) -> &[NodeId] {
        self.definitions.get(&ast::normalize_command_name(name)).map(Vec::as_slice).unwrap_or(&[])
    }

    /// `keyword_definitions`.
    pub fn keyword_definitions(&self, name: &str) -> &[NodeId] {
        self.keyword_definitions.get(&ast::normalize_command_name(name)).map(Vec::as_slice).unwrap_or(&[])
    }

    /// `call_sites`.
    pub fn call_sites(&self, name: &str) -> &[CallSite] {
        self.call_sites.get(&ast::normalize_command_name(name)).map(Vec::as_slice).unwrap_or(&[])
    }

    /// `unattributed_sites`.
    pub fn unattributed_sites(&self) -> &[NodeId] {
        &self.unattributed_sites
    }

    /// `defined_names`.
    pub fn defined_names(&self) -> Vec<String> {
        self.definitions.keys().cloned().collect()
    }

    /// The handed-out listing (`_handed_out`).
    pub fn handed_out(&self) -> &Listed {
        &self.handed_out
    }

    /// The keys of `_call_sites`, in the order of the first call.
    pub fn called_names(&self) -> Vec<String> {
        self.call_sites.keys().cloned().collect()
    }

    /// `_keyword_definitions`, in source order of the first definition.
    pub fn keyword_definition_map(&self) -> &IndexMap<String, Vec<NodeId>> {
        &self.keyword_definitions
    }

    /// `_rebound`.
    pub fn rebound(&self) -> &IndexSet<String> {
        &self.rebound
    }

    /// `reachable_names`.
    pub fn reachable_names(&self) -> HashSet<String> {
        if !self.readable || self.handed_out.every {
            return self.definitions.keys().chain(self.call_sites.keys()).cloned().collect();
        }
        let mut calls_from: HashMap<Option<String>, HashSet<String>> = HashMap::new();
        let mut roots: HashSet<String> = self.handed_out.names.iter().cloned().collect();
        roots.extend(self.definitions.keys().filter(|name| self.handed_out.holds(name)).cloned());
        calls_from.insert(None, roots);
        for (name, sites) in &self.call_sites {
            for site in sites {
                calls_from.entry(site.caller.clone()).or_default().insert(name.clone());
            }
        }
        let mut reachable: HashSet<String> = calls_from.get(&None).cloned().unwrap_or_default();
        let mut frontier: Vec<String> = reachable.iter().filter(|name| self.definitions.contains_key(*name)).cloned().collect();
        while let Some(next) = frontier.pop() {
            if let Some(called) = calls_from.get(&Some(next)) {
                for name in called {
                    if reachable.contains(name) {
                        continue;
                    }
                    reachable.insert(name.clone());
                    if self.definitions.contains_key(name) {
                        frontier.push(name.clone());
                    }
                }
            }
        }
        reachable
    }
}

/// `Ps1BodyCallers`: the calls that may run each script block of the tree *root*, read off the
/// call graph *calls* hands over on first need.
pub struct BodyCallers {
    root: NodeId,
    calls: Rc<dyn Fn() -> Rc<CallGraph>>,
}

impl BodyCallers {
    pub fn new(root: NodeId, calls: Rc<dyn Fn() -> Rc<CallGraph>>) -> BodyCallers {
        BodyCallers { root, calls }
    }
}

impl CallSites for BodyCallers {
    fn bodies(&self, tree: &Ps1Tree) -> Vec<NodeId> {
        tree.walk(self.root).into_iter().filter(|&n| matches!(tree.kind(n), Ps1::ScriptBlock { .. })).collect()
    }

    fn sites_running(&self, tree: &Ps1Tree, body: NodeId) -> Option<Vec<NodeId>> {
        if !matches!(tree.kind(body), Ps1::ScriptBlock { .. }) {
            return None;
        }
        (self.calls)().sites_running(tree, body, true)
    }

    fn unattributed_sites(&self, _tree: &Ps1Tree) -> Vec<NodeId> {
        (self.calls)().unattributed_sites().to_vec()
    }
}

/// `names_used_before_defined`.
pub fn names_used_before_defined<F: Flow<Ps1>>(tree: &Ps1Tree, graph: &CallGraph, dominance: &DominatorModel<Ps1, F>) -> HashSet<String> {
    let mut unreached = HashSet::new();
    for key in graph.definitions.keys() {
        let definitions = graph.definitions(key);
        for site in graph.call_sites(key) {
            let call = site.invocation;
            let colocated: Vec<NodeId> =
                definitions.iter().copied().filter(|&d| dominance.locate_pair(tree, d, call).is_some()).collect();
            if !colocated.is_empty() && !colocated.iter().any(|&d| dominance.strictly_dominates(tree, d, call)) {
                unreached.insert(key.clone());
                break;
            }
        }
    }
    unreached
}

/// `calls_after_a_definition`: the call sites (by node) a definition of their name certainly ran
/// before.
pub fn calls_after_a_definition<F: Flow<Ps1>>(tree: &Ps1Tree, graph: &CallGraph, dominance: &DominatorModel<Ps1, F>) -> HashSet<NodeId> {
    let mut entries = BodyEntries::new(graph);
    let mut found = HashSet::new();
    for key in graph.definitions.keys() {
        let definitions = graph.definitions(key);
        for site in graph.call_sites(key) {
            let call = site.invocation;
            if definitions.iter().any(|&definition| runs_before(tree, definition, call, dominance, &mut entries)) {
                found.insert(call);
            }
        }
    }
    found
}

/// `_runs_before`.
fn runs_before<F: Flow<Ps1>>(
    tree: &Ps1Tree,
    definition: NodeId,
    call: NodeId,
    dominance: &DominatorModel<Ps1, F>,
    entries: &mut BodyEntries,
) -> bool {
    if dominance.locate_pair(tree, definition, call).is_some() {
        return dominance.strictly_dominates(tree, definition, call);
    }
    let Some(body) = enclosing_block(tree, call) else {
        return false;
    };
    match entries.of(tree, body) {
        Some(first) if !first.is_empty() => first.iter().all(|&entry| {
            dominance.locate_pair(tree, definition, entry).is_some() && dominance.strictly_dominates(tree, definition, entry)
        }),
        _ => false,
    }
}

/// `_enclosing_block`.
fn enclosing_block(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    let mut cursor = tree.parent(node);
    while let Some(c) = cursor {
        if matches!(tree.kind(c), Ps1::ScriptBlock { .. }) {
            return Some(c);
        }
        cursor = tree.parent(c);
    }
    None
}

/// `_BodyEntries`.
struct BodyEntries<'a> {
    graph: &'a CallGraph,
    memo: HashMap<NodeId, Option<Rc<IndexSet<NodeId>>>>,
}

impl<'a> BodyEntries<'a> {
    fn new(graph: &'a CallGraph) -> BodyEntries<'a> {
        BodyEntries { graph, memo: HashMap::new() }
    }

    fn sites(&self, tree: &Ps1Tree, body: NodeId) -> Option<Vec<NodeId>> {
        let mut named = self.graph.named_callers(tree, body)?;
        named.extend(self.graph.unattributed_sites.iter().copied());
        Some(named)
    }

    fn of(&mut self, tree: &Ps1Tree, body: NodeId) -> Option<Rc<IndexSet<NodeId>>> {
        if let Some(found) = self.memo.get(&body) {
            return found.clone();
        }
        let mut active: HashSet<NodeId> = HashSet::new();
        let mut stack: Vec<(NodeId, Vec<NodeId>, Option<IndexSet<NodeId>>)> = Vec::new();
        macro_rules! push {
            ($block:expr) => {{
                let block = $block;
                match self.sites(tree, block) {
                    None => {
                        self.memo.insert(block, None);
                        false
                    }
                    Some(sites) => {
                        active.insert(block);
                        stack.push((block, sites, Some(IndexSet::new())));
                        true
                    }
                }
            }};
        }
        if !push!(body) {
            return None;
        }
        while !stack.is_empty() {
            let top = stack.len() - 1;
            let has_work = stack[top].2.is_some() && !stack[top].1.is_empty();
            if has_work {
                let site = stack[top].1.pop().unwrap();
                let Some(holder) = enclosing_block(tree, site) else {
                    stack[top].2.as_mut().unwrap().insert(site);
                    continue;
                };
                if let Some(inner) = self.memo.get(&holder) {
                    match inner {
                        None => stack[top].2 = None,
                        Some(inner) => {
                            let inner = inner.clone();
                            stack[top].2.as_mut().unwrap().extend(inner.iter().copied());
                        }
                    }
                    continue;
                }
                if active.contains(&holder) {
                    stack[top].2 = None;
                    continue;
                }
                if !push!(holder) {
                    stack[top].2 = None;
                }
                continue;
            }
            let (block, _, found) = stack.pop().unwrap();
            active.remove(&block);
            let result = found.map(Rc::new);
            self.memo.insert(block, result.clone());
            if let Some(outer) = stack.last_mut() {
                match result {
                    None => outer.2 = None,
                    Some(result) => {
                        if let Some(outer_found) = outer.2.as_mut() {
                            outer_found.extend(result.iter().copied());
                        }
                    }
                }
            }
        }
        self.memo.get(&body).cloned().flatten()
    }
}

/// `_collides_with_a_definition`.
fn collides_with_a_definition(resolved: &[String], definitions: &IndexMap<String, Vec<NodeId>>) -> bool {
    resolved.iter().any(|name| definitions.contains_key(name))
}

/// `_declares_a_command_alias`.
fn declares_a_command_alias(tree: &Ps1Tree, definition: NodeId) -> bool {
    let Ps1::FunctionDefinition { body, .. } = tree.kind(definition) else {
        return false;
    };
    let Some(block) = body.and_then(|b| ast::get_param_block(tree, b)) else {
        return false;
    };
    let Ps1::ParamBlock { attributes, .. } = tree.kind(block) else {
        return false;
    };
    attributes.iter().any(|&attribute| match tree.kind(attribute) {
        Ps1::Attribute { name, .. } => {
            let leaf = name.rsplit('.').next().unwrap_or(name);
            ast::COMMAND_ALIAS_ATTRIBUTES.contains(&pystr::lower(leaf).as_str())
        }
        _ => false,
    })
}

/// `build_call_graph`.
pub fn build_call_graph(tree: &Ps1Tree, root: NodeId, world: &TypeWorld, options: Option<&dyn Any>) -> CallGraph {
    let trusting = eval_is_trusted(options);
    let mut definitions: IndexMap<String, Vec<NodeId>> = IndexMap::new();
    let mut keyword_definitions: IndexMap<String, Vec<NodeId>> = IndexMap::new();
    let mut call_sites: IndexMap<String, Vec<CallSite>> = IndexMap::new();
    let mut unattributed_sites: Vec<NodeId> = Vec::new();
    let mut qualified: Vec<String> = Vec::new();
    let mut retried: IndexMap<String, Vec<String>> = IndexMap::new();
    let mut readable = world.command_table_closed();
    let mut exports = false;
    let mut handed_out: IndexSet<String> = IndexSet::new();
    let mut handed_out_patterns: Vec<String> = Vec::new();
    let mut hands_out_every = false;
    let mut rebound: IndexSet<String> = IndexSet::new();
    for node in tree.walk_in_order(root) {
        if matches!(tree.kind(node), Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. }) && runs_code_it_cannot_read(tree, node) {
            unattributed_sites.push(node);
        }
        match functions_handed_out(tree, node) {
            None => hands_out_every = true,
            Some(handing) if handing.every => hands_out_every = true,
            Some(handing) => {
                handed_out.extend(handing.names);
                handed_out_patterns.extend(handing.patterns);
            }
        }
        match tree.kind(node) {
            Ps1::FunctionDefinition { name, .. } => {
                if !is_class_method(tree, node) {
                    definitions.entry(ast::normalize_command_name(name)).or_default().push(node);
                    if declares_a_command_alias(tree, node) {
                        readable = false;
                    }
                }
            }
            Ps1::CommandInvocation { .. } => {
                if let Some((keyword_name, keyword_body)) = command_definition_keyword_binding(tree, node) {
                    keyword_definitions.entry(keyword_name).or_default().push(keyword_body);
                }
                let Some(name) = ast::get_command_name(tree, node) else {
                    if !trusting && ast::is_opaque_dispatch(tree, node) {
                        readable = false;
                    }
                    continue;
                };
                let key = ast::normalize_command_name(&name);
                let resolved = ast::resolve_command_name(tree, node);
                if resolved.as_deref().is_some_and(|r| EXPORTING_COMMANDS.contains(&r)) {
                    readable = false;
                    exports = true;
                }
                if let Some(r) = &resolved {
                    if *r != key {
                        qualified.push(r.clone());
                    }
                }
                if let Some(retry) = resolved.as_deref().and_then(ast::implicit_get_retry) {
                    retried.entry(key.clone()).or_default().push(retry);
                }
                let caller = enclosing_function(tree, node);
                call_sites.entry(key).or_default().push(CallSite { invocation: node, caller });
            }
            _ => {
                let bound = command_names_bound(tree, node);
                if !bound.is_empty() {
                    readable = false;
                    rebound.extend(bound);
                }
            }
        }
    }
    for (key, names) in &retried {
        if !definitions.contains_key(key) {
            qualified.extend(names.iter().cloned());
        }
    }
    if collides_with_a_definition(&qualified, &definitions) {
        readable = false;
    }
    CallGraph::new(
        definitions,
        keyword_definitions,
        call_sites,
        unattributed_sites,
        readable,
        exports,
        Listed { names: handed_out, patterns: handed_out_patterns, every: hands_out_every },
        rebound,
    )
}

/// `_functions_handed_out`: `None` where *node* may hand out any function.
fn functions_handed_out(tree: &Ps1Tree, node: NodeId) -> Option<Listed> {
    match tree.kind(node) {
        Ps1::Variable { name, scope, .. } => {
            if *scope == ScopeModifier::Function {
                return Some(Listed::of_names([ast::normalize_command_name(name)]));
            }
            if *scope == ScopeModifier::None && pystr::lower(name) == "myinvocation" {
                let mut cursor = tree.parent(node);
                while let Some(c) = cursor {
                    if let Ps1::FunctionDefinition { name, .. } = tree.kind(c) {
                        return Some(Listed::of_names([ast::normalize_command_name(name)]));
                    }
                    cursor = tree.parent(c);
                }
            }
            Some(Listed::default())
        }
        Ps1::StringLiteral { value, .. } | Ps1::HereString { value, .. } => {
            function_paths_in(value).map(Listed::of_names)
        }
        Ps1::CommandInvocation { .. } => {
            if ast::resolve_command_name(tree, node).as_deref() != Some("get-command") {
                return Some(Listed::default());
            }
            let selection = get_command_selection(tree, node);
            if let Some(selection) = &selection {
                if value_is_discarded(tree, node) && !lookup_may_raise(selection) {
                    return Some(Listed::default());
                }
            }
            Some(functions_listed(selection.as_ref(), narrowing_after(tree, node).as_ref()))
        }
        Ps1::InvokeMember { access: AccessKind::Instance, object, .. } => {
            let mut names: Vec<&str> = ast::COMMAND_LOOKUP_METHODS.to_vec();
            names.push("invoke");
            if !ast::member_may_be(tree, node, &names) {
                return Some(Listed::default());
            }
            let mut receiver = *object;
            while let Some(r) = receiver {
                match tree.kind(r) {
                    Ps1::MemberAccess { object, .. } => receiver = *object,
                    _ => break,
                }
            }
            if let Some(r) = receiver {
                if let Ps1::Variable { name, .. } = tree.kind(r) {
                    let lowered = pystr::lower(name);
                    if lowered == "executioncontext" || lowered == "pscmdlet" {
                        return Some(functions_listed(lookup_selection(tree, node).as_ref(), None));
                    }
                }
            }
            Some(Listed::default())
        }
        _ => Some(Listed::default()),
    }
}

/// `_narrowing_after`.
fn narrowing_after(tree: &Ps1Tree, command: NodeId) -> Option<NameNarrowing> {
    let element = tree.parent(command)?;
    if !matches!(tree.kind(element), Ps1::PipelineElement { .. }) {
        return None;
    }
    let pipeline = tree.parent(element)?;
    let Ps1::Pipeline { elements } = tree.kind(pipeline) else {
        return None;
    };
    let n = elements.len();
    for index in 0..n.saturating_sub(1) {
        if elements[index] == element {
            return name_narrowing(tree, elements[index + 1]);
        }
    }
    None
}

/// `_value_is_discarded`.
fn value_is_discarded(tree: &Ps1Tree, command: NodeId) -> bool {
    let mut cursor = command;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        match tree.kind(p) {
            Ps1::PipelineElement { redirections, .. } if redirections.is_empty() => {
                let Some(pipeline) = tree.parent(p) else {
                    return false;
                };
                match tree.kind(pipeline) {
                    Ps1::Pipeline { elements } if elements.len() == 1 => {}
                    _ => return false,
                }
                cursor = pipeline;
                parent = tree.parent(pipeline);
            }
            Ps1::ParenExpression { .. } => {
                cursor = p;
                parent = tree.parent(p);
            }
            Ps1::MemberAccess { object, .. } if *object == Some(cursor) => {
                match ast::get_member_name(tree, p) {
                    None => return false,
                    Some(name) if pystr::lower(&name) == "scriptblock" => return false,
                    _ => {}
                }
                cursor = p;
                parent = tree.parent(p);
            }
            _ => break,
        }
    }
    let Some(p) = parent else {
        return false;
    };
    match tree.kind(p) {
        Ps1::AssignmentExpression { value, .. } if *value == Some(cursor) => ast::is_null_discard(tree, p),
        Ps1::CastExpression { .. } => ast::is_void_cast(tree, p),
        _ => false,
    }
}

/// `_function_paths_in`: the keys of the functions the `function:` paths in *text* name, or
/// `None` where one names no single function.
fn function_paths_in(text: &str) -> Option<Vec<String>> {
    let lowered: Vec<char> = pystr::lower(text).chars().collect();
    let needle: Vec<char> = "function:".chars().collect();
    let find = |from: usize| -> Option<usize> {
        if lowered.len() < needle.len() {
            return None;
        }
        (from..=lowered.len() - needle.len()).find(|&i| lowered[i..i + needle.len()] == needle[..])
    };
    let mut found = Vec::new();
    let mut start = find(0);
    while let Some(s) = start {
        let mut rest = &lowered[s + needle.len()..];
        while let Some((&c, tail)) = rest.split_first() {
            if c == ':' || c == '\\' || c == '/' {
                rest = tail;
            } else {
                break;
            }
        }
        let name: String = rest
            .iter()
            .take_while(|&&c| !(pystr::is_space(c) || matches!(c, '\'' | '"' | '`' | ';' | ',' | '|' | ')' | '}' | ']')))
            .collect();
        if name.is_empty() || ast::has_wildcard(&name) {
            return None;
        }
        found.push(ast::normalize_command_name(&name));
        start = find(s + 1);
    }
    Some(found)
}
