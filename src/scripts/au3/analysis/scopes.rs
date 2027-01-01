//! The documented scoping rules: a port of `refinery.lib.scripts.au3.analysis.scopes`. Which
//! storage a write targets and which storage a read resolves to, per function.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::base::{pystr, NodeId};

/// `Binding`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Binding {
    Global,
    Local,
    None,
}

/// A `frozenset[Binding]` of the two storages a read may resolve to.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Storages {
    pub local: bool,
    pub global: bool,
}

impl Storages {
    pub const GLOBAL: Storages = Storages { local: false, global: true };
    pub const LOCAL: Storages = Storages { local: true, global: false };
    pub const BOTH: Storages = Storages { local: true, global: true };
}

/// `Au3LocalFacts`.
#[derive(Clone, Debug, Default)]
pub struct Au3LocalFacts {
    pub parameters: HashSet<String>,
    pub reference_parameters: HashSet<String>,
    pub global_names: HashSet<String>,
    pub first_global: HashMap<String, usize>,
    pub static_names: HashSet<String>,
    pub first_local: HashMap<String, usize>,
    pub local_positions: HashMap<String, HashSet<i64>>,
}

/// `INCLUDE_SPELLING.match`: `\s*#\s*include`, ignoring case, at the start.
pub fn include_spelling(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut k = 0;
    while k < chars.len() && pystr::is_space(chars[k]) {
        k += 1;
    }
    if k >= chars.len() || chars[k] != '#' {
        return false;
    }
    k += 1;
    while k < chars.len() && pystr::is_space(chars[k]) {
        k += 1;
    }
    let tail: Vec<char> = chars[k..].iter().take(7).copied().collect();
    tail.len() == 7 && tail.iter().zip("include".chars()).all(|(c, e)| ignorecase_eq(*c, e))
}

/// Whether `c` matches the lowercase ASCII letter `e` under `re.IGNORECASE`.
fn ignorecase_eq(c: char, e: char) -> bool {
    if c.to_ascii_lowercase() == e {
        return true;
    }
    matches!((c, e), ('\u{212A}', 'k') | ('\u{017F}', 's') | ('\u{0130}', 'i') | ('\u{0131}', 'i'))
}

/// `_declared_names`.
pub fn declared_names(tree: &Au3Tree, declaration: NodeId) -> Vec<String> {
    let declarations = match tree.kind(declaration) {
        Au3::VariableDeclaration { declarations, .. } | Au3::EnumDeclaration { declarations, .. } => declarations,
        _ => return Vec::new(),
    };
    let mut names = Vec::new();
    for declarator in declarations {
        if let Some(name) = tree.declared_name(*declarator) {
            names.push(name.to_string());
        }
    }
    names
}

/// `_declares_local`.
pub fn declares_local(tree: &Au3Tree, statement: NodeId) -> bool {
    match tree.kind(statement) {
        Au3::VariableDeclaration { scope, is_const, is_static, .. } => {
            if *scope == Some(ScopeKind::Global) {
                return false;
            }
            *scope == Some(ScopeKind::Local) || *is_static || *is_const
        }
        Au3::EnumDeclaration { scope, .. } => *scope != Some(ScopeKind::Global),
        _ => false,
    }
}

/// `_local_claim_names`.
fn local_claim_names(tree: &Au3Tree, node: NodeId) -> Option<Vec<String>> {
    match tree.kind(node) {
        Au3::VariableDeclaration { .. } | Au3::EnumDeclaration { .. } => {
            if declares_local(tree, node) {
                Some(declared_names(tree, node))
            } else {
                None
            }
        }
        Au3::ForStatement { .. } | Au3::ForInStatement { .. } => tree.declared_name(node).map(|n| vec![n.to_string()]),
        _ => None,
    }
}

fn is_global_declaration(tree: &Au3Tree, node: NodeId) -> bool {
    matches!(
        tree.kind(node),
        Au3::VariableDeclaration { scope: Some(ScopeKind::Global), .. } | Au3::EnumDeclaration { scope: Some(ScopeKind::Global), .. }
    )
}

/// `_first_global_claims`.
fn first_global_claims(tree: &Au3Tree, body: &[NodeId]) -> HashMap<String, usize> {
    let mut first = HashMap::new();
    for (index, statement) in body.iter().enumerate() {
        if is_global_declaration(tree, *statement) {
            for name in declared_names(tree, *statement) {
                first.entry(name).or_insert(index);
            }
        }
    }
    first
}

/// `_local_facts`.
fn local_facts(tree: &Au3Tree, function: NodeId) -> Au3LocalFacts {
    let mut facts = Au3LocalFacts::default();
    for parameter in tree.params(function) {
        if let Some(name) = tree.declared_name(*parameter) {
            facts.parameters.insert(name.to_string());
            if matches!(tree.kind(*parameter), Au3::Parameter { by_ref: true, .. }) {
                facts.reference_parameters.insert(name.to_string());
            }
        }
    }
    let body = tree.body(function).to_vec();
    let nodes = ast::scope_nodes(tree, &body);
    for node in &nodes {
        if is_global_declaration(tree, *node) {
            facts.global_names.extend(declared_names(tree, *node));
        } else if matches!(tree.kind(*node), Au3::VariableDeclaration { is_static: true, .. }) {
            facts.static_names.extend(declared_names(tree, *node));
        }
    }
    facts.first_global = first_global_claims(tree, &body);
    for (index, statement) in body.iter().enumerate() {
        if let Some(names) = local_claim_names(tree, *statement) {
            for name in names {
                facts.first_local.entry(name).or_insert(index);
            }
        }
    }
    for node in &nodes {
        if let Some(names) = local_claim_names(tree, *node) {
            let index = top_level_index(tree, function, *node);
            for name in names {
                facts.local_positions.entry(name).or_default().insert(index);
            }
        }
    }
    facts
}

/// `_top_level_index`: the index in the body of the scope of the top-level statement that holds
/// the node, or -1.
pub fn top_level_index(tree: &Au3Tree, scope: NodeId, write: NodeId) -> i64 {
    let mut cursor = write;
    while let Some(parent) = tree.parent(cursor) {
        if parent == scope {
            break;
        }
        cursor = parent;
    }
    if tree.parent(cursor) != Some(scope) || !tree.kind(cursor).is_statement() {
        return -1;
    }
    match tree.body(scope).iter().position(|s| *s == cursor) {
        Some(index) => index as i64,
        None => -1,
    }
}

/// `_script_level_index`.
pub fn script_level_index(tree: &Au3Tree, write: NodeId) -> i64 {
    let mut cursor = write;
    while let Some(parent) = tree.parent(cursor) {
        if tree.parent(parent).is_none() {
            break;
        }
        cursor = parent;
    }
    let Some(parent) = tree.parent(cursor) else { return -1 };
    if !tree.kind(cursor).is_statement() || !matches!(tree.kind(parent), Au3::Script { .. }) {
        return -1;
    }
    match tree.body(parent).iter().position(|s| *s == cursor) {
        Some(index) => index as i64,
        None => -1,
    }
}

/// `Au3ScopeModel`.
#[derive(Debug, Default)]
pub struct Au3ScopeModel {
    /// The declared functions by lowercase name.
    pub functions: HashMap<String, NodeId>,
    pub local_facts: HashMap<NodeId, Au3LocalFacts>,
    pub script_first_global: HashMap<String, usize>,
    pub constant_names: HashSet<String>,
    pub holds_an_include: bool,
    pub error_nodes: Vec<NodeId>,
    /// `function_names`, computed once.
    pub function_names: Rc<HashSet<String>>,
}

impl Au3ScopeModel {
    pub fn function_names(&self) -> Rc<HashSet<String>> {
        self.function_names.clone()
    }

    pub fn holds_a_parse_error(&self) -> bool {
        !self.error_nodes.is_empty()
    }

    /// `binding`: the storage a write of the name by the statement `write` targets.
    pub fn binding(&self, tree: &Au3Tree, scope: Option<NodeId>, write: NodeId, name: &str) -> Binding {
        let Some(scope) = scope else { return Binding::Global };
        match tree.kind(write) {
            Au3::ForStatement { .. } | Au3::ForInStatement { .. } => return Binding::Local,
            Au3::VariableDeclaration { scope: kind, is_const, is_static, .. } => {
                match kind {
                    Some(ScopeKind::Global) => return Binding::Global,
                    Some(ScopeKind::Local) => return Binding::Local,
                    _ => {}
                }
                if *is_static || *is_const {
                    return Binding::Local;
                }
            }
            Au3::EnumDeclaration { scope: kind, is_const, .. } => {
                match kind {
                    Some(ScopeKind::Global) => return Binding::Global,
                    Some(ScopeKind::Local) => return Binding::Local,
                    _ => {}
                }
                if *is_const {
                    return Binding::Local;
                }
            }
            _ => {}
        }
        let Some(facts) = self.local_facts.get(&scope) else { return Binding::None };
        if facts.global_names.contains(name) {
            return Binding::None;
        }
        if facts.parameters.contains(name) {
            return Binding::Local;
        }
        let Some(first) = facts.first_local.get(name) else { return Binding::None };
        if (*first as i64) <= top_level_index(tree, scope, write) {
            Binding::Local
        } else {
            Binding::None
        }
    }

    /// `writes_caller_storage`.
    pub fn writes_caller_storage(&self, scope: Option<NodeId>, name: &str) -> bool {
        let Some(scope) = scope else { return false };
        match self.local_facts.get(&scope) {
            None => true,
            Some(facts) => facts.reference_parameters.contains(name),
        }
    }

    /// `declaration_backs_write`.
    pub fn declaration_backs_write(&self, tree: &Au3Tree, scope: Option<NodeId>, write: NodeId, name: &str) -> bool {
        if let Some(function) = scope {
            if self.binding(tree, scope, write, name) == Binding::Local {
                return true;
            }
            let first = self.local_facts.get(&function).and_then(|f| f.first_global.get(name));
            let Some(first) = first else { return false };
            return (*first as i64) <= top_level_index(tree, function, write);
        }
        let Some(first) = self.script_first_global.get(name) else { return false };
        (*first as i64) <= script_level_index(tree, write)
    }

    /// `read_binding`.
    pub fn read_binding(&self, tree: &Au3Tree, scope: Option<NodeId>, read: NodeId, name: &str) -> Binding {
        let Some(function) = scope else { return Binding::Global };
        let Some(facts) = self.local_facts.get(&function) else { return Binding::Global };
        if facts.global_names.contains(name) {
            return Binding::Global;
        }
        if facts.parameters.contains(name) {
            if top_level_index(tree, function, read) < 0 {
                return Binding::Global;
            }
            return Binding::Local;
        }
        let Some(first) = facts.first_local.get(name) else { return Binding::Global };
        if (*first as i64) <= top_level_index(tree, function, read) {
            Binding::Local
        } else {
            Binding::Global
        }
    }

    /// `local_precedes_read`.
    pub fn local_precedes_read(&self, tree: &Au3Tree, scope: Option<NodeId>, read: NodeId, name: &str) -> bool {
        let Some(function) = scope else { return false };
        let Some(facts) = self.local_facts.get(&function) else { return false };
        if facts.global_names.contains(name) {
            return false;
        }
        if facts.parameters.contains(name) {
            return top_level_index(tree, function, read) >= 0;
        }
        let Some(first) = facts.first_local.get(name) else { return false };
        (*first as i64) < top_level_index(tree, function, read)
    }

    /// `read_storages`.
    pub fn read_storages(&self, tree: &Au3Tree, scope: Option<NodeId>, occurrence: NodeId, name: &str) -> Storages {
        let resolved = if ast::is_write_occurrence(tree, occurrence) {
            let statement = ast::owning_statement(tree, occurrence).expect("a write occurrence has a statement");
            self.binding(tree, scope, statement, name)
        } else {
            self.read_binding(tree, scope, occurrence, name)
        };
        if resolved == Binding::Global {
            let facts = scope.and_then(|s| self.local_facts.get(&s));
            if facts.is_some_and(|f| f.static_names.contains(name)) {
                return Storages::BOTH;
            }
            return Storages::GLOBAL;
        }
        if resolved == Binding::Local && self.local_precedes_read(tree, scope, occurrence, name) {
            return Storages::LOCAL;
        }
        Storages::BOTH
    }

    /// `may_bind_local`.
    pub fn may_bind_local(&self, tree: &Au3Tree, scope: Option<NodeId>, occurrence: NodeId, name: &str) -> bool {
        let Some(function) = scope else { return false };
        let Some(facts) = self.local_facts.get(&function) else { return false };
        if facts.global_names.contains(name) {
            return false;
        }
        if facts.parameters.contains(name) {
            return top_level_index(tree, function, occurrence) >= 0;
        }
        let index = top_level_index(tree, function, occurrence);
        facts.local_positions.get(name).is_some_and(|positions| positions.iter().any(|p| *p <= index))
    }
}

/// `_constant_names`.
fn constant_names(tree: &Au3Tree, root: NodeId) -> HashSet<String> {
    let mut names = HashSet::new();
    for node in tree.walk(root) {
        match tree.kind(node) {
            Au3::VariableDeclaration { is_const: true, .. } | Au3::EnumDeclaration { .. } => names.extend(declared_names(tree, node)),
            Au3::Parameter { is_const: true, .. } => {
                if let Some(name) = tree.declared_name(node) {
                    names.insert(name.to_string());
                }
            }
            _ => {}
        }
    }
    names
}

/// `build_scope_model`.
pub fn build_scope_model(tree: &Au3Tree, root: NodeId) -> Au3ScopeModel {
    let mut functions: HashMap<String, NodeId> = HashMap::new();
    // The functions in the order the reference's dict holds them.
    let mut order: Vec<String> = Vec::new();
    let mut holds_an_include = false;
    let mut error_nodes = Vec::new();
    for node in tree.walk(root) {
        match tree.kind(node) {
            Au3::FunctionDeclaration { .. } => {
                if let Some(name) = tree.function_name(node) {
                    if functions.insert(name.to_string(), node).is_none() {
                        order.push(name.to_string());
                    }
                }
            }
            Au3::Include { .. } | Au3::IncludeOnce {} => holds_an_include = true,
            Au3::Directive { text } => {
                if include_spelling(text) {
                    holds_an_include = true;
                }
            }
            Au3::ErrorNode { .. } => error_nodes.push(node),
            _ => {}
        }
    }
    let local_facts = order.iter().map(|name| (functions[name], local_facts(tree, functions[name]))).collect();
    let function_names = Rc::new(functions.keys().cloned().collect());
    Au3ScopeModel {
        functions,
        local_facts,
        script_first_global: first_global_claims(tree, tree.body(root)),
        constant_names: constant_names(tree, root),
        holds_an_include,
        error_nodes,
        function_names,
    }
}
