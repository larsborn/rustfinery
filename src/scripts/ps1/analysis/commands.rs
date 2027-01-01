//! What command a name denotes at a point in one PowerShell script: a port of
//! `refinery.lib.scripts.ps1.analysis.commands`.
//!
//! `Ps1CommandModel` is [`CommandModel`], built by [`build_command_model`]; `Ps1ErrorReadSites`
//! is [`ErrorReadSites`]. Every query takes the tree it reads. Deviations forced by the port:
//!
//! - The model is generic over the control-flow model `F` it locates nodes in (the PowerShell
//!   `ControlFlowModel` of `cfg.rs` in the pipeline), and reads the dominators built over it.
//! - An alias definition is identified by its invocation node: one invocation spells at most one
//!   definition, and the refused copy `_settle_alias_definitions` makes stands in a second model.
//!   So `definition is not reaching` compares nodes, and the orderings of the reaching query hold
//!   nodes.
//! - Maps keyed by `id(graph)` are keyed by the graph's serial.
//! - `alias_targets` lists the names the script takes over without defining them first, in
//!   sorted order where the reference iterates a `frozenset` (hash order); its values do not
//!   depend on the order.
//! - `_ERROR_RECORD_SPELLED_OUT` is matched by hand, with the semantics `_sre` gives the pattern
//!   for a `str` subject under `IGNORECASE` (lowered letters, `re._casefix`, a Unicode `\b`).
//! - Nothing here recurses, so no frames are counted.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::scripts::base::analysis::cfg::{CfgNode, ControlFlowGraph, Flow, Projection};
use crate::scripts::base::analysis::dominance::DominatorModel;
use crate::scripts::base::analysis::reaching::{DefinitionOrder, ReachabilityQuery};
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::{abbreviated_parameter, module_qualified_command, KNOWN_ALIAS, KNOWN_CMDLETS};
use crate::scripts::ps1::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree, ScopeModifier};

use super::aliasdef::{extract_alias_definition, names_the_scope_it_binds_in, AliasDefinition, ALIAS_DEFINING_COMMANDS};
use super::blocks::{BlockModel, BlockReach, BlockScope};
use super::model::is_write_occurrence;
use super::naming::{named_references, NameRole};
use super::session::a_stop_may_be_in_force;
use super::world::{
    assigns_an_alias_name, command_role, may_touch_identity_provider, runs_another_script_file, runs_code_in_the_calling_scope,
    touches_identity_provider, WorldRole,
};

#[allow(dead_code)]
mod unicase {
    include!("../data/unicase.rs");
}

/// `CommandKind`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CommandKind {
    Alias,
    Function,
    Cmdlet,
    Nothing,
    Unknown,
}

impl CommandKind {
    pub fn name(self) -> &'static str {
        match self {
            CommandKind::Alias => "ALIAS",
            CommandKind::Function => "FUNCTION",
            CommandKind::Cmdlet => "CMDLET",
            CommandKind::Nothing => "NOTHING",
            CommandKind::Unknown => "UNKNOWN",
        }
    }
}

/// `Denotation`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Denotation {
    pub kind: CommandKind,
    pub target: Option<String>,
}

impl Denotation {
    fn new(kind: CommandKind, target: Option<String>) -> Denotation {
        Denotation { kind, target }
    }

    /// `is_a_name`.
    pub fn is_a_name(&self) -> bool {
        matches!(self.kind, CommandKind::Alias | CommandKind::Function | CommandKind::Cmdlet)
    }
}

/// `Ps1ErrorReadSites`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ErrorReadSites {
    pub persistent: HashSet<NodeId>,
    pub success: HashSet<NodeId>,
}

/// `_TABLE_READING_COMMANDS`.
const TABLE_READING_COMMANDS: [&str; 2] = ["export-alias", "trace-command"];
/// `_NAME_READING_COMMANDS`.
const NAME_READING_COMMANDS: [&str; 4] = ["get-alias", "get-command", "get-help", "help"];
/// `_READ_NAME_PARAMETER`.
const READ_NAME_PARAMETER: &str = "Name";
/// `_SUCCESS_VARIABLE`.
const SUCCESS_VARIABLE: &str = "?";
/// `_ERROR_RECORD_VARIABLES`.
const ERROR_RECORD_VARIABLES: [&str; 2] = ["error", "stacktrace"];
/// `_SET_ALIAS`.
const SET_ALIAS: &str = "set-alias";

/// `_reads_the_success_flag`.
fn reads_the_success_flag(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(
        tree.kind(node),
        Ps1::Variable { name, scope: ScopeModifier::None | ScopeModifier::Local | ScopeModifier::Variable, .. } if name == SUCCESS_VARIABLE
    )
}

fn sre_lower(c: char) -> u32 {
    let code = pystr::ord(c);
    match unicase::SIMPLE_LOWER.binary_search_by_key(&code, |&(k, _)| k) {
        Ok(i) => unicase::SIMPLE_LOWER[i].1,
        Err(_) => code,
    }
}

fn extra_cases(code: u32) -> &'static [u32] {
    match unicase::EXTRA_CASES.binary_search_by_key(&code, |&(k, _)| k) {
        Ok(i) => unicase::EXTRA_CASES[i].1,
        Err(_) => &[],
    }
}

/// A subject character against the lowercase ASCII letter `x` of a pattern under `IGNORECASE`.
fn letter_is(c: char, x: char) -> bool {
    let lowered = sre_lower(c);
    lowered == x as u32 || extra_cases(x as u32).contains(&lowered)
}

/// A subject character against `[A-Za-z]` under `IGNORECASE`.
fn is_letter(c: char) -> bool {
    ('a'..='z').any(|x| letter_is(c, x))
}

fn is_word(c: char) -> bool {
    c == '_' || pystr::is_alnum(c)
}

/// `_ERROR_RECORD_SPELLED_OUT.search(value) is not None`:
/// `\${?(?:[A-Za-z]+:)?(?:error|stacktrace)\b|\$\?` under `IGNORECASE`.
fn error_record_spelled_out(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let word_at = |at: usize, word: &str| -> Option<usize> {
        let mut position = at;
        for x in word.chars() {
            if position >= chars.len() || !letter_is(chars[position], x) {
                return None;
            }
            position += 1;
        }
        Some(position)
    };
    let names_at = |at: usize| -> bool {
        ERROR_RECORD_VARIABLES.iter().any(|name| match word_at(at, name) {
            Some(end) => end >= chars.len() || !is_word(chars[end]),
            None => false,
        })
    };
    for (index, &c) in chars.iter().enumerate() {
        if c != '$' {
            continue;
        }
        let mut start = index + 1;
        if start < chars.len() && chars[start] == '{' {
            start += 1;
        }
        let mut run = start;
        while run < chars.len() && is_letter(chars[run]) {
            run += 1;
        }
        if run > start && run < chars.len() && chars[run] == ':' && names_at(run + 1) {
            return true;
        }
        if names_at(start) {
            return true;
        }
        if index + 1 < chars.len() && chars[index + 1] == '?' {
            return true;
        }
    }
    false
}

/// `_HELD_BLOCK_REACH`.
fn is_held_block_reach(reach: BlockReach) -> bool {
    matches!(reach, BlockReach::Stored | BlockReach::Unknown)
}

/// `_looked_up_by_the_intrinsics`: `Some("")` (`_EVERY_NAME`) for a lookup handed a name this
/// cannot read, `None` for a call that is no lookup.
fn looked_up_by_the_intrinsics(tree: &Ps1Tree, call: NodeId) -> Option<String> {
    let Ps1::InvokeMember { access: AccessKind::Instance, arguments, .. } = tree.kind(call) else {
        return None;
    };
    let method = ast::get_member_name(tree, call)?;
    if !ast::COMMAND_LOOKUP_METHODS.contains(&pystr::lower(&method).as_str()) {
        return None;
    }
    if arguments.is_empty() {
        return Some(String::new());
    }
    match ast::string_value_ref(tree, Some(arguments[0])) {
        Some(name) if !ast::has_wildcard(&name) => Some(ast::normalize_command_name(&name)),
        _ => Some(String::new()),
    }
}

/// `_read_name_arguments`.
fn read_name_arguments(tree: &Ps1Tree, cmd: NodeId, command: &str) -> Option<HashSet<String>> {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(cmd) else {
        return None;
    };
    let mut written: Vec<Option<NodeId>> = Vec::new();
    for &argument in arguments {
        let Ps1::CommandArgument { kind, name, value } = tree.kind(argument) else {
            written.push(Some(argument));
            continue;
        };
        if *kind == ArgumentKind::Positional {
            written.push(*value);
            continue;
        }
        if abbreviated_parameter(command, name).as_deref() != Some(READ_NAME_PARAMETER) {
            if ast::consumes_a_value(command, name) {
                return None;
            }
            continue;
        }
        if *kind == ArgumentKind::Named {
            written.push(*value);
        }
    }
    let mut names = HashSet::new();
    for value in written {
        let found = value.and_then(|v| ast::string_value_ref(tree, Some(v)))?;
        names.insert(found);
    }
    if names.is_empty() {
        None
    } else {
        Some(names)
    }
}

/// `_BinderReach`.
#[derive(Clone, Debug)]
struct BinderReach {
    binder: NodeId,
    sites: HashMap<u32, CfgNode>,
    unordered: bool,
}

/// `_Binding`: the definition (by node) that reaches, and whether the name may have been rebound.
#[derive(Clone, Copy, Debug)]
struct Binding {
    definition: Option<NodeId>,
    rebound: bool,
}

impl Binding {
    const NONE: Binding = Binding { definition: None, rebound: false };
    const REBOUND: Binding = Binding { definition: None, rebound: true };
}

/// `_Resolution`.
#[derive(Clone, Debug)]
struct Resolution {
    denotation: Denotation,
    implicated: Vec<AliasDefinition>,
    unread_binding: bool,
}

/// `_PlacedDefinitions`.
struct PlacedDefinitions {
    placed: HashMap<NodeId, CfgNode>,
    candidates: Vec<(NodeId, CfgNode)>,
    order: Rc<RefCell<DefinitionOrder<NodeId>>>,
    rerun: Vec<NodeId>,
    locking: Option<Rc<RefCell<DefinitionOrder<NodeId>>>>,
}

/// `_stands_alone`.
fn stands_alone(tree: &Ps1Tree, graph: &ControlFlowGraph, at: CfgNode, definition: &AliasDefinition) -> bool {
    let Some(element) = graph.element(at) else {
        return false;
    };
    let mut cursor = definition.node;
    while cursor != element {
        let Some(parent) = tree.parent(cursor) else {
            return false;
        };
        if tree.children(parent).len() != 1 {
            return false;
        }
        cursor = parent;
    }
    true
}

/// `_collect_alias_definitions`.
fn collect_alias_definitions(tree: &Ps1Tree, root: NodeId) -> IndexMap<String, Vec<AliasDefinition>> {
    let mut collected: IndexMap<String, Vec<AliasDefinition>> = IndexMap::new();
    for node in tree.walk_in_order(root) {
        if !matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
            continue;
        }
        if let Some(definition) = extract_alias_definition(tree, node) {
            collected.entry(definition.name.clone()).or_default().push(definition);
        }
    }
    collected
}

/// `Ps1CommandModel`.
pub struct CommandModel<F: Flow<Ps1>> {
    root: NodeId,
    flow: Rc<F>,
    reach: RefCell<ReachabilityQuery<Ps1, F>>,
    blocks: Rc<BlockModel>,
    functions: HashSet<String>,
    shadowed: HashSet<String>,
    alias_defs: IndexMap<String, Vec<AliasDefinition>>,
    by_node: HashMap<NodeId, AliasDefinition>,
    stop_in_force: Cell<Option<bool>>,
    binders: Vec<NodeId>,
    binder_reach: Vec<BinderReach>,
    binders_run_unordered: bool,
    sites_by_graph: RefCell<HashMap<u32, Rc<Vec<CfgNode>>>>,
    rebinding_sites: RefCell<HashMap<String, Rc<HashMap<u32, Vec<CfgNode>>>>>,
    rebound_at_no_known_place: RefCell<HashSet<String>>,
    placed_definitions: RefCell<HashMap<(String, u32), Rc<PlacedDefinitions>>>,
    memo: RefCell<HashMap<NodeId, Rc<Resolution>>>,
    roles: RefCell<HashMap<NodeId, WorldRole>>,
    alias_targets: RefCell<Option<Rc<IndexMap<String, Option<String>>>>>,
    introspected: RefCell<Option<Option<Rc<HashSet<String>>>>>,
    reads_success: Cell<Option<bool>>,
    reads_error_record: Cell<Option<bool>>,
    error_read_sites: RefCell<Option<Rc<ErrorReadSites>>>,
    function_drive_reads: RefCell<Option<Rc<HashSet<String>>>>,
}

impl<F: Flow<Ps1>> CommandModel<F> {
    /// `Ps1CommandModel(root, control_flow, reach, blocks, functions, shadowed, definitions,
    /// binders)`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tree: &Ps1Tree,
        root: NodeId,
        flow: Rc<F>,
        dominance: Rc<DominatorModel<Ps1, F>>,
        blocks: Rc<BlockModel>,
        functions: HashSet<String>,
        shadowed: HashSet<String>,
        definitions: Option<IndexMap<String, Vec<AliasDefinition>>>,
        binders: Vec<NodeId>,
    ) -> CommandModel<F> {
        let alias_defs = definitions.unwrap_or_else(|| collect_alias_definitions(tree, root));
        let by_node = alias_defs.values().flatten().map(|d| (d.node, d.clone())).collect();
        let mut model = CommandModel {
            root,
            flow,
            reach: RefCell::new(ReachabilityQuery::new(dominance, Projection::Forward)),
            blocks,
            functions,
            shadowed,
            alias_defs,
            by_node,
            stop_in_force: Cell::new(None),
            binders: Vec::new(),
            binder_reach: Vec::new(),
            binders_run_unordered: false,
            sites_by_graph: RefCell::new(HashMap::new()),
            rebinding_sites: RefCell::new(HashMap::new()),
            rebound_at_no_known_place: RefCell::new(HashSet::new()),
            placed_definitions: RefCell::new(HashMap::new()),
            memo: RefCell::new(HashMap::new()),
            roles: RefCell::new(HashMap::new()),
            alias_targets: RefCell::new(None),
            introspected: RefCell::new(None),
            reads_success: Cell::new(None),
            reads_error_record: Cell::new(None),
            error_read_sites: RefCell::new(None),
            function_drive_reads: RefCell::new(None),
        };
        let binder_reach: Vec<BinderReach> = binders.iter().map(|&binder| model.project_binder(tree, binder)).collect();
        model.binders_run_unordered = binder_reach.iter().any(|reach| reach.unordered);
        model.binder_reach = binder_reach;
        model.binders = binders;
        model
    }

    fn located_owner_facts(&self, tree: &Ps1Tree, graph: &ControlFlowGraph) -> Option<super::blocks::BlockFacts> {
        let owner = graph.owner;
        if !matches!(tree.kind(owner), Ps1::ScriptBlock { .. }) {
            return None;
        }
        Some(self.blocks.facts(tree, owner))
    }

    /// `_project_binder`.
    fn project_binder(&self, tree: &Ps1Tree, binder: NodeId) -> BinderReach {
        if self.in_the_process_block(tree, binder) {
            return BinderReach { binder, sites: HashMap::new(), unordered: true };
        }
        let mut sites = HashMap::new();
        let mut located = self.flow.locate(tree, binder);
        while let Some((graph, node)) = located {
            sites.insert(graph.serial(), node);
            let Some(facts) = self.located_owner_facts(tree, &graph) else {
                return BinderReach { binder, sites, unordered: false };
            };
            let (BlockReach::Immediate, Some(site)) = (facts.reach, facts.site) else {
                break;
            };
            located = self.flow.locate(tree, site);
        }
        BinderReach { binder, sites, unordered: true }
    }

    /// `_in_the_process_block`.
    fn in_the_process_block(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        let Ps1::Script { process_block: Some(block), .. } = tree.kind(self.root) else {
            return false;
        };
        tree.is_descendant_of(node, *block)
    }

    /// `denotation`.
    pub fn denotation(&self, tree: &Ps1Tree, invocation: NodeId) -> Denotation {
        self.resolution(tree, invocation).denotation.clone()
    }

    fn resolution(&self, tree: &Ps1Tree, invocation: NodeId) -> Rc<Resolution> {
        if let Some(found) = self.memo.borrow().get(&invocation) {
            return found.clone();
        }
        let found = Rc::new(self.resolve(tree, invocation));
        self.memo.borrow_mut().insert(invocation, found.clone());
        found
    }

    /// `alias_definitions`.
    pub fn alias_definitions(&self, name: &str) -> &[AliasDefinition] {
        self.alias_defs.get(&pystr::lower(name)).map(Vec::as_slice).unwrap_or(&[])
    }

    /// `every_alias_definition`.
    pub fn every_alias_definition(&self) -> Vec<AliasDefinition> {
        self.alias_defs.values().flatten().cloned().collect()
    }

    /// `alias_targets`.
    pub fn alias_targets(&self) -> Rc<IndexMap<String, Option<String>>> {
        if let Some(found) = self.alias_targets.borrow().as_ref() {
            return found.clone();
        }
        let found = Rc::new(self.follow_alias_targets());
        *self.alias_targets.borrow_mut() = Some(found.clone());
        found
    }

    fn follow_alias_targets(&self) -> IndexMap<String, Option<String>> {
        let mut taken: Vec<&String> = self.shadowed.iter().filter(|name| !self.functions.contains(*name)).collect();
        taken.sort();
        let mut direct: IndexMap<String, Option<String>> = taken.into_iter().map(|name| (name.clone(), None)).collect();
        for (name, definitions) in &self.alias_defs {
            let mut targets: Vec<Option<String>> = Vec::new();
            for definition in definitions {
                let target = if definition.refuse || definition.wildcard { None } else { definition.target.clone() };
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
            let value = if targets.len() == 1 && !KNOWN_ALIAS.contains_key(name) { targets.pop().unwrap() } else { None };
            direct.insert(name.clone(), value);
        }
        let mut followed: IndexMap<String, Option<String>> = IndexMap::new();
        for name in direct.keys() {
            let mut target = direct[name].clone();
            let mut seen: HashSet<String> = HashSet::new();
            seen.insert(name.clone());
            while let Some(t) = &target {
                let link = ast::normalize_command_name(t);
                if !direct.contains_key(&link) {
                    break;
                }
                if seen.contains(&link) {
                    target = None;
                    break;
                }
                target = direct[&link].clone();
                seen.insert(link);
            }
            followed.insert(name.clone(), target);
        }
        followed
    }

    /// `implicated_definitions`.
    pub fn implicated_definitions(&self, tree: &Ps1Tree, invocation: NodeId) -> Vec<AliasDefinition> {
        self.resolution(tree, invocation).implicated.clone()
    }

    /// `binding_only_definition`.
    pub fn binding_only_definition(&self, tree: &Ps1Tree, definition: &AliasDefinition) -> bool {
        let node = definition.node;
        if denotes_a_defining_command(self, tree, node).as_deref() != Some(SET_ALIAS) {
            return false;
        }
        if definition.refuse || definition.wildcard || definition.target.is_none() {
            return false;
        }
        if KNOWN_ALIAS.contains_key(&definition.name) {
            return false;
        }
        if self.stands_inside_a_held_block(tree, node) {
            return false;
        }
        ast::normalize_command_name(&definition.name) == definition.name
    }

    fn stands_inside_a_held_block(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        let mut cursor = tree.parent(node);
        while let Some(c) = cursor {
            if matches!(tree.kind(c), Ps1::ScriptBlock { .. }) && is_held_block_reach(self.blocks.facts(tree, c).reach) {
                return true;
            }
            cursor = tree.parent(c);
        }
        false
    }

    /// `introspected_names`: `None` stands for every name.
    pub fn introspected_names(&self, tree: &Ps1Tree) -> Option<Rc<HashSet<String>>> {
        if let Some(found) = self.introspected.borrow().as_ref() {
            return found.clone();
        }
        let found = self.collect_introspected_names(tree).map(Rc::new);
        *self.introspected.borrow_mut() = Some(found.clone());
        found
    }

    fn collect_introspected_names(&self, tree: &Ps1Tree) -> Option<HashSet<String>> {
        let mut names = HashSet::new();
        for node in tree.walk(self.root) {
            match tree.kind(node) {
                Ps1::Variable { name, scope, .. } => {
                    if *scope == ScopeModifier::Alias {
                        names.insert(pystr::lower(name));
                    }
                    continue;
                }
                Ps1::InvokeMember { .. } => {
                    match looked_up_by_the_intrinsics(tree, node) {
                        Some(looked_up) if looked_up.is_empty() => return None,
                        Some(looked_up) => {
                            names.insert(looked_up);
                        }
                        None => {}
                    }
                    continue;
                }
                Ps1::CommandInvocation { .. } => {}
                _ => continue,
            }
            let resolution = self.resolution(tree, node);
            if resolution.unread_binding {
                return None;
            }
            let Some(target) = &resolution.denotation.target else {
                continue;
            };
            let reader = ast::normalize_command_name(target);
            if TABLE_READING_COMMANDS.contains(&reader.as_str()) {
                return None;
            }
            if !NAME_READING_COMMANDS.contains(&reader.as_str()) {
                continue;
            }
            let found = read_name_arguments(tree, node, &reader)?;
            if found.iter().any(|name| ast::has_wildcard(name)) {
                return None;
            }
            names.extend(found.iter().map(|name| pystr::lower(name)));
        }
        Some(names)
    }

    /// `reads_command_success`.
    pub fn reads_command_success(&self, tree: &Ps1Tree) -> bool {
        if let Some(found) = self.reads_success.get() {
            return found;
        }
        let found = tree.walk(self.root).into_iter().any(|node| reads_the_success_flag(tree, node));
        self.reads_success.set(Some(found));
        found
    }

    /// `function_drive_reads`.
    pub fn function_drive_reads(&self, tree: &Ps1Tree) -> Rc<HashSet<String>> {
        if let Some(found) = self.function_drive_reads.borrow().as_ref() {
            return found.clone();
        }
        let found: HashSet<String> = tree
            .walk(self.root)
            .into_iter()
            .filter_map(|node| match tree.kind(node) {
                Ps1::Variable { name, scope: ScopeModifier::Function, .. } if !is_write_occurrence(tree, node) => {
                    Some(ast::normalize_command_name(name))
                }
                _ => None,
            })
            .collect();
        let found = Rc::new(found);
        *self.function_drive_reads.borrow_mut() = Some(found.clone());
        found
    }

    /// `reads_the_error_record`.
    pub fn reads_the_error_record(&self, tree: &Ps1Tree) -> bool {
        if let Some(found) = self.reads_error_record.get() {
            return found;
        }
        let found = self.reads_command_success(tree) || self.collect_reads_the_error_record(tree);
        self.reads_error_record.set(Some(found));
        found
    }

    fn collect_reads_the_error_record(&self, tree: &Ps1Tree) -> bool {
        for node in tree.walk(self.root) {
            match tree.kind(node) {
                Ps1::Variable { name, .. } => {
                    if ERROR_RECORD_VARIABLES.contains(&pystr::lower(name).as_str()) {
                        return true;
                    }
                }
                Ps1::StringLiteral { value, .. } | Ps1::HereString { value, .. } => {
                    if value.contains('$') && error_record_spelled_out(value) {
                        return true;
                    }
                }
                Ps1::CommandInvocation { .. } => {
                    if named_references(tree, node)
                        .iter()
                        .any(|r| r.role == NameRole::Reads && ERROR_RECORD_VARIABLES.contains(&r.key.as_str()))
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// `error_state_read_sites`.
    pub fn error_state_read_sites(&self, tree: &Ps1Tree) -> Rc<ErrorReadSites> {
        if let Some(found) = self.error_read_sites.borrow().as_ref() {
            return found.clone();
        }
        let mut sites = ErrorReadSites::default();
        for node in tree.walk(self.root) {
            match tree.kind(node) {
                Ps1::Variable { name, .. } => {
                    if ERROR_RECORD_VARIABLES.contains(&pystr::lower(name).as_str()) {
                        sites.persistent.insert(node);
                    } else if reads_the_success_flag(tree, node) {
                        sites.success.insert(node);
                    }
                }
                Ps1::CommandInvocation { .. } => {
                    for reference in named_references(tree, node) {
                        if reference.role != NameRole::Reads {
                            continue;
                        }
                        if ERROR_RECORD_VARIABLES.contains(&reference.key.as_str()) {
                            sites.persistent.insert(node);
                        } else if reference.key == SUCCESS_VARIABLE {
                            sites.success.insert(node);
                        }
                    }
                }
                _ => {}
            }
        }
        let found = Rc::new(sites);
        *self.error_read_sites.borrow_mut() = Some(found.clone());
        found
    }

    /// `world_role`.
    pub fn world_role(&self, tree: &Ps1Tree, invocation: NodeId) -> WorldRole {
        if let Some(&found) = self.roles.borrow().get(&invocation) {
            return found;
        }
        let found = self.resolve_world_role(tree, invocation);
        self.roles.borrow_mut().insert(invocation, found);
        found
    }

    fn resolve_world_role(&self, tree: &Ps1Tree, invocation: NodeId) -> WorldRole {
        if ast::is_opaque_dispatch(tree, invocation) {
            return WorldRole::Unknown;
        }
        if runs_another_script_file(tree, invocation) {
            return WorldRole::Leak;
        }
        if let Some(written) = ast::resolve_command_name(tree, invocation) {
            let role = command_role(&written);
            if role != WorldRole::None {
                return role;
            }
        }
        let resolution = self.resolution(tree, invocation);
        let target = &resolution.denotation.target;
        if let Some(target) = target {
            let role = command_role(target);
            if role != WorldRole::None {
                return role;
            }
        }
        if touches_identity_provider(tree, invocation) {
            return WorldRole::Identity;
        }
        if target.is_none() && resolution.unread_binding {
            return WorldRole::Unknown;
        }
        WorldRole::None
    }

    /// `_resolve`.
    fn resolve(&self, tree: &Ps1Tree, invocation: NodeId) -> Resolution {
        let unknown = |unread: bool| Resolution { denotation: Denotation::new(CommandKind::Unknown, None), implicated: Vec::new(), unread_binding: unread };
        let Some(name) = ast::get_command_name(tree, invocation) else {
            return unknown(false);
        };
        if self.flow.locate(tree, invocation).is_none() {
            return unknown(true);
        }
        let Some(bare) = module_qualified_command(&name) else {
            return self.resolve_name(tree, &name, invocation);
        };
        let resolution = self.resolve_name(tree, &bare, invocation);
        if resolution.denotation.kind == CommandKind::Cmdlet {
            return resolution;
        }
        unknown(false)
    }

    /// `_resolve_name`.
    fn resolve_name(&self, tree: &Ps1Tree, name: &str, invocation: NodeId) -> Resolution {
        let mut implicated: Vec<AliasDefinition> = Vec::new();
        macro_rules! resolved {
            ($kind:expr, $target:expr) => {
                resolved!($kind, $target, false)
            };
            ($kind:expr, $target:expr, $unread:expr) => {
                return Resolution { denotation: Denotation::new($kind, $target), implicated, unread_binding: $unread }
            };
        }
        let mut visited: HashSet<String> = HashSet::new();
        let mut current = ast::normalize_command_name(name);
        let mut spelling = name.to_string();
        let mut hops = 0usize;
        loop {
            if visited.contains(&current) {
                resolved!(CommandKind::Nothing, None);
            }
            let binding = self.reaching_alias_binding(tree, &current, invocation);
            if binding.rebound {
                implicated.extend(self.alias_defs[&current].iter().cloned());
                resolved!(CommandKind::Unknown, None, true);
            }
            if let Some(reaching) = binding.definition {
                let reaching = self.by_node[&reaching].clone();
                implicated.push(reaching.clone());
                if KNOWN_ALIAS.contains_key(&current) || reaching.refuse {
                    resolved!(CommandKind::Unknown, None, true);
                }
                if reaching.throws_if_bound && self.alias_defs[&current].len() > 1 {
                    implicated.extend(self.alias_defs[&current].iter().cloned());
                    resolved!(CommandKind::Unknown, None, true);
                }
                let Some(target) = reaching.target.clone().filter(|_| !reaching.wildcard) else {
                    resolved!(CommandKind::Nothing, None);
                };
                visited.insert(current.clone());
                current = ast::normalize_command_name(&target);
                spelling = target;
                hops += 1;
                continue;
            }
            if let Some(definitions) = self.alias_defs.get(&current) {
                implicated.extend(definitions.iter().cloned());
                resolved!(CommandKind::Nothing, None, true);
            }
            if let Some(builtin) = KNOWN_ALIAS.get(&current) {
                visited.insert(current.clone());
                current = ast::normalize_command_name(builtin);
                spelling = builtin.clone();
                hops += 1;
                continue;
            }
            break;
        }
        if hops > 0 {
            let target = KNOWN_CMDLETS.get(&current).cloned().unwrap_or(spelling);
            resolved!(CommandKind::Alias, Some(target));
        }
        if self.functions.contains(&current) {
            resolved!(CommandKind::Function, Some(spelling));
        }
        if self.shadowed.contains(&current) {
            resolved!(CommandKind::Unknown, None, true);
        }
        if let Some(cmdlet) = KNOWN_CMDLETS.get(&current) {
            resolved!(CommandKind::Cmdlet, Some(cmdlet.clone()));
        }
        let Some(prefixed) = ast::implicit_get_retry(&current) else {
            resolved!(CommandKind::Unknown, None);
        };
        if let Some(definitions) = self.alias_defs.get(&prefixed) {
            implicated.extend(definitions.iter().cloned());
            resolved!(CommandKind::Unknown, None, true);
        }
        if KNOWN_ALIAS.contains_key(&prefixed) {
            resolved!(CommandKind::Unknown, None, true);
        }
        if self.functions.contains(&prefixed) {
            let target = KNOWN_CMDLETS.get(&prefixed).cloned().unwrap_or_else(|| pystr::capitalize(&prefixed));
            resolved!(CommandKind::Alias, Some(target));
        }
        if self.shadowed.contains(&prefixed) {
            resolved!(CommandKind::Unknown, None, true);
        }
        if let Some(canonical) = KNOWN_CMDLETS.get(&prefixed) {
            resolved!(CommandKind::Alias, Some(canonical.clone()));
        }
        resolved!(CommandKind::Unknown, None)
    }

    fn reachable_from(&self, graph: &ControlFlowGraph, site: CfgNode, target: CfgNode) -> bool {
        self.reach.borrow_mut().reachable(graph, site, true).contains(&target)
    }

    /// `_reaching_alias_binding`.
    fn reaching_alias_binding(&self, tree: &Ps1Tree, name: &str, invocation: NodeId) -> Binding {
        if self.alias_defs.get(name).is_none_or(|d| d.is_empty()) {
            return Binding::NONE;
        }
        let sites = self.rebinding_sites_of(tree, name);
        if self.binders_run_unordered || self.rebound_at_no_known_place.borrow().contains(name) {
            return Binding::REBOUND;
        }
        let mut located = self.flow.locate(tree, invocation);
        while let Some((graph, use_)) = located {
            let here = self.placed_in(tree, name, &graph);
            let rebinding: Vec<CfgNode> =
                sites.get(&graph.serial()).map(|s| s.iter().copied().filter(|&site| site != use_).collect()).unwrap_or_default();
            if here.candidates.is_empty() && rebinding.iter().any(|&site| self.reachable_from(&graph, site, use_)) {
                return Binding::REBOUND;
            }
            if !here.candidates.is_empty() {
                let mut kills: Vec<CfgNode> = self.binder_sites_in(&graph).iter().copied().filter(|&site| site != use_).collect();
                kills.extend(rebinding.iter().copied());
                let reaching = {
                    let mut reach = self.reach.borrow_mut();
                    here.order.borrow_mut().reaching(&mut reach, &graph, use_, kills.iter().copied(), false)
                };
                if here.rerun.iter().any(|&definition| Some(definition) != reaching) {
                    return Binding::REBOUND;
                }
                if let Some(reaching) = reaching {
                    let at = here.placed[&reaching];
                    let definition = &self.by_node[&reaching];
                    if !self.binding_has_taken(tree, &graph, at, use_, definition) {
                        return Binding::REBOUND;
                    }
                    if self.rebind_may_be_refused(tree, &graph, use_, definition, &here, &kills) {
                        return Binding::REBOUND;
                    }
                    return Binding { definition: Some(reaching), rebound: false };
                }
                if self.a_binder_reaches(&graph, use_)
                    || rebinding.iter().any(|&site| self.reachable_from(&graph, site, use_))
                    || !self.reachable_from(&graph, graph.entry, use_)
                {
                    return Binding::REBOUND;
                }
            }
            let Some(facts) = self.located_owner_facts(tree, &graph) else {
                break;
            };
            let (BlockReach::Immediate, Some(site)) = (facts.reach, facts.site) else {
                break;
            };
            located = self.flow.locate(tree, site);
        }
        Binding::NONE
    }

    /// `_rebinding_sites_of`.
    fn rebinding_sites_of(&self, tree: &Ps1Tree, name: &str) -> Rc<HashMap<u32, Vec<CfgNode>>> {
        if let Some(found) = self.rebinding_sites.borrow().get(name) {
            return found.clone();
        }
        let mut found: HashMap<u32, Vec<CfgNode>> = HashMap::new();
        for definition in self.alias_defs.get(name).map(Vec::as_slice).unwrap_or(&[]) {
            let mut located = self.flow.locate(tree, definition.node);
            let outward = names_the_scope_it_binds_in(tree, definition);
            while let Some((graph, _)) = located {
                let Some(facts) = self.located_owner_facts(tree, &graph) else {
                    break;
                };
                let (BlockReach::Immediate, Some(site)) = (facts.reach, facts.site) else {
                    if outward {
                        self.rebound_at_no_known_place.borrow_mut().insert(name.to_string());
                    }
                    break;
                };
                if facts.scope == BlockScope::Child && !outward {
                    break;
                }
                located = self.flow.locate(tree, site);
                if let Some((outer, node)) = &located {
                    found.entry(outer.serial()).or_default().push(*node);
                }
            }
        }
        let found = Rc::new(found);
        self.rebinding_sites.borrow_mut().insert(name.to_string(), found.clone());
        found
    }

    /// `_binding_has_taken`.
    fn binding_has_taken(&self, tree: &Ps1Tree, graph: &ControlFlowGraph, at: CfgNode, use_: CfgNode, definition: &AliasDefinition) -> bool {
        let raising: Vec<CfgNode> = graph.successors(at).iter().copied().filter(|&target| graph.raise_taken(at, target)).collect();
        if !raising.iter().any(|&target| self.reachable_from(graph, target, use_)) {
            return true;
        }
        stands_alone(tree, graph, at, definition) && self.cannot_raise(tree, definition)
    }

    /// `_cannot_raise`.
    fn cannot_raise(&self, tree: &Ps1Tree, definition: &AliasDefinition) -> bool {
        if definition.refuse || definition.throws_if_bound {
            return false;
        }
        let stop = match self.stop_in_force.get() {
            Some(stop) => stop,
            None => {
                let stop = a_stop_may_be_in_force(tree, self.root);
                self.stop_in_force.set(Some(stop));
                stop
            }
        };
        !stop
    }

    /// `_placed_in`.
    fn placed_in(&self, tree: &Ps1Tree, name: &str, graph: &ControlFlowGraph) -> Rc<PlacedDefinitions> {
        let key = (name.to_string(), graph.serial());
        if let Some(found) = self.placed_definitions.borrow().get(&key) {
            return found.clone();
        }
        let mut candidates: Vec<(NodeId, CfgNode)> = Vec::new();
        for definition in self.alias_defs.get(name).map(Vec::as_slice).unwrap_or(&[]) {
            if let Some((located, node)) = self.flow.locate(tree, definition.node) {
                if located.serial() == graph.serial() {
                    candidates.push((definition.node, node));
                }
            }
        }
        let locking: Vec<(NodeId, CfgNode)> = candidates.iter().copied().filter(|(d, _)| self.by_node[d].refuse).collect();
        let (order, locking) = {
            let mut reach = self.reach.borrow_mut();
            let order = reach.order(graph, &candidates);
            let locking = if locking.is_empty() { None } else { Some(reach.order(graph, &locking)) };
            (order, locking)
        };
        let found = Rc::new(PlacedDefinitions {
            placed: candidates.iter().copied().collect(),
            rerun: candidates.iter().map(|(d, _)| *d).filter(|&d| self.in_the_process_block(tree, d)).collect(),
            candidates,
            order,
            locking,
        });
        self.placed_definitions.borrow_mut().insert(key, found.clone());
        found
    }

    /// `_rebind_may_be_refused`.
    fn rebind_may_be_refused(
        &self,
        tree: &Ps1Tree,
        graph: &ControlFlowGraph,
        use_: CfgNode,
        reaching: &AliasDefinition,
        here: &PlacedDefinitions,
        kills: &[CfgNode],
    ) -> bool {
        if reaching.refuse || !self.cannot_raise(tree, reaching) {
            return false;
        }
        let Some(locking) = &here.locking else {
            return false;
        };
        let mut reach = self.reach.borrow_mut();
        let found = locking.borrow_mut().reaching(&mut reach, graph, use_, kills.iter().copied(), false);
        found.is_some()
    }

    /// `_binder_sites_in`.
    fn binder_sites_in(&self, graph: &ControlFlowGraph) -> Rc<Vec<CfgNode>> {
        if let Some(found) = self.sites_by_graph.borrow().get(&graph.serial()) {
            return found.clone();
        }
        let found: Rc<Vec<CfgNode>> =
            Rc::new(self.binder_reach.iter().filter_map(|reach| reach.sites.get(&graph.serial()).copied()).collect());
        self.sites_by_graph.borrow_mut().insert(graph.serial(), found.clone());
        found
    }

    /// `_a_binder_reaches`.
    fn a_binder_reaches(&self, graph: &ControlFlowGraph, use_: CfgNode) -> bool {
        self.binder_sites_in(graph).iter().any(|&site| site != use_ && self.reachable_from(graph, site, use_))
    }

    /// `unread_alias_bindings`.
    pub fn unread_alias_bindings(&self) -> &[NodeId] {
        &self.binders
    }

    /// `unread_alias_bindings_reaching`.
    pub fn unread_alias_bindings_reaching(&self, tree: &Ps1Tree, invocation: NodeId) -> Vec<NodeId> {
        self.binder_reach.iter().filter(|reach| self.binder_may_precede(tree, reach, invocation)).map(|reach| reach.binder).collect()
    }

    fn binder_may_precede(&self, tree: &Ps1Tree, reach: &BinderReach, invocation: NodeId) -> bool {
        if reach.unordered {
            return true;
        }
        let mut located = self.flow.locate(tree, invocation);
        while let Some((graph, use_)) = located {
            if let Some(&site) = reach.sites.get(&graph.serial()) {
                if self.reachable_from(&graph, site, use_) {
                    return true;
                }
            }
            let Some(facts) = self.located_owner_facts(tree, &graph) else {
                return false;
            };
            let (BlockReach::Immediate, Some(site)) = (facts.reach, facts.site) else {
                return true;
            };
            located = self.flow.locate(tree, site);
        }
        true
    }
}

/// `_denotes_a_defining_command`.
fn denotes_a_defining_command<F: Flow<Ps1>>(model: &CommandModel<F>, tree: &Ps1Tree, node: NodeId) -> Option<String> {
    let denotation = model.denotation(tree, node);
    if !matches!(denotation.kind, CommandKind::Alias | CommandKind::Cmdlet) {
        return None;
    }
    let command = ast::normalize_command_name(denotation.target.as_deref()?);
    if ALIAS_DEFINING_COMMANDS.contains(&command.as_str()) {
        Some(command)
    } else {
        None
    }
}

/// `_settle_alias_definitions`: the settled table (`None` where the seed needs no correcting)
/// and the unread statements.
fn settle_alias_definitions<F: Flow<Ps1>>(
    model: &CommandModel<F>,
    tree: &Ps1Tree,
) -> (Option<IndexMap<String, Vec<AliasDefinition>>>, Vec<NodeId>) {
    let mut settled: IndexMap<String, Vec<AliasDefinition>> = IndexMap::new();
    let mut unread: Vec<NodeId> = Vec::new();
    for mut definition in model.every_alias_definition() {
        if denotes_a_defining_command(model, tree, definition.node).is_none() {
            unread.push(definition.node);
            definition.refuse = true;
        }
        settled.entry(definition.name.clone()).or_default().push(definition);
    }
    (if unread.is_empty() { None } else { Some(settled) }, unread)
}

/// `_may_bind_an_alias`.
fn may_bind_an_alias<F: Flow<Ps1>>(model: &CommandModel<F>, tree: &Ps1Tree, node: NodeId) -> bool {
    let role = model.world_role(tree, node);
    if role == WorldRole::Identity || may_touch_identity_provider(tree, node) {
        return true;
    }
    if role == WorldRole::Leak {
        return runs_code_in_the_calling_scope(tree, node, model.denotation(tree, node).target.as_deref());
    }
    role == WorldRole::Unknown && model.denotation(tree, node).kind == CommandKind::Unknown
}

/// `_unread_alias_binders`.
fn unread_alias_binders<F: Flow<Ps1>>(model: &CommandModel<F>, tree: &Ps1Tree, root: NodeId, read: &HashSet<NodeId>) -> Vec<NodeId> {
    let mut binders = Vec::new();
    for node in tree.walk_in_order(root) {
        if read.contains(&node) {
            continue;
        }
        if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
            if may_bind_an_alias(model, tree, node) {
                binders.push(node);
            }
        } else if assigns_an_alias_name(tree, node) {
            binders.push(node);
        }
    }
    binders
}

/// `build_command_model`.
pub fn build_command_model<F: Flow<Ps1>>(
    tree: &Ps1Tree,
    root: NodeId,
    control_flow: Rc<F>,
    dominance: Rc<DominatorModel<Ps1, F>>,
    blocks: Rc<BlockModel>,
    functions: HashSet<String>,
    shadowed: HashSet<String>,
) -> CommandModel<F> {
    let seed = CommandModel::new(
        tree,
        root,
        control_flow.clone(),
        dominance.clone(),
        blocks.clone(),
        functions.clone(),
        shadowed.clone(),
        None,
        Vec::new(),
    );
    let (definitions, unread) = settle_alias_definitions(&seed, tree);
    let unread: HashSet<NodeId> = unread.into_iter().collect();
    let read: HashSet<NodeId> =
        seed.every_alias_definition().iter().map(|d| d.node).filter(|node| !unread.contains(node)).collect();
    let binders = unread_alias_binders(&seed, tree, root, &read);
    if definitions.is_none() && binders.is_empty() {
        return seed;
    }
    let definitions = definitions.unwrap_or_else(|| seed.alias_defs.clone());
    CommandModel::new(tree, root, control_flow, dominance, blocks, functions, shadowed, Some(definitions), binders)
}
