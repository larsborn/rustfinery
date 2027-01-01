//! Where a PowerShell script block runs: at what point, in whose scope, and how many times. A port
//! of `refinery.lib.scripts.ps1.analysis.blocks`.
//!
//! `Ps1BlockModel` keeps its answers in `RefCell` maps keyed by [`NodeId`]; it is shared as an
//! `Rc` through the model cache, and every method takes the tree it reads. The *shadowed* sets of
//! the reference (`frozenset[str]`, a `Collection[str]` for `block_invoke_command_runs`) are
//! `HashSet<String>`: only membership is asked.
//!
//! The mutual recursion of `writes_reaching_caller` / `_collect_writes` (and of
//! `unattributable_writes_reaching_caller` / `_runs_unattributable_write`) descends one nested
//! script block per step, two Python frames each; the parser of the reference spends several
//! times as many frames per nested block, so a tree it parsed cannot drive these into the
//! recursion limit and they count no frames.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::model::{ArgumentKind, Ps1, Ps1Tree, ScopeModifier};

use super::model::{is_write_occurrence, name_role, occurrence_role, Occurrence};
use super::naming::{named_references, reads_unreadable_name, unreadable_name_target, NameRole, NameTarget, NamedReference};
use super::opaque::writes_nobody_can_attribute;
use super::world::{command_role, may_touch_identity_provider, runs_code_in_the_calling_scope, WorldRole};

/// The *shadowed* argument of the reference: the whole-run set of command names the script takes
/// over (`Ps1TypeWorld.shadowed_names`).
pub type Shadowed = HashSet<String>;

/// `_ITERATING_COMMANDS`.
const ITERATING_COMMANDS: [&str; 2] = ["foreach-object", "where-object"];

/// `names_an_intact_iterating_command`: `foreach-object` or `where-object` where *cmd* names one
/// of them and the script has not taken it over.
pub fn names_an_intact_iterating_command(tree: &Ps1Tree, cmd: NodeId, shadowed: &Shadowed) -> Option<&'static str> {
    let name = ast::resolve_command_name(tree, cmd)?;
    let found = ITERATING_COMMANDS.iter().copied().find(|&c| c == name)?;
    if shadowed.contains(found) {
        return None;
    }
    Some(found)
}

/// `Ps1BlockReach`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BlockReach {
    Immediate,
    Function,
    Stored,
    Unknown,
}

impl BlockReach {
    pub fn name(self) -> &'static str {
        match self {
            BlockReach::Immediate => "IMMEDIATE",
            BlockReach::Function => "FUNCTION",
            BlockReach::Stored => "STORED",
            BlockReach::Unknown => "UNKNOWN",
        }
    }
}

/// `Ps1BlockScope`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BlockScope {
    Caller,
    Child,
    Unknown,
}

impl BlockScope {
    pub fn name(self) -> &'static str {
        match self {
            BlockScope::Caller => "CALLER",
            BlockScope::Child => "CHILD",
            BlockScope::Unknown => "UNKNOWN",
        }
    }
}

/// `Ps1BlockIteration`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BlockIteration {
    Once,
    Repeated,
    Unknown,
}

impl BlockIteration {
    pub fn name(self) -> &'static str {
        match self {
            BlockIteration::Once => "ONCE",
            BlockIteration::Repeated => "REPEATED",
            BlockIteration::Unknown => "UNKNOWN",
        }
    }
}

/// `Ps1BlockFacts`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct BlockFacts {
    pub reach: BlockReach,
    pub scope: BlockScope,
    pub iteration: BlockIteration,
    pub site: Option<NodeId>,
}

/// `_UNPLACED`.
const UNPLACED: BlockFacts =
    BlockFacts { reach: BlockReach::Unknown, scope: BlockScope::Unknown, iteration: BlockIteration::Unknown, site: None };

fn is_command(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(tree.kind(node), Ps1::CommandInvocation { .. })
}

fn is_script_block(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(tree.kind(node), Ps1::ScriptBlock { .. })
}

fn command_name(tree: &Ps1Tree, cmd: NodeId) -> Option<NodeId> {
    match tree.kind(cmd) {
        Ps1::CommandInvocation { name, .. } => *name,
        _ => None,
    }
}

fn command_arguments(tree: &Ps1Tree, cmd: NodeId) -> &[NodeId] {
    match tree.kind(cmd) {
        Ps1::CommandInvocation { arguments, .. } => arguments,
        _ => &[],
    }
}

/// `_invoked_directly`.
fn invoked_directly(tree: &Ps1Tree, block: NodeId) -> Option<NodeId> {
    let parent = tree.parent(block)?;
    if is_command(tree, parent) && command_name(tree, parent) == Some(block) {
        return Some(parent);
    }
    None
}

/// `_handed_to_command`.
fn handed_to_command(tree: &Ps1Tree, block: NodeId) -> Option<NodeId> {
    let mut parent = tree.parent(block)?;
    if matches!(tree.kind(parent), Ps1::CommandArgument { .. }) {
        parent = tree.parent(parent)?;
    }
    if is_command(tree, parent) && command_name(tree, parent) != Some(block) {
        return Some(parent);
    }
    None
}

/// `Occurrence(node=node, role=role, key=key)`.
fn occurrence(node: NodeId, role: super::model::OccurrenceRole, key: String) -> Occurrence {
    Occurrence { node, role, key, shared_through: Vec::new() }
}

/// `_named_writes`.
fn named_writes(tree: &Ps1Tree, cmd: NodeId) -> Vec<Occurrence> {
    named_references(tree, cmd)
        .into_iter()
        .filter(|r| r.role != NameRole::Reads && r.target == NameTarget::Local)
        .map(|r| occurrence(cmd, name_role(r.role), r.key))
        .collect()
}

/// `_PER_OBJECT_PARAMETERS`.
const PER_OBJECT_PARAMETERS: [&str; 2] = ["filterscript", "process"];

/// `_selects_a_scriptblock_set`.
fn selects_a_scriptblock_set(tree: &Ps1Tree, cmd: NodeId, command: &str) -> bool {
    let wanted = data::positional_scriptblock_sets(command);
    if wanted.is_empty() {
        return false;
    }
    let table = data::parameter_sets(command);
    for &argument in command_arguments(tree, cmd) {
        let Ps1::CommandArgument { kind, name, .. } = tree.kind(argument) else { continue };
        if *kind == ArgumentKind::Positional {
            continue;
        }
        let reached: Vec<_> =
            table.iter().filter(|(parameter, _)| ast::binds_parameter(name, parameter)).map(|(_, sets)| sets).collect();
        if reached.is_empty() {
            return false;
        }
        if reached.iter().any(|sets| !sets.contains(data::EVERY_PARAMETER_SET) && sets.is_disjoint(wanted)) {
            return false;
        }
    }
    true
}

/// `binds_the_pipeline_variable`: the invocation whose input `$_` ranges over inside *block*.
pub fn binds_the_pipeline_variable(tree: &Ps1Tree, block: NodeId, shadowed: &Shadowed) -> Option<NodeId> {
    let command = handed_to_command(tree, block)?;
    let name = names_an_intact_iterating_command(tree, command, shadowed)?;
    let parameters = data::scriptblock_parameters(name);
    for parameter in PER_OBJECT_PARAMETERS {
        if parameters.contains(parameter) && ast::bound_argument_value(tree, command, parameter) == Some(block) {
            return Some(command);
        }
    }
    let positional = ast::free_positional_values(tree, command, name);
    if positional.len() == 1 && positional[0] == block && selects_a_scriptblock_set(tree, command, name) {
        return Some(command);
    }
    None
}

/// `_fills_a_scriptblock_slot`.
fn fills_a_scriptblock_slot(tree: &Ps1Tree, cmd: NodeId, block: NodeId, command: &str) -> bool {
    for parameter in data::scriptblock_parameters(command).iter() {
        if ast::bound_argument_value(tree, cmd, parameter) == Some(block) {
            return true;
        }
    }
    let positional = ast::free_positional_values(tree, cmd, command);
    !positional.is_empty() && positional[0] == block && selects_a_scriptblock_set(tree, cmd, command)
}

/// `_INVOKE_COMMAND`.
const INVOKE_COMMAND: &str = "invoke-command";

/// `block_invoke_command_runs`: the literal block an `Invoke-Command` runs where it stands, and
/// whether it runs it in a scope of its own.
pub fn block_invoke_command_runs(tree: &Ps1Tree, cmd: NodeId, shadowed: &Shadowed) -> Option<(NodeId, bool)> {
    let written = ast::get_command_name(tree, cmd)?;
    if ast::is_piped_into(tree, cmd) {
        return None;
    }
    let name = pystr::lower(&data::module_qualified_command(&written).unwrap_or(written));
    if !(name == INVOKE_COMMAND || name == "icm") || shadowed.contains(&name) || shadowed.contains(INVOKE_COMMAND) {
        return None;
    }
    let mut block: Option<NodeId> = None;
    let mut own_scope = true;
    let mut arguments = command_arguments(tree, cmd).iter().copied();
    while let Some(argument) = arguments.next() {
        let Ps1::CommandArgument { kind: ArgumentKind::Switch, name, .. } = tree.kind(argument) else { return None };
        let parameter = pystr::lower(name);
        if parameter == "-nonewscope" {
            own_scope = false;
            continue;
        }
        if parameter != "-scriptblock" || block.is_some() {
            return None;
        }
        let mut value = arguments.next();
        if let Some(v) = value {
            if let Ps1::CommandArgument { kind, value: inner, .. } = tree.kind(v) {
                if *kind != ArgumentKind::Positional {
                    return None;
                }
                value = *inner;
            }
        }
        match value {
            Some(v) if is_script_block(tree, v) => block = Some(v),
            _ => return None,
        }
    }
    block.map(|b| (b, own_scope))
}

/// `classify_block(block)`: the facts readable from where *block* sits, with no command name
/// taken over.
pub fn classify_block(tree: &Ps1Tree, block: NodeId) -> BlockFacts {
    classify_block_with(tree, block, &Shadowed::new())
}

/// `classify_block(block, shadowed)`.
pub fn classify_block_with(tree: &Ps1Tree, block: NodeId, shadowed: &Shadowed) -> BlockFacts {
    if let Some(parent) = tree.parent(block) {
        if let Ps1::FunctionDefinition { body, .. } = tree.kind(parent) {
            if *body == Some(block) {
                return BlockFacts {
                    reach: BlockReach::Function,
                    scope: BlockScope::Child,
                    iteration: BlockIteration::Unknown,
                    site: None,
                };
            }
        }
    }
    if let Some(invocation) = invoked_directly(tree, block) {
        let scope = match tree.kind(invocation) {
            Ps1::CommandInvocation { invocation_operator, .. } => match invocation_operator.as_str() {
                "." => BlockScope::Caller,
                "&" => BlockScope::Child,
                _ => BlockScope::Unknown,
            },
            _ => BlockScope::Unknown,
        };
        return BlockFacts { reach: BlockReach::Immediate, scope, iteration: BlockIteration::Once, site: Some(invocation) };
    }
    if let Some(command) = handed_to_command(tree, block) {
        if let Some(name) = names_an_intact_iterating_command(tree, command, shadowed) {
            if fills_a_scriptblock_slot(tree, command, block, name) {
                return BlockFacts {
                    reach: BlockReach::Immediate,
                    scope: BlockScope::Caller,
                    iteration: BlockIteration::Repeated,
                    site: Some(command),
                };
            }
        }
        if let Some((_, own_scope)) = block_invoke_command_runs(tree, command, shadowed) {
            return BlockFacts {
                reach: BlockReach::Immediate,
                scope: if own_scope { BlockScope::Child } else { BlockScope::Caller },
                iteration: BlockIteration::Once,
                site: Some(command),
            };
        }
        return UNPLACED;
    }
    BlockFacts { reach: BlockReach::Stored, scope: BlockScope::Unknown, iteration: BlockIteration::Unknown, site: None }
}

/// `PROVENANCE_VARIABLES`.
pub const PROVENANCE_VARIABLES: [&str; 3] = ["myinvocation", "pscommandpath", "psscriptroot"];

/// `CALL_BOUND_VARIABLES`.
pub const CALL_BOUND_VARIABLES: [&str; 4] = ["args", "input", "psboundparameters", "pscmdlet"];

/// `_INVOCATION_VARIABLES`.
const INVOCATION_VARIABLES: [&str; 7] =
    ["myinvocation", "pscommandpath", "psscriptroot", "args", "input", "psboundparameters", "pscmdlet"];

/// `_NAMES_OF_THE_OWN_SCOPE`.
fn names_the_own_scope(scope: ScopeModifier) -> bool {
    matches!(scope, ScopeModifier::None | ScopeModifier::Local | ScopeModifier::Private | ScopeModifier::Variable)
}

/// `_READS_OF_THE_OWN_SCOPE_ONLY`.
fn reads_the_own_scope_only(scope: ScopeModifier) -> bool {
    matches!(scope, ScopeModifier::Local | ScopeModifier::Private)
}

/// `_SCOPED_STATE_COMMANDS`.
const SCOPED_STATE_COMMANDS: [&str; 5] = ["import-localizeddata", "import-module", "new-module", "new-psdrive", "set-strictmode"];

/// `_SCOPE_NAMING_QUALIFIERS`.
fn names_a_scope(scope: ScopeModifier) -> bool {
    matches!(scope, ScopeModifier::Env | ScopeModifier::Global | ScopeModifier::Script)
}

/// `runs_alike_in_the_scope_around_it`: whether the statements of *code* do the same standing in
/// the code that runs it. *aliases* maps each alias of the script to the command it names
/// (`Ps1CommandModel.alias_targets`). Takes the tree mutably because `_called_as` copies a call
/// into it (the copy is never attached).
pub fn runs_alike_in_the_scope_around_it(
    tree: &mut Ps1Tree,
    code: NodeId,
    aliases: &IndexMap<String, Option<String>>,
    own_scope: bool,
) -> bool {
    if ast::get_param_block(tree, code).is_some() || !ast::get_named_blocks(tree, code).is_empty() {
        return false;
    }
    let mut stack: Vec<NodeId> = tree.kind(code).body_list().map(|b| b.to_vec()).unwrap_or_default();
    while let Some(node) = stack.pop() {
        tree.children_into(node, &mut stack);
        if !does_the_same_outside_its_block(tree, node, own_scope) {
            return false;
        }
        if !is_command(tree, node) {
            continue;
        }
        let alias = ast::normalize_command_name(&ast::get_command_name(tree, node).unwrap_or_default());
        let Some(target) = aliases.get(&alias) else { continue };
        let Some(target) = target.clone() else { return false };
        let copy = called_as(tree, node, &target);
        if !does_the_same_outside_its_block(tree, copy, own_scope) {
            return false;
        }
    }
    true
}

/// `_does_the_same_outside_its_block`.
fn does_the_same_outside_its_block(tree: &Ps1Tree, node: NodeId, own_scope: bool) -> bool {
    let kind = tree.kind(node);
    if matches!(
        kind,
        Ps1::ReturnStatement { .. }
            | Ps1::TrapStatement { .. }
            | Ps1::FunctionDefinition { .. }
            | Ps1::ClassDefinition { .. }
            | Ps1::EnumDefinition { .. }
    ) {
        return false;
    }
    if reads_one_of(tree, node, &INVOCATION_VARIABLES) {
        return false;
    }
    if own_scope && unreadable_name_target(tree, node).is_some() {
        return false;
    }
    if own_scope {
        if let Ps1::DataSection { name, .. } = kind {
            if !name.is_empty() {
                return false;
            }
        }
    }
    if let Ps1::Variable { scope, .. } = kind {
        if own_scope && reads_the_own_scope_only(*scope) {
            return false;
        }
        return !(own_scope && is_write_occurrence(tree, node) && !names_a_scope(*scope));
    }
    if own_scope && fills_the_match_table(tree, node) {
        return false;
    }
    if !matches!(kind, Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. }) {
        return true;
    }
    if writes_nobody_can_attribute(tree, node) {
        return false;
    }
    if own_scope && named_references(tree, node).iter().any(counts_from_its_own_scope) {
        return false;
    }
    let Ps1::CommandInvocation { name: written, .. } = kind else { return true };
    let name = ast::resolve_command_name(tree, node);
    if name.is_none() && !written.is_some_and(|n| is_script_block(tree, n)) {
        return false;
    }
    if runs_code_in_the_calling_scope(tree, node, name.as_deref()) {
        return false;
    }
    if !own_scope {
        return true;
    }
    if name.as_deref().is_some_and(|n| SCOPED_STATE_COMMANDS.contains(&n)) || may_touch_identity_provider(tree, node) {
        return false;
    }
    if let Some(n) = name.as_deref() {
        if command_role(n) == WorldRole::Identity {
            return false;
        }
    }
    !runs_a_block_it_is_handed(tree, node)
}

/// `_called_as`: a copy of *cmd* that calls the command *name*, standing where *cmd* does but not
/// held by the tree.
fn called_as(tree: &mut Ps1Tree, cmd: NodeId, name: &str) -> NodeId {
    let copy = tree.clone_node(cmd);
    let literal = tree.add(Ps1::StringLiteral { value: name.to_string(), raw: Some(name.to_string()) });
    if let Ps1::CommandInvocation { name: slot, .. } = tree.kind_mut(copy) {
        *slot = Some(literal);
    }
    tree.node_mut(literal).parent = Some(copy);
    let parent = tree.parent(cmd);
    tree.node_mut(copy).parent = parent;
    copy
}

/// `reads_one_of`: whether *node* itself reads one of *names* (lowercased) from the scope it runs
/// in.
pub fn reads_one_of(tree: &Ps1Tree, node: NodeId, names: &[&str]) -> bool {
    let kind = tree.kind(node);
    if !matches!(kind, Ps1::Variable { .. } | Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. }) {
        return false;
    }
    if reads_unreadable_name(tree, node) {
        return true;
    }
    if let Ps1::Variable { name, scope, .. } = kind {
        return names_the_own_scope(*scope) && names.contains(&pystr::lower(name).as_str());
    }
    named_references(tree, node).iter().any(|r| names.contains(&r.key.as_str()))
}

/// `_fills_the_match_table`.
fn fills_the_match_table(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Ps1::BinaryExpression { operator, .. } => ast::MATCH_OPERATORS.contains(&pystr::lower(operator).as_str()),
        Ps1::SwitchStatement { regex, .. } => *regex,
        _ => false,
    }
}

/// `_counts_from_its_own_scope`.
fn counts_from_its_own_scope(reference: &NamedReference) -> bool {
    if reference.target == NameTarget::Unreadable {
        return true;
    }
    reference.target == NameTarget::Local && reference.role != NameRole::Reads
}

/// `_runs_a_block_it_is_handed`.
fn runs_a_block_it_is_handed(tree: &Ps1Tree, cmd: NodeId) -> bool {
    if names_an_intact_iterating_command(tree, cmd, &Shadowed::new()).is_none() {
        return false;
    }
    for &argument in command_arguments(tree, cmd) {
        let value = match tree.kind(argument) {
            Ps1::CommandArgument { value, .. } => *value,
            _ => Some(argument),
        };
        if let Some(v) = value {
            if !matches!(tree.kind(v), Ps1::ScriptBlock { .. } | Ps1::StringLiteral { .. }) {
                return true;
            }
        }
    }
    false
}

/// `Ps1BlockModel`: where each script block of one root runs.
pub struct BlockModel {
    pub root: NodeId,
    shadowed: Shadowed,
    facts: RefCell<HashMap<NodeId, BlockFacts>>,
    caller_writes: RefCell<HashMap<NodeId, Rc<Vec<Occurrence>>>>,
    caller_unattributable: RefCell<HashMap<NodeId, bool>>,
}

impl BlockModel {
    pub fn new(root: NodeId, shadowed: Shadowed) -> BlockModel {
        BlockModel {
            root,
            shadowed,
            facts: RefCell::new(HashMap::new()),
            caller_writes: RefCell::new(HashMap::new()),
            caller_unattributable: RefCell::new(HashMap::new()),
        }
    }

    /// `facts`.
    pub fn facts(&self, tree: &Ps1Tree, block: NodeId) -> BlockFacts {
        if let Some(&found) = self.facts.borrow().get(&block) {
            return found;
        }
        let found = classify_block_with(tree, block, &self.shadowed);
        self.facts.borrow_mut().insert(block, found);
        found
    }

    /// `may_write_caller_scope`.
    pub fn may_write_caller_scope(&self, tree: &Ps1Tree, block: NodeId) -> bool {
        self.facts(tree, block).scope != BlockScope::Child
    }

    /// `writes_reaching_caller`: the write occurrences inside *block* that land in the scope of
    /// whatever runs it.
    pub fn writes_reaching_caller(&self, tree: &Ps1Tree, block: NodeId) -> Rc<Vec<Occurrence>> {
        if let Some(found) = self.caller_writes.borrow().get(&block) {
            return found.clone();
        }
        let found = if !self.may_write_caller_scope(tree, block) { Vec::new() } else { self.collect_writes(tree, block) };
        let found = Rc::new(found);
        self.caller_writes.borrow_mut().insert(block, found.clone());
        found
    }

    /// `unattributable_writes_reaching_caller`.
    pub fn unattributable_writes_reaching_caller(&self, tree: &Ps1Tree, block: NodeId) -> bool {
        if let Some(&found) = self.caller_unattributable.borrow().get(&block) {
            return found;
        }
        let found = self.may_write_caller_scope(tree, block) && self.runs_unattributable_write(tree, block);
        self.caller_unattributable.borrow_mut().insert(block, found);
        found
    }

    /// `_runs_unattributable_write`.
    fn runs_unattributable_write(&self, tree: &Ps1Tree, block: NodeId) -> bool {
        let mut stack = tree.children(block);
        while let Some(node) = stack.pop() {
            if is_script_block(tree, node) {
                if self.unattributable_writes_reaching_caller(tree, node) {
                    return true;
                }
                continue;
            }
            if writes_nobody_can_attribute(tree, node) {
                return true;
            }
            tree.children_into(node, &mut stack);
        }
        false
    }

    /// `_collect_writes`.
    fn collect_writes(&self, tree: &Ps1Tree, block: NodeId) -> Vec<Occurrence> {
        let mut out = Vec::new();
        let mut stack = tree.children(block);
        while let Some(node) = stack.pop() {
            match tree.kind(node) {
                Ps1::ScriptBlock { .. } => {
                    out.extend(self.writes_reaching_caller(tree, node).iter().cloned());
                    continue;
                }
                Ps1::Variable { scope, .. } => {
                    if names_the_own_scope(*scope) && is_write_occurrence(tree, node) {
                        out.push(occurrence(node, occurrence_role(tree, node), ast::binding_key(tree, node)));
                    }
                }
                Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. } => out.extend(named_writes(tree, node)),
                _ => {}
            }
            tree.children_into(node, &mut stack);
        }
        out
    }

    /// `body_site`: the element that runs *owner*, and whether it runs it more than once.
    pub fn body_site(&self, tree: &Ps1Tree, owner: NodeId) -> Option<(NodeId, bool)> {
        if !is_script_block(tree, owner) {
            return None;
        }
        let facts = self.facts(tree, owner);
        let site = facts.site?;
        Some((site, facts.iteration == BlockIteration::Repeated))
    }
}

/// `build_block_model`.
pub fn build_block_model(root: NodeId, shadowed: Shadowed) -> BlockModel {
    BlockModel::new(root, shadowed)
}
