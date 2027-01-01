//! The listings of the session a script can read: a port of
//! `refinery.lib.scripts.ps1.analysis.listing`.
//!
//! Names follow the reference with the `Ps1` prefix dropped (`Ps1CommandSelection` is
//! [`CommandSelection`], `Ps1Listed` is [`Listed`], ...). Deviations:
//!
//! - The `cache` argument of `command_listing_holds_at`, `member_listing_holds_at` and
//!   `variable_listing_holds_at` is replaced by the models they read off it: the
//!   [`WorldReach`], and the [`VariableTableWrites`] with the [`VariableFlow`].
//! - `variable_table_writes(root, write_sites)` takes the keys of `write_sites`.
//! - A `frozenset[str]` is an `IndexSet<String>`; only membership and the one element of a
//!   singleton are ever read, so its order is not observable.
//! - Nothing here recurses deeper than the parser nests parentheses, so no frames are counted.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::analysis::cfg::Flow;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::{
    abbreviated_parameter, is_assignable_to, is_enumerable, member_listing, resolve_type, value_parameters, MemberView,
    ENGINE_COMMAND_NAMES, EVENT_ACTION_VARIABLES, KNOWN_CMDLET_NAMES, KNOWN_COMMAND_NAMES, MODULELESS_ALIASES, PROGRAM_EXTENSIONS,
    RUNTIME_VARIABLES, SESSION_VARIABLES,
};
use crate::scripts::ps1::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree};
use crate::scripts::ps1::patterns::{is_wildcard_pattern, literal_name, wildcard_may_end_with, wildcard_regex};

use super::dataflow::{FlowGraphs, ObservedWrite, VariableFlow};
use super::values::{is_pipeline_variable, resolve_expression_type, VariableTyping};
use super::worldflow::WorldReach;

#[allow(dead_code)]
mod unicase {
    include!("../data/unicase.rs");
}

/// `str.casefold`.
pub(crate) fn casefold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let code = pystr::ord(c);
        match unicase::CASEFOLD.binary_search_by_key(&code, |&(k, _)| k) {
            Ok(i) => out.push_str(unicase::CASEFOLD[i].1),
            Err(_) => out.push(c),
        }
    }
    out
}

const GET_COMMAND: &str = "get-command";
const GET_MEMBER: &str = "get-member";
const WHERE_OBJECT: &str = "where-object";

/// `_EVENT_SUBSCRIBERS`.
const EVENT_SUBSCRIBERS: [&str; 4] =
    ["register-cimindicationevent", "register-engineevent", "register-objectevent", "register-wmievent"];

/// `_LIKE_OPERATORS`: the comparisons of a name narrowing, mapped to whether each compares case.
fn like_operator(operator: &str) -> Option<bool> {
    match operator {
        "-like" | "-ilike" => Some(false),
        "-clike" => Some(true),
        _ => None,
    }
}

/// `_NARROWED_MEMBERS`.
const NARROWED_MEMBERS: [&str; 1] = ["name"];

/// `Ps1CommandSelection`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CommandSelection {
    pub name: Option<String>,
    pub pattern: bool,
    pub shaped: bool,
    pub cmdlets_only: bool,
}

impl CommandSelection {
    fn new(name: Option<String>, pattern: bool) -> CommandSelection {
        CommandSelection { name, pattern, shaped: false, cmdlets_only: false }
    }

    fn cmdlets(name: String, pattern: bool) -> CommandSelection {
        CommandSelection { name: Some(name), pattern, shaped: false, cmdlets_only: true }
    }
}

/// `Ps1NameNarrowing`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameNarrowing {
    pub pattern: String,
    pub case_sensitive: bool,
}

/// `Ps1MemberSelection`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberSelection {
    pub type_name: String,
    pub view: MemberView,
}

/// `Ps1Listed`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Listed {
    pub names: IndexSet<String>,
    pub patterns: Vec<String>,
    pub every: bool,
}

impl Listed {
    /// `Ps1Listed(every=True)`.
    pub fn every() -> Listed {
        Listed { every: true, ..Listed::default() }
    }

    /// `Ps1Listed(names=frozenset(names))`.
    pub fn of_names(names: impl IntoIterator<Item = String>) -> Listed {
        Listed { names: names.into_iter().collect(), ..Listed::default() }
    }

    /// `Ps1Listed(patterns=patterns)`.
    pub fn of_patterns(patterns: Vec<String>) -> Listed {
        Listed { patterns, ..Listed::default() }
    }

    /// `holds`: whether the command keyed *key* may be among what the lookup lists.
    pub fn holds(&self, key: &str) -> bool {
        if self.every || self.names.contains(key) {
            return true;
        }
        for pattern in &self.patterns {
            match wildcard_regex(pattern, false) {
                None => return true,
                Some(regex) if regex.is_match(key) => return true,
                _ => {}
            }
        }
        false
    }
}

fn command_arguments(tree: &Ps1Tree, cmd: NodeId) -> &[NodeId] {
    match tree.kind(cmd) {
        Ps1::CommandInvocation { arguments, .. } => arguments,
        _ => &[],
    }
}

/// `get_command_selection`.
pub fn get_command_selection(tree: &Ps1Tree, invocation: NodeId) -> Option<CommandSelection> {
    if ast::is_piped_into(tree, invocation) {
        return None;
    }
    let mut name: Option<String> = None;
    let mut named = false;
    let mut shaped = false;
    let mut expecting: Option<String> = None;
    for &argument in command_arguments(tree, invocation) {
        let Ps1::CommandArgument { kind, name: written, value } = tree.kind(argument) else {
            return None;
        };
        let value = *value;
        if let Some(v) = value {
            if matches!(tree.kind(v), Ps1::Variable { splatted: true, .. }) {
                return None;
            }
        }
        if *kind == ArgumentKind::Positional {
            if expecting.is_none() || expecting.as_deref() == Some("Name") {
                if named {
                    return None;
                }
                let text = ast::string_value_ref(tree, value)?;
                name = Some(text);
                named = true;
            }
            expecting = None;
            continue;
        }
        if expecting.is_some() {
            return None;
        }
        let parameter = abbreviated_parameter(GET_COMMAND, written)?;
        if parameter == "Name" {
            if named {
                return None;
            }
            if *kind == ArgumentKind::Named {
                let text = ast::string_value_ref(tree, value)?;
                name = Some(text);
                named = true;
            } else {
                expecting = Some(parameter);
            }
            continue;
        }
        shaped = true;
        if *kind == ArgumentKind::Switch && value_parameters(GET_COMMAND).contains(&pystr::lower(&parameter)) {
            expecting = Some(parameter);
        }
    }
    if expecting.is_some() {
        return None;
    }
    let pattern = name.as_deref().is_some_and(is_wildcard_pattern);
    Some(CommandSelection { name, pattern, shaped, cmdlets_only: false })
}

/// `_as_boolean`.
fn as_boolean(tree: &Ps1Tree, node: Option<NodeId>) -> Option<bool> {
    if ast::is_builtin_variable_in(tree, node, &["true"]) {
        return Some(true);
    }
    if ast::is_builtin_variable_in(tree, node, &["false"]) {
        return Some(false);
    }
    if let Some(n) = node {
        if let Ps1::IntegerLiteral { raw, .. } = tree.kind(n) {
            // `int(node.raw) != 0 if node.raw.isdigit() else None`; the lexer spells an integer
            // literal in ASCII digits, so `isdigit` and `int` agree.
            if raw.is_empty() || !raw.chars().all(pystr::is_digit) {
                return None;
            }
            let digits = crate::scripts::base::pynum::decimal_digits(raw)?;
            return Some(digits.bytes().any(|b| b != b'0'));
        }
    }
    let text = ast::string_value_ref(tree, node)?;
    Some(!text.is_empty())
}

/// `lookup_selection`.
pub fn lookup_selection(tree: &Ps1Tree, call: NodeId) -> Option<CommandSelection> {
    let Ps1::InvokeMember { object, arguments, .. } = tree.kind(call) else {
        return None;
    };
    let mut method = pystr::lower(&ast::get_member_name(tree, call)?);
    if method == "invoke" {
        let receiver = (*object)?;
        if !matches!(tree.kind(receiver), Ps1::MemberAccess { .. }) {
            return None;
        }
        method = pystr::lower(&ast::get_member_name(tree, receiver)?);
    }
    if arguments.is_empty() {
        return None;
    }
    let name = ast::string_value_ref(tree, Some(arguments[0]))?;
    if method == "getcommandname" {
        if arguments.len() != 3 {
            return None;
        }
        let pattern = as_boolean(tree, Some(arguments[1]))?;
        as_boolean(tree, Some(arguments[2]))?;
        return Some(CommandSelection::new(Some(name), pattern));
    }
    if method == "getcmdlets" && arguments.len() == 1 {
        return Some(CommandSelection::cmdlets(name, true));
    }
    if method == "getcmdlet" && arguments.len() == 1 {
        return Some(CommandSelection::cmdlets(name, false));
    }
    if method == "getcommand" && arguments.len() == 2 {
        let kind = pystr::lower(&command_types_member(tree, arguments[1])?);
        if kind == "all" {
            return Some(CommandSelection::new(Some(name), false));
        }
        if kind == "cmdlet" {
            return Some(CommandSelection::cmdlets(name, false));
        }
    }
    None
}

/// `_COMMAND_TYPES`.
const COMMAND_TYPES: &str = "system.management.automation.commandtypes";

/// `_command_types_member`.
fn command_types_member(tree: &Ps1Tree, node: NodeId) -> Option<String> {
    if let Some(text) = ast::string_value_ref(tree, Some(node)) {
        return Some(text);
    }
    let Ps1::MemberAccess { object, access: AccessKind::Static, .. } = tree.kind(node) else {
        return None;
    };
    let Ps1::TypeExpression { name } = tree.kind((*object)?) else {
        return None;
    };
    let resolved = resolve_type(name.as_str())?;
    if pystr::lower(&resolved.definition()) != COMMAND_TYPES {
        return None;
    }
    ast::get_member_name(tree, node)
}

/// `name_narrowing`.
pub fn name_narrowing(tree: &Ps1Tree, element: NodeId) -> Option<NameNarrowing> {
    let invocation = match tree.kind(element) {
        Ps1::PipelineElement { expression, .. } => (*expression)?,
        _ => element,
    };
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(invocation) else {
        return None;
    };
    if ast::resolve_command_name(tree, invocation).as_deref() != Some(WHERE_OBJECT) || arguments.len() != 1 {
        return None;
    }
    let mut argument = Some(arguments[0]);
    if let Ps1::CommandArgument { kind, value, .. } = tree.kind(arguments[0]) {
        if *kind != ArgumentKind::Positional {
            return None;
        }
        argument = *value;
    }
    let Ps1::ScriptBlock { body, .. } = tree.kind(argument?) else {
        return None;
    };
    if body.len() != 1 {
        return None;
    }
    let expression = match tree.kind(body[0]) {
        Ps1::ExpressionStatement { expression } => *expression,
        Ps1::Pipeline { elements } if elements.len() == 1 => match tree.kind(elements[0]) {
            Ps1::PipelineElement { expression, .. } => *expression,
            _ => None,
        },
        _ => return None,
    };
    let Ps1::BinaryExpression { left, operator, right } = tree.kind(expression?) else {
        return None;
    };
    let case_sensitive = like_operator(&pystr::lower(operator))?;
    let left = (*left)?;
    let Ps1::MemberAccess { object, access: AccessKind::Instance, .. } = tree.kind(left) else {
        return None;
    };
    if !object.is_some_and(|o| is_pipeline_variable(tree, o)) {
        return None;
    }
    let member = ast::get_member_name(tree, left)?;
    if !NARROWED_MEMBERS.contains(&pystr::lower(&member).as_str()) {
        return None;
    }
    let pattern = ast::string_value_ref(tree, *right)?;
    Some(NameNarrowing { pattern, case_sensitive })
}

/// `_psobject_view`.
fn psobject_view(tree: &Ps1Tree, expression: NodeId) -> Option<(NodeId, MemberView)> {
    let Ps1::MemberAccess { object, .. } = tree.kind(expression) else {
        return None;
    };
    let leaf = ast::get_member_name(tree, expression);
    let view = match leaf.map(|l| pystr::lower(&l)).as_deref() {
        Some("methods") => Some(MemberView::Methods),
        Some("properties") => Some(MemberView::Properties),
        _ => None,
    };
    let view = view?;
    let inner = (*object)?;
    let Ps1::MemberAccess { object: Some(value), .. } = tree.kind(inner) else {
        return None;
    };
    let psobject = ast::get_member_name(tree, inner)?;
    if pystr::lower(&psobject) != "psobject" {
        return None;
    }
    Some((*value, view))
}

/// `_get_member_view`.
fn get_member_view(tree: &Ps1Tree, invocation: NodeId) -> Option<MemberView> {
    let is_static = ast::switch_setting(tree, invocation, "static")?;
    let mut view: Option<MemberView> = None;
    let mut expecting = false;
    for &argument in command_arguments(tree, invocation) {
        let Ps1::CommandArgument { kind, name, value } = tree.kind(argument) else {
            return None;
        };
        if *kind == ArgumentKind::Positional {
            if !expecting {
                return None;
            }
            expecting = false;
            view = Some(member_type_view(tree, *value)?);
            continue;
        }
        if expecting {
            return None;
        }
        let parameter = abbreviated_parameter(GET_MEMBER, name);
        if parameter.as_deref() == Some("Static") {
            continue;
        }
        if parameter.as_deref() != Some("MemberType") {
            return None;
        }
        if *kind == ArgumentKind::Named {
            view = Some(member_type_view(tree, *value)?);
        } else {
            expecting = true;
        }
    }
    if expecting {
        return None;
    }
    if is_static {
        return if view.is_some() { None } else { Some(MemberView::Static) };
    }
    Some(view.unwrap_or(MemberView::Instance))
}

/// `_member_type_view`.
fn member_type_view(tree: &Ps1Tree, value: Option<NodeId>) -> Option<MemberView> {
    let text = ast::string_value_ref(tree, value)?;
    match pystr::lower(&text).as_str() {
        "method" => Some(MemberView::Method),
        "property" => Some(MemberView::Property),
        _ => None,
    }
}

/// `_member_listing`: the value listed, the view, and the `Get-Member` invocation where one lists.
fn member_listing_of(tree: &Ps1Tree, stages: &[NodeId]) -> Option<(NodeId, MemberView, Option<NodeId>)> {
    if stages.len() == 1 {
        let stage = stages[0];
        let expression = match tree.kind(stage) {
            Ps1::PipelineElement { expression, .. } => (*expression)?,
            _ => stage,
        };
        let inner = ast::unwrap_parens(tree, expression);
        if let Ps1::Pipeline { elements } = tree.kind(inner) {
            return member_listing_of(tree, elements);
        }
        let (value, view) = psobject_view(tree, expression)?;
        return Some((value, view, None));
    }
    if stages.len() != 2 {
        return None;
    }
    let (source, lister) = (stages[0], stages[1]);
    let Ps1::PipelineElement { expression: source_expression, .. } = tree.kind(source) else {
        return None;
    };
    let Ps1::PipelineElement { expression: invocation, .. } = tree.kind(lister) else {
        return None;
    };
    let invocation = (*invocation)?;
    if !matches!(tree.kind(invocation), Ps1::CommandInvocation { .. })
        || ast::resolve_command_name(tree, invocation).as_deref() != Some(GET_MEMBER)
    {
        return None;
    }
    let view = get_member_view(tree, invocation)?;
    let value = (*source_expression)?;
    Some((value, view, Some(invocation)))
}

/// `member_selection`.
pub fn member_selection(tree: &Ps1Tree, stages: &[NodeId], type_of_variable: Option<VariableTyping>) -> Option<MemberSelection> {
    let (value, view, _) = member_listing_of(tree, stages)?;
    typed_selection(tree, value, view, type_of_variable)
}

/// `_typed_selection`.
fn typed_selection(tree: &Ps1Tree, value: NodeId, view: MemberView, type_of_variable: Option<VariableTyping>) -> Option<MemberSelection> {
    let inner = ast::unwrap_parens(tree, value);
    if matches!(tree.kind(inner), Ps1::TypeExpression { .. }) && view != MemberView::Static {
        return None;
    }
    if !tree.kind(value).is_expression() {
        return None;
    }
    let found = resolve_expression_type(tree, value, type_of_variable)?;
    let type_name = found.to_string();
    if is_enumerable(type_name.as_str()) != Some(false)
        && is_assignable_to(type_name.as_str(), "System.Collections.IDictionary") != Some(true)
    {
        return None;
    }
    member_listing(type_name.as_str(), view)?;
    Some(MemberSelection { type_name, view })
}

/// `_the_one_match`.
fn the_one_match<'a>(names: impl IntoIterator<Item = &'a String>, pattern: &str, case_sensitive: bool) -> Option<String> {
    let regex = wildcard_regex(pattern, case_sensitive)?;
    let mut matches = names.into_iter().filter(|name| regex.is_match(name));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first.clone())
}

/// `_by_folded_name`.
fn by_folded_name(names: &IndexSet<String>) -> HashMap<String, Vec<String>> {
    let mut found: HashMap<String, Vec<String>> = HashMap::new();
    for name in names {
        found.entry(casefold(name)).or_default().push(name.clone());
    }
    found
}

/// `_LISTED_BY_NAME`, indexed by `cmdlets_only`.
static LISTED_BY_NAME: LazyLock<[HashMap<String, Vec<String>>; 2]> =
    LazyLock::new(|| [by_folded_name(&KNOWN_COMMAND_NAMES), by_folded_name(&KNOWN_CMDLET_NAMES)]);

/// `_LISTED_WITHOUT_A_NAME`, indexed by `cmdlets_only`.
static LISTED_WITHOUT_A_NAME: LazyLock<[Vec<String>; 2]> = LazyLock::new(|| {
    let without = |names: &IndexSet<String>| names.iter().filter(|n| !MODULELESS_ALIASES.contains(*n)).cloned().collect();
    [without(&KNOWN_COMMAND_NAMES), without(&KNOWN_CMDLET_NAMES)]
});

/// `listed_command`.
pub fn listed_command(selection: &CommandSelection, narrowing: Option<&NameNarrowing>) -> Option<String> {
    if selection.shaped {
        return None;
    }
    let candidates: &IndexSet<String> = if selection.cmdlets_only { &KNOWN_CMDLET_NAMES } else { &KNOWN_COMMAND_NAMES };
    let index = selection.cmdlets_only as usize;
    let mut listed: Vec<String> = match &selection.name {
        None => {
            narrowing?;
            LISTED_WITHOUT_A_NAME[index].clone()
        }
        Some(name) if !selection.pattern => {
            let literal = if is_wildcard_pattern(name) { Some(name.clone()) } else { literal_name(name) };
            let found = LISTED_BY_NAME[index].get(&casefold(literal.as_deref().unwrap_or(""))).cloned().unwrap_or_default();
            if found.len() != 1 {
                return None;
            }
            if narrowing.is_none() {
                return found.into_iter().next();
            }
            found
        }
        Some(name) => {
            if !selection.cmdlets_only && PROGRAM_EXTENSIONS.iter().any(|extension| wildcard_may_end_with(name, extension)) {
                return None;
            }
            let regex = wildcard_regex(name, false)?;
            candidates.iter().filter(|c| regex.is_match(c)).cloned().collect()
        }
    };
    if let Some(narrowing) = narrowing {
        let regex = wildcard_regex(&narrowing.pattern, narrowing.case_sensitive)?;
        listed.retain(|c| regex.is_match(c));
    }
    if listed.len() != 1 {
        return None;
    }
    let found_name = listed.pop().unwrap();
    if (selection.pattern || selection.name.is_none()) && !ENGINE_COMMAND_NAMES.contains(&found_name) {
        return None;
    }
    Some(found_name)
}

/// `listed_member`.
pub fn listed_member(selection: &MemberSelection, narrowing: &NameNarrowing) -> Option<String> {
    let names = member_listing(selection.type_name.as_str(), selection.view)?;
    the_one_match(names.iter(), &narrowing.pattern, narrowing.case_sensitive)
}

/// `listed_variable`.
pub fn listed_variable(pattern: &str) -> Option<String> {
    let regex = wildcard_regex(pattern, false)?;
    if RUNTIME_VARIABLES.iter().any(|name| regex.is_match(name)) {
        return None;
    }
    the_one_match(SESSION_VARIABLES.iter(), pattern, false)
}

/// `lookup_may_raise`.
pub fn lookup_may_raise(selection: &CommandSelection) -> bool {
    if selection.shaped {
        return true;
    }
    let Some(name) = &selection.name else {
        return false;
    };
    if !selection.pattern {
        return true;
    }
    wildcard_regex(name, false).is_none()
}

/// `functions_listed`.
pub fn functions_listed(selection: Option<&CommandSelection>, narrowing: Option<&NameNarrowing>) -> Listed {
    if selection.is_some_and(|s| s.cmdlets_only) {
        return Listed::default();
    }
    let name = selection.and_then(|s| s.name.as_ref());
    let (Some(selection), Some(name)) = (selection, name) else {
        if let Some(narrowing) = narrowing {
            return Listed::of_patterns(vec![narrowing.pattern.clone()]);
        }
        return Listed::every();
    };
    if !selection.pattern {
        let literal = if is_wildcard_pattern(name) { Some(name.clone()) } else { literal_name(name) };
        let spelled = match literal {
            Some(l) if !l.is_empty() => l,
            _ => name.clone(),
        };
        return Listed::of_names([ast::normalize_command_name(&spelled)]);
    }
    Listed::of_patterns(vec![name.clone()])
}

/// `command_listing_holds_at`, reading the world reach the cache of the reference holds.
pub fn command_listing_holds_at<S: AsRef<str>>(tree: &Ps1Tree, node: NodeId, patterns: &[S], reach: &WorldReach) -> bool {
    if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) && !reach.may_trust_invocation(tree, node) {
        return false;
    }
    reach.may_read_the_command_table_at(tree, node, patterns)
}

/// `member_listing_holds_at`, reading the world reach the cache of the reference holds.
pub fn member_listing_holds_at(tree: &Ps1Tree, pipeline: NodeId, reach: &WorldReach) -> bool {
    let Ps1::Pipeline { elements } = tree.kind(pipeline) else {
        return false;
    };
    let stages = &elements[..elements.len().saturating_sub(1)];
    let Some((_, _, lister)) = member_listing_of(tree, stages) else {
        return false;
    };
    if let Some(lister) = lister {
        if !reach.may_trust_invocation(tree, lister) {
            return false;
        }
    }
    reach.closed_at(tree, pipeline)
}

/// `Ps1VariableTableWrites`.
pub struct VariableTableWrites {
    keys: IndexMap<String, String>,
    matched: RefCell<HashMap<String, Vec<String>>>,
    pub subscribes_an_event_action: bool,
}

impl VariableTableWrites {
    pub fn new(keys: IndexMap<String, String>, subscribes_an_event_action: bool) -> VariableTableWrites {
        VariableTableWrites { keys, matched: RefCell::new(HashMap::new()), subscribes_an_event_action }
    }

    /// `matching`: the keys of the written names *pattern* matches.
    pub fn matching(&self, pattern: &str) -> Vec<String> {
        if let Some(found) = self.matched.borrow().get(pattern) {
            return found.clone();
        }
        let matched: Vec<String> = match wildcard_regex(pattern, false) {
            None => Vec::new(),
            Some(regex) => self.keys.iter().filter(|(name, _)| regex.is_match(name)).map(|(_, key)| key.clone()).collect(),
        };
        self.matched.borrow_mut().insert(pattern.to_string(), matched.clone());
        matched
    }
}

/// `variable_table_writes`: over the keys of `Ps1SemanticModel.write_sites`.
pub fn variable_table_writes<S: AsRef<str>>(tree: &Ps1Tree, root: NodeId, write_site_keys: impl IntoIterator<Item = S>) -> VariableTableWrites {
    let mut keys: IndexMap<String, String> = IndexMap::new();
    for key in write_site_keys {
        let key = key.as_ref();
        if let Some(name) = ast::variable_table_name(key) {
            keys.insert(name, key.to_string());
        }
    }
    let subscribes = tree.walk(root).into_iter().any(|node| {
        matches!(tree.kind(node), Ps1::CommandInvocation { .. })
            && ast::resolve_command_name(tree, node).is_some_and(|name| EVENT_SUBSCRIBERS.contains(&name.as_str()))
    });
    VariableTableWrites::new(keys, subscribes)
}

/// `_session_keys_matching`.
fn session_keys_matching(pattern: &str) -> HashSet<String> {
    match wildcard_regex(pattern, false) {
        None => HashSet::new(),
        Some(regex) => SESSION_VARIABLES.iter().filter(|name| regex.is_match(name)).map(|name| pystr::lower(name)).collect(),
    }
}

/// `_matches_an_event_action_variable`.
fn matches_an_event_action_variable(pattern: &str) -> bool {
    wildcard_regex(pattern, false).is_some_and(|regex| EVENT_ACTION_VARIABLES.iter().any(|name| regex.is_match(name)))
}

/// `variable_listing_holds_at`, reading the two models the cache of the reference holds.
pub fn variable_listing_holds_at<F: Flow<Ps1> + FlowGraphs>(
    tree: &Ps1Tree,
    pattern: &str,
    site: NodeId,
    writes: &VariableTableWrites,
    flow: &VariableFlow<F>,
) -> bool {
    if wildcard_regex(pattern, false).is_none() {
        return false;
    }
    if writes.subscribes_an_event_action && matches_an_event_action_variable(pattern) {
        return false;
    }
    let written = writes.matching(pattern);
    if written.is_empty() {
        if !flow.has_unattributable_writes(tree) {
            return true;
        }
        return !flow.unattributable_write_may_precede(tree, site);
    }
    let mut keys = session_keys_matching(pattern);
    keys.extend(written);
    keys.insert(pystr::lower(pattern));
    keys.iter().all(|key| flow.write_observed_at(tree, key, site) == ObservedWrite::Nothing)
}
