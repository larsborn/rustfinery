//! The listing folds: a port of `refinery.lib.scripts.ps1.deobfuscation.wildcards`.
//!
//! Each fold replaces a lookup of the session (`Get-Command`, the lookups of
//! `$ExecutionContext.InvokeCommand`, `Get-Member`, `Get-Variable`, the `Variable:` drive) by the one
//! name it yields, where the session lists exactly that one name wherever the lookup runs.
//!
//! Public API: [`WildcardResolution`] (`Ps1WildcardResolution`) and [`spec`].
//!
//! `_HeldModels` is [`HeldModels`]: the slots of a pinned cache one walk reads across its own
//! rewrites, renewed through [`ModelCache::renew`] once a rewrite that may tell them more stands
//! in the tree. Slot names are those of the Rust cache (`world_reach`, not `_world_reach`).

use std::collections::BTreeSet;

use crate::scripts::base::{generic_visit, pystr, ModelCache, NodeId, Shared, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Ps1ModelCache};
use crate::scripts::ps1::analysis::environment::takes_a_read_the_environment_owns;
use crate::scripts::ps1::analysis::listing::{
    casefold, command_listing_holds_at, get_command_selection, listed_command, listed_member, listed_variable,
    lookup_selection, member_listing_holds_at, member_selection, name_narrowing, variable_listing_holds_at,
};
use crate::scripts::ps1::analysis::values::{make_string_literal, resolve_expression_type};
use crate::scripts::ps1::ast::{
    argument_text, bound_argument_value, free_positional_values, get_member_name, is_piped_into, resolve_command_name,
    string_value, switch_setting, unwrap_parens,
};
use crate::scripts::ps1::data::{abbreviated_parameter, is_enumerable, is_type, RUNTIME_VARIABLES, SESSION_VARIABLES};
use crate::scripts::ps1::model::{ArgumentKind, Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::patterns::{is_wildcard_pattern, literal_name};

use super::substitution::{substitute_field, substituted};
use super::typenames::{handler, VariableTypeAwareTransformer};

const GET_COMMAND: &str = "get-command";
const GET_ITEM_COMMANDS: [&str; 2] = ["get-item", "get-childitem"];
const GET_VARIABLE: &str = "get-variable";
const SET_ITEM: &str = "set-item";
const SET_VARIABLE: &str = "set-variable";
const VARIABLE_DRIVE: &str = "variable:";

/// `_COMMAND_LOOKUP_TYPE`.
const COMMAND_LOOKUP_TYPE: &str = "System.Management.Automation.CommandInvocationIntrinsics";

/// `_NAME_MEMBER`.
const NAME_MEMBER: &str = "name";

/// `_EXPRESSIBLE_SCOPES`.
fn expressible_scope(written: &str) -> Option<ScopeModifier> {
    match written {
        "global" => Some(ScopeModifier::Global),
        "local" => Some(ScopeModifier::None),
        "private" => Some(ScopeModifier::Private),
        "script" => Some(ScopeModifier::Script),
        _ => None,
    }
}

/// `_EXPRESSIBLE_PARAMETERS`.
fn expressible_parameters(command: &str) -> Option<&'static [&'static str]> {
    Some(match command {
        "get-childitem" => &["path"],
        "get-item" => &["path"],
        "get-variable" => &["name", "scope", "valueonly"],
        "set-item" => &["path", "value"],
        "set-variable" => &["name", "scope", "value"],
        _ => return None,
    })
}

/// `_EXPRESSIBLE_COMMON_PARAMETERS`.
const EXPRESSIBLE_COMMON_PARAMETERS: [&str; 4] = ["erroraction", "informationaction", "outbuffer", "warningaction"];

/// `_NAME_QUALIFIERS`.
fn name_qualifier(qualifier: &str) -> Option<ScopeModifier> {
    match qualifier {
        "global" => Some(ScopeModifier::Global),
        "local" => Some(ScopeModifier::Local),
        "private" => Some(ScopeModifier::Private),
        "script" => Some(ScopeModifier::Script),
        _ => None,
    }
}

/// `name in _ENGINE_VARIABLES`.
fn is_engine_variable(lower: &str) -> bool {
    SESSION_VARIABLES.iter().chain(RUNTIME_VARIABLES.iter()).any(|name| pystr::lower(name) == lower)
}

/// `_COMMAND_MODELS`.
const COMMAND_MODELS: &[&str] = &["world_reach"];
/// `_VARIABLE_MODELS`.
const VARIABLE_MODELS: &[&str] = &["variable_flow", "variable_table_writes"];

/// `_models_told_more_by`.
fn models_told_more_by(tree: &Ps1Tree, replacement: NodeId) -> Vec<&'static str> {
    let mut variable = Some(replacement);
    if let Ps1::AssignmentExpression { target, .. } = tree.kind(replacement) {
        variable = *target;
    }
    if let Some(v) = variable {
        if let Ps1::Variable { name, .. } = tree.kind(v) {
            if !is_engine_variable(&pystr::lower(name)) {
                return VARIABLE_MODELS.to_vec();
            }
        }
    }
    COMMAND_MODELS.iter().chain(VARIABLE_MODELS).copied().collect()
}

/// `_HeldModels`.
pub struct HeldModels {
    cache: Shared<Ps1ModelCache>,
    held: BTreeSet<&'static str>,
    rewrites: Vec<NodeId>,
}

impl HeldModels {
    fn new(cache: Shared<Ps1ModelCache>) -> HeldModels {
        HeldModels { cache, held: BTreeSet::new(), rewrites: Vec::new() }
    }

    /// `note`.
    fn note(&mut self, tree: &Ps1Tree, replacement: NodeId) {
        self.release(tree);
        self.rewrites.push(replacement);
    }

    /// `read`.
    fn read(&mut self, tree: &mut Ps1Tree, models: &[&'static str]) -> Shared<Ps1ModelCache> {
        self.release(tree);
        if !models.iter().all(|m| self.held.contains(m)) {
            self.held.extend(models.iter().copied());
            let slots: Vec<&'static str> = self.held.iter().copied().collect();
            if let Err(error) = self.cache.with(|c| c.renew(tree, &slots)) {
                tree.fail_with(error);
            }
        }
        self.cache.clone()
    }

    /// `_release`.
    fn release(&mut self, tree: &Ps1Tree) {
        while let Some(&last) = self.rewrites.last() {
            if tree.parent(last).is_none() {
                break;
            }
            self.rewrites.pop();
            for model in models_told_more_by(tree, last) {
                self.held.remove(model);
            }
        }
    }
}

fn arguments(tree: &Ps1Tree, cmd: NodeId) -> Vec<NodeId> {
    match tree.kind(cmd) {
        Ps1::CommandInvocation { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    }
}

/// `_expresses_every_effect`.
fn expresses_every_effect(tree: &Ps1Tree, cmd: NodeId, command: &str) -> bool {
    let allowed = expressible_parameters(command).unwrap_or(&[]);
    for argument in arguments(tree, cmd) {
        let Ps1::CommandArgument { kind, name, value } = tree.kind(argument) else {
            return false;
        };
        if let Some(v) = value {
            if matches!(tree.kind(*v), Ps1::Variable { splatted: true, .. }) {
                return false;
            }
        }
        if *kind == ArgumentKind::Positional {
            continue;
        }
        match abbreviated_parameter(command, name) {
            Some(parameter) => {
                let lower = pystr::lower(&parameter);
                if !allowed.contains(&lower.as_str()) && !EXPRESSIBLE_COMMON_PARAMETERS.contains(&lower.as_str()) {
                    return false;
                }
            }
            None => return false,
        }
    }
    true
}

/// `_subject_argument_value`.
fn subject_argument_value(tree: &mut Ps1Tree, cmd: NodeId, command: &str, parameter: &str) -> Option<String> {
    if let Some(explicit) = bound_argument_value(tree, cmd, parameter) {
        return argument_text(tree, Some(explicit));
    }
    let first = free_positional_values(tree, cmd, command).first().copied()?;
    argument_text(tree, Some(first))
}

/// `_expressible_reference`.
fn expressible_reference(tree: &mut Ps1Tree, node: NodeId, var_name: &str) -> Option<(String, Option<ScopeModifier>)> {
    let declared = bound_argument_value(tree, node, "scope");
    if let Some(at) = var_name.rfind(':') {
        let qualifier = &var_name[..at];
        let bare = &var_name[at + 1..];
        let scope = name_qualifier(&pystr::lower(qualifier));
        let scope = scope?;
        if bare.is_empty() {
            return None;
        }
        return Some((bare.to_string(), if declared.is_some() { None } else { Some(scope) }));
    }
    let Some(declared) = declared else {
        return Some((var_name.to_string(), Some(ScopeModifier::None)));
    };
    match string_value(tree, Some(declared)) {
        None => Some((var_name.to_string(), None)),
        Some(written) => Some((var_name.to_string(), expressible_scope(&pystr::lower(&written)))),
    }
}

/// `_session_spelling`.
fn session_spelling(name: &str) -> String {
    let folded = casefold(name);
    SESSION_VARIABLES.iter().find(|known| casefold(known) == folded).cloned().unwrap_or_else(|| name.to_string())
}

/// `_value_carrier`.
fn value_carrier(tree: &Ps1Tree, node: NodeId) -> NodeId {
    let mut node = node;
    while let Some(parent) = tree.parent(node) {
        if !matches!(tree.kind(parent), Ps1::ParenExpression { .. }) {
            break;
        }
        node = parent;
    }
    node
}

/// `_stands_as_a_statement`.
fn stands_as_a_statement(tree: &Ps1Tree, node: NodeId) -> bool {
    let Some(parent) = tree.parent(node) else {
        return false;
    };
    match tree.kind(parent) {
        Ps1::ExpressionStatement { expression } => *expression == Some(node) && tree.owning_field(parent).is_none(),
        Ps1::PipelineElement { redirections, .. } if redirections.is_empty() => match tree.parent(parent) {
            Some(pipeline) => {
                matches!(tree.kind(pipeline), Ps1::Pipeline { elements } if elements.len() == 1)
                    && tree.owning_field(pipeline).is_none()
            }
            None => false,
        },
        _ => false,
    }
}

/// `_output_is_collected`.
fn output_is_collected(tree: &Ps1Tree, node: NodeId) -> bool {
    let Some(parent) = tree.parent(node) else {
        return false;
    };
    match tree.kind(parent) {
        Ps1::ParenExpression { expression } => *expression == Some(node),
        Ps1::AssignmentExpression { value, .. } => *value == Some(node),
        _ => false,
    }
}

/// The text after `variable:` and any leading slashes, where `text` starts with the drive.
fn variable_drive_path(text: &str) -> Option<String> {
    if !pystr::lower(text).starts_with(VARIABLE_DRIVE) {
        return None;
    }
    let rest: String = text.chars().skip(VARIABLE_DRIVE.len()).collect();
    Some(rest.trim_start_matches(['/', '\\']).to_string())
}

/// `Ps1WildcardResolution`.
#[derive(Default)]
pub struct WildcardResolution {
    state: TransformerState,
    base: VariableTypeAwareTransformer,
    held: Option<HeldModels>,
}

/// The transformer class `Ps1WildcardResolution`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1WildcardResolution", || Box::new(WildcardResolution::default()))
}

impl Transformer<Ps1> for WildcardResolution {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // `VariableTypeAwareTransformer.visit` and `Visitor.visit`.
        if !tree.enter(2) {
            return None;
        }
        let root = self.base.enter_root(&mut self.state, tree, node);
        let mut result = None;
        if !tree.failed() {
            result = match tree.kind(node) {
                Ps1::Script { .. } => handler(tree, |tree| self.visit_script(tree, node)),
                Ps1::MemberAccess { .. } => handler(tree, |tree| self.visit_member_access(tree, node)),
                Ps1::InvokeMember { .. } => handler(tree, |tree| self.visit_invoke_member(tree, node)),
                Ps1::Pipeline { .. } => handler(tree, |tree| self.visit_pipeline(tree, node)),
                Ps1::CommandInvocation { .. } => handler(tree, |tree| self.visit_command_invocation(tree, node)),
                _ => {
                    generic_visit(self, tree, node);
                    None
                }
            };
        }
        if root {
            self.base.leave_root();
        }
        tree.leave(2);
        if tree.failed() {
            return None;
        }
        result
    }
}

impl WildcardResolution {
    fn visit_script(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let cache = model_cache(&mut self.state, tree, node);
        let held = cache.clone();
        let outcome = cache.pinned(tree, |tree| {
            self.held = Some(HeldModels::new(held));
            generic_visit(self, tree, node);
            self.held = None;
            Ok(())
        });
        self.held = None;
        if let Err(error) = outcome {
            tree.fail_with(error);
        }
        None
    }

    /// `_models`.
    fn models(&mut self, tree: &mut Ps1Tree, site: NodeId, models: &[&'static str]) -> Shared<Ps1ModelCache> {
        match self.held.as_mut() {
            None => model_cache(&mut self.state, tree, site),
            Some(held) => held.read(tree, models),
        }
    }

    /// `_rewritten`.
    fn rewritten(&mut self, tree: &Ps1Tree, replacement: Option<NodeId>) -> Option<NodeId> {
        if let (Some(r), Some(held)) = (replacement, self.held.as_mut()) {
            held.note(tree, r);
        }
        replacement
    }

    /// `substituted(node, replacement, flow=self._flow, options=self.options)`.
    fn substituted(&self, tree: &Ps1Tree, node: NodeId, replacement: Option<NodeId>) -> Option<NodeId> {
        substituted(tree, node, replacement, &[], self.base.flow.as_deref(), self.state.options.as_deref())
    }

    fn visit_member_access(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let mut replacement = self.try_resolve_variable_value(tree, node);
        if replacement.is_none() && !tree.failed() {
            replacement = self.try_resolve_listed_name(tree, node);
        }
        let result = self.substituted(tree, node, replacement);
        self.rewritten(tree, result)
    }

    fn visit_invoke_member(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let replacement = self.try_resolve_lookup_used_as_a_name(tree, node);
        let result = self.substituted(tree, node, replacement);
        self.rewritten(tree, result)
    }

    fn visit_pipeline(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let replacement = self.try_resolve_narrowed_command_listing(tree, node);
        let result = self.substituted(tree, node, replacement);
        self.rewritten(tree, result)
    }

    fn visit_command_invocation(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        self.try_resolve_command_run_by_a_lookup(tree, node);
        if tree.failed() {
            return None;
        }
        if let Some(replacement) = self.try_resolve_get_variable_value_only(tree, node) {
            let result = self.substituted(tree, node, Some(replacement));
            return self.rewritten(tree, result);
        }
        let replacement = self.try_resolve_set_variable(tree, node);
        // `substituted(node, replacement)`: without the flow and the options.
        let no_flow = self.base.flow.as_deref().filter(|_| false);
        let result = substituted(tree, node, replacement, &[], no_flow, None);
        self.rewritten(tree, result)
    }

    /// `_runs_what_it_names`.
    fn runs_what_it_names(&mut self, tree: &mut Ps1Tree, invocation: NodeId) -> bool {
        let cache = self.models(tree, invocation, COMMAND_MODELS);
        let reach = cache.with(|c| c.world_reach(tree));
        reach.may_trust_invocation(tree, invocation)
    }

    /// `_command_listed_by`.
    fn command_listed_by(&mut self, tree: &mut Ps1Tree, invocation: NodeId, narrowed_by: Option<NodeId>) -> Option<String> {
        if resolve_command_name(tree, invocation).as_deref() != Some(GET_COMMAND) {
            return None;
        }
        let selection = get_command_selection(tree, invocation)?;
        let mut narrowing = None;
        if let Some(narrowed_by) = narrowed_by {
            narrowing = name_narrowing(tree, narrowed_by);
            let mut where_ = Some(narrowed_by);
            if let Ps1::PipelineElement { expression, .. } = tree.kind(narrowed_by) {
                where_ = *expression;
            }
            narrowing.as_ref()?;
            let where_ = where_.filter(|&w| matches!(tree.kind(w), Ps1::CommandInvocation { .. }))?;
            if !self.runs_what_it_names(tree, where_) {
                return None;
            }
        }
        let name = listed_command(&selection, narrowing.as_ref())?;
        let mut patterns: Vec<String> = Vec::new();
        if let Some(n) = selection.name.as_ref().filter(|n| !n.is_empty()) {
            patterns.push(n.clone());
        }
        if let Some(n) = narrowing.as_ref().filter(|n| !n.pattern.is_empty()) {
            patterns.push(n.pattern.clone());
        }
        let cache = self.models(tree, invocation, COMMAND_MODELS);
        let reach = cache.with(|c| c.world_reach(tree));
        if !command_listing_holds_at(tree, invocation, &patterns, &reach) {
            return None;
        }
        Some(name)
    }

    /// `_try_resolve_narrowed_command_listing`.
    fn try_resolve_narrowed_command_listing(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let Ps1::Pipeline { elements } = tree.kind(node) else {
            return None;
        };
        if elements.len() != 2 {
            return None;
        }
        let (source, narrowing) = (elements[0], elements[1]);
        let (Ps1::PipelineElement { expression, redirections: r1 }, Ps1::PipelineElement { redirections: r2, .. }) =
            (tree.kind(source), tree.kind(narrowing))
        else {
            return None;
        };
        if !r1.is_empty() || !r2.is_empty() {
            return None;
        }
        let invocation = (*expression)?;
        if !matches!(tree.kind(invocation), Ps1::CommandInvocation { .. }) {
            return None;
        }
        let name = self.command_listed_by(tree, invocation, Some(narrowing))?;
        let offset = tree.offset(node);
        let inv_offset = tree.offset(invocation);
        let command_name =
            tree.add_at(Ps1::StringLiteral { value: "Get-Command".into(), raw: Some("Get-Command".into()) }, inv_offset);
        let literal = make_string_literal(tree, &name);
        let argument = tree.add_at(
            Ps1::CommandArgument { kind: ArgumentKind::Positional, name: String::new(), value: Some(literal) },
            inv_offset,
        );
        let call = tree.add_at(
            Ps1::CommandInvocation {
                name: Some(command_name),
                arguments: vec![argument],
                invocation_operator: String::new(),
                redirections: Vec::new(),
            },
            inv_offset,
        );
        let element = tree.add_at(Ps1::PipelineElement { expression: Some(call), redirections: Vec::new() }, offset);
        Some(tree.add_at(Ps1::Pipeline { elements: vec![element] }, offset))
    }

    /// `_try_resolve_command_run_by_a_lookup`.
    fn try_resolve_command_run_by_a_lookup(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let Ps1::CommandInvocation { name, invocation_operator, .. } = tree.kind(node) else {
            return;
        };
        if invocation_operator != "&" && invocation_operator != "." {
            return;
        }
        let Some(name) = *name else {
            return;
        };
        let Ps1::ParenExpression { expression } = tree.kind(name) else {
            return;
        };
        let mut inner = *expression;
        if let Some(i) = inner {
            if let Ps1::Pipeline { elements } = tree.kind(i) {
                if elements.len() == 1 {
                    if let Ps1::PipelineElement { expression, redirections } = tree.kind(elements[0]) {
                        if redirections.is_empty() {
                            inner = *expression;
                        }
                    }
                }
            }
        }
        let Some(inner) = inner.filter(|&i| matches!(tree.kind(i), Ps1::CommandInvocation { .. })) else {
            return;
        };
        let Some(listed) = self.command_listed_by(tree, inner, None) else {
            return;
        };
        let replacement = make_string_literal(tree, &listed);
        if substitute_field(tree, node, "name", Some(replacement)) {
            self.rewritten(tree, Some(replacement));
            self.mark_changed(tree);
        }
    }

    /// `_looks_up_commands`.
    fn looks_up_commands(&self, tree: &Ps1Tree, call: NodeId) -> bool {
        let Ps1::InvokeMember { object, .. } = tree.kind(call) else {
            return false;
        };
        let mut receiver = *object;
        let member = get_member_name(tree, call);
        if member.is_some_and(|m| pystr::lower(&m) == "invoke") {
            let Some(r) = receiver else {
                return false;
            };
            let Ps1::MemberAccess { object, .. } = tree.kind(r) else {
                return false;
            };
            receiver = *object;
        }
        let Some(receiver) = receiver else {
            return false;
        };
        let typing = |tree: &Ps1Tree, var: NodeId| self.base.type_of_variable(tree, var);
        let found = resolve_expression_type(tree, receiver, Some(&typing));
        found.is_some_and(|found| is_type(&found, COMMAND_LOOKUP_TYPE))
    }

    /// `_command_looked_up_by`.
    fn command_looked_up_by(&mut self, tree: &mut Ps1Tree, call: NodeId) -> Option<String> {
        if !self.looks_up_commands(tree, call) {
            return None;
        }
        let selection = lookup_selection(tree, call)?;
        let selected = selection.name.clone()?;
        let name = listed_command(&selection, None)?;
        let cache = self.models(tree, call, COMMAND_MODELS);
        let reach = cache.with(|c| c.world_reach(tree));
        if !command_listing_holds_at(tree, call, &[selected], &reach) {
            return None;
        }
        Some(name)
    }

    /// `_try_resolve_lookup_used_as_a_name`.
    fn try_resolve_lookup_used_as_a_name(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let carrier = value_carrier(tree, node);
        let parent = tree.parent(carrier);
        let runs = parent.is_some_and(|p| {
            matches!(tree.kind(p), Ps1::CommandInvocation { name, invocation_operator, .. }
                if *name == Some(carrier) && (invocation_operator == "&" || invocation_operator == "."))
        });
        let named = parent.is_some_and(|p| {
            matches!(tree.kind(p), Ps1::InvokeMember { arguments, .. } if !arguments.is_empty() && arguments[0] == carrier)
                && self.looks_up_commands(tree, p)
        });
        let mut unrolled = false;
        if !runs && !named {
            let selection = lookup_selection(tree, node);
            unrolled = selection.is_some_and(|s| !s.cmdlets_only && s.pattern)
                && stands_as_a_statement(tree, carrier)
                && pystr::lower(&get_member_name(tree, node).unwrap_or_default()) == "getcommandname";
        }
        if !runs && !named && !unrolled {
            return None;
        }
        let name = self.command_looked_up_by(tree, node)?;
        Some(make_string_literal(tree, &name))
    }

    /// `_try_resolve_listed_name`.
    fn try_resolve_listed_name(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let member = get_member_name(tree, node)?;
        if pystr::lower(&member) != NAME_MEMBER {
            return None;
        }
        let Ps1::MemberAccess { object: Some(object), .. } = tree.kind(node) else {
            return None;
        };
        let mut inner = Some(unwrap_parens(tree, *object));
        if let Some(i) = inner {
            if let Ps1::Pipeline { elements } = tree.kind(i) {
                if elements.len() == 1 {
                    if let Ps1::PipelineElement { expression, redirections } = tree.kind(elements[0]) {
                        if redirections.is_empty() {
                            inner = *expression;
                        }
                    }
                }
            }
        }
        let inner = inner?;
        let name = match tree.kind(inner) {
            Ps1::CommandInvocation { .. } => self.command_listed_by(tree, inner, None),
            Ps1::InvokeMember { .. } => self.command_looked_up_by(tree, inner),
            Ps1::Pipeline { .. } => self.member_listed_by(tree, inner),
            _ => None,
        }?;
        Some(make_string_literal(tree, &name))
    }

    /// `_member_listed_by`.
    fn member_listed_by(&mut self, tree: &mut Ps1Tree, pipeline: NodeId) -> Option<String> {
        let Ps1::Pipeline { elements } = tree.kind(pipeline) else {
            return None;
        };
        let elements = elements.clone();
        if elements.len() < 2 {
            return None;
        }
        if elements.iter().any(|&e| matches!(tree.kind(e), Ps1::PipelineElement { redirections, .. } if !redirections.is_empty())) {
            return None;
        }
        let (&last, stages) = elements.split_last().unwrap();
        let narrowing = name_narrowing(tree, last);
        let where_ = match tree.kind(last) {
            Ps1::PipelineElement { expression, .. } => *expression,
            _ => None,
        };
        let narrowing = narrowing?;
        let where_ = where_.filter(|&w| matches!(tree.kind(w), Ps1::CommandInvocation { .. }))?;
        if !self.runs_what_it_names(tree, where_) {
            return None;
        }
        let cache = self.models(tree, pipeline, COMMAND_MODELS);
        let reach = cache.with(|c| c.world_reach(tree));
        if !member_listing_holds_at(tree, pipeline, &reach) {
            return None;
        }
        let typing = |tree: &Ps1Tree, var: NodeId| self.base.type_of_variable(tree, var);
        let selection = member_selection(tree, stages, Some(&typing))?;
        listed_member(&selection, &narrowing)
    }

    /// `_variable_command`.
    fn variable_command(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<String> {
        let command = resolve_command_name(tree, node)?;
        if expressible_parameters(&command).is_none() || is_piped_into(tree, node) {
            return None;
        }
        if !expresses_every_effect(tree, node, &command) || !self.runs_what_it_names(tree, node) {
            return None;
        }
        Some(command)
    }

    /// `_variable_named_by`.
    fn variable_named_by(&mut self, tree: &mut Ps1Tree, written: &str, site: NodeId) -> Option<String> {
        if is_wildcard_pattern(written) {
            let listed = listed_variable(written)?;
            if !self.variable_listing_holds(tree, written, site) {
                return None;
            }
            return Some(listed);
        }
        literal_name(written).map(|literal| session_spelling(&literal))
    }

    /// `variable_listing_holds_at(pattern, site, self._models(site, _VARIABLE_MODELS))`.
    fn variable_listing_holds(&mut self, tree: &mut Ps1Tree, pattern: &str, site: NodeId) -> bool {
        let cache = self.models(tree, site, VARIABLE_MODELS);
        let (writes, flow) = cache.with(|c| (c.variable_table_writes(tree), c.variable_flow(tree)));
        if tree.failed() {
            return false;
        }
        variable_listing_holds_at(tree, pattern, site, &writes, &flow)
    }

    /// `_try_resolve_variable_value`.
    fn try_resolve_variable_value(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let member_name = get_member_name(tree, node)?;
        let member_lower = pystr::lower(&member_name);
        if member_lower != "value" && member_lower != "name" {
            return None;
        }
        let Ps1::MemberAccess { object: Some(object), .. } = tree.kind(node) else {
            return None;
        };
        let object = *object;
        let (resolved, scope) = self.resolve_get_variable_pattern(tree, object)?;
        if member_lower == "value" {
            let scope = scope?;
            let offset = tree.offset(node);
            let mut variable = Ps1::variable(resolved);
            if let Ps1::Variable { scope: s, .. } = &mut variable {
                *s = scope;
            }
            return Some(tree.add_at(variable, offset));
        }
        Some(make_string_literal(tree, &resolved))
    }

    /// `_resolve_get_variable_pattern`.
    fn resolve_get_variable_pattern(&mut self, tree: &mut Ps1Tree, expr: NodeId) -> Option<(String, Option<ScopeModifier>)> {
        let inner = unwrap_parens(tree, expr);
        if !matches!(tree.kind(inner), Ps1::CommandInvocation { .. }) {
            return None;
        }
        let command = self.variable_command(tree, inner);
        let pattern = match command.as_deref() {
            Some(c) if GET_ITEM_COMMANDS.contains(&c) => {
                let arg_value = subject_argument_value(tree, inner, c, "path")?;
                variable_drive_path(&arg_value)?
            }
            Some(GET_VARIABLE) => {
                if switch_setting(tree, inner, "valueonly") != Some(false) {
                    return None;
                }
                subject_argument_value(tree, inner, GET_VARIABLE, "name")?
            }
            _ => return None,
        };
        let resolved = self.variable_named_by(tree, &pattern, inner)?;
        expressible_reference(tree, inner, &resolved)
    }

    /// `_try_resolve_get_variable_value_only`.
    fn try_resolve_get_variable_value_only(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if resolve_command_name(tree, node).as_deref() != Some(GET_VARIABLE) || switch_setting(tree, node, "valueonly") != Some(true) {
            return None;
        }
        let command = self.variable_command(tree, node)?;
        let arg_value = subject_argument_value(tree, node, &command, "name")?;
        let resolved = self.variable_named_by(tree, &arg_value, node)?;
        let (name, scope) = expressible_reference(tree, node, &resolved)?;
        let scope = scope?;
        if !output_is_collected(tree, node) && !self.writes_one_object(tree, &name, node) {
            return None;
        }
        let offset = tree.offset(node);
        let mut variable = Ps1::variable(name);
        if let Ps1::Variable { scope: s, .. } = &mut variable {
            *s = scope;
        }
        Some(tree.add_at(variable, offset))
    }

    /// `_writes_one_object`.
    fn writes_one_object(&mut self, tree: &mut Ps1Tree, name: &str, site: NodeId) -> bool {
        let offset = tree.offset(site);
        let probe = tree.add_at(Ps1::variable(name), offset);
        let typed = resolve_expression_type(tree, probe, None);
        let Some(typed) = typed else {
            return false;
        };
        if is_enumerable(&typed) != Some(false) {
            return false;
        }
        self.variable_listing_holds(tree, name, site)
    }

    /// `_try_resolve_set_variable`.
    fn try_resolve_set_variable(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let command = resolve_command_name(tree, node)?;
        if (command != SET_ITEM && command != SET_VARIABLE) || !stands_as_a_statement(tree, node) {
            return None;
        }
        self.variable_command(tree, node)?;
        if command == SET_ITEM {
            self.handle_set_item_variable(tree, node, &command)
        } else {
            self.handle_set_variable(tree, node, &command)
        }
    }

    /// `_keeps_every_read_the_environment_owns`.
    fn keeps_every_read_the_environment_owns(&self, tree: &Ps1Tree, node: NodeId, carried: NodeId) -> bool {
        for argument in arguments(tree, node) {
            let Ps1::CommandArgument { value, .. } = tree.kind(argument) else {
                continue;
            };
            let Some(value) = *value else {
                continue;
            };
            if value == carried {
                continue;
            }
            if takes_a_read_the_environment_owns(tree, value, self.base.flow.as_deref(), self.state.options.as_deref()) {
                return false;
            }
        }
        true
    }

    /// `_assigned_value`.
    fn assigned_value(tree: &Ps1Tree, node: NodeId, positionals: &[NodeId]) -> Option<NodeId> {
        let named = match bound_argument_value(tree, node, "value") {
            Some(named) => named,
            None => {
                if positionals.len() != 1 {
                    return None;
                }
                positionals[0]
            }
        };
        if matches!(tree.kind(named), Ps1::VerbatimArgument { .. }) {
            None
        } else {
            Some(named)
        }
    }

    /// `_handle_set_item_variable`.
    fn handle_set_item_variable(&mut self, tree: &mut Ps1Tree, node: NodeId, command: &str) -> Option<NodeId> {
        let mut positionals = free_positional_values(tree, node, command);
        let path_expr = match bound_argument_value(tree, node, "path") {
            Some(path) => path,
            None => {
                if positionals.is_empty() {
                    return None;
                }
                positionals.remove(0)
            }
        };
        let value = Self::assigned_value(tree, node, &positionals)?;
        let path_str = string_value(tree, Some(path_expr))?;
        let written = variable_drive_path(&path_str)?;
        if is_wildcard_pattern(&written) {
            return None;
        }
        let var_name = literal_name(&written)?;
        if var_name.contains(':') {
            return None;
        }
        if !self.keeps_every_read_the_environment_owns(tree, node, value) {
            return None;
        }
        let offset = tree.offset(node);
        Some(build_assignment(tree, offset, &session_spelling(&var_name), value, ScopeModifier::None))
    }

    /// `_handle_set_variable`.
    fn handle_set_variable(&mut self, tree: &mut Ps1Tree, node: NodeId, command: &str) -> Option<NodeId> {
        let mut positionals = free_positional_values(tree, node, command);
        let written = match bound_argument_value(tree, node, "name") {
            Some(name_expr) => argument_text(tree, Some(name_expr)),
            None => {
                if positionals.is_empty() {
                    return None;
                }
                let first = positionals.remove(0);
                argument_text(tree, Some(first))
            }
        };
        let written = written?;
        if is_wildcard_pattern(&written) {
            return None;
        }
        let var_name = literal_name(&written)?;
        let (resolved, scope) = expressible_reference(tree, node, &session_spelling(&var_name))?;
        let scope = scope?;
        let value = Self::assigned_value(tree, node, &positionals)?;
        if !self.keeps_every_read_the_environment_owns(tree, node, value) {
            return None;
        }
        let offset = tree.offset(node);
        Some(build_assignment(tree, offset, &resolved, value, scope))
    }
}

/// `_build_assignment`.
fn build_assignment(tree: &mut Ps1Tree, offset: i64, var_name: &str, value: NodeId, scope: ScopeModifier) -> NodeId {
    let mut variable = Ps1::variable(var_name);
    if let Ps1::Variable { scope: s, .. } = &mut variable {
        *s = scope;
    }
    let target = tree.add_at(variable, offset);
    tree.add_at(Ps1::AssignmentExpression { target: Some(target), operator: "=".into(), value: Some(value) }, offset)
}
