//! .NET type system utilities and the pass `Ps1TypeSystemSimplifications`: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.typenames`.
//!
//! Public API (Python names kept):
//!
//! - [`canonical_type_name`]`(name)`, [`canonical_member_name`]`(type, member)`,
//!   [`resolve_member_type`]`(tree, obj, member, type_of_variable)`,
//!   [`get_member_order`]`(type, kind)`;
//! - [`VariableTypeAwareTransformer`]: the state of the base class of that name, embedded by a
//!   pass (`Ps1TypeSystemSimplifications` here, `Ps1ReflectionMembers` in `reflection.rs`, the
//!   wildcard pass): [`VariableTypeAwareTransformer::enter_root`] / [`leave_root`] around the walk
//!   of a script root (the reference's `visit` override), [`type_of_variable`] /
//!   [`origin_of_variable`] (the memoized `_type_of_variable` / `_origin_of_variable`), and
//!   [`with_typing`], which hands both as [`VariableTyping`] closures;
//! - [`TypeSystemSimplifications`] (the pass) and [`spec`].
//!
//! The answers are memoized per occurrence `NodeId`, which never dangles in the arena (the
//! reference keeps the occurrence beside the answer because `id` is reused after a free).
//!
//! [`leave_root`]: VariableTypeAwareTransformer::leave_root
//! [`type_of_variable`]: VariableTypeAwareTransformer::type_of_variable
//! [`origin_of_variable`]: VariableTypeAwareTransformer::origin_of_variable
//! [`with_typing`]: VariableTypeAwareTransformer::with_typing

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::IndexSet;

use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Variables};
use crate::scripts::ps1::analysis::calls::{call_reader, CallReader};
use crate::scripts::ps1::analysis::commands::CommandKind;
use crate::scripts::ps1::analysis::values::{make_string_literal, Calls, member_owner_floor, resolve_expression_type, VariableTyping};
use crate::scripts::ps1::analysis::variable_types::{non_null_type_at, type_at};
use crate::scripts::ps1::ast::{binds_parameter, get_command_name, get_member_name, unwrap_parens};
use crate::scripts::ps1::data::{
    self, canonical_member, instance_overloads, is_enum, member_order, member_record, resolve_type, static_overloads,
    view_members, TypeArg, CANONICAL_TYPE_NAMES, GET_MEMBER_ALIASES, TYPE_ACCELERATORS,
};
use crate::scripts::ps1::dotnet::{parse_type_name, TypeName};
use crate::scripts::ps1::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree};

use super::substitution::substituted;

const OBJECT: &str = "System.Object";

/// `_MAY_HOLD_KEYS`.
static MAY_HOLD_KEYS: LazyLock<IndexSet<TypeName>> = LazyLock::new(|| {
    [
        "System.Object",
        "System.Collections.IDictionary",
        "System.Collections.Hashtable",
        "System.Collections.SortedList",
        "System.Collections.Specialized.OrderedDictionary",
        "System.Collections.Generic.Dictionary[string,object]",
        "System.Collections.Generic.IDictionary[string,object]",
        "System.Collections.Generic.SortedDictionary[string,object]",
        "System.Management.Automation.PSObject",
    ]
    .iter()
    .filter_map(|name| resolve_type(*name))
    .map(|resolved| resolved.generic_definition())
    .collect()
});

/// `_accelerator_spelling`.
fn accelerator_spelling(name: &str) -> bool {
    match parse_type_name(name) {
        None => TYPE_ACCELERATORS.contains(&pystr::lower(name)),
        Some(parsed) => TYPE_ACCELERATORS.contains(&pystr::lower(&parsed.name)),
    }
}

/// `canonical_type_name`: the canonical PascalCase display name of a .NET type.
pub fn canonical_type_name(name: &str) -> Option<String> {
    if accelerator_spelling(name) {
        return None;
    }
    let resolved = resolve_type(name);
    if let Some(resolved) = &resolved {
        if !resolved.arguments.is_empty() {
            return None;
        }
    }
    let lower = match &resolved {
        Some(resolved) => pystr::lower(&resolved.definition()),
        None => pystr::lower(name),
    };
    let mut display = CANONICAL_TYPE_NAMES.get(&lower).cloned();
    if display.is_none() {
        if let Some(bare) = lower.strip_prefix("system.") {
            display = CANONICAL_TYPE_NAMES.get(bare).cloned();
        }
    }
    let mut display = display?;
    let has_system = pystr::lower(name).starts_with("system.");
    let display_has_system = pystr::lower(&display).starts_with("system.");
    if has_system && !display_has_system {
        display = format!("System.{}", display);
    }
    if let Some(resolved) = &resolved {
        if !resolved.ranks.is_empty() || resolved.pointers != 0 || resolved.byref {
            let replaced = TypeName { name: display, arity: 0, arguments: Vec::new(), ..resolved.clone() };
            return Some(replaced.to_string());
        }
    }
    Some(display)
}

/// `canonical_member_name`.
pub fn canonical_member_name<T: TypeArg + ?Sized>(type_name: &T, member: &str) -> Option<String> {
    canonical_member(type_name, member).map(str::to_string)
}

/// `resolve_member_type`: the .NET result type of reading `member` off `obj`.
pub fn resolve_member_type(tree: &Ps1Tree, obj: NodeId, member: &str, type_of_variable: Option<VariableTyping>) -> Option<TypeName> {
    let obj_type = resolve_expression_type(tree, obj, type_of_variable)?;
    data::resolve_member_type(&obj_type, member)
}

/// `get_member_order`: the members of a type in the order `Get-Member` lists them; with a
/// non-empty `kind`, only those of that kind.
pub fn get_member_order<T: TypeArg + ?Sized>(type_name: &T, kind: &str) -> Option<Vec<String>> {
    if is_enum(type_name) {
        return None;
    }
    let ordered = member_order(type_name)?;
    if kind.is_empty() {
        return Some(ordered.into_iter().map(str::to_string).collect());
    }
    let members = view_members(type_name).unwrap_or_default();
    Some(
        ordered
            .into_iter()
            .filter(|name| {
                members
                    .iter()
                    .find(|(n, _)| n == name)
                    .and_then(|(_, record)| record.get("kind"))
                    .and_then(|k| k.as_str())
                    == Some(kind)
            })
            .map(str::to_string)
            .collect(),
    )
}

/// `_members_listed`: the member kind a `Get-Member` call lists (`""` for every member), or
/// `None` for a call whose list this does not order.
fn members_listed(tree: &Ps1Tree, command: NodeId) -> Option<&'static str> {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(command) else { return None };
    let all: Vec<NodeId> = arguments.clone();
    let arguments: Vec<NodeId> =
        all.iter().copied().filter(|&a| matches!(tree.kind(a), Ps1::CommandArgument { .. })).collect();
    if arguments.len() != all.len() {
        return None;
    }
    if arguments.is_empty() {
        return Some("");
    }
    let parts = |a: NodeId| match tree.kind(a) {
        Ps1::CommandArgument { kind, name, value } => (*kind, name.clone(), *value),
        _ => unreachable!(),
    };
    let (head_kind, head_name, head_value) = parts(arguments[0]);
    let rest = &arguments[1..];
    if head_kind == ArgumentKind::Positional
        || !["membertype", "type"].iter().any(|parameter| binds_parameter(&head_name, parameter))
    {
        return None;
    }
    let value = if head_kind == ArgumentKind::Named && rest.is_empty() {
        head_value
    } else if head_kind == ArgumentKind::Switch && rest.len() == 1 && parts(rest[0]).0 == ArgumentKind::Positional {
        parts(rest[0]).2
    } else {
        return None;
    };
    match value.map(|v| tree.kind(v)) {
        Some(Ps1::StringLiteral { value, .. }) if pystr::lower(value) == "method" => Some("method"),
        _ => None,
    }
}

/// `_pipeline_get_member`: the `Get-Member` command that ends a pipeline.
fn pipeline_get_member(tree: &Ps1Tree, pipeline: NodeId) -> Option<NodeId> {
    let Ps1::Pipeline { elements } = tree.kind(pipeline) else { return None };
    let last = *elements.last()?;
    let Ps1::PipelineElement { expression: Some(cmd), .. } = tree.kind(last) else { return None };
    if !matches!(tree.kind(*cmd), Ps1::CommandInvocation { .. }) {
        return None;
    }
    let name = get_command_name(tree, *cmd)?;
    if !GET_MEMBER_ALIASES.contains(&pystr::lower(&name).as_str()) {
        return None;
    }
    Some(*cmd)
}

/// `_pipeline_source_type`: the type of what is piped into the closing `Get-Member`.
fn pipeline_source_type(tree: &Ps1Tree, pipeline: NodeId, type_of_variable: Option<VariableTyping>) -> Option<TypeName> {
    let Ps1::Pipeline { elements } = tree.kind(pipeline) else { return None };
    if elements.len() < 2 {
        return None;
    }
    let source = elements[elements.len() - 2];
    let Ps1::PipelineElement { expression: Some(expression), .. } = tree.kind(source) else { return None };
    resolve_expression_type(tree, *expression, type_of_variable)
}

/// `_carries_the_method`.
fn carries_the_method(owner: &TypeName, name: &str, is_static: bool) -> bool {
    let Ok(record) = member_record(owner, name) else { return false };
    if record.get("kind").and_then(|k| k.as_str()) != Some("method") {
        return false;
    }
    let overloads = if is_static { static_overloads(owner, name) } else { instance_overloads(owner, name) };
    !overloads.is_empty()
}

/// The state of `VariableTypeAwareTransformer`.
#[derive(Default)]
pub struct VariableTypeAwareTransformer {
    pub flow: Option<Rc<Variables>>,
    pub calls: Option<Rc<CallReader>>,
    typed: RefCell<HashMap<NodeId, Option<TypeName>>>,
    origins: RefCell<HashMap<NodeId, Option<TypeName>>>,
    entry: bool,
}

impl VariableTypeAwareTransformer {
    /// The first half of the reference's `visit`: whether `node` starts the walk (a script root
    /// met outside a walk), in which case the models are captured. The caller then visits and
    /// calls [`leave_root`](Self::leave_root).
    pub fn enter_root(&mut self, state: &mut TransformerState, tree: &mut Ps1Tree, node: NodeId) -> bool {
        if self.entry || !matches!(tree.kind(node), Ps1::Script { .. }) {
            return false;
        }
        self.entry = true;
        let cache = model_cache(state, tree, node);
        let (flow, world) = cache.with(|c| (c.variable_flow(tree), c.world_reach(tree)));
        if !tree.failed() {
            self.calls = Some(call_reader(&world));
            self.flow = Some(flow);
        }
        true
    }

    /// The `finally` of the reference's `visit`.
    pub fn leave_root(&mut self) {
        self.entry = false;
        self.flow = None;
        self.calls = None;
        self.typed.borrow_mut().clear();
        self.origins.borrow_mut().clear();
    }

    /// `_type_of_variable`.
    pub fn type_of_variable(&self, tree: &Ps1Tree, var: NodeId) -> Option<TypeName> {
        let flow = self.flow.as_ref()?;
        if let Some(found) = self.typed.borrow().get(&var) {
            return found.clone();
        }
        let found = type_at(tree, var, flow);
        self.typed.borrow_mut().insert(var, found.clone());
        found
    }

    /// `_origin_of_variable`.
    pub fn origin_of_variable(&self, tree: &Ps1Tree, var: NodeId) -> Option<TypeName> {
        let flow = self.flow.as_ref()?;
        if let Some(found) = self.origins.borrow().get(&var) {
            return found.clone();
        }
        let found = non_null_type_at(tree, var, flow, self.calls.as_deref().map(|c| c as &dyn Calls));
        self.origins.borrow_mut().insert(var, found.clone());
        found
    }

    /// Runs `work` with `self._type_of_variable` and `self._origin_of_variable` as closures.
    pub fn with_typing<R>(&self, work: impl FnOnce(VariableTyping, VariableTyping) -> R) -> R {
        let typed = |tree: &Ps1Tree, var: NodeId| self.type_of_variable(tree, var);
        let origin = |tree: &Ps1Tree, var: NodeId| self.origin_of_variable(tree, var);
        work(&typed, &origin)
    }
}

/// `Ps1TypeSystemSimplifications`: type-aware patterns such as `($X | Get-Member)[N].Name`.
#[derive(Default)]
pub struct TypeSystemSimplifications {
    state: TransformerState,
    base: VariableTypeAwareTransformer,
}

impl TypeSystemSimplifications {
    pub fn new() -> Self {
        Self::default()
    }

    fn visit_member_access(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        if let Some(result) = self.try_resolve_get_member_index_name(tree, node) {
            let options = self.state.options.clone();
            let flow = self.base.flow.clone();
            return substituted(tree, node, Some(result), &[], flow.as_deref(), options.as_deref());
        }
        if let Some(result) = self.try_strip_name_on_string(tree, node) {
            return Some(result);
        }
        self.try_normalize_member_case(tree, node);
        None
    }

    fn visit_invoke_member(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        if let Some(called) = self.try_call_the_invoked_method(tree, node) {
            return Some(called);
        }
        self.try_normalize_member_case(tree, node);
        None
    }

    /// `_try_call_the_invoked_method`.
    fn try_call_the_invoked_method(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let member = get_member_name(tree, node)?;
        if pystr::lower(&member) != "invoke" {
            return None;
        }
        let Ps1::InvokeMember { object: Some(held), arguments, .. } = tree.kind(node) else { return None };
        let (held, arguments) = (*held, arguments.clone());
        let Ps1::MemberAccess { object: Some(receiver), member: held_member, member_name, access } = tree.kind(held) else {
            return None;
        };
        let (receiver, held_member, member_name, access) = (*receiver, *held_member, member_name.clone(), *access);
        let name = get_member_name(tree, held)?;
        if !self.reads_a_method(tree, receiver, &name, access) {
            return None;
        }
        let offset = tree.offset(node);
        Some(tree.add_at(
            Ps1::InvokeMember { object: Some(receiver), member: held_member, member_name, arguments, access },
            offset,
        ))
    }

    /// `_reads_a_method`.
    fn reads_a_method(&self, tree: &Ps1Tree, receiver: NodeId, name: &str, access: AccessKind) -> bool {
        let owner = self.base.with_typing(|typed, _| member_owner_floor(tree, receiver, access, Some(typed)));
        if access == AccessKind::Static {
            return owner.is_some_and(|owner| carries_the_method(&owner, name, true));
        }
        let Some(mut owner) = owner else { return false };
        if MAY_HOLD_KEYS.contains(&owner.generic_definition()) {
            return false;
        }
        if member_record(&owner, name).is_err() {
            match resolve_type(OBJECT) {
                Some(object) => owner = object,
                None => return false,
            }
        }
        carries_the_method(&owner, name, false)
    }

    /// `_try_normalize_member_case`.
    fn try_normalize_member_case(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let object = match tree.kind(node) {
            Ps1::MemberAccess { object, .. } | Ps1::InvokeMember { object, .. } => *object,
            _ => return,
        };
        let Some(object) = object else { return };
        // The deepest frames of the reference below this method, measured (README, "Failures and
        // the frame budget"): `resolve_expression_type`, `_type_of_variable`, `type_at`,
        // `_type_at`, `binding_of` for a variable receiver.
        if matches!(tree.kind(object), Ps1::Variable { .. }) && !tree.probe(6) {
            return;
        }
        let obj_type = self.base.with_typing(|typed, _| resolve_expression_type(tree, object, Some(typed)));
        let Some(obj_type) = obj_type else { return };
        let Some(member_name) = get_member_name(tree, node) else { return };
        // `canonical_member_name`, `canonical_member`, `view_members`, `_member_surface`,
        // `resolve_type`, `_canonical_type_name`, `definition`.
        if !tree.probe(8) {
            return;
        }
        if let Some(canonical) = canonical_member_name(&obj_type, &member_name) {
            if canonical != member_name {
                set_member(tree, node, canonical);
                self.mark_changed(tree);
            }
        }
    }

    /// `_try_strip_name_on_string`.
    fn try_strip_name_on_string(&self, tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
        let member_name = get_member_name(tree, node)?;
        if pystr::lower(&member_name) != "name" {
            return None;
        }
        let Ps1::MemberAccess { object: Some(object), .. } = tree.kind(node) else { return None };
        matches!(tree.kind(*object), Ps1::StringLiteral { .. }).then_some(*object)
    }

    /// `_runs_get_member`.
    fn runs_get_member(&mut self, tree: &mut Ps1Tree, command: NodeId) -> bool {
        let cache = model_cache(&mut self.state, tree, command);
        let commands = cache.with(|c| c.commands(tree));
        if tree.failed() {
            return false;
        }
        let denotation = commands.denotation(tree, command);
        if !matches!(denotation.kind, CommandKind::Alias | CommandKind::Cmdlet) {
            return false;
        }
        pystr::lower(denotation.target.as_deref().unwrap_or("")) == "get-member"
    }

    /// `_try_resolve_get_member_index_name`.
    fn try_resolve_get_member_index_name(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let member_name = get_member_name(tree, node)?;
        if pystr::lower(&member_name) != "name" {
            return None;
        }
        let Ps1::MemberAccess { object: Some(obj), .. } = tree.kind(node) else { return None };
        let Ps1::IndexExpression { object, index: Some(index) } = tree.kind(*obj) else { return None };
        let (object, index) = (*object, *index);
        let Ps1::IntegerLiteral { raw, .. } = tree.kind(index) else { return None };
        let index = crate::scripts::ps1::model::integer_value(raw);
        let inner = unwrap_parens(tree, object?);
        if !matches!(tree.kind(inner), Ps1::Pipeline { .. }) {
            return None;
        }
        let get_member = pipeline_get_member(tree, inner)?;
        if !self.runs_get_member(tree, get_member) {
            return None;
        }
        let kind = members_listed(tree, get_member)?;
        let type_name = self.base.with_typing(|typed, _| pipeline_source_type(tree, inner, Some(typed)))?;
        let ordered = get_member_order(&type_name, kind)?;
        let index: usize = usize::try_from(&index).ok()?;
        let name = ordered.get(index)?.clone();
        Some(make_string_literal(tree, &name))
    }
}

/// `set_value(node, 'member', name)`: the member becomes the string `name`.
pub(crate) fn set_member(tree: &mut Ps1Tree, node: NodeId, name: String) {
    tree.edit(node, |kind| match kind {
        Ps1::MemberAccess { member, member_name, .. } | Ps1::InvokeMember { member, member_name, .. } => {
            *member = None;
            *member_name = name;
        }
        _ => {}
    });
}

impl Transformer<Ps1> for TypeSystemSimplifications {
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
                Ps1::MemberAccess { .. } => handler(tree, |tree| self.visit_member_access(tree, node)),
                Ps1::InvokeMember { .. } => handler(tree, |tree| self.visit_invoke_member(tree, node)),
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

/// One frame for a `visit_X` handler.
pub(crate) fn handler(tree: &mut Ps1Tree, body: impl FnOnce(&mut Ps1Tree) -> Option<NodeId>) -> Option<NodeId> {
    if !tree.enter(1) {
        return None;
    }
    let result = body(tree);
    tree.leave(1);
    result
}

/// The transformer class `Ps1TypeSystemSimplifications`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1TypeSystemSimplifications", || Box::new(TypeSystemSimplifications::new()))
}
