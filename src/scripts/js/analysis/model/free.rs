//! The free functions of `refinery.lib.scripts.js.analysis.model`, lines 783-2290: positions and
//! roles of references, patterns, statement lists, Annex B homes, stores, receivers.
//!
//! The recursive generators of the reference (`pattern_targets`) and `read_is_only_tested` do not
//! count frames yet: they recurse over the nesting of one pattern or one chain of `&&`/`||`, which
//! the parser bounds already (calibration against `djs_tdeep*` is pending, see PLAN.md).

use std::collections::{HashMap, HashSet};

use super::binding::{noted, noted_node, Arena, Binding, BindingId, ContainerRole, CopyId, JsModel, Role, Scope, ScopeKind};
use crate::scripts::base::units::covering_unit;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::environment::{FileKind, COMMONJS_WRAPPER_PARAMETERS};
use crate::scripts::js::analysis::reads::{self, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::builtins::PURE_INTRINSIC_ROOTS;
use crate::scripts::js::keys::{
    accessor_installs, call_reading_an_installer, code_key, key_is, key_may_be, key_spells, key_text, no_is_stricter, string_spells,
    KeyAssumptions,
};
use crate::scripts::js::model::{file_ended_inside, names_a_property, strip_parens, Js, JsTree, MethodKind, VarKind, ACCESSOR_INSTALL_METHODS};
use crate::scripts::js::strict::strict_mode_at;

pub const EXPORTS: &[&str] = &["exports"];
pub const LENGTH: &[&str] = &["length"];
pub const CALLEE_OR_LENGTH: &[&str] = &["callee", "length"];
pub const APPLY: &[&str] = &["apply"];
pub const BIND: &[&str] = &["bind"];
pub const CALL: &[&str] = &["call"];
pub const CALL_OR_APPLY: &[&str] = &["call", "apply"];
pub const CONSTRUCTOR: &[&str] = &["constructor"];
pub const FUNCTION: &[&str] = &["Function"];
pub const NAME: &[&str] = &["name"];
pub const REQUIRE: &[&str] = &["require"];
pub const NEW_TARGET_KEYS_READ_IN_PLACE: &[&str] = &["prototype", "name"];
pub const TRUSTED_SURFACE_KEYS: &[&str] = &["Function", "constructor"];
pub const FUNCTION_KEY: &[&str] = &["Function"];
pub const PROTO_KEY: &[&str] = &["__proto__"];

/// `REFLECTIVE_INTRINSICS`.
pub const REFLECTIVE_INTRINSICS: &[&str] = &["eval", "Function"];
/// `_PROTOTYPE_YIELDING_KEYS`.
pub const PROTOTYPE_YIELDING_KEYS: &[&str] = &["__proto__", "constructor"];
/// `_PROTOTYPE_KEEPING_KEYS`.
pub const PROTOTYPE_KEEPING_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];
/// `_PROTOTYPE_REFLECTING_CALLEES`.
pub const PROTOTYPE_REFLECTING_CALLEES: &[&str] = &["getPrototypeOf", "setPrototypeOf"];
/// `_DISPLACING_CHAIN_KEYS`.
pub const DISPLACING_CHAIN_KEYS: &[&str] = &["__proto__", "constructor", "__defineGetter__", "__defineSetter__"];
/// `_UNRESOLVABLE_TOLERANT_OPERATORS`.
pub const UNRESOLVABLE_TOLERANT_OPERATORS: &[&str] = &["typeof", "delete"];
/// `_IDENTITY_OPERATORS`.
pub const IDENTITY_OPERATORS: &[&str] = &["typeof", "void", "!"];
/// `_VERDICT_BINARY_OPERATORS`.
pub const VERDICT_BINARY_OPERATORS: &[&str] = &["===", "!=="];

/// `HOIST_BOUNDARY`: the function nodes and the class static block.
pub fn is_hoist_boundary(kind: &Js) -> bool {
    kind.is_function() || matches!(kind, Js::StaticBlock { .. })
}

/// `_PATTERN_CONTAINERS`.
pub fn is_pattern_container(kind: &Js) -> bool {
    matches!(
        kind,
        Js::ArrayExpression { .. } | Js::ArrayPattern { .. } | Js::ObjectExpression { .. } | Js::ObjectPattern { .. } | Js::RestElement { .. } | Js::SpreadElement { .. }
    )
}

/// `_TESTED_FORMS`: the `test` of an `if`, a loop with one, or a conditional.
pub fn tested_form_test(kind: &Js) -> Option<Option<NodeId>> {
    match kind {
        Js::IfStatement { test, .. }
        | Js::WhileStatement { test, .. }
        | Js::DoWhileStatement { test, .. }
        | Js::ForStatement { test, .. }
        | Js::ConditionalExpression { test, .. } => Some(*test),
        _ => None,
    }
}

/// `strip_parens` of an optional node compared to `node`.
#[inline]
pub fn strips_to(tree: &JsTree, operand: Option<NodeId>, node: NodeId) -> bool {
    strip_parens(tree, operand) == Some(node)
}

/// `is_use_position`.
pub fn is_use_position(tree: &JsTree, node: NodeId) -> bool {
    let Some(p) = tree.parent(node) else { return false };
    if names_a_property(tree, node) {
        return false;
    }
    match tree.kind(p) {
        Js::BreakStatement { label } | Js::ContinueStatement { label } | Js::LabeledStatement { label, .. } if *label == Some(node) => false,
        Js::ImportSpecifier { .. } | Js::ImportDefaultSpecifier { .. } | Js::ImportNamespaceSpecifier { .. } => false,
        _ => true,
    }
}

/// `name_uses_in_scope`: every use-position identifier within the scope whose name is one of
/// `names`, in the order of `Node.walk`.
pub fn name_uses_in_scope(tree: &JsTree, names: &HashSet<String>, scope: &Scope) -> Vec<NodeId> {
    let root = scope.node;
    let mut own = None;
    if scope.kind != ScopeKind::Name {
        if let Js::FunctionDeclaration { id, .. } | Js::FunctionExpression { id, .. } = tree.kind(root) {
            own = *id;
        }
    }
    let mut out = Vec::new();
    for node in tree.walk(root) {
        if Some(node) == own {
            continue;
        }
        if let Js::Identifier { name, .. } = tree.kind(node) {
            if names.contains(name) && is_use_position(tree, node) {
                out.push(node);
            }
        }
    }
    out
}

/// `is_unread_source`.
pub fn is_unread_source(tree: &JsTree, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::ErrorNode { .. }) || file_ended_inside(tree, node)
}

/// `pattern_targets`: every node standing in a binding position of a declaration target.
pub fn pattern_targets(tree: &JsTree, target: Option<NodeId>) -> Vec<NodeId> {
    let mut out = Vec::new();
    pattern_targets_into(tree, target, &mut out);
    out
}

/// One generator frame of the reference per level (`yield from pattern_targets(...)`).
fn pattern_targets_into(tree: &JsTree, target: Option<NodeId>, out: &mut Vec<NodeId>) {
    if !crate::scripts::js::frames::enter(tree, 1) {
        return;
    }
    pattern_targets_level(tree, target, out);
    crate::scripts::js::frames::leave(1);
}

fn pattern_targets_level(tree: &JsTree, target: Option<NodeId>, out: &mut Vec<NodeId>) {
    let Some(target) = target else { return };
    match tree.kind(target) {
        Js::ArrayPattern { elements, .. } => {
            for element in elements {
                pattern_targets_into(tree, *element, out);
            }
        }
        Js::ObjectPattern { properties, .. } => {
            for &prop in properties {
                match tree.kind(prop) {
                    Js::RestElement { argument } => pattern_targets_into(tree, *argument, out),
                    Js::Property { value, .. } => pattern_targets_into(tree, *value, out),
                    _ => out.push(prop),
                }
            }
        }
        Js::AssignmentPattern { left, .. } => pattern_targets_into(tree, *left, out),
        Js::RestElement { argument } => pattern_targets_into(tree, *argument, out),
        _ => out.push(target),
    }
}

/// `pattern_identifiers`.
pub fn pattern_identifiers(tree: &JsTree, target: Option<NodeId>) -> Vec<NodeId> {
    pattern_targets(tree, target).into_iter().filter(|n| matches!(tree.kind(*n), Js::Identifier { .. })).collect()
}

/// `pattern_binds_unread_names`.
pub fn pattern_binds_unread_names(tree: &JsTree, target: Option<NodeId>) -> bool {
    pattern_targets(tree, target).into_iter().any(|n| is_unread_source(tree, n))
}

/// `reference_role`.
pub fn reference_role(tree: &JsTree, node: NodeId) -> Role {
    let (governor, target) = governing_target(tree, node);
    let Some(g) = governor else { return Role::Read };
    match tree.kind(g) {
        Js::AssignmentExpression { left, operator, .. } if strips_to(tree, *left, target) => {
            if operator == "=" {
                Role::Write
            } else {
                Role::Readwrite
            }
        }
        Js::UpdateExpression { argument, .. } if strips_to(tree, *argument, target) => Role::Readwrite,
        Js::UnaryExpression { operator, operand, .. } if operator == "delete" && strips_to(tree, *operand, target) => Role::Readwrite,
        Js::ForInStatement { left, .. } | Js::ForOfStatement { left, .. } if strips_to(tree, *left, target) => Role::Write,
        _ => Role::Read,
    }
}

/// `enclosing_operator`: the nearest ancestor that is not merely a parenthesization.
pub fn enclosing_operator(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let mut parent = tree.parent(node);
    while let Some(p) = parent {
        if matches!(tree.kind(p), Js::ParenthesizedExpression { .. }) {
            parent = tree.parent(p);
        } else {
            break;
        }
    }
    parent
}

/// `is_plain_store_target`.
pub fn is_plain_store_target(tree: &JsTree, node: NodeId) -> bool {
    match enclosing_operator(tree, node).map(|p| tree.kind(p)) {
        Some(Js::AssignmentExpression { left, operator, .. }) => operator == "=" && strips_to(tree, *left, node),
        _ => false,
    }
}

/// `_tests_or_replaces_the_exports`.
pub fn tests_or_replaces_the_exports(tree: &JsTree, reference: NodeId) -> bool {
    let Some(parent) = enclosing_operator(tree, reference) else { return false };
    match tree.kind(parent) {
        Js::UnaryExpression { operator, .. } => operator == "typeof",
        Js::BinaryExpression { left, operator, right } => {
            if !matches!(operator.as_str(), "==" | "!=" | "===" | "!==") {
                return false;
            }
            [*left, *right].iter().any(|side| matches!(strip_parens(tree, *side).map(|s| tree.kind(s)), Some(Js::NullLiteral {})))
        }
        Js::MemberExpression { object, .. } => {
            strips_to(tree, *object, reference)
                && is_plain_store_target(tree, parent)
                && key_is(tree, parent, EXPORTS, &no_is_stricter())
        }
        _ => false,
    }
}

/// `_governing_target`: the first ancestor that does not continue the target, and the operand it
/// sees.
pub fn governing_target(tree: &JsTree, node: NodeId) -> (Option<NodeId>, NodeId) {
    let mut cursor = node;
    let mut parent = enclosing_operator(tree, cursor);
    while let Some(p) = parent {
        match tree.kind(p) {
            Js::Property { value, shorthand, .. } => {
                let value = strip_parens(tree, *value);
                if value != Some(cursor) {
                    let shorthand_default = *shorthand
                        && match value.map(|v| tree.kind(v)) {
                            Some(Js::AssignmentPattern { left, .. }) => strips_to(tree, *left, cursor),
                            _ => false,
                        };
                    if !shorthand_default {
                        break;
                    }
                }
            }
            Js::AssignmentPattern { left, .. } => {
                if !strips_to(tree, *left, cursor) {
                    break;
                }
            }
            kind if !is_pattern_container(kind) => break,
            _ => {}
        }
        cursor = p;
        parent = enclosing_operator(tree, cursor);
    }
    (parent, cursor)
}

/// `_is_unary_operand`.
pub fn is_unary_operand(tree: &JsTree, governor: Option<NodeId>, node: NodeId, operators: &[&str]) -> bool {
    match governor.map(|g| tree.kind(g)) {
        Some(Js::UnaryExpression { operator, operand, .. }) => operators.contains(&operator.as_str()) && strips_to(tree, *operand, node),
        _ => false,
    }
}

/// `tolerates_unresolvable`.
pub fn tolerates_unresolvable(tree: &JsTree, node: NodeId) -> bool {
    is_unary_operand(tree, enclosing_operator(tree, node), node, UNRESOLVABLE_TOLERANT_OPERATORS)
}

/// `container_reference_role`.
pub fn container_reference_role(tree: &JsTree, node: NodeId) -> ContainerRole {
    let parent = enclosing_operator(tree, node);
    if let Some(p) = parent {
        match tree.kind(p) {
            Js::MemberExpression { object, .. } if strips_to(tree, *object, node) => {
                let mut member = p;
                while let Some(outer) = enclosing_member_access(tree, member) {
                    member = outer;
                }
                if is_invocation_of(tree, enclosing_operator(tree, member), member) {
                    return ContainerRole::MemberCall;
                }
                return if is_member_write_target(tree, member) { ContainerRole::MemberWrite } else { ContainerRole::MemberRead };
            }
            Js::AssignmentExpression { left, operator, .. } if strips_to(tree, *left, node) && operator == "=" => {
                return ContainerRole::Rebind;
            }
            Js::VariableDeclarator { id, .. } if *id == Some(node) => return ContainerRole::Rebind,
            _ => {}
        }
    }
    if read_forwards_no_alias(tree, node) {
        return ContainerRole::VerdictRead;
    }
    ContainerRole::Escape
}

/// `_is_invocation_of`: whether `node` invokes `callee` (a call or a tagged template).
pub fn is_invocation_of(tree: &JsTree, node: Option<NodeId>, callee: NodeId) -> bool {
    match node.map(|n| tree.kind(n)) {
        Some(Js::CallExpression { callee: c, .. }) => strips_to(tree, *c, callee),
        Some(Js::TaggedTemplateExpression { tag, .. }) => strips_to(tree, *tag, callee),
        _ => false,
    }
}

/// `is_invocation_target`.
pub fn is_invocation_target(tree: &JsTree, node: NodeId) -> bool {
    is_invocation_of(tree, enclosing_operator(tree, node), node)
}

/// `is_constructed_or_invoked`.
pub fn is_constructed_or_invoked(tree: &JsTree, node: NodeId) -> bool {
    if is_invocation_target(tree, node) {
        return true;
    }
    match enclosing_operator(tree, node).map(|o| tree.kind(o)) {
        Some(Js::NewExpression { callee, .. }) => strips_to(tree, *callee, node),
        _ => false,
    }
}

/// `is_member_write_target`.
pub fn is_member_write_target(tree: &JsTree, member: NodeId) -> bool {
    reference_role(tree, member) != Role::Read
}

/// `is_binding_site`.
pub fn is_binding_site(tree: &JsTree, node: NodeId) -> bool {
    match tree.parent(node).map(|p| tree.kind(p)) {
        Some(Js::VariableDeclarator { id, .. }) | Some(Js::FunctionDeclaration { id, .. }) => *id == Some(node),
        _ => false,
    }
}

/// `names_read_in`.
pub fn names_read_in(tree: &JsTree, root: NodeId) -> HashSet<String> {
    let mut out = HashSet::new();
    for node in tree.walk(root) {
        if let Js::Identifier { name, .. } = tree.kind(node) {
            if !is_binding_site(tree, node) && !is_simple_assignment_target(tree, node) {
                out.insert(name.clone());
            }
        }
    }
    out
}

/// `is_simple_assignment_target`.
pub fn is_simple_assignment_target(tree: &JsTree, node: NodeId) -> bool {
    let (governor, target) = governing_target(tree, node);
    match governor.map(|g| tree.kind(g)) {
        Some(Js::AssignmentExpression { left, operator, .. }) => operator == "=" && strips_to(tree, *left, target),
        _ => false,
    }
}

/// `_read_forwards_no_alias`.
pub fn read_forwards_no_alias(tree: &JsTree, node: NodeId) -> bool {
    let Some(governor) = enclosing_operator(tree, node) else { return false };
    let kind = tree.kind(governor);
    match kind {
        Js::UnaryExpression { operator, operand, .. } => IDENTITY_OPERATORS.contains(&operator.as_str()) && strips_to(tree, *operand, node),
        Js::BinaryExpression { operator, .. } => VERDICT_BINARY_OPERATORS.contains(&operator.as_str()),
        _ => match tested_form_test(kind) {
            Some(test) => strips_to(tree, test, node),
            None => false,
        },
    }
}

/// `_member_reaches_dispatch_surface`.
pub fn member_reaches_dispatch_surface(tree: &JsTree, member: NodeId, assumptions: &KeyAssumptions) -> bool {
    if key_is(tree, member, PROTOTYPE_REFLECTING_CALLEES, assumptions) {
        return true;
    }
    if !key_may_be(tree, member, PROTOTYPE_YIELDING_KEYS) {
        return false;
    }
    prototype_surface_escapes(tree, member)
}

/// `_function_reaches_its_prototype`.
pub fn function_reaches_its_prototype(tree: &JsTree, read: NodeId) -> bool {
    if call_of(tree, read).is_some() || read_forwards_no_alias(tree, read) {
        return false;
    }
    let Some(access) = enclosing_member_access(tree, read) else { return true };
    if !key_may_be(tree, access, PROTOTYPE_KEEPING_KEYS) {
        return false;
    }
    key_text(tree, access).is_none() || prototype_surface_escapes(tree, access)
}

/// `_prototype_surface_escapes`.
pub fn prototype_surface_escapes(tree: &JsTree, access: NodeId) -> bool {
    let mut cursor = access;
    loop {
        let Some(outer) = enclosing_member_access(tree, cursor) else {
            if is_invocation_of(tree, enclosing_operator(tree, cursor), cursor) {
                return false;
            }
            if is_member_write_target(tree, cursor) {
                return false;
            }
            return !read_forwards_no_alias(tree, cursor);
        };
        if key_may_be(tree, outer, PROTOTYPE_KEEPING_KEYS) {
            cursor = outer;
            continue;
        }
        return is_member_write_target(tree, outer);
    }
}

/// `walk_skipping_functions`: the statements and their descendants, not descending into a
/// function or a static block (which are yielded).
pub fn walk_skipping_functions(tree: &JsTree, stmts: &[NodeId]) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack: Vec<NodeId> = stmts.iter().rev().copied().collect();
    while let Some(node) = stack.pop() {
        out.push(node);
        if is_hoist_boundary(tree.kind(node)) {
            continue;
        }
        stack.extend(tree.children(node).into_iter().rev());
    }
    out
}

/// `statement_list_of`: the statements `node` holds, `None` where it holds none.
pub fn statement_list_of(tree: &JsTree, node: NodeId) -> Option<Vec<NodeId>> {
    match tree.kind(node) {
        Js::Script { body, .. } | Js::BlockStatement { body, .. } | Js::StaticBlock { body, .. } | Js::SwitchCase { body, .. } => Some(body.clone()),
        Js::SwitchStatement { cases, .. } => {
            let mut out = Vec::new();
            for &case in cases {
                if let Js::SwitchCase { body, .. } = tree.kind(case) {
                    out.extend(body.iter().copied());
                }
            }
            Some(out)
        }
        kind if kind.is_function() => match kind.function_body().map(|b| tree.kind(b)) {
            Some(Js::BlockStatement { body, .. }) => Some(body.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// `is_a_var_home`.
pub fn is_a_var_home(tree: &JsTree, node: NodeId) -> bool {
    let kind = tree.kind(node);
    matches!(kind, Js::Script { .. }) || is_hoist_boundary(kind)
}

/// `declaration_under_export`.
pub fn declaration_under_export(tree: &JsTree, statement: Option<NodeId>) -> Option<NodeId> {
    let mut statement = statement;
    while let Some(s) = statement {
        match tree.kind(s) {
            Js::ExportNamedDeclaration { declaration, .. } | Js::ExportDefaultDeclaration { declaration } => {
                match declaration {
                    Some(inner) if tree.kind(*inner).is_statement() => statement = Some(*inner),
                    _ => break,
                }
            }
            _ => break,
        }
    }
    statement
}

/// `_writes_the_statement_of`.
pub fn writes_the_statement_of(tree: &JsTree, parent: NodeId, child: NodeId) -> bool {
    match tree.kind(parent) {
        Js::LabeledStatement { body, .. } => *body == Some(child),
        Js::ExportNamedDeclaration { declaration, .. } | Js::ExportDefaultDeclaration { declaration } => *declaration == Some(child),
        _ => false,
    }
}

/// `statement_list_holding`.
pub fn statement_list_holding(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let mut cursor = node;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        if !writes_the_statement_of(tree, p, cursor) {
            break;
        }
        cursor = p;
        parent = tree.parent(p);
    }
    if let Some(p) = parent {
        if matches!(tree.kind(p), Js::SwitchCase { .. }) {
            parent = tree.parent(p);
        }
    }
    let parent = parent?;
    if statement_list_of(tree, parent).is_some() {
        Some(parent)
    } else {
        None
    }
}

/// `lexically_declared_names`.
pub fn lexically_declared_names(tree: &JsTree, statements: &[NodeId]) -> HashSet<String> {
    let mut names = HashSet::new();
    for &statement in statements {
        let mut statement = declaration_under_export(tree, Some(statement));
        while let Some(s) = statement {
            match tree.kind(s) {
                Js::LabeledStatement { body, .. } => statement = declaration_under_export(tree, *body),
                _ => break,
            }
        }
        let Some(s) = statement else { continue };
        match tree.kind(s) {
            Js::VariableDeclaration { declarations, kind: VarKind::Let | VarKind::Const } => {
                for &declarator in declarations {
                    if let Js::VariableDeclarator { id, .. } = tree.kind(declarator) {
                        for ident in pattern_identifiers(tree, *id) {
                            if let Some(name) = tree.kind(ident).identifier_name() {
                                names.insert(name.to_string());
                            }
                        }
                    }
                }
            }
            Js::ClassDeclaration { id: Some(id), .. } => {
                if let Some(name) = tree.kind(*id).identifier_name() {
                    names.insert(name.to_string());
                }
            }
            _ => {}
        }
    }
    names
}

/// `LexicalNameCache`: the lexically declared names of each statement list a walk passes.
#[derive(Default, Debug, Clone)]
pub struct LexicalNameCache {
    names: HashMap<NodeId, HashSet<String>>,
}

impl LexicalNameCache {
    pub fn new() -> LexicalNameCache {
        LexicalNameCache::default()
    }

    /// `note`.
    pub fn note(&mut self, holder: NodeId, names: HashSet<String>) {
        self.names.insert(holder, names);
    }

    /// `declares`.
    pub fn declares(&mut self, tree: &JsTree, holder: NodeId, name: &str) -> bool {
        if !self.names.contains_key(&holder) {
            let statements = statement_list_of(tree, holder);
            let mut names = match &statements {
                None => HashSet::new(),
                Some(s) => lexically_declared_names(tree, s),
            };
            if let Some(s) = &statements {
                if !hoists_its_functions(tree, holder) {
                    names.extend(lexical_function_names(tree, s));
                }
            }
            self.names.insert(holder, names);
        }
        self.names[&holder].contains(name)
    }
}

/// `hoists_its_functions`.
pub fn hoists_its_functions(tree: &JsTree, holder: NodeId) -> bool {
    if is_a_var_home(tree, holder) {
        return true;
    }
    match tree.parent(holder) {
        Some(p) => {
            let kind = tree.kind(p);
            kind.is_function() && kind.function_body() == Some(holder)
        }
        None => false,
    }
}

/// `_lexical_function_names`.
pub fn lexical_function_names(tree: &JsTree, statements: &[NodeId]) -> HashSet<String> {
    let mut out = HashSet::new();
    for &statement in statements {
        if let Js::FunctionDeclaration { id: Some(id), generator, is_async, .. } = tree.kind(statement) {
            if *generator || *is_async {
                if let Some(name) = tree.kind(*id).identifier_name() {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out
}

/// `_head_declares_lexically`.
pub fn head_declares_lexically(tree: &JsTree, node: NodeId, name: &str) -> bool {
    let head = match tree.kind(node) {
        Js::ForStatement { init, .. } => *init,
        Js::ForInStatement { left, .. } | Js::ForOfStatement { left, .. } => *left,
        _ => return false,
    };
    match head {
        Some(h) if matches!(tree.kind(h), Js::VariableDeclaration { .. }) => lexically_declared_names(tree, &[h]).contains(name),
        _ => false,
    }
}

fn function_declaration_name(tree: &JsTree, declaration: NodeId) -> Option<String> {
    match tree.kind(declaration) {
        Js::FunctionDeclaration { id: Some(id), .. } => tree.kind(*id).identifier_name().map(str::to_string),
        _ => None,
    }
}

/// `_annex_b_copy_home`.
pub fn annex_b_copy_home(tree: &JsTree, declaration: NodeId, file_kind: FileKind, cache: Option<&mut LexicalNameCache>) -> Option<NodeId> {
    let mut own = LexicalNameCache::new();
    let cache = cache.unwrap_or(&mut own);
    let home = statement_list_holding(tree, declaration);
    if let Some(h) = home {
        if is_a_var_home(tree, h) {
            return Some(h);
        }
    }
    let (generator, is_async) = match tree.kind(declaration) {
        Js::FunctionDeclaration { generator, is_async, .. } => (*generator, *is_async),
        _ => (false, false),
    };
    if generator || is_async || file_kind == FileKind::EsModule {
        return None;
    }
    if let Some(p) = tree.parent(declaration) {
        if strict_at(tree, p) {
            return None;
        }
    }
    let name = function_declaration_name(tree, declaration)?;
    let mut cursor = tree.parent(declaration);
    while let Some(c) = cursor {
        if cache.declares(tree, c, &name) || head_declares_lexically(tree, c, &name) {
            return None;
        }
        if let Js::CatchClause { param: Some(param), .. } = tree.kind(c) {
            if !matches!(tree.kind(*param), Js::Identifier { .. })
                && pattern_identifiers(tree, Some(*param)).iter().any(|i| tree.kind(*i).identifier_name() == Some(name.as_str()))
            {
                return None;
            }
        }
        if is_a_var_home(tree, c) {
            if matches!(tree.kind(c), Js::Script { .. }) && file_kind.may_be_commonjs() && COMMONJS_WRAPPER_PARAMETERS.contains(&name.as_str()) {
                return None;
            }
            if let Some(params) = tree.kind(c).function_params() {
                for &param in params {
                    if pattern_identifiers(tree, Some(param)).iter().any(|i| tree.kind(*i).identifier_name() == Some(name.as_str())) {
                        return None;
                    }
                }
            }
            return Some(c);
        }
        cursor = tree.parent(c);
    }
    None
}

/// `annex_b_var_home`.
pub fn annex_b_var_home(tree: &JsTree, declaration: NodeId, file_kind: FileKind, cache: Option<&mut LexicalNameCache>) -> Option<NodeId> {
    let target = annex_b_target(tree, declaration, file_kind, cache)?;
    if target.own_arguments {
        return None;
    }
    Some(target.home)
}

/// `AnnexBTarget`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct AnnexBTarget {
    pub home: NodeId,
    pub own_arguments: bool,
}

/// `annex_b_target`.
pub fn annex_b_target(tree: &JsTree, declaration: NodeId, file_kind: FileKind, cache: Option<&mut LexicalNameCache>) -> Option<AnnexBTarget> {
    let home = annex_b_copy_home(tree, declaration, file_kind, cache)?;
    Some(AnnexBTarget { home, own_arguments: writes_own_arguments(tree, declaration, home, file_kind) })
}

/// `_writes_own_arguments`.
pub fn writes_own_arguments(tree: &JsTree, declaration: NodeId, home: NodeId, file_kind: FileKind) -> bool {
    if function_declaration_name(tree, declaration).as_deref() != Some("arguments") {
        return false;
    }
    if let Some(held) = statement_list_holding(tree, declaration) {
        if hoists_its_functions(tree, held) {
            return false;
        }
    }
    let kind = tree.kind(home);
    if matches!(kind, Js::Script { .. }) {
        return file_kind.may_be_commonjs();
    }
    kind.is_function() && !matches!(kind, Js::ArrowFunctionExpression { .. })
}

/// `annex_b_function_home`.
pub fn annex_b_function_home(tree: &JsTree, declaration: NodeId, cache: Option<&mut LexicalNameCache>) -> Option<NodeId> {
    let home = annex_b_var_home(tree, declaration, FileKind::Script, cache)?;
    if matches!(tree.kind(home), Js::Script { .. }) {
        None
    } else {
        Some(home)
    }
}

/// `_itself_or_its_annex_b_copy`.
pub fn itself_or_its_annex_b_copy(arena: &Arena, binding: BindingId, holds: &mut dyn FnMut(BindingId) -> bool) -> bool {
    if holds(binding) {
        return true;
    }
    let copies = arena[binding].copies_made.clone();
    copies.into_iter().any(|copy| holds(arena[copy].var))
}

/// `annex_b_suppressor_names`.
pub fn annex_b_suppressor_names(tree: &JsTree, declaration: NodeId, file_kind: FileKind, cache: Option<&mut LexicalNameCache>) -> HashSet<String> {
    let names = lexically_declared_names(tree, &[declaration]);
    if names.is_empty() {
        return HashSet::new();
    }
    let Some(home) = statement_list_holding(tree, declaration) else { return HashSet::new() };
    let Some(stmts) = statement_list_of(tree, home) else { return HashSet::new() };
    let mut own = LexicalNameCache::new();
    let cache = cache.unwrap_or(&mut own);
    let mut suppressed = HashSet::new();
    for node in walk_skipping_functions(tree, &stmts) {
        if let Some(name) = function_declaration_name(tree, node) {
            if names.contains(&name) && !suppressed.contains(&name) && annex_b_var_home(tree, node, file_kind, Some(cache)).is_none() {
                suppressed.insert(name);
            }
        }
    }
    suppressed
}

/// `_copy_made_by` (a read path of `ReadKind.RESOLUTION`).
pub fn copy_made_by(arena: &Arena, binding: &Binding, declaration: Option<NodeId>) -> Option<CopyId> {
    noted(ReadKind::Resolution, binding.id);
    binding.copies_made.iter().copied().find(|c| Some(arena[*c].declaration) == declaration)
}

/// `_scope_node_of` (a read path of `ReadKind.RESOLUTION`).
pub fn scope_node_of(arena: &Arena, binding: &Binding) -> NodeId {
    noted(ReadKind::Resolution, binding.id);
    arena[binding.scope].node
}

/// `_referenced` (a read path of `ReadKind.REFERENCES`).
pub fn referenced(binding: &Binding) -> bool {
    noted(ReadKind::References, binding.id);
    !binding.reads.is_empty() || !binding.dynamic_refs.is_empty()
}

/// `_reached` (a read path of `ReadKind.RESOLUTION`).
pub fn reached(binding: &Binding) -> bool {
    noted(ReadKind::Resolution, binding.id);
    binding.exported || binding.reachable_through_a_handed_object
}

/// `declaration_named_by`.
pub fn declaration_named_by(tree: &JsTree, name: NodeId) -> Option<NodeId> {
    let parent = tree.parent(name)?;
    if !matches!(tree.kind(parent), Js::FunctionDeclaration { .. } | Js::ClassDeclaration { .. }) {
        return None;
    }
    match tree.owning_field(name) {
        Some((_, "id")) => Some(parent),
        _ => None,
    }
}

/// `_copy_received_by`.
pub fn copy_received_by(arena: &Arena, binding: &Binding, declaration: Option<NodeId>) -> Option<CopyId> {
    binding.copies_received.iter().copied().find(|c| Some(arena[*c].declaration) == declaration)
}

/// `stored_value`.
pub fn stored_value(tree: &JsTree, write: NodeId) -> Option<NodeId> {
    if !matches!(tree.kind(write), Js::Identifier { .. }) {
        return None;
    }
    let parent = enclosing_operator(tree, write)?;
    match tree.kind(parent) {
        Js::AssignmentExpression { right, .. } => {
            if is_plain_store_target(tree, write) && right.is_some() {
                return strip_parens(tree, *right);
            }
            None
        }
        Js::VariableDeclarator { id, init } => {
            if *id == Some(write) && init.is_some() && !loop_head_assigns(tree, parent) {
                return *init;
            }
            None
        }
        _ => None,
    }
}

/// `_GOVERNING_A_STORE`.
fn governs_a_store(kind: &Js) -> bool {
    matches!(kind, Js::VariableDeclarator { .. } | Js::AssignmentExpression { .. } | Js::UpdateExpression { .. })
}

fn names_its_declaration(tree: &JsTree, site: NodeId) -> Option<NodeId> {
    let parent = tree.parent(site)?;
    match tree.kind(parent) {
        Js::FunctionDeclaration { id, .. } | Js::ClassDeclaration { id, .. } if *id == Some(site) => Some(parent),
        _ => None,
    }
}

/// `store_watched`.
pub fn store_watched(tree: &JsTree, site: NodeId, unit: NodeId) -> Option<(NodeId, bool)> {
    if names_its_declaration(tree, site).is_some() {
        return None;
    }
    let mut holder = site;
    let mut parent = tree.parent(site);
    while parent != Some(unit) {
        let p = parent?;
        if governs_a_store(tree.kind(p)) {
            return Some((p, true));
        }
        holder = p;
        parent = tree.parent(p);
    }
    Some((holder, false))
}

/// `_may_store_another_value`.
pub fn may_store_another_value(
    tree: &JsTree,
    site: NodeId,
    unit: NodeId,
    known: Option<&HashSet<NodeId>>,
    resolved_again: &HashSet<NodeId>,
    since: u64,
) -> bool {
    let changed = |node: NodeId| -> bool {
        known.map_or(false, |k| !k.contains(&node)) || resolved_again.contains(&node) || tree.tree_version(node) > since
    };
    if let Some(declaration) = names_its_declaration(tree, site) {
        return known.map_or(false, |k| !k.contains(&declaration));
    }
    let Some((node, governs)) = store_watched(tree, site, unit) else { return true };
    changed(node) || (!governs && tree.written_since(unit, since))
}

/// `loop_head_assigns`.
pub fn loop_head_assigns(tree: &JsTree, declarator: NodeId) -> bool {
    let Some(declaration) = tree.parent(declarator) else { return false };
    if !matches!(tree.kind(declaration), Js::VariableDeclaration { .. }) {
        return false;
    }
    match tree.parent(declaration).map(|h| tree.kind(h)) {
        Some(Js::ForInStatement { left, .. }) | Some(Js::ForOfStatement { left, .. }) => *left == Some(declaration),
        _ => false,
    }
}

/// `declares_without_storing`.
pub fn declares_without_storing(tree: &JsTree, declared: NodeId) -> bool {
    match tree.parent(declared) {
        Some(d) => matches!(tree.kind(d), Js::VariableDeclarator { init: None, .. }) && !loop_head_assigns(tree, d),
        None => false,
    }
}

/// `enclosing_function`.
pub fn enclosing_function(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let mut cursor = tree.parent(node);
    while let Some(c) = cursor {
        if tree.kind(c).is_function() {
            return Some(c);
        }
        cursor = tree.parent(c);
    }
    None
}

/// `lets_another_module_run`.
pub fn lets_another_module_run(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::ImportDeclaration { .. } | Js::ExportAllDeclaration { .. } => true,
        Js::ExportNamedDeclaration { source, .. } => source.is_some(),
        _ => false,
    }
}

/// `walk_receiver_scope`: every node sharing the receiver of `root`, in the order of the stack walk
/// of the reference.
pub fn walk_receiver_scope(tree: &JsTree, root: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        out.push(node);
        let kind = tree.kind(node);
        if matches!(kind, Js::FunctionExpression { .. } | Js::FunctionDeclaration { .. }) && node != root {
            continue;
        }
        if let Js::ClassDeclaration { super_class, body, .. } | Js::ClassExpression { super_class, body, .. } = kind {
            if let Some(s) = super_class {
                stack.push(*s);
            }
            if let Some(b) = body {
                if let Js::ClassBody { body: members, .. } = tree.kind(*b) {
                    for &member in members {
                        match tree.kind(member) {
                            Js::StaticBlock { .. } | Js::ErrorNode { .. } => continue,
                            Js::MethodDefinition { key, computed, .. } | Js::PropertyDefinition { key, computed, .. } => {
                                if *computed {
                                    if let Some(k) = key {
                                        stack.push(*k);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            continue;
        }
        stack.extend(tree.children(node));
    }
    out
}

/// `_shares_the_receiver_of`.
pub fn shares_the_receiver_of(tree: &JsTree, parent: NodeId, child: NodeId) -> bool {
    match tree.kind(parent) {
        Js::FunctionExpression { .. } | Js::FunctionDeclaration { .. } | Js::StaticBlock { .. } => false,
        Js::MethodDefinition { key, computed, .. } | Js::PropertyDefinition { key, computed, .. } => *computed && *key == Some(child),
        Js::ClassDeclaration { super_class, body, .. } | Js::ClassExpression { super_class, body, .. } => {
            *super_class == Some(child) || *body == Some(child)
        }
        _ => true,
    }
}

/// `is_the_this_of_a_script` (a read path of `ReadKind.STANDING` without subject: noted by
/// `receiver_owner`).
pub fn is_the_this_of_a_script(tree: &JsTree, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::ThisExpression {}) && receiver_owner(tree, node).is_none()
}

/// `receiver_owner`.
pub fn receiver_owner(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let noting = reads::notes_the_code_around();
    let mut child = node;
    let mut cursor = tree.parent(node);
    while let Some(c) = cursor {
        if noting && (MODEL_UNITS.is_unit)(tree, child) {
            reads::read_the_code_of::<JsModel>(Some(child));
        }
        if !shares_the_receiver_of(tree, c, child) {
            if noting {
                reads::read_the_code_of::<JsModel>(Some(covering_unit(tree, &MODEL_UNITS, child, None)));
            }
            return Some(c);
        }
        child = c;
        cursor = tree.parent(c);
    }
    None
}

fn is_arguments_use(tree: &JsTree, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::Identifier { name, .. } if name == "arguments") && is_use_position(tree, node)
}

/// `references_own_arguments`.
pub fn references_own_arguments(tree: &JsTree, function: NodeId) -> bool {
    walk_receiver_scope(tree, function).into_iter().any(|n| is_arguments_use(tree, n))
}

/// `arguments_name_their_function`.
pub fn arguments_name_their_function(tree: &JsTree, function: NodeId) -> bool {
    if matches!(tree.kind(function), Js::ArrowFunctionExpression { .. }) || strict_at(tree, function) {
        return false;
    }
    for node in walk_receiver_scope(tree, function) {
        if !is_arguments_use(tree, node) {
            continue;
        }
        let parent = enclosing_operator(tree, node);
        if let Some(p) = parent {
            match tree.kind(p) {
                Js::SpreadElement { .. } => continue,
                Js::MemberExpression { object, computed, .. } if strips_to(tree, *object, node) && !is_member_write_target(tree, p) => {
                    if *computed && names_an_index(tree, p) {
                        continue;
                    }
                    if key_is(tree, p, LENGTH, &no_is_stricter()) {
                        continue;
                    }
                }
                Js::CallExpression { callee, arguments, .. } if arguments.len() == 2 && strips_to(tree, Some(arguments[1]), node) => {
                    if let Some(c) = strip_parens(tree, *callee) {
                        if matches!(tree.kind(c), Js::MemberExpression { .. }) && key_is(tree, c, APPLY, &no_is_stricter()) {
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        return true;
    }
    false
}

fn is_new_target_access(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::MemberExpression { object: Some(o), .. } => matches!(tree.kind(*o), Js::Identifier { name, .. } if name == "new"),
        _ => false,
    }
}

/// `references_new_target`.
pub fn references_new_target(tree: &JsTree, root: NodeId) -> bool {
    walk_receiver_scope(tree, root).into_iter().any(|n| is_new_target_access(tree, n))
}

/// `_constructs_unseen`.
pub fn constructs_unseen(tree: &JsTree, node: NodeId, assumptions: &KeyAssumptions) -> bool {
    if !matches!(tree.kind(node), Js::MemberExpression { .. }) {
        return false;
    }
    if is_new_target_access(tree, node) {
        if read_is_only_tested(tree, node, true) {
            return false;
        }
        let parent = enclosing_member_access(tree, node);
        return !match parent {
            Some(p) => !is_member_write_target(tree, p) && key_is(tree, p, NEW_TARGET_KEYS_READ_IN_PLACE, &no_is_stricter()),
            None => false,
        };
    }
    match enclosing_operator(tree, node).map(|p| tree.kind(p)) {
        Some(Js::NewExpression { callee, .. }) if strips_to(tree, *callee, node) => {}
        _ => return false,
    }
    code_key(tree, node, CONSTRUCTOR, assumptions, None).is_some()
}

fn is_pure_intrinsic_root(name: &str) -> bool {
    PURE_INTRINSIC_ROOTS.contains(name)
}

/// `_writes_a_trusted_root`.
pub fn writes_a_trusted_root(tree: &JsTree, node: NodeId) -> bool {
    let target = match tree.kind(node) {
        Js::Identifier { name, .. } => return is_pure_intrinsic_root(name) && reference_role(tree, node) != Role::Read,
        Js::AssignmentExpression { left, .. } => *left,
        Js::UpdateExpression { argument, .. } => *argument,
        _ => return false,
    };
    match target.map(|t| tree.kind(t)) {
        Some(Js::MemberExpression { object: Some(o), .. }) => match tree.kind(*o) {
            Js::Identifier { name, .. } => is_pure_intrinsic_root(name),
            _ => false,
        },
        _ => false,
    }
}

/// `_destructures_an_installer`.
pub fn destructures_an_installer(tree: &JsTree, node: NodeId, assumptions: &KeyAssumptions) -> bool {
    matches!(tree.kind(node), Js::Property { .. })
        && matches!(tree.parent(node).map(|p| tree.kind(p)), Some(Js::ObjectPattern { .. }))
        && key_is(tree, node, ACCESSOR_INSTALL_METHODS, assumptions)
}

/// `read_is_only_tested`: one frame per level, `enclosing_operator` a leaf one deeper.
pub fn read_is_only_tested(tree: &JsTree, node: NodeId, loosely: bool) -> bool {
    use crate::scripts::js::frames;
    if !frames::enter(tree, 1) {
        return false;
    }
    let tested = frames::probe(tree, 1) && read_is_only_tested_level(tree, node, loosely);
    frames::leave(1);
    tested
}

fn read_is_only_tested_level(tree: &JsTree, node: NodeId, loosely: bool) -> bool {
    let Some(parent) = enclosing_operator(tree, node) else { return false };
    let kind = tree.kind(parent);
    match kind {
        Js::UnaryExpression { operator, .. } => matches!(operator.as_str(), "typeof" | "!" | "void"),
        Js::BinaryExpression { operator, .. } => {
            if loosely {
                matches!(operator.as_str(), "===" | "!==" | "==" | "!=")
            } else {
                matches!(operator.as_str(), "===" | "!==")
            }
        }
        Js::LogicalExpression { left, operator, .. } => {
            if operator == "&&" && strips_to(tree, *left, node) {
                return true;
            }
            read_is_only_tested(tree, parent, loosely)
        }
        _ => match tested_form_test(kind) {
            Some(test) => strips_to(tree, test, node),
            None => false,
        },
    }
}

/// `_constructor_read_is_harmless`.
pub fn constructor_read_is_harmless(tree: &JsTree, node: NodeId) -> bool {
    if let Some(parent) = enclosing_operator(tree, node) {
        match tree.kind(parent) {
            Js::NewExpression { callee, .. } if strips_to(tree, *callee, node) => return true,
            Js::MemberExpression { object, .. } if strips_to(tree, *object, node) => {
                return !is_member_write_target(tree, parent) && key_is(tree, parent, NAME, &no_is_stricter());
            }
            Js::BinaryExpression { operator, .. } if operator == "instanceof" => return true,
            _ => {}
        }
    }
    read_is_only_tested(tree, node, true)
}

/// `_lets_a_constructor_escape`.
pub fn lets_a_constructor_escape(tree: &JsTree, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::StringLiteral { .. } | Js::TemplateLiteral { .. } => string_spells(tree, Some(node), "constructor"),
        Js::MemberExpression { .. } => {
            key_spells(tree, node, "constructor") && !is_member_write_target(tree, node) && !constructor_read_is_harmless(tree, node)
        }
        Js::Property { .. } if matches!(tree.parent(node).map(|p| tree.kind(p)), Some(Js::ObjectPattern { .. })) => {
            key_may_be(tree, node, CONSTRUCTOR)
        }
        _ => false,
    }
}

/// `_key_a_store_spells`.
pub fn key_a_store_spells(tree: &JsTree, store: NodeId) -> Option<String> {
    let Js::AssignmentExpression { left, .. } = tree.kind(store) else { return None };
    let target = strip_parens(tree, *left)?;
    if !matches!(tree.kind(target), Js::MemberExpression { .. }) {
        return None;
    }
    key_text(tree, target)
}

/// `_declared_parameter`: the function, the position and the default of a plain parameter name.
pub fn declared_parameter(tree: &JsTree, declaration: NodeId) -> Option<(NodeId, usize, Option<NodeId>)> {
    let mut parameter = declaration;
    let mut parent = tree.parent(declaration);
    let mut default = None;
    if let Some(p) = parent {
        if let Js::AssignmentPattern { left, right } = tree.kind(p) {
            if *left == Some(declaration) {
                parameter = p;
                default = *right;
                parent = tree.parent(p);
            }
        }
    }
    let parent = parent?;
    let params = tree.kind(parent).function_params()?;
    params.iter().position(|c| *c == parameter).map(|position| (parent, position, default))
}

/// `constructed_class`.
pub fn constructed_class(tree: &JsTree, function: NodeId) -> Option<NodeId> {
    let method = tree.parent(function)?;
    match tree.kind(method) {
        Js::MethodDefinition { kind: MethodKind::Constructor, value, .. } if *value == Some(function) => {}
        _ => return None,
    }
    let body = tree.parent(method)?;
    if !matches!(tree.kind(body), Js::ClassBody { .. }) {
        return None;
    }
    let cls = tree.parent(body)?;
    if tree.kind(cls).is_class() {
        Some(cls)
    } else {
        None
    }
}

/// `call_of`: the call or `new` that `node`, through any parentheses, is the callee of.
pub fn call_of(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let call = enclosing_operator(tree, node)?;
    match tree.kind(call) {
        Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } if strips_to(tree, *callee, node) => Some(call),
        _ => None,
    }
}

/// `opaque_global_write`.
pub fn opaque_global_write(tree: &JsTree, member: NodeId, may_be_global: &mut dyn FnMut(Option<NodeId>) -> bool) -> bool {
    if is_member_write_target(tree, member) {
        let object = match tree.kind(member) {
            Js::MemberExpression { object, .. } => *object,
            _ => None,
        };
        return key_text(tree, member).is_none() && may_be_global(object);
    }
    let Some(call) = call_reading_an_installer(tree, member) else { return false };
    accessor_installs(tree, call)
        .into_iter()
        .any(|install| install.key.is_none() && (install.target.is_none() || may_be_global(install.target)))
}

/// `strict_at` (a read path of `ReadKind.STANDING` on `node`).
pub fn strict_at(tree: &JsTree, node: NodeId) -> bool {
    noted_node(ReadKind::Standing, node);
    strict_mode_at(tree, node)
}

/// `declared_once` (a read path of `ReadKind.VALUES`).
pub fn declared_once(binding: &Binding) -> Option<NodeId> {
    noted(ReadKind::Values, binding.id);
    use super::binding::BindingKind as K;
    if matches!(binding.kind, K::Var | K::Let | K::Const) && binding.declarations.len() == 1 {
        return Some(binding.declarations[0]);
    }
    None
}

/// `outside_every_function` (a read path of `ReadKind.STANDING` on `node`).
pub fn outside_every_function(tree: &JsTree, node: NodeId) -> bool {
    noted_node(ReadKind::Standing, node);
    let unit = covering_unit(tree, &MODEL_UNITS, node, None);
    let kind = tree.kind(unit);
    !(kind.is_function() || matches!(kind, Js::StaticBlock { .. } | Js::PropertyDefinition { .. }))
}

/// `_written_in_a_literal`.
pub fn written_in_a_literal(tree: &JsTree, held: NodeId) -> bool {
    let Some(entry) = enclosing_operator(tree, held) else { return false };
    match tree.kind(entry) {
        Js::Property { value, .. } => {
            matches!(tree.parent(entry).map(|p| tree.kind(p)), Some(Js::ObjectExpression { .. })) && strips_to(tree, *value, held)
        }
        _ => false,
    }
}

/// `_is_global_alias_access`.
pub fn is_global_alias_access(tree: &JsTree, node: NodeId) -> bool {
    let Js::MemberExpression { object, .. } = tree.kind(node) else { return false };
    match strip_parens(tree, *object).map(|b| tree.kind(b)) {
        Some(Js::Identifier { name, .. }) => name != "arguments",
        _ => true,
    }
}

/// `enclosing_member_access`.
pub fn enclosing_member_access(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    let parent = enclosing_operator(tree, node)?;
    match tree.kind(parent) {
        Js::MemberExpression { object, .. } if strips_to(tree, *object, node) => Some(parent),
        _ => None,
    }
}

/// `element_positions`: `None` where the key is not statically known, an empty range where it is
/// known and names no index.
pub fn element_positions(tree: &JsTree, member: NodeId) -> Option<std::ops::Range<u64>> {
    let key = key_text(tree, member)?;
    match crate::scripts::js::numbers::canonical_array_index(&key) {
        None => Some(0..0),
        Some(index) => Some(index..index + 1),
    }
}

/// `_names_an_index`.
pub fn names_an_index(tree: &JsTree, member: NodeId) -> bool {
    matches!(element_positions(tree, member), Some(r) if !r.is_empty())
}

/// `_aliased_parameter_positions`.
pub fn aliased_parameter_positions(tree: &JsTree, member: NodeId, count: u64) -> Option<std::ops::Range<u64>> {
    let positions = element_positions(tree, member)?;
    if positions.end <= count {
        return Some(positions);
    }
    Some(0..0)
}
