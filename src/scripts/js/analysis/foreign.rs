//! A port of `refinery.lib.scripts.js.analysis.foreign`: whether a file may run code its text does
//! not hold, code that may read or change a property of the global object while a function of the
//! file runs.
//!
//! Port note: `may_run_code_it_does_not_hold` builds the ordering over the model where none is
//! given in the reference; here the model is borrowed (`&SemanticModel`), from which no
//! `DominanceModel` can be built, so a caller passes the one it holds (every caller does).

use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::dominance::{noted_kind, DominanceModel};
use crate::scripts::js::analysis::environment::FileKind;
use crate::scripts::js::analysis::model::{
    enclosing_operator, is_global_object_base, is_member_write_target, object_leaves, reference_role, BindingId, BindingKind, Role,
    SemanticModel, METHODS_RUNNING_A_FUNCTION,
};
use crate::scripts::js::analysis::reads::ReadKind;
use crate::scripts::js::keys::{call_argument, key_is, key_may_be, key_named};
use crate::scripts::js::model::{strip_parens, Js, JsTree};

const DOCUMENTS: &[&str] = &["document", "contentDocument", "ownerDocument"];
const MARKUP_WRITERS: &[&str] = &["write", "writeln", "createContextualFragment"];
const IMPORT_SCRIPTS: &[&str] = &["importScripts"];
const CREATE_ELEMENT: &[&str] = &["createElement"];
const CREATE_ELEMENT_NS: &[&str] = &["createElementNS"];
const MARKUP_PROPERTIES: &[&str] = &["innerHTML", "outerHTML", "srcdoc"];
const CODE_RUNNING_METHODS: &[&str] = &["insertAdjacentHTML", "setHTMLUnsafe", "_compile"];
const SET_ATTRIBUTE: &[&str] = &["setAttribute"];
const SET_ATTRIBUTE_NS: &[&str] = &["setAttributeNS"];
const REQUIRE: &[&str] = &["require"];
const LISTENER_RUNNERS: &[&str] = &["dispatchEvent", "fireEvent"];
const LOCATIONS: &[&str] = &["location"];
const ADDRESS_OF_A_LOCATION: &[&str] = &["href"];
const NAVIGATIONS: &[&str] = &["assign", "replace"];
const JAVASCRIPT_SCHEME: &str = "javascript:";

/// `may_run_code_it_does_not_hold` (read path `WHOLE`).
pub fn may_run_code_it_does_not_hold(tree: &mut JsTree, model: &SemanticModel, dominance: Option<&DominanceModel>) -> bool {
    noted_kind(ReadKind::Whole);
    let tree: &JsTree = tree;
    if model.has_reflection_surface(tree) || model.imports_code(tree) || !model.code_load_sites(tree).is_empty() {
        return true;
    }
    let ordering = dominance.expect("may_run_code_it_does_not_hold needs the ordering of the model (see the module notes)");
    let suspecting = !model.trust_eval();
    let mut reads_a_document = false;
    let mut writes_markup = false;
    for node in tree.walk(model.root) {
        let found = uses_a_global_nothing_defines(tree, model, node)
            || reads_what_another_script_may_have_stored(tree, model, ordering, node)
            || requires_another_way(tree, model, node)
            || loads_a_script(tree, model, node)
            || runs_listeners(tree, model, node)
            || (suspecting && (runs_a_string_as_code(tree, model, node) || navigates_to_a_computed_address(tree, model, node)));
        if found {
            return true;
        }
        reads_a_document = reads_a_document || reads_a_document_at(tree, model, node);
        writes_markup = writes_markup || writes_markup_at(tree, model, node);
        if reads_a_document && writes_markup {
            return true;
        }
    }
    false
}

/// `_GlobalRead`: the name of the global a node reads and the binding the read finds.
struct GlobalRead {
    name: String,
    binding: Option<BindingId>,
}

/// `_global_read`.
fn global_read(tree: &JsTree, model: &SemanticModel, node: NodeId) -> Option<GlobalRead> {
    match tree.kind(node) {
        Js::MemberExpression { object, .. } => {
            if is_member_write_target(tree, node) {
                return None;
            }
            let leaves = object_leaves(tree, *object, None);
            if !leaves.iter().any(|&leaf| is_global_object_base(tree, Some(leaf)) || model.names_the_global_object(tree, Some(leaf))) {
                return None;
            }
            let name = key_named(tree, node, &model.assumed_keys)?;
            let binding = model.arena[model.root_scope].bindings.get(&name).copied();
            Some(GlobalRead { name, binding })
        }
        Js::Identifier { name, .. } => {
            if !model.is_reference(tree, node) {
                return None;
            }
            if reference_role(tree, node) != Role::Read || is_the_operand_of_typeof(tree, node) {
                return None;
            }
            Some(GlobalRead { name: name.clone(), binding: model.resolve(tree, node) })
        }
        _ => None,
    }
}

/// `_uses_a_global_nothing_defines`.
fn uses_a_global_nothing_defines(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    let Some(read) = global_read(tree, model, node) else { return false };
    if model.environment().has_a_global(&read.name) {
        return false;
    }
    match read.binding {
        None => true,
        Some(binding) => matches!(tree.kind(node), Js::MemberExpression { .. }) && !model.reaches_global_object(tree, binding),
    }
}

/// `_reads_what_another_script_may_have_stored`.
fn reads_what_another_script_may_have_stored(tree: &JsTree, model: &SemanticModel, dominance: &DominanceModel, node: NodeId) -> bool {
    let Some(read) = global_read(tree, model, node) else { return false };
    let Some(binding) = read.binding else { return false };
    if model.environment().has_a_global(&read.name) {
        return false;
    }
    let record = &model.arena[binding];
    if record.scope != model.root_scope {
        return false;
    }
    if record.kind == BindingKind::Var {
        if model.file_kind() != FileKind::Script {
            return false;
        }
    } else if record.kind != BindingKind::ImplicitGlobal {
        return false;
    }
    let stores = record.store_sites(tree, &model.arena);
    !stores.iter().any(|&store| dominance.runs_before(tree, store, node))
}

/// `_is_the_operand_of_typeof`.
fn is_the_operand_of_typeof(tree: &JsTree, node: NodeId) -> bool {
    matches!(enclosing_operator(tree, node).map(|o| tree.kind(o)), Some(Js::UnaryExpression { operator, .. }) if operator == "typeof")
}

/// `_requires_another_way`.
fn requires_another_way(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::Identifier { name, .. } => {
            if !REQUIRE.contains(&name.as_str()) || !model.is_reference(tree, node) || is_the_operand_of_typeof(tree, node) {
                return false;
            }
            let user = enclosing_operator(tree, node);
            if let Some(user) = user {
                match tree.kind(user) {
                    Js::CallExpression { callee, .. } if strip_parens(tree, *callee) == Some(node) => return false,
                    Js::MemberExpression { object, .. }
                        if strip_parens(tree, *object) == Some(node) && !key_may_be(tree, user, METHODS_RUNNING_A_FUNCTION) =>
                    {
                        return false
                    }
                    _ => {}
                }
            }
            model.may_hold_what_the_host_passed(tree, node)
        }
        Js::MemberExpression { .. } => {
            if !key_is(tree, node, REQUIRE, &model.assumed_keys) {
                return false;
            }
            reads_the_method(tree, node) && may_be_called_with(tree, node, 0, false, &|text| model.specifier_loads_code(tree, Some(text)))
        }
        _ => false,
    }
}

/// `_loads_a_script`.
fn loads_a_script(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::Identifier { name, .. } => {
            IMPORT_SCRIPTS.contains(&name.as_str())
                && model.is_reference(tree, node)
                && model.resolve(tree, node).is_none()
                && !is_the_operand_of_typeof(tree, node)
        }
        Js::MemberExpression { .. } => {
            let assumptions = &model.assumed_keys;
            if key_is(tree, node, CREATE_ELEMENT, assumptions) {
                return reads_the_method(tree, node) && may_be_called_with(tree, node, 0, false, &names_a_script);
            }
            if key_is(tree, node, CREATE_ELEMENT_NS, assumptions) {
                return reads_the_method(tree, node) && may_be_called_with(tree, node, 1, true, &names_a_script);
            }
            key_is(tree, node, IMPORT_SCRIPTS, assumptions) && reads_the_method(tree, node)
        }
        _ => false,
    }
}

/// `_runs_listeners`.
fn runs_listeners(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::MemberExpression { .. })
        && key_is(tree, node, LISTENER_RUNNERS, &model.assumed_keys)
        && reads_the_method(tree, node)
}

/// `_reads_a_document`.
fn reads_a_document_at(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::Identifier { name, .. } => name == "document" && model.is_reference(tree, node),
        Js::MemberExpression { .. } => key_is(tree, node, DOCUMENTS, &model.assumed_keys),
        _ => false,
    }
}

/// `_writes_markup`.
fn writes_markup_at(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::MemberExpression { .. })
        && key_is(tree, node, MARKUP_WRITERS, &model.assumed_keys)
        && reads_the_method(tree, node)
}

/// `_runs_a_string_as_code`.
fn runs_a_string_as_code(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    match tree.kind(node) {
        Js::StringLiteral { value, .. } | Js::TemplateElement { value, .. } => value.as_deref().is_some_and(spells_a_javascript_address),
        Js::MemberExpression { .. } => {
            let assumptions = &model.assumed_keys;
            if key_is(tree, node, MARKUP_PROPERTIES, assumptions) {
                return is_member_write_target(tree, node);
            }
            if key_is(tree, node, CODE_RUNNING_METHODS, assumptions) {
                return reads_the_method(tree, node);
            }
            if key_is(tree, node, SET_ATTRIBUTE, assumptions) {
                return reads_the_method(tree, node) && may_be_called_with(tree, node, 0, false, &names_a_handler);
            }
            if key_is(tree, node, SET_ATTRIBUTE_NS, assumptions) {
                return reads_the_method(tree, node) && may_be_called_with(tree, node, 1, true, &names_a_handler);
            }
            false
        }
        _ => false,
    }
}

/// `_navigates_to_a_computed_address`.
fn navigates_to_a_computed_address(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    let assumptions = &model.assumed_keys;
    match tree.kind(node) {
        Js::Identifier { name, .. } => {
            LOCATIONS.contains(&name.as_str())
                && model.is_reference(tree, node)
                && reference_role(tree, node) != Role::Read
                && match model.resolve(tree, node) {
                    None => true,
                    Some(binding) => model.reaches_global_object(tree, binding),
                }
                && stores_a_computed_value(tree, node)
        }
        Js::MemberExpression { object, .. } => {
            let object = *object;
            if is_member_write_target(tree, node) {
                if key_is(tree, node, LOCATIONS, assumptions) {
                    return stores_a_computed_value(tree, node);
                }
                return key_is(tree, node, ADDRESS_OF_A_LOCATION, assumptions)
                    && is_a_location(tree, model, object)
                    && stores_a_computed_value(tree, node);
            }
            key_is(tree, node, NAVIGATIONS, assumptions)
                && is_a_location(tree, model, object)
                && reads_the_method(tree, node)
                && may_be_called_with(tree, node, 0, false, &is_no_address)
        }
        _ => false,
    }
}

/// `_is_a_location`.
fn is_a_location(tree: &JsTree, model: &SemanticModel, node: Option<NodeId>) -> bool {
    let Some(node) = strip_parens(tree, node) else { return false };
    match tree.kind(node) {
        Js::Identifier { name, .. } => LOCATIONS.contains(&name.as_str()),
        Js::MemberExpression { .. } => key_is(tree, node, LOCATIONS, &model.assumed_keys),
        _ => false,
    }
}

/// `_stores_a_computed_value`.
fn stores_a_computed_value(tree: &JsTree, target: NodeId) -> bool {
    let Some(store) = enclosing_operator(tree, target) else { return true };
    let Js::AssignmentExpression { left, operator, right } = tree.kind(store) else { return true };
    if strip_parens(tree, *left) != Some(target) {
        return true;
    }
    operator != "=" || literal_text(tree, *right).is_none()
}

fn is_no_address(_text: &str) -> bool {
    false
}

/// `_spells_a_javascript_address`.
fn spells_a_javascript_address(text: &str) -> bool {
    let lowered: String = pystr::lower(text).chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
    lowered.contains(JAVASCRIPT_SCHEME)
}

/// `_reads_the_method`.
fn reads_the_method(tree: &JsTree, member: NodeId) -> bool {
    !is_member_write_target(tree, member) && !is_the_operand_of_typeof(tree, member)
}

fn names_a_script(name: &str) -> bool {
    pystr::lower(name) == "script"
}

fn names_a_handler(name: &str) -> bool {
    pystr::lower(name).starts_with("on")
}

/// `_may_be_called_with`.
fn may_be_called_with(tree: &JsTree, member: NodeId, index: usize, qualified: bool, accepts: &dyn Fn(&str) -> bool) -> bool {
    let Some(call) = enclosing_operator(tree, member) else { return true };
    let Js::CallExpression { callee, .. } = tree.kind(call) else { return true };
    if strip_parens(tree, *callee) != Some(member) {
        return true;
    }
    let Some(argument) = call_argument(tree, call, index) else { return false };
    let Some(text) = literal_text(tree, Some(argument)) else { return true };
    let text = if qualified {
        match text.rfind(':') {
            Some(at) => text[at + 1..].to_string(),
            None => text,
        }
    } else {
        text
    };
    accepts(&text)
}

/// `_literal_text`.
fn literal_text(tree: &JsTree, argument: Option<NodeId>) -> Option<String> {
    let literal = strip_parens(tree, argument)?;
    match tree.kind(literal) {
        Js::StringLiteral { value: Some(value), .. } => Some(value.clone()),
        _ => None,
    }
}
