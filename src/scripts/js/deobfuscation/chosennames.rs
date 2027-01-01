//! A port of `refinery.lib.scripts.js.deobfuscation.chosennames`: what a program does with a name
//! an obfuscator chose for a part it added: the parts of a string array, the guards and the traps
//! that protect the code. The program was written before the name was chosen, so only code whose
//! text says the name uses what it holds; a use the text does not spell means another name.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use crate::error::Error;
use crate::scripts::base::{pystr, Failure, NodeId};
use crate::scripts::js::analysis::assembly::build_default;
use crate::scripts::js::analysis::intrinsics::IntrinsicWrites;
use crate::scripts::js::analysis::model::{
    call_through_a_comma, call_whose_argument_may_be, declares_without_storing, is_direct_eval_call, strict_at, BindingId,
    BindingKind, JsModel, SemanticModel,
};
use crate::scripts::js::analysis::reads;
use crate::scripts::js::analysis::texts::{built_function_source, read_code, HeldBySource};
use crate::scripts::js::frames;
use crate::scripts::js::keys::{code_texts, expression_key, key_text, keys_spelled_by, unheld};
use crate::scripts::js::lexer::is_identifier_name;
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::parser::parse;
use crate::scripts::js::utf16::from_code_units;

/// The bindings a question about `binding` covers: itself and each `var` Annex B copies it into
/// (`(binding, *(copy.var for copy in binding.copies_made))`).
fn with_its_copies(model: &SemanticModel, binding: BindingId) -> Vec<BindingId> {
    let mut out = vec![binding];
    out.extend(model.arena[binding].copies_made.iter().map(|copy| model.arena[*copy].var));
    out
}

/// `spells_the_name`: whether `reference`, a node the model takes for a use of a binding named
/// `name`, says that name in the text.
pub fn spells_the_name(tree: &JsTree, reference: NodeId, name: &str) -> bool {
    match tree.kind(reference) {
        Js::FunctionDeclaration { .. } => return true,
        Js::Identifier { name: spelled, .. } if spelled == name => return true,
        Js::MemberExpression { .. } => return key_text(tree, reference).as_deref() == Some(name),
        _ => {}
    }
    let Some(call) = call_whose_argument_may_be(tree, reference) else { return false };
    let arguments = match tree.kind(call) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    };
    arguments.into_iter().any(|argument| keys_spelled_by(tree, Some(argument)).iter().any(|k| k == name))
}

/// `spelled_outside`: the uses of `binding`, and of each `var` Annex B copies it into, that say its
/// name at a node that is none of `inside`.
pub fn spelled_outside(tree: &JsTree, model: &SemanticModel, binding: BindingId, inside: &HashSet<NodeId>) -> Vec<NodeId> {
    let mut out = Vec::new();
    for named in with_its_copies(model, binding) {
        let name = model.arena[named].name.clone();
        let mut nodes = model.references(tree, named, None);
        nodes.extend(model.dynamic_references(tree, named, None));
        nodes.extend(model.arena[named].indefinite_writes.iter().copied());
        for node in nodes {
            if !inside.contains(&node) && spells_the_name(tree, node, &name) {
                out.push(node);
            }
        }
    }
    out
}

/// `used_where_no_node_shows`: whether something uses `binding`, or a `var` Annex B copies it
/// into, where no node of the tree says so. `trusted` says that an obfuscator chose the name.
pub fn used_where_no_node_shows(tree: &mut JsTree, model: &SemanticModel, binding: BindingId, trusted: bool) -> bool {
    with_its_copies(model, binding).into_iter().any(|named| model.arena[named].exported)
        || named_by_the_host(tree, model, binding, trusted)
        || read_off_the_global_object(tree, model, binding)
        || said_in_a_text(tree, model, binding)
}

/// `_named_by_the_host`.
fn named_by_the_host(tree: &JsTree, model: &SemanticModel, binding: BindingId, trusted: bool) -> bool {
    if !model.named_by_the_host(tree, binding) {
        return false;
    }
    let name = &model.arena[binding].name;
    !trusted || model.options.entrypoints.iter().any(|e| e == name) || model.environment().reads_stored_value(name)
}

/// `read_off_the_global_object`: whether the program reads `binding`, or a `var` Annex B copies it
/// into, off the global object under a key its text gives.
pub fn read_off_the_global_object(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> bool {
    with_its_copies(model, binding).into_iter().any(|named| {
        let b = &model.arena[named];
        model.lands_where_the_program_reads(tree, &b.name, b.scope)
    })
}

/// `_said_in_a_text`: whether code the tree holds as a text means `binding`, or a `var` Annex B
/// copies it into, by its name.
fn said_in_a_text(tree: &mut JsTree, model: &SemanticModel, binding: BindingId) -> bool {
    for named in with_its_copies(model, binding) {
        let name = model.arena[named].name.clone();
        for site in model.reflection_surface_sites(tree, named) {
            for (source, keeps) in code_held_at(tree, model, site, named) {
                if leaves_open(tree, &source, &name, keeps) {
                    return true;
                }
            }
        }
    }
    false
}

/// `_code_held_at`: the code `site` holds as a text, with whether what the code declares at its
/// top stays its own.
fn code_held_at(tree: &JsTree, model: &SemanticModel, site: NodeId, binding: BindingId) -> Vec<(String, bool)> {
    if let Js::ErrorNode { text, .. } = tree.kind(site) {
        return vec![(text.clone(), false)];
    }
    let call = if matches!(tree.kind(site), Js::CallExpression { .. }) { Some(site) } else { call_through_a_comma(tree, site) };
    let Some(call) = call else { return Vec::new() };
    let arguments = match tree.kind(call) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    };
    if arguments.is_empty() {
        return Vec::new();
    }
    let assumptions = unheld();
    if builds_a_function(tree, site) {
        let mut texts: Vec<Vec<String>> = arguments
            .iter()
            .map(|argument| {
                let found = code_texts(tree, Some(*argument), &assumptions);
                if found.is_empty() {
                    vec![String::new()]
                } else {
                    found
                }
            })
            .collect();
        let body = texts.pop().unwrap();
        let parameters: Vec<String> = texts.into_iter().map(|t| t[0].clone()).collect();
        return body.iter().map(|text| (built_function_source(&parameters, text, "function"), true)).collect();
    }
    let mut keeps = false;
    if is_direct_eval_call(tree, call) {
        let scope = model.scope_of(call);
        let b = &model.arena[binding];
        if model.lookup(tree, &b.name, scope, true, &[]) != Some(binding) {
            return Vec::new();
        }
        keeps = strict_at(tree, call)
            || match scope {
                None => true,
                Some(scope) => model.arena.var_scope(scope) != model.arena.var_scope(b.scope),
            };
    }
    code_texts(tree, Some(arguments[0]), &assumptions).into_iter().map(|text| (text, keeps)).collect()
}

/// `_builds_a_function`: whether `site` reads a constructor that builds a function from the texts
/// it is passed.
fn builds_a_function(tree: &JsTree, site: NodeId) -> bool {
    match tree.kind(site) {
        Js::MemberExpression { .. } => matches!(key_text(tree, site).as_deref(), Some("Function" | "constructor")),
        Js::Identifier { name, .. } => name == "Function",
        _ => false,
    }
}

thread_local! {
    static HELD_NAMES: RefCell<HeldBySource<bool, Rc<HashSet<String>>>> = RefCell::new(HeldBySource::new());
}

/// `\w` of a `str` pattern, or `$`.
fn is_word(c: char) -> bool {
    c == '_' || c == '$' || pystr::is_alnum(c)
}

/// `re.search(F'(?<![\w$]){re.escape(name)}(?![\w$])', source) is not None`.
fn stands_as_a_word(source: &str, name: &str) -> bool {
    let chars: Vec<char> = source.chars().collect();
    let pattern: Vec<char> = name.chars().collect();
    if pattern.is_empty() {
        return chars.is_empty() || (0..=chars.len()).any(|i| (i == 0 || !is_word(chars[i - 1])) && (i == chars.len() || !is_word(chars[i])));
    }
    if pattern.len() > chars.len() {
        return false;
    }
    (0..=chars.len() - pattern.len()).any(|i| {
        chars[i..i + pattern.len()] == pattern[..]
            && (i == 0 || !is_word(chars[i - 1]))
            && (i + pattern.len() == chars.len() || !is_word(chars[i + pattern.len()]))
    })
}

/// `_leaves_open`: whether the code `source` means by `name` what the code around it does.
fn leaves_open(tree: &mut JsTree, source: &str, name: &str, keeps: bool) -> bool {
    if !source.contains(name) {
        return false;
    }
    let Some(reading) = read_code(source, false, false) else { return stands_as_a_word(source, name) };
    reading.names.contains(name) && names_left_open(tree, source, keeps).contains(name)
}

/// `_names_left_open`: the names by which the code `source`, which the parser reads whole, means
/// what the code around it does. A failure of the model built apart is noted on `tree`.
fn names_left_open(tree: &mut JsTree, source: &str, keeps: bool) -> Rc<HashSet<String>> {
    if let Some(names) = HELD_NAMES.with(|held| held.borrow_mut().get(source, &keeps)) {
        return names;
    }
    let names = {
        let _apart = reads::apart::<JsModel>();
        match parse(&from_code_units(source)) {
            Err(error) => {
                tree.fail_with(Error::Value(format!("{:?}", error)));
                return Rc::new(HashSet::new());
            }
            Ok((mut own, root)) => {
                let model = build_default(&mut own, root);
                let mut names = HashSet::new();
                if !frames::settle(&mut own) {
                    names_of_the_code_around(&mut own, &model, keeps, &mut names);
                }
                frames::settle(&mut own);
                if let Some(failure) = own.take_failure() {
                    match failure {
                        Failure::Recursion => tree.fail(Failure::Recursion),
                        Failure::Error(error) => tree.fail_with(error),
                    }
                    return Rc::new(names);
                }
                Rc::new(names)
            }
        }
    };
    HELD_NAMES.with(|held| held.borrow_mut().put(source, &keeps, names.clone()));
    names
}

/// `_names_of_the_code_around`: the names by which the code `model` was built over means what the
/// code around it does.
fn names_of_the_code_around(tree: &mut JsTree, model: &SemanticModel, keeps: bool, out: &mut HashSet<String>) {
    out.extend(model.global_keys_read(tree).iter().cloned());
    if !keeps {
        for (name, declared) in &model.arena[model.root_scope].bindings {
            if model.arena[*declared].is_hoisted() {
                out.insert(name.clone());
            }
        }
    }
    let runs_a_text = model.has_reflection_surface(tree);
    for node in tree.walk(model.root) {
        match tree.kind(node) {
            Js::Identifier { name, .. } => {
                if model.is_reference(tree, node) {
                    let binding = model.resolve(tree, node);
                    if binding.is_none_or(|b| model.arena[b].kind == BindingKind::ImplicitGlobal) {
                        out.insert(name.clone());
                    }
                }
            }
            Js::MemberExpression { object, .. } => {
                let object = *object;
                if let Some(key) = key_text(tree, node) {
                    if model.may_be_the_global_object(tree, object) {
                        out.insert(key);
                    }
                }
            }
            Js::StringLiteral { .. } | Js::TemplateLiteral { .. } if runs_a_text => {
                let Some(text) = expression_key(tree, Some(node)) else { continue };
                if text.is_empty() {
                    continue;
                }
                if is_identifier_name(&text) {
                    out.insert(text);
                } else if read_code(&text, false, true).is_some() {
                    let nested = names_left_open(tree, &text, false);
                    out.extend(nested.iter().cloned());
                }
            }
            _ => {}
        }
    }
}

/// `reached_through_the_global_object`: whether code may reach `binding` through the global
/// object.
pub fn reached_through_the_global_object(tree: &JsTree, model: &SemanticModel, writes: &IntrinsicWrites, binding: BindingId, trusted: bool) -> bool {
    let b = &model.arena[binding];
    if b.reachable_through_a_handed_object && !trusted {
        return true;
    }
    model.reaches_global_object(tree, binding) && writes.name_placed(&b.name)
}

/// `is_written_only_by_itself`: whether every store into `binding` happens inside `holder`, the
/// function it declares or the declarator giving it one.
pub fn is_written_only_by_itself(
    tree: &JsTree,
    model: &SemanticModel,
    writes: &IntrinsicWrites,
    binding: BindingId,
    holder: NodeId,
    trusted: bool,
) -> bool {
    let b = &model.arena[binding];
    if b.exported || reached_through_the_global_object(tree, model, writes, binding, trusted) {
        return false;
    }
    let holder_id = match tree.kind(holder) {
        Js::FunctionDeclaration { id, .. } | Js::VariableDeclarator { id, .. } => *id,
        _ => None,
    };
    let Some(holder_id) = holder_id.filter(|id| b.declarations.contains(id)) else { return false };
    if !b.declarations.iter().all(|&name| name == holder_id || declares_without_storing(tree, name)) {
        return false;
    }
    let mut stores: Vec<NodeId> = b.writes.clone();
    stores.extend(b.indefinite_writes.iter().copied());
    stores.extend(model.dynamic_references(tree, binding, None).into_iter().filter(|r| model.dynamic_reference_may_store(tree, *r)));
    stores
        .into_iter()
        .all(|store| tree.is_descendant_of(store, holder) || trusted && !spells_the_name(tree, store, &b.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        assert!(stands_as_a_word("a D(0)", "D"));
        assert!(!stands_as_a_word("aD(0)", "D"));
        assert!(!stands_as_a_word("$D", "D"));
        assert!(!stands_as_a_word("D\u{e9}", "D"));
        assert!(stands_as_a_word("x.D", "D"));
    }
}
