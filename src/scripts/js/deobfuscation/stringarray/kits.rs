//! A port of `refinery.lib.scripts.js.deobfuscation.stringarray.kits`: the parts of a string
//! array: the function or the variable holding its strings, the accessors answering a call with
//! one of them, and the names a call reaches an accessor through.

use std::collections::{HashMap, HashSet};

use indexmap::{IndexMap, IndexSet};
use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use super::arithmetic::{eval_arithmetic, EvaluationError, Evaluated};
use super::codec::{decode_string, Base64, Encoding};
use super::templates::{function_held, recognized_accessor, Cache, Holder};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::intrinsics::IntrinsicWrites;
use crate::scripts::js::analysis::model::{enclosing_function, BindingId, SemanticModel};
use crate::scripts::js::deobfuscation::chosennames::{
    is_written_only_by_itself, reached_through_the_global_object, read_off_the_global_object, spelled_outside, used_where_no_node_shows,
};
use crate::scripts::js::deobfuscation::helpers::string_value;
use crate::scripts::js::model::{strip_parens, wraps_return, Js, JsTree};
use crate::scripts::js::numbers::{exact_integer, js_string_to_number};

/// `StringTable`: the strings of a string array, and what holds them: a function returning them,
/// or a variable.
#[derive(Clone, Debug, PartialEq)]
pub struct StringTable {
    pub node: Holder,
    pub name: String,
    pub strings: Vec<String>,
}

/// `AccessorFunction`.
#[derive(Clone, Debug, PartialEq)]
pub struct AccessorFunction {
    pub node: Holder,
    pub name: String,
    pub base_offset: BigInt,
    pub encoding: Encoding,
    pub base64: Base64,
    pub cache: Cache,
}

fn identifier_name(tree: &JsTree, node: Option<NodeId>) -> Option<&str> {
    node.and_then(|n| tree.kind(n).identifier_name())
}

fn holder_id(tree: &JsTree, holder: NodeId) -> Option<NodeId> {
    match tree.kind(holder) {
        Js::FunctionDeclaration { id, .. } | Js::VariableDeclarator { id, .. } => *id,
        _ => None,
    }
}

fn block_body(tree: &JsTree, block: Option<NodeId>) -> Option<Vec<NodeId>> {
    match block.map(|b| tree.kind(b)) {
        Some(Js::BlockStatement { body, .. }) => Some(body.clone()),
        _ => None,
    }
}

fn call_arguments(tree: &JsTree, call: NodeId) -> &[NodeId] {
    match tree.kind(call) {
        Js::CallExpression { arguments, .. } => arguments,
        _ => &[],
    }
}

/// `_answers_a_wrapper`: whether `node` denotes a function a call to which answers a promise or a
/// generator object.
fn answers_a_wrapper(tree: &JsTree, node: Option<NodeId>) -> bool {
    strip_parens(tree, node).is_some_and(|n| tree.kind(n).is_function() && wraps_return(tree, n))
}

/// `array_function`: the array-holder function `statement` declares, read off its code alone, or
/// `None` where `statement` declares no such function.
pub fn array_function(tree: &JsTree, statement: NodeId) -> Option<StringTable> {
    let Js::FunctionDeclaration { id, body, .. } = tree.kind(statement) else { return None };
    if wraps_return(tree, statement) {
        return None;
    }
    let name = identifier_name(tree, *id)?.to_string();
    let statements = block_body(tree, *body)?;
    if statements.len() < 2 {
        return None;
    }
    let mut strings: Option<Vec<String>> = None;
    let mut held: Option<String> = None;
    let mut returned: Option<String> = None;
    for s in statements {
        match tree.kind(s) {
            Js::VariableDeclaration { declarations, .. } => {
                for &declarator in declarations {
                    let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return None };
                    let declared = identifier_name(tree, *id)?;
                    let Some(init) = init else { continue };
                    if strings.is_some() {
                        return None;
                    }
                    strings = Some(strings_of(tree, *init)?);
                    held = Some(declared.to_string());
                }
            }
            Js::ExpressionStatement { expression: Some(assign), .. }
                if matches!(tree.kind(*assign), Js::AssignmentExpression { left, operator, .. }
                    if operator == "=" && identifier_name(tree, *left) == Some(name.as_str())) =>
            {
                let Js::AssignmentExpression { right, .. } = tree.kind(*assign) else { unreachable!() };
                returned = Some(name_returned_by(tree, *right)?);
            }
            Js::ReturnStatement { argument } if calls_with_nothing(tree, *argument, &name) => {}
            _ => return None,
        }
    }
    let strings = strings?;
    let returned = returned?;
    if Some(&returned) != held.as_ref() {
        return None;
    }
    Some(StringTable { node: statement, name, strings })
}

/// `array_variable`: the variable `node` declares with an array of strings, or `None`.
pub fn array_variable(tree: &JsTree, node: Option<NodeId>) -> Option<StringTable> {
    let node = node?;
    let Js::VariableDeclarator { id, init } = tree.kind(node) else { return None };
    let name = identifier_name(tree, *id)?.to_string();
    let strings = strings_of(tree, (*init)?)?;
    Some(StringTable { node, name, strings })
}

/// `table_read_at_a_shifted_index`: the variable `function` reads an element of at its first
/// parameter, once that has been shifted in the first statement, or `None`.
pub fn table_read_at_a_shifted_index(tree: &JsTree, function: NodeId) -> Option<NodeId> {
    let (params, body) = match tree.kind(function) {
        Js::FunctionDeclaration { params, body, .. } | Js::FunctionExpression { params, body, .. } => (params, *body),
        _ => return None,
    };
    let statements = block_body(tree, body)?;
    if params.len() != 2 || statements.len() < 2 {
        return None;
    }
    let index = identifier_name(tree, Some(params[0]))?;
    let (shift, read) = (statements[0], statements[1]);
    let Js::ExpressionStatement { expression, .. } = tree.kind(shift) else { return None };
    let assign = strip_parens(tree, *expression)?;
    let Js::AssignmentExpression { left, .. } = tree.kind(assign) else { return None };
    if identifier_name(tree, *left) != Some(index) {
        return None;
    }
    let element = match tree.kind(read) {
        Js::VariableDeclaration { declarations, .. } if !declarations.is_empty() => match tree.kind(declarations[0]) {
            Js::VariableDeclarator { init, .. } => *init,
            _ => None,
        },
        Js::ReturnStatement { argument } => *argument,
        _ => None,
    };
    let element = strip_parens(tree, element)?;
    let Js::MemberExpression { object, property, computed: true, .. } = tree.kind(element) else { return None };
    let asked = strip_parens(tree, *property);
    let table = strip_parens(tree, *object)?;
    if identifier_name(tree, asked) == Some(index) && matches!(tree.kind(table), Js::Identifier { .. }) {
        return Some(table);
    }
    None
}

/// `calls_with_nothing`: whether `node` calls what `name` holds, passing nothing.
pub fn calls_with_nothing(tree: &JsTree, node: Option<NodeId>, name: &str) -> bool {
    let Some(call) = strip_parens(tree, node) else { return false };
    let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return false };
    if !arguments.is_empty() {
        return false;
    }
    identifier_name(tree, strip_parens(tree, *callee)) == Some(name)
}

/// `_strings_of`: the elements of `array` where it is an array literal of strings that is not
/// empty, or `None`.
pub fn strings_of(tree: &JsTree, array: NodeId) -> Option<Vec<String>> {
    let Js::ArrayExpression { elements, .. } = tree.kind(array) else { return None };
    let strings: Vec<String> = elements.iter().filter_map(|element| string_value(tree, *element)).collect();
    (!strings.is_empty() && strings.len() == elements.len()).then_some(strings)
}

/// `_name_returned_by`: the name of the variable `function` returns where it does nothing else.
pub fn name_returned_by(tree: &JsTree, function: Option<NodeId>) -> Option<String> {
    let function = strip_parens(tree, function)?;
    let (params, body) = match tree.kind(function) {
        Js::FunctionExpression { params, body, .. } | Js::ArrowFunctionExpression { params, body, .. } => (params, *body),
        _ => return None,
    };
    if !params.is_empty() || answers_a_wrapper(tree, Some(function)) {
        return None;
    }
    let mut value = body;
    if let Some(Js::BlockStatement { body, .. }) = value.map(|v| tree.kind(v)) {
        if body.len() != 1 {
            return None;
        }
        let Js::ReturnStatement { argument } = tree.kind(body[0]) else { return None };
        value = *argument;
    }
    identifier_name(tree, strip_parens(tree, value)).map(str::to_string)
}

/// `find_accessor_functions`: the accessors of `table` among the functions the statements of
/// `body` declare, or declare a variable with: those that equal a template an obfuscator writes
/// one from.
pub fn find_accessor_functions(tree: &mut JsTree, model: &SemanticModel, body: &[NodeId], table: &StringTable) -> Vec<AccessorFunction> {
    let mut found = Vec::new();
    for holder in holders_among(tree, body) {
        let Some(function) = function_held(tree, Some(holder)) else { continue };
        let Some(name) = identifier_name(tree, holder_id(tree, holder)).map(str::to_string) else { continue };
        if !starts_as_an_accessor(tree, function, table) {
            continue;
        }
        let Some(recognized) = recognized_accessor(tree, model, holder, table.node) else { continue };
        let Ok(offset) = eval_arithmetic(tree, recognized.offset, None) else { continue };
        if let Some(offset) = exact_integer(offset) {
            found.push(AccessorFunction {
                node: holder,
                name,
                base_offset: offset,
                encoding: recognized.encoding,
                base64: recognized.base64,
                cache: recognized.cache,
            });
        }
    }
    found
}

/// `_holders_among`: what the statements of `body` declare that may be a part of a string array.
pub fn holders_among(tree: &JsTree, body: &[NodeId]) -> Vec<Holder> {
    let mut out = Vec::new();
    for &statement in body {
        match tree.kind(statement) {
            Js::FunctionDeclaration { .. } => out.push(statement),
            Js::VariableDeclaration { declarations, .. } => {
                out.extend(declarations.iter().copied().filter(|d| matches!(tree.kind(*d), Js::VariableDeclarator { .. })));
            }
            _ => {}
        }
    }
    out
}

/// `_starts_as_an_accessor`.
pub fn starts_as_an_accessor(tree: &JsTree, function: NodeId, table: &StringTable) -> bool {
    let Some(body) = tree.kind(function).function_body() else { return false };
    if matches!(tree.kind(table.node), Js::VariableDeclarator { .. }) {
        let mut readings = vec![function];
        readings.extend(functions_stored_by(tree, function));
        return readings
            .into_iter()
            .any(|reading| table_read_at_a_shifted_index(tree, reading).is_some_and(|read| identifier_name(tree, Some(read)) == Some(table.name.as_str())));
    }
    let statements = block_body(tree, Some(body)).unwrap_or_default();
    statements.iter().any(|&statement| {
        let Js::VariableDeclaration { declarations, .. } = tree.kind(statement) else { return false };
        declarations.iter().any(|&declarator| match tree.kind(declarator) {
            Js::VariableDeclarator { init: Some(call), .. } => match tree.kind(*call) {
                Js::CallExpression { callee, .. } => identifier_name(tree, *callee) == Some(table.name.as_str()),
                _ => false,
            },
            _ => false,
        })
    })
}

/// `_functions_stored_by`: the function expressions the statements of `function` store into a
/// name, in a statement of its own or before the value a statement returns.
pub fn functions_stored_by(tree: &JsTree, function: NodeId) -> Vec<NodeId> {
    let statements = block_body(tree, tree.kind(function).function_body()).unwrap_or_default();
    let mut out = Vec::new();
    for statement in statements {
        let value = match tree.kind(statement) {
            Js::ExpressionStatement { expression, .. } => *expression,
            Js::ReturnStatement { argument } => *argument,
            _ => None,
        };
        let value = strip_parens(tree, value);
        let parts: Vec<Option<NodeId>> = match value.map(|v| tree.kind(v)) {
            Some(Js::SequenceExpression { expressions }) => expressions.iter().map(|e| Some(*e)).collect(),
            _ => vec![value],
        };
        for part in parts {
            let Some(part) = strip_parens(tree, part) else { continue };
            if let Js::AssignmentExpression { right, .. } = tree.kind(part) {
                if let Some(stored) = strip_parens(tree, *right) {
                    if matches!(tree.kind(stored), Js::FunctionExpression { .. }) {
                        out.push(stored);
                    }
                }
            }
        }
    }
    out
}

/// `declared_by`: the name `holder` declares, or `None` where it declares those of a pattern.
pub fn declared_by(tree: &JsTree, model: &SemanticModel, holder: Holder) -> Option<BindingId> {
    let id = holder_id(tree, holder)?;
    if !matches!(tree.kind(id), Js::Identifier { .. }) {
        return None;
    }
    model.binding_of(tree, id)
}

/// `statements_naming`: the statements directly in `scope` that hold a reference to `table`.
pub fn statements_naming(tree: &JsTree, model: &SemanticModel, table: &StringTable, scope: NodeId) -> Vec<NodeId> {
    let Some(binding) = declared_by(tree, model, table.node) else { return Vec::new() };
    let mut found: IndexSet<NodeId> = IndexSet::new();
    for reference in model.references(tree, binding, None) {
        let mut node = Some(reference);
        while let Some(n) = node {
            if tree.parent(n) == Some(scope) {
                break;
            }
            node = tree.parent(n);
        }
        if let Some(n) = node {
            found.insert(n);
        }
    }
    found.into_iter().collect()
}

/// `reached_only_from`: whether what holds `table` is reached only from the nodes `inside`, the
/// parts of the string array.
pub fn reached_only_from(
    tree: &JsTree,
    model: &SemanticModel,
    writes: &IntrinsicWrites,
    table: &StringTable,
    inside: &HashSet<NodeId>,
    trusted: bool,
) -> bool {
    let Some(binding) = declared_by(tree, model, table.node) else { return false };
    let b = &model.arena[binding];
    if b.declarations.len() != 1 {
        return false;
    }
    if b.exported || reached_through_the_global_object(tree, model, writes, binding, trusted) {
        return false;
    }
    if b.copies_made.iter().any(|copy| model.arena[model.arena[*copy].var].exported) {
        return false;
    }
    !(read_off_the_global_object(tree, model, binding) || !spelled_outside(tree, model, binding, inside).is_empty())
}

/// `_decoder_index`: the index a call passes a decoder, as the decoder's subtraction reads it from
/// the argument.
pub fn decoder_index(tree: &mut JsTree, node: NodeId) -> Option<BigInt> {
    if matches!(tree.kind(node), Js::StringLiteral { .. }) {
        if let Some(text) = string_value(tree, Some(node)) {
            return exact_integer(js_string_to_number(&text));
        }
    }
    eval_arithmetic(tree, node, None).ok().and_then(exact_integer)
}

/// `position_asked`: the position in the table `call`, a call to `accessor`, asks for: its index
/// less the offset of the accessor.
pub fn position_asked(tree: &mut JsTree, call: NodeId, accessor: &AccessorFunction) -> Evaluated<BigInt> {
    let first = call_arguments(tree, call).first().copied();
    let index = first.and_then(|argument| decoder_index(tree, argument)).ok_or(EvaluationError)?;
    Ok(index - &accessor.base_offset)
}

/// `0 <= position < len(strings)` as an index.
pub fn index_within(position: &BigInt, length: usize) -> Option<usize> {
    if position < &BigInt::zero() {
        return None;
    }
    position.to_usize().filter(|p| *p < length)
}

/// `decode_call`: the string `call`, a call to `accessor`, answers when the accessor reads
/// `strings`.
pub fn decode_call(tree: &mut JsTree, call: NodeId, accessor: &AccessorFunction, strings: &[String]) -> Evaluated<String> {
    let position = position_asked(tree, call, accessor)?;
    let position = index_within(&position, strings.len()).ok_or(EvaluationError)?;
    let arguments = call_arguments(tree, call);
    let key = if arguments.len() >= 2 { string_value(tree, Some(arguments[1])) } else { None };
    decode_string(&strings[position], accessor.encoding, key.as_deref(), accessor.base64)
}

/// The key of a kept string: the position (an `int`) or the position followed by digits (a
/// `str`), with the rest of the text of the first element.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum KeptKey {
    Int(BigInt, String),
    Str(String, String),
}

/// `KeptStrings`: the strings the accessors of a string array keep, as the table holds each, by
/// the key it is found again under.
#[derive(Clone, Debug, Default)]
pub struct KeptStrings {
    kept: HashMap<KeptKey, String>,
}

impl KeptStrings {
    pub fn new() -> KeptStrings {
        KeptStrings::default()
    }

    /// `_key`.
    fn key(&self, accessor: &AccessorFunction, position: &BigInt, first: &str) -> KeptKey {
        match accessor.cache {
            Cache::Position => KeptKey::Int(position.clone(), String::new()),
            Cache::UntilTurned => KeptKey::Int(position.clone(), first.to_string()),
            _ => {
                let rest = first.trim_start_matches(|c: char| c.is_ascii_digit());
                let digits = &first[..first.len() - rest.len()];
                KeptKey::Str(format!("{}{}", position, digits), rest.to_string())
            }
        }
    }

    /// `keep`: note that `accessor` is asked for `position` while the table holds `strings`.
    pub fn keep(&mut self, accessor: &AccessorFunction, position: &BigInt, strings: &[String]) -> Evaluated<()> {
        self.check(accessor, position, strings)?;
        if accessor.cache != Cache::None {
            let index = index_within(position, strings.len()).unwrap();
            let key = self.key(accessor, position, &strings[0]);
            self.kept.insert(key, strings[index].clone());
        }
        Ok(())
    }

    /// `check`: raise where `accessor`, asked for `position` while the table holds `strings`,
    /// does not answer with the string standing there.
    pub fn check(&self, accessor: &AccessorFunction, position: &BigInt, strings: &[String]) -> Evaluated<()> {
        let index = index_within(position, strings.len()).ok_or(EvaluationError)?;
        if accessor.cache == Cache::None {
            return Ok(());
        }
        let (first, asked) = (&strings[0], &strings[index]);
        if accessor.cache == Cache::Arguments && first.is_empty() {
            return Err(EvaluationError);
        }
        match self.kept.get(&self.key(accessor, position, first)) {
            Some(kept) if kept != asked => Err(EvaluationError),
            _ => Ok(()),
        }
    }
}

/// `Decoders`: the bindings a call names an accessor through, each mapped to the accessor it
/// denotes, and the declarators that make the aliases among them.
#[derive(Clone, Debug, Default)]
pub struct Decoders {
    pub accessors: IndexMap<BindingId, AccessorFunction>,
    pub alias_declarators: Vec<NodeId>,
}

impl Decoders {
    /// `called_by`: the accessor `node` calls, where it is a call whose callee resolves to one of
    /// these bindings.
    pub fn called_by(&self, tree: &JsTree, model: &SemanticModel, node: NodeId) -> Option<&AccessorFunction> {
        let Js::CallExpression { callee: Some(callee), .. } = tree.kind(node) else { return None };
        if !matches!(tree.kind(*callee), Js::Identifier { .. }) {
            return None;
        }
        let binding = model.resolve(tree, *callee)?;
        self.accessors.get(&binding)
    }

    /// `calls`: every call the program makes through one of these bindings, with the accessor it
    /// reaches.
    pub fn calls(&self, tree: &JsTree, model: &SemanticModel) -> Vec<(NodeId, AccessorFunction)> {
        let mut out = Vec::new();
        for (name, accessor) in &self.accessors {
            for call in calls_naming(tree, model, *name) {
                out.push((call, accessor.clone()));
            }
        }
        out
    }
}

/// `_names_of`: the references of `binding` that are its name.
fn names_of(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Vec<NodeId> {
    model.references(tree, binding, None).into_iter().filter(|r| matches!(tree.kind(*r), Js::Identifier { .. })).collect()
}

/// `calls_naming`: the calls of what `binding` holds that say its name.
pub fn calls_naming(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Vec<NodeId> {
    let mut out = Vec::new();
    for name in names_of(tree, model, binding) {
        if let Some(call) = tree.parent(name) {
            if matches!(tree.kind(call), Js::CallExpression { callee: Some(c), .. } if *c == name) {
                out.push(call);
            }
        }
    }
    out
}

/// `_copies_of`: each variable declared with the value of `binding`, with the declarator giving
/// it that value.
fn copies_of(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Vec<(BindingId, NodeId)> {
    let mut out = Vec::new();
    for name in names_of(tree, model, binding) {
        let Some(declarator) = tree.parent(name) else { continue };
        let Js::VariableDeclarator { id: Some(id), init: Some(init) } = tree.kind(declarator) else { continue };
        if *init != name || !matches!(tree.kind(*id), Js::Identifier { .. }) {
            continue;
        }
        if let Some(alias) = model.binding_of(tree, *id) {
            out.push((alias, declarator));
        }
    }
    out
}

/// `is_unmistakable`: whether a string array with these `accessors` and parts made of the nodes
/// `inside` can only be an obfuscator's.
pub fn is_unmistakable(tree: &JsTree, model: &SemanticModel, accessors: &[AccessorFunction], rotated: bool, inside: &HashSet<NodeId>) -> bool {
    rotated || accessors.iter().any(|a| a.encoding != Encoding::None) || asked_in_hexadecimal(tree, model, accessors, inside)
}

/// `_asked_in_hexadecimal`.
fn asked_in_hexadecimal(tree: &JsTree, model: &SemanticModel, accessors: &[AccessorFunction], inside: &HashSet<NodeId>) -> bool {
    let mut pending: Vec<BindingId> = accessors.iter().filter_map(|a| declared_by(tree, model, a.node)).collect();
    let mut seen: HashSet<BindingId> = pending.iter().copied().collect();
    let mut asked = false;
    while let Some(name) = pending.pop() {
        for call in calls_naming(tree, model, name) {
            if inside.contains(&call) {
                continue;
            }
            let index = call_arguments(tree, call).first().and_then(|a| string_value(tree, Some(*a)));
            if !index.is_some_and(|i| i.starts_with("0x")) {
                return false;
            }
            asked = true;
        }
        for (alias, _) in copies_of(tree, model, name) {
            if seen.insert(alias) {
                pending.push(alias);
            }
        }
    }
    asked
}

/// `find_decoders`: every binding through which a call reaches one of the `accessors`.
pub fn find_decoders(tree: &JsTree, model: &SemanticModel, writes: &IntrinsicWrites, accessors: &[AccessorFunction], trusted: bool) -> Decoders {
    let mut found: IndexMap<BindingId, AccessorFunction> = IndexMap::new();
    for accessor in accessors {
        if let Some(binding) = declared_by(tree, model, accessor.node) {
            if is_written_only_by_itself(tree, model, writes, binding, accessor.node, trusted) {
                found.insert(binding, accessor.clone());
            }
        }
    }
    let mut aliases = Vec::new();
    let mut pending: Vec<BindingId> = found.keys().copied().collect();
    while let Some(source) = pending.pop() {
        for (alias, declarator) in copies_of(tree, model, source) {
            if found.contains_key(&alias) {
                continue;
            }
            let init = match tree.kind(declarator) {
                Js::VariableDeclarator { init, .. } => *init,
                _ => None,
            };
            if model.singular_value(tree, Some(alias)) != init
                && !(trusted && is_written_only_by_itself(tree, model, writes, alias, declarator, trusted))
            {
                continue;
            }
            let accessor = found[&source].clone();
            found.insert(alias, accessor);
            aliases.push(declarator);
            pending.push(alias);
        }
    }
    Decoders { accessors: found, alias_declarators: aliases }
}

/// `unused_forwarders`: the functions that only hand their parameters on to one of the `decoders`
/// of an obfuscator's string array or to another of them, that nothing names but the nodes
/// `inside` and one another, and that are used nowhere else.
pub fn unused_forwarders(tree: &mut JsTree, model: &SemanticModel, decoders: &Decoders, inside: &HashSet<NodeId>) -> Vec<NodeId> {
    let mut forwarders: IndexMap<NodeId, BindingId> = IndexMap::new();
    let mut holders: IndexSet<NodeId> = decoders.accessors.values().map(|a| a.node).collect();
    holders.extend(decoders.alias_declarators.iter().copied());
    let mut pending: Vec<BindingId> = holders.iter().filter_map(|h| declared_by(tree, model, *h)).collect();
    while let Some(binding) = pending.pop() {
        for reference in model.references(tree, binding, None) {
            let Some(function) = enclosing_function(tree, reference) else { continue };
            let Js::FunctionDeclaration { id, .. } = tree.kind(function) else { continue };
            let id = *id;
            if forwarders.contains_key(&function) || forwarded_callee(tree, function) != Some(reference) {
                continue;
            }
            let Some(id) = id else { continue };
            if let Some(own) = model.binding_of(tree, id) {
                forwarders.insert(function, own);
                pending.push(own);
            }
        }
    }
    let mut holding: HashMap<NodeId, NodeId> = HashMap::new();
    for &function in forwarders.keys() {
        for node in tree.walk(function) {
            holding.insert(node, function);
        }
    }
    let mut named_by: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    let mut used: Vec<NodeId> = Vec::new();
    for (&function, &binding) in &forwarders {
        if used_where_no_node_shows(tree, model, binding, true) {
            used.push(function);
        }
        for reference in spelled_outside(tree, model, binding, inside) {
            match holding.get(&reference) {
                None => used.push(function),
                Some(reader) => named_by.entry(*reader).or_default().push(function),
            }
        }
    }
    let mut kept: HashSet<NodeId> = HashSet::new();
    while let Some(function) = used.pop() {
        if kept.insert(function) {
            used.extend(named_by.get(&function).cloned().unwrap_or_default());
        }
    }
    forwarders.keys().copied().filter(|f| !kept.contains(f)).collect()
}

/// `_forwarded_callee`: the name `function` calls where all it does is return what that call
/// answers for arguments computed from its own parameters and literals, or `None`.
pub fn forwarded_callee(tree: &JsTree, function: NodeId) -> Option<NodeId> {
    let Js::FunctionDeclaration { params, body, .. } = tree.kind(function) else { return None };
    let statements = block_body(tree, *body)?;
    if statements.len() != 1 || wraps_return(tree, function) {
        return None;
    }
    let Js::ReturnStatement { argument } = tree.kind(statements[0]) else { return None };
    let call = strip_parens(tree, *argument)?;
    let Js::CallExpression { callee: Some(callee), arguments, .. } = tree.kind(call) else { return None };
    let callee_name = identifier_name(tree, Some(*callee))?;
    let names: HashSet<&str> = params.iter().filter_map(|p| identifier_name(tree, Some(*p))).collect();
    if names.len() != params.len() || names.contains(callee_name) {
        return None;
    }
    for &argument in arguments {
        for node in tree.walk(argument) {
            let allowed = match tree.kind(node) {
                Js::BinaryExpression { .. }
                | Js::NumericLiteral { .. }
                | Js::ParenthesizedExpression { .. }
                | Js::StringLiteral { .. }
                | Js::UnaryExpression { .. } => true,
                Js::Identifier { name, .. } => names.contains(name.as_str()),
                _ => false,
            };
            if !allowed {
                return None;
            }
        }
    }
    Some(*callee)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Map, Value as Json};

    use super::*;
    use crate::scripts::js::deobfuscation::chosennames::spells_the_name;
    use crate::scripts::js::deobfuscation::stringarray::rotation::{counts_down_in_a_loop, extract_checksum_expression, rotates_left};
    use crate::scripts::js::keys::testkit::{dec, enc, on_big_stack, parse, rows, Index, Tally};

    const NAMES: [&str; 5] = ["D", "A", "x", "a0x", "constructor"];

    fn table_out(table: Option<StringTable>) -> Option<Json> {
        table.map(|t| json!({"name": t.name, "strings": t.strings.iter().map(|s| enc(s)).collect::<Vec<_>>()}))
    }

    fn item_of(tree: &mut JsTree, index: &Index, node: NodeId) -> Map<String, Json> {
        let mut item = Map::new();
        if let Some(t) = table_out(array_function(tree, node)) {
            item.insert("af".into(), t);
        }
        if let Some(t) = table_out(array_variable(tree, Some(node))) {
            item.insert("av".into(), t);
        }
        if let Some(r) = table_read_at_a_shifted_index(tree, node) {
            item.insert("tr".into(), index.at(r));
        }
        let kind = tree.kind(node).clone();
        if matches!(kind, Js::FunctionExpression { .. }) && counts_down_in_a_loop(tree, node) {
            item.insert("cd".into(), json!(true));
        }
        if matches!(kind, Js::WhileStatement { .. }) {
            item.insert("rl".into(), json!(rotates_left(tree, node)));
        }
        if matches!(kind, Js::FunctionDeclaration { .. }) {
            item.insert("fc".into(), index.opt(forwarded_callee(tree, node)));
        }
        if let Js::FunctionDeclaration { params, body: Some(body), .. } | Js::FunctionExpression { params, body: Some(body), .. } = &kind {
            item.insert("fs".into(), Json::Array(functions_stored_by(tree, node).into_iter().map(|f| index.at(f)).collect()));
            let statements = block_body(tree, Some(*body)).unwrap_or_default();
            let target = if params.len() >= 2 { tree.kind(params[1]).identifier_name().map(str::to_string) } else { None };
            item.insert("ck".into(), index.opt(extract_checksum_expression(tree, &statements, target.as_deref())));
            item.insert("ck0".into(), index.opt(extract_checksum_expression(tree, &statements, None)));
        }
        if let Some(n) = name_returned_by(tree, Some(node)) {
            item.insert("nr".into(), json!(n));
        }
        if let Js::CallExpression { arguments, .. } = &kind {
            let names: Vec<&str> = NAMES.iter().copied().filter(|n| calls_with_nothing(tree, Some(node), n)).collect();
            item.insert("cw".into(), json!(names));
            if let Some(&first) = arguments.first() {
                item.insert("di".into(), decoder_index(tree, first).map_or(Json::Null, |d| json!(d.to_string())));
            }
        }
        if let Some(f) = function_held(tree, Some(node)) {
            item.insert("fh".into(), index.at(f));
        }
        if matches!(
            kind,
            Js::Identifier { .. } | Js::MemberExpression { .. } | Js::CallExpression { .. } | Js::FunctionDeclaration { .. } | Js::StringLiteral { .. }
        ) {
            let names: Vec<&str> = NAMES.iter().copied().filter(|n| spells_the_name(tree, node, n)).collect();
            item.insert("sp".into(), json!(names));
        }
        item
    }

    #[test]
    fn tree_vectors() {
        on_big_stack(|| {
            let mut tally = Tally::new("stringarray tree");
            for row in rows("scripts_djs_stringarray_tree") {
                let source = dec(&row["src"]);
                let Some((mut tree, root)) = parse(&source) else { continue };
                let index = Index::new(&tree, root);
                let mut expected: HashMap<u64, Json> = HashMap::new();
                for item in row["nodes"].as_array().unwrap() {
                    expected.insert(item[0].as_u64().unwrap(), item[1].clone());
                }
                for (k, &node) in index.nodes.clone().iter().enumerate() {
                    let got = item_of(&mut tree, &index, node);
                    if got.is_empty() && !expected.contains_key(&(k as u64)) {
                        continue;
                    }
                    tally.total += 1;
                    let want = expected.get(&(k as u64)).cloned().unwrap_or_else(|| json!({}));
                    tally.check("item", &json!([&row["src"], k]), &want, &Json::Object(got));
                }
            }
            tally.finish();
        });
    }
}
