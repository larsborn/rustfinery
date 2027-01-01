//! A port of `refinery.lib.scripts.js.deobfuscation.dispatcher`.
//!
//! The dispatcher obfuscation moves the functions of a program into the table of one routing
//! function and turns every call into a call of that router: a key names the table entry, two
//! flags say whether the router empties the payload, calls the entry or hands it out, and the
//! arguments travel in a payload array the entry unpacks. This transformer reads the router as the
//! template the obfuscation writes, statement by statement, every name checked through the model
//! to be the binding the template means:
//!
//! ```text
//! function dispatcher(name, flag, returnType, lengths = {...}) {
//!   var output;
//!   var table = {key: function () { var [a, b] = payload; ... }, ...};
//!   if (flag === clearFlag) { payload = []; }
//!   if (flag === createFlag) {
//!     function factory() {
//!       var standIn = function (...args) { payload = args; return table[name].apply(this); };
//!       var length = lengths[name];
//!       if (length) { helper(standIn, length); }
//!       return standIn;
//!     }
//!     output = cache[name] || (cache[name] = factory());
//!   } else {
//!     output = table[name]();
//!   }
//!   if (returnType === wrapFlag) { return { wrapKey: output }; } else { return output; }
//! }
//! ```
//!
//! Each table entry becomes a function of its own whose parameters are its unpacking, every
//! dispatch becomes a call of it or a reference to it, and the router goes, with the payload, the
//! cache and the length helper where nothing else references them. Everything is decided before
//! the first edit.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use num_traits::ToPrimitive;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{BodyEdit, ListIndex, ListRemoval, NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::model::{
    enclosing_member_access, enclosing_operator, is_direct_eval_call, is_invocation_target, is_member_write_target,
    references_new_target, references_own_arguments, BindingId, ScopeId, SemanticModel,
};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    access_key, cached, integer_literal, is_valid_identifier, make_string_literal, make_undefined_expression, name_off_the_host,
    outermost_first, property_key, references_receiver_this, remove_declarator, scope_decided_at,
};
use crate::scripts::js::deobfuscation::parameters::{parameter_list, unpacking_moves_into_parameters, ParameterList};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{evaluated_expression, strip_parens, wraps_return, Js, JsTree, PropertyKind, VarKind};

/// `_string_argument`: what the argument of `call` at `index` certainly evaluates to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Argument {
    /// The call has no such argument (`None`).
    Absent,
    /// `_UNREADABLE`.
    Unreadable,
    Text(String),
}

fn call_arguments(tree: &JsTree, call: NodeId) -> &[NodeId] {
    match tree.kind(call) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments,
        _ => &[],
    }
}

fn call_callee(tree: &JsTree, call: NodeId) -> Option<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => *callee,
        _ => None,
    }
}

/// `_string_argument`.
fn string_argument(tree: &JsTree, call: NodeId, index: usize) -> Argument {
    let arguments = call_arguments(tree, call);
    if arguments.len() <= index {
        return Argument::Absent;
    }
    match strip_parens(tree, Some(arguments[index])).map(|a| tree.kind(a)) {
        Some(Js::StringLiteral { value: Some(value), .. }) => Argument::Text(value.clone()),
        _ => Argument::Unreadable,
    }
}

/// `_Role`: the part a name plays in the template.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Role {
    Name,
    Flag,
    ReturnType,
    Lengths,
    Output,
    Table,
    Factory,
    StandIn,
    Arguments,
    Length,
    Payload,
    Cache,
    Helper,
}

/// `_OUTER_ROLES`.
const OUTER_ROLES: [Role; 3] = [Role::Payload, Role::Cache, Role::Helper];

/// `_NotTheTemplate`.
#[derive(Debug)]
struct NotTheTemplate;

type Read<T> = Result<T, NotTheTemplate>;

/// `_require`.
fn require(condition: bool) -> Read<()> {
    if condition {
        Ok(())
    } else {
        Err(NotTheTemplate)
    }
}

/// `_present`.
fn present<T>(value: Option<T>) -> Read<T> {
    value.ok_or(NotTheTemplate)
}

/// `_as`: `node` where it is of the kind `test` accepts.
fn as_kind(tree: &JsTree, node: Option<NodeId>, test: fn(&Js) -> bool) -> Read<NodeId> {
    match node {
        Some(n) if test(tree.kind(n)) => Ok(n),
        _ => Err(NotTheTemplate),
    }
}

fn is_identifier(kind: &Js) -> bool {
    matches!(kind, Js::Identifier { .. })
}

fn is_block(kind: &Js) -> bool {
    matches!(kind, Js::BlockStatement { .. })
}

/// `_scope_holding`: the scope in whose body `function` stands.
fn scope_holding(tree: &JsTree, function: NodeId) -> Option<NodeId> {
    let holder = tree.parent(function)?;
    if matches!(tree.kind(holder), Js::Script { .. }) {
        return Some(holder);
    }
    let around = tree.parent(holder)?;
    if scope_decided_at(tree, around) == Some(holder) {
        return Some(holder);
    }
    None
}

fn block_body(tree: &JsTree, block: NodeId) -> Vec<NodeId> {
    match tree.kind(block) {
        Js::BlockStatement { body, .. } => body.clone(),
        _ => Vec::new(),
    }
}

/// `_plain_body`.
fn plain_body(tree: &JsTree, function: NodeId) -> Read<Vec<NodeId>> {
    require(!wraps_return(tree, function))?;
    let body = as_kind(tree, tree.kind(function).function_body(), is_block)?;
    Ok(block_body(tree, body))
}

/// `_only_statement`.
fn only_statement(tree: &JsTree, statement: Option<NodeId>) -> Read<NodeId> {
    let block = as_kind(tree, statement, is_block)?;
    let body = block_body(tree, block);
    require(body.len() == 1)?;
    Ok(body[0])
}

/// `_declarator`.
fn declarator(tree: &JsTree, statement: NodeId, initialized: bool) -> Read<NodeId> {
    let Js::VariableDeclaration { declarations, kind } = tree.kind(statement) else { return Err(NotTheTemplate) };
    require(*kind == VarKind::Var && declarations.len() == 1)?;
    let declarator = declarations[0];
    let Js::VariableDeclarator { init, .. } = tree.kind(declarator) else { return Err(NotTheTemplate) };
    require(init.is_some() == initialized)?;
    Ok(declarator)
}

fn declarator_parts(tree: &JsTree, declarator: NodeId) -> (Option<NodeId>, Option<NodeId>) {
    match tree.kind(declarator) {
        Js::VariableDeclarator { id, init } => (*id, *init),
        _ => (None, None),
    }
}

/// `_assignment`.
fn assignment(tree: &JsTree, statement: NodeId) -> Read<(Option<NodeId>, Option<NodeId>)> {
    let Js::ExpressionStatement { expression, .. } = tree.kind(statement) else { return Err(NotTheTemplate) };
    let expression = strip_parens(tree, *expression);
    let Some(Js::AssignmentExpression { operator, left, right }) = expression.map(|e| tree.kind(e)) else { return Err(NotTheTemplate) };
    require(operator == "=")?;
    Ok((*left, *right))
}

/// `_call`.
fn call(tree: &JsTree, node: Option<NodeId>, count: usize) -> Read<NodeId> {
    let call = strip_parens(tree, node).ok_or(NotTheTemplate)?;
    let Js::CallExpression { optional, arguments, .. } = tree.kind(call) else { return Err(NotTheTemplate) };
    require(!*optional && arguments.len() == count)?;
    Ok(call)
}

/// `_is_data_property`.
fn is_data_property(tree: &JsTree, prop: NodeId) -> bool {
    match tree.kind(prop) {
        Js::Property { method, kind, .. } => !*method && *kind == PropertyKind::Init && property_key(tree, prop).is_some(),
        _ => false,
    }
}

/// `_Dispatcher`: a router read as the template.
#[derive(Clone, Debug)]
struct Dispatcher {
    declaration: NodeId,
    binding: BindingId,
    entries: IndexMap<String, NodeId>,
    clear_flag: String,
    create_flag: String,
    wrap_flag: String,
    wrap_key: String,
    payload: BindingId,
    cache: BindingId,
    helper: BindingId,
    template_references: HashSet<NodeId>,
    lengths: IndexMap<String, i64>,
}

impl Dispatcher {
    /// `stand_in_length`.
    fn stand_in_length(&self, key: &str) -> i64 {
        self.lengths.get(key).copied().unwrap_or(0)
    }
}

/// `_TemplateReader`: reads one function declaration as the template, statement by statement.
struct TemplateReader {
    function: NodeId,
    declared: IndexMap<Role, NodeId>,
    referenced: HashMap<Role, Vec<NodeId>>,
    entries: IndexMap<String, NodeId>,
    lengths: IndexMap<String, i64>,
    clear_flag: String,
    create_flag: String,
    wrap_flag: String,
    wrap_key: String,
}

impl TemplateReader {
    fn read(tree: &JsTree, function: NodeId) -> Read<TemplateReader> {
        let mut reader = TemplateReader {
            function,
            declared: IndexMap::new(),
            referenced: HashMap::new(),
            entries: IndexMap::new(),
            lengths: IndexMap::new(),
            clear_flag: String::new(),
            create_flag: String::new(),
            wrap_flag: String::new(),
            wrap_key: String::new(),
        };
        let body = plain_body(tree, function)?;
        reader.read_parameters(tree)?;
        require(body.len() == 5)?;
        let output = declarator(tree, body[0], false)?;
        reader.declare(tree, Role::Output, declarator_parts(tree, output).0)?;
        let table = declarator(tree, body[1], true)?;
        reader.read_table(tree, table)?;
        reader.clear_flag = reader.read_clear_branch(tree, body[2])?;
        reader.create_flag = reader.read_create_branch(tree, body[3])?;
        require(reader.clear_flag != reader.create_flag)?;
        let (wrap_flag, wrap_key) = reader.read_wrap_branch(tree, body[4])?;
        reader.wrap_flag = wrap_flag;
        reader.wrap_key = wrap_key;
        Ok(reader)
    }

    /// `shaped_like_it`.
    fn shaped_like_it(tree: &JsTree, function: NodeId) -> Option<TemplateReader> {
        TemplateReader::read(tree, function).ok()
    }

    fn declare(&mut self, tree: &JsTree, role: Role, node: Option<NodeId>) -> Read<()> {
        let node = as_kind(tree, node, is_identifier)?;
        self.declared.insert(role, node);
        Ok(())
    }

    fn reference(&mut self, tree: &JsTree, role: Role, node: Option<NodeId>) -> Read<()> {
        let node = as_kind(tree, strip_parens(tree, node), is_identifier)?;
        self.referenced.entry(role).or_default().push(node);
        Ok(())
    }

    fn read_comparison(&mut self, tree: &JsTree, test: Option<NodeId>, role: Role) -> Read<String> {
        let comparison = strip_parens(tree, test).ok_or(NotTheTemplate)?;
        let Js::BinaryExpression { operator, left, right } = tree.kind(comparison) else { return Err(NotTheTemplate) };
        require(operator == "===")?;
        let (left, right) = (*left, *right);
        self.reference(tree, role, left)?;
        match strip_parens(tree, right).map(|r| tree.kind(r)) {
            Some(Js::StringLiteral { value, .. }) => present(value.clone()),
            _ => Err(NotTheTemplate),
        }
    }

    fn read_lookup(&mut self, tree: &JsTree, node: Option<NodeId>, role: Role) -> Read<()> {
        let lookup = strip_parens(tree, node).ok_or(NotTheTemplate)?;
        let Js::MemberExpression { object, property, computed, optional } = tree.kind(lookup) else { return Err(NotTheTemplate) };
        require(*computed && !*optional)?;
        let (object, property) = (*object, *property);
        self.reference(tree, role, object)?;
        self.reference(tree, Role::Name, property)
    }

    fn read_parameters(&mut self, tree: &JsTree) -> Read<()> {
        let parameters = tree.kind(self.function).function_params().unwrap_or(&[]).to_vec();
        require(parameters.len() == 4)?;
        self.declare(tree, Role::Name, Some(parameters[0]))?;
        self.declare(tree, Role::Flag, Some(parameters[1]))?;
        self.declare(tree, Role::ReturnType, Some(parameters[2]))?;
        let Js::AssignmentPattern { left, right } = tree.kind(parameters[3]) else { return Err(NotTheTemplate) };
        let (left, right) = (*left, *right);
        self.declare(tree, Role::Lengths, left)?;
        let Some(Js::ObjectExpression { properties, .. }) = right.map(|r| tree.kind(r)) else { return Err(NotTheTemplate) };
        for &prop in properties {
            let Js::Property { value, .. } = tree.kind(prop) else { return Err(NotTheTemplate) };
            require(is_data_property(tree, prop))?;
            let key = present(property_key(tree, prop))?;
            let length = present(integer_literal(tree, *value))?;
            let length = length.to_i64().unwrap_or(if length.sign() == num_bigint::Sign::Minus { i64::MIN } else { i64::MAX });
            self.lengths.insert(key, length);
        }
        Ok(())
    }

    fn read_table(&mut self, tree: &JsTree, declarator: NodeId) -> Read<()> {
        let (id, init) = declarator_parts(tree, declarator);
        self.declare(tree, Role::Table, id)?;
        let Some(Js::ObjectExpression { properties, .. }) = init.map(|i| tree.kind(i)) else { return Err(NotTheTemplate) };
        require(!properties.is_empty())?;
        for &prop in properties {
            let Js::Property { value, shorthand, .. } = tree.kind(prop) else { return Err(NotTheTemplate) };
            require(is_data_property(tree, prop) && !*shorthand)?;
            let key = present(property_key(tree, prop))?;
            require(!self.entries.contains_key(&key))?;
            let entry = as_kind(tree, *value, |k| matches!(k, Js::FunctionExpression { .. }))?;
            require(tree.kind(entry).function_params().unwrap_or(&[]).is_empty())?;
            self.entries.insert(key, entry);
        }
        Ok(())
    }

    fn read_clear_branch(&mut self, tree: &JsTree, statement: NodeId) -> Read<String> {
        let Js::IfStatement { test, consequent, alternate } = tree.kind(statement) else { return Err(NotTheTemplate) };
        let (test, consequent, alternate) = (*test, *consequent, *alternate);
        require(alternate.is_none())?;
        let flag = self.read_comparison(tree, test, Role::Flag)?;
        let (target, value) = assignment(tree, only_statement(tree, consequent)?)?;
        self.reference(tree, Role::Payload, target)?;
        match value.map(|v| tree.kind(v)) {
            Some(Js::ArrayExpression { elements, .. }) => require(elements.is_empty())?,
            _ => return Err(NotTheTemplate),
        }
        Ok(flag)
    }

    fn read_create_branch(&mut self, tree: &JsTree, statement: NodeId) -> Read<String> {
        let Js::IfStatement { test, consequent, alternate } = tree.kind(statement) else { return Err(NotTheTemplate) };
        let (test, consequent, alternate) = (*test, *consequent, *alternate);
        let flag = self.read_comparison(tree, test, Role::Flag)?;
        let block = as_kind(tree, consequent, is_block)?;
        let body = block_body(tree, block);
        require(body.len() == 2)?;
        let (factory, hand_out) = (body[0], body[1]);
        let factory = as_kind(tree, Some(factory), |k| matches!(k, Js::FunctionDeclaration { .. }))?;
        self.read_factory(tree, factory)?;
        let (target, value) = assignment(tree, hand_out)?;
        self.reference(tree, Role::Output, target)?;
        let cached = strip_parens(tree, value).ok_or(NotTheTemplate)?;
        let Js::LogicalExpression { operator, left, right } = tree.kind(cached) else { return Err(NotTheTemplate) };
        require(operator == "||")?;
        let (left, right) = (*left, *right);
        self.read_lookup(tree, left, Role::Cache)?;
        let store = strip_parens(tree, right).ok_or(NotTheTemplate)?;
        let Js::AssignmentExpression { operator, left, right } = tree.kind(store) else { return Err(NotTheTemplate) };
        require(operator == "=")?;
        let (left, right) = (*left, *right);
        self.read_lookup(tree, left, Role::Cache)?;
        let factory_call = call(tree, right, 0)?;
        self.reference(tree, Role::Factory, call_callee(tree, factory_call))?;
        let (target, value) = assignment(tree, only_statement(tree, alternate)?)?;
        self.reference(tree, Role::Output, target)?;
        let table_call = call(tree, value, 0)?;
        self.read_lookup(tree, call_callee(tree, table_call), Role::Table)?;
        Ok(flag)
    }

    fn read_factory(&mut self, tree: &JsTree, factory: NodeId) -> Read<()> {
        let Js::FunctionDeclaration { id, params, .. } = tree.kind(factory) else { return Err(NotTheTemplate) };
        let (id, no_params) = (*id, params.is_empty());
        self.declare(tree, Role::Factory, id)?;
        require(no_params)?;
        let steps = plain_body(tree, factory)?;
        require(steps.len() == 4)?;
        let stand_in = declarator(tree, steps[0], true)?;
        let (stand_in_id, stand_in_init) = declarator_parts(tree, stand_in);
        self.declare(tree, Role::StandIn, stand_in_id)?;
        let forward = as_kind(tree, stand_in_init, |k| matches!(k, Js::FunctionExpression { .. }))?;
        let Js::FunctionExpression { id: forward_id, params: forward_params, .. } = tree.kind(forward) else { return Err(NotTheTemplate) };
        require(forward_id.is_none() && forward_params.len() == 1)?;
        let Js::RestElement { argument } = tree.kind(forward_params[0]) else { return Err(NotTheTemplate) };
        self.declare(tree, Role::Arguments, *argument)?;
        let forwarding = plain_body(tree, forward)?;
        require(forwarding.len() == 2)?;
        let (target, value) = assignment(tree, forwarding[0])?;
        self.reference(tree, Role::Payload, target)?;
        self.reference(tree, Role::Arguments, value)?;
        let Js::ReturnStatement { argument: returned } = tree.kind(forwarding[1]) else { return Err(NotTheTemplate) };
        let apply = call(tree, *returned, 1)?;
        let apply_argument = call_arguments(tree, apply)[0];
        require(matches!(strip_parens(tree, Some(apply_argument)).map(|a| tree.kind(a)), Some(Js::ThisExpression {})))?;
        let method = strip_parens(tree, call_callee(tree, apply)).ok_or(NotTheTemplate)?;
        let Js::MemberExpression { optional, object, .. } = tree.kind(method) else { return Err(NotTheTemplate) };
        let (optional, object) = (*optional, *object);
        require(!optional && access_key(tree, method).as_deref() == Some("apply"))?;
        self.read_lookup(tree, object, Role::Table)?;
        let length = declarator(tree, steps[1], true)?;
        let (length_id, length_init) = declarator_parts(tree, length);
        self.declare(tree, Role::Length, length_id)?;
        self.read_lookup(tree, length_init, Role::Lengths)?;
        let Js::IfStatement { test, consequent, alternate } = tree.kind(steps[2]) else { return Err(NotTheTemplate) };
        let (test, consequent, alternate) = (*test, *consequent, *alternate);
        require(alternate.is_none())?;
        self.reference(tree, Role::Length, test)?;
        let only = only_statement(tree, consequent)?;
        let Js::ExpressionStatement { expression, .. } = tree.kind(only) else { return Err(NotTheTemplate) };
        let helper = call(tree, *expression, 2)?;
        let helper_arguments = call_arguments(tree, helper).to_vec();
        self.reference(tree, Role::Helper, call_callee(tree, helper))?;
        self.reference(tree, Role::StandIn, Some(helper_arguments[0]))?;
        self.reference(tree, Role::Length, Some(helper_arguments[1]))?;
        let Js::ReturnStatement { argument: handed } = tree.kind(steps[3]) else { return Err(NotTheTemplate) };
        self.reference(tree, Role::StandIn, *handed)
    }

    fn read_wrap_branch(&mut self, tree: &JsTree, statement: NodeId) -> Read<(String, String)> {
        let Js::IfStatement { test, consequent, alternate } = tree.kind(statement) else { return Err(NotTheTemplate) };
        let (test, consequent, alternate) = (*test, *consequent, *alternate);
        let flag = self.read_comparison(tree, test, Role::ReturnType)?;
        let wrapped = only_statement(tree, consequent)?;
        let Js::ReturnStatement { argument } = tree.kind(wrapped) else { return Err(NotTheTemplate) };
        let wrapper = strip_parens(tree, *argument).ok_or(NotTheTemplate)?;
        let Js::ObjectExpression { properties, .. } = tree.kind(wrapper) else { return Err(NotTheTemplate) };
        require(properties.len() == 1)?;
        let prop = properties[0];
        let Js::Property { value, .. } = tree.kind(prop) else { return Err(NotTheTemplate) };
        require(is_data_property(tree, prop))?;
        self.reference(tree, Role::Output, *value)?;
        let plain = only_statement(tree, alternate)?;
        let Js::ReturnStatement { argument } = tree.kind(plain) else { return Err(NotTheTemplate) };
        self.reference(tree, Role::Output, *argument)?;
        Ok((flag, present(property_key(tree, prop))?))
    }

    /// `dispatcher`: the router this reader read, once the model says every role is the one
    /// binding the template means.
    fn dispatcher(&self, tree: &JsTree, model: &SemanticModel) -> Read<Dispatcher> {
        let mut bindings: IndexMap<Role, BindingId> = IndexMap::new();
        let none: Vec<NodeId> = Vec::new();
        for (&role, &declaration) in &self.declared {
            let binding = present(model.binding_of(tree, declaration))?;
            bindings.insert(role, binding);
            let references = self.referenced.get(&role).unwrap_or(&none);
            require(references.iter().all(|&r| model.resolve(tree, r) == Some(binding)))?;
        }
        for role in OUTER_ROLES {
            let references = self.referenced.get(&role).unwrap_or(&none);
            // `first, *others = ...` raises a ValueError on an empty list; the reader always
            // records at least one reference of every outer role.
            let (&first, others) = references.split_first().expect("the template references every outer role");
            let binding = present(model.resolve(tree, first))?;
            bindings.insert(role, binding);
            require(others.iter().all(|&r| model.resolve(tree, r) == Some(binding)))?;
            require(!model.arena[binding].declared_within(tree, &model.arena, self.function))?;
            require(!model.arena[binding].supplied_by_host)?;
        }
        let own_id = match tree.kind(self.function) {
            Js::FunctionDeclaration { id, .. } => as_kind(tree, *id, is_identifier)?,
            _ => return Err(NotTheTemplate),
        };
        let own = present(model.binding_of(tree, own_id))?;
        require(model.arena[own].declarations.len() == 1)?;
        let names = present(model.function_names(tree, self.function))?;
        require(names.bindings(&model.arena) == vec![own])?;
        let mut distinct: HashSet<BindingId> = bindings.values().copied().collect();
        distinct.insert(own);
        require(distinct.len() == bindings.len() + 1)?;
        let mut template_references = HashSet::new();
        for role in OUTER_ROLES {
            template_references.extend(self.referenced.get(&role).unwrap_or(&none).iter().copied());
        }
        Ok(Dispatcher {
            declaration: self.function,
            binding: own,
            entries: self.entries.clone(),
            clear_flag: self.clear_flag.clone(),
            create_flag: self.create_flag.clone(),
            wrap_flag: self.wrap_flag.clone(),
            wrap_key: self.wrap_key.clone(),
            payload: bindings[&Role::Payload],
            cache: bindings[&Role::Cache],
            helper: bindings[&Role::Helper],
            template_references,
            lengths: self.lengths.clone(),
        })
    }
}

/// `_Unpacking`: the unpacking an entry begins with: its array pattern and its read of the
/// payload.
#[derive(Clone, Copy, Debug)]
struct Unpacking {
    pattern: NodeId,
    source: NodeId,
}

/// `_Entry`: a table entry that can move out of the router.
#[derive(Clone, Debug)]
struct Entry {
    function: NodeId,
    unpacking: Option<Unpacking>,
}

impl Entry {
    /// `parameters`.
    fn parameters(&self, tree: &JsTree, length: Option<i64>) -> Option<ParameterList> {
        let elements: Vec<Option<NodeId>> = match self.unpacking {
            None => Vec::new(),
            Some(unpacking) => match tree.kind(unpacking.pattern) {
                Js::ArrayPattern { elements, .. } => elements.clone(),
                _ => Vec::new(),
            },
        };
        parameter_list(tree, &elements, self.function, length)
    }

    /// `recovered`.
    fn recovered(&self, tree: &mut JsTree, name: &str, parameters: &ParameterList) -> NodeId {
        let body = tree.kind(self.function).function_body().expect("an entry has a body");
        let mut statements = block_body(tree, body);
        if self.unpacking.is_some() {
            statements.remove(0);
        }
        let generator = tree.kind(self.function).function_is_generator();
        let is_async = tree.kind(self.function).function_is_async();
        let id = tree.add(Js::identifier(name));
        let params = parameters.build(tree);
        let block = tree.add(Js::BlockStatement { body: statements, terminated: true });
        tree.add(Js::FunctionDeclaration {
            id: Some(id),
            params,
            body: Some(block),
            generator,
            is_async,
            source_text: None,
            source_name: None,
        })
    }
}

/// `_read_unpacking`.
fn read_unpacking(tree: &JsTree, statements: &[NodeId], payload: BindingId, model: &SemanticModel) -> Option<Unpacking> {
    let &first = statements.first()?;
    let Js::VariableDeclaration { declarations, kind } = tree.kind(first) else { return None };
    if *kind != VarKind::Var || declarations.len() != 1 {
        return None;
    }
    let Js::VariableDeclarator { id: Some(pattern), init: Some(source) } = tree.kind(declarations[0]) else { return None };
    if !matches!(tree.kind(*pattern), Js::ArrayPattern { .. }) || !matches!(tree.kind(*source), Js::Identifier { .. }) {
        return None;
    }
    if model.resolve(tree, *source) != Some(payload) {
        return None;
    }
    Some(Unpacking { pattern: *pattern, source: *source })
}

/// `_read_entry`: the table entry `function` as one that can move out of the router.
fn read_entry(tree: &mut JsTree, function: NodeId, dispatcher: &Dispatcher, model: &SemanticModel) -> Option<Entry> {
    let Js::FunctionExpression { id, body, .. } = tree.kind(function) else { return None };
    if id.is_some() {
        return None;
    }
    let body = (*body).filter(|b| matches!(tree.kind(*b), Js::BlockStatement { .. }))?;
    let statements = block_body(tree, body);
    let unpacking = read_unpacking(tree, &statements, dispatcher.payload, model);
    if let Some(unpacking) = unpacking {
        if !unpacking_moves_into_parameters(tree, model, unpacking.pattern, function, &[]) {
            return None;
        }
    }
    let tree: &JsTree = tree;
    if references_receiver_this(tree, function) || references_own_arguments(tree, function) || references_new_target(tree, function) {
        return None;
    }
    for node in tree.walk(function) {
        if is_direct_eval_call(tree, node) {
            return None;
        }
        let Js::Identifier { name, .. } = tree.kind(node) else { continue };
        if !model.is_reference(tree, node) {
            continue;
        }
        let binding = model.lookup(tree, name, model.scope_of(node), true, &[]);
        if let Some(b) = binding {
            let b = &model.arena[b];
            if b.declared_within(tree, &model.arena, dispatcher.declaration) && !b.declared_within(tree, &model.arena, function) {
                return None;
            }
        }
    }
    Some(Entry { function, unpacking })
}

/// `_Dispatch`: one dispatch read.
#[derive(Clone, Debug)]
struct Dispatch {
    node: NodeId,
    reference: NodeId,
    key: String,
    arguments: Option<Vec<NodeId>>,
    payload: Option<NodeId>,
    store: Option<NodeId>,
    receiver: Option<String>,
}

impl Dispatch {
    fn new(node: NodeId, reference: NodeId, key: String, arguments: Option<Vec<NodeId>>) -> Dispatch {
        Dispatch { node, reference, key, arguments, payload: None, store: None, receiver: None }
    }

    /// `replacement`.
    fn replacement(&self, tree: &mut JsTree, name: &str) -> NodeId {
        let Some(arguments) = &self.arguments else {
            return tree.add(Js::identifier(name));
        };
        let callee = tree.add(Js::identifier(name));
        let call = tree.add(Js::CallExpression { callee: Some(callee), arguments: arguments.clone(), optional: false, terminated: true });
        let Some(receiver) = &self.receiver else { return call };
        let key = make_string_literal(tree, receiver);
        let prop = tree.add(Js::Property {
            key: Some(key),
            value: Some(call),
            computed: false,
            shorthand: false,
            method: false,
            kind: PropertyKind::Init,
        });
        let object = tree.add(Js::ObjectExpression { properties: vec![prop], terminated: true });
        let property = make_string_literal(tree, receiver);
        tree.add(Js::MemberExpression { object: Some(object), property: Some(property), computed: true, optional: false })
    }
}

/// `_PayloadInFront`.
struct PayloadInFront {
    site: NodeId,
    target: NodeId,
    elements: Vec<Option<NodeId>>,
    statement: Option<NodeId>,
}

/// `_payload_in_front`: the assignment of an array to the payload that runs right before
/// `expression`.
fn payload_in_front(tree: &JsTree, expression: NodeId, payload: BindingId, model: &SemanticModel, lists: &mut ListIndex) -> Option<PayloadInFront> {
    let holder = enclosing_operator(tree, expression);
    let mut statement = None;
    let (site, store) = match holder.map(|h| (h, tree.kind(h))) {
        Some((h, Js::SequenceExpression { expressions })) => {
            if expressions.len() != 2 || strip_parens(tree, Some(expressions[1])) != Some(expression) {
                return None;
            }
            (h, Some(expressions[0]))
        }
        Some((h, _)) if evaluated_expression(tree, h).is_some() => {
            let preceding = lists.preceding(tree, h)?;
            let Js::ExpressionStatement { expression: stored, .. } = tree.kind(preceding) else { return None };
            statement = Some(preceding);
            (expression, *stored)
        }
        _ => return None,
    };
    let store = store?;
    let Js::AssignmentExpression { operator, left: Some(target), right: Some(elements) } = tree.kind(store) else { return None };
    if operator != "=" || !matches!(tree.kind(*target), Js::Identifier { .. }) || model.resolve(tree, *target) != Some(payload) {
        return None;
    }
    let Js::ArrayExpression { elements, .. } = tree.kind(*elements) else { return None };
    Some(PayloadInFront { site, target: *target, elements: elements.clone(), statement })
}

/// `_reached_only_through`.
fn reached_only_through(tree: &JsTree, model: &SemanticModel, binding: BindingId, accounted: &HashSet<NodeId>) -> bool {
    if model.arena[binding].exported {
        return false;
    }
    if !model.references(tree, binding, None).iter().all(|r| accounted.contains(r)) {
        return false;
    }
    !model.reflection_can_reach(tree, binding)
}

/// `_name_base`.
fn name_base(key: &str) -> String {
    for name in [key.to_string(), format!("_{}", key)] {
        if is_valid_identifier(&name) {
            return name;
        }
    }
    "f".to_string()
}

/// `_choose_names`: the name each recovered function is declared with in `scope`, by key.
fn choose_names(tree: &JsTree, model: &SemanticModel, scope: ScopeId, dispatcher: &Dispatcher, dispatches: &[Dispatch]) -> Option<IndexMap<String, String>> {
    let exclude = [dispatcher.binding];
    let bases: IndexMap<String, String> = dispatcher.entries.keys().map(|key| (key.clone(), name_base(key))).collect();
    let wanted: HashSet<String> = bases.values().cloned().collect();
    let captured = model.captured_names(tree, &wanted, scope, &exclude);
    let mut capturing: HashMap<String, bool> = bases.values().map(|name| (name.clone(), captured.contains(name))).collect();
    let mut sites: HashMap<&str, Vec<&Dispatch>> = HashMap::new();
    for dispatch in dispatches {
        sites.entry(dispatch.key.as_str()).or_default().push(dispatch);
    }
    let mut chosen: IndexMap<String, String> = IndexMap::new();
    let mut used: HashSet<String> = HashSet::new();
    for (key, base) in &bases {
        let none: Vec<&Dispatch> = Vec::new();
        let key_sites = sites.get(key.as_str()).unwrap_or(&none);
        let mut taken = |name: &str| -> bool {
            if used.contains(name) {
                return true;
            }
            if let Some(&bound) = model.arena[scope].bindings.get(name) {
                if bound != dispatcher.binding {
                    return true;
                }
            }
            if !capturing.contains_key(name) {
                let single: HashSet<String> = std::iter::once(name.to_string()).collect();
                capturing.insert(name.to_string(), model.would_capture(tree, &single, scope, &exclude));
            }
            if capturing[name] {
                return true;
            }
            key_sites.iter().any(|site| model.is_shadowed(tree, name, site.reference, scope))
        };
        let name = name_off_the_host(tree, base, scope, model, &mut taken)?;
        chosen.insert(key.clone(), name.clone());
        used.insert(name);
    }
    Some(chosen)
}

/// `_removable_declarators`: the `var` declarators of `binding` that can go once nothing
/// references it.
fn removable_declarators(
    tree: &mut JsTree,
    cache: &Shared<ModelCache>,
    shared: &SharedModel,
    binding: BindingId,
    template_initializer: Option<&dyn Fn(&mut JsTree, NodeId) -> Option<bool>>,
) -> Option<Vec<NodeId>> {
    let mut removable = Vec::new();
    let declarations = shared.borrow().arena[binding].declarations.clone();
    for declaration in declarations {
        let Some(declarator) = tree.parent(declaration) else { continue };
        let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { continue };
        if *id != Some(declaration) {
            continue;
        }
        let initializer = *init;
        if shared.borrow().stores_elsewhere(tree, declaration) {
            continue;
        }
        let Some(statement) = tree.parent(declarator) else { continue };
        if !matches!(tree.kind(statement), Js::VariableDeclaration { kind: VarKind::Var, .. }) {
            continue;
        }
        let removable_here = match initializer {
            None => true,
            Some(initializer) => {
                let by_template = match template_initializer {
                    Some(test) => test(tree, initializer)?,
                    None => false,
                };
                by_template || {
                    let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
                    let mut established = |tree: &mut JsTree, node: NodeId| {
                        cache.with(|c| c.read_established(tree, node)).unwrap_or_else(|error| {
                            tree.fail_with(error);
                            false
                        })
                    };
                    effects.is_side_effect_free(tree, initializer, None, None, None, true, true, Some(&mut established), false)
                }
            }
        };
        if removable_here {
            removable.push(declarator);
        }
    }
    Some(removable)
}

/// `_is_object_create_null`.
fn is_object_create_null(tree: &JsTree, node: NodeId, effects: &EffectModel) -> bool {
    let Js::CallExpression { callee, arguments, .. } = tree.kind(node) else { return false };
    if arguments.len() != 1 || !matches!(tree.kind(arguments[0]), Js::NullLiteral {}) {
        return false;
    }
    let Some(callee) = *callee else { return false };
    let Js::MemberExpression { object, .. } = tree.kind(callee) else { return false };
    if object.and_then(|o| tree.kind(o).identifier_name().map(|n| n == "Object")) != Some(true)
        || !matches!(object.map(|o| tree.kind(o)), Some(Js::Identifier { .. }))
    {
        return false;
    }
    if access_key(tree, callee).as_deref() != Some("create") {
        return false;
    }
    !effects.global_key_written("Object", "create")
}

/// `_read_dispatch`: the dispatch `reference` is the callee of, or `None`.
fn read_dispatch(
    tree: &mut JsTree,
    reference: NodeId,
    dispatcher: &Dispatcher,
    entries: &IndexMap<String, Entry>,
    cache: &Shared<ModelCache>,
    shared: &SharedModel,
    lists: &mut ListIndex,
) -> Option<Dispatch> {
    let dispatch = tree.parent(reference)?;
    if !matches!(tree.kind(reference), Js::Identifier { .. }) {
        return None;
    }
    match tree.kind(dispatch) {
        Js::CallExpression { callee, optional, .. } => {
            if *callee != Some(reference) || *optional {
                return None;
            }
        }
        Js::NewExpression { callee, .. } => {
            if *callee != Some(reference) {
                return None;
            }
        }
        _ => return None,
    }
    let key = string_argument(tree, dispatch, 0);
    let flag = string_argument(tree, dispatch, 1);
    let kind = string_argument(tree, dispatch, 2);
    let Argument::Text(key) = key else { return None };
    if !entries.contains_key(&key) {
        return None;
    }
    if flag == Argument::Unreadable || kind == Argument::Unreadable {
        return None;
    }
    let wrapped = kind == Argument::Text(dispatcher.wrap_flag.clone());
    let mut expression = dispatch;
    if let Some(holder) = enclosing_member_access(tree, dispatch) {
        if matches!(tree.kind(holder), Js::MemberExpression { optional: false, .. })
            && access_key(tree, holder).as_deref() == Some(dispatcher.wrap_key.as_str())
        {
            expression = holder;
        }
    }
    let accessed = expression != dispatch;
    if wrapped != accessed || is_member_write_target(tree, expression) {
        return None;
    }
    if matches!(tree.kind(dispatch), Js::NewExpression { .. }) && !wrapped {
        return None;
    }
    let extra: Vec<NodeId> = call_arguments(tree, dispatch).iter().skip(3).copied().collect();
    if !extra.is_empty() {
        let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
        for argument in extra {
            let mut established = |tree: &mut JsTree, node: NodeId| {
                cache.with(|c| c.read_established(tree, node)).unwrap_or_else(|error| {
                    tree.fail_with(error);
                    false
                })
            };
            if !effects.is_side_effect_free(tree, argument, None, None, None, true, true, Some(&mut established), false) {
                return None;
            }
        }
        if tree.failed() {
            return None;
        }
    }
    let in_front = payload_in_front(tree, expression, dispatcher.payload, &shared.borrow(), lists);
    if flag == Argument::Text(dispatcher.create_flag.clone()) {
        if in_front.is_some() || call_arguments(tree, dispatch).len() > 3 {
            return None;
        }
        return Some(Dispatch::new(expression, reference, key, None));
    }
    let receiver = if wrapped && is_invocation_target(tree, expression) { Some(dispatcher.wrap_key.clone()) } else { None };
    if flag == Argument::Text(dispatcher.clear_flag.clone()) {
        if in_front.is_some() {
            return None;
        }
        let mut read = Dispatch::new(expression, reference, key, Some(Vec::new()));
        read.receiver = receiver;
        return Some(read);
    }
    let Some(in_front) = in_front else {
        if entries[&key].unpacking.is_some() {
            return None;
        }
        let mut read = Dispatch::new(expression, reference, key, Some(Vec::new()));
        read.receiver = receiver;
        return Some(read);
    };
    if in_front.elements.contains(&None) {
        // `_a_hole_reads_undefined`.
        let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
        if !effects.chain_roots_unwritten("list") {
            return None;
        }
    }
    let arguments: Vec<NodeId> = in_front
        .elements
        .iter()
        .map(|element| match element {
            None => make_undefined_expression(tree),
            Some(element) => *element,
        })
        .collect();
    let mut read = Dispatch::new(in_front.site, reference, key, Some(arguments));
    read.payload = Some(in_front.target);
    read.store = in_front.statement;
    Some(read)
}

/// `JsDispatcherUnwrapper`: unwrap every router that is the template.
#[derive(Default)]
pub struct JsDispatcherUnwrapper {
    state: TransformerState,
    units: UnitState<Js>,
    root: Option<NodeId>,
}

impl JsDispatcherUnwrapper {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_decide`.
    fn decide(&mut self, tree: &mut JsTree, function: NodeId, reader: &TemplateReader) {
        let Some(scope) = scope_holding(tree, function) else { return };
        if let Some(dispatcher) = self.read_template(tree, reader) {
            self.unwrap(tree, scope, &dispatcher);
        }
    }

    /// `_read_template`.
    fn read_template(&mut self, tree: &mut JsTree, reader: &TemplateReader) -> Option<Dispatcher> {
        let root = self.root?;
        let cache = model_cache(&mut self.state, tree, root);
        let shared = cached(tree, &cache, |c, tree| c.model(tree))?;
        let model = shared.borrow();
        reader.dispatcher(tree, &model).ok()
    }

    /// `_unwrap`: decide the whole unwrap on the tree as it stands, then make it in one go.
    fn unwrap(&mut self, tree: &mut JsTree, scope: NodeId, dispatcher: &Dispatcher) {
        let Some(root) = self.root else { return };
        let cache = model_cache(&mut self.state, tree, root);
        let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { return };
        let mut entries: IndexMap<String, Entry> = IndexMap::new();
        for (key, &function) in &dispatcher.entries {
            let entry = read_entry(tree, function, dispatcher, &shared.borrow());
            let Some(entry) = entry else { return };
            entries.insert(key.clone(), entry);
        }
        let mut dispatches: Vec<Dispatch> = Vec::new();
        let mut lists = ListIndex::new();
        let references = shared.borrow().references(tree, dispatcher.binding, None);
        for reference in references {
            let Some(dispatch) = read_dispatch(tree, reference, dispatcher, &entries, &cache, &shared, &mut lists) else { return };
            dispatches.push(dispatch);
        }
        let model = shared.borrow();
        let tree_ref: &JsTree = tree;
        let accounted: HashSet<NodeId> = dispatches.iter().map(|d| d.reference).collect();
        if !reached_only_through(tree_ref, &model, dispatcher.binding, &accounted) {
            return;
        }
        let mut payload_references = dispatcher.template_references.clone();
        for entry in entries.values() {
            if let Some(unpacking) = entry.unpacking {
                payload_references.insert(unpacking.source);
            }
        }
        for dispatch in &dispatches {
            if let Some(payload) = dispatch.payload {
                payload_references.insert(payload);
            }
        }
        for (binding, references) in [(dispatcher.payload, &payload_references), (dispatcher.cache, &dispatcher.template_references)] {
            if !reached_only_through(tree_ref, &model, binding, references) {
                return;
            }
        }
        let Some(body_scope) = model.scope_of(scope) else { return };
        if dispatches.iter().any(|d| model.direct_eval_declares_below(tree_ref, d.node, body_scope)) {
            return;
        }
        let handed_out: HashSet<&str> = dispatches.iter().filter(|d| d.arguments.is_none()).map(|d| d.key.as_str()).collect();
        let mut parameters: IndexMap<String, ParameterList> = IndexMap::new();
        for (key, entry) in &entries {
            let length = if handed_out.contains(key.as_str()) { Some(dispatcher.stand_in_length(key)) } else { None };
            let Some(decided) = entry.parameters(tree_ref, length) else { return };
            parameters.insert(key.clone(), decided);
        }
        let Some(names) = choose_names(tree_ref, &model, body_scope, dispatcher, &dispatches) else { return };
        drop(model);
        let Some(mut removals) = removable_declarators(tree, &cache, &shared, dispatcher.payload, None) else { return };
        let Some(effects) = cached(tree, &cache, |c, tree| c.effects(tree)) else { return };
        let create_null = |tree: &mut JsTree, node: NodeId| Some(is_object_create_null(tree, node, &effects));
        let Some(more) = removable_declarators(tree, &cache, &shared, dispatcher.cache, Some(&create_null)) else { return };
        removals.extend(more);
        let mut helpers: Vec<NodeId> = Vec::new();
        {
            let model = shared.borrow();
            let tree_ref: &JsTree = tree;
            if reached_only_through(tree_ref, &model, dispatcher.helper, &dispatcher.template_references) {
                for &declaration in &model.arena[dispatcher.helper].declarations {
                    let Some(parent) = tree_ref.parent(declaration) else { continue };
                    if let Js::FunctionDeclaration { id, .. } = tree_ref.kind(parent) {
                        if *id == Some(declaration) && model.binding_of(tree_ref, declaration) == Some(dispatcher.helper) {
                            helpers.push(parent);
                        }
                    }
                }
            }
        }
        if tree.failed() {
            return;
        }
        let mut by_node: IndexMap<NodeId, usize> = IndexMap::new();
        for (index, dispatch) in dispatches.iter().enumerate() {
            by_node.insert(dispatch.node, index);
        }
        let nodes: Vec<NodeId> = by_node.keys().copied().collect();
        for node in outermost_first(tree, nodes) {
            let dispatch = &dispatches[by_node[&node]];
            let replacement = dispatch.replacement(tree, &names[&dispatch.key]);
            tree.replace_in_parent(node, replacement);
        }
        let mut stores = ListRemoval::new();
        for dispatch in &dispatches {
            if let Some(store) = dispatch.store {
                if let Err(error) = stores.remove(tree, store) {
                    tree.fail_with(error);
                    return;
                }
            }
        }
        if let Err(error) = stores.apply(tree) {
            tree.fail_with(error);
            return;
        }
        let recovered: Vec<NodeId> =
            entries.iter().map(|(key, entry)| entry.recovered(tree, &names[key], &parameters[key])).collect();
        let mut edit = BodyEdit::new(scope, "body");
        edit.splice(dispatcher.declaration, recovered);
        edit.apply(tree);
        for declarator in removals {
            remove_declarator(tree, declarator);
        }
        for helper in helpers {
            tree.remove_from_parent(helper);
        }
        self.mark_changed(tree);
    }
}

impl Transformer<Js> for JsDispatcherUnwrapper {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsDispatcherUnwrapper {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn pass_name(&self) -> &'static str {
        "JsDispatcherUnwrapper"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        self.root = Some(program);
        if !tree.enter(1) {
            return;
        }
        self.sweep(tree, program);
        tree.leave(1);
    }

    fn look(&mut self, tree: &mut JsTree, _program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(unit), Js::FunctionDeclaration { .. }) {
            return;
        }
        let Some(root) = self.root else { return };
        if !tree.enter(1) {
            return;
        }
        let cache = model_cache(&mut self.state, tree, root);
        if let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) {
            let reader = {
                let model = shared.borrow();
                model.reading_the_code_below(tree, unit, || TemplateReader::shaped_like_it(tree, unit))
            };
            if let Some(reader) = reader {
                shared.borrow().noting_the_whole_program();
                self.decide(tree, unit, &reader);
            }
        }
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsDispatcherUnwrapper {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dispatcher_vectors() {
        crate::scripts::js::deobfuscation::objectfold::tests::replay_pass("JsDispatcherUnwrapper");
    }
}
