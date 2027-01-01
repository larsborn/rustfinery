//! How a call binds the arguments written in it to the parameters of the script function it
//! calls: a port of `refinery.lib.scripts.ps1.analysis.binding`.

use std::sync::LazyLock;

use indexmap::IndexMap;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::{named_type, resolve_type};
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{ArgumentKind, Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::token::parameter_name;

use super::values::{convert, is_value, read, type_of, Fact, Payload};

static OBJECT: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Object"));
static STRING: LazyLock<TypeName> = LazyLock::new(|| named_type("System.String"));
static SWITCH: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Management.Automation.SwitchParameter"));

/// `_CONVERTED_FROM_THE_NUMBER`.
static CONVERTED_FROM_THE_NUMBER: LazyLock<Vec<TypeName>> = LazyLock::new(|| {
    ["System.Byte", "System.Char", "System.Decimal", "System.Double", "System.Int32", "System.Int64"].iter().map(|name| named_type(name)).collect()
});

/// `_BOUND_AS_THEY_ARE`.
static BOUND_AS_THEY_ARE: LazyLock<Vec<TypeName>> = LazyLock::new(|| vec![named_type("System.Boolean"), SWITCH.clone()]);

/// `_PARAMETER_FLAGS`.
const PARAMETER_FLAGS: [&str; 4] = ["mandatory", "valuefrompipeline", "valuefrompipelinebypropertyname", "helpmessage"];

/// `Ps1Binding`: the value each declared parameter holds, keyed by its lowercased name in the order
/// declared, and the arguments no parameter takes.
#[derive(Clone, Debug)]
pub struct Binding {
    pub parameters: IndexMap<String, Fact>,
    pub remaining: Vec<Fact>,
}

/// `_Parameter`.
struct Parameter {
    key: String,
    declaration: NodeId,
    mandatory: bool,
}

/// `_Handed`.
#[derive(Clone)]
struct Handed {
    fact: Fact,
    spelled: Option<NodeId>,
}

fn attribute_parts(tree: &Ps1Tree, attribute: NodeId) -> (&str, bool, &[crate::scripts::ps1::model::NamedArg]) {
    match tree.kind(attribute) {
        Ps1::Attribute { name, positional_args, named_args } => (name.as_str(), !positional_args.is_empty(), named_args.as_slice()),
        Ps1::TypeExpression { name } => (name.as_str(), false, &[]),
        _ => ("", false, &[]),
    }
}

/// `bind_arguments`: what a call handing `body` the `arguments` written in it binds, where the
/// argument at each index evaluated to the fact at that index of `values` (`None` for a parameter
/// name written without a value). `None` where the 5.1 binder rejects the call, or binds it in a
/// way this does not read.
pub fn bind_arguments(tree: &Ps1Tree, body: NodeId, arguments: &[NodeId], values: &[Option<Fact>]) -> Option<Binding> {
    let code = tree.kind(body).code()?;
    if code.dynamicparam_block.is_some() {
        return None;
    }
    let (declared, advanced) = match code.param_block {
        None => (Vec::new(), false),
        Some(block) => {
            let Ps1::ParamBlock { attributes, parameters } = tree.kind(block) else {
                return None;
            };
            for &attribute in attributes {
                let (name, positional, named) = attribute_parts(tree, attribute);
                if pystr::lower(name) != "cmdletbinding" || positional || !named.is_empty() {
                    return None;
                }
            }
            let mut declared = Vec::new();
            for &declaration in parameters {
                declared.push(declared_parameter(tree, declaration)?);
            }
            let advanced = !attributes.is_empty()
                || parameters.iter().any(|&parameter| match tree.kind(parameter) {
                    Ps1::ParameterDeclaration { attributes, .. } => {
                        attributes.iter().any(|&attribute| matches!(tree.kind(attribute), Ps1::Attribute { .. }))
                    }
                    _ => false,
                });
            (declared, advanced)
        }
    };
    let mut keys: Vec<&str> = declared.iter().map(|parameter| parameter.key.as_str()).collect();
    keys.sort();
    keys.dedup();
    if keys.len() != declared.len() {
        return None;
    }
    let mut named: IndexMap<String, Handed> = IndexMap::new();
    let mut positional: Vec<Handed> = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = arguments[index];
        let mut value = values.get(index).cloned().flatten();
        index += 1;
        let (kind, name, argument_value) = match tree.kind(argument) {
            Ps1::CommandArgument { kind, name, value } => (Some(*kind), name.clone(), *value),
            _ => (None, String::new(), None),
        };
        if kind.is_none() || kind == Some(ArgumentKind::Positional) {
            let spelled = if kind.is_some() { argument_value } else { Some(argument) };
            let splatted = matches!(spelled.map(|s| tree.kind(s)), Some(Ps1::Variable { splatted: true, .. }));
            let Some(fact) = value else {
                return None;
            };
            if splatted {
                return None;
            }
            positional.push(Handed { fact, spelled });
            continue;
        }
        let parameter = named_by(&name, &declared)?;
        if named.contains_key(&parameter.key) {
            return None;
        }
        let mut spelled = argument_value;
        if kind == Some(ArgumentKind::Switch) {
            if index >= arguments.len() {
                return None;
            }
            let following = arguments[index];
            match tree.kind(following) {
                Ps1::CommandArgument { kind, value, .. } => {
                    if *kind != ArgumentKind::Positional {
                        return None;
                    }
                    spelled = *value;
                }
                _ => spelled = Some(following),
            }
            value = values.get(index).cloned().flatten();
            index += 1;
        }
        let fact = value?;
        named.insert(parameter.key.clone(), Handed { fact, spelled });
    }
    let mut bound: IndexMap<String, Fact> = IndexMap::new();
    let mut unbound = positional.into_iter();
    for parameter in &declared {
        let mut handed = named.get(&parameter.key).cloned();
        if handed.is_none() {
            handed = unbound.next();
        }
        let handed = match handed {
            Some(handed) => handed,
            None => {
                if parameter.mandatory {
                    return None;
                }
                Handed { fact: default_of(tree, parameter.declaration)?, spelled: None }
            }
        };
        let held = held(tree, parameter.declaration, &handed)?;
        bound.insert(parameter.key.clone(), held);
    }
    let remaining: Vec<Fact> = unbound.map(|handed| handed.fact).collect();
    if advanced && !remaining.is_empty() {
        return None;
    }
    Some(Binding { parameters: bound, remaining })
}

/// `_declared`: the parameter `declaration` declares, or `None` where it is one this does not bind.
fn declared_parameter(tree: &Ps1Tree, declaration: NodeId) -> Option<Parameter> {
    let Ps1::ParameterDeclaration { attributes, variable, .. } = tree.kind(declaration) else {
        return None;
    };
    let Some(Ps1::Variable { name, scope: ScopeModifier::None, .. }) = variable.map(|v| tree.kind(v)) else {
        return None;
    };
    let key = pystr::lower(name);
    if key == "args" {
        return None;
    }
    let mut mandatory = false;
    for &attribute in attributes {
        if let Ps1::TypeExpression { name } = tree.kind(attribute) {
            if resolve_type(name.as_str()).as_ref() == Some(&*SWITCH) {
                return None;
            }
            continue;
        }
        let (name, positional, named_args) = attribute_parts(tree, attribute);
        if pystr::lower(name) != "parameter" || positional {
            return None;
        }
        for argument in named_args {
            let flag = pystr::lower(&argument.name);
            if !PARAMETER_FLAGS.contains(&flag.as_str()) {
                return None;
            }
            if flag != "mandatory" {
                continue;
            }
            if argument.value.is_none() || ast::is_builtin_variable_in(tree, argument.value, &["true"]) {
                mandatory = true;
            } else if !ast::is_builtin_variable_in(tree, argument.value, &["false"]) {
                return None;
            }
        }
    }
    Some(Parameter { key, declaration, mandatory })
}

/// `_named_by`: the declared parameter the name `written` binds.
fn named_by<'a>(written: &str, declared: &'a [Parameter]) -> Option<&'a Parameter> {
    let name = parameter_name(written);
    if name.is_empty() {
        return None;
    }
    if let Some(parameter) = declared.iter().find(|parameter| parameter.key == name) {
        return Some(parameter);
    }
    let prefixed: Vec<&Parameter> = declared.iter().filter(|parameter| parameter.key.starts_with(name.as_str())).collect();
    if prefixed.len() != 1 {
        return None;
    }
    Some(prefixed[0])
}

/// `_default_of`: what an unbound parameter holds.
fn default_of(tree: &Ps1Tree, declaration: NodeId) -> Option<Fact> {
    let Ps1::ParameterDeclaration { default_value, .. } = tree.kind(declaration) else {
        return None;
    };
    let Some(default) = default_value else {
        return Some(Fact::Null);
    };
    let fact = read(tree, Some(*default));
    if is_value(&fact) {
        Some(fact)
    } else {
        None
    }
}

/// `_held`: what the parameter `declaration` declares holds when it is bound to what was handed.
fn held(tree: &Ps1Tree, declaration: NodeId, handed: &Handed) -> Option<Fact> {
    let value = handed.fact.clone();
    let numeral = handed.spelled.and_then(|spelled| match tree.kind(spelled) {
        Ps1::IntegerLiteral { raw, as_argument: true } | Ps1::RealLiteral { raw, as_argument: true } => Some(raw.clone()),
        _ => None,
    });
    let Ps1::ParameterDeclaration { attributes, .. } = tree.kind(declaration) else {
        return None;
    };
    let declared: Vec<Option<TypeName>> = attributes
        .iter()
        .filter_map(|&constraint| match tree.kind(constraint) {
            Ps1::TypeExpression { name } => Some(resolve_type(name.as_str())),
            _ => None,
        })
        .collect();
    if declared.is_empty() {
        return Some(value);
    }
    if declared.len() > 1 {
        return None;
    }
    let target = declared.into_iter().next().flatten()?;
    if let Some(raw) = numeral {
        if target != *OBJECT && !CONVERTED_FROM_THE_NUMBER.contains(&target) {
            return if target == *STRING { Some(Fact::constant(STRING.clone(), Payload::Str(raw))) } else { None };
        }
    }
    if BOUND_AS_THEY_ARE.contains(&target) {
        return if type_of(&value).as_ref() == Some(&target) { Some(value) } else { None };
    }
    if target == *OBJECT {
        return Some(value);
    }
    let outcome = convert(&value, &target);
    if outcome.may_throw() || !is_value(&outcome.value) {
        return None;
    }
    Some(outcome.value)
}
