//! The reading of one `Set-Alias`/`New-Alias` invocation as the binding it spells: a port of
//! `refinery.lib.scripts.ps1.analysis.aliasdef`.

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::model::*;
use crate::scripts::ps1::token;

/// `ALIAS_DEFINING_COMMANDS`.
pub const ALIAS_DEFINING_COMMANDS: [&str; 4] = ["set-alias", "sal", "new-alias", "nal"];

/// `_BINDS_ONLY_WHEN_UNBOUND`.
const BINDS_ONLY_WHEN_UNBOUND: [&str; 1] = ["new-alias"];

/// `_NAME_PARAMS`.
const NAME_PARAMS: [&str; 4] = ["n", "na", "nam", "name"];

/// `_VALUE_PARAMS`.
const VALUE_PARAMS: [&str; 5] = ["v", "va", "val", "valu", "value"];

/// `AliasDefinition`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasDefinition {
    pub name: String,
    pub target: Option<String>,
    pub node: NodeId,
    pub refuse: bool,
    pub wildcard: bool,
    pub throws_if_bound: bool,
}

/// What the argument loop of `extract_alias_definition` waits for (`awaiting`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    Name,
    Value,
    Other,
}

/// `names_the_scope_it_binds_in`.
pub fn names_the_scope_it_binds_in(tree: &Ps1Tree, definition: &AliasDefinition) -> bool {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(definition.node) else { return false };
    arguments.iter().any(|&argument| match tree.kind(argument) {
        Ps1::CommandArgument { kind, name, .. } => *kind != ArgumentKind::Positional && ast::binds_parameter(name, "scope"),
        _ => false,
    })
}

/// `extract_alias_definition`.
pub fn extract_alias_definition(tree: &Ps1Tree, cmd: NodeId) -> Option<AliasDefinition> {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(cmd) else { return None };
    let name = ast::get_command_name(tree, cmd)?;
    let name = data::module_qualified_command(&name).unwrap_or(name);
    if !ALIAS_DEFINING_COMMANDS.contains(&pystr::lower(&name).as_str()) {
        return None;
    }
    let command = ast::resolve_command_spelling(&name);
    let mut alias_name: Option<String> = None;
    let mut target: Option<String> = None;
    let mut target_seen = false;
    let mut refuse = false;
    let mut awaiting: Option<Awaiting> = None;
    let mut positional: Vec<Option<String>> = Vec::new();
    for &arg in arguments {
        if let Ps1::CommandArgument { kind, name: written, value } = tree.kind(arg) {
            if *kind != ArgumentKind::Positional {
                if awaiting.is_some() {
                    refuse = true;
                    awaiting = None;
                }
                let parameter = token::parameter_name(written);
                let wanted = if NAME_PARAMS.contains(&parameter.as_str()) {
                    Some(Awaiting::Name)
                } else if VALUE_PARAMS.contains(&parameter.as_str()) {
                    Some(Awaiting::Value)
                } else {
                    None
                };
                match wanted {
                    None => {
                        refuse = true;
                        if *kind == ArgumentKind::Switch && ast::consumes_a_value(&command, written) {
                            awaiting = Some(Awaiting::Other);
                        }
                    }
                    Some(wanted) if *kind == ArgumentKind::Switch => awaiting = Some(wanted),
                    Some(Awaiting::Name) => {
                        alias_name = value.and_then(|v| ast::string_value_ref(tree, Some(v)));
                    }
                    Some(_) => {
                        target = value.and_then(|v| ast::string_value_ref(tree, Some(v)));
                        target_seen = true;
                    }
                }
                continue;
            }
        }
        let value = match tree.kind(arg) {
            Ps1::CommandArgument { value, .. } => *value,
            _ => Some(arg),
        };
        let written = value.and_then(|v| ast::string_value_ref(tree, Some(v)));
        match awaiting {
            Some(Awaiting::Name) => {
                alias_name = written;
                awaiting = None;
            }
            Some(Awaiting::Value) => {
                target = written;
                target_seen = true;
                awaiting = None;
            }
            Some(Awaiting::Other) => awaiting = None,
            None => positional.push(written),
        }
    }
    if alias_name.is_none() && !positional.is_empty() {
        alias_name = positional.remove(0);
    }
    if !target_seen && !positional.is_empty() {
        target = positional.remove(0);
        target_seen = true;
    }
    if !positional.is_empty() {
        refuse = true;
    }
    let alias_name = alias_name?;
    let throws_if_bound = BINDS_ONLY_WHEN_UNBOUND.contains(&command.as_str());
    let name = pystr::lower(&alias_name);
    match target {
        Some(target) if target_seen => {
            let wildcard = ast::has_wildcard(&target);
            Some(AliasDefinition { name, target: Some(target), node: cmd, refuse, wildcard, throws_if_bound })
        }
        _ => Some(AliasDefinition { name, target: None, node: cmd, refuse: true, wildcard: false, throws_if_bound }),
    }
}
