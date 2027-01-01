//! What a call answers where a measured fact covers it: a port of
//! `refinery.lib.scripts.ps1.analysis.calls`.
//!
//! [`CallReader`] holds its world weakly, as the reference does; the reader of a world is not
//! shared through a memo here ([`call_reader`] makes a fresh one), since it keeps nothing it
//! answered. It remembers the session of the script it last read, which the reference keeps in
//! `session_of`.

use std::cell::RefCell;
use std::rc::{Rc, Weak};
use std::sync::LazyLock;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data::{abbreviated_parameter, call_facts, named_type, resolve_type, CallArgument, CallFact, CallKind};
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree};

use super::session::{session_of, Session};
use super::values::{evaluate_with, throw_join, type_of, Calls, Fact, Outcome, Payload, Throws};
use super::worldflow::WorldReach;

static VOID: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Void"));

/// `_matching_fact`: the first of `facts` that covers `arguments`.
fn matching_fact<'a>(facts: &'a [CallFact], arguments: Option<&[Outcome]>) -> Option<&'a CallFact> {
    for fact in facts {
        let Some(covered) = &fact.arguments else {
            return Some(fact);
        };
        let Some(arguments) = arguments else {
            continue;
        };
        if arguments.len() != covered.len() {
            continue;
        }
        let all = arguments.iter().zip(covered.iter()).all(|(argument, types)| match types {
            CallArgument::Parameter(_) => false,
            CallArgument::Types(types) => type_of(&argument.value).is_some_and(|named| types.contains(&named.generic_definition())),
        });
        if all {
            return Some(fact);
        }
    }
    None
}

/// One token of a command's argument list: a parameter name, or what an argument evaluated to.
enum Token {
    Parameter(String),
    Value(Outcome),
}

/// `Ps1CallReader`: the calls the measured facts cover, for one script under one world.
pub struct CallReader {
    world: Weak<WorldReach>,
    session: RefCell<Option<(NodeId, u64, Session)>>,
}

impl CallReader {
    pub fn new(world: &Rc<WorldReach>) -> CallReader {
        CallReader { world: Rc::downgrade(world), session: RefCell::new(None) }
    }

    fn session(&self, tree: &Ps1Tree, node: NodeId) -> Session {
        let root = tree.tree_root(node);
        let version = tree.tree_version(root);
        if let Some((kept_root, kept_version, session)) = *self.session.borrow() {
            if kept_root == root && kept_version == version {
                return session;
            }
        }
        let session = session_of(tree, root);
        *self.session.borrow_mut() = Some((root, version, session));
        session
    }

    fn closed_at(&self, tree: &Ps1Tree, call: NodeId) -> bool {
        self.world.upgrade().is_some_and(|world| world.closed_at(tree, call))
    }

    fn may_trust_command_name_at(&self, tree: &Ps1Tree, name: &str, command: NodeId) -> bool {
        self.world.upgrade().is_some_and(|world| world.may_trust_command_name_at(tree, name, command))
    }

    fn evaluate(&self, tree: &Ps1Tree, node: Option<NodeId>) -> Outcome {
        evaluate_with(tree, node, None, Some(self))
    }

    /// `_may_trust_the_method`.
    fn may_trust_the_method(&self, tree: &Ps1Tree, call: NodeId) -> bool {
        matches!(tree.kind(call), Ps1::InvokeMember { member: None, .. }) && self.closed_at(tree, call)
    }

    /// `_arguments`.
    fn arguments(&self, tree: &Ps1Tree, call: NodeId) -> Vec<Outcome> {
        let Ps1::InvokeMember { arguments, .. } = tree.kind(call) else {
            return Vec::new();
        };
        arguments.iter().map(|&argument| self.evaluate(tree, Some(argument))).collect()
    }

    /// `_method`.
    fn method(&self, tree: &Ps1Tree, call: NodeId) -> Option<Outcome> {
        if !self.may_trust_the_method(tree, call) {
            return None;
        }
        let Ps1::InvokeMember { object, member_name, access, .. } = tree.kind(call) else {
            return None;
        };
        let (owner, receiver, kind) = if *access == AccessKind::Static {
            let Some(Ps1::TypeExpression { name }) = object.map(|o| tree.kind(o)) else {
                return None;
            };
            (resolve_type(name.as_str()), Outcome::new(Throws::Never, Fact::Unknown), CallKind::Static)
        } else {
            let receiver = self.evaluate(tree, *object);
            (type_of(&receiver.value), receiver, CallKind::Instance)
        };
        let Some(owner) = owner else {
            return None;
        };
        let arguments = self.arguments(tree, call);
        match matching_fact(call_facts(kind, Some(&owner.generic_definition()), member_name), Some(&arguments)) {
            None => None,
            Some(fact) => Some(CallReader::recorded(fact, &receiver, &arguments)),
        }
    }

    /// `_command`.
    fn command(&self, tree: &Ps1Tree, command: NodeId) -> Option<Outcome> {
        let Ps1::CommandInvocation { arguments, invocation_operator, redirections, .. } = tree.kind(command) else {
            return None;
        };
        if !redirections.is_empty() || !invocation_operator.is_empty() {
            return None;
        }
        let Some(name) = ast::get_command_name(tree, command) else {
            return None;
        };
        if !self.may_trust_command_name_at(tree, &pystr::lower(&name), command) {
            return None;
        }
        let mut piped = false;
        if let Some(element) = tree.parent(command) {
            if let Ps1::PipelineElement { redirections, .. } = tree.kind(element) {
                let pipeline = tree.parent(element);
                let elements = match pipeline.map(|p| tree.kind(p)) {
                    Some(Ps1::Pipeline { elements }) => elements,
                    _ => return None,
                };
                if !redirections.is_empty() {
                    return None;
                }
                piped = elements.first() != Some(&element);
            }
        }
        if self.session(tree, command).defaults {
            return None;
        }
        let Some(tokens) = self.tokens(tree, arguments, &name) else {
            return None;
        };
        let informs = self.session(tree, command).informs;
        for fact in call_facts(CallKind::Command, None, &name) {
            if piped && !fact.input {
                continue;
            }
            if informs && fact.name == "write-host" {
                continue;
            }
            if let Some(values) = matching_tokens(fact, &tokens) {
                return Some(CallReader::recorded(fact, &Outcome::new(Throws::Never, Fact::Unknown), &values));
            }
        }
        None
    }

    /// `_tokens`.
    fn tokens(&self, tree: &Ps1Tree, arguments: &[NodeId], name: &str) -> Option<Vec<Token>> {
        let mut tokens = Vec::new();
        for &argument in arguments {
            let Ps1::CommandArgument { kind, name: written, value } = tree.kind(argument) else {
                tokens.push(Token::Value(self.evaluate(tree, Some(argument))));
                continue;
            };
            if *kind == ArgumentKind::Positional {
                tokens.push(Token::Value(self.evaluate(tree, *value)));
                continue;
            }
            let parameter = abbreviated_parameter(name, written.trim_end_matches(':'))?;
            tokens.push(Token::Parameter(pystr::lower(&parameter)));
            if *kind == ArgumentKind::Named {
                (*value)?;
                tokens.push(Token::Value(self.evaluate(tree, *value)));
            }
        }
        Some(tokens)
    }

    /// `recorded`: the outcome `fact` records for a call whose receiver and arguments evaluated to
    /// these.
    pub fn recorded(fact: &CallFact, receiver: &Outcome, arguments: &[Outcome]) -> Outcome {
        let mut axes = vec![receiver.throws];
        axes.extend(arguments.iter().map(|argument| argument.throws));
        axes.push(if fact.fails { Throws::Maybe } else { Throws::Never });
        let throws = throw_join(&axes);
        match &fact.returns {
            None => Outcome::new(throws, Fact::Unknown),
            Some(returns) if *returns == *VOID => Outcome::new(throws, Fact::Null),
            Some(returns) => Outcome::new(throws, Fact::Typed(returns.clone())),
        }
    }
}

impl Calls for CallReader {
    /// `outcome(call)`.
    fn outcome(&self, tree: &Ps1Tree, call: NodeId) -> Option<Outcome> {
        match tree.kind(call) {
            Ps1::InvokeMember { .. } => self.method(tree, call),
            _ => self.command(tree, call),
        }
    }

    /// `vouch(call, receiver)`.
    fn vouch(&self, tree: &Ps1Tree, call: NodeId, receiver: &TypeName) -> Option<TypeName> {
        if !self.may_trust_the_method(tree, call) {
            return None;
        }
        let Ps1::InvokeMember { member_name, access, .. } = tree.kind(call) else {
            return None;
        };
        if *access != AccessKind::Instance {
            return None;
        }
        let arguments = self.arguments(tree, call);
        let fact = matching_fact(call_facts(CallKind::Instance, Some(&receiver.generic_definition()), member_name), Some(&arguments))?;
        match &fact.returns {
            Some(returns) if *returns == *VOID => None,
            returns => returns.clone(),
        }
    }
}

/// `_matching_tokens`.
fn matching_tokens(fact: &CallFact, tokens: &[Token]) -> Option<Vec<Outcome>> {
    let covered = fact.arguments.as_ref()?;
    if covered.len() != tokens.len() {
        return None;
    }
    let mut values = Vec::new();
    let mut bounded = false;
    for (item, token) in covered.iter().zip(tokens.iter()) {
        let types = match item {
            CallArgument::Parameter(parameter) => {
                match token {
                    Token::Parameter(written) if written == parameter => {}
                    _ => return None,
                }
                bounded = parameter == "first";
                continue;
            }
            CallArgument::Types(types) => types,
        };
        let Token::Value(token) = token else {
            return None;
        };
        let named = type_of(&token.value)?;
        if !types.contains(&named.generic_definition()) {
            return None;
        }
        if bounded {
            let Some(constant) = token.value.as_constant() else {
                return None;
            };
            let accepted = match &constant.payload {
                Payload::Int(value) => value.sign() != num_bigint::Sign::Minus,
                Payload::Bool(_) => true,
                _ => false,
            };
            if !accepted {
                return None;
            }
        }
        values.push(token.clone());
    }
    Some(values)
}

/// `call_reader`: the reader of `world`.
pub fn call_reader(world: &Rc<WorldReach>) -> Rc<CallReader> {
    Rc::new(CallReader::new(world))
}
