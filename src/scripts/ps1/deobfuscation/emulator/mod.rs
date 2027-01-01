//! Evaluate user-defined PowerShell functions called with constant arguments: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.emulator`.
//!
//! The interpreter (`_Ps1Interpreter`, [`interpreter::Interpreter`]) runs a script block over the
//! values of `analysis::values`, with every string and library operation computed in this process
//! by `analysis::textops`; nothing outside the tree is read or written. The passes:
//!
//! - [`ForEachPipeline`] (`Ps1ForEachPipeline`), [`FunctionEvaluator`] (`Ps1FunctionEvaluator`),
//!   [`SubExpressionEvaluator`] (`Ps1SubExpressionEvaluator`), [`PrefixEvaluator`]
//!   (`Ps1PrefixEvaluator`), each with a `spec_*` function returning its `TransformerSpec`;
//! - [`evaluate_truthy`]`(tree, condition, bindings)`, which `unflatten` imports.
//!
//! The budgets of the reference are kept: [`MAX_INTERPRETER_ITERATIONS`],
//! [`MAX_INTERPRETER_STRING_LEN`], [`MAX_INTERPRETER_DEPTH`], [`MAX_INTERPRETER_NESTING`], one step
//! per [`interpreter::ELEMENTS_PER_STEP`] elements and [`interpreter::CHARACTERS_PER_STEP`]
//! characters built.
//!
//! # Frames
//!
//! Every function of the reference on a recursion path counts its frames on the tree
//! (`_eval` and the evaluator are two, `_value`, `_operand`, `_emit_stmt`, `_write`, ... one), and
//! the variable read counts the nested `ChainMap`s of the caller scopes the reference searches.
//! The value module and `textops` count none of their own frames; their leaf depths are modelled
//! by the depths measured on the reference with its caches warm (`apply_depth`, `convert_depth`
//! and constants per call site in `interpreter.rs`), which is exact for the common operands and
//! within a few frames otherwise. `Ps1FunctionEvaluator._answers` runs `canonical` with two units
//! of CPython's C recursion budget taken (its two `tuple(<genexpr>)`), which makes the edge of a
//! long definition agree with the reference.
//!
//! # Deviations
//!
//! - `_NOTHING` and `_MatchTable` are variants of [`Val`] rather than facts; handed to the value
//!   module they are `UNKNOWN`, and an array cell holds a table as a `Ps1Typed` of a name no
//!   spelling produces (see [`interpreter::cell`]).
//! - [`evaluate_truthy`] takes the tree and leaves a `RecursionError` noted on it (answering
//!   `None`), where the reference raises.

pub mod interpreter;
mod passes;

pub use interpreter::{Interpreter, InvokeExpression, Sig, Val};
pub use passes::*;

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::scripts::base::NodeId;
pub use crate::scripts::ps1::analysis::cache::Commands;
use crate::scripts::ps1::analysis::values::{
    elements_of, frozen, read, render, survives_being_written, ArrayRef, Fact, Payload,
};
use crate::scripts::ps1::data::PS1_KNOWN_VARIABLES;
use crate::scripts::ps1::deobfuscation::constants::PS1_ENGINE_VARIABLES;
use crate::scripts::ps1::deobfuscation::helpers::too_large_to_write;
use crate::scripts::ps1::model::Ps1Tree;

use interpreter::{cell, FunctionTable, R};

/// `_MAX_INTERPRETER_ITERATIONS`.
pub const MAX_INTERPRETER_ITERATIONS: usize = 100_000;
/// `_MAX_INTERPRETER_STRING_LEN`.
pub const MAX_INTERPRETER_STRING_LEN: usize = 1_000_000;
/// `_MAX_INTERPRETER_DEPTH`.
pub const MAX_INTERPRETER_DEPTH: usize = 64;
/// `_MAX_INTERPRETER_NESTING`.
pub const MAX_INTERPRETER_NESTING: usize = 100;

/// The types the module names.
pub mod types {
    use std::sync::LazyLock;

    use crate::scripts::ps1::analysis::values::{Fact, Payload};
    use crate::scripts::ps1::data::named_type;
    use crate::scripts::ps1::dotnet::TypeName;

    macro_rules! named {
        ($($id:ident = $name:expr;)*) => {
            $(pub static $id: LazyLock<TypeName> = LazyLock::new(|| named_type($name));)*
        };
    }

    named! {
        OBJECT = "System.Object";
        OBJECT_ARRAY = "System.Object[]";
        STRING = "System.String";
        CHAR = "System.Char";
        BOOLEAN = "System.Boolean";
        INT32 = "System.Int32";
        DOUBLE = "System.Double";
        DECIMAL = "System.Decimal";
    }

    /// `_ZEROED_ELEMENTS`.
    pub static ZEROED_ELEMENTS: LazyLock<Vec<TypeName>> = LazyLock::new(|| {
        [
            "System.Boolean",
            "System.Byte",
            "System.Char",
            "System.Double",
            "System.Int16",
            "System.Int32",
            "System.Int64",
            "System.SByte",
            "System.UInt16",
            "System.UInt32",
            "System.UInt64",
        ]
        .iter()
        .map(|name| named_type(name))
        .collect()
    });

    /// `_NULLED_ELEMENTS`.
    pub static NULLED_ELEMENTS: LazyLock<Vec<TypeName>> = LazyLock::new(|| vec![OBJECT.clone(), STRING.clone()]);

    /// `Ps1Constant(_BOOLEAN, value)`.
    pub fn boolean(value: bool) -> Fact {
        Fact::constant(BOOLEAN.clone(), Payload::Bool(value))
    }

    /// `_TRUE`.
    pub fn true_() -> Fact {
        boolean(true)
    }

    /// `_FALSE`.
    pub fn false_() -> Fact {
        boolean(false)
    }

    /// `_EMPTY`.
    pub fn empty() -> Fact {
        Fact::constant(STRING.clone(), Payload::Str(String::new()))
    }
}

/// `name in PS1_ENGINE_VARIABLES`.
pub fn engine_variable(name: &str) -> bool {
    PS1_ENGINE_VARIABLES.contains(name)
}

/// `_ENGINE_SUPPLIED_VARIABLES` (also `_READ_BY_THE_ENGINE`, the same set).
pub fn engine_supplied_variable(name: &str) -> bool {
    engine_variable(name) || PS1_KNOWN_VARIABLES.contains_key(name)
}

/// `_READ_BY_THE_ENGINE`.
pub fn read_by_the_engine(name: &str) -> bool {
    engine_supplied_variable(name)
}

/// `_thawed`: an array value read off the source or built by an operation becomes an array with
/// identity.
pub fn thawed(fact: &Fact) -> Fact {
    let Fact::Constant(constant) = fact else {
        return fact.clone();
    };
    let Payload::Tuple(items) = &constant.payload else {
        return fact.clone();
    };
    Fact::Array(ArrayRef::new(constant.ty.clone(), items.iter().map(thawed).collect()))
}

/// `_collapse`.
pub fn collapse(stream: Vec<Val>) -> Val {
    match stream.len() {
        0 => Val::Nothing,
        1 => stream.into_iter().next().unwrap(),
        _ => Val::F(Fact::Array(ArrayRef::new(types::OBJECT_ARRAY.clone(), stream.iter().map(cell).collect()))),
    }
}

/// `_written_in_place_of`.
pub fn written_in_place_of(tree: &Ps1Tree, call: NodeId, stream: Vec<Val>) -> Val {
    if stream.len() == 1
        && elements_of(&stream[0].fact()).is_some()
        && crate::scripts::ps1::ast::stands_in_a_stream(tree, call)
    {
        return Val::F(Fact::Array(ArrayRef::new(types::OBJECT_ARRAY.clone(), vec![cell(&stream[0])])));
    }
    collapse(stream)
}

/// The identity of a collection fact (`id(value)`).
fn identity(fact: &Fact) -> usize {
    match fact {
        Fact::Array(a) => a.id(),
        Fact::Constant(c) => std::rc::Rc::as_ptr(c) as *const () as usize,
        _ => 0,
    }
}

/// `_deeper_than_the_nesting_bound`.
pub fn deeper_than_the_nesting_bound(tree: &mut Ps1Tree, value: &Fact) -> R<bool> {
    if !tree.enter(1) {
        return Err(Sig::Recursion);
    }
    let mut memo = std::collections::HashMap::new();
    let mut measuring = HashSet::new();
    let deepest = deepest_nesting(tree, value, &mut memo, &mut measuring);
    tree.leave(1);
    Ok(deepest? > MAX_INTERPRETER_NESTING)
}

/// `_deepest_nesting` (and the generator expression it maximises over: two frames a level).
fn deepest_nesting(
    tree: &mut Ps1Tree,
    value: &Fact,
    memo: &mut std::collections::HashMap<usize, usize>,
    measuring: &mut HashSet<usize>,
) -> R<usize> {
    let Some(elements) = elements_of(value) else {
        return Ok(0);
    };
    if !tree.enter(1) {
        return Err(Sig::Recursion);
    }
    let key = identity(value);
    let result = (|| {
        if !memo.contains_key(&key) {
            if measuring.contains(&key) {
                memo.insert(key, MAX_INTERPRETER_NESTING + 1);
            } else {
                measuring.insert(key);
                let mut deepest = 0;
                if !elements.is_empty() {
                    if !tree.enter(1) {
                        return Err(Sig::Recursion);
                    }
                    for one in &elements {
                        match deepest_nesting(tree, one, memo, measuring) {
                            Ok(depth) => deepest = deepest.max(depth),
                            Err(e) => {
                                tree.leave(1);
                                return Err(e);
                            }
                        }
                    }
                    tree.leave(1);
                }
                measuring.remove(&key);
                memo.insert(key, 1 + deepest);
            }
        }
        Ok(memo[&key])
    })();
    tree.leave(1);
    result
}

/// `_spells_a_shared_container`.
pub fn spells_a_shared_container(tree: &mut Ps1Tree, spelled: &[Val]) -> R<bool> {
    if !tree.enter(2) {
        return Err(Sig::Recursion);
    }
    let mut seen = HashSet::new();
    let mut result = Ok(false);
    for one in spelled {
        match revisits_a_container(tree, &cell(one), &mut seen) {
            Ok(false) => continue,
            other => {
                result = other;
                break;
            }
        }
    }
    tree.leave(2);
    result
}

/// `_revisits_a_container` (and the generator expression of its `any`: two frames a level).
fn revisits_a_container(tree: &mut Ps1Tree, value: &Fact, seen: &mut HashSet<usize>) -> R<bool> {
    let Fact::Array(array) = value else {
        return Ok(false);
    };
    if !seen.insert(array.id()) {
        return Ok(true);
    }
    let elements = array.elements();
    if elements.is_empty() {
        return Ok(false);
    }
    if !tree.enter(2) {
        return Err(Sig::Recursion);
    }
    let mut result = Ok(false);
    for one in &elements {
        match revisits_a_container(tree, one, seen) {
            Ok(false) => continue,
            other => {
                result = other;
                break;
            }
        }
    }
    tree.leave(2);
    result
}

/// `_spelled`: the expression that spells a computed value, or `None`.
pub fn spelled(tree: &mut Ps1Tree, value: &Val) -> R<Option<NodeId>> {
    if !tree.enter(1) {
        return Err(Sig::Recursion);
    }
    let result = (|| {
        if value.is_nothing() {
            return Ok(None);
        }
        let fact = cell(value);
        if matches!(value, Val::Matches(_)) {
            // A fact the value module names nothing for: `render` spells none.
            return Ok(None);
        }
        if deeper_than_the_nesting_bound(tree, &fact)? || too_large_to_write(&fact) {
            return Ok(None);
        }
        if spells_a_shared_container(tree, std::slice::from_ref(value))? {
            return Ok(None);
        }
        let fact = frozen(&fact);
        if !survives_being_written(&fact) {
            return Ok(None);
        }
        let Some(expression) = render(tree, &fact) else {
            return Ok(None);
        };
        Ok(if read(tree, Some(expression)) == fact { Some(expression) } else { None })
    })();
    tree.leave(1);
    result
}

/// `Ps1FunctionEvaluator`'s view of the functions a run may call, `_no_functions`.
pub fn no_functions(commands: std::rc::Rc<Commands>, script: NodeId) -> FunctionTable {
    let aliases = commands.alias_targets();
    FunctionTable { live: IndexMap::new(), defined: HashSet::new(), commands: Some((commands, script)), aliases }
}
