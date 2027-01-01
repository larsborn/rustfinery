//! Hand-written ports of the lexers and callbacks whose behaviour is Python code that the data
//! dump cannot capture.

pub mod json;
mod ports;
mod robot;
mod tnt;

/// Clears the class attributes that some Pygments lexers mutate while they lex (see
/// `ports::ClassState`); called at the start of every top-level lexing run.
pub fn reset_class_state() {
    ports::reset_class_state();
}

use super::data::{JVal, Kind};
use super::engine::{not_ported, Ctx, Lexer, Tok, M};
use crate::error::Result;

/// The port of a lexer whose `get_tokens_unprocessed` is custom, if there is one. `None` means
/// that the dumped table describes the lexer.
pub fn custom(lexer: &Lexer, text: &[u32], stack: Option<&[String]>) -> Option<Result<Vec<Tok>>> {
    let class = lexer.class;
    for c in &class.mro {
        let method = format!("{}.get_tokens_unprocessed", c);
        if class.overrides.iter().any(|o| *o == method) {
            return Some(
                ports::get_tokens_unprocessed(c, lexer, text, stack)
                    .unwrap_or_else(|| Err(not_ported(&format!("lexer {} (method {})", class.key, method)))),
            );
        }
    }
    let methods_overridden = class.overrides.iter().any(|o| !o.ends_with(".__init__"));
    if !class.pure
        && !methods_overridden
        && matches!(class.kind, Kind::Regex | Kind::Extended)
        && class.custom_callbacks.iter().all(|c| ports::has_callback(c))
    {
        return Some(lexer.run_table(text, stack));
    }
    None
}

/// The port of a Python callback in a token table, if there is one.
pub fn callback(
    lexer: &Lexer,
    name: &str,
    closure: &JVal,
    m: M,
    ctx: Option<&mut Ctx>,
    out: &mut Vec<Tok>,
) -> Option<Result<()>> {
    ports::callback(lexer, name, closure, m, ctx, out)
}
