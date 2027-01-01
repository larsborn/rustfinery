//! A port of `refinery.lib.scripts.guess`: reading a script of unknown language with the parser
//! of each language and picking the one that left the fewest characters unread.
//!
//! The reference takes the parser and error node classes as values; here a backend is one of
//! the three languages and the tree it built is one of the three tree types ([`ScriptTree`]).

use crate::error::Result;
use crate::scripts::base::pystr::{self, Errors};
use crate::scripts::base::{NodeId, Tree};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::ps1::model::{Ps1, Ps1Tree};
use crate::scripts::vba::model::{Vba, VbaTree};

/// `ScriptBackend`: one parser to try on input whose language is unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScriptBackend {
    Ps1,
    Vba,
    Js,
}

impl ScriptBackend {
    /// The name of the language the backend reads.
    pub fn name(self) -> &'static str {
        match self {
            ScriptBackend::Ps1 => "ps1",
            ScriptBackend::Vba => "vba",
            ScriptBackend::Js => "js",
        }
    }
}

/// The backends of `guess_language` and of `defu`, in the order they are asked.
pub const BACKENDS: [ScriptBackend; 3] = [ScriptBackend::Ps1, ScriptBackend::Vba, ScriptBackend::Js];

/// The tree a backend built and its root.
pub enum ScriptTree {
    Ps1(Ps1Tree, NodeId),
    Vba(VbaTree, NodeId),
    Js(JsTree, NodeId),
}

/// `ScriptGuess`: the backend that read the input best, the tree it built, and the number of
/// characters its grammar could not read.
pub struct ScriptGuess {
    pub backend: ScriptBackend,
    pub tree: ScriptTree,
    pub errors: usize,
}

impl ScriptGuess {
    pub fn name(&self) -> &'static str {
        self.backend.name()
    }
}

/// The frames of the interpreter that bound a parser, as in `Tree::set_frame_limit`: `limit`
/// frames, of which `used` are taken when `select_backend` is called (not counting its own).
#[derive(Clone, Copy, Debug)]
pub struct FrameBudget {
    pub limit: usize,
    pub used: usize,
}

/// The unread characters of a tree: the length of every error node that does not reach the end
/// of the input.
fn unread<K: crate::scripts::base::Kind>(
    tree: &Tree<K>,
    root: NodeId,
    size: usize,
    text_of: impl Fn(&K) -> Option<&str>,
) -> usize {
    let mut errors = 0usize;
    for node in tree.walk(root) {
        if let Some(text) = text_of(tree.kind(node)) {
            let length = pystr::len(text);
            if tree.offset(node) + (length as i64) < size as i64 {
                errors += length;
            }
        }
    }
    errors
}

/// Parses `data` with one backend; `None` where the parser raised (any exception, including
/// `RecursionError`).
fn attempt(backend: ScriptBackend, data: &str, size: usize, budget: Option<FrameBudget>) -> Option<(ScriptTree, usize)> {
    // `select_backend` is one frame; the parser counts its own.
    fn set<K: crate::scripts::base::Kind>(tree: &mut Tree<K>, budget: Option<FrameBudget>) {
        if let Some(budget) = budget {
            tree.set_frame_limit(budget.limit, budget.used + 1);
        }
    }
    match backend {
        ScriptBackend::Ps1 => {
            let mut tree = Ps1Tree::new();
            set(&mut tree, budget);
            let script = crate::scripts::ps1::parser::Parser::new(data, &mut tree).parse();
            let script = match (script, tree.take_failure()) {
                (Some(script), None) => script,
                _ => return None,
            };
            let errors = unread(&tree, script, size, |kind| match kind {
                Ps1::ErrorNode { text, .. } => Some(text.as_str()),
                _ => None,
            });
            Some((ScriptTree::Ps1(tree, script), errors))
        }
        ScriptBackend::Vba => {
            let mut tree = VbaTree::new();
            set(&mut tree, budget);
            let (mut tree, module) = crate::scripts::vba::parse(data, tree);
            let module = match (module, tree.take_failure()) {
                (Some(module), None) => module,
                _ => return None,
            };
            let errors = unread(&tree, module, size, |kind| match kind {
                Vba::ErrorNode { text, .. } => Some(text.as_str()),
                _ => None,
            });
            Some((ScriptTree::Vba(tree, module), errors))
        }
        ScriptBackend::Js => {
            // The parser bounds its own descent and counts no interpreter frames.
            let (tree, script) = crate::scripts::js::parser::parse(data).ok()?;
            let errors = unread(&tree, script, size, |kind| match kind {
                Js::ErrorNode { text, .. } => Some(text.as_str()),
                _ => None,
            });
            Some((ScriptTree::Js(tree, script), errors))
        }
    }
}

/// `select_backend`: parses `data` with each of the `backends` in turn and returns the one that
/// left the fewest characters unread, or `None` when even that one could not read more than half
/// of it. A backend that reads every character wins at once and the ones behind it are not tried.
/// Without a `budget`, the parsers are not bounded by a frame limit.
pub fn select_backend(data: &str, backends: &[ScriptBackend], budget: Option<FrameBudget>) -> Option<ScriptGuess> {
    let size = pystr::len(data);
    let mut best: Option<ScriptGuess> = None;
    for &backend in backends {
        let Some((tree, errors)) = attempt(backend, data, size, budget) else {
            continue;
        };
        if best.as_ref().map_or(true, |best| errors < best.errors) {
            best = Some(ScriptGuess { backend, tree, errors });
            if errors == 0 {
                break;
            }
        }
    }
    match best {
        Some(best) if best.errors * 2 <= size => Some(best),
        _ => None,
    }
}

/// `guess_language` for text: the name of the language whose parser leaves the fewest characters
/// unread, or `None` when no parser reads more than half of the input.
pub fn guess_language(data: &str) -> Option<&'static str> {
    select_backend(data, &BACKENDS, None).map(|guess| guess.name())
}

/// `guess_language` for bytes, which are decoded as UTF-8 with `surrogateescape`.
pub fn guess_language_bytes(data: &[u8]) -> Result<Option<&'static str>> {
    let text = pystr::decode(data, "utf8", Errors::SurrogateEscape)?;
    Ok(guess_language(&text))
}

/// `guess_language` for bytes under the interpreter's frame limit: a parser that runs out of
/// frames raises `RecursionError` in the reference, and `select_backend` skips it. `budget.used`
/// counts the frames taken when `select_backend` is called.
pub fn guess_language_bytes_within(data: &[u8], budget: FrameBudget) -> Result<Option<&'static str>> {
    let text = pystr::decode(data, "utf8", Errors::SurrogateEscape)?;
    Ok(select_backend(&text, &BACKENDS, Some(budget)).map(|guess| guess.name()))
}
