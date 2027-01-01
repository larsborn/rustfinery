//! The unit `defu`: a port of `refinery.units.scripting.deobfuscate.defu`, the deobfuscator that
//! reads its input as PowerShell, VBA and JavaScript ([`select_backend`]) and runs the pipeline of
//! the language that read it best, over the base of the deobfuscation units ([`common`]).

use std::sync::Mutex;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::scripts::base::pystr;
use crate::scripts::base::{Failure, Stop};
use crate::scripts::guess::{select_backend, FrameBudget, ScriptTree, BACKENDS};
use crate::unit::{Out, Unit};
use crate::units::scripting::common::{self, Frames, Language};

/// Universal script deobfuscator supporting JavaScript, PowerShell, and VBA.
#[derive(Default)]
pub struct Defu;

struct DefuLanguage {
    keep_output: bool,
    /// The message `parse` logs; handed to the base of the units through `parse_note`.
    note: Mutex<Option<String>>,
}

/// The default `max_steps` of the PowerShell `deobfuscate`.
const PS1_MAX_STEPS: usize = 5000;

impl Language for DefuLanguage {
    type Ast = ScriptTree;

    fn parse(&self, text: &str, frames: Frames) -> std::result::Result<Self::Ast, Failure> {
        // `defu.parse` is one frame.
        let budget = FrameBudget { limit: frames.limit, used: frames.used + 1 };
        let Some(guess) = select_backend(text, &BACKENDS, Some(budget)) else {
            return Err(Failure::Error(Error::Value("none of the available parsers was able to parse the input".into())));
        };
        let size = pystr::len(text);
        if size == 0 {
            // The reference divides by the length of the input in its log message; see
            // temp/bugs/defu.md.
            return Err(Failure::Error(Error::ZeroDivision("division by zero".into())));
        }
        let share = guess.errors as f64 / size as f64 * 100.0;
        let share = crate::format::pyformat::format_float(share, ".2f").unwrap_or_else(|_| format!("{:.2}", share));
        if let Ok(mut note) = self.note.lock() {
            *note = Some(format!("using {} with {}% errors", guess.name(), share));
        }
        Ok(guess.tree)
    }

    fn parse_note(&self) -> Option<String> {
        self.note.lock().ok().and_then(|mut note| note.take())
    }

    fn transform(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<usize, Stop> {
        match ast {
            ScriptTree::Ps1(tree, script) => {
                // `defu.transform` is one frame.
                tree.set_frame_limit(frames.limit, frames.used + 1);
                // Only `preserve_bare_output` is passed; `trust_eval` and `preserve_environment`
                // keep the defaults of `deobfuscate`, unlike `dps1`.
                let result = crate::scripts::ps1::deobfuscation::deobfuscate(
                    tree,
                    *script,
                    PS1_MAX_STEPS,
                    true,
                    self.keep_output,
                    false,
                    false,
                );
                match (result, tree.take_failure()) {
                    (_, Some(failure)) => Err(Stop::Failure(failure)),
                    (result, None) => result,
                }
            }
            ScriptTree::Vba(tree, module) => {
                // `defu.transform` is one frame; `dvba` calls `deobfuscate` directly.
                tree.set_frame_limit(frames.limit, frames.used + 1);
                crate::scripts::vba::deobfuscation::deobfuscate(tree, *module, 0)
            }
            ScriptTree::Js(tree, script) => {
                use crate::scripts::js::deobfuscation::pipeline::{deobfuscate, MAX_STEPS};
                use crate::scripts::js::options::DeobfuscationOptions;
                // `defu.transform` is one frame.
                crate::scripts::js::frames::set_limit(tree, frames.limit, frames.used + 1);
                let result = deobfuscate(tree, *script, MAX_STEPS, DeobfuscationOptions::default(), None);
                crate::scripts::js::frames::settle(tree);
                match (result, tree.take_failure()) {
                    (_, Some(failure)) => Err(Stop::Failure(failure)),
                    (result, None) => result,
                }
            }
        }
    }

    fn synthesize(&self, ast: &mut Self::Ast, frames: Frames) -> std::result::Result<String, Failure> {
        match ast {
            ScriptTree::Ps1(tree, script) => {
                // `defu.synthesize` is one frame.
                tree.set_frame_limit(frames.limit, frames.used + 1);
                let text = crate::scripts::ps1::synth::Synthesizer::new().convert(tree, *script);
                match tree.take_failure() {
                    Some(failure) => Err(failure),
                    None => Ok(text),
                }
            }
            ScriptTree::Vba(tree, module) => {
                tree.set_frame_limit(frames.limit, frames.used + 1);
                let text = crate::scripts::vba::synth::Synthesizer::new().convert(tree, *module);
                match tree.take_failure() {
                    Some(failure) => Err(failure),
                    None => Ok(text),
                }
            }
            ScriptTree::Js(tree, script) => {
                use crate::scripts::js::synth::{JsSynthesizer, SynthOptions};
                crate::scripts::js::frames::set_limit(tree, frames.limit, frames.used + 1);
                let text = JsSynthesizer::new(SynthOptions::default()).convert(tree, *script);
                crate::scripts::js::frames::settle(tree);
                match tree.take_failure() {
                    Some(failure) => Err(failure),
                    None => Ok(text),
                }
            }
        }
    }
}

impl Unit for Defu {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let language = DefuLanguage { keep_output: args.flag("keep_output"), note: Mutex::new(None) };
        common::process(&language, data, args, out)
    }
}

crate::units::unit_entries! {
    "defu" => Defu,
}
