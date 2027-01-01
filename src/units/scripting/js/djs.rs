//! The unit `djs`: a port of `refinery.units.scripting.djs`, the AST-based JavaScript deobfuscator
//! and pretty-printer, over the base of the deobfuscation units ([`common`]).

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::scripts::base::{Failure, NodeId, Stop};
use crate::scripts::js::analysis::environment::HostEnvironment;
use crate::scripts::js::deobfuscation::pipeline::{deobfuscate, MAX_STEPS};
use crate::scripts::js::frames;
use crate::scripts::js::model::JsTree;
use crate::scripts::js::options::{DeobfuscationOptions, ExecutionModel};
use crate::scripts::js::parser::parse;
use crate::scripts::js::synth::{JsSynthesizer, SynthOptions};
use crate::unit::{Out, Unit};
use crate::units::scripting::common::{self, Frames, Language};

/// AST-based JavaScript deobfuscator and pretty-printer.
#[derive(Default)]
pub struct Djs;

/// The arguments of the unit, read once.
struct JsLanguage {
    entrypoints: Vec<String>,
    execution: ExecutionModel,
    environment: HostEnvironment,
    loaded: bool,
    strict: bool,
}

impl Language for JsLanguage {
    type Ast = (JsTree, NodeId);

    fn parse(&self, text: &str, _frames: Frames) -> std::result::Result<Self::Ast, Failure> {
        // The parser bounds its own descent and counts no interpreter frames.
        parse(text).map_err(|error| Failure::Error(error.into_error()))
    }

    fn transform(&self, ast: &mut Self::Ast, budget: Frames) -> std::result::Result<usize, Stop> {
        let (tree, script) = ast;
        // `djs.transform` is one frame.
        frames::set_limit(tree, budget.limit, budget.used + 1);
        let options = DeobfuscationOptions {
            execution: self.execution,
            entrypoints: self.entrypoints.clone(),
            environment: self.environment,
            trust_eval: !self.strict,
            loaded_by_other_files: self.loaded,
            ..DeobfuscationOptions::default()
        };
        let result = deobfuscate(tree, *script, MAX_STEPS, options, None);
        frames::settle(tree);
        match (result, tree.take_failure()) {
            (_, Some(failure)) => Err(Stop::Failure(failure)),
            (result, None) => result,
        }
    }

    fn synthesize(&self, ast: &mut Self::Ast, budget: Frames) -> std::result::Result<String, Failure> {
        let (tree, script) = ast;
        // `djs.synthesize` is one frame.
        frames::set_limit(tree, budget.limit, budget.used + 1);
        let text = JsSynthesizer::new(SynthOptions::default()).convert(tree, *script);
        frames::settle(tree);
        match tree.take_failure() {
            Some(failure) => Err(failure),
            None => Ok(text),
        }
    }
}

/// `Arg.AsOption(environment, HostEnvironment)`: the value of a member, or its name.
fn host_environment(text: &str) -> Result<HostEnvironment> {
    if let Some(environment) = HostEnvironment::from_value(text) {
        return Ok(environment);
    }
    HostEnvironment::ALL
        .iter()
        .copied()
        .find(|e| e.name().eq_ignore_ascii_case(text) || e.value().eq_ignore_ascii_case(text))
        .ok_or_else(|| Error::Value(format!("invalid choice for HostEnvironment: {}", text)))
}

impl Unit for Djs {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let entrypoints = args
            .list("entrypoints")
            .iter()
            .filter_map(|arg| match arg {
                Arg::Str(text) => Some(text.clone()),
                Arg::Bytes(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
                _ => None,
            })
            .collect();
        let execution = if args.flag("commonjs") {
            ExecutionModel::Commonjs
        } else if args.flag("module") {
            ExecutionModel::Module
        } else {
            ExecutionModel::Script
        };
        let environment = match args.opt_str("environment")? {
            None => HostEnvironment::Universal,
            Some(text) => host_environment(text)?,
        };
        let language = JsLanguage { entrypoints, execution, environment, loaded: args.flag("loaded"), strict: args.flag("strict") };
        common::process(&language, data, args, out)
    }
}
