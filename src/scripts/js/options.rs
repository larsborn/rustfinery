//! A port of `refinery.lib.scripts.js.options`: the caller-supplied options of the JavaScript
//! deobfuscation.
//!
//! The helpers that take `options: object | None` in the reference take
//! `Option<&DeobfuscationOptions>`: `None` stands for any value that is not a
//! `DeobfuscationOptions` (a transformer run standalone).
//!
//! `names_an_entrypoint` of `analysis/model.py` is copied privately at the end of this file: the
//! copy in `analysis::model` matches a prefix of the name (`match_at`) where `fnmatchcase` matches
//! the whole name (see the W1-values report); replace the copy once that one is fixed.

use super::analysis::environment::{ClockWindow, FileKind, HostEnvironment, ASSUMED_CLOCK, COMMONJS_WRAPPER_PARAMETERS};
use super::analysis::model::lexically_declared_names;
use super::model::{Js, JsTree};
use crate::scripts::base::NodeId;

/// `ExecutionModel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ExecutionModel {
    #[default]
    Script,
    Commonjs,
    Module,
}

impl ExecutionModel {
    pub const ALL: [ExecutionModel; 3] = [ExecutionModel::Script, ExecutionModel::Commonjs, ExecutionModel::Module];

    pub fn value(self) -> &'static str {
        match self {
            ExecutionModel::Script => "script",
            ExecutionModel::Commonjs => "commonjs",
            ExecutionModel::Module => "module",
        }
    }

    pub fn name(self) -> &'static str {
        self.value()
    }

    /// `ExecutionModel(value)`.
    pub fn from_value(value: &str) -> Option<ExecutionModel> {
        ExecutionModel::ALL.into_iter().find(|m| m.value() == value)
    }
}

/// `DeobfuscationOptions`.
#[derive(Clone, Debug, PartialEq)]
pub struct DeobfuscationOptions {
    pub execution: ExecutionModel,
    pub entrypoints: Vec<String>,
    pub environment: HostEnvironment,
    pub trust_eval: bool,
    pub preserve_script_return: bool,
    pub loaded_by_other_files: bool,
    pub clock: Option<ClockWindow>,
}

impl Default for DeobfuscationOptions {
    fn default() -> Self {
        DeobfuscationOptions {
            execution: ExecutionModel::Script,
            entrypoints: Vec::new(),
            environment: HostEnvironment::Universal,
            trust_eval: false,
            preserve_script_return: false,
            loaded_by_other_files: false,
            clock: Some(ASSUMED_CLOCK),
        }
    }
}

impl DeobfuscationOptions {
    /// `names_entrypoint`.
    pub fn names_entrypoint(&self, name: &str) -> bool {
        names_an_entrypoint(&self.entrypoints, name)
    }
}

/// `execution_model`.
pub fn execution_model(options: Option<&DeobfuscationOptions>) -> ExecutionModel {
    options.map_or(ExecutionModel::Script, |o| o.execution)
}

/// `host_environment`.
pub fn host_environment(options: Option<&DeobfuscationOptions>) -> HostEnvironment {
    options.map_or(HostEnvironment::Universal, |o| o.environment)
}

/// `clock_window`.
pub fn clock_window(options: Option<&DeobfuscationOptions>) -> Option<ClockWindow> {
    match options {
        Some(o) => o.clock,
        None => Some(ASSUMED_CLOCK),
    }
}

/// `eval_is_trusted`.
pub fn eval_is_trusted(options: Option<&DeobfuscationOptions>) -> bool {
    options.is_some_and(|o| o.trust_eval)
}

/// `preserves_script_return`.
pub fn preserves_script_return(options: Option<&DeobfuscationOptions>) -> bool {
    options.is_some_and(|o| o.preserve_script_return)
}

/// `exports_are_read_outside`.
pub fn exports_are_read_outside(options: Option<&DeobfuscationOptions>) -> bool {
    options.is_none_or(|o| o.loaded_by_other_files)
}

/// `file_kind`: `root` is the `JsScript`.
pub fn file_kind(options: Option<&DeobfuscationOptions>, tree: &JsTree, root: NodeId) -> FileKind {
    let (body, module) = match tree.kind(root) {
        Js::Script { body, module, .. } => (body.as_slice(), *module),
        _ => (&[][..], false),
    };
    if module {
        return FileKind::EsModule;
    }
    let model = execution_model(options);
    if model == ExecutionModel::Script {
        return FileKind::Script;
    }
    let names = lexically_declared_names(tree, body);
    if COMMONJS_WRAPPER_PARAMETERS.iter().any(|name| names.contains(*name)) {
        return FileKind::EsModule;
    }
    if model == ExecutionModel::Commonjs {
        return FileKind::Commonjs;
    }
    FileKind::CommonjsOrEsModule
}

// ------------------------------------------------------------------------------------------------
// Private copy of an `analysis/model.py` helper
// ------------------------------------------------------------------------------------------------

/// `names_an_entrypoint` (model.py): whether `name` matches one of the patterns with
/// `fnmatch.fnmatchcase`.
fn names_an_entrypoint(entrypoints: &[String], name: &str) -> bool {
    entrypoints.iter().any(|pattern| fnmatchcase(name, pattern))
}

/// `fnmatch.fnmatchcase`: the translated pattern must match the whole name.
fn fnmatchcase(name: &str, pattern: &str) -> bool {
    let translated = crate::extract::fnmatch::translate(pattern);
    match crate::pyre::Regex::new(translated.as_bytes(), crate::pyre::Flags::NONE) {
        Ok(regex) => regex.fullmatch(name.as_bytes(), 0, usize::MAX).is_some(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::scripts::js::parser::parse;
    use crate::scripts::js::values::test_vectors::{rows_of, s};

    #[test]
    fn options_vectors() {
        let mut checks = 0;
        for row in rows_of("filekind") {
            let source = s(&row["src"]);
            let (tree, root) = parse(&source).expect("parses");
            let mut got = vec![file_kind(None, &tree, root).value()];
            for model in ExecutionModel::ALL {
                let options = DeobfuscationOptions { execution: model, ..Default::default() };
                got.push(file_kind(Some(&options), &tree, root).value());
            }
            assert_eq!(row["kinds"], json!(got), "{:?}", source);
            checks += 4;
        }
        for row in rows_of("entry") {
            let patterns: Vec<String> = row["patterns"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
            let options = DeobfuscationOptions { entrypoints: patterns, ..Default::default() };
            for item in row["r"].as_array().unwrap() {
                assert_eq!(item[1], json!(options.names_entrypoint(item[0].as_str().unwrap())), "{} {}", row["patterns"], item);
                checks += 1;
            }
        }
        let all = DeobfuscationOptions {
            execution: ExecutionModel::Module,
            environment: HostEnvironment::Node,
            trust_eval: true,
            preserve_script_return: true,
            loaded_by_other_files: true,
            clock: None,
            ..Default::default()
        };
        let default = DeobfuscationOptions::default();
        for row in rows_of("opts") {
            let options = match row["tag"].as_str() {
                None => None,
                Some("default") => Some(&default),
                Some(_) => Some(&all),
            };
            let got = json!({
                "k": "opts",
                "tag": row["tag"],
                "execution": execution_model(options).value(),
                "environment": host_environment(options).value(),
                "clock": clock_window(options).map(|c| json!([c.earliest as i64, c.latest as i64])),
                "trusted": eval_is_trusted(options),
                "preserves": preserves_script_return(options),
                "exports": exports_are_read_outside(options),
            });
            assert_eq!(row, got);
            checks += 6;
        }
        eprintln!("options: {} checks passed", checks);
    }
}
