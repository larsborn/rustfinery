//! Port of `refinery.units.formats.office.__init__` (VBAUnit, VBAModuleUnit) and the units `vbamc`, `vbastr`.
#![cfg(any(not(office_only), office_vba))]
//!
//! A unit that extracts one output per module of the VBA projects of a document implements
//! [`VBAModuleUnit`] and calls [`unpack_modules`] from `PathExtractor::unpack`, with
//! [`handles`] as its format check; `vbamc` below is the example.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};
use crate::ole::file::OleFileLike;
use crate::ole::forms::{extract_ole_form_variables, FormError, FormValue};
use crate::ole::vba::{self, VBAModule, VBAProject};
use crate::value::Value;

/// `vba_project_folders`: the folder of every project; with more than one project, the number
/// of the project (counted from one) precedes every name.
pub fn vba_project_folders(names: &[String]) -> Vec<String> {
    if names.len() < 2 {
        return names.to_vec();
    }
    names.iter().enumerate().map(|(k, name)| format!("{}/{}", k + 1, name)).collect()
}

/// `exception_to_string` for the errors of this area.
fn describe(error: &Error) -> String {
    let message = error.to_string();
    let message = message.trim();
    if message.is_empty() {
        error.python_name().to_string()
    } else {
        message.to_string()
    }
}

/// `VBAUnit._skip`: a part, project, form or module that cannot be read is skipped with a
/// warning; an error that marks something as not ported is passed on.
pub fn skip(args: &Args, location: &str, error: Error) -> Result<()> {
    if let Error::NotImplemented(_) = error {
        return Err(error);
    }
    crate::extract::log_warn(args, format!("skipping {}: {}", location, describe(&error)));
    Ok(())
}

/// `VBAUnit.handles`
pub fn handles(data: &[u8]) -> Option<bool> {
    Some(vba::is_vba_container(data))
}

/// A function that returns the output for a module, or `None` if it has none.
pub type ModuleReader<'p> = Box<dyn FnMut(&VBAModule) -> Result<Option<String>> + 'p>;

/// `VBAModuleUnit`: a unit with one output for every module of the VBA projects of a document.
pub trait VBAModuleUnit {
    /// `_module_reader`: the function that computes the output of a module of the project.
    fn module_reader<'p>(&mut self, project: &'p VBAProject, args: &Args) -> Result<ModuleReader<'p>>;
}

/// `VBAModuleUnit.unpack`
pub fn unpack_modules<'a, U: VBAModuleUnit + ?Sized>(
    unit: &mut U,
    data: &'a Chunk,
    args: &Args,
    items: &mut Vec<Item<'a>>,
) -> Result<()> {
    let mut report = |location: &str, error: Error| skip(args, location, error);
    let projects = vba::vba_projects(&data.data, &mut report)?;
    let mut results: Vec<(String, Vec<(String, String, String)>)> = Vec::new();
    for project in &projects {
        let mut outputs = Vec::new();
        let name = project.name().to_string();
        let mut read = match unit.module_reader(project, args) {
            Ok(read) => read,
            Err(error) => {
                skip(args, &project.location(&format!("{}VBA", project.storage)), error)?;
                results.push((name, outputs));
                continue;
            }
        };
        let (modules, error) = project.modules();
        if let Some(error) = error {
            skip(args, &project.location(&project.dir_path()), error)?;
        }
        for module in &modules {
            match read(module) {
                Ok(Some(output)) if !output.is_empty() => {
                    outputs.push((module.name.clone(), output, module.location.clone()))
                }
                Ok(_) => {}
                Err(error) => skip(args, &module.location, error)?,
            }
        }
        results.push((name, outputs));
    }
    let names: Vec<String> = results.iter().map(|(name, _)| name.clone()).collect();
    let folders = vba_project_folders(&names);
    for (folder, (_, outputs)) in folders.iter().zip(results) {
        for (module, output, location) in outputs {
            let item = Item::new(format!("{}/{}", folder, module), output.into_bytes()).with("stream", Value::Str(location));
            items.push(item);
        }
    }
    Ok(())
}

/// Extract VBA macro code from Office documents and Access databases.
#[derive(Default)]
pub struct VbaMc;

impl VBAModuleUnit for VbaMc {
    fn module_reader<'p>(&mut self, _project: &'p VBAProject, _args: &Args) -> Result<ModuleReader<'p>> {
        Ok(Box::new(|module: &VBAModule| module.source().map(Some)))
    }
}

impl PathExtractor for VbaMc {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        unpack_modules(self, data, args, items)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }
}

/// Extract VBA macro variables from Office documents.
#[derive(Default)]
pub struct VbaStr;

/// `vbastr._binary`: the bytes of a value; a `str` is encoded as UTF-8.
fn binary(value: &FormValue) -> Option<Vec<u8>> {
    match value {
        FormValue::None => None,
        FormValue::Bytes(b) => Some(b.clone()),
        FormValue::Str(s) => Some(s.as_bytes().to_vec()),
    }
}

/// `vbastr._variables`
fn variables(ole: &dyn OleFileLike, form: &str, location: &str, args: &Args) -> Result<Vec<(String, Vec<u8>)>> {
    let variables = match extract_ole_form_variables(ole, form) {
        Ok(variables) => variables,
        Err(FormError::Parsing(message)) => {
            args.log_debug(&message);
            args.log_info(format!("the controls of {} cannot be parsed; extracting its strings instead", location));
            let strings = vba::vba_form_strings(ole, form)?;
            if strings.len() == 1 {
                return Ok(vec![("o.val".to_string(), strings.into_iter().next().unwrap())]);
            }
            return Ok(strings.into_iter().enumerate().map(|(k, s)| (format!("o.v{}.val", k + 1), s)).collect());
        }
        Err(FormError::Other(error)) => return Err(error),
    };
    let mut results = Vec::new();
    for variable in variables {
        let name = variable.name.clone().unwrap_or_else(|| "None".to_string());
        let tip = match &variable.control_tip_text {
            Some(tip) => FormValue::Bytes(tip.clone()),
            None => FormValue::None,
        };
        for (ext, value) in [("cap", &variable.caption), ("tip", &tip), ("val", &variable.value)] {
            if let Some(value) = binary(value) {
                if !value.is_empty() {
                    results.push((format!("{}/{}.{}", name, name, ext), value));
                }
            }
        }
    }
    Ok(results)
}

impl PathExtractor for VbaStr {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let mut report = |location: &str, error: Error| skip(args, location, error);
        let files = vba::vba_compound_files(&data.data, &mut report)?;
        let mut names: Vec<String> = Vec::new();
        let mut outputs: Vec<(Option<usize>, String, Vec<u8>, String)> = Vec::new();
        for file in &files {
            let storages: Vec<(usize, &str)> =
                file.projects.iter().enumerate().map(|(k, project)| (names.len() + k, project.storage.as_str())).collect();
            names.extend(file.projects.iter().map(|project| project.name().to_string()));
            for form in vba::vba_form_storages(file.ole.as_ref()) {
                // max((len(storage), index, storage)) over the projects whose storage is a prefix
                let owner = storages
                    .iter()
                    .filter(|(_, storage)| form.starts_with(storage))
                    .max_by(|a, b| (a.1.len(), a.0, a.1).cmp(&(b.1.len(), b.0, b.1)));
                let (index, relative) = match owner {
                    Some((index, storage)) => (Some(*index), form[storage.len()..].to_string()),
                    None => (None, form.clone()),
                };
                let location = file.location(&format!("{}/o", form));
                match variables(file.ole.as_ref(), &form, &location, args) {
                    Ok(variables) => {
                        for (path, value) in variables {
                            outputs.push((index, format!("{}/{}", relative, path), value, location.clone()));
                        }
                    }
                    Err(error) => skip(args, &file.location(&form), error)?,
                }
            }
        }
        let folders = vba_project_folders(&names);
        for (index, path, value, location) in outputs {
            let path = match index {
                Some(index) => format!("{}/{}", folders[index], path),
                None => path,
            };
            items.push(Item::new(path, value).with("stream", Value::Str(location)));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }
}
