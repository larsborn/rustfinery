//! The units `bat`, `batev` and `batfs`, which emulate a batch script.
//!
//! The emulation executes nothing: see `crate::scripts::bat`.

use std::cell::RefCell;
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::scripts::bat::model::BatResult;
use crate::scripts::bat::pystr::ntpath;
use crate::scripts::bat::synth::Syn;
use crate::scripts::bat::{with_large_stack, BatchEmulator, BatchEmulatorConfig, BatchState, Emulation, StateOptions};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// The arguments that the three units have in common.
struct Settings {
    name: Option<Vec<u8>>,
    args: Vec<Vec<u8>>,
    skip_goto: bool,
    skip_call: bool,
    skip_exit: bool,
    delayed_expand: bool,
    cmdline: bool,
}

/// An output chunk and the meta variable that labels it.
type Output = (Vec<u8>, Option<Vec<u8>>);

impl Settings {
    fn read(args: &Args) -> Result<Settings> {
        let mut rest = Vec::new();
        for arg in args.list("args") {
            match arg {
                Arg::Bytes(b) => rest.push(b.clone()),
                Arg::Str(s) => rest.push(s.as_bytes().to_vec()),
                _ => return Err(Error::Type("the arguments of the script have to be byte strings".into())),
            }
        }
        Ok(Settings {
            name: args.opt_bytes("name")?.map(<[u8]>::to_vec),
            args: rest,
            skip_goto: args.flag("skip_goto"),
            skip_call: args.flag("skip_call"),
            skip_exit: args.flag("skip_exit"),
            delayed_expand: args.flag("delayed_expand"),
            cmdline: args.flag("cmdline"),
        })
    }

    fn decode(data: &[u8]) -> Result<String> {
        String::from_utf8(data.to_vec()).map_err(|e| {
            let error = e.utf8_error();
            Error::Value(format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid start byte",
                data[error.valid_up_to()],
                error.valid_up_to()
            ))
        })
    }

    /// The method `_emulator` of the reference. The switches of `bat` that select what is
    /// shown are not passed on by the reference and have no effect; see
    /// bugs/scripting-bat.md.
    fn emulator(&self, data: &[u8]) -> Result<BatchEmulator> {
        let state = Rc::new(RefCell::new(BatchState::new(StateOptions::default())?));
        let cfg = BatchEmulatorConfig {
            skip_goto: self.skip_goto,
            skip_call: self.skip_call,
            skip_exit: self.skip_exit,
            ..BatchEmulatorConfig::default()
        };
        {
            let mut state = state.borrow_mut();
            match self.name.as_deref().filter(|n| !n.is_empty()) {
                Some(name) => state.name = Some(Self::decode(name)?),
                None => state.name = Some(format!("{}.bat", crate::scripts::bat::state::uuid4())),
            }
            let mut words = Vec::new();
            for arg in &self.args {
                words.push(Self::decode(arg)?);
            }
            state.set_command_line(&words.join(" "));
        }
        let text = String::from_utf8_lossy(data);
        let emulator = BatchEmulator::new(&text, Some(state.clone()), cfg, None)?;
        state.borrow_mut().set_delayexpand(self.delayed_expand);
        state.borrow_mut().cmdline = self.cmdline;
        Ok(emulator)
    }

    /// Runs the emulation on a thread of its own and hands each text that `emulate` yields to
    /// the callback, together with the state. Returns the outputs and the error that ended
    /// the emulation, if any.
    fn run<F>(&self, data: &[u8], each: F) -> Result<(Vec<Output>, Option<Error>)>
    where
        F: FnOnce(&mut BatchEmulator, &mut Vec<Output>) -> Result<()> + Send,
    {
        with_large_stack(|| {
            let mut outputs = Vec::new();
            let result = self.emulator(data).and_then(|mut emulator| each(&mut emulator, &mut outputs));
            (outputs, result.err())
        })
    }
}

/// `emulator.emulate()`: calls `each` for every command line that the emulation yields.
fn emulate(emulator: &mut BatchEmulator, each: &mut dyn FnMut(String) -> BatResult<()>) -> Result<()> {
    let mut selection = Emulation::default();
    let mut sink = |syn: &Syn| -> BatResult<()> {
        if let Some(text) = selection.feed(syn)? {
            each(text)?;
        }
        Ok(())
    };
    emulator.trace(0, false, &mut sink).map_err(Error::from)
}

fn finish(out: &mut Out, label: &'static str, result: (Vec<Output>, Option<Error>)) -> Result<()> {
    let (outputs, error) = result;
    for (data, meta) in outputs {
        match meta {
            Some(value) => out.emit_labelled(data, [(label, Value::Bytes(value))]),
            None => out.emit(data),
        }
    }
    match error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Emulate batch file execution and extract command lines.
#[derive(Default)]
pub struct Bat;

impl Unit for Bat {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let settings = Settings::read(args)?;
        let result = settings.run(&data.data, |emulator, outputs| {
            emulate(emulator, &mut |text| {
                outputs.push((text.into_bytes(), None));
                Ok(())
            })
        })?;
        finish(out, "", result)
    }
}

/// Extract environment variables created by an input batch script, based on emulation.
#[derive(Default)]
pub struct Batev;

impl Unit for Batev {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let settings = Settings::read(args)?;
        let result = settings.run(&data.data, |emulator, outputs| {
            let state = emulator.state().clone();
            let mut variables: IndexMap<String, String> = IndexMap::new();
            emulate(emulator, &mut |_| {
                let state = state.borrow();
                for (name, value) in state.environment().borrow().iter() {
                    if variables.get(name) == Some(value) {
                        continue;
                    }
                    variables.insert(name.clone(), value.clone());
                    outputs.push((value.clone().into_bytes(), Some(name.clone().into_bytes())));
                }
                Ok(())
            })
        })?;
        finish(out, "name", result)
    }
}

/// Extract file system artifacts that would be created by a batch script based on emulation.
#[derive(Default)]
pub struct Batfs;

struct Artifacts {
    state: Rc<RefCell<BatchState>>,
    script: String,
    ingested: Option<String>,
    previous: IndexMap<String, String>,
    touched: IndexSet<String>,
}

impl Artifacts {
    fn artifact(&self, path: &str, content: &str, outputs: &mut Vec<Output>) -> Result<()> {
        if content.is_empty() || (path == self.script && Some(content) == self.ingested.as_deref()) {
            return Ok(());
        }
        // The reference fails here for a file on another drive; see bugs/scripting-bat.md.
        let relpath = ntpath::relpath(path, self.state.borrow().cwd()).map_err(Error::Value)?;
        outputs.push((content.as_bytes().to_vec(), Some(relpath.into_bytes())));
        Ok(())
    }

    fn changes(&mut self, outputs: &mut Vec<Output>) -> Result<()> {
        let files = self.state.borrow().file_system.borrow().clone();
        let known: Vec<String> = self.previous.keys().cloned().collect();
        for path in known {
            if !files.contains_key(&path) {
                if let Some(content) = self.previous.shift_remove(&path) {
                    self.artifact(&path, &content, outputs)?;
                }
            }
        }
        for (path, new) in &files {
            match self.previous.get(path).cloned() {
                None => {
                    if *path == self.script {
                        self.ingested = Some(new.clone());
                    } else {
                        self.touched.insert(path.clone());
                    }
                    self.previous.insert(path.clone(), new.clone());
                }
                Some(old) if *new != old => {
                    self.touched.insert(path.clone());
                    self.previous.insert(path.clone(), new.clone());
                    if !new.starts_with(&old) {
                        self.artifact(path, &old, outputs)?;
                    }
                }
                Some(_) => {}
            }
        }
        Ok(())
    }
}

impl Unit for Batfs {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let settings = Settings::read(args)?;
        let result = settings.run(&data.data, |emulator, outputs| {
            let state = emulator.state().clone();
            let script = {
                let state = state.borrow();
                state.resolve_path(state.name.as_deref().unwrap_or(""))
            };
            let previous = state.borrow().file_system.borrow().clone();
            let mut artifacts = Artifacts { state, script, ingested: None, previous, touched: IndexSet::new() };
            let mut failure: Option<Error> = None;
            let emulated = emulate(emulator, &mut |_| {
                if failure.is_none() {
                    failure = artifacts.changes(outputs).err();
                }
                match &failure {
                    // An error of the consumer ends the emulation.
                    Some(error) => Err(crate::scripts::bat::model::BatError::Python("ValueError", error.to_string())),
                    None => Ok(()),
                }
            });
            if let Some(error) = failure {
                return Err(error);
            }
            emulated?;
            artifacts.changes(outputs)?;
            // The reference walks a set here, the order of which differs from run to run.
            let touched: Vec<String> = artifacts.touched.iter().cloned().collect();
            for path in touched {
                let content = artifacts.state.borrow().file_system.borrow().get(&path).cloned();
                if let Some(content) = content {
                    artifacts.artifact(&path, &content, outputs)?;
                }
            }
            Ok(())
        })?;
        finish(out, "path", result)
    }
}
