//! The emulator as the host of Setup's procedure (`installation.ScriptHost`).

use std::cell::RefCell;
use std::rc::Rc;

use crate::inno::archive::records::TSetup;
use crate::inno::config::IFPSEmulatorConfig;
use crate::inno::constants::Custom;
use crate::inno::emulation::{Event, InnoError, InnoResult, NewScriptError};
use crate::inno::host::HostSetup;
use crate::inno::ifps::IFPSFile;
use crate::inno::installation::{
    CurrentFile, CurrentFolder, InstalledPaths, ScriptFunction, ScriptHost, SetupArgument, SetupCall, SetupReport,
    SetupValue, TextBoxId,
};
use crate::inno::pascal::{Obj, Val};
use crate::inno::wizard::WizardForm;

use super::core::IFPSEmulator;

/// `_outside_file_entry`: Setup's error for a function of the current file called outside a
/// function of a file entry.
pub fn outside_file_entry(name: &str, condition: &str) -> InnoError {
    InnoError::internal(format!(
        "An attempt was made to call the \"{name}\" function from outside a \"Check\", \"BeforeInstall\" or \
         \"AfterInstall\" event function belonging to a \"[Files]\" entry{condition}"
    ))
}

/// `user_info_edit_change` of `installation.py`, Setup's own handler of the user info boxes.
pub fn user_info_edit_change(emu: &mut IFPSEmulator, id: TextBoxId) -> InnoResult<()> {
    crate::inno::installation::user_info_edit_change(emu, id)
}

/// The value that the emulator passes for a value of Setup.
pub fn setup_value(argument: &SetupArgument) -> Val {
    match argument {
        SetupArgument::Str(s) => Val::Str(s.clone()),
        SetupArgument::Int(i) | SetupArgument::Page(i) => Val::Int(*i as i128),
        SetupArgument::Bool(b) => Val::Bool(*b),
        SetupArgument::Step(s) => Val::Int(*s as i128),
        SetupArgument::PageObject(id) => Val::Obj(Obj::Page(*id)),
        SetupArgument::TextBox(id) => Val::Obj(Obj::TextBox(*id)),
    }
}

/// The result of a function of the script as Setup receives it.
pub fn result_value(value: &Val) -> SetupValue {
    match value {
        Val::Nil => SetupValue::Nothing,
        Val::Bool(b) => SetupValue::Bool(*b),
        Val::Int(i) => SetupValue::Int(*i as i64),
        Val::Str(s) => SetupValue::Str(s.clone()),
        other => SetupValue::Bool(other.truthy()),
    }
}

impl IFPSEmulator {
    /// Runs the closure with the setup header of the installer available to Setup's procedure
    /// (`ScriptHost::setup_info`).
    pub fn with_setup_info<R>(&mut self, info: Option<&TSetup>, f: impl FnOnce(&mut Self) -> R) -> R {
        let previous = self.setup_info.take();
        self.setup_info = info.map(|i| i as *const TSetup);
        let result = f(self);
        self.setup_info = previous;
        result
    }

    /// The text of a report of Setup's procedure as an event.
    pub fn report_event(&self, event: &SetupReport) -> Event {
        match event {
            SetupReport::Emulation(e) => Event::EmulationError(e.clone()),
            SetupReport::Script { name, message, entry, .. } => {
                let form = self.wizard_form.borrow();
                Event::ScriptError(NewScriptError {
                    name: name.to_string(),
                    args: event.args_repr(Some(&form)),
                    message: message.clone(),
                    entry: *entry,
                })
            }
        }
    }
}

impl ScriptHost for IFPSEmulator {
    fn setup(&self) -> &HostSetup {
        &self.setup
    }

    fn setup_info(&self) -> Option<&TSetup> {
        // SAFETY: the pointer is set only while `with_setup_info` runs, which borrows the header.
        self.setup_info.map(|p| unsafe { &*p })
    }

    fn config(&self) -> &IFPSEmulatorConfig {
        &self.config
    }

    fn ifps(&self) -> &IFPSFile {
        &self.ifps
    }

    fn symbol(&self, name: &str) -> Option<ScriptFunction> {
        self.symbols.get(name).copied()
    }

    fn wizard_form(&self) -> Rc<RefCell<WizardForm>> {
        self.wizard_form.clone()
    }

    fn installed(&mut self) -> &mut InstalledPaths {
        &mut self.installed
    }

    fn current_folder(&self) -> CurrentFolder {
        self.current_folder.clone()
    }

    fn set_current_file(&mut self, file: Option<CurrentFile>) {
        self.current_file = file;
    }

    fn call_from_setup(&mut self, function: ScriptFunction, arguments: &[SetupArgument], call: &SetupCall) -> InnoResult<SetupValue> {
        let values: Vec<Val> = arguments.iter().map(setup_value).collect();
        let result = IFPSEmulator::call_from_setup(self, function, &values, call, None)?;
        Ok(result_value(&result))
    }

    fn call_by_name(&mut self, name: &str, arguments: &[SetupArgument], call: &SetupCall) -> InnoResult<SetupValue> {
        let values: Vec<Val> = arguments.iter().map(setup_value).collect();
        let result = IFPSEmulator::call_by_name(self, name, &values, call, None)?;
        Ok(result_value(&result))
    }

    fn expand(&mut self, text: &str, custom: Option<&Custom>) -> InnoResult<String> {
        IFPSEmulator::expand(self, text, custom)
    }

    fn check_time(&mut self) -> InnoResult<()> {
        IFPSEmulator::check_time(self)
    }

    fn registry_key_exists(&mut self, key: &str) -> InnoResult<bool> {
        IFPSEmulator::registry_key_exists(self, key)
    }

    fn text_changed(&mut self, text_box: TextBoxId) -> InnoResult<()> {
        super::externals::text_changed(self, text_box)
    }

    fn machine_folder(&self, name: &str) -> InnoResult<String> {
        self.machine_folders.get(name).cloned().ok_or_else(|| InnoError::other("KeyError", crate::value::str_repr(name)))
    }

    fn temporary_directory(&self) -> String {
        IFPSEmulator::temporary_directory(self)
    }

    fn report(&mut self, event: SetupReport) {
        let event = self.report_event(&event);
        if self.emit(event).is_err() {
            self.stop_requested = true;
        }
    }
}
