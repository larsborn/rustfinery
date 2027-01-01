//! The procedure itself: `implementations`, `run_event`, `check_serial_ok`,
//! `user_info_edit_change` and the class `Installation` of `refinery.lib.inno.installation`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use indexmap::IndexMap;

use super::*;
use crate::inno::archive::records::{
    EXTERNAL_LOCATION, SETUP_FILE_FLAGS, SETUP_FLAGS, SETUP_ICON_FLAGS, SETUP_INI_FLAGS, SETUP_REGISTRY_FLAGS,
    SETUP_RUN_FLAGS, SETUP_TASK_FLAGS,
};
use crate::inno::delphi::runtime::Platform;
use crate::inno::delphi::strings::trim;
use crate::inno::emulation::{EmulatorErrorKind, EntryField, EntrySection};
use crate::inno::expressions::{self, Evaluator};
use crate::inno::host::{SetupDirective, SetupMessageName};
use crate::inno::ifps::ValueData;
use crate::inno::pathfunc::{valid_dir_name, valid_group_name, PathFunc};
use crate::inno::wizard::{list_contains, same_text, ChangeHandler, MainForm, PageID, PageStyle, Selection, SetupHandler};

const WP_WELCOME: i64 = PageID::wpWelcome as i64;
const WP_LICENSE: i64 = PageID::wpLicense as i64;
const WP_PASSWORD: i64 = PageID::wpPassword as i64;
const WP_INFO_BEFORE: i64 = PageID::wpInfoBefore as i64;
const WP_USER_INFO: i64 = PageID::wpUserInfo as i64;
const WP_SELECT_DIR: i64 = PageID::wpSelectDir as i64;
const WP_SELECT_COMPONENTS: i64 = PageID::wpSelectComponents as i64;
const WP_SELECT_PROGRAM_GROUP: i64 = PageID::wpSelectProgramGroup as i64;
const WP_SELECT_TASKS: i64 = PageID::wpSelectTasks as i64;
const WP_READY: i64 = PageID::wpReady as i64;
const WP_PREPARING: i64 = PageID::wpPreparing as i64;
const WP_INSTALLING: i64 = PageID::wpInstalling as i64;
const WP_INFO_AFTER: i64 = PageID::wpInfoAfter as i64;
const WP_FINISHED: i64 = PageID::wpFinished as i64;

fn file_flag(name: &str) -> u64 {
    SETUP_FILE_FLAGS.value(name) as u64
}

fn run_flag(name: &str) -> u64 {
    SETUP_RUN_FLAGS.value(name) as u64
}

/// The common parameters of an entry (`SetupCondition`).
#[derive(Clone, Default)]
struct Condition {
    components: Option<String>,
    tasks: Option<String>,
    languages: Option<String>,
    check: Option<String>,
    before_install: Option<String>,
    after_install: Option<String>,
}

fn condition(entry: &Rec) -> Condition {
    let Some(c) = entry.rec("Condition") else { return Condition::default() };
    let get = |name: &str| c.str(name).map(String::from);
    Condition {
        components: get("Components"),
        tasks: get("Tasks"),
        languages: get("Languages"),
        check: get("Check"),
        before_install: get("BeforeInstall"),
        after_install: get("AfterInstall"),
    }
}

fn text_of(entry: &Rec, name: &str) -> Option<String> {
    entry.str(name).map(String::from)
}

fn nonempty(text: &Option<String>) -> bool {
    text.as_deref().is_some_and(|t| !t.is_empty())
}

/// For each setup event that returns a value, the result that stops Setup from calling more of its
/// functions, and the result when the script does not handle it.
fn event_rule(event: SetupEvent) -> (Option<fn(&SetupValue) -> bool>, SetupValue) {
    fn not(value: &SetupValue) -> bool {
        !value.truthy()
    }
    fn truthy(value: &SetupValue) -> bool {
        value.truthy()
    }
    match event {
        SetupEvent::InitializeSetup | SetupEvent::NextButtonClick => (Some(not), SetupValue::Bool(true)),
        SetupEvent::ShouldSkipPage | SetupEvent::CheckPassword | SetupEvent::CheckSerial | SetupEvent::NeedRestart => {
            (Some(truthy), SetupValue::Bool(false))
        }
        SetupEvent::GetCustomSetupExitCode => (Some(truthy), SetupValue::Int(0)),
        SetupEvent::PrepareToInstall | SetupEvent::UpdateReadyMemo => (Some(truthy), SetupValue::Str(String::new())),
        _ => (None, SetupValue::Nothing),
    }
}

/// `str(attribute.fields[0].value)`.
fn attribute_text(value: &ValueData) -> String {
    match value {
        ValueData::Str(s) => s.clone(),
        ValueData::Int(i) => i.to_string(),
        ValueData::Set(i) => i.to_string(),
        ValueData::Char(c) => char::from_u32(*c).map(String::from).unwrap_or_default(),
        ValueData::Float(f) => crate::value::float_repr(*f),
        _ => String::new(),
    }
}

/// The functions of the script that handle the given event, in the order in which Setup calls
/// them: those with an event attribute naming it, in the order of the script, then the one named
/// like the event.
pub fn implementations<H: ScriptHost + ?Sized>(host: &H, event: SetupEvent) -> Vec<ScriptFunction> {
    let name = crate::inno::casefold(event.value());
    let mut functions = Vec::new();
    for (index, function) in host.ifps().functions.iter().enumerate() {
        let function = function.borrow();
        if function.body.is_none() {
            continue;
        }
        for attribute in function.attributes.iter().flatten() {
            if crate::inno::casefold(&attribute.name) != "event" || attribute.fields.len() != 1 {
                continue;
            }
            if crate::inno::casefold(&attribute_text(&attribute.fields[0].value)) == name {
                functions.push(index);
                break;
            }
        }
    }
    if let Some(main) = host.symbol(event.value()) {
        let has_body = host.ifps().functions.get(main).is_some_and(|f| f.borrow().body.is_some());
        if has_body && !functions.contains(&main) {
            functions.push(main);
        }
    }
    functions
}

/// Runs the given functions of the script that handle a setup event and combines their results
/// as Setup does. A function that ends with a script error stops the event; the error is reported
/// and the result is the default, or it is passed on with `raises`.
pub fn run_event<H: ScriptHost + ?Sized>(
    host: &mut H,
    functions: &[ScriptFunction],
    event: SetupEvent,
    args: &[SetupArgument],
    raises: bool,
) -> InnoResult<SetupValue> {
    let (stop, default) = event_rule(event);
    let call = event_call(event)?;
    let mut result = default.clone();
    for &function in functions {
        match host.call_from_setup(function, args, &call) {
            Ok(value) => {
                result = value;
                if let Some(stop) = stop {
                    if stop(&result) {
                        break;
                    }
                }
            }
            Err(error) if is_ifps_exception(&error) => {
                if raises {
                    return Err(error);
                }
                host.report(SetupReport::Script {
                    name: ScriptErrorName::Setup(event),
                    args: args.to_vec(),
                    message: error.message(),
                    entry: None,
                });
                return Ok(default);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(result)
}

/// Setup's `CheckSerialOk` when the script has `CheckSerial`: the values of the user information,
/// then `CheckSerial` with the text of the serial box, whose result enables Next.
pub fn check_serial_ok<H: ScriptHost + ?Sized>(
    host: &mut H,
    functions: Option<Vec<ScriptFunction>>,
    raises: bool,
) -> InnoResult<()> {
    let functions = match functions {
        Some(f) => f,
        None => implementations(host, SetupEvent::CheckSerial),
    };
    if functions.is_empty() {
        return Ok(());
    }
    let wizard = host.wizard_form();
    let serial = {
        let mut w = wizard.borrow_mut();
        w.take_user_info();
        w.serial_accepted = false;
        w.user_info_serial_edit.text().to_string()
    };
    let accepted = run_event(host, &functions, SetupEvent::CheckSerial, &[SetupArgument::Str(serial)], raises)?;
    wizard.borrow_mut().serial_accepted = accepted.truthy();
    Ok(())
}

/// Setup's `UserInfoEditChange`: while the page of the user information is shown,
/// `CheckSerialOk`, whose error reaches the code that changed the text.
pub fn user_info_edit_change<H: ScriptHost + ?Sized>(host: &mut H, _text_box: TextBoxId) -> InnoResult<()> {
    let current = host.wizard_form().borrow().current;
    if current == WP_USER_INFO {
        check_serial_ok(host, None, true)?;
    }
    Ok(())
}

/// `_within_python`: an expression that nests deeper than Python follows ends the emulation.
fn within_python<T>(result: InnoResult<T>) -> InnoResult<T> {
    match result {
        Err(error) if error.class_name() == "RecursionError" => Err(InnoError::emulator(
            EmulatorErrorKind::EmulatorMaxCalls,
            "An expression nests deeper than Python can follow.",
        )),
        other => other,
    }
}

/// Setup's `IsPathURL`.
fn a_url(path: &str) -> bool {
    let Some((scheme, _)) = path.split_once(':') else { return false };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else { return false };
    scheme.chars().count() >= 2
        && first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// A field of an entry that Setup expands, with the custom constants that Setup passes for it.
#[derive(Clone)]
struct Field {
    name: EntryField,
    text: Option<String>,
    custom: Option<Custom>,
}

fn field(name: EntryField, text: Option<String>) -> Field {
    Field { name, text, custom: None }
}

/// The evaluator of `Check`, `BeforeInstall` and `AfterInstall` and of yes-or-no directives: each
/// identifier calls the function of the script with that name.
struct ScriptCalls<'a, H: ScriptHost + ?Sized> {
    host: &'a mut H,
    check: bool,
}

impl<H: ScriptHost + ?Sized> Evaluator for ScriptCalls<'_, H> {
    fn identifier(&mut self, name: &str, parameters: &[Parameter]) -> InnoResult<bool> {
        let arguments: Vec<SetupArgument> = parameters.iter().map(SetupArgument::from).collect();
        let call = SetupCall::of_parameters(parameters, if self.check { Some(ArgumentKind::Boolean) } else { None });
        let value = self.host.call_by_name(name, &arguments, &call)?;
        Ok(if self.check { value.truthy() } else { true })
    }

    fn expand(&mut self, text: &str) -> Option<InnoResult<String>> {
        Some(self.host.expand(text, None))
    }
}

/// What an expression of names tests.
enum NameTest {
    Names(Vec<String>),
    Language(String),
}

/// One installation by Setup in which the user clicks Next on every page until Setup finishes; a
/// silent installation when the configuration says so. See the Python class for the details.
pub struct Installation<'h, H: ScriptHost + ?Sized> {
    pub host: &'h mut H,
    pub setup: HostSetup,
    pub config: IFPSEmulatorConfig,
    pub wizard: Rc<RefCell<WizardForm>>,
    pub entries: Option<SetupEntries>,
    pub password: String,
    pub password_test: Option<&'h dyn Fn(&str) -> bool>,
    pub selection: Selection,
    pub downloaded: HashMap<usize, String>,
    loaded_types: Vec<Loaded>,
    loaded_components: Vec<Loaded>,
    /// The numbers of the entries of the items of the component list and of the task list.
    component_items: HashMap<usize, usize>,
    task_items: HashMap<usize, usize>,
    cache: HashMap<SetupEvent, Vec<ScriptFunction>>,
}

impl<'h, H: ScriptHost + ?Sized> Installation<'h, H> {
    pub fn new(
        host: &'h mut H,
        entries: Option<SetupEntries>,
        password: &str,
        password_test: Option<&'h dyn Fn(&str) -> bool>,
    ) -> Installation<'h, H> {
        let wizard = host.wizard_form();
        {
            let mut w = wizard.borrow_mut();
            for id in TextBoxId::USER_INFO {
                id.get_mut(&mut w).on_change = Some(ChangeHandler::Setup(SetupHandler::UserInfoEditChange));
            }
        }
        Installation {
            setup: host.setup().clone(),
            config: host.config().clone(),
            host,
            wizard,
            entries,
            password: password.to_string(),
            password_test,
            selection: Selection { components: None, tasks: None },
            downloaded: HashMap::new(),
            loaded_types: Vec::new(),
            loaded_components: Vec::new(),
            component_items: HashMap::new(),
            task_items: HashMap::new(),
            cache: HashMap::new(),
        }
    }

    fn path_func(&self) -> InnoResult<PathFunc> {
        self.setup.path_func()
    }

    fn header_text(&self, directive: TextDirective) -> Option<String> {
        self.host.setup_info().and_then(|info| directive.text(info))
    }

    fn has_setup_info(&self) -> bool {
        self.host.setup_info().is_some()
    }

    fn current(&self) -> i64 {
        self.wizard.borrow().current
    }

    fn page_index(&self, page: i64) -> InnoResult<usize> {
        self.wizard
            .borrow()
            .pages
            .iter()
            .position(|&p| p == page)
            .ok_or_else(|| InnoError::other("ValueError", format!("{page} is not in list")))
    }

    pub fn run(&mut self) -> InnoResult<()> {
        self.event(SetupEvent::InitializeSetup, &[])?;
        self.startup_texts()?;
        self.wizard.borrow_mut().main = Some(MainForm);
        self.load_types_and_components()?;
        self.measure_external_files()?;
        self.create_wizard()?;
        self.event(SetupEvent::InitializeWizard, &[])?;
        self.set_page(WP_WELCOME)?;
        if !self.config.wizard_silent {
            while !self.wizard.borrow().done && self.should_skip(self.current())? {
                self.click_next()?;
            }
            self.wizard.borrow_mut().visible = true;
        }
        while !self.wizard.borrow().done {
            self.click_next()?;
        }
        self.event(SetupEvent::GetCustomSetupExitCode, &[])?;
        self.event(SetupEvent::DeinitializeSetup, &[])?;
        Ok(())
    }

    /// Clicks Next on the current page as Setup's `TWizardForm.NextButtonClick` handles it.
    fn click_next(&mut self) -> InnoResult<()> {
        let mut page = self.current();
        if page == WP_PASSWORD {
            self.check_password()?;
        }
        self.check_page(page)?;
        self.page_event(page, PageEvent::OnNextButtonClick)?;
        self.event(SetupEvent::NextButtonClick, &[SetupArgument::Page(page)])?;
        let mut index = self.page_index(page)?;
        loop {
            self.leave(page)?;
            if page == WP_FINISHED {
                self.run_post_install_entries()?;
                self.event(SetupEvent::CurStepChanged, &[SetupArgument::Step(TSetupStep::ssDone)])?;
                self.wizard.borrow_mut().done = true;
                return Ok(());
            }
            index += 1;
            let next = self.wizard.borrow().pages.get(index).copied();
            let Some(next) = next else {
                self.wizard.borrow_mut().done = true;
                return Ok(());
            };
            page = next;
            if page == WP_SELECT_TASKS {
                self.create_task_list()?;
            } else if page == WP_READY {
                if !self.setup.ready_memo_disabled {
                    self.update_ready_page()?;
                }
            } else if page == WP_PREPARING {
                self.prepare_to_install()?;
                if self.setup.restart_manager {
                    self.set_page(page)?;
                    self.wizard.borrow_mut().visible = true;
                    self.scan_files()?;
                    if self.setup.registers_close_applications_resources()? {
                        self.event(SetupEvent::RegisterExtraCloseApplicationsResources, &[])?;
                    }
                    self.previous_page()?;
                }
            } else if page == WP_INSTALLING {
                self.set_page(page)?;
                self.take_install_values()?;
                self.install()?;
                continue;
            }
            if !self.should_skip(page)? {
                break;
            }
        }
        self.set_page(page)
    }

    /// Checks the password on the password page as Setup does when Next is clicked there.
    fn check_password(&mut self) -> InnoResult<()> {
        if !self.password.is_empty() {
            let password = self.password.clone();
            self.write(TextBoxId::Password, &password)?;
        }
        let text = self.wizard.borrow().password_box.text().to_string();
        let accepted = self.setup.header_password
            && match self.password_test {
                Some(test) => !text.is_empty() && test(&text),
                None => false,
            };
        if !accepted {
            self.event(SetupEvent::CheckPassword, &[SetupArgument::Str(text)])?;
        }
        self.write(TextBoxId::Password, "")?;
        self.wizard.borrow_mut().password_entered = true;
        Ok(())
    }

    /// Shows the given page as Setup's `TWizardForm.SetCurPage` does.
    fn set_page(&mut self, page: i64) -> InnoResult<()> {
        let previous = {
            let mut w = self.wizard.borrow_mut();
            let previous = w.current;
            w.current = page;
            previous
        };
        if page != WP_INSTALLING && self.page_style(page) & PageStyle::NoButtons == 0 {
            self.previous_page()?;
        }
        if page == WP_USER_INFO {
            let functions = self.implementations(SetupEvent::CheckSerial);
            check_serial_ok(self.host, Some(functions), false)?;
        }
        self.page_event(page, PageEvent::OnActivate)?;
        if page != previous || !self.setup.page_changes_only()? {
            self.event(SetupEvent::CurPageChanged, &[SetupArgument::Page(page)])?;
        }
        Ok(())
    }

    fn page_style(&self, page: i64) -> u32 {
        self.wizard.borrow().page_objects.get(&page).map(|p| p.style).unwrap_or(PageStyle::Normal)
    }

    /// Setup writes the text of a box; its handler runs when the text changes. An error of the
    /// handler ends what Setup was doing; the emulator reports it and goes on.
    fn write(&mut self, text_box: TextBoxId, text: &str) -> InnoResult<()> {
        let changed = text_box.get_mut(&mut self.wizard.borrow_mut()).set_text(text);
        if changed {
            match self.host.text_changed(text_box) {
                Ok(()) => {}
                Err(error) if is_ifps_exception(&error) => self.host.report(SetupReport::Script {
                    name: ScriptErrorName::Control(ControlEvent::OnChange),
                    args: vec![SetupArgument::TextBox(text_box)],
                    message: error.message(),
                    entry: None,
                }),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Setup's check of the page that Next leaves.
    fn check_page(&mut self, page: i64) -> InnoResult<()> {
        if page == WP_USER_INFO {
            let name = trim(self.wizard.borrow().user_info_name_edit.text()).to_string();
            self.write(TextBoxId::UserInfoName, &name)?;
            let organization = trim(self.wizard.borrow().user_info_org_edit.text()).to_string();
            self.write(TextBoxId::UserInfoOrg, &organization)?;
            let mut w = self.wizard.borrow_mut();
            if w.user_info_name_edit.text().is_empty() && !self.config.wizard_silent {
                w.user_info_name_edit.touched();
            }
            if !w.serial_accepted {
                w.user_info_serial_edit.touched();
            }
            w.take_user_info();
        } else if page == WP_SELECT_DIR {
            self.validate_dir()?;
        } else if page == WP_SELECT_PROGRAM_GROUP {
            self.validate_group()?;
        }
        Ok(())
    }

    /// Setup's `ValidateDirEdit`.
    fn validate_dir(&mut self) -> InnoResult<()> {
        let known = self.wizard.borrow().dir_edit.known();
        if known {
            let tidy = self.path_func()?.tidy_up_dir_name(self.wizard.borrow().dir_edit.text());
            self.write(TextBoxId::DirEdit, &tidy)?;
            let mut w = self.wizard.borrow_mut();
            if !valid_dir_name(w.dir_edit.text(), self.setup.allow_unc_path, self.setup.allow_root_directory) {
                w.dir_edit.touched();
            }
        }
        let mut w = self.wizard.borrow_mut();
        w.folder = w.dir_edit.text().to_string();
        Ok(())
    }

    /// Setup's `ValidateGroupEdit` unless the program group is turned off.
    fn validate_group(&mut self) -> InnoResult<()> {
        let go = {
            let w = self.wizard.borrow();
            w.group_edit.known() && !w.icons_off()
        };
        if go {
            let tidy = self.path_func()?.tidy_up_group_name(self.wizard.borrow().group_edit.text());
            self.write(TextBoxId::GroupEdit, &tidy)?;
            let mut w = self.wizard.borrow_mut();
            if !valid_group_name(w.group_edit.text()) {
                w.group_edit.touched();
            }
        }
        let mut w = self.wizard.borrow_mut();
        w.group = w.group_edit.text().to_string();
        Ok(())
    }

    /// Setup's values of a page that Next leaves or passes.
    fn leave(&mut self, page: i64) -> InnoResult<()> {
        let path_func = self.path_func()?;
        let mut w = self.wizard.borrow_mut();
        if page == WP_USER_INFO {
            w.take_user_info();
        } else if page == WP_SELECT_DIR {
            w.folder = path_func.remove_backslash_unless_root(w.dir_edit.text());
        } else if page == WP_SELECT_PROGRAM_GROUP {
            w.group = path_func.remove_backslash_unless_root(w.group_edit.text());
        }
        Ok(())
    }

    fn take_install_values(&mut self) -> InnoResult<()> {
        self.validate_dir()?;
        self.validate_group()
    }

    /// Expands the text of a directive as Setup does; an error is reported and gives `None`.
    fn text(&mut self, directive: TextDirective) -> InnoResult<Option<String>> {
        let Some(text) = self.header_text(directive) else { return Ok(None) };
        let result = self.host.expand(&text, None);
        self.guarded(ScriptErrorName::Text(directive), || Ok(None), result)
    }

    fn startup_texts(&mut self) -> InnoResult<()> {
        if !self.has_setup_info() {
            return Ok(());
        }
        self.text(TextDirective::AppName)?;
        if nonempty(&self.header_text(TextDirective::AppVerName)) {
            self.text(TextDirective::AppVerName)?;
        } else {
            self.text(TextDirective::AppVersion)?;
        }
        self.text(TextDirective::AppCopyright)?;
        self.text(TextDirective::AppMutex)?;
        self.text(TextDirective::SetupMutex)?;
        Ok(())
    }

    /// Finds the page that Back would show as Setup's `TWizardForm.GetPreviousPageID` does.
    fn previous_page(&mut self) -> InnoResult<()> {
        let index = self.page_index(self.current())?;
        let pages: Vec<i64> = self.wizard.borrow().pages[..index].to_vec();
        for &page in pages.iter().rev() {
            if page == WP_INSTALLING {
                return Ok(());
            }
            if !self.should_skip(page)? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Whether the given page is skipped, as Setup's `TWizardForm.ShouldSkipPage` decides.
    fn should_skip(&mut self, page: i64) -> InnoResult<bool> {
        if page == WP_READY && !self.wizard.borrow().visible {
            return Ok(false);
        }
        if self.setup_skips(page)? {
            return Ok(true);
        }
        if self.page_event(page, PageEvent::OnShouldSkipPage)?.is_some_and(|v| v.truthy()) {
            return Ok(true);
        }
        Ok(self.event(SetupEvent::ShouldSkipPage, &[SetupArgument::Page(page)])?.truthy())
    }

    /// Setup's own rules of `TWizardForm.ShouldSkipPage`.
    fn setup_skips(&mut self, page: i64) -> InnoResult<bool> {
        if self.page_style(page) & PageStyle::AlwaysSkip != 0 {
            return Ok(true);
        }
        let setup = &self.setup;
        let known = self.entries.is_some();
        Ok(match page {
            WP_WELCOME => setup.welcome_page_disabled,
            WP_LICENSE => self.config.wizard_silent || !setup.license_text,
            WP_PASSWORD => {
                let needed = setup.header_password || !self.implementations(SetupEvent::CheckPassword).is_empty();
                !needed || self.wizard.borrow().password_entered
            }
            WP_INFO_BEFORE => !setup.info_before_text,
            WP_USER_INFO => !setup.user_info_page,
            WP_SELECT_DIR => setup.dir_page_disabled,
            WP_SELECT_COMPONENTS => known && self.loaded_components.is_empty(),
            WP_SELECT_PROGRAM_GROUP => {
                setup.group_page_disabled || known && self.entries.as_ref().is_some_and(|e| e.icons.is_empty())
            }
            WP_SELECT_TASKS => {
                let w = self.wizard.borrow();
                known && w.tasks.known && w.tasks.is_empty()
            }
            WP_READY => setup.ready_page_disabled,
            WP_PREPARING => true,
            WP_INFO_AFTER => !setup.info_after_text,
            WP_FINISHED => setup.finished_page_disabled && !self.wizard.borrow().needs_restart,
            _ => false,
        })
    }

    /// Prepares the installation as Setup's `TWizardForm.PrepareToInstall` does.
    fn prepare_to_install(&mut self) -> InnoResult<()> {
        self.selection = if self.setup.prepares_with_selection()? {
            self.wizard.borrow().selection()
        } else {
            Selection { components: Some(Vec::new()), tasks: Some(Vec::new()) }
        };
        if self.setup.downloads_archives()? {
            self.download_archives()?;
        }
        if self.implementations(SetupEvent::PrepareToInstall).is_empty() {
            return Ok(());
        }
        self.set_page(WP_PREPARING)?;
        self.wizard.borrow_mut().visible = true;
        self.event(SetupEvent::PrepareToInstall, &[SetupArgument::Bool(false)])?;
        self.previous_page()
    }

    fn entries_clone(&self) -> Option<SetupEntries> {
        self.entries.clone()
    }

    /// The installation itself, as Setup's `TMainForm.Install` and `PerformInstall` run it.
    fn install(&mut self) -> InnoResult<()> {
        let entries = self.entries_clone();
        {
            let mut w = self.wizard.borrow_mut();
            w.visible = true;
            self.selection = w.selection();
        }
        self.event(SetupEvent::CurStepChanged, &[SetupArgument::Step(TSetupStep::ssInstall)])?;
        if self.setup.evaluates_change_directives()? {
            let d = self.setup.changes_environment.clone();
            self.directive(YesNoDirective::ChangesEnvironment, &d)?;
            let d = self.setup.changes_associations.clone();
            self.directive(YesNoDirective::ChangesAssociations, &d)?;
        }
        let sys = self.host.machine_folder("sys")?;
        self.host.current_folder().set_path(&sys);
        if let Some(entries) = &entries {
            for loaded in &entries.files {
                self.should_process_file(loaded, None)?;
            }
        }
        self.text(TextDirective::AppId)?;
        let d = self.setup.uninstallable.clone();
        let uninstallable = self.directive(YesNoDirective::Uninstallable, &d)?;
        if let Some(entries) = &entries {
            for loaded in &entries.install_delete {
                let at = EntryLocation { section: EntrySection::InstallDelete, number: loaded.number, field: None };
                let name = text_of(&loaded.entry, "Name");
                self.process(at, &loaded.entry, vec![field(EntryField::Name, name)])?;
            }
            for loaded in entries.uninstall_delete.iter().rev() {
                let at = EntryLocation { section: EntrySection::UninstallDelete, number: loaded.number, field: None };
                let name = text_of(&loaded.entry, "Name");
                self.process(at, &loaded.entry, vec![field(EntryField::Name, name)])?;
            }
            self.create_directories(entries)?;
        }
        if uninstallable {
            self.name_uninstaller()?;
        }
        if let Some(entries) = &entries {
            for loaded in &entries.files {
                self.copy_file(loaded, uninstallable)?;
            }
            for loaded in &entries.icons {
                self.create_icon(loaded)?;
            }
            for loaded in &entries.ini {
                let at = EntryLocation { section: EntrySection::INI, number: loaded.number, field: None };
                self.create_ini_entry(at, &loaded.entry)?;
            }
            for loaded in &entries.registry {
                let at = EntryLocation { section: EntrySection::Registry, number: loaded.number, field: None };
                self.create_registry_entry(at, &loaded.entry)?;
            }
        }
        if !self.wizard.borrow().needs_restart && self.event(SetupEvent::NeedRestart, &[])?.truthy() {
            self.wizard.borrow_mut().needs_restart = true;
        }
        if uninstallable {
            let d = self.setup.uninstall_key.clone();
            if self.directive(YesNoDirective::CreateUninstallRegKey, &d)? {
                self.register_uninstall_info()?;
                self.event(SetupEvent::RegisterPreviousData, &[SetupArgument::Int(0)])?;
            }
            if let Some(entries) = &entries {
                for loaded in entries.uninstall_run.iter().rev() {
                    let e = &loaded.entry;
                    let at = EntryLocation { section: EntrySection::UninstallRun, number: loaded.number, field: None };
                    self.process(
                        at,
                        e,
                        vec![
                            field(EntryField::Filename, text_of(e, "Name")),
                            field(EntryField::Parameters, text_of(e, "Parameters")),
                            field(EntryField::WorkingDir, text_of(e, "WorkingDir")),
                            field(EntryField::RunOnceId, text_of(e, "RunOnceId")),
                            field(EntryField::Verb, text_of(e, "Verb")),
                        ],
                    )?;
                }
            }
        }
        if let Some(entries) = &entries {
            for loaded in &entries.run {
                let e = &loaded.entry;
                if e.flags("Flags") & run_flag("PostInstall") != 0 {
                    continue;
                }
                let at = EntryLocation { section: EntrySection::Run, number: loaded.number, field: None };
                if !self.should_process_run(at, e)? {
                    continue;
                }
                let status = text_of(e, "StatusMessage");
                if nonempty(&status) {
                    self.fields(at, vec![field(EntryField::StatusMsg, status)])?;
                }
                self.run_entry(at, e)?;
            }
        }
        self.event(SetupEvent::CurStepChanged, &[SetupArgument::Step(TSetupStep::ssPostInstall)])?;
        if !self.wizard.borrow().needs_restart {
            self.update_run_list()?;
        }
        Ok(())
    }

    /// The folder that the text of a directive names, as Setup takes it: expanded, then made a
    /// full path in Setup's current folder. An error of either is reported and gives `None`.
    fn full_path(&mut self, directive: TextDirective, text: &str) -> InnoResult<Option<String>> {
        let result = match self.host.expand(text, None) {
            Ok(folder) => {
                let current = self.host.current_folder().path();
                self.path_func().and_then(|p| p.expand(&folder, &current))
            }
            Err(e) => Err(e),
        };
        self.guarded(ScriptErrorName::Text(directive), || Ok(None), result)
    }

    /// Setup's `GenerateUninstallInfoFilename`.
    fn name_uninstaller(&mut self) -> InnoResult<()> {
        let text = self.header_text(TextDirective::UninstallFilesDir).unwrap_or_else(|| "{app}".to_string());
        let Some(folder) = self.full_path(TextDirective::UninstallFilesDir, &text)? else { return Ok(()) };
        self.wizard.borrow_mut().uninstaller = format!("{}unins000.exe", PathFunc::add_backslash(&folder));
        Ok(())
    }

    /// The texts of Setup's `RegisterUninstallInfo`, in its order.
    fn register_uninstall_info(&mut self) -> InnoResult<()> {
        if !self.has_setup_info() {
            return Ok(());
        }
        if nonempty(&self.header_text(TextDirective::UninstallDisplayName)) {
            self.text(TextDirective::UninstallDisplayName)?;
        }
        for directive in [
            TextDirective::UninstallDisplayIcon,
            TextDirective::AppVersion,
            TextDirective::AppPublisher,
            TextDirective::AppPublisherURL,
            TextDirective::AppSupportPhone,
            TextDirective::AppSupportURL,
            TextDirective::AppUpdatesURL,
            TextDirective::AppReadmeFile,
            TextDirective::AppContact,
            TextDirective::AppComments,
            TextDirective::AppModifyPath,
            TextDirective::AppVersion,
        ] {
            if nonempty(&self.header_text(directive)) {
                self.text(directive)?;
            }
        }
        Ok(())
    }

    /// Setup's `CreateDirs`: the directory of the application, then each [Dirs] entry.
    fn create_directories(&mut self, entries: &SetupEntries) -> InnoResult<()> {
        let folder = self.wizard.borrow().folder.clone();
        self.host.installed().add_directory(&folder)?;
        for loaded in &entries.directories {
            let at = EntryLocation { section: EntrySection::Dirs, number: loaded.number, field: None };
            let name = text_of(&loaded.entry, "Name");
            if let Some(texts) = self.process(at, &loaded.entry, vec![field(EntryField::Name, name)])? {
                self.host.installed().add_directory(&texts[0])?;
            }
        }
        Ok(())
    }

    /// Setup's `UpdateRunList`.
    fn update_run_list(&mut self) -> InnoResult<()> {
        self.wizard.borrow_mut().run_list.clear();
        let Some(entries) = self.entries_clone() else { return Ok(()) };
        for loaded in &entries.run {
            let e = &loaded.entry;
            let flags = e.flags("Flags");
            if flags & run_flag("PostInstall") == 0 {
                continue;
            }
            let at = EntryLocation { section: EntrySection::Run, number: loaded.number, field: None };
            if !self.should_process_run(at, e)? {
                continue;
            }
            let description = text_of(e, "Description");
            if nonempty(&description) {
                self.fields(at, vec![field(EntryField::Description, description)])?;
            } else {
                self.fields(at, vec![field(EntryField::Filename, text_of(e, "Name"))])?;
            }
            self.wizard.borrow_mut().run_list.add_check_box(
                0,
                flags & run_flag("Unchecked") == 0,
                true,
                true,
                true,
                (loaded.number, e.clone()),
            )?;
        }
        Ok(())
    }

    /// Runs the entries that are checked on the finished page, as Setup's `TMainForm.Finish` does.
    fn run_post_install_entries(&mut self) -> InnoResult<()> {
        if self.wizard.borrow().needs_restart {
            return Ok(());
        }
        let checked: Vec<(usize, Rec)> = self.wizard.borrow().run_list.entries().into_iter().cloned().collect();
        for (number, entry) in checked {
            self.run_entry(EntryLocation { section: EntrySection::Run, number, field: None }, &entry)?;
        }
        Ok(())
    }

    /// Setup's processing of a run entry that it runs.
    fn run_entry(&mut self, at: EntryLocation, entry: &Rec) -> InnoResult<()> {
        let c = condition(entry);
        self.notify(EntryParameter::BeforeInstall, at, c.before_install.as_deref(), None)?;
        self.run_fields(at, entry)?;
        self.notify(EntryParameter::AfterInstall, at, c.after_install.as_deref(), None)
    }

    /// The fields of a run entry that Setup expands to start its program, in Setup's order.
    fn run_fields(&mut self, at: EntryLocation, entry: &Rec) -> InnoResult<()> {
        let flags = entry.flags("Flags");
        let shell = flags & run_flag("ShellExec") != 0;
        let skip = flags & run_flag("SkipIfDoesntExist") != 0;
        let always = self.setup.run_working_dir_always()?;
        let mut fields = vec![
            field(EntryField::Filename, text_of(entry, "Name")),
            field(EntryField::Parameters, text_of(entry, "Parameters")),
        ];
        if always {
            fields.push(field(EntryField::WorkingDir, text_of(entry, "WorkingDir")));
        }
        let Some(texts) = self.fields(at, fields)? else { return Ok(()) };
        let filename = &texts[0];
        if skip {
            let installed = self.host.installed();
            let exists = if shell { installed.exists(filename)? } else { installed.file_exists(filename)? };
            if !exists {
                return Ok(());
            }
        }
        let verb = field(EntryField::Verb, text_of(entry, "Verb"));
        let working = field(EntryField::WorkingDir, text_of(entry, "WorkingDir"));
        if always {
            if shell {
                self.fields(at, vec![verb])?;
            }
        } else if shell {
            self.fields(at, vec![working, verb])?;
        } else {
            self.fields(at, vec![working])?;
        }
        Ok(())
    }

    /// Setup's processing of an INI entry.
    fn create_ini_entry(&mut self, at: EntryLocation, entry: &Rec) -> InnoResult<()> {
        let c = condition(entry);
        if !self.should_process_entry(at, &c, None)? {
            return Ok(());
        }
        self.notify(EntryParameter::BeforeInstall, at, c.before_install.as_deref(), None)?;
        let texts = self.fields(
            at,
            vec![
                field(EntryField::Section, text_of(entry, "Section")),
                field(EntryField::Key, text_of(entry, "Key")),
                field(EntryField::String, text_of(entry, "Value")),
                field(EntryField::Filename, text_of(entry, "IniFile")),
            ],
        )?;
        let Some(texts) = texts else { return Ok(()) };
        if !texts[1].is_empty() && entry.flags("Flags") & SETUP_INI_FLAGS.value("HasValue") as u64 != 0 {
            self.host.installed().add_file(&texts[3])?;
        }
        self.notify(EntryParameter::AfterInstall, at, c.after_install.as_deref(), None)
    }

    /// Setup's processing of a registry entry.
    fn create_registry_entry(&mut self, at: EntryLocation, entry: &Rec) -> InnoResult<()> {
        let c = condition(entry);
        if !self.should_process_entry(at, &c, None)? {
            return Ok(());
        }
        self.notify(EntryParameter::BeforeInstall, at, c.before_install.as_deref(), None)?;
        let texts = self.fields(
            at,
            vec![field(EntryField::Subkey, text_of(entry, "Key")), field(EntryField::ValueName, text_of(entry, "Name"))],
        )?;
        let Some(texts) = texts else { return Ok(()) };
        // String, ExpandString, DWord, MultiString, QWord
        let kind = entry.int("Type");
        if matches!(kind, 1 | 2 | 3 | 5 | 6)
            && (entry.flags("Flags") & SETUP_REGISTRY_FLAGS.value("DontCreateKey") as u64 == 0
                || self.host.registry_key_exists(&texts[0])?)
        {
            let custom: Option<Custom> = match kind {
                5 => Some(IndexMap::from([("olddata".to_string(), String::new()), ("break".to_string(), "\0".to_string())])),
                3 | 6 => None,
                _ => Some(IndexMap::from([("olddata".to_string(), String::new())])),
            };
            self.fields(at, vec![Field { name: EntryField::ValueData, text: text_of(entry, "ValueText"), custom }])?;
        }
        self.notify(EntryParameter::AfterInstall, at, c.after_install.as_deref(), None)
    }

    /// Setup's `CopyFiles` for one entry.
    fn copy_file(&mut self, loaded: &Loaded, uninstallable: bool) -> InnoResult<()> {
        let entry = &loaded.entry;
        let kind = entry.int("Type");
        if kind == 1 {
            if uninstallable {
                let uninstaller = self.wizard.borrow().uninstaller.clone();
                self.host.installed().add_file(&uninstaller)?;
            }
            return Ok(());
        }
        if kind != 0 {
            return Ok(());
        }
        if !self.should_process_file(loaded, None)? {
            return Ok(());
        }
        let at = EntryLocation { section: EntrySection::Files, number: loaded.number, field: None };
        let current = self.current_file(loaded);
        let c = condition(entry);
        self.notify(EntryParameter::BeforeInstall, at, c.before_install.as_deref(), Some(current.clone()))?;
        if self.install_file(at, loaded)? {
            self.notify(EntryParameter::AfterInstall, at, c.after_install.as_deref(), Some(current))?;
        }
        Ok(())
    }

    /// The source, the destination and the flags of a file entry as Setup holds them.
    fn view(&self, loaded: &Loaded) -> (Option<String>, Option<String>, u64) {
        let entry = &loaded.entry;
        if let Some(archive) = self.downloaded.get(&loaded.number) {
            let flags = entry.flags("Flags") & !(file_flag("Download") | file_flag("CustomDestName"));
            let destination = text_of(entry, "Destination").unwrap_or_default();
            let keep = destination.chars().count() - nt_basename(&destination).chars().count();
            let folder: String = destination.chars().take(keep).collect();
            return (Some(archive.clone()), Some(folder), flags);
        }
        (text_of(entry, "Source"), text_of(entry, "Destination"), entry.flags("Flags"))
    }

    fn current_file(&self, loaded: &Loaded) -> CurrentFile {
        let (source, destination, _) = self.view(loaded);
        CurrentFile { destination: destination.unwrap_or_default(), source: source.unwrap_or_default() }
    }

    fn external(entry: &Rec) -> bool {
        entry.u64("Location") == EXTERNAL_LOCATION
    }

    /// The names that Setup expands to install a file, and the paths that it creates.
    fn install_file(&mut self, at: EntryLocation, loaded: &Loaded) -> InnoResult<bool> {
        let entry = &loaded.entry;
        let (source, destination, flags) = self.view(loaded);
        if !Self::external(entry) {
            if let Some(texts) = self.fields(at, vec![field(EntryField::DestName, destination)])? {
                self.process_file(at, entry, &texts[0], false)?;
            }
            return Ok(true);
        }
        let Some(texts) = self.fields(at, vec![field(EntryField::Source, source)])? else { return Ok(false) };
        if flags & file_flag("Download") != 0 {
            let Some(texts) = self.fields(at, vec![field(EntryField::DestName, destination)])? else { return Ok(false) };
            self.process_file(at, entry, &texts[0], true)?;
            return Ok(true);
        }
        Ok(self.existing_sources(at, entry, &texts[0], destination, flags, true)?.is_some())
    }

    /// Setup's walk over the sources of an external file that exist.
    fn existing_sources(
        &mut self,
        at: EntryLocation,
        entry: &Rec,
        source: &str,
        destination: Option<String>,
        flags: u64,
        install: bool,
    ) -> InnoResult<Option<Vec<String>>> {
        if flags & file_flag("ExtractArchive") != 0 {
            if !self.host.installed().file_exists(source)? {
                return Ok(Some(Vec::new()));
            }
            if self.fields(at, vec![field(EntryField::DestName, destination)])?.is_none() {
                return Ok(None);
            }
            let password = self.fields(
                at,
                vec![field(EntryField::ExtractArchivePassword, text_of(entry, "ExtractArchivePassword"))],
            )?;
            if password.is_none() && !install {
                return Ok(None);
            }
            return Ok(Some(Vec::new()));
        }
        let mut names = Vec::new();
        for path in self.host.installed().files_matching(source)? {
            let Some(texts) = self.fields(at, vec![field(EntryField::DestName, destination.clone())])? else {
                return Ok(None);
            };
            let name = if flags & file_flag("CustomDestName") != 0 {
                texts[0].clone()
            } else {
                format!("{}{}", texts[0], nt_basename(&path))
            };
            if install {
                self.host.installed().add_file(&name)?;
            }
            names.push(name);
        }
        Ok(Some(names))
    }

    /// Setup's `ProcessFileEntry` once the destination is known.
    fn process_file(&mut self, at: EntryLocation, entry: &Rec, destination: &str, download: bool) -> InnoResult<()> {
        let flags = entry.flags("Flags");
        let exists = self.host.installed().file_exists(destination)?;
        if exists && flags & file_flag("OnlyIfDoesntExist") != 0 {
            return Ok(());
        }
        if !exists && flags & file_flag("OnlyIfDestFileExists") != 0 {
            return Ok(());
        }
        if download {
            let mut fields = vec![
                field(EntryField::DownloadUserName, text_of(entry, "DownloadUserName")),
                field(EntryField::DownloadPassword, text_of(entry, "DownloadPassword")),
            ];
            if issig(entry) {
                fields.push(field(EntryField::DownloadISSigSource, text_of(entry, "DownloadISSigSource")));
            }
            if self.fields(at, fields)?.is_none() {
                return Ok(());
            }
        }
        self.host.installed().add_file(destination)
    }

    /// Setup's `CreateIcons` for one entry.
    fn create_icon(&mut self, loaded: &Loaded) -> InnoResult<()> {
        let entry = &loaded.entry;
        let at = EntryLocation { section: EntrySection::Icons, number: loaded.number, field: None };
        let c = condition(entry);
        let name = text_of(entry, "Name").unwrap_or_default();
        if self.wizard.borrow().icons_off() && !nonempty(&c.tasks) && name.starts_with("{group}\\") {
            return Ok(());
        }
        if !self.should_process_entry(at, &c, None)? {
            return Ok(());
        }
        self.notify(EntryParameter::BeforeInstall, at, c.before_install.as_deref(), None)?;
        let Some(texts) = self.fields(at, vec![field(EntryField::Filename, text_of(entry, "FileName"))])? else {
            return Ok(());
        };
        let target = texts[0].clone();
        if entry.flags("Flags") & SETUP_ICON_FLAGS.value("CreateOnlyIfFileExists") as u64 == 0
            || self.host.installed().file_exists(&target)?
        {
            let arguments = vec![
                field(EntryField::Parameters, text_of(entry, "Parameters")),
                field(EntryField::WorkingDir, text_of(entry, "WorkingDir")),
                field(EntryField::IconFilename, text_of(entry, "IconFile")),
                field(EntryField::AppUserModelID, text_of(entry, "AppUserModelId")),
            ];
            let comment = field(EntryField::Comment, text_of(entry, "Comment"));
            let mut fields = if self.setup.platform == Platform::Win64 {
                let mut f = vec![comment];
                f.extend(arguments);
                f
            } else {
                let mut f = arguments;
                f.push(comment);
                f
            };
            fields.push(field(EntryField::Name, Some(name)));
            let Some(texts) = self.fields(at, fields)? else { return Ok(()) };
            let extension = if a_url(&target) { ".url" } else { ".lnk" };
            let shortcut = format!("{}{extension}", texts[texts.len() - 1]);
            self.host.installed().add_file(&shortcut)?;
        }
        self.notify(EntryParameter::AfterInstall, at, c.after_install.as_deref(), None)
    }

    /// Setup's processing of an entry: the check, BeforeInstall, the fields that it expands in
    /// order, and AfterInstall. A field that fails ends the entry.
    fn process(&mut self, at: EntryLocation, entry: &Rec, fields: Vec<Field>) -> InnoResult<Option<Vec<String>>> {
        let c = condition(entry);
        if !self.should_process_entry(at, &c, None)? {
            return Ok(None);
        }
        self.notify(EntryParameter::BeforeInstall, at, c.before_install.as_deref(), None)?;
        let Some(texts) = self.fields(at, fields)? else { return Ok(None) };
        self.notify(EntryParameter::AfterInstall, at, c.after_install.as_deref(), None)?;
        Ok(Some(texts))
    }

    /// Expands the given fields of an entry in order. A failure is reported and stops the
    /// expansion; the result is then `None`.
    fn fields(&mut self, at: EntryLocation, fields: Vec<Field>) -> InnoResult<Option<Vec<String>>> {
        let mut texts = Vec::new();
        for f in fields {
            let text = match &f.text {
                Some(t) if !t.is_empty() => t.clone(),
                _ => {
                    texts.push(String::new());
                    continue;
                }
            };
            let result = self.host.expand(&text, f.custom.as_ref());
            let location = EntryLocation { field: Some(f.name), ..at };
            match self.guarded(ScriptErrorName::Entry(EntryParameter::Field), || Ok(Some(location)), result)? {
                None => return Ok(None),
                Some(value) => texts.push(value),
            }
        }
        Ok(Some(texts))
    }

    /// Takes the result of one call of the script for an entry or a directive. A script error is
    /// reported as a `NewScriptError`, a failure of the emulator as a `NewEmulationError`, and
    /// the result is then `None`; an error that ends the emulation is passed on.
    fn guarded<T>(
        &mut self,
        parameter: ScriptErrorName,
        location: impl FnOnce() -> InnoResult<Option<EntryLocation>>,
        result: InnoResult<T>,
    ) -> InnoResult<Option<T>> {
        match within_python(result) {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.is_emulator_exception() => Err(error),
            Err(error) if is_ifps_exception(&error) || error.is_delphi_exception() => {
                let entry = location()?;
                let message = self.setup.error_text(&error);
                self.host.report(SetupReport::Script { name: parameter, args: Vec::new(), message, entry });
                Ok(None)
            }
            Err(error) => {
                let name = match location()? {
                    None => parameter.to_string(),
                    Some(at) => at.to_string(),
                };
                self.host.report(SetupReport::Emulation(NewEmulationError { name, message: error.to_display_string() }));
                Ok(None)
            }
        }
    }

    /// Runs one of Setup's readers of the selected components or tasks; the reader ends at the
    /// first field that fails, which is reported with its entry. The reader works on a copy of
    /// the wizard, whose lists Python reads before the first call of the script.
    fn read(&mut self, section: EntrySection) -> InnoResult<Option<Vec<String>>> {
        let snapshot = self.wizard.borrow().clone();
        let mut last: Option<(Option<usize>, EntryField)> = None;
        let result = {
            let host = &mut *self.host;
            let components = section == EntrySection::Components;
            let list = if components { &snapshot.components } else { &snapshot.tasks };
            let mut expand = |entry: &Rec, field: EntryField, text: &str| -> InnoResult<String> {
                let index = list.items.iter().position(|i| i.entry.as_ref().is_some_and(|e| std::ptr::eq(e, entry)));
                last = Some((index, field));
                host.expand(text, None)
            };
            if components {
                snapshot.selected_components(true, true, &mut expand)
            } else {
                snapshot.selected_tasks(true, true, true, &mut expand)
            }
        };
        let numbers = if section == EntrySection::Components { &self.component_items } else { &self.task_items };
        let number = last.and_then(|(index, field)| Some((numbers.get(&index?).copied(), field)));
        let location = move || -> InnoResult<Option<EntryLocation>> {
            match number {
                Some((Some(number), field)) => Ok(Some(EntryLocation { section, number, field: Some(field) })),
                _ => Err(InnoError::other("KeyError", "the entry of the item is not known")),
            }
        };
        self.guarded(ScriptErrorName::Entry(EntryParameter::Field), location, result)
    }

    /// Runs a call of the script whose errors Setup ignores; an error that ends the emulation is
    /// passed on.
    fn quietly<T>(&mut self, result: InnoResult<T>) -> InnoResult<Option<T>> {
        match within_python(result) {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.is_emulator_exception() => Err(error),
            Err(_) => Ok(None),
        }
    }

    /// Calls a `BeforeInstall` or `AfterInstall` function as Setup's `NotifyInstallEntry` does.
    fn notify(
        &mut self,
        parameter: EntryParameter,
        at: EntryLocation,
        text: Option<&str>,
        current: Option<CurrentFile>,
    ) -> InnoResult<()> {
        let Some(text) = text.filter(|t| !t.is_empty()) else { return Ok(()) };
        self.host.set_current_file(current);
        let result = {
            let mut calls = ScriptCalls { host: &mut *self.host, check: false };
            expressions::evaluate(text, &mut calls, expressions::INSTALL)
        };
        let outcome = self.guarded(ScriptErrorName::Entry(parameter), || Ok(Some(at)), result);
        self.host.set_current_file(None);
        outcome.map(|_| ())
    }

    fn evaluate_check(&mut self, text: &str) -> InnoResult<bool> {
        let mut calls = ScriptCalls { host: &mut *self.host, check: true };
        expressions::evaluate(text, &mut calls, expressions::CHECK)
    }

    /// Evaluates a `Check` parameter as Setup's `EvalCheck` does inside `ShouldProcessEntry`.
    fn check(&mut self, at: EntryLocation, text: &str) -> InnoResult<bool> {
        let result = self.evaluate_check(text);
        Ok(self.guarded(ScriptErrorName::Entry(EntryParameter::Check), || Ok(Some(at)), result)?.unwrap_or(false))
    }

    /// Evaluates a yes-or-no directive as Setup's `EvalDirectiveCheck` does.
    pub fn directive(&mut self, name: YesNoDirective, directive: &SetupDirective) -> InnoResult<bool> {
        if let Some(answer) = directive.answer {
            return Ok(answer);
        }
        let result = self.evaluate_check(&directive.expression);
        Ok(self.guarded(ScriptErrorName::YesNo(name), || Ok(None), result)?.unwrap_or(false))
    }

    fn should_process_entry(&mut self, at: EntryLocation, c: &Condition, selection: Option<&Selection>) -> InnoResult<bool> {
        let selection = selection.cloned().unwrap_or_else(|| self.selection.clone());
        self.should_process(
            at,
            c.components.as_deref(),
            c.tasks.as_deref(),
            c.languages.as_deref(),
            c.check.as_deref(),
            &selection,
        )
    }

    /// Setup's `ShouldProcessEntry`.
    fn should_process(
        &mut self,
        at: EntryLocation,
        components: Option<&str>,
        tasks: Option<&str>,
        languages: Option<&str>,
        check: Option<&str>,
        selection: &Selection,
    ) -> InnoResult<bool> {
        let given = |t: Option<&str>| t.is_some_and(|t| !t.is_empty());
        if !(given(components) || given(tasks) || given(languages) || given(check)) {
            return Ok(true);
        }
        let language = self.setup.language_name.clone();
        let mut tests: Vec<(EntryParameter, String, NameTest)> = Vec::new();
        for (parameter, expression, names) in [
            (EntryParameter::Components, components, &selection.components),
            (EntryParameter::Tasks, tasks, &selection.tasks),
        ] {
            if let (true, Some(names)) = (given(expression), names) {
                tests.push((parameter, expression.unwrap().to_string(), NameTest::Names(names.clone())));
            }
        }
        if given(languages) {
            tests.push((EntryParameter::Languages, languages.unwrap().to_string(), NameTest::Language(language)));
        }
        let mut processed = true;
        for (parameter, expression, test) in tests {
            let mut identifier = |name: &str| -> InnoResult<bool> {
                Ok(match &test {
                    NameTest::Names(names) => list_contains(names, name),
                    NameTest::Language(language) => same_text(language, name),
                })
            };
            let result = expressions::decide(&expression, &mut identifier, expressions::NAMES);
            match self.guarded(ScriptErrorName::Entry(parameter), || Ok(Some(at)), result)? {
                None => return Ok(false),
                Some(decided) => processed = processed && decided,
            }
        }
        if !processed || !given(check) {
            return Ok(processed);
        }
        self.check(at, check.unwrap())
    }

    /// Setup's `ShouldProcessFileEntry`.
    fn should_process_file(&mut self, loaded: &Loaded, selection: Option<&Selection>) -> InnoResult<bool> {
        let entry = &loaded.entry;
        if entry.flags("Flags") & file_flag("DontCopy") != 0 {
            return Ok(false);
        }
        let at = EntryLocation { section: EntrySection::Files, number: loaded.number, field: None };
        let current = self.current_file(loaded);
        self.host.set_current_file(Some(current));
        let result = self.should_process_entry(at, &condition(entry), selection);
        self.host.set_current_file(None);
        result
    }

    /// Setup's `ShouldProcessRunEntry`.
    fn should_process_run(&mut self, at: EntryLocation, entry: &Rec) -> InnoResult<bool> {
        let silent = self.config.wizard_silent;
        let flags = entry.flags("Flags");
        if silent && flags & run_flag("SkipIfSilent") != 0 {
            return Ok(false);
        }
        if !silent && flags & run_flag("SkipIfNotSilent") != 0 {
            return Ok(false);
        }
        self.should_process_entry(at, &condition(entry), None)
    }

    /// The walk of Setup over the levels of components or tasks.
    fn shown(
        &mut self,
        section: EntrySection,
        entries: &[Loaded],
        show: &mut dyn FnMut(&mut Self, EntryLocation, &Loaded) -> InnoResult<bool>,
    ) -> InnoResult<Vec<Loaded>> {
        let os = self.config.windows_os_version;
        let sp = self.config.windows_sp_version;
        let mut shown = Vec::new();
        let mut allowed: i128 = 0;
        let mut last: Option<Rec> = None;
        for loaded in entries {
            self.host.check_time()?;
            let entry = &loaded.entry;
            let level = entry.int("Level");
            if level <= allowed
                && installs_on(entry.rec("WindowsVersion"), os, sp)
                && show(self, EntryLocation { section, number: loaded.number, field: None }, loaded)?
            {
                allowed = level + 1;
                last = Some(entry.clone());
                shown.push(loaded.clone());
            } else if match &last {
                None => true,
                Some(l) => {
                    level != l.int("Level")
                        || !same_text(entry.str("Name").unwrap_or_default(), l.str("Name").unwrap_or_default())
                }
            } {
                allowed = allowed.min(level);
                last = None;
            }
        }
        Ok(shown)
    }

    /// Removes the types and components whose conditions fail, as Setup does right after
    /// `InitializeSetup`.
    fn load_types_and_components(&mut self) -> InnoResult<()> {
        let Some(entries) = self.entries_clone() else { return Ok(()) };
        let unselected = Selection { components: None, tasks: None };
        for loaded in &entries.types {
            let e = &loaded.entry;
            let at = EntryLocation { section: EntrySection::Types, number: loaded.number, field: None };
            if self.should_process(at, None, None, e.str("Languages"), e.str("Check"), &unselected)? {
                self.loaded_types.push(loaded.clone());
            }
        }
        self.wizard.borrow_mut().types = self.loaded_types.iter().map(|l| l.entry.clone()).collect();
        let mut show = |this: &mut Self, at: EntryLocation, loaded: &Loaded| -> InnoResult<bool> {
            let e = &loaded.entry;
            this.should_process(at, None, None, e.str("Languages"), e.str("Check"), &unselected)
        };
        self.loaded_components = self.shown(EntrySection::Components, &entries.components, &mut show)?;
        Ok(())
    }

    /// Setup expands the source of each external file without a given size to measure it; it
    /// ignores every error there.
    fn measure_external_files(&mut self) -> InnoResult<()> {
        let Some(entries) = self.entries_clone() else { return Ok(()) };
        for loaded in &entries.files {
            let e = &loaded.entry;
            let flags = e.flags("Flags");
            if !Self::external(e) || flags & file_flag("ExternalSizePreset") != 0 || flags & file_flag("Download") != 0 {
                continue;
            }
            let texts = if flags & file_flag("ExtractArchive") != 0 {
                vec![text_of(e, "Source"), text_of(e, "ExtractArchivePassword")]
            } else if e.int("Type") == 0 {
                vec![text_of(e, "Source")]
            } else {
                continue;
            };
            let mut result = Ok(());
            for text in texts.iter().flatten() {
                if text.is_empty() {
                    continue;
                }
                if let Err(error) = self.host.expand(text, None) {
                    result = Err(error);
                    break;
                }
            }
            self.quietly(result)?;
        }
        Ok(())
    }

    /// Setup's creation of the wizard.
    fn create_wizard(&mut self) -> InnoResult<()> {
        if self.entries.is_none() || !self.has_setup_info() {
            let mut w = self.wizard.borrow_mut();
            let (folder, group) = (w.stand_ins.folder.clone(), w.stand_ins.group.clone());
            w.dir_edit.set_text(&folder);
            w.group_edit.set_text(&group);
            w.user_info_name_edit.set_text("{sysuserinfoname}");
            w.user_info_org_edit.set_text("{sysuserinfoorg}");
            w.created = true;
            return Ok(());
        }
        self.text(TextDirective::AppId)?;
        if self.setup.user_info_page {
            for (id, directive) in TextBoxId::USER_INFO.into_iter().zip([
                TextDirective::DefaultUserInfoName,
                TextDirective::DefaultUserInfoOrg,
                TextDirective::DefaultUserInfoSerial,
            ]) {
                if let Some(text) = self.text(directive)? {
                    id.get_mut(&mut self.wizard.borrow_mut()).set_text(&text);
                }
            }
        }
        let create_app_dir = self.host.setup_info().is_some_and(|i| i.header.has_flag("CreateAppDir"));
        if create_app_dir {
            if let Some(text) = self.header_text(TextDirective::DefaultDirName) {
                if let Some(folder) = self.full_path(TextDirective::DefaultDirName, &text)? {
                    let folder = self.path_func()?.remove_backslash_unless_root(&folder);
                    self.wizard.borrow_mut().dir_edit.set_text(&folder);
                }
            }
        } else {
            let win = self.host.machine_folder("win")?;
            self.wizard.borrow_mut().dir_edit.set_text(&win);
        }
        let types = self.loaded_types.clone();
        for (index, loaded) in types.iter().enumerate() {
            self.describe_type(index, loaded)?;
        }
        {
            let mut w = self.wizard.borrow_mut();
            w.type_index = if w.types.is_empty() { -1 } else { 0 };
        }
        let components = self.loaded_components.clone();
        for loaded in &components {
            let e = &loaded.entry;
            let at = EntryLocation { section: EntrySection::Components, number: loaded.number, field: None };
            self.fields(at, vec![field(EntryField::Description, text_of(e, "Description"))])?;
            let flags = e.flags("Flags");
            let enabled = flags & SETUP_FLAGS.value("Fixed") as u64 == 0;
            let level = e.int("Level") as i64;
            let added = {
                let mut w = self.wizard.borrow_mut();
                if flags & SETUP_FLAGS.value("Exclusive") as u64 != 0 {
                    w.components.add_radio_button(level, false, enabled, e.clone())
                } else {
                    w.components.add_check_box(
                        level,
                        false,
                        enabled,
                        e.v("Used").truthy(),
                        flags & SETUP_FLAGS.value("DontInheritCheck") as u64 == 0,
                        e.clone(),
                    )
                }
            };
            match added {
                Ok(index) => {
                    self.component_items.insert(index, loaded.number);
                }
                Err(error) if error.is_delphi_exception() => {
                    return Err(InnoError::emulator(
                        EmulatorErrorKind::AbortEmulation,
                        format!("Setup cannot create its wizard: {}", self.setup.error_text(&error)),
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        {
            let mut w = self.wizard.borrow_mut();
            if let Some(first) = w.types.first() {
                let name = first.str("Name").unwrap_or_default().to_string();
                w.select_components_from_type(&name, false)?;
            }
        }
        if let Some(group) = self.text(TextDirective::DefaultGroupName)? {
            self.wizard.borrow_mut().group_edit.set_text(&group);
        }
        self.wizard.borrow_mut().created = true;
        Ok(())
    }

    /// The description of a type as Setup gives it when it creates the wizard.
    fn describe_type(&mut self, index: usize, loaded: &Loaded) -> InnoResult<()> {
        let e = &loaded.entry;
        let mut description = e.str("Description").map(String::from);
        let default = match e.int("SetupType") {
            1 => Some(SetupMessageName::FullInstallation),
            2 => Some(SetupMessageName::CompactInstallation),
            3 => Some(SetupMessageName::CustomInstallation),
            _ => None,
        };
        if let Some(default) = default {
            description = Some(self.setup.named_message(default));
        }
        self.wizard.borrow_mut().type_descriptions.insert(index, description.clone().unwrap_or_default());
        let at = EntryLocation { section: EntrySection::Types, number: loaded.number, field: None };
        self.fields(at, vec![field(EntryField::Description, description)])?;
        Ok(())
    }

    /// Builds the task list for the selected components as Setup's `CreateTaskButtons` does.
    fn create_task_list(&mut self) -> InnoResult<()> {
        let Some(entries) = self.entries_clone() else { return Ok(()) };
        let (selected, deselected, selection) = {
            let mut w = self.wizard.borrow_mut();
            let name = |e: &&Rec| e.str("Name").unwrap_or_default().to_string();
            let selected: Vec<String> = w.tasks.entries().iter().map(name).collect();
            let deselected: Vec<String> = w.tasks.unchecked_entries().iter().map(name).collect();
            let selection = Selection { components: w.selection().components, tasks: None };
            w.tasks.clear();
            (selected, deselected, selection)
        };
        self.task_items.clear();
        let mut group = String::new();
        let mut show = |this: &mut Self, at: EntryLocation, loaded: &Loaded| -> InnoResult<bool> {
            let e = &loaded.entry;
            if !this.should_process(at, e.str("Components"), None, e.str("Languages"), e.str("Check"), &selection)? {
                return Ok(false);
            }
            this.fields(at, vec![field(EntryField::Description, text_of(e, "Description"))])?;
            let mut description = String::new();
            let group_description = text_of(e, "GroupDescription");
            if nonempty(&group_description) {
                if let Some(texts) = this.fields(at, vec![field(EntryField::GroupDescription, group_description)])? {
                    description = texts[0].clone();
                }
            }
            let level = e.int("Level") as i64;
            let flags = e.flags("Flags");
            let mut w = this.wizard.borrow_mut();
            if level == 0 && description != group {
                w.tasks.add_group()?;
                group = description;
            }
            let checked = flags & SETUP_TASK_FLAGS.value("Unchecked") as u64 == 0;
            let index = if flags & SETUP_TASK_FLAGS.value("Exclusive") as u64 != 0 {
                w.tasks.add_radio_button(level, checked, true, e.clone())?
            } else {
                w.tasks.add_check_box(
                    level,
                    checked,
                    true,
                    e.v("Used").truthy(),
                    flags & SETUP_TASK_FLAGS.value("DontInheritCheck") as u64 == 0,
                    e.clone(),
                )?
            };
            drop(w);
            this.task_items.insert(index, loaded.number);
            Ok(true)
        };
        self.shown(EntrySection::Tasks, &entries.tasks, &mut show)?;
        self.wizard.borrow_mut().select_tasks(&selected, &deselected)
    }

    /// Setup's `UpdateReadyPage`.
    fn update_ready_page(&mut self) -> InnoResult<()> {
        let space = "      ";
        let line = "\r\n";
        let setup = self.setup.clone();
        let memo = |name: SetupMessageName, items: &[String]| -> String {
            let mut parts = vec![setup.named_message(name)];
            parts.extend(items.iter().map(|i| format!("{space}{i}")));
            parts.join(line)
        };
        let (mut user, mut folder, mut description, mut components, mut group, mut tasks) =
            (String::new(), String::new(), String::new(), String::new(), String::new(), String::new());
        if setup.user_info_page {
            let w = self.wizard.borrow();
            let organization = w.user_info_org_edit.text().to_string();
            let name = w.user_info_name_edit.text().to_string();
            user = if !organization.is_empty() {
                memo(SetupMessageName::ReadyMemoUserInfo, &[name, organization])
            } else {
                memo(SetupMessageName::ReadyMemoUserInfo, &[name])
            };
        }
        if setup.always_show_dir_on_ready_page || !setup.dir_page_disabled {
            let dir = self.wizard.borrow().dir_edit.text().to_string();
            folder = memo(SetupMessageName::ReadyMemoDir, &[dir]);
        }
        if self.entries.is_some() && !self.loaded_components.is_empty() {
            let (has_type, type_index, combo_known) = {
                let w = self.wizard.borrow();
                (w.setup_type().is_some(), w.type_index, w.types_combo.known)
            };
            if has_type {
                let number = self.loaded_types[type_index as usize].number;
                let at = EntryLocation { section: EntrySection::Types, number, field: Some(EntryField::Description) };
                let text = self.wizard.borrow().type_description(type_index as usize);
                let result = self.host.expand(&text, None);
                let text =
                    self.guarded(ScriptErrorName::Entry(EntryParameter::Field), || Ok(Some(at)), result)?.unwrap_or_default();
                description = memo(SetupMessageName::ReadyMemoType, &[text]);
            } else if !combo_known {
                description = memo(SetupMessageName::ReadyMemoType, &[String::new()]);
            }
            if let Some(selected) = self.read(EntrySection::Components)? {
                if !selected.is_empty() {
                    components = memo(SetupMessageName::ReadyMemoComponents, &selected);
                }
            }
        }
        let icons = self.entries.as_ref().is_none_or(|e| !e.icons.is_empty());
        if icons
            && !self.wizard.borrow().icons_off()
            && (setup.always_show_group_on_ready_page || !setup.group_page_disabled)
        {
            let text = self.wizard.borrow().group_edit.text().to_string();
            group = memo(SetupMessageName::ReadyMemoGroup, &[text]);
        }
        if let Some(selected) = self.read(EntrySection::Tasks)? {
            if !selected.is_empty() {
                tasks = memo(SetupMessageName::ReadyMemoTasks, &selected);
            }
        }
        let args: Vec<SetupArgument> = [space.to_string(), line.to_string(), user, folder, description, components, group, tasks]
            .into_iter()
            .map(SetupArgument::Str)
            .collect();
        self.event(SetupEvent::UpdateReadyMemo, &args)?;
        Ok(())
    }

    /// Setup's `EnumFiles` for the restart manager.
    fn scan_files(&mut self) -> InnoResult<()> {
        let Some(entries) = self.entries_clone() else { return Ok(()) };
        let selection = self.selection.clone();
        for loaded in &entries.files {
            let e = &loaded.entry;
            if e.int("Type") != 0 {
                continue;
            }
            if !self.should_process_file(loaded, Some(&selection))? {
                continue;
            }
            let at = EntryLocation { section: EntrySection::Files, number: loaded.number, field: None };
            let (source, destination, flags) = self.view(loaded);
            if !Self::external(e) || flags & file_flag("Download") != 0 {
                if self.fields(at, vec![field(EntryField::DestName, destination)])?.is_none() {
                    return Ok(());
                }
                continue;
            }
            let Some(texts) = self.fields(at, vec![field(EntryField::Source, source)])? else { return Ok(()) };
            if self.existing_sources(at, e, &texts[0], destination, flags, false)?.is_none() {
                return Ok(());
            }
        }
        for loaded in &entries.install_delete {
            let at = EntryLocation { section: EntrySection::InstallDelete, number: loaded.number, field: None };
            if !self.should_process_entry(at, &condition(&loaded.entry), Some(&selection))? {
                continue;
            }
            if self.fields(at, vec![field(EntryField::Name, text_of(&loaded.entry, "Name"))])?.is_none() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Setup's `DownloadArchivesToExtract`.
    fn download_archives(&mut self) -> InnoResult<()> {
        let Some(entries) = self.entries_clone() else { return Ok(()) };
        let mut selection = self.selection.clone();
        if self.setup.download_tests_components_as_tasks()? {
            selection = Selection { components: selection.components.clone(), tasks: selection.components };
        }
        let mut downloads: Vec<Loaded> = Vec::new();
        for loaded in &entries.files {
            let e = &loaded.entry;
            let flags = e.flags("Flags");
            if flags & file_flag("Download") == 0 || flags & file_flag("ExtractArchive") == 0 {
                continue;
            }
            if !self.should_process_file(loaded, Some(&selection))? {
                continue;
            }
            let at = EntryLocation { section: EntrySection::Files, number: loaded.number, field: None };
            let mut fields = vec![
                field(EntryField::Source, text_of(e, "Source")),
                field(EntryField::DownloadUserName, text_of(e, "DownloadUserName")),
                field(EntryField::DownloadPassword, text_of(e, "DownloadPassword")),
            ];
            if issig(e) {
                fields.push(field(EntryField::DownloadISSigSource, text_of(e, "DownloadISSigSource")));
            }
            if self.fields(at, fields)?.is_none() {
                return Ok(());
            }
            downloads.push(loaded.clone());
        }
        for loaded in downloads {
            let destination = text_of(&loaded.entry, "Destination").unwrap_or_default();
            let archive = format!(
                "{}\\_isetup{}.tmp\\{}",
                self.host.temporary_directory(),
                loaded.number,
                nt_basename(&destination)
            );
            self.host.installed().add_file(&archive)?;
            self.downloaded.insert(loaded.number, archive);
        }
        Ok(())
    }

    /// The functions of the script that handle the given event (cached).
    pub fn implementations(&mut self, event: SetupEvent) -> Vec<ScriptFunction> {
        if let Some(functions) = self.cache.get(&event) {
            return functions.clone();
        }
        let functions = implementations(&*self.host, event);
        self.cache.insert(event, functions.clone());
        functions
    }

    /// Runs the functions of the script that handle the given setup event.
    pub fn event(&mut self, event: SetupEvent, args: &[SetupArgument]) -> InnoResult<SetupValue> {
        let functions = self.implementations(event);
        run_event(self.host, &functions, event, args, false)
    }

    /// Runs the function of the script that handles the given event of a page that the script
    /// created, passing the page. `None` when the page has no such function or on a script error.
    pub fn page_event(&mut self, page: i64, event: PageEvent) -> InnoResult<Option<SetupValue>> {
        let function = {
            let w = self.wizard.borrow();
            let Some(known) = w.page_objects.get(&page) else { return Ok(None) };
            let Some(&function) = known.handlers.get(&event) else { return Ok(None) };
            function
        };
        let args = [SetupArgument::PageObject(page)];
        match self.host.call_from_setup(function, &args, &page_call(event)) {
            Ok(value) => Ok(Some(value)),
            Err(error) if is_ifps_exception(&error) => {
                self.host.report(SetupReport::Script {
                    name: ScriptErrorName::Page(event),
                    args: args.to_vec(),
                    message: error.message(),
                    entry: None,
                });
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

fn issig(entry: &Rec) -> bool {
    // SetupFileVerificationType.ISSig
    entry.rec("Verification").is_some_and(|v| v.int("Type") == 2)
}
