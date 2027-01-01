//! Port of `refinery.lib.inno.installation`: Inno Setup's procedure as the emulator runs it: the
//! walk of the wizard when the user clicks Next on every page, the events that Setup sends to the
//! script, the entries that Setup loads and processes, and the installation itself.
//!
//! The Python procedure is a generator that yields what the emulator yields while it runs the
//! script, plus its own `NewScriptError` and `NewEmulationError` events. Following the design of
//! `constants`, `expressions` and `wizard`, the port calls the emulator synchronously through the
//! [`ScriptHost`] trait (the Python `ScriptHost` protocol): `yield from host.call(...)` becomes a
//! method call that runs the script inside, and the events of the procedure go to
//! [`ScriptHost::report`]. Python's `Generator[..., T]` results become `InnoResult<T>`.
//!
//! Differences in representation:
//! - A function of the script is a [`ScriptFunction`], its index in `IFPSFile::functions`.
//! - Entries are the dynamic records of `crate::inno::archive::value::Rec`; a [`Loaded`] entry holds
//!   a clone with its number. Python keys components and tasks by `id(entry)`; the port keeps the
//!   number of each item of the wizard's lists.
//! - The values that Setup passes to the script are [`SetupArgument`]s, the results it takes are
//!   [`SetupValue`]s; a text box of the wizard is named by a [`TextBoxId`].
//! - `NewScriptError` is reported as [`SetupReport::Script`] with structured arguments;
//!   [`SetupReport::args_repr`] gives the Python `repr` of the argument tuple.

#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case)]

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;
use std::rc::Rc;
use std::sync::LazyLock;

use crate::inno::archive::records::TSetup;
use crate::inno::archive::value::{Rec, V};
use crate::inno::config::IFPSEmulatorConfig;
use crate::inno::constants::Custom;
use crate::inno::emulation::{str_enum, EntryLocation, EntryParameter, InnoError, InnoResult, NewEmulationError, SetupEvent};
use crate::inno::expressions::Parameter;
use crate::inno::host::{HostSetup, YesNoDirective};
use crate::inno::ifps::IFPSFile;
use crate::inno::pathfunc::full_path_name;
use crate::inno::symbols::IFPSSignature;
pub use crate::inno::wizard::ScriptFunction;
use crate::inno::wizard::{ControlEvent, PageEvent, PageID, TextBox, WizardForm};

/// An IFPS enumeration that classifies different setup steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TSetupStep {
    ssPreInstall = 0,
    ssInstall = 1,
    ssPostInstall = 2,
    ssDone = 3,
}

impl TSetupStep {
    pub fn name(self) -> &'static str {
        match self {
            TSetupStep::ssPreInstall => "ssPreInstall",
            TSetupStep::ssInstall => "ssInstall",
            TSetupStep::ssPostInstall => "ssPostInstall",
            TSetupStep::ssDone => "ssDone",
        }
    }
}

/// The types of the values that Setup passes to the functions of the script and of the results
/// that it takes from them, by their names in Inno Setup's declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArgumentKind {
    String,
    Integer,
    Boolean,
    Step,
    Page,
    Object,
}

impl ArgumentKind {
    /// The name of the Python member.
    pub fn name(self) -> &'static str {
        match self {
            ArgumentKind::String => "String",
            ArgumentKind::Integer => "Integer",
            ArgumentKind::Boolean => "Boolean",
            ArgumentKind::Step => "Step",
            ArgumentKind::Page => "Page",
            ArgumentKind::Object => "Object",
        }
    }

    /// The value of the Python member.
    pub fn value(self) -> &'static str {
        match self {
            ArgumentKind::String => "string",
            ArgumentKind::Integer => "integer",
            ArgumentKind::Boolean => "boolean",
            ArgumentKind::Step => "tsetupstep",
            ArgumentKind::Page => "twizardpage",
            ArgumentKind::Object => "tobject",
        }
    }

    /// `ArgumentKind(value)`.
    pub fn from_value(value: &str) -> Option<ArgumentKind> {
        [
            ArgumentKind::String,
            ArgumentKind::Integer,
            ArgumentKind::Boolean,
            ArgumentKind::Step,
            ArgumentKind::Page,
            ArgumentKind::Object,
        ]
        .into_iter()
        .find(|k| k.value() == value)
    }
}

/// The declaration that Setup expects of a function of the script that it calls: the type of each
/// parameter and whether it is passed by value, and the type of the result.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SetupCall {
    pub parameters: Vec<(ArgumentKind, bool)>,
    pub result: Option<ArgumentKind>,
}

impl SetupCall {
    pub fn new(parameters: &[(ArgumentKind, bool)], result: Option<ArgumentKind>) -> SetupCall {
        SetupCall { parameters: parameters.to_vec(), result }
    }

    /// `SetupCall.of(signature)`.
    pub fn of(signature: &IFPSSignature) -> InnoResult<SetupCall> {
        let kind = |name: Option<&str>| -> InnoResult<ArgumentKind> {
            let Some(name) = name else {
                return Err(InnoError::other(
                    "ValueError",
                    format!("The declaration of {} has a value without a type.", signature.name),
                ));
            };
            let name = name.to_lowercase();
            if name == "longint" {
                return Ok(ArgumentKind::Integer);
            }
            ArgumentKind::from_value(&name).ok_or_else(|| {
                InnoError::other("ValueError", format!("{} is not a valid ArgumentKind", crate::value::str_repr(&name)))
            })
        };
        let mut parameters = Vec::new();
        for p in signature.parameters {
            parameters.push((kind(p.type_)?, p.const_));
        }
        let result = if signature.void { None } else { Some(kind(signature.return_type)?) };
        Ok(SetupCall { parameters, result })
    }

    /// The call of a function that an entry names, with the values that the entry gives.
    pub fn of_parameters(arguments: &[Parameter], result: Option<ArgumentKind>) -> SetupCall {
        let parameters = arguments
            .iter()
            .map(|a| match a {
                Parameter::Bool(_) => (ArgumentKind::Boolean, true),
                Parameter::Int(_) => (ArgumentKind::Integer, true),
                Parameter::Str(_) => (ArgumentKind::String, true),
            })
            .collect();
        SetupCall { parameters, result }
    }
}

impl fmt::Display for SetupCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parameters: Vec<String> = self
            .parameters
            .iter()
            .map(|(kind, by_value)| format!("{}{}", if *by_value { "" } else { "var " }, kind.name()))
            .collect();
        write!(f, "({})", parameters.join(", "))?;
        if let Some(result) = self.result {
            write!(f, ": {}", result.name())?;
        }
        Ok(())
    }
}

/// The call of the function that a code constant names.
pub static CODE_CONSTANT: LazyLock<SetupCall> =
    LazyLock::new(|| SetupCall::new(&[(ArgumentKind::String, true)], Some(ArgumentKind::String)));

/// `_EVENT_CALLS[event]`: the call of the functions that handle a setup event.
pub fn event_call(event: SetupEvent) -> InnoResult<SetupCall> {
    match crate::inno::symbols::ifps_events().get(event.value()) {
        Some(signature) => SetupCall::of(signature),
        None => Err(InnoError::other("KeyError", crate::value::str_repr(event.value()))),
    }
}

/// `_PAGE_CALLS[event]`: the call of the function that handles an event of a page.
pub fn page_call(event: PageEvent) -> SetupCall {
    use ArgumentKind::*;
    match event {
        PageEvent::OnActivate => SetupCall::new(&[(Page, true)], None),
        PageEvent::OnShouldSkipPage | PageEvent::OnNextButtonClick | PageEvent::OnBackButtonClick => {
            SetupCall::new(&[(Page, true)], Some(Boolean))
        }
        PageEvent::OnCancelButtonClick => SetupCall::new(&[(Page, true), (Boolean, false), (Boolean, false)], None),
    }
}

/// The names that `CurrentFilename` and `CurrentSourceFilename` give in a function of a file
/// entry: the destination and the source as the entry holds them, without expanding them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentFile {
    pub destination: String,
    pub source: String,
}

/// The current folder of the emulated Setup process, a full path; clones share the folder.
#[derive(Clone, Debug, Default)]
pub struct CurrentFolder(Rc<RefCell<String>>);

impl CurrentFolder {
    pub fn new(path: &str) -> CurrentFolder {
        CurrentFolder(Rc::new(RefCell::new(path.to_string())))
    }

    pub fn path(&self) -> String {
        self.0.borrow().clone()
    }

    pub fn set_path(&self, path: &str) {
        *self.0.borrow_mut() = path.to_string();
    }
}

/// `ntpath.splitroot` (Python 3.13).
fn splitroot(p: &str) -> (&str, &str, &str) {
    let normp = p.replace('/', "\\");
    let nb = normp.as_bytes();
    if nb.first() == Some(&b'\\') {
        if nb.get(1) == Some(&b'\\') {
            let start = if nb.len() >= 8 && nb[..8].eq_ignore_ascii_case(b"\\\\?\\UNC\\") { 8 } else { 2 };
            let find = |from: usize| nb.iter().skip(from).position(|&b| b == b'\\').map(|k| k + from);
            let Some(index) = find(start) else { return (p, "", "") };
            let Some(index2) = find(index + 1) else { return (p, "", "") };
            return (&p[..index2], &p[index2..index2 + 1], &p[index2 + 1..]);
        }
        return ("", &p[..1], &p[1..]);
    }
    if nb.get(1) == Some(&b':') {
        if nb.get(2) == Some(&b'\\') {
            return (&p[..2], &p[2..3], &p[3..]);
        }
        return (&p[..2], "", &p[2..]);
    }
    ("", "", p)
}

fn is_sep(b: u8) -> bool {
    b == b'\\' || b == b'/'
}

/// `ntpath.split`.
pub(crate) fn nt_split(p: &str) -> (String, String) {
    let (drive, root, rest) = splitroot(p);
    let bytes = rest.as_bytes();
    let mut i = bytes.len();
    while i > 0 && !is_sep(bytes[i - 1]) {
        i -= 1;
    }
    let head = rest[..i].trim_end_matches(['\\', '/']);
    (format!("{drive}{root}{head}"), rest[i..].to_string())
}

/// `ntpath.dirname`.
pub(crate) fn nt_dirname(p: &str) -> String {
    nt_split(p).0
}

/// `ntpath.basename`.
pub(crate) fn nt_basename(p: &str) -> String {
    nt_split(p).1
}

/// `ntpath.normcase` on Windows: `LCMapStringEx(LCMAP_LOWERCASE)` after replacing slashes, which
/// maps each character to one character.
fn nt_normcase(p: &str) -> String {
    p.chars()
        .map(|c| {
            if c == '/' {
                return '\\';
            }
            let mut lower = c.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(l), None) => l,
                _ => c,
            }
        })
        .collect()
}

/// `fnmatch`-like match of `*` and `?` over characters; every other character stands for itself.
fn wildcard_match(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut n) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) && pattern[p] != '*' {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, n));
            p += 1;
        } else if let Some((sp, sn)) = star {
            p = sp + 1;
            n = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// The files and directories that the emulated installation created. The emulated machine has no
/// others: a path exists when the installation created it or a directory below it. Paths are
/// compared as Windows compares them: by their full path in the current folder, without case.
#[derive(Clone, Debug)]
pub struct InstalledPaths {
    folder: CurrentFolder,
    files: HashSet<String>,
    directories: HashSet<String>,
}

impl InstalledPaths {
    pub fn new(folder: CurrentFolder) -> InstalledPaths {
        InstalledPaths { folder, files: HashSet::new(), directories: HashSet::new() }
    }

    fn key(&self, path: &str) -> InnoResult<String> {
        let full = full_path_name(path, &self.folder.path())?.unwrap_or_else(|| path.to_string());
        Ok(nt_normcase(&full).trim_end_matches('\\').to_string())
    }

    pub fn add_file(&mut self, path: &str) -> InnoResult<()> {
        let key = self.key(path)?;
        self.add_parents(&key);
        self.files.insert(key);
        Ok(())
    }

    pub fn add_directory(&mut self, path: &str) -> InnoResult<()> {
        let key = self.key(path)?;
        self.add_parents(&key);
        self.directories.insert(key);
        Ok(())
    }

    fn add_parents(&mut self, key: &str) {
        let mut key = key.to_string();
        loop {
            let parent = nt_dirname(&key);
            if parent.is_empty() || parent == key {
                break;
            }
            self.directories.insert(parent.trim_end_matches('\\').to_string());
            key = parent;
        }
    }

    pub fn remove(&mut self, path: &str) -> InnoResult<()> {
        let key = self.key(path)?;
        self.files.remove(&key);
        Ok(())
    }

    pub fn file_exists(&self, path: &str) -> InnoResult<bool> {
        Ok(self.files.contains(&self.key(path)?))
    }

    pub fn directory_exists(&self, path: &str) -> InnoResult<bool> {
        Ok(self.directories.contains(&self.key(path)?))
    }

    pub fn exists(&self, path: &str) -> InnoResult<bool> {
        let key = self.key(path)?;
        Ok(self.files.contains(&key) || self.directories.contains(&key))
    }

    /// The files in the directory of the pattern whose names match its last part, with `*` and `?`
    /// as wildcards, as `FindFirstFile` matches them; every other character stands for itself.
    pub fn files_matching(&self, pattern: &str) -> InnoResult<Vec<String>> {
        let (directory, name) = nt_split(&self.key(pattern)?);
        let wildcard: Vec<char> = name.chars().collect();
        let mut found: Vec<String> = self
            .files
            .iter()
            .filter(|f| {
                nt_dirname(f) == directory && wildcard_match(&wildcard, &nt_basename(f).chars().collect::<Vec<_>>())
            })
            .cloned()
            .collect();
        found.sort();
        Ok(found)
    }

    /// All files, sorted (for traces).
    pub fn sorted_files(&self) -> Vec<String> {
        let mut v: Vec<String> = self.files.iter().cloned().collect();
        v.sort();
        v
    }

    /// All directories, sorted (for traces).
    pub fn sorted_directories(&self) -> Vec<String> {
        let mut v: Vec<String> = self.directories.iter().cloned().collect();
        v.sort();
        v
    }
}

/// An entry as Setup loads it, with its number in its section of the installer.
#[derive(Clone)]
pub struct Loaded {
    pub number: usize,
    pub entry: Rec,
}

fn ver(record: Option<&Rec>) -> (i64, i64, i64) {
    match record.map(|r| r.v("NT")) {
        Some(V::Ver { major, minor, build }) => (*major as i64, *minor as i64, *build as i64),
        _ => (0, 0, 0),
    }
}

/// Setup's `InstallOnThisVersion` for the emulated Windows: whether an entry with the given range
/// of Windows versions (a `WinVerRange` record) is for it.
pub fn installs_on(versions: Option<&Rec>, os_version: (u32, u32, u32), service_pack: (u32, u32)) -> bool {
    let (major, minor, build) = (os_version.0 as i64, os_version.1 as i64, os_version.2 as i64);
    let version = major << 24 | minor << 16 | build;
    let pack = (service_pack.0 as i64) << 8 | service_pack.1 as i64;
    let low = versions.and_then(|v| v.rec("Min"));
    let high = versions.and_then(|v| v.rec("Max"));
    let sp = |r: Option<&Rec>| -> i64 {
        r.map(|r| (r.int("ServicePackMajor") as i64) << 8 | r.int("ServicePackMinor") as i64).unwrap_or(0)
    };
    let (a, b, c) = ver(low);
    let minimum = a << 24 | b << 16 | c;
    if minimum == 0 || version < minimum {
        return false;
    }
    if version >> 16 == minimum >> 16 && pack < sp(low) {
        return false;
    }
    let (a, b, c) = ver(high);
    let below = a << 24 | b << 16 | c;
    if below != 0 {
        let below_pack = sp(high);
        let compared = if below & 0xFFFF != 0 { version } else { version & 0xFFFF0000 };
        if compared > below || compared == below && below_pack == 0 {
            return false;
        }
        if version >> 16 == below >> 16 && below_pack != 0 && pack >= below_pack {
            return false;
        }
    }
    true
}

/// The entries of an installer as Setup loads them on the emulated Windows, each with its number in
/// the installer. Setup drops an entry for another version of Windows when it reads it, except
/// for components and tasks, whose versions it tests in the walk over their levels.
#[derive(Clone)]
pub struct SetupEntries {
    pub types: Vec<Loaded>,
    pub components: Vec<Loaded>,
    pub tasks: Vec<Loaded>,
    pub directories: Vec<Loaded>,
    pub files: Vec<Loaded>,
    pub icons: Vec<Loaded>,
    pub ini: Vec<Loaded>,
    pub registry: Vec<Loaded>,
    pub install_delete: Vec<Loaded>,
    pub uninstall_delete: Vec<Loaded>,
    pub run: Vec<Loaded>,
    pub uninstall_run: Vec<Loaded>,
}

impl SetupEntries {
    pub fn of(setup_info: &TSetup, os_version: (u32, u32, u32), service_pack: (u32, u32)) -> SetupEntries {
        let load = |entries: &[Rec]| -> Vec<Loaded> {
            entries
                .iter()
                .enumerate()
                .filter(|(_, e)| installs_on(e.rec("WindowsVersion"), os_version, service_pack))
                .map(|(number, e)| Loaded { number, entry: e.clone() })
                .collect()
        };
        let whole = |entries: &[Rec]| -> Vec<Loaded> {
            entries.iter().enumerate().map(|(number, e)| Loaded { number, entry: e.clone() }).collect()
        };
        SetupEntries {
            types: load(&setup_info.types),
            components: whole(&setup_info.components),
            tasks: whole(&setup_info.tasks),
            directories: load(&setup_info.directories),
            files: load(&setup_info.files),
            icons: load(&setup_info.icons),
            ini: load(&setup_info.ini_entries),
            registry: load(&setup_info.registry_entries),
            install_delete: load(&setup_info.delete_entries),
            uninstall_delete: load(&setup_info.uninstall_delete_entries),
            run: load(&setup_info.run_entries),
            uninstall_run: load(&setup_info.uninstall_run_entries),
        }
    }
}

str_enum!(
    /// The directives of the setup header whose texts Setup expands, by their names in the script
    /// of the installer.
    TextDirective {
        AppName, AppVerName, AppVersion, AppCopyright, AppMutex, SetupMutex, AppId, DefaultUserInfoName,
        DefaultUserInfoOrg, DefaultUserInfoSerial, DefaultDirName, DefaultGroupName, UninstallFilesDir,
        UninstallDisplayName, UninstallDisplayIcon, AppPublisher, AppPublisherURL, AppSupportPhone, AppSupportURL,
        AppUpdatesURL, AppReadmeFile, AppContact, AppComments, AppModifyPath,
    }
);

impl TextDirective {
    /// `_TEXT_DIRECTIVE_FIELDS[directive]`: the field of the setup header that holds the text.
    pub fn field(self) -> &'static str {
        use TextDirective::*;
        match self {
            AppName => "AppName",
            AppVerName => "AppVersionedName",
            AppVersion => "AppVersion",
            AppCopyright => "AppCopyright",
            AppMutex => "AppMutex",
            SetupMutex => "SetupMutex",
            AppId => "AppId",
            DefaultUserInfoName => "DefaultUsername",
            DefaultUserInfoOrg => "DefaultOrganisation",
            DefaultUserInfoSerial => "DefaultSerial",
            DefaultDirName => "DefaultDirName",
            DefaultGroupName => "DefaultGroupName",
            UninstallFilesDir => "UninstallFilesDir",
            UninstallDisplayName => "UninstallName",
            UninstallDisplayIcon => "UninstallIcon",
            AppPublisher => "AppPublisher",
            AppPublisherURL => "AppPublisherUrl",
            AppSupportPhone => "AppSupportPhone",
            AppSupportURL => "AppSupportUrl",
            AppUpdatesURL => "AppUpdatesUrl",
            AppReadmeFile => "AppReadmeFile",
            AppContact => "AppContact",
            AppComments => "AppComment",
            AppModifyPath => "AppModifyPath",
        }
    }

    /// `SetupHeader.text(directive)`: `None` when the version of the installer does not have it.
    pub fn text(self, setup_info: &TSetup) -> Option<String> {
        setup_info.header.rec.str(self.field()).map(String::from)
    }
}

/// A text box of the wizard that Setup writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TextBoxId {
    Password,
    DirEdit,
    GroupEdit,
    UserInfoName,
    UserInfoOrg,
    UserInfoSerial,
}

impl TextBoxId {
    pub fn get(self, wizard: &WizardForm) -> &TextBox {
        match self {
            TextBoxId::Password => &wizard.password_box,
            TextBoxId::DirEdit => &wizard.dir_edit,
            TextBoxId::GroupEdit => &wizard.group_edit,
            TextBoxId::UserInfoName => &wizard.user_info_name_edit,
            TextBoxId::UserInfoOrg => &wizard.user_info_org_edit,
            TextBoxId::UserInfoSerial => &wizard.user_info_serial_edit,
        }
    }

    pub fn get_mut(self, wizard: &mut WizardForm) -> &mut TextBox {
        match self {
            TextBoxId::Password => &mut wizard.password_box,
            TextBoxId::DirEdit => &mut wizard.dir_edit,
            TextBoxId::GroupEdit => &mut wizard.group_edit,
            TextBoxId::UserInfoName => &mut wizard.user_info_name_edit,
            TextBoxId::UserInfoOrg => &mut wizard.user_info_org_edit,
            TextBoxId::UserInfoSerial => &mut wizard.user_info_serial_edit,
        }
    }

    /// `WizardForm.user_info_boxes`.
    pub const USER_INFO: [TextBoxId; 3] = [TextBoxId::UserInfoName, TextBoxId::UserInfoOrg, TextBoxId::UserInfoSerial];
}

/// A value that Setup passes to a function of the script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupArgument {
    Str(String),
    Int(i64),
    Bool(bool),
    Step(TSetupStep),
    /// The ID of a page, an integer for the script (Python passes a `PageID` member for the
    /// standard pages).
    Page(i64),
    /// The `TWizardPage` object of the page with the given ID.
    PageObject(i64),
    /// A text box of the wizard.
    TextBox(TextBoxId),
}

impl From<&Parameter> for SetupArgument {
    fn from(p: &Parameter) -> SetupArgument {
        match p {
            Parameter::Str(s) => SetupArgument::Str(s.clone()),
            Parameter::Int(i) => SetupArgument::Int(*i),
            Parameter::Bool(b) => SetupArgument::Bool(*b),
        }
    }
}

impl SetupArgument {
    /// Python's `repr` of the value that the reference passes.
    pub fn repr(&self, wizard: Option<&WizardForm>) -> String {
        match self {
            SetupArgument::Str(s) => crate::value::str_repr(s),
            SetupArgument::Int(i) => i.to_string(),
            SetupArgument::Bool(b) => if *b { "True" } else { "False" }.into(),
            SetupArgument::Step(s) => format!("<TSetupStep.{}: {}>", s.name(), *s as i64),
            SetupArgument::Page(id) => match PageID::from_id(*id) {
                Some(page) => format!("<PageID.{page:?}: {id}>"),
                None => id.to_string(),
            },
            SetupArgument::PageObject(id) => format!("WizardPage({id})"),
            SetupArgument::TextBox(id) => match wizard {
                Some(w) => id.get(w).name.clone(),
                None => format!("{id:?}"),
            },
        }
    }
}

/// A result that Setup takes from a function of the script: `None`, a Boolean, an integer or a text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupValue {
    Nothing,
    Bool(bool),
    Int(i64),
    Str(String),
}

impl SetupValue {
    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            SetupValue::Nothing => false,
            SetupValue::Bool(b) => *b,
            SetupValue::Int(i) => *i != 0,
            SetupValue::Str(s) => !s.is_empty(),
        }
    }
}

/// The `name` of a `NewScriptError`: the event, the parameter of the entry, or the directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScriptErrorName {
    Setup(SetupEvent),
    Page(PageEvent),
    Control(ControlEvent),
    Entry(EntryParameter),
    YesNo(YesNoDirective),
    Text(TextDirective),
}

impl fmt::Display for ScriptErrorName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScriptErrorName::Setup(e) => f.write_str(e.value()),
            ScriptErrorName::Page(e) => f.write_str(e.value()),
            ScriptErrorName::Control(e) => f.write_str(e.value()),
            ScriptErrorName::Entry(e) => f.write_str(e.value()),
            ScriptErrorName::YesNo(e) => f.write_str(e.value()),
            ScriptErrorName::Text(e) => f.write_str(e.value()),
        }
    }
}

/// The events that Setup's procedure itself yields.
#[derive(Clone, Debug, PartialEq)]
pub enum SetupReport {
    /// `NewScriptError(name, args, message, entry)`.
    Script { name: ScriptErrorName, args: Vec<SetupArgument>, message: String, entry: Option<EntryLocation> },
    /// `NewEmulationError(name, message)`.
    Emulation(NewEmulationError),
}

impl SetupReport {
    /// Python's `repr` of the tuple of the arguments of a `NewScriptError`.
    pub fn args_repr(&self, wizard: Option<&WizardForm>) -> String {
        let SetupReport::Script { args, .. } = self else { return "()".into() };
        let items: Vec<String> = args.iter().map(|a| a.repr(wizard)).collect();
        match items.len() {
            0 => "()".into(),
            1 => format!("({},)", items[0]),
            _ => format!("({})", items.join(", ")),
        }
    }

    /// `str(event)`.
    pub fn text(&self, wizard: Option<&WizardForm>) -> String {
        match self {
            SetupReport::Script { name, message, entry: Some(entry), .. } => {
                format!("script error in {name} of {entry}: {message}")
            }
            SetupReport::Script { name, message, entry: None, .. } => {
                format!("script error in {name}{}: {message}", self.args_repr(wizard))
            }
            SetupReport::Emulation(e) => e.to_string(),
        }
    }
}

/// `isinstance(error, IFPSException)`.
pub fn is_ifps_exception(error: &InnoError) -> bool {
    error.class_name() == "IFPSException"
}

/// What Setup's procedure needs of the emulator that runs the script (Python: the `ScriptHost`
/// protocol).
pub trait ScriptHost {
    fn setup(&self) -> &HostSetup;
    /// `host.setup.setup_info`: the setup header and entries; `None` for a script without its
    /// installer.
    fn setup_info(&self) -> Option<&TSetup>;
    fn config(&self) -> &IFPSEmulatorConfig;
    fn ifps(&self) -> &IFPSFile;
    /// `host.symbols.get(name)`: the function of the script with the given name, without case.
    fn symbol(&self, name: &str) -> Option<ScriptFunction>;
    /// The wizard form, shared with the constants of the emulator.
    fn wizard_form(&self) -> Rc<RefCell<WizardForm>>;
    fn installed(&mut self) -> &mut InstalledPaths;
    fn current_folder(&self) -> CurrentFolder;
    /// `host.current_file = file`.
    fn set_current_file(&mut self, file: Option<CurrentFile>);
    fn call_from_setup(&mut self, function: ScriptFunction, arguments: &[SetupArgument], call: &SetupCall)
        -> InnoResult<SetupValue>;
    fn call_by_name(&mut self, name: &str, arguments: &[SetupArgument], call: &SetupCall) -> InnoResult<SetupValue>;
    fn expand(&mut self, text: &str, custom: Option<&Custom>) -> InnoResult<String>;
    fn check_time(&mut self) -> InnoResult<()>;
    fn registry_key_exists(&mut self, key: &str) -> InnoResult<bool>;
    /// Runs the handler of a text box whose text changed.
    fn text_changed(&mut self, text_box: TextBoxId) -> InnoResult<()>;
    /// `host.machine_folders[name]`.
    fn machine_folder(&self, name: &str) -> InnoResult<String>;
    fn temporary_directory(&self) -> String;
    /// Receives an event that Setup's procedure yields.
    fn report(&mut self, event: SetupReport);
}

mod run;

pub use run::{check_serial_ok, implementations, run_event, user_info_edit_change, Installation};
