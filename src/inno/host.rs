//! Port of `refinery.lib.inno.host`: what Setup decides on its own from its installer and the
//! configuration ([`HostSetup`]), and the values of its constants on the emulated machine
//! ([`SetupConstants`]). Neither needs the script.
//!
//! `HostSetup` keeps what it needs of the setup header (the messages of the active language and
//! the custom messages) instead of a reference to `TSetup`; a caller that needs the entries keeps
//! the archive. `SetupConstants` shares the wizard form with the emulator through
//! `Rc<RefCell<WizardForm>>`.

#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case)]

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::inno::archive::records::{SetupMessages, TSetup, MESSAGE_LISTS};
use crate::inno::archive::value::V;
use crate::inno::archive::version::InnoVersion;
use crate::inno::archive::InnoArchive;
use crate::inno::config::IFPSEmulatorConfig;
use crate::inno::constants::{self, CodeRunner, ConstantHost, Custom};
use crate::inno::delphi::numbers::FormatSettings;
use crate::inno::delphi::runtime::{Platform, Runtime};
use crate::inno::delphi::x87;
use crate::inno::emulation::{str_enum, InnoError, InnoResult};
use crate::inno::expressions;
use crate::inno::pathfunc::PathFunc;
use crate::inno::release::SetupRelease;
use crate::inno::wizard::{same_text, WizardForm};

str_enum!(
    /// The messages that Setup uses by name where the emulator follows it.
    SetupMessageName {
        ButtonBack, ButtonNext, FullInstallation, CompactInstallation, CustomInstallation, ReadyMemoComponents,
        ReadyMemoDir, ReadyMemoGroup, ReadyMemoTasks, ReadyMemoType, ReadyMemoUserInfo, ErrorInternal2,
    }
);

str_enum!(
    /// The yes-or-no directives of the setup header.
    YesNoDirective { Uninstallable, CreateUninstallRegKey, ChangesEnvironment, ChangesAssociations }
);

pub use crate::inno::archive::records::SetupDirective;

fn directive(answer: bool) -> SetupDirective {
    SetupDirective { answer: Some(answer), expression: String::new() }
}

/// A custom message of the setup: its name, the raw index of its language (-1 for all), and its
/// value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomMessage {
    pub name: String,
    pub language: i64,
    pub value: String,
}

/// What Setup decides on its own, read once from the setup header and the configuration.
#[derive(Clone)]
pub struct HostSetup {
    pub version: Option<InnoVersion>,
    pub release: SetupRelease,
    pub language: Option<usize>,
    pub language_name: String,
    pub platform: Platform,
    pub install_mode: InstallMode,
    pub restart_manager: bool,
    pub uninstallable: SetupDirective,
    pub uninstall_key: SetupDirective,
    pub changes_environment: SetupDirective,
    pub changes_associations: SetupDirective,
    pub always_restart: bool,
    pub header_password: bool,
    pub welcome_page_disabled: bool,
    pub license_text: bool,
    pub info_before_text: bool,
    pub user_info_page: bool,
    pub dir_page_disabled: bool,
    pub group_page_disabled: bool,
    pub ready_page_disabled: bool,
    pub ready_memo_disabled: bool,
    pub info_after_text: bool,
    pub finished_page_disabled: bool,
    /// Setup installs for all users.
    pub admin_install_mode: bool,
    pub always_use_personal_group: bool,
    pub always_show_dir_on_ready_page: bool,
    pub always_show_group_on_ready_page: bool,
    pub allow_unc_path: bool,
    pub allow_root_directory: bool,
    /// The messages of the active language; `None` for a bare script or when they fail Setup's
    /// checks (Python: the property `messages`).
    pub messages: Option<SetupMessages>,
    /// The custom messages of the setup; `None` for a bare script (which has no `setup_info`).
    pub custom_messages: Option<Vec<CustomMessage>>,
}

impl HostSetup {
    /// Whether the Setup has an installer (Python: `setup_info is not None`).
    pub fn has_setup_info(&self) -> bool {
        self.custom_messages.is_some()
    }

    /// The text of an error as Setup gives it.
    pub fn error_text(&self, error: &InnoError) -> String {
        if let (Some(reason), Some(messages)) = (error.reason(), &self.messages) {
            if let Some(frame) = messages.named(SetupMessageName::ErrorInternal2.value()) {
                return constants::fmt_message(frame, &[reason.to_string()]);
            }
        }
        error.message()
    }

    /// The custom message with the given name, as Setup's `GetCustomMessageValue` finds it.
    pub fn custom_message(&self, name: &str) -> Option<String> {
        let Some(messages) = &self.custom_messages else {
            return Some(format!("{{cm:{name}}}"));
        };
        let folded = crate::inno::casefold(name);
        let mut value = None;
        for message in messages {
            if crate::inno::casefold(&message.name) != folded {
                continue;
            }
            if message.language == -1 || Some(message.language) == self.language.map(|k| k as i64) {
                value = Some(message.value.clone());
            }
        }
        value
    }

    /// Setup's message with the given index in the active language.
    pub fn message(&self, index: i64) -> String {
        let mut name = None;
        if let Some(messages) = &self.messages {
            if let Some(list) = messages.list {
                let positions = &MESSAGE_LISTS[list].4;
                for (candidate, position) in SetupMessageName::ALL.iter().zip(positions.iter()) {
                    if *position as i64 == index {
                        name = Some(*candidate);
                    }
                }
            }
        }
        if let Some(name) = name {
            return self.named_message(name);
        }
        match &self.messages {
            Some(messages) if (0..messages.texts.len() as i64).contains(&index) => messages.texts[index as usize].clone(),
            _ => format!("SetupMessage({index})"),
        }
    }

    /// The message with the given name as Setup holds it in the active language.
    pub fn named_message(&self, name: SetupMessageName) -> String {
        let stand_in = format!("SetupMessage(msg{name})");
        let Some(text) = self.messages.as_ref().and_then(|m| m.named(name.value())) else {
            return stand_in;
        };
        let mut text = text.to_string();
        if matches!(name, SetupMessageName::ButtonBack | SetupMessageName::ButtonNext) {
            match self.release.since(&[6, 1, 1]) {
                Err(_) => return stand_in,
                Ok(true) => {
                    text = text.replace(if name == SetupMessageName::ButtonBack { "< " } else { " >" }, "");
                }
                Ok(false) => {}
            }
        }
        text
    }

    /// Setup's path functions.
    pub fn path_func(&self) -> InnoResult<PathFunc> {
        PathFunc::of(&self.release)
    }

    fn between(&self, low: &[u32], high: Option<&[u32]>) -> InnoResult<bool> {
        Ok(self.release.since(low)?
            && match high {
                None => true,
                Some(h) => !self.release.since(h)?,
            })
    }

    pub fn page_changes_only(&self) -> InnoResult<bool> {
        self.between(&[6, 5, 0], Some(&[6, 6, 0]))
    }

    pub fn prepares_with_selection(&self) -> InnoResult<bool> {
        self.release.since(&[5, 5, 1])
    }

    pub fn registers_close_applications_resources(&self) -> InnoResult<bool> {
        self.release.since(&[5, 5, 2])
    }

    pub fn evaluates_change_directives(&self) -> InnoResult<bool> {
        self.release.since(&[6, 0, 0])
    }

    pub fn downloads_archives(&self) -> InnoResult<bool> {
        self.release.since(&[6, 5, 0])
    }

    pub fn download_tests_components_as_tasks(&self) -> InnoResult<bool> {
        self.between(&[6, 5, 0], Some(&[6, 5, 2]))
    }

    pub fn run_working_dir_always(&self) -> InnoResult<bool> {
        self.release.since(&[7, 0, 0])
    }

    /// The Setup of a script without its installer, for the given platform.
    pub fn of_bare_script(platform: Platform, config: &IFPSEmulatorConfig) -> HostSetup {
        let release = match config.setup_version {
            None => SetupRelease::current(),
            Some((a, b, c)) => SetupRelease::exactly(&[a, b, c]),
        };
        HostSetup {
            version: None,
            release,
            language: None,
            language_name: config.language.clone(),
            platform,
            install_mode: InstallMode::new(Some(platform == Platform::Win64 && config.x64)),
            restart_manager: true,
            uninstallable: directive(true),
            uninstall_key: directive(true),
            changes_environment: directive(false),
            changes_associations: directive(false),
            always_restart: false,
            header_password: true,
            welcome_page_disabled: false,
            license_text: true,
            info_before_text: true,
            user_info_page: true,
            dir_page_disabled: false,
            group_page_disabled: false,
            ready_page_disabled: false,
            ready_memo_disabled: false,
            info_after_text: true,
            finished_page_disabled: false,
            admin_install_mode: config.admin,
            always_use_personal_group: false,
            always_show_dir_on_ready_page: false,
            always_show_group_on_ready_page: false,
            allow_unc_path: false,
            allow_root_directory: false,
            messages: None,
            custom_messages: None,
        }
    }

    /// The Setup of an installer on the configured machine.
    pub fn of_installer(archive: &InnoArchive, config: &IFPSEmulatorConfig) -> InnoResult<HostSetup> {
        let setup_info = &archive.setup_info;
        let header = &setup_info.header;
        let flag = |name: &str| header.has_flag(name);
        let language = active_language(setup_info, config);
        let (license, info_before, info_after) = setup_info.wizard_texts(language);
        let language_name = match language {
            Some(k) => setup_info.languages[k].rec.str("Name").unwrap_or_default().to_string(),
            None => config.language.clone(),
        };
        let messages = language.and_then(|k| setup_info.messages(k).ok());
        let custom_messages = setup_info
            .custom_messages
            .iter()
            .enumerate()
            .map(|(k, m)| CustomMessage {
                name: m.str("EncodedName").unwrap_or_default().to_string(),
                language: setup_info.custom_message_languages.get(k).copied().unwrap_or(-1) as i64,
                value: m.str("Value").unwrap_or_default().to_string(),
            })
            .collect();
        let is_64bit = header.int("CompiledCodeVersion") & 0x8000_0000 != 0;
        Ok(HostSetup {
            version: Some(archive.version),
            release: archive.release(),
            language,
            language_name,
            platform: if is_64bit { Platform::Win64 } else { Platform::Win32 },
            install_mode: install_mode(header.rec.v("ArchitecturesInstallIn64BitMode"), config.x64)?,
            restart_manager: flag("CloseApplications") && config.windows_at_least(6, 0),
            uninstallable: setup_info.directive("Uninstallable"),
            uninstall_key: setup_info.directive("CreateUninstallRegKey"),
            changes_environment: setup_info.directive("ChangesEnvironment"),
            changes_associations: setup_info.directive("ChangesAssociations"),
            always_restart: flag("AlwaysRestart"),
            header_password: flag("Password"),
            welcome_page_disabled: flag("DisableWelcomePage"),
            license_text: !license.is_empty(),
            info_before_text: !info_before.is_empty(),
            user_info_page: flag("UserInfoPage"),
            dir_page_disabled: header.int("DisableDirPage") == 2 || !flag("CreateAppDir"),
            group_page_disabled: header.int("DisableProgramGroupPage") == 2,
            ready_page_disabled: flag("DisableReadyPage"),
            ready_memo_disabled: flag("DisableReadyMemo"),
            info_after_text: !info_after.is_empty(),
            finished_page_disabled: flag("DisableFinishedPage"),
            admin_install_mode: config.admin && header.int("PrivilegesRequired") != 3,
            always_use_personal_group: flag("AlwaysUsePersonalGroup"),
            always_show_dir_on_ready_page: flag("AlwaysShowDirOnReadyPage"),
            always_show_group_on_ready_page: flag("AlwaysShowGroupOnReadyPage"),
            allow_unc_path: flag("AllowUNCPath"),
            allow_root_directory: flag("AllowRootDirectory"),
            messages,
            custom_messages: Some(custom_messages),
        })
    }

    /// The run-time library of a new process of this Setup.
    pub fn runtime(&self, settings: FormatSettings) -> InnoResult<Runtime> {
        if self.platform == Platform::Win64 {
            return Ok(Runtime::win64(settings));
        }
        Ok(Runtime::win32(settings, control_word(&self.release)?))
    }
}

/// Whether Setup installs in 64-bit mode; `bits64` is `None` when the emulator cannot decide it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallMode {
    pub bits64: Option<bool>,
    pub reason: String,
}

impl InstallMode {
    pub fn new(bits64: Option<bool>) -> InstallMode {
        InstallMode { bits64, reason: String::new() }
    }

    pub fn decided(&self) -> InnoResult<bool> {
        self.bits64.ok_or_else(|| InnoError::not_implemented(format!("The emulator cannot decide the install mode: {}", self.reason)))
    }
}

/// The IFPS enumeration of processor architectures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TSetupProcessorArchitecture {
    paUnknown = 0,
    paX86 = 1,
    paX64 = 2,
    paArm32 = 3,
    paArm64 = 4,
}

/// The processor of the emulated machine.
pub fn processor(x64: bool) -> TSetupProcessorArchitecture {
    if x64 {
        TSetupProcessorArchitecture::paX64
    } else {
        TSetupProcessorArchitecture::paX86
    }
}

/// Setup's `EvalArchitectureIdentifier` on the emulated machine.
pub fn architecture(name: &str, x64: bool) -> InnoResult<bool> {
    use TSetupProcessorArchitecture::*;
    if name == "win64" {
        return Ok(x64);
    }
    let (architecture, compatible) = match name {
        "arm32compatible" => (paArm32, true),
        "arm64" => (paArm64, false),
        "x64" | "x64os" => (paX64, false),
        "x64compatible" => (paX64, true),
        "x86" | "x86os" => (paX86, false),
        "x86compatible" => (paX86, true),
        _ => return Err(InnoError::expression(format!("Unknown architecture '{name}'"))),
    };
    if compatible {
        return Ok(architecture == paX86 || architecture == processor(x64));
    }
    Ok(architecture == processor(x64))
}

/// `Architecture.X64`.
const ARCHITECTURE_X64: i128 = 0b00100;

fn install_mode(directive: &V, x64: bool) -> InnoResult<InstallMode> {
    let text = match directive {
        V::Str(text) => text.as_str(),
        V::None => "",
        other => return Ok(InstallMode::new(Some(x64 && other.as_int() & ARCHITECTURE_X64 != 0))),
    };
    if text.is_empty() {
        return Ok(InstallMode::new(Some(false)));
    }
    match expressions::decide(text, &mut |name| architecture(name, x64), expressions::NAMES) {
        Ok(holds) => Ok(InstallMode::new(Some(x64 && holds))),
        Err(error) if error.is_internal() => Ok(InstallMode { bits64: None, reason: error.message() }),
        Err(error) if error.class_name() == "RecursionError" => Ok(InstallMode {
            bits64: None,
            reason: "the expression nests deeper than Python can follow".into(),
        }),
        Err(error) => Err(error),
    }
}

fn control_word(release: &SetupRelease) -> InnoResult<u32> {
    Ok(if release.since(&[6, 4, 3])? { x87::MASKED_CONTROL_WORD } else { x87::DEFAULT_CONTROL_WORD })
}

fn active_language(setup_info: &TSetup, config: &IFPSEmulatorConfig) -> Option<usize> {
    let languages = &setup_info.languages;
    if languages.is_empty() {
        return None;
    }
    for (index, language) in languages.iter().enumerate() {
        if same_text(language.rec.str("Name").unwrap_or_default(), &config.language) {
            return Some(index);
        }
    }
    if setup_info.header.int("LanguageDetection") == 2 {
        return Some(0);
    }
    let wanted = config.lcid as i128;
    let lcid_of = |k: usize| languages[k].rec.rec("LanguageId").map(|r| r.int("Value")).unwrap_or(0);
    for index in 0..languages.len() {
        if lcid_of(index) == wanted {
            return Some(index);
        }
    }
    for index in 0..languages.len() {
        let lcid = lcid_of(index);
        if lcid & 0x3FF != wanted & 0x3FF {
            continue;
        }
        let chinese = |v: i128| v == 0x0804 || v == 0x1004;
        if wanted & 0x3FF != 0x04 || chinese(lcid) == chinese(wanted) {
            return Some(index);
        }
    }
    Some(0)
}

const PERSONAL_BEFORE_6: &[(&str, &str)] = &[
    ("commondesktop", "userdesktop"),
    ("commonstartmenu", "userstartmenu"),
    ("commonprograms", "userprograms"),
    ("commonstartup", "userstartup"),
    ("commontemplates", "usertemplates"),
    ("commonfavorites", "userfavorites"),
];

/// The values of the constants without parameters on the emulated machine.
pub fn machine_folders(setup: &HostSetup, config: &IFPSEmulatorConfig) -> InnoResult<IndexMap<String, String>> {
    let user = format!("C:\\Users\\{}", config.user_name);
    let src = setup.path_func()?.extract_dir(&config.executable);
    let mut map: IndexMap<String, String> = IndexMap::new();
    let mut put = |k: &str, v: String| {
        map.insert(k.to_string(), v);
    };
    put("win", r"C:\Windows".into());
    put("sys", r"C:\Windows\System32".into());
    put("src", src);
    put("sd", "C:".into());
    put("commonfonts", r"C:\Windows\Fonts".into());
    put("dotnet11", r"C:\Windows\Microsoft.NET\Framework\v1.1.4322".into());
    put("dotnet2032", r"C:\Windows\Microsoft.NET\Framework\v2.0.50727".into());
    put("dotnet4032", r"C:\Windows\Microsoft.NET\Framework\v4.0.30319".into());
    put("localappdata", format!(r"{user}\AppData\Local"));
    put("userappdata", format!(r"{user}\AppData\Roaming"));
    put("userdesktop", format!(r"{user}\Desktop"));
    put("userdocs", format!(r"{user}\Documents"));
    put("userfavorites", format!(r"{user}\Favorites"));
    put("commonfavorites", format!(r"{user}\Favorites"));
    put("usersavedgames", format!(r"{user}\Saved Games"));
    put("usersendto", format!(r"{user}\SendTo"));
    put("userstartmenu", format!(r"{user}\Start Menu"));
    put("userprograms", format!(r"{user}\Start Menu\Programs"));
    put("userstartup", format!(r"{user}\Start Menu\Programs\Startup"));
    put("usertemplates", format!(r"{user}\Templates"));
    put("userpf", format!(r"{user}\AppData\Local\Programs"));
    put("usercf", format!(r"{user}\AppData\Local\Programs\Common"));
    put("userfonts", format!(r"{user}\AppData\Local\Microsoft\Windows\Fonts"));
    put("commonappdata", r"C:\ProgramData".into());
    put("commondesktop", r"C:\Users\Public\Desktop".into());
    put("commondocs", r"C:\Users\Public\Documents".into());
    put("commonstartmenu", r"C:\ProgramData\Microsoft\Windows\Start Menu".into());
    put("commonprograms", r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs".into());
    put("commonstartup", r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup".into());
    put("commontemplates", r"C:\ProgramData\Microsoft\Windows\Templates".into());
    put("cmd", r"C:\Windows\System32\cmd.exe".into());
    put("computername", config.host_name.clone());
    put("hwnd", "0".into());
    put("wizardhwnd", "0".into());
    put("srcexe", config.executable.clone());
    put("sysuserinfoname", "{sysuserinfoname}".into());
    put("sysuserinfoorg", "{sysuserinfoorg}".into());
    put("username", config.user_name.clone());
    put("log", String::new());
    if config.x64 {
        put("sysnative", r"C:\Windows\Sysnative".into());
        put("syswow64", r"C:\Windows\SysWOW64".into());
        put("commonpf32", r"C:\Program Files (x86)".into());
        put("commoncf32", r"C:\Program Files (x86)\Common Files".into());
        put("commonpf64", r"C:\Program Files".into());
        put("commoncf64", r"C:\Program Files\Common Files".into());
        put("dotnet2064", r"C:\Windows\Microsoft.NET\Framework64\v2.0.50727".into());
        put("dotnet4064", r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319".into());
    } else {
        put("sysnative", r"C:\Windows\System32".into());
        put("syswow64", r"C:\Windows\System32".into());
        put("commonpf32", r"C:\Program Files".into());
        put("commoncf32", r"C:\Program Files\Common Files".into());
    }
    Ok(map)
}

/// The constants of one emulated Setup process: the `ConstantHost` of the emulator and of an
/// installer without its script.
pub struct SetupConstants {
    pub setup: HostSetup,
    pub config: IFPSEmulatorConfig,
    pub form: Rc<RefCell<WizardForm>>,
    pub folders: IndexMap<String, String>,
    temporary: OnceCell<String>,
}

fn key_error(name: &str) -> InnoError {
    InnoError::other("KeyError", crate::value::str_repr(name))
}

impl SetupConstants {
    pub fn new(
        setup: HostSetup,
        config: IFPSEmulatorConfig,
        form: Rc<RefCell<WizardForm>>,
        folders: Option<IndexMap<String, String>>,
    ) -> InnoResult<SetupConstants> {
        let folders = match folders {
            Some(f) => f,
            None => machine_folders(&setup, &config)?,
        };
        Ok(SetupConstants { setup, config, form, folders, temporary: OnceCell::new() })
    }

    /// Expands the constants in a text with the given runner of code constants and custom
    /// constants.
    pub fn expand(&self, text: &str, run_code: Option<CodeRunner<'_>>, custom: Option<&Custom>) -> InnoResult<String> {
        constants::expand_constants(text, self, custom, run_code)
    }

    /// The temporary directory of Setup, the value of `{tmp}`.
    pub fn temporary_directory(&self) -> String {
        self.temporary
            .get_or_init(|| {
                if !self.config.temp_path.is_empty() {
                    return self.config.temp_path.clone();
                }
                let mut bytes = [0u8; 5];
                let _ = getrandom::fill(&mut bytes);
                let name: String = bytes.iter().map(|b| (b'A' + b % 26) as char).collect();
                format!(r"C:\Windows\Temp\IS-{name}")
            })
            .clone()
    }

    fn mode_constant(&self, name: &str) -> InnoResult<Option<String>> {
        if !matches!(name, "commonpf" | "commoncf" | "dao" | "dotnet20" | "dotnet40") {
            return Ok(None);
        }
        let bits = if self.setup.install_mode.decided()? { "64" } else { "32" };
        let get = |key: String| self.folders.get(&key).cloned().ok_or_else(|| key_error(&key));
        if name == "dao" {
            let shared = get(format!("commoncf{bits}"))?;
            return Ok(Some(format!(r"{shared}\Microsoft Shared\DAO")));
        }
        Ok(Some(get(format!("{name}{bits}"))?))
    }
}

impl ConstantHost for SetupConstants {
    fn release(&self) -> &SetupRelease {
        &self.setup.release
    }

    fn admin(&self) -> bool {
        self.setup.admin_install_mode
    }

    fn win64(&self) -> bool {
        self.config.x64
    }

    fn constant(&self, name: &str, original: &str) -> InnoResult<String> {
        let cfg = &self.config;
        if matches!(name, "app" | "group" | "groupname") {
            let value = {
                let form = self.form.borrow();
                if name == "app" {
                    form.folder.clone()
                } else {
                    form.group.clone()
                }
            };
            if value.is_empty() {
                return Err(InnoError::constant(format!(
                    "An attempt was made to expand the \"{original}\" constant before it was initialized"
                )));
            }
            if name != "group" {
                return Ok(value);
            }
            let common = self.admin() && !self.setup.always_use_personal_group;
            let programs = self.constant(if common { "commonprograms" } else { "userprograms" }, original)?;
            return Ok(format!("{}{value}", PathFunc::add_backslash(&programs)));
        }
        match name {
            "userinfoname" => return Ok(self.form.borrow().user_info_name.clone()),
            "userinfoorg" => return Ok(self.form.borrow().user_info_org.clone()),
            "userinfoserial" => return Ok(self.form.borrow().user_info_serial.clone()),
            _ => {}
        }
        if matches!(name, "commonpf64" | "commoncf64" | "dotnet2064" | "dotnet4064") && !cfg.x64 {
            return Err(InnoError::constant(format!("Cannot expand \"{original}\" constant on this version of Windows")));
        }
        if (matches!(name, "userpf" | "usercf") && !cfg.windows_at_least(6, 1))
            || (name == "usersavedgames" && !cfg.windows_at_least(6, 0))
        {
            return Err(InnoError::constant(format!("Failed to expand shell folder constant \"{original}\"")));
        }
        match name {
            "uninstallexe" => return Ok(self.form.borrow().uninstaller.clone()),
            "language" => return Ok(self.setup.language_name.clone()),
            "tmp" => return Ok(self.temporary_directory()),
            _ => {}
        }
        if let Some(value) = self.mode_constant(name)? {
            return Ok(value);
        }
        let mut name = name;
        if let Some((_, personal)) = PERSONAL_BEFORE_6.iter().find(|(k, _)| *k == name) {
            if !self.admin() && !self.release().since(&[6, 0, 0])? {
                name = personal;
            }
        }
        self.folders
            .get(name)
            .cloned()
            .ok_or_else(|| InnoError::not_implemented(format!("The emulator has no value for the constant {original}.")))
    }

    fn environment(&self, name: &str, has_default: bool) -> InnoResult<String> {
        if let Some(value) = self.config.environment.get(name) {
            return Ok(value.clone());
        }
        Ok(if has_default { String::new() } else { format!("%{name}%") })
    }

    /// The emulated registry has no keys.
    fn registry(&self, _root: &str, _view: Option<u32>, _key: &str) -> InnoResult<bool> {
        Ok(false)
    }

    fn registry_value(&self, _root: &str, _view: Option<u32>, _key: &str, _value: &str, default: &str) -> InnoResult<String> {
        Ok(default.to_string())
    }

    fn ini_value(&self, _file: &str, _section: &str, _key: &str, default: &str) -> InnoResult<String> {
        Ok(default.to_string())
    }

    fn parameter(&self, _name: &str, default: &str) -> InnoResult<String> {
        Ok(default.to_string())
    }

    fn custom_message(&self, name: &str) -> InnoResult<Option<String>> {
        Ok(self.setup.custom_message(name))
    }

    fn format_message(&self, message: &str, arguments: &[String]) -> InnoResult<String> {
        Ok(constants::fmt_message(message, arguments))
    }

    fn drive(&self, path: &str) -> InnoResult<String> {
        Ok(self.setup.path_func()?.extract_drive(path))
    }
}
