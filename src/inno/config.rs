//! Port of `IFPSEmulatorConfig` of `refinery.lib.inno.emulator`: the configuration of the emulated
//! machine and of the emulator's limits.

use indexmap::IndexMap;

/// The configuration for the IFPS emulator; the defaults are those of the Python dataclass.
#[derive(Clone, Debug, PartialEq)]
pub struct IFPSEmulatorConfig {
    pub x64: bool,
    pub admin: bool,
    pub windows_os_version: (u32, u32, u32),
    pub windows_sp_version: (u32, u32),
    pub throw_abort: bool,
    pub log_calls: bool,
    pub log_passwords: bool,
    pub log_mutexes: bool,
    pub log_opcodes: bool,
    pub wizard_silent: bool,
    pub max_opcodes: u64,
    pub max_seconds: u64,
    /// The start of the emulated clock: the current local time without its fraction of a second.
    pub start_time: chrono::NaiveDateTime,
    pub milliseconds_per_instruction: f64,
    pub sleep_scale: f64,
    pub max_data_stack: usize,
    pub max_array_length: usize,
    pub max_string_length: usize,
    pub max_call_stack: usize,
    pub environment: IndexMap<String, String>,
    pub user_name: String,
    pub temp_path: String,
    pub host_name: String,
    pub inno_name: String,
    pub language: String,
    pub executable: String,
    pub install_to: String,
    pub allow_process_listing: bool,
    /// The running processes by ID; `None` stands for the Setup process itself. A class attribute
    /// in Python, shared by all configurations.
    pub processes: Vec<(u32, Option<String>)>,
    pub lcid: u32,
    pub setup_version: Option<(u32, u32, u32)>,
}

fn now_in_whole_seconds() -> chrono::NaiveDateTime {
    use chrono::Timelike;
    let now = chrono::Local::now().naive_local();
    now.with_nanosecond(0).unwrap_or(now)
}

impl Default for IFPSEmulatorConfig {
    fn default() -> Self {
        let processes = [
            (1001, Some("explorer.exe")),
            (1002, None),
            (1023, Some("svchost.exe")),
            (1024, Some("svchost.exe")),
            (1060, Some("rundll32.exe")),
            (1061, Some("rundll32.exe")),
            (2223, Some("csrss.exe")),
            (1200, Some("winlogon.exe")),
            (1300, Some("wininit.exe")),
            (1301, Some("dllhost.exe")),
            (1305, Some("notepad.exe")),
            (5305, Some("chrome.exe")),
        ];
        IFPSEmulatorConfig {
            x64: true,
            admin: true,
            windows_os_version: (10, 0, 10240),
            windows_sp_version: (2, 0),
            throw_abort: false,
            log_calls: false,
            log_passwords: true,
            log_mutexes: true,
            log_opcodes: false,
            wizard_silent: true,
            max_opcodes: 0,
            max_seconds: 10,
            start_time: now_in_whole_seconds(),
            milliseconds_per_instruction: 0.0001,
            sleep_scale: 0.0,
            max_data_stack: 1_000_000,
            max_array_length: 0x100000,
            max_string_length: 0x1000000,
            max_call_stack: 4096,
            environment: IndexMap::new(),
            user_name: "Frank".into(),
            temp_path: String::new(),
            host_name: "Frank-PC".into(),
            inno_name: "ThisInstall".into(),
            language: "en".into(),
            executable: "C:\\Install.exe".into(),
            install_to: "I:\\".into(),
            allow_process_listing: false,
            processes: processes.iter().map(|(k, v)| (*k, v.map(String::from))).collect(),
            lcid: 0x0409,
            setup_version: None,
        }
    }
}

impl IFPSEmulatorConfig {
    /// `windows_os_version >= (major, minor)` as Python compares tuples.
    pub fn windows_at_least(&self, major: u32, minor: u32) -> bool {
        let (a, b, _) = self.windows_os_version;
        (a, b) >= (major, minor)
    }
}

/// `archive._archive_config()`: the configuration of the machine that an archive assumes when it
/// names its files; the folders and names are the constants that stand for them.
pub fn archive_config() -> IFPSEmulatorConfig {
    IFPSEmulatorConfig {
        temp_path: "{tmp}".into(),
        user_name: "{user}".into(),
        host_name: "{host}".into(),
        inno_name: "{name}".into(),
        executable: "{exe}".into(),
        install_to: "{app}".into(),
        log_mutexes: false,
        log_opcodes: false,
        log_passwords: true,
        ..IFPSEmulatorConfig::default()
    }
}
