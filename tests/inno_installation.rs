//! `rustfinery::inno::installation` against the reference (conformance/core/inno_installation*.jsonl,
//! written by conformance/tools/inno_installation_vectors.py): Setup's procedure driven by a fake
//! script host that answers from the same table as the Python fake host, plus `installs_on` and
//! `InstalledPaths`.
#![cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use indexmap::IndexMap;
use rustfinery::inno::archive::value::{Rec, V};
use rustfinery::inno::archive::{InnoArchive, Logger};
use rustfinery::inno::archive::records::TSetup;
use rustfinery::inno::config::IFPSEmulatorConfig;
use rustfinery::inno::constants::Custom;
use rustfinery::inno::emulation::{EmulatorErrorKind, InnoError, InnoResult};
use rustfinery::inno::host::{machine_folders, HostSetup};
use rustfinery::inno::ifps::{Dialect, IFPSFile};
use rustfinery::inno::installation::{
    installs_on, user_info_edit_change, ArgumentKind, CurrentFile, CurrentFolder, InstalledPaths, Installation,
    ScriptFunction, ScriptHost, SetupArgument, SetupCall, SetupEntries, SetupReport, SetupValue, TextBoxId,
};
use rustfinery::inno::wizard::{ChangeHandler, SetupHandler, StandIns, WizardForm};
use serde_json::{json, Value};

const TEMP: &str = "C:\\Windows\\Temp\\IS-TEST";
const MAX_TRACE: usize = 3000;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn rows(name: &str) -> Vec<Value> {
    let path = root().join("conformance/core").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines().filter(|l| !l.is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn answer(scenario: &str, kind: Option<ArgumentKind>) -> SetupValue {
    let yes = matches!(scenario, "yes" | "interactive");
    match kind {
        Some(ArgumentKind::Boolean) => SetupValue::Bool(yes),
        Some(ArgumentKind::Integer) => SetupValue::Int(if yes { 1 } else { 0 }),
        Some(ArgumentKind::String) => SetupValue::Str(if yes { "answer".into() } else { String::new() }),
        _ => SetupValue::Nothing,
    }
}

struct Fake<'a> {
    scenario: String,
    setup: HostSetup,
    setup_info: Option<&'a TSetup>,
    config: IFPSEmulatorConfig,
    ifps: &'a IFPSFile,
    wizard: Rc<RefCell<WizardForm>>,
    folder: CurrentFolder,
    installed: InstalledPaths,
    folders: IndexMap<String, String>,
    trace: Vec<Value>,
    calls: usize,
    expansions: usize,
}

impl Fake<'_> {
    fn log(&mut self, record: Value) {
        if self.trace.len() < MAX_TRACE {
            self.trace.push(record);
        }
    }

    fn args(&self, arguments: &[SetupArgument]) -> Value {
        let w = self.wizard.borrow();
        Value::Array(arguments.iter().map(|a| Value::String(a.repr(Some(&w)))).collect())
    }

    fn respond(&mut self, call: &SetupCall) -> InnoResult<SetupValue> {
        self.calls += 1;
        let n = self.calls;
        if self.scenario == "errors" && n % 3 == 2 {
            return Err(InnoError::other("IFPSException", format!("boom {n}")));
        }
        if self.scenario == "abort" && n == 25 {
            return Err(InnoError::emulator(EmulatorErrorKind::AbortEmulation, "stopped by the fake host"));
        }
        Ok(answer(&self.scenario, call.result))
    }
}

impl ScriptHost for Fake<'_> {
    fn setup(&self) -> &HostSetup {
        &self.setup
    }

    fn setup_info(&self) -> Option<&TSetup> {
        self.setup_info
    }

    fn config(&self) -> &IFPSEmulatorConfig {
        &self.config
    }

    fn ifps(&self) -> &IFPSFile {
        self.ifps
    }

    fn symbol(&self, name: &str) -> Option<ScriptFunction> {
        let folded = rustfinery::inno::casefold(name);
        let mut found = None;
        for (k, f) in self.ifps.functions.iter().enumerate() {
            if rustfinery::inno::casefold(&f.borrow().name()) == folded {
                found = Some(k);
            }
        }
        found
    }

    fn wizard_form(&self) -> Rc<RefCell<WizardForm>> {
        self.wizard.clone()
    }

    fn installed(&mut self) -> &mut InstalledPaths {
        &mut self.installed
    }

    fn current_folder(&self) -> CurrentFolder {
        self.folder.clone()
    }

    fn set_current_file(&mut self, file: Option<CurrentFile>) {
        let record = match &file {
            None => json!(["file", null]),
            Some(f) => json!(["file", [f.destination, f.source]]),
        };
        self.log(record);
    }

    fn call_from_setup(&mut self, function: ScriptFunction, arguments: &[SetupArgument], call: &SetupCall) -> InnoResult<SetupValue> {
        let name = self.ifps.functions[function].borrow().name();
        let record = json!(["call", name, self.args(arguments), call.to_string()]);
        self.log(record);
        self.respond(call)
    }

    fn call_by_name(&mut self, name: &str, arguments: &[SetupArgument], call: &SetupCall) -> InnoResult<SetupValue> {
        let record = json!(["name", name, self.args(arguments), call.to_string()]);
        self.log(record);
        if self.symbol(name).is_none() {
            return Err(InnoError::DelphiException("Script error: Could not call proc".into()));
        }
        self.respond(call)
    }

    fn expand(&mut self, text: &str, custom: Option<&Custom>) -> InnoResult<String> {
        let custom_json = match custom {
            None => Value::Null,
            Some(c) => Value::Object(c.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect()),
        };
        self.log(json!(["expand", text, custom_json]));
        self.expansions += 1;
        let n = self.expansions;
        if self.scenario == "errors" {
            match n % 10 {
                4 => return Err(InnoError::DelphiException(format!("dex {n}"))),
                9 => return Err(InnoError::not_implemented(format!("gap {n}"))),
                7 => return Err(InnoError::other("IFPSException", format!("ifps {n}"))),
                _ => {}
            }
        }
        Ok(text.replace("{app}", "C:\\Program Files\\App").replace("{tmp}", TEMP))
    }

    fn check_time(&mut self) -> InnoResult<()> {
        self.log(json!(["tick"]));
        Ok(())
    }

    fn registry_key_exists(&mut self, key: &str) -> InnoResult<bool> {
        self.log(json!(["registry", key]));
        Ok(false)
    }

    fn text_changed(&mut self, text_box: TextBoxId) -> InnoResult<()> {
        let (name, handler) = {
            let w = self.wizard.borrow();
            let b = text_box.get(&w);
            (b.name.clone(), b.on_change)
        };
        self.log(json!(["changed", name]));
        if handler == Some(ChangeHandler::Setup(SetupHandler::UserInfoEditChange)) {
            user_info_edit_change(self, text_box)?;
        }
        Ok(())
    }

    fn machine_folder(&self, name: &str) -> InnoResult<String> {
        self.folders.get(name).cloned().ok_or_else(|| InnoError::other("KeyError", format!("'{name}'")))
    }

    fn temporary_directory(&self) -> String {
        TEMP.into()
    }

    fn report(&mut self, event: SetupReport) {
        let text = event.text(Some(&self.wizard.borrow()));
        self.log(json!(["report", text]));
    }
}

fn empty_ifps() -> IFPSFile {
    IFPSFile {
        codec: "latin1".into(),
        load_flags: None,
        types: Vec::new(),
        functions: Vec::new(),
        globals: Vec::new(),
        strings: Vec::new(),
        version: 0,
        count_types: 0,
        count_functions: 0,
        count_variables: 0,
        entry: 0,
        import_size: 0,
        unicode: false,
        dialect: Dialect::Inno6,
        platform: rustfinery::inno::delphi::runtime::Platform::Win32,
        types_by_name: rustfinery::inno::CaseInsensitiveDict::new(),
    }
}

fn make_config(scenario: &str) -> IFPSEmulatorConfig {
    let mut config = IFPSEmulatorConfig { temp_path: TEMP.into(), ..Default::default() };
    if matches!(scenario, "interactive" | "errors") {
        config.wizard_silent = false;
    }
    config
}

fn state(fake: &Fake, installation_downloaded: &std::collections::HashMap<usize, String>) -> Value {
    let w = fake.wizard.borrow();
    let name = |e: &&Rec| Value::String(e.str("Name").unwrap_or_default().to_string());
    let mut downloaded: Vec<(usize, String)> = installation_downloaded.iter().map(|(k, v)| (*k, v.clone())).collect();
    downloaded.sort();
    json!({
        "folder": w.folder,
        "group": w.group,
        "uninstaller": w.uninstaller,
        "user": [w.user_info_name, w.user_info_org, w.user_info_serial],
        "boxes": [w.dir_edit.text(), w.group_edit.text(), w.user_info_name_edit.text(), w.user_info_org_edit.text(),
                  w.user_info_serial_edit.text(), w.password_box.text()],
        "flags": [w.needs_restart, w.done, w.visible, w.password_entered, w.serial_accepted, w.created],
        "current": w.current,
        "type_index": w.type_index,
        "components": w.components.entries().iter().map(name).collect::<Vec<_>>(),
        "tasks": w.tasks.entries().iter().map(name).collect::<Vec<_>>(),
        "run_list": w.run_list.entries().iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        "files": fake.installed.sorted_files(),
        "directories": fake.installed.sorted_directories(),
        "downloaded": downloaded.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        "folder_now": fake.folder.path(),
    })
}

fn run_row(row: &Value, archive: &InnoArchive, ifps: &IFPSFile) -> Result<(), String> {
    let scenario = row["scenario"].as_str().unwrap();
    let config = make_config(scenario);
    let bare = scenario == "bare";
    let setup = if bare {
        HostSetup::of_bare_script(ifps.platform, &config)
    } else {
        HostSetup::of_installer(archive, &config).map_err(|e| format!("setup: {e}"))?
    };
    let folders = machine_folders(&setup, &config).map_err(|e| format!("folders: {e}"))?;
    let mut form = WizardForm::new(
        StandIns::of(&config),
        true,
        setup.has_setup_info(),
        setup.uninstallable.answer != Some(false),
    );
    form.needs_restart = setup.always_restart;
    let launch = setup.path_func().unwrap().extract_dir(&config.executable);
    let folder = CurrentFolder::new(&launch);
    let mut fake = Fake {
        scenario: scenario.to_string(),
        setup_info: if bare { None } else { Some(&archive.setup_info) },
        setup,
        config: config.clone(),
        ifps,
        wizard: Rc::new(RefCell::new(form)),
        installed: InstalledPaths::new(folder.clone()),
        folder,
        folders,
        trace: Vec::new(),
        calls: 0,
        expansions: 0,
    };
    let entries = if bare {
        None
    } else {
        Some(SetupEntries::of(&archive.setup_info, config.windows_os_version, config.windows_sp_version))
    };
    let password = if matches!(scenario, "yes" | "interactive") { "secret" } else { "" };
    let test = |t: &str| t == "secret";
    let password_test: Option<&dyn Fn(&str) -> bool> = if scenario == "yes" { Some(&test) } else { None };
    let (error, downloaded) = {
        let mut installation = Installation::new(&mut fake, entries, password, password_test);
        let error = match installation.run() {
            Ok(()) => Value::Null,
            Err(e) => json!([e.class_name(), e.message()]),
        };
        (error, installation.downloaded.clone())
    };
    let expected = row["trace"].as_array().unwrap();
    for (k, (got, want)) in fake.trace.iter().zip(expected.iter()).enumerate() {
        if got != want {
            return Err(format!("trace[{k}]: got {got}, want {want}"));
        }
    }
    if fake.trace.len() != expected.len() {
        let k = fake.trace.len().min(expected.len());
        return Err(format!(
            "trace length {} vs {}; first extra: got {:?} want {:?}",
            fake.trace.len(),
            expected.len(),
            fake.trace.get(k),
            expected.get(k)
        ));
    }
    if error != row["error"] {
        return Err(format!("error: got {error}, want {}", row["error"]));
    }
    let got = state(&fake, &downloaded);
    if got != row["state"] {
        return Err(format!("state: got {got}, want {}", row["state"]));
    }
    Ok(())
}

#[test]
fn installation_traces() {
    let rows = rows("inno_installation.jsonl");
    let (mut passed, mut failed, mut missing) = (0, 0, 0);
    let mut cache: Option<(String, Option<(InnoArchive, IFPSFile)>)> = None;
    for row in &rows {
        let file = row["file"].as_str().unwrap();
        let label = format!("{file} [{}]", row["scenario"].as_str().unwrap());
        if row.get("setup_error").is_some() {
            continue;
        }
        if cache.as_ref().map(|c| c.0.as_str()) != Some(file) {
            let loaded = std::fs::read(root().join(file)).ok().map(|data| {
                let archive = InnoArchive::new(data, Logger::default()).expect("archive");
                let ifps = match (row["script"].as_bool().unwrap(), archive.script_parameters()) {
                    (true, Some((script, codec, unicode, flags))) => {
                        IFPSFile::parse(script, codec, Some(unicode), flags).expect("ifps")
                    }
                    _ => empty_ifps(),
                };
                (archive, ifps)
            });
            cache = Some((file.to_string(), loaded));
        }
        let Some((archive, ifps)) = cache.as_ref().unwrap().1.as_ref() else {
            missing += 1;
            continue;
        };
        match run_row(row, archive, ifps) {
            Ok(()) => passed += 1,
            Err(message) => {
                failed += 1;
                if failed <= 15 {
                    eprintln!("FAIL {label}: {message}");
                }
            }
        }
    }
    eprintln!("installation traces: {passed} passed, {failed} failed, {missing} skipped (file missing)");
    assert_eq!(failed, 0);
}

fn ver(v: &Value) -> V {
    let a: Vec<u64> = v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect();
    V::Ver { major: a[0], minor: a[1], build: a[2] }
}

fn windows_version(nt: &Value, sp: &Value) -> V {
    let mut r = Rec::new();
    r.set("NT", ver(nt));
    r.set("ServicePackMinor", V::Int(sp[1].as_i64().unwrap() as i128));
    r.set("ServicePackMajor", V::Int(sp[0].as_i64().unwrap() as i128));
    V::Rec(r)
}

#[test]
fn installs_on_matrix() {
    let rows = rows("inno_installation_installs_on.jsonl");
    let mut failed = 0;
    for row in &rows {
        let mut range = Rec::new();
        range.set("Min", windows_version(&row["low"], &row["lsp"]));
        range.set("Max", windows_version(&row["high"], &row["hsp"]));
        let os: Vec<u32> = row["os"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect();
        let sp: Vec<u32> = row["sp"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect();
        let got = installs_on(Some(&range), (os[0], os[1], os[2]), (sp[0], sp[1]));
        if got != row["result"].as_bool().unwrap() {
            failed += 1;
            if failed < 10 {
                eprintln!("FAIL {row}: got {got}");
            }
        }
    }
    eprintln!("installs_on: {} rows, {failed} failed", rows.len());
    assert_eq!(failed, 0);
}

#[test]
fn installed_paths() {
    let rows = rows("inno_installation_paths.jsonl");
    let mut failed = 0;
    for row in &rows {
        let ops = row["ops"].as_array().unwrap();
        let mut ok = false;
        let last;
        {
            let start = row["start"].as_str().unwrap();
            let folder = CurrentFolder::new(start);
            let mut paths = InstalledPaths::new(folder.clone());
            for op in ops {
                let name = op[1].as_str().unwrap();
                match op[0].as_str().unwrap() {
                    "file" => paths.add_file(name).unwrap(),
                    "dir" => paths.add_directory(name).unwrap(),
                    "remove" => paths.remove(name).unwrap(),
                    _ => folder.set_path(name),
                }
            }
            let mut queries = Vec::new();
            for q in row["queries"].as_array().unwrap() {
                let name = q[1].as_str().unwrap();
                if q[0] == "q" {
                    queries.push(json!(["q", name, paths.file_exists(name).unwrap(), paths.directory_exists(name).unwrap(),
                        paths.exists(name).unwrap()]));
                } else {
                    queries.push(json!(["m", name, paths.files_matching(name).unwrap()]));
                }
            }
            let got = json!({"files": paths.sorted_files(), "directories": paths.sorted_directories(), "queries": queries});
            if got["files"] == row["files"] && got["directories"] == row["directories"] && got["queries"] == row["queries"] {
                ok = true;
            }
            last = got.to_string();
        }
        if !ok {
            failed += 1;
            if failed < 5 {
                eprintln!("FAIL {row}\n got {last}");
            }
        }
    }
    eprintln!("installed paths: {} rows, {failed} failed", rows.len());
    assert_eq!(failed, 0);
}
