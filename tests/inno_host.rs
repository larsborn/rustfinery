//! The host layer of `rustfinery::inno` (release, pathfunc, expressions, constants, wizard, host)
//! against the reference (conformance/core/inno_host_*.jsonl, written by
//! conformance/tools/inno_host_vectors.py).
#![cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use rustfinery::inno::archive::{InnoArchive, Logger};
use rustfinery::inno::config::{archive_config, IFPSEmulatorConfig};
use rustfinery::inno::constants::{self, ConstantHost, Custom};
use rustfinery::inno::delphi::numbers::FormatSettings;
use rustfinery::inno::emulation::{InnoError, InnoResult};
use rustfinery::inno::expressions::{self, Evaluator, Parameter};
use rustfinery::inno::host::{architecture, HostSetup, SetupConstants, SetupMessageName};
use rustfinery::inno::pathfunc::{self, PATH_FUNC_6, PATH_FUNC_7};
use rustfinery::inno::release::{ReleaseSource, SetupRelease};
use rustfinery::inno::wizard::{self, CheckList, CheckOperation, StandIns, TEditCharCase, TextBox, WizardForm};
use serde_json::{json, Value};

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn ver(v: &Value) -> Vec<u32> {
    v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect()
}

fn err(e: &InnoError) -> Value {
    json!({"error": [e.class_name(), e.message()]})
}

fn call<T: Into<Value>>(r: InnoResult<T>) -> Value {
    match r {
        Ok(v) => json!({"ok": v.into()}),
        Err(e) => err(&e),
    }
}

fn ok<T: Into<Value>>(v: T) -> Value {
    json!({"ok": v.into()})
}

fn opt<T: Into<Value>>(v: Option<T>) -> Value {
    match v {
        Some(v) => v.into(),
        None => Value::Null,
    }
}

fn b64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------

fn release_row(a: &Value) -> Value {
    let log: Rc<RefCell<Vec<usize>>> = Rc::new(RefCell::new(Vec::new()));
    let mut sources: Vec<ReleaseSource> = Vec::new();
    for (k, spec) in a["sources"].as_array().unwrap().iter().enumerate() {
        let log = log.clone();
        let spec = spec.clone();
        sources.push(Box::new(move || {
            log.borrow_mut().push(k);
            if spec.is_null() {
                return None;
            }
            Some((ver(&spec[0]), if spec[1].is_null() { None } else { Some(ver(&spec[1])) }))
        }));
    }
    let below = if a["below"].is_null() { None } else { Some(ver(&a["below"])) };
    let release = SetupRelease::new(&ver(&a["lowest"]), below, sources);
    let mut results = Vec::new();
    for q in a["queries"].as_array().unwrap() {
        let r = call(release.since(&ver(q)));
        results.push(json!([r, release.to_string(), log.borrow().clone()]));
    }
    Value::Array(results)
}

fn pathfunc_row(a: &Value) -> Value {
    let p = s(&a["path"]);
    let f = if a["inno7"].as_bool().unwrap() { PATH_FUNC_7 } else { PATH_FUNC_6 };
    json!({
        "drive0": ok(f.drive_part_length(p, false)),
        "drive1": ok(f.drive_part_length(p, true)),
        "path0": ok(f.path_part_length(p, false)),
        "path1": ok(f.path_part_length(p, true)),
        "ext_pos": ok(opt(f.extension_position(p))),
        "change_ext": ok(f.change_ext(p, ".new")),
        "extract_dir": ok(f.extract_dir(p)),
        "extract_drive": ok(f.extract_drive(p)),
        "extract_ext": ok(f.extract_ext(p)),
        "extract_name": ok(f.extract_name(p)),
        "extract_path": ok(f.extract_path(p)),
        "normalize": ok(f.normalize_slashes(p)),
        "tidy_dir": ok(f.tidy_up_dir_name(p)),
        "tidy_group": ok(f.tidy_up_group_name(p)),
        "unless_root": ok(f.remove_backslash_unless_root(p)),
        "add": ok(pathfunc::PathFunc::add_backslash(p)),
        "remove": ok(pathfunc::PathFunc::remove_backslash(p)),
    })
}

fn pathfunc_row_full(a: &Value, want: &Value) -> Value {
    // The expected row names the random partners that the generator chose.
    let mut got = pathfunc_row(a);
    let p = s(&a["path"]);
    let f = if a["inno7"].as_bool().unwrap() { PATH_FUNC_7 } else { PATH_FUNC_6 };
    let folder = s(&want["expand"][0]);
    got["expand"] = json!([folder, call(f.expand(p, folder))]);
    let other = s(&want["relative"][0]);
    got["relative"] = json!([other, ok(f.extract_relative_path(p, other)), ok(f.extract_relative_path(other, p))]);
    got
}

struct Recorder {
    log: Vec<Value>,
    expand: bool,
}

impl Evaluator for Recorder {
    fn identifier(&mut self, name: &str, parameters: &[Parameter]) -> InnoResult<bool> {
        let params: Vec<Value> = parameters
            .iter()
            .map(|p| match p {
                Parameter::Str(t) => json!(t),
                Parameter::Int(i) => json!(i),
                Parameter::Bool(b) => json!({"bool": b}),
            })
            .collect();
        self.log.push(json!([name, params]));
        let sum: u32 = name.chars().map(|c| c as u32).sum();
        Ok((sum as usize + parameters.len()) % 3 != 0)
    }

    fn expand(&mut self, text: &str) -> Option<InnoResult<String>> {
        if self.expand {
            Some(Ok(format!("X({text})")))
        } else {
            None
        }
    }
}

fn rules(name: &str) -> expressions::Rules {
    match name {
        "CHECK" => expressions::CHECK,
        "INSTALL" => expressions::INSTALL,
        _ => expressions::NAMES,
    }
}

struct FakeHost {
    release: SetupRelease,
    admin: bool,
    win64: bool,
    log: RefCell<Vec<Value>>,
}

impl ConstantHost for FakeHost {
    fn release(&self) -> &SetupRelease {
        &self.release
    }
    fn admin(&self) -> bool {
        self.admin
    }
    fn win64(&self) -> bool {
        self.win64
    }
    fn constant(&self, name: &str, original: &str) -> InnoResult<String> {
        self.log.borrow_mut().push(json!(["constant", name, original]));
        if name == "tmp" {
            return Err(InnoError::constant("no tmp here"));
        }
        Ok(if name == "app" { "C:\\App\\".into() } else { format!("<{name}|{original}>") })
    }
    fn environment(&self, name: &str, has_default: bool) -> InnoResult<String> {
        self.log.borrow_mut().push(json!(["environment", name, has_default]));
        Ok(if name.starts_with('E') { String::new() } else { format!("%{name}%") })
    }
    fn registry(&self, root: &str, view: Option<u32>, key: &str) -> InnoResult<bool> {
        self.log.borrow_mut().push(json!(["registry", root, view, key]));
        Ok(key.contains("Yes"))
    }
    fn registry_value(&self, root: &str, view: Option<u32>, key: &str, value: &str, default: &str) -> InnoResult<String> {
        self.log.borrow_mut().push(json!(["registry_value", root, view, key, value, default]));
        Ok(format!("R[{value}]"))
    }
    fn ini_value(&self, file: &str, section: &str, key: &str, default: &str) -> InnoResult<String> {
        self.log.borrow_mut().push(json!(["ini_value", file, section, key, default]));
        Ok(if default.is_empty() { "INI".into() } else { default.into() })
    }
    fn parameter(&self, name: &str, default: &str) -> InnoResult<String> {
        self.log.borrow_mut().push(json!(["parameter", name, default]));
        Ok(format!("P[{name}={default}]"))
    }
    fn custom_message(&self, name: &str) -> InnoResult<Option<String>> {
        self.log.borrow_mut().push(json!(["custom_message", name]));
        Ok(if name.starts_with('X') { None } else { Some(format!("msg[{name}]%1/%2/%9%%")) })
    }
    fn format_message(&self, message: &str, arguments: &[String]) -> InnoResult<String> {
        self.log.borrow_mut().push(json!(["format_message", message, arguments]));
        Ok(constants::fmt_message(message, arguments))
    }
    fn drive(&self, path: &str) -> InnoResult<String> {
        self.log.borrow_mut().push(json!(["drive", path]));
        Ok(format!("D({path})"))
    }
}

fn release_named(name: &str) -> SetupRelease {
    match name {
        "current" => SetupRelease::current(),
        "range" => SetupRelease::new(&[5, 5, 0], Some(vec![6, 2, 0]), Vec::new()),
        v => SetupRelease::exactly(&v.split('.').map(|p| p.parse().unwrap()).collect::<Vec<u32>>()),
    }
}

fn expand_row(a: &Value) -> Value {
    let host = FakeHost {
        release: release_named(s(&a["release"])),
        admin: a["admin"].as_bool().unwrap(),
        win64: a["win64"].as_bool().unwrap(),
        log: RefCell::new(Vec::new()),
    };
    let custom: Option<Custom> = a["custom"].as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect());
    let mut runner = |function: &str, default: &str| -> InnoResult<String> {
        host.log.borrow_mut().push(json!(["run_code", function, default]));
        Ok(format!("code({function},{default})"))
    };
    let result = if a["code"].as_bool().unwrap() {
        constants::expand_constants(s(&a["text"]), &host, custom.as_ref(), Some(&mut runner))
    } else {
        constants::expand_constants(s(&a["text"]), &host, custom.as_ref(), None)
    };
    json!({"result": call(result), "log": host.log.borrow().clone()})
}

fn parse_row(a: &Value) -> Value {
    let t = s(&a["text"]);
    let chars: Vec<char> = t.chars().collect();
    let skip: Vec<Value> = (0..chars.len())
        .filter(|&k| chars[k] == '{')
        .map(|k| json!([k, opt(constants::skip_past_constant(t, k))]))
        .collect();
    let position: Vec<Value> = ",|\\%".chars().map(|c| json!([c.to_string(), constants::constant_position(c, t)])).collect();
    let split: Vec<Value> = ",|\\"
        .chars()
        .map(|c| {
            let (x, y) = constants::split_constant_parameter(t, c);
            json!([c.to_string(), [x, y]])
        })
        .collect();
    json!({
        "skip": skip,
        "position": position,
        "split": split,
        "decode": opt(constants::decode_percent_escapes(t)),
        "fmt": constants::fmt_message(t, &["A".into(), "B".into(), "C".into()]),
    })
}

fn checklist_row(a: &Value) -> Value {
    let mut cl: CheckList<i64> = CheckList::new("L", a["radio"].as_bool().unwrap());
    let mut states = Vec::new();
    for op in a["ops"].as_array().unwrap() {
        let b = |k: usize| op[k].as_bool().unwrap();
        let i = |k: usize| op[k].as_i64().unwrap();
        let entry = cl.len() as i64;
        let r: Value = match s(&op[0]) {
            "box" => call(cl.add_check_box(i(1), b(2), b(3), b(4), b(5), entry)),
            "radio" => call(cl.add_radio_button(i(1), b(2), b(3), entry)),
            "group" => call(cl.add_group()),
            "check" => {
                let operation = match i(2) {
                    0 => CheckOperation::Uncheck,
                    1 => CheckOperation::Check,
                    _ => CheckOperation::CheckWithChildren,
                };
                call(cl.check(i(1), operation))
            }
            "set" => call(cl.set_checked(i(1), b(2)).map(|_| Value::Null)),
            _ => {
                cl.known = false;
                json!({"ok": null})
            }
        };
        if r.get("error").map(|e| e[0] == "EmulatorEndless").unwrap_or(false) {
            states.push(json!([r, null]));
            break;
        }
        let snapshot: Vec<Value> =
            cl.items.iter().map(|it| json!([it.state as i64, it.parent, it.run, it.children, it.level])).collect();
        let n = cl.len() as i64;
        let queries: Vec<Value> = (0..=n)
            .map(|k| json!([call(cl.checked(k)), call(cl.enabled(k)), call(cl.state(k).map(|s| s as i64))]))
            .collect();
        let entries: Vec<i64> = cl.entries().into_iter().copied().collect();
        let unchecked: Vec<i64> = cl.unchecked_entries().into_iter().copied().collect();
        states.push(json!([r, snapshot, queries, entries, unchecked]));
    }
    Value::Array(states)
}

fn replay_textbox(init: Option<&str>, a: &Value) -> Value {
    let mut b = TextBox::new("B", "stand", init);
    let mut out = Vec::new();
    for op in a["ops"].as_array().unwrap() {
        let r: Value = match s(&op[0]) {
            "set" => json!(b.set_text(s(&op[1]))),
            "clear" => {
                b.clear();
                Value::Null
            }
            "case" => {
                b.set_case(match op[1].as_i64().unwrap() {
                    0 => TEditCharCase::ecNormal,
                    1 => TEditCharCase::ecUpperCase,
                    _ => TEditCharCase::ecLowerCase,
                });
                Value::Null
            }
            "touched" => {
                b.touched();
                Value::Null
            }
            "select" => {
                b.select(op[1].as_i64().unwrap(), op[2].as_i64().unwrap());
                Value::Null
            }
            "replace" => {
                b.replace_selection(s(&op[1]));
                Value::Null
            }
            _ => json!(b.clear_selection()),
        };
        out.push(json!([r, b.known(), b.text(), b.selection_start, b.selection_length, b.selected_text()]));
    }
    Value::Array(out)
}

fn make_config(name: &str) -> IFPSEmulatorConfig {
    let mut c = archive_config();
    match name {
        "x86" => c.x64 = false,
        "user" => c.admin = false,
        "vista" => c.windows_os_version = (6, 0, 6000),
        "xp" => c.windows_os_version = (5, 1, 2600),
        "german" => c.language = "german".into(),
        "french_lcid" => {
            c.lcid = 0x040C;
            c.language = "xx".into();
        }
        "chinese" => {
            c.lcid = 0x0804;
            c.language = "xx".into();
        }
        "env" => {
            c.environment.insert("PATH".into(), "C:\\env".into());
            c.environment.insert("TEMP".into(), "C:\\T".into());
        }
        _ => {}
    }
    c
}

fn directive(d: &rustfinery::inno::host::SetupDirective) -> Value {
    json!([d.answer, d.expression])
}

fn host_row(setup: &HostSetup) -> Value {
    let mut f = serde_json::Map::new();
    f.insert("language".into(), json!(setup.language));
    f.insert("language_name".into(), json!(setup.language_name));
    for (k, v) in [
        ("restart_manager", setup.restart_manager),
        ("always_restart", setup.always_restart),
        ("header_password", setup.header_password),
        ("welcome_page_disabled", setup.welcome_page_disabled),
        ("license_text", setup.license_text),
        ("info_before_text", setup.info_before_text),
        ("user_info_page", setup.user_info_page),
        ("dir_page_disabled", setup.dir_page_disabled),
        ("group_page_disabled", setup.group_page_disabled),
        ("ready_page_disabled", setup.ready_page_disabled),
        ("ready_memo_disabled", setup.ready_memo_disabled),
        ("info_after_text", setup.info_after_text),
        ("finished_page_disabled", setup.finished_page_disabled),
        ("admin_install_mode", setup.admin_install_mode),
        ("always_use_personal_group", setup.always_use_personal_group),
        ("always_show_dir_on_ready_page", setup.always_show_dir_on_ready_page),
        ("always_show_group_on_ready_page", setup.always_show_group_on_ready_page),
        ("allow_unc_path", setup.allow_unc_path),
        ("allow_root_directory", setup.allow_root_directory),
    ] {
        f.insert(k.into(), json!(v));
    }
    f.insert("platform".into(), json!(setup.platform as i64));
    f.insert("install_mode".into(), json!([setup.install_mode.bits64, setup.install_mode.reason]));
    f.insert("uninstallable".into(), directive(&setup.uninstallable));
    f.insert("uninstall_key".into(), directive(&setup.uninstall_key));
    f.insert("changes_environment".into(), directive(&setup.changes_environment));
    f.insert("changes_associations".into(), directive(&setup.changes_associations));
    f.insert("messages".into(), json!(setup.messages.is_some()));
    f.insert(
        "custom".into(),
        json!(["MyDir", "mydir", "MYDIR", "Other", "Missing"].iter().map(|n| setup.custom_message(n)).collect::<Vec<_>>()),
    );
    f.insert("message".into(), json!((-1..300).step_by(7).map(|k| setup.message(k)).collect::<Vec<_>>()));
    f.insert("named".into(), json!(SetupMessageName::ALL.iter().map(|n| setup.named_message(*n)).collect::<Vec<_>>()));
    f.insert(
        "error_text".into(),
        json!([setup.error_text(&InnoError::internal("why")), setup.error_text(&InnoError::other("ValueError", "plain"))]),
    );
    f.insert("page_changes_only".into(), call(setup.page_changes_only()));
    f.insert("prepares_with_selection".into(), call(setup.prepares_with_selection()));
    f.insert("registers_close_applications_resources".into(), call(setup.registers_close_applications_resources()));
    f.insert("evaluates_change_directives".into(), call(setup.evaluates_change_directives()));
    f.insert("downloads_archives".into(), call(setup.downloads_archives()));
    f.insert("download_tests_components_as_tasks".into(), call(setup.download_tests_components_as_tasks()));
    f.insert("run_working_dir_always".into(), call(setup.run_working_dir_always()));
    f.insert("path_func".into(), call(setup.path_func().map(|p| p.inno7)));
    f.insert("control_word".into(), call(setup.runtime(FormatSettings::default()).map(|r| r.control_word())));
    f.insert("release".into(), json!(setup.release.to_string()));
    Value::Object(f)
}

struct Check {
    total: usize,
    failures: Vec<String>,
}

impl Check {
    fn compare(&mut self, name: &str, args: &Value, want: &Value, got: Value) {
        self.total += 1;
        if &got != want {
            let a = args.to_string();
            let a: String = a.chars().take(400).collect();
            let w: String = want.to_string().chars().take(1500).collect();
            let g: String = got.to_string().chars().take(1500).collect();
            self.failures.push(format!("{name} {a}\n   want {w}\n    got {g}"));
        }
    }
}

fn check(file: &str) {
    let path = format!("{}/conformance/core/inno_host_{file}.jsonl", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut c = Check { total: 0, failures: Vec::new() };
    let mut archives: HashMap<String, InnoArchive> = HashMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).unwrap();
        let name = s(&row["fn"]).to_string();
        let a = &row["args"];
        let want = &row["result"];
        let got = match name.as_str() {
            "release" => release_row(a),
            "of_compiled_code" => {
                let r = SetupRelease::of_compiled_code(a["code"].as_u64().unwrap() as u32);
                json!([r.to_string(), r.exact().unwrap_or_default()])
            }
            "current" => json!([SetupRelease::current().to_string(), SetupRelease::current().is_current()]),
            "pathfunc" => pathfunc_row_full(a, want),
            "full_path_name" => {
                let p = s(&a["path"]);
                let folder = s(&a["folder"]);
                json!([call(pathfunc::full_path_name(p, folder).map(opt)), call(pathfunc::expand_file_name(p, folder))])
            }
            "valid" => {
                let p = s(&a["path"]);
                let dirs: Vec<Value> = [(false, false), (false, true), (true, false), (true, true)]
                    .iter()
                    .map(|&(u, r)| ok(pathfunc::valid_dir_name(p, u, r)))
                    .collect();
                json!([dirs, ok(pathfunc::valid_group_name(p))])
            }
            "evaluate" => {
                let mut recorder = Recorder { log: Vec::new(), expand: a["expand"].as_bool().unwrap() };
                let result = expressions::evaluate(s(&a["text"]), &mut recorder, rules(s(&a["rules"])));
                json!({"result": call(result), "log": recorder.log})
            }
            "decide" => {
                let x64 = a["x64"].as_bool().unwrap();
                let text = s(&a["text"]);
                if a.get("always").is_some() {
                    call(expressions::decide(text, &mut |_| Ok(true), expressions::NAMES))
                } else {
                    call(expressions::decide(text, &mut |n| architecture(n, x64), expressions::NAMES))
                }
            }
            "parse" => parse_row(a),
            "expand" => expand_row(a),
            "fmt_message" => {
                let t = s(&a["text"]);
                json!([constants::fmt_message(t, &[]), constants::fmt_message(t, &["x".into(), "y".into()])])
            }
            "checklist" => checklist_row(a),
            "comma" => {
                let t = s(&a["text"]);
                let names = wizard::comma_strings(t);
                let upper = t.to_uppercase();
                let swapped: String = t
                    .chars()
                    .flat_map(|ch| {
                        if ch.is_uppercase() {
                            ch.to_lowercase().collect::<Vec<_>>()
                        } else {
                            ch.to_uppercase().collect::<Vec<_>>()
                        }
                    })
                    .collect();
                json!([
                    names,
                    wizard::comma_text(&names),
                    wizard::without_accelerators(t),
                    wizard::same_text(t, &upper),
                    wizard::same_text(t, &swapped)
                ])
            }
            "comma_text" => {
                let names: Vec<String> = a["names"].as_array().unwrap().iter().map(|n| s(n).to_string()).collect();
                json!(wizard::comma_text(&names))
            }
            "same_text" => json!(wizard::same_text(s(&a["a"]), s(&a["b"]))),
            "textbox" => replay_textbox(a["init"].as_str(), a),
            "installer" => {
                let data = b64(s(want));
                let archive = InnoArchive::new(data, Logger { args: None }).expect("installer parses");
                archives.insert(s(&a["name"]).to_string(), archive);
                continue;
            }
            "host" => {
                let archive = &archives[s(&a["name"])];
                let config = make_config(s(&a["config"]));
                match HostSetup::of_installer(archive, &config) {
                    Err(e) => err(&e),
                    Ok(setup) => host_row(&setup),
                }
            }
            "constants" => {
                let archive = &archives[s(&a["name"])];
                let config = make_config(s(&a["config"]));
                let setup = match HostSetup::of_installer(archive, &config) {
                    Ok(setup) => setup,
                    Err(_) => continue,
                };
                let uninstallable = setup.uninstallable.answer != Some(false);
                let form = Rc::new(RefCell::new(WizardForm::unwalked(StandIns::of(&config), uninstallable)));
                match SetupConstants::new(setup, config, form, None) {
                    Err(e) => err(&e),
                    Ok(host) => {
                        let mut results = Vec::new();
                        let custom: Custom = [("unknown".to_string(), "KNOWN".to_string())].into_iter().collect();
                        for text in a["texts"].as_array().unwrap() {
                            results.push(call(host.expand(s(text), None, None)));
                            let mut runner = |f: &str, d: &str| -> InnoResult<String> { Ok(format!("code[{f}|{d}]")) };
                            results.push(call(host.expand(s(text), Some(&mut runner), Some(&custom))));
                        }
                        Value::Array(results)
                    }
                }
            }
            "archive_release" => {
                let archive = &archives[s(&a["name"])];
                let program = archive.setup_program_release().map(|(x, y, z)| vec![x, y, z]);
                json!([archive.release().to_string(), program])
            }
            other => panic!("unknown function {other}"),
        };
        c.compare(&name, a, want, got);
    }
    for f in c.failures.iter().take(30) {
        println!("{f}");
    }
    println!("{file}: {} of {} vectors differ", c.failures.len(), c.total);
    assert!(c.failures.is_empty(), "{file}: {} of {} vectors differ", c.failures.len(), c.total);
}

#[test]
fn release() {
    check("release");
}

#[test]
fn pathfunc() {
    check("pathfunc");
}

#[test]
fn expressions() {
    check("expressions");
}

#[test]
fn constants() {
    check("constants");
}

#[test]
fn wizard() {
    check("wizard");
}

#[test]
fn host() {
    check("host");
}
