//! A port of `refinery.lib.scripts.bat.state`: the state of an emulated command interpreter.
//!
//! Nothing here touches the machine that the emulation runs on: the environment is synthetic,
//! and files live in a dictionary. Only the current time, the value of `%RANDOM%` and the
//! random names of the host and of an unnamed script differ from run to run.

use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::OnceLock;

use chrono::{Datelike, NaiveDateTime, Timelike};
use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::Zero;

use super::model::{BatError, BatResult};
use super::pystr::{self, ntpath};
use super::win32const::{make_win32_environment, DEFAULT_PROGRAMS};

/// The maximum number of statements a single emulation may execute.
pub const STATEMENT_BUDGET: usize = 100_000;

/// The maximum nesting depth that a single emulation may reach.
pub const DEPTH_LIMIT: usize = 100;

pub type Dict = Rc<RefCell<IndexMap<String, String>>>;

/// The default programs by folder, the way `BatchState::resolve_path` normalizes paths; each
/// folder maps normalized names to display names.
fn program_folders() -> &'static HashMap<String, IndexMap<String, String>> {
    static FOLDERS: OnceLock<HashMap<String, IndexMap<String, String>>> = OnceLock::new();
    FOLDERS.get_or_init(|| {
        DEFAULT_PROGRAMS
            .iter()
            .map(|(folder, names)| {
                (ntpath::normcase(folder), names.iter().map(|n| (ntpath::normcase(n), n.to_string())).collect())
            })
            .collect()
    })
}

/// Whether a name matches a pattern with the wildcards `*` and `?`.
fn wildcard_match(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, n));
            p += 1;
        } else if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if let Some((sp, sn)) = star {
            p = sp + 1;
            n = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// Resource guards shared by every state cloned during one emulation.
#[derive(Debug)]
pub struct ExecutionContext {
    pub statement_budget: usize,
    pub depth_limit: usize,
    pub statement_count: usize,
    pub depth: usize,
}

impl Default for ExecutionContext {
    fn default() -> ExecutionContext {
        ExecutionContext { statement_budget: STATEMENT_BUDGET, depth_limit: DEPTH_LIMIT, statement_count: 0, depth: 0 }
    }
}

impl ExecutionContext {
    pub fn count_statement(&mut self) -> BatResult<()> {
        self.statement_count += 1;
        if self.statement_count > self.statement_budget {
            return Err(BatError::Emulator(format!(
                "The emulation exceeded its budget of {} statements and was aborted, likely because it is stuck in a loop.",
                self.statement_budget
            )));
        }
        Ok(())
    }

    /// Enters a nesting level; the caller leaves it again with `ascend`, also after an error.
    pub fn descend(&mut self) -> BatResult<()> {
        self.depth += 1;
        if self.depth > self.depth_limit {
            return Err(BatError::Emulator(format!(
                "The emulation exceeded its maximum nesting depth of {} and was aborted.",
                self.depth_limit
            )));
        }
        Ok(())
    }

    pub fn ascend(&mut self) {
        self.depth -= 1;
    }
}

/// An error level. `zero` marks the value `ErrorZero` of the reference: an error level of zero
/// that nevertheless counts as a failure for `&&` and `||`.
#[derive(Clone, Debug, PartialEq)]
pub struct ErrorLevel {
    pub code: BigInt,
    pub zero: bool,
}

impl ErrorLevel {
    pub fn new(code: impl Into<BigInt>) -> ErrorLevel {
        ErrorLevel { code: code.into(), zero: false }
    }

    pub fn error_zero() -> ErrorLevel {
        ErrorLevel { code: BigInt::zero(), zero: true }
    }

    /// `bool(ec)`.
    pub fn truthy(&self) -> bool {
        self.zero || !self.code.is_zero()
    }
}

pub fn uuid4() -> String {
    let mut b = crate::random::secure_bytes(16);
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let hex: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

pub struct BatchState {
    pub name: Option<String>,
    pub args: Vec<String>,
    pub now: NaiveDateTime,
    pub start_time: NaiveDateTime,
    pub environment_stack: Vec<Dict>,
    pub delayexpand_stack: Vec<bool>,
    pub cmdextended_stack: Vec<bool>,
    for_loops: Vec<IndexMap<String, String>>,
    pub file_system: Dict,
    pub extensions_version: i64,
    cwd: String,
    pub context: Rc<RefCell<ExecutionContext>>,
    pub hostname: String,
    pub username: String,
    pub dirstack: Vec<String>,
    cmd: String,
    errorlevel: ErrorLevel,
    pub echo: bool,
    pub codec: String,
    pub cmdline: bool,
    /// The state `_UndefinedVariables` of the unit `cmdarg`: no variable is defined.
    pub undefined_variables: bool,
}

/// The arguments of `BatchState.__init__` that are not always the default.
pub struct StateOptions {
    pub delayexpand: bool,
    pub extensions_enabled: bool,
    pub environment: Option<Dict>,
    pub file_system: Option<Dict>,
    pub username: String,
    pub hostname: Option<String>,
    pub now: Option<NaiveDateTime>,
    pub cwd: String,
    /// `None` chooses a random name, `Some(None)` is a state without a file.
    pub filename: Option<Option<String>>,
    pub cmdline: bool,
    pub context: Option<Rc<RefCell<ExecutionContext>>>,
}

impl Default for StateOptions {
    fn default() -> StateOptions {
        StateOptions {
            delayexpand: false,
            extensions_enabled: true,
            environment: None,
            file_system: None,
            username: "Administrator".into(),
            hostname: None,
            now: None,
            cwd: "C:\\".into(),
            filename: None,
            cmdline: false,
            context: None,
        }
    }
}

impl BatchState {
    pub fn new(options: StateOptions) -> BatResult<BatchState> {
        let file_system = options.file_system.unwrap_or_default();
        let environment = options.environment.unwrap_or_default();
        let hostname = options.hostname.unwrap_or_else(uuid4);
        {
            let mut env = environment.borrow_mut();
            for (key, value) in make_win32_environment(&options.username, &hostname) {
                env.entry(pystr::upper(key)).or_insert(value);
            }
        }
        let now = options.now.unwrap_or_else(|| chrono::Local::now().naive_local());
        let name = match options.filename {
            None => Some(format!("{}.bat", uuid4())),
            Some(Some(name)) if name.is_empty() => Some(format!("{}.bat", uuid4())),
            Some(name) => name,
        };
        let mut state = BatchState {
            name,
            args: Vec::new(),
            now,
            start_time: now,
            environment_stack: vec![environment],
            delayexpand_stack: vec![options.delayexpand],
            cmdextended_stack: vec![options.extensions_enabled],
            for_loops: Vec::new(),
            file_system,
            extensions_version: 2,
            cwd: String::new(),
            context: options.context.unwrap_or_default(),
            hostname,
            username: options.username,
            dirstack: Vec::new(),
            cmd: String::new(),
            errorlevel: ErrorLevel::new(0),
            echo: true,
            codec: "cp1252".into(),
            cmdline: options.cmdline,
            undefined_variables: false,
        };
        // The first assignment of the working directory has no previous one to be relative to.
        let mut cwd = options.cwd.replace('/', "\\");
        if !cwd.ends_with('\\') {
            cwd.push('\\');
        }
        if !ntpath::isabs(&cwd) {
            return Err(BatError::Python("AttributeError", "'BatchState' object has no attribute '_cwd'".into()));
        }
        state.cwd = ntpath::normcase(&ntpath::normpath(&cwd));
        state.set_ec(None);
        Ok(state)
    }

    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// The setter of `cwd`; the error is the `ValueError` of the reference.
    pub fn set_cwd(&mut self, new: &str) -> Result<(), String> {
        let mut new = new.replace('/', "\\");
        if !new.ends_with('\\') {
            new.push('\\');
        }
        if !ntpath::isabs(&new) {
            new = ntpath::join(&self.cwd, &[&new]);
        }
        if !ntpath::isabs(&new) {
            return Err(format!("Invalid absolute path: {}", new));
        }
        self.cwd = ntpath::normcase(&ntpath::normpath(&new));
        Ok(())
    }

    /// Attempts to change the working directory, mirroring cmd.exe: a target that cannot be
    /// resolved to an absolute path leaves the directory unchanged.
    pub fn try_chdir(&mut self, target: &str) -> bool {
        self.set_cwd(target).is_ok()
    }

    pub fn ec(&self) -> &ErrorLevel {
        &self.errorlevel
    }

    pub fn set_ec(&mut self, value: Option<ErrorLevel>) {
        let ec = match value {
            Some(v) if v.truthy() => v,
            _ => ErrorLevel::new(0),
        };
        self.environment().borrow_mut().insert("ERRORLEVEL".into(), ec.code.to_string());
        self.errorlevel = ec;
    }

    pub fn command_line(&self) -> &str {
        &self.cmd
    }

    pub fn set_command_line(&mut self, value: &str) {
        self.cmd = value.to_string();
        self.args = pystr::split(value).into_iter().map(String::from).collect();
    }

    /// `envar(name)` without a default: an undefined variable is the error `MissingVariable`.
    pub fn envar(&self, name: &str) -> BatResult<String> {
        self.envar_or(name, None)
    }

    pub fn envar_or(&self, name: &str, default: Option<&str>) -> BatResult<String> {
        if self.undefined_variables {
            return default.map(String::from).ok_or(BatError::MissingVariable);
        }
        let name = pystr::upper(name);
        if let Some(value) = self.environment().borrow().get(&name) {
            return Ok(value.clone());
        }
        Ok(match name.as_str() {
            "DATE" => self.now.format("%Y-%m-%d").to_string(),
            "TIME" => {
                let time = format!(
                    "{:02}:{:02},{:06}",
                    self.now.minute(),
                    self.now.second(),
                    self.now.nanosecond() / 1000 % 1_000_000
                );
                format!("{:2}:{}", self.now.hour(), &time[..8])
            }
            "RANDOM" => {
                let b = crate::random::secure_bytes(2);
                (u16::from_le_bytes([b[0], b[1]]) & 0x7FFF).to_string()
            }
            "ERRORLEVEL" => self.errorlevel.code.to_string(),
            "CD" => self.cwd.clone(),
            "CMDCMDLINE" => {
                let mut line = self.envar_or("COMSPEC", Some("cmd.exe"))?;
                if !self.args.is_empty() {
                    line = format!("{} /c \"{}\"", line, self.args.join(" "));
                }
                line
            }
            "CMDEXTVERSION" => self.extensions_version.to_string(),
            "HIGHESTNUMANODENUMBER" => "0".to_string(),
            _ => return default.map(String::from).ok_or(BatError::MissingVariable),
        })
    }

    /// The start time as `datetime.isoformat(' ', 'minutes')`.
    pub fn start_time_text(&self) -> String {
        let t = &self.start_time;
        format!("{:04}-{:02}-{:02} {:02}:{:02}", t.year(), t.month(), t.day(), t.hour(), t.minute())
    }

    pub fn resolve_path(&self, path: &str) -> String {
        let joined;
        let path = if ntpath::isabs(path) {
            path
        } else {
            joined = ntpath::join(&self.cwd, &[path]);
            &joined
        };
        ntpath::normcase(&ntpath::normpath(path))
    }

    pub fn count_statement(&self) -> BatResult<()> {
        self.context.borrow_mut().count_statement()
    }

    pub fn create_file(&self, path: &str, data: &str) {
        self.file_system.borrow_mut().insert(self.resolve_path(path), data.to_string());
    }

    pub fn remove_file(&self, path: &str) {
        self.file_system.borrow_mut().shift_remove(&self.resolve_path(path));
    }

    pub fn ingest_file(&self, path: &str) -> Option<String> {
        self.file_system.borrow().get(&self.resolve_path(path)).cloned()
    }

    /// Whether `path` names a file: one that the script wrote, or one of the default programs.
    pub fn exists_file(&self, path: &str) -> bool {
        let path = self.resolve_path(path);
        if self.file_system.borrow().contains_key(&path) {
            return true;
        }
        let (folder, name) = ntpath::split(&path);
        program_folders().get(&folder).is_some_and(|names| names.contains_key(name))
    }

    pub fn pathext(&self) -> Vec<String> {
        let text = self.envar_or("PATHEXT", Some("")).unwrap_or_default();
        pystr::upper(&text).split(';').filter(|e| !e.is_empty()).map(String::from).collect()
    }

    fn folder_listing(&self, folder: &str) -> IndexMap<String, String> {
        let mut listing = program_folders().get(folder).cloned().unwrap_or_default();
        for path in self.file_system.borrow().keys() {
            let (parent, name) = ntpath::split(path);
            if parent == folder {
                listing.entry(name.to_string()).or_insert_with(|| name.to_string());
            }
        }
        listing
    }

    /// The paths of the files that `name` finds when WHERE searches for it.
    pub fn locate(&self, name: &str) -> Vec<String> {
        let (folder, name) = ntpath::split(name);
        let folders: Vec<String> = if !folder.is_empty() {
            vec![folder]
        } else {
            let path = self.envar_or("PATH", Some("")).unwrap_or_default();
            std::iter::once(self.cwd.clone()).chain(path.split(';').map(String::from)).collect()
        };
        let mut candidates = vec![ntpath::normcase(name)];
        for ext in self.pathext() {
            candidates.push(ntpath::normcase(&format!("{}{}", name, ext)));
        }
        let mut searched: HashSet<String> = HashSet::new();
        let mut found: IndexMap<String, String> = IndexMap::new();
        for folder in folders {
            if folder.is_empty() {
                continue;
            }
            let display = ntpath::normpath(&ntpath::join(&self.cwd, &[&folder]));
            let key = ntpath::normcase(&display);
            if !searched.insert(key.clone()) {
                continue;
            }
            let listing = self.folder_listing(&key);
            for candidate in &candidates {
                let names: Vec<&String> = if candidate.contains('*') || candidate.contains('?') {
                    let pattern: Vec<char> = candidate.chars().collect();
                    let mut keys: Vec<&String> = listing.keys().collect();
                    keys.sort();
                    keys.into_iter()
                        .filter(|k| wildcard_match(&pattern, &k.chars().collect::<Vec<_>>()))
                        .map(|k| &listing[k])
                        .collect()
                } else if let Some(shown) = listing.get(candidate) {
                    vec![shown]
                } else {
                    continue;
                };
                for shown in names {
                    let path = ntpath::join(&display, &[shown]);
                    found.entry(ntpath::normcase(&path)).or_insert(path);
                }
            }
        }
        found.into_values().collect()
    }

    /// Whether `name` names a program file.
    pub fn names_executable(&self, name: &str) -> bool {
        if name.contains('*') || name.contains('?') {
            return false;
        }
        if !self.locate(name).is_empty() {
            return true;
        }
        if ntpath::dirname(name).is_empty() {
            return false;
        }
        self.pathext().contains(&pystr::upper(ntpath::splitext(name).1))
    }

    pub fn sizeof_file(&self, path: &str) -> i64 {
        match self.ingest_file(path) {
            Some(data) if !data.is_empty() => pystr::len(&data) as i64,
            _ => -1,
        }
    }

    pub fn new_forloop(&mut self) {
        let new = self.for_loops.last().cloned().unwrap_or_default();
        self.for_loops.push(new);
    }

    pub fn end_forloop(&mut self) {
        self.for_loops.pop();
    }

    pub fn for_loop_variables(&self) -> Option<&IndexMap<String, String>> {
        self.for_loops.last()
    }

    pub fn for_loop_variables_mut(&mut self) -> Option<&mut IndexMap<String, String>> {
        self.for_loops.last_mut()
    }

    /// The number of FOR loops whose variables are kept.
    pub fn for_loop_depth(&self) -> usize {
        self.for_loops.len()
    }

    /// Sets a variable of the FOR loop that was entered as the given one.
    pub fn set_for_variable(&mut self, depth: usize, name: String, value: String) {
        if let Some(vars) = depth.checked_sub(1).and_then(|k| self.for_loops.get_mut(k)) {
            vars.insert(name, value);
        }
    }

    pub fn environment(&self) -> &Dict {
        self.environment_stack.last().expect("the environment stack is never empty")
    }

    /// The variables a bare or prefix `SET` lists, sorted case-insensitively by name.
    pub fn display_variables(&self) -> Vec<(String, String)> {
        let mut items: Vec<(String, String)> = self
            .environment()
            .borrow()
            .iter()
            .filter(|(name, _)| name.as_str() != "ERRORLEVEL")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        items.sort_by_key(|(name, _)| pystr::upper(name));
        items
    }

    pub fn delayexpand(&self) -> bool {
        *self.delayexpand_stack.last().unwrap_or(&false)
    }

    pub fn set_delayexpand(&mut self, v: bool) {
        if let Some(last) = self.delayexpand_stack.last_mut() {
            *last = v;
        }
    }

    pub fn cmdextended(&self) -> bool {
        *self.cmdextended_stack.last().unwrap_or(&true)
    }
}
