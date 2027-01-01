//! The interpreter of `emulator.py`: `ExceptionHandler`, `_ScriptRun`, `IFPSEmulator` with its
//! instruction loop, the calls that Setup makes into the script, and the expansion of constants.
//!
//! Every `yield from` of the Python generators is a nested call; the events go to the sink that
//! [`IFPSEmulator::with_sink`] installs. A sink that returns `false` stops the emulation, which then
//! ends with `AbortEmulation` (like closing the Python generator).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Instant;

use indexmap::{IndexMap, IndexSet};

use crate::inno::archive::InnoArchive;
use crate::inno::config::IFPSEmulatorConfig;
use crate::inno::constants::Custom;
use crate::inno::delphi::numbers::{self, FormatSettings};
use crate::inno::delphi::runtime::Platform;
use crate::inno::delphi::variants::{VarType, VariantValue};
use crate::inno::delphi::x87::Real;
use crate::inno::emulation::{
    EmulatorErrorKind, Event, IFPSException, InnoError, InnoResult, NewEmulationError, NewFunctionCall,
    NewInstruction, NotImplementedKind, PSError,
};
use crate::inno::host::{machine_folders, HostSetup, SetupConstants};
use crate::inno::ifps::{
    Arg, AOp, COp, DeclSpec, Dialect, EHType, FunctionRef, IFPSFile, Instruction, Op, Operand, OperandIndex,
    Operator, Spec, TypeRef, Value, ValueData, VariableSpec, VariableType, TC,
};
use crate::inno::installation::{ArgumentKind, CurrentFile, CurrentFolder, InstalledPaths, SetupCall, CODE_CONSTANT};
use crate::inno::pascal::{self, chr, signed32, type_mismatch, Machine, Obj, Val};
use crate::inno::wizard::{ChoiceControl, StandIns, WizardForm};
use crate::inno::CaseInsensitiveDict;

use super::externals::{self, Handler};
use super::value::{self as v, Var};

const LONGEST_WIDE_STRING: usize = (0x7FFF_FFFF - 14) / 2;

/// The number of runs of the script that may nest in each other before the emulation ends as
/// Python's recursion limit ends it (`EmulatorMaxCalls`); see `bugs/inno_E2A.md`.
const MAX_NESTED_RUNS: usize = 40;

fn emulator_error(kind: EmulatorErrorKind, message: impl Into<String>) -> InnoError {
    InnoError::emulator(kind, message)
}

/// An element of the data stack: a variable, or the plain value that `Push` puts there.
#[derive(Clone, Debug)]
pub enum Slot {
    Var(Var),
    Raw(Val),
}

impl Slot {
    pub fn var(&self) -> InnoResult<&Var> {
        match self {
            Slot::Var(v) => Ok(v),
            Slot::Raw(x) => Err(InnoError::other("AttributeError", format!("'{}' object has no attribute 'deref'", x.repr()))),
        }
    }

    pub fn get(&self) -> Val {
        match self {
            Slot::Var(var) => v::get(var),
            Slot::Raw(x) => x.clone(),
        }
    }
}

/// `_CallState`: a function (its index in the file), an offset, and a stack base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallState {
    pub function: usize,
    pub ip: usize,
    pub sp: isize,
}

/// `ExceptionHandler`: one try statement whose blocks have not all ended.
#[derive(Clone, Debug)]
pub struct ExceptionHandler {
    pub finally_one: Option<usize>,
    pub catch_error: Option<usize>,
    pub finally_two: Option<usize>,
    pub handler_end: usize,
    pub function: usize,
    pub frame: usize,
    pub sp: isize,
    pub depth: usize,
    pub exception: Option<IFPSException>,
    pub exit_point: Option<usize>,
}

impl ExceptionHandler {
    fn resume(&self, ip: usize) -> CallState {
        CallState { function: self.function, ip, sp: self.sp }
    }
}

/// `_ScriptRun`: one run of the script from the call of one of its functions until it returns.
pub struct ScriptRun<'c> {
    pub dialect: Dialect,
    pub stack: Vec<Slot>,
    pub frames: Vec<CallState>,
    pub handlers: Vec<ExceptionHandler>,
    pub exit_point: Option<usize>,
    pub caller: Option<&'c ScriptRun<'c>>,
    pub in_flight: Rc<RefCell<Option<IFPSException>>>,
    pub depth: usize,
}

fn runtime_error(message: impl Into<String>) -> InnoError {
    InnoError::other("RuntimeError", message)
}

impl<'c> ScriptRun<'c> {
    pub fn new(dialect: Dialect, caller: Option<&'c ScriptRun<'c>>) -> ScriptRun<'c> {
        let (in_flight, depth) = match caller {
            None => (Rc::new(RefCell::new(None)), 0),
            Some(c) => {
                *c.in_flight.borrow_mut() = None;
                (c.in_flight.clone(), c.depth + c.frames.len() + 1)
            }
        };
        ScriptRun {
            dialect,
            stack: Vec::new(),
            frames: Vec::new(),
            handlers: Vec::new(),
            exit_point: None,
            caller,
            in_flight,
            depth,
        }
    }

    /// The error that `GetExceptionMessage` reads.
    pub fn current_exception(&self) -> Option<IFPSException> {
        let mut run: Option<&ScriptRun> = Some(self);
        while let Some(r) = run {
            if let Some(h) = r.handlers.last() {
                return h.exception.clone();
            }
            run = r.caller;
        }
        self.in_flight.borrow().clone()
    }

    fn install(&mut self, operands: &[Arg], function: usize, sp: isize) -> InnoResult<()> {
        let get = |k: usize| -> Option<usize> { operands.get(k).and_then(|a| a.as_int()).map(|i| i as usize) };
        let Some(handler_end) = get(3) else {
            return Err(runtime_error("The try statement has no end."));
        };
        self.handlers.push(ExceptionHandler {
            finally_one: get(0),
            catch_error: get(1),
            finally_two: get(2),
            handler_end,
            function,
            frame: self.frames.len(),
            sp,
            depth: self.stack.len(),
            exception: None,
            exit_point: None,
        });
        Ok(())
    }

    fn throw(&mut self, error: IFPSException) {
        *self.in_flight.borrow_mut() = Some(error);
    }

    fn unwind(&mut self) -> InnoResult<CallState> {
        while let Some(eh) = self.handlers.last_mut() {
            let (depth, frame) = (eh.depth, eh.frame);
            let ip = if let Some(ip) = eh.finally_one.take() {
                ip
            } else if let Some(ip) = eh.catch_error.take() {
                eh.exception = self.in_flight.borrow_mut().take();
                ip
            } else if let Some(ip) = eh.finally_two.take() {
                ip
            } else {
                self.handlers.pop();
                self.stack.truncate(depth);
                self.frames.truncate(frame);
                continue;
            };
            let resume = eh.resume(ip);
            self.stack.truncate(depth);
            self.frames.truncate(frame);
            return Ok(resume);
        }
        match self.in_flight.borrow_mut().take() {
            None => Err(runtime_error("No error is in flight.")),
            Some(error) => Err(InnoError::Ifps(error)),
        }
    }

    fn end_block(&mut self, block: EHType) -> InnoResult<Option<CallState>> {
        let frames = self.frames.len();
        let in_flight = self.in_flight.clone();
        let Some(eh) = self.handlers.last_mut().filter(|eh| eh.frame == frames) else {
            return Err(runtime_error(format!("The end of a {} block has no try statement in this function.", block.name())));
        };
        match block {
            EHType::Try => {
                if let Some(ip) = eh.finally_one.take() {
                    return Ok(Some(eh.resume(ip)));
                }
                if let Some(ip) = eh.finally_two {
                    eh.catch_error = None;
                    return Ok(Some(eh.resume(ip)));
                }
            }
            EHType::Finally => {
                if in_flight.borrow().is_some() {
                    if let Some(ip) = eh.catch_error.take() {
                        eh.exception = in_flight.borrow_mut().take();
                        return Ok(Some(eh.resume(ip)));
                    }
                }
                if let Some(ip) = eh.finally_two.take() {
                    return Ok(Some(eh.resume(ip)));
                }
            }
            EHType::Catch => {
                eh.catch_error = None;
                if let Some(ip) = eh.finally_two.take() {
                    return Ok(Some(eh.resume(ip)));
                }
                let eh = self.handlers.pop().unwrap();
                let after = self.after(&eh);
                return Ok(Some(eh.resume(after)));
            }
            EHType::SecondFinally => {}
        }
        let eh = self.handlers.pop().unwrap();
        if in_flight.borrow().is_some() {
            return Ok(None);
        }
        let after = self.after(&eh);
        Ok(Some(eh.resume(after)))
    }

    fn exit(&mut self, function: usize, offset: usize, sp: isize) -> Option<CallState> {
        let per_handler = self.dialect == Dialect::Inno7;
        if !per_handler {
            self.exit_point = Some(offset);
        }
        let frame = self.frames.len();
        while let Some(eh) = self.handlers.last_mut().filter(|eh| eh.frame >= frame) {
            let depth = eh.depth;
            let ip = if let Some(ip) = eh.finally_one.take() {
                ip
            } else if let Some(ip) = eh.finally_two.take() {
                ip
            } else {
                self.handlers.pop();
                self.stack.truncate(depth);
                continue;
            };
            if per_handler {
                eh.exit_point = Some(offset);
            }
            self.stack.truncate(depth);
            return Some(CallState { function, ip, sp });
        }
        self.exit_point = None;
        None
    }

    fn after(&self, eh: &ExceptionHandler) -> usize {
        let exit_point = if self.dialect == Dialect::Inno7 { eh.exit_point } else { self.exit_point };
        exit_point.unwrap_or(eh.handler_end)
    }
}

/// A function of the script as the interpreter runs it.
pub struct Code {
    pub function: FunctionRef,
    pub symbol: String,
    pub name: String,
    /// `str(function)`.
    pub text: String,
    pub decl: Option<DeclSpec>,
    pub body: Option<Vec<Instruction>>,
    pub offsets: HashMap<usize, usize>,
}

/// `_Stopwatch`: the time that one emulation spends while the emulator works. Python measures
/// processor time; this port measures elapsed time while the emulator works.
#[derive(Clone, Debug)]
pub struct Stopwatch {
    pub limit: f64,
    pub spent: f64,
    pub started: Instant,
}

impl Stopwatch {
    fn new(limit: f64) -> Stopwatch {
        Stopwatch { limit, spent: 0.0, started: Instant::now() }
    }

    fn resume(&mut self) {
        self.started = Instant::now();
    }

    fn pause(&mut self) {
        self.spent += self.started.elapsed().as_secs_f64();
    }

    pub fn expired(&self) -> bool {
        0.0 < self.limit && self.limit < self.spent + self.started.elapsed().as_secs_f64()
    }
}

/// `_check_agreement`: refuses a script that its Setup cannot run.
pub fn check_agreement(setup: &HostSetup, ifps: &IFPSFile, config: &IFPSEmulatorConfig, source: &str) -> InnoResult<()> {
    let platform = ifps.platform;
    if platform == Platform::Win64 && !config.x64 {
        return Err(InnoError::other("ValueError", "The script runs in a 64-bit Setup, which 32-bit Windows does not run."));
    }
    let release = &setup.release;
    let inno7 = ifps.dialect == Dialect::Inno7;
    if !release.is_current() && release.since(&[7, 0, 0])? != inno7 {
        let compiler = if inno7 { "Inno Setup 7 or later" } else { "a version of Inno Setup before 7" };
        return Err(InnoError::other(
            "ValueError",
            format!("{source} names Inno Setup {release}, but the script was compiled by {compiler}."),
        ));
    }
    if setup.platform != platform {
        let kind = if setup.platform == Platform::Win64 { "64-bit" } else { "32-bit" };
        let name = if platform == Platform::Win64 { "Win64" } else { "Win32" };
        return Err(InnoError::other(
            "ValueError",
            format!("The installer is a {kind} Setup, but its script was compiled for {name}."),
        ));
    }
    Ok(())
}

/// The classes of Setup's forms, which the emulator holds itself.
const FORM_CLASSES: [&str; 3] = ["TWizardForm", "TMainForm", "TUninstallProgressForm"];
const FORM_VARIABLES: [&str; 3] = ["WIZARDFORM", "MAINFORM", "UNINSTALLPROGRESSFORM"];
const LAYOUT_CLASSES: [&str; 7] =
    ["TObject", "TPersistent", "TComponent", "TControl", "TWinControl", "TCustomControl", "TGraphicControl"];
const APPEARANCE: [&str; 22] = [
    "anchors", "borderstyle", "color", "ctl3d", "cursor", "flat", "font", "hint", "itemcaption", "itemfontstyle",
    "itemlevel", "itemsubitem", "minitemheight", "offset", "parentcolor", "parentfont", "showhint", "showlines",
    "subitemfontstyle", "taborder", "tabstop", "wanttabs",
];

/// `_changes_choices`.
fn changes_choices(code: &Code) -> bool {
    let classname = code.decl.as_ref().and_then(|d| d.classname.clone());
    let mut name = code.name.clone();
    let classname = match classname.filter(|c| !c.is_empty()) {
        Some(c) => c,
        None => match code.name.split_once('.') {
            Some((c, n)) => {
                let c = c.to_string();
                name = n.to_string();
                c
            }
            None => return false,
        },
    };
    if classname == "Class" || LAYOUT_CLASSES.contains(&classname.as_str()) {
        return false;
    }
    let lower = name.to_lowercase();
    if lower.len() >= 3 && (lower.starts_with("get") || lower.starts_with("set")) && APPEARANCE.contains(&&lower[3..]) {
        return false;
    }
    true
}

fn holds_integer(code: TC) -> bool {
    code.integer() || code == TC::Enum || code == TC::Set
}

/// Converts the value of an immediate operand.
pub fn value_of(value: &Value) -> Val {
    match &value.value {
        ValueData::Int(i) => {
            if value.type_.borrow().code == TC::Set {
                Val::Set((*i).into())
            } else {
                Val::Int(*i)
            }
        }
        ValueData::Set(s) => Val::Set(s.clone()),
        ValueData::Float(f) => Val::Real(Real::Float(*f)),
        ValueData::Extended(r) => Val::Real(r.clone()),
        ValueData::Currency(c) => Val::Currency(c.clone()),
        ValueData::Str(s) => Val::Str(s.clone()),
        ValueData::Char(c) => Val::Str(chr(*c as i128)),
        ValueData::Bytes(_) => Val::Nil,
        ValueData::Function(f) => Val::Func(f.clone()),
    }
}

/// `_display` of `NewFunctionCall`.
pub fn display(value: &Val) -> String {
    match value {
        Val::Variant(var) => {
            if var.vtype == VarType::Empty.code() {
                return "Unassigned".into();
            }
            if var.vtype == VarType::Null.code() {
                return "Null".into();
            }
            match &var.value {
                VariantValue::Int(i) => i.to_string(),
                VariantValue::Float(f) => crate::value::float_repr(*f),
                VariantValue::Currency(c) => display(&Val::Currency(c.clone())),
                VariantValue::Str(s) => crate::inno::ifps::text::repr_str(s),
                VariantValue::Bool(b) => if *b { "True" } else { "False" }.into(),
                VariantValue::Array(items) => format!(
                    "[{}]",
                    items.iter().map(|i| display(&Val::Variant(i.clone()))).collect::<Vec<_>>().join(", ")
                ),
                VariantValue::None => "nil".into(),
                VariantValue::Object(o) => display(&pascal::object_value(o)),
            }
        }
        Val::Real(r @ Real::Extended(_)) => numbers::shortest(r),
        Val::Currency(c) => crate::inno::delphi::variants::currency_text(c, &FormatSettings::default()),
        Val::List(items) => format!("[{}]", items.iter().map(display).collect::<Vec<_>>().join(", ")),
        Val::Nil => "nil".into(),
        Val::Func(f) => f.borrow().repr(),
        other => other.repr(),
    }
}

/// Python's `str` of a value that a function of the script returned.
pub fn py_str(value: &Val) -> String {
    match value {
        Val::Str(s) => s.clone(),
        Val::Real(Real::Float(f)) => crate::value::float_repr(*f),
        Val::Func(f) => f.borrow().reference(false),
        other => other.repr(),
    }
}

/// The emulator of the IFPS runtime (`IFPSEmulator` and `InnoSetupEmulator`).
pub struct IFPSEmulator {
    pub config: IFPSEmulatorConfig,
    pub setup: HostSetup,
    /// Whether the emulator has the setup header of an installer (`setup_info is not None`).
    pub has_setup_info: bool,
    pub ifps: Rc<IFPSFile>,
    pub dialect: Dialect,
    pub machine_folders: IndexMap<String, String>,
    pub launch_folder: String,
    /// `InnoSetupEmulator`: an unimplemented function is skipped instead of raising `NeedSymbol`.
    pub skip_unimplemented: bool,
    pub codes: Vec<Rc<Code>>,
    function_index: HashMap<usize, usize>,
    form_variables: Vec<(usize, String)>,
    pub stopwatch: Option<Stopwatch>,
    variables_held_cache: HashMap<usize, usize>,
    globals: Option<Vec<Var>>,
    pub mutexes: IndexSet<String>,
    pub symbols: CaseInsensitiveDict<usize>,
    pub seconds_slept: f64,
    pub clock: u64,
    pub machine: Machine,
    pub wizard_form: Rc<RefCell<WizardForm>>,
    pub constants: Rc<SetupConstants>,
    pub current_folder: CurrentFolder,
    pub installed: InstalledPaths,
    pub current_file: Option<CurrentFile>,
    pub win32api_last_error: i128,
    pub sorted_process_ids: Vec<u32>,
    pub(crate) registry: &'static externals::Registry,
    sink: Option<*mut (dyn FnMut(&Event) -> bool + 'static)>,
    nested: usize,
    /// The `AppId` of the installer (`GetPreviousData` expands it).
    pub app_id: String,
    pub(crate) setup_info: Option<*const crate::inno::archive::records::TSetup>,
    /// A report of Setup's procedure that the sink refused; the emulation stops at the next check.
    pub(crate) stop_requested: bool,
    /// `InnoSetupEmulator.entries`: the entries of the installer as Setup loads them.
    pub entries: Option<crate::inno::installation::SetupEntries>,
}

/// The arguments of an emulated function: a value, or a variable for a parameter by reference.
#[derive(Clone, Debug)]
pub enum HArg {
    Val(Val),
    Var(Var),
}

impl HArg {
    pub fn val(&self) -> Val {
        match self {
            HArg::Val(x) => x.clone(),
            HArg::Var(var) => v::get(var),
        }
    }

    pub fn var(&self) -> InnoResult<&Var> {
        match self {
            HArg::Var(var) => Ok(var),
            HArg::Val(_) => Err(InnoError::type_error("expected a variable")),
        }
    }
}

/// The call of an emulated function: its arguments and the run of the script that calls it.
pub struct Ctx<'a> {
    pub name: String,
    pub args: Vec<HArg>,
    pub caller: Option<&'a ScriptRun<'a>>,
}

impl Ctx<'_> {
    pub fn val(&self, k: usize) -> Val {
        self.args.get(k).map(|a| a.val()).unwrap_or(Val::Nil)
    }

    pub fn int(&self, k: usize) -> InnoResult<i128> {
        match self.val(k) {
            Val::Int(i) => Ok(i),
            Val::Bool(b) => Ok(b as i128),
            other => Err(InnoError::type_error(format!("expected an integer, got {}", other.repr()))),
        }
    }

    pub fn str(&self, k: usize) -> InnoResult<String> {
        match self.val(k) {
            Val::Str(s) => Ok(s),
            other => Err(InnoError::type_error(format!("expected a string, got {}", other.repr()))),
        }
    }

    pub fn bool(&self, k: usize) -> InnoResult<bool> {
        Ok(self.val(k).truthy())
    }

    pub fn var(&self, k: usize) -> InnoResult<Var> {
        match self.args.get(k) {
            Some(a) => a.var().cloned(),
            None => Err(InnoError::type_error("missing argument")),
        }
    }
}

fn spec_local(index: i64) -> Option<Spec> {
    Some(Spec::Variable(VariableSpec::new(index, VariableType::Local)))
}

impl IFPSEmulator {
    /// `InnoSetupEmulator(archive, config)`.
    pub fn of_archive(archive: &InnoArchive, config: IFPSEmulatorConfig) -> InnoResult<IFPSEmulator> {
        let Some((script, codec, unicode, flags)) = archive.script_parameters() else {
            return Err(InnoError::other("ValueError", "The input archive does not contain a script."));
        };
        let ifps = IFPSFile::parse(script, codec, Some(unicode), flags)
            .map_err(|e| InnoError::other("ValueError", e.to_string()))?;
        let setup = HostSetup::of_installer(archive, &config)?;
        let app_id = crate::inno::installation::TextDirective::AppId.text(&archive.setup_info).unwrap_or_default();
        let mut emulator = IFPSEmulator::build(Rc::new(ifps), setup, true, config, "The installer")?;
        emulator.app_id = app_id;
        let (os, sp) = (emulator.config.windows_os_version, emulator.config.windows_sp_version);
        emulator.entries = Some(crate::inno::installation::SetupEntries::of(&archive.setup_info, os, sp));
        Ok(emulator)
    }

    /// `InnoSetupEmulator(ifps, config)` for a script without its installer.
    pub fn of_script(ifps: Rc<IFPSFile>, config: IFPSEmulatorConfig) -> InnoResult<IFPSEmulator> {
        let setup = HostSetup::of_bare_script(ifps.platform, &config);
        IFPSEmulator::build(ifps, setup, false, config, "The configured Setup version")
    }

    fn build(
        ifps: Rc<IFPSFile>,
        setup: HostSetup,
        has_setup_info: bool,
        config: IFPSEmulatorConfig,
        source: &str,
    ) -> InnoResult<IFPSEmulator> {
        check_agreement(&setup, &ifps, &config, source)?;
        let folders = machine_folders(&setup, &config)?;
        let launch_folder = setup.path_func()?.extract_dir(&config.executable);
        let dialect = ifps.dialect;
        let mut form_variables = Vec::new();
        for (index, variable) in ifps.globals.iter().enumerate() {
            if let Some(Spec::Name(name)) = &variable.spec {
                let upper = name.to_uppercase();
                if FORM_VARIABLES.contains(&upper.as_str()) {
                    form_variables.push((index, upper));
                }
            }
        }
        let mut codes = Vec::new();
        let mut function_index = HashMap::new();
        let mut symbols = CaseInsensitiveDict::new();
        for (k, f) in ifps.functions.iter().enumerate() {
            let fb = f.borrow();
            let body = fb.body.clone();
            let offsets = body.iter().flatten().enumerate().map(|(i, insn)| (insn.offset, i)).collect();
            codes.push(Rc::new(Code {
                function: f.clone(),
                symbol: fb.symbol.clone(),
                name: fb.name(),
                text: fb.reference(false),
                decl: fb.decl.clone(),
                body,
                offsets,
            }));
            function_index.insert(Rc::as_ptr(f) as *const u8 as usize, k);
            symbols.insert(&fb.name(), k);
        }
        let runtime = setup.runtime(FormatSettings::of_locale(config.lcid).map_err(|e| InnoError::other("KeyError", e))?)?;
        let machine = Machine { dialect, runtime };
        let form = Rc::new(RefCell::new(WizardForm::new(
            StandIns::of(&config),
            false,
            has_setup_info,
            setup.uninstallable.answer != Some(false),
        )));
        let constants = Rc::new(SetupConstants::new(setup.clone(), config.clone(), form.clone(), Some(folders.clone()))?);
        let current_folder = CurrentFolder::new(&launch_folder);
        let installed = InstalledPaths::new(current_folder.clone());
        let mut emulator = IFPSEmulator {
            config,
            setup,
            has_setup_info,
            ifps,
            dialect,
            machine_folders: folders,
            launch_folder,
            skip_unimplemented: true,
            codes,
            function_index,
            form_variables,
            stopwatch: None,
            variables_held_cache: HashMap::new(),
            globals: None,
            mutexes: IndexSet::new(),
            symbols,
            seconds_slept: 0.0,
            clock: 0,
            machine,
            wizard_form: form,
            constants,
            current_folder,
            installed,
            current_file: None,
            win32api_last_error: 0,
            sorted_process_ids: Vec::new(),
            registry: externals::registry(),
            sink: None,
            nested: 0,
            app_id: String::new(),
            setup_info: None,
            stop_requested: false,
            entries: None,
        };
        emulator.reset(false)?;
        Ok(emulator)
    }

    /// `reset`: the script starts over in a new Setup process with a new wizard form.
    pub fn reset(&mut self, walked: bool) -> InnoResult<&mut Self> {
        self.seconds_slept = 0.0;
        self.clock = 0;
        let settings = FormatSettings::of_locale(self.config.lcid).map_err(|e| InnoError::other("KeyError", e))?;
        self.machine = Machine { dialect: self.dialect, runtime: self.setup.runtime(settings)? };
        self.mutexes.clear();
        self.wizard_form = Rc::new(RefCell::new(WizardForm::new(
            StandIns::of(&self.config),
            walked,
            self.has_setup_info,
            self.setup.uninstallable.answer != Some(false),
        )));
        self.constants = Rc::new(SetupConstants::new(
            self.setup.clone(),
            self.config.clone(),
            self.wizard_form.clone(),
            Some(self.machine_folders.clone()),
        )?);
        self.current_folder = CurrentFolder::new(&self.launch_folder);
        self.installed = InstalledPaths::new(self.current_folder.clone());
        self.current_file = None;
        self.globals = None;
        self.win32api_last_error = 0;
        let mut pids: Vec<u32> = self.config.processes.iter().map(|(k, _)| *k).collect();
        pids.sort();
        self.sorted_process_ids = pids;
        Ok(self)
    }

    /// The index of a function of the file.
    pub fn function_index(&self, function: &FunctionRef) -> Option<usize> {
        self.function_index.get(&(Rc::as_ptr(function) as *const u8 as usize)).copied()
    }

    /// The global variables of the script.
    pub fn globals(&mut self) -> InnoResult<Vec<Var>> {
        if let Some(g) = &self.globals {
            return Ok(g.clone());
        }
        let ifps = self.ifps.clone();
        for g in &ifps.globals {
            self.reserve_variables(&g.type_, 1)?;
        }
        let mut globals = Vec::with_capacity(ifps.globals.len());
        for g in &ifps.globals {
            globals.push(v::new_var(&g.type_, g.spec.clone(), Vec::new())?);
        }
        self.globals = Some(globals.clone());
        Ok(globals)
    }

    fn refresh_form_variables(&mut self) -> InnoResult<()> {
        if self.form_variables.is_empty() {
            return Ok(());
        }
        let (created, main) = {
            let form = self.wizard_form.borrow();
            (form.created, form.main.is_some())
        };
        let globals = self.globals()?;
        for (index, name) in self.form_variables.clone() {
            let value = match name.as_str() {
                "WIZARDFORM" if created => Val::Obj(Obj::WizardForm),
                "MAINFORM" if main => Val::Obj(Obj::MainForm),
                _ => Val::Nil,
            };
            v::set_val(&globals[index], &value)?;
        }
        Ok(())
    }

    /// `_reserve_variables`.
    pub fn reserve_variables(&mut self, t: &TypeRef, count: usize) -> InnoResult<()> {
        let limit = self.config.max_array_length;
        if limit == 0 {
            return Ok(());
        }
        let held = if !t.borrow().code.container() {
            1
        } else {
            let key = Rc::as_ptr(t) as *const u8 as usize;
            *self.variables_held_cache.entry(key).or_insert_with(|| v::variables_held(&t.borrow()))
        };
        let n = count.saturating_mul(held);
        if limit < n {
            return Err(emulator_error(
                EmulatorErrorKind::EmulatorMaxArray,
                format!("Requested {n} variables of type {}, beyond the limit {limit}.", t.borrow()),
            ));
        }
        Ok(())
    }

    /// `_reserve_text`.
    pub fn reserve_text(&self, length: usize, wide: bool) -> InnoResult<()> {
        if wide && length > LONGEST_WIDE_STRING {
            return Err(InnoError::Ifps(pascal::delphi_error(&crate::inno::delphi::errors::DelphiError::EIntOverflow)));
        }
        let limit = self.config.max_string_length;
        if 0 < limit && limit < length {
            return Err(emulator_error(
                EmulatorErrorKind::EmulatorMaxString,
                format!("Requested string length {length} exceeds the limit {limit}."),
            ));
        }
        Ok(())
    }

    fn reserve_results(&mut self, value: &Val, arguments: &[HArg], result: Option<&Var>) -> InnoResult<()> {
        if let Val::Str(s) = value {
            self.reserve_text(s.chars().count(), true)?;
        }
        for a in arguments {
            if let HArg::Var(var) = a {
                if let Val::Str(s) = v::data(&v::deref(var)) {
                    self.reserve_text(s.chars().count(), true)?;
                }
            }
        }
        if let (Some(result), Val::List(items)) = (result, value) {
            let t = v::deref(result).borrow().type_.clone();
            let element = match &t.borrow().kind {
                crate::inno::ifps::TypeKind::TArray { type_ } => Some(type_.clone()),
                _ => None,
            };
            if let Some(element) = element {
                self.reserve_variables(&element, items.len())?;
            }
        }
        Ok(())
    }

    /// `unimplemented`: `NeedSymbol` for the base emulator; `InnoSetupEmulator` skips the call.
    fn unimplemented(&mut self, code: &Code, arguments: &[Slot], result: Option<&Var>) -> InnoResult<()> {
        if !self.skip_unimplemented {
            return Err(InnoError::NotImplemented { kind: NotImplementedKind::NeedSymbol, message: code.name.clone() });
        }
        if !arguments.is_empty() && changes_choices(code) {
            if let Ok(first) = arguments[0].var() {
                if let Val::Obj(Obj::Choice(c)) = v::data(&v::deref(first)) {
                    self.wizard_form.borrow_mut().touched(c);
                }
            }
        }
        if let Some(result) = result {
            let t = result.borrow().type_.clone();
            let tb = t.borrow();
            if !tb.container() && holds_integer(tb.code) {
                drop(tb);
                v::set_val(result, &Val::Int(1))?;
            }
        }
        for slot in arguments {
            let Ok(ptr) = slot.var() else { continue };
            if !v::is_pointer(ptr) {
                continue;
            }
            let var = v::deref(ptr);
            let t = var.borrow().type_.clone();
            let tb = t.borrow();
            if !tb.container() && holds_integer(tb.code) {
                drop(tb);
                v::set_val(&var, &Val::Int(1))?;
            }
        }
        Ok(())
    }

    /// Runs the given closure with a sink for the events of the emulation. The sink returns
    /// `false` to stop the emulation.
    pub fn with_sink<R>(&mut self, sink: &mut dyn FnMut(&Event) -> bool, f: impl FnOnce(&mut Self) -> R) -> R {
        let ptr: *mut (dyn FnMut(&Event) -> bool + '_) = sink;
        // SAFETY: the pointer is only used while `f` runs, during which `sink` is borrowed.
        let ptr: *mut (dyn FnMut(&Event) -> bool + 'static) = unsafe { std::mem::transmute(ptr) };
        let previous = self.sink.replace(ptr);
        let result = f(self);
        self.sink = previous;
        result
    }

    fn without_sink<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let previous = self.sink.take();
        let result = f(self);
        self.sink = previous;
        result
    }

    /// Reports an event to the sink.
    pub fn emit(&mut self, event: Event) -> InnoResult<()> {
        let Some(sink) = self.sink else {
            return Ok(());
        };
        if let Some(w) = &mut self.stopwatch {
            w.pause();
        }
        // SAFETY: see `with_sink`.
        let keep = unsafe { (*sink)(&event) };
        if let Some(w) = &mut self.stopwatch {
            w.resume();
        }
        if keep {
            Ok(())
        } else {
            Err(emulator_error(EmulatorErrorKind::AbortEmulation, "The consumer stopped the emulation."))
        }
    }

    /// `check_time`.
    pub fn check_time(&self) -> InnoResult<()> {
        if self.stop_requested {
            return Err(emulator_error(EmulatorErrorKind::AbortEmulation, "The consumer stopped the emulation."));
        }
        if let Some(w) = &self.stopwatch {
            if w.expired() {
                return Err(emulator_error(EmulatorErrorKind::EmulatorTimeout, ""));
            }
        }
        Ok(())
    }

    /// `_timed`: runs an emulation under a time limit.
    pub fn timed<T>(&mut self, max_seconds: Option<f64>, f: impl FnOnce(&mut Self) -> InnoResult<T>) -> InnoResult<T> {
        if max_seconds.is_none() && self.stopwatch.is_some() {
            return f(self);
        }
        let limit = max_seconds.unwrap_or(self.config.max_seconds as f64);
        let outer = self.stopwatch.replace(Stopwatch::new(limit));
        let result = f(self);
        self.stopwatch = outer;
        result
    }

    /// `emulate_function`: runs a function of the script with the given values.
    pub fn emulate_function(&mut self, function: usize, args: &[Val]) -> InnoResult<Val> {
        let dialect = self.dialect;
        self.timed(None, |emu| {
            let mut run = ScriptRun::new(dialect, None);
            emu.execute(&mut run, function, args, None, None)
        })
    }

    /// `_execute`: runs the function with the given values.
    pub fn execute(
        &mut self,
        run: &mut ScriptRun,
        function: usize,
        args: &[Val],
        types: Option<&[TypeRef]>,
        result_type: Option<TypeRef>,
    ) -> InnoResult<Val> {
        let code = self.codes[function].clone();
        let Some(decl) = &code.decl else {
            return Err(InnoError::not_implemented(format!("Do not know how to call {}.", code.text)));
        };
        self.refresh_form_variables()?;
        let (n, m) = (decl.parameters.len(), args.len());
        if n != m {
            return Err(InnoError::other("ValueError", format!("Function {} expects {n} arguments, only {m} were given.", code.text)));
        }
        for (index, (argument, parameter)) in args.iter().zip(&decl.parameters).enumerate() {
            let kind = match (&parameter.type_, types) {
                (Some(t), _) => t.clone(),
                (None, Some(types)) => types[index].clone(),
                (None, None) => return Err(InnoError::type_error("parameter without a type")),
            };
            let var = v::new_var(&kind, spec_local(index as i64 + 1), Vec::new())?;
            v::set_val(&var, argument)?;
            run.stack.push(Slot::Var(var));
        }
        run.stack.reverse();
        let mut result = None;
        if !decl.void {
            let t = decl.return_type.clone().or(result_type).ok_or_else(|| InnoError::type_error("result without a type"))?;
            let var = v::new_var(&t, Some(Spec::Variable(VariableSpec::new(0, VariableType::Argument))), Vec::new())?;
            run.stack.push(Slot::Var(var.clone()));
            result = Some(var);
        }
        self.interpret(run, function)?;
        Ok(result.map(|r| v::get(&r)).unwrap_or(Val::Nil))
    }

    /// `_setup_codes`.
    pub fn setup_code(&self, kind: ArgumentKind) -> TC {
        match kind {
            ArgumentKind::String => {
                if self.ifps.unicode {
                    TC::UnicodeString
                } else {
                    TC::AnsiString
                }
            }
            ArgumentKind::Integer => TC::S32,
            ArgumentKind::Boolean | ArgumentKind::Step => TC::U08,
            ArgumentKind::Page | ArgumentKind::Object => TC::Class,
        }
    }

    /// `_fits`: whether the declaration of a function of the script takes the call of Setup.
    pub fn fits(&self, function: usize, call: &SetupCall) -> bool {
        let Some(decl) = &self.codes[function].decl else {
            return false;
        };
        if decl.parameters.len() != call.parameters.len() {
            return false;
        }
        for (parameter, (kind, by_value)) in decl.parameters.iter().zip(&call.parameters) {
            if parameter.const_ != *by_value {
                return false;
            }
            if let Some(t) = &parameter.type_ {
                if t.borrow().code != self.setup_code(*kind) {
                    return false;
                }
            }
        }
        match call.result {
            None => decl.void,
            Some(kind) => {
                if decl.void {
                    return false;
                }
                match &decl.return_type {
                    None => true,
                    Some(t) => t.borrow().code == self.setup_code(kind),
                }
            }
        }
    }

    /// `call_from_setup`: calls a function of the script as Setup does.
    pub fn call_from_setup(&mut self, function: usize, arguments: &[Val], call: &SetupCall, caller: Option<&ScriptRun>) -> InnoResult<Val> {
        if !self.fits(function, call) {
            return Err(emulator_error(
                EmulatorErrorKind::EmulatorUndefined,
                format!("Setup calls {} as {call}, which its declaration does not take.", self.codes[function].name),
            ));
        }
        let types: Vec<TypeRef> = call.parameters.iter().map(|(kind, _)| v::primitive(self.setup_code(*kind))).collect();
        let result = call.result.map(|kind| v::primitive(self.setup_code(kind)));
        if self.nested >= MAX_NESTED_RUNS {
            return Err(emulator_error(
                EmulatorErrorKind::EmulatorMaxCalls,
                format!("Calling {} exceeded the recursion limit of Python.", self.codes[function].name),
            ));
        }
        self.nested += 1;
        let mut run = ScriptRun::new(self.dialect, caller);
        let r = self.execute(&mut run, function, arguments, Some(&types), result);
        self.nested -= 1;
        r
    }

    /// `call_by_name`: calls a function of the script by name as Setup's `CodeRunner` finds it.
    pub fn call_by_name(&mut self, name: &str, arguments: &[Val], call: &SetupCall, caller: Option<&ScriptRun>) -> InnoResult<Val> {
        let Some(&function) = self.symbols.get(name) else {
            return Err(InnoError::DelphiException("Script error: Could not call proc".into()));
        };
        self.call_from_setup(function, arguments, call, caller)
    }

    /// Expands constants with code constants that run inside the run of the caller.
    pub fn expand_with(&mut self, text: &str, custom: Option<&Custom>, caller: Option<&ScriptRun>) -> InnoResult<String> {
        let constants = self.constants.clone();
        let mut run_code = |function: &str, argument: &str| -> InnoResult<String> {
            let value = self.call_by_name(function, &[Val::str(argument)], &CODE_CONSTANT, caller)?;
            Ok(py_str(&value))
        };
        constants.expand(text, Some(&mut run_code), custom)
    }

    /// `expand`: expands a text of the setup; each code constant runs in a new run of the script.
    pub fn expand(&mut self, text: &str, custom: Option<&Custom>) -> InnoResult<String> {
        self.expand_with(text, custom, None)
    }

    /// `expand_constant`: expands the constants as Setup does, with one optional custom constant;
    /// the calls of a code constant are not reported.
    pub fn expand_constant(&mut self, text: &str, custom: Option<(&str, &str)>) -> InnoResult<String> {
        let custom = custom.map(|(k, val)| {
            let mut c = Custom::new();
            c.insert(k.to_string(), val.to_string());
            c
        });
        self.without_sink(|emu| emu.timed(None, |emu| emu.expand_with(text, custom.as_ref(), None)))
    }

    /// `registry_key_exists`.
    pub fn registry_key_exists(&self, key: &str) -> InnoResult<bool> {
        use crate::inno::constants::ConstantHost;
        self.constants.registry("", None, key)
    }

    /// `temporary_directory`.
    pub fn temporary_directory(&self) -> String {
        self.constants.temporary_directory()
    }

    fn resolve(&self, run: &ScriptRun, globals: &[Var], function: usize, sp: isize, spec: &VariableSpec) -> InnoResult<Var> {
        let index = |k: isize| -> InnoResult<Var> {
            let len = run.stack.len() as isize;
            let k = if k < 0 { k + len } else { k };
            if k < 0 || k >= len {
                return Err(InnoError::other("IndexError", "list index out of range"));
            }
            run.stack[k as usize].var().cloned()
        };
        let i = spec.index as isize;
        match spec.type_ {
            VariableType::Argument => {
                let void = match &self.codes[function].decl {
                    Some(d) => d.void,
                    None => return Err(InnoError::other("AttributeError", "'NoneType' object has no attribute 'void'")),
                };
                index(sp - if void { i - 1 } else { i })
            }
            VariableType::Global => {
                globals.get(spec.index as usize).cloned().ok_or_else(|| InnoError::other("IndexError", "list index out of range"))
            }
            VariableType::Local => index(sp + i),
        }
    }

    fn getvar(&self, run: &ScriptRun, globals: &[Var], function: usize, sp: isize, op: &Operand) -> InnoResult<Var> {
        let Some(spec) = &op.variable else {
            return Err(InnoError::type_error("Attempting to retrieve variable for an immediate operand."));
        };
        let var = self.resolve(run, globals, function, sp, spec)?;
        let k = match &op.index {
            None => return Ok(var),
            Some(OperandIndex::Int(i)) => *i as i128,
            Some(OperandIndex::Var(s)) => {
                let x = v::get(&self.resolve(run, globals, function, sp, s)?);
                match x.as_int() {
                    Some(i) => i,
                    None => return Err(InnoError::type_error("'<=' not supported")),
                }
            }
        };
        let var = v::deref(&var);
        let len = v::length(&var)? as i128;
        if !(0 <= k && k < len) {
            return Err(InnoError::Ifps(self.index_error(&var, k)));
        }
        v::at(&var, k as usize)
    }

    fn index_error(&self, array: &Var, index: i128) -> IFPSException {
        if self.dialect == Dialect::Inno6 {
            return IFPSException::of_kind(PSError::OutOfRange);
        }
        let kind = if array.borrow().type_.borrow().code == TC::StaticArray { "Static array" } else { "Array" };
        let len = v::length(array).unwrap_or(0);
        IFPSException::new(
            Some(format!("{kind} index out of bounds ({}). Length is {len}.", signed32(index))),
            PSError::CustomError,
            None,
            false,
        )
    }

    fn gettyped(&self, run: &ScriptRun, globals: &[Var], function: usize, sp: isize, op: &Operand) -> InnoResult<(TypeRef, Val)> {
        if op.immediate() {
            if let Some(constant) = &op.value {
                return Ok((constant.type_.clone(), value_of(constant)));
            }
        }
        let var = v::deref(&self.getvar(run, globals, function, sp, op)?);
        let t = var.borrow().type_.clone();
        Ok((t, v::get(&var)))
    }

    fn getval(&self, run: &ScriptRun, globals: &[Var], function: usize, sp: isize, op: &Operand) -> InnoResult<Val> {
        if op.immediate() {
            return Ok(op.value.as_ref().map(value_of).unwrap_or(Val::Nil));
        }
        Ok(v::get(&self.getvar(run, globals, function, sp, op)?))
    }

    /// `_interpret`: emulates the given run of the script from the start of the given function.
    pub fn interpret(&mut self, run: &mut ScriptRun, function: usize) -> InnoResult<()> {
        let globals = self.globals()?;
        let max_call_stack = self.config.max_call_stack;
        let max_data_stack = self.config.max_data_stack;
        let max_opcodes = self.config.max_opcodes;
        let log_opcodes = self.config.log_opcodes;
        let depth = run.depth;
        let mut function = function;
        let mut ip: usize = 0;
        let mut sp: isize = run.stack.len() as isize - 1;
        let mut raised: Option<IFPSException> = None;
        let mut failed_call = false;
        let mut unwind = false;
        let mut jump = false;

        loop {
            if let Some(error) = raised.take() {
                failed_call = error.failed_call;
                run.throw(error);
                unwind = true;
            }
            if unwind {
                unwind = false;
                let position = run.unwind()?;
                function = position.function;
                ip = position.ip;
                sp = position.sp;
                if failed_call && run.in_flight.borrow().is_none() {
                    raised = Some(IFPSException::of_kind(PSError::CouldNotCallProc));
                    continue;
                }
                failed_call = false;
            }
            if 0 < max_call_stack && max_call_stack < depth + run.frames.len() {
                return Err(emulator_error(EmulatorErrorKind::EmulatorMaxCalls, ""));
            }
            let code = self.codes[function].clone();

            let Some(body) = &code.body else {
                raised = self.call_external(run, &code)?;
                match run.frames.pop() {
                    None => {
                        if raised.is_none() {
                            return Ok(());
                        }
                    }
                    Some(state) => {
                        function = state.function;
                        ip = state.ip;
                        sp = state.sp;
                    }
                }
                continue;
            };

            loop {
                let Some(&index) = code.offsets.get(&ip) else {
                    return Err(InnoError::emulator(
                        EmulatorErrorKind::EmulatorException,
                        format!("In {}, no instruction starts at 0x{ip:X}.", code.symbol),
                    ));
                };
                let insn = &body[index];
                if self.clock & 0xFF == 0 {
                    self.check_time()?;
                }
                if 0 < max_opcodes && max_opcodes < self.clock {
                    return Err(emulator_error(EmulatorErrorKind::EmulatorExecutionLimit, ""));
                }
                if 0 < max_data_stack && max_data_stack < run.stack.len() {
                    return Err(emulator_error(EmulatorErrorKind::EmulatorMaxStack, ""));
                }
                if log_opcodes {
                    let instruction = insn.repr().unwrap_or_default();
                    self.emit(Event::Instruction(NewInstruction { function: code.symbol.clone(), instruction, offset: ip }))?;
                }
                ip += insn.size();
                self.clock += 1;
                let step = self.step(run, &globals, function, sp, insn, &mut jump);
                match step {
                    Ok(Flow::Next) => {}
                    Ok(Flow::Goto(target)) => ip = target,
                    Ok(Flow::Switch(state)) => {
                        function = state.function;
                        ip = state.ip;
                        sp = state.sp;
                        let same = std::ptr::eq(Rc::as_ptr(&self.codes[function]), Rc::as_ptr(&code));
                        if same && code.body.is_some() {
                            continue;
                        }
                        break;
                    }
                    Ok(Flow::Call(target)) => {
                        run.frames.push(CallState { function, ip, sp });
                        function = target;
                        ip = 0;
                        sp = run.stack.len() as isize - 1;
                        break;
                    }
                    Ok(Flow::Return) => {
                        let keep = (sp + 1).max(0) as usize;
                        run.stack.truncate(keep);
                        match run.frames.pop() {
                            None => {
                                if run.in_flight.borrow().is_none() {
                                    return Ok(());
                                }
                                unwind = true;
                            }
                            Some(state) => {
                                function = state.function;
                                ip = state.ip;
                                sp = state.sp;
                            }
                        }
                        break;
                    }
                    Ok(Flow::Unwind) => {
                        unwind = true;
                        break;
                    }
                    Err(InnoError::Ifps(error)) => {
                        raised = Some(error);
                        break;
                    }
                    Err(e @ InnoError::Emulator { .. }) => return Err(e),
                    Err(e) => return Err(self.failed_instruction(e, &code, insn)),
                }
            }
        }
    }

    /// `_failed_instruction`.
    fn failed_instruction(&self, error: InnoError, code: &Code, insn: &Instruction) -> InnoError {
        let position = format!("In {} at 0x{:X} (cycle {})", code.symbol, insn.offset, self.clock);
        if let InnoError::Delphi(d) = &error {
            if d.is_undefined() {
                return emulator_error(EmulatorErrorKind::EmulatorUndefined, format!("{position}: {}", d.message()));
            }
        }
        let repr = insn.repr().unwrap_or_default();
        emulator_error(
            EmulatorErrorKind::EmulatorException,
            format!("{position}, emulation of {repr} failed: {}", error.message()),
        )
    }

    fn step(&mut self, run: &mut ScriptRun, globals: &[Var], function: usize, sp: isize, insn: &Instruction, jump: &mut bool) -> InnoResult<Flow> {
        let machine = &self.machine;
        let op = |k: usize| insn.op(k).map_err(|e| InnoError::type_error(e.to_string()));
        let target = |k: usize| -> InnoResult<usize> {
            insn.operands.get(k).and_then(|a| a.as_int()).map(|i| i as usize).ok_or_else(|| InnoError::type_error("no jump target"))
        };
        match insn.opcode {
            Op::Nop => {}
            Op::Assign => {
                let dst = v::deref(&self.getvar(run, globals, function, sp, op(0)?)?);
                let src = op(1)?;
                let (st, sv, source) = if src.immediate() {
                    let c = src.value.as_ref().ok_or_else(|| InnoError::type_error("no value"))?;
                    (c.type_.clone(), value_of(c), None)
                } else {
                    let s = v::deref(&self.getvar(run, globals, function, sp, src)?);
                    let t = s.borrow().type_.clone();
                    let d = if v::is_container(&s) { v::get(&s) } else { v::data(&s) };
                    (t, d, Some(s))
                };
                let dst_type = dst.borrow().type_.clone();
                if v::is_container(&dst) || st.borrow().code == TC::Pointer {
                    if !pascal::assignable(&dst_type.borrow(), &st.borrow(), machine) {
                        return Err(type_mismatch());
                    }
                    match &source {
                        Some(s) => v::set_var(&dst, s)?,
                        None => v::set_val(&dst, &sv)?,
                    }
                } else {
                    let stored = pascal::store(&dst_type.borrow(), &st.borrow(), &sv, machine)?;
                    v::set_data(&dst, stored);
                }
            }
            Op::Calculate => {
                let Some(Operator::A(aop)) = insn.operator else {
                    return Err(InnoError::type_error(format!("Operator for {} was not an AOp.", insn.opcode)));
                };
                let target_var = v::deref(&self.getvar(run, globals, function, sp, op(0)?)?);
                let (st, sv) = self.gettyped(run, globals, function, sp, op(1)?)?;
                let tt = target_var.borrow().type_.clone();
                let result = pascal::calculate(aop, &tt.borrow(), &v::data(&target_var), &st.borrow(), &sv, machine)?;
                match &result {
                    Val::Str(s) => self.reserve_text(s.chars().count(), true)?,
                    Val::Variant(x) => {
                        if let VariantValue::Str(s) = &x.value {
                            self.reserve_text(s.chars().count(), true)?;
                        }
                    }
                    _ => {}
                }
                v::set_data(&target_var, result);
            }
            Op::Push => {
                let x = self.getval(run, globals, function, sp, op(0)?)?;
                run.stack.push(Slot::Raw(x));
            }
            Op::PushVar => {
                let var = self.getvar(run, globals, function, sp, op(0)?)?;
                run.stack.push(Slot::Var(var));
            }
            Op::Pop => {
                run.stack.pop().ok_or_else(|| InnoError::other("IndexError", "pop from empty list"))?;
            }
            Op::Call => {
                let callee = insn.callee().map_err(|e| InnoError::type_error(e.to_string()))?;
                let index = self.function_index(&callee).ok_or_else(|| InnoError::other("KeyError", "unknown function"))?;
                return Ok(Flow::Call(index));
            }
            Op::Jump => return Ok(Flow::Goto(target(0)?)),
            Op::JumpTrue | Op::JumpFalse => {
                let (t, x) = self.gettyped(run, globals, function, sp, op(1)?)?;
                let truth = pascal::truth(&t.borrow(), &x)?;
                if truth == (insn.opcode == Op::JumpTrue) {
                    return Ok(Flow::Goto(target(0)?));
                }
            }
            Op::Ret => {
                if let Some(position) = run.exit(function, insn.offset, sp) {
                    return Ok(Flow::Switch(position));
                }
                return Ok(Flow::Return);
            }
            Op::StackType => {
                return Err(InnoError::NotImplemented { kind: NotImplementedKind::OpCodeNotImplemented, message: insn.opcode.to_string() });
            }
            Op::PushType => {
                let Some(Arg::Type(t)) = insn.operands.first() else {
                    return Err(InnoError::type_error("PushType without a type"));
                };
                self.reserve_variables(t, 1)?;
                let index = run.stack.len() as isize - sp;
                let var = v::new_var(t, spec_local(index as i64), Vec::new())?;
                run.stack.push(Slot::Var(var));
            }
            Op::Compare => {
                let Some(Operator::C(cop)) = insn.operator else {
                    return Err(InnoError::type_error(format!("Operator for {} was not a COp.", insn.opcode)));
                };
                let (lt, lv) = self.gettyped(run, globals, function, sp, op(1)?)?;
                let (rt, rv) = self.gettyped(run, globals, function, sp, op(2)?)?;
                let truth = pascal::compare(cop, &lt.borrow(), &lv, &rt.borrow(), &rv, machine)?;
                let into = v::deref(&self.getvar(run, globals, function, sp, op(0)?)?);
                let it = into.borrow().type_.clone();
                let b = pascal::boolean(&it.borrow(), truth, machine)?;
                v::set_data(&into, b);
            }
            Op::CallVar => {
                let call = self.getval(run, globals, function, sp, op(0)?)?;
                let index = match call {
                    Val::Int(i) => {
                        let n = self.codes.len() as i128;
                        let k = if i < 0 { i + n } else { i };
                        if k < 0 || k >= n {
                            return Err(InnoError::other("IndexError", "list index out of range"));
                        }
                        Some(k as usize)
                    }
                    Val::Func(f) => self.function_index(&f),
                    _ => None,
                };
                if let Some(index) = index {
                    return Ok(Flow::Call(index));
                }
            }
            Op::SetPtr => {
                let dst = self.getvar(run, globals, function, sp, op(0)?)?;
                let src = self.getvar(run, globals, function, sp, op(1)?)?;
                v::setptr(&dst, &src, false)?;
            }
            Op::SetPtrToCopy => {
                let dst = self.getvar(run, globals, function, sp, op(0)?)?;
                let src = op(1)?;
                match &src.value {
                    None => {
                        let s = self.getvar(run, globals, function, sp, src)?;
                        v::setptr(&dst, &s, true)?;
                    }
                    Some(constant) => {
                        let s = v::new_with(&constant.type_, &value_of(constant))?;
                        v::setptr(&dst, &s, false)?;
                    }
                }
            }
            Op::BooleanNot | Op::IntegerNot | Op::Neg => {
                let var = v::deref(&self.getvar(run, globals, function, sp, op(0)?)?);
                let t = var.borrow().type_.clone();
                let x = v::data(&var);
                let r = match insn.opcode {
                    Op::BooleanNot => pascal::logical_not(&t.borrow(), &x, &machine.runtime)?,
                    Op::IntegerNot => pascal::invert(&t.borrow(), &x, &machine.runtime)?,
                    _ => pascal::negate(&t.borrow(), &x, &machine.runtime)?,
                };
                v::set_data(&var, r);
            }
            Op::SetFlag => {
                let condition = match insn.operands.first() {
                    Some(Arg::Operand(o)) => o,
                    _ => return Err(InnoError::type_error("SetFlag without a condition")),
                };
                let negated = matches!(insn.operands.get(1), Some(Arg::Bool(true)));
                let (t, x) = self.gettyped(run, globals, function, sp, condition)?;
                *jump = pascal::truth(&t.borrow(), &x)? ^ negated;
            }
            Op::JumpFlag => {
                if *jump {
                    return Ok(Flow::Goto(target(0)?));
                }
            }
            Op::PushEH => run.install(&insn.operands, function, sp)?,
            Op::PopEH => {
                let block = insn.operands.first().and_then(|a| a.as_int()).and_then(EHType::from_int);
                let Some(block) = block else {
                    return Err(InnoError::other("ValueError", "invalid EHType"));
                };
                return match run.end_block(block)? {
                    None => Ok(Flow::Unwind),
                    Some(position) => Ok(Flow::Switch(position)),
                };
            }
            Op::Inc | Op::Dec => {
                let counter = v::deref(&self.getvar(run, globals, function, sp, op(0)?)?);
                let t = counter.borrow().type_.clone();
                let r = pascal::step(&t.borrow(), &v::data(&counter), insn.opcode == Op::Inc, machine)?;
                v::set_data(&counter, r);
            }
            Op::JumpPop1 => {
                run.stack.pop();
                return Ok(Flow::Goto(target(0)?));
            }
            Op::JumpPop2 => {
                run.stack.pop();
                run.stack.pop();
                return Ok(Flow::Goto(target(0)?));
            }
            #[allow(unreachable_patterns)]
            _ => return Err(runtime_error(format!("Function contains invalid opcode at 0x{:X}.", insn.offset))),
        }
        Ok(Flow::Next)
    }

    /// The call of a function without body: an emulated function. Returns the error that the
    /// script receives.
    fn call_external(&mut self, run: &mut ScriptRun, code: &Code) -> InnoResult<Option<IFPSException>> {
        let decl = code.decl.as_ref();
        let namespace = decl.and_then(|d| d.classname.clone().filter(|c| !c.is_empty()).or_else(|| d.module.clone())).unwrap_or_default();
        let name = code.name.clone();
        let handler: Option<&Handler> = self.registry.get(&namespace, &name);
        let (void, argc) = match (decl, handler) {
            (Some(d), _) => (d.void, d.argc() + d.method as usize),
            (None, Some(h)) => (h.void, h.spec.len()),
            (None, None) => (true, 0),
        };
        let rpos = if void { 0 } else { 1 };
        let len = run.stack.len();
        if len < argc + rpos {
            return Err(InnoError::emulator(
                EmulatorErrorKind::EmulatorException,
                format!(
                    "Cannot call {}; {argc} arguments + {rpos} return values expected, but stack size is only {len}.",
                    code.text
                ),
            ));
        }
        let args: Vec<Slot> = (rpos..argc + rpos).map(|k| run.stack[len - 1 - k].clone()).collect();
        let result_var = if void { None } else { run.stack.last().map(|s| s.var().cloned()).transpose()? };
        if self.config.log_calls {
            let shown = args.iter().map(|a| display(&a.get())).collect();
            self.emit(Event::FunctionCall(NewFunctionCall { name: code.text.clone(), args: shown }))?;
        }
        let form_member = decl.filter(|_| FORM_CLASSES.contains(&namespace.as_str()));
        if let Some(d) = form_member.filter(|_| !args.is_empty() && matches!(args[0].get(), Val::Nil)) {
            let kind = if d.method { PSError::NullPointerException } else { PSError::CouldNotCallProc };
            return Ok(Some(IFPSException::new(None, kind, Some(name), true)));
        }
        let Some(handler) = handler else {
            self.unimplemented(code, &args, result_var.as_ref())?;
            return Ok(None);
        };
        if handler.spec.len() != argc || handler.void && !void {
            let shape = |argc: usize, void: bool| {
                let arguments = if argc == 1 { "argument" } else { "arguments" };
                let result = if void { "no result" } else { "a result" };
                format!("{argc} {arguments} and {result}")
            };
            let failure = format!(
                "the emulation takes {}, the call passes {}",
                shape(handler.spec.len(), handler.void),
                shape(argc, void)
            );
            self.emit(Event::EmulationError(NewEmulationError { name: name.clone(), message: failure.clone() }))?;
            return Ok(Some(IFPSException::new(Some(failure), PSError::Exception, Some(name), false)));
        }
        let mut hargs = Vec::with_capacity(args.len());
        for (slot, byref) in args.iter().zip(handler.spec) {
            if *byref {
                hargs.push(HArg::Var(slot.var()?.clone()));
            } else {
                hargs.push(HArg::Val(slot.get()));
            }
        }
        let call = handler.call;
        let outcome = {
            let mut ctx = Ctx { name: name.clone(), args: hargs, caller: Some(&*run) };
            match call(self, &mut ctx) {
                Ok(value) => match self.reserve_results(&value, &ctx.args, result_var.as_ref()) {
                    Ok(()) => Ok(value),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            }
        };
        match outcome {
            Ok(value) => {
                if let Some(result) = &result_var {
                    v::set_val(result, &value)?;
                }
                Ok(None)
            }
            Err(e @ InnoError::Emulator { .. }) => Err(e),
            Err(InnoError::Delphi(d)) if d.is_undefined() => {
                Err(emulator_error(EmulatorErrorKind::EmulatorUndefined, format!("Calling {name}: {}", d.message())))
            }
            Err(InnoError::Ifps(error)) => Ok(Some(IFPSException::new(Some(error.message), error.kind, Some(name), error.failed_call))),
            Err(e) if e.is_delphi_exception() => {
                Ok(Some(IFPSException::new(Some(self.setup.error_text(&e)), PSError::Exception, Some(name), false)))
            }
            Err(e) => {
                let failure = e.to_display_string();
                self.emit(Event::EmulationError(NewEmulationError { name: name.clone(), message: failure.clone() }))?;
                Ok(Some(IFPSException::new(Some(failure), PSError::Exception, Some(name), false)))
            }
        }
    }
}

/// What the interpreter does after an instruction.
enum Flow {
    Next,
    Goto(usize),
    /// Continues at a position of the run (a finally block, or after a try statement).
    Switch(CallState),
    Call(usize),
    Return,
    Unwind,
}

#[allow(dead_code)]
fn _unused(_: AOp, _: COp, _: ChoiceControl) {}
