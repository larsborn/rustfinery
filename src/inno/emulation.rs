//! Port of the parts of `refinery.lib.inno.emulation` that Setup's host model needs: the
//! exceptions that the Python code raises across the host, wizard, constants and expressions, and
//! the enumerations of entries.
//!
//! Python raises a zoo of exception classes; the Rust port carries them in one enum,
//! [`InnoError`], whose [`InnoError::class_name`] names the Python class and whose
//! [`InnoError::message`] is `str(exception)`. Predicates stand for `isinstance` checks against
//! the base classes (`DelphiException`, `InternalError`, `NotImplementedError`,
//! `EmulatorException`, `TimeoutError`).

use std::fmt;

use crate::inno::delphi::errors::DelphiError;

/// The subclasses of `EmulatorException`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EmulatorErrorKind {
    EmulatorException,
    AbortEmulation,
    EmulatorTimeout,
    EmulatorEndless,
    EmulatorExecutionLimit,
    EmulatorMaxStack,
    EmulatorMaxCalls,
    EmulatorMaxArray,
    EmulatorMaxString,
    EmulatorUndefined,
    EmulatorMemoryError,
}

impl EmulatorErrorKind {
    pub fn name(self) -> &'static str {
        match self {
            EmulatorErrorKind::EmulatorException => "EmulatorException",
            EmulatorErrorKind::AbortEmulation => "AbortEmulation",
            EmulatorErrorKind::EmulatorTimeout => "EmulatorTimeout",
            EmulatorErrorKind::EmulatorEndless => "EmulatorEndless",
            EmulatorErrorKind::EmulatorExecutionLimit => "EmulatorExecutionLimit",
            EmulatorErrorKind::EmulatorMaxStack => "EmulatorMaxStack",
            EmulatorErrorKind::EmulatorMaxCalls => "EmulatorMaxCalls",
            EmulatorErrorKind::EmulatorMaxArray => "EmulatorMaxArray",
            EmulatorErrorKind::EmulatorMaxString => "EmulatorMaxString",
            EmulatorErrorKind::EmulatorUndefined => "EmulatorUndefined",
            EmulatorErrorKind::EmulatorMemoryError => "EmulatorMemoryError",
        }
    }

    /// `isinstance(e, TimeoutError)`.
    pub fn is_timeout(self) -> bool {
        matches!(
            self,
            EmulatorErrorKind::EmulatorTimeout | EmulatorErrorKind::EmulatorEndless | EmulatorErrorKind::EmulatorExecutionLimit
        )
    }
}

/// The subclasses of `NotImplementedError` that the emulator raises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NotImplementedKind {
    /// A plain `NotImplementedError`: a value or behaviour that the emulator does not have.
    NotImplementedError,
    NeedSymbol,
    OpCodeNotImplemented,
}

/// Every exception that the host layer (and later the emulator) raises.
#[derive(Clone, Debug, PartialEq)]
pub enum InnoError {
    /// An exception of the Delphi run-time library (`refinery.lib.inno.delphi`).
    Delphi(DelphiError),
    /// A bare `DelphiException(message)`, as the wizard's check lists raise it.
    DelphiException(String),
    /// `expressions.ExpressionError(message)`, a `DelphiException`.
    Expression(String),
    /// `InternalError(reason)`, or its subclass `constants.ConstantError` when `constant` is set.
    Internal { reason: String, constant: bool },
    /// `NotImplementedError(message)` and its subclasses.
    NotImplemented { kind: NotImplementedKind, message: String },
    /// `pathfunc.PathFuncError(message)`.
    PathFunc(String),
    /// An `EmulatorException` subclass.
    Emulator { kind: EmulatorErrorKind, message: String },
    /// Any other Python exception, by class name and message (a `RuntimeError`, `ValueError`, ...).
    Other { class: String, message: String },
    /// `pascal.IFPSException`: an error of the script, which its exception handlers can handle.
    Ifps(IFPSException),
}

/// `pascal.PSError`: the kinds of runtime error that Pascal Script distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PSError {
    InvalidType = 2,
    InvalidOpcodeParameter = 6,
    OutOfRange = 10,
    TypeMismatch = 12,
    DivideByZero = 15,
    MathError = 16,
    CouldNotCallProc = 17,
    OutOfRecordRange = 18,
    Exception = 20,
    NullPointerException = 21,
    CustomError = 24,
}

impl PSError {
    /// The message of an error of this kind that carries no exception of Delphi.
    pub fn text(self) -> &'static str {
        match self {
            PSError::InvalidType => "Invalid Type",
            PSError::InvalidOpcodeParameter => "Invalid Opcode Parameter",
            PSError::OutOfRange => "Out Of Range",
            PSError::TypeMismatch => "Type Mismatch",
            PSError::DivideByZero => "divide by Zero",
            PSError::MathError => "Math error",
            PSError::CouldNotCallProc => "Could not call proc",
            PSError::OutOfRecordRange => "Out of Record Fields Range",
            PSError::Exception => "Exception: ",
            PSError::NullPointerException => "Null Pointer Exception",
            PSError::CustomError => "",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PSError::InvalidType => "InvalidType",
            PSError::InvalidOpcodeParameter => "InvalidOpcodeParameter",
            PSError::OutOfRange => "OutOfRange",
            PSError::TypeMismatch => "TypeMismatch",
            PSError::DivideByZero => "DivideByZero",
            PSError::MathError => "MathError",
            PSError::CouldNotCallProc => "CouldNotCallProc",
            PSError::OutOfRecordRange => "OutOfRecordRange",
            PSError::Exception => "Exception",
            PSError::NullPointerException => "NullPointerException",
            PSError::CustomError => "CustomError",
        }
    }
}

/// `pascal.IFPSException`: an error of the script with its kind, the message that
/// `GetExceptionMessage` reads, the emulated function that it escaped from, and whether that
/// function also reported that it could not be called.
#[derive(Clone, Debug, PartialEq)]
pub struct IFPSException {
    pub kind: PSError,
    pub message: String,
    pub called: Option<String>,
    pub failed_call: bool,
}

impl IFPSException {
    pub fn new(message: Option<String>, kind: PSError, called: Option<String>, failed_call: bool) -> IFPSException {
        let message = message.unwrap_or_else(|| kind.text().to_string());
        IFPSException { kind, message, called, failed_call }
    }

    /// `IFPSException(message)` with the kind `Exception`.
    pub fn msg(message: impl Into<String>) -> IFPSException {
        IFPSException::new(Some(message.into()), PSError::Exception, None, false)
    }

    /// `IFPSException(kind=kind)`.
    pub fn of_kind(kind: PSError) -> IFPSException {
        IFPSException::new(None, kind, None, false)
    }

    /// `str(exception)`: the message, framed with the name of the called function.
    pub fn report(&self) -> String {
        match &self.called {
            None => self.message.clone(),
            Some(called) => format!("Error calling {called}: {}", self.message),
        }
    }
}

impl From<IFPSException> for InnoError {
    fn from(e: IFPSException) -> Self {
        InnoError::Ifps(e)
    }
}

pub type InnoResult<T> = Result<T, InnoError>;

impl InnoError {
    pub fn internal(reason: impl Into<String>) -> InnoError {
        InnoError::Internal { reason: reason.into(), constant: false }
    }

    /// `constants.ConstantError(reason)`.
    pub fn constant(reason: impl Into<String>) -> InnoError {
        InnoError::Internal { reason: reason.into(), constant: true }
    }

    pub fn not_implemented(message: impl Into<String>) -> InnoError {
        InnoError::NotImplemented { kind: NotImplementedKind::NotImplementedError, message: message.into() }
    }

    pub fn expression(message: impl Into<String>) -> InnoError {
        InnoError::Expression(message.into())
    }

    pub fn emulator(kind: EmulatorErrorKind, message: impl Into<String>) -> InnoError {
        InnoError::Emulator { kind, message: message.into() }
    }

    pub fn other(class: impl Into<String>, message: impl Into<String>) -> InnoError {
        InnoError::Other { class: class.into(), message: message.into() }
    }

    /// The name of the Python class.
    pub fn class_name(&self) -> String {
        match self {
            InnoError::Delphi(e) => e.class_name().into(),
            InnoError::DelphiException(_) => "DelphiException".into(),
            InnoError::Expression(_) => "ExpressionError".into(),
            InnoError::Internal { constant: true, .. } => "ConstantError".into(),
            InnoError::Internal { constant: false, .. } => "InternalError".into(),
            InnoError::NotImplemented { kind, .. } => match kind {
                NotImplementedKind::NotImplementedError => "NotImplementedError".into(),
                NotImplementedKind::NeedSymbol => "NeedSymbol".into(),
                NotImplementedKind::OpCodeNotImplemented => "OpCodeNotImplemented".into(),
            },
            InnoError::PathFunc(_) => "PathFuncError".into(),
            InnoError::Emulator { kind, .. } => kind.name().into(),
            InnoError::Other { class, .. } => class.clone(),
            InnoError::Ifps(_) => "IFPSException".into(),
        }
    }

    /// `isinstance(e, IFPSException)`.
    pub fn is_ifps_exception(&self) -> bool {
        matches!(self, InnoError::Ifps(_))
    }

    /// `type_mismatch()`.
    pub fn type_mismatch() -> InnoError {
        InnoError::Ifps(IFPSException::of_kind(PSError::TypeMismatch))
    }

    /// A Python `TypeError(message)`.
    pub fn type_error(message: impl Into<String>) -> InnoError {
        InnoError::other("TypeError", message)
    }

    /// `str(exception)`.
    pub fn message(&self) -> String {
        match self {
            InnoError::Delphi(e) => e.message(),
            InnoError::Internal { reason, .. } => format!("Internal error: {reason}"),
            InnoError::DelphiException(m)
            | InnoError::Expression(m)
            | InnoError::PathFunc(m)
            | InnoError::NotImplemented { message: m, .. }
            | InnoError::Emulator { message: m, .. }
            | InnoError::Other { message: m, .. } => m.clone(),
            InnoError::Ifps(e) => e.report(),
        }
    }

    /// `refinery.lib.tools.exception_to_string`: the longest string argument, stripped, or the
    /// class name for an exception without arguments. For `InternalError` the argument is the
    /// framed text.
    pub fn to_display_string(&self) -> String {
        let message = self.message();
        if message.is_empty() {
            return self.class_name();
        }
        message.trim().to_string()
    }

    /// `isinstance(e, DelphiException)`.
    pub fn is_delphi_exception(&self) -> bool {
        match self {
            InnoError::Delphi(e) => e.is_delphi_exception(),
            InnoError::DelphiException(_) | InnoError::Expression(_) | InnoError::Internal { .. } => true,
            _ => false,
        }
    }

    /// `isinstance(e, InternalError)`.
    pub fn is_internal(&self) -> bool {
        matches!(self, InnoError::Internal { .. })
    }

    /// The reason of an `InternalError`.
    pub fn reason(&self) -> Option<&str> {
        match self {
            InnoError::Internal { reason, .. } => Some(reason),
            _ => None,
        }
    }

    /// `isinstance(e, NotImplementedError)`.
    pub fn is_not_implemented(&self) -> bool {
        matches!(self, InnoError::NotImplemented { .. })
    }

    /// `isinstance(e, EmulatorException)`.
    pub fn is_emulator_exception(&self) -> bool {
        matches!(self, InnoError::Emulator { .. })
    }
}

impl fmt::Display for InnoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for InnoError {}

impl From<DelphiError> for InnoError {
    fn from(e: DelphiError) -> Self {
        InnoError::Delphi(e)
    }
}

macro_rules! str_enum {
    ($(#[$m:meta])* $name:ident { $($v:ident),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name { $($v),* }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$v),*];

            /// The value of the Python `StrEnum` member.
            pub fn value(self) -> &'static str {
                match self { $($name::$v => stringify!($v)),* }
            }

            pub fn from_value(value: &str) -> Option<$name> {
                Self::ALL.iter().copied().find(|v| v.value() == value)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.value())
            }
        }
    };
}

pub(crate) use str_enum;

str_enum!(
    /// The setup events that the emulator sends to the script.
    SetupEvent {
        InitializeSetup, InitializeWizard, CurStepChanged, ShouldSkipPage, CurPageChanged, PrepareToInstall,
        CheckPassword, CheckSerial, NextButtonClick, UpdateReadyMemo, RegisterExtraCloseApplicationsResources,
        NeedRestart, RegisterPreviousData, GetCustomSetupExitCode, DeinitializeSetup,
    }
);

str_enum!(
    /// The parameters of an entry through which Setup runs code of the script.
    EntryParameter { Check, BeforeInstall, AfterInstall, Field, Components, Tasks, Languages }
);

str_enum!(
    /// The sections of an installer whose entries Setup processes.
    EntrySection {
        Types, Components, Tasks, Dirs, Files, Icons, INI, Registry, InstallDelete, UninstallDelete, Run,
        UninstallRun,
    }
);

str_enum!(
    /// The fields of entries whose constants Setup expands.
    EntryField {
        Description, GroupDescription, Name, Filename, Parameters, WorkingDir, StatusMsg, Verb, RunOnceId,
        Source, DestName, ExtractArchivePassword, DownloadUserName, DownloadPassword, DownloadISSigSource,
        IconFilename, Comment, AppUserModelID, Section, Key, String, Subkey, ValueName, ValueData,
    }
);

/// An entry of an installer: its section, its number in that section, and the field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntryLocation {
    pub section: EntrySection,
    pub number: usize,
    pub field: Option<EntryField>,
}

impl fmt::Display for EntryLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] entry {}", self.section, self.number)?;
        if let Some(field) = self.field {
            write!(f, ", {field}")?;
        }
        Ok(())
    }
}

/// `NewEmulationError`: a call of an emulated function that failed with an error of the emulator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewEmulationError {
    pub name: String,
    pub message: String,
}

impl fmt::Display for NewEmulationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "emulation of {} failed: {}", self.name, self.message)
    }
}

/// `NewFunctionCall`: a call of an external function with its arguments. The arguments are kept
/// as their text (`_display` of the Python value), which is all that `str(event)` shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewFunctionCall {
    pub name: String,
    pub args: Vec<String>,
}

impl fmt::Display for NewFunctionCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.name, self.args.join(", "))
    }
}

/// `NewScriptError`: a call of the script by Setup that ended with an unhandled script error. The
/// name is `str(name)` and `args` the Python `repr` of the tuple of arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewScriptError {
    pub name: String,
    pub args: String,
    pub message: String,
    pub entry: Option<EntryLocation>,
}

impl fmt::Display for NewScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.entry {
            Some(entry) => write!(f, "script error in {} of {}: {}", self.name, entry, self.message),
            None => write!(f, "script error in {}{}: {}", self.name, self.args, self.message),
        }
    }
}

/// `NewInstruction`: an executed instruction, by the symbol of its function, its offset, and the
/// `repr` of the instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewInstruction {
    pub function: String,
    pub instruction: String,
    pub offset: usize,
}

/// The events that the emulator reports to its sink (the values that the Python generators yield).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    FunctionCall(NewFunctionCall),
    EmulationError(NewEmulationError),
    ScriptError(NewScriptError),
    Instruction(NewInstruction),
    /// `NewPassword`.
    Password(String),
    /// `NewMutex`.
    Mutex(String),
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::FunctionCall(e) => write!(f, "{e}"),
            Event::EmulationError(e) => write!(f, "{e}"),
            Event::ScriptError(e) => write!(f, "{e}"),
            Event::Instruction(e) => write!(f, "{}", e.instruction),
            Event::Password(p) | Event::Mutex(p) => f.write_str(p),
        }
    }
}
