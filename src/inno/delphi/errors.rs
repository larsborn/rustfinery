//! Port of `refinery.lib.inno.delphi.errors`: exceptions of the Delphi run-time library and their
//! messages.
//!
//! The Python class hierarchy becomes one enum, [`DelphiError`]; the predicates
//! [`DelphiError::is_math_error`], [`DelphiError::is_variant_error`] and
//! [`DelphiError::is_delphi_exception`] stand for `isinstance` checks against the base classes.
//! `Undefined` is not a `DelphiException` in Python either; it is a variant here so that every
//! function of the Delphi layer can return one error type.

use std::fmt;

/// Messages of exceptions that the Delphi run-time library raises, named as in its unit
/// `SysConst`.
#[allow(non_snake_case, non_upper_case_globals)]
pub mod SysConst {
    pub const SDivByZero: &str = "Division by zero";
    pub const SIntOverflow: &str = "Integer overflow";
    pub const SOperationAborted: &str = "Operation aborted";
    pub const SInvalidInteger: &str = "'%s' is not a valid integer value";
    pub const SInvalidOp: &str = "Invalid floating point operation";
    pub const SZeroDivide: &str = "Floating point division by zero";
    pub const SOverflow: &str = "Floating point overflow";
    pub const SUnderflow: &str = "Floating point underflow";

    /// Python's `SysConst.X % text` for a message with one `%s`.
    pub fn format(message: &str, text: &str) -> String {
        message.replacen("%s", text, 1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelphiError {
    /// `EConvertError(message)`.
    EConvertError(String),
    /// A bare `EMathError()`, raised for an unmasked fault without a dedicated class (denormal
    /// operand, precision); its message is empty.
    EMathError,
    EInvalidOp,
    EZeroDivide,
    EOverflow,
    EUnderflow,
    EDivByZero,
    EIntOverflow,
    EVariantTypeCastError { source: String, target: String },
    EVariantOverflowError { source: String, target: String },
    EVariantInvalidOpError,
    /// `Undefined(message)`: Delphi's result depends on state that the model does not have.
    Undefined(String),
}

impl DelphiError {
    pub fn type_cast(source: impl Into<String>, target: impl Into<String>) -> DelphiError {
        DelphiError::EVariantTypeCastError { source: source.into(), target: target.into() }
    }

    pub fn overflow(source: impl Into<String>, target: impl Into<String>) -> DelphiError {
        DelphiError::EVariantOverflowError { source: source.into(), target: target.into() }
    }

    /// The name of the Python class.
    pub fn class_name(&self) -> &'static str {
        match self {
            DelphiError::EConvertError(_) => "EConvertError",
            DelphiError::EMathError => "EMathError",
            DelphiError::EInvalidOp => "EInvalidOp",
            DelphiError::EZeroDivide => "EZeroDivide",
            DelphiError::EOverflow => "EOverflow",
            DelphiError::EUnderflow => "EUnderflow",
            DelphiError::EDivByZero => "EDivByZero",
            DelphiError::EIntOverflow => "EIntOverflow",
            DelphiError::EVariantTypeCastError { .. } => "EVariantTypeCastError",
            DelphiError::EVariantOverflowError { .. } => "EVariantOverflowError",
            DelphiError::EVariantInvalidOpError => "EVariantInvalidOpError",
            DelphiError::Undefined(_) => "Undefined",
        }
    }

    /// The message, as `str(exception)` gives it in Python.
    pub fn message(&self) -> String {
        match self {
            DelphiError::EConvertError(m) | DelphiError::Undefined(m) => m.clone(),
            DelphiError::EMathError => String::new(),
            DelphiError::EInvalidOp => SysConst::SInvalidOp.into(),
            DelphiError::EZeroDivide => SysConst::SZeroDivide.into(),
            DelphiError::EOverflow => SysConst::SOverflow.into(),
            DelphiError::EUnderflow => SysConst::SUnderflow.into(),
            DelphiError::EDivByZero => SysConst::SDivByZero.into(),
            DelphiError::EIntOverflow => SysConst::SIntOverflow.into(),
            DelphiError::EVariantTypeCastError { source, target } => {
                format!("Could not convert variant of type ({source}) into type ({target})")
            }
            DelphiError::EVariantOverflowError { source, target } => {
                format!("Overflow while converting variant of type ({source}) into type ({target})")
            }
            DelphiError::EVariantInvalidOpError => "Invalid variant operation".into(),
        }
    }

    /// Whether the exception is an `EMathError` (floating-point errors of the FPU).
    pub fn is_math_error(&self) -> bool {
        matches!(
            self,
            DelphiError::EMathError
                | DelphiError::EInvalidOp
                | DelphiError::EZeroDivide
                | DelphiError::EOverflow
                | DelphiError::EUnderflow
        )
    }

    /// Whether the exception is an `EVariantError`.
    pub fn is_variant_error(&self) -> bool {
        matches!(
            self,
            DelphiError::EVariantTypeCastError { .. }
                | DelphiError::EVariantOverflowError { .. }
                | DelphiError::EVariantInvalidOpError
        )
    }

    /// Whether the exception is a `DelphiException`, i.e. anything but `Undefined`.
    pub fn is_delphi_exception(&self) -> bool {
        !matches!(self, DelphiError::Undefined(_))
    }

    pub fn is_undefined(&self) -> bool {
        matches!(self, DelphiError::Undefined(_))
    }
}

impl fmt::Display for DelphiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for DelphiError {}

pub type DResult<T> = std::result::Result<T, DelphiError>;
