//! Errors of the engine and of units.
//!
//! The variants mirror the exception classes that the Python reference implementation raises,
//! because the kind of an error decides how the engine handles it: a missing variable delays an
//! argument, a partial result can be recovered with `-L`, and so on.

use std::fmt;

#[derive(Debug, Clone)]
pub enum Error {
    /// An argument could not be converted (`ArgumentTypeError`).
    Argument(String),
    /// An expression is not valid Python syntax (`ParserError`).
    Syntax(String),
    /// The command line of a unit was invalid (`ArgparseError`).
    Usage(String),
    /// An expression refers to a variable that does not exist (`ParserVariableMissing`).
    VariableMissing(String),
    /// A unit could not fully process its input, but produced a partial result.
    Partial { message: String, partial: Vec<u8> },
    /// Any other failure of a unit while processing data (`RefineryException`, `ValueError`, ...).
    Value(String),
    Type(String),
    Key(String),
    Index(String),
    Overflow(String),
    ZeroDivision(String),
    /// A failure that terminates the pipeline (`RefineryCriticalException`).
    Critical(String),
    Io(String),
    /// The unit or feature exists in the reference implementation but not here yet.
    NotImplemented(String),
    /// An argument cannot be evaluated before the data that the unit processes is available.
    TooLazy,
    /// An expression that has variables and therefore has to wait for the data.
    Pending(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The name of the Python exception class that this error corresponds to.
    pub fn python_name(&self) -> &'static str {
        match self {
            Error::Argument(_) => "ArgumentTypeError",
            Error::Syntax(_) => "ParserError",
            Error::Usage(_) => "ArgparseError",
            Error::VariableMissing(_) => "ParserVariableMissing",
            Error::Partial { .. } => "RefineryPartialResult",
            Error::Value(_) => "ValueError",
            Error::Type(_) => "TypeError",
            Error::Key(_) => "KeyError",
            Error::Index(_) => "IndexError",
            Error::Overflow(_) => "OverflowError",
            Error::ZeroDivision(_) => "ZeroDivisionError",
            Error::Critical(_) => "RefineryCriticalException",
            Error::Io(_) => "OSError",
            Error::NotImplemented(_) => "NotImplementedError",
            Error::TooLazy => "TooLazy",
            Error::Pending(_) => "TooLazy",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Error::Partial { message, .. } => message,
            Error::Argument(m)
            | Error::Syntax(m)
            | Error::Usage(m)
            | Error::VariableMissing(m)
            | Error::Value(m)
            | Error::Type(m)
            | Error::Key(m)
            | Error::Index(m)
            | Error::Overflow(m)
            | Error::ZeroDivision(m)
            | Error::Critical(m)
            | Error::Io(m)
            | Error::Pending(m)
            | Error::NotImplemented(m) => m,
            Error::TooLazy => "the argument cannot be evaluated without data",
        }
    }

    pub fn value(message: impl Into<String>) -> Error {
        Error::Value(message.into())
    }

    pub fn argument(message: impl Into<String>) -> Error {
        Error::Argument(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}
