//! Log messages of units.
//!
//! Units write log messages to standard error in the format of the reference implementation:
//! `(12:34:56) warning in unit: message`. Whether a message is written depends on the verbosity
//! that the command line of the unit selects. A unit that is used as a library is *detached*: it
//! logs nothing and reports problems as errors instead.

use std::io::Write;

use crate::args::parse::Generic;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Shown with `-vv`.
    Debug,
    /// Shown with `-v`.
    Info,
    Warning,
    Failure,
    /// Shown unless the unit is quiet.
    Always,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Debug => "verbose",
            Level::Info => "comment",
            Level::Warning => "warning",
            Level::Failure => "failure",
            Level::Always => "message",
        }
    }
}

/// Whether a message of the given level would be written for a unit with these options.
pub fn enabled(generic: &Generic, level: Level) -> bool {
    if generic.quiet || !generic.attached {
        return false;
    }
    match level {
        Level::Debug => generic.verbose >= 2,
        Level::Info => generic.verbose >= 1,
        _ => true,
    }
}

/// Writes a log message of a unit if its options ask for messages of that level; returns
/// whether they do.
pub fn log(unit: &str, generic: &Generic, level: Level, message: &str) -> bool {
    if !enabled(generic, level) {
        return false;
    }
    let now = chrono::Local::now().format("%H:%M:%S");
    let stderr = std::io::stderr();
    let mut lock = stderr.lock();
    let _ = writeln!(lock, "({}) {} in {}: {}", now, level.name(), unit.replace('_', "-"), message);
    true
}
