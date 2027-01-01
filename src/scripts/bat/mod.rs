//! The language `bat`: a port of `refinery.lib.scripts.bat`.
//!
//! A lexer, a parser and an emulator for batch scripts. The emulator executes nothing: it
//! starts no process and neither reads nor changes the files, the environment or the network
//! of the machine it runs on. Scripts see a synthetic environment and a dictionary of files.
//!
//! Not everything is reproducible: `%DATE%` and `%TIME%` show the current time, `%RANDOM%` is
//! random, and the name of the emulated host as well as the name of a script that was given
//! none are random, as in the reference.

pub mod emulator;
pub mod help;
pub mod lexer;
pub mod model;
pub mod parser;
pub mod pystr;
pub mod seta;
pub mod state;
pub mod synth;
pub mod unidata;
pub mod util;
pub mod win32const;

pub use emulator::{BatchEmulator, BatchEmulatorConfig, Emulation, IO};
pub use lexer::BatchLexer;
pub use parser::BatchParser;
pub use state::{BatchState, ExecutionContext, StateOptions};

/// Runs a computation on a thread with a large stack. Scripts may be nested up to
/// `state::DEPTH_LIMIT` levels, and both the parser and the emulator recurse for each level.
pub fn with_large_stack<T: Send>(f: impl FnOnce() -> T + Send) -> crate::error::Result<T> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn_scoped(scope, f)
            .map_err(|error| crate::error::Error::Value(format!("cannot start the emulation: {}", error)))?
            .join()
            .map_err(|_| crate::error::Error::Value("the emulation failed".into()))
    })
}
