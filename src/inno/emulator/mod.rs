//! Port of `refinery.lib.inno.emulator`: the IFPS emulator that runs the `[Code]` script of an
//! Inno Setup installer.
//!
//! - [`value`]: the variables of the runtime (`Variable`, `_DynamicArray`).
//! - [`core`]: `ExceptionHandler`, `_ScriptRun`, [`IFPSEmulator`] with the instruction loop, the
//!   calls that Setup makes into the script and the expansion of constants.
//! - [`externals`]: the emulated external functions (`@external`).
//! - [`host`]: the emulator as the `ScriptHost` of Setup's procedure (`installation.rs`).
//!
//! The Python generators become synchronous calls: every `yield from` is a nested call, and the
//! events go to the sink of [`IFPSEmulator::with_sink`]. `IFPSEmulator` and `InnoSetupEmulator`
//! are one type; `skip_unimplemented` (on by default) selects the behaviour of the latter.

pub mod core;
pub mod externals;
pub mod host;
pub mod install;
pub mod value;

pub use self::core::{CallState, Ctx, ExceptionHandler, HArg, IFPSEmulator, ScriptRun, Slot};
pub use self::value::{Data, Var, Variable};
