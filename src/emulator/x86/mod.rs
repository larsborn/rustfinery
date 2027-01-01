//! The x86 CPU of the emulator.

pub mod cpuid;
pub mod decode;
pub mod exec;
mod exec_ext;
pub mod flags;
pub mod regs;
pub mod softfloat;
mod sse;
mod sse4;
mod sse_fp;
pub mod state;
pub mod x87;
