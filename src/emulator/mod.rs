//! An emulator for x86 machine code in 32 and 64 bit user mode, the port of
//! `refinery.lib.emulator` with its default engine unicorn.
//!
//! - [`uc`] re-implements the unicorn engine (2.1.4) for x86: memory, registers, hooks and the
//!   way QEMU translates and runs code. The architectural results, including the values of
//!   undefined flags, are those of unicorn; they are checked against unicorn by the vectors of
//!   `conformance/tools/emu_vectors.py` in `tests/emu.rs`.
//! - [`x86`] is the CPU: decoder and interpreter.
//! - [`abstraction`] is the port of refinery's emulator abstraction layer
//!   (`refinery.lib.emulator.abstract` and `.uc`): mapping an executable, stack and heap, API
//!   trampolines, calls with calling conventions.
//!
//! The interpreter covers the integer instruction set, x87 (with QEMU's 80 bit softfloat and the
//! host C library for the transcendental instructions), MMX, SSE up to SSE4.2, AES-NI, PCLMULQDQ,
//! BMI1/BMI2, XSAVE, and the system instructions that user mode code can reach. Floating point
//! follows QEMU's softfloat bit for bit ([`x86::softfloat`]).
//!
//! What the interpreter does not emulate ends the emulation with
//! [`uc::UcError::NotImplemented`] and never produces a silent wrong result: paging and real
//! mode after a write to CR0, descriptor lookups in a GDT that LGDT installed, and
//! PCMPESTRI/PCMPESTRM with a length of 0x80000000 (which crashes unicorn).

pub mod abstraction;
pub mod intervals;
pub mod memory;
pub mod uc;
pub mod units;
pub mod x86;
