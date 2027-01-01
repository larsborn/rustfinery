//! A port of the parts of the [capstone](https://www.capstone-engine.org) disassembler 5.0.9
//! that refinery uses (units `opc` and `asm`): `cs_disasm` without detail, Intel syntax for
//! x86, with the exact `mnemonic`, `op_str`, `size` and `bytes` of every instruction and the
//! same stopping behaviour (disassembly ends at the first invalid instruction).
//!
//! The decoder and printer tables are translated mechanically from capstone's TableGen output
//! by the scripts in `temp/capstone/tools/`; the surrounding C code is ported by hand.
//!
//! Supported: x86 in 16, 32 and 64 bit mode, MIPS32/MIPS64 and PowerPC 32/64, all little
//! endian, exactly the modes that `opc` selects. ARM is not ported: `opc` lists it in its
//! engine table but not among the choices of its `mode` argument, so it cannot be reached;
//! `disasm` returns `NotImplemented` for it.
//!
//! Where capstone reads uninitialised or invalid memory, the port picks a fixed value: the
//! operand size of the previous memory operand (`x86opsize`) starts at 0, an instruction
//! without a mapping entry gets the public id 0, and register number 0 has the empty name.
//! None of these cases is reached by any recorded vector.

mod mcinst;
mod mips;
pub mod opc;
mod ppc;
mod x86;

/// A disassembled instruction, as returned by capstone's `cs_disasm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insn {
    pub address: u64,
    pub size: u16,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
}

/// An immediate (`X86_OP_IMM`) or memory (`X86_OP_MEM`) operand of capstone's x86 detail;
/// register operands are not reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86Operand {
    /// Whether this is a memory operand.
    pub mem: bool,
    /// `op.imm` for an immediate, `op.mem.disp` for a memory operand.
    pub value: i64,
    /// Whether the base register of a memory operand is `rip`.
    pub base_rip: bool,
}

/// `cs_disasm` for x86 (`bits` is 16, 32 or 64) with `CS_OPT_DETAIL` enabled: the instructions
/// and, for each, the immediate and memory operands of its detail in capstone's order.
pub fn disasm_x86_detail(code: &[u8], offset: u64, bits: u32, count: usize) -> Vec<(Insn, Vec<X86Operand>)> {
    x86::disasm_detail(code, offset, count, bits)
}

/// The architectures and modes that refinery's `opc` unit can select.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X16,
    X32,
    X64,
    Arm,
    Mips32,
    Mips64,
    Ppc32,
    Ppc64,
}

impl Arch {
    /// The architecture for one of the mode names of `opc` (`x16`, `x32`, `x64`, `arm`,
    /// `mips32`, `mips64`, `ppc32`, `ppc64`).
    pub fn from_name(name: &str) -> Option<Arch> {
        Some(match name {
            "x16" => Arch::X16,
            "x32" => Arch::X32,
            "x64" => Arch::X64,
            "arm" => Arch::Arm,
            "mips32" => Arch::Mips32,
            "mips64" => Arch::Mips64,
            "ppc32" => Arch::Ppc32,
            "ppc64" => Arch::Ppc64,
            _ => return None,
        })
    }
}

/// Returned for architectures whose port is not finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotImplemented(pub Arch);

impl std::fmt::Display for NotImplemented {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "disassembly for {:?} is not implemented", self.0)
    }
}

impl std::error::Error for NotImplemented {}

/// `cs_disasm(handle, code, len(code), offset, count)`: disassemble at most `count`
/// instructions (0 means no limit), stopping at the first invalid one.
pub fn disasm(arch: Arch, code: &[u8], offset: u64, count: usize) -> Result<Vec<Insn>, NotImplemented> {
    match arch {
        Arch::X16 => Ok(x86::disasm(code, offset, count, 16)),
        Arch::X32 => Ok(x86::disasm(code, offset, count, 32)),
        Arch::X64 => Ok(x86::disasm(code, offset, count, 64)),
        Arch::Mips32 => Ok(mips::disasm(code, offset, count, 32)),
        Arch::Mips64 => Ok(mips::disasm(code, offset, count, 64)),
        Arch::Ppc32 => Ok(ppc::disasm(code, offset, count, 32)),
        Arch::Ppc64 => Ok(ppc::disasm(code, offset, count, 64)),
        other => Err(NotImplemented(other)),
    }
}
