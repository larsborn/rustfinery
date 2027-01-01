//! The architectural state of the emulated x86 CPU, with the initial values that unicorn 2.1
//! gives a freshly created engine.

use super::flags::{Cc, CcOp, CC_ALL, DF_MASK};

pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RBX: usize = 3;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;

pub const SEG_ES: usize = 0;
pub const SEG_CS: usize = 1;
pub const SEG_SS: usize = 2;
pub const SEG_DS: usize = 3;
pub const SEG_FS: usize = 4;
pub const SEG_GS: usize = 5;

pub const TF_MASK: u64 = 0x100;
pub const IF_MASK: u64 = 0x200;
pub const IOPL_MASK: u64 = 0x3000;
pub const NT_MASK: u64 = 0x4000;
pub const RF_MASK: u64 = 0x10000;
pub const VM_MASK: u64 = 0x20000;
pub const AC_MASK: u64 = 0x40000;
pub const ID_MASK: u64 = 0x200000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub selector: u16,
    pub base: u64,
}

/// An 80 bit x87 register: the 64 bit significand and the sign and exponent word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct F80 {
    pub mant: u64,
    pub se: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fpu {
    pub regs: [F80; 8],
    /// `fpstt`, the top of stack.
    pub top: u8,
    /// `fpus` without the top of stack bits.
    pub fpus: u16,
    /// `fpuc`, the control word.
    pub fpuc: u16,
    /// `fptags`: true for an empty register.
    pub empty: [bool; 8],
    pub fpip: u64,
    pub fpop: u16,
    pub fpdp: u64,
    /// The rounding mode of the softfloat status, updated when the control word is loaded.
    pub round: super::x87::Round,
    /// `floatx80_rounding_precision` of the softfloat status (32, 64, 80; 0 before the first
    /// load of the control word, which acts as 80).
    pub prec: u8,
    pub fpcs: u16,
    pub fpds: u16,
    /// The padding after `fpds` in QEMU's CPU state, which MMX register 8 reaches.
    pub pad: u16,
    /// `ft0`, the temporary operand of the x87 helpers.
    pub ft0: F80,
}

impl Fpu {
    /// The full tag word, as `fnstenv` stores it.
    pub fn tag_word(&self) -> u16 {
        let mut tag = 0u16;
        for k in (0..8).rev() {
            tag <<= 2;
            if self.empty[k] {
                tag |= 3;
            } else {
                let r = self.regs[k];
                let exp = r.se & 0x7fff;
                if exp == 0 && r.mant == 0 {
                    tag |= 1;
                } else if exp == 0 || exp == 0x7fff || r.mant & (1 << 63) == 0 {
                    tag |= 2;
                }
            }
        }
        tag
    }
}

impl Default for Fpu {
    fn default() -> Self {
        // unicorn does not run QEMU's reset of the FPU: the control word is zero and no register
        // is tagged empty.
        Fpu { regs: [F80::default(); 8], top: 0, fpus: 0, fpuc: 0, empty: [false; 8], fpip: 0, fpop: 0, fpdp: 0, round: super::x87::Round::Nearest, prec: 0, fpcs: 0, fpds: 0, pad: 0, ft0: F80::default() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cpu {
    pub regs: [u64; 16],
    pub rip: u64,
    /// The bits of EFLAGS other than the six arithmetic flags and DF.
    pub eflags: u64,
    /// The direction flag.
    pub df: bool,
    pub cc: Cc,
    pub segs: [Segment; 6],
    pub xmm: [[u64; 2]; 16],
    pub mxcsr: u32,
    pub fpu: Fpu,
    pub cr: [u64; 5],
    pub dr: [u64; 8],
    pub efer: u64,
    /// Whether the CPU runs in 64 bit mode.
    pub long: bool,
    /// A counter that stands in for the time stamp counter.
    pub tsc: u64,
    /// State of QEMU that out of bounds MMX register accesses reach (see `sse.rs`).
    pub hidden: [u64; 2],
    /// The raw bytes of `mmx_status` (MMX register 11) and the padding after `mxcsr` (the high
    /// half of MMX register 12).
    pub mmx_status: u64,
    pub mxcsr_pad: u32,
    /// The parts of the softfloat states that `update_mxcsr_status` derives from MXCSR: the
    /// rounding mode and DAZ of the SSE status, and the flush to zero flag, which QEMU 5.0 sets
    /// in the x87 status instead of the SSE status.
    pub sse_rm: u8,
    pub sse_daz: bool,
    pub fp_ftz: bool,
    /// The descriptor table registers (base, limit) that LGDT and LIDT load, and the selectors
    /// of LLDT and LTR (only the null selector can be loaded without descriptors).
    pub gdt: (u64, u32),
    pub idt: (u64, u32),
    pub ldt_sel: u16,
    pub tr_sel: u16,
    pub xcr0: u64,
    pub kernel_gs_base: u64,
    /// A mode that the port does not emulate, entered by a write to a control register
    /// (paging, real mode); the next instruction ends the emulation as not implemented.
    pub unsupported: Option<&'static str>,
}

impl Cpu {
    pub fn new(long: bool) -> Cpu {
        Cpu {
            regs: [0; 16],
            rip: 0,
            eflags: 2,
            df: false,
            cc: Cc::default(),
            segs: [Segment::default(); 6],
            xmm: [[0; 2]; 16],
            mxcsr: 0,
            fpu: Fpu::default(),
            cr: [0x11, 0, 0, 0, 0x50200],
            dr: [0, 0, 0, 0, 0, 0, 0xffff_0ff0, 0x400],
            efer: if long { 0x500 } else { 0 },
            long,
            tsc: 0,
            hidden: [0; 2],
            mmx_status: 0,
            mxcsr_pad: 0,
            sse_rm: 0,
            sse_daz: false,
            fp_ftz: false,
            gdt: (0, 0),
            idt: (0, 0),
            ldt_sel: 0,
            tr_sel: 0,
            xcr0: 3,
            kernel_gs_base: 0,
            unsupported: None,
        }
    }

    /// The full EFLAGS value (`cpu_compute_eflags`).
    pub fn get_eflags(&self) -> u64 {
        self.eflags | self.cc.compute_all() | if self.df { DF_MASK } else { 0 }
    }

    /// `cpu_load_eflags(env, value, update_mask)`.
    pub fn load_eflags(&mut self, value: u64, update_mask: u64) {
        self.cc = Cc { op: CcOp::Eflags, src: value & CC_ALL, dst: 0, src2: 0, synced: CcOp::Eflags };
        self.df = value & DF_MASK != 0;
        let keep = self.eflags & !update_mask;
        self.eflags = (keep | (value & update_mask) | 2) & !(CC_ALL | DF_MASK);
    }

    /// `cpu_set_mxcsr`: MXCSR and the softfloat states derived from it.
    pub fn set_mxcsr(&mut self, v: u32) {
        self.mxcsr = v;
        self.sse_rm = ((v >> 13) & 3) as u8;
        self.sse_daz = v & 0x40 != 0;
        self.fp_ftz = v & 0x8000 != 0;
    }

    /// `cpu_set_fpuc`: the control word and the softfloat state derived from it.
    pub fn set_fpuc(&mut self, v: u16) {
        self.fpu.fpuc = v;
        self.fpu.round = super::x87::round_of(v);
        self.fpu.prec = match (v >> 8) & 3 {
            0 => 32,
            2 => 64,
            _ => 80,
        };
    }

    /// The softfloat status of the x87 helpers.
    pub fn fp_status(&self) -> super::softfloat::Status {
        super::softfloat::Status { rm: self.fpu.round as u8, flags: 0, prec: self.fpu.prec, ftz: self.fp_ftz, fiz: false }
    }

    /// The softfloat status of the SSE helpers.
    pub fn sse_status(&self) -> super::softfloat::Status {
        super::softfloat::Status { rm: self.sse_rm, flags: 0, prec: 0, ftz: false, fiz: self.sse_daz }
    }

    pub fn ip_mask(&self) -> u64 {
        if self.long {
            u64::MAX
        } else {
            0xffff_ffff
        }
    }
}
