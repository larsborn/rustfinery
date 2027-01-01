//! String instructions and the integer instructions of the two byte opcode map.

use super::decode::*;
use super::exec::{not_implemented, Exc, Flow, Loc, X, R};
use super::flags::*;
use super::state::*;
use crate::emulator::uc::Host;

/// The value that RDRAND and RDSEED return in unicorn 2.1.4 for Windows.
pub const RDRAND_VALUE: u64 = 0x1e27_0000_0026;

#[inline]
fn sext(v: u64, ot: u8) -> u64 {
    match ot {
        MO_8 => v as u8 as i8 as i64 as u64,
        MO_16 => v as u16 as i16 as i64 as u64,
        MO_32 => v as u32 as i32 as i64 as u64,
        _ => v,
    }
}

impl<'a, H: Host> X<'a, H> {
    fn a0_esi(&mut self) -> u64 {
        let esi = self.c().regs[RSI];
        self.lea_seg(self.i.aflag, esi, SEG_DS as i32, self.i.ovr as i32)
    }

    fn a0_edi(&mut self) -> u64 {
        let edi = self.c().regs[RDI];
        self.lea_seg(self.i.aflag, edi, SEG_ES as i32, -1)
    }

    fn dshift(&mut self, ot: u8) -> u64 {
        if self.c().df {
            (-1i64 << ot) as u64
        } else {
            1u64 << ot
        }
    }

    fn add_reg(&mut self, reg: usize, v: u64) {
        let af = self.i.aflag;
        let n = self.c().regs[reg].wrapping_add(v);
        self.setr(af, reg as u8, n);
    }

    fn string_once(&mut self, ot: u8) -> R<()> {
        let b = self.i.b;
        match b {
            0xa4 | 0xa5 => {
                let a = self.a0_esi();
                let v = self.ld(ot, a)?;
                let a = self.a0_edi();
                self.st(ot, a, v)?;
                let d = self.dshift(ot);
                self.add_reg(RSI, d);
                self.add_reg(RDI, d);
            }
            0xaa | 0xab => {
                let v = self.getr(ot, RAX as u8);
                let a = self.a0_edi();
                self.st(ot, a, v)?;
                let d = self.dshift(ot);
                self.add_reg(RDI, d);
            }
            0xac | 0xad => {
                let a = self.a0_esi();
                let v = self.ld(ot, a)?;
                self.setr(ot, RAX as u8, v);
                let d = self.dshift(ot);
                self.add_reg(RSI, d);
            }
            0xae | 0xaf => {
                let a = self.a0_edi();
                let t1 = self.ld(ot, a)?;
                if self.i.prefix & PREFIX_LOCK != 0 {
                    return Err(Exc::Illegal);
                }
                let t0 = self.getr(ot, RAX as u8);
                self.set_cc(CcOp::Sub(ot), t0.wrapping_sub(t1), t1);
                let d = self.dshift(ot);
                self.add_reg(RDI, d);
            }
            0xa6 | 0xa7 => {
                let a = self.a0_edi();
                let t1 = self.ld(ot, a)?;
                if self.i.prefix & PREFIX_LOCK != 0 {
                    return Err(Exc::Illegal);
                }
                let a = self.a0_esi();
                let t0 = self.ld(ot, a)?;
                self.set_cc(CcOp::Sub(ot), t0.wrapping_sub(t1), t1);
                let d = self.dshift(ot);
                self.add_reg(RSI, d);
                self.add_reg(RDI, d);
            }
            0x6c | 0x6d => {
                let a = self.a0_edi();
                // a dummy write first, then the value read from the port: zero without hooks
                self.st(ot, a, 0)?;
                self.st(ot, a, 0)?;
                let d = self.dshift(ot);
                self.add_reg(RDI, d);
            }
            _ => {
                let a = self.a0_esi();
                self.ld(ot, a)?;
                let d = self.dshift(ot);
                self.add_reg(RSI, d);
            }
        }
        Ok(())
    }

    pub(crate) fn string_op(&mut self) -> R<Flow> {
        let i = self.i;
        let b = i.b;
        let ot = if (0x6c..=0x6f).contains(&b) {
            if b & 1 == 0 {
                MO_8
            } else if i.dflag == MO_16 {
                MO_16
            } else {
                MO_32
            }
        } else {
            mo_b_d(b, i.dflag)
        };
        let rep = i.prefix & (PREFIX_REPZ | PREFIX_REPNZ) != 0;
        if !rep {
            self.string_once(ot)?;
            return Ok(Flow::Next);
        }
        let af = i.aflag;
        let next = i.next();
        if self.c().regs[RCX] & mask(af) == 0 {
            self.c().rip = next;
            return Ok(Flow::Jump);
        }
        self.string_once(ot)?;
        let ecx = self.c().regs[RCX].wrapping_sub(1);
        self.setr(af, RCX as u8, ecx);
        if matches!(b, 0xa6 | 0xa7 | 0xae | 0xaf) {
            let nz = i.prefix & PREFIX_REPNZ != 0;
            let zf = self.flags() & CC_Z != 0;
            if zf == nz {
                self.c().rip = next;
                return Ok(Flow::Jump);
            }
        }
        self.c().rip = i.addr;
        Ok(Flow::Jump)
    }

    /// The bit test instructions.
    fn bt(&mut self, op: u8, ot: u8, t1: u64, loc: Loc, preloaded: Option<u64>) -> R<()> {
        let i = self.i;
        let lock = i.prefix & PREFIX_LOCK != 0;
        if lock && i.mod_ == 3 {
            return not_implemented("a locked bit test of a register (unicorn aborts the process)");
        }
        let t0 = match preloaded {
            Some(v) => v,
            None => self.ld_loc(ot, loc)?,
        };
        let t1 = t1 & ((1u64 << (3 + ot)) - 1);
        let bit = 1u64 << t1;
        let tmp4 = t0 >> t1;
        let _ = lock;
        if op != 0 {
            let r = match op {
                1 => t0 | bit,
                2 => t0 & !bit,
                _ => t0 ^ bit,
            };
            self.st_loc(ot, loc, r)?;
        }
        match self.scc.and_then(|op| op.bt_convertible()) {
            Some(s) => {
                let c = self.c();
                c.cc.src = tmp4;
                c.cc.op = CcOp::Sar(s);
                *self.scc = Some(CcOp::Sar(s));
            }
            None => {
                let f = self.compute_eflags();
                self.c().cc.src = (f & !CC_C) | (tmp4 & 1);
            }
        }
        Ok(())
    }

    pub(crate) fn run_0f(&mut self) -> R<Flow> {
        let i = self.i;
        let b = i.b;
        let dflag = i.dflag;
        let code64 = self.code64();
        match b {
            0x100 => {
                let op = (i.modrm >> 3) & 7;
                match op {
                    0 | 1 => {
                        // sldt / str
                        let sel = if op == 0 { self.c().ldt_sel } else { self.c().tr_sel };
                        let ot = if i.mod_ == 3 { dflag } else { MO_16 };
                        let loc = self.rm_loc();
                        self.st_loc(ot, loc, sel as u64)?;
                        Ok(Flow::Next)
                    }
                    2 | 3 => {
                        // lldt / ltr: only the null selector loads without a descriptor
                        let loc = self.rm_loc();
                        let sel = self.ld_loc(MO_16, loc)? as u16;
                        if sel & 0xfffc != 0 {
                            self.descriptor(sel)?;
                        }
                        if op == 2 {
                            self.c().ldt_sel = sel;
                        } else {
                            self.c().tr_sel = sel;
                        }
                        Ok(Flow::Next)
                    }
                    4 | 5 => {
                        let loc = self.rm_loc();
                        let sel = self.ld_loc(MO_16, loc)? as u16;
                        let f = self.compute_eflags();
                        if sel & 0xfffc != 0 && self.descriptor_reachable(sel) {
                            return not_implemented("descriptor tables");
                        }
                        self.c().cc.src = f & !CC_Z;
                        Ok(Flow::Next)
                    }
                    _ => Err(Exc::Illegal),
                }
            }
            0x101 => self.group7(),
            0x102 | 0x103 => {
                // lar / lsl: without descriptors the lookup fails, ZF is cleared
                let loc = self.rm_loc();
                let sel = self.ld_loc(MO_16, loc)? as u16;
                let f = self.compute_eflags();
                if sel & 0xfffc != 0 && self.descriptor_reachable(sel) {
                    return not_implemented("descriptor tables");
                }
                self.set_eflags_cc(f & !CC_Z);
                Ok(Flow::Next)
            }
            0x105 => {
                // unicorn calls its syscall hooks and continues after the instruction
                Ok(Flow::EndBlock)
            }
            0x134 => {
                // unicorn's sysenter adds the instruction length to the stored instruction
                // pointer, which the translator updates only before code hooks and at the start
                // of a block
                let base = self.h.uc().synced_ip;
                self.c().rip = base.wrapping_add(i.len as u64);
                Ok(Flow::Jump)
            }
            0x107 => Err(Exc::Illegal),
            0x135 => Err(Exc::Exception { trap: false }),
            0x106 => {
                self.c().cr[0] &= !8;
                Ok(Flow::EndBlock)
            }
            0x108 | 0x109 => Ok(Flow::Next),
            0x10e => Err(Exc::Illegal),
            0x10f => {
                // 3DNow! is not in the CPU model; QEMU still enters MMX mode and loads the operand
                self.c().fpu.top = 0;
                self.c().fpu.empty = [false; 8];
                if i.mod_ != 3 {
                    let a = self.ea();
                    self.ld(MO_64, a)?;
                }
                Err(Exc::Illegal)
            }
            0x120 | 0x122 => {
                let reg = i.reg;
                if !matches!(reg, 0 | 2 | 3 | 4 | 8) {
                    return Err(Exc::Illegal);
                }
                let ot = if code64 { MO_64 } else { MO_32 };
                if b == 0x122 {
                    let v = self.getr(ot, i.rm);
                    self.write_cr(reg, v);
                    return Ok(Flow::EndBlock);
                }
                let v = if reg == 8 { 0 } else { self.c().cr[reg as usize] };
                self.setr(ot, i.rm, v);
                Ok(Flow::Next)
            }
            0x121 | 0x123 => {
                let reg = i.reg;
                if reg >= 8 {
                    return Err(Exc::Illegal);
                }
                let ot = if code64 { MO_64 } else { MO_32 };
                let de = self.c().cr[4] & 8 != 0;
                if b == 0x123 {
                    let v = self.getr(ot, i.rm);
                    match reg {
                        0..=3 => self.c().dr[reg as usize] = v,
                        4 | 6 if !(reg == 4 && de) => self.c().dr[6] = v | 0xffff_0ff0,
                        5 | 7 if !(reg == 5 && de) => self.c().dr[7] = (v as u32 | 0x400) as u64,
                        _ => return Err(Exc::Illegal),
                    }
                    return Ok(Flow::EndBlock);
                }
                let v = match reg {
                    0..=3 | 6 | 7 => self.c().dr[reg as usize],
                    4 if !de => self.c().dr[6],
                    5 if !de => self.c().dr[7],
                    _ => return Err(Exc::Illegal),
                };
                self.setr(ot, i.rm, v);
                Ok(Flow::Next)
            }
            0x130 => {
                let msr = self.c().regs[RCX] as u32;
                let v = (self.c().regs[RAX] & 0xffff_ffff) | (self.c().regs[RDX] << 32);
                match msr {
                    0xc000_0100 => self.c().segs[SEG_FS].base = v,
                    0xc000_0101 => self.c().segs[SEG_GS].base = v,
                    0x10 | 0x1b | 0xc000_0080 | 0x174..=0x176 | 0xc000_0081..=0xc000_0084 | 0xc000_0102 | 0x277 | 0x200..=0x2ff => {
                        return not_implemented(format!("wrmsr {:#x}", msr))
                    }
                    _ => {}
                }
                Ok(Flow::Next)
            }
            0x132 => {
                let msr = self.c().regs[RCX] as u32;
                let v = match msr {
                    0xc000_0100 => self.c().segs[SEG_FS].base,
                    0xc000_0101 => self.c().segs[SEG_GS].base,
                    0xc000_0080 => self.c().efer,
                    0x10 | 0x1b | 0x174..=0x176 | 0xc000_0081..=0xc000_0084 | 0xc000_0102 | 0x277 | 0x200..=0x2ff | 0x8b
                    | 0x17 | 0xfe | 0x179 | 0x17a | 0x1a0 | 0x3a | 0xe7 | 0xe8 | 0x400..=0x47f | 0x480..=0x491 => {
                        return not_implemented(format!("rdmsr {:#x}", msr))
                    }
                    _ => 0,
                };
                self.c().regs[RAX] = v & 0xffff_ffff;
                self.c().regs[RDX] = v >> 32;
                Ok(Flow::Next)
            }
            0x10b => Err(Exc::Illegal),
            0x10d => {
                if i.mod_ == 3 {
                    return Err(Exc::Illegal);
                }
                Ok(Flow::Next)
            }
            0x118 => {
                let op = (i.modrm >> 3) & 7;
                if op <= 3 && i.mod_ == 3 {
                    return Err(Exc::Illegal);
                }
                Ok(Flow::Next)
            }
            0x119..=0x11f => Ok(Flow::Next),
            0x131 => {
                // The time stamp counter of unicorn follows the host clock; a counter stands in.
                let c = self.c();
                c.tsc = c.tsc.wrapping_add(0x1000);
                let t = c.tsc;
                self.setr(MO_32, RAX as u8, t);
                self.setr(MO_32, RDX as u8, t >> 32);
                Ok(Flow::Next)
            }
            0x133 => Err(Exc::Illegal),
            0x140..=0x14f => {
                let ot = dflag;
                let loc = self.rm_loc();
                let t0 = self.ld_loc(ot, loc)?;
                let v = if self.cond(b) { t0 } else { self.c().regs[i.reg as usize] };
                self.setr(ot, i.reg, v);
                Ok(Flow::Next)
            }
            0x177 if i.prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ) != 0 => Err(Exc::Illegal),
            0x139 => Err(Exc::Illegal),
            0x177 => {
                self.c().fpu.empty = [true; 8];
                Ok(Flow::Next)
            }
            0x190..=0x19f => {
                let v = self.cond(b) as u64;
                let loc = self.rm_loc();
                self.st_loc(MO_8, loc, v)?;
                Ok(Flow::Next)
            }
            0x1a0 | 0x1a8 => {
                let seg = if b == 0x1a0 { SEG_FS } else { SEG_GS };
                let v = self.c().segs[seg].selector as u64;
                self.push(v)?;
                Ok(Flow::Next)
            }
            0x1a1 | 0x1a9 => {
                let seg = if b == 0x1a1 { SEG_FS } else { SEG_GS };
                let (v, ot) = self.pop_t0()?;
                self.load_seg(seg, v as u16)?;
                self.stack_update(1 << ot);
                Ok(Flow::Next)
            }
            0x1a2 => {
                let leaf = self.c().regs[RAX] as u32;
                let sub = self.c().regs[RCX] as u32;
                let r = super::cpuid::cpuid(leaf, sub);
                self.c().regs[RAX] = r[0] as u64;
                self.c().regs[RBX] = r[1] as u64;
                self.c().regs[RCX] = r[2] as u64;
                self.c().regs[RDX] = r[3] as u64;
                Ok(Flow::Next)
            }
            0x1a3 | 0x1ab | 0x1b3 | 0x1bb => {
                let op = match b {
                    0x1a3 => 0,
                    0x1ab => 1,
                    0x1b3 => 2,
                    _ => 3,
                };
                let ot = dflag;
                let mut t1 = self.getr(ot, i.reg);
                if i.mod_ != 3 {
                    let m = i.mem.unwrap();
                    t1 = sext(t1, ot);
                    let disp = (((t1 as i64) >> (3 + ot)) << ot) as u64;
                    let raw = self.ea_raw(&m, 0).wrapping_add(disp);
                    let a = self.lea_seg(i.aflag, raw, m.def_seg as i32, i.ovr as i32);
                    let t0 = self.ld(ot, a)?;
                    self.bt(op, ot, t1, Loc::Mem(a), Some(t0))?;
                } else {
                    let t0 = self.getr(ot, i.rm);
                    self.bt(op, ot, t1, Loc::Reg(i.rm), Some(t0))?;
                }
                Ok(Flow::Next)
            }
            0x1ba => {
                let ot = dflag;
                let op = (i.modrm >> 3) & 7;
                let loc = self.rm_loc();
                let t0 = self.ld_loc(ot, loc)?;
                if op < 4 {
                    return Err(Exc::Illegal);
                }
                self.bt(op - 4, ot, i.imm & 0xff, loc, Some(t0))?;
                Ok(Flow::Next)
            }
            0x1a4 | 0x1a5 | 0x1ac | 0x1ad => {
                let ot = dflag;
                let loc = self.rm_loc();
                let count = if b & 1 == 0 { i.imm & 0xff } else { self.c().regs[RCX] & 0xff };
                self.gen_shiftd(ot, loc, count, b >= 0x1ac)?;
                Ok(Flow::Next)
            }
            0x1ae => self.group15(),
            0x1b0 | 0x1b1 => self.cmpxchg(),
            0x1b2 | 0x1b4 | 0x1b5 => {
                if i.mod_ == 3 {
                    return Err(Exc::Illegal);
                }
                let ot = if dflag != MO_16 { MO_32 } else { MO_16 };
                let a = self.ea();
                let t1 = self.ld(ot, a)?;
                let mut a2 = a.wrapping_add(1 << ot);
                if !code64 {
                    a2 &= 0xffff_ffff;
                }
                let sel = self.ld(MO_16, a2)?;
                let seg = match b {
                    0x1b2 => SEG_SS,
                    0x1b4 => SEG_FS,
                    _ => SEG_GS,
                };
                self.load_seg(seg, sel as u16)?;
                self.setr(ot, i.reg, t1);
                if seg == SEG_SS {
                    Ok(Flow::Inhibit)
                } else {
                    Ok(Flow::Next)
                }
            }
            0x1b6 | 0x1b7 | 0x1be | 0x1bf => {
                let ot = ((b & 1) as u8) + MO_8;
                let signed = b & 8 != 0;
                let v = if i.mod_ == 3 {
                    self.getr(ot, i.rm)
                } else {
                    let a = self.ea();
                    self.ld(ot, a)?
                };
                let v = if signed { sext(v, ot) } else { v };
                self.setr(dflag, i.reg, v);
                Ok(Flow::Next)
            }
            0x1b8 => {
                if i.prefix & (PREFIX_REPZ | PREFIX_LOCK | PREFIX_REPNZ) != PREFIX_REPZ {
                    return Err(Exc::Illegal);
                }
                let ot = if i.prefix & PREFIX_DATA != 0 {
                    MO_16
                } else if dflag == MO_64 {
                    MO_64
                } else {
                    MO_32
                };
                let loc = self.rm_loc();
                let v = self.ld_loc(ot, loc)?;
                let r = v.count_ones() as u64;
                self.setr(ot, i.reg, r);
                let c = self.c();
                c.cc.src = v;
                c.cc.op = CcOp::Popcnt;
                *self.scc = Some(CcOp::Popcnt);
                Ok(Flow::Next)
            }
            0x1bc | 0x1bd => {
                let ot = dflag;
                let loc = self.rm_loc();
                let v = self.ld_loc(ot, loc)?;
                let bits = 8u32 << ot;
                if i.prefix & PREFIX_REPZ != 0 {
                    // lzcnt / tzcnt
                    let r = if b & 1 != 0 {
                        (v.leading_zeros() as u64).wrapping_sub(64 - bits as u64)
                    } else if v == 0 {
                        bits as u64
                    } else {
                        v.trailing_zeros() as u64
                    };
                    self.setr(ot, i.reg, r);
                    self.set_cc(CcOp::Bmilg(ot), r, v);
                } else {
                    let old = self.c().regs[i.reg as usize];
                    let r = if v == 0 {
                        old
                    } else if b & 1 != 0 {
                        63 - v.leading_zeros() as u64
                    } else {
                        v.trailing_zeros() as u64
                    };
                    self.setr(ot, i.reg, r);
                    self.set_cc(CcOp::Logic(ot), v, 0);
                }
                Ok(Flow::Next)
            }
            0x1c0 | 0x1c1 => {
                let ot = mo_b_d(b, dflag);
                let t0 = self.getr(ot, i.reg);
                if i.mod_ == 3 {
                    let rm = i.rm;
                    let t1 = self.getr(ot, rm);
                    let sum = t0.wrapping_add(t1);
                    self.setr(ot, i.reg, t1);
                    self.setr(ot, rm, sum);
                    self.set_cc(CcOp::Add(ot), sum, t1);
                } else {
                    let a = self.ea();
                    let t1 = self.ld(ot, a)?;
                    let sum = t0.wrapping_add(t1);
                    self.st(ot, a, sum)?;
                    self.setr(ot, i.reg, t1);
                    self.set_cc(CcOp::Add(ot), sum, t1);
                }
                Ok(Flow::Next)
            }
            0x1c3 => {
                if i.mod_ == 3 {
                    return Err(Exc::Illegal);
                }
                let ot = if dflag == MO_64 { MO_64 } else { MO_32 };
                let v = self.getr(ot, i.reg);
                let a = self.ea();
                self.st(ot, a, v)?;
                Ok(Flow::Next)
            }
            0x1c7 => self.group9(),
            0x1c8..=0x1cf => {
                let r = ((b & 7) as u8) | i.rex_b;
                if dflag == MO_64 {
                    let v = self.getr(MO_64, r);
                    self.setr(MO_64, r, v.swap_bytes());
                } else if dflag == MO_16 {
                    // unicorn clears the low word, like the processors do
                    self.setr(MO_16, r, 0);
                } else {
                    let v = self.getr(MO_32, r) as u32;
                    self.setr(MO_32, r, v.swap_bytes() as u64);
                }
                Ok(Flow::Next)
            }
            0x2f0 | 0x2f1 => self.movbe_crc32(),
            _ => self.sse(),
        }
    }

    fn cmpxchg(&mut self) -> R<Flow> {
        let i = self.i;
        let ot = mo_b_d(i.b, i.dflag);
        let newv = self.getr(ot, i.reg);
        let cmpv = self.c().regs[RAX];
        if i.prefix & PREFIX_LOCK != 0 && i.mod_ == 3 {
            return Err(Exc::Illegal);
        }
        let cmpv = cmpv & mask(ot);
        if i.mod_ == 3 {
            let rm = i.rm;
            let oldv = self.getr(ot, rm);
            let store = if oldv == cmpv { newv } else { oldv };
            self.setr(ot, RAX as u8, oldv);
            self.setr(ot, rm, store);
            self.set_cc(CcOp::Sub(ot), cmpv.wrapping_sub(oldv), oldv);
        } else {
            let a = self.ea();
            let oldv = self.ld(ot, a)?;
            let store = if oldv == cmpv { newv } else { oldv };
            self.st(ot, a, store)?;
            if i.prefix & PREFIX_LOCK != 0 {
                self.setr(ot, RAX as u8, oldv);
            } else {
                self.setr(ot, RAX as u8, oldv);
            }
            self.set_cc(CcOp::Sub(ot), cmpv.wrapping_sub(oldv), oldv);
        }
        Ok(Flow::Next)
    }

    fn group9(&mut self) -> R<Flow> {
        let i = self.i;
        let op = (i.modrm >> 3) & 7;
        match op {
            1 => {
                if i.mod_ == 3 {
                    return Err(Exc::Illegal);
                }
                let a = self.ea();
                // the helper computes the flags from `env->cc_op`, which the translator did not
                // update before the call
                // Without code hooks, `env->cc_op` is as stored at the start of the block; with
                // code hooks, unicorn's result right after a flag operation is not modelled.
                let eflags = self.c().cc.compute_synced();
                if i.dflag == MO_64 {
                    if a & 0xf != 0 {
                        return Err(Exc::Exception { trap: false });
                    }
                    let o0 = self.ld(MO_64, a)?;
                    let o1 = self.ld(MO_64, a.wrapping_add(8))?;
                    let (rax, rdx, rbx, rcx) = {
                        let c = self.c();
                        (c.regs[RAX], c.regs[RDX], c.regs[RBX], c.regs[RCX])
                    };
                    let equal = o0 == rax && o1 == rdx;
                    let (n0, n1) = if equal { (rbx, rcx) } else { (o0, o1) };
                    self.st_helper(MO_64, a, n0)?;
                    self.st_helper(MO_64, a.wrapping_add(8), n1)?;
                    if equal {
                        self.set_eflags_cc(eflags | CC_Z);
                    } else {
                        self.c().regs[RAX] = o0;
                        self.c().regs[RDX] = o1;
                        self.set_eflags_cc(eflags & !CC_Z);
                    }
                } else {
                    let (rax, rdx, rbx, rcx) = {
                        let c = self.c();
                        (c.regs[RAX], c.regs[RDX], c.regs[RBX], c.regs[RCX])
                    };
                    let cmpv = (rax & 0xffff_ffff) | (rdx << 32);
                    let newv = (rbx & 0xffff_ffff) | (rcx << 32);
                    let oldv = self.ld(MO_64, a)?;
                    let store = if cmpv == oldv { newv } else { oldv };
                    self.st_helper(MO_64, a, store)?;
                    if oldv == cmpv {
                        self.set_eflags_cc(eflags | CC_Z);
                    } else {
                        self.c().regs[RAX] = oldv & 0xffff_ffff;
                        self.c().regs[RDX] = oldv >> 32;
                        self.set_eflags_cc(eflags & !CC_Z);
                    }
                }
                Ok(Flow::Next)
            }
            6 | 7 if i.mod_ == 3 => {
                if i.prefix & (PREFIX_LOCK | PREFIX_REPZ | PREFIX_REPNZ) != 0 {
                    return Err(Exc::Illegal);
                }
                // QEMU's `qemu_guest_getrandom` in the Windows build of unicorn 2.1.4 calls
                // `srand(0)` before every request and fills the buffer with two `rand()` values
                // of the MSVC runtime, so RDRAND and RDSEED always return this number. The port
                // reproduces it; see `temp/bugs/emulator2.md`.
                self.setr(i.dflag, i.rm, RDRAND_VALUE);
                self.set_eflags_cc(CC_C);
                Ok(Flow::Next)
            }
            _ => Err(Exc::Illegal),
        }
    }

    fn group15(&mut self) -> R<Flow> {
        let i = self.i;
        let op = (i.modrm >> 3) & 7;
        let p = i.prefix;
        let lock = p & PREFIX_LOCK != 0;
        if i.mod_ == 3 {
            return match i.modrm {
                0xc0..=0xdf => {
                    if self.code64() && p & PREFIX_REPZ != 0 && !lock {
                        let gs = i.modrm & 8 != 0;
                        let seg = if gs { SEG_GS } else { SEG_FS };
                        let r = ((i.modrm & 7) | i.rex_b) as usize;
                        let mask = if i.dflag == MO_32 { 0xffff_ffff } else { u64::MAX };
                        if i.modrm & 0x10 != 0 {
                            let v = self.c().regs[r] & mask;
                            self.c().segs[seg].base = v;
                        } else {
                            let v = self.c().segs[seg].base & mask;
                            self.c().regs[r] = v;
                        }
                        Ok(Flow::Next)
                    } else {
                        Err(Exc::Illegal)
                    }
                }
                0xf8 if p & PREFIX_DATA != 0 => Err(Exc::Illegal),
                0xe8..=0xff => {
                    if lock {
                        Err(Exc::Illegal)
                    } else {
                        Ok(Flow::Next)
                    }
                }
                _ => Err(Exc::Illegal),
            };
        }
        match op {
            0 | 1 => {
                if lock {
                    return Err(Exc::Illegal);
                }
                let a = self.ea();
                if a & 0xf != 0 {
                    return Err(Exc::Exception { trap: false });
                }
                let osfxsr = self.c().cr[4] & 0x200 != 0;
                if op == 0 {
                    self.xsave_fpu(a)?;
                    if osfxsr {
                        self.xsave_mxcsr(a)?;
                        self.xsave_sse(a)?;
                    }
                } else {
                    self.xrstor_fpu(a)?;
                    if osfxsr {
                        let v = self.ld(MO_32, a.wrapping_add(24))?;
                        self.c().set_mxcsr(v as u32);
                        self.xrstor_sse(a)?;
                    }
                }
                Ok(Flow::Next)
            }
            2 => {
                let a = self.ea();
                let v = self.ld(MO_32, a)?;
                self.c().set_mxcsr(v as u32);
                Ok(Flow::Next)
            }
            3 => {
                let v = self.c().mxcsr as u64;
                let a = self.ea();
                self.st(MO_32, a, v)?;
                Ok(Flow::Next)
            }
            4 | 5 => {
                if p & (PREFIX_LOCK | PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ) != 0 {
                    return Err(Exc::Illegal);
                }
                let a = self.ea();
                if op == 4 {
                    self.xsave(a)
                } else {
                    self.xrstor(a)
                }
            }
            6 => {
                if lock || p & PREFIX_DATA != 0 || p & (PREFIX_REPZ | PREFIX_REPNZ) != 0 {
                    return Err(Exc::Illegal);
                }
                // xsaveopt: everything is in use, as for xsave
                let a = self.ea();
                self.xsave(a)
            }
            _ => {
                if lock || p & PREFIX_DATA != 0 || p & (PREFIX_REPZ | PREFIX_REPNZ) != 0 {
                    return Err(Exc::Illegal);
                }
                Ok(Flow::Next)
            }
        }
    }

    /// Whether a descriptor lookup for the selector would find an entry within the limits of
    /// the descriptor tables (`load_segment`); the LDT is always empty.
    pub(crate) fn descriptor_reachable(&mut self, sel: u16) -> bool {
        if sel & 4 != 0 {
            return false;
        }
        let index = (sel & !7) as u64;
        index + 7 <= self.c().gdt.1 as u64
    }

    /// The descriptor lookup of LLDT and LTR for a non-null selector: #GP without a table,
    /// not implemented with one.
    fn descriptor(&mut self, sel: u16) -> R<()> {
        if sel & 4 != 0 {
            return Err(Exc::Exception { trap: false });
        }
        let entry = if self.code64() { 15 } else { 7 };
        if (sel & !7) as u64 + entry > self.c().gdt.1 as u64 {
            return Err(Exc::Exception { trap: false });
        }
        not_implemented("descriptor tables")
    }

    /// `helper_write_crN`; modes that the port does not emulate (paging, real mode) end the
    /// emulation before the next instruction.
    fn write_cr(&mut self, reg: u8, v: u64) {
        let c = self.c();
        match reg {
            0 => {
                let new = v as u32 as u64;
                let old = c.cr[0];
                if old & 0x8000_0000 == 0 && new & 0x8000_0000 != 0 && c.efer & 0x100 != 0 {
                    // entering long mode needs PAE; without it the write is ignored
                    if c.cr[4] & 0x20 == 0 {
                        return;
                    }
                    c.efer |= 0x400;
                } else if old & 0x8000_0000 != 0 && new & 0x8000_0000 == 0 && c.efer & 0x400 != 0 {
                    c.efer &= !0x400;
                    c.unsupported = Some("leaving long mode");
                }
                c.cr[0] = new | 0x10;
                if new & 0x8000_0000 != 0 {
                    c.unsupported = Some("paging");
                } else if new & 1 == 0 {
                    c.unsupported = Some("real mode");
                }
            }
            3 => c.cr[3] = v,
            4 => {
                // SMAP and PKE are not in the CPU model
                c.cr[4] = (v as u32 as u64) & !(0x20_0000 | 0x40_0000);
            }
            8 => {}
            _ => c.cr[reg as usize] = v,
        }
    }

    /// Group 7 (0F 01).
    fn group7(&mut self) -> R<Flow> {
        let i = self.i;
        let code64 = self.code64();
        let dflag = i.dflag;
        let op = (i.modrm >> 3) & 7;
        let p = i.prefix;
        if i.mod_ != 3 {
            match op {
                0 | 1 => {
                    let (base, limit) = if op == 0 { self.c().gdt } else { self.c().idt };
                    let a = self.ea();
                    self.st(MO_16, a, limit as u64)?;
                    let a2 = a.wrapping_add(2);
                    let a2 = if code64 { a2 } else { a2 & 0xffff_ffff };
                    let base = if dflag == MO_16 { base & 0xff_ffff } else { base };
                    self.st(if code64 { MO_64 } else { MO_32 }, a2, base)?;
                }
                2 | 3 => {
                    let a = self.ea();
                    let limit = self.ld(MO_16, a)?;
                    let a2 = a.wrapping_add(2);
                    let a2 = if code64 { a2 } else { a2 & 0xffff_ffff };
                    let mut base = self.ld(if code64 { MO_64 } else { MO_32 }, a2)?;
                    if dflag == MO_16 {
                        base &= 0xff_ffff;
                    }
                    if op == 2 {
                        self.c().gdt = (base, limit as u32);
                    } else {
                        self.c().idt = (base, limit as u32);
                    }
                }
                4 => {
                    let cr0 = self.c().cr[0];
                    let a = self.ea();
                    self.st(MO_16, a, cr0)?;
                }
                6 => {
                    let a = self.ea();
                    let v = self.ld(MO_16, a)?;
                    let t = (self.c().cr[0] & !0xe) | (v & 0xf);
                    self.write_cr(0, t);
                    return Ok(Flow::EndBlock);
                }
                7 => {
                    // invlpg: nothing to flush
                    let _ = self.ea();
                    return Ok(Flow::EndBlock);
                }
                _ => return Err(Exc::Illegal),
            }
            return Ok(Flow::Next);
        }
        match i.modrm {
            0xe0..=0xe7 => {
                let cr0 = self.c().cr[0];
                let ot = if code64 { dflag } else { MO_16 };
                self.setr(ot, i.rm, cr0);
                Ok(Flow::Next)
            }
            0xf0..=0xf7 => {
                let v = self.getr(MO_16, i.rm);
                let t = (self.c().cr[0] & !0xe) | (v & 0xf);
                self.write_cr(0, t);
                Ok(Flow::EndBlock)
            }
            0xd0 | 0xd1 => {
                if p & (PREFIX_LOCK | PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ) != 0 {
                    return Err(Exc::Illegal);
                }
                if self.c().cr[4] & 0x4_0000 == 0 {
                    return Err(Exc::Illegal);
                }
                let ecx = self.c().regs[1] as u32;
                if i.modrm == 0xd0 {
                    if ecx != 0 {
                        return Err(Exc::Exception { trap: false });
                    }
                    let v = self.c().xcr0;
                    self.c().regs[0] = v & 0xffff_ffff;
                    self.c().regs[2] = v >> 32;
                    Ok(Flow::Next)
                } else {
                    let mask = (self.c().regs[0] & 0xffff_ffff) | (self.c().regs[2] << 32);
                    // CPUID 0xD: x87, SSE and AVX can be enabled
                    if ecx != 0 || mask & 1 == 0 || mask & !7 != 0 {
                        return Err(Exc::Exception { trap: false });
                    }
                    self.c().xcr0 = mask;
                    Ok(Flow::EndBlock)
                }
            }
            0xf8 => {
                if !code64 {
                    return Err(Exc::Illegal);
                }
                let c = self.c();
                std::mem::swap(&mut c.segs[SEG_GS].base, &mut c.kernel_gs_base);
                Ok(Flow::Next)
            }
            0xf9 => {
                // rdtscp: the time stamp counter follows a counter, TSC_AUX is zero
                let c = self.c();
                c.tsc = c.tsc.wrapping_add(0x1000);
                let t = c.tsc;
                self.setr(MO_32, RAX as u8, t);
                self.setr(MO_32, RDX as u8, t >> 32);
                self.setr(MO_32, RCX as u8, 0);
                Ok(Flow::Next)
            }
            0xee | 0xef => {
                // CR4.PKE cannot be set (no PKU): rdpkru and wrpkru raise #UD in the helper
                Err(Exc::Illegal)
            }
            // monitor, mwait, clac, stac (features not in the CPU model), SVM (EFER.SVME clear)
            _ => Err(Exc::Illegal),
        }
    }

    /// `do_xsave_fpu`
    fn xsave_fpu(&mut self, a: u64) -> R<()> {
        let (fpuc, fpus, ftw, fpip) = {
            let f = &self.c().fpu;
            let fpus = (f.fpus & !0x3800) | ((f.top as u16 & 7) << 11);
            let mut tag = 0u16;
            for k in 0..8 {
                tag |= (f.empty[k] as u16) << k;
            }
            (f.fpuc, fpus, tag ^ 0xff, f.fpip)
        };
        self.st_helper(MO_16, a, fpuc as u64)?;
        self.st_helper(MO_16, a.wrapping_add(2), fpus as u64)?;
        self.st_helper(MO_16, a.wrapping_add(4), ftw as u64)?;
        self.st_helper(MO_64, a.wrapping_add(8), fpip)?;
        self.st_helper(MO_64, a.wrapping_add(16), 0)?;
        for k in 0..8u8 {
            let idx = ((self.c().fpu.top + k) & 7) as usize;
            let v = self.c().fpu.regs[idx];
            let p = a.wrapping_add(32 + 16 * k as u64);
            self.st_helper(MO_64, p, v.mant)?;
            self.st_helper(MO_16, p.wrapping_add(8), v.se as u64)?;
        }
        Ok(())
    }

    fn xsave_mxcsr(&mut self, a: u64) -> R<()> {
        let v = self.c().mxcsr as u64;
        self.st_helper(MO_32, a.wrapping_add(24), v)?;
        self.st_helper(MO_32, a.wrapping_add(28), 0xffff)
    }

    fn nb_xmm(&mut self) -> usize {
        if self.code64() {
            16
        } else {
            8
        }
    }

    fn xsave_sse(&mut self, a: u64) -> R<()> {
        for k in 0..self.nb_xmm() {
            let [lo, hi] = self.c().xmm[k];
            let p = a.wrapping_add(160 + 16 * k as u64);
            self.st_helper(MO_64, p, lo)?;
            self.st_helper(MO_64, p.wrapping_add(8), hi)?;
        }
        Ok(())
    }

    /// `do_xrstor_fpu`
    fn xrstor_fpu(&mut self, a: u64) -> R<()> {
        let fpuc = self.ld(MO_16, a)?;
        let fpus = self.ld(MO_16, a.wrapping_add(2))? as u16;
        let ftw = self.ld(MO_16, a.wrapping_add(4))? ^ 0xff;
        self.c().set_fpuc(fpuc as u16);
        {
            let f = &mut self.c().fpu;
            f.top = ((fpus >> 11) & 7) as u8;
            let fpus = fpus & !0x3800 & !0x8000;
            f.fpus = fpus | if fpus & 0x80 != 0 { 0x8000 } else { 0 };
            for k in 0..8 {
                f.empty[k] = (ftw >> k) & 1 != 0;
            }
        }
        for k in 0..8u8 {
            let p = a.wrapping_add(32 + 16 * k as u64);
            let mant = self.ld(MO_64, p)?;
            let se = self.ld(MO_16, p.wrapping_add(8))? as u16;
            let idx = ((self.c().fpu.top + k) & 7) as usize;
            self.c().fpu.regs[idx] = super::state::F80 { mant, se };
        }
        Ok(())
    }

    fn xrstor_sse(&mut self, a: u64) -> R<()> {
        for k in 0..self.nb_xmm() {
            let p = a.wrapping_add(160 + 16 * k as u64);
            let lo = self.ld(MO_64, p)?;
            let hi = self.ld(MO_64, p.wrapping_add(8))?;
            self.c().xmm[k] = [lo, hi];
        }
        Ok(())
    }

    /// `helper_xsave` with XCR0 = 3 (x87 and SSE), the value of unicorn's CPU.
    fn xsave(&mut self, a: u64) -> R<Flow> {
        if self.c().cr[4] & 0x4_0000 == 0 {
            return Err(Exc::Illegal);
        }
        let xcr0 = self.c().xcr0;
        let rfbm = ((self.c().regs[2] & 0xffff_ffff) << 32 | (self.c().regs[0] & 0xffff_ffff)) & xcr0;
        if a & 63 != 0 {
            return Err(Exc::Exception { trap: false });
        }
        if rfbm & 1 != 0 {
            self.xsave_fpu(a)?;
        }
        if rfbm & 2 != 0 {
            self.xsave_mxcsr(a)?;
            self.xsave_sse(a)?;
        }
        let old = self.ld(MO_64, a.wrapping_add(512))?;
        let new = (old & !rfbm) | (!8u64 & rfbm);
        self.st_helper(MO_64, a.wrapping_add(512), new)?;
        Ok(Flow::Next)
    }

    /// `helper_xrstor`
    fn xrstor(&mut self, a: u64) -> R<Flow> {
        let xcr0 = self.c().xcr0;
        let rfbm = ((self.c().regs[2] & 0xffff_ffff) << 32 | (self.c().regs[0] & 0xffff_ffff)) & xcr0;
        if self.c().cr[4] & 0x4_0000 == 0 {
            return Err(Exc::Illegal);
        }
        if a & 63 != 0 {
            return Err(Exc::Exception { trap: false });
        }
        let bv = self.ld(MO_64, a.wrapping_add(512))?;
        if (bv as i64) < 0 || bv & !xcr0 != 0 {
            return Err(Exc::Exception { trap: false });
        }
        let comp = self.ld(MO_64, a.wrapping_add(520))?;
        let res = self.ld(MO_64, a.wrapping_add(528))?;
        if comp != 0 || res != 0 {
            return Err(Exc::Exception { trap: false });
        }
        if rfbm & 1 != 0 {
            if bv & 1 != 0 {
                self.xrstor_fpu(a)?;
            } else {
                let c = self.c();
                let f = &mut c.fpu;
                f.fpus = 0;
                f.top = 0;
                f.fpcs = 0;
                f.fpds = 0;
                f.fpip = 0;
                f.fpdp = 0;
                f.empty = [true; 8];
                f.regs = [super::state::F80::default(); 8];
                c.set_fpuc(0x37f);
            }
        }
        if rfbm & 2 != 0 {
            let v = self.ld(MO_32, a.wrapping_add(24))?;
            self.c().set_mxcsr(v as u32);
            if bv & 2 != 0 {
                self.xrstor_sse(a)?;
            } else {
                self.c().xmm = [[0; 2]; 16];
            }
        }
        Ok(Flow::Next)
    }

    fn movbe_crc32(&mut self) -> R<Flow> {
        let i = self.i;
        if i.prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ) == 0 {
            // gen_sse enters MMX mode for the 0F 38 escape without a prefix
            let f = &mut self.c().fpu;
            f.top = 0;
            f.empty = [false; 8];
        }
        if i.vex.map_or(false, |v| v.l != 0) {
            return Err(Exc::IllegalKeep);
        }
        if i.prefix & PREFIX_REPNZ != 0 {
            // crc32 (CRC-32C)
            let ot = if i.b & 0xff == 0xf0 {
                MO_8
            } else if i.dflag != MO_64 {
                if i.prefix & PREFIX_DATA != 0 {
                    MO_16
                } else {
                    MO_32
                }
            } else {
                MO_64
            };
            let crc1 = self.c().regs[i.reg as usize] & 0xffff_ffff;
            let loc = self.rm_loc();
            let msg = self.ld_loc(ot, loc)?;
            let len = 8u32 << ot;
            let mut crc = (msg & (u64::MAX >> (64 - len))) ^ crc1;
            for _ in 0..len {
                crc = (crc >> 1) ^ if crc & 1 != 0 { 0x82f6_3b78 } else { 0 };
            }
            let dot = if i.dflag == MO_64 { MO_64 } else { MO_32 };
            self.setr(dot, i.reg, crc);
            return Ok(Flow::Next);
        }
        let ot = if i.dflag != MO_64 {
            if i.prefix & PREFIX_DATA != 0 {
                MO_16
            } else {
                MO_32
            }
        } else {
            MO_64
        };
        if i.mod_ == 3 {
            return Err(Exc::Illegal);
        }
        let a = self.ea();
        let n = 1u32 << ot;
        if i.b & 1 == 0 {
            let v = self.ld(ot, a)?;
            let v = swap(v, n);
            self.setr(ot, i.reg, v);
        } else {
            // the hook sees the register value, the memory receives the swapped bytes
            let v = self.c().regs[i.reg as usize] & mask(ot);
            crate::emulator::uc::store_split(self.h, a, n, v, swap(v, n))
                .map_err(|e| e)?;
        }
        Ok(Flow::Next)
    }
}

fn swap(v: u64, n: u32) -> u64 {
    match n {
        2 => (v as u16).swap_bytes() as u64,
        4 => (v as u32).swap_bytes() as u64,
        _ => v.swap_bytes(),
    }
}
