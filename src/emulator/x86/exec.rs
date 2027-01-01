//! The interpreter: the semantics of each instruction, written after the TCG code that QEMU 5.0
//! (unicorn 2.1) generates for it, including the order of memory accesses, which registers an
//! operation writes, and how it sets the lazy condition codes.

use super::decode::*;
use super::flags::*;
use super::state::*;
use crate::emulator::uc::{self, Host, UcError};

/// How execution continues after an instruction.
pub enum Flow {
    /// With the next instruction of the block.
    Next,
    /// At the instruction pointer that the instruction set; the block ends.
    Jump,
    /// With the next instruction, in a new block.
    EndBlock,
    /// With the next instruction, in a block of one instruction (interrupt shadow).
    Inhibit,
}

/// Why an instruction did not complete.
pub enum Exc {
    /// The instruction wrote into its own translation block and runs again.
    Restart,
    /// A memory fault; the instruction is undone.
    Fault(UcError),
    /// An error that ends the emulation where it happened.
    Fail(UcError),
    /// A CPU exception; traps leave the instruction pointer after the instruction.
    Exception { trap: bool },
    /// #UD
    Illegal,
    /// #UD raised after the translator emitted code with side effects (entering MMX mode,
    /// writing CC_SRC): the state is kept.
    IllegalKeep,
    /// HLT
    Halt,
}

pub type R<T> = Result<T, Exc>;

pub(crate) fn not_implemented<T>(what: impl Into<String>) -> R<T> {
    Err(Exc::Fail(UcError::NotImplemented(what.into())))
}

fn gp<T>() -> R<T> {
    Err(Exc::Exception { trap: false })
}

pub(crate) struct X<'a, H: Host> {
    pub h: &'a mut H,
    pub i: &'a Insn,
    /// The condition code operation that the translator knows statically, if any.
    pub scc: &'a mut Option<CcOp>,
}

/// An operand location.
#[derive(Clone, Copy)]
pub(crate) enum Loc {
    Reg(u8),
    Mem(u64),
}

const OP_ADDL: u8 = 0;
const OP_ORL: u8 = 1;
const OP_ADCL: u8 = 2;
const OP_SBBL: u8 = 3;
const OP_ANDL: u8 = 4;
const OP_SUBL: u8 = 5;
const OP_XORL: u8 = 6;
const OP_CMPL: u8 = 7;

#[inline]
fn sext(v: u64, ot: u8) -> u64 {
    match ot {
        MO_8 => v as u8 as i8 as i64 as u64,
        MO_16 => v as u16 as i16 as i64 as u64,
        MO_32 => v as u32 as i32 as i64 as u64,
        _ => v,
    }
}

#[inline]
fn zext(v: u64, ot: u8) -> u64 {
    v & mask(ot)
}

impl<'a, H: Host> X<'a, H> {
    #[inline]
    pub fn c(&mut self) -> &mut Cpu {
        &mut self.h.uc().cpu
    }

    #[inline]
    pub fn code64(&mut self) -> bool {
        self.h.uc().long
    }

    pub(crate) fn byte_reg_is_xh(&self, reg: u8) -> bool {
        reg >= 4 && reg < 8 && !self.i.rex
    }

    /// `gen_op_mov_v_reg`
    pub fn getr(&mut self, ot: u8, reg: u8) -> u64 {
        if ot == MO_8 && self.byte_reg_is_xh(reg) {
            return (self.c().regs[(reg - 4) as usize] >> 8) & 0xff;
        }
        let v = self.c().regs[reg as usize];
        zext(v, ot)
    }

    /// `gen_op_mov_reg_v`
    pub fn setr(&mut self, ot: u8, reg: u8, v: u64) {
        match ot {
            MO_8 => {
                if self.byte_reg_is_xh(reg) {
                    let r = &mut self.c().regs[(reg - 4) as usize];
                    *r = (*r & !0xff00) | ((v & 0xff) << 8);
                } else {
                    let r = &mut self.c().regs[reg as usize];
                    *r = (*r & !0xff) | (v & 0xff);
                }
            }
            MO_16 => {
                let r = &mut self.c().regs[reg as usize];
                *r = (*r & !0xffff) | (v & 0xffff);
            }
            MO_32 => self.c().regs[reg as usize] = v & 0xffff_ffff,
            _ => self.c().regs[reg as usize] = v,
        }
    }

    /// `gen_lea_v_seg`
    pub fn lea_seg(&mut self, aflag: u8, a0: u64, def_seg: i32, ovr: i32) -> u64 {
        let code64 = self.code64();
        let mut ovr = ovr;
        let mut a0 = a0;
        match aflag {
            MO_64 => {
                if ovr < 0 {
                    return a0;
                }
            }
            MO_32 => {
                if ovr < 0 && !code64 {
                    ovr = def_seg;
                }
                if ovr < 0 {
                    return a0 & 0xffff_ffff;
                }
            }
            _ => {
                a0 &= 0xffff;
                if ovr < 0 {
                    if !code64 {
                        ovr = def_seg;
                    } else {
                        return a0;
                    }
                }
                if ovr < 0 {
                    return a0;
                }
            }
        }
        let base = self.c().segs[ovr as usize].base;
        if aflag == MO_64 {
            a0.wrapping_add(base)
        } else if code64 {
            (a0 & 0xffff_ffff).wrapping_add(base)
        } else {
            a0.wrapping_add(base) & 0xffff_ffff
        }
    }

    /// The effective address of the instruction's memory operand, without the segment.
    pub fn ea_raw(&mut self, m: &Mem, popl_esp_hack: u64) -> u64 {
        let mut ea: u64 = 0;
        let mut disp = m.disp as u64;
        if m.base == 4 && popl_esp_hack != 0 {
            disp = disp.wrapping_add(popl_esp_hack);
        }
        if m.base >= 0 {
            ea = self.c().regs[m.base as usize];
        }
        if m.index >= 0 {
            let ix = self.c().regs[m.index as usize] << m.scale;
            ea = ea.wrapping_add(ix);
        }
        ea.wrapping_add(disp)
    }

    /// `gen_lea_modrm`: the linear address of the memory operand.
    pub fn ea(&mut self) -> u64 {
        self.ea_hack(0)
    }

    pub fn ea_hack(&mut self, popl_esp_hack: u64) -> u64 {
        let m = self.i.mem.expect("memory operand");
        let raw = self.ea_raw(&m, popl_esp_hack);
        self.lea_seg(self.i.aflag, raw, m.def_seg as i32, self.i.ovr as i32)
    }

    pub fn ld(&mut self, ot: u8, addr: u64) -> R<u64> {
        uc::load(self.h, addr, 1 << ot)
    }

    pub fn st(&mut self, ot: u8, addr: u64, v: u64) -> R<()> {
        uc::store(self.h, addr, 1 << ot, v & mask(ot))
    }

    /// A store from one of QEMU's C helpers: a write to unmapped memory does not abort the
    /// instruction; the emulation stops before the next instruction.
    pub fn st_helper(&mut self, ot: u8, addr: u64, v: u64) -> R<()> {
        match uc::store(self.h, addr, 1 << ot, v & mask(ot)) {
            Err(Exc::Fault(e)) => {
                self.h.uc().defer_error(e);
                Ok(())
            }
            other => other,
        }
    }

    /// The r/m operand as a location; computes the address for a memory operand.
    pub fn rm_loc(&mut self) -> Loc {
        if self.i.mod_ == 3 {
            Loc::Reg(self.i.rm)
        } else {
            Loc::Mem(self.ea())
        }
    }

    pub fn ld_loc(&mut self, ot: u8, loc: Loc) -> R<u64> {
        match loc {
            Loc::Reg(r) => Ok(self.getr(ot, r)),
            Loc::Mem(a) => self.ld(ot, a),
        }
    }

    pub fn st_loc(&mut self, ot: u8, loc: Loc, v: u64) -> R<()> {
        match loc {
            Loc::Reg(r) => {
                self.setr(ot, r, v);
                Ok(())
            }
            Loc::Mem(a) => self.st(ot, a, v),
        }
    }

    pub fn set_cc(&mut self, op: CcOp, dst: u64, src: u64) {
        let c = self.c();
        c.cc.op = op;
        c.cc.dst = dst;
        // the logic operations only write CC_DST; the old CC_SRC stays in the CPU state
        if !matches!(op, CcOp::Logic(_)) {
            c.cc.src = src;
        }
        *self.scc = Some(op);
    }

    pub fn set_cc3(&mut self, op: CcOp, dst: u64, src: u64, src2: u64) {
        let c = self.c();
        c.cc.op = op;
        c.cc.dst = dst;
        c.cc.src = src;
        c.cc.src2 = src2;
        *self.scc = Some(op);
    }

    /// `gen_compute_eflags`
    pub fn compute_eflags(&mut self) -> u64 {
        self.c().cc.materialize();
        *self.scc = Some(CcOp::Eflags);
        self.c().cc.src
    }

    pub fn flags(&mut self) -> u64 {
        self.c().cc.compute_all()
    }

    pub fn carry(&mut self) -> u64 {
        self.c().cc.carry()
    }

    /// The condition of `jcc`, `setcc` and `cmovcc` for the low four bits of the opcode.
    pub fn cond(&mut self, b: u16) -> bool {
        let f = self.flags();
        let cf = f & CC_C != 0;
        let zf = f & CC_Z != 0;
        let sf = f & CC_S != 0;
        let of = f & CC_O != 0;
        let pf = f & CC_P != 0;
        let jcc = (b >> 1) & 7;
        let r = match jcc {
            0 => of,
            1 => cf,
            2 => zf,
            3 => cf || zf,
            4 => sf,
            5 => pf,
            6 => sf != of,
            _ => zf || (sf != of),
        };
        // gen_prepare_cc computes all flags for some conditions, which changes the translator's
        // knowledge of the condition code operation (it matters for BT).
        let sub = matches!(*self.scc, Some(CcOp::Sub(_)));
        let dynamic = self.scc.is_none();
        let computes = match jcc {
            0 | 5 => true,
            3 | 6 | 7 => !sub,
            2 | 4 => dynamic,
            _ => false,
        };
        if computes && *self.scc != Some(CcOp::Eflags) {
            self.compute_eflags();
        }
        r ^ (b & 1 != 0)
    }

    pub fn stack_size(&mut self) -> u8 {
        if self.code64() {
            MO_64
        } else {
            MO_32
        }
    }

    /// `mo_pushpop`
    pub fn mo_pushpop(&mut self, ot: u8) -> u8 {
        if self.code64() {
            if ot == MO_16 {
                MO_16
            } else {
                MO_64
            }
        } else {
            ot
        }
    }

    /// `gen_push_v` with the operand size of the instruction.
    pub fn push(&mut self, v: u64) -> R<()> {
        let d_ot = self.mo_pushpop(self.i.dflag);
        self.push_ot(d_ot, v)
    }

    pub fn push_ot(&mut self, d_ot: u8, v: u64) -> R<()> {
        let a_ot = self.stack_size();
        let size = 1u64 << d_ot;
        let new_esp = self.c().regs[RSP].wrapping_sub(size);
        let addr = if self.code64() { new_esp } else { self.lea_seg(a_ot, new_esp, SEG_SS as i32, -1) };
        self.st(d_ot, addr, v)?;
        self.setr(a_ot, RSP as u8, new_esp);
        Ok(())
    }

    /// `gen_pop_T0`: the value at the top of the stack and its size, without moving the stack.
    pub fn pop_t0(&mut self) -> R<(u64, u8)> {
        let d_ot = self.mo_pushpop(self.i.dflag);
        let a_ot = self.stack_size();
        let esp = self.c().regs[RSP];
        let addr = self.lea_seg(a_ot, esp, SEG_SS as i32, -1);
        Ok((self.ld(d_ot, addr)?, d_ot))
    }

    /// `gen_stack_update`
    pub fn stack_update(&mut self, addend: i64) {
        let a_ot = self.stack_size();
        let v = self.c().regs[RSP].wrapping_add(addend as u64);
        self.setr(a_ot, RSP as u8, v);
    }

    /// `gen_op` for the eight ALU operations.
    pub(crate) fn gen_op(&mut self, op: u8, ot: u8, d: Loc, t1: u64) -> R<()> {
        if let Loc::Reg(_) = d {
            if self.i.prefix & PREFIX_LOCK != 0 {
                return Err(Exc::Illegal);
            }
        }
        if op == OP_CMPL && self.i.prefix & PREFIX_LOCK != 0 {
            // a locked compare of memory: #UD without loading the operand
            return Err(Exc::Illegal);
        }
        let t0 = self.ld_loc(ot, d)?;
        match op {
            OP_ADCL => {
                let c = self.carry();
                let r = t0.wrapping_add(t1).wrapping_add(c);
                self.st_loc(ot, d, r)?;
                self.set_cc3(CcOp::Adc(ot), r, t1, c);
            }
            OP_SBBL => {
                let c = self.carry();
                let r = t0.wrapping_sub(t1).wrapping_sub(c);
                self.st_loc(ot, d, r)?;
                self.set_cc3(CcOp::Sbb(ot), r, t1, c);
            }
            OP_ADDL => {
                let r = t0.wrapping_add(t1);
                self.st_loc(ot, d, r)?;
                self.set_cc(CcOp::Add(ot), r, t1);
            }
            OP_SUBL => {
                let r = t0.wrapping_sub(t1);
                self.st_loc(ot, d, r)?;
                self.set_cc(CcOp::Sub(ot), r, t1);
            }
            OP_ANDL | OP_ORL | OP_XORL => {
                let r = match op {
                    OP_ANDL => t0 & t1,
                    OP_ORL => t0 | t1,
                    _ => t0 ^ t1,
                };
                self.st_loc(ot, d, r)?;
                self.set_cc(CcOp::Logic(ot), r, 0);
            }
            _ => {
                let r = t0.wrapping_sub(t1);
                self.set_cc(CcOp::Sub(ot), r, t1);
            }
        }
        Ok(())
    }

    /// `gen_inc`
    pub(crate) fn gen_inc(&mut self, ot: u8, d: Loc, up: bool) -> R<()> {
        if let Loc::Reg(_) = d {
            if self.i.prefix & PREFIX_LOCK != 0 {
                return Err(Exc::Illegal);
            }
        }
        let t0 = self.ld_loc(ot, d)?;
        let r = if up { t0.wrapping_add(1) } else { t0.wrapping_sub(1) };
        self.st_loc(ot, d, r)?;
        let c = self.carry();
        self.set_cc(if up { CcOp::Inc(ot) } else { CcOp::Dec(ot) }, r, c);
        Ok(())
    }

    /// `gen_shift_flags` after a shift by a count that may be zero.
    pub(crate) fn shift_flags(&mut self, ot: u8, result: u64, shm1: u64, count: u64, right: bool) {
        if count != 0 {
            let op = if right { CcOp::Sar(ot) } else { CcOp::Shl(ot) };
            let c = self.c();
            c.cc.op = op;
            c.cc.dst = result;
            c.cc.src = shm1;
        }
        *self.scc = None;
    }

    /// `gen_shift_rm_T1` (count in a register) and `gen_shift_rm_im` (immediate count).
    pub(crate) fn gen_shift(&mut self, op: u8, ot: u8, d: Loc, count: u64, immediate: bool) -> R<()> {
        let m = if ot == MO_64 { 0x3f } else { 0x1f };
        let t0 = self.ld_loc(ot, d)?;
        let count = count & m;
        match op {
            0 | 1 => return self.gen_rot(ot, d, t0, count, op == 1, immediate),
            2 | 3 => return self.gen_rotc(ot, d, t0, count, op == 3),
            _ => {}
        }
        let right = op != 4 && op != 6;
        let arith = op == 7;
        let (res, shm1) = if right {
            let v = if arith { sext(t0, ot) } else { zext(t0, ot) };
            if arith {
                let sv = v as i64;
                let shm1 = if count == 0 { 0 } else { (sv >> (count - 1)) as u64 };
                ((sv >> count) as u64, shm1)
            } else {
                let shm1 = if count == 0 { 0 } else { v >> (count - 1) };
                (v >> count, shm1)
            }
        } else {
            let shm1 = if count == 0 { 0 } else { t0 << (count - 1) };
            (t0 << count, shm1)
        };
        if immediate {
            self.st_loc(ot, d, res)?;
            if count != 0 {
                self.set_cc(if right { CcOp::Sar(ot) } else { CcOp::Shl(ot) }, res, shm1);
            }
        } else {
            self.st_loc(ot, d, res)?;
            self.shift_flags(ot, res, shm1, count, right);
        }
        Ok(())
    }

    /// `gen_rot_rm_im` and `gen_rot_rm_T1`
    pub(crate) fn gen_rot(&mut self, ot: u8, d: Loc, t0: u64, count: u64, right: bool, immediate: bool) -> R<()> {
        let width = 8u32 << ot;
        let res = match ot {
            MO_64 => {
                if right {
                    t0.rotate_right(count as u32)
                } else {
                    t0.rotate_left(count as u32)
                }
            }
            MO_32 => {
                let v = t0 as u32;
                (if right { v.rotate_right(count as u32) } else { v.rotate_left(count as u32) }) as u64
            }
            _ => {
                let s = (count as u32) % width;
                let v = zext(t0, ot);
                if s == 0 {
                    v
                } else if right {
                    ((v >> s) | (v << (width - s))) & mask(ot)
                } else {
                    ((v << s) | (v >> (width - s))) & mask(ot)
                }
            }
        };
        self.st_loc(ot, d, res)?;
        if count == 0 {
            if !immediate {
                self.compute_eflags();
                *self.scc = None;
            }
            return Ok(());
        }
        let flags = self.compute_eflags();
        let mbits = width - 1;
        let (cf, of) = if right {
            let c = (res >> mbits) & 1;
            let o = ((res >> (mbits - 1)) & 1) ^ c;
            (c, o)
        } else {
            let c = res & 1;
            let o = ((res >> mbits) & 1) ^ c;
            (c, o)
        };
        let cc = &mut self.c().cc;
        cc.op = CcOp::Adcox;
        cc.src = flags;
        cc.dst = cf;
        cc.src2 = of;
        *self.scc = if immediate { Some(CcOp::Adcox) } else { None };
        Ok(())
    }

    /// `gen_rotc_rm_T1`: RCL and RCR.
    pub(crate) fn gen_rotc(&mut self, ot: u8, d: Loc, t0: u64, count: u64, right: bool) -> R<()> {
        let eflags = self.compute_eflags();
        let bits = 8u32 << ot;
        let count = match ot {
            MO_8 => count % 9,
            MO_16 => count % 17,
            _ => count,
        } as u32;
        let mut res = t0;
        if count != 0 {
            let t0 = zext(t0, ot);
            let src = t0;
            let cf = eflags & CC_C;
            let mut r: u64;
            if right {
                r = (t0 >> count) | shl(cf, bits - count);
                if count > 1 {
                    r |= shl(t0, bits + 1 - count);
                }
            } else {
                r = shl(t0, count) | shl(cf, count - 1);
                if count > 1 {
                    r |= shr(t0, bits + 1 - count);
                }
            }
            res = r;
            let of = lshift_i(src ^ r, 11 - (bits as i32 - 1)) & CC_O;
            let c = if right { (src >> (count - 1)) & CC_C } else { shr(src, bits - count) & CC_C };
            self.c().cc.src = (eflags & !(CC_C | CC_O)) | of | c;
        }
        self.st_loc(ot, d, res)?;
        Ok(())
    }

    /// `gen_shiftd_rm_T1`: SHLD and SHRD.
    pub(crate) fn gen_shiftd(&mut self, ot: u8, d: Loc, count_in: u64, right: bool) -> R<()> {
        let t0 = self.ld_loc(ot, d)?;
        let mut t1 = self.getr(ot, self.i.reg);
        let m: u64 = if ot == MO_64 { 63 } else { 31 };
        let count = count_in & m;
        let (res, tmp0);
        match ot {
            MO_16 | MO_32 => {
                let (mut a, mut b) = (t0, t1);
                if ot == MO_16 {
                    if right {
                        let tmp = (t0 & !0xffff_0000u64 & 0xffff) | ((t1 & 0xffff) << 16) | (t0 & !0xffff_ffff);
                        b = t0;
                        a = tmp;
                    } else {
                        b = (t0 & 0xffff) | ((t1 & 0xffff) << 16) | (t0 & !0xffff_ffff);
                        t1 = b;
                    }
                }
                let _ = t1;
                let cm1 = count.wrapping_sub(1);
                if right {
                    let v = (a & 0xffff_ffff) | (b << 32);
                    tmp0 = shr64(v, cm1);
                    res = shr64(v, count);
                } else {
                    let v = (b & 0xffff_ffff) | (a << 32);
                    tmp0 = shl64(v, cm1) >> 32;
                    res = shl64(v, count) >> 32;
                }
            }
            _ => {
                let cm1 = count.wrapping_sub(1);
                let (mut r, t);
                let mut b = t1;
                if right {
                    t = shr64(t0, cm1);
                    let s = (m + 1).wrapping_sub(count);
                    r = shr64(t0, count);
                    b = shl64(b, s);
                } else {
                    t = shl64(t0, cm1);
                    let s = (m + 1).wrapping_sub(count);
                    r = shl64(t0, count);
                    b = shr64(b, s);
                }
                if count == 0 {
                    b = 0;
                }
                r |= b;
                res = r;
                tmp0 = t;
            }
        }
        self.st_loc(ot, d, res)?;
        self.shift_flags(ot, res, tmp0, count, right);
        Ok(())
    }
}

/// TCG shifts by an amount of 64 or more are undefined; on the x86 host they use the count
/// modulo 64.
#[inline]
fn shl64(v: u64, n: u64) -> u64 {
    v.wrapping_shl(n as u32)
}

#[inline]
fn shr64(v: u64, n: u64) -> u64 {
    v.wrapping_shr(n as u32)
}

#[inline]
fn shl(v: u64, n: u32) -> u64 {
    v.wrapping_shl(n)
}

#[inline]
fn shr(v: u64, n: u32) -> u64 {
    v.wrapping_shr(n)
}

#[inline]
fn lshift_i(x: u64, n: i32) -> u64 {
    if n >= 0 {
        x << n
    } else {
        x >> (-n)
    }
}

/// Execute one instruction.
pub fn execute<H: Host>(h: &mut H, insn: &Insn, scc: &mut Option<CcOp>) -> R<Flow> {
    let mut x = X { h, i: insn, scc };
    x.run()
}

impl<'a, H: Host> X<'a, H> {
    fn run(&mut self) -> R<Flow> {
        match self.i.cr_block {
            Some(CrBlock::Nm) => return Err(Exc::Exception { trap: false }),
            Some(_) => return Err(Exc::Illegal),
            None => {}
        }
        let i = self.i;
        let b = i.b;
        let dflag = i.dflag;
        let code64 = self.code64();
        match b {
            // ALU
            0x00..=0x3f if b & 7 <= 5 => {
                let op = ((b >> 3) & 7) as u8;
                let f = b & 7;
                let ot = mo_b_d(b, dflag);
                match f {
                    0 | 1 => {
                        // OP Ev, Gv
                        if i.mod_ == 3 && op == OP_XORL && i.rm == i.reg {
                            return self.xor_zero(ot, i.reg);
                        }
                        let d = self.rm_loc();
                        let t1 = self.getr(ot, i.reg);
                        self.gen_op(op, ot, d, t1)?;
                    }
                    2 | 3 => return self.alu_g_e(op),
                    4 | 5 => {
                        let ot = mo_b_d(b, dflag);
                        let v = if f == 4 { i.imm & 0xff } else { sext(i.imm, if dflag == MO_16 { MO_16 } else { MO_32 }) };
                        self.gen_op(op, ot, Loc::Reg(RAX as u8), v)?;
                    }
                    _ => unreachable!(),
                }
                Ok(Flow::Next)
            }
            0x27 => self.bcd_daa(),
            0x2f => self.bcd_das(),
            0x37 => self.bcd_aaa(),
            0x3f => self.bcd_aas(),
            0x06 | 0x0e | 0x16 | 0x1e => {
                let seg = (b >> 3) as usize;
                let v = self.c().segs[seg].selector as u64;
                self.push(v)?;
                Ok(Flow::Next)
            }
            0x07 | 0x17 | 0x1f => {
                let seg = (b >> 3) as usize;
                let (v, ot) = self.pop_t0()?;
                self.load_seg(seg, v as u16)?;
                self.stack_update(1 << ot);
                if seg == SEG_SS {
                    Ok(Flow::Inhibit)
                } else {
                    Ok(Flow::EndBlock)
                }
            }
            0x40..=0x4f => {
                // inc/dec in 32 bit mode
                let ot = dflag;
                self.gen_inc(ot, Loc::Reg((b & 7) as u8), b < 0x48)?;
                Ok(Flow::Next)
            }
            0x50..=0x57 => {
                let r = ((b & 7) as u8) | i.rex_b;
                let ot = self.mo_pushpop(dflag);
                let v = self.getr(ot, r);
                self.push(v)?;
                Ok(Flow::Next)
            }
            0x58..=0x5f => {
                let r = ((b & 7) as u8) | i.rex_b;
                let (v, ot) = self.pop_t0()?;
                self.stack_update(1 << ot);
                self.setr(ot, r, v);
                Ok(Flow::Next)
            }
            0x60 => {
                let d_ot = dflag;
                let size = 1u64 << d_ot;
                for k in 0..8u64 {
                    let a = self.c().regs[RSP].wrapping_add(((k as i64 - 8) as u64).wrapping_mul(size));
                    let a = self.lea_seg(MO_32, a, SEG_SS as i32, -1);
                    let v = self.c().regs[7 - k as usize];
                    self.st(d_ot, a, v)?;
                }
                self.stack_update((size as i64).wrapping_mul(-8));
                Ok(Flow::Next)
            }
            0x61 => {
                let d_ot = dflag;
                let size = 1u64 << d_ot;
                for k in 0..8u64 {
                    let r = 7 - k as usize;
                    if r == RSP {
                        continue;
                    }
                    let a = self.c().regs[RSP].wrapping_add(k * size);
                    let a = self.lea_seg(MO_32, a, SEG_SS as i32, -1);
                    let v = self.ld(d_ot, a)?;
                    self.setr(d_ot, r as u8, v);
                }
                self.stack_update(8 * size as i64);
                Ok(Flow::Next)
            }
            0x62 => {
                // bound
                if i.mod_ == 3 {
                    return Err(Exc::Illegal);
                }
                let v = self.getr(dflag, i.reg);
                let a = self.ea();
                if dflag == MO_16 {
                    let low = self.ld(MO_16, a)? as u16 as i16 as i64;
                    let high = self.ld(MO_16, a.wrapping_add(2))? as u16 as i16 as i64;
                    let v = v as u16 as i16 as i64;
                    if v < low || v > high {
                        return gp();
                    }
                } else {
                    let low = self.ld(MO_32, a)? as u32 as i32 as i64;
                    let high = self.ld(MO_32, a.wrapping_add(4))? as u32 as i32 as i64;
                    let v = v as u32 as i32 as i64;
                    if v < low || v > high {
                        return gp();
                    }
                }
                Ok(Flow::Next)
            }
            0x63 => {
                if code64 {
                    // movslq
                    let loc = self.rm_loc();
                    if dflag == MO_64 {
                        let v = self.ld_loc(MO_32, loc)?;
                        self.setr(MO_64, i.reg, sext(v, MO_32));
                    } else {
                        let v = self.ld_loc(MO_32, loc)?;
                        self.setr(dflag, i.reg, v);
                    }
                    Ok(Flow::Next)
                } else {
                    self.arpl()
                }
            }
            0x68 | 0x6a => {
                let ot = self.mo_pushpop(dflag);
                let v = if b == 0x68 { sext(i.imm, if ot == MO_16 { MO_16 } else { MO_32 }) } else { sext(i.imm, MO_8) };
                self.push_ot(ot, v)?;
                Ok(Flow::Next)
            }
            0x69 | 0x6b | 0x1af => {
                let ot = dflag;
                let loc = self.rm_loc();
                let t0 = self.ld_loc(ot, loc)?;
                let t1 = match b {
                    0x69 => sext(i.imm, if ot == MO_16 { MO_16 } else { MO_32 }),
                    0x6b => sext(i.imm, MO_8),
                    _ => self.getr(ot, i.reg),
                };
                self.imul3(ot, t0, t1);
                Ok(Flow::Next)
            }
            0x6c..=0x6f | 0xa4..=0xa7 | 0xaa..=0xaf => self.string_op(),
            0x70..=0x7f => {
                let next = i.next();
                let mut t = next.wrapping_add(sext(i.imm, MO_8));
                if dflag == MO_16 {
                    t &= 0xffff;
                }
                self.jcc(b, t, next)
            }
            0x180..=0x18f => {
                let next = i.next();
                let d = if dflag != MO_16 { sext(i.imm, MO_32) } else { sext(i.imm, MO_16) };
                let mut t = next.wrapping_add(d);
                if dflag == MO_16 {
                    t &= 0xffff;
                }
                self.jcc(b, t, next)
            }
            0x80..=0x83 => {
                let ot = mo_b_d(b, dflag);
                let op = (i.modrm >> 3) & 7;
                let d = self.rm_loc();
                let v = if b == 0x83 { sext(i.imm, MO_8) } else { sext(i.imm, if ot == MO_64 { MO_32 } else { ot }) };
                let v = if b == 0x81 && ot == MO_16 { i.imm & 0xffff } else { v };
                let v = if b != 0x83 && ot == MO_8 { i.imm & 0xff } else { v };
                self.gen_op(op, ot, d, v)?;
                Ok(Flow::Next)
            }
            0x84 | 0x85 => {
                let ot = mo_b_d(b, dflag);
                let loc = self.rm_loc();
                let t0 = self.ld_loc(ot, loc)?;
                let t1 = self.getr(ot, i.reg);
                self.set_cc(CcOp::Logic(ot), t0 & t1, 0);
                Ok(Flow::Next)
            }
            0x86 | 0x87 => {
                let ot = mo_b_d(b, dflag);
                if i.mod_ == 3 {
                    let rm = i.rm;
                    let t0 = self.getr(ot, i.reg);
                    let t1 = self.getr(ot, rm);
                    self.setr(ot, i.reg, t1);
                    self.setr(ot, rm, t0);
                } else {
                    let a = self.ea();
                    let t0 = self.getr(ot, i.reg);
                    let t1 = self.ld(ot, a)?;
                    self.st(ot, a, t0)?;
                    self.setr(ot, i.reg, t1);
                }
                Ok(Flow::Next)
            }
            0x88 | 0x89 => {
                let ot = mo_b_d(b, dflag);
                let v = self.getr(ot, i.reg);
                let loc = self.rm_loc();
                self.st_loc(ot, loc, v)?;
                Ok(Flow::Next)
            }
            0x8a | 0x8b => {
                let ot = mo_b_d(b, dflag);
                let loc = self.rm_loc();
                let v = self.ld_loc(ot, loc)?;
                self.setr(ot, i.reg, v);
                Ok(Flow::Next)
            }
            0x8c => {
                let seg = ((i.modrm >> 3) & 7) as usize;
                if seg > 5 {
                    return Err(Exc::Illegal);
                }
                let v = self.c().segs[seg].selector as u64;
                let ot = if i.mod_ == 3 { dflag } else { MO_16 };
                let loc = self.rm_loc();
                self.st_loc(ot, loc, v)?;
                Ok(Flow::Next)
            }
            0x8d => {
                if i.mod_ == 3 {
                    return Err(Exc::Illegal);
                }
                let m = i.mem.unwrap();
                let raw = self.ea_raw(&m, 0);
                let a = self.lea_seg(i.aflag, raw, -1, -1);
                self.setr(dflag, i.reg, a);
                Ok(Flow::Next)
            }
            0x8e => {
                let seg = ((i.modrm >> 3) & 7) as usize;
                if seg >= 6 || seg == SEG_CS {
                    return Err(Exc::Illegal);
                }
                let loc = self.rm_loc();
                let v = self.ld_loc(MO_16, loc)?;
                self.load_seg(seg, v as u16)?;
                if seg == SEG_SS {
                    Ok(Flow::Inhibit)
                } else if !code64 && seg < SEG_FS {
                    Ok(Flow::EndBlock)
                } else {
                    Ok(Flow::Next)
                }
            }
            0x8f => {
                let (v, ot) = self.pop_t0()?;
                if i.mod_ == 3 {
                    self.stack_update(1 << ot);
                    self.setr(ot, i.rm, v);
                } else {
                    let a = self.ea_hack(1 << ot);
                    self.st(ot, a, v)?;
                    self.stack_update(1 << ot);
                }
                Ok(Flow::Next)
            }
            0x90..=0x97 => {
                let r = ((b & 7) as u8) | i.rex_b;
                if r == 0 {
                    // nop or pause; a lock prefix is invalid
                    if i.prefix & PREFIX_LOCK != 0 {
                        return Err(Exc::Illegal);
                    }
                    return Ok(Flow::Next);
                }
                let ot = dflag;
                let t0 = self.getr(ot, r);
                let t1 = self.getr(ot, RAX as u8);
                self.setr(ot, RAX as u8, t0);
                self.setr(ot, r, t1);
                Ok(Flow::Next)
            }
            0x98 => {
                let v = self.c().regs[RAX];
                match dflag {
                    MO_64 => self.setr(MO_64, 0, sext(v, MO_32)),
                    MO_32 => self.setr(MO_32, 0, sext(v, MO_16)),
                    _ => self.setr(MO_16, 0, sext(v, MO_8)),
                }
                Ok(Flow::Next)
            }
            0x99 => {
                let v = self.c().regs[RAX];
                match dflag {
                    MO_64 => self.setr(MO_64, RDX as u8, ((v as i64) >> 63) as u64),
                    MO_32 => self.setr(MO_32, RDX as u8, ((v as u32 as i32) >> 31) as u32 as u64),
                    _ => self.setr(MO_16, RDX as u8, ((v as u16 as i16) >> 15) as u16 as u64),
                }
                Ok(Flow::Next)
            }
            0x9a => {
                // call far in protected mode: the descriptor table has no entries
                gp()
            }
            0x9b => self.fwait(),
            0x9c => {
                let v = self.read_eflags();
                self.push(v)?;
                Ok(Flow::Next)
            }
            0x9d => {
                let (v, ot) = self.pop_t0()?;
                let m = TF_MASK | AC_MASK | ID_MASK | NT_MASK | IF_MASK | IOPL_MASK;
                if dflag != MO_16 {
                    self.c().load_eflags(v, m);
                } else {
                    self.c().load_eflags(v, m & 0xffff);
                }
                self.stack_update(1 << ot);
                *self.scc = Some(CcOp::Eflags);
                Ok(Flow::EndBlock)
            }
            0x9e => {
                let ah = self.getr(MO_8, 4);
                let f = self.compute_eflags();
                self.c().cc.src = (f & CC_O) | (ah & (CC_S | CC_Z | CC_A | CC_P | CC_C));
                Ok(Flow::Next)
            }
            0x9f => {
                let f = self.compute_eflags();
                self.setr(MO_8, 4, f | 2);
                Ok(Flow::Next)
            }
            0xa0..=0xa3 => {
                let ot = mo_b_d(b, dflag);
                let mut off = i.imm;
                if i.aflag != MO_64 {
                    off &= mask(i.aflag);
                }
                let a = self.lea_seg(i.aflag, off, SEG_DS as i32, i.ovr as i32);
                if b & 2 == 0 {
                    let v = self.ld(ot, a)?;
                    self.setr(ot, RAX as u8, v);
                } else {
                    let v = self.getr(ot, RAX as u8);
                    self.st(ot, a, v)?;
                }
                Ok(Flow::Next)
            }
            0xa8 | 0xa9 => {
                let ot = mo_b_d(b, dflag);
                let t0 = self.getr(ot, 0);
                let v = if b == 0xa8 { i.imm } else { sext(i.imm, if ot == MO_16 { MO_16 } else { MO_32 }) };
                self.set_cc(CcOp::Logic(ot), t0 & v, 0);
                Ok(Flow::Next)
            }
            0xb0..=0xb7 => {
                let r = ((b & 7) as u8) | i.rex_b;
                self.setr(MO_8, r, i.imm);
                Ok(Flow::Next)
            }
            0xb8..=0xbf => {
                let r = ((b & 7) as u8) | i.rex_b;
                let v = if dflag == MO_64 { i.imm } else { i.imm };
                self.setr(dflag, r, v);
                Ok(Flow::Next)
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let ot = mo_b_d(b, dflag);
                let op = (i.modrm >> 3) & 7;
                let d = self.rm_loc();
                let (count, imm) = match b {
                    0xc0 | 0xc1 => (i.imm & 0xff, true),
                    0xd0 | 0xd1 => (1, true),
                    _ => (self.c().regs[RCX] & 0xff, false),
                };
                self.gen_shift(op, ot, d, count, imm)?;
                Ok(Flow::Next)
            }
            0xc2 | 0xc3 => {
                let (v, ot) = self.pop_t0()?;
                if b == 0xc2 {
                    let val = i.imm as u16 as i16 as i64;
                    self.stack_update(val + (1 << ot));
                } else {
                    self.stack_update(1 << ot);
                }
                self.c().rip = v;
                Ok(Flow::Jump)
            }
            0xc4 | 0xc5 => {
                // les / lds
                if i.mod_ == 3 {
                    return Err(Exc::Illegal);
                }
                let ot = dflag;
                let a = self.ea();
                let off = self.ld(ot, a)?;
                let a2 = a.wrapping_add(1 << ot);
                let sel = self.ld(MO_16, a2)?;
                let seg = if b == 0xc4 { SEG_ES } else { SEG_DS };
                self.load_seg(seg, sel as u16)?;
                self.setr(ot, i.reg, off);
                Ok(Flow::EndBlock)
            }
            0xc6 | 0xc7 => {
                // only the reg field 0 is MOV; with mod 3, the field 7 (XABORT, XBEGIN) acts
                // like it too
                let r = (i.modrm >> 3) & 7;
                if r != 0 && !(i.mod_ == 3 && r == 7) {
                    return Err(Exc::Illegal);
                }
                let ot = mo_b_d(b, dflag);
                let v = if ot == MO_8 { i.imm } else { sext(i.imm, if ot == MO_16 { MO_16 } else { MO_32 }) };
                let loc = self.rm_loc();
                self.st_loc(ot, loc, v)?;
                Ok(Flow::Next)
            }
            0xc8 => self.enter(i.imm as u16 as i64, (i.imm2 & 0xff) as u32),
            0xc9 => {
                let d_ot = self.mo_pushpop(dflag);
                let a_ot = self.stack_size();
                let ebp = self.c().regs[RBP];
                let a = self.lea_seg(a_ot, ebp, SEG_SS as i32, -1);
                let t0 = self.ld(d_ot, a)?;
                let t1 = ebp.wrapping_add(1 << d_ot);
                self.setr(d_ot, RBP as u8, t0);
                self.setr(a_ot, RSP as u8, t1);
                Ok(Flow::Next)
            }
            0xca | 0xcb | 0xcf => self.far_return(b == 0xcf),
            0xcc => Err(Exc::Exception { trap: true }),
            0xcd => Err(Exc::Exception { trap: true }),
            0xce => {
                if self.flags() & CC_O != 0 {
                    Err(Exc::Exception { trap: true })
                } else {
                    Ok(Flow::EndBlock)
                }
            }
            0xd4 => {
                let base = i.imm & 0xff;
                if base == 0 {
                    return Err(Exc::Exception { trap: false });
                }
                let v = self.c().regs[RAX];
                let al = v & 0xff;
                let ah = al / base;
                let al = al % base;
                self.c().regs[RAX] = (v & !0xffff) | al | (ah << 8);
                self.set_cc(CcOp::Logic(MO_8), al, 0);
                Ok(Flow::Next)
            }
            0xd5 => {
                let base = i.imm & 0xff;
                let v = self.c().regs[RAX];
                let al = v & 0xff;
                let ah = (v >> 8) & 0xff;
                let al = (ah * base + al) & 0xff;
                self.c().regs[RAX] = (v & !0xffff) | al;
                self.set_cc(CcOp::Logic(MO_8), al, 0);
                Ok(Flow::Next)
            }
            0xd6 => {
                let c = self.carry();
                self.setr(MO_8, 0, c.wrapping_neg());
                Ok(Flow::Next)
            }
            0xd7 => {
                let a = self.c().regs[RBX].wrapping_add(self.c().regs[RAX] & 0xff);
                let a = zext(a, i.aflag);
                let a = self.lea_seg(i.aflag, a, SEG_DS as i32, i.ovr as i32);
                let v = self.ld(MO_8, a)?;
                self.setr(MO_8, 0, v);
                Ok(Flow::Next)
            }
            0xd8..=0xdf => self.x87(),
            0xe0..=0xe3 => self.loop_op(),
            0xe4..=0xe7 | 0xec..=0xef => {
                let ot = mo_b_d(b, dflag);
                if b & 2 == 0 {
                    // in: unicorn returns zero without an IN hook
                    self.setr(ot, 0, 0);
                }
                Ok(Flow::Next)
            }
            0xe8 => {
                let d = if dflag != MO_16 { sext(i.imm, MO_32) } else { sext(i.imm, MO_16) };
                let next = i.next();
                let mut t = next.wrapping_add(d);
                if dflag == MO_16 {
                    t &= 0xffff;
                } else if !code64 {
                    t &= 0xffff_ffff;
                }
                self.push(next)?;
                self.c().rip = t;
                Ok(Flow::Jump)
            }
            0xe9 | 0xeb => {
                let d = if b == 0xeb {
                    sext(i.imm, MO_8)
                } else if dflag != MO_16 {
                    sext(i.imm, MO_32)
                } else {
                    sext(i.imm, MO_16)
                };
                let next = i.next();
                let mut t = next.wrapping_add(d);
                if dflag == MO_16 {
                    t &= 0xffff;
                } else if !code64 {
                    t &= 0xffff_ffff;
                }
                self.c().rip = t;
                Ok(Flow::Jump)
            }
            0xea => gp(),
            // unicorn treats the debug exception of icebp as an invalid instruction
            0xf1 => Err(Exc::Illegal),
            0xf4 => Err(Exc::Halt),
            0xf5 => {
                let f = self.compute_eflags();
                self.c().cc.src = f ^ CC_C;
                Ok(Flow::Next)
            }
            0xf6 | 0xf7 => self.group3(),
            0xf8 | 0xf9 => {
                let f = self.compute_eflags();
                self.c().cc.src = if b == 0xf8 { f & !CC_C } else { f | CC_C };
                Ok(Flow::Next)
            }
            0xfa => {
                self.c().eflags &= !IF_MASK;
                Ok(Flow::Next)
            }
            0xfb => {
                self.c().eflags |= IF_MASK;
                Ok(Flow::Inhibit)
            }
            0xfc | 0xfd => {
                self.c().df = b == 0xfd;
                Ok(Flow::Next)
            }
            0xfe | 0xff => self.group45(),
            _ => self.run_0f(),
        }
    }

    fn alu_g_e(&mut self, op: u8) -> R<Flow> {
        let i = self.i;
        let ot = mo_b_d(i.b, i.dflag);
        if i.mod_ == 3 && op == OP_XORL && i.rm == i.reg {
            return self.xor_zero(ot, i.reg);
        }
        let t1 = match self.rm_loc() {
            Loc::Reg(r) => self.getr(ot, r),
            Loc::Mem(a) => self.ld(ot, a)?,
        };
        self.gen_op(op, ot, Loc::Reg(i.reg), t1)?;
        Ok(Flow::Next)
    }

    fn xor_zero(&mut self, ot: u8, reg: u8) -> R<Flow> {
        self.setr(ot, reg, 0);
        let c = self.c();
        c.cc.op = CcOp::Clr;
        *self.scc = Some(CcOp::Clr);
        Ok(Flow::Next)
    }

    pub(crate) fn imul3(&mut self, ot: u8, t0: u64, t1: u64) {
        let reg = self.i.reg;
        match ot {
            MO_64 => {
                let p = (t0 as i64 as i128) * (t1 as i64 as i128);
                let lo = p as u64;
                let hi = (p >> 64) as u64;
                self.setr(MO_64, reg, lo);
                let src = (((lo as i64) >> 63) as u64).wrapping_sub(hi);
                self.set_cc(CcOp::Mul(ot), lo, src);
            }
            MO_32 => {
                let p = (t0 as u32 as i32 as i64) * (t1 as u32 as i32 as i64);
                let lo = p as u32;
                let hi = (p >> 32) as u32;
                self.setr(MO_32, reg, lo as u64);
                let src = (((lo as i32) >> 31) as u32).wrapping_sub(hi);
                self.set_cc(CcOp::Mul(ot), lo as u64, src as u64);
            }
            _ => {
                let p = (sext(t0, MO_16) as i64).wrapping_mul(sext(t1, MO_16) as i64) as u64;
                let src = p.wrapping_sub(sext(p, MO_16));
                self.setr(ot, reg, p);
                self.set_cc(CcOp::Mul(ot), p, src);
            }
        }
    }

    fn arpl(&mut self) -> R<Flow> {
        let i = self.i;
        let loc = self.rm_loc();
        let mut t0 = self.ld_loc(MO_16, loc)?;
        let t1 = self.getr(MO_16, i.reg) & 3;
        let mut t2 = 0;
        if (t0 & 3) < t1 {
            t0 = (t0 & !3) | t1;
            t2 = CC_Z;
        }
        self.st_loc(MO_16, loc, t0)?;
        let f = self.compute_eflags();
        self.c().cc.src = (f & !CC_Z) | t2;
        Ok(Flow::Next)
    }

    pub fn read_eflags(&mut self) -> u64 {
        let c = self.c();
        let f = c.cc.compute_all();
        f | if c.df { DF_MASK } else { 0 } | (c.eflags & !(VM_MASK | RF_MASK))
    }

    /// `helper_load_seg` in protected mode without descriptor tables: only null selectors load.
    pub(crate) fn load_seg(&mut self, seg: usize, sel: u16) -> R<()> {
        if sel & 0xfffc != 0 {
            return gp();
        }
        if seg == SEG_SS && !self.code64() {
            return gp();
        }
        let s = &mut self.c().segs[seg];
        s.selector = sel;
        s.base = 0;
        Ok(())
    }

    fn jcc(&mut self, b: u16, target: u64, next: u64) -> R<Flow> {
        let t = self.cond(b);
        self.c().rip = if t { target } else { next };
        Ok(Flow::Jump)
    }

    fn loop_op(&mut self) -> R<Flow> {
        let i = self.i;
        let b = i.b;
        let next = i.next();
        let mut t = next.wrapping_add(sext(i.imm, MO_8));
        if i.dflag == MO_16 {
            t &= 0xffff;
        }
        let af = i.aflag;
        let taken = match b {
            0xe0 | 0xe1 => {
                let ecx = self.c().regs[RCX].wrapping_sub(1);
                self.setr(af, RCX as u8, ecx);
                let z = zext(ecx, af) == 0;
                let zf = self.flags() & CC_Z != 0;
                if z {
                    // When the counter runs out, unicorn leaves `env->cc_op` as it was last
                    // stored, while the lazy operands are current. With code hooks the result
                    // differs again in a way that this port does not model.
                    let hooked = self.h.uc().hooks.code;
                    if !hooked {
                        let c = self.c();
                        c.cc.op = c.cc.synced;
                    }
                }
                !z && (zf == (b == 0xe1))
            }
            0xe2 => {
                let ecx = self.c().regs[RCX].wrapping_sub(1);
                self.setr(af, RCX as u8, ecx);
                zext(ecx, af) != 0
            }
            _ => zext(self.c().regs[RCX], af) == 0,
        };
        self.c().rip = if taken { t } else { next };
        Ok(Flow::Jump)
    }

    fn enter(&mut self, esp_addend: i64, level: u32) -> R<Flow> {
        let d_ot = self.mo_pushpop(self.i.dflag);
        let a_ot = self.stack_size();
        let size = 1u64 << d_ot;
        let t1 = self.c().regs[RSP].wrapping_sub(size);
        let a = self.lea_seg(a_ot, t1, SEG_SS as i32, -1);
        let ebp = self.c().regs[RBP];
        self.st(d_ot, a, ebp)?;
        let level = (level & 31) as u64;
        if level != 0 {
            for k in 1..level {
                let src = self.c().regs[RBP].wrapping_sub(size * k);
                let src = self.lea_seg(a_ot, src, SEG_SS as i32, -1);
                let v = self.ld(d_ot, src)?;
                let dst = t1.wrapping_sub(size * k);
                let dst = self.lea_seg(a_ot, dst, SEG_SS as i32, -1);
                self.st(d_ot, dst, v)?;
            }
            let dst = t1.wrapping_sub(size * level);
            let dst = self.lea_seg(a_ot, dst, SEG_SS as i32, -1);
            self.st(d_ot, dst, t1)?;
        }
        self.setr(a_ot, RBP as u8, t1);
        let esp = t1.wrapping_sub((esp_addend as u64).wrapping_add(size * level));
        self.setr(a_ot, RSP as u8, esp);
        Ok(Flow::Next)
    }

    /// RETF and IRET in protected mode: the return frame is read and loading CS faults.
    fn far_return(&mut self, iret: bool) -> R<Flow> {
        let i = self.i;
        let shift = if i.dflag == MO_64 {
            3
        } else if i.dflag == MO_32 {
            2
        } else {
            1
        };
        let ot = shift as u8;
        let mut sp = self.c().regs[RSP];
        let n = if iret { 3 } else { 2 };
        for _ in 0..n {
            // SS holds a null descriptor whose B bit is clear: the stack pointer has 16 bits
            let a = if ot == MO_64 { sp } else { self.c().segs[SEG_SS].base.wrapping_add(sp & 0xffff) };
            self.ld(ot, a)?;
            sp = sp.wrapping_add(1 << ot);
        }
        gp()
    }

    fn group3(&mut self) -> R<Flow> {
        let i = self.i;
        let ot = mo_b_d(i.b, i.dflag);
        let op = (i.modrm >> 3) & 7;
        if (op == 2 || op == 3) && i.prefix & PREFIX_LOCK != 0 && i.mod_ == 3 {
            return Err(Exc::Illegal);
        }
        let loc = self.rm_loc();
        let t0 = self.ld_loc(ot, loc)?;
        match op {
            1 => return Err(Exc::Illegal),
            0 => {
                let v = if ot == MO_8 { i.imm } else { sext(i.imm, if ot == MO_16 { MO_16 } else { MO_32 }) };
                self.set_cc(CcOp::Logic(ot), t0 & v, 0);
            }
            2 => self.st_loc(ot, loc, !t0)?,
            3 => {
                let r = t0.wrapping_neg();
                self.st_loc(ot, loc, r)?;
                self.set_cc(CcOp::Sub(ot), r, r.wrapping_neg());
            }
            4 => self.mul(ot, t0),
            5 => self.imul1(ot, t0),
            6 => self.div(ot, t0)?,
            _ => self.idiv(ot, t0)?,
        }
        Ok(Flow::Next)
    }

    fn mul(&mut self, ot: u8, t0: u64) {
        let rax = self.c().regs[RAX];
        match ot {
            MO_8 => {
                let p = (rax & 0xff) * (t0 & 0xff);
                self.setr(MO_16, 0, p);
                self.set_cc(CcOp::Mul(MO_8), p, p & 0xff00);
            }
            MO_16 => {
                let p = (rax & 0xffff) * (t0 & 0xffff);
                self.setr(MO_16, 0, p);
                self.setr(MO_16, RDX as u8, p >> 16);
                self.set_cc(CcOp::Mul(MO_16), p, p >> 16);
            }
            MO_32 => {
                let p = (rax & 0xffff_ffff) * (t0 & 0xffff_ffff);
                self.setr(MO_32, 0, p);
                self.setr(MO_32, RDX as u8, p >> 32);
                self.set_cc(CcOp::Mul(MO_32), p & 0xffff_ffff, p >> 32);
            }
            _ => {
                let p = (rax as u128) * (t0 as u128);
                let lo = p as u64;
                let hi = (p >> 64) as u64;
                self.setr(MO_64, 0, lo);
                self.setr(MO_64, RDX as u8, hi);
                self.set_cc(CcOp::Mul(MO_64), lo, hi);
            }
        }
    }

    fn imul1(&mut self, ot: u8, t0: u64) {
        let rax = self.c().regs[RAX];
        match ot {
            MO_8 => {
                let p = (sext(rax, MO_8) as i64).wrapping_mul(sext(t0, MO_8) as i64) as u64;
                self.setr(MO_16, 0, p);
                self.set_cc(CcOp::Mul(MO_8), p, p.wrapping_sub(sext(p, MO_8)));
            }
            MO_16 => {
                let p = (sext(rax, MO_16) as i64).wrapping_mul(sext(t0, MO_16) as i64) as u64;
                self.setr(MO_16, 0, p);
                self.set_cc(CcOp::Mul(MO_16), p, p.wrapping_sub(sext(p, MO_16)));
                self.setr(MO_16, RDX as u8, p >> 16);
            }
            MO_32 => {
                let p = (rax as u32 as i32 as i64) * (t0 as u32 as i32 as i64);
                let lo = p as u32;
                let hi = (p >> 32) as u32;
                self.setr(MO_32, 0, lo as u64);
                self.setr(MO_32, RDX as u8, hi as u64);
                let src = (((lo as i32) >> 31) as u32).wrapping_sub(hi);
                self.set_cc(CcOp::Mul(MO_32), lo as u64, src as u64);
            }
            _ => {
                let p = (rax as i64 as i128) * (t0 as i64 as i128);
                let lo = p as u64;
                let hi = (p >> 64) as u64;
                self.setr(MO_64, 0, lo);
                self.setr(MO_64, RDX as u8, hi);
                let src = (((lo as i64) >> 63) as u64).wrapping_sub(hi);
                self.set_cc(CcOp::Mul(MO_64), lo, src);
            }
        }
    }

    fn div(&mut self, ot: u8, t0: u64) -> R<()> {
        let rax = self.c().regs[RAX];
        let rdx = self.c().regs[RDX];
        match ot {
            MO_8 => {
                let num = rax & 0xffff;
                let den = t0 & 0xff;
                if den == 0 {
                    return Err(Exc::Exception { trap: false });
                }
                let q = num / den;
                if q > 0xff {
                    return Err(Exc::Exception { trap: false });
                }
                let r = (num % den) & 0xff;
                self.c().regs[RAX] = (rax & !0xffff) | q | (r << 8);
            }
            MO_16 => {
                let num = (rax & 0xffff) | ((rdx & 0xffff) << 16);
                let den = t0 & 0xffff;
                if den == 0 {
                    return Err(Exc::Exception { trap: false });
                }
                let q = num / den;
                if q > 0xffff {
                    return Err(Exc::Exception { trap: false });
                }
                let r = (num % den) & 0xffff;
                self.setr(MO_16, 0, q);
                self.setr(MO_16, RDX as u8, r);
            }
            MO_32 => {
                let num = (rax & 0xffff_ffff) | ((rdx & 0xffff_ffff) << 32);
                let den = t0 & 0xffff_ffff;
                if den == 0 {
                    return Err(Exc::Exception { trap: false });
                }
                let q = num / den;
                if q > 0xffff_ffff {
                    return Err(Exc::Exception { trap: false });
                }
                let r = num % den;
                self.c().regs[RAX] = q;
                self.c().regs[RDX] = r;
            }
            _ => {
                let num = (rax as u128) | ((rdx as u128) << 64);
                let den = t0 as u128;
                if den == 0 {
                    return Err(Exc::Exception { trap: false });
                }
                let q = num / den;
                if q > u64::MAX as u128 {
                    return Err(Exc::Exception { trap: false });
                }
                self.c().regs[RAX] = q as u64;
                self.c().regs[RDX] = (num % den) as u64;
            }
        }
        Ok(())
    }

    fn idiv(&mut self, ot: u8, t0: u64) -> R<()> {
        let rax = self.c().regs[RAX];
        let rdx = self.c().regs[RDX];
        let de = || Err(Exc::Exception { trap: false });
        match ot {
            MO_8 => {
                let num = rax as u16 as i16 as i64;
                let den = t0 as u8 as i8 as i64;
                if den == 0 {
                    return de();
                }
                let q = num / den;
                if q != q as i8 as i64 {
                    return de();
                }
                let r = num % den;
                self.c().regs[RAX] = (rax & !0xffff) | (q as u64 & 0xff) | ((r as u64 & 0xff) << 8);
            }
            MO_16 => {
                let num = ((rax & 0xffff) | ((rdx & 0xffff) << 16)) as u32 as i32 as i64;
                let den = t0 as u16 as i16 as i64;
                if den == 0 {
                    return de();
                }
                let q = num / den;
                if q != q as i16 as i64 {
                    return de();
                }
                let r = num % den;
                self.setr(MO_16, 0, q as u64);
                self.setr(MO_16, RDX as u8, r as u64);
            }
            MO_32 => {
                let num = ((rax & 0xffff_ffff) | ((rdx & 0xffff_ffff) << 32)) as i64;
                let den = t0 as u32 as i32 as i64;
                if den == 0 {
                    return de();
                }
                if num == i64::MIN && den == -1 {
                    return de();
                }
                let q = num / den;
                if q != q as i32 as i64 {
                    return de();
                }
                let r = num % den;
                self.c().regs[RAX] = q as u32 as u64;
                self.c().regs[RDX] = r as u32 as u64;
            }
            _ => {
                let num = ((rax as u128) | ((rdx as u128) << 64)) as i128;
                let den = t0 as i64 as i128;
                if den == 0 {
                    return de();
                }
                if num == i128::MIN && den == -1 {
                    return de();
                }
                let q = num / den;
                if q != q as i64 as i128 {
                    return de();
                }
                self.c().regs[RAX] = q as u64;
                self.c().regs[RDX] = (num % den) as u64;
            }
        }
        Ok(())
    }

    fn group45(&mut self) -> R<Flow> {
        let i = self.i;
        let b = i.b;
        let op = (i.modrm >> 3) & 7;
        let mut ot = mo_b_d(b, i.dflag);
        if b == 0xfe && op >= 2 {
            return Err(Exc::Illegal);
        }
        if self.code64() {
            if op == 2 || op == 4 {
                ot = MO_64;
            } else if op == 3 || op == 5 {
                ot = if i.dflag != MO_16 { MO_32 + i.rex_w as u8 } else { MO_16 };
            } else if op == 6 {
                ot = self.mo_pushpop(i.dflag);
            }
        }
        let loc = self.rm_loc();
        if op == 7 {
            // the operand is loaded before the opcode is rejected
            if let Loc::Mem(a) = loc {
                self.ld(ot, a)?;
            }
            return Err(Exc::Illegal);
        }
        if op == 0 || op == 1 {
            self.gen_inc(ot, loc, op == 0)?;
            return Ok(Flow::Next);
        }
        if op == 3 || op == 5 {
            if i.mod_ == 3 {
                return Err(Exc::Illegal);
            }
            // far call / jmp: the offset and selector are read, then loading CS faults
            let Loc::Mem(a) = loc else { unreachable!() };
            self.ld(ot, a)?;
            self.ld(MO_16, a.wrapping_add(1 << ot))?;
            return gp();
        }
        let t0 = self.ld_loc(ot, loc)?;
        match op {
            2 => {
                let mut t0 = t0;
                if i.dflag == MO_16 {
                    t0 &= 0xffff;
                }
                let next = i.next();
                self.push(next)?;
                self.c().rip = t0;
                Ok(Flow::Jump)
            }
            4 => {
                let mut t0 = t0;
                if i.dflag == MO_16 {
                    t0 &= 0xffff;
                }
                self.c().rip = t0;
                Ok(Flow::Jump)
            }
            _ => {
                self.push_ot(ot, t0)?;
                Ok(Flow::Next)
            }
        }
    }

    // BCD ------------------------------------------------------------------------------------

    fn bcd_daa(&mut self) -> R<Flow> {
        let ef = self.flags();
        let cf = ef & CC_C;
        let af = ef & CC_A;
        let v = self.c().regs[RAX];
        let old = v & 0xff;
        let mut al = old;
        let mut e = 0;
        if (al & 0x0f) > 9 || af != 0 {
            al = (al + 6) & 0xff;
            e |= CC_A;
        }
        if old > 0x99 || cf != 0 {
            al = (al + 0x60) & 0xff;
            e |= CC_C;
        }
        self.c().regs[RAX] = (v & !0xff) | al;
        e |= if al == 0 { CC_Z } else { 0 } | parity(al) | (al & 0x80);
        self.set_eflags_cc(e);
        Ok(Flow::Next)
    }

    fn bcd_das(&mut self) -> R<Flow> {
        let ef = self.flags();
        let cf = ef & CC_C;
        let af = ef & CC_A;
        let v = self.c().regs[RAX];
        let mut al = v & 0xff;
        let al1 = al;
        let mut e = 0;
        if (al & 0x0f) > 9 || af != 0 {
            e |= CC_A;
            if al < 6 || cf != 0 {
                e |= CC_C;
            }
            al = al.wrapping_sub(6) & 0xff;
        }
        if al1 > 0x99 || cf != 0 {
            al = al.wrapping_sub(0x60) & 0xff;
            e |= CC_C;
        }
        self.c().regs[RAX] = (v & !0xff) | al;
        e |= if al == 0 { CC_Z } else { 0 } | parity(al) | (al & 0x80);
        self.set_eflags_cc(e);
        Ok(Flow::Next)
    }

    fn bcd_aaa(&mut self) -> R<Flow> {
        let mut ef = self.flags();
        let af = ef & CC_A;
        let v = self.c().regs[RAX];
        let mut al = v & 0xff;
        let mut ah = (v >> 8) & 0xff;
        let icarry = (al > 0xf9) as u64;
        if (al & 0x0f) > 9 || af != 0 {
            al = (al + 6) & 0x0f;
            ah = (ah + 1 + icarry) & 0xff;
            ef |= CC_C | CC_A;
        } else {
            ef &= !(CC_C | CC_A);
            al &= 0x0f;
        }
        self.c().regs[RAX] = (v & !0xffff) | al | (ah << 8);
        self.set_eflags_cc(ef);
        Ok(Flow::Next)
    }

    fn bcd_aas(&mut self) -> R<Flow> {
        let mut ef = self.flags();
        let af = ef & CC_A;
        let v = self.c().regs[RAX];
        let mut al = v & 0xff;
        let mut ah = (v >> 8) & 0xff;
        let icarry = (al < 6) as u64;
        if (al & 0x0f) > 9 || af != 0 {
            al = al.wrapping_sub(6) & 0x0f;
            ah = ah.wrapping_sub(1).wrapping_sub(icarry) & 0xff;
            ef |= CC_C | CC_A;
        } else {
            ef &= !(CC_C | CC_A);
            al &= 0x0f;
        }
        self.c().regs[RAX] = (v & !0xffff) | al | (ah << 8);
        self.set_eflags_cc(ef);
        Ok(Flow::Next)
    }

    pub fn set_eflags_cc(&mut self, f: u64) {
        let c = self.c();
        c.cc.op = CcOp::Eflags;
        c.cc.src = f;
        *self.scc = Some(CcOp::Eflags);
    }
}

/// Whether QEMU's translator rejects the instruction with #UD while translating it; the code
/// hook of such an instruction receives the unpatched size placeholder. This mirrors the
/// static `Exc::Illegal` cases of the interpreter.
pub fn static_illegal(i: &Insn, long: bool) -> bool {
    let b = i.b;
    if let Some(block) = i.cr_block {
        return block == CrBlock::UdStatic;
    }
    let lock = i.prefix & PREFIX_LOCK != 0;
    let mod3 = i.mod_ == 3;
    let op = (i.modrm >> 3) & 7;
    match b {
        0x62 | 0x8d | 0xc4 | 0xc5 => mod3,
        0x8c => op > 5,
        0xc6 | 0xc7 => op != 0 && !(mod3 && op == 7),
        0x8e => op >= 6 || op == 1,
        0x90 => lock && i.rex_b == 0,
        0xf6 | 0xf7 => op == 1 || ((op == 2 || op == 3) && lock && mod3),
        0xfe => op >= 2,
        0xff => op == 7 || ((op == 3 || op == 5) && mod3),
        0x10b | 0xf1 => true,
        0x100 => op >= 6,
        0x101 => {
            if mod3 {
                match i.modrm {
                    0xd0 | 0xd1 => i.prefix & (PREFIX_LOCK | PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ) != 0,
                    0xee | 0xef => lock,
                    0xf8 => !long,
                    0xe0..=0xe7 | 0xf0..=0xf7 | 0xf9 => false,
                    _ => true,
                }
            } else {
                op == 5
            }
        }
        0x10d => mod3,
        0x118 => op <= 3 && mod3,
        0x1ae => {
            let p = i.prefix;
            if mod3 {
                match i.modrm {
                    0xc0..=0xdf => !(long && p & PREFIX_REPZ != 0 && !lock),
                    0xf8 if p & PREFIX_DATA != 0 => true,
                    0xe8..=0xff => lock,
                    _ => true,
                }
            } else {
                match op {
                    0 | 1 => lock,
                    4 | 5 => p & (PREFIX_LOCK | PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ) != 0,
                    6 | 7 => lock || p & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ) != 0,
                    _ => false,
                }
            }
        }
        0x120 | 0x122 => !matches!(i.reg, 0 | 2 | 3 | 4 | 8),
        0x121 | 0x123 => i.reg >= 8,
        0x1b2 | 0x1b4 | 0x1b5 | 0x1c3 => mod3,
        0x1b8 => i.prefix & (PREFIX_REPZ | PREFIX_LOCK | PREFIX_REPNZ) != PREFIX_REPZ,
        0x1ba => op < 4,
        0x1b0 | 0x1b1 => lock && mod3,
        0x1c7 => !(op == 1 && !mod3) && !(matches!(op, 6 | 7) && mod3),
        0x2f0 | 0x2f1 => i.prefix & PREFIX_REPNZ == 0 && mod3,
        // gen_sse returns to the translator after its own #UD, so the size is patched
        0x17a | 0x17b | 0x1ff => true,
        0xd8..=0xdf => super::x87::static_illegal(i),
        _ => false,
    }
}
