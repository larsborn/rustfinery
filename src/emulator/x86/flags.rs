//! The lazy condition code model of QEMU's x86 translator (`CC_OP_*`), which unicorn uses. The
//! architecturally undefined flags take the values that QEMU's `compute_all_*` functions give
//! them, so the model is kept exactly: an operation records `cc_op`, `cc_dst`, `cc_src` and
//! `cc_src2`, and the flags are computed from them when they are read.

pub const CC_C: u64 = 0x0001;
pub const CC_P: u64 = 0x0004;
pub const CC_A: u64 = 0x0010;
pub const CC_Z: u64 = 0x0040;
pub const CC_S: u64 = 0x0080;
pub const CC_O: u64 = 0x0800;
pub const CC_ALL: u64 = CC_C | CC_P | CC_A | CC_Z | CC_S | CC_O;
pub const DF_MASK: u64 = 0x0400;

/// A condition code operation; the `u8` is the operand size index: 0, 1, 2, 3 for 8, 16, 32 and
/// 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcOp {
    /// All flags are in `cc_src`.
    Eflags,
    Mul(u8),
    Add(u8),
    Adc(u8),
    Sub(u8),
    Sbb(u8),
    Logic(u8),
    Inc(u8),
    Dec(u8),
    Shl(u8),
    Sar(u8),
    Bmilg(u8),
    Adcx,
    Adox,
    Adcox,
    Clr,
    Popcnt,
}

impl CcOp {
    /// The families that the translator of `bt` converts into `CC_OP_SAR` of the same width.
    pub fn bt_convertible(self) -> Option<u8> {
        match self {
            CcOp::Mul(s)
            | CcOp::Add(s)
            | CcOp::Adc(s)
            | CcOp::Sub(s)
            | CcOp::Sbb(s)
            | CcOp::Logic(s)
            | CcOp::Inc(s)
            | CcOp::Dec(s)
            | CcOp::Shl(s)
            | CcOp::Sar(s)
            | CcOp::Bmilg(s) => Some(s),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cc {
    pub op: CcOp,
    pub dst: u64,
    pub src: u64,
    pub src2: u64,
    /// The operation that QEMU last stored to `env->cc_op`; the translator keeps the current
    /// one in a static variable and stores it only at certain points.
    pub synced: CcOp,
}

impl Default for Cc {
    fn default() -> Self {
        Cc { op: CcOp::Eflags, dst: 0, src: 0, src2: 0, synced: CcOp::Eflags }
    }
}

static PARITY: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let mut n = i as u8;
        let mut ones = 0;
        while n != 0 {
            ones += n & 1;
            n >>= 1;
        }
        if ones % 2 == 0 {
            t[i] = CC_P as u8;
        }
        i += 1;
    }
    t
};

#[inline]
pub fn parity(v: u64) -> u64 {
    PARITY[(v & 0xff) as usize] as u64
}

#[inline]
pub fn bits(size: u8) -> u32 {
    8 << size
}

#[inline]
pub fn mask(size: u8) -> u64 {
    if size >= 3 {
        u64::MAX
    } else {
        (1u64 << (8 << size)) - 1
    }
}

#[inline]
pub fn sign(size: u8) -> u64 {
    1u64 << ((8 << size) - 1)
}

/// `lshift(x, n)` of QEMU: a left shift for positive and a right shift for negative counts.
#[inline]
fn lshift(x: u64, n: i32) -> u64 {
    if n >= 0 {
        x << n
    } else {
        x >> (-n)
    }
}

#[inline]
fn zsp(dst: u64, size: u8) -> u64 {
    let zf = if dst == 0 { CC_Z } else { 0 };
    let sf = lshift(dst, 8 - bits(size) as i32) & CC_S;
    parity(dst) | zf | sf
}

impl Cc {
    pub fn set(&mut self, op: CcOp, dst: u64, src: u64) {
        self.op = op;
        self.dst = dst;
        self.src = src;
    }

    /// `cpu_cc_compute_all`: the six arithmetic flags.
    pub fn compute_all(&self) -> u64 {
        match self.op {
            // QEMU returns the source unmasked; it holds more than flags only after unicorn's
            // fault in LOOPZ/LOOPNZ (see `exec.rs`)
            CcOp::Eflags => self.src,
            CcOp::Clr => CC_Z | CC_P,
            CcOp::Popcnt => {
                if self.src == 0 {
                    CC_Z
                } else {
                    0
                }
            }
            CcOp::Adcx => (self.src & !CC_C) | (self.dst * CC_C),
            CcOp::Adox => (self.src & !CC_O) | (self.src2 * CC_O),
            CcOp::Adcox => (self.src & !(CC_C | CC_O)) | (self.dst * CC_C) | (self.src2 * CC_O),
            CcOp::Mul(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                // the source is a target_long in QEMU: it is not truncated to the operand size
                let cf = (self.src != 0) as u64;
                cf | zsp(dst, s) | (cf << 11)
            }
            CcOp::Add(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let src1 = self.src & m;
                let src2 = dst.wrapping_sub(src1) & m;
                let cf = (dst < src1) as u64;
                let af = (dst ^ src1 ^ src2) & CC_A;
                let of = lshift((src1 ^ src2 ^ u64::MAX) & (src1 ^ dst) & m, 12 - bits(s) as i32) & CC_O;
                cf | af | of | zsp(dst, s)
            }
            CcOp::Adc(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let src1 = self.src & m;
                let src3 = self.src2 & m;
                let src2 = dst.wrapping_sub(src1).wrapping_sub(src3) & m;
                let cf = if src3 != 0 { dst <= src1 } else { dst < src1 } as u64;
                let af = (dst ^ src1 ^ src2) & CC_A;
                let of = lshift((src1 ^ src2 ^ u64::MAX) & (src1 ^ dst) & m, 12 - bits(s) as i32) & CC_O;
                cf | af | of | zsp(dst, s)
            }
            CcOp::Sub(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let src2 = self.src & m;
                let src1 = dst.wrapping_add(src2) & m;
                let cf = (src1 < src2) as u64;
                let af = (dst ^ src1 ^ src2) & CC_A;
                let of = lshift((src1 ^ src2) & (src1 ^ dst) & m, 12 - bits(s) as i32) & CC_O;
                cf | af | of | zsp(dst, s)
            }
            CcOp::Sbb(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let src2 = self.src & m;
                let src3 = self.src2 & m;
                let src1 = dst.wrapping_add(src2).wrapping_add(src3) & m;
                let cf = if src3 != 0 { src1 <= src2 } else { src1 < src2 } as u64;
                let af = (dst ^ src1 ^ src2) & CC_A;
                let of = lshift((src1 ^ src2) & (src1 ^ dst) & m, 12 - bits(s) as i32) & CC_O;
                cf | af | of | zsp(dst, s)
            }
            CcOp::Logic(s) => zsp(self.dst & mask(s), s),
            CcOp::Inc(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let cf = self.src & CC_C;
                let src1 = dst.wrapping_sub(1) & m;
                let af = (dst ^ src1 ^ 1) & CC_A;
                let of = if dst == sign(s) { CC_O } else { 0 };
                cf | af | of | zsp(dst, s)
            }
            CcOp::Dec(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let cf = self.src & CC_C;
                let src1 = dst.wrapping_add(1) & m;
                let af = (dst ^ src1 ^ 1) & CC_A;
                let of = if dst == sign(s) - 1 { CC_O } else { 0 };
                cf | af | of | zsp(dst, s)
            }
            CcOp::Shl(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let src1 = self.src & m;
                let cf = (src1 >> (bits(s) - 1)) & CC_C;
                let of = lshift(src1 ^ dst, 12 - bits(s) as i32) & CC_O;
                cf | of | zsp(dst, s)
            }
            CcOp::Sar(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let src1 = self.src & m;
                let cf = src1 & CC_C;
                let of = lshift(src1 ^ dst, 12 - bits(s) as i32) & CC_O;
                cf | of | zsp(dst, s)
            }
            CcOp::Bmilg(s) => {
                let m = mask(s);
                let dst = self.dst & m;
                let cf = ((self.src & m) == 0) as u64;
                // PF is zero ("undefined") for BMILG in QEMU
                cf | (zsp(dst, s) & !CC_P)
            }
        }
    }

    /// The flags as a helper computes them from `env->cc_op`.
    pub fn compute_synced(&self) -> u64 {
        Cc { op: self.synced, ..*self }.compute_all()
    }

    pub fn carry(&self) -> u64 {
        self.compute_all() & CC_C
    }

    /// Replace the lazy state by its computed flags (`gen_compute_eflags`).
    pub fn materialize(&mut self) {
        self.synced = self.op;
        let f = self.compute_all();
        self.op = CcOp::Eflags;
        self.src = f;
    }
}
