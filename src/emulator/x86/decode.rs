//! Instruction decoding as done by QEMU's x86 translator (`disas_insn` in QEMU 5.0, the base of
//! unicorn 2.1): prefixes, operand and address size, ModRM, SIB, displacement and immediates.
//! The decoder reads the instruction in the same field sizes as QEMU, so that a fetch from
//! unmapped memory is reported with the same address and size.

pub const PREFIX_REPZ: u8 = 0x01;
pub const PREFIX_REPNZ: u8 = 0x02;
pub const PREFIX_LOCK: u8 = 0x04;
pub const PREFIX_DATA: u8 = 0x08;
pub const PREFIX_ADR: u8 = 0x10;

/// Operand sizes as QEMU's `MemOp`: 0, 1, 2, 3 for 8, 16, 32, 64 bits.
pub const MO_8: u8 = 0;
pub const MO_16: u8 = 1;
pub const MO_32: u8 = 2;
pub const MO_64: u8 = 3;

/// A memory operand before its effective address is computed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mem {
    /// The base register, -1 for none, -2 for an absolute (RIP-relative) displacement.
    pub base: i8,
    /// The index register, -1 for none.
    pub index: i8,
    pub scale: u8,
    pub disp: i64,
    /// The default segment.
    pub def_seg: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vex {
    pub l: u8,
    /// The inverted `vvvv` field, i.e. the register number.
    pub v: u8,
    pub w: bool,
}

/// An exception that the translator raises for the control register state (CR0.EM, CR0.TS,
/// CR0.MP, CR4.OSFXSR) before it reads the rest of the instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrBlock {
    /// #NM (EXCP07_PREX): unicorn reports an exception.
    Nm,
    /// #UD with the size of the code hook patched to the bytes read so far.
    Ud,
    /// #UD through `illegal_op` of `disas_insn`: the size of the code hook is not patched.
    UdStatic,
}

#[derive(Clone, Debug, Default)]
pub struct Insn {
    pub addr: u64,
    pub len: u32,
    /// The opcode: 0x000-0x0ff for one byte opcodes, 0x100-0x1ff for 0F xx, 0x200-0x2ff for
    /// 0F 38 xx and 0x300-0x3ff for 0F 3A xx.
    pub b: u16,
    pub prefix: u8,
    /// The segment override, or -1.
    pub ovr: i8,
    pub rex_w: bool,
    /// Whether a REX prefix was seen (uniform byte register addressing).
    pub rex: bool,
    pub rex_b: u8,
    pub dflag: u8,
    pub aflag: u8,
    pub has_modrm: bool,
    pub modrm: u8,
    pub mod_: u8,
    /// The reg field with REX.R.
    pub reg: u8,
    /// The rm field with REX.B.
    pub rm: u8,
    pub mem: Option<Mem>,
    pub imm: u64,
    pub imm2: u64,
    pub vex: Option<Vex>,
    pub cr_block: Option<CrBlock>,
}

impl Insn {
    pub fn next(&self) -> u64 {
        self.addr.wrapping_add(self.len as u64)
    }
}

/// Why decoding stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// A fetch of `size` bytes at `address` from unmapped memory.
    Fetch { address: u64, size: u32 },
    /// QEMU raises #UD for this instruction; the partial instruction is returned for the hook.
    Illegal,
    /// The instruction is longer than 15 bytes: #GP.
    TooLong,
    /// The instruction is valid but this port does not implement it.
    NotImplemented(String),
}

/// The source of instruction bytes.
pub trait Fetch {
    /// Read `size` bytes (1, 2, 4 or 8) at `address` as a little endian number.
    fn fetch(&mut self, address: u64, size: u32) -> Result<u64, DecodeError>;
    /// CR0 and CR4, whose FPU and SSE bits the translator consults.
    fn ctrl(&mut self) -> (u64, u64) {
        (0x11, 0x50200)
    }
}

struct Dec<'f, F: Fetch> {
    f: &'f mut F,
    start: u64,
    pc: u64,
    long: bool,
    rip_base: u64,
}

impl<'f, F: Fetch> Dec<'f, F> {
    fn advance(&mut self, n: u32) -> Result<u64, DecodeError> {
        let pc = self.pc;
        self.pc = self.pc.wrapping_add(n as u64);
        if self.pc.wrapping_sub(self.start) > 15 {
            // A page fault on the page of the 16th byte wins over the #GP.
            if ((self.pc.wrapping_sub(1)) ^ (pc.wrapping_sub(1))) & super::super::memory::PAGE_MASK != 0 {
                self.f.fetch(self.pc.wrapping_sub(1) & super::super::memory::PAGE_MASK, 1)?;
            }
            return Err(DecodeError::TooLong);
        }
        Ok(pc)
    }

    fn get(&mut self, n: u32) -> Result<u64, DecodeError> {
        let pc = self.advance(n)?;
        self.f.fetch(pc, n)
    }

    fn rip_mark(&mut self) {
        self.rip_base = self.pc;
    }

    fn ub(&mut self) -> Result<u8, DecodeError> {
        Ok(self.get(1)? as u8)
    }
}

/// `insn_get(ot)`: 1, 2 or 4 bytes; the 64 bit case reads 4 bytes.
fn insn_get<F: Fetch>(d: &mut Dec<'_, F>, ot: u8) -> Result<u64, DecodeError> {
    match ot {
        MO_8 => d.get(1),
        MO_16 => d.get(2),
        _ => d.get(4),
    }
}

fn insn_const_size(ot: u8) -> u32 {
    if ot <= MO_32 {
        1 << ot
    } else {
        4
    }
}

/// `mo_b_d`: byte or the data size, by the low bit of the opcode.
pub fn mo_b_d(b: u16, dflag: u8) -> u8 {
    if b & 1 != 0 {
        dflag
    } else {
        MO_8
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Imm {
    None,
    /// One byte.
    B,
    /// Two bytes.
    W,
    /// `insn_get(dflag)`.
    Z,
    /// The far pointer of `call far` / `jmp far`: offset and selector.
    Far,
    /// ENTER: a word and a byte.
    Enter,
    /// The `mov r, imm` of B8+r: 8 bytes with REX.W.
    V,
    /// The moffs of A0-A3.
    Moffs,
    /// `jcc`, `call` and `jmp` with a 16 or 32 bit displacement.
    Jz,
}

/// Decode one instruction at `addr`.
pub fn decode<F: Fetch>(f: &mut F, addr: u64, long: bool) -> Result<Insn, (DecodeError, Insn)> {
    let mut insn = Insn { addr, ovr: -1, ..Default::default() };
    let mut d = Dec { f, start: addr, pc: addr, long, rip_base: 0 };
    match decode_inner(&mut d, &mut insn) {
        Ok(()) => {
            insn.len = d.pc.wrapping_sub(addr) as u32;
            Ok(insn)
        }
        Err(e) => {
            insn.len = d.pc.wrapping_sub(addr) as u32;
            Err((e, insn))
        }
    }
}

fn decode_inner<F: Fetch>(d: &mut Dec<'_, F>, insn: &mut Insn) -> Result<(), DecodeError> {
    let mut prefixes = 0u8;
    let mut rex_w: i32 = -1;
    let mut rex_r = 0u8;
    let mut rex_x = 0u8;
    let mut rex_b = 0u8;
    let mut hregs = false;
    let mut b: u16;
    let long = d.long;
    loop {
        b = d.ub()? as u16;
        match b {
            0xf3 => prefixes |= PREFIX_REPZ,
            0xf2 => prefixes |= PREFIX_REPNZ,
            0xf0 => prefixes |= PREFIX_LOCK,
            0x2e => insn.ovr = 1,
            0x36 => insn.ovr = 2,
            0x3e => insn.ovr = 3,
            0x26 => insn.ovr = 0,
            0x64 => insn.ovr = 4,
            0x65 => insn.ovr = 5,
            0x66 => prefixes |= PREFIX_DATA,
            0x67 => prefixes |= PREFIX_ADR,
            0x40..=0x4f if long => {
                rex_w = ((b >> 3) & 1) as i32;
                rex_r = ((b & 4) << 1) as u8;
                rex_x = ((b & 2) << 2) as u8;
                rex_b = ((b & 1) << 3) as u8;
                hregs = true;
            }
            _ => break,
        }
    }
    if b == 0xc4 || b == 0xc5 {
        // VEX prefixes; in 32 bit mode only if the next byte has its top bits set, otherwise
        // the instruction is LES or LDS.
        let vex2 = d.f.fetch(d.pc, 1)? as u8;
        if long || vex2 & 0xc0 == 0xc0 {
            d.advance(1)?;
            if prefixes & (PREFIX_REPZ | PREFIX_REPNZ | PREFIX_LOCK | PREFIX_DATA) != 0 || hregs {
                return Err(DecodeError::Illegal);
            }
            rex_r = (!vex2 >> 4) & 8;
            let vex3;
            let map;
            if b == 0xc5 {
                vex3 = vex2;
                map = 1u16;
            } else {
                rex_x = (!vex2 >> 3) & 8;
                rex_b = (!vex2 >> 2) & 8;
                let v3 = d.ub()?;
                rex_w = ((v3 >> 7) & 1) as i32;
                map = (vex2 & 0x1f) as u16;
                vex3 = v3;
            }
            let vv = (!vex3 >> 3) & 0xf;
            let l = (vex3 >> 2) & 1;
            match vex3 & 3 {
                1 => prefixes |= PREFIX_DATA,
                2 => prefixes |= PREFIX_REPZ,
                3 => prefixes |= PREFIX_REPNZ,
                _ => {}
            }
            // QEMU keeps all four bits of vvvv in 32 bit mode too; registers 8 to 15 exist in its state
            insn.vex = Some(Vex { l, v: vv, w: rex_w > 0 });
            let op = d.ub()? as u16;
            b = match map {
                1 => 0x100 | op,
                2 => 0x200 | op,
                3 => 0x300 | op,
                _ => return Err(DecodeError::Illegal),
            };
        }
    }
    let (dflag, aflag) = if long {
        (
            if rex_w > 0 {
                MO_64
            } else if prefixes & PREFIX_DATA != 0 {
                MO_16
            } else {
                MO_32
            },
            if prefixes & PREFIX_ADR != 0 { MO_32 } else { MO_64 },
        )
    } else {
        (
            if prefixes & PREFIX_DATA == 0 { MO_32 } else { MO_16 },
            if prefixes & PREFIX_ADR == 0 { MO_32 } else { MO_16 },
        )
    };
    insn.prefix = prefixes;
    insn.rex_w = rex_w > 0;
    insn.rex = hregs;
    insn.rex_b = rex_b;
    insn.dflag = dflag;
    insn.aflag = aflag;
    if b == 0x0f {
        b = 0x100 | d.ub()? as u16;
        if b == 0x138 || b == 0x13a {
            b = if b == 0x138 { 0x200 } else { 0x300 } | d.ub()? as u16;
        }
    }
    insn.b = b;
    // gen_sse rejects an opcode without an entry for its prefix before it reads the ModRM byte
    if (0x110..=0x117).contains(&b) || (0x128..=0x12f).contains(&b) || (0x150..=0x179).contains(&b)
        || (0x17c..=0x17f).contains(&b) || b == 0x1c2 || (0x1c4..=0x1c6).contains(&b) || (0x1d0..=0x1fe).contains(&b)
    {
        let b1 = if prefixes & PREFIX_DATA != 0 {
            1
        } else if prefixes & PREFIX_REPZ != 0 {
            2
        } else if prefixes & PREFIX_REPNZ != 0 {
            3
        } else {
            0
        };
        if !super::sse::exists((b & 0xff) as u8, b1) {
            return Ok(());
        }
    }
    if b == 0x139 {
        return Ok(());
    }
    {
        // the FPU and SSE checks of the translator against CR0 and CR4
        let (cr0, cr4) = d.f.ctrl();
        let (mp, em, ts) = (cr0 & 2 != 0, cr0 & 4 != 0, cr0 & 8 != 0);
        let osfxsr = cr4 & 0x200 != 0;
        if (0xd8..=0xdf).contains(&b) && (em || ts) {
            insn.cr_block = Some(CrBlock::Nm);
            return Ok(());
        }
        if b == 0x9b && mp && ts {
            insn.cr_block = Some(CrBlock::Nm);
            return Ok(());
        }
        let sse = is_gen_sse(b) || (0x200..=0x3ff).contains(&b) || b == 0x10f || b == 0x10e || b == 0x177;
        if sse {
            let b1 = if prefixes & PREFIX_DATA != 0 {
                1
            } else if prefixes & PREFIX_REPZ != 0 {
                2
            } else if prefixes & PREFIX_REPNZ != 0 {
                3
            } else {
                0
            };
            let lo = b & 0xff;
            let is_xmm = if b >= 0x200 { b1 != 0 } else { (0x10..=0x5f).contains(&lo) || lo == 0xc6 || lo == 0xc2 || b1 != 0 };
            let escape = b >= 0x200;
            let block = if ts {
                Some(CrBlock::Nm)
            } else if em {
                Some(CrBlock::Ud)
            } else if is_xmm && !osfxsr && (!escape || prefixes & PREFIX_DATA != 0) {
                Some(CrBlock::Ud)
            } else {
                None
            };
            if block.is_some() {
                insn.cr_block = block;
                if escape {
                    // gen_sse reads the byte after 0F 38 / 0F 3A (or the VEX opcode) only later
                    d.pc = d.pc.wrapping_sub(1);
                }
                return Ok(());
            }
        }
    }
    let vex_l = insn.vex.map_or(false, |v| v.l != 0);
    if (0x200..=0x3ff).contains(&b) && vex_l {
        // gen_sse rejects VEX.L after the byte that it reads as ModRM, the third opcode byte
        return Ok(());
    }
    if (0x200..=0x3ff).contains(&b) {
        let bmi = matches!(b, 0x2f2..=0x2f7 | 0x3f0) && insn.vex.is_some();
        // with an F3 prefix, 0F 3A is rejected before the ModRM byte; so are the three byte maps
        // under a VEX prefix, except for BMI
        if (b >= 0x300 && prefixes & PREFIX_REPZ != 0 && prefixes & PREFIX_DATA == 0 && insn.vex.is_none())
            || (insn.vex.is_some() && !bmi && b >= 0x300)
        {
            return Ok(());
        }
    }
    let (modrm, imm, rip_off) = layout(insn, long)?;
    let mut rip_off = rip_off;
    if modrm {
        let m = d.ub()?;
        if (insn.b == 0xf6 || insn.b == 0xf7) && (m >> 3) & 7 == 0 {
            rip_off = if insn.b == 0xf6 { 1 } else { insn_const_size(dflag) };
        }
        insn.has_modrm = true;
        insn.modrm = m;
        insn.mod_ = m >> 6;
        insn.reg = ((m >> 3) & 7) | rex_r;
        insn.rm = (m & 7) | rex_b;
        if insn.b == 0x1ae && insn.mod_ != 3 {
            let (cr0, cr4) = d.f.ctrl();
            let (em, ts) = (cr0 & 4 != 0, cr0 & 8 != 0);
            let op = (m >> 3) & 7;
            if op <= 1 && prefixes & PREFIX_LOCK == 0 && (em || ts) {
                insn.cr_block = Some(CrBlock::Nm);
                return Ok(());
            }
            if op == 2 || op == 3 {
                if em || cr4 & 0x200 == 0 {
                    insn.cr_block = Some(CrBlock::UdStatic);
                    return Ok(());
                }
                if ts {
                    insn.cr_block = Some(CrBlock::Nm);
                    return Ok(());
                }
            }
        }
        if vex_l && is_gen_sse(insn.b) {
            // gen_sse: "VEX.L (256 bit) encodings are not supported", right after the ModRM byte
            return Ok(());
        }
        if (0x200..=0x3ff).contains(&insn.b) {
            let b1 = if prefixes & PREFIX_DATA != 0 {
                1
            } else if prefixes & PREFIX_REPZ != 0 {
                2
            } else if prefixes & PREFIX_REPNZ != 0 {
                3
            } else {
                0
            };
            let op = (insn.b & 0xff) as u8;
            let three = insn.b >= 0x300;
            let ok = if (!three && op >= 0xf0) || (three && b1 == 3) {
                super::sse4::fx_valid(three, op, b1, insn.vex.is_some())
            } else {
                super::sse4::exists3(three, op, b1)
            };
            if !ok {
                // gen_sse rejects the opcode right after the ModRM byte
                return Ok(());
            }
        }
        let mut no_mem = matches!(insn.b, 0x150 | 0x171..=0x173 | 0x120..=0x123 | 0x178)
            || (insn.b == 0x1d6 && prefixes & (PREFIX_REPZ | PREFIX_REPNZ) != 0 && prefixes & PREFIX_DATA == 0);
        if (insn.b == 0x2f0 || insn.b == 0x2f1) && insn.mod_ == 3 && prefixes & PREFIX_REPNZ == 0 {
            // movbe computes an address even for mod 3: the base register, nothing else
            insn.mem = Some(Mem { base: ((m & 7) | rex_b) as i8, index: -1, scale: 0, disp: 0, def_seg: 3 });
            insn.mod_ = 0;
            no_mem = true;
        }
        if insn.b == 0x178 && prefixes & PREFIX_DATA != 0 && (m >> 3) & 7 != 0 {
            // extrq with a reg field other than 0: #UD before the immediates
            return Ok(());
        }
        if (insn.b == 0x1c5 || insn.b == 0x1d7) && insn.mod_ != 3 {
            // #UD right after the ModRM byte
            return Ok(());
        }
        if insn.mod_ != 3 && !no_mem {
            insn.mem = Some(modrm_mem(d, m, aflag, rex_x, rex_b)?);
        }
    }
    // The immediate size may depend on the reg field of the ModRM byte.
    let imm = match (insn.b, imm) {
        (0xf6, _) => {
            if (insn.modrm >> 3) & 7 <= 1 {
                Imm::B
            } else {
                Imm::None
            }
        }
        (0xf7, _) => {
            if (insn.modrm >> 3) & 7 <= 1 {
                Imm::Z
            } else {
                Imm::None
            }
        }
        _ => imm,
    };
    match imm {
        Imm::None => {}
        Imm::B => insn.imm = d.get(1)?,
        Imm::W => insn.imm = d.get(2)?,
        Imm::Z => insn.imm = insn_get(d, dflag)?,
        Imm::Far => {
            insn.imm = insn_get(d, dflag)?;
            insn.imm2 = d.get(2)?;
        }
        Imm::Enter => {
            insn.imm = d.get(2)?;
            insn.imm2 = d.get(1)?;
        }
        Imm::V => {
            insn.imm = if dflag == MO_64 { d.get(8)? } else { insn_get(d, dflag)? };
        }
        Imm::Moffs => {
            insn.imm = if aflag == MO_64 { d.get(8)? } else { insn_get(d, aflag)? };
        }
        Imm::Jz => {
            insn.imm = if dflag != MO_16 { d.get(4)? } else { d.get(2)? };
        }
    }
    if let Some(mem) = insn.mem.as_mut() {
        if mem.base == -2 {
            // RIP-relative: QEMU adds the address after the displacement and `rip_offset`,
            // which is not the size of the immediate for every instruction.
            mem.disp = mem.disp.wrapping_add(d.rip_base as i64).wrapping_add(rip_off as i64);
        }
    }
    Ok(())
}

/// The two byte opcodes that QEMU translates with `gen_sse` after reading a ModRM byte.
pub fn is_gen_sse(b: u16) -> bool {
    (0x110..=0x117).contains(&b)
        || (0x128..=0x12f).contains(&b)
        || ((0x150..=0x179).contains(&b) && b != 0x177)
        || (0x17c..=0x17f).contains(&b)
        || b == 0x1c2
        || (0x1c4..=0x1c6).contains(&b)
        || (0x1d0..=0x1fe).contains(&b)
}

fn modrm_mem<F: Fetch>(d: &mut Dec<'_, F>, modrm: u8, aflag: u8, rex_x: u8, rex_b: u8) -> Result<Mem, DecodeError> {
    let mod_ = modrm >> 6;
    let rm = modrm & 7;
    let mut mem = Mem { base: -1, index: -1, scale: 0, disp: 0, def_seg: 3 };
    if aflag == MO_16 {
        match mod_ {
            0 if rm == 6 => {
                mem.disp = d.get(2)? as i64;
                return Ok(mem);
            }
            0 => {}
            1 => mem.disp = d.ub()? as i8 as i64,
            _ => mem.disp = d.get(2)? as u16 as i16 as i64,
        }
        let (base, index, ss) = match rm {
            0 => (3, 6, false),
            1 => (3, 7, false),
            2 => (5, 6, true),
            3 => (5, 7, true),
            4 => (6, -1, false),
            5 => (7, -1, false),
            6 => (5, -1, true),
            _ => (3, -1, false),
        };
        mem.base = base;
        mem.index = index;
        if ss {
            mem.def_seg = 2;
        }
        return Ok(mem);
    }
    let mut base = (rm | rex_b) as i8;
    let mut havesib = false;
    if rm == 4 {
        let code = d.ub()?;
        mem.scale = (code >> 6) & 3;
        let index = ((code >> 3) & 7) | rex_x;
        mem.index = if index == 4 { -1 } else { index as i8 };
        base = ((code & 7) | rex_b) as i8;
        havesib = true;
    }
    match mod_ {
        0 => {
            if base & 7 == 5 {
                base = -1;
                mem.disp = d.get(4)? as u32 as i32 as i64;
                if d.long && !havesib {
                    base = -2;
                }
            }
        }
        1 => mem.disp = d.ub()? as i8 as i64,
        _ => mem.disp = d.get(4)? as u32 as i32 as i64,
    }
    if base == 4 || base == 5 {
        mem.def_seg = 2;
    }
    mem.base = base;
    if base == -2 {
        // remember where the displacement ended
        d.rip_mark();
    }
    Ok(mem)
}

fn ni(what: &str) -> DecodeError {
    DecodeError::NotImplemented(what.to_string())
}

/// For an opcode: whether it has a ModRM byte, its immediate, and QEMU's `rip_offset`.
fn layout(insn: &Insn, long: bool) -> Result<(bool, Imm, u32), DecodeError> {
    let b = insn.b;
    let dflag = insn.dflag;
    let ill = Err(DecodeError::Illegal);
    let r = |m: bool, i: Imm| Ok((m, i, 0));
    // QEMU decodes a VEX prefix and then runs the instruction like its legacy form; only the
    // BMI instructions look at the VEX fields.
    match b {
        0x10e => return r(false, Imm::None),
        0x10f => return r(true, Imm::B),
        0x00..=0x3f => {
            match b {
                0x26 | 0x2e | 0x36 | 0x3e => unreachable!(),
                0x06 | 0x07 | 0x0e | 0x16 | 0x17 | 0x1e | 0x1f | 0x27 | 0x2f | 0x37 | 0x3f => {
                    if long {
                        ill
                    } else {
                        r(false, Imm::None)
                    }
                }
                0x0f => unreachable!(),
                _ => match b & 7 {
                    0..=3 => r(true, Imm::None),
                    4 => r(false, Imm::B),
                    _ => r(false, Imm::Z),
                },
            }
        }
        0x40..=0x5f => r(false, Imm::None),
        0x60 | 0x61 => {
            if long {
                ill
            } else {
                r(false, Imm::None)
            }
        }
        0x62 => {
            if long {
                ill
            } else {
                r(true, Imm::None)
            }
        }
        0x63 => r(true, Imm::None),
        0x68 => r(false, Imm::Z),
        0x69 => Ok((true, Imm::Z, insn_const_size(dflag))),
        0x6a => r(false, Imm::B),
        0x6b => Ok((true, Imm::B, 1)),
        0x6c..=0x6f => r(false, Imm::None),
        0x70..=0x7f => r(false, Imm::B),
        0x80 | 0x82 => {
            if b == 0x82 && long {
                return ill;
            }
            Ok((true, Imm::B, 1))
        }
        0x81 => Ok((true, Imm::Z, insn_const_size(dflag))),
        0x83 => Ok((true, Imm::B, 1)),
        0x84..=0x8f => r(true, Imm::None),
        0x90..=0x99 => r(false, Imm::None),
        0x9a => {
            if long {
                ill
            } else {
                r(false, Imm::Far)
            }
        }
        0x9b..=0x9f => r(false, Imm::None),
        0xa0..=0xa3 => r(false, Imm::Moffs),
        0xa4..=0xa7 | 0xaa..=0xaf => r(false, Imm::None),
        0xa8 => r(false, Imm::B),
        0xa9 => r(false, Imm::Z),
        0xb0..=0xb7 => r(false, Imm::B),
        0xb8..=0xbf => r(false, Imm::V),
        0xc0 => Ok((true, Imm::B, 1)),
        0xc1 => Ok((true, Imm::B, 1)),
        0xc2 | 0xca => r(false, Imm::W),
        0xc3 | 0xcb | 0xc9 | 0xcc | 0xcf => r(false, Imm::None),
        0xc4 | 0xc5 => r(true, Imm::None),
        0xc6 => Ok((true, Imm::B, 1)),
        0xc7 => Ok((true, Imm::Z, insn_const_size(dflag))),
        0xc8 => r(false, Imm::Enter),
        0xcd => r(false, Imm::B),
        0xce => {
            if long {
                ill
            } else {
                r(false, Imm::None)
            }
        }
        0xd0..=0xd3 => r(true, Imm::None),
        0xd4 | 0xd5 => {
            if long {
                ill
            } else {
                r(false, Imm::B)
            }
        }
        0xd6 => {
            if long {
                ill
            } else {
                r(false, Imm::None)
            }
        }
        0xd7 => r(false, Imm::None),
        0xd8..=0xdf => r(true, Imm::None),
        0xe0..=0xe7 => r(false, Imm::B),
        0xe8 | 0xe9 => r(false, Imm::Jz),
        0xea => {
            if long {
                ill
            } else {
                r(false, Imm::Far)
            }
        }
        0xeb => r(false, Imm::B),
        0xec..=0xef | 0xf1 | 0xf4 | 0xf5 | 0xf8..=0xfd => r(false, Imm::None),
        // only TEST (/0) has an immediate and a RIP offset; the ModRM is read first
        0xf6 | 0xf7 => Ok((true, Imm::None, 0)),
        0xfe | 0xff => r(true, Imm::None),
        // two byte opcodes
        0x100 | 0x101 | 0x102 | 0x103 => r(true, Imm::None),
        0x105 | 0x106 | 0x107 | 0x108 | 0x109 | 0x10b | 0x130 | 0x131 | 0x132 | 0x133 | 0x134 | 0x135 | 0x177 => {
            r(false, Imm::None)
        }
        0x10d => r(true, Imm::None),
        0x110..=0x117 | 0x128..=0x12f => r(true, Imm::None),
        0x118..=0x11f => r(true, Imm::None),
        0x120..=0x123 => r(true, Imm::None),
        0x140..=0x14f => r(true, Imm::None),
        0x150..=0x16f => r(true, Imm::None),
        0x170 => Ok((true, Imm::B, 1)),
        0x171..=0x173 => r(true, Imm::B),
        0x174..=0x176 => r(true, Imm::None),
        0x17c..=0x17f => r(true, Imm::None),
        0x180..=0x18f => r(false, Imm::Jz),
        0x190..=0x19f => r(true, Imm::None),
        0x1a0..=0x1a2 | 0x1a8 | 0x1a9 => r(false, Imm::None),
        0x1a3 | 0x1a5 | 0x1ab | 0x1ad | 0x1ae | 0x1af => r(true, Imm::None),
        0x1a4 | 0x1ac => r(true, Imm::B),
        0x1b0..=0x1b8 | 0x1bb..=0x1bf => r(true, Imm::None),
        0x1ba => Ok((true, Imm::B, 1)),
        0x1c0 | 0x1c1 | 0x1c3 | 0x1c7 => r(true, Imm::None),
        0x1c2 | 0x1c6 => Ok((true, Imm::B, 1)),
        0x1c4 => Ok((true, Imm::B, 1)),
        0x1c5 => r(true, Imm::B),
        0x1c8..=0x1cf => r(false, Imm::None),
        0x1d0..=0x1fe => r(true, Imm::None),
        0x200..=0x2ff => r(true, Imm::None),
        0x300..=0x3ff => Ok((true, Imm::B, 1)),
        0x124..=0x127 | 0x136 | 0x137 | 0x13b..=0x13f | 0x17a | 0x17b | 0x1a6
        | 0x1a7 | 0x1aa | 0x1b9 | 0x1ff | 0x104 | 0x10a | 0x10c => ill,
        0x178 => r(true, Imm::W),
        0x179 => r(true, Imm::None),
        _ => Err(ni(&format!("opcode {:#x}", b))),
    }
}
