//! Port of capstone 5.0.9 `arch/X86/X86DisassemblerDecoder.c`.

use super::consts::*;
use super::tables::*;

pub(crate) const MODE_16BIT: u8 = 0;
pub(crate) const MODE_32BIT: u8 = 1;
pub(crate) const MODE_64BIT: u8 = 2;

pub(crate) const TYPE_NO_VEX_XOP: u8 = 0;
pub(crate) const TYPE_VEX_2B: u8 = 1;
pub(crate) const TYPE_VEX_3B: u8 = 2;
pub(crate) const TYPE_EVEX: u8 = 3;
pub(crate) const TYPE_XOP: u8 = 4;

const ONEBYTE: u8 = 0;
const TWOBYTE: u8 = 1;
const THREEBYTE_38: u8 = 2;
const THREEBYTE_3A: u8 = 3;
const XOP8_MAP: u8 = 4;
const XOP9_MAP: u8 = 5;
const XOPA_MAP: u8 = 6;
const THREEDNOW_MAP: u8 = 7;

#[allow(dead_code)]
pub(crate) const SEG_OVERRIDE_NONE: u8 = 0;
pub(crate) const SEG_OVERRIDE_CS: u8 = 1;
pub(crate) const SEG_OVERRIDE_SS: u8 = 2;
pub(crate) const SEG_OVERRIDE_DS: u8 = 3;
pub(crate) const SEG_OVERRIDE_ES: u8 = 4;
pub(crate) const SEG_OVERRIDE_FS: u8 = 5;
pub(crate) const SEG_OVERRIDE_GS: u8 = 6;

const EA_DISP_NONE: u8 = 0;
const EA_DISP_8: u8 = 1;
const EA_DISP_16: u8 = 2;
const EA_DISP_32: u8 = 3;

const ATTR_NONE: u16 = 0x00;
const ATTR_64BIT: u16 = 1 << 0;
const ATTR_XS: u16 = 1 << 1;
const ATTR_XD: u16 = 1 << 2;
const ATTR_REXW: u16 = 1 << 3;
const ATTR_OPSIZE: u16 = 1 << 4;
const ATTR_ADSIZE: u16 = 1 << 5;
const ATTR_VEX: u16 = 1 << 6;
const ATTR_VEXL: u16 = 1 << 7;
const ATTR_EVEX: u16 = 1 << 8;
const ATTR_EVEXL: u16 = 1 << 9;
const ATTR_EVEXL2: u16 = 1 << 10;
const ATTR_EVEXK: u16 = 1 << 11;
const ATTR_EVEXKZ: u16 = 1 << 12;
const ATTR_EVEXB: u16 = 1 << 13;

const VEX_LOB_0F: u8 = 1;
const VEX_LOB_0F38: u8 = 2;
const VEX_LOB_0F3A: u8 = 3;
const XOP_MAP_SELECT_8: u8 = 8;
const XOP_MAP_SELECT_9: u8 = 9;
const XOP_MAP_SELECT_A: u8 = 10;
const VEX_PREFIX_66: u8 = 1;
const VEX_PREFIX_F3: u8 = 2;
const VEX_PREFIX_F2: u8 = 3;

pub(crate) const X86_MAX_OPERANDS: usize = 6;

#[inline]
fn mod_from_modrm(m: u8) -> u8 {
    (m & 0xc0) >> 6
}
#[inline]
fn reg_from_modrm(m: u8) -> u8 {
    (m & 0x38) >> 3
}
#[inline]
fn rm_from_modrm(m: u8) -> u8 {
    m & 0x7
}
#[inline]
fn scale_from_sib(s: u8) -> u8 {
    (s & 0xc0) >> 6
}
#[inline]
fn index_from_sib(s: u8) -> u8 {
    (s & 0x38) >> 3
}
#[inline]
fn base_from_sib(s: u8) -> u8 {
    s & 0x7
}
#[inline]
fn w_from_rex(r: u8) -> u8 {
    (r & 0x8) >> 3
}
#[inline]
fn r_from_rex(r: u8) -> u8 {
    (r & 0x4) >> 2
}
#[inline]
fn x_from_rex(r: u8) -> u8 {
    (r & 0x2) >> 1
}
#[inline]
fn b_from_rex(r: u8) -> u8 {
    r & 0x1
}
#[inline]
fn r_from_evex2of4(e: u8) -> u8 {
    ((!e) & 0x80) >> 7
}
#[inline]
fn x_from_evex2of4(e: u8) -> u8 {
    ((!e) & 0x40) >> 6
}
#[inline]
fn b_from_evex2of4(e: u8) -> u8 {
    ((!e) & 0x20) >> 5
}
#[inline]
fn r2_from_evex2of4(e: u8) -> u8 {
    ((!e) & 0x10) >> 4
}
#[inline]
fn mm_from_evex2of4(e: u8) -> u8 {
    e & 0x3
}
#[inline]
pub(crate) fn w_from_evex3of4(e: u8) -> u8 {
    (e & 0x80) >> 7
}
#[inline]
fn vvvv_from_evex3of4(e: u8) -> u8 {
    ((!e) & 0x78) >> 3
}
#[inline]
fn pp_from_evex3of4(e: u8) -> u8 {
    e & 0x3
}
#[inline]
fn z_from_evex4of4(e: u8) -> u8 {
    (e & 0x80) >> 7
}
#[inline]
pub(crate) fn l2_from_evex4of4(e: u8) -> u8 {
    (e & 0x40) >> 6
}
#[inline]
pub(crate) fn l_from_evex4of4(e: u8) -> u8 {
    (e & 0x20) >> 5
}
#[inline]
fn b_from_evex4of4(e: u8) -> u8 {
    (e & 0x10) >> 4
}
#[inline]
fn v2_from_evex4of4(e: u8) -> u8 {
    ((!e) & 0x8) >> 3
}
#[inline]
fn aaa_from_evex4of4(e: u8) -> u8 {
    e & 0x7
}
#[inline]
fn r_from_vex2of3(v: u8) -> u8 {
    ((!v) & 0x80) >> 7
}
#[inline]
fn x_from_vex2of3(v: u8) -> u8 {
    ((!v) & 0x40) >> 6
}
#[inline]
fn b_from_vex2of3(v: u8) -> u8 {
    ((!v) & 0x20) >> 5
}
#[inline]
fn mmmmm_from_vex2of3(v: u8) -> u8 {
    v & 0x1f
}
#[inline]
fn w_from_vex3of3(v: u8) -> u8 {
    (v & 0x80) >> 7
}
#[inline]
fn vvvv_from_vex3of3(v: u8) -> u8 {
    ((!v) & 0x78) >> 3
}
#[inline]
fn l_from_vex3of3(v: u8) -> u8 {
    (v & 0x4) >> 2
}
#[inline]
fn pp_from_vex3of3(v: u8) -> u8 {
    v & 0x3
}
#[inline]
fn r_from_vex2of2(v: u8) -> u8 {
    ((!v) & 0x80) >> 7
}
#[inline]
fn vvvv_from_vex2of2(v: u8) -> u8 {
    ((!v) & 0x78) >> 3
}
#[inline]
fn l_from_vex2of2(v: u8) -> u8 {
    (v & 0x4) >> 2
}
#[inline]
fn pp_from_vex2of2(v: u8) -> u8 {
    v & 0x3
}
#[inline]
fn r_from_xop2of3(v: u8) -> u8 {
    ((!v) & 0x80) >> 7
}
#[inline]
fn x_from_xop2of3(v: u8) -> u8 {
    ((!v) & 0x40) >> 6
}
#[inline]
fn b_from_xop2of3(v: u8) -> u8 {
    ((!v) & 0x20) >> 5
}
#[inline]
fn mmmmm_from_xop2of3(v: u8) -> u8 {
    v & 0x1f
}
#[inline]
fn w_from_xop3of3(v: u8) -> u8 {
    (v & 0x80) >> 7
}
#[inline]
fn vvvv_from_xop3of3(v: u8) -> u8 {
    ((!v) & 0x78) >> 3
}
#[inline]
fn l_from_xop3of3(v: u8) -> u8 {
    (v & 0x4) >> 2
}
#[inline]
fn pp_from_xop3of3(v: u8) -> u8 {
    v & 0x3
}

#[derive(Clone, Copy, Default)]
pub(crate) struct OperandSpecifier {
    pub encoding: u8,
    pub ty: u8,
}

pub(crate) fn operand_set(index: u16) -> [OperandSpecifier; X86_MAX_OPERANDS] {
    let base = index as usize * 12;
    let mut out = [OperandSpecifier::default(); X86_MAX_OPERANDS];
    for (i, o) in out.iter_mut().enumerate() {
        o.encoding = OPERAND_SETS[base + 2 * i];
        o.ty = OPERAND_SETS[base + 2 * i + 1];
    }
    out
}

/// The byte reader of X86Disassembler.c.
pub(crate) struct Reader<'a> {
    pub code: &'a [u8],
    pub offset: u64,
}

impl Reader<'_> {
    #[inline]
    fn read(&self, address: u64) -> Option<u8> {
        let i = address.wrapping_sub(self.offset);
        if i >= self.code.len() as u64 {
            None
        } else {
            Some(self.code[i as usize])
        }
    }
}

/// `struct InternalInstruction`
#[derive(Default)]
pub(crate) struct InternalInstruction {
    pub operand_size: u8,
    pub prefix0: u8,
    pub prefix1: u8,
    pub prefix2: u8,
    pub prefix3: u8,
    pub rex_prefix: u8,
    pub segment_override: u8,
    pub consumed_modrm: bool,
    pub org_modrm: u8,
    pub consumed_sib: bool,
    pub sib: u8,
    pub consumed_displacement: bool,
    pub displacement: i64,
    pub two_byte_escape: u8,
    #[allow(dead_code)]
    pub three_byte_escape: u8,
    pub sib_index_base: u16,
    pub sib_index: u16,
    pub sib_scale: u8,
    pub sib_base: u16,
    pub rc: u8,
    pub num_immediates_consumed: u8,
    pub xacquire_release: u8,
    pub has_ad_size: bool,
    pub has_op_size: bool,
    pub has_lock_prefix: bool,
    pub repeat_prefix: u8,
    pub mandatory_prefix: u8,
    pub vector_extension_prefix: [u8; 4],
    pub displacement_offset: u8,
    pub immediate_offset: u8,
    pub modrm_offset: u8,

    pub reader_cursor: u64,
    pub mode: u8,
    pub start_location: u64,
    pub length: usize,
    pub vector_extension_type: u8,
    pub register_size: u8,
    pub address_size: u8,
    pub displacement_size: u8,
    pub immediate_size: u8,
    pub imm_size: u8,
    pub opcode: u8,
    pub opcode_type: u8,
    pub instruction_id: u16,
    /// index into INSTR_SPECIFIERS; `None` is a NULL spec
    pub spec: Option<u16>,
    pub vvvv: u16,
    pub writemask: u16,
    pub modrm: u8,
    pub first_byte: u8,
    pub num_immediates_translated: u8,
    pub immediates: [u64; 2],
    pub opcode_register: u16,
    pub ea_reg_base: u16,
    pub reg_base: u16,
    pub ea_base: u16,
    pub ea_displacement: u8,
    pub reg: u16,
    pub operands: [OperandSpecifier; X86_MAX_OPERANDS],
}

fn context_for_attrs(attr_mask: u16) -> u8 {
    CONTEXTS[attr_mask as usize]
}

fn decision_table(ty: u8) -> Option<(&'static [u8], &'static [u32])> {
    Some(match ty {
        ONEBYTE => (&INDEX_ONEBYTE[..], &DECISIONS_ONEBYTE[..]),
        TWOBYTE => (&INDEX_TWOBYTE[..], &DECISIONS_TWOBYTE[..]),
        THREEBYTE_38 => (&INDEX_THREEBYTE38[..], &DECISIONS_THREEBYTE38[..]),
        THREEBYTE_3A => (&INDEX_THREEBYTE3A[..], &DECISIONS_THREEBYTE3A[..]),
        XOP8_MAP => (&INDEX_XOP8[..], &DECISIONS_XOP8[..]),
        XOP9_MAP => (&INDEX_XOP9[..], &DECISIONS_XOP9[..]),
        XOPA_MAP => (&INDEX_XOPA[..], &DECISIONS_XOPA[..]),
        THREEDNOW_MAP => (&INDEX_3DNOW[..], &DECISIONS_3DNOW[..]),
        _ => return None,
    })
}

fn mod_rm_required(ty: u8, ctx: u8, opcode: u8) -> bool {
    if ty == THREEDNOW_MAP {
        return true;
    }
    let Some((index_table, decisions)) = decision_table(ty) else { return false };
    let index = index_table[ctx as usize] as usize;
    if index != 0 {
        let d = decisions[(index - 1) * 256 + opcode as usize];
        (d >> 16) as u8 != MODRM_ONEENTRY
    } else {
        false
    }
}

fn decode(ty: u8, ctx: u8, opcode: u8, modrm: u8) -> u16 {
    let Some((index_table, decisions)) = decision_table(ty) else { return 0 };
    let index = index_table[ctx as usize] as usize;
    // emptyDecision: all zero, i.e. MODRM_ONEENTRY with instructionIDs 0
    let d = if index != 0 { decisions[(index - 1) * 256 + opcode as usize] } else { 0 };
    let mtype = (d >> 16) as u8;
    let ids = (d & 0xFFFF) as usize;
    match mtype {
        MODRM_ONEENTRY => MODRM_TABLE[ids],
        MODRM_SPLITRM => {
            if mod_from_modrm(modrm) == 3 {
                MODRM_TABLE[ids + 1]
            } else {
                MODRM_TABLE[ids]
            }
        }
        MODRM_SPLITREG => {
            if mod_from_modrm(modrm) == 3 {
                MODRM_TABLE[ids + ((modrm as usize & 0x38) >> 3) + 8]
            } else {
                MODRM_TABLE[ids + ((modrm as usize & 0x38) >> 3)]
            }
        }
        MODRM_SPLITMISC => {
            if mod_from_modrm(modrm) == 3 {
                MODRM_TABLE[ids + (modrm as usize & 0x3f) + 8]
            } else {
                MODRM_TABLE[ids + ((modrm as usize & 0x38) >> 3)]
            }
        }
        MODRM_FULL => MODRM_TABLE[ids + modrm as usize],
        _ => 0,
    }
}

/// `find_insn` (binary search over the mapping table)
pub(crate) fn find_insn(id: u32) -> Option<usize> {
    let max = INSN_ID.len();
    let mut right = max as i64 - 1;
    if id < INSN_ID[0] as u32 || id > INSN_ID[right as usize] as u32 {
        return None;
    }
    let mut left: i64 = 0;
    while left <= right {
        let m = (left + right) / 2;
        let v = INSN_ID[m as usize] as u32;
        if id == v {
            return Some(m as usize);
        }
        if id < v {
            right = m - 1;
        } else {
            left = m + 1;
        }
    }
    None
}

fn is16_bit_equivalent(orig: u16, equiv: u16) -> bool {
    let idx = EQ16_LOOKUP[orig as usize];
    if idx != 0 {
        let mut i = idx as usize - 1;
        while i < EQ16_FIRST.len() && EQ16_FIRST[i] == orig {
            if EQ16_SECOND[i] == equiv {
                return true;
            }
            i += 1;
        }
    }
    false
}

fn is64_bit(id: u16) -> bool {
    match find_insn(id as u32) {
        Some(i) => INSN_IS64[i] != 0,
        None => false,
    }
}

type R = Result<(), ()>;

impl InternalInstruction {
    #[inline]
    fn consume_byte(&mut self, r: &Reader) -> Result<u8, ()> {
        match r.read(self.reader_cursor) {
            Some(b) => {
                self.reader_cursor = self.reader_cursor.wrapping_add(1);
                Ok(b)
            }
            None => Err(()),
        }
    }

    #[inline]
    fn look_at_byte(&self, r: &Reader) -> Result<u8, ()> {
        r.read(self.reader_cursor).ok_or(())
    }

    #[inline]
    fn unconsume_byte(&mut self) {
        self.reader_cursor = self.reader_cursor.wrapping_sub(1);
    }

    fn consume_n(&mut self, r: &Reader, n: u32) -> Result<u64, ()> {
        let mut combined: u64 = 0;
        for offset in 0..n {
            let b = r.read(self.reader_cursor.wrapping_add(offset as u64)).ok_or(())?;
            combined |= (b as u64) << (offset * 8);
        }
        self.reader_cursor = self.reader_cursor.wrapping_add(n as u64);
        Ok(combined)
    }

    fn is_rex(&self, prefix: u8) -> bool {
        if self.mode == MODE_64BIT {
            return (0x40..=0x4f).contains(&prefix);
        }
        false
    }

    fn set_prefix_present(&mut self, r: &Reader, prefix: u8) {
        match prefix {
            0xf0 => {
                self.has_lock_prefix = true;
                self.repeat_prefix = 0;
            }
            0xf2 | 0xf3 => {
                let Ok(next) = self.look_at_byte(r) else { return };
                if self.is_rex(next) || next == 0x0f || next == 0x66 {
                    self.mandatory_prefix = prefix;
                }
                self.repeat_prefix = prefix;
                self.has_lock_prefix = false;
            }
            0x66 => {
                let Ok(next) = self.look_at_byte(r) else { return };
                if self.mandatory_prefix == 0 && (next == 0x0f || self.is_rex(next)) {
                    self.mandatory_prefix = prefix;
                }
            }
            _ => {}
        }
    }

    fn read_prefixes(&mut self, r: &Reader) -> R {
        let mut is_prefix = true;
        let mut byte: u8 = 0;

        while is_prefix {
            if self.mode == MODE_64BIT {
                byte = self.consume_byte(r)?;
                if (byte & 0xf0) == 0x40 {
                    loop {
                        byte = self.look_at_byte(r)?;
                        if (byte & 0xf0) == 0x40 {
                            self.consume_byte(r)?;
                        } else {
                            break;
                        }
                    }
                    match byte {
                        0xf2 | 0xf3 | 0xf0 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0x66 | 0x67 => {}
                        _ => self.unconsume_byte(),
                    }
                } else {
                    self.unconsume_byte();
                }
            }

            byte = self.consume_byte(r)?;

            if self.reader_cursor.wrapping_sub(1) == self.start_location && (byte == 0xf2 || byte == 0xf3) {
                let next = self.look_at_byte(r)?;
                if (next == 0xf0) || ((next & 0xfe) == 0x86 || (next & 0xf8) == 0x90) {
                    self.xacquire_release = byte;
                }
                if byte == 0xf3 && (next == 0x88 || next == 0x89 || next == 0xc6 || next == 0xc7) {
                    self.xacquire_release = byte;
                }
                if self.is_rex(next) {
                    self.consume_byte(r)?;
                    self.look_at_byte(r)?;
                    self.unconsume_byte();
                }
            }

            match byte {
                0xf0 | 0xf2 | 0xf3 => {
                    self.set_prefix_present(r, byte);
                    self.prefix0 = byte;
                }
                0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {
                    self.segment_override = match byte {
                        0x2e => SEG_OVERRIDE_CS,
                        0x36 => SEG_OVERRIDE_SS,
                        0x3e => SEG_OVERRIDE_DS,
                        0x26 => SEG_OVERRIDE_ES,
                        0x64 => SEG_OVERRIDE_FS,
                        _ => SEG_OVERRIDE_GS,
                    };
                    self.prefix1 = byte;
                    self.set_prefix_present(r, byte);
                }
                0x66 => {
                    self.has_op_size = true;
                    self.set_prefix_present(r, byte);
                    self.prefix2 = byte;
                }
                0x67 => {
                    self.has_ad_size = true;
                    self.set_prefix_present(r, byte);
                    self.prefix3 = byte;
                }
                _ => is_prefix = false,
            }
        }

        self.vector_extension_type = TYPE_NO_VEX_XOP;

        if byte == 0x62 {
            let byte1 = self.consume_byte(r)?;
            match self.look_at_byte(r) {
                Err(()) => {
                    self.unconsume_byte();
                    self.unconsume_byte();
                }
                Ok(byte2) => {
                    if (self.mode == MODE_64BIT || (byte1 & 0xc0) == 0xc0)
                        && ((!byte1 & 0xc) == 0xc)
                        && ((byte2 & 0x4) == 0x4)
                    {
                        self.vector_extension_type = TYPE_EVEX;
                    } else {
                        self.unconsume_byte();
                        self.unconsume_byte();
                    }
                }
            }
            if self.vector_extension_type == TYPE_EVEX {
                self.vector_extension_prefix[0] = byte;
                self.vector_extension_prefix[1] = byte1;
                self.vector_extension_prefix[2] = self.consume_byte(r)?;
                self.vector_extension_prefix[3] = self.consume_byte(r)?;
                if self.mode == MODE_64BIT {
                    let p = self.vector_extension_prefix;
                    self.rex_prefix = 0x40
                        | (w_from_evex3of4(p[2]) << 3)
                        | (r_from_evex2of4(p[1]) << 2)
                        | (x_from_evex2of4(p[1]) << 1)
                        | b_from_evex2of4(p[1]);
                }
            }
        } else if byte == 0xc4 {
            let byte1 = self.look_at_byte(r)?;
            if self.mode == MODE_64BIT || (byte1 & 0xc0) == 0xc0 {
                self.vector_extension_type = TYPE_VEX_3B;
            } else {
                self.unconsume_byte();
            }
            if self.vector_extension_type == TYPE_VEX_3B {
                self.vector_extension_prefix[0] = byte;
                if let Ok(b) = self.consume_byte(r) {
                    self.vector_extension_prefix[1] = b;
                }
                if let Ok(b) = self.consume_byte(r) {
                    self.vector_extension_prefix[2] = b;
                }
                if self.mode == MODE_64BIT {
                    let p = self.vector_extension_prefix;
                    self.rex_prefix = 0x40
                        | (w_from_vex3of3(p[2]) << 3)
                        | (r_from_vex2of3(p[1]) << 2)
                        | (x_from_vex2of3(p[1]) << 1)
                        | b_from_vex2of3(p[1]);
                }
            }
        } else if byte == 0xc5 {
            let byte1 = self.look_at_byte(r)?;
            if self.mode == MODE_64BIT || (byte1 & 0xc0) == 0xc0 {
                self.vector_extension_type = TYPE_VEX_2B;
            } else {
                self.unconsume_byte();
            }
            if self.vector_extension_type == TYPE_VEX_2B {
                self.vector_extension_prefix[0] = byte;
                if let Ok(b) = self.consume_byte(r) {
                    self.vector_extension_prefix[1] = b;
                }
                if self.mode == MODE_64BIT {
                    self.rex_prefix = 0x40 | (r_from_vex2of2(self.vector_extension_prefix[1]) << 2);
                }
                if pp_from_vex2of2(self.vector_extension_prefix[1]) == VEX_PREFIX_66 {
                    self.has_op_size = true;
                }
            }
        } else if byte == 0x8f {
            let byte1 = self.look_at_byte(r)?;
            if (byte1 & 0x38) != 0 {
                self.vector_extension_type = TYPE_XOP;
            } else {
                self.unconsume_byte();
            }
            if self.vector_extension_type == TYPE_XOP {
                self.vector_extension_prefix[0] = byte;
                if let Ok(b) = self.consume_byte(r) {
                    self.vector_extension_prefix[1] = b;
                }
                if let Ok(b) = self.consume_byte(r) {
                    self.vector_extension_prefix[2] = b;
                }
                if self.mode == MODE_64BIT {
                    let p = self.vector_extension_prefix;
                    self.rex_prefix = 0x40
                        | (w_from_xop3of3(p[2]) << 3)
                        | (r_from_xop2of3(p[1]) << 2)
                        | (x_from_xop2of3(p[1]) << 1)
                        | b_from_xop2of3(p[1]);
                }
                if pp_from_xop3of3(self.vector_extension_prefix[2]) == VEX_PREFIX_66 {
                    self.has_op_size = true;
                }
            }
        } else if self.is_rex(byte) {
            self.look_at_byte(r)?;
            self.rex_prefix = byte;
        } else {
            self.unconsume_byte();
        }

        if self.mode == MODE_16BIT {
            self.register_size = if self.has_op_size { 4 } else { 2 };
            self.address_size = if self.has_ad_size { 4 } else { 2 };
            self.displacement_size = if self.has_ad_size { 4 } else { 2 };
            self.immediate_size = if self.has_op_size { 4 } else { 2 };
            self.imm_size = if self.has_op_size { 4 } else { 2 };
        } else if self.mode == MODE_32BIT {
            self.register_size = if self.has_op_size { 2 } else { 4 };
            self.address_size = if self.has_ad_size { 2 } else { 4 };
            self.displacement_size = if self.has_ad_size { 2 } else { 4 };
            self.immediate_size = if self.has_op_size { 2 } else { 4 };
            self.imm_size = if self.has_op_size { 2 } else { 4 };
        } else if self.mode == MODE_64BIT {
            if self.rex_prefix != 0 && w_from_rex(self.rex_prefix) != 0 {
                self.register_size = 8;
                self.address_size = if self.has_ad_size { 4 } else { 8 };
                self.displacement_size = 4;
                self.immediate_size = 4;
                self.imm_size = 4;
            } else {
                self.register_size = if self.has_op_size { 2 } else { 4 };
                self.address_size = if self.has_ad_size { 4 } else { 8 };
                self.displacement_size = if self.has_op_size { 2 } else { 4 };
                self.immediate_size = if self.has_op_size { 2 } else { 4 };
                self.imm_size = if self.has_op_size { 4 } else { 8 };
            }
        }
        Ok(())
    }

    fn read_opcode(&mut self, r: &Reader) -> R {
        self.opcode_type = ONEBYTE;
        let p = self.vector_extension_prefix;
        if self.vector_extension_type == TYPE_EVEX {
            self.opcode_type = match mm_from_evex2of4(p[1]) {
                VEX_LOB_0F => TWOBYTE,
                VEX_LOB_0F38 => THREEBYTE_38,
                VEX_LOB_0F3A => THREEBYTE_3A,
                _ => return Err(()),
            };
            self.opcode = self.consume_byte(r)?;
            return Ok(());
        } else if self.vector_extension_type == TYPE_VEX_3B {
            self.opcode_type = match mmmmm_from_vex2of3(p[1]) {
                VEX_LOB_0F => TWOBYTE,
                VEX_LOB_0F38 => THREEBYTE_38,
                VEX_LOB_0F3A => THREEBYTE_3A,
                _ => return Err(()),
            };
            self.opcode = self.consume_byte(r)?;
            return Ok(());
        } else if self.vector_extension_type == TYPE_VEX_2B {
            self.opcode_type = TWOBYTE;
            self.opcode = self.consume_byte(r)?;
            return Ok(());
        } else if self.vector_extension_type == TYPE_XOP {
            self.opcode_type = match mmmmm_from_xop2of3(p[1]) {
                XOP_MAP_SELECT_8 => XOP8_MAP,
                XOP_MAP_SELECT_9 => XOP9_MAP,
                XOP_MAP_SELECT_A => XOPA_MAP,
                _ => return Err(()),
            };
            self.opcode = self.consume_byte(r)?;
            return Ok(());
        }

        let mut current = self.consume_byte(r)?;
        self.first_byte = current;

        if current == 0x0f {
            self.two_byte_escape = current;
            current = self.consume_byte(r)?;
            if current == 0x38 {
                current = self.consume_byte(r)?;
                self.opcode_type = THREEBYTE_38;
            } else if current == 0x3a {
                current = self.consume_byte(r)?;
                self.opcode_type = THREEBYTE_3A;
            } else if current == 0x0f {
                self.read_modrm(r)?;
                current = self.consume_byte(r)?;
                self.opcode_type = THREEDNOW_MAP;
            } else {
                self.opcode_type = TWOBYTE;
            }
        } else if self.mandatory_prefix != 0 {
            self.mandatory_prefix = 0;
        }

        self.opcode = current;
        Ok(())
    }

    fn get_id_with_attr_mask(&mut self, r: &Reader, attr_mask: u16) -> Result<u16, ()> {
        let ctx = context_for_attrs(attr_mask);
        let has_modrm_ext = mod_rm_required(self.opcode_type, ctx, self.opcode);
        if has_modrm_ext {
            self.read_modrm(r)?;
            Ok(decode(self.opcode_type, ctx, self.opcode, self.modrm))
        } else {
            Ok(decode(self.opcode_type, ctx, self.opcode, 0))
        }
    }

    fn get_id(&mut self, r: &Reader) -> R {
        let mut attr_mask: u16 = ATTR_NONE;
        if self.mode == MODE_64BIT {
            attr_mask |= ATTR_64BIT;
        }
        let p = self.vector_extension_prefix;

        if self.vector_extension_type != TYPE_NO_VEX_XOP {
            attr_mask |= if self.vector_extension_type == TYPE_EVEX { ATTR_EVEX } else { ATTR_VEX };
            let pp_attr = |pp: u8| match pp {
                VEX_PREFIX_66 => ATTR_OPSIZE,
                VEX_PREFIX_F3 => ATTR_XS,
                VEX_PREFIX_F2 => ATTR_XD,
                _ => 0,
            };
            if self.vector_extension_type == TYPE_EVEX {
                attr_mask |= pp_attr(pp_from_evex3of4(p[2]));
                if z_from_evex4of4(p[3]) != 0 {
                    attr_mask |= ATTR_EVEXKZ;
                }
                if b_from_evex4of4(p[3]) != 0 {
                    attr_mask |= ATTR_EVEXB;
                }
                if aaa_from_evex4of4(p[3]) != 0 {
                    attr_mask |= ATTR_EVEXK;
                }
                if l_from_evex4of4(p[3]) != 0 {
                    attr_mask |= ATTR_EVEXL;
                }
                if l2_from_evex4of4(p[3]) != 0 {
                    attr_mask |= ATTR_EVEXL2;
                }
            } else if self.vector_extension_type == TYPE_VEX_3B {
                attr_mask |= pp_attr(pp_from_vex3of3(p[2]));
                if l_from_vex3of3(p[2]) != 0 {
                    attr_mask |= ATTR_VEXL;
                }
            } else if self.vector_extension_type == TYPE_VEX_2B {
                attr_mask |= pp_attr(pp_from_vex2of2(p[1]));
                if l_from_vex2of2(p[1]) != 0 {
                    attr_mask |= ATTR_VEXL;
                }
            } else if self.vector_extension_type == TYPE_XOP {
                attr_mask |= pp_attr(pp_from_xop3of3(p[2]));
                if l_from_xop3of3(p[2]) != 0 {
                    attr_mask |= ATTR_VEXL;
                }
            } else {
                return Err(());
            }
        } else if self.mandatory_prefix == 0 {
            if self.has_op_size && self.mode != MODE_16BIT {
                attr_mask |= ATTR_OPSIZE;
            }
            if self.has_ad_size {
                attr_mask |= ATTR_ADSIZE;
            }
            if self.opcode_type == ONEBYTE {
                if self.repeat_prefix == 0xf3 && self.opcode == 0x90 {
                    attr_mask |= ATTR_XS;
                }
            } else if self.repeat_prefix == 0xf2 {
                attr_mask |= ATTR_XD;
            } else if self.repeat_prefix == 0xf3 {
                attr_mask |= ATTR_XS;
            }
        } else {
            match self.mandatory_prefix {
                0xf2 => attr_mask |= ATTR_XD,
                0xf3 => attr_mask |= ATTR_XS,
                0x66 => {
                    if self.mode != MODE_16BIT {
                        attr_mask |= ATTR_OPSIZE;
                    }
                }
                0x67 => attr_mask |= ATTR_ADSIZE,
                _ => {}
            }
        }

        if self.rex_prefix & 0x08 != 0 {
            attr_mask |= ATTR_REXW;
            attr_mask &= !ATTR_ADSIZE;
        }

        if self.mode == MODE_16BIT && self.opcode_type == ONEBYTE && self.opcode == 0xE3 {
            attr_mask ^= ATTR_ADSIZE;
        }

        if self.mode == MODE_64BIT && self.has_op_size {
            match self.opcode {
                0xE8 | 0xE9 => {
                    if self.opcode_type == ONEBYTE {
                        attr_mask ^= ATTR_OPSIZE;
                        self.immediate_size = 4;
                        self.displacement_size = 4;
                    }
                }
                0x82..=0x8F => {
                    if self.opcode_type == TWOBYTE {
                        attr_mask ^= ATTR_OPSIZE;
                        self.immediate_size = 4;
                        self.displacement_size = 4;
                    }
                }
                _ => {}
            }
        }

        if self.mode != MODE_64BIT && self.vector_extension_type != TYPE_NO_VEX_XOP {
            let instruction_id = self.get_id_with_attr_mask(r, attr_mask)?;
            let p = self.vector_extension_prefix;
            if (self.vector_extension_type == TYPE_EVEX && w_from_evex3of4(p[2]) != 0)
                || (self.vector_extension_type == TYPE_VEX_3B && w_from_vex3of3(p[2]) != 0)
                || (self.vector_extension_type == TYPE_XOP && w_from_xop3of3(p[2]) != 0)
            {
                match self.get_id_with_attr_mask(r, attr_mask | ATTR_REXW) {
                    Err(()) => {
                        self.instruction_id = instruction_id;
                        self.spec = Some(instruction_id);
                        return Ok(());
                    }
                    Ok(with_rexw) => {
                        if !is64_bit(with_rexw) {
                            self.instruction_id = with_rexw;
                            self.spec = Some(with_rexw);
                            return Ok(());
                        }
                    }
                }
            }
        }

        if (self.opcode_type == ONEBYTE && (self.opcode & 0xFC) == 0xA0)
            || (self.opcode_type == TWOBYTE && self.opcode == 0xAE)
            || (self.opcode_type == THREEBYTE_38 && self.opcode == 0xF8)
        {
            if self.has_ad_size {
                attr_mask |= ATTR_ADSIZE;
            }
            if self.has_op_size {
                attr_mask |= ATTR_OPSIZE;
            }
            if self.mode == MODE_16BIT {
                attr_mask ^= ATTR_ADSIZE;
                if self.opcode_type == ONEBYTE && (self.opcode & 0xFC) == 0xA0 {
                    attr_mask ^= ATTR_OPSIZE;
                }
            }
            let instruction_id = self.get_id_with_attr_mask(r, attr_mask)?;
            self.instruction_id = instruction_id;
            self.spec = Some(instruction_id);
            return Ok(());
        }

        let instruction_id = self.get_id_with_attr_mask(r, attr_mask)?;

        if (self.mode == MODE_16BIT || self.has_op_size) && (attr_mask & ATTR_OPSIZE) == 0 {
            let spec = instruction_id;
            match self.get_id_with_attr_mask(r, attr_mask | ATTR_OPSIZE) {
                Err(()) => {
                    self.instruction_id = instruction_id;
                    self.spec = Some(spec);
                    return Ok(());
                }
                Ok(with_opsize) => {
                    if is16_bit_equivalent(instruction_id, with_opsize)
                        && ((self.mode == MODE_16BIT) ^ self.has_op_size)
                    {
                        self.instruction_id = with_opsize;
                        self.spec = Some(with_opsize);
                    } else {
                        self.instruction_id = instruction_id;
                        self.spec = Some(spec);
                    }
                    return Ok(());
                }
            }
        }

        if self.opcode_type == ONEBYTE && self.opcode == 0x90 && (self.rex_prefix & 0x01) != 0 {
            let spec = instruction_id;
            self.opcode = 0x91;
            match self.get_id_with_attr_mask(r, attr_mask) {
                Err(()) => {
                    self.opcode = 0x90;
                    self.instruction_id = instruction_id;
                    self.spec = Some(spec);
                    return Ok(());
                }
                Ok(new_id) => {
                    self.opcode = 0x90;
                    self.instruction_id = new_id;
                    self.spec = Some(new_id);
                    return Ok(());
                }
            }
        }

        self.instruction_id = instruction_id;
        self.spec = Some(instruction_id);
        Ok(())
    }

    fn read_sib(&mut self, r: &Reader) -> R {
        let mut sib_base_base: u16 = SIB_BASE_NONE;
        if self.consumed_sib {
            return Ok(());
        }
        self.consumed_sib = true;
        match self.address_size {
            2 => return Err(()),
            4 => {
                self.sib_index_base = SIB_INDEX_EAX;
                sib_base_base = SIB_BASE_EAX;
            }
            8 => {
                self.sib_index_base = SIB_INDEX_RAX;
                sib_base_base = SIB_BASE_RAX;
            }
            _ => {}
        }
        self.sib = self.consume_byte(r)?;
        let index = index_from_sib(self.sib) | (x_from_rex(self.rex_prefix) << 3);
        if index == 0x4 {
            self.sib_index = SIB_INDEX_NONE;
        } else {
            self.sib_index = self.sib_index_base + index as u16;
        }
        self.sib_scale = 1u8 << scale_from_sib(self.sib);
        let base = base_from_sib(self.sib) | (b_from_rex(self.rex_prefix) << 3);
        match base {
            0x5 | 0xd => match mod_from_modrm(self.modrm) {
                0 => {
                    self.ea_displacement = EA_DISP_32;
                    self.sib_base = SIB_BASE_NONE;
                }
                1 => {
                    self.ea_displacement = EA_DISP_8;
                    self.sib_base = sib_base_base + base as u16;
                }
                2 => {
                    self.ea_displacement = EA_DISP_32;
                    self.sib_base = sib_base_base + base as u16;
                }
                _ => return Err(()),
            },
            _ => self.sib_base = sib_base_base + base as u16,
        }
        Ok(())
    }

    fn read_displacement(&mut self, r: &Reader) -> R {
        if self.consumed_displacement {
            return Ok(());
        }
        self.consumed_displacement = true;
        self.displacement_offset = self.reader_cursor.wrapping_sub(self.start_location) as u8;
        match self.ea_displacement {
            EA_DISP_NONE => self.consumed_displacement = false,
            EA_DISP_8 => self.displacement = self.consume_n(r, 1)? as u8 as i8 as i64,
            EA_DISP_16 => self.displacement = self.consume_n(r, 2)? as u16 as i16 as i64,
            EA_DISP_32 => self.displacement = self.consume_n(r, 4)? as u32 as i32 as i64,
            _ => {}
        }
        Ok(())
    }

    fn read_modrm(&mut self, r: &Reader) -> R {
        if self.consumed_modrm {
            return Ok(());
        }
        self.modrm_offset = self.reader_cursor.wrapping_sub(self.start_location) as u8;
        self.modrm = self.consume_byte(r)?;
        self.consumed_modrm = true;
        self.org_modrm = self.modrm;

        if (self.first_byte == 0x0f && self.opcode_type == TWOBYTE) && (0x20..=0x23).contains(&self.opcode) {
            self.modrm |= 0xC0;
        }

        let md = mod_from_modrm(self.modrm);
        let mut rm = rm_from_modrm(self.modrm);
        let mut reg = reg_from_modrm(self.modrm);

        match self.register_size {
            2 => {
                self.reg_base = MODRM_REG_AX;
                self.ea_reg_base = EA_REG_AX;
            }
            4 => {
                self.reg_base = MODRM_REG_EAX;
                self.ea_reg_base = EA_REG_EAX;
            }
            8 => {
                self.reg_base = MODRM_REG_RAX;
                self.ea_reg_base = EA_REG_RAX;
            }
            _ => {}
        }

        reg |= r_from_rex(self.rex_prefix) << 3;
        rm |= b_from_rex(self.rex_prefix) << 3;

        let mut evexrm: u8 = 0;
        if self.vector_extension_type == TYPE_EVEX && self.mode == MODE_64BIT {
            reg |= r2_from_evex2of4(self.vector_extension_prefix[1]) << 4;
            evexrm = x_from_evex2of4(self.vector_extension_prefix[1]) << 4;
        }

        self.reg = self.reg_base + reg as u16;

        match self.address_size {
            2 => {
                let ea_base_base = EA_BASE_BX_SI;
                match md {
                    0 => {
                        if rm == 0x6 {
                            self.ea_base = EA_BASE_NONE;
                            self.ea_displacement = EA_DISP_16;
                            self.read_displacement(r)?;
                        } else {
                            self.ea_base = ea_base_base + rm as u16;
                            self.ea_displacement = EA_DISP_NONE;
                        }
                    }
                    1 => {
                        self.ea_base = ea_base_base + rm as u16;
                        self.ea_displacement = EA_DISP_8;
                        self.displacement_size = 1;
                        self.read_displacement(r)?;
                    }
                    2 => {
                        self.ea_base = ea_base_base + rm as u16;
                        self.ea_displacement = EA_DISP_16;
                        self.read_displacement(r)?;
                    }
                    _ => {
                        self.ea_base = self.ea_reg_base + rm as u16;
                        self.read_displacement(r)?;
                    }
                }
            }
            4 | 8 => {
                let ea_base_base = if self.address_size == 4 { EA_BASE_EAX } else { EA_BASE_RAX };
                match md {
                    0 => {
                        self.ea_displacement = EA_DISP_NONE;
                        match rm & 7 {
                            4 => {
                                self.ea_base = if self.address_size == 4 { EA_BASE_sib } else { EA_BASE_sib64 };
                                self.read_sib(r)?;
                                self.read_displacement(r)?;
                            }
                            5 => {
                                self.ea_base = EA_BASE_NONE;
                                self.ea_displacement = EA_DISP_32;
                                self.read_displacement(r)?;
                            }
                            _ => self.ea_base = ea_base_base + rm as u16,
                        }
                    }
                    1 | 2 => {
                        if md == 1 {
                            self.displacement_size = 1;
                        }
                        self.ea_displacement = if md == 1 { EA_DISP_8 } else { EA_DISP_32 };
                        match rm & 7 {
                            4 => {
                                self.ea_base = EA_BASE_sib;
                                self.read_sib(r)?;
                                self.read_displacement(r)?;
                            }
                            _ => {
                                self.ea_base = ea_base_base + rm as u16;
                                self.read_displacement(r)?;
                            }
                        }
                    }
                    _ => {
                        self.ea_displacement = EA_DISP_NONE;
                        self.ea_base = self.ea_reg_base + rm as u16 + evexrm as u16;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// GENERIC_FIXUP_FUNC; `reg_field` selects the MODRM_REG (true) or EA_REG (false) variant.
    fn fixup_value(&self, reg_field: bool, ty: u8, index: u8) -> (u16, bool) {
        let (base, mask, p_spl, p_al, p_ax, p_eax, p_rax, p_zmm0, p_ymm0, p_xmm0, p_k0, p_mm0, p_es, p_dr0, p_cr0, p_bnd0) =
            if reg_field {
                (
                    self.reg_base, 0x1fu8, MODRM_REG_SPL, MODRM_REG_AL, MODRM_REG_AX, MODRM_REG_EAX, MODRM_REG_RAX,
                    MODRM_REG_ZMM0, MODRM_REG_YMM0, MODRM_REG_XMM0, MODRM_REG_K0, MODRM_REG_MM0, MODRM_REG_ES,
                    MODRM_REG_DR0, MODRM_REG_CR0, MODRM_REG_BND0,
                )
            } else {
                (
                    self.ea_reg_base, 0xfu8, EA_REG_SPL, EA_REG_AL, EA_REG_AX, EA_REG_EAX, EA_REG_RAX, EA_REG_ZMM0,
                    EA_REG_YMM0, EA_REG_XMM0, EA_REG_K0, EA_REG_MM0, EA_REG_ES, EA_REG_DR0, EA_REG_CR0, EA_REG_BND0,
                )
            };
        let mut index = index;
        let mut valid = true;
        let idx = |i: u8| i as u16;
        let value = match ty {
            TYPE_Rv => base.wrapping_add(idx(index)),
            TYPE_R8 => {
                index &= mask;
                if index > 0xf {
                    valid = false;
                }
                if self.rex_prefix != 0 && (4..=7).contains(&index) {
                    p_spl + idx(index - 4)
                } else {
                    p_al + idx(index)
                }
            }
            TYPE_R16 => {
                index &= mask;
                if index > 0xf {
                    valid = false;
                }
                p_ax + idx(index)
            }
            TYPE_R32 => {
                index &= mask;
                if index > 0xf {
                    valid = false;
                }
                p_eax + idx(index)
            }
            TYPE_R64 => {
                index &= mask;
                if index > 0xf {
                    valid = false;
                }
                p_rax + idx(index)
            }
            TYPE_ZMM => p_zmm0 + idx(index),
            TYPE_YMM => p_ymm0 + idx(index),
            TYPE_XMM => p_xmm0 + idx(index),
            TYPE_VK => {
                index &= 0xf;
                if index > 7 {
                    valid = false;
                }
                p_k0 + idx(index)
            }
            TYPE_MM64 => p_mm0 + idx(index & 0x7),
            TYPE_SEGMENTREG => {
                if (index & 7) > 5 {
                    valid = false;
                }
                p_es + idx(index & 7)
            }
            TYPE_DEBUGREG => p_dr0 + idx(index),
            TYPE_CONTROLREG => p_cr0 + idx(index),
            TYPE_BNDR => {
                if index > 3 {
                    valid = false;
                }
                p_bnd0 + idx(index)
            }
            TYPE_MVSIBX => p_xmm0 + idx(index),
            TYPE_MVSIBY => p_ymm0 + idx(index),
            TYPE_MVSIBZ => p_zmm0 + idx(index),
            _ => return (0, false),
        };
        (value, valid)
    }

    fn fixup_reg(&mut self, op: &OperandSpecifier) -> R {
        match op.encoding {
            ENCODING_VVVV => {
                let (v, valid) = self.fixup_value(true, op.ty, self.vvvv as u8);
                self.vvvv = v;
                if !valid {
                    return Err(());
                }
            }
            ENCODING_REG => {
                let (v, valid) = self.fixup_value(true, op.ty, self.reg.wrapping_sub(self.reg_base) as u8);
                self.reg = v;
                if !valid {
                    return Err(());
                }
            }
            ENCODING_RM | ENCODING_RM_CD2 | ENCODING_RM_CD4 | ENCODING_RM_CD8 | ENCODING_RM_CD16
            | ENCODING_RM_CD32 | ENCODING_RM_CD64 => {
                if self.ea_base >= self.ea_reg_base {
                    let (v, valid) = self.fixup_value(false, op.ty, self.ea_base.wrapping_sub(self.ea_reg_base) as u8);
                    self.ea_base = v;
                    if !valid {
                        return Err(());
                    }
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }

    fn read_opcode_register(&mut self, size: u8) {
        let size = if size == 0 { self.register_size } else { size };
        let code = ((b_from_rex(self.rex_prefix) << 3) | (self.opcode & 7)) as u16;
        match size {
            1 => {
                self.opcode_register = MODRM_REG_AL + code;
                if self.rex_prefix != 0
                    && self.opcode_register >= MODRM_REG_AL + 0x4
                    && self.opcode_register < MODRM_REG_AL + 0x8
                {
                    self.opcode_register = MODRM_REG_SPL + (self.opcode_register - MODRM_REG_AL - 4);
                }
            }
            2 => self.opcode_register = MODRM_REG_AX + code,
            4 => self.opcode_register = MODRM_REG_EAX + code,
            8 => self.opcode_register = MODRM_REG_RAX + code,
            _ => {}
        }
    }

    fn read_immediate(&mut self, r: &Reader, size: u8) -> R {
        if self.num_immediates_consumed == 2 {
            return Err(());
        }
        let size = if size == 0 {
            self.immediate_size
        } else {
            self.immediate_size = size;
            size
        };
        self.immediate_offset = self.reader_cursor.wrapping_sub(self.start_location) as u8;
        let n = self.num_immediates_consumed as usize;
        match size {
            1 => self.immediates[n] = self.consume_byte(r)? as u64,
            2 => self.immediates[n] = self.consume_n(r, 2)?,
            4 => self.immediates[n] = self.consume_n(r, 4)?,
            8 => self.immediates[n] = self.consume_n(r, 8)?,
            _ => {}
        }
        self.num_immediates_consumed += 1;
        Ok(())
    }

    fn read_vvvv(&mut self) -> R {
        let p = self.vector_extension_prefix;
        let mut vvvv: u16 = match self.vector_extension_type {
            TYPE_EVEX => ((v2_from_evex4of4(p[3]) << 4) | vvvv_from_evex3of4(p[2])) as u16,
            TYPE_VEX_3B => vvvv_from_vex3of3(p[2]) as u16,
            TYPE_VEX_2B => vvvv_from_vex2of2(p[1]) as u16,
            TYPE_XOP => vvvv_from_xop3of3(p[2]) as u16,
            _ => return Err(()),
        };
        if self.mode != MODE_64BIT {
            vvvv &= 0xf;
        }
        self.vvvv = vvvv;
        Ok(())
    }

    fn read_mask_register(&mut self) -> R {
        if self.vector_extension_type != TYPE_EVEX {
            return Err(());
        }
        self.writemask = aaa_from_evex4of4(self.vector_extension_prefix[3]) as u16;
        Ok(())
    }

    fn read_operands(&mut self, r: &Reader) -> R {
        let has_vvvv = self.read_vvvv().is_ok();
        let mut need_vvvv = has_vvvv && self.vvvv != 0;
        let mut saw_reg_imm = false;
        let ops = operand_set(INSTR_SPECIFIERS[self.spec.unwrap() as usize]);

        for op in ops.iter() {
            match op.encoding {
                ENCODING_NONE | ENCODING_SI | ENCODING_DI => {}
                ENCODING_VSIB | ENCODING_VSIB_CD2 | ENCODING_VSIB_CD4 | ENCODING_VSIB_CD8 | ENCODING_VSIB_CD16
                | ENCODING_VSIB_CD32 | ENCODING_VSIB_CD64 => {
                    if need_vvvv {
                        need_vvvv = has_vvvv & ((self.vvvv & 0xf) != 0);
                    }
                    self.read_modrm(r)?;
                    if self.ea_base != EA_BASE_sib && self.ea_base != EA_BASE_sib64 {
                        return Err(());
                    }
                    if self.sib_index == SIB_INDEX_NONE {
                        self.sib_index = self.sib_index_base + 4;
                    }
                    if self.vector_extension_type == TYPE_EVEX
                        && self.mode == MODE_64BIT
                        && v2_from_evex4of4(self.vector_extension_prefix[3]) != 0
                    {
                        self.sib_index += 16;
                    }
                    match op.ty {
                        TYPE_MVSIBX => {
                            self.sib_index = SIB_INDEX_XMM0.wrapping_add(self.sib_index.wrapping_sub(self.sib_index_base))
                        }
                        TYPE_MVSIBY => {
                            self.sib_index = SIB_INDEX_YMM0.wrapping_add(self.sib_index.wrapping_sub(self.sib_index_base))
                        }
                        TYPE_MVSIBZ => {
                            self.sib_index = SIB_INDEX_ZMM0.wrapping_add(self.sib_index.wrapping_sub(self.sib_index_base))
                        }
                        _ => return Err(()),
                    }
                    if op.encoding != ENCODING_REG && self.ea_displacement == EA_DISP_8 {
                        self.displacement = self.displacement.wrapping_mul(1i64 << (op.encoding - ENCODING_VSIB));
                    }
                }
                ENCODING_REG | ENCODING_RM | ENCODING_RM_CD2 | ENCODING_RM_CD4 | ENCODING_RM_CD8 | ENCODING_RM_CD16
                | ENCODING_RM_CD32 | ENCODING_RM_CD64 => {
                    self.read_modrm(r)?;
                    self.fixup_reg(op)?;
                    if op.encoding != ENCODING_REG && self.ea_displacement == EA_DISP_8 {
                        self.displacement = self.displacement.wrapping_mul(1i64 << (op.encoding - ENCODING_RM));
                    }
                }
                ENCODING_IB => {
                    if saw_reg_imm {
                        let n = self.num_immediates_consumed as usize;
                        if n < 2 {
                            self.immediates[n] = self.immediates[n - 1] & 0xf;
                        }
                        self.num_immediates_consumed += 1;
                        continue;
                    }
                    self.read_immediate(r, 1)?;
                    if op.ty == TYPE_XMM || op.ty == TYPE_YMM {
                        saw_reg_imm = true;
                    }
                }
                ENCODING_IW => self.read_immediate(r, 2)?,
                ENCODING_ID => self.read_immediate(r, 4)?,
                ENCODING_IO => self.read_immediate(r, 8)?,
                ENCODING_Iv => {
                    let s = self.immediate_size;
                    self.read_immediate(r, s)?
                }
                ENCODING_Ia => {
                    let s = self.address_size;
                    self.read_immediate(r, s)?;
                    self.displacement_offset = self.immediate_offset;
                    self.consumed_displacement = true;
                    self.displacement_size = self.immediate_size;
                    self.displacement = self.immediates[self.num_immediates_consumed as usize - 1] as i64;
                    self.immediate_offset = 0;
                    self.immediate_size = 0;
                }
                ENCODING_IRC => {
                    let p3 = self.vector_extension_prefix[3];
                    self.rc = (l2_from_evex4of4(p3) << 1) | l_from_evex4of4(p3);
                }
                ENCODING_RB => self.read_opcode_register(1),
                ENCODING_RW => self.read_opcode_register(2),
                ENCODING_RD => self.read_opcode_register(4),
                ENCODING_RO => self.read_opcode_register(8),
                ENCODING_Rv => self.read_opcode_register(0),
                ENCODING_FP => {}
                ENCODING_VVVV => {
                    if !has_vvvv {
                        return Err(());
                    }
                    need_vvvv = false;
                    if self.mode != MODE_64BIT {
                        self.vvvv &= 0x7;
                    }
                    self.fixup_reg(op)?;
                }
                ENCODING_WRITEMASK => self.read_mask_register()?,
                ENCODING_DUP => {}
                _ => return Err(()),
            }
        }
        if need_vvvv {
            return Err(());
        }
        Ok(())
    }

    /// `checkPrefix`: true if the instruction is illegal with its prefixes.
    fn check_prefix(&self) -> bool {
        if self.has_lock_prefix {
            return !super::lock_valid(self.instruction_id);
        }
        false
    }
}

/// `decodeInstruction`
pub(crate) fn decode_instruction(code: &[u8], address: u64, mode: u8) -> Option<InternalInstruction> {
    let r = Reader { code, offset: address };
    let mut insn = InternalInstruction {
        start_location: address,
        reader_cursor: address,
        mode,
        ..Default::default()
    };
    insn.read_prefixes(&r).ok()?;
    insn.read_opcode(&r).ok()?;
    insn.get_id(&r).ok()?;
    if insn.instruction_id == 0 {
        return None;
    }
    if insn.check_prefix() {
        return None;
    }
    insn.read_operands(&r).ok()?;
    insn.length = insn.reader_cursor.wrapping_sub(insn.start_location) as usize;
    if insn.length > 15 {
        return None;
    }
    if insn.operand_size == 0 {
        insn.operand_size = insn.register_size;
    }
    insn.operands = operand_set(INSTR_SPECIFIERS[insn.spec.unwrap() as usize]);
    Some(insn)
}
