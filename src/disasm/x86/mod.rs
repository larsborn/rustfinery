//! Port of the X86 architecture of capstone 5.0.9 (Intel syntax, no detail), output-exact for
//! `mnemonic`, `op_str`, `size` and the stopping behaviour of `cs_disasm`.
//!
//! `consts.rs`, `tables.rs` and `asmwriter.rs` are generated from capstone's TableGen output
//! by `temp/capstone/tools/gen_x86.py`; `decoder.rs` ports `X86DisassemblerDecoder.c`, this file
//! ports `X86Disassembler.c` and `printer.rs` ports `X86IntelInstPrinter.c`.
#![allow(non_upper_case_globals)]

mod asmwriter;
mod consts;
mod decoder;
mod printer;
mod tables;

use std::sync::OnceLock;

use self::consts::*;
use self::decoder::*;
use self::printer::{X86_Intel_printInst, CS_MODE_16, CS_MODE_32, CS_MODE_64};
use self::tables::*;
use super::mcinst::{split_mnemonic, DetailOp, MCInst, SStream};
use super::Insn;

/// `find_insn_h`: the per-handle lookup table of capstone (last index wins for an id).
pub(crate) fn find_insn_h(id: u32) -> Option<usize> {
    static LUT: OnceLock<Vec<i32>> = OnceLock::new();
    let lut = LUT.get_or_init(|| {
        let max = *INSN_ID.last().unwrap() as usize;
        let mut v = vec![-1i32; max + 1];
        for (i, &id) in INSN_ID.iter().enumerate() {
            v[id as usize] = i as i32;
        }
        v
    });
    match lut.get(id as usize) {
        Some(&i) if i >= 0 => Some(i as usize),
        Some(_) => None,
        None => decoder::find_insn(id),
    }
}

pub(crate) fn lock_valid(id: u16) -> bool {
    LOCK_VALID.binary_search(&id).is_ok()
}

const SEGMENT_REGNUMS: [u16; 7] = [0, X86_CS, X86_SS, X86_DS, X86_ES, X86_FS, X86_GS];

fn translate_register(mi: &mut MCInst, reg: u16) {
    let r = REG_TO_LLVM.get(reg as usize).copied().unwrap_or(0);
    mi.create_reg0(r as u32);
}

fn translate_src_index(mi: &mut MCInst, insn: &InternalInstruction) -> bool {
    let base = if insn.mode == MODE_64BIT {
        if insn.has_ad_size { X86_ESI } else { X86_RSI }
    } else if insn.mode == MODE_32BIT {
        if insn.has_ad_size { X86_SI } else { X86_ESI }
    } else if insn.has_ad_size {
        X86_ESI
    } else {
        X86_SI
    };
    mi.create_reg0(base as u32);
    mi.create_reg0(SEGMENT_REGNUMS[insn.segment_override as usize] as u32);
    false
}

fn translate_dst_index(mi: &mut MCInst, insn: &InternalInstruction) -> bool {
    let base = if insn.mode == MODE_64BIT {
        if insn.has_ad_size { X86_EDI } else { X86_RDI }
    } else if insn.mode == MODE_32BIT {
        if insn.has_ad_size { X86_DI } else { X86_EDI }
    } else if insn.has_ad_size {
        X86_EDI
    } else {
        X86_DI
    };
    mi.create_reg0(base as u32);
    false
}

fn alt_opcode(from: &[u16], to: &[u16], opcode: u32) -> Option<u16> {
    from.iter().position(|&f| f as u32 == opcode).map(|i| to[i])
}

fn translate_immediate(mi: &mut MCInst, immediate: u64, operand: &OperandSpecifier, insn: &InternalInstruction) {
    let mut immediate = immediate;
    let ty = operand.ty;
    if ty == TYPE_REL {
        match operand.encoding {
            ENCODING_Iv => match insn.displacement_size {
                1 => {
                    if immediate & 0x80 != 0 {
                        immediate |= !0xffu64;
                    }
                }
                2 => {
                    if immediate & 0x8000 != 0 {
                        immediate |= !0xffffu64;
                    }
                }
                4 => {
                    if immediate & 0x8000_0000 != 0 {
                        immediate |= !0xffff_ffffu64;
                    }
                }
                _ => {}
            },
            ENCODING_IB => {
                if immediate & 0x80 != 0 {
                    immediate |= !0xffu64;
                }
            }
            ENCODING_IW => {
                if immediate & 0x8000 != 0 {
                    immediate |= !0xffffu64;
                }
            }
            ENCODING_ID => {
                if immediate & 0x8000_0000 != 0 {
                    immediate |= !0xffff_ffffu64;
                }
            }
            _ => {}
        }
    } else if ty == TYPE_IMM {
        match operand.encoding {
            ENCODING_IB => {
                if immediate & 0x80 != 0 {
                    immediate |= !0xffu64;
                }
            }
            ENCODING_IW => {
                if immediate & 0x8000 != 0 {
                    immediate |= !0xffffu64;
                }
            }
            ENCODING_ID => {
                if immediate & 0x8000_0000 != 0 {
                    immediate |= !0xffff_ffffu64;
                }
            }
            _ => {}
        }
    } else if ty == TYPE_IMM3 {
        if immediate >= 8 {
            if let Some(n) = alt_opcode(&IMM3_ALT_FROM, &IMM3_ALT_TO, mi.opcode) {
                mi.opcode = n as u32;
            }
        }
    } else if ty == TYPE_IMM5 {
        if immediate >= 32 {
            if let Some(n) = alt_opcode(&IMM5_ALT_FROM, &IMM5_ALT_TO, mi.opcode) {
                mi.opcode = n as u32;
            }
        }
    } else if ty == TYPE_AVX512ICC && (immediate >= 8 || (immediate & 0x3) == 3) {
        // the C switch has `default:` directly above the first case, so unknown opcodes take
        // the first replacement
        let n = alt_opcode(&AVX512ICC_ALT_FROM, &AVX512ICC_ALT_TO, mi.opcode).unwrap_or(AVX512ICC_ALT_TO[0]);
        mi.opcode = n as u32;
    }

    match ty {
        TYPE_XMM => {
            mi.create_reg0(X86_XMM0 as u32 + ((immediate as u32) >> 4));
            return;
        }
        TYPE_YMM => {
            mi.create_reg0(X86_YMM0 as u32 + ((immediate as u32) >> 4));
            return;
        }
        TYPE_ZMM => {
            mi.create_reg0(X86_ZMM0 as u32 + ((immediate as u32) >> 4));
            return;
        }
        _ => {}
    }
    mi.create_imm0(immediate as i64);
    if ty == TYPE_MOFFS {
        mi.create_reg0(SEGMENT_REGNUMS[insn.segment_override as usize] as u32);
    }
}

fn translate_rm_register(mi: &mut MCInst, insn: &InternalInstruction) -> bool {
    if insn.ea_base == EA_BASE_sib || insn.ea_base == EA_BASE_sib64 {
        return true;
    }
    match EA_RM_TO_LLVM.get(insn.ea_base as usize) {
        Some(&r) if r != 0xFFFF => {
            mi.create_reg0(r as u32);
            false
        }
        _ => true,
    }
}

fn translate_rm_memory(mi: &mut MCInst, insn: &InternalInstruction) -> bool {
    let scale_amount: i64;
    let index_reg: u32;
    if insn.ea_base == EA_BASE_sib || insn.ea_base == EA_BASE_sib64 {
        if insn.sib_base != SIB_BASE_NONE {
            match SIB_BASE_TO_LLVM.get(insn.sib_base as usize) {
                Some(&r) if r != 0xFFFF => mi.create_reg0(r as u32),
                _ => return true,
            }
        } else {
            mi.create_reg0(0);
        }
        if insn.sib_index != SIB_INDEX_NONE {
            match SIB_INDEX_TO_LLVM.get(insn.sib_index as usize) {
                Some(&r) if r != 0xFFFF => index_reg = r as u32,
                _ => return true,
            }
        } else if insn.sib_scale != 1
            || (insn.sib_base == SIB_BASE_NONE && insn.mode != MODE_64BIT)
            || (insn.sib_base != SIB_BASE_NONE
                && insn.sib_base != SIB_BASE_ESP
                && insn.sib_base != SIB_BASE_RSP
                && insn.sib_base != SIB_BASE_R12D
                && insn.sib_base != SIB_BASE_R12)
        {
            index_reg = if insn.address_size == 4 { X86_EIZ as u32 } else { X86_RIZ as u32 };
        } else {
            index_reg = 0;
        }
        scale_amount = insn.sib_scale as i64;
    } else {
        match insn.ea_base {
            EA_BASE_NONE => {
                if insn.ea_displacement == 0 {
                    return true;
                }
                if insn.mode == MODE_64BIT {
                    if insn.prefix3 == 0x67 {
                        mi.create_reg0(X86_EIP as u32);
                    } else {
                        mi.create_reg0(if insn.address_size == 4 { X86_EIP } else { X86_RIP } as u32);
                    }
                } else {
                    mi.create_reg0(0);
                }
                index_reg = 0;
            }
            EA_BASE_BX_SI => {
                mi.create_reg0(X86_BX as u32);
                index_reg = X86_SI as u32;
            }
            EA_BASE_BX_DI => {
                mi.create_reg0(X86_BX as u32);
                index_reg = X86_DI as u32;
            }
            EA_BASE_BP_SI => {
                mi.create_reg0(X86_BP as u32);
                index_reg = X86_SI as u32;
            }
            EA_BASE_BP_DI => {
                mi.create_reg0(X86_BP as u32);
                index_reg = X86_DI as u32;
            }
            _ => {
                index_reg = 0;
                match EA_MEM_TO_LLVM.get(insn.ea_base as usize) {
                    Some(&r) if r != 0xFFFF => mi.create_reg0(r as u32),
                    _ => return true,
                }
            }
        }
        scale_amount = 1;
    }
    mi.create_imm0(scale_amount);
    mi.create_reg0(index_reg);
    mi.create_imm0(insn.displacement);
    mi.create_reg0(SEGMENT_REGNUMS[insn.segment_override as usize] as u32);
    false
}

fn translate_rm(mi: &mut MCInst, operand: &OperandSpecifier, insn: &InternalInstruction) -> bool {
    match operand.ty {
        TYPE_R8 | TYPE_R16 | TYPE_R32 | TYPE_R64 | TYPE_Rv | TYPE_MM64 | TYPE_XMM | TYPE_YMM | TYPE_ZMM | TYPE_VK
        | TYPE_DEBUGREG | TYPE_CONTROLREG | TYPE_BNDR => translate_rm_register(mi, insn),
        TYPE_M | TYPE_MVSIBX | TYPE_MVSIBY | TYPE_MVSIBZ => translate_rm_memory(mi, insn),
        _ => true,
    }
}

fn translate_operand(mi: &mut MCInst, operand: &OperandSpecifier, insn: &mut InternalInstruction) -> bool {
    match operand.encoding {
        ENCODING_REG => {
            translate_register(mi, insn.reg);
            false
        }
        ENCODING_WRITEMASK => {
            if insn.writemask >= 8 {
                return true;
            }
            mi.create_reg0(X86_K0 as u32 + insn.writemask as u32);
            false
        }
        ENCODING_RM | ENCODING_RM_CD2 | ENCODING_RM_CD4 | ENCODING_RM_CD8 | ENCODING_RM_CD16 | ENCODING_RM_CD32
        | ENCODING_RM_CD64 | ENCODING_VSIB | ENCODING_VSIB_CD2 | ENCODING_VSIB_CD4 | ENCODING_VSIB_CD8
        | ENCODING_VSIB_CD16 | ENCODING_VSIB_CD32 | ENCODING_VSIB_CD64 => translate_rm(mi, operand, insn),
        ENCODING_IB | ENCODING_IW | ENCODING_ID | ENCODING_IO | ENCODING_Iv | ENCODING_Ia => {
            let n = insn.num_immediates_translated as usize;
            insn.num_immediates_translated += 1;
            let imm = if n < 2 { insn.immediates[n] } else { insn.opcode_register as u64 };
            translate_immediate(mi, imm, operand, insn);
            false
        }
        ENCODING_IRC => {
            mi.create_imm0(insn.rc as i64);
            false
        }
        ENCODING_SI => translate_src_index(mi, insn),
        ENCODING_DI => translate_dst_index(mi, insn),
        ENCODING_RB | ENCODING_RW | ENCODING_RD | ENCODING_RO | ENCODING_Rv => {
            translate_register(mi, insn.opcode_register);
            false
        }
        ENCODING_FP => {
            mi.create_reg0(X86_ST0 as u32 + (insn.modrm & 7) as u32);
            false
        }
        ENCODING_VVVV => {
            translate_register(mi, insn.vvvv);
            false
        }
        ENCODING_DUP => {
            let dup = insn.operands[(operand.ty - TYPE_DUP0) as usize];
            translate_operand(mi, &dup, insn)
        }
        _ => true,
    }
}

fn translate_instruction(mi: &mut MCInst, insn: &mut InternalInstruction) -> bool {
    if insn.spec.is_none() {
        return true;
    }
    mi.size = 0;
    mi.opcode = insn.instruction_id as u32;
    if insn.xacquire_release != 0 {
        if mi.opcode == X86_REP_PREFIX as u32 {
            mi.opcode = X86_XRELEASE_PREFIX as u32;
        } else if mi.opcode == X86_REPNE_PREFIX as u32 {
            mi.opcode = X86_XACQUIRE_PREFIX as u32;
        }
    }
    insn.num_immediates_translated = 0;
    let ops = insn.operands;
    for op in ops.iter() {
        if op.encoding != ENCODING_NONE && translate_operand(mi, op, insn) {
            return true;
        }
    }
    false
}

/// `X86_getInstruction`; returns the instruction size on success.
fn get_instruction(code: &[u8], mi: &mut MCInst, address: u64, mode: u32) -> Option<u16> {
    let dmode = if mode & CS_MODE_16 != 0 {
        MODE_16BIT
    } else if mode & CS_MODE_32 != 0 {
        MODE_32BIT
    } else {
        MODE_64BIT
    };
    let mut insn = decode_instruction(code, address, dmode)?;
    let size = insn.length as u16;
    if translate_instruction(mi, &mut insn) {
        return None;
    }
    mi.imm_size = insn.imm_size;
    mi.x86_prefix = [insn.prefix0, insn.prefix1, insn.prefix2, insn.prefix3];
    mi.xacquire_release = insn.xacquire_release;
    Some(size)
}

/// `cs_disasm` for X86: disassemble at most `count` instructions (0 = all) and stop at the
/// first invalid one.
pub(crate) fn disasm(code: &[u8], offset: u64, count: usize, bits: u32) -> Vec<Insn> {
    disasm_impl(code, offset, count, bits, false).into_iter().map(|(insn, _)| insn).collect()
}

fn detail_rcl(id: u32) -> bool {
    id == X86_INS_RCL as u32
}

/// `cs_disasm` for X86 with `CS_OPT_DETAIL` on: every instruction together with the immediate
/// and memory operands of its detail.
pub(crate) fn disasm_detail(code: &[u8], offset: u64, count: usize, bits: u32) -> Vec<(Insn, Vec<super::X86Operand>)> {
    disasm_impl(code, offset, count, bits, true)
}

fn disasm_impl(
    code: &[u8],
    mut offset: u64,
    count: usize,
    bits: u32,
    detail: bool,
) -> Vec<(Insn, Vec<super::X86Operand>)> {
    let mode = match bits {
        16 => CS_MODE_16,
        32 => CS_MODE_32,
        _ => CS_MODE_64,
    };
    let mut out = Vec::new();
    let mut mi = MCInst::new(mode);
    let mut buffer = code;
    while !buffer.is_empty() {
        mi.init();
        mi.address = offset;
        if detail {
            mi.detail = Some(Vec::new());
        }
        let Some(size) = get_instruction(buffer, &mut mi, offset, mode) else { break };
        mi.insn_size = size;
        mi.insn_id = find_insn_h(mi.opcode).map(|i| INSN_MAPID[i] as u32).unwrap_or(0);
        let mut ss = SStream::new();
        X86_Intel_printInst(&mut mi, &mut ss);
        let copy = (size as usize).min(24);
        let bytes = buffer[size as usize - copy..size as usize].to_vec();
        let (mnemonic, op_str) = split_mnemonic(&ss.buffer);
        let mut detail = mi.detail.take().unwrap_or_default();
        // `X86_postprinter`: an `rcl` with at most one operand gets the implicit immediate 1
        // as its second operand.
        if detail_rcl(mi.insn_id) && detail.len() <= 1 {
            let op = DetailOp { reg: false, mem: false, value: 1, base: 0 };
            if detail.is_empty() {
                detail.push(DetailOp { reg: true, ..Default::default() });
            }
            detail.truncate(1);
            detail.push(op);
        }
        let ops = detail
            .into_iter()
            .filter(|op| !op.reg)
            .map(|op| super::X86Operand {
                mem: op.mem,
                value: op.value,
                base_rip: op.mem && self::printer::register_name(op.base) == "rip",
            })
            .collect();
        out.push((Insn { address: offset, size: copy as u16, bytes, mnemonic, op_str }, ops));
        let step = size as usize;
        buffer = &buffer[step.min(buffer.len())..];
        offset = offset.wrapping_add(step as u64);
        if count > 0 && out.len() == count {
            break;
        }
    }
    let _ = CS_MODE_64;
    out
}
