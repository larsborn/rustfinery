//! Port of capstone 5.0.9 `arch/X86/X86IntelInstPrinter.c`, `X86InstPrinterCommon.c` and the
//! printing related parts of `X86Mapping.c`. Besides the text, only the immediate and memory
//! operands of capstone's detail are recorded (for `smda`, when `MCInst::detail` is set).
#![allow(non_snake_case)]

use super::asmwriter::{print_instruction, REG_NAMES};
use super::consts::*;
use super::tables::*;
use crate::disasm::mcinst::HEX_THRESHOLD;
pub(crate) use crate::disasm::mcinst::{MCInst, SStream};

pub(crate) const CS_MODE_16: u32 = 1 << 1;
pub(crate) const CS_MODE_32: u32 = 1 << 2;
pub(crate) const CS_MODE_64: u32 = 1 << 3;

const X86_ADDR_BASE_REG: usize = 0;
const X86_ADDR_SCALE_AMT: usize = 1;
const X86_ADDR_INDEX_REG: usize = 2;
const X86_ADDR_DISP: usize = 3;
const X86_ADDR_SEGMENT_REG: usize = 4;

fn regsize(mi: &MCInst, reg: u16) -> u8 {
    let map: &[u8] = if mi.mode == CS_MODE_64 { &REGSIZE_MAP_64 } else { &REGSIZE_MAP_32 };
    map.get(reg as usize).copied().unwrap_or(0)
}

/// `X86_register_map`
pub(crate) fn X86_register_map(id: u32) -> u16 {
    REG_MAP.get(id as usize).copied().unwrap_or(0)
}

/// `X86_immediate_size`; returns (size, enc_size)
pub(crate) fn X86_immediate_size(id: u32) -> (u8, Option<u8>) {
    let n = IMM_ID.len();
    let mut right = n as i64 - 1;
    if id < IMM_ID[0] as u32 || id > IMM_ID[right as usize] as u32 {
        return (0, None);
    }
    let mut left: i64 = 0;
    while left <= right {
        let m = (left + right) / 2;
        let v = IMM_ID[m as usize] as u32;
        if id == v {
            return (IMM_SIZE[m as usize], Some(IMM_ENC_SIZE[m as usize]));
        }
        if id > v {
            left = m + 1;
        } else {
            if m == 0 {
                break;
            }
            right = m - 1;
        }
    }
    (0, None)
}

fn getRegisterName(reg: u32) -> &'static str {
    // capstone reads RegAsmOffset[RegNo-1]; register 0 is never printed by valid paths
    if reg == 0 {
        return "";
    }
    REG_NAMES.get(reg as usize - 1).copied().unwrap_or("")
}

fn printRegName(o: &mut SStream, reg: u32) {
    o.concat0(getRegisterName(reg));
}

fn printImm(mi: &MCInst, o: &mut SStream, imm: i64, positive: bool) {
    let mut imm = imm;
    if positive {
        if imm < 0 {
            if mi.op1_size != 0 {
                match mi.op1_size {
                    1 => imm &= 0xff,
                    2 => imm &= 0xffff,
                    4 => imm &= 0xffffffff,
                    _ => {}
                }
            }
            o.concat(&format!("0x{:x}", imm as u64));
        } else if imm > HEX_THRESHOLD {
            o.concat(&format!("0x{:x}", imm as u64));
        } else {
            o.concat(&format!("{}", imm as u64));
        }
    } else if imm < 0 {
        if imm == i64::MIN {
            o.concat0("0x8000000000000000");
        } else if imm < -HEX_THRESHOLD {
            o.concat(&format!("-0x{:x}", imm.wrapping_neg() as u64));
        } else {
            o.concat(&format!("-{}", imm.wrapping_neg() as u64));
        }
    } else if imm > HEX_THRESHOLD {
        o.concat(&format!("0x{:x}", imm as u64));
    } else {
        o.concat(&format!("{}", imm as u64));
    }
}

fn _printOperand(mi: &MCInst, op_no: usize, o: &mut SStream) {
    let op = *mi.op(op_no);
    if op.is_reg() {
        printRegName(o, op.reg());
    } else if op.is_imm() {
        // imm_unsigned is off by default
        printImm(mi, o, op.imm(), false);
    }
}

fn printMemReference(mi: &mut MCInst, op: usize, o: &mut SStream) {
    let mut need_plus = false;
    let base_reg = *mi.op(op + X86_ADDR_BASE_REG);
    let scale_val = mi.op(op + X86_ADDR_SCALE_AMT).imm() as u64;
    let index_reg = *mi.op(op + X86_ADDR_INDEX_REG);
    let disp_spec = *mi.op(op + X86_ADDR_DISP);
    let seg_reg = *mi.op(op + X86_ADDR_SEGMENT_REG);
    mi.detail_push(true, 0, base_reg.reg());

    if seg_reg.reg() != 0 {
        _printOperand(mi, op + X86_ADDR_SEGMENT_REG, o);
        o.concat0(":");
    }
    o.concat0("[");
    if base_reg.reg() != 0 {
        _printOperand(mi, op + X86_ADDR_BASE_REG, o);
        need_plus = true;
    }
    if index_reg.reg() != 0 && index_reg.reg() != X86_EIZ as u32 {
        if need_plus {
            o.concat0(" + ");
        }
        _printOperand(mi, op + X86_ADDR_INDEX_REG, o);
        if scale_val != 1 {
            o.concat(&format!("*{}", scale_val as u32));
        }
        need_plus = true;
    }
    if disp_spec.is_imm() {
        let disp_val = disp_spec.imm();
        if let Some(last) = mi.detail_last() {
            last.value = disp_val;
        }
        if disp_val != 0 {
            if need_plus {
                if disp_val < 0 {
                    o.concat0(" - ");
                    printImm(mi, o, disp_val.wrapping_neg(), true);
                } else {
                    o.concat0(" + ");
                    printImm(mi, o, disp_val, true);
                }
            } else {
                if mi.mode == CS_MODE_64 {
                    mi.op1_size = 8;
                }
                if disp_val < 0 {
                    printImm(mi, o, (ARCH_MASKS[mi.mode as usize] & disp_val as u64) as i64, true);
                } else {
                    printImm(mi, o, disp_val, true);
                }
            }
        } else if !need_plus {
            o.concat0("0");
        }
    }
    o.concat0("]");
    if mi.op1_size == 0 {
        mi.op1_size = mi.x86opsize;
    }
}

pub(crate) fn printopaquemem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    let id = mi.insn_id as u16;
    match id {
        X86_INS_SGDT | X86_INS_SIDT | X86_INS_LGDT | X86_INS_LIDT | X86_INS_FXRSTOR | X86_INS_FXSAVE
        | X86_INS_LJMP | X86_INS_LCALL => {}
        _ => o.concat0("ptr "),
    }
    match mi.mode {
        CS_MODE_16 => {
            mi.x86opsize = match id {
                X86_INS_LJMP | X86_INS_LCALL => 4,
                X86_INS_SGDT | X86_INS_SIDT | X86_INS_LGDT | X86_INS_LIDT => 6,
                _ => 2,
            }
        }
        CS_MODE_32 => {
            mi.x86opsize = match id {
                X86_INS_LJMP | X86_INS_JMP | X86_INS_LCALL | X86_INS_SGDT | X86_INS_SIDT | X86_INS_LGDT
                | X86_INS_LIDT => 6,
                _ => 4,
            }
        }
        CS_MODE_64 => {
            mi.x86opsize = match id {
                X86_INS_LJMP | X86_INS_LCALL | X86_INS_SGDT | X86_INS_SIDT | X86_INS_LGDT | X86_INS_LIDT => 10,
                _ => 8,
            }
        }
        _ => {}
    }
    printMemReference(mi, op, o);
}

pub(crate) fn printi8mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("byte ptr ");
    mi.x86opsize = 1;
    printMemReference(mi, op, o);
}

pub(crate) fn printi16mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    mi.x86opsize = 2;
    o.concat0("word ptr ");
    printMemReference(mi, op, o);
}

pub(crate) fn printi32mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    mi.x86opsize = 4;
    o.concat0("dword ptr ");
    printMemReference(mi, op, o);
}

pub(crate) fn printi64mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("qword ptr ");
    mi.x86opsize = 8;
    printMemReference(mi, op, o);
}

pub(crate) fn printi128mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("xmmword ptr ");
    mi.x86opsize = 16;
    printMemReference(mi, op, o);
}

pub(crate) fn printi512mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("zmmword ptr ");
    mi.x86opsize = 64;
    printMemReference(mi, op, o);
}

pub(crate) fn printi256mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("ymmword ptr ");
    mi.x86opsize = 32;
    printMemReference(mi, op, o);
}

pub(crate) fn printf32mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    match mi.opcode as u16 {
        X86_FSTENVm | X86_FLDENVm => match mi.mode {
            CS_MODE_16 => mi.x86opsize = 14,
            CS_MODE_32 | CS_MODE_64 => mi.x86opsize = 28,
            _ => {}
        },
        _ => {
            o.concat0("dword ptr ");
            mi.x86opsize = 4;
        }
    }
    printMemReference(mi, op, o);
}

pub(crate) fn printf64mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    if mi.op1_size == 16 {
        match mi.opcode as u16 {
            X86_MOVPQI2QImr | X86_COMISDrm => {
                o.concat0("xmmword ptr ");
                mi.x86opsize = 16;
            }
            _ => {
                o.concat0("qword ptr ");
                mi.x86opsize = 8;
            }
        }
    } else {
        o.concat0("qword ptr ");
        mi.x86opsize = 8;
    }
    printMemReference(mi, op, o);
}

pub(crate) fn printf80mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    match mi.opcode as u16 {
        X86_FBLDm | X86_FBSTPm => {}
        _ => o.concat0("xword ptr "),
    }
    mi.x86opsize = 10;
    printMemReference(mi, op, o);
}

pub(crate) fn printf128mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("xmmword ptr ");
    mi.x86opsize = 16;
    printMemReference(mi, op, o);
}

pub(crate) fn printf256mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("ymmword ptr ");
    mi.x86opsize = 32;
    printMemReference(mi, op, o);
}

pub(crate) fn printf512mem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("zmmword ptr ");
    mi.x86opsize = 64;
    printMemReference(mi, op, o);
}

fn printSrcIdx(mi: &mut MCInst, op: usize, o: &mut SStream) {
    mi.detail_push(true, 0, 0);
    let seg = mi.op(op + 1).reg();
    if seg != 0 {
        _printOperand(mi, op + 1, o);
        o.concat0(":");
    }
    o.concat0("[");
    set_mem_access(mi, true);
    printOperand(mi, op, o);
    o.concat0("]");
    set_mem_access(mi, false);
}

fn printDstIdx(mi: &mut MCInst, op: usize, o: &mut SStream) {
    mi.detail_push(true, 0, 0);
    if mi.mode != CS_MODE_64 {
        o.concat0("es:[");
    } else {
        o.concat0("[");
    }
    set_mem_access(mi, true);
    printOperand(mi, op, o);
    o.concat0("]");
    set_mem_access(mi, false);
}

pub(crate) fn printSrcIdx8(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("byte ptr ");
    mi.x86opsize = 1;
    printSrcIdx(mi, op, o);
}

pub(crate) fn printSrcIdx16(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("word ptr ");
    mi.x86opsize = 2;
    printSrcIdx(mi, op, o);
}

pub(crate) fn printSrcIdx32(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("dword ptr ");
    mi.x86opsize = 4;
    printSrcIdx(mi, op, o);
}

pub(crate) fn printSrcIdx64(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("qword ptr ");
    mi.x86opsize = 8;
    printSrcIdx(mi, op, o);
}

pub(crate) fn printDstIdx8(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("byte ptr ");
    mi.x86opsize = 1;
    printDstIdx(mi, op, o);
}

pub(crate) fn printDstIdx16(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("word ptr ");
    mi.x86opsize = 2;
    printDstIdx(mi, op, o);
}

pub(crate) fn printDstIdx32(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("dword ptr ");
    mi.x86opsize = 4;
    printDstIdx(mi, op, o);
}

pub(crate) fn printDstIdx64(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("qword ptr ");
    mi.x86opsize = 8;
    printDstIdx(mi, op, o);
}

fn printMemOffset(mi: &mut MCInst, op: usize, o: &mut SStream) {
    let disp_spec = *mi.op(op);
    let seg = mi.op(op + 1).reg();
    mi.detail_push(true, 0, 0);
    if seg != 0 {
        _printOperand(mi, op + 1, o);
        o.concat0(":");
    }
    o.concat0("[");
    if disp_spec.is_imm() {
        let imm = disp_spec.imm();
        if let Some(last) = mi.detail_last() {
            last.value = imm;
        }
        if imm < 0 {
            printImm(mi, o, (ARCH_MASKS[mi.mode as usize] & imm as u64) as i64, true);
        } else {
            printImm(mi, o, imm, true);
        }
    }
    o.concat0("]");
    if mi.op1_size == 0 {
        mi.op1_size = mi.x86opsize;
    }
}

pub(crate) fn printU8Imm(mi: &mut MCInst, op: usize, o: &mut SStream) {
    let val = (mi.op(op).imm() & 0xff) as u8;
    printImm(mi, o, val as i64, true);
    mi.detail_push(false, val as i64, 0);
}

pub(crate) fn printMemOffs8(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("byte ptr ");
    mi.x86opsize = 1;
    printMemOffset(mi, op, o);
}

pub(crate) fn printMemOffs16(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("word ptr ");
    mi.x86opsize = 2;
    printMemOffset(mi, op, o);
}

pub(crate) fn printMemOffs32(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("dword ptr ");
    mi.x86opsize = 4;
    printMemOffset(mi, op, o);
}

pub(crate) fn printMemOffs64(mi: &mut MCInst, op: usize, o: &mut SStream) {
    o.concat0("qword ptr ");
    mi.x86opsize = 8;
    printMemOffset(mi, op, o);
}

/// `X86_Intel_printInst`
pub(crate) fn X86_Intel_printInst(mi: &mut MCInst, o: &mut SStream) {
    X86_lockrep(mi, o);
    print_instruction(mi, o);
}

pub(crate) fn printPCRelImm(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let op = *mi.op(op_no);
    if op.is_imm() {
        let mut imm = op.imm().wrapping_add(mi.insn_size as i64).wrapping_add(mi.address as i64);
        if mi.mode != CS_MODE_64 {
            imm &= 0xffffffff;
        }
        printImm(mi, o, imm, true);
        mi.detail_push(false, imm, 0);
        if mi.op1_size == 0 {
            mi.op1_size = mi.imm_size;
        }
    }
}

pub(crate) fn printOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let op = *mi.op(op_no);
    if op.is_reg() {
        let reg = op.reg();
        printRegName(o, reg);
        if mi.doing_mem {
            if let Some(last) = mi.detail_last() {
                last.base = reg;
            }
        } else {
            mi.detail_push_reg();
        }
        if mi.op1_size == 0 {
            mi.op1_size = regsize(mi, X86_register_map(reg));
        }
    } else if op.is_imm() {
        let mut imm = op.imm();
        let (mut opsize, _) = X86_immediate_size(mi.opcode);
        if opsize == 1 {
            imm &= 0xff;
        }
        match mi.insn_id as u16 {
            X86_INS_MOVABS | X86_INS_MOV => printImm(mi, o, imm, true),
            X86_INS_IN | X86_INS_OUT | X86_INS_INT => {
                imm &= 0xff;
                printImm(mi, o, imm, true);
            }
            X86_INS_LCALL | X86_INS_LJMP | X86_INS_JMP => {
                if op_no == 1 {
                    imm &= 0xffff;
                    opsize = 2;
                } else {
                    opsize = 4;
                }
                let _ = opsize;
                printImm(mi, o, imm, true);
            }
            X86_INS_AND | X86_INS_OR | X86_INS_XOR => {
                if (0..=HEX_THRESHOLD).contains(&imm) {
                    printImm(mi, o, imm, true);
                } else {
                    let k = if opsize != 0 { opsize } else { mi.imm_size } as usize;
                    imm = (ARCH_MASKS[k] & imm as u64) as i64;
                    printImm(mi, o, imm, true);
                }
            }
            X86_INS_RET | X86_INS_RETF => {
                if (0..=HEX_THRESHOLD).contains(&imm) {
                    printImm(mi, o, imm, true);
                } else {
                    imm &= 0xffff;
                    printImm(mi, o, imm, true);
                }
            }
            _ => printImm(mi, o, imm, false),
        }
        if mi.doing_mem {
            if let Some(last) = mi.detail_last() {
                last.value = imm;
            }
        } else {
            mi.detail_push(false, imm, 0);
        }
    }
}

/// `set_mem_access`: only effective with detail.
fn set_mem_access(mi: &mut MCInst, status: bool) {
    if mi.detail.is_some() {
        mi.doing_mem = status;
    }
}

/// `getRegisterName`, for the detail of `smda`.
pub(crate) fn register_name(reg: u32) -> &'static str {
    getRegisterName(reg)
}

pub(crate) fn printanymem(mi: &mut MCInst, op: usize, o: &mut SStream) {
    match mi.opcode as u16 {
        X86_LEA16r => mi.x86opsize = 2,
        X86_LEA32r | X86_LEA64_32r => mi.x86opsize = 4,
        X86_LEA64r => mi.x86opsize = 8,
        X86_BNDCL32rm | X86_BNDCN32rm | X86_BNDCU32rm | X86_BNDSTXmr | X86_BNDLDXrm | X86_BNDCL64rm
        | X86_BNDCN64rm | X86_BNDCU64rm => mi.x86opsize = 16,
        _ => {}
    }
    printMemReference(mi, op, o);
}

const SSE_AVX_CC: [&str; 32] = [
    "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "eq_uq", "nge", "ngt", "false", "neq_oq", "ge", "gt",
    "true", "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq", "nle_uq", "ord_s", "eq_us", "nge_uq",
    "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq", "true_us",
];

pub(crate) fn printSSEAVXCC(mi: &mut MCInst, op: usize, o: &mut SStream) {
    let imm = (mi.op(op).imm() & 0x1f) as u8;
    o.concat0(SSE_AVX_CC[imm as usize]);
    mi.popcode_adjust = imm + 1;
}

pub(crate) fn printXOPCC(mi: &mut MCInst, op: usize, o: &mut SStream) {
    let imm = mi.op(op).imm();
    // default falls through to case 0 in the C code
    let s = match imm {
        1 => "le",
        2 => "gt",
        3 => "ge",
        4 => "eq",
        5 => "neq",
        6 => "false",
        7 => "true",
        _ => "lt",
    };
    o.concat0(s);
}

pub(crate) fn printRoundingControl(mi: &mut MCInst, op: usize, o: &mut SStream) {
    let imm = mi.op(op).imm() & 0x3;
    o.concat0(match imm {
        0 => "{rn-sae}",
        1 => "{rd-sae}",
        2 => "{ru-sae}",
        _ => "{rz-sae}",
    });
}

/// `op_addReg`
pub(crate) fn op_addReg(mi: &mut MCInst, reg: u16) {
    mi.detail_push_reg();
    if mi.op1_size == 0 {
        mi.op1_size = regsize(mi, reg);
    }
}

/// `op_addImm`
pub(crate) fn op_addImm(mi: &mut MCInst, v: i32) {
    mi.detail_push(false, v as i64, 0);
    if mi.op1_size == 0 {
        mi.op1_size = mi.imm_size;
    }
}

fn mapid(opcode: u32) -> Option<u16> {
    super::find_insn_h(opcode).map(|i| INSN_MAPID[i])
}

fn valid_repne(opcode: u32) -> bool {
    let Some(id) = mapid(opcode) else { return false };
    match id {
        X86_INS_CMPSB | X86_INS_CMPSS | X86_INS_CMPSW | X86_INS_CMPSQ | X86_INS_SCASB | X86_INS_SCASW
        | X86_INS_SCASQ | X86_INS_MOVSB | X86_INS_MOVSS | X86_INS_MOVSW | X86_INS_MOVSQ | X86_INS_LODSB
        | X86_INS_LODSW | X86_INS_LODSD | X86_INS_LODSQ | X86_INS_STOSB | X86_INS_STOSW | X86_INS_STOSD
        | X86_INS_STOSQ | X86_INS_INSB | X86_INS_INSW | X86_INS_INSD | X86_INS_OUTSB | X86_INS_OUTSW
        | X86_INS_OUTSD => true,
        X86_INS_MOVSD => opcode == X86_MOVSW as u32,
        X86_INS_CMPSD => opcode == X86_CMPSL as u32,
        X86_INS_SCASD => opcode == X86_SCASL as u32,
        _ => false,
    }
}

fn valid_bnd(opcode: u32) -> bool {
    let Some(id) = mapid(opcode) else { return false };
    matches!(
        id,
        X86_INS_JAE
            | X86_INS_JA
            | X86_INS_JBE
            | X86_INS_JB
            | X86_INS_JCXZ
            | X86_INS_JECXZ
            | X86_INS_JE
            | X86_INS_JGE
            | X86_INS_JG
            | X86_INS_JLE
            | X86_INS_JL
            | X86_INS_JMP
            | X86_INS_JNE
            | X86_INS_JNO
            | X86_INS_JNP
            | X86_INS_JNS
            | X86_INS_JO
            | X86_INS_JP
            | X86_INS_JRCXZ
            | X86_INS_JS
            | X86_INS_CALL
            | X86_INS_RET
            | X86_INS_RETF
            | X86_INS_RETFQ
    )
}

fn xchg_mem(opcode: u32) -> bool {
    matches!(opcode as u16, X86_XCHG8rm | X86_XCHG16rm | X86_XCHG32rm | X86_XCHG64rm)
}

fn valid_rep(opcode: u32) -> bool {
    let Some(id) = mapid(opcode) else { return false };
    match id {
        X86_INS_MOVSB | X86_INS_MOVSW | X86_INS_MOVSQ | X86_INS_LODSB | X86_INS_LODSW | X86_INS_LODSQ
        | X86_INS_STOSB | X86_INS_STOSW | X86_INS_STOSQ | X86_INS_INSB | X86_INS_INSW | X86_INS_INSD
        | X86_INS_OUTSB | X86_INS_OUTSW | X86_INS_OUTSD => true,
        X86_INS_MOVSD => opcode == X86_MOVSL as u32,
        X86_INS_LODSD => opcode == X86_LODSL as u32,
        X86_INS_STOSD => opcode == X86_STOSL as u32,
        _ => false,
    }
}

fn valid_ret_repz(opcode: u32) -> bool {
    mapid(opcode) == Some(X86_INS_RET)
}

fn valid_repe(opcode: u32) -> bool {
    let Some(id) = mapid(opcode) else { return false };
    match id {
        X86_INS_CMPSB | X86_INS_CMPSW | X86_INS_CMPSQ | X86_INS_SCASB | X86_INS_SCASW | X86_INS_SCASQ => true,
        X86_INS_CMPSD => opcode == X86_CMPSL as u32,
        X86_INS_SCASD => opcode == X86_SCASL as u32,
        _ => false,
    }
}

fn valid_notrack(opcode: u32) -> bool {
    matches!(mapid(opcode), Some(X86_INS_CALL) | Some(X86_INS_JMP))
}

/// `X86_lockrep`
pub(crate) fn X86_lockrep(mi: &mut MCInst, o: &mut SStream) {
    match mi.x86_prefix[0] {
        0xf0 => {
            if mi.xacquire_release == 0xf2 {
                o.concat("xacquire|lock|");
            } else if mi.xacquire_release == 0xf3 {
                o.concat("xrelease|lock|");
            } else {
                o.concat("lock|");
            }
        }
        0xf2 => {
            let opcode = mi.opcode;
            if xchg_mem(opcode) && mi.xacquire_release != 0 {
                o.concat("xacquire|");
            } else if valid_repne(opcode) {
                o.concat("repne|");
            } else if valid_bnd(opcode) {
                o.concat("bnd|");
            } else {
                mi.x86_prefix[0] = 0;
            }
        }
        0xf3 => {
            let opcode = mi.opcode;
            if xchg_mem(opcode) && mi.xacquire_release != 0 {
                o.concat("xrelease|");
            } else if valid_rep(opcode) {
                o.concat("rep|");
            } else if valid_repe(opcode) {
                o.concat("repe|");
            } else if valid_ret_repz(opcode) {
                o.concat("repz|");
            } else {
                mi.x86_prefix[0] = 0;
            }
        }
        _ => {}
    }
    if mi.x86_prefix[1] == 0x3e && valid_notrack(mi.opcode) {
        o.concat("notrack|");
    }
}
