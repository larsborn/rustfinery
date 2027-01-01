//! Port of capstone 5.0.9 `arch/Mips/MipsInstPrinter.c` (text output only, no detail).

use super::asmwriter::{alias_asm_string, print_instruction, REG_NAMES};
use super::consts::*;
use crate::disasm::mcinst::{print_int64, HEX_THRESHOLD};
pub(crate) use super::regclass_contains;
pub(crate) use crate::disasm::mcinst::{MCInst, SStream};

fn get_register_name(reg: u32) -> &'static str {
    if reg == 0 {
        return "";
    }
    REG_NAMES.get(reg as usize - 1).copied().unwrap_or("")
}

fn print_reg_name(o: &mut SStream, reg: u32) {
    o.concat(&format!("${}", get_register_name(reg)));
}

fn is_reg(mi: &MCInst, op_no: usize, r: u16) -> bool {
    mi.op(op_no).is_reg() && mi.op(op_no).reg() == r as u32
}

/// `MipsFCCToString`
fn mips_fcc_to_string(cc: i64) -> &'static str {
    match cc {
        0 | 16 => "f",
        1 | 17 => "un",
        2 | 18 => "eq",
        3 | 19 => "ueq",
        4 | 20 => "olt",
        5 | 21 => "ult",
        6 | 22 => "ole",
        7 | 23 => "ule",
        8 | 24 => "sf",
        9 | 25 => "ngle",
        10 | 26 => "seq",
        11 | 27 => "ngl",
        12 | 28 => "lt",
        13 | 29 => "nge",
        14 | 30 => "le",
        15 | 31 => "ngt",
        // the C code returns NULL, which SStream_concat0 would dereference
        _ => "",
    }
}

/// `Mips_printInst`
#[allow(non_snake_case)]
pub(crate) fn Mips_printInst(mi: &mut MCInst, o: &mut SStream) {
    match mi.opcode {
        Mips_Save16 | Mips_SaveX16 | Mips_Restore16 | Mips_RestoreX16 => return,
        _ => {}
    }
    if print_alias_instr(mi, o) {
        return;
    }
    if print_alias(mi, o) {
        return;
    }
    print_instruction(mi, o);
}

/// `printAliasInstr`: the generated alias table and its rendering loop.
fn print_alias_instr(mi: &mut MCInst, o: &mut SStream) -> bool {
    let Some(asm) = alias_asm_string(mi) else { return false };
    let split = asm.iter().position(|&c| c == b' ' || c == b'\t');
    let (mnem, ops) = match split {
        Some(k) => (&asm[..k], &asm[k + 1..]),
        None => (asm, &asm[asm.len()..]),
    };
    o.concat0(std::str::from_utf8(mnem).unwrap_or(""));
    if !ops.is_empty() {
        o.concat0("\t");
        let mut k = 0;
        while k < ops.len() {
            let c = ops[k];
            if c == b'$' {
                k += 1;
                if ops.get(k) == Some(&0xff) {
                    // printCustomAliasOperand is empty for MIPS
                    k += 2;
                } else if let Some(&n) = ops.get(k) {
                    printOperand(mi, (n as usize).wrapping_sub(1), o);
                }
            } else {
                o.concat1(c);
            }
            k += 1;
        }
    }
    true
}

fn print_alias1(s: &str, mi: &mut MCInst, op_no: usize, o: &mut SStream) -> bool {
    o.concat(&format!("{}\t", s));
    printOperand(mi, op_no, o);
    true
}

fn print_alias2(s: &str, mi: &mut MCInst, op0: usize, op1: usize, o: &mut SStream) -> bool {
    print_alias1(s, mi, op0, o);
    o.concat0(", ");
    printOperand(mi, op1, o);
    true
}

/// `printAlias`
fn print_alias(mi: &mut MCInst, o: &mut SStream) -> bool {
    match mi.opcode {
        Mips_BEQ | Mips_BEQ_MM => {
            if is_reg(mi, 0, Mips_ZERO) && is_reg(mi, 1, Mips_ZERO) {
                return print_alias1("b", mi, 2, o);
            }
            if is_reg(mi, 1, Mips_ZERO) {
                return print_alias2("beqz", mi, 0, 2, o);
            }
            false
        }
        Mips_BEQ64 => is_reg(mi, 1, Mips_ZERO_64) && print_alias2("beqz", mi, 0, 2, o),
        Mips_BNE => is_reg(mi, 1, Mips_ZERO) && print_alias2("bnez", mi, 0, 2, o),
        Mips_BNE64 => is_reg(mi, 1, Mips_ZERO_64) && print_alias2("bnez", mi, 0, 2, o),
        Mips_BGEZAL => is_reg(mi, 0, Mips_ZERO) && print_alias1("bal", mi, 1, o),
        Mips_BC1T => is_reg(mi, 0, Mips_FCC0) && print_alias1("bc1t", mi, 1, o),
        Mips_BC1F => is_reg(mi, 0, Mips_FCC0) && print_alias1("bc1f", mi, 1, o),
        Mips_JALR => is_reg(mi, 0, Mips_RA) && print_alias1("jalr", mi, 1, o),
        Mips_JALR64 => is_reg(mi, 0, Mips_RA_64) && print_alias1("jalr", mi, 1, o),
        Mips_NOR | Mips_NOR_MM => is_reg(mi, 2, Mips_ZERO) && print_alias2("not", mi, 0, 1, o),
        Mips_NOR64 => is_reg(mi, 2, Mips_ZERO_64) && print_alias2("not", mi, 0, 1, o),
        Mips_OR => is_reg(mi, 2, Mips_ZERO) && print_alias2("move", mi, 0, 1, o),
        _ => false,
    }
}

#[allow(non_snake_case)]
pub(crate) fn printOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    if op_no >= mi.num_operands() {
        return;
    }
    let op = *mi.op(op_no);
    if op.is_reg() {
        print_reg_name(o, op.reg());
    } else if op.is_imm() {
        let imm = op.imm();
        if mi.doing_mem {
            if imm != 0 {
                print_int64(o, imm);
            }
        } else {
            print_int64(o, imm);
        }
    }
}

#[allow(non_snake_case)]
pub(crate) fn printUnsignedImm(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let op = *mi.op(op_no);
    if op.is_imm() {
        print_int64(o, op.imm());
    } else {
        printOperand(mi, op_no, o);
    }
}

#[allow(non_snake_case)]
pub(crate) fn printUnsignedImm8(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let op = *mi.op(op_no);
    if op.is_imm() {
        let imm = op.imm() as u8;
        if imm as i64 > HEX_THRESHOLD {
            o.concat(&format!("0x{:x}", imm));
        } else {
            o.concat(&format!("{}", imm));
        }
    } else {
        printOperand(mi, op_no, o);
    }
}

#[allow(non_snake_case)]
pub(crate) fn printMemOperand(mi: &mut MCInst, op_num: usize, o: &mut SStream) {
    let mut op_num = op_num;
    match mi.opcode {
        Mips_SWM32_MM | Mips_LWM32_MM | Mips_SWM16_MM | Mips_LWM16_MM => {
            op_num = mi.num_operands().wrapping_sub(2);
        }
        _ => {}
    }
    mi.doing_mem = true;
    printOperand(mi, op_num + 1, o);
    o.concat0("(");
    printOperand(mi, op_num, o);
    o.concat0(")");
    mi.doing_mem = false;
}

#[allow(non_snake_case)]
pub(crate) fn printMemOperandEA(mi: &mut MCInst, op_num: usize, o: &mut SStream) {
    printOperand(mi, op_num, o);
    o.concat0(", ");
    printOperand(mi, op_num + 1, o);
}

#[allow(non_snake_case)]
pub(crate) fn printFCCOperand(mi: &mut MCInst, op_num: usize, o: &mut SStream) {
    let cc = mi.op(op_num).imm();
    o.concat0(mips_fcc_to_string(cc));
}

#[allow(non_snake_case)]
pub(crate) fn printRegisterPair(mi: &mut MCInst, op_num: usize, o: &mut SStream) {
    let r = mi.op(op_num).reg();
    print_reg_name(o, r);
}

#[allow(non_snake_case)]
pub(crate) fn printRegisterList(mi: &mut MCInst, op_num: usize, o: &mut SStream) {
    let e = mi.num_operands() as i64 - 2;
    let mut i = op_num as i64;
    while i != e && i < 48 {
        if i != op_num as i64 {
            o.concat0(", ");
        }
        let r = mi.op(i as usize).reg();
        print_reg_name(o, r);
        i += 1;
    }
}
