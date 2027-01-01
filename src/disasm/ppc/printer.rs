//! Port of capstone 5.0.9 `arch/PowerPC/PPCInstPrinter.c` (text output only, default syntax,
//! no detail).
#![allow(non_snake_case)]

use super::asmwriter::{alias_asm_string, print_instruction, REG_NAMES};
use super::consts::*;
use crate::disasm::mcinst::{print_int32, print_uint32, print_uint64, HEX_THRESHOLD};
pub(crate) use super::regclass_contains;
pub(crate) use crate::disasm::mcinst::{MCInst, SStream};

const CS_MODE_BOOKE: u32 = 1 << 6;

fn getRegisterName(reg: u32) -> &'static str {
    if reg == 0 {
        return "";
    }
    REG_NAMES.get(reg as usize - 1).copied().unwrap_or("")
}

fn sign_extend32(x: u32, b: u32) -> i32 {
    ((x << (32 - b)) as i32) >> (32 - b)
}

fn sign_extend64(x: u64, b: u32) -> i64 {
    ((x << (64 - b)) as i64) >> (64 - b)
}

fn set_imm(mi: &mut MCInst, op: usize, v: i64) {
    mi.operands[op].val = v as u64;
}

fn get_bi_cr_cond(bi: i64) -> i64 {
    (bi - PPC_CR0EQ as i64) >> 3
}

fn get_bi_cr(bi: i64) -> i64 {
    ((bi - PPC_CR0EQ as i64) & 7) + PPC_CR0 as i64
}

/// The rendering loop of printAliasBcc (same as the one of MIPS: tab after the mnemonic).
fn render_tab_alias(mi: &mut MCInst, asm: &[u8], o: &mut SStream) {
    let split = asm.iter().position(|&c| c == b' ' || c == b'\t');
    let (mnem, ops) = match split {
        Some(k) => (&asm[..k], &asm[k + 1..]),
        None => (asm, &asm[asm.len()..]),
    };
    o.concat0(&String::from_utf8_lossy(mnem));
    if !ops.is_empty() {
        o.concat0("\t");
        let mut k = 0;
        while k < ops.len() {
            let c = ops[k];
            if c == b'$' {
                k += 1;
                if ops.get(k) == Some(&0xff) {
                    let op_idx = ops.get(k + 1).copied().unwrap_or(0) as usize;
                    let method = ops.get(k + 2).copied().unwrap_or(0) as usize;
                    k += 2;
                    printCustomAliasOperand(mi, op_idx.wrapping_sub(1), method.wrapping_sub(1), o);
                } else if let Some(&n) = ops.get(k) {
                    printOperand(mi, (n as usize).wrapping_sub(1), o);
                }
            } else {
                o.concat1(c);
            }
            k += 1;
        }
    }
}

/// `printAliasBcc`
fn print_alias_bcc(mi: &mut MCInst, o: &mut SStream) -> bool {
    let op_code: &str = match mi.opcode {
        PPC_gBC => "b%s",
        PPC_gBCA => "b%sa",
        PPC_gBCCTR => "b%sctr",
        PPC_gBCCTRL => "b%sctrl",
        PPC_gBCL => "b%sl",
        PPC_gBCLA => "b%sla",
        PPC_gBCLR => "b%slr",
        PPC_gBCLRL => "b%slrl",
        _ => return false,
    };
    let fmt = |s: &str| op_code.replacen("%s", s, 1);
    let mut ss = String::new();
    let mut dec_ctr = false;
    let mut need_comma = false;
    let n = mi.num_operands();
    let op0 = *mi.op(0);
    let imm0 = op0.imm();
    let crbit1 = || mi.op(1).is_reg() && regclass_contains(PPC_CRBITRCRegClassID, mi.op(1).reg());

    if n == 3 && op0.is_imm() && (0..=1).contains(&imm0) {
        ss.push_str(&fmt("dnzf"));
        dec_ctr = true;
    }
    if n == 3 && op0.is_imm() && (2..=3).contains(&imm0) {
        ss.push_str(&fmt("dzf"));
        dec_ctr = true;
    }
    if n == 3 && op0.is_imm() && (4..=7).contains(&imm0) && crbit1() {
        let cr = get_bi_cr_cond(mi.op(1).reg() as i64);
        match cr {
            0 => ss.push_str(&fmt("ne")),
            1 => ss.push_str(&fmt("le")),
            2 => ss.push_str(&fmt("ge")),
            3 => ss.push_str(&fmt("ns")),
            _ => {}
        }
        if imm0 == 6 {
            ss.push('-');
        }
        if imm0 == 7 {
            ss.push('+');
        }
        dec_ctr = false;
    }
    if n == 3 && op0.is_imm() && (8..=9).contains(&imm0) {
        ss.push_str(&fmt("dnzt"));
        dec_ctr = true;
    }
    if n == 3 && op0.is_imm() && (10..=11).contains(&imm0) {
        ss.push_str(&fmt("dzt"));
        dec_ctr = true;
    }
    if n == 3 && op0.is_imm() && (12..=15).contains(&imm0) && crbit1() {
        let cr = get_bi_cr_cond(mi.op(1).reg() as i64);
        match cr {
            0 => ss.push_str(&fmt("eq")),
            1 => ss.push_str(&fmt("gt")),
            2 => ss.push_str(&fmt("lt")),
            3 => ss.push_str(&fmt("so")),
            _ => {}
        }
        if imm0 == 14 {
            ss.push('-');
        }
        if imm0 == 15 {
            ss.push('+');
        }
        dec_ctr = false;
    }
    if n == 3 && op0.is_imm() && (imm0 & 0x12) == 16 {
        ss.push_str(&fmt("dnz"));
        if imm0 == 24 {
            ss.push('-');
        }
        if imm0 == 25 {
            ss.push('+');
        }
        need_comma = false;
    }
    if n == 3 && op0.is_imm() && (imm0 & 0x12) == 18 {
        ss.push_str(&fmt("dz"));
        if imm0 == 26 {
            ss.push('-');
        }
        if imm0 == 27 {
            ss.push('+');
        }
        need_comma = false;
    }
    if crbit1() && op0.is_imm() && imm0 < 16 {
        let cr = get_bi_cr(mi.op(1).reg() as i64);
        if dec_ctr {
            need_comma = true;
            ss.push(' ');
            if cr > PPC_CR0 as i64 {
                ss.push_str(&format!("4*cr{}+", cr - PPC_CR0 as i64));
            }
            let cd = get_bi_cr_cond(mi.op(1).reg() as i64);
            match cd {
                0 => ss.push_str("eq"),
                1 => ss.push_str("gt"),
                2 => ss.push_str("lt"),
                3 => ss.push_str("so"),
                _ => {}
            }
        } else if cr > PPC_CR0 as i64 {
            need_comma = true;
            ss.push_str(&format!(" cr{}", cr - PPC_CR0 as i64));
        }
    }
    if mi.op(2).is_imm() && mi.op(2).imm() != 0 {
        if need_comma {
            ss.push(',');
        }
        ss.push_str(" $\u{ff}\u{03}\u{01}");
    }
    // the SStream buffer is 512 bytes; the text stays far below that
    let bytes: Vec<u8> = ss.chars().map(|c| c as u32 as u8).collect();
    render_tab_alias(mi, &bytes, o);
    true
}

/// The rendering loop of the generated printAliasInstr (a space after the mnemonic).
fn print_alias_instr(mi: &mut MCInst, o: &mut SStream) -> bool {
    let Some(asm) = alias_asm_string(mi) else { return false };
    let mut i = 0;
    while i < asm.len() && asm[i] != b' ' && asm[i] != b'\t' && asm[i] != b'$' {
        i += 1;
    }
    o.concat0(&String::from_utf8_lossy(&asm[..i]));
    if i < asm.len() {
        if asm[i] == b' ' || asm[i] == b'\t' {
            o.concat0(" ");
            i += 1;
        }
        loop {
            if i < asm.len() && asm[i] == b'$' {
                i += 1;
                if asm.get(i) == Some(&0xff) {
                    i += 1;
                    let op_idx = (asm.get(i).copied().unwrap_or(0) as usize).wrapping_sub(1);
                    i += 1;
                    let method = (asm.get(i).copied().unwrap_or(0) as usize).wrapping_sub(1);
                    i += 1;
                    printCustomAliasOperand(mi, op_idx, method, o);
                } else {
                    let n = (asm.get(i).copied().unwrap_or(0) as usize).wrapping_sub(1);
                    i += 1;
                    printOperand(mi, n, o);
                }
            } else if i < asm.len() {
                o.concat1(asm[i]);
                i += 1;
            }
            if i >= asm.len() {
                break;
            }
        }
    }
    true
}

fn printCustomAliasOperand(mi: &mut MCInst, op_idx: usize, method: usize, o: &mut SStream) {
    match method {
        0 => printBranchOperand(mi, op_idx, o),
        1 => printAbsBranchOperand(mi, op_idx, o),
        2 => printS16ImmOperand(mi, op_idx, o),
        3 => printU16ImmOperand(mi, op_idx, o),
        4 => printU6ImmOperand(mi, op_idx, o),
        5 => printU5ImmOperand(mi, op_idx, o),
        _ => {}
    }
}

fn is_boctr_branch(op: u32) -> bool {
    (PPC_BDNZ..=PPC_BDZp).contains(&op)
}

/// `PPC_abs_branch`
fn ppc_abs_branch(id: u32) -> bool {
    matches!(
        id,
        PPC_BA
            | PPC_BCCA
            | PPC_BCCLA
            | PPC_BDNZA
            | PPC_BDNZAm
            | PPC_BDNZAp
            | PPC_BDNZLA
            | PPC_BDNZLAm
            | PPC_BDNZLAp
            | PPC_BDZA
            | PPC_BDZAm
            | PPC_BDZAp
            | PPC_BDZLAm
            | PPC_BDZLAp
            | PPC_BLA
            | PPC_gBCA
            | PPC_gBCLA
            | PPC_BDZLA
    )
}

fn concat_uhex_or_dec(o: &mut SStream, prefix: &str, v: u32, suffix: &str) {
    if v as i64 > HEX_THRESHOLD {
        o.concat(&format!("{}0x{:x}{}", prefix, v, suffix));
    } else {
        o.concat(&format!("{}{}{}", prefix, v, suffix));
    }
}

/// `PPC_printInst`
pub(crate) fn PPC_printInst(mi: &mut MCInst, o: &mut SStream) {
    let opcode = mi.opcode;

    if opcode == PPC_RLWINM {
        let mut sh = mi.op(2).imm() as u8;
        let mb = mi.op(3).imm() as u8;
        let me = mi.op(4).imm() as u8;
        let mut subst = false;
        if sh <= 31 && mb == 0 && me as i32 == 31 - sh as i32 {
            o.concat0("slwi\t");
            subst = true;
        }
        if sh <= 31 && mb as i32 == 32 - sh as i32 && me == 31 {
            o.concat0("srwi\t");
            subst = true;
            sh = 32u8.wrapping_sub(sh);
        }
        if subst {
            printOperand(mi, 0, o);
            o.concat0(", ");
            printOperand(mi, 1, o);
            concat_uhex_or_dec(o, ", ", sh as u32, "");
            return;
        }
    }

    if (opcode == PPC_OR || opcode == PPC_OR8) && mi.op(1).reg() == mi.op(2).reg() {
        o.concat0("mr\t");
        printOperand(mi, 0, o);
        o.concat0(", ");
        printOperand(mi, 1, o);
        return;
    }

    if opcode == PPC_RLDICR || opcode == PPC_RLDICR_32 {
        let sh = mi.op(2).imm() as u8;
        let me = mi.op(3).imm() as u8;
        if 63 - sh as i32 == me as i32 {
            o.concat0("sldi\t");
            printOperand(mi, 0, o);
            o.concat0(", ");
            printOperand(mi, 1, o);
            concat_uhex_or_dec(o, ", ", sh as u32, "");
            return;
        }
    }

    if opcode == PPC_DCBT || opcode == PPC_DCBTST {
        let th = mi.op(0).imm() as u8;
        o.concat0("dcbt");
        if opcode == PPC_DCBTST {
            o.concat0("st");
        }
        if th == 16 {
            o.concat0("t");
        }
        o.concat0("\t");
        if mi.mode & CS_MODE_BOOKE != 0 && th != 0 && th != 16 {
            concat_uhex_or_dec(o, "", th as u32, ", ");
        }
        printOperand(mi, 1, o);
        o.concat0(", ");
        printOperand(mi, 2, o);
        if mi.mode & CS_MODE_BOOKE == 0 && th != 0 && th != 16 {
            concat_uhex_or_dec(o, ", ", th as u32, "");
        }
        return;
    }

    if opcode == PPC_DCBF {
        let l = mi.op(0).imm() as u8;
        if l == 0 || l == 1 || l == 3 {
            o.concat0("dcbf");
            if l == 1 || l == 3 {
                o.concat0("l");
            }
            if l == 3 {
                o.concat0("p");
            }
            o.concat0("\t");
            printOperand(mi, 1, o);
            o.concat0(", ");
            printOperand(mi, 2, o);
            return;
        }
    }

    if opcode == PPC_B || opcode == PPC_BA || opcode == PPC_BL || opcode == PPC_BLA {
        let bd = sign_extend64(mi.op(0).imm() as u64, 24);
        set_imm(mi, 0, bd);
    }
    if opcode == PPC_gBC || opcode == PPC_gBCA || opcode == PPC_gBCL || opcode == PPC_gBCLA {
        let bd = sign_extend64(mi.op(2).imm() as u64, 14);
        set_imm(mi, 2, bd);
    }
    if is_boctr_branch(mi.opcode) && mi.op(0).is_imm() {
        let bd = sign_extend64(mi.op(0).imm() as u64, 14);
        set_imm(mi, 0, bd);
    }

    if print_alias_bcc(mi, o) {
        return;
    }
    if print_alias_instr(mi, o) {
        return;
    }
    print_instruction(mi, o);
}

pub(crate) fn printPredicateOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream, modifier: &str) {
    let code = mi.op(op_no).imm() as u32;
    // PPCInstPrinter.c writes `MI->flat_insn->detail->ppc.bc` here even when detail is off;
    // capstone dereferences a NULL pointer at this point (unreachable from the decoder).
    if modifier == "cc" {
        let s = match code {
            12 | 14 | 15 => "lt",
            36 | 38 | 39 => "le",
            76 | 78 | 79 => "eq",
            4 | 6 | 7 => "ge",
            44 | 46 | 47 => "gt",
            68 | 70 | 71 => "ne",
            108 | 110 | 111 => "un",
            100 | 102 | 103 => "nu",
            1024 | 1025 => "invalid-predicate",
            _ => "lt",
        };
        o.concat0(s);
        return;
    }
    if modifier == "pm" {
        match code {
            12 | 36 | 76 | 4 | 44 | 68 | 108 | 100 => {}
            14 | 38 | 78 | 6 | 46 | 70 | 110 | 102 => o.concat0("-"),
            15 | 39 | 79 | 7 | 47 | 71 | 111 | 103 => o.concat0("+"),
            1024 | 1025 => o.concat0("invalid-predicate"),
            _ => {}
        }
        return;
    }
    printOperand(mi, op_no + 1, o);
}

pub(crate) fn printATBitsAsHint(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let code = mi.op(op_no).imm() as u32;
    if code == 2 {
        o.concat0("-");
    } else if code == 3 {
        o.concat0("+");
    }
}

fn print_uimm(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let v = mi.op(op_no).imm() as u32;
    print_uint32(o, v);
}

pub(crate) fn printU1ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}
pub(crate) fn printU2ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}
pub(crate) fn printU3ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}
pub(crate) fn printU4ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}
pub(crate) fn printU5ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}
pub(crate) fn printU6ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}
pub(crate) fn printU7ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}
pub(crate) fn printU8ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}
pub(crate) fn printU10ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    print_uimm(mi, op_no, o)
}

pub(crate) fn printS5ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let v = mi.op(op_no).imm() as i32;
    print_int32(o, sign_extend32(v as u32, 5));
}

pub(crate) fn printU12ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let v = mi.op(op_no).imm() as u16;
    print_uint32(o, v as u32);
}

pub(crate) fn printS12ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    if mi.op(op_no).is_imm() {
        let imm = mi.op(op_no).imm() as i32;
        print_int32(o, sign_extend32(imm as u32, 12));
    } else {
        printOperand(mi, op_no, o);
    }
}

pub(crate) fn printS16ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    if mi.op(op_no).is_imm() {
        let imm = mi.op(op_no).imm() as i16;
        print_int32(o, imm as i32);
    } else {
        printOperand(mi, op_no, o);
    }
}

pub(crate) fn printU16ImmOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    if mi.op(op_no).is_imm() {
        let imm = mi.op(op_no).imm() as u16;
        print_uint32(o, imm as u32);
    } else {
        printOperand(mi, op_no, o);
    }
}

pub(crate) fn printBranchOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    if !mi.op(op_no).is_imm() {
        printOperand(mi, op_no, o);
        return;
    }
    printAbsBranchOperand(mi, op_no, o);
}

pub(crate) fn printAbsBranchOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    if !mi.op(op_no).is_imm() {
        printOperand(mi, op_no, o);
        return;
    }
    let mut imm = sign_extend32(mi.op(op_no).imm().wrapping_mul(4) as u32, 32) as i64;
    if !ppc_abs_branch(mi.opcode) {
        imm = imm.wrapping_add(mi.address as i64);
    }
    print_uint64(o, imm as u64);
}

pub(crate) fn printcrbitm(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let cc = mi.op(op_no).reg();
    let reg_no: u32 = match cc as u16 {
        PPC_CR1 => 1,
        PPC_CR2 => 2,
        PPC_CR3 => 3,
        PPC_CR4 => 4,
        PPC_CR5 => 5,
        PPC_CR6 => 6,
        PPC_CR7 => 7,
        _ => 0,
    };
    print_uint32(o, 0x80 >> reg_no);
}

pub(crate) fn printMemRegImm(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    printS16ImmOperand(mi, op_no, o);
    o.concat0("(");
    if mi.op(op_no + 1).reg() == PPC_R0 as u32 {
        o.concat0("0");
    } else {
        printOperand(mi, op_no + 1, o);
    }
    o.concat0(")");
}

pub(crate) fn printPSMemRegImm(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    printS12ImmOperand(mi, op_no, o);
    o.concat0("(");
    printOperand(mi, op_no + 1, o);
    o.concat0(")");
}

pub(crate) fn printMemRegReg(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    if mi.op(op_no).reg() == PPC_R0 as u32 {
        o.concat0("0");
    } else {
        printOperand(mi, op_no, o);
    }
    o.concat0(", ");
    printOperand(mi, op_no + 1, o);
}

pub(crate) fn printTLSCall(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    o.concat0("(");
    printOperand(mi, op_no + 1, o);
    o.concat0(")");
}

pub(crate) fn printOperand(mi: &mut MCInst, op_no: usize, o: &mut SStream) {
    let Some(op) = mi.operands.get(op_no).copied() else { return };
    if op.is_reg() {
        o.concat0(getRegisterName(op.reg()));
        return;
    }
    if op.is_imm() {
        print_int32(o, op.imm() as i32);
    }
}
