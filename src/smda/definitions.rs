//! `smda/intel/definitions.py` and the control flow group of `IntelInstructionEscaper`.

pub(crate) const CJMP_INS: &[&str] = &[
    "je", "jne", "js", "jns", "jp", "jnp", "jo", "jno", "jl", "jle", "jg", "jge", "jb", "jbe", "ja", "jae", "jcxz",
    "jecxz", "jrcxz",
];
pub(crate) const LOOP_INS: &[&str] = &["loop", "loopne", "loope"];
pub(crate) const JMP_INS: &[&str] = &["jmp", "ljmp"];
pub(crate) const CALL_INS: &[&str] = &["call", "lcall"];
pub(crate) const RET_INS: &[&str] = &["ret", "retn", "retf", "iret"];
pub(crate) const END_INS: &[&str] = &["ret", "retn", "retf", "iret", "int3", "hlt"];
pub(crate) const REGS_32BIT: &[&str] = &["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"];
pub(crate) const REGS_64BIT: &[&str] = &[
    "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi", "rip", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];

pub(crate) const DEFAULT_PROLOGUES: &[&[u8]] =
    &[b"\x8B\xFF\x55\x8B\xEC", b"\x89\xFF\x55\x8B\xEC", b"\x55\x8B\xEC", b"\x55\x89\xE5"];

/// `COMMON_PROLOGUES[str(length)][bitness].get(sequence)`.
pub(crate) fn common_prologue(length: usize, bitness: u32, sequence: &[u8]) -> Option<i64> {
    match (length, bitness) {
        (5, 32) => match sequence {
            b"\x8B\xFF\x55\x8B\xEC" | b"\x89\xFF\x55\x8B\xEC" => Some(50),
            _ => None,
        },
        (3, 32) => match sequence {
            b"\x55\x8B\xEC" => Some(50),
            _ => None,
        },
        (1, 32) => {
            let [b] = sequence else { return None };
            Some(match b {
                0x55 => 51,
                0x8b => 10,
                0x83 => 7,
                0x53 => 6,
                0x57 | 0x56 => 5,
                0xff => 4,
                0xe9 => 2,
                0xb8 | 0xc3 | 0xa1 | 0x6a | 0x51 | 0x31 | 0xf3 | 0x33 | 0x81 | 0x85 | 0xe8 | 0x8d | 0x68 | 0x80 => 1,
                _ => return None,
            })
        }
        (1, 64) => {
            let [b] = sequence else { return None };
            Some(match b {
                0x55 => 33,
                0x48 => 21,
                0x41 => 15,
                0x53 => 6,
                0xff | 0x40 => 3,
                0xe9 => 2,
                0x50 | 0x8b | 0x4c | 0xc3 | 0x89 | 0xb8 | 0x31 | 0x44 | 0x0f | 0x83 | 0xf3 | 0xf2 | 0x85 | 0x33 | 0x66
                | 0xba | 0x45 | 0x80 | 0xc7 | 0xb0 | 0xbf => 1,
                _ => return None,
            })
        }
        _ => None,
    }
}

const GAP1: &[&[u8]] = &[b"\x90", b"\xCC", b"\x00"];
const GAP2: &[&[u8]] = &[b"\x66\x90", b"\x8b\xc0", b"\x8b\xff", b"\x8d\x00", b"\x86\xc0", b"\x66\x2e"];
const GAP3: &[&[u8]] = &[
    b"\x0f\x1f\x00",
    b"\x8d\x40\x00",
    b"\x8d\x00\x00",
    b"\x8d\x49\x00",
    b"\x8d\x64\x24",
    b"\x8d\x76\x00",
    b"\x66\x66\x90",
];
const GAP4: &[&[u8]] = &[b"\x0f\x1f\x40\x00", b"\x8d\x74\x26\x00", b"\x66\x66\x66\x90"];
const GAP5: &[&[u8]] = &[b"\x0f\x1f\x44\x00\x00", b"\x90\x8d\x74\x26\x00"];
const GAP6: &[&[u8]] = &[b"\x66\x0f\x1f\x44\x00\x00", b"\x8d\xb6\x00\x00\x00\x00"];
const GAP7: &[&[u8]] = &[b"\x0f\x1f\x80\x00\x00\x00\x00", b"\x8d\xb4\x26\x00\x00\x00\x00", b"\x8D\xBC\x27\x00\x00\x00\x00"];
const GAP8: &[&[u8]] = &[b"\x0f\x1f\x84\x00\x00\x00\x00\x00", b"\x90\x8d\xb4\x26\x00\x00\x00\x00"];
const GAP9: &[&[u8]] = &[b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00", b"\x89\xf6\x8d\xbc\x27\x00\x00\x00\x00"];
const GAP10: &[&[u8]] = &[
    b"\x66\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",
    b"\x8d\x76\x00\x8d\xbc\x27\x00\x00\x00\x00",
    b"\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
];
const GAP11: &[&[u8]] = &[
    b"\x66\x66\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",
    b"\x8d\x74\x26\x00\x8d\xbc\x27\x00\x00\x00\x00",
    b"\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
];
const GAP12: &[&[u8]] =
    &[b"\x8d\xb6\x00\x00\x00\x00\x8d\xbf\x00\x00\x00\x00", b"\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00"];
const GAP13: &[&[u8]] = &[
    b"\x8d\xb6\x00\x00\x00\x00\x8d\xbc\x27\x00\x00\x00\x00",
    b"\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
];
const GAP14: &[&[u8]] = &[
    b"\x8d\xb4\x26\x00\x00\x00\x00\x8d\xbc\x27\x00\x00\x00\x00",
    b"\x66\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
];
const GAP15: &[&[u8]] = &[b"\x66\x66\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00"];

/// The largest key of `GAP_SEQUENCES`.
pub(crate) const MAX_GAP: usize = 15;

/// `sequence in GAP_SEQUENCES[len(sequence)]`; `None` where Python raises a `KeyError` (for a
/// length of 0 or above 15).
pub(crate) fn is_gap_sequence(sequence: &[u8]) -> Option<bool> {
    let table = match sequence.len() {
        1 => GAP1,
        2 => GAP2,
        3 => GAP3,
        4 => GAP4,
        5 => GAP5,
        6 => GAP6,
        7 => GAP7,
        8 => GAP8,
        9 => GAP9,
        10 => GAP10,
        11 => GAP11,
        12 => GAP12,
        13 => GAP13,
        14 => GAP14,
        15 => GAP15,
        _ => return None,
    };
    Some(table.iter().any(|g| *g == sequence))
}

/// `COMMON_START_BYTES[bitness]`, used by the bitness heuristic.
pub(crate) fn common_start_byte(bitness: u32, byte: u8) -> f64 {
    match (bitness, byte) {
        (32, 0x55) => 8334.0,
        (32, 0x6a) => 758.0,
        (32, 0x56) => 756.0,
        (32, 0x51) => 312.0,
        (32, 0x8d) => 566.0,
        (32, 0x83) => 558.0,
        (32, 0x53) => 548.0,
        (64, 0x48) => 1341.0,
        (64, 0x40) => 349.0,
        (64, 0x4c) => 59.0,
        (64, 0x33) => 56.0,
        (64, 0x44) => 18.0,
        (64, 0x45) => 17.0,
        (64, 0xe9) => 16.0,
        _ => 0.0,
    }
}

/// `IntelInstructionEscaper._cfg_group`: `getMnemonicGroup(...) == "C"`.
pub(crate) fn is_cfg_mnemonic(mnemonic: &str) -> bool {
    const CFG: &[&str] = &[
        "arpl", "bound", "call", "clc", "cld", "cli", "cmc", "cmova", "cmovae", "cmovb", "cmovbe", "cmove", "cmovge",
        "cmovl", "cmovle", "cmovne", "cmovs", "cmp", "cmps", "cmpsb", "cmpsd", "cmpsw", "iret", "iretd", "iretq", "ja",
        "jae", "jb", "jbe", "jcxz", "je", "jecxz", "jg", "jge", "jl", "jle", "jmp", "jne", "jno", "jnp", "jns", "jo",
        "jp", "jrcxz", "js", "lcall", "ljmp", "loop", "loope", "loopne", "ret", "retf", "retfq", "retn", "seta",
        "setae", "setb", "setbe", "sete", "setg", "setge", "setl", "setle", "setne", "setno", "setnp", "setns", "seto",
        "setp", "sets", "stc", "std", "sti", "test", "endbr32", "endbr64",
    ];
    let last = mnemonic.split(' ').next_back().unwrap_or("");
    // `escapeMnemonic` checks the arithmetic group first, which shares no name with this one.
    CFG.contains(&last)
}
