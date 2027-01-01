# Defects and quirks of the reference engine (unicorn 2.1.4) found while completing the x86 emulator

These concern the engine that refinery's emulator units use by default (`vstack`, `vcall` with
the unicorn engine), not refinery's own Python code. All reproductions use the unicorn of the
oracle interpreter: `PY="oracle/.venv/Scripts/python.exe -I"` and a small driver like
`temp/emu2/probe/p1.py` (map 0x1000 and 0x10000, write the code, `emu_start`). The Rust port
reproduces each behaviour unless stated otherwise, because the emulator is defined as "what
unicorn does"; where unicorn crashes, the port ends the emulation with `NotImplemented`.

## 1. PCMPESTRI/PCMPESTRM with a length of 0x80000000 crash the process

What happens: the helper computes the explicit lengths with `abs1((int64_t)env->regs[reg])`,
but `abs1` takes an `int`; for a register whose low 32 bits are 0x80000000 the absolute value
stays negative, the length check passes it through, and `pcmpxstrx` loops from `valid - 1`
(which wraps to `INT_MAX`) and reads far outside the registers. The Python process dies with an
access violation (exit code 139 in Git Bash):

    code = 66 0f 3a 61 c1 00   (pcmpestri xmm0, xmm1, 0), EDX = 0x80000000 (or EAX)

Where: `qemu/target/i386/ops_sse.h:1977-1996` (`pcmp_elen`) and `:442` (`abs1`).

What should happen: the lengths saturate at 16 (8 for words), as on hardware.

Rust: deviates where unicorn crashes: `src/emulator/x86/sse4.rs` returns `NotImplemented`
("pcmpestri/pcmpestrm with a length of 0x80000000"). The vector generator avoids this length.

## 2. RDRAND and RDSEED always return 0x1E27_0000_0026 in the Windows build

What happens: `qemu_guest_getrandom` of the MSVC build (`qemu/util/guest-random.c:47-66`) calls
`srand(0)` on every request because `initialized` is never set, then fills the buffer with two
`rand()` values. The MSVC runtime's first two `rand()` values after `srand(0)` are 0x26 and
0x1E27, so every RDRAND/RDSEED of any size returns (parts of) 0x00001E2700000026 with CF=1:

    48 0f c7 f0  (rdrand rax)  -> RAX = 0x1e2700000026, EFLAGS = 0x3
    66 0f c7 f1  (rdrand cx)   -> CX = 0x0026

On Linux builds the value comes from glib and is random.

Rust: matches the Windows build (`RDRAND_VALUE` in `src/emulator/x86/exec_ext.rs`). This is the
deterministic choice for RDRAND: it is what the reference returns on the platform the vectors
were recorded on, and it is reproducible.

## 3. FPREM1 rounds the quotient half away from zero in the Windows build

What happens: QEMU's MSVC compatibility header defines
`static inline double rint(double x) { return floor(x < 0 ? x - 0.5 : x + 0.5); }`
(`qemu/include/qemu/compiler.h:45-48`), which rounds ties away from zero (and is off for large
values) instead of to even. `helper_fprem1` uses it for the quotient, so the remainder and
C0/C1/C3 differ from a correct FPREM1 for ties, e.g. ST0 = 16777217, ST1 = -2:

    reference: ST0 = -1, C1 = 1    (quotient -8388609)
    correct:   ST0 = +1, C1 = 0    (quotient -8388608)

Rust: matches the Windows build (`src/emulator/x86/x87.rs`, `fprem`).

## 4. MXCSR.FZ changes the x87 unit, SSE ignores it, and MXCSR never receives exception flags

What happens: `update_mxcsr_status` sets the flush-to-zero flag of `env->fp_status` (the x87
status) instead of `env->sse_status` (`qemu/target/i386/fpu_helper.c:1606-1607`). So with FZ set
an FST m32/m64 of a tiny x87 value stores zero, while SSE arithmetic still produces denormals.
No SSE helper copies the softfloat exception flags into MXCSR, so STMXCSR never shows them; the
x87 status word only ever receives ZE (from `helper_fdiv`), no other exception flag.

Rust: matches (`Cpu::set_mxcsr`, `fp_status`, `sse_status` in `src/emulator/x86/state.rs`).

## 5. BEXTR and BZHI clamp lengths and indices to 31/63 instead of 32/64

What happens: for BEXTR the length field is limited to `bound` = 31 (63 with REX.W) and the mask
is `(1 << len) - 1`, so a length of 32 or more extracts only 31 bits; BZHI clamps the index to
the same bound, so an index of 32 or more keeps only the low 31 bits
(`qemu/target/i386/translate.c:4142-4157`, `:4175-4186`):

    c4 e2 78 f7 c1 (bextr eax, ecx, eax), EAX = 0x2000, ECX = 0xffffffff -> EAX = 0x7fffffff

Rust: matches (`src/emulator/x86/sse4.rs`, `bmi`).

## 6. 32 bit BMI operations see the whole 64 bit source register

What happens: `gen_ldst_modrm` moves the whole register into `T0` whatever the operand size
(`gen_op_mov_v_reg`), and BEXTR and PDEP use `T0` without truncating it, so for a 32 bit
operation with a register operand the high half of the 64 bit register reaches the result:
PDEP with a 32 bit mask register whose upper half is set deposits bits above bit 31; BEXTR
shifts upper bits into the extracted field.

Rust: matches (`src/emulator/x86/sse4.rs`, `bmi`).

## 7. VEX in 32 bit mode reaches R8 to R15

What happens: the translator keeps all four bits of VEX.vvvv and the inverted VEX.B in 32 bit
mode (`translate.c:4966-4988`), so a three byte VEX prefix selects the registers R8-R15, which
exist in the CPU state of the x86_64 build but are invisible in 32 bit mode; MULX can write them
and ANDN can read them back into a visible register.

Rust: matches (the decoder keeps all bits; `Cpu::regs` has 16 entries in both modes).

## 8. MMX registers 8 to 15 of SSSE3 instructions with REX.R address other CPU state

What happens: `gen_sse` indexes `fpregs[reg]` with REX.R for the MMX forms of 0F 38 and 0F 3A
(`translate.c:4027`, `:4569`). Registers 8 to 15 lie beyond the eight x87 registers: 8 holds
FPOP, FPCS, FPDS and padding, 9 is FPDP, 10 the significand of `ft0`, 11 the bytes of
`mmx_status`, 12 MXCSR and padding (written without updating the SSE rounding mode), 13 the
high half of XMM0, 14 and 15 AVX state of register 0:

    44 0f 3a 0f 26 00  (palignr mm12, [rsi], 0)  -> MXCSR = the low 32 bits at [rsi]

Rust: matches (`mmx_ext` / `set_mmx_ext` in `src/emulator/x86/sse4.rs`).

## 9. Data breakpoints of DR7 have no effect; ICEBP is an invalid instruction

What happens: enabling a data breakpoint (type 1 or 3) in DR7 inserts a QEMU watchpoint, which
unicorn never triggers; instruction breakpoints do raise #DB (UC_ERR_EXCEPTION, with DR6
updated, before the code hook). ICEBP (F1) ends with UC_ERR_INSN_INVALID and the unpatched
code hook size, like an unknown opcode.

Rust: matches (`breakpoint_at` in `src/emulator/uc.rs`; `0xf1` in `exec.rs`).

## 10. Group 17 (BLSR/BLSMSK/BLSI) writes CC_SRC before it rejects the reg field

What happens: for VEX 0F 38 F3 with a reg field other than 1-3 the translator loads the operand
and moves it into CC_SRC before `goto unknown_op`; since the code hook left CC_OP_EFLAGS, EFLAGS
after the #UD is the raw operand (for example 0x10fa3, with bits that are not flags).

Rust: matches (`bmi` in `src/emulator/x86/sse4.rs`).

## 11. The transcendental x87 instructions depend on the host C library

What happens: F2XM1, FYL2X, FYL2XP1, FPTAN, FPATAN, FSIN, FCOS, FSINCOS, FPREM and FPREM1 convert
to double and call `pow`, `log`, `tan`, `atan2`, `sin`, `cos`, `floor`, `ceil` of the host
(`fpu_helper.c:716-990`); the results differ between platforms and C libraries.

Rust: calls the same functions of the platform's C library (the Universal CRT on Windows), so
the results match the reference on Windows; the vectors of these instructions pass there and may
fail on other platforms.
