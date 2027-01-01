//! A re-implementation of the parts of the [unicorn](https://www.unicorn-engine.org) engine 2.1.4
//! that refinery uses, for x86 in 32 and 64 bit mode: memory mapping, register access, and
//! `emu_start` with code, memory and error hooks.
//!
//! Instructions are interpreted, but the engine keeps the observable effects of unicorn's
//! translation blocks: QEMU translates a run of instructions up to a branch at once, so a fetch
//! from unmapped memory anywhere in that run stops the emulation before any instruction of the
//! run executes; a write into the code of the running block restarts the writing instruction
//! (its hooks run twice); and the undefined flags of `bt` depend on the previous flag operation
//! within the block when no code hook is installed.

use super::memory::{MemError, Memory, PAGE_MASK, PAGE_SIZE};
use super::x86::decode::{decode, DecodeError, Fetch, Insn};
use super::x86::exec::{self, Exc, Flow};
use super::x86::flags::CcOp;
use super::x86::state::{Cpu, RF_MASK, TF_MASK};

/// The errors of `uc_emu_start` and the memory API, with the message of unicorn's
/// `uc_strerror` as the Python binding shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UcError {
    ReadUnmapped,
    WriteUnmapped,
    FetchUnmapped,
    InsnInvalid,
    Exception,
    Map,
    Arg,
    NoMem,
    /// An instruction or feature that this port does not implement.
    NotImplemented(String),
}

impl std::fmt::Display for UcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UcError::ReadUnmapped => write!(f, "Invalid memory read (UC_ERR_READ_UNMAPPED)"),
            UcError::WriteUnmapped => write!(f, "Invalid memory write (UC_ERR_WRITE_UNMAPPED)"),
            UcError::FetchUnmapped => write!(f, "Invalid memory fetch (UC_ERR_FETCH_UNMAPPED)"),
            UcError::InsnInvalid => write!(f, "Invalid instruction (UC_ERR_INSN_INVALID)"),
            UcError::Exception => write!(f, "Unhandled CPU exception (UC_ERR_EXCEPTION)"),
            UcError::Map => write!(f, "Invalid memory mapping (UC_ERR_MAP)"),
            UcError::Arg => write!(f, "Invalid argument (UC_ERR_ARG)"),
            UcError::NoMem => write!(f, "No memory available or memory not present (UC_ERR_NOMEM)"),
            UcError::NotImplemented(what) => write!(f, "not implemented in the emulator: {}", what),
        }
    }
}

impl std::error::Error for UcError {}

impl From<MemError> for UcError {
    fn from(e: MemError) -> UcError {
        match e {
            MemError::Arg => UcError::Arg,
            MemError::Map => UcError::Map,
            MemError::NoMem => UcError::NoMem,
            MemError::ReadUnmapped => UcError::ReadUnmapped,
            MemError::WriteUnmapped => UcError::WriteUnmapped,
        }
    }
}

/// The kinds of memory access of unicorn's `uc_mem_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read = 16,
    Write = 17,
    Fetch = 18,
    ReadUnmapped = 19,
    WriteUnmapped = 20,
    FetchUnmapped = 21,
}

/// Which hooks are installed; their presence changes how unicorn translates code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HookSet {
    pub code: bool,
    pub mem_read: bool,
    pub mem_write: bool,
    pub mem_invalid: bool,
    pub insn_invalid: bool,
}

/// The owner of an engine, which receives its hook calls. All hooks are global (unbounded),
/// the way refinery installs them.
pub trait Host {
    fn uc(&mut self) -> &mut Uc;
    fn hook_code(&mut self, _address: u64, _size: u32) {}
    fn hook_mem_read(&mut self, _address: u64, _size: u32, _value: u64) {}
    fn hook_mem_write(&mut self, _address: u64, _size: u32, _value: u64) {}
    fn hook_mem_invalid(&mut self, _access: Access, _address: u64, _size: u32, _value: u64) -> bool {
        false
    }
    fn hook_insn_invalid(&mut self) -> bool {
        false
    }
}

/// The value that unicorn passes as the size of an instruction whose decoding failed: the
/// placeholder of the code hook that the translator did not patch.
pub const UNPATCHED_SIZE: u32 = 0xf1f1_f1f1;

/// The range of the translation block that is executing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tb {
    pub start: u64,
    pub end: u64,
    /// A block of one instruction after a self-modifying write; it never restarts.
    pub single: bool,
}

pub struct Uc {
    pub long: bool,
    pub cpu: Cpu,
    pub mem: Memory,
    pub hooks: HookSet,
    stop_request: bool,
    /// An error of a C helper's store that ends the emulation before the next instruction.
    deferred: Option<UcError>,
    /// Whether the deferred error is from an earlier instruction: then any memory access fails.
    deferred_armed: bool,
    pub(crate) tb: Tb,
    /// The number of instructions that started executing.
    pub insn_count: u64,
    /// The instruction pointer as last stored to the CPU state by translated code.
    pub(crate) synced_ip: u64,
    /// Whether the previous instruction of the running block changed the condition codes.
    pub(crate) prev_cc_changed: bool,
    /// The number of fetches from unmapped memory that a hook handled in this run.
    fetch_faults: u32,
    /// Set when the instruction pointer is written through the API; a hook that does this
    /// makes unicorn continue at the new address without executing the hooked instruction.
    pc_written: bool,
    /// Whether the running block was translated with code hooks (user hooks or the counter):
    /// then every instruction starts with the flags computed (`CC_OP_EFLAGS`).
    pub(crate) code_hooked: bool,
}

/// How many fetches from unmapped memory a hook may handle in one run; see `fetch_check`.
const FETCH_FAULT_LIMIT: u32 = 256;

/// The maximum number of instructions in a translation block.
const TB_MAX_INSNS: usize = 512;
/// QEMU stops translating a block when its op buffer holds 4000 ops (`tcg_op_buf_full`).
const TB_MAX_OPS: u32 = 400_000;
/// The ops of the block prologue, in hundredths.
const TB_PROLOGUE: u32 = 1_000;

/// The number of TCG ops that QEMU emits for an instruction, in hundredths, measured with
/// unicorn for common instructions and estimated by category for the rest. Only the length of
/// translation blocks depends on it, which matters when code runs into unmapped memory.
fn op_cost(insn: &Insn, hooked: bool, long: bool) -> u32 {
    let b = insn.b;
    let mem = insn.mem.is_some();
    // (without code hooks, with code hooks)
    let (plain, hook) = match b {
        0x90 | 0x118..=0x11f | 0x10d => (100, 1102),
        0x88..=0x8b if mem => (802, 1802),
        0x88..=0x8b => (500, 1303),
        0x8d => (500, 1504),
        0x00..=0x3f if mem && b & 7 <= 1 => {
            if long {
                (1397, 2797)
            } else {
                (1497, 2899)
            }
        }
        0x00..=0x3f if mem => (1000, 2200),
        0x00..=0x3f => (600, 2105),
        0x80..=0x83 if mem => (1504, 2899),
        0x80..=0x83 => (600, 2105),
        0x40..=0x4f => (600, 2198),
        0x50..=0x5f => (1156, 2150),
        0xb0..=0xbf => (500, 1303),
        0xc6 | 0xc7 => (802, 1802),
        _ => {
            if mem {
                (1000, 2200)
            } else {
                (700, 2000)
            }
        }
    };
    if hooked {
        hook
    } else {
        plain
    }
}

struct CodeFetch<'h, H: Host> {
    h: &'h mut H,
}

impl<'h, H: Host> Fetch for CodeFetch<'h, H> {
    fn fetch(&mut self, address: u64, size: u32) -> Result<u64, DecodeError> {
        let address = phys(self.h.uc().long, address);
        fetch_check(self.h, address, size)?;
        let mut buf = [0u8; 8];
        self.h.uc().mem.read_raw(address, &mut buf[..size as usize]);
        Ok(u64::from_le_bytes(buf))
    }
    fn ctrl(&mut self) -> (u64, u64) {
        let c = &self.h.uc().cpu;
        (c.cr[0], c.cr[4])
    }
}

fn fetch_check<H: Host>(h: &mut H, address: u64, size: u32) -> Result<(), DecodeError> {
    let check = |h: &mut H, a: u64| -> Result<(), DecodeError> {
        if h.uc().mem.is_mapped(a) {
            return Ok(());
        }
        let handled = h.uc().hooks.mem_invalid && h.hook_mem_invalid(Access::FetchUnmapped, a, size, 0);
        if handled && h.uc().mem.is_mapped(a) {
            // unicorn 2.1.4 survives a number of handled fetch faults but crashes with an access
            // violation when code keeps running into new pages (temp/bugs/emulator.md); a limit
            // stands in for the crash
            let uc = h.uc();
            uc.fetch_faults += 1;
            if uc.fetch_faults <= FETCH_FAULT_LIMIT {
                return Ok(());
            }
        }
        Err(DecodeError::Fetch { address: a, size })
    };
    check(h, address)?;
    let last = address.wrapping_add(size as u64 - 1);
    if (last & PAGE_MASK) != (address & PAGE_MASK) {
        check(h, last & PAGE_MASK)?;
    }
    Ok(())
}

/// What ended a run of translated instructions.
enum TbEnd {
    /// Continue with a new block at the current instruction pointer.
    Continue { single_next: bool, inhibit_next: bool },
    /// Stop without error.
    Stop,
    Error(UcError),
}

impl Uc {
    pub fn new(long: bool) -> Uc {
        Uc { long, cpu: Cpu::new(long), mem: Memory::new(), hooks: HookSet::default(), stop_request: false, deferred: None, deferred_armed: false, tb: Tb::default(), insn_count: 0, synced_ip: 0, prev_cc_changed: false, fetch_faults: 0, pc_written: false, code_hooked: false }
    }

    /// `uc_emu_stop`.
    pub fn emu_stop(&mut self) {
        self.stop_request = true;
    }

    pub fn stop_requested(&self) -> bool {
        self.stop_request
    }

    pub(crate) fn defer_error(&mut self, e: UcError) {
        if self.deferred.is_none() {
            self.deferred = Some(e);
        }
    }

    pub fn mem_map(&mut self, address: u64, size: u64) -> Result<(), UcError> {
        Ok(self.mem.map(address, size)?)
    }

    pub fn mem_unmap(&mut self, address: u64, size: u64) -> Result<(), UcError> {
        Ok(self.mem.unmap(address, size)?)
    }

    pub fn mem_read(&self, address: u64, size: usize) -> Result<Vec<u8>, UcError> {
        Ok(self.mem.read(address, size)?)
    }

    pub fn mem_write(&mut self, address: u64, data: &[u8]) -> Result<(), UcError> {
        Ok(self.mem.write(address, data)?)
    }

    pub fn mem_regions(&self) -> Vec<(u64, u64)> {
        self.mem.regions()
    }
}

/// `uc_emu_start(begin, until, timeout=0, count)`.
pub fn emu_start<H: Host>(h: &mut H, begin: u64, until: u64, count: u64) -> Result<(), UcError> {
    {
        let uc = h.uc();
        uc.stop_request = false;
        uc.deferred = None;
        uc.deferred_armed = false;
        uc.fetch_faults = 0;
        uc.pc_written = false;
        uc.cpu.rip = begin;
        // x86_cpu_exec_enter: the flags become CC_OP_EFLAGS
        uc.cpu.cc.materialize();
    }
    let mut counter: u64 = 0;
    let mut single = false;
    let mut inhibit = false;
    loop {
        match run_tb(h, until, count, &mut counter, single, inhibit) {
            TbEnd::Continue { single_next, inhibit_next } => {
                single = single_next;
                inhibit = inhibit_next;
            }
            TbEnd::Stop => {
                // unicorn reports the error of a helper store when the emulation ends
                if let Some(e) = h.uc().deferred.take() {
                    h.uc().cpu.cc.materialize();
                    return Err(e);
                }
                break;
            }
            TbEnd::Error(e) => {
                h.uc().cpu.cc.materialize();
                return Err(e);
            }
        }
    }
    h.uc().cpu.cc.materialize();
    Ok(())
}

/// Whether an instruction ends the translation block after it.
fn ends_tb(insn: &Insn, long: bool) -> bool {
    let b = insn.b;
    match b {
        0x70..=0x7f | 0x180..=0x18f | 0xe0..=0xe3 | 0xe8 | 0xe9 | 0xea | 0xeb | 0x9a => true,
        0xc2 | 0xc3 | 0xca | 0xcb | 0xcc | 0xcd | 0xce | 0xcf | 0xf1 | 0xf4 => true,
        0x105 | 0x107 | 0x134 | 0x135 => true,
        // popf, sti, mov ss / pop ss
        0x9d | 0xfb | 0x17 => true,
        0x8e => {
            let seg = (insn.modrm >> 3) & 7;
            seg == 2 || (!long && seg < 4)
        }
        0x07 | 0x1f => true,
        0xff => matches!((insn.modrm >> 3) & 7, 2 | 3 | 4 | 5),
        // string instructions with a repeat prefix
        0x6c..=0x6f | 0xa4..=0xa7 | 0xaa..=0xaf => {
            insn.prefix & (super::x86::decode::PREFIX_REPZ | super::x86::decode::PREFIX_REPNZ) != 0
        }
        _ => false,
    }
}

enum Slot {
    Insn(Insn),
    /// A decoding failure that raises when it is reached.
    Fail(DecodeError, Insn),
}

fn run_tb<H: Host>(h: &mut H, until: u64, count: u64, counter: &mut u64, single: bool, inhibit: bool) -> TbEnd {
    let start = h.uc().cpu.rip;
    let long = h.uc().long;
    let hooks = h.uc().hooks;
    let code_hooks = hooks.code || count > 0;
    h.uc().code_hooked = code_hooks;
    if h.uc().stop_request {
        return TbEnd::Stop;
    }
    if let Some(e) = h.uc().deferred.take() {
        return TbEnd::Error(e);
    }
    if let Some(what) = h.uc().cpu.unsupported {
        if count > 0 && *counter >= count {
            return TbEnd::Stop;
        }
        return TbEnd::Error(UcError::NotImplemented(format!("{} (after a write to a control register)", what)));
    }
    if start == until {
        return TbEnd::Stop;
    }
    let tf = h.uc().cpu.eflags & TF_MASK != 0;
    // translate
    let max = if single || tf || inhibit { 1 } else { TB_MAX_INSNS };
    let mut ops = TB_PROLOGUE;
    let mut slots: Vec<Slot> = Vec::new();
    let mut pc = start;
    let mut ends_at_until = false;
    loop {
        if !slots.is_empty() && pc == until {
            ends_at_until = true;
            break;
        }
        let r = decode(&mut CodeFetch { h: &mut *h }, pc, long);
        match r {
            Ok(insn) => {
                let next = insn.next();
                let end = ends_tb(&insn, long);
                ops += op_cost(&insn, code_hooks, long);
                slots.push(Slot::Insn(insn));
                pc = next;
                if end || slots.len() >= max || ops >= TB_MAX_OPS || pc.wrapping_sub(start) >= PAGE_SIZE - 32 {
                    break;
                }
            }
            Err((DecodeError::Fetch { .. }, _)) => {
                h.uc().cpu.rip = start;
                return TbEnd::Error(UcError::FetchUnmapped);
            }
            Err((e, insn)) => {
                slots.push(Slot::Fail(e, insn));
                break;
            }
        }
    }
    let tb_end = pc;
    h.uc().tb = Tb { start, end: tb_end, single };
    h.uc().synced_ip = start;
    h.uc().prev_cc_changed = false;
    {
        // a block starts with `env->cc_op` stored
        let cc = &mut h.uc().cpu.cc;
        cc.synced = cc.op;
    }
    let mut static_cc: Option<CcOp> = None;
    let n = slots.len();
    for (k, slot) in slots.into_iter().enumerate() {
        let (addr, size) = match &slot {
            Slot::Insn(i) => (i.addr, if exec::static_illegal(i, long) { UNPATCHED_SIZE } else { i.len }),
            Slot::Fail(_, i) => (i.addr, UNPATCHED_SIZE),
        };
        h.uc().cpu.rip = addr;
        if breakpoint_at(h.uc(), addr) {
            // the translator raises a debug exception before the instruction and its hook
            record_breakpoint(h.uc(), addr);
            h.uc().cpu.cc.materialize();
            return TbEnd::Error(UcError::Exception);
        }
        if code_hooks {
            if h.uc().stop_request {
                return TbEnd::Stop;
            }
            if count > 0 {
                *counter += 1;
                if *counter > count {
                    h.uc().stop_request = true;
                    return TbEnd::Stop;
                }
            }
            {
                // unicorn stores `env->cc_op` and the instruction pointer before it calls the
                // code hooks
                let uc = h.uc();
                uc.cpu.cc.synced = uc.cpu.cc.op;
                uc.synced_ip = addr;
            }
            if hooks.code {
                h.hook_code(addr, size);
            }
            if h.uc().stop_request {
                return TbEnd::Stop;
            }
            if h.uc().pc_written {
                h.uc().pc_written = false;
                return TbEnd::Continue { single_next: false, inhibit_next: false };
            }
            if let Some(e) = h.uc().deferred.take() {
                return TbEnd::Error(e);
            }
            static_cc = None;
        }
        let insn = match slot {
            Slot::Insn(i) => i,
            Slot::Fail(DecodeError::Illegal, _) => return invalid_instruction(h),
            Slot::Fail(DecodeError::TooLong, _) => return TbEnd::Error(UcError::Exception),
            Slot::Fail(DecodeError::NotImplemented(what), _) => {
                return TbEnd::Error(UcError::NotImplemented(format!("{} at {:#x}", what, addr)))
            }
            Slot::Fail(DecodeError::Fetch { .. }, _) => unreachable!(),
        };
        let snapshot = h.uc().cpu.clone();
        h.uc().insn_count += 1;
        if h.uc().deferred.is_some() {
            h.uc().deferred_armed = true;
        }
        let result = exec::execute(h, &insn, &mut static_cc);
        {
            let uc = h.uc();
            let (a, b) = (&uc.cpu.cc, &snapshot.cc);
            uc.prev_cc_changed = a.op != b.op || a.dst != b.dst || a.src != b.src || a.src2 != b.src2;
        }
        match result {
            Ok(Flow::Next) => {
                h.uc().cpu.rip = insn.next() & if long { u64::MAX } else { u64::MAX };

                if tf && k + 1 == n {
                    return TbEnd::Error(UcError::Exception);
                }
            }
            Ok(Flow::Jump) => {
                if tf {
                    return TbEnd::Error(UcError::Exception);
                }
                return TbEnd::Continue { single_next: false, inhibit_next: false };
            }
            Ok(Flow::EndBlock) => {
                h.uc().cpu.rip = insn.next();
                if tf {
                    return TbEnd::Error(UcError::Exception);
                }
                return TbEnd::Continue { single_next: false, inhibit_next: false };
            }
            Ok(Flow::Inhibit) => {
                h.uc().cpu.rip = insn.next();
                return TbEnd::Continue { single_next: false, inhibit_next: true };
            }
            Err(Exc::Restart) => {
                h.uc().cpu = snapshot;
                h.uc().cpu.rip = insn.addr;
                return TbEnd::Continue { single_next: true, inhibit_next: false };
            }
            Err(Exc::Fault(e)) => {
                h.uc().cpu = snapshot;
                h.uc().cpu.rip = insn.addr;
                // unicorn keeps the first unhandled error
                let e = h.uc().deferred.take().unwrap_or(e);
                return TbEnd::Error(e);
            }
            Err(Exc::Fail(e)) => {
                return TbEnd::Error(e);
            }
            Err(Exc::Exception { trap }) => {
                if trap {
                    h.uc().cpu.rip = insn.next();
                } else {
                    h.uc().cpu = snapshot;
                    h.uc().cpu.rip = insn.addr;
                }
                return TbEnd::Error(UcError::Exception);
            }
            Err(Exc::Illegal) => {
                h.uc().cpu = snapshot;
                h.uc().cpu.rip = insn.addr;
                return invalid_instruction(h);
            }
            Err(Exc::IllegalKeep) => {
                h.uc().cpu.rip = insn.addr;
                return invalid_instruction(h);
            }
            Err(Exc::Halt) => {
                h.uc().cpu.rip = insn.next();
                return TbEnd::Stop;
            }
        }
        if !code_hooks && h.uc().stop_request {
            // without code hooks, the request is only seen when the next block starts
        }
    }
    let _ = ends_at_until;
    h.uc().cpu.rip = tb_end;
    TbEnd::Continue { single_next: false, inhibit_next: false }
}

fn invalid_instruction<H: Host>(h: &mut H) -> TbEnd {
    if h.uc().hooks.insn_invalid && h.hook_insn_invalid() {
        // A handled invalid instruction continues at the same place, which loops; refinery's
        // hooks never handle it.
        return TbEnd::Error(UcError::NotImplemented("a handled invalid instruction".into()));
    }
    TbEnd::Error(UcError::InsnInvalid)
}

// -------------------------------------------------------------------------------------------
// memory access with hooks, used by the interpreter

/// The physical address of a linear address: unicorn runs x86 without paging, and QEMU then
/// keeps 52 address bits in long mode and 32 bits otherwise. Data hooks see physical addresses.
#[inline]
pub fn phys(long: bool, address: u64) -> u64 {
    if long {
        address & 0x000f_ffff_ffff_ffff
    } else {
        address & 0xffff_ffff
    }
}

fn pending_error<H: Host>(h: &mut H) -> Result<(), Exc> {
    // after an unhandled error of an earlier instruction, the next memory access stops
    let uc = h.uc();
    if uc.deferred_armed {
        if let Some(e) = uc.deferred.take() {
            return Err(Exc::Fault(e));
        }
    }
    Ok(())
}

/// A data load of `size` (1, 2, 4 or 8) bytes.
/// Whether an enabled instruction breakpoint of the debug registers is at the address (RF
/// suppresses it). Data watchpoints of the debug registers have no effect in unicorn.
pub(crate) fn breakpoint_at(uc: &Uc, address: u64) -> bool {
    let dr7 = uc.cpu.dr[7];
    if dr7 & 0xff == 0 || uc.cpu.eflags & RF_MASK != 0 {
        return false;
    }
    (0..4).any(|k| (dr7 >> (2 * k)) & 3 != 0 && (dr7 >> (16 + 4 * k)) & 3 == 0 && uc.cpu.dr[k] == address)
}

/// `check_hw_breakpoints(env, true)` for an instruction breakpoint: DR6 records every
/// instruction breakpoint at the address, enabled or not.
fn record_breakpoint(uc: &mut Uc, address: u64) {
    let dr7 = uc.cpu.dr[7];
    let mut dr6 = uc.cpu.dr[6] & !0xf;
    for k in 0..4 {
        if (dr7 >> (16 + 4 * k)) & 3 == 0 && uc.cpu.dr[k] == address {
            dr6 |= 1 << k;
        }
    }
    uc.cpu.dr[6] = dr6;
}

pub fn load<H: Host>(h: &mut H, address: u64, size: u32) -> Result<u64, Exc> {
    pending_error(h)?;
    let address = phys(h.uc().long, address);
    let unmapped = |h: &mut H, a: u64| -> Result<(), Exc> {
        if h.uc().mem.is_mapped(a) {
            return Ok(());
        }
        if h.uc().deferred.is_some() {
            // with an unhandled error pending, unicorn skips the hooks
            return Err(Exc::Fault(UcError::ReadUnmapped));
        }
        let handled = h.uc().hooks.mem_invalid && h.hook_mem_invalid(Access::ReadUnmapped, a, size, 0);
        if !handled {
            return Err(Exc::Fault(UcError::ReadUnmapped));
        }
        if !h.uc().mem.is_mapped(a) {
            return Err(Exc::Fault(UcError::Map));
        }
        Ok(())
    };
    unmapped(h, address)?;
    if h.uc().hooks.mem_read {
        h.hook_mem_read(address, size, 0);
    }
    let last = address.wrapping_add(size as u64 - 1);
    if (last & PAGE_MASK) != (address & PAGE_MASK) {
        unmapped(h, last & PAGE_MASK)?;
    }
    let mut buf = [0u8; 8];
    h.uc().mem.read_raw(address, &mut buf[..size as usize]);
    Ok(u64::from_le_bytes(buf))
}

fn smc_check<H: Host>(h: &mut H, address: u64, size: u64) -> Result<(), Exc> {
    let tb = h.uc().tb;
    if tb.single {
        return Ok(());
    }
    let long = h.uc().long;
    let (start, stop) = (phys(long, tb.start), phys(long, tb.start).wrapping_add(tb.end.wrapping_sub(tb.start)));
    let end = address.wrapping_add(size);
    if address < stop && start < end {
        return Err(Exc::Restart);
    }
    Ok(())
}

/// A data store of `size` (1, 2, 4 or 8) bytes.
pub fn store<H: Host>(h: &mut H, address: u64, size: u32, value: u64) -> Result<(), Exc> {
    store_split(h, address, size, value, value)
}

/// A store whose hook sees another value than the one that is written: a big endian store
/// reports the value before it swaps the bytes.
pub fn store_split<H: Host>(h: &mut H, address: u64, size: u32, hooked: u64, value: u64) -> Result<(), Exc> {
    pending_error(h)?;
    let address = phys(h.uc().long, address);
    if h.uc().hooks.mem_write {
        h.hook_mem_write(address, size, hooked);
    }
    if !h.uc().mem.is_mapped(address) {
        let handled = h.uc().hooks.mem_invalid && h.hook_mem_invalid(Access::WriteUnmapped, address, size, value);
        if !handled {
            return Err(Exc::Fault(UcError::WriteUnmapped));
        }
        if !h.uc().mem.is_mapped(address) {
            return Err(Exc::Fault(UcError::Map));
        }
    }
    let bytes = value.to_le_bytes();
    let last = address.wrapping_add(size as u64 - 1);
    if (last & PAGE_MASK) == (address & PAGE_MASK) {
        smc_check(h, address, size as u64)?;
        h.uc().mem.write_raw(address, &bytes[..size as usize]);
        return Ok(());
    }
    // A store across a page boundary is done byte by byte.
    let mut error = None;
    for i in 0..size as u64 {
        let a = address.wrapping_add(i);
        let byte = bytes[i as usize];
        if !h.uc().mem.is_mapped(a) {
            let handled = h.uc().hooks.mem_invalid && h.hook_mem_invalid(Access::WriteUnmapped, a, 1, byte as u64);
            if !handled {
                error.get_or_insert(UcError::WriteUnmapped);
                continue;
            }
            if !h.uc().mem.is_mapped(a) {
                error.get_or_insert(UcError::Map);
                continue;
            }
        }
        smc_check(h, a, 1)?;
        h.uc().mem.write_raw(a, &[byte]);
    }
    match error {
        Some(e) => Err(Exc::Fault(e)),
        None => Ok(()),
    }
}

// -------------------------------------------------------------------------------------------
// register access by unicorn register code

fn gpr_of(code: u32) -> Option<(usize, u8, u32)> {
    // (register index, kind, size): kind 0 = low part, 1 = high byte
    let r = match code {
        1 => (0, 1, 1),
        2 => (0, 0, 1),
        3 => (0, 0, 2),
        4 => (3, 1, 1),
        5 => (3, 0, 1),
        6 => (5, 0, 2),
        7 => (5, 0, 1),
        8 => (3, 0, 2),
        9 => (1, 1, 1),
        10 => (1, 0, 1),
        12 => (1, 0, 2),
        13 => (2, 1, 1),
        14 => (7, 0, 2),
        15 => (7, 0, 1),
        16 => (2, 0, 1),
        18 => (2, 0, 2),
        19 => (0, 0, 4),
        20 => (5, 0, 4),
        21 => (3, 0, 4),
        22 => (1, 0, 4),
        23 => (7, 0, 4),
        24 => (2, 0, 4),
        29 => (6, 0, 4),
        30 => (4, 0, 4),
        35 => (0, 0, 8),
        36 => (5, 0, 8),
        37 => (3, 0, 8),
        38 => (1, 0, 8),
        39 => (7, 0, 8),
        40 => (2, 0, 8),
        43 => (6, 0, 8),
        44 => (4, 0, 8),
        45 => (6, 0, 2),
        46 => (6, 0, 1),
        47 => (4, 0, 2),
        48 => (4, 0, 1),
        106..=113 => ((code - 106 + 8) as usize, 0, 8),
        218..=225 => ((code - 218 + 8) as usize, 0, 1),
        226..=233 => ((code - 226 + 8) as usize, 0, 4),
        234..=241 => ((code - 234 + 8) as usize, 0, 2),
        _ => return None,
    };
    Some(r)
}

impl Uc {
    /// Whether the register is a no-op in the current mode (size 0 in refinery's measurement).
    fn reg_absent(&self, code: u32) -> bool {
        match super::x86::regs::by_code(code) {
            Some((_, _, s32, s64)) => {
                let s = if self.long { s64 } else { s32 };
                s == Ok(0)
            }
            None => true,
        }
    }

    /// `uc_reg_read`, for the registers that refinery can reach.
    pub fn reg_read(&self, code: u32) -> Result<u128, UcError> {
        if self.reg_absent(code) {
            return Ok(0);
        }
        let c = &self.cpu;
        if let Some((r, kind, size)) = gpr_of(code) {
            let v = c.regs[r];
            return Ok(match (kind, size) {
                (1, _) => (v >> 8) & 0xff,
                (_, 1) => v & 0xff,
                (_, 2) => v & 0xffff,
                (_, 4) => v & 0xffff_ffff,
                _ => v,
            } as u128);
        }
        Ok(match code {
            25 => (c.get_eflags() & 0xffff_ffff) as u128,
            253 => c.get_eflags() as u128,
            252 => (c.get_eflags() & 0xffff) as u128,
            26 => (c.rip & 0xffff_ffff) as u128,
            41 => c.rip as u128,
            34 => (c.rip & 0xffff) as u128,
            11 => c.segs[1].selector as u128,
            17 => c.segs[3].selector as u128,
            28 => c.segs[0].selector as u128,
            32 => c.segs[4].selector as u128,
            33 => c.segs[5].selector as u128,
            49 => c.segs[2].selector as u128,
            50..=54 => c.cr[(code - 50) as usize] as u128,
            58 => 0,
            66..=73 => c.dr[(code - 66) as usize] as u128,
            122..=137 => {
                let x = c.xmm[(code - 122) as usize];
                (x[0] as u128) | ((x[1] as u128) << 64)
            }
            249 => c.mxcsr as u128,
            246 => c.fpu.fpuc as u128,
            31 => ((c.fpu.fpus & !0x3800) | ((c.fpu.top as u16 & 7) << 11)) as u128,
            247 => c.fpu.tag_word() as u128,
            // the Python binding reads the significand of ST(i)
            114..=121 => c.fpu.regs[((c.fpu.top as u32 + code - 114) & 7) as usize].mant as u128,
            254 => c.fpu.fpip as u128,
            256 => c.fpu.fpdp as u128,
            255 | 257 => 0,
            250 => c.segs[4].base as u128,
            251 => c.segs[5].base as u128,
            258 => c.fpu.fpop as u128,
            _ => return Err(UcError::NotImplemented(format!("reading the register with unicorn code {}", code))),
        })
    }

    /// `uc_reg_write`, for the registers that refinery can reach; the value is truncated to the
    /// width of the C type that the Python binding uses.
    pub fn reg_write(&mut self, code: u32, value: u128) -> Result<(), UcError> {
        if self.reg_absent(code) {
            return Ok(());
        }
        let long = self.long;
        let c = &mut self.cpu;
        if let Some((r, kind, size)) = gpr_of(code) {
            let v = value as u64;
            let old = c.regs[r];
            c.regs[r] = match (kind, size) {
                (1, _) => (old & !0xff00) | ((v & 0xff) << 8),
                (_, 1) => (old & !0xff) | (v & 0xff),
                (_, 2) => (old & !0xffff) | (v & 0xffff),
                (_, 4) => {
                    if long {
                        (old & !0xffff_ffff) | (v & 0xffff_ffff)
                    } else {
                        v & 0xffff_ffff
                    }
                }
                _ => v,
            };
            return Ok(());
        }
        match code {
            25 => c.load_eflags(value as u32 as u64, u64::MAX),
            253 => c.load_eflags(value as u64, u64::MAX),
            252 => c.load_eflags(value as u16 as u64, u64::MAX),
            26 => {
                c.rip = if long { (c.rip & !0xffff_ffff) | (value as u32 as u64) } else { value as u32 as u64 };
                self.pc_written = true;
            }
            41 => {
                c.rip = value as u64;
                self.pc_written = true;
            }
            34 => {
                c.rip = (c.rip & !0xffff) | (value as u16 as u64);
                self.pc_written = true;
            }
            50 | 52 | 53 | 54 => c.cr[(code - 50) as usize] = value as u64,
            66..=73 => c.dr[(code - 66) as usize] = value as u64,
            122..=137 => {
                c.xmm[(code - 122) as usize] = [value as u64, (value >> 64) as u64];
            }
            249 => c.set_mxcsr(value as u32),
            246 => c.set_fpuc(value as u16),
            _ => return Err(UcError::NotImplemented(format!("writing the register with unicorn code {}", code))),
        }
        Ok(())
    }
}
