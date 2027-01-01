//! Port of refinery's emulator abstraction layer (`refinery.lib.emulator.abstract`) with its
//! unicorn backend (`refinery.lib.emulator.uc`): an executable or a code blob is mapped into the
//! engine, a stack and a heap are set up, imported functions are pointed at a trampoline of
//! return instructions, and hooks are dispatched to a [`Handler`].
//!
//! The engines speakeasy and icicle are not ported; selecting them is `NotImplemented`. Only the
//! x86 architectures (x32, x64) are supported.

use crate::error::Error;
use crate::executable::{align, Arch, ByteOrder, ExeError, Executable, Symbol};

use super::intervals::IntIntervalUnion;
use super::uc::{self, Access, Host, Uc, UcError};
use super::x86::regs::{self, RegError};

/// `EmulationError` and its subclasses, and any other exception that ends an emulation.
#[derive(Debug, Clone)]
pub enum EmuError {
    /// `EmulationError(message)`
    Emulation(String),
    /// `EmulationTimeout(count)`
    Timeout(u64),
    /// `FailedRead(addr, size)`
    FailedRead(u64, usize),
    /// `FailedWrite(addr, data)`
    FailedWrite(u64, usize),
    /// Any other exception.
    Other(Error),
}

impl EmuError {
    pub fn is_emulation(&self) -> bool {
        !matches!(self, EmuError::Other(_))
    }

    /// `str(error)`
    pub fn message(&self) -> String {
        match self {
            EmuError::Emulation(m) => m.clone(),
            EmuError::Timeout(n) => format!("Emulation stopped after {} instructions.", n),
            EmuError::FailedRead(a, s) => format!("could not read {} bytes from {:#x}", s, a),
            EmuError::FailedWrite(a, s) => format!("could not write {} bytes to {:#x}", s, a),
            EmuError::Other(e) => e.message().to_string(),
        }
    }

    pub fn into_error(self) -> Error {
        match self {
            EmuError::Other(e) => e,
            other => Error::Value(other.message()),
        }
    }
}

impl From<Error> for EmuError {
    fn from(e: Error) -> EmuError {
        EmuError::Other(e)
    }
}

impl From<ExeError> for EmuError {
    fn from(e: ExeError) -> EmuError {
        EmuError::Other(e.into())
    }
}

fn uc_error(e: UcError) -> EmuError {
    match e {
        UcError::NotImplemented(what) => EmuError::Other(Error::NotImplemented(what)),
        other => EmuError::Emulation(other.to_string()),
    }
}

pub type EmuResult<T> = std::result::Result<T, EmuError>;

/// `Engine`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Speakeasy,
    Icicle,
    Unicorn,
}

impl Engine {
    pub fn from_name(name: &str) -> Option<Engine> {
        match name.to_lowercase().as_str() {
            "speakeasy" => Some(Engine::Speakeasy),
            "icicle" => Some(Engine::Icicle),
            "unicorn" => Some(Engine::Unicorn),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Engine::Speakeasy => "speakeasy",
            Engine::Icicle => "icicle",
            Engine::Unicorn => "unicorn",
        }
    }
}

/// `CC`: calling conventions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallConv {
    CDecl,
    FastCall,
    StdCall,
    ThisCall,
}

impl CallConv {
    pub fn from_name(name: &str) -> Option<CallConv> {
        match name.to_lowercase().as_str() {
            "cdecl" => Some(CallConv::CDecl),
            "fastcall" => Some(CallConv::FastCall),
            "stdcall" => Some(CallConv::StdCall),
            "thiscall" => Some(CallConv::ThisCall),
            _ => None,
        }
    }

    pub fn value(self) -> &'static str {
        match self {
            CallConv::CDecl => "__cdecl",
            CallConv::FastCall => "__fastcall",
            CallConv::StdCall => "__stdcall",
            CallConv::ThisCall => "__thiscall",
        }
    }
}

/// `Hook`: which hooks an emulator installs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hooks {
    pub code_execute: bool,
    pub code_error: bool,
    pub memory_read: bool,
    pub memory_write: bool,
    pub memory_error: bool,
    pub api_call: bool,
}

impl Hooks {
    /// `Hook.Errors`
    pub fn errors() -> Hooks {
        Hooks { code_error: true, memory_error: true, ..Default::default() }
    }

    /// `Hook.Default`
    pub fn default_set() -> Hooks {
        Hooks { code_execute: true, code_error: true, memory_read: true, memory_write: true, memory_error: true, api_call: false }
    }
}

/// `MemAccess` flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemAccess(pub u8);

impl MemAccess {
    pub const EXECUTE: u8 = 0x01;
    pub const READ: u8 = 0x02;
    pub const WRITE: u8 = 0x04;
    pub const UNMAPPED: u8 = 0x08;
    pub const DENIED: u8 = 0x10;
    pub const AFTER: u8 = 0x20;

    pub fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    fn from_access(a: Access) -> MemAccess {
        MemAccess(match a {
            Access::Read => MemAccess::READ,
            Access::Write => MemAccess::WRITE,
            Access::Fetch => MemAccess::EXECUTE,
            Access::ReadUnmapped => MemAccess::READ | MemAccess::UNMAPPED,
            Access::WriteUnmapped => MemAccess::WRITE | MemAccess::UNMAPPED,
            Access::FetchUnmapped => MemAccess::EXECUTE | MemAccess::UNMAPPED,
        })
    }

    /// `repr(access)` of the Python flag.
    pub fn repr(self) -> String {
        let names = [
            (MemAccess::EXECUTE, "Execute"),
            (MemAccess::READ, "Read"),
            (MemAccess::WRITE, "Write"),
            (MemAccess::UNMAPPED, "Unmapped"),
            (MemAccess::DENIED, "Denied"),
            (MemAccess::AFTER, "After"),
        ];
        let parts: Vec<&str> = names.iter().filter(|(b, _)| self.0 & b != 0).map(|(_, n)| *n).collect();
        if parts.is_empty() {
            "<MemAccess.Unknown: 0>".to_string()
        } else {
            format!("<MemAccess.{}: {}>", parts.join("|"), self.0)
        }
    }
}

/// `Register`: a CPU register by its unicorn code, with the size that refinery measures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Register {
    pub name: String,
    pub code: u32,
    pub size: u32,
}

/// The hooks of an emulator; the methods of the Python `Emulator` class that units override.
/// An error that a hook returns halts the emulation, and `emulate` returns the first one.
pub trait Handler {
    fn hook_code_execute(&mut self, _emu: &mut Emulator, _address: u64, _size: u32) -> EmuResult<()> {
        Ok(())
    }
    fn hook_code_error(&mut self, emu: &mut Emulator) -> EmuResult<bool> {
        emu.halt();
        Ok(false)
    }
    fn hook_mem_read(&mut self, _emu: &mut Emulator, _access: MemAccess, _address: u64, _size: u32, _value: u64) -> EmuResult<()> {
        Ok(())
    }
    fn hook_mem_write(&mut self, _emu: &mut Emulator, _access: MemAccess, _address: u64, _size: u32, _value: u64) -> EmuResult<()> {
        Ok(())
    }
    fn hook_mem_error(&mut self, emu: &mut Emulator, _access: MemAccess, address: u64, _size: u32, _value: u64) -> EmuResult<bool> {
        let a = emu.align(address as i128, true);
        let size = emu.alloc_size;
        let _ = emu.map_raw(a, size);
        Ok(true)
    }
    fn hook_api_call(&mut self, _emu: &mut Emulator, _name: &str) -> EmuResult<()> {
        Ok(())
    }
}

/// A handler that uses the default behaviour for everything.
pub struct NoHandler;

impl Handler for NoHandler {}

/// `RetCodeMaxLen`
const RET_CODE_MAX_LEN: u64 = 4;

pub struct Emulator<'a> {
    pub exe: Executable<'a>,
    pub raw: bool,
    pub hooks: Hooks,
    pub base: i128,
    pub align_size: i128,
    pub alloc_size: i128,
    pub page_limit: i128,
    resetonce: bool,
    hook_error: Option<EmuError>,
    pub stack_base: Option<i128>,
    pub stack_size: i128,
    pub alloc_base: i128,
    trampoline: Option<u64>,
    pub imports: Vec<Symbol>,
    return_trap: Option<u64>,
    pub uc: Uc,
    halted: bool,
    memorymap: IntIntervalUnion,
    pub arch: Arch,
}

impl<'a> Emulator<'a> {
    /// `Emulator.__init__(data, base, arch, hooks, align_size, alloc_size)`.
    pub fn new(
        data: &'a [u8],
        base: Option<i128>,
        arch: Arch,
        hooks: Hooks,
        align_size: i128,
        alloc_size: i128,
    ) -> EmuResult<Emulator<'a>> {
        let (exe, raw) = match Executable::load(data, base) {
            Ok(exe) => (exe, false),
            Err(e) if e.kind == "ValueError" => (Executable::blob(data, base, arch, ByteOrder::Little), true),
            Err(e) => return Err(e.into()),
        };
        let exe_arch = exe.arch()?;
        if !matches!(exe_arch, Arch::X32 | Arch::X64) {
            return Err(EmuError::Other(Error::NotImplemented(format!(
                "emulating the architecture {} is not implemented",
                exe_arch.id()
            ))));
        }
        let exe_base = exe.base();
        // RawMetalEmulator._init
        let (symbols, error) = exe.symbols();
        if let Some(error) = error {
            return Err(error.into());
        }
        let imports = symbols.into_iter().filter(|s| s.function && s.imported).collect();
        let long = exe_arch == Arch::X64;
        Ok(Emulator {
            exe,
            raw,
            hooks,
            base: exe_base,
            align_size,
            alloc_size,
            page_limit: 1 << 28,
            resetonce: false,
            hook_error: None,
            stack_base: None,
            stack_size: 0,
            alloc_base: 0,
            trampoline: None,
            imports,
            return_trap: None,
            uc: Uc::new(long),
            halted: false,
            memorymap: IntIntervalUnion::new(),
            arch: exe_arch,
        })
    }

    pub fn pointer_size(&self) -> u32 {
        self.arch.pointer_size()
    }

    pub fn ptr_bytes(&self) -> usize {
        (self.arch.pointer_size() / 8) as usize
    }

    /// `align(value, down)`
    pub fn align(&self, value: i128, down: bool) -> i128 {
        align(self.align_size, value, down)
    }

    pub fn base_exe_to_emu(&self, address: i128) -> i128 {
        address - self.exe.base() + self.base
    }

    // -- registers ----------------------------------------------------------------------------

    /// `lookup_register(name)`: `None` is the `LookupError` of an unknown name.
    pub fn lookup_register(&self, name: &str) -> Option<EmuResult<Register>> {
        let (n, code, s32, s64) = regs::lookup(name)?;
        let size = if self.arch == Arch::X64 { s64 } else { s32 };
        Some(match size {
            Ok(size) => Ok(Register { name: n.to_string(), code, size }),
            Err(RegError::Exception) => Err(EmuError::Emulation("Unhandled CPU exception (UC_ERR_EXCEPTION)".into())),
            Err(RegError::Type) => Err(EmuError::Other(Error::Type("got int while expecting a tuple".into()))),
        })
    }

    fn reg(&self, name: &str) -> Register {
        self.lookup_register(name).expect("register").expect("register")
    }

    pub fn get_register(&self, code: u32) -> EmuResult<u128> {
        self.uc.reg_read(code).map_err(uc_error)
    }

    pub fn set_register(&mut self, code: u32, value: u128) -> EmuResult<()> {
        self.uc.reg_write(code, value).map_err(uc_error)
    }

    fn sp_code(&self) -> u32 {
        if self.arch == Arch::X64 {
            44
        } else {
            30
        }
    }

    fn ip_code(&self) -> u32 {
        if self.arch == Arch::X64 {
            41
        } else {
            26
        }
    }

    fn rv_code(&self) -> u32 {
        if self.arch == Arch::X64 {
            35
        } else {
            19
        }
    }

    pub fn sp(&self) -> u64 {
        self.uc.reg_read(self.sp_code()).unwrap_or(0) as u64
    }

    pub fn set_sp(&mut self, v: u64) {
        let _ = self.uc.reg_write(self.sp_code(), v as u128);
    }

    pub fn ip(&self) -> u64 {
        self.uc.reg_read(self.ip_code()).unwrap_or(0) as u64
    }

    pub fn set_ip(&mut self, v: u64) {
        let _ = self.uc.reg_write(self.ip_code(), v as u128);
    }

    pub fn rv(&self) -> u64 {
        self.uc.reg_read(self.rv_code()).unwrap_or(0) as u64
    }

    pub fn set_rv(&mut self, v: u64) {
        let _ = self.uc.reg_write(self.rv_code(), v as u128);
    }

    /// `general_purpose_registers()`
    pub fn general_purpose_registers(&self) -> Vec<Register> {
        let names: &[&str] = if self.arch == Arch::X64 {
            &["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
        } else {
            &["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"]
        };
        names.iter().map(|n| self.reg(n)).collect()
    }

    // -- memory -------------------------------------------------------------------------------

    /// `is_mapped(address, size)`
    pub fn is_mapped(&self, address: i128, size: i128) -> bool {
        for (start, length) in self.memorymap.overlap(address, size) {
            if start <= address && start + *length >= address + size {
                return true;
            }
        }
        false
    }

    /// `map(address, size)`: maps the parts of the range that are not mapped yet.
    pub fn map_raw(&mut self, address: i128, size: i128) -> EmuResult<()> {
        if size <= 0 {
            return Ok(());
        }
        let mut lower = address;
        let mut upper = address + size;
        let overlapping: Vec<(i128, i128)> = self.memorymap.overlap(address, size).into_iter().map(|(s, v)| (s, *v)).collect();
        for (start, value) in overlapping {
            let pivot = start + value;
            let a = start - lower;
            let b = upper - pivot;
            if a >= 0 && b >= 0 {
                self.map_raw(lower, a)?;
                self.map_raw(pivot, b)?;
                return Ok(());
            }
            if a >= 0 {
                upper = start;
            }
            if b >= 0 {
                lower = pivot;
            }
            if lower >= upper {
                return Ok(());
            }
        }
        self.uc_map(lower, upper - lower)?;
        self.memorymap.addi(address, &size);
        Ok(())
    }

    fn uc_map(&mut self, address: i128, size: i128) -> EmuResult<()> {
        if address < 0 || size < 0 || address > u64::MAX as i128 || size > u64::MAX as i128 {
            // the Python binding fails to convert the integer
            return Err(EmuError::Other(Error::Overflow(format!("int too big to convert: {:#x}", address))));
        }
        self.uc.mem_map(address as u64, size as u64).map_err(uc_error)
    }

    /// `mem_write(address, data)` with the retry through the memory error hook.
    pub fn mem_write(&mut self, h: &mut dyn Handler, address: u64, data: &[u8]) -> EmuResult<()> {
        for retry in [false, true] {
            if self.uc.mem_write(address, data).is_ok() {
                return Ok(());
            }
            let size = data.len() as u32;
            if retry || !self.hooks.memory_error {
                break;
            }
            let handled = match h.hook_mem_error(self, MemAccess(MemAccess::WRITE), address, size, 0) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if !handled {
                break;
            }
        }
        Err(EmuError::FailedWrite(address, data.len()))
    }

    /// `mem_read(address, size)` with the retry through the memory error hook.
    pub fn mem_read(&mut self, h: &mut dyn Handler, address: u64, size: usize) -> EmuResult<Vec<u8>> {
        for retry in [false, true] {
            if let Ok(data) = self.uc.mem_read(address, size) {
                return Ok(data);
            }
            if retry || !self.hooks.memory_error {
                break;
            }
            let handled = h.hook_mem_error(self, MemAccess(MemAccess::READ), address, size as u32, 0)?;
            if !handled {
                break;
            }
        }
        Err(EmuError::FailedRead(address, size))
    }

    pub fn mem_write_int(&mut self, h: &mut dyn Handler, address: u64, value: i128, size: usize) -> EmuResult<()> {
        let bytes = int_to_bytes(value, size)?;
        self.mem_write(h, address, &bytes)
    }

    pub fn mem_read_int(&mut self, h: &mut dyn Handler, address: u64, size: usize) -> EmuResult<u128> {
        let data = self.mem_read(h, address, size)?;
        let mut v: u128 = 0;
        for (k, b) in data.iter().enumerate().take(16) {
            v |= (*b as u128) << (8 * k);
        }
        Ok(v)
    }

    /// `malloc(size)`
    pub fn malloc(&mut self, size: i128) -> EmuResult<u64> {
        let size = self.align(size, false);
        self.map_raw(self.alloc_base, size)?;
        let addr = self.alloc_base;
        self.alloc_base += size;
        Ok(addr as u64)
    }

    /// `morestack()`
    pub fn morestack(&mut self) -> EmuResult<()> {
        let base = self.stack_base.unwrap_or(0) - self.alloc_size;
        self.stack_base = Some(base);
        self.stack_size += self.alloc_size;
        self.map_raw(base, self.alloc_size)
    }

    /// `push(value, size)`
    pub fn push(&mut self, h: &mut dyn Handler, value: i128, size: Option<usize>) -> EmuResult<()> {
        let size = size.unwrap_or(self.ptr_bytes());
        let bytes = int_to_bytes(value, size)?;
        let tos = (self.sp() as i128) - size as i128;
        for retried in [false, true] {
            match self.mem_write(h, tos as u64, &bytes) {
                Ok(()) => {
                    self.set_sp(tos as u64);
                    return Ok(());
                }
                Err(e) => {
                    if retried {
                        return Err(e);
                    }
                    self.morestack()?;
                }
            }
        }
        unreachable!()
    }

    /// `pop(size)`
    pub fn pop(&mut self, h: &mut dyn Handler, size: Option<usize>) -> EmuResult<u64> {
        let size = size.unwrap_or(self.ptr_bytes());
        let sp = self.sp();
        let v = self.mem_read_int(h, sp, size)?;
        self.set_sp(sp.wrapping_add(size as u64));
        Ok(v as u64)
    }

    /// `push_register(reg)`
    pub fn push_register(&mut self, h: &mut dyn Handler, reg: &Register) -> EmuResult<()> {
        let v = self.get_register(reg.code)?;
        self.push(h, v as i128, Some(reg.size as usize))
    }

    // -- setup ----------------------------------------------------------------------------------

    /// `reset(state)`: a new engine with the executable, stack, heap and hooks.
    pub fn reset(&mut self, h: &mut dyn Handler) -> EmuResult<()> {
        if self.resetonce {
            self.resetonce = false;
        }
        self.memorymap = IntIntervalUnion::new();
        self.reset_engine(h)?;
        self.resetonce = true;
        let (relocations, error) = self.exe.relocations();
        for rd in relocations {
            if rd.size < 0 {
                return Err(EmuError::Other(Error::Value("length argument must be non-negative".into())));
            }
            self.mem_write_int(h, rd.address as u64, rd.value, rd.size as usize)?;
        }
        if let Some(error) = error {
            return Err(error.into());
        }
        Ok(())
    }

    fn reset_engine(&mut self, h: &mut dyn Handler) -> EmuResult<()> {
        self.trampoline = None;
        self.uc = Uc::new(self.arch == Arch::X64);
        self.halted = false;
        self.map_segments(h)?;
        self.map_stack_and_heap()?;
        if self.hooks.api_call {
            self.install_api_trampoline(h)?;
        }
        let hooks = &mut self.uc.hooks;
        hooks.code = self.hooks.api_call || self.hooks.code_execute;
        hooks.insn_invalid = self.hooks.code_error;
        hooks.mem_read = self.hooks.memory_read;
        hooks.mem_write = self.hooks.memory_write;
        hooks.mem_invalid = self.hooks.memory_error;
        Ok(())
    }

    fn map_stack_and_heap(&mut self) -> EmuResult<()> {
        let alloc = self.alloc_size;
        let mut limit: i128 = 1 << (self.pointer_size() - 1);
        limit = limit.min(0x10000000000000);
        limit -= alloc;
        let image = self.exe.image_defined_address_space()?;
        let upper = self.align(image.upper, false);
        let lower = self.align(image.lower, true);
        let stack_size = 3 * alloc;
        let stack_base;
        if upper + 5 * alloc < limit {
            stack_base = limit - stack_size;
            self.alloc_base = upper;
        } else if lower > 5 * alloc {
            stack_base = lower - stack_size;
            self.alloc_base = 0;
        } else if upper + 3 * alloc < limit && lower > 2 * alloc {
            stack_base = limit - stack_size;
            self.alloc_base = 0;
        } else {
            return Err(EmuError::Other(Error::Value(format!(
                "Unable to find sufficient space for heap and stack with allocation size of 0x{:X}.",
                alloc
            ))));
        }
        self.stack_base = Some(stack_base);
        self.stack_size = stack_size;
        self.map_raw(stack_base, stack_size)?;
        let sp = stack_base + stack_size - self.alloc_size;
        self.set_sp(sp as u64);
        Ok(())
    }

    fn map_segments(&mut self, h: &mut dyn Handler) -> EmuResult<()> {
        let segments = self.exe.segments(false);
        let mut mem = IntIntervalUnion::new();
        for segment in &segments {
            if segment.virt.is_empty() && segment.virt.len() == 0 {
                continue;
            }
            if segment.virt.len() <= 0 {
                continue;
            }
            let base = self.align(segment.virt.lower, true);
            let need = self.align(segment.virt.lower + segment.physical.len(), false) - base;
            let mut size = self.align(segment.virt.upper, false) - base;
            size = size.max(need);
            if size > self.page_limit {
                size = need;
            }
            if size > self.page_limit {
                continue;
            }
            mem.addi(base, &size);
        }
        let intervals: Vec<(i128, i128)> = mem.iter().map(|(a, s)| (a, *s)).collect();
        for (addr, size) in intervals {
            self.map_raw(addr, size)?;
            if size > 0 {
                let sled = vec![0x90u8; size as usize];
                self.mem_write(h, addr as u64, &sled)?;
            }
        }
        let img = self.exe.data();
        for segment in &segments {
            let pm = segment.physical;
            let vm = segment.virt;
            if pm.len() <= 0 {
                continue;
            }
            let slice = pm.slice(img);
            if !slice.iter().any(|b| *b != 0) {
                continue;
            }
            if !self.is_mapped(vm.lower, slice.len() as i128) {
                continue;
            }
            let slice = slice.to_vec();
            self.mem_write(h, vm.lower as u64, &slice)?;
        }
        Ok(())
    }

    fn install_api_trampoline(&mut self, h: &mut dyn Handler) -> EmuResult<()> {
        if self.trampoline.is_some() {
            return Ok(());
        }
        let count = self.imports.len() as i128;
        let t = self.malloc(count * RET_CODE_MAX_LEN as i128)?;
        let mut code = Vec::new();
        for _ in 0..count {
            code.extend_from_slice(&[0xc3, 0, 0, 0]);
        }
        self.mem_write(h, t, &code)?;
        let ptr = self.ptr_bytes();
        let addresses: Vec<i128> = self.imports.iter().map(|s| s.address).collect();
        for (k, address) in addresses.into_iter().enumerate() {
            self.mem_write_int(h, address as u64, t as i128 + k as i128 * RET_CODE_MAX_LEN as i128, ptr)?;
        }
        self.trampoline = Some(t);
        Ok(())
    }

    // -- running --------------------------------------------------------------------------------

    /// `halt()`
    pub fn halt(&mut self) {
        self.halted = true;
        self.uc.emu_stop();
    }

    fn hook_failed(&mut self, error: EmuError) {
        if self.hook_error.is_none() {
            self.hook_error = Some(error);
        }
        self.halt();
    }

    /// `emulate(start, end, timeout)`
    pub fn emulate(&mut self, h: &mut dyn Handler, start: u64, end: Option<u64>, timeout: Option<u64>) -> EmuResult<()> {
        if !self.resetonce {
            self.reset(h)?;
        }
        let timeout = timeout.filter(|t| *t > 0);
        self.hook_error = None;
        let result = self.run_engine(h, start, end, timeout);
        if let Some(error) = self.hook_error.take() {
            // an exception of a hook is raised as an EmulationError with its message
            return Err(match error {
                EmuError::Other(Error::NotImplemented(m)) => EmuError::Other(Error::NotImplemented(m)),
                EmuError::Other(e) => EmuError::Emulation(e.message().to_string()),
                other => other,
            });
        }
        result
    }

    fn run_engine(&mut self, h: &mut dyn Handler, start: u64, end: Option<u64>, timeout: Option<u64>) -> EmuResult<()> {
        let end = match end {
            Some(end) => end,
            None => {
                let location = self.exe.location_from_address(start as i128)?;
                location.virt.bounds.upper as u64
            }
        };
        self.halted = false;
        let count = timeout.unwrap_or(0);
        let result = {
            let mut run = Run { emu: self, h };
            uc::emu_start(&mut run, start, end, count)
        };
        if let Err(e) = result {
            return Err(uc_error(e));
        }
        if count > 0 && !self.halted && self.ip() != end {
            return Err(EmuError::Timeout(count));
        }
        Ok(())
    }

    /// `call(address, *args, until, cc, timeout)`: the arguments are already integers.
    pub fn call(
        &mut self,
        h: &mut dyn Handler,
        address: u64,
        args: &[i128],
        until: Option<u64>,
        cc: CallConv,
        timeout: Option<u64>,
    ) -> EmuResult<u64> {
        let registers: &[&str] = match self.arch {
            Arch::X32 => match cc {
                CallConv::FastCall => &["ecx", "edx"],
                CallConv::ThisCall => &["ecx"],
                _ => &[],
            },
            _ => &["rcx", "rdx", "r8", "r9"],
        };
        let mut stack = Vec::new();
        for (k, arg) in args.iter().enumerate() {
            if k < registers.len() {
                let code = self.reg(registers[k]).code;
                self.set_register(code, *arg as u128)?;
            } else {
                stack.push(*arg);
            }
        }
        let until = match until {
            Some(u) => u,
            None => match self.return_trap {
                Some(t) => t,
                None => {
                    let t = self.malloc(1)?;
                    self.mem_write(h, t, &[0x90])?;
                    self.return_trap = Some(t);
                    t
                }
            },
        };
        if self.arch == Arch::X64 {
            let words = stack.len() as i128 + 4 + 1;
            if (self.sp() as i128 - 8 * words).rem_euclid(16) != 8 {
                self.push(h, 0, None)?;
            }
        }
        for arg in stack.iter().rev() {
            self.push(h, *arg, None)?;
        }
        if self.arch == Arch::X64 {
            for _ in 0..4 {
                self.push(h, 0, None)?;
            }
        }
        self.push(h, until as i128, None)?;
        self.emulate(h, address, Some(until), timeout)?;
        Ok(self.rv())
    }

    /// `disassemble_instruction(address)` with capstone; `None` where Python raises.
    pub fn disassemble_instruction(&mut self, h: &mut dyn Handler, address: u64) -> Option<crate::disasm::Insn> {
        let data = self.mem_read(h, address, 0x20).ok()?;
        let arch = if self.arch == Arch::X64 { crate::disasm::Arch::X64 } else { crate::disasm::Arch::X32 };
        crate::disasm::disasm(arch, &data, address, 1).ok()?.into_iter().next()
    }

    fn api_check(&mut self, h: &mut dyn Handler, address: u64) -> EmuResult<()> {
        let Some(t) = self.trampoline else { return Ok(()) };
        let delta = address as i128 - t as i128;
        let index = delta.div_euclid(RET_CODE_MAX_LEN as i128);
        if delta.rem_euclid(RET_CODE_MAX_LEN as i128) != 0 {
            return Ok(());
        }
        if index < 0 || index >= self.imports.len() as i128 {
            return Ok(());
        }
        let name = self.imports[index as usize].name.clone();
        if let Some(name) = name {
            if !name.is_empty() {
                if name.ends_with("IsDebuggerPresent") {
                    self.set_rv(0);
                }
                h.hook_api_call(self, &name)?;
            }
        }
        Ok(())
    }
}

/// `value.to_bytes(size, 'little')`
fn int_to_bytes(value: i128, size: usize) -> EmuResult<Vec<u8>> {
    if value < 0 {
        return Err(EmuError::Other(Error::Overflow("can't convert negative int to unsigned".into())));
    }
    if size < 16 && (value >> (8 * size)) != 0 {
        return Err(EmuError::Other(Error::Overflow("int too big to convert".into())));
    }
    let mut out = vec![0u8; size];
    for (k, b) in out.iter_mut().enumerate().take(16) {
        *b = (value >> (8 * k)) as u8;
    }
    Ok(out)
}

/// The adapter from the engine's hooks to the handler, with the error capture of `_call_hook`.
struct Run<'e, 'a, 'h> {
    emu: &'e mut Emulator<'a>,
    h: &'h mut dyn Handler,
}

impl<'e, 'a, 'h> Host for Run<'e, 'a, 'h> {
    fn uc(&mut self) -> &mut Uc {
        &mut self.emu.uc
    }

    fn hook_code(&mut self, address: u64, size: u32) {
        if self.emu.hooks.api_call {
            if let Err(e) = self.emu.api_check(self.h, address) {
                self.emu.hook_failed(e);
            }
            if self.emu.uc.stop_requested() {
                return;
            }
        }
        if self.emu.hooks.code_execute {
            if let Err(e) = self.h.hook_code_execute(self.emu, address, size) {
                self.emu.hook_failed(e);
            }
        }
    }

    fn hook_mem_read(&mut self, address: u64, size: u32, value: u64) {
        if let Err(e) = self.h.hook_mem_read(self.emu, MemAccess(MemAccess::READ), address, size, value) {
            self.emu.hook_failed(e);
        }
    }

    fn hook_mem_write(&mut self, address: u64, size: u32, value: u64) {
        if let Err(e) = self.h.hook_mem_write(self.emu, MemAccess(MemAccess::WRITE), address, size, value) {
            self.emu.hook_failed(e);
        }
    }

    fn hook_mem_invalid(&mut self, access: Access, address: u64, size: u32, value: u64) -> bool {
        match self.h.hook_mem_error(self.emu, MemAccess::from_access(access), address, size, value) {
            Ok(v) => v,
            Err(e) => {
                self.emu.hook_failed(e);
                false
            }
        }
    }

    fn hook_insn_invalid(&mut self) -> bool {
        match self.h.hook_code_error(self.emu) {
            Ok(v) => v,
            Err(e) => {
                self.emu.hook_failed(e);
                false
            }
        }
    }
}
