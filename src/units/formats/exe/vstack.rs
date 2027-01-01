//! `vstack`: emulates code and extracts the memory that it writes.

use std::collections::HashMap;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::multibin::SliceVal;
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::emulator::abstraction::{EmuError, EmuResult, Emulator, Handler, Hooks, MemAccess, Register};
use crate::emulator::intervals::MemoryIntervalUnion;
use crate::emulator::units::{self, Bounds, Cursor};
use crate::error::{Error, Result};
use crate::executable::Range;
use crate::log::Level;
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Emulate instructions at a given address and extract memory patches.
#[derive(Default)]
pub struct VStack;

const FG_CYAN: &str = "\x1b[96m";
const RS: &str = "\x1b[0m";

/// `EmuConfig`
struct Config {
    wait_calls: bool,
    skip_calls: u32,
    write_range: SliceVal,
    wait_start: Option<BigInt>,
    wait_stop: Option<BigInt>,
    wait_step: Option<BigInt>,
    block_size: i128,
    max_visits: i128,
    log_stack_cookies: bool,
    log_writes_in_calls: bool,
    log_stack_addresses: bool,
    log_other_addresses: bool,
    log_zero_overwrites: bool,
    show_apis: bool,
    show_code: bool,
    show_memory: bool,
}

/// `EmuState`
struct State {
    expected_address: i128,
    address_width: usize,
    wait: i128,
    waiting: i128,
    callstack: Vec<i128>,
    retaddr: Option<i128>,
    stop: Option<i128>,
    previous_address: u64,
    callstack_ceiling: u64,
    invalid_instructions: i64,
    synthesized: IndexMap<Vec<u8>, String>,
    /// `None` is infinity.
    ticks: Option<i128>,
    visits: HashMap<u64, i128>,
    memory: MemoryIntervalUnion,
    init_registers: Vec<Register>,
    last_read: Option<u64>,
    last_api: Option<u64>,
}

impl State {
    fn fmt(&self, address: i128) -> String {
        format!("0x{:0width$X}", address, width = self.address_width)
    }
}

struct VStackHandler<'a> {
    cfg: &'a Config,
    args: &'a Args,
    /// `None` before the first cursor: the hooks then do nothing.
    state: Option<State>,
}

impl<'a> VStackHandler<'a> {
    fn log_always(&self, message: &str) {
        crate::log::log(self.args.interface.name, &self.args.generic, Level::Always, message);
    }

    fn state_log(&self, msg: &str) -> String {
        let state = self.state.as_ref().unwrap();
        let width = match &self.cfg.wait_start {
            Some(w) if !num_traits::Zero::is_zero(w) => w.to_string().len(),
            _ => 8,
        };
        format!(
            "[wait={:0width$}] [depth={}] {}: {}",
            state.waiting,
            state.callstack.len(),
            state.fmt(state.previous_address as i128),
            msg,
            width = width
        )
    }
}

fn type_error_sub() -> EmuError {
    EmuError::Other(Error::Type("unsupported operand type(s) for -: 'int' and 'NoneType'".into()))
}

impl<'a> Handler for VStackHandler<'a> {
    fn hook_api_call(&mut self, emu: &mut Emulator, name: &str) -> EmuResult<()> {
        let Some(state) = self.state.as_mut() else { return Ok(()) };
        state.last_api = Some(emu.ip());
        let (module, symbol) = match name.rfind('.') {
            Some(k) => (&name[..k], &name[k + 1..]),
            None => ("", name),
        };
        let symbol = symbol.trim_start_matches('_');
        let display = if module.is_empty() {
            name.to_string()
        } else {
            let module = module.to_lowercase();
            let module = module.split('.').next().unwrap_or("").to_string();
            format!("{}::{}", module, symbol)
        };
        if self.cfg.show_apis {
            self.log_always(&format!("{}{}{}(){}", FG_CYAN, display, RS, RS));
        }
        Ok(())
    }

    fn hook_mem_read(&mut self, _emu: &mut Emulator, _access: MemAccess, _address: u64, size: u32, value: u64) -> EmuResult<()> {
        let Some(state) = self.state.as_mut() else { return Ok(()) };
        let mask = if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
        state.last_read = Some(value & mask);
        Ok(())
    }

    fn hook_mem_write(&mut self, emu: &mut Emulator, _access: MemAccess, address: u64, size: u32, value: u64) -> EmuResult<()> {
        let cfg = self.cfg;
        if self.state.is_none() {
            return Ok(());
        }
        let mask = if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
        let unsigned_value = value & mask;
        let sp = emu.sp();
        {
            let state = self.state.as_mut().unwrap();
            if unsigned_value as i128 == state.expected_address {
                state.retaddr = Some(unsigned_value as i128);
                if cfg.skip_calls == 0 {
                    if state.callstack.is_empty() {
                        state.callstack_ceiling = sp;
                    }
                    state.callstack.push(unsigned_value as i128);
                }
                return Ok(());
            }
            state.retaddr = None;
        }
        let mut skipped: Option<String> = None;
        let state = self.state.as_ref().unwrap();
        if !cfg.log_stack_cookies && Some(sp ^ unsigned_value) == state.last_read {
            skipped = Some("no -E and stack cookie written".into());
        } else if !Bounds::new(&cfg.write_range)?.contains(size as i128) {
            skipped = Some("size excluded".into());
        } else if state.callstack_ceiling > 0
            && !cfg.log_writes_in_calls
            && (address as i128) >= state.callstack_ceiling as i128 - 0x200
            && (address as i128) < state.callstack_ceiling as i128
        {
            skipped = Some("no -W and inside call".into());
        } else if !cfg.log_stack_addresses && stackrange(emu).contains(unsigned_value as i128) {
            skipped = Some("no -X and stack address written".into());
        } else if !cfg.log_other_addresses && !emu.exe.is_blob() {
            for s in emu.exe.sections() {
                if s.virt.contains(address as i128) {
                    skipped = Some(format!("no -Y and write to section {}", s.name));
                    break;
                }
            }
        }
        if skipped.is_none() && unsigned_value == 0 && !cfg.log_zero_overwrites && state.memory.overlaps(address as i128, size as i128) {
            skipped = Some("no -Z and zero overwrite detected".into());
        }
        if skipped.is_none() {
            let state = self.state.as_mut().unwrap();
            let bytes = unsigned_value.to_le_bytes();
            state.memory.addi(address as i128, &bytes[..size as usize]);
            let Some(stop) = cfg.wait_stop.as_ref().and_then(|s| s.to_i128()) else {
                return Err(EmuError::Other(Error::Type(
                    "'>' not supported between instances of 'int' and 'NoneType'".into(),
                )));
            };
            if state.wait > stop {
                let Some(step) = cfg.wait_step.as_ref().and_then(|s| s.to_i128()) else {
                    return Err(type_error_sub());
                };
                state.wait = stop.max(state.wait - step);
                let w = state.wait;
                self.args.log_debug(format!("adjusting wait to {}", w));
            }
            self.state.as_mut().unwrap().waiting = 0;
        }
        if cfg.show_memory {
            let data = &unsigned_value.to_le_bytes()[..size as usize];
            let ph = (emu.pointer_size() / 4) as usize;
            let pt = (emu.pointer_size() / 8) as usize;
            let h: String = data.iter().map(|b| format!("{:02X}", b)).collect();
            let t: String = data.iter().map(|b| if (b'!'..=b'~').contains(b) { *b as char } else { '.' }).collect();
            let state = self.state.as_ref().unwrap();
            let msg = self.state_log(&format!("{} <- {:_<ph$} {:_<pt$}", state.fmt(address as i128), h, t, ph = ph, pt = pt));
            match &skipped {
                Some(why) => {
                    self.args.log_debug(format!("{} (ignored: {})", msg, why));
                }
                None => self.log_always(&msg),
            }
        }
        Ok(())
    }

    fn hook_mem_error(&mut self, emu: &mut Emulator, access: MemAccess, address: u64, size: u32, _value: u64) -> EmuResult<bool> {
        let Some(state) = self.state.as_mut() else { return Ok(true) };
        if Some(address) == state.last_api {
            state.last_api = None;
            return Ok(true);
        }
        if access.has(MemAccess::EXECUTE) && access.has(MemAccess::UNMAPPED) {
            let m = self.state_log("attempt to execute unmapped memory");
            self.args.log_info(m);
            emu.halt();
            return Ok(false);
        }
        if (address as i128) >= (1i128 << emu.pointer_size()) - 1 {
            let m = self.state_log("attempt to execute beyond address space");
            self.args.log_info(m);
            emu.halt();
            return Ok(false);
        }
        let state = self.state.as_ref().unwrap();
        let msg = format!("{}:{:02X} memory error", state.fmt(address as i128), size);
        if emu.is_mapped(address as i128, size as i128) {
            let m = self.state_log(&format!("{}; fatal, this area was already mapped", msg));
            self.args.log_info(m);
        } else {
            let a = emu.align(address as i128, true);
            let n = emu.alloc_size;
            match emu.map_raw(a, n) {
                Err(error) => {
                    let m = self.state_log(&format!("{}; fatal, {}", msg, error.message()));
                    self.args.log_info(m);
                }
                Ok(()) => {
                    let m = self.state_log(&format!("{}; recovery, space mapped for access {}", msg, access.repr()));
                    self.args.log_debug(m);
                }
            }
        }
        Ok(true)
    }

    fn hook_code_error(&mut self, emu: &mut Emulator) -> EmuResult<bool> {
        self.args.log_debug("aborting emulation; instruction error");
        emu.halt();
        Ok(false)
    }

    fn hook_code_execute(&mut self, emu: &mut Emulator, address: u64, size: u32) -> EmuResult<()> {
        let cfg = self.cfg;
        if self.state.is_none() {
            return Ok(());
        }
        let init: Vec<Register> = std::mem::take(&mut self.state.as_mut().unwrap().init_registers);
        if !init.is_empty() {
            let tos = emu.sp();
            for reg in &init {
                emu.set_register(reg.code, tos as u128)?;
            }
        }
        if cfg.max_visits > 0 {
            let state = self.state.as_mut().unwrap();
            let v = state.visits.entry(address).or_insert(0);
            *v += 1;
            if *v > cfg.max_visits {
                let digits = (emu.pointer_size() / 8) as usize;
                self.args.log_info(format!(
                    "aborting emulation: 0x{:0digits$X} was visited more than {} times.",
                    address,
                    cfg.max_visits,
                    digits = digits
                ));
                emu.halt();
                return Ok(());
            }
        }
        {
            let state = self.state.as_mut().unwrap();
            let ticks = state.ticks.map(|t| t - 1);
            if Some(address as i128) == state.stop || matches!(ticks, Some(t) if t <= 0) {
                emu.halt();
                return Ok(());
            }
            state.ticks = ticks;
        }
        let state = self.state.as_mut().unwrap();
        let waiting = state.waiting;
        let mut depth = state.callstack.len();
        state.previous_address = address;
        let retaddr = state.retaddr.take();
        if address as i128 != state.expected_address {
            if let Some(retaddr) = retaddr {
                if cfg.skip_calls > 0 {
                    if cfg.skip_calls > 1 {
                        let block = emu.malloc(cfg.block_size)?;
                        emu.set_rv(block);
                    }
                    let ip = emu.pop(self, None)?;
                    emu.set_ip(ip);
                    if ip as i128 != retaddr {
                        return Err(EmuError::Other(Error::Value(
                            "Trying to return from call: top of stack was not the execpted return address.".into(),
                        )));
                    }
                    return Ok(());
                }
            }
            let state = self.state.as_mut().unwrap();
            if depth > 0 && address as i128 == *state.callstack.last().unwrap() {
                depth -= 1;
                state.callstack.pop();
                if depth == 0 {
                    state.callstack_ceiling = 0;
                }
            }
            state.expected_address = address as i128;
        } else if retaddr.is_some() && cfg.skip_calls == 0 {
            state.callstack.pop();
        }
        let state = self.state.as_mut().unwrap();
        if waiting > state.wait && state.wait > 0 {
            emu.halt();
            return Ok(());
        }
        if depth == 0 || !cfg.wait_calls {
            state.waiting = waiting + 1;
        }
        state.expected_address += size as i128;
        let instruction = emu.disassemble_instruction(self, address);
        match instruction {
            Some(insn) => {
                self.state.as_mut().unwrap().invalid_instructions = 0;
                if cfg.show_code {
                    let m = self.state_log(&format!("{} {}", insn.mnemonic, insn.op_str));
                    self.log_always(&m);
                }
            }
            None => {
                let state = self.state.as_mut().unwrap();
                let iv = state.invalid_instructions + 1;
                state.invalid_instructions += iv;
                let m = self.state_log("unrecognized instruction");
                self.args.log_debug(m);
                if iv > 2 {
                    emu.halt();
                }
            }
        }
        Ok(())
    }
}

/// `VStackEmulator.stackrange()`
fn stackrange(emu: &Emulator) -> Range {
    match emu.stack_base {
        None => Range::new(0, 0),
        Some(base) => Range::new(base, base + emu.stack_size),
    }
}

fn big_i128(v: &BigInt, what: &str) -> Result<i128> {
    v.to_i128().ok_or_else(|| Error::Overflow(format!("the {} is too large", what)))
}

impl Unit for VStack {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        units::engine(args)?;
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let engine = units::engine(args)?;
        args.log_debug(format!("attempting to use {}", engine.name()));
        units::require_unicorn(engine)?;
        let arch = units::arch(args)?;
        let base = units::base(args)?;
        let block_size = big_i128(&args.int("block_size")?, "block size")?;
        let stack_size = big_i128(&args.int("stack_size")?, "stack size")?;
        let hooks = Hooks { api_call: true, ..Hooks::default_set() };
        let input = data.data.clone();
        let mut emu = Emulator::new(&input, base, arch, hooks, block_size, stack_size).map_err(EmuError::into_error)?;

        let (wait_start, wait_stop, wait_step) = match args.get("wait") {
            Arg::Slice(SliceVal::Int(i)) => (Some(i.clone()), Some(i.clone()), Some(BigInt::from(1))),
            Arg::Slice(SliceVal::Slice(a, b, c)) => {
                match (a, b) {
                    (Some(a), Some(b)) => {
                        if a < b {
                            return Err(Error::Value("invalid wait format".into()));
                        }
                    }
                    (a, b) => {
                        let tn = |v: &Option<BigInt>| if v.is_some() { "int" } else { "NoneType" };
                        return Err(Error::Type(format!(
                            "'<' not supported between instances of '{}' and '{}'",
                            tn(a),
                            tn(b)
                        )));
                    }
                }
                (a.clone(), b.clone(), c.clone())
            }
            Arg::Int(i) => (Some(i.clone()), Some(i.clone()), Some(BigInt::from(1))),
            _ => return Err(Error::Type("invalid wait argument".into())),
        };
        let show = |v: &Option<BigInt>| v.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "None".into());
        args.log_info(format!("setting wait to: {}:{}:{}", show(&wait_start), show(&wait_stop), show(&wait_step)));

        let write_range = match args.opt_slice("write_range")? {
            Some(s) => s.clone(),
            None => SliceVal::Slice(Some(BigInt::from(1)), None, None),
        };
        let cfg = Config {
            wait_calls: args.flag("wait_calls"),
            skip_calls: args.count("skip_calls"),
            write_range,
            wait_start: wait_start.clone(),
            wait_stop,
            wait_step,
            block_size,
            max_visits: big_i128(&args.int("max_visits")?, "visit count")?,
            log_stack_cookies: args.flag("log_stack_cookies"),
            log_writes_in_calls: args.flag("log_writes_in_calls"),
            log_stack_addresses: args.flag("log_stack_addresses"),
            log_other_addresses: args.flag("log_other_addresses"),
            log_zero_overwrites: args.flag("log_zero_overwrites"),
            show_apis: args.flag("show_apis"),
            show_code: args.flag("show_code"),
            show_memory: args.flag("show_memory"),
        };
        let mut handler = VStackHandler { cfg: &cfg, args, state: None };
        emu.reset(&mut handler).map_err(EmuError::into_error)?;

        let stack_push: Vec<String> = match args.get("stack_push") {
            Arg::List(items) => items
                .iter()
                .map(|a| match a {
                    Arg::Str(s) => s.clone(),
                    _ => String::new(),
                })
                .collect(),
            _ => Vec::new(),
        };
        let mut register_values: Vec<(Register, Value)> = Vec::new();
        if args.flag("registers") || !stack_push.is_empty() {
            for var in data.meta.keys() {
                let Some(found) = emu.lookup_register(&var) else { continue };
                let register = found.map_err(EmuError::into_error)?;
                let value = data.meta.get(&var, &data.data).unwrap_or(Value::None);
                data.meta.discard(&var);
                match register_values.iter_mut().find(|(r, _)| r.code == register.code && r.size == register.size) {
                    Some(entry) => entry.1 = value,
                    None => register_values.push((register, value)),
                }
            }
        }

        let mut addresses: Vec<Cursor> = Vec::new();
        for a in args.list("address") {
            let Arg::Str(a) = a else { continue };
            addresses.push(units::parse_address(data, &emu.exe, a)?);
        }
        if addresses.is_empty() {
            let (symbols, error) = emu.exe.symbols();
            let mut found = false;
            for symbol in symbols {
                if symbol.name.is_none() {
                    addresses.push(Cursor { start: Some(BigInt::from(symbol.address)), stop: None });
                    found = true;
                    break;
                }
            }
            if !found {
                if let Some(error) = error {
                    return Err(error.into());
                }
            }
        }

        let patch_range = match args.opt_slice("patch_range")? {
            Some(s) => s.clone(),
            None => SliceVal::Slice(Some(BigInt::from(5)), None, None),
        };
        let wait_init = match &wait_start {
            Some(w) => big_i128(w, "wait")?,
            None => return Err(Error::Type("wait is not an integer".into())),
        };
        for cursor in addresses {
            let start = match &cursor.start {
                Some(s) => Some(big_i128(s, "address")?),
                None => None,
            };
            let stop = match &cursor.stop {
                Some(s) => Some(big_i128(s, "address")?),
                None => None,
            };
            let Some(start) = start else {
                return Err(Error::Type("unsupported operand type(s) for -: 'NoneType' and 'int'".into()));
            };
            let state = State {
                expected_address: start,
                address_width: (emu.pointer_size() / 4) as usize,
                wait: wait_init,
                waiting: 0,
                callstack: Vec::new(),
                retaddr: None,
                stop,
                previous_address: 0,
                callstack_ceiling: 0,
                invalid_instructions: 0,
                synthesized: IndexMap::new(),
                ticks: None,
                visits: HashMap::new(),
                memory: MemoryIntervalUnion::new(),
                init_registers: Vec::new(),
                last_read: None,
                last_api: None,
            };
            handler.state = Some(state);
            emu.reset(&mut handler).map_err(EmuError::into_error)?;
            let gprs = emu.general_purpose_registers();
            for reg in &gprs {
                emu.set_register(reg.code, 0).map_err(EmuError::into_error)?;
            }
            for (reg, _) in &register_values {
                emu.set_register(reg.code, 1).map_err(EmuError::into_error)?;
            }
            for reg in &gprs {
                if emu.get_register(reg.code).map_err(EmuError::into_error)? == 0 {
                    handler.state.as_mut().unwrap().init_registers.push(reg.clone());
                }
            }
            for (reg, value) in &register_values {
                let bytes = match value {
                    Value::Int(i) => {
                        args.log_info(format!("setting {} to integer value 0x{:X}", reg.name, i));
                        let v = big_to_u128(i);
                        emu.set_register(reg.code, v).map_err(EmuError::into_error)?;
                        continue;
                    }
                    Value::Bool(b) => {
                        args.log_info(format!("setting {} to integer value 0x{:X}", reg.name, *b as u8));
                        emu.set_register(reg.code, *b as u128).map_err(EmuError::into_error)?;
                        continue;
                    }
                    Value::Str(s) => s.as_bytes().to_vec(),
                    Value::Bytes(b) => b.clone(),
                    other => {
                        args.log_warn(format!("canot interpret value of type {} for register {}", other.type_name(), reg.name));
                        continue;
                    }
                };
                let at = emu.malloc(bytes.len() as i128).map_err(EmuError::into_error)?;
                emu.mem_write(&mut handler, at, &bytes).map_err(EmuError::into_error)?;
                emu.set_register(reg.code, at as u128).map_err(EmuError::into_error)?;
                args.log_info(format!("setting {} to mapped buffer of size 0x{:X}", reg.name, bytes.len()));
            }
            for name in &stack_push {
                let reg = match emu.lookup_register(name) {
                    None => return Err(Error::Key(crate::value::str_repr(&units::casefold(name)))),
                    Some(r) => r.map_err(EmuError::into_error)?,
                };
                emu.push_register(&mut handler, &reg).map_err(EmuError::into_error)?;
            }
            let timeout = args.int("timeout")?;
            if !num_traits::Zero::is_zero(&timeout) {
                args.log_info(format!("setting timeout of {} steps", timeout));
                handler.state.as_mut().unwrap().ticks = Some(big_i128(&timeout, "timeout")?);
            }
            let start_emu = emu.base_exe_to_emu(start);
            let stop_emu = stop.map(|s| emu.base_exe_to_emu(s));
            if start_emu < 0 || start_emu > u64::MAX as i128 {
                return Err(Error::Overflow("the start address is out of range".into()));
            }
            let result = emu.emulate(&mut handler, start_emu as u64, stop_emu.map(|s| s as u64), None);
            if let Err(e) = result {
                if e.is_emulation() {
                    args.log_info(format!("emulation halted with error: {}", e.message()));
                } else {
                    return Err(e.into_error());
                }
            }
            let state = handler.state.as_ref().unwrap();
            for (patch, api) in &state.synthesized {
                out.emit_chunk(Chunk::labelled(patch.clone(), [("addr", Value::Str(api.clone()))]));
            }
            let valid = Bounds::new(&patch_range)?;
            for (base, patch) in state.memory.iter() {
                if !valid.contains(patch.len() as i128) || !patch.iter().any(|b| *b != 0) {
                    continue;
                }
                args.log_info(format!("memory patch at {} of size {}", state.fmt(base), patch.len()));
                out.emit_chunk(Chunk::labelled(patch.clone(), [("addr", Value::int(base))]));
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::get_executable_type(data).map(|_| true)
    }
}

fn big_to_u128(i: &BigInt) -> u128 {
    // the Python binding truncates the integer to the width of its C type
    let (sign, digits) = i.to_u64_digits();
    let mut v: u128 = 0;
    for (k, d) in digits.iter().enumerate().take(2) {
        v |= (*d as u128) << (64 * k);
    }
    if sign == num_bigint::Sign::Minus {
        v = v.wrapping_neg();
    }
    v
}
