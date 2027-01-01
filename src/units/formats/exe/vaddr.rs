//! `vaddr`: converts a meta variable between a file offset and a virtual address.

use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::{Executable, LocationType};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Convert a file offset to a virtual address within PE, ELF, or MachO executables.
#[derive(Default)]
pub struct VAddr;

/// The base address that was given on the command line.
pub(super) fn base(args: &Args) -> Result<Option<i128>> {
    match args.opt_int("base")? {
        None => Ok(None),
        Some(base) => base.to_i128().map(Some).ok_or_else(|| Error::Overflow("the base address is too large".into())),
    }
}

fn convert(data: &mut Chunk, args: &Args, out: &mut Out, lt: LocationType) -> Result<()> {
    let base = base(args)?;
    let mut updates: Vec<(String, i128)> = Vec::new();
    {
        let Ok(exe) = Executable::load(&data.data, base) else {
            args.log_warn("unable to parse input as executable; no variable conversion was performed");
            out.pass(data);
            return Ok(());
        };
        let w = 2 + exe.pointer_size_in_bytes()? as usize * 2;
        for name in args.list("name") {
            let name = match name {
                crate::args::Arg::Str(name) => name.clone(),
                crate::args::Arg::Bytes(name) => String::from_utf8_lossy(name).into_owned(),
                _ => continue,
            };
            let pending = updates.iter().rev().find(|(n, _)| *n == name).map(|(_, v)| *v);
            let value = match pending {
                Some(value) => value,
                None => match data.var(&name) {
                    Some(Value::Int(value)) => value
                        .to_i128()
                        .ok_or_else(|| Error::Key(format!("Unable to find a segment that contains {}.", value)))?,
                    Some(Value::Bool(value)) => value as i128,
                    Some(_) => return Err(Error::Value(format!("The variable {} is not an integer.", name))),
                    None => return Err(Error::Key(name)),
                },
            };
            let pos = exe.lookup_location(value, lt)?;
            if args.logs(crate::log::Level::Debug) {
                args.log_debug(format!("determined location: {}", pos));
            }
            let val = if lt == LocationType::Physical { pos.virt.position } else { pos.physical.position };
            args.log_info(format!("{:#0w$x} to {:#0w$x}", value, val, w = w));
            updates.push((name, val));
        }
    }
    for (name, val) in updates {
        data.set_var(&name, Value::int(val));
    }
    out.pass(data);
    Ok(())
}

impl Unit for VAddr {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        convert(data, args, out, LocationType::Physical)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        convert(data, args, out, LocationType::Virtual)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::get_executable_type(data).map(|_| true)
    }
}
