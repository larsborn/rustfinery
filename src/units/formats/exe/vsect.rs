//! `vsect`: extracts the sections of an executable.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::executable::{py_slice, Executable};
use crate::extract::{Item, PathExtractor};
use crate::value::Value;

/// Extract sections/segments from PE, ELF, and MachO executables.
#[derive(Default)]
pub struct VSect;

impl PathExtractor for VSect {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let exe = Executable::load(&data.data, None)?;
        for (k, section) in exe.sections().into_iter().enumerate() {
            if section.synthetic && !args.flag("synthetic") {
                continue;
            }
            let start = section.physical.lower;
            let end = section.physical.upper;
            let va = section.virt.lower;
            let vs = section.virt.len();
            let mut name = section.name.clone();
            if name.is_empty() {
                let width = (exe.pointer_size()? / 4) as usize;
                let addr = format!("{:0width$X}", va, width = width);
                args.log_warn(format!("section {} had no name, synthesizing name from virtual address 0x{}", k, addr));
                name = format!(".{}", addr);
            }
            let mut item = Item::new(name, py_slice(&data.data, start, end))
                .with("start", Value::int(start))
                .with("end", Value::int(end));
            if args.flag("meta") {
                item = item.with("vaddr", Value::int(va)).with("vsize", Value::int(vs));
            }
            items.push(item);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::get_executable_type(data).map(|_| true)
    }
}
