//! `vsnip`: extracts data from an executable by its virtual address.

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::multibin::SliceVal;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::{py_slice, Executable};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Extract one or more data chunks from PE, ELF, and MachO executables based on their respective
/// virtual address.
#[derive(Default)]
pub struct VSnip;

fn number(value: &Option<BigInt>) -> Result<Option<i128>> {
    match value {
        None => Ok(None),
        Some(value) => value.to_i128().map(Some).ok_or_else(|| Error::Overflow("the address is too large".into())),
    }
}

/// `MemoryArea`.
struct MemoryArea {
    start: Option<i128>,
    count: Option<i128>,
    align: i128,
}

impl MemoryArea {
    fn new(start: Option<i128>, stop: Option<i128>, step: Option<i128>, bounded: bool) -> Result<MemoryArea> {
        let Some(start) = start else {
            return Ok(MemoryArea { start: stop, count: None, align: 1 });
        };
        let mut count = stop;
        let align = match step {
            None | Some(0) => 1,
            Some(step) => step,
        };
        if bounded {
            let Some(stop) = stop else {
                return Err(Error::Type("unsupported operand type(s) for -: 'NoneType' and 'int'".into()));
            };
            let length = stop - start;
            if length < 0 {
                return Err(Error::Value(format!("Invalid bounds: {:#x}-{:#x}", start, stop)));
            }
            count = Some(length);
        }
        Ok(MemoryArea { start: Some(start), count, align })
    }
}

/// `data.find(needle, start)` for a start that is not negative.
fn find(data: &[u8], needle: &[u8], start: i128) -> Option<usize> {
    if start < 0 || start > data.len() as i128 {
        return None;
    }
    let start = start as usize;
    if needle.is_empty() {
        return Some(start);
    }
    data[start..].windows(needle.len()).position(|w| w == needle).map(|k| k + start)
}

impl Unit for VSnip {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let until = !args.get("until").is_empty();
        if [until, args.flag("utf16"), args.flag("ascii")].iter().filter(|x| **x).count() > 1 {
            return Err(Error::Value("Only one of utf16, ascii, and until can be specified.".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let bounded = args.flag("bounded");
        let mut until: &[u8] = args.opt_bytes("until")?.unwrap_or(b"");
        let utf16 = args.flag("utf16");
        if args.flag("ascii") {
            until = b"\0";
        }
        if utf16 {
            until = b"\0\0";
        }
        let base = super::vaddr::base(args)?;
        let bytes = &data.data;
        let exe = Executable::load(bytes, base)?;
        for addr in args.slices("addresses")? {
            let (start, stop, step) = match &addr {
                SliceVal::Int(value) => (None, Some(value.clone()), None),
                SliceVal::Slice(a, b, c) => (a.clone(), b.clone(), c.clone()),
            };
            let step = if utf16 { Some(2) } else { number(&step)? };
            let area = MemoryArea::new(number(&start)?, number(&stop)?, step, bounded)?;
            let Some(start) = area.start else {
                return Err(Error::Type("'<=' not supported between instances of 'int' and 'NoneType'".into()));
            };
            let location = exe.location_from_address(start)?;
            let offset = location.physical.position;
            let max_offset = location.physical.bounds.upper;
            let mut end;
            if until.is_empty() {
                end = max_offset;
            } else {
                end = offset - 1;
                loop {
                    end = match find(bytes, until, end + 1) {
                        Some(position) => position as i128,
                        None => -1,
                    };
                    if !(offset <= end && end < max_offset) {
                        return Err(crate::extract::end_of_string_not_found());
                    }
                    if (end - offset) % area.align == 0 {
                        break;
                    }
                }
            }
            if let Some(count) = area.count.filter(|count| *count != 0) {
                end = end.min(offset + count);
            }
            out.emit_chunk(Chunk::labelled(
                py_slice(bytes, offset, end).to_vec(),
                [("start", Value::int(offset)), ("end", Value::int(end))],
            ));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::get_executable_type(data).map(|_| true)
    }
}
