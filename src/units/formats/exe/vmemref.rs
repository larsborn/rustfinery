//! `vmemref`: extracts the data that the functions of an executable reference.

use std::collections::{HashMap, HashSet, VecDeque};

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::{py_slice, Executable, Range};
use crate::smda::{self, Function, Report};
use crate::unit::{Out, Unit};

/// Scan a function in an executable for memory references and extract referenced data.
///
/// The unit expects an executable as input (PE/ELF/MachO) and scans a function at a given
/// virtual address for memory references. For each memory reference, the unit looks up the
/// corresponding section and file offset for the reference. It then returns all data from
/// that section starting at the given offset.
#[derive(Default)]
pub struct VMemRef;

fn big(value: &BigInt) -> i128 {
    value.to_i128().unwrap_or(if value.sign() == num_bigint::Sign::Minus { i128::MIN } else { i128::MAX })
}

/// `_memory_references`: the valid data addresses that the instructions of a function refer
/// to, directly or through up to `depth` dereferences of `count` consecutive pointers.
fn memory_references(
    exe: &Executable,
    report: &Report,
    function: &Function,
    codes: &[Range],
    depth: i128,
    count: i128,
    references: &mut HashMap<i128, i128>,
) -> Result<Vec<i128>> {
    let pointer_size = (exe.pointer_size()? / 8) as i128;
    let mut instructions: Vec<&smda::Instruction> = Vec::new();
    let mut offsets: HashSet<i128> = HashSet::new();
    for ins in function.instructions() {
        if offsets.insert(ins.offset) {
            instructions.push(ins);
        } else if let Some(slot) = instructions.iter_mut().find(|i| i.offset == ins.offset) {
            *slot = ins;
        }
    }
    let valid = |address: i128| -> bool {
        exe.contains(address) && !offsets.contains(&address) && !codes.iter().any(|c| c.contains(address))
    };
    let mut out = Vec::new();
    for op in instructions {
        let Some(refs) = report.data_refs(op) else { continue };
        for address in refs {
            let mut addresses = VecDeque::from([address]);
            while let Some(address) = addresses.pop_back() {
                if !valid(address) {
                    continue;
                }
                let visits = references.get(&address).copied().unwrap_or(0);
                if visits > depth {
                    continue;
                } else if visits == 0 {
                    out.push(address);
                }
                references.insert(address, visits + 1);
                let mut cursor = address;
                let mut k = 0;
                while k < count {
                    if let Ok(point) = exe.read_integer(cursor, Some(pointer_size)) {
                        addresses.push_front(big(&point));
                    }
                    cursor += pointer_size;
                    k += 1;
                }
            }
        }
    }
    Ok(out)
}

impl Unit for VMemRef {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let take = args.opt_int("take")?.map(|t| big(&t));
        let base = args.opt_int("base")?.map(|b| big(&b));
        let deref_count = big(&args.int("deref_count")?);
        let deref_depth = big(&args.int("deref_depth")?);
        let mut addresses: Vec<i128> = Vec::new();
        for item in args.list("address") {
            match item {
                Arg::Int(v) => addresses.push(big(v)),
                other => return Err(Error::Type(format!("invalid address argument: {:?}", other))),
            }
        }
        let input = data.data.clone();
        let exe = Executable::load(&input, base)?;
        let width = (exe.pointer_size()? / 4) as usize;

        args.log_info("disassembling and exploring call graph using smda");
        let graph = smda::disassemble_unmapped_buffer(&input).map_err(|e| match e.kind {
            "ValueError" => Error::Value(e.to_string()),
            "KeyError" => Error::Key(e.to_string()),
            "IndexError" => Error::Index(e.to_string()),
            "TypeError" => Error::Type(e.to_string()),
            _ => Error::Value(e.to_string()),
        })?;

        args.log_info("collecting code addresses for memory reference exclusion list");
        let mut visits: HashMap<i128, i128> = HashMap::new();
        let mut avoid: Vec<Range> = Vec::new();
        let (symbols, failure) = exe.symbols();
        for symbol in symbols {
            if !symbol.function || !symbol.exported {
                continue;
            }
            let bounds = exe.location_from_address(symbol.address)?.virt.bounds;
            if !avoid.contains(&bounds) {
                avoid.push(bounds);
            }
        }
        if let Some(failure) = failure {
            return Err(failure.into());
        }

        let reset = !addresses.is_empty();
        if addresses.is_empty() {
            args.log_info("scanning executable for functions");
            addresses = graph.function_offsets();
        }
        for a in addresses {
            if reset {
                visits.clear();
            }
            let Some((address, function)) =
                graph.functions.iter().min_by_key(|(offset, _)| ((*offset - a).abs(), *offset >= a))
            else {
                return Err(Error::Value("min() iterable argument is empty".into()));
            };
            args.log_debug(format!("scanning function: 0x{:0width$X}", address, width = width));
            let mut refs = memory_references(&exe, &graph, function, &avoid, deref_depth, deref_count, &mut visits)?;
            refs.sort();
            refs.reverse();
            let mut last_start: Option<i128> = None;
            for r in refs {
                match exe.location_from_address(r) {
                    Err(e) if e.kind == "CompartmentNotFound" => {
                        args.log_info(format!("memory reference could not be resolved: 0x{:0width$X}", r, width = width));
                    }
                    Err(e) => return Err(e.into()),
                    Ok(location) => {
                        let mut end = location.physical.bounds.upper;
                        if let Some(take) = take {
                            end = end.min(location.physical.position + take);
                        }
                        if let Some(last) = last_start {
                            end = end.min(last);
                        }
                        let start = location.physical.position;
                        last_start = Some(start);
                        out.emit(py_slice(exe.data(), start, end).to_vec());
                    }
                }
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::get_executable_type(data).map(|_| true)
    }
}
