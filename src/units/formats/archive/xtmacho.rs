//! `xtmacho`: extracts the individual executables from a Mach-O universal (fat) binary.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, log_info, Item, PathExtractor};
use crate::structures::StructReader;

/// Extract the individual executables from a MachO universal binary.
#[derive(Default)]
pub struct XtMachO;

const SIGNATURE_BE: &[u8] = b"\xCA\xFE\xBA\xBE";
const SIGNATURE_LE: &[u8] = b"\xBE\xBA\xFE\xCA";

/// The members of the `IntFlag` named `CPUType`, in the order of their definition.
const CPU_TYPES: &[(&str, u32)] = &[
    ("any", 0xFFFFFFFF),
    ("vax", 0x00000001),
    ("mc680x0", 0x00000006),
    ("x32", 0x00000007),
    ("x64", 0x01000007),
    ("mips", 0x00000008),
    ("mc98000", 0x0000000A),
    ("hppa", 0x0000000B),
    ("arm32", 0x0000000C),
    ("arm64", 0x0100000C),
    ("mc880000", 0x0000000D),
    ("sparc", 0x0000000E),
    ("i860", 0x0000000F),
    ("alpha", 0x00000010),
    ("ppc32", 0x00000012),
    ("ppc64", 0x01000012),
];

/// The `name` of `CPUType(value)` as Python 3.13 computes it for an `IntFlag` with the boundary
/// `KEEP`: a member, or the pseudo-member that `Flag._missing_` composes from the members with
/// a single bit, then from the other members that are contained in the value, followed by the
/// unknown remainder in decimal; `None` if no member is contained.
fn cpu_type_name(value: u32) -> Option<String> {
    if let Some((name, _)) = CPU_TYPES.iter().find(|(_, v)| *v == value) {
        return Some(name.to_string());
    }
    let singles: u32 = CPU_TYPES.iter().filter(|(_, v)| v.count_ones() == 1).fold(0, |a, (_, v)| a | v);
    let member_value = value & singles;
    let aliases = value & !singles;
    if member_value == 0 && aliases == 0 {
        return None;
    }
    let mut members: Vec<(&str, u32)> = Vec::new();
    let mut combined = 0u32;
    for bit in 0..32 {
        let v = 1u32 << bit;
        if member_value & v != 0 {
            if let Some(member) = CPU_TYPES.iter().find(|(_, m)| *m == v) {
                members.push(*member);
                combined |= v;
            }
        }
    }
    let mut value = value;
    if aliases != 0 {
        value = member_value | aliases;
        for member in CPU_TYPES {
            let (_, pv) = *member;
            if pv != 0 && !members.iter().any(|(_, m)| *m == pv) && pv & value == pv {
                members.push(*member);
                combined |= pv;
            }
        }
    }
    if combined == 0 {
        return None;
    }
    let unknown = value ^ combined;
    let mut name = members.iter().map(|(n, _)| *n).collect::<Vec<_>>().join("|");
    if unknown != 0 {
        name = format!("{}|{}", name, unknown);
    }
    Some(name)
}

impl PathExtractor for XtMachO {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let data = &data.data[..];
        let bigendian = match data.get(..4) {
            Some(SIGNATURE_BE) => true,
            Some(SIGNATURE_LE) => false,
            _ => return Err(Error::Value("Not a MachO universal binary; invalid magic header bytes.".into())),
        };
        let mut reader = StructReader::with_order(data, bigendian);
        reader.seekset(4);
        let mut count = reader.u32()?;
        log_info(args, format!("reading {} embedded executables", count));
        while count > 0 {
            let cputype = reader.u32()?;
            let _machine = reader.u32()?;
            let offset = reader.u32()?;
            let size = reader.u32()?;
            let item = reader.detour(|r| {
                r.seekset(offset as i64);
                r.read(Some(size as usize))
            });
            let _align = reader.u32()?;
            let name = cpu_type_name(cputype);
            log_info(
                args,
                format!(
                    "reading item of size 0x{:08X}, arch {}",
                    item.len(),
                    name.as_deref().unwrap_or("None")
                ),
            );
            // A path that is `None` in the reference becomes the string "None".
            items.push(archive::pack(args, name.unwrap_or_else(|| "None".to_string()), None, item)?);
            count -= 1;
        }
        Ok(())
    }

    fn separator(&self) -> Option<&'static str> {
        Some(".")
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        let head = data.get(..4);
        Some(head == Some(SIGNATURE_BE) || head == Some(SIGNATURE_LE))
    }
}

#[cfg(test)]
mod tests {
    use super::cpu_type_name;

    #[test]
    fn flag_names() {
        assert_eq!(cpu_type_name(0), None);
        assert_eq!(cpu_type_name(2), None);
        assert_eq!(cpu_type_name(3).as_deref(), Some("vax|2"));
        assert_eq!(cpu_type_name(0x17).as_deref(), Some("vax|alpha|mc680x0|x32|ppc32"));
        assert_eq!(cpu_type_name(0x01000001).as_deref(), Some("vax|16777216"));
        assert_eq!(
            cpu_type_name(0xFFFFFFFE).as_deref(),
            Some("mips|alpha|mc680x0|mc98000|arm32|arm64|sparc|ppc32|ppc64|4278190048")
        );
    }
}
