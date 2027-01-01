//! `pedebloat`: removes junk data from the overlay, the resources and the sections of a PE file.

use num_traits::ToPrimitive;

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::pefile::{Pe, ResourceDirectory};
use crate::unit::{Out, Unit};

/// Remove junk or excess data from PE files.
#[derive(Default)]
pub struct PeDebloat;

const MB: usize = 1_000_000;

/// The member names of `refinery.units.formats.pe.perc.RSRC`.
fn rsrc_name(id: i128) -> Option<&'static str> {
    Some(match id {
        0x01 => "CURSOR",
        0x02 => "BITMAP",
        0x03 => "ICON",
        0x04 => "MENU",
        0x05 => "DIALOG",
        0x06 => "STRING",
        0x07 => "FONTDIR",
        0x08 => "FONT",
        0x09 => "ACCELERATOR",
        0x0A => "RCDATA",
        0x0B => "MESSAGETABLE",
        0x0E => "ICON_GROUP",
        0x10 => "VERSION",
        0x11 => "DLGINCLUDE",
        0x13 => "PLUGPLAY",
        0x14 => "VXD",
        0x15 => "ANICURSOR",
        0x16 => "ANIICON",
        0x17 => "HTML",
        0x18 => "MANIFEST",
        _ => return None,
    })
}

/// `fnmatch.fnmatch` on Windows: both sides go through `os.path.normcase`.
fn fnmatch(name: &str, pattern: &str) -> bool {
    let norm = |s: &str| s.replace('/', "\\").to_lowercase();
    crate::args::multibin::fnmatch(&norm(name), &norm(pattern))
}

/// `Executable.ascii` for a byte string: cut at the first zero byte, decoded as Latin-1.
fn ascii(name: &[u8]) -> String {
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    name[..end].iter().map(|b| *b as char).collect()
}

struct Settings {
    threshold: f64,
    size_limit: i128,
    keep_limit: bool,
    trim_code: bool,
    trim_rsrc: bool,
    names: Vec<String>,
}

fn pymod(a: i128, b: i128) -> Result<i128> {
    if b == 0 {
        return Err(Error::ZeroDivision("integer modulo by zero".into()));
    }
    Ok(a.rem_euclid(b) + if b < 0 && a.rem_euclid(b) != 0 { b } else { 0 })
}

fn compressed_size(data: &[u8]) -> usize {
    // The reference uses zlib at level 1; miniz differs in the exact size, which only matters
    // for buffers larger than the block size of the binary search.
    miniz_oxide::deflate::compress_to_vec_zlib(data, 1).len()
}

impl Settings {
    /// `_right_strip_data`.
    fn right_strip(&self, data: &[u8], alignment: i128, block_size: usize) -> Result<i128> {
        if data.is_empty() {
            return Ok(0);
        }
        let threshold = self.threshold;
        let length = data.len() as i128;
        let overhang = pymod(length, alignment)?;
        let mut result = overhang;
        if 0.0 < threshold && threshold < 1.0 {
            let ratio = |offset: usize| -> f64 {
                if offset == 0 {
                    return f64::INFINITY;
                }
                compressed_size(&data[..offset]) as f64 / offset as f64
            };
            let mut upper = data.len();
            let mut lower = result.clamp(0, length) as usize;
            if ratio(upper) <= threshold {
                while block_size < upper.saturating_sub(lower) && upper > lower {
                    let pivot = (lower + upper) / 2;
                    let r = ratio(pivot);
                    if r > threshold {
                        lower = pivot + 1;
                        continue;
                    }
                    upper = pivot;
                    if (r - threshold).abs() < 1e-10 {
                        break;
                    }
                }
            }
            result = upper as i128;
        } else if threshold == 0.0 {
            result = length;
        } else if threshold == 1.0 {
            result = 0;
        }
        let at = |k: i128| -> Option<u8> {
            let k = if k < 0 { k + length } else { k };
            data.get(usize::try_from(k).ok()?).copied()
        };
        while result > 1 && at(result - 2) == at(result - 1) {
            result -= 1;
        }
        result = result.max(overhang);
        if self.keep_limit {
            result = result.max(self.size_limit);
        }
        result += pymod(overhang - result, alignment)?;
        if result > length {
            let mut excess = result - length;
            excess += pymod(-excess, alignment)?;
            result -= excess;
        }
        Ok(result)
    }

    fn matches(&self, name: &str) -> bool {
        self.names.iter().any(|p| fnmatch(name, p))
    }
}

/// `BrokenLink`.
struct BrokenLink;

fn adjust_attributes(
    pe: &mut Pe,
    index: usize,
    gap_offset: i128,
    gap_size: i128,
    lower: Option<i128>,
    upper: Option<i128>,
    attributes: &[&str],
) -> std::result::Result<(), BrokenLink> {
    for attribute in attributes {
        let s = pe.s_mut(index);
        if !s.has(attribute) {
            continue;
        }
        let old = s.get(attribute);
        if old <= gap_offset {
            continue;
        }
        if lower.is_some_and(|l| old < l) || upper.is_some_and(|u| old > u) {
            continue;
        }
        let new = old - gap_size;
        if new < gap_offset {
            return Err(BrokenLink);
        }
        s.set(attribute, new);
    }
    Ok(())
}

/// `_adjust_offsets`.
fn adjust_offsets(pe: &mut Pe, gap_offset: i128, gap_size: i128) -> Result<()> {
    let base = pe.opt("ImageBase");
    let alignment = pe.opt("FileAlignment");
    let Some(rva_offset) = pe.get_rva_from_offset(gap_offset) else {
        return Err(Error::Type("unsupported operand type(s) for +: 'NoneType' and 'int'".into()));
    };
    let _tva_offset = rva_offset + base;
    let Some(section) = pe.get_section_by_offset(gap_offset) else {
        return Err(Error::Key("'NoneType' object has no attribute 'SizeOfRawData'".into()));
    };
    let sindex = pe.sections[section].index;
    let s = pe.s(sindex);
    let new_section_size = s.get("SizeOfRawData") - gap_size;
    if pymod(new_section_size, alignment)? != 0 {
        return Err(Error::Value(format!(
            "trimming 0x{:X} bytes from section {} of size 0x{:X} violates required section alignment of 0x{:X} bytes",
            gap_size,
            ascii(s.bytes("Name")),
            s.get("SizeOfRawData"),
            alignment
        )));
    }
    let inside = gap_offset - s.get("PointerToRawData");
    if inside > new_section_size {
        return Err(Error::Value(format!(
            "trimming from section {}; data extends {} beyond section",
            ascii(s.bytes("Name")),
            inside - new_section_size
        )));
    }
    let rva_lbound = s.get("VirtualAddress");
    let rva_ubound = s.get("VirtualAddress") + s.get("Misc_VirtualSize") - 1;
    let mut remove = Vec::new();
    for index in 0..pe.structures.len() {
        if !pe.structures[index].alive {
            continue;
        }
        let old_offset = pe.structures[index].offset;
        // PYTHON_BUGS (bugs/executable.md): the reference moves the structure to the old
        // offset minus the offset of the gap, not minus its size.
        let new_offset = old_offset - gap_offset;
        if old_offset > gap_offset {
            if old_offset < gap_offset + gap_size {
                remove.push(index);
                continue;
            }
            if pe.structures[index].is_section && pymod(new_offset, alignment)? != 0 {
                return Err(Error::Value(format!(
                    "structure {} would be moved to offset 0x{:X}, violating section alignment value 0x{:X}.",
                    pe.structures[index].format.name, new_offset, alignment
                )));
            }
            pe.structures[index].offset = new_offset;
        }
        let groups: [(i128, Option<i128>, Option<i128>, &[&str]); 2] = [
            (
                rva_offset,
                Some(rva_lbound),
                Some(rva_ubound),
                &[
                    "OffsetToData",
                    "AddressOfData",
                    "VirtualAddress",
                    "AddressOfNames",
                    "AddressOfNameOrdinals",
                    "AddressOfFunctions",
                    "AddressOfEntryPoint",
                    "AddressOfRawData",
                    "BaseOfCode",
                    "BaseOfData",
                ],
            ),
            (gap_offset, None, None, &["OffsetModuleName", "PointerToRawData"]),
        ];
        let mut broken = false;
        for (gap, lower, upper, attributes) in groups {
            if adjust_attributes(pe, index, gap, gap_size, lower, upper, attributes).is_err() {
                broken = true;
                break;
            }
        }
        if broken {
            remove.push(index);
        }
    }
    for index in remove {
        pe.structures[index].alive = false;
    }
    pe.s_mut(sindex).set("SizeOfRawData", new_section_size);
    Ok(())
}

fn find_bloated(
    pe: &Pe,
    settings: &Settings,
    directory: &ResourceDirectory,
    level: usize,
    path: &[String],
    out: &mut Vec<(String, usize)>,
) {
    for entry in &directory.entries {
        let mut name: Option<String> = entry.name.as_ref().map(|n| n.text());
        if entry.name.is_none() {
            if let Some(id) = entry.id {
                name = Some(match (level, rsrc_name(id)) {
                    (0, Some(text)) => text.to_string(),
                    _ => id.to_string(),
                });
            }
        }
        let name = match name {
            Some(text) if !text.is_empty() => text,
            _ => "?".to_string(),
        };
        if entry.data_is_directory {
            if let Some(sub) = &entry.directory {
                let mut next = path.to_vec();
                next.push(name);
                find_bloated(pe, settings, sub, level + 1, &next, out);
            }
            continue;
        }
        let Some(data) = entry.data else { continue };
        let mut full = path.to_vec();
        full.push(name);
        let full = full.join("/");
        if pe.s(data).get("Size") <= settings.size_limit && !settings.matches(&full) {
            continue;
        }
        out.push((full, data));
    }
}

fn trim_resources(pe: &mut Pe, settings: &Settings) -> Result<i128> {
    let mut trimmed = 0;
    pe.parse_resource_directory();
    let Some(root) = pe.resources.clone() else { return Ok(0) };
    let mut bloated = Vec::new();
    find_bloated(pe, settings, &root, 0, &[], &mut bloated);
    for (_name, resource) in bloated {
        let rva = pe.s(resource).get("OffsetToData");
        let offset = pe.get_offset_from_rva(rva)?;
        let old_size = pe.s(resource).get("Size");
        let alignment = pe.opt("FileAlignment");
        let chunk = crate::executable::py_slice(&pe.data, offset, offset + old_size).to_vec();
        let new_size = settings.right_strip(&chunk, alignment, MB)?;
        let gap_size = old_size - new_size;
        let gap_offset = offset + new_size;
        if gap_size <= 0 {
            continue;
        }
        pe.s_mut(resource).set("Size", new_size);
        adjust_offsets(pe, gap_offset, gap_size)?;
        trimmed += gap_size;
        crate::executable::pefile::slice_assign(&mut pe.data, gap_offset, gap_offset + gap_size, &[]);
    }
    let Some(&directory) = pe.data_directory.get(2) else {
        return Err(Error::Index("list index out of range".into()));
    };
    let size = pe.s(directory).get("Size") - trimmed;
    pe.s_mut(directory).set("Size", size);
    Ok(trimmed)
}

fn trim_sections(pe: &mut Pe, settings: &Settings) -> Result<i128> {
    let mut trimmed = 0;
    for k in 0..pe.sections.len() {
        let s = pe.section(k);
        let offset = s.get("PointerToRawData");
        let name = ascii(s.bytes("Name"));
        let lower = name.to_lowercase();
        if !settings.trim_code && (lower == ".text" || lower == ".code") {
            continue;
        }
        if !settings.trim_rsrc && lower == ".rsrc" {
            continue;
        }
        let old_size = s.get("SizeOfRawData");
        if old_size <= settings.size_limit && !settings.matches(&name) {
            continue;
        }
        let alignment = pe.opt("FileAlignment");
        let chunk = crate::executable::py_slice(&pe.data, offset, offset + old_size).to_vec();
        let new_size = settings.right_strip(&chunk, alignment, MB)?;
        if new_size == old_size {
            continue;
        }
        let gap_size = old_size - new_size;
        let gap_offset = offset + new_size;
        if gap_size <= 0 {
            continue;
        }
        adjust_offsets(pe, gap_offset, gap_size)?;
        trimmed += gap_size;
        crate::executable::pefile::slice_assign(&mut pe.data, gap_offset, gap_offset + gap_size, &[]);
    }
    Ok(trimmed)
}

impl Unit for PeDebloat {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let aggressive = args.flag("aggressive");
        let sections = aggressive || args.flag("sections");
        let resources = aggressive || args.flag("resources");
        let threshold = if aggressive { 1.0 } else { args.opt_float("threshold")?.unwrap_or(0.05) };
        let size_limit = args
            .opt_int("size_limit")?
            .map(|v| v.to_i128().unwrap_or(i128::MAX))
            .unwrap_or(10_000_000);
        let names = args
            .list("names")
            .iter()
            .filter_map(|a| match a {
                Arg::Str(s) => Some(s.clone()),
                Arg::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
                _ => None,
            })
            .collect();
        let settings = Settings {
            threshold,
            size_limit,
            keep_limit: args.flag("keep_limit"),
            trim_code: args.flag("trim_code"),
            trim_rsrc: args.flag("trim_rsrc"),
            names,
        };
        let mut body = data.data.to_vec();
        let overlay_offset = super::overlay::overlay_size(&body, args)?;
        if body.len() as i128 - overlay_offset >= size_limit {
            let tail = crate::executable::py_slice(&body, overlay_offset, i128::MAX).to_vec();
            let length = settings.right_strip(&tail, 1, MB)?;
            let end = overlay_offset + length;
            crate::executable::pefile::slice_assign(&mut body, end, i128::MAX, &[]);
        }
        if !resources && !sections {
            out.emit(body);
            return Ok(());
        }
        let mut pe = Pe::parse(body)?;
        if resources {
            trim_resources(&mut pe, &settings)?;
        }
        if sections {
            trim_sections(&mut pe, &settings)?;
        }
        out.emit(pe.write()?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        super::overlay::handles(data)
    }
}
