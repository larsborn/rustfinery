//! `pemeta`: extracts metadata from PE files, optionally with imports and exports.
//!
//! A port of `refinery.units.formats.pe.pemeta` on top of the LIEF model in
//! `crate::executable::pe`. What the reference reads through LIEF's `ResourcesManager` (version
//! resource, icons, resource types) is ported in [`version`]; the digital signature part in
//! [`signature`].

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::pe::{self, machine, Binary, DebugKind, ParserConfig};
use crate::extract::date::DateTime;
use crate::extract::table;
use crate::json::{dict_set, Json};
use crate::unit::{Out, Unit};

mod rich;
mod crypto;
mod der;
mod signature;
mod textwrap;
mod version;

#[path = "../archive/chm/lcid.rs"]
#[allow(dead_code, clippy::duplicate_mod)]
mod lcid;

/// Extract metadata from PE files; Optionally includes imports and exports.
#[derive(Default)]
pub struct PeMeta {
    debug: bool,
    dotnet: bool,
    signatures: bool,
    timestamps: u32,
    version: bool,
    header: bool,
}

type Dict = Vec<(String, Json)>;

/// A failure of one of the parsers; the reference logs it and leaves the category out.
type Parsed = std::result::Result<Option<Json>, String>;

fn key(k: &str) -> String {
    k.to_string()
}

/// The name of a `lief.PE.Header.MACHINE_TYPES` value; `None` where LIEF returns an integer.
fn machine_name(value: u16) -> Option<&'static str> {
    Some(match value {
        0x0 => "UNKNOWN",
        0x184 => "ALPHA",
        0x284 => "ALPHA64",
        0x1D3 => "AM33",
        0x8664 => "AMD64",
        0x1C0 => "ARM",
        0x1C4 => "ARMNT",
        0xAA64 => "ARM64",
        0xEBC => "EBC",
        0x14C => "I386",
        0x200 => "IA64",
        0x6232 => "LOONGARCH32",
        0x6264 => "LOONGARCH64",
        0x9041 => "M32R",
        0x266 => "MIPS16",
        0x366 => "MIPSFPU",
        0x466 => "MIPSFPU16",
        0x1F0 => "POWERPC",
        0x1F1 => "POWERPCFP",
        0x1F2 => "POWERPCBE",
        0x166 => "R4000",
        0x1A2 => "SH3",
        0x1A3 => "SH3DSP",
        0x1A6 => "SH4",
        0x1A8 => "SH5",
        0x1C2 => "THUMB",
        0x169 => "WCEMIPSV2",
        0xA641 => "ARM64EC",
        0xA64E => "ARM64X",
        0x3A64 => "CHPE_X86",
        _ => return None,
    })
}

/// The name of a `lief.PE.OptionalHeader.SUBSYSTEM` value.
fn subsystem_name(value: u16) -> Option<&'static str> {
    Some(match value {
        0x0 => "UNKNOWN",
        0x1 => "NATIVE",
        0x2 => "WINDOWS_GUI",
        0x3 => "WINDOWS_CUI",
        0x5 => "OS2_CUI",
        0x7 => "POSIX_CUI",
        0x8 => "NATIVE_WINDOWS",
        0x9 => "WINDOWS_CE_GUI",
        0xA => "EFI_APPLICATION",
        0xB => "EFI_BOOT_SERVICE_DRIVER",
        0xC => "EFI_RUNTIME_DRIVER",
        0xD => "EFI_ROM",
        0xE => "XBOX",
        0x10 => "WINDOWS_BOOT_APPLICATION",
        _ => return None,
    })
}

/// `fixed_file_info_t.FILE_TYPE(value).name`.
fn file_type_name(value: u32) -> Option<&'static str> {
    Some(match value {
        0 => "UNKNOWN",
        1 => "APP",
        2 => "DLL",
        3 => "DRV",
        4 => "FONT",
        5 => "VXD",
        7 => "STATIC_LIB",
        _ => return None,
    })
}

/// `fixed_file_info_t.VERSION_OS(value).name`.
fn version_os_name(value: u32) -> Option<&'static str> {
    Some(match value {
        0x00000 => "UNKNOWN",
        0x10000 => "DOS",
        0x20000 => "OS216",
        0x30000 => "OS232",
        0x40000 => "NT",
        0x50000 => "WINCE",
        0x00001 => "WINDOWS16",
        0x00002 => "PM16",
        0x00003 => "PM32",
        0x00004 => "WINDOWS32",
        0x10001 => "DOS_WINDOWS16",
        0x10004 => "DOS_WINDOWS32",
        0x20002 => "OS216_PM16",
        0x30003 => "OS232_PM32",
        0x40004 => "NT_WINDOWS32",
        _ => return None,
    })
}

/// `fixed_file_info_t.FILE_TYPE_DETAILS(value).name` for the 32-bit subtype of the file: the
/// members of that enumeration carry a type tag above bit 32, so only zero has a name. The
/// reference therefore never shows a file subtype, see `temp/exe/pemeta/bugs.md`.
fn file_subtype_name(value: u32) -> Option<&'static str> {
    (value == 0).then_some("UNKNOWN")
}

/// `pemeta._CHARSET`.
fn charset(value: u32) -> Option<&'static str> {
    Some(match value {
        0x0000 => "7-bit ASCII",
        0x03A4 => "Japan (Shift ? JIS X-0208)",
        0x03B5 => "Korea (Shift ? KSC 5601)",
        0x03B6 => "Taiwan (Big5)",
        0x04B0 => "Unicode",
        0x04E2 => "Latin-2 (Eastern European)",
        0x04E3 => "Cyrillic",
        0x04E4 => "Multilingual",
        0x04E5 => "Greek",
        0x04E6 => "Turkish",
        0x04E7 => "Hebrew",
        0x04E8 => "Arabic",
        _ => return None,
    })
}

/// `pemeta._WINVER[major]`, then the minor version or else the entry for zero.
fn minimum_os(major: u16, minor: u16) -> &'static str {
    let table: &[(u16, &'static str)] = match major {
        3 => &[(0x00, "Windows NT 3"), (0x0A, "Windows NT 3.1"), (0x32, "Windows NT 3.5"), (0x33, "Windows NT 3.51")],
        4 => &[(0x00, "Windows 95"), (0x0A, "Windows 98")],
        5 => &[(0x00, "Windows 2000"), (0x5A, "Windows Me"), (0x01, "Windows XP"), (0x02, "Windows Server 2003")],
        6 => &[(0x00, "Windows Vista"), (0x01, "Windows 7"), (0x02, "Windows 8"), (0x03, "Windows 8.1")],
        10 => &[(0x00, "Windows 10")],
        _ => &[(0x00, "Unknown")],
    };
    table.iter().find(|(k, _)| *k == minor).or_else(|| table.first()).map(|(_, v)| *v).unwrap_or("Unknown")
}

/// `get_rich_info`: the product and the version of a Rich header entry, `None` if neither is
/// known (`VersionInfo.err`).
fn rich_info(vid: u32) -> Option<(String, String)> {
    let pid = (vid >> 16) as u16;
    let ver = (vid & 0xFFFF) as u16;
    let ver = rich::VER.iter().find(|(k, _, _)| *k == ver);
    let pid = rich::PID.iter().find(|(k, _)| *k == pid);
    if ver.is_none() && pid.is_none() {
        return None;
    }
    let ver = match ver {
        Some((_, ide, Some(suffix))) if !suffix.is_empty() => format!("{} {}", ide, suffix),
        Some((_, ide, _)) => ide.to_string(),
        None => "Unknown Version".to_string(),
    };
    let pid = pid.map(|(_, p)| p.to_string()).unwrap_or_else(|| "Unknown Type".to_string());
    Some((pid, ver))
}

/// `get_rich_short_pid`, padded to the width of the widest name; `None` where it raises.
fn rich_short_pid(pid: &str) -> Option<String> {
    let pid = pid.to_uppercase();
    let prefixes: [(&str, &str); 15] = [
        ("UTC", "STDLIB"),
        ("CVTRES", "CVTRES"),
        ("CVTOMF", "CVTOMF"),
        ("CVTPGD", "CVTPGD"),
        ("LINKER", "LINKER"),
        ("EXPORT", "EXPORT"),
        ("IMPORT", "IMPORT"),
        ("IMPLIB", "IMPORT"),
        ("ALIASOBJ", "OBJECT"),
        ("RESOURCE", "CVTRES"),
        ("PHX", "PHOENX"),
        ("PHOENIX", "PHOENX"),
        ("MASM", "MASM"),
        ("ILASM", "MSIL"),
        ("VISUALBASIC", "VB6OBJ"),
    ];
    prefixes.iter().find(|(p, _)| pid.starts_with(p)).map(|(_, short)| format!("{:>6}", short))
}

/// `str.isprintable`.
fn isprintable(text: &str) -> bool {
    text.chars().all(|c| {
        !(c.is_control()
            || matches!(c, '\u{AD}' | '\u{2028}' | '\u{2029}' | '\u{FEFF}')
            || (c.is_whitespace() && c != ' ')
            || ('\u{E000}'..='\u{F8FF}').contains(&c)
            || ('\u{F0000}'..).contains(&c))
    })
}

/// How the Python bindings of LIEF hand out a `std::string`: as `str` if it is valid UTF-8,
/// and as `bytes` otherwise.
fn lief_str(bytes: &[u8]) -> std::result::Result<String, Vec<u8>> {
    std::str::from_utf8(bytes).map(|s| s.to_string()).map_err(|_| bytes.to_vec())
}

/// `_STRING(value)` for a LIEF string: decoding bytes as UTF-8 fails because LIEF only hands
/// out bytes that are not valid UTF-8.
fn lief_string(bytes: &[u8]) -> std::result::Result<String, String> {
    lief_str(bytes).map_err(|_| "'utf-8' codec can't decode bytes".to_string())
}

fn date_utc(timestamp: i64) -> Json {
    match DateTime::from_timestamp_utc(timestamp) {
        Some(date) => Json::Str(date.isoformat()),
        None => Json::Null,
    }
}

/// `refinery.lib.dt.filetime` followed by `isoformat(' ', 'seconds')`.
fn filetime(value: u64) -> Option<String> {
    if value == 0 {
        return None;
    }
    let seconds = (value / 10_000_000) as i64;
    DateTime::from_timestamp_utc(seconds - 11_644_473_600).map(|date| format!("{}+00:00", date.isoformat()))
}

/// The tabular output of `JSONTableUnit.process`, with Python's `textwrap.wrap`; see
/// [`textwrap`] for why `crate::extract::table::emit` is not used here.
fn emit_table(parsed: &Json, out: &mut Out) -> Result<()> {
    let rows = crate::json::flattened(parsed, "", ".");
    let width = rows
        .iter()
        .map(|(k, _)| k.chars().count())
        .max()
        .ok_or_else(|| Error::Value("max() iterable argument is empty".into()))?;
    let tsize = table::terminal_size() as isize - width as isize - 4;
    for (k, value) in rows {
        let text = match value {
            Json::Str(s) => {
                let s = s.trim();
                if !isprintable(s) && s.chars().all(|c| (c as u32) < 0x100) {
                    s.chars().map(|c| format!("{:02x}", c as u32)).collect::<Vec<_>>().join(":")
                } else {
                    s.to_string()
                }
            }
            other => other.py_str().trim_end().to_string(),
        };
        let lines = textwrap::wrap(&text, tsize)
            .ok_or_else(|| Error::Value(format!("invalid width {} (must be > 0)", tsize)))?;
        let mut lines = lines.into_iter();
        let Some(first) = lines.next() else { continue };
        out.emit(format!("{:<width$} : {}", k, first, width = width).into_bytes());
        for line in lines {
            out.emit(format!("{:<width$}{}", "", line, width = width + 3).into_bytes());
        }
    }
    Ok(())
}

impl PeMeta {
    /// `_pe_address_width`.
    fn address_width(pe: &Binary, default: u32) -> u32 {
        if pe.header.characteristics & 0x40 != 0 {
            4
        } else if pe.header.machine == machine::I386 {
            8
        } else if pe.header.machine == machine::AMD64 || pe.header.machine == machine::IA64 {
            16
        } else {
            default
        }
    }

    /// `_vint`.
    fn vint(args: &Args, pe: &Binary, value: i128) -> Json {
        if !args.flag("tabular") {
            return Json::int(value);
        }
        let width = Self::address_width(pe, 16) as usize;
        Json::Str(format!("0x{:0width$X}", value, width = width))
    }

    fn parse_debug(pe: &Binary) -> Parsed {
        if !pe.has_debug() {
            return Ok(None);
        }
        let mut result = Vec::new();
        for entry in &pe.debug {
            if entry.kind_raw != pe::Debug::CODEVIEW {
                continue;
            }
            if let DebugKind::CodeViewPdb(pdb) = &entry.kind {
                result.push(Json::Object(vec![
                    (key("PdbPath"), Json::Str(lief_string(&pdb.filename)?)),
                    (key("PdbGUID"), Json::Str(pdb.guid())),
                    (key("PdbAge"), Json::int(pdb.age)),
                ]));
            }
        }
        if result.len() == 1 {
            return Ok(result.pop());
        }
        Ok(Some(Json::Array(result)))
    }

    fn parse_dotnet(args: &Args, pe: &Binary, data: &[u8]) -> Parsed {
        use crate::dotnet::header::{flag_names, table, DotNetHeader, NET_DIRECTORY_FLAGS};
        let header = DotNetHeader::new(data, true).map_err(|e| format!("{:?}", e))?;
        let tables = header.meta.streams.tables().map_err(|e| format!("{:?}", e))?;
        let mut info: Dict = vec![
            (
                key("RuntimeVersion"),
                Json::Str(format!("{}.{}", header.head.major_runtime_version, header.head.minor_runtime_version)),
            ),
            (key("Version"), Json::Str(format!("{}.{}", header.meta.major_version, header.meta.minor_version))),
            (key("VersionString"), Json::Str(header.meta.version_string.clone())),
        ];
        let flags = flag_names(header.head.flags as u64, NET_DIRECTORY_FLAGS);
        info.push((key("Flags"), Json::Array(flags.into_iter().map(Json::str).collect())));
        let assembly = tables.table(table::ASSEMBLY);
        if assembly.len() == 1 {
            let row = &assembly[0];
            // Columns: HashAlgId, MajorVersion, MinorVersion, BuildNumber, RevisionNumber,
            // Flags, PublicKey, Name, Culture.
            dict_set(&mut info, key("AssemblyName"), Json::str(row.str(7)));
            dict_set(
                &mut info,
                key("Release"),
                Json::Str(format!("{}.{}.{}.{}", row.int(1), row.int(2), row.int(3), row.int(4))),
            );
        }
        let entry = header.head.entry_point_token as i128 + pe.optional_header.imagebase as i128;
        dict_set(&mut info, key("EntryPoint"), Self::vint(args, pe, entry));
        let module = tables.table(table::MODULE);
        if module.len() == 1 {
            // Columns: Generation, Name, MvId, EncId, EncBaseId.
            dict_set(&mut info, key("ModuleName"), Json::str(module[0].str(1)));
        }
        Ok(Some(Json::Object(info)))
    }

    fn parse_header(args: &Args, pe: &Binary) -> Parsed {
        let tabular = args.flag("tabular");
        let oh = &pe.optional_header;
        let machine = machine_name(pe.header.machine)
            .ok_or_else(|| "'int' object has no attribute 'name'".to_string())?;
        let subsystem =
            subsystem_name(oh.subsystem).ok_or_else(|| "'int' object has no attribute 'name'".to_string())?;
        let mut info: Dict = vec![
            (key("Machine"), Json::str(machine)),
            (key("Subsystem"), Json::str(subsystem)),
            (key("MinimumOS"), Json::str(minimum_os(oh.major_operating_system_version, oh.minor_operating_system_version))),
        ];
        if let Some(export) = &pe.export {
            let name = lief_string(&export.name)?;
            if isprintable(&name) {
                info.push((key("ExportName"), Json::Str(name)));
            }
        }
        if let Some(rich_header) = &pe.rich_header {
            let mut rich = Vec::new();
            let mut cw = 0;
            // Both `max()` and `get_rich_short_pid` can fail with `-t`, see temp/exe/pemeta/bugs.md.
            if tabular {
                cw = rich_header
                    .entries
                    .iter()
                    .map(|e| e.count.to_string().len())
                    .max()
                    .ok_or_else(|| "max() iterable argument is empty".to_string())?;
            }
            for entry in &rich_header.entries {
                let idv = entry.build_id as u32 | (entry.id as u32) << 16;
                let Some((pid, ver)) = rich_info(idv) else { continue };
                let pid = pid.to_uppercase();
                if tabular {
                    let short = rich_short_pid(&pid).ok_or_else(|| pid.clone())?;
                    rich.push(Json::Str(format!("[{:08x}] {:0>cw$} {} {}", idv, entry.count, short, ver, cw = cw)));
                } else {
                    rich.push(Json::Object(vec![
                        (key("Counter"), Json::int(entry.count)),
                        (key("Encoded"), Json::Str(format!("{:08x}", idv))),
                        (key("Library"), Json::Str(pid)),
                        (key("Product"), Json::Str(ver)),
                    ]));
                }
            }
            info.push((key("RICH"), Json::Array(rich)));
        }
        let characteristics = pe.header.characteristics;
        for (spec, flag) in [("EXE", 0x2u16), ("DLL", 0x2000), ("SYS", 0x1000)] {
            if characteristics & flag != 0 {
                dict_set(&mut info, key("Type"), Json::str(spec));
            }
        }
        let base = oh.imagebase as i128;
        info.push((key("ImageBase"), Self::vint(args, pe, base)));
        info.push((key("ImageSize"), Self::vint(args, pe, oh.sizeof_image as i128)));
        // The reference passes LIEF's binary wrapped in a `NoLoggingProxy`, which also wraps the
        // `None` that `data_directory` returns when no directory was read; that proxy is true
        // and has no attribute `rva` (temp/exe/pemeta/bugs.md).
        if pe.data_directory(pe::DirectoryType::CertificateTable).is_none() {
            return Err("'NoneType' object has no attribute 'rva'".into());
        }
        let size = super::overlay::get_pe_size_of(pe, true, true, true, true, false);
        info.push((key("ComputedSize"), Json::int(size)));
        info.push((key("Bits"), Json::int(4 * Self::address_width(pe, 16))));
        info.push((key("EntryPoint"), Self::vint(args, pe, oh.addressof_entrypoint as i128 + base)));
        Ok(Some(Json::Object(info)))
    }

    fn parse_version(args: &Args, pe: &Binary) -> Parsed {
        let Some(root) = &pe.resources else { return Ok(None) };
        if !version::has_version(root) {
            return Ok(None);
        }
        let versions = version::versions(root);
        let first = versions.first().ok_or_else(|| "list index out of range".to_string())?;
        let mut info: Dict = Vec::new();
        if let Some(tables) = &first.string_file_info {
            for entries in tables {
                let mut decoded: Vec<(String, String)> = Vec::new();
                for (k, v) in entries {
                    let k = String::from_utf16(k).map_err(|_| "illegal UTF-16 surrogate".to_string())?;
                    let v = String::from_utf16(v).map_err(|_| "illegal UTF-16 surrogate".to_string())?;
                    dict_set(&mut decoded, k, v);
                }
                let mut replaced: Vec<(String, String)> = Vec::new();
                for (k, v) in decoded {
                    dict_set(&mut replaced, k.replace(' ', ""), v);
                }
                for (k, v) in replaced {
                    dict_set(&mut info, k, Json::Str(v));
                }
            }
        }
        // `next(iter(icons))` raises for an empty list, and the language lookups use the wrong
        // numbers, see temp/exe/pemeta/bugs.md.
        if version::has_icons(root) {
            let (lang, sublang) =
                version::first_icon_language(root).ok_or_else(|| "StopIteration".to_string())?;
            dict_set(&mut info, key("LangID"), Self::vint(args, pe, ((lang as i128) << 16) | sublang as i128));
            dict_set(&mut info, key("Language"), Json::str(lcid::language_name(lang).unwrap_or("Language Neutral")));
            dict_set(&mut info, key("Charset"), Json::str(charset(sublang).unwrap_or("Unknown Charset")));
        }
        let mut pages = Vec::new();
        for kind in version::get_types(root) {
            if let Some(node) = version::get_node_type(root, kind) {
                version::code_pages(node, &mut pages);
            }
        }
        pages.sort_unstable();
        pages.dedup();
        if pages.len() == 1 {
            dict_set(&mut info, key("CodePage"), Json::int(pages[0]));
        }
        let fi = &first.file_info;
        for (name, value, lookup) in [
            ("FileType", fi.file_type, file_type_name as fn(u32) -> Option<&'static str>),
            ("OSName", fi.file_os, version_os_name),
            ("FileSubType", fi.file_subtype, file_subtype_name),
        ] {
            if value == 0 {
                continue;
            }
            if let Some(n) = lookup(value) {
                dict_set(&mut info, key(name), Json::str(n));
            }
        }
        if let Some(stamp) = filetime((fi.file_date_ms as u64) << 32 | fi.file_date_ls as u64) {
            dict_set(&mut info, key("Timestamp"), Json::Str(stamp));
        }
        let vs = |hi: u32, lo: u32| format!("{}.{}.{}.{}", hi >> 16, hi & 0xFFFF, lo >> 16, lo & 0xFFFF);
        dict_set(&mut info, key("ProductVersion"), Json::Str(vs(fi.product_version_ms, fi.product_version_ls)));
        dict_set(&mut info, key("FileVersion"), Json::Str(vs(fi.file_version_ms, fi.file_version_ls)));
        Ok(Some(Json::Object(info)))
    }

    fn parse_imports(args: &Args, pe: &Binary, addresses: bool) -> Parsed {
        let mut info: Vec<(String, Vec<Json>)> = Vec::new();
        let add = |info: &mut Vec<(String, Vec<Json>)>, dll: String, name: String, value: i128| {
            let item = if addresses {
                Json::Object(vec![(key("Name"), Json::Str(name)), (key("Address"), Self::vint(args, pe, value))])
            } else {
                Json::Str(name)
            };
            if let Some((_, list)) = info.iter_mut().find(|(k, _)| *k == dll) {
                list.push(item);
            }
        };
        let ensure = |info: &mut Vec<(String, Vec<Json>)>, dll: &str| {
            if !info.iter().any(|(k, _)| k == dll) {
                info.push((dll.to_string(), Vec::new()));
            }
        };
        let strip = |dll: String| -> String {
            if dll.to_lowercase().ends_with(".dll") {
                let chars: Vec<char> = dll.chars().collect();
                chars[..chars.len() - 4].iter().collect()
            } else {
                dll
            }
        };
        for import in &pe.imports {
            let dll = strip(lief_string(&import.name)?);
            ensure(&mut info, &dll);
            for entry in &import.entries {
                let mut name = lief_string(&entry.name)?;
                if name.is_empty() {
                    name = format!("@{}", entry.ordinal());
                }
                add(&mut info, dll.clone(), name, entry.value() as i128);
            }
        }
        for import in &pe.delay_imports {
            let dll = strip(lief_string(&import.name)?);
            ensure(&mut info, &dll);
            for entry in &import.entries {
                let mut name = lief_string(&entry.name)?;
                if name.is_empty() {
                    name = format!("@{}", entry.ordinal());
                }
                add(&mut info, dll.clone(), name, entry.value as i128);
            }
        }
        Ok(Some(Json::Object(info.into_iter().map(|(k, v)| (k, Json::Array(v))).collect())))
    }

    fn parse_exports(args: &Args, pe: &Binary, addresses: bool) -> Parsed {
        let Some(export) = &pe.export else { return Ok(None) };
        let base = pe.optional_header.imagebase as i128;
        let mut info: Dict = Vec::new();
        for (k, entry) in export.entries.iter().enumerate() {
            let k = k + 1;
            let mut name = match lief_str(&entry.name) {
                Ok(name) => name,
                Err(bytes) => bytes.iter().map(|b| *b as char).collect(),
            };
            if name.is_empty() {
                name = format!("@{}", k);
            }
            let item = if addresses {
                Json::Object(vec![
                    (key("Name"), Json::Str(name)),
                    (key("Address"), Self::vint(args, pe, entry.address as i128 + base)),
                ])
            } else {
                Json::Str(name)
            };
            info.push((k.to_string(), item));
        }
        Ok(Some(Json::Object(info)))
    }

    /// `parse_time_stamps`.
    fn parse_time_stamps(pe: &Binary, raw: bool, more_detail: bool) -> Result<Dict> {
        let dt = |ts: u32| -> Json {
            if raw {
                Json::int(ts)
            } else {
                date_utc(ts as i64)
            }
        };
        let mut info: Dict = Vec::new();
        info.push((key("Linker"), dt(pe.header.time_date_stamps)));
        // `_STRING(name, True)` keeps only the last four characters of a name that ends in
        // `.dll`, see temp/exe/pemeta/bugs.md.
        let short = |name: &[u8]| -> Result<String> {
            let name = lief_string(name).map_err(Error::Value)?;
            if name.to_lowercase().ends_with(".dll") {
                let chars: Vec<char> = name.chars().collect();
                return Ok(chars[chars.len() - 4..].iter().collect());
            }
            Ok(name)
        };
        let mut import_stamps: Vec<(String, u32)> = Vec::new();
        for entry in &pe.imports {
            let ts = entry.timedatestamp;
            if ts == 0 || ts == 0xFFFF_FFFF {
                continue;
            }
            dict_set(&mut import_stamps, short(&entry.name)?, ts);
        }
        let mut symbol_stamps: Vec<(String, u32)> = Vec::new();
        for entry in &pe.delay_imports {
            let ts = entry.timestamp;
            if ts == 0 || ts == 0xFFFF_FFFF {
                continue;
            }
            dict_set(&mut symbol_stamps, short(&entry.name)?, ts);
        }
        for (name, stamps) in [("Import", import_stamps), ("Symbol", symbol_stamps)] {
            if stamps.is_empty() {
                continue;
            }
            let dmin = stamps.iter().map(|(_, v)| *v).min().unwrap_or(0);
            let dmax = stamps.iter().map(|(_, v)| *v).max().unwrap_or(0);
            if !more_detail && (dmax as i64 - dmin as i64) < 2 * 60 * 60 {
                info.push((key(name), dt(dmin)));
            } else {
                info.push((key(name), Json::Object(stamps.into_iter().map(|(k, v)| (k, dt(v))).collect())));
            }
        }
        if let Some(export) = &pe.export {
            if export.timestamp != 0 {
                info.push((key("Export"), dt(export.timestamp)));
            }
        }
        if let Some(root) = &pe.resources {
            if let pe::resources::NodeKind::Directory { time_date_stamp, .. } = &root.kind {
                if *time_date_stamp != 0 {
                    if let Some(dos) = DateTime::from_dos(*time_date_stamp) {
                        info.push((key("Delphi"), Json::Str(dos.isoformat())));
                        info.push((key("RsrcTS"), dt(*time_date_stamp)));
                    }
                }
            }
        }
        Ok(info)
    }

    fn json(&self, args: &Args, data: &[u8]) -> Result<Dict> {
        let (d, n, s, p, v, h) = (self.debug, self.dotnet, self.signatures, self.timestamps, self.version, self.header);
        let e = args.count("exports");
        let i = args.count("imports");
        let config = ParserConfig {
            parse_exports: true,
            parse_imports: i > 0,
            parse_rsrc: v || p > 0,
            parse_reloc: false,
            parse_signature: p > 0 || s,
        };
        let pe = pe::parse(data, &config).ok_or_else(|| Error::Value("Input not recognized as a PE file.".into()))?;
        let mut result: Dict = Vec::new();
        let steps: [(u32, &str); 6] = [
            (d as u32, "Debug"),
            (n as u32, "DotNet"),
            (h as u32, "Header"),
            (v as u32, "Version"),
            (i, "Imports"),
            (e, "Exports"),
        ];
        for (switch, name) in steps {
            if switch == 0 {
                continue;
            }
            args.log_debug(format!("parsing: {}", name));
            let more = switch > 1;
            let parsed = match name {
                "Debug" => Self::parse_debug(&pe),
                "DotNet" => Self::parse_dotnet(args, &pe, data),
                "Header" => Self::parse_header(args, &pe),
                "Version" => Self::parse_version(args, &pe),
                "Imports" => Self::parse_imports(args, &pe, more),
                _ => Self::parse_exports(args, &pe, more),
            };
            match parsed {
                Err(error) => {
                    args.log_info(format!("failed to obtain {}: {}", name, error));
                }
                Ok(Some(info)) if info.truthy() => result.push((name.to_string(), info)),
                Ok(_) => {}
            }
        }
        let mut sig: Dict = Vec::new();
        if p > 0 || s {
            if let Some(info) = signature::signature(&pe, data) {
                sig = info;
            }
        }
        if p > 0 {
            let mut ts = Self::parse_time_stamps(&pe, args.flag("timeraw"), p > 1)?;
            if let Some((_, stamp)) = sig.iter().find(|(k, _)| k == "Timestamp") {
                dict_set(&mut ts, key("Signed"), stamp.clone());
            }
            result.push((key("TimeStamp"), Json::Object(ts)));
        }
        if !sig.is_empty() && s {
            result.push((key("Signature"), Json::Object(sig)));
        }
        Ok(result)
    }
}

impl Unit for PeMeta {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        self.debug = args.flag("debug");
        self.dotnet = args.flag("dotnet");
        self.signatures = args.flag("signatures");
        self.timestamps = args.count("timestamps");
        self.version = args.flag("version");
        self.header = args.flag("header");
        let any = self.debug || self.dotnet || self.signatures || self.timestamps > 0 || self.version || self.header;
        if !args.flag("custom") && !any {
            self.debug = true;
            self.dotnet = true;
            self.signatures = true;
            self.timestamps = 1;
            self.version = true;
            self.header = true;
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let result = Json::Object(self.json(args, &data.data)?);
        if !result.truthy() {
            return Ok(());
        }
        if !args.flag("tabular") {
            table::emit(args, Some(&result), out);
            return Ok(());
        }
        emit_table(&result, out)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::is_likely_pe(data).then_some(true)
    }
}
