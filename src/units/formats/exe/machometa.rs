//! `machometa`: metadata of Mach-O files as JSON or as a table.
//!
//! A port of `refinery.units.formats.macho.machometa` on top of the LIEF model in
//! `crate::executable::macho`. Each part of the output is computed by a resolver; where the
//! reference raises an exception inside a resolver (an enumeration value that LIEF cannot name,
//! a name that is not UTF-8, a truncated code signature), that part is left out, as in Python.
//!
//! Entitlements are read with the port of `plistlib` in `crate::units::formats::archive::dmg`.
//! The CMS signature blob of a code signature is described in Python by `pemeta.parse_signature`
//! (`refinery.lib.asn1`), which is not ported: a CMS blob that is not empty is skipped here, as
//! if Python had failed to parse it.

#[path = "../archive/dmg/plist.rs"]
#[allow(dead_code)]
mod plist;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::macho::{self, cpu, Binary, Category, CommandKind};
use crate::extract::table;
use crate::json::Json;
use crate::structures::StructReader;
use crate::unit::{Out, Unit};

use plist::{Object, Plist};

#[derive(Default)]
pub struct MachOMeta;

type Section = fn(&Binary, bool) -> Result<Json>;

fn fail() -> Error {
    Error::Value("resolver failed".into())
}

fn obj(items: Vec<(&str, Json)>) -> Json {
    Json::Object(items.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// `lief.string(name)` of a name that LIEF hands out: names that are not UTF-8 make Python
/// fail.
fn name(raw: &[u8]) -> Result<String> {
    String::from_utf8(raw.to_vec()).map_err(|_| Error::Value("'utf-8' codec can't decode".into()))
}

fn cpu_name(value: u32) -> Option<&'static str> {
    Some(match value {
        0xFFFF_FFFF => "ANY",
        7 => "X86",
        0x0100_0007 => "X86_64",
        8 => "MIPS",
        10 => "MC98000",
        11 => "HPPA",
        12 => "ARM",
        0x0100_000C => "ARM64",
        13 => "MC88000",
        14 => "SPARC",
        15 => "I860",
        16 => "ALPHA",
        18 => "POWERPC",
        0x0100_0012 => "POWERPC64",
        0x0100_0013 => "APPLE_GPU",
        0x0100_0014 => "AMD_GPU",
        0x0100_0015 => "INTEL_GPU",
        0x0100_0017 => "AIR64",
        _ => return None,
    })
}

const FILE_TYPES: [&str; 15] = [
    "UNKNOWN",
    "OBJECT",
    "EXECUTE",
    "FVMLIB",
    "CORE",
    "PRELOAD",
    "DYLIB",
    "DYLINKER",
    "BUNDLE",
    "DYLIB_STUB",
    "DSYM",
    "KEXT_BUNDLE",
    "FILESET",
    "GPU_EXECUTE",
    "GPU_DYLIB",
];

const FLAGS: [(&str, u32); 30] = [
    ("NOUNDEFS", 1),
    ("INCRLINK", 2),
    ("DYLDLINK", 4),
    ("BINDATLOAD", 8),
    ("PREBOUND", 16),
    ("SPLIT_SEGS", 32),
    ("LAZY_INIT", 64),
    ("TWOLEVEL", 128),
    ("FORCE_FLAT", 256),
    ("NOMULTIDEFS", 512),
    ("NOFIXPREBINDING", 1024),
    ("PREBINDABLE", 2048),
    ("ALLMODSBOUND", 4096),
    ("SUBSECTIONS_VIA_SYMBOLS", 8192),
    ("CANONICAL", 16384),
    ("WEAK_DEFINES", 32768),
    ("BINDS_TO_WEAK", 65536),
    ("ALLOW_STACK_EXECUTION", 131072),
    ("ROOT_SAFE", 262144),
    ("SETUID_SAFE", 524288),
    ("NO_REEXPORTED_DYLIBS", 1048576),
    ("PIE", 2097152),
    ("DEAD_STRIPPABLE_DYLIB", 4194304),
    ("HAS_TLV_DESCRIPTORS", 8388608),
    ("NO_HEAP_EXECUTION", 16777216),
    ("APP_EXTENSION_SAFE", 33554432),
    ("NLIST_OUTOFSYNC_WITH_DYLDINFO", 67108864),
    ("SIM_SUPPORT", 134217728),
    ("IMPLICIT_PAGEZERO", 268435456),
    ("DYLIB_IN_CACHE", 2147483648),
];

fn platform_name(value: u32) -> Option<&'static str> {
    const NAMES: [&str; 25] = [
        "UNKNOWN",
        "MACOS",
        "IOS",
        "TVOS",
        "WATCHOS",
        "BRIDGEOS",
        "MAC_CATALYST",
        "IOS_SIMULATOR",
        "TVOS_SIMULATOR",
        "WATCHOS_SIMULATOR",
        "DRIVERKIT",
        "VISIONOS",
        "VISIONOS_SIMULATOR",
        "FIRMWARE",
        "SEPOS",
        "MACOS_EXCLAVE_CORE",
        "MACOS_EXCLAVE_KIT",
        "IOS_EXCLAVE_CORE",
        "IOS_EXCLAVE_KIT",
        "TVOS_EXCLAVE_CORE",
        "TVOS_EXCLAVE_KIT",
        "WATCHOS_EXCLAVE_CORE",
        "WATCHOS_EXCLAVE_KIT",
        "VISIONOS_EXCLAVE_CORE",
        "VISIONOS_EXCLAVE_KIT",
    ];
    if value == 0xFFFF_FFFF {
        return Some("ANY");
    }
    NAMES.get(value as usize).copied()
}

/// `_CPU_SUBTYPES`.
fn cpu_subtype(cpu_type: u32, subtype: u32) -> Option<&'static str> {
    let table: &[(u32, &str)] = match cpu_type {
        cpu::X86 => &[(3, "ALL"), (4, "ARCH1")],
        cpu::X86_64 => &[(3, "ALL"), (8, "H")],
        cpu::POWERPC => &[
            (0, "ALL"),
            (1, "601"),
            (2, "602"),
            (3, "603"),
            (4, "603e"),
            (5, "603ev"),
            (6, "604"),
            (7, "604e"),
            (8, "620"),
            (9, "750"),
            (10, "7400"),
            (11, "7450"),
            (0x64, "970"),
        ],
        cpu::ARM => &[
            (0, "ALL"),
            (5, "V4T"),
            (6, "V6"),
            (7, "V5"),
            (8, "XSCALE"),
            (9, "V7"),
            (10, "ARM_V7F"),
            (11, "V7S"),
            (12, "V7K"),
            (14, "V6M"),
            (15, "V7M"),
            (16, "V7EM"),
        ],
        cpu::ARM64 => &[(0, "ALL"), (2, "ARM64E")],
        cpu::SPARC => &[(0, "ALL")],
        _ => &[],
    };
    table.iter().find(|(k, _)| *k == subtype).map(|(_, v)| *v)
}

fn parse_macho_header(macho: &Binary, _tabular: bool) -> Result<Json> {
    let h = &macho.header;
    if !matches!(
        h.magic,
        macho::MAGIC | macho::CIGAM | macho::MAGIC_64 | macho::CIGAM_64 | macho::MAGIC_FAT | macho::CIGAM_FAT | macho::NEURAL_MODEL
    ) {
        return Err(fail());
    }
    let ht = if matches!(h.magic, macho::MAGIC_64 | macho::CIGAM_64) { "mach_header_64" } else { "mach_header" };
    let cpu_type = cpu_name(h.cpu_type).ok_or_else(fail)?;
    let st = h.cpu_subtype & 0x7FFF_FFFF;
    let subtype = match cpu_subtype(h.cpu_type, st) {
        Some(s) => Json::str(s),
        None => Json::int(st),
    };
    let file_type = FILE_TYPES.get(h.file_type as usize).ok_or_else(fail)?;
    let mut flags: Vec<&str> = FLAGS.iter().filter(|(_, f)| h.flags & f != 0).map(|(n, _)| *n).collect();
    flags.sort();
    Ok(obj(vec![
        ("Type", Json::str(ht)),
        ("Magic", Json::int(h.magic)),
        ("CPUType", Json::str(cpu_type)),
        ("CPUSubType", subtype),
        ("FileType", Json::str(*file_type)),
        ("LoadCount", Json::int(h.nb_cmds)),
        ("LoadSize", Json::int(h.sizeof_cmds)),
        ("Flags", Json::Array(flags.into_iter().map(Json::str).collect())),
        ("Reserved", Json::int(h.reserved)),
    ]))
}

fn parse_linked_images(macho: &Binary, _tabular: bool) -> Result<Json> {
    let mut images: Vec<(String, Json)> = Vec::new();
    for command in &macho.commands {
        let CommandKind::Dylib { name: raw } = &command.kind else { continue };
        let key = command.type_name(macho.is64).to_string();
        let value = Json::Str(name(raw)?);
        match images.iter_mut().find(|(k, _)| *k == key) {
            Some((_, Json::Array(list))) => list.push(value),
            _ => images.push((key, Json::Array(vec![value]))),
        }
    }
    Ok(Json::Object(images))
}

struct Blob<'a> {
    typ: u32,
    offset: u32,
    data: &'a [u8],
}

fn parse_signature(macho: &Binary, tabular: bool) -> Result<Json> {
    let Some(content) = macho.code_signature() else { return Ok(Json::Object(Vec::new())) };
    let mut info: Vec<(String, Json)> = Vec::new();
    let mut reader = StructReader::new(content);
    let magic = reader.read(Some(4));
    if magic == b"\xfa\xde\x0c\xc0" {
        reader.bigendian = true;
    } else if magic != b"\xc0\x0c\xde\xfa" {
        return Err(fail());
    }
    let _size = reader.u32()?;
    let count = reader.u32()?;
    let mut blobs = Vec::new();
    for _ in 0..count {
        let typ = reader.u32()?;
        let offset = reader.u32()?;
        let data = reader.detour(|r| -> Result<&[u8]> {
            r.seekset(offset as i64);
            let pos = r.tell() as i64;
            let _magic = r.u32()?;
            let length = r.u32()? as i64;
            let size = length - r.tell() as i64 + pos;
            Ok(if size < 0 { r.read(None) } else { r.read(Some(size as usize)) })
        })?;
        blobs.push(Blob { typ, offset, data });
    }
    let mut seen: Vec<u32> = Vec::new();
    for blob in blobs {
        if seen.contains(&blob.typ) {
            continue;
        }
        seen.push(blob.typ);
        match blob.typ {
            0x00000 => {
                let mut cd = StructReader::with_order(blob.data, true);
                let _version = cd.u32()?;
                let flags = cd.u32()?;
                let _hash_offset = cd.u32()?;
                let ident_offset = cd.u32()?;
                for _ in 0..3 {
                    cd.u32()?;
                }
                for _ in 0..4 {
                    cd.u8()?;
                }
                cd.u32()?;
                crate::json::dict_set(&mut info, "AdHocSigned".to_string(), Json::Bool(flags & 2 != 0));
                reader.seekset(ident_offset as i64 + blob.offset as i64);
                let ident = reader.read_c_string()?;
                let ident = String::from_utf8(ident.to_vec()).map_err(|_| fail())?;
                crate::json::dict_set(&mut info, "SignatureIdentifier".to_string(), Json::Str(ident));
            }
            0x10000 => {
                reader.seekset(blob.offset as i64);
                // `pemeta.parse_signature` is not ported; a non-empty blob is skipped as if it
                // could not be parsed.
            }
            0x00002 => {
                let hex: String = blob.data.iter().map(|b| format!("{:02x}", b)).collect();
                crate::json::dict_set(&mut info, "Requirements".to_string(), Json::Str(hex));
            }
            0x00005 => {
                if blob.data.is_empty() {
                    continue;
                }
                if let Ok(entitlements) = plist::loads(blob.data) {
                    if let Ok(value) = plist_json(&entitlements, tabular) {
                        crate::json::dict_set(&mut info, "Entitlements".to_string(), value);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(Json::Object(info))
}

/// What the reference makes of a value of a property list on its way to JSON or to the table.
/// Byte strings (and UIDs) make the JSON encoder fail, which is reported later with
/// [`has_bytes`]; for the table, they are shown with `str`.
fn plist_json(p: &Plist, tabular: bool) -> Result<Json> {
    match p.root {
        None => Ok(Json::Null),
        Some(root) => plist_value(p, root, tabular, 0),
    }
}

fn plist_value(p: &Plist, k: usize, tabular: bool, depth: usize) -> Result<Json> {
    if depth > 900 {
        return Err(Error::Value("maximum recursion depth exceeded".into()));
    }
    Ok(match p.get(k) {
        Object::None => Json::Null,
        Object::Bool(b) => Json::Bool(*b),
        Object::Int(i) => Json::Int(i.clone()),
        Object::Real(f) => Json::Float(*f),
        Object::Date(d) => Json::Str(d.split('.').next().unwrap_or("").to_string()),
        Object::Data(d) => Json::Bytes(d.clone()),
        Object::Str(s) => Json::Str(s.clone()),
        Object::Uid(_) => {
            if tabular {
                Json::Str(p.text(k, false))
            } else {
                Json::Bytes(Vec::new())
            }
        }
        Object::Array(items) => {
            Json::Array(items.iter().map(|v| plist_value(p, *v, tabular, depth + 1)).collect::<Result<_>>()?)
        }
        Object::Dict(items) => {
            let mut out = Vec::new();
            for (key, value) in items {
                let key = match p.get(*key) {
                    Object::Str(s) => s.clone(),
                    _ => p.text(*key, false),
                };
                out.push((key, plist_value(p, *value, tabular, depth + 1)?));
            }
            Json::Object(out)
        }
    })
}

fn has_bytes(value: &Json) -> bool {
    match value {
        Json::Bytes(_) => true,
        Json::Array(items) => items.iter().any(has_bytes),
        Json::Object(items) => items.iter().any(|(_, v)| has_bytes(v)),
        _ => false,
    }
}

fn parse_version(macho: &Binary, _tabular: bool) -> Result<Json> {
    let mut info: Vec<(String, Json)> = Vec::new();
    for command in &macho.commands {
        match command.kind {
            CommandKind::SourceVersion { version } if command.typ == macho::lc::SOURCE_VERSION => {
                if info.iter().all(|(k, _)| k != "SourceVersion") {
                    info.push(("SourceVersion".into(), Json::int((version >> 40) & 0xFF_FFFF)));
                }
            }
            CommandKind::BuildVersion { platform, minos, sdk, ntools } if command.typ == macho::lc::BUILD_VERSION => {
                if info.iter().all(|(k, _)| k != "BuildVersion") {
                    let platform = platform_name(platform).ok_or_else(fail)?;
                    let v = |x: u32| format!("{}.{}.{}", x >> 16, (x >> 8) & 0xFF, x & 0xFF);
                    info.push((
                        "BuildVersion".into(),
                        obj(vec![
                            ("Platform", Json::str(platform)),
                            ("MinOS", Json::Str(v(minos))),
                            ("SDK", Json::Str(v(sdk))),
                            ("Ntools", Json::int(ntools as u64)),
                        ]),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(Json::Object(info))
}

fn parse_load_commands(macho: &Binary, _tabular: bool) -> Result<Json> {
    let mut info = Vec::new();
    for command in &macho.commands {
        let data: String = macho.command_data(command).iter().map(|b| format!("{:02x}", b)).collect();
        info.push(obj(vec![
            ("Type", Json::str(command.type_name(macho.is64))),
            ("Size", Json::int(command.size)),
            ("Data", Json::Str(data)),
        ]));
    }
    Ok(Json::Array(info))
}

fn parse_imports(macho: &Binary, _tabular: bool) -> Result<Json> {
    let names = macho.symbols.iter().filter(|s| s.is_imported()).map(|s| name(&s.name).map(Json::Str));
    Ok(Json::Array(names.collect::<Result<_>>()?))
}

fn parse_exports(macho: &Binary, _tabular: bool) -> Result<Json> {
    let names = macho.symbols.iter().filter(|s| s.is_exported()).map(|s| name(&s.name).map(Json::Str));
    Ok(Json::Array(names.collect::<Result<_>>()?))
}

// temp/exe/macho/bugs.md #3: a name that is not UTF-8 makes the reference fail; so does this.
fn compute_symhash(macho: &Binary) -> Result<String> {
    let mut names = Vec::new();
    for symbol in &macho.symbols {
        if symbol.category != Category::Undefined {
            continue;
        }
        names.push(name(&symbol.name)?);
    }
    names.sort();
    names.dedup();
    let joined = names.join(",");
    Ok(crate::digest::md5(joined.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect())
}

impl Unit for MachOMeta {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let binaries = match macho::parse(&data.data) {
            Some(binaries) if !binaries.is_empty() => binaries,
            _ => return Err(Error::Value(String::new())),
        };
        let all = args.flag("all");
        let tabular = args.flag("tabular");
        let sections: [(bool, Section, &str); 7] = [
            (all || args.flag("header"), parse_macho_header, "Header"),
            (all || args.flag("linked_images"), parse_linked_images, "LinkedImages"),
            (all || args.flag("signatures"), parse_signature, "Signatures"),
            (all || args.flag("version"), parse_version, "Version"),
            (args.flag("load_commands"), parse_load_commands, "LoadCommands"),
            (args.flag("imports"), parse_imports, "Imports"),
            (args.flag("exports"), parse_exports, "Exports"),
        ];
        let mut result: Vec<(String, Json)> = Vec::new();
        let kind = if binaries.len() > 1 { "FAT" } else { "THIN" };
        result.push(("FileType".into(), Json::str(kind)));
        let mut slices = Vec::new();
        for image in &binaries {
            let mut slice: Vec<(String, Json)> = Vec::new();
            for (switch, resolver, name) in sections.iter() {
                if !switch {
                    continue;
                }
                args.log_debug(format!("parsing: {}", name));
                match resolver(image, tabular) {
                    Ok(info) => {
                        if info.truthy() {
                            slice.push((name.to_string(), info));
                        }
                    }
                    Err(_) => {
                        args.log_info(format!("failed to obtain {}", name));
                    }
                }
            }
            let uuid = image.commands.iter().find_map(|c| match &c.kind {
                CommandKind::Uuid { uuid } => Some(*uuid),
                _ => None,
            });
            if let Some(uuid) = uuid {
                slice.push(("UUID".into(), Json::Str(uuid.iter().map(|b| format!("{:02x}", b)).collect())));
            }
            slice.push(("SymHash".into(), Json::Str(compute_symhash(image)?)));
            slices.push(Json::Object(slice));
        }
        result.push(("Slices".into(), Json::Array(slices)));
        let result = Json::Object(result);
        // temp/exe/macho/bugs.md #2: byte strings make the JSON encoder of the reference fail.
        if !tabular && has_bytes(&result) {
            return Err(Error::Type(String::new()));
        }
        table::emit(args, Some(&result), out);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::get_macho_type(data).map(|_| true)
    }
}
