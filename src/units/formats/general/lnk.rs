//! `lnk`: parses Windows shortcuts. Includes a port of `refinery.lib.lnk`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::table;
use crate::json::Json;
use crate::structures::{decode_utf16le, ReadError, StructReader};
use crate::unit::{Out, Unit};

type R<T> = std::result::Result<T, ReadError>;

/// Parse Windows Shortcuts (LNK files) and returns the parsed information in JSON format.
#[derive(Default)]
pub struct Lnk;

const LNK_CLSID: &str = "00021401-0000-0000-c000-000000000046";

const LINK_FLAGS: &[(&str, u32)] = &[
    ("HasTargetIDList", 0x00000001),
    ("HasLinkInfo", 0x00000002),
    ("HasName", 0x00000004),
    ("HasRelativePath", 0x00000008),
    ("HasWorkingDir", 0x00000010),
    ("HasArguments", 0x00000020),
    ("HasIconLocation", 0x00000040),
    ("IsUnicode", 0x00000080),
    ("ForceNoLinkInfo", 0x00000100),
    ("HasExpString", 0x00000200),
    ("RunInSeparateProcess", 0x00000400),
    ("Unused1", 0x00000800),
    ("HasDarwinID", 0x00001000),
    ("RunAsUser", 0x00002000),
    ("HasExpIcon", 0x00004000),
    ("NoPidlAlias", 0x00008000),
    ("Unused2", 0x00010000),
    ("RunWithShimLayer", 0x00020000),
    ("ForceNoLinkTrack", 0x00040000),
    ("EnableTargetMetadata", 0x00080000),
    ("DisableLinkPathTracking", 0x00100000),
    ("DisableKnownFolderTracking", 0x00200000),
    ("DisableKnownFolderAlias", 0x00400000),
    ("AllowLinkToLink", 0x00800000),
    ("UnaliasOnSave", 0x01000000),
    ("PreferEnvironmentPath", 0x02000000),
    ("KeepLocalIDListForUNCTarget", 0x04000000),
];

const FILE_ATTRIBUTES: &[(&str, u32)] = &[
    ("ReadOnly", 0x0001),
    ("Hidden", 0x0002),
    ("System", 0x0004),
    ("Reserved1", 0x0008),
    ("Directory", 0x0010),
    ("Archive", 0x0020),
    ("Reserved2", 0x0040),
    ("Normal", 0x0080),
    ("Temporary", 0x0100),
    ("SparseFile", 0x0200),
    ("ReparsePoint", 0x0400),
    ("Compressed", 0x0800),
    ("Offline", 0x1000),
    ("NotContentIndexed", 0x2000),
    ("Encrypted", 0x4000),
];

const LINK_INFO_FLAGS: &[(&str, u32)] =
    &[("VolumeIDAndLocalBasePath", 0x01), ("CommonNetworkRelativeLinkAndPathSuffix", 0x02)];
const CNRL_FLAGS: &[(&str, u32)] = &[("ValidDevice", 0x01), ("ValidNetType", 0x02)];
const HOT_KEY_HIGH: &[(&str, u32)] = &[("Shift", 0x01), ("Control", 0x02), ("Alt", 0x04)];

const DRIVE_TYPES: [&str; 7] = ["Unknown", "NoRootDir", "Removable", "Fixed", "Remote", "CdRom", "RamDisk"];

const NETWORK_PROVIDERS: &[(&str, u32)] = &[
    ("WNNC_NET_AVID", 0x001A0000),
    ("WNNC_NET_DOCUSPACE", 0x001B0000),
    ("WNNC_NET_MANAGEPC", 0x001C0000),
    ("WNNC_NET_NET6", 0x001D0000),
    ("WNNC_NET_ADASTA", 0x001E0000),
    ("WNNC_NET_RELATIVITY", 0x001F0000),
    ("WNNC_NET_CLEARCASE", 0x00210000),
    ("WNNC_NET_FRONTIER", 0x00220000),
    ("WNNC_NET_BMC", 0x00230000),
    ("WNNC_NET_DCE", 0x00240000),
    ("WNNC_NET_DECORB", 0x00260000),
    ("WNNC_NET_PROTSTOR", 0x00270000),
    ("WNNC_NET_FJ_REDIR", 0x00280000),
    ("WNNC_NET_DISTINCT", 0x00290000),
    ("WNNC_NET_TWINS", 0x002A0000),
    ("WNNC_NET_RDR2SAMPLE", 0x002B0000),
    ("WNNC_NET_CSC", 0x002C0000),
    ("WNNC_NET_3IN1", 0x002D0000),
    ("WNNC_NET_EXTENDNET", 0x002F0000),
    ("WNNC_NET_STAC", 0x00300000),
    ("WNNC_NET_FOXBAT", 0x00320000),
    ("WNNC_NET_YAHOO", 0x00330000),
    ("WNNC_NET_EXIFS", 0x00340000),
    ("WNNC_NET_DAV", 0x00360000),
    ("WNNC_NET_KNOWARE", 0x00370000),
    ("WNNC_NET_OBJECT_DIRE", 0x00380000),
    ("WNNC_NET_MASFAX", 0x00390000),
    ("WNNC_NET_HOB_NFS", 0x003A0000),
    ("WNNC_NET_SHIVA", 0x003B0000),
    ("WNNC_NET_IBMAL", 0x003C0000),
    ("WNNC_NET_LOCK", 0x003D0000),
    ("WNNC_NET_TERMSRV", 0x003E0000),
    ("WNNC_NET_SRT", 0x003F0000),
    ("WNNC_NET_QUINCY", 0x00400000),
    ("WNNC_NET_OPENAFS", 0x00410000),
    ("WNNC_NET_AVID1", 0x00420000),
    ("WNNC_NET_DFS", 0x00430000),
    ("WNNC_NET_KWNP", 0x00440000),
    ("WNNC_NET_ZENWORKS", 0x00450000),
    ("WNNC_NET_DRIVEONWEB", 0x00460000),
    ("WNNC_NET_VMWARE", 0x00470000),
    ("WNNC_NET_RSFX", 0x00480000),
    ("WNNC_NET_MFILES", 0x00490000),
    ("WNNC_NET_MS_NFS", 0x004A0000),
    ("WNNC_NET_GOOGLE", 0x004B0000),
];

fn hot_key_low(value: u8) -> &'static str {
    const KEYS: [&str; 36] = [
        "Num0", "Num1", "Num2", "Num3", "Num4", "Num5", "Num6", "Num7", "Num8", "Num9", "KeyA", "KeyB", "KeyC", "KeyD",
        "KeyE", "KeyF", "KeyG", "KeyH", "KeyI", "KeyJ", "KeyK", "KeyL", "KeyM", "KeyN", "KeyO", "KeyP", "KeyQ", "KeyR",
        "KeyS", "KeyT", "KeyU", "KeyV", "KeyW", "KeyX", "KeyY", "KeyZ",
    ];
    const FKEYS: [&str; 24] = [
        "F01", "F02", "F03", "F04", "F05", "F06", "F07", "F08", "F09", "F10", "F11", "F12", "F13", "F14", "F15", "F16",
        "F17", "F18", "F19", "F20", "F21", "F22", "F23", "F24",
    ];
    match value {
        0x30..=0x39 => KEYS[(value - 0x30) as usize],
        0x41..=0x5A => KEYS[(value - 0x41 + 10) as usize],
        0x70..=0x87 => FKEYS[(value - 0x70) as usize],
        0x90 => "NumLock",
        0x91 => "Scroll",
        _ => "Unset",
    }
}

/// `struct_to_json` of an `IntFlag`: the names of all members whose bits are set.
fn flags(table: &[(&str, u32)], value: u32) -> Json {
    Json::Array(table.iter().filter(|(_, bit)| value & bit == *bit).map(|(name, _)| Json::str(*name)).collect())
}

const CP1252_HIGH: [u16; 32] = [
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0, 0,
    0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
];

/// Python's strict `cp1252` codec.
fn cp1252(data: &[u8]) -> Option<String> {
    data.iter()
        .map(|&b| match b {
            0x80..=0x9F => char::from_u32(CP1252_HIGH[(b - 0x80) as usize] as u32).filter(|c| *c != '\0'),
            _ => Some(b as char),
        })
        .collect()
}

fn utf8(data: &[u8]) -> Option<String> {
    std::str::from_utf8(data).ok().map(str::to_string)
}

fn utf16(data: &[u8]) -> Option<String> {
    decode_utf16le(data).ok()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn rstrip_zeros(data: &[u8]) -> &[u8] {
    let end = data.iter().rposition(|b| *b != 0).map(|k| k + 1).unwrap_or(0);
    &data[..end]
}

fn obj(items: Vec<(&str, Json)>) -> Json {
    Json::Object(items.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn opt_str(value: Option<String>) -> Json {
    value.map(Json::Str).unwrap_or(Json::Null)
}

/// `refinery.lib.dt.filetime` as `isoformat(' ', 'seconds')`, or `None`.
fn filetime(value: u64) -> Json {
    if value == 0 {
        return Json::Null;
    }
    let micros = value / 10;
    let seconds = micros / 1_000_000;
    let days = (seconds / 86400) as i64;
    let rest = seconds % 86400;
    // Days from 1601-01-01 to 1970-01-01.
    let days = days - 134774;
    let (year, month, day) = civil_from_days(days);
    if year > 9999 {
        return Json::Null;
    }
    Json::Str(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}+00:00",
        year,
        month,
        day,
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    ))
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `ItemID.__json__`.
fn item_json(data: &[u8]) -> Json {
    if data.is_empty() {
        return obj(vec![("raw", Json::str(""))]);
    }
    let mut reader = StructReader::new(data);
    let type_id = data[0];
    let parsed = match type_id {
        0x1F => parse_root_folder(&mut reader),
        0x20..=0x2F => parse_volume(&mut reader),
        0x30..=0x3F => parse_file_entry(&mut reader, type_id),
        0x40..=0x4F => parse_network_location(&mut reader),
        0x61 => parse_uri(&mut reader),
        _ => Err(ReadError::eof(0, b"")),
    };
    match parsed {
        Ok(json) => json,
        Err(_) => obj(vec![("type", Json::Str(format!("0x{:02X}", type_id))), ("raw", Json::Str(hex(data)))]),
    }
}

fn parse_root_folder(reader: &mut StructReader) -> R<Json> {
    let mut result = vec![("type", Json::str("root_folder"))];
    reader.skip(1);
    result.push(("sort_index", Json::int(reader.u8()?)));
    if reader.remaining_bytes() >= 16 {
        result.push(("guid", Json::Str(reader.read_guid()?)));
    }
    Ok(obj(result))
}

fn parse_volume(reader: &mut StructReader) -> R<Json> {
    reader.skip(1);
    let name = rstrip_zeros(reader.read(None));
    let name = utf8(name).unwrap_or_else(|| hex(name));
    Ok(obj(vec![("type", Json::str("volume")), ("name", Json::Str(name))]))
}

fn parse_file_entry(reader: &mut StructReader, type_id: u8) -> R<Json> {
    let mut result = vec![("type", Json::str("file_entry"))];
    let is_unicode = type_id & 0x04 != 0;
    result.push(("is_directory", Json::Bool(type_id & 0x01 != 0)));
    reader.skip(2);
    if reader.remaining_bytes() < 4 {
        result.push(("raw", Json::Str(hex(reader.read(None)))));
        return Ok(obj(result));
    }
    result.push(("file_size", Json::int(reader.u32()?)));
    if reader.remaining_bytes() >= 4 {
        reader.skip(4);
    }
    if reader.remaining_bytes() >= 2 {
        result.push(("file_attributes", Json::int(reader.u16()?)));
    }
    let primary = reader.read_c_string()?;
    let primary = utf8(primary).or_else(|| cp1252(primary)).unwrap_or_else(|| hex(primary));
    result.push(("primary_name", Json::Str(primary)));
    if is_unicode && reader.remaining_bytes() > 4 {
        reader.byte_align(2);
        if let Ok(secondary) = reader.read_w_string() {
            if let Some(secondary) = utf16(secondary) {
                if !secondary.is_empty() {
                    result.push(("unicode_name", Json::Str(secondary)));
                }
            }
        }
    }
    Ok(obj(result))
}

fn parse_network_location(reader: &mut StructReader) -> R<Json> {
    let mut result = vec![("type", Json::str("network_location"))];
    reader.skip(1);
    if reader.remaining_bytes() >= 1 {
        reader.skip(1);
    }
    let location = reader.read_c_string()?;
    result.push(("location", Json::Str(utf8(location).unwrap_or_else(|| hex(location)))));
    if reader.remaining_bytes() > 2 {
        if let Some(desc) = utf8(reader.read_c_string()?) {
            result.push(("description", Json::Str(desc)));
        }
    }
    if reader.remaining_bytes() > 2 {
        if let Some(comment) = utf8(reader.read_c_string()?) {
            result.push(("comment", Json::Str(comment)));
        }
    }
    Ok(obj(result))
}

fn parse_uri(reader: &mut StructReader) -> R<Json> {
    reader.skip(1);
    let flags = if reader.remaining_bytes() >= 1 { reader.u8()? } else { 0 };
    if reader.remaining_bytes() >= 4 {
        reader.skip(4);
    }
    let remaining = reader.read(None);
    let uri = (flags & 0x80 != 0)
        .then(|| utf16(remaining).map(|s| s.trim_end_matches('\0').to_string()))
        .flatten()
        .unwrap_or_else(|| {
            let r = rstrip_zeros(remaining);
            utf8(r).unwrap_or_else(|| hex(r))
        });
    Ok(obj(vec![("type", Json::str("uri")), ("uri", Json::Str(uri))]))
}

/// `LinkTargetIDList`: the JSON of each item.
fn parse_id_list(reader: &mut StructReader) -> R<Vec<Json>> {
    let size = reader.u16()? as usize;
    let end = reader.tell() + size;
    let mut items = Vec::new();
    while reader.remaining_bytes() >= 2 && reader.tell() + 2 <= end {
        let item_size = reader.u16()? as usize;
        if item_size < 2 {
            break;
        }
        let available = end - reader.tell();
        items.push(item_json(reader.read(Some((item_size - 2).min(available)))));
    }
    reader.seekset(end as i64);
    Ok(items)
}

/// `LinkTargetIDList.path`.
fn id_list_path(items: &[Json]) -> String {
    let get = |item: &Json, key: &str| item.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut segments = Vec::new();
    for item in items {
        match item.get("type").and_then(|v| v.as_str()).unwrap_or("") {
            "root_folder" => continue,
            "volume" => segments.push(get(item, "name")),
            "file_entry" => {
                let name = get(item, "unicode_name");
                segments.push(if name.is_empty() { get(item, "primary_name") } else { name });
            }
            "network_location" => segments.push(get(item, "location")),
            "uri" => return get(item, "uri"),
            _ => segments.push(get(item, "raw")),
        }
    }
    segments.join("\\")
}

fn read_ansi(reader: &mut StructReader) -> Option<String> {
    let raw = reader.read_c_string().ok()?;
    Some(cp1252(raw).unwrap_or_else(|| hex(raw)))
}

fn read_unicode(reader: &mut StructReader) -> Option<String> {
    utf16(reader.read_w_string().ok()?)
}

fn volume_id(reader: &mut StructReader) -> R<Json> {
    let start = reader.tell();
    let size = reader.u32()?;
    let drive = reader.u32()?;
    let drive = DRIVE_TYPES.get(drive as usize).copied().unwrap_or("Unknown");
    let serial = reader.u32()?;
    let label_offset = reader.u32()?;
    let unicode_offset = if label_offset == 0x14 { reader.u32()? } else { 0 };
    let label = if unicode_offset != 0 {
        reader.seekset(start as i64 + unicode_offset as i64);
        read_unicode(reader)
    } else {
        reader.seekset(start as i64 + label_offset as i64);
        read_ansi(reader)
    };
    reader.seekset(start as i64 + size as i64);
    Ok(obj(vec![
        ("drive_type", Json::str(drive)),
        ("drive_serial_number", Json::int(serial)),
        ("volume_label", opt_str(label)),
    ]))
}

fn common_network_relative_link(reader: &mut StructReader) -> R<Json> {
    let start = reader.tell() as i64;
    let size = reader.u32()?;
    let flag_bits = reader.u32()?;
    let net_name_offset = reader.u32()?;
    let device_name_offset = reader.u32()?;
    let provider = reader.u32()?;
    let provider = NETWORK_PROVIDERS.iter().find(|(_, v)| *v == provider).map(|(n, _)| Json::str(*n)).unwrap_or(Json::Null);
    let (net_unicode, device_unicode) =
        if net_name_offset > 0x14 { (reader.u32()?, reader.u32()?) } else { (0, 0) };
    let net_name = if net_unicode != 0 {
        reader.seekset(start + net_unicode as i64);
        read_unicode(reader)
    } else {
        reader.seekset(start + net_name_offset as i64);
        read_ansi(reader)
    };
    let device_name = if flag_bits & 1 != 0 {
        if device_unicode != 0 {
            reader.seekset(start + device_unicode as i64);
            read_unicode(reader)
        } else {
            reader.seekset(start + device_name_offset as i64);
            read_ansi(reader)
        }
    } else {
        None
    };
    reader.seekset(start + size as i64);
    Ok(obj(vec![
        ("flags", flags(CNRL_FLAGS, flag_bits)),
        ("network_provider_type", provider),
        ("net_name", opt_str(net_name)),
        ("device_name", opt_str(device_name)),
    ]))
}

fn link_info(reader: &mut StructReader) -> R<Json> {
    let start = reader.tell() as i64;
    let size = reader.u32()?;
    let header_size = reader.u32()?;
    let flag_bits = reader.u32()?;
    let volume_id_offset = reader.u32()?;
    let local_base_path_offset = reader.u32()?;
    let cnrl_offset = reader.u32()?;
    let suffix_offset = reader.u32()?;
    let has_unicode = header_size >= 0x24;
    let (local_unicode, suffix_unicode) = if has_unicode { (reader.u32()?, reader.u32()?) } else { (0, 0) };
    let mut result = vec![("flags", flags(LINK_INFO_FLAGS, flag_bits))];
    if flag_bits & 1 != 0 {
        reader.seekset(start + volume_id_offset as i64);
        result.push(("volume_id", volume_id(reader)?));
        let path = if has_unicode && local_unicode != 0 {
            reader.seekset(start + local_unicode as i64);
            read_unicode(reader)
        } else {
            reader.seekset(start + local_base_path_offset as i64);
            read_ansi(reader)
        };
        if let Some(path) = path {
            result.push(("local_base_path", Json::Str(path)));
        }
    }
    if flag_bits & 2 != 0 {
        reader.seekset(start + cnrl_offset as i64);
        result.push(("common_network_relative_link", common_network_relative_link(reader)?));
    }
    let suffix = if has_unicode && suffix_unicode != 0 {
        reader.seekset(start + suffix_unicode as i64);
        read_unicode(reader)
    } else if suffix_offset != 0 {
        reader.seekset(start + suffix_offset as i64);
        read_ansi(reader)
    } else {
        None
    };
    if let Some(suffix) = suffix.filter(|s| !s.is_empty()) {
        result.push(("common_path_suffix", Json::Str(suffix)));
    }
    reader.seekset(start + size as i64);
    Ok(obj(result))
}

/// `StringData.parse`.
fn string_data(reader: &mut StructReader, link_flags: u32) -> R<Vec<(&'static str, Json)>> {
    let unicode = link_flags & 0x80 != 0;
    let entries = [
        (0x04, "description"),
        (0x08, "relative_path"),
        (0x10, "working_directory"),
        (0x20, "command_line_arguments"),
        (0x40, "icon_location"),
    ];
    let mut result = Vec::new();
    for (flag, name) in entries {
        if link_flags & flag == 0 {
            continue;
        }
        if reader.remaining_bytes() < 2 {
            break;
        }
        let count = reader.u16()? as usize;
        let raw = reader.read(Some(if unicode { count * 2 } else { count }));
        let value = if unicode { utf16(raw) } else { cp1252(raw) };
        result.push((name, Json::Str(value.unwrap_or_else(|| hex(raw)))));
    }
    Ok(result)
}

fn text(raw: &[u8], decode: fn(&[u8]) -> Option<String>) -> String {
    decode(raw).unwrap_or_else(|| hex(raw))
}

fn ascii(data: &[u8]) -> Option<String> {
    data.is_ascii().then(|| data.iter().map(|&b| b as char).collect())
}

/// The part before the first occurrence of `sep`, as `bytes.split(sep)[0]`.
fn split_first<'a>(data: &'a [u8], sep: &[u8]) -> &'a [u8] {
    match data.windows(sep.len()).position(|w| w == sep) {
        Some(k) => &data[..k],
        None => data,
    }
}

/// The target of an environment, darwin or icon block: unicode first, then ANSI.
fn dual_target(reader: &mut StructReader) -> R<Option<String>> {
    let raw_ansi = reader.read_bytes(260)?;
    let raw_unicode = reader.read_bytes(520)?;
    let unicode = text(rstrip_zeros(split_first(raw_unicode, b"\0\0")), utf16);
    let ansi = text(split_first(raw_ansi, b"\0"), cp1252);
    Ok(if !unicode.is_empty() {
        Some(unicode)
    } else if !ansi.is_empty() {
        Some(ansi)
    } else {
        None
    })
}

fn extra_block(reader: &mut StructReader, signature: u32, data_size: usize) -> R<Option<Json>> {
    let u32j = |r: &mut StructReader| -> R<Json> { Ok(Json::int(r.u32()?)) };
    let u16j = |r: &mut StructReader| -> R<Json> { Ok(Json::int(r.u16()?)) };
    Ok(Some(match signature {
        0xA0000001 | 0xA0000006 | 0xA0000007 => {
            let target = dual_target(reader)?;
            let (kind, key) = match signature {
                0xA0000001 => ("environment_variable", "target"),
                0xA0000006 => ("darwin", "darwin_data"),
                _ => ("icon_environment", "target"),
            };
            let mut items = vec![("type", Json::str(kind))];
            if let Some(target) = target {
                items.push((key, Json::Str(target)));
            }
            obj(items)
        }
        0xA0000002 => {
            let mut items = Vec::new();
            for name in [
                "fill_attributes",
                "popup_fill_attributes",
                "screen_buffer_size_x",
                "screen_buffer_size_y",
                "window_size_x",
                "window_size_y",
                "window_origin_x",
                "window_origin_y",
            ] {
                items.push((name, u16j(reader)?));
            }
            reader.skip(8);
            for name in ["font_size", "font_family", "font_weight"] {
                items.push((name, u32j(reader)?));
            }
            let face = reader.read_bytes(64)?;
            items.push(("face_name", Json::Str(text(rstrip_zeros(split_first(face, b"\0\0")), utf16))));
            for name in [
                "cursor_size",
                "full_screen",
                "quick_edit",
                "insert_mode",
                "auto_position",
                "history_buffer_size",
                "number_of_history_buffers",
                "history_no_dup",
            ] {
                items.push((name, u32j(reader)?));
            }
            let mut colors = Vec::new();
            for _ in 0..16 {
                colors.push(u32j(reader)?);
            }
            items.push(("color_table", Json::Array(colors)));
            obj(items)
        }
        0xA0000003 => {
            reader.skip(8);
            let machine = reader.read_bytes(16)?;
            let machine = text(split_first(machine, b"\0"), ascii);
            obj(vec![
                ("machine_id", Json::Str(machine)),
                ("droid_volume", Json::Str(reader.read_guid()?)),
                ("droid_file", Json::Str(reader.read_guid()?)),
                ("droid_birth_volume", Json::Str(reader.read_guid()?)),
                ("droid_birth_file", Json::Str(reader.read_guid()?)),
            ])
        }
        0xA0000004 => obj(vec![("code_page", u32j(reader)?)]),
        0xA0000005 => obj(vec![("special_folder_id", u32j(reader)?), ("offset", u32j(reader)?)]),
        0xA0000008 => {
            let raw = reader.read_bytes(data_size)?;
            obj(vec![("layer_name", Json::Str(text(rstrip_zeros(raw), utf16)))])
        }
        0xA0000009 => {
            let raw = reader.read_bytes(data_size)?;
            obj(vec![("type", Json::str("property_store")), ("raw", Json::Str(hex(raw)))])
        }
        0xA000000B => obj(vec![("known_folder_id", Json::Str(reader.read_guid()?)), ("offset", u32j(reader)?)]),
        0xA000000C => {
            let end = reader.tell() + data_size;
            let items = parse_id_list(reader)?;
            reader.seekset(end as i64);
            obj(vec![("id_list", Json::Array(items))])
        }
        _ => return Ok(None),
    }))
}

fn block_name(signature: u32) -> String {
    let name = match signature {
        0xA0000001 => "environment_variable",
        0xA0000002 => "console",
        0xA0000003 => "tracker",
        0xA0000004 => "console_fe",
        0xA0000005 => "special_folder",
        0xA0000006 => "darwin",
        0xA0000007 => "icon_environment",
        0xA0000008 => "shim",
        0xA0000009 => "property_store",
        0xA000000B => "known_folder",
        0xA000000C => "vista_idlist",
        _ => return format!("unknown_0x{:08X}", signature),
    };
    name.to_string()
}

/// `ExtraData.parse`.
fn extra_data(reader: &mut StructReader) -> R<Vec<Json>> {
    let mut blocks = Vec::new();
    while reader.remaining_bytes() >= 4 {
        let block_size = reader.u32()?;
        if block_size < 8 {
            break;
        }
        if reader.remaining_bytes() < 4 {
            break;
        }
        let signature = reader.u32()?;
        let data_size = (block_size - 8) as usize;
        let start = reader.tell();
        let parsed = extra_block(reader, signature, data_size).ok().flatten();
        reader.seekset((start + data_size) as i64);
        blocks.push(parsed.unwrap_or_else(|| {
            obj(vec![("type", Json::Str(block_name(signature))), ("signature", Json::Str(format!("0x{:08X}", signature)))])
        }));
    }
    Ok(blocks)
}

/// `LnkFile(data).__json__()`.
pub fn parse_lnk(data: &[u8]) -> Result<Json> {
    let mut reader = StructReader::new(data);
    let header_size = reader.u32()?;
    if header_size != 0x4C {
        return Err(Error::Value(format!("invalid LNK header size: 0x{:X}", header_size)));
    }
    let clsid = reader.read_guid()?;
    if clsid != LNK_CLSID {
        return Err(Error::Value(format!("invalid LNK CLSID: {}", clsid)));
    }
    let link_flags = reader.u32()?;
    let attributes = reader.u32()?;
    let creation = reader.u64()?;
    let accessed = reader.u64()?;
    let modified = reader.u64()?;
    let file_size = reader.u32()?;
    let icon_index = reader.i32()?;
    let show = reader.u32()?;
    let show = match show {
        3 => "Maximized",
        7 => "MinimizedNoActive",
        _ => "Normal",
    };
    let hk_low = reader.u8()?;
    let hk_high = reader.u8()?;
    reader.skip(10);
    let header = obj(vec![
        ("header_size", Json::int(header_size)),
        ("clsid", Json::Str(clsid)),
        ("link_flags", flags(LINK_FLAGS, link_flags)),
        ("file_attributes", flags(FILE_ATTRIBUTES, attributes)),
        ("creation_time", filetime(creation)),
        ("accessed_time", filetime(accessed)),
        ("modified_time", filetime(modified)),
        ("file_size", Json::int(file_size)),
        ("icon_index", Json::int(icon_index)),
        ("show_command", Json::str(show)),
        ("hot_key_low", Json::str(hot_key_low(hk_low))),
        ("hot_key_high", flags(HOT_KEY_HIGH, hk_high as u32)),
    ]);
    let mut targets = None;
    let mut info = None;
    let mut strings = Vec::new();
    let mut extra = Vec::new();
    let _ = (|| -> R<()> {
        if link_flags & 1 != 0 {
            targets = Some(parse_id_list(&mut reader)?);
        }
        if link_flags & 2 != 0 {
            info = Some(link_info(&mut reader)?);
        }
        let parsed_strings = string_data(&mut reader, link_flags)?;
        let parsed_extra = extra_data(&mut reader)?;
        strings = parsed_strings;
        extra = parsed_extra;
        Ok(())
    })();
    let mut result = vec![("header", header)];
    if let Some(targets) = targets {
        let path = id_list_path(&targets);
        result.push(("target_id_list", Json::Array(targets)));
        if !path.is_empty() {
            result.push(("target_path", Json::Str(path)));
        }
    }
    if let Some(info) = info {
        result.push(("link_info", info));
    }
    if !strings.is_empty() {
        result.push(("data", obj(strings)));
    }
    if !extra.is_empty() {
        result.push(("extra_data", Json::Array(extra)));
    }
    Ok(obj(result))
}

impl Unit for Lnk {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut parsed = parse_lnk(&data.data)?;
        if !args.flag("details") {
            const PATHS: [(&str, Option<&[&str]>); 4] = [
                ("data", None),
                ("target_path", None),
                ("header", Some(&["creation_time", "accessed_time", "modified_time", "show_command"])),
                ("link_info", Some(&["local_base_path", "volume_id", "common_network_relative_link"])),
            ];
            if let Json::Object(items) = &mut parsed {
                items.retain(|(k, _)| PATHS.iter().any(|(p, _)| p == k));
                for (key, section) in items.iter_mut() {
                    let Some((_, Some(scope))) = PATHS.iter().find(|(p, _)| p == key) else { continue };
                    if let Json::Object(fields) = section {
                        fields.retain(|(k, _)| scope.contains(&k.as_str()));
                    }
                }
            }
        }
        table::emit(args, Some(&parsed), out);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0F"))
    }
}
