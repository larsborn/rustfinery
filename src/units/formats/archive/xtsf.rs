//! `xtsf`: extracts files from Setup Factory installer executables (versions 4 through 9).

use std::io::Read;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::pe::{self, resources::Node, resources::NodeKind, ParserConfig};
use crate::extract::{archive, log_info, log_warn, Item, PathExtractor};
use crate::id::buffer_offset;
use crate::structures::StructReader;

/// Extract files from Setup Factory installer executables.
#[derive(Default)]
pub struct XtSf;

const SCRIPT_FILE_NAME: &[u8] = b"irsetup.dat";
const SF6_MAGIC: &[u8] = b"\xE0\xE1\xE2\xE3\xE4\xE5\xE6";
const SF7_MAGIC: &[u8] = b"\xE0\xE1\xE2\xE3\xE4\xE5\xE6\xE7";
const SF8_MAGIC: &[u8] = b"\xE0\xE0\xE1\xE1\xE2\xE2\xE3\xE3\xE4\xE4\xE5\xE5\xE6\xE6\xE7\xE7";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Compression {
    Uncompressed,
    PKWare,
    Lzma1,
    Lzma2,
}

fn eof() -> Error {
    Error::Value("EOF".into())
}

/// `reader.read_exactly(size)` for a size that can be negative: everything that is left.
fn read_exactly<'a>(reader: &mut StructReader<'a>, size: i128) -> Result<&'a [u8]> {
    if size < 0 {
        return Ok(reader.read(None));
    }
    Ok(reader.read_exactly(usize::try_from(size).unwrap_or(usize::MAX))?)
}

fn pkware(data: &[u8]) -> Result<Vec<u8>> {
    use crate::unit::Unit;
    let interface = crate::unit::interface("pkw").ok_or_else(|| Error::Critical("the unit pkw is missing".into()))?;
    let args = Args::from_command_line(interface, &[])?;
    let mut out = crate::unit::Out::default();
    crate::units::compression::pkw::Pkw.process(&mut Chunk::new(data.to_vec()), &args, &mut out)?;
    Ok(out.chunks.pop().map(|c| c.data).unwrap_or_default())
}

/// `lzma.decompress` for data that starts like an lzma-alone stream.
fn lzma_alone(data: &[u8]) -> Result<Vec<u8>> {
    let failed = |e: std::io::Error| Error::Value(format!("LZMA error: {}", e));
    let mut reader = lzma_rust2::LzmaReader::new_mem_limit(data, u32::MAX, None).map_err(failed)?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map_err(failed)?;
    Ok(out)
}

/// `_decompress`.
fn decompress(compression: Compression, data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    match compression {
        Compression::Uncompressed => Ok(data.to_vec()),
        Compression::PKWare => pkware(data),
        Compression::Lzma1 => lzma_alone(data),
        Compression::Lzma2 => {
            let pv = data[0];
            if pv > 40 {
                return Err(Error::Value(format!("Invalid LZMA2 encoded dictionary size pv={}", pv)));
            }
            let (ph, pl) = (pv / 2, pv % 2);
            let dict_size: u64 = if pv == 40 { 0xFFFF_FFFF } else { ((pl as u64) + 2) << (ph as u64 + 11) };
            let rest = data.get(9..).unwrap_or_default();
            super::seven::lzma::decode_lzma2(dict_size, rest, usize::MAX)
                .map_err(|e| Error::Value(e.message().to_string()))
        }
    }
}

/// `xtsf._decompress`: decompression with checks of the size and the checksum.
fn checked(compression: Compression, data: &[u8], crc: u32, size: i128) -> Result<Vec<u8>> {
    let decompressed = decompress(compression, data)?;
    let n = decompressed.len() as i128;
    if size > 0 && size != n {
        return Err(Error::Partial { message: format!("Expected {} bytes, got {} instead.", size, n), partial: data.to_vec() });
    }
    let computed = crate::digest::crc32(&decompressed);
    if crc != 0 && crc != computed {
        return Err(Error::Partial {
            message: format!("Expected {:08X} as checksum, got {:08X} instead.", crc, computed),
            partial: data.to_vec(),
        });
    }
    Ok(decompressed)
}

fn detect_compression(reader: &StructReader) -> Result<Compression> {
    let head = reader.peek(Some(2));
    let a = *head.first().ok_or_else(eof)?;
    let b = *head.get(1).ok_or_else(|| Error::Index("index out of range".into()))?;
    if a == 0x00 && b == 0x06 {
        return Ok(Compression::PKWare);
    }
    if a == 0x5D && b == 0x00 {
        return Ok(Compression::Lzma1);
    }
    if a == 0x18 {
        return Ok(Compression::Lzma2);
    }
    Err(Error::Key("Unable to detect compression method.".into()))
}

fn xor_special(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 2 {
        return Err(Error::Index("index out of range".into()));
    }
    let key = [data[0] ^ 0x4D, data[1] ^ 0x5A];
    let split = data.len().min(2000);
    let mut out: Vec<u8> = data[..split].iter().enumerate().map(|(k, b)| b ^ key[k % 2]).collect();
    out.extend_from_slice(&data[split..]);
    Ok(out)
}

fn read_sf_string<'a>(reader: &mut StructReader<'a>) -> Result<&'a [u8]> {
    let data = reader.read_length_prefixed(8, 1)?;
    Ok(partition_nul(data))
}

fn partition_nul(data: &[u8]) -> &[u8] {
    match data.iter().position(|b| *b == 0) {
        Some(k) => &data[..k],
        None => data,
    }
}

fn lossy(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

// ---------------------------------------------------------------------------------------------
// PureWindowsPath
// ---------------------------------------------------------------------------------------------

/// `ntpath.splitroot`.
fn splitroot(p: &str) -> (String, String, String) {
    let chars: Vec<char> = p.chars().collect();
    let norm: Vec<char> = chars.iter().map(|c| if *c == '/' { '\\' } else { *c }).collect();
    let s = |a: usize, b: usize| chars[a.min(chars.len())..b.min(chars.len())].iter().collect::<String>();
    let sep = '\\';
    if norm.first() == Some(&sep) {
        if norm.get(1) == Some(&sep) {
            let prefix: String = norm[..norm.len().min(8)].iter().collect::<String>().to_uppercase();
            let start = if prefix == "\\\\?\\UNC\\" { 8 } else { 2 };
            let find = |from: usize| (from..norm.len()).find(|k| norm[*k] == sep);
            let Some(index) = find(start) else { return (p.to_string(), String::new(), String::new()) };
            let Some(index2) = find(index + 1) else { return (p.to_string(), String::new(), String::new()) };
            return (s(0, index2), s(index2, index2 + 1), s(index2 + 1, chars.len()));
        }
        return (String::new(), s(0, 1), s(1, chars.len()));
    }
    if norm.get(1) == Some(&':') {
        if norm.get(2) == Some(&sep) {
            return (s(0, 2), s(2, 3), s(3, chars.len()));
        }
        return (s(0, 2), String::new(), s(2, chars.len()));
    }
    (String::new(), String::new(), p.to_string())
}

/// `ntpath.join(a, b)`.
fn ntjoin(a: &str, b: &str) -> String {
    let (mut drive, mut root, mut path) = splitroot(a);
    let (p_drive, p_root, p_path) = splitroot(b);
    let mut relative = true;
    if !p_root.is_empty() {
        if !p_drive.is_empty() || drive.is_empty() {
            drive = p_drive.clone();
        }
        root = p_root;
        path = p_path.clone();
        relative = false;
    } else if !p_drive.is_empty() && p_drive != drive {
        if p_drive.to_lowercase() != drive.to_lowercase() {
            drive = p_drive;
            root = p_root;
            path = p_path.clone();
            relative = false;
        } else {
            drive = p_drive;
        }
    }
    if relative {
        if !path.is_empty() && !path.ends_with(['\\', '/']) {
            path.push('\\');
        }
        path.push_str(&p_path);
    }
    if !path.is_empty() && root.is_empty() && !drive.is_empty() && !drive.ends_with([':', '\\', '/']) {
        return format!("{}\\{}", drive, path);
    }
    format!("{}{}{}", drive, root, path)
}

/// The parsed parts of a `PureWindowsPath`.
struct WinPath {
    drive: String,
    root: String,
    parts: Vec<String>,
}

impl WinPath {
    fn parse(path: &str) -> WinPath {
        if path.is_empty() {
            return WinPath { drive: String::new(), root: String::new(), parts: Vec::new() };
        }
        let path = path.replace('/', "\\");
        let (drive, mut root, rel) = splitroot(&path);
        if root.is_empty() && drive.starts_with('\\') && !drive.ends_with('\\') {
            let drive_parts: Vec<&str> = drive.split('\\').collect();
            if drive_parts.len() == 4 && !(drive_parts[2] == "?" || drive_parts[2] == "." || drive_parts[2].is_empty()) {
                root = "\\".into();
            } else if drive_parts.len() == 6 {
                root = "\\".into();
            }
        }
        let parts = rel.split('\\').filter(|x| !x.is_empty() && *x != ".").map(str::to_string).collect();
        WinPath { drive, root, parts }
    }

    fn name(&self) -> String {
        if self.parts.is_empty() {
            return String::new();
        }
        self.parts.last().cloned().unwrap_or_default()
    }

    fn as_posix(&self) -> String {
        let text = if !self.drive.is_empty() || !self.root.is_empty() {
            format!("{}{}{}", self.drive, self.root, self.parts.join("\\"))
        } else {
            let mut parts = self.parts.clone();
            if let Some(first) = parts.first() {
                if !splitroot(first).0.is_empty() {
                    parts.insert(0, ".".into());
                }
            }
            let joined = parts.join("\\");
            if joined.is_empty() {
                ".".to_string()
            } else {
                joined
            }
        };
        text.replace('\\', "/")
    }
}

/// `(PureWindowsPath(directory) / name).as_posix()`.
fn windows_join(directory: &str, name: &str) -> String {
    WinPath::parse(&ntjoin(directory, name)).as_posix()
}

// ---------------------------------------------------------------------------------------------
// the version of Setup Factory
// ---------------------------------------------------------------------------------------------

fn data_leaves(node: &Node) -> impl Iterator<Item = &Vec<u8>> {
    node.childs().iter().flat_map(|rid| rid.childs().iter()).filter_map(|rlang| match &rlang.kind {
        NodeKind::Data { content, .. } => Some(content),
        _ => None,
    })
}

/// `_get_sf_version`. The reference also falls back to the version resource when a manifest has
/// the description `Setup`, but it tests that with `in` on a memoryview, which is never true:
/// the fallback is dead code (bugs/installers.md) and not ported.
fn sf_version(data: &[u8]) -> (i64, i64) {
    let config = ParserConfig { parse_rsrc: true, ..ParserConfig::FAST };
    let Some(binary) = pe::parse(data, &config) else { return (-1, -1) };
    let Some(root) = binary.resources.as_ref() else { return (-1, -1) };
    let contains = |haystack: &[u8], needle: &[u8]| crate::id::buffer_contains(haystack, needle);
    for node in root.childs() {
        if node.id != 24 {
            continue;
        }
        for manifest in data_leaves(node) {
            let manifest = &manifest[..];
            if contains(manifest, b"<description>Setup Factory 8.0 Run-time</description>") {
                return (8, 0);
            }
            if contains(manifest, b"<description>Setup Factory 9 Run-time</description>")
                || contains(manifest, b"<description>Setup Factory Run-time</description>")
            {
                let Some(ai) = buffer_offset(manifest, b"<assemblyIdentity", 0, None, false) else { return (-1, -1) };
                let Some(vi) = buffer_offset(&manifest[ai..], b"version=", 0, None, false) else { return (-1, -1) };
                let rest = manifest.get(ai + vi + 9..).unwrap_or_default();
                let Some((major, minor)) = version_prefix(rest) else { return (-1, -1) };
                if major == 9 || major == 10 {
                    return (major, minor);
                }
                return (-1, -1);
            }
        }
    }
    (-1, -1)
}

/// `re.match(rb'(\d+)\.(\d+)\.(\d+)\.(\d+)', data)`: the first two numbers.
fn version_prefix(data: &[u8]) -> Option<(i64, i64)> {
    let mut numbers = Vec::new();
    let mut k = 0;
    for index in 0..4 {
        if index > 0 {
            if data.get(k) != Some(&b'.') {
                return None;
            }
            k += 1;
        }
        let start = k;
        while data.get(k).is_some_and(u8::is_ascii_digit) {
            k += 1;
        }
        if k == start {
            return None;
        }
        let text = std::str::from_utf8(&data[start..k]).ok()?;
        let digits = text.trim_start_matches('0');
        numbers.push(if digits.is_empty() { 0 } else if digits.len() > 15 { i64::MAX } else { digits.parse().ok()? });
    }
    Some((numbers[0], numbers[1]))
}

// ---------------------------------------------------------------------------------------------
// the extractors
// ---------------------------------------------------------------------------------------------

struct Context<'a, 'r> {
    args: &'r Args,
    items: Vec<Item<'a>>,
}

impl<'a> Context<'a, '_> {
    fn push(&mut self, path: impl Into<String>, data: &'a [u8]) -> Result<()> {
        self.items.push(archive::pack(self.args, path, None, data)?);
        Ok(())
    }

    fn push_owned(&mut self, path: impl Into<String>, data: Vec<u8>) -> Result<()> {
        self.items.push(archive::pack(self.args, path, None, data)?);
        Ok(())
    }

    fn push_lazy(&mut self, path: impl Into<String>, compute: impl FnMut() -> Result<Vec<u8>> + 'a) -> Result<()> {
        self.items.push(archive::pack_lazy(self.args, path, None, compute)?);
        Ok(())
    }

    fn file(&mut self, path: String, compression: Compression, data: &'a [u8], crc: u32, size: i128) -> Result<()> {
        self.push_lazy(path, move || checked(compression, data, crc, size))
    }

    fn script(&mut self, name: &str, compression: Compression, data: &[u8], crc: u32) -> Result<Vec<u8>> {
        let decompressed = decompress(compression, data)?;
        if crc != 0 && crc != crate::digest::crc32(&decompressed) {
            log_warn(self.args, format!("CRC mismatch for {}", name));
        }
        self.push_owned(name, decompressed.clone())?;
        Ok(decompressed)
    }
}

fn unpack_sf7<'a>(cx: &mut Context<'a, '_>, reader: &mut StructReader<'a>) -> Result<()> {
    log_info(cx.args, "parsing SF7");
    reader.skip(8);
    let size = reader.u32()?;
    let exe_data = reader.read_exactly(size as usize)?;
    cx.push_lazy("irsetup.exe", move || xor_special(exe_data))?;
    let num_files = reader.u32()?;
    let mut scripts = Vec::new();
    for _ in 0..num_files {
        let name = lossy(partition_nul(reader.read_exactly(260)?));
        let size = reader.u32()?;
        let crc = reader.u32()?;
        let compressed = reader.read_exactly(size as usize)?;
        if name.as_bytes() == SCRIPT_FILE_NAME {
            let decompressed = cx.script(&name, Compression::PKWare, compressed, crc)?;
            scripts.push((decompressed, Compression::PKWare));
        } else {
            cx.file(name, Compression::PKWare, compressed, crc, -1)?;
        }
    }
    for (script, compression) in scripts {
        parse_script_v7(cx, &script, compression, reader)?;
    }
    Ok(())
}

fn unpack_sf6<'a>(cx: &mut Context<'a, '_>, reader: &mut StructReader<'a>) -> Result<()> {
    log_info(cx.args, "parsing SF6");
    reader.skip(7);
    let num_files = reader.u8()?;
    let mut script = None;
    for _ in 0..num_files {
        let name = lossy(partition_nul(reader.read_exactly(16)?));
        let size = reader.u32()?;
        let crc = reader.u32()?;
        let compressed = reader.read_exactly(size as usize)?;
        if name.as_bytes() == SCRIPT_FILE_NAME {
            script = Some(cx.script(&name, Compression::PKWare, compressed, crc)?);
        } else {
            cx.file(name, Compression::PKWare, compressed, crc, -1)?;
        }
    }
    if let Some(script) = script {
        parse_script_v6(cx, &script, reader)?;
    }
    Ok(())
}

/// The header of the list of files in a script: the number of entries, or `None` if the class
/// name is not the expected one.
fn script_header(sd: &mut StructReader, marker: usize, class: &[u8]) -> Result<Option<u16>> {
    sd.seekset(marker as i64 - 8);
    let num_entries = sd.u16()?;
    sd.seekrel(4);
    let class_name_length = sd.u16()?;
    let class_name = sd.read_exactly((class_name_length as usize).min(127))?;
    if partition_nul(class_name) != class {
        return Ok(None);
    }
    Ok(Some(num_entries))
}

fn parse_script_v7<'a>(
    cx: &mut Context<'a, '_>,
    script: &[u8],
    compression: Compression,
    reader: &mut StructReader<'a>,
) -> Result<()> {
    let Some(marker) = crate::structures::find(script, b"CSetupFileData", 0).filter(|m| *m >= 8) else {
        return Ok(());
    };
    let mut sd = StructReader::new(script);
    let Some(num_entries) = script_header(&mut sd, marker, b"CSetupFileData")? else { return Ok(()) };
    sd.seekrel(5);
    for _ in 0..num_entries {
        read_sf_string(&mut sd)?;
        let basename = read_sf_string(&mut sd)?;
        for _ in 0..4 {
            read_sf_string(&mut sd)?;
        }
        sd.seekrel(2);
        let decompressed_size = sd.u32()?;
        sd.u8()?;
        sd.seekrel(37);
        let dest_dir = read_sf_string(&mut sd)?;
        sd.seekrel(10);
        for _ in 0..5 {
            read_sf_string(&mut sd)?;
        }
        sd.seekrel(1);
        read_sf_string(&mut sd)?;
        sd.seekrel(8);
        read_sf_string(&mut sd)?;
        sd.seekrel(3);
        let is_compressed = sd.u8()? != 0;
        sd.u8()?;
        sd.u8()?;
        sd.seekrel(10);
        let skip_val = sd.u16()?;
        sd.seekrel(skip_val as i64 * 2);
        read_sf_string(&mut sd)?;
        sd.seekrel(2);
        read_sf_string(&mut sd)?;
        read_sf_string(&mut sd)?;
        let package_num = sd.u16()?;
        for _ in 0..package_num {
            read_sf_string(&mut sd)?;
        }
        read_sf_string(&mut sd)?;
        let compressed_size = sd.u32()?;
        let crc = sd.u32()?;
        sd.seekrel(8);
        let file_compression = if is_compressed { compression } else { Compression::Uncompressed };
        let path = windows_join(&lossy(dest_dir), &lossy(basename));
        let compressed = reader.read_exactly(compressed_size as usize)?;
        cx.file(path, file_compression, compressed, crc, decompressed_size as i128)?;
    }
    Ok(())
}

fn parse_script_v6<'a>(cx: &mut Context<'a, '_>, script: &[u8], reader: &mut StructReader<'a>) -> Result<()> {
    let Some(marker) = buffer_offset(script, b"CFileInfo", 0, None, false).filter(|m| *m >= 8) else {
        return Ok(());
    };
    let mut sd = StructReader::new(script);
    let Some(num_entries) = script_header(&mut sd, marker, b"CFileInfo")? else { return Ok(()) };
    for k in 0..num_entries {
        if k > 0 {
            sd.seekrel(2);
        }
        let compressed_size = sd.u32()?;
        let crc = sd.u32()?;
        let source_path = read_sf_string(&mut sd)?;
        sd.seekrel(24);
        let decompressed_size = sd.u32()?;
        sd.u8()?;
        let dest_dir = read_sf_string(&mut sd)?;
        sd.seekrel(37);
        let basename = WinPath::parse(&lossy(source_path)).name();
        let path = windows_join(&lossy(dest_dir), &basename);
        let compressed = reader.read_exactly(compressed_size as usize)?;
        cx.file(path, Compression::PKWare, compressed, crc, decompressed_size as i128)?;
    }
    Ok(())
}

fn unpack_sf8<'a>(cx: &mut Context<'a, '_>, reader: &mut StructReader<'a>) -> Result<()> {
    reader.skip(16);
    let mut version = sf_version(reader.getvalue());
    if version.0 == -1 {
        log_info(cx.args, "parsing SF8, unable to determine version - assuming 8.0");
        version = (8, 0);
    } else {
        log_info(cx.args, format!("parsing SF{}", version.0));
    }
    reader.seekrel(10);
    let size = reader.i64()?;
    let exe_data = read_exactly(reader, size as i128)?;
    cx.push_lazy("irsetup.exe", move || xor_special(exe_data))?;
    let mut num_files = reader.u32()?;
    if num_files > 1000 {
        reader.seekrel(-4);
        let lua_size = reader.i64()?;
        let lua_data = read_exactly(reader, lua_size as i128)?;
        cx.push("lua5.1.dll", lua_data)?;
        num_files = reader.u32()?;
    }
    let mut scripts = Vec::new();
    for _ in 0..num_files {
        let name = lossy(partition_nul(reader.read_exactly(264)?));
        let file_size = reader.i64()?;
        let file_crc = reader.u32()?;
        reader.seekrel(4);
        let compression = detect_compression(reader)?;
        let compressed = read_exactly(reader, file_size as i128)?;
        if name.as_bytes() == SCRIPT_FILE_NAME {
            let decompressed = cx.script(&name, compression, compressed, file_crc)?;
            scripts.push((decompressed, compression));
        } else {
            cx.file(name, compression, compressed, file_crc, -1)?;
        }
    }
    for (script, compression) in scripts {
        parse_script_v8(cx, &script, compression, version, reader)?;
    }
    Ok(())
}

fn parse_script_v8<'a>(
    cx: &mut Context<'a, '_>,
    script: &[u8],
    compression: Compression,
    version: (i64, i64),
    reader: &mut StructReader<'a>,
) -> Result<()> {
    let Some(marker) = buffer_offset(script, b"CSetupFileData", 0, None, false).filter(|m| *m >= 8) else {
        return Ok(());
    };
    let mut sd = StructReader::new(script);
    let Some(num_entries) = script_header(&mut sd, marker, b"CSetupFileData")? else { return Ok(()) };
    sd.seekrel(5);
    for _ in 0..num_entries {
        read_sf_string(&mut sd)?;
        let basename = read_sf_string(&mut sd)?;
        for _ in 0..4 {
            read_sf_string(&mut sd)?;
        }
        sd.seekrel(2);
        let decompressed_size = sd.i64()?;
        sd.u8()?;
        sd.seekrel(4);
        sd.i64()?;
        sd.seekrel(16);
        sd.i64()?;
        sd.seekrel(25);
        let dest_dir = read_sf_string(&mut sd)?;
        if version.0 == 9 && version.1 >= 3 {
            sd.seekrel(11);
        } else {
            sd.seekrel(10);
        }
        for _ in 0..5 {
            read_sf_string(&mut sd)?;
        }
        sd.seekrel(1);
        read_sf_string(&mut sd)?;
        sd.seekrel(8);
        read_sf_string(&mut sd)?;
        sd.seekrel(3);
        let is_compressed = sd.u8()? != 0;
        sd.u8()?;
        sd.u8()?;
        sd.seekrel(10);
        let skip_val = sd.u16()?;
        sd.seekrel(skip_val as i64 * 2);
        if version >= (10, 0) {
            let skip_val = sd.u16()?;
            sd.seekrel(skip_val as i64 * 2);
        }
        read_sf_string(&mut sd)?;
        sd.seekrel(2);
        read_sf_string(&mut sd)?;
        read_sf_string(&mut sd)?;
        let package_num = sd.u16()?;
        for _ in 0..package_num {
            read_sf_string(&mut sd)?;
        }
        read_sf_string(&mut sd)?;
        let compressed_size = sd.i64()?;
        let crc = sd.u32()?;
        sd.seekrel(8);
        let file_compression = if is_compressed { compression } else { Compression::Uncompressed };
        let path = windows_join(&lossy(dest_dir), &lossy(basename));
        let compressed = read_exactly(reader, compressed_size as i128)?;
        cx.file(path, file_compression, compressed, crc, decompressed_size as i128)?;
    }
    Ok(())
}

type Extractor = for<'a, 'r, 's> fn(&mut Context<'a, 'r>, &mut StructReader<'a>) -> Result<()>;

impl PathExtractor for XtSf {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let view = &data.data[..];
        let mut reader = StructReader::new(view);
        let extractors: [(&str, &[u8], Extractor); 3] =
            [("SF8", SF8_MAGIC, unpack_sf8), ("SF7", SF7_MAGIC, unpack_sf7), ("SF6", SF6_MAGIC, unpack_sf6)];
        for (name, signature, extractor) in extractors {
            let mut matches = Vec::new();
            let mut start = 0;
            while let Some(k) = crate::structures::find(view, signature, start) {
                matches.push(k);
                start = k + signature.len();
            }
            if crate::extract::log_debug(args) {
                args.log_debug(format!("found {} matches for {} signature", matches.len(), name));
            }
            let offset = match matches.len() {
                0 => continue,
                1 => matches[0],
                n => {
                    let overlay = pe_size(view)?;
                    match matches.iter().find(|m| **m as i128 >= overlay) {
                        Some(m) => *m,
                        None => {
                            log_warn(args, format!("Found {} markers, all within the PE body. Picking the first one.", n));
                            matches[0]
                        }
                    }
                }
            };
            reader.seekset(offset as i64);
            let mut cx = Context { args, items: Vec::new() };
            let result = extractor(&mut cx, &mut reader);
            let extracted_something = !cx.items.is_empty();
            if let Err(error) = result {
                if extracted_something {
                    return Err(error);
                }
            }
            if extracted_something {
                items.extend(cx.items);
                return Ok(());
            }
        }
        Err(Error::Value("Unable to find Setup Factory embedded data.".into()))
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if !data.starts_with(b"MZ") {
            return Some(false);
        }
        let Ok(offset) = pe_size(data) else { return Some(false) };
        if offset >= data.len() as i128 {
            return Some(false);
        }
        let overlay = &data[offset as usize..];
        Some(overlay.starts_with(SF8_MAGIC) || overlay.starts_with(SF7_MAGIC) || overlay.starts_with(SF6_MAGIC))
    }
}

#[cfg(feature = "formats-pe")]
fn pe_size(data: &[u8]) -> Result<i128> {
    crate::units::formats::pe::overlay::get_pe_size(data, true, true, true, true, false)
}

#[cfg(not(feature = "formats-pe"))]
fn pe_size(_data: &[u8]) -> Result<i128> {
    Err(Error::NotImplemented("xtsf needs get_pe_size of the feature formats-pe".into()))
}

#[cfg(test)]
mod tests {
    use super::windows_join;

    #[test]
    fn windows_paths() {
        assert_eq!(windows_join("%AppDir%", "ReadMe.htm"), "%AppDir%/ReadMe.htm");
        assert_eq!(windows_join("", ""), ".");
        assert_eq!(windows_join("a\\.\\b\\", "c"), "a/b/c");
        assert_eq!(windows_join("C:\\x", "\\y"), "C:/y");
    }
}
