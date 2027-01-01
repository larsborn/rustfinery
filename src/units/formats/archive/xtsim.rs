//! `xtsim`: extracts files from Smart Install Maker installers. The helpers are in `super::sim`.

use std::rc::Rc;

use num_bigint::BigInt;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, log_warn, Item, PathExtractor};
use crate::json::{dumps, Json};

use super::chm::lcid;
use super::sim::cab::Cabinet;
use super::sim::{codepage, longest_common_substring, offsets, py_int};

/// Whether the port keeps the failure of the reference for runtime files that are stored
/// without a cabinet, see bugs/archives2.md.
const REFERENCE_MEMORYVIEW_BUG: bool = true;

/// Extract files from Smart Install Maker (SIM) executables.
#[derive(Default)]
pub struct XtSim;

const RUNTIME_MAPPING: &[(&str, &str)] = &[
    ("4.tmp", "header.png"),
    ("5.tmp", "wizard.bmp"),
    ("6.tmp", "background.bmp"),
    ("7.tmp", "folder.png"),
    ("8.tmp", "group.png"),
    ("9.tmp", "password.png"),
    ("15.tmp", "license1.rtf"),
    ("16.tmp", "information.rtf"),
    ("20.tmp", "license2.rtf"),
];

const DIRECTORY_MASKS: &[(&str, &str)] = &[
    ("@$&%01", "ProgramFiles"),
    ("@$&%02", "WindowsDir"),
    ("@$&%03", "SystemDir"),
    ("@$&%04", "InstallPath"),
    ("@$&%05", "TempDir"),
    ("@$&%06", "Desktop"),
    ("@$&%07", "QuickLaunch"),
    ("@$&%08", "ProgramsDir"),
    ("@$&%09", "StartMenu"),
    ("@$&%10", "MyDocuments"),
    ("@$&%11", "Favorites"),
    ("@$&%12", "SendTo"),
    ("@$&%13", "UserProfile"),
    ("@$&%14", "StartUp"),
    ("@$&%15", "FontsDir"),
    ("@$&%16", "CommonFiles"),
    ("@$&%17", "SystemDrive"),
    ("@$&%18", "CurrentDirectory"),
    ("@$&%20", "UserName"),
    ("@$&%21", "Language"),
    ("@$&%22", "ComputerName"),
    ("@$&%26", "AppData"),
    ("@$&%27", "CommonAppData"),
    ("@$&%28", "CommonDesktop"),
    ("@$&%29", "CommonDocuments"),
    ("@$&%30", "CommonFavourites"),
    ("@$&%31", "CommonPrograms"),
    ("@$&%32", "CommonStartMenu"),
    ("@$&%33", "CommonStartup"),
    ("@$&%34", "Templates"),
    ("@$&%35", "CommonTemplates"),
    ("@$&%36", "ProgramFiles64"),
];

/// A decoded cell of a table: what `decode` in `xtsim.unpack` returns.
#[derive(Clone, Debug, PartialEq)]
enum Cell {
    Int(BigInt),
    None,
    Str(String),
}

impl Cell {
    fn json(&self) -> Json {
        match self {
            Cell::Int(i) => Json::Int(i.clone()),
            Cell::None => Json::Null,
            Cell::Str(s) => Json::Str(s.clone()),
        }
    }

    /// `str(cell)`, as `convert_key` writes a key.
    fn key(&self) -> String {
        match self {
            Cell::Int(i) => i.to_string(),
            Cell::None => "None".into(),
            Cell::Str(s) => s.clone(),
        }
    }

    fn as_str(&self) -> Result<&str> {
        match self {
            Cell::Str(s) => Ok(s),
            Cell::Int(_) => Err(Error::Value("'int' object has no attribute 'partition'".into())),
            Cell::None => Err(Error::Value("'NoneType' object has no attribute 'partition'".into())),
        }
    }
}

fn decode(raw: &[u8], codec: &str) -> Result<Cell> {
    let cell = match codepage::decode(raw, codec)? {
        Some(text) => text,
        None => raw.iter().map(|b| *b as char).collect(),
    };
    if !cell.is_empty() && cell.chars().all(|c| c.is_ascii_digit()) {
        return Ok(Cell::Int(py_int(cell.as_bytes()).unwrap()));
    }
    if !cell.is_empty() && cell.chars().all(|c| c.is_numeric()) {
        // `str.isdigit` holds for more characters than `int` accepts.
        return Err(Error::NotImplemented("xtsim: a cell of non-ASCII digits".into()));
    }
    if cell.is_empty() {
        return Ok(Cell::None);
    }
    let mut cell = cell;
    for (key, val) in DIRECTORY_MASKS {
        cell = cell.replace(key, &format!("${}", val));
    }
    Ok(Cell::Str(cell))
}

/// A reader of C strings and integers with the errors of `StructReader`.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    fn c_string(&mut self) -> Result<&'a [u8]> {
        let rest = &self.data[self.pos..];
        let end = rest.iter().position(|b| *b == 0).ok_or_else(|| Error::Value("EOF: unexpected end of data".into()))?;
        self.pos += end + 1;
        Ok(&rest[..end])
    }

    fn read(&mut self, size: usize) -> &'a [u8] {
        let end = self.pos.saturating_add(size).min(self.data.len());
        let chunk = &self.data[self.pos..end];
        self.pos = end;
        chunk
    }

    fn u32(&mut self) -> Result<u32> {
        let chunk = self.read(4);
        if chunk.len() < 4 {
            return Err(Error::Value("EOF: unexpected end of data".into()));
        }
        Ok(u32::from_le_bytes(chunk.try_into().unwrap()))
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

fn slice(data: &[u8], start: i128, end: i128) -> &[u8] {
    let clamp = |v: i128| v.clamp(0, data.len() as i128) as usize;
    let (start, end) = (clamp(start), clamp(end));
    if start >= end { &[] } else { &data[start..end] }
}

fn runtime_path(name: &str) -> String {
    let mut name = name.to_string();
    if let Some((root, temp)) = name.rsplit_once('\\') {
        if root == "$inst" {
            if let Some((_, t)) = RUNTIME_MAPPING.iter().find(|(k, _)| *k == temp) {
                name = t.to_string();
            }
        }
    }
    format!("runtime/{}", name)
}

fn no_abs_path(p: &str) -> String {
    if let Some((drive, rest)) = p.split_once(":\\") {
        if drive.chars().count() == 1 {
            return format!("$Drive{}\\{}", drive.to_uppercase(), rest);
        }
    }
    p.to_string()
}

/// A cabinet from disks that lack their signature.
fn cabinet<'a>(disks: impl IntoIterator<Item = &'a [u8]>) -> Result<Cabinet> {
    let mut cabinet = Cabinet::default();
    for disk in disks {
        let mut data = b"MSCF".to_vec();
        data.extend_from_slice(disk);
        cabinet.append(Rc::new(data))?;
    }
    Ok(cabinet)
}

/// `Cabinet.process().get_files()`.
fn cab_files(cabinet: Cabinet) -> Result<Vec<super::sim::cab::Entry>> {
    let mut sets = cabinet.process()?;
    if sets.len() != 1 {
        return Err(Error::Value("LookupError".into()));
    }
    Ok(sets.pop().unwrap().1)
}

fn int_of(header: &[&[u8]], k: usize) -> Result<BigInt> {
    let raw = header.get(k).ok_or_else(|| Error::Index("list index out of range".into()))?;
    py_int(raw).ok_or_else(|| {
        Error::Value(format!("invalid literal for int() with base 10: {}", crate::value::bytes_repr(raw)))
    })
}

fn usize_of(value: &BigInt) -> usize {
    usize::try_from(value).unwrap_or(if value.sign() == num_bigint::Sign::Minus { 0 } else { usize::MAX })
}

impl PathExtractor for XtSim {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let mem: &'a [u8] = &data.data;
        let Some(sim) = offsets(mem) else { return Ok(()) };
        let mut strings = Reader::new(slice(mem, sim.strings_offset, sim.runtime_offset));
        let mut runtime = Reader::new(slice(mem, sim.runtime_offset, sim.content_offset));
        let mut content = Reader::new(slice(mem, sim.content_offset, sim.archive_end));

        let mut header: Vec<&[u8]> = Vec::new();
        for _ in 0..sim.nr_of_strings {
            header.push(strings.c_string()?);
        }
        let mut tables: Vec<(&str, Vec<Vec<&[u8]>>)> = Vec::new();
        let mut unknown: Vec<(String, Vec<Vec<&[u8]>>)> = Vec::new();
        for (size, index, name) in [
            (4, 98, None),
            (7, 50, Some("registry")),
            (3, 96, None),
            (2, 31, Some("fonts")),
            (8, 54, Some("shortcuts")),
            (3, 67, Some("filenames")),
            (2, 93, None),
            (6, 40, Some("install")),
            (6, 25, Some("uninstall")),
            (6, 24, Some("ini")),
            (2, 45, None),
            (2, 20, None),
            (4, 26, Some("languages")),
        ] {
            let count = int_of(&header, index)?;
            if count == BigInt::from(0) {
                continue;
            }
            if count.sign() == num_bigint::Sign::Minus {
                // `range` of a negative count is empty.
                match name {
                    None => unknown.push((format!("T{}", index), Vec::new())),
                    Some(name) => tables.push((name, Vec::new())),
                }
                continue;
            }
            let mut table = Vec::new();
            for _ in 0..usize_of(&count) {
                let mut row = Vec::new();
                for _ in 0..size {
                    row.push(strings.c_string()?);
                }
                table.push(row);
            }
            match name {
                None => unknown.push((format!("T{}", index), table)),
                Some(name) => match tables.iter_mut().find(|(n, _)| *n == name) {
                    Some(slot) => slot.1 = table,
                    None => tables.push((name, table)),
                },
            }
        }
        let unknown_marker = strings.c_string()?;
        let language_count = usize_of(&int_of(&header, 26)?);
        let message_count = int_of(&header, 57)?;
        let mut matrix: Vec<Vec<&[u8]>> = Vec::new();
        for _ in 0..language_count {
            let mut row = Vec::new();
            for _ in 0..usize_of(&message_count) {
                row.push(strings.c_string()?);
            }
            matrix.push(row);
        }
        let len_chunks = int_of(&header, 117)?;
        let chunk_size = int_of(&header, 95)?;
        let chunk_rest = int_of(&header, 118)?;
        if strings.remaining() > 0 {
            log_warn(args, format!("strings reader had 0x{:08X} bytes remaining:", strings.remaining()));
        }

        let languages = tables
            .iter()
            .find(|(n, _)| *n == "languages")
            .map(|(_, t)| t.clone())
            .ok_or_else(|| Error::Key("'languages'".into()))?;
        let first = languages.first().ok_or_else(|| Error::Index("list index out of range".into()))?;
        let lid = first[2];
        let language: Option<u32> = if lid.is_empty() || !lid.iter().all(u8::is_ascii_digit) {
            let lname: String = first[1].iter().map(|b| *b as char).collect();
            let mut best: Option<(u32, usize)> = None;
            for (id, name) in lcid::LCID {
                let size = longest_common_substring(name, &lname);
                if best.is_none_or(|(_, s)| size > s) {
                    best = Some((*id, size));
                }
            }
            best.map(|(id, _)| id)
        } else {
            u32::try_from(py_int(lid).unwrap()).ok()
        };
        let codec = language.and_then(lcid::default_codepage).unwrap_or("latin1");

        let header_cells = header.iter().map(|s| decode(s, codec)).collect::<Result<Vec<_>>>()?;
        let decode_table = |table: &Vec<Vec<&[u8]>>| -> Result<Vec<Vec<Cell>>> {
            table.iter().map(|row| row.iter().map(|c| decode(c, codec)).collect()).collect()
        };
        let decoded: Vec<(&str, Vec<Vec<Cell>>)> =
            tables.iter().map(|(n, t)| Ok((*n, decode_table(t)?))).collect::<Result<_>>()?;
        let decoded_unknown: Vec<(String, Vec<Vec<Cell>>)> =
            unknown.iter().map(|(n, t)| Ok((n.clone(), decode_table(t)?))).collect::<Result<_>>()?;
        let decoded_languages = decoded.iter().find(|(n, _)| *n == "languages").unwrap().1.clone();

        let mut messages: Vec<(Cell, Vec<Cell>)> = Vec::new();
        for (array, lng) in matrix.iter().zip(&decoded_languages) {
            let lng_codec = match &lng[2] {
                Cell::Int(i) => u32::try_from(i).ok().and_then(lcid::default_codepage).unwrap_or("latin1"),
                _ => "latin1",
            };
            let cells = array.iter().map(|c| decode(c, lng_codec)).collect::<Result<Vec<_>>>()?;
            match messages.iter_mut().find(|(k, _)| *k == lng[1]) {
                Some(slot) => slot.1 = cells,
                None => messages.push((lng[1].clone(), cells)),
            }
        }

        let rows = |table: &Vec<Vec<Cell>>| Json::Array(table.iter().map(|r| Json::Array(r.iter().map(Cell::json).collect())).collect());
        let mut json: Vec<(String, Json)> = Vec::new();
        for (name, table) in &decoded {
            json.push((name.to_string(), rows(table)));
        }
        let mut message_json: Vec<(String, Json)> = Vec::new();
        for (key, cells) in &messages {
            message_json.push((key.key(), Json::Array(cells.iter().map(Cell::json).collect())));
        }
        json.push(("messages".into(), Json::Object(message_json)));
        json.push(("header".into(), Json::Array(header_cells.iter().map(Cell::json).collect())));
        if !decoded_unknown.is_empty() {
            json.push((
                "unknown_tables".into(),
                Json::Object(decoded_unknown.iter().map(|(n, t)| (n.clone(), rows(t))).collect()),
            ));
        }
        if !unknown_marker.is_empty() {
            json.push(("unknown_marker".into(), decode(unknown_marker, codec)?.json()));
        }
        items.push(Item::new("setup.json", dumps(&Json::Object(json), true)));

        if sim.runtime_is_cab {
            let rest = runtime.read(usize::MAX);
            for file in cab_files(cabinet([rest])?)? {
                items.push(archive::pack_lazy(args, runtime_path(&file.name), file.timestamp, file.extractor())?);
            }
        } else {
            for _ in 0..sim.nr_of_runtime {
                // The reference passes a memoryview to `decode`, which fails on its first call;
                // the port keeps that failure, see bugs/archives2.md.
                let raw = runtime.c_string()?;
                if REFERENCE_MEMORYVIEW_BUG {
                    return Err(Error::Type("'memoryview' object has no attribute 'decode'".into()));
                }
                let name = decode(raw, codec)?;
                let Cell::Str(name) = name else {
                    return Err(Error::Value("AssertionError".into()));
                };
                let path = runtime_path(&name);
                let raw = runtime.c_string()?;
                let size = py_int(raw).ok_or_else(|| {
                    Error::Value(format!("invalid literal for int() with base 10: {}", crate::value::bytes_repr(raw)))
                })?;
                let size = usize_of(&size);
                items.push(Item::new(path, runtime.read(size)));
            }
            if runtime.remaining() > 0 {
                log_warn(args, format!("runtime reader had 0x{:08X} bytes remaining:", runtime.remaining()));
            }
        }

        let filenames = decoded.iter().find(|(n, _)| *n == "filenames").map(|(_, t)| t);
        if len_chunks.clone() + chunk_rest.clone() == BigInt::from(0) {
            let filenames = filenames.ok_or_else(|| Error::Key("'filenames'".into()))?;
            for file in filenames {
                let path = no_abs_path(file[1].as_str()?);
                content.u32()?;
                let size = content.u32()?;
                content.u32()?;
                content.u32()?;
                content.u32()?;
                content.u32()?;
                items.push(Item::new(format!("data/{}", path), content.read(size as usize)));
            }
        } else {
            let mut disks: Vec<&[u8]> = Vec::new();
            let size = usize_of(&chunk_size);
            for _ in 0..usize_of(&len_chunks) {
                disks.push(content.read(size));
            }
            if chunk_rest > BigInt::from(0) {
                disks.push(content.read(usize_of(&chunk_rest)));
            }
            for file in cab_files(cabinet(disks)?)? {
                let named = filenames.and_then(|table| {
                    let index = py_int(file.name.as_bytes())?;
                    let index = i64::try_from(&index).ok()?;
                    let k = if index < 0 { table.len() as i64 + index } else { index };
                    table.get(usize::try_from(k).ok()?).and_then(|row| row.get(1))
                });
                let path = match named {
                    Some(cell) => no_abs_path(cell.as_str()?),
                    None => no_abs_path(&file.name),
                };
                items.push(archive::pack_lazy(args, format!("content/{}", path), file.timestamp, file.extractor())?);
            }
        }
        if content.remaining() > 0 {
            log_warn(args, format!("content reader had 0x{:08X} bytes remaining:", content.remaining()));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(offsets(data).is_some())
    }
}
