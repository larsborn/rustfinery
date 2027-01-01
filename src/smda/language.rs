//! `smda/intel/LanguageAnalyzer.py`, the Go label provider (`GoLabelProvider.py`) and the
//! bitness heuristic (`BitnessAnalyzer.py`).

use std::collections::{BTreeMap, HashMap, HashSet};

use super::definitions::common_start_byte;
use super::util::{from_le, slice, unpack_u32};
use super::SmdaError;

/// The parts of `binary_info` that these heuristics read.
pub(crate) struct View<'a> {
    pub binary: &'a [u8],
    pub base_addr: i128,
    pub code_areas: &'a [(i128, i128)],
}

impl View<'_> {
    /// `BinaryInfo.isInCodeAreas`
    pub fn is_in_code_areas(&self, address: i128) -> bool {
        if self.code_areas.is_empty() {
            self.base_addr <= address && address <= self.base_addr + self.binary.len() as i128
        } else {
            self.code_areas.iter().any(|a| a.0 <= address && address < a.1)
        }
    }
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

/// `re.finditer(b"(?P<string>[ -~]{6,128})", binary)`
fn strings(binary: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut k = 0;
    while k < binary.len() {
        if !printable(binary[k]) {
            k += 1;
            continue;
        }
        let mut e = k;
        while e < binary.len() && printable(binary[e]) {
            e += 1;
        }
        let mut p = k;
        while e - p >= 6 {
            let q = (p + 128).min(e);
            out.push(&binary[p..q]);
            p = q;
        }
        k = e;
    }
    out
}

fn go_score(binary: &[u8]) -> f64 {
    let needle = b"Go build ID";
    if strings(binary).iter().any(|s| s.windows(needle.len()).any(|w| w == needle)) {
        0.6
    } else {
        0.0
    }
}

/// The number of strings that match `(?P<length>[\S\s]{4})(?P<string>[ -~]{6,128})\x00` and
/// whose length field equals their length.
fn delphi_string_count(binary: &[u8]) -> usize {
    let n = binary.len();
    // run[i]: the length of the run of printable bytes that starts at i
    let mut run = vec![0usize; n + 1];
    for i in (0..n).rev() {
        run[i] = if printable(binary[i]) { run[i + 1] + 1 } else { 0 };
    }
    let mut count = 0;
    let mut p = 0;
    while p + 4 < n {
        let r = run[p + 4];
        if (6..=128).contains(&r) && p + 4 + r < n && binary[p + 4 + r] == 0 {
            let length = u32::from_le_bytes([binary[p], binary[p + 1], binary[p + 2], binary[p + 3]]);
            if length as usize == r {
                count += 1;
            }
            p = p + 4 + r + 1;
        } else {
            p += 1;
        }
    }
    count
}

fn pe_timestamp(binary: &[u8]) -> u32 {
    let Ok(pe) = unpack_u32(slice(binary, 0x3c, 0x40)) else { return 0 };
    let ts = pe as i128 + 8;
    unpack_u32(slice(binary, ts, ts + 4)).unwrap_or(0)
}

fn delphi_score(binary: &[u8]) -> f64 {
    let mut score = 0.0;
    if pe_timestamp(binary) == 0x2a42_5e19 {
        score = 0.5;
    }
    if delphi_string_count(binary) > 100 {
        score = f64::max(score, 0.8);
    }
    score
}

fn dotnet_score(binary: &[u8]) -> f64 {
    if binary.len() <= 0x40 {
        return 0.0;
    }
    let needle = b"text\x00\x00\x00";
    let mut k = 0;
    while k + 15 <= binary.len() {
        if &binary[k..k + 7] == needle {
            let start = u32::from_le_bytes([binary[k + 11], binary[k + 12], binary[k + 13], binary[k + 14]]);
            return if start == 0x2000 { 0.8 } else { 0.0 };
        }
        k += 1;
    }
    0.0
}

/// The number of non-overlapping matches of a fixed-length pattern.
fn count_fixed(binary: &[u8], len: usize, test: impl Fn(&[u8]) -> bool) -> usize {
    let mut count = 0;
    let mut k = 0;
    while k + len <= binary.len() {
        if test(&binary[k..k + len]) {
            count += 1;
            k += len;
        } else {
            k += 1;
        }
    }
    count
}

fn thiscall_count(binary: &[u8]) -> usize {
    let a = count_fixed(binary, 8, |w| w[0] == 0x8B && w[1] == 0x4D && w[3] == 0xE8 && matches!(w[7], 0x00 | 0xFF));
    let b = count_fixed(binary, 7, |w| {
        w[0] == 0x8B && (0xC8..=0xCF).contains(&w[1]) && w[2] == 0xE8 && matches!(w[6], 0x00 | 0xFF)
    });
    a + b
}

/// `BytesIO` as far as `getDelphiObjects` uses it.
struct Bio<'a> {
    data: &'a [u8],
    pos: i128,
}

impl Bio<'_> {
    fn read(&mut self, n: i128) -> &[u8] {
        let len = self.data.len() as i128;
        if self.pos >= len || n <= 0 {
            return &[];
        }
        let end = (self.pos + n).min(len);
        let out = &self.data[self.pos as usize..end as usize];
        self.pos = end;
        out
    }
    fn int(&mut self, n: i128) -> i128 {
        from_le(self.read(n)) as i128
    }
    fn seek(&mut self, pos: i128) -> Result<(), SmdaError> {
        if pos < 0 {
            return Err(SmdaError::new("ValueError", format!("negative seek value {}", pos)));
        }
        self.pos = pos;
        Ok(())
    }
}

/// `getDelphiObjects`: the function offsets found through Delphi VMTs.
fn delphi_objects(view: &View) -> Result<Vec<i128>, SmdaError> {
    let image_base = view.base_addr;
    let binary = view.binary;
    let length = binary.len() as i128;
    if binary.len() > 5 * 1024 * 1024 {
        return Ok(Vec::new());
    }
    let mut offsets: HashSet<i128> = HashSet::new();
    let mut data = Bio { data: binary, pos: 0 };
    while !data.read(4).is_empty() {
        data.seek(data.pos - 4)?;
        let offset = data.pos;
        let potential = data.int(4);
        let saved = data.pos;
        if offset + image_base + 0x4C == potential {
            data.seek(saved)?;
            let interface_table = data.int(4);
            let _auto_table = data.int(4);
            let _init_table = data.int(4);
            let _type_info = data.int(4);
            let _field_table = data.int(4);
            let method_table = data.int(4);
            let dynamic_table = data.int(4);
            let class_name = data.int(4);
            let _instance_size = data.int(4);
            let class_name_saved = data.pos;
            data.seek(class_name_saved)?;
            data.read(8);
            let first_address = data.int(4);
            if view.is_in_code_areas(first_address) {
                data.seek(data.pos - 4)?;
                for _ in 0..8 {
                    offsets.insert(data.int(4));
                }
                if dynamic_table > 0 && dynamic_table - image_base > 0 {
                    data.seek(dynamic_table - image_base)?;
                    let table_length = data.int(2);
                    data.read(2 * table_length);
                    for _ in 0..table_length {
                        offsets.insert(data.int(4));
                    }
                    data.seek(potential - image_base)?;
                    while data.pos < dynamic_table - image_base {
                        offsets.insert(data.int(4));
                        if data.pos >= length {
                            break;
                        }
                    }
                } else {
                    data.seek(potential - image_base)?;
                    while data.pos < class_name - image_base {
                        offsets.insert(data.int(4));
                        if data.pos >= length {
                            break;
                        }
                    }
                }
                if method_table > 0 && method_table - image_base > 0 {
                    data.seek(method_table - image_base)?;
                    let count = data.int(2);
                    for _ in 0..count {
                        let length_entry = data.int(2);
                        let method_offset = data.int(4);
                        offsets.insert(method_offset);
                        data.seek(data.pos + length_entry - 6)?;
                    }
                    data.seek(saved)?;
                }
                if interface_table > 0 && interface_table - image_base > 0 {
                    data.seek(interface_table - image_base)?;
                    data.read(20);
                    let start_interface = data.int(4);
                    if start_interface >= image_base {
                        data.seek(start_interface - image_base)?;
                        let mut value = data.int(4);
                        while view.is_in_code_areas(value) {
                            offsets.insert(value);
                            value = data.int(4);
                            if data.pos >= length {
                                break;
                            }
                        }
                    }
                    data.seek(saved)?;
                }
            } else {
                data.seek(saved)?;
            }
        } else {
            data.seek(saved)?;
        }
    }
    let mut out: Vec<i128> = offsets.into_iter().filter(|o| view.is_in_code_areas(*o)).collect();
    out.sort();
    Ok(out)
}

/// The result of `LanguageAnalyzer.identify()` that the disassembler uses, and the language
/// specific function candidates of `locateLangSpecCandidates`.
pub(crate) struct Language {
    /// `language["_guess"] == "go"`
    pub guess_is_go: bool,
    /// The candidates with their language tag.
    pub candidates: Vec<(i128, &'static str)>,
}

pub(crate) fn analyze(view: &View) -> Result<Language, SmdaError> {
    let binary = view.binary;
    let delphi = delphi_score(binary);
    // `identify` raises the Delphi score to 0.9 for more than 5 VMT functions with long names;
    // that only happens above 0.5, where it cannot change whether the guess is Go.
    let delphi_value = delphi;
    let mut delphi_objects_list = None;
    if delphi > 0.5 {
        delphi_objects_list = Some(delphi_objects(view)?);
    }
    let dotnet = dotnet_score(binary);
    let go = go_score(binary);
    // `len(self.disassembly.functions)` is 0 when the language is identified
    let cpp = f64::min(1.0, 6.0 * thiscall_count(binary) as f64);
    // the order of the keys of the result dictionary
    let scores: [(&str, f64); 7] = [
        ("c/asm", 0.1),
        ("delphi", delphi_value),
        ("delphi_kb_file", 0.0),
        (".net", dotnet),
        ("visualbasic", 0.0),
        ("go", go),
        ("c++", cpp),
    ];
    let mut guess: Option<(&str, f64)> = None;
    for (lang, value) in scores {
        match guess {
            Some((_, g)) if g > value => {}
            _ => guess = Some((lang, value)),
        }
    }
    let guess_is_go = guess.map(|g| g.0) == Some("go");
    let mut candidates = Vec::new();
    if go > 0.5 {
        for addr in go_symbols(binary).keys() {
            candidates.push((*addr, "go"));
        }
    }
    if delphi > 0.5 {
        let objects = match delphi_objects_list {
            Some(o) => o,
            None => delphi_objects(view)?,
        };
        for addr in objects {
            candidates.push((addr, "delphi"));
        }
    }
    Ok(Language { guess_is_go, candidates })
}

// ------------------------------------------------------------------------------------------
// Go

/// `GoSymbolProvider.update(binary_info)` followed by `getFunctionSymbols()`: the function
/// addresses of a Go `pclntab` found by its byte signature. (The LIEF based lookup of the
/// provider always fails with the LIEF version smda runs with, because `lief.EXE_FORMATS` no
/// longer exists.)
pub(crate) fn go_symbols(binary: &[u8]) -> BTreeMap<i128, ()> {
    let mut hits = Vec::new();
    let mut k = 0;
    while k + 8 <= binary.len() {
        let w = &binary[k..k + 8];
        if w[0] != b'\n' && &w[1..7] == b"\xFF\xFF\xFF\x00\x00\x01" && matches!(w[7], 4 | 8) {
            hits.push(k);
            k += 8;
        } else {
            k += 1;
        }
    }
    if hits.len() != 1 || hits[0] == 0 {
        return BTreeMap::new();
    }
    match parse_pclntab(hits[0] as i128, binary) {
        Ok(map) => map.into_keys().map(|k| (k, ())).collect(),
        Err(_) => BTreeMap::new(),
    }
}

fn read_utf8(buffer: &[u8]) -> Result<(), SmdaError> {
    let end = buffer.iter().position(|b| *b == 0).ok_or_else(|| SmdaError::new("IndexError", "index out of range"))?;
    std::str::from_utf8(&buffer[..end]).map_err(|_| SmdaError::new("UnicodeDecodeError", "invalid utf-8"))?;
    Ok(())
}

fn unpack_field(data: &[u8], size: usize) -> Result<u64, SmdaError> {
    if data.len() != size {
        return Err(SmdaError::new("error", "unpack requires a buffer of the right size"));
    }
    Ok(from_le(data))
}

fn parse_pclntab(offset: i128, binary: &[u8]) -> Result<HashMap<i128, ()>, SmdaError> {
    let buf = slice(binary, offset, i128::MAX);
    let marker = unpack_u32(slice(buf, 0, 4))?;
    let version = match marker {
        0xffff_fffb => 12,
        0xffff_fffa => 16,
        0xffff_fff0 => 18,
        0xffff_fff1 => 20,
        _ => return Err(SmdaError::new("ValueError", "Could not recognize Golang version marker")),
    };
    let indicator = slice(buf, 7, 8);
    if indicator.len() != 1 {
        return Err(SmdaError::new("error", "unpack requires a buffer of 1 bytes"));
    }
    let bitness = match indicator[0] {
        8 => 64,
        4 => 32,
        _ => return Err(SmdaError::new("ValueError", "Could not recognize Golang bitness marker")),
    };
    let fs: usize = if bitness == 64 { 8 } else { 4 };
    let fields = |count: usize| -> Result<Vec<i128>, SmdaError> {
        let raw = slice(buf, 8, 8 + (count * fs) as i128);
        if raw.len() != count * fs {
            return Err(SmdaError::new("error", "unpack requires a larger buffer"));
        }
        Ok((0..count).map(|k| from_le(&raw[k * fs..(k + 1) * fs]) as i128).collect())
    };
    let (nfunc, name_offset, table_offset, start_text) = match version {
        12 => {
            let n = unpack_u32(slice(buf, 8, 12))? as i128;
            (n, offset, offset + if bitness == 64 { 16 } else { 12 }, 0)
        }
        16 => {
            let f = fields(7)?;
            (f[0], offset + f[2], offset + f[6], 0)
        }
        _ => {
            let f = fields(8)?;
            (f[0], offset + f[3], offset + f[7], f[2])
        }
    };
    let table = slice(binary, table_offset, i128::MAX);
    let names = slice(binary, name_offset, i128::MAX);
    let at = |ro: i128, size: usize| -> &[u8] { slice(table, ro, ro + size as i128) };
    let mut offsets: Vec<i128> = Vec::new();
    let mut infos: Vec<i128> = Vec::new();
    let mut ro: i128 = 0;
    let mut index: i128 = 0;
    while index < nfunc {
        match version {
            12 => {
                offsets.push(unpack_field(at(ro, fs), fs)? as i128);
                ro += fs as i128;
                infos.push(unpack_field(at(ro, fs), fs)? as i128);
                ro += fs as i128;
            }
            16 => {
                offsets.push(unpack_field(at(ro, fs), fs)? as i128);
                ro += 2 * fs as i128;
            }
            _ => {
                offsets.push(unpack_u32(at(ro, 4))? as i128);
                ro += 8;
            }
        }
        index += 1;
    }
    let mut functions = HashMap::new();
    if version == 12 {
        for (k, info) in infos.iter().enumerate() {
            let function_offset = offsets[k];
            let name = unpack_field(slice(buf, info + fs as i128, info + 2 * fs as i128), fs)? as i128 & 0xFFFF_FFFF;
            read_utf8(slice(names, name, i128::MAX))?;
            functions.insert(function_offset + start_text, ());
        }
    } else {
        for function_offset in offsets {
            let mut value = unpack_u32(at(ro, 4))? as i128;
            ro += 4;
            while value != function_offset {
                value = unpack_u32(at(ro, 4))? as i128;
                ro += 4;
            }
            if version == 16 && bitness == 64 {
                ro += 4;
            }
            let name = unpack_u32(at(ro, 4))? as i128;
            read_utf8(slice(names, name, i128::MAX))?;
            ro += 4;
            functions.insert(function_offset + start_text, ());
        }
    }
    Ok(functions)
}

// ------------------------------------------------------------------------------------------

/// `BitnessAnalyzer.determineBitness`
pub(crate) fn determine_bitness(binary: &[u8]) -> u32 {
    let mut first_bytes: HashSet<u8> = HashSet::new();
    let n = binary.len();
    for k in 0..n {
        if binary[k] != 0xE8 || n - k <= 5 {
            continue;
        }
        let rel = i32::from_le_bytes([binary[k + 1], binary[k + 2], binary[k + 3], binary[k + 4]]) as i128;
        let dest = rel + k as i128 + 5;
        if dest > 0 && dest < n as i128 {
            first_bytes.insert(binary[dest as usize]);
        }
    }
    let s32: f64 = first_bytes.iter().map(|b| common_start_byte(32, *b)).sum();
    let s64: f64 = first_bytes.iter().map(|b| common_start_byte(64, *b)).sum();
    if s32 < s64 {
        64
    } else {
        32
    }
}
